//! Target 17: `pczt_pq_roles`
//!
//! Fuzzes PCZT PQ roles (`Input::parse`, `Output::parse`, `Bundle::parse`, `Bundle::merge`,
//! `Bundle::finalize_spends`, `Bundle::extract`, `Bundle::extract_effects`):
//! - Combine (`Bundle::merge`) is idempotent, commutative (on both `Some` and `None` results),
//!   and associative across complementary partial bundles;
//! - `finalize_spends` is atomic on error and clears signature/key_origin on success;
//! - `extract` round-trips into a v7 `Transaction` (`write`/`read`) whose `txid` equals
//!   the `txid` computed from `extract_effects`.
//! - Spec parse checks (strict default; countable under `FUZZ_DEFER_KNOWN_BUGS=1` for
//!   companion deep-coverage run):
//!   - `common-2`: a present `script_sig` accepted by `Input::parse` must scan via
//!     `SpendingInput::scan` and reveal `body` as its final push.
//!   - `common-3`: `Bundle::parse` must reject duplicate prevouts across its PQ inputs.
#![no_main]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Once;

use common_fuzz_support::{
    defer_known_bugs,
    reach::{Counter, register_atexit},
    script_support::{commitment, push},
};
use libfuzzer_sys::fuzz_target;
use transparent::{bundle::OutPoint, pq::ParameterSet};
use zcash_primitives::transaction::{
    Authorization, Authorized, Transaction, TransactionData,
    pq::pczt::{Bundle as PcztPqBundle, Input as PcztPqInput, KeyOrigin, Output as PcztPqOutput},
    v7::{PQ_FORMAT_0, V7Fields},
};
use zcash_protocol::{
    consensus::BranchId,
    value::ZatBalance,
};
use zcash_script::pq::{MAX_BODY_BYTES, SpendingInput};

static ATEXIT: Once = Once::new();
static TOTAL: Counter = Counter::new();
static INPUT_PARSED_OK: Counter = Counter::new();
static BUNDLE_PARSED_OK: Counter = Counter::new();
static MERGE_SOME: Counter = Counter::new();
static MERGE_NONE: Counter = Counter::new();
static FINALIZED_OK: Counter = Counter::new();
static FINALIZED_ERR_ATOMIC: Counter = Counter::new();
static EXTRACTED_ROUNDTRIPPED: Counter = Counter::new();
static KNOWN_COMMON2_HITS: Counter = Counter::new();
static KNOWN_COMMON3_HITS: Counter = Counter::new();

extern "C" fn report_reachability() {
    eprintln!(
        "[reachability] target=pczt_pq_roles total={} input_parsed_ok={} bundle_parsed_ok={} merge_some={} merge_none={} finalized_ok={} finalized_err_atomic={} extracted_roundtripped={} known_common2_hits={} known_common3_hits={}",
        TOTAL.get(),
        INPUT_PARSED_OK.get(),
        BUNDLE_PARSED_OK.get(),
        MERGE_SOME.get(),
        MERGE_NONE.get(),
        FINALIZED_OK.get(),
        FINALIZED_ERR_ATOMIC.get(),
        EXTRACTED_ROUNDTRIPPED.get(),
        KNOWN_COMMON2_HITS.get(),
        KNOWN_COMMON3_HITS.get(),
    );
}

struct EffectsOnlyAuth;

impl Authorization for EffectsOnlyAuth {
    type TransparentAuth = transparent::bundle::EffectsOnly;
    type SaplingAuth = <Authorized as Authorization>::SaplingAuth;
    type OrchardAuth = <Authorized as Authorization>::OrchardAuth;
}

const MAX_MONEY: u64 = 21_000_000 * 100_000_000;
const SIG_LEN: usize = 7_812;

fn single_key_body(pk_fill: u8) -> Vec<u8> {
    let mut b = Vec::with_capacity(42);
    b.push(0x28);
    b.extend_from_slice(&[pk_fill; 40]);
    b.push(0xba);
    b
}

fn single_key_script_sig(sig: &[u8], body: &[u8]) -> Vec<u8> {
    let mut with_ht = Vec::with_capacity(sig.len() + 1);
    with_ht.extend_from_slice(sig);
    with_ht.push(0x01);
    let mut s = push(&with_ht);
    s.extend_from_slice(&push(body));
    s
}

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn u8(&mut self) -> u8 {
        if self.pos < self.data.len() {
            let v = self.data[self.pos];
            self.pos += 1;
            v
        } else {
            0
        }
    }

    fn u32(&mut self) -> u32 {
        u32::from_le_bytes([self.u8(), self.u8(), self.u8(), self.u8()])
    }

    fn u64(&mut self) -> u64 {
        u64::from_le_bytes([
            self.u8(),
            self.u8(),
            self.u8(),
            self.u8(),
            self.u8(),
            self.u8(),
            self.u8(),
            self.u8(),
        ])
    }

    fn take(&mut self, n: usize) -> Vec<u8> {
        let end = (self.pos + n).min(self.data.len());
        let v = self.data[self.pos..end].to_vec();
        self.pos = end;
        v
    }
}

fuzz_target!(|data: &[u8]| {
    register_atexit(&ATEXIT, report_reachability);
    TOTAL.inc();

    if data.len() < 16 {
        return;
    }
    let mut c = Cursor { data, pos: 0 };
    let header = c.u8();
    let n_in = (header & 0x03) as usize; // 0..=3 inputs
    let n_out = ((header >> 2) & 0x03) as usize; // 0..=3 outputs
    let conflict_mode = (header >> 4) & 0x07;
    let force_dup_prevout = (header & 0x80) != 0;

    let mut inputs_b1 = Vec::with_capacity(n_in);
    let mut inputs_b2 = Vec::with_capacity(n_in);
    let mut inputs_b3 = Vec::with_capacity(n_in);

    let first_txid = [c.u8(); 32];
    let first_idx = c.u32();

    for i in 0..n_in {
        let flags = c.u8();
        let txid = if force_dup_prevout && i > 0 {
            first_txid
        } else {
            let mut t = [c.u8(); 32];
            t[0] ^= i as u8;
            t
        };
        let prevout_idx = if force_dup_prevout && i > 0 {
            first_idx
        } else {
            c.u32()
        };
        let value = if flags & 1 == 0 {
            c.u64() % (MAX_MONEY / 8)
        } else {
            c.u64() // May exceed MAX_MONEY to test InvalidValue
        };
        let format = if flags & 2 == 0 { PQ_FORMAT_0 } else { c.u8() };
        let scheme = if flags & 4 == 0 {
            ParameterSet::Bonsai.scheme()
        } else {
            c.u8()
        };

        let body = match (flags >> 3) & 3 {
            0 | 1 => single_key_body(c.u8()),
            2 => {
                let blen = (c.u8() as usize) % 64;
                c.take(blen)
            }
            _ => vec![0x51; MAX_BODY_BYTES + 1], // Oversized body
        };
        let commitment = if flags & 0x20 == 0 {
            commitment(&body)
        } else {
            let mut bad = commitment(&body);
            bad[0] ^= 1;
            bad
        };

        let seq_a = match (flags >> 6) & 3 {
            0 => None,
            1 => Some(u32::MAX),
            2 => Some(0xffff_fffe),
            _ => Some(c.u32()),
        };
        // Complementary sequence for b2: None <-> Some(u32::MAX) are effectively equal and must merge!
        let seq_b = match seq_a {
            None if conflict_mode != 1 => Some(u32::MAX),
            Some(u32::MAX) if conflict_mode != 1 => None,
            Some(s) if conflict_mode == 1 => Some(s.wrapping_add(1)),
            other => other,
        };

        let sig_fill = c.u8();
        let valid_sig = vec![sig_fill; SIG_LEN];
        let opt_sig_kind = c.u8();
        let (sig1, ss1, sig2, ss2, sig3, ss3) = match opt_sig_kind % 8 {
            0 => {
                // Complementary signers: b1 signs even inputs, b2 signs odd inputs
                if i % 2 == 0 {
                    (Some(valid_sig.clone()), None, None, None, None, None)
                } else {
                    (None, None, Some(valid_sig.clone()), None, None, None)
                }
            }
            1 => {
                // Both have identical signature
                (
                    Some(valid_sig.clone()),
                    None,
                    Some(valid_sig.clone()),
                    None,
                    Some(valid_sig.clone()),
                    None,
                )
            }
            2 => {
                // Conflicting signatures between b1 and b2
                let mut other = valid_sig.clone();
                other[0] ^= 0xff;
                (Some(valid_sig.clone()), None, Some(other), None, None, None)
            }
            3 => {
                // b1 has signature, b2 has matching finalized scriptSig (must merge!)
                let ss = single_key_script_sig(&valid_sig, &body);
                (Some(valid_sig.clone()), None, None, Some(ss), None, None)
            }
            4 => {
                // Wrong signature length (must fail Input::parse)
                (Some(vec![sig_fill; SIG_LEN - 1]), None, None, None, None, None)
            }
            5 => {
                // Garbage script_sig with signature=None (probes common-2!)
                let garbage = vec![0x51, 0x52, 0x6a];
                (None, Some(garbage), None, None, None, None)
            }
            6 => {
                // Valid push-only script_sig revealing body directly
                let ss = push(&body);
                (None, Some(ss.clone()), None, Some(ss), None, None)
            }
            _ => (None, None, None, None, None, None),
        };

        let origin1 = if opt_sig_kind & 8 != 0 {
            Some(KeyOrigin::new([0xaa; 32], 0, 0, i as u32, 0, 0))
        } else {
            None
        };
        let origin2 = if conflict_mode == 2 {
            Some(KeyOrigin::new([0xbb; 32], 0, 0, i as u32, 0, 0))
        } else {
            origin1.clone()
        };

        let mut prop1 = BTreeMap::new();
        let mut prop2 = BTreeMap::new();
        let mut prop3 = BTreeMap::new();
        prop1.insert("k1".to_owned(), vec![1]);
        prop2.insert("k2".to_owned(), vec![2]);
        prop3.insert("k3".to_owned(), vec![3]);
        if conflict_mode == 3 {
            prop2.insert("k1".to_owned(), vec![9]); // Proprietary key conflict
        }

        let r1 = PcztPqInput::parse(
            txid,
            prevout_idx,
            seq_a,
            value,
            format,
            scheme,
            commitment,
            body.clone(),
            origin1,
            sig1,
            ss1.clone(),
            prop1,
        );

        // Spec check (common-2): an accepted `script_sig` MUST pass `SpendingInput::scan`
        // and reveal `body` as its final push.
        if let Ok(ref parsed_in) = r1 {
            INPUT_PARSED_OK.inc();
            if let Some(ss) = ss1.as_ref() {
                let valid_ss = SpendingInput::scan(ss).is_ok_and(|s| s.body() == body.as_slice());
                if !valid_ss {
                    KNOWN_COMMON2_HITS.inc();
                    if !defer_known_bugs() {
                        panic!(
                            "DEFECT common-2 (unchecked finalized script_sig): Input::parse accepted invalid script_sig ({} bytes, fails SpendingInput::scan or body mismatch) for input {i}",
                            ss.len()
                        );
                    }
                    return;
                }
            }
            inputs_b1.push(parsed_in.clone());
        } else {
            return;
        }

        let r2 = PcztPqInput::parse(
            txid,
            prevout_idx,
            seq_b,
            value,
            format,
            scheme,
            commitment,
            body.clone(),
            origin2,
            sig2,
            ss2,
            prop2,
        );
        let Ok(in2) = r2 else {
            return;
        };
        inputs_b2.push(in2);

        let r3 = PcztPqInput::parse(
            txid,
            prevout_idx,
            seq_a,
            value,
            format,
            scheme,
            commitment,
            body,
            None,
            sig3,
            ss3,
            prop3,
        );
        let Ok(in3) = r3 else {
            return;
        };
        inputs_b3.push(in3);
    }

    let mut outputs = Vec::with_capacity(n_out);
    for _ in 0..n_out {
        let oflags = c.u8();
        let val = if oflags & 1 == 0 {
            c.u64() % (MAX_MONEY / 8)
        } else {
            c.u64()
        };
        let fmt = if oflags & 2 == 0 { PQ_FORMAT_0 } else { c.u8() };
        let sch = if oflags & 4 == 0 {
            ParameterSet::Bonsai.scheme()
        } else {
            c.u8()
        };
        let commit = [c.u8(); 32];
        let mut prop = BTreeMap::new();
        if oflags & 8 != 0 {
            prop.insert("out".to_owned(), vec![oflags]);
        }
        match PcztPqOutput::parse(val, fmt, sch, commit, None, prop) {
            Ok(o) => outputs.push(o),
            Err(_) => return,
        }
    }

    let Ok(b1) = PcztPqBundle::parse(inputs_b1, outputs.clone()) else {
        return;
    };
    let Ok(b2) = PcztPqBundle::parse(inputs_b2, outputs.clone()) else {
        return;
    };
    let Ok(b3) = PcztPqBundle::parse(inputs_b3, outputs) else {
        return;
    };
    BUNDLE_PARSED_OK.inc();

    // Spec check (common-3): duplicate outpoints across PQ inputs MUST be rejected by Bundle::parse.
    let mut seen_prevouts = BTreeSet::new();
    let has_dup_prevout = b1.inputs().iter().any(|inp| {
        !seen_prevouts.insert((*inp.prevout_txid().as_ref(), inp.prevout_index()))
    });
    if has_dup_prevout {
        KNOWN_COMMON3_HITS.inc();
        if !defer_known_bugs() {
            panic!(
                "DEFECT common-3 (duplicate outpoint in PCZT): Bundle::parse accepted duplicate prevout across {} PQ inputs",
                b1.inputs().len()
            );
        }
    }

    // 1. Combine idempotence: b merge b == Some(b)
    assert_eq!(
        b1.clone().merge(b1.clone()),
        Some(b1.clone()),
        "PCZT Bundle::merge must be idempotent"
    );
    assert_eq!(
        b2.clone().merge(b2.clone()),
        Some(b2.clone()),
        "PCZT Bundle::merge must be idempotent on b2"
    );

    // 2. Combine commutativity (both Some and None outcomes!)
    let m12 = b1.clone().merge(b2.clone());
    let m21 = b2.clone().merge(b1.clone());
    assert_eq!(
        m12, m21,
        "PCZT Bundle::merge must be commutative (m12 != m21)"
    );

    // 3. Combine associativity: (b1 merge b2) merge b3 == b1 merge (b2 merge b3)
    let lhs = m12.clone().and_then(|m| m.merge(b3.clone()));
    let rhs = b2
        .clone()
        .merge(b3.clone())
        .and_then(|m| b1.clone().merge(m));
    assert_eq!(lhs, rhs, "PCZT Bundle::merge must be associative");

    let Some(mut merged) = m12 else {
        MERGE_NONE.inc();
        return;
    };
    MERGE_SOME.inc();

    // 4. Finalize spends atomicity + postconditions
    let before_finalize = merged.clone();
    match merged.finalize_spends() {
        Err(_) => {
            assert_eq!(
                merged, before_finalize,
                "failed finalize_spends MUST leave bundle unchanged"
            );
            FINALIZED_ERR_ATOMIC.inc();
            // Extract must fail whenever any input lacks script_sig
            if merged.inputs().iter().any(|i| i.script_sig().is_none()) {
                assert!(merged.extract().is_err());
            }
        }
        Ok(()) => {
            FINALIZED_OK.inc();
            for inp in merged.inputs() {
                assert!(inp.signature().is_none(), "finalize must clear signature");
                assert!(inp.key_origin().is_none(), "finalize must clear key_origin");
                assert!(inp.script_sig().is_some(), "finalize must populate script_sig");
            }
            // Finalizing again is idempotent
            let after_first = merged.clone();
            merged
                .finalize_spends()
                .expect("second finalize_spends must succeed");
            assert_eq!(merged, after_first, "finalize_spends must be idempotent");

            // 5. Extract + v7 Transaction wire round-trip + effects txid equality
            let extracted = merged
                .extract()
                .expect("finalized bundle must extract cleanly");
            let effects_parts = merged.extract_effects::<transparent::bundle::EffectsOnly>();
            assert_eq!(
                extracted.is_some(),
                !merged.inputs().is_empty() || !merged.outputs().is_empty()
            );
            assert_eq!(extracted.is_some(), effects_parts.is_some());

            if let Some(parts) = extracted {
                assert_eq!(parts.inputs().len(), merged.inputs().len());
                assert_eq!(parts.outputs().len(), merged.outputs().len());
                for (txin, inp) in parts.inputs().iter().zip(merged.inputs()) {
                    let expected_op = OutPoint::new(*inp.prevout_txid().as_ref(), inp.prevout_index());
                    assert_eq!(txin.prevout(), &expected_op);
                    assert_eq!(txin.sequence(), inp.sequence().unwrap_or(u32::MAX));
                    assert_eq!(txin.script_sig(), inp.script_sig().unwrap());
                }
                for (txout, out) in parts.outputs().iter().zip(merged.outputs()) {
                    assert_eq!(txout, out.txout());
                }

                // Compute matching transparent delta so TransactionData builds cleanly.
                let total_in: i64 = merged
                    .inputs()
                    .iter()
                    .map(|i| i64::try_from(u64::from(i.coin().value())).unwrap())
                    .sum();
                let total_out: i64 = merged
                    .outputs()
                    .iter()
                    .map(|o| i64::try_from(u64::from(o.txout().value())).unwrap())
                    .sum();
                let delta = total_in - total_out;
                if let (Ok(td), Ok(fd)) =
                    (ZatBalance::from_i64(delta), ZatBalance::from_i64(-delta))
                {
                    let mut fields = V7Fields::default();
                    fields.value_deltas.transparent = td;
                    fields.value_deltas.fee = fd;

                    let auth_tx = TransactionData::<Authorized>::from_parts_v7_with_pq(
                        BranchId::Nu8,
                        0,
                        100u32.into(),
                        None,
                        None,
                        None,
                        None,
                        fields.clone(),
                        Some(parts.clone()),
                    )
                    .expect("extracted PqParts must form valid v7 TransactionData")
                    .freeze()
                    .expect("freeze v7 tx");

                    let mut wire = Vec::new();
                    auth_tx.write(&mut wire).expect("write v7 tx");
                    let reparsed =
                        Transaction::read(&wire[..], BranchId::Nu8).expect("re-read v7 tx");
                    assert_eq!(reparsed.txid(), auth_tx.txid());
                    assert_eq!(reparsed.auth_commitment(), auth_tx.auth_commitment());
                    assert_eq!(reparsed.pq_parts(), Some(&parts));

                    // Effects-only transaction must have the exact same txid!
                    let eff_tx = TransactionData::<EffectsOnlyAuth>::from_parts_v7_with_pq(
                        BranchId::Nu8,
                        0,
                        100u32.into(),
                        None,
                        None,
                        None,
                        None,
                        fields,
                        effects_parts,
                    )
                    .expect("effects PqParts must form valid v7 TransactionData");
                    let eff_txid = zcash_primitives::transaction::txid::to_txid(
                        eff_tx.version(),
                        eff_tx.consensus_branch_id(),
                        &eff_tx.digest(zcash_primitives::transaction::txid::TxIdDigester),
                    );
                    assert_eq!(
                        eff_txid,
                        auth_tx.txid(),
                        "extract_effects txid must equal finalized extract txid"
                    );
                    EXTRACTED_ROUNDTRIPPED.inc();
                }
            }
        }
    }
});
