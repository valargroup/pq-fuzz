//! FUZZ-012 (Target 18): Zakura `zakura-chain` v7 PQ Transaction & `PqAddress` Differential Fuzzer
//! Pinned to `zakura` `8e37f7d735` (Common `ae5f68ebe`).
//!
//! Asserts:
//! 1. Zero panics / OOMs on arbitrary raw bytes passed to `Transaction::zcash_deserialize`,
//!    `CommonTx::read`, `PqAddress::parse`, and `pq_lookup::parse`.
//! 2. Bidirectional differential parity between `zakura_chain::Transaction` and
//!    `zcash_primitives::Transaction` on v7 NU8 decode, re-serialization, `txid`,
//!    `auth_digest`, and PQ input/output counts.
//! 3. Structured v7 generator path ensuring deep reachability on every input, plus
//!    auth-script mutation invariance (txid unchanged, auth_digest changes and matches).
//! 4. Differential parity between `zakura_chain::transparent::PqAddress::parse` and
//!    `zcash_address::unified::pq_lookup::parse` across Mainnet, Testnet, and Regtest.

#![no_main]

use std::io::Cursor;
use std::sync::atomic::{AtomicU64, Ordering};

use libfuzzer_sys::fuzz_target;
use zakura_chain::{
    amount::Amount,
    block::Height,
    parameters::{NetworkKind, NetworkUpgrade},
    serialization::{ZcashDeserializeInto, ZcashSerialize},
    transaction::{
        v7::{BundleKind, V7Fields, ValueDeltas},
        Hash, LockTime, Transaction,
    },
    transparent::{Input, OutPoint, Output, PqAddress, PqInput, PqLock, PqOutput, PqParameters, Script},
};
use zcash_address::unified::pq_lookup;
use zcash_primitives::transaction::{v7::Envelope as CommonV7Envelope, Transaction as CommonTx};
use zcash_protocol::consensus::{BranchId, NetworkType};

static EXECS: AtomicU64 = AtomicU64::new(0);
static RAW_V7_BOTH_OK: AtomicU64 = AtomicU64::new(0);
static STRUCT_V7_CHECKED: AtomicU64 = AtomicU64::new(0);
static AUTH_MUT_CHECKED: AtomicU64 = AtomicU64::new(0);
static ADDR_BOTH_OK: AtomicU64 = AtomicU64::new(0);

fn check_v7_pair(raw: &[u8], z_tx: &Transaction, c_tx: &CommonTx) {
    let z_bytes = z_tx
        .zcash_serialize_to_vec()
        .expect("decoded Zakura v7 tx must re-serialize");
    let mut c_bytes = Vec::new();
    c_tx.write(&mut c_bytes)
        .expect("decoded Common v7 tx must re-serialize");
    assert_eq!(z_bytes, c_bytes, "v7 re-serialization drift");
    assert_eq!(z_bytes, raw, "non-canonical v7 roundtrip");
    assert_eq!(z_tx.hash().0, *c_tx.txid().as_ref(), "v7 txid drift");
    assert_eq!(
        z_tx.auth_digest().expect("v7 auth_digest").0.as_slice(),
        c_tx.auth_commitment().as_bytes(),
        "v7 auth_digest drift"
    );

    let c_pq_in = c_tx.pq_parts().map_or(0, |p| p.inputs().len());
    let c_pq_out = c_tx.pq_parts().map_or(0, |p| p.outputs().len());
    assert_eq!(z_tx.pq_inputs().len(), c_pq_in, "pq_inputs count drift");
    assert_eq!(z_tx.pq_outputs().len(), c_pq_out, "pq_outputs count drift");

    // Auth-script mutation invariance: mutating PQ unlock script MUST keep txid identical
    // and MUST change auth_digest identically in both Zakura and Common.
    if !z_tx.pq_inputs().is_empty() {
        let mut mutated = z_tx.clone();
        if let Transaction::V7 { v7_fields, .. } = &mut mutated {
            let mut s = v7_fields.pq_inputs[0].unlock_script.as_raw_bytes().to_vec();
            s.push(0x51);
            v7_fields.pq_inputs[0].unlock_script = Script::new(&s);
        }
        let m_bytes = mutated.zcash_serialize_to_vec().unwrap();
        let m_c = CommonTx::read(Cursor::new(&m_bytes), BranchId::Nu8)
            .expect("Common must decode auth-mutated v7 tx");
        assert_eq!(
            mutated.hash().0,
            z_tx.hash().0,
            "mutating PQ unlock script changed Zakura txid!"
        );
        assert_eq!(
            *m_c.txid().as_ref(),
            *c_tx.txid().as_ref(),
            "mutating PQ unlock script changed Common txid!"
        );
        assert_ne!(
            mutated.auth_digest().unwrap().0,
            z_tx.auth_digest().unwrap().0,
            "mutating PQ unlock script failed to change Zakura auth_digest!"
        );
        assert_eq!(
            mutated.auth_digest().unwrap().0.as_slice(),
            m_c.auth_commitment().as_bytes(),
            "auth-mutated auth_digest drifted between Zakura and Common"
        );
        AUTH_MUT_CHECKED.fetch_add(1, Ordering::Relaxed);
    }
}

fn build_structured_v7(data: &[u8]) -> Option<Transaction> {
    if data.len() < 8 {
        return None;
    }
    let flags = data[0];
    let n_leg_in = (flags & 3) as usize;
    let n_leg_out = ((flags >> 2) & 3) as usize;
    let n_pq_in = ((flags >> 4) & 3) as usize;
    let n_pq_out = ((flags >> 6) & 3) as usize;
    if n_leg_in + n_leg_out + n_pq_in + n_pq_out == 0 {
        return None;
    }

    let mut cursor = 1usize;
    let take_u32 = |c: &mut usize| -> u32 {
        let mut b = [0u8; 4];
        for slot in &mut b {
            *slot = data[*c % data.len()];
            *c += 1;
        }
        u32::from_le_bytes(b)
    };

    let mut inputs = Vec::with_capacity(n_leg_in);
    for i in 0..n_leg_in {
        let mut h = [0u8; 32];
        h[0] = data[(cursor + i) % data.len()];
        h[31] = i as u8;
        inputs.push(Input::PrevOut {
            outpoint: OutPoint {
                hash: Hash(h),
                index: i as u32,
            },
            unlock_script: Script::new(&[0x51]),
            sequence: take_u32(&mut cursor),
        });
    }
    let mut outputs = Vec::with_capacity(n_leg_out);
    for i in 0..n_leg_out {
        let val = (take_u32(&mut cursor) as i64) % 10_000_000;
        outputs.push(Output::new(
            Amount::try_from(val).unwrap(),
            Script::new(&[0x51 + (i as u8 & 0x0f)]),
        ));
    }
    let mut pq_inputs = Vec::with_capacity(n_pq_in);
    for i in 0..n_pq_in {
        let mut h = [0xAAu8; 32];
        h[0] = data[(cursor + i) % data.len()];
        h[31] = i as u8;
        let slen = (data[cursor % data.len()] as usize) % 64;
        cursor += 1;
        let script_bytes: Vec<u8> = (0..slen).map(|k| data[(cursor + k) % data.len()]).collect();
        pq_inputs.push(PqInput {
            outpoint: OutPoint {
                hash: Hash(h),
                index: i as u32,
            },
            sequence: take_u32(&mut cursor),
            unlock_script: Script::new(&script_bytes),
        });
    }
    let mut pq_outputs = Vec::with_capacity(n_pq_out);
    for i in 0..n_pq_out {
        let val = if i == 0 && (data[1] & 1) != 0 {
            0i64
        } else {
            (take_u32(&mut cursor) as i64) % 10_000_000
        };
        let mut commit = [0u8; 32];
        for (j, slot) in commit.iter_mut().enumerate() {
            *slot = data[(cursor + j + i) % data.len()];
        }
        pq_outputs.push(PqOutput {
            value: Amount::try_from(val).unwrap(),
            lock: PqLock {
                parameters: PqParameters::Bonsai,
                commitment: commit,
            },
        });
    }

    let delta = ((data[1] as i64) - 128) * 100;
    let t_delta = Amount::try_from(delta).ok()?;
    let fee_delta = Amount::try_from(-delta).ok()?;

    Some(Transaction::V7 {
        network_upgrade: NetworkUpgrade::Nu8,
        inputs,
        outputs,
        lock_time: LockTime::Height(Height(take_u32(&mut cursor) % 100_000)),
        expiry_height: Height(take_u32(&mut cursor) % 100_000),
        sapling_shielded_data: None,
        orchard_shielded_data: None,
        ironwood_shielded_data: None,
        v7_fields: Box::new(V7Fields {
            value_deltas: ValueDeltas {
                transparent: t_delta,
                fee: fee_delta,
                ..ValueDeltas::default()
            },
            coinbase: None,
            pq_inputs,
            pq_outputs,
        }),
    })
}

fn fuzz_pq_tx_diff(data: &[u8]) {
    if data.is_empty() {
        return;
    }
    let exec_n = EXECS.fetch_add(1, Ordering::Relaxed) + 1;

    // Mode 1: Raw v7 transaction bidirectional differential codec & digest parity
    let z_res = data.zcash_deserialize_into::<Transaction>();
    let mut c_cur = Cursor::new(data);
    let c_raw_res = CommonTx::read(&mut c_cur, BranchId::Nu8);
    let c_res = match &c_raw_res {
        Ok(_) if c_cur.position() as usize == data.len() => Some(c_raw_res.as_ref().unwrap()),
        _ => None,
    };

    match (z_res, c_res) {
        (Ok(z_tx), Some(c_tx)) if z_tx.version() == 7 => {
            RAW_V7_BOTH_OK.fetch_add(1, Ordering::Relaxed);
            check_v7_pair(data, &z_tx, c_tx);
        }
        (Ok(z_tx), None) if z_tx.version() == 7 => {
            // Re-serialize through Zakura and verify whether Zakura accepted a canonical v7 tx Common rejects!
            if let Ok(z_bytes) = z_tx.zcash_serialize_to_vec() {
                if z_bytes == data {
                    // 1) Common's wire-level ZIP 248 `Envelope::read` MUST accept every canonical
                    //    v7 transaction Zakura deserializes and produce the exact same txid!
                    let mut e_cur = Cursor::new(data);
                    let env = CommonV7Envelope::read(&mut e_cur).unwrap_or_else(|e| {
                        panic!(
                            "ZIP 248 wire drift: Zakura accepted canonical {}-byte v7 tx (txid={}) that Common Envelope::read rejected ({e:?}, CommonTx::read={c_raw_res:?})!",
                            data.len(),
                            z_tx.hash()
                        )
                    });
                    assert_eq!(
                        e_cur.position() as usize,
                        data.len(),
                        "ZIP 248 wire drift: Common Envelope::read left trailing bytes on Zakura-accepted v7 tx!"
                    );
                    if let Ok(env_txid) = env.txid(|_| None) {
                        assert_eq!(
                            *env_txid.as_ref(),
                            z_tx.hash().0,
                            "ZIP 248 Envelope txid drift on consensus-invalid v7 tx!"
                        );
                    }

                    // 2) Documented parser-vs-validator layer boundary between `zakura-chain`
                    //    (wire envelope parser) and `common::Transaction::read` (bundle-local
                    //    validator): Zakura defers these 5 checks to `zakura-consensus`:
                    //    (a) non-coinbase expiry_height > 499,999,999 (`check::non_coinbase_expiry_height`),
                    //    (b) inactive NSM bundle (`zip248::bundles_are_active`),
                    //    (c) transparent/coinbase delta without bundle (`zip248::deltas_have_bundles`),
                    //    (d) coinbase spending (`zip248::transaction_rules_hold`),
                    //    (e) invalid Orchard/Ironwood `rk` point (`zip248::transaction_rules_hold`).
                    let err_str = match &c_raw_res {
                        Err(e) => e.to_string(),
                        Ok(_) => "trailing bytes".to_string(),
                    };
                    let zakura_deferred =
                        (z_tx.v7_coinbase().is_none()
                            && z_tx
                                .expiry_height()
                                .is_some_and(|h| h > Height::MAX_EXPIRY_HEIGHT)
                            && err_str.contains("expiry height is out of range"))
                        || (z_tx.v7_bundles().contains(&BundleKind::Nsm)
                            && err_str.contains("not active in this consensus branch"))
                        || (z_tx.v7_fields().is_some_and(|f| {
                            (!f.value_deltas.transparent.is_zero()
                                && z_tx.inputs().is_empty()
                                && z_tx.outputs().is_empty()
                                && z_tx.pq_inputs().is_empty()
                                && z_tx.pq_outputs().is_empty())
                                || (!f.value_deltas.coinbase.is_zero()
                                    && z_tx.v7_coinbase().is_none())
                        }) && err_str.contains("has no effecting bundle"))
                        || (z_tx.v7_coinbase().is_some()
                            && err_str.contains("coinbase transaction spends"))
                        || err_str.contains("invalid orchard")
                        || err_str.contains("rk");

                    if !zakura_deferred {
                        panic!(
                            "Differential v7 decode drift: Zakura accepted canonical {}-byte v7 tx (txid={}) that Common rejected with unexpected error: {err_str}",
                            data.len(),
                            z_tx.hash()
                        );
                    }
                    // Even on a documented deferred rule, Zakura's consensus rule check MUST reject it!
                    assert!(
                        z_tx.check_v7_transaction_rules(NetworkUpgrade::Nu8).is_err(),
                        "CONSENSUS SPLIT: Zakura check_v7_transaction_rules ACCEPTED a v7 tx that CommonTx::read rejected ({err_str})!"
                    );
                }
            }
        }
        (Err(z_err), Some(c_tx)) if matches!(c_tx.version(), zcash_primitives::transaction::TxVersion::V7) => {
            let mut c_bytes = Vec::new();
            if c_tx.write(&mut c_bytes).is_ok() && c_bytes == data {
                // Documented parser boundary (`FF-COMMON-08`, live cloud @ 26.4M execs):
                // ZIP 248 allows any nonzero u32 `coinbase.blockHeight` (which `common` checks via
                // `block_height == 0`), whereas `zakura-chain::transaction::v7::CoinbaseBundle::new`
                // intentionally rejects `height > block::Height::MAX` (`u32::MAX / 2 = 2_147_483_647`)
                // at parse time because valid consensus blocks can never exceed `Height::MAX`.
                let zakura_coinbase_height_cap = c_tx
                    .coinbase_bundle()
                    .is_some_and(|cb| u32::from(cb.block_height()) > Height::MAX_AS_U32)
                    && z_err
                        .to_string()
                        .contains("coinbase blockHeight is out of range");
                if !zakura_coinbase_height_cap {
                    panic!(
                        "Differential v7 decode drift: Common accepted canonical {}-byte v7 tx (txid={}) that Zakura rejected ({z_err:?})!",
                        data.len(),
                        c_tx.txid()
                    );
                }
            }
        }
        _ => {}
    }

    // Mode 2: Structured v7 tx parity (ensures deep codec + digest + auth-mutation reachability on every input)
    if let Some(stx) = build_structured_v7(data) {
        if let Ok(raw) = stx.zcash_serialize_to_vec() {
            let z_rt = raw
                .zcash_deserialize_into::<Transaction>()
                .expect("Zakura must decode its own serialized v7 tx");
            let mut cur = Cursor::new(raw.as_slice());
            let c_rt = CommonTx::read(&mut cur, BranchId::Nu8)
                .expect("Common must decode Zakura-serialized v7 tx");
            assert_eq!(cur.position() as usize, raw.len());
            check_v7_pair(&raw, &z_rt, &c_rt);
            STRUCT_V7_CHECKED.fetch_add(1, Ordering::Relaxed);
        }
    }

    // Mode 3: Raw PQ address differential parsing parity across all 3 networks
    if let Ok(s) = std::str::from_utf8(data) {
        let s = s.trim_end_matches(&['\n', '\r'][..]);
        for (net_kind, net_type) in [
            (NetworkKind::Mainnet, NetworkType::Main),
            (NetworkKind::Testnet, NetworkType::Test),
            (NetworkKind::Regtest, NetworkType::Regtest),
        ] {
            let z = PqAddress::parse(s, net_kind);
            let c = pq_lookup::parse(s, net_type);
            assert_eq!(
                z.is_ok(),
                c.is_ok(),
                "PqAddress vs pq_lookup accept/reject drift on {s:?} ({net_kind:?}): zakura={z:?} common={c:?}"
            );
            if let (Ok(za), Ok(ca)) = (z, c) {
                ADDR_BOTH_OK.fetch_add(1, Ordering::Relaxed);
                assert_eq!(za.to_string(), pq_lookup::encode(net_type, ca.receiver()));
            }
        }
    }

    if exec_n % 2_000 == 0 {
        eprintln!(
            "[pq_tx_diff reach] execs={exec_n} raw_v7_ok={} struct_v7={} auth_mut={} addr_ok={}",
            RAW_V7_BOTH_OK.load(Ordering::Relaxed),
            STRUCT_V7_CHECKED.load(Ordering::Relaxed),
            AUTH_MUT_CHECKED.load(Ordering::Relaxed),
            ADDR_BOTH_OK.load(Ordering::Relaxed),
        );
    }
}

fuzz_target!(|data: &[u8]| {
    fuzz_pq_tx_diff(data);
});
