#![no_main]

use std::{
    collections::BTreeMap,
    num::NonZeroUsize,
    sync::{
        Once, OnceLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};

use bech32::{Bech32m, Fe32, Hrp};
use libfuzzer_sys::fuzz_target;
use premerge_ref_oracles::{
    closed_script::{
        MAX_ARGUMENT_BYTES as ORACLE_MAX_ARG, MAX_COPY_BYTES as ORACLE_MAX_COPY, OracleChecker,
        eval_closed_pq_script, is_defined_body_opcode, scan_spending_input,
    },
    r2_ua_uivk::{
        PQ_RECEIVERS_MAX as ORACLE_PQ_MAX, PqImportOutcome, RevisionOracle, classify_pq_import,
        expected_address_items_valid, expected_pq_pair_defined_at, validate_pq_receivers_bytes,
    },
};
use sha2::{Digest, Sha256};

// Lane C1: common#848 stacked on #833 (f8e84376f, zakura-address 7.0.0-alpha.3)
use zcash_address::{
    ZcashAddress as R2ZcashAddress,
    unified::{self as u_r2, Encoding as _},
};
use zcash_protocol::consensus::NetworkType as R2NetType;

static TRACE_ENABLED: OnceLock<bool> = OnceLock::new();
fn trace_on() -> bool {
    *TRACE_ENABLED.get_or_init(|| std::env::var_os("FUZZ_TRACE").is_some())
}

static DEFER_KNOWN: OnceLock<bool> = OnceLock::new();
fn defer_known() -> bool {
    *DEFER_KNOWN.get_or_init(|| std::env::var_os("FUZZ_DEFER_KNOWN_BUGS").is_some())
}

static STATS_REGISTERED: Once = Once::new();
static EXECS: AtomicU64 = AtomicU64::new(0);
static LANE_A_RAW: AtomicU64 = AtomicU64::new(0);
static LANE_A_STRUCT: AtomicU64 = AtomicU64::new(0);
static LANE_A_DUP520: AtomicU64 = AtomicU64::new(0);
static LANE_A_PQCHECKS: AtomicU64 = AtomicU64::new(0);
static LANE_A_UNDEF_CAUGHT: AtomicU64 = AtomicU64::new(0);
static LANE_B_CASES: AtomicU64 = AtomicU64::new(0);
static LANE_B_DEFINED: AtomicU64 = AtomicU64::new(0);
static LANE_B_UNDEF_ZERO_SCORE: AtomicU64 = AtomicU64::new(0);
static LANE_C1_UA: AtomicU64 = AtomicU64::new(0);
static LANE_C1_BIP350: AtomicU64 = AtomicU64::new(0);
static LANE_C1_UFVK_BAN: AtomicU64 = AtomicU64::new(0);
static LANE_C2_UIVK: AtomicU64 = AtomicU64::new(0);
static LANE_C2_MAX65536: AtomicU64 = AtomicU64::new(0);
static LANE_C1_VK_OPAQUE_DEFER: AtomicU64 = AtomicU64::new(0);

extern "C" fn dump_stats() {
    eprintln!(
        "[premerge_pq_script_pairs_r2] execs={} A(raw={} struct={} dup520={} pqchk={} undef={}) \
         B(cases={} def={} undef0={}) C1(ua={} bip350={} ufvk_ban={} vk_opaque_def={}) \
         C2(uivk={} max65536={})",
        EXECS.load(Ordering::Relaxed),
        LANE_A_RAW.load(Ordering::Relaxed),
        LANE_A_STRUCT.load(Ordering::Relaxed),
        LANE_A_DUP520.load(Ordering::Relaxed),
        LANE_A_PQCHECKS.load(Ordering::Relaxed),
        LANE_A_UNDEF_CAUGHT.load(Ordering::Relaxed),
        LANE_B_CASES.load(Ordering::Relaxed),
        LANE_B_DEFINED.load(Ordering::Relaxed),
        LANE_B_UNDEF_ZERO_SCORE.load(Ordering::Relaxed),
        LANE_C1_UA.load(Ordering::Relaxed),
        LANE_C1_BIP350.load(Ordering::Relaxed),
        LANE_C1_UFVK_BAN.load(Ordering::Relaxed),
        LANE_C1_VK_OPAQUE_DEFER.load(Ordering::Relaxed),
        LANE_C2_UIVK.load(Ordering::Relaxed),
        LANE_C2_MAX65536.load(Ordering::Relaxed),
    );
}

fn ensure_stats() {
    STATS_REGISTERED.call_once(|| unsafe {
        libc_atexit(dump_stats);
    });
}

unsafe extern "C" {
    #[link_name = "atexit"]
    fn libc_atexit(cb: extern "C" fn()) -> std::ffi::c_int;
}

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn rest(&self) -> &'a [u8] {
        &self.data[self.pos.min(self.data.len())..]
    }

    fn u8(&mut self) -> u8 {
        if self.pos < self.data.len() {
            let b = self.data[self.pos];
            self.pos += 1;
            b
        } else {
            0
        }
    }

    fn u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        for s in &mut b {
            *s = self.u8();
        }
        u32::from_le_bytes(b)
    }

    fn u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        for s in &mut b {
            *s = self.u8();
        }
        u64::from_le_bytes(b)
    }

    fn bytes<const N: usize>(&mut self) -> [u8; N] {
        let mut out = [0u8; N];
        for s in &mut out {
            *s = self.u8();
        }
        out
    }

    fn vec(&mut self, max_len: usize) -> Vec<u8> {
        let len = usize::from(self.u8()) % (max_len + 1);
        let mut v = Vec::with_capacity(len);
        for _ in 0..len {
            v.push(self.u8());
        }
        v
    }
}

/// Minimal canonical push encoding for building valid PQ arguments & bodies.
fn minimal_push(payload: &[u8]) -> Vec<u8> {
    match payload {
        [] => vec![0x00],
        [0x81] => vec![0x4f],
        [b] if (1..=16).contains(b) => vec![0x50 + *b],
        _ => {
            let mut out = Vec::with_capacity(payload.len() + 5);
            if payload.len() <= 75 {
                out.push(payload.len() as u8);
            } else if payload.len() <= 255 {
                out.push(0x4c);
                out.push(payload.len() as u8);
            } else if payload.len() <= 65_535 {
                out.push(0x4d);
                out.extend_from_slice(&(payload.len() as u16).to_le_bytes());
            } else {
                out.push(0x4e);
                out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            }
            out.extend_from_slice(payload);
            out
        }
    }
}

// ============================================================================
// LANE C: common#848 on #833 (R2 UA/UFVK/BIP350/opaque) + common#834 on #816 (UIVK)
// ============================================================================

/// Re-encodes a valid R2 Bech32m string with either non-zero trailing padding bits or
/// an extra 5-bit zero group (valid checksum, invalid BIP 350 padding!).
fn corrupt_r2_padding(valid_bech32m: &str, extra_zero_group: bool) -> Option<String> {
    let sep = valid_bech32m.rfind('1')?;
    let hrp_str = &valid_bech32m[..sep];
    let data_part = &valid_bech32m[sep + 1..];
    if data_part.len() < 7 {
        return None;
    }
    let payload_chars = &data_part[..data_part.len() - 6];
    let mut fes: Vec<Fe32> = payload_chars
        .bytes()
        .map(|b| Fe32::from_char(b as char).ok())
        .collect::<Option<Vec<_>>>()?;

    if extra_zero_group {
        // Appending an extra 5-bit zero group creates >= 5 trailing padding bits (invalid BIP 350).
        fes.push(Fe32::Q); // 0
    } else {
        // Check how many padding bits exist in the final 5-bit group: `(len * 5) % 8`.
        let pad_bits = (fes.len() * 5) % 8;
        if pad_bits == 0 || pad_bits >= 5 {
            return None;
        }
        let last = fes.last_mut()?;
        let toggled = last.to_u8() ^ 1u8; // flip lowest padding bit to 1
        *last = Fe32::try_from(toggled).ok()?;
    }

    let hrp = Hrp::parse(hrp_str).ok()?;
    // Encode directly from Fe32 with Bech32mZip316 (length <= 4_194_368, standard Bech32m checksum).
    let encoded: String = fes
        .into_iter()
        .with_checksum::<Bech32m>(&hrp)
        .chars()
        .collect();
    Some(encoded)
}

use bech32::Fe32IterExt;

fn run_lane_c1_r2_ua_and_ufvk(c: &mut Cursor<'_>) {
    LANE_C1_UA.fetch_add(1, Ordering::Relaxed);

    let rev = if (c.u8() & 1) == 0 {
        u_r2::Revision::R0
    } else {
        u_r2::Revision::R2
    };
    let rev_o = match rev {
        u_r2::Revision::R0 => RevisionOracle::R0,
        u_r2::Revision::R2 => RevisionOracle::R2,
    };
    let net = match c.u8() % 3 {
        0 => R2NetType::Main,
        1 => R2NetType::Test,
        _ => R2NetType::Regtest,
    };

    // Build 1..=4 address receivers, deliberately mixing typed receivers AND opaque
    // `Receiver::Unknown` carrying BOTH recognized (0x00..=0x04), metadata (0xc0..=0xff),
    // and genuinely unknown (0x05..=0xbf, 0x100+) typecodes (#848)!
    let n_items = usize::from(c.u8() % 4) + 1;
    let mut items: Vec<u_r2::Uitem<u_r2::Receiver>> = Vec::with_capacity(n_items);
    let mut oracle_items: Vec<(u32, Vec<u8>)> = Vec::with_capacity(n_items);

    for _ in 0..n_items {
        let kind = c.u8() % 11;
        let (rx, tc, bytes) = match kind {
            0 => {
                let d = c.bytes::<20>();
                (u_r2::Receiver::P2pkh(d), 0x00u32, d.to_vec())
            }
            1 => {
                let d = c.bytes::<20>();
                (u_r2::Receiver::P2sh(d), 0x01u32, d.to_vec())
            }
            2 => {
                let d = c.bytes::<43>();
                (u_r2::Receiver::Sapling(d), 0x02u32, d.to_vec())
            }
            3 => {
                let d = c.bytes::<43>();
                (u_r2::Receiver::Orchard(d), 0x03u32, d.to_vec())
            }
            4 => {
                let d = c.bytes::<33>();
                (
                    u_r2::Receiver::PqTransparent(u_r2::PqReceiver::from_bytes(d)),
                    0x04u32,
                    d.to_vec(),
                )
            }
            5 => {
                // Unknown valid companion typecode (0x05..=0xbf)
                let tc = u32::from(5 + (c.u8() % 0xbb));
                let len = (usize::from(c.u8()) % 48) + 1;
                let mut d = vec![0u8; len];
                for b in &mut d {
                    *b = c.u8();
                }
                (u_r2::Receiver::Unknown { typecode: tc, data: d.clone() }, tc, d)
            }
            6 => {
                // Opaque known typecode (0x00..=0x04) with MALFORMED length (#848!)
                let tc = u32::from(c.u8() % 5);
                let len = usize::from(c.u8() % 19); // never 20, 33, or 43!
                let d = vec![0x33; len];
                (u_r2::Receiver::Unknown { typecode: tc, data: d.clone() }, tc, d)
            }
            7 => {
                // Opaque known typecode (0x00..=0x04) with VALID length (#848!)
                let tc = u32::from(c.u8() % 5);
                let len = match tc {
                    0 | 1 => 20,
                    2 | 3 => 43,
                    _ => 33,
                };
                let d = vec![0x44; len];
                (u_r2::Receiver::Unknown { typecode: tc, data: d.clone() }, tc, d)
            }
            8 => {
                // Opaque metadata typecode in Receiver::Unknown (0xc0..=0xff) -> MUST reject (#848!)
                let tc = u32::from(0xc0u8 + (c.u8() % 0x40));
                let d = vec![0x55; 4];
                (u_r2::Receiver::Unknown { typecode: tc, data: d.clone() }, tc, d)
            }
            9 => {
                // Unknown high typecode above metadata (0x100..=0x200)
                let tc = 0x100 + u32::from(c.u8());
                let d = vec![0x66; 8];
                (u_r2::Receiver::Unknown { typecode: tc, data: d.clone() }, tc, d)
            }
            _ => {
                // Duplicate / boundary typecode > MAX_COMPACT_SIZE
                let tc = 0x0200_0001u32;
                let d = vec![0x77; 4];
                (u_r2::Receiver::Unknown { typecode: tc, data: d.clone() }, tc, d)
            }
        };
        items.push(u_r2::Uitem::Data(rx));
        oracle_items.push((tc, bytes));
    }

    let oracle_slices: Vec<(u32, &[u8])> = oracle_items
        .iter()
        .map(|(tc, b)| (*tc, b.as_slice()))
        .collect();
    let expected_ok = expected_address_items_valid(rev_o, &oracle_slices);
    let res = u_r2::Address::try_from_items(rev, items);

    assert_eq!(
        res.is_ok(),
        expected_ok,
        "common#833/#848 Address::try_from_items mismatch!\n  rev={rev:?} expected_ok={expected_ok} res={res:?}\n  items={oracle_items:?}"
    );

    if let Ok(addr) = res {
        let encoded = addr.encode(&net);
        let (d_net, d_rev, d_addr) = u_r2::Address::decode(&encoded)
            .expect("Encoded valid Address MUST decode back identically");
        assert_eq!((d_net, d_rev, d_addr), (net, rev, addr.clone()));

        let upper = encoded.to_uppercase();
        if rev == u_r2::Revision::R2 {
            // BIP 350: R2 MUST accept all-uppercase!
            let (u_net, u_rev, u_addr) = u_r2::Address::decode(&upper)
                .expect("BIP 350: R2 Address MUST accept all-uppercase!");
            assert_eq!((u_net, u_rev, u_addr), (net, rev, addr.clone()));

            // Mixed case MUST be rejected!
            let mut mixed = encoded.clone().into_bytes();
            mixed[0] = mixed[0].to_ascii_uppercase();
            if let Ok(mixed_str) = String::from_utf8(mixed) {
                if mixed_str != encoded && mixed_str != upper {
                    assert!(
                        u_r2::Address::decode(&mixed_str).is_err(),
                        "Mixed-case R2 string MUST be rejected"
                    );
                }
            }

            // BIP 350: non-zero padding bits & extra 5-bit zero group MUST be rejected!
            for extra in [false, true] {
                if let Some(bad_pad) = corrupt_r2_padding(&encoded, extra) {
                    let pad_res = u_r2::Address::decode(&bad_pad);
                    assert!(
                        matches!(pad_res, Err(u_r2::ParseError::InvalidEncoding(_))),
                        "BIP 350 VIOLATION: R2 accepted invalid padding (extra={extra}): {pad_res:?}"
                    );
                    LANE_C1_BIP350.fetch_add(1, Ordering::Relaxed);
                }
            }

            // Verify ZcashAddress string parse & pq_lookup::parse parity on R2 PQ addresses!
            let parsed_zaddr: R2ZcashAddress = encoded
                .parse()
                .expect("Valid encoded R2 unified address must parse as ZcashAddress");
            assert_eq!(parsed_zaddr.encode(), encoded);
            let upper_zaddr: R2ZcashAddress = upper
                .parse()
                .expect("Uppercase R2 unified address must parse as ZcashAddress");
            assert_eq!(upper_zaddr.encode(), encoded);
            let has_pq = oracle_items.iter().any(|(tc, _)| *tc == 0x04);
            if has_pq {
                // pq_lookup::parse accepts single-receiver PQ-only R2 UAs and returns
                // NotSinglePqReceiver when companion receivers are present; lowercase == uppercase.
                let lookup_low = u_r2::pq_lookup::parse(&encoded, net);
                let lookup_up = u_r2::pq_lookup::parse(&upper, net);
                assert_eq!(lookup_low, lookup_up, "pq_lookup::parse uppercase parity failed");
                if oracle_items.len() == 1 {
                    assert!(
                        lookup_low.is_ok(),
                        "pq_lookup::parse failed on single-receiver R2 PQ UA: {lookup_low:?}"
                    );
                } else {
                    assert!(
                        lookup_low.is_err(),
                        "pq_lookup::parse must reject multi-receiver R2 PQ UA"
                    );
                }
            }
        } else {
            // R0 MUST reject all-uppercase!
            assert!(
                u_r2::Address::decode(&upper).is_err(),
                "R0 Address MUST reject all-uppercase!"
            );
        }
    }

    // UFVK 0x04 ban at BOTH R0 and R2 (#833)
    {
        LANE_C1_UFVK_BAN.fetch_add(1, Ordering::Relaxed);
        let pq_len = if (c.u8() & 1) == 0 { 33 } else { 66 };
        let pq_item = u_r2::Uitem::Data(u_r2::Fvk::Unknown {
            typecode: 0x04,
            data: vec![0xaa; pq_len],
        });
        let mut fvk_items = vec![pq_item];
        if (c.u8() & 1) != 0 {
            fvk_items.push(u_r2::Uitem::Data(u_r2::Fvk::Orchard([0x11; 96])));
        }
        let fvk_res = u_r2::Ufvk::try_from_items(rev, fvk_items);
        if rev == u_r2::Revision::R0 {
            assert!(
                matches!(
                    fvk_res,
                    Err(u_r2::ParseError::NotDefinedInRevision { .. })
                        | Err(u_r2::ParseError::PqItemInFullViewingKey)
                ),
                "UFVK with 0x04 MUST be rejected at R0, got {fvk_res:?}"
            );
        } else {
            assert!(
                matches!(fvk_res, Err(u_r2::ParseError::PqItemInFullViewingKey)),
                "UFVK with 0x04 MUST fail with PqItemInFullViewingKey at R2, got {fvk_res:?}"
            );
        }
    }

    // Opaque known-typecode roundtrip check on Ufvk / Uivk (testing if #848 missed viewing keys!).
    if (c.u8() & 3) == 0 {
        let bad_tc = match c.u8() % 5 {
            0 => 0x00,
            1 => 0x01,
            2 => 0x02,
            3 => 0x03,
            _ => 0xe0,
        };
        let bad_data = vec![0x22; 5]; // invalid length for 0x00..=0x03 and metadata for 0xe0
        let fvk_items = vec![
            u_r2::Uitem::Data(u_r2::Fvk::Unknown {
                typecode: bad_tc,
                data: bad_data.clone(),
            }),
            u_r2::Uitem::Data(u_r2::Fvk::Unknown {
                typecode: 0x05,
                data: vec![0x99; 32],
            }),
        ];
        if let Ok(ufvk) = u_r2::Ufvk::try_from_items(u_r2::Revision::R2, fvk_items) {
            let enc = ufvk.encode(&net);
            let dec = u_r2::Ufvk::decode(&enc);
            if dec.is_err() {
                if defer_known() {
                    LANE_C1_VK_OPAQUE_DEFER.fetch_add(1, Ordering::Relaxed);
                } else {
                    panic!(
                        "DEFECT-COMMON-848-VK: Ufvk::try_from_items accepted opaque known/metadata \
                         typecode {bad_tc:#x} with malformed payload ({}B), produced un-decodable \
                         bech32m string: decode err = {dec:?}",
                        bad_data.len()
                    );
                }
            }
        }
    }
}

fuzz_target!(|data: &[u8]| {
    ensure_stats();
    EXECS.fetch_add(1, Ordering::Relaxed);
    if data.is_empty() {
        return;
    }
    let lane = data[0] % 4;
    if trace_on() {
        eprintln!("[script_pairs_r2] lane={lane} len={}", data.len());
    }
    let mut c = Cursor::new(&data[1..]);
    match lane {
        2 => run_lane_c1_r2_ua_and_ufvk(&mut c),
        // Lanes A, B and C2 are retired on main; see `retired_lanes`.
        _ => {}
    }
});


// Lanes A (closed PQ script body, common#830), B (height-gated raw PQ pairs,
// common#831 + zakura#2938) and C2 (UIVK PqReceivers, common#834 on #816) fuzz pre-merge
// APIs that main replaced (PQ copy-opcode rules #855-#859, typed PqLock parameters, the
// #878 UIVK item rules). Their oracles would need a rewrite, so they are compiled out for
// the 2026-12-10 replay on main; only Lane C1 (R2 UA/UFVK, FF-COMMON-07) runs.
#[cfg(any())]
mod retired_lanes {
use super::*;
// Lane A: common#830 (aff3fcb0a)
use zcash_script::{
    interpreter as zs_interp,
    pq::{
        CheckBudget, Error as PqScriptError, MAX_COPY_BYTES, SignatureChecker as PqSigChecker,
        SpendingInput, eval_script, signature_check_count,
    },
    script as zs_script,
};

// Lane B: common#831 (9241a4c2c) + zakura#2938 (507d69a07d)
use zakura_chain::{
    amount::{Amount, NegativeAllowed, NonNegative},
    block,
    parameters::{Network, NetworkUpgrade, testnet},
    serialization::{ZcashDeserialize, ZcashSerialize},
    transaction::{
        Hash as ZakuraTxHash, LockTime, Transaction as ZakuraTx,
        v7::{V7Fields, ValueDeltas},
    },
    transparent::{self as zt, PqInput, PqLock, PqOutput},
};
use zakura_consensus::transaction::check as zcheck;
use zcash_primitives::transaction::{
    Transaction as CommonTx,
    pq::{
        PqPairError,
        pczt::{Input as PcztPqInput, Output as PcztPqOutput, ParseError as PcztParseError},
    },
    v7::{PqTxOut, pq_parameters, pq_parameters_at},
};
use zcash_protocol::{
    consensus::{BlockHeight, BranchId, NetworkUpgrade as CommonNu, Parameters as CommonParams},
    value::Zatoshis,
};

// Lane C2: common#834 stacked on #816 (69d648d30, zakura-address 7.0.0-alpha.1)
use zcash_address::unified::{self as u_uivk, Encoding as _};
use zcash_protocol::consensus::NetworkType as UivkNetType;

// ============================================================================
// LANE A: common#830 (closed PQ script body language + 520B OP_DUP cap)
// ============================================================================

struct DeterministicChecker {
    lock_limit: i64,
    accept_tag: u8,
    max_checks: usize,
    nonempty_calls: AtomicUsize,
}

impl DeterministicChecker {
    fn new(lock_limit: i64, accept_tag: u8, max_checks: usize) -> Self {
        Self {
            lock_limit,
            accept_tag,
            max_checks,
            nonempty_calls: AtomicUsize::new(0),
        }
    }

    fn eval_sig(&self, sig: &[u8], pk: &[u8]) -> Result<bool, ()> {
        if pk.is_empty() {
            // Malformed empty key aborts even for empty declined signature!
            return Err(());
        }
        if sig.is_empty() {
            return Ok(false);
        }
        assert_eq!(
            sig.last(),
            Some(&0x01),
            "PQ evaluator called check_signature with non-SIGHASH_ALL byte!"
        );
        let calls = self.nonempty_calls.fetch_add(1, Ordering::Relaxed) + 1;
        assert!(
            calls <= self.max_checks,
            "PQ evaluator exceeded CheckBudget: calls={calls} > max={}",
            self.max_checks
        );
        // Deterministic validity predicate matching both real crate and oracle.
        Ok(sig[0] == (pk[0] ^ self.accept_tag))
    }
}

impl PqSigChecker for DeterministicChecker {
    fn check_signature(
        &self,
        signature: &[u8],
        public_key: &[u8],
        _script_code: &zs_script::Code,
    ) -> Result<bool, zs_interp::Error> {
        self.eval_sig(signature, public_key)
            .map_err(|()| zs_interp::Error::PubKeyType)
    }

    fn check_lock_time(&self, lock_time: i64) -> bool {
        lock_time >= 0 && lock_time <= self.lock_limit
    }
}

impl OracleChecker for DeterministicChecker {
    fn check_signature(&self, sig: &[u8], pubkey: &[u8], _body: &[u8]) -> Result<bool, ()> {
        self.eval_sig(sig, pubkey)
    }

    fn check_lock_time(&self, lock_time: i64) -> bool {
        lock_time >= 0 && lock_time <= self.lock_limit
    }
}

fn diff_eval_pq_script(
    args: &[u8],
    body: &[u8],
    budget_checks: usize,
    lock_limit: i64,
    accept_tag: u8,
) -> (Result<bool, PqScriptError>, Result<bool, premerge_ref_oracles::closed_script::OracleError>) {
    let budget = CheckBudget::new(budget_checks, NonZeroUsize::MIN);
    let c_real = DeterministicChecker::new(lock_limit, accept_tag, budget.max_checks());
    let c_ref = DeterministicChecker::new(lock_limit, accept_tag, budget.max_checks());

    let res_real = eval_script(args, &zs_script::Code(body.to_vec()), &c_real, budget);
    let res_ref = eval_closed_pq_script(args, body, &c_ref, budget.max_checks());

    match (&res_real, &res_ref) {
        (Ok(a), Ok(b)) => assert_eq!(
            a, b,
            "common#830 eval_script bool mismatch: real={a} oracle={b} args={args:02x?} body={body:02x?}"
        ),
        (Err(_), Err(_)) => {}
        _ => panic!(
            "common#830 eval_script parity mismatch!\n  real={res_real:?}\n  oracle={res_ref:?}\n  args={args:02x?}\n  body={body:02x?}"
        ),
    }

    // Verify undefined opcode error accuracy whenever oracle says UndefinedOpcode(b).
    if let Err(premerge_ref_oracles::closed_script::OracleError::UndefinedOpcode(b)) = res_ref {
        assert!(
            matches!(res_real, Err(PqScriptError::UndefinedOpcode(rb)) if rb == b),
            "Expected UndefinedOpcode({b:#04x}), got {res_real:?} for body={body:02x?}"
        );
        LANE_A_UNDEF_CAUGHT.fetch_add(1, Ordering::Relaxed);
    }

    (res_real, res_ref)
}

fn run_lane_a_closed_script(c: &mut Cursor<'_>) {
    let sub = c.u8() % 4;
    let lock_limit = i64::from(c.u32());
    let accept_tag = c.u8();

    match sub {
        0 => {
            // A0: Raw SpendingInput::scan + eval_script parity
            LANE_A_RAW.fetch_add(1, Ordering::Relaxed);
            let raw = c.rest();
            let scan_real = SpendingInput::scan(raw);
            let scan_ref = scan_spending_input(raw);
            match (scan_real, scan_ref) {
                (Ok(s_real), Ok((args_ref, body_ref))) => {
                    assert_eq!(s_real.arguments(), args_ref, "SpendingInput::arguments mismatch");
                    assert_eq!(s_real.body(), body_ref.as_slice(), "SpendingInput::body mismatch");
                    assert_eq!(s_real.input_bytes(), raw.len());
                    let budget_n = raw.len() / 16; // allow checks proportional to size
                    let _ = diff_eval_pq_script(
                        s_real.arguments(),
                        s_real.body(),
                        budget_n,
                        lock_limit,
                        accept_tag,
                    );
                }
                (Err(_), Err(_)) => {}
                (r, o) => panic!(
                    "SpendingInput::scan parity mismatch: real={:?} oracle={:?} raw={raw:02x?}",
                    r.err(),
                    o.err()
                ),
            }
        }
        1 => {
            // A1: Structured closed-table opcode sweep (executed & skipped branches, double ELSE,
            // non-minimal skipped push, and 201-op limit).
            LANE_A_STRUCT.fetch_add(1, Ordering::Relaxed);
            let mode = c.u8() % 5;
            let op = c.u8(); // full 0x00..=0xff coverage!
            let cond_exec = (c.u8() & 1) != 0;
            let use_notif = (c.u8() & 2) != 0;
            let mut body = Vec::new();
            let mut args = Vec::new();

            match mode {
                0 => {
                    // Test opcode `op` inside skipped OR executed branch!
                    let cond_push = if cond_exec ^ use_notif { 0x51 } else { 0x00 };
                    body.push(cond_push);
                    body.push(if use_notif { 0x64 } else { 0x63 }); // OP_NOTIF / OP_IF
                    body.push(op);
                    if matches!(op, 0x01..=0x4b) {
                        for _ in 0..op {
                            body.push(0x42);
                        }
                    } else if op == 0x4c {
                        body.push(76);
                        body.extend(std::iter::repeat_n(0x42, 76));
                    } else if op == 0x4d {
                        body.extend_from_slice(&256u16.to_le_bytes());
                        body.extend(std::iter::repeat_n(0x42, 256));
                    }
                    body.push(0x67); // OP_ELSE
                    body.push(0x51); // OP_1
                    body.push(0x68); // OP_ENDIF
                }
                1 => {
                    // Double OP_ELSE inside OP_IF (MUST be rejected!).
                    body.extend_from_slice(&[0x51, 0x63, 0x51, 0x67, 0x00, 0x67, 0x51, 0x68]);
                }
                2 => {
                    // Non-minimal push inside a SKIPPED branch (MUST be rejected!).
                    body.extend_from_slice(&[0x00, 0x63]); // OP_0 OP_IF (skipped!)
                    match op % 4 {
                        0 => body.extend_from_slice(&[0x01, 0x01]), // non-minimal OP_1
                        1 => body.extend_from_slice(&[0x01, 0x81]), // non-minimal OP_1NEGATE
                        2 => body.extend_from_slice(&[0x4c, 0x01, 0x42]), // non-minimal PUSHDATA1
                        _ => body.extend_from_slice(&[0x4d, 0x02, 0x00, 0x42, 0x43]), // non-minimal PUSHDATA2
                    }
                    body.extend_from_slice(&[0x67, 0x51, 0x68]); // OP_ELSE OP_1 OP_ENDIF
                }
                3 => {
                    // 201 vs 202 operations boundary (in skipped branch or executed).
                    let n_ops = 199 + usize::from(op % 5); // 199..=203
                    body.push(0x00); // OP_0
                    body.push(0x63); // OP_IF (op #1)
                    // Fill n_ops - 3 OP_DROP (0x75) inside skipped branch!
                    for _ in 0..n_ops.saturating_sub(3) {
                        body.push(0x75);
                    }
                    body.push(0x67); // OP_ELSE
                    body.push(0x51); // OP_1
                    body.push(0x68); // OP_ENDIF
                }
                _ => {
                    // Random defined-opcode program + pushed arguments to exercise all 15 shared ops.
                    const DEFINED_OPS: &[u8] = &[
                        0x00, 0x4f, 0x51, 0x52, 0x53, 0x63, 0x64, 0x67, 0x68, 0x69, 0x75, 0x76,
                        0x7c, 0x82, 0x87, 0x88, 0x91, 0x92, 0x93, 0x9a, 0x9b, 0x9c, 0x9d, 0xa8,
                        0xb1, 0xba, 0xbb, 0xbc,
                    ];
                    let n_args = usize::from(c.u8() % 5);
                    for _ in 0..n_args {
                        let v = c.vec(16);
                        args.extend_from_slice(&minimal_push(&v));
                    }
                    let n_instr = usize::from(c.u8() % 24);
                    for _ in 0..n_instr {
                        let choice = DEFINED_OPS[usize::from(c.u8()) % DEFINED_OPS.len()];
                        body.push(choice);
                    }
                }
            }

            let (r_real, _) = diff_eval_pq_script(&args, &body, 10, lock_limit, accept_tag);
            if mode == 0 && !is_defined_body_opcode(op) {
                assert!(
                    matches!(r_real, Err(PqScriptError::UndefinedOpcode(b)) if b == op),
                    "Undefined opcode {op:#04x} was NOT rejected with UndefinedOpcode!"
                );
            }
            if mode == 1 || mode == 2 {
                assert!(r_real.is_err(), "Double ELSE / non-minimal skipped push MUST fail!");
            }
        }
        2 => {
            // A2: OP_DUP 520B boundary, MINIMALIF, and exact [0x01] final stack.
            LANE_A_DUP520.fetch_add(1, Ordering::Relaxed);
            const BOUNDARY_LENS: &[usize] = &[
                0,
                1,
                2,
                519,
                ORACLE_MAX_COPY,
                ORACLE_MAX_COPY + 1,
                ORACLE_MAX_COPY + 2,
                1024,
                ORACLE_MAX_ARG,
                ORACLE_MAX_ARG + 1,
            ];
            let sub_case = c.u8() % 3;
            match sub_case {
                0 => {
                    let len = BOUNDARY_LENS[usize::from(c.u8()) % BOUNDARY_LENS.len()];
                    let skipped = (c.u8() & 1) != 0;
                    let fill = c.u8();
                    let payload = vec![fill; len];
                    let args = minimal_push(&payload);
                    let body = if skipped {
                        // OP_0 OP_IF OP_DUP OP_ENDIF OP_DROP OP_1
                        vec![0x00, 0x63, 0x76, 0x68, 0x75, 0x51]
                    } else {
                        // OP_DUP OP_EQUAL (returns [0x01] iff DUP succeeds!)
                        vec![0x76, 0x87]
                    };
                    let (r_real, _) = diff_eval_pq_script(&args, &body, 0, lock_limit, accept_tag);
                    if !skipped && len == MAX_COPY_BYTES {
                        assert_eq!(r_real, Ok(true), "OP_DUP of exact 520B item MUST succeed");
                    } else if !skipped && len == MAX_COPY_BYTES + 1 {
                        assert!(
                            matches!(
                                r_real,
                                Err(PqScriptError::Script(zs_script::Error::Interpreter(
                                    _,
                                    zs_interp::Error::PqCopySize
                                )))
                            ),
                            "OP_DUP of 521B item MUST fail with PqCopySize, got {r_real:?}"
                        );
                    } else if skipped && len <= ORACLE_MAX_ARG {
                        assert_eq!(r_real, Ok(true), "Skipped OP_DUP of {len}B arg MUST succeed");
                    }
                }
                1 => {
                    // MINIMALIF test with arbitrary argument bytes
                    let arg = match c.u8() % 6 {
                        0 => vec![],
                        1 => vec![0x01],
                        2 => vec![0x00],
                        3 => vec![0x02],
                        4 => vec![0x80],
                        _ => c.vec(4),
                    };
                    let use_notif = (c.u8() & 1) != 0;
                    let args = minimal_push(&arg);
                    let body = vec![if use_notif { 0x64 } else { 0x63 }, 0x51, 0x67, 0x51, 0x68];
                    let (r_real, _) = diff_eval_pq_script(&args, &body, 0, lock_limit, accept_tag);
                    if matches!(arg.as_slice(), [] | [0x01]) {
                        assert_eq!(r_real, Ok(true));
                    } else {
                        assert!(
                            matches!(
                                r_real,
                                Err(PqScriptError::Script(zs_script::Error::Interpreter(
                                    _,
                                    zs_interp::Error::PqMinimalIf
                                )))
                            ),
                            "Non-minimal IF arg {arg:02x?} MUST fail with PqMinimalIf, got {r_real:?}"
                        );
                    }
                }
                _ => {
                    // Final stack exact [0x01] vs other truthy values / CleanStack
                    let item = match c.u8() % 5 {
                        0 => vec![0x01],
                        1 => vec![0x02],
                        2 => vec![0x00],
                        3 => vec![],
                        _ => vec![0x01, 0x00],
                    };
                    let extra = (c.u8() & 1) != 0;
                    let mut args = minimal_push(&item);
                    if extra {
                        args.extend_from_slice(&minimal_push(&[0x01]));
                    }
                    let body = vec![]; // empty body leaves input stack directly
                    let (r_real, _) = diff_eval_pq_script(&args, &body, 0, lock_limit, accept_tag);
                    if extra {
                        assert!(r_real.is_err(), "2-item final stack MUST fail CleanStack");
                    } else if item == [0x01] {
                        assert_eq!(r_real, Ok(true));
                    } else {
                        assert_eq!(r_real, Ok(false));
                    }
                }
            }
        }
        _ => {
            // A3: OP_CHECKPQSIG / OP_CHECKPQSIGVERIFY / OP_CHECKPQSIGADD + CheckBudget + CLTV 5B
            LANE_A_PQCHECKS.fetch_add(1, Ordering::Relaxed);
            let n_slots = usize::from(c.u8() % 5) + 1;
            let threshold = usize::from(c.u8() % (n_slots as u8 + 1));
            let budget_checks = usize::from(c.u8() % 23);
            let mut args = Vec::new();
            let mut body = Vec::new();

            // Optional CLTV prelude (testing 4B, 5B, 6B, negative operands!)
            if (c.u8() & 1) != 0 {
                let lt_bytes = match c.u8() % 5 {
                    0 => vec![0xff, 0xff, 0xff, 0xff, 0x00], // u32::MAX (5B positive, valid!)
                    1 => vec![0x81],                         // -1 (negative, MUST fail)
                    2 => vec![0x01, 0x02, 0x03, 0x04, 0x05, 0x00], // 6B (MUST fail)
                    3 => vec![0x00],                         // non-minimal zero (MUST fail)
                    _ => c.vec(6),
                };
                body.extend_from_slice(&minimal_push(&lt_bytes));
                body.push(0xb1); // OP_CHECKLOCKTIMEVERIFY
                body.push(0x75); // OP_DROP
            }

            let mut expected_sig_ops = 0u32;
            let use_sigadd = (c.u8() & 1) != 0;
            if use_sigadd {
                // k-of-n threshold using OP_CHECKPQSIG + OP_CHECKPQSIGADD
                for slot in 0..n_slots {
                    let pk_byte = c.u8();
                    let pk = vec![pk_byte, 0xaa, 0xbb];
                    let sig_mode = c.u8() % 4;
                    let sig = match sig_mode {
                        0 => vec![], // declined
                        1 => vec![pk_byte ^ accept_tag, 0x01], // valid SIGHASH_ALL
                        2 => vec![pk_byte ^ accept_tag, c.u8()], // fuzzed hash type
                        _ => vec![(pk_byte ^ accept_tag).wrapping_add(1), 0x01], // invalid sig -> PqNullFail
                    };
                    args.extend_from_slice(&minimal_push(&sig));
                    if slot == 0 {
                        body.extend_from_slice(&minimal_push(&pk));
                        body.push(0xba); // OP_CHECKPQSIG
                    } else {
                        body.extend_from_slice(&minimal_push(&pk));
                        body.push(0xbc); // OP_CHECKPQSIGADD
                    }
                    expected_sig_ops += 1;
                }
                // Reverse args so bottom-of-stack slot 0 is checked last? No, stack pops top first,
                // both real and oracle see identical args & body!
                let thr_byte = [threshold as u8];
                let thr_slice: &[u8] = if threshold == 0 { &[] } else { &thr_byte };
                body.extend_from_slice(&minimal_push(thr_slice));
                body.push(0x9c); // OP_NUMEQUAL
            } else {
                let pk_byte = c.u8();
                let pk = if (c.u8() & 7) == 0 {
                    vec![] // malformed key test
                } else {
                    vec![pk_byte, 0x11]
                };
                let sig = match c.u8() % 4 {
                    0 => vec![],
                    1 => vec![pk_byte ^ accept_tag, 0x01],
                    2 => vec![pk_byte ^ accept_tag, 0x02], // SIGHASH_NONE -> MUST fail!
                    _ => vec![pk_byte ^ accept_tag ^ 0xff, 0x01],
                };
                args.extend_from_slice(&minimal_push(&sig));
                body.extend_from_slice(&minimal_push(&pk));
                body.push(0xbb); // OP_CHECKPQSIGVERIFY
                body.push(0x51); // OP_1
                expected_sig_ops += 1;
            }

            assert_eq!(
                signature_check_count(&zs_script::Code(body.clone())),
                expected_sig_ops,
                "signature_check_count mismatch"
            );
            let _ = diff_eval_pq_script(&args, &body, budget_checks, lock_limit, accept_tag);
        }
    }
}

// ============================================================================
// LANE B: common#831 (9241a4c2c) + zakura#2938 (507d69a07d)
// Height-gated raw PQ (format, scheme) pairs across all 65,536 pairs
// ============================================================================

static REGTEST_NU8_100: OnceLock<Network> = OnceLock::new();
fn regtest_nu8_100() -> &'static Network {
    REGTEST_NU8_100.get_or_init(|| {
        Network::new_regtest(testnet::RegtestParameters {
            activation_heights: testnet::ConfiguredActivationHeights {
                before_overwinter: Some(1),
                overwinter: Some(1),
                sapling: Some(1),
                blossom: Some(1),
                heartwood: Some(1),
                canopy: Some(1),
                nu5: Some(1),
                nu6: Some(1),
                nu6_1: Some(1),
                nu6_2: Some(1),
                nu6_3: Some(1),
                nu7: Some(1),
                nu8: Some(100),
            },
            ..Default::default()
        })
    })
}

fn pick_pair(c: &mut Cursor<'_>) -> (u8, u8) {
    match c.u8() % 8 {
        0 => (0, 1),       // defined Bonsai
        1 => (0, 0),       // boundary scheme 0
        2 => (0, 2),       // boundary scheme 2
        3 => (1, 1),       // boundary format 1
        4 => (0xff, 0xff), // max boundary
        _ => (c.u8(), c.u8()),
    }
}

fn run_lane_b_raw_pairs(c: &mut Cursor<'_>) {
    LANE_B_CASES.fetch_add(1, Ordering::Relaxed);

    let net_sel = c.u8() % 3;
    let z_net: Network = match net_sel {
        0 => Network::Mainnet,
        1 => Network::new_default_testnet(),
        _ => regtest_nu8_100().clone(),
    };
    let nu8_act = NetworkUpgrade::Nu8.activation_height(&z_net);

    // Choose height hitting critical boundaries: 0, NU8-1, NU8, NU8+1, u32::MAX/2, or arbitrary.
    let height_u32: u32 = match c.u8() % 7 {
        0 => 0,
        1 => nu8_act.map_or(1_000_000, |h| h.0.saturating_sub(1)),
        2 => nu8_act.map_or(u32::MAX / 2, |h| h.0),
        3 => nu8_act.map_or(u32::MAX / 2, |h| h.0.saturating_add(1)),
        4 => u32::MAX / 2,
        5 => block::Height::MAX_AS_U32,
        _ => c.u32() % (block::Height::MAX_AS_U32 + 1),
    };
    let z_height = block::Height(height_u32);
    let c_height = BlockHeight::from_u32(height_u32);
    let nu8_active = z_net.is_nu_active(CommonNu::Nu8, c_height);
    assert_eq!(
        nu8_active,
        nu8_act.is_some_and(|act| z_height >= act),
        "Common vs Zakura NU8 activation height mismatch on {z_net:?} at {height_u32}"
    );

    let n_out = usize::from(c.u8() % 3) + 1;
    let n_in = usize::from(c.u8() % 3);

    let mut pq_outputs = Vec::with_capacity(n_out);
    let mut out_pairs = Vec::with_capacity(n_out);
    let mut out_sum: i64 = 0;

    for _ in 0..n_out {
        let (fmt, sch) = pick_pair(c);
        let val = (c.u64() % 1_000_000) + 1;
        let comm = c.bytes::<32>();
        let lock = PqLock {
            format: fmt,
            scheme: sch,
            commitment: comm,
        };

        // 1. PqLock lookup_key roundtrip & parameters() parity
        let lk = lock.lookup_key();
        let rt_lock = PqLock::from_lookup_key(&lk);
        assert_eq!(rt_lock, lock, "PqLock::from_lookup_key roundtrip failed for ({fmt},{sch})");
        assert_eq!(
            lock.parameters().is_some(),
            fmt == 0 && sch == 1,
            "PqLock::parameters() mismatch for ({fmt},{sch})"
        );
        assert_eq!(
            pq_parameters(fmt, sch).is_some(),
            fmt == 0 && sch == 1,
            "Common pq_parameters({fmt},{sch}) mismatch"
        );
        assert_eq!(
            pq_parameters_at(&z_net, c_height, fmt, sch).is_some(),
            expected_pq_pair_defined_at(fmt, sch, nu8_active),
            "Common pq_parameters_at({fmt},{sch}, h={height_u32}) mismatch"
        );

        // 2. PCZT Output::parse & Input::parse refusal of all undefined pairs
        let body_bytes = vec![0x51];
        let body_comm: [u8; 32] = Sha256::digest(&body_bytes).into();
        let pczt_out = PcztPqOutput::parse(val, fmt, sch, comm, None, BTreeMap::new());
        let pczt_in = PcztPqInput::parse(
            [0x55; 32],
            0,
            None,
            val,
            fmt,
            sch,
            body_comm,
            body_bytes,
            None,
            None,
            None,
            BTreeMap::new(),
        );
        if fmt == 0 && sch == 1 {
            assert!(pczt_out.is_ok(), "PCZT Output::parse must accept (0,1)");
            assert!(pczt_in.is_ok(), "PCZT Input::parse must accept (0,1)");
        } else {
            assert_eq!(
                pczt_out,
                Err(PcztParseError::UnknownFormat {
                    format: fmt,
                    scheme: sch
                }),
                "PCZT Output::parse must refuse undefined pair ({fmt},{sch})"
            );
            assert_eq!(
                pczt_in,
                Err(PcztParseError::UnknownFormat {
                    format: fmt,
                    scheme: sch
                }),
                "PCZT Input::parse must refuse undefined pair ({fmt},{sch})"
            );
        }

        out_sum += val as i64;
        out_pairs.push((fmt, sch));
        pq_outputs.push(PqOutput {
            value: Amount::<NonNegative>::try_from(val).expect("val"),
            lock,
        });
    }

    let mut pq_inputs = Vec::with_capacity(n_in);
    let mut spent_z = Vec::with_capacity(n_in);
    let mut spent_c = Vec::with_capacity(n_in);
    let mut in_pairs = Vec::with_capacity(n_in);
    let mut in_sum: i64 = 0;

    for idx in 0..n_in {
        let (fmt, sch) = pick_pair(c);
        let val = (c.u64() % 1_000_000) + 1;
        let comm = c.bytes::<32>();
        in_sum += val as i64;
        in_pairs.push((fmt, sch));
        pq_inputs.push(PqInput {
            outpoint: zt::OutPoint {
                hash: ZakuraTxHash(c.bytes::<32>()),
                index: idx as u32,
            },
            sequence: u32::MAX,
            unlock_script: zt::Script::new(&[0x51]),
        });
        spent_z.push(PqOutput {
            value: Amount::<NonNegative>::try_from(val).expect("val"),
            lock: PqLock {
                format: fmt,
                scheme: sch,
                commitment: comm,
            },
        });
        spent_c.push(PqTxOut::from_parts(
            Zatoshis::from_u64(val).expect("zats"),
            fmt,
            sch,
            comm,
        ));
    }

    let z_tx = ZakuraTx::V7 {
        network_upgrade: NetworkUpgrade::Nu8,
        lock_time: LockTime::Height(block::Height(0)),
        expiry_height: block::Height(100_000),
        inputs: vec![],
        outputs: vec![],
        sapling_shielded_data: None,
        orchard_shielded_data: None,
        ironwood_shielded_data: None,
        v7_fields: Box::new(V7Fields {
            value_deltas: ValueDeltas {
                transparent: Amount::<NegativeAllowed>::try_from(in_sum - out_sum).expect("delta"),
                coinbase: Amount::zero(),
                fee: Amount::zero(),
                nsm: Amount::zero(),
            },
            coinbase: None,
            pq_inputs,
            pq_outputs,
        }),
    };

    // 3. Wire decode/re-encode/txid/auth_digest parity for ANY of 65,536 raw (format, scheme) pairs!
    let z_bytes = z_tx
        .zcash_serialize_to_vec()
        .expect("Zakura serialize any raw pair");
    let z_rt = ZakuraTx::zcash_deserialize(&z_bytes[..])
        .expect("Zakura deserialize any raw pair");
    assert_eq!(z_rt, z_tx, "Zakura raw pair wire roundtrip mismatch");

    let c_tx = CommonTx::read(&z_bytes[..], BranchId::Nu8)
        .expect("Common must decode ANY raw (format, scheme) pair!");
    let mut c_bytes = Vec::with_capacity(z_bytes.len());
    c_tx.write(&mut c_bytes).expect("Common write");
    assert_eq!(z_bytes, c_bytes, "Common vs Zakura wire encoding mismatch for raw pairs");
    assert_eq!(
        z_tx.hash().0,
        *c_tx.txid().as_ref(),
        "Common vs Zakura txid mismatch for raw pairs"
    );
    assert_eq!(
        z_tx.auth_digest().expect("auth").0,
        *c_tx.auth_commitment().as_bytes(),
        "Common vs Zakura auth_digest mismatch for raw pairs"
    );

    // Verify raw (format, scheme) preserved in Common decoded PQ outputs.
    let c_pq_outs = c_tx.pq_parts().expect("pq parts").outputs();
    assert_eq!(c_pq_outs.len(), out_pairs.len());
    for (o, &(fmt, sch)) in c_pq_outs.iter().zip(&out_pairs) {
        assert_eq!((o.format(), o.scheme()), (fmt, sch));
    }

    // 4. Height-gated consensus check parity: Common vs Zakura vs Clean-Room Oracle!
    let exp_out_bad = out_pairs
        .iter()
        .position(|&(f, s)| !expected_pq_pair_defined_at(f, s, nu8_active));
    let exp_in_bad = in_pairs
        .iter()
        .position(|&(f, s)| !expected_pq_pair_defined_at(f, s, nu8_active));

    let c_check = c_tx.check_pq_pairs(&z_net, c_height, &spent_c);
    let z_out_check = zcheck::pq_output_pairs_are_defined(&z_tx, &z_net, z_height);
    let z_in_check = zcheck::spent_pq_coin_pairs_are_defined(&spent_z, &z_net, z_height);

    match (exp_out_bad, z_out_check) {
        (None, Ok(())) => {}
        (
            Some(idx),
            Err(err @ zakura_consensus::error::TransactionError::PqOutputPairUndefined {
                pq_output_index,
            }),
        ) => {
            assert_eq!(pq_output_index, idx);
            assert_eq!(
                err.mempool_misbehavior_score(),
                0,
                "PqOutputPairUndefined MUST have misbehavior_score == 0!"
            );
            LANE_B_UNDEF_ZERO_SCORE.fetch_add(1, Ordering::Relaxed);
        }
        (e, a) => panic!("Zakura pq_output_pairs_are_defined mismatch: expected={e:?} actual={a:?}"),
    }

    match (exp_in_bad, z_in_check) {
        (None, Ok(())) => {}
        (
            Some(idx),
            Err(err @ zakura_consensus::error::TransactionError::PqSpentCoinPairUndefined {
                pq_input_index,
            }),
        ) => {
            assert_eq!(pq_input_index, idx);
            assert_eq!(
                err.mempool_misbehavior_score(),
                0,
                "PqSpentCoinPairUndefined MUST have misbehavior_score == 0!"
            );
            LANE_B_UNDEF_ZERO_SCORE.fetch_add(1, Ordering::Relaxed);
        }
        (e, a) => panic!("Zakura spent_pq_coin_pairs_are_defined mismatch: expected={e:?} actual={a:?}"),
    }

    let expected_common = match (exp_out_bad, exp_in_bad) {
        (Some(i), _) => Err(PqPairError::Output(i)),
        (None, Some(i)) => Err(PqPairError::SpentCoin(i)),
        (None, None) => Ok(()),
    };
    assert_eq!(
        c_check, expected_common,
        "Common check_pq_pairs mismatch vs Zakura/Oracle at h={height_u32} on {z_net:?}"
    );
    if expected_common.is_ok() {
        LANE_B_DEFINED.fetch_add(1, Ordering::Relaxed);
    }
}

fn make_distinct_pq_receivers(seed: u8, count: usize) -> Vec<u_uivk::PqReceiver> {
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let mut raw = [0u8; 33];
        raw[0] = 1; // Bonsai scheme
        raw[1] = seed;
        let idx = (i as u32).to_le_bytes();
        raw[2..6].copy_from_slice(&idx);
        out.push(u_uivk::PqReceiver::from_bytes(raw));
    }
    out
}

fn run_lane_c2_uivk_pq_receivers(c: &mut Cursor<'_>) {
    LANE_C2_UIVK.fetch_add(1, Ordering::Relaxed);
    let sub = c.u8() % 4;
    let seed = c.u8();

    match sub {
        0 => {
            // Arbitrary byte lengths (0, non-multiple of 33, small lists, duplicates)
            let n = usize::from(c.u8() % 16);
            let extra_bytes = usize::from(c.u8() % 3);
            let inject_dup = (c.u8() & 1) != 0 && n >= 2;
            let mut raw = Vec::with_capacity(n * 33 + extra_bytes);
            for i in 0..n {
                let mut entry = [0u8; 33];
                entry[0] = c.u8();
                entry[1] = seed;
                entry[2] = i as u8;
                raw.extend_from_slice(&entry);
            }
            if inject_dup {
                let src = usize::from(c.u8()) % n;
                let mut dst = usize::from(c.u8()) % n;
                if dst == src {
                    dst = (src + 1) % n;
                }
                let copy: [u8; 33] = raw[src * 33..(src + 1) * 33].try_into().unwrap();
                raw[dst * 33..(dst + 1) * 33].copy_from_slice(&copy);
            }
            for _ in 0..extra_bytes {
                raw.push(0xfe);
            }

            let expected = validate_pq_receivers_bytes(&raw);
            let parsed = u_uivk::PqReceivers::from_bytes(&raw);
            assert_eq!(
                parsed.is_some(),
                expected,
                "PqReceivers::from_bytes mismatch vs oracle: len={} dup={inject_dup}",
                raw.len()
            );
            if extra_bytes == 0 {
                let items: Vec<u_uivk::PqReceiver> = raw
                    .chunks_exact(33)
                    .map(|ch| u_uivk::PqReceiver::from_bytes(ch.try_into().unwrap()))
                    .collect();
                let constructed = u_uivk::PqReceivers::new(&items);
                assert_eq!(constructed.is_some(), expected);
                assert_eq!(constructed, parsed);
            }
        }
        1 => {
            // Import update state machine oracle (Unchanged / Extended / Conflict)
            let held_len = usize::from(c.u8() % 16) + 1;
            let imp_len = usize::from(c.u8() % 16) + 1;
            let mode = c.u8() % 4;

            let max_len = held_len.max(imp_len);
            let base = make_distinct_pq_receivers(seed, max_len);
            let held_vec = base[..held_len].to_vec();
            let mut imp_vec = base[..imp_len].to_vec();

            if mode == 3 {
                // Inject a conflict at an arbitrary shared index (including > 0 while index 0 matches!)
                let shared = held_len.min(imp_len);
                let conflict_idx = usize::from(c.u8()) % shared;
                let mut mutated = *imp_vec[conflict_idx].as_bytes();
                mutated[10] ^= 0x01;
                imp_vec[conflict_idx] = u_uivk::PqReceiver::from_bytes(mutated);
            }

            let held_raw: Vec<[u8; 33]> = held_vec.iter().map(|r| *r.as_bytes()).collect();
            let imp_raw: Vec<[u8; 33]> = imp_vec.iter().map(|r| *r.as_bytes()).collect();

            if let (Some(held), Some(imp)) = (
                u_uivk::PqReceivers::new(&held_vec),
                u_uivk::PqReceivers::new(&imp_vec),
            ) {
                let actual = held.import_update(&imp);
                let expected = classify_pq_import(&held_raw, &imp_raw);
                match (actual, expected) {
                    (u_uivk::PqReceiversUpdate::Unchanged, PqImportOutcome::Unchanged) => {
                        assert_eq!(held.is_extended_by(&imp), held.len() == imp.len());
                    }
                    (
                        u_uivk::PqReceiversUpdate::Extended { added: a },
                        PqImportOutcome::Extended { added: b },
                    ) => {
                        assert_eq!(a, b);
                        assert!(held.is_extended_by(&imp));
                    }
                    (
                        u_uivk::PqReceiversUpdate::Conflict { index: a },
                        PqImportOutcome::Conflict { index: b },
                    ) => {
                        assert_eq!(a, b);
                        assert!(!held.is_extended_by(&imp));
                    }
                    (a, e) => panic!("PqReceivers::import_update mismatch: actual={a:?} oracle={e:?}"),
                }
            }
        }
        2 => {
            // UIVK container rules: R0 ban, forbidden companions (0x00/0x01/0x02),
            // allowed companions (Orchard 0x03, unknown 0x05..=0xbf), encode/decode roundtrip.
            let count = usize::from(c.u8() % 8) + 1;
            let pq_list = u_uivk::PqReceivers::new(&make_distinct_pq_receivers(seed, count))
                .expect("valid distinct list");
            let rev = if (c.u8() & 1) == 0 {
                u_uivk::Revision::R0
            } else {
                u_uivk::Revision::R2
            };
            let comp_kind = c.u8() % 5;
            let mut items = vec![u_uivk::Uitem::Data(u_uivk::Ivk::PqTransparent(pq_list))];
            match comp_kind {
                0 => {} // PQ-only
                1 => items.push(u_uivk::Uitem::Data(u_uivk::Ivk::P2pkh([0x11; 65]))),
                2 => items.push(u_uivk::Uitem::Data(u_uivk::Ivk::Sapling([0x22; 64]))),
                3 => items.push(u_uivk::Uitem::Data(u_uivk::Ivk::Orchard([0x33; 64]))),
                _ => {
                    let tc = u32::from(5 + (c.u8() % 0xbb));
                    items.push(u_uivk::Uitem::Data(u_uivk::Ivk::Unknown {
                        typecode: tc,
                        data: vec![0x44; 12],
                    }));
                }
            }

            let res = u_uivk::Uivk::try_from_items(rev, items);
            if rev == u_uivk::Revision::R0 {
                assert!(
                    matches!(res, Err(u_uivk::ParseError::NotDefinedInRevision { .. })),
                    "R0 UIVK with PQ MUST fail with NotDefinedInRevision, got {res:?}"
                );
            } else if matches!(comp_kind, 1 | 2) {
                assert!(
                    matches!(res, Err(u_uivk::ParseError::InvalidPqCompanion(_))),
                    "R2 UIVK with PQ + forbidden companion MUST fail InvalidPqCompanion, got {res:?}"
                );
            } else {
                let uivk = res.expect("R2 UIVK with PQ + valid/no companion MUST succeed");
                let enc = uivk.encode(&UivkNetType::Main);
                let (net, d_rev, d_uivk) =
                    u_uivk::Uivk::decode(&enc).expect("Valid R2 UIVK MUST roundtrip");
                assert_eq!((net, d_rev, d_uivk), (UivkNetType::Main, rev, uivk));
            }
        }
        _ => {
            // Exact 65,536 / 65,537 cap check (fast: only triggered occasionally to keep exec/s high).
            if (c.u8() & 0x1f) == 0 {
                LANE_C2_MAX65536.fetch_add(1, Ordering::Relaxed);
                assert_eq!(u_uivk::PQ_RECEIVERS_MAX, ORACLE_PQ_MAX);
                let over = make_distinct_pq_receivers(seed, ORACLE_PQ_MAX + 1);
                assert!(
                    u_uivk::PqReceivers::new(&over).is_none(),
                    "PqReceivers::new MUST reject 65,537 entries!"
                );
                let exact = &over[..ORACLE_PQ_MAX];
                let ok = u_uivk::PqReceivers::new(exact)
                    .expect("PqReceivers::new MUST accept exact 65,536 distinct entries!");
                assert_eq!(ok.len(), ORACLE_PQ_MAX);
                assert_eq!(
                    u_uivk::PqReceivers::from_bytes(ok.as_bytes()),
                    Some(ok),
                    "PqReceivers::from_bytes roundtrip at 65,536 failed"
                );
            }
        }
    }
}

}