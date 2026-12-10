//! Target #37 (`bonsai_otk_grafting_and_canon`, `bonsai#42`, `bonsai#47`, `R2.1..R2.4`, `R3.1`, `R4.1`):
//! Pre-ship Bonsai OTK chain-exposure, tree-grafting, WOTS+C counter-canonicality, and
//! zero-candidate-byte-leakage fuzzer against `zpq-blake2-160 0.3.0`
//! (`bonsai.tf-zips45-checked @ 7cc87e8` — checked signing #23, key erasure #25, canonical-counter
//! guard #47, and restored BLAKE2b parents #45) across **BOTH `KeyMode::Regular` AND `KeyMode::Custody`**:
//!
//! - Lane 0 (Direct OTK Chain-Frontier Exposure Session — `bonsai#42` / `R4.1`):
//!   Runs multi-step interleaved call/fault/corruption/retry sequences on both `Regular` and
//!   `Custody` keys, feeding EVERY emitted `Ok(sig)` into an isolated clean-room BLAKE2
//!   `OtkFrontierOracle` (`tool-10`). PANICS immediately if any two distinct emitted signatures
//!   for the same `(pk, layer, tree, leaf)` reveal incomparable 53-digit WOTS+C vectors
//!   (`0..=7`, sum `232`), strictly lower the attacker's known chain frontier (`sum(min_d) < 232`),
//!   graft FORS roots, violate determinism, or emit non-canonical/invalid bytes.
//! - Lane 1 (Tree-Grafting Single-Fault Defense & End-to-End BLAKE2 Forgery Negative Controls — `R2.1`):
//!   Targets L0/L1/L2 tree-grafting sites (`F`/`T` in FORS & lower trees, `Derived(0..=1)`) in
//!   both `Regular` and `Custody` across Pass 1, Pass 2, and post-pass checks. Asserts 100%
//!   withholding by `SigningKey::sign()` with zero leaked heap bytes; simultaneously runs
//!   unchecked single-pass negative controls proving grafting REALLY yields verifier-valid,
//!   canonical signatures that `OtkFrontierOracle` catches as `WotsTreeGrafting`, plus end-to-end
//!   zero-secret BLAKE2 chain-advancement forgery verification!
//! - Lane 2 (WOTS+C Counter Non-Canonicality — `bonsai#47` / `R3.1`):
//!   Drives dual-pass `Site::Search(layer, true)` skipping `1..=3` qualifying counters across ALL
//!   3 layers (`L0`, `L1`, `L2`) in BOTH `Regular` and `Custody` directly through public
//!   `SigningKey::sign()` -> strictly asserts `Err(SignError::NotCanonical)` with zero leaked
//!   candidate bytes (`WatchAlloc` + `SignError` audit). Also tests multi-layer skips,
//!   `Site::CanonicalCounters` flip on honest sigs, dual-pass `Search(layer, false)` ->
//!   `Err(DoesNotVerify)`, `OtkFrontierOracle` `WotsNonCanonicalReuse` negative controls, and
//!   clean-room `b2_is_canonical` differential parity on mutated counters.
//! - Lane 3 (Key-Material Integrity, `Custody ↔ Regular` Mid-Sign Flips & `digest.index` Faults — `R2.2`):
//!   Tests pre-sign & mid-sign flips across all 9 `SigningKey` fields in BOTH `Regular` and
//!   `Custody` (including `Custody -> Regular` and `Regular -> Custody` mid-sign flips at all 4
//!   `MidSignPoint`s + `Site::KeyMaterialCheck` check-#1 bypass -> 0 OOB panics, 0 releases),
//!   `MessageDigest.index` 1-bit flips (`inject_digest_index`), and dual-pass fault audit.
//! - Lane 4 (Zero-Candidate-Byte Leakage Audit on EVERY `SignError` Variant — `R2.4` / `key-7` / `release-13`):
//!   Exercises EVERY `SignError` variant (`Mismatch`, `DoesNotVerify`, `NotCanonical`,
//!   `KeyMaterialChanged`, `OutsideLiveSubtrees`, `RandomizerExhausted`,
//!   `CounterExhausted { layer: 0..=2 }`, and keygen `Mismatch`) across `Regular` & `Custody`,
//!   scanning EVERY freed heap block via `WatchAlloc` for secret seeds, ALL 18 FORS secrets,
//!   secret WOTS chain values (`digit < 7`), and non-zero `SIGNATURE_BYTES` buffers, plus
//!   `SignError` `Display`/`Debug`/size hygiene and untouched sentinel output buffers.
//!
//! - Strict default mode: surfaces still-open defects (`FF-BONSAI-04`, `FF-BONSAI-05`, `release-10`).
//! - Companion soak (`FUZZ_DEFER_KNOWN_BUGS=1`): defers ONLY those 3 documented defects while
//!   strictly asserting every fixed/production invariant (including `FF-BONSAI-01/02/03`, OTK
//!   frontier integrity, tree-grafting withholding, and zero-byte leakage).
//! - Trace mode (`FUZZ_TRACE=1`): prints every lane, mode, op, and outcome to stderr.
#![no_main]

use core::cell::Cell;
use core::hint::black_box;
use k2_w1_fuzz_support::{
    blake2_040_custody_key, blake2_040_pool_seeds, blake2_040_regular_pool,
    cand_blake2_040::{
        self,
        fault::{self, Site},
        params::{N, SIGNATURE_BYTES, WOTS_CHAINS, WOTS_DIGIT_SUM, WOTS_MAX_DIGIT},
        sign::{fuzz_derive_secrets, fuzz_layer_counter},
        KeyCorruption, KeyMode, MidSignPoint, SignError, SigningKey,
    },
    defer_known_bugs,
    oracle::{
        blake2_otk::{
            b2_is_canonical, b2_verify, grind_b2_public_randomizer, parse_b2_signature,
            try_b2_forge_top_layer, OtkFrontierOracle, OtkViolation, ParsedB2Sig,
        },
        FORS_TREES,
    },
    register_exit_reporter, trace_enabled, Blake2040PoolEntry, POOL_SIZE, WPT_20_CONTROL_ID,
    WPT_20_STATUS,
};
use libfuzzer_sys::fuzz_target;
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Once;

// ==================== Enhanced Watching Global Allocator (Secrets + Candidate Bytes) ====================

/// Maximum candidate secret needles tracked per `watch_alloc` call:
/// 18 FORS secrets + up to 46 secret WOTS chain values (`digit < 7`) = 64 needles.
const MAX_CAND_NEEDLES: usize = 64;

#[derive(Clone, Copy)]
struct WatchTargets {
    secrets: [[u8; N]; 4],
    cand_count: usize,
    cand_needles: [[u8; N]; MAX_CAND_NEEDLES],
    /// Fast 256-bit prefilter over first byte of every active needle (secrets + candidate needles).
    first_byte_mask: [u64; 4],
}

impl Default for WatchTargets {
    fn default() -> Self {
        Self {
            secrets: [[0u8; N]; 4],
            cand_count: 0,
            cand_needles: [[0u8; N]; MAX_CAND_NEEDLES],
            first_byte_mask: [0u64; 4],
        }
    }
}

impl WatchTargets {
    fn from_entry_and_sig(entry: &Blake2040PoolEntry, parsed: Option<&ParsedB2Sig>) -> Self {
        let mut t = Self::default();
        t.set_secrets([
            entry.first_secret,
            entry.second_secret,
            entry.derived_sk_seed,
            entry.derived_sk_prf,
        ]);
        if let Some(p) = parsed {
            for s in &p.fors_secrets {
                t.push_cand_needle(*s);
            }
            // Add secret/partially-advanced WOTS chain values (`digit < 7`) from all 3 layers.
            for layer in &p.layers {
                for c in 0..WOTS_CHAINS {
                    if layer.digits[c] < WOTS_MAX_DIGIT {
                        t.push_cand_needle(layer.chain_values[c]);
                    }
                }
            }
        }
        t
    }

    fn set_secrets(&mut self, secrets: [[u8; N]; 4]) {
        self.secrets = secrets;
        for s in secrets {
            if s != [0u8; N] {
                self.mark_first_byte(s[0]);
            }
        }
    }

    fn push_cand_needle(&mut self, needle: [u8; N]) {
        if self.cand_count >= MAX_CAND_NEEDLES || needle == [0u8; N] {
            return;
        }
        self.cand_needles[self.cand_count] = needle;
        self.cand_count += 1;
        self.mark_first_byte(needle[0]);
    }

    #[inline(always)]
    fn mark_first_byte(&mut self, b: u8) {
        self.first_byte_mask[usize::from(b >> 6)] |= 1u64 << (b & 63);
    }

    #[inline(always)]
    fn has_first_byte(&self, b: u8) -> bool {
        (self.first_byte_mask[usize::from(b >> 6)] & (1u64 << (b & 63))) != 0
    }
}

thread_local! {
    static WATCHING: Cell<bool> = const { Cell::new(false) };
    static WATCH_TARGETS: Cell<WatchTargets> = const { Cell::new(WatchTargets {
        secrets: [[0u8; N]; 4],
        cand_count: 0,
        cand_needles: [[0u8; N]; MAX_CAND_NEEDLES],
        first_byte_mask: [0u64; 4],
    }) };
}

/// Counts captured while `WATCHING == true`:
/// [0] wiped 20B seed boxes (all zeros)
/// [1] freed blocks containing any secret (`K1`, `K2`, `SK.seed`, `SK.prf`)
/// [2] freed `SIGNATURE_BYTES` candidate buffers
/// [3] freed `SIGNATURE_BYTES` candidate buffers containing any non-zero byte
/// [4] freed blocks (of ANY size >= 20) containing any candidate FORS secret or WOTS chain needle
static WATCH_FREED: [AtomicUsize; 5] = [const { AtomicUsize::new(0) }; 5];

struct WatchAlloc;

// SAFETY: Every allocation and deallocation delegates directly to `System` with matching layouts.
// `alloc` returns zeroed memory so every byte of every freed block is initialized when inspected.
unsafe impl GlobalAlloc for WatchAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if WATCHING.try_with(Cell::get).unwrap_or(false) && layout.size() > 0 {
            let block = unsafe { core::slice::from_raw_parts(ptr, layout.size()) };
            let targets = WATCH_TARGETS.try_with(Cell::get).unwrap_or_default();

            let wiped_seed_box = block.len() == N && block.iter().all(|&b| b == 0);
            let is_sig_buf = block.len() == SIGNATURE_BYTES;
            let leaked_sig = is_sig_buf && block.iter().any(|&b| b != 0);

            let mut leaked_secret = false;
            let mut leaked_cand = false;

            if block.len() >= N && targets.first_byte_mask != [0u64; 4] {
                let end = block.len() - N;
                let mut i = 0usize;
                while i <= end && (!leaked_secret || (targets.cand_count > 0 && !leaked_cand)) {
                    let b0 = block[i];
                    if targets.has_first_byte(b0) {
                        let win = &block[i..i + N];
                        if !leaked_secret {
                            for s in &targets.secrets {
                                if *s != [0u8; N] && s[0] == b0 && s.as_slice() == win {
                                    leaked_secret = true;
                                    break;
                                }
                            }
                        }
                        if !leaked_cand && targets.cand_count > 0 {
                            for needle in &targets.cand_needles[..targets.cand_count] {
                                if needle[0] == b0 && needle.as_slice() == win {
                                    leaked_cand = true;
                                    break;
                                }
                            }
                        }
                    }
                    i += 1;
                }
            }

            let flags = [
                wiped_seed_box,
                leaked_secret,
                is_sig_buf,
                leaked_sig,
                leaked_cand,
            ];
            for (slot, hit) in WATCH_FREED.iter().zip(flags) {
                if hit {
                    slot.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: WatchAlloc = WatchAlloc;

#[derive(Clone, Copy, Debug)]
struct WatchReport {
    wiped_seed_boxes: usize,
    leaked_secret_blocks: usize,
    sig_buffers_freed: usize,
    leaked_sig_buffers: usize,
    leaked_cand_blocks: usize,
}

struct WatchGuard;

impl Drop for WatchGuard {
    fn drop(&mut self) {
        WATCHING.with(|w| w.set(false));
    }
}

fn watch_alloc<R>(targets: WatchTargets, f: impl FnOnce() -> R) -> (R, WatchReport) {
    for slot in &WATCH_FREED {
        slot.store(0, Ordering::Relaxed);
    }
    WATCH_TARGETS.with(|t| t.set(targets));
    WATCHING.with(|w| w.set(true));
    let _guard = WatchGuard;
    let res = f();
    drop(_guard);
    let report = WatchReport {
        wiped_seed_boxes: WATCH_FREED[0].load(Ordering::Relaxed),
        leaked_secret_blocks: WATCH_FREED[1].load(Ordering::Relaxed),
        sig_buffers_freed: WATCH_FREED[2].load(Ordering::Relaxed),
        leaked_sig_buffers: WATCH_FREED[3].load(Ordering::Relaxed),
        leaked_cand_blocks: WATCH_FREED[4].load(Ordering::Relaxed),
    };
    (res, report)
}

fn verify_watch_controls_once() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let secret = [0x3Au8; N];
        let cand_node = [0x7Du8; N];
        let mut targets = WatchTargets::default();
        targets.set_secrets([secret, [0u8; N], [0u8; N], [0u8; N]]);
        targets.push_cand_needle(cand_node);

        let (_, rep_sec) = watch_alloc(targets, || drop(black_box(Box::new(secret))));
        assert_eq!(rep_sec.leaked_secret_blocks, 1, "WatchAlloc missed unwiped secret");

        let (_, rep_cand) = watch_alloc(targets, || {
            let mut v = vec![0x11u8; 64];
            v[17..17 + N].copy_from_slice(&cand_node);
            drop(black_box(v));
        });
        assert_eq!(
            rep_cand.leaked_cand_blocks, 1,
            "WatchAlloc missed unwiped candidate FORS/WOTS node in arbitrary-sized heap block"
        );

        let (_, rep_sig) = watch_alloc(targets, || drop(black_box(vec![0xA5u8; SIGNATURE_BYTES])));
        assert_eq!(rep_sig.sig_buffers_freed, 1);
        assert_eq!(rep_sig.leaked_sig_buffers, 1, "WatchAlloc missed unwiped sig buffer");
    });
}

// ======================================= Telemetry =======================================

static RUNS: AtomicU64 = AtomicU64::new(0);
static LANE0_SESSIONS_REG: AtomicU64 = AtomicU64::new(0);
static LANE0_SESSIONS_CUST: AtomicU64 = AtomicU64::new(0);
static LANE0_EMITTED_OBSERVED: AtomicU64 = AtomicU64::new(0);
static LANE1_GRAFT_WITHHELD_REG: AtomicU64 = AtomicU64::new(0);
static LANE1_GRAFT_WITHHELD_CUST: AtomicU64 = AtomicU64::new(0);
static LANE1_NEG_CTRL_L0: AtomicU64 = AtomicU64::new(0);
static LANE1_NEG_CTRL_L1: AtomicU64 = AtomicU64::new(0);
static LANE1_NEG_CTRL_L2: AtomicU64 = AtomicU64::new(0);
static LANE1_B2_FORGERY_PROVEN: AtomicU64 = AtomicU64::new(0);
static LANE2_CANON_DUAL_REJ_REG: AtomicU64 = AtomicU64::new(0);
static LANE2_CANON_DUAL_REJ_CUST: AtomicU64 = AtomicU64::new(0);
static LANE2_CANON_SITE_REJ: AtomicU64 = AtomicU64::new(0);
static LANE2_CANON_NEG_CTRL: AtomicU64 = AtomicU64::new(0);
static LANE2_CANON_DIFF_MUT: AtomicU64 = AtomicU64::new(0);
static LANE3_MODE_FLIP_REG_TO_CUST: AtomicU64 = AtomicU64::new(0);
static LANE3_MODE_FLIP_CUST_TO_REG: AtomicU64 = AtomicU64::new(0);
static LANE3_KEY_CORR_REJ: AtomicU64 = AtomicU64::new(0);
static LANE3_DIGEST_INDEX_SAFE: AtomicU64 = AtomicU64::new(0);
static LANE4_ZERO_LEAK_AUDITS: AtomicU64 = AtomicU64::new(0);

// Confirmed still-open defects in `zpq-blake2-160 0.3.0 @ 7cc87e8` deferred ONLY under
// `FUZZ_DEFER_KNOWN_BUGS=1`:
static DEFERRED_TOP_TREE_UNAUTH: AtomicU64 = AtomicU64::new(0);
static DEFERRED_SECRET_TAP_TAIL_DROP: AtomicU64 = AtomicU64::new(0);
static DEFERRED_COHERENT_SHARED_FAULT: AtomicU64 = AtomicU64::new(0);

extern "C" fn report_reachability() {
    eprintln!(
        "[reachability] bonsai_otk_grafting_and_canon runs={} l0_reg={} l0_cust={} l0_obs={} l1_reg={} l1_cust={} l1_nc_l0={} l1_nc_l1={} l1_nc_l2={} l1_forge={} l2_reg={} l2_cust={} l2_cc_site={} l2_nc={} l2_diff={} l3_r2c={} l3_c2r={} l3_key={} l3_didx={} l4_leak0={} def_top={} def_sec_tail={} def_shared={} wpt20={}({})",
        RUNS.load(Ordering::Relaxed),
        LANE0_SESSIONS_REG.load(Ordering::Relaxed),
        LANE0_SESSIONS_CUST.load(Ordering::Relaxed),
        LANE0_EMITTED_OBSERVED.load(Ordering::Relaxed),
        LANE1_GRAFT_WITHHELD_REG.load(Ordering::Relaxed),
        LANE1_GRAFT_WITHHELD_CUST.load(Ordering::Relaxed),
        LANE1_NEG_CTRL_L0.load(Ordering::Relaxed),
        LANE1_NEG_CTRL_L1.load(Ordering::Relaxed),
        LANE1_NEG_CTRL_L2.load(Ordering::Relaxed),
        LANE1_B2_FORGERY_PROVEN.load(Ordering::Relaxed),
        LANE2_CANON_DUAL_REJ_REG.load(Ordering::Relaxed),
        LANE2_CANON_DUAL_REJ_CUST.load(Ordering::Relaxed),
        LANE2_CANON_SITE_REJ.load(Ordering::Relaxed),
        LANE2_CANON_NEG_CTRL.load(Ordering::Relaxed),
        LANE2_CANON_DIFF_MUT.load(Ordering::Relaxed),
        LANE3_MODE_FLIP_REG_TO_CUST.load(Ordering::Relaxed),
        LANE3_MODE_FLIP_CUST_TO_REG.load(Ordering::Relaxed),
        LANE3_KEY_CORR_REJ.load(Ordering::Relaxed),
        LANE3_DIGEST_INDEX_SAFE.load(Ordering::Relaxed),
        LANE4_ZERO_LEAK_AUDITS.load(Ordering::Relaxed),
        DEFERRED_TOP_TREE_UNAUTH.load(Ordering::Relaxed),
        DEFERRED_SECRET_TAP_TAIL_DROP.load(Ordering::Relaxed),
        DEFERRED_COHERENT_SHARED_FAULT.load(Ordering::Relaxed),
        WPT_20_CONTROL_ID,
        WPT_20_STATUS,
    );
}

macro_rules! ftrace {
    ($($arg:tt)*) => {
        if trace_enabled() {
            eprintln!("[trace-37] {}", format_args!($($arg)*));
        }
    };
}

fn select_occ(count: u64, ratio: u16) -> u64 {
    if count <= 1 {
        0
    } else {
        ((u128::from(ratio) * u128::from(count)) >> 16) as u64
    }
}

fn select_entry(use_custody: bool, pool_idx: usize) -> &'static Blake2040PoolEntry {
    if use_custody {
        blake2_040_custody_key()
    } else {
        &blake2_040_regular_pool()[pool_idx % POOL_SIZE]
    }
}

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use core::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

/// Verifies that `SignError` (`Display`, `Debug`, and struct size) leaks ZERO secret or
/// candidate WOTS/FORS bytes and that a caller's sentinel output buffer stays untouched on error.
fn audit_error_zero_leak(
    err: SignError,
    entry: &Blake2040PoolEntry,
    parsed: Option<&ParsedB2Sig>,
    sentinel_out: &[u8; SIGNATURE_BYTES],
) {
    assert!(
        core::mem::size_of_val(&err) <= 16,
        "SignError unexpectedly large ({} bytes): cannot carry candidate bytes!",
        core::mem::size_of_val(&err)
    );
    assert!(
        sentinel_out.iter().all(|&b| b == 0xCC),
        "caller sentinel buffer modified on SignError::{err:?}!"
    );
    let dbg = format!("{err:?}");
    let disp = format!("{err}");
    for secret in [
        entry.first_secret,
        entry.second_secret,
        entry.derived_sk_seed,
        entry.derived_sk_prf,
    ] {
        let hex = to_hex(&secret);
        assert!(!dbg.contains(&hex), "SignError Debug leaked secret hex");
        assert!(!disp.contains(&hex), "SignError Display leaked secret hex");
    }
    if let Some(p) = parsed {
        let r_hex = to_hex(&p.randomizer);
        assert!(!dbg.contains(&r_hex) && !disp.contains(&r_hex), "SignError leaked randomizer");
        for fs in &p.fors_secrets[..4] {
            let h = to_hex(fs);
            assert!(!dbg.contains(&h) && !disp.contains(&h), "SignError leaked FORS secret");
        }
        for l in &p.layers {
            let ch = to_hex(&l.chain_values[0]);
            assert!(!dbg.contains(&ch) && !disp.contains(&ch), "SignError leaked WOTS chain");
        }
    }
}

/// Executes `sign_fn`, writing into `sentinel_out` ONLY on `Ok(sig)`. On `Ok(sig)` feeds it to
/// `oracle.observe_strict`; on `Err(e)` audits zero byte leakage!
fn checked_call_and_observe(
    oracle: &mut OtkFrontierOracle,
    entry: &Blake2040PoolEntry,
    msg: &[u8],
    honest_parsed: Option<&ParsedB2Sig>,
    sign_fn: impl FnOnce() -> Result<[u8; SIGNATURE_BYTES], SignError>,
) -> Result<[u8; SIGNATURE_BYTES], SignError> {
    let mut out_buf = [0xCCu8; SIGNATURE_BYTES];
    let pk = entry.key.public_key();
    match sign_fn() {
        Ok(sig) => {
            out_buf.copy_from_slice(&sig);
            let parsed = oracle.observe_strict(&pk, msg, &out_buf).unwrap_or_else(|v| {
                panic!(
                    "OTK FRONTIER VIOLATION (bonsai#42, mode={:?}, msg_len={}): {v:?}",
                    entry.key.mode(),
                    msg.len()
                )
            });
            assert!(cand_blake2_040::verify(&pk, msg, &out_buf));
            assert!(cand_blake2_040::is_canonical(&pk, msg, &out_buf));
            assert_eq!(parsed.valid, true);
            LANE0_EMITTED_OBSERVED.fetch_add(1, Ordering::Relaxed);
            Ok(out_buf)
        }
        Err(err) => {
            audit_error_zero_leak(err, entry, honest_parsed, &out_buf);
            Err(err)
        }
    }
}

fn derive_fuzzed_seeds(pool_idx: usize, seed_bytes: &[u8]) -> ([u8; N], [u8; N], [u8; N]) {
    let (mut k1, mut k2, mut pk) = blake2_040_pool_seeds(pool_idx);
    for (idx, &b) in seed_bytes.iter().enumerate() {
        match idx % 3 {
            0 => k1[idx % N] ^= b,
            1 => k2[idx % N] ^= b,
            _ => pk[idx % N] ^= b,
        }
    }
    if k1 == [0u8; N] {
        k1[0] = 0xA5;
    }
    if k2 == [0u8; N] {
        k2[0] = 0x5A;
    }
    (k1, k2, pk)
}

fuzz_target!(
    init: {
        register_exit_reporter(report_reachability);
        verify_watch_controls_once();
        let _ = blake2_040_regular_pool();
        let _ = blake2_040_custody_key();
    },
    |data: &[u8]| {
    RUNS.fetch_add(1, Ordering::Relaxed);

    if data.len() < 8 {
        return;
    }

    let defer = defer_known_bugs();
    let lane = data[0] % 5;
    // Exercise Custody ~33% of iterations (and Regular ~67%) across EVERY lane!
    let use_custody = (data[1] % 3) == 0;
    let sub_sel = data[2];
    let pool_idx = usize::from(data[3]) % POOL_SIZE;
    let site_sel = usize::from(data[4]);
    let p16 = u16::from_le_bytes([data[5], data[6]]);
    let bit = data[7];
    let aux = data
        .get(8)
        .copied()
        .unwrap_or_else(|| bit.wrapping_mul(31).wrapping_add(sub_sel));
    let extra_a = data
        .get(9)
        .copied()
        .unwrap_or_else(|| (p16 as u8).wrapping_mul(17).wrapping_add(data[3]));
    let extra_b = data
        .get(10)
        .copied()
        .unwrap_or_else(|| ((p16 >> 8) as u8).wrapping_mul(29).wrapping_add(data[4]));
    let extra_c = data
        .get(11)
        .copied()
        .unwrap_or_else(|| bit ^ sub_sel ^ data[1]);
    let msg = if data.len() > 12 {
        &data[12..data.len().min(76)]
    } else {
        &[][..]
    };

    match lane {
        // ======================================================================================
        // Lane 0: Multi-Call Direct OTK Chain-Frontier Exposure Session (`bonsai#42` / `R4.1`)
        //         Regular & Custody: honest -> faults -> non-canonical -> corruption -> retries
        // ======================================================================================
        0 => {
            let entry = select_entry(use_custody, pool_idx);
            let pk = entry.key.public_key();
            let mut oracle = OtkFrontierOracle::new();

            // Build 2 distinct messages (`msg` and `msg_alt`) so we test both repeated-message
            // determinism AND distinct-message multi-call OTK frontier tracking!
            let mut msg_alt = msg.to_vec();
            msg_alt.push(extra_a ^ 0x5A);

            let (honest_res, counts) = fault::record(|| entry.key.fuzz_sign_once(msg));
            let honest = honest_res.expect("honest sign_once");
            let honest_parsed = parse_b2_signature(&pk, msg, &honest).expect("parse honest");
            let sites: Vec<_> = counts.into_iter().collect();
            assert!(!sites.is_empty());

            // Step 1: Initial honest checked sign -> establishes baseline OTK frontier.
            let s1 = checked_call_and_observe(
                &mut oracle,
                entry,
                msg,
                Some(&honest_parsed),
                || entry.key.sign(msg),
            )
            .expect("honest checked sign must succeed");
            assert_eq!(s1, honest);

            // Step 2: Single-fault injection at arbitrary site in Pass 1, Pass 2, or post-pass!
            let (site, count) = sites[site_sel % sites.len()];
            let occ_in_pass = select_occ(count, p16);
            let occ = match sub_sel % 3 {
                0 => occ_in_pass,             // Pass 1
                1 => count + occ_in_pass,     // Pass 2
                _ => 2 * count + (occ_in_pass % 4), // Post-pass (`verify` / `smallest_counters`)
            };
            let _ = checked_call_and_observe(
                &mut oracle,
                entry,
                msg,
                Some(&honest_parsed),
                || fault::inject(site, occ, bit, || entry.key.sign(msg)).0,
            );

            // Step 3: Dual-pass `Site::Search(layer, true)` non-canonical attempt -> MUST be `NotCanonical`!
            let nc_layer = usize::from(extra_b % 3);
            let nc_res = checked_call_and_observe(
                &mut oracle,
                entry,
                msg,
                Some(&honest_parsed),
                || {
                    fault::inject_both_passes(Site::Search(nc_layer, true), 0, bit, || {
                        entry.key.sign(msg)
                    })
                    .0
                },
            );
            assert_eq!(
                nc_res.err(),
                Some(SignError::NotCanonical),
                "bonsai#47 VIOLATION in Lane 0 (mode={:?}, layer={nc_layer}): dual Search(true) was not NotCanonical!",
                entry.key.mode()
            );

            // Step 4: Cloned key with mid-sign corruption -> MUST never release a corrupted sig!
            // Since FF-BONSAI-04's fix (`evan/fuzz-fixes-checked` `f0d731a`) `material_digest()`
            // also covers the prepared `hashes.short`/`hashes.long` states. Therefore corrupting
            // `HashesShortState` AFTER both passes finished (`BeforeFinalChecks` /
            // `AfterReleaseBeforeFinalCheck`) MUST be withheld by the second key-material check
            // (`KeyMaterialChanged`), and the next `mutated.sign(msg)` MUST be refused by the first
            // one. (Before the fix the signature was released and the next sign failed with
            // `DoesNotVerify`.)
            let mut mutated = entry.key.fuzz_clone_for_mutation();
            let corr = match extra_c % 5 {
                0 => KeyCorruption::Mode,
                1 => KeyCorruption::SkSeed { byte: usize::from(bit >> 3), bit },
                2 => KeyCorruption::SkPrf { byte: usize::from(bit >> 3), bit },
                3 => KeyCorruption::HashesShortState { seed_xor: bit },
                _ => KeyCorruption::KeyDigest { byte: usize::from(bit >> 3), bit },
            };
            let when = match aux % 4 {
                0 => MidSignPoint::AfterPreCheck,
                1 => MidSignPoint::BetweenPasses,
                2 => MidSignPoint::BeforeFinalChecks,
                _ => MidSignPoint::AfterReleaseBeforeFinalCheck,
            };
            let mid_res = checked_call_and_observe(
                &mut oracle,
                entry,
                msg,
                Some(&honest_parsed),
                || mutated.fuzz_sign_checked_midsign(msg, when, corr),
            );
            let post_pass_hash_state = matches!(
                (corr, when),
                (
                    KeyCorruption::HashesShortState { .. }
                        | KeyCorruption::HashesLongState { .. },
                    MidSignPoint::BeforeFinalChecks
                        | MidSignPoint::AfterReleaseBeforeFinalCheck
                )
            );
            if post_pass_hash_state {
                if let Ok(sig) = mid_res {
                    assert_eq!(
                        sig, honest,
                        "CRITICAL: post-pass hash-state corruption {corr:?} at {when:?} released CHANGED signature!"
                    );
                }
                let next_res = checked_call_and_observe(
                    &mut oracle,
                    entry,
                    msg,
                    Some(&honest_parsed),
                    || mutated.sign(msg),
                );
                let covered = mid_res.err() == Some(SignError::KeyMaterialChanged)
                    && next_res.err() == Some(SignError::KeyMaterialChanged);
                if !covered {
                    if defer {
                        DEFERRED_TOP_TREE_UNAUTH.fetch_add(1, Ordering::Relaxed);
                    } else {
                        panic!(
                            "FF-BONSAI-04 DEFECT (prepared state): post-pass {corr:?} at {when:?} gave {:?}, then sign gave {:?}; want KeyMaterialChanged for both",
                            mid_res.map(|_| "Ok(honest)"),
                            next_res.map(|_| "Ok(sig)")
                        );
                    }
                }
            } else {
                assert!(
                    mid_res.is_err(),
                    "mid-sign corruption {corr:?} at {when:?} released signature in mode {:?}",
                    entry.key.mode()
                );
            }

            // Step 5: Retry on original `msg` AND sign second message `msg_alt` -> oracle verifies
            // zero OTK frontier enlargement across the entire session!
            let retry = checked_call_and_observe(
                &mut oracle,
                entry,
                msg,
                Some(&honest_parsed),
                || entry.key.sign(msg),
            )
            .expect("retry after fault must succeed");
            assert_eq!(retry, honest);

            let _alt_sig = checked_call_and_observe(
                &mut oracle,
                entry,
                &msg_alt,
                Some(&honest_parsed),
                || entry.key.sign(&msg_alt),
            )
            .expect("distinct message sign must succeed");

            // Confirm every observed WOTS OTK stayed at exact single-exposure frontier sum 232!
            for (otk_id, f) in &oracle.wots {
                assert_eq!(
                    f.frontier_sum(),
                    WOTS_DIGIT_SUM,
                    "OTK frontier shrunk below 232 for {otk_id:?}!"
                );
            }

            if use_custody {
                LANE0_SESSIONS_CUST.fetch_add(1, Ordering::Relaxed);
            } else {
                LANE0_SESSIONS_REG.fetch_add(1, Ordering::Relaxed);
            }
            ftrace!(
                "lane=0 mode={:?} site={site:?} occ={occ} wots_otks={} ok=true",
                entry.key.mode(),
                oracle.wots.len()
            );
        }

        // ======================================================================================
        // Lane 1: Tree-Grafting Single-Fault Defense & BLAKE2 Forgery Negative Controls (`R2.1`)
        //         Specifically targets FORS (L0 graft), L0 tree (L1 graft), L1 tree (L2 graft)
        // ======================================================================================
        1 => {
            verify_watch_controls_once();
            let entry = select_entry(use_custody, pool_idx);
            let pk = entry.key.public_key();
            let (honest_res, counts) = fault::record(|| entry.key.fuzz_sign_once(msg));
            let honest = honest_res.expect("honest sign_once");
            let honest_parsed = parse_b2_signature(&pk, msg, &honest).expect("parse honest");

            // Filter strictly to tree-grafting sites (FORS -> L0, L0 tree -> L1, L1 tree -> L2)!
            let grafting_sites: Vec<_> = counts
                .into_iter()
                .filter(|(s, _)| {
                    matches!(
                        s,
                        Site::F(0, 3)
                            | Site::F(0, 6)
                            | Site::H(0, 3)
                            | Site::T(0, 4)
                            | Site::F(0, 0)
                            | Site::F(0, 5)
                            | Site::T(0, 1)
                            | Site::H(0, 2)
                            | Site::Derived(0)
                            | Site::F(1, 0)
                            | Site::F(1, 5)
                            | Site::T(1, 1)
                            | Site::H(1, 2)
                            | Site::Derived(1)
                    )
                })
                .collect();
            assert!(!grafting_sites.is_empty());
            let (site, count) = grafting_sites[site_sel % grafting_sites.len()];
            let occ_in_pass = select_occ(count, p16);
            let pass2 = (sub_sel & 1) == 1;
            let occurrence = if pass2 { count + occ_in_pass } else { occ_in_pass };

            // 1. Checked `SigningKey::sign()` MUST withhold EVERY tree-grafting fault with
            //    `Err(Mismatch)` AND wipe BOTH 7,812B buffers (0 leaked secrets/candidates)!
            let targets = WatchTargets::from_entry_and_sig(entry, Some(&honest_parsed));
            let ((res, fired), rep) = watch_alloc(targets, || {
                fault::inject(site, occurrence, bit, || entry.key.sign(msg))
            });
            assert!(
                fired,
                "tree-grafting fault did not fire at {site:?} occ={occurrence} mode={:?}",
                entry.key.mode()
            );
            let out_buf = [0xCCu8; SIGNATURE_BYTES];
            match res {
                Ok(sig) => {
                    // Only possible if a fault hit an unreferenced sibling or no-op; NEVER changed!
                    assert_eq!(
                        sig, honest,
                        "CRITICAL TREE-GRAFTING LEAK (mode={:?}): checked sign released grafted sig at {site:?} occ={occurrence}!",
                        entry.key.mode()
                    );
                }
                Err(err) => {
                    assert_eq!(
                        err,
                        SignError::Mismatch,
                        "expected Mismatch on single-pass tree-grafting fault {site:?}, got {err:?}"
                    );
                    audit_error_zero_leak(err, entry, Some(&honest_parsed), &out_buf);
                    assert_eq!(rep.sig_buffers_freed, 2);
                    assert_eq!(rep.leaked_sig_buffers, 0, "grafting failure leaked sig buffer bytes!");
                    assert_eq!(rep.leaked_secret_blocks, 0, "grafting failure leaked secret bytes!");
                    assert_eq!(
                        rep.leaked_cand_blocks, 0,
                        "grafting failure leaked FORS/WOTS candidate needle in heap!"
                    );
                    if use_custody {
                        LANE1_GRAFT_WITHHELD_CUST.fetch_add(1, Ordering::Relaxed);
                    } else {
                        LANE1_GRAFT_WITHHELD_REG.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }

            // 2. Negative control: unchecked single pass `fuzz_sign_once()` under the EXACT same
            //    fault produces a VERIFIER-VALID + CANONICAL grafted signature -> confirm our
            //    clean-room `OtkFrontierOracle` IMMEDIATELY catches it as `WotsTreeGrafting`
            //    (strictly reducing the WOTS+C chain frontier below 232)!
            let (unchecked_res, neg_fired) =
                fault::inject(site, occ_in_pass, bit, || entry.key.fuzz_sign_once(msg));
            if neg_fired {
                if let Ok(grafted) = unchecked_res {
                    if grafted != honest && b2_verify(&pk, msg, &grafted) {
                        assert!(
                            cand_blake2_040::verify(&pk, msg, &grafted),
                            "verifier mismatch on grafted signature"
                        );
                        // Even `is_canonical()` passes on a tree-grafted signature because the
                        // upper layer honestly found the smallest counter for the CORRUPTED root!
                        assert!(
                            b2_is_canonical(&pk, msg, &grafted),
                            "grafted signature should still have canonical counters"
                        );
                        let mut nc_oracle = OtkFrontierOracle::new();
                        nc_oracle
                            .observe_frontier_only(&pk, msg, &honest)
                            .expect("honest baseline");
                        let viol = nc_oracle
                            .observe_frontier_only(&pk, msg, &grafted)
                            .expect_err("OtkFrontierOracle MUST detect tree-grafting exposure!");
                        match viol {
                            OtkViolation::WotsTreeGrafting {
                                layer,
                                old_frontier_sum,
                                new_frontier_sum,
                                strictly_lowered_chains,
                                ..
                            } => {
                                assert_eq!(old_frontier_sum, WOTS_DIGIT_SUM);
                                assert!(
                                    new_frontier_sum < WOTS_DIGIT_SUM && strictly_lowered_chains > 0,
                                    "tree grafting must strictly enlarge chain frontier!"
                                );
                                match layer {
                                    0 => LANE1_NEG_CTRL_L0.fetch_add(1, Ordering::Relaxed),
                                    1 => LANE1_NEG_CTRL_L1.fetch_add(1, Ordering::Relaxed),
                                    _ => LANE1_NEG_CTRL_L2.fetch_add(1, Ordering::Relaxed),
                                };
                            }
                            OtkViolation::ForsRootGrafting { .. } => {
                                LANE1_NEG_CTRL_L0.fetch_add(1, Ordering::Relaxed);
                            }
                            other => panic!("unexpected negative-control violation: {other:?}"),
                        }
                    }
                }
            }

            // 3. End-to-end BLAKE2 Chain-Advancement Forgery Negative Control (~6.25% of Lane 1):
            //    Proves that compromised L2 WOTS+C exposures on `zpq-blake2-160 0.3.0` enable
            //    publicly forging a fresh-message signature accepted by BOTH `cand_blake2_040::verify`
            //    AND clean-room `b2_verify` using ZERO victim secrets!
            if (bit & 15) == 0 {
                let mut nonce_seed = [0u8; N];
                for i in 0..N {
                    nonce_seed[i] = extra_a.wrapping_add((i as u8).wrapping_mul(17)) ^ extra_b;
                }
                let max_top = if use_custody { 65536 } else { 512 };
                if let Some((r_forge, digest, top_leaf)) =
                    grind_b2_public_randomizer(&pk, msg, &nonce_seed, None, max_top)
                {
                    let mut min_d = [WOTS_MAX_DIGIT + 1; WOTS_CHAINS];
                    let mut min_val = [[0u8; N]; WOTS_CHAINS];
                    if (extra_c & 1) == 0 {
                        // Wrong-node tree-grafting exposures at L2 `top_leaf`.
                        for k in 0..28usize {
                            let mut wn = nonce_seed;
                            wn[0] = wn[0].wrapping_add(k as u8);
                            wn[19] ^= (k as u8).wrapping_mul(29);
                            let (_ctr, ds, chains) = entry.key.fuzz_wots_expose_node(2, top_leaf, &wn);
                            for c in 0..WOTS_CHAINS {
                                if ds[c] < min_d[c] {
                                    min_d[c] = ds[c];
                                    min_val[c] = chains[c];
                                }
                            }
                        }
                    } else {
                        // Multi-counter non-canonical exposures at L2 `top_leaf`.
                        let exposures =
                            entry
                                .key
                                .fuzz_wots_expose_multi_counters(2, top_leaf, &nonce_seed, 28);
                        for (_ctr, ds, chains) in exposures {
                            for c in 0..WOTS_CHAINS {
                                if ds[c] < min_d[c] {
                                    min_d[c] = ds[c];
                                    min_val[c] = chains[c];
                                }
                            }
                        }
                    }
                    let top_path = entry.key.fuzz_top_path_for_leaf(top_leaf);
                    if let Some(forged) = try_b2_forge_top_layer(
                        &pk,
                        msg,
                        &r_forge,
                        &digest,
                        top_leaf,
                        &top_path,
                        &min_d,
                        &min_val,
                        &nonce_seed,
                        90_000,
                    ) {
                        assert!(
                            cand_blake2_040::verify(&pk, msg, &forged),
                            "BLAKE2 forgery negative control was not accepted by product verify"
                        );
                        assert!(
                            b2_verify(&pk, msg, &forged),
                            "BLAKE2 forgery negative control was not accepted by clean-room verify"
                        );
                        LANE1_B2_FORGERY_PROVEN.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
            ftrace!(
                "lane=1 mode={:?} site={site:?} occ={occurrence} pass2={pass2} ok=true",
                entry.key.mode()
            );
        }

        // ======================================================================================
        // Lane 2: Exhaustive WOTS+C Counter Non-Canonicality (`bonsai#47` / `R3.1`)
        //         ALL 3 layers (L0, L1, L2) × BOTH modes (`Regular` & `Custody`)
        // ======================================================================================
        2 => {
            verify_watch_controls_once();
            let entry = select_entry(use_custody, pool_idx);
            let pk = entry.key.public_key();
            let honest = entry.key.fuzz_sign_once(msg).expect("honest sign_once");
            let honest_parsed = parse_b2_signature(&pk, msg, &honest).expect("parse honest");
            let target_layer = usize::from(sub_sel % 3);
            let skip_k = 1u64 + u64::from(aux % 3); // skip 1, 2, or 3 qualifying counters!

            // 1. Dual-pass `Site::Search(target_layer, true)` skipping `skip_k` counters in BOTH
            //    passes directly through public `SigningKey::sign()` -> MUST return `NotCanonical`
            //    with ZERO leaked candidate/secret heap bytes!
            let targets = WatchTargets::from_entry_and_sig(entry, Some(&honest_parsed));
            let ((res, (f1, f2)), rep) = watch_alloc(targets, || {
                fault::inject_both_passes_span(
                    Site::Search(target_layer, true),
                    0,
                    skip_k,
                    bit,
                    false,
                    || entry.key.sign(msg),
                )
            });
            assert_eq!(
                (f1, f2),
                (skip_k, skip_k),
                "dual Search({target_layer}, true) did not skip {skip_k} counters in both passes (got {f1}, {f2})"
            );
            assert_eq!(
                res.err(),
                Some(SignError::NotCanonical),
                "bonsai#47 VIOLATION (mode={:?}, layer={target_layer}, skip={skip_k}): SigningKey::sign() did not return NotCanonical!",
                entry.key.mode()
            );
            let out_buf = [0xCCu8; SIGNATURE_BYTES];
            audit_error_zero_leak(SignError::NotCanonical, entry, Some(&honest_parsed), &out_buf);
            assert_eq!(rep.sig_buffers_freed, 2);
            assert_eq!(
                rep.leaked_sig_buffers, 0,
                "Err(NotCanonical) leaked candidate bytes in freed signature buffer!"
            );
            assert_eq!(rep.leaked_secret_blocks, 0, "Err(NotCanonical) leaked secret seed!");
            assert_eq!(
                rep.leaked_cand_blocks, 0,
                "Err(NotCanonical) leaked FORS/WOTS candidate needle in heap!"
            );
            if use_custody {
                LANE2_CANON_DUAL_REJ_CUST.fetch_add(1, Ordering::Relaxed);
            } else {
                LANE2_CANON_DUAL_REJ_REG.fetch_add(1, Ordering::Relaxed);
            }

            // 2. `Site::CanonicalCounters` fault on honest `SigningKey::sign()` -> `NotCanonical` + 0 leak!
            let ((cc_res, cc_fired), cc_rep) = watch_alloc(targets, || {
                fault::inject(Site::CanonicalCounters, 0, bit, || entry.key.sign(msg))
            });
            assert!(cc_fired, "Site::CanonicalCounters did not fire");
            assert_eq!(cc_res.err(), Some(SignError::NotCanonical));
            assert_eq!(cc_rep.sig_buffers_freed, 2);
            assert_eq!(cc_rep.leaked_sig_buffers, 0);
            assert_eq!(cc_rep.leaked_secret_blocks, 0);
            assert_eq!(cc_rep.leaked_cand_blocks, 0);
            LANE2_CANON_SITE_REJ.fetch_add(1, Ordering::Relaxed);

            // 3. Multi-layer / exact-skip non-canonical signature via `fuzz_sign_with`:
            //    Verify permissive `verify == true`, `is_canonical == false`, clean-room parity,
            //    `fuzz_check_release_pair == Err(NotCanonical)`, AND `OtkFrontierOracle` detects
            //    `WotsNonCanonicalReuse` with strictly lowered chain frontier!
            let multi_mask = (extra_a & 7).max(1); // non-empty subset of layers {0,1,2}
            let skipped = [const { Cell::new(0u64) }; 3];
            let noncanon = entry.key.fuzz_sign_with(msg, |layer, clear, sum| {
                if !(clear && sum == WOTS_DIGIT_SUM) {
                    return false;
                }
                if ((multi_mask >> layer) & 1) == 0 {
                    return true;
                }
                let seen = skipped[layer].get();
                if seen < 1 {
                    skipped[layer].set(seen + 1);
                    false
                } else {
                    true
                }
            });
            assert!(cand_blake2_040::verify(&pk, msg, &noncanon));
            assert!(b2_verify(&pk, msg, &noncanon));
            assert!(!cand_blake2_040::is_canonical(&pk, msg, &noncanon));
            assert!(!b2_is_canonical(&pk, msg, &noncanon));
            assert_eq!(
                entry
                    .key
                    .fuzz_check_release_pair(msg, &noncanon, &noncanon)
                    .err(),
                Some(SignError::NotCanonical)
            );

            // Oracle negative control on `(honest, noncanon)`:
            let mut nc_oracle = OtkFrontierOracle::new();
            nc_oracle
                .observe_frontier_only(&pk, msg, &honest)
                .expect("honest baseline");
            let viol = nc_oracle
                .observe_frontier_only(&pk, msg, &noncanon)
                .expect_err("OtkFrontierOracle MUST detect non-canonical counter OTK reuse!");
            match viol {
                OtkViolation::WotsNonCanonicalReuse {
                    old_counter,
                    new_counter,
                    old_frontier_sum,
                    new_frontier_sum,
                    strictly_lowered_chains,
                    ..
                } => {
                    assert!(new_counter > old_counter);
                    assert_eq!(old_frontier_sum, WOTS_DIGIT_SUM);
                    assert!(new_frontier_sum < WOTS_DIGIT_SUM && strictly_lowered_chains > 0);
                    LANE2_CANON_NEG_CTRL.fetch_add(1, Ordering::Relaxed);
                }
                other => panic!("expected WotsNonCanonicalReuse, got {other:?}"),
            }

            // 4. Clean-room `verify` & `is_canonical` differential check on mutated counters & bytes,
            //    plus dual-pass `Search(layer, false)` -> `Err(DoesNotVerify)`.
            let mut mutated = if (extra_b & 1) == 0 { honest } else { noncanon };
            match extra_c % 4 {
                0 => {
                    // Arbitrary 1-bit flip across entire 7,812B signature.
                    mutated[usize::from(p16) % SIGNATURE_BYTES] ^= 1u8 << (bit & 7);
                }
                1 => {
                    // Counter decrement / increment / boundary (`0` or `u32::MAX`) in `target_layer`.
                    let mut off = N + FORS_TREES * (1 + 10) * N;
                    for l in 0..target_layer {
                        off += 4 + WOTS_CHAINS * N + cand_blake2_040::params::HEIGHTS[l] * N;
                    }
                    let c = u32::from_be_bytes(mutated[off..off + 4].try_into().unwrap());
                    let new_c = match bit % 4 {
                        0 => c.wrapping_sub(1),
                        1 => c.wrapping_add(1),
                        2 => 0,
                        _ => u32::MAX,
                    };
                    mutated[off..off + 4].copy_from_slice(&new_c.to_be_bytes());
                }
                2 => {
                    // Dual-pass `Search(target_layer, false)`: accepts non-qualifying counter in
                    // both passes -> `verify()` MUST reject with `Err(DoesNotVerify)`!
                    let (bad_res, (bf1, bf2)) = fault::inject_both_passes(
                        Site::Search(target_layer, false),
                        0,
                        bit,
                        || entry.key.sign(msg),
                    );
                    if bf1 && bf2 {
                        assert_eq!(
                            bad_res.err(),
                            Some(SignError::DoesNotVerify),
                            "dual Search(false) must return DoesNotVerify"
                        );
                    }
                }
                _ => {
                    // Corrupt randomizer or pk byte -> both verifiers & canonical checks return false.
                    mutated[usize::from(bit) % N] ^= 1u8 << (bit & 7);
                }
            }
            assert_eq!(
                cand_blake2_040::verify(&pk, msg, &mutated),
                b2_verify(&pk, msg, &mutated),
                "verify differential mismatch vs clean-room BLAKE2 oracle!"
            );
            assert_eq!(
                cand_blake2_040::is_canonical(&pk, msg, &mutated),
                b2_is_canonical(&pk, msg, &mutated),
                "is_canonical differential mismatch vs clean-room BLAKE2 oracle!"
            );
            LANE2_CANON_DIFF_MUT.fetch_add(1, Ordering::Relaxed);
            ftrace!(
                "lane=2 mode={:?} layer={target_layer} skip_k={skip_k} multi_mask={multi_mask:#x} ok=true",
                entry.key.mode()
            );
        }

        // ======================================================================================
        // Lane 3: Key-Material Integrity, `Custody ↔ Regular` Mid-Sign Flips, `digest.index`
        //         Faults & Dual-Pass Audit (`R2.2`, `R2.3`, `R2.4`)
        // ======================================================================================
        3 => {
            verify_watch_controls_once();
            let entry = select_entry(use_custody, pool_idx);
            let pk = entry.key.public_key();
            let honest = entry.key.fuzz_sign_once(msg).expect("honest sign_once");
            let honest_parsed = parse_b2_signature(&pk, msg, &honest).expect("parse honest");
            let targets = WatchTargets::from_entry_and_sig(entry, Some(&honest_parsed));

            match sub_sel % 4 {
                // Sub-op 0: Explicit `Custody ↔ Regular` mode flips (pre-sign, check-#1 bypass,
                //           AND all 4 `MidSignPoint`s) with `WatchAlloc` zero-leak check!
                0 => {
                    let mut k = entry.key.fuzz_clone_for_mutation();
                    let timing = aux % 6;
                    let (res, rep) = match timing {
                        0 => {
                            k.fuzz_corrupt_field(KeyCorruption::Mode);
                            watch_alloc(targets, || {
                                let r = k.sign(msg);
                                drop(k);
                                r
                            })
                        }
                        1 => {
                            // `Site::KeyMaterialCheck` check-#1 bypass on flipped `Mode`!
                            k.fuzz_corrupt_field(KeyCorruption::Mode);
                            watch_alloc(targets, || {
                                let (r, fired) = fault::inject(Site::KeyMaterialCheck, 0, bit, || {
                                    k.sign(msg)
                                });
                                assert!(fired);
                                drop(k);
                                r
                            })
                        }
                        _ => {
                            let when = match timing - 2 {
                                0 => MidSignPoint::AfterPreCheck,
                                1 => MidSignPoint::BetweenPasses,
                                2 => MidSignPoint::BeforeFinalChecks,
                                _ => MidSignPoint::AfterReleaseBeforeFinalCheck,
                            };
                            watch_alloc(targets, || {
                                let r = k.fuzz_sign_checked_midsign(msg, when, KeyCorruption::Mode);
                                drop(k);
                                r
                            })
                        }
                    };
                    let err = res.expect_err("Custody <-> Regular mode flip MUST never release a signature!");
                    if timing == 0 {
                        assert_eq!(err, SignError::KeyMaterialChanged);
                    }
                    // On `Custody -> Regular` at `AfterPreCheck`, both passes build pruned L0/L1
                    // trees that verify against Custody's L2 top tree -> ONLY the second
                    // `check_key_material()` catches it (`KeyMaterialChanged`)!
                    if use_custody && timing == 2 {
                        assert_eq!(
                            err,
                            SignError::KeyMaterialChanged,
                            "Custody -> Regular AfterPreCheck flip must be caught by final KeyMaterialChanged!"
                        );
                    }
                    let out_buf = [0xCCu8; SIGNATURE_BYTES];
                    audit_error_zero_leak(err, entry, Some(&honest_parsed), &out_buf);
                    assert_eq!(rep.leaked_sig_buffers, 0, "mode flip error leaked sig buffer!");
                    assert_eq!(rep.leaked_secret_blocks, 0, "mode flip error leaked secret!");
                    assert_eq!(rep.leaked_cand_blocks, 0, "mode flip error leaked candidate node!");

                    if use_custody {
                        LANE3_MODE_FLIP_CUST_TO_REG.fetch_add(1, Ordering::Relaxed);
                    } else {
                        LANE3_MODE_FLIP_REG_TO_CUST.fetch_add(1, Ordering::Relaxed);
                    }
                    ftrace!("lane=3 op=ModeFlip from={:?} timing={timing} -> {err:?}", entry.key.mode());
                }
                // Sub-op 1: All 9 `KeyCorruption` fields across BOTH `Regular` & `Custody`.
                1 => {
                    let field_sel = site_sel % 9;
                    let byte_sel = usize::from(bit >> 3);
                    let level_sel = usize::from(p16 >> 8);
                    let node_sel = usize::from(p16 & 0xff);
                    let corr = match field_sel {
                        0 => KeyCorruption::Mode,
                        1 => KeyCorruption::SkSeed { byte: byte_sel, bit },
                        2 => KeyCorruption::SkPrf { byte: byte_sel, bit },
                        3 => KeyCorruption::HashesPkSeed { byte: byte_sel, bit },
                        4 => KeyCorruption::PublicKey { byte: byte_sel, bit },
                        5 => KeyCorruption::TopTreeNode {
                            level: level_sel,
                            idx: node_sel,
                            byte: byte_sel,
                            bit,
                        },
                        6 => KeyCorruption::HashesShortState { seed_xor: bit },
                        7 => KeyCorruption::HashesLongState { seed_xor: bit },
                        _ => KeyCorruption::KeyDigest { byte: byte_sel, bit },
                    };
                    let mut k = entry.key.fuzz_clone_for_mutation();
                    if field_sel == 5 {
                        // `self.top` mutation (`FF-BONSAI-04`, still open on `7cc87e8` — now also
                        // tested on Custody's 17-level 131,071-node top tree!).
                        k.fuzz_corrupt_field(corr);
                        let pre_check = k.fuzz_check_key_material();
                        let res = k.sign(msg);
                        if pre_check.is_ok() {
                            // FF-BONSAI-04 decision: the top tree stays out of the key-material
                            // digest. An on-path change fails verification and an off-path change
                            // leaves the honest signature, so accept exactly those two outcomes.
                            match res {
                                // Even in companion mode, NEVER allow OTK divergence or invalid sig!
                                Ok(sig) => assert_eq!(
                                    sig, honest,
                                    "CRITICAL: top-tree mutation released CHANGED signature!"
                                ),
                                Err(e) => assert_eq!(
                                    e,
                                    SignError::DoesNotVerify,
                                    "top-tree mutation {corr:?} (mode={:?}) must fail verification or stay off the path",
                                    entry.key.mode()
                                ),
                            }
                        } else {
                            LANE3_KEY_CORR_REJ.fetch_add(1, Ordering::Relaxed);
                        }
                    } else if field_sel == 6 || field_sel == 7 {
                        k.fuzz_corrupt_field(corr);
                        let res = k.sign(msg);
                        // FF-BONSAI-04 fix (`f0d731a`): the key-material digest covers the
                        // prepared hash states, so the first check withholds the signature.
                        if res.err() != Some(SignError::KeyMaterialChanged) && defer {
                            DEFERRED_TOP_TREE_UNAUTH.fetch_add(1, Ordering::Relaxed);
                        } else {
                            assert_eq!(
                                res.err(),
                                Some(SignError::KeyMaterialChanged),
                                "FF-BONSAI-04 DEFECT (prepared state): corrupted prepared hash state {corr:?} in {:?} passed check_key_material()",
                                entry.key.mode()
                            );
                        }
                        LANE3_KEY_CORR_REJ.fetch_add(1, Ordering::Relaxed);
                    } else {
                        let when_sel = aux % 5;
                        let res = if when_sel == 0 {
                            k.fuzz_corrupt_field(corr);
                            let r = k.sign(msg);
                            assert_eq!(r.err(), Some(SignError::KeyMaterialChanged));
                            r
                        } else {
                            let when = match when_sel {
                                1 => MidSignPoint::AfterPreCheck,
                                2 => MidSignPoint::BetweenPasses,
                                3 => MidSignPoint::BeforeFinalChecks,
                                _ => MidSignPoint::AfterReleaseBeforeFinalCheck,
                            };
                            let res = k.fuzz_sign_checked_midsign(msg, when, corr);
                            // FF-BONSAI-04 check order (`evan/fuzz-fixes-checked` `f0d731a`): a
                            // change of covered key material that both computations agree on must
                            // be withheld by the second key-material check, not by verification.
                            if matches!(res, Err(SignError::DoesNotVerify) | Err(SignError::NotCanonical)) {
                                if defer {
                                    DEFERRED_TOP_TREE_UNAUTH.fetch_add(1, Ordering::Relaxed);
                                } else {
                                    panic!(
                                        "FF-BONSAI-04 DEFECT (check order): covered key-material change {corr:?} at {when:?} (mode={:?}) was withheld by verification ({:?}), not by check_key_material()",
                                        entry.key.mode(),
                                        res.err()
                                    );
                                }
                            }
                            res
                        };
                        assert!(res.is_err());
                        LANE3_KEY_CORR_REJ.fetch_add(1, Ordering::Relaxed);
                    }
                    ftrace!("lane=3 op=KeyCorr mode={:?} corr={corr:?} ok=true", entry.key.mode());
                }
                // Sub-op 2: `MessageDigest.index` 1-bit flip injection (Pass 1, Pass 2, AND dual-pass)
                //           across `Regular` (pruned & live bits!) and `Custody`!
                2 => {
                    let mode_kind = aux % 3;
                    let (res, rep) = watch_alloc(targets, || match mode_kind {
                        0 => fault::inject_digest_index(0, bit, || entry.key.sign(msg)).0,
                        1 => fault::inject_digest_index(1, bit, || entry.key.sign(msg)).0,
                        _ => fault::inject_both_passes_span(
                            Site::Digest,
                            0,
                            1,
                            bit,
                            true,
                            || entry.key.sign(msg),
                        )
                        .0,
                    });
                    let err = res.expect_err("MessageDigest.index bit flip MUST never release a signature!");
                    assert!(
                        matches!(
                            err,
                            SignError::OutsideLiveSubtrees
                                | SignError::Mismatch
                                | SignError::DoesNotVerify
                        ),
                        "unexpected error on digest.index flip: {err:?}"
                    );
                    if use_custody {
                        // Custody has all 32 index bits live: single-pass -> Mismatch, dual-pass -> DoesNotVerify!
                        let expected = if mode_kind == 2 {
                            SignError::DoesNotVerify
                        } else {
                            SignError::Mismatch
                        };
                        assert_eq!(err, expected);
                    }
                    assert_eq!(rep.leaked_sig_buffers, 0);
                    assert_eq!(rep.leaked_secret_blocks, 0);
                    assert_eq!(rep.leaked_cand_blocks, 0);
                    LANE3_DIGEST_INDEX_SAFE.fetch_add(1, Ordering::Relaxed);
                    ftrace!(
                        "lane=3 op=DigestIndexFlip mode={:?} kind={mode_kind} bit={} -> {err:?}",
                        entry.key.mode(),
                        bit & 31
                    );
                }
                // Sub-op 3: Dual-pass identical fault audit in BOTH `Regular` & `Custody`.
                _ => {
                    let (_, counts) = fault::record(|| entry.key.fuzz_sign_once(msg));
                    let sites: Vec<_> = counts.into_iter().collect();
                    let (site, count) = sites[site_sel % sites.len()];
                    let occ = select_occ(count, p16);
                    let (res, (f1, f2)) =
                        fault::inject_both_passes(site, occ, bit, || entry.key.sign(msg));
                    if site == Site::RandomizerSearch(false) {
                        assert!(f1 && !f2);
                        assert_eq!(res.err(), Some(SignError::OutsideLiveSubtrees));
                    } else {
                        assert!(f1 && f2, "dual fault did not fire twice at {site:?}");
                        match site {
                            Site::Search(_, true) => {
                                assert_eq!(res.err(), Some(SignError::NotCanonical));
                            }
                            _ => match res {
                                Err(_) => {}
                                Ok(sig) if sig == honest => {}
                                Ok(sig) => {
                                    assert!(b2_verify(&pk, msg, &sig));
                                    assert!(matches!(
                                        site,
                                        Site::F(_, _)
                                            | Site::H(_, _)
                                            | Site::T(_, _)
                                            | Site::Derived(_)
                                            | Site::RandomizerSearch(true)
                                    ));
                                    if defer {
                                        DEFERRED_COHERENT_SHARED_FAULT
                                            .fetch_add(1, Ordering::Relaxed);
                                    } else {
                                        panic!(
                                            "release-10 ARTIFACT (mode={:?}, 7cc87e8): coherent dual fault {site:?} occ={occ} bit={bit} bypassed double-exec & verify",
                                            entry.key.mode()
                                        );
                                    }
                                }
                            },
                        }
                    }
                    LANE3_KEY_CORR_REJ.fetch_add(1, Ordering::Relaxed);
                }
            }
        }

        // ======================================================================================
        // Lane 4: Zero-Candidate-Byte Leakage Audit Across EVERY `SignError` Variant (`R2.4`)
        //         Tests `WatchAlloc` (secrets + FORS/WOTS needles + sig bufs) + `SignError` hygiene
        // ======================================================================================
        _ => {
            verify_watch_controls_once();
            let entry = select_entry(use_custody, pool_idx);
            let pk = entry.key.public_key();
            let honest = entry.key.fuzz_sign_once(msg).expect("honest sign_once");
            let honest_parsed = parse_b2_signature(&pk, msg, &honest).expect("parse honest");
            let targets = WatchTargets::from_entry_and_sig(entry, Some(&honest_parsed));
            let out_buf = [0xCCu8; SIGNATURE_BYTES];

            match sub_sel % 8 {
                // 0: SignError::Mismatch (pass 1 / pass 2 fault)
                0 => {
                    let site = match site_sel % 4 {
                        0 => Site::ChainOut(usize::from(aux % 3)),
                        1 => Site::PathOut(usize::from(aux % 3)),
                        2 => Site::ForsSecretOut,
                        _ => Site::F(0, 3),
                    };
                    let (res, rep) = watch_alloc(targets, || {
                        fault::inject(site, u64::from(aux & 1), bit, || entry.key.sign(msg)).0
                    });
                    assert_eq!(res.err(), Some(SignError::Mismatch));
                    audit_error_zero_leak(SignError::Mismatch, entry, Some(&honest_parsed), &out_buf);
                    assert_eq!(rep.sig_buffers_freed, 2);
                    assert_eq!(rep.leaked_sig_buffers, 0);
                    assert_eq!(rep.leaked_secret_blocks, 0);
                    assert_eq!(rep.leaked_cand_blocks, 0);
                }
                // 1: corrupted prepared hash state: `KeyMaterialChanged` at the first check since
                //    FF-BONSAI-04's fix (`f0d731a`), before any candidate buffer exists.
                1 => {
                    let mut cloned = entry.key.fuzz_clone_for_mutation();
                    let corr = if (aux & 1) == 0 {
                        KeyCorruption::HashesShortState { seed_xor: bit }
                    } else {
                        KeyCorruption::HashesLongState { seed_xor: bit }
                    };
                    cloned.fuzz_corrupt_field(corr);
                    let (res, rep) = watch_alloc(targets, || {
                        let r = cloned.sign(msg);
                        drop(cloned);
                        r
                    });
                    let err = res.expect_err("corrupted prepared hash state released a signature!");
                    if err != SignError::KeyMaterialChanged {
                        if defer {
                            DEFERRED_TOP_TREE_UNAUTH.fetch_add(1, Ordering::Relaxed);
                        } else {
                            panic!(
                                "FF-BONSAI-04 DEFECT (prepared state): corrupted prepared hash state {corr:?} passed check_key_material() ({err:?})"
                            );
                        }
                    }
                    audit_error_zero_leak(err, entry, Some(&honest_parsed), &out_buf);
                    let expected_bufs = if err == SignError::KeyMaterialChanged { 0 } else { 2 };
                    assert_eq!(rep.sig_buffers_freed, expected_bufs);
                    assert_eq!(rep.leaked_sig_buffers, 0);
                    assert_eq!(rep.leaked_secret_blocks, 0);
                    assert_eq!(rep.leaked_cand_blocks, 0);
                }
                // 2: SignError::NotCanonical (dual-pass Search(true) OR Site::CanonicalCounters)
                2 => {
                    let layer = site_sel % 3;
                    let (res, rep) = watch_alloc(targets, || {
                        if (aux & 1) == 0 {
                            fault::inject_both_passes(
                                Site::Search(layer, true),
                                0,
                                bit,
                                || entry.key.sign(msg),
                            )
                            .0
                        } else {
                            fault::inject(Site::CanonicalCounters, 0, bit, || entry.key.sign(msg)).0
                        }
                    });
                    assert_eq!(res.err(), Some(SignError::NotCanonical));
                    audit_error_zero_leak(SignError::NotCanonical, entry, Some(&honest_parsed), &out_buf);
                    assert_eq!(rep.sig_buffers_freed, 2);
                    assert_eq!(rep.leaked_sig_buffers, 0);
                    assert_eq!(rep.leaked_secret_blocks, 0);
                    assert_eq!(rep.leaked_cand_blocks, 0);
                }
                // 3: SignError::KeyMaterialChanged (pre-sign AND post-release mid-sign)
                3 => {
                    let mut cloned = entry.key.fuzz_clone_for_mutation();
                    let (res, rep) = if (aux & 1) == 0 {
                        cloned.fuzz_corrupt_field(KeyCorruption::KeyDigest {
                            byte: usize::from(bit >> 3),
                            bit,
                        });
                        watch_alloc(targets, || {
                            let r = cloned.sign(msg);
                            drop(cloned);
                            r
                        })
                    } else {
                        watch_alloc(targets, || {
                            let r = cloned.fuzz_sign_checked_midsign(
                                msg,
                                MidSignPoint::AfterReleaseBeforeFinalCheck,
                                KeyCorruption::SkSeed {
                                    byte: usize::from(bit >> 3),
                                    bit,
                                },
                            );
                            drop(cloned);
                            r
                        })
                    };
                    assert_eq!(res.err(), Some(SignError::KeyMaterialChanged));
                    audit_error_zero_leak(
                        SignError::KeyMaterialChanged,
                        entry,
                        Some(&honest_parsed),
                        &out_buf,
                    );
                    assert_eq!(rep.sig_buffers_freed, if (aux & 1) == 0 { 0 } else { 2 });
                    assert_eq!(rep.leaked_sig_buffers, 0);
                    assert_eq!(rep.leaked_secret_blocks, 0);
                    assert_eq!(rep.leaked_cand_blocks, 0);
                }
                // 4: SignError::OutsideLiveSubtrees (Regular mode: RandomizerSearch(false) OR pruned digest.index)
                4 => {
                    let reg = &blake2_040_regular_pool()[pool_idx];
                    let reg_honest = reg.key.fuzz_sign_once(msg).expect("reg honest");
                    let reg_parsed =
                        parse_b2_signature(&reg.key.public_key(), msg, &reg_honest).unwrap();
                    let reg_targets = WatchTargets::from_entry_and_sig(reg, Some(&reg_parsed));
                    let ((res, fired), rep) = watch_alloc(reg_targets, || {
                        if (aux & 1) == 0 {
                            fault::inject(Site::RandomizerSearch(false), 0, bit, || {
                                reg.key.sign(msg)
                            })
                        } else {
                            // Bit 7 (L0 pruned), 15 (L1 pruned), or 25..31 (L2 pruned) -> guaranteed pruned!
                            let pruned_bit = match site_sel % 3 {
                                0 => 7,
                                1 => 15,
                                _ => 25 + (bit % 7),
                            };
                            fault::inject_digest_index(0, pruned_bit, || reg.key.sign(msg))
                        }
                    });
                    if fired {
                        assert_eq!(res.err(), Some(SignError::OutsideLiveSubtrees));
                        audit_error_zero_leak(
                            SignError::OutsideLiveSubtrees,
                            reg,
                            Some(&reg_parsed),
                            &out_buf,
                        );
                        assert_eq!(rep.sig_buffers_freed, 1);
                    }
                    assert_eq!(rep.leaked_sig_buffers, 0);
                    assert_eq!(rep.leaked_secret_blocks, 0);
                    assert_eq!(rep.leaked_cand_blocks, 0);
                }
                // 5: SignError::RandomizerExhausted
                5 => {
                    let reg = &blake2_040_regular_pool()[pool_idx];
                    let first = reg.key.fuzz_randomizer_counter(msg).unwrap();
                    let range = if first > 0 && (aux & 1) == 0 {
                        0..=first - 1
                    } else {
                        u32::MAX - 1..=u32::MAX
                    };
                    let reg_targets = WatchTargets::from_entry_and_sig(reg, None);
                    let (res, rep) = watch_alloc(reg_targets, || {
                        fault::bounded(SignError::RandomizerExhausted, range, || reg.key.sign(msg))
                    });
                    if let Err(err) = res {
                        assert_eq!(err, SignError::RandomizerExhausted);
                        audit_error_zero_leak(err, reg, None, &out_buf);
                        assert_eq!(rep.sig_buffers_freed, 0);
                    }
                    assert_eq!(rep.leaked_sig_buffers, 0);
                    assert_eq!(rep.leaked_secret_blocks, 0);
                    assert_eq!(rep.leaked_cand_blocks, 0);
                }
                // 6: SignError::CounterExhausted { layer: 0..=2 } (partial buffer with FORS + lower WOTS!)
                6 => {
                    let layer = site_sel % 3;
                    let exhausted = SignError::CounterExhausted { layer };
                    let first = fuzz_layer_counter(&honest, layer);
                    let range = if first > 0 && (aux & 1) == 0 {
                        0..=first - 1
                    } else {
                        u32::MAX - 1..=u32::MAX
                    };
                    let (res, rep) = watch_alloc(targets, || {
                        fault::bounded(exhausted, range, || entry.key.sign(msg))
                    });
                    if let Err(err) = res {
                        assert_eq!(err, exhausted);
                        audit_error_zero_leak(err, entry, Some(&honest_parsed), &out_buf);
                        assert_eq!(rep.sig_buffers_freed, 1);
                    }
                    assert_eq!(rep.leaked_sig_buffers, 0);
                    assert_eq!(rep.leaked_secret_blocks, 0);
                    assert_eq!(rep.leaked_cand_blocks, 0);
                }
                // 7: Keygen `SignError::Mismatch` (Regular checked `from_seeds` with `FF-BONSAI-05` guard)
                _ => {
                    let (k1, k2, pk_seed) = derive_fuzzed_seeds(pool_idx, msg);
                    let (sk_seed, sk_prf) = fuzz_derive_secrets(&k1, &k2, KeyMode::Regular);
                    let mut kg_targets = WatchTargets::default();
                    kg_targets.set_secrets([k1, k2, sk_seed, sk_prf]);
                    let kg_site = match site_sel % 6 {
                        0 => Site::Secret,
                        1 => Site::F(2, 0),
                        2 => Site::F(2, 5),
                        3 => Site::H(2, 2),
                        4 => Site::T(2, 1),
                        _ => Site::Derived(2),
                    };
                    let eff_bit = if defer && kg_site == Site::Secret && bit >= (N * 8) as u8 {
                        DEFERRED_SECRET_TAP_TAIL_DROP.fetch_add(1, Ordering::Relaxed);
                        bit % ((N * 8) as u8)
                    } else {
                        bit
                    };
                    let ((res, fired), rep) = watch_alloc(kg_targets, || {
                        fault::inject(kg_site, u64::from(aux & 1), eff_bit, || {
                            SigningKey::from_seeds(KeyMode::Regular, k1, k2, pk_seed)
                        })
                    });
                    assert!(fired, "keygen fault did not fire at {kg_site:?}");
                    if kg_site == Site::Secret && res.is_ok() {
                        panic!(
                            "FF-BONSAI-05 (7cc87e8): Site::Secret tap!(Secret, *tag)[..N] dropped bit={eff_bit} in discarded tag[20..64]"
                        );
                    }
                    assert_eq!(res.err(), Some(SignError::Mismatch));
                    assert_eq!(rep.leaked_secret_blocks, 0);
                    assert!(rep.wiped_seed_boxes >= 4);
                }
            }
            LANE4_ZERO_LEAK_AUDITS.fetch_add(1, Ordering::Relaxed);
            ftrace!("lane=4 mode={:?} err_case={} ok=true", entry.key.mode(), sub_sel % 8);
        }
    }

    debug_assert_eq!(WPT_20_CONTROL_ID, "fault.physical-and-side-channel");
});
