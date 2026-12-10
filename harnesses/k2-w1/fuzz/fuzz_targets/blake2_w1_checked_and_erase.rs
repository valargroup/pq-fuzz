//! Target #33 (`blake2_w1_checked_and_erase`, `release-1..15`, `key-7`):
//! Closes Blind Spot #5 by fuzzing `zpq-blake2-160 0.3.0` (`bonsai.tf-zips45-checked @ 7cc87e8`,
//! combining checked signing #23 as the only public path, key erasure #25, canonical-counter
//! enforcement #47, and restored BLAKE2b parents #45) across four modes:
//!
//! - Mode A (`release-1`, `release-6`, `release-7`): Checked keygen & sign parity against internal
//!   single-pass paths, determinism, `verify` & `is_canonical` parity against clean-room BLAKE2
//!   oracle (`tool-10`), KAT cross-checks, `SignError` formatting & size hygiene, and STRICT
//!   non-minimal counter rejection (`SignError::NotCanonical`, fixed in `b99ca0e`/`7cc87e8`).
//! - Mode B (`release-2..5`, `release-15`): Single transient fault injection across ALL 16 fault
//!   site classes (`Secret`, `F`, `T`, `Derived`, `RandomizerSearch`, `Digest`, `Search`,
//!   `Digits`, `RandomizerOut`, `ForsSecretOut`, `ForsPathOut`, `CounterOut`, `ChainOut`,
//!   `PathOut`, `KeyMaterialCheck`, `CanonicalCounters`) in keygen, pass 1, and pass 2; strict
//!   non-panicking `Err(SignError::OutsideLiveSubtrees)` check on `Site::RandomizerSearch(false)`
//!   (fixed in `16e477e`); arbitrary `[0..SIGNATURE_BYTES)` & length byte-diff checks; pass-1/pass-2
//!   isolation; and exact exhausted-search boundaries (`0..=first-1`, `0..=first`,
//!   `u32::MAX-1..=u32::MAX`).
//! - Mode C (`release-5`, `release-6`, `release-8`, `release-9`, `release-10`): Pre-sign and
//!   mid-sign corruption across ALL 9 `SigningKey` fields (`Mode`, `SkSeed`, `SkPrf`,
//!   `HashesPkSeed`, `HashesShortState`, `HashesLongState`, `PublicKey`, `KeyDigest`,
//!   `TopTreeNode`) including strict non-panicking mid-sign `KeyMode` flips (fixed in `16e477e`),
//!   `Site::KeyMaterialCheck` check-#1 bypass caught by check #2 (`cbb5ccd`), STRICT dual-pass
//!   `Site::Search(layer, true)` -> `Err(SignError::NotCanonical)` (`b99ca0e`), plus synchronized
//!   dual-pass identical fault injection.
//! - Mode D (`key-7`, `release-13`): Live `#[global_allocator]` watching probe verifying heap
//!   erasure of secret seed boxes, derived secrets, key-equivalent `KeyedBlake2b` chaining states,
//!   and complete/partial candidate signature buffers across honest runs, faulted failures,
//!   `NotCanonical` rejections, `OutsideLiveSubtrees` errors, exhausted searches, and mid-sign
//!   aborts.
//!
//! - Strict default mode: surfaces every real defect in `zpq-blake2-160 0.3.0 @ 7cc87e8`.
//! - Companion mode (`FUZZ_DEFER_KNOWN_BUGS=1`): defers & counts confirmed still-open defects
//!   (`FF-BONSAI-04`, `FF-BONSAI-05`, `release-10`) so deep fuzzing keeps exploring all remaining
//!   invariants (`FF-BONSAI-01`, `FF-BONSAI-02`, `FF-BONSAI-03` are all strictly asserted!).
//! - Trace mode (`FUZZ_TRACE=1`): prints every decoded mode, op, site, and outcome to stderr.
#![no_main]

use core::cell::Cell;
use core::hint::black_box;
use k2_w1_fuzz_support::{
    blake2_040_kats, blake2_040_pool_seeds, blake2_040_regular_pool,
    cand_blake2_040::{
        self,
        backend::{fuzz_verify_keyed_wipe, KeyedProbe},
        fault::{self, Site},
        params::{N, PUBLIC_KEY_BYTES, SIGNATURE_BYTES, WOTS_DIGIT_SUM},
        sign::{fuzz_derive_secrets, fuzz_layer_counter},
        KeyCorruption, KeyMode, MidSignPoint, SignError, SigningKey,
    },
    defer_known_bugs,
    oracle::blake2_otk::{b2_is_canonical, b2_verify},
    register_exit_reporter, trace_enabled, POOL_SIZE, WPT_20_CONTROL_ID, WPT_20_STATUS,
};
use libfuzzer_sys::fuzz_target;
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Once;

// ========================= Watching Global Allocator (Mode D: key-7 / release-13) =========================

#[derive(Clone, Copy)]
struct WatchTargets {
    secrets: [[u8; N]; 4],
    check_keyed: bool,
    keyed_box_size: usize,
    keyed_state_needle: [u8; 32],
}

impl Default for WatchTargets {
    fn default() -> Self {
        Self {
            secrets: [[0u8; N]; 4],
            check_keyed: false,
            keyed_box_size: 0,
            keyed_state_needle: [0u8; 32],
        }
    }
}

thread_local! {
    static WATCHING: Cell<bool> = const { Cell::new(false) };
    static WATCH_TARGETS: Cell<WatchTargets> = const { Cell::new(WatchTargets {
        secrets: [[0u8; N]; 4],
        check_keyed: false,
        keyed_box_size: 0,
        keyed_state_needle: [0u8; 32],
    }) };
}

/// Counts captured while `WATCHING == true`:
/// [0] wiped 20B seed boxes (all zeros)
/// [1] freed blocks containing any secret (`K1`, `K2`, `SK.seed`, `SK.prf`)
/// [2] freed `SIGNATURE_BYTES` candidate buffers
/// [3] freed `SIGNATURE_BYTES` candidate buffers containing any non-zero byte
/// [4] freed `Box<KeyedProbe>` blocks
/// [5] freed blocks containing the live 32B keyed `Blake2bVarCore` chaining state
static WATCH_FREED: [AtomicUsize; 6] = [const { AtomicUsize::new(0) }; 6];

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
            let leaked_secret = block.len() >= N
                && block.windows(N).any(|w| {
                    targets
                        .secrets
                        .iter()
                        .any(|s| *s != [0u8; N] && s.as_slice() == w)
                });
            let is_sig_buf = block.len() == SIGNATURE_BYTES;
            let leaked_sig = is_sig_buf && block.iter().any(|&b| b != 0);
            let is_keyed_box = targets.check_keyed && block.len() == targets.keyed_box_size;
            let leaked_keyed_state = targets.check_keyed
                && block.len() >= 32
                && targets.keyed_state_needle != [0u8; 32]
                && block
                    .windows(32)
                    .any(|w| w == targets.keyed_state_needle.as_slice());

            let flags = [
                wiped_seed_box,
                leaked_secret,
                is_sig_buf,
                leaked_sig,
                is_keyed_box,
                leaked_keyed_state,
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
    keyed_boxes_freed: usize,
    leaked_keyed_state_blocks: usize,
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
        keyed_boxes_freed: WATCH_FREED[4].load(Ordering::Relaxed),
        leaked_keyed_state_blocks: WATCH_FREED[5].load(Ordering::Relaxed),
    };
    (res, report)
}

/// Positive/negative control verifying `WatchAlloc` catches unwiped secrets, signatures, and
/// keyed states under `opt-level = 3` + ASan.
fn verify_watch_controls_once() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let secret = [0x3Au8; N];
        let mut targets = WatchTargets::default();
        targets.secrets[0] = secret;

        let (_, rep_leak) = watch_alloc(targets, || drop(black_box(Box::new(secret))));
        assert_eq!(
            rep_leak.leaked_secret_blocks, 1,
            "WatchAlloc negative control failed to detect unwiped secret Box"
        );

        let (_, rep_clean) = watch_alloc(targets, || drop(black_box(Box::new([0u8; N]))));
        assert_eq!(rep_clean.wiped_seed_boxes, 1);
        assert_eq!(rep_clean.leaked_secret_blocks, 0);

        let (_, rep_sig) = watch_alloc(WatchTargets::default(), || {
            drop(black_box(vec![0xA5u8; SIGNATURE_BYTES]))
        });
        assert_eq!(rep_sig.sig_buffers_freed, 1);
        assert_eq!(
            rep_sig.leaked_sig_buffers, 1,
            "WatchAlloc negative control failed to detect unwiped signature buffer"
        );
    });
}

// ======================================= Telemetry =======================================

static RUNS: AtomicU64 = AtomicU64::new(0);
static MODE_A_HONEST_PARITY: AtomicU64 = AtomicU64::new(0);
static MODE_A_KEYGEN_PARITY: AtomicU64 = AtomicU64::new(0);
static MODE_A_NONCANON_REJECTED: AtomicU64 = AtomicU64::new(0);
static MODE_A_KAT_CHECKS: AtomicU64 = AtomicU64::new(0);
static MODE_B_PASS1_WITHHELD: AtomicU64 = AtomicU64::new(0);
static MODE_B_PASS2_WITHHELD: AtomicU64 = AtomicU64::new(0);
static MODE_B_KEYGEN_WITHHELD: AtomicU64 = AtomicU64::new(0);
static MODE_B_BYTE_DIFF_AND_ISOLATION: AtomicU64 = AtomicU64::new(0);
static MODE_B_EXHAUSTED_BOUNDARIES: AtomicU64 = AtomicU64::new(0);
static MODE_B_NEG_CTRL_VALID_CHANGED: AtomicU64 = AtomicU64::new(0);
static MODE_B_RAND_OUTSIDE_OK: AtomicU64 = AtomicU64::new(0);
static MODE_C_KEY_MUT_REJECTED: AtomicU64 = AtomicU64::new(0);
static MODE_C_KEY_CHECK_SITE_OK: AtomicU64 = AtomicU64::new(0);
static MODE_C_MIDSIGN_MUT_REJECTED: AtomicU64 = AtomicU64::new(0);
static MODE_C_HASH_STATE_CAUGHT_BY_VERIFY: AtomicU64 = AtomicU64::new(0);
static MODE_C_DUAL_SEARCH_NOT_CANONICAL: AtomicU64 = AtomicU64::new(0);
static MODE_C_DUAL_NONCOHERENT_REJECTED: AtomicU64 = AtomicU64::new(0);
static MODE_D_ERASE_LIFECYCLE_OK: AtomicU64 = AtomicU64::new(0);
static MODE_D_ERASE_FAIL_KEYGEN_OK: AtomicU64 = AtomicU64::new(0);
static MODE_D_ERASE_FAIL_SIGN_OK: AtomicU64 = AtomicU64::new(0);
static MODE_D_ERASE_PARTIAL_OK: AtomicU64 = AtomicU64::new(0);
static MODE_D_ERASE_KEYED_BLAKE2_OK: AtomicU64 = AtomicU64::new(0);

// Confirmed still-open defects in `zpq-blake2-160 0.3.0` (`7cc87e8`), deferred ONLY when
// `FUZZ_DEFER_KNOWN_BUGS=1` is set (`FF-BONSAI-01` fixed in `b99ca0e`, `FF-BONSAI-02` &
// `FF-BONSAI-03` fixed in `16e477e` — all three are now asserted strictly with no deferral!):
static DEFERRED_TOP_TREE_UNAUTH: AtomicU64 = AtomicU64::new(0);
static DEFERRED_TOP_TREE_OK_RELEASE: AtomicU64 = AtomicU64::new(0);
static DEFERRED_SECRET_TAP_TAIL_DROP: AtomicU64 = AtomicU64::new(0);
static DEFERRED_COHERENT_SHARED_FAULT: AtomicU64 = AtomicU64::new(0);

extern "C" fn report_reachability() {
    eprintln!(
        "[reachability] blake2_w1_checked_and_erase runs={} a_honest={} a_keygen={} a_noncanon_rej={} a_kat={} b_p1_withheld={} b_p2_withheld={} b_kg_withheld={} b_diff_iso={} b_exhaust={} b_neg_ctrl={} b_rand_outside={} c_key_rej={} c_kmc_site={} c_mid_rej={} c_hash_verify={} c_dual_not_canon={} c_dual_rej={} d_life={} d_fail_kg={} d_fail_sign={} d_partial={} d_keyed_mac={} def_top_unauth={} def_top_ok={} def_secret_tail={} def_shared_fault={} wpt20={}({})",
        RUNS.load(Ordering::Relaxed),
        MODE_A_HONEST_PARITY.load(Ordering::Relaxed),
        MODE_A_KEYGEN_PARITY.load(Ordering::Relaxed),
        MODE_A_NONCANON_REJECTED.load(Ordering::Relaxed),
        MODE_A_KAT_CHECKS.load(Ordering::Relaxed),
        MODE_B_PASS1_WITHHELD.load(Ordering::Relaxed),
        MODE_B_PASS2_WITHHELD.load(Ordering::Relaxed),
        MODE_B_KEYGEN_WITHHELD.load(Ordering::Relaxed),
        MODE_B_BYTE_DIFF_AND_ISOLATION.load(Ordering::Relaxed),
        MODE_B_EXHAUSTED_BOUNDARIES.load(Ordering::Relaxed),
        MODE_B_NEG_CTRL_VALID_CHANGED.load(Ordering::Relaxed),
        MODE_B_RAND_OUTSIDE_OK.load(Ordering::Relaxed),
        MODE_C_KEY_MUT_REJECTED.load(Ordering::Relaxed),
        MODE_C_KEY_CHECK_SITE_OK.load(Ordering::Relaxed),
        MODE_C_MIDSIGN_MUT_REJECTED.load(Ordering::Relaxed),
        MODE_C_HASH_STATE_CAUGHT_BY_VERIFY.load(Ordering::Relaxed),
        MODE_C_DUAL_SEARCH_NOT_CANONICAL.load(Ordering::Relaxed),
        MODE_C_DUAL_NONCOHERENT_REJECTED.load(Ordering::Relaxed),
        MODE_D_ERASE_LIFECYCLE_OK.load(Ordering::Relaxed),
        MODE_D_ERASE_FAIL_KEYGEN_OK.load(Ordering::Relaxed),
        MODE_D_ERASE_FAIL_SIGN_OK.load(Ordering::Relaxed),
        MODE_D_ERASE_PARTIAL_OK.load(Ordering::Relaxed),
        MODE_D_ERASE_KEYED_BLAKE2_OK.load(Ordering::Relaxed),
        DEFERRED_TOP_TREE_UNAUTH.load(Ordering::Relaxed),
        DEFERRED_TOP_TREE_OK_RELEASE.load(Ordering::Relaxed),
        DEFERRED_SECRET_TAP_TAIL_DROP.load(Ordering::Relaxed),
        DEFERRED_COHERENT_SHARED_FAULT.load(Ordering::Relaxed),
        WPT_20_CONTROL_ID,
        WPT_20_STATUS,
    );
}

macro_rules! ftrace {
    ($($arg:tt)*) => {
        if trace_enabled() {
            eprintln!("[trace] {}", format_args!($($arg)*));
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

fn derive_fuzzed_seeds(pool_idx: usize, seed_bytes: &[u8]) -> ([u8; N], [u8; N], [u8; N]) {
    let (mut k1, mut k2, mut pk) = blake2_040_pool_seeds(pool_idx);
    for (idx, &b) in seed_bytes.iter().enumerate() {
        match idx % 3 {
            0 => k1[idx % N] ^= b,
            1 => k2[idx % N] ^= b,
            _ => pk[idx % N] ^= b,
        }
    }
    // Keep secret inputs strictly non-zero so the watching allocator can never confuse a
    // zeroized `[0; 20]` block with a real secret input.
    if k1 == [0u8; N] {
        k1[0] = 0xA5;
    }
    if k2 == [0u8; N] {
        k2[0] = 0x5A;
    }
    (k1, k2, pk)
}

fn check_sign_error_formatting_hygiene(secrets: &[[u8; N]; 4]) {
    assert!(
        core::mem::size_of::<SignError>() <= 16,
        "SignError carries unexpected payload bytes (size={})",
        core::mem::size_of::<SignError>()
    );
    let errors = [
        SignError::KeyMaterialChanged,
        SignError::RandomizerExhausted,
        SignError::CounterExhausted { layer: 0 },
        SignError::CounterExhausted { layer: 1 },
        SignError::CounterExhausted { layer: 2 },
        SignError::Mismatch,
        SignError::DoesNotVerify,
        SignError::NotCanonical,
        SignError::OutsideLiveSubtrees,
    ];
    for err in errors {
        let dbg = format!("{err:?}");
        let disp = format!("{err}");
        for s in secrets {
            let hex: String = s.iter().map(|b| format!("{b:02x}")).collect();
            assert!(!dbg.contains(&hex), "key-7: SignError Debug leaked secret");
            assert!(
                !disp.contains(&hex),
                "key-7: SignError Display leaked secret"
            );
        }
    }
}

/// Captures 32 consecutive bytes of the live keyed `Blake2bVarCore` chaining state inside
/// `Box<KeyedProbe>` in a layout-independent way by diffing against a second box keyed with
/// a different key under the exact same prefix.
fn extract_live_keyed_chaining_needle(
    mac: &KeyedProbe,
    key: &[u8],
    prefix: &[u8],
    extra: &[u8],
) -> [u8; 32] {
    let mut alt_key = key.to_vec();
    alt_key[0] ^= 0xFF;
    let mut other = KeyedProbe::new_boxed(&alt_key, prefix);
    if !extra.is_empty() {
        other.update(extra);
    }
    let size = core::mem::size_of::<KeyedProbe>();
    // SAFETY: `KeyedProbe` lives on zero-initialized heap memory (`WatchAlloc::alloc_zeroed`)
    // and both references are valid for `size` bytes.
    let bytes_a =
        unsafe { core::slice::from_raw_parts((mac as *const KeyedProbe).cast::<u8>(), size) };
    let bytes_b = unsafe {
        core::slice::from_raw_parts((&*other as *const KeyedProbe).cast::<u8>(), size)
    };

    // Find a 32-byte aligned window where all four 8-byte lanes differ (the 64B chaining state `h`).
    for off in (0..=size.saturating_sub(32)).step_by(8) {
        let a = &bytes_a[off..off + 32];
        let b = &bytes_b[off..off + 32];
        let all_lanes_differ = (0..4).all(|lane| a[lane * 8..(lane + 1) * 8] != b[lane * 8..(lane + 1) * 8]);
        if all_lanes_differ && a != [0u8; 32] {
            return a.try_into().unwrap();
        }
    }
    panic!("failed to locate 32B keyed Blake2bVarCore chaining state inside KeyedProbe");
}

fuzz_target!(|data: &[u8]| {
    register_exit_reporter(report_reachability);
    RUNS.fetch_add(1, Ordering::Relaxed);

    if data.len() < 8 {
        return;
    }

    let defer = defer_known_bugs();
    let mode_sel = data[0] % 4; // 0=Mode A, 1=Mode B, 2=Mode C, 3=Mode D
    let sub_sel = data[1];
    let pool_idx = usize::from(data[2]) % POOL_SIZE;
    let site_sel = usize::from(data[3]);
    let p16 = u16::from_le_bytes([data[4], data[5]]);
    let bit = data[6];
    let aux = data[7];
    let msg = &data[8..data.len().min(72)];

    match mode_sel {
        // ======================================================================================
        // Mode A: Honest parity, determinism, KAT vectors, and canonicality (`release-6`, `release-7`)
        // ======================================================================================
        0 => {
            let entry = &blake2_040_regular_pool()[pool_idx];
            let pk = entry.key.public_key();
            match sub_sel % 4 {
                // Honest checked `sign` vs single-pass parity + determinism + verify + is_canonical + bitflip rejection.
                0 => {
                    let sig_checked_1 = entry
                        .key
                        .sign(msg)
                        .expect("honest sign must succeed");
                    let sig_checked_2 = entry
                        .key
                        .sign(msg)
                        .expect("honest sign must be deterministic");
                    let sig_unchecked = entry
                        .key
                        .fuzz_sign_once(msg)
                        .expect("honest single-pass sign_once must succeed");
                    assert_eq!(sig_checked_1, sig_checked_2, "release-7: non-deterministic sign");
                    assert_eq!(sig_checked_1, sig_unchecked, "release-7: sign != sign_once");
                    assert!(
                        cand_blake2_040::verify(&pk, msg, &sig_checked_1),
                        "honest signature failed verify"
                    );
                    assert!(
                        b2_verify(&pk, msg, &sig_checked_1),
                        "honest signature failed clean-room BLAKE2 verify"
                    );
                    assert!(
                        cand_blake2_040::is_canonical(&pk, msg, &sig_checked_1),
                        "honest signature failed is_canonical"
                    );
                    assert!(
                        b2_is_canonical(&pk, msg, &sig_checked_1),
                        "honest signature failed clean-room BLAKE2 is_canonical"
                    );

                    // 1-bit signature mutation rejected by both product and clean-room verifiers.
                    let mut flipped = sig_checked_1;
                    flipped[usize::from(p16) % SIGNATURE_BYTES] ^= 1u8 << (bit & 7);
                    assert!(!cand_blake2_040::verify(&pk, msg, &flipped));
                    assert!(!b2_verify(&pk, msg, &flipped));
                    assert!(!cand_blake2_040::is_canonical(&pk, msg, &flipped));
                    assert!(!b2_is_canonical(&pk, msg, &flipped));

                    // Wrong-length signature/pk rejected cleanly without panic.
                    assert!(!cand_blake2_040::verify(&pk, msg, &sig_checked_1[..SIGNATURE_BYTES - 1]));
                    assert!(!b2_verify(&pk, msg, &sig_checked_1[..SIGNATURE_BYTES - 1]));
                    assert!(!cand_blake2_040::is_canonical(&pk[..PUBLIC_KEY_BYTES - 1], msg, &sig_checked_1));
                    assert!(!b2_is_canonical(&pk[..PUBLIC_KEY_BYTES - 1], msg, &sig_checked_1));

                    MODE_A_HONEST_PARITY.fetch_add(1, Ordering::Relaxed);
                    ftrace!("mode=A op=HonestParity pool={pool_idx} msg_len={} ok=true", msg.len());
                }
                // Fresh checked keygen vs single-build parity on fuzzed seeds.
                1 => {
                    let (k1, k2, pk_seed) = derive_fuzzed_seeds(pool_idx, msg);
                    let k_checked = SigningKey::from_seeds(KeyMode::Regular, k1, k2, pk_seed)
                        .expect("honest from_seeds must succeed");
                    let k_unchecked = SigningKey::fuzz_from_seeds_once(KeyMode::Regular, k1, k2, pk_seed);
                    assert_eq!(k_checked.mode(), KeyMode::Regular);
                    assert_eq!(k_checked.public_key(), k_unchecked.public_key());
                    assert_eq!(k_checked.fuzz_top_levels(), k_unchecked.fuzz_top_levels());

                    let sig = k_checked.sign(msg).expect("fresh key sign");
                    assert_eq!(
                        sig,
                        k_unchecked.fuzz_sign_once(msg).expect("fresh key sign_once")
                    );
                    assert!(cand_blake2_040::verify(&k_checked.public_key(), msg, &sig));
                    assert!(cand_blake2_040::is_canonical(&k_checked.public_key(), msg, &sig));

                    MODE_A_KEYGEN_PARITY.fetch_add(1, Ordering::Relaxed);
                    ftrace!("mode=A op=KeygenParity msg_len={} ok=true", msg.len());
                }
                // Non-minimal second-counter canonicality (`release-6`).
                2 => {
                    let target_layer = usize::from(aux % 3);
                    let skip_n = 1usize + usize::from((bit & 1) as usize);
                    let skipped = Cell::new(0usize);
                    let noncanon = entry.key.fuzz_sign_with(msg, |layer, clear, sum| {
                        if !(clear && sum == WOTS_DIGIT_SUM) {
                            return false;
                        }
                        if layer != target_layer {
                            return true;
                        }
                        let seen = skipped.get();
                        if seen < skip_n {
                            skipped.set(seen + 1);
                            false
                        } else {
                            true
                        }
                    });
                    assert!(
                        cand_blake2_040::verify(&pk, msg, &noncanon),
                        "permissive verifier must accept non-minimal counter in layer {target_layer}"
                    );
                    assert!(
                        b2_verify(&pk, msg, &noncanon),
                        "clean-room BLAKE2 verifier must accept non-minimal counter in layer {target_layer}"
                    );
                    assert!(
                        !cand_blake2_040::is_canonical(&pk, msg, &noncanon),
                        "is_canonical MUST reject non-minimal counter in layer {target_layer}"
                    );
                    assert!(
                        !b2_is_canonical(&pk, msg, &noncanon),
                        "clean-room BLAKE2 is_canonical MUST reject non-minimal counter in layer {target_layer}"
                    );

                    // `FF-BONSAI-01` (`bonsai#47`) FIXED in `b99ca0e`/`7cc87e8`: `SigningKey::sign()`'s
                    // release gate MUST strictly reject non-minimal counters with `Err(NotCanonical)`!
                    assert_eq!(
                        entry
                            .key
                            .fuzz_check_release_pair(msg, &noncanon, &noncanon)
                            .err(),
                        Some(SignError::NotCanonical),
                        "FF-BONSAI-01 REGRESSION (bonsai#47): release gate failed to return NotCanonical in layer {target_layer}"
                    );
                    // Faulting `Site::CanonicalCounters` on an honest sign MUST also return `NotCanonical`!
                    let (cc_res, cc_fired) =
                        fault::inject(Site::CanonicalCounters, 0, bit, || entry.key.sign(msg));
                    assert!(cc_fired, "Site::CanonicalCounters did not fire");
                    assert_eq!(
                        cc_res.err(),
                        Some(SignError::NotCanonical),
                        "Site::CanonicalCounters fault did not return NotCanonical"
                    );
                    MODE_A_NONCANON_REJECTED.fetch_add(1, Ordering::Relaxed);
                    ftrace!(
                        "mode=A op=NonMinimalCounter layer={target_layer} skip={skip_n} -> Rejected(NotCanonical)"
                    );
                }
                // KAT cross-check (`vectors/kat.json`) + `SignError` formatting hygiene (`key-7`).
                _ => {
                    let kats = blake2_040_kats();
                    if !kats.is_empty() {
                        let kat = &kats[usize::from(aux) % kats.len()];
                        let v = cand_blake2_040::verify(&kat.pk, &kat.msg, &kat.sig);
                        let c = cand_blake2_040::is_canonical(&kat.pk, &kat.msg, &kat.sig);
                        assert_eq!(v, kat.valid, "KAT verify mismatch on {}", kat.name);
                        assert_eq!(
                            v,
                            b2_verify(&kat.pk, &kat.msg, &kat.sig),
                            "KAT clean-room BLAKE2 verify mismatch on {}",
                            kat.name
                        );
                        let expected_canon = kat.valid && kat.name != "second-counter-in-layer-0";
                        assert_eq!(c, expected_canon, "KAT is_canonical mismatch on {}", kat.name);
                        assert_eq!(
                            c,
                            b2_is_canonical(&kat.pk, &kat.msg, &kat.sig),
                            "KAT clean-room BLAKE2 is_canonical mismatch on {}",
                            kat.name
                        );
                        MODE_A_KAT_CHECKS.fetch_add(1, Ordering::Relaxed);
                        ftrace!("mode=A op=KatCheck name={} valid={} canon={c}", kat.name, kat.valid);
                    }
                    check_sign_error_formatting_hygiene(&[
                        entry.first_secret,
                        entry.second_secret,
                        entry.derived_sk_seed,
                        entry.derived_sk_prf,
                    ]);
                }
            }
        }

        // ======================================================================================
        // Mode B: Single transient fault injection across ALL 16 site classes + byte-diff +
        //         pass isolation + exhausted search boundaries (`release-2..5`, `release-15`)
        // ======================================================================================
        1 => {
            let entry = &blake2_040_regular_pool()[pool_idx];
            let pk = entry.key.public_key();
            match sub_sel % 6 {
                // Pass 1 (0) or Pass 2 (1) single transient signing fault across ALL recorded sites.
                0 | 1 => {
                    let phase = sub_sel % 6;
                    let (honest_res, counts) = fault::record(|| entry.key.fuzz_sign_once(msg));
                    let honest = honest_res.expect("honest sign_once");
                    let sites: Vec<_> = counts.into_iter().collect();
                    assert!(!sites.is_empty());
                    let (site, count) = sites[site_sel % sites.len()];
                    let occ_in_pass = select_occ(count, p16);
                    let occurrence = if phase == 0 {
                        occ_in_pass
                    } else {
                        count + occ_in_pass
                    };

                    // `FF-BONSAI-02` was fixed in `16e477e`: `Site::RandomizerSearch(false)` MUST
                    // never panic and MUST return `Err(SignError::OutsideLiveSubtrees)` strictly!
                    let (res, fired) = fault::inject(site, occurrence, bit, || entry.key.sign(msg));
                    if phase == 1 || site == Site::RandomizerSearch(false) {
                        assert!(
                            fired,
                            "BLAKE2 0.4.0 fault did not fire at {site:?} phase={phase} occ={occurrence}"
                        );
                    }

                    if site == Site::RandomizerSearch(false) {
                        assert_eq!(
                            res.err(),
                            Some(SignError::OutsideLiveSubtrees),
                            "FF-BONSAI-02 REGRESSION: Site::RandomizerSearch(false) did not return OutsideLiveSubtrees (phase={phase} occ={occurrence})"
                        );
                        MODE_B_RAND_OUTSIDE_OK.fetch_add(1, Ordering::Relaxed);
                        if phase == 0 {
                            MODE_B_PASS1_WITHHELD.fetch_add(1, Ordering::Relaxed);
                        } else {
                            MODE_B_PASS2_WITHHELD.fetch_add(1, Ordering::Relaxed);
                        }
                        ftrace!(
                            "mode=B op=SingleFault phase={phase} site={site:?} occ={occurrence} -> Withheld(OutsideLiveSubtrees)"
                        );
                    } else {
                        match res {
                            Ok(sig) => {
                                assert_eq!(
                                    sig, honest,
                                    "release-3 VIOLATION (zpq-blake2-160 0.4.0): faulted sign released changed bytes at {site:?} occ={occurrence} bit={bit}"
                                );
                                // FF-BONSAI-R1 (`31c06bb`): every tapped `Digits` bit is live, so
                                // a fired single-pass flip must be withheld.
                                if fired && matches!(site, Site::Digits(_)) && !defer {
                                    panic!(
                                        "FF-BONSAI-R1 DEFECT: Digits flip bit={bit} at {site:?} occ={occurrence} was a no-op"
                                    );
                                }
                                ftrace!(
                                    "mode=B op=SingleFault phase={phase} site={site:?} occ={occurrence} -> HonestPassthrough"
                                );
                            }
                            Err(err) => {
                                if phase == 0 {
                                    MODE_B_PASS1_WITHHELD.fetch_add(1, Ordering::Relaxed);
                                } else {
                                    MODE_B_PASS2_WITHHELD.fetch_add(1, Ordering::Relaxed);
                                }
                                ftrace!(
                                    "mode=B op=SingleFault phase={phase} site={site:?} occ={occurrence} -> Withheld({err:?})"
                                );
                            }
                        }
                    }

                    // Negative control: single-pass unchecked `fuzz_sign_once()` under same fault.
                    if (aux & 3) == 0 && !matches!(site, Site::RandomizerSearch(_)) {
                        let (faulty_res, neg_fired) =
                            fault::inject(site, occ_in_pass, bit, || entry.key.fuzz_sign_once(msg));
                        if let Ok(faulty) = faulty_res {
                            if neg_fired
                                && faulty != honest
                                && cand_blake2_040::verify(&pk, msg, &faulty)
                            {
                                MODE_B_NEG_CTRL_VALID_CHANGED.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                }
                // Keygen Pass 1 (2) or Pass 2 (3) single transient fault across all 6 keygen site classes.
                2 | 3 => {
                    let phase = sub_sel % 6;
                    let (k1, k2, pk_seed) = derive_fuzzed_seeds(pool_idx, msg);
                    let (honest_key, counts) = fault::record(|| {
                        SigningKey::fuzz_from_seeds_once(KeyMode::Regular, k1, k2, pk_seed)
                    });
                    let sites: Vec<_> = counts.into_iter().collect();
                    let (site, count) = sites[site_sel % sites.len()];
                    let occ_in_pass = select_occ(count, p16);
                    let occurrence = if phase == 2 {
                        occ_in_pass
                    } else {
                        count + occ_in_pass
                    };

                    let (res, fired) = fault::inject(site, occurrence, bit, || {
                        SigningKey::from_seeds(KeyMode::Regular, k1, k2, pk_seed)
                    });
                    assert!(
                        fired,
                        "BLAKE2 0.4.0 keygen fault did not fire at {site:?} occ={occurrence}"
                    );
                    let withheld = res.is_err();
                    match res {
                        Ok(k) => {
                            assert_eq!(k.public_key(), honest_key.public_key());
                            assert_eq!(k.fuzz_top_levels(), honest_key.fuzz_top_levels());
                            if site == Site::Secret {
                                if defer && bit >= (N * 8) as u8 {
                                    DEFERRED_SECRET_TAP_TAIL_DROP.fetch_add(1, Ordering::Relaxed);
                                } else {
                                    panic!(
                                        "FF-BONSAI-05 DEFECT (zpq-blake2-160 0.4.0 6747f4c): Site::Secret tap!(Secret, *tag)[..N] dropped bit={bit} in discarded tag[20..64], leaving from_seeds() Ok"
                                    );
                                }
                            }
                        }
                        Err(e) => {
                            assert_eq!(e, SignError::Mismatch);
                            MODE_B_KEYGEN_WITHHELD.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    ftrace!(
                        "mode=B op=KeygenFault phase={phase} site={site:?} occ={occurrence} withheld={withheld}"
                    );
                }
                // Byte-diff across `[0..SIGNATURE_BYTES)` & length diff (`release-4`) + pass isolation (`release-2`).
                4 => {
                    let (honest_res, counts) = fault::record(|| entry.key.fuzz_sign_once(msg));
                    let honest = honest_res.expect("honest sign_once");
                    let off = usize::from(p16) % SIGNATURE_BYTES;
                    let mask = 1u8 << (bit & 7);
                    let (mut first, mut second) = (honest, honest);
                    if (bit & 0x80) == 0 {
                        first[off] ^= mask;
                    } else {
                        second[off] ^= mask;
                    }
                    assert_eq!(
                        entry.key.fuzz_check_release_pair(msg, &first, &second).err(),
                        Some(SignError::Mismatch),
                        "release-4 VIOLATION: 1-bit diff at offset {off} not rejected with Mismatch"
                    );
                    // Truncation & extension mismatch checks.
                    assert_eq!(
                        entry
                            .key
                            .fuzz_check_release_pair(msg, &honest[..SIGNATURE_BYTES - 1], &honest)
                            .err(),
                        Some(SignError::Mismatch)
                    );
                    let mut extended = honest.to_vec();
                    extended.push(0);
                    assert_eq!(
                        entry
                            .key
                            .fuzz_check_release_pair(msg, &honest, &extended)
                            .err(),
                        Some(SignError::Mismatch)
                    );

                    // Pass-1 fault isolation (`release-2`): faulting pass 1 (including
                    // `Site::RandomizerSearch(false)`) must not taint pass 2 or key state.
                    let all_sites: Vec<_> = counts.into_iter().collect();
                    let (site, count) = all_sites[site_sel % all_sites.len()];
                    let occ = select_occ(count, p16);
                    let (faulty_res, fired) =
                        fault::inject(site, occ, bit, || entry.key.fuzz_sign_once(msg));
                    assert!(fired);
                    if site == Site::RandomizerSearch(false) {
                        assert_eq!(faulty_res.err(), Some(SignError::OutsideLiveSubtrees));
                    }
                    let clean_p2 = entry
                        .key
                        .fuzz_sign_once(msg)
                        .expect("clean pass 2 must succeed");
                    assert_eq!(clean_p2, honest, "release-2 VIOLATION: pass-1 fault leaked into pass-2!");
                    assert_eq!(entry.key.public_key(), pk);
                    assert!(entry.key.fuzz_check_key_material().is_ok());

                    MODE_B_BYTE_DIFF_AND_ISOLATION.fetch_add(1, Ordering::Relaxed);
                    ftrace!("mode=B op=ByteDiffAndIsolation off={off} iso_site={site:?} ok=true");
                }
                // Exhausted counter search exact boundaries (`release-15`).
                _ => {
                    let honest = entry.key.fuzz_sign_once(msg).expect("honest sign_once");
                    let (exhausted, first) = match aux % 4 {
                        0 => (
                            SignError::RandomizerExhausted,
                            entry
                                .key
                                .fuzz_randomizer_counter(msg)
                                .expect("honest randomizer counter"),
                        ),
                        1 => (
                            SignError::CounterExhausted { layer: 0 },
                            fuzz_layer_counter(&honest, 0),
                        ),
                        2 => (
                            SignError::CounterExhausted { layer: 1 },
                            fuzz_layer_counter(&honest, 1),
                        ),
                        _ => (
                            SignError::CounterExhausted { layer: 2 },
                            fuzz_layer_counter(&honest, 2),
                        ),
                    };

                    if first > 0 {
                        let short = fault::bounded(exhausted, 0..=first - 1, || {
                            entry.key.sign(msg)
                        });
                        assert_eq!(
                            short.err(),
                            Some(exhausted),
                            "release-15 VIOLATION: short range 0..={} did not return {exhausted:?}",
                            first - 1
                        );
                    }
                    let exact = fault::bounded(exhausted, 0..=first, || entry.key.sign(msg));
                    assert_eq!(
                        exact,
                        Ok(honest),
                        "release-15 VIOLATION: exact range 0..={first} did not yield honest signature"
                    );
                    let tail = fault::bounded(exhausted, u32::MAX - 1..=u32::MAX, || {
                        entry.key.sign(msg)
                    });
                    match tail {
                        Err(e) => assert_eq!(e, exhausted),
                        Ok(sig) => assert!(
                            cand_blake2_040::verify(&pk, msg, &sig),
                            "release-15 VIOLATION: tail range released invalid signature"
                        ),
                    }
                    MODE_B_EXHAUSTED_BOUNDARIES.fetch_add(1, Ordering::Relaxed);
                    ftrace!("mode=B op=ExhaustedSearch target={exhausted:?} first={first} ok=true");
                }
            }
        }

        // ======================================================================================
        // Mode C: Key-material, prepared-state & top-tree mutations (pre-sign & mid-sign incl.
        //         KeyMode flip) + synchronized dual-pass common faults (`release-5,6,8,9,10`)
        // ======================================================================================
        2 => {
            let entry = &blake2_040_regular_pool()[pool_idx];
            let pk = entry.key.public_key();
            match sub_sel % 3 {
                // Key-material, prepared hash state, and top-tree mutations (pre-sign & mid-sign).
                0 => {
                    let field_sel = site_sel % 9;
                    let timing_sel = aux % 5; // 0=PreSign, 1=AfterPreCheck, 2=BetweenPasses, 3=BeforeFinalChecks, 4=AfterReleaseBeforeFinalCheck
                    let level_sel = usize::from(p16 >> 8);
                    let node_sel = usize::from(p16 & 0xff);
                    let byte_sel = usize::from(bit >> 3);

                    let mut k = entry.key.fuzz_clone_for_mutation();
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

                    if field_sel < 5 || field_sel == 8 {
                        // Authenticated long-lived key material fields (`release-8`).
                        if timing_sel == 0 {
                            k.fuzz_corrupt_field(corr);
                            assert_eq!(
                                k.sign(msg).err(),
                                Some(SignError::KeyMaterialChanged),
                                "release-8 VIOLATION: pre-sign corruption {corr:?} did not return KeyMaterialChanged"
                            );
                            MODE_C_KEY_MUT_REJECTED.fetch_add(1, Ordering::Relaxed);

                            // Exercise `Site::KeyMaterialCheck` (`cbb5ccd`):
                            // (1) Bypassing check #1 on a corrupted key MUST still fail (in
                            //     particular `SkPrf` and `KeyDigest` MUST be caught by check #2 as
                            //     `KeyMaterialChanged`, and `Mode` MUST NOT panic).
                            let (bypass_res, bypass_fired) =
                                fault::inject(Site::KeyMaterialCheck, 0, bit, || k.sign(msg));
                            assert!(bypass_fired, "Site::KeyMaterialCheck occ=0 did not fire");
                            assert!(
                                bypass_res.is_err(),
                                "release-8 VIOLATION: check-#1 bypass on {corr:?} released a signature!"
                            );
                            if matches!(
                                corr,
                                KeyCorruption::SkPrf { .. } | KeyCorruption::KeyDigest { .. }
                            ) {
                                assert_eq!(
                                    bypass_res.err(),
                                    Some(SignError::KeyMaterialChanged),
                                    "check-#1 bypass on {corr:?} was not caught by check #2!"
                                );
                            }
                            // (2) Faulting check #1 (occ=0) or check #2 (occ=1) on an intact key
                            //     MUST fail with `KeyMaterialChanged`.
                            let check_occ = u64::from(p16 & 1);
                            let (intact_res, intact_fired) = fault::inject(
                                Site::KeyMaterialCheck,
                                check_occ,
                                bit,
                                || entry.key.sign(msg),
                            );
                            assert!(intact_fired, "Site::KeyMaterialCheck occ={check_occ} did not fire on intact key");
                            assert_eq!(
                                intact_res.err(),
                                Some(SignError::KeyMaterialChanged),
                                "Site::KeyMaterialCheck fault on intact key did not return KeyMaterialChanged"
                            );
                            MODE_C_KEY_CHECK_SITE_OK.fetch_add(1, Ordering::Relaxed);
                            ftrace!("mode=C op=KeyMutPre corr={corr:?} kmc_bypass={:?} -> KeyMaterialChanged", bypass_res.err());
                        } else {
                            let when = match timing_sel {
                                1 => MidSignPoint::AfterPreCheck,
                                2 => MidSignPoint::BetweenPasses,
                                3 => MidSignPoint::BeforeFinalChecks,
                                _ => MidSignPoint::AfterReleaseBeforeFinalCheck,
                            };
                            // `FF-BONSAI-03` was fixed in `16e477e`: flipping Regular -> Custody
                            // mid-sign MUST NOT panic in `sibling_path()` and MUST return `Err(...)`
                            // (`OutsideLiveSubtrees`, `Mismatch`, `DoesNotVerify`, or `KeyMaterialChanged`).
                            let res = k.fuzz_sign_checked_midsign(msg, when, corr);
                            assert!(
                                res.is_err(),
                                "release-8 VIOLATION: mid-sign corruption {corr:?} at {when:?} released a signature!"
                            );
                            // FF-BONSAI-04 check order (`evan/fuzz-fixes-checked` `f0d731a`): a change of
                            // covered key material that both computations agree on must be withheld by
                            // the second key-material check, not by verification.
                            if matches!(res, Err(SignError::DoesNotVerify) | Err(SignError::NotCanonical)) {
                                if defer {
                                    DEFERRED_TOP_TREE_UNAUTH.fetch_add(1, Ordering::Relaxed);
                                } else {
                                    panic!(
                                        "FF-BONSAI-04 DEFECT (check order): covered key-material change {corr:?} at {when:?} was withheld by verification ({:?}), not by check_key_material()",
                                        res.err()
                                    );
                                }
                            }
                            MODE_C_MIDSIGN_MUT_REJECTED.fetch_add(1, Ordering::Relaxed);
                            ftrace!(
                                "mode=C op=KeyMutMid corr={corr:?} when={when:?} -> {:?}",
                                res.err()
                            );
                        }
                    } else if field_sel == 5 {
                        // Cached `self.top` tree node mutation (`release-9`, `FF-BONSAI-04`).
                        k.fuzz_corrupt_field(corr);
                        let pre_check = k.fuzz_check_key_material();
                        let res = k.sign(msg);
                        if pre_check.is_ok() {
                            // FF-BONSAI-04 decision: the top tree stays out of the key-material
                            // digest. An on-path change fails verification and an off-path change
                            // leaves the honest signature, so accept exactly those two outcomes.
                            match res {
                                Ok(sig) => {
                                    let honest = entry.key.sign(msg).expect("honest sign");
                                    assert_eq!(
                                        sig, honest,
                                        "CRITICAL: top-tree mutation {corr:?} released a CHANGED signature!"
                                    );
                                    assert!(cand_blake2_040::verify(&pk, msg, &sig));
                                    DEFERRED_TOP_TREE_OK_RELEASE.fetch_add(1, Ordering::Relaxed);
                                }
                                Err(e) => assert_eq!(
                                    e,
                                    SignError::DoesNotVerify,
                                    "top-tree mutation {corr:?} must fail verification or stay off the path"
                                ),
                            }
                            ftrace!(
                                "mode=C op=TopTreeMut corr={corr:?} pre_check=Ok sign={} (defer={defer})",
                                if res.is_ok() { "Ok" } else { "Err" }
                            );
                        } else {
                            MODE_C_KEY_MUT_REJECTED.fetch_add(1, Ordering::Relaxed);
                        }
                    } else {
                        // Prepared hash-state corruption (`Hashes::take_states`, `release-5`).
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
                                "FF-BONSAI-04 DEFECT (prepared state): corrupted prepared hash state {corr:?} passed check_key_material()"
                            );
                        }
                        MODE_C_HASH_STATE_CAUGHT_BY_VERIFY.fetch_add(1, Ordering::Relaxed);
                        ftrace!("mode=C op=PreparedHashState corr={corr:?} -> {:?}", res.err());
                    }
                }
                // Synchronized dual-pass identical fault injection (`release-6`, `release-10`).
                1 => {
                    let (honest_res, counts) = fault::record(|| entry.key.fuzz_sign_once(msg));
                    let honest = honest_res.expect("honest sign_once");
                    let sites: Vec<_> = counts.into_iter().collect();
                    // Bias 25% toward `Search(layer, true)` (`release-6`), 25% toward `Derived(layer)`
                    // (`release-10`), and 50% across ALL recorded site classes!
                    let (site, count) = match aux & 3 {
                        0 => (Site::Search(site_sel % 3, true), 1),
                        1 => (Site::Derived(site_sel & 1), 1),
                        _ => sites[site_sel % sites.len()],
                    };
                    let occ = select_occ(count, p16);
                    let (res, (f1, f2)) = fault::inject_both_passes(site, occ, bit, || {
                        entry.key.sign(msg)
                    });
                    if site == Site::RandomizerSearch(false) {
                        // `FF-BONSAI-02` fixed in `16e477e`: pass 1 returns
                        // `Err(SignError::OutsideLiveSubtrees)` immediately before pass 2 runs.
                        assert!(
                            f1 && !f2,
                            "expected pass-1 immediate exit on Site::RandomizerSearch(false) (f1={f1}, f2={f2})"
                        );
                        assert_eq!(
                            res.err(),
                            Some(SignError::OutsideLiveSubtrees),
                            "FF-BONSAI-02 REGRESSION: dual RandomizerSearch(false) did not return OutsideLiveSubtrees"
                        );
                        MODE_B_RAND_OUTSIDE_OK.fetch_add(1, Ordering::Relaxed);
                        MODE_C_DUAL_NONCOHERENT_REJECTED.fetch_add(1, Ordering::Relaxed);
                        ftrace!("mode=C op=DualFault site={site:?} -> OutsideLiveSubtrees");
                        return;
                    }
                    assert!(
                        f1 && f2,
                        "BLAKE2 0.4.0 dual fault did not fire in both passes ({site:?}, occ={occ}, f1={f1}, f2={f2})"
                    );
                    match site {
                        Site::Search(layer, true) => {
                            // `FF-BONSAI-01` (`bonsai#47`) FIXED in `b99ca0e`/`7cc87e8`: even when
                            // BOTH passes skip the smallest counter and agree on a verifier-valid
                            // later counter, `SigningKey::sign()` MUST strictly return `NotCanonical`!
                            assert_eq!(
                                res.err(),
                                Some(SignError::NotCanonical),
                                "FF-BONSAI-01 REGRESSION (bonsai#47, zpq-blake2-160 0.3.0 7cc87e8): dual-pass Search({layer}, true) was NOT rejected with NotCanonical!"
                            );
                            MODE_C_DUAL_SEARCH_NOT_CANONICAL.fetch_add(1, Ordering::Relaxed);
                            ftrace!(
                                "mode=C op=DualFault site={site:?} -> Rejected(NotCanonical)"
                            );
                        }
                        _ => match res {
                            Err(_) => {
                                MODE_C_DUAL_NONCOHERENT_REJECTED
                                    .fetch_add(1, Ordering::Relaxed);
                                ftrace!("mode=C op=DualFault site={site:?} -> Rejected");
                            }
                            Ok(sig) if sig == honest => {
                                ftrace!("mode=C op=DualFault site={site:?} -> NoOpHonest");
                            }
                            Ok(sig) => {
                                assert!(
                                    cand_blake2_040::verify(&pk, msg, &sig),
                                    "CRITICAL: sign released INVALID signature under dual fault {site:?}!"
                                );
                                assert!(
                                    matches!(
                                        site,
                                        Site::F(_, _)
                                            | Site::H(_, _)
                                            | Site::T(_, _)
                                            | Site::Derived(_)
                                            | Site::RandomizerSearch(true)
                                    ),
                                    "UNEXPECTED: non-coherent dual-pass site {site:?} bypassed verify!"
                                );
                                ftrace!(
                                    "mode=C op=DualFault site={site:?} -> CoherentSharedBypass (defer={defer})"
                                );
                                if defer {
                                    DEFERRED_COHERENT_SHARED_FAULT
                                        .fetch_add(1, Ordering::Relaxed);
                                } else {
                                    panic!(
                                        "release-10 ARTIFACT (zpq-blake2-160 0.3.0 7cc87e8): coherent dual-pass fault at {site:?} occ={occ} bit={bit} bypassed both passes & verify"
                                    );
                                }
                            }
                        },
                    }
                }
                // Targeted non-coherent dual-pass check (`Digest`, `Digits`, `Search(_, false)`, `*Out`):
                // MUST ALWAYS be rejected with `DoesNotVerify` (or be a no-op on unused digit bit 31).
                _ => {
                    let (honest_res, counts) = fault::record(|| entry.key.fuzz_sign_once(msg));
                    let honest = honest_res.expect("honest sign_once");
                    let noncoherent: Vec<_> = counts
                        .into_iter()
                        .filter(|(s, _)| {
                            matches!(
                                s,
                                Site::Digest
                                    | Site::Digits(_)
                                    | Site::Search(_, false)
                                    | Site::RandomizerOut
                                    | Site::ForsSecretOut
                                    | Site::ForsPathOut
                                    | Site::CounterOut(_)
                                    | Site::ChainOut(_)
                                    | Site::PathOut(_)
                            )
                        })
                        .collect();
                    let (site, count) = noncoherent[site_sel % noncoherent.len()];
                    let occ = select_occ(count, p16);
                    let (res, (f1, f2)) = fault::inject_both_passes(site, occ, bit, || {
                        entry.key.sign(msg)
                    });
                    assert!(f1 && f2, "non-coherent dual fault did not fire twice at {site:?}");
                    match res {
                        Err(e) => {
                            assert_eq!(
                                e,
                                SignError::DoesNotVerify,
                                "expected DoesNotVerify on non-coherent dual fault {site:?}, got {e:?}"
                            );
                            MODE_C_DUAL_NONCOHERENT_REJECTED.fetch_add(1, Ordering::Relaxed);
                        }
                        Ok(sig) => {
                            assert_eq!(
                                sig, honest,
                                "CRITICAL: non-coherent dual fault {site:?} bit={bit} released CHANGED signature!"
                            );
                        }
                    }
                    ftrace!("mode=C op=DualNonCoherent site={site:?} occ={occ} ok=true");
                }
            }
        }

        // ======================================================================================
        // Mode D: Key-equivalent secret & failed-candidate heap erasure (`key-7`, `release-13`)
        // ======================================================================================
        _ => {
            verify_watch_controls_once();
            let (k1, k2, pk_seed) = derive_fuzzed_seeds(pool_idx, msg);
            let (sk_seed, sk_prf) = fuzz_derive_secrets(&k1, &k2, KeyMode::Regular);
            assert_ne!(sk_seed, [0u8; N]);
            assert_ne!(sk_prf, [0u8; N]);
            let mut targets = WatchTargets::default();
            targets.secrets = [k1, k2, sk_seed, sk_prf];

            match sub_sel % 5 {
                // Full honest lifecycle: checked keygen -> checked sign -> drop key.
                0 => {
                    let (sig_ok, rep) = watch_alloc(targets, || {
                        let key = SigningKey::from_seeds(KeyMode::Regular, k1, k2, pk_seed)
                            .expect("honest from_seeds");
                        let sig = key.sign(msg).expect("honest sign");
                        let ok = cand_blake2_040::verify(&key.public_key(), msg, &sig);
                        drop(key);
                        ok
                    });
                    assert!(sig_ok);
                    assert_eq!(
                        rep.leaked_secret_blocks, 0,
                        "key-7 VIOLATION: freed block held secret seed during honest lifecycle!"
                    );
                    assert!(
                        rep.wiped_seed_boxes >= 4,
                        "key-7 VIOLATION: expected >= 4 wiped seed boxes (from_seeds builds 2 keys), got {}",
                        rep.wiped_seed_boxes
                    );
                    assert_eq!(
                        rep.sig_buffers_freed, 2,
                        "expected 2 freed candidate signature buffers from sign"
                    );
                    assert_eq!(
                        rep.leaked_sig_buffers, 0,
                        "release-13 VIOLATION: freed candidate signature buffer held non-zero bytes!"
                    );
                    MODE_D_ERASE_LIFECYCLE_OK.fetch_add(1, Ordering::Relaxed);
                    ftrace!("mode=D op=EraseLifecycle wiped_boxes={} sig_bufs=2 ok=true", rep.wiped_seed_boxes);
                }
                // Failed `from_seeds` (injected keygen fault -> Mismatch) erases both keys.
                1 => {
                    let kg_site = match site_sel % 6 {
                        0 => Site::Secret,
                        1 => Site::F(2, 0),
                        2 => Site::F(2, 5),
                        3 => Site::H(2, 2),
                        4 => Site::T(2, 1),
                        _ => Site::Derived(2),
                    };
                    // `FF-BONSAI-05`: `tap!(Secret, *tag)[..N]` in `src/sign.rs:58` taps the 64B
                    // BLAKE2b tag before truncating to N=20 bytes (160 bits), so `bit >= 160`
                    // flips discarded tail bytes `tag[20..32]` and leaves `from_seeds()` Ok.
                    // In strict mode we pass raw `bit` so `FF-BONSAI-05` surfaces directly; in
                    // companion-soak mode (`defer == true`) we count it and mask `bit % 160` so
                    // failed-keygen heap erasure keeps running.
                    let eff_bit = if defer && kg_site == Site::Secret && bit >= (N * 8) as u8 {
                        DEFERRED_SECRET_TAP_TAIL_DROP.fetch_add(1, Ordering::Relaxed);
                        bit % ((N * 8) as u8)
                    } else {
                        bit
                    };
                    let ((res, fired), rep) = watch_alloc(targets, || {
                        fault::inject(kg_site, u64::from(aux % 2), eff_bit, || {
                            SigningKey::from_seeds(KeyMode::Regular, k1, k2, pk_seed)
                        })
                    });
                    assert!(fired, "keygen erasure probe fault did not fire at {kg_site:?}");
                    if kg_site == Site::Secret && res.is_ok() {
                        panic!(
                            "FF-BONSAI-05 DEFECT (zpq-blake2-160 0.4.0 6747f4c): Site::Secret tap!(Secret, *tag)[..N] dropped bit={eff_bit} (>= 160) in discarded tag[20..64], leaving from_seeds() Ok"
                        );
                    }
                    assert_eq!(res.err(), Some(SignError::Mismatch));
                    assert_eq!(
                        rep.leaked_secret_blocks, 0,
                        "key-7 VIOLATION: failed from_seeds leaked secret seed!"
                    );
                    assert!(
                        rep.wiped_seed_boxes >= 4,
                        "key-7 VIOLATION: failed from_seeds wiped only {} seed boxes (expected >= 4)",
                        rep.wiped_seed_boxes
                    );
                    MODE_D_ERASE_FAIL_KEYGEN_OK.fetch_add(1, Ordering::Relaxed);
                    ftrace!("mode=D op=EraseFailKeygen site={kg_site:?} wiped_boxes={} ok=true", rep.wiped_seed_boxes);
                }
                // Failed `sign` (Mismatch via pass-1/pass-2 fault OR DoesNotVerify via top/hash corruption)
                // erases BOTH 7,812B candidate buffers completely!
                2 => {
                    let entry = &blake2_040_regular_pool()[pool_idx];
                    let mut pool_targets = WatchTargets::default();
                    pool_targets.secrets = [
                        entry.first_secret,
                        entry.second_secret,
                        entry.derived_sk_seed,
                        entry.derived_sk_prf,
                    ];
                    let (res, rep) = match aux % 4 {
                        0 => {
                            // Pass-1 or Pass-2 fault -> Err(Mismatch)
                            let fail_site = match site_sel % 4 {
                                0 => Site::ChainOut(0),
                                1 => Site::PathOut(1),
                                2 => Site::ForsSecretOut,
                                _ => Site::Derived(0),
                            };
                            let occ = if (aux & 4) == 0 { 0 } else { 1 };
                            watch_alloc(pool_targets, || {
                                fault::inject(fail_site, occ, bit, || entry.key.sign(msg)).0
                            })
                        }
                        1 => {
                            // Corrupted prepared hash state -> Err(KeyMaterialChanged) since FF-BONSAI-04's
                            // fix (`f0d731a`), before any candidate buffer exists (DoesNotVerify before).
                            let mut cloned = entry.key.fuzz_clone_for_mutation();
                            cloned.fuzz_corrupt_field(KeyCorruption::HashesShortState { seed_xor: bit });
                            watch_alloc(pool_targets, || {
                                let r = cloned.sign(msg);
                                drop(cloned);
                                r
                            })
                        }
                        2 => {
                            // Dual-pass skipped qualifying counter -> Err(NotCanonical) (`bonsai#47`)
                            let layer = site_sel % 3;
                            watch_alloc(pool_targets, || {
                                fault::inject_both_passes(
                                    Site::Search(layer, true),
                                    0,
                                    bit,
                                    || entry.key.sign(msg),
                                )
                                .0
                            })
                        }
                        _ => {
                            // `Site::CanonicalCounters` failure -> Err(NotCanonical)
                            watch_alloc(pool_targets, || {
                                fault::inject(Site::CanonicalCounters, 0, bit, || {
                                    entry.key.sign(msg)
                                })
                                .0
                            })
                        }
                    };
                    assert!(res.is_err(), "expected failing sign in Mode D sub-op 2");
                    assert_eq!(
                        rep.leaked_secret_blocks, 0,
                        "key-7 VIOLATION: failed sign leaked secret bytes!"
                    );
                    let expected_bufs = if res.err() == Some(SignError::KeyMaterialChanged) { 0 } else { 2 };
                    assert_eq!(
                        rep.sig_buffers_freed, expected_bufs,
                        "expected {expected_bufs} freed candidate buffers on failed sign"
                    );
                    assert_eq!(
                        rep.leaked_sig_buffers, 0,
                        "release-13 VIOLATION: rejected candidate signature buffer was NOT zeroized!"
                    );
                    MODE_D_ERASE_FAIL_SIGN_OK.fetch_add(1, Ordering::Relaxed);
                    ftrace!("mode=D op=EraseFailSign err={:?} sig_bufs=2 leaked=0", res.err());
                }
                // Partial-failure erasure (`CounterExhausted`, `RandomizerExhausted`,
                // `OutsideLiveSubtrees` via `RandomizerSearch(false)`, and mid-sign
                // `KeyMaterialChanged`) wipes partial/complete candidate signature buffers!
                3 => {
                    let entry = &blake2_040_regular_pool()[pool_idx];
                    let mut pool_targets = WatchTargets::default();
                    pool_targets.secrets = [
                        entry.first_secret,
                        entry.second_secret,
                        entry.derived_sk_seed,
                        entry.derived_sk_prf,
                    ];
                    let rep = match aux % 4 {
                        0 => {
                            // CounterExhausted in layer 0/1/2 (partial candidate buffer written before error!)
                            let layer = site_sel % 3;
                            let exhausted = SignError::CounterExhausted { layer };
                            let (res, rep) = watch_alloc(pool_targets, || {
                                fault::bounded(exhausted, u32::MAX - 1..=u32::MAX, || {
                                    entry.key.sign(msg)
                                })
                            });
                            if res.is_err() {
                                assert!(rep.sig_buffers_freed >= 1);
                            }
                            rep
                        }
                        1 => {
                            // RandomizerExhausted
                            let exhausted = SignError::RandomizerExhausted;
                            let (_, rep) = watch_alloc(pool_targets, || {
                                fault::bounded(exhausted, u32::MAX - 1..=u32::MAX, || {
                                    entry.key.sign(msg)
                                })
                            });
                            rep
                        }
                        2 => {
                            // `OutsideLiveSubtrees` via `Site::RandomizerSearch(false)` (partial
                            // FORS + WOTS bytes written into candidate buffer before `sibling_path`
                            // returns `Err(OutsideLiveSubtrees)` — MUST be zeroized on drop!).
                            let ((res, fired), rep) = watch_alloc(pool_targets, || {
                                fault::inject(Site::RandomizerSearch(false), 0, bit, || {
                                    entry.key.sign(msg)
                                })
                            });
                            if fired {
                                assert_eq!(res.err(), Some(SignError::OutsideLiveSubtrees));
                                assert_eq!(
                                    rep.sig_buffers_freed, 1,
                                    "expected 1 partial candidate buffer freed on OutsideLiveSubtrees"
                                );
                            } else {
                                assert!(res.is_ok());
                                assert_eq!(rep.sig_buffers_freed, 2);
                            }
                            rep
                        }
                        _ => {
                            // Mid-sign KeyMaterialChanged failure after release checks
                            // (`AfterReleaseBeforeFinalCheck`) MUST wipe both complete 7,812B
                            // candidate buffers AND the key's secret boxes on drop!
                            let mut cloned = entry.key.fuzz_clone_for_mutation();
                            let (res, rep) = watch_alloc(pool_targets, || {
                                let r = cloned.fuzz_sign_checked_midsign(
                                    msg,
                                    MidSignPoint::AfterReleaseBeforeFinalCheck,
                                    KeyCorruption::SkPrf {
                                        byte: usize::from(bit >> 3),
                                        bit,
                                    },
                                );
                                drop(cloned);
                                r
                            });
                            assert_eq!(res.err(), Some(SignError::KeyMaterialChanged));
                            assert_eq!(rep.sig_buffers_freed, 2);
                            assert!(rep.wiped_seed_boxes >= 2);
                            rep
                        }
                    };
                    assert_eq!(
                        rep.leaked_secret_blocks, 0,
                        "key-7 VIOLATION: partial-failure sign leaked secret bytes!"
                    );
                    assert_eq!(
                        rep.leaked_sig_buffers, 0,
                        "release-13 VIOLATION: partial candidate signature buffer was NOT zeroized!"
                    );
                    MODE_D_ERASE_PARTIAL_OK.fetch_add(1, Ordering::Relaxed);
                    ftrace!(
                        "mode=D op=ErasePartial kind={} sig_bufs={} leaked=0",
                        aux % 4,
                        rep.sig_buffers_freed
                    );
                }
                // Key-equivalent `KeyedBlake2b` chaining-state heap erasure (`key-7`).
                _ => {
                    let key_buf: Vec<u8> = if (aux & 1) == 0 {
                        sk_prf.to_vec()
                    } else {
                        [k1, k2].concat()
                    };
                    let prefix = if msg.is_empty() {
                        &b"ZPQ-B2SB-160/FORS/v1"[..]
                    } else {
                        msg
                    };
                    assert!(
                        fuzz_verify_keyed_wipe(&key_buf, prefix),
                        "key-7 VIOLATION: KeyedBlake2b::wipe() did not restore unkeyed BLAKE2b state!"
                    );

                    let mut mac = KeyedProbe::new_boxed(&key_buf, prefix);
                    let extra = &data[..data.len().min(16)];
                    mac.update(extra);
                    let clone_mac = mac.clone_boxed();
                    let needle = extract_live_keyed_chaining_needle(&mac, &key_buf, prefix, extra);

                    let mut mac_targets = targets;
                    mac_targets.check_keyed = true;
                    mac_targets.keyed_box_size = core::mem::size_of::<KeyedProbe>();
                    mac_targets.keyed_state_needle = needle;

                    // Negative control: raw unwiped copy of `needle` MUST be detected by WatchAlloc!
                    let (_, neg_rep) =
                        watch_alloc(mac_targets, || drop(black_box(Box::new(needle))));
                    assert_eq!(
                        neg_rep.leaked_keyed_state_blocks, 1,
                        "WatchAlloc negative control failed to detect unwiped keyed Blake2b state"
                    );

                    // Drop both live `Box<KeyedProbe>` instances and verify zero leaked key or chaining state!
                    let (_, rep) = watch_alloc(mac_targets, || {
                        drop(black_box(mac));
                        drop(black_box(clone_mac));
                    });
                    assert_eq!(rep.keyed_boxes_freed, 2);
                    assert_eq!(
                        rep.leaked_secret_blocks, 0,
                        "key-7 VIOLATION: freed Box<KeyedBlake2b> retained raw key bytes!"
                    );
                    assert_eq!(
                        rep.leaked_keyed_state_blocks, 0,
                        "key-7 VIOLATION: freed Box<KeyedBlake2b> retained keyed chaining state after drop (possible DSE)!"
                    );
                    MODE_D_ERASE_KEYED_BLAKE2_OK.fetch_add(1, Ordering::Relaxed);
                    ftrace!(
                        "mode=D op=EraseKeyedBlake2b key_len={} prefix_len={} freed=2 leaked=0",
                        key_buf.len(),
                        prefix.len()
                    );
                }
            }
        }
    }

    debug_assert_eq!(WPT_20_CONTROL_ID, "fault.physical-and-side-channel");
});
