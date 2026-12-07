//! Target 7 (`apdu_state_machine`, FUZZ-017 + WPT-09/12/13): stateful APDU
//! protocol fuzzer running directly against the REAL Ledger firmware
//! implementation in
//! `bonsai.tf-pin/ledger/src/{address,fixture,scheme,scheme/fast,scheme/cache_tag,scheme/lower_cache,sign}.rs`
//! and the verbatim `main.rs` APDU dispatch table.
//!
//! Asserts on every fuzz input:
//! 1. Zero panics on arbitrary APDU frames `(cla, ins, p1, p2, data)`.
//! 2. Setup gate (`0x6985` NotReady) holds until all 43 `0x27 TopLeaves` pages finish.
//! 3. `0x21 Next` releases ZERO signature bytes before `0x26 TopPath` succeeds, or
//!    after ANY corrupt / truncated / wrong-split `0x26 TopPath` (`0x6A80`), or
//!    after host top-tree rebuild from corrupt `0x27 TopLeaves` or corrupt
//!    `0x2C UpperSiblings` (WPT-09).
//! 4. Authenticated lower-tree cache (`0x29 Fill`, `0x2B LeafPage`, `0x2A CachedPath`,
//!    BLAKE2s-256 keyed `cache_tag`):
//!    - Out-of-phase calls reject with `0x6A80`.
//!    - Tampered path or BLAKE2s-256 tag rejects with `0x6A80`.
//!    - Stale-session tags after a new `0x24 Setup` reject with `0x6A80`.
//!    - Valid same-session `0x2A` reuse succeeds with `0x9000` and produces valid signatures.
//! 5. Completed 7,812-byte signatures verify under `zpq_blake2_160::verify`,
//!    independent from-spec `refimpl::verify`, and `oracle::is_canonical == Ok(true)`,
//!    and `0x28 PublicKey` matches `SigningKey`.
//! 6. WPT-12 (`release.single-output-barrier`) strict early-stream release barrier check:
//!    detects when `0x21 Next` streams signature prefix bytes before full signature
//!    computation and verification complete (deferred to reachability counter when
//!    `FUZZ_DEFER_KNOWN_BUGS=1`).
//! 7. WPT-13 (`release.erase-failure-buffers`) post-abort scratch zeroization check:
//!    exercises mid-sign aborts (`0x24 Setup`, `0x25 Start`, failed `0x2A` mid-stream)
//!    and volatile-scans `Signer` memory for retained signature bytes (deferred to
//!    reachability counter when `FUZZ_DEFER_KNOWN_BUGS=1`).
//! 8. Set `FUZZ_TRACE=1` to print every decoded APDU command and response status word
//!    to stderr during replay.
#![no_main]

use bonsai_fuzz_support::{
    layout::{FORS_END, SIG, WOTS},
    oracle,
    refimpl::{self, Mode, Node, D, ELL},
    util::register_exit_reporter,
};
use bonsai_ledger_fuzz_support::{
    build_tree_levels, dispatch_apdu, find_retained_bytes_in_signer, fixture, path_for, reset_rng,
    sign::Signer,
    ApduHeader, AppSW, EXPECTED_CLA, TOTAL_LOWER_LEAF_PAGES, TOTAL_TOP_LEAF_PAGES,
};
use libfuzzer_sys::fuzz_target;
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use zpq_blake2_160::{KeyMode, SigningKey};

fn defer_known_bugs() -> bool {
    static DEFER: OnceLock<bool> = OnceLock::new();
    *DEFER.get_or_init(|| std::env::var("FUZZ_DEFER_KNOWN_BUGS").as_deref() == Ok("1"))
}

fn expected_fixture_pk_and_prf(iter: u32) -> ([u8; 40], Node) {
    static PKS: [OnceLock<([u8; 40], Node)>; 4] = [
        OnceLock::new(),
        OnceLock::new(),
        OnceLock::new(),
        OnceLock::new(),
    ];
    *PKS[iter as usize].get_or_init(|| {
        let s5 = fixture::seed(5, iter);
        let s6 = fixture::seed(6, iter);
        let s7 = fixture::seed(7, iter);
        let pk = SigningKey::from_seeds(KeyMode::Regular, s5, s6, s7).public_key();
        let (_, sk_prf) = refimpl::secret_seeds(&s5, &s6, Mode::Regular);
        (pk, sk_prf)
    })
}

const INS_NOP: u8 = 0x03;
const INS_NEXT: u8 = 0x21;
const INS_SETUP: u8 = 0x24;
const INS_START: u8 = 0x25;
const INS_TOP_PATH: u8 = 0x26;
const INS_TOP_LEAVES: u8 = 0x27;
const INS_PUBLIC_KEY: u8 = 0x28;
const INS_FILL: u8 = 0x29;
const INS_CACHED_PATH: u8 = 0x2A;
const INS_LEAF_PAGE: u8 = 0x2B;
const INS_UPPER_SIBLINGS: u8 = 0x2C;

static TOTAL_RUNS: AtomicU64 = AtomicU64::new(0);
static TOTAL_APDUS: AtomicU64 = AtomicU64::new(0);
static SETUPS_COMPLETED: AtomicU64 = AtomicU64::new(0);
static PRE_SETUP_GATES_CHECKED: AtomicU64 = AtomicU64::new(0);
static CORRUPT_TOP_PATHS_BLOCKED: AtomicU64 = AtomicU64::new(0);
static CORRUPT_0X27_BLOCKED: AtomicU64 = AtomicU64::new(0);
static CORRUPT_0X2C_BLOCKED: AtomicU64 = AtomicU64::new(0);
static VALID_TOP_PATHS_ACCEPTED: AtomicU64 = AtomicU64::new(0);
static SIGS_COMPLETED_AND_VERIFIED: AtomicU64 = AtomicU64::new(0);
static CACHE_FILLS: AtomicU64 = AtomicU64::new(0);
static CACHE_VALID_REUSES: AtomicU64 = AtomicU64::new(0);
static CACHE_TAMPER_REJECTED: AtomicU64 = AtomicU64::new(0);
static CACHE_STALE_SESSION_REJECTED: AtomicU64 = AtomicU64::new(0);
static MID_SIGN_ABORTS_TESTED: AtomicU64 = AtomicU64::new(0);
static KNOWN_BUG_EARLY_STREAM_BARRIER: AtomicU64 = AtomicU64::new(0);
static KNOWN_BUG_POST_ABORT_UNZEROIZED: AtomicU64 = AtomicU64::new(0);
static RAW_APDUS_SENT: AtomicU64 = AtomicU64::new(0);
static HOST_OTK_RETRIES_IDENTICAL: AtomicU64 = AtomicU64::new(0);
static HOST_ERR_ZERO_BYTES_CHECKED: AtomicU64 = AtomicU64::new(0);

extern "C" fn report_reachability() {
    eprintln!(
        "[reachability] apdu_state_machine mode={} runs={} apdus={} setups_completed={} pre_setup_gates={} corrupt_top_paths_blocked={} corrupt_0x27_blocked={} corrupt_0x2c_blocked={} valid_top_paths={} sigs_verified={} cache_fills={} cache_reuses={} cache_tamper_rej={} cache_stale_rej={} mid_sign_aborts={} otk_retries_eq={} err_zero_bytes={} known_bug_early_stream_barrier={} known_bug_post_abort_unzeroized={} raw_apdus={}",
        if defer_known_bugs() { "companion" } else { "strict" },
        TOTAL_RUNS.load(Ordering::Relaxed),
        TOTAL_APDUS.load(Ordering::Relaxed),
        SETUPS_COMPLETED.load(Ordering::Relaxed),
        PRE_SETUP_GATES_CHECKED.load(Ordering::Relaxed),
        CORRUPT_TOP_PATHS_BLOCKED.load(Ordering::Relaxed),
        CORRUPT_0X27_BLOCKED.load(Ordering::Relaxed),
        CORRUPT_0X2C_BLOCKED.load(Ordering::Relaxed),
        VALID_TOP_PATHS_ACCEPTED.load(Ordering::Relaxed),
        SIGS_COMPLETED_AND_VERIFIED.load(Ordering::Relaxed),
        CACHE_FILLS.load(Ordering::Relaxed),
        CACHE_VALID_REUSES.load(Ordering::Relaxed),
        CACHE_TAMPER_REJECTED.load(Ordering::Relaxed),
        CACHE_STALE_SESSION_REJECTED.load(Ordering::Relaxed),
        MID_SIGN_ABORTS_TESTED.load(Ordering::Relaxed),
        HOST_OTK_RETRIES_IDENTICAL.load(Ordering::Relaxed),
        HOST_ERR_ZERO_BYTES_CHECKED.load(Ordering::Relaxed),
        KNOWN_BUG_EARLY_STREAM_BARRIER.load(Ordering::Relaxed),
        KNOWN_BUG_POST_ABORT_UNZEROIZED.load(Ordering::Relaxed),
        RAW_APDUS_SENT.load(Ordering::Relaxed),
    );
}

#[derive(Clone, PartialEq, Eq)]
struct WotsOtkObs {
    signed: Node,
    counter: u32,
    digits: [u8; ELL],
    chains: [[u8; 20]; ELL],
}

/// Host-Transcript OTK Exposure Ledger (`valargroup/bonsai#42` & `#47`):
/// Ensures any repeat `(pk, msg)` wire emission is bit-identical and no `(pk, layer, tree, leaf)`
/// WOTS OTK ever emits two distinct candidates across retries, cache fills/reuses, or aborts.
struct HostOtkLedger {
    sigs: HashMap<([u8; 40], Vec<u8>), Vec<u8>>,
    wots: BTreeMap<([u8; 40], usize, u64, u32), WotsOtkObs>,
}

impl HostOtkLedger {
    fn new() -> Self {
        Self {
            sigs: HashMap::new(),
            wots: BTreeMap::new(),
        }
    }

    fn record_verified(&mut self, pk: &[u8; 40], msg: &[u8], sig: &[u8], t: &refimpl::Transcript) {
        let key = (*pk, msg.to_vec());
        if let Some(prev) = self.sigs.get(&key) {
            assert_eq!(
                prev.as_slice(),
                sig,
                "CRITICAL OTK EXPOSURE (bonsai#42): Ledger emitted distinct signature bytes for \
                 identical (pk, msg) across retry/cache transition!"
            );
            HOST_OTK_RETRIES_IDENTICAL.fetch_add(1, Ordering::Relaxed);
        } else {
            self.sigs.insert(key, sig.to_vec());
        }
        for layer in 0..D {
            let (tree, leaf) = t.positions[layer];
            let chains: [[u8; 20]; ELL] =
                core::array::from_fn(|i| oracle::node(sig, oracle::chain_at(layer, i)));
            let obs = WotsOtkObs {
                signed: t.signed[layer],
                counter: t.counters[layer],
                digits: t.digits[layer],
                chains,
            };
            let wkey = (*pk, layer, tree, leaf);
            if let Some(prev) = self.wots.get(&wkey) {
                assert!(
                    prev == &obs,
                    "CRITICAL WOTS OTK EXPOSURE (bonsai#42/#47): Ledger emitted two distinct \
                     WOTS candidates for same (pk, layer={layer}, tree={tree}, leaf={leaf})!"
                );
            } else {
                self.wots.insert(wkey, obs);
            }
        }
    }
}

fn send(signer: &mut Signer, ins: u8, p1: u8, p2: u8, data: &[u8]) -> (AppSW, Vec<u8>) {
    TOTAL_APDUS.fetch_add(1, Ordering::Relaxed);
    let (sw, resp) = dispatch_apdu(
        signer,
        ApduHeader {
            cla: EXPECTED_CLA,
            ins,
            p1,
            p2,
        },
        data,
    );
    if sw != AppSW::Ok {
        assert!(
            resp.is_empty(),
            "wire error frame leaked {} bytes on INS={ins:#04x} SW={sw:?}!",
            resp.len()
        );
        HOST_ERR_ZERO_BYTES_CHECKED.fetch_add(1, Ordering::Relaxed);
    }
    (sw, resp)
}

/// WPT-12 (`release.single-output-barrier`): check whether signature bytes were
/// streamed out of the device before all signing layers finished and verified.
fn check_early_stream_barrier(bytes_released: usize, context: &str) {
    assert!(bytes_released > 0 && bytes_released < SIG);
    KNOWN_BUG_EARLY_STREAM_BARRIER.fetch_add(1, Ordering::Relaxed);
    if !defer_known_bugs() {
        panic!(
            "WPT-12 violation (release.single-output-barrier): Ledger firmware emitted \
             {bytes_released}/{SIG} signature bytes over 0x21 Next before signing completed \
             and passed a single final verified release barrier ({context}). \
             Re-run with FUZZ_DEFER_KNOWN_BUGS=1 in companion mode to measure deeper coverage."
        );
    }
}

/// WPT-13 (`release.erase-failure-buffers`): volatile-scan `Signer` memory after
/// a mid-sign abort or failure to verify scratch/piece buffers were zeroized.
fn check_post_abort_zeroization(signer: &Signer, needle: &[u8], context: &str) {
    if let Some(offset) = find_retained_bytes_in_signer(signer, needle) {
        KNOWN_BUG_POST_ABORT_UNZEROIZED.fetch_add(1, Ordering::Relaxed);
        if !defer_known_bugs() {
            panic!(
                "WPT-13 violation (release.erase-failure-buffers): post-abort Signer scratch \
                 memory still retains {} unzeroized signature/secret bytes at struct offset {} \
                 after {}! Re-run with FUZZ_DEFER_KNOWN_BUGS=1 in companion mode.",
                needle.len(),
                offset,
                context
            );
        }
    }
}

struct CachedLower {
    session_id: u64,
    levels: Vec<Vec<Node>>,
    tag: [u8; 32],
}

fn drain_to(signer: &mut Signer, sig: &mut Vec<u8>, target_len: usize) {
    while sig.len() < target_len {
        let (sw, chunk) = send(signer, INS_NEXT, 0, 0, &[]);
        assert_eq!(
            sw,
            AppSW::Ok,
            "0x21 Next failed while draining valid signature"
        );
        assert!(
            !chunk.is_empty() && sig.len() + chunk.len() <= target_len,
            "0x21 Next returned unexpected chunk len {} (have {}, target {})",
            chunk.len(),
            sig.len(),
            target_len
        );
        sig.extend_from_slice(&chunk);
    }
}

fn send_top_path_fragments(signer: &mut Signer, path: &[u8], split_at: usize) -> AppSW {
    let mut pos = 0usize;
    while pos < path.len() {
        let step = split_at.min(path.len() - pos).min(240).max(1);
        let more = u8::from(pos + step < path.len());
        let (sw, _) = send(signer, INS_TOP_PATH, more, 0, &path[pos..pos + step]);
        if more == 1 {
            assert_eq!(sw, AppSW::Ok);
            // Mid-path before final fragment: 0x21 MUST still release 0 bytes!
            let (sw_mid, r_mid) = send(signer, INS_NEXT, 0, 0, &[]);
            assert_eq!(sw_mid, AppSW::NotReady);
            assert!(r_mid.is_empty());
        } else {
            return sw;
        }
        pos += step;
    }
    unreachable!()
}

fuzz_target!(|data: &[u8]| {
    register_exit_reporter(report_reachability);
    TOTAL_RUNS.fetch_add(1, Ordering::Relaxed);

    if data.is_empty() {
        return;
    }

    let mut seed_bytes = [0u8; 8];
    let take = data.len().min(8);
    seed_bytes[..take].copy_from_slice(&data[..take]);
    reset_rng(u64::from_le_bytes(seed_bytes));

    let mut signer = Signer::new();
    let mut session_id = 0u64;
    let mut setup_in_progress = false;
    let mut pages_read = 0usize;
    let mut raw_top_leaves = Vec::<u8>::new();
    let mut raw_upper_siblings = Vec::<u8>::new();
    let mut key_iter = 0u32;
    let mut ready = false;
    let mut pk: Option<[u8; 40]> = None;
    let mut top_levels: Option<Vec<Vec<Node>>> = None;

    let mut sign_active = false;
    let mut msg_iter = 0u32;
    let mut selected_top_leaf = 0u16;
    let mut top_path_accepted = false;
    let mut streamed_any_sig = false;

    let mut lower_cache: HashMap<(u8, u32), CachedLower> = HashMap::new();
    let mut host_otk = HostOtkLedger::new();
    let mut full_setups_done = 0u8;
    let mut full_sigs_done = 0u8;

    let mut i = 0usize;
    let mut steps = 0usize;
    while i < data.len() && steps < 48 {
        steps += 1;
        let op = data[i];
        i += 1;

        match op % 15 {
            // 0: Begin setup (0x24) — drops active session & rotates cache_secret.
            0 => {
                let iter = u32::from(data.get(i).copied().unwrap_or(0) % 4);
                i = (i + 1).min(data.len());
                let (sw, resp) = send(&mut signer, INS_SETUP, 0, 0, &iter.to_be_bytes());
                assert_eq!(sw, AppSW::Ok);
                assert!(resp.is_empty());
                session_id += 1;
                setup_in_progress = true;
                pages_read = 0;
                raw_top_leaves.clear();
                raw_upper_siblings.clear();
                key_iter = iter;
                ready = false;
                pk = None;
                top_levels = None;
                sign_active = false;
                top_path_accepted = false;
                streamed_any_sig = false;
            }
            // 1: Read TopLeaves (0x27): either 1 page or finish all remaining pages.
            1 => {
                let finish_all = ((op / 15) & 1) != 0;
                if finish_all && setup_in_progress && full_setups_done >= 2 {
                    continue;
                }
                let count = if finish_all {
                    TOTAL_TOP_LEAF_PAGES.saturating_sub(pages_read)
                } else {
                    1
                };
                for _ in 0..count {
                    let (sw, resp) = send(&mut signer, INS_TOP_LEAVES, 0, 0, &[]);
                    if !setup_in_progress {
                        assert_eq!(sw, AppSW::NotReady);
                        assert!(resp.is_empty());
                        PRE_SETUP_GATES_CHECKED.fetch_add(1, Ordering::Relaxed);
                        break;
                    }
                    assert_eq!(sw, AppSW::Ok);
                    raw_top_leaves.extend_from_slice(&resp);
                    pages_read += 1;
                    if pages_read < TOTAL_TOP_LEAF_PAGES {
                        // Setup gate MUST hold while leaves remain unread!
                        let (sw_pk, r_pk) = send(&mut signer, INS_PUBLIC_KEY, 0, 0, &[]);
                        assert_eq!(sw_pk, AppSW::NotReady);
                        assert!(r_pk.is_empty());
                        let (sw_up, r_up) = send(&mut signer, INS_UPPER_SIBLINGS, 0, 0, &[]);
                        assert_eq!(sw_up, AppSW::NotReady);
                        assert!(r_up.is_empty());
                        let (sw_st, r_st) = send(&mut signer, INS_START, 0, 0, &0u32.to_be_bytes());
                        assert_eq!(sw_st, AppSW::NotReady);
                        assert!(r_st.is_empty());
                        let (sw_nx, r_nx) = send(&mut signer, INS_NEXT, 0, 0, &[]);
                        assert_eq!(sw_nx, AppSW::NotReady);
                        assert!(r_nx.is_empty());
                        PRE_SETUP_GATES_CHECKED.fetch_add(1, Ordering::Relaxed);
                    } else {
                        // 43rd page completes key setup!
                        setup_in_progress = false;
                        ready = true;
                        full_setups_done += 1;
                        SETUPS_COMPLETED.fetch_add(1, Ordering::Relaxed);
                        assert_eq!(raw_top_leaves.len(), 512 * 20);

                        // Another 0x27 after setup completes MUST reject with 0x6985.
                        let (sw_extra, r_extra) = send(&mut signer, INS_TOP_LEAVES, 0, 0, &[]);
                        assert_eq!(sw_extra, AppSW::NotReady);
                        assert!(r_extra.is_empty());

                        // 0x28 PublicKey must match zpq_blake2_160::SigningKey for fixture seeds.
                        let (sw_pk, r_pk) = send(&mut signer, INS_PUBLIC_KEY, 0, 0, &[]);
                        assert_eq!(sw_pk, AppSW::Ok);
                        assert_eq!(r_pk.len(), 40);
                        let pk_arr: [u8; 40] = r_pk.try_into().unwrap();
                        let (expected_pk, expected_prf) = expected_fixture_pk_and_prf(key_iter);
                        assert_eq!(
                            pk_arr, expected_pk,
                            "Ledger PK differs from crate SigningKey"
                        );

                        // 0x2C UpperSiblings must match independent keyed-BLAKE2b derivation
                        // and rebuild with 512 leaves to pk[20..40].
                        let (sw_up, r_up) = send(&mut signer, INS_UPPER_SIBLINGS, 0, 0, &[]);
                        assert_eq!(sw_up, AppSW::Ok);
                        assert_eq!(r_up.len(), 7 * 20);
                        for h in 0..7u32 {
                            let want_sib = oracle::derived_sibling(
                                &expected_prf,
                                &pk_arr[..20],
                                2,
                                0,
                                9 + h,
                            );
                            assert_eq!(
                                &r_up[h as usize * 20..(h as usize + 1) * 20],
                                &want_sib[..],
                                "0x2C upper sibling height {} differs from independent oracle",
                                9 + h
                            );
                        }
                        let pk_seed: Node = pk_arr[..20].try_into().unwrap();
                        let levels = build_tree_levels(&pk_seed, 2, 0, &raw_top_leaves, 9, &r_up);
                        assert_eq!(
                            levels.last().unwrap()[0][..],
                            pk_arr[20..40],
                            "streamed top leaves + upper siblings do not fold to PK.root"
                        );
                        raw_upper_siblings = r_up;
                        pk = Some(pk_arr);
                        top_levels = Some(levels);
                        break;
                    }
                }
            }
            // 2: Probe 0x28 PublicKey & 0x2C UpperSiblings gate + malformed P1/P2 on 0x27/0x2C.
            2 => {
                let (sw_pk, r_pk) = send(&mut signer, INS_PUBLIC_KEY, 0, 0, &[]);
                let (sw_up, r_up) = send(&mut signer, INS_UPPER_SIBLINGS, 0, 0, &[]);
                if !ready {
                    assert_eq!(sw_pk, AppSW::NotReady);
                    assert!(r_pk.is_empty());
                    assert_eq!(sw_up, AppSW::NotReady);
                    assert!(r_up.is_empty());
                    PRE_SETUP_GATES_CHECKED.fetch_add(1, Ordering::Relaxed);
                } else {
                    assert_eq!(sw_pk, AppSW::Ok);
                    assert_eq!(r_pk.as_slice(), &pk.unwrap()[..]);
                    assert_eq!(sw_up, AppSW::Ok);
                    assert_eq!(r_up.as_slice(), raw_upper_siblings.as_slice());
                }
                // Non-zero P1/P2 on 0x27 / 0x2C MUST return 0x6A86 (WrongP1P2).
                assert_eq!(send(&mut signer, INS_TOP_LEAVES, 1, 0, &[]).0, AppSW::WrongP1P2);
                assert_eq!(send(&mut signer, INS_UPPER_SIBLINGS, 0, 1, &[]).0, AppSW::WrongP1P2);
            }
            // 3: Start signing (0x25).
            3 => {
                let m = 130u32 + u32::from(data.get(i).copied().unwrap_or(0) % 10);
                i = (i + 1).min(data.len());
                let (sw, resp) = send(&mut signer, INS_START, 0, 0, &m.to_be_bytes());
                if !ready {
                    assert_eq!(sw, AppSW::NotReady);
                    assert!(resp.is_empty());
                    PRE_SETUP_GATES_CHECKED.fetch_add(1, Ordering::Relaxed);
                } else {
                    assert_eq!(sw, AppSW::Ok);
                    assert_eq!(resp.len(), 2);
                    selected_top_leaf = u16::from_be_bytes([resp[0], resp[1]]);
                    assert!(selected_top_leaf < 512);
                    sign_active = true;
                    msg_iter = m;
                    top_path_accepted = false;
                    streamed_any_sig = false;

                    // Immediately after 0x25 Start (before 0x26 TopPath), 0x21 MUST reject
                    // and stale 0x2B leaf pages MUST reject with 0x6A80!
                    let (sw_nx, r_nx) = send(&mut signer, INS_NEXT, 0, 0, &[]);
                    assert_eq!(sw_nx, AppSW::NotReady);
                    assert!(r_nx.is_empty());
                    let (sw_lp, r_lp) = send(&mut signer, INS_LEAF_PAGE, 0, 0, &[]);
                    assert_eq!(sw_lp, AppSW::BadCachePath);
                    assert!(r_lp.is_empty());
                }
            }
            // 4: Send corrupt 0x26 TopPath (1-bit flip, wrong split, or wrong length)
            //    and assert 0x21 Next releases ZERO signature bytes!
            4 => {
                let flip_hi = usize::from(data.get(i).copied().unwrap_or(0));
                let flip_lo = usize::from(data.get(i + 1).copied().unwrap_or(0));
                let flip_byte = ((flip_hi << 8) | flip_lo) % 320;
                i = (i + 2).min(data.len());
                let split_at = 1 + (usize::from(data.get(i).copied().unwrap_or(239)) % 254);
                i = (i + 1).min(data.len());

                if !ready || !sign_active {
                    let (sw, resp) = send(&mut signer, INS_TOP_PATH, 0, 0, &[0u8; 160]);
                    assert_eq!(sw, AppSW::BadCachePath);
                    assert!(resp.is_empty());
                } else if !streamed_any_sig {
                    let mut bad =
                        path_for(top_levels.as_ref().unwrap(), u32::from(selected_top_leaf));
                    assert_eq!(bad.len(), 320);
                    bad[flip_byte] ^= 1u8 << (op & 7);

                    if ((op / 15) & 1) != 0 {
                        let bad_len = (split_at % 255).max(1);
                        let (sw, _) = send(&mut signer, INS_TOP_PATH, 0, 0, &bad[..bad_len]);
                        assert_eq!(sw, AppSW::BadCachePath);
                    } else {
                        let sw_final = send_top_path_fragments(&mut signer, &bad, split_at);
                        assert_eq!(
                            sw_final,
                            AppSW::BadCachePath,
                            "corrupt 320B top path MUST be rejected with 0x6A80!"
                        );
                    }
                    top_path_accepted = false;
                    // CRITICAL INVARIANT: ZERO signature bytes released after corrupt 0x26!
                    let (sw_nx, r_nx) = send(&mut signer, INS_NEXT, 0, 0, &[]);
                    assert_eq!(
                        sw_nx,
                        AppSW::NotReady,
                        "0x21 Next MUST return 0x6985 after corrupt top path"
                    );
                    assert!(
                        r_nx.is_empty(),
                        "signature bytes leaked after corrupt top path!"
                    );
                    CORRUPT_TOP_PATHS_BLOCKED.fetch_add(1, Ordering::Relaxed);
                } else {
                    // Once streaming started (piece > 0), 0x26 MUST reject with 0x6A80.
                    let (sw, _) = send(&mut signer, INS_TOP_PATH, 0, 0, &[0u8; 80]);
                    assert_eq!(sw, AppSW::BadCachePath);
                }
            }
            // 5: Send VALID 0x26 TopPath (with fuzzer-chosen split point) -> 0x9000.
            5 => {
                if !ready || !sign_active || streamed_any_sig {
                    continue;
                }
                let path = path_for(top_levels.as_ref().unwrap(), u32::from(selected_top_leaf));
                assert_eq!(path.len(), 320);
                // Split in 2 chunks where first chunk is 65..=255 bytes so second chunk <= 255.
                let first_len = 65 + (usize::from(data.get(i).copied().unwrap_or(175)) % 191);
                i = (i + 1).min(data.len());
                let (sw1, _) = send(&mut signer, INS_TOP_PATH, 1, 0, &path[..first_len]);
                assert_eq!(sw1, AppSW::Ok);
                let (sw_mid, r_mid) = send(&mut signer, INS_NEXT, 0, 0, &[]);
                assert_eq!(sw_mid, AppSW::NotReady);
                assert!(r_mid.is_empty());

                let (sw2, _) = send(&mut signer, INS_TOP_PATH, 0, 0, &path[first_len..]);
                assert_eq!(sw2, AppSW::Ok, "valid 320B top path must be accepted");
                top_path_accepted = true;
                VALID_TOP_PATHS_ACCEPTED.fetch_add(1, Ordering::Relaxed);
            }
            // 6: Drain a complete 7,812-byte signature exercising 0x21 Next, 0x29 Fill,
            //    0x2B LeafPage, and 0x2A CachedPath (valid, tampered, and stale-session!),
            //    plus strict WPT-12 early-stream release barrier check!
            6 => {
                if !ready
                    || !sign_active
                    || !top_path_accepted
                    || streamed_any_sig
                    || full_sigs_done >= 2
                {
                    continue;
                }
                streamed_any_sig = true;
                full_sigs_done += 1;
                let pk_arr = pk.unwrap();
                let pk_seed: Node = pk_arr[..20].try_into().unwrap();
                let msg = fixture::message(msg_iter);
                let mut sig = Vec::with_capacity(SIG);

                // Piece 0: 20-byte randomizer emitted BEFORE FORS or XMSS computation!
                drain_to(&mut signer, &mut sig, 20);
                check_early_stream_barrier(
                    sig.len(),
                    "emitted 20B randomizer before FORS/XMSS layers computed or verified",
                );

                let r: Node = sig[..20].try_into().unwrap();
                let (_, mut index) = refimpl::message_digest(&r, &pk_arr, &msg);
                assert_eq!(
                    u32::from(selected_top_leaf),
                    index >> 16,
                    "selected top leaf does not match message digest"
                );

                // Out-of-phase 0x29 Fill before FORS completes MUST reject with 0x6A80!
                let (sw_early, _) = send(&mut signer, INS_FILL, 0, 0, &[]);
                assert_eq!(sw_early, AppSW::BadCachePath);

                // Pieces 1..=18: 18 FORS proofs.
                drain_to(&mut signer, &mut sig, FORS_END);

                let use_cache_protocol = ((op / 15) & 1) != 0;
                for layer in 0u8..=1u8 {
                    // Layer WOTS piece (1,064 bytes).
                    let wots_end = sig.len() + WOTS;
                    drain_to(&mut signer, &mut sig, wots_end);
                    let tree = index >> 8;
                    let leaf = index & 0xff;
                    index = tree;

                    if use_cache_protocol {
                        let cache_key = (layer, tree);
                        let mut reused = false;

                        if let Some(entry) = lower_cache.get(&cache_key) {
                            let path_bytes = path_for(&entry.levels, leaf);
                            assert_eq!(path_bytes.len(), 160);

                            // Always probe a 1-bit tampered entry FIRST -> MUST reject with 0x6A80!
                            let mut tampered = Vec::with_capacity(192);
                            tampered.extend_from_slice(&path_bytes);
                            tampered.extend_from_slice(&entry.tag);
                            let flip_at = usize::from(data.get(i).copied().unwrap_or(160)) % 192;
                            tampered[flip_at] ^= 1;
                            let (sw_bad, _) =
                                send(&mut signer, INS_CACHED_PATH, layer, 0, &tampered);
                            assert_eq!(
                                sw_bad,
                                AppSW::BadCachePath,
                                "tampered 0x2A lower-cache entry MUST reject!"
                            );
                            CACHE_TAMPER_REJECTED.fetch_add(1, Ordering::Relaxed);

                            // Now send the real saved entry: MUST fail if stale session, MUST succeed if current!
                            let mut real_entry = Vec::with_capacity(192);
                            real_entry.extend_from_slice(&path_bytes);
                            real_entry.extend_from_slice(&entry.tag);
                            let (sw_use, _) =
                                send(&mut signer, INS_CACHED_PATH, layer, 0, &real_entry);
                            if entry.session_id != session_id {
                                assert_eq!(
                                    sw_use,
                                    AppSW::BadCachePath,
                                    "stale-session 0x2A tag survived a new 0x24 Setup!"
                                );
                                CACHE_STALE_SESSION_REJECTED.fetch_add(1, Ordering::Relaxed);
                            } else {
                                assert_eq!(
                                    sw_use,
                                    AppSW::Ok,
                                    "valid same-session 0x2A must succeed"
                                );
                                sig.extend_from_slice(&path_bytes);
                                CACHE_VALID_REUSES.fetch_add(1, Ordering::Relaxed);
                                reused = true;
                            }
                        }

                        if !reused {
                            let (sw_fill, proof) = send(&mut signer, INS_FILL, layer, 0, &[]);
                            assert_eq!(sw_fill, AppSW::Ok);
                            assert_eq!(proof.len(), 160 + 32);
                            let mut raw_leaves = Vec::with_capacity(128 * 20);
                            for page in 0u8..(TOTAL_LOWER_LEAF_PAGES as u8) {
                                let (sw_lp, lp) =
                                    send(&mut signer, INS_LEAF_PAGE, page, 0, &[]);
                                assert_eq!(sw_lp, AppSW::Ok);
                                raw_leaves.extend_from_slice(&lp);
                            }
                            assert_eq!(raw_leaves.len(), 128 * 20);
                            let levels = build_tree_levels(
                                &pk_seed,
                                layer,
                                u64::from(tree),
                                &raw_leaves,
                                7,
                                &proof[140..160],
                            );
                            let rebuilt_path = path_for(&levels, leaf);
                            assert_eq!(
                                rebuilt_path.as_slice(),
                                &proof[..160],
                                "0x2B leaf pages disagree with 0x29 certified path"
                            );
                            let tag: [u8; 32] = proof[160..192].try_into().unwrap();
                            lower_cache.insert(
                                cache_key,
                                CachedLower {
                                    session_id,
                                    levels,
                                    tag,
                                },
                            );
                            sig.extend_from_slice(&proof[..160]);
                            CACHE_FILLS.fetch_add(1, Ordering::Relaxed);
                        }
                    } else {
                        // Direct uncached streaming of layer sibling path (160 bytes).
                        let path_end = sig.len() + 160;
                        drain_to(&mut signer, &mut sig, path_end);
                    }
                }

                // Layer 2 WOTS + 320-byte top path -> total 7,812 bytes.
                drain_to(&mut signer, &mut sig, SIG);
                let (sw_eof, eof) = send(&mut signer, INS_NEXT, 0, 0, &[]);
                assert_eq!(sw_eof, AppSW::Ok);
                assert!(
                    eof.is_empty(),
                    "device emitted bytes past 7,812-byte signature end"
                );

                assert!(
                    zpq_blake2_160::verify(&pk_arr, &msg, &sig),
                    "completed Ledger signature failed zpq_blake2_160::verify"
                );
                let transcript = refimpl::verify(&pk_arr, &msg, &sig)
                    .expect("completed Ledger signature failed independent refimpl::verify");
                assert_eq!(
                    oracle::is_canonical(&pk_arr, &msg, &sig),
                    Ok(true),
                    "completed Ledger signature used a non-minimal counter"
                );
                host_otk.record_verified(&pk_arr, &msg, &sig, &transcript);
                SIGS_COMPLETED_AND_VERIFIED.fetch_add(1, Ordering::Relaxed);
            }
            // 7: Direct 0x21 Next probe when NOT allowed -> MUST return 0x6985 and 0 bytes.
            7 => {
                if !ready || !sign_active || !top_path_accepted {
                    let (sw, resp) = send(&mut signer, INS_NEXT, 0, 0, &[]);
                    assert_eq!(sw, AppSW::NotReady);
                    assert!(resp.is_empty());
                    PRE_SETUP_GATES_CHECKED.fetch_add(1, Ordering::Relaxed);
                }
            }
            // 8: Out-of-phase / malformed 0x29 Fill, 0x2A CachedPath, 0x2B LeafPage.
            8 => {
                let layer = data.get(i).copied().unwrap_or(0) & 1;
                i = (i + 1).min(data.len());
                let (sw_f, r_f) = send(&mut signer, INS_FILL, layer, 0, &[]);
                assert_eq!(sw_f, AppSW::BadCachePath);
                assert!(r_f.is_empty());
                let (sw_c, r_c) = send(&mut signer, INS_CACHED_PATH, layer, 0, &[0xaa; 192]);
                assert_eq!(sw_c, AppSW::BadCachePath);
                assert!(r_c.is_empty());
            }
            // 9: Non-empty trailing data on empty-data commands -> MUST return 0x6E03.
            9 => {
                let empty_ins = [
                    INS_NOP,
                    INS_NEXT,
                    INS_TOP_LEAVES,
                    INS_PUBLIC_KEY,
                    INS_FILL,
                    INS_LEAF_PAGE,
                    INS_UPPER_SIBLINGS,
                ];
                let ins =
                    empty_ins[usize::from(data.get(i).copied().unwrap_or(0)) % empty_ins.len()];
                i = (i + 1).min(data.len());
                let (sw, resp) = send(&mut signer, ins, 0, 0, &[0x42]);
                assert_eq!(sw, AppSW::WrongApduLength);
                assert!(resp.is_empty());
            }
            // 10: Arbitrary raw APDU frame (arbitrary CLA/INS/P1/P2/payload).
            10 => {
                let cla = data.get(i).copied().unwrap_or(0x00);
                let ins = data.get(i + 1).copied().unwrap_or(0xff);
                let p1 = data.get(i + 2).copied().unwrap_or(0);
                let p2 = data.get(i + 3).copied().unwrap_or(0);
                let len = usize::from(data.get(i + 4).copied().unwrap_or(0)) % 64;
                let start = (i + 5).min(data.len());
                let end = (start + len).min(data.len());
                i = end;

                let is_mutating_valid = cla == EXPECTED_CLA
                    && matches!(
                        ins,
                        INS_SETUP
                            | INS_TOP_LEAVES
                            | INS_START
                            | INS_TOP_PATH
                            | INS_NEXT
                            | INS_FILL
                            | INS_CACHED_PATH
                    )
                    && p2 == 0;
                if !is_mutating_valid {
                    RAW_APDUS_SENT.fetch_add(1, Ordering::Relaxed);
                    TOTAL_APDUS.fetch_add(1, Ordering::Relaxed);
                    let (sw, resp) = dispatch_apdu(
                        &mut signer,
                        ApduHeader { cla, ins, p1, p2 },
                        &data[start..end],
                    );
                    if cla != EXPECTED_CLA {
                        assert_eq!(sw, AppSW::BadCla);
                        assert!(resp.is_empty());
                    }
                }
            }
            // 11: Truncated 0x24 / 0x25 / 0x2A lengths -> clean error, no panic, state intact.
            11 => {
                let len = usize::from(data.get(i).copied().unwrap_or(1)) % 4; // 0..3 != 4
                i = (i + 1).min(data.len());
                let buf = [0x11u8; 3];
                let (sw1, _) = send(&mut signer, INS_SETUP, 0, 0, &buf[..len]);
                assert_eq!(sw1, AppSW::WrongApduLength);
                let (sw2, _) = send(&mut signer, INS_START, 0, 0, &buf[..len]);
                assert_eq!(sw2, AppSW::WrongApduLength);
                let (sw3, _) = send(&mut signer, INS_CACHED_PATH, 0, 0, &buf[..len]);
                assert_eq!(sw3, AppSW::BadCachePath);
            }
            // 12 (WPT-09): Corrupt 0x27 TopLeaves or corrupt 0x2C UpperSiblings fed through
            //     host top-tree rebuild into 0x26 TopPath -> device MUST reject with 0x6A80
            //     and release ZERO signature bytes!
            12 => {
                let sel = usize::from(data.get(i).copied().unwrap_or(0));
                let byte_sel = usize::from(data.get(i + 1).copied().unwrap_or(0));
                let bit_sel = data.get(i + 2).copied().unwrap_or(0) & 7;
                i = (i + 3).min(data.len());

                if !ready || !sign_active || streamed_any_sig {
                    continue;
                }
                let pk_arr = pk.unwrap();
                let pk_seed: Node = pk_arr[..20].try_into().unwrap();
                let corrupt_0x2c = ((op / 15) & 1) != 0;

                let bad_levels = if corrupt_0x2c {
                    // Flip 1 bit in the 140-byte 0x2C UpperSiblings response.
                    let mut bad_upper = raw_upper_siblings.clone();
                    let off = ((sel << 3) ^ byte_sel) % bad_upper.len();
                    bad_upper[off] ^= 1u8 << bit_sel;
                    build_tree_levels(&pk_seed, 2, 0, &raw_top_leaves, 9, &bad_upper)
                } else {
                    // Flip 1 bit in a 0x27 TopLeaves leaf != selected_top_leaf (guaranteed
                    // to alter one of selected_top_leaf's 9 authentication siblings!).
                    let mut bad_leaves = raw_top_leaves.clone();
                    let mut leaf_idx = ((sel << 1) | (byte_sel & 1)) % 512;
                    if leaf_idx == usize::from(selected_top_leaf) {
                        leaf_idx ^= 1;
                    }
                    let off = leaf_idx * 20 + (byte_sel % 20);
                    bad_leaves[off] ^= 1u8 << bit_sel;
                    build_tree_levels(&pk_seed, 2, 0, &bad_leaves, 9, &raw_upper_siblings)
                };

                assert_ne!(
                    bad_levels.last().unwrap()[0][..],
                    pk_arr[20..40],
                    "corrupted 0x27/0x2C tree unexpectedly folded to PK.root"
                );
                let bad_path = path_for(&bad_levels, u32::from(selected_top_leaf));
                assert_eq!(bad_path.len(), 320);
                let sw_final = send_top_path_fragments(&mut signer, &bad_path, 240);
                assert_eq!(
                    sw_final,
                    AppSW::BadCachePath,
                    "corrupt {} top path MUST reject with 0x6A80!",
                    if corrupt_0x2c { "0x2C" } else { "0x27" }
                );
                top_path_accepted = false;

                let (sw_nx, r_nx) = send(&mut signer, INS_NEXT, 0, 0, &[]);
                assert_eq!(sw_nx, AppSW::NotReady);
                assert!(r_nx.is_empty());

                if corrupt_0x2c {
                    CORRUPT_0X2C_BLOCKED.fetch_add(1, Ordering::Relaxed);
                } else {
                    CORRUPT_0X27_BLOCKED.fetch_add(1, Ordering::Relaxed);
                }
            }
            // 13 (WPT-12/WPT-13): Mid-sign partial streaming -> abort via 0x25 Start or
            //     0x24 Setup -> check early-stream barrier + post-abort scratch zeroization!
            13 => {
                let chunk_count = 1 + usize::from(data.get(i).copied().unwrap_or(2) % 4);
                let abort_via_setup = (data.get(i + 1).copied().unwrap_or(0) & 1) != 0;
                let next_iter = u32::from(data.get(i + 2).copied().unwrap_or(1) % 4);
                i = (i + 3).min(data.len());

                if !ready || !sign_active || !top_path_accepted || streamed_any_sig {
                    continue;
                }

                // Stream 1..=4 chunks (20B randomizer + 1..3 FORS pieces, each 220B).
                let mut partial = Vec::new();
                for _ in 0..chunk_count {
                    let (sw, chunk) = send(&mut signer, INS_NEXT, 0, 0, &[]);
                    assert_eq!(sw, AppSW::Ok);
                    assert!(!chunk.is_empty());
                    partial.extend_from_slice(&chunk);
                }
                // Capture the most recent 20-byte secret/piece slice still sitting in `Signer.piece`.
                let needle = if partial.len() >= 40 {
                    // First 20 bytes of the last FORS piece (a secret FORS leaf preimage!).
                    let piece_start = partial.len() - 220.min(partial.len() - 20);
                    partial[piece_start..piece_start + 20].to_vec()
                } else {
                    partial[..20].to_vec()
                };

                // WPT-12: prefix bytes left the device before signing finished!
                check_early_stream_barrier(
                    partial.len(),
                    "mid-sign partial stream released prefix bytes before abort",
                );

                // Now abort mid-sign!
                MID_SIGN_ABORTS_TESTED.fetch_add(1, Ordering::Relaxed);
                if abort_via_setup {
                    let (sw, _) = send(&mut signer, INS_SETUP, 0, 0, &next_iter.to_be_bytes());
                    assert_eq!(sw, AppSW::Ok);
                    check_post_abort_zeroization(
                        &signer,
                        &needle,
                        "mid-sign partial-stream abort via 0x24 Setup",
                    );
                    session_id += 1;
                    setup_in_progress = true;
                    pages_read = 0;
                    raw_top_leaves.clear();
                    raw_upper_siblings.clear();
                    key_iter = next_iter;
                    ready = false;
                    pk = None;
                    top_levels = None;
                    sign_active = false;
                    top_path_accepted = false;
                    streamed_any_sig = false;
                } else {
                    let next_m = 130u32 + next_iter;
                    let (sw, resp) = send(&mut signer, INS_START, 0, 0, &next_m.to_be_bytes());
                    assert_eq!(sw, AppSW::Ok);
                    assert_eq!(resp.len(), 2);
                    check_post_abort_zeroization(
                        &signer,
                        &needle,
                        "mid-sign partial-stream abort via 0x25 Start",
                    );
                    selected_top_leaf = u16::from_be_bytes([resp[0], resp[1]]);
                    msg_iter = next_m;
                    sign_active = true;
                    top_path_accepted = false;
                    streamed_any_sig = false;
                    // 0x21 Next MUST reject after aborting into a fresh 0x25 Start!
                    assert_eq!(send(&mut signer, INS_NEXT, 0, 0, &[]).0, AppSW::NotReady);
                }
            }
            // 14 (WPT-12/WPT-13): Stream through layer-0 WOTS (5,044B released!), hit a
            //     corrupt 0x2A CachedPath(0) failure -> abort -> verify scratch zeroization!
            _ => {
                let abort_via_setup = (data.get(i).copied().unwrap_or(0) & 1) != 0;
                i = (i + 1).min(data.len());

                if !ready
                    || !sign_active
                    || !top_path_accepted
                    || streamed_any_sig
                    || full_sigs_done >= 2
                {
                    continue;
                }
                full_sigs_done += 1;

                // Drain randomizer (20B) + 18 FORS proofs (3,960B) + layer-0 WOTS (1,064B) = 5,044B.
                let mut sig = Vec::with_capacity(FORS_END + WOTS);
                drain_to(&mut signer, &mut sig, FORS_END + WOTS);
                // First 20B of layer-0 WOTS chain 0 (sitting in `Signer.piece[4..24]`).
                let wots_chain0_needle = sig[FORS_END + 4..FORS_END + 24].to_vec();

                // Corrupt 0x2A CachedPath(0) rejects with 0x6A80 AFTER 5,044B already left!
                let (sw_bad, _) = send(&mut signer, INS_CACHED_PATH, 0, 0, &[0x5a; 192]);
                assert_eq!(sw_bad, AppSW::BadCachePath);
                CACHE_TAMPER_REJECTED.fetch_add(1, Ordering::Relaxed);
                check_early_stream_barrier(
                    sig.len(),
                    "0x2A CachedPath(0) failed with 0x6A80 AFTER 5,044B already streamed",
                );

                // Abort after cache error and check scratch zeroization of the 1,064B WOTS buffer!
                MID_SIGN_ABORTS_TESTED.fetch_add(1, Ordering::Relaxed);
                if abort_via_setup {
                    let (sw, _) = send(&mut signer, INS_SETUP, 0, 0, &key_iter.to_be_bytes());
                    assert_eq!(sw, AppSW::Ok);
                    check_post_abort_zeroization(
                        &signer,
                        &wots_chain0_needle,
                        "post-0x2A-failure abort via 0x24 Setup (layer-0 WOTS piece)",
                    );
                    session_id += 1;
                    setup_in_progress = true;
                    pages_read = 0;
                    raw_top_leaves.clear();
                    raw_upper_siblings.clear();
                    ready = false;
                    pk = None;
                    top_levels = None;
                    sign_active = false;
                    top_path_accepted = false;
                    streamed_any_sig = false;
                } else {
                    let (sw, resp) = send(&mut signer, INS_START, 0, 0, &msg_iter.to_be_bytes());
                    assert_eq!(sw, AppSW::Ok);
                    check_post_abort_zeroization(
                        &signer,
                        &wots_chain0_needle,
                        "post-0x2A-failure abort via 0x25 Start (layer-0 WOTS piece)",
                    );
                    selected_top_leaf = u16::from_be_bytes([resp[0], resp[1]]);
                    sign_active = true;
                    top_path_accepted = false;
                    streamed_any_sig = false;
                }
            }
        }
    }
});
