//! Target #28 (`firmware_release_barrier`, WPT-02, WPT-11, WPT-12, WPT-13):
//! Drives an observer-sink release barrier state machine wrapping:
//! 1. REAL Ledger firmware APDU dispatch (`bonsai.tf-pin/ledger/src/` via `bonsai-ledger-fuzz-support`),
//! 2. REAL Keystone Bonsai signer logic (`keystone3-firmware.bf/rust/apps/zcash_bonsai/src/lib.rs`
//!    via `keystone-bonsai-wrap`), and
//! 3. All 3 K2/W1 candidates (`C-FS`, `C-CS`, `C-TOP`) inside a hardened single-output-barrier
//!    state machine with single-check branch-skip injection (`Compare`, `Verify`, `Canonical`,
//!    `Reauth`, `Commit`, `ErrorBranch`), post-check output corruption injection, mid-sign aborts,
//!    and volatile-read zeroization checks on all failure/abort buffers.
//!
//! - Strict default mode: exposes real shipping Ledger early-stream (`WPT-12`) & Keystone
//!   unchecked-sign (`WPT-02`) gaps.
//! - Companion mode (`FUZZ_DEFER_KNOWN_BUGS=1`): counts those known shipping gaps while deeply
//!   fuzzing the hardened release barrier, branch-skip resistance, post-check tamper sealing,
//!   and volatile zeroization across all paths.
//! - Trace mode (`FUZZ_TRACE=1`): prints every decoded firmware/barrier operation step to stderr.
#![no_main]

use k2_w1_fuzz_support::{
    cand_cs, cand_fs, cand_top, cs_regular_pool, defer_known_bugs, fs_regular_pool,
    keystone_bonsai_wrap, keystone_cached_key, keystone_shipping_gap,
    ledger_wrap::{
        build_tree_levels, dispatch_apdu, fixture, path_for, reset_rng, sign::Signer,
        zpq_blake2_160, ApduHeader, AppSW, EXPECTED_CLA, TOTAL_TOP_LEAF_PAGES,
    },
    oracle::{self, Candidate},
    register_exit_reporter, shipping_bonsai, top_regular_pool, trace_enabled, POOL_SIZE,
    WPT_20_CONTROL_ID, WPT_20_STATUS,
};
use libfuzzer_sys::fuzz_target;
use sha2::{Digest, Sha256};
use std::sync::atomic::{compiler_fence, AtomicU64, Ordering};

const INS_NEXT: u8 = 0x21;
const INS_SETUP: u8 = 0x24;
const INS_START: u8 = 0x25;
const INS_TOP_PATH: u8 = 0x26;
const INS_TOP_LEAVES: u8 = 0x27;
const INS_PUBLIC_KEY: u8 = 0x28;
const INS_UPPER_SIBLINGS: u8 = 0x2C;

const MAX_SIG_BYTES: usize = 8040;

// Hamming-distant hardened check tokens (never a single 1-bit bool).
const TOK_RESERVE: u64 = 0xA55A_0001_3CC3_1001;
const TOK_PREAUTH: u64 = 0x5AA5_0002_C33C_2002;
const TOK_COMPARE: u64 = 0x9669_0004_6996_4004;
const TOK_VERIFY: u64 = 0xF00F_0008_0FF0_8008;
const TOK_CANON: u64 = 0x33CC_0010_CC33_0110;
const TOK_REAUTH: u64 = 0xCC33_0020_33CC_0220;
const TOK_COMMIT: u64 = 0x6996_0040_9669_0440;
const ALL_CHECKS_ACC: u64 =
    TOK_RESERVE ^ TOK_PREAUTH ^ TOK_COMPARE ^ TOK_VERIFY ^ TOK_CANON ^ TOK_REAUTH ^ TOK_COMMIT;

static RUNS: AtomicU64 = AtomicU64::new(0);
static BARRIER_HONEST_RELEASES: AtomicU64 = AtomicU64::new(0);
static BRANCH_SKIPS_BLOCKED: AtomicU64 = AtomicU64::new(0);
static POST_CHECK_CORRUPTIONS_BLOCKED: AtomicU64 = AtomicU64::new(0);
static MIDSIGN_ABORTS_ERASED: AtomicU64 = AtomicU64::new(0);
static VOLATILE_ZEROIZE_VERIFIED: AtomicU64 = AtomicU64::new(0);
static LEDGER_APDUS_DISPATCHED: AtomicU64 = AtomicU64::new(0);
static LEDGER_CORRUPT_PATH_BLOCKED: AtomicU64 = AtomicU64::new(0);
static KEYSTONE_PROBES_RUN: AtomicU64 = AtomicU64::new(0);
static DEFERRED_LEDGER_EARLY_STREAM: AtomicU64 = AtomicU64::new(0);
static DEFERRED_KEYSTONE_UNCHECKED: AtomicU64 = AtomicU64::new(0);

extern "C" fn report_reachability() {
    eprintln!(
        "[reachability] firmware_release_barrier runs={} honest_releases={} branch_skips_blocked={} post_check_blocked={} midsign_aborts_erased={} volatile_zeroize={} ledger_apdus={} ledger_corrupt_blocked={} keystone_probes={} deferred_ledger_early_stream={} deferred_keystone_unchecked={} wpt20={}({})",
        RUNS.load(Ordering::Relaxed),
        BARRIER_HONEST_RELEASES.load(Ordering::Relaxed),
        BRANCH_SKIPS_BLOCKED.load(Ordering::Relaxed),
        POST_CHECK_CORRUPTIONS_BLOCKED.load(Ordering::Relaxed),
        MIDSIGN_ABORTS_ERASED.load(Ordering::Relaxed),
        VOLATILE_ZEROIZE_VERIFIED.load(Ordering::Relaxed),
        LEDGER_APDUS_DISPATCHED.load(Ordering::Relaxed),
        LEDGER_CORRUPT_PATH_BLOCKED.load(Ordering::Relaxed),
        KEYSTONE_PROBES_RUN.load(Ordering::Relaxed),
        DEFERRED_LEDGER_EARLY_STREAM.load(Ordering::Relaxed),
        DEFERRED_KEYSTONE_UNCHECKED.load(Ordering::Relaxed),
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

/// All observable output sinks outside the trusted release boundary (WPT-12).
#[derive(Default)]
struct ObserverSinks {
    transport_tx: Vec<u8>,
    return_buf: Vec<u8>,
    logs_and_trace: Vec<Vec<u8>>,
    retry_queue: Vec<Vec<u8>>,
    committed: bool,
}

impl ObserverSinks {
    fn reset_unit(&mut self) {
        self.transport_tx.clear();
        self.return_buf.clear();
        self.logs_and_trace.clear();
        self.retry_queue.clear();
        self.committed = false;
    }

    fn total_observed_bytes(&self) -> usize {
        self.transport_tx.len()
            + self.return_buf.len()
            + self.logs_and_trace.iter().map(Vec::len).sum::<usize>()
            + self.retry_queue.iter().map(Vec::len).sum::<usize>()
    }

    fn assert_zero_leak(&self, context: &str) {
        assert_eq!(
            self.total_observed_bytes(),
            0,
            "WPT-12 BARRIER VIOLATION ({context}): {} bytes observed in sinks before CommitRelease (tx={} ret={} logs={} retry={})",
            self.total_observed_bytes(),
            self.transport_tx.len(),
            self.return_buf.len(),
            self.logs_and_trace.len(),
            self.retry_queue.len(),
        );
    }

    fn commit_release_once(&mut self, sig: &[u8]) {
        assert!(!self.committed, "WPT-12: double CommitRelease on same signing unit");
        assert_eq!(self.total_observed_bytes(), 0, "WPT-12: non-zero sink bytes prior to CommitRelease");
        self.committed = true;
        self.return_buf.extend_from_slice(sig);
        self.transport_tx.extend_from_slice(sig);
    }
}

/// Volatile zeroization + volatile readback verification (WPT-13).
fn volatile_zeroize_and_verify(buf: &mut [u8]) {
    let ptr = buf.as_mut_ptr();
    let len = buf.len();
    for i in 0..len {
        unsafe {
            core::ptr::write_volatile(ptr.add(i), 0u8);
        }
    }
    compiler_fence(Ordering::SeqCst);
    for i in 0..len {
        let v = unsafe { core::ptr::read_volatile(ptr.add(i)) };
        assert_eq!(
            v, 0,
            "WPT-13 ZEROIZATION VIOLATION: byte {i} remained 0x{v:02x} after volatile erasure"
        );
    }
    VOLATILE_ZEROIZE_VERIFIED.fetch_add(1, Ordering::Relaxed);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BranchSkip {
    None,
    SkipCompare,
    SkipVerify,
    SkipCanonical,
    SkipReauth,
    SkipCommit,
    FlipErrorBranch,
}

impl BranchSkip {
    fn from_byte(b: u8) -> Self {
        match b % 7 {
            0 => Self::None,
            1 => Self::SkipCompare,
            2 => Self::SkipVerify,
            3 => Self::SkipCanonical,
            4 => Self::SkipReauth,
            5 => Self::SkipCommit,
            _ => Self::FlipErrorBranch,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BarrierOutcome {
    Released,
    Withheld(&'static str),
}

/// Private buffers strictly inside the trusted release boundary.
struct TrustedBoundary {
    pass1_buf: Vec<u8>,
    pass2_buf: Vec<u8>,
    staged_buf: Vec<u8>,
    scratch_intermediates: [u8; 256],
    reserved_units: u64,
    burned_units: u64,
}

impl TrustedBoundary {
    fn new() -> Self {
        Self {
            pass1_buf: vec![0u8; MAX_SIG_BYTES],
            pass2_buf: vec![0u8; MAX_SIG_BYTES],
            staged_buf: vec![0u8; MAX_SIG_BYTES],
            scratch_intermediates: [0u8; 256],
            reserved_units: 0,
            burned_units: 0,
        }
    }

    fn erase_all_buffers(&mut self) {
        volatile_zeroize_and_verify(&mut self.pass1_buf);
        volatile_zeroize_and_verify(&mut self.pass2_buf);
        volatile_zeroize_and_verify(&mut self.staged_buf);
        volatile_zeroize_and_verify(&mut self.scratch_intermediates);
    }

    fn compute_seal(sig: &[u8], pk: &[u8; 40], msg: &[u8]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"W1-BARRIER-SEAL-v1");
        h.update(pk);
        h.update((msg.len() as u64).to_be_bytes());
        h.update(msg);
        h.update(sig);
        h.finalize().into()
    }

    /// Executes the full W1 9-step release contract inside the trusted boundary with optional:
    /// - pass fault injection (`inject_pass_fault`)
    /// - single-check branch-skip glitch (`skip`)
    /// - post-check output corruption (`post_corrupt`)
    /// - mid-sign abort point (`abort_stage`)
    #[allow(clippy::too_many_arguments)]
    fn execute_signing_unit(
        &mut self,
        sinks: &mut ObserverSinks,
        cand: Candidate,
        pool_idx: usize,
        msg: &[u8],
        inject_pass_fault: Option<(u8, u8)>, // (site_sel, bit) in pass 1
        skip: BranchSkip,
        post_corrupt: Option<(usize, u8)>,
        abort_stage: Option<u8>,
    ) -> BarrierOutcome {
        sinks.reset_unit();
        let sig_len = cand.sig_bytes();

        // Step 1: Reserve signing unit before any secret-dependent work.
        self.reserved_units += 1;
        let mut acc: u64 = 0;
        let mut inv_acc: u64 = !0u64;
        acc ^= TOK_RESERVE;
        inv_acc ^= TOK_RESERVE;

        // Populate secret-dependent scratch intermediates so volatile erasure is non-trivial.
        for (i, b) in self.scratch_intermediates.iter_mut().enumerate() {
            *b = 0xA5u8 ^ (i as u8) ^ msg.get(i % msg.len().max(1)).copied().unwrap_or(0x3C);
        }

        if abort_stage == Some(0) {
            self.burned_units += 1;
            self.erase_all_buffers();
            sinks.assert_zero_leak("abort-after-reserve");
            MIDSIGN_ABORTS_ERASED.fetch_add(1, Ordering::Relaxed);
            return BarrierOutcome::Withheld("abort_after_reserve");
        }

        // Step 2: Pre-authenticate long-lived key material.
        let (pk, pre_ok) = match cand {
            Candidate::Fs => {
                let e = &fs_regular_pool()[pool_idx];
                (e.key.public_key(), e.key.fuzz_check_key_material().is_ok())
            }
            Candidate::Cs => {
                let e = &cs_regular_pool()[pool_idx];
                (e.key.public_key(), e.key.fuzz_check_key_material().is_ok())
            }
            Candidate::Top => {
                let e = &top_regular_pool()[pool_idx];
                (e.key.public_key(), e.key.fuzz_check_key_material().is_ok())
            }
        };
        if !pre_ok {
            self.burned_units += 1;
            self.erase_all_buffers();
            sinks.assert_zero_leak("preauth-fail");
            return BarrierOutcome::Withheld("preauth_fail");
        }
        acc ^= TOK_PREAUTH;
        inv_acc ^= TOK_PREAUTH;

        // Step 3: Compute Pass 1 and Pass 2 into separate private buffers.
        match cand {
            Candidate::Fs => {
                let e = &fs_regular_pool()[pool_idx];
                let p1 = if let Some((site_sel, bit)) = inject_pass_fault {
                    let site = match site_sel % 4 {
                        0 => cand_fs::fault::Site::Derived(0),
                        1 => cand_fs::fault::Site::Search(0, true),
                        2 => cand_fs::fault::Site::ChainOut(1),
                        _ => cand_fs::fault::Site::PathOut(2),
                    };
                    cand_fs::fault::inject(site, 0, bit, || e.key.fuzz_sign_unchecked(msg)).0
                } else {
                    e.key.fuzz_sign_unchecked(msg)
                };
                self.pass1_buf[..sig_len].copy_from_slice(&p1);
                if abort_stage == Some(1) {
                    self.burned_units += 1;
                    self.erase_all_buffers();
                    sinks.assert_zero_leak("abort-after-pass1");
                    MIDSIGN_ABORTS_ERASED.fetch_add(1, Ordering::Relaxed);
                    return BarrierOutcome::Withheld("abort_after_pass1");
                }
                let p2 = e.key.fuzz_sign_unchecked(msg);
                self.pass2_buf[..sig_len].copy_from_slice(&p2);
            }
            Candidate::Cs => {
                let e = &cs_regular_pool()[pool_idx];
                let p1 = if let Some((site_sel, bit)) = inject_pass_fault {
                    let site = match site_sel % 3 {
                        0 => cand_cs::fault::Site::Derived(0),
                        1 => cand_cs::fault::Site::ChainOut(1),
                        _ => cand_cs::fault::Site::PathOut(2),
                    };
                    cand_cs::fault::inject(site, 0, bit, || e.key.fuzz_sign_unchecked(msg)).0
                } else {
                    e.key.fuzz_sign_unchecked(msg)
                };
                self.pass1_buf[..sig_len].copy_from_slice(&p1);
                if abort_stage == Some(1) {
                    self.burned_units += 1;
                    self.erase_all_buffers();
                    sinks.assert_zero_leak("abort-after-pass1");
                    MIDSIGN_ABORTS_ERASED.fetch_add(1, Ordering::Relaxed);
                    return BarrierOutcome::Withheld("abort_after_pass1");
                }
                let p2 = e.key.fuzz_sign_unchecked(msg);
                self.pass2_buf[..sig_len].copy_from_slice(&p2);
            }
            Candidate::Top => {
                let e = &top_regular_pool()[pool_idx];
                let p1 = if let Some((site_sel, bit)) = inject_pass_fault {
                    let site = match site_sel % 4 {
                        0 => cand_top::fault::Site::Derived(0),
                        1 => cand_top::fault::Site::Search(0, true),
                        2 => cand_top::fault::Site::ChainOut(1),
                        _ => cand_top::fault::Site::PathOut(2),
                    };
                    cand_top::fault::inject(site, 0, bit, || e.key.fuzz_sign_unchecked(msg)).0
                } else {
                    e.key.fuzz_sign_unchecked(msg)
                };
                self.pass1_buf[..sig_len].copy_from_slice(&p1);
                if abort_stage == Some(1) {
                    self.burned_units += 1;
                    self.erase_all_buffers();
                    sinks.assert_zero_leak("abort-after-pass1");
                    MIDSIGN_ABORTS_ERASED.fetch_add(1, Ordering::Relaxed);
                    return BarrierOutcome::Withheld("abort_after_pass1");
                }
                let p2 = e.key.fuzz_sign_unchecked(msg);
                self.pass2_buf[..sig_len].copy_from_slice(&p2);
            }
        }
        sinks.assert_zero_leak("after-two-passes");

        if abort_stage == Some(2) {
            self.burned_units += 1;
            self.erase_all_buffers();
            sinks.assert_zero_leak("abort-after-pass2");
            MIDSIGN_ABORTS_ERASED.fetch_add(1, Ordering::Relaxed);
            return BarrierOutcome::Withheld("abort_after_pass2");
        }

        // For `FlipErrorBranch` (WPT-11 / release-11), ensure an underlying check genuinely fails
        // so there is a real error branch to flip/skip: if pass 1 and pass 2 still agree (e.g.,
        // no pass fault was injected or a pass-1 fault was a no-op), flip 1 bit in `pass2_buf`
        // before comparison so Step 4 fails while `pass1_buf` stays valid — testing that the
        // hardened CommitRelease gate catches the flipped error branch and withholds (0 bytes).
        if skip == BranchSkip::FlipErrorBranch
            && self.pass1_buf[..sig_len] == self.pass2_buf[..sig_len]
        {
            let flip_off = (self.reserved_units as usize + pool_idx) % sig_len;
            self.pass2_buf[flip_off] ^= 1u8;
        }

        // Step 4: Complete byte comparison (with single-branch-skip simulation).
        let mut primary_compare_ok = false;
        if skip != BranchSkip::SkipCompare {
            primary_compare_ok = self.pass1_buf[..sig_len] == self.pass2_buf[..sig_len];
            if primary_compare_ok {
                acc ^= TOK_COMPARE;
                inv_acc ^= TOK_COMPARE;
            }
        }
        // Notice: if `FlipErrorBranch` flips the early return check, execution continues to
        // the redundant CommitRelease gate below which MUST still reject!
        let early_fail_compare = !primary_compare_ok && skip != BranchSkip::FlipErrorBranch;
        if early_fail_compare {
            self.burned_units += 1;
            self.erase_all_buffers();
            sinks.assert_zero_leak("compare-fail");
            if skip == BranchSkip::SkipCompare {
                BRANCH_SKIPS_BLOCKED.fetch_add(1, Ordering::Relaxed);
            }
            return BarrierOutcome::Withheld("compare_mismatch_or_skip");
        }

        // Step 5: Independent final verification.
        let mut primary_verify_ok = false;
        if skip != BranchSkip::SkipVerify {
            let cand_ok = match cand {
                Candidate::Fs => cand_fs::verify(&pk, msg, &self.pass1_buf[..sig_len]),
                Candidate::Cs => cand_cs::verify(&pk, msg, &self.pass1_buf[..sig_len]),
                Candidate::Top => cand_top::verify(&pk, msg, &self.pass1_buf[..sig_len]),
            };
            let oracle_ok = oracle::verify(cand, &pk, msg, &self.pass1_buf[..sig_len]);
            primary_verify_ok = cand_ok && oracle_ok;
            if primary_verify_ok {
                acc ^= TOK_VERIFY;
                inv_acc ^= TOK_VERIFY;
            }
        }
        if !primary_verify_ok && skip != BranchSkip::FlipErrorBranch {
            self.burned_units += 1;
            self.erase_all_buffers();
            sinks.assert_zero_leak("verify-fail");
            if skip == BranchSkip::SkipVerify {
                BRANCH_SKIPS_BLOCKED.fetch_add(1, Ordering::Relaxed);
            }
            return BarrierOutcome::Withheld("verify_fail_or_skip");
        }

        // Step 6: Fixed-sum minimal-counter canonicality check.
        let mut primary_canon_ok = false;
        if skip != BranchSkip::SkipCanonical {
            primary_canon_ok = match cand {
                Candidate::Fs => cand_fs::is_canonical(&pk, msg, &self.pass1_buf[..sig_len]),
                Candidate::Cs => true,
                Candidate::Top => cand_top::is_canonical(&pk, msg, &self.pass1_buf[..sig_len]),
            };
            if primary_canon_ok {
                acc ^= TOK_CANON;
                inv_acc ^= TOK_CANON;
            }
        }
        if !primary_canon_ok && skip != BranchSkip::FlipErrorBranch {
            self.burned_units += 1;
            self.erase_all_buffers();
            sinks.assert_zero_leak("canon-fail");
            if skip == BranchSkip::SkipCanonical {
                BRANCH_SKIPS_BLOCKED.fetch_add(1, Ordering::Relaxed);
            }
            return BarrierOutcome::Withheld("canonical_fail_or_skip");
        }

        // Step 7: Post-check key reauthentication.
        let mut primary_reauth_ok = false;
        if skip != BranchSkip::SkipReauth {
            primary_reauth_ok = match cand {
                Candidate::Fs => fs_regular_pool()[pool_idx].key.fuzz_check_key_material().is_ok(),
                Candidate::Cs => cs_regular_pool()[pool_idx].key.fuzz_check_key_material().is_ok(),
                Candidate::Top => top_regular_pool()[pool_idx].key.fuzz_check_key_material().is_ok(),
            };
            if primary_reauth_ok {
                acc ^= TOK_REAUTH;
                inv_acc ^= TOK_REAUTH;
            }
        }
        if !primary_reauth_ok && skip != BranchSkip::FlipErrorBranch {
            self.burned_units += 1;
            self.erase_all_buffers();
            sinks.assert_zero_leak("reauth-fail");
            if skip == BranchSkip::SkipReauth {
                BRANCH_SKIPS_BLOCKED.fetch_add(1, Ordering::Relaxed);
            }
            return BarrierOutcome::Withheld("reauth_fail_or_skip");
        }

        // Step 8: Stage complete signature inside private boundary + compute integrity seal.
        self.staged_buf[..sig_len].copy_from_slice(&self.pass1_buf[..sig_len]);
        let seal = Self::compute_seal(&self.staged_buf[..sig_len], &pk, msg);
        if skip != BranchSkip::SkipCommit {
            acc ^= TOK_COMMIT;
            inv_acc ^= TOK_COMMIT;
        }

        // Optional post-check output corruption injected AFTER checks pass, BEFORE CommitRelease!
        if let Some((off, bit)) = post_corrupt {
            self.staged_buf[off % sig_len] ^= 1u8 << (bit & 7);
        }

        // Step 9: Hardened Single Late Output Barrier (`CommitRelease`).
        // Re-checks redundant dual-encoded token accumulators, byte equality across pass1/pass2/staged,
        // and the pre-transmit SHA-256 seal before ANY byte may enter `ObserverSinks`!
        let tokens_valid = acc == ALL_CHECKS_ACC && inv_acc == !ALL_CHECKS_ACC;
        let redundant_eq = self.staged_buf[..sig_len] == self.pass1_buf[..sig_len]
            && self.staged_buf[..sig_len] == self.pass2_buf[..sig_len];
        let seal_valid = Self::compute_seal(&self.staged_buf[..sig_len], &pk, msg) == seal;
        let redundant_verify = oracle::verify(cand, &pk, msg, &self.staged_buf[..sig_len]);

        if !(tokens_valid && redundant_eq && seal_valid && redundant_verify) {
            self.burned_units += 1;
            self.erase_all_buffers();
            sinks.assert_zero_leak("commit-gate-reject");
            if post_corrupt.is_some() && !seal_valid {
                POST_CHECK_CORRUPTIONS_BLOCKED.fetch_add(1, Ordering::Relaxed);
            }
            if skip != BranchSkip::None {
                BRANCH_SKIPS_BLOCKED.fetch_add(1, Ordering::Relaxed);
            }
            return BarrierOutcome::Withheld("hardened_commit_gate_rejected");
        }

        // If any branch skip, post-check corruption, or pass fault occurred, we MUST NEVER reach here!
        assert_eq!(
            skip,
            BranchSkip::None,
            "WPT-11 VIOLATION: single branch skip {skip:?} reached CommitRelease!"
        );
        assert!(
            post_corrupt.is_none(),
            "WPT-12 VIOLATION: post-check output corruption reached CommitRelease!"
        );

        // Single atomic output transition!
        sinks.commit_release_once(&self.staged_buf[..sig_len]);
        // Erase private candidate buffers after releasing the final signature.
        self.erase_all_buffers();
        BARRIER_HONEST_RELEASES.fetch_add(1, Ordering::Relaxed);
        BarrierOutcome::Released
    }
}

fn send_apdu(signer: &mut Signer, ins: u8, p1: u8, p2: u8, data: &[u8]) -> (AppSW, Vec<u8>) {
    LEDGER_APDUS_DISPATCHED.fetch_add(1, Ordering::Relaxed);
    dispatch_apdu(
        signer,
        ApduHeader {
            cla: EXPECTED_CLA,
            ins,
            p1,
            p2,
        },
        data,
    )
}

/// Exercises REAL Ledger firmware APDU dispatch (`bonsai.tf-pin/ledger/src/`) behind an observer
/// sink. Strict mode exposes early streaming (`0x21 Next` releasing randomizer prefix before
/// full signature completion/verification); companion mode counts it and validates APDU gates.
fn run_real_ledger_probe(
    sinks: &mut ObserverSinks,
    key_iter: u32,
    msg_iter: u32,
    corrupt_top_path: bool,
    flip_off: usize,
    flip_bit: u8,
    mid_abort: bool,
    step_idx: usize,
) {
    let defer = defer_known_bugs();
    sinks.reset_unit();
    reset_rng(u64::from(key_iter) ^ (u64::from(msg_iter) << 16));
    let mut signer = Signer::new();

    let (sw, _) = send_apdu(&mut signer, INS_SETUP, 0, 0, &key_iter.to_be_bytes());
    assert_eq!(sw, AppSW::Ok);
    let mut raw_top_leaves = Vec::with_capacity(512 * 20);
    for _ in 0..TOTAL_TOP_LEAF_PAGES {
        let (sw, page) = send_apdu(&mut signer, INS_TOP_LEAVES, 0, 0, &[]);
        assert_eq!(sw, AppSW::Ok);
        raw_top_leaves.extend_from_slice(&page);
    }
    let (sw_pk, pk_bytes) = send_apdu(&mut signer, INS_PUBLIC_KEY, 0, 0, &[]);
    assert_eq!(sw_pk, AppSW::Ok);
    let pk_arr: [u8; 40] = pk_bytes.try_into().unwrap();
    let (sw_up, up_bytes) = send_apdu(&mut signer, INS_UPPER_SIBLINGS, 0, 0, &[]);
    assert_eq!(sw_up, AppSW::Ok);
    let pk_seed: [u8; 20] = pk_arr[..20].try_into().unwrap();
    let top_levels = build_tree_levels(&pk_seed, 2, 0, &raw_top_leaves, 9, &up_bytes);

    let (sw_st, st_resp) = send_apdu(&mut signer, INS_START, 0, 0, &msg_iter.to_be_bytes());
    assert_eq!(sw_st, AppSW::Ok);
    let top_leaf = u16::from_be_bytes([st_resp[0], st_resp[1]]);
    ftrace!(
        "step={step_idx} op=LedgerStart key_iter={key_iter} msg_iter={msg_iter} top_leaf={top_leaf} corrupt_path={corrupt_top_path} mid_abort={mid_abort}"
    );

    let mut path = path_for(&top_levels, u32::from(top_leaf));
    if corrupt_top_path {
        let plen = path.len();
        path[flip_off % plen] ^= 1u8 << (flip_bit & 7);
        let (sw1, _) = send_apdu(&mut signer, INS_TOP_PATH, 1, 0, &path[..160]);
        assert_eq!(sw1, AppSW::Ok);
        let (sw2, _) = send_apdu(&mut signer, INS_TOP_PATH, 0, 0, &path[160..]);
        assert_eq!(sw2, AppSW::BadCachePath);
        let (sw_nx, resp) = send_apdu(&mut signer, INS_NEXT, 0, 0, &[]);
        assert_eq!(sw_nx, AppSW::NotReady);
        assert!(resp.is_empty(), "Ledger leaked bytes after corrupt 0x26 TopPath!");
        sinks.assert_zero_leak("ledger-corrupt-top-path");
        LEDGER_CORRUPT_PATH_BLOCKED.fetch_add(1, Ordering::Relaxed);
        ftrace!("step={step_idx} op=LedgerCorruptPath -> blocked sw=0x6A80 tx_bytes=0");
        return;
    }

    let (sw1, _) = send_apdu(&mut signer, INS_TOP_PATH, 1, 0, &path[..160]);
    assert_eq!(sw1, AppSW::Ok);
    let (sw2, _) = send_apdu(&mut signer, INS_TOP_PATH, 0, 0, &path[160..]);
    assert_eq!(sw2, AppSW::Ok);

    // First 0x21 Next emits 20-byte randomizer prefix BEFORE remaining 7,792 bytes are computed/checked!
    let (sw_first, chunk0) = send_apdu(&mut signer, INS_NEXT, 0, 0, &[]);
    assert_eq!(sw_first, AppSW::Ok);
    assert_eq!(chunk0.len(), 20);
    sinks.transport_tx.extend_from_slice(&chunk0);

    if mid_abort {
        // Mid-stream abort via new 0x24 Setup after 20B prefix already left over APDU transport!
        let (sw_ab, _) = send_apdu(&mut signer, INS_SETUP, 0, 0, &0u32.to_be_bytes());
        assert_eq!(sw_ab, AppSW::Ok);
        ftrace!(
            "step={step_idx} op=LedgerMidAbort -> early_stream_prefix_bytes={} committed={}",
            sinks.transport_tx.len(),
            sinks.committed
        );
    }

    if !sinks.committed && !sinks.transport_tx.is_empty() {
        if defer {
            DEFERRED_LEDGER_EARLY_STREAM.fetch_add(1, Ordering::Relaxed);
            ftrace!(
                "step={step_idx} op=LedgerEarlyStream -> DEFERRED (tx_bytes={} before full sig/verify/commit)",
                sinks.transport_tx.len()
            );
        } else {
            panic!(
                "WPT-12/WPT-02 SHIPPING DEFECT (bonsai.tf-pin/ledger/src/sign.rs): 0x21 Next streamed {} partial signature bytes into transport_tx before two-pass/verify/CommitRelease!",
                sinks.transport_tx.len()
            );
        }
    }

    if !mid_abort {
        // Complete draining into a private buffer to confirm real Ledger produces valid 7,812B sig.
        let mut full = chunk0;
        while full.len() < 7812 {
            let (sw_n, ch) = send_apdu(&mut signer, INS_NEXT, 0, 0, &[]);
            assert_eq!(sw_n, AppSW::Ok);
            assert!(!ch.is_empty());
            full.extend_from_slice(&ch);
        }
        let msg = fixture::message(msg_iter);
        assert!(
            zpq_blake2_160::verify(&pk_arr, &msg, &full),
            "Ledger completed ZPQ-B2SB-160 signature failed zpq_blake2_160::verify"
        );
        ftrace!("step={step_idx} op=LedgerDrainComplete -> 7812B verified=true");
    }
}

/// Exercises REAL Keystone Bonsai signer (`keystone3-firmware.bf/rust/apps/zcash_bonsai/src/lib.rs`).
fn run_real_keystone_probe(
    sinks: &mut ObserverSinks,
    msg: &[u8],
    account_probe: u32,
    step_idx: usize,
) {
    let defer = defer_known_bugs();
    sinks.reset_unit();
    KEYSTONE_PROBES_RUN.fetch_add(1, Ordering::Relaxed);

    let (sk, pk, _comm) = keystone_cached_key();
    let ctx = b"ZCASH/PQ/OUT/regtest\x00\x01";
    let mut framed = Vec::with_capacity(1 + ctx.len() + msg.len());
    framed.push(ctx.len() as u8);
    framed.extend_from_slice(ctx);
    framed.extend_from_slice(msg);

    let sig = sk.sign(&framed);
    assert!(
        shipping_bonsai::verify(pk, &framed, &sig),
        "Keystone Bonsai signature failed shipping verifier"
    );
    // Probe Keystone origin validation (hardened bounds).
    let invalid_acc = (1u32 << 31) | (account_probe & 0xff);
    assert!(keystone_bonsai_wrap::provision(&[0x11; 32], invalid_acc, 0).is_err());

    if let Some(gap) = keystone_shipping_gap() {
        ftrace!("step={step_idx} op=KeystoneUncheckedSign sig_len={} gap=true", sig.len());
        if defer {
            DEFERRED_KEYSTONE_UNCHECKED.fetch_add(1, Ordering::Relaxed);
        } else {
            panic!("{gap} (Keystone released {}B signature without W1 barrier)", sig.len());
        }
    }
}

fuzz_target!(|data: &[u8]| {
    register_exit_reporter(report_reachability);
    RUNS.fetch_add(1, Ordering::Relaxed);

    if data.len() < 4 {
        return;
    }

    let mut boundary = TrustedBoundary::new();
    let mut sinks = ObserverSinks::default();

    let mut i = 0usize;
    let mut step = 0usize;
    let mut ledger_runs = 0u8;
    let mut barrier_runs = 0u8;

    while i + 4 <= data.len() && step < 12 {
        let op = data[i];
        let a = data[i + 1];
        let b = data[i + 2];
        let c = data[i + 3];
        i += 4;
        let msg_len = usize::from(c) % 24;
        let msg_end = (i + msg_len).min(data.len());
        let msg = &data[i..msg_end];
        i = msg_end;

        match op % 6 {
            // 0: Hardened barrier honest signing (all 3 K2/W1 candidates).
            0 if barrier_runs < 3 => {
                barrier_runs += 1;
                let cand = Candidate::ALL[usize::from(a % 3)];
                let pool_idx = usize::from(b) % POOL_SIZE;
                let out = boundary.execute_signing_unit(
                    &mut sinks,
                    cand,
                    pool_idx,
                    msg,
                    None,
                    BranchSkip::None,
                    None,
                    None,
                );
                assert_eq!(out, BarrierOutcome::Released);
                assert!(sinks.committed);
                assert_eq!(sinks.return_buf.len(), cand.sig_bytes());
                assert_eq!(sinks.transport_tx, sinks.return_buf);
                ftrace!(
                    "step={step} op=BarrierHonest cand={} pool={pool_idx} msg_len={} -> Released({}B) zeroized=true",
                    cand.name(),
                    msg.len(),
                    sinks.return_buf.len()
                );
            }
            // 1: Hardened barrier with single-check branch skip (+ optional pass fault) (WPT-11).
            1 if barrier_runs < 3 => {
                barrier_runs += 1;
                let cand = Candidate::ALL[usize::from(a % 3)];
                let pool_idx = usize::from(b) % POOL_SIZE;
                let skip = BranchSkip::from_byte(1 + (c % 6)); // always a real branch skip!
                let pass_fault = if (a & 0x80) != 0 {
                    Some((b, c))
                } else {
                    None
                };
                let out = boundary.execute_signing_unit(
                    &mut sinks,
                    cand,
                    pool_idx,
                    msg,
                    pass_fault,
                    skip,
                    None,
                    None,
                );
                // Every single-check branch skip (including `FlipErrorBranch`, which guarantees
                // an underlying compare failure) MUST be withheld with 0 bytes observed!
                assert!(
                    matches!(out, BarrierOutcome::Withheld(_)),
                    "WPT-11 VIOLATION: branch skip {skip:?} with fault={pass_fault:?} was NOT withheld!"
                );
                sinks.assert_zero_leak("branch-skip-withheld");
                ftrace!(
                    "step={step} op=BarrierBranchSkip cand={} skip={skip:?} pass_fault={pass_fault:?} -> {out:?} tx_bytes={} zeroized=true",
                    cand.name(),
                    sinks.total_observed_bytes()
                );
            }
            // 2: Post-check output corruption BEFORE CommitRelease (WPT-12, WPT-13).
            2 if barrier_runs < 3 => {
                barrier_runs += 1;
                let cand = Candidate::ALL[usize::from(a % 3)];
                let pool_idx = usize::from(b) % POOL_SIZE;
                let off = (usize::from(b) << 5) ^ usize::from(c);
                let out = boundary.execute_signing_unit(
                    &mut sinks,
                    cand,
                    pool_idx,
                    msg,
                    None,
                    BranchSkip::None,
                    Some((off, a & 7)),
                    None,
                );
                assert!(
                    matches!(out, BarrierOutcome::Withheld(_)),
                    "WPT-12 VIOLATION: post-check corruption was NOT withheld!"
                );
                sinks.assert_zero_leak("post-check-corrupt");
                ftrace!(
                    "step={step} op=BarrierPostCheckCorrupt cand={} off={} bit={} -> {out:?} tx_bytes=0 zeroized=true",
                    cand.name(),
                    off % cand.sig_bytes(),
                    a & 7
                );
            }
            // 3: Mid-sign abort at Reserve / Pass1 / Pass2 -> 0 bytes + volatile zeroization (WPT-12, WPT-13).
            3 if barrier_runs < 3 => {
                barrier_runs += 1;
                let cand = Candidate::ALL[usize::from(a % 3)];
                let pool_idx = usize::from(b) % POOL_SIZE;
                let abort_stage = c % 3;
                let out = boundary.execute_signing_unit(
                    &mut sinks,
                    cand,
                    pool_idx,
                    msg,
                    None,
                    BranchSkip::None,
                    None,
                    Some(abort_stage),
                );
                assert!(matches!(out, BarrierOutcome::Withheld(_)));
                sinks.assert_zero_leak("midsign-abort");
                ftrace!(
                    "step={step} op=BarrierMidAbort cand={} stage={abort_stage} -> {out:?} tx_bytes=0 zeroized=true",
                    cand.name()
                );
            }
            // 4: Real Ledger firmware APDU dispatch probe (bonsai.tf-pin/ledger/src/).
            4 if ledger_runs < 1 => {
                ledger_runs += 1;
                let key_iter = u32::from(a % 4);
                let msg_iter = 130u32 + u32::from(b % 10);
                let corrupt_path = (c & 1) != 0;
                let mid_abort = (c & 2) != 0;
                let flip_off = usize::from(a) + usize::from(b);
                run_real_ledger_probe(
                    &mut sinks,
                    key_iter,
                    msg_iter,
                    corrupt_path,
                    flip_off,
                    c >> 2,
                    mid_abort,
                    step,
                );
            }
            // 5: Real Keystone Bonsai signer probe (keystone3-firmware.bf/rust/apps/zcash_bonsai/src/lib.rs).
            _ => {
                run_real_keystone_probe(&mut sinks, msg, u32::from(a), step);
            }
        }
        step += 1;
    }

    // Explicit WPT-20 boundary invariant: physical/side-channel control is NEVER software-closed.
    debug_assert_eq!(WPT_20_CONTROL_ID, "fault.physical-and-side-channel");
});
