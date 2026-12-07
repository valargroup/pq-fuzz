//! Target 1 (`verify_raw`, FUZZ-001): raw-byte totality, zero-allocation guard,
//! exact hash-count upper bound, and independent-oracle differential verification
//! for `zpq-blake2-160 0.3.0`.
//!
//! Asserts on every input:
//! 1. `zpq_blake2_160::verify` never panics and performs ZERO Rust heap allocations.
//! 2. `zpq_blake2_160::verify`, untraced `internals::verify_untraced`, and
//!    independent from-spec `refimpl::verify` (`blake2s_simd`/`blake2b_simd`) all agree.
//! 3. Any length other than `pk.len() == 40 && sig.len() == 7812` rejects with 0 hashes.
//! 4. Instrumented hash counts never exceed `(f: 435, t: 216, t_blocks: 242, digits: 3, md: 1)`.
//! 5. No unknown signature verifies (only seeded pinned KAT triples may accept).
#![no_main]

use bonsai_fuzz_support::{
    internals,
    refimpl::{self, Reject},
    util::{known_valid_kat_digests, register_exit_reporter, triple_digest},
};
use libfuzzer_sys::fuzz_target;
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Once;

struct CountingAlloc;

static ALLOC_GUARD: AtomicBool = AtomicBool::new(false);
static ALLOC_CALLS: AtomicUsize = AtomicUsize::new(0);
static ALLOC_BYTES: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if ALLOC_GUARD.load(Ordering::Relaxed) {
            ALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
            ALLOC_BYTES.fetch_add(layout.size(), Ordering::Relaxed);
        }
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        if ALLOC_GUARD.load(Ordering::Relaxed) {
            ALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
            ALLOC_BYTES.fetch_add(layout.size(), Ordering::Relaxed);
        }
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if ALLOC_GUARD.load(Ordering::Relaxed) {
            ALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
            ALLOC_BYTES.fetch_add(new_size, Ordering::Relaxed);
        }
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: CountingAlloc = CountingAlloc;

static TOTAL: AtomicU64 = AtomicU64::new(0);
static EXACT_LEN: AtomicU64 = AtomicU64::new(0);
static REJ_PK_LEN: AtomicU64 = AtomicU64::new(0);
static REJ_SIG_LEN: AtomicU64 = AtomicU64::new(0);
static REJ_L0: AtomicU64 = AtomicU64::new(0);
static REJ_L1: AtomicU64 = AtomicU64::new(0);
static REJ_L2: AtomicU64 = AtomicU64::new(0);
static REJ_ROOT: AtomicU64 = AtomicU64::new(0);
static ACCEPTED_KAT: AtomicU64 = AtomicU64::new(0);
static ZERO_ALLOC_OK: AtomicU64 = AtomicU64::new(0);

extern "C" fn report_reachability() {
    eprintln!(
        "[reachability] verify_raw total={} exact_len={} rej_pk_len={} rej_sig_len={} rej_l0={} rej_l1={} rej_l2={} rej_root={} accepted_kat={} zero_alloc_checked={}",
        TOTAL.load(Ordering::Relaxed),
        EXACT_LEN.load(Ordering::Relaxed),
        REJ_PK_LEN.load(Ordering::Relaxed),
        REJ_SIG_LEN.load(Ordering::Relaxed),
        REJ_L0.load(Ordering::Relaxed),
        REJ_L1.load(Ordering::Relaxed),
        REJ_L2.load(Ordering::Relaxed),
        REJ_ROOT.load(Ordering::Relaxed),
        ACCEPTED_KAT.load(Ordering::Relaxed),
        ZERO_ALLOC_OK.load(Ordering::Relaxed),
    );
}

fn init_once() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        register_exit_reporter(report_reachability);
        let _ = known_valid_kat_digests();
        let _ = zpq_blake2_160::verify(&[0u8; 40], &[], &[0u8; 7812]);
        let _ = internals::verify_untraced(&[0u8; 40], &[], &[0u8; 7812]);
    });
}

fn check_one(pk: &[u8], msg: &[u8], sig: &[u8]) {
    TOTAL.fetch_add(1, Ordering::Relaxed);
    let exact = pk.len() == 40 && sig.len() == 7812;
    if exact {
        EXACT_LEN.fetch_add(1, Ordering::Relaxed);
    }

    zpq_blake2_160::trace::reset();
    ALLOC_CALLS.store(0, Ordering::SeqCst);
    ALLOC_BYTES.store(0, Ordering::SeqCst);
    ALLOC_GUARD.store(true, Ordering::SeqCst);
    let accepted = zpq_blake2_160::verify(pk, msg, sig);
    let untraced = internals::verify_untraced(pk, msg, sig);
    ALLOC_GUARD.store(false, Ordering::SeqCst);

    let calls = ALLOC_CALLS.load(Ordering::SeqCst);
    let bytes = ALLOC_BYTES.load(Ordering::SeqCst);
    assert_eq!(
        (calls, bytes),
        (0, 0),
        "verify allocated on heap: calls={calls} bytes={bytes}"
    );
    ZERO_ALLOC_OK.fetch_add(1, Ordering::Relaxed);

    let counts = zpq_blake2_160::trace::counts();
    assert!(counts.f <= 435, "F count exceeded bound: {}", counts.f);
    assert!(counts.t <= 216, "T count exceeded bound: {}", counts.t);
    assert!(
        counts.t_blocks <= 242,
        "T blocks exceeded bound: {}",
        counts.t_blocks
    );
    assert!(
        counts.digits <= 3,
        "digit hash count exceeded bound: {}",
        counts.digits
    );
    assert!(
        counts.message_digests <= 1,
        "message digest count exceeded bound: {}",
        counts.message_digests
    );

    if !exact {
        assert!(!accepted, "invalid length accepted");
        assert_eq!(counts.f, 0);
        assert_eq!(counts.t, 0);
        assert_eq!(counts.t_blocks, 0);
        assert_eq!(counts.digits, 0);
        assert_eq!(counts.message_digests, 0);
    }

    assert_eq!(accepted, untraced, "traced vs untraced crate verify disagreement");

    let ref_res = refimpl::verify(pk, msg, sig);
    assert_eq!(
        accepted,
        ref_res.is_ok(),
        "crate vs independent refimpl disagreement: {ref_res:?}"
    );

    match ref_res {
        Ok(_) => {
            ACCEPTED_KAT.fetch_add(1, Ordering::Relaxed);
            assert_eq!(
                (
                    counts.f,
                    counts.t,
                    counts.t_blocks,
                    counts.digits,
                    counts.message_digests
                ),
                (435, 216, 242, 3, 1),
                "accepted signature did not match exact verification work"
            );
            assert!(
                known_valid_kat_digests().contains(&triple_digest(pk, msg, sig)),
                "forgery: an unknown signature verified without a key"
            );
        }
        Err(Reject::PublicKeyLength) => {
            REJ_PK_LEN.fetch_add(1, Ordering::Relaxed);
        }
        Err(Reject::SignatureLength) => {
            REJ_SIG_LEN.fetch_add(1, Ordering::Relaxed);
        }
        Err(Reject::DigitHash { layer: 0 }) => {
            REJ_L0.fetch_add(1, Ordering::Relaxed);
        }
        Err(Reject::DigitHash { layer: 1 }) => {
            REJ_L1.fetch_add(1, Ordering::Relaxed);
        }
        Err(Reject::DigitHash { layer: 2 }) => {
            REJ_L2.fetch_add(1, Ordering::Relaxed);
        }
        Err(Reject::DigitHash { .. }) => unreachable!(),
        Err(Reject::Root) => {
            REJ_ROOT.fetch_add(1, Ordering::Relaxed);
        }
    }
}

fuzz_target!(|data: &[u8]| {
    init_once();
    if data.len() < 3 {
        check_one(data, &[], &[]);
        return;
    }
    // Byte 0 picks the key length near 40 (0..=199 -> 40; 200..=255 -> 12..=67).
    // Bytes 1..3 pick the message length mod 512. Remaining bytes are the signature.
    let pk_len = match data[0] {
        0..=199 => 40,
        b => usize::from(b - 200) + 12,
    };
    let msg_len = usize::from(u16::from_be_bytes([data[1], data[2]])) % 512;
    let rest = &data[3..];
    let pk = &rest[..pk_len.min(rest.len())];
    let rest = &rest[pk.len()..];
    let msg = &rest[..msg_len.min(rest.len())];
    let sig = &rest[msg.len()..];
    check_one(pk, msg, sig);
});
