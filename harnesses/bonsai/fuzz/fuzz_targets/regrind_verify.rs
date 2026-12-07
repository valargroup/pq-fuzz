//! Target 3 (`regrind_verify`): fuzzer-chosen `(pk, msg, sig_body)` with all 3
//! layer counters reground via `oracle::regrind` so EVERY input passes every
//! digit hash and reaches the final root comparison in `zpq_blake2_160::verify`.
//!
//! Asserts:
//! 1. Independent `refimpl::verify` reaches `Err(Reject::Root)` on every input.
//! 2. `zpq_blake2_160::verify` rejects AND executes the exact full verification
//!    hash count `(f=435, t=216, t_blocks=242, digits=3, md=1)` proving the crate
//!    under test reached the final root comparison.
//! 3. Untraced internal verifier `internals::verify_untraced` also rejects.
#![no_main]

use bonsai_fuzz_support::{
    internals,
    oracle::regrind,
    refimpl::{self, Reject},
    util::register_exit_reporter,
};
use libfuzzer_sys::fuzz_target;
use std::sync::atomic::{AtomicU64, Ordering};

static TOTAL: AtomicU64 = AtomicU64::new(0);
static SKIPPED_SHORT: AtomicU64 = AtomicU64::new(0);
static REACHED_ROOT_CMP: AtomicU64 = AtomicU64::new(0);
static FULL_WORK_CRATE: AtomicU64 = AtomicU64::new(0);

extern "C" fn report_reachability() {
    eprintln!(
        "[reachability] regrind_verify total={} skipped_short={} reached_root_cmp={} full_work_crate_verified={} accepted=0",
        TOTAL.load(Ordering::Relaxed),
        SKIPPED_SHORT.load(Ordering::Relaxed),
        REACHED_ROOT_CMP.load(Ordering::Relaxed),
        FULL_WORK_CRATE.load(Ordering::Relaxed),
    );
}

fuzz_target!(|data: &[u8]| {
    register_exit_reporter(report_reachability);
    TOTAL.fetch_add(1, Ordering::Relaxed);
    if data.len() < 40 {
        SKIPPED_SHORT.fetch_add(1, Ordering::Relaxed);
        return;
    }
    let pk: [u8; 40] = data[..40].try_into().unwrap();
    let rest = &data[40..];
    let (msg, body) = match rest.split_first() {
        Some((&len, tail)) => tail.split_at(usize::from(len).min(tail.len())),
        None => (&[][..], &[][..]),
    };
    let mut sig = [0u8; 7812];
    if !body.is_empty() {
        for (i, b) in sig.iter_mut().enumerate() {
            *b = body[i % body.len()] ^ (i / body.len()) as u8;
        }
    }

    let ground = regrind(&pk, msg, &sig);
    assert_eq!(
        refimpl::verify(&pk, msg, &ground).err(),
        Some(Reject::Root),
        "reground input failed to reach final root comparison"
    );
    REACHED_ROOT_CMP.fetch_add(1, Ordering::Relaxed);

    zpq_blake2_160::trace::reset();
    let accepted = zpq_blake2_160::verify(&pk, msg, &ground);
    let counts = zpq_blake2_160::trace::counts();
    assert!(!accepted, "a forgery without any secret verified");
    assert_eq!(
        (
            counts.f,
            counts.t,
            counts.t_blocks,
            counts.digits,
            counts.message_digests
        ),
        (435, 216, 242, 3, 1),
        "crate verifier did not execute full verification work to root comparison"
    );
    FULL_WORK_CRATE.fetch_add(1, Ordering::Relaxed);

    assert!(!internals::verify_untraced(&pk, msg, &ground));
});
