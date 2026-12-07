//! Target 4 (`sign_roundtrip`): cached 8-key Regular pool optimization plus
//! seed-varying Regular mode for `zpq-blake2-160 0.3.0`.
//!
//! Asserts:
//! 1. Public key matches independent from-spec `refimpl::Key`.
//! 2. Signature verifies under `zpq_blake2_160::verify`, `internals::verify_untraced`,
//!    and independent `refimpl::verify`.
//! 3. Signing twice yields byte-identical signatures (determinism).
//! 4. Crate signature equals independent `refimpl::Key::sign` byte-for-byte.
//! 5. Regular signatures land in the regular slice (`position & 0xFE00_8080 == 0`).
//! 6. Appending `0x00` to the message causes verification to reject.
#![no_main]

use bonsai_fuzz_support::{
    internals,
    refimpl::{self, Key, Mode},
    util::{register_exit_reporter, regular_key_pool, KEY_POOL_SIZE},
};
use libfuzzer_sys::fuzz_target;
use std::sync::atomic::{AtomicU64, Ordering};
use zpq_blake2_160::{KeyMode, SigningKey};

static TOTAL: AtomicU64 = AtomicU64::new(0);
static CACHED_REGULAR: AtomicU64 = AtomicU64::new(0);
static SEED_VARYING: AtomicU64 = AtomicU64::new(0);
static EMPTY_MSG: AtomicU64 = AtomicU64::new(0);
static LONG_MSG: AtomicU64 = AtomicU64::new(0);

extern "C" fn report_reachability() {
    eprintln!(
        "[reachability] sign_roundtrip total={} cached_regular={} seed_varying={} empty_msg={} long_msg_gt_128={}",
        TOTAL.load(Ordering::Relaxed),
        CACHED_REGULAR.load(Ordering::Relaxed),
        SEED_VARYING.load(Ordering::Relaxed),
        EMPTY_MSG.load(Ordering::Relaxed),
        LONG_MSG.load(Ordering::Relaxed),
    );
}

fn check_sign(crate_key: &SigningKey, ref_key: &Key, msg: &[u8]) {
    if msg.is_empty() {
        EMPTY_MSG.fetch_add(1, Ordering::Relaxed);
    } else if msg.len() > 128 {
        LONG_MSG.fetch_add(1, Ordering::Relaxed);
    }
    let pk = crate_key.public_key();
    assert_eq!(pk, ref_key.pk, "public key mismatch vs independent refimpl");

    let sig = crate_key.sign(msg);
    let sig2 = crate_key.sign(msg);
    assert_eq!(sig, sig2, "signing is not deterministic");

    let ref_sig = ref_key.sign(msg);
    assert_eq!(
        sig, ref_sig,
        "crate signer disagrees with independent refimpl"
    );

    assert!(zpq_blake2_160::verify(&pk, msg, &sig));
    assert!(internals::verify_untraced(&pk, msg, &sig));

    let transcript = refimpl::verify(&pk, msg, &sig).expect("refimpl must accept valid sig");
    assert_eq!(
        transcript.position & refimpl::REGULAR_MASK,
        0,
        "regular signature position outside live slice"
    );

    let mut alt = msg.to_vec();
    alt.push(0x00);
    assert!(
        !zpq_blake2_160::verify(&pk, &alt, &sig),
        "signature verified with appended NUL byte"
    );
}

fuzz_target!(|data: &[u8]| {
    register_exit_reporter(report_reachability);
    TOTAL.fetch_add(1, Ordering::Relaxed);

    if data.is_empty() {
        CACHED_REGULAR.fetch_add(1, Ordering::Relaxed);
        let pair = &regular_key_pool()[0];
        check_sign(&pair.crate_key, &pair.ref_key, &[]);
        return;
    }

    let tag = data[0];
    if (tag & 0x0f) == 0x0f && data.len() >= 61 {
        // Seed-varying Regular mode: exercises full keygen + sign from arbitrary seeds.
        SEED_VARYING.fetch_add(1, Ordering::Relaxed);
        let k1: [u8; 20] = data[1..21].try_into().unwrap();
        let k2: [u8; 20] = data[21..41].try_into().unwrap();
        let s: [u8; 20] = data[41..61].try_into().unwrap();
        let msg = &data[61..data.len().min(4157)];
        let crate_key = SigningKey::from_seeds(KeyMode::Regular, k1, k2, s);
        let ref_key = Key::generate(Mode::Regular, &k1, &k2, &s);
        check_sign(&crate_key, &ref_key, msg);
    } else {
        // Fast cached 8-key Regular pool mode.
        CACHED_REGULAR.fetch_add(1, Ordering::Relaxed);
        let pair = &regular_key_pool()[usize::from(tag) % KEY_POOL_SIZE];
        let msg = &data[1..data.len().min(4097)];
        check_sign(&pair.crate_key, &pair.ref_key, msg);
    }
});
