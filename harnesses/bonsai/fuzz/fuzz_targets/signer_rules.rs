//! Target 5 (`signer_rules`, FUZZ-004): checks every Bonsai signer rule via
//! `oracle::check_honest` (own minimal randomizer, regular slice, FORS secrets,
//! strictly minimal WOTS+C counters across 0..c_lambda on all 3 layers, WOTS
//! chains, derived siblings), `oracle::is_canonical`, determinism, independent
//! reference signer equality, and a cross-run one-time-key ledger verifying
//! identical `(signed, counter, chains)` whenever any `(pk_root, layer, tree, leaf)`
//! is observed more than once.
#![no_main]

use bonsai_fuzz_support::{
    internals,
    layout::{layer_start, CHAINS, N},
    oracle::{check_honest, is_canonical},
    refimpl::{Key, Mode, Node},
    util::{register_exit_reporter, regular_key_pool, KEY_POOL_SIZE},
};
use libfuzzer_sys::fuzz_target;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use zpq_blake2_160::{KeyMode, SigningKey};

type LedgerKey = (Node, usize, u64, u32);
type LedgerVal = (Node, u32, [u8; CHAINS * N]);

fn ots_ledger() -> &'static Mutex<HashMap<LedgerKey, LedgerVal>> {
    static LEDGER: OnceLock<Mutex<HashMap<LedgerKey, LedgerVal>>> = OnceLock::new();
    LEDGER.get_or_init(|| Mutex::new(HashMap::new()))
}

static TOTAL: AtomicU64 = AtomicU64::new(0);
static CACHED_REGULAR: AtomicU64 = AtomicU64::new(0);
static SEED_VARYING: AtomicU64 = AtomicU64::new(0);
static LEDGER_NEW: AtomicU64 = AtomicU64::new(0);
static LEDGER_RECONFIRMED: AtomicU64 = AtomicU64::new(0);
static MAX_WOTS_COUNTER: AtomicU64 = AtomicU64::new(0);
static MAX_RAND_CAND: AtomicU64 = AtomicU64::new(0);

extern "C" fn report_reachability() {
    eprintln!(
        "[reachability] signer_rules total={} cached_regular={} seed_varying={} ledger_entries={} ledger_reconfirmations={} max_wots_counter={} max_rand_cand={}",
        TOTAL.load(Ordering::Relaxed),
        CACHED_REGULAR.load(Ordering::Relaxed),
        SEED_VARYING.load(Ordering::Relaxed),
        LEDGER_NEW.load(Ordering::Relaxed),
        LEDGER_RECONFIRMED.load(Ordering::Relaxed),
        MAX_WOTS_COUNTER.load(Ordering::Relaxed),
        MAX_RAND_CAND.load(Ordering::Relaxed),
    );
}

fn check_rules(crate_key: &SigningKey, ref_key: &Key, mode: Mode, msg: &[u8]) {
    let pk = crate_key.public_key();
    assert_eq!(pk, ref_key.pk, "public key mismatch vs independent refimpl");

    let sig = crate_key.sign(msg);
    assert_eq!(sig, crate_key.sign(msg), "signing is not deterministic");
    assert_eq!(
        sig,
        ref_key.sign(msg),
        "crate signer disagrees with independent refimpl"
    );

    let (transcript, rand_cand) =
        check_honest(mode, &ref_key.sk_seed, &ref_key.sk_prf, &pk, msg, &sig)
            .expect("honest signer violated Bonsai signer rule");
    assert_eq!(
        is_canonical(&pk, msg, &sig),
        Ok(true),
        "honest signature failed canonicality check"
    );

    MAX_RAND_CAND.fetch_max(u64::from(rand_cand), Ordering::Relaxed);
    for &c in &transcript.counters {
        MAX_WOTS_COUNTER.fetch_max(u64::from(c), Ordering::Relaxed);
    }

    assert!(zpq_blake2_160::verify(&pk, msg, &sig));
    assert!(internals::verify_untraced(&pk, msg, &sig));

    // One-time-key ledger: for any `(pk_root, layer, tree, leaf)`, the signed node,
    // smallest qualifying counter, and 53 WOTS chain values are uniquely determined
    // by the key and position, so every repeat observation MUST match byte-for-byte.
    let pk_root: Node = pk[20..40].try_into().unwrap();
    let mut ledger = ots_ledger().lock().unwrap();
    for layer in 0..3 {
        let (tree, leaf) = transcript.positions[layer];
        let chains_start = layer_start(layer) + 4;
        let chains: [u8; CHAINS * N] = sig[chains_start..chains_start + CHAINS * N]
            .try_into()
            .unwrap();
        let k = (pk_root, layer, tree, leaf);
        let v = (transcript.signed[layer], transcript.counters[layer], chains);
        if let Some(prev) = ledger.get(&k) {
            assert_eq!(
                prev.0, v.0,
                "OTS ledger: layer {layer} ({tree}, {leaf}) signed different value!"
            );
            assert_eq!(
                prev.1, v.1,
                "OTS ledger: layer {layer} ({tree}, {leaf}) emitted different counter!"
            );
            assert_eq!(
                prev.2, v.2,
                "OTS ledger: layer {layer} ({tree}, {leaf}) emitted different chains!"
            );
            LEDGER_RECONFIRMED.fetch_add(1, Ordering::Relaxed);
        } else {
            // Bound ledger size on very long runs while retaining top-layer keys.
            if ledger.len() < 100_000 || layer > 0 {
                ledger.insert(k, v);
                LEDGER_NEW.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

fuzz_target!(|data: &[u8]| {
    register_exit_reporter(report_reachability);
    TOTAL.fetch_add(1, Ordering::Relaxed);

    if data.is_empty() {
        CACHED_REGULAR.fetch_add(1, Ordering::Relaxed);
        let pair = &regular_key_pool()[0];
        check_rules(&pair.crate_key, &pair.ref_key, Mode::Regular, &[]);
        return;
    }

    let tag = data[0];
    if (tag & 0x0f) == 0x0f && data.len() >= 61 {
        SEED_VARYING.fetch_add(1, Ordering::Relaxed);
        let k1: [u8; 20] = data[1..21].try_into().unwrap();
        let k2: [u8; 20] = data[21..41].try_into().unwrap();
        let s: [u8; 20] = data[41..61].try_into().unwrap();
        let msg = &data[61..data.len().min(2109)];
        let crate_key = SigningKey::from_seeds(KeyMode::Regular, k1, k2, s);
        let ref_key = Key::generate(Mode::Regular, &k1, &k2, &s);
        // Also verify serial vs multi-worker keygen parity for the same seeds.
        assert_eq!(
            internals::signing_key_build_pk(false, k1, k2, s, 1),
            crate_key.public_key()
        );
        assert_eq!(
            internals::signing_key_build_pk(false, k1, k2, s, 4),
            crate_key.public_key()
        );
        check_rules(&crate_key, &ref_key, Mode::Regular, msg);
    } else {
        CACHED_REGULAR.fetch_add(1, Ordering::Relaxed);
        let pair = &regular_key_pool()[usize::from(tag) % KEY_POOL_SIZE];
        let msg = &data[1..data.len().min(2049)];
        check_rules(&pair.crate_key, &pair.ref_key, Mode::Regular, msg);
    }
});
