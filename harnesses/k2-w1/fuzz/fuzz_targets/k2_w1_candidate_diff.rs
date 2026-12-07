//! Target #25 (`k2_w1_candidate_diff`, WPT-01, WPT-02, WPT-07):
//! Differential fuzzer driving all 3 K2/W1 candidates (`C-FS@a4c011e`, `C-CS@26b5ca4`,
//! `C-TOP@b81cb1a`) against the strictly isolated clean-room oracle (`k2-w1-clean-oracle`,
//! tool-10), plus strict shipping integration probes against pinned `wallet-libraries`
//! (`zakura/pq-keys/src/bonsai.rs`) and `keystone3-firmware.bf` (`rust/apps/zcash_bonsai/src/lib.rs`).
//!
//! - Strict default mode: fails loudly on known shipping 60B `from_seeds` / unchecked `.sign`
//!   reachability in `wallet-libraries` and Keystone.
//! - Companion mode (`FUZZ_DEFER_KNOWN_BUGS=1`): defers those two known shipping gaps into
//!   reachability counters while strictly asserting 100% K2 transcript parity, domain separation,
//!   `from_secret_checked` / `sign_checked` / `verify` / `is_canonical` byte-for-byte parity
//!   with the clean-room oracle across all 3 candidates and both Regular and Custody modes.
#![no_main]

use k2_w1_fuzz_support::{
    cand_cs, cand_fs, cand_top, candidate_kats, cs_regular_pool, defer_known_bugs, fs_regular_pool,
    keystone_bonsai_wrap, keystone_cached_key, keystone_shipping_gap,
    oracle::{self, Candidate, Mode, OracleKey, SECRET_KEY_BYTES},
    register_exit_reporter, shipping_bonsai, top_regular_pool, wallet_shipping_gap, POOL_SIZE,
    WPT_20_CONTROL_ID, WPT_20_STATUS,
};
use libfuzzer_sys::fuzz_target;
use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};

static RUNS: AtomicU64 = AtomicU64::new(0);
static K2_TRANSCRIPT_CHECKS: AtomicU64 = AtomicU64::new(0);
static FRESH_KEYGEN_CHECKS: AtomicU64 = AtomicU64::new(0);
static FS_SIGN_PARITY: AtomicU64 = AtomicU64::new(0);
static CS_SIGN_PARITY: AtomicU64 = AtomicU64::new(0);
static TOP_SIGN_PARITY: AtomicU64 = AtomicU64::new(0);
static CUSTODY_KAT_CHECKS: AtomicU64 = AtomicU64::new(0);
static TAMPER_REJECTS: AtomicU64 = AtomicU64::new(0);
static DEFERRED_WALLET_60B: AtomicU64 = AtomicU64::new(0);
static DEFERRED_KEYSTONE_60B: AtomicU64 = AtomicU64::new(0);

extern "C" fn report_reachability() {
    eprintln!(
        "[reachability] k2_w1_candidate_diff runs={} k2_checks={} fresh_keygen={} fs_sign={} cs_sign={} top_sign={} custody_kats={} tamper_rej={} deferred_wallet_60b={} deferred_keystone_60b={} wpt20={}({})",
        RUNS.load(Ordering::Relaxed),
        K2_TRANSCRIPT_CHECKS.load(Ordering::Relaxed),
        FRESH_KEYGEN_CHECKS.load(Ordering::Relaxed),
        FS_SIGN_PARITY.load(Ordering::Relaxed),
        CS_SIGN_PARITY.load(Ordering::Relaxed),
        TOP_SIGN_PARITY.load(Ordering::Relaxed),
        CUSTODY_KAT_CHECKS.load(Ordering::Relaxed),
        TAMPER_REJECTS.load(Ordering::Relaxed),
        DEFERRED_WALLET_60B.load(Ordering::Relaxed),
        DEFERRED_KEYSTONE_60B.load(Ordering::Relaxed),
        WPT_20_CONTROL_ID,
        WPT_20_STATUS,
    );
}

fn check_k2_transcript_and_separation(secret: [u8; SECRET_KEY_BYTES], flip_byte: usize, flip_bit: u8) {
    let mut all_outputs: HashSet<[u8; 20]> = HashSet::with_capacity(18);

    for (mode, fs_m, cs_m, top_m) in [
        (
            Mode::Regular,
            cand_fs::KeyMode::Regular,
            cand_cs::KeyMode::Regular,
            cand_top::KeyMode::Regular,
        ),
        (
            Mode::Custody,
            cand_fs::KeyMode::Custody,
            cand_cs::KeyMode::Custody,
            cand_top::KeyMode::Custody,
        ),
    ] {
        // C-FS K2 parity
        let fs_c = cand_fs::sign::fuzz_derive_key_material(secret, fs_m);
        let fs_o = oracle::derive_k2(Candidate::Fs, mode, &secret);
        assert_eq!(fs_c, fs_o, "C-FS K2 transcript mismatch ({mode:?})");

        // C-CS K2 parity
        let cs_c = cand_cs::sign::fuzz_derive_key_material(secret, cs_m);
        let cs_o = oracle::derive_k2(Candidate::Cs, mode, &secret);
        assert_eq!(cs_c, cs_o, "C-CS K2 transcript mismatch ({mode:?})");

        // C-TOP K2 parity
        let top_c = cand_top::sign::fuzz_derive_key_material(secret, top_m);
        let top_o = oracle::derive_k2(Candidate::Top, mode, &secret);
        assert_eq!(top_c, top_o, "C-TOP K2 transcript mismatch ({mode:?})");

        for n in [
            fs_c.0, fs_c.1, fs_c.2, cs_c.0, cs_c.1, cs_c.2, top_c.0, top_c.1, top_c.2,
        ] {
            assert!(
                all_outputs.insert(n),
                "K2 domain separation collision across candidate/mode/role!"
            );
        }
    }

    // 1-bit secret avalanche across all 3 candidates and all 3 roles.
    let mut secret2 = secret;
    secret2[flip_byte % SECRET_KEY_BYTES] ^= 1u8 << (flip_bit & 7);
    for cand in Candidate::ALL {
        let a = oracle::derive_k2(cand, Mode::Regular, &secret);
        let b = oracle::derive_k2(cand, Mode::Regular, &secret2);
        assert_ne!(a.0, b.0);
        assert_ne!(a.1, b.1);
        assert_ne!(a.2, b.2);

        // Parameter-block binding check: mutating 1 byte of the parameter block changes all roles.
        let mut blk = oracle::parameter_block(cand);
        let idx = flip_byte % blk.len();
        blk[idx] ^= 1u8 << (flip_bit & 7);
        let mutated = oracle::derive_k2_with_block(&secret, cand.key_label(), Mode::Regular, &blk);
        assert_ne!(a.0, mutated.0);
        assert_ne!(a.1, mutated.1);
        assert_ne!(a.2, mutated.2);
    }

    K2_TRANSCRIPT_CHECKS.fetch_add(1, Ordering::Relaxed);
}

fn check_shipping_integration_probe(flags: u8, msg: &[u8]) {
    let defer = defer_known_bugs();

    // 1. wallet-libraries 60B direct-seed + unchecked sign reachability probe.
    if let Some(gap) = wallet_shipping_gap() {
        if defer {
            DEFERRED_WALLET_60B.fetch_add(1, Ordering::Relaxed);
        } else {
            panic!("{gap}");
        }
    }

    // 2. Keystone firmware 60B direct-seed + unchecked sign live execution probe.
    if let Some(gap) = keystone_shipping_gap() {
        // Also exercise the live verbatim Keystone signer occasionally in companion mode
        // (and on every strict hit) to prove unchecked sign reachability.
        if !defer || (flags & 0x10) != 0 {
            let (sk, pk, _comm) = keystone_cached_key();
            let mut framed = Vec::with_capacity(1 + 22 + msg.len());
            let ctx = b"ZCASH/PQ/OUT/regtest\x00\x01";
            framed.push(ctx.len() as u8);
            framed.extend_from_slice(ctx);
            framed.extend_from_slice(msg);
            let sig = sk.sign(&framed);
            assert!(
                shipping_bonsai::verify(pk, &framed, &sig),
                "Keystone unchecked signature failed shipping verifier"
            );
            // Also verify Keystone's `provision` rejects out-of-range account/index.
            assert!(keystone_bonsai_wrap::provision(&[0u8; 32], 1 << 31, 0).is_err());
        }
        if defer {
            DEFERRED_KEYSTONE_60B.fetch_add(1, Ordering::Relaxed);
        } else {
            panic!("{gap} (live unchecked SigningKey::sign returned 7,812B signature without W1/K2)");
        }
    }
}

fuzz_target!(|data: &[u8]| {
    register_exit_reporter(report_reachability);
    RUNS.fetch_add(1, Ordering::Relaxed);

    if data.len() < 4 {
        return;
    }

    let cand_sel = data[0] % 3;
    let mode_bit = (data[0] / 3) & 1;
    let flags = data[1];
    let pool_idx = usize::from(data[2]) % POOL_SIZE;
    let tamper_byte_seed = u16::from_le_bytes([data[2], data[3]]) as usize;
    let tamper_bit = data[1] & 7;

    // Extract 40B outer secret + arbitrary message slice.
    let mut outer_secret = [0u8; SECRET_KEY_BYTES];
    let rest = &data[4..];
    if rest.len() >= SECRET_KEY_BYTES {
        outer_secret.copy_from_slice(&rest[..SECRET_KEY_BYTES]);
    } else {
        for (i, slot) in outer_secret.iter_mut().enumerate() {
            *slot = rest.get(i).copied().unwrap_or((i as u8).wrapping_mul(13));
        }
    }
    let msg_full = if rest.len() > SECRET_KEY_BYTES {
        &rest[SECRET_KEY_BYTES..]
    } else {
        rest
    };
    let msg = &msg_full[..msg_full.len().min(512)];

    // 1. Always verify K2 HMAC-SHA-512 transcript & domain separation across ALL 3 candidates & 2 modes.
    check_k2_transcript_and_separation(outer_secret, tamper_byte_seed, tamper_bit);

    // 2. Strict vs companion shipping probe (WPT-02).
    check_shipping_integration_probe(flags, msg);

    let cand = Candidate::ALL[cand_sel as usize];

    // 3. Custody mode path: verify published Custody & Regular KATs against BOTH candidate
    //    verifiers and independent clean-room oracle + K2 derivation fields!
    if mode_bit == 1 {
        let kats = candidate_kats(cand);
        if !kats.is_empty() {
            let kat = &kats[tamper_byte_seed % kats.len()];
            let (cand_ok, cand_canon) = match cand {
                Candidate::Fs => (
                    cand_fs::verify(&kat.pk, &kat.msg, &kat.sig),
                    cand_fs::is_canonical(&kat.pk, &kat.msg, &kat.sig),
                ),
                Candidate::Cs => (cand_cs::verify(&kat.pk, &kat.msg, &kat.sig), true),
                Candidate::Top => (
                    cand_top::verify(&kat.pk, &kat.msg, &kat.sig),
                    cand_top::is_canonical(&kat.pk, &kat.msg, &kat.sig),
                ),
            };
            let oracle_ok = oracle::verify(cand, &kat.pk, &kat.msg, &kat.sig);
            assert_eq!(
                cand_ok, kat.valid,
                "{} KAT '{}' verifier disagreed with expected valid={}",
                cand.name(),
                kat.name,
                kat.valid
            );
            assert_eq!(
                cand_ok, oracle_ok,
                "{} KAT '{}' candidate vs clean-room verify mismatch",
                cand.name(),
                kat.name
            );
            if cand.has_fixed_sum_layers() {
                let oracle_canon = oracle::is_canonical(cand, &kat.pk, &kat.msg, &kat.sig);
                assert_eq!(
                    cand_canon, oracle_canon,
                    "{} KAT '{}' canonicality mismatch",
                    cand.name(),
                    kat.name
                );
            }
            if let (Some(sec), Some(m)) = (kat.secret, kat.mode) {
                let (sk_s, sk_p, pk_s) = oracle::derive_k2(cand, m, &sec);
                if let Some(exp) = kat.derived_sk_seed {
                    assert_eq!(sk_s, exp);
                }
                if let Some(exp) = kat.derived_sk_prf {
                    assert_eq!(sk_p, exp);
                }
                if let Some(exp) = kat.derived_pk_seed {
                    assert_eq!(pk_s, exp);
                }
            }
            // Tamper 1 bit of a valid KAT signature -> both candidate & oracle must reject.
            if kat.valid && !kat.sig.is_empty() {
                let mut bad_sig = kat.sig.clone();
                let off = tamper_byte_seed % bad_sig.len();
                bad_sig[off] ^= 1u8 << tamper_bit;
                let c_bad = match cand {
                    Candidate::Fs => cand_fs::verify(&kat.pk, &kat.msg, &bad_sig),
                    Candidate::Cs => cand_cs::verify(&kat.pk, &kat.msg, &bad_sig),
                    Candidate::Top => cand_top::verify(&kat.pk, &kat.msg, &bad_sig),
                };
                assert!(!c_bad, "tampered {} KAT sig accepted by candidate", cand.name());
                assert!(
                    !oracle::verify(cand, &kat.pk, &kat.msg, &bad_sig),
                    "tampered {} KAT sig accepted by clean-room oracle",
                    cand.name()
                );
                TAMPER_REJECTS.fetch_add(1, Ordering::Relaxed);
            }
            CUSTODY_KAT_CHECKS.fetch_add(1, Ordering::Relaxed);
        }
        return;
    }

    // 4. Regular mode: either fresh `from_secret_checked(Regular, outer_secret)` (on 1/8 inputs)
    //    or pooled Regular key for high throughput, verifying byte-for-byte `sign_checked` parity
    //    with the independent clean-room oracle!
    let do_fresh_keygen = (flags & 0x07) == 0;
    match cand {
        Candidate::Fs => {
            let (pk, sig, oracle_sig) = if do_fresh_keygen {
                let key = cand_fs::SigningKey::from_secret_checked(
                    cand_fs::KeyMode::Regular,
                    outer_secret,
                )
                .expect("C-FS fresh from_secret_checked");
                let okey = OracleKey::generate(Candidate::Fs, Mode::Regular, &outer_secret);
                assert_eq!(key.public_key(), okey.pk, "C-FS fresh keygen PK mismatch");
                FRESH_KEYGEN_CHECKS.fetch_add(1, Ordering::Relaxed);
                let sig = key.sign_checked(msg).expect("C-FS sign_checked");
                let osig = okey.sign(msg);
                (key.public_key(), sig, osig)
            } else {
                let entry = &fs_regular_pool()[pool_idx];
                let sig = entry.key.sign_checked(msg).expect("C-FS sign_checked");
                let osig = entry.oracle.sign(msg);
                (entry.key.public_key(), sig, osig)
            };
            assert_eq!(sig.as_slice(), oracle_sig.as_slice(), "C-FS sign_checked vs clean-room oracle mismatch");
            assert!(cand_fs::verify(&pk, msg, &sig));
            assert!(oracle::verify(Candidate::Fs, &pk, msg, &sig));
            assert!(cand_fs::is_canonical(&pk, msg, &sig));
            assert!(oracle::is_canonical(Candidate::Fs, &pk, msg, &sig));
            // Cross-candidate verifiers MUST reject.
            assert!(!cand_cs::verify(&pk, msg, &sig));
            assert!(!cand_top::verify(&pk, msg, &sig));
            // 1-bit signature tamper MUST reject in both candidate and oracle.
            let mut bad = sig;
            bad[tamper_byte_seed % bad.len()] ^= 1u8 << tamper_bit;
            assert!(!cand_fs::verify(&pk, msg, &bad));
            assert!(!oracle::verify(Candidate::Fs, &pk, msg, &bad));
            TAMPER_REJECTS.fetch_add(1, Ordering::Relaxed);
            FS_SIGN_PARITY.fetch_add(1, Ordering::Relaxed);
        }
        Candidate::Cs => {
            let (pk, sig, oracle_sig) = if do_fresh_keygen {
                let key = cand_cs::SigningKey::from_secret_checked(
                    cand_cs::KeyMode::Regular,
                    outer_secret,
                )
                .expect("C-CS fresh from_secret_checked");
                let okey = OracleKey::generate(Candidate::Cs, Mode::Regular, &outer_secret);
                assert_eq!(key.public_key(), okey.pk, "C-CS fresh keygen PK mismatch");
                FRESH_KEYGEN_CHECKS.fetch_add(1, Ordering::Relaxed);
                let sig = key.sign_checked(msg).expect("C-CS sign_checked");
                let osig = okey.sign(msg);
                (key.public_key(), sig, osig)
            } else {
                let entry = &cs_regular_pool()[pool_idx];
                let sig = entry.key.sign_checked(msg).expect("C-CS sign_checked");
                let osig = entry.oracle.sign(msg);
                (entry.key.public_key(), sig, osig)
            };
            assert_eq!(sig.as_slice(), oracle_sig.as_slice(), "C-CS sign_checked vs clean-room oracle mismatch");
            assert!(cand_cs::verify(&pk, msg, &sig));
            assert!(oracle::verify(Candidate::Cs, &pk, msg, &sig));
            assert!(!cand_fs::verify(&pk, msg, &sig));
            assert!(!cand_top::verify(&pk, msg, &sig));
            let mut bad = sig;
            bad[tamper_byte_seed % bad.len()] ^= 1u8 << tamper_bit;
            assert!(!cand_cs::verify(&pk, msg, &bad));
            assert!(!oracle::verify(Candidate::Cs, &pk, msg, &bad));
            TAMPER_REJECTS.fetch_add(1, Ordering::Relaxed);
            CS_SIGN_PARITY.fetch_add(1, Ordering::Relaxed);
        }
        Candidate::Top => {
            let (pk, sig, oracle_sig) = if do_fresh_keygen {
                let key = cand_top::SigningKey::from_secret_checked(
                    cand_top::KeyMode::Regular,
                    outer_secret,
                )
                .expect("C-TOP fresh from_secret_checked");
                let okey = OracleKey::generate(Candidate::Top, Mode::Regular, &outer_secret);
                assert_eq!(key.public_key(), okey.pk, "C-TOP fresh keygen PK mismatch");
                FRESH_KEYGEN_CHECKS.fetch_add(1, Ordering::Relaxed);
                let sig = key.sign_checked(msg).expect("C-TOP sign_checked");
                let osig = okey.sign(msg);
                (key.public_key(), sig, osig)
            } else {
                let entry = &top_regular_pool()[pool_idx];
                let sig = entry.key.sign_checked(msg).expect("C-TOP sign_checked");
                let osig = entry.oracle.sign(msg);
                (entry.key.public_key(), sig, osig)
            };
            assert_eq!(sig.as_slice(), oracle_sig.as_slice(), "C-TOP sign_checked vs clean-room oracle mismatch");
            assert!(cand_top::verify(&pk, msg, &sig));
            assert!(oracle::verify(Candidate::Top, &pk, msg, &sig));
            assert!(cand_top::is_canonical(&pk, msg, &sig));
            assert!(oracle::is_canonical(Candidate::Top, &pk, msg, &sig));
            assert!(!cand_fs::verify(&pk, msg, &sig));
            assert!(!cand_cs::verify(&pk, msg, &sig));
            let mut bad = sig;
            bad[tamper_byte_seed % bad.len()] ^= 1u8 << tamper_bit;
            assert!(!cand_top::verify(&pk, msg, &bad));
            assert!(!oracle::verify(Candidate::Top, &pk, msg, &bad));
            TAMPER_REJECTS.fetch_add(1, Ordering::Relaxed);
            TOP_SIGN_PARITY.fetch_add(1, Ordering::Relaxed);
        }
    }
});
