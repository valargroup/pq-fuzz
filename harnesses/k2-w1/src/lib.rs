//! Shared support library for Stage E K2/W1 & firmware fuzz targets (#25, #26, #27, #28, #31).
//!
//! All paths to pinned read-only repositories are relative (`tool-7`).
//! Clean-room oracles live in isolated crate `k2-w1-clean-oracle` (`tool-10`).
#![allow(dead_code)]

pub use cand_blake2_040;
#[cfg(feature = "k2w1-candidates")]
pub use cand_cs;
#[cfg(feature = "k2w1-candidates")]
pub use cand_fs;
#[cfg(feature = "k2w1-candidates")]
pub use cand_top;
pub use k2_w1_clean_oracle as oracle;
#[cfg(feature = "k2w1-candidates")]
pub use k2_w1_ledger_wrap as ledger_wrap;
#[cfg(feature = "k2w1-candidates")]
pub use keystone_bonsai_wrap;
#[cfg(feature = "k2w1-candidates")]
pub use zpq_sha2_160 as shipping_bonsai;

#[cfg(feature = "k2w1-candidates")]
use oracle::{Candidate, OracleKey};
use oracle::{Mode, SECRET_KEY_BYTES};
use std::path::Path;
use std::sync::OnceLock;

/// WPT-20 physical fault and side-channel boundary guard.
/// Software fuzzers MUST NEVER report this control as closed.
pub const WPT_20_CONTROL_ID: &str = "fault.physical-and-side-channel";
pub const WPT_20_STATUS: &str = "platform-required/unaccepted-exclusion";

/// Number of cached Regular keys per candidate for fast fuzz throughput.
pub const POOL_SIZE: usize = 4;

/// When `FUZZ_DEFER_KNOWN_BUGS=1` is set, documented known shipping/candidate Stage E gaps
/// are counted in reachability telemetry so companion deep-coverage soaks keep exploring
/// remaining invariants. When unset (default), STRICT mode asserts every contract invariant.
pub fn defer_known_bugs() -> bool {
    static DEFER: OnceLock<bool> = OnceLock::new();
    *DEFER.get_or_init(|| {
        std::env::var("FUZZ_DEFER_KNOWN_BUGS")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false)
    })
}

/// When `FUZZ_TRACE=1` is set, Target #28 prints every decoded firmware/barrier operation
/// step to stderr.
pub fn trace_enabled() -> bool {
    static TRACE: OnceLock<bool> = OnceLock::new();
    *TRACE.get_or_init(|| {
        std::env::var("FUZZ_TRACE")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false)
    })
}

/// Register an `atexit` callback once to emit a `[reachability]` summary line on clean exit.
pub fn register_exit_reporter(cb: extern "C" fn()) {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| unsafe {
        libc::atexit(cb);
    });
}

/// Deterministic 40-byte K2 outer secret for pool slot `idx`.
pub fn pool_secret(idx: usize) -> [u8; SECRET_KEY_BYTES] {
    let tag = (idx as u8).wrapping_mul(31).wrapping_add(7);
    core::array::from_fn(|i| 0x42u8.wrapping_add(tag).wrapping_add((i as u8).wrapping_mul(11)))
}

#[cfg(feature = "k2w1-candidates")]
pub struct FsPoolEntry {
    pub secret: [u8; SECRET_KEY_BYTES],
    pub key: cand_fs::SigningKey,
    pub oracle: OracleKey,
}

#[cfg(feature = "k2w1-candidates")]
pub struct CsPoolEntry {
    pub secret: [u8; SECRET_KEY_BYTES],
    pub key: cand_cs::SigningKey,
    pub oracle: OracleKey,
}

#[cfg(feature = "k2w1-candidates")]
pub struct TopPoolEntry {
    pub secret: [u8; SECRET_KEY_BYTES],
    pub key: cand_top::SigningKey,
    pub oracle: OracleKey,
}

pub struct Blake2040PoolEntry {
    pub first_secret: [u8; 20],
    pub second_secret: [u8; 20],
    pub pk_seed: [u8; 20],
    pub derived_sk_seed: [u8; 20],
    pub derived_sk_prf: [u8; 20],
    pub key: cand_blake2_040::SigningKey,
}

/// Deterministic `(first_secret, second_secret, pk_seed)` for BLAKE2 0.4.0 pool slot `idx`.
pub fn blake2_040_pool_seeds(idx: usize) -> ([u8; 20], [u8; 20], [u8; 20]) {
    let tag = (idx as u8).wrapping_mul(37).wrapping_add(13);
    let k1 = core::array::from_fn(|i| 0x21u8.wrapping_add(tag).wrapping_add((i as u8).wrapping_mul(7)));
    let k2 = core::array::from_fn(|i| 0x63u8.wrapping_add(tag).wrapping_add((i as u8).wrapping_mul(11)));
    let pk = core::array::from_fn(|i| 0x95u8.wrapping_add(tag).wrapping_add((i as u8).wrapping_mul(13)));
    (k1, k2, pk)
}

pub fn blake2_040_regular_pool() -> &'static Vec<Blake2040PoolEntry> {
    static POOL: OnceLock<Vec<Blake2040PoolEntry>> = OnceLock::new();
    POOL.get_or_init(|| {
        std::thread::scope(|s| {
            let hs: Vec<_> = (0..POOL_SIZE)
                .map(|idx| {
                    s.spawn(move || {
                        let (first_secret, second_secret, pk_seed) = blake2_040_pool_seeds(idx);
                        let key = cand_blake2_040::SigningKey::from_seeds(
                            cand_blake2_040::KeyMode::Regular,
                            first_secret,
                            second_secret,
                            pk_seed,
                        )
                        .expect("honest BLAKE2 0.3.0 from_seeds");
                        let (derived_sk_seed, derived_sk_prf) =
                            cand_blake2_040::sign::fuzz_derive_secrets(
                                &first_secret,
                                &second_secret,
                                cand_blake2_040::KeyMode::Regular,
                            );
                        Blake2040PoolEntry {
                            first_secret,
                            second_secret,
                            pk_seed,
                            derived_sk_seed,
                            derived_sk_prf,
                            key,
                        }
                    })
                })
                .collect();
            hs.into_iter().map(|h| h.join().unwrap()).collect()
        })
    })
}

/// Cached `KeyMode::Custody` signing key (`zpq-blake2-160 0.3.0 @ 7cc87e8`) built once via the
/// verbatim internal `SigningKey::build` (capped to `<= 4` threads to prevent sanitizer-coverage
/// counter cache-line thrashing on 16-24 core hosts) and verified with `fuzz_check_key_material()`,
/// enabling high-throughput Custody signing, grafting, canonicality, mid-sign mode-flip, and
/// heap-erasure fuzzing through the real public `SigningKey::sign()`.
pub fn blake2_040_custody_key() -> &'static Blake2040PoolEntry {
    static KEY: OnceLock<Blake2040PoolEntry> = OnceLock::new();
    KEY.get_or_init(|| {
        let (first_secret, second_secret, pk_seed) = blake2_040_pool_seeds(POOL_SIZE + 1);
        let workers = std::thread::available_parallelism()
            .map_or(1, usize::from)
            .min(4);
        let key = cand_blake2_040::SigningKey::fuzz_from_seeds_once_workers(
            cand_blake2_040::KeyMode::Custody,
            first_secret,
            second_secret,
            pk_seed,
            workers,
        );
        key.fuzz_check_key_material()
            .expect("honest BLAKE2 0.3.0 Custody key material digest");
        assert_eq!(key.mode(), cand_blake2_040::KeyMode::Custody);
        assert_eq!(key.fuzz_top_levels()[0].len(), 1 << 16);
        let (derived_sk_seed, derived_sk_prf) = cand_blake2_040::sign::fuzz_derive_secrets(
            &first_secret,
            &second_secret,
            cand_blake2_040::KeyMode::Custody,
        );
        Blake2040PoolEntry {
            first_secret,
            second_secret,
            pk_seed,
            derived_sk_seed,
            derived_sk_prf,
            key,
        }
    })
}

pub fn blake2_040_kats() -> &'static [CandidateKat] {
    static KATS: OnceLock<Vec<CandidateKat>> = OnceLock::new();
    KATS.get_or_init(|| {
        // Same pin as `cand-blake2-040`.
        if cfg!(feature = "bonsai-pr23") {
            load_kats_from_rel("../../vendor-pins/bonsai.pr23/vectors/kat.json")
        } else {
            load_kats_from_rel("../../vendor-pins/bonsai.fuzz-fixes-checked/vectors/kat.json")
        }
    })
}

#[cfg(feature = "k2w1-candidates")]
pub fn fs_regular_pool() -> &'static Vec<FsPoolEntry> {
    static POOL: OnceLock<Vec<FsPoolEntry>> = OnceLock::new();
    POOL.get_or_init(|| {
        std::thread::scope(|s| {
            let hs: Vec<_> = (0..POOL_SIZE)
                .map(|idx| {
                    s.spawn(move || {
                        let secret = pool_secret(idx);
                        let key =
                            cand_fs::SigningKey::from_secret_checked(cand_fs::KeyMode::Regular, secret)
                                .expect("honest C-FS from_secret_checked");
                        let oracle = OracleKey::generate(Candidate::Fs, Mode::Regular, &secret);
                        assert_eq!(key.public_key(), oracle.pk, "C-FS keygen oracle mismatch");
                        FsPoolEntry {
                            secret,
                            key,
                            oracle,
                        }
                    })
                })
                .collect();
            hs.into_iter().map(|h| h.join().unwrap()).collect()
        })
    })
}

#[cfg(feature = "k2w1-candidates")]
pub fn cs_regular_pool() -> &'static Vec<CsPoolEntry> {
    static POOL: OnceLock<Vec<CsPoolEntry>> = OnceLock::new();
    POOL.get_or_init(|| {
        std::thread::scope(|s| {
            let hs: Vec<_> = (0..POOL_SIZE)
                .map(|idx| {
                    s.spawn(move || {
                        let secret = pool_secret(idx);
                        let key =
                            cand_cs::SigningKey::from_secret_checked(cand_cs::KeyMode::Regular, secret)
                                .expect("honest C-CS from_secret_checked");
                        let oracle = OracleKey::generate(Candidate::Cs, Mode::Regular, &secret);
                        assert_eq!(key.public_key(), oracle.pk, "C-CS keygen oracle mismatch");
                        CsPoolEntry {
                            secret,
                            key,
                            oracle,
                        }
                    })
                })
                .collect();
            hs.into_iter().map(|h| h.join().unwrap()).collect()
        })
    })
}

#[cfg(feature = "k2w1-candidates")]
pub fn top_regular_pool() -> &'static Vec<TopPoolEntry> {
    static POOL: OnceLock<Vec<TopPoolEntry>> = OnceLock::new();
    POOL.get_or_init(|| {
        std::thread::scope(|s| {
            let hs: Vec<_> = (0..POOL_SIZE)
                .map(|idx| {
                    s.spawn(move || {
                        let secret = pool_secret(idx);
                        let key = cand_top::SigningKey::from_secret_checked(
                            cand_top::KeyMode::Regular,
                            secret,
                        )
                        .expect("honest C-TOP from_secret_checked");
                        let oracle = OracleKey::generate(Candidate::Top, Mode::Regular, &secret);
                        assert_eq!(key.public_key(), oracle.pk, "C-TOP keygen oracle mismatch");
                        TopPoolEntry {
                            secret,
                            key,
                            oracle,
                        }
                    })
                })
                .collect();
            hs.into_iter().map(|h| h.join().unwrap()).collect()
        })
    })
}

#[derive(Clone, Debug)]
pub struct CandidateKat {
    pub name: String,
    pub mode: Option<Mode>,
    pub valid: bool,
    pub pk: Vec<u8>,
    pub msg: Vec<u8>,
    pub sig: Vec<u8>,
    pub secret: Option<[u8; SECRET_KEY_BYTES]>,
    pub derived_sk_seed: Option<[u8; 20]>,
    pub derived_sk_prf: Option<[u8; 20]>,
    pub derived_pk_seed: Option<[u8; 20]>,
}

pub fn unhex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn load_kats_from_rel(rel: &str) -> Vec<CandidateKat> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(rel);
    let raw = match std::fs::read_to_string(&path) {
        Ok(r) => r,
        Err(_) => return Vec::new(),
    };
    let val: serde_json::Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(_) => return Vec::new(),
    };
    let Some(cases) = val.get("cases").and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for c in cases {
        let name = c
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("unnamed")
            .to_string();
        let valid = c.get("valid").and_then(|v| v.as_bool()).unwrap_or(false);
        let mode = match c.get("mode").and_then(|v| v.as_str()) {
            Some("regular") => Some(Mode::Regular),
            Some("custody") => Some(Mode::Custody),
            _ => None,
        };
        let (Some(pk_h), Some(msg_h), Some(sig_h)) = (
            c.get("public_key").and_then(|v| v.as_str()),
            c.get("message").and_then(|v| v.as_str()),
            c.get("signature").and_then(|v| v.as_str()),
        ) else {
            continue;
        };
        let secret = c
            .get("secret")
            .and_then(|v| v.as_str())
            .and_then(|h| unhex(h).try_into().ok());
        let derived_sk_seed = c
            .get("derived_sk_seed")
            .and_then(|v| v.as_str())
            .and_then(|h| unhex(h).try_into().ok());
        let derived_sk_prf = c
            .get("derived_sk_prf")
            .and_then(|v| v.as_str())
            .and_then(|h| unhex(h).try_into().ok());
        let derived_pk_seed = c
            .get("derived_pk_seed")
            .and_then(|v| v.as_str())
            .and_then(|h| unhex(h).try_into().ok());
        out.push(CandidateKat {
            name,
            mode,
            valid,
            pk: unhex(pk_h),
            msg: unhex(msg_h),
            sig: unhex(sig_h),
            secret,
            derived_sk_seed,
            derived_sk_prf,
            derived_pk_seed,
        });
    }
    out
}

#[cfg(feature = "k2w1-candidates")]
pub fn candidate_kats(cand: Candidate) -> &'static [CandidateKat] {
    match cand {
        Candidate::Fs => {
            static KATS: OnceLock<Vec<CandidateKat>> = OnceLock::new();
            KATS.get_or_init(|| load_kats_from_rel("../../vendor-pins/bonsai.crypto-w1/vectors/kat.json"))
        }
        Candidate::Cs => {
            static KATS: OnceLock<Vec<CandidateKat>> = OnceLock::new();
            KATS.get_or_init(|| {
                load_kats_from_rel("../../vendor-pins/bonsai.crypto-cs-k2-w1/vectors/kat.json")
            })
        }
        Candidate::Top => {
            static KATS: OnceLock<Vec<CandidateKat>> = OnceLock::new();
            KATS.get_or_init(|| {
                load_kats_from_rel("../../vendor-pins/bonsai.crypto-top-k2-w1/vectors/kat.json")
            })
        }
    }
}

/// Inspects pinned `wallet-libraries.tf-fuzz-pin/zakura/pq-keys/src/{bonsai.rs,derivation.rs}`
/// for WPT-01/WPT-02 shipping gaps (60B direct-seed `from_seeds` & unchecked `.sign`).
pub fn wallet_shipping_gap() -> Option<&'static str> {
    static GAP: OnceLock<Option<String>> = OnceLock::new();
    GAP.get_or_init(|| {
        let base = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../vendor-pins/wallet-libraries.tf-fuzz-pin/zakura/pq-keys/src");
        let bonsai_rs = std::fs::read_to_string(base.join("bonsai.rs")).ok()?;
        let deriv_rs = std::fs::read_to_string(base.join("derivation.rs")).ok()?;

        let uses_60b = deriv_rs.contains("3 * zpq_blake2_160::params::N")
            || bonsai_rs.contains("from_seeds(");
        let uses_unchecked_sign =
            bonsai_rs.contains("sk.0.sign(") && !bonsai_rs.contains("sign_checked(");
        let missing_k2_checked = !bonsai_rs.contains("from_secret_checked(");

        if uses_60b || uses_unchecked_sign || missing_k2_checked {
            Some(format!(
                "WPT-01/WPT-02 shipping gap in wallet-libraries.tf-fuzz-pin/zakura/pq-keys/src/bonsai.rs: \
                 uses_60b_from_seeds={uses_60b} uses_unchecked_sign={uses_unchecked_sign} \
                 missing_from_secret_checked={missing_k2_checked}"
            ))
        } else {
            None
        }
    })
    .as_deref()
}

/// Inspects pinned `keystone3-firmware.bf/rust/apps/zcash_bonsai/src/lib.rs` for WPT-01/WPT-02
/// shipping gaps (60B `SigningKey::from_seeds` + unchecked `.sign` reachability).
pub fn keystone_shipping_gap() -> Option<&'static str> {
    static GAP: OnceLock<Option<String>> = OnceLock::new();
    GAP.get_or_init(|| {
        let lib_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../vendor-pins/keystone3-firmware.bf/rust/apps/zcash_bonsai/src/lib.rs");
        let src = std::fs::read_to_string(lib_path).ok()?;
        let uses_60b_from_seeds = src.contains("SigningKey::from_seeds(");
        let missing_checked_api =
            !src.contains("from_secret_checked(") || !src.contains("sign_checked(");
        if uses_60b_from_seeds || missing_checked_api {
            Some(format!(
                "WPT-01/WPT-02 shipping gap in keystone3-firmware.bf/rust/apps/zcash_bonsai/src/lib.rs: \
                 uses_60b_from_seeds={uses_60b_from_seeds} missing_checked_api={missing_checked_api}"
            ))
        } else {
            None
        }
    })
    .as_deref()
}

/// Cached Keystone Bonsai signing key (derived via the REAL verbatim
/// `keystone_bonsai_wrap::derive_regular_key`) so Targets #25 and #28 can exercise
/// live Keystone signing without repeating 512-leaf setup on every fuzz iteration.
#[cfg(feature = "k2w1-candidates")]
pub fn keystone_cached_key() -> &'static (shipping_bonsai::SigningKey, [u8; 40], [u8; 32]) {
    static KEY: OnceLock<(shipping_bonsai::SigningKey, [u8; 40], [u8; 32])> = OnceLock::new();
    KEY.get_or_init(|| {
        let seed: [u8; 32] = core::array::from_fn(|i| i as u8);
        let sk = keystone_bonsai_wrap::derive_regular_key(&seed, 0, 0)
            .expect("Keystone derive_regular_key");
        let rec = keystone_bonsai_wrap::provision(&seed, 0, 0).expect("Keystone provision");
        assert_eq!(sk.public_key(), rec.public_key);
        (sk, rec.public_key, rec.commitment)
    })
}
