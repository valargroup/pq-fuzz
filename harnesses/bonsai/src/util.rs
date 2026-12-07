//! Deterministic key pools, KAT loading, and exit-time reachability reporting.
use crate::refimpl::{self, Mode, Node};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::path::Path;
use std::sync::OnceLock;
use zpq_blake2_160::{KeyMode, SigningKey};

/// Number of cached Regular keys in the fast pool (tooling-ci optimization).
pub const KEY_POOL_SIZE: usize = 8;

/// Deterministic seeds `(k1, k2, s)` for pool slot `idx`.
pub fn pool_seeds(idx: usize) -> [Node; 3] {
    let tag = (idx as u8).wrapping_mul(17).wrapping_add(1);
    let k1: Node = core::array::from_fn(|i| {
        0x11u8
            .wrapping_add(tag)
            .wrapping_add((i as u8).wrapping_mul(3))
    });
    let k2: Node = core::array::from_fn(|i| {
        0x22u8
            .wrapping_add(tag)
            .wrapping_add((i as u8).wrapping_mul(5))
    });
    let s: Node = core::array::from_fn(|i| {
        0x33u8
            .wrapping_add(tag)
            .wrapping_add((i as u8).wrapping_mul(7))
    });
    [k1, k2, s]
}

pub struct KeyPair {
    pub crate_key: SigningKey,
    pub ref_key: refimpl::Key,
}

/// Cached pool of 8 distinct Regular `(SigningKey, refimpl::Key)` pairs,
/// initialized in parallel across worker threads so startup takes < 1 s.
pub fn regular_key_pool() -> &'static Vec<KeyPair> {
    static POOL: OnceLock<Vec<KeyPair>> = OnceLock::new();
    POOL.get_or_init(|| {
        std::thread::scope(|scope| {
            let handles: Vec<_> = (0..KEY_POOL_SIZE)
                .map(|idx| {
                    scope.spawn(move || {
                        let [k1, k2, s] = pool_seeds(idx);
                        let crate_key = SigningKey::from_seeds(KeyMode::Regular, k1, k2, s);
                        let ref_key = refimpl::Key::generate(Mode::Regular, &k1, &k2, &s);
                        assert_eq!(crate_key.public_key(), ref_key.pk);
                        KeyPair { crate_key, ref_key }
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        })
    })
}

/// Load valid Custody `(pk, msg, sig)` KAT triples directly from pinned
/// `bonsai.tf-pin/vectors/kat.json` without spending 30+ s on ASan keygen.
pub fn load_pinned_custody_kats() -> Vec<([u8; 40], Vec<u8>, [u8; 7812])> {
    let kat_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../vendor-pins/bonsai.tf-pin/vectors/kat.json");
    let mut out = Vec::new();
    if let Ok(raw) = std::fs::read_to_string(kat_path) {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) {
            if let Some(cases) = val.get("cases").and_then(|v| v.as_array()) {
                for case in cases {
                    let is_custody = case.get("mode").and_then(|v| v.as_str()) == Some("custody");
                    let valid = case.get("valid").and_then(|v| v.as_bool()) == Some(true);
                    if is_custody && valid {
                        if let (Some(p), Some(m), Some(s)) = (
                            case.get("public_key").and_then(|v| v.as_str()),
                            case.get("message").and_then(|v| v.as_str()),
                            case.get("signature").and_then(|v| v.as_str()),
                        ) {
                            let pk: [u8; 40] = unhex(p).try_into().unwrap();
                            let msg = unhex(m);
                            let sig: [u8; 7812] = unhex(s).try_into().unwrap();
                            out.push((pk, msg, sig));
                        }
                    }
                }
            }
        }
    }
    out
}

/// Load the published valid non-minimal counter KAT (`second-counter-in-layer-0`)
/// directly from pinned `bonsai.tf-pin/vectors/kat.json` for WPT-08 checks.
pub fn load_pinned_nonminimal_kats() -> Vec<([u8; 40], Vec<u8>, [u8; 7812])> {
    let kat_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../vendor-pins/bonsai.tf-pin/vectors/kat.json");
    let mut out = Vec::new();
    if let Ok(raw) = std::fs::read_to_string(kat_path) {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) {
            if let Some(cases) = val.get("cases").and_then(|v| v.as_array()) {
                for case in cases {
                    let name = case.get("name").and_then(|v| v.as_str()).unwrap_or("");
                    let valid = case.get("valid").and_then(|v| v.as_bool()) == Some(true);
                    if valid && name.contains("second-counter") {
                        if let (Some(p), Some(m), Some(s)) = (
                            case.get("public_key").and_then(|v| v.as_str()),
                            case.get("message").and_then(|v| v.as_str()),
                            case.get("signature").and_then(|v| v.as_str()),
                        ) {
                            let pk: [u8; 40] = unhex(p).try_into().unwrap();
                            let msg = unhex(m);
                            let sig: [u8; 7812] = unhex(s).try_into().unwrap();
                            out.push((pk, msg, sig));
                        }
                    }
                }
            }
        }
    }
    out
}

pub fn unhex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// SHA-256 fingerprint of a `(pk, msg, sig)` triple, used by `verify_raw` to
/// distinguish seeded known-valid KAT triples from any unexpected forgery.
pub fn triple_digest(pk: &[u8], msg: &[u8], sig: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update((pk.len() as u64).to_le_bytes());
    h.update(pk);
    h.update((msg.len() as u64).to_le_bytes());
    h.update(msg);
    h.update((sig.len() as u64).to_le_bytes());
    h.update(sig);
    h.finalize().into()
}

/// Load all KAT triples `(valid, pk, msg, sig)` from pinned `bonsai.tf-pin/vectors/`
/// relative to `CARGO_MANIFEST_DIR`.
pub fn load_all_pinned_kats() -> Vec<(bool, Vec<u8>, Vec<u8>, Vec<u8>)> {
    let vectors_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../vendor-pins/bonsai.tf-pin/vectors");
    let mut out = Vec::new();
    if let Ok(pk) = std::fs::read(vectors_dir.join("pk.bin")) {
        for n in 130..=139 {
            if let (Ok(msg), Ok(sig)) = (
                std::fs::read(vectors_dir.join(format!("{n}.msg"))),
                std::fs::read(vectors_dir.join(format!("{n}.sig"))),
            ) {
                out.push((true, pk.clone(), msg, sig));
            }
        }
    }
    if let Ok(raw) = std::fs::read_to_string(vectors_dir.join("kat.json")) {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) {
            if let Some(cases) = val.get("cases").and_then(|v| v.as_array()) {
                for case in cases {
                    let valid = case.get("valid").and_then(|v| v.as_bool()).unwrap_or(false);
                    let pk_hex = case.get("public_key").and_then(|v| v.as_str());
                    let msg_hex = case.get("message").and_then(|v| v.as_str());
                    let sig_hex = case.get("signature").and_then(|v| v.as_str());
                    if let (Some(p), Some(m), Some(s)) = (pk_hex, msg_hex, sig_hex) {
                        out.push((valid, unhex(p), unhex(m), unhex(s)));
                    }
                }
            }
        }
    }
    out
}

/// Set of SHA-256 digests of all known-valid KAT triples from `bonsai.tf-pin/vectors/`.
pub fn known_valid_kat_digests() -> &'static HashSet<[u8; 32]> {
    static SET: OnceLock<HashSet<[u8; 32]>> = OnceLock::new();
    SET.get_or_init(|| {
        load_all_pinned_kats()
            .into_iter()
            .filter(|(valid, _, _, _)| *valid)
            .map(|(_, pk, msg, sig)| triple_digest(&pk, &msg, &sig))
            .collect()
    })
}

/// Register an `atexit` callback once to emit a `[reachability]` summary line
/// into the libFuzzer run log on clean process exit.
pub fn register_exit_reporter(cb: extern "C" fn()) {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| unsafe {
        libc::atexit(cb);
    });
}
