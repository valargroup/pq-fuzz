use std::env;
use std::fs;
use std::path::{Path, PathBuf};

fn strip_inner_docs(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("//!") {
            out.push_str("//");
            out.push_str(rest);
        } else {
            out.push_str(line);
        }
        out.push('\n');
    }
    out
}

fn read_rel(manifest_dir: &Path, rel: &str) -> String {
    println!("cargo:rerun-if-changed={rel}");
    let src_path = manifest_dir.join(rel);
    fs::read_to_string(&src_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", src_path.display()))
}

fn replace_once(src: &str, needle: &str, replacement: &str, label: &str) -> String {
    let matches = src.matches(needle).count();
    assert_eq!(
        matches, 1,
        "expected exactly 1 match for {label} in the pinned checked-signer source, found {matches}"
    );
    src.replacen(needle, replacement, 1)
}

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    // Keep in sync with the `#[cfg_attr(..., path = ...)]` modules in `src/lib.rs`.
    let pin = if env::var_os("CARGO_FEATURE_BONSAI_PR23").is_some() {
        "bonsai.pr23"
    } else {
        "bonsai.fuzz-fixes-checked"
    };

    // 1. sign.rs -> sign_body.rs (enable `crate::fault::bound` under `feature = "sign"`).
    let sign_raw = read_rel(
        &manifest_dir,
        &format!("../../../vendor-pins/{pin}/src/sign.rs"),
    );
    let sign_stripped = strip_inner_docs(&sign_raw);
    let sign_patched = replace_once(
        &sign_stripped,
        "    #[cfg(test)]\n    if let Some(range) = crate::fault::bound(exhausted) {",
        "    #[cfg(feature = \"sign\")]\n    if let Some(range) = crate::fault::bound(exhausted) {",
        "sign.rs counters fault::bound gate",
    );
    fs::write(out_dir.join("sign_body.rs"), sign_patched).unwrap();

    // 2. hash.rs -> hash_body.rs (enable `Hashes::take_states` under `feature = "sign"`).
    let hash_raw = read_rel(
        &manifest_dir,
        &format!("../../../vendor-pins/{pin}/src/hash.rs"),
    );
    let hash_stripped = strip_inner_docs(&hash_raw);
    let hash_patched = replace_once(
        &hash_stripped,
        "    #[cfg(all(test, feature = \"sign\"))]\n    pub(crate) fn take_states(",
        "    #[cfg(feature = \"sign\")]\n    pub(crate) fn take_states(",
        "hash.rs take_states gate",
    );
    fs::write(out_dir.join("hash_body.rs"), hash_patched).unwrap();

    // 3. backend.rs -> backend_body.rs (expose `KeyedBlake2b` erasure probe helpers).
    let backend_raw = read_rel(
        &manifest_dir,
        &format!("../../../vendor-pins/{pin}/src/backend.rs"),
    );
    let backend_stripped = strip_inner_docs(&backend_raw);
    fs::write(out_dir.join("backend_body.rs"), backend_stripped).unwrap();
}
