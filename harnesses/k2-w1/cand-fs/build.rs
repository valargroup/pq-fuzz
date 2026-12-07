use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    let rel = "../../../vendor-pins/bonsai.crypto-w1/src/sign.rs";
    println!("cargo:rerun-if-changed={rel}");
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let src_path = manifest_dir.join(rel);
    let raw = fs::read_to_string(&src_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", src_path.display()));
    // Replace inner doc comments (`//!`) with line comments (`//`) so the verbatim
    // candidate source can be spliced via `include!` without modifying the pinned repo.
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
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    fs::write(out_dir.join("sign_body.rs"), out).unwrap();
}
