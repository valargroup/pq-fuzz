use std::env;
use std::fs;
use std::path::PathBuf;

fn copy_verbatim(
    manifest_dir: &PathBuf,
    out_dir: &PathBuf,
    rel: &str,
    out_name: &str,
    strip_doc: bool,
) {
    println!("cargo:rerun-if-changed={rel}");
    let src_path = manifest_dir.join(rel);
    let raw = fs::read_to_string(&src_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", src_path.display()));
    let content = if strip_doc {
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
    } else {
        raw
    };
    fs::write(out_dir.join(out_name), content).unwrap();
}

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    copy_verbatim(
        &manifest_dir,
        &out_dir,
        "../../../vendor-pins/bonsai.tf-pin/ledger/src/scheme.rs",
        "scheme_body.rs",
        true,
    );
    copy_verbatim(
        &manifest_dir,
        &out_dir,
        "../../../vendor-pins/bonsai.tf-pin/ledger/src/scheme/cache_tag.rs",
        "cache_tag.rs",
        false,
    );
    copy_verbatim(
        &manifest_dir,
        &out_dir,
        "../../../vendor-pins/bonsai.tf-pin/ledger/src/scheme/lower_cache.rs",
        "lower_cache.rs",
        false,
    );
    copy_verbatim(
        &manifest_dir,
        &out_dir,
        "src/scheme/fast.rs",
        "fast.rs",
        false,
    );
}
