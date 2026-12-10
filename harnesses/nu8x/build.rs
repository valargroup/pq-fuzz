//! Links zcashd-compat's `libzcashd_nu8diff.so` when the `zcashd` feature is on.
//!
//! `NU8DIFF_LIB_DIR` names the directory that holds the library, which zcashd-compat's
//! `zcutil/nu8diff/build.sh` writes to `src/`. The binaries find it at run time through an
//! rpath. `--export-dynamic` exports libFuzzer's `__sanitizer_cov_*` hooks, so that a library
//! built with `--coverage` reports its coverage to the fuzzer (`fuzz-plan.md` A.3).

fn main() {
    println!("cargo:rerun-if-env-changed=NU8DIFF_LIB_DIR");
    if std::env::var_os("CARGO_FEATURE_ZCASHD").is_none() {
        return;
    }
    let dir = std::env::var("NU8DIFF_LIB_DIR").unwrap_or_else(|_| {
        panic!(
            "the zcashd feature needs NU8DIFF_LIB_DIR, the directory that holds \
             libzcashd_nu8diff.so (zcashd-compat zcutil/nu8diff/build.sh)"
        )
    });
    let lib = std::path::Path::new(&dir).join("libzcashd_nu8diff.so");
    assert!(lib.is_file(), "{} does not exist", lib.display());
    println!("cargo:rerun-if-changed={}", lib.display());
    println!("cargo:rustc-link-search=native={dir}");
    println!("cargo:rustc-link-lib=dylib=zcashd_nu8diff");
    println!("cargo:rustc-link-arg=-Wl,-rpath,{dir}");
    println!("cargo:rustc-link-arg=-Wl,--export-dynamic");
}
