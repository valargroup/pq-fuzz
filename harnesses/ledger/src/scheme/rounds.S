/* Host non-ARM build stub for `bonsai.tf-pin/ledger/src/scheme/fast.rs`.
 * On Cortex-M35P Thumb-2 hardware, `rounds.S` defines `b2s_rounds` in assembly.
 * On host x86_64/non-ARM fuzz builds, `b2s_rounds` is provided as a pure-Rust
 * `#[no_mangle] pub unsafe extern "C" fn b2s_rounds` in `local-fuzz/ledger/src/lib.rs`,
 * allowing `bonsai.tf-pin/ledger/src/scheme/fast.rs` to compile 100% verbatim.
 */
