//! Shared support crate for Common local fuzz targets 8–17.

pub use common_ref_oracles::{ref_digest, refinterp};

pub mod reach;
pub mod script_gen;
pub mod script_support;
pub mod zip316_raw;

/// When `FUZZ_DEFER_KNOWN_BUGS=1` is set, known unfixed bugs on pinned Common `28a1c5ae5`
/// (`common-2`, `common-3`, `common-5`, `common-7`, `common-10`) are counted in reachability
/// telemetry instead of aborting the run immediately, so companion deep-coverage runs can
/// execute for their full smoke duration after minimized reproducers are captured.
///
/// By default (unset), EVERY spec invariant is strictly asserted directly.
pub fn defer_known_bugs() -> bool {
    static DEFER: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *DEFER.get_or_init(|| {
        std::env::var("FUZZ_DEFER_KNOWN_BUGS")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false)
    })
}
