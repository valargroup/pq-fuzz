//! Minimal host-side shim for `ledger_device_sdk` used solely to compile the
//! real unmodified `bonsai.tf-pin/ledger/src/sign.rs` on x86_64 host under libFuzzer.
//!
//! Only `random::rand_bytes` is referenced by `sign.rs:52` (to rotate `cache_secret`
//! on each `0x24 Setup` command). Using a deterministic SplitMix64 counter reset
//! per fuzz input keeps every libFuzzer execution 100% replayable while ensuring
//! every `0x24 Setup` gets a fresh, distinct 32-byte `cache_secret`.
use core::sync::atomic::{AtomicU64, Ordering};

static RNG_STATE: AtomicU64 = AtomicU64::new(0x9e37_79b9_7f4a_7c15);

/// Reset the deterministic host RNG at the start of each fuzz input so crashes
/// and corpus inputs replay deterministically.
pub fn reset_rng(seed: u64) {
    RNG_STATE.store(seed ^ 0x243f_6a88_85a3_08d3, Ordering::SeqCst);
}

fn next_u64() -> u64 {
    let mut z = RNG_STATE.fetch_add(0x9e37_79b9_7f4a_7c15, Ordering::SeqCst);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

pub mod random {
    /// Fill `out` with fresh session-unique pseudorandom bytes (matching the
    /// signature of `ledger_device_sdk::random::rand_bytes` called by `sign.rs:52`).
    pub fn rand_bytes(out: &mut [u8]) {
        for chunk in out.chunks_mut(8) {
            let w = super::next_u64().to_le_bytes();
            chunk.copy_from_slice(&w[..chunk.len()]);
        }
    }
}
