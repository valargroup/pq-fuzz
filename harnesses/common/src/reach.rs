//! Lightweight atomic reachability counters printed automatically at process exit.
//!
//! libFuzzer calls `exit(0)` at `-max_total_time` / `-runs`, which invokes `atexit`
//! callbacks so every run log records exact reachability observations.

use std::sync::Once;
use std::sync::atomic::{AtomicU64, Ordering};

pub struct Counter(AtomicU64);

impl Counter {
    pub const fn new() -> Self {
        Self(AtomicU64::new(0))
    }

    #[inline]
    pub fn inc(&self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn add(&self, n: u64) {
        self.0.fetch_add(n, Ordering::Relaxed);
    }

    #[inline]
    pub fn max_with(&self, val: u64) {
        self.0.fetch_max(val, Ordering::Relaxed);
    }

    #[inline]
    pub fn get(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

/// Registers an `atexit` callback once.
pub fn register_atexit(once: &Once, cb: extern "C" fn()) {
    once.call_once(|| unsafe {
        libc::atexit(cb);
    });
}
