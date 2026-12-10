include!(concat!(env!("OUT_DIR"), "/backend_body.rs"));

// === Fuzz-only erasure probe wrappers (outside production API) ===

use alloc::boxed::Box;
use blake2::{Blake2b512, Digest};

/// Safe heap-allocated wrapper around the verbatim `KeyedBlake2b` state for `key-7` erasure
/// testing in the watching allocator.
#[repr(transparent)]
pub struct KeyedProbe(KeyedBlake2b);

impl KeyedProbe {
    pub fn new_boxed(key: &[u8], prefix: &[u8]) -> Box<Self> {
        Box::new(Self(KeyedBlake2b::new(key, prefix)))
    }

    pub fn clone_boxed(&self) -> Box<Self> {
        Box::new(Self(self.0.clone()))
    }

    pub fn update(&mut self, input: &[u8]) {
        self.0.update(input);
    }

    pub fn finalize(self) -> [u8; 64] {
        finalize(self.0)
    }
}

/// The tag of `mac`: bonsai#23 only has `finalize_into`.
fn finalize(mut mac: KeyedBlake2b) -> [u8; 64] {
    #[cfg(feature = "bonsai-pr23")]
    {
        let mut tag = [0; 64];
        mac.finalize_into(&mut tag);
        tag
    }
    #[cfg(not(feature = "bonsai-pr23"))]
    {
        let _ = &mut mac;
        mac.finalize()
    }
}

/// Verifies `KeyedBlake2b::wipe()` replaces the keyed chaining state with the unkeyed
/// BLAKE2b-512 state on arbitrary fuzzed keys (`20` or `40` bytes) and nonempty messages.
pub fn fuzz_verify_keyed_wipe(key: &[u8], message: &[u8]) -> bool {
    let mut mac = KeyedBlake2b::new(key, message);
    let keyed = finalize(mac.clone());
    mac.wipe();
    let wiped = finalize(mac);
    wiped != keyed && wiped[..] == Blake2b512::digest(message)[..]
}
