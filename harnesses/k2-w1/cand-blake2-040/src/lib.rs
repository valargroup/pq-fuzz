//! Thin local fuzz overlay for read-only `zpq-blake2-160 0.3.0`
//! (`bonsai.tf-zips45-checked @ 7cc87e82b3412d3f3360729c8c0f5db99508a199` — checked signing #23,
//! key erasure #25, canonical-counter release guard #47, and restored BLAKE2b parents #45).
//! Compiles verbatim pinned sources via relative paths without modifying the pinned repository.
#![no_std]
#![forbid(unsafe_code)]
#![allow(dead_code)]

#[cfg(feature = "sign")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

/// Active fault hook for fuzzing: forwards every `tap!` site in `hash.rs` and `sign.rs`
/// through `crate::fault::tap`.
#[cfg(feature = "sign")]
macro_rules! tap {
    ($site:ident $(($($field:expr),*))?, $value:expr) => {
        crate::fault::tap(crate::fault::Site::$site $(($($field),*))?, $value)
    };
}
#[cfg(not(feature = "sign"))]
macro_rules! tap {
    ($site:ident $(($($field:expr),*))?, $value:expr) => {
        $value
    };
}

#[cfg(feature = "sign")]
pub mod backend;
#[path = "../../../../vendor-pins/bonsai.tf-zips45-checked/src/canonical.rs"]
mod canonical;
#[cfg(feature = "sign")]
pub mod fault;
#[path = "../../../../vendor-pins/bonsai.tf-zips45-checked/src/fors.rs"]
mod fors;
pub mod hash;
#[path = "../../../../vendor-pins/bonsai.tf-zips45-checked/src/params.rs"]
pub mod params;
#[cfg(feature = "sign")]
pub mod sign;
#[cfg(feature = "trace")]
#[path = "../../../../vendor-pins/bonsai.tf-zips45-checked/src/trace.rs"]
pub mod trace;
#[cfg(not(feature = "trace"))]
#[path = "../../../../vendor-pins/bonsai.tf-zips45-checked/src/trace.rs"]
mod trace;
#[path = "../../../../vendor-pins/bonsai.tf-zips45-checked/src/verify.rs"]
mod verify;
#[path = "../../../../vendor-pins/bonsai.tf-zips45-checked/src/wots.rs"]
pub(crate) mod wots;

pub use canonical::is_canonical;
pub use params::{PUBLIC_KEY_BYTES, SIGNATURE_BYTES};
#[cfg(feature = "sign")]
pub use sign::{KeyCorruption, KeyMode, MidSignPoint, SignError, SigningKey};
pub use verify::verify;
