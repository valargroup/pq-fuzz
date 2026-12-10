//! Thin local fuzz overlay for the read-only checked `zpq-blake2-160` signer: by default
//! `bonsai.fuzz-fixes-checked` (`evan/fuzz-fixes-checked`, 0.4.0 with BLAKE2s parents and the
//! FF-BONSAI-04/05/R1 fixes), or `bonsai.pr23` (bonsai#23) with feature `bonsai-pr23`. Bonsai
//! `main` has no checked signer. Compiles verbatim pinned sources via relative paths without
//! modifying the pinned repository.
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
/// bonsai#23's in-place `tap_mut!`, forwarded to the active hook.
#[cfg(all(feature = "sign", feature = "bonsai-pr23"))]
macro_rules! tap_mut {
    ($site:ident $(($($field:expr),*))?, $place:expr) => {
        crate::fault::tap_in_place(crate::fault::Site::$site $(($($field),*))?, &mut $place)
    };
}

#[cfg(feature = "sign")]
pub mod backend;
#[cfg_attr(feature = "bonsai-pr23", path = "../../../../vendor-pins/bonsai.pr23/src/canonical.rs")]
#[cfg_attr(not(feature = "bonsai-pr23"), path = "../../../../vendor-pins/bonsai.fuzz-fixes-checked/src/canonical.rs")]
mod canonical;
#[cfg(feature = "sign")]
pub mod fault;
#[cfg_attr(feature = "bonsai-pr23", path = "../../../../vendor-pins/bonsai.pr23/src/fors.rs")]
#[cfg_attr(not(feature = "bonsai-pr23"), path = "../../../../vendor-pins/bonsai.fuzz-fixes-checked/src/fors.rs")]
mod fors;
pub mod hash;
#[cfg_attr(feature = "bonsai-pr23", path = "../../../../vendor-pins/bonsai.pr23/src/params.rs")]
#[cfg_attr(not(feature = "bonsai-pr23"), path = "../../../../vendor-pins/bonsai.fuzz-fixes-checked/src/params.rs")]
pub mod params;
#[cfg(feature = "sign")]
pub mod sign;
#[cfg(feature = "trace")]
#[cfg_attr(feature = "bonsai-pr23", path = "../../../../vendor-pins/bonsai.pr23/src/trace.rs")]
#[cfg_attr(not(feature = "bonsai-pr23"), path = "../../../../vendor-pins/bonsai.fuzz-fixes-checked/src/trace.rs")]
pub mod trace;
#[cfg(not(feature = "trace"))]
#[cfg_attr(feature = "bonsai-pr23", path = "../../../../vendor-pins/bonsai.pr23/src/trace.rs")]
#[cfg_attr(not(feature = "bonsai-pr23"), path = "../../../../vendor-pins/bonsai.fuzz-fixes-checked/src/trace.rs")]
mod trace;
#[cfg_attr(feature = "bonsai-pr23", path = "../../../../vendor-pins/bonsai.pr23/src/verify.rs")]
#[cfg_attr(not(feature = "bonsai-pr23"), path = "../../../../vendor-pins/bonsai.fuzz-fixes-checked/src/verify.rs")]
mod verify;
#[cfg_attr(feature = "bonsai-pr23", path = "../../../../vendor-pins/bonsai.pr23/src/wots.rs")]
#[cfg_attr(not(feature = "bonsai-pr23"), path = "../../../../vendor-pins/bonsai.fuzz-fixes-checked/src/wots.rs")]
pub(crate) mod wots;

pub use canonical::is_canonical;
pub use params::{PUBLIC_KEY_BYTES, SIGNATURE_BYTES};
#[cfg(feature = "sign")]
pub use sign::{KeyCorruption, KeyMode, MidSignPoint, SignError, SigningKey};
pub use verify::verify;
