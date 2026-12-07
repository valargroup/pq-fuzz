//! Thin local fuzz overlay for read-only candidate `C-FS/K2/W1` (`bonsai.crypto-w1 @ a4c011e`).
//! Compiles the verbatim candidate sources via relative paths without modifying the pinned repo.
#![no_std]
#![forbid(unsafe_code)]
#![allow(dead_code)]

#[cfg(feature = "sign")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

/// Active fault hook for fuzzing: forwards every site in `hash.rs` and `sign.rs`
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

#[path = "../../../../vendor-pins/bonsai.crypto-w1/src/backend.rs"]
mod backend;
#[path = "../../../../vendor-pins/bonsai.crypto-w1/src/canonical.rs"]
mod canonical;
#[cfg(feature = "sign")]
pub mod fault;
#[path = "../../../../vendor-pins/bonsai.crypto-w1/src/fors.rs"]
mod fors;
#[path = "../../../../vendor-pins/bonsai.crypto-w1/src/hash.rs"]
pub(crate) mod hash;
#[path = "../../../../vendor-pins/bonsai.crypto-w1/src/params.rs"]
pub mod params;
#[cfg(feature = "sign")]
pub mod sign;
#[cfg(feature = "trace")]
#[path = "../../../../vendor-pins/bonsai.crypto-w1/src/trace.rs"]
pub mod trace;
#[cfg(not(feature = "trace"))]
#[path = "../../../../vendor-pins/bonsai.crypto-w1/src/trace.rs"]
mod trace;
#[path = "../../../../vendor-pins/bonsai.crypto-w1/src/verify.rs"]
mod verify;
#[path = "../../../../vendor-pins/bonsai.crypto-w1/src/wots.rs"]
pub(crate) mod wots;

pub use canonical::is_canonical;
pub use params::{PUBLIC_KEY_BYTES, SECRET_KEY_BYTES, SIGNATURE_BYTES};
#[cfg(feature = "sign")]
pub use sign::{KeyCorruption, KeyMode, MidSignPoint, SecretKeyMaterial, SignError, SigningKey};
pub use verify::verify;
