//! Thin local fuzz overlay for read-only candidate `C-TOP/K2/W1` (`bonsai.crypto-top-k2-w1 @ b81cb1a`).
//! Compiles the verbatim candidate sources via relative paths without modifying the pinned repo.
#![no_std]
#![forbid(unsafe_code)]
#![allow(dead_code)]

#[cfg(feature = "sign")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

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

#[path = "../../../../vendor-pins/bonsai.crypto-top-k2-w1/src/backend.rs"]
mod backend;
#[path = "../../../../vendor-pins/bonsai.crypto-top-k2-w1/src/canonical.rs"]
mod canonical;
#[cfg(feature = "sign")]
pub mod fault;
#[path = "../../../../vendor-pins/bonsai.crypto-top-k2-w1/src/fors.rs"]
mod fors;
#[path = "../../../../vendor-pins/bonsai.crypto-top-k2-w1/src/hash.rs"]
pub(crate) mod hash;
#[path = "../../../../vendor-pins/bonsai.crypto-top-k2-w1/src/params.rs"]
pub mod params;
#[cfg(feature = "sign")]
pub mod sign;
#[cfg(feature = "trace")]
#[path = "../../../../vendor-pins/bonsai.crypto-top-k2-w1/src/trace.rs"]
pub mod trace;
#[cfg(not(feature = "trace"))]
#[path = "../../../../vendor-pins/bonsai.crypto-top-k2-w1/src/trace.rs"]
mod trace;
#[path = "../../../../vendor-pins/bonsai.crypto-top-k2-w1/src/verify.rs"]
mod verify;
#[path = "../../../../vendor-pins/bonsai.crypto-top-k2-w1/src/wots.rs"]
pub(crate) mod wots;

pub use canonical::is_canonical;
pub use params::{PUBLIC_KEY_BYTES, SECRET_KEY_BYTES, SIGNATURE_BYTES};
#[cfg(feature = "sign")]
pub use sign::{KeyCorruption, KeyMode, MidSignPoint, SecretKeyMaterial, SignError, SigningKey};
pub use verify::verify;

pub fn fuzz_checksum_digits(message: &[u8; params::N]) -> [u32; params::CHECKSUM_WOTS_CHAINS] {
    wots::checksum_digits(message)
}
