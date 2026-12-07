//! Independent clean-room reference oracles derived solely from the protocol ZIP and ZIP 248.
//!
//! By construction (`ref-oracles/Cargo.toml`), this crate has zero dependencies on any
//! product crate under test (per `plans/tooling-ci.md` tool-10).

pub mod ref_digest;
pub mod refinterp;
