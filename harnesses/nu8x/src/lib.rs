//! NU8 differential harness for zcashd-compat (`fuzz-plan.md` A.3, A.5).
//!
//! - [`gen`]: builders for the cases no repository generates (`gen:*`).
//! - [`record`]: the `nu8x-repro-v1` reproducer format (`campaign.md` B.6).
//! - [`zakura`]: stock Zakura's verdicts, the expected verdicts under D-8 option 1.
//! - [`party`]: the three parties of a tier 2 comparison: Zakura, Common, zcashd-compat.
//! - [`targets`]: the twelve `nu8x_*` targets over those parties.
//! - [`replay`]: record replay, corpus projection and the tier 4 reproducers.
//! - [`seeds`]: each target's seed inputs.

pub mod gen;
pub mod party;
pub mod record;
pub mod replay;
pub mod seeds;
pub mod targets;
pub mod zakura;
