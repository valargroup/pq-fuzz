//! NU8 differential harness for zcashd-compat (`fuzz-plan.md` A.3, A.5).
//!
//! - [`craft`]: the block crafter that `nu8-pair`'s mode B sends blocks from (`fz-peer`).
//! - [`gen`]: builders for the cases no repository generates (`gen:*`).
//! - [`record`]: the `nu8x-repro-v1` reproducer format (`campaign.md` B.6).
//! - [`zakura`]: stock Zakura's verdicts, the expected verdicts under D-8 option 1.

pub mod craft;
pub mod gen;
pub mod record;
pub mod zakura;
