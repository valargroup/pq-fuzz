//! Fixed scripts: one per case in the lane's "Cases to pass", plus the NU8 versions of
//! Zakura's `nu7.rs` tests and the `wal:case-N` wallet scenarios.
//!
//! A script names the zcashd-compat packages it needs. A build that lacks one skips the
//! script with that package's name; the campaign gate runs every script on a build that
//! holds every package (`campaign.md` B.1, ip-27).

mod chain;
mod mempool;
mod peer;
mod rpc;
mod tx;
mod wallet;

pub use peer::peer_check;
pub use wallet::walk_send as wallet_send;

use crate::{
    config::{Axis, Profile, DEFAULT_NU8_HEIGHT, OP_TRUE_ADDRESS},
    ctx::Ctx,
    packages::Package,
};

/// A harness that another lane delivers, which some scripts need besides zcashd-compat
/// packages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tool {
    /// `fz-peer`'s block crafter and replay peer (mode B).
    Crafter,
    /// A pre-NU8 zcashd-compat build (`--zcashd-old`), for upgrade and wallet-file cases.
    OldZcashd,
}

impl Tool {
    /// The name in a skip message.
    pub fn name(self) -> &'static str {
        match self {
            Self::Crafter => "fz-peer (block crafter)",
            Self::OldZcashd => "--zcashd-old (zcashd-compat 84bd3b49f)",
        }
    }
}

/// The body of a script.
pub type Body = fn(&mut Ctx) -> anyhow::Result<()>;

/// One fixed script.
#[derive(Clone)]
pub struct Script {
    /// The name `run` takes: `case-N`, `wal:case-N`, or `nu8:<test>`.
    pub name: &'static str,
    /// The case it covers.
    pub case: &'static str,
    /// What it does.
    pub about: &'static str,
    /// The packages it needs.
    pub needs: &'static [Package],
    /// Other harnesses it needs.
    pub tools: &'static [Tool],
    /// The configuration axis it starts with.
    pub axis: Axis,
    /// NU8's height for this script.
    pub nu8_height: u32,
    /// zakurad's miner address.
    pub miner: &'static str,
    /// The body.
    pub run: Body,
}

/// Packages that any block at or above H needs: a v7 coinbase (`coinbase-1`) and NU8 pool
/// state with FDLDF deposits (`pools-1`), and below them `declare-1`, `codec-1` and
/// `coins-1`.
pub const NU8_CHAIN: &[Package] = &[Package::Pools1];
/// Packages that relaying v7 transactions in both directions needs on top of
/// [`NU8_CHAIN`]: `mempool-1`, and below it `scripts-1` and `digests-1`.
pub const NU8_TX: &[Package] = &[Package::Pools1, Package::Mempool1];
/// [`NU8_TX`] plus `rules-1`, for cases whose rule `rules-1` owns.
pub const NU8_RULES: &[Package] = &[Package::Pools1, Package::Mempool1, Package::Rules1];

/// Makes a script on the standard axis with the default H.
pub const fn script(
    name: &'static str,
    case: &'static str,
    about: &'static str,
    needs: &'static [Package],
    run: Body,
) -> Script {
    Script {
        name,
        case,
        about,
        needs,
        tools: &[],
        axis: Axis::Standard,
        nu8_height: DEFAULT_NU8_HEIGHT,
        miner: OP_TRUE_ADDRESS,
        run,
    }
}

impl Script {
    /// The same script with another miner address.
    pub const fn miner(mut self, miner: &'static str) -> Self {
        self.miner = miner;
        self
    }

    /// The schedule the script starts with.
    pub fn profile(&self) -> Profile {
        Profile {
            axis: self.axis,
            nu8_height: self.nu8_height,
            miner: self.miner,
        }
    }

    /// The same script needing other harnesses.
    pub const fn tools(mut self, tools: &'static [Tool]) -> Self {
        self.tools = tools;
        self
    }
}

/// Every script, in case order.
pub fn all() -> Vec<Script> {
    let mut out = Vec::new();
    out.extend(tx::scripts());
    out.extend(mempool::scripts());
    out.extend(chain::scripts());
    out.extend(rpc::scripts());
    out.extend(wallet::scripts());
    out.extend(peer::scripts());
    out.sort_by_key(|script| (case_number(script.case), script.name));
    out
}

fn case_number(case: &str) -> u32 {
    case.trim_start_matches("case-").parse().unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    /// The lane's "Cases to pass" (`lanes/fz-pair.md`), wallet cases included.
    fn cases_to_pass() -> BTreeSet<String> {
        let ranges: &[(u32, u32)] = &[
            (2, 3),
            (5, 5),
            (11, 11),
            (26, 26),
            (29, 37),
            (39, 40),
            (42, 42),
            (44, 46),
            (48, 49),
            (54, 54),
            (57, 61),
            (65, 65),
            (68, 71),
            (83, 90),
            (93, 95),
            (98, 100),
            (103, 103),
            (108, 108),
            (110, 110),
            (116, 117),
            (119, 122),
            (128, 129),
            (132, 137),
            (140, 141),
            (143, 160),
            (164, 164),
            (167, 167),
            (169, 171),
            (173, 173),
            (175, 175),
            (182, 182),
            (184, 210),
            (216, 216),
        ];
        ranges
            .iter()
            .flat_map(|(from, to)| *from..=*to)
            .map(|n| format!("case-{n}"))
            .collect()
    }

    #[test]
    fn every_case_to_pass_has_a_script() {
        let covered: BTreeSet<String> =
            all().iter().map(|script| script.case.to_string()).collect();
        let cases = cases_to_pass();
        let missing: Vec<&String> = cases
            .iter()
            .filter(|case| !covered.contains(*case))
            .collect();
        assert!(missing.is_empty(), "cases without a script: {missing:?}");
    }

    #[test]
    fn script_names_are_unique_and_wallet_cases_use_wal() {
        let scripts = all();
        let names: BTreeSet<&str> = scripts.iter().map(|script| script.name).collect();
        assert_eq!(names.len(), scripts.len());
        for script in &scripts {
            let n = case_number(script.case);
            if (184..=210).contains(&n) {
                assert_eq!(script.name, format!("wal:{}", script.case));
            }
        }
    }

    #[test]
    fn every_post_nu8_script_needs_the_nu8_chain() {
        for script in all() {
            if script.axis != Axis::WithoutNu8 {
                assert!(
                    script
                        .needs
                        .iter()
                        .any(|package| package.closure().contains(&Package::Pools1)),
                    "{} crosses H without pools-1",
                    script.name
                );
            }
        }
    }
}
