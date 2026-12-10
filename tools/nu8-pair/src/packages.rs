//! zcashd-compat work packages (`impl-plan.md` lane table).
//!
//! A fixed script names the packages it needs. When the zcashd-compat build under test
//! lacks one, the script skips with that package's name (ip-27). The caller says which
//! packages the build holds with `--packages`; the campaign gate passes `all`.

use std::{collections::BTreeSet, fmt, str::FromStr};

use anyhow::{bail, Result};

/// One zcashd-compat implementation lane.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Package {
    /// `UPGRADE_NU8`, `-nuparams=42e13092:H`, the bridge guard.
    Declare1,
    /// v7 parse and the version gates.
    Codec1,
    /// v7 local rules and ZIP 219.
    Rules1,
    /// PQ coins and coin kinds.
    Coins1,
    /// v7 signature digests.
    Digests1,
    /// v7 legacy and PQ input verification, PQ sigops.
    Scripts1,
    /// v7 coinbase checks.
    Coinbase1,
    /// FDLDF lockbox, ZIP 233 removals, NU8 pool state.
    Pools1,
    /// v7 mempool admission and relay.
    Mempool1,
    /// The sidecar peer is never disconnected or banned.
    Link1,
    /// v7 and PQ fields in RPCs.
    Rpc1,
    /// Testnet NU8 height and the nu8-diff gate.
    Testnet1,
    /// Wallet parses and credits v7 (case-152 to case-160).
    Wallet1,
    /// PQ keys and addresses.
    Wallet2,
    /// PQ receive, scan, window, restore, reorg.
    Wallet3,
    /// PQ send and the builder entry point.
    Wallet4,
    /// PQ balances and listings in wallet RPCs.
    Wallet5,
}

/// Every package, in stack order.
pub const ALL: [Package; 17] = [
    Package::Declare1,
    Package::Codec1,
    Package::Rules1,
    Package::Coins1,
    Package::Digests1,
    Package::Scripts1,
    Package::Coinbase1,
    Package::Pools1,
    Package::Mempool1,
    Package::Link1,
    Package::Rpc1,
    Package::Testnet1,
    Package::Wallet1,
    Package::Wallet2,
    Package::Wallet3,
    Package::Wallet4,
    Package::Wallet5,
];

impl Package {
    /// The lane name, as `impl-plan.md` and the board write it.
    pub fn name(self) -> &'static str {
        match self {
            Self::Declare1 => "declare-1",
            Self::Codec1 => "codec-1",
            Self::Rules1 => "rules-1",
            Self::Coins1 => "coins-1",
            Self::Digests1 => "digests-1",
            Self::Scripts1 => "scripts-1",
            Self::Coinbase1 => "coinbase-1",
            Self::Pools1 => "pools-1",
            Self::Mempool1 => "mempool-1",
            Self::Link1 => "link-1",
            Self::Rpc1 => "rpc-1",
            Self::Testnet1 => "testnet-1",
            Self::Wallet1 => "im-wallet-1",
            Self::Wallet2 => "im-wallet-2",
            Self::Wallet3 => "im-wallet-3",
            Self::Wallet4 => "im-wallet-4",
            Self::Wallet5 => "im-wallet-5",
        }
    }

    /// The packages this one stacks on (`impl-plan.md` lane table, "Base" column).
    fn base(self) -> &'static [Package] {
        use Package::*;
        match self {
            Declare1 | Wallet2 => &[],
            Codec1 => &[Declare1],
            Rules1 | Coins1 | Link1 | Wallet1 => &[Codec1],
            Digests1 | Coinbase1 => &[Coins1],
            Scripts1 => &[Digests1],
            Mempool1 => &[Scripts1],
            Pools1 => &[Coinbase1],
            Rpc1 => &[Pools1],
            Wallet3 => &[Wallet2, Coins1],
            Wallet4 | Wallet5 => &[Wallet3],
            Testnet1 => &[Rules1, Mempool1, Link1, Rpc1, Wallet1, Wallet4, Wallet5],
        }
    }

    /// This package and every package below it in the stack.
    pub fn closure(self) -> BTreeSet<Package> {
        let mut out = BTreeSet::new();
        let mut todo = vec![self];
        while let Some(package) = todo.pop() {
            if out.insert(package) {
                todo.extend(package.base());
            }
        }
        out
    }
}

impl fmt::Display for Package {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for Package {
    type Err = anyhow::Error;

    fn from_str(text: &str) -> Result<Self> {
        let text = text.trim();
        let wanted = text.strip_prefix("nu8/").unwrap_or(text);
        ALL.into_iter()
            .find(|package| {
                package.name() == wanted || package.name().strip_prefix("im-") == Some(wanted)
            })
            .ok_or_else(|| anyhow::anyhow!("unknown package {text:?}"))
    }
}

/// The packages a zcashd-compat build holds.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Packages(BTreeSet<Package>);

impl Packages {
    /// Every package: the campaign gate's build.
    pub fn all() -> Self {
        Self(ALL.into_iter().collect())
    }

    /// Whether the build holds `package` and everything it stacks on.
    pub fn has(&self, package: Package) -> bool {
        package.closure().is_subset(&self.0)
    }

    /// The packages of `needs` (and their stacks) that the build lacks, in stack order.
    pub fn missing(&self, needs: &[Package]) -> Vec<Package> {
        let mut wanted = BTreeSet::new();
        for package in needs {
            wanted.extend(package.closure());
        }
        wanted.difference(&self.0).copied().collect()
    }
}

impl FromStr for Packages {
    type Err = anyhow::Error;

    /// `all`, `none`, or a comma-separated list of lane names.
    fn from_str(text: &str) -> Result<Self> {
        match text.trim() {
            "all" => return Ok(Self::all()),
            "" | "none" => return Ok(Self::default()),
            _ => {}
        }
        let mut set = BTreeSet::new();
        for part in text.split(',') {
            set.insert(part.parse()?);
        }
        if set.contains(&Package::Testnet1) && set.len() != ALL.len() {
            bail!("testnet-1 stacks on every package; pass `all` instead");
        }
        Ok(Self(set))
    }
}

/// Renders a list of packages for a skip message.
pub fn names(packages: &[Package]) -> String {
    packages
        .iter()
        .map(|package| package.name())
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_lane_and_branch_names() {
        let packages: Packages = "declare-1,nu8/codec-1,wallet-2".parse().unwrap();
        assert!(packages.has(Package::Codec1));
        assert!(packages.has(Package::Wallet2));
        assert!(!packages.has(Package::Coins1));
        assert!("bogus-1".parse::<Packages>().is_err());
    }

    #[test]
    fn missing_lists_the_stack_below_a_need() {
        let packages: Packages = "declare-1,codec-1".parse().unwrap();
        assert_eq!(
            packages.missing(&[Package::Scripts1]),
            vec![Package::Coins1, Package::Digests1, Package::Scripts1]
        );
        assert!(Packages::all().missing(&ALL).is_empty());
        assert_eq!(
            Packages::default().missing(&[Package::Codec1]),
            vec![Package::Declare1, Package::Codec1]
        );
    }

    #[test]
    fn a_package_without_its_base_does_not_count() {
        let packages: Packages = "codec-1".parse().unwrap();
        assert!(!packages.has(Package::Codec1));
    }
}
