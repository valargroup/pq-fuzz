//! The devnet's consensus rules, and the commits this build must share with its node.
//!
//! The devnet is a private fork of Testnet that activates NU9 at a height its
//! status feed reports. A proof is only accepted when the prover and the node
//! were built from the same Common commit, so the build's pins are checked
//! against the feed before any valid transaction is sent.
use zcash_protocol::consensus::{
    BlockHeight, NetworkType, NetworkUpgrade, Parameters, TEST_NETWORK,
};

/// The Common commit in `Cargo.toml`. Move the two together.
pub const COMMON_PIN: &str = "4671176c8498733bbd50e77a23ca71ac9c20bdd5";
/// The wallet-libraries commit in `Cargo.toml`, which is the one the devnet's own wallet
/// build starts from. The status feed is checked against it. It pins the same Common.
pub const WALLET_PIN: &str = "8b9a18ec85c698be7377fe8f30fa85e4076ff6ba";

/// Testnet rules with the devnet's upgrade heights.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Devnet {
    nu8: u32,
    nu9: u32,
}

impl Devnet {
    /// `nu9` is the first NU9 block. `nu8` must be the Testnet height unless the
    /// fork moved it.
    pub fn new(nu8: u32, nu9: u32) -> Option<Self> {
        (nu8 < nu9).then_some(Self { nu8, nu9 })
    }

    /// The first NU9 block.
    pub fn nu9(&self) -> u32 {
        self.nu9
    }

    /// The last block in which the Sapling and Orchard pools could change. Their
    /// trees are frozen from here on, and every withdrawal proves against them.
    pub fn last_open_height(&self) -> u32 {
        self.nu9 - 1
    }
}

impl Parameters for Devnet {
    fn network_type(&self) -> NetworkType {
        NetworkType::Test
    }

    fn activation_height(&self, nu: NetworkUpgrade) -> Option<BlockHeight> {
        match nu {
            NetworkUpgrade::Nu8 => Some(self.nu8.into()),
            NetworkUpgrade::Nu9 => Some(self.nu9.into()),
            other => TEST_NETWORK.activation_height(other),
        }
    }
}

/// Why the build cannot make proofs this node accepts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinDrift {
    pub repository: &'static str,
    pub built_with: &'static str,
    pub deployed: String,
}

impl std::fmt::Display for PinDrift {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} is deployed at {} but this build pins {}",
            self.repository, self.deployed, self.built_with
        )
    }
}

/// Compare the commits the devnet reports with this build's pins.
///
/// The node's Common commit must match exactly. The devnet runs wallet-libraries
/// with local changes on top of a public commit, so either the deployed commit
/// or its base may equal the pin. A repository the feed does not list is not
/// checked.
pub fn pin_drift(common: Option<&str>, wallet: Option<(&str, Option<&str>)>) -> Vec<PinDrift> {
    let mut drift = vec![];
    if let Some(deployed) = common
        && deployed != COMMON_PIN
    {
        drift.push(PinDrift {
            repository: "zakura-core/common",
            built_with: COMMON_PIN,
            deployed: deployed.into(),
        });
    }
    if let Some((commit, base)) = wallet
        && commit != WALLET_PIN
        && base != Some(WALLET_PIN)
    {
        drift.push(PinDrift {
            repository: "zakura-core/wallet-libraries",
            built_with: WALLET_PIN,
            deployed: base.unwrap_or(commit).into(),
        });
    }
    drift
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nu9_activates_at_the_devnet_height_and_older_upgrades_keep_testnet_heights() {
        let devnet = Devnet::new(4_726_000, 4_795_153).unwrap();
        assert_eq!(devnet.network_type(), NetworkType::Test);
        assert!(!devnet.is_nu_active(NetworkUpgrade::Nu9, 4_795_152.into()));
        assert!(devnet.is_nu_active(NetworkUpgrade::Nu9, 4_795_153.into()));
        assert_eq!(devnet.last_open_height(), 4_795_152);
        assert_eq!(
            devnet.activation_height(NetworkUpgrade::Nu6_3),
            Some(4_134_000.into())
        );
        assert!(Devnet::new(10, 10).is_none());
    }

    #[test]
    fn a_node_on_another_common_commit_is_reported_and_a_patched_wallet_base_is_accepted() {
        assert!(pin_drift(Some(COMMON_PIN), Some(("local", Some(WALLET_PIN)))).is_empty());
        assert!(pin_drift(None, None).is_empty());
        let drift = pin_drift(Some("abc"), Some(("local", Some("other"))));
        assert_eq!(drift.len(), 2);
        assert_eq!(drift[0].deployed, "abc");
        assert_eq!(drift[1].deployed, "other");
    }
}
