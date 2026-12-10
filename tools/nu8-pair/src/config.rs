//! The pair's network upgrade schedule and the configuration of both nodes.
//!
//! Ported from Zakura's `crates/zakurad/tests/common/zcashd_compat/config.rs` (`main`
//! `b613f680f9`, profile `Nu7At`), extended with NU8. zakurad runs Regtest on the legacy
//! P2P stack with ephemeral state, and supervises zcashd-compat itself (managed mode), so
//! zakurad's supervisor adds `-regtest`, `-regtestacceptunvalidatedpow`, exactly one
//! `-connect` to zakurad, and `-listen=0` (`supervisor.rs` `command_args`). Both nodes stay
//! on Regtest because zcashd-compat accepts `-nuparams` only there (`src/init.cpp:444`;
//! `refresh.md` R-2).

use std::{fmt::Write as _, net::SocketAddr, path::Path};

/// The NSM value balance before NU7, configured on both sides so neither derives it
/// (Zakura `NU7_TEST_INITIAL_NSM_VALUE_BALANCE`).
pub const INITIAL_NSM_VALUE_BALANCE: i64 = 1_000_000_000;

/// The address of the zero-value one-time lockbox disbursement that both sides expect in
/// the NU6.1 activation block (Zakura `NU6_1_LOCKBOX_MARKER_ADDRESS`).
pub const NU6_1_LOCKBOX_MARKER_ADDRESS: &str = "t2RnBRiqrN1nW4ecZs1Fj3WWjNdnSs4kiX8";

/// The Regtest P2SH address of the one-byte redeem script `OP_TRUE` (HASH160
/// `da1745e9…5a4b`, pqnet-smoke `OP_TRUE_SCRIPT_HASH`). zakurad mines every coinbase to it,
/// so pqnet-smoke and `nu8x-gen` can spend coinbase outputs without keys.
pub const OP_TRUE_ADDRESS: &str = "t2SRyAR26tXTnZHfpa3jPqeyYmxCbAZxUnh";

/// Zakura's deterministic Regtest miner key (secp256k1 secret key 1, compressed), whose
/// coinbases a script can import into zcashd-compat's wallet (Zakura `MINER_T_ADDR`).
pub const MINER_T_ADDR: &str = "tmLPctKo9j49rtCSKpwEBpLBeykiTGomGQs";
/// The WIF of [`MINER_T_ADDR`] (Zakura `MINER_PRIV_WIF`).
pub const MINER_PRIV_WIF: &str = "cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87JcbXMTcA";

/// RPC credentials zcashd-compat gets on its command line.
pub const ZCASHD_RPC_USER: &str = "nu8pair";
/// See [`ZCASHD_RPC_USER`].
pub const ZCASHD_RPC_PASS: &str = "nu8pair_pass";

/// The pair's default NU8 height. Coinbases below `H - 100` are mature at `H - 1`, so a
/// script can fund 49 cases as soon as NU8 is active at the next block.
pub const DEFAULT_NU8_HEIGHT: u32 = 150;

/// zakurad's default Regtest unified miner address (`zakura-rpc` `MINER_ADDRESS`), whose
/// shielded receiver makes zakurad pay the miner through Ironwood from NU7 (case-116).
pub const UNIFIED_MINER_ADDRESS: &str = "uregtest1efxggx6lduhm2fx5lnrhxv7h7kpztlpa3ahf3n4w0q0zj5epj4av9xjq6ljsja3xk8z7rzd067kc7mgpy9448rdfzpfjz5gq389zdmpgnk6rp4ykk0xk6cmqw6zqcrnmsuaxv3yzsvcwsd4gagtalh0uzrdvy03nhmltjz2eu0232qlcs0zvxuqyut73yucd9gy5jaudnyt7yqhgpqv";

/// A Regtest network upgrade, with its zcashd `-nuparams` branch ID and its zakurad
/// `activation_heights` key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Upgrade {
    /// The record name (`nu8x-repro-v1` `upgrades`).
    pub name: &'static str,
    /// The zakurad `activation_heights` key.
    pub zakura_key: &'static str,
    /// The consensus branch ID, as `-nuparams` and `getblockchaininfo` write it.
    pub branch_id: &'static str,
}

/// Every upgrade from Overwinter to NU8, in activation order.
pub const UPGRADES: [Upgrade; 12] = [
    Upgrade {
        name: "overwinter",
        zakura_key: "Overwinter",
        branch_id: "5ba81b19",
    },
    Upgrade {
        name: "sapling",
        zakura_key: "Sapling",
        branch_id: "76b809bb",
    },
    Upgrade {
        name: "blossom",
        zakura_key: "Blossom",
        branch_id: "2bb40e60",
    },
    Upgrade {
        name: "heartwood",
        zakura_key: "Heartwood",
        branch_id: "f5b9230b",
    },
    Upgrade {
        name: "canopy",
        zakura_key: "Canopy",
        branch_id: "e9ff75a6",
    },
    Upgrade {
        name: "nu5",
        zakura_key: "NU5",
        branch_id: "c2d6d0b4",
    },
    Upgrade {
        name: "nu6",
        zakura_key: "NU6",
        branch_id: "c8e71055",
    },
    Upgrade {
        name: "nu6_1",
        zakura_key: "NU6.1",
        branch_id: "4dec4df0",
    },
    Upgrade {
        name: "nu6_2",
        zakura_key: "NU6.2",
        branch_id: "5437f330",
    },
    Upgrade {
        name: "nu6_3",
        zakura_key: "NU6.3",
        branch_id: "37a5165b",
    },
    Upgrade {
        name: "nu7",
        zakura_key: "NU7",
        branch_id: "77190ad9",
    },
    Upgrade {
        name: "nu8",
        zakura_key: "NU8",
        branch_id: "42e13092",
    },
];

/// The NU8 consensus branch ID.
pub const NU8_BRANCH_ID: &str = "42e13092";
/// The NU7 consensus branch ID.
pub const NU7_BRANCH_ID: &str = "77190ad9";

/// The configuration axis of the walk and of case-145 and case-182.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Axis {
    /// Every upgrade through NU7 at height 1 and NU8 at H, as `nu8x-gen` signs for.
    Standard,
    /// NU7 and NU8 at the same height H (case-182 (a)).
    EqualHeights,
    /// NU6.1 to NU8 at the same height H, so the ZIP 271 disbursement lands at NU8
    /// (case-111).
    Nu6_1AtNu8,
    /// No NU8: the pre-NU8 control that any zcashd-compat build runs.
    WithoutNu8,
}

impl Axis {
    /// Every axis the walk picks from.
    pub const WALK: [Axis; 3] = [Axis::Standard, Axis::EqualHeights, Axis::Nu6_1AtNu8];

    /// The CLI and record name.
    pub fn name(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::EqualHeights => "equal-heights",
            Self::Nu6_1AtNu8 => "nu6.1-at-nu8",
            Self::WithoutNu8 => "without-nu8",
        }
    }

    /// Parses [`Axis::name`].
    pub fn parse(text: &str) -> Option<Self> {
        [
            Self::Standard,
            Self::EqualHeights,
            Self::Nu6_1AtNu8,
            Self::WithoutNu8,
        ]
        .into_iter()
        .find(|axis| axis.name() == text)
    }
}

/// The upgrade schedule both nodes run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Profile {
    /// The configuration axis.
    pub axis: Axis,
    /// NU8's height H. [`Axis::WithoutNu8`] keeps it only as the walk's horizon.
    pub nu8_height: u32,
    /// zakurad's `[mining] miner_address`.
    pub miner: &'static str,
}

impl Profile {
    /// The standard schedule with NU8 at `nu8_height`.
    pub fn standard(nu8_height: u32) -> Self {
        Self {
            axis: Axis::Standard,
            nu8_height,
            miner: OP_TRUE_ADDRESS,
        }
    }

    /// The same schedule on another axis.
    pub fn with_axis(self, axis: Axis) -> Self {
        Self { axis, ..self }
    }

    /// Whether NU8 is configured.
    pub fn has_nu8(&self) -> bool {
        self.axis != Axis::WithoutNu8
    }

    /// Each configured upgrade with its activation height.
    pub fn heights(&self) -> Vec<(Upgrade, u32)> {
        let h = self.nu8_height;
        UPGRADES
            .iter()
            .filter_map(|upgrade| {
                let height = match (self.axis, upgrade.name) {
                    (Axis::WithoutNu8, "nu8") => return None,
                    (_, "nu8") => h,
                    (Axis::EqualHeights, "nu7") => h,
                    (Axis::Nu6_1AtNu8, "nu6_1" | "nu6_2" | "nu6_3" | "nu7") => h,
                    _ => 1,
                };
                Some((*upgrade, height))
            })
            .collect()
    }

    /// The height an upgrade activates at, if configured.
    #[cfg(test)]
    pub fn height_of(&self, name: &str) -> Option<u32> {
        self.heights()
            .into_iter()
            .find(|(upgrade, _)| upgrade.name == name)
            .map(|(_, height)| height)
    }

    /// The branch ID that is active at `height`.
    #[cfg(test)]
    pub fn branch_at(&self, height: u32) -> &'static str {
        self.heights()
            .into_iter()
            .rfind(|(_, at)| *at <= height)
            .map_or("00000000", |(upgrade, _)| upgrade.branch_id)
    }

    /// zcashd-compat's network arguments: one `-nuparams` per configured upgrade, the
    /// NU6.1 marker disbursement and the NSM seed. The supervisor adds `-regtest`,
    /// `-regtestacceptunvalidatedpow`, `-connect` and `-listen=0`.
    pub fn zcashd_network_args(&self) -> Vec<String> {
        let mut args: Vec<String> = self
            .heights()
            .into_iter()
            .map(|(upgrade, height)| format!("-nuparams={}:{height}", upgrade.branch_id))
            .collect();
        args.push(format!(
            "-onetimelockboxdisbursement=0:{}:0:{NU6_1_LOCKBOX_MARKER_ADDRESS}",
            UPGRADES[7].branch_id
        ));
        args.push(format!(
            "-regtestnsminitialbalance={INITIAL_NSM_VALUE_BALANCE}"
        ));
        args
    }
}

/// Addresses and paths of one pair.
#[derive(Clone, Debug)]
pub struct Layout {
    /// zakurad's P2P listener, which the sidecar `-connect`s to.
    pub zakura_p2p: SocketAddr,
    /// zakurad's RPC.
    pub zakura_rpc: SocketAddr,
    /// zcashd-compat's RPC.
    pub zcashd_rpc: SocketAddr,
}

/// zakurad's TOML configuration for `profile`.
pub fn zakurad_toml(
    profile: &Profile,
    layout: &Layout,
    dir: &Path,
    zcashd_path: &Path,
    zcashd_extra: &[String],
) -> String {
    let mut out = String::new();
    let heights = profile
        .heights()
        .into_iter()
        .map(|(upgrade, height)| format!("{:?} = {height}", upgrade.zakura_key))
        .collect::<Vec<_>>()
        .join(", ");
    let mut extra = vec![
        format!("-rpcport={}", layout.zcashd_rpc.port()),
        format!("-rpcuser={ZCASHD_RPC_USER}"),
        format!("-rpcpassword={ZCASHD_RPC_PASS}"),
        "-rpcallowip=127.0.0.1".to_string(),
        // The wallet scripts use `getnewaddress`, which is deny-by-default deprecated.
        "-allowdeprecated=getnewaddress".to_string(),
        // Regtest blocks inherit old median-time-past timestamps; without this zcashd-compat
        // stays in initial block download and disables its wallet RPCs.
        "-maxtipage=3153600000".to_string(),
        // The pair reads any transaction (`getrawtransaction`) and calls `getaddressutxos`
        // and friends on both sides (case-171). `-insightexplorer` requires `-txindex`.
        "-txindex=1".to_string(),
        "-experimentalfeatures".to_string(),
        "-insightexplorer".to_string(),
    ];
    extra.extend(profile.zcashd_network_args());
    extra.extend(zcashd_extra.iter().cloned());
    let extra = extra
        .iter()
        .map(|arg| format!("{arg:?}"))
        .collect::<Vec<_>>()
        .join(", ");
    let _ = write!(
        out,
        r#"# Written by nu8-pair. Profile: {axis}, NU8 at {h}.
[network]
network = "Regtest"
listen_addr = "{p2p}"
p2p_stack = "legacy"
initial_mainnet_peers = []
initial_testnet_peers = []
crawl_new_peer_interval = "30s"
cache_dir = false

[network.testnet_parameters]
activation_heights = {{ {heights} }}
lockbox_disbursements = [{{ address = "{marker}", amount = 0 }}]
initial_nsm_value_balance = {nsm}

[state]
ephemeral = true
cache_dir = "{state}"

[rpc]
listen_addr = "{rpc}"
enable_cookie_auth = false
parallel_cpu_threads = 1

[mining]
miner_address = "{miner}"

[mempool]
debug_enable_at_height = 0

[zcashd_compat]
enabled = true
manage_zcashd = true
zcashd_source = "path"
zcashd_path = "{zcashd}"
zcashd_datadir = "{datadir}"
startup_delay = "0s"
restart_backoff = "1s"
zcashd_extra_args = [{extra}]
"#,
        axis = profile.axis.name(),
        h = profile.nu8_height,
        p2p = layout.zakura_p2p,
        marker = NU6_1_LOCKBOX_MARKER_ADDRESS,
        nsm = INITIAL_NSM_VALUE_BALANCE,
        state = dir.join("zakura-state").display(),
        rpc = layout.zakura_rpc,
        miner = profile.miner,
        zcashd = zcashd_path.display(),
        datadir = dir.join("zcashd-datadir").display(),
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standard_profile_matches_nu8x_gen() {
        let profile = Profile::standard(300);
        let heights = profile.heights();
        assert_eq!(heights.len(), 12);
        assert!(heights[..11].iter().all(|(_, height)| *height == 1));
        assert_eq!(heights[11], (UPGRADES[11], 300));
        assert_eq!(profile.branch_at(299), NU7_BRANCH_ID);
        assert_eq!(profile.branch_at(300), NU8_BRANCH_ID);
        assert_eq!(profile.branch_at(0), "00000000");
    }

    #[test]
    fn zcashd_args_name_every_upgrade_including_nu8() {
        let args = Profile::standard(300).zcashd_network_args();
        assert!(args.contains(&"-nuparams=42e13092:300".to_string()));
        assert!(args.contains(&"-nuparams=77190ad9:1".to_string()));
        assert_eq!(
            args.iter()
                .filter(|arg| arg.starts_with("-nuparams="))
                .count(),
            12
        );
        let without = Profile::standard(300).with_axis(Axis::WithoutNu8);
        assert!(!without
            .zcashd_network_args()
            .iter()
            .any(|arg| arg.contains("42e13092")));
    }

    #[test]
    fn axes_move_the_right_upgrades() {
        let equal = Profile::standard(20).with_axis(Axis::EqualHeights);
        assert_eq!(equal.height_of("nu7"), Some(20));
        assert_eq!(equal.height_of("nu6_3"), Some(1));
        let nu6_1 = Profile::standard(20).with_axis(Axis::Nu6_1AtNu8);
        for name in ["nu6_1", "nu6_2", "nu6_3", "nu7", "nu8"] {
            assert_eq!(nu6_1.height_of(name), Some(20), "{name}");
        }
        assert_eq!(nu6_1.height_of("nu6"), Some(1));
        assert_eq!(nu6_1.branch_at(19), "c8e71055");
    }

    #[test]
    fn zakurad_toml_names_the_sidecar_and_heights() {
        let layout = Layout {
            zakura_p2p: "127.0.0.1:1".parse().unwrap(),
            zakura_rpc: "127.0.0.1:2".parse().unwrap(),
            zcashd_rpc: "127.0.0.1:3".parse().unwrap(),
        };
        let toml = zakurad_toml(
            &Profile::standard(150),
            &layout,
            Path::new("/d"),
            Path::new("/bin/zcashd"),
            &[],
        );
        assert!(toml.contains(r#""NU8" = 150"#));
        // zakurad's `activation_heights` keys are case-sensitive.
        assert!(toml.contains(
            r#""Overwinter" = 1, "Sapling" = 1, "Blossom" = 1, "Heartwood" = 1, "Canopy" = 1"#
        ));
        assert!(toml.contains(r#"p2p_stack = "legacy""#));
        assert!(toml.contains("ephemeral = true"));
        assert!(toml.contains(r#""-nuparams=42e13092:150""#));
        assert!(toml.contains(r#""-rpcport=3""#));
        assert!(toml.contains(OP_TRUE_ADDRESS));
    }
}
