//! The twelve tier 2 targets (`fuzz-plan.md` A.4). Each target is a function from fuzz
//! bytes to an [`Outcome`]; the libFuzzer binaries in `fuzz_targets/` wrap them, and the
//! seed tests and `nu8x_replay` call them directly.
//!
//! | Target | Parties | Oracle |
//! | --- | --- | --- |
//! | [`tx_parse`] | Zakura, Common, zcashd-compat decoders | V, I; case-183 cross-codec with the three known differences |
//! | [`tx_rules`] | Zakura quick checks, Common ZIP 248 local rules, zcashd-compat `CheckTransaction` + `ContextualCheckTransaction` | V |
//! | [`tx_inputs`] | Zakura `transaction::Verifier`, Common PQ inputs, zcashd-compat full input check | V, F (fee) |
//! | [`pq_script`] | as `tx_inputs`, block and mempool flags, Regtest and Testnet | V |
//! | [`legacy_script`] | as `tx_inputs`, v5, v6 and v7 legacy spends | V |
//! | [`sighash`] | signatures over Zakura's digests, verified by every party | V (implies D) |
//! | [`sigops`] | `zakura-script` counts, Common legacy count, zcashd-compat `nu8diff_sigops` | F |
//! | [`coins`] | Zakura's outpoints of applied transactions, zcashd-compat's flushed coin database | S |
//! | [`coinbase`] | Zakura coinbase rules + `miner_fees_are_valid`, zcashd-compat `nu8diff_check_coinbase` | V |
//! | [`policy`] | Zakura `standardness` and ZIP 317, zcashd-compat `nu8diff_policy` | V, F |
//! | [`bridge_abort`] | zcashd-compat's bridge entry points | A |
//! | [`wallet_build`] | zcashd-compat's wallet builder, then Zakura's verifier | W, A |

mod abort;
pub mod coins;
pub mod known;
mod parse;
mod policy;
mod rules;
mod spend;
pub mod zt;

pub use abort::{bridge_abort, wallet_build};
pub use coins::coins;
pub use parse::{compare_parse, structured_v7, tx_parse};
pub use policy::{coinbase, policy, sigops};
pub use rules::tx_rules;
pub use spend::{
    b1, bitflip_sweep, legacy_script, pq_script, pq_script_threshold_input, sighash, tx_inputs,
    BITFLIP_BITS,
};

use crate::party::Outcome;

/// The number of Rust bridge entry points `nu8diff_bridge_call` reaches
/// (`NU8DIFF_BRIDGE_COUNT`).
pub const BRIDGE_ENTRIES: u8 = 25;

/// A target function.
pub type Target = fn(&[u8]) -> Outcome;

/// Every target by name, in `fuzz-plan.md` A.4 order.
pub const TARGETS: &[(&str, Target)] = &[
    ("nu8x_tx_parse", tx_parse),
    ("nu8x_tx_rules", tx_rules),
    ("nu8x_tx_inputs", tx_inputs),
    ("nu8x_pq_script", pq_script),
    ("nu8x_legacy_script", legacy_script),
    ("nu8x_sighash", sighash),
    ("nu8x_sigops", sigops),
    ("nu8x_coins", coins),
    ("nu8x_coinbase", coinbase),
    ("nu8x_policy", policy),
    ("nu8x_bridge_abort", bridge_abort),
    ("nu8x_wallet_build", wallet_build),
];

/// The target named `name`.
pub fn find(name: &str) -> Option<Target> {
    TARGETS
        .iter()
        .find(|(target, _)| *target == name)
        .map(|(_, target)| *target)
}

/// Reads structure from fuzz bytes. Past the end every read returns zero, so every byte
/// string decodes.
pub struct Reader<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    /// A reader over `data`.
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, at: 0 }
    }

    /// The next byte.
    pub fn u8(&mut self) -> u8 {
        let byte = self.data.get(self.at).copied().unwrap_or(0);
        self.at += 1;
        byte
    }

    /// The next two bytes, little-endian.
    pub fn u16(&mut self) -> u16 {
        u16::from_le_bytes([self.u8(), self.u8()])
    }

    /// The next four bytes, little-endian.
    pub fn u32(&mut self) -> u32 {
        u32::from_le_bytes([self.u8(), self.u8(), self.u8(), self.u8()])
    }

    /// A value below `bound`.
    pub fn below(&mut self, bound: u32) -> u32 {
        if bound == 0 {
            0
        } else {
            self.u32() % bound
        }
    }

    /// A small value below `bound`, from one byte.
    pub fn small(&mut self, bound: u8) -> u8 {
        if bound == 0 {
            0
        } else {
            self.u8() % bound
        }
    }

    /// A coin flip.
    pub fn bool(&mut self) -> bool {
        self.u8() & 1 == 1
    }

    /// The next `n` bytes, or fewer at the end.
    pub fn take(&mut self, n: usize) -> &'a [u8] {
        let start = self.at.min(self.data.len());
        let end = self.at.saturating_add(n).min(self.data.len());
        self.at = self.at.saturating_add(n);
        &self.data[start..end]
    }

    /// The bytes not yet read.
    pub fn rest(&mut self) -> &'a [u8] {
        let start = self.at.min(self.data.len());
        self.at = self.data.len();
        &self.data[start..]
    }
}
