//! Divergences that are understood and owned, so that seed replays and fuzz runs report
//! them without stopping. Each names the package or lane that removes it, or why it stays.
//! A divergence matches when it contains `contains` and comes from `target`.

use crate::party::Outcome;

/// One known divergence.
pub struct Known {
    /// The target that reports it.
    pub target: &'static str,
    /// A substring of the divergence text.
    pub contains: &'static str,
    /// Who removes it, or why it stays.
    pub owner: &'static str,
}

/// Every known divergence.
pub const KNOWN: [Known; 4] = [
    Known {
        target: "nu8x_policy",
        contains: "conventional fee: zakura = ",
        owner: "mempool-1 (case-89): ZIP 317 marginal fee, Zakura 400 against zcashd-compat 1,000 per action",
    },
    Known {
        target: "nu8x_tx_parse",
        contains: "zakura reject (non-canonical shielded protocol proof size)",
        owner: "stays: Zakura's decoder refuses a proof whose size does not fit the bundle; \
                zcashd-compat and Common decode it and fail it at proof verification",
    },
    Known {
        target: "nu8x_tx_parse",
        contains: "zakura reject (parse error: Negative coinbase height)",
        owner: "stays: Zakura's decoder reads a coinbase's BIP 34 height; zcashd-compat and \
                Common decode the script and check the height in the block",
    },
    Known {
        target: "nu8x_bridge_abort",
        contains: "Rust panic in mmr::",
        owner: "fz-cabi: the MMR entry points 0 to 2 take the branch ID and tree state from the \
                fuzz bytes, and the bridge unwraps them (history.rs:59; zcash_history tree.rs:87 \
                on empty peaks); zcashd-compat's node passes only its own valid state",
    },
];

/// The known divergence that explains `divergence` in `target`.
pub fn known(target: &str, divergence: &str) -> Option<&'static Known> {
    KNOWN
        .iter()
        .find(|k| k.target == target && divergence.contains(k.contains))
}

/// The divergences of `outcome` that no known divergence explains.
pub fn unexplained<'a>(target: &str, outcome: &'a Outcome) -> Vec<&'a str> {
    outcome
        .divergences
        .iter()
        .filter(|d| known(target, d).is_none())
        .map(String::as_str)
        .collect()
}

/// Panics with every unexplained divergence, as a libFuzzer target reports one.
pub fn check(target: &str, outcome: &Outcome) {
    let left = unexplained(target, outcome);
    assert!(
        left.is_empty(),
        "{target}: {} divergence(s), all parties' answers shown; triage decides which side \
         is wrong (campaign.md B.7):\n{}",
        left.len(),
        left.join("\n")
    );
}
