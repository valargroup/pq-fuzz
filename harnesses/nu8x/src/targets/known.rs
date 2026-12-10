//! Divergences that are understood and owned, so that seed replays and fuzz runs report
//! them without stopping. Each names the package or lane that removes it, or why it stays.
//! A divergence matches when it comes from `target` and `matches` accepts its text.
//! Decoder differences live in `nu8x_tx_parse` itself, which then still compares the
//! other two parties.

use crate::party::Outcome;

/// One known divergence.
pub struct Known {
    /// The target that reports it.
    pub target: &'static str,
    /// Whether a divergence line is this one.
    pub matches: fn(&str) -> bool,
    /// Who removes it, or why it stays.
    pub owner: &'static str,
}

/// Every known divergence.
pub const KNOWN: [Known; 3] = [
    Known {
        target: "nu8x_policy",
        matches: marginal_fee_only,
        owner: "mempool-1 (case-89): ZIP 317 marginal fee, Zakura 400 against zcashd-compat 1,000 per action",
    },
    Known {
        target: "nu8x_bridge_abort",
        matches: |line| line.contains("never aborts: FATAL: Rust panic in mmr::"),
        owner: "fz-cabi: the MMR entry points 0 to 2 take the branch ID and tree state from the \
                fuzz bytes, and the bridge unwraps them (history.rs:59 and :97; zcash_history \
                tree.rs:87 on empty peaks); zcashd-compat's node passes only its own valid state",
    },
    Known {
        target: "nu8x_bridge_abort",
        matches: |line| line.contains("never aborts: FATAL: Rust panic in sapling::")
            && line.contains("Parameters not loaded"),
        owner: "fz-cabi: nu8diff_init loads no Sapling parameters, so bridge entry 9 \
                (sapling::BatchValidator::validate) aborts; zcashd-compat's node loads them \
                at startup",
    },
];

/// Whether `line` is a conventional fee divergence that only the marginal fee explains:
/// Zakura's fee is 400/1,000 of zcashd-compat's. `nu8x_policy` compares the action counts
/// apart.
fn marginal_fee_only(line: &str) -> bool {
    let fee = |party: &str| -> Option<i64> {
        let rest = line.split(&format!("{party} = ")).nth(1)?;
        rest.split(';')
            .next()?
            .trim()
            .trim_matches('"')
            .parse()
            .ok()
    };
    match (
        line.strip_prefix("conventional fee: "),
        fee("zakura"),
        fee("zcashd"),
    ) {
        (Some(_), Some(zakura), Some(zcashd)) => zakura * 1_000 == zcashd * 400,
        _ => false,
    }
}

/// The known divergence that explains `divergence` in `target`.
pub fn known(target: &str, divergence: &str) -> Option<&'static Known> {
    KNOWN
        .iter()
        .find(|k| k.target == target && (k.matches)(divergence))
}

/// The known divergence of any target that explains `divergence`.
pub fn known_any(divergence: &str) -> Option<&'static Known> {
    KNOWN.iter().find(|k| (k.matches)(divergence))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_marginal_fee_ratio_is_known() {
        let line = |z: i64, d: i64| format!("conventional fee: zakura = \"{z}\"; zcashd = \"{d}\"");
        assert!(known("nu8x_policy", &line(800, 2_000)).is_some());
        assert!(known("nu8x_policy", &line(1_200, 2_000)).is_none());
        assert!(known("nu8x_policy", "dust outputs: zakura = \"1\"; zcashd = \"0\"").is_none());
    }
}
