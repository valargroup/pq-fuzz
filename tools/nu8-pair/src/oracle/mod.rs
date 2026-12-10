//! The tier 3 oracles (`fuzz-plan.md` A.4, tier 3; A.5 oracle codes).
//!
//! Every comparator is a pure function over the two nodes' RPC results, so its unit tests
//! run on recorded outputs. A field that only a later zcashd-compat package adds is
//! compared only when the build holds that package; otherwise it is listed as skipped.

pub mod link;
pub mod mempool;
pub mod rpcmap;
pub mod state;
pub mod utxo;
pub mod verdict;

use std::{collections::BTreeSet, fmt};

use serde::Serialize;
use serde_json::Value;

/// One field on which the two nodes disagree.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Diff {
    /// The oracle code: `S`, `M`, `L`, `RPC`, `V` or `W`.
    pub oracle: &'static str,
    /// The field, as a dotted path.
    pub field: String,
    /// zakurad's value.
    pub zakura: Value,
    /// zcashd-compat's value.
    pub zcashd: Value,
}

impl fmt::Display for Diff {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {}: zakura {} vs zcashd {}",
            self.oracle, self.field, self.zakura, self.zcashd
        )
    }
}

/// What one comparison found.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Report {
    /// The disagreements, in field order.
    pub diffs: Vec<Diff>,
    /// Fields not compared because the build lacks the package that adds them, as
    /// `field (package)`.
    pub skipped: BTreeSet<String>,
}

impl Report {
    /// Whether the nodes agree.
    pub fn agrees(&self) -> bool {
        self.diffs.is_empty()
    }

    /// Adds a diff when `zakura != zcashd`.
    pub fn compare(
        &mut self,
        oracle: &'static str,
        field: impl Into<String>,
        zakura: &Value,
        zcashd: &Value,
    ) {
        if zakura != zcashd {
            self.diffs.push(Diff {
                oracle,
                field: field.into(),
                zakura: zakura.clone(),
                zcashd: zcashd.clone(),
            });
        }
    }

    /// Adds `other`'s findings.
    pub fn extend(&mut self, other: Report) {
        self.diffs.extend(other.diffs);
        self.skipped.extend(other.skipped);
    }

    /// The first differing field, which the campaign watcher deduplicates by.
    pub fn first(&self) -> Option<&Diff> {
        self.diffs.first()
    }
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for diff in &self.diffs {
            writeln!(f, "  {diff}")?;
        }
        Ok(())
    }
}

/// An RPC amount in ZEC as zatoshis. RPC amounts have at most eight decimals, so rounding
/// recovers the exact value.
pub fn zatoshis(value: &Value) -> Option<i64> {
    #[allow(clippy::cast_possible_truncation)]
    value
        .as_f64()
        .map(|zec| (zec * 100_000_000.0).round() as i64)
}

/// Reads a dotted path such as `consensus.chaintip` from `value`.
pub fn at<'a>(value: &'a Value, path: &str) -> &'a Value {
    path.split('.')
        .filter(|part| !part.is_empty())
        .fold(value, |value, part| &value[part])
}
