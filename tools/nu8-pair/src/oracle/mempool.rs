//! Mempool oracle `M`: the `getrawmempool` sets agree after every relay step. Under D-14
//! option 1 any difference is a finding.

use std::{
    collections::BTreeSet,
    thread::sleep,
    time::{Duration, Instant},
};

use anyhow::Result;
use serde_json::{json, Value};

use super::Report;
use crate::rpc::Client;

/// How long relay gets to settle before the sets are compared.
pub const RELAY_TIMEOUT: Duration = Duration::from_secs(30);

/// The txids of a `getrawmempool` result.
pub fn txids(mempool: &Value) -> BTreeSet<String> {
    mempool
        .as_array()
        .map(|txids| {
            txids
                .iter()
                .filter_map(|txid| txid.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

/// Compares two `getrawmempool` results. The diff lists the txids only one node holds.
pub fn compare(zakura: &Value, zcashd: &Value) -> Report {
    let (z, c) = (txids(zakura), txids(zcashd));
    let mut report = Report::default();
    let only_zakura: Vec<&String> = z.difference(&c).collect();
    let only_zcashd: Vec<&String> = c.difference(&z).collect();
    report.compare(
        "M",
        "getrawmempool",
        &json!(only_zakura),
        &json!(only_zcashd),
    );
    report
}

/// Polls both mempools until they agree or `timeout` passes, and returns the last
/// comparison.
pub fn settle(zakura: &Client, zcashd: &Client, timeout: Duration) -> Result<Report> {
    let deadline = Instant::now() + timeout;
    loop {
        let report = compare(
            &zakura.call("getrawmempool", json!([]))?,
            &zcashd.call("getrawmempool", json!([]))?,
        );
        if report.agrees() || Instant::now() > deadline {
            return Ok(report);
        }
        sleep(Duration::from_millis(500));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn equal_sets_in_any_order_agree() {
        assert!(compare(&json!(["b", "a"]), &json!(["a", "b"])).agrees());
        assert!(compare(&json!([]), &json!([])).agrees());
    }

    #[test]
    fn the_diff_names_each_side_s_extra_txids() {
        let report = compare(&json!(["a", "b"]), &json!(["b", "c"]));
        assert_eq!(report.diffs.len(), 1);
        assert_eq!(report.diffs[0].zakura, json!(["a"]));
        assert_eq!(report.diffs[0].zcashd, json!(["c"]));
    }
}
