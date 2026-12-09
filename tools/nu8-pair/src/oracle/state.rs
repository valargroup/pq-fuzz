//! State oracle `S`: the per-block state tuple of tier 3.
//!
//! Best hash and height; the active tip of `getchaintips`; the tip's consensus branch;
//! every value pool of `getblockchaininfo` (transparent, Sprout, Sapling, Orchard,
//! Ironwood, lockbox, FDLDF); chain supply; the NSM balance; and the Sapling, Orchard and
//! Ironwood roots of `z_gettreestate`. The UTXO count and total are in [`super::utxo`]; PQ
//! coin existence is checked by spending each coin in a later step, because `gettxout`
//! returns null for PQ outpoints (case-173).
//!
//! Ported from Zakura's `agreed_chain_state` (`nu7.rs`), which compares height, tip,
//! branch, NSM balance and chain supply, and extended with the rest of the tuple.

use anyhow::Result;
use serde_json::{json, Value};

use super::{at, Report};
use crate::{
    packages::{Package, Packages},
    rpc::Client,
};

/// The value pools whose `getblockchaininfo` entry only a later package adds.
const GATED_POOLS: &[(&str, Package)] = &[("fdldf", Package::Pools1)];

/// The trees `z_gettreestate` reports.
const TREES: &[&str] = &["sapling", "orchard", "ironwood"];

/// Reads the state tuple's RPC results from one node.
pub fn snapshot(client: &Client) -> Result<Value> {
    let info = client.call("getblockchaininfo", json!([]))?;
    let tips = client.call("getchaintips", json!([]))?;
    let height = info["blocks"].as_u64().unwrap_or_default();
    let trees = client.call("z_gettreestate", json!([height.to_string()]))?;
    Ok(json!({"info": info, "tips": tips, "trees": trees}))
}

/// The active tip of a `getchaintips` result, as `[height, hash]`.
fn active_tip(tips: &Value) -> Value {
    tips.as_array()
        .and_then(|tips| tips.iter().find(|tip| tip["status"] == "active"))
        .map_or(Value::Null, |tip| json!([tip["height"], tip["hash"]]))
}

/// A tree's root, or its serialized state when a node omits the root. A pool that is not
/// active at the height has no tree: zakurad prints empty `commitments` and zcashd-compat
/// an all-zero root, and both read as null.
fn tree(trees: &Value, pool: &str) -> Value {
    let commitments = &trees[pool]["commitments"];
    let value = match &commitments["finalRoot"] {
        Value::Null => commitments["finalState"].clone(),
        root => root.clone(),
    };
    match value.as_str() {
        Some(hex) if hex.bytes().all(|byte| byte == b'0') => Value::Null,
        _ => value,
    }
}

/// Each pool's `chainValueZat`, by `id`.
fn pools(info: &Value) -> Vec<(String, Value)> {
    info["valuePools"]
        .as_array()
        .map(|pools| {
            pools
                .iter()
                .map(|pool| {
                    (
                        pool["id"].as_str().unwrap_or_default().to_string(),
                        pool["chainValueZat"].clone(),
                    )
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Compares two snapshots.
pub fn compare(zakura: &Value, zcashd: &Value, packages: &Packages) -> Report {
    let mut report = Report::default();
    let (zi, ci) = (&zakura["info"], &zcashd["info"]);
    for field in [
        "blocks",
        "bestblockhash",
        "consensus.chaintip",
        "consensus.nextblock",
        "chainSupply.chainValueZat",
        "nsmValueBalanceZat",
    ] {
        report.compare("S", field, at(zi, field), at(ci, field));
    }
    report.compare(
        "S",
        "getchaintips.active",
        &active_tip(&zakura["tips"]),
        &active_tip(&zcashd["tips"]),
    );

    let (zpools, cpools) = (pools(zi), pools(ci));
    let mut ids: Vec<&String> = zpools.iter().chain(&cpools).map(|(id, _)| id).collect();
    ids.sort();
    ids.dedup();
    for id in ids {
        if let Some((_, package)) = GATED_POOLS.iter().find(|(gated, _)| gated == id) {
            if !packages.has(*package) {
                report
                    .skipped
                    .insert(format!("valuePools.{id} ({package})"));
                continue;
            }
        }
        let find = |pools: &[(String, Value)]| {
            pools
                .iter()
                .find(|(pool, _)| pool == id)
                .map_or(Value::Null, |(_, value)| value.clone())
        };
        report.compare(
            "S",
            format!("valuePools.{id}"),
            &find(&zpools),
            &find(&cpools),
        );
    }

    for pool in TREES {
        report.compare(
            "S",
            format!("z_gettreestate.{pool}"),
            &tree(&zakura["trees"], pool),
            &tree(&zcashd["trees"], pool),
        );
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A `getblockchaininfo`, `getchaintips` and `z_gettreestate` triple shaped as each node
    /// prints it, with the fields the oracle reads.
    fn recorded(fdldf: Option<i64>, nsm: i64, sapling_root: &str) -> Value {
        let mut pools = vec![
            json!({"id": "transparent", "chainValue": 1.0, "chainValueZat": 100_000_000, "monitored": true}),
            json!({"id": "sprout", "chainValue": 0.0, "chainValueZat": 0, "monitored": true}),
            json!({"id": "sapling", "chainValue": 0.0, "chainValueZat": 0, "monitored": true}),
            json!({"id": "orchard", "chainValue": 0.0, "chainValueZat": 0, "monitored": true}),
            json!({"id": "ironwood", "chainValue": 0.0, "chainValueZat": 0, "monitored": true}),
            json!({"id": "lockbox", "chainValue": 0.5, "chainValueZat": 50_000_000, "monitored": true}),
        ];
        if let Some(fdldf) = fdldf {
            pools.push(json!({"id": "fdldf", "chainValueZat": fdldf, "monitored": true}));
        }
        json!({
            "info": {
                "chain": "regtest", "blocks": 151,
                "bestblockhash": "0a7e", "consensus": {"chaintip": "42e13092", "nextblock": "42e13092"},
                "chainSupply": {"chainValue": 1.5, "chainValueZat": 150_000_000, "monitored": true},
                "valuePools": pools, "nsmValueBalanceZat": nsm,
            },
            "tips": [{"height": 151, "hash": "0a7e", "branchlen": 0, "status": "active"}],
            "trees": {"hash": "0a7e", "height": 151,
                      "sapling": {"commitments": {"finalRoot": sapling_root, "finalState": "00"}},
                      "orchard": {"commitments": {"finalState": "01"}},
                      "ironwood": {"commitments": {"finalRoot": "ae", "finalState": "02"}}},
        })
    }

    #[test]
    fn equal_snapshots_agree() {
        let snapshot = recorded(Some(7), 1_000_000_000, "aa");
        let report = compare(&snapshot, &snapshot, &Packages::all());
        assert!(report.agrees(), "{report}");
        assert!(report.skipped.is_empty());
    }

    #[test]
    fn nsm_and_tree_differences_are_found() {
        let zakura = recorded(Some(7), 1_000_000_000, "aa");
        let zcashd = recorded(Some(7), 1_000_012_001, "bb");
        let report = compare(&zakura, &zcashd, &Packages::all());
        let fields: Vec<&str> = report
            .diffs
            .iter()
            .map(|diff| diff.field.as_str())
            .collect();
        assert_eq!(fields, ["nsmValueBalanceZat", "z_gettreestate.sapling"]);
    }

    #[test]
    fn a_missing_fdldf_pool_counts_only_once_pools_1_landed() {
        let zakura = recorded(Some(0), 1_000_000_000, "aa");
        let zcashd = recorded(None, 1_000_000_000, "aa");
        let before = compare(&zakura, &zcashd, &"declare-1,codec-1".parse().unwrap());
        assert!(before.agrees(), "{before}");
        assert!(before.skipped.contains("valuePools.fdldf (pools-1)"));
        let after = compare(&zakura, &zcashd, &Packages::all());
        assert_eq!(after.diffs.len(), 1);
        assert_eq!(after.diffs[0].field, "valuePools.fdldf");
    }

    #[test]
    fn a_different_active_tip_is_found() {
        let zakura = recorded(Some(0), 1, "aa");
        let mut zcashd = zakura.clone();
        zcashd["tips"] = json!([
            {"height": 151, "hash": "0a7e", "branchlen": 0, "status": "valid-fork"},
            {"height": 150, "hash": "0b00", "branchlen": 0, "status": "active"},
        ]);
        let report = compare(&zakura, &zcashd, &Packages::all());
        assert_eq!(report.diffs[0].field, "getchaintips.active");
    }

    #[test]
    fn inactive_trees_read_as_null_on_both_nodes() {
        // Recorded at height 0 on a Regtest pair (zakurad b613f680f9, zcashd-compat v6.20.0).
        let zakura = json!({"sapling": {"commitments": {}}, "orchard": {"commitments": {}}, "ironwood": {"commitments": {}}});
        let zcashd = json!({
            "sprout": {"commitments": {"finalRoot": "59d2cde5e65c1414c32ba54f0fe4bdb3d67618125286e6a191317917c812c6d7", "finalState": "000000"}},
            "sapling": {"commitments": {"finalRoot": "0000000000000000000000000000000000000000000000000000000000000000"}},
            "orchard": {"commitments": {"finalRoot": "0000000000000000000000000000000000000000000000000000000000000000"}}
        });
        for pool in TREES {
            assert_eq!(tree(&zakura, pool), tree(&zcashd, pool), "{pool}");
        }
        let active =
            json!({"sapling": {"commitments": {"finalRoot": "3e49b5f9", "finalState": "000000"}}});
        assert_eq!(tree(&active, "sapling"), json!("3e49b5f9"));
    }
}
