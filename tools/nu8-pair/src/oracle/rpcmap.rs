//! RPC oracle: `getblock`, `getrawtransaction` and `getblockchaininfo` agree through a
//! field map (case-169 to case-171).
//!
//! D-7: RPC changes are additive. An existing zcashd field keeps its shape, so it is
//! compared from the start. A new NU8 field copies Zakura's shape, so it is compared once
//! the package that adds it has landed. Amounts are compared in zatoshis.
//!
//! Fields where stock zakurad and the pre-NU8 zcashd-compat build already differ are left
//! out, since they are not NU8 findings: `getblockchaininfo.chain` (zakurad prints `test`
//! on Regtest) and `getblock.trees.*.size` (zakurad omits an empty tree; the S oracle
//! compares tree roots through `z_gettreestate`).
//!
//! Path syntax: `a.b` descends into objects; `a[].b` visits every array element by index;
//! `a{id}.b` visits array elements keyed by their `id` field; `a.*.b` visits every key of
//! an object.

use std::collections::BTreeMap;

use serde_json::Value;

use super::Report;
use crate::packages::{Package, Packages};

/// One mapped field.
#[derive(Clone, Copy, Debug)]
pub struct Field {
    /// The path, in both nodes' output.
    pub path: &'static str,
    /// The package that adds the field to zcashd-compat, for a new NU8 field.
    pub since: Option<Package>,
}

const fn old(path: &'static str) -> Field {
    Field { path, since: None }
}

const fn new(path: &'static str, package: Package) -> Field {
    Field {
        path,
        since: Some(package),
    }
}

/// `getblockchaininfo`.
pub const BLOCKCHAIN_INFO: &[Field] = &[
    old("blocks"),
    old("bestblockhash"),
    old("consensus.chaintip"),
    old("consensus.nextblock"),
    old("chainSupply.chainValueZat"),
    old("valuePools{transparent}.chainValueZat"),
    old("valuePools{sprout}.chainValueZat"),
    old("valuePools{sapling}.chainValueZat"),
    old("valuePools{orchard}.chainValueZat"),
    old("valuePools{ironwood}.chainValueZat"),
    old("valuePools{lockbox}.chainValueZat"),
    new("valuePools{fdldf}.chainValueZat", Package::Pools1),
    old("nsmValueBalanceZat"),
    old("upgrades.*.activationheight"),
    old("upgrades.*.status"),
];

/// `getblock <hash> 1`.
pub const BLOCK: &[Field] = &[
    old("hash"),
    old("height"),
    old("confirmations"),
    old("version"),
    old("merkleroot"),
    old("finalsaplingroot"),
    old("previousblockhash"),
    old("time"),
    old("nonce"),
    old("solution"),
    old("bits"),
    old("tx[]"),
    old("chainSupply.chainValueZat"),
    old("valuePools{transparent}.valueDeltaZat"),
    old("valuePools{sapling}.valueDeltaZat"),
    old("valuePools{orchard}.valueDeltaZat"),
    old("valuePools{ironwood}.valueDeltaZat"),
    old("valuePools{lockbox}.valueDeltaZat"),
    new("valuePools{fdldf}.valueDeltaZat", Package::Pools1),
];

/// `getrawtransaction <txid> 1`.
pub const TRANSACTION: &[Field] = &[
    old("txid"),
    old("hex"),
    old("version"),
    old("locktime"),
    old("expiryheight"),
    old("blockhash"),
    old("confirmations"),
    old("vin[].txid"),
    old("vin[].vout"),
    old("vin[].sequence"),
    old("vin[].coinbase"),
    old("vin[].scriptSig.hex"),
    old("vout[].n"),
    old("vout[].valueZat"),
    old("vout[].scriptPubKey.hex"),
    old("valueBalanceZat"),
    new("authdigest", Package::Rpc1),
    new("pqvin[].txid", Package::Rpc1),
    new("pqvin[].vout", Package::Rpc1),
    new("pqvin[].sequence", Package::Rpc1),
    new("pqvin[].scriptSig.hex", Package::Rpc1),
    new("pqvout[].n", Package::Rpc1),
    new("pqvout[].valueZat", Package::Rpc1),
    new("pqvout[].parameterSet", Package::Rpc1),
    new("pqvout[].format", Package::Rpc1),
    new("pqvout[].scheme", Package::Rpc1),
    new("pqvout[].commitment", Package::Rpc1),
    new("valuePoolDeltas", Package::Rpc1),
];

/// Every concrete path that `path` names in `value`, with its value.
pub fn select(value: &Value, path: &str) -> BTreeMap<String, Value> {
    let mut out = BTreeMap::new();
    walk(value, path, String::new(), &mut out);
    out
}

fn walk(value: &Value, rest: &str, prefix: String, out: &mut BTreeMap<String, Value>) {
    if value.is_null() {
        return;
    }
    if rest.is_empty() {
        out.insert(prefix, value.clone());
        return;
    }
    let (head, tail) = rest.split_once('.').unwrap_or((rest, ""));
    let join = |key: &str| {
        if prefix.is_empty() {
            key.to_string()
        } else {
            format!("{prefix}.{key}")
        }
    };
    if head == "*" {
        for (key, child) in value.as_object().into_iter().flatten() {
            walk(child, tail, join(key), out);
        }
    } else if let Some(name) = head.strip_suffix("[]") {
        for (index, child) in value[name].as_array().into_iter().flatten().enumerate() {
            walk(child, tail, join(&format!("{name}[{index}]")), out);
        }
    } else if let Some((name, key)) = head.strip_suffix('}').and_then(|head| head.split_once('{')) {
        let found = value[name]
            .as_array()
            .and_then(|items| items.iter().find(|item| item["id"] == key));
        if let Some(child) = found {
            walk(child, tail, join(&format!("{name}{{{key}}}")), out);
        }
    } else {
        walk(&value[head], tail, join(head), out);
    }
}

/// Compares the RPC named `rpc` through `fields`.
pub fn compare(
    rpc: &str,
    fields: &[Field],
    zakura: &Value,
    zcashd: &Value,
    packages: &Packages,
) -> Report {
    let mut report = Report::default();
    for field in fields {
        if let Some(package) = field.since {
            if !packages.has(package) {
                report
                    .skipped
                    .insert(format!("{rpc}.{} ({package})", field.path));
                continue;
            }
        }
        let (z, c) = (select(zakura, field.path), select(zcashd, field.path));
        let mut keys: Vec<&String> = z.keys().chain(c.keys()).collect();
        keys.sort();
        keys.dedup();
        for key in keys {
            let get =
                |side: &BTreeMap<String, Value>| side.get(key).cloned().unwrap_or(Value::Null);
            report.compare("RPC", format!("{rpc}.{key}"), &get(&z), &get(&c));
        }
    }
    report
}

/// A `getblock` result's transaction IDs.
pub fn block_txids(block: &Value) -> Vec<String> {
    block["tx"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|tx| {
            tx.as_str()
                .or_else(|| tx["txid"].as_str())
                .map(str::to_string)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn paths_visit_arrays_keys_and_objects() {
        let value = json!({
            "vin": [{"txid": "a", "vout": 0}, {"txid": "b", "vout": 1}],
            "valuePools": [{"id": "sapling", "chainValueZat": 5}, {"id": "fdldf", "chainValueZat": 0}],
            "upgrades": {"77190ad9": {"activationheight": 1}, "42e13092": {"activationheight": 150}},
        });
        let vin = select(&value, "vin[].txid");
        assert_eq!(vin.get("vin[1].txid"), Some(&json!("b")));
        let pools = select(&value, "valuePools{fdldf}.chainValueZat");
        assert_eq!(
            pools.get("valuePools{fdldf}.chainValueZat"),
            Some(&json!(0))
        );
        let upgrades = select(&value, "upgrades.*.activationheight");
        assert_eq!(upgrades.len(), 2);
        assert_eq!(
            upgrades.get("upgrades.42e13092.activationheight"),
            Some(&json!(150))
        );
    }

    /// A v7 transaction as zakurad prints it, and as a zcashd-compat build without `rpc-1`
    /// prints it: the legacy fields agree, the PQ fields are absent.
    fn recorded_tx() -> (Value, Value) {
        let zakura = json!({
            "txid": "t1", "authdigest": "ad", "hex": "07", "version": 7, "locktime": 0, "expiryheight": 0,
            "vin": [{"txid": "c1", "vout": 0, "scriptSig": {"hex": "0151"}, "sequence": 4294967295u32}],
            "vout": [{"value": 0.000001, "valueZat": 100, "n": 0, "scriptPubKey": {"hex": "76a9"}}],
            "pqvout": [{"valueZat": 7, "n": 1, "parameterSet": "bonsai", "format": 0, "scheme": 1, "commitment": "cc"}],
            "valueBalanceZat": 0, "blockhash": "b1", "confirmations": 1,
        });
        let mut zcashd = zakura.clone();
        for key in ["authdigest", "pqvout"] {
            zcashd.as_object_mut().unwrap().remove(key);
        }
        (zakura, zcashd)
    }

    #[test]
    fn new_fields_wait_for_their_package() {
        let (zakura, zcashd) = recorded_tx();
        let before = compare(
            "getrawtransaction",
            TRANSACTION,
            &zakura,
            &zcashd,
            &"declare-1,codec-1".parse().unwrap(),
        );
        assert!(before.agrees(), "{before}");
        assert!(before
            .skipped
            .contains("getrawtransaction.authdigest (rpc-1)"));
        let after = compare(
            "getrawtransaction",
            TRANSACTION,
            &zakura,
            &zcashd,
            &Packages::all(),
        );
        let fields: Vec<&str> = after.diffs.iter().map(|d| d.field.as_str()).collect();
        assert!(fields.contains(&"getrawtransaction.authdigest"));
        assert!(fields.contains(&"getrawtransaction.pqvout[0].commitment"));
    }

    #[test]
    fn an_existing_field_that_changes_shape_is_always_found() {
        let (zakura, mut zcashd) = recorded_tx();
        zcashd["vout"][0]["valueZat"] = json!(99);
        let report = compare(
            "getrawtransaction",
            TRANSACTION,
            &zakura,
            &zcashd,
            &Packages::default(),
        );
        assert_eq!(report.diffs.len(), 1);
        assert_eq!(report.diffs[0].field, "getrawtransaction.vout[0].valueZat");
    }
}
