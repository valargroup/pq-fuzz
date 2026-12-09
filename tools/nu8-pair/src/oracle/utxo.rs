//! UTXO count and total (part of oracle `S`).
//!
//! zakurad has no `gettxoutsetinfo`, so the runner derives zakurad's UTXO set from zakurad's
//! own blocks (`getblock <hash> 2`) and compares its count and total with zcashd-compat's
//! `gettxoutsetinfo`. Like zcashd's coins view, the set leaves out genesis and provably
//! unspendable outputs (`OP_RETURN`, or scripts over 10,000 bytes). PQ coins (`pqvout`)
//! count once the build holds `coins-1`, which stores them in the coins view (case-36).

use std::collections::{BTreeMap, HashMap};

use anyhow::{anyhow, Result};
use serde_json::{json, Value};

use super::{zatoshis, Report};
use crate::{
    packages::{Package, Packages},
    rpc::Client,
};

/// zcashd's `MAX_SCRIPT_SIZE`.
const MAX_SCRIPT_SIZE: usize = 10_000;

/// A coin a block creates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Created {
    /// `<txid>:<n>`.
    pub outpoint: String,
    /// Zatoshis.
    pub value: i64,
    /// Whether it is a PQ coin.
    pub pq: bool,
}

/// What one block does to the UTXO set, in transaction order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Delta {
    /// Per transaction: the coins it spends, then the coins it creates.
    pub txs: Vec<(Vec<String>, Vec<Created>)>,
}

fn unspendable(script_hex: &str) -> bool {
    script_hex.starts_with("6a") || script_hex.len() / 2 > MAX_SCRIPT_SIZE
}

/// Reads one verbose transaction.
fn tx_delta(tx: &Value) -> Result<(Vec<String>, Vec<Created>)> {
    let txid = tx["txid"]
        .as_str()
        .ok_or_else(|| anyhow!("transaction without txid: {tx}"))?;
    let mut spent = Vec::new();
    for input in tx["vin"]
        .as_array()
        .into_iter()
        .flatten()
        .chain(tx["pqvin"].as_array().into_iter().flatten())
    {
        if input.get("coinbase").is_some() {
            continue;
        }
        let (Some(prev), Some(n)) = (input["txid"].as_str(), input["vout"].as_u64()) else {
            return Err(anyhow!("input without an outpoint: {input}"));
        };
        spent.push(format!("{prev}:{n}"));
    }
    let mut created = Vec::new();
    for (outputs, pq) in [(&tx["vout"], false), (&tx["pqvout"], true)] {
        for output in outputs.as_array().into_iter().flatten() {
            let n = output["n"]
                .as_u64()
                .ok_or_else(|| anyhow!("output without n: {output}"))?;
            let value = output["valueZat"]
                .as_i64()
                .or_else(|| zatoshis(&output["value"]))
                .ok_or_else(|| anyhow!("output without value: {output}"))?;
            if !pq && unspendable(output["scriptPubKey"]["hex"].as_str().unwrap_or_default()) {
                continue;
            }
            created.push(Created {
                outpoint: format!("{txid}:{n}"),
                value,
                pq,
            });
        }
    }
    Ok((spent, created))
}

/// Reads a `getblock <hash> 2` result.
pub fn block_delta(block: &Value) -> Result<Delta> {
    let txs = block["tx"]
        .as_array()
        .ok_or_else(|| anyhow!("block without tx: {block}"))?;
    Ok(Delta {
        txs: txs.iter().map(tx_delta).collect::<Result<_>>()?,
    })
}

/// The totals of a UTXO set.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Totals {
    /// Legacy coins.
    pub legacy_count: u64,
    /// Their value.
    pub legacy_total: i64,
    /// PQ coins.
    pub pq_count: u64,
    /// Their value.
    pub pq_total: i64,
}

/// Applies `deltas` (heights 1 to the tip, in order) and returns the totals.
pub fn totals<'a>(deltas: impl IntoIterator<Item = &'a Delta>) -> Totals {
    let mut set: BTreeMap<String, (i64, bool)> = BTreeMap::new();
    for delta in deltas {
        for (spent, created) in &delta.txs {
            for outpoint in spent {
                set.remove(outpoint);
            }
            for coin in created {
                set.insert(coin.outpoint.clone(), (coin.value, coin.pq));
            }
        }
    }
    let mut out = Totals::default();
    for (value, pq) in set.values() {
        if *pq {
            out.pq_count += 1;
            out.pq_total += value;
        } else {
            out.legacy_count += 1;
            out.legacy_total += value;
        }
    }
    out
}

/// zakurad's UTXO set, kept per block hash so a reorg re-reads only new blocks.
#[derive(Default)]
pub struct Ledger {
    blocks: HashMap<String, Delta>,
}

impl Ledger {
    /// The totals of zakurad's best chain.
    pub fn zakura_totals(&mut self, zakura: &Client) -> Result<Totals> {
        let tip = zakura
            .call("getblockcount", json!([]))?
            .as_u64()
            .unwrap_or_default();
        let mut hashes = Vec::new();
        for height in 1..=tip {
            let hash = zakura.call("getblockhash", json!([height]))?;
            let hash = hash.as_str().unwrap_or_default().to_string();
            if !self.blocks.contains_key(&hash) {
                let block = zakura.call("getblock", json!([hash, 2]))?;
                self.blocks.insert(hash.clone(), block_delta(&block)?);
            }
            hashes.push(hash);
        }
        Ok(totals(hashes.iter().map(|hash| &self.blocks[hash])))
    }
}

/// Compares zakurad's totals with zcashd-compat's `gettxoutsetinfo`.
pub fn compare(zakura: &Totals, zcashd: &Value, packages: &Packages) -> Report {
    let mut report = Report::default();
    let (mut count, mut total) = (zakura.legacy_count, zakura.legacy_total);
    if packages.has(Package::Coins1) {
        count += zakura.pq_count;
        total += zakura.pq_total;
    } else if zakura.pq_count > 0 {
        report
            .skipped
            .insert("gettxoutsetinfo PQ coins (coins-1)".to_string());
    }
    report.compare(
        "S",
        "gettxoutsetinfo.txouts",
        &json!(count),
        &zcashd["txouts"],
    );
    report.compare(
        "S",
        "gettxoutsetinfo.total_amount",
        &json!(total),
        &json!(zatoshis(&zcashd["total_amount"])),
    );
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two blocks shaped as zakurad's `getblock <hash> 2` prints them: a coinbase, then a
    /// v7 transaction that spends it into a legacy output, a PQ output and an `OP_RETURN`.
    fn recorded() -> (Value, Value) {
        let first = json!({"tx": [
            {"txid": "c1", "vin": [{"coinbase": "5100", "sequence": 4294967295u32}],
             "vout": [{"value": 6.25, "valueZat": 625_000_000, "n": 0, "scriptPubKey": {"hex": "a914da1745e9b549bd0bfa1a569971c77eba30cd5a4b87"}}]}
        ]});
        let second = json!({"tx": [
            {"txid": "c2", "vin": [{"coinbase": "5200"}],
             "vout": [{"valueZat": 625_000_000, "n": 0, "scriptPubKey": {"hex": "a914da1745e9b549bd0bfa1a569971c77eba30cd5a4b87"}}]},
            {"txid": "t1", "vin": [{"txid": "c1", "vout": 0, "scriptSig": {"hex": "0151"}}],
             "vout": [{"valueZat": 100, "n": 0, "scriptPubKey": {"hex": "76a914111111111111111111111111111111111111111188ac"}},
                      {"valueZat": 0, "n": 1, "scriptPubKey": {"hex": "6a0101"}}],
             "pqvout": [{"valueZat": 624_990_000, "n": 2, "parameterSet": "bonsai", "format": 0, "scheme": 1}]}
        ]});
        (first, second)
    }

    #[test]
    fn totals_follow_spends_and_skip_op_return() {
        let (first, second) = recorded();
        let deltas = [block_delta(&first).unwrap(), block_delta(&second).unwrap()];
        let totals = totals(&deltas);
        assert_eq!(
            totals,
            Totals {
                legacy_count: 2,
                legacy_total: 625_000_100,
                pq_count: 1,
                pq_total: 624_990_000
            }
        );
    }

    #[test]
    fn pq_coins_count_once_coins_1_landed() {
        let zakura = Totals {
            legacy_count: 2,
            legacy_total: 625_000_100,
            pq_count: 1,
            pq_total: 624_990_000,
        };
        let legacy_only = json!({"txouts": 2, "total_amount": 6.250001});
        let before = compare(&zakura, &legacy_only, &"declare-1,codec-1".parse().unwrap());
        assert!(before.agrees(), "{before}");
        assert!(!before.skipped.is_empty());
        let after = compare(&zakura, &legacy_only, &Packages::all());
        assert_eq!(after.diffs.len(), 2);
        let with_pq = json!({"txouts": 3, "total_amount": 12.499901});
        assert!(compare(&zakura, &with_pq, &Packages::all()).agrees());
    }
}
