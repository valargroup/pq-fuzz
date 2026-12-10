//! Writes `nu8x-repro-v1` records (`campaign.md` B.6) for divergences.
//!
//! The fields follow `harnesses/nu8x/src/record.rs`, which `nu8x_replay` parses. This
//! crate does not link `nu8x` (it would pull in Zakura and Common), so it writes the same
//! JSON shape. A transaction divergence becomes a `tx` record. A state, mempool or link
//! divergence becomes a `chain` record whose `bytes` names the exported block list
//! (`blocks.hex`, one `getblock <h> 0` per line from height 1), which `fz-peer`'s replay
//! peer can feed to a fresh zcashd-compat.

use std::{fs, io::Write, path::Path};

use anyhow::Result;
use serde_json::{json, Map, Value};

use crate::{
    ctx::{Ctx, Divergence},
    pair::Pair,
};

/// The record schema.
pub const SCHEMA: &str = "nu8x-repro-v1";

/// The commits a record was made at.
#[derive(Clone, Debug)]
pub struct Pins {
    /// The Zakura commit of the stock binaries.
    pub zakura: String,
    /// The Common rev that commit pins.
    pub common: String,
    /// The zcashd-compat commit under test.
    pub zcashd: String,
}

impl Pins {
    fn json(&self) -> Value {
        json!({"zakura": self.zakura, "common": self.common, "zcashd": self.zcashd})
    }
}

/// The record's `upgrades` map.
pub fn upgrades(pair: &Pair) -> Value {
    let map: Map<String, Value> = pair
        .profile
        .heights()
        .into_iter()
        .map(|(upgrade, height)| (upgrade.name.to_string(), json!(height)))
        .collect();
    Value::Object(map)
}

/// Exports zakurad's best chain from height 1 as hex blocks, one per line.
pub fn export_blocks(pair: &Pair, path: &Path) -> Result<()> {
    let tip = pair.zakura_height()?;
    let mut file = fs::File::create(path)?;
    for height in 1..=tip {
        let hash = pair.zakura_hash(height)?;
        let block = pair.zakura.call("getblock", json!([hash, 0]))?;
        writeln!(file, "{}", block.as_str().unwrap_or_default())?;
    }
    Ok(())
}

/// Builds the record for `divergence` in `case`.
pub fn record(
    ctx: &Ctx,
    case: &str,
    divergence: &Divergence,
    pins: &Pins,
    id: &str,
) -> Result<Value> {
    let pair = &ctx.pair;
    let tip = pair.zakura_height()?;
    let mtp = pair
        .zcashd
        .call("getblockheader", json!([pair.zakura_hash(tip)?]))
        .ok()
        .and_then(|header| header["mediantime"].as_u64())
        .unwrap_or_default();
    let first = divergence.report.first();
    let note = first.map_or_else(String::new, |diff| diff.to_string());
    if let Some(tx) = &divergence.tx {
        // A `nu8x-gen` transaction already has a full record with its coins.
        let gen = ctx
            .gen_records
            .iter()
            .find(|record| record["bytes"] == tx.raw)
            .cloned();
        let submitted = ctx
            .submitted
            .iter()
            .rev()
            .find(|item| item.tx.txid == tx.txid);
        let expect = submitted.map_or_else(
            || json!({"zakura": "unknown", "zcashd": "unknown"}),
            |item| json!({"zakura": item.zakura.word(), "zcashd": item.zcashd.word()}),
        );
        let mut record = gen.unwrap_or_else(|| {
            json!({
                "schema": SCHEMA, "kind": "tx", "network": "regtest",
                "upgrades": upgrades(pair), "height": tip + 1, "mtp": mtp,
                "bytes": tx.raw, "coins": [], "context": "mempool",
            })
        });
        record["id"] = json!(id);
        record["expect"] = expect;
        record["case"] = json!(case);
        record["source"] = json!(format!("nu8-pair {} ({note})", tx.label));
        record["pins"] = pins.json();
        record["context"] = json!("mempool");
        return Ok(record);
    }
    let blocks = pair.dir.join("blocks.hex");
    export_blocks(pair, &blocks)?;
    Ok(json!({
        "schema": SCHEMA, "id": id, "kind": "chain", "network": "regtest",
        "upgrades": upgrades(pair), "height": tip, "mtp": mtp,
        "bytes": blocks.display().to_string(), "coins": [], "context": "block",
        "expect": {"zakura": "accept", "zcashd": "diverged"},
        "case": case, "source": format!("nu8-pair {} ({note})", divergence.step),
        "pins": pins.json(),
    }))
}

/// Appends `record` to `path` as one JSON line.
pub fn append(path: &Path, record: &Value) -> Result<()> {
    let mut file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    // One write per record, so concurrent walks sharing the file never interleave lines.
    file.write_all(format!("{}\n", serde_json::to_string(record)?).as_bytes())?;
    Ok(())
}
