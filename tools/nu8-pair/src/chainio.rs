//! `nu8-pair export-chain` and `nu8-pair replay-chain` (`fuzz-plan.md` A.4 tier 4, B.5).
//!
//! An export is JSON lines: a header line, then one line per height with the raw block,
//! the block's value pools and the commitment tree roots as the exporting node reported
//! them. A replay serves the blocks through the replay peer to a fresh zcashd-compat (with
//! the chain's network arguments on Regtest, or `-testnet` for case-178), waits for each
//! exported block hash, and compares each height's values with the export.
//!
//! An export starts at genesis and a replay holds it in memory. That fits Regtest chains;
//! a public Testnet replay from height 4,726,000 (case-178) needs a streamed export or a
//! snapshot below the first height, which this module does not do yet.

use std::{
    fs::File,
    io::{BufRead, BufReader, BufWriter, Write},
    path::Path,
    time::Duration,
};

use anyhow::{anyhow, bail, ensure, Context, Result};
use serde_json::{json, Value};

use crate::{
    modeb::{ModeB, Network},
    oracle::Report,
    peer::Hello,
    rpc::Client,
};

/// The schema of an export's header line.
pub const SCHEMA: &str = "nu8-pair-chain-v1";

/// How long the replayed node gets per height.
const HEIGHT_TIMEOUT: Duration = Duration::from_secs(120);

/// The per-height values a replay compares: the block's value pools and the tree roots.
fn height_values(client: &Client, height: u32, hash: &Value) -> Result<Value> {
    let block = client.call("getblock", json!([hash, 1]))?;
    let trees = client
        .try_call("z_gettreestate", json!([height.to_string()]))?
        .unwrap_or(Value::Null);
    let root = |pool: &str| {
        let tree = &trees[pool]["commitments"];
        // Only the root: a node that reports only the serialized tree (`finalState`) is
        // not compared, since the two encodings differ.
        tree["finalRoot"]
            .as_str()
            .map_or(Value::Null, |text| json!(text))
    };
    let pools: Value = block["valuePools"]
        .as_array()
        .map(|pools| {
            pools
                .iter()
                .map(|pool| {
                    (
                        pool["id"].as_str().unwrap_or("?").to_string(),
                        pool["chainValueZat"].clone(),
                    )
                })
                .collect::<serde_json::Map<_, _>>()
                .into()
        })
        .unwrap_or(Value::Null);
    Ok(json!({
        "pools": pools,
        "roots": {"sapling": root("sapling"), "orchard": root("orchard"), "ironwood": root("ironwood")},
    }))
}

/// Writes blocks `0..=to` of the node at `client` to `out`. `meta` goes into the header
/// line (the zcashd-compat network arguments, the RPC address).
pub fn export(client: &Client, to: Option<u32>, out: &Path, meta: Value) -> Result<u32> {
    let tip = u32::try_from(
        client
            .call("getblockcount", json!([]))?
            .as_u64()
            .ok_or_else(|| anyhow!("bad block count"))?,
    )?;
    let to = to.unwrap_or(tip).min(tip);
    let mut file =
        BufWriter::new(File::create(out).with_context(|| format!("creating {}", out.display()))?);
    writeln!(
        file,
        "{}",
        json!({"schema": SCHEMA, "to": to, "meta": meta})
    )?;
    for height in 0..=to {
        let hash = client.call("getblockhash", json!([height]))?;
        let raw = client.call("getblock", json!([hash, 0]))?;
        let values = height_values(client, height, &hash)?;
        writeln!(
            file,
            "{}",
            json!({"height": height, "hash": hash, "block": raw, "values": values})
        )?;
    }
    file.flush()?;
    Ok(to)
}

/// One exported height.
#[derive(Clone, Debug)]
pub struct Height {
    pub height: u32,
    pub hash: String,
    pub block: Vec<u8>,
    pub values: Value,
}

/// Reads an export: its header and its heights, in order from 0.
pub fn read(path: &Path) -> Result<(Value, Vec<Height>)> {
    let file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let mut lines = BufReader::new(file).lines();
    let header: Value = serde_json::from_str(
        &lines
            .next()
            .ok_or_else(|| anyhow!("{} is empty", path.display()))??,
    )?;
    ensure!(
        header["schema"] == SCHEMA,
        "{} is not an export",
        path.display()
    );
    let mut heights = Vec::new();
    for line in lines {
        let line: Value = serde_json::from_str(&line?)?;
        let height = u32::try_from(line["height"].as_u64().unwrap_or(u64::MAX))?;
        ensure!(
            height as usize == heights.len(),
            "export heights must run from 0 without gaps"
        );
        heights.push(Height {
            height,
            hash: line["hash"].as_str().unwrap_or_default().to_string(),
            block: hex::decode(line["block"].as_str().unwrap_or_default())?,
            values: line["values"].clone(),
        });
    }
    Ok((header, heights))
}

/// Compares one height's values; a value the exporter did not report is not compared.
pub fn compare_height(exported: &Height, replayed: &Value) -> Report {
    let mut report = Report::default();
    for (section, oracle) in [("pools", "S"), ("roots", "S")] {
        if let Some(fields) = exported.values[section].as_object() {
            for (field, want) in fields {
                if want.is_null() {
                    continue;
                }
                report.compare(
                    oracle,
                    format!("height {}.{section}.{field}", exported.height),
                    want,
                    &replayed[section][field],
                );
            }
        }
    }
    report
}

/// Replays `path` into a fresh zcashd-compat (`binary`) on `network` in `dir`. Heights from
/// `compare_from` on are compared. Returns the first disagreement as an error.
pub fn replay(
    path: &Path,
    binary: &Path,
    network: Network,
    dir: &Path,
    compare_from: u32,
) -> Result<u32> {
    let (_, heights) = read(path)?;
    ensure!(!heights.is_empty(), "the export holds no blocks");
    let node = ModeB::start(binary, network, Hello::zakura_regtest(), dir)?;
    node.serve_chain(heights.iter().map(|h| h.block.clone()).collect())?;
    let tip = heights.last().map_or(0, |h| h.height);
    // A node that asked before the chain was served got no headers. An `inv` of the tip
    // makes zcashd-compat send `getheaders` again; a lone tip header would not connect.
    if let Some(last) = heights.last() {
        node.peer
            .announce_inv(crate::peer::wire::internal(&last.hash)?)?;
    }
    for exported in heights.iter().skip(compare_from as usize) {
        node.wait_height(exported.height, HEIGHT_TIMEOUT)?;
        let replayed = height_values(&node.zcashd, exported.height, &json!(exported.hash))?;
        let report = compare_height(exported, &replayed);
        if !report.agrees() {
            bail!(
                "replayed chain diverges at height {}:\n{report}",
                exported.height
            );
        }
    }
    Ok(tip)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn height(values: Value) -> Height {
        Height {
            height: 5,
            hash: "00".into(),
            block: Vec::new(),
            values,
        }
    }

    #[test]
    fn compare_skips_values_the_exporter_lacked() {
        let exported = height(json!({
            "pools": {"transparent": 10, "lockbox": null},
            "roots": {"sapling": "aa", "orchard": null},
        }));
        let same = json!({"pools": {"transparent": 10, "lockbox": 4}, "roots": {"sapling": "aa"}});
        assert!(compare_height(&exported, &same).agrees());
        let other = json!({"pools": {"transparent": 11}, "roots": {"sapling": "aa"}});
        let report = compare_height(&exported, &other);
        assert_eq!(report.diffs.len(), 1);
        assert_eq!(report.diffs[0].field, "height 5.pools.transparent");
    }

    #[test]
    fn exports_must_start_at_genesis() {
        let dir = std::env::temp_dir().join(format!("nu8-pair-chainio-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("chain.jsonl");
        std::fs::write(
            &path,
            format!(
                "{}\n{}\n",
                json!({"schema": SCHEMA, "to": 1}),
                json!({"height": 1, "hash": "00", "block": "", "values": {}})
            ),
        )
        .unwrap();
        assert!(read(&path).is_err());
        std::fs::write(
            &path,
            format!(
                "{}\n{}\n",
                json!({"schema": SCHEMA, "to": 0}),
                json!({"height": 0, "hash": "00", "block": "00", "values": {}})
            ),
        )
        .unwrap();
        assert_eq!(read(&path).unwrap().1.len(), 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
