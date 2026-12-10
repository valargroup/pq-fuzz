//! Wrappers around the stock binaries that build transactions: Zakura's `pqnet-smoke`
//! (chain-property cases and PQ funding) and pq-fuzz's `nu8x-gen` (NU8 builders).

use std::{path::Path, process::Command};

use anyhow::{anyhow, bail, Context, Result};
use serde_json::Value;

/// Runs `bin` with `args` and returns every JSON line it printed on stdout, with its exit
/// status and stderr.
fn run_json(bin: &Path, args: &[String]) -> Result<(bool, Vec<Value>, String)> {
    let output = Command::new(bin)
        .args(args)
        .output()
        .with_context(|| format!("running {}", bin.display()))?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let lines = stdout
        .lines()
        .filter(|line| line.trim_start().starts_with('{'))
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect();
    Ok((
        output.status.success(),
        lines,
        String::from_utf8_lossy(&output.stderr).into_owned(),
    ))
}

/// A pqnet-smoke case's funding request: the address its coins go to, if any, and how
/// many coins of what value.
#[derive(Clone, Debug)]
pub struct SmokeFunding {
    /// The PQ address, or `None` when the case spends legacy `OP_TRUE` coins.
    pub address: Option<String>,
    /// How many coins.
    pub coins: u32,
    /// Each coin's value in zatoshis.
    pub value: i64,
}

/// `pqnet-smoke --case NAME --address-only`.
pub fn smoke_address(bin: &Path, case: &str, seed: u64) -> Result<SmokeFunding> {
    let args = vec![
        "--case".into(),
        case.into(),
        "--address-only".into(),
        "--seed".into(),
        seed.to_string(),
    ];
    let (ok, lines, stderr) = run_json(bin, &args)?;
    let line = lines
        .last()
        .filter(|_| ok)
        .ok_or_else(|| anyhow!("pqnet-smoke --case {case} --address-only: {stderr}"))?;
    Ok(SmokeFunding {
        address: line["address"].as_str().map(str::to_string),
        coins: u32::try_from(line["coins"].as_u64().unwrap_or(1))?,
        value: line["value"].as_i64().unwrap_or(1_000_000),
    })
}

/// What `pqnet-smoke --to` sent.
#[derive(Clone, Debug)]
pub struct Funded {
    /// The funding transaction.
    pub txid: String,
    /// The paid outpoints, `TXID:INDEX`.
    pub outpoints: Vec<String>,
    /// Each paid coin's value.
    pub value: i64,
}

/// `pqnet-smoke --rpc URL --to ADDRESS --count N --value V --outpoint OP`: funds `address`
/// from the named `OP_TRUE` coin and sends the funding transaction to zakurad unmined.
pub fn smoke_fund(
    bin: &Path,
    rpc: &str,
    address: &str,
    count: u32,
    value: i64,
    outpoint: &str,
) -> Result<Funded> {
    let args = vec![
        "--rpc".into(),
        format!("http://{rpc}"),
        "--to".into(),
        address.into(),
        "--count".into(),
        count.to_string(),
        "--value".into(),
        value.to_string(),
        "--outpoint".into(),
        outpoint.into(),
    ];
    let (ok, lines, stderr) = run_json(bin, &args)?;
    let line = lines
        .last()
        .filter(|_| ok)
        .ok_or_else(|| anyhow!("pqnet-smoke --to {address}: {stderr}"))?;
    Ok(Funded {
        txid: line["txid"].as_str().unwrap_or_default().to_string(),
        outpoints: line["outpoints"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|outpoint| outpoint.as_str().map(str::to_string))
            .collect(),
        value: line["value"].as_i64().unwrap_or(value),
    })
}

/// One transaction a builder printed.
#[derive(Clone, Debug)]
pub struct BuiltTx {
    /// The builder's label for it.
    pub label: String,
    /// Its txid.
    pub txid: String,
    /// Its bytes, hex.
    pub raw: String,
    /// The verdict the builder expects, when it says (`nu8x-gen` does; pqnet-smoke does not).
    pub expect: Option<String>,
    /// The block set it belongs to, for block-level builders that `fz-peer` crafts.
    pub set: Option<String>,
}

/// `pqnet-smoke --case NAME --coins TXID:INDEX:VALUE ...`. On a coin-count mismatch the
/// error message holds pqnet-smoke's "spends N coins" text.
pub fn smoke_build(
    bin: &Path,
    case: &str,
    seed: u64,
    coins: &[String],
    lock_height: Option<u32>,
) -> Result<Vec<BuiltTx>> {
    let mut args = vec![
        "--case".into(),
        case.into(),
        "--seed".into(),
        seed.to_string(),
    ];
    for coin in coins {
        args.push("--coins".into());
        args.push(coin.clone());
    }
    if let Some(height) = lock_height {
        args.push("--lock-height".into());
        args.push(height.to_string());
    }
    let (ok, lines, stderr) = run_json(bin, &args)?;
    let line = lines
        .last()
        .filter(|_| ok)
        .ok_or_else(|| anyhow!("pqnet-smoke --case {case}: {stderr}"))?;
    Ok(line["txs"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|tx| BuiltTx {
            label: format!("{case}/{}", tx["label"].as_str().unwrap_or("spend")),
            txid: tx["txid"].as_str().unwrap_or_default().to_string(),
            raw: tx["raw"].as_str().unwrap_or_default().to_string(),
            expect: None,
            set: None,
        })
        .collect())
}

/// The number of coins a pqnet-smoke error says a case spends.
pub fn wanted_coins(error: &str) -> Option<usize> {
    let rest = error.split("spends ").nth(1)?;
    rest.split_whitespace().next()?.parse().ok()
}

/// What `nu8x-gen` built.
#[derive(Clone, Debug)]
pub struct Generated {
    /// The transactions, in submission order.
    pub txs: Vec<BuiltTx>,
    /// The `nu8x-repro-v1` records it wrote.
    pub records: Vec<Value>,
}

/// `nu8x-gen --case NAME --coins ... --nu8-height H --seed S --emit-record PATH`.
///
/// `nu8x-gen` exits non-zero when stock Zakura's library verdict differs from the case's
/// expectation; its records still carry Zakura's verdict, so the transactions are kept.
pub fn generate(
    bin: &Path,
    builder: &str,
    coins: &[String],
    nu8_height: u32,
    seed: u64,
    record_path: &Path,
) -> Result<Generated> {
    let mut args = vec![
        "--case".into(),
        builder.into(),
        "--nu8-height".into(),
        nu8_height.to_string(),
        "--seed".into(),
        seed.to_string(),
        "--emit-record".into(),
        record_path.display().to_string(),
        "--coins".into(),
    ];
    args.extend(coins.iter().cloned());
    let (_, lines, stderr) = run_json(bin, &args)?;
    if lines.is_empty() {
        bail!("nu8x-gen --case {builder}: {stderr}");
    }
    let txs = lines
        .iter()
        .filter(|line| line.get("raw").is_some())
        .map(|line| BuiltTx {
            label: format!("{builder}/{}", line["label"].as_str().unwrap_or_default()),
            txid: line["txid"].as_str().unwrap_or_default().to_string(),
            raw: line["raw"].as_str().unwrap_or_default().to_string(),
            expect: line["expect"].as_str().map(str::to_string),
            set: line["set"].as_str().map(str::to_string),
        })
        .collect();
    let records = std::fs::read_to_string(record_path)
        .unwrap_or_default()
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect();
    Ok(Generated { txs, records })
}

/// Fills the empty input script of a one-input v5 transaction from zcashd-compat's
/// `createrawtransaction` with the `OP_TRUE` P2SH unlock (a push of the redeem script
/// `OP_TRUE`). A v5 transaction starts with 20 header bytes, then the input count, then
/// the 36-byte outpoint and the script length.
pub fn fill_op_true_unlock(raw: &str) -> Result<String> {
    const SCRIPT_LEN_AT: usize = 2 * (20 + 1 + 36);
    if raw.len() < SCRIPT_LEN_AT + 2 || !raw.starts_with("05000080") || &raw[40..42] != "01" {
        bail!("not a one-input v5 transaction: {raw}");
    }
    if &raw[SCRIPT_LEN_AT..SCRIPT_LEN_AT + 2] != "00" {
        bail!("the input script is not empty: {raw}");
    }
    Ok(format!(
        "{}020151{}",
        &raw[..SCRIPT_LEN_AT],
        &raw[SCRIPT_LEN_AT + 2..]
    ))
}

/// The auth digest zakurad reports for a transaction it holds (`getrawtransaction TXID 1`,
/// `authdigest`), in inventory byte order. `None` when zakurad does not hold it or reports
/// no digest.
pub fn auth_digest(zakura: &crate::rpc::Client, tx: &BuiltTx) -> Result<Option<[u8; 32]>> {
    let Ok(verbose) = zakura.try_call("getrawtransaction", serde_json::json!([tx.txid, 1]))? else {
        return Ok(None);
    };
    verbose["authdigest"]
        .as_str()
        .map(crate::peer::wire::internal)
        .transpose()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wanted_coins_reads_pqnet_smoke_errors() {
        assert_eq!(
            wanted_coins("Error: case mixed-legacy-and-pq spends 2 coins, got 1"),
            Some(2)
        );
        assert_eq!(wanted_coins("something else"), None);
    }

    #[test]
    fn op_true_unlock_goes_into_the_only_input() {
        // createrawtransaction output: v5 header, one input with an empty script, one
        // output, no shielded parts.
        let header = "050000800a27a72630d63a4d0000000096000000";
        let outpoint = format!("{}{}", "11".repeat(32), "00000000");
        let raw = format!("{header}01{outpoint}00ffffffff01e803000000000000017500000000");
        let filled = fill_op_true_unlock(&raw).unwrap();
        assert_eq!(
            filled,
            format!("{header}01{outpoint}020151ffffffff01e803000000000000017500000000")
        );
        assert!(fill_op_true_unlock(&filled).is_err());
        assert!(fill_op_true_unlock("0400008085202f89").is_err());
    }
}
