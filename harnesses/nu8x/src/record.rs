//! The shared reproducer format `nu8x-repro-v1` (`campaign.md` B.6).
//!
//! One JSON object per line. `nu8x-gen --emit-record` writes these records, and
//! `nu8x_replay` reads them with [`parse`]. Every party replays the same bytes, so a record
//! carries the transaction, the coins it spends, the chain context, and the verdicts.
//!
//! Fields beyond the B.6 example, all optional so earlier records still parse:
//!
//! - `coins[].unmined`: the coin is an output of an unmined transaction earlier in the same
//!   file, so a mempool replay must submit that transaction first.
//! - `set`: the record is one transaction of a block that `fz-peer`'s crafter assembles. The
//!   set's verdict is the block's: per-transaction verdicts stay in `expect`.
//! - `ops`: for kind `coins`, the steps applied to the coin set that `coins` starts with.
//!   `bytes` is then empty, and the verdict is whether every step applies.

use std::io::{BufRead, Write};

use serde::{Deserialize, Serialize};

/// The schema name every record carries.
pub const SCHEMA: &str = "nu8x-repro-v1";

/// One reproducer record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    /// Always [`SCHEMA`].
    pub schema: String,
    /// A unique ID within its file.
    pub id: String,
    /// `tx`, `coins`, `block`, `chain`, `wire`, `bridge` or `wallet`. The generator writes
    /// `tx`; `nu8x_replay --project` writes `tx` and `coins`.
    pub kind: String,
    /// `regtest`, `testnet` or `mainnet`.
    pub network: String,
    /// Activation heights by `-nuparams` name, for Regtest.
    pub upgrades: std::collections::BTreeMap<String, u32>,
    /// The height of the block that would hold the transaction.
    pub height: u32,
    /// The median time past at that height.
    pub mtp: u32,
    /// The transaction bytes, hex.
    pub bytes: String,
    /// The coins the transaction spends, legacy inputs first, then PQ inputs.
    pub coins: Vec<RecordCoin>,
    /// `block` or `mempool`.
    pub context: String,
    /// The triaged verdicts.
    pub expect: Expect,
    /// The `cases.md` case.
    pub case: String,
    /// What made the record, such as `nu8x-gen all-pools/spend`.
    pub source: String,
    /// The commits the record was made at.
    pub pins: Pins,
    /// The block this transaction belongs to, for block-level cases.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set: Option<BlockSet>,
    /// The coin set steps of a `coins` record.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ops: Vec<RecordOp>,
}

/// One step of a `coins` record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordOp {
    /// `apply` or `undo`.
    pub op: String,
    /// For `apply`, the transaction bytes, hex.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub bytes: String,
    /// For `apply`, the height of the block that holds the transaction.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub height: u32,
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

/// A coin in a record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordCoin {
    /// `<txid>:<n>`, the txid in RPC (reversed) hex.
    pub outpoint: String,
    /// `legacy` or `pq`.
    pub kind: String,
    /// The value in zatoshis.
    pub value: i64,
    /// A legacy coin's script, or a PQ coin's 34-byte lookup key (format, scheme,
    /// commitment), hex.
    pub entry: String,
    /// The height of the block that created the coin.
    pub height: u32,
    /// Whether a coinbase transaction created the coin.
    pub coinbase: bool,
    /// Whether an unmined transaction earlier in the file created the coin.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unmined: bool,
}

/// The verdicts a record expects.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Expect {
    /// `accept` or `reject`.
    pub zakura: String,
    /// `accept` or `reject`.
    pub zcashd: String,
}

/// The commits a record was made at.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pins {
    /// The Zakura commit.
    pub zakura: String,
    /// The Common commit.
    pub common: String,
    /// The zcashd-compat commit, when a zcashd-compat party ran.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zcashd: Option<String>,
}

/// The block a block-level record belongs to.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockSet {
    /// The set's ID, shared by its records.
    pub id: String,
    /// The transaction's index in the block; the coinbase is 0 when the set has one.
    pub index: u32,
    /// The number of transactions in the set.
    pub count: u32,
    /// The block's expected verdict: `accept` or `reject`.
    pub expect: String,
    /// Why, such as `sigops 20001 > 20000`.
    pub note: String,
}

/// An error reading a record.
#[derive(Debug, thiserror::Error)]
pub enum ParseError {
    /// The line is not a record.
    #[error("line {line}: {source}")]
    Json {
        /// The 1-based line number.
        line: usize,
        /// The JSON error.
        source: serde_json::Error,
    },
    /// The record names another schema.
    #[error("line {line}: schema {schema:?}, expected {SCHEMA:?}")]
    Schema {
        /// The 1-based line number.
        line: usize,
        /// The schema the record names.
        schema: String,
    },
    /// Reading failed.
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

/// Reads every record of a JSON-lines stream, skipping blank lines.
pub fn parse(reader: impl BufRead) -> Result<Vec<Record>, ParseError> {
    let mut records = Vec::new();
    for (index, line) in reader.lines().enumerate() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let record: Record = serde_json::from_str(&line).map_err(|source| ParseError::Json {
            line: index + 1,
            source,
        })?;
        if record.schema != SCHEMA {
            return Err(ParseError::Schema {
                line: index + 1,
                schema: record.schema,
            });
        }
        records.push(record);
    }
    Ok(records)
}

/// Writes `records`, one per line.
pub fn write(mut writer: impl Write, records: &[Record]) -> std::io::Result<()> {
    for record in records {
        serde_json::to_writer(&mut writer, record)?;
        writer.write_all(b"\n")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gen::{self, CoinSource, Ctx};

    /// Records of a plan with legacy and PQ coins survive writing and reading.
    #[test]
    fn records_round_trip_through_the_parser() {
        let case = gen::find("pq-package").expect("the case exists");
        let mut ctx = Ctx::new(300, 1, CoinSource::Synthetic { next: 0 });
        let steps = (case.build)(&mut ctx).expect("the case builds");
        let records = gen::records(&ctx, &case, &gen::run(&ctx, &steps));
        let mut bytes = Vec::new();
        write(&mut bytes, &records).expect("writing to a vector succeeds");
        let parsed = parse(&bytes[..]).expect("the parser reads what the emitter writes");
        assert_eq!(parsed, records);

        let child = &parsed[2];
        assert_eq!(child.context, "mempool");
        assert_eq!(child.coins[0].kind, "pq");
        assert_eq!(
            child.coins[0].entry.len(),
            2 * 34,
            "a PQ coin's lookup key is 34 bytes"
        );
        assert!(child.coins[0].unmined);
        assert_eq!(parsed[0].coins[0].kind, "legacy");
        assert_eq!(parsed[3].expect.zakura, "accept");
        assert_eq!(parsed[4].expect.zakura, "reject");
    }

    /// A `coins` record keeps its steps, and a record without `ops` still parses.
    #[test]
    fn coins_records_keep_their_steps() {
        let line = br#"{"schema":"nu8x-repro-v1","id":"x","kind":"coins","network":"regtest","upgrades":{},"height":1,"mtp":0,"bytes":"","coins":[],"context":"block","expect":{"zakura":"accept","zcashd":"accept"},"case":"case-134","source":"x","pins":{"zakura":"z","common":"c"},"ops":[{"op":"apply","bytes":"00","height":10},{"op":"undo"}]}"#;
        let parsed = parse(&line[..]).expect("a coins record parses");
        assert_eq!(parsed[0].ops.len(), 2);
        assert_eq!(parsed[0].ops[0].height, 10);
        assert_eq!(parsed[0].ops[1].op, "undo");
        let mut bytes = Vec::new();
        write(&mut bytes, &parsed).expect("writing to a vector succeeds");
        assert_eq!(parse(&bytes[..]).expect("it parses again"), parsed);
    }

    #[test]
    fn the_parser_refuses_another_schema() {
        let line = br#"{"schema":"other","id":"x","kind":"tx","network":"regtest","upgrades":{},"height":1,"mtp":0,"bytes":"","coins":[],"context":"block","expect":{"zakura":"accept","zcashd":"accept"},"case":"case-1","source":"x","pins":{"zakura":"z","common":"c"}}"#;
        assert!(matches!(
            parse(&line[..]),
            Err(ParseError::Schema { line: 1, .. })
        ));
    }
}
