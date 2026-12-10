//! What `nu8x_replay` does: replays `nu8x-repro-v1` records through every party, projects
//! run1 corpora into records, and builds the four tier 4 reproducers (`fuzz-plan.md` A.4).
//!
//! A `tx` record with coins, or a coinbase, gets each party's full verdict
//! ([`Party::verify`]); one without coins gets the transaction rules ([`Party::check_tx`]).
//! Every `tx` record also goes through the three decoders. A `coins` record runs its steps
//! through both coin sets. Zakura's verdict is checked against `expect.zakura` (oracle Z).

use std::{collections::BTreeMap, path::Path};

use zakura_chain::{
    block::Height,
    serialization::ZcashSerialize,
    transaction,
    transparent::{CreatedOutput, OutPoint, PqLock, PqOutput, PQ_LOOKUP_KEY_BYTES},
};

use crate::{
    gen::{
        record_coin,
        script::{op_true_p2sh, pq_lock},
        tx::{output, Fee, PqSigner, Spend},
        Context, COMMON_PIN, ZAKURA_PIN,
    },
    party::{
        common::COMMON, zakura::ZAKURA, zcashd::ZCASHD, Answer, CoinOp, Env, Net, Outcome, Party,
    },
    record::{Expect, Pins, Record, RecordCoin, RecordOp, SCHEMA},
    targets::{coins, compare_parse},
    zakura::{upgrade_names, Coin, DEFAULT_NU8_HEIGHT, MEDIAN_TIME_PAST},
};

/// One replayed record.
#[derive(Debug)]
pub struct Replayed {
    /// The record's ID.
    pub id: String,
    /// The record's case.
    pub case: String,
    /// Each party's answer, described.
    pub answers: Vec<(&'static str, String)>,
    /// Zakura's verdict word, `accept` or `reject`, or `None` if it did not answer.
    pub zakura: Option<&'static str>,
    /// The verdict the record expects of Zakura.
    pub expect_zakura: String,
    /// The comparisons.
    pub outcome: Outcome,
}

impl Replayed {
    /// Whether Zakura's verdict is the one the record expects (oracle Z).
    pub fn zakura_matches(&self) -> bool {
        self.zakura.is_some_and(|word| word == self.expect_zakura)
    }
}

fn verdict<T>(answer: &Answer<T>) -> Option<&'static str> {
    match answer {
        Answer::Accept(_) => Some("accept"),
        Answer::Reject(_) => Some("reject"),
        _ => None,
    }
}

/// The chain a record names.
pub fn env(record: &Record) -> Result<Env, String> {
    let net = match record.network.as_str() {
        "regtest" => Net::Regtest {
            nu8: record
                .upgrades
                .get("nu8")
                .copied()
                .unwrap_or(DEFAULT_NU8_HEIGHT),
        },
        "testnet" => Net::Testnet,
        other => return Err(format!("no replay on {other}")),
    };
    Ok(Env {
        net,
        height: record.height,
        mtp: record.mtp,
    })
}

/// A record's coins. Replay treats every coin as mined: the record's earlier transaction
/// that created an unmined coin is not submitted.
pub fn coin(record: &RecordCoin) -> Result<Coin, String> {
    let (txid, index) = record
        .outpoint
        .split_once(':')
        .ok_or_else(|| format!("bad outpoint {:?}", record.outpoint))?;
    let hash: transaction::Hash = txid
        .parse()
        .map_err(|e| format!("bad txid {txid:?}: {e:?}"))?;
    let index: u32 = index
        .parse()
        .map_err(|e| format!("bad index {index:?}: {e}"))?;
    let entry = hex::decode(&record.entry).map_err(|e| format!("bad entry: {e}"))?;
    let value = zakura_chain::amount::Amount::try_from(record.value).map_err(|e| e.to_string())?;
    let output = match record.kind.as_str() {
        "legacy" => CreatedOutput::Legacy(zakura_chain::transparent::Output::new(
            value,
            zakura_chain::transparent::Script::new(&entry),
        )),
        "pq" => {
            let key: [u8; PQ_LOOKUP_KEY_BYTES] = entry
                .as_slice()
                .try_into()
                .map_err(|_| "a PQ entry is 34 bytes".to_string())?;
            CreatedOutput::Pq(PqOutput {
                value,
                lock: PqLock::from_lookup_key(&key).ok_or("an undefined PQ parameter set")?,
            })
        }
        other => return Err(format!("bad coin kind {other:?}")),
    };
    Ok(Coin {
        outpoint: OutPoint { hash, index },
        output,
        height: Height(record.height),
        coinbase: record.coinbase,
        unmined: false,
    })
}

/// Replays one record through every party.
pub fn replay(record: &Record) -> Result<Replayed, String> {
    let env = env(record)?;
    let start: Vec<Coin> = record.coins.iter().map(coin).collect::<Result<_, _>>()?;
    let mut outcome = Outcome::default();
    let (answers, zakura) = match record.kind.as_str() {
        "tx" => {
            let bytes = hex::decode(&record.bytes).map_err(|e| format!("bad bytes: {e}"))?;
            outcome.extend(compare_parse("parse", &bytes));
            let context = match record.context.as_str() {
                "mempool" => Context::Mempool,
                _ => Context::Block,
            };
            let coinbase = crate::party::zakura::decode(&bytes).is_ok_and(|tx| tx.is_coinbase());
            if start.is_empty() && !coinbase {
                let answers = [
                    ("zakura", ZAKURA.check_tx(&env, &bytes, context)),
                    ("common", COMMON.check_tx(&env, &bytes, context)),
                    ("zcashd", ZCASHD.check_tx(&env, &bytes, context)),
                ];
                let zakura = verdict(&answers[0].1);
                let described = answers
                    .iter()
                    .map(|(p, a)| (*p, format!("rules: {}", a.describe())))
                    .collect();
                outcome.verdicts("rules", &answers);
                (described, zakura)
            } else {
                let answers = [
                    ("zakura", ZAKURA.verify(&env, &bytes, &start, context)),
                    ("common", COMMON.verify(&env, &bytes, &start, context)),
                    ("zcashd", ZCASHD.verify(&env, &bytes, &start, context)),
                ];
                let zakura = verdict(&answers[0].1);
                let described = answers.iter().map(|(p, a)| (*p, a.describe())).collect();
                outcome.verdicts("verdict", &answers);
                (described, zakura)
            }
        }
        "coins" => {
            let ops = record
                .ops
                .iter()
                .map(|op| match op.op.as_str() {
                    "apply" => Ok(CoinOp::Apply {
                        tx: hex::decode(&op.bytes).map_err(|e| format!("bad step bytes: {e}"))?,
                        height: op.height,
                    }),
                    "undo" => Ok(CoinOp::Undo),
                    other => Err(format!("bad step {other:?}")),
                })
                .collect::<Result<Vec<_>, String>>()?;
            outcome.extend(coins::compare(&start, &ops));
            let answers = [
                ("zakura", ZAKURA.coins(&start, &ops)),
                ("zcashd", ZCASHD.coins(&start, &ops)),
            ];
            let zakura = verdict(&answers[0].1);
            let described = answers
                .iter()
                .map(|(p, a)| {
                    let shown = match a {
                        Answer::Accept(sets) => format!(
                            "accept: {} coins after the last step",
                            sets.last().map_or(0, Vec::len)
                        ),
                        other => other.describe(),
                    };
                    (*p, shown)
                })
                .collect();
            (described, zakura)
        }
        other => return Err(format!("no replay for kind {other:?}")),
    };
    Ok(Replayed {
        id: record.id.clone(),
        case: record.case.clone(),
        answers,
        zakura,
        expect_zakura: record.expect.zakura.clone(),
        outcome,
    })
}

/// A record skeleton on the default Regtest chain at the first NU8 block.
fn record(id: String, kind: &str, case: &str, source: String) -> Record {
    Record {
        schema: SCHEMA.to_string(),
        id,
        kind: kind.to_string(),
        network: "regtest".to_string(),
        upgrades: upgrade_names(DEFAULT_NU8_HEIGHT)
            .into_iter()
            .map(|(name, height)| (name.to_string(), height))
            .collect::<BTreeMap<_, _>>(),
        height: DEFAULT_NU8_HEIGHT + 1,
        mtp: MEDIAN_TIME_PAST,
        bytes: String::new(),
        coins: Vec::new(),
        context: "block".to_string(),
        expect: Expect {
            zakura: String::new(),
            zcashd: String::new(),
        },
        case: case.to_string(),
        source,
        pins: Pins {
            zakura: ZAKURA_PIN.to_string(),
            common: COMMON_PIN.to_string(),
            zcashd: None,
        },
        set: None,
        ops: Vec::new(),
    }
}

/// Fills `expect` with Zakura's verdict, the expected verdict of both nodes (D-8 option 1).
fn with_zakura_verdict(mut record: Record) -> Record {
    record.expect.zakura = "accept".into();
    let zakura = replay(&record).ok().and_then(|replayed| replayed.zakura);
    let word = zakura.unwrap_or("reject").to_string();
    record.expect = Expect {
        zakura: word.clone(),
        zcashd: word,
    };
    record
}

/// A raw transaction record.
pub fn tx_record(
    id: String,
    case: &str,
    source: String,
    bytes: &[u8],
    coins: &[Coin],
    context: Context,
) -> Record {
    let mut record = record(id, "tx", case, source);
    record.bytes = hex::encode(bytes);
    record.coins = coins.iter().map(record_coin).collect();
    record.context = context.word().to_string();
    with_zakura_verdict(record)
}

/// A coin sequence record.
pub fn coins_record(
    id: String,
    case: &str,
    source: String,
    start: &[Coin],
    ops: &[CoinOp],
) -> Record {
    let mut record = record(id, "coins", case, source);
    record.coins = start.iter().map(record_coin).collect();
    record.ops = ops
        .iter()
        .map(|op| match op {
            CoinOp::Apply { tx, height } => RecordOp {
                op: "apply".into(),
                bytes: hex::encode(tx),
                height: *height,
            },
            CoinOp::Undo => RecordOp {
                op: "undo".into(),
                bytes: String::new(),
                height: 0,
            },
        })
        .collect();
    with_zakura_verdict(record)
}

/// The v7 version group ID of the run1 campaign's pins (Zakura `8e37f7d735`, Common
/// `ae5f68ebe`), before ZIP 248 drafts moved it.
pub const RUN1_V7_VERSION_GROUP_ID: u32 = 0xFFFF_FFF7;

/// Rewrites a run1 v7 header to the current version group ID, so the input reaches the
/// decoders past the header as it did in run1. Other inputs stay as they are.
pub fn port_run1_v7(data: &[u8]) -> Vec<u8> {
    let mut data = data.to_vec();
    if crate::party::is_v7(&data)
        && data.len() >= 8
        && data[4..8] == RUN1_V7_VERSION_GROUP_ID.to_le_bytes()
    {
        data[4..8].copy_from_slice(&zcash_protocol::constants::V7_VERSION_GROUP_ID.to_le_bytes());
    }
    data
}

/// The run1 targets `--project` converts.
pub const PROJECTORS: [&str; 4] = [
    "v7_tx_roundtrip",
    "pq_tx_diff",
    "pczt_pq_roles",
    "pq_index_reorg",
];

/// Converts one run1 corpus input of `target` into a record, or `None` if the input
/// describes no transaction.
///
/// - `v7_tx_roundtrip` (#13) and `pq_tx_diff` (#18): the input is a raw transaction, with
///   a run1 v7 header ported ([`port_run1_v7`]); the record keeps the prefix Common
///   decodes (`v7_tx_roundtrip` ignores trailing bytes).
/// - `pczt_pq_roles`: the header's low two bits give the number of PQ inputs and bit 7
///   makes every input name the first one's outpoint (`[data[1]; 32]`, index
///   `data[2..6]`), as the target's decoder does. The record is a v7 transaction spending
///   those outpoints, each a PQ coin committed to `OP_TRUE`.
/// - `pq_index_reorg` (#20): the input seeds [`coins::sequence`] as entropy. The target
///   drove `zakura-state`, which `nu8x_coins` does not model, so the steps differ.
pub fn project(target: &str, name: &str, data: &[u8]) -> Result<Option<Record>, String> {
    let id = format!("{target}-{name}");
    let source = format!("run1 {target}/{name}");
    Ok(match target {
        "v7_tx_roundtrip" | "pq_tx_diff" => {
            let data = &port_run1_v7(data)[..];
            let mut cursor = std::io::Cursor::new(data);
            let bytes = match zcash_primitives::transaction::Transaction::read(
                &mut cursor,
                zcash_protocol::consensus::BranchId::Nu8,
            ) {
                Ok(_) => &data[..cursor.position() as usize],
                Err(_) => data,
            };
            Some(tx_record(id, "case-183", source, bytes, &[], Context::Block))
        }
        "pczt_pq_roles" => pczt_pq_roles(data).map(|(bytes, coins)| {
            tx_record(id, "case-35", source, &bytes, &coins, Context::Block)
        }),
        "pq_index_reorg" => {
            let (start, ops) = coins::sequence(data);
            (!ops.is_empty()).then(|| coins_record(id, "case-134", source, &start, &ops))
        }
        other => {
            return Err(format!(
                "no projector for {other}; projectors: {}. Other run1 corpora seed nu8x targets as entropy",
                PROJECTORS.join(", ")
            ))
        }
    })
}

/// The transaction and coins of a `pczt_pq_roles` input.
fn pczt_pq_roles(data: &[u8]) -> Option<(Vec<u8>, Vec<Coin>)> {
    let header = *data.first()?;
    let n_in = usize::from(header & 3);
    if n_in == 0 {
        return None;
    }
    let duplicate = header & 0x80 != 0;
    let first_txid = [*data.get(1).unwrap_or(&0); 32];
    let mut index = [0u8; 4];
    for (k, byte) in index.iter_mut().enumerate() {
        *byte = *data.get(2 + k).unwrap_or(&0);
    }
    let first = OutPoint {
        hash: transaction::Hash(first_txid),
        index: u32::from_le_bytes(index),
    };
    let body = [0x51];
    let mut spend = Spend::v7(op_true_p2sh());
    spend.fee = Fee::Exact(10_000);
    let mut coins = Vec::new();
    for i in 0..n_in {
        let outpoint = if i == 0 || duplicate {
            first
        } else {
            OutPoint {
                hash: transaction::Hash([0x35 + i as u8; 32]),
                index: i as u32,
            }
        };
        let coin = Coin {
            outpoint,
            output: CreatedOutput::Pq(PqOutput {
                value: zakura_chain::amount::Amount::try_from(1_000_000).expect("valid"),
                lock: pq_lock(&body),
            }),
            height: Height(1),
            coinbase: false,
            unmined: false,
        };
        coins.push(coin.clone());
        spend.pq_inputs.push((
            coin,
            PqSigner::Body {
                body: body.to_vec(),
                keys: Vec::new(),
            },
        ));
    }
    spend
        .outputs
        .push(output(100_000, op_true_p2sh().as_raw_bytes()).ok()?);
    let tx = spend.build().ok()?;
    Some((
        tx.zcash_serialize_to_vec()
            .expect("writing to a vector succeeds"),
        coins,
    ))
}

/// The pq-fuzz repository root, from this crate's directory.
pub fn repo_root() -> &'static Path {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
}

/// The four reproducers of `fuzz-plan.md` A.4 (tier 4), as records with the verdicts
/// `cases.md` gives: case-4 reject, case-35 reject, case-131 reject, case-134 accept.
pub fn reproducers() -> Result<Vec<Record>, String> {
    let root = repo_root().join("reproducers");
    let read = |path: &str| std::fs::read(root.join(path)).map_err(|e| format!("{path}: {e}"));
    let mut records = Vec::new();
    let expect = |mut record: Record, word: &str| {
        record.expect = Expect {
            zakura: word.into(),
            zcashd: word.into(),
        };
        record
    };
    let path = "common/repro_ff_common_01_v6_orchard_pre_nu63_branch.bin";
    let bytes = read(path)?;
    let mut case_4 = record(
        "case-4".into(),
        "tx",
        "case-4",
        format!("reproducers/{path}"),
    );
    case_4.bytes = hex::encode(&bytes);
    records.push(expect(case_4, "reject"));

    let path = "common/repro_common3_duplicate_prevout.bin";
    let (bytes, coins) =
        pczt_pq_roles(&read(path)?).ok_or("the case-35 reproducer builds no transaction")?;
    let mut case_35 = record(
        "case-35".into(),
        "tx",
        "case-35",
        format!("reproducers/{path}"),
    );
    case_35.bytes = hex::encode(&bytes);
    case_35.coins = coins.iter().map(record_coin).collect();
    records.push(expect(case_35, "reject"));

    let path = "zakura/v7_coinbase_height_gt_i32max_boundary_100b.bin";
    let bytes = port_run1_v7(&read(path)?);
    let mut case_131 = record(
        "case-131".into(),
        "tx",
        "case-131",
        format!("reproducers/{path}"),
    );
    case_131.bytes = hex::encode(&bytes);
    records.push(expect(case_131, "reject"));

    // The reproducer drives pq_index_reorg's zakura-state model; its steps, as the file
    // name and run1 triage describe them, are `coins::rollback_spend`.
    let path = "zakura/minimized_nb1_zero_value_rollback.bin";
    read(path)?;
    let (start, ops) = coins::rollback_spend();
    let mut case_134 = record(
        "case-134".into(),
        "coins",
        "case-134",
        format!("reproducers/{path}"),
    );
    case_134.coins = start.iter().map(record_coin).collect();
    case_134.ops = coins_record(String::new(), "", String::new(), &start, &ops).ops;
    records.push(expect(case_134, "accept"));
    Ok(records)
}
