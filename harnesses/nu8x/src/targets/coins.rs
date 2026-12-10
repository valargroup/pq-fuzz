//! `nu8x_coins` (reuses pq-fuzz #20 `pq_index_reorg`; case-31, case-34, case-38, case-134,
//! case-157, case-158, case-160, oracle S): a sequence of applied and undone transactions
//! over a starting coin set. After every step the spendable coins of both parties must
//! agree: Zakura's (a model over its transaction types, `party::zakura`) and
//! zcashd-compat's flushed and reloaded coin database. zcashd-compat's PQ coins wait for
//! `coins-1`.
//!
//! The transactions spend `OP_TRUE` legacy coins and PQ coins committed to `OP_TRUE`, so no
//! signature is needed, and create legacy, `OP_RETURN`, and PQ outputs of any value,
//! zero included (case-134).

use zakura_chain::{
    amount::Amount,
    block::Height,
    serialization::ZcashSerialize,
    transparent::{OutPoint, PqOutput},
};

use super::Reader;
use crate::{
    gen::{
        script::{op_true_p2sh, pq_lock},
        tx::{output, Fee, LegacySigner, PqSigner, Spend, Version},
    },
    party::{zakura::ZAKURA, zcashd, zcashd::ZCASHD, Answer, CoinOp, Outcome, Party, SetCoin},
    zakura::{created_coins, legacy_coin, Coin},
};

/// The PQ body every coin of this target commits to: `OP_TRUE`.
const BODY: [u8; 1] = [0x51];

/// The target.
pub fn coins(data: &[u8]) -> Outcome {
    let (start, ops) = sequence(data);
    compare(&start, &ops)
}

/// Compares the coin sets of both parties after each of `ops`.
pub fn compare(start: &[Coin], ops: &[CoinOp]) -> Outcome {
    let mut outcome = Outcome::default();
    if ops.is_empty() {
        return outcome;
    }
    let zakura = ZAKURA.coins(start, ops);
    let zcashd = ZCASHD.coins(start, ops);
    outcome.require(
        "zcashd-compat never aborts",
        !zcashd::aborted(&zcashd),
        zcashd.describe(),
    );
    if let Answer::Skip(reason) = &zcashd {
        outcome.skip("coins", format!("zcashd: {reason}"));
    }
    match (&zakura, &zcashd) {
        (Answer::Accept(z), Answer::Accept(d)) => {
            for (step, (z, d)) in z.iter().zip(d).enumerate() {
                outcome.values(
                    &format!("coins after step {step}"),
                    &[("zakura", Some(z)), ("zcashd", Some(d))],
                );
            }
        }
        _ => outcome.verdicts("coin sequence", &[("zakura", zakura), ("zcashd", zcashd)]),
    }
    outcome
}

/// Decodes a starting set and one to eight steps from fuzz bytes. Every applied transaction
/// spends coins the sequence holds at that step, so both parties can apply it.
pub fn sequence(data: &[u8]) -> (Vec<Coin>, Vec<CoinOp>) {
    let mut r = Reader::new(data);
    let mut height = 10;
    let start: Vec<Coin> = (0..1 + u32::from(r.small(3)))
        .map(|i| {
            let mut hash = [0u8; 32];
            hash[..4].copy_from_slice(&r.u32().to_le_bytes());
            hash[31] = 0xc0 | i as u8;
            let outpoint = OutPoint {
                hash: zakura_chain::transaction::Hash(hash),
                index: i,
            };
            let value = 1_000_000 + i64::from(r.below(1_000_000));
            if r.small(4) == 3 {
                Coin {
                    outpoint,
                    output: zakura_chain::transparent::CreatedOutput::Pq(PqOutput {
                        value: Amount::try_from(value).expect("valid"),
                        lock: pq_lock(&BODY),
                    }),
                    height: Height(1 + i),
                    coinbase: false,
                    unmined: false,
                }
            } else {
                legacy_coin(
                    outpoint,
                    value,
                    op_true_p2sh().as_raw_bytes(),
                    Height(1 + i),
                )
            }
        })
        .collect();
    let mut available = start.clone();
    let mut undo: Vec<(Vec<Coin>, Vec<OutPoint>)> = Vec::new();
    let mut ops = Vec::new();
    for _ in 0..1 + r.small(8) {
        // A zero byte applies, so that the zeros past the end of short inputs still build
        // a sequence.
        if r.small(4) == 3 {
            if let Some((removed, added)) = undo.pop() {
                available.retain(|coin| !added.contains(&coin.outpoint));
                available.extend(removed);
                ops.push(CoinOp::Undo);
                height -= 1;
            }
            continue;
        }
        if available.is_empty() {
            break;
        }
        let Some((tx, spent)) = spend(&mut r, &available) else {
            continue;
        };
        let created: Vec<Coin> = created_coins(&tx, Height(height), false)
            .into_iter()
            .filter(|coin| match &coin.output {
                zakura_chain::transparent::CreatedOutput::Legacy(output) => {
                    !crate::party::zakura::is_unspendable(output.lock_script.as_raw_bytes())
                }
                _ => true,
            })
            .collect();
        let removed: Vec<Coin> = available
            .iter()
            .filter(|coin| spent.contains(&coin.outpoint))
            .cloned()
            .collect();
        available.retain(|coin| !spent.contains(&coin.outpoint));
        undo.push((removed, created.iter().map(|coin| coin.outpoint).collect()));
        available.extend(created);
        ops.push(CoinOp::Apply {
            tx: tx
                .zcash_serialize_to_vec()
                .expect("writing to a vector succeeds"),
            height,
        });
        height += 1;
    }
    (start, ops)
}

/// A transaction that spends one or two `available` coins.
fn spend(
    r: &mut Reader,
    available: &[Coin],
) -> Option<(zakura_chain::transaction::Transaction, Vec<OutPoint>)> {
    let mut chosen = vec![usize::from(r.u8()) % available.len()];
    if available.len() > 1 && r.bool() {
        let second = usize::from(r.u8()) % available.len();
        if second != chosen[0] {
            chosen.push(second);
        }
    }
    let mut spend = Spend::v7(op_true_p2sh()).with_version(Version::V7);
    spend.fee = Fee::Exact(1_000);
    for &k in &chosen {
        let coin = available[k].clone();
        if coin.is_pq() {
            spend.pq_inputs.push((
                coin,
                PqSigner::Body {
                    body: BODY.to_vec(),
                    keys: Vec::new(),
                },
            ));
        } else {
            spend.inputs.push((coin, LegacySigner::OpTrue));
        }
    }
    for _ in 0..r.small(3) {
        let value = if r.small(4) == 0 {
            0
        } else {
            i64::from(r.below(100_000))
        };
        spend.pq_outputs.push(PqOutput {
            value: Amount::try_from(value).ok()?,
            lock: pq_lock(&BODY),
        });
    }
    if r.small(4) == 0 {
        spend.outputs.push(output(0, &[0x6a, 0x01, r.u8()]).ok()?);
    }
    // A legacy-only spend may be v5, which zcashd-compat's coin database applies before
    // codec-1 lands.
    if spend.pq_inputs.is_empty() && spend.pq_outputs.is_empty() && !r.bool() {
        spend.version = Version::V5;
    }
    let spent = chosen.iter().map(|&k| available[k].outpoint).collect();
    Some((spend.build().ok()?, spent))
}

/// case-134 (`minimized_nb1_zero_value_rollback.bin`, pq-fuzz #20 `pq_index_reorg`): a transaction that
/// creates a zero-value PQ output is applied, undone, and applied again; then a second
/// transaction spends that output. Returns the starting set and the steps.
pub fn rollback_spend() -> (Vec<Coin>, Vec<CoinOp>) {
    let funding = legacy_coin(
        OutPoint {
            hash: zakura_chain::transaction::Hash([0x34; 32]),
            index: 0,
        },
        1_000_000,
        op_true_p2sh().as_raw_bytes(),
        Height(1),
    );
    let mut first = Spend::v7(op_true_p2sh());
    first.fee = Fee::Exact(1_000);
    first.inputs.push((funding.clone(), LegacySigner::OpTrue));
    first.pq_outputs.push(PqOutput {
        value: Amount::zero(),
        lock: pq_lock(&BODY),
    });
    let first = first.build().expect("the zero-value funding builds");
    let zero = created_coins(&first, Height(10), false)
        .into_iter()
        .find(|coin| coin.is_pq())
        .expect("a PQ output");
    let mut second = Spend::v7(op_true_p2sh());
    second.change = None;
    second.fee = Fee::Exact(0);
    second.pq_inputs.push((
        zero,
        PqSigner::Body {
            body: BODY.to_vec(),
            keys: Vec::new(),
        },
    ));
    second
        .outputs
        .push(output(0, &[0x6a]).expect("an OP_RETURN output"));
    let second = second.build().expect("the zero-value spend builds");
    let bytes = |tx: &zakura_chain::transaction::Transaction| {
        tx.zcash_serialize_to_vec()
            .expect("writing to a vector succeeds")
    };
    let ops = vec![
        CoinOp::Apply {
            tx: bytes(&first),
            height: 10,
        },
        CoinOp::Undo,
        CoinOp::Apply {
            tx: bytes(&first),
            height: 10,
        },
        CoinOp::Apply {
            tx: bytes(&second),
            height: 11,
        },
    ];
    (vec![funding], ops)
}

/// Whether the zero-value PQ coin of [`rollback_spend`] is gone after the last step.
pub fn rollback_spend_accepted(sets: &[Vec<SetCoin>]) -> bool {
    sets.len() == 4
        && sets[2].iter().any(|coin| coin.pq && coin.value == 0)
        && !sets[3].iter().any(|coin| coin.pq)
}
