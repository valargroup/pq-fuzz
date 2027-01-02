//! Whole-block sets: blocks of exactly 2,000,000 and 2,000,001 bytes filled with PQ inputs,
//! a block holding one 320,001-byte transaction (case-124), and a block with every
//! transaction version (case-130).
//!
//! A set's first member is its v7 coinbase. Block bytes are the 1,487-byte header, the
//! transaction count and the transactions, so `fz-peer`'s crafter must keep the coinbase's
//! size when it rebuilds the coinbase for its chain.

use zakura_chain::{
    serialization::ZcashSerialize, transaction::Transaction, transparent::PqOutput,
};

use super::{
    block_overhead, case, coinbase,
    script::{op_true_p2sh, pq_lock, push, PqKey, OP_RETURN},
    tx::{amount, output, Fee, LegacySigner, PqSigner, Spend, Version},
    Case, Ctx, Error, Expected, Result, SetInfo, Step,
};
use crate::zakura::{self, Coin, Verdict};

/// The PQ inputs of each filling transaction.
const INPUTS_PER_TX: usize = 12;
/// About the bytes of one single-key PQ input (Common's builder test: 7,903).
const PQ_INPUT_BYTES: u64 = 7_903;

fn size(tx: &Transaction) -> u64 {
    tx.zcash_serialized_size() as u64
}

/// Zakura's fee for `tx` spending `coins`.
fn fee(ctx: &Ctx, tx: &Transaction, coins: &[Coin]) -> Result<i64> {
    match zakura::verify_in_block(&ctx.network, tx, coins, ctx.height()) {
        Verdict::Accept { fee, .. } => Ok(fee.unwrap_or(0)),
        Verdict::Reject(error) => Err(Error::new(format!("a set member is invalid: {error}"))),
    }
}

/// `OP_RETURN` with a push of `len` bytes.
fn op_return(len: usize) -> Vec<u8> {
    let mut script = vec![OP_RETURN];
    script.extend(push(&vec![0x5a; len]));
    script
}

/// Rebuilds `make(len)` until the transaction is exactly `bytes` long. The size grows with
/// `len`, with small jumps where a length prefix grows, so a few rounds settle it.
fn sized(bytes: u64, make: &mut dyn FnMut(usize) -> Result<Transaction>) -> Result<Transaction> {
    let mut len = 0usize;
    for _ in 0..8 {
        let tx = make(len)?;
        let have = size(&tx);
        if have == bytes {
            return Ok(tx);
        }
        let step = bytes as i64 - have as i64;
        let next = len as i64 + step;
        if next < 0 {
            return Err(Error::new(format!(
                "{bytes} bytes is smaller than the base transaction"
            )));
        }
        // Step one byte at a time near a prefix boundary, where a full step overshoots.
        len = if next as usize == len {
            len + 1
        } else {
            next as usize
        };
    }
    Err(Error::new(format!(
        "no OP_RETURN length makes a {bytes}-byte transaction"
    )))
}

/// Adds a set of `members` (coinbase first) as steps.
fn push_set(
    steps: &mut Vec<Step>,
    id: &str,
    members: Vec<(String, Transaction, Vec<Coin>)>,
    expect: Expected,
    note: String,
) {
    let set = SetInfo {
        id: id.to_string(),
        expect,
        note,
    };
    for (label, tx, coins) in members {
        let mut step = Step::accept(format!("{id}-{label}"), tx, coins);
        step.set = Some(set.clone());
        steps.push(step);
    }
}

/// case-124: blocks of exactly 2,000,000 and 2,000,001 bytes, filled with single-key PQ
/// spends and topped up by one `OP_RETURN` transaction.
fn full_block(ctx: &mut Ctx) -> Result<Vec<Step>> {
    let target = zakura::MAX_BLOCK_BYTES;
    // Leave room for the coinbase, the top-up and the transaction overheads.
    let inputs = ((target - 12_000) / PQ_INPUT_BYTES) as usize;
    let txs = inputs.div_ceil(INPUTS_PER_TX);
    let keys: Vec<PqKey> = (0..txs as u64).map(|n| ctx.pq_key(100 + n)).collect();
    let mut pq = Vec::new();
    for i in 0..inputs {
        pq.push(PqOutput {
            value: amount(100_000)?,
            lock: pq_lock(&keys[i / INPUTS_PER_TX].single_body()?),
        });
    }
    let (fund, _, pq_coins) = super::fund(ctx, "fund", Vec::new(), pq)?;
    let mut steps = vec![fund];

    let mut members = Vec::new();
    let mut fees = 0;
    for (n, chunk) in pq_coins.chunks(INPUTS_PER_TX).enumerate() {
        let mut spend = Spend::v7(op_true_p2sh());
        for coin in chunk {
            spend
                .pq_inputs
                .push((coin.clone(), PqSigner::Single(&keys[n])));
        }
        let tx = spend.build()?;
        fees += fee(ctx, &tx, chunk)?;
        members.push((format!("pq-{n}"), tx, chunk.to_vec()));
    }
    // The top-up pays a fixed fee, so the coinbase is the same for both sizes.
    const TOP_UP_FEE: i64 = 1_000;
    let coinbase = coinbase::v7(ctx, fees + TOP_UP_FEE, Vec::new())?;
    let top_up_coin = ctx.coins.take()?;
    let count = members.len() + 2;
    let filled: u64 = block_overhead(count)
        + size(&coinbase)
        + members.iter().map(|(_, tx, _)| size(tx)).sum::<u64>();

    for (bytes, expect) in [(target, Expected::Accept), (target + 1, Expected::Reject)] {
        let mut make = |len: usize| {
            let mut spend = Spend::v7(op_true_p2sh());
            spend.fee = Fee::Exact(TOP_UP_FEE);
            spend
                .inputs
                .push((top_up_coin.clone(), LegacySigner::OpTrue));
            spend.outputs.push(output(0, &op_return(len))?);
            spend.build()
        };
        let top_up = sized(bytes - filled, &mut make)?;
        let mut set = vec![("coinbase".to_string(), coinbase.clone(), Vec::new())];
        set.extend(members.iter().cloned());
        set.push(("top-up".to_string(), top_up, vec![top_up_coin.clone()]));
        push_set(
            &mut steps,
            &format!("block-{bytes}"),
            set,
            expect,
            format!("{bytes} block bytes, {inputs} single-key PQ inputs"),
        );
    }

    // One 320,001-byte transaction, over the mempool limit but valid in a block.
    let big_inputs = 40;
    let big_keys: Vec<PqKey> = (0..1).map(|n| ctx.pq_key(200 + n)).collect();
    let pq = (0..big_inputs)
        .map(|_| {
            Ok(PqOutput {
                value: amount(100_000)?,
                lock: pq_lock(&big_keys[0].single_body()?),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let (big_fund, _, big_coins) = super::fund(ctx, "fund-big", Vec::new(), pq)?;
    steps.push(big_fund);
    let mut make = |len: usize| {
        let mut spend = Spend::v7(op_true_p2sh());
        for coin in &big_coins {
            spend
                .pq_inputs
                .push((coin.clone(), PqSigner::Single(&big_keys[0])));
        }
        spend.outputs.push(output(0, &op_return(len))?);
        spend.build()
    };
    let big = sized(320_001, &mut make)?;
    let big_fee = fee(ctx, &big, &big_coins)?;
    let coinbase = coinbase::v7(ctx, big_fee, Vec::new())?;
    push_set(
        &mut steps,
        "tx-320001",
        vec![
            ("coinbase".to_string(), coinbase, Vec::new()),
            ("big".to_string(), big, big_coins),
        ],
        Expected::Accept,
        "one 320,001-byte transaction".to_string(),
    );
    Ok(steps)
}

/// case-130: one block with v5, v6 and v7 non-coinbase transactions and a v7 coinbase that
/// collects their fees.
fn every_version_block(ctx: &mut Ctx) -> Result<Vec<Step>> {
    let key = ctx.legacy_key(0);
    let outputs = (0..3)
        .map(|_| output(1_000_000, &key.p2pkh()))
        .collect::<Result<Vec<_>>>()?;
    let (fund, coins, _) = super::fund(ctx, "fund", outputs, Vec::new())?;
    let mut steps = vec![fund];
    let mut members = Vec::new();
    let mut fees = 0;
    for (coin, (version, name)) in coins.into_iter().zip([
        (Version::V5, "v5"),
        (Version::V6, "v6"),
        (Version::V7, "v7"),
    ]) {
        let mut spend = Spend::v7(op_true_p2sh()).with_version(version);
        spend.inputs.push((coin.clone(), LegacySigner::P2pkh(&key)));
        let tx = spend.build()?;
        fees += fee(ctx, &tx, std::slice::from_ref(&coin))?;
        members.push((name.to_string(), tx, vec![coin]));
    }
    let coinbase = coinbase::v7(ctx, fees, Vec::new())?;
    let mut set = vec![("coinbase".to_string(), coinbase, Vec::new())];
    set.extend(members);
    push_set(
        &mut steps,
        "every-version",
        set,
        Expected::Accept,
        format!("v5, v6 and v7 spends; the coinbase collects their {fees} zatoshis of fees"),
    );
    Ok(steps)
}

/// The builders of this module.
pub fn cases() -> Vec<Case> {
    vec![
        case(
            "full-block",
            "case-124",
            "blocks of 2,000,000 and 2,000,001 bytes of single-key PQ spends, and a block with one 320,001-byte transaction",
            full_block,
        ),
        case(
            "every-version-block",
            "case-130",
            "one block with v5, v6 and v7 transactions and a v7 coinbase",
            every_version_block,
        ),
    ]
}

#[cfg(test)]
mod tests {
    use crate::gen::{
        sets,
        test_support::{check, test_ctx},
    };

    #[test]
    fn every_version_block_is_accepted() {
        let outcomes = check("every-version-block");
        let summary = sets(&test_ctx(), &outcomes);
        assert_eq!(summary.len(), 1);
        assert!(summary[0].accepted);
        // The coinbase claims the three spends' fees, so a block with other fees fails.
        let ctx = test_ctx();
        let coinbase = &outcomes[1].step.tx;
        assert!(coinbase.is_coinbase());
        assert_eq!(
            crate::zakura::coinbase_error(&ctx.network, ctx.height(), coinbase, 2_400),
            None
        );
        assert!(
            crate::zakura::coinbase_error(&ctx.network, ctx.height(), coinbase, 2_500).is_some()
        );
    }

    #[test]
    fn blocks_stop_at_2000000_bytes() {
        let outcomes = check("full-block");
        let summary = sets(&test_ctx(), &outcomes);
        let verdicts: Vec<(String, u64, bool)> = summary
            .iter()
            .map(|s| (s.id.clone(), s.block_bytes, s.accepted))
            .collect();
        assert_eq!(
            verdicts,
            vec![
                ("block-2000000".to_string(), 2_000_000, true),
                ("block-2000001".to_string(), 2_000_001, false),
                ("tx-320001".to_string(), verdicts[2].1, true),
            ]
        );
        let big = outcomes
            .iter()
            .find(|o| o.step.label == "tx-320001-big")
            .unwrap();
        assert_eq!(big.step.tx.zcash_serialized_size(), 320_001);
    }

    use zakura_chain::serialization::ZcashSerialize;
}
