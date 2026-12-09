//! Transaction cases in mode A: each script funds a case's coins from zakurad's `OP_TRUE`
//! coinbases, submits the case's transactions to both nodes' `sendrawtransaction`, and
//! mines with zakurad's `generate`. Oracles: `V` per transaction, `M` after the
//! submissions, and `S`, `L` and the RPC map after every block.
//!
//! The block-context half of a case (a block that zakurad would not mine from its mempool)
//! is `fz-peer`'s crafter's; the scripts here cover the mempool half and every block
//! zakurad mines.

use anyhow::{ensure, Result};

use super::{script, Script, NU8_RULES, NU8_TX};
use crate::{
    ctx::Ctx,
    packages::Package::*,
    tools::{self, BuiltTx},
};

/// Defines a script body that runs pqnet-smoke cases at tip H - 1.
macro_rules! smoke_body {
    ($name:ident, [$($case:literal),* $(,)?]) => {
        fn $name(ctx: &mut Ctx) -> Result<()> {
            ctx.mine_to_nu8()?;
            ctx.smokes(&[$($case),*])
        }
    };
}

/// Defines a script body that runs `nu8x-gen` builders at tip H - 1, each with `$coins`
/// funded coins.
macro_rules! gen_body {
    ($name:ident, $coins:literal, [$($builder:literal),* $(,)?]) => {
        fn $name(ctx: &mut Ctx) -> Result<()> {
            ctx.mine_to_nu8()?;
            for builder in [$($builder),*] {
                ctx.gen(builder, $coins)?;
            }
            Ok(())
        }
    };
}

// case-2: v5 and v6 at H and at H + 1.
fn v5_v6_at_nu8(ctx: &mut Ctx) -> Result<()> {
    ctx.mine_to_nu8()?;
    for _ in 0..2 {
        ctx.gen("v5-at-nu8", 4)?;
        ctx.gen("v6-at-nu8", 4)?;
    }
    Ok(())
}

/// Builds a v5 spend of a mature `OP_TRUE` coin for the next block.
fn legacy_tx(ctx: &mut Ctx) -> Result<BuiltTx> {
    let coin = ctx.take_coinbase(1)?.remove(0);
    ctx.legacy_spend(&coin)
}

// case-3: v5 built for H - 1 (NU7 branch ID) offered for block H.
fn stale_branch(ctx: &mut Ctx) -> Result<()> {
    let h = ctx.h();
    ctx.mine_to(h - 2)?;
    let mut stale = legacy_tx(ctx)?;
    stale.label = "v5-nu7-branch-at-h".into();
    ctx.mine(1)?;
    let submitted = ctx.submit_all(&[stale])?;
    ctx.mine_submitted(&submitted)?;
    // The control: the same build at the right height.
    let fresh = legacy_tx(ctx)?;
    let submitted = ctx.submit_all(&[fresh])?;
    ctx.mine_submitted(&submitted)
}

// case-5: every pqnet-smoke case Zakura accepts, mined at H.
smoke_body!(
    v7_at_nu8,
    [
        "single-valid",
        "op-true-spend",
        "mixed-legacy-and-pq",
        "multi-2of3-valid",
        "multi-2of3-keys-1-3",
        "multi-15of15-valid",
        "multi-16of16-valid",
        "multi-20of20-valid",
        "multi-20of20-two-inputs",
        "multi-2of21-valid",
        "multi-2of200-valid",
        "locktime-pq-final",
        "budget-floor-at",
        "opcode-bytes-in-data",
        "pushes-1000",
        "stack-depth-1000",
        "large-arg-permitted-ops",
        "input-script-standard-max",
        "tx-mempool-max",
        "dup-520",
    ]
);

// case-11: the presence matrix. Masks with shielded bundles need funded notes.
fn presence(ctx: &mut Ctx) -> Result<()> {
    ctx.mine_to_nu8()?;
    let mut blocked = Vec::new();
    for mask in 0..16 {
        match ctx.gen(&format!("presence-{mask}"), 2) {
            Ok(_) => {}
            Err(error) if error.is::<crate::ctx::Blocked>() => blocked.push(mask),
            Err(error) => return Err(error),
        }
    }
    ensure!(
        blocked.is_empty(),
        crate::ctx::Blocked(format!(
            "presence masks {blocked:?} need funded shielded notes (fz-gen)"
        ))
    );
    Ok(())
}

// case-26: covered through the wallet: every slot the wallet signs must write `01 00`,
// which zakurad checks when it parses the wallet's transactions (W).
fn sighash_info(ctx: &mut Ctx) -> Result<()> {
    super::wallet::pq_send_round_trip(ctx)
}

gen_body!(legacy_kinds, 6, ["legacy-kinds"]);
smoke_body!(pq_output_value, ["pq-output-dust", "pq-output-min"]);

// case-31: a funding transaction with legacy change at 0 and two PQ coins at 1 and 2; each
// PQ input names (txid, n + j). pq-input-spends-legacy names (txid, j < n).
fn outpoint_numbering(ctx: &mut Ctx) -> Result<()> {
    ctx.mine_to_nu8()?;
    let seed = ctx.next_seed();
    let funding = tools::smoke_address(&ctx.pair.bins.pqnet_smoke, "single-valid", seed)?;
    let address = funding.address.clone().unwrap_or_default();
    let coins = ctx.fund(&address, 2, funding.value)?;
    for coin in coins.iter().rev() {
        let txs = tools::smoke_build(
            &ctx.pair.bins.pqnet_smoke,
            "single-valid",
            seed,
            std::slice::from_ref(coin),
            None,
        )?;
        let submitted = ctx.submit_all(&txs)?;
        ctx.mine_submitted(&submitted)?;
    }
    ctx.smoke("pq-input-spends-legacy", None)?;
    Ok(())
}

smoke_body!(legacy_spends_pq, ["legacy-input-spends-pq"]);
smoke_body!(pq_spends_legacy, ["pq-input-spends-legacy"]);
smoke_body!(v5_spends_pq, ["v5-spends-pq"]);
smoke_body!(
    spent_twice,
    ["same-coin-legacy-and-pq", "pq-input-repeated"]
);

// case-36: a PQ coin created, zcashd-compat restarted, then spent; and spent k blocks
// later.
fn coin_cache(ctx: &mut Ctx) -> Result<()> {
    ctx.mine_to_nu8()?;
    for (restart, wait) in [(true, 0), (false, 5), (true, 5)] {
        let seed = ctx.next_seed();
        let funding = tools::smoke_address(&ctx.pair.bins.pqnet_smoke, "single-valid", seed)?;
        let coins = ctx.fund(
            &funding.address.clone().unwrap_or_default(),
            1,
            funding.value,
        )?;
        if restart {
            ctx.restart()?;
        }
        if wait > 0 {
            ctx.mine(wait)?;
        }
        let txs = tools::smoke_build(
            &ctx.pair.bins.pqnet_smoke,
            "single-valid",
            seed,
            &coins,
            None,
        )?;
        let submitted = ctx.submit_all(&txs)?;
        ensure!(
            submitted.iter().all(|item| item.zakura.accepted()),
            "zakurad refused the spend"
        );
        ctx.mine_submitted(&submitted)?;
    }
    Ok(())
}

smoke_body!(
    max_money,
    ["pq-outputs-over-max-money", "mixed-outputs-over-max-money"]
);
smoke_body!(pq_only, ["single-valid", "multi-2of3-valid"]);
gen_body!(pq_chain, 2, ["pq-package"]);
smoke_body!(single_key, ["single-valid"]);
smoke_body!(non_push, ["input-op-reserved"]);
smoke_body!(commitment_mismatch, ["single-wrong-body"]);
smoke_body!(
    size_limits,
    [
        "input-script-standard-max",
        "input-script-standard-over",
        "tx-mempool-max",
        "tx-mempool-over",
    ]
);
smoke_body!(
    push_count,
    [
        "pushes-1000",
        "pushes-1001",
        "stack-depth-1000",
        "stack-depth-1001"
    ]
);
smoke_body!(
    op_count,
    ["multi-2of200-valid", "multi-2of201-too-many-ops"]
);
smoke_body!(final_stack, ["op-true-spend"]);
smoke_body!(
    operand_520,
    [
        "dup-520",
        "dup-521",
        "ifdup-520",
        "ifdup-521",
        "sha256-520",
        "sha256-521",
        "hash256-520",
        "hash256-521",
        "equal-520",
        "equal-521",
        "equalverify-520",
        "equalverify-521",
        "verify-520",
        "verify-521",
        "swap-520",
        "swap-521",
        "rot-520",
        "rot-521",
        "2swap-520",
        "2swap-521",
        "2rot-520",
        "2rot-521",
        "roll-520",
        "roll-521",
    ]
);

// case-58 and case-117: lock times at the boundary.
fn lock_times(ctx: &mut Ctx) -> Result<()> {
    ctx.mine_to_nu8()?;
    ctx.smokes(&["locktime-pq-nonfinal", "locktime-pq-final"])?;
    // Final for the next block (lock height below it), then one block too early.
    let tip = ctx.tip()?;
    ctx.smoke("locktime-at-height", Some(tip))?;
    let tip = ctx.tip()?;
    ctx.smoke("locktime-at-height", Some(tip + 1))?;
    Ok(())
}

smoke_body!(opcode_bytes, ["opcode-bytes-in-data"]);
smoke_body!(
    threshold,
    [
        "multi-2of3-valid",
        "multi-2of3-keys-1-3",
        "multi-2of3-one-sig",
        "multi-2of3-three-sigs",
        "multi-2of3-outsider-third",
        "multi-2of3-swapped",
        "multi-15of15-valid",
        "multi-16of16-valid",
        "multi-20of20-valid",
        "multi-20of20-two-inputs",
        "multi-21of21-too-many-checks",
        "multi-2of21-valid",
        "multi-2of200-valid",
    ]
);
smoke_body!(budget, ["budget-floor-under", "budget-floor-at"]);
smoke_body!(
    signature_length,
    [
        "single-empty-sig",
        "single-truncated-sig",
        "single-suffixed-signature",
        "single-sighash-none",
        "single-corrupted-sig",
    ]
);
smoke_body!(noncanonical_sig, ["witness-retry"]);
smoke_body!(
    wrong_message,
    [
        "other-coin-value",
        "single-wrong-digest",
        "single-wrong-context"
    ]
);
smoke_body!(reuse, ["pq-reused-signature"]);
smoke_body!(wrong_key, ["single-outsider-signs"]);
smoke_body!(mixed, ["mixed-legacy-and-pq"]);
gen_body!(all_pools, 4, ["all-pools"]);
gen_body!(pq_shielded, 4, ["pq-to-ironwood", "shielded-to-pq"]);

// case-87 (c): a zero-fee v5 spend relayed to both mempools. (a) and (b) are blocks that
// zakurad does not mine from its mempool, so they are `fz-peer`'s.
fn zero_fee(ctx: &mut Ctx) -> Result<()> {
    ctx.mine_to_nu8()?;
    let coin = ctx.take_coinbase(1)?.remove(0);
    #[allow(clippy::cast_precision_loss)]
    let amount = coin.value as f64 / 100_000_000.0;
    let raw = ctx.pair.zcashd.call(
        "createrawtransaction",
        serde_json::json!([[{"txid": coin.txid, "vout": coin.index}], {crate::config::OP_TRUE_ADDRESS: amount}]),
    )?;
    let raw = tools::fill_op_true_unlock(raw.as_str().unwrap_or_default())?;
    let tx = BuiltTx {
        label: "v5-zero-fee".into(),
        txid: String::new(),
        raw,
        expect: Some("reject".into()),
        set: None,
    };
    let submitted = ctx.submit_all(&[tx])?;
    ctx.mine_submitted(&submitted)
}

smoke_body!(
    fee_mismatch,
    [
        "fee-mismatch",
        "fee-understated",
        "deltas-unbalanced",
        "fee-delta-positive"
    ]
);
gen_body!(nsm_remove, 4, ["nsm-remove"]);

// case-121 and case-122: an `OP_TRUE` coinbase output spent by a v7 transaction one block
// before maturity, then at maturity; and offered to the mempool at both tips.
fn maturity(ctx: &mut Ctx) -> Result<()> {
    ctx.mine_to_nu8()?;
    ctx.mine(1)?;
    let tip = ctx.tip()?;
    // The coinbase of block `tip - 98` matures at `tip + 2`.
    let h = tip - 98;
    let hash = ctx.pair.zakura_hash(h)?;
    let block = ctx
        .pair
        .zakura
        .call("getblock", serde_json::json!([hash, 1]))?;
    let txid = crate::oracle::rpcmap::block_txids(&block).remove(0);
    let tx = ctx
        .pair
        .zakura
        .call("getrawtransaction", serde_json::json!([txid, 1]))?;
    let output = tx["vout"]
        .as_array()
        .and_then(|outputs| {
            outputs
                .iter()
                .find(|output| output["scriptPubKey"]["hex"] == crate::ctx::OP_TRUE_SCRIPT)
        })
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("no OP_TRUE coinbase output at {h}"))?;
    let coin = format!("{txid}:{}:{}", output["n"], output["valueZat"]);
    let seed = ctx.next_seed();
    let build = |ctx: &mut Ctx| {
        tools::smoke_build(
            &ctx.pair.bins.pqnet_smoke,
            "op-true-spend",
            seed,
            std::slice::from_ref(&coin),
            None,
        )
    };
    // Tip h + 98: next height h + 99, immature.
    let early = build(ctx)?;
    let submitted = ctx.submit_all(&early)?;
    ensure!(
        submitted.iter().all(|item| !item.zakura.accepted()),
        "zakurad took an immature spend"
    );
    ctx.mine(1)?;
    // Tip h + 99: next height h + 100, mature.
    let mature = build(ctx)?;
    let submitted = ctx.submit_all(&mature)?;
    ctx.mine_submitted(&submitted)
}

// case-216: PQ inputs whose coin does not exist, at the standard script size limit
// (166,912 bytes) and one byte over, to both mempools. The consensus-size rows (174,080
// and 174,081 bytes) need a builder that pqnet-smoke and nu8x-gen lack.
fn oversize_missing_coin(ctx: &mut Ctx) -> Result<()> {
    ctx.mine_to_nu8()?;
    let missing = format!("{}:1:1000000", "01".repeat(32));
    for case in ["input-script-standard-over", "input-script-standard-max"] {
        let seed = ctx.next_seed();
        let txs = tools::smoke_build(
            &ctx.pair.bins.pqnet_smoke,
            case,
            seed,
            std::slice::from_ref(&missing),
            None,
        )?;
        ctx.submit_all(&txs)?;
    }
    Err(crate::ctx::Blocked(
        "the 174,081-byte PQ script row needs a consensus-size builder (fz-gen or fz-party's fz:tx_rules)".into(),
    )
    .into())
}

pub fn scripts() -> Vec<Script> {
    vec![
        script("case-2", "case-2", "v5 and v6 signed with the NU8 branch ID, mined at H and H + 1 (nu8x-gen v5-at-nu8, v6-at-nu8)", NU8_TX, v5_v6_at_nu8),
        script("case-3", "case-3", "a v5 spend built for H - 1 (NU7 branch ID) offered at tip H - 1; the wallet half is wal:build-across-h in case-160", NU8_TX, stale_branch),
        script("case-5", "case-5", "every pqnet-smoke accept case mined at H", NU8_TX, v7_at_nu8),
        script("case-11", "case-11", "nu8x-gen presence-0 to presence-15", &[Pools1, Mempool1, Rules1], presence),
        script("case-26", "case-26", "wal:sighashinfo: zakurad parses every transaction the wallet signs (only 01 00 parses)", &[Pools1, Mempool1, Wallet4], sighash_info),
        script("case-29", "case-29", "nu8x-gen legacy-kinds: v7 pays and spends every legacy output kind", NU8_TX, legacy_kinds),
        script("case-30", "case-30", "smoke pq-output-dust, pq-output-min", NU8_TX, pq_output_value),
        script("case-31", "case-31", "PQ coins at (txid, n + j) spent in reverse order; (txid, j < n) refused", NU8_TX, outpoint_numbering),
        script("case-32", "case-32", "smoke legacy-input-spends-pq", NU8_TX, legacy_spends_pq),
        script("case-33", "case-33", "smoke pq-input-spends-legacy", NU8_TX, pq_spends_legacy),
        script("case-34", "case-34", "smoke v5-spends-pq", NU8_TX, v5_spends_pq),
        script("case-35", "case-35", "smoke same-coin-legacy-and-pq, pq-input-repeated", NU8_RULES, spent_twice),
        script("case-36", "case-36", "a PQ coin spent after a zcashd-compat restart and k blocks later", NU8_TX, coin_cache),
        script("case-37", "case-37", "smoke pq-outputs-over-max-money, mixed-outputs-over-max-money", NU8_RULES, max_money),
        script("case-39", "case-39", "PQ-only transactions: smoke single-valid, multi-2of3-valid", NU8_RULES, pq_only),
        script("case-40", "case-40", "nu8x-gen pq-package: unmined PQ spend chains of depth 1 to 3", NU8_TX, pq_chain),
        script("case-42", "case-42", "smoke single-valid", NU8_TX, single_key),
        script("case-44", "case-44", "smoke input-op-reserved", NU8_TX, non_push),
        script("case-45", "case-45", "smoke single-wrong-body; the wallet half (BLAKE2b commitment) is wal:case-187", NU8_TX, commitment_mismatch),
        script("case-46", "case-46", "smoke input-script-standard-max/-over, tx-mempool-max/-over (mempool); the 174,080-byte block is fz-peer's", NU8_TX, size_limits),
        script("case-48", "case-48", "smoke pushes-1000/1001, stack-depth-1000/1001", NU8_TX, push_count),
        script("case-49", "case-49", "smoke multi-2of200-valid, multi-2of201-too-many-ops", NU8_TX, op_count),
        script("case-54", "case-54", "smoke op-true-spend", NU8_TX, final_stack),
        script("case-57", "case-57", "the 24 smoke *-520 and *-521 operand cases", NU8_TX, operand_520),
        script("case-58", "case-58", "smoke locktime-pq-nonfinal, -final, -at-height at tip and tip + 1", NU8_TX, lock_times),
        script("case-59", "case-59", "smoke opcode-bytes-in-data", NU8_TX, opcode_bytes),
        script("case-60", "case-60", "the 13 smoke multi-* threshold cases", NU8_TX, threshold),
        script("case-61", "case-61", "smoke budget-floor-under, budget-floor-at", NU8_TX, budget),
        script("case-65", "case-65", "smoke empty, truncated, suffixed, sighash-none and corrupted signatures", NU8_TX, signature_length),
        script("case-68", "case-68", "smoke witness-retry: a corrupted then a valid witness for one txid", NU8_TX, noncanonical_sig),
        script("case-69", "case-69", "smoke other-coin-value, single-wrong-digest, single-wrong-context", NU8_TX, wrong_message),
        script("case-70", "case-70", "smoke pq-reused-signature", NU8_TX, reuse),
        script("case-71", "case-71", "smoke single-outsider-signs", NU8_TX, wrong_key),
        script("case-83", "case-83", "smoke mixed-legacy-and-pq", NU8_TX, mixed),
        script("case-84", "case-84", "nu8x-gen all-pools", NU8_RULES, all_pools),
        script("case-85", "case-85", "nu8x-gen pq-to-ironwood and shielded-to-pq; pq-to-sapling and pq-to-orchard are refused by Zakura's pin", NU8_TX, pq_shielded),
        script("case-87", "case-87", "(c) a zero-fee v5 spend relayed to both mempools; (a) and (b) are fz-peer's blocks", NU8_RULES, zero_fee),
        script("case-90", "case-90", "smoke fee-mismatch, fee-understated, deltas-unbalanced, fee-delta-positive", NU8_RULES, fee_mismatch),
        script("case-95", "case-95", "nu8x-gen nsm-remove", NU8_TX, nsm_remove),
        script("case-117", "case-117", "smoke locktime-at-height at tip and tip + 1", NU8_TX, lock_times),
        script("case-119", "case-119", "smoke locktime-pq-nonfinal, -final", NU8_TX, lock_times),
        script("case-121", "case-121", "an OP_TRUE coinbase output spent by v7 at h + 99 (refused) and h + 100; PQ coinbase coins need fz-peer's crafter", NU8_TX, maturity),
        script("case-122", "case-122", "the same spend offered to both mempools at tips h + 98 and h + 99", NU8_TX, maturity),
        script("case-216", "case-216", "PQ inputs with a missing coin at and over the standard script size, to both mempools; the 174,081-byte row needs a builder", NU8_RULES, oversize_missing_coin),
    ]
}
