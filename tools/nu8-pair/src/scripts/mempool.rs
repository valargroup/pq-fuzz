//! Mempool and relay cases. Oracle `M` (D-14 option 1: any difference is a finding),
//! with `V` per submission and `L` where a relay could hurt the link.
//!
//! zakurad's `generate` mines its whole mempool, so a transaction admitted at one tip is
//! mined in the next block. Cases about what a mempool keeps across blocks therefore use a
//! reorg, or are left to `fz-peer`'s replay peer.

use anyhow::{ensure, Result};
use serde_json::json;

use super::{script, Script, NU8_TX};
use crate::{
    config::OP_TRUE_ADDRESS,
    ctx::{Ctx, OpTrueCoin, LEGACY_FEE},
    packages::Package::*,
    tools::{self, BuiltTx},
};

macro_rules! smoke_body {
    ($name:ident, [$($case:literal),* $(,)?]) => {
        fn $name(ctx: &mut Ctx) -> Result<()> {
            ctx.mine_to_nu8()?;
            ctx.smokes(&[$($case),*])
        }
    };
}

/// A v5 spend of `coin` built for the next block, with `expiry` if given.
fn v5(ctx: &mut Ctx, coin: &OpTrueCoin, expiry: Option<u32>, label: &str) -> Result<BuiltTx> {
    let mut tx = ctx.legacy_pay(coin, OP_TRUE_ADDRESS, coin.value - LEGACY_FEE, expiry)?;
    tx.label = label.into();
    Ok(tx)
}

smoke_body!(low_fee, ["low-fee"]);

fn fee_sweep(ctx: &mut Ctx) -> Result<()> {
    ctx.mine_to_nu8()?;
    ctx.gen("fee-sweep", 4)?;
    Ok(())
}

smoke_body!(pq_dust, ["pq-output-dust", "pq-output-min"]);
smoke_body!(
    zip317_actions,
    [
        "single-valid",
        "low-fee",
        "multi-2of3-valid",
        "multi-20of20-valid"
    ]
);

// case-136: NU7-branch transactions mined at H - 1, then a reorg back to H - 2 with a
// branch that reaches H; the returned transactions are stale at H.
fn activation_boundary(ctx: &mut Ctx) -> Result<()> {
    let h = ctx.h();
    ctx.mine_to(h - 2)?;
    let coins = ctx.take_coinbase(3)?;
    let mut txs = Vec::new();
    for (i, coin) in coins.iter().enumerate() {
        txs.push(v5(ctx, coin, None, &format!("v5-nu7-branch-{i}"))?);
    }
    let submitted = ctx.submit_all(&txs)?;
    ctx.mine_submitted(&submitted)?;
    // Tip H - 1: v7 now accepts.
    ctx.smoke("single-valid", None)?;
    // Fork at H - 2, below the block that holds the NU7-branch transactions, and grow the
    // new branch past H: those transactions return stale.
    let depth = ctx.tip()? - (h - 2);
    ctx.reorg(depth)?;
    ctx.check_mempool("after the reorg across H")
}

/// Submits `tx` to one node only and waits for the other to receive it by relay.
fn relay_one_way(ctx: &mut Ctx, tx: &BuiltTx, to_zcashd: bool) -> Result<()> {
    let (first, second) = if to_zcashd {
        (ctx.pair.zcashd.clone(), ctx.pair.zakura.clone())
    } else {
        (ctx.pair.zakura.clone(), ctx.pair.zcashd.clone())
    };
    first.call("sendrawtransaction", json!([tx.raw]))?;
    ctx.step(format!("relay {} from {} only", tx.label, first.name));
    let txid = tx.txid.clone();
    ctx.wait_for(
        &format!("{} to relay {txid}", first.name),
        crate::oracle::mempool::RELAY_TIMEOUT,
        |_| {
            Ok(
                crate::oracle::mempool::txids(&second.call("getrawmempool", json!([]))?)
                    .contains(&txid),
            )
        },
    )?;
    ctx.check_mempool(&format!("relay {}", tx.label))
}

// case-141: v7 transactions relay in both directions (MSG_WTX inv, getdata, tx).
fn v7_relay(ctx: &mut Ctx) -> Result<()> {
    ctx.mine_to_nu8()?;
    for to_zcashd in [true, false] {
        let seed = ctx.next_seed();
        let funding = tools::smoke_address(&ctx.pair.bins.pqnet_smoke, "single-valid", seed)?;
        let coins = ctx.fund(
            &funding.address.clone().unwrap_or_default(),
            1,
            funding.value,
        )?;
        let txs = tools::smoke_build(
            &ctx.pair.bins.pqnet_smoke,
            "single-valid",
            seed,
            &coins,
            None,
        )?;
        relay_one_way(ctx, &txs[0], to_zcashd)?;
        ctx.mine(1)?;
    }
    Ok(())
}

// case-143: transactions zakurad refuses, offered to zcashd-compat only. Whatever zcashd-
// compat relays, zakurad must not ban, cool down or disconnect the sidecar.
fn invalid_relay(ctx: &mut Ctx) -> Result<()> {
    let h = ctx.h();
    ctx.mine_to(h - 2)?;
    let coin = ctx.take_coinbase(1)?.remove(0);
    let stale = v5(ctx, &coin, None, "v5-built-for-h-1")?;
    ctx.mine_to(h)?;
    // (b) a v5 transaction whose branch ID is one epoch old.
    let _ = ctx
        .pair
        .zcashd
        .try_call("sendrawtransaction", json!([stale.raw]))?;
    // (a) and (c) through pqnet-smoke, sent to zcashd-compat only.
    for case in ["fee-delta-positive", "legacy-input-spends-pq"] {
        let seed = ctx.next_seed();
        let funding = tools::smoke_address(&ctx.pair.bins.pqnet_smoke, case, seed)?;
        let coins = match &funding.address {
            Some(address) => ctx.fund(address, funding.coins, funding.value)?,
            None => Vec::new(),
        };
        for tx in tools::smoke_build(&ctx.pair.bins.pqnet_smoke, case, seed, &coins, None)? {
            let _ = ctx
                .pair
                .zcashd
                .try_call("sendrawtransaction", json!([tx.raw]))?;
            ctx.step(format!("offer {} to zcashd-compat only", tx.label));
        }
    }
    ctx.check_mempool("invalid relays")?;
    ctx.check_link("invalid relays")?;
    ctx.mine(1)?;
    Ok(())
}

smoke_body!(
    size_cap,
    [
        "tx-mempool-max",
        "tx-mempool-over",
        "input-script-standard-max",
        "input-script-standard-over",
    ]
);
smoke_body!(standard_sigops, ["sigops-4001"]);

fn package_depth(ctx: &mut Ctx) -> Result<()> {
    ctx.mine_to_nu8()?;
    ctx.gen("pq-package", 2)?;
    Ok(())
}

smoke_body!(conflicts, ["double-spend"]);
smoke_body!(witness_retry, ["witness-retry"]);

// case-151: v5 transactions expiring at tip + 1, tip + 3 and tip + 4 offered to both
// mempools. zakurad mines what it admits, so removal on expiry is `fz-peer`'s.
fn expiry(ctx: &mut Ctx) -> Result<()> {
    ctx.mine_to_nu8()?;
    ctx.mine(1)?;
    let tip = ctx.tip()?;
    let coins = ctx.take_coinbase(3)?;
    let mut txs = Vec::new();
    for (coin, delta) in coins.iter().zip([1, 3, 4]) {
        txs.push(v5(
            ctx,
            coin,
            Some(tip + delta),
            &format!("v5-expiry-tip+{delta}"),
        )?);
    }
    let submitted = ctx.submit_all(&txs)?;
    ctx.mine_submitted(&submitted)
}

// case-175: v5 transactions built at tip H - 6 (NU7 branch, expiry capped below H),
// offered one per tip from H - 5 to H - 1. The last one is stale.
fn relay_height_window(ctx: &mut Ctx) -> Result<()> {
    let h = ctx.h();
    ctx.mine_to(h - 6)?;
    let coins = ctx.take_coinbase(5)?;
    let mut txs = Vec::new();
    for (i, coin) in coins.iter().enumerate() {
        txs.push(v5(
            ctx,
            coin,
            None,
            &format!("v5-nu7-branch-at-tip-h-{}", 5 - i),
        )?);
    }
    for tx in txs {
        ctx.mine(1)?;
        let submitted = ctx.submit_all(&[tx])?;
        ensure!(submitted.len() == 1, "one submission");
    }
    ctx.mine(1)?;
    Ok(())
}

pub fn scripts() -> Vec<Script> {
    vec![
        script("case-88", "case-88", "smoke low-fee", NU8_TX, low_fee),
        script(
            "case-89",
            "case-89",
            "nu8x-gen fee-sweep: 399 to 1,000 zatoshis per action",
            NU8_TX,
            fee_sweep,
        ),
        script(
            "case-93",
            "case-93",
            "smoke pq-output-dust, pq-output-min",
            NU8_TX,
            pq_dust,
        ),
        script(
            "case-94",
            "case-94",
            "ZIP 317 action counts of PQ entries at the conventional fee and one zatoshi under",
            NU8_TX,
            zip317_actions,
        ),
        script(
            "case-136",
            "case-136",
            "NU7-branch v5 at H - 1, v7 from tip H - 1, a reorg across H",
            NU8_TX,
            activation_boundary,
        ),
        script(
            "case-141",
            "case-141",
            "a v7 transaction relayed zcashd-compat to zakurad and back",
            NU8_TX,
            v7_relay,
        ),
        script(
            "case-143",
            "case-143",
            "stale and invalid transactions offered to zcashd-compat only; the link stays up",
            &[Pools1, Mempool1, Link1],
            invalid_relay,
        ),
        script(
            "case-146",
            "case-146",
            "smoke size cap cases (mempool); the wallet half is wal:case-191",
            NU8_TX,
            size_cap,
        ),
        script(
            "case-147",
            "case-147",
            "smoke sigops-4001",
            NU8_TX,
            standard_sigops,
        ),
        script(
            "case-148",
            "case-148",
            "nu8x-gen pq-package: chains of 3 (accepted) and 4",
            NU8_TX,
            package_depth,
        ),
        script(
            "case-149",
            "case-149",
            "smoke double-spend",
            NU8_TX,
            conflicts,
        ),
        script(
            "case-150",
            "case-150",
            "smoke witness-retry",
            NU8_TX,
            witness_retry,
        ),
        script(
            "case-151",
            "case-151",
            "v5 expiring at tip + 1, + 3, + 4 offered to both mempools",
            NU8_TX,
            expiry,
        ),
        script(
            "case-175",
            "case-175",
            "NU7-branch v5 offered at tips H - 5 to H - 1",
            NU8_TX,
            relay_height_window,
        ),
    ]
}
