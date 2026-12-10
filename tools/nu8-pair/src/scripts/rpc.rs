//! RPC cases (case-169 to case-171): the field map of [`crate::oracle::rpcmap`] after every
//! block, and the address index RPCs for PQ addresses. D-7: new fields copy Zakura's
//! shapes; existing fields keep zcashd's.

use anyhow::Result;
use serde_json::{json, Value};

use super::{script, Script};
use crate::{
    ctx::Ctx,
    oracle::{rpcmap, Report},
    packages::Package::*,
    tools,
};

/// The RPC fields compared for each transaction, in the mempool and once mined.
fn compare_tx(ctx: &mut Ctx, txid: &str, step: &str) -> Result<()> {
    let zakura = ctx
        .pair
        .zakura
        .call("getrawtransaction", json!([txid, 1]))?;
    let zcashd = ctx
        .pair
        .zcashd
        .try_call("getrawtransaction", json!([txid, 1]))?
        .unwrap_or(Value::Null);
    let mut report = rpcmap::compare(
        "getrawtransaction",
        rpcmap::TRANSACTION,
        &zakura,
        &zcashd,
        &ctx.packages,
    );
    ctx.skipped.extend(std::mem::take(&mut report.skipped));
    ctx.require(step, report, None)
}

// case-169: verbose transactions and blocks for v7, unmined and mined.
fn verbose_v7(ctx: &mut Ctx) -> Result<()> {
    ctx.mine_to_nu8()?;
    for case in ["single-valid", "mixed-legacy-and-pq", "multi-2of3-valid"] {
        let seed = ctx.next_seed();
        let funding = tools::smoke_address(&ctx.pair.bins.pqnet_smoke, case, seed)?;
        let mut coins = ctx.fund(
            &funding.address.clone().unwrap_or_default(),
            funding.coins,
            funding.value,
        )?;
        if case == "mixed-legacy-and-pq" {
            let coin = ctx.take_coinbase(1)?.remove(0);
            coins.push(format!("{}:{}", coin.outpoint(), coin.value));
        }
        let txs = tools::smoke_build(&ctx.pair.bins.pqnet_smoke, case, seed, &coins, None)?;
        let submitted = ctx.submit_all(&txs)?;
        for tx in &txs {
            compare_tx(ctx, &tx.txid, &format!("{} unmined", tx.label))?;
        }
        ctx.mine_submitted(&submitted)?;
        for tx in &txs {
            compare_tx(ctx, &tx.txid, &format!("{} mined", tx.label))?;
        }
    }
    Ok(())
}

// case-170: `getblockchaininfo`, `getblock` and `getblocksubsidy` on every block across H.
fn pools_and_subsidy(ctx: &mut Ctx) -> Result<()> {
    super::chain::subsidy_across_h(ctx)
}

/// The address index RPCs for `address` on one node.
fn address_view(client: &crate::rpc::Client, address: &str) -> Result<Value> {
    let query = json!([{"addresses": [address]}]);
    let mut utxos: Vec<Value> = client
        .call("getaddressutxos", query.clone())?
        .as_array()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .map(|utxo| json!([utxo["txid"], utxo["outputIndex"], utxo["satoshis"]]))
        .collect();
    utxos.sort_by_key(Value::to_string);
    let balance = client.call("getaddressbalance", query.clone())?;
    let mut txids: Vec<Value> = client
        .call("getaddresstxids", query)?
        .as_array()
        .cloned()
        .unwrap_or_default();
    txids.sort_by_key(Value::to_string);
    Ok(
        json!({"utxos": utxos, "balance": [balance["balance"], balance["received"]], "txids": txids}),
    )
}

fn compare_address(ctx: &mut Ctx, address: &str, step: &str) -> Result<()> {
    let zakura = address_view(&ctx.pair.zakura, address)?;
    let zcashd = address_view(&ctx.pair.zcashd, address)?;
    let mut report = Report::default();
    for field in ["utxos", "balance", "txids"] {
        report.compare(
            "RPC",
            format!("address {address} {field}"),
            &zakura[field],
            &zcashd[field],
        );
    }
    ctx.require(step, report, None)
}

// case-171: the address index of a PQ address before and after the funding block is
// rolled back (case-134's shape with a non-zero coin), and after the spend.
fn address_rpcs(ctx: &mut Ctx) -> Result<()> {
    ctx.mine_to_nu8()?;
    let seed = ctx.next_seed();
    let funding = tools::smoke_address(&ctx.pair.bins.pqnet_smoke, "single-valid", seed)?;
    let address = funding.address.clone().unwrap_or_default();
    let coins = ctx.fund(&address, 1, funding.value)?;
    compare_address(ctx, &address, "after funding")?;
    ctx.reorg(1)?;
    compare_address(ctx, &address, "after the funding reorg")?;
    ctx.mine(1)?;
    let txs = tools::smoke_build(
        &ctx.pair.bins.pqnet_smoke,
        "single-valid",
        seed,
        &coins,
        None,
    )?;
    let submitted = ctx.submit_all(&txs)?;
    ctx.mine_submitted(&submitted)?;
    compare_address(ctx, &address, "after the spend")
}

pub fn scripts() -> Vec<Script> {
    vec![
        script(
            "case-169",
            "case-169",
            "getrawtransaction and getblock of v7 transactions, unmined and mined",
            &[Pools1, Mempool1, Rpc1],
            verbose_v7,
        ),
        script(
            "case-170",
            "case-170",
            "getblockchaininfo, getblock and getblocksubsidy on every block across H",
            &[Pools1, Rpc1],
            pools_and_subsidy,
        ),
        script(
            "case-171",
            "case-171",
            "address index RPCs for a PQ address across a rollback and a spend",
            &[Pools1, Mempool1, Rpc1],
            address_rpcs,
        ),
    ]
}
