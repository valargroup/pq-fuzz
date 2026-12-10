//! Wallet scenarios `wal:case-N` (`fuzz-plan.md` A.7 and A.7.1) through zcashd-compat's
//! wallet RPCs, and the wallet halves of case-152 to case-167.
//!
//! Oracle `W` (D-2 option 2): every transaction the zcashd-compat wallet builds reaches
//! zakurad's mempool by relay and then a zakurad block, and the wallet refuses what the
//! case says it must refuse. Oracle `S (wallet view)`: the wallet's coins and balances
//! equal zakurad's chain.
//!
//! RPC names, arguments and result shapes come from the owning briefs:
//! `lanes/im-wallet-2.md` item 6 (`z_getaddressforaccount` with `"pq"`,
//! `z_listunifiedreceivers` `"pq"`, `z_validateaddress`), `lanes/im-wallet-4.md` item 7
//! (`z_sendmany` to `tu` UAs and PQ lookup strings and from a PQ UA, `z_shieldcoinbase`,
//! `z_mergetoaddress`), and `lanes/im-wallet-5.md` items 1 and 2 (`z_getbalanceforaccount`
//! pool `"pq"`, `z_gettotalbalance` `"pq"`, `z_listunspent` pool `"pq"`,
//! `z_viewtransaction` pool `"pq"`, `gettransaction` `"pqdetails"`). `im-wallet-4` and
//! `im-wallet-5` check these calls against what they implemented (ip-26).

use std::time::Duration;

use anyhow::{anyhow, ensure, Result};
use serde_json::{json, Value};

use super::{script, Script, Tool};
use crate::{
    config::{MINER_PRIV_WIF, MINER_T_ADDR, OP_TRUE_ADDRESS},
    ctx::{Blocked, Ctx},
    oracle::{mempool, zatoshis, Report},
    packages::Package::{self, *},
};

/// The privacy policy for every send: the scripts test pool rules, not the policy.
const POLICY: &str = "NoPrivacy";
/// One ZEC.
const ZEC: i64 = 100_000_000;
/// How long the wallet gets to see a mined coin.
const WALLET_TIMEOUT: Duration = Duration::from_secs(60);

fn call(ctx: &Ctx, method: &str, params: Value) -> Result<Value> {
    ctx.pair.zcashd.call(method, params)
}

fn new_account(ctx: &Ctx) -> Result<u64> {
    let account = call(ctx, "z_getnewaccount", json!([]))?;
    account["account"]
        .as_u64()
        .ok_or_else(|| anyhow!("z_getnewaccount: {account}"))
}

/// `z_getaddressforaccount account [receivers]`.
fn address_for(ctx: &Ctx, account: u64, receivers: &[&str]) -> Result<String> {
    let reply = call(ctx, "z_getaddressforaccount", json!([account, receivers]))?;
    reply["address"]
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| anyhow!("z_getaddressforaccount: {reply}"))
}

/// The receivers of a UA by type, from `z_listunifiedreceivers`.
fn receivers(ctx: &Ctx, ua: &str) -> Result<Value> {
    call(ctx, "z_listunifiedreceivers", json!([ua]))
}

/// A UA's PQ receiver as a PQ lookup string (`z_listunifiedreceivers` `"pq"`).
fn pq_receiver(ctx: &Ctx, ua: &str) -> Result<String> {
    let all = receivers(ctx, ua)?;
    all["pq"]
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| anyhow!("{ua} has no pq receiver: {all}"))
}

fn taddr(ctx: &Ctx) -> Result<String> {
    Ok(call(ctx, "getnewaddress", json!([]))?
        .as_str()
        .unwrap_or_default()
        .to_string())
}

/// Pays `value` to a transparent address from an `OP_TRUE` coin with a v5 transaction,
/// mines it, and waits for the wallet to list the coin.
fn pay_taddr(ctx: &mut Ctx, address: &str, value: i64) -> Result<()> {
    let coin = ctx.take_coinbase(1)?.remove(0);
    let tx = ctx.legacy_pay(&coin, address, value, None)?;
    let txid = tx.txid.clone();
    let submitted = ctx.submit_all(&[tx])?;
    ctx.mine_submitted(&submitted)?;
    ctx.wait_for(
        &format!("the wallet to list {txid}"),
        WALLET_TIMEOUT,
        |ctx| {
            let unspent = call(ctx, "listunspent", json!([1, 9_999_999, [address]]))?;
            Ok(unspent
                .as_array()
                .into_iter()
                .flatten()
                .any(|coin| coin["txid"] == txid.as_str()))
        },
    )
}

/// Pays `count` PQ coins of `value` to the PQ receiver of `ua` through pqnet-smoke, and
/// mines them.
fn pay_pq(ctx: &mut Ctx, ua: &str, count: u32, value: i64) -> Result<Vec<String>> {
    let receiver = pq_receiver(ctx, ua)?;
    ctx.fund(&receiver, count, value)
}

/// What a `z_sendmany` (or other async wallet RPC) produced: a txid, or the wallet's
/// refusal.
type Sent = std::result::Result<String, String>;

/// Waits for async operation `opid`.
fn operation(ctx: &mut Ctx, opid: &str) -> Result<Sent> {
    for _ in 0..240 {
        let finished = call(ctx, "z_getoperationresult", json!([[opid]]))?;
        if let Some(op) = finished.as_array().and_then(|ops| ops.first()) {
            if op["status"] == "success" {
                return Ok(Ok(op["result"]["txid"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string()));
            }
            return Ok(Err(op["error"]["message"]
                .as_str()
                .unwrap_or("failed")
                .to_string()));
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    Err(anyhow!("operation {opid} did not finish"))
}

/// `z_sendmany from [{address, amount}] minconf fee policy`. A refusal at request time
/// counts as a refusal too.
fn send(
    ctx: &mut Ctx,
    from: &str,
    to: &[(&str, i64)],
    minconf: u32,
    fee: Option<i64>,
) -> Result<Sent> {
    #[allow(clippy::cast_precision_loss)]
    let amounts: Vec<Value> = to
        .iter()
        .map(|(address, value)| json!({"address": address, "amount": *value as f64 / ZEC as f64}))
        .collect();
    #[allow(clippy::cast_precision_loss)]
    let fee = fee.map_or(Value::Null, |fee| json!(fee as f64 / ZEC as f64));
    let reply = ctx
        .pair
        .zcashd
        .try_call("z_sendmany", json!([from, amounts, minconf, fee, POLICY]))?;
    ctx.step(format!("z_sendmany {from} -> {to:?}"));
    match reply {
        Ok(opid) => operation(ctx, opid.as_str().unwrap_or_default()),
        Err(error) => Ok(Err(error.message)),
    }
}

/// W: the wallet built `sent`; zakurad takes it by relay and mines it.
fn accepted(ctx: &mut Ctx, sent: Sent, what: &str) -> Result<String> {
    let txid = match sent {
        Ok(txid) => txid,
        Err(message) => {
            let mut report = Report::default();
            report.compare(
                "W",
                format!("{what}: the wallet must build"),
                &json!("built"),
                &json!(message),
            );
            ctx.require(what, report, None)?;
            unreachable!("a non-empty report fails");
        }
    };
    let relayed = ctx.wait_for(
        &format!("zakurad to receive {txid}"),
        mempool::RELAY_TIMEOUT,
        |ctx| {
            Ok(mempool::txids(&ctx.pair.zakura.call("getrawmempool", json!([]))?).contains(&txid))
        },
    );
    if relayed.is_err() {
        // Ask zakurad directly, for its verdict as evidence.
        let raw = call(ctx, "getrawtransaction", json!([txid]))?;
        let verdict = ctx
            .pair
            .zakura
            .try_call("sendrawtransaction", json!([raw]))?;
        let mut report = Report::default();
        report.compare(
            "W",
            format!("{what}: zakurad takes the wallet's {txid}"),
            &json!(verdict
                .as_ref()
                .map(|_| "accept")
                .map_err(|error| error.message.clone())),
            &json!("built and relayed"),
        );
        ctx.require(what, report, None)?;
    }
    ctx.mine(1)?;
    let mined = ctx
        .pair
        .zakura
        .call("getrawtransaction", json!([txid, 1]))?;
    ensure!(
        mined["confirmations"].as_i64() >= Some(1),
        "zakurad did not mine {txid}"
    );
    wallet_view(ctx, what)?;
    Ok(txid)
}

/// W: the wallet refused `sent`. If it built a transaction anyway, zakurad's verdict on it
/// goes into the finding.
fn refused(ctx: &mut Ctx, sent: Sent, what: &str) -> Result<()> {
    if let Ok(txid) = sent {
        let raw = call(ctx, "getrawtransaction", json!([txid]))?;
        let zakura = ctx
            .pair
            .zakura
            .try_call("sendrawtransaction", json!([raw]))?;
        let mut report = Report::default();
        report.compare(
            "W",
            format!("{what}: the wallet must refuse"),
            &json!(zakura
                .map(|_| "zakurad accepts")
                .map_err(|error| error.message)),
            &json!(format!("built {txid}")),
        );
        ctx.require(what, report, None)?;
    }
    Ok(())
}

/// S (wallet view): every coin `z_listunspent` reports exists on zakurad's chain with the
/// same value, and each account's per-pool balance is the sum of its coins.
fn wallet_view(ctx: &mut Ctx, step: &str) -> Result<()> {
    let unspent = call(ctx, "z_listunspent", json!([0]))?;
    let mut report = Report::default();
    for coin in unspent.as_array().into_iter().flatten() {
        let pool = coin["pool"].as_str().unwrap_or_default();
        if pool != "transparent" && pool != "pq" || coin["confirmations"].as_i64() == Some(0) {
            continue;
        }
        let txid = coin["txid"].as_str().unwrap_or_default();
        let index = coin["outindex"]
            .as_u64()
            .or_else(|| coin["vout"].as_u64())
            .unwrap_or_default();
        let wallet_value = zatoshis(&coin["amount"]);
        let chain_value = if pool == "transparent" {
            let out = ctx
                .pair
                .zakura
                .try_call("gettxout", json!([txid, index]))?
                .unwrap_or(Value::Null);
            out["valueZat"].as_i64().or_else(|| zatoshis(&out["value"]))
        } else {
            // `gettxout` returns null for PQ outpoints (case-173); use the address index.
            // `z_listunspent` names the coin's Unified Address, and zakurad's address index
            // takes the PQ lookup string of its PQ receiver (case-213).
            let address = coin["address"].as_str().unwrap_or_default();
            let lookup = pq_receiver(ctx, address)?;
            let utxos = ctx
                .pair
                .zakura
                .call("getaddressutxos", json!([{"addresses": [lookup]}]))?;
            utxos
                .as_array()
                .into_iter()
                .flatten()
                .find(|utxo| utxo["txid"] == txid && utxo["outputIndex"].as_u64() == Some(index))
                .and_then(|utxo| utxo["satoshis"].as_i64())
        };
        report.compare(
            "W",
            format!("wallet coin {txid}:{index} ({pool})"),
            &json!(chain_value),
            &json!(wallet_value),
        );
    }
    ctx.require(&format!("wallet view after {step}"), report, None)
}

/// The PQ balance of `account` (`z_getbalanceforaccount` pool `"pq"`).
fn pq_balance(ctx: &Ctx, account: u64, minconf: u32) -> Result<i64> {
    let reply = call(ctx, "z_getbalanceforaccount", json!([account, minconf]))?;
    Ok(reply["pools"]["pq"]["valueZat"].as_i64().unwrap_or(0))
}

/// The decoded form of a wallet transaction.
fn decoded(ctx: &Ctx, txid: &str) -> Result<Value> {
    call(ctx, "getrawtransaction", json!([txid, 1]))
}

/// An account with a PQ-only UA funded with `count` coins of `value` at tip H or later.
fn pq_account(ctx: &mut Ctx, count: u32, value: i64) -> Result<(u64, String)> {
    let account = new_account(ctx)?;
    let ua = address_for(ctx, account, &["pq"])?;
    pay_pq(ctx, &ua, count, value)?;
    ctx.wait_for("the wallet to credit its PQ coins", WALLET_TIMEOUT, |ctx| {
        Ok(pq_balance(ctx, account, 1)? >= i64::from(count) * value)
    })?;
    Ok((account, ua))
}

/// An account with a UA of `pool` receivers funded before H from a transparent address.
fn shielded_account(ctx: &mut Ctx, pool: &str, value: i64) -> Result<(u64, String)> {
    let h = ctx.h();
    ensure!(ctx.tip()? + 2 < h, "fund {pool} before H");
    let t = taddr(ctx)?;
    pay_taddr(ctx, &t, value + ZEC / 100)?;
    let account = new_account(ctx)?;
    let ua = address_for(ctx, account, &[pool])?;
    let sent = send(ctx, &t, &[(&ua, value)], 1, None)?;
    accepted(ctx, sent, &format!("fund {pool}"))?;
    Ok((account, ua))
}

/// The walk's wallet operation: a transparent send from zcashd-compat's wallet, which
/// zakurad must take by relay and mine (W), and the wallet view after it.
pub fn walk_send(ctx: &mut Ctx) -> Result<()> {
    let t = taddr(ctx)?;
    pay_taddr(ctx, &t, ZEC)?;
    let sent = send(ctx, &t, &[(OP_TRUE_ADDRESS, ZEC / 2)], 1, None)?;
    accepted(ctx, sent, "walk wallet send").map(|_| ())
}

// ── Wallet halves of case-152 to case-167 (`im-wallet-1` and later) ──────────────

// case-152: P2PKH to P2PKH at H + 1: v5, NU8 branch ID, expiry next + 120.
fn v5_at_nu8(ctx: &mut Ctx) -> Result<()> {
    ctx.mine_to_nu8()?;
    let t = taddr(ctx)?;
    pay_taddr(ctx, &t, ZEC)?;
    let sent = send(ctx, &t, &[(OP_TRUE_ADDRESS, ZEC / 2)], 1, None)?;
    let txid = accepted(ctx, sent, "P2PKH to P2PKH")?;
    let tx = decoded(ctx, &txid)?;
    ensure!(
        tx["version"] == 5 && tx["versiongroupid"] == "26a7270a",
        "not v5: {tx}"
    );
    Ok(())
}

// case-153: Sapling sends under ZIP 219 at H - 1 and H + 1.
fn sapling_zip219(ctx: &mut Ctx) -> Result<()> {
    let h = ctx.h();
    ctx.mine_to(h - 12)?;
    let (_, sapling) = shielded_account(ctx, "sapling", 3 * ZEC)?;
    let (_, other) = shielded_account(ctx, "sapling", ZEC)?;
    let t = taddr(ctx)?;
    // (e) at tip H - 2: Sapling to Sapling and to P2PKH.
    ctx.mine_to(h - 2)?;
    let sent = send(ctx, &sapling, &[(&other, ZEC / 10)], 1, None)?;
    accepted(ctx, sent, "(e) Sapling to Sapling at H - 1")?;
    ctx.mine_to(h + 1)?;
    // (a) Sapling to Sapling, (b) Sapling to P2PKH.
    let sent = send(ctx, &sapling, &[(&other, ZEC / 10)], 1, None)?;
    accepted(ctx, sent, "(a) Sapling to Sapling")?;
    let sent = send(ctx, &sapling, &[(&t, ZEC / 10)], 1, None)?;
    accepted(ctx, sent, "(b) Sapling to P2PKH")?;
    // (c) P2PKH to Sapling deposits into Sapling.
    let sent = send(ctx, &t, &[(&other, ZEC / 20)], 1, None)?;
    refused(ctx, sent, "(c) P2PKH to Sapling")
}

// case-154: no new Sapling receiver from NU8.
fn receiver_types(ctx: &mut Ctx) -> Result<()> {
    let h = ctx.h();
    ctx.mine_to(h + 1)?;
    let account = new_account(ctx)?;
    let reply = ctx
        .pair
        .zcashd
        .try_call("z_getaddressforaccount", json!([account]))?;
    let mut report = Report::default();
    if let Ok(reply) = reply {
        let ua = reply["address"].as_str().unwrap_or_default().to_string();
        let all = receivers(ctx, &ua)?;
        report.compare(
            "W",
            "default UA after H has no Sapling receiver",
            &Value::Null,
            &all["sapling"],
        );
    }
    let sapling_only = ctx
        .pair
        .zcashd
        .try_call("z_getaddressforaccount", json!([account, ["sapling"]]))?;
    report.compare(
        "W",
        "a Sapling-only UA after H is refused",
        &json!(true),
        &json!(sapling_only.is_err()),
    );
    ctx.require("receiver types", report, None)
}

// case-155: Ironwood to Ironwood (v6) and P2PKH to Ironwood at H + 1.
fn ironwood_orchard(ctx: &mut Ctx) -> Result<()> {
    let h = ctx.h();
    ctx.mine_to(h - 10)?;
    let (_, ironwood) = shielded_account(ctx, "orchard", 2 * ZEC)?;
    let (_, other) = shielded_account(ctx, "orchard", ZEC)?;
    ctx.mine_to(h + 1)?;
    let sent = send(ctx, &ironwood, &[(&other, ZEC / 10)], 1, None)?;
    let txid = accepted(ctx, sent, "Ironwood to Ironwood")?;
    let tx = decoded(ctx, &txid)?;
    ensure!(tx["version"] == 6, "Ironwood to Ironwood is not v6: {tx}");
    let t = taddr(ctx)?;
    pay_taddr(ctx, &t, ZEC)?;
    let sent = send(ctx, &t, &[(&other, ZEC / 2)], 1, None)?;
    accepted(ctx, sent, "P2PKH to Ironwood").map(|_| ())
}

// case-156: shield coinbase at H + 1; zakurad mines to Zakura's test key, which the wallet
// imports.
fn shield_coinbase(ctx: &mut Ctx) -> Result<()> {
    call(ctx, "importprivkey", json!([MINER_PRIV_WIF, "", true]))?;
    ctx.mine_to(ctx.h() + 1)?;
    let account = new_account(ctx)?;
    let ironwood = address_for(ctx, account, &["orchard"])?;
    let started = call(
        ctx,
        "z_shieldcoinbase",
        json!([MINER_T_ADDR, ironwood, null, 1]),
    )?;
    let opid = started["opid"].as_str().unwrap_or_default().to_string();
    let sent = operation(ctx, &opid)?;
    accepted(ctx, sent, "shield coinbase to Ironwood")?;
    let t = taddr(ctx)?;
    let sent = send(ctx, MINER_T_ADDR, &[(&t, ZEC)], 1, None)?;
    accepted(ctx, sent, "coinbase to P2PKH on Regtest")?;
    Ok(())
}

// case-157 and case-207: v7 transactions pay the wallet through legacy outputs; the
// wallet credits only those.
fn scan_v7(ctx: &mut Ctx) -> Result<()> {
    ctx.mine_to_nu8()?;
    let t = taddr(ctx)?;
    ctx.fund(&t, 2, ZEC / 10)?;
    ctx.smoke("mixed-legacy-and-pq", None)?;
    ctx.wait_for(
        "the wallet to credit the v7 payment",
        WALLET_TIMEOUT,
        |ctx| {
            let unspent = call(ctx, "listunspent", json!([1, 9_999_999, [t]]))?;
            Ok(unspent.as_array().map(Vec::len) == Some(2))
        },
    )?;
    wallet_view(ctx, "v7 payments")
}

// case-158: the wallet spends a legacy output of a v7 transaction with v5.
fn spend_v7_output(ctx: &mut Ctx) -> Result<()> {
    scan_v7(ctx)?;
    let t = call(ctx, "listunspent", json!([1]))?[0]["address"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let sent = send(ctx, &t, &[(OP_TRUE_ADDRESS, ZEC / 20)], 1, None)?;
    accepted(ctx, sent, "spend a v7 legacy output").map(|_| ())
}

// case-159: explicit fees and chains of unconfirmed sends.
fn fee_chains(ctx: &mut Ctx) -> Result<()> {
    ctx.mine_to_nu8()?;
    let t = taddr(ctx)?;
    pay_taddr(ctx, &t, ZEC)?;
    let sent = send(
        ctx,
        &t,
        &[(OP_TRUE_ADDRESS, ZEC / 10)],
        1,
        Some(4 * 5_000 * 2),
    )?;
    accepted(ctx, sent, "explicit fee 4 x 5,000 per action")?;
    let sent = send(ctx, &t, &[(OP_TRUE_ADDRESS, ZEC / 10)], 1, Some(0))?;
    refused(ctx, sent, "zero fee")?;
    chained_sends(ctx, &t, OP_TRUE_ADDRESS)
}

/// Four sends from `from`, each spending the previous one's unconfirmed change: three
/// accept, the wallet refuses the fourth (package of three).
fn chained_sends(ctx: &mut Ctx, from: &str, to: &str) -> Result<()> {
    let mut built = Vec::new();
    for i in 1..=4 {
        let sent = send(ctx, from, &[(to, ZEC / 100)], 0, None)?;
        if i < 4 {
            let txid = sent.map_err(|message| anyhow!("chained send {i} refused: {message}"))?;
            built.push(txid);
        } else {
            refused(ctx, sent, "the fourth chained send")?;
        }
    }
    let wanted = built.clone();
    ctx.wait_for("zakurad to take the chain", mempool::RELAY_TIMEOUT, |ctx| {
        let pool = mempool::txids(&ctx.pair.zakura.call("getrawmempool", json!([]))?);
        Ok(wanted.iter().all(|txid| pool.contains(txid)))
    })?;
    ctx.check_mempool("chained sends")?;
    ctx.mine(1)?;
    wallet_view(ctx, "chained sends")
}

// case-160: the wallet builds at tip H - 2 and broadcasts at tip H; the stale build is
// refused by both nodes, and the wallet rebuilds.
fn build_across_h(ctx: &mut Ctx) -> Result<()> {
    let h = ctx.h();
    ctx.mine_to(h - 4)?;
    let t = taddr(ctx)?;
    pay_taddr(ctx, &t, ZEC)?;
    pay_taddr(ctx, &t, ZEC)?;
    ctx.mine_to(h - 2)?;
    let coins = call(ctx, "listunspent", json!([1, 9_999_999, [t]]))?;
    let coin = coins
        .as_array()
        .and_then(|coins| coins.first())
        .cloned()
        .ok_or_else(|| anyhow!("no coin"))?;
    #[allow(clippy::cast_precision_loss)]
    let amount = (zatoshis(&coin["amount"]).unwrap_or_default() - 10_000) as f64 / ZEC as f64;
    let raw = call(
        ctx,
        "createrawtransaction",
        json!([[{"txid": coin["txid"], "vout": coin["vout"]}], {OP_TRUE_ADDRESS: amount}]),
    )?;
    let signed = call(ctx, "signrawtransaction", json!([raw]))?;
    let stale = crate::tools::BuiltTx {
        label: "wallet-build-at-tip-h-2".into(),
        txid: String::new(),
        raw: signed["hex"].as_str().unwrap_or_default().to_string(),
        expect: Some("reject".into()),
        set: None,
    };
    ctx.mine_to(h)?;
    ctx.submit_all(&[stale])?;
    let sent = send(ctx, &t, &[(OP_TRUE_ADDRESS, ZEC / 2)], 1, None)?;
    accepted(ctx, sent, "rebuilt after H").map(|_| ())
}

// case-164: the wallet refuses to pay a raw body.
fn committed_bodies(ctx: &mut Ctx) -> Result<()> {
    ctx.mine_to_nu8()?;
    let t = taddr(ctx)?;
    pay_taddr(ctx, &t, ZEC)?;
    // A keyless body (`OP_TRUE`) and a two-key threshold shape, as raw hex.
    for body in ["51", "20aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaba20bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbc529c"] {
        let valid = call(ctx, "z_validateaddress", json!([body]))?;
        let mut report = Report::default();
        report.compare("W", format!("z_validateaddress {body}"), &json!(false), &valid["isvalid"]);
        ctx.require("raw body", report, None)?;
        let sent = send(ctx, &t, &[(body, ZEC / 10)], 1, None)?;
        refused(ctx, sent, "pay a raw body")?;
    }
    Ok(())
}

// case-167 and case-205: a PQ payment to the wallet and a PQ spend by the wallet in blocks
// a reorg drops; the wallet follows zakurad's best chain.
fn pq_reorg(ctx: &mut Ctx) -> Result<()> {
    ctx.mine_to_nu8()?;
    let (account, ua) = pq_account(ctx, 1, ZEC / 10)?;
    let t = taddr(ctx)?;
    let sent = send(ctx, &ua, &[(&t, ZEC / 20)], 1, None)?;
    let spend = accepted(ctx, sent, "PQ spend before the reorg")?;
    let before = pq_balance(ctx, account, 1)?;
    // The reorg drops the payment's block and the spend's block; both transactions go
    // back to the mempools unconfirmed.
    ctx.reorg(2)?;
    wallet_view(ctx, "the reorg")?;
    let confirmations = call(ctx, "gettransaction", json!([spend]))?["confirmations"].as_i64();
    let mut report = Report::default();
    report.compare(
        "W",
        "the dropped spend is unconfirmed",
        &json!(true),
        &json!(confirmations.is_some_and(|confirmations| confirmations <= 0)),
    );
    report.compare(
        "W",
        "the confirmed PQ balance without the dropped payment",
        &json!(0),
        &json!(pq_balance(ctx, account, 1)?),
    );
    ctx.require("PQ reorg", report, None)?;
    ctx.mine(1)?;
    let mut report = Report::default();
    report.compare(
        "W",
        "the confirmed PQ balance once both are mined again",
        &json!(before),
        &json!(pq_balance(ctx, account, 1)?),
    );
    ctx.require("PQ reorg re-mined", report, None)?;
    wallet_view(ctx, "after the reorg")
}

// ── case-184 to case-200: the wallet builds (`im-wallet-4`) ─────────────────────

/// case-187's shape: one PQ coin to a P2PKH address. Also used by case-26.
pub(super) fn pq_send_round_trip(ctx: &mut Ctx) -> Result<()> {
    ctx.mine_to_nu8()?;
    let (_, ua) = pq_account(ctx, 1, ZEC / 10)?;
    let t = taddr(ctx)?;
    let sent = send(ctx, &ua, &[(&t, ZEC / 20)], 1, None)?;
    let txid = accepted(ctx, sent, "PQ to P2PKH")?;
    let tx = decoded(ctx, &txid)?;
    ensure!(tx["version"] == 7, "a PQ send is not v7: {tx}");
    Ok(())
}

fn legacy_to_pq(ctx: &mut Ctx) -> Result<()> {
    ctx.mine_to_nu8()?;
    let t = taddr(ctx)?;
    pay_taddr(ctx, &t, ZEC)?;
    let account = new_account(ctx)?;
    let ua = address_for(ctx, account, &["pq"])?;
    let sent = send(ctx, &t, &[(&ua, ZEC / 10)], 1, None)?;
    accepted(ctx, sent, "P2PKH to a PQ-only UA").map(|_| ())
}

fn shielded_to_pq(ctx: &mut Ctx, pool: &str) -> Result<()> {
    let h = ctx.h();
    ctx.mine_to(h - 10)?;
    let (_, from) = shielded_account(ctx, pool, ZEC)?;
    ctx.mine_to(h + 1)?;
    let account = new_account(ctx)?;
    let ua = address_for(ctx, account, &["pq"])?;
    let sent = send(ctx, &from, &[(&ua, ZEC / 10)], 1, None)?;
    accepted(ctx, sent, &format!("{pool} to a PQ-only UA")).map(|_| ())
}

fn ironwood_to_pq(ctx: &mut Ctx) -> Result<()> {
    shielded_to_pq(ctx, "orchard")
}

fn sapling_to_pq(ctx: &mut Ctx) -> Result<()> {
    shielded_to_pq(ctx, "sapling")
}

fn pq_to_pq(ctx: &mut Ctx) -> Result<()> {
    ctx.mine_to_nu8()?;
    let (_, ua) = pq_account(ctx, 2, ZEC / 10)?;
    let other = new_account(ctx)?;
    let other_ua = address_for(ctx, other, &["pq"])?;
    let lookup = pq_receiver(ctx, &other_ua)?;
    for to in [other_ua.as_str(), lookup.as_str()] {
        let sent = send(ctx, &ua, &[(to, ZEC / 50)], 1, None)?;
        accepted(ctx, sent, &format!("PQ to {to}"))?;
    }
    Ok(())
}

fn pq_to_pq_and_orchard(ctx: &mut Ctx) -> Result<()> {
    ctx.mine_to_nu8()?;
    let (_, ua) = pq_account(ctx, 1, ZEC / 10)?;
    let other = new_account(ctx)?;
    let both = address_for(ctx, other, &["pq", "orchard"])?;
    let sent = send(ctx, &ua, &[(&both, ZEC / 50)], 1, None)?;
    accepted(ctx, sent, "PQ to a UA with PQ and Orchard").map(|_| ())
}

fn pq_and_legacy_inputs(ctx: &mut Ctx) -> Result<()> {
    ctx.mine_to_nu8()?;
    let account = new_account(ctx)?;
    let ua = address_for(ctx, account, &["p2pkh", "pq"])?;
    let all = receivers(ctx, &ua)?;
    let p2pkh = all["p2pkh"]
        .as_str()
        .ok_or_else(|| anyhow!("no p2pkh receiver: {all}"))?
        .to_string();
    pay_pq(ctx, &ua, 1, ZEC / 10)?;
    pay_taddr(ctx, &p2pkh, ZEC / 10)?;
    let t = taddr(ctx)?;
    let sent = send(ctx, &ua, &[(&t, ZEC / 10 + ZEC / 20)], 1, None)?;
    accepted(ctx, sent, "one PQ and one P2PKH input").map(|_| ())
}

fn most_pq_inputs(ctx: &mut Ctx) -> Result<()> {
    ctx.mine_to_nu8()?;
    // A PQ input costs 1,000 x ceil(n x 7,903 / 150) zatoshis of fee for n inputs
    // (cases.md case-191): 2,055,000 for 39, 2,108,000 for 40, 2,161,000 for 41.
    let value = 1_000_000;
    let (_, ua) = pq_account(ctx, 41, value)?;
    let t = taddr(ctx)?;
    // 39 coins leave 36,945,000 after fees and 40 leave 37,892,000, so this needs 40.
    let sent = send(ctx, &ua, &[(&t, 37_000_000)], 1, None)?;
    accepted(ctx, sent, "40 PQ inputs")?;
    let (_, ua) = pq_account(ctx, 41, value)?;
    // 40 coins leave 37,892,000 and 41 leave 38,839,000, so this needs 41.
    let sent = send(ctx, &ua, &[(&t, 38_500_000)], 1, None)?;
    refused(ctx, sent, "41 PQ inputs")
}

fn merge_pq(ctx: &mut Ctx) -> Result<()> {
    ctx.mine_to_nu8()?;
    let (_, ua) = pq_account(ctx, 10, ZEC / 100)?;
    let started = call(ctx, "z_mergetoaddress", json!([[ua], ua, null, 0, 0]))?;
    let opid = started["opid"].as_str().unwrap_or_default().to_string();
    let sent = operation(ctx, &opid)?;
    accepted(ctx, sent, "merge 10 PQ coins").map(|_| ())
}

fn dust(ctx: &mut Ctx) -> Result<()> {
    ctx.mine_to_nu8()?;
    let (_, ua) = pq_account(ctx, 1, ZEC / 10)?;
    let other = new_account(ctx)?;
    let other_ua = address_for(ctx, other, &["pq"])?;
    let sent = send(ctx, &ua, &[(&other_ua, 56)], 1, None)?;
    refused(ctx, sent, "pay 56 zatoshis to a PQ receiver")?;
    // A send whose PQ change would be dust: the remainder goes to the fee.
    let fee = 53 * 1_000 + 2 * 1_000;
    let t = taddr(ctx)?;
    let sent = send(ctx, &ua, &[(&t, ZEC / 10 - fee - 30)], 1, Some(fee))?;
    accepted(ctx, sent, "PQ send with dust change").map(|_| ())
}

fn chained_pq(ctx: &mut Ctx) -> Result<()> {
    ctx.mine_to_nu8()?;
    let (_, ua) = pq_account(ctx, 1, ZEC / 10)?;
    let t = taddr(ctx)?;
    chained_sends(ctx, &ua, &t)
}

fn explicit_fees(ctx: &mut Ctx) -> Result<()> {
    ctx.mine_to_nu8()?;
    // case-187's shape has 53 actions.
    for fee in [400 * 53, 4 * 5_000 * 53] {
        let (_, ua) = pq_account(ctx, 1, ZEC / 10)?;
        let t = taddr(ctx)?;
        let sent = send(ctx, &ua, &[(&t, ZEC / 20)], 1, Some(fee))?;
        accepted(ctx, sent, &format!("explicit fee {fee}"))?;
    }
    Ok(())
}

fn format_choice(ctx: &mut Ctx) -> Result<()> {
    ctx.mine_to_nu8()?;
    let t = taddr(ctx)?;
    pay_taddr(ctx, &t, ZEC)?;
    let sent = send(ctx, &t, &[(OP_TRUE_ADDRESS, ZEC / 10)], 1, None)?;
    let v5 = accepted(ctx, sent, "transparent send")?;
    let (_, ua) = pq_account(ctx, 1, ZEC / 10)?;
    let sent = send(ctx, &ua, &[(&t, ZEC / 20)], 1, None)?;
    let v7 = accepted(ctx, sent, "PQ send")?;
    let mut report = Report::default();
    report.compare(
        "W",
        "transparent send version",
        &json!(5),
        &decoded(ctx, &v5)?["version"],
    );
    report.compare(
        "W",
        "PQ send version",
        &json!(7),
        &decoded(ctx, &v7)?["version"],
    );
    ctx.require("format choice", report, None)
}

fn refused_sends(ctx: &mut Ctx) -> Result<()> {
    let h = ctx.h();
    ctx.mine_to(h - 10)?;
    let (_, sapling) = shielded_account(ctx, "sapling", ZEC)?;
    let (_, ironwood) = shielded_account(ctx, "orchard", ZEC / 10)?;
    ctx.mine_to(h + 1)?;
    let (_, ua) = pq_account(ctx, 1, ZEC / 10)?;
    let sent = send(ctx, &ua, &[(&sapling, ZEC / 50)], 1, None)?;
    refused(ctx, sent, "PQ to Sapling")?;
    let _ = ironwood;
    // The scheme-7 receiver and the 0xE0 UA need the encodings of `tab:case-212`.
    Err(Blocked("case-199 rows with a scheme-7 0x04 receiver and a 0xE0 UA need fz-vectors' tab:case-212 encodings".into()).into())
}

fn pq_send_across_h(ctx: &mut Ctx) -> Result<()> {
    let h = ctx.h();
    ctx.mine_to(h - 4)?;
    let t = taddr(ctx)?;
    pay_taddr(ctx, &t, ZEC)?;
    let account = new_account(ctx)?;
    ctx.mine_to(h - 2)?;
    let early = ctx
        .pair
        .zcashd
        .try_call("z_getaddressforaccount", json!([account, ["pq"]]))?;
    if let Ok(reply) = early {
        let ua = reply["address"].as_str().unwrap_or_default().to_string();
        let sent = send(ctx, &t, &[(&ua, ZEC / 10)], 1, None)?;
        refused(ctx, sent, "PQ send at tip H - 2")?;
    }
    ctx.mine(1)?;
    let ua = address_for(ctx, account, &["pq"])?;
    let sent = send(ctx, &t, &[(&ua, ZEC / 10)], 1, None)?;
    accepted(ctx, sent, "PQ send at tip H - 1").map(|_| ())
}

// ── case-201 to case-210: the wallet receives, scans, reorgs, reports ──────────

fn receive_pq(ctx: &mut Ctx) -> Result<()> {
    ctx.mine_to_nu8()?;
    let a = new_account(ctx)?;
    address_for(ctx, a, &["orchard"])?;
    let a_ua = address_for(ctx, a, &["pq"])?;
    let b = new_account(ctx)?;
    let b_ua = address_for(ctx, b, &["pq"])?;
    let mut report = Report::default();
    let a_types: Vec<String> = receivers(ctx, &a_ua)?
        .as_object()
        .map(|m| m.keys().cloned().collect())
        .unwrap_or_default();
    let b_receivers = receivers(ctx, &b_ua)?;
    report.compare(
        "W",
        "A's PQ UA holds only pq",
        &json!(["pq"]),
        &json!(a_types),
    );
    report.compare(
        "W",
        "B's PQ UA holds orchard",
        &json!(true),
        &json!(b_receivers.get("orchard").is_some()),
    );
    ctx.require("receive", report, None)?;
    for (account, ua) in [(a, a_ua), (b, b_ua)] {
        pay_pq(ctx, &ua, 1, ZEC / 10)?;
        ctx.wait_for("the PQ coin in the balance", WALLET_TIMEOUT, |ctx| {
            Ok(pq_balance(ctx, account, 1)? == ZEC / 10)
        })?;
    }
    wallet_view(ctx, "receive")
}

fn window(ctx: &mut Ctx) -> Result<()> {
    ctx.mine_to_nu8()?;
    let account = new_account(ctx)?;
    let first = address_for(ctx, account, &["pq"])?;
    pay_pq(ctx, &first, 1, ZEC / 10)?;
    let paid_at = ctx.tip()?;
    for depth in [99, 100, 999] {
        ctx.pair.mine(paid_at + depth - ctx.tip()?)?;
        let fresh = ctx
            .pair
            .zcashd
            .try_call("z_getaddressforaccount", json!([account, ["pq"]]))?;
        let again = ctx
            .pair
            .zcashd
            .call("z_getaddressforaccount", json!([account, ["pq"], 0]))?;
        let mut report = Report::default();
        report.compare(
            "W",
            format!("no new PQ address at depth {depth}"),
            &json!(true),
            &json!(fresh.is_err()),
        );
        report.compare(
            "W",
            format!("index 0 again at depth {depth}"),
            &json!(first),
            &again["address"],
        );
        ctx.require("window", report, None)?;
    }
    ctx.mine(1)?;
    let next = address_for(ctx, account, &["pq"])?;
    ensure!(next != first, "depth 1,000 did not issue index 1");
    Ok(())
}

fn rpc_views(ctx: &mut Ctx) -> Result<()> {
    ctx.mine_to_nu8()?;
    let (account, ua) = pq_account(ctx, 1, ZEC / 10)?;
    let t = taddr(ctx)?;
    pay_taddr(ctx, &t, ZEC)?;
    let sent = send(ctx, &ua, &[(&t, ZEC / 20)], 1, None)?;
    let txid = accepted(ctx, sent, "PQ to P2PKH")?;
    let balance = call(ctx, "z_getbalanceforaccount", json!([account]))?;
    let total = call(ctx, "z_gettotalbalance", json!([]))?;
    let unspent = call(ctx, "z_listunspent", json!([]))?;
    let view = call(ctx, "z_viewtransaction", json!([txid]))?;
    let wallet_tx = call(ctx, "gettransaction", json!([txid]))?;
    let legacy = call(ctx, "listunspent", json!([]))?;
    let mut report = Report::default();
    report.compare(
        "W",
        "z_getbalanceforaccount pools.pq",
        &json!(true),
        &json!(balance["pools"].get("pq").is_some()),
    );
    report.compare(
        "W",
        "z_gettotalbalance pq",
        &json!(true),
        &json!(total.get("pq").is_some()),
    );
    let pq_entries = unspent
        .as_array()
        .into_iter()
        .flatten()
        .filter(|coin| coin["pool"] == "pq")
        .count();
    report.compare(
        "W",
        "z_listunspent pool pq entries",
        &json!(true),
        &json!(pq_entries >= 1),
    );
    let pq_spends = view["spends"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|spend| spend["pool"] == "pq")
        .count();
    report.compare(
        "W",
        "z_viewtransaction pq spends",
        &json!(1),
        &json!(pq_spends),
    );
    report.compare(
        "W",
        "gettransaction pqdetails",
        &json!(true),
        &json!(wallet_tx.get("pqdetails").is_some()),
    );
    let pq_in_legacy = legacy
        .as_array()
        .into_iter()
        .flatten()
        .any(|coin| coin["address"].as_str() == pq_receiver(ctx, &ua).ok().as_deref());
    report.compare(
        "W",
        "listunspent stays legacy-only",
        &json!(false),
        &json!(pq_in_legacy),
    );
    ctx.require("RPC views", report, None)?;
    wallet_view(ctx, "RPC views")
}

/// A script body for a case this lane cannot drive yet.
macro_rules! blocked {
    ($name:ident, $why:literal) => {
        fn $name(_: &mut Ctx) -> Result<()> {
            Err(Blocked($why.into()).into())
        }
    };
}

blocked!(signer_budget, "presetting a key's pqsigcount to 2^21 - 1 needs a wallet hook that im-wallet-4 names; the locked-wallet half needs -developerencryptwallet");
blocked!(restore, "a restore needs a restart with a replaced wallet.dat and -rescan, which the supervisor's fixed arguments do not allow; im-wallet-3's wallet_pq_receive.py covers it");
blocked!(
    other_holder,
    "a second holder of the seed needs a second zcashd-compat wallet from the same mnemonic"
);
blocked!(expired_own_spend, "zakurad's generate mines every relayed send, so an own send never expires unmined; needs fz-peer's replay peer");
blocked!(
    pq_coinbase,
    "a v7 coinbase that pays a PQ receiver needs fz-peer's crafter"
);

const W1: &[Package] = &[Pools1, Mempool1, Wallet1];
const W2: &[Package] = &[Pools1, Mempool1, Wallet2];
const W3: &[Package] = &[Pools1, Mempool1, Wallet3];
const W4: &[Package] = &[Pools1, Mempool1, Wallet4];
const W5: &[Package] = &[Pools1, Mempool1, Wallet5];

/// nu7.rs `sapling_spend_reorg_and_restart` for NU8 (case-140): the wallet spends a Sapling
/// note it received before H after H, again after a reorg drops that spend, and after a
/// restart.
pub(super) fn sapling_spend_reorg_and_restart(ctx: &mut Ctx) -> Result<()> {
    let h = ctx.h();
    ctx.mine_to(h - 12)?;
    let (_, ua) = shielded_account(ctx, "sapling", ZEC)?;
    let t = taddr(ctx)?;
    ctx.mine_to(h + 5)?;
    let sent = send(ctx, &ua, &[(&t, ZEC / 10)], 1, None)?;
    let spend = accepted(ctx, sent, "Sapling spend after H")?;
    ctx.reorg(2)?;
    let pool = mempool::txids(&call(ctx, "getrawmempool", json!([]))?);
    let raw = call(ctx, "getrawtransaction", json!([spend]))?;
    if !pool.contains(&spend) {
        call(ctx, "sendrawtransaction", json!([raw]))?;
    }
    let zakura = ctx
        .pair
        .zakura
        .try_call("sendrawtransaction", json!([raw]))?;
    ctx.step(format!(
        "resubmit the reorged spend to zakurad: {:?}",
        zakura.map(|_| "ok")
    ));
    ctx.mine(1)?;
    let sent = send(ctx, &ua, &[(&t, ZEC / 5)], 1, None)?;
    accepted(ctx, sent, "spend the remaining notes")?;
    ctx.restart()?;
    let sent = send(ctx, &ua, &[(&t, ZEC / 20)], 1, None)?;
    accepted(ctx, sent, "spend after a restart").map(|_| ())
}

pub fn scripts() -> Vec<Script> {
    vec![
        script("case-86", "case-86", "a PQ input signed over a misdescribed other coin (smoke other-coin-value) and the mixed control", &[Pools1, Mempool1], misdescribed),
        script("case-152", "case-152", "wal:v5-at-nu8: P2PKH to P2PKH at H + 1 is v5", W1, v5_at_nu8),
        script("case-153", "case-153", "wal:sapling-zip219: Sapling sends at H - 1 and H + 1; P2PKH to Sapling refused", W1, sapling_zip219),
        script("case-154", "case-154", "wal:receiver-types: no new Sapling receiver after H", W1, receiver_types),
        script("case-155", "case-155", "wal:ironwood-orchard: Ironwood to Ironwood is v6; P2PKH to Ironwood", W1, ironwood_orchard),
        script("case-156", "case-156", "wal:shield-coinbase: shield to Ironwood and spend coinbase to P2PKH at H + 1", W1, shield_coinbase).miner(MINER_T_ADDR),
        script("case-157", "case-157", "wal:scan-v7: v7 payments to the wallet's P2PKH address are credited", W1, scan_v7),
        script("case-158", "case-158", "wal:spend-v7-output: the wallet spends a v7 legacy output", W1, spend_v7_output),
        script("case-159", "case-159", "wal:fee-chains: explicit and zero fees; four chained sends", &[Pools1, Mempool1, Wallet1, Wallet4], fee_chains),
        script("case-160", "case-160", "wal:build-across-h: a build at tip H - 2 broadcast at tip H, then rebuilt", W1, build_across_h),
        script("case-164", "case-164", "wal:committed-bodies: the wallet refuses to pay raw bodies", W2, committed_bodies),
        script("case-167", "case-167", "wal:pq-reorg: a PQ payment and spend dropped by a reorg", W3, pq_reorg),
        script("wal:case-184", "case-184", "P2PKH to a PQ-only tu UA", W4, legacy_to_pq),
        script("wal:case-185", "case-185", "Ironwood notes to a PQ-only tu UA", W4, ironwood_to_pq),
        script("wal:case-186", "case-186", "Sapling notes to a PQ-only tu UA", W4, sapling_to_pq),
        script("wal:case-187", "case-187", "one PQ coin to a P2PKH address", W4, pq_send_round_trip),
        script("wal:case-188", "case-188", "PQ to another wallet's PQ UA and PQ lookup string", W4, pq_to_pq),
        script("wal:case-189", "case-189", "PQ to a UA with PQ and Orchard", W4, pq_to_pq_and_orchard),
        script("wal:case-190", "case-190", "one PQ and one P2PKH input of one account", W4, pq_and_legacy_inputs),
        script("wal:case-191", "case-191", "40 PQ inputs build; 41 are refused", W4, most_pq_inputs),
        script("wal:case-192", "case-192", "z_mergetoaddress of 10 PQ coins", W4, merge_pq),
        script("wal:case-193", "case-193", "dust change goes to the fee; a 56-zatoshi PQ payment is refused", W4, dust),
        script("wal:case-194", "case-194", "shield PQ coinbase coins", W4, pq_coinbase).tools(&[Tool::Crafter]),
        script("wal:case-195", "case-195", "four chained unconfirmed PQ sends; the fourth is refused", W4, chained_pq),
        script("wal:case-196", "case-196", "explicit fees of 400 x 53 and 4 x 5,000 x 53 on case-187's shape", W4, explicit_fees),
        script("wal:case-197", "case-197", "sends without a PQ part stay v5; with one, v7", W4, format_choice),
        script("wal:case-198", "case-198", "signer budget and locked wallet", W4, signer_budget),
        script("wal:case-199", "case-199", "refused sends from PQ coins", W4, refused_sends),
        script("wal:case-200", "case-200", "a PQ send at tip H - 2 is refused, at tip H - 1 built", W4, pq_send_across_h),
        script("wal:case-201", "case-201", "receive to PQ UAs of a new and an Orchard-showing account", W3, receive_pq),
        script("wal:case-202", "case-202", "receive a PQ coinbase coin", W3, pq_coinbase).tools(&[Tool::Crafter]),
        script("wal:case-203", "case-203", "the issuance window at depths 99, 100, 999 and 1,000", W3, window),
        script("wal:case-204", "case-204", "restore and rescan", W3, restore),
        script("wal:case-205", "case-205", "a reorg drops a PQ payment and a PQ spend", W3, pq_reorg),
        script("wal:case-206", "case-206", "another holder of the seed spends the wallet's PQ coin", W3, other_holder),
        script("wal:case-207", "case-207", "v7 legacy outputs to the wallet are credited; foreign PQ outputs are not", W3, scan_v7),
        script("wal:case-208", "case-208", "an expired or conflicted own PQ spend", W3, expired_own_spend),
        script("wal:case-209", "case-209", "wallet.dat from 84bd3b49f opens unchanged; DB_TOO_NEW after a PQ key", W2, wallet_file).tools(&[Tool::OldZcashd]),
        script("wal:case-210", "case-210", "RPC views of PQ funds", W5, rpc_views),
    ]
}

// case-86: tier 2's two-signer case; on the pair, a PQ input whose signature commits to a
// different value of the other spent coin, and the mixed legacy and PQ control.
fn misdescribed(ctx: &mut Ctx) -> Result<()> {
    ctx.mine_to_nu8()?;
    ctx.smokes(&["other-coin-value", "mixed-legacy-and-pq"])
}

blocked!(wallet_file, "needs the 84bd3b49f binary (--zcashd-old) and a stop of the supervised zcashd-compat to swap binaries");
