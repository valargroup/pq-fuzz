//! Mode B scripts (lane `fz-peer`): crafted blocks, peer injections, the upgrade walk and
//! clock skew. Each crafted block goes to zakurad's `submitblock` and, through the replay
//! peer, to a second zcashd-compat; oracle `V` compares the verdicts, `S` the state on
//! accept, and `L` the mode B link (D-11).
//!
//! A case's expected verdict (`cases.md`) is a note in the step log, not an oracle: the
//! oracle is agreement with stock Zakura (D-8 option 1).

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{bail, ensure, Result};
use serde_json::{json, Value};

use super::{script, Script, Tool};
use crate::{
    config::Axis,
    crafting::{Crafted, Plan},
    ctx::{Blocked, Ctx, OpTrueCoin, OP_TRUE_SCRIPT},
    modeb::BlockVerdict,
    oracle::{verdict, Report},
    packages::Package::{self, *},
    peer::{wire, Hello},
    tools::BuiltTx,
};

/// Crafted blocks at or after H: the NU8 chain, and `link-1` so a rejected block never
/// costs the replay peer its connection (D-11).
const PEER_CHAIN: &[Package] = &[Pools1, Link1];
/// [`PEER_CHAIN`] plus v7 relay, for cases whose transactions are v7.
const PEER_TX: &[Package] = &[Pools1, Mempool1, Link1];
/// [`PEER_TX`] plus `rules-1`.
const PEER_RULES: &[Package] = &[Pools1, Mempool1, Rules1, Link1];

const CRAFTER: &[Tool] = &[Tool::Crafter];

/// Logs a note when zakurad's verdict is not the one `cases.md` gives.
fn expect(ctx: &mut Ctx, label: &str, crafted: &Crafted, want: &str) {
    let got = if crafted.zakura.accepted() {
        "accept"
    } else {
        "reject"
    };
    if got != want {
        ctx.step(format!(
            "note: {label}: cases.md expects {want}, zakurad answered {}",
            crafted.zakura.evidence()
        ));
    }
}

/// Crafts `plan` as `label` and notes the case's expectation.
fn craft(ctx: &mut Ctx, label: &str, plan: &Plan, want: &str) -> Result<Crafted> {
    let crafted = ctx.craft_block(label, plan)?;
    expect(ctx, label, &crafted, want);
    Ok(crafted)
}

/// An empty block on zakurad's tip (the template's coinbase only), to move the tip.
fn advance(ctx: &mut Ctx, label: &str) -> Result<()> {
    craft(ctx, label, &Plan::default(), "accept").map(|_| ())
}

fn now() -> u32 {
    u32::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or_default(),
    )
    .unwrap_or(u32::MAX)
}

/// A v4 transaction spending an `OP_TRUE` coin to the `OP_TRUE` script, framed by hand:
/// the redeem-script push needs no signature, so the bytes are valid under any branch.
fn v4_op_true_spend(coin: &OpTrueCoin, expiry: u32) -> Result<BuiltTx> {
    let mut out = Vec::new();
    out.extend_from_slice(&0x8000_0004u32.to_le_bytes());
    out.extend_from_slice(&0x892F_2085u32.to_le_bytes());
    wire::compact_size(1, &mut out);
    out.extend_from_slice(&wire::internal(&coin.txid)?);
    out.extend_from_slice(&coin.index.to_le_bytes());
    out.extend_from_slice(&[2, 0x01, 0x51]);
    out.extend_from_slice(&u32::MAX.to_le_bytes());
    wire::compact_size(1, &mut out);
    out.extend_from_slice(&(coin.value - crate::ctx::LEGACY_FEE).to_le_bytes());
    let script = hex::decode(OP_TRUE_SCRIPT)?;
    wire::compact_size(script.len() as u64, &mut out);
    out.extend_from_slice(&script);
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&expiry.to_le_bytes());
    out.extend_from_slice(&0i64.to_le_bytes());
    out.extend_from_slice(&[0, 0, 0]);
    Ok(BuiltTx {
        label: format!("v4/{}", coin.outpoint()),
        txid: wire::display(&wire::sha256d(&out)),
        raw: hex::encode(out),
        expect: Some("reject".into()),
        set: None,
    })
}

/// Submits `tx` to zakurad only and returns its verdict.
fn zakura_verdict(ctx: &Ctx, tx: &BuiltTx) -> Result<verdict::Verdict> {
    Ok(verdict::classify(
        &ctx.pair
            .zakura
            .try_call("sendrawtransaction", json!([tx.raw]))?,
    ))
}

// case-1: a v4 transaction in blocks at H and H + 1.
fn v4_at_nu8(ctx: &mut Ctx) -> Result<()> {
    ctx.mine_to_nu8()?;
    for label in ["v4-at-h", "v4-at-h+1"] {
        let coin = ctx.take_coinbase(1)?.remove(0);
        let tx = v4_op_true_spend(&coin, ctx.h() + 10)?;
        let crafted = craft(ctx, label, &Plan::txs(vec![tx.clone()]), "reject")?;
        if !crafted.zakura.accepted() {
            // Move the tip so the second row is at H + 1.
            advance(ctx, &format!("{label}/advance"))?;
        }
        ctx.submit(&tx)?;
    }
    Ok(())
}

// case-3: v5 built for the NU7 branch, in a block at H.
fn stale_branch_block(ctx: &mut Ctx) -> Result<()> {
    let h = ctx.h();
    ctx.mine_to(h - 2)?;
    let coin = ctx.take_coinbase(1)?.remove(0);
    let stale = ctx.legacy_spend(&coin)?;
    ctx.mine(1)?;
    craft(ctx, "v5-nu7-branch-at-h", &Plan::txs(vec![stale]), "reject")?;
    Ok(())
}

// case-6: a v7 transaction in a block at H - 1, and in the mempool at tip H - 2.
fn v7_before_nu8(ctx: &mut Ctx) -> Result<()> {
    let h = ctx.h();
    ctx.mine_to(h - 2)?;
    let txs = ctx.gen_txs("v5-at-nu8", 4)?;
    let v7: Vec<BuiltTx> = txs
        .into_iter()
        .filter(|tx| tx.raw.starts_with("07"))
        .collect();
    ensure!(
        !v7.is_empty(),
        "nu8x-gen v5-at-nu8 built no v7 funding transaction"
    );
    ctx.submit_all(&v7)?;
    craft(ctx, "v7-at-h-1", &Plan::txs(v7), "reject")?;
    Ok(())
}

/// Builds pqnet-smoke case `name` at tip H or later and crafts its transactions into one
/// block.
fn smoke_block(ctx: &mut Ctx, name: &str, want: &str) -> Result<Crafted> {
    let txs = ctx.smoke_txs(name, None)?;
    craft(ctx, name, &Plan::txs(txs), want)
}

// case-19 (c) and case-142: `tx` and `block` messages with 1 and 32 trailing bytes.
fn trailing_bytes(ctx: &mut Ctx) -> Result<()> {
    ctx.mine_to(ctx.h() + 1)?;
    let mut txs = vec![{
        let coin = ctx.take_coinbase(1)?.remove(0);
        ctx.legacy_spend(&coin)?
    }];
    txs.extend(ctx.smoke_txs("single-valid", None)?);
    for (n, tx) in txs.iter().enumerate() {
        let trailing = if n % 2 == 0 { vec![0u8] } else { vec![0u8; 32] };
        ctx.peer_tx(&tx.label, &hex::decode(&tx.raw)?, &trailing)?;
        let zakura = zakura_verdict(ctx, tx)?;
        let zcashd = if ctx.mode_b_has_tx(&tx.txid)? {
            verdict::Verdict::Accept
        } else {
            verdict::Verdict::Reject("not in the mode B mempool".into())
        };
        let report = verdict::compare(
            &format!("tx+{} {}", trailing.len(), tx.label),
            &zakura,
            &zcashd,
        );
        ctx.require("trailing tx", report, Some(tx.clone()))?;
    }
    for extra in [1usize, 32] {
        let block = ctx.craft(&Plan::default())?;
        let mut payload = hex::decode(block["block"].as_str().unwrap_or_default())?;
        payload.extend(vec![0u8; extra]);
        let node = ctx.mode_b()?;
        node.peer.send("block", &payload)?;
        std::thread::sleep(Duration::from_secs(2));
        let zcashd = if node.best()? == block["hash"].as_str().unwrap_or_default() {
            BlockVerdict::Accept
        } else {
            BlockVerdict::Reject("not the mode B tip".into())
        };
        let zakura = crate::modeb::zakura_submit(
            &ctx.pair.zakura,
            &block["block"],
            block["hash"].as_str().unwrap_or_default(),
        )?;
        let mut report = Report::default();
        if zakura.accepted() != zcashd.accepted() {
            report.compare(
                "V",
                format!("block+{extra}"),
                &zakura.evidence(),
                &zcashd.evidence(),
            );
        }
        ctx.require("trailing block", report, None)?;
        ctx.check_mode_b_link("trailing block")?;
        ctx.pair.wait_synced(crate::pair::SYNC_TIMEOUT)?;
    }
    ctx.check_all("trailing bytes")
}

// case-30: PQ outputs of 0, 56 and 57 zatoshis in blocks (consensus accepts all).
fn pq_output_values(ctx: &mut Ctx) -> Result<()> {
    ctx.mine_to(ctx.h())?;
    smoke_block(ctx, "pq-output-dust", "accept")?;
    smoke_block(ctx, "pq-output-min", "accept")?;
    Ok(())
}

/// Defines a script body that crafts pqnet-smoke cases at tip H with expected verdicts.
macro_rules! smoke_blocks {
    ($name:ident, [$(($case:literal, $want:literal)),* $(,)?]) => {
        fn $name(ctx: &mut Ctx) -> Result<()> {
            ctx.mine_to(ctx.h())?;
            $(smoke_block(ctx, $case, $want)?;)*
            Ok(())
        }
    };
}

smoke_blocks!(legacy_spends_pq, [("legacy-input-spends-pq", "reject")]);
smoke_blocks!(pq_spends_legacy, [("pq-input-spends-legacy", "reject")]);
smoke_blocks!(v5_spends_pq, [("v5-spends-pq", "reject")]);
smoke_blocks!(
    input_sizes,
    [
        ("input-script-standard-max", "accept"),
        ("input-script-standard-over", "accept"),
        ("tx-mempool-max", "accept"),
        ("tx-mempool-over", "accept"),
    ]
);

/// Crafts every block set `builder` makes (coinbase rebuilt for the pair, `fz-gen` member
/// 0's data and scripts kept), padding each to the size `fz-gen` computed when `pad`.
fn gen_sets(ctx: &mut Ctx, builder: &str, coins: usize, pad: bool) -> Result<()> {
    let txs = ctx.gen_txs(builder, coins)?;
    let mut sets: Vec<String> = txs.iter().filter_map(|tx| tx.set.clone()).collect();
    sets.dedup();
    ensure!(!sets.is_empty(), "nu8x-gen {builder} built no block set");
    // Funding transactions outside the sets go first, in their own block.
    let loose: Vec<BuiltTx> = txs.iter().filter(|tx| tx.set.is_none()).cloned().collect();
    if !loose.is_empty() {
        craft(
            ctx,
            &format!("{builder}/funding"),
            &Plan::txs(loose),
            "accept",
        )?;
    }
    for set in sets {
        let members: Vec<BuiltTx> = txs
            .iter()
            .filter(|tx| tx.set.as_deref() == Some(set.as_str()))
            .cloned()
            .collect();
        let (first, rest) = members.split_first().expect("a set has members");
        // fz-gen's size: its 1,487-byte header, the transaction count and the members.
        let bytes: u64 = members.iter().map(|tx| tx.raw.len() as u64 / 2).sum();
        let count = members.len() as u64;
        let target = 1_487 + if count < 0xfd { 1 } else { 3 } + bytes;
        let mut plan = Plan::txs(rest.to_vec()).with_coinbase(json!({"rebuild_from": first.raw}));
        if pad {
            plan.pad_to = Some(target);
        }
        let want = if set.contains("20001") || set.contains("2000001") || set.ends_with("-over") {
            "reject"
        } else {
            "accept"
        };
        let crafted = craft(ctx, &format!("{builder}/{set}"), &plan, want)?;
        if !crafted.zakura.accepted() {
            continue;
        }
    }
    Ok(())
}

// case-62 and case-123: block sigop totals with PQ checks.
fn sigop_blocks(ctx: &mut Ctx) -> Result<()> {
    ctx.mine_to(ctx.h())?;
    gen_sets(ctx, "sigop-block", 8, false)?;
    smoke_block(ctx, "multi-2of200-valid", "accept")?;
    Ok(())
}

// case-87 (b): a v5 spend whose inputs equal its outputs, mined at H + 1.
fn zero_fee(ctx: &mut Ctx) -> Result<()> {
    ctx.mine_to(ctx.h())?;
    let coin = ctx.take_coinbase(1)?.remove(0);
    let tx = ctx.legacy_pay(&coin, crate::config::OP_TRUE_ADDRESS, coin.value, None)?;
    craft(ctx, "v5-zero-fee", &Plan::txs(vec![tx.clone()]), "accept")?;
    // (a), B2 with the fee delta elided, needs a builder that pays no fee: none of the
    // pair's builders takes a fee of zero for v7.
    Err(Blocked("case-87 (a): no pair builder makes a zero-fee v7 transaction (nu8x-gen Fee::Exact(0) has no CLI)".into()).into())
}

/// The miner output of zakurad's current template coinbase.
fn template_miner_value(ctx: &Ctx) -> Result<i64> {
    let template = ctx.pair.zakura.call("getblocktemplate", json!([]))?;
    let raw = template["coinbasetxn"]["data"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let decoded = ctx
        .pair
        .zcashd
        .try_call("decoderawtransaction", json!([raw]))?;
    Ok(decoded
        .ok()
        .and_then(|tx| tx["vout"][0]["valueZat"].as_i64())
        .unwrap_or(0))
}

// case-97: a v7 coinbase at H + 1 removing 1 zatoshi, and the whole miner share.
fn coinbase_removal(ctx: &mut Ctx) -> Result<()> {
    ctx.mine_to(ctx.h())?;
    craft(
        ctx,
        "remove-1",
        &Plan::coinbase(json!({"zip233_amount": 1})),
        "accept",
    )?;
    let share = template_miner_value(ctx)?;
    ensure!(share > 0, "the template's miner output is empty");
    craft(
        ctx,
        "remove-miner-share",
        &Plan::coinbase(json!({"zip233_amount": share - 1})),
        "accept",
    )?;
    Ok(())
}

// case-105 needs a late-halving height on a configured network.
fn negative_delta(_: &mut Ctx) -> Result<()> {
    Err(Blocked("case-105 needs a late-halving height where subsidy < deposits + 6f/10; the pair's Regtest schedule has no such height".into()).into())
}

// case-106: v7 coinbase fields that do not match the block.
fn coinbase_mismatches(ctx: &mut Ctx) -> Result<()> {
    ctx.mine_to(ctx.h())?;
    let rows: [(&str, Value, &str); 11] = [
        ("(a) blockHeight H", json!({"height_delta": -1}), "reject"),
        ("(b) blockSubsidy +1", json!({"subsidy_delta": 1}), "reject"),
        (
            "(b) blockSubsidy -1",
            json!({"subsidy_delta": -1}),
            "reject",
        ),
        (
            "(c) extra lockbox entry",
            json!({"extra_deposit": [1, 1]}),
            "reject",
        ),
        (
            "(d) coinbase delta +1",
            json!({"coinbase_delta": 1}),
            "reject",
        ),
        (
            "(d) coinbase delta -1",
            json!({"coinbase_delta": -1}),
            "reject",
        ),
        ("(e) expiry H+2", json!({"expiry_delta": 1}), "reject"),
        ("(f) coinbase second", json!({"position": 1}), "reject"),
        ("(f) two coinbases", json!({"duplicate": true}), "reject"),
        (
            "(g) 94-byte coinbaseData",
            json!({"data": "ae".repeat(94)}),
            "accept",
        ),
        (
            "(g) 95-byte coinbaseData",
            json!({"data": "ae".repeat(95)}),
            "accept",
        ),
    ];
    for (label, spec, want) in rows {
        let mut plan = Plan::coinbase(spec);
        if label.starts_with("(f) coinbase second") {
            let coin = ctx.take_coinbase(1)?.remove(0);
            plan.txs = vec![ctx.legacy_spend(&coin)?];
        }
        craft(ctx, label, &plan, want)?;
    }
    Ok(())
}

// case-109 needs the FDLDF funding stream on the pair's Regtest.
fn pre_v7_fdldf(_: &mut Ctx) -> Result<()> {
    Err(Blocked("case-109 needs a Regtest FDLDF funding stream (zakurad funding_streams, zcashd-compat -fundingstream); nu8-pair's profile configures none".into()).into())
}

// case-111: NU6.1 = NU8 = H: a v6 coinbase paying the disbursement, a v7 coinbase, and
// Zakura's template at H.
fn disbursement_at_nu8(ctx: &mut Ctx) -> Result<()> {
    let h = ctx.h();
    ctx.mine_to(h - 1)?;
    let template = ctx.pair.zakura.call("getblocktemplate", json!([]))?;
    let version = template["coinbasetxn"]["data"]
        .as_str()
        .and_then(|raw| raw.get(..2))
        .unwrap_or("??")
        .to_string();
    ctx.step(format!(
        "case-111 (c): zakurad's template coinbase at H starts {version}"
    ));
    craft(
        ctx,
        "(b) v7 coinbase at H",
        &Plan::coinbase(json!({"version": 7})),
        "reject",
    )?;
    craft(
        ctx,
        "(a) v6 coinbase at H",
        &Plan::coinbase(json!({"version": 6})),
        "accept",
    )?;
    Ok(())
}

// case-112: coinbase PQ outputs at H.
fn coinbase_pq_outputs(ctx: &mut Ctx) -> Result<()> {
    ctx.mine_to(ctx.h() - 1)?;
    craft(
        ctx,
        "pq-output-1",
        &Plan::coinbase(json!({"pq_outputs": [1]})),
        "accept",
    )?;
    let all = template_miner_value(ctx)?;
    craft(
        ctx,
        "all-to-pq",
        &Plan::coinbase(json!({"pq_outputs": [all]})),
        "accept",
    )?;
    Ok(())
}

/// A coinbase script of `len` bytes for block height `height`: the height push, then
/// `0x00` padding. Shorter than the height push, it is `len` bytes of `OP_TRUE`.
fn coinbase_script(height: u32, len: usize) -> String {
    let mut push = Vec::new();
    let mut n = height;
    let mut digits = Vec::new();
    while n > 0 {
        digits.push((n & 0xff) as u8);
        n >>= 8;
    }
    if digits.last().is_some_and(|b| b & 0x80 != 0) {
        digits.push(0);
    }
    push.push(digits.len() as u8);
    push.extend(digits);
    if len < push.len() {
        return "51".repeat(len);
    }
    push.resize(len, 0);
    hex::encode(push)
}

// case-113: v5 and v6 coinbases at H and H + 1 with scripts of 1, 2, 100 and 101 bytes.
fn pre_v7_coinbase(ctx: &mut Ctx) -> Result<()> {
    let h = ctx.h();
    ctx.mine_to(h - 1)?;
    ctx.step(
        "case-113: from height 128 the BIP 34 height push takes 3 bytes, so the 2-byte row is \
         3 bytes (the shortest script that carries the height)",
    );
    for at in [h, h + 1] {
        if ctx.tip()? + 1 < at {
            advance(ctx, "to H")?;
        }
        for version in [5, 6] {
            for len in [1usize, 3, 100, 101] {
                let want = if (2..=100).contains(&len) {
                    "accept"
                } else {
                    "reject"
                };
                let label = format!("v{version} script {len} at H+{}", at - h);
                let crafted = craft(
                    ctx,
                    &label,
                    &Plan::coinbase(
                        json!({"version": version, "script": coinbase_script(at, len)}),
                    ),
                    want,
                )?;
                // Every row of a height builds on the same parent.
                if crafted.zakura.accepted() {
                    ctx.rewind_crafted(crafted.hash())?;
                }
            }
        }
    }
    Ok(())
}

// case-114 and case-127 need funded shielded notes.
fn shielded_rows(_: &mut Ctx) -> Result<()> {
    Err(Blocked(
        "Sapling and Orchard spends need funded shielded notes (fz-gen funded mode)".into(),
    )
    .into())
}

// case-115 needs a coinbase with a Sapling output.
fn coinbase_sapling(_: &mut Ctx) -> Result<()> {
    Err(Blocked("case-115 needs a coinbase Sapling output; nu8x-craft does not load the Sapling output prover".into()).into())
}

// case-118: lock time T by time; blocks with header time T and T + 1.
fn locktime_by_time(ctx: &mut Ctx) -> Result<()> {
    ctx.mine_to(ctx.h())?;
    // T is after median-time-past, so both header times pass the time rules and only the
    // lock time decides.
    let (min_time, _) = ctx.template_times()?;
    let t = min_time + 10;
    let txs = ctx.smoke_txs("locktime-pq-nonfinal", Some(t))?;
    craft(
        ctx,
        "header time T",
        &Plan::txs(txs.clone()).at_time(t),
        "reject",
    )?;
    craft(
        ctx,
        "header time T+1",
        &Plan::txs(txs).at_time(t + 1),
        "accept",
    )?;
    Ok(())
}

// case-124: blocks of 2,000,000 and 2,000,001 bytes of PQ spends.
fn full_blocks(ctx: &mut Ctx) -> Result<()> {
    ctx.mine_to(ctx.h())?;
    gen_sets(ctx, "full-block", 8, true)
}

// case-125: a chain of PQ spends in one block, in order and out of order.
fn pq_chains(ctx: &mut Ctx) -> Result<()> {
    ctx.mine_to(ctx.h())?;
    let txs: Vec<BuiltTx> = ctx
        .gen_txs("pq-package", 2)?
        .into_iter()
        .filter(|tx| tx.label.contains("chain-3") || tx.label.contains("funding"))
        .collect();
    ensure!(
        txs.len() >= 3,
        "pq-package built {} chain transactions",
        txs.len()
    );
    let mut swapped = txs.clone();
    let n = swapped.len();
    swapped.swap(n - 1, n - 2);
    craft(ctx, "out of order", &Plan::txs(swapped), "reject")?;
    craft(ctx, "in order", &Plan::txs(txs), "accept")?;
    Ok(())
}

// case-126: two spends of one PQ coin in one block, then one per block; and a legacy and
// a PQ input naming one PQ coin.
fn double_spends(ctx: &mut Ctx) -> Result<()> {
    ctx.mine_to(ctx.h())?;
    let txs = ctx.smoke_txs("double-spend", None)?;
    craft(
        ctx,
        "two spends in one block",
        &Plan::txs(txs.clone()),
        "reject",
    )?;
    for (n, tx) in txs.iter().enumerate() {
        let want = if n == 0 { "accept" } else { "reject" };
        craft(
            ctx,
            &format!("spend {n} alone"),
            &Plan::txs(vec![tx.clone()]),
            want,
        )?;
    }
    smoke_block(ctx, "same-coin-legacy-and-pq", "reject")?;
    Ok(())
}

// case-130: one block with every transaction version.
fn every_version(ctx: &mut Ctx) -> Result<()> {
    ctx.mine_to(ctx.h())?;
    gen_sets(ctx, "every-version-block", 6, false)
}

/// Starts a fresh mode B node with the replay peer introducing itself by `hello`, waits
/// for the handshake and for the tip, and reports whether the link held.
fn hello_holds(ctx: &mut Ctx, hello: Hello) -> Result<bool> {
    ctx.drop_mode_b();
    match ctx.mode_b_with(hello) {
        Ok(node) => {
            let report = node.check_link();
            Ok(report.agrees())
        }
        Err(error) => {
            ctx.step(format!("mode B with {hello:?}: {error:#}"));
            ctx.drop_mode_b();
            Ok(false)
        }
    }
}

// case-138: the replay peer advertises 170200 and 170190 past H.
fn protocol_floor(ctx: &mut Ctx) -> Result<()> {
    ctx.mine_to(ctx.h() + 1)?;
    let zakura = Hello::zakura_regtest();
    ensure!(
        hello_holds(ctx, zakura)?,
        "zcashd-compat dropped a peer advertising Zakura's 170200 past H"
    );
    let old = Hello {
        protocol: wire::PRE_NU8_PROTOCOL,
        ..zakura
    };
    let held = hello_holds(ctx, old)?;
    ctx.step(format!(
        "case-138: a 170190 peer past H {} (zcashd-compat's NU8 floor)",
        if held { "stays" } else { "is dropped" }
    ));
    ctx.drop_mode_b();
    Ok(())
}

// case-139: service bits NODE_NETWORK, and with bit 24, 25 or 26.
fn service_bits(ctx: &mut Ctx) -> Result<()> {
    ctx.mine_to(ctx.h() + 1)?;
    for bit in [None, Some(24), Some(25), Some(26)] {
        let hello = Hello {
            services: wire::NODE_NETWORK | bit.map_or(0, |b| 1u64 << b),
            ..Hello::zakura_regtest()
        };
        ensure!(
            hello_holds(ctx, hello)?,
            "zcashd-compat dropped the replay peer with service bit {bit:?}"
        );
        advance(ctx, &format!("block with services bit {bit:?}"))?;
    }
    ctx.drop_mode_b();
    Ok(())
}

// case-141 (c), (d): the replay peer announces a v7 transaction by MSG_WTX and by MSG_TX.
fn v7_inventory(ctx: &mut Ctx) -> Result<()> {
    ctx.mine_to(ctx.h())?;
    for (kind, name) in [(wire::MSG_WTX, "MSG_WTX"), (wire::MSG_TX, "MSG_TX")] {
        let txs = ctx.smoke_txs("single-valid", None)?;
        let tx = txs
            .last()
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("no spend"))?;
        // zakurad first: it reports the auth digest of a transaction it holds.
        let zakura = zakura_verdict(ctx, &tx)?;
        let auth = crate::tools::auth_digest(&ctx.pair.zakura, &tx)?;
        ctx.peer_announce_tx(&tx, kind, auth)?;
        std::thread::sleep(Duration::from_secs(3));
        let held = ctx.mode_b_has_tx(&tx.txid)?;
        ctx.step(format!(
            "case-141: v7 announced by {name}: mode B {} it; zakurad {}",
            if held { "fetched" } else { "did not fetch" },
            zakura.word()
        ));
        let zcashd = if held {
            verdict::Verdict::Accept
        } else {
            verdict::Verdict::Reject(format!("not fetched after {name}"))
        };
        if kind == wire::MSG_WTX {
            let report = verdict::compare(&format!("v7 by {name}"), &zakura, &zcashd);
            ctx.require("v7 inventory", report, Some(tx))?;
        }
        ctx.check_mode_b_link("v7 inventory")?;
        ctx.mine(1)?;
    }
    Ok(())
}

// case-143: the replay peer relays invalid and stale transactions; the link holds.
fn invalid_relays(ctx: &mut Ctx) -> Result<()> {
    let h = ctx.h();
    ctx.mine_to(h - 2)?;
    let coin = ctx.take_coinbase(1)?.remove(0);
    let stale = ctx.legacy_spend(&coin)?;
    ctx.mine_to(h + 1)?;
    let mut txs = vec![stale];
    txs.extend(ctx.smoke_txs("legacy-input-spends-pq", None)?);
    txs.extend(ctx.smoke_txs("fee-delta-positive", None)?);
    for tx in &txs {
        ctx.peer_tx(&tx.label, &hex::decode(&tx.raw)?, &[])?;
        let zakura = zakura_verdict(ctx, tx)?;
        let zcashd = if ctx.mode_b_has_tx(&tx.txid)? {
            verdict::Verdict::Accept
        } else {
            verdict::Verdict::Reject("not in the mode B mempool".into())
        };
        let report = verdict::compare(&format!("relayed {}", tx.label), &zakura, &zcashd);
        ctx.require("invalid relay", report, Some(tx.clone()))?;
    }
    Ok(())
}

// case-172: sigop scope in v7 blocks (ground commitments, 0xae coinbaseData).
fn sigop_scope(ctx: &mut Ctx) -> Result<()> {
    ctx.mine_to(ctx.h())?;
    gen_sets(ctx, "sigop-grind", 8, false)
}

// case-174: header times at the future limit, with the mode B clock lagging 60 s; the
// block arrives again after the clock returns. On Regtest, blocks carry the wall clock,
// so the template's `maxtime` is median-time-past + 90 minutes or now + 2 hours,
// whichever is lower; the step log names which one bound.
fn clock_skew(ctx: &mut Ctx) -> Result<()> {
    ctx.mine_to(ctx.h() + 1)?;
    let (inside, over, bound) = ctx.future_times()?;
    ctx.step(format!(
        "case-174: the {bound} limit binds; header times {inside} and {over}"
    ));
    let past = ctx.craft(&Plan::default().at_time(over))?;
    let crafted = ctx.send_crafted("time past the limit", past)?;
    expect(ctx, "time past the limit", &crafted, "reject");
    ctx.mode_b()?
        .zcashd
        .call("setmocktime", json!([now() - 60]))?;
    let block = ctx.craft(&Plan::default().at_time(inside))?;
    let raw = hex::decode(block["block"].as_str().unwrap_or_default())?;
    let lagging = ctx.mode_b()?.send_block(&raw)?;
    ctx.step(format!(
        "case-174 (b): mode B with a clock 60 s behind: {}",
        lagging.evidence()
    ));
    ctx.mode_b()?.zcashd.call("setmocktime", json!([0]))?;
    if !lagging.accepted() {
        ctx.mode_b()?
            .reconsider(block["hash"].as_str().unwrap_or_default())?;
    }
    // The block again, with the clock back.
    let crafted = ctx.send_crafted("time inside the limit, again", block)?;
    if !crafted.zcashd.accepted() {
        bail!("mode B zcashd-compat did not take the block again after its clock returned");
    }
    Ok(())
}

// case-178: public Testnet blocks from 4,726,000 replayed through the replay peer.
fn testnet_replay(_: &mut Ctx) -> Result<()> {
    Err(Blocked("case-178 replays a public Testnet export from the campaign node (nu8-pair export-chain / replay-chain --network testnet); it waits for Evan's OK".into()).into())
}

// case-180: the pre-NU8 build runs past H, then the NU8 build restarts on its datadir,
// and again with -reindex.
fn binary_upgrade(ctx: &mut Ctx) -> Result<()> {
    let old = ctx
        .pair
        .bins
        .zcashd_old
        .clone()
        .ok_or_else(|| Blocked("--zcashd-old is not set".into()))?;
    let new = ctx.pair.bins.zcashd.clone();
    let h = ctx.h();
    ctx.mine_to(h - 2)?;
    ctx.drop_mode_b();
    let dir = ctx.pair.dir.join("mode-b-upgrade");
    // The pre-NU8 build refuses an unknown branch ID in `-nuparams`, so it starts without
    // NU8's entry; the NU8 build gets the full arguments.
    let nu8 = crate::config::UPGRADES
        .iter()
        .find(|upgrade| upgrade.name == "nu8")
        .map(|upgrade| format!("-nuparams={}:", upgrade.branch_id))
        .unwrap_or_default();
    let old_args: Vec<String> = ctx
        .profile()
        .zcashd_network_args()
        .into_iter()
        .filter(|arg| !arg.starts_with(&nu8))
        .collect();
    let mut node = crate::modeb::ModeB::start(
        &old,
        crate::modeb::Network::RegtestArgs(old_args),
        Hello::zakura_regtest(),
        &dir,
    )?;
    node.sync(&ctx.pair.zakura)?;
    ctx.mine_to(h + 2)?;
    node.mirror(&ctx.pair.zakura)?;
    std::thread::sleep(Duration::from_secs(5));
    let stuck = node.height()?;
    ctx.step(format!(
        "case-180: the pre-NU8 build stopped at {stuck} (H = {h}); expected below H"
    ));
    node.restart(
        Some(&new),
        Some(crate::modeb::Network::Regtest(ctx.profile())),
        &[],
    )?;
    if let Err(error) = node.sync(&ctx.pair.zakura) {
        // The old build may have marked block H invalid; that mark survives the upgrade.
        let at_h = ctx.pair.zakura.call("getblockhash", json!([h]))?;
        ctx.step(format!(
            "case-180: the NU8 build did not follow ({error:#}); reconsiderblock H"
        ));
        node.reconsider(at_h.as_str().unwrap_or_default())?;
        node.sync(&ctx.pair.zakura)?;
    }
    ctx.step("case-180: the NU8 build on the old datadir reached zakurad's tip");
    node.restart(None, None, &["-reindex"])?;
    node.sync(&ctx.pair.zakura)?;
    ctx.step("case-180 (c): -reindex reached zakurad's tip");
    ctx.modeb = Some(node);
    ctx.check_mode_b_state("upgrade")
}

/// `nu8-pair peer-check`: the replay peer's handshake, a crafted block that rebuilds
/// zakurad's template byte for byte, a block crafted with a spend, and a `tx` message with
/// one trailing byte. Each step checks the mode B link.
pub fn peer_check(ctx: &mut Ctx) -> Result<()> {
    // Two coinbase coins mature for the spends below.
    ctx.mine(102)?;
    let (protocol, services) = {
        let node = ctx.mode_b()?;
        node.peer.wait_handshake(Duration::from_secs(5))?
    };
    ctx.step(format!(
        "peer-check: mode B zcashd-compat at protocol {protocol}, services {services:#x}, \
         synced to zakurad's tip"
    ));
    ctx.check_mode_b_link("handshake")?;

    // Rebuild zakurad's template: its coinbase and transactions, its time.
    let template = ctx.pair.zakura.call("getblocktemplate", json!([]))?;
    let mut plan = Plan::coinbase(json!({}));
    plan.keep_template_txs = true;
    let rebuilt = ctx.craft(&plan)?;
    ensure!(
        rebuilt["coinbase"] == template["coinbasetxn"]["data"],
        "nu8x-craft rebuilt the template coinbase as {} instead of {}",
        rebuilt["coinbase"],
        template["coinbasetxn"]["data"]
    );
    for (ours, theirs) in [
        ("merkle_root", "merkleroot"),
        ("auth_data_root", "authdataroot"),
        ("block_commitments_hash", "blockcommitmentshash"),
    ] {
        ensure!(
            rebuilt[ours] == template["defaultroots"][theirs],
            "nu8x-craft's {ours} {} is not the template's {}",
            rebuilt[ours],
            template["defaultroots"][theirs]
        );
    }
    let crafted = ctx.send_crafted("template", rebuilt)?;
    ensure!(
        crafted.zakura.accepted() && crafted.zcashd.accepted(),
        "the rebuilt template block: zakura {}, mode B {}",
        crafted.zakura.evidence(),
        crafted.zcashd.evidence()
    );
    let stored = ctx
        .pair
        .zakura
        .call("getblock", json!([crafted.hash(), 0]))?;
    ensure!(
        stored == crafted.block["block"],
        "zakurad stored other bytes for {}",
        crafted.hash()
    );
    ctx.step("peer-check: zakurad stored the crafted template block byte for byte");

    // A block with a spend, and the spend's coinbase rebuilt for its fee.
    let coin = ctx.take_coinbase(1)?.remove(0);
    let spend = ctx.legacy_spend(&coin)?;
    let crafted = ctx.craft_block("one spend", &Plan::txs(vec![spend]))?;
    ensure!(
        crafted.zakura.accepted() && crafted.zcashd.accepted(),
        "the one-spend block: zakura {}, mode B {}",
        crafted.zakura.evidence(),
        crafted.zcashd.evidence()
    );

    // A `tx` message with a trailing byte (case-19 (c)).
    let coin = ctx.take_coinbase(1)?.remove(0);
    let tx = ctx.legacy_spend(&coin)?;
    ctx.peer_tx(&tx.label, &hex::decode(&tx.raw)?, &[0])?;
    let taken = ctx.mode_b_has_tx(&tx.txid)?;
    ctx.step(format!(
        "peer-check: a tx message with one trailing byte: mode B {}",
        if taken { "took it" } else { "refused it" }
    ));
    let (connections, closed) = ctx.mode_b()?.peer.connection_state();
    ensure!(
        connections == 1 && closed.is_none(),
        "the replay peer lost its link: {connections} connections, closed {closed:?}"
    );
    Ok(())
}

/// Every mode B script.
pub fn scripts() -> Vec<Script> {
    vec![
        script(
            "peer:case-1",
            "case-1",
            "v4 at NU8 in blocks at H and H + 1",
            PEER_CHAIN,
            v4_at_nu8,
        )
        .tools(CRAFTER),
        script(
            "peer:case-3",
            "case-3",
            "v5 with the NU7 branch ID in an NU8 block",
            PEER_CHAIN,
            stale_branch_block,
        )
        .tools(CRAFTER),
        script(
            "peer:case-6",
            "case-6",
            "v7 in a block at H - 1",
            PEER_CHAIN,
            v7_before_nu8,
        )
        .tools(CRAFTER),
        script(
            "peer:case-19",
            "case-19",
            "(c) trailing bytes after tx and block messages",
            PEER_TX,
            trailing_bytes,
        )
        .tools(CRAFTER),
        script(
            "peer:case-30",
            "case-30",
            "0-, 56- and 57-zatoshi PQ outputs in blocks",
            PEER_TX,
            pq_output_values,
        )
        .tools(CRAFTER),
        script(
            "peer:case-32",
            "case-32",
            "a legacy input spending a PQ coin, in a block",
            PEER_TX,
            legacy_spends_pq,
        )
        .tools(CRAFTER),
        script(
            "peer:case-33",
            "case-33",
            "a PQ input spending a legacy coin, in a block",
            PEER_TX,
            pq_spends_legacy,
        )
        .tools(CRAFTER),
        script(
            "peer:case-34",
            "case-34",
            "a v5 transaction spending a PQ coin, in a block",
            PEER_TX,
            v5_spends_pq,
        )
        .tools(CRAFTER),
        script(
            "peer:case-46",
            "case-46",
            "inputs and transactions over the relay limits, in blocks",
            PEER_TX,
            input_sizes,
        )
        .tools(CRAFTER),
        script(
            "peer:case-62",
            "case-62",
            "PQ sigops in block totals",
            PEER_TX,
            sigop_blocks,
        )
        .tools(CRAFTER),
        script(
            "peer:case-87",
            "case-87",
            "zero-fee transactions mined at H + 1",
            PEER_CHAIN,
            zero_fee,
        )
        .tools(CRAFTER),
        script(
            "peer:case-97",
            "case-97",
            "NSM removal by a v7 coinbase",
            PEER_CHAIN,
            coinbase_removal,
        )
        .tools(CRAFTER),
        script(
            "peer:case-105",
            "case-105",
            "negative coinbase delta",
            PEER_CHAIN,
            negative_delta,
        )
        .tools(CRAFTER),
        script(
            "peer:case-106",
            "case-106",
            "v7 coinbase fields that do not match the block",
            PEER_RULES,
            coinbase_mismatches,
        )
        .tools(CRAFTER),
        script(
            "peer:case-109",
            "case-109",
            "pre-v7 coinbase with an FDLDF deposit",
            PEER_CHAIN,
            pre_v7_fdldf,
        )
        .tools(CRAFTER),
        Script {
            axis: Axis::Nu6_1AtNu8,
            ..script(
                "peer:case-111",
                "case-111",
                "ZIP 271 disbursement at NU8",
                PEER_CHAIN,
                disbursement_at_nu8,
            )
            .tools(CRAFTER)
        },
        script(
            "peer:case-112",
            "case-112",
            "coinbase PQ outputs",
            PEER_CHAIN,
            coinbase_pq_outputs,
        )
        .tools(CRAFTER),
        script(
            "peer:case-113",
            "case-113",
            "v5 and v6 coinbases at H and H + 1",
            PEER_CHAIN,
            pre_v7_coinbase,
        )
        .tools(CRAFTER),
        script(
            "peer:case-114",
            "case-114",
            "Sapling value balance around H",
            PEER_RULES,
            shielded_rows,
        )
        .tools(CRAFTER),
        script(
            "peer:case-115",
            "case-115",
            "coinbase Sapling outputs",
            PEER_RULES,
            coinbase_sapling,
        )
        .tools(CRAFTER),
        script(
            "peer:case-118",
            "case-118",
            "lock time by time against the header time",
            PEER_TX,
            locktime_by_time,
        )
        .tools(CRAFTER),
        script(
            "peer:case-123",
            "case-123",
            "block sigop totals 19,999 to 20,001",
            PEER_TX,
            sigop_blocks,
        )
        .tools(CRAFTER),
        script(
            "peer:case-124",
            "case-124",
            "blocks of 2,000,000 and 2,000,001 bytes",
            PEER_TX,
            full_blocks,
        )
        .tools(CRAFTER),
        script(
            "peer:case-125",
            "case-125",
            "chains of PQ spends in one block",
            PEER_TX,
            pq_chains,
        )
        .tools(CRAFTER),
        script(
            "peer:case-126",
            "case-126",
            "two spends of one PQ coin in one block",
            PEER_TX,
            double_spends,
        )
        .tools(CRAFTER),
        script(
            "peer:case-127",
            "case-127",
            "NU7 block limits at NU8",
            PEER_RULES,
            shielded_rows,
        )
        .tools(CRAFTER),
        script(
            "peer:case-130",
            "case-130",
            "one block with every transaction version",
            PEER_TX,
            every_version,
        )
        .tools(CRAFTER),
        script(
            "peer:case-138",
            "case-138",
            "the replay peer at 170200 and 170190 past H",
            PEER_CHAIN,
            protocol_floor,
        )
        .tools(CRAFTER),
        script(
            "peer:case-139",
            "case-139",
            "the replay peer's service bits",
            PEER_CHAIN,
            service_bits,
        )
        .tools(CRAFTER),
        script(
            "peer:case-141",
            "case-141",
            "v7 announced by MSG_WTX and MSG_TX",
            PEER_TX,
            v7_inventory,
        )
        .tools(CRAFTER),
        script(
            "peer:case-142",
            "case-142",
            "trailing bytes after tx and block messages",
            PEER_TX,
            trailing_bytes,
        )
        .tools(CRAFTER),
        script(
            "peer:case-143",
            "case-143",
            "the replay peer relays invalid and stale transactions",
            PEER_TX,
            invalid_relays,
        )
        .tools(CRAFTER),
        script(
            "peer:case-172",
            "case-172",
            "legacy sigop scope in v7 blocks",
            PEER_TX,
            sigop_scope,
        )
        .tools(CRAFTER),
        script(
            "peer:case-174",
            "case-174",
            "header times at the 2-hour limit with a lagging clock",
            PEER_CHAIN,
            clock_skew,
        )
        .tools(CRAFTER),
        script(
            "peer:case-178",
            "case-178",
            "public Testnet replay from 4,726,000",
            PEER_CHAIN,
            testnet_replay,
        )
        .tools(CRAFTER),
        script(
            "walk:upgrade",
            "case-180",
            "pre-NU8 build past H, then the NU8 build on its datadir",
            PEER_CHAIN,
            binary_upgrade,
        )
        .tools(&[Tool::Crafter, Tool::OldZcashd]),
    ]
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    /// The lane's "Cases to pass" (`lanes/fz-peer.md`).
    const CASES: &[u32] = &[
        1, 3, 6, 19, 30, 32, 33, 34, 46, 62, 87, 97, 105, 106, 109, 111, 112, 113, 114, 115, 118,
        123, 124, 125, 126, 127, 130, 138, 139, 141, 142, 143, 172, 174, 178, 180,
    ];

    #[test]
    fn every_case_of_the_lane_has_a_mode_b_script() {
        let covered: BTreeSet<String> = scripts().iter().map(|s| s.case.to_string()).collect();
        let missing: Vec<String> = CASES
            .iter()
            .map(|n| format!("case-{n}"))
            .filter(|case| !covered.contains(case))
            .collect();
        assert!(missing.is_empty(), "cases without a script: {missing:?}");
    }

    #[test]
    fn coinbase_scripts_have_the_requested_length() {
        assert_eq!(coinbase_script(150, 3), "029600");
        assert_eq!(coinbase_script(150, 100).len(), 200);
        assert_eq!(coinbase_script(150, 1), "51");
        assert_eq!(coinbase_script(151, 2), "5151");
        assert_eq!(coinbase_script(100, 2), "0164");
    }

    #[test]
    fn v4_spends_are_framed_by_hand() {
        let coin = OpTrueCoin {
            txid: "11".repeat(32),
            index: 2,
            value: 100_000,
            height: 1,
            coinbase: true,
        };
        let tx = v4_op_true_spend(&coin, 160).unwrap();
        let raw = hex::decode(&tx.raw).unwrap();
        assert_eq!(&raw[..8], &[0x04, 0, 0, 0x80, 0x85, 0x20, 0x2f, 0x89]);
        // header, one input (36 + 3 + 4), one output (8 + 1 + 23), times, balance, counts
        assert_eq!(raw.len(), 8 + 1 + 43 + 1 + 32 + 8 + 8 + 3);
        assert_eq!(tx.txid, wire::display(&wire::sha256d(&raw)));
    }

    #[test]
    fn mode_b_scripts_need_the_link_package() {
        for script in scripts() {
            assert!(
                script.needs.contains(&Link1),
                "{} can lose the replay peer without link-1",
                script.name
            );
        }
    }
}
