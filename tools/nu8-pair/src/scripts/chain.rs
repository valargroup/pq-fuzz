//! Chain cases: activation, subsidy and pools, reorgs, restarts, the link across H, and the
//! configuration axis. Includes the NU8 versions of Zakura's `nu7.rs` tests (case-140).

use std::{
    process::{Command, Stdio},
    thread::sleep,
    time::{Duration, Instant},
};

use anyhow::{anyhow, bail, ensure, Result};
use serde_json::{json, Value};

use super::{script, Script, Tool, NU8_CHAIN, NU8_TX};
use crate::{
    config::{
        self, Axis, Layout, Profile, NU7_BRANCH_ID, NU8_BRANCH_ID, OP_TRUE_ADDRESS,
        UNIFIED_MINER_ADDRESS,
    },
    ctx::{Ctx, LEGACY_FEE},
    oracle::{at, zatoshis, Report},
    packages::Package::*,
    pair,
    rpc::Client,
    tools,
};

/// Compares `getblocksubsidy` at `height` on both nodes and returns the total subsidy
/// (Zakura's `agreed_block_subsidy`, plus the per-stream values).
fn agreed_subsidy(ctx: &mut Ctx, height: u32) -> Result<i64> {
    let zakura = ctx.pair.zakura.call("getblocksubsidy", json!([height]))?;
    let zcashd = ctx.pair.zcashd.call("getblocksubsidy", json!([height]))?;
    let mut report = Report::default();
    for field in [
        "miner",
        "totalblocksubsidy",
        "fundingstreamstotal",
        "lockboxtotal",
    ] {
        report.compare(
            "S",
            format!("getblocksubsidy({height}).{field}"),
            &json!(zatoshis(&zakura[field])),
            &json!(zatoshis(&zcashd[field])),
        );
    }
    let streams = |value: &Value| -> Vec<Value> {
        value["fundingstreams"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|stream| json!([stream["recipient"], stream["valueZat"], stream["address"]]))
            .collect()
    };
    report.compare(
        "S",
        format!("getblocksubsidy({height}).fundingstreams"),
        &json!(streams(&zakura)),
        &json!(streams(&zcashd)),
    );
    ctx.require(&format!("getblocksubsidy {height}"), report, None)?;
    zatoshis(&zakura["totalblocksubsidy"]).ok_or_else(|| anyhow!("no subsidy at {height}"))
}

/// Mines from the tip to `to` one block at a time, comparing every block's subsidy and,
/// when `fees` is set, paying a v5 fee transaction into each block.
fn subsidy_walk(ctx: &mut Ctx, to: u32, fees: bool) -> Result<()> {
    while ctx.tip()? < to {
        if fees {
            let coin = ctx.take_coinbase(1)?.remove(0);
            let tx = ctx.legacy_spend(&coin)?;
            ctx.submit_all(&[tx])?;
        }
        let height = ctx.mine(1)?;
        agreed_subsidy(ctx, height)?;
    }
    Ok(())
}

// case-98, case-110: NSM balance and the FDLDF pool after every block from H - 3 to H + 5,
// with fees, then ZIP 233 removals.
fn nsm_and_fdldf(ctx: &mut Ctx) -> Result<()> {
    let h = ctx.h();
    ctx.mine_to(h - 3)?;
    subsidy_walk(ctx, h + 1, true)?;
    ctx.gen("nsm-remove", 4)?;
    subsidy_walk(ctx, h + 5, true)
}

// case-99, case-100, case-103, case-108: block subsidy, reissuance and funding streams on
// every block across H on Regtest.
pub(super) fn subsidy_across_h(ctx: &mut Ctx) -> Result<()> {
    let h = ctx.h();
    ctx.mine_to(h - 2)?;
    subsidy_walk(ctx, h + 20, false)
}

// case-116: zakurad mines to its unified miner address, so coinbases pay Ironwood.
fn ironwood_coinbase(ctx: &mut Ctx) -> Result<()> {
    let h = ctx.h();
    ctx.mine_to(h + 2)?;
    Ok(())
}

// case-120 (a): a v5 transaction built at H - 5 with expiry H - 1, offered at tip H - 2
// (mined at H - 1) and, a second one, at tip H - 1 (expired and on the old branch).
fn expiry_at_boundary(ctx: &mut Ctx) -> Result<()> {
    let h = ctx.h();
    ctx.mine_to(h - 5)?;
    let coins = ctx.take_coinbase(2)?;
    let mut first = ctx.legacy_pay(
        &coins[0],
        OP_TRUE_ADDRESS,
        coins[0].value - LEGACY_FEE,
        Some(h - 1),
    )?;
    first.label = "v5-expiry-h-1-at-tip-h-2".into();
    let mut second = ctx.legacy_pay(
        &coins[1],
        OP_TRUE_ADDRESS,
        coins[1].value - LEGACY_FEE,
        Some(h - 1),
    )?;
    second.label = "v5-expiry-h-1-at-tip-h-1".into();
    ctx.mine_to(h - 2)?;
    let submitted = ctx.submit_all(&[first])?;
    ctx.mine_submitted(&submitted)?;
    let submitted = ctx.submit_all(&[second])?;
    ensure!(
        submitted.iter().all(|item| !item.zakura.accepted()),
        "zakurad took an expired v5 at H"
    );
    ctx.mine(1)?;
    Ok(())
}

// case-128, case-129: blocks H - 1, H and H + 1 one at a time, with v7 transactions in H
// and H + 1. Every block's commitments and history root must match for zcashd-compat to
// connect it.
fn history_and_commitments(ctx: &mut Ctx) -> Result<()> {
    ctx.mine_to_nu8()?;
    ctx.smoke("single-valid", None)?;
    ctx.smoke("multi-2of3-valid", None)?;
    Ok(())
}

// case-132: at tips H - 2, H - 1 and H: v5 with the current branch, v5 and v6 signed for
// NU8, and v7.
fn heights_around_h(ctx: &mut Ctx) -> Result<()> {
    let h = ctx.h();
    for tip in [h - 2, h - 1, h] {
        ctx.mine_to(tip)?;
        let coin = ctx.take_coinbase(1)?.remove(0);
        let current = ctx.legacy_spend(&coin)?;
        ctx.submit_all(&[current])?;
        // v5 and v6 signed with the NU8 branch ID, each on its own coins: refused at tip
        // H - 2, accepted from tip H - 1.
        for builder in ["v5-at-nu8", "v6-at-nu8"] {
            let seed = ctx.next_seed();
            let coins: Vec<String> = ctx
                .take_coinbase(4)?
                .iter()
                .map(|coin| coin.gen_arg())
                .collect();
            let path = ctx.pair.dir.join(format!("gen-{builder}-{tip}.jsonl"));
            let generated =
                tools::generate(&ctx.pair.bins.nu8x_gen, builder, &coins, h, seed, &path)?;
            ctx.gen_records.extend(generated.records);
            // Block-set transactions are fz-peer's, as in `Ctx::gen`.
            let txs: Vec<_> = generated
                .txs
                .into_iter()
                .filter(|tx| tx.set.is_none())
                .collect();
            ctx.submit_all(&txs)?;
        }
        ctx.mine(1)?;
    }
    // v7 once NU8 is active; v7 at lower tips needs a PQ coin, which only exists from H.
    ctx.smoke("single-valid", None)?;
    Ok(())
}

// case-133: chain A holds PQ coins, a ZIP 233 removal and the first NU8 blocks; chain B
// forks at H - 2 and grows past it.
fn reorg_across_h(ctx: &mut Ctx) -> Result<()> {
    let h = ctx.h();
    ctx.mine_to(h - 2)?;
    ctx.mine(1)?;
    ctx.smoke("single-valid", None)?;
    ctx.gen("nsm-remove", 4)?;
    let tip = ctx.tip()?;
    ctx.reorg(tip - (h - 2))?;
    ctx.mine(1)?;
    Ok(())
}

// case-135: a two-block reorg at H + 5 that drops removals, fees and deposits.
fn undo_pools(ctx: &mut Ctx) -> Result<()> {
    let h = ctx.h();
    ctx.mine_to(h + 3)?;
    ctx.gen("nsm-remove", 4)?;
    let removal = ctx.tip()?;
    ctx.smoke("single-valid", None)?;
    // Drop every block from the removal's up: the removal, the funding and the spend.
    let depth = ctx.tip()? - removal + 1;
    ctx.reorg(depth)?;
    ctx.mine(1)?;
    Ok(())
}

// case-137: the NU8 build stays connected through H (L every block) and reconnects
// after a restart at tip H + 1. The 170190 half is `fz-peer`'s replay peer (case-138).
fn handshake_across_h(ctx: &mut Ctx) -> Result<()> {
    let h = ctx.h();
    ctx.mine_to(h + 1)?;
    let protocol = ctx.pair.zcashd.call("getnetworkinfo", json!([]))?["protocolversion"].clone();
    ensure!(
        protocol.as_i64() >= Some(crate::oracle::link::NU8_PROTOCOL_VERSION),
        "zcashd-compat advertises protocol {protocol}, below the NU8 build's"
    );
    ctx.restart()?;
    ctx.mine(1)?;
    Ok(())
}

/// The state `nu7.rs` compares: height, tip, branch, NSM balance and chain supply.
fn agreed_chain_state(ctx: &mut Ctx) -> Result<Value> {
    let zakura = ctx.pair.zakura.call("getblockchaininfo", json!([]))?;
    let zcashd = ctx.pair.zcashd.call("getblockchaininfo", json!([]))?;
    let mut report = Report::default();
    let mut agreed = serde_json::Map::new();
    for field in [
        "blocks",
        "bestblockhash",
        "consensus.chaintip",
        "nsmValueBalanceZat",
        "chainSupply.chainValueZat",
    ] {
        report.compare("S", field, at(&zakura, field), at(&zcashd, field));
        agreed.insert(field.to_string(), at(&zakura, field).clone());
    }
    ctx.require("agreed chain state", report, None)?;
    Ok(Value::Object(agreed))
}

fn mine_and_agree(ctx: &mut Ctx, blocks: u32) -> Result<Value> {
    ctx.mine(blocks)?;
    agreed_chain_state(ctx)
}

// nu7.rs `activation_follows_zakurad`, for NU8.
fn activation_follows_zakurad(ctx: &mut Ctx) -> Result<()> {
    let h = ctx.h();
    let before = mine_and_agree(ctx, h - 1)?;
    ensure!(
        before["consensus.chaintip"] == NU7_BRANCH_ID,
        "unexpected branch before NU8: {before}"
    );
    let activation = mine_and_agree(ctx, 1)?;
    ensure!(
        activation["consensus.chaintip"] == NU8_BRANCH_ID,
        "NU8 did not activate at {h}: {activation}"
    );
    for height in [h - 1, h, h + 1] {
        agreed_subsidy(ctx, height)?;
    }
    mine_and_agree(ctx, 5)?;
    Ok(())
}

/// `(version, versiongroupid, expiryheight)` of a raw transaction zcashd-compat builds for
/// the next block.
fn new_transaction_shape(ctx: &mut Ctx) -> Result<(i64, String, i64)> {
    let raw = ctx.pair.zcashd.call(
        "createrawtransaction",
        json!([[{"txid": "0000000000000000000000000000000000000000000000000000000000000001", "vout": 0}], {}]),
    )?;
    let decoded = ctx.pair.zcashd.call("decoderawtransaction", json!([raw]))?;
    Ok((
        decoded["version"].as_i64().unwrap_or_default(),
        decoded["versiongroupid"]
            .as_str()
            .unwrap_or_default()
            .to_string(),
        decoded["expiryheight"].as_i64().unwrap_or_default(),
    ))
}

// nu7.rs `fee_burn_and_wallet_transactions`, for NU8: zcashd-compat's raw transactions
// keep v5 with the NU7 expiry rule across H, and two fee transactions burn
// floor(6 * fees / 10) on both nodes.
fn fee_burn(ctx: &mut Ctx) -> Result<()> {
    let h = ctx.h();
    ctx.mine_to(h - 3)?;
    let (version, _, expiry) = new_transaction_shape(ctx)?;
    ensure!(
        version == 5 && expiry == i64::from(h) - 1,
        "unexpected pre-NU8 shape: v{version}, expiry {expiry}"
    );
    ctx.mine_to(h + 2)?;
    let (version, group, expiry) = new_transaction_shape(ctx)?;
    let next = i64::from(ctx.tip()?) + 1;
    ensure!(
        version == 5 && group == "26a7270a" && expiry == next + 120,
        "unexpected post-NU8 shape: v{version}, group {group}, expiry {expiry}"
    );
    let coins = ctx.take_coinbase(2)?;
    let mut txs = Vec::new();
    for coin in &coins {
        txs.push(ctx.legacy_spend(coin)?);
    }
    ctx.submit_all(&txs)?;
    let before = agreed_chain_state(ctx)?;
    let after = mine_and_agree(ctx, 1)?;
    let height = ctx.tip()?;
    let subsidy = agreed_subsidy(ctx, height)?;
    let burned = 6 * 2 * LEGACY_FEE / 10;
    let get = |state: &Value, field: &str| {
        state[field]
            .as_i64()
            .ok_or_else(|| anyhow!("no {field}: {state}"))
    };
    ensure!(
        get(&after, "nsmValueBalanceZat")? == get(&before, "nsmValueBalanceZat")? + burned,
        "the NSM balance did not grow by {burned}: {before} then {after}"
    );
    ensure!(
        get(&after, "chainSupply.chainValueZat")?
            == get(&before, "chainSupply.chainValueZat")? + subsidy - burned,
        "the chain supply did not grow by the subsidy minus {burned}: {before} then {after}"
    );
    Ok(())
}

// nu7.rs `burst_sync_and_restart`, for NU8: 300 blocks across H without a reconnect, then
// a restart that recomputes the same state.
fn burst_sync_and_restart(ctx: &mut Ctx) -> Result<()> {
    let peers_before = ctx.pair.zcashd.call("getpeerinfo", json!([]))?;
    ctx.pair.mine(300)?;
    let state = agreed_chain_state(ctx)?;
    ensure!(
        state["consensus.chaintip"] == NU8_BRANCH_ID,
        "unexpected branch: {state}"
    );
    let peers_after = ctx.pair.zcashd.call("getpeerinfo", json!([]))?;
    ensure!(
        peers_before.as_array().map(Vec::len) == Some(1)
            && peers_after.as_array().map(Vec::len) == Some(1)
            && peers_before[0]["id"] == peers_after[0]["id"],
        "the sidecar reconnected during the burst: {peers_before} then {peers_after}"
    );
    ctx.check_all("after the burst")?;
    ctx.restart()?;
    let restarted = agreed_chain_state(ctx)?;
    ensure!(
        restarted == state,
        "the restarted sidecar disagrees: {state} then {restarted}"
    );
    mine_and_agree(ctx, 2)?;
    Ok(())
}

// nu7.rs `sapling_spend_reorg_and_restart`, for NU8.
fn sapling_spend_reorg_and_restart(ctx: &mut Ctx) -> Result<()> {
    super::wallet::sapling_spend_reorg_and_restart(ctx)
}

// case-144: managed mode across H. Stock zakurad started the NU8 build through
// `zcashd_source = "path"` (`TEST_ZCASHD_PATH` in Zakura's suite); a SIGKILL makes the
// supervisor start it again.
fn managed_across_h(ctx: &mut Ctx) -> Result<()> {
    let h = ctx.h();
    ctx.mine_to(h + 1)?;
    let pid = ctx.pair.zcashd_pid()?;
    Command::new("kill")
        .args(["-KILL", &pid.to_string()])
        .status()?;
    ctx.step(format!("SIGKILL zcashd-compat {pid}"));
    ctx.wait_for(
        "the supervisor to restart zcashd-compat",
        Duration::from_secs(120),
        |ctx| {
            Ok(ctx.pair.zcashd_pid().ok().is_some_and(|new| new != pid)
                && ctx
                    .pair
                    .zcashd
                    .try_call("getblockcount", json!([]))?
                    .is_ok())
        },
    )?;
    ctx.pair.wait_synced(crate::pair::SYNC_TIMEOUT)?;
    ctx.reset_link();
    ctx.check_all("after the supervisor restart")?;
    ctx.mine(2)?;
    Ok(())
}

// case-145: every axis of the configuration, each past H with a v7 spend.
fn configuration_axis(ctx: &mut Ctx) -> Result<()> {
    let h = ctx.h();
    for axis in Axis::WALK {
        ctx.switch_profile(ctx.profile().with_axis(axis), axis.name())?;
        ctx.mine_to(h + 1)?;
        ctx.smoke("single-valid", None)?;
    }
    Ok(())
}

/// Whether zcashd-compat starts with `args` on Regtest: it is still running after a few
/// seconds, or it exits with an error. The probe runs without an RPC server, so no port
/// on the host can make it fail.
fn zcashd_accepts(ctx: &Ctx, args: &[String], name: &str) -> Result<bool> {
    let dir = ctx.pair.dir.join(format!("zcashd-probe-{name}"));
    std::fs::create_dir_all(&dir)?;
    let mut child = Command::new(&ctx.pair.bins.zcashd)
        .arg(format!("-datadir={}", dir.display()))
        .args([
            "-regtest",
            "-server=0",
            "-listen=0",
            "-connect=0",
            "-printtoconsole",
        ])
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if let Some(status) = child.try_wait()? {
            return Ok(status.success());
        }
        sleep(Duration::from_millis(250));
    }
    let _ = child.kill();
    let _ = child.wait();
    Ok(true)
}

/// Whether zakurad alone starts with `profile`: it answers RPC, or it exits. zakurad runs
/// without its zcashd-compat supervisor, so the build under test cannot decide the result.
fn zakurad_accepts(ctx: &Ctx, profile: Profile, name: &str) -> Result<bool> {
    let dir = ctx.pair.dir.join(format!("zakurad-probe-{name}"));
    std::fs::create_dir_all(&dir)?;
    let layout = Layout {
        zakura_p2p: pair::local(pair::free_port()?),
        zakura_rpc: pair::local(pair::free_port()?),
        zcashd_rpc: pair::local(pair::free_port()?),
    };
    let toml = config::zakurad_toml(&profile, &layout, &dir, &ctx.pair.bins.zcashd, &[]).replace(
        "[zcashd_compat]\nenabled = true",
        "[zcashd_compat]\nenabled = false",
    );
    ensure!(
        toml.contains("enabled = false"),
        "could not turn off the supervisor"
    );
    let config_path = dir.join("zakurad.toml");
    std::fs::write(&config_path, toml)?;
    let log = std::fs::File::create(dir.join("zakurad.log"))?;
    let mut child = Command::new(&ctx.pair.bins.zakurad)
        .arg("-c")
        .arg(&config_path)
        .args(["start", "--unsafe-low-specs"])
        .stdin(Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log)
        .spawn()?;
    let client = Client::new("zakura", &layout.zakura_rpc.to_string(), None);
    let deadline = Instant::now() + Duration::from_secs(60);
    let accepted = loop {
        if child.try_wait()?.is_some() {
            break false;
        }
        if client
            .try_call("getblockcount", json!([]))
            .is_ok_and(|reply| reply.is_ok())
        {
            break true;
        }
        if Instant::now() > deadline {
            bail!("zakurad neither answered RPC nor exited with NU8 at {name}");
        }
        sleep(Duration::from_millis(250));
    };
    let _ = child.kill();
    let _ = child.wait();
    Ok(accepted)
}

// case-182: (a) NU7 and NU8 at one height; (b) NU8 at 2 and 10; (c) 2^31 - 1 starts on
// both nodes and 2^31 on neither.
fn configuration_parity(ctx: &mut Ctx) -> Result<()> {
    for height in [10, 2] {
        let profile = Profile::standard(height).with_axis(Axis::EqualHeights);
        ctx.switch_profile(profile, &format!("equal-at-{height}"))?;
        ctx.mine_to(height + 2)?;
    }
    for (height, expected) in [(i32::MAX as u32, true), (1u32 << 31, false)] {
        let profile = Profile::standard(height);
        let zcashd = zcashd_accepts(ctx, &profile.zcashd_network_args(), &height.to_string())?;
        let zakura = zakurad_accepts(ctx, profile, &height.to_string())?;
        let mut report = Report::default();
        report.compare(
            "V",
            format!("start with NU8 at {height}"),
            &json!(zakura),
            &json!(zcashd),
        );
        ctx.require("configuration parity", report, None)?;
        ensure!(
            zakura == expected,
            "zakurad start with NU8 at {height}: {zakura}"
        );
    }
    Ok(())
}

// case-173: the funding transaction's legacy change and PQ outputs are undone by a reorg
// and re-mined; the PQ coin is then spent.
fn undo_mixed_outputs(ctx: &mut Ctx) -> Result<()> {
    ctx.mine_to_nu8()?;
    let seed = ctx.next_seed();
    let funding = tools::smoke_address(&ctx.pair.bins.pqnet_smoke, "single-valid", seed)?;
    let coins = ctx.fund(
        &funding.address.clone().unwrap_or_default(),
        2,
        funding.value,
    )?;
    ctx.reorg(1)?;
    ctx.mine(1)?;
    let txs = tools::smoke_build(
        &ctx.pair.bins.pqnet_smoke,
        "single-valid",
        seed,
        &coins[..1],
        None,
    )?;
    let submitted = ctx.submit_all(&txs)?;
    ctx.mine_submitted(&submitted)
}

// case-134: needs a block that pays a 0-zatoshi PQ output, which zakurad's mempool refuses
// as dust (case-30), and a spend of that coin after the rollback. `nu8x-craft` pays
// coinbase PQ outputs only to its fixed key, which no pair builder signs for.
fn zero_value_undo(_: &mut Ctx) -> Result<()> {
    Err(crate::ctx::Blocked(
        "nu8x-craft pays PQ outputs only to PqKey::from_seed(1); spending the 0-zatoshi coin needs a signer for that key or a crafter option that pays a pqnet-smoke address".into(),
    )
    .into())
}

pub fn scripts() -> Vec<Script> {
    vec![
        script("case-98", "case-98", "NSM balance after every block from H - 3 to H + 5, with fees and ZIP 233 removals", NU8_TX, nsm_and_fdldf),
        script("case-99", "case-99", "(a) getblocksubsidy on every block zakurad mines while reissuance is active; (b), (c) are fz-party's", NU8_CHAIN, subsidy_across_h),
        script("case-100", "case-100", "the Regtest reissuance numerator through getblocksubsidy on every block across H", NU8_CHAIN, subsidy_across_h),
        script("case-103", "case-103", "funding streams over the bonus on every block across H (Zakura is the oracle)", NU8_CHAIN, subsidy_across_h),
        script("case-108", "case-108", "the FDLDF redirect through getblocksubsidy and the fdldf pool across H", NU8_CHAIN, subsidy_across_h),
        script("case-110", "case-110", "the fdldf pool after every block from H - 3 to H + 5", NU8_TX, nsm_and_fdldf),
        script("case-116", "case-116", "zakurad mines to its unified address, so coinbases pay Ironwood across H", NU8_CHAIN, ironwood_coinbase).miner(UNIFIED_MINER_ADDRESS),
        script("case-120", "case-120", "(a) a v5 with expiry H - 1 mined at H - 1, and one offered at tip H - 1; (b) needs a v7 expiry builder", NU8_TX, expiry_at_boundary),
        script("case-128", "case-128", "blocks H - 1, H, H + 1 one at a time (history tree)", NU8_TX, history_and_commitments),
        script("case-129", "case-129", "v7 transactions in blocks H and H + 1 (block commitments)", NU8_TX, history_and_commitments),
        script("case-132", "case-132", "v5 and NU8-signed v5 and v6 at tips H - 2, H - 1 and H, then v7", NU8_TX, heights_around_h),
        script("case-133", "case-133", "a reorg from H - 2 over PQ coins, a removal and the first NU8 blocks", NU8_TX, reorg_across_h),
        script("case-134", "case-134", "undo of a zero-value PQ coin", NU8_TX, zero_value_undo).tools(&[Tool::Crafter]),
        script("case-135", "case-135", "a reorg from H + 3 over a removal, fees and PQ deposits", NU8_TX, undo_pools),
        script("case-137", "case-137", "the NU8 build stays connected through H and reconnects after a restart", &[Pools1, Link1], handshake_across_h),
        script("nu8:activation_follows_zakurad", "case-140", "nu7.rs activation_follows_zakurad for NU8", NU8_CHAIN, activation_follows_zakurad),
        script("nu8:fee_burn_and_wallet_transactions", "case-140", "nu7.rs fee_burn_and_wallet_transactions for NU8", NU8_TX, fee_burn),
        script("nu8:burst_sync_and_restart", "case-140", "nu7.rs burst_sync_and_restart for NU8", NU8_CHAIN, burst_sync_and_restart),
        script("nu8:sapling_spend_reorg_and_restart", "case-140", "nu7.rs sapling_spend_reorg_and_restart for NU8", &[Pools1, Mempool1, Wallet1], sapling_spend_reorg_and_restart),
        script("case-144", "case-144", "managed mode: stock zakurad supervises the NU8 build across H and restarts it after SIGKILL", &[Pools1, Link1], managed_across_h),
        script("case-145", "case-145", "the configuration axis: standard, equal heights, NU6.1 at NU8", NU8_TX, configuration_axis),
        script("case-173", "case-173", "undo and re-mine of a transaction with legacy and PQ outputs", NU8_TX, undo_mixed_outputs),
        script("case-182", "case-182", "NU7 = NU8 at 10 and 2; NU8 at 2^31 - 1 starts on both nodes, 2^31 on neither", NU8_CHAIN, configuration_parity),
    ]
}
