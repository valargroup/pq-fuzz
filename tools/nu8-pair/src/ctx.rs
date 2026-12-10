//! The context fixed scripts and the walk run in: a pair, the oracles after every step,
//! coin bookkeeping, and the steps that feed transactions to both nodes (mode A).

use std::{
    collections::{BTreeSet, HashSet},
    fmt,
    path::PathBuf,
    thread::sleep,
    time::{Duration, Instant},
};

use anyhow::{anyhow, bail, ensure, Result};
use serde_json::{json, Value};

use crate::{
    config::{self, Profile},
    oracle::{
        link::{self, LinkContext},
        mempool, rpcmap, state,
        utxo::{self, Ledger},
        verdict::{self, Verdict},
        Report,
    },
    packages::{Package, Packages},
    pair::{Binaries, Pair},
    tools::{self, BuiltTx},
};

/// The scriptPubKey of [`config::OP_TRUE_ADDRESS`].
pub const OP_TRUE_SCRIPT: &str = "a914da1745e9b549bd0bfa1a569971c77eba30cd5a4b87";
/// Coinbase maturity on Regtest.
pub const COINBASE_MATURITY: u32 = 100;
/// The ZIP 317 conventional fee of a one-input, one-output transparent transaction.
pub const LEGACY_FEE: i64 = 10_000;

/// A disagreement between the nodes, with the step that found it.
#[derive(Debug)]
pub struct Divergence {
    /// The step.
    pub step: String,
    /// What disagreed.
    pub report: Report,
    /// The transaction the step submitted, if any.
    pub tx: Option<BuiltTx>,
}

impl fmt::Display for Divergence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "divergence at step {}:", self.step)?;
        write!(f, "{}", self.report)
    }
}

impl std::error::Error for Divergence {}

/// A script step that cannot run with the harnesses this lane has, as opposed to a
/// divergence or a skip for a missing zcashd-compat package.
#[derive(Debug)]
pub struct Blocked(pub String);

impl fmt::Display for Blocked {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "blocked: {}", self.0)
    }
}

impl std::error::Error for Blocked {}

/// A coin the runner can spend without keys: an `OP_TRUE` P2SH output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpTrueCoin {
    /// The txid.
    pub txid: String,
    /// The output index.
    pub index: u32,
    /// Zatoshis.
    pub value: i64,
    /// The height of the block that created it.
    pub height: u32,
    /// Whether a coinbase created it.
    pub coinbase: bool,
}

impl OpTrueCoin {
    /// `TXID:INDEX`.
    pub fn outpoint(&self) -> String {
        format!("{}:{}", self.txid, self.index)
    }

    /// `TXID:INDEX:VALUE:HEIGHT:KIND`, as `nu8x-gen` takes it.
    pub fn gen_arg(&self) -> String {
        let kind = if self.coinbase { "coinbase" } else { "tx" };
        format!(
            "{}:{}:{}:{}:{kind}",
            self.txid, self.index, self.value, self.height
        )
    }
}

/// The outcome of submitting one transaction to both nodes.
#[derive(Clone, Debug)]
pub struct Submitted {
    /// The transaction.
    pub tx: BuiltTx,
    /// zakurad's verdict.
    pub zakura: Verdict,
    /// zcashd-compat's verdict.
    pub zcashd: Verdict,
}

/// A script's or the walk's view of one pair.
pub struct Ctx {
    /// The pair.
    pub pair: Pair,
    /// The packages the zcashd-compat build holds.
    pub packages: Packages,
    /// The seed every key comes from.
    pub seed: u64,
    /// Fields skipped for missing packages, across every check.
    pub skipped: std::collections::BTreeSet<String>,
    /// Transactions submitted so far, for records.
    pub submitted: Vec<Submitted>,
    /// `nu8x-gen` records of the transactions submitted so far.
    pub gen_records: Vec<Value>,
    /// The mode B node and its replay peer, once a step needs them (`fz-peer`).
    pub modeb: Option<crate::modeb::ModeB>,
    ledger: Ledger,
    base_dir: PathBuf,
    peer_id: Option<i64>,
    used: HashSet<String>,
    next_key: u64,
}

impl Ctx {
    /// Starts a pair for `profile` in `dir`.
    pub fn start(
        bins: &Binaries,
        profile: Profile,
        dir: PathBuf,
        packages: Packages,
        seed: u64,
    ) -> Result<Self> {
        let pair = Pair::start(bins, profile, &dir)?;
        let base_dir = dir;
        Ok(Self {
            pair,
            packages,
            seed,
            skipped: Default::default(),
            submitted: Vec::new(),
            gen_records: Vec::new(),
            modeb: None,
            ledger: Ledger::default(),
            base_dir,
            peer_id: None,
            used: HashSet::new(),
            next_key: seed.wrapping_mul(1_000),
        })
    }

    /// Stops the pair and starts a fresh one with `profile`, in a subdirectory named
    /// `name` of the first pair's directory.
    pub fn switch_profile(&mut self, profile: Profile, name: &str) -> Result<()> {
        let base = self.base_dir.clone();
        let bins = self.pair.bins.clone();
        self.pair.write_log()?;
        self.modeb = None;
        self.pair.stop();
        self.pair = Pair::start(&bins, profile, &base.join(name))?;
        self.ledger = Ledger::default();
        self.peer_id = None;
        self.used.clear();
        Ok(())
    }

    /// The schedule.
    pub fn profile(&self) -> Profile {
        self.pair.profile
    }

    /// NU8's height.
    pub fn h(&self) -> u32 {
        self.pair.profile.nu8_height
    }

    /// zakurad's tip.
    pub fn tip(&self) -> Result<u32> {
        self.pair.zakura_height()
    }

    /// A fresh key seed for pqnet-smoke, so each case's addresses differ.
    pub fn next_seed(&mut self) -> u64 {
        // pqnet-smoke uses up to 21 consecutive seeds per case, and its outsider key sits
        // 1,000,000 above.
        self.next_key += 32;
        self.next_key
    }

    /// Records a step in the log.
    pub fn step(&mut self, line: impl Into<String>) {
        self.pair.step(line);
    }

    /// Fails with a [`Divergence`] unless `report` agrees.
    pub fn require(&self, step: &str, report: Report, tx: Option<BuiltTx>) -> Result<()> {
        if report.agrees() {
            return Ok(());
        }
        Err(Divergence {
            step: step.to_string(),
            report,
            tx,
        }
        .into())
    }

    // ── Oracles ─────────────────────────────────────────────────────────────────

    /// Oracle `S`: the state tuple and the UTXO set.
    pub fn check_state(&mut self, step: &str) -> Result<()> {
        let zakura = state::snapshot(&self.pair.zakura)?;
        let zcashd = state::snapshot(&self.pair.zcashd)?;
        let mut report = state::compare(&zakura, &zcashd, &self.packages);
        let totals = self.ledger.zakura_totals(&self.pair.zakura)?;
        let utxo_info = self.pair.zcashd.call("gettxoutsetinfo", json!([]))?;
        report.extend(utxo::compare(&totals, &utxo_info, &self.packages));
        self.skipped.extend(std::mem::take(&mut report.skipped));
        self.require(step, report, None)
    }

    /// Oracle `M`.
    pub fn check_mempool(&mut self, step: &str) -> Result<()> {
        let report = mempool::settle(&self.pair.zakura, &self.pair.zcashd, mempool::RELAY_TIMEOUT)?;
        self.require(step, report, None)
    }

    /// Oracle `L`.
    pub fn check_link(&mut self, step: &str) -> Result<()> {
        let tip = self.tip()?;
        let context = LinkContext {
            zakura_p2p_port: self.pair.layout.zakura_p2p.port(),
            previous_peer_id: self.peer_id,
            zcashd_protocol: self.pair.zcashd.call("getnetworkinfo", json!([]))?["protocolversion"]
                .as_i64()
                .unwrap_or_default(),
            at_or_after_nu8: self.profile().has_nu8() && tip >= self.h(),
        };
        let out = link::compare(
            &self.pair.zakura.call("getpeerinfo", json!([]))?,
            &self.pair.zcashd.call("getpeerinfo", json!([]))?,
            &context,
        );
        if out.expected_drop {
            self.step("link: pre-NU8 build dropped at H, expected until flup zakura-1");
        }
        self.peer_id = out.peer_id;
        self.require(step, out.report, None)
    }

    /// Forgets the sidecar's peer ID, after a restart.
    pub fn reset_link(&mut self) {
        self.peer_id = None;
    }

    /// The RPC oracle on `getblockchaininfo`, the tip block and its transactions.
    pub fn check_rpc(&mut self, step: &str) -> Result<()> {
        let mut report = rpcmap::compare(
            "getblockchaininfo",
            rpcmap::BLOCKCHAIN_INFO,
            &self.pair.zakura.call("getblockchaininfo", json!([]))?,
            &self.pair.zcashd.call("getblockchaininfo", json!([]))?,
            &self.packages,
        );
        // zcashd-compat does not serve the genesis coinbase, so the block map starts at 1.
        if self.tip()? == 0 {
            self.skipped.extend(std::mem::take(&mut report.skipped));
            return self.require(step, report, None);
        }
        let hash = self.pair.zakura.call("getbestblockhash", json!([]))?;
        let zakura_block = self.pair.zakura.call("getblock", json!([hash, 1]))?;
        let zcashd_block = self.pair.zcashd.call("getblock", json!([hash, 1]))?;
        report.extend(rpcmap::compare(
            "getblock",
            rpcmap::BLOCK,
            &zakura_block,
            &zcashd_block,
            &self.packages,
        ));
        for txid in rpcmap::block_txids(&zakura_block) {
            let zakura_tx = self
                .pair
                .zakura
                .call("getrawtransaction", json!([txid, 1]))?;
            let zcashd_tx = self
                .pair
                .zcashd
                .try_call("getrawtransaction", json!([txid, 1]))?
                .unwrap_or(Value::Null);
            report.extend(rpcmap::compare(
                "getrawtransaction",
                rpcmap::TRANSACTION,
                &zakura_tx,
                &zcashd_tx,
                &self.packages,
            ));
        }
        self.skipped.extend(std::mem::take(&mut report.skipped));
        self.require(step, report, None)
    }

    /// Every oracle that applies after a block: `S`, `M`, `L` and the RPC map.
    pub fn check_all(&mut self, step: &str) -> Result<()> {
        self.check_state(step)?;
        self.check_mempool(step)?;
        self.check_link(step)?;
        self.check_rpc(step)
    }

    // ── Chain steps ─────────────────────────────────────────────────────────────

    /// Mines `blocks` and runs every oracle.
    pub fn mine(&mut self, blocks: u32) -> Result<u32> {
        let height = self.pair.mine(blocks)?;
        self.check_all(&format!("mine {blocks} -> {height}"))?;
        Ok(height)
    }

    /// Mines until the tip is `height` (no-op if it is already there), checking after
    /// every block that crosses H and once at the end.
    pub fn mine_to(&mut self, height: u32) -> Result<u32> {
        let mut tip = self.tip()?;
        let h = self.h();
        // Blocks H - 1, H and H + 1 are mined and checked one at a time (case-132).
        let careful = self
            .profile()
            .has_nu8()
            .then(|| (h.saturating_sub(1).max(1), h + 1));
        while tip < height {
            let next = tip + 1;
            let end = match careful {
                Some((first, last)) if (first..=last).contains(&next) => next,
                Some((first, _)) if next < first => height.min(first - 1),
                _ => height,
            };
            tip = self.mine(end - tip)?;
        }
        Ok(tip)
    }

    /// Mines until NU8 is active at the next block: tip `H - 1`.
    pub fn mine_to_nu8(&mut self) -> Result<u32> {
        let target = self.h().saturating_sub(1).max(COINBASE_MATURITY + 1);
        self.mine_to(target)
    }

    /// Restarts zcashd-compat and runs every oracle.
    pub fn restart(&mut self) -> Result<()> {
        self.pair.restart_zcashd()?;
        self.reset_link();
        self.check_all("restart")
    }

    /// Reorgs zakurad `depth` blocks deep with a branch one block longer, and runs every
    /// oracle.
    pub fn reorg(&mut self, depth: u32) -> Result<()> {
        let tip = self.tip()?;
        ensure!(
            depth >= 1 && depth < tip,
            "cannot reorg {depth} deep at {tip}"
        );
        let mut dropped = BTreeSet::new();
        for height in tip - depth + 1..=tip {
            let block = self
                .pair
                .zakura
                .call("getblock", json!([self.pair.zakura_hash(height)?, 1]))?;
            dropped.extend(rpcmap::block_txids(&block).into_iter().skip(1));
        }
        self.pair.reorg(tip - depth, depth + 1)?;
        self.return_dropped(&dropped)?;
        self.check_all(&format!("reorg {depth}"))
    }

    /// zcashd-compat returns the transactions of disconnected blocks to its mempool, and
    /// zakurad does not; both behaviours predate NU8. zcashd-compat does not announce them
    /// again to a peer that already knows them, so the runner sends each one that
    /// zcashd-compat kept to zakurad, parents first, as a wallet's rebroadcast would.
    /// Oracle `V` compares zakurad's verdict with zcashd-compat's acceptance.
    fn return_dropped(&mut self, dropped: &BTreeSet<String>) -> Result<()> {
        let zakura = mempool::txids(&self.pair.zakura.call("getrawmempool", json!([]))?);
        let zcashd = mempool::txids(&self.pair.zcashd.call("getrawmempool", json!([]))?);
        let mut pending = Vec::new();
        for txid in zcashd
            .difference(&zakura)
            .filter(|txid| dropped.contains(*txid))
        {
            let tx = self
                .pair
                .zcashd
                .call("getrawtransaction", json!([txid, 1]))?;
            pending.push((
                txid.clone(),
                tx["hex"].as_str().unwrap_or_default().to_string(),
                parents(&tx),
            ));
        }
        while !pending.is_empty() {
            let waiting: BTreeSet<String> =
                pending.iter().map(|(txid, _, _)| txid.clone()).collect();
            // A transaction goes once none of its parents is still waiting; a cycle cannot
            // occur, so each round sends at least one.
            let ready = pending
                .iter()
                .position(|(_, _, parents)| parents.iter().all(|parent| !waiting.contains(parent)))
                .unwrap_or(0);
            let (txid, raw, _) = pending.remove(ready);
            let tx = BuiltTx {
                label: format!("returned-by-reorg/{txid}"),
                txid,
                raw,
                expect: None,
                set: None,
            };
            let zakura = verdict::classify(
                &self
                    .pair
                    .zakura
                    .try_call("sendrawtransaction", json!([tx.raw]))?,
            );
            self.step(format!("return {} to zakurad: {}", tx.txid, zakura.word()));
            self.submitted.push(Submitted {
                tx: tx.clone(),
                zakura: zakura.clone(),
                zcashd: Verdict::Accept,
            });
            let report = verdict::compare(&tx.label, &zakura, &Verdict::Accept);
            let label = tx.label.clone();
            self.require(&label, report, Some(tx))?;
        }
        Ok(())
    }

    // ── Coins ───────────────────────────────────────────────────────────────────

    /// Whether zakurad still has `txid:index` unspent.
    fn unspent(&self, txid: &str, index: u32) -> Result<bool> {
        Ok(!self
            .pair
            .zakura
            .try_call("gettxout", json!([txid, index, true]))?
            .unwrap_or(Value::Null)
            .is_null())
    }

    /// A lower bound on the mature `OP_TRUE` coinbase coins no step has taken: one per
    /// mature block, less every coin taken. A reorg can only replace taken coins with new
    /// ones, so the bound holds.
    pub fn coinbase_left(&self) -> Result<usize> {
        let mature = self.tip()?.saturating_sub(COINBASE_MATURITY - 1) as usize;
        Ok(mature.saturating_sub(self.used.len()))
    }

    /// Takes `count` mature, unspent `OP_TRUE` coinbase coins, oldest first, that no earlier
    /// step took.
    pub fn take_coinbase(&mut self, count: usize) -> Result<Vec<OpTrueCoin>> {
        let tip = self.tip()?;
        let mut out = Vec::new();
        for height in 1..=tip.saturating_sub(COINBASE_MATURITY - 1) {
            if out.len() == count {
                break;
            }
            let hash = self.pair.zakura_hash(height)?;
            let block = self.pair.zakura.call("getblock", json!([hash, 1]))?;
            let Some(txid) = rpcmap::block_txids(&block).into_iter().next() else {
                continue;
            };
            let tx = self
                .pair
                .zakura
                .call("getrawtransaction", json!([txid, 1]))?;
            for output in tx["vout"].as_array().into_iter().flatten() {
                if output["scriptPubKey"]["hex"] != OP_TRUE_SCRIPT {
                    continue;
                }
                let index = u32::try_from(output["n"].as_u64().unwrap_or_default())?;
                let key = format!("{txid}:{index}");
                if self.used.contains(&key) || !self.unspent(&txid, index)? {
                    continue;
                }
                self.used.insert(key);
                out.push(OpTrueCoin {
                    txid: txid.clone(),
                    index,
                    value: output["valueZat"].as_i64().unwrap_or_default(),
                    height,
                    coinbase: true,
                });
                break;
            }
        }
        ensure!(
            out.len() == count,
            "only {} mature OP_TRUE coinbase coins at tip {tip}; mine more",
            out.len()
        );
        Ok(out)
    }

    /// Builds a v5 transaction with zcashd-compat's `createrawtransaction` that spends an
    /// `OP_TRUE` coin back to the `OP_TRUE` address. It needs no NU8 support, so it works
    /// on every build and at every height.
    pub fn legacy_spend(&mut self, coin: &OpTrueCoin) -> Result<BuiltTx> {
        self.legacy_pay(coin, config::OP_TRUE_ADDRESS, coin.value - LEGACY_FEE, None)
    }

    /// As [`Ctx::legacy_spend`], paying `value` to `address` with an optional expiry
    /// height; the rest of the coin, less [`LEGACY_FEE`], is change to `OP_TRUE`.
    pub fn legacy_pay(
        &mut self,
        coin: &OpTrueCoin,
        address: &str,
        value: i64,
        expiry: Option<u32>,
    ) -> Result<BuiltTx> {
        #[allow(clippy::cast_precision_loss)]
        let zec = |zatoshis: i64| zatoshis as f64 / 100_000_000.0;
        let mut outputs = serde_json::Map::new();
        outputs.insert(address.to_string(), json!(zec(value)));
        // Change above the fee goes back to `OP_TRUE`, so zcashd-compat's
        // `absurdly-high-fee` check in `sendrawtransaction` never fires.
        let change = coin.value - value - LEGACY_FEE;
        if address != config::OP_TRUE_ADDRESS && change > LEGACY_FEE {
            outputs.insert(config::OP_TRUE_ADDRESS.to_string(), json!(zec(change)));
        }
        let mut params = json!([[{"txid": coin.txid, "vout": coin.index}], outputs]);
        if let Some(expiry) = expiry {
            params
                .as_array_mut()
                .expect("array")
                .extend([json!(0), json!(expiry)]);
        }
        let raw = self.pair.zcashd.call("createrawtransaction", params)?;
        let raw = tools::fill_op_true_unlock(raw.as_str().unwrap_or_default())?;
        let decoded = self
            .pair
            .zcashd
            .call("decoderawtransaction", json!([raw]))?;
        Ok(BuiltTx {
            label: format!("v5/{}", coin.outpoint()),
            txid: decoded["txid"].as_str().unwrap_or_default().to_string(),
            raw,
            expect: Some("accept".into()),
            set: None,
        })
    }

    // ── Mode A: submit to both nodes ────────────────────────────────────────────

    /// Submits `tx` to zcashd-compat and then to zakurad, and compares the verdicts
    /// (oracle `V`, mempool context).
    pub fn submit(&mut self, tx: &BuiltTx) -> Result<Submitted> {
        let mut tx = tx.clone();
        if tx.txid.is_empty() {
            tx.txid = self
                .pair
                .zcashd
                .call("decoderawtransaction", json!([tx.raw]))?["txid"]
                .as_str()
                .unwrap_or_default()
                .to_string();
        }
        let tx = &tx;
        let zcashd = verdict::classify(
            &self
                .pair
                .zcashd
                .try_call("sendrawtransaction", json!([tx.raw]))?,
        );
        let zakura = verdict::classify(
            &self
                .pair
                .zakura
                .try_call("sendrawtransaction", json!([tx.raw]))?,
        );
        self.step(format!(
            "submit {} {}: zakura {}, zcashd {}",
            tx.label,
            tx.txid,
            zakura.word(),
            zcashd.word()
        ));
        if let Some(expect) = tx
            .expect
            .as_deref()
            .filter(|expect| *expect != zakura.word())
        {
            // The builder's expectation is not an oracle; a miss means the case may not
            // test what it names.
            self.step(format!("note: {} expected {expect} from zakurad", tx.label));
        }
        let submitted = Submitted {
            tx: tx.clone(),
            zakura: zakura.clone(),
            zcashd: zcashd.clone(),
        };
        self.submitted.push(submitted.clone());
        let report = verdict::compare(&tx.label, &zakura, &zcashd);
        self.require(&format!("submit {}", tx.label), report, Some(tx.clone()))?;
        Ok(submitted)
    }

    /// Submits every transaction in order, then compares mempools.
    pub fn submit_all(&mut self, txs: &[BuiltTx]) -> Result<Vec<Submitted>> {
        let mut out = Vec::new();
        for tx in txs {
            out.push(self.submit(tx)?);
        }
        self.check_mempool("after submit")?;
        Ok(out)
    }

    /// Mines one block and checks that every accepted transaction of `submitted` that is
    /// still in zakurad's mempool went into it on both nodes.
    pub fn mine_submitted(&mut self, submitted: &[Submitted]) -> Result<()> {
        self.mine(1)?;
        for item in submitted.iter().filter(|item| item.zakura.accepted()) {
            let zakura = self
                .pair
                .zakura
                .call("getrawtransaction", json!([item.tx.txid, 1]))?;
            if zakura["confirmations"].as_i64().unwrap_or(0) < 1 {
                // A conflicting transaction may have taken its place.
                continue;
            }
            let zcashd = self
                .pair
                .zcashd
                .try_call("getrawtransaction", json!([item.tx.txid, 1]))?;
            let mut report = Report::default();
            report.compare(
                "S",
                format!("{} confirmations", item.tx.label),
                &zakura["confirmations"],
                &zcashd
                    .map(|tx| tx["confirmations"].clone())
                    .unwrap_or(Value::Null),
            );
            self.require("mine submitted", report, Some(item.tx.clone()))?;
        }
        Ok(())
    }

    // ── pqnet-smoke cases ───────────────────────────────────────────────────────

    /// Funds `address` with `count` coins of `value` from one `OP_TRUE` coinbase coin,
    /// mines the funding transaction, and returns the coins as `TXID:INDEX:VALUE`.
    pub fn fund(&mut self, address: &str, count: u32, value: i64) -> Result<Vec<String>> {
        let coin = self.take_coinbase(1)?.remove(0);
        let rpc = self.pair.layout.zakura_rpc.to_string();
        let funded = tools::smoke_fund(
            &self.pair.bins.pqnet_smoke,
            &rpc,
            address,
            count,
            value,
            &coin.outpoint(),
        )?;
        self.step(format!("fund {address} x{count} in {}", funded.txid));
        // pqnet-smoke sent the funding to zakurad only; the relay must reach zcashd-compat.
        self.check_mempool(&format!("fund {address}"))?;
        self.mine(1)?;
        Ok(funded
            .outpoints
            .iter()
            .map(|outpoint| format!("{outpoint}:{}", funded.value))
            .collect())
    }

    /// Funds pqnet-smoke case `name`'s coins (mined) and builds its transactions without
    /// submitting them.
    pub fn smoke_txs(&mut self, name: &str, lock_height: Option<u32>) -> Result<Vec<BuiltTx>> {
        let seed = self.next_seed();
        let funding = tools::smoke_address(&self.pair.bins.pqnet_smoke, name, seed)?;
        let mut coins = match &funding.address {
            Some(address) => self.fund(address, funding.coins, funding.value)?,
            None => Vec::new(),
        };
        loop {
            match tools::smoke_build(&self.pair.bins.pqnet_smoke, name, seed, &coins, lock_height) {
                Ok(txs) => return Ok(txs),
                Err(error) => {
                    let text = error.to_string();
                    let Some(wanted) =
                        tools::wanted_coins(&text).filter(|wanted| *wanted > coins.len())
                    else {
                        bail!(error);
                    };
                    // The case also spends legacy `OP_TRUE` coins.
                    for coin in self.take_coinbase(wanted - coins.len())? {
                        coins.push(format!("{}:{}", coin.outpoint(), coin.value));
                    }
                }
            }
        }
    }

    /// Runs pqnet-smoke case `name` in mode A: fund its coins, build its transactions,
    /// submit each to both nodes (`V`), compare mempools (`M`), mine and compare state
    /// (`S`, `L`, RPC). Returns the verdicts.
    pub fn smoke(&mut self, name: &str, lock_height: Option<u32>) -> Result<Vec<Submitted>> {
        let txs = self.smoke_txs(name, lock_height)?;
        let submitted = self.submit_all(&txs)?;
        self.mine_submitted(&submitted)?;
        Ok(submitted)
    }

    /// Runs several pqnet-smoke cases in order.
    pub fn smokes(&mut self, names: &[&str]) -> Result<()> {
        for name in names {
            self.smoke(name, None)?;
        }
        Ok(())
    }

    // ── nu8x-gen builders ───────────────────────────────────────────────────────

    /// Runs `nu8x-gen` builder `name` with `coins` funded `OP_TRUE` coins and returns every
    /// transaction it built, block-set members included, without submitting any. Fails
    /// with [`Blocked`] when the builder needs coins the pair cannot fund (shielded notes,
    /// `--synthetic-coins`).
    pub fn gen_txs(&mut self, name: &str, coins: usize) -> Result<Vec<BuiltTx>> {
        let funded = self.take_coinbase(coins)?;
        let args: Vec<String> = funded.iter().map(OpTrueCoin::gen_arg).collect();
        let record_path = self.pair.dir.join(format!(
            "gen-{}-{}.jsonl",
            name.replace('/', "_"),
            self.next_key
        ));
        let seed = self.next_seed();
        let generated = match tools::generate(
            &self.pair.bins.nu8x_gen,
            name,
            &args,
            self.h(),
            seed,
            &record_path,
        ) {
            Ok(generated) => generated,
            Err(error) if error.to_string().contains("synthetic") => {
                return Err(Blocked(format!(
                    "nu8x-gen {name} cannot fund its shielded notes from OP_TRUE coins (fz-gen funded mode): {error}"
                ))
                .into());
            }
            Err(error) => return Err(error),
        };
        self.gen_records.extend(generated.records);
        Ok(generated.txs)
    }

    /// Runs `nu8x-gen` builder `name` in mode A with `coins` funded `OP_TRUE` coins.
    /// Block-set transactions are left to the crafter (`Ctx::craft_block`).
    pub fn gen(&mut self, name: &str, coins: usize) -> Result<Vec<Submitted>> {
        let txs: Vec<BuiltTx> = self
            .gen_txs(name, coins)?
            .into_iter()
            .filter(|tx| tx.set.is_none())
            .collect();
        let submitted = self.submit_all(&txs)?;
        self.mine_submitted(&submitted)?;
        Ok(submitted)
    }

    // ── Waiting ─────────────────────────────────────────────────────────────────

    /// Polls `condition` every 500 ms for up to `timeout`.
    pub fn wait_for(
        &mut self,
        what: &str,
        timeout: Duration,
        mut condition: impl FnMut(&mut Self) -> Result<bool>,
    ) -> Result<()> {
        let deadline = Instant::now() + timeout;
        while !condition(self)? {
            if Instant::now() > deadline {
                return Err(anyhow!("timed out after {timeout:?} waiting for {what}"));
            }
            sleep(Duration::from_millis(500));
        }
        Ok(())
    }

    /// Whether the build holds `package`.
    pub fn has(&self, package: Package) -> bool {
        self.packages.has(package)
    }
}

/// The txids a verbose transaction spends from, through legacy and PQ inputs.
fn parents(tx: &Value) -> BTreeSet<String> {
    ["vin", "pqvin"]
        .iter()
        .flat_map(|field| tx[*field].as_array().cloned().unwrap_or_default())
        .filter_map(|input| input["txid"].as_str().map(str::to_string))
        .collect()
}
