//! Crafted blocks and peer injections on a pair (mode B, lane `fz-peer`).
//!
//! A crafted block goes to the mode B zcashd-compat through the replay peer and to zakurad
//! through `submitblock`. Oracle `V` compares the two verdicts; on accept, the state
//! oracle `S` compares zakurad with both zcashd-compat nodes; oracle `L` checks that the
//! mode B node kept the replay peer (D-11).

use std::{
    fs,
    io::Write,
    process::{Command, Stdio},
};

use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Value};

use crate::{
    config::{self, NU6_1_LOCKBOX_MARKER_ADDRESS},
    ctx::{Blocked, Ctx},
    modeb::{self, BlockVerdict, ModeB, Network},
    oracle::{state, Report},
    peer::{wire, Hello},
    tools::BuiltTx,
};

/// The coinbase of a crafted block, as `nu8x-craft` reads it (`nu8x::craft::CoinbaseSpec`).
/// `json!({})` keeps the template's coinbase, rebuilt for the block's fees.
pub type CoinbaseSpec = Value;

/// One crafted block and both verdicts.
#[derive(Clone, Debug)]
pub struct Crafted {
    /// `nu8x-craft`'s output: block, hash, fees, Zakura's per-transaction verdicts.
    pub block: Value,
    /// zakurad's `submitblock` verdict.
    pub zakura: BlockVerdict,
    /// The mode B zcashd-compat's verdict.
    pub zcashd: BlockVerdict,
}

impl Crafted {
    /// The block's hash, RPC hex.
    pub fn hash(&self) -> &str {
        self.block["hash"].as_str().unwrap_or_default()
    }
}

/// What a crafted block holds besides the template.
#[derive(Clone, Debug, Default)]
pub struct Plan {
    /// The non-coinbase transactions, in block order.
    pub txs: Vec<BuiltTx>,
    /// The coinbase.
    pub coinbase: Option<CoinbaseSpec>,
    /// The header time; the template's when absent.
    pub time: Option<u32>,
    /// Pad the block to this many bytes.
    pub pad_to: Option<u64>,
    /// Put the template's own transactions first.
    pub keep_template_txs: bool,
}

impl Plan {
    /// A block holding `txs` and the rebuilt template coinbase.
    pub fn txs(txs: Vec<BuiltTx>) -> Self {
        Self {
            txs,
            ..Self::default()
        }
    }

    /// A block with only a coinbase made by `spec`.
    pub fn coinbase(spec: CoinbaseSpec) -> Self {
        Self {
            coinbase: Some(spec),
            ..Self::default()
        }
    }

    /// The same plan with coinbase `spec`.
    pub fn with_coinbase(mut self, spec: CoinbaseSpec) -> Self {
        self.coinbase = Some(spec);
        self
    }

    /// The same plan at header time `time`.
    pub fn at_time(mut self, time: u32) -> Self {
        self.time = Some(time);
        self
    }
}

impl Ctx {
    /// The mode B node, started on the pair's schedule the first time a step needs it.
    pub fn mode_b(&mut self) -> Result<&mut ModeB> {
        self.mode_b_with(Hello::zakura_regtest())
    }

    /// The mode B node, started with the replay peer introducing itself by `hello`.
    pub fn mode_b_with(&mut self, hello: Hello) -> Result<&mut ModeB> {
        if self.modeb.is_none() {
            let dir = self.pair.dir.join("mode-b");
            let node = ModeB::start(
                &self.pair.bins.zcashd,
                Network::Regtest(self.profile()),
                hello,
                &dir,
            )?;
            self.step(format!(
                "mode B: zcashd-compat connected to the replay peer at {}",
                node.peer.addr()
            ));
            self.modeb = Some(node);
        }
        let zakura = self.pair.zakura.clone();
        let node = self.modeb.as_mut().expect("started above");
        node.sync(&zakura)?;
        Ok(node)
    }

    /// Stops the mode B node, so the next step starts a fresh one.
    pub fn drop_mode_b(&mut self) {
        self.modeb = None;
    }

    /// The `nu8x-craft` request for `plan` on this pair.
    pub fn craft_request(&self, plan: &Plan) -> Value {
        let upgrades: serde_json::Map<String, Value> = self
            .profile()
            .heights()
            .into_iter()
            .map(|(upgrade, height)| (upgrade.name.to_string(), json!(height)))
            .collect();
        json!({
            "zakura_rpc": self.pair.layout.zakura_rpc.to_string(),
            "upgrades": upgrades,
            "initial_nsm_value_balance": config::INITIAL_NSM_VALUE_BALANCE,
            "lockbox_disbursements": [{"address": NU6_1_LOCKBOX_MARKER_ADDRESS, "amount": 0}],
            "txs": plan.txs.iter().map(|tx| tx.raw.clone()).collect::<Vec<_>>(),
            "keep_template_txs": plan.keep_template_txs,
            "coinbase": plan.coinbase.clone().unwrap_or_else(|| json!({})),
            "time": plan.time,
            "pad_to": plan.pad_to,
        })
    }

    /// Runs `nu8x-craft` on `request`.
    pub fn run_crafter(&self, request: &Value) -> Result<Value> {
        let bin = self
            .pair
            .bins
            .nu8x_craft
            .as_ref()
            .ok_or_else(|| Blocked("--nu8x-craft is not set".into()))?;
        let mut child = Command::new(bin)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .with_context(|| format!("running {}", bin.display()))?;
        child
            .stdin
            .take()
            .ok_or_else(|| anyhow!("no stdin"))?
            .write_all(request.to_string().as_bytes())?;
        let output = child.wait_with_output()?;
        if !output.status.success() {
            bail!(
                "nu8x-craft: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        Ok(serde_json::from_slice(&output.stdout)?)
    }

    /// zakurad's template `mintime` and `maxtime`: the header times it accepts for the
    /// next block.
    pub fn template_times(&self) -> Result<(u32, u32)> {
        let template = self.pair.zakura.call("getblocktemplate", json!([]))?;
        let field = |name: &str| -> Result<u32> {
            Ok(u32::try_from(
                template[name]
                    .as_u64()
                    .ok_or_else(|| anyhow!("the template has no {name}"))?,
            )?)
        };
        Ok((field("mintime")?, field("maxtime")?))
    }

    /// Header times around the future limit for the next block: one inside, one past it,
    /// and which limit binds. When median-time-past + 90 minutes binds, the times are
    /// `maxtime` and `maxtime + 1`. When now + 2 hours binds, each node reads its own
    /// clock at a different moment, so the times keep 30 s from the limit.
    pub fn future_times(&self) -> Result<(u32, u32, &'static str)> {
        let (_, max) = self.template_times()?;
        let wall = u32::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_secs(),
        )? + 2 * 60 * 60;
        Ok(if max + 5 < wall {
            (max, max + 1, "median-time-past")
        } else {
            (max - 30, max + 30, "2-hour")
        })
    }

    /// Takes an accepted crafted tip back off all three nodes (`invalidateblock`), so the
    /// next crafted block builds on the same parent.
    pub fn rewind_crafted(&mut self, hash: &str) -> Result<()> {
        self.pair.zakura.call("invalidateblock", json!([hash]))?;
        self.pair.zcashd.call("invalidateblock", json!([hash]))?;
        if let Some(node) = &self.modeb {
            node.zcashd.call("invalidateblock", json!([hash]))?;
        }
        self.pair.wait_synced(crate::pair::SYNC_TIMEOUT)?;
        self.step(format!("rewind crafted block {hash}"));
        self.check_all(&format!("rewind {hash}"))
    }

    /// Builds the block of `plan` on zakurad's tip.
    pub fn craft(&mut self, plan: &Plan) -> Result<Value> {
        let request = self.craft_request(plan);
        self.run_crafter(&request)
    }

    /// Crafts `plan`, sends the block to both nodes, and compares (`V`, then `S` on
    /// accept, and `L`).
    pub fn craft_block(&mut self, label: &str, plan: &Plan) -> Result<Crafted> {
        self.mode_b()?;
        let block = self.craft(plan)?;
        self.send_crafted(label, block)
    }

    /// Sends a crafted block to the mode B node first and then to zakurad, and compares.
    pub fn send_crafted(&mut self, label: &str, block: Value) -> Result<Crafted> {
        let raw = hex::decode(block["block"].as_str().unwrap_or_default())?;
        let dir = self.pair.dir.join("blocks");
        fs::create_dir_all(&dir)?;
        fs::write(
            dir.join(format!("{}.json", label.replace('/', "_"))),
            block.to_string(),
        )?;
        let zcashd = self.mode_b()?.send_block(&raw)?;
        let zakura = modeb::zakura_submit(
            &self.pair.zakura,
            &block["block"],
            block["hash"].as_str().unwrap_or_default(),
        )?;
        self.step(format!(
            "craft {label} {} at {}: zakura {}, mode B zcashd {} (zakura tx verdicts {})",
            block["hash"].as_str().unwrap_or_default(),
            block["height"],
            zakura.evidence(),
            zcashd.evidence(),
            block["txs"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|tx| tx["zakura"].as_str().unwrap_or("?").to_string())
                .collect::<Vec<_>>()
                .join(",")
        ));
        let crafted = Crafted {
            block,
            zakura,
            zcashd,
        };
        let mut report = Report::default();
        if crafted.zakura.accepted() != crafted.zcashd.accepted() {
            report.compare(
                "V",
                format!("block {label}"),
                &crafted.zakura.evidence(),
                &crafted.zcashd.evidence(),
            );
        }
        self.require(&format!("craft {label}"), report, None)?;
        if crafted.zakura.accepted() {
            self.pair.wait_synced(crate::pair::SYNC_TIMEOUT)?;
            self.check_all(&format!("craft {label}"))?;
            self.check_mode_b_state(&format!("craft {label}"))?;
        }
        self.check_mode_b_link(&format!("craft {label}"))?;
        Ok(crafted)
    }

    /// Oracle `S` between zakurad and the mode B node.
    pub fn check_mode_b_state(&mut self, step: &str) -> Result<()> {
        let zakura_client = self.pair.zakura.clone();
        let node = self.mode_b()?;
        let zcashd = state::snapshot(&node.zcashd)?;
        let zakura = state::snapshot(&zakura_client)?;
        let mut report = state::compare(&zakura, &zcashd, &self.packages);
        for diff in &mut report.diffs {
            diff.field = format!("mode-b.{}", diff.field);
        }
        self.skipped.extend(std::mem::take(&mut report.skipped));
        self.require(step, report, None)
    }

    /// Oracle `L` on the mode B link (D-11). Before `link-1`, zcashd-compat may drop the
    /// replay peer for a rejected block; the check then names the package.
    pub fn check_mode_b_link(&mut self, step: &str) -> Result<()> {
        let has_link = self.has(crate::packages::Package::Link1);
        let Some(node) = self.modeb.as_mut() else {
            return Ok(());
        };
        let report = node.check_link();
        if !has_link {
            if !report.agrees() {
                // Expected before link-1: zcashd-compat scores a misbehaving local peer,
                // and drops it at 100.
                self.skipped
                    .insert("mode-b link after a rejected block (link-1)".into());
                let node = self.modeb.as_mut().expect("checked above");
                if node.link_dropped() {
                    node.await_reconnect()?;
                    self.step(format!(
                        "{step}: mode B dropped the replay peer and reconnected"
                    ));
                } else {
                    node.reset_link();
                    self.step(format!("{step}: mode B scored the replay peer: {report}"));
                }
            }
            return Ok(());
        }
        self.require(step, report, None)
    }

    /// Sends a raw `tx` message (payload `raw` plus `trailing` bytes) through the replay
    /// peer, then checks the mode B link.
    pub fn peer_tx(&mut self, label: &str, raw: &[u8], trailing: &[u8]) -> Result<()> {
        let mut payload = raw.to_vec();
        payload.extend_from_slice(trailing);
        self.mode_b()?.peer.send("tx", &payload)?;
        self.step(format!(
            "peer: tx {label} with {} trailing bytes",
            trailing.len()
        ));
        std::thread::sleep(std::time::Duration::from_secs(2));
        self.check_mode_b_link(&format!("peer tx {label}"))
    }

    /// Whether the mode B node holds `txid` in its mempool.
    pub fn mode_b_has_tx(&mut self, txid: &str) -> Result<bool> {
        let mempool = self.mode_b()?.zcashd.call("getrawmempool", json!([]))?;
        Ok(mempool
            .as_array()
            .is_some_and(|txids| txids.iter().any(|t| t == txid)))
    }

    /// Announces a transaction the peer serves by `inv` of `kind` (`MSG_TX` or `MSG_WTX`).
    pub fn peer_announce_tx(
        &mut self,
        tx: &BuiltTx,
        kind: u32,
        auth: Option<[u8; 32]>,
    ) -> Result<()> {
        let raw = hex::decode(&tx.raw)?;
        let txid = wire::internal(&tx.txid)?;
        let node = self.mode_b()?;
        node.peer.offer_tx(txid, auth, &raw);
        node.peer.send(
            "inv",
            &wire::inv(&[wire::Inv {
                kind,
                hash: txid,
                auth,
            }]),
        )?;
        Ok(())
    }
}
