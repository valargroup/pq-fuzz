//! Mode B (`fuzz-plan.md` A.4 tier 3): a second zcashd-compat that `-connect`s to the
//! runner's replay peer instead of to zakurad, so that blocks zakurad would never relay
//! reach it: crafted blocks, blocks zakurad rejects, mutated messages and exported chains.
//!
//! zcashd-compat has no `submitblock` (`src/rpc/mining.cpp:1046-1059`), so P2P is the only
//! way in. The mode B node runs with exactly one `-connect` and `-listen=0`, as zakurad's
//! supervisor starts the managed sidecar (`supervisor.rs` `command_args`). Its verdict on
//! a block is its best chain, its `getchaintips` status and the `reject` it sends back;
//! zakurad's verdict is its `submitblock` answer.

use std::{
    fs,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread::sleep,
    time::{Duration, Instant},
};

use anyhow::{anyhow, bail, ensure, Context, Result};
use serde_json::{json, Value};

use crate::{
    config::{self, Profile},
    oracle::Report,
    pair::{free_port, local},
    peer::{wire, Hello, ReplayPeer},
    rpc::Client,
};

/// How long a node gets to answer RPC after it starts.
const START_TIMEOUT: Duration = Duration::from_secs(180);
/// How long a node gets to decide on one block.
pub const BLOCK_TIMEOUT: Duration = Duration::from_secs(30);
/// How long the peer waits for a `getdata` after each announcement.
const ANNOUNCE_WAIT: Duration = Duration::from_secs(5);
/// How long a node gets to drop a peer after a verdict, before oracle `L` looks.
const SETTLE: Duration = Duration::from_millis(500);
/// How long a node gets to follow the served chain.
pub const SYNC_TIMEOUT: Duration = Duration::from_secs(180);

/// The network a mode B node runs.
#[derive(Clone, Debug)]
pub enum Network {
    /// Regtest with the pair's schedule.
    Regtest(Profile),
    /// Regtest with explicit `-nuparams` (a replayed chain's).
    RegtestArgs(Vec<String>),
    /// Public Testnet (case-178).
    Testnet,
}

impl Network {
    fn args(&self) -> Vec<String> {
        match self {
            Self::Regtest(profile) => {
                let mut args = vec![
                    "-regtest".to_string(),
                    "-regtestacceptunvalidatedpow".to_string(),
                ];
                args.extend(profile.zcashd_network_args());
                args
            }
            Self::RegtestArgs(extra) => {
                let mut args = vec![
                    "-regtest".to_string(),
                    "-regtestacceptunvalidatedpow".to_string(),
                ];
                args.extend(extra.iter().cloned());
                args
            }
            Self::Testnet => vec!["-testnet".to_string()],
        }
    }

    fn magic(&self) -> [u8; 4] {
        match self {
            Self::Testnet => wire::TESTNET_MAGIC,
            _ => wire::REGTEST_MAGIC,
        }
    }
}

/// A node's verdict on one block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BlockVerdict {
    /// The block is on the node's best chain.
    Accept,
    /// The node refused the block, with its reason.
    Reject(String),
}

impl BlockVerdict {
    /// Whether the node accepted.
    pub fn accepted(&self) -> bool {
        matches!(self, Self::Accept)
    }

    /// `accept` or `reject: <reason>`.
    pub fn evidence(&self) -> Value {
        match self {
            Self::Accept => json!("accept"),
            Self::Reject(reason) => json!(format!("reject: {reason}")),
        }
    }
}

/// Submits `block` (hex) to zakurad and classifies the reply: `null` accepts, `duplicate`
/// means it already has the block, anything else rejects. `inconclusive` and
/// `duplicate-inconclusive` mean verification has not finished, so the verdict is whether
/// the block reaches zakurad's best chain within [`BLOCK_TIMEOUT`].
pub fn zakura_submit(zakura: &Client, block: &Value, hash: &str) -> Result<BlockVerdict> {
    let reply = zakura.try_call("submitblock", json!([block]))?;
    Ok(match reply {
        Ok(Value::Null) => BlockVerdict::Accept,
        Ok(Value::String(text)) if text == "duplicate" => BlockVerdict::Accept,
        Ok(Value::String(text)) if text.contains("inconclusive") => {
            let deadline = Instant::now() + BLOCK_TIMEOUT;
            loop {
                if zakura.call("getbestblockhash", json!([]))? == hash {
                    break BlockVerdict::Accept;
                }
                if Instant::now() > deadline {
                    break BlockVerdict::Reject(format!(
                        "{text}, and not on the best chain after {BLOCK_TIMEOUT:?}"
                    ));
                }
                sleep(Duration::from_millis(250));
            }
        }
        Ok(other) => BlockVerdict::Reject(other.to_string()),
        Err(error) => BlockVerdict::Reject(error.message),
    })
}

/// A running mode B node and its replay peer.
pub struct ModeB {
    /// The replay peer it connects to.
    pub peer: ReplayPeer,
    /// Its RPC.
    pub zcashd: Client,
    /// Its directory: datadir and log.
    pub dir: PathBuf,
    binary: PathBuf,
    network: Network,
    rpc_port: u16,
    extra: Vec<String>,
    child: Option<Child>,
    /// Connections the peer had accepted when the last link check passed.
    connections: u32,
}

impl ModeB {
    /// Starts the replay peer and a zcashd-compat that connects to it.
    pub fn start(binary: &Path, network: Network, hello: Hello, dir: &Path) -> Result<Self> {
        fs::create_dir_all(dir.join("datadir"))
            .with_context(|| format!("creating {}", dir.display()))?;
        // zcashd refuses to start without a configuration file; the supervisor writes an
        // empty one too.
        let conf = dir.join("datadir").join("zcash.conf");
        if !conf.exists() {
            fs::write(&conf, "")?;
        }
        let hello = Hello {
            magic: network.magic(),
            ..hello
        };
        let peer = ReplayPeer::start(hello)?;
        let rpc_port = free_port()?;
        let mut node = Self {
            peer,
            zcashd: Client::new(
                "zcashd-b",
                &local(rpc_port).to_string(),
                Some((config::ZCASHD_RPC_USER, config::ZCASHD_RPC_PASS)),
            ),
            dir: dir.to_path_buf(),
            binary: binary.to_path_buf(),
            network,
            rpc_port,
            extra: Vec::new(),
            child: None,
            connections: 0,
        };
        node.launch()?;
        Ok(node)
    }

    /// The command line, after the supervisor's `command_args` for one `-connect`.
    fn args(&self) -> Vec<String> {
        let mut args = vec![format!("-datadir={}", self.dir.join("datadir").display())];
        args.extend(self.network.args());
        args.extend([
            format!("-rpcport={}", self.rpc_port),
            format!("-rpcuser={}", config::ZCASHD_RPC_USER),
            format!("-rpcpassword={}", config::ZCASHD_RPC_PASS),
            "-rpcallowip=127.0.0.1".to_string(),
            "-maxtipage=3153600000".to_string(),
            "-txindex=1".to_string(),
            "-experimentalfeatures".to_string(),
            "-insightexplorer".to_string(),
            "-allowdeprecated=getnewaddress".to_string(),
            "-debug=net".to_string(),
            "-printtoconsole".to_string(),
        ]);
        args.extend(self.extra.iter().cloned());
        args.extend([
            format!("-connect={}", self.peer.addr()),
            "-listen=0".to_string(),
            "-dnsseed=0".to_string(),
            "-listenonion=0".to_string(),
            "-discover=0".to_string(),
        ]);
        args
    }

    fn launch(&mut self) -> Result<()> {
        // A restart must wait for the new process's connection, not the dead one's.
        let before = self.peer.connection_state().0;
        let log = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.dir.join("zcashd.log"))?;
        let child = Command::new(&self.binary)
            .args(self.args())
            .stdin(Stdio::null())
            .stdout(log.try_clone()?)
            .stderr(log)
            .spawn()
            .with_context(|| format!("starting {}", self.binary.display()))?;
        self.child = Some(child);
        let deadline = Instant::now() + START_TIMEOUT;
        loop {
            if let Some(child) = &mut self.child {
                if let Some(status) = child.try_wait()? {
                    bail!(
                        "mode B zcashd-compat exited with {status}; see {}",
                        self.dir.join("zcashd.log").display()
                    );
                }
            }
            if matches!(
                self.zcashd.try_call("getblockchaininfo", json!([])),
                Ok(Ok(_))
            ) {
                break;
            }
            ensure!(
                Instant::now() < deadline,
                "mode B zcashd-compat did not answer RPC"
            );
            sleep(Duration::from_millis(500));
        }
        self.peer.wait_reconnect(before, START_TIMEOUT)?;
        self.connections = self.peer.connection_state().0;
        Ok(())
    }

    /// Stops the node by RPC and waits for it to exit.
    pub fn stop(&mut self) -> Result<()> {
        let _ = self.zcashd.try_call("stop", json!([]));
        if let Some(mut child) = self.child.take() {
            let deadline = Instant::now() + START_TIMEOUT;
            while child.try_wait()?.is_none() {
                if Instant::now() > deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    bail!("mode B zcashd-compat did not stop");
                }
                sleep(Duration::from_millis(200));
            }
        }
        Ok(())
    }

    /// Restarts the node on the same datadir, with another binary, network arguments
    /// and extra arguments (`-reindex`) when given.
    pub fn restart(
        &mut self,
        binary: Option<&Path>,
        network: Option<Network>,
        extra: &[&str],
    ) -> Result<()> {
        self.stop()?;
        if let Some(binary) = binary {
            self.binary = binary.to_path_buf();
        }
        if let Some(network) = network {
            self.network = network;
        }
        self.extra = extra.iter().map(|arg| (*arg).to_string()).collect();
        self.launch()
    }

    /// Serves zakurad's best chain and announces what changed by `headers`. Returns the
    /// tip height.
    pub fn mirror(&self, zakura: &Client) -> Result<u32> {
        let tip = u32::try_from(
            zakura
                .call("getblockcount", json!([]))?
                .as_u64()
                .ok_or_else(|| anyhow!("bad block count"))?,
        )?;
        let hash_at = |height: u32| -> Result<[u8; 32]> {
            wire::internal(
                zakura
                    .call("getblockhash", json!([height]))?
                    .as_str()
                    .ok_or_else(|| anyhow!("bad hash"))?,
            )
        };
        // The highest height where the served chain still matches.
        let mut fork = self
            .peer
            .tip()
            .map_or(-1, |(height, _)| i64::from(height.min(tip)));
        while fork >= 0 {
            let height = u32::try_from(fork)?;
            if self.peer.hash_at(height) == Some(hash_at(height)?) {
                break;
            }
            fork -= 1;
        }
        let from = u32::try_from(fork + 1)?;
        if from > tip {
            return Ok(tip);
        }
        let mut blocks = Vec::new();
        for height in from..=tip {
            let hash = zakura.call("getblockhash", json!([height]))?;
            let raw = zakura.call("getblock", json!([hash, 0]))?;
            blocks.push(hex::decode(
                raw.as_str().ok_or_else(|| anyhow!("bad block"))?,
            )?);
        }
        self.peer.set_chain_from(from, blocks.clone())?;
        // Announce everything above genesis: a node that asked before the chain was served
        // got no headers and waits for an announcement.
        let skip = usize::from(from == 0);
        let refs: Vec<&[u8]> = blocks.iter().skip(skip).map(Vec::as_slice).collect();
        if !refs.is_empty() {
            self.peer.announce_headers(&refs)?;
        }
        Ok(tip)
    }

    /// Serves `blocks` (an exported chain, genesis first) instead of zakurad's.
    pub fn serve_chain(&self, blocks: Vec<Vec<u8>>) -> Result<()> {
        self.peer.set_chain_from(0, blocks)
    }

    /// The node's best block hash.
    pub fn best(&self) -> Result<String> {
        Ok(self
            .zcashd
            .call("getbestblockhash", json!([]))?
            .as_str()
            .unwrap_or_default()
            .to_string())
    }

    /// The node's height.
    pub fn height(&self) -> Result<u32> {
        Ok(u32::try_from(
            self.zcashd
                .call("getblockcount", json!([]))?
                .as_u64()
                .unwrap_or(0),
        )?)
    }

    /// Mirrors zakurad and waits until the node's best block is zakurad's.
    pub fn sync(&self, zakura: &Client) -> Result<()> {
        self.mirror(zakura)?;
        let want = zakura.call("getbestblockhash", json!([]))?;
        let deadline = Instant::now() + SYNC_TIMEOUT;
        loop {
            let best = self.best()?;
            if Value::String(best.clone()) == want {
                return Ok(());
            }
            if Instant::now() > deadline {
                bail!("mode B zcashd-compat stayed at {best}, zakurad is at {want}");
            }
            sleep(Duration::from_millis(250));
        }
    }

    /// Waits until the node reaches `height` of the served chain.
    pub fn wait_height(&self, height: u32, timeout: Duration) -> Result<()> {
        let want = self
            .peer
            .hash_at(height)
            .map(|hash| wire::display(&hash))
            .ok_or_else(|| anyhow!("the served chain has no block {height}"))?;
        let deadline = Instant::now() + timeout;
        loop {
            let at = self
                .zcashd
                .try_call("getblockhash", json!([height]))?
                .ok()
                .and_then(|v| v.as_str().map(str::to_string));
            if at.as_deref() == Some(want.as_str()) {
                return Ok(());
            }
            if Instant::now() > deadline {
                bail!(
                    "mode B zcashd-compat did not reach height {height} (at {})",
                    self.height()?
                );
            }
            sleep(Duration::from_millis(250));
        }
    }

    /// The `getchaintips` status of `hash`, if the node knows the block as a tip.
    fn tip_status(&self, hash: &str) -> Result<Option<String>> {
        let tips = self.zcashd.call("getchaintips", json!([]))?;
        Ok(tips.as_array().into_iter().flatten().find_map(|tip| {
            (tip["hash"] == hash).then(|| tip["status"].as_str().unwrap_or_default().to_string())
        }))
    }

    /// Sends `block`: offers it, announces it by `headers` and then by `inv`, answers the
    /// node's `getdata`, and, if the node never asks, sends it unsolicited. Returns the
    /// node's verdict.
    pub fn send_block(&self, block: &[u8]) -> Result<BlockVerdict> {
        let hash = self.peer.offer_block(block)?;
        let display = wire::display(&hash);
        let rejects_before = self.peer.rejects().len();
        self.peer.announce_headers(&[block])?;
        if let Some(verdict) = self.await_verdict(&hash, &display, rejects_before, ANNOUNCE_WAIT)? {
            return Ok(verdict);
        }
        if !self.peer.was_requested(wire::MSG_BLOCK, &hash) {
            self.peer.announce_inv(hash)?;
            if let Some(verdict) =
                self.await_verdict(&hash, &display, rejects_before, ANNOUNCE_WAIT)?
            {
                return Ok(verdict);
            }
        }
        if !self.peer.was_requested(wire::MSG_BLOCK, &hash) {
            self.peer.send("block", block)?;
        }
        Ok(self
            .await_verdict(&hash, &display, rejects_before, BLOCK_TIMEOUT)?
            .unwrap_or_else(|| {
                BlockVerdict::Reject(format!(
                    "no verdict within {BLOCK_TIMEOUT:?} (header not accepted or block not \
                     connected)"
                ))
            }))
    }

    fn await_verdict(
        &self,
        hash: &[u8; 32],
        display: &str,
        rejects_before: usize,
        timeout: Duration,
    ) -> Result<Option<BlockVerdict>> {
        let deadline = Instant::now() + timeout;
        loop {
            if self.best()? == display {
                return Ok(Some(BlockVerdict::Accept));
            }
            let reject = self
                .peer
                .rejects()
                .into_iter()
                .skip(rejects_before)
                .find(|reject| reject.hash.as_ref() == Some(hash));
            if let Some(reject) = reject {
                return Ok(Some(BlockVerdict::Reject(reject.reason)));
            }
            if self.tip_status(display)?.as_deref() == Some("invalid") {
                return Ok(Some(BlockVerdict::Reject("getchaintips: invalid".into())));
            }
            if Instant::now() > deadline {
                return Ok(None);
            }
            sleep(Duration::from_millis(200));
        }
    }

    /// Clears an invalid mark (`reconsiderblock`), so a block the node refused for a
    /// retryable reason can arrive again (case-174).
    pub fn reconsider(&self, hash: &str) -> Result<()> {
        let _ = self.zcashd.try_call("reconsiderblock", json!([hash]))?;
        Ok(())
    }

    /// Oracle `L` for mode B (D-11): the node never drops the replay peer, and its peer's
    /// ban score stays zero.
    pub fn check_link(&mut self) -> Report {
        sleep(SETTLE);
        let mut report = Report::default();
        let (connections, closed) = self.peer.connection_state();
        report.compare(
            "L",
            "mode-b.replay-peer.connections",
            &json!(self.connections),
            &json!(connections),
        );
        report.compare(
            "L",
            "mode-b.replay-peer.closed",
            &Value::Null,
            &closed.map_or(Value::Null, Value::String),
        );
        if let Ok(Ok(peers)) = self.zcashd.try_call("getpeerinfo", json!([])) {
            let peers = peers.as_array().cloned().unwrap_or_default();
            report.compare(
                "L",
                "mode-b.getpeerinfo.len",
                &json!(1),
                &json!(peers.len()),
            );
            for peer in &peers {
                report.compare(
                    "L",
                    "mode-b.getpeerinfo.banscore",
                    &json!(0),
                    &json!(peer["banscore"].as_i64().unwrap_or(0)),
                );
            }
        }
        if report.agrees() {
            self.connections = connections;
        }
        report
    }

    /// Whether the node dropped the replay peer since the last passing link check.
    pub fn link_dropped(&self) -> bool {
        let (connections, closed) = self.peer.connection_state();
        closed.is_some() || connections != self.connections
    }

    /// Accepts the current connection count as the baseline, after a deliberate
    /// reconnect.
    pub fn reset_link(&mut self) {
        self.connections = self.peer.connection_state().0;
    }

    /// Waits until the node, having dropped the replay peer, connects again and finishes
    /// the handshake (zcashd-compat retries its `-connect` address). Then takes the new
    /// connection as the baseline.
    pub fn await_reconnect(&mut self) -> Result<()> {
        let before = self.connections;
        self.peer.wait_reconnect(before, START_TIMEOUT)?;
        self.reset_link();
        Ok(())
    }
}

impl Drop for ModeB {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = self.zcashd.try_call("stop", json!([]));
            let deadline = Instant::now() + Duration::from_secs(20);
            while matches!(child.try_wait(), Ok(None)) && Instant::now() < deadline {
                sleep(Duration::from_millis(200));
            }
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}
