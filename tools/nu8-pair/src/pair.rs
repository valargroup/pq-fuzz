//! Launches and drives one pair: a Regtest zakurad that supervises a Regtest zcashd-compat
//! over the sidecar link.
//!
//! The launch logic follows Zakura's `crates/zakurad/tests/common/zcashd_compat/launch.rs`
//! (`main` `b613f680f9`): zakurad starts with `start --zcashd-compat --unsafe-low-specs`,
//! its supervisor starts zcashd-compat with exactly one `-connect`, and the runner waits for
//! both RPC endpoints. Restart, pause and reorg follow `reorg.rs` and `nu7.rs` there.

use std::{
    fs,
    io::Write,
    net::{SocketAddr, TcpListener},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread::sleep,
    time::{Duration, Instant},
};

use anyhow::{anyhow, bail, ensure, Context, Result};
use serde_json::json;

use crate::{
    config::{self, Layout, Profile},
    rpc::Client,
};

/// How long a node gets to start answering RPC.
const RPC_START_TIMEOUT: Duration = Duration::from_secs(180);
/// How long the sidecar gets to follow zakurad's tip.
pub const SYNC_TIMEOUT: Duration = Duration::from_secs(120);

/// Paths of the binaries a pair runs.
#[derive(Clone, Debug)]
pub struct Binaries {
    /// Stock `zakurad` from the pinned Zakura `main` commit.
    pub zakurad: PathBuf,
    /// The zcashd-compat `zcashd` under test.
    pub zcashd: PathBuf,
    /// Stock `pqnet-smoke` from the same Zakura commit.
    pub pqnet_smoke: PathBuf,
    /// `nu8x-gen` from `harnesses/nu8x`.
    pub nu8x_gen: PathBuf,
    /// `nu8x-craft` from `harnesses/nu8x`, the block crafter of mode B.
    pub nu8x_craft: Option<PathBuf>,
    /// The pre-NU8 zcashd-compat, for upgrade cases.
    pub zcashd_old: Option<PathBuf>,
}

/// A running pair.
pub struct Pair {
    /// zakurad's RPC.
    pub zakura: Client,
    /// zcashd-compat's RPC.
    pub zcashd: Client,
    /// The schedule both nodes run.
    pub profile: Profile,
    /// Ports.
    pub layout: Layout,
    /// The pair's directory: configuration, logs, datadirs and the step log.
    pub dir: PathBuf,
    /// The binaries.
    pub bins: Binaries,
    zakurad: Option<Child>,
    log: Vec<String>,
    started: Instant,
}

/// Returns a port the OS considers free right now.
pub fn free_port() -> Result<u16> {
    let listener = TcpListener::bind("127.0.0.1:0").context("finding a free port")?;
    Ok(listener.local_addr()?.port())
}

pub fn local(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}

impl Pair {
    /// Starts zakurad with `profile` in `dir` and waits until zcashd-compat answers RPC.
    pub fn start(bins: &Binaries, profile: Profile, dir: &Path) -> Result<Self> {
        fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        let layout = Layout {
            zakura_p2p: local(free_port()?),
            zakura_rpc: local(free_port()?),
            zcashd_rpc: local(free_port()?),
        };
        let toml = config::zakurad_toml(&profile, &layout, dir, &bins.zcashd, &[]);
        let config_path = dir.join("zakurad.toml");
        fs::write(&config_path, toml)?;
        let log = fs::File::create(dir.join("zakurad.log"))?;
        let child = Command::new(&bins.zakurad)
            .arg("-c")
            .arg(&config_path)
            .args(["start", "--zcashd-compat", "--unsafe-low-specs"])
            .stdin(Stdio::null())
            .stdout(log.try_clone()?)
            .stderr(log)
            .spawn()
            .with_context(|| format!("starting {}", bins.zakurad.display()))?;
        let mut pair = Self {
            zakura: Client::new("zakura", &layout.zakura_rpc.to_string(), None),
            zcashd: Client::new(
                "zcashd",
                &layout.zcashd_rpc.to_string(),
                Some((config::ZCASHD_RPC_USER, config::ZCASHD_RPC_PASS)),
            ),
            profile,
            layout,
            dir: dir.to_path_buf(),
            bins: bins.clone(),
            zakurad: Some(child),
            log: Vec::new(),
            started: Instant::now(),
        };
        pair.step(format!(
            "start {} NU8 at {} in {}",
            profile.axis.name(),
            profile.nu8_height,
            dir.display()
        ));
        pair.wait_rpc(&pair.zakura.clone(), RPC_START_TIMEOUT)?;
        pair.wait_rpc(&pair.zcashd.clone(), RPC_START_TIMEOUT)?;
        pair.wait_connected(RPC_START_TIMEOUT)?;
        Ok(pair)
    }

    /// Appends a line to the step log.
    pub fn step(&mut self, line: impl Into<String>) {
        let line = format!(
            "{:>8.1}s {}",
            self.started.elapsed().as_secs_f64(),
            line.into()
        );
        eprintln!("nu8-pair: {line}");
        self.log.push(line);
    }

    /// Writes the step log to `steps.log` in the pair's directory and returns its path.
    pub fn write_log(&self) -> Result<PathBuf> {
        let path = self.dir.join("steps.log");
        let mut file = fs::File::create(&path)?;
        for line in &self.log {
            writeln!(file, "{line}")?;
        }
        Ok(path)
    }

    fn check_zakurad_alive(&mut self) -> Result<()> {
        if let Some(child) = &mut self.zakurad {
            if let Some(status) = child.try_wait()? {
                bail!(
                    "zakurad exited with {status}; see {}",
                    self.dir.join("zakurad.log").display()
                );
            }
        }
        Ok(())
    }

    fn wait_rpc(&mut self, client: &Client, timeout: Duration) -> Result<()> {
        let deadline = Instant::now() + timeout;
        loop {
            self.check_zakurad_alive()?;
            match client.try_call("getblockchaininfo", json!([])) {
                Ok(Ok(_)) => return Ok(()),
                Ok(Err(error)) if Instant::now() > deadline => {
                    bail!("{client:?} did not become ready: {error}")
                }
                Err(error) if Instant::now() > deadline => {
                    bail!("{client:?} did not answer: {error}")
                }
                _ => sleep(Duration::from_millis(500)),
            }
        }
    }

    /// Waits until zcashd-compat has its one peer.
    fn wait_connected(&mut self, timeout: Duration) -> Result<()> {
        let deadline = Instant::now() + timeout;
        loop {
            let peers = self.zcashd.call("getpeerinfo", json!([]))?;
            if peers.as_array().is_some_and(|peers| !peers.is_empty()) {
                return Ok(());
            }
            ensure!(
                Instant::now() < deadline,
                "zcashd-compat did not connect to zakurad"
            );
            sleep(Duration::from_millis(500));
        }
    }

    /// zakurad's tip height.
    pub fn zakura_height(&self) -> Result<u32> {
        let height = self.zakura.call("getblockcount", json!([]))?;
        Ok(u32::try_from(
            height
                .as_u64()
                .ok_or_else(|| anyhow!("bad height {height}"))?,
        )?)
    }

    /// zakurad's block hash at `height`.
    pub fn zakura_hash(&self, height: u32) -> Result<String> {
        let hash = self.zakura.call("getblockhash", json!([height]))?;
        hash.as_str()
            .map(str::to_string)
            .ok_or_else(|| anyhow!("bad hash {hash}"))
    }

    /// Mines `blocks` with zakurad's `generate`, waits for the sidecar, and returns the
    /// new tip height.
    pub fn mine(&mut self, blocks: u32) -> Result<u32> {
        if blocks == 0 {
            return self.zakura_height();
        }
        // `generate` mines at most a few hundred blocks per call in reasonable time.
        let mut left = blocks;
        while left > 0 {
            let now = left.min(100);
            self.zakura.call("generate", json!([now]))?;
            left -= now;
        }
        let height = self.zakura_height()?;
        self.step(format!("mine {blocks} -> {height}"));
        self.wait_synced(SYNC_TIMEOUT)?;
        Ok(height)
    }

    /// Waits until both nodes report the same best block.
    pub fn wait_synced(&mut self, timeout: Duration) -> Result<()> {
        let deadline = Instant::now() + timeout;
        loop {
            self.check_zakurad_alive()?;
            let zakura = self.zakura.call("getbestblockhash", json!([]))?;
            let zcashd = self.zcashd.try_call("getbestblockhash", json!([]))?;
            if zcashd.as_ref().ok() == Some(&zakura) {
                return Ok(());
            }
            if Instant::now() > deadline {
                bail!(
                    "zcashd-compat did not reach zakurad's tip {zakura} within {timeout:?} \
                     (zcashd-compat at {zcashd:?})"
                );
            }
            sleep(Duration::from_millis(250));
        }
    }

    /// zcashd-compat's pid from its pid file.
    pub fn zcashd_pid(&self) -> Result<u32> {
        let path = self
            .dir
            .join("zcashd-datadir")
            .join("regtest")
            .join("zcashd.pid");
        let text =
            fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
        Ok(text.trim().parse()?)
    }

    /// Stops zcashd-compat by RPC, lets the supervisor restart it, and waits until it is
    /// back on zakurad's tip.
    pub fn restart_zcashd(&mut self) -> Result<()> {
        let old = self.zcashd_pid()?;
        self.zcashd.call("stop", json!([]))?;
        self.step(format!("restart zcashd-compat (pid {old})"));
        let deadline = Instant::now() + RPC_START_TIMEOUT;
        // zcashd-compat removes its pid file when it stops, so wait for a new pid, not for
        // the old one to go.
        while self.zcashd_pid().ok().is_none_or(|pid| pid == old) {
            ensure!(
                Instant::now() < deadline,
                "the supervisor did not restart zcashd-compat"
            );
            sleep(Duration::from_millis(500));
        }
        let zcashd = self.zcashd.clone();
        self.wait_rpc(&zcashd, RPC_START_TIMEOUT)?;
        self.wait_connected(RPC_START_TIMEOUT)?;
        self.wait_synced(SYNC_TIMEOUT)
    }

    fn signal_zcashd(&self, signal: &str) -> Result<()> {
        let pid = self.zcashd_pid()?;
        let status = Command::new("kill")
            .arg(signal)
            .arg(pid.to_string())
            .status()?;
        ensure!(status.success(), "kill {signal} {pid} failed");
        Ok(())
    }

    /// Replaces zakurad's blocks above `fork_height` with `new_len` new blocks, with
    /// zcashd-compat paused so that it sees only the longer chain (Zakura's
    /// `force_zakura_reorg`).
    pub fn reorg(&mut self, fork_height: u32, new_len: u32) -> Result<()> {
        let tip = self.zakura_height()?;
        ensure!(fork_height < tip, "nothing above {fork_height} to reorg");
        ensure!(
            fork_height + new_len > tip,
            "a branch of {new_len} from {fork_height} is not longer than tip {tip}"
        );
        let invalidated = self.zakura_hash(fork_height + 1)?;
        self.signal_zcashd("-STOP")?;
        let result = (|| -> Result<()> {
            self.zakura.call("invalidateblock", json!([invalidated]))?;
            self.zakura.call("generate", json!([new_len]))?;
            Ok(())
        })();
        self.signal_zcashd("-CONT")?;
        result?;
        self.step(format!(
            "reorg from {fork_height}: drop {} blocks, mine {new_len}",
            tip - fork_height
        ));
        self.wait_synced(SYNC_TIMEOUT)
    }

    /// Stops both processes.
    pub fn stop(&mut self) {
        let zcashd = self.zcashd_pid().ok();
        if let Some(mut child) = self.zakurad.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        // Killing zakurad skips the supervisor's shutdown path, so the sidecar would leak.
        if let Some(pid) = zcashd {
            let _ = Command::new("kill")
                .arg("-KILL")
                .arg(pid.to_string())
                .status();
        }
    }
}

impl Drop for Pair {
    fn drop(&mut self) {
        self.stop();
    }
}
