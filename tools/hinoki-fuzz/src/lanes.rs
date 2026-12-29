//! Several long runs side by side.
//!
//! One wallet builds and sends one transaction after another. To send more at
//! the same moment, each selected wallet gets a process of its own: a lane,
//! with its own state directory, so no two lanes write the same file. This
//! process starts them, starts one again when it ends with an error, adds up
//! what they report, and stops them all when it is told to stop.
use crate::campaign::{self, STATUS_FILE};
use anyhow::{Context, Result};
use serde::Serialize;
use std::{
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::atomic::Ordering,
    time::{Duration, Instant},
};

pub const LANES_DIR: &str = "lanes";
pub const LANES_STATUS_FILE: &str = "lanes-status.json";
/// How long a lane that ended with an error waits before it starts again.
const RESTART_AFTER: Duration = Duration::from_secs(30);
const REPORT_EVERY: Duration = Duration::from_secs(30);

/// Where the lane of `wallet` keeps its files.
pub fn state_of(state: &Path, wallet: &str) -> PathBuf {
    state.join(LANES_DIR).join(wallet)
}

/// What all lanes have done, added up from their status files.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Totals {
    pub lanes: usize,
    pub running: usize,
    pub restarts: u64,
    pub sent: u64,
    pub passed: u64,
    pub failed: u64,
    pub build_failed: u64,
    pub probes_sent: u64,
    pub findings: u64,
    pub in_flight: u64,
}

impl Totals {
    /// Add one lane's status file. A lane that has not written one adds nothing.
    pub fn add(&mut self, status: &serde_json::Value) {
        let sum = |group: &str, field: &str| -> u64 {
            status[group]
                .as_object()
                .map(|kinds| kinds.values().filter_map(|kind| kind[field].as_u64()).sum())
                .unwrap_or(0)
        };
        self.sent += sum("flows", "sent");
        self.passed += sum("flows", "passed");
        self.failed += sum("flows", "failed");
        self.build_failed += sum("flows", "build_failed");
        self.probes_sent += sum("probes", "sent");
        self.findings += status["findings"].as_u64().unwrap_or(0);
        self.in_flight += status["in_flight"].as_u64().unwrap_or(0);
    }
}

struct Lane {
    wallet: String,
    child: Option<Child>,
    /// Set when the lane ended with an error and waits to start again.
    retry_at: Option<Instant>,
    done: bool,
}

/// Run one lane per wallet until each has ended by itself or this process is
/// told to stop. `lane_args` gives the arguments of the lane for a wallet,
/// given the time it has left; `None` means it runs until stopped.
pub async fn run(
    state: &Path,
    wallets: &[String],
    duration: Option<Duration>,
    lane_args: impl Fn(&str, usize, Option<Duration>) -> Vec<String>,
) -> Result<()> {
    let exe = std::env::current_exe().context("Cannot find this program's own file")?;
    let stop = campaign::stop_flag();
    let started = Instant::now();
    let left = || duration.map(|all| all.saturating_sub(started.elapsed()));
    let start = |wallet: &str, index: usize| -> Result<Child> {
        let dir = state_of(state, wallet);
        std::fs::create_dir_all(&dir)?;
        let log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(dir.join("lane.log"))?;
        Command::new(&exe)
            .args(lane_args(wallet, index, left()))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(log)
            .spawn()
            .with_context(|| format!("Cannot start the lane of {wallet}"))
    };
    let mut lanes = vec![];
    for (index, wallet) in wallets.iter().enumerate() {
        lanes.push(Lane {
            wallet: wallet.clone(),
            child: Some(start(wallet, index)?),
            retry_at: None,
            done: false,
        });
    }
    let mut restarts = 0u64;
    let mut reported = Instant::now() - REPORT_EVERY;
    loop {
        let stopping = stop.load(Ordering::SeqCst);
        for (index, lane) in lanes.iter_mut().enumerate() {
            if let Some(child) = &mut lane.child {
                // A lane stops as the long run does: it finishes its step first.
                if stopping {
                    let _ = Command::new("kill")
                        .args(["-TERM", &child.id().to_string()])
                        .status();
                    let _ = child.wait();
                    lane.child = None;
                    lane.done = true;
                } else if let Some(exit) = child.try_wait()? {
                    lane.child = None;
                    if exit.success() {
                        lane.done = true;
                    } else {
                        eprintln!("[lanes] {} ended with {exit}; it starts again", lane.wallet);
                        lane.retry_at = Some(Instant::now() + RESTART_AFTER);
                    }
                }
            } else if stopping {
                lane.done = true;
            } else if lane.retry_at.is_some_and(|at| Instant::now() >= at) {
                lane.retry_at = None;
                // Out of time while it waited: it has nothing left to do.
                if left().is_some_and(|left| left.is_zero()) {
                    lane.done = true;
                } else {
                    lane.child = Some(start(&lane.wallet, index)?);
                    restarts += 1;
                }
            }
        }
        let over = lanes.iter().all(|lane| lane.done);
        if over || reported.elapsed() >= REPORT_EVERY {
            reported = Instant::now();
            let mut totals = Totals {
                lanes: lanes.len(),
                running: lanes.iter().filter(|lane| lane.child.is_some()).count(),
                restarts,
                ..Totals::default()
            };
            for lane in &lanes {
                let file = state_of(state, &lane.wallet).join(STATUS_FILE);
                if let Ok(text) = std::fs::read_to_string(file)
                    && let Ok(status) = serde_json::from_str(&text)
                {
                    totals.add(&status);
                }
            }
            eprintln!(
                "[lanes] running={}/{} restarts={} in_flight={} sent={} passed={} failed={} build_failed={} probes={} findings={}",
                totals.running,
                totals.lanes,
                totals.restarts,
                totals.in_flight,
                totals.sent,
                totals.passed,
                totals.failed,
                totals.build_failed,
                totals.probes_sent,
                totals.findings
            );
            campaign::write_whole(
                &state.join(LANES_STATUS_FILE),
                &serde_json::to_vec_pretty(&totals)?,
            )?;
        }
        if over {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_counts_of_every_lane_are_added_up() {
        let lane = serde_json::json!({
            "findings": 2,
            "in_flight": 3,
            "flows": {
                "a": {"sent": 5, "passed": 4, "failed": 1, "build_failed": 0},
                "b": {"sent": 1, "passed": 1, "failed": 0, "build_failed": 2},
            },
            "probes": {"x": {"sent": 7, "passed": 7, "failed": 0}},
        });
        let mut totals = Totals::default();
        totals.add(&lane);
        totals.add(&lane);
        // A lane that has written nothing yet, or something else, adds nothing.
        totals.add(&serde_json::json!({}));
        totals.add(&serde_json::json!({"flows": 3}));
        assert_eq!(
            totals,
            Totals {
                sent: 12,
                passed: 10,
                failed: 2,
                build_failed: 4,
                probes_sent: 14,
                findings: 4,
                in_flight: 6,
                ..Totals::default()
            }
        );
    }

    #[test]
    fn each_lane_keeps_its_files_apart() {
        let state = Path::new("/s");
        assert_eq!(state_of(state, "fuzz-1"), Path::new("/s/lanes/fuzz-1"));
        assert_ne!(state_of(state, "fuzz-1"), state_of(state, "fuzz-2"));
    }
}
