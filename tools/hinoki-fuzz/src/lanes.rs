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
/// How long after one lane the next first starts. Lanes that all start at
/// once prove their first transactions at the same time, each several times
/// slower for it, while a transaction stays valid for twenty blocks and an
/// idle devnet mines one every few seconds.
const START_GAP: Duration = Duration::from_secs(15);
const REPORT_EVERY: Duration = Duration::from_secs(30);
/// A lane that ran this long before it ended with an error is not counted as
/// failing again and again.
const SETTLED_AFTER: Duration = Duration::from_secs(600);
/// How long lanes get to finish their step when they are stopped.
const STOP_WAIT: Duration = Duration::from_secs(90);
const LOCK_FILE: &str = "lanes.lock";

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

    /// Add what a lane's earlier processes counted. Their transactions on
    /// the way are followed by the next process, which counts them itself.
    fn merge(&mut self, earlier: &Totals) {
        self.sent += earlier.sent;
        self.passed += earlier.passed;
        self.failed += earlier.failed;
        self.build_failed += earlier.build_failed;
        self.probes_sent += earlier.probes_sent;
        self.findings += earlier.findings;
    }
}

struct Lane {
    wallet: String,
    child: Option<Child>,
    started: Instant,
    /// The clock when its process was started. A status file written by a
    /// run that began before then is another process's, not this lane's.
    started_ms: u64,
    /// Set while the lane waits to start: for its turn at first, and after
    /// it ended with an error.
    retry_at: Option<Instant>,
    /// Whether it has been started at all.
    begun: bool,
    /// Times in a row it ended with an error soon after it started.
    failures: u32,
    /// How often it has been started again.
    restarts: u64,
    /// What its earlier processes had counted when they ended. A process
    /// that starts again counts from zero.
    carried: Totals,
    done: bool,
}

/// How long a lane that ended with an error for the `failures`th time in a
/// row waits: 30 seconds, then twice as long each time, up to 16 minutes.
fn restart_delay(failures: u32) -> Duration {
    RESTART_AFTER * 2u32.pow(failures.saturating_sub(1).min(5))
}

/// How long after the supervisor the lane at `index` first starts.
fn first_start(index: usize) -> Duration {
    START_GAP * u32::try_from(index).unwrap_or(u32::MAX)
}

/// Ask every lane to stop, as the long run stops: each finishes its step.
/// One that has not ended after `STOP_WAIT` is killed.
fn stop_all(state: &Path, lanes: &mut [Lane]) {
    for lane in lanes.iter() {
        if let Some(child) = &lane.child {
            let _ = Command::new("kill")
                .args(["-TERM", &child.id().to_string()])
                .status();
        }
    }
    let deadline = Instant::now() + STOP_WAIT;
    for lane in lanes.iter_mut() {
        let Some(mut child) = lane.child.take() else {
            continue;
        };
        while matches!(child.try_wait(), Ok(None)) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(200));
        }
        if matches!(child.try_wait(), Ok(None)) {
            let _ = child.kill();
            let _ = child.wait();
        }
        if let Some(status) = read_status(state, &lane.wallet, lane.started_ms) {
            lane.carried.add(&status);
        }
        lane.done = true;
    }
}

/// The status file of a lane, if the process started at `since_ms` wrote it.
/// One left by an earlier process, or written by a process that this one did
/// not start, is not this lane's count.
fn read_status(state: &Path, wallet: &str, since_ms: u64) -> Option<serde_json::Value> {
    let text = std::fs::read_to_string(state_of(state, wallet).join(STATUS_FILE)).ok()?;
    own_status(serde_json::from_str(&text).ok()?, since_ms)
}

fn own_status(status: serde_json::Value, since_ms: u64) -> Option<serde_json::Value> {
    (status["started_at_ms"].as_u64()? >= since_ms).then_some(status)
}

/// Add up what the lanes have counted, print it and save it.
fn report(state: &Path, lanes: &[Lane]) -> Result<()> {
    let mut totals = Totals {
        lanes: lanes.len(),
        running: lanes.iter().filter(|lane| lane.child.is_some()).count(),
        restarts: lanes.iter().map(|lane| lane.restarts).sum(),
        ..Totals::default()
    };
    for lane in lanes {
        totals.merge(&lane.carried);
        if lane.child.is_some()
            && let Some(status) = read_status(state, &lane.wallet, lane.started_ms)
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
    )
}

/// Run one lane per wallet until each has ended by itself or this process is
/// told to stop. `lane_args` gives the arguments of the lane for a wallet,
/// given how often it has been started again and the time it has left;
/// `None` means it runs until stopped. However this ends, no lane is left
/// running.
pub async fn run(
    state: &Path,
    wallets: &[String],
    duration: Option<Duration>,
    lane_args: impl Fn(&str, usize, u64, Option<Duration>) -> Vec<String>,
) -> Result<()> {
    std::fs::create_dir_all(state.join(LANES_DIR))?;
    // Two of these on one state directory would run every wallet twice.
    let lock = std::fs::File::create(state.join(LANES_DIR).join(LOCK_FILE))?;
    campaign::lock(&lock, &state.join(LANES_DIR))?;
    let mut lanes = vec![];
    let result = supervise(state, wallets, duration, &lane_args, &mut lanes).await;
    stop_all(state, &mut lanes);
    // The last word: what every lane had counted when it ended.
    result.and(report(state, &lanes))
}

async fn supervise(
    state: &Path,
    wallets: &[String],
    duration: Option<Duration>,
    lane_args: &impl Fn(&str, usize, u64, Option<Duration>) -> Vec<String>,
    lanes: &mut Vec<Lane>,
) -> Result<()> {
    let exe = std::env::current_exe().context("Cannot find this program's own file")?;
    let stop = campaign::stop_flag();
    let began = Instant::now();
    let left = || duration.map(|all| all.saturating_sub(began.elapsed()));
    let start = |wallet: &str, index: usize, restarts: u64| -> Result<Child> {
        let dir = state_of(state, wallet);
        std::fs::create_dir_all(&dir)?;
        let log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(dir.join("lane.log"))?;
        Command::new(&exe)
            .args(lane_args(wallet, index, restarts, left()))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(log)
            .spawn()
            .with_context(|| format!("Cannot start the lane of {wallet}"))
    };
    // None is running yet: the loop below starts each when its turn comes.
    for (index, wallet) in wallets.iter().enumerate() {
        lanes.push(Lane {
            wallet: wallet.clone(),
            child: None,
            started: Instant::now(),
            started_ms: crate::journal::now_ms(),
            retry_at: Some(Instant::now() + first_start(index)),
            begun: false,
            failures: 0,
            restarts: 0,
            carried: Totals::default(),
            done: false,
        });
    }
    let mut reported: Option<Instant> = None;
    loop {
        if stop.load(Ordering::SeqCst) {
            return Ok(());
        }
        for (index, lane) in lanes.iter_mut().enumerate() {
            if let Some(child) = &mut lane.child {
                let Some(exit) = child.try_wait()? else {
                    continue;
                };
                lane.child = None;
                // What it counted is kept: its next process starts at zero.
                // The file stays, since it also says why the process ended.
                if let Some(status) = read_status(state, &lane.wallet, lane.started_ms) {
                    lane.carried.add(&status);
                }
                if exit.success() {
                    lane.done = true;
                } else {
                    lane.failures = if lane.started.elapsed() < SETTLED_AFTER {
                        lane.failures + 1
                    } else {
                        1
                    };
                    let wait = restart_delay(lane.failures);
                    eprintln!(
                        "[lanes] {} ended with {exit}; it starts again in {} s",
                        lane.wallet,
                        wait.as_secs()
                    );
                    lane.retry_at = Some(Instant::now() + wait);
                }
            } else if lane.retry_at.is_some_and(|at| Instant::now() >= at) {
                lane.retry_at = None;
                // Out of time while it waited: it has nothing left to do.
                if left().is_some_and(|left| left.is_zero()) {
                    lane.done = true;
                } else {
                    if lane.begun {
                        lane.restarts += 1;
                    }
                    lane.begun = true;
                    lane.started_ms = crate::journal::now_ms();
                    lane.child = Some(start(&lane.wallet, index, lane.restarts)?);
                    lane.started = Instant::now();
                }
            }
        }
        let over = lanes.iter().all(|lane| lane.done);
        if over || reported.is_none_or(|at| at.elapsed() >= REPORT_EVERY) {
            reported = Some(Instant::now());
            report(state, lanes)?;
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
    fn what_a_lane_counted_before_it_started_again_is_not_lost() {
        let run = |sent: u64, findings: u64| {
            serde_json::json!({
                "findings": findings,
                "in_flight": 4,
                "flows": {"a": {"sent": sent, "passed": sent, "failed": 0, "build_failed": 0}},
            })
        };
        // The first process ended having sent 5 with 1 finding.
        let mut carried = Totals::default();
        carried.add(&run(5, 1));
        // The second has sent 2 so far.
        let mut totals = Totals::default();
        totals.merge(&carried);
        totals.add(&run(2, 0));
        assert_eq!((totals.sent, totals.passed, totals.findings), (7, 7, 1));
        // Transactions on the way are counted once, by the process that follows them.
        assert_eq!(totals.in_flight, 4);
    }

    #[test]
    fn a_status_file_another_process_wrote_is_not_the_lanes_count() {
        let status = |started: u64| serde_json::json!({"started_at_ms": started, "findings": 3});
        // Written by the process started at 1000, or by one started later.
        assert!(own_status(status(1000), 1000).is_some());
        assert!(own_status(status(1500), 1000).is_some());
        // Left by an earlier process, or by one that is still running from a
        // run before this one: counting it would repeat its findings.
        assert!(own_status(status(999), 1000).is_none());
        assert!(own_status(serde_json::json!({"findings": 3}), 1000).is_none());
    }

    #[test]
    fn lanes_first_start_one_after_another() {
        let secs = |index| first_start(index).as_secs();
        assert_eq!([secs(0), secs(1), secs(12)], [0, 15, 180]);
    }

    #[test]
    fn a_lane_that_keeps_failing_waits_longer_each_time() {
        let secs = |failures| restart_delay(failures).as_secs();
        assert_eq!([secs(1), secs(2), secs(3)], [30, 60, 120]);
        assert_eq!(secs(6), 960);
        assert_eq!(secs(60), 960);
    }
}
