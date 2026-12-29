//! The long run: keep every wallet sending, follow everything sent, and survive
//! whatever the devnet does in the meantime.
//!
//! The loop works in waves. Each wave reads the devnet's status, asks where
//! every transaction in flight is, writes up the ones whose fate is settled,
//! and lets each wallet whose last transaction has been mined build and send
//! the next. A wave that fails is recorded and the loop carries on.
//!
//! Three things stop sending without stopping the run: the devnet being reset
//! (a new generation starts with fresh state), the devnet moving to commits
//! this build does not match, and wallets with nothing left to spend.
use crate::{
    coins::CoinBook,
    flows::Flow,
    journal::{self, Journal},
    net::{self, Status as Feed},
    oracle::Verdict,
    planner::{self, Rng},
    run::{self, InFlight, Options, Sent},
    seeds,
    session::Session,
    wallet::{Inventory, Wallet},
};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

pub const STATUS_FILE: &str = "campaign-status.json";
const IN_FLIGHT_FILE: &str = "in-flight.json";
/// How long a flow is left alone after it failed to build.
const BUILD_BACKOFF: Duration = Duration::from_secs(600);
/// Pause before retrying when the devnet cannot be reached or is on other commits.
const RETRY: Duration = Duration::from_secs(30);

pub struct Config {
    pub status_url: String,
    pub ztreamer: String,
    pub state: PathBuf,
    pub birthday: u32,
    pub wallets: PathBuf,
    pub wallet_ids: Vec<String>,
    pub options: Options,
    /// `None` runs until stopped.
    pub duration: Option<Duration>,
    /// Pause between waves.
    pub cooldown: Duration,
    /// Stop when the state directory grows past this many bytes.
    pub max_state_bytes: u64,
    /// Stop, instead of waiting, when no wallet can send and nothing is in flight.
    pub stop_when_empty: bool,
    pub seed: u64,
    /// Largest amount an unshield pays.
    pub max_pay: u64,
}

/// Parse a run length: `45s`, `90m`, `24h`, `7d`, or `forever`.
pub fn parse_duration(text: &str) -> Result<Option<Duration>> {
    if text == "forever" {
        return Ok(None);
    }
    let (number, unit) = text.split_at(text.len().saturating_sub(1));
    let scale = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        _ => anyhow::bail!("Use a duration such as 45s, 90m, 24h, 7d or forever"),
    };
    let count: u64 = number
        .parse()
        .with_context(|| format!("Invalid duration {text}"))?;
    Ok(Some(Duration::from_secs(count * scale)))
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counts {
    pub sent: u64,
    /// Buried, with the promised notes found.
    pub passed: u64,
    /// Broke an expectation: refused, expired, changed bytes or missing notes.
    pub failed: u64,
    /// Cannot be judged: cut short by a devnet reset, or never reached the node.
    pub void: u64,
    /// Not settled within the wait limit.
    pub unresolved: u64,
    pub build_failed: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct WalletReport {
    pub id: String,
    pub inventory: Option<Inventory>,
    pub coins: usize,
    pub coin_zatoshis: u64,
}

/// The dashboard file, rewritten after every wave.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Report {
    /// `running`, `waiting_for_funds`, `waiting_for_devnet`, `pin_drift`,
    /// `chain_reset`, `state_full`, `stopped` or `done`.
    pub status: String,
    pub generation: String,
    pub seed: u64,
    pub started_at_ms: u64,
    pub updated_at_ms: u64,
    pub ends_at_ms: Option<u64>,
    pub waves_completed: u64,
    pub tip_height: u32,
    pub in_flight: usize,
    pub flows: BTreeMap<String, Counts>,
    /// Records written to the findings file.
    pub findings: u64,
    pub recovered_wave_errors: u64,
    pub last_error: Option<String>,
    pub pin_drift: Vec<String>,
    pub wallets: Vec<WalletReport>,
}

impl Report {
    fn flow(&mut self, flow: Flow) -> &mut Counts {
        self.flows.entry(flow.name().to_owned()).or_default()
    }

    /// Count one finished transaction.
    pub fn record(&mut self, flow: Flow, verdict: Verdict, finding: bool) {
        let counts = self.flow(flow);
        match verdict {
            Verdict::Pass if !finding => counts.passed += 1,
            // A pass with a missing note or a detour is still a finding.
            Verdict::Pass | Verdict::Fail => counts.failed += 1,
            Verdict::Void => counts.void += 1,
            Verdict::Pending => counts.unresolved += 1,
        }
        if finding {
            self.findings += 1;
        }
    }

    pub fn write(&mut self, state: &Path) -> Result<()> {
        self.updated_at_ms = journal::now_ms();
        let path = state.join(STATUS_FILE);
        let staged = state.join(format!("{STATUS_FILE}.tmp"));
        std::fs::write(&staged, serde_json::to_vec_pretty(self)?)
            .and_then(|()| std::fs::rename(&staged, &path))
            .with_context(|| format!("Cannot write {}", path.display()))
    }

    fn heartbeat(&self) {
        let total = |pick: fn(&Counts) -> u64| self.flows.values().map(pick).sum::<u64>();
        eprintln!(
            "[wave {}] {} tip={} in_flight={} sent={} passed={} failed={} build_failed={} findings={}",
            self.waves_completed,
            self.status,
            self.tip_height,
            self.in_flight,
            total(|c| c.sent),
            total(|c| c.passed),
            total(|c| c.failed),
            total(|c| c.build_failed),
            self.findings,
        );
    }
}

/// One wallet and what the campaign remembers about it between waves.
struct Actor {
    wallet: Wallet,
    book: CoinBook,
    /// When each closed-pool flow last sent, for rationing.
    last_closed: BTreeMap<Flow, Instant>,
    /// Flows left alone until a time, after a failed build.
    blocked: BTreeMap<Flow, Instant>,
    inventory: Option<Inventory>,
}

impl Actor {
    fn notes_for(inventory: &Inventory, flow: Flow) -> usize {
        match flow {
            Flow::SaplingToPqTransparent => inventory.sapling.count,
            Flow::OrchardToPqIronwood => inventory.orchard.count,
            Flow::IronwoodToPqIronwood => inventory.ironwood_old_key.count,
            _ => 0,
        }
    }

    /// Whether `flow` may be chosen now: not backing off after a failed
    /// build, and, for a closed pool, within its ration.
    fn allows(&self, inventory: &Inventory, flow: Flow, now: Instant, time_left: Duration) -> bool {
        if self.blocked.get(&flow).is_some_and(|until| now < *until) {
            return false;
        }
        !flow.spends_closed_pool()
            || planner::closed_pool_due(
                self.last_closed
                    .get(&flow)
                    .map(|at| now.duration_since(*at)),
                time_left,
                planner::sends_left(Self::notes_for(inventory, flow)),
            )
    }

    fn report(&self) -> WalletReport {
        WalletReport {
            id: self.wallet.id.clone(),
            inventory: self.inventory.clone(),
            coins: self.book.coins().len(),
            coin_zatoshis: self.book.total(),
        }
    }
}

fn load_flights(path: &Path) -> Result<Vec<InFlight>> {
    let sent: Vec<Sent> = match std::fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .with_context(|| format!("Unreadable {}", path.display()))?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => vec![],
        Err(error) => return Err(error).with_context(|| format!("Cannot read {}", path.display())),
    };
    sent.into_iter().map(InFlight::resume).collect()
}

fn save_flights(path: &Path, flights: &[InFlight]) -> Result<()> {
    let sent: Vec<&Sent> = flights.iter().map(|flight| &flight.sent).collect();
    let staged = path.with_extension("json.tmp");
    std::fs::write(&staged, serde_json::to_vec(&sent)?)
        .and_then(|()| std::fs::rename(&staged, path))
        .with_context(|| format!("Cannot save {}", path.display()))
}

/// Bytes used by the files under `dir`, two levels deep.
fn state_bytes(dir: &Path) -> u64 {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    entries
        .flatten()
        .map(|entry| match entry.metadata() {
            Ok(meta) if meta.is_dir() => std::fs::read_dir(entry.path())
                .map(|inner| {
                    inner
                        .flatten()
                        .filter_map(|file| file.metadata().ok())
                        .filter(|meta| meta.is_file())
                        .map(|meta| meta.len())
                        .sum()
                })
                .unwrap_or(0),
            Ok(meta) => meta.len(),
            Err(_) => 0,
        })
        .sum()
}

/// A flag set by Ctrl-C or SIGTERM. The loop checks it between steps, so the
/// step in progress finishes and state is saved.
fn stop_flag() -> Arc<AtomicBool> {
    let flag = Arc::new(AtomicBool::new(false));
    let set = flag.clone();
    tokio::spawn(async move {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            if let Ok(mut terminate) = signal(SignalKind::terminate()) {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = terminate.recv() => {}
                }
                set.store(true, Ordering::SeqCst);
                return;
            }
        }
        let _ = tokio::signal::ctrl_c().await;
        set.store(true, Ordering::SeqCst);
    });
    flag
}

/// Sleep in short steps so a stop request is noticed within a second.
async fn pause(stop: &AtomicBool, length: Duration) {
    let until = Instant::now() + length;
    while Instant::now() < until && !stop.load(Ordering::SeqCst) {
        tokio::time::sleep(Duration::from_millis(500).min(length)).await;
    }
}

enum Wave {
    /// The devnet was reset; start over on the new generation.
    Reset,
    /// The devnet runs commits this build does not match; nothing was sent.
    Drift,
    /// `idle` when no wallet could send and nothing is in flight.
    Ran { idle: bool },
}

struct Round<'a> {
    config: &'a Config,
    session: &'a Session,
    journal: &'a mut Journal,
    actors: &'a mut Vec<Actor>,
    flights: &'a mut Vec<InFlight>,
    rng: &'a mut Rng,
    report: &'a mut Report,
    time_left: Duration,
}

impl Round<'_> {
    async fn run(&mut self) -> Result<Wave> {
        let depth = self.config.options.depth;
        let flights_path = self.session.dir.join(IN_FLIGHT_FILE);
        let mut client = self.session.client();

        // A feed that cannot be read changes nothing: the wave goes on.
        if let Ok(feed) = Feed::fetch(&self.config.status_url).await {
            if feed.network.generation != self.session.generation {
                let tip = self.report.tip_height;
                for mut flight in self.flights.drain(..) {
                    flight.tracked.reset(tip, depth, 0);
                    let trace = flight.finish(self.journal, tip, depth, None)?;
                    self.report
                        .record(flight.sent.flow, trace.verdict, trace.is_finding());
                }
                save_flights(&flights_path, self.flights)?;
                return Ok(Wave::Reset);
            }
            self.report.pin_drift = feed.pin_drift().iter().map(ToString::to_string).collect();
        }

        let tip = u32::try_from(net::tip(&mut client).await?.1.height)?;
        self.report.tip_height = tip;

        for flight in self.flights.iter_mut() {
            flight.poll(&mut client, tip, self.journal, depth).await?;
            if let Some(actor) = self
                .actors
                .iter_mut()
                .find(|actor| actor.wallet.id == flight.sent.wallet)
            {
                flight.settle_coins(&mut actor.book)?;
            }
        }

        let mut index = 0;
        while index < self.flights.len() {
            let flight = &self.flights[index];
            let verdict = flight.tracked.verdict(tip, depth);
            // A transaction with an expiry height settles by itself. Only one
            // without is given up on, since it could wait forever.
            let overdue =
                flight.sent.expiry_height.is_none() && flight.age() > self.config.options.max_wait;
            if verdict == Verdict::Pending && !overdue {
                index += 1;
                continue;
            }
            let actor = self
                .actors
                .iter_mut()
                .find(|actor| actor.wallet.id == flight.sent.wallet);
            let effect = match (verdict, actor) {
                (Verdict::Pass, Some(actor)) => {
                    match flight.check_effects(self.session, &mut actor.wallet).await {
                        Ok(effect) => effect,
                        // The wallet could not be rescanned: keep the
                        // transaction and check again next wave.
                        Err(error) => {
                            self.report.last_error = Some(format!("{error:#}"));
                            index += 1;
                            continue;
                        }
                    }
                }
                _ => None,
            };
            let flight = self.flights.remove(index);
            let trace = flight.finish(self.journal, tip, depth, effect)?;
            self.report
                .record(flight.sent.flow, trace.verdict, trace.is_finding());
            save_flights(&flights_path, self.flights)?;
        }

        if !self.report.pin_drift.is_empty() {
            return Ok(Wave::Drift);
        }

        let mut idle = true;
        for actor in self.actors.iter_mut() {
            let waiting = self
                .flights
                .iter()
                .any(|flight| flight.sent.wallet == actor.wallet.id && !flight.is_mined());
            if waiting {
                idle = false;
                continue;
            }
            actor.wallet.sync(&mut client).await?;
            let inventory = actor.wallet.inventory()?;
            let now = Instant::now();
            let plan = planner::choose(
                &inventory,
                actor.book.coins(),
                |flow| actor.allows(&inventory, flow, now, self.time_left),
                self.config.max_pay,
                self.rng,
            );
            actor.inventory = Some(inventory);
            let Some(plan) = plan else {
                continue;
            };
            idle = false;
            match run::build(self.session, &mut actor.wallet, &mut actor.book, &plan).await {
                Ok(built) => {
                    let flight =
                        InFlight::submit(&mut client, self.journal, &actor.wallet.id, &built)
                            .await?;
                    if plan.flow.spends_closed_pool() {
                        actor.last_closed.insert(plan.flow, Instant::now());
                    }
                    self.report.flow(plan.flow).sent += 1;
                    self.flights.push(flight);
                    save_flights(&flights_path, self.flights)?;
                }
                Err(error) => {
                    let text = format!("{error:#}");
                    self.journal
                        .note("build_failed", &actor.wallet.id, plan.flow.name(), &text)?;
                    self.report.flow(plan.flow).build_failed += 1;
                    self.report.findings += 1;
                    self.report.last_error = Some(text);
                    actor
                        .blocked
                        .insert(plan.flow, Instant::now() + BUILD_BACKOFF);
                }
            }
        }
        self.report.wallets = self.actors.iter().map(Actor::report).collect();
        self.report.in_flight = self.flights.len();
        Ok(Wave::Ran {
            idle: idle && self.flights.is_empty(),
        })
    }
}

/// Run the campaign until its duration ends, it is stopped, or it has nothing
/// left to do and was told to stop when empty.
pub async fn fuzz(config: &Config) -> Result<()> {
    std::fs::create_dir_all(&config.state)
        .with_context(|| format!("Cannot create {}", config.state.display()))?;
    let stop = stop_flag();
    let started = Instant::now();
    let mut rng = Rng::new(config.seed);
    let mut report = Report {
        seed: config.seed,
        started_at_ms: journal::now_ms(),
        ..Default::default()
    };
    report.ends_at_ms = config
        .duration
        .map(|length| report.started_at_ms + length.as_millis() as u64);
    let over = |stop: &AtomicBool| {
        stop.load(Ordering::SeqCst) || config.duration.is_some_and(|d| started.elapsed() >= d)
    };

    'generation: while !over(&stop) {
        let session = match Session::start(
            &config.status_url,
            &config.ztreamer,
            &config.state,
            config.birthday,
        )
        .await
        {
            Ok(session) => session,
            Err(error) => {
                report.status = "waiting_for_devnet".into();
                report.last_error = Some(format!("{error:#}"));
                report.write(&config.state)?;
                report.heartbeat();
                pause(&stop, RETRY).await;
                continue;
            }
        };
        report.generation = session.generation.clone();
        report.pin_drift = session.drift.iter().map(ToString::to_string).collect();
        let mut journal = Journal::open(&session.dir);
        let mut actors = vec![];
        for wallet in session
            .wallets(seeds::load(&config.wallets, &config.wallet_ids)?)
            .await?
        {
            let book = CoinBook::open(&session.dir.join(format!("coins-{}.json", wallet.id)))?;
            actors.push(Actor {
                wallet,
                book,
                last_closed: BTreeMap::new(),
                blocked: BTreeMap::new(),
                inventory: None,
            });
        }
        let mut flights = load_flights(&session.dir.join(IN_FLIGHT_FILE))?;

        while !over(&stop) {
            let time_left = config
                .duration
                .map_or(planner::OPEN_ENDED_HORIZON, |length| {
                    length.saturating_sub(started.elapsed())
                });
            let wave = Round {
                config,
                session: &session,
                journal: &mut journal,
                actors: &mut actors,
                flights: &mut flights,
                rng: &mut rng,
                report: &mut report,
                time_left,
            }
            .run()
            .await;
            report.waves_completed += 1;
            let mut wait = config.cooldown;
            match wave {
                Ok(Wave::Reset) => {
                    report.status = "chain_reset".into();
                    report.write(&config.state)?;
                    report.heartbeat();
                    continue 'generation;
                }
                Ok(Wave::Drift) => {
                    report.status = "pin_drift".into();
                    wait = RETRY;
                }
                Ok(Wave::Ran { idle: true }) => {
                    report.status = "waiting_for_funds".into();
                    if config.stop_when_empty {
                        report.write(&config.state)?;
                        report.heartbeat();
                        return Ok(());
                    }
                    wait = RETRY;
                }
                Ok(Wave::Ran { idle: false }) => report.status = "running".into(),
                Err(error) => {
                    let text = format!("{error:#}");
                    journal.note("wave_error", "", "", &text)?;
                    report.recovered_wave_errors += 1;
                    report.last_error = Some(text);
                    wait = RETRY;
                }
            }
            if state_bytes(&config.state) > config.max_state_bytes {
                report.status = "state_full".into();
                report.write(&config.state)?;
                report.heartbeat();
                return Ok(());
            }
            report.write(&config.state)?;
            report.heartbeat();
            pause(&stop, wait).await;
        }
    }
    // Transactions still in flight stay in `in-flight.json` and are picked up
    // by the next run.
    report.status = if stop.load(Ordering::SeqCst) {
        "stopped".into()
    } else {
        "done".into()
    };
    report.write(&config.state)?;
    report.heartbeat();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations_parse_with_a_unit_or_as_forever() {
        assert_eq!(parse_duration("forever").unwrap(), None);
        assert_eq!(
            parse_duration("45s").unwrap(),
            Some(Duration::from_secs(45))
        );
        assert_eq!(
            parse_duration("90m").unwrap(),
            Some(Duration::from_secs(5400))
        );
        assert_eq!(
            parse_duration("24h").unwrap(),
            Some(Duration::from_secs(86_400))
        );
        assert_eq!(
            parse_duration("7d").unwrap(),
            Some(Duration::from_secs(604_800))
        );
        for bad in ["", "24", "h", "1.5h", "-1h", "24hours"] {
            assert!(parse_duration(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn finished_transactions_are_counted_once_under_their_flow() {
        let mut report = Report::default();
        let flow = Flow::OrchardToPqIronwood;
        report.record(flow, Verdict::Pass, false);
        report.record(flow, Verdict::Pass, true);
        report.record(flow, Verdict::Fail, true);
        report.record(flow, Verdict::Void, false);
        report.record(flow, Verdict::Pending, false);
        let counts = &report.flows[flow.name()];
        assert_eq!(
            (counts.passed, counts.failed, counts.void, counts.unresolved),
            (1, 2, 1, 1)
        );
        assert_eq!(report.findings, 2);
    }

    #[test]
    fn the_status_file_is_replaced_whole_and_reads_back() {
        let dir = tempfile::tempdir().unwrap();
        let mut report = Report {
            status: "running".into(),
            seed: 9,
            ..Default::default()
        };
        report.flow(Flow::SaplingToPqTransparent).sent = 3;
        report.write(dir.path()).unwrap();
        report.status = "done".into();
        report.write(dir.path()).unwrap();
        let read: Report =
            serde_json::from_slice(&std::fs::read(dir.path().join(STATUS_FILE)).unwrap()).unwrap();
        assert_eq!((read.status.as_str(), read.seed), ("done", 9));
        assert_eq!(read.flows["sapling_to_pq_transparent"].sent, 3);
        assert!(read.updated_at_ms > 0);
        assert!(!dir.path().join(format!("{STATUS_FILE}.tmp")).exists());
    }

    #[test]
    fn in_flight_transactions_survive_a_restart_and_state_size_counts_nested_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(IN_FLIGHT_FILE);
        assert!(load_flights(&path).unwrap().is_empty());
        let sent = Sent {
            trace_id: 1,
            wallet: "w".into(),
            flow: Flow::IronwoodToPqIronwood,
            txid: "00".repeat(32),
            raw_hex: "abcd".into(),
            expiry_height: None,
            fee: 1,
            notes_spent: 2,
            coins_spent: vec![],
            coins_made: vec![],
            notes_made: vec![4, 5],
            build_ms: 6,
            submitted_tip: 7,
        };
        let flights = vec![InFlight::resume(sent).unwrap()];
        save_flights(&path, &flights).unwrap();
        let loaded = load_flights(&path).unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].sent.notes_made, [4, 5]);

        let generation = dir.path().join("g1");
        std::fs::create_dir(&generation).unwrap();
        std::fs::write(generation.join("a"), [0; 10]).unwrap();
        let top = std::fs::metadata(&path).unwrap().len();
        assert_eq!(state_bytes(dir.path()), top + 10);
        assert_eq!(state_bytes(&dir.path().join("missing")), 0);
    }
}
