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
    flows::{Coin, Flow},
    forge::{self, Forged, Wrong},
    journal::{self, Journal},
    net::{self, Status as Feed},
    oracle::{Depth, Verdict},
    pir::{self, Check},
    planner::{self, Rng},
    probes::Probe,
    run::{self, InFlight, Options, Sent},
    seeds,
    session::Session,
    wallet::{Inventory, Wallet},
};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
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
/// How long one wallet may go on building in a wave before the wave moves
/// on, and so looks for what was sent.
const WAVE_BUDGET: Duration = Duration::from_secs(30);
const LOCK_FILE: &str = "run.lock";
/// Blocks past its expiry height after which an unsettled transaction is given up on.
const GIVE_UP_AFTER_EXPIRY: u32 = 20;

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
    /// Valid transactions one wallet may have waiting for a block at once.
    pub burst: usize,
    /// Out of 100 valid transactions, how many are preceded by a broken copy
    /// of themselves, and how many are sent a second time once buried. Both
    /// must be refused. The same share is preceded by a payment that is proven
    /// and signed but wrong, and by a check of the private recovery-path service;
    /// and the same share is paired with a second valid transaction that spends
    /// the same thing, sent at the same moment or once the first is buried.
    pub probe_percent: u64,
    /// The private recovery-path service.
    pub pir: String,
}

/// Parse a run length: `45s`, `90m`, `24h`, `7d`, or `forever`.
pub fn parse_duration(text: &str) -> Result<Option<Duration>> {
    if text == "forever" {
        return Ok(None);
    }
    let last = text.char_indices().last().map_or(0, |(index, _)| index);
    let (number, unit) = text.split_at(last);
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

/// Comparisons of the private recovery-path service with the wallet server.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PirReport {
    /// Times both sources were read at one block.
    pub checks: u64,
    /// Note paths compared in those checks.
    pub paths_compared: u64,
    /// Rows fetched from the service that fit the wallet server's tree.
    #[serde(default)]
    pub rows_fetched: u64,
    /// Times nothing could be compared: the service was down, ahead or
    /// elsewhere, or the wallet held no note in the service's tree.
    pub unavailable: u64,
    /// Times the two sources contradicted each other. Each is a finding.
    pub contradictions: u64,
    /// Why the last comparison could not be made.
    pub last_unavailable: Option<String>,
}

impl PirReport {
    /// Count one comparison. Returns whether it is a finding.
    pub fn record(&mut self, check: &Check) -> bool {
        match check {
            // A check that compared no path and fetched no row proved nothing.
            Check::Compared {
                height,
                behind,
                compared: 0,
                rows: 0,
                missing,
                ..
            } => {
                self.unavailable += 1;
                self.last_unavailable = Some(format!(
                    "Nothing to compare at block {height}, {behind} blocks under the tip ({missing} notes without a path from blocks)"
                ));
            }
            Check::Compared { compared, rows, .. } => {
                self.checks += 1;
                self.paths_compared += *compared as u64;
                self.rows_fetched += *rows as u64;
            }
            Check::Disagrees { .. } => self.checks += 1,
            Check::Unavailable { why } => {
                self.unavailable += 1;
                self.last_unavailable = Some(why.clone());
            }
        }
        if check.is_finding() {
            self.contradictions += 1;
        }
        check.is_finding()
    }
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
    /// Deliberately broken transactions, by what was broken. `passed` counts
    /// the ones refused as they must be; `failed` the ones the node took.
    #[serde(default)]
    pub probes: BTreeMap<String, Counts>,
    #[serde(default)]
    pub pir: PirReport,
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

    fn probe(&mut self, label: &str) -> &mut Counts {
        self.probes.entry(label.to_owned()).or_default()
    }

    /// Count one finished transaction: a valid one under its flow, a broken
    /// one under what was broken.
    pub fn record(&mut self, flow: Flow, probe: Option<&str>, verdict: Verdict, finding: bool) {
        let counts = match probe {
            Some(label) => self.probe(label),
            None => self.flow(flow),
        };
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
        let probes = |pick: fn(&Counts) -> u64| self.probes.values().map(pick).sum::<u64>();
        eprintln!(
            "[wave {}] {} tip={} in_flight={} sent={} passed={} failed={} build_failed={} probes={} refused={} accepted={} findings={}",
            self.waves_completed,
            self.status,
            self.tip_height,
            self.in_flight,
            total(|c| c.sent),
            total(|c| c.passed),
            total(|c| c.failed),
            total(|c| c.build_failed),
            probes(|c| c.sent),
            probes(|c| c.passed),
            probes(|c| c.failed),
            self.findings,
        );
    }
}

/// Replace `path` whole, so a reader never sees half a file.
pub fn write_whole(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut staged = path.as_os_str().to_owned();
    staged.push(".tmp");
    std::fs::write(&staged, bytes)
        .and_then(|()| std::fs::rename(&staged, path))
        .with_context(|| format!("Cannot save {}", path.display()))
}

/// One wallet and what the campaign remembers about it between waves.
struct Actor {
    wallet: Wallet,
    book: CoinBook,
    /// When each closed-pool flow last sent, in Unix milliseconds by flow
    /// name. Saved, so a restart does not hand out an extra send.
    last_closed: BTreeMap<String, u64>,
    last_closed_path: PathBuf,
    /// Flows left alone until a time, after a failed build.
    blocked: BTreeMap<Flow, Instant>,
    inventory: Option<Inventory>,
}

impl Actor {
    fn open(session: &Session, wallet: Wallet) -> Result<Self> {
        let book = CoinBook::open(&session.dir.join(format!("coins-{}.json", wallet.id)))?;
        let last_closed_path = session.dir.join(format!("last-closed-{}.json", wallet.id));
        let last_closed = match std::fs::read(&last_closed_path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .with_context(|| format!("Unreadable {}", last_closed_path.display()))?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("Cannot read {}", last_closed_path.display()));
            }
        };
        Ok(Self {
            wallet,
            book,
            last_closed,
            last_closed_path,
            blocked: BTreeMap::new(),
            inventory: None,
        })
    }

    fn notes_for(inventory: &Inventory, flow: Flow) -> usize {
        match flow {
            Flow::SaplingToPqTransparent => inventory.sapling.count,
            Flow::OrchardToPqIronwood => inventory.orchard.count,
            Flow::IronwoodToPqIronwood => inventory.ironwood_old_key.count,
            _ => 0,
        }
    }

    /// Remember that a closed-pool flow sent just now.
    fn sent_closed(&mut self, flow: Flow) -> Result<()> {
        self.last_closed
            .insert(flow.name().to_owned(), journal::now_ms());
        write_whole(
            &self.last_closed_path,
            &serde_json::to_vec(&self.last_closed)?,
        )
    }

    /// Give back the turn of a closed-pool flow whose transaction ran out of
    /// time unmined: its notes are unspent, so the next try need not wait a
    /// whole ration. It waits as long as after a failed build instead.
    fn unsent_closed(&mut self, flow: Flow) -> Result<()> {
        self.last_closed.remove(flow.name());
        write_whole(
            &self.last_closed_path,
            &serde_json::to_vec(&self.last_closed)?,
        )?;
        self.blocked.insert(flow, Instant::now() + BUILD_BACKOFF);
        Ok(())
    }

    /// Whether `flow` may be chosen now: not backing off after a failed
    /// build, and, for a closed pool, within its ration.
    fn allows(&self, inventory: &Inventory, flow: Flow, time_left: Duration) -> bool {
        if self
            .blocked
            .get(&flow)
            .is_some_and(|until| Instant::now() < *until)
        {
            return false;
        }
        !flow.spends_closed_pool()
            || planner::closed_pool_due(
                self.last_closed
                    .get(flow.name())
                    .map(|at| Duration::from_millis(journal::now_ms().saturating_sub(*at))),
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

/// Save the transactions being followed, and `staged`, those about to be sent.
fn save_flights(path: &Path, flights: &[InFlight], staged: &[&Sent]) -> Result<()> {
    let sent: Vec<&Sent> = flights
        .iter()
        .map(|flight| &flight.sent)
        .chain(staged.iter().copied())
        .collect();
    write_whole(path, &serde_json::to_vec(&sent)?)
}

/// Record a deliberately wrong transaction that could not be made or sent.
/// Nothing was tested, so this says nothing about the node.
/// The coins of `wallet` that no transaction still on its way spends. The
/// coin book learns of a spend only once it is mined.
fn free_coins(coins: &[Coin], flights: &[InFlight], wallet: &str) -> Vec<Coin> {
    let busy: BTreeSet<(&str, u32)> = flights
        .iter()
        .filter(|flight| flight.sent.wallet == wallet && !flight.is_probe() && !flight.is_mined())
        .flat_map(|flight| &flight.sent.coins_spent)
        .map(|coin| (coin.txid.as_str(), coin.index))
        .collect();
    coins
        .iter()
        .filter(|coin| !busy.contains(&(coin.txid.as_str(), coin.index)))
        .cloned()
        .collect()
}

fn probe_failed(
    journal: &Journal,
    report: &mut Report,
    wallet: &str,
    label: &str,
    error: &anyhow::Error,
) -> Result<()> {
    report.findings += 1;
    journal.note("probe_failed", wallet, label, &format!("{error:#}"))
}

/// Close every transaction being followed as cut short by a reset. Each one
/// leaves the list only after its record is written.
fn void_flights(
    flights: &mut Vec<InFlight>,
    journal: &Journal,
    report: &mut Report,
    tip: u32,
    depth: Depth,
    path: &Path,
) -> Result<()> {
    while let Some(flight) = flights.first_mut() {
        let tip = tip.max(flight.sent.submitted_tip);
        flight.tracked.reset(tip, depth, 0);
        let trace = flight.finish(journal, tip, depth, None)?;
        report.record(
            flight.sent.flow,
            flight.sent.probe.as_deref(),
            trace.verdict,
            trace.is_finding(),
        );
        flights.remove(0);
    }
    save_flights(path, flights, &[])
}

/// A reset while the tool was stopped leaves transactions recorded under the
/// old generation. Close them there, so none is left without a record.
fn void_old_generations(
    state: &Path,
    current: &str,
    depth: Depth,
    report: &mut Report,
) -> Result<()> {
    let Ok(entries) = std::fs::read_dir(state) else {
        return Ok(());
    };
    for entry in entries.flatten() {
        let dir = entry.path();
        if !dir.is_dir() || entry.file_name() == std::ffi::OsStr::new(current) {
            continue;
        }
        let path = dir.join(IN_FLIGHT_FILE);
        let mut flights = load_flights(&path)?;
        if !flights.is_empty() {
            void_flights(&mut flights, &Journal::open(&dir), report, 0, depth, &path)?;
        }
    }
    Ok(())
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
pub fn stop_flag() -> Arc<AtomicBool> {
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
    /// `idle` when no wallet holds anything it could send and nothing is in
    /// flight.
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
    stop: &'a AtomicBool,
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
                void_flights(
                    self.flights,
                    self.journal,
                    self.report,
                    tip,
                    depth,
                    &flights_path,
                )?;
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
        run::swap_lost_races(self.flights)?;
        // What was learned about each transaction must survive a restart.
        save_flights(&flights_path, self.flights, &[])?;

        let mut index = 0;
        while index < self.flights.len() {
            let flight = &self.flights[index];
            let verdict = flight.tracked.verdict(tip, depth);
            // A transaction settles by itself once its expiry height passes.
            // One that has not, well after that or with no expiry at all, is
            // given up on so its wallet can send again.
            let overdue = flight.age() > self.config.options.max_wait
                && flight
                    .sent
                    .expiry_height
                    .is_none_or(|expiry| tip > expiry.saturating_add(GIVE_UP_AFTER_EXPIRY));
            if verdict == Verdict::Pending && !overdue {
                index += 1;
                continue;
            }
            let actor = self
                .actors
                .iter_mut()
                .find(|actor| actor.wallet.id == flight.sent.wallet);
            let effect = match (verdict, actor) {
                (Verdict::Pass, Some(actor)) if !flight.is_probe() => {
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
            // It leaves the list only after its record is written.
            let trace = flight.finish(self.journal, tip, depth, effect)?;
            let flight = self.flights.remove(index);
            self.report.record(
                flight.sent.flow,
                flight.sent.probe.as_deref(),
                trace.verdict,
                trace.is_finding(),
            );
            if !flight.is_probe()
                && flight.sent.flow.spends_closed_pool()
                && flight.tracked.ran_out_of_time()
                && let Some(actor) = self
                    .actors
                    .iter_mut()
                    .find(|actor| actor.wallet.id == flight.sent.wallet)
            {
                actor.unsent_closed(flight.sent.flow)?;
            }
            // Now and then a buried transaction is sent a second time. The
            // node must refuse it, and the first copy must stay where it is.
            let replay = !flight.is_probe()
                && trace.verdict == Verdict::Pass
                && !trace.is_finding()
                && self.rng.draw() % 100 < self.config.probe_percent;
            if replay {
                let again = InFlight::submit_probe(
                    &mut client,
                    self.journal,
                    &flight.sent.wallet,
                    flight.sent.flow,
                    &flight.sent.txid,
                    run::REPLAY,
                    &hex::decode(&flight.sent.raw_hex)?,
                )
                .await?;
                self.report.probe(run::REPLAY).sent += 1;
                self.flights.push(again);
            }
            // A second transaction held back since the first was built spends
            // what the first, now buried, has spent. It must be refused too.
            if !flight.is_probe() && trace.verdict == Verdict::Pass && !trace.is_finding() {
                match flight.send_held_rival(&mut client, self.journal).await {
                    Ok(Some(late)) => {
                        self.report.probe(run::LATE).sent += 1;
                        self.flights.push(late);
                    }
                    Ok(None) => {}
                    Err(error) => probe_failed(
                        self.journal,
                        self.report,
                        &flight.sent.wallet,
                        run::LATE,
                        &error,
                    )?,
                }
            }
            save_flights(&flights_path, self.flights, &[])?;
        }

        if !self.report.pin_drift.is_empty() {
            return Ok(Wave::Drift);
        }

        let mut idle = true;
        for actor in self.actors.iter_mut() {
            let waiting = self
                .flights
                .iter()
                .filter(|flight| {
                    flight.sent.wallet == actor.wallet.id
                        && !flight.is_probe()
                        && !flight.is_mined()
                })
                .count();
            if waiting >= self.config.burst {
                idle = false;
                continue;
            }
            actor.wallet.sync(&mut client).await?;
            // Each wallet gets its own time to build in, so that one with
            // much to send cannot keep the others from sending.
            let burst_started = Instant::now();
            // One wallet sends as many as it has room for, each from notes and
            // coins that no transaction still on its way spends.
            for _ in waiting..self.config.burst {
                // A long burst must not keep the transactions already sent
                // from being looked for.
                if self.stop.load(Ordering::SeqCst) || burst_started.elapsed() > WAVE_BUDGET {
                    idle = false;
                    break;
                }
                let inventory = actor.wallet.inventory()?;
                let coins = free_coins(actor.book.coins(), self.flights, &actor.wallet.id);
                let plan = planner::choose(
                    &inventory,
                    &coins,
                    |flow| actor.allows(&inventory, flow, self.time_left),
                    self.config.max_pay,
                    self.rng,
                );
                // Notes held back by the ration, or by a back-off, are still funds.
                if !planner::possible(&inventory, &coins).is_empty() {
                    idle = false;
                }
                actor.inventory = Some(inventory);
                let Some(plan) = plan else {
                    break;
                };
                // Now and then, before a valid transaction, the private service is
                // compared with the wallet server. Neither this nor the next step
                // may stop the valid transaction.
                if self.rng.draw() % 100 < self.config.probe_percent {
                    let channel = self.session.channel.clone();
                    let check = pir::cross_check(&mut actor.wallet, channel, &self.config.pir)
                        .await
                        .unwrap_or_else(|error| Check::Unavailable {
                            why: format!("{error:#}"),
                        });
                    if self.report.pir.record(&check) {
                        self.journal.note(
                            "pir_contradiction",
                            &actor.wallet.id,
                            "ironwood",
                            &serde_json::to_string(&check)?,
                        )?;
                        self.report.findings += 1;
                    }
                }
                // And now and then a payment goes first that is proven and signed
                // but breaks one rule. It spends nothing the wallet has locked.
                if self.rng.draw() % 100 < self.config.probe_percent {
                    let wrong = Wrong::ALL[(self.rng.draw() % Wrong::ALL.len() as u64) as usize];
                    let channel = self.session.channel.clone();
                    let sent = match forge::forge(&mut actor.wallet, channel, wrong).await {
                        Ok(Forged::Built(bytes)) => InFlight::submit_probe(
                            &mut client,
                            self.journal,
                            &actor.wallet.id,
                            forge::FLOW,
                            "",
                            wrong.name(),
                            &bytes,
                        )
                        .await
                        .map(Some),
                        // The wallet has no notes for this one.
                        Ok(Forged::NotBuildable(_)) => Ok(None),
                        Err(error) => Err(error),
                    };
                    match sent {
                        Ok(Some(flight)) => {
                            self.report.probe(wrong.name()).sent += 1;
                            self.flights.push(flight);
                            save_flights(&flights_path, self.flights, &[])?;
                        }
                        Ok(None) => {}
                        Err(error) => probe_failed(
                            self.journal,
                            self.report,
                            &actor.wallet.id,
                            wrong.name(),
                            &error,
                        )?,
                    }
                }
                // Now and then the wallet is copied first, so the copy can build a
                // second valid transaction that spends the same thing.
                let twin = (self.rng.draw() % 100 < self.config.probe_percent).then(|| {
                    let path = self
                        .session
                        .dir
                        .join(format!("wallet-{}.twin.sqlite", actor.wallet.id));
                    actor.wallet.twin(&path)
                });
                let built =
                    run::build(self.session, &mut actor.wallet, &mut actor.book, &plan).await;
                let rival = match (&built, twin) {
                    (Ok(first), Some(Ok(mut twin))) => {
                        run::rival(self.session, &mut twin.0, &mut actor.book, &plan, first).await
                    }
                    (Ok(_), Some(Err(error))) => Err(error),
                    _ => Ok(None),
                };
                let rival = match rival {
                    Ok(rival) => rival,
                    Err(error) => {
                        probe_failed(
                            self.journal,
                            self.report,
                            &actor.wallet.id,
                            run::RACE,
                            &error,
                        )?;
                        None
                    }
                };
                // Now and then a broken copy goes first. It must be refused, and
                // must not stop the valid transaction that follows it.
                if let Ok(built) = &built
                    && self.rng.draw() % 100 < self.config.probe_percent
                {
                    let probe = Probe::ALL[(self.rng.draw() % Probe::ALL.len() as u64) as usize];
                    // A broken copy that cannot be made or sent must not cost the
                    // valid transaction, which is already built.
                    let sent = match probe.apply(&built.bytes, self.rng) {
                        Ok(Some(broken)) => InFlight::submit_probe(
                            &mut client,
                            self.journal,
                            &actor.wallet.id,
                            built.flow,
                            &built.txid.to_string(),
                            probe.name(),
                            &broken,
                        )
                        .await
                        .map(Some),
                        Ok(None) => Ok(None),
                        Err(error) => Err(error),
                    };
                    match sent {
                        Ok(Some(flight)) => {
                            self.report.probe(probe.name()).sent += 1;
                            self.flights.push(flight);
                            save_flights(&flights_path, self.flights, &[])?;
                        }
                        Ok(None) => {}
                        Err(error) => probe_failed(
                            self.journal,
                            self.report,
                            &actor.wallet.id,
                            probe.name(),
                            &error,
                        )?,
                    }
                }
                let was_built = built.is_ok();
                let staged = match built {
                    Ok(built) => {
                        InFlight::stage(&mut client, self.journal, &actor.wallet.id, &built).await
                    }
                    Err(error) => Err(error),
                };
                match staged {
                    Ok(mut sent) => {
                        // The second transaction either goes out at the same moment
                        // as the first, or is held until the first is buried.
                        let mut racer = None;
                        if let Some(rival) = rival {
                            if self.rng.draw().is_multiple_of(2) {
                                // One that has already expired is left out.
                                racer = InFlight::stage(
                                    &mut client,
                                    self.journal,
                                    &actor.wallet.id,
                                    &rival,
                                )
                                .await
                                .ok()
                                .map(|mut second| {
                                    sent.pair_with(&mut second);
                                    second
                                });
                            } else {
                                sent.held_rival = Some(hex::encode(&rival.bytes));
                            }
                        }
                        // Saved before it is sent, so a crash in between cannot
                        // lose it: the next run finds the record and sends it.
                        let staged: Vec<&Sent> = std::iter::once(&sent).chain(&racer).collect();
                        save_flights(&flights_path, self.flights, &staged)?;
                        // Counted against the ration first: a crash may cost a
                        // send, never grant one from a pool that cannot be refilled.
                        if plan.flow.spends_closed_pool() {
                            actor.sent_closed(plan.flow)?;
                        }
                        match racer {
                            Some(second) => {
                                let mut other = self.session.client();
                                let (first, second) = InFlight::race(
                                    (&mut client, &mut other),
                                    self.journal,
                                    sent,
                                    second,
                                )
                                .await?;
                                self.report.probe(run::RACE).sent += 1;
                                // The one followed as valid goes first: after a
                                // restart it is also the first to be sent again.
                                let (valid, loser) = if first.is_probe() {
                                    (second, first)
                                } else {
                                    (first, second)
                                };
                                self.flights.extend([valid, loser]);
                            }
                            None => {
                                let flight =
                                    InFlight::send(&mut client, self.journal, sent).await?;
                                self.flights.push(flight);
                            }
                        }
                        save_flights(&flights_path, self.flights, &[])?;
                        self.report.flow(plan.flow).sent += 1;
                    }
                    // Not built, or built too late to be sent.
                    Err(error) => {
                        let text = format!("{error:#}");
                        let kind = if was_built {
                            "send_failed"
                        } else {
                            "build_failed"
                        };
                        self.journal
                            .note(kind, &actor.wallet.id, plan.flow.name(), &text)?;
                        self.report.flow(plan.flow).build_failed += 1;
                        self.report.findings += 1;
                        self.report.last_error = Some(text);
                        actor
                            .blocked
                            .insert(plan.flow, Instant::now() + BUILD_BACKOFF);
                        // An outage would fail every other kind the same way.
                        break;
                    }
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

/// A file under the state directory that cannot be used. Unlike a devnet
/// outage, waiting does not help.
#[derive(Debug)]
struct LocalFault(String);

impl std::fmt::Display for LocalFault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Damaged state: {}", self.0)
    }
}

impl std::error::Error for LocalFault {}

fn local<T>(result: Result<T>) -> Result<T> {
    result.map_err(|error| LocalFault(format!("{error:#}")).into())
}

/// Everything one generation of the devnet needs before its first wave.
async fn setup(
    config: &Config,
    report: &mut Report,
) -> Result<(Session, Journal, Vec<Actor>, Vec<InFlight>)> {
    let session = Session::start(
        &config.status_url,
        &config.ztreamer,
        &config.state,
        config.birthday,
        true,
    )
    .await?;
    local(void_old_generations(
        &config.state,
        &session.generation,
        config.options.depth,
        report,
    ))?;
    let journal = Journal::open(&session.dir);
    let mut actors = vec![];
    for wallet in session
        .wallets(seeds::load(&config.wallets, &config.wallet_ids)?)
        .await?
    {
        actors.push(local(Actor::open(&session, wallet))?);
    }
    let flights = local(load_flights(&session.dir.join(IN_FLIGHT_FILE)))?;
    Ok((session, journal, actors, flights))
}

/// Take `file` for this process alone, until the process ends. `dir` is the
/// directory it guards, for the message.
pub fn lock(file: &std::fs::File, dir: &Path) -> Result<()> {
    match file.try_lock() {
        Ok(()) => Ok(()),
        Err(std::fs::TryLockError::WouldBlock) => {
            anyhow::bail!("Another run is using {}", dir.display())
        }
        Err(std::fs::TryLockError::Error(error)) => {
            Err(error).with_context(|| format!("Cannot lock {}", dir.display()))
        }
    }
}

/// Run the campaign until its duration ends, it is stopped, or it has nothing
/// left to do and was told to stop when empty.
pub async fn fuzz(config: &Config) -> Result<()> {
    std::fs::create_dir_all(&config.state)
        .with_context(|| format!("Cannot create {}", config.state.display()))?;
    // A wallets file that cannot be used is a mistake to report at once, not
    // an outage to wait out.
    drop(seeds::load(&config.wallets, &config.wallet_ids)?);
    // Two runs on one state directory would spend each wallet's notes and
    // coins twice and overwrite each other's files.
    let held = std::fs::File::create(config.state.join(LOCK_FILE))
        .with_context(|| format!("Cannot write in {}", config.state.display()))?;
    lock(&held, &config.state)?;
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
        // Anything that fails here is retried: the devnet may be down, in the
        // middle of a reset, or not yet at NU9.
        let (session, mut journal, mut actors, mut flights) = match setup(config, &mut report).await
        {
            Ok(parts) => parts,
            // A damaged file under the state directory will not mend itself.
            Err(error) if error.is::<LocalFault>() => {
                report.status = "state_damaged".into();
                report.last_error = Some(format!("{error:#}"));
                report.write(&config.state)?;
                report.heartbeat();
                return Err(error);
            }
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
                stop: &stop,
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
    fn a_contradiction_from_the_private_service_is_counted_as_a_finding() {
        let mut report = PirReport::default();
        let compared = |compared, differing| Check::Compared {
            height: 9,
            behind: 0,
            full_groups: 3,
            rows: compared / 2,
            compared,
            missing: 0,
            differing,
        };
        assert!(!report.record(&compared(2, vec![])));
        // A check that had nothing to compare is not counted as one.
        assert!(!report.record(&compared(0, vec![])));
        assert!(!report.record(&Check::Unavailable {
            why: "HTTP 503".into()
        }));
        assert!(report.record(&compared(2, vec![5])));
        assert_eq!(
            report,
            PirReport {
                checks: 2,
                paths_compared: 4,
                rows_fetched: 2,
                unavailable: 2,
                contradictions: 1,
                last_unavailable: Some("HTTP 503".into()),
            }
        );
    }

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
        for bad in ["", "24", "h", "1.5h", "-1h", "24hours", "24é"] {
            assert!(parse_duration(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn finished_transactions_are_counted_once_under_their_flow() {
        let mut report = Report::default();
        let flow = Flow::OrchardToPqIronwood;
        report.record(flow, None, Verdict::Pass, false);
        report.record(flow, None, Verdict::Pass, true);
        report.record(flow, None, Verdict::Fail, true);
        report.record(flow, None, Verdict::Void, false);
        report.record(flow, None, Verdict::Pending, false);
        // A broken transaction is counted under what was broken, not its flow.
        report.record(flow, Some("expiry_moved"), Verdict::Pass, false);
        report.record(flow, Some("expiry_moved"), Verdict::Fail, true);
        let probe = &report.probes["expiry_moved"];
        assert_eq!((probe.passed, probe.failed), (1, 1));
        let counts = &report.flows[flow.name()];
        assert_eq!(
            (counts.passed, counts.failed, counts.void, counts.unresolved),
            (1, 2, 1, 1)
        );
        assert_eq!(report.findings, 3);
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
            probe: None,
            answer_only: false,
            acknowledged: false,
            rejection: None,
            held_rival: None,
            raced_with: None,
            coins_settled: false,
        };
        let flights = vec![InFlight::resume(sent).unwrap()];
        save_flights(&path, &flights, &[]).unwrap();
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

    fn flight(trace_id: u64) -> InFlight {
        InFlight::resume(Sent {
            trace_id,
            wallet: "w".into(),
            flow: Flow::IronwoodToPqIronwood,
            txid: "00".repeat(32),
            raw_hex: "abcd".into(),
            expiry_height: Some(120),
            fee: 1,
            notes_spent: 2,
            coins_spent: vec![],
            coins_made: vec![],
            notes_made: vec![],
            build_ms: 0,
            submitted_tip: 100,
            probe: None,
            answer_only: false,
            acknowledged: false,
            rejection: None,
            held_rival: None,
            raced_with: None,
            coins_settled: false,
        })
        .unwrap()
    }

    #[test]
    fn a_coin_that_a_transaction_on_its_way_spends_is_not_offered_again() {
        let coin = |index| Coin {
            txid: "11".repeat(32),
            index,
            zatoshis: 500_000,
            key_index: index,
        };
        let spending = |wallet: &str, probe: Option<&str>| {
            let mut sent = flight(1).sent;
            sent.wallet = wallet.into();
            sent.probe = probe.map(str::to_owned);
            sent.coins_spent = vec![coin(0)];
            InFlight::resume(sent).unwrap()
        };
        let all = [coin(0), coin(1)];
        let free = |flights: &[InFlight]| -> Vec<u32> {
            free_coins(&all, flights, "w")
                .iter()
                .map(|coin| coin.index)
                .collect()
        };
        assert_eq!(free(&[]), [0, 1]);
        assert_eq!(free(&[spending("w", None)]), [1]);
        // Another wallet's transaction, and one the node must refuse, hold nothing.
        assert_eq!(free(&[spending("other", None)]), [0, 1]);
        assert_eq!(free(&[spending("w", Some(run::RACE))]), [0, 1]);
    }

    fn traces(dir: &Path) -> Vec<serde_json::Value> {
        std::fs::read_to_string(dir.join(journal::TRACES))
            .unwrap_or_default()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    #[test]
    fn a_transaction_staged_before_a_crash_is_found_and_sent_by_the_next_run() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(IN_FLIGHT_FILE);
        let followed = vec![flight(1)];
        let staged = flight(2).sent;
        save_flights(&path, &followed, &[&staged]).unwrap();
        let loaded = load_flights(&path).unwrap();
        let ids: Vec<u64> = loaded.iter().map(|flight| flight.sent.trace_id).collect();
        assert_eq!(ids, [1, 2]);
        // Its answer is unknown, so it is sent again if it is nowhere.
        assert!(loaded[1].tracked.needs_resend(100));
    }

    #[test]
    fn a_reset_closes_every_followed_transaction_with_a_record_here_and_in_old_generations() {
        let state = tempfile::tempdir().unwrap();
        let old = state.path().join("old");
        let current = state.path().join("current");
        for dir in [&old, &current] {
            std::fs::create_dir(dir).unwrap();
            save_flights(&dir.join(IN_FLIGHT_FILE), &[flight(1), flight(2)], &[]).unwrap();
        }
        let mut report = Report::default();

        // A reset noticed while stopped: only the old generation is closed.
        void_old_generations(state.path(), "current", Depth(3), &mut report).unwrap();
        assert!(load_flights(&old.join(IN_FLIGHT_FILE)).unwrap().is_empty());
        assert_eq!(
            load_flights(&current.join(IN_FLIGHT_FILE)).unwrap().len(),
            2
        );
        let written = traces(&old);
        assert_eq!(written.len(), 2);
        assert_eq!(written[0]["verdict"], "void");
        assert_eq!(written[0]["final_state"], "chain_reset");
        assert!(traces(&current).is_empty());
        assert_eq!(report.flows["ironwood_to_pq_ironwood"].void, 2);
        assert_eq!(report.findings, 0);

        // A reset noticed while running: the list empties as records are written.
        let path = current.join(IN_FLIGHT_FILE);
        let mut flights = load_flights(&path).unwrap();
        void_flights(
            &mut flights,
            &Journal::open(&current),
            &mut report,
            130,
            Depth(3),
            &path,
        )
        .unwrap();
        assert!(flights.is_empty() && load_flights(&path).unwrap().is_empty());
        assert_eq!(traces(&current).len(), 2);
        assert_eq!(report.flows["ironwood_to_pq_ironwood"].void, 4);
    }
}
