//! One transaction from start to verdict: build it, send it, follow it until
//! it is buried or refused, then check that the wallets see what it promised.
//!
//! The steps are separate so a campaign can keep several transactions in
//! flight: [`build`], [`InFlight::submit`], [`InFlight::poll`] and
//! [`InFlight::finish`]. [`run_once`] strings them together for one transaction.
use crate::{
    coins::CoinBook,
    flows::{self, Built, Coin, Flow},
    journal::{Journal, Latencies, Trace},
    net::{self, Client},
    oracle::{Depth, Expectation, State, Tracked, Verdict},
    session::Session,
    wallet::Wallet,
};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};
use zcash_protocol::TxId;

#[derive(Clone, Copy, Debug)]
pub struct Options {
    /// Blocks a mined transaction must be buried under.
    pub depth: Depth,
    /// How long to follow one transaction before giving up on a verdict.
    pub max_wait: Duration,
    /// Pause between lookups.
    pub poll: Duration,
    /// Zatoshis an unshield pays to the transparent coin.
    pub pay: u64,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            depth: Depth(3),
            max_wait: Duration::from_secs(900),
            poll: Duration::from_secs(5),
            pay: 100_000,
        }
    }
}

fn pools(flow: Flow) -> Vec<&'static str> {
    match flow {
        Flow::SaplingToPqTransparent => vec!["sapling", "pq_transparent"],
        Flow::OrchardToPqIronwood => vec!["orchard", "ironwood"],
        Flow::IronwoodToPqIronwood => vec!["ironwood"],
        Flow::PqTransparentToPqIronwood | Flow::PqIronwoodToPqTransparent => {
            vec!["pq_transparent", "ironwood"]
        }
    }
}

/// What to build: the flow, the coins a shield spends, and the amount an
/// unshield pays.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    pub flow: Flow,
    pub spend: Vec<Coin>,
    pub pay: u64,
}

impl Plan {
    /// The plan `run-once` uses: shield the largest coin, or unshield `pay`.
    pub fn simple(flow: Flow, book: &CoinBook, pay: u64) -> Result<Self> {
        let spend = if flow == Flow::PqTransparentToPqIronwood {
            vec![
                book.coins()
                    .iter()
                    .max_by_key(|coin| coin.zatoshis)
                    .cloned()
                    .context("This wallet has no post-quantum transparent coin to shield")?,
            ]
        } else {
            vec![]
        };
        let pay = if flow == Flow::PqIronwoodToPqTransparent {
            pay
        } else {
            0
        };
        Ok(Self { flow, spend, pay })
    }
}

/// Build one valid transaction from what `wallet` holds, paying the wallet's
/// own post-quantum address and coin keys.
pub async fn build(
    session: &Session,
    wallet: &mut Wallet,
    book: &mut CoinBook,
    plan: &Plan,
) -> Result<Built> {
    wallet.sync(&mut session.client()).await?;
    let to = flows::receiver(&wallet.keys()?, 0)?;
    let channel = session.channel.clone();
    if plan.flow.spends_closed_pool() {
        // Fetched before the wallet settles on the block the transaction is
        // built on, so that the fetch cannot outlast the transaction.
        flows::fetch_closed_pool(plan.flow, wallet, channel.clone()).await?;
        wallet.sync(&mut session.client()).await?;
    }
    match plan.flow {
        Flow::SaplingToPqTransparent => {
            let key = book.reserve_key()?;
            flows::leave_closed_pool(plan.flow, wallet, channel, key).await
        }
        Flow::OrchardToPqIronwood | Flow::IronwoodToPqIronwood => {
            flows::leave_closed_pool(plan.flow, wallet, channel, 0).await
        }
        Flow::PqTransparentToPqIronwood => {
            flows::pay(plan.flow, wallet, channel, to, &plan.spend, 0, 0).await
        }
        Flow::PqIronwoodToPqTransparent => {
            let key = book.reserve_key()?;
            flows::pay(plan.flow, wallet, channel, to, &[], plan.pay, key).await
        }
    }
}

/// What must be remembered about a sent transaction to judge it later, even
/// after a restart.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Sent {
    pub trace_id: u64,
    pub wallet: String,
    pub flow: Flow,
    /// Display order.
    pub txid: String,
    pub raw_hex: String,
    pub expiry_height: Option<u32>,
    pub fee: u64,
    pub notes_spent: usize,
    pub coins_spent: Vec<Coin>,
    pub coins_made: Vec<Coin>,
    pub notes_made: Vec<u64>,
    pub build_ms: u64,
    pub submitted_tip: u32,
    /// For a deliberately broken transaction: the name of what was broken.
    #[serde(default)]
    pub probe: Option<String>,
    /// Whether only the node's answer to the submission judges it.
    #[serde(default)]
    pub answer_only: bool,
    /// Whether the node is known to have received it.
    #[serde(default)]
    pub acknowledged: bool,
    /// The node's refusal, when it gave one.
    #[serde(default)]
    pub rejection: Option<(i32, String)>,
    /// The bytes of a second valid transaction that spends what this one
    /// spends, held back until this one is buried. The node must then refuse it.
    #[serde(default)]
    pub held_rival: Option<String>,
    /// The ID of the transaction this one was sent at the same moment as,
    /// which spends the same thing.
    #[serde(default)]
    pub raced_with: Option<String>,
    /// Whether the coin book already reflects this transaction. Saved, so a
    /// restart does not hand back a coin that a later transaction has spent.
    #[serde(default)]
    pub coins_settled: bool,
}

impl Sent {
    /// Mark two staged transactions as a pair to be sent at the same moment:
    /// `self` is followed as the valid one and `second` as the one to refuse,
    /// until the node shows it took the second instead.
    pub fn pair_with(&mut self, second: &mut Sent) {
        self.raced_with = Some(second.txid.clone());
        second.raced_with = Some(self.txid.clone());
        second.probe = Some(RACE.to_owned());
    }
}

/// Where the node turns out to have taken the transaction that was followed
/// as the loser of a race, and does not hold the one followed as valid, the two
/// change roles. This happens when the node's answer to a submission was lost,
/// so the roles had to be guessed, or when the node dropped the first and then
/// took the second. With both held nothing changes: that is a finding.
pub fn swap_lost_races(flights: &mut [InFlight]) -> Result<()> {
    for loser in 0..flights.len() {
        let flight = &flights[loser];
        if flight.sent.probe.as_deref() != Some(RACE)
            || flight.tracked.state != State::UnexpectedAccept
        {
            continue;
        }
        let Some(valid) = flights.iter().position(|other| {
            Some(&other.sent.txid) == flight.sent.raced_with.as_ref() && !other.is_probe()
        }) else {
            continue;
        };
        if flights[valid].held() {
            continue;
        }
        let mut winner = flights[loser].sent.clone();
        winner.probe = None;
        winner.acknowledged = true;
        winner.rejection = None;
        // What the node answered about it goes with it into its new role.
        flights[valid].remember();
        let mut refused = flights[valid].sent.clone();
        refused.probe = Some(RACE.to_owned());
        // Dropped without a refusal: it is offered again and must be refused.
        refused.acknowledged = false;
        flights[loser] = InFlight::resume(winner)?;
        flights[valid] = InFlight::resume(refused)?;
    }
    Ok(())
}

/// The name of the probe that sends an already mined transaction again.
pub const REPLAY: &str = "replay_mined";
/// The name given to the loser of two valid transactions that spend the same
/// thing and are sent at the same moment.
pub const RACE: &str = "double_spend_race";
/// The name of the probe that spends, in a second valid transaction, what a
/// buried transaction already spent.
pub const LATE: &str = "double_spend_late";

/// Words the node's refusal must contain for a transaction that was made to
/// break one particular rule. A refusal without any of them means the node
/// turned it away for something else, so the rule itself went untested.
/// Empty for transactions whose bytes were damaged, which can fail anywhere.
fn expected_refusal(label: &str) -> &'static [&'static str] {
    match label {
        "counterfeit_note" => &["anchor"],
        "fee_below_minimum" => &["unpaid actions", "fee"],
        "already_expired" => &["expiry", "expired"],
        // A spend of a transparent coin that is already spent is not turned
        // away at once: the node waits for the coin, and a second sending is
        // told the first is still queued.
        RACE | LATE => &[
            "spent",
            "double-spend",
            "duplicate",
            "could not find",
            "queued for download",
        ],
        _ => &[],
    }
}

/// The node's answer to a submission, or `None` when it never answered.
type Answer = Option<std::result::Result<(), (i32, String)>>;

/// Whether, of two transactions sent at the same moment, the node took the
/// second and not the first.
fn second_won(first: &Answer, second: &Answer) -> bool {
    matches!(second, Some(Ok(()))) && !matches!(first, Some(Ok(())))
}

/// Build a second valid transaction from the same plan in `twin`, a copy of
/// the wallet taken before `first` was built. `None` when the two turn out to
/// spend different things, so both could be mined and nothing would be tested.
pub async fn rival(
    session: &Session,
    twin: &mut Wallet,
    book: &mut CoinBook,
    plan: &Plan,
    first: &Built,
) -> Result<Option<Built>> {
    let second = build(session, twin, book, plan).await?;
    let spent = flows::spends(&flows::decode(&first.bytes)?);
    let shared = flows::spends(&flows::decode(&second.bytes)?)
        .intersection(&spent)
        .count();
    // Everything the second really spends, the first must spend too. The
    // copy may have seen a newer block and chosen another note; were that one
    // mined, the wallet would go on offering a note that is gone.
    let real = second.notes_spent + second.coins_spent.len();
    Ok((shared > 0 && shared >= real && second.txid != first.txid).then_some(second))
}

/// A transaction that has been sent and is being followed.
pub struct InFlight {
    pub sent: Sent,
    pub tracked: Tracked,
    pub latencies: Latencies,
    started: Instant,
}

impl InFlight {
    fn new(sent: Sent) -> Result<Self> {
        let (label, expectation) = match &sent.probe {
            Some(probe) => (probe.as_str(), Expectation::Reject),
            None => (sent.flow.name(), Expectation::AcceptAndConfirm),
        };
        let mut tracked = Tracked::new(
            sent.trace_id,
            label,
            expectation,
            sent.txid.clone(),
            &hex::decode(&sent.raw_hex).context("Invalid stored transaction bytes")?,
            sent.expiry_height,
        );
        if sent.answer_only {
            tracked = tracked.answer_only();
        }
        Ok(Self {
            latencies: Latencies {
                sign_and_prove_ms: sent.build_ms,
                ..Default::default()
            },
            tracked,
            sent,
            started: Instant::now(),
        })
    }

    /// Send a built transaction and record the node's answer.
    pub async fn submit(
        client: &mut Client,
        journal: &mut Journal,
        wallet: &str,
        built: &Built,
    ) -> Result<Self> {
        let sent = Self::stage(client, journal, wallet, built).await?;
        Self::send(client, journal, sent).await
    }

    /// The record of a built transaction that is about to be sent. Saving it
    /// before [`InFlight::send`] means a crash in between cannot lose the
    /// transaction: the next run finds the record and sends it.
    pub async fn stage(
        client: &mut Client,
        journal: &mut Journal,
        wallet: &str,
        built: &Built,
    ) -> Result<Sent> {
        let expiry = u32::from(flows::decode(&built.bytes)?.expiry_height());
        let tip = u32::try_from(net::tip(client).await?.1.height)?;
        anyhow::ensure!(
            expiry == 0 || tip < expiry,
            "Building took {} ms and the transaction expired at block {expiry} before it could be sent (tip {tip})",
            built.build_ms
        );
        Ok(Sent {
            trace_id: journal.next_id(),
            wallet: wallet.to_owned(),
            flow: built.flow,
            txid: built.txid.to_string(),
            raw_hex: hex::encode(&built.bytes),
            expiry_height: (expiry != 0).then_some(expiry),
            fee: built.fee,
            notes_spent: built.notes_spent,
            coins_spent: built.coins_spent.clone(),
            coins_made: built.coins_made.clone(),
            notes_made: built.notes_made.clone(),
            build_ms: built.build_ms,
            submitted_tip: tip,
            probe: None,
            answer_only: false,
            acknowledged: false,
            rejection: None,
            held_rival: None,
            raced_with: None,
            coins_settled: false,
        })
    }

    /// Send a deliberately broken transaction, which the node must refuse.
    /// `origin_txid` is the ID of the valid transaction it was made from, and
    /// `label` names what was broken.
    ///
    /// A broken transaction with an ID of its own is looked up afterwards like
    /// any other, and must stay away. One that shares the valid transaction's
    /// ID, or has no readable ID, is judged by the node's answer alone.
    pub async fn submit_probe(
        client: &mut Client,
        journal: &mut Journal,
        wallet: &str,
        flow: Flow,
        origin_txid: &str,
        label: &str,
        bytes: &[u8],
    ) -> Result<Self> {
        let decoded = flows::decode(bytes).ok();
        let own_txid = decoded
            .as_ref()
            .map(|tx| tx.txid().to_string())
            .filter(|txid| txid != origin_txid);
        let expiry = decoded.map_or(0, |tx| u32::from(tx.expiry_height()));
        let sent = Sent {
            trace_id: journal.next_id(),
            wallet: wallet.to_owned(),
            flow,
            answer_only: own_txid.is_none(),
            txid: own_txid.unwrap_or_else(|| origin_txid.to_owned()),
            raw_hex: hex::encode(bytes),
            expiry_height: (expiry != 0).then_some(expiry),
            fee: 0,
            notes_spent: 0,
            coins_spent: vec![],
            coins_made: vec![],
            notes_made: vec![],
            build_ms: 0,
            submitted_tip: u32::try_from(net::tip(client).await?.1.height)?,
            probe: Some(label.to_owned()),
            acknowledged: false,
            rejection: None,
            held_rival: None,
            raced_with: None,
            coins_settled: false,
        };
        Self::send(client, journal, sent).await
    }

    /// Whether the node holds this transaction as far as is known: it is in
    /// the mempool or a block, or the node said yes and it has not been
    /// looked for since. One that was dropped or refused is not held.
    fn held(&self) -> bool {
        match self.tracked.state {
            State::MempoolAccepted | State::Committed | State::DeeplyConfirmed => true,
            State::Submitted => self.tracked.acknowledged() && self.tracked.rejection.is_none(),
            _ => false,
        }
    }

    /// Send the held second transaction, now that this one is buried. `None`
    /// when there is none, or when it has expired: an expired transaction is
    /// refused for its age, which says nothing about what it spends.
    pub async fn send_held_rival(
        &self,
        client: &mut Client,
        journal: &mut Journal,
    ) -> Result<Option<Self>> {
        let Some(held) = &self.sent.held_rival else {
            return Ok(None);
        };
        let bytes = hex::decode(held).context("Invalid stored transaction bytes")?;
        let expiry = u32::from(flows::decode(&bytes)?.expiry_height());
        // The tip as it is now, with room for a block or two to arrive.
        let tip = u32::try_from(net::tip(client).await?.1.height)?;
        if expiry != 0 && tip + 2 >= expiry {
            return Ok(None);
        }
        Self::submit_probe(
            client,
            journal,
            &self.sent.wallet,
            self.sent.flow,
            &self.sent.txid,
            LATE,
            &bytes,
        )
        .await
        .map(Some)
    }

    /// Send two valid transactions that spend the same thing at the same
    /// moment, over two connections. The node may take either and never both.
    /// The one it takes is followed as the valid transaction and the other as
    /// one it must refuse; when the answers do not say which, `first` is the
    /// valid one until [`swap_lost_races`] learns otherwise. The two must
    /// already be [paired](Sent::pair_with), so a crash before the answers
    /// leaves the same roles.
    pub async fn race(
        clients: (&mut Client, &mut Client),
        journal: &mut Journal,
        mut first: Sent,
        mut second: Sent,
    ) -> Result<(Self, Self)> {
        let asked = Instant::now();
        let (a, b) = tokio::join!(
            net::submit(clients.0, hex::decode(&first.raw_hex)?),
            net::submit(clients.1, hex::decode(&second.raw_hex)?),
        );
        let (a, b) = (a.ok(), b.ok());
        let ms = asked.elapsed().as_millis() as u64;
        if second_won(&a, &b) {
            first.probe = Some(RACE.to_owned());
            second.probe = None;
        }
        Ok((
            Self::answered(journal, first, a, ms)?,
            Self::answered(journal, second, b, ms)?,
        ))
    }

    /// Send a staged transaction and record the node's answer.
    pub async fn send(client: &mut Client, journal: &mut Journal, sent: Sent) -> Result<Self> {
        let bytes = hex::decode(&sent.raw_hex)?;
        let asked = Instant::now();
        // An error here means the node never answered. A transaction that can
        // be looked up is settled by the chain; one that cannot is asked about
        // twice more.
        let mut answer = net::submit(client, bytes.clone()).await.ok();
        for _ in 0..2 {
            if answer.is_some() || !sent.answer_only {
                break;
            }
            answer = net::submit(client, bytes.clone()).await.ok();
        }
        Self::answered(journal, sent, answer, asked.elapsed().as_millis() as u64)
    }

    /// Start following a transaction from the node's answer to its
    /// submission. `None` means the node never answered.
    fn answered(journal: &mut Journal, sent: Sent, answer: Answer, submit_ms: u64) -> Result<Self> {
        let mut flight = Self::new(sent)?;
        // Times are counted from the moment it was sent.
        flight.started -= Duration::from_millis(submit_ms);
        flight.latencies.submit_rpc_ms = Some(submit_ms);
        let at_ms = flight.started.elapsed().as_millis() as u64;
        let tip = flight.sent.submitted_tip;
        if answer.is_none() && flight.sent.answer_only {
            flight.tracked.unanswered(tip, at_ms);
        } else {
            flight.tracked.submitted(answer, tip, at_ms);
        }
        flight.remember();
        // The transaction is on its way: a record that cannot be written must
        // not make the caller lose track of it.
        if let Err(error) = journal.lifecycle(&flight.tracked, 0) {
            eprintln!("cannot record a state change: {error:#}");
        }
        Ok(flight)
    }

    /// Copy what must survive a restart into the saved record. Returns
    /// whether anything changed.
    pub fn remember(&mut self) -> bool {
        let changed = self.sent.acknowledged != self.tracked.acknowledged()
            || self.sent.rejection != self.tracked.rejection;
        self.sent.acknowledged = self.tracked.acknowledged();
        self.sent.rejection = self.tracked.rejection.clone();
        changed
    }

    /// Pick up a transaction sent before a restart. Its submission answer is
    /// unknown, so the chain alone decides; a broken transaction that only the
    /// answer could judge is left unjudged.
    pub fn resume(sent: Sent) -> Result<Self> {
        let mut flight = Self::new(sent)?;
        let tip = flight.sent.submitted_tip;
        // The node's answer, where one was saved, counts as it did then: a
        // broken transaction the node took stays a finding across a restart.
        if let Some(rejection) = flight.sent.rejection.clone() {
            if flight.sent.acknowledged && !flight.is_probe() {
                // A valid transaction is known to be held and also carries a
                // refusal only when a second sending was refused. That
                // refusal is kept for the record and decides nothing.
                flight.tracked.submitted(None, tip, 0);
                flight.tracked.resent(Err(rejection), tip, 0);
            } else {
                flight.tracked.submitted(Some(Err(rejection)), tip, 0);
            }
        } else if flight.sent.acknowledged {
            flight.tracked.submitted(Some(Ok(())), tip, 0);
        } else if flight.sent.answer_only {
            flight.tracked.unanswered(tip, 0);
        } else {
            flight.tracked.submitted(None, tip, 0);
        }
        Ok(flight)
    }

    /// Whether this is a deliberately broken transaction.
    pub fn is_probe(&self) -> bool {
        self.sent.probe.is_some()
    }

    /// Time since it was sent, or since this run picked it up.
    pub fn age(&self) -> Duration {
        self.started.elapsed()
    }

    pub fn txid(&self) -> Result<TxId> {
        Ok(TxId::from_bytes(flows::txid_bytes(&self.sent.txid)?))
    }

    /// Ask the wallet server where the transaction is and apply the answer.
    /// A failed lookup changes nothing. A transaction the node never answered
    /// about, and that is nowhere to be found, is sent again.
    pub async fn poll(
        &mut self,
        client: &mut Client,
        tip: u32,
        journal: &Journal,
        depth: Depth,
    ) -> Result<()> {
        if self.tracked.is_final(tip, depth) || self.sent.answer_only {
            return Ok(());
        }
        let Ok(seen) = net::lookup(client, flows::txid_bytes(&self.sent.txid)?).await else {
            return Ok(());
        };
        let before = self.tracked.events.len();
        let at_ms = self.started.elapsed().as_millis() as u64;
        let mut changed = self.tracked.observe(&seen, tip, depth, at_ms);
        // The node never answered and the transaction is nowhere: it may never
        // have arrived, so send it again.
        if seen == net::Seen::Absent && self.tracked.needs_resend(tip) {
            let bytes = hex::decode(&self.sent.raw_hex)?;
            if let Ok(answer) = net::submit(client, bytes).await {
                self.tracked.resent(answer, tip, at_ms);
                changed = true;
            }
        }
        self.remember();
        if changed {
            journal.lifecycle(&self.tracked, before)?;
            for event in &self.tracked.events[before..] {
                if matches!(event.to, State::MempoolAccepted | State::Committed) {
                    self.latencies.mempool_accept_ms.get_or_insert(event.at_ms);
                }
                if event.to == State::Committed {
                    self.latencies.confirm_ms.get_or_insert(event.at_ms);
                    self.latencies.confirm_blocks = self
                        .tracked
                        .mined_height
                        .map(|mined| mined.saturating_sub(self.sent.submitted_tip));
                }
            }
        }
        Ok(())
    }

    /// Whether the transaction is in a block on the best chain right now.
    pub fn is_mined(&self) -> bool {
        matches!(
            self.tracked.state,
            State::Committed | State::DeeplyConfirmed
        )
    }

    /// Once mined, move its coins into the book so the next transaction can
    /// spend them.
    pub fn settle_coins(&mut self, book: &mut CoinBook) -> Result<()> {
        if self.is_mined() && !self.sent.coins_settled {
            book.settle(&self.sent.coins_spent, &self.sent.coins_made)?;
            self.sent.coins_settled = true;
        }
        Ok(())
    }

    /// After the transaction is buried: rescan and compare the notes the
    /// payment account received from it with the notes it promised.
    pub async fn check_effects(
        &self,
        session: &Session,
        wallet: &mut Wallet,
    ) -> Result<Option<String>> {
        wallet.sync(&mut session.client()).await?;
        let mut found = wallet.received(&self.txid()?)?;
        found.sort_unstable();
        Ok((found != self.sent.notes_made).then(|| {
            format!(
                "expected notes {:?} at the payment address, found {:?}",
                self.sent.notes_made, found
            )
        }))
    }

    pub fn trace(&self, tip: u32, depth: Depth, effect_error: Option<String>) -> Trace {
        // Refused, but not for breaking the rule it was made to break.
        let wanted = expected_refusal(&self.tracked.label);
        let effect_error = effect_error.or_else(|| {
            let (_, message) = self.tracked.rejection.as_ref()?;
            let message = message.to_lowercase();
            (self.is_probe() && !wanted.is_empty() && !wanted.iter().any(|w| message.contains(w)))
                .then(|| format!("refused for another reason than one of {wanted:?}"))
        });
        Trace {
            trace_id: self.sent.trace_id,
            label: self.tracked.label.clone(),
            category: if self.is_probe() { "probe" } else { "valid" },
            wallet: self.sent.wallet.clone(),
            expectation: self.tracked.expectation,
            verdict: self.tracked.verdict(tip, depth),
            final_state: self.tracked.state,
            txid: self.sent.txid.clone(),
            raw_bytes_sha256: self.tracked.raw_bytes_sha256.clone(),
            size: self.tracked.size,
            pools_touched: pools(self.sent.flow),
            feature_tags: if self.is_probe() {
                vec![
                    format!("made_from_{}", self.sent.flow.name()),
                    if self.sent.answer_only {
                        "judged_by_answer".to_owned()
                    } else {
                        "looked_up".to_owned()
                    },
                ]
            } else {
                vec![
                    format!("notes_spent_{}", self.sent.notes_spent),
                    format!("coins_spent_{}", self.sent.coins_spent.len()),
                    format!("coins_made_{}", self.sent.coins_made.len()),
                ]
            },
            fee: (!self.is_probe()).then_some(self.sent.fee),
            mined_height: self.tracked.mined_height,
            rejection: self.tracked.rejection.clone(),
            effect_error,
            latencies: self.latencies.clone(),
            lifecycle_events: self.tracked.events.clone(),
            raw_hex: None,
        }
    }

    /// Write the finished transaction's trace, and a finding if it failed.
    pub fn finish(
        &self,
        journal: &Journal,
        tip: u32,
        depth: Depth,
        effect_error: Option<String>,
    ) -> Result<Trace> {
        let trace = self.trace(tip, depth, effect_error);
        journal.finish(&trace, &hex::decode(&self.sent.raw_hex)?)?;
        Ok(trace)
    }
}

/// Send one valid transaction of `flow` and return its trace. A failure to
/// build is noted in the findings file and returned as an error.
pub async fn run_once(
    session: &Session,
    wallet: &mut Wallet,
    book: &mut CoinBook,
    journal: &mut Journal,
    flow: Flow,
    options: &Options,
) -> Result<Trace> {
    let plan = Plan::simple(flow, book, options.pay)?;
    let built = match build(session, wallet, book, &plan).await {
        Ok(built) => built,
        Err(error) => {
            journal.note(
                "build_failed",
                &wallet.id,
                flow.name(),
                &format!("{error:#}"),
            )?;
            return Err(error);
        }
    };
    let mut client = session.client();
    let mut flight = InFlight::submit(&mut client, journal, &wallet.id, &built).await?;
    let mut tip = flight.sent.submitted_tip;
    let deadline = Instant::now() + options.max_wait;
    while !flight.tracked.is_final(tip, options.depth) && Instant::now() < deadline {
        tokio::time::sleep(options.poll).await;
        if let Ok((_, block)) = net::tip(&mut client).await {
            tip = u32::try_from(block.height).unwrap_or(tip);
        }
        flight
            .poll(&mut client, tip, journal, options.depth)
            .await?;
        flight.settle_coins(book)?;
    }
    // A check that cannot run is reported with the trace, never instead of it.
    let effect_error = if flight.tracked.verdict(tip, options.depth) == Verdict::Pass {
        flight
            .check_effects(session, wallet)
            .await
            .unwrap_or_else(|error| Some(format!("could not check the wallet: {error:#}")))
    } else {
        None
    };
    flight.finish(journal, tip, options.depth, effect_error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::Seen;

    fn sent() -> Sent {
        Sent {
            trace_id: 7,
            wallet: "w".into(),
            flow: Flow::PqIronwoodToPqTransparent,
            txid: format!("{}01", "00".repeat(31)),
            raw_hex: hex::encode(b"tx"),
            expiry_height: Some(120),
            fee: 64_000,
            notes_spent: 2,
            coins_spent: vec![],
            coins_made: vec![Coin {
                txid: format!("{}01", "00".repeat(31)),
                index: 0,
                zatoshis: 5,
                key_index: 9,
            }],
            notes_made: vec![1, 2],
            build_ms: 3,
            submitted_tip: 100,
            probe: None,
            answer_only: false,
            acknowledged: false,
            rejection: None,
            held_rival: None,
            raced_with: None,
            coins_settled: false,
        }
    }

    #[test]
    fn what_the_node_is_known_to_hold_survives_a_restart() {
        // Never answered, never seen: sent again, and void if it expires.
        let flight = InFlight::resume(sent()).unwrap();
        assert!(flight.tracked.needs_resend(100));

        // Seen in the mempool before the restart: not sent again, and its
        // expiry is a finding, not a transaction that never arrived.
        let mut flight = InFlight::resume(sent()).unwrap();
        flight
            .tracked
            .observe(&Seen::Mempool(b"tx".to_vec()), 100, Depth(3), 1);
        assert!(flight.remember());
        assert!(!flight.remember());
        let saved = serde_json::to_string(&flight.sent).unwrap();
        let mut flight = InFlight::resume(serde_json::from_str(&saved).unwrap()).unwrap();
        assert!(!flight.tracked.needs_resend(100));
        flight.tracked.observe(&Seen::Absent, 121, Depth(3), 2);
        assert_eq!(flight.tracked.verdict(121, Depth(3)), Verdict::Fail);

        // Sent again and told the node already holds it: after a restart it
        // is still waiting to be mined, not refused.
        let mut flight = InFlight::resume(sent()).unwrap();
        let held = (-1, "already queued for download".to_owned());
        flight.tracked.resent(Err(held.clone()), 100, 1);
        assert!(flight.remember());
        let again = serde_json::to_string(&flight.sent).unwrap();
        let mut flight = InFlight::resume(serde_json::from_str(&again).unwrap()).unwrap();
        assert_eq!(flight.tracked.state, State::Submitted);
        assert_eq!(flight.tracked.rejection, Some(held));
        assert!(!flight.tracked.needs_resend(100));
        assert_eq!(flight.tracked.verdict(104, Depth(3)), Verdict::Pending);
        flight
            .tracked
            .observe(&Seen::Mined(101, b"tx".to_vec()), 104, Depth(3), 2);
        assert_eq!(flight.tracked.verdict(104, Depth(3)), Verdict::Pass);

        // A record written before these fields existed still loads.
        let mut old: serde_json::Value = serde_json::from_str(&saved).unwrap();
        for field in ["probe", "answer_only", "acknowledged", "rejection"] {
            old.as_object_mut().unwrap().remove(field);
        }
        let flight = InFlight::resume(serde_json::from_value(old).unwrap()).unwrap();
        assert!(!flight.is_probe() && flight.tracked.needs_resend(100));
    }

    #[test]
    fn a_broken_transaction_is_traced_as_a_probe_and_must_be_refused() {
        let mut probe = sent();
        probe.probe = Some("expiry_moved".into());
        probe.coins_made = vec![];
        // Looked up like any other: refused, then quiet for three blocks.
        let mut flight = InFlight::new(probe.clone()).unwrap();
        flight
            .tracked
            .submitted(Some(Err((-26, "bad".into()))), 100, 1);
        assert_eq!(flight.tracked.verdict(101, Depth(3)), Verdict::Pending);
        let trace = flight.trace(103, Depth(3), None);
        assert_eq!(
            (trace.category, trace.verdict, trace.fee),
            ("probe", Verdict::Pass, None)
        );
        assert_eq!(trace.label, "expiry_moved");
        assert_eq!(
            trace.feature_tags,
            ["made_from_pq_ironwood_to_pq_transparent", "looked_up"]
        );
        assert!(!trace.is_finding());

        // Taken by the node: a finding.
        let mut flight = InFlight::new(probe.clone()).unwrap();
        flight.tracked.submitted(Some(Ok(())), 100, 1);
        assert!(flight.trace(100, Depth(3), None).is_finding());

        // The node's answer survives a restart, whichever way it went.
        probe.answer_only = true;
        let mut taken = probe.clone();
        taken.acknowledged = true;
        let flight = InFlight::resume(taken).unwrap();
        assert!(flight.trace(100, Depth(3), None).is_finding());
        let mut refused = probe.clone();
        refused.rejection = Some((-26, "bad".into()));
        let flight = InFlight::resume(refused).unwrap();
        assert_eq!(flight.trace(100, Depth(3), None).verdict, Verdict::Pass);

        // With no answer saved, one that only the answer can judge is left
        // unjudged.
        let flight = InFlight::resume(probe).unwrap();
        let trace = flight.trace(100, Depth(3), None);
        assert_eq!(
            (trace.final_state, trace.verdict),
            (State::Unanswered, Verdict::Void)
        );
        assert!(!trace.is_finding());
    }

    #[test]
    fn of_two_raced_transactions_the_one_the_node_took_is_followed_as_valid() {
        let refusal = || Some(Err((-25, "already spent".to_owned())));
        assert!(second_won(&refusal(), &Some(Ok(()))));
        assert!(second_won(&None, &Some(Ok(()))));
        // Otherwise the first keeps the role it was saved with.
        assert!(!second_won(&Some(Ok(())), &refusal()));
        assert!(!second_won(&Some(Ok(())), &Some(Ok(()))));
        assert!(!second_won(&refusal(), &refusal()));
        assert!(!second_won(&None, &None));

        // The loser must stay refused; taken as well, it is a finding.
        let mut loser = sent();
        loser.probe = Some(RACE.into());
        let mut flight = InFlight::new(loser.clone()).unwrap();
        flight.tracked.submitted(refusal(), 100, 1);
        let trace = flight.trace(103, Depth(3), None);
        assert_eq!((trace.verdict, trace.is_finding()), (Verdict::Pass, false));
        let mut flight = InFlight::new(loser).unwrap();
        flight.tracked.submitted(Some(Ok(())), 100, 1);
        assert!(flight.trace(100, Depth(3), None).is_finding());
    }

    #[test]
    fn a_race_whose_answers_were_lost_is_judged_by_what_the_node_holds() {
        let pair = || {
            let (mut first, mut second) = (sent(), sent());
            second.txid = format!("{}02", "00".repeat(31));
            first.pair_with(&mut second);
            (first, second)
        };
        let seen = net::Seen::Mempool(b"tx".to_vec());

        // The node refused the first and took the second, whose answer was lost.
        let (first, second) = pair();
        let mut flights = [
            InFlight::new(first).unwrap(),
            InFlight::new(second).unwrap(),
        ];
        flights[0]
            .tracked
            .submitted(Some(Err((-25, "already spent".into()))), 100, 1);
        flights[1].tracked.submitted(None, 100, 1);
        flights[1].tracked.observe(&seen, 100, Depth(3), 2);
        assert_eq!(flights[1].tracked.state, State::UnexpectedAccept);
        swap_lost_races(&mut flights).unwrap();
        assert!(flights[0].is_probe() && !flights[1].is_probe());
        assert_eq!(flights[0].tracked.verdict(103, Depth(3)), Verdict::Pass);
        flights[1]
            .tracked
            .observe(&net::Seen::Mined(101, b"tx".to_vec()), 103, Depth(3), 3);
        assert_eq!(flights[1].tracked.verdict(103, Depth(3)), Verdict::Pass);
        // Settled: a second look changes nothing.
        swap_lost_races(&mut flights).unwrap();
        assert!(flights[0].is_probe() && !flights[1].is_probe());

        // The node took the first, dropped it, and then took the second.
        let (first, second) = pair();
        let mut flights = [
            InFlight::new(first).unwrap(),
            InFlight::new(second).unwrap(),
        ];
        flights[0].tracked.submitted(Some(Ok(())), 100, 1);
        flights[0].tracked.observe(&seen, 100, Depth(3), 2);
        flights[0]
            .tracked
            .observe(&net::Seen::Absent, 101, Depth(3), 3);
        flights[0]
            .tracked
            .observe(&net::Seen::Absent, 101, Depth(3), 4);
        assert_eq!(flights[0].tracked.state, State::Evicted);
        flights[1].tracked.submitted(None, 100, 1);
        flights[1].tracked.observe(&seen, 101, Depth(3), 5);
        swap_lost_races(&mut flights).unwrap();
        assert!(flights[0].is_probe() && !flights[1].is_probe());
        // The dropped one is offered again, and a refusal settles it.
        assert!(flights[0].tracked.needs_resend(101));
        assert!(!flights[0].trace(101, Depth(3), None).is_finding());

        // The node took both: the roles stay, and the second is a finding.
        let (first, second) = pair();
        let mut flights = [
            InFlight::new(first).unwrap(),
            InFlight::new(second).unwrap(),
        ];
        flights[0].tracked.submitted(Some(Ok(())), 100, 1);
        flights[1].tracked.submitted(None, 100, 1);
        flights[1].tracked.observe(&seen, 100, Depth(3), 2);
        swap_lost_races(&mut flights).unwrap();
        assert!(!flights[0].is_probe() && flights[1].is_probe());
        assert!(flights[1].trace(100, Depth(3), None).is_finding());
    }

    #[test]
    fn a_refusal_for_another_reason_than_the_broken_rule_is_reported() {
        let refused_with = |label: &str, message: &str| {
            let mut probe = sent();
            probe.probe = Some(label.into());
            let mut flight = InFlight::new(probe).unwrap();
            flight
                .tracked
                .submitted(Some(Err((-25, message.into()))), 100, 1);
            flight.trace(103, Depth(3), None)
        };
        let trace = refused_with("counterfeit_note", "the Anchor is not a valid root");
        assert_eq!((trace.verdict, trace.is_finding()), (Verdict::Pass, false));
        // Refused, but the rule under test was never reached.
        let trace = refused_with(
            "counterfeit_note",
            "Unpaid actions is higher than the limit",
        );
        assert_eq!(trace.verdict, Verdict::Pass);
        assert!(trace.effect_error.is_some() && trace.is_finding());
        assert!(refused_with(LATE, "has expired").is_finding());
        assert!(!refused_with(LATE, "duplicate nullifier").is_finding());
        // Damaged bytes can be refused anywhere.
        assert!(!refused_with("proof_damaged", "anything").is_finding());
    }

    #[test]
    fn a_transaction_resumed_after_a_restart_is_judged_by_the_chain_and_its_coins_settle_once() {
        let dir = tempfile::tempdir().unwrap();
        let mut book = CoinBook::open(&dir.path().join("coins.json")).unwrap();
        let mut flight = InFlight::resume(sent()).unwrap();
        assert_eq!(flight.tracked.state, State::Submitted);
        assert_eq!(
            flight.tracked.raw_bytes_sha256,
            crate::oracle::sha256_hex(b"tx")
        );
        flight.settle_coins(&mut book).unwrap();
        assert!(
            book.coins().is_empty(),
            "an unmined transaction has no coins yet"
        );

        flight
            .tracked
            .observe(&Seen::Mined(101, b"tx".to_vec()), 101, Depth(3), 1);
        assert!(flight.is_mined());
        flight.settle_coins(&mut book).unwrap();
        flight.settle_coins(&mut book).unwrap();
        assert_eq!(book.total(), 5);

        flight
            .tracked
            .observe(&Seen::Mined(101, b"tx".to_vec()), 103, Depth(3), 2);
        let trace = flight.trace(103, Depth(3), None);
        assert_eq!((trace.verdict, trace.fee), (Verdict::Pass, Some(64_000)));
        assert_eq!(trace.pools_touched, ["pq_transparent", "ironwood"]);
        assert!(!trace.is_finding());
        assert!(
            flight
                .trace(103, Depth(3), Some("missing note".into()))
                .is_finding()
        );

        let mut broken = sent();
        broken.raw_hex = "zz".into();
        assert!(InFlight::resume(broken).is_err());
    }

    #[test]
    fn a_restart_does_not_hand_back_a_coin_that_was_spent_since() {
        let dir = tempfile::tempdir().unwrap();
        let mut book = CoinBook::open(&dir.path().join("coins.json")).unwrap();
        let made = Coin {
            txid: "22".repeat(32),
            index: 0,
            zatoshis: 7,
            key_index: 1,
        };
        let mut sent = sent();
        sent.coins_made = vec![made.clone()];
        let mut flight = InFlight::new(sent).unwrap();
        flight.tracked.submitted(Some(Ok(())), 100, 1);
        let mined = net::Seen::Mined(101, hex::decode(&flight.sent.raw_hex).unwrap());
        flight.tracked.observe(&mined, 101, Depth(3), 2);
        flight.settle_coins(&mut book).unwrap();
        assert_eq!(book.coins(), std::slice::from_ref(&made));
        // A later transaction spends the coin, and then the tool restarts
        // while the first is still waiting to be buried.
        book.settle(&[made], &[]).unwrap();
        let mut resumed = InFlight::resume(flight.sent.clone()).unwrap();
        resumed.tracked.observe(&mined, 102, Depth(3), 3);
        resumed.settle_coins(&mut book).unwrap();
        assert!(book.coins().is_empty());
    }

    #[test]
    fn the_simple_plan_shields_the_largest_coin_and_unshields_the_requested_amount() {
        let dir = tempfile::tempdir().unwrap();
        let mut book = CoinBook::open(&dir.path().join("coins.json")).unwrap();
        assert!(Plan::simple(Flow::PqTransparentToPqIronwood, &book, 9).is_err());
        let coin = |zatoshis: u64| Coin {
            txid: format!("{zatoshis:064x}"),
            index: 0,
            zatoshis,
            key_index: 1,
        };
        book.settle(&[], &[coin(5), coin(8), coin(6)]).unwrap();
        let plan = Plan::simple(Flow::PqTransparentToPqIronwood, &book, 9).unwrap();
        assert_eq!((plan.spend[0].zatoshis, plan.pay), (8, 0));
        let plan = Plan::simple(Flow::PqIronwoodToPqTransparent, &book, 9).unwrap();
        assert_eq!((plan.spend.len(), plan.pay), (0, 9));
        let plan = Plan::simple(Flow::OrchardToPqIronwood, &book, 9).unwrap();
        assert_eq!((plan.spend.len(), plan.pay), (0, 0));
    }
}
