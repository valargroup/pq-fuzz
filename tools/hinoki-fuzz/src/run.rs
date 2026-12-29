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
    match plan.flow {
        Flow::SaplingToPqTransparent => {
            let key = book.reserve_key()?;
            flows::leave_closed_pool(plan.flow, wallet, channel, to, key).await
        }
        Flow::OrchardToPqIronwood | Flow::IronwoodToPqIronwood => {
            flows::leave_closed_pool(plan.flow, wallet, channel, to, 0).await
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
}

/// A transaction that has been sent and is being followed.
pub struct InFlight {
    pub sent: Sent,
    pub tracked: Tracked,
    pub latencies: Latencies,
    started: Instant,
    /// Whether the coin book already reflects this transaction.
    pub coins_settled: bool,
}

impl InFlight {
    fn new(sent: Sent) -> Result<Self> {
        let tracked = Tracked::new(
            sent.trace_id,
            sent.flow.name(),
            Expectation::AcceptAndConfirm,
            sent.txid.clone(),
            &hex::decode(&sent.raw_hex).context("Invalid stored transaction bytes")?,
            sent.expiry_height,
        );
        Ok(Self {
            latencies: Latencies {
                sign_and_prove_ms: sent.build_ms,
                ..Default::default()
            },
            tracked,
            sent,
            started: Instant::now(),
            coins_settled: false,
        })
    }

    /// Send a built transaction and record the node's answer.
    pub async fn submit(
        client: &mut Client,
        journal: &mut Journal,
        wallet: &str,
        built: &Built,
    ) -> Result<Self> {
        let expiry = u32::from(flows::decode(&built.bytes)?.expiry_height());
        let tip = u32::try_from(net::tip(client).await?.1.height)?;
        anyhow::ensure!(
            expiry == 0 || tip < expiry,
            "Building took {} ms and the transaction expired at block {expiry} before it could be sent (tip {tip})",
            built.build_ms
        );
        let mut flight = Self::new(Sent {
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
        })?;
        let asked = Instant::now();
        // An error here means the node never answered; the chain will tell.
        let answer = net::submit(client, built.bytes.clone()).await.ok();
        flight.latencies.submit_rpc_ms = Some(asked.elapsed().as_millis() as u64);
        let at_ms = flight.started.elapsed().as_millis() as u64;
        flight
            .tracked
            .submitted(answer, flight.sent.submitted_tip, at_ms);
        journal.lifecycle(&flight.tracked, 0)?;
        Ok(flight)
    }

    /// Pick up a transaction sent before a restart. Its submission answer is
    /// unknown, so the chain alone decides.
    pub fn resume(sent: Sent) -> Result<Self> {
        let mut flight = Self::new(sent)?;
        flight.tracked.submitted(None, flight.sent.submitted_tip, 0);
        Ok(flight)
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
        if self.tracked.is_final(tip, depth) {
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
        if seen == net::Seen::Absent && self.tracked.needs_resend() {
            let bytes = hex::decode(&self.sent.raw_hex)?;
            if let Ok(answer) = net::submit(client, bytes).await {
                self.tracked.submitted(Some(answer), tip, at_ms);
                changed = true;
            }
        }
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
        if self.is_mined() && !self.coins_settled {
            book.settle(&self.sent.coins_spent, &self.sent.coins_made)?;
            self.coins_settled = true;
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
        Trace {
            trace_id: self.sent.trace_id,
            label: self.tracked.label.clone(),
            category: "valid",
            wallet: self.sent.wallet.clone(),
            expectation: self.tracked.expectation,
            verdict: self.tracked.verdict(tip, depth),
            final_state: self.tracked.state,
            txid: self.sent.txid.clone(),
            raw_bytes_sha256: self.tracked.raw_bytes_sha256.clone(),
            size: self.tracked.size,
            pools_touched: pools(self.sent.flow),
            feature_tags: vec![
                format!("notes_spent_{}", self.sent.notes_spent),
                format!("coins_spent_{}", self.sent.coins_spent.len()),
                format!("coins_made_{}", self.sent.coins_made.len()),
            ],
            fee: Some(self.sent.fee),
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
        }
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
