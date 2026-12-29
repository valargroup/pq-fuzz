//! One transaction from start to verdict: build it, send it, follow it until
//! it is buried or refused, then check that the wallets see what it promised.
use crate::{
    coins::CoinBook,
    flows::{self, Built, Flow},
    journal::{Journal, Latencies, Trace},
    net::{self, Client},
    oracle::{Depth, Expectation, State, Tracked, Verdict},
    session::Session,
    wallet::Wallet,
};
use anyhow::{Context, Result};
use std::time::{Duration, Instant};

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

/// Build one valid transaction of `flow` from what `wallet` holds, paying the
/// wallet's own post-quantum address and coin keys.
pub async fn build(
    session: &Session,
    wallet: &mut Wallet,
    book: &mut CoinBook,
    flow: Flow,
    options: &Options,
) -> Result<Built> {
    wallet.sync(&mut session.client()).await?;
    let to = flows::receiver(&wallet.keys()?, 0)?;
    let channel = session.channel.clone();
    match flow {
        Flow::SaplingToPqTransparent => {
            let key = book.reserve_key()?;
            flows::leave_closed_pool(flow, wallet, channel, to, key).await
        }
        Flow::OrchardToPqIronwood | Flow::IronwoodToPqIronwood => {
            flows::leave_closed_pool(flow, wallet, channel, to, 0).await
        }
        Flow::PqTransparentToPqIronwood => {
            let coin = book
                .coins()
                .iter()
                .max_by_key(|coin| coin.zatoshis)
                .cloned()
                .context("This wallet has no post-quantum transparent coin to shield")?;
            flows::pay(flow, wallet, channel, to, &[coin], 0, 0).await
        }
        Flow::PqIronwoodToPqTransparent => {
            let key = book.reserve_key()?;
            flows::pay(flow, wallet, channel, to, &[], options.pay, key).await
        }
    }
}

/// Poll until the transaction's fate is settled or `max_wait` passes. A failed
/// lookup is skipped, not counted as an absence.
pub async fn follow(
    client: &mut Client,
    tracked: &mut Tracked,
    journal: &Journal,
    options: &Options,
    built_at: Instant,
    latencies: &mut Latencies,
    submitted_tip: u32,
) -> Result<u32> {
    let txid = flows::txid_bytes(&tracked.txid)?;
    let mut tip = submitted_tip;
    let deadline = Instant::now() + options.max_wait;
    while !tracked.is_final(tip, options.depth) && Instant::now() < deadline {
        tokio::time::sleep(options.poll).await;
        let Ok((_, block)) = net::tip(client).await else {
            continue;
        };
        tip = u32::try_from(block.height).unwrap_or(tip);
        let Ok(seen) = net::lookup(client, txid).await else {
            continue;
        };
        let before = tracked.events.len();
        let at_ms = built_at.elapsed().as_millis() as u64;
        if tracked.observe(&seen, tip, options.depth, at_ms) {
            journal.lifecycle(tracked, before)?;
            for event in &tracked.events[before..] {
                match event.to {
                    State::MempoolAccepted => {
                        latencies.mempool_accept_ms.get_or_insert(event.at_ms);
                    }
                    State::Committed => {
                        latencies.mempool_accept_ms.get_or_insert(event.at_ms);
                        latencies.confirm_ms.get_or_insert(event.at_ms);
                        latencies.confirm_blocks = tracked
                            .mined_height
                            .map(|mined| mined.saturating_sub(submitted_tip));
                    }
                    _ => {}
                }
            }
        }
    }
    Ok(tip)
}

/// After a transaction is buried: rescan and check the notes it promised are
/// in the payment account, then update the coin book.
async fn settle(
    session: &Session,
    wallet: &mut Wallet,
    book: &mut CoinBook,
    built: &Built,
) -> Result<Option<String>> {
    wallet.sync(&mut session.client()).await?;
    let mut found = wallet.received(&built.txid)?;
    found.sort_unstable();
    book.settle(&built.coins_spent, &built.coins_made)?;
    Ok((found != built.notes_made).then(|| {
        format!(
            "expected notes {:?} at the payment address, found {:?}",
            built.notes_made, found
        )
    }))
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
    let built = match build(session, wallet, book, flow, options).await {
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
    let built_at = Instant::now();
    let expiry = u32::from(flows::decode(&built.bytes)?.expiry_height());
    let mut tracked = Tracked::new(
        journal.next_id(),
        flow.name(),
        Expectation::AcceptAndConfirm,
        built.txid.to_string(),
        &built.bytes,
        (expiry != 0).then_some(expiry),
    );
    let mut latencies = Latencies {
        sign_and_prove_ms: built.build_ms,
        ..Default::default()
    };
    let mut client = session.client();
    let submitted_tip = u32::try_from(net::tip(&mut client).await?.1.height)?;
    let sent = Instant::now();
    let answer = net::submit(&mut client, built.bytes.clone()).await.ok();
    latencies.submit_rpc_ms = Some(sent.elapsed().as_millis() as u64);
    tracked.submitted(answer, submitted_tip, built_at.elapsed().as_millis() as u64);
    journal.lifecycle(&tracked, 0)?;
    let tip = follow(
        &mut client,
        &mut tracked,
        journal,
        options,
        built_at,
        &mut latencies,
        submitted_tip,
    )
    .await?;
    let verdict = tracked.verdict(tip, options.depth);
    let effect_error = if verdict == Verdict::Pass {
        settle(session, wallet, book, &built).await?
    } else {
        None
    };
    let trace = Trace {
        trace_id: tracked.trace_id,
        label: tracked.label.clone(),
        category: "valid",
        wallet: wallet.id.clone(),
        expectation: tracked.expectation,
        verdict,
        final_state: tracked.state,
        txid: tracked.txid.clone(),
        raw_bytes_sha256: tracked.raw_bytes_sha256.clone(),
        size: tracked.size,
        pools_touched: pools(flow),
        feature_tags: vec![
            format!("notes_spent_{}", built.notes_spent),
            format!("coins_spent_{}", built.coins_spent.len()),
            format!("coins_made_{}", built.coins_made.len()),
        ],
        fee: Some(built.fee),
        mined_height: tracked.mined_height,
        rejection: tracked.rejection.clone(),
        effect_error,
        latencies,
        lifecycle_events: tracked.events.clone(),
        raw_hex: None,
    };
    journal.finish(&trace, &built.bytes)?;
    Ok(trace)
}
