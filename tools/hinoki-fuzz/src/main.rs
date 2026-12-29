use anyhow::{Context, Result};
use clap::{Args, Parser, Subcommand};
use hinoki_fuzz::{
    campaign::{self, Config},
    coins::CoinBook,
    faucet,
    flows::{self, Flow},
    forge::{self, Forged, Wrong},
    journal::Journal,
    net,
    oracle::{Depth, Verdict},
    pir,
    planner::Rng,
    probes::Probe,
    run::{self, Options},
    seeds,
    session::Session,
};
use rand::RngExt;
use secrecy::SecretVec;
use std::path::PathBuf;
use std::time::Duration;

/// The most bytes a block may hold.
const BLOCK_BYTES: u64 = 2_000_000;

#[derive(Parser)]
#[command(
    name = "hinoki-fuzz",
    about = "Send varied NU9 transactions to the devnet and follow each to confirmation"
)]
struct Cli {
    #[command(flatten)]
    target: Target,
    #[command(subcommand)]
    command: Command,
}

#[derive(Args)]
struct Target {
    /// The wallet server (Ztreamer).
    #[arg(
        long,
        global = true,
        env = "HINOKI_ZTREAMER",
        default_value = "https://nu9-devnet.valargroup.dev:443"
    )]
    ztreamer: String,
    /// The devnet status feed: generation, upgrade heights and deployed commits.
    #[arg(
        long,
        global = true,
        env = "HINOKI_STATUS_URL",
        default_value = "https://159.65.39.166/api/status"
    )]
    status_url: String,
    /// The private recovery-path service (Recovery Witness PIR).
    #[arg(
        long,
        global = true,
        env = "HINOKI_PIR",
        default_value = "https://recovery-pir-devnet.valargroup.dev"
    )]
    pir: String,
    /// Directory for wallet databases, traces and findings, one subdirectory per generation.
    #[arg(long, global = true, env = "HINOKI_STATE", default_value = "./state")]
    state: PathBuf,
    /// The devnet's wallets.json. It holds recovery phrases; nothing from it is logged.
    #[arg(long, global = true, env = "NU9_TEST_WALLETS")]
    wallets: Option<PathBuf>,
    /// A wallet the tool may spend. Repeat for several. Defaults to wallets marked app "fuzz".
    #[arg(long = "wallet-id", global = true)]
    wallet_ids: Vec<String>,
    /// First block the wallets scan.
    #[arg(long, global = true, default_value_t = 4_793_853)]
    birthday: u32,
}

/// What the long run takes.
#[derive(Args, Clone)]
struct FuzzArgs {
    /// How long to run: 45s, 90m, 24h, 7d or forever.
    #[arg(long, default_value = "24h")]
    pub duration: String,
    /// Seconds between waves.
    #[arg(long, default_value_t = 10)]
    pub cooldown_secs: u64,
    /// Blocks a transaction must be buried under to pass.
    #[arg(long, default_value_t = 3)]
    pub depth: u32,
    /// Stop when the state directory grows past this many bytes.
    #[arg(long, default_value_t = 5_000_000_000)]
    pub max_state_bytes: u64,
    /// Stop, instead of waiting for funds, when no wallet can send anything.
    #[arg(long)]
    pub stop_when_empty: bool,
    /// Seed for the choices the run makes. Defaults to the clock; the status file records it.
    #[arg(long)]
    pub seed: Option<u64>,
    /// Largest amount an unshield pays, in zatoshis.
    #[arg(long, default_value_t = 1_000_000)]
    pub max_pay: u64,
    /// Out of 100 valid transactions, how many are preceded by a broken copy the node
    /// must refuse, and how many are sent a second time once buried. 0 sends none.
    #[arg(long, default_value_t = 20, value_parser = clap::value_parser!(u64).range(0..=100))]
    pub probe_percent: u64,
    /// Valid transactions one wallet may have waiting for a block at once. Each spends
    /// notes or coins of its own, so a wallet needs that many to use the room.
    #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u64).range(1..=200))]
    pub burst: u64,
}

#[derive(Subcommand)]
enum Command {
    /// Scan the selected wallets and print what each can still spend.
    Inventory {
        /// Scan with a new random seed instead of a wallets file, to check connectivity.
        #[arg(long)]
        throwaway: bool,
    },
    /// Send one valid transaction of one kind from the first selected wallet and follow it.
    RunOnce {
        /// sapling_to_pq_transparent, orchard_to_pq_ironwood, ironwood_to_pq_ironwood,
        /// pq_transparent_to_pq_ironwood or pq_ironwood_to_pq_transparent.
        #[arg(long)]
        flow: String,
        /// Blocks the transaction must be buried under to pass.
        #[arg(long, default_value_t = 3)]
        depth: u32,
        /// Seconds to follow it before reporting it unresolved.
        #[arg(long, default_value_t = 900)]
        max_wait_secs: u64,
        /// Zatoshis an unshield pays to the transparent coin.
        #[arg(long, default_value_t = 100_000)]
        pay: u64,
    },
    /// Build two valid transactions of one kind that spend the same thing, and
    /// check that the node takes only one of them.
    Race {
        /// The kind of transaction, named as for run-once.
        #[arg(long)]
        flow: String,
        /// Send the second only once the first is buried, instead of both at
        /// the same moment.
        #[arg(long)]
        late: bool,
        /// Blocks the mined one must be buried under, and the refused one stay away.
        #[arg(long, default_value_t = 3)]
        depth: u32,
        /// Seconds to follow them before reporting them unresolved.
        #[arg(long, default_value_t = 900)]
        max_wait_secs: u64,
        /// Zatoshis an unshield pays to the transparent coin.
        #[arg(long, default_value_t = 100_000)]
        pay: u64,
    },
    /// Keep every selected wallet sending valid transactions of all five kinds and
    /// follow each one, until the duration ends or the run is stopped.
    Fuzz(FuzzArgs),
    /// The long run once per selected wallet, each in a process and a state directory
    /// (`<state>/lanes/<wallet>`) of its own, so they build and send at the same time.
    /// A lane that ends with an error starts again; stopping this stops them all.
    Lanes(FuzzArgs),
    /// Read the newest blocks and print how full each is: its transactions, their bytes
    /// against the two-megabyte limit, and the time since the block before. Needs no wallet.
    Fill {
        /// How many of the newest blocks to read.
        #[arg(long, default_value_t = 12)]
        blocks: u32,
    },
    /// Take a transaction that is already mined and send it a second time, then once in each
    /// broken form. The node must refuse every one. Needs no wallet and no funds.
    ProbeMined {
        /// The transaction to use, as shown by an explorer. Defaults to the newest one of
        /// the five kinds found in recent blocks.
        #[arg(long)]
        txid: Option<String>,
        /// How many blocks back from the tip to search when no transaction is named.
        #[arg(long, default_value_t = 2_000)]
        search_blocks: u32,
    },
    /// Count the mined transactions of each of the five kinds since NU9, with the newest
    /// of each. Shows which kinds anyone has got onto this devnet. Needs no wallet.
    Census,
    /// From the first selected wallet, send payments that are proven and signed but wrong
    /// in one way each: a note that was never on the chain, a fee under the minimum, an
    /// expiry that has passed. The node must refuse every one. None is stored, so the
    /// wallet's notes stay free.
    ProbeWallet {
        /// Send one kind only: counterfeit_note, fee_below_minimum or already_expired.
        #[arg(long)]
        only: Option<String>,
        /// Give up waiting for the results to settle after this long.
        #[arg(long, default_value_t = 300)]
        max_wait_secs: u64,
    },
    /// For each selected wallet, compare the paths of its unspent Ironwood notes as the
    /// private recovery-path service gives them with the paths built from the wallet
    /// server's blocks. Fails if the two contradict each other.
    PirCheck,
    /// Print where each selected wallet can be funded. Addresses only, never a phrase.
    Addresses,
    /// Claim TAZ from the devnet's faucet as one post-quantum transparent coin of the
    /// first selected wallet, wait for it to be mined and record it as spendable.
    Faucet {
        /// Whole TAZ to ask for. The status page lists the amounts on offer.
        #[arg(long, default_value_t = 10)]
        taz: u64,
        /// Give up waiting for the payment to be mined after this long.
        #[arg(long, default_value_t = 600)]
        max_wait_secs: u64,
        /// Record a payment the faucet already made instead of asking again: its
        /// transaction, as an explorer shows it. Needs --key-index.
        #[arg(long, requires = "key_index")]
        txid: Vec<String>,
        /// The coin key number an earlier claim printed.
        #[arg(long, requires = "txid")]
        key_index: Option<u32>,
    },
    /// Print the status file of the last or current run.
    Status,
    /// Make new wallets reserved for this tool and write them to a new wallets file.
    /// Only wallet IDs are printed; the file holds the recovery phrases.
    Keygen {
        /// The file to create. An existing file is never replaced.
        #[arg(long)]
        out: PathBuf,
        /// How many wallets to make.
        #[arg(long, default_value_t = 2)]
        count: usize,
        /// Number of the first one: 3 names them fuzz-3, fuzz-4 and so on.
        #[arg(long, default_value_t = 1)]
        first: usize,
    },
}

/// Follow transactions the node must refuse until each is settled or `max_wait_secs`
/// pass, and return their records. Fails if the node took one, or if one is still open.
async fn refused(
    client: &mut net::Client,
    journal: &Journal,
    mut flights: Vec<run::InFlight>,
    mut tip: u32,
    max_wait_secs: u64,
) -> Result<Vec<hinoki_fuzz::journal::Trace>> {
    anyhow::ensure!(
        !flights.is_empty(),
        "Nothing was sent, so nothing was tested"
    );
    // One with an ID of its own must also stay away for a few blocks.
    let depth = Depth(3);
    let deadline = std::time::Instant::now() + Duration::from_secs(max_wait_secs);
    while flights
        .iter()
        .any(|flight| !flight.tracked.is_final(tip, depth))
        && std::time::Instant::now() < deadline
    {
        tokio::time::sleep(Duration::from_secs(10)).await;
        if let Ok((_, block)) = net::tip(client).await {
            tip = u32::try_from(block.height).unwrap_or(tip);
        }
        for flight in &mut flights {
            flight.poll(client, tip, journal, depth).await?;
        }
    }
    let mut results = vec![];
    for flight in &flights {
        results.push(flight.finish(journal, tip, depth, None)?);
    }
    if results.iter().any(|trace| trace.is_finding()) {
        eprintln!("{}", serde_json::to_string_pretty(&results)?);
        anyhow::ensure!(
            results.iter().all(|trace| trace.verdict != Verdict::Fail),
            "The node took a transaction it must refuse"
        );
        anyhow::bail!("A transaction was refused, but not for the rule it breaks");
    }
    anyhow::ensure!(
        flights
            .iter()
            .all(|flight| flight.tracked.is_final(tip, depth)),
        "Some results were still open when the wait ended"
    );
    if results.iter().any(|trace| trace.verdict != Verdict::Pass) {
        eprintln!("{}", serde_json::to_string_pretty(&results)?);
        anyhow::bail!("The node never answered about some, so they could not be judged");
    }
    Ok(results)
}

#[tokio::main]
async fn main() -> Result<()> {
    let Cli { target, command } = Cli::parse();
    // The long run and the status reader manage the devnet connection themselves.
    let command = match command {
        Command::Fuzz(run) => {
            let FuzzArgs {
                duration,
                cooldown_secs,
                depth,
                max_state_bytes,
                stop_when_empty,
                seed,
                max_pay,
                probe_percent,
                burst,
            } = run;
            let config = Config {
                wallets: target
                    .wallets
                    .context("Give the wallets file with --wallets or NU9_TEST_WALLETS")?,
                status_url: target.status_url,
                ztreamer: target.ztreamer,
                state: target.state,
                birthday: target.birthday,
                wallet_ids: target.wallet_ids,
                options: Options {
                    depth: Depth(depth),
                    ..Default::default()
                },
                duration: campaign::parse_duration(&duration)?,
                cooldown: Duration::from_secs(cooldown_secs),
                max_state_bytes,
                stop_when_empty,
                seed: seed.unwrap_or_else(hinoki_fuzz::journal::now_ms),
                max_pay,
                probe_percent,
                burst: burst as usize,
                pir: target.pir,
            };
            return campaign::fuzz(&config).await;
        }
        Command::Lanes(run) => {
            let wallets = target
                .wallets
                .clone()
                .context("Give the wallets file with --wallets or NU9_TEST_WALLETS")?;
            let ids: Vec<String> = seeds::load(&wallets, &target.wallet_ids)?
                .into_iter()
                .map(|seed| seed.id)
                .collect();
            anyhow::ensure!(!ids.is_empty(), "No wallet selected");
            let seed = run.seed.unwrap_or_else(hinoki_fuzz::journal::now_ms);
            let lane_args = |wallet: &str, index: usize, restarts: u64, left: Option<Duration>| {
                let mut args: Vec<String> = [
                    ("--ztreamer", target.ztreamer.clone()),
                    ("--status-url", target.status_url.clone()),
                    ("--pir", target.pir.clone()),
                    ("--birthday", target.birthday.to_string()),
                    ("--wallet-id", wallet.to_owned()),
                ]
                .into_iter()
                .flat_map(|(name, value)| [name.to_owned(), value])
                .collect();
                args.push("--wallets".into());
                args.push(wallets.display().to_string());
                args.push("--state".into());
                args.push(
                    hinoki_fuzz::lanes::state_of(&target.state, wallet)
                        .display()
                        .to_string(),
                );
                args.push("fuzz".into());
                for (name, value) in [
                    // A lane started again gets only the time that is left.
                    (
                        "--duration",
                        left.map_or("forever".into(), |left| format!("{}s", left.as_secs())),
                    ),
                    ("--cooldown-secs", run.cooldown_secs.to_string()),
                    ("--depth", run.depth.to_string()),
                    ("--max-state-bytes", run.max_state_bytes.to_string()),
                    // Each lane makes its own choices, and new ones when it
                    // starts again.
                    (
                        "--seed",
                        seed.wrapping_add(index as u64)
                            .wrapping_add(restarts.wrapping_mul(1_000_003))
                            .to_string(),
                    ),
                    ("--max-pay", run.max_pay.to_string()),
                    ("--probe-percent", run.probe_percent.to_string()),
                    ("--burst", run.burst.to_string()),
                ] {
                    args.push(name.into());
                    args.push(value);
                }
                if run.stop_when_empty {
                    args.push("--stop-when-empty".into());
                }
                args
            };
            return hinoki_fuzz::lanes::run(
                &target.state,
                &ids,
                campaign::parse_duration(&run.duration)?,
                lane_args,
            )
            .await;
        }
        Command::Status => {
            let path = target.state.join(campaign::STATUS_FILE);
            let text = std::fs::read_to_string(&path)
                .with_context(|| format!("No run has written {}", path.display()))?;
            print!("{text}");
            return Ok(());
        }
        Command::Keygen { out, count, first } => {
            let ids = seeds::generate(&out, count, first)?;
            println!(
                "{}",
                serde_json::json!({"file": out, "wallets": ids, "app": seeds::FUZZ_APP})
            );
            return Ok(());
        }
        other => other,
    };
    let session = Session::start(
        &target.status_url,
        &target.ztreamer,
        &target.state,
        target.birthday,
        // Reading blocks needs no agreement between the devnet's nodes.
        !matches!(command, Command::Fill { .. } | Command::Census),
    )
    .await?;
    for drift in &session.drift {
        eprintln!("pin drift: {drift}");
    }
    match command {
        Command::Fuzz(_) | Command::Lanes(_) | Command::Status | Command::Keygen { .. } => {
            unreachable!("handled above")
        }
        Command::Inventory { throwaway } => {
            let seeds = if throwaway {
                let seed: [u8; 32] = rand::rng().random();
                vec![seeds::Seed {
                    // A new seed needs a new database: one file never serves two seeds.
                    id: format!("throwaway-{}", hinoki_fuzz::journal::now_ms()),
                    seed: SecretVec::new(seed.to_vec()),
                }]
            } else {
                let path = target
                    .wallets
                    .context("Give the wallets file with --wallets or NU9_TEST_WALLETS")?;
                seeds::load(&path, &target.wallet_ids)?
            };
            let mut client = session.client();
            let mut rows = vec![];
            for mut wallet in session.wallets(seeds).await? {
                let started = std::time::Instant::now();
                wallet.sync(&mut client).await?;
                rows.push(serde_json::json!({
                    "wallet": wallet.id,
                    "scan_ms": started.elapsed().as_millis() as u64,
                    "inventory": wallet.inventory()?,
                }));
            }
            let report = serde_json::json!({
                "generation": session.generation,
                "nu9": session.params.nu9(),
                "pin_drift": session.drift.iter().map(ToString::to_string).collect::<Vec<_>>(),
                "wallets": rows,
            });
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Command::Faucet {
            taz,
            max_wait_secs,
            txid,
            key_index,
        } => {
            let path = target
                .wallets
                .context("Give the wallets file with --wallets or NU9_TEST_WALLETS")?;
            let wallet = session
                .wallets(seeds::load(&path, &target.wallet_ids)?)
                .await?
                .into_iter()
                .next()
                .context("No wallet selected")?;
            let mut book = CoinBook::open(&session.dir.join(format!("coins-{}.json", wallet.id)))?;
            let (key_index, txids, sent) = match key_index {
                Some(key_index) => (key_index, txid, None),
                None => {
                    let key_index = book.reserve_key()?;
                    let key = flows::coin_key(&wallet, key_index)?;
                    let id = format!("{:032x}", rand::rng().random::<u128>());
                    // Printed before the claim, so a payment that is made but never
                    // recorded here can still be recorded with --txid and --key-index.
                    eprintln!(
                        "claiming {taz} TAZ at {} (coin key {key_index}, claim {id})",
                        key.address
                    );
                    let receipt = faucet::claim(
                        &target.status_url,
                        &session.generation,
                        &key.address,
                        taz,
                        &id,
                    )
                    .await?;
                    eprintln!("paid by {}", receipt.txids.join(", "));
                    (key_index, receipt.txids, Some(receipt.sent))
                }
            };
            anyhow::ensure!(!txids.is_empty(), "No payment to look for");
            book.used_key(key_index)?;
            let key = flows::coin_key(&wallet, key_index)?;
            let mut client = session.client();
            let started = std::time::Instant::now();
            let mut coins = vec![];
            let mut heights = vec![];
            for txid in &txids {
                let wire = flows::txid_bytes(txid)?;
                let (height, bytes) = loop {
                    if let net::Seen::Mined(height, bytes) = net::lookup(&mut client, wire).await? {
                        break (height, bytes);
                    }
                    anyhow::ensure!(
                        started.elapsed() < Duration::from_secs(max_wait_secs),
                        "{txid} is not mined yet; record it later with --txid {txid} --key-index {key_index}"
                    );
                    tokio::time::sleep(Duration::from_secs(10)).await;
                };
                let made = faucet::paid(&flows::decode(&bytes)?, &key, key_index)?;
                anyhow::ensure!(!made.is_empty(), "{txid} does not pay coin key {key_index}");
                // Recorded payment by payment, in the book as it is now: a
                // later payment that never arrives must not cost this one.
                book = CoinBook::open(&session.dir.join(format!("coins-{}.json", wallet.id)))?;
                book.settle(&[], &made)?;
                heights.push(height);
                coins.extend(made);
            }
            let report = serde_json::json!({
                "wallet": wallet.id,
                "address": key.address,
                "key_index": key_index,
                "sent": sent,
                "mined_at": heights,
                "waited_ms": started.elapsed().as_millis() as u64,
                "coins": coins,
                "coins_total": book.total(),
            });
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Command::Fill { blocks } => {
            let mut client = session.client();
            let tip = u32::try_from(net::tip(&mut client).await?.1.height)?;
            let first = tip.saturating_sub(blocks);
            let read = net::blocks(&mut client, first, tip).await?;
            // The status feed gives the size of its newest blocks. For an
            // older one each transaction is fetched, one at a time: the
            // wallet server answers many at once with errors.
            let sized: std::collections::BTreeMap<(u32, String), (u64, u64)> =
                net::Status::fetch(&target.status_url)
                    .await
                    .context("The status feed, which gives the block sizes, cannot be read")?
                    .network
                    .blocks
                    .into_iter()
                    .map(|block| {
                        (
                            (block.height, block.hash),
                            (block.transactions, block.bytes),
                        )
                    })
                    .collect();
            let mut rows = vec![];
            let (mut bytes_all, mut count_all) = (0u64, 0u64);
            for pair in read.windows(2) {
                let (before, block) = (&pair[0], &pair[1]);
                let height = u32::try_from(block.height)?;
                // The feed's block must be this block, not one a reorg replaced.
                let hash: String = block
                    .hash
                    .iter()
                    .rev()
                    .map(|b| format!("{b:02x}"))
                    .collect();
                let whole = sized.get(&(height, hash));
                let (count, bytes) = match whole {
                    Some(sized) => *sized,
                    None => {
                        let mut bytes = 0u64;
                        for tx in &block.vtx {
                            let id = <[u8; 32]>::try_from(tx.txid.as_slice())
                                .ok()
                                .context("A transaction ID that is not 32 bytes")?;
                            // One that cannot be read would make the block look emptier.
                            let net::Seen::Mined(_, raw) = net::lookup(&mut client, id).await?
                            else {
                                anyhow::bail!("A transaction of block {height} cannot be read");
                            };
                            bytes += raw.len() as u64;
                        }
                        (block.vtx.len() as u64, bytes)
                    }
                };
                bytes_all += bytes;
                count_all += count;
                rows.push(serde_json::json!({
                    "height": height,
                    "seconds_after_previous": i64::from(block.time) - i64::from(before.time),
                    "transactions": count,
                    "bytes": bytes,
                    // The feed counts the whole block. The wallet server lists
                    // only transactions a wallet can scan, so the miner's own
                    // may be missing from a block sized that way.
                    "counted": if whole.is_some() { "whole block" } else { "listed transactions" },
                    "percent_full": (bytes * 1000 / BLOCK_BYTES) as f64 / 10.0,
                }));
            }
            let seconds = match (read.first(), read.last()) {
                (Some(first), Some(last)) => u64::from(last.time.saturating_sub(first.time)),
                _ => 0,
            };
            let counted = rows.len().max(1) as u64;
            let report = serde_json::json!({
                "generation": session.generation,
                "blocks": rows.len(),
                "mean_percent_full": (bytes_all * 1000 / (BLOCK_BYTES * counted)) as f64 / 10.0,
                "mean_seconds_per_block": seconds as f64 / counted as f64,
                "transactions_per_second": count_all as f64 / seconds.max(1) as f64,
                "megabytes_per_hour": bytes_all as f64 * 3600.0 / seconds.max(1) as f64 / 1e6,
                "newest_first": rows.into_iter().rev().collect::<Vec<_>>(),
            });
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Command::Census => {
            let mut client = session.client();
            let tip = u32::try_from(net::tip(&mut client).await?.1.height)?;
            let first = session.params.nu9();
            // Kind to (how many, height and ID of the newest).
            let mut seen = std::collections::BTreeMap::<&str, (u64, u32, String)>::new();
            let mut other = 0u64;
            let mut start = first;
            while start <= tip {
                let end = tip.min(start + 199);
                for block in net::blocks(&mut client, start, end).await? {
                    for tx in &block.vtx {
                        let Ok(id) = <[u8; 32]>::try_from(tx.txid.as_slice()) else {
                            continue;
                        };
                        let net::Seen::Mined(height, bytes) = net::lookup(&mut client, id).await?
                        else {
                            continue;
                        };
                        match flows::decode(&bytes)
                            .ok()
                            .and_then(|tx| flows::classify(&tx))
                        {
                            Some(flow) => {
                                let row = seen.entry(flow.name()).or_default();
                                *row = (
                                    row.0 + 1,
                                    height,
                                    zcash_protocol::TxId::from_bytes(id).to_string(),
                                );
                            }
                            None => other += 1,
                        }
                    }
                }
                start = end + 1;
            }
            let kinds = Flow::ALL
                .iter()
                .map(|flow| {
                    let (count, height, txid) = seen.remove(flow.name()).unwrap_or_default();
                    serde_json::json!({
                        "kind": flow.name(),
                        "mined": count,
                        "newest_height": (count > 0).then_some(height),
                        "newest_txid": (count > 0).then_some(txid),
                    })
                })
                .collect::<Vec<_>>();
            let report = serde_json::json!({
                "generation": session.generation,
                "from": first,
                "to": tip,
                "kinds": kinds,
                "other_transactions": other,
            });
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Command::PirCheck => {
            let path = target
                .wallets
                .context("Give the wallets file with --wallets or NU9_TEST_WALLETS")?;
            let mut client = session.client();
            let mut rows = vec![];
            let mut contradicted = false;
            for mut wallet in session
                .wallets(seeds::load(&path, &target.wallet_ids)?)
                .await?
            {
                wallet.sync(&mut client).await?;
                let started = std::time::Instant::now();
                let check =
                    pir::cross_check(&mut wallet, session.channel.clone(), &target.pir).await?;
                contradicted |= check.is_finding();
                rows.push(serde_json::json!({
                    "wallet": wallet.id,
                    "check_ms": started.elapsed().as_millis() as u64,
                    "check": check,
                }));
            }
            println!("{}", serde_json::to_string_pretty(&rows)?);
            anyhow::ensure!(
                !contradicted,
                "The private service and the wallet server contradict each other"
            );
        }
        Command::Addresses => {
            let path = target
                .wallets
                .context("Give the wallets file with --wallets or NU9_TEST_WALLETS")?;
            let mut rows = vec![];
            for wallet in session
                .wallets(seeds::load(&path, &target.wallet_ids)?)
                .await?
            {
                rows.push(serde_json::json!({
                    "wallet": wallet.id,
                    "addresses": flows::addresses(&wallet)?,
                }));
            }
            println!("{}", serde_json::to_string_pretty(&rows)?);
        }
        Command::ProbeMined {
            txid,
            search_blocks,
        } => {
            let mut client = session.client();
            let tip = u32::try_from(net::tip(&mut client).await?.1.height)?;
            // (wire-order ID, bytes, kind) of a mined transaction of one of the five kinds.
            let mut found = None;
            if let Some(txid) = txid {
                let id = flows::txid_bytes(&txid)?;
                if let net::Seen::Mined(_, bytes) = net::lookup(&mut client, id).await? {
                    let flow = flows::decode(&bytes)
                        .ok()
                        .and_then(|tx| flows::classify(&tx));
                    found = flow.map(|flow| (id, bytes, flow));
                }
            } else {
                let first = session.params.nu9().max(tip.saturating_sub(search_blocks));
                let mut end = tip;
                'search: while end >= first {
                    let start = first.max(end.saturating_sub(199));
                    for block in net::blocks(&mut client, start, end).await?.iter().rev() {
                        for tx in block.vtx.iter().rev() {
                            let Ok(id) = <[u8; 32]>::try_from(tx.txid.as_slice()) else {
                                continue;
                            };
                            let net::Seen::Mined(_, bytes) = net::lookup(&mut client, id).await?
                            else {
                                continue;
                            };
                            let flow = flows::decode(&bytes)
                                .ok()
                                .and_then(|tx| flows::classify(&tx));
                            if let Some(flow) = flow {
                                found = Some((id, bytes, flow));
                                break 'search;
                            }
                        }
                    }
                    if start == first {
                        break;
                    }
                    end = start - 1;
                }
            }
            let (id, bytes, flow) = found.context(
                "No mined transaction of the five kinds was found; name one with --txid",
            )?;
            let txid = zcash_protocol::TxId::from_bytes(id).to_string();
            let mut journal = Journal::open(&session.dir);
            let seed = hinoki_fuzz::journal::now_ms();
            eprintln!("seed {seed}");
            let mut rng = Rng::new(seed);
            let mut sends = vec![(run::REPLAY, bytes.clone())];
            for probe in Probe::ALL {
                if let Some(broken) = probe.apply(&bytes, &mut rng)? {
                    sends.push((probe.name(), broken));
                }
            }
            let mut flights = vec![];
            for (label, bytes) in sends {
                flights.push(
                    run::InFlight::submit_probe(
                        &mut client,
                        &mut journal,
                        "none",
                        flow,
                        &txid,
                        label,
                        &bytes,
                    )
                    .await?,
                );
            }
            let results = refused(&mut client, &journal, flights, tip, 300).await?;
            println!("{}", serde_json::to_string_pretty(&results)?);
        }
        Command::ProbeWallet {
            only,
            max_wait_secs,
        } => {
            let kinds = match only {
                Some(name) => {
                    vec![Wrong::parse(&name).with_context(|| format!("Unknown kind {name}"))?]
                }
                None => Wrong::ALL.to_vec(),
            };
            let path = target
                .wallets
                .context("Give the wallets file with --wallets or NU9_TEST_WALLETS")?;
            let mut wallet = session
                .wallets(seeds::load(&path, &target.wallet_ids)?)
                .await?
                .into_iter()
                .next()
                .context("No wallet selected")?;
            let mut client = session.client();
            let mut journal = Journal::open(&session.dir);
            let tip = wallet.sync(&mut client).await?;
            let mut flights = vec![];
            let mut not_built = vec![];
            for wrong in kinds {
                let started = std::time::Instant::now();
                // One that cannot be made or sent must not abandon those
                // already sent, which still have to be followed.
                let sent = match forge::forge(&mut wallet, session.channel.clone(), wrong).await {
                    Ok(Forged::Built(bytes)) => {
                        eprintln!(
                            "{} built in {} ms, {} bytes",
                            wrong.name(),
                            started.elapsed().as_millis(),
                            bytes.len()
                        );
                        run::InFlight::submit_probe(
                            &mut client,
                            &mut journal,
                            &wallet.id,
                            forge::FLOW,
                            "",
                            wrong.name(),
                            &bytes,
                        )
                        .await
                    }
                    Ok(Forged::NotBuildable(why)) => Err(anyhow::anyhow!(why)),
                    Err(error) => Err(error),
                };
                match sent {
                    Ok(flight) => flights.push(flight),
                    Err(error) => not_built.push(
                        serde_json::json!({ "kind": wrong.name(), "why": format!("{error:#}") }),
                    ),
                }
            }
            let results = refused(&mut client, &journal, flights, tip, max_wait_secs).await;
            // What could not be built was not tested: say so even when the rest failed.
            eprintln!("not built: {}", serde_json::to_string(&not_built)?);
            println!("{}", serde_json::to_string_pretty(&results?)?);
            anyhow::ensure!(not_built.is_empty(), "Some kinds were not tested");
        }
        Command::Race {
            flow,
            late,
            depth,
            max_wait_secs,
            pay,
        } => {
            let flow = Flow::parse(&flow).with_context(|| format!("Unknown flow {flow}"))?;
            anyhow::ensure!(
                session.drift.is_empty(),
                "This build cannot make proofs the devnet accepts; rebuild at its commits"
            );
            let path = target
                .wallets
                .context("Give the wallets file with --wallets or NU9_TEST_WALLETS")?;
            let mut wallet = session
                .wallets(seeds::load(&path, &target.wallet_ids)?)
                .await?
                .into_iter()
                .next()
                .context("No wallet selected")?;
            let mut book = CoinBook::open(&session.dir.join(format!("coins-{}.json", wallet.id)))?;
            let mut journal = Journal::open(&session.dir);
            let mut client = session.client();
            let depth = Depth(depth);
            let plan = run::Plan::simple(flow, &book, pay)?;
            wallet.sync(&mut client).await?;
            let mut twin = wallet.twin(
                &session
                    .dir
                    .join(format!("wallet-{}.twin.sqlite", wallet.id)),
            )?;
            let first = run::build(&session, &mut wallet, &mut book, &plan).await?;
            let second = run::rival(&session, &mut twin.0, &mut book, &plan, &first)
                .await?
                .context("The two transactions spend different things: nothing to test")?;
            drop(twin);
            eprintln!(
                "built {} ({} ms) and {} ({} ms)",
                first.txid, first.build_ms, second.txid, second.build_ms
            );
            let mut sent =
                run::InFlight::stage(&mut client, &mut journal, &wallet.id, &first).await?;
            let mut flights = if late {
                sent.held_rival = Some(hex::encode(&second.bytes));
                vec![run::InFlight::send(&mut client, &mut journal, sent).await?]
            } else {
                let mut rival =
                    run::InFlight::stage(&mut client, &mut journal, &wallet.id, &second).await?;
                sent.pair_with(&mut rival);
                let mut other = session.client();
                let (first, second) =
                    run::InFlight::race((&mut client, &mut other), &mut journal, sent, rival)
                        .await?;
                vec![first, second]
            };
            let mut tip = flights[0].sent.submitted_tip;
            let deadline = std::time::Instant::now() + Duration::from_secs(max_wait_secs);
            let mut results = vec![];
            let mut second_sent = !late;
            loop {
                let mut index = 0;
                while index < flights.len() {
                    if !flights[index].tracked.is_final(tip, depth) {
                        index += 1;
                        continue;
                    }
                    let flight = flights.remove(index);
                    let buried =
                        !flight.is_probe() && flight.tracked.verdict(tip, depth) == Verdict::Pass;
                    // A check that cannot run is reported with the record, never instead of it.
                    let effect = if buried {
                        flight
                            .check_effects(&session, &mut wallet)
                            .await
                            .unwrap_or_else(|error| {
                                Some(format!("could not check the wallet: {error:#}"))
                            })
                    } else {
                        None
                    };
                    let trace = flight.finish(&journal, tip, depth, effect)?;
                    if buried
                        && !trace.is_finding()
                        && let Some(held) =
                            flight.send_held_rival(&mut client, &mut journal).await?
                    {
                        second_sent = true;
                        flights.push(held);
                    }
                    results.push(trace);
                }
                if flights.is_empty() || std::time::Instant::now() >= deadline {
                    break;
                }
                tokio::time::sleep(Duration::from_secs(5)).await;
                if let Ok((_, block)) = net::tip(&mut client).await {
                    tip = u32::try_from(block.height).unwrap_or(tip);
                }
                for flight in &mut flights {
                    flight.poll(&mut client, tip, &journal, depth).await?;
                }
                run::swap_lost_races(&mut flights)?;
                for flight in &mut flights {
                    flight.settle_coins(&mut book)?;
                }
            }
            for flight in &flights {
                results.push(flight.finish(&journal, tip, depth, None)?);
            }
            println!("{}", serde_json::to_string_pretty(&results)?);
            anyhow::ensure!(
                results
                    .iter()
                    .all(|trace| trace.verdict == Verdict::Pass && !trace.is_finding()),
                "The node did not take exactly one of the two"
            );
            anyhow::ensure!(
                second_sent,
                "The second transaction expired before the first was buried: nothing was tested"
            );
        }
        Command::RunOnce {
            flow,
            depth,
            max_wait_secs,
            pay,
        } => {
            let flow = Flow::parse(&flow).with_context(|| format!("Unknown flow {flow}"))?;
            anyhow::ensure!(
                session.drift.is_empty(),
                "This build cannot make proofs the devnet accepts; rebuild at its commits"
            );
            let path = target
                .wallets
                .context("Give the wallets file with --wallets or NU9_TEST_WALLETS")?;
            let seeds = seeds::load(&path, &target.wallet_ids)?;
            let mut wallet = session
                .wallets(seeds)
                .await?
                .into_iter()
                .next()
                .context("No wallet selected")?;
            let mut book = CoinBook::open(&session.dir.join(format!("coins-{}.json", wallet.id)))?;
            let mut journal = Journal::open(&session.dir);
            let options = Options {
                depth: Depth(depth),
                max_wait: Duration::from_secs(max_wait_secs),
                pay,
                ..Default::default()
            };
            let trace = run::run_once(
                &session,
                &mut wallet,
                &mut book,
                &mut journal,
                flow,
                &options,
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&trace)?);
        }
    }
    Ok(())
}
