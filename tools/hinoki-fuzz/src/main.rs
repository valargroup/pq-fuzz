use anyhow::{Context, Result};
use clap::{Args, Parser, Subcommand};
use hinoki_fuzz::{
    coins::CoinBook,
    flows::Flow,
    journal::Journal,
    oracle::Depth,
    run::{self, Options},
    seeds,
    session::Session,
};
use rand::RngExt;
use secrecy::SecretVec;
use std::path::PathBuf;
use std::time::Duration;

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
}

#[tokio::main]
async fn main() -> Result<()> {
    let Cli { target, command } = Cli::parse();
    let session = Session::start(
        &target.status_url,
        &target.ztreamer,
        &target.state,
        target.birthday,
    )
    .await?;
    for drift in &session.drift {
        eprintln!("pin drift: {drift}");
    }
    match command {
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
