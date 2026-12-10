//! Funded Bonsai transaction coverage CLI (`bonsai-fuzz`).
//!
//! Operator workflow:
//! ```sh
//! bonsai-fuzz keygen --out alice.key
//! bonsai-fuzz keygen --out bob.key
//! bonsai-fuzz addresses --key-file alice.key --key-file bob.key
//! bonsai-fuzz init --state run --manifest-url "$manifest_url" --rpc "$rpc" --checkpoint "$height:$block_hash"
//! bonsai-fuzz request --state run --key-file alice.key --amount-zats 10000000
//! bonsai-fuzz inventory --state run --key-file alice.key --key-file bob.key
//! bonsai-fuzz plan --state run --key-file alice.key --key-file bob.key
//! bonsai-fuzz run --state run --key-file alice.key --key-file bob.key
//! bonsai-fuzz resume --state run --key-file alice.key --key-file bob.key
//! ```

#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::{path::PathBuf, time::Duration};

use clap::{Args, Parser, Subcommand, ValueEnum};
use eyre::{ensure, Result};
use serde_json::json;
use bonsai_fuzz::{
    cases::{EXTENDED_VALID_CASES, FIRST_RELEASE_CASES, LOCAL_REFUSAL_CASES},
    fuzz_gen::FuzzProfile,
    keys::{load_treasury_keys, OwnerInfo, TreasuryKey},
    rpc::{Checkpoint, RpcAuth, DEFAULT_RPC_TIMEOUT},
    runner::{
        cmd_dry_fuzz, cmd_fuzz, cmd_init, cmd_inventory, cmd_plan, cmd_publish_manifest,
        cmd_request, cmd_resume, cmd_run, FuzzOptions, RunOptions, StopAfter,
    },
    traces::{parse_duration_spec, DEFAULT_DEEP_CONFIRM_DEPTH},
    NetworkMode,
};

#[derive(Debug, Parser)]
#[command(
    name = "bonsai-fuzz",
    about = "Funded Bonsai PQ transaction coverage runner for the ephemeral NU8 Testnet fork"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Args, Clone)]
struct RpcAuthArgs {
    /// Optional RPC endpoint override (defaults to the URL saved by `init`).
    #[arg(long)]
    rpc: Option<String>,

    /// Path to the node's RPC cookie file (`__cookie__:<password>`).
    #[arg(long, conflicts_with = "rpc_user")]
    rpc_cookie: Option<PathBuf>,

    /// RPC username for basic authentication.
    #[arg(long, requires = "rpc_password")]
    rpc_user: Option<String>,

    /// RPC password for basic authentication.
    #[arg(long, requires = "rpc_user")]
    rpc_password: Option<String>,

    /// Per-request RPC timeout in seconds.
    #[arg(long, default_value_t = DEFAULT_RPC_TIMEOUT.as_secs())]
    rpc_timeout_secs: u64,
}

impl RpcAuthArgs {
    fn resolve_auth(&self) -> Result<Option<(String, String)>> {
        RpcAuth {
            cookie_path: self.rpc_cookie.clone(),
            user: self.rpc_user.clone(),
            password: self.rpc_password.clone(),
        }
        .resolve()
    }

    fn timeout(&self) -> Duration {
        Duration::from_secs(self.rpc_timeout_secs.max(1))
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum StopAfterArg {
    Complete,
    FanoutSubmit,
    SpendSign,
}

impl From<StopAfterArg> for StopAfter {
    fn from(value: StopAfterArg) -> Self {
        match value {
            StopAfterArg::Complete => Self::Complete,
            StopAfterArg::FanoutSubmit => Self::FanoutSubmit,
            StopAfterArg::SpendSign => Self::SpendSign,
        }
    }
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Generate a fresh v1 secp256k1 treasury key file offline (mode 0600, exclusive-create).
    Keygen {
        /// Output path for the new private key JSON file (refuses existing paths).
        #[arg(long)]
        out: PathBuf,

        /// Target network (`testnet` or `regtest`).
        #[arg(long, default_value = "testnet")]
        network: NetworkMode,
    },

    /// Derive and print deduplicated public receive addresses from one or more key files.
    Addresses {
        /// Path to a v1 treasury key file (repeatable).
        #[arg(long = "key-file", required = true)]
        key_files: Vec<PathBuf>,

        /// Optional expected network check (`testnet` or `regtest`).
        #[arg(long)]
        network: Option<NetworkMode>,
    },

    /// Initialize a local run state directory against a fork manifest, RPC, and trusted checkpoint.
    Init {
        /// State directory for this fork generation's journal and private case signers.
        #[arg(long)]
        state: PathBuf,

        /// Public fork manifest URL (e.g. `https://<fork>/v1/network` or `file://...`).
        #[arg(long)]
        manifest_url: String,

        /// Node JSON-RPC endpoint URL.
        #[arg(long)]
        rpc: String,

        /// Trusted post-fork checkpoint as `HEIGHT:BLOCK_HASH`.
        #[arg(long)]
        checkpoint: String,

        /// Path to the node's RPC cookie file.
        #[arg(long, conflicts_with = "rpc_user")]
        rpc_cookie: Option<PathBuf>,

        /// RPC username.
        #[arg(long, requires = "rpc_password")]
        rpc_user: Option<String>,

        /// RPC password.
        #[arg(long, requires = "rpc_user")]
        rpc_password: Option<String>,

        /// Permit `network.kind = "regtest"` for private Regtest regression runs.
        #[arg(long)]
        allow_regtest: bool,

        /// RPC/HTTP timeout in seconds.
        #[arg(long, default_value_t = DEFAULT_RPC_TIMEOUT.as_secs())]
        rpc_timeout_secs: u64,
    },

    /// Emit a public-only JSON payment request (no secrets, paths, RPC URLs, or cookies).
    Request {
        /// Initialized state directory.
        #[arg(long)]
        state: PathBuf,

        /// Treasury key file whose derived receive address will be requested.
        #[arg(long = "key-file")]
        key_file: PathBuf,

        /// Optional requested funding amount in integer zatoshis.
        #[arg(long)]
        amount_zats: Option<i64>,
    },

    /// Query verified tip-consistent treasury inventory across one or more key files.
    Inventory {
        /// Initialized state directory.
        #[arg(long)]
        state: PathBuf,

        /// Treasury key file (repeatable; deduplicated by public key).
        #[arg(long = "key-file", required = true)]
        key_files: Vec<PathBuf>,

        #[command(flatten)]
        rpc: RpcAuthArgs,
    },

    /// Quote required funding, fees, shortfalls, and coin selection without broadcasting.
    Plan {
        /// Initialized state directory.
        #[arg(long)]
        state: PathBuf,

        /// Treasury key file (repeatable).
        #[arg(long = "key-file", required = true)]
        key_files: Vec<PathBuf>,

        /// Specific case IDs to plan (defaults to the 4 first-release cases).
        #[arg(long = "case")]
        cases: Vec<String>,

        /// Plan the full extended valid case set from `README.md`.
        #[arg(long, conflicts_with = "cases")]
        extended: bool,

        #[command(flatten)]
        rpc: RpcAuthArgs,
    },

    /// Provision private Bonsai signers, fan out coins, execute case spends, and reconcile.
    Run {
        /// Initialized state directory.
        #[arg(long)]
        state: PathBuf,

        /// Treasury key file (repeatable).
        #[arg(long = "key-file", required = true)]
        key_files: Vec<PathBuf>,

        /// Specific case IDs to execute (defaults to the 4 first-release cases).
        #[arg(long = "case")]
        cases: Vec<String>,

        /// Run the full extended valid case set from `README.md`.
        #[arg(long, conflicts_with = "cases")]
        extended: bool,

        /// Number of sequential batches to execute (use 2 to demonstrate return reuse).
        #[arg(long, default_value_t = 1)]
        batches: usize,

        /// Concurrent case-spend workers on disjoint reservations.
        #[arg(long, default_value_t = 2)]
        workers: usize,

        /// Confirmation polling interval in milliseconds.
        #[arg(long, default_value_t = 500)]
        poll_interval_ms: u64,

        /// Maximum wait time for confirmations in seconds.
        #[arg(long, default_value_t = 300)]
        max_wait_secs: u64,

        /// Optional early-stop point for restart recovery testing.
        #[arg(long, value_enum, default_value_t = StopAfterArg::Complete)]
        stop_after: StopAfterArg,

        /// Skip offline local-refusal and block-fixture checks when writing `manifest.json`.
        #[arg(long)]
        no_offline_matrix: bool,

        #[command(flatten)]
        rpc: RpcAuthArgs,
    },

    /// Resume pending work after restart, crash, timeout, or reorg (preserves return address).
    Resume {
        /// Initialized state directory.
        #[arg(long)]
        state: PathBuf,

        /// Treasury key file (repeatable; may add keys; order cannot redirect returns).
        #[arg(long = "key-file", required = true)]
        key_files: Vec<PathBuf>,

        /// Concurrent case-spend workers on disjoint reservations.
        #[arg(long, default_value_t = 2)]
        workers: usize,

        /// Confirmation polling interval in milliseconds.
        #[arg(long, default_value_t = 500)]
        poll_interval_ms: u64,

        /// Maximum wait time for confirmations in seconds.
        #[arg(long, default_value_t = 300)]
        max_wait_secs: u64,

        /// Skip offline local-refusal and block-fixture checks when writing `manifest.json`.
        #[arg(long)]
        no_offline_matrix: bool,

        #[command(flatten)]
        rpc: RpcAuthArgs,
    },

    /// Publish the full coverage manifest (`manifest.json`) including rule-filtered matrix rows,
    /// miner-only block fixtures, and local refusal checks.
    Matrix {
        /// Initialized state directory.
        #[arg(long)]
        state: PathBuf,

        /// Skip executing offline local-refusal and block-fixture verifications.
        #[arg(long)]
        no_offline_checks: bool,
    },

    /// List available first-release, extended valid, and offline local-refusal case IDs.
    Cases,

    /// Run live 24h-by-default randomized 3-pool (PQ + Legacy + Ironwood) fuzzing, mempool chains,
    /// 54-class adversarial probes, and full transaction lifecycle follow-through!
    Fuzz {
        /// Initialized state directory.
        #[arg(long)]
        state: PathBuf,

        /// Treasury key file (repeatable; multiple keys supported).
        #[arg(long = "key-file", required = true)]
        key_files: Vec<PathBuf>,

        /// Optional deterministic master u64 seed (defaults to OS-random seed printed in report).
        #[arg(long)]
        seed: Option<u64>,

        /// Fuzzing profile: `chaos` (rotates all weird families), `script-ast`, `threshold-zoo`, `boundary-slammer`, `topology-zoo`, `ironwood-crosspool`.
        #[arg(long, default_value = "chaos")]
        profile: FuzzProfile,

        /// Target campaign duration (e.g. `24h`, `1d`, `48h`, `30m`, `90s`, or `forever`). Defaults to `24h` when `--waves` is omitted.
        #[arg(long)]
        duration: Option<String>,

        /// Optional maximum number of fuzz waves (omit to run for the full `--duration` [default 24h]).
        #[arg(long)]
        waves: Option<usize>,

        /// Target crazy transactions per wave (auto-packed to fit current balance).
        #[arg(long, default_value_t = 4)]
        per_wave: usize,

        /// Maximum Bonsai signatures per generated transaction (`1..=40`).
        #[arg(long, default_value_t = 20)]
        max_sigs: usize,

        /// Adversarial invalid/non-standard mutated txs probed against live RPC per case (`0` disables).
        #[arg(long, default_value_t = 8)]
        adversarial_probes: usize,

        /// Concurrent case-spend workers per wave.
        #[arg(long, default_value_t = 2)]
        workers: usize,

        /// Confirmation polling interval in milliseconds.
        #[arg(long, default_value_t = 500)]
        poll_interval_ms: u64,

        /// Maximum wait time for confirmations in seconds.
        #[arg(long, default_value_t = 300)]
        max_wait_secs: u64,

        /// Cooldown delay between waves in milliseconds during long campaigns.
        #[arg(long, default_value_t = 1000)]
        wave_cooldown_ms: u64,

        /// Active-chain confirmation depth watched for post-mining reorg follow-through.
        #[arg(long, default_value_t = DEFAULT_DEEP_CONFIRM_DEPTH)]
        deep_confirm_depth: u32,

        /// Stop immediately if balance runs low instead of waiting for a treasury top-up during a timed campaign.
        #[arg(long)]
        stop_when_empty: bool,

        /// Disable automatic multi-hop sweeping of confirmed PQ rollover outputs across waves.
        #[arg(long)]
        no_sweep_rollovers: bool,

        /// Disable Shielded Ironwood <-> Legacy <-> PQ Transparent cross-pool transactions.
        #[arg(long)]
        no_ironwood: bool,

        /// Disable unmined PQ parent->child->grandchild mempool dependency chains.
        #[arg(long)]
        no_mempool_chains: bool,

        /// Include offline local-refusal and block-fixture checks in `manifest.json`.
        #[arg(long)]
        with_offline_matrix: bool,

        /// Suppress periodic stderr campaign progress heartbeat lines.
        #[arg(long)]
        quiet: bool,

        #[command(flatten)]
        rpc: RpcAuthArgs,
    },

    /// Offline self-test: generate & verify crazy randomized transactions + mutations with zero RPC/funds.
    DryFuzz {
        /// Optional deterministic master u64 seed.
        #[arg(long)]
        seed: Option<u64>,

        /// Fuzzing profile (`chaos`, `script-ast`, `threshold-zoo`, `boundary-slammer`, `topology-zoo`).
        #[arg(long, default_value = "chaos")]
        profile: FuzzProfile,

        /// Network mode (`testnet` or `regtest`).
        #[arg(long, default_value = "testnet")]
        network: NetworkMode,

        /// Number of crazy transactions to generate and verify through `zcash_script::pq::eval_script`.
        #[arg(long, default_value_t = 50)]
        count: usize,

        /// Number of generated transactions to fully sign with real Bonsai keys & verify via `zakura-script`.
        #[arg(long, default_value_t = 5)]
        sign_sample: usize,

        /// Maximum Bonsai signatures per generated transaction (`1..=40`).
        #[arg(long, default_value_t = 20)]
        max_sigs: usize,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Command::Keygen { out, network } => {
            let key = TreasuryKey::generate_to_file(&out, network)?;
            let info = OwnerInfo::from(&key);
            println!("{}", serde_json::to_string_pretty(&info)?);
        }

        Command::Addresses { key_files, network } => {
            let keys = load_treasury_keys(&key_files, network)?;
            let owners: Vec<OwnerInfo> = keys.iter().map(OwnerInfo::from).collect();
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({ "owners": owners }))?
            );
        }

        Command::Init {
            state,
            manifest_url,
            rpc,
            checkpoint,
            rpc_cookie,
            rpc_user,
            rpc_password,
            allow_regtest,
            rpc_timeout_secs,
        } => {
            let ckpt = Checkpoint::parse(&checkpoint)?;
            let creds = RpcAuth {
                cookie_path: rpc_cookie,
                user: rpc_user,
                password: rpc_password,
            }
            .resolve()?;
            let report = cmd_init(
                &state,
                &manifest_url,
                &rpc,
                ckpt,
                creds,
                allow_regtest,
                Duration::from_secs(rpc_timeout_secs.max(1)),
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }

        Command::Request {
            state,
            key_file,
            amount_zats,
        } => {
            let key = TreasuryKey::load_from_file(&key_file, None)?;
            let req = cmd_request(&state, &key, amount_zats)?;
            println!("{}", serde_json::to_string_pretty(&req)?);
        }

        Command::Inventory {
            state,
            key_files,
            rpc,
        } => {
            let keys = load_treasury_keys(&key_files, None)?;
            let creds = rpc.resolve_auth()?;
            let snap = cmd_inventory(&state, &keys, rpc.rpc.as_deref(), creds, rpc.timeout()).await?;
            println!("{}", serde_json::to_string_pretty(&snap)?);
        }

        Command::Plan {
            state,
            key_files,
            cases,
            extended,
            rpc,
        } => {
            let keys = load_treasury_keys(&key_files, None)?;
            let creds = rpc.resolve_auth()?;
            let selected = resolve_case_list(cases, extended);
            let plan = cmd_plan(
                &state,
                &keys,
                &selected,
                rpc.rpc.as_deref(),
                creds,
                rpc.timeout(),
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&plan)?);
        }

        Command::Run {
            state,
            key_files,
            cases,
            extended,
            batches,
            workers,
            poll_interval_ms,
            max_wait_secs,
            stop_after,
            no_offline_matrix,
            rpc,
        } => {
            ensure!(batches >= 1, "--batches must be at least 1");
            let keys = load_treasury_keys(&key_files, None)?;
            let creds = rpc.resolve_auth()?;
            let selected = resolve_case_list(cases, extended);
            let opts = RunOptions {
                workers: workers.max(1),
                poll_interval: Duration::from_millis(poll_interval_ms.max(10)),
                max_wait: Duration::from_secs(max_wait_secs.max(1)),
                batches,
                stop_after: stop_after.into(),
                include_offline_matrix: !no_offline_matrix,
                rpc_timeout: rpc.timeout(),
                ..RunOptions::default()
            };
            let report = cmd_run(
                &state,
                &keys,
                &selected,
                rpc.rpc.as_deref(),
                creds,
                opts,
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }

        Command::Resume {
            state,
            key_files,
            workers,
            poll_interval_ms,
            max_wait_secs,
            no_offline_matrix,
            rpc,
        } => {
            let keys = load_treasury_keys(&key_files, None)?;
            let creds = rpc.resolve_auth()?;
            let opts = RunOptions {
                workers: workers.max(1),
                poll_interval: Duration::from_millis(poll_interval_ms.max(10)),
                max_wait: Duration::from_secs(max_wait_secs.max(1)),
                batches: 0,
                stop_after: StopAfter::Complete,
                include_offline_matrix: !no_offline_matrix,
                rpc_timeout: rpc.timeout(),
                ..RunOptions::default()
            };
            let report = cmd_resume(&state, &keys, rpc.rpc.as_deref(), creds, opts).await?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }

        Command::Matrix {
            state,
            no_offline_checks,
        } => {
            let manifest = cmd_publish_manifest(&state, !no_offline_checks)?;
            println!("{}", serde_json::to_string_pretty(&manifest)?);
        }

        Command::Cases => {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "first_release": FIRST_RELEASE_CASES,
                    "extended_valid": EXTENDED_VALID_CASES,
                    "local_refusal": LOCAL_REFUSAL_CASES,
                }))?
            );
        }

        Command::Fuzz {
            state,
            key_files,
            seed,
            profile,
            duration,
            waves,
            per_wave,
            max_sigs,
            adversarial_probes,
            workers,
            poll_interval_ms,
            max_wait_secs,
            wave_cooldown_ms,
            deep_confirm_depth,
            stop_when_empty,
            no_sweep_rollovers,
            no_ironwood,
            no_mempool_chains,
            with_offline_matrix,
            quiet,
            rpc,
        } => {
            ensure!(per_wave >= 1, "--per-wave must be at least 1");
            // Default to running 24 hours straight when neither `--duration` nor `--waves` is specified!
            let parsed_duration = match (&duration, waves) {
                (Some(spec), _) => parse_duration_spec(spec)?,
                (None, Some(_)) => None,
                (None, None) => Some(Duration::from_secs(86_400)),
            };
            let waves_cap = match waves {
                Some(0) => None,
                other => other,
            };
            let keys = load_treasury_keys(&key_files, None)?;
            let creds = rpc.resolve_auth()?;
            let opts = FuzzOptions {
                seed,
                profile,
                duration: parsed_duration,
                waves: waves_cap,
                per_wave,
                max_sigs_per_tx: max_sigs.clamp(1, 40),
                adversarial_probes,
                workers: workers.max(1),
                poll_interval: Duration::from_millis(poll_interval_ms.max(10)),
                max_wait: Duration::from_secs(max_wait_secs.max(1)),
                wave_cooldown: Duration::from_millis(wave_cooldown_ms),
                deep_confirm_depth: deep_confirm_depth.max(1),
                stop_when_empty,
                sweep_rollovers: !no_sweep_rollovers,
                include_ironwood: !no_ironwood,
                include_mempool_chains: !no_mempool_chains,
                include_offline_matrix: with_offline_matrix,
                quiet,
                rpc_timeout: rpc.timeout(),
            };
            let report = cmd_fuzz(&state, &keys, rpc.rpc.as_deref(), creds, opts).await?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }

        Command::DryFuzz {
            seed,
            profile,
            network,
            count,
            sign_sample,
            max_sigs,
        } => {
            let report = cmd_dry_fuzz(
                seed,
                profile,
                network,
                count,
                sign_sample,
                max_sigs.clamp(1, 40),
            )?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
    }

    Ok(())
}

fn resolve_case_list(cases: Vec<String>, extended: bool) -> Vec<String> {
    if extended {
        EXTENDED_VALID_CASES.iter().map(|s| (*s).to_string()).collect()
    } else if !cases.is_empty() {
        cases
    } else {
        FIRST_RELEASE_CASES.iter().map(|s| (*s).to_string()).collect()
    }
}
