//! Stateful coverage runner orchestrating `init`, `request`, `inventory`, `plan`,
//! `run`, `resume`, and `matrix`.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs::{self, OpenOptions},
    io::Write,
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

use eyre::{ensure, eyre, Result, WrapErr};
use rand_core::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::{sync::Mutex, task::JoinSet};
use zakura_chain::{
    serialization::ZcashDeserializeInto,
    transaction::Transaction,
    transparent::{Address, OutPoint, Output, PqLock, PqOutput, PqParameters, Script},
};

use super::{
    amount,
    cases::{
        build_signed_case_spend, dry_run_provision_case, dry_run_provision_case_spec,
        find_valid_case, provision_case, provision_case_spec, provision_lock,
        quote_case_spend_and_validate_denomination, ConfirmedLegacyCaseCoin, ConfirmedPqCoin,
        DynamicSpendPlan, LockTemplate, ProvisionedCase, ProvisionedCoinSlot, ProvisionedLock,
        ValidSpendPlan, FIRST_RELEASE_CASES,
    },
    coverage::{
        build_coverage_manifest, check_shape_divergence, decode_and_classify, CoverageManifest,
        ManifestOutcome, ManifestRow,
    },
    encode_pq_lock_hex, format_outpoint,
    funding::{
        build_signed_fanout_tx, quote_and_select_funding, FanoutRecipient, FundingQuote,
    },
    fuzz_gen::{
        generate_fuzz_wave, generate_random_pq_lock_template, FuzzGenContext, FuzzProfile,
        FuzzRng, GeneratedFuzzCase,
    },
    inventory::{
        fetch_mempool_spent_outpoints, fetch_tip, snapshot_inventory, verify_controlled_pq_total,
        InventorySnapshot,
    },
    ironwood::{
        build_three_pool_v7_tx, ironwood_action_count, quote_three_pool_v7_fee, IronwoodLedger,
        IronwoodOutputSpec, IronwoodWalletKey, ThreePoolTxRequest,
    },
    keys::{BonsaiSignerStore, TreasuryKey},
    mutations::{
        generate_adversarial_mutations, probe_mutations_against_node, MutationSource, ProbeOutcome,
    },
    parse_outpoint_str,
    rpc::{
        ensure_url_has_no_credentials, fetch_manifest, normalize_block_hash, recheck_fork_identity,
        sanitize_url, verify_fork_identity, Checkpoint, RpcClient, RpcError, DEFAULT_RPC_TIMEOUT,
    },
    state::{
        AttemptInputRef, BatchRecord, CaseExecutionRecord, CaseRunStatus, ConfirmedFeeRecord,
        FundedCaseCoin, JournalLock, ReconciliationReport, ReorgRollbackReport, RunState,
        TrackedUtxo, TxAttemptRecord, TxAttemptStatus, UtxoOrigin,
    },
    traces::{
        append_trace_line, now_unix_ms, raw_bytes_sha256_hex, recheck_expected_rejections,
        write_campaign_status_atomic, CampaignStatusSnapshot, FuzzExpectationSummary,
        LifecycleEvent, LifecycleTracker, RollingCampaignMetrics, TraceVerdict, TxExpectation,
        TxLifecycleState, TxTraceRecord, DEFAULT_DEEP_CONFIRM_DEPTH,
    },
    BuiltTxResult, NetworkMode, OutputKind,
};

/// Public payment request emitted by `bonsai-fuzz request`.
///
/// Strictly contains ONLY public fields — never secrets, key paths, RPC URLs, or cookies.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaymentRequest {
    /// Payment request format version (`1`).
    pub version: u32,
    /// Public Testnet/fork transparent receive address.
    pub address: String,
    /// Public fork manifest URL.
    pub manifest_url: String,
    /// Fork generation integer.
    pub generation: u64,
    /// Hex-encoded 4-byte fork network magic.
    pub magic: String,
    /// Trusted post-fork checkpoint height.
    pub checkpoint_height: u32,
    /// Trusted post-fork checkpoint block hash.
    pub checkpoint_hash: String,
    /// Optional requested funding amount in zatoshis.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub amount_zats: Option<i64>,
}

/// Output returned by `cmd_init`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InitReport {
    /// State directory path.
    pub state_dir: String,
    /// Fork generation.
    pub generation: u64,
    /// Fork network name.
    pub network_name: String,
    /// Network magic hex.
    pub magic: String,
    /// Verified seed height and hash.
    pub seed: String,
    /// Verified post-fork checkpoint.
    pub checkpoint: String,
    /// Verified node tip height.
    pub tip_height: u32,
    /// Node build string.
    pub node_build: String,
    /// Builder revision string.
    pub builder_revision: String,
    /// Whether this directory was already initialized for the same generation.
    pub already_initialized: bool,
}

/// Per-case quote entry in `PlanReport`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CaseQuoteSummary {
    /// Case ID.
    pub case_id: String,
    /// Number of PQ coins funded for this case.
    pub pq_coins: usize,
    /// Number of legacy coins funded for this case.
    pub legacy_coins: usize,
    /// Total denomination funded into this case's coins.
    pub funding_value_zats: i64,
    /// Pre-quoted conventional spend fee paid out of this case's assigned coins.
    pub quoted_spend_fee_zats: i64,
}

/// Output returned by `cmd_plan`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PlanReport {
    /// Fork generation.
    pub generation: u64,
    /// Active tip height at quote time.
    pub tip_height: u32,
    /// Active tip hash at quote time.
    pub tip_hash: String,
    /// Return/change address that will receive change and case returns.
    pub return_address: String,
    /// Whether `return_address` is already locked in `state.json`.
    pub return_address_persisted: bool,
    /// Planned cases and their pre-funding spend quotes.
    pub cases: Vec<CaseQuoteSummary>,
    /// Fanout funding quote (including shortfall / estimate markers when underfunded).
    pub funding_quote: FundingQuote,
}

/// Optional early-stop point used for deterministic restart/crash-recovery testing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum StopAfter {
    /// Run to full confirmation and reconciliation.
    #[default]
    Complete,
    /// Stop right after submitting the batch fanout transaction (before confirmation).
    FanoutSubmit,
    /// Stop right after signing and persisting the first case spend (before broadcast).
    SpendSign,
}

/// Runtime options for `cmd_run` and `cmd_resume`.
#[derive(Clone, Debug)]
pub struct RunOptions {
    /// Maximum concurrent case-spend workers on disjoint reservations (default 2).
    pub workers: usize,
    /// Confirmation poll interval.
    pub poll_interval: Duration,
    /// Maximum wait time for a transaction confirmation before returning an error.
    pub max_wait: Duration,
    /// Number of batches to execute in `cmd_run` (default 1; set 2 to prove return reuse).
    pub batches: usize,
    /// Optional early-stop hook for restart testing.
    pub stop_after: StopAfter,
    /// Whether to run offline local-refusal & block-fixture checks when publishing `manifest.json`.
    pub include_offline_matrix: bool,
    /// HTTP/RPC timeout.
    pub rpc_timeout: Duration,
    /// Number of adversarial invalid-tx mutation probes to send per signed case before valid broadcast (`0` = disabled).
    pub adversarial_probes: usize,
    /// Deterministic seed mixed into adversarial mutation probes.
    pub probe_seed: u64,
}

impl Default for RunOptions {
    fn default() -> Self {
        Self {
            workers: 2,
            poll_interval: Duration::from_millis(500),
            max_wait: Duration::from_secs(300),
            batches: 1,
            stop_after: StopAfter::Complete,
            include_offline_matrix: true,
            rpc_timeout: DEFAULT_RPC_TIMEOUT,
            adversarial_probes: 0,
            probe_seed: 0,
        }
    }
}

/// Options for live randomized Testnet-fork fuzzing (`bonsai-fuzz fuzz`).
///
/// By default runs a continuous **24-hour** campaign (`duration: Some(Duration::from_secs(86_400))`,
/// `waves: None`) rotating across all weird PQ script ASTs, threshold/boundary slammers,
/// unmined PQ mempool dependency chains, 3-pool Ironwood cross-pool transactions, ZIP 233 NSM
/// burns, and 54 live adversarial mutation classes with continuous multi-block lifecycle follow-through!
#[derive(Clone, Debug)]
pub struct FuzzOptions {
    /// Optional deterministic seed (`None` chooses a fresh OS-random seed and prints it).
    pub seed: Option<u64>,
    /// Fuzzing profile (`chaos`, `script-ast`, `threshold-zoo`, `boundary-slammer`, `topology-zoo`, `ironwood-crosspool`).
    pub profile: FuzzProfile,
    /// Target campaign wall-clock duration (`Some(24h)` by default; `None` = run until `waves` or interrupted).
    pub duration: Option<Duration>,
    /// Optional maximum number of fanout+spend fuzz waves (`None` = unlimited until `duration` expires).
    pub waves: Option<usize>,
    /// Target number of crazy transactions per wave (auto-packed to fit current balance).
    pub per_wave: usize,
    /// Cap on total Bonsai signatures per generated transaction (`1..=40`, default `20`).
    pub max_sigs_per_tx: usize,
    /// Mutated invalid transactions probed against live `sendrawtransaction` per case (`0` = disabled).
    pub adversarial_probes: usize,
    /// Concurrent case-spend workers per wave.
    pub workers: usize,
    /// Confirmation polling interval.
    pub poll_interval: Duration,
    /// Maximum wait time per tx confirmation.
    pub max_wait: Duration,
    /// Pause between completed waves during long campaigns (default 1s; `Duration::ZERO` for max speed).
    pub wave_cooldown: Duration,
    /// Active confirmation depth watched by [`LifecycleTracker`] to detect post-mining reorgs (default 3).
    pub deep_confirm_depth: u32,
    /// If true, stop immediately when balance drops below 1 case instead of waiting for top-up refill.
    pub stop_when_empty: bool,
    /// Whether to automatically sweep/chain confirmed `CaseRollover` PQ UTXOs in later waves.
    pub sweep_rollovers: bool,
    /// Whether to exercise Shielded Ironwood <-> Legacy <-> PQ Transparent cross-pool transactions!
    pub include_ironwood: bool,
    /// Whether to fire unmined PQ parent->child->grandchild mempool dependency chains (Zakura #2965)!
    pub include_mempool_chains: bool,
    /// Whether to run offline refusal/block-fixture matrix checks when publishing `manifest.json`.
    pub include_offline_matrix: bool,
    /// Suppress periodic stderr heartbeat progress lines during long campaigns.
    pub quiet: bool,
    /// Per-request RPC timeout.
    pub rpc_timeout: Duration,
}

impl Default for FuzzOptions {
    fn default() -> Self {
        Self {
            seed: None,
            profile: FuzzProfile::Chaos,
            duration: Some(Duration::from_secs(86_400)), // 24 hours straight by default!
            waves: None,
            per_wave: 4,
            max_sigs_per_tx: 20,
            adversarial_probes: 8,
            workers: 2,
            poll_interval: Duration::from_millis(500),
            max_wait: Duration::from_secs(300),
            wave_cooldown: Duration::from_secs(1),
            deep_confirm_depth: DEFAULT_DEEP_CONFIRM_DEPTH,
            stop_when_empty: false,
            sweep_rollovers: true,
            include_ironwood: true,
            include_mempool_chains: true,
            include_offline_matrix: false,
            quiet: false,
            rpc_timeout: DEFAULT_RPC_TIMEOUT,
        }
    }
}

/// Summary report emitted by `bonsai-fuzz fuzz`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FuzzReport {
    /// Master deterministic seed used for this fuzz run (re-pass `--seed` to reproduce!).
    pub seed: u64,
    /// Fuzz profile used.
    pub profile: String,
    /// Fork generation.
    pub generation: u64,
    /// Persisted return address.
    pub return_address: String,
    /// Total elapsed wall-clock seconds for this fuzz campaign.
    pub elapsed_secs: u64,
    /// Target duration in seconds (`None` if wave-bounded or indefinite).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_duration_secs: Option<u64>,
    /// Number of fuzz waves executed in this invocation.
    pub waves_executed: usize,
    /// Number of crazy generated/sweep transactions confirmed in this invocation.
    pub cases_confirmed: usize,
    /// Number of confirmed multi-hop PQ rollover sweep transactions.
    pub rollover_sweeps_confirmed: usize,
    /// Number of confirmed unmined PQ parent->child->grandchild mempool chain transactions!
    pub mempool_chain_txs_confirmed: usize,
    /// Number of confirmed Ironwood shielded / 3-pool cross-pool transactions!
    pub ironwood_txs_confirmed: usize,
    /// Distinct Ironwood cross-pool interaction kinds confirmed.
    pub ironwood_scenarios_exercised: BTreeMap<String, usize>,
    /// Number of unique `coverage_id` wire shapes observed across confirmed cases.
    pub unique_coverage_ids: usize,
    /// Histogram of fuzz feature tags exercised across confirmed cases.
    pub feature_histogram: BTreeMap<String, usize>,
    /// Total adversarial invalid-tx probes submitted to live `sendrawtransaction`.
    pub adversarial_probes_sent: usize,
    /// Probes cleanly rejected by the node as expected.
    pub adversarial_probes_rejected: usize,
    /// Critical anomalies (e.g. node accepted an invalid tx or transport/crash error!).
    pub adversarial_anomalies: Vec<ProbeOutcome>,
    /// Per-mutation-kind rejection counts.
    pub probe_histogram: BTreeMap<String, usize>,
    /// Transient wave/tx errors recovered without terminating the campaign.
    pub recovered_wave_errors: usize,
    /// Expectation-vs-observed verdicts, full lifecycle outcomes, and latency statistics!
    pub expectations: FuzzExpectationSummary,
    /// Why fuzzing stopped (`"completed_duration"`, `"completed_waves"`, `"stopped_signal"`, `"balance_below_min_case"`, `"stopped_fork_changed"`).
    pub stop_reason: String,
    /// Exact 3-pool + NSM zatoshi reconciliation at the active tip.
    pub reconciliation: ReconciliationReport,
    /// Append-only fuzz event log path.
    pub fuzz_log_path: String,
    /// Append-only full transaction expectations & timing traces log path.
    pub traces_path: String,
    /// Append-only transaction lifecycle transitions log path (`fuzz-lifecycle.jsonl`).
    pub lifecycle_path: String,
    /// Atomically updated live campaign dashboard path (`campaign-status.json`).
    pub campaign_status_path: String,
    /// Append-only critical findings file path (created when anomalies occur).
    pub findings_path: String,
    /// Published manifest path.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manifest_path: Option<String>,
}

/// Summary report emitted by offline `bonsai-fuzz dry-fuzz` (zero RPC, zero funds!).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DryFuzzReport {
    /// Master seed used.
    pub seed: u64,
    /// Profile used.
    pub profile: String,
    /// Network mode used.
    pub network: NetworkMode,
    /// Number of crazy transactions generated and verified via `zcash_script::pq::eval_script` + relay checks.
    pub generated_and_verified: usize,
    /// Number of sampled transactions fully signed with real Bonsai keys and verified via `zakura-script`.
    pub real_bonsai_signed_and_verified: usize,
    /// Total locally-verified-invalid adversarial mutations generated across the real-signed sample.
    pub adversarial_mutations_generated: usize,
    /// Distinct mutation classes verified invalid.
    pub distinct_mutation_kinds: usize,
    /// Histogram of fuzz feature tags exercised.
    pub feature_histogram: BTreeMap<String, usize>,
    /// Min/max quoted spend fees and serialized sizes observed.
    pub min_fee_zats: i64,
    /// Maximum quoted spend fee observed.
    pub max_fee_zats: i64,
}

/// Output returned by `cmd_run` and `cmd_resume`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RunReport {
    /// Fork generation.
    pub generation: u64,
    /// Persisted return address.
    pub return_address: String,
    /// Any reorg rollback performed during startup/resume.
    pub reorg_rollback: ReorgRollbackReport,
    /// Summary of batches in the journal.
    pub batches_total: usize,
    /// Confirmed fanout txids.
    pub fanout_txids: Vec<String>,
    /// Confirmed case spend txids (`instance_id -> txid`).
    pub confirmed_case_txids: HashMap<String, String>,
    /// Reconciliation report at the active tip.
    pub reconciliation: ReconciliationReport,
    /// Path to published `manifest.json` (if written).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manifest_path: Option<String>,
    /// Early-stop reason if `StopAfter` triggered.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stopped_early: Option<String>,
}

/// Initializes `<state_dir>` against `--manifest-url`, `--rpc`, and `--checkpoint`.
pub async fn cmd_init(
    state_dir: &Path,
    manifest_url: &str,
    rpc_url: &str,
    checkpoint: Checkpoint,
    rpc_credentials: Option<(String, String)>,
    allow_regtest: bool,
    timeout: Duration,
) -> Result<InitReport> {
    ensure_url_has_no_credentials(manifest_url)
        .wrap_err("manifest URL must be public and contain no credentials")?;
    let manifest = fetch_manifest(manifest_url, timeout).await?;
    let rpc = RpcClient::new(rpc_url, rpc_credentials, timeout)?;
    let verified = verify_fork_identity(&manifest, &checkpoint, &rpc, allow_regtest).await?;

    if RunState::state_path(state_dir).exists() {
        let existing = RunState::load(state_dir)?;
        ensure!(
            existing.manifest.network.generation == manifest.network.generation
                && existing.manifest.network.magic == manifest.network.magic
                && existing.manifest.network.name == manifest.network.name
                && existing.manifest.network.kind == manifest.network.kind
                && existing.manifest.network.nu8_height == manifest.network.nu8_height
                && existing.manifest.seed.height == manifest.seed.height
                && existing.manifest.seed.hash == manifest.seed.hash
                && existing.checkpoint == checkpoint,
            "refusing to adopt a different fork generation or checkpoint in existing state directory {} \
             (existing gen {}, checkpoint {}:{}; requested gen {}, checkpoint {}:{})",
            state_dir.display(),
            existing.manifest.network.generation,
            existing.checkpoint.height,
            existing.checkpoint.hash,
            manifest.network.generation,
            checkpoint.height,
            checkpoint.hash
        );
        return Ok(InitReport {
            state_dir: state_dir.display().to_string(),
            generation: existing.manifest.network.generation,
            network_name: existing.manifest.network.name,
            magic: existing.manifest.network.magic,
            seed: format!(
                "{}:{}",
                existing.manifest.seed.height, existing.manifest.seed.hash
            ),
            checkpoint: format!("{}:{}", existing.checkpoint.height, existing.checkpoint.hash),
            tip_height: verified.tip_height,
            node_build: existing.node_build,
            builder_revision: existing.builder_revision,
            already_initialized: true,
        });
    }

    let state = RunState::new(
        manifest_url.to_string(),
        manifest.clone(),
        checkpoint.clone(),
        sanitize_url(rpc_url),
        verified.network_mode,
        allow_regtest,
        verified.node_build.clone(),
    );
    let _ = BonsaiSignerStore::open(state_dir)?;
    state.save(state_dir)?;

    Ok(InitReport {
        state_dir: state_dir.display().to_string(),
        generation: manifest.network.generation,
        network_name: manifest.network.name,
        magic: manifest.network.magic,
        seed: format!("{}:{}", manifest.seed.height, manifest.seed.hash),
        checkpoint: format!("{}:{}", checkpoint.height, checkpoint.hash),
        tip_height: verified.tip_height,
        node_build: verified.node_build,
        builder_revision: state.builder_revision,
        already_initialized: false,
    })
}

/// Produces a public-only [`PaymentRequest`] for the given treasury key and initialized run state.
pub fn cmd_request(
    state_dir: &Path,
    key: &TreasuryKey,
    amount_zats: Option<i64>,
) -> Result<PaymentRequest> {
    let state = RunState::load(state_dir)?;
    ensure!(
        key.network() == state.network,
        "key network {} does not match initialized state network {}",
        key.network(),
        state.network
    );
    ensure_url_has_no_credentials(&state.manifest_url)?;
    if let Some(amt) = amount_zats {
        ensure!(amt > 0, "requested amount_zats must be positive, got {amt}");
    }
    Ok(PaymentRequest {
        version: 1,
        address: key.address_string(),
        manifest_url: state.manifest_url,
        generation: state.manifest.network.generation,
        magic: state.manifest.network.magic,
        checkpoint_height: state.checkpoint.height,
        checkpoint_hash: state.checkpoint.hash,
        amount_zats,
    })
}

/// Queries tip-consistent verified inventory for `treasury_keys`.
pub async fn cmd_inventory(
    state_dir: &Path,
    treasury_keys: &[TreasuryKey],
    rpc_url_override: Option<&str>,
    rpc_credentials: Option<(String, String)>,
    timeout: Duration,
) -> Result<InventorySnapshot> {
    let state = RunState::load(state_dir)?;
    validate_keys_network(treasury_keys, state.network)?;
    let rpc_url = rpc_url_override.unwrap_or(&state.rpc_url);
    let rpc = RpcClient::new(rpc_url, rpc_credentials, timeout)?;
    let _ = recheck_fork_identity(
        &state.manifest_url,
        &state.manifest,
        &state.checkpoint,
        &rpc,
        state.allow_regtest,
        timeout,
    )
    .await?;

    snapshot_inventory(&rpc, &state, treasury_keys).await
}

/// Quotes a batch of `case_ids` against current verified inventory without writing private keys
/// or submitting any transactions.
pub async fn cmd_plan(
    state_dir: &Path,
    treasury_keys: &[TreasuryKey],
    case_ids: &[String],
    rpc_url_override: Option<&str>,
    rpc_credentials: Option<(String, String)>,
    timeout: Duration,
) -> Result<PlanReport> {
    let state = RunState::load(state_dir)?;
    validate_keys_network(treasury_keys, state.network)?;
    let rpc_url = rpc_url_override.unwrap_or(&state.rpc_url);
    let rpc = RpcClient::new(rpc_url, rpc_credentials, timeout)?;
    let _ = recheck_fork_identity(
        &state.manifest_url,
        &state.manifest,
        &state.checkpoint,
        &rpc,
        state.allow_regtest,
        timeout,
    )
    .await?;

    let inv = snapshot_inventory(&rpc, &state, treasury_keys).await?;
    let (return_addr, persisted) = resolve_return_address(&state, treasury_keys)?;

    let cases_to_plan: Vec<String> = if case_ids.is_empty() {
        FIRST_RELEASE_CASES.iter().map(|s| (*s).to_string()).collect()
    } else {
        case_ids.to_vec()
    };

    let mut recipients = Vec::new();
    let mut case_summaries = Vec::new();
    let mut ordinal = 0usize;

    for (idx, cid) in cases_to_plan.iter().enumerate() {
        let prov = dry_run_provision_case(
            cid,
            &format!("quote-{idx}-{cid}"),
            state.network,
            &return_addr,
        )?;
        let mut pq_cnt = 0usize;
        let mut leg_cnt = 0usize;
        let mut val_sum = 0i64;
        for slot in &prov.coin_slots {
            val_sum = val_sum
                .checked_add(slot.value_zats)
                .ok_or_else(|| eyre!("case funding value overflow"))?;
            if let Some(lock_idx) = slot.lock_index {
                pq_cnt += 1;
                recipients.push(FanoutRecipient::Pq {
                    ordinal,
                    value_zats: slot.value_zats,
                    lock: prov.locks[lock_idx].pq_lock()?,
                });
            } else {
                leg_cnt += 1;
                recipients.push(FanoutRecipient::Legacy {
                    ordinal,
                    value_zats: slot.value_zats,
                    address: return_addr,
                });
            }
            ordinal += 1;
        }
        case_summaries.push(CaseQuoteSummary {
            case_id: cid.clone(),
            pq_coins: pq_cnt,
            legacy_coins: leg_cnt,
            funding_value_zats: val_sum,
            quoted_spend_fee_zats: prov.quoted_spend_fee_zats,
        });
    }

    let funding_quote = quote_and_select_funding(&inv.eligible_coins, &recipients, &return_addr)?;

    Ok(PlanReport {
        generation: state.manifest.network.generation,
        tip_height: inv.tip_height,
        tip_hash: inv.tip_hash,
        return_address: return_addr.to_string(),
        return_address_persisted: persisted,
        cases: case_summaries,
        funding_quote,
    })
}

/// Runs one or more funded batches, creating durable reservations, private Bonsai signers,
/// signed transactions, concurrent case spends, confirmation byte checks, and reconciliation.
pub async fn cmd_run(
    state_dir: &Path,
    treasury_keys: &[TreasuryKey],
    case_ids: &[String],
    rpc_url_override: Option<&str>,
    rpc_credentials: Option<(String, String)>,
    options: RunOptions,
) -> Result<RunReport> {
    ensure!(
        RunState::state_path(state_dir).exists(),
        "state directory {} is not initialized; run `bonsai-fuzz init` first",
        state_dir.display()
    );
    let _lock = JournalLock::acquire(state_dir)?;
    let mut state = RunState::load(state_dir)?;
    validate_keys_network(treasury_keys, state.network)?;
    let rpc_url = rpc_url_override
        .map(ToString::to_string)
        .unwrap_or_else(|| state.rpc_url.clone());
    let rpc = RpcClient::new(&rpc_url, rpc_credentials, options.rpc_timeout)?;

    // 1. Recheck fork identity & checkpoint BEFORE any signing or broadcast.
    let _ = recheck_fork_identity(
        &state.manifest_url,
        &state.manifest,
        &state.checkpoint,
        &rpc,
        state.allow_regtest,
        options.rpc_timeout,
    )
    .await?;

    // 2. Sync durable signer counts from `<state>/private/signers` into the monotonic ledger
    //    so even a crash mid-signing preserves exact counts.
    let signer_store = BonsaiSignerStore::open(state_dir)?;
    sync_signer_ledger_from_store(&mut state, &signer_store);

    // 3. Reconcile any reorgs above the checkpoint.
    let reorg_rollback = reconcile_reorgs_against_node(&mut state, &rpc).await?;
    if !reorg_rollback.disconnected_blocks.is_empty() {
        state.save(state_dir)?;
    }

    // 4. Verify required treasury keys for any pending unsigned work BEFORE mutating return_address.
    ensure_required_keys_present(&state, treasury_keys)?;

    // 5. Resolve return address (do NOT lock into state.json until funding pre-check passes if no batches exist).
    let (return_addr, _) = resolve_return_address(&state, treasury_keys)?;
    let cases_to_run: Vec<String> = if case_ids.is_empty() {
        FIRST_RELEASE_CASES.iter().map(|s| (*s).to_string()).collect()
    } else {
        case_ids.to_vec()
    };

    // If this is a brand-new run (`batches.is_empty() && options.batches > 0`), validate case IDs
    // and check funding BEFORE persisting `return_address` / `opening_owned_zats` so an underfunded
    // first `run` leaves `state.json` unlocked and submits zero transactions!
    if state.batches.is_empty() && options.batches > 0 {
        for cid in &cases_to_run {
            let _ = find_valid_case(cid)?;
        }
        let pre_inv = snapshot_inventory(&rpc, &state, treasury_keys).await?;
        check_dry_run_fundable(&pre_inv, &cases_to_run, state.network, &return_addr, "batch-0001")?;
    }

    if state.return_address.is_none() {
        state.return_address = Some(return_addr.to_string());
    }
    for k in treasury_keys {
        let addr = k.address_string();
        if !state.known_owner_addresses.contains(&addr) {
            state.known_owner_addresses.push(addr);
        }
    }

    // 6. Sync opening balance / external receipts from live verified inventory.
    sync_external_receipts(&mut state, &rpc, treasury_keys).await?;
    state.save(state_dir)?;

    // 7. Drive any incomplete existing batches first.
    let state_arc = Arc::new(Mutex::new(state));
    if let Some(stopped) = drive_pending_batches(
        state_dir,
        &state_arc,
        &rpc,
        treasury_keys,
        &signer_store,
        &options,
    )
    .await?
    {
        return finalize_run_report(
            state_dir,
            &state_arc,
            &rpc,
            treasury_keys,
            reorg_rollback,
            Some(stopped),
            &options,
        )
        .await;
    }

    // 8. Plan and execute `options.batches` new batches.
    for _batch_round in 0..options.batches {
        // Refresh inventory and external receipts before planning this batch.
        let (inv, batch_id, network, ret_addr) = {
            let mut st = state_arc.lock().await;
            let inv = snapshot_inventory(&rpc, &st, treasury_keys).await?;
            record_external_utxos_from_snapshot(&mut st, &inv);
            let seq = st.next_batch_seq;
            st.next_batch_seq = seq.saturating_add(1);
            let ret_str = st
                .return_address
                .clone()
                .ok_or_else(|| eyre!("missing persisted return_address"))?;
            let ret: Address = ret_str.parse().wrap_err("parsing persisted return_address")?;
            (inv, format!("batch-{seq:04}"), st.network, ret)
        };

        // Pre-validate every requested case ID before provisioning keys.
        for cid in &cases_to_run {
            let _ = find_valid_case(cid)?;
        }

        // First dry-run quote against actual eligible UTXOs BEFORE creating permanent signer files
        // or reservations, so underfunded runs leave zero clutter and submit zero transactions!
        check_dry_run_fundable(&inv, &cases_to_run, network, &ret_addr, &batch_id)?;

        // Now generate durable private Bonsai signer material BEFORE paying commitments!
        let mut provisioned_cases = Vec::with_capacity(cases_to_run.len());
        let mut recipients = Vec::new();
        let mut ordinal = 0usize;
        for (idx, cid) in cases_to_run.iter().enumerate() {
            let instance_id = format!("{batch_id}-{idx:02}-{cid}");
            let mut prov = provision_case(cid, &instance_id, network, &ret_addr, &signer_store)?;
            for slot in &mut prov.coin_slots {
                slot.fanout_ordinal = Some(ordinal);
                if let Some(lidx) = slot.lock_index {
                    recipients.push(FanoutRecipient::Pq {
                        ordinal,
                        value_zats: slot.value_zats,
                        lock: prov.locks[lidx].pq_lock()?,
                    });
                } else {
                    recipients.push(FanoutRecipient::Legacy {
                        ordinal,
                        value_zats: slot.value_zats,
                        address: ret_addr,
                    });
                }
                ordinal += 1;
            }
            provisioned_cases.push(prov);
        }

        // Requote with actual provisioned locks & eligible coins.
        let quote = quote_and_select_funding(&inv.eligible_coins, &recipients, &ret_addr)?;
        ensure!(
            quote.shortfall_zats == 0
                && quote.unfundable_reason.is_none()
                && !quote.selected_coins.is_empty(),
            "insufficient funds on requote for {batch_id}: required {} zats, available {} zats, shortfall {} zats",
            quote.required_zats,
            quote.available_zats,
            quote.shortfall_zats
        );

        let fanout_inputs: Vec<AttemptInputRef> = quote
            .selected_coins
            .iter()
            .map(|c| AttemptInputRef {
                outpoint: format_outpoint(&c.outpoint),
                kind: OutputKind::Legacy,
                value_zats: c.value_zats,
                locking_hex: hex::encode(&c.script_pubkey),
                owner_address: c.owner_address.clone(),
            })
            .collect();

        // Atomically reserve fanout inputs and persist the batch plan BEFORE signing.
        {
            let mut st = state_arc.lock().await;
            st.reserve_inputs_atomic(&batch_id, &fanout_inputs)?;
            for prov in &provisioned_cases {
                for lock in &prov.locks {
                    for (sid, pk) in lock.signer_ids.iter().zip(&lock.public_keys_hex) {
                        st.record_signer_charge(
                            sid,
                            pk,
                            0,
                            super::keys::BONSAI_REGULAR_SIGNING_BUDGET,
                        );
                    }
                }
                for rl in prov.all_rollover_locks() {
                    for (sid, pk) in rl.signer_ids.iter().zip(&rl.public_keys_hex) {
                        st.record_signer_charge(
                            sid,
                            pk,
                            0,
                            super::keys::BONSAI_REGULAR_SIGNING_BUDGET,
                        );
                    }
                }
            }

            let case_records: Vec<CaseExecutionRecord> = provisioned_cases
                .into_iter()
                .map(|provisioned| CaseExecutionRecord {
                    provisioned,
                    status: CaseRunStatus::PendingFunding,
                    funded_coins: Vec::new(),
                    attempts: Vec::new(),
                    decoded_coverage: None,
                    shape_divergences: Vec::new(),
                })
                .collect();

            st.batches.push(BatchRecord {
                batch_id: batch_id.clone(),
                fanout: TxAttemptRecord {
                    attempt_id: format!("{batch_id}-fanout-1"),
                    status: TxAttemptStatus::Planned,
                    inputs: fanout_inputs,
                    built_tx: None,
                    expiry_height: 0,
                    confirmed_block_hash: None,
                    confirmed_height: None,
                    conflict_txid: None,
                    last_note: None,
                },
                cases: case_records,
            });
            st.save(state_dir)?;
        }

        if let Some(stopped) = drive_pending_batches(
            state_dir,
            &state_arc,
            &rpc,
            treasury_keys,
            &signer_store,
            &options,
        )
        .await?
        {
            return finalize_run_report(
                state_dir,
                &state_arc,
                &rpc,
                treasury_keys,
                reorg_rollback,
                Some(stopped),
                &options,
            )
            .await;
        }
    }

    finalize_run_report(
        state_dir,
        &state_arc,
        &rpc,
        treasury_keys,
        reorg_rollback,
        None,
        &options,
    )
    .await
}

/// Resumes an existing run state directory after restart, crash, RPC timeout, or reorg.
///
/// Preserves the persisted `return_address`, rechecks fork identity/checkpoint, rolls back
/// disconnected blocks above the checkpoint, checks required treasury keys without releasing
/// reservations, and completes pending fanouts and case spends.
pub async fn cmd_resume(
    state_dir: &Path,
    treasury_keys: &[TreasuryKey],
    rpc_url_override: Option<&str>,
    rpc_credentials: Option<(String, String)>,
    options: RunOptions,
) -> Result<RunReport> {
    let mut resume_opts = options;
    resume_opts.batches = 0; // resume only completes pending work without creating new batches.
    cmd_run(
        state_dir,
        treasury_keys,
        &[],
        rpc_url_override,
        rpc_credentials,
        resume_opts,
    )
    .await
}

/// Publishes the full coverage manifest (`<state>/manifest.json`) including offline local
/// refusals, miner-only block fixtures, rule-filtered matrix rows, and live confirmed evidence.
pub fn cmd_publish_manifest(
    state_dir: &Path,
    include_offline_checks: bool,
) -> Result<CoverageManifest> {
    let state = RunState::load(state_dir)?;
    let manifest = build_manifest_from_state(&state, include_offline_checks)?;
    write_manifest_file(state_dir, &manifest)?;
    Ok(manifest)
}

fn validate_keys_network(keys: &[TreasuryKey], expected: super::NetworkMode) -> Result<()> {
    for k in keys {
        ensure!(
            k.network() == expected,
            "treasury key {} is for {}, expected {}",
            k.address_string(),
            k.network(),
            expected
        );
    }
    Ok(())
}

fn resolve_return_address(state: &RunState, keys: &[TreasuryKey]) -> Result<(Address, bool)> {
    if let Some(persisted) = &state.return_address {
        let addr: Address = persisted
            .parse()
            .wrap_err_with(|| format!("parsing persisted return address {persisted}"))?;
        return Ok((addr, true));
    }
    let first = keys
        .first()
        .ok_or_else(|| eyre!("at least one treasury key is required"))?;
    Ok((first.address(), false))
}

fn ensure_required_keys_present(state: &RunState, supplied: &[TreasuryKey]) -> Result<()> {
    let supplied_addrs: HashSet<String> = supplied.iter().map(TreasuryKey::address_string).collect();
    let missing: Vec<String> = state
        .required_treasury_addresses_for_pending()
        .into_iter()
        .filter(|addr| !supplied_addrs.contains(addr))
        .collect();
    ensure!(
        missing.is_empty(),
        "missing required treasury key(s) for pending work (reservations preserved): {}",
        missing.join(", ")
    );
    Ok(())
}

/// Queries the node for every recorded height > checkpoint and rolls back disconnected blocks.
async fn reconcile_reorgs_against_node(
    state: &mut RunState,
    rpc: &RpcClient,
) -> Result<ReorgRollbackReport> {
    let ckpt_h = state.checkpoint.height;
    let mut heights: HashSet<u32> = HashSet::new();
    for u in state.tracked_utxos.values() {
        if u.created_height > ckpt_h {
            heights.insert(u.created_height);
        }
        if let Some(sh) = u.spent_height {
            if sh > ckpt_h {
                heights.insert(sh);
            }
        }
    }
    for f in state.confirmed_fees.values() {
        if f.height > ckpt_h {
            heights.insert(f.height);
        }
    }
    for b in &state.batches {
        if let Some(h) = b.fanout.confirmed_height {
            if h > ckpt_h {
                heights.insert(h);
            }
        }
        for c in &b.cases {
            for a in &c.attempts {
                if let Some(h) = a.confirmed_height {
                    if h > ckpt_h {
                        heights.insert(h);
                    }
                }
            }
        }
    }

    if heights.is_empty() {
        return Ok(ReorgRollbackReport::default());
    }

    let mut active_hashes: HashMap<u32, String> = HashMap::new();
    for h in heights {
        match rpc.call("getblockhash", json!([h])).await {
            Ok(val) => {
                let s = val
                    .as_str()
                    .ok_or_else(|| eyre!("getblockhash({h}) returned non-string"))?;
                active_hashes.insert(h, normalize_block_hash(s)?);
            }
            // Only treat deterministic height-out-of-range (`-8`) as a shorter reorged chain;
            // propagate transient transport/timeout/HTTP errors so we never falsely roll back!
            Err(RpcError::JsonRpc { code: -8, .. }) => {}
            Err(err) => {
                return Err(eyre!(
                    "RPC error while checking block height {h} for reorgs (aborting without rollback): {err}"
                ));
            }
        }
    }

    Ok(state.rollback_disconnected_blocks(|h, bh| {
        active_hashes
            .get(&h)
            .is_some_and(|active| active == bh)
    }))
}

fn sync_signer_ledger_from_store(state: &mut RunState, signer_store: &BonsaiSignerStore) {
    let entries: Vec<(String, String, u64)> = state
        .signer_ledger
        .values()
        .map(|e| (e.signer_id.clone(), e.public_key_hex.clone(), e.budget_limit))
        .collect();
    for (sid, pk, budget) in entries {
        if let Ok(disk_count) = signer_store.signatures_issued(&sid) {
            state.record_signer_charge(&sid, &pk, disk_count, budget);
        }
    }
}

fn check_dry_run_fundable(
    inv: &InventorySnapshot,
    cases_to_run: &[String],
    network: super::NetworkMode,
    ret_addr: &Address,
    batch_id: &str,
) -> Result<()> {
    let mut dry_recipients = Vec::new();
    let mut ord = 0usize;
    for (idx, cid) in cases_to_run.iter().enumerate() {
        let prov = dry_run_provision_case(cid, &format!("pre-{idx}-{cid}"), network, ret_addr)?;
        for slot in &prov.coin_slots {
            if let Some(lidx) = slot.lock_index {
                dry_recipients.push(FanoutRecipient::Pq {
                    ordinal: ord,
                    value_zats: slot.value_zats,
                    lock: prov.locks[lidx].pq_lock()?,
                });
            } else {
                dry_recipients.push(FanoutRecipient::Legacy {
                    ordinal: ord,
                    value_zats: slot.value_zats,
                    address: *ret_addr,
                });
            }
            ord += 1;
        }
    }
    let quote = quote_and_select_funding(&inv.eligible_coins, &dry_recipients, ret_addr)?;
    if let Some(reason) = &quote.unfundable_reason {
        return Err(eyre!(
            "unfundable layout for {batch_id}: {reason} (required={} zats, available={} zats, shortfall={} zats)",
            quote.required_zats,
            quote.available_zats,
            quote.shortfall_zats
        ));
    }
    ensure!(
        quote.shortfall_zats == 0 && !quote.selected_coins.is_empty(),
        "insufficient funds for {batch_id}: required {} zats, available {} zats, shortfall {} zats (submitted 0 transactions)",
        quote.required_zats,
        quote.available_zats,
        quote.shortfall_zats
    );
    Ok(())
}

async fn sync_external_receipts(
    state: &mut RunState,
    rpc: &RpcClient,
    treasury_keys: &[TreasuryKey],
) -> Result<()> {
    let inv = snapshot_inventory(rpc, state, treasury_keys).await?;
    record_external_utxos_from_snapshot(state, &inv);
    Ok(())
}

fn record_external_utxos_from_snapshot(state: &mut RunState, inv: &InventorySnapshot) {
    // Collect txids created by our own run so we never misclassify change/returns as external receipts.
    let mut own_txids: HashSet<String> = HashSet::new();
    for b in &state.batches {
        if let Some(tx) = &b.fanout.built_tx {
            own_txids.insert(tx.txid.clone());
        }
        for c in &b.cases {
            for a in &c.attempts {
                if let Some(tx) = &a.built_tx {
                    own_txids.insert(tx.txid.clone());
                }
            }
        }
    }

    let is_first_opening = state.opening_owned_zats.is_none();
    let mut opening_sum: i64 = 0;

    for coin in &inv.all_verified_legacy_coins {
        let op = format_outpoint(&coin.outpoint);
        let txid = coin.outpoint.hash.to_string();
        if !state.tracked_utxos.contains_key(&op) && !own_txids.contains(&txid) {
            state.credit_utxo_once(TrackedUtxo {
                outpoint: op.clone(),
                kind: OutputKind::Legacy,
                value_zats: coin.value_zats,
                locking_hex: hex::encode(&coin.script_pubkey),
                owner_address: coin.owner_address.clone(),
                case_instance_id: None,
                created_height: coin.height,
                created_block_hash: coin.block_hash.clone(),
                origin: UtxoOrigin::ExternalReceipt,
                spent_by_txid: None,
                spent_block_hash: None,
                spent_height: None,
            });
            if is_first_opening {
                opening_sum = opening_sum.saturating_add(coin.value_zats);
                state.opening_outpoints.push(op);
            }
        }
    }

    if is_first_opening {
        state.opening_owned_zats = Some(opening_sum);
        state.opening_tip_hash = Some(inv.tip_hash.clone());
    }
}

/// Drives all incomplete batches in `state_arc` through fanout and concurrent case spends.
async fn drive_pending_batches(
    state_dir: &Path,
    state_arc: &Arc<Mutex<RunState>>,
    rpc: &RpcClient,
    treasury_keys: &[TreasuryKey],
    signer_store: &BonsaiSignerStore,
    options: &RunOptions,
) -> Result<Option<String>> {
    drive_pending_batches_with_probes(
        state_dir,
        state_arc,
        rpc,
        treasury_keys,
        signer_store,
        options,
        None,
        None,
    )
    .await
}

/// Drives all incomplete batches in `state_arc`, optionally collecting live adversarial probe
/// outcomes and full expectation+timing traces.
#[allow(clippy::too_many_arguments)]
async fn drive_pending_batches_with_probes(
    state_dir: &Path,
    state_arc: &Arc<Mutex<RunState>>,
    rpc: &RpcClient,
    treasury_keys: &[TreasuryKey],
    signer_store: &BonsaiSignerStore,
    options: &RunOptions,
    probe_sink: Option<Arc<Mutex<Vec<ProbeOutcome>>>>,
    trace_sink: Option<Arc<Mutex<Vec<TxTraceRecord>>>>,
) -> Result<Option<String>> {
    let batch_count = state_arc.lock().await.batches.len();

    for batch_idx in 0..batch_count {
        // 1. Progress fanout if not yet confirmed.
        let fanout_status = state_arc.lock().await.batches[batch_idx].fanout.status;
        if fanout_status != TxAttemptStatus::Confirmed && fanout_status != TxAttemptStatus::Conflicted {
            if let Some(stopped) = drive_batch_fanout(
                state_dir,
                state_arc,
                batch_idx,
                rpc,
                treasury_keys,
                options,
            )
            .await?
            {
                return Ok(Some(stopped));
            }
        }

        // Check if fanout ended conflicted or unconfirmed.
        let fanout_confirmed =
            state_arc.lock().await.batches[batch_idx].fanout.status == TxAttemptStatus::Confirmed;
        if !fanout_confirmed {
            continue;
        }

        // 2. Dispatch independent cases concurrently across disjoint reservations!
        let case_indices: Vec<usize> = {
            let st = state_arc.lock().await;
            st.batches[batch_idx]
                .cases
                .iter()
                .enumerate()
                .filter(|(_, c)| {
                    !matches!(c.status, CaseRunStatus::Confirmed | CaseRunStatus::Conflicted)
                })
                .map(|(i, _)| i)
                .collect()
        };

        if case_indices.is_empty() {
            continue;
        }

        let max_workers = options.workers.max(1);
        let mut pending_iter = case_indices.into_iter();
        let mut join_set: JoinSet<Result<Option<String>>> = JoinSet::new();

        // If StopAfter::SpendSign is requested, run 1 worker so stopping after the first sign is deterministic.
        let effective_workers = if options.stop_after == StopAfter::SpendSign {
            1
        } else {
            max_workers
        };

        let mut stopped_reason: Option<String> = None;

        while join_set.len() < effective_workers {
            let Some(case_idx) = pending_iter.next() else {
                break;
            };
            let st_clone = Arc::clone(state_arc);
            let rpc_clone = rpc.clone();
            let keys_clone = treasury_keys.to_vec();
            let store_clone = signer_store.clone();
            let dir_clone = state_dir.to_path_buf();
            let opts_clone = options.clone();
            let sink_clone = probe_sink.clone();
            let trace_clone = trace_sink.clone();
            join_set.spawn(async move {
                drive_single_case(
                    &dir_clone,
                    &st_clone,
                    batch_idx,
                    case_idx,
                    &rpc_clone,
                    &keys_clone,
                    &store_clone,
                    &opts_clone,
                    sink_clone,
                    trace_clone,
                )
                .await
            });
        }

        while let Some(res) = join_set.join_next().await {
            let worker_outcome = res.map_err(|e| eyre!("case worker task panicked: {e}"))??;
            if let Some(reason) = worker_outcome {
                stopped_reason = Some(reason);
                break;
            }
            if let Some(case_idx) = pending_iter.next() {
                let st_clone = Arc::clone(state_arc);
                let rpc_clone = rpc.clone();
                let keys_clone = treasury_keys.to_vec();
                let store_clone = signer_store.clone();
                let dir_clone = state_dir.to_path_buf();
                let opts_clone = options.clone();
                let sink_clone = probe_sink.clone();
                let trace_clone = trace_sink.clone();
                join_set.spawn(async move {
                    drive_single_case(
                        &dir_clone,
                        &st_clone,
                        batch_idx,
                        case_idx,
                        &rpc_clone,
                        &keys_clone,
                        &store_clone,
                        &opts_clone,
                        sink_clone,
                        trace_clone,
                    )
                    .await
                });
            }
        }

        if let Some(reason) = stopped_reason {
            join_set.abort_all();
            return Ok(Some(reason));
        }
    }

    Ok(None)
}

async fn drive_batch_fanout(
    state_dir: &Path,
    state_arc: &Arc<Mutex<RunState>>,
    batch_idx: usize,
    rpc: &RpcClient,
    treasury_keys: &[TreasuryKey],
    options: &RunOptions,
) -> Result<Option<String>> {
    // Phase A: If Planned or Expired, revalidate input availability against node, then sign and persist BEFORE first submission!
    let planned_fanout_info = {
        let st = state_arc.lock().await;
        if matches!(
            st.batches[batch_idx].fanout.status,
            TxAttemptStatus::Planned | TxAttemptStatus::Expired
        ) {
            Some(st.batches[batch_idx].fanout.inputs.clone())
        } else {
            None
        }
    };

    if let Some(fanout_inputs) = planned_fanout_info {
        // Revalidate every reserved fanout input against live node + mempool BEFORE signing!
        let mempool_spent = fetch_mempool_spent_outpoints(rpc).await?;
        for inp in &fanout_inputs {
            let op = parse_outpoint_str(&inp.outpoint)?;
            if mempool_spent.contains(&op) || !is_outpoint_still_unspent(rpc, inp).await? {
                let conflict_txid = find_chain_conflict_txid(rpc, inp).await;
                let mut st = state_arc.lock().await;
                st.batches[batch_idx].fanout.status = TxAttemptStatus::Conflicted;
                st.batches[batch_idx].fanout.conflict_txid = conflict_txid.clone();
                st.release_reservations(&fanout_inputs);
                for c in &mut st.batches[batch_idx].cases {
                    c.status = CaseRunStatus::Conflicted;
                }
                st.save(state_dir)?;
                return Err(eyre!(
                    "planned fanout input {} is no longer available before signing (conflicted by {conflict_txid:?})",
                    inp.outpoint
                ));
            }
        }

        let mut st = state_arc.lock().await;
        if matches!(
            st.batches[batch_idx].fanout.status,
            TxAttemptStatus::Planned | TxAttemptStatus::Expired
        ) {
            let ret_str = st
                .return_address
                .clone()
                .ok_or_else(|| eyre!("missing persisted return_address"))?;
            let ret_addr: Address = ret_str.parse()?;
            let network = st.network;

            let mut selected_coins = Vec::with_capacity(fanout_inputs.len());
            for inp in &fanout_inputs {
                let op = parse_outpoint_str(&inp.outpoint)?;
                let script_bytes = hex::decode(&inp.locking_hex)?;
                selected_coins.push(super::funding::VerifiedLegacyCoin {
                    outpoint: op,
                    value_zats: inp.value_zats,
                    script_pubkey: script_bytes,
                    owner_address: inp.owner_address.clone(),
                    height: 0,
                    block_hash: String::new(),
                });
            }

            let mut recipients = Vec::new();
            for case in &st.batches[batch_idx].cases {
                for slot in &case.provisioned.coin_slots {
                    // Pre-confirmed multi-hop PQ rollover coins have `fanout_ordinal == None`
                    // and do not need new fanout outputs!
                    let Some(ord) = slot.fanout_ordinal else {
                        continue;
                    };
                    if let Some(lidx) = slot.lock_index {
                        recipients.push(FanoutRecipient::Pq {
                            ordinal: ord,
                            value_zats: slot.value_zats,
                            lock: case.provisioned.locks[lidx].pq_lock()?,
                        });
                    } else {
                        recipients.push(FanoutRecipient::Legacy {
                            ordinal: ord,
                            value_zats: slot.value_zats,
                            address: ret_addr,
                        });
                    }
                }
            }
            recipients.sort_by_key(|r| match r {
                FanoutRecipient::Pq { ordinal, .. } | FanoutRecipient::Legacy { ordinal, .. } => {
                    *ordinal
                }
            });

            let built = build_signed_fanout_tx(
                treasury_keys,
                &selected_coins,
                &recipients,
                &ret_addr,
                network,
            )?;

            // Verify decoded fanout outputs match our saved plan before persisting!
            verify_fanout_matches_plan(&built, &recipients, &ret_addr)?;

            st.batches[batch_idx].fanout.built_tx = Some(built);
            st.batches[batch_idx].fanout.status = TxAttemptStatus::Signed;
            st.save(state_dir)?;
        }
    }

    // Phase B: If Signed, recheck fork identity and submit!
    let need_submit =
        state_arc.lock().await.batches[batch_idx].fanout.status == TxAttemptStatus::Signed;
    if need_submit {
        let (manifest_url, manifest, ckpt, allow_regtest, raw_hex, txid) = {
            let st = state_arc.lock().await;
            let built = st.batches[batch_idx]
                .fanout
                .built_tx
                .as_ref()
                .ok_or_else(|| eyre!("fanout marked Signed without built_tx"))?;
            (
                st.manifest_url.clone(),
                st.manifest.clone(),
                st.checkpoint.clone(),
                st.allow_regtest,
                built.raw_hex.clone(),
                built.txid.clone(),
            )
        };

        recheck_fork_identity(
            &manifest_url,
            &manifest,
            &ckpt,
            rpc,
            allow_regtest,
            options.rpc_timeout,
        )
        .await?;

        let submit_res = submit_raw_tx_idempotent(rpc, &raw_hex, &txid).await;
        let rejected_check: Option<(String, BuiltTxResult, Vec<AttemptInputRef>, u32)> = {
            let mut st = state_arc.lock().await;
            let mut check_info = None;
            match submit_res {
                Ok(()) => {
                    st.batches[batch_idx].fanout.status = TxAttemptStatus::Submitted;
                    st.batches[batch_idx].fanout.last_note = Some("submitted".to_string());
                }
                Err(SubmitOutcome::Ambiguous(msg)) => {
                    // Keep reservations while RPC state is unknown; next loop checks chain/mempool.
                    st.batches[batch_idx].fanout.status = TxAttemptStatus::Submitted;
                    st.batches[batch_idx].fanout.last_note =
                        Some(format!("ambiguous RPC result (will reconcile): {msg}"));
                }
                Err(SubmitOutcome::Rejected(msg)) => {
                    // Transition to Submitted so Phase C can check whether tx already confirmed,
                    // conflicted externally, or truly failed on chain/mempool.
                    st.batches[batch_idx].fanout.last_note = Some(format!("rejected: {msg}"));
                    st.batches[batch_idx].fanout.status = TxAttemptStatus::Submitted;
                    let built = st.batches[batch_idx]
                        .fanout
                        .built_tx
                        .clone()
                        .ok_or_else(|| eyre!("missing built_tx"))?;
                    let inputs = st.batches[batch_idx].fanout.inputs.clone();
                    let exp_h = st.batches[batch_idx].fanout.expiry_height;
                    check_info = Some((msg, built, inputs, exp_h));
                }
            }
            st.save(state_dir)?;
            check_info
        };
        if let Some((msg, built, inputs, exp_h)) = rejected_check {
            if matches!(
                check_tx_status(rpc, &built, &inputs, exp_h).await?,
                ObservedTxStatus::AbsentStillValid
            ) {
                return Err(eyre!("fanout tx {txid} rejected by node: {msg}"));
            }
        }

        if options.stop_after == StopAfter::FanoutSubmit {
            return Ok(Some("stopped_after_fanout_submit".to_string()));
        }
    }

    // Phase C: Poll until Confirmed (handling timeout resubmission, expiry, and conflicts).
    let deadline = Instant::now() + options.max_wait;
    loop {
        let (manifest_url, manifest, ckpt, allow_regtest, built, inputs, expiry_h) = {
            let st = state_arc.lock().await;
            let f = &st.batches[batch_idx].fanout;
            if f.status == TxAttemptStatus::Confirmed {
                return Ok(None);
            }
            let built = f
                .built_tx
                .clone()
                .ok_or_else(|| eyre!("fanout missing built_tx while polling"))?;
            (
                st.manifest_url.clone(),
                st.manifest.clone(),
                st.checkpoint.clone(),
                st.allow_regtest,
                built,
                f.inputs.clone(),
                f.expiry_height,
            )
        };

        match check_tx_status(rpc, &built, &inputs, expiry_h).await? {
            ObservedTxStatus::Confirmed {
                block_hash,
                height,
                actual_fee_zats,
            } => {
                let mut st = state_arc.lock().await;
                credit_confirmed_fanout(&mut st, batch_idx, &built, &block_hash, height, actual_fee_zats)?;
                st.save(state_dir)?;
                return Ok(None);
            }
            ObservedTxStatus::InMempool => {}
            ObservedTxStatus::AbsentStillValid => {
                // Resubmit identical persisted bytes after rechecking identity!
                recheck_fork_identity(
                    &manifest_url,
                    &manifest,
                    &ckpt,
                    rpc,
                    allow_regtest,
                    options.rpc_timeout,
                )
                .await?;
                if let Err(SubmitOutcome::Rejected(msg)) =
                    submit_raw_tx_idempotent(rpc, &built.raw_hex, &built.txid).await
                {
                    if matches!(
                        check_tx_status(rpc, &built, &inputs, expiry_h).await?,
                        ObservedTxStatus::AbsentStillValid
                    ) {
                        return Err(eyre!(
                            "fanout tx {} rejected on resubmit: {msg}",
                            built.txid
                        ));
                    }
                }
            }
            ObservedTxStatus::Expired => {
                let mut st = state_arc.lock().await;
                st.batches[batch_idx].fanout.status = TxAttemptStatus::Expired;
                st.release_reservations(&inputs);
                st.save(state_dir)?;
                return Err(eyre!("fanout transaction {} expired before confirmation", built.txid));
            }
            ObservedTxStatus::Conflicted { conflict_txid } => {
                let mut st = state_arc.lock().await;
                st.batches[batch_idx].fanout.status = TxAttemptStatus::Conflicted;
                st.batches[batch_idx].fanout.conflict_txid = conflict_txid.clone();
                st.release_reservations(&inputs);
                for c in &mut st.batches[batch_idx].cases {
                    c.status = CaseRunStatus::Conflicted;
                }
                st.save(state_dir)?;
                return Err(eyre!(
                    "fanout transaction {} conflicted (reserved input spent by {:?})",
                    built.txid,
                    conflict_txid
                ));
            }
        }

        ensure!(
            Instant::now() < deadline,
            "timed out waiting for fanout {} confirmation",
            built.txid
        );
        tokio::time::sleep(options.poll_interval).await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn drive_single_case(
    state_dir: &Path,
    state_arc: &Arc<Mutex<RunState>>,
    batch_idx: usize,
    case_idx: usize,
    rpc: &RpcClient,
    treasury_keys: &[TreasuryKey],
    signer_store: &BonsaiSignerStore,
    options: &RunOptions,
    probe_sink: Option<Arc<Mutex<Vec<ProbeOutcome>>>>,
    trace_sink: Option<Arc<Mutex<Vec<TxTraceRecord>>>>,
) -> Result<Option<String>> {
    let deadline = Instant::now() + options.max_wait;
    let mut sign_ms_observed: Option<u64> = None;
    let mut submitted_at_unix_ms: u64 = now_unix_ms();
    let mut submit_started: Option<Instant> = None;
    let mut submit_rpc_ms: u64 = 0;
    let mut tip_height_at_submit: u32 = 0;
    let mut mempool_accept_ms: Option<u64> = None;
    let mut immediate_rpc_status = "accepted".to_string();
    let mut immediate_rpc_detail = "submitted".to_string();

    loop {
        // Inspect current case state.
        let status = state_arc.lock().await.batches[batch_idx].cases[case_idx].status;
        if matches!(status, CaseRunStatus::Confirmed | CaseRunStatus::Conflicted) {
            return Ok(None);
        }

        // Phase 1: If Ready, revalidate input availability against node, reserve inputs atomically,
        // charge & sign on a blocking thread, decode/classify, and persist BEFORE broadcast!
        if status == CaseRunStatus::Ready {
            let (prov, funded_coins, ret_addr, instance_id, attempt_num, input_refs_preview) = {
                let st = state_arc.lock().await;
                let ret_str = st
                    .return_address
                    .clone()
                    .ok_or_else(|| eyre!("missing persisted return_address"))?;
                let ret: Address = ret_str.parse()?;
                let case = &st.batches[batch_idx].cases[case_idx];
                let prov = case.provisioned.clone();
                let inst_id = prov.instance_id.clone();
                let funded = case.funded_coins.clone();
                let att_num = case.attempts.len() + 1;
                let refs: Vec<AttemptInputRef> = funded
                    .iter()
                    .map(|fc| AttemptInputRef {
                        outpoint: fc.outpoint.clone(),
                        kind: fc.kind,
                        value_zats: fc.value_zats,
                        locking_hex: fc.locking_hex.clone(),
                        owner_address: if fc.kind == OutputKind::Legacy {
                            ret_str.clone()
                        } else {
                            let lidx = prov.coin_slots[fc.slot_index]
                                .lock_index
                                .unwrap_or(0);
                            prov.locks[lidx].pq_address.clone()
                        },
                    })
                    .collect();
                (prov, funded, ret, inst_id, att_num, refs)
            };

            // Revalidate every funded coin is still unspent on active chain and not mempool-spent
            // BEFORE reserving or burning any Bonsai signatures!
            let mempool_spent = fetch_mempool_spent_outpoints(rpc).await?;
            for inp in &input_refs_preview {
                let op = parse_outpoint_str(&inp.outpoint)?;
                if mempool_spent.contains(&op) || !is_outpoint_still_unspent(rpc, inp).await? {
                    let conflict_txid = find_chain_conflict_txid(rpc, inp).await;
                    let mut st = state_arc.lock().await;
                    st.batches[batch_idx].cases[case_idx].status = CaseRunStatus::Conflicted;
                    st.release_reservations(&input_refs_preview);
                    mark_conflicted_inputs_spent(&mut st, &input_refs_preview, conflict_txid.as_deref());
                    st.save(state_dir)?;
                    return Ok(None);
                }
            }

            {
                let mut st = state_arc.lock().await;
                st.reserve_inputs_atomic(&instance_id, &input_refs_preview)?;
                st.save(state_dir)?;
            }

            // Construct ConfirmedPqCoin and ConfirmedLegacyCaseCoin lists in slot order.
            let mut pq_coins = Vec::new();
            let mut leg_coins = Vec::new();
            let mut attempt_inputs = Vec::new();
            for fc in &funded_coins {
                let op = parse_outpoint_str(&fc.outpoint)?;
                match fc.kind {
                    OutputKind::Pq => {
                        let lock_bytes = hex::decode(&fc.locking_hex)?;
                        ensure!(
                            lock_bytes.len() == 34 && lock_bytes[0] == 0 && lock_bytes[1] == 1,
                            "unexpected PQ lock encoding in funded coin {}",
                            fc.outpoint
                        );
                        let mut commitment = [0u8; 32];
                        commitment.copy_from_slice(&lock_bytes[2..34]);
                        let lidx = prov.coin_slots[fc.slot_index].lock_index.unwrap_or(0);
                        pq_coins.push(ConfirmedPqCoin {
                            outpoint: op,
                            value_zats: fc.value_zats,
                            lock: PqLock {
                                parameters: PqParameters::Bonsai,
                                commitment,
                            },
                        });
                        attempt_inputs.push(AttemptInputRef {
                            outpoint: fc.outpoint.clone(),
                            kind: OutputKind::Pq,
                            value_zats: fc.value_zats,
                            locking_hex: fc.locking_hex.clone(),
                            owner_address: prov.locks[lidx].pq_address.clone(),
                        });
                    }
                    OutputKind::Legacy => {
                        leg_coins.push(ConfirmedLegacyCaseCoin {
                            outpoint: op,
                            value_zats: fc.value_zats,
                            script_pubkey: hex::decode(&fc.locking_hex)?,
                        });
                        attempt_inputs.push(AttemptInputRef {
                            outpoint: fc.outpoint.clone(),
                            kind: OutputKind::Legacy,
                            value_zats: fc.value_zats,
                            locking_hex: fc.locking_hex.clone(),
                            owner_address: ret_addr.to_string(),
                        });
                    }
                }
            }

            // Run CPU-intensive Bonsai signing + local verification off the Tokio async worker thread.
            let prov_sign = prov.clone();
            let store_sign = signer_store.clone();
            let keys_sign = treasury_keys.to_vec();
            let sign_start = Instant::now();
            let (built, charges) = tokio::task::spawn_blocking(move || {
                build_signed_case_spend(
                    &prov_sign,
                    &ret_addr,
                    &pq_coins,
                    &leg_coins,
                    &store_sign,
                    &keys_sign,
                )
            })
            .await
            .map_err(|e| eyre!("signing worker panicked: {e}"))??;
            sign_ms_observed = Some(u64::try_from(sign_start.elapsed().as_millis()).unwrap_or(u64::MAX));

            // Independently decode signed bytes and derive CoverageId + check shape divergence!
            let decoded_cov = decode_and_classify(&built.raw_hex)?;
            let divergences = check_shape_divergence(&prov, &decoded_cov);

            let expiry_height = match &prov.spend_plan {
                ValidSpendPlan::Envelope { expiry_height, .. } => *expiry_height,
                ValidSpendPlan::Dynamic(d) => d.expiry_height,
                _ => 0,
            };

            {
                let mut st = state_arc.lock().await;
                // Record monotonic signer charges in journal.
                for (sid, new_count) in &charges {
                    let pk_hex = prov
                        .locks
                        .iter()
                        .flat_map(|l| l.signer_ids.iter().zip(&l.public_keys_hex))
                        .find(|(id, _)| *id == sid)
                        .map(|(_, pk)| pk.clone())
                        .unwrap_or_default();
                    st.record_signer_charge(
                        sid,
                        &pk_hex,
                        *new_count,
                        super::keys::BONSAI_REGULAR_SIGNING_BUDGET,
                    );
                }

                let case = &mut st.batches[batch_idx].cases[case_idx];
                case.attempts.push(TxAttemptRecord {
                    attempt_id: format!("{instance_id}-attempt-{attempt_num}"),
                    status: TxAttemptStatus::Signed,
                    inputs: attempt_inputs,
                    built_tx: Some(built),
                    expiry_height,
                    confirmed_block_hash: None,
                    confirmed_height: None,
                    conflict_txid: None,
                    last_note: None,
                });
                case.decoded_coverage = Some(decoded_cov);
                case.shape_divergences = divergences;
                case.status = CaseRunStatus::Signed;
                st.save(state_dir)?;
            }

            if options.stop_after == StopAfter::SpendSign {
                return Ok(Some(format!("stopped_after_spend_sign:{instance_id}")));
            }
        }

        // Phase 2: If Signed, recheck fork identity, run optional adversarial mutation probes,
        // and submit the valid signed transaction!
        let current_status = state_arc.lock().await.batches[batch_idx].cases[case_idx].status;
        if current_status == CaseRunStatus::Signed {
            let (manifest_url, manifest, ckpt, allow_regtest, raw_hex, txid, inst_id, att_inputs, net_mode) = {
                let st = state_arc.lock().await;
                let case = &st.batches[batch_idx].cases[case_idx];
                let att = case
                    .attempts
                    .last()
                    .ok_or_else(|| eyre!("case Signed with no attempt"))?;
                let built = att
                    .built_tx
                    .as_ref()
                    .ok_or_else(|| eyre!("case attempt missing built_tx"))?;
                (
                    st.manifest_url.clone(),
                    st.manifest.clone(),
                    st.checkpoint.clone(),
                    st.allow_regtest,
                    built.raw_hex.clone(),
                    built.txid.clone(),
                    case.provisioned.instance_id.clone(),
                    att.inputs.clone(),
                    st.network,
                )
            };

            recheck_fork_identity(
                &manifest_url,
                &manifest,
                &ckpt,
                rpc,
                allow_regtest,
                options.rpc_timeout,
            )
            .await?;

            // Optional adversarial live-node probing against these exact confirmed outpoints
            // BEFORE submitting the valid spend!
            if options.adversarial_probes > 0 {
                let (tip_h, _) = fetch_tip(rpc).await?;
                let mut spent_legacy = Vec::new();
                let mut spent_pq = Vec::new();
                for inp in &att_inputs {
                    match inp.kind {
                        OutputKind::Legacy => {
                            let script_bytes = hex::decode(&inp.locking_hex)?;
                            spent_legacy.push(Output::new(
                                amount(inp.value_zats)?,
                                Script::new(&script_bytes),
                            ));
                        }
                        OutputKind::Pq => {
                            let lock_bytes = hex::decode(&inp.locking_hex)?;
                            if lock_bytes.len() == 34 {
                                let mut commitment = [0u8; 32];
                                commitment.copy_from_slice(&lock_bytes[2..34]);
                                spent_pq.push(PqOutput {
                                    value: amount(inp.value_zats)?,
                                    lock: PqLock {
                                        parameters: PqParameters::Bonsai,
                                        commitment,
                                    },
                                });
                            }
                        }
                    }
                }
                let probe_seed = options
                    .probe_seed
                    .wrapping_add((batch_idx as u64).wrapping_mul(10_000))
                    .wrapping_add(case_idx as u64);
                let mut_raw = raw_hex.clone();
                let probe_count = options.adversarial_probes;
                let mutations = tokio::task::spawn_blocking(move || {
                    let src = MutationSource {
                        valid_raw_hex: &mut_raw,
                        spent_legacy: &spent_legacy,
                        spent_pq: &spent_pq,
                        network: net_mode,
                        tip_height: tip_h,
                    };
                    generate_adversarial_mutations(&src, probe_seed, probe_count)
                })
                .await
                .map_err(|e| eyre!("mutation worker panicked: {e}"))??;

                let (outcomes, probe_traces) =
                    probe_mutations_against_node(rpc, &inst_id, tip_h, &mutations).await;
                for o in &outcomes {
                    if o.anomaly.is_some() {
                        let _ = append_jsonl_line(&RunState::fuzz_findings_path(state_dir), o);
                    }
                }
                for tr in &probe_traces {
                    let _ = append_trace_line(&RunState::fuzz_traces_path(state_dir), tr);
                }
                if let Some(sink) = &probe_sink {
                    sink.lock().await.extend(outcomes);
                }
                if let Some(tsink) = &trace_sink {
                    tsink.lock().await.extend(probe_traces);
                }
            }

            tip_height_at_submit = fetch_tip(rpc).await.map(|(h, _)| h).unwrap_or(0);
            submitted_at_unix_ms = now_unix_ms();
            let rpc_start = Instant::now();
            submit_started = Some(rpc_start);
            let submit_res = submit_raw_tx_idempotent(rpc, &raw_hex, &txid).await;
            submit_rpc_ms = u64::try_from(rpc_start.elapsed().as_millis()).unwrap_or(u64::MAX);
            match &submit_res {
                Ok(()) => {
                    immediate_rpc_status = "accepted".to_string();
                    immediate_rpc_detail = txid.clone();
                }
                Err(SubmitOutcome::Ambiguous(msg)) => {
                    immediate_rpc_status = "ambiguous_timeout".to_string();
                    immediate_rpc_detail = msg.clone();
                }
                Err(SubmitOutcome::Rejected(msg)) => {
                    immediate_rpc_status = "rejected".to_string();
                    immediate_rpc_detail = msg.clone();
                }
            }
            {
                let mut st = state_arc.lock().await;
                let inst_id = st.batches[batch_idx].cases[case_idx]
                    .provisioned
                    .instance_id
                    .clone();
                let mut rejected_msg: Option<String> = None;
                {
                    let case = &mut st.batches[batch_idx].cases[case_idx];
                    let att = case
                        .attempts
                        .last_mut()
                        .ok_or_else(|| eyre!("missing attempt"))?;
                    match submit_res {
                        Ok(()) => {
                            att.status = TxAttemptStatus::Submitted;
                            att.last_note = Some("submitted".to_string());
                            case.status = CaseRunStatus::Submitted;
                        }
                        Err(SubmitOutcome::Ambiguous(msg)) => {
                            att.status = TxAttemptStatus::Submitted;
                            att.last_note = Some(format!("ambiguous RPC result: {msg}"));
                            case.status = CaseRunStatus::Submitted;
                        }
                        Err(SubmitOutcome::Rejected(msg)) => {
                            att.status = TxAttemptStatus::Submitted;
                            att.last_note = Some(format!("rejected: {msg}"));
                            case.status = CaseRunStatus::Submitted;
                            rejected_msg = Some(msg);
                        }
                    }
                }
                st.save(state_dir)?;
                if let Some(msg) = rejected_msg {
                    let (built, inputs, exp_h) = {
                        let att = st.batches[batch_idx].cases[case_idx]
                            .attempts
                            .last()
                            .ok_or_else(|| eyre!("missing attempt"))?;
                        (
                            att.built_tx
                                .clone()
                                .ok_or_else(|| eyre!("missing built_tx"))?,
                            att.inputs.clone(),
                            att.expiry_height,
                        )
                    };
                    drop(st);
                    if matches!(
                        check_tx_status(rpc, &built, &inputs, exp_h).await?,
                        ObservedTxStatus::AbsentStillValid
                    ) {
                        if let Some(tsink) = &trace_sink {
                            let rej_ev = LifecycleEvent {
                                at_unix_ms: now_unix_ms(),
                                elapsed_since_submit_ms: submit_rpc_ms,
                                tip_height: tip_height_at_submit,
                                state: TxLifecycleState::Rejected,
                                detail: msg.clone(),
                                block_hash: None,
                                block_height: None,
                                confirmations: Some(0),
                            };
                            let fail_trace = TxTraceRecord {
                                trace_id: format!("{inst_id}:valid"),
                                instance_id: inst_id.clone(),
                                label: inst_id.clone(),
                                category: "valid_case".to_string(),
                                expectation: TxExpectation::AcceptAndConfirm,
                                verdict: TraceVerdict::UnexpectedReject,
                                final_state: TxLifecycleState::Rejected,
                                txid: txid.clone(),
                                raw_bytes_sha256: raw_bytes_sha256_hex(
                                    &hex::decode(&built.raw_hex).unwrap_or_default(),
                                ),
                                serialized_bytes: built.raw_hex.len() / 2,
                                pools_touched: pools_from_inputs_and_outputs(&inputs, &built),
                                feature_tags: Vec::new(),
                                coverage_id: None,
                                expiry_height: exp_h,
                                expected_reject_reason: None,
                                sign_ms: sign_ms_observed,
                                submitted_at_unix_ms,
                                tip_height_at_submit,
                                submit_rpc_ms,
                                immediate_rpc_status: "rejected".to_string(),
                                immediate_rpc_detail: msg.clone(),
                                post_check_in_mempool: false,
                                ever_in_mempool: false,
                                delayed_recheck_performed: false,
                                observed_block_hash: None,
                                observed_block_height: None,
                                confirmations: 0,
                                evicted_at_height: None,
                                reorged_from_block: None,
                                reorg_count: 0,
                                mempool_accept_ms: None,
                                confirm_ms: None,
                                confirm_blocks: None,
                                fee_zats: Some(built.fee_zats),
                                lifecycle_events: vec![rej_ev],
                                raw_hex: Some(built.raw_hex.clone()),
                            };
                            let _ = append_trace_line(&RunState::fuzz_traces_path(state_dir), &fail_trace);
                            let _ = append_jsonl_line(&RunState::fuzz_findings_path(state_dir), &fail_trace);
                            tsink.lock().await.push(fail_trace);
                        }
                        return Err(eyre!("case {inst_id} spend {txid} rejected by node: {msg}"));
                    }
                }
            }
        }

        // Phase 3: Submitted -> poll confirmation, resubmit identical bytes if absent & valid,
        // handle expiry (fresh attempt & charge) or conflict.
        let (manifest_url, manifest, ckpt, allow_regtest, built, inputs, expiry_h, inst_id) = {
            let st = state_arc.lock().await;
            let case = &st.batches[batch_idx].cases[case_idx];
            let att = case
                .attempts
                .last()
                .ok_or_else(|| eyre!("case Submitted with no attempt"))?;
            let built = att
                .built_tx
                .clone()
                .ok_or_else(|| eyre!("case attempt missing built_tx"))?;
            (
                st.manifest_url.clone(),
                st.manifest.clone(),
                st.checkpoint.clone(),
                st.allow_regtest,
                built,
                att.inputs.clone(),
                att.expiry_height,
                case.provisioned.instance_id.clone(),
            )
        };

        match check_tx_status(rpc, &built, &inputs, expiry_h).await? {
            ObservedTxStatus::Confirmed {
                block_hash,
                height,
                actual_fee_zats,
            } => {
                let confirm_ms = submit_started
                    .map(|s| u64::try_from(s.elapsed().as_millis()).unwrap_or(u64::MAX));
                let mp_ms = mempool_accept_ms.or(confirm_ms);
                let confirm_blocks = if tip_height_at_submit > 0 {
                    Some(height.saturating_sub(tip_height_at_submit))
                } else {
                    None
                };

                let (case_label, cov_id) = {
                    let mut st = state_arc.lock().await;
                    credit_confirmed_case_spend(
                        &mut st,
                        batch_idx,
                        case_idx,
                        &built,
                        &block_hash,
                        height,
                        actual_fee_zats,
                    )?;
                    st.save(state_dir)?;
                    let c = &st.batches[batch_idx].cases[case_idx];
                    (
                        c.provisioned.case_id.clone(),
                        c.decoded_coverage.as_ref().map(|d| d.coverage_id.clone()),
                    )
                };

                if let Some(tsink) = &trace_sink {
                    let cat = if case_label.contains("rollover-multihop-sweep") {
                        "rollover_sweep"
                    } else {
                        "valid_case"
                    };
                    let mut events = Vec::new();
                    if let Some(mp) = mp_ms {
                        events.push(LifecycleEvent {
                            at_unix_ms: submitted_at_unix_ms.saturating_add(mp),
                            elapsed_since_submit_ms: mp,
                            tip_height: tip_height_at_submit,
                            state: TxLifecycleState::MempoolAccepted,
                            detail: "accepted into mempool / pre-commit".to_string(),
                            block_hash: None,
                            block_height: None,
                            confirmations: Some(0),
                        });
                    }
                    events.push(LifecycleEvent {
                        at_unix_ms: now_unix_ms(),
                        elapsed_since_submit_ms: confirm_ms.unwrap_or(submit_rpc_ms),
                        tip_height: height,
                        state: TxLifecycleState::Committed,
                        detail: format!("committed in block {block_hash} at height {height}"),
                        block_hash: Some(block_hash.clone()),
                        block_height: Some(height),
                        confirmations: Some(1),
                    });
                    let ok_trace = TxTraceRecord {
                        trace_id: format!("{inst_id}:valid"),
                        instance_id: inst_id.clone(),
                        label: case_label,
                        category: cat.to_string(),
                        expectation: TxExpectation::AcceptAndConfirm,
                        verdict: TraceVerdict::Pass,
                        final_state: TxLifecycleState::Committed,
                        txid: built.txid.clone(),
                        raw_bytes_sha256: raw_bytes_sha256_hex(
                            &hex::decode(&built.raw_hex).unwrap_or_default(),
                        ),
                        serialized_bytes: built.raw_hex.len() / 2,
                        pools_touched: pools_from_inputs_and_outputs(&inputs, &built),
                        feature_tags: Vec::new(),
                        coverage_id: cov_id,
                        expiry_height: expiry_h,
                        expected_reject_reason: None,
                        sign_ms: sign_ms_observed,
                        submitted_at_unix_ms,
                        tip_height_at_submit,
                        submit_rpc_ms,
                        immediate_rpc_status: immediate_rpc_status.clone(),
                        immediate_rpc_detail: immediate_rpc_detail.clone(),
                        post_check_in_mempool: false,
                        ever_in_mempool: mp_ms.is_some(),
                        delayed_recheck_performed: false,
                        observed_block_hash: Some(block_hash),
                        observed_block_height: Some(height),
                        confirmations: 1,
                        evicted_at_height: None,
                        reorged_from_block: None,
                        reorg_count: 0,
                        mempool_accept_ms: mp_ms,
                        confirm_ms,
                        confirm_blocks,
                        fee_zats: Some(actual_fee_zats),
                        lifecycle_events: events,
                        raw_hex: None,
                    };
                    let _ = append_trace_line(&RunState::fuzz_traces_path(state_dir), &ok_trace);
                    tsink.lock().await.push(ok_trace);
                }
                return Ok(None);
            }
            ObservedTxStatus::InMempool => {
                if mempool_accept_ms.is_none() {
                    mempool_accept_ms = submit_started
                        .map(|s| u64::try_from(s.elapsed().as_millis()).unwrap_or(u64::MAX));
                }
            }
            ObservedTxStatus::AbsentStillValid => {
                recheck_fork_identity(
                    &manifest_url,
                    &manifest,
                    &ckpt,
                    rpc,
                    allow_regtest,
                    options.rpc_timeout,
                )
                .await?;
                if let Err(SubmitOutcome::Rejected(msg)) =
                    submit_raw_tx_idempotent(rpc, &built.raw_hex, &built.txid).await
                {
                    if matches!(
                        check_tx_status(rpc, &built, &inputs, expiry_h).await?,
                        ObservedTxStatus::AbsentStillValid
                    ) {
                        return Err(eyre!(
                            "case {inst_id} spend {} rejected on resubmit: {msg}",
                            built.txid
                        ));
                    }
                }
            }
            ObservedTxStatus::Expired => {
                // Mark old attempt expired, bump expiry past current tip so the replacement attempt
                // is valid, release its reservation, and transition back to Ready so the loop
                // creates a new quoted+signed attempt with its own journal entry & signature charge!
                let (tip_h, _) = fetch_tip(rpc).await?;
                let mut st = state_arc.lock().await;
                {
                    let case = &mut st.batches[batch_idx].cases[case_idx];
                    if let Some(att) = case.attempts.last_mut() {
                        att.status = TxAttemptStatus::Expired;
                        att.last_note =
                            Some("expired while absent from chain and mempool".to_string());
                    }
                    match &mut case.provisioned.spend_plan {
                        ValidSpendPlan::Envelope {
                            ref mut expiry_height,
                            ..
                        } => {
                            if *expiry_height > 0 && tip_h >= *expiry_height {
                                *expiry_height = tip_h.saturating_add(120);
                            }
                        }
                        ValidSpendPlan::Dynamic(d)
                            if d.expiry_height > 0 && tip_h >= d.expiry_height =>
                        {
                            d.expiry_height = tip_h.saturating_add(120);
                        }
                        _ => {}
                    }
                    case.status = CaseRunStatus::Ready;
                }
                st.release_reservations(&inputs);
                st.save(state_dir)?;
                continue;
            }
            ObservedTxStatus::Conflicted { conflict_txid } => {
                let mut st = state_arc.lock().await;
                {
                    let case = &mut st.batches[batch_idx].cases[case_idx];
                    if let Some(att) = case.attempts.last_mut() {
                        att.status = TxAttemptStatus::Conflicted;
                        att.conflict_txid = conflict_txid.clone();
                        att.last_note = Some(format!("conflicted by {conflict_txid:?}"));
                    }
                    case.status = CaseRunStatus::Conflicted;
                }
                st.release_reservations(&inputs);
                mark_conflicted_inputs_spent(&mut st, &inputs, conflict_txid.as_deref());
                st.save(state_dir)?;
                return Ok(None);
            }
        }

        ensure!(
            Instant::now() < deadline,
            "timed out waiting for case {inst_id} spend {} confirmation",
            built.txid
        );
        tokio::time::sleep(options.poll_interval).await;
    }
}

enum SubmitOutcome {
    Ambiguous(String),
    Rejected(String),
}

async fn submit_raw_tx_idempotent(
    rpc: &RpcClient,
    raw_hex: &str,
    expected_txid: &str,
) -> std::result::Result<(), SubmitOutcome> {
    match rpc.call("sendrawtransaction", json!([raw_hex])).await {
        Ok(val) => {
            if val.as_str() == Some(expected_txid) {
                Ok(())
            } else {
                Err(SubmitOutcome::Rejected(format!(
                    "sendrawtransaction returned {val}, expected {expected_txid}"
                )))
            }
        }
        Err(err) => {
            if err.is_ambiguous() {
                return Err(SubmitOutcome::Ambiguous(err.to_string()));
            }
            let msg = err.to_string();
            let lower = msg.to_ascii_lowercase();
            // Benign idempotent errors when the identical tx is already accepted, queued, or mined
            // (matches both zakura-mempool/zakurad and zcashd/bitcoind messages).
            if lower.contains("already in block chain")
                || lower.contains("already in mempool")
                || lower.contains("already exists in mempool")
                || lower.contains("already queued for download")
                || lower.contains("committed to the best chain")
                || lower.contains("txn-already-known")
                || lower.contains("transaction already in")
            {
                return Ok(());
            }
            Err(SubmitOutcome::Rejected(msg))
        }
    }
}

enum ObservedTxStatus {
    Confirmed {
        block_hash: String,
        height: u32,
        actual_fee_zats: i64,
    },
    InMempool,
    AbsentStillValid,
    Expired,
    Conflicted {
        conflict_txid: Option<String>,
    },
}

/// Checks chain and mempool for `built.txid`, verifying full mined bytes, active block hash,
/// inputs, outputs, and actual fee when confirmed.
async fn check_tx_status(
    rpc: &RpcClient,
    built: &BuiltTxResult,
    inputs: &[AttemptInputRef],
    expiry_height: u32,
) -> Result<ObservedTxStatus> {
    // 1. Check `getrawtransaction <txid> 1`.
    if let Ok(verbose) = rpc.call("getrawtransaction", json!([built.txid, 1])).await {
        let explicitly_side_chain = verbose
            .get("in_active_chain")
            .and_then(Value::as_bool)
            == Some(false);
        if !explicitly_side_chain {
            if let Some(bh_raw) = verbose.get("blockhash").and_then(Value::as_str) {
                if let Ok(block_hash) = normalize_block_hash(bh_raw) {
                    if let Ok(blk) = rpc.call("getblock", json!([block_hash, 1])).await {
                        if let Some(height) = blk
                            .get("height")
                            .and_then(Value::as_u64)
                            .and_then(|v| u32::try_from(v).ok())
                        {
                            // Confirm this block is on the active chain!
                            if let Ok(active_bh_val) = rpc.call("getblockhash", json!([height])).await {
                                if let Some(active_bh_str) = active_bh_val.as_str() {
                                    if let Ok(active_bh) = normalize_block_hash(active_bh_str) {
                                        if active_bh == block_hash {
                                            let blk_txs: Vec<String> = blk
                                                .get("tx")
                                                .and_then(|v| serde_json::from_value(v.clone()).ok())
                                                .ok_or_else(|| {
                                                    eyre!("block {block_hash} missing `tx` list")
                                                })?;
                                            ensure!(
                                                blk_txs.iter().any(|t| t == &built.txid),
                                                "active block {block_hash} does not contain txid {}",
                                                built.txid
                                            );

                                            // Verify FULL MINED BYTES (v7 txid excludes authorization!).
                                            // Prefer `hex` from the same verbose response; fall back to verbose=0.
                                            let mined_raw_hex: String = match verbose
                                                .get("hex")
                                                .and_then(Value::as_str)
                                            {
                                                Some(h) => h.to_string(),
                                                None => serde_json::from_value(
                                                    rpc.call("getrawtransaction", json!([built.txid, 0]))
                                                        .await
                                                        .wrap_err_with(|| {
                                                            format!(
                                                                "fetching raw bytes for mined {}",
                                                                built.txid
                                                            )
                                                        })?,
                                                )?,
                                            };
                                            ensure!(
                                                mined_raw_hex.eq_ignore_ascii_case(&built.raw_hex),
                                                "mined raw bytes for {} differ from persisted signed bytes (authorization mismatch!)",
                                                built.txid
                                            );

                                            // Decode mined bytes and verify inputs, outputs, and actual fee!
                                            let actual_fee_zats =
                                                verify_mined_tx_contents(&mined_raw_hex, built, inputs)?;
                                            return Ok(ObservedTxStatus::Confirmed {
                                                block_hash,
                                                height,
                                                actual_fee_zats,
                                            });
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // 2. Check mempool membership.
    let mempool_txids: Vec<String> = serde_json::from_value(
        rpc.call("getrawmempool", json!([]))
            .await
            .wrap_err("querying getrawmempool")?,
    )
    .wrap_err("parsing getrawmempool")?;
    if mempool_txids.iter().any(|t| t == &built.txid) {
        return Ok(ObservedTxStatus::InMempool);
    }

    // 3. Transaction is absent from both active chain and mempool.
    // Check if another transaction consumed any reserved input (in mempool or active chain).
    let mempool_spent = fetch_mempool_spent_outpoints(rpc).await?;
    for inp in inputs {
        let op = parse_outpoint_str(&inp.outpoint)?;
        if mempool_spent.contains(&op) {
            // Try to identify conflicting mempool txid.
            let conflict_txid = find_mempool_conflict_txid(rpc, &mempool_txids, op).await;
            return Ok(ObservedTxStatus::Conflicted { conflict_txid });
        }
        // Check active UTXO existence via `gettxout` (if supported) or `getaddressutxos`.
        if !is_outpoint_still_unspent(rpc, inp).await? {
            let conflict_txid = find_chain_conflict_txid(rpc, inp).await;
            return Ok(ObservedTxStatus::Conflicted { conflict_txid });
        }
    }

    // 4. Check expiry height against active tip.
    let (tip_h, _) = fetch_tip(rpc).await?;
    if expiry_height > 0 && tip_h >= expiry_height {
        return Ok(ObservedTxStatus::Expired);
    }

    Ok(ObservedTxStatus::AbsentStillValid)
}

async fn find_mempool_conflict_txid(
    rpc: &RpcClient,
    mempool_txids: &[String],
    target: OutPoint,
) -> Option<String> {
    for txid in mempool_txids {
        let Ok(raw_val) = rpc.call("getrawtransaction", json!([txid, 0])).await else {
            continue;
        };
        let Some(raw_hex) = raw_val.as_str() else {
            continue;
        };
        let Ok(bytes) = hex::decode(raw_hex) else {
            continue;
        };
        let Ok(tx) = bytes.as_slice().zcash_deserialize_into::<Transaction>() else {
            continue;
        };
        let spends_leg = tx.inputs().iter().any(|i| i.outpoint() == Some(target));
        let spends_pq = tx.pq_inputs().iter().any(|i| i.outpoint == target);
        if spends_leg || spends_pq {
            return Some(txid.clone());
        }
    }
    None
}

async fn is_outpoint_still_unspent(rpc: &RpcClient, inp: &AttemptInputRef) -> Result<bool> {
    let op = parse_outpoint_str(&inp.outpoint)?;
    // Query address UTXO index for the input's owner address (works for both P2PKH and PQ addresses in Zakura).
    let utxos_val = rpc
        .call("getaddressutxos", json!([{ "addresses": [inp.owner_address] }]))
        .await
        .wrap_err_with(|| format!("checking UTXO existence for {}", inp.outpoint))?;
    let arr = utxos_val
        .as_array()
        .ok_or_else(|| eyre!("getaddressutxos did not return an array"))?;
    let found = arr.iter().any(|u| {
        u.get("txid").and_then(Value::as_str) == Some(&op.hash.to_string())
            && u.get("outputIndex").and_then(Value::as_u64) == Some(u64::from(op.index))
    });
    Ok(found)
}

async fn find_chain_conflict_txid(rpc: &RpcClient, inp: &AttemptInputRef) -> Option<String> {
    let op = parse_outpoint_str(&inp.outpoint).ok()?;
    let txids_val = rpc
        .call("getaddresstxids", json!([{ "addresses": [inp.owner_address] }]))
        .await
        .ok()?;
    let txids: Vec<String> = serde_json::from_value(txids_val).ok()?;
    for txid in txids.into_iter().rev() {
        if txid == op.hash.to_string() {
            continue;
        }
        let Ok(raw_val) = rpc.call("getrawtransaction", json!([txid, 0])).await else {
            continue;
        };
        let Some(raw_hex) = raw_val.as_str() else {
            continue;
        };
        let Ok(bytes) = hex::decode(raw_hex) else {
            continue;
        };
        let Ok(tx) = bytes.as_slice().zcash_deserialize_into::<Transaction>() else {
            continue;
        };
        if tx.inputs().iter().any(|i| i.outpoint() == Some(op))
            || tx.pq_inputs().iter().any(|i| i.outpoint == op)
        {
            return Some(txid);
        }
    }
    None
}

/// Decodes mined raw transaction bytes and verifies inputs, outputs, global indices, and actual fee.
fn verify_mined_tx_contents(
    raw_hex: &str,
    expected: &BuiltTxResult,
    inputs: &[AttemptInputRef],
) -> Result<i64> {
    let raw = hex::decode(raw_hex)?;
    let tx: Transaction = raw.as_slice().zcash_deserialize_into()?;
    ensure!(
        tx.hash().to_string() == expected.txid,
        "mined txid mismatch"
    );

    // Verify exact input outpoints match saved inputs.
    let mut actual_ops: Vec<(OutputKind, String)> = Vec::new();
    for inp in tx.inputs() {
        let op = inp
            .outpoint()
            .ok_or_else(|| eyre!("unexpected coinbase input in non-coinbase tx"))?;
        actual_ops.push((OutputKind::Legacy, format_outpoint(&op)));
    }
    for pq_in in tx.pq_inputs() {
        actual_ops.push((OutputKind::Pq, format_outpoint(&pq_in.outpoint)));
    }
    let expected_ops: Vec<(OutputKind, String)> = inputs
        .iter()
        .map(|i| (i.kind, i.outpoint.clone()))
        .collect();
    // Inputs are ordered legacy first then PQ.
    let mut expected_sorted_by_kind: Vec<(OutputKind, String)> = expected_ops
        .iter()
        .filter(|(k, _)| *k == OutputKind::Legacy)
        .cloned()
        .collect();
    expected_sorted_by_kind.extend(
        expected_ops
            .iter()
            .filter(|(k, _)| *k == OutputKind::Pq)
            .cloned(),
    );
    ensure!(
        actual_ops == expected_sorted_by_kind,
        "mined inputs {actual_ops:?} != expected {expected_sorted_by_kind:?}"
    );

    // Verify exact outputs, global indices, and compute actual fee.
    let legacy_count = tx.outputs().len();
    let total_outputs = legacy_count + tx.pq_outputs().len();
    ensure!(
        total_outputs == expected.outputs.len(),
        "mined output count {total_outputs} != expected {}",
        expected.outputs.len()
    );

    let mut total_out: i64 = 0;
    for (idx, out) in tx.outputs().iter().enumerate() {
        let exp = &expected.outputs[idx];
        let val = i64::from(out.value);
        ensure!(
            exp.kind == OutputKind::Legacy
                && exp.index == u32::try_from(idx)?
                && exp.value_zats == val
                && exp.locking_hex == hex::encode(out.lock_script.as_raw_bytes()),
            "mined legacy output {idx} diverged from built transaction"
        );
        total_out = total_out
            .checked_add(val)
            .ok_or_else(|| eyre!("mined output sum overflow"))?;
    }
    for (j, pq_out) in tx.pq_outputs().iter().enumerate() {
        let global_idx = legacy_count + j;
        let exp = &expected.outputs[global_idx];
        let val = i64::from(pq_out.value);
        ensure!(
            exp.kind == OutputKind::Pq
                && exp.index == u32::try_from(global_idx)?
                && exp.value_zats == val
                && exp.locking_hex == encode_pq_lock_hex(&pq_out.lock),
            "mined PQ output {j} (global index {global_idx}) diverged from built transaction"
        );
        total_out = total_out
            .checked_add(val)
            .ok_or_else(|| eyre!("mined output sum overflow"))?;
    }

    let mut total_in: i64 = 0;
    for inp in inputs {
        total_in = total_in
            .checked_add(inp.value_zats)
            .ok_or_else(|| eyre!("mined input sum overflow"))?;
    }
    let iw_delta = tx
        .ironwood_shielded_data()
        .map(|iw| i64::from(iw.value_balance))
        .unwrap_or(0);
    let nsm_delta = tx
        .v7_fields()
        .map(|f| i64::from(f.value_deltas.nsm))
        .unwrap_or(0);
    let actual_fee = total_in
        .checked_sub(total_out)
        .and_then(|v| v.checked_add(iw_delta))
        .and_then(|v| v.checked_add(nsm_delta))
        .ok_or_else(|| eyre!("mined fee underflow/overflow"))?;
    ensure!(
        actual_fee == expected.fee_zats,
        "mined actual fee {actual_fee} != expected fee {} (iw_delta={iw_delta}, nsm_delta={nsm_delta})",
        expected.fee_zats
    );

    Ok(actual_fee)
}

fn verify_fanout_matches_plan(
    built: &BuiltTxResult,
    recipients: &[FanoutRecipient],
    return_address: &Address,
) -> Result<()> {
    let expected_pq: Vec<(usize, i64, String)> = recipients
        .iter()
        .filter_map(|r| match r {
            FanoutRecipient::Pq {
                ordinal,
                value_zats,
                lock,
            } => Some((*ordinal, *value_zats, encode_pq_lock_hex(lock))),
            FanoutRecipient::Legacy { .. } => None,
        })
        .collect();
    let actual_pq: Vec<(usize, i64, String)> = built
        .outputs
        .iter()
        .filter(|o| o.kind == OutputKind::Pq)
        .map(|o| {
            (
                o.recipient_ordinal.unwrap_or(usize::MAX),
                o.value_zats,
                o.locking_hex.clone(),
            )
        })
        .collect();
    ensure!(
        actual_pq == expected_pq,
        "built fanout PQ outputs do not match planned recipients"
    );

    let ret_script_hex = hex::encode(return_address.script().as_raw_bytes());
    let expected_leg: Vec<(usize, i64, String)> = recipients
        .iter()
        .filter_map(|r| match r {
            FanoutRecipient::Legacy {
                ordinal,
                value_zats,
                address,
            } => Some((
                *ordinal,
                *value_zats,
                hex::encode(address.script().as_raw_bytes()),
            )),
            FanoutRecipient::Pq { .. } => None,
        })
        .collect();
    let actual_leg: Vec<_> = built
        .outputs
        .iter()
        .filter(|o| o.kind == OutputKind::Legacy)
        .collect();
    ensure!(
        actual_leg.len() == expected_leg.len() || actual_leg.len() == expected_leg.len() + 1,
        "unexpected legacy output count {} in fanout",
        actual_leg.len()
    );
    for (i, (exp_ord, exp_val, exp_script)) in expected_leg.iter().enumerate() {
        let got = actual_leg[i];
        ensure!(
            got.recipient_ordinal == Some(*exp_ord)
                && got.value_zats == *exp_val
                && got.locking_hex == *exp_script,
            "fanout legacy recipient {i} diverged from planned recipient"
        );
    }
    if actual_leg.len() == expected_leg.len() + 1 {
        ensure!(
            actual_leg
                .last()
                .expect("checked len")
                .locking_hex
                == ret_script_hex,
            "fanout change output does not pay persisted return address"
        );
    }
    Ok(())
}

fn mark_conflicted_inputs_spent(
    state: &mut RunState,
    inputs: &[AttemptInputRef],
    conflict_txid: Option<&str>,
) {
    let spent_tag = conflict_txid.unwrap_or("external-conflict").to_string();
    for inp in inputs {
        if let Some(u) = state.tracked_utxos.get_mut(&inp.outpoint) {
            if u.spent_by_txid.is_none() {
                u.spent_by_txid = Some(spent_tag.clone());
            }
        }
    }
}

/// Credits confirmed fanout outputs (joining each case coin strictly by global output index)
/// and marks parent inputs spent.
fn credit_confirmed_fanout(
    state: &mut RunState,
    batch_idx: usize,
    built: &BuiltTxResult,
    block_hash: &str,
    height: u32,
    actual_fee_zats: i64,
) -> Result<()> {
    let inputs = state.batches[batch_idx].fanout.inputs.clone();
    let ret_addr = state
        .return_address
        .clone()
        .ok_or_else(|| eyre!("missing persisted return_address"))?;

    // Mark parents spent and reservations Spent.
    for inp in &inputs {
        state.mark_utxo_spent(&inp.outpoint, &built.txid, block_hash, height);
    }
    state.mark_reservations_spent(&inputs);

    // Record confirmed fee.
    state.confirmed_fees.insert(
        built.txid.clone(),
        ConfirmedFeeRecord {
            txid: built.txid.clone(),
            fee_zats: actual_fee_zats,
            nsm_burned_zats: 0,
            block_hash: block_hash.to_string(),
            height,
        },
    );

    // Map recipient ordinals -> (case_idx, slot_index).
    let mut ordinal_map: HashMap<usize, (usize, usize)> = HashMap::new();
    let mut legacy_case_ordinals: Vec<usize> = Vec::new();
    for (c_idx, case) in state.batches[batch_idx].cases.iter().enumerate() {
        for (s_idx, slot) in case.provisioned.coin_slots.iter().enumerate() {
            if let Some(ord) = slot.fanout_ordinal {
                ordinal_map.insert(ord, (c_idx, s_idx));
                if slot.lock_index.is_none() {
                    legacy_case_ordinals.push(ord);
                }
            }
        }
    }
    legacy_case_ordinals.sort();

    // Clear any stale funded_coins before assigning freshly confirmed outputs by global index.
    // Preserve any pre-populated multi-hop rollover coins (`fanout_ordinal == None`) while
    // refreshing fanout-funded slots cleanly across reorgs/re-confirmations!
    for case in &mut state.batches[batch_idx].cases {
        let slots = &case.provisioned.coin_slots;
        case.funded_coins.retain(|fc| {
            slots
                .get(fc.slot_index)
                .is_some_and(|s| s.fanout_ordinal.is_none())
        });
    }

    let mut legacy_seen = 0usize;
    let mut to_credit: Vec<TrackedUtxo> = Vec::new();

    for out in &built.outputs {
        let outpoint = format!("{}:{}", built.txid, out.index);
        match out.kind {
            OutputKind::Pq => {
                let ord = out
                    .recipient_ordinal
                    .ok_or_else(|| eyre!("fanout PQ output {} missing recipient_ordinal", out.index))?;
                let &(c_idx, s_idx) = ordinal_map
                    .get(&ord)
                    .ok_or_else(|| eyre!("fanout PQ ordinal {ord} not mapped to any case"))?;
                let case = &mut state.batches[batch_idx].cases[c_idx];
                let lock_idx = case.provisioned.coin_slots[s_idx]
                    .lock_index
                    .ok_or_else(|| eyre!("PQ output mapped to non-PQ slot"))?;
                let pq_addr = case.provisioned.locks[lock_idx].pq_address.clone();
                let inst_id = case.provisioned.instance_id.clone();

                case.funded_coins.push(FundedCaseCoin {
                    outpoint: outpoint.clone(),
                    kind: OutputKind::Pq,
                    value_zats: out.value_zats,
                    locking_hex: out.locking_hex.clone(),
                    slot_index: s_idx,
                });
                to_credit.push(TrackedUtxo {
                    outpoint,
                    kind: OutputKind::Pq,
                    value_zats: out.value_zats,
                    locking_hex: out.locking_hex.clone(),
                    owner_address: pq_addr,
                    case_instance_id: Some(inst_id),
                    created_height: height,
                    created_block_hash: block_hash.to_string(),
                    origin: UtxoOrigin::CaseFunding,
                    spent_by_txid: None,
                    spent_block_hash: None,
                    spent_height: None,
                });
            }
            OutputKind::Legacy => {
                if legacy_seen < legacy_case_ordinals.len() {
                    let ord = legacy_case_ordinals[legacy_seen];
                    legacy_seen += 1;
                    let &(c_idx, s_idx) = ordinal_map
                        .get(&ord)
                        .ok_or_else(|| eyre!("fanout legacy ordinal {ord} not mapped"))?;
                    let case = &mut state.batches[batch_idx].cases[c_idx];
                    let inst_id = case.provisioned.instance_id.clone();
                    case.funded_coins.push(FundedCaseCoin {
                        outpoint: outpoint.clone(),
                        kind: OutputKind::Legacy,
                        value_zats: out.value_zats,
                        locking_hex: out.locking_hex.clone(),
                        slot_index: s_idx,
                    });
                    to_credit.push(TrackedUtxo {
                        outpoint,
                        kind: OutputKind::Legacy,
                        value_zats: out.value_zats,
                        locking_hex: out.locking_hex.clone(),
                        owner_address: ret_addr.clone(),
                        case_instance_id: Some(inst_id),
                        created_height: height,
                        created_block_hash: block_hash.to_string(),
                        origin: UtxoOrigin::CaseFunding,
                        spent_by_txid: None,
                        spent_block_hash: None,
                        spent_height: None,
                    });
                } else {
                    // Fanout legacy change returned to persisted return address.
                    to_credit.push(TrackedUtxo {
                        outpoint,
                        kind: OutputKind::Legacy,
                        value_zats: out.value_zats,
                        locking_hex: out.locking_hex.clone(),
                        owner_address: ret_addr.clone(),
                        case_instance_id: None,
                        created_height: height,
                        created_block_hash: block_hash.to_string(),
                        origin: UtxoOrigin::FanoutChange,
                        spent_by_txid: None,
                        spent_block_hash: None,
                        spent_height: None,
                    });
                }
            }
        }
    }

    for u in to_credit {
        state.credit_utxo_once(u);
    }

    // Transition cases to Ready (keeping any already-Signed/Submitted/Confirmed state on reorg recovery).
    for case in &mut state.batches[batch_idx].cases {
        case.funded_coins.sort_by_key(|c| c.slot_index);
        if case.status == CaseRunStatus::PendingFunding {
            // If an existing signed/submitted attempt matches the exact newly-confirmed outpoints, resume it!
            let matching_existing = case.attempts.last().is_some_and(|att| {
                matches!(att.status, TxAttemptStatus::Signed | TxAttemptStatus::Submitted)
                    && att.inputs.len() == case.funded_coins.len()
                    && att
                        .inputs
                        .iter()
                        .zip(&case.funded_coins)
                        .all(|(a, f)| a.outpoint == f.outpoint)
            });
            case.status = if matching_existing {
                match case.attempts.last().map(|a| a.status) {
                    Some(TxAttemptStatus::Signed) => CaseRunStatus::Signed,
                    _ => CaseRunStatus::Submitted,
                }
            } else {
                CaseRunStatus::Ready
            };
        }
    }

    state.batches[batch_idx].fanout.status = TxAttemptStatus::Confirmed;
    state.batches[batch_idx].fanout.confirmed_block_hash = Some(block_hash.to_string());
    state.batches[batch_idx].fanout.confirmed_height = Some(height);
    Ok(())
}

fn credit_confirmed_case_spend(
    state: &mut RunState,
    batch_idx: usize,
    case_idx: usize,
    built: &BuiltTxResult,
    block_hash: &str,
    height: u32,
    actual_fee_zats: i64,
) -> Result<()> {
    let ret_addr = state
        .return_address
        .clone()
        .ok_or_else(|| eyre!("missing persisted return_address"))?;

    let (inputs, inst_id, rollover_addr_by_lock, fallback_pq_addr) = {
        let case = &state.batches[batch_idx].cases[case_idx];
        let att = case
            .attempts
            .last()
            .ok_or_else(|| eyre!("missing attempt on case confirmation"))?;
        let mut by_lock: HashMap<String, String> = HashMap::new();
        for rl in case.provisioned.all_rollover_locks() {
            if let Ok(lock) = rl.pq_lock() {
                by_lock.insert(encode_pq_lock_hex(&lock), rl.pq_address.clone());
            }
        }
        for l in &case.provisioned.locks {
            if let Ok(lock) = l.pq_lock() {
                by_lock
                    .entry(encode_pq_lock_hex(&lock))
                    .or_insert_with(|| l.pq_address.clone());
            }
        }
        let fallback = case
            .provisioned
            .rollover_lock
            .as_ref()
            .map(|rl| rl.pq_address.clone())
            .unwrap_or_else(|| case.provisioned.locks[0].pq_address.clone());
        (att.inputs.clone(), case.provisioned.instance_id.clone(), by_lock, fallback)
    };

    for inp in &inputs {
        state.mark_utxo_spent(&inp.outpoint, &built.txid, block_hash, height);
    }
    state.mark_reservations_spent(&inputs);

    let nsm_burned_zats = extract_nsm_burned_zats(&built.raw_hex);
    state.confirmed_fees.insert(
        built.txid.clone(),
        ConfirmedFeeRecord {
            txid: built.txid.clone(),
            fee_zats: actual_fee_zats,
            nsm_burned_zats,
            block_hash: block_hash.to_string(),
            height,
        },
    );

    for out in &built.outputs {
        let outpoint = format!("{}:{}", built.txid, out.index);
        match out.kind {
            OutputKind::Legacy => {
                // Unspendable 0-zat OP_RETURN outputs are NOT treasury UTXOs!
                if out.value_zats == 0 && out.locking_hex.starts_with("6a") {
                    continue;
                }
                state.credit_utxo_once(TrackedUtxo {
                    outpoint,
                    kind: OutputKind::Legacy,
                    value_zats: out.value_zats,
                    locking_hex: out.locking_hex.clone(),
                    owner_address: ret_addr.clone(),
                    case_instance_id: None,
                    created_height: height,
                    created_block_hash: block_hash.to_string(),
                    origin: UtxoOrigin::CaseReturn,
                    spent_by_txid: None,
                    spent_block_hash: None,
                    spent_height: None,
                });
            }
            OutputKind::Pq => {
                let pq_owner = rollover_addr_by_lock
                    .get(&out.locking_hex)
                    .cloned()
                    .unwrap_or_else(|| fallback_pq_addr.clone());
                state.credit_utxo_once(TrackedUtxo {
                    outpoint,
                    kind: OutputKind::Pq,
                    value_zats: out.value_zats,
                    locking_hex: out.locking_hex.clone(),
                    owner_address: pq_owner,
                    case_instance_id: Some(inst_id.clone()),
                    created_height: height,
                    created_block_hash: block_hash.to_string(),
                    origin: UtxoOrigin::CaseRollover,
                    spent_by_txid: None,
                    spent_block_hash: None,
                    spent_height: None,
                });
            }
        }
    }

    let case = &mut state.batches[batch_idx].cases[case_idx];
    if let Some(att) = case.attempts.last_mut() {
        att.status = TxAttemptStatus::Confirmed;
        att.confirmed_block_hash = Some(block_hash.to_string());
        att.confirmed_height = Some(height);
    }
    case.status = CaseRunStatus::Confirmed;
    Ok(())
}

async fn finalize_run_report(
    state_dir: &Path,
    state_arc: &Arc<Mutex<RunState>>,
    rpc: &RpcClient,
    treasury_keys: &[TreasuryKey],
    reorg_rollback: ReorgRollbackReport,
    stopped_early: Option<String>,
    options: &RunOptions,
) -> Result<RunReport> {
    finalize_run_report_with_ironwood(
        state_dir,
        state_arc,
        rpc,
        treasury_keys,
        reorg_rollback,
        stopped_early,
        options,
        0,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn finalize_run_report_with_ironwood(
    state_dir: &Path,
    state_arc: &Arc<Mutex<RunState>>,
    rpc: &RpcClient,
    treasury_keys: &[TreasuryKey],
    reorg_rollback: ReorgRollbackReport,
    stopped_early: Option<String>,
    options: &RunOptions,
    closing_ironwood_zats: i64,
) -> Result<RunReport> {
    let (tip_h, tip_hash) = fetch_tip(rpc).await?;
    let mut st = state_arc.lock().await;

    // Cross-check journal closing legacy + PQ + Ironwood balances against live node verified inventory
    // at the same tip when run completed (no early stop).
    if stopped_early.is_none() {
        let inv = snapshot_inventory(rpc, &st, treasury_keys).await?;
        record_external_utxos_from_snapshot(&mut st, &inv);
        let recon = st.reconcile_with_ironwood(inv.tip_height, &inv.tip_hash, closing_ironwood_zats)?;
        let has_external_conflicts = st.batches.iter().any(|b| {
            b.fanout.status == TxAttemptStatus::Conflicted
                || b.cases.iter().any(|c| c.status == CaseRunStatus::Conflicted)
        });
        let node_legacy_total = inv
            .total_eligible_legacy_zats
            .checked_add(inv.total_reserved_legacy_zats)
            .ok_or_else(|| eyre!("node legacy total overflow"))?;
        let node_pq_total = verify_controlled_pq_total(rpc, &st).await?;
        if !has_external_conflicts {
            ensure!(
                recon.balanced,
                "zatoshi reconciliation discrepancy of {} zats at tip {}:{} (opening={}, external={}, closing={}, fees={})",
                recon.discrepancy_zats,
                recon.tip_height,
                recon.tip_hash,
                recon.opening_owned_zats,
                recon.external_receipts_zats,
                recon.closing_owned_zats,
                recon.actual_mined_fees_zats
            );
            ensure!(
                node_legacy_total == recon.closing_legacy_zats,
                "journal closing legacy balance ({}) disagrees with live node verified legacy balance ({node_legacy_total}) at tip {}:{}",
                recon.closing_legacy_zats,
                inv.tip_height,
                inv.tip_hash
            );
            ensure!(
                node_pq_total == recon.closing_pq_zats,
                "journal closing PQ balance ({}) disagrees with live node PQ index ({node_pq_total}) at tip {}:{}",
                recon.closing_pq_zats,
                inv.tip_height,
                inv.tip_hash
            );
        }
        st.save(state_dir)?;

        let manifest = build_manifest_from_state(&st, options.include_offline_matrix)?;
        write_manifest_file(state_dir, &manifest)?;

        let mut fanout_txids = Vec::new();
        let mut confirmed_case_txids = HashMap::new();
        for b in &st.batches {
            if b.fanout.status == TxAttemptStatus::Confirmed {
                if let Some(tx) = &b.fanout.built_tx {
                    fanout_txids.push(tx.txid.clone());
                }
            }
            for c in &b.cases {
                if c.status == CaseRunStatus::Confirmed {
                    if let Some(tx) = c.attempts.last().and_then(|a| a.built_tx.as_ref()) {
                        confirmed_case_txids
                            .insert(c.provisioned.instance_id.clone(), tx.txid.clone());
                    }
                }
            }
        }

        return Ok(RunReport {
            generation: st.manifest.network.generation,
            return_address: st.return_address.clone().unwrap_or_default(),
            reorg_rollback,
            batches_total: st.batches.len(),
            fanout_txids,
            confirmed_case_txids,
            reconciliation: recon,
            manifest_path: Some(RunState::manifest_path(state_dir).display().to_string()),
            stopped_early: None,
        });
    }

    let recon = st.reconcile(tip_h, &tip_hash)?;
    let mut fanout_txids = Vec::new();
    let mut confirmed_case_txids = HashMap::new();
    for b in &st.batches {
        if let Some(tx) = &b.fanout.built_tx {
            fanout_txids.push(tx.txid.clone());
        }
        for c in &b.cases {
            if c.status == CaseRunStatus::Confirmed {
                if let Some(tx) = c.attempts.last().and_then(|a| a.built_tx.as_ref()) {
                    confirmed_case_txids.insert(c.provisioned.instance_id.clone(), tx.txid.clone());
                }
            }
        }
    }

    Ok(RunReport {
        generation: st.manifest.network.generation,
        return_address: st.return_address.clone().unwrap_or_default(),
        reorg_rollback,
        batches_total: st.batches.len(),
        fanout_txids,
        confirmed_case_txids,
        reconciliation: recon,
        manifest_path: None,
        stopped_early,
    })
}

fn build_manifest_from_state(
    state: &RunState,
    include_offline_checks: bool,
) -> Result<CoverageManifest> {
    let mut funded_rows = Vec::new();
    for batch in &state.batches {
        for case in &batch.cases {
            let last_att = case.attempts.last();
            let outcome = match case.status {
                CaseRunStatus::Confirmed => ManifestOutcome::Confirmed,
                CaseRunStatus::Conflicted => ManifestOutcome::Conflicted,
                _ => ManifestOutcome::Pending,
            };
            let funding_refs: Vec<String> = case
                .funded_coins
                .iter()
                .map(|c| c.outpoint.clone())
                .collect();
            let (txid, raw_hex, fee_zats, block_hash, block_height, obs) = match last_att {
                Some(att) => (
                    att.built_tx.as_ref().map(|b| b.txid.clone()),
                    att.built_tx.as_ref().map(|b| b.raw_hex.clone()),
                    att.built_tx.as_ref().map(|b| b.fee_zats),
                    att.confirmed_block_hash.clone(),
                    att.confirmed_height,
                    att.last_note.clone(),
                ),
                None => (None, None, None, None, None, None),
            };
            let case_params = serde_json::json!({
                "locks": case.provisioned.locks.iter().map(|l| &l.template).collect::<Vec<_>>(),
                "coin_count": case.provisioned.coin_slots.len(),
                "spend_plan": &case.provisioned.spend_plan,
                "quoted_spend_fee_zats": case.provisioned.quoted_spend_fee_zats,
            });
            funded_rows.push(ManifestRow {
                case_id: case.provisioned.case_id.clone(),
                instance_id: Some(case.provisioned.instance_id.clone()),
                outcome,
                deciding_rule_or_prerequisite: None,
                coverage_id: case
                    .decoded_coverage
                    .as_ref()
                    .map(|c| c.coverage_id.clone()),
                shape_divergences: case.shape_divergences.clone(),
                funding_references: funding_refs,
                txid,
                raw_hex,
                fee_zats,
                block_hash,
                block_height,
                case_parameters: Some(case_params),
                observations: obs.or_else(|| {
                    if case.status == CaseRunStatus::Confirmed {
                        Some(format!(
                            "confirmed on active chain at height {:?}; mined bytes matched persisted authorization",
                            block_height
                        ))
                    } else {
                        None
                    }
                }),
            });
        }
    }

    let ckpt_str = format!("{}:{}", state.checkpoint.height, state.checkpoint.hash);
    build_coverage_manifest(
        state.network,
        &state.node_build,
        state.manifest.network.generation,
        &ckpt_str,
        funded_rows,
        include_offline_checks,
    )
}

fn write_manifest_file(state_dir: &Path, manifest: &CoverageManifest) -> Result<()> {
    let path = RunState::manifest_path(state_dir);
    let tmp = state_dir.join("manifest.json.tmp");
    let mut json = serde_json::to_string_pretty(manifest).wrap_err("serializing manifest")?;
    json.push('\n');
    fs::write(&tmp, json.as_bytes()).wrap_err("writing temp manifest")?;
    fs::rename(&tmp, &path).wrap_err("replacing manifest.json")?;
    Ok(())
}

/// Ensures pre-funding spend quoting detects insufficient case denominations.
pub fn validate_case_denomination(
    case: &ProvisionedCase,
    return_address: &Address,
) -> Result<i64> {
    quote_case_spend_and_validate_denomination(case, return_address)
}

/// Appends one JSON record line to a `.jsonl` log file (`0600` on Unix).
fn append_jsonl_line<T: Serialize>(path: &Path, record: &T) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(path)
        .wrap_err_with(|| format!("opening jsonl log {}", path.display()))?;
    let line = serde_json::to_string(record)?;
    writeln!(file, "{line}")?;
    Ok(())
}

/// Runs randomized crazy transaction fuzzing waves against the live Testnet fork (or Regtest),
/// auto-packing cases to fit current balance, optionally probing adversarial invalid mutations
/// against live `sendrawtransaction`, sweeping/chaining multi-hop PQ rollover coins across waves,
/// verifying mined bytes, and reconciling exact zatoshis!
pub async fn cmd_fuzz(
    state_dir: &Path,
    treasury_keys: &[TreasuryKey],
    rpc_url_override: Option<&str>,
    rpc_credentials: Option<(String, String)>,
    options: FuzzOptions,
) -> Result<FuzzReport> {
    ensure!(
        RunState::state_path(state_dir).exists(),
        "state directory {} is not initialized; run `bonsai-fuzz init` first",
        state_dir.display()
    );
    ensure!(options.per_wave >= 1, "per_wave must be at least 1");

    let master_seed = options.seed.unwrap_or_else(|| {
        let mut rng = rand_core::OsRng;
        rng.next_u64()
    });

    let _lock = JournalLock::acquire(state_dir)?;
    let mut state = RunState::load(state_dir)?;
    validate_keys_network(treasury_keys, state.network)?;
    let rpc_url = rpc_url_override
        .map(ToString::to_string)
        .unwrap_or_else(|| state.rpc_url.clone());
    let rpc = RpcClient::new(&rpc_url, rpc_credentials, options.rpc_timeout)?;

    // 1. Recheck fork identity & checkpoint BEFORE any signing or broadcast.
    let _ = recheck_fork_identity(
        &state.manifest_url,
        &state.manifest,
        &state.checkpoint,
        &rpc,
        state.allow_regtest,
        options.rpc_timeout,
    )
    .await?;

    // 2. Sync durable signer ledger & reconcile any reorgs above checkpoint.
    let signer_store = BonsaiSignerStore::open(state_dir)?;
    sync_signer_ledger_from_store(&mut state, &signer_store);
    let _reorg_rollback = reconcile_reorgs_against_node(&mut state, &rpc).await?;
    ensure_required_keys_present(&state, treasury_keys)?;

    let (return_addr, _) = resolve_return_address(&state, treasury_keys)?;
    if state.return_address.is_none() {
        state.return_address = Some(return_addr.to_string());
    }
    for k in treasury_keys {
        let addr = k.address_string();
        if !state.known_owner_addresses.contains(&addr) {
            state.known_owner_addresses.push(addr);
        }
    }
    sync_external_receipts(&mut state, &rpc, treasury_keys).await?;
    state.save(state_dir)?;

    let run_opts = RunOptions {
        workers: options.workers.max(1),
        poll_interval: options.poll_interval,
        max_wait: options.max_wait,
        batches: 0,
        stop_after: StopAfter::Complete,
        include_offline_matrix: options.include_offline_matrix,
        rpc_timeout: options.rpc_timeout,
        adversarial_probes: options.adversarial_probes,
        probe_seed: master_seed,
    };

    let probe_sink: Arc<Mutex<Vec<ProbeOutcome>>> = Arc::new(Mutex::new(Vec::new()));
    let trace_sink: Arc<Mutex<Vec<TxTraceRecord>>> = Arc::new(Mutex::new(Vec::new()));
    let state_arc = Arc::new(Mutex::new(state));

    // Optional Ironwood shielded wallet & commitment-tree ledger (bootstrapped from checkpoint!).
    let mut ironwood_ctx: Option<(IronwoodWalletKey, IronwoodLedger)> = if options.include_ironwood {
        let (net, ckpt_h) = {
            let st = state_arc.lock().await;
            (st.network, st.checkpoint.height)
        };
        let iw_key = IronwoodWalletKey::load_or_create(state_dir, net)?;
        match IronwoodLedger::bootstrap(&rpc, ckpt_h).await {
            Ok(mut ledger) => {
                let _ = ledger.scan_to_tip(&rpc, &iw_key).await?;
                Some((iw_key, ledger))
            }
            Err(err) => {
                return Err(eyre!(
                    "failed bootstrapping Ironwood commitment tree via z_gettreestate (pass --no-ironwood to run transparent/PQ-only): {err:#}"
                ));
            }
        }
    } else {
        None
    };

    // Finish any pending work left over from an earlier interrupted run first.
    let _ = drive_pending_batches_with_probes(
        state_dir,
        &state_arc,
        &rpc,
        treasury_keys,
        &signer_store,
        &run_opts,
        Some(Arc::clone(&probe_sink)),
        Some(Arc::clone(&trace_sink)),
    )
    .await?;

    let campaign_start = Instant::now();
    let started_at_unix_ms = now_unix_ms();
    let deadline = options.duration.map(|d| campaign_start + d);

    // Graceful Ctrl-C shutdown flag for 24h+ campaigns!
    let stop_signal = Arc::new(AtomicBool::new(false));
    let stop_signal_bg = Arc::clone(&stop_signal);
    let ctrlc_handle = tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            stop_signal_bg.store(true, Ordering::SeqCst);
        }
    });

    let mut tracker = LifecycleTracker::new(options.deep_confirm_depth);
    let mut rolling = RollingCampaignMetrics::default();
    let mut total_probes_sent = 0usize;
    let mut total_probes_rejected = 0usize;
    let mut anomalies_kept: Vec<ProbeOutcome> = Vec::new();
    let mut probe_histogram: BTreeMap<String, usize> = BTreeMap::new();
    let mut waves_executed = 0usize;
    let mut cases_confirmed = 0usize;
    let mut rollover_sweeps_confirmed = 0usize;
    let mut mempool_chain_txs_confirmed = 0usize;
    let mut ironwood_txs_confirmed = 0usize;
    let mut ironwood_scenarios_exercised: BTreeMap<String, usize> = BTreeMap::new();
    let mut unique_cov_ids: HashSet<String> = HashSet::new();
    let mut feature_histogram: BTreeMap<String, usize> = BTreeMap::new();
    let mut recovered_wave_errors = 0usize;
    let mut consecutive_errors = 0u32;
    let stop_reason;
    let mut iw_rng = FuzzRng::from_seed(master_seed ^ 0x1200_7700_0001);
    let mut chain_rng = FuzzRng::from_seed(master_seed ^ 0xc4a1_9900_2965);

    let lifecycle_path = RunState::fuzz_lifecycle_path(state_dir);
    let findings_path = RunState::fuzz_findings_path(state_dir);
    let status_path = RunState::campaign_status_path(state_dir);

    let mut wave_num = 0usize;
    'campaign: loop {
        if stop_signal.load(Ordering::SeqCst) {
            stop_reason = "stopped_signal".to_string();
            break;
        }
        if let Some(dl) = deadline {
            if Instant::now() >= dl {
                stop_reason = "completed_duration".to_string();
                break;
            }
        }
        if let Some(max_w) = options.waves {
            if waves_executed >= max_w {
                stop_reason = "completed_waves".to_string();
                break;
            }
        }

        wave_num += 1;

        // Refresh verified inventory & tip height for this wave.
        let wave_prep = async {
            let mut st = state_arc.lock().await;
            let inv = snapshot_inventory(&rpc, &st, treasury_keys).await?;
            record_external_utxos_from_snapshot(&mut st, &inv);
            let seq = st.next_batch_seq;
            let ret_str = st
                .return_address
                .clone()
                .ok_or_else(|| eyre!("missing persisted return_address"))?;
            let ret: Address = ret_str.parse()?;
            let rollovers = if options.sweep_rollovers {
                collect_unspent_rollover_coins(&st)
            } else {
                Vec::new()
            };
            Ok::<_, eyre::Error>((
                inv,
                format!("fuzz-wave-{seq:04}"),
                st.network,
                ret,
                st.next_fuzz_case_index,
                rollovers,
            ))
        }
        .await;

        let (inv, batch_id, network, ret_addr, start_case_idx, rollover_candidates) = match wave_prep {
            Ok(tuple) => tuple,
            Err(err) => {
                let msg = format!("{err:#}");
                if is_fatal_fork_error(&msg) {
                    stop_reason = "stopped_fork_changed".to_string();
                    let _ = append_jsonl_line(
                        &findings_path,
                        &json!({ "kind": "fork_changed", "wave": wave_num, "error": msg }),
                    );
                    break;
                }
                recovered_wave_errors += 1;
                consecutive_errors = consecutive_errors.saturating_add(1);
                let _ = append_jsonl_line(
                    &findings_path,
                    &json!({ "kind": "transient_wave_prep_error", "wave": wave_num, "error": msg }),
                );
                let backoff = Duration::from_secs(u64::from(consecutive_errors).min(15));
                tokio::time::sleep(backoff).await;
                continue;
            }
        };

        // Rotate sub-profiles automatically across waves during long `Chaos` runs so EVERY
        // weird family gets systematic coverage over 24 hours!
        let wave_profile = if options.profile == FuzzProfile::Chaos {
            match wave_num % 5 {
                1 => FuzzProfile::Chaos,
                2 => FuzzProfile::ScriptAst,
                3 => FuzzProfile::ThresholdZoo,
                4 => FuzzProfile::BoundarySlammer,
                _ => FuzzProfile::TopologyZoo,
            }
        } else {
            options.profile
        };

        let gen_ctx = FuzzGenContext {
            network,
            tip_height: inv.tip_height,
            return_address: ret_addr,
            profile: wave_profile,
            max_sigs_per_tx: options.max_sigs_per_tx,
        };

        // Generate candidate crazy cases off the async worker thread.
        let per_wave = options.per_wave;
        let candidates: Vec<GeneratedFuzzCase> = tokio::task::spawn_blocking(move || {
            generate_fuzz_wave(master_seed, start_case_idx, per_wave, &gen_ctx)
        })
        .await
        .map_err(|e| eyre!("fuzz generator task panicked: {e}"))??;

        // Build optional multi-hop PQ rollover sweep case (merges confirmed PQ rollover outputs
        // from earlier waves, topping up with a small legacy coin from this wave's fanout if needed!).
        let maybe_sweep = build_rollover_sweep_case(
            &batch_id,
            network,
            &ret_addr,
            &rollover_candidates,
        )?;

        // Budget-aware packing: greedily include as many generated crazy cases (+ sweep) as
        // cleanly fit our current eligible confirmed legacy inventory!
        let mut packed_generated: Vec<GeneratedFuzzCase> = Vec::new();
        let mut include_sweep = false;

        if let Some((ref sweep_prov, _)) = maybe_sweep {
            let sweep_recs = recipients_from_sweep_topup(sweep_prov, &ret_addr, 0);
            if sweep_recs.is_empty()
                || quote_and_select_funding(&inv.eligible_coins, &sweep_recs, &ret_addr)
                    .is_ok_and(|q| q.shortfall_zats == 0 && q.unfundable_reason.is_none())
            {
                include_sweep = true;
            }
        }

        let mut running_dry_recipients: Vec<FanoutRecipient> = Vec::new();
        let mut dry_ord = 0usize;
        if include_sweep {
            if let Some((ref sweep_prov, _)) = maybe_sweep {
                let recs = recipients_from_sweep_topup(sweep_prov, &ret_addr, dry_ord);
                dry_ord += recs.len();
                running_dry_recipients.extend(recs);
            }
        }

        for cand in candidates {
            let dry_prov = dry_run_provision_case_spec(
                &cand.spec,
                &format!("pack-{}", cand.spec.case_id),
                network,
                &ret_addr,
            )?;
            let extra = recipients_from_provisioned(&dry_prov, &ret_addr, dry_ord)?;
            let mut trial = running_dry_recipients.clone();
            trial.extend(extra.iter().cloned());
            let q = quote_and_select_funding(&inv.eligible_coins, &trial, &ret_addr)?;
            if q.shortfall_zats == 0 && q.unfundable_reason.is_none() && !q.selected_coins.is_empty()
            {
                dry_ord += extra.len();
                running_dry_recipients = trial;
                packed_generated.push(cand);
            }
        }

        if packed_generated.is_empty() && !include_sweep {
            // Can we still recycle shielded Ironwood funds back to transparent?
            let iw_bal = ironwood_ctx
                .as_ref()
                .map(|(_, l)| l.balance_zats())
                .unwrap_or(0);
            if iw_bal >= 40_000 {
                if let Some((ref iw_key, ref mut iw_ledger)) = ironwood_ctx {
                    if let Ok(Some((scenario, cov_id))) = execute_ironwood_crosspool_step(
                        state_dir,
                        &state_arc,
                        &rpc,
                        treasury_keys,
                        &signer_store,
                        iw_key,
                        iw_ledger,
                        &mut iw_rng,
                        wave_num,
                        99,
                        &run_opts,
                        &probe_sink,
                        &trace_sink,
                        true, // force unshield back to transparent!
                    )
                    .await
                    {
                        ironwood_txs_confirmed += 1;
                        *ironwood_scenarios_exercised
                            .entry(scenario.clone())
                            .or_insert(0) += 1;
                        *feature_histogram.entry(scenario).or_insert(0) += 1;
                        unique_cov_ids.insert(cov_id);
                        continue;
                    }
                }
            }

            if waves_executed == 0 && (options.stop_when_empty || options.duration.is_none()) {
                ctrlc_handle.abort();
                return Err(eyre!(
                    "insufficient confirmed funds ({} zats available) to fund even 1 fuzz transaction in wave 1",
                    inv.total_eligible_legacy_zats
                ));
            }
            if options.stop_when_empty || options.duration.is_none() {
                stop_reason = "balance_below_min_case".to_string();
                break;
            }

            // Long-running 24h campaign refill wait: keep following watched txs and wait for top-up!
            let transitions = tracker
                .poll_follow_through(&rpc, inv.tip_height, Some(&lifecycle_path), Some(&findings_path))
                .await;
            for tr in &transitions {
                rolling.apply_follow_through_transition(tr);
            }
            let status_snap = build_campaign_status_snapshot(
                master_seed,
                &options,
                "waiting_for_funds",
                started_at_unix_ms,
                campaign_start,
                waves_executed,
                inv.tip_height,
                tracker.active_count(),
                &state_arc,
                iw_bal,
                ironwood_txs_confirmed,
                mempool_chain_txs_confirmed,
                &feature_histogram,
                &probe_histogram,
                &rolling,
                recovered_wave_errors,
                Some(format!(
                    "low balance ({} eligible zats); fund {} to resume immediately",
                    inv.total_eligible_legacy_zats, ret_addr
                )),
            )
            .await;
            let _ = write_campaign_status_atomic(&status_path, &status_snap);
            if !options.quiet {
                eprintln!(
                    "[bonsai-fuzz] WAITING FOR FUNDS (eligible={} zats) — top up {} | elapsed={}s remaining={:?}s",
                    inv.total_eligible_legacy_zats,
                    ret_addr,
                    status_snap.elapsed_secs,
                    status_snap.remaining_secs
                );
            }
            let sleep_dur = deadline
                .map(|dl| dl.saturating_duration_since(Instant::now()).min(Duration::from_secs(10)))
                .unwrap_or(Duration::from_secs(10));
            if sleep_dur.is_zero() {
                stop_reason = "completed_duration".to_string();
                break;
            }
            tokio::time::sleep(sleep_dur).await;
            continue;
        }

        // Provision real Bonsai keys & lock descriptors BEFORE fanout funding!
        let mut wave_cases: Vec<(CaseExecutionRecord, Vec<String>, bool)> = Vec::new();
        let mut final_recipients: Vec<FanoutRecipient> = Vec::new();
        let mut ordinal = 0usize;

        if include_sweep {
            if let Some((mut sweep_prov, sweep_funded)) = maybe_sweep {
                for slot in &mut sweep_prov.coin_slots {
                    if slot.lock_index.is_none() {
                        slot.fanout_ordinal = Some(ordinal);
                        final_recipients.push(FanoutRecipient::Legacy {
                            ordinal,
                            value_zats: slot.value_zats,
                            address: ret_addr,
                        });
                        ordinal += 1;
                    }
                }
                let has_fanout_slot = sweep_prov.coin_slots.iter().any(|s| s.fanout_ordinal.is_some());
                let rec = CaseExecutionRecord {
                    provisioned: sweep_prov,
                    status: if has_fanout_slot {
                        CaseRunStatus::PendingFunding
                    } else {
                        CaseRunStatus::Ready
                    },
                    funded_coins: sweep_funded,
                    attempts: Vec::new(),
                    decoded_coverage: None,
                    shape_divergences: Vec::new(),
                };
                wave_cases.push((rec, vec!["pq_rollover_multihop_sweep".to_string()], true));
            }
        }

        let packed_count = packed_generated.len();
        for (idx, gen_case) in packed_generated.into_iter().enumerate() {
            let instance_id = format!("{batch_id}-{idx:02}-{}", gen_case.spec.case_id);
            let store_clone = signer_store.clone();
            let spec_clone = gen_case.spec.clone();
            let inst_clone = instance_id.clone();
            let mut prov = tokio::task::spawn_blocking(move || {
                provision_case_spec(&spec_clone, &inst_clone, network, &ret_addr, &store_clone)
            })
            .await
            .map_err(|e| eyre!("provisioning task panicked: {e}"))??;

            for slot in &mut prov.coin_slots {
                slot.fanout_ordinal = Some(ordinal);
                if let Some(lidx) = slot.lock_index {
                    final_recipients.push(FanoutRecipient::Pq {
                        ordinal,
                        value_zats: slot.value_zats,
                        lock: prov.locks[lidx].pq_lock()?,
                    });
                } else {
                    final_recipients.push(FanoutRecipient::Legacy {
                        ordinal,
                        value_zats: slot.value_zats,
                        address: ret_addr,
                    });
                }
                ordinal += 1;
            }
            let rec = CaseExecutionRecord {
                provisioned: prov,
                status: CaseRunStatus::PendingFunding,
                funded_coins: Vec::new(),
                attempts: Vec::new(),
                decoded_coverage: None,
                shape_divergences: Vec::new(),
            };
            wave_cases.push((rec, gen_case.feature_tags, false));
        }

        let needs_fanout = !final_recipients.is_empty();
        let fanout_record = if needs_fanout {
            let quote = quote_and_select_funding(&inv.eligible_coins, &final_recipients, &ret_addr)?;
            ensure!(
                quote.shortfall_zats == 0
                    && quote.unfundable_reason.is_none()
                    && !quote.selected_coins.is_empty(),
                "insufficient funds on requote for {batch_id} (required={}, available={})",
                quote.required_zats,
                quote.available_zats
            );
            let fanout_inputs: Vec<AttemptInputRef> = quote
                .selected_coins
                .iter()
                .map(|c| AttemptInputRef {
                    outpoint: format_outpoint(&c.outpoint),
                    kind: OutputKind::Legacy,
                    value_zats: c.value_zats,
                    locking_hex: hex::encode(&c.script_pubkey),
                    owner_address: c.owner_address.clone(),
                })
                .collect();
            TxAttemptRecord {
                attempt_id: format!("{batch_id}-fanout-1"),
                status: TxAttemptStatus::Planned,
                inputs: fanout_inputs,
                built_tx: None,
                expiry_height: 0,
                confirmed_block_hash: None,
                confirmed_height: None,
                conflict_txid: None,
                last_note: None,
            }
        } else {
            // Pure self-funded PQ rollover sweep wave — no fanout needed!
            TxAttemptRecord {
                attempt_id: format!("{batch_id}-fanout-none"),
                status: TxAttemptStatus::Confirmed,
                inputs: Vec::new(),
                built_tx: None,
                expiry_height: 0,
                confirmed_block_hash: Some(inv.tip_hash.clone()),
                confirmed_height: Some(inv.tip_height),
                conflict_txid: None,
                last_note: Some("pure rollover sweep wave (no fanout needed)".to_string()),
            }
        };

        let wave_meta: Vec<(String, Vec<String>, bool)> = wave_cases
            .iter()
            .map(|(rec, feats, is_sweep)| {
                (rec.provisioned.instance_id.clone(), feats.clone(), *is_sweep)
            })
            .collect();

        let batch_idx = {
            let mut st = state_arc.lock().await;
            st.next_batch_seq = st.next_batch_seq.saturating_add(1);
            st.next_fuzz_case_index = st
                .next_fuzz_case_index
                .saturating_add(u64::try_from(packed_count).unwrap_or(0));

            if needs_fanout {
                st.reserve_inputs_atomic(&batch_id, &fanout_record.inputs)?;
            }
            for (rec, _, _) in &wave_cases {
                for lock in &rec.provisioned.locks {
                    for (sid, pk) in lock.signer_ids.iter().zip(&lock.public_keys_hex) {
                        let issued = signer_store.signatures_issued(sid).unwrap_or(0);
                        st.record_signer_charge(
                            sid,
                            pk,
                            issued,
                            super::keys::BONSAI_REGULAR_SIGNING_BUDGET,
                        );
                    }
                }
                for rl in rec.provisioned.all_rollover_locks() {
                    for (sid, pk) in rl.signer_ids.iter().zip(&rl.public_keys_hex) {
                        let issued = signer_store.signatures_issued(sid).unwrap_or(0);
                        st.record_signer_charge(
                            sid,
                            pk,
                            issued,
                            super::keys::BONSAI_REGULAR_SIGNING_BUDGET,
                        );
                    }
                }
            }
            let case_records: Vec<CaseExecutionRecord> =
                wave_cases.into_iter().map(|(rec, _, _)| rec).collect();
            let b_idx = st.batches.len();
            st.batches.push(BatchRecord {
                batch_id: batch_id.clone(),
                fanout: fanout_record,
                cases: case_records,
            });
            st.save(state_dir)?;
            b_idx
        };

        // Drive this fuzz wave (fanout + concurrent crazy spends + live adversarial probes + byte check)!
        // In 24h long-running mode, recover cleanly from transient wave/tx errors so one bad tx never
        // kills the campaign!
        if let Err(err) = drive_pending_batches_with_probes(
            state_dir,
            &state_arc,
            &rpc,
            treasury_keys,
            &signer_store,
            &run_opts,
            Some(Arc::clone(&probe_sink)),
            Some(Arc::clone(&trace_sink)),
        )
        .await
        {
            let msg = format!("{err:#}");
            if is_fatal_fork_error(&msg) {
                stop_reason = "stopped_fork_changed".to_string();
                let _ = append_jsonl_line(
                    &findings_path,
                    &json!({ "kind": "fork_changed", "wave": wave_num, "error": msg }),
                );
                break;
            }
            recovered_wave_errors += 1;
            consecutive_errors = consecutive_errors.saturating_add(1);
            let _ = append_jsonl_line(
                &findings_path,
                &json!({ "kind": "wave_execution_error", "wave": wave_num, "batch_id": batch_id, "error": msg }),
            );
        } else {
            consecutive_errors = 0;
        }

        // Fire an unmined PQ parent -> unmined PQ child -> unmined PQ grandchild mempool chain
        // (exercises Zakura PR #2965 unmined PQ dependency chains + CPFP fee bumping!).
        if options.include_mempool_chains && !stop_signal.load(Ordering::SeqCst) {
            match execute_unmined_pq_mempool_chain_step(
                state_dir,
                &state_arc,
                &rpc,
                treasury_keys,
                &signer_store,
                &mut chain_rng,
                wave_num,
                &run_opts,
                &probe_sink,
                &trace_sink,
            )
            .await
            {
                Ok(confirmed_in_chain) if confirmed_in_chain > 0 => {
                    mempool_chain_txs_confirmed += confirmed_in_chain;
                    *feature_histogram
                        .entry("unmined_pq_mempool_chain".to_string())
                        .or_insert(0) += confirmed_in_chain;
                }
                Ok(_) => {}
                Err(err) => {
                    let msg = format!("{err:#}");
                    if is_fatal_fork_error(&msg) {
                        stop_reason = "stopped_fork_changed".to_string();
                        break;
                    }
                    recovered_wave_errors += 1;
                    let _ = append_jsonl_line(
                        &findings_path,
                        &json!({ "kind": "mempool_chain_error", "wave": wave_num, "error": msg }),
                    );
                }
            }
        }

        // Execute live Shielded Ironwood <-> Legacy <-> PQ Transparent cross-pool transactions!
        if let Some((ref iw_key, ref mut iw_ledger)) = ironwood_ctx {
            let iw_steps = if options.profile == FuzzProfile::IronwoodCrosspool {
                3
            } else {
                2
            };
            for step_idx in 0..iw_steps {
                if stop_signal.load(Ordering::SeqCst) {
                    break;
                }
                match execute_ironwood_crosspool_step(
                    state_dir,
                    &state_arc,
                    &rpc,
                    treasury_keys,
                    &signer_store,
                    iw_key,
                    iw_ledger,
                    &mut iw_rng,
                    wave_num,
                    step_idx,
                    &run_opts,
                    &probe_sink,
                    &trace_sink,
                    false,
                )
                .await
                {
                    Ok(Some((scenario, cov_id))) => {
                        ironwood_txs_confirmed += 1;
                        *ironwood_scenarios_exercised
                            .entry(scenario.clone())
                            .or_insert(0) += 1;
                        *feature_histogram.entry(scenario).or_insert(0) += 1;
                        unique_cov_ids.insert(cov_id);
                    }
                    Ok(None) => {}
                    Err(err) => {
                        let msg = format!("{err:#}");
                        if is_fatal_fork_error(&msg) {
                            stop_reason = "stopped_fork_changed".to_string();
                            break 'campaign;
                        }
                        recovered_wave_errors += 1;
                        let _ = append_jsonl_line(
                            &findings_path,
                            &json!({ "kind": "ironwood_step_error", "wave": wave_num, "step": step_idx, "error": msg }),
                        );
                    }
                }
            }
        }

        // Delayed post-wave verification + register wave traces into bounded-memory rolling metrics
        // & continuous multi-block LifecycleTracker!
        {
            let mut traces_guard = trace_sink.lock().await;
            let delayed_anomalies = recheck_expected_rejections(&rpc, &mut traces_guard).await;
            for tr in delayed_anomalies {
                let _ = append_trace_line(&RunState::fuzz_traces_path(state_dir), &tr);
                let _ = append_jsonl_line(&findings_path, &tr);
                probe_sink.lock().await.push(ProbeOutcome {
                    source_instance_id: tr.instance_id.clone(),
                    kind: tr.label.clone(),
                    description: format!(
                        "DELAYED POST-CHECK DETECTED EXPECTED-TO-FAIL TX ACCEPTED: mempool={} block={:?}",
                        tr.post_check_in_mempool, tr.observed_block_hash
                    ),
                    rejected_as_expected: false,
                    anomaly: Some("critical_delayed_unexpected_accept".to_string()),
                    node_response: format!(
                        "txid {} appeared in mempool={} block={:?} height={:?}",
                        tr.txid, tr.post_check_in_mempool, tr.observed_block_hash, tr.observed_block_height
                    ),
                    reproducer_raw_hex: tr.raw_hex.clone(),
                });
            }
            for tr in traces_guard.drain(..) {
                rolling.record_trace(&tr);
                tracker.register(&tr, tr.raw_hex.clone());
            }
        }
        {
            let mut probes_guard = probe_sink.lock().await;
            for p in probes_guard.drain(..) {
                total_probes_sent += 1;
                if p.rejected_as_expected {
                    total_probes_rejected += 1;
                    *probe_histogram.entry(p.kind).or_insert(0) += 1;
                } else if anomalies_kept.len() < 500 {
                    anomalies_kept.push(p);
                }
            }
        }

        // Poll continuous follow-through across ALL watched valid & adversarial txs (detects
        // DeeplyConfirmed, Evicted, Expired, ReorgedOut -> ReCommitted, BytesTampered, delayed UnexpectedAccept!).
        let tip_now = fetch_tip(&rpc).await.map(|(h, _)| h).unwrap_or(inv.tip_height);
        let transitions = tracker
            .poll_follow_through(&rpc, tip_now, Some(&lifecycle_path), Some(&findings_path))
            .await;
        for tr in &transitions {
            rolling.apply_follow_through_transition(tr);
            if tr.to_state == TxLifecycleState::UnexpectedAccept && anomalies_kept.len() < 500 {
                anomalies_kept.push(ProbeOutcome {
                    source_instance_id: tr.instance_id.clone(),
                    kind: tr.label.clone(),
                    description: format!("FOLLOW-THROUGH DETECTED UNEXPECTED ACCEPT: {}", tr.event.detail),
                    rejected_as_expected: false,
                    anomaly: Some("critical_followthrough_unexpected_accept".to_string()),
                    node_response: tr.event.detail.clone(),
                    reproducer_raw_hex: tr.raw_hex.clone(),
                });
            }
        }

        // Record wave metrics & append per-case evidence to fuzz-log.jsonl!
        {
            let mut st = state_arc.lock().await;
            if let Some(batch) = st.batches.get(batch_idx) {
                for (case, (_, feats, is_sweep)) in batch.cases.iter().zip(&wave_meta) {
                    if case.status == CaseRunStatus::Confirmed {
                        cases_confirmed += 1;
                        if *is_sweep {
                            rollover_sweeps_confirmed += 1;
                        }
                        for f in feats {
                            *feature_histogram.entry(f.clone()).or_insert(0) += 1;
                        }
                        if let Some(cov) = &case.decoded_coverage {
                            unique_cov_ids.insert(cov.coverage_id.clone());
                        }
                        let att = case.attempts.last();
                        let _ = append_jsonl_line(
                            &RunState::fuzz_log_path(state_dir),
                            &json!({
                                "seed": master_seed,
                                "wave": wave_num,
                                "profile": wave_profile.to_string(),
                                "batch_id": batch.batch_id,
                                "instance_id": case.provisioned.instance_id,
                                "case_id": case.provisioned.case_id,
                                "is_rollover_sweep": is_sweep,
                                "features": feats,
                                "coverage_id": case.decoded_coverage.as_ref().map(|c| &c.coverage_id),
                                "txid": att.and_then(|a| a.built_tx.as_ref()).map(|b| &b.txid),
                                "serialized_bytes": case.decoded_coverage.as_ref().map(|c| c.serialized_bytes),
                                "fee_zats": att.and_then(|a| a.built_tx.as_ref()).map(|b| b.fee_zats),
                                "block_height": att.and_then(|a| a.confirmed_height),
                                "block_hash": att.and_then(|a| a.confirmed_block_hash.as_ref()),
                            }),
                        );
                    }
                }
            }
            // Keep state.json compact across 24h+ / multi-thousand wave campaigns!
            if wave_num.is_multiple_of(25) {
                let pruned = st.prune_settled_batches_for_long_run(64);
                if pruned > 0 {
                    let _ = st.save(state_dir);
                }
            }
        }

        waves_executed += 1;

        // Atomically update `<state>/campaign-status.json` + emit crisp 1-line heartbeat!
        let iw_bal_now = ironwood_ctx.as_ref().map(|(_, l)| l.balance_zats()).unwrap_or(0);
        let snap = build_campaign_status_snapshot(
            master_seed,
            &options,
            "running",
            started_at_unix_ms,
            campaign_start,
            waves_executed,
            tip_now,
            tracker.active_count(),
            &state_arc,
            iw_bal_now,
            ironwood_txs_confirmed,
            mempool_chain_txs_confirmed,
            &feature_histogram,
            &probe_histogram,
            &rolling,
            recovered_wave_errors,
            None,
        )
        .await;
        let _ = write_campaign_status_atomic(&status_path, &snap);
        if !options.quiet {
            eprintln!(
                "[bonsai-fuzz] wave={waves_executed} elapsed={}s rem={:?}s tip={tip_now} ok={} deep={} rej_probes={}/{total_probes_sent} UNEXP_ACC={} evicted={} reorg={} iw={} chains={} feats={} p50_conf={}ms bal={}z",
                snap.elapsed_secs,
                snap.remaining_secs,
                snap.expectations.expected_accept_passed,
                snap.expectations.lifecycle.deeply_confirmed,
                total_probes_rejected,
                snap.expectations.unexpected_accepts,
                snap.expectations.lifecycle.evicted,
                snap.expectations.lifecycle.reorged_out,
                ironwood_txs_confirmed,
                mempool_chain_txs_confirmed,
                snap.distinct_features_hit,
                snap.expectations.timing.valid_confirm_ms.p50_ms,
                snap.treasury_legacy_zats + snap.treasury_pq_zats + snap.ironwood_zats
            );
        }

        if !options.wave_cooldown.is_zero() && !stop_signal.load(Ordering::SeqCst) {
            let sleep_dur = deadline
                .map(|dl| dl.saturating_duration_since(Instant::now()).min(options.wave_cooldown))
                .unwrap_or(options.wave_cooldown);
            if !sleep_dur.is_zero() {
                tokio::time::sleep(sleep_dur).await;
            }
        }
    }

    ctrlc_handle.abort();

    // Final follow-through pass on all watched txs!
    if let Ok((tip_final, _)) = fetch_tip(&rpc).await {
        let final_transitions = tracker
            .poll_follow_through(&rpc, tip_final, Some(&lifecycle_path), Some(&findings_path))
            .await;
        for tr in &final_transitions {
            rolling.apply_follow_through_transition(tr);
            if tr.to_state == TxLifecycleState::UnexpectedAccept && anomalies_kept.len() < 500 {
                anomalies_kept.push(ProbeOutcome {
                    source_instance_id: tr.instance_id.clone(),
                    kind: tr.label.clone(),
                    description: format!("FINAL FOLLOW-THROUGH DETECTED UNEXPECTED ACCEPT: {}", tr.event.detail),
                    rejected_as_expected: false,
                    anomaly: Some("critical_followthrough_unexpected_accept".to_string()),
                    node_response: tr.event.detail.clone(),
                    reproducer_raw_hex: tr.raw_hex.clone(),
                });
            }
        }
    }

    // Final exact 3-pool + NSM zatoshi reconciliation against live node!
    let closing_ironwood_zats = if let Some((ref iw_key, ref mut iw_ledger)) = ironwood_ctx {
        let _ = iw_ledger.scan_to_tip(&rpc, iw_key).await?;
        iw_ledger.balance_zats()
    } else {
        0
    };
    let final_run = finalize_run_report_with_ironwood(
        state_dir,
        &state_arc,
        &rpc,
        treasury_keys,
        ReorgRollbackReport::default(),
        None,
        &run_opts,
        closing_ironwood_zats,
    )
    .await?;

    let expectations = rolling.summary();
    let final_status_snap = build_campaign_status_snapshot(
        master_seed,
        &options,
        &stop_reason,
        started_at_unix_ms,
        campaign_start,
        waves_executed,
        final_run.reconciliation.tip_height,
        tracker.active_count(),
        &state_arc,
        closing_ironwood_zats,
        ironwood_txs_confirmed,
        mempool_chain_txs_confirmed,
        &feature_histogram,
        &probe_histogram,
        &rolling,
        recovered_wave_errors,
        None,
    )
    .await;
    let _ = write_campaign_status_atomic(&status_path, &final_status_snap);

    Ok(FuzzReport {
        seed: master_seed,
        profile: options.profile.to_string(),
        generation: final_run.generation,
        return_address: final_run.return_address,
        elapsed_secs: campaign_start.elapsed().as_secs(),
        target_duration_secs: options.duration.map(|d| d.as_secs()),
        waves_executed,
        cases_confirmed,
        rollover_sweeps_confirmed,
        mempool_chain_txs_confirmed,
        ironwood_txs_confirmed,
        ironwood_scenarios_exercised,
        unique_coverage_ids: unique_cov_ids.len(),
        feature_histogram,
        adversarial_probes_sent: total_probes_sent,
        adversarial_probes_rejected: total_probes_rejected,
        adversarial_anomalies: anomalies_kept,
        probe_histogram,
        recovered_wave_errors,
        expectations,
        stop_reason,
        reconciliation: final_run.reconciliation,
        fuzz_log_path: RunState::fuzz_log_path(state_dir).display().to_string(),
        traces_path: RunState::fuzz_traces_path(state_dir).display().to_string(),
        lifecycle_path: lifecycle_path.display().to_string(),
        campaign_status_path: status_path.display().to_string(),
        findings_path: findings_path.display().to_string(),
        manifest_path: final_run.manifest_path,
    })
}

fn is_fatal_fork_error(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("fork reset")
        || lower.contains("generation")
        || lower.contains("checkpoint hash")
        || lower.contains("magic mismatch")
}

fn extract_nsm_burned_zats(raw_hex: &str) -> i64 {
    hex::decode(raw_hex)
        .ok()
        .and_then(|raw| raw.as_slice().zcash_deserialize_into::<Transaction>().ok())
        .and_then(|tx| tx.v7_fields().map(|f| -i64::from(f.value_deltas.nsm)))
        .unwrap_or(0)
        .max(0)
}

#[allow(clippy::too_many_arguments)]
async fn build_campaign_status_snapshot(
    seed: u64,
    options: &FuzzOptions,
    status: &str,
    started_at_unix_ms: u64,
    campaign_start: Instant,
    waves_completed: usize,
    tip_height: u32,
    active_watched_txs: usize,
    state_arc: &Arc<Mutex<RunState>>,
    ironwood_zats: i64,
    ironwood_txs_confirmed: usize,
    mempool_chain_txs_confirmed: usize,
    feature_histogram: &BTreeMap<String, usize>,
    probe_histogram: &BTreeMap<String, usize>,
    rolling: &RollingCampaignMetrics,
    recovered_wave_errors: usize,
    note: Option<String>,
) -> CampaignStatusSnapshot {
    let elapsed_secs = campaign_start.elapsed().as_secs();
    let target_duration_secs = options.duration.map(|d| d.as_secs());
    let remaining_secs = target_duration_secs.map(|t| t.saturating_sub(elapsed_secs));
    let (legacy_z, pq_z, fees_z, nsm_z) = {
        let st = state_arc.lock().await;
        let mut lz = 0i64;
        let mut pz = 0i64;
        for u in st.tracked_utxos.values() {
            if u.spent_by_txid.is_none() {
                match u.kind {
                    OutputKind::Legacy => lz = lz.saturating_add(u.value_zats),
                    OutputKind::Pq => pz = pz.saturating_add(u.value_zats),
                }
            }
        }
        let mut fz = 0i64;
        let mut nz = 0i64;
        for f in st.confirmed_fees.values() {
            fz = fz.saturating_add(f.fee_zats);
            nz = nz.saturating_add(f.nsm_burned_zats);
        }
        (lz, pz, fz, nz)
    };

    CampaignStatusSnapshot {
        seed,
        profile: options.profile.to_string(),
        status: status.to_string(),
        started_at_unix_ms,
        updated_at_unix_ms: now_unix_ms(),
        elapsed_secs,
        target_duration_secs,
        remaining_secs,
        waves_completed,
        tip_height,
        active_watched_txs,
        treasury_legacy_zats: legacy_z,
        treasury_pq_zats: pq_z,
        ironwood_zats,
        total_fees_zats: fees_z,
        total_nsm_burned_zats: nsm_z,
        ironwood_txs_confirmed,
        mempool_chain_txs_confirmed,
        distinct_features_hit: feature_histogram.len(),
        distinct_mutation_kinds_probed: probe_histogram.len(),
        expectations: rolling.summary(),
        recovered_wave_errors,
        note,
    }
}

fn pools_from_inputs_and_outputs(inputs: &[AttemptInputRef], built: &BuiltTxResult) -> Vec<String> {
    let mut pools = Vec::new();
    let has_legacy = inputs.iter().any(|i| i.kind == OutputKind::Legacy)
        || built.outputs.iter().any(|o| o.kind == OutputKind::Legacy);
    let has_pq = inputs.iter().any(|i| i.kind == OutputKind::Pq)
        || built.outputs.iter().any(|o| o.kind == OutputKind::Pq);
    if has_legacy {
        pools.push("legacy".to_string());
    }
    if has_pq {
        pools.push("pq".to_string());
    }
    if extract_nsm_burned_zats(&built.raw_hex) > 0 {
        pools.push("nsm".to_string());
    }
    pools
}

/// Offline crazy-transaction fuzz self-test (`bonsai-fuzz dry-fuzz`): generates `count` random
/// crazy transactions, verifies EVERY ONE against `zcash_script::pq::eval_script` + relay checks,
/// signs `sign_sample` of them with real Bonsai keys + verifies via `zakura-script`, and tests
/// adversarial mutation generation locally — zero RPC, zero funds!
pub fn cmd_dry_fuzz(
    seed: Option<u64>,
    profile: FuzzProfile,
    network: NetworkMode,
    count: usize,
    sign_sample: usize,
    max_sigs_per_tx: usize,
) -> Result<DryFuzzReport> {
    let master_seed = seed.unwrap_or_else(|| {
        let mut rng = rand_core::OsRng;
        rng.next_u64()
    });
    let tmp_dir = std::env::temp_dir().join(format!("bonsai-dry-fuzz-{master_seed:016x}"));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir)?;

    let key = TreasuryKey::generate_to_file(&tmp_dir.join("dry.key"), network)?;
    let store = BonsaiSignerStore::open(&tmp_dir)?;
    let ctx = FuzzGenContext {
        network,
        tip_height: 4_726_500,
        return_address: key.address(),
        profile,
        max_sigs_per_tx,
    };

    let wave = generate_fuzz_wave(master_seed, 0, count, &ctx)?;
    let mut feature_histogram: BTreeMap<String, usize> = BTreeMap::new();
    let mut min_fee = i64::MAX;
    let mut max_fee = 0i64;
    for item in &wave {
        min_fee = min_fee.min(item.quoted_spend_fee_zats);
        max_fee = max_fee.max(item.quoted_spend_fee_zats);
        for f in &item.feature_tags {
            *feature_histogram.entry(f.clone()).or_insert(0) += 1;
        }
    }
    if wave.is_empty() {
        min_fee = 0;
    }

    let mut real_signed = 0usize;
    let mut total_muts = 0usize;
    let mut distinct_mut_kinds: HashSet<String> = HashSet::new();

    for (idx, item) in wave.iter().take(sign_sample).enumerate() {
        let prov = provision_case_spec(
            &item.spec,
            &format!("dry-sign-{idx}"),
            network,
            &key.address(),
            &store,
        )?;
        let mut pq_coins = Vec::new();
        let mut leg_coins = Vec::new();
        let mut spent_legacy = Vec::new();
        let mut spent_pq = Vec::new();
        for (slot_idx, slot) in prov.coin_slots.iter().enumerate() {
            let mut h = [0u8; 32];
            h[0..8].copy_from_slice(&(idx as u64 + 1).to_le_bytes());
            let op = OutPoint {
                hash: zakura_chain::transaction::Hash(h),
                index: u32::try_from(slot_idx).unwrap_or(0),
            };
            if let Some(lidx) = slot.lock_index {
                let lock = prov.locks[lidx].pq_lock()?;
                pq_coins.push(ConfirmedPqCoin {
                    outpoint: op,
                    value_zats: slot.value_zats,
                    lock,
                });
                spent_pq.push(PqOutput {
                    value: amount(slot.value_zats)?,
                    lock,
                });
            } else {
                let spk = key.p2pkh_script().as_raw_bytes().to_vec();
                leg_coins.push(ConfirmedLegacyCaseCoin {
                    outpoint: op,
                    value_zats: slot.value_zats,
                    script_pubkey: spk.clone(),
                });
                spent_legacy.push(Output::new(amount(slot.value_zats)?, Script::new(&spk)));
            }
        }
        let (built, _) = build_signed_case_spend(
            &prov,
            &key.address(),
            &pq_coins,
            &leg_coins,
            &store,
            std::slice::from_ref(&key),
        )?;
        real_signed += 1;

        let src = MutationSource {
            valid_raw_hex: &built.raw_hex,
            spent_legacy: &spent_legacy,
            spent_pq: &spent_pq,
            network,
            tip_height: ctx.tip_height,
        };
        let muts = generate_adversarial_mutations(&src, master_seed ^ idx as u64, 16)?;
        total_muts += muts.len();
        for m in muts {
            distinct_mut_kinds.insert(m.kind);
        }
    }

    let _ = fs::remove_dir_all(&tmp_dir);

    Ok(DryFuzzReport {
        seed: master_seed,
        profile: profile.to_string(),
        network,
        generated_and_verified: wave.len(),
        real_bonsai_signed_and_verified: real_signed,
        adversarial_mutations_generated: total_muts,
        distinct_mutation_kinds: distinct_mut_kinds.len(),
        feature_histogram,
        min_fee_zats: min_fee,
        max_fee_zats: max_fee,
    })
}

fn recipients_from_sweep_topup(
    sweep_prov: &ProvisionedCase,
    ret_addr: &Address,
    start_ordinal: usize,
) -> Vec<FanoutRecipient> {
    let mut out = Vec::new();
    let mut ord = start_ordinal;
    for slot in &sweep_prov.coin_slots {
        if slot.lock_index.is_none() {
            out.push(FanoutRecipient::Legacy {
                ordinal: ord,
                value_zats: slot.value_zats,
                address: *ret_addr,
            });
            ord += 1;
        }
    }
    out
}

fn recipients_from_provisioned(
    prov: &ProvisionedCase,
    ret_addr: &Address,
    start_ordinal: usize,
) -> Result<Vec<FanoutRecipient>> {
    let mut out = Vec::new();
    for (ord, slot) in (start_ordinal..).zip(prov.coin_slots.iter()) {
        if let Some(lidx) = slot.lock_index {
            out.push(FanoutRecipient::Pq {
                ordinal: ord,
                value_zats: slot.value_zats,
                lock: prov.locks[lidx].pq_lock()?,
            });
        } else {
            out.push(FanoutRecipient::Legacy {
                ordinal: ord,
                value_zats: slot.value_zats,
                address: *ret_addr,
            });
        }
    }
    Ok(out)
}

/// Finds confirmed, unspent, unreserved `CaseRollover` PQ UTXOs along with their [`ProvisionedLock`].
fn collect_unspent_rollover_coins(state: &RunState) -> Vec<(TrackedUtxo, ProvisionedLock)> {
    let mut lock_by_hex: HashMap<String, ProvisionedLock> = state
        .extra_controlled_pq_locks
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let mut already_queued: HashSet<String> = HashSet::new();

    for b in &state.batches {
        for c in &b.cases {
            if !matches!(c.status, CaseRunStatus::Confirmed | CaseRunStatus::Conflicted) {
                for fc in &c.funded_coins {
                    already_queued.insert(fc.outpoint.clone());
                }
            }
            for rl in c.provisioned.all_rollover_locks() {
                if let Ok(lock) = rl.pq_lock() {
                    lock_by_hex.insert(encode_pq_lock_hex(&lock), rl.clone());
                }
            }
        }
    }

    let mut out = Vec::new();
    for u in state.tracked_utxos.values() {
        if u.kind == OutputKind::Pq
            && u.origin == UtxoOrigin::CaseRollover
            && u.spent_by_txid.is_none()
            && !state.is_outpoint_reserved(&u.outpoint)
            && !already_queued.contains(&u.outpoint)
        {
            if let Some(lock) = lock_by_hex.get(&u.locking_hex) {
                out.push((u.clone(), lock.clone()));
            }
        }
    }
    out
}

/// Builds a multi-hop sweep case consuming up to 3 confirmed `CaseRollover` PQ UTXOs from
/// earlier waves (adding a legacy top-up coin from this wave's fanout when dust rollovers don't
/// cover their own spend fee!).
fn build_rollover_sweep_case(
    batch_id: &str,
    network: NetworkMode,
    ret_addr: &Address,
    candidates: &[(TrackedUtxo, ProvisionedLock)],
) -> Result<Option<(ProvisionedCase, Vec<FundedCaseCoin>)>> {
    if candidates.is_empty() {
        return Ok(None);
    }
    let chosen = &candidates[..candidates.len().min(3)];
    let mut locks = Vec::with_capacity(chosen.len());
    let mut coin_slots = Vec::with_capacity(chosen.len() + 1);
    let mut funded_coins = Vec::with_capacity(chosen.len());
    let mut pq_sum: i64 = 0;

    for (idx, (utxo, lock)) in chosen.iter().enumerate() {
        locks.push(lock.clone());
        coin_slots.push(ProvisionedCoinSlot {
            lock_index: Some(idx),
            value_zats: utxo.value_zats,
            fanout_ordinal: None, // Already confirmed on-chain!
        });
        funded_coins.push(FundedCaseCoin {
            outpoint: utxo.outpoint.clone(),
            kind: OutputKind::Pq,
            value_zats: utxo.value_zats,
            locking_hex: utxo.locking_hex.clone(),
            slot_index: idx,
        });
        pq_sum = pq_sum.saturating_add(utxo.value_zats);
    }

    let spend_plan = ValidSpendPlan::Dynamic(DynamicSpendPlan {
        pq_sequences: vec![u32::MAX; chosen.len()],
        legacy_sequences: Vec::new(),
        lock_time_raw: 0,
        expiry_height: 0,
        extra_fee_zats: 0,
        legacy_output_splits_zats: Vec::new(),
        pq_rollover_outputs_zats: Vec::new(),
        pq_only_outputs: false,
        nsm_burn_zats: 0,
        op_return_data: None,
    });

    let mut prov = ProvisionedCase {
        instance_id: format!("{batch_id}-rollover-sweep"),
        case_id: "fuzz-rollover-multihop-sweep".to_string(),
        network,
        locks,
        rollover_lock: None,
        extra_rollover_locks: Vec::new(),
        coin_slots,
        spend_plan,
        quoted_spend_fee_zats: 0,
    };

    // Check if the rolled-over PQ coins alone cover fee + return; otherwise add a legacy top-up!
    match quote_case_spend_and_validate_denomination(&prov, ret_addr) {
        Ok(fee) => {
            prov.quoted_spend_fee_zats = fee;
            Ok(Some((prov, funded_coins)))
        }
        Err(_) => {
            // Estimate top-up using a temporary generous legacy coin, then shrink to exact need.
            let mut probe = prov.clone();
            probe.coin_slots.push(ProvisionedCoinSlot {
                lock_index: None,
                value_zats: 500_000,
                fanout_ordinal: None,
            });
            let est_fee = quote_case_spend_and_validate_denomination(&probe, ret_addr)?;
            let needed = (est_fee + 10_000 - pq_sum).max(1_000);
            prov.coin_slots.push(ProvisionedCoinSlot {
                lock_index: None,
                value_zats: needed,
                fanout_ordinal: None,
            });
            prov.quoted_spend_fee_zats = quote_case_spend_and_validate_denomination(&prov, ret_addr)?;
            Ok(Some((prov, funded_coins)))
        }
    }
}

/// Executes one live randomized Shielded Ironwood <-> Legacy <-> PQ Transparent cross-pool
/// transaction, firing live adversarial Ironwood+PQ mutation probes before valid broadcast,
/// verifying mined bytes, recording full expectation & timing traces, and updating `RunState` +
/// `IronwoodLedger`!
#[allow(clippy::too_many_arguments)]
async fn execute_ironwood_crosspool_step(
    state_dir: &Path,
    state_arc: &Arc<Mutex<RunState>>,
    rpc: &RpcClient,
    treasury_keys: &[TreasuryKey],
    signer_store: &BonsaiSignerStore,
    iw_key: &IronwoodWalletKey,
    iw_ledger: &mut IronwoodLedger,
    rng: &mut FuzzRng,
    wave_num: usize,
    step_idx: usize,
    options: &RunOptions,
    probe_sink: &Arc<Mutex<Vec<ProbeOutcome>>>,
    trace_sink: &Arc<Mutex<Vec<TxTraceRecord>>>,
    force_unshield: bool,
) -> Result<Option<(String, String)>> {
    use orchard::{bundle::Flags as OrchardFlags, keys::Scope};
    use zakura_chain::{block::Height, transaction::LockTime};

    // 1. Rescan Ironwood tree & refresh verified legacy + controlled PQ inventory.
    let (tip_h, anchor) = iw_ledger.scan_to_tip(rpc, iw_key).await?;
    let mut chosen_anchor = anchor;
    let (inv, network, ret_addr, pq_rollovers, manifest_url, manifest, ckpt, allow_regtest) = {
        let mut st = state_arc.lock().await;
        let inv = snapshot_inventory(rpc, &st, treasury_keys).await?;
        record_external_utxos_from_snapshot(&mut st, &inv);
        let ret: Address = st
            .return_address
            .clone()
            .ok_or_else(|| eyre!("missing return_address for Ironwood step"))?
            .parse()?;
        let pq_r = collect_unspent_rollover_coins(&st);
        (
            inv,
            st.network,
            ret,
            pq_r,
            st.manifest_url.clone(),
            st.manifest.clone(),
            st.checkpoint.clone(),
            st.allow_regtest,
        )
    };

    let iw_notes: Vec<_> = iw_ledger
        .spendable_notes()
        .into_iter()
        .filter(|n| n.value_zats >= 30_000)
        .cloned()
        .collect();
    let leg_coin_opt = inv
        .eligible_coins
        .iter()
        .find(|c| c.value_zats >= 120_000)
        .cloned();
    let pq_coin_opt = pq_rollovers
        .iter()
        .find(|(u, _)| u.value_zats >= 50_000)
        .cloned();

    // 2. Select scenario based on available 3-pool inventory + seeded randomness!
    let historical_note_opt = iw_notes
        .iter()
        .find(|n| n.created_height < tip_h && n.creation_anchor.is_some())
        .cloned();
    let scenario = if force_unshield {
        if iw_notes.is_empty() {
            return Ok(None);
        }
        "ironwood_to_legacy"
    } else if iw_notes.is_empty() {
        // Bootstrap Ironwood pool: shield from legacy (or PQ if available and selected!).
        if pq_coin_opt.is_some() && rng.chance(1, 3) {
            "pq_to_ironwood"
        } else if leg_coin_opt.is_some() {
            "legacy_to_ironwood"
        } else {
            return Ok(None);
        }
    } else {
        let mut pool_choices: Vec<&str> = vec![
            "ironwood_to_pq",
            "ironwood_to_ironwood_cross_addr",
            "ironwood_to_ironwood_same_addr_restricted",
            "ironwood_to_legacy",
            "ironwood_multi_output_fanout_with_zero_note",
        ];
        if iw_notes.len() >= 2 {
            pool_choices.push("ironwood_multi_spend_consolidate");
        }
        if historical_note_opt.is_some() {
            pool_choices.push("ironwood_historical_anchor_spend");
        }
        if leg_coin_opt.is_some() && pq_coin_opt.is_some() {
            pool_choices.push("all_three_pools_mixed");
            pool_choices.push("all_three_pools_mixed"); // weight higher so 3-pool txs fire often!
        }
        if pq_coin_opt.is_some() {
            pool_choices.push("pq_to_ironwood");
        }
        if leg_coin_opt.is_some() {
            pool_choices.push("all_dummy_zero_net_ironwood");
            pool_choices.push("legacy_to_ironwood");
        }
        let pick = rng.usize_range(0, pool_choices.len() - 1);
        pool_choices[pick]
    };

    let instance_id = format!("fuzz-iw-w{wave_num:03}-s{step_idx:02}-{scenario}");

    // Helper: provision a fresh crazy PQ lock for Ironwood -> PQ or mixed outputs!
    let mut created_pq_locks: Vec<ProvisionedLock> = Vec::new();
    let mut make_fresh_pq_lock = |rng: &mut FuzzRng| -> Result<ProvisionedLock> {
        let (tpl, _, _) = if rng.chance(2, 3) {
            generate_random_pq_lock_template(rng, 2, 0)
        } else {
            (LockTemplate::SingleVerify, false, Vec::new())
        };
        let lock = provision_lock(&tpl, network, signer_store)?;
        created_pq_locks.push(lock.clone());
        Ok(lock)
    };

    let mut legacy_inputs: Vec<ConfirmedLegacyCaseCoin> = Vec::new();
    let mut legacy_input_owners: Vec<String> = Vec::new();
    let mut legacy_outputs: Vec<(Address, i64)> = Vec::new();
    let mut pq_inputs: Vec<(ConfirmedPqCoin, ProvisionedLock)> = Vec::new();
    let mut pq_outputs: Vec<(PqLock, i64)> = Vec::new();
    let mut iw_spends = Vec::new();
    let mut iw_outputs: Vec<IronwoodOutputSpec> = Vec::new();
    let iw_flags;
    let mut iw_bundle_required = false;
    let mut iw_pad_min: Option<u8> = if rng.chance(1, 2) { Some(1) } else { Some(2) };
    let mut lock_time = LockTime::unlocked();
    let expiry_height = if rng.chance(1, 3) {
        Height(tip_h.saturating_add(120))
    } else {
        Height(0)
    };

    let mut memo = [0u8; 512];
    let memo_tag = format!("bonsai-fuzz:{instance_id}");
    let mlen = memo_tag.len().min(512);
    memo[..mlen].copy_from_slice(&memo_tag.as_bytes()[..mlen]);

    match scenario {
        "legacy_to_ironwood" => {
            let Some(c) = leg_coin_opt else { return Ok(None); };
            legacy_inputs.push(ConfirmedLegacyCaseCoin {
                outpoint: c.outpoint,
                value_zats: c.value_zats,
                script_pubkey: c.script_pubkey.clone(),
            });
            legacy_input_owners.push(c.owner_address.clone());
            iw_flags = if rng.chance(2, 3) {
                OrchardFlags::SPENDS_DISABLED
            } else {
                OrchardFlags::ENABLED
            };
            // Create 2 witnessed Ironwood notes so later waves have rich shielded liquidity!
            let iw_n_outs = if c.value_zats >= 260_000 { 2 } else { 1 };
            let acts = ironwood_action_count(0, iw_n_outs, iw_flags, false, iw_pad_min);
            let fee = quote_three_pool_v7_fee(1, 1, &[], 0, acts)?;
            let per_note: u64 = if iw_n_outs == 2 { 80_000 } else { 60_000 };
            let total_iw = i64::try_from(per_note * iw_n_outs as u64)?;
            let change = c.value_zats - total_iw - fee;
            if change < 1_000 {
                return Ok(None);
            }
            for i in 0..iw_n_outs {
                iw_outputs.push(IronwoodOutputSpec {
                    recipient: iw_key.address(u32::try_from(i).unwrap_or(0), Scope::External),
                    value_zats: per_note,
                    memo,
                    is_change: false,
                });
            }
            legacy_outputs.push((ret_addr, change));
        }
        "pq_to_ironwood" => {
            let Some((pq_u, pq_lock_desc)) = pq_coin_opt else { return Ok(None); };
            let pq_op = parse_outpoint_str(&pq_u.outpoint)?;
            let pq_lock = pq_lock_desc.pq_lock()?;
            pq_inputs.push((
                ConfirmedPqCoin {
                    outpoint: pq_op,
                    value_zats: pq_u.value_zats,
                    lock: pq_lock,
                },
                pq_lock_desc.clone(),
            ));
            iw_flags = if rng.chance(2, 3) {
                OrchardFlags::SPENDS_DISABLED
            } else {
                OrchardFlags::ENABLED
            };
            let acts = ironwood_action_count(0, 1, iw_flags, false, iw_pad_min);
            let fee = quote_three_pool_v7_fee(0, 0, &[&pq_lock_desc], 0, acts)?;
            let iw_val = pq_u.value_zats - fee;
            if iw_val < 10_000 {
                return Ok(None);
            }
            iw_outputs.push(IronwoodOutputSpec {
                recipient: iw_key.address(rng.u32_range(0, 4), Scope::External),
                value_zats: u64::try_from(iw_val)?,
                memo,
                is_change: false,
            });
        }
        "ironwood_to_pq" => {
            let note = iw_notes[rng.usize_range(0, iw_notes.len() - 1)].clone();
            iw_spends.push(note.clone());
            let with_change = note.value_zats >= 80_000 && rng.chance(1, 2);
            iw_flags = if with_change {
                OrchardFlags::ENABLED
            } else {
                OrchardFlags::OUTPUTS_DISABLED
            };
            let acts = ironwood_action_count(1, usize::from(with_change), iw_flags, false, iw_pad_min);
            let fee = quote_three_pool_v7_fee(0, 0, &[], 1, acts)?;
            let fresh_pq = make_fresh_pq_lock(rng)?;
            if with_change {
                let iw_change = 35_000u64;
                let pq_val = note.value_zats - i64::try_from(iw_change)? - fee;
                if pq_val < 57 {
                    return Ok(None);
                }
                pq_outputs.push((fresh_pq.pq_lock()?, pq_val));
                iw_outputs.push(IronwoodOutputSpec {
                    recipient: iw_key.address(0, Scope::Internal),
                    value_zats: iw_change,
                    memo,
                    is_change: true,
                });
            } else {
                let pq_val = note.value_zats - fee;
                if pq_val < 57 {
                    return Ok(None);
                }
                pq_outputs.push((fresh_pq.pq_lock()?, pq_val));
            }
        }
        "ironwood_to_ironwood_cross_addr" => {
            let note = iw_notes[rng.usize_range(0, iw_notes.len() - 1)].clone();
            iw_spends.push(note.clone());
            iw_flags = OrchardFlags::ENABLED;
            let split_two = note.value_zats >= 70_000 && rng.chance(1, 2);
            let n_outs = if split_two { 2 } else { 1 };
            let acts = ironwood_action_count(1, n_outs, iw_flags, false, iw_pad_min);
            let fee = quote_three_pool_v7_fee(0, 0, &[], 0, acts)?;
            let avail = note.value_zats - fee;
            if avail < 20_000 {
                return Ok(None);
            }
            if split_two {
                let half = avail / 2;
                let rest = avail - half;
                iw_outputs.push(IronwoodOutputSpec {
                    recipient: iw_key.address(1, Scope::External),
                    value_zats: u64::try_from(half)?,
                    memo,
                    is_change: false,
                });
                iw_outputs.push(IronwoodOutputSpec {
                    recipient: iw_key.address(2, Scope::External),
                    value_zats: u64::try_from(rest)?,
                    memo,
                    is_change: false,
                });
            } else {
                iw_outputs.push(IronwoodOutputSpec {
                    recipient: iw_key.address(3, Scope::External),
                    value_zats: u64::try_from(avail)?,
                    memo,
                    is_change: false,
                });
            }
        }
        "ironwood_to_ironwood_same_addr_restricted" => {
            let note = iw_notes[rng.usize_range(0, iw_notes.len() - 1)].clone();
            iw_spends.push(note.clone());
            iw_flags = OrchardFlags::CROSS_ADDRESS_DISABLED;
            iw_pad_min = Some(2);
            let acts = ironwood_action_count(1, 1, iw_flags, false, iw_pad_min);
            let fee = quote_three_pool_v7_fee(0, 0, &[], 0, acts)?;
            let avail = note.value_zats - fee;
            if avail < 10_000 {
                return Ok(None);
            }
            iw_outputs.push(IronwoodOutputSpec {
                recipient: iw_key.address(0, Scope::Internal),
                value_zats: u64::try_from(avail)?,
                memo,
                is_change: true,
            });
        }
        "ironwood_to_legacy" => {
            let note = iw_notes[rng.usize_range(0, iw_notes.len() - 1)].clone();
            iw_spends.push(note.clone());
            iw_flags = if rng.chance(1, 2) {
                OrchardFlags::OUTPUTS_DISABLED
            } else {
                OrchardFlags::ENABLED
            };
            let acts = ironwood_action_count(1, 0, iw_flags, false, iw_pad_min);
            let fee = quote_three_pool_v7_fee(0, 1, &[], 0, acts)?;
            let out_val = note.value_zats - fee;
            if out_val < 1_000 {
                return Ok(None);
            }
            legacy_outputs.push((ret_addr, out_val));
        }
        "all_three_pools_mixed" => {
            let (Some(leg_c), Some((pq_u, pq_lock_desc))) = (leg_coin_opt, pq_coin_opt) else {
                return Ok(None);
            };
            let note = iw_notes[rng.usize_range(0, iw_notes.len() - 1)].clone();
            let pq_op = parse_outpoint_str(&pq_u.outpoint)?;
            legacy_inputs.push(ConfirmedLegacyCaseCoin {
                outpoint: leg_c.outpoint,
                value_zats: leg_c.value_zats,
                script_pubkey: leg_c.script_pubkey.clone(),
            });
            legacy_input_owners.push(leg_c.owner_address.clone());
            pq_inputs.push((
                ConfirmedPqCoin {
                    outpoint: pq_op,
                    value_zats: pq_u.value_zats,
                    lock: pq_lock_desc.pq_lock()?,
                },
                pq_lock_desc.clone(),
            ));
            iw_spends.push(note.clone());
            iw_flags = OrchardFlags::ENABLED;
            let acts = ironwood_action_count(1, 1, iw_flags, false, Some(2));
            let fee = quote_three_pool_v7_fee(1, 1, &[&pq_lock_desc], 1, acts)?;
            let fresh_pq = make_fresh_pq_lock(rng)?;
            // Randomly test zero net Ironwood movement (`iw_out == note.value_zats`) OR nonzero!
            let iw_out_val = if rng.chance(1, 2) {
                u64::try_from(note.value_zats)?
            } else {
                u64::try_from((note.value_zats - 10_000).max(20_000))?
            };
            let pq_out_val = 45_000i64;
            let total_in = leg_c.value_zats + pq_u.value_zats + note.value_zats;
            let leg_out_val = total_in - i64::try_from(iw_out_val)? - pq_out_val - fee;
            if leg_out_val < 1_000 {
                return Ok(None);
            }
            legacy_outputs.push((ret_addr, leg_out_val));
            pq_outputs.push((fresh_pq.pq_lock()?, pq_out_val));
            iw_outputs.push(IronwoodOutputSpec {
                recipient: iw_key.address(rng.u32_range(1, 5), Scope::External),
                value_zats: iw_out_val,
                memo,
                is_change: false,
            });
            if rng.chance(1, 2) {
                lock_time = LockTime::Height(Height(tip_h.saturating_sub(1).max(1)));
            }
        }
        "all_dummy_zero_net_ironwood" => {
            // Legacy (and optional PQ!) tx carrying an all-dummy 0-value-balance Ironwood bundle!
            let Some(leg_c) = leg_coin_opt else { return Ok(None); };
            legacy_inputs.push(ConfirmedLegacyCaseCoin {
                outpoint: leg_c.outpoint,
                value_zats: leg_c.value_zats,
                script_pubkey: leg_c.script_pubkey.clone(),
            });
            legacy_input_owners.push(leg_c.owner_address.clone());
            iw_flags = OrchardFlags::ENABLED;
            iw_bundle_required = true;
            let acts = ironwood_action_count(0, 0, iw_flags, true, iw_pad_min);
            let fee = quote_three_pool_v7_fee(1, 1, &[], 0, acts)?;
            let out_val = leg_c.value_zats - fee;
            if out_val < 1_000 {
                return Ok(None);
            }
            legacy_outputs.push((ret_addr, out_val));
        }
        "ironwood_multi_spend_consolidate" => {
            // Consolidates 2 witnessed Ironwood notes in a single Halo2 bundle into 1 shielded note + optional PQ output!
            if iw_notes.len() < 2 {
                return Ok(None);
            }
            let n0 = iw_notes[0].clone();
            let n1 = iw_notes[1].clone();
            let total_in = n0.value_zats + n1.value_zats;
            iw_spends.push(n0);
            iw_spends.push(n1);
            iw_flags = OrchardFlags::ENABLED;
            let with_pq = rng.chance(1, 2);
            let acts = ironwood_action_count(2, 1, iw_flags, false, Some(2));
            let fee = quote_three_pool_v7_fee(0, 0, &[], usize::from(with_pq), acts)?;
            let avail = total_in - fee;
            if avail < 30_000 {
                return Ok(None);
            }
            if with_pq {
                let pq_val = 25_000i64;
                let fresh_pq = make_fresh_pq_lock(rng)?;
                pq_outputs.push((fresh_pq.pq_lock()?, pq_val));
                iw_outputs.push(IronwoodOutputSpec {
                    recipient: iw_key.address(rng.u32_range(1, 8), Scope::External),
                    value_zats: u64::try_from(avail - pq_val)?,
                    memo,
                    is_change: false,
                });
            } else {
                iw_outputs.push(IronwoodOutputSpec {
                    recipient: iw_key.address(0, Scope::Internal),
                    value_zats: u64::try_from(avail)?,
                    memo,
                    is_change: true,
                });
            }
        }
        "ironwood_multi_output_fanout_with_zero_note" => {
            // Splits 1 Ironwood note into 3 outputs: two real notes + ONE 0-zat shielded output with binary 0xFF memo!
            let note = iw_notes[rng.usize_range(0, iw_notes.len() - 1)].clone();
            iw_spends.push(note.clone());
            iw_flags = OrchardFlags::ENABLED;
            let acts = ironwood_action_count(1, 3, iw_flags, false, Some(2));
            let fee = quote_three_pool_v7_fee(0, 0, &[], 0, acts)?;
            let avail = note.value_zats - fee;
            if avail < 20_000 {
                return Ok(None);
            }
            let half = avail / 2;
            let rest = avail - half;
            let mut bin_memo = [0xffu8; 512];
            bin_memo[0] = 0xf6; // standard no-memo/binary prefix edge case
            iw_outputs.push(IronwoodOutputSpec {
                recipient: iw_key.address(1, Scope::External),
                value_zats: u64::try_from(half)?,
                memo,
                is_change: false,
            });
            iw_outputs.push(IronwoodOutputSpec {
                recipient: iw_key.address(2, Scope::External),
                value_zats: u64::try_from(rest)?,
                memo: [0u8; 512],
                is_change: false,
            });
            iw_outputs.push(IronwoodOutputSpec {
                recipient: iw_key.address(4, Scope::External),
                value_zats: 0, // 0-zatoshi shielded Ironwood note!
                memo: bin_memo,
                is_change: false,
            });
        }
        "ironwood_historical_anchor_spend" => {
            // Spends a witnessed note using its HISTORICAL creation_anchor from an earlier block (< tip)!
            let Some(orig_note) = historical_note_opt else {
                return Ok(None);
            };
            let Some((hist_note, hist_anchor)) = orig_note.as_historical_spend() else {
                return Ok(None);
            };
            chosen_anchor = hist_anchor;
            iw_spends.push(hist_note.clone());
            iw_flags = OrchardFlags::ENABLED;
            let acts = ironwood_action_count(1, 1, iw_flags, false, Some(2));
            let fee = quote_three_pool_v7_fee(0, 0, &[], 0, acts)?;
            let avail = hist_note.value_zats - fee;
            if avail < 10_000 {
                return Ok(None);
            }
            iw_outputs.push(IronwoodOutputSpec {
                recipient: iw_key.address(5, Scope::External),
                value_zats: u64::try_from(avail)?,
                memo,
                is_change: false,
            });
        }
        _ => return Ok(None),
    }

    // Recompute exact fee matching final legacy/PQ/Ironwood counts & reserve transparent inputs!
    let pq_lock_refs: Vec<&ProvisionedLock> = pq_inputs.iter().map(|(_, l)| l).collect();
    let iw_acts = ironwood_action_count(
        iw_spends.len(),
        iw_outputs.len(),
        iw_flags,
        iw_bundle_required,
        iw_pad_min,
    );
    let explicit_fee_zats = quote_three_pool_v7_fee(
        legacy_inputs.len(),
        legacy_outputs.len(),
        &pq_lock_refs,
        pq_outputs.len(),
        iw_acts,
    )?;

    // Build AttemptInputRefs for atomic reservation & tracking of transparent/PQ inputs.
    let mut input_refs: Vec<AttemptInputRef> = Vec::new();
    for (c, owner) in legacy_inputs.iter().zip(&legacy_input_owners) {
        input_refs.push(AttemptInputRef {
            outpoint: format_outpoint(&c.outpoint),
            kind: OutputKind::Legacy,
            value_zats: c.value_zats,
            locking_hex: hex::encode(&c.script_pubkey),
            owner_address: owner.clone(),
        });
    }
    for (c, lock_desc) in &pq_inputs {
        input_refs.push(AttemptInputRef {
            outpoint: format_outpoint(&c.outpoint),
            kind: OutputKind::Pq,
            value_zats: c.value_zats,
            locking_hex: encode_pq_lock_hex(&c.lock),
            owner_address: lock_desc.pq_address.clone(),
        });
    }

    // Reserve transparent/PQ inputs atomically before proving or signing!
    if !input_refs.is_empty() {
        let mut st = state_arc.lock().await;
        st.reserve_inputs_atomic(&instance_id, &input_refs)?;
        st.save(state_dir)?;
    }

    // 3. Build, Halo2-prove, RedPallas/ECDSA/Bonsai-sign, and locally verify off async thread!
    let leg_in_cl = legacy_inputs.clone();
    let leg_out_cl = legacy_outputs.clone();
    let pq_in_cl = pq_inputs.clone();
    let pq_out_cl = pq_outputs.clone();
    let iw_spends_cl = iw_spends.clone();
    let iw_outs_cl = iw_outputs.clone();
    let iw_key_cl = iw_key.clone();
    let keys_cl = treasury_keys.to_vec();
    let store_cl = signer_store.clone();
    let leg_seqs = vec![u32::MAX; legacy_inputs.len()];
    let pq_seqs = vec![u32::MAX; pq_inputs.len()];

    let sign_start = Instant::now();
    let build_res = tokio::task::spawn_blocking(move || {
        build_three_pool_v7_tx(ThreePoolTxRequest {
            network,
            legacy_inputs: &leg_in_cl,
            legacy_outputs: leg_out_cl,
            pq_inputs: &pq_in_cl,
            pq_outputs: pq_out_cl,
            ironwood_spends: &iw_spends_cl,
            ironwood_outputs: iw_outs_cl,
            ironwood_wallet: &iw_key_cl,
            ironwood_flags: iw_flags,
            ironwood_bundle_required: iw_bundle_required,
            ironwood_pad_to_minimum: iw_pad_min,
            ironwood_anchor: chosen_anchor,
            legacy_sequences: leg_seqs,
            pq_sequences: pq_seqs,
            lock_time,
            expiry_height,
            explicit_fee_zats,
            treasury_keys: &keys_cl,
            signer_store: &store_cl,
        })
    })
    .await
    .map_err(|e| eyre!("3-pool tx builder task panicked: {e}"))?;
    let sign_ms = u64::try_from(sign_start.elapsed().as_millis()).unwrap_or(u64::MAX);

    let (built, charges) = match build_res {
        Ok(pair) => pair,
        Err(err) => {
            if !input_refs.is_empty() {
                let mut st = state_arc.lock().await;
                st.release_reservations(&input_refs);
                st.save(state_dir)?;
            }
            return Err(err).wrap_err_with(|| format!("building 3-pool scenario {scenario}"));
        }
    };

    // Persist any Bonsai charges & newly created PQ lock descriptors immediately.
    {
        let mut st = state_arc.lock().await;
        for (sid, cnt) in &charges {
            let pk_hex = pq_inputs
                .iter()
                .flat_map(|(_, l)| l.signer_ids.iter().zip(&l.public_keys_hex))
                .find(|(id, _)| *id == sid)
                .map(|(_, pk)| pk.clone())
                .unwrap_or_default();
            st.record_signer_charge(sid, &pk_hex, *cnt, super::keys::BONSAI_REGULAR_SIGNING_BUDGET);
        }
        for lock in &created_pq_locks {
            if let Ok(pq_lock) = lock.pq_lock() {
                st.extra_controlled_pq_locks
                    .insert(encode_pq_lock_hex(&pq_lock), lock.clone());
            }
            for (sid, pk) in lock.signer_ids.iter().zip(&lock.public_keys_hex) {
                let issued = signer_store.signatures_issued(sid).unwrap_or(0);
                st.record_signer_charge(sid, pk, issued, super::keys::BONSAI_REGULAR_SIGNING_BUDGET);
            }
        }
        st.save(state_dir)?;
    }

    let decoded_cov = decode_and_classify(&built.raw_hex)?;

    // 4. Recheck fork identity & fire live adversarial Ironwood+PQ mutation probes BEFORE valid submit!
    recheck_fork_identity(
        &manifest_url,
        &manifest,
        &ckpt,
        rpc,
        allow_regtest,
        options.rpc_timeout,
    )
    .await?;

    if options.adversarial_probes > 0 {
        let spent_legacy: Vec<Output> = legacy_inputs
            .iter()
            .map(|c| Ok(Output::new(amount(c.value_zats)?, Script::new(&c.script_pubkey))))
            .collect::<Result<_>>()?;
        let spent_pq: Vec<PqOutput> = pq_inputs
            .iter()
            .map(|(c, _)| Ok(PqOutput { value: amount(c.value_zats)?, lock: c.lock }))
            .collect::<Result<_>>()?;
        let raw_cl = built.raw_hex.clone();
        let probe_seed = options
            .probe_seed
            .wrapping_add((wave_num as u64).wrapping_mul(100_000))
            .wrapping_add(step_idx as u64);
        let probe_count = options.adversarial_probes;
        let mutations = tokio::task::spawn_blocking(move || {
            let src = MutationSource {
                valid_raw_hex: &raw_cl,
                spent_legacy: &spent_legacy,
                spent_pq: &spent_pq,
                network,
                tip_height: tip_h,
            };
            generate_adversarial_mutations(&src, probe_seed, probe_count)
        })
        .await
        .map_err(|e| eyre!("3-pool mutation task panicked: {e}"))??;

        let (outcomes, probe_traces) =
            probe_mutations_against_node(rpc, &instance_id, tip_h, &mutations).await;
        for o in &outcomes {
            if o.anomaly.is_some() {
                let _ = append_jsonl_line(&RunState::fuzz_findings_path(state_dir), o);
            }
        }
        for tr in &probe_traces {
            let _ = append_trace_line(&RunState::fuzz_traces_path(state_dir), tr);
        }
        probe_sink.lock().await.extend(outcomes);
        trace_sink.lock().await.extend(probe_traces);
    }

    // 5. Submit valid 3-pool transaction, time RPC & confirmation, verify mined bytes!
    let tip_at_submit = fetch_tip(rpc).await.map(|(h, _)| h).unwrap_or(tip_h);
    let submitted_at_unix_ms = now_unix_ms();
    let submit_start = Instant::now();
    let submit_res = submit_raw_tx_idempotent(rpc, &built.raw_hex, &built.txid).await;
    let submit_rpc_ms = u64::try_from(submit_start.elapsed().as_millis()).unwrap_or(u64::MAX);

    let mut pools = pools_from_inputs_and_outputs(&input_refs, &built);
    if !pools.iter().any(|p| p == "ironwood") {
        pools.push("ironwood".to_string());
    }

    if let Err(SubmitOutcome::Rejected(msg)) = &submit_res {
        let rej_ev = LifecycleEvent {
            at_unix_ms: now_unix_ms(),
            elapsed_since_submit_ms: submit_rpc_ms,
            tip_height: tip_at_submit,
            state: TxLifecycleState::Rejected,
            detail: msg.clone(),
            block_hash: None,
            block_height: None,
            confirmations: Some(0),
        };
        let fail_trace = TxTraceRecord {
            trace_id: format!("{instance_id}:valid"),
            instance_id: instance_id.clone(),
            label: scenario.to_string(),
            category: "ironwood_crosspool".to_string(),
            expectation: TxExpectation::AcceptAndConfirm,
            verdict: TraceVerdict::UnexpectedReject,
            final_state: TxLifecycleState::Rejected,
            txid: built.txid.clone(),
            raw_bytes_sha256: raw_bytes_sha256_hex(
                &hex::decode(&built.raw_hex).unwrap_or_default(),
            ),
            serialized_bytes: built.raw_hex.len() / 2,
            pools_touched: pools.clone(),
            feature_tags: vec![scenario.to_string()],
            coverage_id: Some(decoded_cov.coverage_id.clone()),
            expiry_height: expiry_height.0,
            expected_reject_reason: None,
            sign_ms: Some(sign_ms),
            submitted_at_unix_ms,
            tip_height_at_submit: tip_at_submit,
            submit_rpc_ms,
            immediate_rpc_status: "rejected".to_string(),
            immediate_rpc_detail: msg.clone(),
            post_check_in_mempool: false,
            ever_in_mempool: false,
            delayed_recheck_performed: false,
            observed_block_hash: None,
            observed_block_height: None,
            confirmations: 0,
            evicted_at_height: None,
            reorged_from_block: None,
            reorg_count: 0,
            mempool_accept_ms: None,
            confirm_ms: None,
            confirm_blocks: None,
            fee_zats: Some(built.fee_zats),
            lifecycle_events: vec![rej_ev],
            raw_hex: Some(built.raw_hex.clone()),
        };
        let _ = append_trace_line(&RunState::fuzz_traces_path(state_dir), &fail_trace);
        let _ = append_jsonl_line(&RunState::fuzz_findings_path(state_dir), &fail_trace);
        trace_sink.lock().await.push(fail_trace);
        if !input_refs.is_empty() {
            let mut st = state_arc.lock().await;
            st.release_reservations(&input_refs);
            st.save(state_dir)?;
        }
        return Err(eyre!(
            "3-pool tx {instance_id} ({}) rejected by node: {msg}",
            built.txid
        ));
    }

    let deadline = Instant::now() + options.max_wait;
    let mut mempool_accept_ms: Option<u64> = None;
    let (block_hash, conf_height, actual_fee_zats) = loop {
        match check_tx_status(rpc, &built, &input_refs, expiry_height.0).await? {
            ObservedTxStatus::Confirmed {
                block_hash,
                height,
                actual_fee_zats,
            } => break (block_hash, height, actual_fee_zats),
            ObservedTxStatus::InMempool => {
                if mempool_accept_ms.is_none() {
                    mempool_accept_ms = Some(
                        u64::try_from(submit_start.elapsed().as_millis()).unwrap_or(u64::MAX),
                    );
                }
            }
            ObservedTxStatus::AbsentStillValid => {
                let _ = submit_raw_tx_idempotent(rpc, &built.raw_hex, &built.txid).await;
            }
            ObservedTxStatus::Expired => {
                return Err(eyre!("3-pool tx {instance_id} expired before confirmation"));
            }
            ObservedTxStatus::Conflicted { conflict_txid } => {
                return Err(eyre!(
                    "3-pool tx {instance_id} conflicted with {conflict_txid:?}"
                ));
            }
        }
        ensure!(
            Instant::now() < deadline,
            "timed out waiting for 3-pool tx {instance_id} ({}) confirmation",
            built.txid
        );
        tokio::time::sleep(options.poll_interval).await;
    };

    let confirm_ms = u64::try_from(submit_start.elapsed().as_millis()).unwrap_or(u64::MAX);
    let mp_ms = mempool_accept_ms.unwrap_or(confirm_ms);
    let confirm_blocks = conf_height.saturating_sub(tip_at_submit);

    // 6. Credit confirmed legacy & PQ outputs, mark spent inputs, record fee in RunState!
    {
        let mut st = state_arc.lock().await;
        for inp in &input_refs {
            st.mark_utxo_spent(&inp.outpoint, &built.txid, &block_hash, conf_height);
        }
        if !input_refs.is_empty() {
            st.mark_reservations_spent(&input_refs);
        }
        st.confirmed_fees.insert(
            built.txid.clone(),
            ConfirmedFeeRecord {
                txid: built.txid.clone(),
                fee_zats: actual_fee_zats,
                nsm_burned_zats: 0,
                block_hash: block_hash.clone(),
                height: conf_height,
            },
        );
        for out in &built.outputs {
            let outpoint = format!("{}:{}", built.txid, out.index);
            match out.kind {
                OutputKind::Legacy => {
                    st.credit_utxo_once(TrackedUtxo {
                        outpoint,
                        kind: OutputKind::Legacy,
                        value_zats: out.value_zats,
                        locking_hex: out.locking_hex.clone(),
                        owner_address: ret_addr.to_string(),
                        case_instance_id: None,
                        created_height: conf_height,
                        created_block_hash: block_hash.clone(),
                        origin: UtxoOrigin::CaseReturn,
                        spent_by_txid: None,
                        spent_block_hash: None,
                        spent_height: None,
                    });
                }
                OutputKind::Pq => {
                    let pq_owner = st
                        .extra_controlled_pq_locks
                        .get(&out.locking_hex)
                        .map(|l| l.pq_address.clone())
                        .unwrap_or_default();
                    st.credit_utxo_once(TrackedUtxo {
                        outpoint,
                        kind: OutputKind::Pq,
                        value_zats: out.value_zats,
                        locking_hex: out.locking_hex.clone(),
                        owner_address: pq_owner,
                        case_instance_id: Some(instance_id.clone()),
                        created_height: conf_height,
                        created_block_hash: block_hash.clone(),
                        origin: UtxoOrigin::CaseRollover,
                        spent_by_txid: None,
                        spent_block_hash: None,
                        spent_height: None,
                    });
                }
            }
        }
        st.save(state_dir)?;
    }

    // 7. Rescan Ironwood ledger so newly created notes immediately receive valid Merkle witnesses!
    let _ = iw_ledger.scan_to_tip(rpc, iw_key).await?;

    // 8. Persist full expectation + timing trace & fuzz log entry!
    let ok_trace = TxTraceRecord {
        trace_id: format!("{instance_id}:valid"),
        instance_id: instance_id.clone(),
        label: scenario.to_string(),
        category: "ironwood_crosspool".to_string(),
        expectation: TxExpectation::AcceptAndConfirm,
        verdict: TraceVerdict::Pass,
        final_state: TxLifecycleState::Committed,
        txid: built.txid.clone(),
        raw_bytes_sha256: raw_bytes_sha256_hex(&hex::decode(&built.raw_hex).unwrap_or_default()),
        serialized_bytes: built.raw_hex.len() / 2,
        pools_touched: pools,
        feature_tags: vec![scenario.to_string()],
        coverage_id: Some(decoded_cov.coverage_id.clone()),
        expiry_height: expiry_height.0,
        expected_reject_reason: None,
        sign_ms: Some(sign_ms),
        submitted_at_unix_ms,
        tip_height_at_submit: tip_at_submit,
        submit_rpc_ms,
        immediate_rpc_status: "accepted".to_string(),
        immediate_rpc_detail: built.txid.clone(),
        post_check_in_mempool: false,
        ever_in_mempool: true,
        delayed_recheck_performed: false,
        observed_block_hash: Some(block_hash.clone()),
        observed_block_height: Some(conf_height),
        confirmations: 1,
        evicted_at_height: None,
        reorged_from_block: None,
        reorg_count: 0,
        mempool_accept_ms: Some(mp_ms),
        confirm_ms: Some(confirm_ms),
        confirm_blocks: Some(confirm_blocks),
        fee_zats: Some(actual_fee_zats),
        lifecycle_events: vec![
            LifecycleEvent {
                at_unix_ms: submitted_at_unix_ms.saturating_add(mp_ms),
                elapsed_since_submit_ms: mp_ms,
                tip_height: tip_at_submit,
                state: TxLifecycleState::MempoolAccepted,
                detail: format!("Ironwood 3-pool tx {scenario} accepted"),
                block_hash: None,
                block_height: None,
                confirmations: Some(0),
            },
            LifecycleEvent {
                at_unix_ms: now_unix_ms(),
                elapsed_since_submit_ms: confirm_ms,
                tip_height: conf_height,
                state: TxLifecycleState::Committed,
                detail: format!("committed in block {block_hash} at height {conf_height}"),
                block_hash: Some(block_hash.clone()),
                block_height: Some(conf_height),
                confirmations: Some(1),
            },
        ],
        raw_hex: None,
    };
    let _ = append_trace_line(&RunState::fuzz_traces_path(state_dir), &ok_trace);
    trace_sink.lock().await.push(ok_trace);

    let _ = append_jsonl_line(
        &RunState::fuzz_log_path(state_dir),
        &json!({
            "wave": wave_num,
            "instance_id": instance_id,
            "scenario": scenario,
            "coverage_id": decoded_cov.coverage_id,
            "txid": built.txid,
            "serialized_bytes": decoded_cov.serialized_bytes,
            "fee_zats": actual_fee_zats,
            "block_height": conf_height,
            "block_hash": block_hash,
            "sign_ms": sign_ms,
            "submit_rpc_ms": submit_rpc_ms,
            "confirm_ms": confirm_ms,
            "confirm_blocks": confirm_blocks,
        }),
    );

    Ok(Some((scenario.to_string(), decoded_cov.coverage_id)))
}

/// Executes an unmined 3-hop PQ mempool dependency chain (`tx_0` Legacy -> PQ0, `tx_1` unmined
/// PQ0 -> PQ1, `tx_2` unmined PQ1 -> Legacy return with CPFP fee bump!), submitting all three
/// back-to-back into the mempool BEFORE `tx_0` mines (testing Zakura PR #2965)!
#[allow(clippy::too_many_arguments)]
async fn execute_unmined_pq_mempool_chain_step(
    state_dir: &Path,
    state_arc: &Arc<Mutex<RunState>>,
    rpc: &RpcClient,
    treasury_keys: &[TreasuryKey],
    signer_store: &BonsaiSignerStore,
    rng: &mut FuzzRng,
    wave_num: usize,
    options: &RunOptions,
    probe_sink: &Arc<Mutex<Vec<ProbeOutcome>>>,
    trace_sink: &Arc<Mutex<Vec<TxTraceRecord>>>,
) -> Result<usize> {
    let (inv, network, ret_addr, manifest_url, manifest, ckpt, allow_regtest) = {
        let mut st = state_arc.lock().await;
        let inv = snapshot_inventory(rpc, &st, treasury_keys).await?;
        record_external_utxos_from_snapshot(&mut st, &inv);
        let ret: Address = st
            .return_address
            .clone()
            .ok_or_else(|| eyre!("missing return_address for mempool chain step"))?
            .parse()?;
        (
            inv,
            st.network,
            ret,
            st.manifest_url.clone(),
            st.manifest.clone(),
            st.checkpoint.clone(),
            st.allow_regtest,
        )
    };

    let Some(root_coin) = inv
        .eligible_coins
        .iter()
        .find(|c| c.value_zats >= 200_000)
        .cloned()
    else {
        return Ok(0);
    };

    let chain_id = format!("fuzz-mempool-chain-w{wave_num:04}");
    let root_ref = AttemptInputRef {
        outpoint: format_outpoint(&root_coin.outpoint),
        kind: OutputKind::Legacy,
        value_zats: root_coin.value_zats,
        locking_hex: hex::encode(&root_coin.script_pubkey),
        owner_address: root_coin.owner_address.clone(),
    };

    // Reserve root legacy coin atomically BEFORE signing any hop!
    {
        let mut st = state_arc.lock().await;
        st.reserve_inputs_atomic(&chain_id, std::slice::from_ref(&root_ref))?;
        st.save(state_dir)?;
    }

    // Build all 3 chained hops off the async executor (each spending the unmined PQ output of the previous hop!).
    let keys_cl = treasury_keys.to_vec();
    let store_cl = signer_store.clone();
    let chain_id_cl = chain_id.clone();
    let seed_step = rng.next_u64();
    let root_coin_cl = root_coin.clone();

    struct BuiltMempoolHop {
        hop_id: String,
        built: BuiltTxResult,
        in_refs: Vec<AttemptInputRef>,
        spent_leg: Vec<Output>,
        spent_pq: Vec<PqOutput>,
        locks: Vec<ProvisionedLock>,
        charges: Vec<(String, u64)>,
    }

    let sign_start = Instant::now();
    let built_hops_res = tokio::task::spawn_blocking(move || -> Result<Vec<BuiltMempoolHop>> {
        let mut lrng = FuzzRng::from_seed(seed_step);
        let (tpl0, _, _) = generate_random_pq_lock_template(&mut lrng, 1, 0);
        let (tpl1, _, _) = generate_random_pq_lock_template(&mut lrng, 1, 0);
        let lock0 = provision_lock(&tpl0, network, &store_cl)?;
        let lock1 = provision_lock(&tpl1, network, &store_cl)?;

        // Hop 0: Confirmed Legacy -> PQ lock0 (+ optional legacy change)
        let pq0_val = 150_000i64.min(root_coin_cl.value_zats - 20_000);
        let rec0 = vec![FanoutRecipient::Pq {
            ordinal: 0,
            value_zats: pq0_val,
            lock: lock0.pq_lock()?,
        }];
        let tx0 = build_signed_fanout_tx(
            &keys_cl,
            std::slice::from_ref(&root_coin_cl),
            &rec0,
            &ret_addr,
            network,
        )?;
        let pq0_out = tx0
            .outputs
            .iter()
            .find(|o| o.kind == OutputKind::Pq)
            .ok_or_else(|| eyre!("hop 0 missing PQ output"))?;
        let pq0_op = OutPoint {
            hash: tx0.txid.parse()?,
            index: pq0_out.index,
        };
        let pq0_coin = ConfirmedPqCoin {
            outpoint: pq0_op,
            value_zats: pq0_out.value_zats,
            lock: lock0.pq_lock()?,
        };
        let tx0_spent_leg = vec![Output::new(
            amount(root_coin_cl.value_zats)?,
            Script::new(&root_coin_cl.script_pubkey),
        )];
        let tx0_in_refs = vec![AttemptInputRef {
            outpoint: format_outpoint(&root_coin_cl.outpoint),
            kind: OutputKind::Legacy,
            value_zats: root_coin_cl.value_zats,
            locking_hex: hex::encode(&root_coin_cl.script_pubkey),
            owner_address: root_coin_cl.owner_address.clone(),
        }];

        // Hop 1: Unmined PQ0 -> PQ1 (pq-only rollover!)
        let prov1 = ProvisionedCase {
            instance_id: format!("{chain_id_cl}-hop1"),
            case_id: "mempool-chain-hop1-pq-to-pq".to_string(),
            network,
            locks: vec![lock0.clone()],
            rollover_lock: Some(lock1.clone()),
            extra_rollover_locks: Vec::new(),
            coin_slots: vec![ProvisionedCoinSlot {
                lock_index: Some(0),
                value_zats: pq0_coin.value_zats,
                fanout_ordinal: None,
            }],
            spend_plan: ValidSpendPlan::Dynamic(DynamicSpendPlan {
                pq_sequences: vec![u32::MAX],
                legacy_sequences: Vec::new(),
                lock_time_raw: 0,
                expiry_height: 0,
                extra_fee_zats: 0,
                legacy_output_splits_zats: Vec::new(),
                pq_rollover_outputs_zats: vec![60_000],
                pq_only_outputs: true,
                nsm_burn_zats: 0,
                op_return_data: None,
            }),
            quoted_spend_fee_zats: 0,
        };
        let (tx1, charges1) = build_signed_case_spend(
            &prov1,
            &ret_addr,
            std::slice::from_ref(&pq0_coin),
            &[],
            &store_cl,
            &keys_cl,
        )?;
        let pq1_out = tx1
            .outputs
            .iter()
            .find(|o| o.kind == OutputKind::Pq)
            .ok_or_else(|| eyre!("hop 1 missing PQ output"))?;
        let pq1_op = OutPoint {
            hash: tx1.txid.parse()?,
            index: pq1_out.index,
        };
        let pq1_coin = ConfirmedPqCoin {
            outpoint: pq1_op,
            value_zats: pq1_out.value_zats,
            lock: lock1.pq_lock()?,
        };
        let tx1_spent_pq = vec![PqOutput {
            value: amount(pq0_coin.value_zats)?,
            lock: pq0_coin.lock,
        }];
        let tx1_in_refs = vec![AttemptInputRef {
            outpoint: format_outpoint(&pq0_op),
            kind: OutputKind::Pq,
            value_zats: pq0_coin.value_zats,
            locking_hex: encode_pq_lock_hex(&pq0_coin.lock),
            owner_address: lock0.pq_address.clone(),
        }];

        // Hop 2: Unmined PQ1 -> Legacy return (+400 zat CPFP bump!)
        let prov2 = ProvisionedCase {
            instance_id: format!("{chain_id_cl}-hop2"),
            case_id: "mempool-chain-hop2-pq-cpfp".to_string(),
            network,
            locks: vec![lock1.clone()],
            rollover_lock: None,
            extra_rollover_locks: Vec::new(),
            coin_slots: vec![ProvisionedCoinSlot {
                lock_index: Some(0),
                value_zats: pq1_coin.value_zats,
                fanout_ordinal: None,
            }],
            spend_plan: ValidSpendPlan::Dynamic(DynamicSpendPlan {
                pq_sequences: vec![u32::MAX],
                legacy_sequences: Vec::new(),
                lock_time_raw: 0,
                expiry_height: 0,
                extra_fee_zats: 400, // CPFP bump on grandchild!
                legacy_output_splits_zats: Vec::new(),
                pq_rollover_outputs_zats: Vec::new(),
                pq_only_outputs: false,
                nsm_burn_zats: 0,
                op_return_data: None,
            }),
            quoted_spend_fee_zats: 0,
        };
        let (tx2, charges2) = build_signed_case_spend(
            &prov2,
            &ret_addr,
            std::slice::from_ref(&pq1_coin),
            &[],
            &store_cl,
            &keys_cl,
        )?;
        let tx2_spent_pq = vec![PqOutput {
            value: amount(pq1_coin.value_zats)?,
            lock: pq1_coin.lock,
        }];
        let tx2_in_refs = vec![AttemptInputRef {
            outpoint: format_outpoint(&pq1_op),
            kind: OutputKind::Pq,
            value_zats: pq1_coin.value_zats,
            locking_hex: encode_pq_lock_hex(&pq1_coin.lock),
            owner_address: lock1.pq_address.clone(),
        }];

        Ok(vec![
            BuiltMempoolHop {
                hop_id: format!("{chain_id_cl}-hop0"),
                built: tx0,
                in_refs: tx0_in_refs,
                spent_leg: tx0_spent_leg,
                spent_pq: Vec::new(),
                locks: vec![lock0.clone()],
                charges: Vec::new(),
            },
            BuiltMempoolHop {
                hop_id: format!("{chain_id_cl}-hop1"),
                built: tx1,
                in_refs: tx1_in_refs,
                spent_leg: Vec::new(),
                spent_pq: tx1_spent_pq,
                locks: vec![lock1.clone()],
                charges: charges1,
            },
            BuiltMempoolHop {
                hop_id: format!("{chain_id_cl}-hop2"),
                built: tx2,
                in_refs: tx2_in_refs,
                spent_leg: Vec::new(),
                spent_pq: tx2_spent_pq,
                locks: Vec::new(),
                charges: charges2,
            },
        ])
    })
    .await
    .map_err(|e| eyre!("mempool chain builder panicked: {e}"))?;
    let sign_ms_total = u64::try_from(sign_start.elapsed().as_millis()).unwrap_or(u64::MAX);

    let hops = match built_hops_res {
        Ok(h) => h,
        Err(err) => {
            let mut st = state_arc.lock().await;
            st.release_reservations(std::slice::from_ref(&root_ref));
            st.save(state_dir)?;
            return Err(err);
        }
    };

    // Persist monotonic signer charges & intermediate PQ lock descriptors immediately.
    {
        let mut st = state_arc.lock().await;
        for hop in &hops {
            for lock in &hop.locks {
                if let Ok(pq_lock) = lock.pq_lock() {
                    st.extra_controlled_pq_locks
                        .insert(encode_pq_lock_hex(&pq_lock), lock.clone());
                }
                for (sid, pk) in lock.signer_ids.iter().zip(&lock.public_keys_hex) {
                    let issued = signer_store.signatures_issued(sid).unwrap_or(0);
                    st.record_signer_charge(sid, pk, issued, super::keys::BONSAI_REGULAR_SIGNING_BUDGET);
                }
            }
            for (sid, cnt) in &hop.charges {
                let pk_hex = st
                    .signer_ledger
                    .get(sid)
                    .map(|l| l.public_key_hex.clone())
                    .unwrap_or_default();
                st.record_signer_charge(sid, &pk_hex, *cnt, super::keys::BONSAI_REGULAR_SIGNING_BUDGET);
            }
        }
        st.save(state_dir)?;
    }

    recheck_fork_identity(
        &manifest_url,
        &manifest,
        &ckpt,
        rpc,
        allow_regtest,
        options.rpc_timeout,
    )
    .await?;

    // Submit ALL 3 hops back-to-back into the mempool BEFORE hop 0 confirms!
    let tip_at_submit = fetch_tip(rpc).await.map(|(h, _)| h).unwrap_or(inv.tip_height);
    let mut submitted_hops: Vec<(String, BuiltTxResult, Vec<AttemptInputRef>, u64, Instant, u64)> =
        Vec::new();

    for (hop_idx, BuiltMempoolHop { hop_id, built, in_refs, spent_leg, spent_pq, .. }) in hops.into_iter().enumerate() {
        // Probe adversarial mutations on hop 1 (spending an unmined PQ output!) before broadcasting valid hop 1!
        if hop_idx == 1 && options.adversarial_probes > 0 {
            let raw_cl = built.raw_hex.clone();
            let probe_count = options.adversarial_probes.min(4);
            let probe_seed = options.probe_seed ^ (wave_num as u64).wrapping_mul(0x9e37_79b9);
            if let Ok(Ok(muts)) = tokio::task::spawn_blocking(move || {
                let src = MutationSource {
                    valid_raw_hex: &raw_cl,
                    spent_legacy: &spent_leg,
                    spent_pq: &spent_pq,
                    network,
                    tip_height: tip_at_submit,
                };
                generate_adversarial_mutations(&src, probe_seed, probe_count)
            })
            .await
            {
                let (outcomes, ptraces) =
                    probe_mutations_against_node(rpc, &hop_id, tip_at_submit, &muts).await;
                for o in &outcomes {
                    if o.anomaly.is_some() {
                        let _ = append_jsonl_line(&RunState::fuzz_findings_path(state_dir), o);
                    }
                }
                for tr in &ptraces {
                    let _ = append_trace_line(&RunState::fuzz_traces_path(state_dir), tr);
                }
                probe_sink.lock().await.extend(outcomes);
                trace_sink.lock().await.extend(ptraces);
            }
        }

        let sub_unix = now_unix_ms();
        let sub_start = Instant::now();
        let res = submit_raw_tx_idempotent(rpc, &built.raw_hex, &built.txid).await;
        let sub_ms = u64::try_from(sub_start.elapsed().as_millis()).unwrap_or(u64::MAX);

        if let Err(SubmitOutcome::Rejected(msg)) = res {
            let rej_trace = TxTraceRecord {
                trace_id: format!("{hop_id}:valid"),
                instance_id: hop_id.clone(),
                label: format!("unmined_pq_chain_hop{hop_idx}"),
                category: "mempool_chain".to_string(),
                expectation: TxExpectation::AcceptAndConfirm,
                verdict: TraceVerdict::UnexpectedReject,
                final_state: TxLifecycleState::Rejected,
                txid: built.txid.clone(),
                raw_bytes_sha256: raw_bytes_sha256_hex(
                    &hex::decode(&built.raw_hex).unwrap_or_default(),
                ),
                serialized_bytes: built.raw_hex.len() / 2,
                pools_touched: pools_from_inputs_and_outputs(&in_refs, &built),
                feature_tags: vec!["unmined_pq_mempool_chain".to_string()],
                coverage_id: None,
                expiry_height: 0,
                expected_reject_reason: None,
                sign_ms: Some(sign_ms_total / 3),
                submitted_at_unix_ms: sub_unix,
                tip_height_at_submit: tip_at_submit,
                submit_rpc_ms: sub_ms,
                immediate_rpc_status: "rejected".to_string(),
                immediate_rpc_detail: msg.clone(),
                post_check_in_mempool: false,
                ever_in_mempool: false,
                delayed_recheck_performed: false,
                observed_block_hash: None,
                observed_block_height: None,
                confirmations: 0,
                evicted_at_height: None,
                reorged_from_block: None,
                reorg_count: 0,
                mempool_accept_ms: None,
                confirm_ms: None,
                confirm_blocks: None,
                fee_zats: Some(built.fee_zats),
                lifecycle_events: vec![LifecycleEvent {
                    at_unix_ms: now_unix_ms(),
                    elapsed_since_submit_ms: sub_ms,
                    tip_height: tip_at_submit,
                    state: TxLifecycleState::Rejected,
                    detail: msg.clone(),
                    block_hash: None,
                    block_height: None,
                    confirmations: Some(0),
                }],
                raw_hex: Some(built.raw_hex.clone()),
            };
            let _ = append_trace_line(&RunState::fuzz_traces_path(state_dir), &rej_trace);
            let _ = append_jsonl_line(&RunState::fuzz_findings_path(state_dir), &rej_trace);
            trace_sink.lock().await.push(rej_trace);
            if hop_idx == 0 {
                let mut st = state_arc.lock().await;
                st.release_reservations(std::slice::from_ref(&root_ref));
                st.save(state_dir)?;
                return Ok(0);
            }
            break;
        }
        submitted_hops.push((hop_id, built, in_refs, sub_unix, sub_start, sub_ms));
    }

    // Wait for every accepted hop in order to confirm, crediting all outputs/fees accurately!
    let mut confirmed_count = 0usize;
    for (hop_idx, (hop_id, built, in_refs, sub_unix, sub_start, sub_ms)) in submitted_hops.into_iter().enumerate() {
        let deadline = Instant::now() + options.max_wait;
        let mut mp_ms: Option<u64> = None;
        let (block_hash, conf_height, actual_fee_zats) = loop {
            match check_tx_status(rpc, &built, &in_refs, 0).await? {
                ObservedTxStatus::Confirmed {
                    block_hash,
                    height,
                    actual_fee_zats,
                } => break (block_hash, height, actual_fee_zats),
                ObservedTxStatus::InMempool => {
                    if mp_ms.is_none() {
                        mp_ms = Some(u64::try_from(sub_start.elapsed().as_millis()).unwrap_or(u64::MAX));
                    }
                }
                ObservedTxStatus::AbsentStillValid => {
                    let _ = submit_raw_tx_idempotent(rpc, &built.raw_hex, &built.txid).await;
                }
                ObservedTxStatus::Expired | ObservedTxStatus::Conflicted { .. } => {
                    return Ok(confirmed_count);
                }
            }
            if Instant::now() >= deadline {
                return Ok(confirmed_count);
            }
            tokio::time::sleep(options.poll_interval).await;
        };

        let confirm_ms = u64::try_from(sub_start.elapsed().as_millis()).unwrap_or(u64::MAX);
        let eff_mp_ms = mp_ms.unwrap_or(confirm_ms);
        let confirm_blocks = conf_height.saturating_sub(tip_at_submit);

        {
            let mut st = state_arc.lock().await;
            for inp in &in_refs {
                st.mark_utxo_spent(&inp.outpoint, &built.txid, &block_hash, conf_height);
            }
            if hop_idx == 0 {
                st.mark_reservations_spent(std::slice::from_ref(&root_ref));
            }
            st.confirmed_fees.insert(
                built.txid.clone(),
                ConfirmedFeeRecord {
                    txid: built.txid.clone(),
                    fee_zats: actual_fee_zats,
                    nsm_burned_zats: 0,
                    block_hash: block_hash.clone(),
                    height: conf_height,
                },
            );
            for out in &built.outputs {
                let outpoint = format!("{}:{}", built.txid, out.index);
                match out.kind {
                    OutputKind::Legacy => {
                        st.credit_utxo_once(TrackedUtxo {
                            outpoint,
                            kind: OutputKind::Legacy,
                            value_zats: out.value_zats,
                            locking_hex: out.locking_hex.clone(),
                            owner_address: ret_addr.to_string(),
                            case_instance_id: None,
                            created_height: conf_height,
                            created_block_hash: block_hash.clone(),
                            origin: UtxoOrigin::CaseReturn,
                            spent_by_txid: None,
                            spent_block_hash: None,
                            spent_height: None,
                        });
                    }
                    OutputKind::Pq => {
                        let pq_owner = st
                            .extra_controlled_pq_locks
                            .get(&out.locking_hex)
                            .map(|l| l.pq_address.clone())
                            .unwrap_or_default();
                        st.credit_utxo_once(TrackedUtxo {
                            outpoint,
                            kind: OutputKind::Pq,
                            value_zats: out.value_zats,
                            locking_hex: out.locking_hex.clone(),
                            owner_address: pq_owner,
                            case_instance_id: Some(hop_id.clone()),
                            created_height: conf_height,
                            created_block_hash: block_hash.clone(),
                            origin: UtxoOrigin::CaseRollover,
                            spent_by_txid: None,
                            spent_block_hash: None,
                            spent_height: None,
                        });
                    }
                }
            }
            st.save(state_dir)?;
        }

        let cov_id = decode_and_classify(&built.raw_hex)
            .ok()
            .map(|d| d.coverage_id);
        let ok_trace = TxTraceRecord {
            trace_id: format!("{hop_id}:valid"),
            instance_id: hop_id.clone(),
            label: format!("unmined_pq_chain_hop{hop_idx}"),
            category: "mempool_chain".to_string(),
            expectation: TxExpectation::AcceptAndConfirm,
            verdict: TraceVerdict::Pass,
            final_state: TxLifecycleState::Committed,
            txid: built.txid.clone(),
            raw_bytes_sha256: raw_bytes_sha256_hex(&hex::decode(&built.raw_hex).unwrap_or_default()),
            serialized_bytes: built.raw_hex.len() / 2,
            pools_touched: pools_from_inputs_and_outputs(&in_refs, &built),
            feature_tags: vec![
                "unmined_pq_mempool_chain".to_string(),
                format!("unmined_pq_chain_hop{hop_idx}"),
            ],
            coverage_id: cov_id,
            expiry_height: 0,
            expected_reject_reason: None,
            sign_ms: Some(sign_ms_total / 3),
            submitted_at_unix_ms: sub_unix,
            tip_height_at_submit: tip_at_submit,
            submit_rpc_ms: sub_ms,
            immediate_rpc_status: "accepted".to_string(),
            immediate_rpc_detail: built.txid.clone(),
            post_check_in_mempool: false,
            ever_in_mempool: true,
            delayed_recheck_performed: false,
            observed_block_hash: Some(block_hash.clone()),
            observed_block_height: Some(conf_height),
            confirmations: 1,
            evicted_at_height: None,
            reorged_from_block: None,
            reorg_count: 0,
            mempool_accept_ms: Some(eff_mp_ms),
            confirm_ms: Some(confirm_ms),
            confirm_blocks: Some(confirm_blocks),
            fee_zats: Some(actual_fee_zats),
            lifecycle_events: vec![
                LifecycleEvent {
                    at_unix_ms: sub_unix.saturating_add(eff_mp_ms),
                    elapsed_since_submit_ms: eff_mp_ms,
                    tip_height: tip_at_submit,
                    state: TxLifecycleState::MempoolAccepted,
                    detail: format!("unmined PQ chain hop {hop_idx} accepted"),
                    block_hash: None,
                    block_height: None,
                    confirmations: Some(0),
                },
                LifecycleEvent {
                    at_unix_ms: now_unix_ms(),
                    elapsed_since_submit_ms: confirm_ms,
                    tip_height: conf_height,
                    state: TxLifecycleState::Committed,
                    detail: format!("committed in block {block_hash} at height {conf_height}"),
                    block_hash: Some(block_hash.clone()),
                    block_height: Some(conf_height),
                    confirmations: Some(1),
                },
            ],
            raw_hex: None,
        };
        let _ = append_trace_line(&RunState::fuzz_traces_path(state_dir), &ok_trace);
        trace_sink.lock().await.push(ok_trace);
        confirmed_count += 1;
    }

    Ok(confirmed_count)
}
