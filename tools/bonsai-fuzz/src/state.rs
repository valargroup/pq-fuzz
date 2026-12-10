//! Persistent per-generation journal, exclusive process locking, atomic input
//! reservations, monotonic signing-budget ledger, reorg rollback, and exact reconciliation.
//!
//! No secret key bytes or RPC credentials are ever stored in `state.json`.

use std::{
    collections::{BTreeMap, HashSet},
    fs::{self, File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

use eyre::{ensure, eyre, Result, WrapErr};
use serde::{Deserialize, Serialize};

use super::{
    cases::ProvisionedCase,
    coverage::DecodedTxCoverage,
    rpc::{Checkpoint, ForkManifest},
    BuiltTxResult, NetworkMode, OutputKind, BUILDER_REVISION,
};

/// Exclusive non-blocking process lock on `<state>/runner.lock`.
///
/// Guarantees a second `bonsai-fuzz` runner targeting the same journal exits before signing.
pub struct JournalLock {
    _file: File,
    path: PathBuf,
}

impl JournalLock {
    /// Acquires an exclusive non-blocking lock on `<state_dir>/runner.lock`.
    pub fn acquire(state_dir: &Path) -> Result<Self> {
        fs::create_dir_all(state_dir)
            .wrap_err_with(|| format!("creating state directory {}", state_dir.display()))?;
        let path = state_dir.join("runner.lock");
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let file = opts
            .open(&path)
            .wrap_err_with(|| format!("opening journal lock {}", path.display()))?;

        file.try_lock().map_err(|err| {
            eyre!(
                "another bonsai-fuzz runner holds the exclusive lock on {} ({err}); exiting before signing",
                path.display()
            )
        })?;

        Ok(Self { _file: file, path })
    }

    /// Returns the lock file path.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// Lifecycle state of an outpoint reservation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReservationStatus {
    /// Currently reserved by an active fanout or case attempt.
    Active,
    /// Consumed by a confirmed transaction.
    Spent,
    /// Explicitly released after verified non-inclusion/expiry.
    Released,
}

/// Atomic reservation record keyed by `(generation, outpoint)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReservationRecord {
    /// Fork generation this reservation belongs to.
    pub generation: u64,
    /// Outpoint in `TXID:INDEX` display order.
    pub outpoint: String,
    /// Legacy or PQ output kind.
    pub kind: OutputKind,
    /// Reserved value in zatoshis.
    pub value_zats: i64,
    /// Owner public address (P2PKH or PQ address).
    pub owner_address: String,
    /// Batch ID or case instance ID that holds this reservation.
    pub reserved_for: String,
    /// Current reservation status.
    pub status: ReservationStatus,
}

/// Monotonic durable signer budget ledger entry (never rolled back on retries or reorgs).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignerLedgerEntry {
    /// Opaque signer ID referencing `<state>/private/signers/<signer_id>.json`.
    pub signer_id: String,
    /// 40-byte Bonsai public key hex.
    pub public_key_hex: String,
    /// Monotonic count of signatures charged.
    pub signatures_issued: u64,
    /// Maximum budget for this signer.
    pub budget_limit: u64,
}

/// Origin classification for a tracked UTXO.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UtxoOrigin {
    /// External payment received by a treasury key (counts toward opening/external receipts).
    ExternalReceipt,
    /// Legacy change output created by our own fanout transaction.
    FanoutChange,
    /// PQ (or legacy) case coin created by our fanout transaction.
    CaseFunding,
    /// Legacy return output created by a confirmed case spend.
    CaseReturn,
    /// Controlled PQ rollover output created by a confirmed case spend.
    CaseRollover,
}

/// A controlled UTXO tracked in the persistent journal for inventory and reconciliation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrackedUtxo {
    /// Outpoint (`txid:vout`).
    pub outpoint: String,
    /// Legacy or PQ kind.
    pub kind: OutputKind,
    /// Value in zatoshis.
    pub value_zats: i64,
    /// Serialized locking data hex (`scriptPubKey` or 34-byte PQ lock).
    pub locking_hex: String,
    /// Owner address (treasury P2PKH or PQ address).
    pub owner_address: String,
    /// Associated case instance ID (for case funding/rollover outputs).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub case_instance_id: Option<String>,
    /// Block height where this UTXO confirmed.
    pub created_height: u32,
    /// Active block hash where this UTXO confirmed.
    pub created_block_hash: String,
    /// Origin of this UTXO.
    pub origin: UtxoOrigin,
    /// Confirmed spending txid, if spent on the active chain.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spent_by_txid: Option<String>,
    /// Block hash in which the spending tx confirmed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spent_block_hash: Option<String>,
    /// Block height in which the spending tx confirmed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spent_height: Option<u32>,
}

/// Confirmed fee record used for exact zatoshi reconciliation (rolled back on reorg).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfirmedFeeRecord {
    /// Transaction ID.
    pub txid: String,
    /// Actual mined fee in zatoshis.
    pub fee_zats: i64,
    /// ZIP 233 NSM burned zatoshis in this transaction (positive magnitude of `-value_deltas.nsm`).
    #[serde(default)]
    pub nsm_burned_zats: i64,
    /// Block hash where this transaction confirmed.
    pub block_hash: String,
    /// Block height where this transaction confirmed.
    pub height: u32,
}

/// Lifecycle state of a signed or planned transaction attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TxAttemptStatus {
    /// Planned with reservations, not yet signed.
    Planned,
    /// Signed and persisted locally, not yet submitted.
    Signed,
    /// Submitted to the node (or submission had an ambiguous timeout), awaiting confirmation.
    Submitted,
    /// Confirmed on the active chain with verified raw bytes and fee.
    Confirmed,
    /// Expired while absent from chain and mempool.
    Expired,
    /// Conflicted because another transaction consumed a reserved input.
    Conflicted,
}

/// Input reference saved with a transaction attempt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttemptInputRef {
    /// Outpoint (`txid:vout`).
    pub outpoint: String,
    /// Legacy or PQ kind.
    pub kind: OutputKind,
    /// Value in zatoshis.
    pub value_zats: i64,
    /// Serialized locking data hex (`scriptPubKey` or 34-byte PQ lock).
    pub locking_hex: String,
    /// Owner address (required to identify missing keys on resume).
    pub owner_address: String,
}

/// A single transaction attempt (fanout or case spend).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxAttemptRecord {
    /// Unique attempt ID.
    pub attempt_id: String,
    /// Lifecycle status.
    pub status: TxAttemptStatus,
    /// Ordered inputs spent by this attempt.
    pub inputs: Vec<AttemptInputRef>,
    /// Exact built/signed transaction result, persisted BEFORE first broadcast.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub built_tx: Option<BuiltTxResult>,
    /// Optional expiry height (`0` = no expiry).
    pub expiry_height: u32,
    /// Active confirming block hash.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confirmed_block_hash: Option<String>,
    /// Active confirming block height.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confirmed_height: Option<u32>,
    /// Conflicting txid if another transaction consumed a reserved input.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub conflict_txid: Option<String>,
    /// Last error or diagnostic observation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_note: Option<String>,
}

/// A confirmed funding coin joined to a case instance by global output index.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FundedCaseCoin {
    /// Outpoint (`txid:index`).
    pub outpoint: String,
    /// Legacy or PQ kind.
    pub kind: OutputKind,
    /// Value in zatoshis.
    pub value_zats: i64,
    /// Locking hex (`scriptPubKey` or 34-byte PQ lock).
    pub locking_hex: String,
    /// Index into `ProvisionedCase::coin_slots`.
    pub slot_index: usize,
}

/// Lifecycle state of one planned case instance.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaseRunStatus {
    /// Waiting for its parent fanout to confirm.
    PendingFunding,
    /// Funded and ready to reserve/sign/submit.
    Ready,
    /// Signed locally and persisted, awaiting submission.
    Signed,
    /// Submitted, awaiting confirmation.
    Submitted,
    /// Confirmed on the active chain with verified bytes.
    Confirmed,
    /// Conflicted externally.
    Conflicted,
}

/// Persistent execution record for one case instance within a batch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaseExecutionRecord {
    /// Provisioned case descriptor (opaque signer IDs, no secrets).
    pub provisioned: ProvisionedCase,
    /// Current case execution status.
    pub status: CaseRunStatus,
    /// Confirmed funding coins assigned to this case from the batch fanout.
    #[serde(default)]
    pub funded_coins: Vec<FundedCaseCoin>,
    /// Ordered spend attempts (expired attempts are retained; new attempts append).
    #[serde(default)]
    pub attempts: Vec<TxAttemptRecord>,
    /// Independent coverage classification derived from the confirmed/signed tx.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decoded_coverage: Option<DecodedTxCoverage>,
    /// Flagged divergences between requested shape and decoded bytes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shape_divergences: Vec<String>,
}

/// One funding fanout batch and its child case instances.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchRecord {
    /// Unique batch ID (e.g. `batch-0001`).
    pub batch_id: String,
    /// Fanout funding transaction attempt.
    pub fanout: TxAttemptRecord,
    /// Child case instances funded by this fanout.
    pub cases: Vec<CaseExecutionRecord>,
}

/// Exact zatoshi reconciliation report at a pinned active tip.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconciliationReport {
    /// Tip block height at which reconciliation was evaluated.
    pub tip_height: u32,
    /// Tip block hash at which reconciliation was evaluated.
    pub tip_hash: String,
    /// Opening owned balance in zatoshis.
    pub opening_owned_zats: i64,
    /// Subsequent external receipts credited on the active chain in zatoshis.
    pub external_receipts_zats: i64,
    /// Closing owned balance (legacy treasury + controlled PQ + witnessed Ironwood).
    pub closing_owned_zats: i64,
    /// Portion of `closing_owned_zats` held in legacy treasury UTXOs.
    pub closing_legacy_zats: i64,
    /// Portion of `closing_owned_zats` held in controlled PQ UTXOs.
    pub closing_pq_zats: i64,
    /// Portion of `closing_owned_zats` held in witnessed shielded Ironwood notes.
    #[serde(default)]
    pub closing_ironwood_zats: i64,
    /// Sum of actual mined fees across confirmed run transactions on the active chain.
    pub actual_mined_fees_zats: i64,
    /// Sum of ZIP 233 NSM burned zatoshis across confirmed run transactions on the active chain.
    #[serde(default)]
    pub actual_nsm_burned_zats: i64,
    /// Whether `opening + external_receipts == closing + actual_mined_fees + actual_nsm_burned` holds exactly.
    pub balanced: bool,
    /// Discrepancy (`(opening + external) - (closing + fees + nsm_burned)`), expected `0`.
    pub discrepancy_zats: i64,
}

/// Summary of a reorg rollback event above the checkpoint.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReorgRollbackReport {
    /// Disconnected block hashes rolled back.
    pub disconnected_blocks: Vec<String>,
    /// Number of credited UTXOs rolled back.
    pub rolled_back_utxos: usize,
    /// Number of spent flags undone.
    pub unspent_utxos: usize,
    /// Number of fanout/case confirmations reverted to awaiting confirmation.
    pub reverted_transactions: usize,
}

/// Full persisted state journal stored in `<state>/state.json`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RunState {
    /// State schema version (`1`).
    pub version: u32,
    /// Public manifest URL (sanitized, no credentials).
    pub manifest_url: String,
    /// Pinned fork manifest verified at `init`.
    pub manifest: ForkManifest,
    /// Trusted post-fork checkpoint verified at `init`.
    pub checkpoint: Checkpoint,
    /// Sanitized RPC URL (no credentials or cookie contents).
    pub rpc_url: String,
    /// Target network mode (`testnet` or `regtest`).
    pub network: NetworkMode,
    /// Whether `regtest` manifests are allowed for this state directory.
    pub allow_regtest: bool,
    /// Node build recorded at `init`.
    pub node_build: String,
    /// Builder revision recorded at `init`.
    pub builder_revision: String,
    /// Persisted treasury change/return address, locked at first `run`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub return_address: Option<String>,
    /// Treasury owner addresses associated with this run.
    #[serde(default)]
    pub known_owner_addresses: Vec<String>,
    /// Atomic input reservations keyed by `"{generation}:{txid}:{vout}"`.
    #[serde(default)]
    pub reservations: BTreeMap<String, ReservationRecord>,
    /// Monotonic Bonsai signer budget ledger keyed by opaque `signer_id`.
    #[serde(default)]
    pub signer_ledger: BTreeMap<String, SignerLedgerEntry>,
    /// Controlled UTXOs tracked across fanouts, spends, external receipts, and returns.
    #[serde(default)]
    pub tracked_utxos: BTreeMap<String, TrackedUtxo>,
    /// Confirmed mined transaction fees keyed by `txid`.
    #[serde(default)]
    pub confirmed_fees: BTreeMap<String, ConfirmedFeeRecord>,
    /// Planned and executed batches in chronological order.
    #[serde(default)]
    pub batches: Vec<BatchRecord>,
    /// Opening owned value recorded at first `run` before first fanout.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub opening_owned_zats: Option<i64>,
    /// Tip block hash at which `opening_owned_zats` was recorded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub opening_tip_hash: Option<String>,
    /// Outpoints already counted as part of `opening_owned_zats`.
    #[serde(default)]
    pub opening_outpoints: Vec<String>,
    /// Monotonic batch sequence counter.
    #[serde(default)]
    pub next_batch_seq: u64,
    /// Monotonic counter for generated fuzz case indices across `bonsai-fuzz fuzz` invocations.
    #[serde(default)]
    pub next_fuzz_case_index: u64,
    /// Controlled PQ lock descriptors created by cross-pool Ironwood -> PQ transactions
    /// (keyed by 34-byte PQ lock hex; stores zero secret bytes — only opaque signer IDs!).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra_controlled_pq_locks: BTreeMap<String, super::cases::ProvisionedLock>,
}

impl RunState {
    /// Creates a newly initialized `RunState` for `<state_dir>`.
    pub fn new(
        manifest_url: String,
        manifest: ForkManifest,
        checkpoint: Checkpoint,
        rpc_url: String,
        network: NetworkMode,
        allow_regtest: bool,
        node_build: String,
    ) -> Self {
        Self {
            version: 1,
            manifest_url,
            manifest,
            checkpoint,
            rpc_url,
            network,
            allow_regtest,
            node_build,
            builder_revision: BUILDER_REVISION.to_string(),
            return_address: None,
            known_owner_addresses: Vec::new(),
            reservations: BTreeMap::new(),
            signer_ledger: BTreeMap::new(),
            tracked_utxos: BTreeMap::new(),
            confirmed_fees: BTreeMap::new(),
            batches: Vec::new(),
            opening_owned_zats: None,
            opening_tip_hash: None,
            opening_outpoints: Vec::new(),
            next_batch_seq: 1,
            next_fuzz_case_index: 0,
            extra_controlled_pq_locks: BTreeMap::new(),
        }
    }

    /// Canonical path to `state.json` inside `state_dir`.
    pub fn state_path(state_dir: &Path) -> PathBuf {
        state_dir.join("state.json")
    }

    /// Canonical path to `manifest.json` inside `state_dir`.
    pub fn manifest_path(state_dir: &Path) -> PathBuf {
        state_dir.join("manifest.json")
    }

    /// Canonical path to the append-only fuzz event log (`fuzz-log.jsonl`).
    pub fn fuzz_log_path(state_dir: &Path) -> PathBuf {
        state_dir.join("fuzz-log.jsonl")
    }

    /// Canonical path to the append-only full transaction expectations & timing trace log (`fuzz-traces.jsonl`).
    pub fn fuzz_traces_path(state_dir: &Path) -> PathBuf {
        state_dir.join("fuzz-traces.jsonl")
    }

    /// Canonical path to the append-only critical fuzz anomaly findings log (`fuzz-findings.jsonl`).
    pub fn fuzz_findings_path(state_dir: &Path) -> PathBuf {
        state_dir.join("fuzz-findings.jsonl")
    }

    /// Canonical path to the append-only transaction lifecycle transition stream (`fuzz-lifecycle.jsonl`).
    pub fn fuzz_lifecycle_path(state_dir: &Path) -> PathBuf {
        state_dir.join("fuzz-lifecycle.jsonl")
    }

    /// Canonical path to the atomically-updated live campaign status dashboard (`campaign-status.json`).
    pub fn campaign_status_path(state_dir: &Path) -> PathBuf {
        state_dir.join("campaign-status.json")
    }

    /// Loads `state.json` from `state_dir`.
    pub fn load(state_dir: &Path) -> Result<Self> {
        let path = Self::state_path(state_dir);
        let raw = fs::read_to_string(&path)
            .wrap_err_with(|| format!("reading run state {}", path.display()))?;
        let state: Self = serde_json::from_str(&raw)
            .wrap_err_with(|| format!("parsing run state {}", path.display()))?;
        ensure!(
            state.version == 1,
            "unsupported run state version {}",
            state.version
        );
        Ok(state)
    }

    /// Atomically persists `state.json` (temp file + fsync + rename, mode `0600`).
    pub fn save(&self, state_dir: &Path) -> Result<()> {
        fs::create_dir_all(state_dir)
            .wrap_err_with(|| format!("creating state dir {}", state_dir.display()))?;
        let path = Self::state_path(state_dir);
        let tmp = state_dir.join("state.json.tmp");
        let mut json = serde_json::to_string_pretty(self).wrap_err("serializing run state")?;
        json.push('\n');

        let mut opts = OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let mut file = opts
            .open(&tmp)
            .wrap_err_with(|| format!("creating temp state file {}", tmp.display()))?;
        #[cfg(unix)]
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        file.write_all(json.as_bytes())
            .wrap_err("writing temp state file")?;
        file.sync_all().wrap_err("syncing temp state file")?;
        drop(file);

        fs::rename(&tmp, &path)
            .wrap_err_with(|| format!("replacing run state {}", path.display()))?;
        if let Ok(dir) = File::open(state_dir) {
            let _ = dir.sync_all();
        }
        Ok(())
    }

    /// Key for atomic reservation by `(generation, outpoint)`.
    pub fn reservation_key(&self, outpoint: &str) -> String {
        format!("{}:{outpoint}", self.manifest.network.generation)
    }

    /// Returns true if `outpoint` currently has an `Active` or `Spent` reservation in this generation.
    pub fn is_outpoint_reserved(&self, outpoint: &str) -> bool {
        let key = self.reservation_key(outpoint);
        self.reservations
            .get(&key)
            .is_some_and(|r| matches!(r.status, ReservationStatus::Active | ReservationStatus::Spent))
    }

    /// Atomically reserves all `inputs` for `owner_id` (all-or-nothing).
    pub fn reserve_inputs_atomic(
        &mut self,
        owner_id: &str,
        inputs: &[AttemptInputRef],
    ) -> Result<()> {
        let mut keys = Vec::with_capacity(inputs.len());
        let mut seen = HashSet::new();
        for inp in inputs {
            ensure!(
                seen.insert(inp.outpoint.clone()),
                "duplicate outpoint {} in reservation request for {owner_id}",
                inp.outpoint
            );
            let key = self.reservation_key(&inp.outpoint);
            if let Some(existing) = self.reservations.get(&key) {
                if existing.status == ReservationStatus::Spent
                    || (existing.status == ReservationStatus::Active
                        && existing.reserved_for != owner_id)
                {
                    return Err(eyre!(
                        "outpoint {} is already reserved ({:?}) by {}",
                        inp.outpoint,
                        existing.status,
                        existing.reserved_for
                    ));
                }
            }
            keys.push((key, inp));
        }

        let gen = self.manifest.network.generation;
        for (key, inp) in keys {
            self.reservations.insert(
                key,
                ReservationRecord {
                    generation: gen,
                    outpoint: inp.outpoint.clone(),
                    kind: inp.kind,
                    value_zats: inp.value_zats,
                    owner_address: inp.owner_address.clone(),
                    reserved_for: owner_id.to_string(),
                    status: ReservationStatus::Active,
                },
            );
        }
        Ok(())
    }

    /// Marks reservations for `inputs` as `Spent` once their spending transaction confirms.
    pub fn mark_reservations_spent(&mut self, inputs: &[AttemptInputRef]) {
        for inp in inputs {
            let key = self.reservation_key(&inp.outpoint);
            if let Some(rec) = self.reservations.get_mut(&key) {
                rec.status = ReservationStatus::Spent;
            }
        }
    }

    /// Reverts `Spent` reservations back to `Active` on a reorg.
    pub fn revert_reservations_to_active(&mut self, inputs: &[AttemptInputRef]) {
        for inp in inputs {
            let key = self.reservation_key(&inp.outpoint);
            if let Some(rec) = self.reservations.get_mut(&key) {
                if rec.status == ReservationStatus::Spent {
                    rec.status = ReservationStatus::Active;
                }
            }
        }
    }

    /// Releases reservations for `inputs` (used only after verified non-inclusion/expiry or conflict).
    pub fn release_reservations(&mut self, inputs: &[AttemptInputRef]) {
        for inp in inputs {
            let key = self.reservation_key(&inp.outpoint);
            if let Some(rec) = self.reservations.get_mut(&key) {
                if rec.status == ReservationStatus::Active {
                    rec.status = ReservationStatus::Released;
                }
            }
        }
    }

    /// Monotonically records a durable Bonsai signer charge in the ledger.
    pub fn record_signer_charge(
        &mut self,
        signer_id: &str,
        public_key_hex: &str,
        new_count: u64,
        budget_limit: u64,
    ) {
        let entry = self
            .signer_ledger
            .entry(signer_id.to_string())
            .or_insert_with(|| SignerLedgerEntry {
                signer_id: signer_id.to_string(),
                public_key_hex: public_key_hex.to_string(),
                signatures_issued: 0,
                budget_limit,
            });
        // Monotonic: never decrease across retries or reorgs.
        if new_count > entry.signatures_issued {
            entry.signatures_issued = new_count;
        }
    }

    /// Returns the set of treasury P2PKH addresses required by pending unsigned work
    /// (planned fanouts or pending mixed legacy+PQ cases).
    pub fn required_treasury_addresses_for_pending(&self) -> Vec<String> {
        let mut req = Vec::new();
        let mut seen = HashSet::new();
        for batch in &self.batches {
            if matches!(
                batch.fanout.status,
                TxAttemptStatus::Planned | TxAttemptStatus::Expired
            ) {
                for inp in &batch.fanout.inputs {
                    if inp.kind == OutputKind::Legacy && seen.insert(inp.owner_address.clone()) {
                        req.push(inp.owner_address.clone());
                    }
                }
            }
            for case in &batch.cases {
                if !matches!(case.status, CaseRunStatus::Confirmed | CaseRunStatus::Conflicted) {
                    let needs_legacy_key = case.funded_coins.iter().any(|c| c.kind == OutputKind::Legacy)
                        || case.provisioned.coin_slots.iter().any(|s| s.lock_index.is_none());
                    if needs_legacy_key {
                        if let Some(ret) = &self.return_address {
                            if seen.insert(ret.clone()) {
                                req.push(ret.clone());
                            }
                        }
                    }
                }
            }
        }
        req
    }

    /// Records a newly confirmed UTXO idempotently (credited once).
    pub fn credit_utxo_once(&mut self, utxo: TrackedUtxo) {
        self.tracked_utxos
            .entry(utxo.outpoint.clone())
            .or_insert(utxo);
    }

    /// Marks an existing tracked UTXO spent by `txid` in `(block_hash, height)`.
    pub fn mark_utxo_spent(&mut self, outpoint: &str, txid: &str, block_hash: &str, height: u32) {
        if let Some(u) = self.tracked_utxos.get_mut(outpoint) {
            u.spent_by_txid = Some(txid.to_string());
            u.spent_block_hash = Some(block_hash.to_string());
            u.spent_height = Some(height);
        }
    }

    /// Rolls back credits, spend marks, fees, and confirmations belonging to blocks above the
    /// checkpoint that are no longer on the active chain.
    ///
    /// Preserves all signed transactions, case keys, reservations, and monotonic signer counts!
    pub fn rollback_disconnected_blocks<F>(&mut self, is_active_block: F) -> ReorgRollbackReport
    where
        F: Fn(u32, &str) -> bool,
    {
        let ckpt_h = self.checkpoint.height;
        let mut disconnected: HashSet<String> = HashSet::new();

        // Collect all recorded block hashes above the checkpoint that are disconnected.
        for u in self.tracked_utxos.values() {
            if u.created_height > ckpt_h && !is_active_block(u.created_height, &u.created_block_hash) {
                disconnected.insert(u.created_block_hash.clone());
            }
            if let (Some(sh), Some(sbh)) = (u.spent_height, &u.spent_block_hash) {
                if sh > ckpt_h && !is_active_block(sh, sbh) {
                    disconnected.insert(sbh.clone());
                }
            }
        }
        for fee in self.confirmed_fees.values() {
            if fee.height > ckpt_h && !is_active_block(fee.height, &fee.block_hash) {
                disconnected.insert(fee.block_hash.clone());
            }
        }
        for batch in &self.batches {
            if let (Some(h), Some(bh)) = (
                batch.fanout.confirmed_height,
                &batch.fanout.confirmed_block_hash,
            ) {
                if h > ckpt_h && !is_active_block(h, bh) {
                    disconnected.insert(bh.clone());
                }
            }
            for case in &batch.cases {
                for att in &case.attempts {
                    if let (Some(h), Some(bh)) = (att.confirmed_height, &att.confirmed_block_hash) {
                        if h > ckpt_h && !is_active_block(h, bh) {
                            disconnected.insert(bh.clone());
                        }
                    }
                }
            }
        }

        if disconnected.is_empty() {
            return ReorgRollbackReport::default();
        }

        let mut report = ReorgRollbackReport {
            disconnected_blocks: {
                let mut v: Vec<String> = disconnected.iter().cloned().collect();
                v.sort();
                v
            },
            ..Default::default()
        };

        // 1. Remove tracked UTXOs created in disconnected blocks; undo spends in disconnected blocks.
        let before_len = self.tracked_utxos.len();
        self.tracked_utxos
            .retain(|_, u| !disconnected.contains(&u.created_block_hash));
        report.rolled_back_utxos = before_len - self.tracked_utxos.len();

        // Also remove any orphaned outpoints from opening_outpoints and adjust opening_owned_zats if needed.
        let orphaned_opening: HashSet<String> = self
            .opening_outpoints
            .iter()
            .filter(|op| !self.tracked_utxos.contains_key(*op))
            .cloned()
            .collect();
        if !orphaned_opening.is_empty() {
            self.opening_outpoints
                .retain(|op| !orphaned_opening.contains(op));
            let recomputed_opening: i64 = self
                .opening_outpoints
                .iter()
                .filter_map(|op| self.tracked_utxos.get(op))
                .try_fold(0i64, |acc, u| acc.checked_add(u.value_zats))
                .unwrap_or(0);
            self.opening_owned_zats = Some(recomputed_opening);
        }

        for u in self.tracked_utxos.values_mut() {
            if let Some(sbh) = &u.spent_block_hash {
                if disconnected.contains(sbh) {
                    u.spent_by_txid = None;
                    u.spent_block_hash = None;
                    u.spent_height = None;
                    report.unspent_utxos += 1;
                }
            }
        }

        // 2. Remove confirmed fees in disconnected blocks.
        self.confirmed_fees
            .retain(|_, f| !disconnected.contains(&f.block_hash));

        // 3. Revert fanout and dependent case confirmations in disconnected blocks.
        let mut reverted_inputs: Vec<AttemptInputRef> = Vec::new();
        for batch in &mut self.batches {
            let fanout_reorged = batch
                .fanout
                .confirmed_block_hash
                .as_ref()
                .is_some_and(|bh| disconnected.contains(bh));

            if fanout_reorged {
                batch.fanout.status = if batch.fanout.built_tx.is_some() {
                    TxAttemptStatus::Submitted
                } else {
                    TxAttemptStatus::Planned
                };
                batch.fanout.confirmed_block_hash = None;
                batch.fanout.confirmed_height = None;
                reverted_inputs.extend(batch.fanout.inputs.clone());
                report.reverted_transactions += 1;

                // Roll back dependent cases whose funding came from this orphaned fanout.
                for case in &mut batch.cases {
                    case.funded_coins.clear();
                    for att in &mut case.attempts {
                        if att.status == TxAttemptStatus::Confirmed {
                            att.status = TxAttemptStatus::Submitted;
                            att.confirmed_block_hash = None;
                            att.confirmed_height = None;
                            reverted_inputs.extend(att.inputs.clone());
                            report.reverted_transactions += 1;
                        }
                    }
                    case.status = CaseRunStatus::PendingFunding;
                }
            } else {
                // Fanout stayed confirmed, check individual case spends.
                for case in &mut batch.cases {
                    let mut case_reverted = false;
                    for att in &mut case.attempts {
                        if att
                            .confirmed_block_hash
                            .as_ref()
                            .is_some_and(|bh| disconnected.contains(bh))
                        {
                            att.status = TxAttemptStatus::Submitted;
                            att.confirmed_block_hash = None;
                            att.confirmed_height = None;
                            reverted_inputs.extend(att.inputs.clone());
                            report.reverted_transactions += 1;
                            case_reverted = true;
                        }
                    }
                    if case_reverted {
                        case.status = CaseRunStatus::Submitted;
                    }
                }
            }
        }
        self.revert_reservations_to_active(&reverted_inputs);

        report
    }

    /// Computes exact zatoshi reconciliation against tracked active-chain inventory and fees.
    pub fn reconcile(&self, tip_height: u32, tip_hash: &str) -> Result<ReconciliationReport> {
        self.reconcile_with_ironwood(tip_height, tip_hash, 0)
    }

    /// Computes exact 3-pool zatoshi reconciliation against active-chain legacy + PQ + Ironwood balances.
    pub fn reconcile_with_ironwood(
        &self,
        tip_height: u32,
        tip_hash: &str,
        closing_ironwood_zats: i64,
    ) -> Result<ReconciliationReport> {
        let opening_set: HashSet<&str> = self.opening_outpoints.iter().map(String::as_str).collect();
        let opening_owned_zats = self.opening_owned_zats.unwrap_or(0);

        let mut external_receipts_zats: i64 = 0;
        let mut closing_legacy_zats: i64 = 0;
        let mut closing_pq_zats: i64 = 0;

        for u in self.tracked_utxos.values() {
            if u.origin == UtxoOrigin::ExternalReceipt && !opening_set.contains(u.outpoint.as_str()) {
                external_receipts_zats = external_receipts_zats
                    .checked_add(u.value_zats)
                    .ok_or_else(|| eyre!("external receipts overflow"))?;
            }
            if u.spent_by_txid.is_none() {
                match u.kind {
                    OutputKind::Legacy => {
                        closing_legacy_zats = closing_legacy_zats
                            .checked_add(u.value_zats)
                            .ok_or_else(|| eyre!("closing legacy balance overflow"))?;
                    }
                    OutputKind::Pq => {
                        closing_pq_zats = closing_pq_zats
                            .checked_add(u.value_zats)
                            .ok_or_else(|| eyre!("closing PQ balance overflow"))?;
                    }
                }
            }
        }

        let closing_owned_zats = closing_legacy_zats
            .checked_add(closing_pq_zats)
            .and_then(|v| v.checked_add(closing_ironwood_zats))
            .ok_or_else(|| eyre!("closing owned balance overflow"))?;

        let mut actual_mined_fees_zats: i64 = 0;
        let mut actual_nsm_burned_zats: i64 = 0;
        for f in self.confirmed_fees.values() {
            actual_mined_fees_zats = actual_mined_fees_zats
                .checked_add(f.fee_zats)
                .ok_or_else(|| eyre!("mined fees overflow"))?;
            actual_nsm_burned_zats = actual_nsm_burned_zats
                .checked_add(f.nsm_burned_zats)
                .ok_or_else(|| eyre!("nsm burned overflow"))?;
        }

        let lhs = opening_owned_zats
            .checked_add(external_receipts_zats)
            .ok_or_else(|| eyre!("reconciliation LHS overflow"))?;
        let rhs = closing_owned_zats
            .checked_add(actual_mined_fees_zats)
            .and_then(|v| v.checked_add(actual_nsm_burned_zats))
            .ok_or_else(|| eyre!("reconciliation RHS overflow"))?;
        let discrepancy_zats = lhs
            .checked_sub(rhs)
            .ok_or_else(|| eyre!("reconciliation discrepancy overflow"))?;

        Ok(ReconciliationReport {
            tip_height,
            tip_hash: tip_hash.to_string(),
            opening_owned_zats,
            external_receipts_zats,
            closing_owned_zats,
            closing_legacy_zats,
            closing_pq_zats,
            closing_ironwood_zats,
            actual_mined_fees_zats,
            actual_nsm_burned_zats,
            balanced: discrepancy_zats == 0,
            discrepancy_zats,
        })
    }

    /// Compacts old fully-settled fuzz batches during multi-hour / 24h+ campaigns so `state.json`
    /// stays fast and bounded while preserving:
    /// - EVERY monotonic `signer_ledger` count,
    /// - EVERY `confirmed_fees` entry (for exact reconciliation + reorg rollback),
    /// - EVERY unspent controlled PQ lock descriptor (migrated into `extra_controlled_pq_locks`),
    /// - EVERY active/unconfirmed batch and the most recent `keep_recent` settled batches.
    pub fn prune_settled_batches_for_long_run(&mut self, keep_recent: usize) -> usize {
        if self.batches.len() <= keep_recent {
            return 0;
        }
        let active_pq_locks: HashSet<&str> = self
            .tracked_utxos
            .values()
            .filter(|u| u.kind == OutputKind::Pq && u.spent_by_txid.is_none())
            .map(|u| u.locking_hex.as_str())
            .collect();

        let total = self.batches.len();
        let cutoff = total.saturating_sub(keep_recent);
        let mut kept = Vec::with_capacity(keep_recent + 8);
        let mut pruned = 0usize;

        for (idx, batch) in self.batches.drain(..).enumerate() {
            let fully_settled = batch.fanout.status == TxAttemptStatus::Confirmed
                && batch
                    .cases
                    .iter()
                    .all(|c| matches!(c.status, CaseRunStatus::Confirmed | CaseRunStatus::Conflicted));
            if idx < cutoff && fully_settled {
                // Preserve any PQ lock descriptors whose coins are still unspent!
                for c in &batch.cases {
                    for lock in c.provisioned.locks.iter().chain(c.provisioned.all_rollover_locks()) {
                        if let Ok(pq_lock) = lock.pq_lock() {
                            let hex_key = super::encode_pq_lock_hex(&pq_lock);
                            if active_pq_locks.contains(hex_key.as_str()) {
                                self.extra_controlled_pq_locks
                                    .entry(hex_key)
                                    .or_insert_with(|| lock.clone());
                            }
                        }
                    }
                }
                pruned += 1;
            } else {
                kept.push(batch);
            }
        }
        self.batches = kept;
        // Also prune spent reservations older than active UTXOs so reservations map stays bounded,
        // while NEVER touching `Active` reservations!
        if self.reservations.len() > 4_000 {
            let unspent_ops: HashSet<String> = self
                .tracked_utxos
                .values()
                .filter(|u| u.spent_by_txid.is_none())
                .map(|u| format!("{}:{}", self.manifest.network.generation, u.outpoint))
                .collect();
            self.reservations.retain(|k, r| {
                r.status == ReservationStatus::Active || unspent_ops.contains(k)
            });
        }
        pruned
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpc::{ManifestNetwork, ManifestSeed};
    use tempfile::tempdir;

    fn sample_state() -> RunState {
        RunState::new(
            "http://127.0.0.1:8080/v1/network".to_string(),
            ForkManifest {
                schema_version: 1,
                network: ManifestNetwork {
                    kind: "testnet-fork".to_string(),
                    name: "nu8-fork-1".to_string(),
                    generation: 1,
                    magic: "fa1a0001".to_string(),
                    chain: Some("test".to_string()),
                    nu8_height: 4_726_005,
                    block_interval_seconds: Some(5),
                    proof_of_work: Some(false),
                },
                seed: ManifestSeed {
                    height: 4_726_000,
                    hash: "11".repeat(32),
                    time: Some(1_700_000_000),
                },
                reset_at: None,
                node_build: Some("zakurad-test".to_string()),
                endpoints: serde_json::json!({}),
            },
            Checkpoint {
                height: 4_726_010,
                hash: "22".repeat(32),
            },
            "http://127.0.0.1:18232".to_string(),
            NetworkMode::Testnet,
            false,
            "zakurad-test".to_string(),
        )
    }

    #[test]
    fn exclusive_journal_lock_rejects_second_runner() {
        let dir = tempdir().expect("tempdir");
        let _first = JournalLock::acquire(dir.path()).expect("first lock");
        let second = JournalLock::acquire(dir.path());
        assert!(second.is_err(), "second runner must exit before signing");
    }

    #[test]
    fn atomic_reservations_prevent_double_use_and_signer_ledger_is_monotonic() {
        let mut st = sample_state();
        let inp = AttemptInputRef {
            outpoint: format!("{}:0", "aa".repeat(32)),
            kind: OutputKind::Legacy,
            value_zats: 10_000_000,
            locking_hex: "76a914".to_string(),
            owner_address: "tmAlice".to_string(),
        };
        st.reserve_inputs_atomic("batch-1", std::slice::from_ref(&inp))
            .expect("first reserve");
        assert!(st.is_outpoint_reserved(&inp.outpoint));
        assert!(st
            .reserve_inputs_atomic("batch-2", std::slice::from_ref(&inp))
            .is_err());

        st.record_signer_charge("bs-1", &"bb".repeat(40), 5, 1 << 21);
        st.record_signer_charge("bs-1", &"bb".repeat(40), 2, 1 << 21);
        assert_eq!(st.signer_ledger["bs-1"].signatures_issued, 5);
    }

    #[test]
    fn reorg_rollback_undoes_disconnected_credits_and_preserves_signer_ledger() {
        let mut st = sample_state();
        let parent_op = format!("{}:0", "aa".repeat(32));
        let pq_op = format!("{}:1", "bb".repeat(32));
        let ret_op = format!("{}:0", "cc".repeat(32));
        let ext_bh = "33".repeat(32);
        let fanout_bh = "44".repeat(32);
        let spend_bh = "55".repeat(32);

        st.opening_owned_zats = Some(10_000_000);
        st.opening_outpoints = vec![parent_op.clone()];
        st.credit_utxo_once(TrackedUtxo {
            outpoint: parent_op.clone(),
            kind: OutputKind::Legacy,
            value_zats: 10_000_000,
            locking_hex: "00".to_string(),
            owner_address: "tmA".to_string(),
            case_instance_id: None,
            created_height: 4_726_011,
            created_block_hash: ext_bh.clone(),
            origin: UtxoOrigin::ExternalReceipt,
            spent_by_txid: Some("bb".repeat(32)),
            spent_block_hash: Some(fanout_bh.clone()),
            spent_height: Some(4_726_012),
        });
        st.credit_utxo_once(TrackedUtxo {
            outpoint: pq_op.clone(),
            kind: OutputKind::Pq,
            value_zats: 9_990_000,
            locking_hex: "00".to_string(),
            owner_address: "tutest1...".to_string(),
            case_instance_id: Some("inst-1".to_string()),
            created_height: 4_726_012,
            created_block_hash: fanout_bh.clone(),
            origin: UtxoOrigin::CaseFunding,
            spent_by_txid: Some("cc".repeat(32)),
            spent_block_hash: Some(spend_bh.clone()),
            spent_height: Some(4_726_013),
        });
        st.credit_utxo_once(TrackedUtxo {
            outpoint: ret_op.clone(),
            kind: OutputKind::Legacy,
            value_zats: 9_968_800,
            locking_hex: "00".to_string(),
            owner_address: "tmA".to_string(),
            case_instance_id: None,
            created_height: 4_726_013,
            created_block_hash: spend_bh.clone(),
            origin: UtxoOrigin::CaseReturn,
            spent_by_txid: None,
            spent_block_hash: None,
            spent_height: None,
        });
        st.confirmed_fees.insert(
            "bb".repeat(32),
            ConfirmedFeeRecord {
                txid: "bb".repeat(32),
                fee_zats: 10_000,
                nsm_burned_zats: 0,
                block_hash: fanout_bh.clone(),
                height: 4_726_012,
            },
        );
        st.confirmed_fees.insert(
            "cc".repeat(32),
            ConfirmedFeeRecord {
                txid: "cc".repeat(32),
                fee_zats: 21_200,
                nsm_burned_zats: 0,
                block_hash: spend_bh.clone(),
                height: 4_726_013,
            },
        );
        st.record_signer_charge("bs-1", &"ff".repeat(40), 1, 1 << 21);

        let before = st.reconcile(4_726_013, &spend_bh).expect("reconcile before");
        assert!(before.balanced);
        assert_eq!(before.actual_mined_fees_zats, 31_200);

        // Simulate reorg disconnecting fanout_bh (4_726_012) and spend_bh (4_726_013), keeping ext_bh (4_726_011).
        let report = st.rollback_disconnected_blocks(|h, bh| h == 4_726_011 && bh == ext_bh);
        assert_eq!(report.rolled_back_utxos, 2);
        assert_eq!(report.unspent_utxos, 1);
        assert!(!st.tracked_utxos.contains_key(&pq_op));
        assert!(!st.tracked_utxos.contains_key(&ret_op));
        assert!(st.tracked_utxos[&parent_op].spent_by_txid.is_none());
        assert_eq!(st.signer_ledger["bs-1"].signatures_issued, 1);

        let after = st.reconcile(4_726_011, &ext_bh).expect("reconcile after");
        assert!(after.balanced);
        assert_eq!(after.closing_owned_zats, 10_000_000);
        assert_eq!(after.actual_mined_fees_zats, 0);
    }
}
