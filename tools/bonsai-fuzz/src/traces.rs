//! Explicit transaction expectations, full lifecycle follow-through tracking, post-probe
//! mempool/chain verification checks, bounded-memory 24h+ campaign metrics, and acceptance /
//! confirmation timing statistics for `bonsai-fuzz`.
//!
//! Every transaction submitted during fuzzing — valid transactions (`AcceptAndConfirm`) and
//! adversarial mutated transactions (`Reject`) — produces:
//! 1. A structured [`TxTraceRecord`] persisted to `<state>/fuzz-traces.jsonl`,
//! 2. Real-time state transitions (`submitted`, `mempool_accepted`, `committed`,
//!    `deeply_confirmed`, `rejected`, `evicted`, `expired`, `reorged_out`, `recommitted`,
//!    `bytes_tampered`, `unexpected_accept`, `node_error`) streamed to
//!    `<state>/fuzz-lifecycle.jsonl` by [`LifecycleTracker`],
//! 3. Critical anomalies + full raw hex reproducers appended to `<state>/fuzz-findings.jsonl`,
//! 4. An atomically-updated `<state>/campaign-status.json` dashboard for 24h+ live campaigns.
//!
//! Every mempool/chain lookup compares the exact **raw serialized bytes SHA-256** (never just
//! v7 `txid`), preventing false positives when ZIP 248 authorization mutations share a
//! non-malleable `txid` with a valid sibling while reliably catching any accepted invalid tx
//! or tampered raw bytes.

use std::{
    collections::{BTreeMap, HashSet},
    fs::{self, File, OpenOptions},
    io::Write,
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use eyre::{bail, Result, WrapErr};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::rpc::RpcClient;

/// Default deep confirmation depth watched by [`LifecycleTracker`] to catch post-mining reorgs.
pub const DEFAULT_DEEP_CONFIRM_DEPTH: u32 = 3;

/// Maximum active entries retained inside [`LifecycleTracker`] so memory stays O(1) over 24h+.
const MAX_ACTIVE_WATCHED_TXS: usize = 512;

/// Maximum latency samples kept per metric in [`RollingCampaignMetrics`] (reservoir sampled).
const MAX_RESERVOIR_SAMPLES: usize = 10_000;

/// Expected node/chain outcome for a submitted transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TxExpectation {
    /// Valid consensus+standard transaction expected to be accepted and mined in an active block.
    AcceptAndConfirm,
    /// Invalid or non-standard transaction expected to be rejected and NEVER enter mempool or chain.
    Reject,
}

/// Final verdict comparing observed node and chain behavior against [`TxExpectation`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TraceVerdict {
    /// Observed node and chain behavior matched expectation.
    Pass,
    /// CRITICAL: Expected `Reject`, yet `sendrawtransaction` accepted it OR post-check observed
    /// exact raw bytes in the mempool or mined in a block!
    UnexpectedAccept,
    /// Expected `AcceptAndConfirm`, yet the node rejected it or it was evicted/expired/unmined.
    UnexpectedReject,
    /// RPC transport, HTTP, timeout, or node crash error occurred during submission/probing.
    NodeErrorOrCrash,
}

/// Fine-grained transaction lifecycle state observed across submission, mempool, and chain.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TxLifecycleState {
    /// Broadcast attempted, awaiting observation.
    #[default]
    Submitted,
    /// Rejected by `sendrawtransaction` and verified absent from mempool/chain.
    Rejected,
    /// Accepted and verified present in the node mempool (exact raw bytes match).
    MempoolAccepted,
    /// Confirmed in an active chain block (exact raw bytes match).
    Committed,
    /// Remained in the active chain through `deep_confirm_depth` blocks without reorg.
    DeeplyConfirmed,
    /// Previously observed in mempool, later vanished without confirming or expiring!
    Evicted,
    /// Never confirmed (or vanished) after active chain tip passed `expiry_height`.
    Expired,
    /// Previously confirmed in an active block, later disconnected by a chain reorg!
    ReorgedOut,
    /// Previously reorged out, later re-mined into a new active block!
    ReCommitted,
    /// Node returned raw bytes for `txid` whose SHA-256 differed from what we broadcast!
    BytesTampered,
    /// CRITICAL: Expected `Reject`, yet exact raw bytes were accepted into mempool or chain!
    UnexpectedAccept,
    /// RPC transport/HTTP/timeout or suspected node crash during submission.
    NodeError,
}

impl TxLifecycleState {
    /// Returns true if this state represents an anomaly that should be logged to findings.
    pub const fn is_anomalous(self, expectation: TxExpectation) -> bool {
        match expectation {
            TxExpectation::AcceptAndConfirm => matches!(
                self,
                Self::Rejected
                    | Self::Evicted
                    | Self::Expired
                    | Self::ReorgedOut
                    | Self::BytesTampered
                    | Self::NodeError
            ),
            TxExpectation::Reject => matches!(
                self,
                Self::MempoolAccepted
                    | Self::Committed
                    | Self::DeeplyConfirmed
                    | Self::ReCommitted
                    | Self::UnexpectedAccept
                    | Self::NodeError
            ),
        }
    }
}

/// One timestamped lifecycle transition event observed for a tracked transaction.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LifecycleEvent {
    /// Unix epoch timestamp (milliseconds) when this transition was observed.
    pub at_unix_ms: u64,
    /// Elapsed milliseconds since `sendrawtransaction` submission.
    pub elapsed_since_submit_ms: u64,
    /// Active chain tip height when observed.
    pub tip_height: u32,
    /// Observed lifecycle state.
    pub state: TxLifecycleState,
    /// Human-readable transition detail / RPC error / block info.
    pub detail: String,
    /// Active block hash (when committed / deeply confirmed / reorged / recommitted).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_hash: Option<String>,
    /// Active block height (when committed / deeply confirmed / recommitted).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_height: Option<u32>,
    /// Observed confirmation depth in active chain.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confirmations: Option<u32>,
}

/// Append-only record written to `<state>/fuzz-lifecycle.jsonl` on every state transition.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LifecycleTransitionRecord {
    /// Parent trace ID.
    pub trace_id: String,
    /// Parent case/wave instance ID.
    pub instance_id: String,
    /// Logical label (case name / scenario / mutation kind).
    pub label: String,
    /// Category (`valid_case`, `mempool_chain`, `ironwood_mixed`, `adversarial_probe`, etc.).
    pub category: String,
    /// Pre-submission expectation.
    pub expectation: TxExpectation,
    /// Transaction ID.
    pub txid: String,
    /// Exact raw bytes SHA-256.
    pub raw_bytes_sha256: String,
    /// Previous lifecycle state before this transition.
    pub from_state: TxLifecycleState,
    /// New lifecycle state after this transition.
    pub to_state: TxLifecycleState,
    /// Full event detail.
    pub event: LifecycleEvent,
    /// Raw hex reproducer (included automatically if this transition is anomalous!).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_hex: Option<String>,
}

/// Full structured lifecycle trace for one transaction submitted during fuzzing.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TxTraceRecord {
    /// Unique trace identifier (`<instance_id>:valid` or `<instance_id>:probe:<idx>:<kind>`).
    pub trace_id: String,
    /// Parent case instance ID or wave ID.
    pub instance_id: String,
    /// Logical case name or mutation class.
    pub label: String,
    /// Category (`valid_fanout`, `valid_case`, `rollover_sweep`, `mempool_chain`, `ironwood_*`, `adversarial_probe`).
    pub category: String,
    /// Explicit pre-submission expectation.
    pub expectation: TxExpectation,
    /// Final verdict after immediate RPC outcome + post-check verification.
    pub verdict: TraceVerdict,
    /// Latest observed lifecycle state.
    #[serde(default)]
    pub final_state: TxLifecycleState,
    /// Decoded transaction ID in display order (or `"undecodable"` for corrupt wire bytes).
    pub txid: String,
    /// SHA-256 hex digest of the exact raw serialized transaction bytes (distinguishes v7
    /// authorization mutations that share the same non-malleable `txid` as a valid sibling!).
    pub raw_bytes_sha256: String,
    /// Serialized transaction byte length.
    pub serialized_bytes: usize,
    /// Value pools touched by this transaction (subset of `["legacy", "pq", "ironwood", "nsm"]`).
    pub pools_touched: Vec<String>,
    /// Structural / weird-feature tags exercised by this transaction.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub feature_tags: Vec<String>,
    /// Derived structural coverage ID when decodable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coverage_id: Option<String>,
    /// Transaction expiry height (`0` = no expiry).
    #[serde(default)]
    pub expiry_height: u32,
    /// Local reason we expected rejection (populated for `Reject` expectations).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_reject_reason: Option<String>,
    /// Wall-clock milliseconds spent signing (and Halo2 proving for Ironwood), if built locally.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sign_ms: Option<u64>,
    /// Unix epoch timestamp (milliseconds) when `sendrawtransaction` was called.
    pub submitted_at_unix_ms: u64,
    /// Active chain tip height immediately before `sendrawtransaction`.
    pub tip_height_at_submit: u32,
    /// Wall-clock milliseconds spent inside `sendrawtransaction` RPC.
    pub submit_rpc_ms: u64,
    /// Immediate RPC result (`"accepted"`, `"rejected"`, `"ambiguous_timeout"`, `"transport_error"`).
    pub immediate_rpc_status: String,
    /// Exact RPC error code/message or returned txid.
    pub immediate_rpc_detail: String,
    /// Whether immediate or delayed post-check observed this txid in the mempool!
    pub post_check_in_mempool: bool,
    /// Whether this tx was ever observed present in the mempool.
    #[serde(default)]
    pub ever_in_mempool: bool,
    /// Whether a delayed wave-end re-check was performed after subsequent blocks were mined.
    pub delayed_recheck_performed: bool,
    /// Block hash where this txid was observed on chain (if any).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observed_block_hash: Option<String>,
    /// Block height where this txid was observed on chain (if any).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observed_block_height: Option<u32>,
    /// Highest active-chain confirmations observed during follow-through.
    #[serde(default)]
    pub confirmations: u32,
    /// Tip height at which this tx disappeared from mempool (if evicted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evicted_at_height: Option<u32>,
    /// Prior confirming block hash if reorged out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reorged_from_block: Option<String>,
    /// Number of times this tx was reorged out during follow-through.
    #[serde(default)]
    pub reorg_count: u32,
    /// Wall-clock milliseconds from `sendrawtransaction` until first observed in mempool or block.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mempool_accept_ms: Option<u64>,
    /// Wall-clock milliseconds from `sendrawtransaction` until confirmed in an active block.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confirm_ms: Option<u64>,
    /// Number of blocks elapsed between `tip_height_at_submit` and `observed_block_height`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confirm_blocks: Option<u32>,
    /// Actual transaction fee in zatoshis (if decodable/mined).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fee_zats: Option<i64>,
    /// Ordered history of lifecycle transitions observed for this transaction.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lifecycle_events: Vec<LifecycleEvent>,
    /// Raw transaction hex reproducer (ALWAYS populated on non-Pass verdicts!).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_hex: Option<String>,
}

/// Counts of every observed lifecycle outcome across a fuzz campaign.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LifecycleOutcomeCounts {
    /// Total valid/invalid txs observed entering mempool.
    pub mempool_accepted: usize,
    /// Valid txs confirmed in at least 1 active block.
    pub committed: usize,
    /// Valid txs verified through `deep_confirm_depth` active blocks without reorg.
    pub deeply_confirmed: usize,
    /// Txs rejected at `sendrawtransaction`.
    pub rejected: usize,
    /// Txs observed in mempool that subsequently vanished without confirming or expiring.
    pub evicted: usize,
    /// Txs that expired past `expiry_height` without confirming.
    pub expired: usize,
    /// Previously committed txs that were disconnected by a chain reorg.
    pub reorged_out: usize,
    /// Reorged-out txs that subsequently re-confirmed in a new active block.
    pub recommitted: usize,
    /// Txs where node returned raw bytes differing from our broadcast SHA-256.
    pub bytes_tampered: usize,
    /// CRITICAL: expected-reject txs accepted into mempool or chain (immediate OR delayed!).
    pub unexpected_accepts: usize,
    /// Expected-valid txs rejected at submission.
    pub unexpected_rejects: usize,
    /// RPC transport/HTTP/timeout errors or suspected node crashes.
    pub node_errors: usize,
}

/// Summary distribution of wall-clock latencies in milliseconds.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct LatencyStats {
    /// Number of samples.
    pub count: usize,
    /// Minimum observed latency in ms.
    pub min_ms: u64,
    /// Median (p50) observed latency in ms.
    pub p50_ms: u64,
    /// 95th percentile (p95) observed latency in ms.
    pub p95_ms: u64,
    /// Maximum observed latency in ms.
    pub max_ms: u64,
    /// Arithmetic mean latency in ms.
    pub mean_ms: f64,
}

impl LatencyStats {
    /// Computes min / p50 / p95 / max / mean from `samples` (in milliseconds).
    pub fn from_samples(samples: &[u64]) -> Self {
        if samples.is_empty() {
            return Self::default();
        }
        let mut sorted = samples.to_vec();
        sorted.sort_unstable();
        let n = sorted.len();
        let sum: u128 = sorted.iter().map(|&v| u128::from(v)).sum();
        let p50_idx = (n - 1) / 2;
        let p95_idx = ((n - 1) * 95) / 100;
        Self {
            count: n,
            min_ms: sorted[0],
            p50_ms: sorted[p50_idx],
            p95_ms: sorted[p95_idx],
            max_ms: sorted[n - 1],
            mean_ms: (sum as f64) / (n as f64),
        }
    }
}

/// Summary distribution of block counts until confirmation.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct BlockLatencyStats {
    /// Number of confirmed transactions sampled.
    pub count: usize,
    /// Minimum blocks from submit tip to confirming block.
    pub min_blocks: u32,
    /// Median blocks to confirmation.
    pub p50_blocks: u32,
    /// Maximum blocks to confirmation.
    pub max_blocks: u32,
    /// Mean blocks to confirmation.
    pub mean_blocks: f64,
}

impl BlockLatencyStats {
    /// Computes min / p50 / max / mean block latency from `samples`.
    pub fn from_samples(samples: &[u32]) -> Self {
        if samples.is_empty() {
            return Self::default();
        }
        let mut sorted = samples.to_vec();
        sorted.sort_unstable();
        let n = sorted.len();
        let sum: u64 = sorted.iter().map(|&v| u64::from(v)).sum();
        Self {
            count: n,
            min_blocks: sorted[0],
            p50_blocks: sorted[(n - 1) / 2],
            max_blocks: sorted[n - 1],
            mean_blocks: (sum as f64) / (n as f64),
        }
    }
}

/// Aggregate timing and acceptance/rejection statistics across a fuzz run.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct FuzzTimingSummary {
    /// Signing + (for Ironwood) Halo2 proof generation duration for valid txs.
    pub sign_and_prove_ms: LatencyStats,
    /// `sendrawtransaction` RPC latency for valid txs expected to be accepted.
    pub valid_submit_rpc_ms: LatencyStats,
    /// Time from `sendrawtransaction` until first observed accepted in mempool/chain.
    pub valid_mempool_accept_ms: LatencyStats,
    /// Wall-clock time from `sendrawtransaction` until confirmed in an active block.
    pub valid_confirm_ms: LatencyStats,
    /// Blocks elapsed from submit tip height to confirming block height.
    pub valid_confirm_blocks: BlockLatencyStats,
    /// `sendrawtransaction` RPC latency for invalid adversarial probes expected to fail.
    pub probe_reject_rpc_ms: LatencyStats,
}

/// Aggregate expectation-vs-observed summary across all traces in a fuzz run.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct FuzzExpectationSummary {
    /// Total traced transactions (`AcceptAndConfirm` + `Reject`).
    pub total_traced: usize,
    /// Valid transactions expected to confirm that DID confirm.
    pub expected_accept_passed: usize,
    /// Valid transactions expected to confirm that were unexpectedly rejected, evicted, or expired.
    pub expected_accept_failed: usize,
    /// Invalid adversarial probes expected to fail that were cleanly rejected AND stayed absent on post-check.
    pub expected_reject_passed: usize,
    /// CRITICAL: Invalid adversarial probes expected to fail that were accepted OR found in mempool/chain on post-check!
    pub unexpected_accepts: usize,
    /// RPC transport / HTTP / timeout errors or suspected node crashes.
    pub node_errors_or_crashes: usize,
    /// Full breakdown of transaction lifecycle outcomes (`accepted`, `committed`, `deeply_confirmed`, `rejected`, `evicted`, `expired`, `reorged_out`, `recommitted`, `bytes_tampered`).
    #[serde(default)]
    pub lifecycle: LifecycleOutcomeCounts,
    /// Timing and acceptance latency distributions.
    pub timing: FuzzTimingSummary,
}

impl FuzzExpectationSummary {
    /// Computes aggregate expectation verdicts, lifecycle counts, and latency statistics from `traces`.
    pub fn from_traces(traces: &[TxTraceRecord]) -> Self {
        let mut metrics = RollingCampaignMetrics::default();
        for t in traces {
            metrics.record_trace(t);
        }
        metrics.summary()
    }
}

/// Bounded-memory reservoir sampler for long-running (24h+) latency statistics.
#[derive(Clone, Debug, Default)]
struct BoundedU64Reservoir {
    seen: usize,
    min: u64,
    max: u64,
    sum: u128,
    samples: Vec<u64>,
}

impl BoundedU64Reservoir {
    fn push(&mut self, val: u64) {
        if self.seen == 0 {
            self.min = val;
            self.max = val;
        } else {
            self.min = self.min.min(val);
            self.max = self.max.max(val);
        }
        self.sum = self.sum.saturating_add(u128::from(val));
        self.seen += 1;
        if self.samples.len() < MAX_RESERVOIR_SAMPLES {
            self.samples.push(val);
        } else {
            // Deterministic SplitMix-style reservoir replacement index.
            let h = (self.seen as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
            let idx = usize::try_from(h % (self.seen as u64)).unwrap_or(0);
            if idx < MAX_RESERVOIR_SAMPLES {
                self.samples[idx] = val;
            }
        }
    }

    fn stats(&self) -> LatencyStats {
        if self.seen == 0 {
            return LatencyStats::default();
        }
        let mut sorted = self.samples.clone();
        sorted.sort_unstable();
        let n = sorted.len();
        LatencyStats {
            count: self.seen,
            min_ms: self.min,
            p50_ms: sorted[(n - 1) / 2],
            p95_ms: sorted[((n - 1) * 95) / 100],
            max_ms: self.max,
            mean_ms: (self.sum as f64) / (self.seen as f64),
        }
    }
}

/// Bounded-memory reservoir sampler for confirmation block counts.
#[derive(Clone, Debug, Default)]
struct BoundedU32Reservoir {
    seen: usize,
    min: u32,
    max: u32,
    sum: u64,
    samples: Vec<u32>,
}

impl BoundedU32Reservoir {
    fn push(&mut self, val: u32) {
        if self.seen == 0 {
            self.min = val;
            self.max = val;
        } else {
            self.min = self.min.min(val);
            self.max = self.max.max(val);
        }
        self.sum = self.sum.saturating_add(u64::from(val));
        self.seen += 1;
        if self.samples.len() < MAX_RESERVOIR_SAMPLES {
            self.samples.push(val);
        } else {
            let h = (self.seen as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
            let idx = usize::try_from(h % (self.seen as u64)).unwrap_or(0);
            if idx < MAX_RESERVOIR_SAMPLES {
                self.samples[idx] = val;
            }
        }
    }

    fn stats(&self) -> BlockLatencyStats {
        if self.seen == 0 {
            return BlockLatencyStats::default();
        }
        let mut sorted = self.samples.clone();
        sorted.sort_unstable();
        let n = sorted.len();
        BlockLatencyStats {
            count: self.seen,
            min_blocks: self.min,
            p50_blocks: sorted[(n - 1) / 2],
            max_blocks: self.max,
            mean_blocks: (self.sum as f64) / (self.seen as f64),
        }
    }
}

/// Bounded-memory rolling campaign metrics aggregator suitable for multi-day campaigns.
#[derive(Clone, Debug, Default)]
pub struct RollingCampaignMetrics {
    /// Total traced transactions recorded.
    pub total_traced: usize,
    /// Valid txs that confirmed as expected.
    pub expected_accept_passed: usize,
    /// Valid txs rejected/evicted/expired unexpectedly.
    pub expected_accept_failed: usize,
    /// Invalid probes cleanly rejected and absent on post-check.
    pub expected_reject_passed: usize,
    /// CRITICAL: invalid probes accepted into mempool or chain.
    pub unexpected_accepts: usize,
    /// Transport/HTTP/timeout/crash errors.
    pub node_errors_or_crashes: usize,
    /// Detailed lifecycle outcome counters.
    pub lifecycle: LifecycleOutcomeCounts,
    /// Per-feature-tag hit counts across valid txs.
    pub feature_histogram: BTreeMap<String, usize>,
    /// Per-mutation-kind probe counts.
    pub mutation_histogram: BTreeMap<String, usize>,
    /// Per-category counts.
    pub category_histogram: BTreeMap<String, usize>,
    sign_ms: BoundedU64Reservoir,
    valid_submit_ms: BoundedU64Reservoir,
    valid_mempool_ms: BoundedU64Reservoir,
    valid_confirm_ms: BoundedU64Reservoir,
    valid_confirm_blocks: BoundedU32Reservoir,
    probe_reject_ms: BoundedU64Reservoir,
}

impl RollingCampaignMetrics {
    /// Incorporates one initial [`TxTraceRecord`] into the rolling campaign metrics.
    pub fn record_trace(&mut self, t: &TxTraceRecord) {
        self.total_traced += 1;
        *self.category_histogram.entry(t.category.clone()).or_insert(0) += 1;
        for tag in &t.feature_tags {
            *self.feature_histogram.entry(tag.clone()).or_insert(0) += 1;
        }
        if t.expectation == TxExpectation::Reject {
            *self.mutation_histogram.entry(t.label.clone()).or_insert(0) += 1;
        }

        if t.ever_in_mempool || t.post_check_in_mempool || t.mempool_accept_ms.is_some() {
            self.lifecycle.mempool_accepted += 1;
        }
        if t.reorg_count > 0 {
            self.lifecycle.reorged_out += usize::try_from(t.reorg_count).unwrap_or(1);
        }

        match (t.expectation, t.verdict) {
            (TxExpectation::AcceptAndConfirm, TraceVerdict::Pass) => {
                self.expected_accept_passed += 1;
                if t.observed_block_hash.is_some() {
                    self.lifecycle.committed += 1;
                }
                if t.final_state == TxLifecycleState::DeeplyConfirmed {
                    self.lifecycle.deeply_confirmed += 1;
                }
                if t.final_state == TxLifecycleState::ReCommitted {
                    self.lifecycle.recommitted += 1;
                }
                if let Some(s) = t.sign_ms {
                    self.sign_ms.push(s);
                }
                self.valid_submit_ms.push(t.submit_rpc_ms);
                if let Some(m) = t.mempool_accept_ms {
                    self.valid_mempool_ms.push(m);
                }
                if let Some(c) = t.confirm_ms {
                    self.valid_confirm_ms.push(c);
                }
                if let Some(b) = t.confirm_blocks {
                    self.valid_confirm_blocks.push(b);
                }
            }
            (TxExpectation::AcceptAndConfirm, TraceVerdict::UnexpectedReject) => {
                self.expected_accept_failed += 1;
                self.lifecycle.unexpected_rejects += 1;
                match t.final_state {
                    TxLifecycleState::Evicted => self.lifecycle.evicted += 1,
                    TxLifecycleState::Expired => self.lifecycle.expired += 1,
                    TxLifecycleState::BytesTampered => self.lifecycle.bytes_tampered += 1,
                    _ => self.lifecycle.rejected += 1,
                }
            }
            (TxExpectation::Reject, TraceVerdict::Pass | TraceVerdict::UnexpectedReject) => {
                self.expected_reject_passed += 1;
                self.lifecycle.rejected += 1;
                self.probe_reject_ms.push(t.submit_rpc_ms);
            }
            (_, TraceVerdict::UnexpectedAccept) => {
                self.unexpected_accepts += 1;
                self.lifecycle.unexpected_accepts += 1;
            }
            (_, TraceVerdict::NodeErrorOrCrash) => {
                self.node_errors_or_crashes += 1;
                self.lifecycle.node_errors += 1;
            }
        }
    }

    /// Applies an asynchronous follow-through state transition detected by [`LifecycleTracker`].
    pub fn apply_follow_through_transition(&mut self, tr: &LifecycleTransitionRecord) {
        match tr.to_state {
            TxLifecycleState::MempoolAccepted => {
                if tr.expectation == TxExpectation::AcceptAndConfirm {
                    self.lifecycle.mempool_accepted += 1;
                    self.valid_mempool_ms.push(tr.event.elapsed_since_submit_ms);
                }
            }
            TxLifecycleState::Committed => {
                if tr.expectation == TxExpectation::AcceptAndConfirm
                    && tr.from_state != TxLifecycleState::Committed
                {
                    self.lifecycle.committed += 1;
                    self.valid_confirm_ms.push(tr.event.elapsed_since_submit_ms);
                }
            }
            TxLifecycleState::DeeplyConfirmed => {
                self.lifecycle.deeply_confirmed += 1;
            }
            TxLifecycleState::Evicted => {
                self.lifecycle.evicted += 1;
                if tr.expectation == TxExpectation::AcceptAndConfirm {
                    self.expected_accept_failed += 1;
                    self.lifecycle.unexpected_rejects += 1;
                }
            }
            TxLifecycleState::Expired => {
                self.lifecycle.expired += 1;
                if tr.expectation == TxExpectation::AcceptAndConfirm {
                    self.expected_accept_failed += 1;
                    self.lifecycle.unexpected_rejects += 1;
                }
            }
            TxLifecycleState::ReorgedOut => {
                self.lifecycle.reorged_out += 1;
            }
            TxLifecycleState::ReCommitted => {
                self.lifecycle.recommitted += 1;
            }
            TxLifecycleState::BytesTampered => {
                self.lifecycle.bytes_tampered += 1;
            }
            TxLifecycleState::UnexpectedAccept => {
                self.unexpected_accepts += 1;
                self.lifecycle.unexpected_accepts += 1;
                if tr.expectation == TxExpectation::Reject && self.expected_reject_passed > 0 {
                    self.expected_reject_passed -= 1;
                }
            }
            TxLifecycleState::Submitted | TxLifecycleState::Rejected | TxLifecycleState::NodeError => {}
        }
    }

    /// Materializes a [`FuzzExpectationSummary`] snapshot from current rolling metrics.
    pub fn summary(&self) -> FuzzExpectationSummary {
        FuzzExpectationSummary {
            total_traced: self.total_traced,
            expected_accept_passed: self.expected_accept_passed,
            expected_accept_failed: self.expected_accept_failed,
            expected_reject_passed: self.expected_reject_passed,
            unexpected_accepts: self.unexpected_accepts,
            node_errors_or_crashes: self.node_errors_or_crashes,
            lifecycle: self.lifecycle.clone(),
            timing: FuzzTimingSummary {
                sign_and_prove_ms: self.sign_ms.stats(),
                valid_submit_rpc_ms: self.valid_submit_ms.stats(),
                valid_mempool_accept_ms: self.valid_mempool_ms.stats(),
                valid_confirm_ms: self.valid_confirm_ms.stats(),
                valid_confirm_blocks: self.valid_confirm_blocks.stats(),
                probe_reject_rpc_ms: self.probe_reject_ms.stats(),
            },
        }
    }
}

/// Active watched entry inside [`LifecycleTracker`].
#[derive(Clone, Debug)]
struct WatchedTx {
    trace_id: String,
    instance_id: String,
    label: String,
    category: String,
    expectation: TxExpectation,
    txid: String,
    raw_bytes_sha256: String,
    raw_hex_reproducer: Option<String>,
    submitted_at_unix_ms: u64,
    expiry_height: u32,
    state: TxLifecycleState,
    ever_in_mempool: bool,
    last_block_hash: Option<String>,
    last_block_height: Option<u32>,
    last_confirmations: u32,
    recheck_passes: u32,
    settled: bool,
}

/// Continuous multi-block follow-through watcher for submitted valid & adversarial transactions.
///
/// Tracks every watched transaction across subsequent polls and blocks to observe:
/// - `Submitted -> MempoolAccepted -> Committed -> DeeplyConfirmed`
/// - `MempoolAccepted -> Evicted` (vanished from mempool without confirming or expiring!)
/// - `MempoolAccepted / Submitted -> Expired` (past `expiry_height`)
/// - `Committed -> ReorgedOut -> ReCommitted` (post-mining chain reorg detection!)
/// - `Rejected -> UnexpectedAccept` (delayed asynchronous acceptance of expected-reject probe!)
/// - `BytesTampered` (node returned different serialized bytes for the same `txid`!)
#[derive(Clone, Debug)]
pub struct LifecycleTracker {
    deep_confirm_depth: u32,
    reject_recheck_passes: u32,
    watched: Vec<WatchedTx>,
}

impl LifecycleTracker {
    /// Creates a new tracker watching committed txs through `deep_confirm_depth` confirmations.
    pub fn new(deep_confirm_depth: u32) -> Self {
        Self {
            deep_confirm_depth: deep_confirm_depth.max(1),
            reject_recheck_passes: 2,
            watched: Vec::new(),
        }
    }

    /// Number of currently active (non-settled) watched transactions.
    pub fn active_count(&self) -> usize {
        self.watched.iter().filter(|w| !w.settled).count()
    }

    /// Registers a traced transaction (valid or adversarial) for ongoing follow-through tracking.
    pub fn register(&mut self, trace: &TxTraceRecord, raw_hex_for_repro: Option<String>) {
        if trace.txid == "undecodable" || trace.txid.len() != 64 {
            return;
        }
        // Avoid duplicates on the same trace_id.
        if self.watched.iter().any(|w| w.trace_id == trace.trace_id) {
            return;
        }
        // Enforce O(1) memory bound by dropping oldest settled or oldest entries if needed.
        if self.watched.len() >= MAX_ACTIVE_WATCHED_TXS {
            self.watched.retain(|w| !w.settled);
            if self.watched.len() >= MAX_ACTIVE_WATCHED_TXS {
                let drop_n = self.watched.len() - MAX_ACTIVE_WATCHED_TXS + 1;
                self.watched.drain(..drop_n);
            }
        }
        let initial_state = if trace.final_state != TxLifecycleState::Submitted {
            trace.final_state
        } else if trace.expectation == TxExpectation::Reject {
            if trace.verdict == TraceVerdict::UnexpectedAccept {
                TxLifecycleState::UnexpectedAccept
            } else {
                TxLifecycleState::Rejected
            }
        } else if trace.observed_block_hash.is_some() {
            TxLifecycleState::Committed
        } else if trace.ever_in_mempool || trace.post_check_in_mempool {
            TxLifecycleState::MempoolAccepted
        } else {
            TxLifecycleState::Submitted
        };

        self.watched.push(WatchedTx {
            trace_id: trace.trace_id.clone(),
            instance_id: trace.instance_id.clone(),
            label: trace.label.clone(),
            category: trace.category.clone(),
            expectation: trace.expectation,
            txid: trace.txid.clone(),
            raw_bytes_sha256: trace.raw_bytes_sha256.clone(),
            raw_hex_reproducer: raw_hex_for_repro.or_else(|| trace.raw_hex.clone()),
            submitted_at_unix_ms: trace.submitted_at_unix_ms,
            expiry_height: trace.expiry_height,
            state: initial_state,
            ever_in_mempool: trace.ever_in_mempool
                || trace.post_check_in_mempool
                || matches!(initial_state, TxLifecycleState::MempoolAccepted),
            last_block_hash: trace.observed_block_hash.clone(),
            last_block_height: trace.observed_block_height,
            last_confirmations: trace.confirmations,
            recheck_passes: 0,
            settled: matches!(initial_state, TxLifecycleState::DeeplyConfirmed),
        });
    }

    /// Polls all currently watched transactions against the live node in one batched pass
    /// (calling `getrawmempool` ONCE), returning every newly observed state transition.
    pub async fn poll_follow_through(
        &mut self,
        rpc: &RpcClient,
        tip_height: u32,
        lifecycle_log_path: Option<&Path>,
        findings_log_path: Option<&Path>,
    ) -> Vec<LifecycleTransitionRecord> {
        let mut transitions = Vec::new();
        if self.watched.is_empty() {
            return transitions;
        }

        // Single batched `getrawmempool` call for the whole watch set!
        let mempool_ids: HashSet<String> = match rpc.call("getrawmempool", json!([])).await {
            Ok(Value::Array(arr)) => arr
                .into_iter()
                .filter_map(|v| v.as_str().map(ToString::to_string))
                .collect(),
            _ => HashSet::new(),
        };

        let now = now_unix_ms();

        for w in &mut self.watched {
            if w.settled {
                continue;
            }
            let in_mp_id = mempool_ids.contains(&w.txid);
            let obs = observe_exact_tx_state(rpc, &w.txid, &w.raw_bytes_sha256, in_mp_id).await;
            let elapsed = now.saturating_sub(w.submitted_at_unix_ms);

            match w.expectation {
                TxExpectation::Reject => {
                    w.recheck_passes += 1;
                    match obs {
                        ObservedTxState::InMempool => {
                            if w.state != TxLifecycleState::UnexpectedAccept {
                                let tr = make_transition(
                                    w,
                                    TxLifecycleState::UnexpectedAccept,
                                    now,
                                    elapsed,
                                    tip_height,
                                    "CRITICAL: expected-reject tx exact bytes appeared in mempool during follow-through".to_string(),
                                    None,
                                    None,
                                    None,
                                    true,
                                );
                                w.state = TxLifecycleState::UnexpectedAccept;
                                w.settled = true;
                                transitions.push(tr);
                            }
                        }
                        ObservedTxState::InActiveChain {
                            block_hash,
                            block_height,
                            confirmations,
                        } => {
                            if w.state != TxLifecycleState::UnexpectedAccept {
                                let tr = make_transition(
                                    w,
                                    TxLifecycleState::UnexpectedAccept,
                                    now,
                                    elapsed,
                                    tip_height,
                                    format!(
                                        "CRITICAL: expected-reject tx exact bytes MINED in active block {block_hash}!"
                                    ),
                                    Some(block_hash),
                                    block_height,
                                    Some(confirmations),
                                    true,
                                );
                                w.state = TxLifecycleState::UnexpectedAccept;
                                w.settled = true;
                                transitions.push(tr);
                            }
                        }
                        ObservedTxState::Absent | ObservedTxState::DifferentRawBytes(_) => {
                            if w.recheck_passes >= self.reject_recheck_passes {
                                w.settled = true;
                            }
                        }
                        ObservedTxState::InactiveBlock { .. } => {
                            if w.recheck_passes >= self.reject_recheck_passes {
                                w.settled = true;
                            }
                        }
                    }
                }
                TxExpectation::AcceptAndConfirm => match obs {
                    ObservedTxState::InMempool => {
                        w.ever_in_mempool = true;
                        match w.state {
                            TxLifecycleState::Submitted | TxLifecycleState::Evicted => {
                                let tr = make_transition(
                                    w,
                                    TxLifecycleState::MempoolAccepted,
                                    now,
                                    elapsed,
                                    tip_height,
                                    "observed exact raw tx in node mempool".to_string(),
                                    None,
                                    None,
                                    Some(0),
                                    false,
                                );
                                w.state = TxLifecycleState::MempoolAccepted;
                                transitions.push(tr);
                            }
                            TxLifecycleState::Committed | TxLifecycleState::ReCommitted => {
                                // Previously committed tx returned to mempool => REORGED OUT!
                                let prev_bh = w.last_block_hash.clone().unwrap_or_default();
                                let tr = make_transition(
                                    w,
                                    TxLifecycleState::ReorgedOut,
                                    now,
                                    elapsed,
                                    tip_height,
                                    format!(
                                        "previously committed tx (block {prev_bh}) returned to mempool (chain reorg)"
                                    ),
                                    Some(prev_bh),
                                    w.last_block_height,
                                    Some(0),
                                    true,
                                );
                                w.state = TxLifecycleState::ReorgedOut;
                                w.last_confirmations = 0;
                                transitions.push(tr);
                            }
                            _ => {}
                        }
                    }
                    ObservedTxState::InActiveChain {
                        block_hash,
                        block_height,
                        confirmations,
                    } => {
                        let effective_confs = confirmations.max(
                            block_height
                                .map(|bh| tip_height.saturating_sub(bh).saturating_add(1))
                                .unwrap_or(1),
                        );
                        // Check if block hash CHANGED for an already-committed tx (reorg into new block!).
                        if matches!(
                            w.state,
                            TxLifecycleState::Committed | TxLifecycleState::ReCommitted
                        ) && w
                            .last_block_hash
                            .as_deref()
                            .is_some_and(|prev| prev != block_hash)
                        {
                            let prev_bh = w.last_block_hash.clone().unwrap_or_default();
                            let reorg_tr = make_transition(
                                w,
                                TxLifecycleState::ReorgedOut,
                                now,
                                elapsed,
                                tip_height,
                                format!(
                                    "block hash changed from {prev_bh} to {block_hash} (reorged & re-mined)"
                                ),
                                Some(prev_bh),
                                w.last_block_height,
                                Some(0),
                                true,
                            );
                            w.state = TxLifecycleState::ReorgedOut;
                            transitions.push(reorg_tr);
                        }

                        if w.state == TxLifecycleState::ReorgedOut {
                            let recommit = make_transition(
                                w,
                                TxLifecycleState::ReCommitted,
                                now,
                                elapsed,
                                tip_height,
                                format!(
                                    "reorged tx re-committed in new active block {block_hash} (confs={effective_confs})"
                                ),
                                Some(block_hash.clone()),
                                block_height,
                                Some(effective_confs),
                                false,
                            );
                            w.state = TxLifecycleState::ReCommitted;
                            w.last_block_hash = Some(block_hash.clone());
                            w.last_block_height = block_height;
                            w.last_confirmations = effective_confs;
                            transitions.push(recommit);
                        } else if !matches!(
                            w.state,
                            TxLifecycleState::Committed
                                | TxLifecycleState::ReCommitted
                                | TxLifecycleState::DeeplyConfirmed
                        ) {
                            let committed = make_transition(
                                w,
                                TxLifecycleState::Committed,
                                now,
                                elapsed,
                                tip_height,
                                format!("committed in active block {block_hash} (confs={effective_confs})"),
                                Some(block_hash.clone()),
                                block_height,
                                Some(effective_confs),
                                false,
                            );
                            w.state = TxLifecycleState::Committed;
                            w.last_block_hash = Some(block_hash.clone());
                            w.last_block_height = block_height;
                            w.last_confirmations = effective_confs;
                            transitions.push(committed);
                        } else {
                            w.last_confirmations = effective_confs;
                        }

                        if effective_confs >= self.deep_confirm_depth
                            && w.state != TxLifecycleState::DeeplyConfirmed
                        {
                            let deep = make_transition(
                                w,
                                TxLifecycleState::DeeplyConfirmed,
                                now,
                                elapsed,
                                tip_height,
                                format!(
                                    "reached deep confirmation depth {effective_confs} >= {} in block {block_hash}",
                                    self.deep_confirm_depth
                                ),
                                Some(block_hash),
                                block_height,
                                Some(effective_confs),
                                false,
                            );
                            w.state = TxLifecycleState::DeeplyConfirmed;
                            w.settled = true;
                            transitions.push(deep);
                        }
                    }
                    ObservedTxState::InactiveBlock { block_hash } => {
                        if matches!(
                            w.state,
                            TxLifecycleState::Committed | TxLifecycleState::ReCommitted
                        ) {
                            let tr = make_transition(
                                w,
                                TxLifecycleState::ReorgedOut,
                                now,
                                elapsed,
                                tip_height,
                                format!("confirming block {block_hash} is no longer on the active chain"),
                                Some(block_hash),
                                w.last_block_height,
                                Some(0),
                                true,
                            );
                            w.state = TxLifecycleState::ReorgedOut;
                            w.last_confirmations = 0;
                            transitions.push(tr);
                        } else if w.expiry_height > 0 && tip_height > w.expiry_height {
                            let tr = make_transition(
                                w,
                                TxLifecycleState::Expired,
                                now,
                                elapsed,
                                tip_height,
                                format!(
                                    "orphaned tx expired at tip {tip_height} > expiry_height {}",
                                    w.expiry_height
                                ),
                                Some(block_hash),
                                None,
                                Some(0),
                                true,
                            );
                            w.state = TxLifecycleState::Expired;
                            w.settled = true;
                            transitions.push(tr);
                        }
                    }
                    ObservedTxState::DifferentRawBytes(observed_sha) => {
                        if w.state != TxLifecycleState::BytesTampered {
                            let tr = make_transition(
                                w,
                                TxLifecycleState::BytesTampered,
                                now,
                                elapsed,
                                tip_height,
                                format!(
                                    "node returned mismatched raw bytes sha256={observed_sha} (expected {})",
                                    w.raw_bytes_sha256
                                ),
                                None,
                                None,
                                None,
                                true,
                            );
                            w.state = TxLifecycleState::BytesTampered;
                            w.settled = true;
                            transitions.push(tr);
                        }
                    }
                    ObservedTxState::Absent => {
                        if w.expiry_height > 0 && tip_height > w.expiry_height {
                            if w.state != TxLifecycleState::Expired {
                                let tr = make_transition(
                                    w,
                                    TxLifecycleState::Expired,
                                    now,
                                    elapsed,
                                    tip_height,
                                    format!(
                                        "tx absent from mempool/chain and tip {tip_height} > expiry_height {}",
                                        w.expiry_height
                                    ),
                                    None,
                                    None,
                                    Some(0),
                                    true,
                                );
                                w.state = TxLifecycleState::Expired;
                                w.settled = true;
                                transitions.push(tr);
                            }
                        } else if matches!(
                            w.state,
                            TxLifecycleState::Committed | TxLifecycleState::ReCommitted
                        ) {
                            let prev_bh = w.last_block_hash.clone().unwrap_or_default();
                            let tr = make_transition(
                                w,
                                TxLifecycleState::ReorgedOut,
                                now,
                                elapsed,
                                tip_height,
                                format!(
                                    "previously committed tx (block {prev_bh}) vanished from chain & mempool"
                                ),
                                Some(prev_bh),
                                w.last_block_height,
                                Some(0),
                                true,
                            );
                            w.state = TxLifecycleState::ReorgedOut;
                            w.last_confirmations = 0;
                            transitions.push(tr);
                        } else if w.ever_in_mempool && w.state == TxLifecycleState::MempoolAccepted {
                            // WAS in mempool, now completely absent (not mined, not expired) => EVICTED!
                            let tr = make_transition(
                                w,
                                TxLifecycleState::Evicted,
                                now,
                                elapsed,
                                tip_height,
                                format!(
                                    "tx evicted from mempool at tip height {tip_height} (absent from mempool & chain)"
                                ),
                                None,
                                None,
                                Some(0),
                                true,
                            );
                            w.state = TxLifecycleState::Evicted;
                            transitions.push(tr);
                        } else {
                            w.recheck_passes += 1;
                            if w.recheck_passes >= 6 && matches!(w.state, TxLifecycleState::Evicted | TxLifecycleState::ReorgedOut) {
                                w.settled = true;
                            }
                        }
                    }
                },
            }
        }

        self.watched.retain(|w| !w.settled);

        for tr in &transitions {
            if let Some(p) = lifecycle_log_path {
                let _ = append_lifecycle_line(p, tr);
            }
            if tr.to_state.is_anomalous(tr.expectation) {
                if let Some(fp) = findings_log_path {
                    let _ = append_json_line_0600(fp, tr);
                }
            }
        }

        transitions
    }
}

#[allow(clippy::too_many_arguments)]
fn make_transition(
    w: &WatchedTx,
    to_state: TxLifecycleState,
    at_unix_ms: u64,
    elapsed_since_submit_ms: u64,
    tip_height: u32,
    detail: String,
    block_hash: Option<String>,
    block_height: Option<u32>,
    confirmations: Option<u32>,
    include_repro: bool,
) -> LifecycleTransitionRecord {
    LifecycleTransitionRecord {
        trace_id: w.trace_id.clone(),
        instance_id: w.instance_id.clone(),
        label: w.label.clone(),
        category: w.category.clone(),
        expectation: w.expectation,
        txid: w.txid.clone(),
        raw_bytes_sha256: w.raw_bytes_sha256.clone(),
        from_state: w.state,
        to_state,
        event: LifecycleEvent {
            at_unix_ms,
            elapsed_since_submit_ms,
            tip_height,
            state: to_state,
            detail,
            block_hash,
            block_height,
            confirmations,
        },
        raw_hex: if include_repro {
            w.raw_hex_reproducer.clone()
        } else {
            None
        },
    }
}

/// Live node observation of one `(txid, expected_raw_sha256)`.
#[derive(Clone, Debug, PartialEq, Eq)]
enum ObservedTxState {
    Absent,
    InMempool,
    InActiveChain {
        block_hash: String,
        block_height: Option<u32>,
        confirmations: u32,
    },
    InactiveBlock {
        block_hash: String,
    },
    DifferentRawBytes(String),
}

async fn observe_exact_tx_state(
    rpc: &RpcClient,
    txid: &str,
    expected_raw_sha256: &str,
    txid_in_mempool: bool,
) -> ObservedTxState {
    if let Ok(verbose) = rpc.call("getrawtransaction", json!([txid, 1])).await {
        let observed_hex = if let Some(h) = verbose.get("hex").and_then(Value::as_str) {
            Some(h.to_string())
        } else {
            rpc.call("getrawtransaction", json!([txid, 0]))
                .await
                .ok()
                .and_then(|v| v.as_str().map(ToString::to_string))
        };
        let Some(hex_str) = observed_hex else {
            return ObservedTxState::Absent;
        };
        let Ok(raw) = hex::decode(&hex_str) else {
            return ObservedTxState::Absent;
        };
        let observed_sha = raw_bytes_sha256_hex(&raw);
        if observed_sha != expected_raw_sha256 {
            return ObservedTxState::DifferentRawBytes(observed_sha);
        }

        let bh = verbose
            .get("blockhash")
            .and_then(Value::as_str)
            .map(ToString::to_string);
        let active_chain = verbose
            .get("in_active_chain")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let height = verbose
            .get("height")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok());
        let confirmations = verbose
            .get("confirmations")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(u32::from(bh.is_some()));

        if let Some(block_hash) = bh {
            if active_chain && confirmations > 0 {
                return ObservedTxState::InActiveChain {
                    block_hash,
                    block_height: height,
                    confirmations,
                };
            }
            return ObservedTxState::InactiveBlock { block_hash };
        }
        return ObservedTxState::InMempool;
    }

    if txid_in_mempool {
        if let Ok(raw_val) = rpc.call("getrawtransaction", json!([txid, 0])).await {
            if let Some(h) = raw_val.as_str() {
                if let Ok(raw) = hex::decode(h) {
                    let observed_sha = raw_bytes_sha256_hex(&raw);
                    if observed_sha == expected_raw_sha256 {
                        return ObservedTxState::InMempool;
                    }
                    return ObservedTxState::DifferentRawBytes(observed_sha);
                }
            }
        }
    }

    ObservedTxState::Absent
}

/// Live campaign status snapshot atomically written to `<state>/campaign-status.json`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CampaignStatusSnapshot {
    /// Master deterministic RNG seed.
    pub seed: u64,
    /// Fuzzing profile name.
    pub profile: String,
    /// Campaign state (`"running"`, `"waiting_for_funds"`, `"completed"`, `"stopped_signal"`, `"stopped_fork_changed"`).
    pub status: String,
    /// Campaign start timestamp (Unix ms).
    pub started_at_unix_ms: u64,
    /// Last updated timestamp (Unix ms).
    pub updated_at_unix_ms: u64,
    /// Elapsed wall-clock seconds.
    pub elapsed_secs: u64,
    /// Target campaign duration in seconds (`None` = run indefinitely).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_duration_secs: Option<u64>,
    /// Remaining wall-clock seconds until target duration (`None` if indefinite).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remaining_secs: Option<u64>,
    /// Number of waves completed so far.
    pub waves_completed: usize,
    /// Latest verified chain tip height.
    pub tip_height: u32,
    /// Number of transactions currently being watched by [`LifecycleTracker`].
    pub active_watched_txs: usize,
    /// Current tracked unspent legacy balance (zats).
    pub treasury_legacy_zats: i64,
    /// Current tracked unspent PQ balance (zats).
    pub treasury_pq_zats: i64,
    /// Current tracked unspent Ironwood balance (zats).
    pub ironwood_zats: i64,
    /// Total confirmed fees paid so far (zats).
    pub total_fees_zats: i64,
    /// Total confirmed ZIP 233 NSM burned so far (zats).
    pub total_nsm_burned_zats: i64,
    /// Confirmed Ironwood cross-pool transactions.
    pub ironwood_txs_confirmed: usize,
    /// Confirmed unmined mempool PQ dependency chain transactions.
    pub mempool_chain_txs_confirmed: usize,
    /// Distinct weird script/tx feature tags exercised so far.
    pub distinct_features_hit: usize,
    /// Distinct adversarial mutation kinds probed so far.
    pub distinct_mutation_kinds_probed: usize,
    /// Expectation + lifecycle outcome summary & latencies.
    pub expectations: FuzzExpectationSummary,
    /// Count of transient wave errors recovered without stopping the campaign.
    pub recovered_wave_errors: usize,
    /// Optional status note (e.g. funding address when waiting for refill).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Parses a human-friendly duration spec: `"24h"`, `"1d"`, `"1d12h"`, `"30m"`, `"90s"`, `"3600"`,
/// or `"forever"` / `"0"` (returning `Ok(None)` for indefinite).
pub fn parse_duration_spec(input: &str) -> Result<Option<Duration>> {
    let s = input.trim().to_ascii_lowercase();
    if s.is_empty() || s == "forever" || s == "inf" || s == "infinite" || s == "0" || s == "0s" {
        return Ok(None);
    }
    // Pure integer -> seconds.
    if let Ok(secs) = s.parse::<u64>() {
        return Ok(if secs == 0 {
            None
        } else {
            Some(Duration::from_secs(secs))
        });
    }
    // Composite `<num><unit>` tokens like `1d`, `24h`, `1d12h30m`, `90s`.
    let mut total_secs: u64 = 0;
    let mut num_buf = String::new();
    let mut saw_unit = false;
    for ch in s.chars() {
        if ch.is_ascii_digit() {
            num_buf.push(ch);
        } else if ch.is_ascii_whitespace() {
            continue;
        } else {
            if num_buf.is_empty() {
                bail!("invalid duration {input:?}: expected number before unit {ch:?}");
            }
            let n: u64 = num_buf
                .parse()
                .wrap_err_with(|| format!("invalid number in duration {input:?}"))?;
            num_buf.clear();
            let mult: u64 = match ch {
                's' => 1,
                'm' => 60,
                'h' => 3_600,
                'd' => 86_400,
                'w' => 604_800,
                other => bail!("unsupported duration unit {other:?} in {input:?} (use s, m, h, d, w)"),
            };
            total_secs = total_secs
                .checked_add(n.checked_mul(mult).ok_or_else(|| eyre::eyre!("duration overflow"))?)
                .ok_or_else(|| eyre::eyre!("duration overflow"))?;
            saw_unit = true;
        }
    }
    if !num_buf.is_empty() || !saw_unit {
        bail!("invalid duration {input:?}; expected e.g. `24h`, `1d`, `30m`, `90s`, or `forever`");
    }
    Ok(if total_secs == 0 {
        None
    } else {
        Some(Duration::from_secs(total_secs))
    })
}

/// Returns current wall-clock Unix epoch timestamp in milliseconds.
pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

/// Computes lowercase hex SHA-256 of raw serialized transaction bytes.
pub fn raw_bytes_sha256_hex(raw_bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(raw_bytes))
}

/// Queries the live node (`getrawmempool` + `getrawtransaction(txid, 1)`) to verify whether the
/// **exact raw transaction bytes** identified by `(txid, expected_raw_sha256)` are present in the
/// mempool OR confirmed in an active chain block!
///
/// Crucially compares `raw_bytes_sha256` (not just `txid`), because ZIP 248 v7 `txid` omits
/// authorization (`unlock_script` / signatures / proofs) — so an invalid signature mutation shares
/// the same `txid` as its valid sibling!
///
/// Returns `(in_mempool_exact, active_block_hash_exact, active_block_height_exact)`.
pub async fn post_check_tx_presence(
    rpc: &RpcClient,
    txid: &str,
    expected_raw_sha256: &str,
) -> (bool, Option<String>, Option<u32>) {
    if txid == "undecodable" || txid.len() != 64 {
        return (false, None, None);
    }

    let txid_in_mempool = match rpc.call("getrawmempool", json!([])).await {
        Ok(Value::Array(arr)) => arr.iter().any(|v| v.as_str() == Some(txid)),
        _ => false,
    };

    match observe_exact_tx_state(rpc, txid, expected_raw_sha256, txid_in_mempool).await {
        ObservedTxState::InMempool => (true, None, None),
        ObservedTxState::InActiveChain {
            block_hash,
            block_height,
            ..
        } => (txid_in_mempool, Some(block_hash), block_height),
        ObservedTxState::Absent
        | ObservedTxState::InactiveBlock { .. }
        | ObservedTxState::DifferentRawBytes(_) => (false, None, None),
    }
}

/// Performs delayed wave-end re-verification of all `Reject`-expected traces from a wave!
///
/// If ANY transaction that we expected to fail (matching its exact raw bytes / authorization!)
/// later appears in the mempool or in a mined block, flips its verdict to
/// [`TraceVerdict::UnexpectedAccept`] and returns those newly detected anomalies!
pub async fn recheck_expected_rejections(
    rpc: &RpcClient,
    traces: &mut [TxTraceRecord],
) -> Vec<TxTraceRecord> {
    let mut newly_accepted = Vec::new();
    for trace in traces.iter_mut() {
        if trace.expectation != TxExpectation::Reject || trace.delayed_recheck_performed {
            continue;
        }
        let (in_mp, bh, h) =
            post_check_tx_presence(rpc, &trace.txid, &trace.raw_bytes_sha256).await;
        trace.delayed_recheck_performed = true;
        if in_mp || bh.is_some() {
            trace.post_check_in_mempool = trace.post_check_in_mempool || in_mp;
            trace.ever_in_mempool = trace.ever_in_mempool || in_mp;
            trace.observed_block_hash = bh.clone();
            trace.observed_block_height = h;
            trace.final_state = TxLifecycleState::UnexpectedAccept;
            trace.verdict = TraceVerdict::UnexpectedAccept;
            trace.lifecycle_events.push(LifecycleEvent {
                at_unix_ms: now_unix_ms(),
                elapsed_since_submit_ms: now_unix_ms().saturating_sub(trace.submitted_at_unix_ms),
                tip_height: h.unwrap_or(trace.tip_height_at_submit),
                state: TxLifecycleState::UnexpectedAccept,
                detail: "delayed wave-end recheck found exact raw bytes on node!".to_string(),
                block_hash: bh,
                block_height: h,
                confirmations: None,
            });
            newly_accepted.push(trace.clone());
        }
    }
    newly_accepted
}

/// Appends one [`TxTraceRecord`] line to `<state_dir>/fuzz-traces.jsonl` (mode `0600`).
pub fn append_trace_line(path: &Path, trace: &TxTraceRecord) -> Result<()> {
    append_json_line_0600(path, trace)
}

/// Appends one [`LifecycleTransitionRecord`] line to `<state_dir>/fuzz-lifecycle.jsonl` (mode `0600`).
pub fn append_lifecycle_line(path: &Path, record: &LifecycleTransitionRecord) -> Result<()> {
    append_json_line_0600(path, record)
}

/// Atomically writes `<state_dir>/campaign-status.json` (temp + fsync + rename, mode `0600`).
pub fn write_campaign_status_atomic(path: &Path, snapshot: &CampaignStatusSnapshot) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("json.tmp");
    let mut json = serde_json::to_string_pretty(snapshot)?;
    json.push('\n');
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(&tmp)
        .wrap_err_with(|| format!("creating temp campaign status {}", tmp.display()))?;
    file.write_all(json.as_bytes())?;
    file.sync_all()?;
    drop(file);
    fs::rename(&tmp, path)?;
    if let Some(parent) = path.parent() {
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

fn append_json_line_0600<T: Serialize>(path: &Path, item: &T) -> Result<()> {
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
        .wrap_err_with(|| format!("opening log {}", path.display()))?;
    let line = serde_json::to_string(item)?;
    writeln!(file, "{line}")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_duration_spec_supports_flexible_units() {
        assert_eq!(parse_duration_spec("24h").unwrap(), Some(Duration::from_secs(86_400)));
        assert_eq!(parse_duration_spec("1d").unwrap(), Some(Duration::from_secs(86_400)));
        assert_eq!(parse_duration_spec("1d12h30m").unwrap(), Some(Duration::from_secs(86_400 + 43_200 + 1_800)));
        assert_eq!(parse_duration_spec("90s").unwrap(), Some(Duration::from_secs(90)));
        assert_eq!(parse_duration_spec("3600").unwrap(), Some(Duration::from_secs(3600)));
        assert_eq!(parse_duration_spec("forever").unwrap(), None);
        assert_eq!(parse_duration_spec("0").unwrap(), None);
        assert!(parse_duration_spec("bogus").is_err());
    }

    #[test]
    fn latency_stats_and_expectation_summary_compute_correctly() {
        let stats = LatencyStats::from_samples(&[100, 10, 50, 200, 30]);
        assert_eq!(stats.count, 5);
        assert_eq!(stats.min_ms, 10);
        assert_eq!(stats.p50_ms, 50);
        assert_eq!(stats.max_ms, 200);
        assert!((stats.mean_ms - 78.0).abs() < 0.01);

        let pass_valid = TxTraceRecord {
            trace_id: "t1".to_string(),
            instance_id: "i1".to_string(),
            label: "case1".to_string(),
            category: "valid_case".to_string(),
            expectation: TxExpectation::AcceptAndConfirm,
            verdict: TraceVerdict::Pass,
            final_state: TxLifecycleState::Committed,
            txid: "aa".repeat(32),
            raw_bytes_sha256: "11".repeat(32),
            serialized_bytes: 8000,
            pools_touched: vec!["pq".to_string(), "legacy".to_string()],
            feature_tags: vec!["op_size_7812_sig".to_string()],
            coverage_id: None,
            expiry_height: 0,
            expected_reject_reason: None,
            sign_ms: Some(12),
            submitted_at_unix_ms: 1000,
            tip_height_at_submit: 100,
            submit_rpc_ms: 5,
            immediate_rpc_status: "accepted".to_string(),
            immediate_rpc_detail: "ok".to_string(),
            post_check_in_mempool: false,
            ever_in_mempool: true,
            delayed_recheck_performed: false,
            observed_block_hash: Some("bb".repeat(32)),
            observed_block_height: Some(101),
            confirmations: 1,
            evicted_at_height: None,
            reorged_from_block: None,
            reorg_count: 0,
            mempool_accept_ms: Some(6),
            confirm_ms: Some(250),
            confirm_blocks: Some(1),
            fee_zats: Some(21_200),
            lifecycle_events: Vec::new(),
            raw_hex: None,
        };
        let unexpected = TxTraceRecord {
            trace_id: "t2".to_string(),
            instance_id: "i1".to_string(),
            label: "sig_bitflip".to_string(),
            category: "adversarial_probe".to_string(),
            expectation: TxExpectation::Reject,
            verdict: TraceVerdict::UnexpectedAccept,
            final_state: TxLifecycleState::UnexpectedAccept,
            txid: "cc".repeat(32),
            raw_bytes_sha256: "22".repeat(32),
            serialized_bytes: 8000,
            pools_touched: vec!["pq".to_string()],
            feature_tags: Vec::new(),
            coverage_id: None,
            expiry_height: 0,
            expected_reject_reason: Some("bad sig".to_string()),
            sign_ms: None,
            submitted_at_unix_ms: 1001,
            tip_height_at_submit: 100,
            submit_rpc_ms: 7,
            immediate_rpc_status: "accepted".to_string(),
            immediate_rpc_detail: "accepted".to_string(),
            post_check_in_mempool: true,
            ever_in_mempool: true,
            delayed_recheck_performed: true,
            observed_block_hash: None,
            observed_block_height: None,
            confirmations: 0,
            evicted_at_height: None,
            reorged_from_block: None,
            reorg_count: 0,
            mempool_accept_ms: None,
            confirm_ms: None,
            confirm_blocks: None,
            fee_zats: None,
            lifecycle_events: Vec::new(),
            raw_hex: Some("deadbeef".to_string()),
        };

        let summary = FuzzExpectationSummary::from_traces(&[pass_valid, unexpected]);
        assert_eq!(summary.total_traced, 2);
        assert_eq!(summary.expected_accept_passed, 1);
        assert_eq!(summary.unexpected_accepts, 1);
        assert_eq!(summary.lifecycle.committed, 1);
        assert_eq!(summary.lifecycle.unexpected_accepts, 1);
        assert_eq!(summary.timing.valid_confirm_ms.p50_ms, 250);
        assert_eq!(summary.timing.valid_confirm_blocks.p50_blocks, 1);
    }
}
