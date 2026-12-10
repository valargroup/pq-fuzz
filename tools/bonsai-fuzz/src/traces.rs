//! Explicit transaction expectations, full lifecycle traces, post-probe mempool/chain
//! verification checks, and acceptance/confirmation timing statistics for `bonsai-fuzz`.
//!
//! Every transaction submitted during fuzzing — both valid transactions (`AcceptAndConfirm`)
//! and adversarial mutated transactions (`Reject`) — produces a structured [`TxTraceRecord`]
//! persisted to `<state>/fuzz-traces.jsonl`.
//!
//! For `Reject` expectations, we perform BOTH:
//! 1. An immediate post-probe check (`getrawmempool` + `getrawtransaction`) right after
//!    `sendrawtransaction` returns, AND
//! 2. A delayed wave-end re-check after blocks have been mined, ensuring no transaction we
//!    expected to fail snuck into the mempool or onto the active chain asynchronously!

use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

use eyre::{Result, WrapErr};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::rpc::RpcClient;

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
    /// it in the mempool or mined in a block!
    UnexpectedAccept,
    /// Expected `AcceptAndConfirm`, yet the node rejected it or it failed to confirm.
    UnexpectedReject,
    /// RPC transport, HTTP, timeout, or node crash error occurred during submission/probing.
    NodeErrorOrCrash,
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
    /// Category (`valid_fanout`, `valid_case`, `rollover_sweep`, `ironwood_shield`, `ironwood_mixed`, `adversarial_probe`).
    pub category: String,
    /// Explicit pre-submission expectation.
    pub expectation: TxExpectation,
    /// Final verdict after immediate RPC outcome + post-check verification.
    pub verdict: TraceVerdict,
    /// Decoded transaction ID in display order (or `"undecodable"` for corrupt wire bytes).
    pub txid: String,
    /// SHA-256 hex digest of the exact raw serialized transaction bytes (distinguishes v7
    /// authorization mutations that share the same non-malleable `txid` as a valid sibling!).
    pub raw_bytes_sha256: String,
    /// Serialized transaction byte length.
    pub serialized_bytes: usize,
    /// Value pools touched by this transaction (subset of `["legacy", "pq", "ironwood"]`).
    pub pools_touched: Vec<String>,
    /// Derived structural coverage ID when decodable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coverage_id: Option<String>,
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
    /// Whether a delayed wave-end re-check was performed after subsequent blocks were mined.
    pub delayed_recheck_performed: bool,
    /// Block hash where this txid was observed on chain (if any).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observed_block_hash: Option<String>,
    /// Block height where this txid was observed on chain (if any).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observed_block_height: Option<u32>,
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
    /// Raw transaction hex reproducer (ALWAYS populated on non-Pass verdicts!).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_hex: Option<String>,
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
    /// Valid transactions expected to confirm that were unexpectedly rejected.
    pub expected_accept_failed: usize,
    /// Invalid adversarial probes expected to fail that were cleanly rejected AND stayed absent on post-check.
    pub expected_reject_passed: usize,
    /// CRITICAL: Invalid adversarial probes expected to fail that were accepted OR found in mempool/chain on post-check!
    pub unexpected_accepts: usize,
    /// RPC transport / HTTP / timeout errors or suspected node crashes.
    pub node_errors_or_crashes: usize,
    /// Timing and acceptance latency distributions.
    pub timing: FuzzTimingSummary,
}

impl FuzzExpectationSummary {
    /// Computes aggregate expectation verdicts and latency statistics from `traces`.
    pub fn from_traces(traces: &[TxTraceRecord]) -> Self {
        let mut expected_accept_passed = 0usize;
        let mut expected_accept_failed = 0usize;
        let mut expected_reject_passed = 0usize;
        let mut unexpected_accepts = 0usize;
        let mut node_errors_or_crashes = 0usize;

        let mut sign_ms = Vec::new();
        let mut valid_submit_ms = Vec::new();
        let mut valid_mempool_ms = Vec::new();
        let mut valid_confirm_ms = Vec::new();
        let mut valid_confirm_blocks = Vec::new();
        let mut probe_reject_ms = Vec::new();

        for t in traces {
            match (t.expectation, t.verdict) {
                (TxExpectation::AcceptAndConfirm, TraceVerdict::Pass) => {
                    expected_accept_passed += 1;
                    if let Some(s) = t.sign_ms {
                        sign_ms.push(s);
                    }
                    valid_submit_ms.push(t.submit_rpc_ms);
                    if let Some(m) = t.mempool_accept_ms {
                        valid_mempool_ms.push(m);
                    }
                    if let Some(c) = t.confirm_ms {
                        valid_confirm_ms.push(c);
                    }
                    if let Some(b) = t.confirm_blocks {
                        valid_confirm_blocks.push(b);
                    }
                }
                (TxExpectation::AcceptAndConfirm, TraceVerdict::UnexpectedReject) => {
                    expected_accept_failed += 1;
                }
                (TxExpectation::Reject, TraceVerdict::Pass | TraceVerdict::UnexpectedReject) => {
                    expected_reject_passed += 1;
                    probe_reject_ms.push(t.submit_rpc_ms);
                }
                (_, TraceVerdict::UnexpectedAccept) => {
                    unexpected_accepts += 1;
                }
                (_, TraceVerdict::NodeErrorOrCrash) => {
                    node_errors_or_crashes += 1;
                }
            }
        }

        Self {
            total_traced: traces.len(),
            expected_accept_passed,
            expected_accept_failed,
            expected_reject_passed,
            unexpected_accepts,
            node_errors_or_crashes,
            timing: FuzzTimingSummary {
                sign_and_prove_ms: LatencyStats::from_samples(&sign_ms),
                valid_submit_rpc_ms: LatencyStats::from_samples(&valid_submit_ms),
                valid_mempool_accept_ms: LatencyStats::from_samples(&valid_mempool_ms),
                valid_confirm_ms: LatencyStats::from_samples(&valid_confirm_ms),
                valid_confirm_blocks: BlockLatencyStats::from_samples(&valid_confirm_blocks),
                probe_reject_rpc_ms: LatencyStats::from_samples(&probe_reject_ms),
            },
        }
    }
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

    if let Ok(verbose) = rpc.call("getrawtransaction", json!([txid, 1])).await {
        // Fetch raw bytes from verbose["hex"] or fallback getrawtransaction(txid, 0) to compare
        // exact authorization bytes!
        let observed_hex = if let Some(h) = verbose.get("hex").and_then(Value::as_str) {
            Some(h.to_string())
        } else {
            rpc.call("getrawtransaction", json!([txid, 0]))
                .await
                .ok()
                .and_then(|v| v.as_str().map(ToString::to_string))
        };

        let exact_bytes_match = observed_hex
            .as_deref()
            .and_then(|h| hex::decode(h).ok())
            .is_some_and(|raw| raw_bytes_sha256_hex(&raw) == expected_raw_sha256);

        if !exact_bytes_match {
            // A different sibling tx with the same v7 txid (e.g. the valid spend) exists on the
            // node — NOT this mutated authorization payload!
            return (false, None, None);
        }

        let active_chain = verbose
            .get("in_active_chain")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let bh = verbose
            .get("blockhash")
            .and_then(Value::as_str)
            .map(ToString::to_string);
        let height = verbose
            .get("height")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok());
        if active_chain && bh.is_some() {
            return (txid_in_mempool, bh, height);
        }
        return (true, None, None);
    }

    // If only listed in mempool without verbose decode, verify via raw hex.
    if txid_in_mempool {
        if let Ok(raw_val) = rpc.call("getrawtransaction", json!([txid, 0])).await {
            if let Some(h) = raw_val.as_str() {
                if let Ok(raw) = hex::decode(h) {
                    if raw_bytes_sha256_hex(&raw) == expected_raw_sha256 {
                        return (true, None, None);
                    }
                }
            }
        }
    }

    (false, None, None)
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
            trace.observed_block_hash = bh;
            trace.observed_block_height = h;
            trace.verdict = TraceVerdict::UnexpectedAccept;
            newly_accepted.push(trace.clone());
        }
    }
    newly_accepted
}

/// Appends one [`TxTraceRecord`] line to `<state_dir>/fuzz-traces.jsonl`.
pub fn append_trace_line(path: &Path, trace: &TxTraceRecord) -> Result<()> {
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
        .wrap_err_with(|| format!("opening trace log {}", path.display()))?;
    let line = serde_json::to_string(trace)?;
    writeln!(file, "{line}")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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
            txid: "aa".repeat(32),
            raw_bytes_sha256: "11".repeat(32),
            serialized_bytes: 8000,
            pools_touched: vec!["pq".to_string(), "legacy".to_string()],
            coverage_id: None,
            expected_reject_reason: None,
            sign_ms: Some(12),
            submitted_at_unix_ms: 1000,
            tip_height_at_submit: 100,
            submit_rpc_ms: 5,
            immediate_rpc_status: "accepted".to_string(),
            immediate_rpc_detail: "ok".to_string(),
            post_check_in_mempool: false,
            delayed_recheck_performed: false,
            observed_block_hash: Some("bb".repeat(32)),
            observed_block_height: Some(101),
            mempool_accept_ms: Some(6),
            confirm_ms: Some(250),
            confirm_blocks: Some(1),
            fee_zats: Some(21_200),
            raw_hex: None,
        };
        let unexpected = TxTraceRecord {
            trace_id: "t2".to_string(),
            instance_id: "i1".to_string(),
            label: "sig_bitflip".to_string(),
            category: "adversarial_probe".to_string(),
            expectation: TxExpectation::Reject,
            verdict: TraceVerdict::UnexpectedAccept,
            txid: "cc".repeat(32),
            raw_bytes_sha256: "22".repeat(32),
            serialized_bytes: 8000,
            pools_touched: vec!["pq".to_string()],
            coverage_id: None,
            expected_reject_reason: Some("bad sig".to_string()),
            sign_ms: None,
            submitted_at_unix_ms: 1001,
            tip_height_at_submit: 100,
            submit_rpc_ms: 7,
            immediate_rpc_status: "accepted".to_string(),
            immediate_rpc_detail: "accepted".to_string(),
            post_check_in_mempool: true,
            delayed_recheck_performed: true,
            observed_block_hash: None,
            observed_block_height: None,
            mempool_accept_ms: None,
            confirm_ms: None,
            confirm_blocks: None,
            fee_zats: None,
            raw_hex: Some("deadbeef".to_string()),
        };

        let summary = FuzzExpectationSummary::from_traces(&[pass_valid, unexpected]);
        assert_eq!(summary.total_traced, 2);
        assert_eq!(summary.expected_accept_passed, 1);
        assert_eq!(summary.unexpected_accepts, 1);
        assert_eq!(summary.timing.valid_confirm_ms.p50_ms, 250);
        assert_eq!(summary.timing.valid_confirm_blocks.p50_blocks, 1);
    }
}
