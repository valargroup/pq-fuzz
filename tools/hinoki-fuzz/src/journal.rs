//! The files a run leaves behind, one JSON object per line.
//!
//! `fuzz-traces.jsonl` has one record per finished transaction,
//! `fuzz-lifecycle.jsonl` one per state change, and `fuzz-findings.jsonl` one
//! per result that broke an expectation, with the raw bytes needed to replay it.
//! Field names follow bonsai-fuzz so the same analysis reads both.
use crate::oracle::{Expectation, State, Tracked, Verdict};
use anyhow::{Context, Result};
use serde::Serialize;
use std::{
    fs::OpenOptions,
    io::Write,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

pub const TRACES: &str = "fuzz-traces.jsonl";
pub const LIFECYCLE: &str = "fuzz-lifecycle.jsonl";
pub const FINDINGS: &str = "fuzz-findings.jsonl";

#[derive(Clone, Debug, Default, Serialize)]
pub struct Latencies {
    /// Proposal, recovery tree refresh, proving and signing.
    pub sign_and_prove_ms: u64,
    pub submit_rpc_ms: Option<u64>,
    /// From build to first sight in the mempool or a block.
    pub mempool_accept_ms: Option<u64>,
    /// From build to first sight in a block.
    pub confirm_ms: Option<u64>,
    /// Blocks between submission and the block that mined it.
    pub confirm_blocks: Option<u32>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Trace {
    pub trace_id: u64,
    pub label: String,
    /// `valid` or `probe`.
    pub category: &'static str,
    pub wallet: String,
    pub expectation: Expectation,
    pub verdict: Verdict,
    pub final_state: State,
    pub txid: String,
    pub raw_bytes_sha256: String,
    pub size: usize,
    pub pools_touched: Vec<&'static str>,
    pub feature_tags: Vec<String>,
    pub fee: Option<u64>,
    pub mined_height: Option<u32>,
    /// The node's refusal code and message.
    pub rejection: Option<(i32, String)>,
    /// Why a transaction that was mined still failed, such as a missing note.
    pub effect_error: Option<String>,
    pub latencies: Latencies,
    pub lifecycle_events: Vec<crate::oracle::Event>,
    /// Kept for findings and probes only; valid transactions keep the hash.
    pub raw_hex: Option<String>,
}

impl Trace {
    /// Whether this result belongs in the findings file: a failed expectation,
    /// or a transaction that passed only after being evicted or reorged out.
    pub fn is_finding(&self) -> bool {
        self.verdict == Verdict::Fail
            || self.effect_error.is_some()
            || self
                .lifecycle_events
                .iter()
                .any(|event| matches!(event.to, State::Evicted | State::ReorgedOut))
    }
}

/// Milliseconds since the Unix epoch.
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_millis() as u64)
}

pub struct Journal {
    dir: PathBuf,
    last_id: u64,
}

impl Journal {
    pub fn open(dir: &Path) -> Self {
        Self {
            dir: dir.to_owned(),
            last_id: 0,
        }
    }

    /// A new trace ID: the current time in microseconds, never repeated.
    pub fn next_id(&mut self) -> u64 {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_micros() as u64);
        self.last_id = now.max(self.last_id + 1);
        self.last_id
    }

    fn append(&self, file: &str, record: &impl Serialize) -> Result<()> {
        let path = self.dir.join(file);
        let mut line = serde_json::to_vec(record)?;
        line.push(b'\n');
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .and_then(|mut out| out.write_all(&line))
            .with_context(|| format!("Cannot write {}", path.display()))
    }

    /// Record the state changes `tracked` made since `from`.
    pub fn lifecycle(&self, tracked: &Tracked, from: usize) -> Result<()> {
        for event in &tracked.events[from..] {
            self.append(
                LIFECYCLE,
                &serde_json::json!({
                    "at": now_ms(),
                    "trace_id": tracked.trace_id,
                    "label": tracked.label,
                    "txid": tracked.txid,
                    "from_state": event.from,
                    "to_state": event.to,
                    "tip": event.tip,
                    "at_ms": event.at_ms,
                }),
            )?;
        }
        Ok(())
    }

    /// Record a finished transaction, and a finding when it broke an expectation.
    pub fn finish(&self, trace: &Trace, bytes: &[u8]) -> Result<()> {
        let mut record = trace.clone();
        let keep_bytes = record.is_finding() || record.category == "probe";
        record.raw_hex = keep_bytes.then(|| hex::encode(bytes));
        self.append(TRACES, &record)?;
        if record.is_finding() {
            self.append(FINDINGS, &record)?;
        }
        Ok(())
    }

    /// Record a problem that has no transaction, such as a failed build.
    pub fn note(&self, kind: &str, wallet: &str, label: &str, error: &str) -> Result<()> {
        self.append(
            FINDINGS,
            &serde_json::json!({"at": now_ms(), "kind": kind, "wallet": wallet, "label": label, "error": error}),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{net::Seen, oracle::Depth};

    fn trace(tracked: &Tracked, tip: u32) -> Trace {
        Trace {
            trace_id: tracked.trace_id,
            label: tracked.label.clone(),
            category: "valid",
            wallet: "w".into(),
            expectation: tracked.expectation,
            verdict: tracked.verdict(tip, Depth(1)),
            final_state: tracked.state,
            txid: tracked.txid.clone(),
            raw_bytes_sha256: tracked.raw_bytes_sha256.clone(),
            size: tracked.size,
            pools_touched: vec!["ironwood"],
            feature_tags: vec![],
            fee: Some(1),
            mined_height: tracked.mined_height,
            rejection: tracked.rejection.clone(),
            effect_error: None,
            latencies: Latencies::default(),
            lifecycle_events: tracked.events.clone(),
            raw_hex: None,
        }
    }

    fn lines(dir: &Path, file: &str) -> Vec<serde_json::Value> {
        std::fs::read_to_string(dir.join(file))
            .unwrap_or_default()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    #[test]
    fn a_passing_transaction_is_traced_without_bytes_and_a_failing_one_becomes_a_finding_with_them()
    {
        let dir = tempfile::tempdir().unwrap();
        let mut journal = Journal::open(dir.path());
        let first = journal.next_id();
        assert!(journal.next_id() > first);

        let mut ok = Tracked::new(
            first,
            "flow",
            Expectation::AcceptAndConfirm,
            "a".into(),
            b"tx",
            None,
        );
        ok.submitted(Some(Ok(())), 10, 1);
        ok.observe(&Seen::Mined(11, b"tx".to_vec()), 11, Depth(1), 2);
        journal.lifecycle(&ok, 0).unwrap();
        journal.finish(&trace(&ok, 11), b"tx").unwrap();

        let mut bad = Tracked::new(
            2,
            "flow",
            Expectation::AcceptAndConfirm,
            "b".into(),
            b"tx",
            None,
        );
        bad.submitted(Some(Err((-26, "no".into()))), 10, 1);
        // Refused, and still nowhere a block later.
        journal.finish(&trace(&bad, 11), b"tx").unwrap();
        journal.note("build_failed", "w", "flow", "boom").unwrap();

        let traces = lines(dir.path(), TRACES);
        assert_eq!(traces.len(), 2);
        assert_eq!(traces[0]["verdict"], "pass");
        assert!(traces[0]["raw_hex"].is_null());
        assert_eq!(traces[1]["raw_hex"], hex::encode(b"tx"));
        assert_eq!(traces[1]["rejection"][0], -26);

        let transitions = lines(dir.path(), LIFECYCLE);
        assert_eq!(transitions.len(), 3);
        assert_eq!(transitions[2]["to_state"], "deeply_confirmed");

        let findings = lines(dir.path(), FINDINGS);
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0]["txid"], "b");
        assert_eq!(findings[1]["kind"], "build_failed");
    }

    #[test]
    fn a_transaction_that_passed_after_an_eviction_is_still_reported() {
        let mut tx = Tracked::new(
            1,
            "flow",
            Expectation::AcceptAndConfirm,
            "a".into(),
            b"tx",
            None,
        );
        tx.submitted(Some(Ok(())), 10, 1);
        tx.observe(&Seen::Mempool(b"tx".to_vec()), 10, Depth(1), 2);
        tx.observe(&Seen::Absent, 10, Depth(1), 3);
        tx.observe(&Seen::Absent, 10, Depth(1), 4);
        tx.observe(&Seen::Mined(11, b"tx".to_vec()), 11, Depth(1), 5);
        let trace = trace(&tx, 11);
        assert_eq!(trace.verdict, Verdict::Pass);
        assert!(trace.is_finding());
    }
}
