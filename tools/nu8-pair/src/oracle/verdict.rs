//! Verdict oracle `V`: both nodes accept or both reject. The error class may differ (F1),
//! so only accept and reject are compared; the messages go into the diff as evidence.

use serde_json::{json, Value};

use super::Report;
use crate::rpc::RpcError;

/// A node's answer to `sendrawtransaction`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The node took the transaction into its mempool, now or earlier.
    Accept,
    /// The node refused it, with its message.
    Reject(String),
}

impl Verdict {
    /// Whether the node accepted.
    pub fn accepted(&self) -> bool {
        matches!(self, Self::Accept)
    }

    /// `"accept"` or `"reject"`, as records write it.
    pub fn word(&self) -> &'static str {
        if self.accepted() {
            "accept"
        } else {
            "reject"
        }
    }

    fn evidence(&self) -> Value {
        match self {
            Self::Accept => json!("accept"),
            Self::Reject(message) => json!(format!("reject: {message}")),
        }
    }
}

/// Classifies a `sendrawtransaction` reply. The other node may already have relayed the
/// transaction here; a node that holds it in its mempool has accepted it.
pub fn classify(reply: &Result<Value, RpcError>) -> Verdict {
    match reply {
        Ok(_) => Verdict::Accept,
        Err(error) => {
            let message = error.message.to_ascii_lowercase();
            // zakurad also answers "already queued for download" when the other node's
            // relay reached it first.
            let held = message.contains("already")
                && (message.contains("mempool") || message.contains("queued"));
            if held || message.contains("txn-already-known") {
                Verdict::Accept
            } else {
                Verdict::Reject(error.message.clone())
            }
        }
    }
}

/// Compares the two verdicts on the transaction labelled `field`.
pub fn compare(field: &str, zakura: &Verdict, zcashd: &Verdict) -> Report {
    let mut report = Report::default();
    if zakura.accepted() != zcashd.accepted() {
        report.compare("V", field, &zakura.evidence(), &zcashd.evidence());
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    fn err(code: i64, message: &str) -> Result<Value, RpcError> {
        Err(RpcError {
            code,
            message: message.into(),
        })
    }

    #[test]
    fn replies_classify_as_recorded() {
        assert_eq!(classify(&Ok(json!("ab12"))), Verdict::Accept);
        // zakurad, after zcashd-compat relayed the same transaction.
        assert_eq!(
            classify(&err(-25, "transaction is already in the mempool")),
            Verdict::Accept
        );
        // zakurad, while it downloads the same transaction from zcashd-compat's relay
        // (`zakura-mempool` `MempoolError::AlreadyQueued`).
        assert_eq!(
            classify(&err(
                -25,
                "transaction dropped because it is already queued for download"
            )),
            Verdict::Accept
        );
        // zcashd-compat's policy refusal.
        assert_eq!(
            classify(&err(-26, "66: min relay fee not met")),
            Verdict::Reject("66: min relay fee not met".into())
        );
    }

    #[test]
    fn only_accept_versus_reject_is_a_finding() {
        let accept = Verdict::Accept;
        let parse = Verdict::Reject("TX decode failed".into());
        let rule = Verdict::Reject("16: bad-txns-pq-script".into());
        assert!(compare("tx", &parse, &rule).agrees());
        assert!(compare("tx", &accept, &accept).agrees());
        let report = compare("single-valid/spend", &accept, &parse);
        assert_eq!(report.diffs.len(), 1);
        assert_eq!(report.diffs[0].field, "single-valid/spend");
        assert_eq!(report.diffs[0].zcashd, json!("reject: TX decode failed"));
    }
}
