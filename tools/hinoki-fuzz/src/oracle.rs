//! Following one submitted transaction until its fate is known.
//!
//! Each transaction carries an expectation: a valid one must be mined and stay
//! mined; a deliberately broken one must be refused and never appear. The
//! tracker turns what the wallet server reports into state changes and a
//! verdict. It never treats a failed lookup as "not there": only an answer from
//! the server moves a transaction.
use crate::net::Seen;
use serde::Serialize;
use sha2::{Digest, Sha256};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Expectation {
    AcceptAndConfirm,
    Reject,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// Built, not yet answered by the node.
    Built,
    /// The node took it, or did not answer; not yet seen anywhere.
    Submitted,
    MempoolAccepted,
    /// Mined on the best chain.
    Committed,
    /// Mined and buried under the configured number of blocks.
    DeeplyConfirmed,
    /// The node refused it.
    Rejected,
    /// Was in the mempool, then gone before its expiry height.
    Evicted,
    /// Never mined and past its expiry height.
    Expired,
    /// Was mined, and that block is no longer on the best chain.
    ReorgedOut,
    /// The chain holds different bytes under this transaction's ID.
    BytesTampered,
    /// A transaction that must be refused entered the mempool or a block.
    UnexpectedAccept,
    /// The devnet was reset before the outcome was known.
    ChainReset,
    /// The node never answered, and for this transaction only its answer counts.
    Unanswered,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Pending,
    /// The expectation held.
    Pass,
    /// The expectation failed: a finding.
    Fail,
    /// The outcome cannot be judged: the devnet was reset, or the transaction
    /// never reached the node.
    Void,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Event {
    pub from: State,
    pub to: State,
    /// Chain tip when the change was seen.
    pub tip: u32,
    /// Milliseconds since the transaction was built.
    pub at_ms: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct Tracked {
    pub trace_id: u64,
    /// The flow, or the name of the way the transaction was broken.
    pub label: String,
    pub expectation: Expectation,
    /// Display order.
    pub txid: String,
    pub raw_bytes_sha256: String,
    pub size: usize,
    /// Last block that may include it, when known.
    pub expiry_height: Option<u32>,
    pub state: State,
    pub mined_height: Option<u32>,
    /// The node's refusal, when it gave one.
    pub rejection: Option<(i32, String)>,
    pub events: Vec<Event>,
    /// Chain tip when the node answered the submission.
    submitted_tip: Option<u32>,
    /// Consecutive answers of "not there" while it was expected in the mempool.
    absences: u32,
    /// Whether the node is known to have received it: it said yes, or the
    /// transaction was seen in the mempool or a block.
    acknowledged: bool,
    /// Whether only the node's answer to the submission judges it. True for a
    /// broken transaction that cannot be looked up on its own: it shares its
    /// ID with a valid one, or has no readable ID at all.
    answer_only: bool,
}

/// Blocks a mined transaction must be buried under, and blocks a refused one
/// must stay absent, before the verdict is final.
#[derive(Clone, Copy, Debug)]
pub struct Depth(pub u32);

/// Answers of "not there" before a mempool transaction counts as evicted.
const ABSENCES_FOR_EVICTION: u32 = 2;

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

impl Tracked {
    pub fn new(
        trace_id: u64,
        label: &str,
        expectation: Expectation,
        txid: String,
        bytes: &[u8],
        expiry_height: Option<u32>,
    ) -> Self {
        Self {
            trace_id,
            label: label.to_owned(),
            expectation,
            txid,
            raw_bytes_sha256: sha256_hex(bytes),
            size: bytes.len(),
            expiry_height,
            state: State::Built,
            mined_height: None,
            rejection: None,
            events: vec![],
            submitted_tip: None,
            absences: 0,
            acknowledged: false,
            answer_only: false,
        }
    }

    /// Judge by the node's answer to the submission alone.
    pub fn answer_only(mut self) -> Self {
        self.answer_only = true;
        self
    }

    /// The node gave no answer, and nothing else can settle this transaction.
    pub fn unanswered(&mut self, tip: u32, at_ms: u64) {
        self.go(State::Unanswered, tip, at_ms);
    }

    fn go(&mut self, to: State, tip: u32, at_ms: u64) -> bool {
        if self.state == to {
            return false;
        }
        self.events.push(Event {
            from: self.state,
            to,
            tip,
            at_ms,
        });
        self.state = to;
        true
    }

    /// Record the node's answer to the submission. `None` means the call failed
    /// before the node answered, so the transaction may or may not have arrived.
    pub fn submitted(&mut self, answer: Option<Result<(), (i32, String)>>, tip: u32, at_ms: u64) {
        self.submitted_tip = Some(tip);
        match answer {
            Some(Err(rejection)) => {
                self.rejection = Some(rejection);
                self.go(State::Rejected, tip, at_ms);
            }
            Some(Ok(())) if self.expectation == Expectation::Reject => {
                self.acknowledged = true;
                self.go(State::UnexpectedAccept, tip, at_ms);
            }
            Some(Ok(())) => {
                self.acknowledged = true;
                self.go(State::Submitted, tip, at_ms);
            }
            None => {
                self.go(State::Submitted, tip, at_ms);
            }
        }
    }

    /// Whether the transaction should be sent again: the node never answered
    /// and it has not been seen anywhere, so it may never have arrived. Not
    /// once it has expired, when a refusal would say nothing.
    pub fn needs_resend(&self, tip: u32) -> bool {
        self.state == State::Submitted
            && !self.acknowledged
            && self.expiry_height.is_none_or(|expiry| tip < expiry)
    }

    /// Record the node's answer to a second sending. The node has now seen
    /// the transaction either way. For a valid one a refusal is kept for the
    /// record but decides nothing, since a node refuses what it already
    /// holds: the chain settles it.
    pub fn resent(&mut self, answer: Result<(), (i32, String)>, tip: u32, at_ms: u64) {
        if self.expectation == Expectation::Reject {
            return self.submitted(Some(answer), tip, at_ms);
        }
        self.acknowledged = true;
        if let Err(rejection) = answer {
            self.rejection = Some(rejection);
        }
    }

    /// Whether the node is known to have received the transaction.
    pub fn acknowledged(&self) -> bool {
        self.acknowledged
    }

    /// The node is known, from before a restart, to have received it.
    pub fn acknowledge(&mut self) {
        self.acknowledged = true;
    }

    /// Apply one answer from the wallet server. Returns whether the state changed.
    pub fn observe(&mut self, seen: &Seen, tip: u32, depth: Depth, at_ms: u64) -> bool {
        if self.is_final(tip, depth) {
            return false;
        }
        let differs = match seen {
            Seen::Mined(_, bytes) | Seen::Mempool(bytes) | Seen::Orphaned(bytes) => {
                sha256_hex(bytes) != self.raw_bytes_sha256
            }
            Seen::Absent => false,
        };
        if !matches!(seen, Seen::Absent) {
            self.acknowledged = true;
        }
        match seen {
            _ if differs => self.go(State::BytesTampered, tip, at_ms),
            // A block on a fork counts: some node took the transaction.
            Seen::Mined(..) | Seen::Mempool(_) | Seen::Orphaned(_)
                if self.expectation == Expectation::Reject =>
            {
                self.go(State::UnexpectedAccept, tip, at_ms)
            }
            Seen::Mined(height, _) => {
                self.absences = 0;
                self.mined_height = Some(*height);
                let buried = tip.saturating_sub(*height) + 1 >= depth.0;
                let mut changed = false;
                if self.state != State::Committed && self.state != State::DeeplyConfirmed {
                    changed = self.go(State::Committed, tip, at_ms);
                }
                if buried {
                    changed |= self.go(State::DeeplyConfirmed, tip, at_ms);
                }
                changed
            }
            Seen::Mempool(_) => {
                self.absences = 0;
                if self.state == State::Committed {
                    self.mined_height = None;
                    self.go(State::ReorgedOut, tip, at_ms)
                } else if self.state == State::ReorgedOut {
                    false
                } else {
                    self.go(State::MempoolAccepted, tip, at_ms)
                }
            }
            Seen::Orphaned(_) => {
                if self.state == State::Committed {
                    self.mined_height = None;
                    self.go(State::ReorgedOut, tip, at_ms)
                } else if self.expiry_height.is_some_and(|expiry| tip > expiry) {
                    // Only on a fork, and too late to be mined on the best chain.
                    self.go(State::Expired, tip, at_ms)
                } else {
                    false
                }
            }
            Seen::Absent => {
                if self.state == State::Rejected {
                    return false;
                }
                if self.state == State::Committed {
                    self.mined_height = None;
                    return self.go(State::ReorgedOut, tip, at_ms);
                }
                if self.expiry_height.is_some_and(|expiry| tip > expiry) {
                    return self.go(State::Expired, tip, at_ms);
                }
                self.absences += 1;
                if self.state == State::MempoolAccepted && self.absences >= ABSENCES_FOR_EVICTION {
                    return self.go(State::Evicted, tip, at_ms);
                }
                false
            }
        }
    }

    /// The devnet was reset: nothing more can be learned about this transaction.
    pub fn reset(&mut self, tip: u32, depth: Depth, at_ms: u64) {
        if !self.is_final(tip, depth) {
            self.go(State::ChainReset, tip, at_ms);
        }
    }

    /// Whether a refused transaction has stayed away long enough.
    fn quiet(&self, tip: u32, depth: Depth) -> bool {
        self.submitted_tip
            .is_some_and(|at| tip.saturating_sub(at) >= depth.0)
    }

    /// Whether it ended without ever being mined because its time ran out:
    /// it expired, or the node refused it as past its expiry. What it would
    /// have spent is still unspent.
    pub fn ran_out_of_time(&self) -> bool {
        self.mined_height.is_none()
            && match self.state {
                State::Expired => true,
                State::Rejected => self
                    .rejection
                    .as_ref()
                    .is_some_and(|(_, why)| why.contains("expiry")),
                _ => false,
            }
    }

    pub fn verdict(&self, tip: u32, depth: Depth) -> Verdict {
        use Expectation::{AcceptAndConfirm, Reject};
        match (self.expectation, self.state) {
            (_, State::ChainReset | State::Unanswered) => Verdict::Void,
            (_, State::BytesTampered | State::UnexpectedAccept) => Verdict::Fail,
            (AcceptAndConfirm, State::DeeplyConfirmed) => Verdict::Pass,
            // A node also refuses what it already holds, so a refusal fails a
            // valid transaction only once it has stayed away for a few blocks.
            (AcceptAndConfirm, State::Rejected) if self.quiet(tip, depth) => Verdict::Fail,
            (AcceptAndConfirm, State::Expired) if self.acknowledged => Verdict::Fail,
            // The node never answered and the transaction never appeared: it
            // most likely never arrived, which says nothing about the node.
            (AcceptAndConfirm, State::Expired) => Verdict::Void,
            (Reject, State::Rejected) if self.answer_only || self.quiet(tip, depth) => {
                Verdict::Pass
            }
            // A broken transaction the node never answered about, and that never
            // appeared before its expiry, may never have reached the node.
            (Reject, State::Expired) => Verdict::Void,
            _ => Verdict::Pending,
        }
    }

    /// Whether polling can stop.
    pub fn is_final(&self, tip: u32, depth: Depth) -> bool {
        self.verdict(tip, depth) != Verdict::Pending
    }

    /// Whether the transaction ever left the best chain or the mempool against
    /// expectation. Such a transaction may still pass; the detour is reported.
    pub fn detours(&self) -> Vec<State> {
        self.events
            .iter()
            .map(|event| event.to)
            .filter(|state| matches!(state, State::Evicted | State::ReorgedOut))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEPTH: Depth = Depth(3);

    fn valid(bytes: &[u8]) -> Tracked {
        Tracked::new(
            1,
            "flow",
            Expectation::AcceptAndConfirm,
            "id".into(),
            bytes,
            Some(120),
        )
    }

    fn broken(bytes: &[u8]) -> Tracked {
        Tracked::new(
            2,
            "damaged_proof",
            Expectation::Reject,
            "id".into(),
            bytes,
            Some(120),
        )
    }

    #[test]
    fn a_valid_transaction_passes_once_it_is_buried() {
        let mut tx = valid(b"tx");
        tx.submitted(Some(Ok(())), 100, 5);
        assert_eq!(tx.state, State::Submitted);
        assert!(tx.observe(&Seen::Mempool(b"tx".to_vec()), 100, DEPTH, 10));
        assert!(!tx.observe(&Seen::Mempool(b"tx".to_vec()), 100, DEPTH, 11));
        assert!(tx.observe(&Seen::Mined(101, b"tx".to_vec()), 101, DEPTH, 20));
        assert_eq!(
            (tx.state, tx.verdict(101, DEPTH)),
            (State::Committed, Verdict::Pending)
        );
        assert!(!tx.observe(&Seen::Mined(101, b"tx".to_vec()), 102, DEPTH, 30));
        assert!(tx.observe(&Seen::Mined(101, b"tx".to_vec()), 103, DEPTH, 40));
        assert_eq!(
            (tx.state, tx.verdict(103, DEPTH)),
            (State::DeeplyConfirmed, Verdict::Pass)
        );
        assert!(tx.detours().is_empty());
        // Nothing moves a finished transaction.
        assert!(!tx.observe(&Seen::Absent, 200, DEPTH, 50));
        let path: Vec<_> = tx.events.iter().map(|e| e.to).collect();
        assert_eq!(
            path,
            [
                State::Submitted,
                State::MempoolAccepted,
                State::Committed,
                State::DeeplyConfirmed
            ]
        );
    }

    #[test]
    fn a_valid_transaction_the_node_refuses_or_lets_expire_is_a_finding() {
        let mut tx = valid(b"tx");
        tx.submitted(Some(Err((-26, "bad proof".into()))), 100, 5);
        assert_eq!(
            (tx.state, tx.verdict(100, DEPTH)),
            (State::Rejected, Verdict::Pending)
        );
        assert!(!tx.observe(&Seen::Absent, 103, DEPTH, 6));
        assert_eq!(tx.verdict(103, DEPTH), Verdict::Fail);
        assert_eq!(tx.rejection, Some((-26, "bad proof".into())));

        // Refused because the node already held it: the chain shows it, and
        // it passes like any other.
        let mut tx = valid(b"tx");
        tx.submitted(Some(Err((-25, "already in state".into()))), 100, 5);
        assert!(tx.observe(&Seen::Mined(100, b"tx".to_vec()), 101, DEPTH, 6));
        tx.observe(&Seen::Mined(100, b"tx".to_vec()), 102, DEPTH, 7);
        assert_eq!(tx.verdict(102, DEPTH), Verdict::Pass);
        // Refused because the node took a broken copy under the same ID.
        let mut tx = valid(b"tx");
        tx.submitted(Some(Err((-25, "already in mempool".into()))), 100, 5);
        tx.observe(&Seen::Mempool(b"broken".to_vec()), 100, DEPTH, 6);
        assert_eq!(tx.verdict(100, DEPTH), Verdict::Fail);

        let mut tx = valid(b"tx");
        tx.submitted(Some(Ok(())), 100, 5);
        assert!(!tx.observe(&Seen::Absent, 120, DEPTH, 10));
        assert!(tx.observe(&Seen::Absent, 121, DEPTH, 20));
        assert_eq!(
            (tx.state, tx.verdict(121, DEPTH)),
            (State::Expired, Verdict::Fail)
        );
    }

    #[test]
    fn eviction_needs_two_answers_and_a_later_block_still_confirms() {
        let mut tx = valid(b"tx");
        tx.submitted(Some(Ok(())), 100, 5);
        tx.observe(&Seen::Mempool(b"tx".to_vec()), 100, DEPTH, 10);
        assert!(!tx.observe(&Seen::Absent, 101, DEPTH, 20));
        assert!(tx.observe(&Seen::Absent, 101, DEPTH, 30));
        assert_eq!(
            (tx.state, tx.verdict(101, DEPTH)),
            (State::Evicted, Verdict::Pending)
        );
        tx.observe(&Seen::Mined(102, b"tx".to_vec()), 104, DEPTH, 40);
        assert_eq!(tx.verdict(104, DEPTH), Verdict::Pass);
        assert_eq!(tx.detours(), [State::Evicted]);
    }

    #[test]
    fn a_mined_transaction_that_leaves_the_best_chain_is_reorged_out_until_mined_again() {
        for gone in [
            Seen::Absent,
            Seen::Orphaned(b"tx".to_vec()),
            Seen::Mempool(b"tx".to_vec()),
        ] {
            let mut tx = valid(b"tx");
            tx.submitted(Some(Ok(())), 100, 5);
            tx.observe(&Seen::Mined(101, b"tx".to_vec()), 101, DEPTH, 10);
            assert!(tx.observe(&gone, 102, DEPTH, 20));
            assert_eq!((tx.state, tx.mined_height), (State::ReorgedOut, None));
            tx.observe(&Seen::Mined(103, b"tx".to_vec()), 105, DEPTH, 30);
            assert_eq!(
                (tx.verdict(105, DEPTH), tx.mined_height),
                (Verdict::Pass, Some(103))
            );
            assert_eq!(tx.detours(), [State::ReorgedOut]);
        }
    }

    #[test]
    fn different_bytes_under_the_same_id_are_a_finding_wherever_they_appear() {
        for seen in [
            Seen::Mempool(b"other".to_vec()),
            Seen::Mined(101, b"other".to_vec()),
            Seen::Orphaned(b"other".to_vec()),
        ] {
            let mut tx = valid(b"tx");
            tx.submitted(Some(Ok(())), 100, 5);
            tx.observe(&seen, 101, DEPTH, 10);
            assert_eq!(
                (tx.state, tx.verdict(101, DEPTH)),
                (State::BytesTampered, Verdict::Fail)
            );
        }
    }

    #[test]
    fn a_transaction_ran_out_of_time_when_it_expired_or_was_refused_as_expired() {
        let mut late = valid(b"tx");
        let past = "must not be mined at a block Height(121) greater than its expiry Height(120)";
        late.submitted(Some(Err((-25, past.into()))), 119, 5);
        assert_eq!(late.state, State::Rejected);
        assert!(late.ran_out_of_time());

        // Refused for what it is, not for when it came.
        let mut wrong = valid(b"tx");
        wrong.submitted(Some(Err((-25, "invalid proof".into()))), 100, 5);
        assert!(!wrong.ran_out_of_time());

        let mut unmined = valid(b"tx");
        unmined.submitted(Some(Ok(())), 100, 5);
        unmined.observe(&Seen::Absent, 121, DEPTH, 10);
        assert_eq!(unmined.state, State::Expired);
        assert!(unmined.ran_out_of_time());

        let mut mined = valid(b"tx");
        mined.submitted(Some(Ok(())), 100, 5);
        mined.observe(&Seen::Mined(101, b"tx".to_vec()), 104, DEPTH, 10);
        assert!(!mined.ran_out_of_time());
    }

    #[test]
    fn a_broken_transaction_passes_only_after_it_is_refused_and_stays_away() {
        let mut tx = broken(b"bad");
        tx.submitted(Some(Err((-25, "invalid".into()))), 100, 5);
        assert_eq!(tx.verdict(102, DEPTH), Verdict::Pending);
        assert!(!tx.observe(&Seen::Absent, 102, DEPTH, 10));
        assert_eq!(tx.verdict(103, DEPTH), Verdict::Pass);
    }

    #[test]
    fn a_broken_transaction_that_is_taken_or_mined_is_a_finding() {
        let mut tx = broken(b"bad");
        tx.submitted(Some(Ok(())), 100, 5);
        assert_eq!(
            (tx.state, tx.verdict(100, DEPTH)),
            (State::UnexpectedAccept, Verdict::Fail)
        );

        // Refused at the door, but it shows up in a block anyway.
        let mut tx = broken(b"bad");
        tx.submitted(Some(Err((-25, "invalid".into()))), 100, 5);
        assert!(tx.observe(&Seen::Mined(101, b"bad".to_vec()), 101, DEPTH, 10));
        assert_eq!(tx.verdict(101, DEPTH), Verdict::Fail);

        // Or in a block on a fork.
        let mut tx = broken(b"bad");
        tx.submitted(Some(Err((-25, "invalid".into()))), 100, 5);
        assert!(tx.observe(&Seen::Orphaned(b"bad".to_vec()), 101, DEPTH, 10));
        assert_eq!(
            (tx.state, tx.verdict(101, DEPTH)),
            (State::UnexpectedAccept, Verdict::Fail)
        );
    }

    #[test]
    fn a_broken_transaction_judged_by_the_answer_alone_needs_no_waiting() {
        let answer_only = || broken(b"bad").answer_only();
        let mut tx = answer_only();
        tx.submitted(Some(Err((-25, "invalid".into()))), 100, 5);
        assert_eq!(tx.verdict(100, DEPTH), Verdict::Pass);

        let mut tx = answer_only();
        tx.submitted(Some(Ok(())), 100, 5);
        assert_eq!(tx.verdict(100, DEPTH), Verdict::Fail);

        let mut tx = answer_only();
        tx.unanswered(100, 5);
        assert_eq!(
            (tx.state, tx.verdict(100, DEPTH)),
            (State::Unanswered, Verdict::Void)
        );
    }

    #[test]
    fn an_unanswered_submission_is_settled_by_what_the_chain_shows() {
        let mut tx = valid(b"tx");
        tx.submitted(None, 100, 5);
        assert_eq!(tx.state, State::Submitted);
        tx.observe(&Seen::Mined(101, b"tx".to_vec()), 103, DEPTH, 10);
        assert_eq!(tx.verdict(103, DEPTH), Verdict::Pass);

        // Never answered and never seen: it is sent again until it expires,
        // and expiring then says nothing about the node.
        let mut tx = valid(b"tx");
        tx.submitted(None, 100, 5);
        assert!(tx.needs_resend(119) && !tx.needs_resend(120));
        tx.observe(&Seen::Absent, 121, DEPTH, 10);
        assert_eq!(
            (tx.state, tx.verdict(121, DEPTH)),
            (State::Expired, Verdict::Void)
        );

        // A later answer, or a sighting, ends the resending.
        let mut tx = valid(b"tx");
        tx.submitted(None, 100, 5);
        tx.resent(Ok(()), 101, 6);
        assert!(!tx.needs_resend(101));
        assert_eq!(tx.events.len(), 1);

        // A node refuses what it already holds, so a refusal of the second
        // sending decides nothing: the transaction is mined and passes.
        let mut tx = valid(b"tx");
        tx.submitted(None, 100, 5);
        tx.resent(Err((-27, "already in mempool".into())), 101, 6);
        assert_eq!(tx.state, State::Submitted);
        assert!(!tx.needs_resend(101));
        tx.observe(&Seen::Mined(102, b"tx".to_vec()), 104, DEPTH, 10);
        assert_eq!(tx.verdict(104, DEPTH), Verdict::Pass);
        // If it never appears, the refusal is in the record of the failure.
        let mut tx = valid(b"tx");
        tx.submitted(None, 100, 5);
        tx.resent(Err((-26, "bad proof".into())), 101, 6);
        tx.observe(&Seen::Absent, 121, DEPTH, 10);
        assert_eq!(tx.verdict(121, DEPTH), Verdict::Fail);
        assert_eq!(tx.rejection, Some((-26, "bad proof".into())));

        // Seen only on a fork until it can no longer be mined: it expired.
        let mut tx = valid(b"tx");
        tx.submitted(Some(Ok(())), 100, 5);
        assert!(!tx.observe(&Seen::Orphaned(b"tx".to_vec()), 110, DEPTH, 6));
        assert!(tx.observe(&Seen::Orphaned(b"tx".to_vec()), 121, DEPTH, 7));
        assert_eq!(
            (tx.state, tx.verdict(121, DEPTH)),
            (State::Expired, Verdict::Fail)
        );

        // A broken transaction that is sent again is judged by that answer.
        let mut tx = broken(b"bad");
        tx.submitted(None, 100, 5);
        tx.resent(Err((-25, "invalid".into())), 101, 6);
        assert_eq!(tx.state, State::Rejected);
        let mut tx = valid(b"tx");
        tx.submitted(None, 100, 5);
        tx.observe(&Seen::Mempool(b"tx".to_vec()), 100, DEPTH, 6);
        tx.observe(&Seen::Absent, 121, DEPTH, 10);
        assert_eq!(tx.verdict(121, DEPTH), Verdict::Fail);

        let mut tx = broken(b"bad");
        tx.submitted(None, 100, 5);
        assert_eq!(tx.verdict(110, DEPTH), Verdict::Pending);
        tx.observe(&Seen::Absent, 121, DEPTH, 10);
        assert_eq!(
            (tx.state, tx.verdict(121, DEPTH)),
            (State::Expired, Verdict::Void)
        );
    }

    #[test]
    fn a_reset_voids_unfinished_transactions_and_leaves_finished_ones() {
        let mut tx = valid(b"tx");
        tx.submitted(Some(Ok(())), 100, 5);
        tx.reset(100, DEPTH, 10);
        assert_eq!(
            (tx.state, tx.verdict(100, DEPTH)),
            (State::ChainReset, Verdict::Void)
        );

        let mut done = valid(b"tx");
        done.submitted(Some(Ok(())), 100, 5);
        done.observe(&Seen::Mined(101, b"tx".to_vec()), 103, DEPTH, 10);
        done.reset(103, DEPTH, 20);
        assert_eq!(done.state, State::DeeplyConfirmed);
    }
}
