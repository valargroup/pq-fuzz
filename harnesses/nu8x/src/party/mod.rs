//! The three parties of a tier 2 comparison (`fuzz-plan.md` A.4): stock Zakura, the Common
//! rev it pins, and zcashd-compat through `libzcashd_nu8diff.so`.
//!
//! Each party answers the questions of [`Party`] that it can answer. A comparison reports a
//! divergence with every party's answer, and never decides which side is wrong (B.7).
//! A party that cannot answer yet skips: zcashd-compat names the work package that fills the
//! check, such as `codec-1` or `pools-1`, and a skip is never a divergence.

pub mod common;
#[cfg(feature = "zcashd")]
pub mod ffi;
#[cfg(test)]
mod tests;
pub mod zakura;
pub mod zcashd;

use std::fmt::{self, Debug};

use zakura_chain::{
    block::Height,
    parameters::{Network, NetworkUpgrade},
};

pub use crate::gen::Context;
use crate::zakura::{Coin, DEFAULT_NU8_HEIGHT, MEDIAN_TIME_PAST};

/// What one party answered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer<T> {
    /// The party accepted, with what it computed.
    Accept(T),
    /// The party rejected, with its reason.
    Reject(String),
    /// The party passed the input, but it runs only a subset of the checks (named here), so
    /// its pass is not a full verdict. Its rejections still count.
    Passed(&'static str),
    /// The party cannot answer: the reason names the work package that fills the check, or
    /// says why the party has no such check.
    Skip(String),
}

impl<T> Answer<T> {
    /// The value of an accept.
    pub fn value(&self) -> Option<&T> {
        match self {
            Answer::Accept(value) => Some(value),
            _ => None,
        }
    }

    /// Whether the party accepted or passed.
    pub fn is_pass(&self) -> bool {
        matches!(self, Answer::Accept(_) | Answer::Passed(_))
    }

    /// The same answer with `f` applied to an accepted value.
    pub fn map<U>(self, f: impl FnOnce(T) -> U) -> Answer<U> {
        match self {
            Answer::Accept(value) => Answer::Accept(f(value)),
            Answer::Reject(reason) => Answer::Reject(reason),
            Answer::Passed(subset) => Answer::Passed(subset),
            Answer::Skip(reason) => Answer::Skip(reason),
        }
    }

    /// The answer as a word with its detail, for reports.
    pub fn describe(&self) -> String
    where
        T: Debug,
    {
        match self {
            Answer::Accept(value) => format!("accept {value:?}"),
            Answer::Reject(reason) => format!("reject ({reason})"),
            Answer::Passed(subset) => format!("pass, {subset} only"),
            Answer::Skip(reason) => format!("skip ({reason})"),
        }
    }
}

/// The chain a check runs on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Net {
    /// Regtest with every upgrade through NU7 at height 1 and NU8 at `nu8`, as
    /// `-nuparams` sets a zcashd-compat Regtest node (`crate::zakura::regtest`).
    Regtest {
        /// The NU8 activation height.
        nu8: u32,
    },
    /// Public Testnet with its default heights (NU8 at 4,726,000).
    Testnet,
}

/// Where and when a check runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Env {
    /// The chain.
    pub net: Net,
    /// The height of the block that holds the transaction, or the mempool's next height.
    pub height: u32,
    /// The median time past at that height. A block's own time is 600 seconds later.
    pub mtp: u32,
}

impl Env {
    /// The default Regtest chain at `height`.
    pub fn regtest(height: u32) -> Self {
        Self {
            net: Net::Regtest {
                nu8: DEFAULT_NU8_HEIGHT,
            },
            height,
            mtp: MEDIAN_TIME_PAST,
        }
    }

    /// The default Regtest chain at the first NU8 block.
    pub fn nu8() -> Self {
        Self::regtest(DEFAULT_NU8_HEIGHT + 1)
    }

    /// Public Testnet at its first NU8 block.
    pub fn testnet_nu8() -> Self {
        let nu8 = Self::testnet_nu8_height();
        Self {
            net: Net::Testnet,
            height: nu8 + 1,
            mtp: MEDIAN_TIME_PAST,
        }
    }

    /// Public Testnet's NU8 activation height, as Zakura defines it.
    pub fn testnet_nu8_height() -> u32 {
        NetworkUpgrade::Nu8
            .activation_height(&Network::new_default_testnet())
            .expect("Testnet has an NU8 height")
            .0
    }

    /// The NU8 activation height of the chain.
    pub fn nu8_height(&self) -> u32 {
        match self.net {
            Net::Regtest { nu8 } => nu8,
            Net::Testnet => Self::testnet_nu8_height(),
        }
    }

    /// The same chain at another height.
    pub fn at(self, height: u32) -> Self {
        Self { height, ..self }
    }

    /// Zakura's network for the chain.
    pub fn network(&self) -> Network {
        match self.net {
            Net::Regtest { nu8 } => crate::zakura::regtest(nu8),
            Net::Testnet => Network::new_default_testnet(),
        }
    }

    /// The height as Zakura's type.
    pub fn zakura_height(&self) -> Height {
        Height(self.height)
    }

    /// The time of the block that holds the transaction.
    pub fn block_time(&self) -> u32 {
        self.mtp + 600
    }

    /// The time a lock-time check sees in `context`: the block's time in a block, the
    /// median time past in the mempool.
    pub fn lock_time_cutoff(&self, context: Context) -> u32 {
        match context {
            Context::Block => self.block_time(),
            Context::Mempool => self.mtp,
        }
    }
}

/// A parsed transaction's identity, the `I` oracle's fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Parsed {
    /// The version, without the overwintered bit.
    pub version: u32,
    /// The txid, in wire byte order.
    pub txid: [u8; 32],
    /// The ZIP 244 auth digest, or 32 bytes of `0xFF` before v5 (ZIP 239's placeholder).
    pub auth_digest: [u8; 32],
    /// The re-encoding.
    pub bytes: Vec<u8>,
}

/// The auth digest that ZIP 239 gives a transaction before v5.
pub const NO_AUTH_DIGEST: [u8; 32] = [0xff; 32];

/// The signature operations of a transaction that spends known coins.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sigops {
    /// The legacy count of the input and output scripts (`GetLegacySigOpCount`).
    pub legacy: u32,
    /// The P2SH count over the spent coins (`GetP2SHSigOpCount`), without PQ checks.
    pub p2sh: u32,
    /// The PQ checks over the spent PQ coins.
    pub pq: u32,
}

/// The relay policy numbers of a transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    /// `None` when the transaction is standard, else the reason (`IsStandardTx`).
    pub nonstandard: Option<String>,
    /// The outputs below the dust threshold, legacy and PQ.
    pub dust_outputs: u32,
    /// The ZIP 317 conventional actions: the logical actions, at least the two grace
    /// actions. Zakura exposes only this number.
    pub conventional_actions: u32,
    /// The ZIP 317 conventional fee.
    pub conventional_fee: i64,
    /// The ZIP 317 unpaid actions at the given fee.
    pub unpaid_actions: u32,
}

/// One step of a coin-set sequence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CoinOp {
    /// Apply a transaction in a block at `height`.
    Apply {
        /// The transaction bytes.
        tx: Vec<u8>,
        /// The block height.
        height: u32,
    },
    /// Undo the last applied transaction.
    Undo,
}

/// A spendable coin, as both coin sets report it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct SetCoin {
    /// The txid in wire byte order.
    pub txid: [u8; 32],
    /// `n + j` for a PQ coin (D-10 A).
    pub index: u32,
    /// Whether it is a PQ coin.
    pub pq: bool,
    /// Whether a coinbase transaction created it.
    pub coinbase: bool,
    /// The height that created it.
    pub height: u32,
    /// The value.
    pub value: i64,
    /// The legacy script, or the PQ coin's 34-byte lookup key.
    pub script: Vec<u8>,
}

/// The questions a party can answer. A party answers [`Answer::Skip`] to a question it has
/// no check for.
pub trait Party {
    /// The party's name in reports.
    fn name(&self) -> &'static str;

    /// Decodes `tx`; trailing bytes are a rejection.
    fn parse(&self, _tx: &[u8]) -> Answer<Parsed> {
        Answer::Skip(format!("{} has no parse check", self.name()))
    }

    /// The transaction's own rules, without its inputs: zcashd-compat's
    /// `CheckTransactionWithoutProofVerification` and `ContextualCheckTransaction`.
    fn check_tx(&self, _env: &Env, _tx: &[u8], _context: Context) -> Answer<()> {
        Answer::Skip(format!("{} has no transaction rule check", self.name()))
    }

    /// The full verdict on `tx` spending exactly `coins`, with the fee it pays.
    fn verify(&self, _env: &Env, _tx: &[u8], _coins: &[Coin], _context: Context) -> Answer<i64> {
        Answer::Skip(format!("{} has no input check", self.name()))
    }

    /// The signature operations of `tx` spending `coins`.
    fn sigops(&self, _tx: &[u8], _coins: &[Coin]) -> Answer<Sigops> {
        Answer::Skip(format!("{} counts no signature operations", self.name()))
    }

    /// The spendable coin set after each of `ops`, starting from `start`.
    fn coins(&self, _start: &[Coin], _ops: &[CoinOp]) -> Answer<Vec<Vec<SetCoin>>> {
        Answer::Skip(format!("{} has no coin set", self.name()))
    }

    /// The coinbase rules of a block at `env.height` that pays `fees`, on a chain with NSM
    /// balance `nsm` and lockbox balance `lockbox`.
    fn coinbase(&self, _env: &Env, _tx: &[u8], _fees: i64, _nsm: i64, _lockbox: i64) -> Answer<()> {
        Answer::Skip(format!("{} has no coinbase check", self.name()))
    }

    /// The relay policy numbers at `fee`.
    fn policy(&self, _env: &Env, _tx: &[u8], _fee: i64) -> Answer<Policy> {
        Answer::Skip(format!("{} has no policy check", self.name()))
    }
}

/// The three parties, in report order.
pub fn parties() -> [&'static dyn Party; 3] {
    [&zakura::ZAKURA, &common::COMMON, &zcashd::ZCASHD]
}

/// What a comparison found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    /// Comparisons where every answering party agreed.
    pub agreed: usize,
    /// Answers that could not be compared, with their reasons.
    pub skips: Vec<String>,
    /// Divergences, each with every party's answer.
    pub divergences: Vec<String>,
}

impl Outcome {
    /// Compares accept and reject across `answers` (oracle V). A [`Answer::Passed`] party
    /// counts only when it rejects; a skip never counts.
    pub fn verdicts<T: Debug>(&mut self, what: &str, answers: &[(&str, Answer<T>)]) {
        let accepted = answers
            .iter()
            .any(|(_, answer)| matches!(answer, Answer::Accept(_)));
        let rejected = answers
            .iter()
            .any(|(_, answer)| matches!(answer, Answer::Reject(_)));
        for (party, answer) in answers {
            if let Answer::Skip(reason) = answer {
                self.skips.push(format!("{what}: {party}: {reason}"));
            }
        }
        if accepted && rejected {
            self.divergences.push(format!("{what}: {}", list(answers)));
        } else {
            self.agreed += 1;
        }
    }

    /// Compares one value that several parties computed (oracles I, D and F). `None` means
    /// the party did not compute it.
    pub fn values<T: Debug + PartialEq>(&mut self, what: &str, values: &[(&str, Option<T>)]) {
        let present: Vec<&(&str, Option<T>)> = values.iter().filter(|(_, v)| v.is_some()).collect();
        if present.len() < 2 {
            return;
        }
        if present.windows(2).all(|pair| pair[0].1 == pair[1].1) {
            self.agreed += 1;
        } else {
            let shown: Vec<String> = present
                .iter()
                .map(|(party, value)| format!("{party} = {:?}", value.as_ref().expect("present")))
                .collect();
            self.divergences
                .push(format!("{what}: {}", shown.join("; ")));
        }
    }

    /// Records a property that must hold, such as "never aborts" (oracle A) or Zakura's
    /// verdict on a row (oracle Z).
    pub fn require(&mut self, what: &str, holds: bool, detail: impl fmt::Display) {
        if holds {
            self.agreed += 1;
        } else {
            self.divergences.push(format!("{what}: {detail}"));
        }
    }

    /// Records a skip.
    pub fn skip(&mut self, what: &str, reason: impl fmt::Display) {
        self.skips.push(format!("{what}: {reason}"));
    }

    /// Adds another outcome's findings.
    pub fn extend(&mut self, other: Outcome) {
        self.agreed += other.agreed;
        self.skips.extend(other.skips);
        self.divergences.extend(other.divergences);
    }
}

fn list<T: Debug>(answers: &[(&str, Answer<T>)]) -> String {
    answers
        .iter()
        .map(|(party, answer)| format!("{party} {}", answer.describe()))
        .collect::<Vec<_>>()
        .join("; ")
}

/// A v7 transaction stock Zakura builds, to probe whether zcashd-compat decodes v7.
pub fn probe_v7() -> Vec<u8> {
    use zakura_chain::serialization::ZcashSerialize;
    let mut ctx = crate::gen::Ctx::new(
        DEFAULT_NU8_HEIGHT,
        1,
        crate::gen::CoinSource::Synthetic { next: 0 },
    );
    let (step, _, _) =
        crate::gen::fund(&mut ctx, "probe", Vec::new(), Vec::new()).expect("a funding step builds");
    step.tx
        .zcash_serialize_to_vec()
        .expect("writing to a vector succeeds")
}

/// Whether `tx` starts with a v7 header: version 7 with the overwintered bit.
pub fn is_v7(tx: &[u8]) -> bool {
    tx.len() >= 4 && u32::from_le_bytes([tx[0], tx[1], tx[2], tx[3]]) == 0x8000_0007
}
