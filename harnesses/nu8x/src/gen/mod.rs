//! Builders for the NU8 cases that no repository generates (`fuzz-plan.md` A.7, `gen:*`).
//!
//! Each builder makes a list of [`Step`]s: transactions, the coins each spends, the context
//! to check it in (block or mempool), and the verdict `cases.md` gives, after D-8 option 1
//! (Zakura's verdict is the expected verdict). [`run`] asks stock Zakura for its verdict on
//! each step, and [`records`] writes the steps as `nu8x-repro-v1` records.
//!
//! Every builder starts from `OP_TRUE` P2SH coins, the coins pqnet's coinbase pays. With
//! `--coins` they are funded coins on a pair; with `--synthetic-coins` they are invented,
//! for tier 2 seeds. A builder that needs another kind of coin pays it in an earlier step.

pub mod script;
pub mod shielded;
pub mod tx;

mod blocks;
pub mod coinbase;
mod fees;
mod legacy_kinds;
mod mixed;
mod nsm;
mod old_versions;
mod package;
mod sigops;

use std::collections::VecDeque;

use sha2::{Digest, Sha256};
use zakura_chain::{
    block::Height,
    parameters::Network,
    serialization::ZcashSerialize,
    transaction::{self, Transaction},
    transparent::{CreatedOutput, OutPoint},
};

use crate::{
    record::{BlockSet, Expect, Pins, Record, RecordCoin, SCHEMA},
    zakura::{self, Coin, Mempool, Verdict},
};

/// A builder error.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct Error(pub String);

impl Error {
    /// An error with this message.
    pub fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

/// A builder result.
pub type Result<T> = std::result::Result<T, Error>;

/// The stock Zakura `main` commit the builders link (#2975).
pub const ZAKURA_PIN: &str = "b613f680f920c3d5eea331705962a2d79ad4859a";
/// The Common commit that Zakura pins.
pub const COMMON_PIN: &str = "38ce631413d609bbd5878c7c848d622db301ddf2";

/// The value of each synthetic coin: 10 ZEC.
pub const SYNTHETIC_COIN_VALUE: i64 = 1_000_000_000;

/// Where builders get their `OP_TRUE` coins.
#[derive(Clone, Debug)]
pub enum CoinSource {
    /// Invented coins, numbered from `next`.
    Synthetic {
        /// The number of the next coin.
        next: u64,
    },
    /// Funded coins, used in order.
    Funded(VecDeque<FundedCoin>),
}

/// A funded `OP_TRUE` P2SH coin from `--coins`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FundedCoin {
    /// The coin's outpoint.
    pub outpoint: OutPoint,
    /// Its value in zatoshis.
    pub value: i64,
    /// The height of the block that created it.
    pub height: Height,
    /// Whether a coinbase transaction created it.
    pub coinbase: bool,
}

impl CoinSource {
    /// The next `OP_TRUE` P2SH coin.
    pub fn take(&mut self) -> Result<Coin> {
        let (outpoint, value, height, coinbase) = match self {
            CoinSource::Synthetic { next } => {
                let mut hash: [u8; 32] = Sha256::digest(
                    [b"nu8x synthetic coin ".as_slice(), &next.to_le_bytes()].concat(),
                )
                .into();
                // Keep the coin away from the null outpoint's all-zero hash.
                hash[31] |= 1;
                *next += 1;
                (
                    OutPoint {
                        hash: transaction::Hash(hash),
                        index: 0,
                    },
                    SYNTHETIC_COIN_VALUE,
                    Height(1),
                    false,
                )
            }
            CoinSource::Funded(coins) => {
                let coin = coins
                    .pop_front()
                    .ok_or_else(|| Error::new("the case needs more --coins than were given"))?;
                (coin.outpoint, coin.value, coin.height, coin.coinbase)
            }
        };
        let mut coin = zakura::legacy_coin(
            outpoint,
            value,
            script::op_true_p2sh().as_raw_bytes(),
            height,
        );
        coin.coinbase = coinbase;
        Ok(coin)
    }

    /// Whether the coins are invented.
    pub fn is_synthetic(&self) -> bool {
        matches!(self, CoinSource::Synthetic { .. })
    }
}

/// Parses `TXID:INDEX:VALUE[:HEIGHT:KIND]`, where `KIND` is `coinbase` or `tx`.
/// pqnet-smoke's `--coins` takes `TXID:INDEX:VALUE`. Records need the coin's height and
/// whether a coinbase created it, because Zakura checks coinbase maturity and a replay
/// rebuilds the coin; without them the coin is a non-coinbase coin at height 1, and the
/// second value is `false`.
pub fn parse_coin(text: &str) -> Result<(FundedCoin, bool)> {
    let parts: Vec<&str> = text.split(':').collect();
    let (txid, index, value, height, kind) = match parts[..] {
        [txid, index, value] => (txid, index, value, "1", "tx"),
        [txid, index, value, height, kind] => (txid, index, value, height, kind),
        _ => {
            return Err(Error::new(format!(
                "{text:?} is not TXID:INDEX:VALUE[:HEIGHT:KIND] (KIND is coinbase or tx)"
            )))
        }
    };
    let hash: transaction::Hash = txid
        .parse()
        .map_err(|e| Error::new(format!("bad txid {txid:?}: {e}")))?;
    let index = index
        .parse()
        .map_err(|e| Error::new(format!("bad index {index:?}: {e}")))?;
    let value = value
        .parse()
        .map_err(|e| Error::new(format!("bad value {value:?}: {e}")))?;
    let height = Height(
        height
            .parse()
            .map_err(|e| Error::new(format!("bad height {height:?}: {e}")))?,
    );
    let coinbase = match kind {
        "coinbase" => true,
        "tx" => false,
        _ => {
            return Err(Error::new(format!(
                "bad kind {kind:?}: give coinbase or tx"
            )))
        }
    };
    Ok((
        FundedCoin {
            outpoint: OutPoint { hash, index },
            value,
            height,
            coinbase,
        },
        parts.len() == 5,
    ))
}

/// What every builder gets.
pub struct Ctx {
    /// The chain the transactions are for.
    pub network: Network,
    /// The NU8 activation height.
    pub nu8_height: u32,
    /// The seed of every key the builder makes.
    pub seed: u64,
    /// The `OP_TRUE` coins.
    pub coins: CoinSource,
}

impl Ctx {
    /// A context for Regtest with NU8 at `nu8_height`.
    pub fn new(nu8_height: u32, seed: u64, coins: CoinSource) -> Self {
        Self {
            network: zakura::regtest(nu8_height),
            nu8_height,
            seed,
            coins,
        }
    }

    /// The height of the block that holds the steps: the first block after NU8 activates.
    pub fn height(&self) -> Height {
        Height(self.nu8_height + 1)
    }

    /// The PQ key `n` of this run.
    pub fn pq_key(&self, n: u64) -> script::PqKey {
        script::PqKey::from_seed(self.seed.wrapping_mul(1_000).wrapping_add(n))
    }

    /// The legacy key `n` of this run.
    pub fn legacy_key(&self, n: u8) -> script::LegacyKey {
        script::LegacyKey::from_seed((self.seed as u8).wrapping_mul(16).wrapping_add(n))
    }
}

/// A funding step: spends one `OP_TRUE` coin to `legacy` and `pq` outputs, with change to
/// `OP_TRUE`. Returns the step and the coins it creates for the caller, legacy then PQ.
pub fn fund(
    ctx: &mut Ctx,
    label: &str,
    legacy: Vec<zakura_chain::transparent::Output>,
    pq: Vec<zakura_chain::transparent::PqOutput>,
) -> Result<(Step, Vec<Coin>, Vec<Coin>)> {
    let coin = ctx.coins.take()?;
    let mut spend = tx::Spend::v7(script::op_true_p2sh());
    spend.inputs.push((coin.clone(), tx::LegacySigner::OpTrue));
    spend.outputs = legacy.clone();
    spend.pq_outputs = pq.clone();
    let funding = spend.build()?;
    let step = Step::accept(label, funding, vec![coin]);
    let created = step.created(ctx.height());
    // The change output follows the requested legacy outputs.
    let legacy_coins = created[..legacy.len()].to_vec();
    let pq_coins = created[legacy.len() + 1..].to_vec();
    Ok((step, legacy_coins, pq_coins))
}

/// Refuses a plan that spends invented notes when the coins are funded: a pair holds no
/// such notes.
pub fn needs_synthetic(ctx: &Ctx, what: &str) -> Result<()> {
    if ctx.coins.is_synthetic() {
        Ok(())
    } else {
        Err(Error::new(format!(
            "{what} spends invented shielded notes, which a pair does not hold; use \
             --synthetic-coins"
        )))
    }
}

/// Where Zakura checks a step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Context {
    /// As a transaction of a block at the context's height.
    Block,
    /// As a transaction a peer relays, into one mempool that the plan's mempool steps share.
    Mempool,
}

impl Context {
    /// The record word: `block` or `mempool`.
    pub fn word(self) -> &'static str {
        match self {
            Context::Block => "block",
            Context::Mempool => "mempool",
        }
    }
}

/// The verdict a step expects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Expected {
    /// Accept.
    Accept,
    /// Reject.
    Reject,
}

impl Expected {
    /// `"accept"` or `"reject"`.
    pub fn word(self) -> &'static str {
        match self {
            Expected::Accept => "accept",
            Expected::Reject => "reject",
        }
    }
}

/// A block a step belongs to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetInfo {
    /// The set's ID.
    pub id: String,
    /// The block's expected verdict.
    pub expect: Expected,
    /// Why.
    pub note: String,
}

/// One transaction of a plan.
#[derive(Clone, Debug)]
pub struct Step {
    /// A short label, unique in the plan.
    pub label: String,
    /// The transaction.
    pub tx: Transaction,
    /// The coins it spends, legacy inputs first, then PQ inputs.
    pub coins: Vec<Coin>,
    /// Where Zakura checks it.
    pub context: Context,
    /// The verdict `cases.md` gives, after D-8.
    pub expect: Expected,
    /// The block it belongs to, for block-level cases.
    pub set: Option<SetInfo>,
}

impl Step {
    /// A block-context step that should be accepted.
    pub fn accept(label: impl Into<String>, tx: Transaction, coins: Vec<Coin>) -> Self {
        Self {
            label: label.into(),
            tx,
            coins,
            context: Context::Block,
            expect: Expected::Accept,
            set: None,
        }
    }

    /// A block-context step that should be rejected.
    pub fn reject(label: impl Into<String>, tx: Transaction, coins: Vec<Coin>) -> Self {
        Self {
            expect: Expected::Reject,
            ..Self::accept(label, tx, coins)
        }
    }

    /// The same step in mempool context.
    pub fn in_mempool(mut self) -> Self {
        self.context = Context::Mempool;
        self
    }

    /// The coins this step's transaction creates, unmined if it is a mempool step.
    pub fn created(&self, height: Height) -> Vec<Coin> {
        zakura::created_coins(&self.tx, height, self.context == Context::Mempool)
    }
}

/// A builder.
pub struct Case {
    /// The builder's name, as `--case` takes it.
    pub name: String,
    /// The `cases.md` case it serves.
    pub case: &'static str,
    /// What it builds.
    pub about: String,
    /// Builds the plan.
    pub build: Build,
}

/// A builder function: it builds a plan of steps from a context.
pub type Build = Box<dyn Fn(&mut Ctx) -> Result<Vec<Step>> + Send + Sync>;

/// Makes a [`Case`].
pub fn case(
    name: impl Into<String>,
    case: &'static str,
    about: impl Into<String>,
    build: impl Fn(&mut Ctx) -> Result<Vec<Step>> + Send + Sync + 'static,
) -> Case {
    Case {
        name: name.into(),
        case,
        about: about.into(),
        build: Box::new(build),
    }
}

/// Every builder.
pub fn cases() -> Vec<Case> {
    let mut all = Vec::new();
    all.extend(mixed::cases());
    all.extend(legacy_kinds::cases());
    all.extend(old_versions::cases());
    all.extend(nsm::cases());
    all.extend(fees::cases());
    all.extend(package::cases());
    all.extend(sigops::cases());
    all.extend(blocks::cases());
    all
}

/// The builder named `name`.
pub fn find(name: &str) -> Result<Case> {
    cases()
        .into_iter()
        .find(|case| case.name == name)
        .ok_or_else(|| Error::new(format!("unknown case {name}; run with --list")))
}

/// A step with stock Zakura's verdict.
#[derive(Clone, Debug)]
pub struct Outcome {
    /// The step.
    pub step: Step,
    /// What Zakura answered.
    pub zakura: Verdict,
}

/// A block set with stock Zakura's block-level verdict.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetOutcome {
    /// The set's ID.
    pub id: String,
    /// The sum of the transactions' signature operations, as Zakura's block verifier sums
    /// them.
    pub sigops: u32,
    /// The block's bytes: the header, the transaction count and the transactions.
    pub block_bytes: u64,
    /// Zakura's verdict on the coinbase's claim of the subsidy and fees, `None` when it holds.
    pub coinbase_error: Option<String>,
    /// Zakura's block-level verdict: every transaction accepted, a coinbase first that
    /// claims exactly the subsidy and the miner's share of the fees, the sigop sum at most
    /// [`zakura::MAX_BLOCK_SIGOPS`], and the block at most [`zakura::MAX_BLOCK_BYTES`].
    pub accepted: bool,
}

/// Asks stock Zakura about each step, in order. Mempool steps share one mempool.
pub fn run(ctx: &Ctx, steps: &[Step]) -> Vec<Outcome> {
    let chain: Vec<Coin> = steps
        .iter()
        .flat_map(|step| step.coins.iter().filter(|coin| !coin.unmined).cloned())
        .collect();
    let mut mempool = Mempool::new(&ctx.network, ctx.height(), &chain);
    steps
        .iter()
        .map(|step| Outcome {
            zakura: match step.context {
                Context::Block => {
                    zakura::verify_in_block(&ctx.network, &step.tx, &step.coins, ctx.height())
                }
                Context::Mempool => mempool.submit(&step.tx),
            },
            step: step.clone(),
        })
        .collect()
}

/// The block-level verdicts of the sets in `outcomes`.
pub fn sets(ctx: &Ctx, outcomes: &[Outcome]) -> Vec<SetOutcome> {
    let mut ids: Vec<String> = Vec::new();
    for outcome in outcomes {
        if let Some(set) = &outcome.step.set {
            if !ids.contains(&set.id) {
                ids.push(set.id.clone());
            }
        }
    }
    ids.into_iter()
        .map(|id| {
            let members: Vec<&Outcome> = outcomes
                .iter()
                .filter(|o| o.step.set.as_ref().is_some_and(|set| set.id == id))
                .collect();
            let sigops = members
                .iter()
                .map(|o| match o.zakura {
                    Verdict::Accept { sigops, .. } => sigops,
                    Verdict::Reject(_) => 0,
                })
                .sum();
            let block_bytes = block_overhead(members.len())
                + members
                    .iter()
                    .map(|o| o.step.tx.zcash_serialized_size() as u64)
                    .sum::<u64>();
            let fees = members
                .iter()
                .map(|o| match o.zakura {
                    Verdict::Accept { fee, .. } => fee.unwrap_or(0),
                    Verdict::Reject(_) => 0,
                })
                .sum();
            let coinbase_error = match members.first() {
                Some(first) if first.step.tx.is_coinbase() => {
                    zakura::coinbase_error(&ctx.network, ctx.height(), &first.step.tx, fees)
                }
                _ => Some("the set does not start with a coinbase transaction".to_string()),
            };
            let accepted = members.iter().all(|o| o.zakura.accepted())
                && coinbase_error.is_none()
                && sigops <= zakura::MAX_BLOCK_SIGOPS
                && block_bytes <= zakura::MAX_BLOCK_BYTES;
            SetOutcome {
                id,
                sigops,
                block_bytes,
                coinbase_error,
                accepted,
            }
        })
        .collect()
}

/// The bytes a block adds around its transactions: the 1,487-byte header with its Equihash
/// solution, and the CompactSize transaction count.
pub fn block_overhead(tx_count: usize) -> u64 {
    1_487 + compact_size_len(tx_count as u64)
}

/// The length of a CompactSize encoding of `n`.
pub fn compact_size_len(n: u64) -> u64 {
    match n {
        0..=0xfc => 1,
        0xfd..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    }
}

/// The records for `outcomes`. Each expects stock Zakura's verdict from both nodes
/// (D-8 option 1).
pub fn records(ctx: &Ctx, case: &Case, outcomes: &[Outcome]) -> Vec<Record> {
    let sets = sets(ctx, outcomes);
    outcomes
        .iter()
        .map(|outcome| {
            let step = &outcome.step;
            let set = step.set.as_ref().map(|info| {
                let members: Vec<&Outcome> = outcomes
                    .iter()
                    .filter(|o| o.step.set.as_ref().is_some_and(|s| s.id == info.id))
                    .collect();
                let index = members
                    .iter()
                    .position(|o| o.step.label == step.label)
                    .expect("the step is in its set");
                let summary = sets.iter().find(|s| s.id == info.id).expect("summarized");
                BlockSet {
                    id: format!("{}-{}", case.name, info.id),
                    index: index as u32,
                    count: members.len() as u32,
                    expect: if summary.accepted { "accept" } else { "reject" }.to_string(),
                    note: format!(
                        "{}; Zakura: sigops {} (limit {}), block bytes {} (limit {}), coinbase {}, block {}",
                        info.note,
                        summary.sigops,
                        zakura::MAX_BLOCK_SIGOPS,
                        summary.block_bytes,
                        zakura::MAX_BLOCK_BYTES,
                        summary.coinbase_error.as_deref().unwrap_or("claims the subsidy and fees"),
                        if summary.accepted { "accepted" } else { "rejected" }
                    ),
                }
            });
            Record {
                schema: SCHEMA.to_string(),
                id: format!("nu8x-gen-{}-{}", case.name, step.label),
                kind: "tx".to_string(),
                network: "regtest".to_string(),
                upgrades: zakura::upgrade_names(ctx.nu8_height)
                    .into_iter()
                    .map(|(name, height)| (name.to_string(), height))
                    .collect(),
                height: ctx.height().0,
                mtp: zakura::MEDIAN_TIME_PAST,
                bytes: hex::encode(
                    step.tx
                        .zcash_serialize_to_vec()
                        .expect("writing to a vector succeeds"),
                ),
                coins: step.coins.iter().map(record_coin).collect(),
                context: step.context.word().to_string(),
                expect: Expect {
                    zakura: outcome.zakura.word().to_string(),
                    zcashd: outcome.zakura.word().to_string(),
                },
                case: case.case.to_string(),
                source: format!("nu8x-gen {}/{}", case.name, step.label),
                pins: Pins {
                    zakura: ZAKURA_PIN.to_string(),
                    common: COMMON_PIN.to_string(),
                    zcashd: None,
                },
                set,
                ops: Vec::new(),
            }
        })
        .collect()
}

/// A coin as a record carries it.
pub fn record_coin(coin: &Coin) -> RecordCoin {
    let (kind, entry) = match &coin.output {
        CreatedOutput::Legacy(output) => ("legacy", hex::encode(output.lock_script.as_raw_bytes())),
        CreatedOutput::Pq(output) => ("pq", hex::encode(output.lock.lookup_key())),
    };
    RecordCoin {
        outpoint: format!("{}:{}", coin.outpoint.hash, coin.outpoint.index),
        kind: kind.to_string(),
        value: i64::from(coin.value()),
        entry,
        height: coin.height.0,
        coinbase: coin.coinbase,
        unmined: coin.unmined,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TXID: &str = "11aa000000000000000000000000000000000000000000000000000000000000";

    /// A funded coin keeps the height and kind `--coins` gives, which Zakura's coinbase
    /// maturity check and the records need.
    #[test]
    fn funded_coins_keep_their_height_and_kind() {
        let (coin, described) = parse_coin(&format!("{TXID}:2:5000:250:coinbase")).unwrap();
        assert!(described);
        let mut source = CoinSource::Funded(VecDeque::from([coin]));
        let coin = source.take().unwrap();
        assert_eq!(
            (coin.height, coin.coinbase, i64::from(coin.value())),
            (Height(250), true, 5_000)
        );

        let (coin, described) = parse_coin(&format!("{TXID}:0:7")).unwrap();
        assert!(!described);
        assert_eq!((coin.height, coin.coinbase), (Height(1), false));
        assert!(parse_coin(&format!("{TXID}:0:7:9")).is_err());
        assert!(parse_coin(&format!("{TXID}:0:7:9:block")).is_err());
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;

    /// The context [`check`] builds in, without its coins.
    pub fn test_ctx() -> Ctx {
        Ctx::new(
            zakura::DEFAULT_NU8_HEIGHT,
            1,
            CoinSource::Synthetic { next: 0 },
        )
    }

    /// Builds `name` against synthetic coins and checks that stock Zakura gives each step
    /// the verdict the case expects. Returns the outcomes for further checks.
    pub fn check(name: &str) -> Vec<Outcome> {
        let case = find(name).expect("the case exists");
        let mut ctx = Ctx::new(
            zakura::DEFAULT_NU8_HEIGHT,
            1,
            CoinSource::Synthetic { next: 0 },
        );
        let steps = (case.build)(&mut ctx).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(!steps.is_empty(), "{name} builds nothing");
        let outcomes = run(&ctx, &steps);
        for outcome in &outcomes {
            let want = outcome.step.expect == Expected::Accept;
            assert_eq!(
                outcome.zakura.accepted(),
                want,
                "{name}/{}: Zakura answered {:?}, the case expects {}",
                outcome.step.label,
                outcome.zakura,
                outcome.step.expect.word()
            );
        }
        for set in sets(&ctx, &outcomes) {
            let info = steps
                .iter()
                .find_map(|step| step.set.as_ref().filter(|info| info.id == set.id))
                .expect("a set has members");
            assert_eq!(
                set.accepted,
                info.expect == Expected::Accept,
                "{name}/{}: Zakura's block verdict {:?}, the case expects {}",
                set.id,
                set,
                info.expect.word()
            );
        }
        outcomes
    }
}
