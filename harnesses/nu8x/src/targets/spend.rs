//! The targets that sign at run time: `nu8x_tx_inputs`, `nu8x_pq_script`,
//! `nu8x_legacy_script`, `nu8x_sighash`, and the `sweep:bitflip` mode (case-66).
//!
//! Each decodes a spend plan from the fuzz bytes, signs it with seed-derived keys through
//! `crate::gen::tx::Spend` (Zakura's digests, as pqnet-smoke signs), applies one mutation,
//! and compares the full verdicts of the parties on the transaction and its coins:
//!
//! - Zakura: `transaction::Verifier` in block or mempool context (with `standardness` in
//!   the mempool), as pq-fuzz #19 `pq_consensus_check` drives it;
//! - Common: its ZIP 248 local rules and PQ input scripts (`prepare_pq_inputs`), counted
//!   only when it rejects;
//! - zcashd-compat: `CheckTransaction`, `ContextualCheckTransaction`, `IsStandardTx` in the
//!   mempool, then `IsFinalTx` and `ContextualCheckInputs` under block or mempool flags.
//!
//! Old corpora of pq-fuzz #19, #8, #40, #9 and #14 seed these targets as entropy: every
//! byte string decodes to a plan, so they keep their value as starting points, although
//! the plan layout differs from theirs (`fuzz-plan.md` A.4 tier 4).

use std::sync::OnceLock;

use sha2::{Digest, Sha256};
use zakura_chain::{
    amount::Amount,
    block::Height,
    serialization::ZcashSerialize,
    transaction::{self, LockTime, Transaction},
    transparent::{self, CreatedOutput, OutPoint, PqOutput},
};

use super::Reader;
use crate::{
    gen::{
        script::{
            op_true_p2sh, pq_lock, push, LegacyKey, PqKey, OP_CHECKPQSIG, OP_CHECKPQSIGADD,
            OP_NUMEQUAL,
        },
        tx::{output, set_unlocks, Fee, LegacySigner, PqSigner, Spend, Version},
    },
    party::{
        common::COMMON, zakura::ZAKURA, zcashd, zcashd::ZCASHD, Answer, Context, Env, Outcome,
        Party,
    },
    zakura::Coin,
};

/// The number of PQ keys the plans sign with.
const PQ_KEYS: usize = 4;
/// The number of legacy keys the plans sign with.
const LEGACY_KEYS: u8 = 8;

/// The PQ key `n`, made once: Bonsai key generation is slow.
fn pq_key(n: usize) -> &'static PqKey {
    static KEYS: OnceLock<Vec<PqKey>> = OnceLock::new();
    &KEYS.get_or_init(|| {
        (0..PQ_KEYS as u64)
            .map(|n| PqKey::from_seed(0x6e75_3878_0000 + n))
            .collect()
    })[n % PQ_KEYS]
}

/// The legacy key `n`.
fn legacy_key(n: u8) -> &'static LegacyKey {
    static KEYS: OnceLock<Vec<LegacyKey>> = OnceLock::new();
    &KEYS.get_or_init(|| (0..LEGACY_KEYS).map(LegacyKey::from_seed).collect())
        [usize::from(n % LEGACY_KEYS)]
}

/// An outpoint no other plan input names.
fn outpoint(nonce: u32, index: u32) -> OutPoint {
    let mut hash: [u8; 32] = Sha256::digest(
        [
            b"nu8x plan coin ".as_slice(),
            &nonce.to_le_bytes(),
            &index.to_le_bytes(),
        ]
        .concat(),
    )
    .into();
    hash[31] |= 1;
    OutPoint {
        hash: transaction::Hash(hash),
        index: index % 4,
    }
}

fn legacy_coin(outpoint: OutPoint, value: i64, script: &[u8], height: u32, coinbase: bool) -> Coin {
    let mut coin = crate::zakura::legacy_coin(outpoint, value, script, Height(height));
    coin.coinbase = coinbase;
    coin
}

fn pq_coin(outpoint: OutPoint, value: i64, body: &[u8], height: u32, coinbase: bool) -> Coin {
    Coin {
        outpoint,
        output: CreatedOutput::Pq(PqOutput {
            value: Amount::try_from(value).expect("a valid amount"),
            lock: pq_lock(body),
        }),
        height: Height(height),
        coinbase,
        unmined: false,
    }
}

/// A signed transaction, its coins, and where to check it.
pub struct Plan {
    /// The chain and height.
    pub env: Env,
    /// Block or mempool.
    pub context: Context,
    /// The transaction.
    pub tx: Transaction,
    /// The coins it spends, legacy inputs first, then PQ inputs.
    pub coins: Vec<Coin>,
}

impl Plan {
    /// The transaction's encoding.
    pub fn bytes(&self) -> Vec<u8> {
        self.tx
            .zcash_serialize_to_vec()
            .expect("writing to a vector succeeds")
    }

    fn legacy_inputs(&self) -> usize {
        self.tx.inputs().len()
    }
}

/// What a plan may contain.
struct Shape {
    v7_only: bool,
    min_pq: u8,
    max_pq: u8,
    max_legacy: u8,
    /// Every PQ coin commits to key 0's single-key body (for signature reuse, case-70).
    one_pq_key: bool,
}

/// Decodes a spend plan and signs it.
fn plan(r: &mut Reader, shape: &Shape) -> Option<Plan> {
    let version = if shape.v7_only {
        Version::V7
    } else {
        [Version::V5, Version::V6, Version::V7][usize::from(r.small(3))]
    };
    let nu8 = Env::nu8().nu8_height();
    let env = if r.u8() >= 240 {
        Env::nu8().at(nu8 - 1)
    } else {
        Env::nu8().at(nu8 + 1 + u32::from(r.small(50)))
    };
    let context = if r.bool() {
        Context::Mempool
    } else {
        Context::Block
    };
    let mut n_legacy = r.small(shape.max_legacy + 1);
    let n_pq = if version == Version::V7 {
        shape.min_pq + r.small(shape.max_pq - shape.min_pq + 1)
    } else {
        0
    };
    if n_legacy + n_pq == 0 {
        n_legacy = 1;
    }
    let nonce = r.u32();
    let mut spend = Spend::v7(op_true_p2sh()).with_version(version);
    for i in 0..u32::from(n_legacy) {
        let value = 100_000 + i64::from(r.below(100_000_000));
        let height = 1 + r.below(env.height - 1);
        let coinbase = r.u8() >= 236;
        let key = legacy_key(i as u8);
        let (script, signer) = match r.small(3) {
            0 => (op_true_p2sh().as_raw_bytes().to_vec(), LegacySigner::OpTrue),
            1 => (key.p2pkh(), LegacySigner::P2pkh(key)),
            _ => {
                let mut script = push(&key.public_key());
                script.push(crate::gen::script::OP_CHECKSIG);
                (script, LegacySigner::P2pk(key))
            }
        };
        spend.inputs.push((
            legacy_coin(outpoint(nonce, i), value, &script, height, coinbase),
            signer,
        ));
    }
    for j in 0..u32::from(n_pq) {
        let value = 100_000 + i64::from(r.below(100_000_000));
        let height = 1 + r.below(env.height - 1);
        let coinbase = r.u8() >= 236;
        let key = pq_key(if shape.one_pq_key { 0 } else { j as usize });
        let body = key.single_body().ok()?;
        spend.pq_inputs.push((
            pq_coin(outpoint(nonce, 100 + j), value, &body, height, coinbase),
            PqSigner::Single(key),
        ));
    }
    for _ in 0..r.small(3) {
        spend
            .outputs
            .push(output(546 + i64::from(r.below(100_000)), &legacy_key(7).p2pkh()).ok()?);
    }
    if version == Version::V7 {
        for _ in 0..r.small(2) {
            spend.pq_outputs.push(PqOutput {
                value: Amount::try_from(i64::from(r.below(100_000))).ok()?,
                lock: pq_lock(&pq_key(3).single_body().ok()?),
            });
        }
    }
    if r.u8() >= 200 {
        spend.fee = Fee::Exact(i64::from(r.below(20_000)));
    }
    spend.lock_time = match r.small(4) {
        0 | 1 => LockTime::unlocked(),
        2 => LockTime::Height(Height(env.height - 2 + u32::from(r.small(4)))),
        _ => LockTime::Time(
            chrono::DateTime::from_timestamp(
                i64::from(env.mtp) - 600 + i64::from(r.below(1_800)),
                0,
            )
            .expect("a valid time"),
        ),
    };
    if r.u8() >= 200 {
        spend.sequence = u32::MAX - 1;
    }
    spend.expiry_height = match r.small(4) {
        0 | 1 => 0,
        2 => env.height + u32::from(r.small(40)),
        _ => env.height - 1,
    };
    let tx = spend.build().ok()?;
    let coins = spend
        .inputs
        .iter()
        .map(|(coin, _)| coin.clone())
        .chain(spend.pq_inputs.iter().map(|(coin, _)| coin.clone()))
        .collect();
    Some(Plan {
        env,
        context,
        tx,
        coins,
    })
}

/// A signed spend plan of up to two legacy and two PQ inputs, unmutated.
pub fn any_plan(data: &[u8]) -> Option<Plan> {
    let shape = Shape {
        v7_only: false,
        min_pq: 0,
        max_pq: 2,
        max_legacy: 2,
        one_pq_key: false,
    };
    plan(&mut Reader::new(data), &shape)
}

/// Compares the parties' full verdicts and fees on `plan` in `context`.
fn compare(
    outcome: &mut Outcome,
    label: &str,
    env: &Env,
    tx: &[u8],
    coins: &[Coin],
    context: Context,
) {
    let zakura = ZAKURA.verify(env, tx, coins, context);
    let common = COMMON.verify(env, tx, coins, context);
    let zcashd = ZCASHD.verify(env, tx, coins, context);
    outcome.require(
        &format!("{label} zcashd-compat never aborts"),
        !zcashd::aborted(&zcashd),
        zcashd.describe(),
    );
    outcome.values(
        &format!("{label} fee"),
        &[
            ("zakura", zakura.value().copied()),
            ("zcashd", zcashd.value().copied()),
        ],
    );
    outcome.verdicts(
        &format!("{label} verdict at height {} in {context:?}", env.height),
        &[("zakura", zakura), ("common", common), ("zcashd", zcashd)],
    );
}

fn unlocks(tx: &Transaction) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let legacy = tx
        .inputs()
        .iter()
        .map(|input| match input {
            transparent::Input::PrevOut { unlock_script, .. } => {
                unlock_script.as_raw_bytes().to_vec()
            }
            transparent::Input::Coinbase { .. } => Vec::new(),
        })
        .collect();
    let pq = tx
        .pq_inputs()
        .iter()
        .map(|input| input.unlock_script.as_raw_bytes().to_vec())
        .collect();
    (legacy, pq)
}

/// `nu8x_tx_inputs`: a signed spend of legacy and PQ coins with one mutation: a coin of
/// the other kind (case-32, case-33), a changed coin value (case-69), a reused signature
/// (case-70), a young coinbase coin (case-121), or none. Lock time, sequence and expiry vary
/// (case-58, case-117 to case-120). Oracles V and F (fee).
pub fn tx_inputs(data: &[u8]) -> Outcome {
    let mut r = Reader::new(data);
    let mutation = r.small(12);
    let shape = Shape {
        v7_only: false,
        min_pq: 0,
        max_pq: 2,
        max_legacy: 2,
        one_pq_key: mutation == 7,
    };
    let Some(mut plan) = plan(&mut r, &shape) else {
        return Outcome::default();
    };
    let n_legacy = plan.legacy_inputs();
    match mutation {
        4 if n_legacy > 0 => {
            let value = plan.coins[0].value();
            plan.coins[0].output = CreatedOutput::Pq(PqOutput {
                value,
                lock: pq_lock(&pq_key(0).single_body().expect("a body")),
            });
        }
        5 if plan.coins.len() > n_legacy => {
            let value = plan.coins[n_legacy].value();
            plan.coins[n_legacy].output =
                CreatedOutput::Legacy(transparent::Output::new(value, op_true_p2sh()));
        }
        6 => {
            let k = usize::from(r.small(8)) % plan.coins.len();
            let value = i64::from(plan.coins[k].value()) + 1;
            match &mut plan.coins[k].output {
                CreatedOutput::Legacy(output) => {
                    output.value = Amount::try_from(value).expect("valid")
                }
                CreatedOutput::Pq(output) => output.value = Amount::try_from(value).expect("valid"),
            }
        }
        7 if plan.tx.pq_inputs().len() >= 2 => {
            let (legacy, mut pq) = unlocks(&plan.tx);
            pq[1] = pq[0].clone();
            set_unlocks(&mut plan.tx, legacy, pq);
        }
        8 => {
            let k = usize::from(r.small(8)) % plan.coins.len();
            plan.coins[k].coinbase = true;
            plan.coins[k].height = Height(
                plan.env
                    .height
                    .saturating_sub(99 + u32::from(r.small(3)))
                    .max(1),
            );
        }
        _ => {}
    }
    let mut outcome = Outcome::default();
    let bytes = plan.bytes();
    compare(
        &mut outcome,
        "inputs",
        &plan.env,
        &bytes,
        &plan.coins,
        plan.context,
    );
    outcome
}
