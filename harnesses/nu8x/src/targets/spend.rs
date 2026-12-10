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
    amount::{Amount, NegativeAllowed},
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

/// A threshold body: `k` of the keys' signatures, with `CHECKPQSIGADD` (case-60). With 20
/// keys it is the 20-check input of case-85 (c), which `fz-party` signs by hand because
/// Common's builder signs single-key PQ inputs only.
fn threshold_body(keys: &[&PqKey], k: u8) -> Vec<u8> {
    let mut body = Vec::new();
    for (index, key) in keys.iter().enumerate() {
        body.extend(push(&key.public_key()));
        body.push(if index == 0 {
            OP_CHECKPQSIG
        } else {
            OP_CHECKPQSIGADD
        });
    }
    // The minimal push of k: OP_1 to OP_16, then a one-byte push.
    if k <= 16 {
        body.push(0x50 + k);
    } else {
        body.extend(push(&[k]));
    }
    body.push(OP_NUMEQUAL);
    body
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

/// The data pushes of a push-only script, or `None` if it is not one.
fn pushes(script: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut rest = script;
    let mut items = Vec::new();
    while !rest.is_empty() {
        let before = rest;
        let first = crate::party::zakura::last_push(&before[..push_len(before)?])?;
        items.push(first);
        rest = &before[push_len(before)?..];
    }
    Some(items)
}

/// The encoded length of the push at the start of `script`.
fn push_len(script: &[u8]) -> Option<usize> {
    let op = *script.first()?;
    Some(match op {
        0x00 | 0x4f | 0x51..=0x60 => 1,
        0x01..=0x4b => 1 + usize::from(op),
        0x4c => 2 + usize::from(*script.get(1)?),
        0x4d => 3 + usize::from(u16::from_le_bytes([*script.get(1)?, *script.get(2)?])),
        _ => return None,
    })
    .filter(|&len| len <= script.len())
}

/// Applies a signature mutation to the first push of `script` (case-65, case-66).
fn mutate_first_push(script: &[u8], r: &mut Reader) -> Option<Vec<u8>> {
    let mut items = pushes(script)?;
    let first = items.first_mut()?;
    match r.small(4) {
        0 if !first.is_empty() => {
            let bit = r.below(u32::try_from(first.len() * 8).ok()?) as usize;
            first[bit / 8] ^= 1 << (bit % 8);
        }
        1 => {
            first.pop();
        }
        2 => first.push(r.u8()),
        _ => first.clear(),
    }
    Some(items.iter().flat_map(|item| push(item)).collect())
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
            shift_to_transparent_delta(&mut plan.tx, 1);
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

/// `nu8x_pq_script`: one PQ coin committed to a body from the fuzz bytes (single key,
/// threshold `CHECKPQSIGADD`, opcodes before a single-key check, or up to 2,047 raw bytes
/// with no signature, the template of the `zt` rows), spent with signatures that may be mutated, and checked under block flags
/// and under mempool flags (F3, case-43 to case-61, case-65, case-67). One bit picks
/// Testnet or Regtest: one signature verifies on every network (case-217).
pub fn pq_script(data: &[u8]) -> Outcome {
    let mut outcome = Outcome::default();
    if let Some((label, env, bytes, coin)) = pq_script_spend(data) {
        for context in [Context::Block, Context::Mempool] {
            compare(
                &mut outcome,
                label,
                &env,
                &bytes,
                std::slice::from_ref(&coin),
                context,
            );
        }
    }
    outcome
}

/// The spend `nu8x_pq_script` checks: its environment, bytes and coin.
pub fn pq_script_spend(data: &[u8]) -> Option<(&'static str, Env, Vec<u8>, Coin)> {
    let mut r = Reader::new(data);
    let env = if r.bool() {
        Env::testnet_nu8()
    } else {
        Env::nu8()
    };
    let template = r.small(4);
    let (body, keys): (Vec<u8>, Vec<&PqKey>) = match template {
        0 => match pq_key(0).single_body() {
            Ok(body) => (body, vec![pq_key(0)]),
            Err(_) => return None,
        },
        1 => {
            let n = 1 + r.small(20);
            let keys: Vec<&PqKey> = (0..usize::from(n)).map(pq_key).collect();
            (threshold_body(&keys, n), keys)
        }
        2 => {
            let len = usize::from(r.small(12));
            let mut body = r.take(len).to_vec();
            match pq_key(1).single_body() {
                Ok(single) => body.extend(single),
                Err(_) => return None,
            }
            (body, vec![pq_key(1)])
        }
        _ => {
            let len = usize::from(r.u16() % 2_048);
            (r.take(len).to_vec(), Vec::new())
        }
    };
    let coin = pq_coin(outpoint(r.u32(), 0), 100_000_000, &body, 1, false);
    let mut spend = Spend::v7(op_true_p2sh());
    spend
        .pq_inputs
        .push((coin.clone(), PqSigner::Body { body, keys }));
    let Ok(mut tx) = spend.build() else {
        return None;
    };
    if r.small(2) == 1 {
        let (legacy, mut pq) = unlocks(&tx);
        if let Some(mutated) = mutate_first_push(&pq[0], &mut r) {
            pq[0] = mutated;
            set_unlocks(&mut tx, legacy, pq);
        }
    }
    let bytes = tx
        .zcash_serialize_to_vec()
        .expect("writing to a vector succeeds");
    Some(("pq script", env, bytes, coin))
}

/// The input of `nu8x_pq_script` that spends a coin committed to an `n`-of-`n` threshold
/// body over the plan keys (`n` from 1 to 20), on Regtest, unmutated.
pub fn pq_script_threshold_input(n: u8) -> Vec<u8> {
    assert!((1..=20).contains(&n), "1 to 20 checks");
    let mut input = vec![0, 1, n - 1];
    input.extend([0x85, 0x0c, 0, 0, 0]);
    input
}

/// The input of `nu8x_pq_script` that spends a coin committed to `body` with no signature,
/// on Regtest, unmutated.
pub fn pq_script_input(body: &[u8]) -> Vec<u8> {
    let len = u16::try_from(body.len()).expect("a body below 2,048 bytes");
    assert!(len < 2_048, "a body below 2,048 bytes");
    let mut input = vec![0, 3];
    input.extend(len.to_le_bytes());
    input.extend(body);
    input.extend([0x7a, 0x74, 0, 0, 0]);
    input
}

/// `nu8x_legacy_script`: a v5, v6 or v7 spend of a P2PKH coin under any hash type byte
/// (case-74 to case-77), with its signature mutated or not (case-177), in block and
/// mempool context (nd-16, nd-52, nd-53).
pub fn legacy_script(data: &[u8]) -> Outcome {
    let mut r = Reader::new(data);
    let version = [Version::V5, Version::V6, Version::V7][usize::from(r.small(3))];
    let nu8 = Env::nu8().nu8_height();
    let env = if r.u8() >= 232 {
        Env::nu8().at(nu8 - 1)
    } else {
        Env::nu8()
    };
    let key = legacy_key(r.small(LEGACY_KEYS));
    let coin = legacy_coin(outpoint(r.u32(), 0), 100_000_000, &key.p2pkh(), 1, false);
    let mut spend = Spend::v7(op_true_p2sh()).with_version(version);
    spend.hash_type = if r.bool() { 0x01 } else { r.u8() };
    spend.inputs.push((coin.clone(), LegacySigner::P2pkh(key)));
    let Ok(mut tx) = spend.build() else {
        return Outcome::default();
    };
    if r.small(2) == 1 {
        let (mut legacy, pq) = unlocks(&tx);
        if let Some(mutated) = mutate_first_push(&legacy[0], &mut r) {
            legacy[0] = mutated;
            set_unlocks(&mut tx, legacy, pq);
        }
    }
    let bytes = tx
        .zcash_serialize_to_vec()
        .expect("writing to a vector succeeds");
    let mut outcome = Outcome::default();
    for context in [Context::Block, Context::Mempool] {
        compare(
            &mut outcome,
            "legacy script",
            &env,
            &bytes,
            std::slice::from_ref(&coin),
            context,
        );
    }
    outcome
}

/// `nu8x_sighash`: a v7 spend with at least one PQ input, signed over Zakura's per-input
/// digests, then one field changed after signing: the lock time, the expiry height, an
/// output value, or a spent coin's value (case-78, case-81, case-83, case-86). zcashd-compat
/// exports no digest, so oracle D holds through V: each party verifies the signatures over
/// its own digests, so a digest that differs from Zakura's fails a signature.
pub fn sighash(data: &[u8]) -> Outcome {
    let mut r = Reader::new(data);
    let shape = Shape {
        v7_only: true,
        min_pq: 1,
        max_pq: 2,
        max_legacy: 2,
        one_pq_key: false,
    };
    let Some(mut plan) = plan(&mut r, &shape) else {
        return Outcome::default();
    };
    plan.context = Context::Block;
    let mutation = r.small(6);
    // A changed value also moves the fee into the transparent delta, so that ZIP 248's
    // deltas still balance and only the signature digest changes (case-83, case-86).
    let mut moved = 0;
    if let Transaction::V7 {
        lock_time,
        expiry_height,
        outputs,
        ..
    } = &mut plan.tx
    {
        match mutation {
            2 => {
                *lock_time = match *lock_time {
                    LockTime::Height(height) => LockTime::Height(Height(height.0 ^ 1)),
                    LockTime::Time(_) => LockTime::Height(Height(1)),
                }
            }
            3 => *expiry_height = Height(expiry_height.0 ^ 1),
            4 if !outputs.is_empty() => {
                let value = i64::from(outputs[0].value);
                outputs[0].value = Amount::try_from(value ^ 1).expect("valid");
                moved = value - (value ^ 1);
            }
            5 => {
                let old = i64::from(plan.coins[0].value());
                let value = old ^ 1;
                moved = value - old;
                match &mut plan.coins[0].output {
                    CreatedOutput::Legacy(output) => {
                        output.value = Amount::try_from(value).expect("valid")
                    }
                    CreatedOutput::Pq(output) => {
                        output.value = Amount::try_from(value).expect("valid")
                    }
                }
            }
            _ => {}
        }
    }
    shift_to_transparent_delta(&mut plan.tx, moved);
    let mut outcome = Outcome::default();
    let bytes = plan.bytes();
    compare(
        &mut outcome,
        "sighash",
        &plan.env,
        &bytes,
        &plan.coins,
        Context::Block,
    );
    outcome
}

/// Moves `value` zatoshis from the fee delta to the transparent delta of a v7 `tx`, after a
/// change that adds `value` to the spent coins or removes it from the created outputs.
/// Other versions have no deltas.
fn shift_to_transparent_delta(tx: &mut Transaction, value: i64) {
    if let Transaction::V7 { v7_fields, .. } = tx {
        let deltas = &mut v7_fields.value_deltas;
        let shift = |amount: Amount<NegativeAllowed>, by: i64| {
            Amount::try_from(i64::from(amount) + by).expect("a one-zatoshi shift stays valid")
        };
        deltas.transparent = shift(deltas.transparent, value);
        deltas.fee = shift(deltas.fee, -value);
    }
}

/// B1: one single-key PQ spend at the first NU8 block, with its coin.
pub fn b1() -> (Env, Vec<u8>, Coin) {
    let key = pq_key(0);
    let body = key.single_body().expect("a body");
    let coin = pq_coin(outpoint(0x6266, 0), 100_000_000, &body, 1, false);
    let mut spend = Spend::v7(op_true_p2sh());
    spend.pq_inputs.push((coin.clone(), PqSigner::Single(key)));
    let tx = spend.build().expect("B1 builds");
    let bytes = tx
        .zcash_serialize_to_vec()
        .expect("writing to a vector succeeds");
    (Env::nu8(), bytes, coin)
}

/// The bits of one Bonsai signature: 7,812 bytes.
pub const BITFLIP_BITS: usize = 62_496;

/// `sweep:bitflip` (case-66): B1, one single-key PQ spend, with each of the first `limit`
/// bits of its signature flipped in turn. Zakura must reject every flip, and no party may
/// accept one (Common's PQ input check counts when it rejects); the unflipped spend must
/// verify in Zakura. Returns the outcome over all flips.
pub fn bitflip_sweep(limit: usize, mut progress: impl FnMut(usize)) -> Outcome {
    let mut outcome = Outcome::default();
    let (env, bytes, coin) = b1();
    let tx = crate::party::zakura::decode(&bytes).expect("B1 decodes");
    let coins = [coin];
    let base = ZAKURA.verify(&env, &bytes, &coins, Context::Block);
    outcome.require("B1 verifies in Zakura", base.is_pass(), base.describe());
    let (legacy, pq) = unlocks(&tx);
    let items = pushes(&pq[0]).expect("a push-only PQ input");
    let signature_bits = items[0].len() * 8;
    for bit in 0..limit.min(signature_bits) {
        let mut flipped = items.clone();
        flipped[0][bit / 8] ^= 1 << (bit % 8);
        let mut tx = tx.clone();
        set_unlocks(
            &mut tx,
            legacy.clone(),
            vec![flipped.iter().flat_map(|item| push(item)).collect()],
        );
        let bytes = tx
            .zcash_serialize_to_vec()
            .expect("writing to a vector succeeds");
        let zakura = ZAKURA.verify(&env, &bytes, &coins, Context::Block);
        let common = COMMON.verify(&env, &bytes, &coins, Context::Block);
        let zcashd = ZCASHD.verify(&env, &bytes, &coins, Context::Block);
        outcome.require(
            &format!("bit {bit}: Zakura rejects the flipped signature"),
            matches!(zakura, Answer::Reject(_)),
            zakura.describe(),
        );
        outcome.verdicts(
            &format!("bit {bit}"),
            &[("zakura", zakura), ("common", common), ("zcashd", zcashd)],
        );
        progress(bit);
    }
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A plan's push parser reads back what `push` writes, for every length class.
    #[test]
    fn pushes_read_back_push() {
        let items: Vec<Vec<u8>> = [0usize, 1, 75, 76, 255, 256, 7_812]
            .iter()
            .map(|&len| vec![0x42; len])
            .collect();
        let script: Vec<u8> = items.iter().flat_map(|item| push(item)).collect();
        let read = pushes(&script).expect("push-only");
        // `push` writes a one-byte 0x42 as a data push, not an opcode.
        assert_eq!(read.len(), items.len());
        assert_eq!(read[6].len(), 7_812);
    }

    /// A plan from zero bytes is an unmutated v5 spend of one `OP_TRUE` coin at the first
    /// NU8 block, and a v7 one with a PQ input from a version byte of 2; Zakura accepts
    /// both. The zero bytes sit on the defaults so that short inputs build valid spends.
    #[test]
    fn zero_plans_verify_in_zakura() {
        let mut v7 = vec![0u8; 64];
        v7[1] = 2;
        v7[5] = 1;
        for data in [vec![0u8; 64], v7] {
            let mut r = Reader::new(&data);
            let mutation = r.small(12);
            assert_eq!(mutation, 0);
            let plan = plan(
                &mut r,
                &Shape {
                    v7_only: false,
                    min_pq: 0,
                    max_pq: 2,
                    max_legacy: 2,
                    one_pq_key: false,
                },
            )
            .expect("a plan");
            let verdict = ZAKURA.verify(&plan.env, &plan.bytes(), &plan.coins, plan.context);
            assert!(matches!(verdict, Answer::Accept(_)), "{verdict:?}");
        }
    }

    /// case-85 (c), PQ half: a hand-signed input with 20 checks verifies in Zakura, and no
    /// party diverges.
    #[test]
    fn twenty_check_input_verifies() {
        let input = pq_script_threshold_input(20);
        let (_, env, bytes, coin) = pq_script_spend(&input).expect("the spend builds");
        let verdict = ZAKURA.verify(&env, &bytes, &[coin], Context::Block);
        assert!(matches!(verdict, Answer::Accept(_)), "{verdict:?}");
        let outcome = pq_script(&input);
        assert!(outcome.divergences.is_empty(), "{:?}", outcome.divergences);
    }

    /// The unmutated single-key spend, B1, is accepted by Zakura, and a flip of its first
    /// signature bit is rejected (case-66 sweep, first bit).
    #[test]
    fn bitflip_sweep_first_bit() {
        let outcome = bitflip_sweep(1, |_| {});
        assert!(outcome.divergences.is_empty(), "{:?}", outcome.divergences);
    }
}
