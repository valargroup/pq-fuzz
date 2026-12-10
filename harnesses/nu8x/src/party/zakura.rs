//! Stock Zakura `main` as a party: its v7 codec, its transaction verifier
//! (`transaction::Verifier` with a `service_fn` state, as pq-fuzz #19 `pq_consensus_check`
//! drives it), `zakura-script`'s sigop counts, and its mempool's `standardness`.

use std::{
    collections::{HashMap, HashSet},
    io::Cursor,
    sync::Arc,
};

use chrono::{DateTime, Utc};
use tokio::sync::oneshot;
use tower::{service_fn, util::BoxCloneService, ServiceExt};
use zakura_chain::{
    amount::{Amount, NonNegative, MAX_MONEY},
    serialization::{DateTime32, ZcashDeserialize, ZcashSerialize},
    transaction::{
        zip317::{self, conventional_actions, unpaid_actions},
        Transaction, UnminedTx, VerifiedUnminedTx,
    },
    transparent::{self, CreatedOutput, OrderedUtxo, OutPoint, Utxo},
};
use zakura_consensus::{
    error::TransactionError,
    transaction::{Request, Response, Verifier},
};
use zakura_node_services::{mempool, BoxError};
use zakura_script::Sigops as _;

use super::{Answer, CoinOp, Context, Env, Parsed, Party, Policy, SetCoin, Sigops, NO_AUTH_DIGEST};
use crate::{
    gen::script::{op_true_p2sh, pq_lock},
    zakura::{created_coins, Coin},
};

/// The Zakura party.
pub struct Zakura;

/// The Zakura party's one instance.
pub const ZAKURA: Zakura = Zakura;

/// Decodes `bytes` as Zakura does, refusing trailing bytes.
pub fn decode(bytes: &[u8]) -> Result<Transaction, String> {
    let mut cursor = Cursor::new(bytes);
    let tx = Transaction::zcash_deserialize(&mut cursor).map_err(|e| e.to_string())?;
    if cursor.position() as usize != bytes.len() {
        return Err(format!(
            "{} trailing bytes",
            bytes.len() - cursor.position() as usize
        ));
    }
    Ok(tx)
}

/// The parsed identity of a Zakura transaction.
pub fn parsed(tx: &Transaction) -> Parsed {
    Parsed {
        version: tx.version(),
        txid: tx.hash().0,
        auth_digest: tx.auth_digest().map_or(NO_AUTH_DIGEST, |digest| digest.0),
        bytes: tx
            .zcash_serialize_to_vec()
            .expect("writing to a vector succeeds"),
    }
}

/// The one runtime every verification runs on (`crate::zakura` explains why).
fn runtime() -> &'static tokio::runtime::Runtime {
    static RUNTIME: std::sync::OnceLock<tokio::runtime::Runtime> = std::sync::OnceLock::new();
    RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("the verification runtime starts")
    })
}

type State = BoxCloneService<zakura_state::Request, zakura_state::Response, BoxError>;
type Pool = BoxCloneService<mempool::Request, mempool::Response, BoxError>;

fn ordered(coin: &Coin) -> OrderedUtxo {
    // Index 1 is any non-coinbase position; 0 marks a coinbase output.
    let index = if coin.coinbase { 0 } else { 1 };
    match &coin.output {
        CreatedOutput::Legacy(output) => OrderedUtxo::new(output.clone(), coin.height, index),
        CreatedOutput::Pq(output) => OrderedUtxo::new_pq(*output, coin.height, index),
    }
}

fn utxo(coin: &Coin) -> Utxo {
    coin.output.clone().into_utxo(coin.height, coin.coinbase)
}

/// What a verification returned.
struct Verified {
    fee: Option<i64>,
    mempool: Option<VerifiedUnminedTx>,
}

/// Runs Zakura's transaction verifier on `tx` spending `coins` in `context`.
fn run(
    env: &Env,
    tx: &Transaction,
    coins: &[Coin],
    context: Context,
) -> Result<Verified, TransactionError> {
    let network = env.network();
    match context {
        Context::Block => {
            let state: State =
                BoxCloneService::new(service_fn(|request: zakura_state::Request| async move {
                    Err::<zakura_state::Response, BoxError>(
                        format!("the block context answers no state request: {request:?}").into(),
                    )
                }));
            let (_, pool_rx) = oneshot::channel::<Pool>();
            let verifier = Verifier::new(&network, state, pool_rx);
            let known: HashMap<OutPoint, OrderedUtxo> = coins
                .iter()
                .map(|coin| (coin.outpoint, ordered(coin)))
                .collect();
            let request = Request::Block {
                transaction_id: tx.unmined_id(),
                transaction: Arc::new(tx.clone()).into(),
                known_utxos: Arc::new(known),
                parent_utxos: Arc::new(HashMap::new()),
                known_outpoint_hashes: Arc::new(HashSet::new()),
                height: env.zakura_height(),
                time: DateTime::<Utc>::from_timestamp(i64::from(env.block_time()), 0)
                    .expect("a valid time"),
            };
            let response = runtime().block_on(verifier.oneshot(request.clone()))?;
            // In a block, Zakura's state service checks coinbase maturity
            // (`check::utxo::transparent_coinbase_spend`), and the stub state above runs
            // no such check; the mempool verifier runs it itself.
            let spent: HashMap<OutPoint, Utxo> = coins
                .iter()
                .map(|coin| (coin.outpoint, utxo(coin)))
                .collect();
            Verifier::<State, Pool>::check_maturity_height(&network, &request, &spent)?;
            Ok(Verified {
                fee: response.miner_fee().map(i64::from),
                mempool: None,
            })
        }
        Context::Mempool => {
            let chain: Arc<HashMap<OutPoint, Utxo>> = Arc::new(
                coins
                    .iter()
                    .map(|coin| (coin.outpoint, utxo(coin)))
                    .collect(),
            );
            let mtp = env.mtp;
            let state: State = BoxCloneService::new(service_fn(move |request| {
                let chain = chain.clone();
                async move {
                    use zakura_state::{Request as R, Response as S};
                    Ok::<_, BoxError>(match request {
                        R::UnspentBestChainUtxo(outpoint) => {
                            S::UnspentBestChainUtxo(chain.get(&outpoint).cloned())
                        }
                        R::CheckBestChainTipNullifiersAndAnchors(_) => {
                            S::ValidBestChainTipNullifiersAndAnchors
                        }
                        R::BestChainNextMedianTimePast => {
                            S::BestChainNextMedianTimePast(DateTime32::from(mtp))
                        }
                        other => return Err(format!("unexpected state request {other:?}").into()),
                    })
                }
            }));
            let pool: Pool = BoxCloneService::new(service_fn(|request| async move {
                match request {
                    mempool::Request::AwaitOutput(_) => {
                        Err(Box::new(mempool::OutputNotInPool) as BoxError)
                    }
                    other => Err(format!("unexpected mempool request {other:?}").into()),
                }
            }));
            let (pool_tx, pool_rx) = oneshot::channel();
            let _ = pool_tx.send(pool);
            let verifier = Verifier::new(&network, state, pool_rx);
            let request = Request::Mempool {
                transaction: UnminedTx::from(tx.clone()),
                height: env.zakura_height(),
            };
            let response = runtime().block_on(async {
                // The verifier reads its mempool service from the setup channel on first use.
                tokio::task::yield_now().await;
                verifier.oneshot(request).await
            })?;
            let Response::Mempool { transaction, .. } = response else {
                unreachable!("a mempool request has a mempool response");
            };
            Ok(Verified {
                fee: Some(i64::from(transaction.miner_fee)),
                mempool: Some(transaction),
            })
        }
    }
}

/// Whether Zakura raises `error` in the checks before it reads a transaction's coins, the
/// checks that zcashd-compat's `CheckTransactionWithoutProofVerification` and
/// `ContextualCheckTransaction` hold (`zakura-consensus/src/transaction.rs`, the quick checks
/// of `Verifier::call`), or for its version at the height. Every other error comes from the
/// coins, scripts, proofs, signatures, lock time, or relay policy, which zcashd-compat
/// checks elsewhere.
pub fn is_rule_error(error: &TransactionError) -> bool {
    use TransactionError as E;
    !matches!(
        error,
        E::Script(_)
            | E::SaplingVerificationFailed
            | E::Halo2VerificationFailed
            | E::Groth16(_)
            | E::MalformedGroth16(_)
            | E::Ed25519(_)
            | E::RedJubjub(_)
            | E::RedPallas(_)
            | E::InternalDowncastError(_)
            | E::StateUnavailable(_)
            | E::TransparentInputNotFound
            | E::BadBalance
            | E::IncorrectFee
            | E::V7TransparentDeltaMismatch
            | E::V7ShieldedSighashesUnavailable
            | E::LegacyInputSpendsPqCoin { .. }
            | E::PqInputSpendsLegacyCoin { .. }
            | E::ImmatureTransparentCoinbaseSpend { .. }
            | E::UnshieldedTransparentCoinbaseSpend { .. }
            | E::LockedUntilAfterBlockHeight(_)
            | E::LockedUntilAfterBlockTime(_)
            | E::ValidateMempoolLockTimeError(_)
            | E::ValidateContextError(_)
            | E::Zip317(_)
            | E::NonStandardScriptSigSize { .. }
            | E::NonStandardScriptSigNotPushOnly { .. }
            | E::NonStandardInputs
            | E::NonStandardSigops { .. }
            | E::CoinbaseInMempool
            | E::Amount(_)
            | E::Balance(_)
    )
}

/// The data of the last push of a push-only script, if it is one.
pub fn last_push(script: &[u8]) -> Option<Vec<u8>> {
    let mut rest = script;
    let mut last = None;
    while let Some((&op, tail)) = rest.split_first() {
        let (len, tail) = match op {
            0x00 => (0, tail),
            0x01..=0x4b => (usize::from(op), tail),
            0x4c => (usize::from(*tail.first()?), &tail[1..]),
            0x4d => (
                usize::from(u16::from_le_bytes([*tail.first()?, *tail.get(1)?])),
                tail.get(2..)?,
            ),
            0x4e => (
                usize::try_from(u32::from_le_bytes(tail.get(..4)?.try_into().ok()?)).ok()?,
                tail.get(4..)?,
            ),
            0x4f | 0x51..=0x60 => {
                last = Some(vec![op]);
                rest = tail;
                continue;
            }
            _ => return None,
        };
        last = Some(tail.get(..len)?.to_vec());
        rest = &tail[len..];
    }
    last
}

/// Coins for every input of `tx`, so that Zakura's verifier reaches its checks past the
/// coin lookup: an `OP_TRUE` P2SH coin per legacy input, and per PQ input a PQ coin that
/// commits to the script the input reveals. The coins of a v7 transaction share out the
/// value its transparent delta states, when some values can; other coins hold one coin
/// of value each.
pub fn stand_in_coins(tx: &Transaction, height: u32) -> Vec<Coin> {
    let count = tx.inputs().iter().filter_map(|i| i.outpoint()).count() + tx.pq_inputs().len();
    let mut values = stand_in_values(tx, count).into_iter();
    let mut coins = Vec::new();
    for input in tx.inputs() {
        if let Some(outpoint) = input.outpoint() {
            let value = values.next().expect("one value per input");
            coins.push(Coin {
                outpoint,
                output: CreatedOutput::Legacy(transparent::Output::new(value, op_true_p2sh())),
                height: zakura_chain::block::Height(height.saturating_sub(1).max(1)),
                coinbase: false,
                unmined: false,
            });
        }
    }
    for input in tx.pq_inputs() {
        let body = last_push(input.unlock_script.as_raw_bytes()).unwrap_or_default();
        let value = values.next().expect("one value per input");
        coins.push(Coin {
            outpoint: input.outpoint,
            output: CreatedOutput::Pq(transparent::PqOutput {
                value,
                lock: pq_lock(&body),
            }),
            height: zakura_chain::block::Height(height.saturating_sub(1).max(1)),
            coinbase: false,
            unmined: false,
        });
    }
    coins
}

/// The values of `count` stand-in coins for `tx`. For a v7 transaction they sum to the
/// transparent delta plus the value of the created outputs, which ZIP 248 requires, when
/// `count` coins can hold that sum.
fn stand_in_values(tx: &Transaction, count: usize) -> Vec<Amount<NonNegative>> {
    let coin = Amount::<NonNegative>::try_from(100_000_000).expect("a valid amount");
    let fitted = (|| {
        let delta = i128::from(i64::from(tx.v7_fields()?.value_deltas.transparent));
        let created: i128 = tx
            .outputs()
            .iter()
            .map(transparent::Output::value)
            .chain(tx.pq_outputs().iter().map(|output| output.value))
            .map(|value| i128::from(i64::from(value)))
            .sum();
        let spent = delta + created;
        let n = i128::try_from(count).ok().filter(|n| *n > 0)?;
        if spent < 0 || spent > n * i128::from(MAX_MONEY) {
            return None;
        }
        (0..n)
            .map(|i| {
                let share = spent / n + i128::from(i < spent % n);
                Amount::<NonNegative>::try_from(i64::try_from(share).ok()?).ok()
            })
            .collect::<Option<Vec<_>>>()
    })();
    fitted.unwrap_or_else(|| vec![coin; count])
}

/// Whether zcashd-compat would prune `script` from its coin set (`CScript::IsUnspendable`).
pub fn is_unspendable(script: &[u8]) -> bool {
    script.first() == Some(&0x6a) || script.len() > 10_000
}

impl Party for Zakura {
    fn name(&self) -> &'static str {
        "zakura"
    }

    fn parse(&self, tx: &[u8]) -> Answer<Parsed> {
        match decode(tx) {
            Ok(tx) => Answer::Accept(parsed(&tx)),
            Err(error) => Answer::Reject(error),
        }
    }

    fn check_tx(&self, env: &Env, tx: &[u8], context: Context) -> Answer<()> {
        let tx = match decode(tx) {
            Ok(tx) => tx,
            Err(error) => return Answer::Reject(format!("parse: {error}")),
        };
        let coins = stand_in_coins(&tx, env.height);
        match run(env, &tx, &coins, context) {
            Ok(_) => Answer::Accept(()),
            // The stand-in coins fit the stated delta whenever some coin values can.
            Err(error @ TransactionError::V7TransparentDeltaMismatch) => {
                Answer::Reject(format!("{error}, for every value of the spent coins"))
            }
            Err(error) if is_rule_error(&error) => Answer::Reject(error.to_string()),
            // A check that depends on the spent coins stopped the verifier, so the
            // checks after it did not run.
            Err(_) => Answer::Passed("the checks before the first coin-dependent one"),
        }
    }

    fn verify(&self, env: &Env, tx: &[u8], coins: &[Coin], context: Context) -> Answer<i64> {
        let tx = match decode(tx) {
            Ok(tx) => tx,
            Err(error) => return Answer::Reject(format!("parse: {error}")),
        };
        match run(env, &tx, coins, context) {
            Ok(verified) => {
                if let Some(unmined) = &verified.mempool {
                    let config = zakura_mempool::Config::default();
                    if let Err(error) = zakura_mempool::storage::standardness(
                        unmined,
                        config.max_datacarrier_bytes,
                        &[],
                    ) {
                        return Answer::Reject(format!("standardness: {error}"));
                    }
                }
                Answer::Accept(verified.fee.unwrap_or(0))
            }
            // zcashd-compat's library runs no ZIP 317 fee check; `nu8x_policy` compares
            // the ZIP 317 numbers instead.
            Err(TransactionError::Zip317(error)) => Answer::Skip(format!(
                "ZIP 317 mempool fee policy ({error}): compared by nu8x_policy"
            )),
            Err(error) => Answer::Reject(error.to_string()),
        }
    }

    fn sigops(&self, tx: &[u8], coins: &[Coin]) -> Answer<Sigops> {
        let tx = match decode(tx) {
            Ok(tx) => tx,
            Err(error) => return Answer::Reject(format!("parse: {error}")),
        };
        let legacy_inputs = if tx.is_coinbase() {
            0
        } else {
            tx.inputs().len()
        };
        if coins.len() != legacy_inputs + tx.pq_inputs().len() {
            return Answer::Skip("the coins do not match the inputs".into());
        }
        let mut spent = Vec::new();
        for coin in &coins[..legacy_inputs] {
            match &coin.output {
                CreatedOutput::Legacy(output) => spent.push(output.clone()),
                CreatedOutput::Pq(_) => {
                    return Answer::Skip("a legacy input spends a PQ coin".into())
                }
            }
        }
        let mut spent_pq = Vec::new();
        for coin in &coins[legacy_inputs..] {
            match &coin.output {
                CreatedOutput::Pq(output) => spent_pq.push(*output),
                CreatedOutput::Legacy(_) => {
                    return Answer::Skip("a PQ input spends a legacy coin".into())
                }
            }
        }
        Answer::Accept(Sigops {
            legacy: tx.sigops(),
            p2sh: zakura_script::p2sh_sigop_count(&tx, &spent),
            pq: zakura_script::pq_sigop_count(&tx, &spent_pq),
        })
    }

    /// The spendable coins that Zakura's transaction types define: each applied
    /// transaction removes the outpoints its legacy and PQ inputs name and adds the outputs
    /// `created_coins` numbers (`n + j` for PQ outputs, D-10 A). Outputs zcashd-compat
    /// prunes as unspendable are left out, because neither node can spend them.
    fn coins(&self, start: &[Coin], ops: &[CoinOp]) -> Answer<Vec<Vec<SetCoin>>> {
        let mut set: HashMap<OutPoint, Coin> = start
            .iter()
            .map(|coin| (coin.outpoint, coin.clone()))
            .collect();
        let mut undo: Vec<(Vec<Coin>, Vec<OutPoint>)> = Vec::new();
        let mut sets = Vec::new();
        for op in ops {
            match op {
                CoinOp::Apply { tx, height } => {
                    let tx = match decode(tx) {
                        Ok(tx) => tx,
                        Err(error) => return Answer::Reject(format!("parse: {error}")),
                    };
                    let spent: Vec<OutPoint> = tx
                        .inputs()
                        .iter()
                        .filter_map(transparent::Input::outpoint)
                        .chain(tx.pq_inputs().iter().map(|input| input.outpoint))
                        .collect();
                    let mut removed = Vec::new();
                    for outpoint in &spent {
                        match set.remove(outpoint) {
                            Some(coin) => removed.push(coin),
                            None => {
                                return Answer::Reject(format!("input {outpoint:?} is not unspent"))
                            }
                        }
                    }
                    let mut added = Vec::new();
                    for coin in created_coins(&tx, zakura_chain::block::Height(*height), false) {
                        if let CreatedOutput::Legacy(output) = &coin.output {
                            if is_unspendable(output.lock_script.as_raw_bytes()) {
                                continue;
                            }
                        }
                        added.push(coin.outpoint);
                        set.insert(coin.outpoint, coin);
                    }
                    undo.push((removed, added));
                }
                CoinOp::Undo => {
                    let Some((removed, added)) = undo.pop() else {
                        return Answer::Reject("nothing to undo".into());
                    };
                    for outpoint in added {
                        set.remove(&outpoint);
                    }
                    for coin in removed {
                        set.insert(coin.outpoint, coin);
                    }
                }
            }
            let mut report: Vec<SetCoin> = set.values().map(set_coin).collect();
            report.sort();
            sets.push(report);
        }
        Answer::Accept(sets)
    }

    fn coinbase(&self, env: &Env, tx: &[u8], fees: i64, nsm: i64, lockbox: i64) -> Answer<()> {
        let tx = match decode(tx) {
            Ok(tx) => tx,
            Err(error) => return Answer::Reject(format!("parse: {error}")),
        };
        if !tx.is_coinbase() {
            return Answer::Reject("not a coinbase transaction".into());
        }
        if lockbox != 0 {
            return Answer::Skip("a lockbox balance needs a chain with funding streams".into());
        }
        if let Err(error) = run(env, &tx, &[], Context::Block) {
            return Answer::Reject(error.to_string());
        }
        let network = env.network();
        let height = env.zakura_height();
        let Ok(nsm) = Amount::<NonNegative>::try_from(nsm) else {
            return Answer::Skip("a negative NSM balance".into());
        };
        let subsidy =
            match zakura_chain::parameters::subsidy::block_subsidy(height, &network, Some(nsm)) {
                Ok(subsidy) => subsidy,
                Err(error) => return Answer::Reject(format!("block subsidy: {error}")),
            };
        let Ok(fees) = Amount::<NonNegative>::try_from(fees) else {
            return Answer::Skip("negative fees".into());
        };
        match zakura_consensus::miner_fees_are_valid(
            &tx,
            height,
            fees,
            subsidy,
            Default::default(),
            &network,
        ) {
            Ok(()) => Answer::Accept(()),
            Err(error) => Answer::Reject(error.to_string()),
        }
    }

    fn policy(&self, _env: &Env, tx: &[u8], fee: i64) -> Answer<Policy> {
        let tx = match decode(tx) {
            Ok(tx) => tx,
            Err(error) => return Answer::Reject(format!("parse: {error}")),
        };
        if tx.is_coinbase() {
            return Answer::Skip("a coinbase transaction never reaches the mempool".into());
        }
        let Ok(fee) = Amount::<NonNegative>::try_from(fee) else {
            return Answer::Skip("a negative fee".into());
        };
        let unmined = UnminedTx::from(tx.clone());
        let dust_outputs = tx
            .outputs()
            .iter()
            .filter(|output| !is_unspendable(output.lock_script.as_raw_bytes()) && output.is_dust())
            .count()
            + tx.pq_outputs()
                .iter()
                .filter(|output| output.is_dust())
                .count();
        let verified = VerifiedUnminedTx {
            miner_fee: fee,
            legacy_sigop_count: 0,
            p2sh_sigop_count: 0,
            fee_weight_ratio: zip317::conventional_fee_weight_ratio(&unmined, fee),
            conventional_actions: conventional_actions(&tx),
            unpaid_actions: unpaid_actions(&unmined, fee),
            time: None,
            height: None,
            spent_outputs: Arc::new(Vec::new()),
            transaction: unmined.clone(),
        };
        let config = zakura_mempool::Config::default();
        let nonstandard =
            zakura_mempool::storage::standardness(&verified, config.max_datacarrier_bytes, &[])
                .err()
                .map(|error| error.to_string());
        Answer::Accept(Policy {
            nonstandard,
            dust_outputs: u32::try_from(dust_outputs).expect("few outputs"),
            conventional_actions: verified.conventional_actions,
            conventional_fee: i64::from(unmined.conventional_fee()),
            unpaid_actions: verified.unpaid_actions,
        })
    }
}

/// A coin as the coin sets report it.
pub fn set_coin(coin: &Coin) -> SetCoin {
    let (pq, value, script) = match &coin.output {
        CreatedOutput::Legacy(output) => (
            false,
            i64::from(output.value),
            output.lock_script.as_raw_bytes().to_vec(),
        ),
        CreatedOutput::Pq(output) => (
            true,
            i64::from(output.value),
            output.lock.lookup_key().to_vec(),
        ),
    };
    SetCoin {
        txid: coin.outpoint.hash.0,
        index: coin.outpoint.index,
        pq,
        coinbase: coin.coinbase,
        height: coin.height.0,
        value,
        script,
    }
}

/// The coin a coin set reports, as Zakura's verifier takes it: the inverse of [`set_coin`].
pub fn coin(set: &SetCoin) -> Option<Coin> {
    let value = Amount::try_from(set.value).ok()?;
    let output = if set.pq {
        let key: [u8; transparent::PQ_LOOKUP_KEY_BYTES] = set.script.as_slice().try_into().ok()?;
        CreatedOutput::Pq(transparent::PqOutput {
            value,
            lock: transparent::PqLock::from_lookup_key(&key)?,
        })
    } else {
        CreatedOutput::Legacy(zakura_chain::transparent::Output::new(
            value,
            zakura_chain::transparent::Script::new(&set.script),
        ))
    };
    Some(Coin {
        outpoint: OutPoint {
            hash: zakura_chain::transaction::Hash(set.txid),
            index: set.index,
        },
        output,
        height: zakura_chain::block::Height(set.height),
        coinbase: set.coinbase,
        unmined: false,
    })
}
