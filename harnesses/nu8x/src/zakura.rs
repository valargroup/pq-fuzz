//! Stock Zakura's verdicts: its transaction verifier in block and mempool context, and its
//! mempool storage for package rules.
//!
//! The port changes no Zakura code (D-8 option 1: Zakura's verdict is the expected
//! verdict), so this module only drives Zakura's public services with the coins a builder
//! made.

use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

use chrono::{DateTime, Utc};
use tokio::sync::oneshot;
use tower::{service_fn, util::BoxCloneService, ServiceExt};
use zakura_chain::{
    amount::{Amount, NonNegative},
    block::Height,
    parameters::{
        subsidy::block_subsidy,
        testnet::{ConfiguredActivationHeights, RegtestParameters},
        Network, NetworkUpgrade,
    },
    serialization::DateTime32,
    transaction::{Transaction, UnminedTx},
    transparent::{self, CreatedOutput, OrderedUtxo, OutPoint, Utxo},
};
use zakura_consensus::transaction::{Request, Response, Verifier};
use zakura_node_services::{mempool, BoxError};

/// The NU8 activation height of the generated chain unless the caller names another.
pub const DEFAULT_NU8_HEIGHT: u32 = 300;

/// The median time past that mempool lock-time checks see, and that records carry.
pub const MEDIAN_TIME_PAST: u32 = 1_700_000_000;

/// The Regtest chain that builders sign for: every upgrade through NU7 at height 1 and NU8
/// at `nu8_height`, as `-nuparams` sets them on a zcashd-compat Regtest node.
pub fn regtest(nu8_height: u32) -> Network {
    Network::new_regtest(RegtestParameters::from(activation_heights(nu8_height)))
}

/// The activation heights of [`regtest`].
pub fn activation_heights(nu8_height: u32) -> ConfiguredActivationHeights {
    ConfiguredActivationHeights {
        before_overwinter: Some(1),
        overwinter: Some(1),
        sapling: Some(1),
        blossom: Some(1),
        heartwood: Some(1),
        canopy: Some(1),
        nu5: Some(1),
        nu6: Some(1),
        nu6_1: Some(1),
        nu6_2: Some(1),
        nu6_3: Some(1),
        nu7: Some(1),
        nu8: Some(nu8_height),
    }
}

/// The record's `upgrades` map for [`regtest`], by the names `-nuparams` users know.
pub fn upgrade_names(nu8_height: u32) -> Vec<(&'static str, u32)> {
    vec![
        ("overwinter", 1),
        ("sapling", 1),
        ("blossom", 1),
        ("heartwood", 1),
        ("canopy", 1),
        ("nu5", 1),
        ("nu6", 1),
        ("nu6_1", 1),
        ("nu6_2", 1),
        ("nu6_3", 1),
        ("nu7", 1),
        ("nu8", nu8_height),
    ]
}

/// A coin a transaction spends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Coin {
    /// Where the coin is.
    pub outpoint: OutPoint,
    /// The coin itself.
    pub output: CreatedOutput,
    /// The height of the block that created it.
    pub height: Height,
    /// Whether a coinbase transaction created it.
    pub coinbase: bool,
    /// Whether an unmined transaction created it, so a mempool sees it as a mempool output.
    pub unmined: bool,
}

impl Coin {
    /// Whether the coin is a PQ coin.
    pub fn is_pq(&self) -> bool {
        matches!(self.output, CreatedOutput::Pq(_))
    }

    /// The coin's value.
    pub fn value(&self) -> Amount<NonNegative> {
        match &self.output {
            CreatedOutput::Legacy(output) => output.value,
            CreatedOutput::Pq(output) => output.value,
        }
    }

    fn utxo(&self) -> Utxo {
        self.output.clone().into_utxo(self.height, self.coinbase)
    }

    fn ordered(&self) -> OrderedUtxo {
        // Index 1 is any non-coinbase position; 0 marks a coinbase output.
        let index = if self.coinbase { 0 } else { 1 };
        match &self.output {
            CreatedOutput::Legacy(output) => OrderedUtxo::new(output.clone(), self.height, index),
            CreatedOutput::Pq(output) => OrderedUtxo::new_pq(*output, self.height, index),
        }
    }
}

/// The outputs `tx` creates, as coins at `height`.
pub fn created_coins(tx: &Transaction, height: Height, unmined: bool) -> Vec<Coin> {
    let hash = tx.hash();
    let legacy = tx.outputs().iter().cloned().map(CreatedOutput::Legacy);
    let pq = tx.pq_outputs().iter().copied().map(CreatedOutput::Pq);
    legacy
        .chain(pq)
        .enumerate()
        .map(|(index, output)| Coin {
            outpoint: OutPoint {
                hash,
                index: u32::try_from(index).expect("fewer than 2^32 outputs"),
            },
            output,
            height,
            coinbase: tx.is_coinbase(),
            unmined,
        })
        .collect()
}

/// What stock Zakura answered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Zakura accepted the transaction.
    Accept {
        /// The fee Zakura read, if the transaction pays one.
        fee: Option<i64>,
        /// The transaction's legacy, P2SH and PQ signature operations (block context).
        sigops: u32,
    },
    /// Zakura rejected the transaction with this error.
    Reject(String),
}

impl Verdict {
    /// Whether Zakura accepted.
    pub fn accepted(&self) -> bool {
        matches!(self, Verdict::Accept { .. })
    }

    /// `"accept"` or `"reject"`, as records spell it.
    pub fn word(&self) -> &'static str {
        if self.accepted() {
            "accept"
        } else {
            "reject"
        }
    }
}

type State = BoxCloneService<zakura_state::Request, zakura_state::Response, BoxError>;
type Pool = BoxCloneService<mempool::Request, mempool::Response, BoxError>;

/// The one runtime every verification runs on. Zakura's batch verifiers spawn their workers
/// on the runtime of their first request, so a runtime per call would strand them.
fn runtime() -> &'static tokio::runtime::Runtime {
    static RUNTIME: std::sync::OnceLock<tokio::runtime::Runtime> = std::sync::OnceLock::new();
    RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("the verification runtime starts")
    })
}

/// Verifies `tx` as a transaction of a block at `height` that spends `coins`, as Zakura's
/// block verifier asks its transaction verifier.
pub fn verify_in_block(
    network: &Network,
    tx: &Transaction,
    coins: &[Coin],
    height: Height,
) -> Verdict {
    let state: State =
        BoxCloneService::new(service_fn(|request: zakura_state::Request| async move {
            Err::<zakura_state::Response, BoxError>(
                format!("the block context answers no state request: {request:?}").into(),
            )
        }));
    let (_, pool_rx) = oneshot::channel::<Pool>();
    let verifier = Verifier::new(network, state, pool_rx);
    let known: HashMap<OutPoint, OrderedUtxo> = coins
        .iter()
        .map(|coin| (coin.outpoint, coin.ordered()))
        .collect();
    let request = Request::Block {
        transaction_id: tx.unmined_id(),
        transaction: Arc::new(tx.clone()).into(),
        known_utxos: Arc::new(known),
        parent_utxos: Arc::new(HashMap::new()),
        known_outpoint_hashes: Arc::new(HashSet::new()),
        height,
        time: DateTime::<Utc>::from_timestamp(i64::from(MEDIAN_TIME_PAST) + 600, 0)
            .expect("a valid time"),
    };
    match runtime().block_on(verifier.oneshot(request)) {
        Ok(response) => Verdict::Accept {
            fee: response.miner_fee().map(i64::from),
            sigops: response.sigops(),
        },
        Err(error) => Verdict::Reject(error.to_string()),
    }
}

/// A Zakura mempool at a tip: the transaction verifier in mempool context, with chain coins
/// from the builder, and Zakura's mempool storage for the package rules.
pub struct Mempool {
    network: Network,
    height: Height,
    chain: HashMap<OutPoint, Utxo>,
    storage: zakura_mempool::storage::Storage<String>,
    created: HashMap<OutPoint, CreatedOutput>,
}

impl Mempool {
    /// An empty mempool whose next block is at `height`, over the chain coins `coins`.
    pub fn new(network: &Network, height: Height, coins: &[Coin]) -> Self {
        Self {
            network: network.clone(),
            height,
            chain: coins
                .iter()
                .filter(|coin| !coin.unmined)
                .map(|coin| (coin.outpoint, coin.utxo()))
                .collect(),
            storage: zakura_mempool::storage::Storage::new(&Default::default()),
            created: HashMap::new(),
        }
    }

    /// Verifies `tx` and inserts it, as Zakura's mempool does for a transaction a peer sends.
    pub fn submit(&mut self, tx: &Transaction) -> Verdict {
        let chain = Arc::new(self.chain.clone());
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
                        S::BestChainNextMedianTimePast(DateTime32::from(MEDIAN_TIME_PAST))
                    }
                    other => return Err(format!("unexpected state request {other:?}").into()),
                })
            }
        }));
        let created = Arc::new(self.created.clone());
        let pool: Pool = BoxCloneService::new(service_fn(move |request| {
            let created = created.clone();
            async move {
                match request {
                    mempool::Request::AwaitOutput(outpoint) => match created.get(&outpoint) {
                        Some(output) => Ok(mempool::Response::UnspentOutput(output.clone())),
                        None => Err(Box::new(mempool::OutputNotInPool) as BoxError),
                    },
                    other => Err(format!("unexpected mempool request {other:?}").into()),
                }
            }
        }));
        let (pool_tx, pool_rx) = oneshot::channel();
        let _ = pool_tx.send(pool);
        let verifier = Verifier::new(&self.network, state, pool_rx);
        let request = Request::Mempool {
            transaction: UnminedTx::from(tx.clone()),
            height: self.height,
        };
        let response = match runtime().block_on(async {
            // The verifier reads its mempool service from the setup channel on first use.
            tokio::task::yield_now().await;
            verifier.oneshot(request).await
        }) {
            Ok(response) => response,
            Err(error) => return Verdict::Reject(error.to_string()),
        };
        let Response::Mempool {
            transaction,
            spent_mempool_outpoints,
        } = response
        else {
            unreachable!("a mempool request has a mempool response");
        };
        let fee = i64::from(transaction.miner_fee);
        let now = zakura_mempool::Instant::now();
        let time =
            DateTime::<Utc>::from_timestamp(i64::from(MEDIAN_TIME_PAST), 0).expect("a valid time");
        match self.storage.insert(
            transaction,
            spent_mempool_outpoints,
            Some(self.height),
            now,
            time,
        ) {
            Ok(_) => {
                for coin in created_coins(tx, self.height, true) {
                    self.created.insert(coin.outpoint, coin.output);
                }
                Verdict::Accept {
                    fee: Some(fee),
                    sigops: 0,
                }
            }
            Err(error) => Verdict::Reject(error.to_string()),
        }
    }
}

/// The block limit Zakura's block verifier applies to the sum of its transactions'
/// signature operations.
pub const MAX_BLOCK_SIGOPS: u32 = zakura_consensus::MAX_BLOCK_SIGOPS;

/// The most bytes Zakura accepts in a block.
pub const MAX_BLOCK_BYTES: u64 = zakura_chain::block::MAX_BLOCK_BYTES;

/// The legacy coin `script` of `value` at `outpoint`, mined at `height`.
pub fn legacy_coin(outpoint: OutPoint, value: i64, script: &[u8], height: Height) -> Coin {
    Coin {
        outpoint,
        output: CreatedOutput::Legacy(transparent::Output::new(
            value.try_into().expect("a valid amount"),
            transparent::Script::new(script),
        )),
        height,
        coinbase: false,
        unmined: false,
    }
}

/// Zakura's miner-fee rule (`miner_fees_are_valid`) for a block at `height` whose coinbase is
/// `coinbase` and whose other transactions pay `fees`. The chain's NSM balance is zero and
/// Regtest has no funding streams, as [`crate::gen`]'s coinbase helpers assume.
pub fn coinbase_error(
    network: &Network,
    height: Height,
    coinbase: &Transaction,
    fees: i64,
) -> Option<String> {
    let subsidy = match block_subsidy(height, network, Some(Amount::zero())) {
        Ok(subsidy) => subsidy,
        Err(error) => return Some(format!("computing the block subsidy: {error}")),
    };
    let fees = match Amount::<NonNegative>::try_from(fees) {
        Ok(fees) => fees,
        Err(error) => return Some(format!("the set's fees: {error}")),
    };
    zakura_consensus::miner_fees_are_valid(
        coinbase,
        height,
        fees,
        subsidy,
        Default::default(),
        network,
    )
    .err()
    .map(|error| error.to_string())
}

/// The NU8 network upgrade, for sighash calls.
pub const NU8: NetworkUpgrade = NetworkUpgrade::Nu8;
