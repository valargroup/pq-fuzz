//! The block crafter (`craft`, `fuzz-plan.md` A.4 tier 3, lane `fz-peer`).
//!
//! zcashd-compat has no `submitblock`, so `nu8-pair` sends crafted blocks to it over P2P.
//! The crafter turns stock Zakura's `getblocktemplate` into a block with another
//! transaction list: it rebuilds the coinbase for the new fees as Zakura's template code
//! does (`zakura-rpc` `TransactionTemplate::new_coinbase`), recomputes the merkle root,
//! the auth data root and `hashBlockCommitments` with zakura-chain, and keeps the null
//! Regtest Equihash solution (`proposal_block_from_template`). Coinbase edits make the
//! blocks of the coinbase cases. Zakura's own verdict comes from its `submitblock`; the
//! crafter reports Zakura's transaction verifier verdicts only as context.

use std::{
    collections::{BTreeMap, HashMap},
    convert::Infallible,
    io::{Read, Write},
    net::TcpStream,
    time::Duration,
};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use zakura_chain::{
    amount::{Amount, NonNegative},
    block::{
        self,
        merkle::{self, AuthDataRoot},
        ChainHistoryBlockTxAuthCommitmentHash, ChainHistoryMmrRootHash, Height,
    },
    parameters::{
        subsidy::{miner_fee_share, V7CoinbaseIssuance},
        testnet::{ConfiguredActivationHeights, ConfiguredLockboxDisbursement, RegtestParameters},
        Network, NetworkUpgrade,
    },
    serialization::{BytesInDisplayOrder, ZcashDeserialize, ZcashDeserializeInto, ZcashSerialize},
    transaction::{self, AuthDigest, LockTime, Transaction, UnminedTxId, WtxId},
    transparent::{self, OutPoint},
    work::{difficulty::CompactDifficulty, equihash::Solution},
};
use zcash_primitives::transaction::{
    builder::{BuildConfig, Builder, V7CoinbaseConfig},
    v7::{LockboxDeposit, LockboxId},
};
use zcash_protocol::value::Zatoshis;
use zcash_transparent::{address::TransparentAddress, pq::ParameterSet};

use crate::{
    gen::{
        script::{pq_lock, push, PqKey, OP_RETURN},
        shielded::NoSaplingProofs,
    },
    record::RecordCoin,
    zakura::{self, Coin},
};

/// A crafter error.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct Error(pub String);

impl Error {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

type Result<T> = std::result::Result<T, Error>;

fn err<E: std::fmt::Display>(what: &'static str) -> impl Fn(E) -> Error {
    move |e| Error(format!("{what}: {e}"))
}

/// A one-time lockbox disbursement both nodes expect at NU6.1 activation.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Disbursement {
    /// The recipient address.
    pub address: String,
    /// Zatoshis.
    pub amount: i64,
}

/// What to build. `nu8-pair` writes it as JSON to `nu8x-craft`'s standard input.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct Request {
    /// Zakura's `getblocktemplate` result. Fetched from `zakura_rpc` when absent.
    pub template: Option<Value>,
    /// Zakura's RPC address (`127.0.0.1:port`), for the template and for the coins the
    /// transactions spend from the chain.
    pub zakura_rpc: Option<String>,
    /// Activation heights by `-nuparams` name, as records spell them.
    pub upgrades: BTreeMap<String, u32>,
    /// The NSM value balance before NU7 (zakurad `initial_nsm_value_balance`).
    pub initial_nsm_value_balance: Option<i64>,
    /// One-time lockbox disbursements (zakurad `lockbox_disbursements`).
    pub lockbox_disbursements: Vec<Disbursement>,
    /// The non-coinbase transactions, raw hex, in block order.
    pub txs: Vec<String>,
    /// Put the template's own transactions first.
    pub keep_template_txs: bool,
    /// Coins the transactions spend from the chain; the rest come from `zakura_rpc`.
    pub coins: Vec<RecordCoin>,
    /// The coinbase.
    pub coinbase: CoinbaseSpec,
    /// The header time; the template's `curtime` when absent.
    pub time: Option<u32>,
    /// Pad the coinbase with a null-data output until the block has this many bytes.
    pub pad_to: Option<u64>,
}

/// The coinbase of a crafted block. By default it is the template's coinbase rebuilt for
/// the block's fees.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct CoinbaseSpec {
    /// Use these bytes, unchanged.
    pub raw: Option<String>,
    /// Keep this coinbase's data and output scripts (a `fz-gen` block-set member 0, which
    /// assumes another chain).
    pub rebuild_from: Option<String>,
    /// Build this version (5, 6 or 7) instead of the template's.
    pub version: Option<u32>,
    /// v7 `coinbaseData`, or the pre-v7 coinbase script's data after the height, hex.
    pub data: Option<String>,
    /// The whole pre-v7 coinbase script, hex: replaces the height and the data.
    pub script: Option<String>,
    /// Added to the miner output after the fees are settled.
    pub miner_delta: i64,
    /// v7: the ZIP 233 removal, taken from the miner output.
    pub zip233_amount: i64,
    /// v7: PQ outputs of these values, taken from the miner output. The miner output goes
    /// when nothing is left in it.
    pub pq_outputs: Vec<i64>,
    /// Outputs added after the template's, as `(script hex, value)`; values come from the
    /// miner output.
    pub extra_outputs: Vec<(String, i64)>,
    /// Template outputs to leave out, by index (the miner output is 0).
    pub drop_outputs: Vec<usize>,
    /// v7: added to `blockHeight`; pre-v7: added to the height in the script.
    pub height_delta: i64,
    /// v7: added to `blockSubsidy` after the build.
    pub subsidy_delta: i64,
    /// v7: added to the first lockbox deposit after the build; a deposit of 0 is removed.
    pub deposit_delta: i64,
    /// v7: an extra lockbox deposit `(id, value)` after the build.
    pub extra_deposit: Option<(u16, i64)>,
    /// v7: added to the coinbase value delta after the build.
    pub coinbase_delta: i64,
    /// Added to `nExpiryHeight`.
    pub expiry_delta: i64,
    /// Where the coinbase goes in the block (0 by default).
    pub position: Option<usize>,
    /// Put a second copy of the coinbase, with other data, after the first.
    pub duplicate: bool,
}

/// One transaction of the crafted block.
#[derive(Clone, Debug, Serialize)]
pub struct TxReport {
    /// The txid, RPC hex.
    pub txid: String,
    /// Zakura's transaction verifier in block context, or `undecodable`.
    pub zakura: String,
    /// Its error, if it rejected.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// The fee Zakura read.
    pub fee: i64,
    /// Zakura's sigop count for it.
    pub sigops: u32,
}

/// The crafted block.
#[derive(Clone, Debug, Serialize)]
pub struct Crafted {
    /// The block, hex.
    pub block: String,
    /// The block hash, RPC hex.
    pub hash: String,
    /// The block height.
    pub height: u32,
    /// Bytes.
    pub bytes: u64,
    /// The header time.
    pub time: u32,
    /// The coinbase, hex.
    pub coinbase: String,
    /// The coinbase txid.
    pub coinbase_txid: String,
    /// The sum of the fees Zakura read from the non-coinbase transactions.
    pub fees: i64,
    /// The non-coinbase transactions, in block order.
    pub txs: Vec<TxReport>,
    /// The sum of Zakura's sigop counts, coinbase included.
    pub sigops: u32,
    /// Roots, RPC hex.
    pub merkle_root: String,
    /// See [`Crafted::merkle_root`].
    pub auth_data_root: String,
    /// See [`Crafted::merkle_root`].
    pub block_commitments_hash: String,
}

/// The parts of a `getblocktemplate` result the crafter reads.
#[derive(Clone, Debug)]
pub struct Template {
    /// Header version.
    pub version: u32,
    /// The height of the block to build.
    pub height: Height,
    /// The parent.
    pub previous: block::Hash,
    /// The history tree root up to the parent.
    pub history_root: ChainHistoryMmrRootHash,
    /// Difficulty bits.
    pub bits: CompactDifficulty,
    /// The template's time.
    pub curtime: u32,
    /// The template's coinbase.
    pub coinbase: Transaction,
    /// The template's transactions and their fees.
    pub txs: Vec<(Vec<u8>, i64)>,
}

fn hex_field<'a>(value: &'a Value, path: &[&str]) -> Result<&'a str> {
    let mut at = value;
    for key in path {
        at = &at[*key];
    }
    at.as_str()
        .ok_or_else(|| Error::new(format!("template field {} is missing", path.join("."))))
}

fn u32_field(value: &Value, key: &str) -> Result<u32> {
    value[key]
        .as_u64()
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| Error::new(format!("template field {key} is missing")))
}

impl Template {
    /// Reads Zakura's `getblocktemplate` result.
    pub fn parse(value: &Value) -> Result<Self> {
        use hex::FromHex;
        let coinbase = hex::decode(hex_field(value, &["coinbasetxn", "data"])?)
            .map_err(err("coinbase hex"))?;
        let mut txs = Vec::new();
        for tx in value["transactions"].as_array().into_iter().flatten() {
            let raw = hex::decode(tx["data"].as_str().unwrap_or_default())
                .map_err(err("template transaction hex"))?;
            txs.push((raw, tx["fee"].as_i64().unwrap_or(0)));
        }
        Ok(Self {
            version: u32_field(value, "version")?,
            height: Height(u32_field(value, "height")?),
            previous: block::Hash::from_hex(hex_field(value, &["previousblockhash"])?)
                .map_err(err("previousblockhash"))?,
            history_root: ChainHistoryMmrRootHash::from_hex(hex_field(
                value,
                &["defaultroots", "chainhistoryroot"],
            )?)
            .map_err(err("chainhistoryroot"))?,
            bits: CompactDifficulty::from_hex(hex_field(value, &["bits"])?).map_err(err("bits"))?,
            curtime: u32_field(value, "curtime")?,
            coinbase: coinbase
                .zcash_deserialize_into()
                .map_err(err("the template coinbase"))?,
            txs,
        })
    }

    /// The fees of the template's own transactions.
    pub fn fees(&self) -> i64 {
        self.txs.iter().map(|(_, fee)| fee).sum()
    }
}

/// The Regtest network a pair runs, from `-nuparams` names.
pub fn network(
    upgrades: &BTreeMap<String, u32>,
    initial_nsm: Option<i64>,
    disbursements: &[Disbursement],
) -> Result<Network> {
    let at = |name: &str| upgrades.get(name).copied();
    let heights = ConfiguredActivationHeights {
        before_overwinter: Some(1),
        overwinter: at("overwinter"),
        sapling: at("sapling"),
        blossom: at("blossom"),
        heartwood: at("heartwood"),
        canopy: at("canopy"),
        nu5: at("nu5"),
        nu6: at("nu6"),
        nu6_1: at("nu6_1"),
        nu6_2: at("nu6_2"),
        nu6_3: at("nu6_3"),
        nu7: at("nu7"),
        nu8: at("nu8"),
    };
    let mut parameters = RegtestParameters::from(heights);
    if let Some(nsm) = initial_nsm {
        parameters.initial_nsm_value_balance =
            Some(Amount::try_from(nsm).map_err(err("initial NSM balance"))?);
    }
    if !disbursements.is_empty() {
        parameters.lockbox_disbursements = Some(
            disbursements
                .iter()
                .map(|d| {
                    Ok(ConfiguredLockboxDisbursement {
                        address: d.address.clone(),
                        amount: Amount::try_from(d.amount).map_err(err("disbursement"))?,
                    })
                })
                .collect::<Result<_>>()?,
        );
    }
    Ok(Network::new_regtest(parameters))
}

/// A minimal JSON-RPC client for stock zakurad, which needs no authentication on a pair.
pub fn rpc(address: &str, method: &str, params: Value) -> Result<Value> {
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).to_string();
    let mut stream = TcpStream::connect(address).map_err(err("connecting to zakurad"))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(120)))
        .map_err(err("socket"))?;
    write!(
        stream,
        "POST / HTTP/1.1\r\nHost: {address}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .map_err(err("writing to zakurad"))?;
    let mut response = Vec::new();
    stream
        .read_to_end(&mut response)
        .map_err(err("reading from zakurad"))?;
    let text = String::from_utf8_lossy(&response);
    let (head, body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| Error::new("zakurad sent no HTTP body"))?;
    let body = if head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        dechunk(body)
    } else {
        body.to_string()
    };
    let reply: Value = serde_json::from_str(&body).map_err(err("zakurad's reply"))?;
    if !reply["error"].is_null() {
        return Err(Error::new(format!("zakurad {method}: {}", reply["error"])));
    }
    Ok(reply["result"].clone())
}

fn dechunk(body: &str) -> String {
    let mut out = String::new();
    let mut rest = body;
    while let Some((size, after)) = rest.split_once("\r\n") {
        let Ok(size) = usize::from_str_radix(size.trim(), 16) else {
            break;
        };
        if size == 0 || after.len() < size {
            break;
        }
        out.push_str(&after[..size]);
        rest = after[size..].trim_start_matches("\r\n");
    }
    out
}

/// The txid and auth digest of raw transaction bytes, in internal byte order. Zakura's
/// parser goes first; Common's reads what Zakura refuses (such as a coinbase whose script
/// holds no height), so a crafted block can carry it.
pub fn ids(raw: &[u8]) -> Result<(transaction::Hash, Option<AuthDigest>)> {
    if let Ok(tx) = Transaction::zcash_deserialize(raw) {
        return Ok((tx.hash(), tx.auth_digest()));
    }
    let branch = (raw.len() >= 12 && raw[3] & 0x80 != 0 && (raw[0] & 0x7f) >= 5)
        .then(|| u32::from_le_bytes(raw[8..12].try_into().expect("four bytes")))
        .ok_or_else(|| Error::new("neither Zakura nor Common decodes the transaction"))?;
    let branch = zcash_protocol::consensus::BranchId::try_from(branch)
        .map_err(err("the transaction's branch ID"))?;
    let tx = zcash_primitives::transaction::Transaction::read(raw, branch)
        .map_err(err("neither Zakura nor Common decodes the transaction"))?;
    let txid: [u8; 32] = *tx.txid().as_ref();
    let auth: [u8; 32] = tx
        .auth_commitment()
        .as_ref()
        .try_into()
        .map_err(err("auth digest"))?;
    Ok((transaction::Hash(txid), Some(AuthDigest(auth))))
}

/// The coins `tx` spends that `known` lacks.
fn spent(tx: &Transaction) -> Vec<OutPoint> {
    tx.inputs()
        .iter()
        .filter_map(transparent::Input::outpoint)
        .chain(tx.pq_inputs().iter().map(|input| input.outpoint))
        .collect()
}

fn record_coin(coin: &RecordCoin) -> Result<Coin> {
    let (txid, index) = coin
        .outpoint
        .split_once(':')
        .ok_or_else(|| Error::new(format!("bad outpoint {}", coin.outpoint)))?;
    let outpoint = OutPoint {
        hash: txid.parse().map_err(err("outpoint txid"))?,
        index: index.parse().map_err(err("outpoint index"))?,
    };
    let entry = hex::decode(&coin.entry).map_err(err("coin entry"))?;
    let value = Amount::try_from(coin.value).map_err(err("coin value"))?;
    let output = match coin.kind.as_str() {
        "pq" => {
            let entry: [u8; 34] = entry
                .try_into()
                .map_err(|_| Error::new("a PQ coin entry has 34 bytes"))?;
            let lock = transparent::PqLock::from_lookup_key(&entry)
                .ok_or_else(|| Error::new("bad PQ coin entry"))?;
            transparent::CreatedOutput::Pq(transparent::PqOutput { value, lock })
        }
        _ => transparent::CreatedOutput::Legacy(transparent::Output::new(
            value,
            transparent::Script::new(&entry),
        )),
    };
    Ok(Coin {
        outpoint,
        output,
        height: Height(coin.height),
        coinbase: coin.coinbase,
        unmined: coin.unmined,
    })
}

/// Fetches the coins at `outpoints` from zakurad: each parent's raw bytes and height.
fn fetch_coins(address: &str, outpoints: &[OutPoint], tip: Height) -> Result<Vec<Coin>> {
    let mut parents: HashMap<transaction::Hash, Vec<Coin>> = HashMap::new();
    let mut out = Vec::new();
    for outpoint in outpoints {
        if !parents.contains_key(&outpoint.hash) {
            let tx = rpc(
                address,
                "getrawtransaction",
                json!([outpoint.hash.to_string(), 1]),
            )?;
            let raw =
                hex::decode(tx["hex"].as_str().unwrap_or_default()).map_err(err("parent hex"))?;
            let parent: Transaction = raw.zcash_deserialize_into().map_err(err("parent"))?;
            let height = tx["height"]
                .as_u64()
                .and_then(|h| u32::try_from(h).ok())
                .filter(|h| *h != u32::MAX);
            let coins =
                zakura::created_coins(&parent, height.map_or(tip, Height), height.is_none());
            parents.insert(outpoint.hash, coins);
        }
        if let Some(coin) = parents[&outpoint.hash]
            .iter()
            .find(|coin| coin.outpoint == *outpoint)
        {
            out.push(coin.clone());
        }
    }
    Ok(out)
}

fn zats(value: i64) -> Result<Zatoshis> {
    u64::try_from(value)
        .ok()
        .and_then(|v| Zatoshis::from_u64(v).ok())
        .ok_or_else(|| Error::new(format!("{value} is not a valid amount")))
}

fn amount(value: i64) -> Result<Amount<NonNegative>> {
    Amount::try_from(value).map_err(|e| Error::new(format!("{value}: {e}")))
}

/// The pre-v7 coinbase script data after the height, or the v7 `coinbaseData`.
fn coinbase_data(tx: &Transaction) -> Vec<u8> {
    if let Some(bundle) = tx.v7_coinbase() {
        return bundle.coinbase_data().to_vec();
    }
    match tx.inputs().first() {
        Some(transparent::Input::Coinbase { data, .. }) => data.clone(),
        _ => Vec::new(),
    }
}

/// The address a P2PKH or P2SH script pays, for Common's builder.
fn address_of(script: &[u8]) -> Option<TransparentAddress> {
    match script {
        [0x76, 0xa9, 0x14, hash @ .., 0x88, 0xac] if hash.len() == 20 => Some(
            TransparentAddress::PublicKeyHash(hash.try_into().expect("20 bytes")),
        ),
        [0xa9, 0x14, hash @ .., 0x87] if hash.len() == 20 => Some(TransparentAddress::ScriptHash(
            hash.try_into().expect("20 bytes"),
        )),
        _ => None,
    }
}

/// The null-data payload of an `OP_RETURN <push>` script.
fn null_data(script: &[u8]) -> Option<Vec<u8>> {
    let (&op, rest) = script.split_first()?;
    if op != OP_RETURN {
        return None;
    }
    let (&len, rest) = rest.split_first()?;
    match len {
        0 if rest.is_empty() => Some(Vec::new()),
        1..=75 if rest.len() == len as usize => Some(rest.to_vec()),
        0x4c => rest.split_first().map(|(_, data)| data.to_vec()),
        0x4d if rest.len() >= 2 => Some(rest[2..].to_vec()),
        _ => None,
    }
}

/// The default PQ coinbase output lock: a single-key lock of seed 1.
fn default_pq_commitment() -> Result<[u8; 32]> {
    let body = PqKey::from_seed(1)
        .single_body()
        .map_err(|e| Error::new(e.to_string()))?;
    Ok(pq_lock(&body).commitment)
}

/// Builds the block's coinbase.
fn coinbase(
    network: &Network,
    template: &Template,
    fees: i64,
    spec: &CoinbaseSpec,
) -> Result<Vec<u8>> {
    if let Some(raw) = &spec.raw {
        return hex::decode(raw).map_err(err("coinbase hex"));
    }
    let height = template.height;
    let base = &template.coinbase;
    let from = spec
        .rebuild_from
        .as_deref()
        .map(|raw| {
            hex::decode(raw)
                .map_err(err("rebuild_from hex"))?
                .zcash_deserialize_into::<Transaction>()
                .map_err(err("rebuild_from"))
        })
        .transpose()?;
    let fee_amount = amount(fees)?;
    let share =
        |f: i64| -> Result<i64> { Ok(i64::from(miner_fee_share(height, network, amount(f)?))) };
    let version = spec.version.unwrap_or_else(|| base.version());
    // Common's v7 builder refuses an unbalanced coinbase, so a v7 miner delta is an edit
    // after the build.
    let pre_v7_delta = if version >= 7 { 0 } else { spec.miner_delta };
    let delta = share(fees)? - share(template.fees())? + pre_v7_delta;
    // The template's outputs, with the miner output first (`new_coinbase`).
    let mut outputs: Vec<(Vec<u8>, i64)> = base
        .outputs()
        .iter()
        .map(|o| (o.lock_script.as_raw_bytes().to_vec(), i64::from(o.value)))
        .collect();
    if let Some(from) = &from {
        if let (Some(first), Some(script)) = (outputs.first_mut(), from.outputs().first()) {
            first.0 = script.lock_script.as_raw_bytes().to_vec();
        }
    }
    let template_miner = outputs.first().map_or(0, |o| o.1);
    let mut taken = spec.zip233_amount + spec.pq_outputs.iter().sum::<i64>();
    for index in spec.drop_outputs.iter().rev() {
        if *index < outputs.len() {
            let (_, value) = outputs.remove(*index);
            if *index != 0 {
                taken -= value;
            }
        }
    }
    for (script, value) in &spec.extra_outputs {
        outputs.push((hex::decode(script).map_err(err("extra output"))?, *value));
        taken += value;
    }
    if let Some(miner) = outputs
        .first_mut()
        .filter(|_| !spec.drop_outputs.contains(&0))
    {
        miner.1 += delta - taken;
        if miner.1 == 0 && !spec.pq_outputs.is_empty() {
            outputs.remove(0);
        }
    }
    let data = match &spec.data {
        Some(hex) => hex::decode(hex).map_err(err("coinbase data"))?,
        None => coinbase_data(from.as_ref().unwrap_or(base)),
    };
    let tx = if version >= 7 {
        // The subsidy: the template's bundle, or the template's miner output less its fee
        // share (Regtest pays no funding streams).
        let (subsidy, deposits) = match base.v7_coinbase() {
            Some(bundle) => (
                i64::from(bundle.block_subsidy()),
                Some(bundle.lockbox_deposits().to_vec()),
            ),
            None => (template_miner - share(template.fees())?, None),
        };
        let issuance = V7CoinbaseIssuance::new(height, network, amount(subsidy)?, fee_amount)
            .map_err(err("coinbase issuance"))?;
        let deposits = deposits.unwrap_or(issuance.lockbox_deposits);
        let deposits = deposits
            .iter()
            .map(|d| {
                Ok(LockboxDeposit {
                    lockbox_id: LockboxId::new(d.lockbox_id.id())
                        .ok_or_else(|| Error::new("bad lockbox id"))?,
                    value: zats(i64::from(d.value))?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let mut config = V7CoinbaseConfig::new(zats(subsidy)?, deposits, zats(fees)?);
        config.coinbase_data = data;
        let mut builder = Builder::new(
            network.clone(),
            zcash_protocol::consensus::BlockHeight::from(height.0),
            BuildConfig::V7Coinbase(config),
        );
        for (script, value) in &outputs {
            if let Some(address) = address_of(script) {
                builder
                    .add_transparent_output(&address, zats(*value)?)
                    .map_err(|e| Error::new(format!("coinbase output: {e:?}")))?;
            } else if let Some(payload) = null_data(script).filter(|_| *value == 0) {
                builder
                    .add_transparent_null_data_output::<Infallible>(&payload)
                    .map_err(|e| Error::new(format!("coinbase null data: {e:?}")))?;
            } else {
                return Err(Error::new(format!(
                    "the v7 coinbase builder cannot pay script {}",
                    hex::encode(script)
                )));
            }
        }
        if !spec.pq_outputs.is_empty() {
            let commitment = default_pq_commitment()?;
            for value in &spec.pq_outputs {
                builder
                    .add_transparent_pq_output::<Infallible>(
                        ParameterSet::Bonsai,
                        &commitment,
                        zats(*value)?,
                    )
                    .map_err(|e| Error::new(format!("coinbase PQ output: {e:?}")))?;
            }
        }
        if spec.zip233_amount != 0 {
            builder.set_zip233_amount(zats(spec.zip233_amount)?);
        }
        let built = builder
            .build_coinbase(rand_10::rng(), &NoSaplingProofs, &NoSaplingProofs)
            .map_err(
                |e: zcash_primitives::transaction::builder::Error<Infallible>| {
                    Error::new(format!("building the v7 coinbase: {e:?}"))
                },
            )?;
        let mut bytes = Vec::new();
        built
            .transaction()
            .write(&mut bytes)
            .map_err(err("writing the coinbase"))?;
        let mut tx: Transaction = bytes
            .zcash_deserialize_into()
            .map_err(err("Zakura cannot decode the v7 coinbase"))?;
        edit_v7(&mut tx, spec)?;
        tx
    } else {
        let script_height =
            Height(u32::try_from(i64::from(height.0) + spec.height_delta).map_err(err("height"))?);
        let inputs = vec![transparent::Input::Coinbase {
            height: script_height,
            data,
            sequence: u32::MAX,
        }];
        let outputs = outputs
            .iter()
            .map(|(script, value)| {
                Ok(transparent::Output::new(
                    amount(*value)?,
                    transparent::Script::new(script),
                ))
            })
            .collect::<Result<Vec<_>>>()?;
        let expiry_height =
            Height(u32::try_from(i64::from(height.0) + spec.expiry_delta).map_err(err("expiry"))?);
        let network_upgrade = NetworkUpgrade::current(network, height);
        match version {
            5 => Transaction::V5 {
                network_upgrade,
                lock_time: LockTime::unlocked(),
                expiry_height,
                inputs,
                outputs,
                sapling_shielded_data: None,
                orchard_shielded_data: None,
            },
            6 => Transaction::V6 {
                network_upgrade,
                lock_time: LockTime::unlocked(),
                expiry_height,
                inputs,
                outputs,
                sapling_shielded_data: None,
                orchard_shielded_data: None,
                ironwood_shielded_data: None,
            },
            other => return Err(Error::new(format!("cannot build a v{other} coinbase"))),
        }
    };
    let bytes = tx.zcash_serialize_to_vec().map_err(err("coinbase"))?;
    match &spec.script {
        Some(script) => replace_coinbase_script(
            &bytes,
            &hex::decode(script).map_err(err("coinbase script"))?,
        ),
        None => Ok(bytes),
    }
}

/// Offset of the coinbase script length in a v5 or v6 coinbase: header, version group,
/// branch, lock time and expiry (20 bytes), one input (1), the null prevout (36).
const PRE_V7_SCRIPT_LEN_AT: usize = 57;

/// Replaces the coinbase script of a serialized v5 or v6 coinbase.
fn replace_coinbase_script(tx: &[u8], script: &[u8]) -> Result<Vec<u8>> {
    let version = tx.first().copied().unwrap_or(0) & 0x7f;
    let old = usize::from(*tx.get(PRE_V7_SCRIPT_LEN_AT).unwrap_or(&0xff));
    if !(5..=6).contains(&version) || old >= 0xfd || script.len() >= 0xfd {
        return Err(Error::new(
            "only a v5 or v6 coinbase script under 253 bytes can be replaced",
        ));
    }
    let mut out = tx[..PRE_V7_SCRIPT_LEN_AT].to_vec();
    out.push(u8::try_from(script.len()).expect("checked above"));
    out.extend_from_slice(script);
    out.extend_from_slice(&tx[PRE_V7_SCRIPT_LEN_AT + 1 + old..]);
    Ok(out)
}

/// Applies the edits that make a v7 coinbase disagree with its block.
fn edit_v7(tx: &mut Transaction, spec: &CoinbaseSpec) -> Result<()> {
    let Transaction::V7 {
        v7_fields,
        expiry_height,
        outputs,
        ..
    } = tx
    else {
        return Err(Error::new("not a v7 transaction"));
    };
    expiry_height.0 =
        u32::try_from(i64::from(expiry_height.0) + spec.expiry_delta).map_err(err("expiry"))?;
    if spec.miner_delta != 0 {
        if let Some(miner) = outputs.first_mut() {
            miner.value = amount(i64::from(miner.value) + spec.miner_delta)?;
        }
    }
    v7_fields.value_deltas.coinbase = (v7_fields.value_deltas.coinbase
        + Amount::try_from(spec.coinbase_delta).map_err(err("coinbase delta"))?)
    .map_err(err("coinbase delta"))?;
    let edits = spec.height_delta != 0
        || spec.subsidy_delta != 0
        || spec.deposit_delta != 0
        || spec.extra_deposit.is_some();
    if !edits {
        return Ok(());
    }
    let bundle = v7_fields
        .coinbase
        .as_ref()
        .ok_or_else(|| Error::new("no coinbase bundle"))?;
    let mut deposits = bundle.lockbox_deposits().to_vec();
    if spec.deposit_delta != 0 {
        if let Some(first) = deposits.first_mut() {
            let value = i64::from(first.value) + spec.deposit_delta;
            if value == 0 {
                deposits.remove(0);
            } else {
                first.value = amount(value)?;
            }
        }
    }
    if let Some((id, value)) = spec.extra_deposit {
        deposits.push(transaction::v7::LockboxDeposit {
            lockbox_id: transaction::v7::LockboxId::new(u32::from(id)),
            value: amount(value)?,
        });
        deposits.sort_by_key(|d| d.lockbox_id);
    }
    let height = Height(
        u32::try_from(i64::from(bundle.height().0) + spec.height_delta).map_err(err("height"))?,
    );
    let subsidy = amount(i64::from(bundle.block_subsidy()) + spec.subsidy_delta)?;
    v7_fields.coinbase = Some(
        transaction::v7::CoinbaseBundle::new(
            height,
            subsidy,
            deposits,
            bundle.coinbase_data().to_vec(),
            bundle.miner_poll().cloned(),
        )
        .map_err(err("coinbase bundle"))?,
    );
    Ok(())
}

/// Adds a zero-value `OP_RETURN` output to `coinbase` so that the block is `target` bytes.
fn pad(coinbase: &[u8], block_bytes: u64, target: u64) -> Result<Vec<u8>> {
    let tx: Transaction = coinbase
        .zcash_deserialize_into()
        .map_err(err("padding needs a coinbase Zakura decodes"))?;
    let base = block_bytes;
    let mut len = 0usize;
    for _ in 0..16 {
        let mut padded = tx.clone();
        let mut script = vec![OP_RETURN];
        script.extend(push(&vec![0x5a; len]));
        padded.outputs_mut().push(transparent::Output::new(
            Amount::zero(),
            transparent::Script::new(&script),
        ));
        let bytes = padded.zcash_serialize_to_vec().map_err(err("padding"))?;
        let have = base - coinbase.len() as u64 + bytes.len() as u64;
        if have == target {
            return Ok(bytes);
        }
        let next = len as i64 + target as i64 - have as i64;
        if next < 0 {
            return Err(Error::new(format!(
                "a {base}-byte block cannot be padded to {target} bytes: a null-data output \
                 adds at least 11"
            )));
        }
        len = if next as usize == len {
            len + 1
        } else {
            next as usize
        };
    }
    Err(Error::new(format!(
        "no null-data length makes a {target}-byte block"
    )))
}

/// Writes a CompactSize.
fn compact_size(n: u64, out: &mut Vec<u8>) {
    match n {
        0..=0xfc => out.push(n as u8),
        0xfd..=0xffff => {
            out.push(0xfd);
            out.extend_from_slice(&(n as u16).to_le_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(0xfe);
            out.extend_from_slice(&(n as u32).to_le_bytes());
        }
        _ => {
            out.push(0xff);
            out.extend_from_slice(&n.to_le_bytes());
        }
    }
}

/// Builds the block for `request`.
pub fn craft(request: &Request) -> Result<Crafted> {
    let template_value = match (&request.template, &request.zakura_rpc) {
        (Some(template), _) => template.clone(),
        (None, Some(address)) => rpc(address, "getblocktemplate", json!([]))?,
        (None, None) => return Err(Error::new("give a template or zakura_rpc")),
    };
    let template = Template::parse(&template_value)?;
    let network = network(
        &request.upgrades,
        request.initial_nsm_value_balance,
        &request.lockbox_disbursements,
    )?;
    let height = template.height;
    let mut raws: Vec<Vec<u8>> = Vec::new();
    let mut declared: Vec<Option<i64>> = Vec::new();
    if request.keep_template_txs {
        for (raw, fee) in &template.txs {
            raws.push(raw.clone());
            declared.push(Some(*fee));
        }
    }
    for hex_tx in &request.txs {
        raws.push(hex::decode(hex_tx).map_err(err("transaction hex"))?);
        declared.push(None);
    }
    // Coins: the request's, then those earlier transactions in the block create, then
    // zakurad's.
    let mut known: HashMap<OutPoint, Coin> = HashMap::new();
    for coin in &request.coins {
        let coin = record_coin(coin)?;
        known.insert(coin.outpoint, coin);
    }
    let decoded: Vec<Option<Transaction>> = raws
        .iter()
        .map(|raw| Transaction::zcash_deserialize(&raw[..]).ok())
        .collect();
    if let Some(address) = &request.zakura_rpc {
        let in_block: std::collections::HashSet<transaction::Hash> =
            decoded.iter().flatten().map(Transaction::hash).collect();
        let wanted: Vec<OutPoint> = decoded
            .iter()
            .flatten()
            .flat_map(spent)
            .filter(|outpoint| !known.contains_key(outpoint) && !in_block.contains(&outpoint.hash))
            .collect();
        for coin in fetch_coins(address, &wanted, height)? {
            known.insert(coin.outpoint, coin);
        }
    }
    let mut reports = Vec::new();
    let mut fees = 0i64;
    let mut sigops = 0u32;
    for ((raw, tx), declared) in raws.iter().zip(&decoded).zip(&declared) {
        let (txid, _) = ids(raw)?;
        let Some(tx) = tx else {
            reports.push(TxReport {
                txid: txid.to_string(),
                zakura: "undecodable".into(),
                error: Some("Zakura does not decode it".into()),
                fee: 0,
                sigops: 0,
            });
            continue;
        };
        let coins: Vec<Coin> = spent(tx)
            .iter()
            .filter_map(|outpoint| known.get(outpoint).cloned())
            .collect();
        let verdict = zakura::verify_in_block(&network, tx, &coins, height);
        let (word, error, fee, count) = match &verdict {
            zakura::Verdict::Accept { fee, sigops } => ("accept", None, fee.unwrap_or(0), *sigops),
            zakura::Verdict::Reject(e) => ("reject", Some(e.clone()), 0, 0),
        };
        let fee = declared.unwrap_or(fee);
        fees += fee;
        sigops += count;
        reports.push(TxReport {
            txid: txid.to_string(),
            zakura: word.into(),
            error,
            fee,
            sigops: count,
        });
        for coin in zakura::created_coins(tx, height, false) {
            known.insert(coin.outpoint, coin);
        }
    }
    let mut coinbase = coinbase(&network, &template, fees, &request.coinbase)?;
    if let Ok(tx) = Transaction::zcash_deserialize(&coinbase[..]) {
        if let zakura::Verdict::Accept { sigops: count, .. } =
            zakura::verify_in_block(&network, &tx, &[], height)
        {
            sigops += count;
        }
    }
    let time = request.time.unwrap_or(template.curtime);
    let assemble = |coinbase: &[u8]| -> Result<(Vec<u8>, Roots)> {
        let mut txs = raws.clone();
        let position = request.coinbase.position.unwrap_or(0).min(txs.len());
        txs.insert(position, coinbase.to_vec());
        if request.coinbase.duplicate {
            let mut second = request.coinbase.clone();
            second.duplicate = false;
            second.data = Some(hex::encode(b"nu8x-craft second coinbase"));
            let other = self::coinbase(&network, &template, fees, &second)?;
            txs.insert(position + 1, other);
        }
        assemble(&template, &network, time, &txs)
    };
    let (mut block, mut roots) = assemble(&coinbase)?;
    if let Some(target) = request.pad_to {
        coinbase = pad(&coinbase, block.len() as u64, target)?;
        (block, roots) = assemble(&coinbase)?;
    }
    let (coinbase_txid, _) = ids(&coinbase)?;
    use hex::ToHex;
    Ok(Crafted {
        bytes: block.len() as u64,
        hash: block_hash(&block)?.to_string(),
        block: hex::encode(&block),
        height: height.0,
        time,
        coinbase: hex::encode(&coinbase),
        coinbase_txid: coinbase_txid.to_string(),
        fees,
        txs: reports,
        sigops,
        merkle_root: roots.merkle.encode_hex(),
        auth_data_root: roots.auth_data.encode_hex(),
        block_commitments_hash: roots.commitments.encode_hex(),
    })
}

/// The roots a crafted header commits to.
struct Roots {
    merkle: merkle::Root,
    auth_data: AuthDataRoot,
    commitments: ChainHistoryBlockTxAuthCommitmentHash,
}

/// The block of `txs`, as `proposal_block_from_template` lays it out: the template's
/// version, parent and bits, the recomputed roots, `time`, a zero nonce and the network's
/// null solution.
fn assemble(
    template: &Template,
    network: &Network,
    time: u32,
    txs: &[Vec<u8>],
) -> Result<(Vec<u8>, Roots)> {
    let ids: Vec<UnminedTxId> = txs
        .iter()
        .map(|raw| {
            let (id, auth) = ids(raw)?;
            Ok(match auth {
                Some(auth_digest) => UnminedTxId::Witnessed(WtxId { id, auth_digest }),
                None => UnminedTxId::Legacy(id),
            })
        })
        .collect::<Result<_>>()?;
    let merkle_root: merkle::Root = ids.iter().copied().collect();
    let auth_data_root: AuthDataRoot = ids.iter().copied().collect();
    let commitments = ChainHistoryBlockTxAuthCommitmentHash::from_commitments(
        &template.history_root,
        &auth_data_root,
    );
    let commitment_bytes = match NetworkUpgrade::current(network, template.height) {
        NetworkUpgrade::Canopy => template.history_root.bytes_in_serialized_order(),
        _ => commitments.bytes_in_serialized_order(),
    };
    let header = block::Header {
        version: template.version,
        previous_block_hash: template.previous,
        merkle_root,
        commitment_bytes: commitment_bytes.into(),
        time: DateTime::<Utc>::from_timestamp(i64::from(time), 0)
            .ok_or_else(|| Error::new("bad time"))?,
        difficulty_threshold: template.bits,
        nonce: [0; 32].into(),
        solution: Solution::for_proposal_for_network(network),
    };
    let mut out = header.zcash_serialize_to_vec().map_err(err("header"))?;
    compact_size(txs.len() as u64, &mut out);
    for tx in txs {
        out.extend_from_slice(tx);
    }
    Ok((
        out,
        Roots {
            merkle: merkle_root,
            auth_data: auth_data_root,
            commitments,
        },
    ))
}

/// The hash of a serialized block: its header's.
pub fn block_hash(block: &[u8]) -> Result<block::Hash> {
    let header = block::Header::zcash_deserialize(block).map_err(err("header"))?;
    Ok(block::Hash::from(&header))
}

/// Parses a block Zakura's way, for tests and callers that want the transactions back.
pub fn parse_block(bytes: &[u8]) -> Result<block::Block> {
    bytes.zcash_deserialize_into().map_err(err("block"))
}

#[cfg(test)]
mod tests {
    use hex::ToHex;
    use zakura_chain::{
        block::merkle::Root,
        parameters::subsidy::block_subsidy,
        transparent::{OutPoint, Script},
    };

    use super::*;
    use crate::gen::{
        coinbase,
        script::op_true_p2sh,
        tx::{Fee, LegacySigner, Spend},
        CoinSource, Ctx,
    };

    /// NU8's height in these tests; the crafted block is the next one.
    const NU8: u32 = 10;
    /// The fee of the test spend.
    const FEE: i64 = 10_000;

    fn upgrades() -> BTreeMap<String, u32> {
        zakura::upgrade_names(NU8)
            .into_iter()
            .map(|(name, height)| (name.to_string(), height))
            .collect()
    }

    fn ctx() -> Ctx {
        Ctx::new(NU8, 1, CoinSource::Synthetic { next: 0 })
    }

    /// A template for block `NU8 + 1` in Zakura's `getblocktemplate` format: a v7 coinbase
    /// that claims no fees, built as Zakura's template code builds it, and no transactions.
    fn template() -> Value {
        let coinbase = coinbase::v7(&ctx(), 0, b"template".to_vec()).expect("a coinbase");
        json!({
            "version": 4,
            "height": NU8 + 1,
            "previousblockhash": block::Hash([7; 32]).encode_hex::<String>(),
            "defaultroots": {
                "chainhistoryroot": ChainHistoryMmrRootHash::from([9; 32]).encode_hex::<String>(),
            },
            "bits": "200f0f0f",
            "curtime": 1_700_000_000u32,
            "coinbasetxn": {"data": hex::encode(coinbase.zcash_serialize_to_vec().unwrap())},
            "transactions": [],
        })
    }

    /// A v7 spend of an invented `OP_TRUE` coin paying [`FEE`], with its coin.
    fn spend() -> (Transaction, RecordCoin) {
        let script = op_true_p2sh();
        let coin = zakura::legacy_coin(
            OutPoint {
                hash: transaction::Hash([3; 32]),
                index: 0,
            },
            100_000_000,
            script.as_raw_bytes(),
            Height(1),
        );
        let mut tx = Spend::v7(op_true_p2sh());
        tx.inputs.push((coin.clone(), LegacySigner::OpTrue));
        tx.fee = Fee::Exact(FEE);
        let record = RecordCoin {
            outpoint: format!("{}:0", coin.outpoint.hash),
            kind: "legacy".into(),
            value: 100_000_000,
            entry: hex::encode(script.as_raw_bytes()),
            height: 1,
            coinbase: false,
            unmined: false,
        };
        (tx.build().expect("a spend"), record)
    }

    fn request(spec: CoinbaseSpec) -> Request {
        let (tx, coin) = spend();
        Request {
            template: Some(template()),
            upgrades: upgrades(),
            txs: vec![hex::encode(tx.zcash_serialize_to_vec().unwrap())],
            coins: vec![coin],
            coinbase: spec,
            ..Request::default()
        }
    }

    fn net() -> Network {
        network(&upgrades(), None, &[]).unwrap()
    }

    fn subsidy() -> Amount<NonNegative> {
        block_subsidy(Height(NU8 + 1), &net(), Some(Amount::zero())).unwrap()
    }

    /// Zakura's miner-fee rule on a crafted block's coinbase.
    fn miner_fees(crafted: &Crafted) -> std::result::Result<(), String> {
        let coinbase: Transaction = hex::decode(&crafted.coinbase)
            .unwrap()
            .zcash_deserialize_into()
            .unwrap();
        zakura_consensus::miner_fees_are_valid(
            &coinbase,
            Height(crafted.height),
            amount(crafted.fees).unwrap(),
            subsidy(),
            Default::default(),
            &net(),
        )
        .map_err(|e| e.to_string())
    }

    #[test]
    fn the_rebuilt_coinbase_claims_the_new_fees() {
        let crafted = craft(&request(CoinbaseSpec::default())).expect("crafted");
        assert_eq!(crafted.fees, FEE);
        assert_eq!(crafted.txs[0].zakura, "accept", "{:?}", crafted.txs[0]);
        assert_eq!(miner_fees(&crafted), Ok(()));
        // The template's coinbase, which claims no fees, breaks the rule.
        let kept = CoinbaseSpec {
            raw: Some(
                hex_field(&template(), &["coinbasetxn", "data"])
                    .unwrap()
                    .into(),
            ),
            ..CoinbaseSpec::default()
        };
        assert!(miner_fees(&craft(&request(kept)).unwrap()).is_err());
    }

    #[test]
    fn a_pre_v7_coinbase_at_nu8_claims_the_same_total() {
        for version in [5, 6] {
            let spec = CoinbaseSpec {
                version: Some(version),
                ..CoinbaseSpec::default()
            };
            let crafted = craft(&request(spec)).expect("crafted");
            let coinbase = ids(&hex::decode(&crafted.coinbase).unwrap()).unwrap();
            assert_eq!(coinbase.0.to_string(), crafted.coinbase_txid);
            assert_eq!(miner_fees(&crafted), Ok(()), "v{version}");
        }
    }

    #[test]
    fn the_header_commits_to_the_crafted_transactions() {
        let mut request = request(CoinbaseSpec::default());
        request.time = Some(1_700_000_123);
        let crafted = craft(&request).expect("crafted");
        let block = parse_block(&hex::decode(&crafted.block).unwrap()).expect("Zakura parses it");
        assert_eq!(block.hash().to_string(), crafted.hash);
        assert_eq!(block.transactions.len(), 2);
        assert!(block.transactions[0].is_coinbase());
        let root: Root = block.transactions.iter().collect();
        assert_eq!(block.header.merkle_root, root);
        let commitment = ChainHistoryBlockTxAuthCommitmentHash::from_commitments(
            &ChainHistoryMmrRootHash::from([9; 32]),
            &block.auth_data_root(),
        );
        assert_eq!(
            *block.header.commitment_bytes,
            commitment.bytes_in_serialized_order()
        );
        assert_eq!(block.header.time.timestamp(), 1_700_000_123);
        assert_eq!(block.header.previous_block_hash, block::Hash([7; 32]));
        assert_eq!(
            block.header.solution,
            Solution::for_proposal_for_network(&net())
        );
        assert_eq!(crafted.bytes as usize, block.zcash_serialized_size());
    }

    #[test]
    fn padding_reaches_the_exact_block_size() {
        let plain = craft(&request(CoinbaseSpec::default())).unwrap();
        for extra in [11, 300, 1_308] {
            let mut padded = request(CoinbaseSpec::default());
            padded.pad_to = Some(plain.bytes + extra);
            let crafted = craft(&padded).expect("padded");
            assert_eq!(crafted.bytes, plain.bytes + extra);
            assert_eq!(miner_fees(&crafted), Ok(()));
            parse_block(&hex::decode(&crafted.block).unwrap()).expect("Zakura parses it");
        }
    }

    #[test]
    fn v7_field_edits_break_the_matching_rules() {
        let cases = [
            CoinbaseSpec {
                subsidy_delta: 1,
                ..CoinbaseSpec::default()
            },
            CoinbaseSpec {
                height_delta: -1,
                ..CoinbaseSpec::default()
            },
            CoinbaseSpec {
                coinbase_delta: 1,
                ..CoinbaseSpec::default()
            },
            CoinbaseSpec {
                miner_delta: 1,
                ..CoinbaseSpec::default()
            },
        ];
        for spec in cases {
            let crafted = craft(&request(spec.clone())).expect("crafted");
            let coinbase: Transaction = hex::decode(&crafted.coinbase)
                .unwrap()
                .zcash_deserialize_into()
                .unwrap();
            let verdict = zakura::verify_in_block(&net(), &coinbase, &[], Height(NU8 + 1));
            assert!(
                miner_fees(&crafted).is_err() || !verdict.accepted(),
                "{spec:?} still passes"
            );
        }
    }

    #[test]
    fn removals_and_pq_outputs_keep_the_coinbase_balanced() {
        for spec in [
            CoinbaseSpec {
                zip233_amount: 1_000,
                ..CoinbaseSpec::default()
            },
            CoinbaseSpec {
                pq_outputs: vec![1],
                ..CoinbaseSpec::default()
            },
        ] {
            let crafted = craft(&request(spec.clone())).expect("crafted");
            assert_eq!(miner_fees(&crafted), Ok(()), "{spec:?}");
        }
    }

    #[test]
    fn a_replaced_coinbase_script_still_gets_ids() {
        for script in ["51", &"00".repeat(101)] {
            let spec = CoinbaseSpec {
                version: Some(5),
                script: Some(script.to_string()),
                ..CoinbaseSpec::default()
            };
            let crafted = craft(&request(spec)).expect("crafted");
            let coinbase = hex::decode(&crafted.coinbase).unwrap();
            assert_eq!(
                usize::from(coinbase[PRE_V7_SCRIPT_LEN_AT]),
                script.len() / 2
            );
            assert!(ids(&coinbase).is_ok());
        }
    }

    #[test]
    fn position_and_duplicate_move_the_coinbase() {
        let crafted = craft(&request(CoinbaseSpec {
            position: Some(1),
            ..CoinbaseSpec::default()
        }))
        .unwrap();
        let block = parse_block(&hex::decode(&crafted.block).unwrap()).unwrap();
        assert!(!block.transactions[0].is_coinbase() && block.transactions[1].is_coinbase());
        let crafted = craft(&request(CoinbaseSpec {
            duplicate: true,
            ..CoinbaseSpec::default()
        }))
        .unwrap();
        let block = parse_block(&hex::decode(&crafted.block).unwrap()).unwrap();
        assert_eq!(block.transactions.len(), 3);
        assert!(block.transactions[0].is_coinbase() && block.transactions[1].is_coinbase());
    }

    #[test]
    fn templates_parse_in_zakuras_hex_order() {
        let parsed = Template::parse(&template()).unwrap();
        assert_eq!(parsed.previous, block::Hash([7; 32]));
        assert_eq!(parsed.history_root, ChainHistoryMmrRootHash::from([9; 32]));
        assert_eq!(parsed.height, Height(NU8 + 1));
        assert_eq!(parsed.fees(), 0);
        let _ = Script::new(&[]);
    }

    #[test]
    fn chunked_bodies_join() {
        assert_eq!(dechunk("4\r\nabcd\r\n2\r\nef\r\n0\r\n\r\n"), "abcdef");
    }
}
