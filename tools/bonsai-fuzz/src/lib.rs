//! Funded Bonsai transaction coverage runner (`bonsai-fuzz`).
//!
//! Implements the operator CLI, treasury key management, v7 fanout funding,
//! parameterized Bonsai PQ case construction, independent transaction decoding
//! and coverage classification, durable reservation journal with restart/reorg
//! recovery, and coverage manifest reporting.

pub mod cases;
pub mod coverage;
pub mod funding;
pub mod fuzz_gen;
pub mod inventory;
pub mod ironwood;
pub mod keys;
pub mod mutations;
pub mod rpc;
pub mod runner;
pub mod state;
pub mod traces;

use std::sync::Arc;

use eyre::{ensure, eyre, Result, WrapErr};
use serde::{Deserialize, Serialize};
use zakura_chain::{
    amount::{Amount, NegativeAllowed, NonNegative},
    block::Height,
    parameters::{testnet, Network, NetworkKind, NetworkUpgrade},
    serialization::{ZcashDeserializeInto, ZcashSerialize},
    transaction::{
        v7::{V7Fields, ValueDeltas},
        zip317, LockTime, Transaction,
    },
    transparent::{self, Input, Output, PqInput, PqLock, PqOutput, PqParameters},
};
use zakura_script::CachedFfiTransaction;
use zcash_protocol::consensus::NetworkType;
use zcash_transparent::pq::ParameterSet;

/// Builder revision string recorded in run state and manifests.
pub const BUILDER_REVISION: &str = concat!("bonsai-fuzz/", env!("CARGO_PKG_VERSION"));

/// Default mempool maximum transaction size in bytes (`mempool.max_transaction_bytes`).
pub const MEMPOOL_MAX_TRANSACTION_BYTES: usize = 320_000;

/// Maximum standard `OP_RETURN` output script length in bytes (`MAX_OP_RETURN_RELAY`).
pub const MAX_OP_RETURN_SCRIPT_BYTES: usize = 83;

/// Target network mode for addresses, signing context, and verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NetworkMode {
    /// Public Testnet or an ephemeral Testnet fork (`tm...` legacy, `tutest1...` PQ).
    Testnet,
    /// Private Regtest (`tm...` legacy, `turegtest1...` PQ).
    Regtest,
}

impl NetworkMode {
    /// Canonical lowercase string used in key files and state.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Testnet => "testnet",
            Self::Regtest => "regtest",
        }
    }

    /// Corresponding [`NetworkKind`] for `zakura-chain` addresses.
    pub const fn network_kind(self) -> NetworkKind {
        match self {
            Self::Testnet => NetworkKind::Testnet,
            Self::Regtest => NetworkKind::Regtest,
        }
    }

    /// Corresponding [`NetworkType`] for `zcash_transparent` PQ signing contexts.
    pub const fn network_type(self) -> NetworkType {
        match self {
            Self::Testnet => NetworkType::Test,
            Self::Regtest => NetworkType::Regtest,
        }
    }

    /// Constructs a [`Network`] and post-NU8 [`Height`] suitable for local script verification.
    pub fn verification_network_and_height(self) -> (Network, Height) {
        match self {
            Self::Testnet => {
                // Default Testnet activates NU8 at 4,726,000; 5,000,000 is safely in NU8.
                (Network::new_default_testnet(), Height(5_000_000))
            }
            Self::Regtest => {
                let mut params = testnet::RegtestParameters::default();
                params.activation_heights.nu8 = Some(1);
                (Network::new_regtest(params), Height(100))
            }
        }
    }
}

impl std::fmt::Display for NetworkMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for NetworkMode {
    type Err = eyre::Report;

    fn from_str(s: &str) -> Result<Self> {
        match s {
            "testnet" => Ok(Self::Testnet),
            "regtest" => Ok(Self::Regtest),
            other => Err(eyre!("unsupported network {other:?}; expected testnet or regtest")),
        }
    }
}

/// Output kind in the shared builder transaction result.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OutputKind {
    /// Legacy transparent output (`vout` index `0..L`).
    Legacy,
    /// Post-quantum transparent output (`vout` index `L + j`).
    Pq,
}

/// One output in a built transaction result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuiltOutput {
    /// Global output index (`0..L` for legacy, `L + j` for PQ).
    pub index: u32,
    /// Whether this is a legacy or PQ output.
    pub kind: OutputKind,
    /// Output value in integer zatoshis.
    pub value_zats: i64,
    /// Serialized locking data: legacy `scriptPubKey` hex, or 34-byte PQ
    /// `format(1B) || scheme(1B) || commitment(32B)` hex.
    pub locking_hex: String,
    /// For funding fanouts, the 0-based recipient ordinal this output corresponds to.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recipient_ordinal: Option<usize>,
}

/// Shared transaction result produced by both the funding and case builders.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuiltTxResult {
    /// Lowercase hex encoding of the serialized signed transaction.
    pub raw_hex: String,
    /// Transaction ID in RPC display byte order.
    pub txid: String,
    /// Actual transaction fee in zatoshis.
    pub fee_zats: i64,
    /// Ordered outputs (all legacy outputs followed by all PQ outputs).
    pub outputs: Vec<BuiltOutput>,
}

/// Encodes a [`PqLock`] as its 34-byte wire lookup key (`format || scheme || commitment`).
pub fn encode_pq_lock_hex(lock: &PqLock) -> String {
    let mut bytes = [0u8; 34];
    bytes[0] = 0; // format 0
    bytes[1] = match lock.parameters {
        PqParameters::Bonsai => ParameterSet::Bonsai.scheme(),
    };
    bytes[2..34].copy_from_slice(&lock.commitment);
    hex::encode(bytes)
}

/// Builds a [`BuiltTxResult`] from a finalized [`Transaction`], optionally attaching
/// recipient ordinals for PQ or legacy recipients in order.
pub fn describe_built_tx(
    tx: &Transaction,
    fee_zats: i64,
    pq_recipient_ordinals: Option<&[usize]>,
) -> Result<BuiltTxResult> {
    let raw = tx
        .zcash_serialize_to_vec()
        .wrap_err("serializing transaction")?;
    let txid = tx.hash().to_string();
    let legacy_count = tx.outputs().len();
    let mut outputs = Vec::with_capacity(legacy_count + tx.pq_outputs().len());

    for (idx, out) in tx.outputs().iter().enumerate() {
        outputs.push(BuiltOutput {
            index: u32::try_from(idx).wrap_err("legacy output index overflow")?,
            kind: OutputKind::Legacy,
            value_zats: i64::from(out.value),
            locking_hex: hex::encode(out.lock_script.as_raw_bytes()),
            recipient_ordinal: None,
        });
    }

    for (j, pq_out) in tx.pq_outputs().iter().enumerate() {
        let global_index = legacy_count
            .checked_add(j)
            .ok_or_else(|| eyre!("PQ output global index overflow"))?;
        let ordinal = pq_recipient_ordinals.and_then(|ords| ords.get(j).copied());
        outputs.push(BuiltOutput {
            index: u32::try_from(global_index).wrap_err("PQ output index overflow")?,
            kind: OutputKind::Pq,
            value_zats: i64::from(pq_out.value),
            locking_hex: encode_pq_lock_hex(&pq_out.lock),
            recipient_ordinal: ordinal,
        });
    }

    Ok(BuiltTxResult {
        raw_hex: hex::encode(raw),
        txid,
        fee_zats,
        outputs,
    })
}

/// Constructs an NU8 v7 transparent/PQ transaction with the given inputs, outputs,
/// lock time, expiry height, and explicit fee.
pub fn build_v7_tx(
    inputs: Vec<Input>,
    outputs: Vec<Output>,
    pq_inputs: Vec<PqInput>,
    pq_outputs: Vec<PqOutput>,
    fee_zats: i64,
    lock_time: LockTime,
    expiry_height: Height,
) -> Result<Transaction> {
    build_v7_tx_with_nsm(
        inputs,
        outputs,
        pq_inputs,
        pq_outputs,
        fee_zats,
        0,
        lock_time,
        expiry_height,
    )
}

/// Constructs an NU8 v7 transparent/PQ transaction with an optional ZIP 233 NSM burn (`nsm_burn_zats >= 0`).
#[allow(clippy::too_many_arguments)]
pub fn build_v7_tx_with_nsm(
    inputs: Vec<Input>,
    outputs: Vec<Output>,
    pq_inputs: Vec<PqInput>,
    pq_outputs: Vec<PqOutput>,
    fee_zats: i64,
    nsm_burn_zats: i64,
    lock_time: LockTime,
    expiry_height: Height,
) -> Result<Transaction> {
    ensure!(
        nsm_burn_zats >= 0,
        "ZIP 233 NSM burn amount must be non-negative, got {nsm_burn_zats}"
    );
    let transparent_net = fee_zats
        .checked_add(nsm_burn_zats)
        .ok_or_else(|| eyre!("fee + nsm_burn overflow"))?;
    let transparent_delta = Amount::<NegativeAllowed>::try_from(transparent_net)
        .wrap_err_with(|| format!("invalid transparent delta {transparent_net}"))?;
    let neg_fee_delta = Amount::<NegativeAllowed>::try_from(
        fee_zats
            .checked_neg()
            .ok_or_else(|| eyre!("fee negation overflow"))?,
    )
    .wrap_err_with(|| format!("invalid negated fee amount {fee_zats}"))?;
    let neg_nsm_delta = Amount::<NegativeAllowed>::try_from(
        nsm_burn_zats
            .checked_neg()
            .ok_or_else(|| eyre!("nsm burn negation overflow"))?,
    )
    .wrap_err_with(|| format!("invalid negated nsm burn amount {nsm_burn_zats}"))?;

    Ok(Transaction::V7 {
        network_upgrade: NetworkUpgrade::Nu8,
        lock_time,
        expiry_height,
        inputs,
        outputs,
        sapling_shielded_data: None,
        orchard_shielded_data: None,
        ironwood_shielded_data: None,
        v7_fields: Box::new(V7Fields {
            value_deltas: ValueDeltas {
                transparent: transparent_delta,
                fee: neg_fee_delta,
                nsm: neg_nsm_delta,
                ..ValueDeltas::default()
            },
            coinbase: None,
            pq_inputs,
            pq_outputs,
        }),
    })
}

/// Converts a signed integer zatoshi value into a checked non-negative [`Amount`].
pub fn amount(zats: i64) -> Result<Amount<NonNegative>> {
    Amount::try_from(zats).wrap_err_with(|| format!("{zats} is not a valid zatoshi amount"))
}

/// Computes a transaction's ZIP 317 conventional fee in zatoshis under Zakura's fee policy.
pub fn conventional_fee(tx: &Transaction) -> i64 {
    zip317::conventional_fee(tx).into()
}

/// Encodes a minimal script data push for `bytes`.
pub fn push_data(bytes: &[u8]) -> Vec<u8> {
    if bytes.is_empty() {
        return vec![0x00];
    }
    if bytes.len() == 1 {
        let b = bytes[0];
        if (1..=16).contains(&b) {
            return vec![0x50 + b];
        }
        if b == 0x81 {
            return vec![0x4f];
        }
        return vec![0x01, b];
    }
    let mut encoded = match bytes.len() {
        length @ 2..=0x4b => vec![u8::try_from(length).expect("2..=75 fits in u8")],
        length @ 0x4c..=0xff => {
            vec![0x4c, u8::try_from(length).expect("76..=255 fits in u8")]
        }
        length => {
            let mut prefix = vec![0x4d];
            prefix.extend(
                u16::try_from(length)
                    .expect("script pushes fit in u16")
                    .to_le_bytes(),
            );
            prefix
        }
    };
    encoded.extend_from_slice(bytes);
    encoded
}

/// Decodes raw transaction hex and verifies every legacy and PQ input script locally
/// against `zakura-script` under `network`, plus value conservation and txid integrity.
pub fn verify_tx_locally(
    raw_hex: &str,
    expected_txid: &str,
    spent_legacy: &[Output],
    spent_pq: &[PqOutput],
    network: NetworkMode,
) -> Result<(Transaction, i64)> {
    let raw = hex::decode(raw_hex).wrap_err("decoding signed transaction hex")?;
    let tx: Transaction = raw
        .as_slice()
        .zcash_deserialize_into()
        .wrap_err("deserializing signed v7 transaction")?;
    ensure!(
        tx.hash().to_string() == expected_txid,
        "decoded txid {} does not match expected {}",
        tx.hash(),
        expected_txid
    );
    ensure!(
        tx.inputs().len() == spent_legacy.len(),
        "legacy input count {} != spent prevouts {}",
        tx.inputs().len(),
        spent_legacy.len()
    );
    ensure!(
        tx.pq_inputs().len() == spent_pq.len(),
        "PQ input count {} != spent PQ prevouts {}",
        tx.pq_inputs().len(),
        spent_pq.len()
    );

    // Checked integer zatoshi conservation check.
    let mut total_in: i64 = 0;
    for prev in spent_legacy {
        total_in = total_in
            .checked_add(i64::from(prev.value))
            .ok_or_else(|| eyre!("legacy input value overflow"))?;
    }
    for prev in spent_pq {
        total_in = total_in
            .checked_add(i64::from(prev.value))
            .ok_or_else(|| eyre!("PQ input value overflow"))?;
    }
    let mut total_out: i64 = 0;
    for out in tx.outputs() {
        total_out = total_out
            .checked_add(i64::from(out.value))
            .ok_or_else(|| eyre!("legacy output value overflow"))?;
    }
    for out in tx.pq_outputs() {
        total_out = total_out
            .checked_add(i64::from(out.value))
            .ok_or_else(|| eyre!("PQ output value overflow"))?;
    }
    let transparent_net = total_in
        .checked_sub(total_out)
        .ok_or_else(|| eyre!("transparent value delta subtraction overflow"))?;

    let (actual_fee, has_ironwood) = if let Transaction::V7 {
        ironwood_shielded_data,
        v7_fields,
        ..
    } = &tx
    {
        let iw_delta = ironwood_shielded_data
            .as_ref()
            .map(|iw| i64::from(iw.value_balance))
            .unwrap_or(0);
        let nsm_delta = i64::from(v7_fields.value_deltas.nsm);
        ensure!(
            nsm_delta <= 0,
            "ZIP 233 NSM delta must be nonpositive, got {nsm_delta}"
        );
        let fee = transparent_net
            .checked_add(iw_delta)
            .and_then(|v| v.checked_add(nsm_delta))
            .ok_or_else(|| eyre!("3-pool + NSM fee conservation overflow"))?;
        ensure!(
            fee >= 0,
            "transaction outputs + NSM burn exceed inputs across transparent+ironwood pools (fee={fee})"
        );
        let stated_fee = -i64::from(v7_fields.value_deltas.fee);
        let stated_transparent = i64::from(v7_fields.value_deltas.transparent);
        ensure!(
            stated_fee == fee && stated_transparent == transparent_net,
            "v7 value deltas mismatch: fee={fee}, stated_fee={stated_fee}, transparent_net={transparent_net}, stated_transparent={stated_transparent}, iw_delta={iw_delta}, nsm_delta={nsm_delta}"
        );
        tx.check_v7_transaction_rules(NetworkUpgrade::Nu8)
            .map_err(|e| eyre!("ZIP 248 v7 transaction rules failed: {e}"))?;
        (fee, ironwood_shielded_data.is_some())
    } else {
        return Err(eyre!("expected a v7 transaction"));
    };

    // Run Zakura's actual consensus script verifier on every legacy and PQ input.
    if !tx.inputs().is_empty() || !tx.pq_inputs().is_empty() {
        let (net, height) = network.verification_network_and_height();
        let verifier = CachedFfiTransaction::new_for_network(
            Arc::new(tx.clone()),
            Arc::new(spent_legacy.to_vec()),
            Arc::new(spent_pq.to_vec()),
            &net,
            height,
        )
        .map_err(|e| eyre!("preparing local script verifier: {e}"))?;

        for idx in 0..tx.inputs().len() {
            verifier
                .is_valid(idx)
                .map_err(|e| eyre!("legacy input {idx} failed local script verification: {e}"))?;
        }
        for idx in 0..tx.pq_inputs().len() {
            verifier
                .is_valid_pq(idx)
                .map_err(|e| eyre!("PQ input {idx} failed local script verification: {e}"))?;
        }
    }

    // Verify Ironwood Halo2 proof, RedPallas spend-auth signatures, and binding signature!
    if has_ironwood {
        ironwood::verify_ironwood_bundle_locally(&tx, spent_legacy, spent_pq)?;
    }

    Ok((tx, actual_fee))
}

/// Checks relay/mempool standardness bounds for a valid transaction.
pub fn check_relay_standardness(tx: &Transaction, actual_fee: i64) -> Result<()> {
    let raw = tx
        .zcash_serialize_to_vec()
        .wrap_err("serializing tx for standardness check")?;
    ensure!(
        raw.len() <= MEMPOOL_MAX_TRANSACTION_BYTES,
        "serialized transaction size {} exceeds mempool limit {}",
        raw.len(),
        MEMPOOL_MAX_TRANSACTION_BYTES
    );
    let conv_fee = conventional_fee(tx);
    ensure!(
        actual_fee >= conv_fee,
        "transaction fee {actual_fee} is below conventional fee {conv_fee}"
    );
    let mut op_return_count = 0usize;
    for (idx, out) in tx.outputs().iter().enumerate() {
        let kind = zakura_script::standard::standard_script_kind(&out.lock_script);
        match kind {
            Some(zcash_script::solver::ScriptKind::NullData { .. }) => {
                op_return_count += 1;
                ensure!(
                    op_return_count <= 1,
                    "transaction has multiple OP_RETURN outputs ({op_return_count})"
                );
                let slen = out.lock_script.as_raw_bytes().len();
                ensure!(
                    slen <= MAX_OP_RETURN_SCRIPT_BYTES,
                    "OP_RETURN output {idx} script len {slen} exceeds max {MAX_OP_RETURN_SCRIPT_BYTES}"
                );
            }
            Some(_) => {
                ensure!(
                    !out.is_dust(),
                    "legacy output {idx} ({} zats) is below dust threshold",
                    i64::from(out.value)
                );
            }
            None => {
                return Err(eyre!("legacy output {idx} has non-standard scriptPubKey"));
            }
        }
    }
    for (idx, out) in tx.pq_outputs().iter().enumerate() {
        ensure!(
            !out.is_dust(),
            "PQ output {idx} ({} zats) is below dust threshold (57 zats)",
            i64::from(out.value)
        );
    }
    for (idx, pq_in) in tx.pq_inputs().iter().enumerate() {
        let len = pq_in.unlock_script.as_raw_bytes().len();
        ensure!(
            len <= zakura_script::standard::MAX_STANDARD_PQ_SCRIPTSIG_SIZE,
            "PQ input {idx} scriptSig length {len} exceeds standard max {}",
            zakura_script::standard::MAX_STANDARD_PQ_SCRIPTSIG_SIZE
        );
    }
    Ok(())
}

/// Parses a `TXID:INDEX` outpoint string in RPC display order.
pub fn parse_outpoint_str(s: &str) -> Result<transparent::OutPoint> {
    let (txid, index) = s
        .split_once(':')
        .ok_or_else(|| eyre!("invalid outpoint {s:?}; expected TXID:INDEX"))?;
    Ok(transparent::OutPoint {
        hash: txid
            .parse()
            .wrap_err_with(|| format!("invalid txid in outpoint {s:?}"))?,
        index: index
            .parse()
            .wrap_err_with(|| format!("invalid output index in outpoint {s:?}"))?,
    })
}

/// Formats an outpoint in canonical `TXID:INDEX` RPC display order.
pub fn format_outpoint(outpoint: &transparent::OutPoint) -> String {
    format!("{}:{}", outpoint.hash, outpoint.index)
}
