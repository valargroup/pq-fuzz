//! Parameterized Bonsai PQ case catalog, private key provisioning, and spend builder.
//!
//! Covers:
//! - The four first-release funded cases (`single-valid`, `multi-2of3-valid`,
//!   `multi-2of3-keys-1-3`, `multi-20of20-two-inputs`).
//! - Extended valid parameterized cases (`multi-2of3-keys-2-3`, `single-verify-valid`,
//!   `conditional-if-valid`, `conditional-else-valid`, `cltv-satisfied-valid`,
//!   `multi-2of21-valid`, `multi-15of15-valid`, `multi-16of16-valid`, `multi-20of20-valid`,
//!   `pq-rollover-valid`, `pq-output-min-57`, `pq-distinct-locks-two-inputs`,
//!   `mixed-legacy-pq-valid`, `nonfinal-sequence-valid`, `pq-two-outputs-split`,
//!   `input-script-standard-max`, `tx-mempool-max`).
//! - Offline local-refusal / rejection cases validated locally against Zakura's script
//!   evaluator and relay rules without committing fork treasury funds.

use std::sync::Arc;

use eyre::{ensure, eyre, Result, WrapErr};
use serde::{Deserialize, Serialize};
use zakura_chain::{
    block::Height,
    parameters::NetworkUpgrade,
    serialization::{ZcashDeserializeInto, ZcashSerialize},
    transaction::{v7::ValueDeltas, HashType, LockTime, SigHasher, Transaction},
    transparent::{
        Address, Input, OutPoint, Output, PqAddress, PqInput, PqLock, PqOutput, PqParameters,
        Script,
    },
};
use zakura_script::standard::MAX_STANDARD_PQ_SCRIPTSIG_SIZE;
use zcash_script::pq::{MAX_ARGUMENT_BYTES, OP_CHECKPQSIG, OP_CHECKPQSIGADD, OP_CHECKPQSIGVERIFY};
use zcash_transparent::pq::{output, ParameterSet};

use super::{
    amount, build_v7_tx, check_relay_standardness, conventional_fee, describe_built_tx,
    encode_pq_lock_hex,
    keys::{BonsaiSignerStore, TreasuryKey},
    push_data, verify_tx_locally, BuiltTxResult, NetworkMode, MEMPOOL_MAX_TRANSACTION_BYTES,
};

/// Standard default first-release funded batch case IDs from `implementation.md`.
pub const FIRST_RELEASE_CASES: &[&str] = &[
    "single-valid",
    "multi-2of3-valid",
    "multi-2of3-keys-1-3",
    "multi-20of20-two-inputs",
];

/// Extended valid funded coverage cases from `README.md`.
pub const EXTENDED_VALID_CASES: &[&str] = &[
    "single-valid",
    "multi-2of3-valid",
    "multi-2of3-keys-1-3",
    "multi-2of3-keys-2-3",
    "multi-20of20-two-inputs",
    "single-verify-valid",
    "conditional-if-valid",
    "conditional-else-valid",
    "cltv-satisfied-valid",
    "multi-2of21-valid",
    "multi-15of15-valid",
    "multi-16of16-valid",
    "multi-20of20-valid",
    "pq-rollover-valid",
    "pq-output-min-57",
    "pq-distinct-locks-two-inputs",
    "mixed-legacy-pq-valid",
    "nonfinal-sequence-valid",
    "pq-two-outputs-split",
    "input-script-standard-max",
    "tx-mempool-max",
];

/// Offline expected-local-refusal cases verified locally without spending fork funds.
pub const LOCAL_REFUSAL_CASES: &[&str] = &[
    "single-outsider-signs",
    "single-corrupted-sig",
    "single-truncated-sig",
    "single-suffixed-signature",
    "single-empty-sig",
    "single-wrong-digest",
    "single-wrong-body",
    "low-fee",
    "fee-mismatch",
    "pq-output-dust-56",
    "multi-2of3-one-sig",
    "multi-2of3-three-sigs",
    "multi-2of3-swapped",
    "multi-21of21-too-many-checks",
    "input-script-standard-over",
    "tx-mempool-over",
];

const OP_1: u8 = 0x51;
const OP_IF: u8 = 0x63;
const OP_ELSE: u8 = 0x67;
const OP_ENDIF: u8 = 0x68;
const OP_DROP: u8 = 0x75;
const OP_NUMEQUAL: u8 = 0x9c;
const OP_CHECKLOCKTIMEVERIFY: u8 = 0xb1;

/// A pushed Bonsai signature: 3-byte `OP_PUSHDATA2` prefix + 7,812 signature bytes.
const SIGNATURE_PUSH_BYTES: usize = MAX_ARGUMENT_BYTES + 3;

/// Default denomination per PQ coin (matches pinned `pqnet-smoke` cases).
pub const DEFAULT_CASE_COIN_ZATS: i64 = 1_000_000;

/// One segment of a composable custom PQ script body.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "seg", rename_all = "snake_case")]
pub enum BodySegment {
    /// Raw script opcode/push bytes (hex-encoded).
    Bytes {
        /// Hex-encoded raw script bytes.
        hex: String,
    },
    /// Minimal push of the 40-byte Bonsai public key at `ProvisionedLock::signer_ids[slot_idx]`.
    PubKeyPush {
        /// 0-based signer key slot index.
        slot_idx: usize,
    },
}

/// One unlocking stack argument for a custom PQ script (ordered top-of-stack first).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WitnessItem {
    /// Fixed literal bytes (empty string `""` pushes `OP_0`).
    Literal {
        /// Hex-encoded literal stack item bytes.
        hex: String,
    },
    /// Fresh Bonsai signature produced by `ProvisionedLock::signer_ids[slot_idx]`.
    Signature {
        /// 0-based signer key slot index.
        slot_idx: usize,
    },
}

/// Public, secret-free recipe for an arbitrarily composed valid PQ lock body and witness.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomLockRecipe {
    /// Number of Bonsai keys referenced by `body_segments` and `witness_items`.
    pub key_count: usize,
    /// Ordered segments assembling the committed script body.
    pub body_segments: Vec<BodySegment>,
    /// Ordered witness arguments (top-of-stack first, matching `encode_pq_unlock`).
    pub witness_items: Vec<WitnessItem>,
}

/// PQ lock template kind for a case coin.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "template", rename_all = "snake_case")]
pub enum LockTemplate {
    /// `<pk> OP_CHECKPQSIG`.
    Single,
    /// `<pk> OP_CHECKPQSIGVERIFY OP_1`.
    SingleVerify,
    /// `<pk1> CHECKPQSIG <pk2> CHECKPQSIGADD ... <pkn> CHECKPQSIGADD <k> NUMEQUAL`.
    Multi {
        /// Signature threshold `k`.
        k: u8,
        /// Total key slots `n`.
        n: u8,
    },
    /// `OP_IF <pk1> OP_CHECKPQSIG OP_ELSE <pk2> OP_CHECKPQSIG OP_ENDIF`.
    Conditional,
    /// `<lock_height> OP_CHECKLOCKTIMEVERIFY OP_DROP <pk> OP_CHECKPQSIG`.
    Cltv {
        /// Lock height committed in the script body.
        lock_height: u32,
    },
    /// `drops` × `OP_DROP` followed by `<pk> OP_CHECKPQSIG`.
    Padded {
        /// Number of leading `OP_DROP` opcodes.
        drops: usize,
    },
    /// Arbitrarily composed PQ script AST with explicit witness recipe (used by `bonsai-fuzz fuzz`).
    Custom {
        /// Human-readable structural tag for coverage & fuzz logs.
        tag: String,
        /// Composable script body & witness recipe.
        recipe: CustomLockRecipe,
    },
}

impl LockTemplate {
    /// Number of Bonsai keys required to construct this lock body.
    pub fn key_count(&self) -> usize {
        match self {
            Self::Single | Self::SingleVerify | Self::Cltv { .. } | Self::Padded { .. } => 1,
            Self::Multi { n, .. } => usize::from(*n),
            Self::Conditional => 2,
            Self::Custom { recipe, .. } => recipe.key_count,
        }
    }

    /// Short canonical tag used for coverage IDs.
    pub fn coverage_tag(&self) -> String {
        match self {
            Self::Single => "single_checkpqsig".to_string(),
            Self::SingleVerify => "single_checkpqsigverify".to_string(),
            Self::Multi { k, n } => format!("multi_{k}of{n}"),
            Self::Conditional => "conditional_if_else".to_string(),
            Self::Cltv { .. } => "cltv_checkpqsig".to_string(),
            Self::Padded { drops } => format!("padded_{drops}drops"),
            Self::Custom { tag, .. } => tag.clone(),
        }
    }
}

/// Fully parameterized spending layout for randomized fuzz transactions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DynamicSpendPlan {
    /// Per-PQ-input `nSequence` values (defaults to `u32::MAX` for omitted indices).
    #[serde(default)]
    pub pq_sequences: Vec<u32>,
    /// Per-legacy-input `nSequence` values (defaults to `u32::MAX` for omitted indices).
    #[serde(default)]
    pub legacy_sequences: Vec<u32>,
    /// Raw 32-bit `nLockTime` (`0` = unlocked, `1..500_000_000` = height, `>= 500_000_000` = UNIX time).
    pub lock_time_raw: u32,
    /// Transaction expiry height (`0` = no expiry).
    pub expiry_height: u32,
    /// Optional overpayment above the ZIP 317 conventional minimum fee (`>= 0`).
    #[serde(default)]
    pub extra_fee_zats: i64,
    /// Explicit fixed legacy return outputs created before the remainder output.
    #[serde(default)]
    pub legacy_output_splits_zats: Vec<i64>,
    /// Controlled PQ rollover output values (`rollover_lock` + `extra_rollover_locks` in order).
    #[serde(default)]
    pub pq_rollover_outputs_zats: Vec<i64>,
    /// When true (and at least one PQ rollover output exists), fold the entire remainder into
    /// the last PQ rollover output and emit zero legacy outputs (`lo = 0, po >= 1`).
    #[serde(default)]
    pub pq_only_outputs: bool,
    /// Optional ZIP 233 NSM burn amount (`>= 0`, encoded as `value_deltas.nsm = -nsm_burn_zats`).
    #[serde(default)]
    pub nsm_burn_zats: i64,
    /// Optional standard `OP_RETURN <data>` 0-zat output payload (`<= 80` bytes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub op_return_data: Option<Vec<u8>>,
}

/// How a valid case builds its spending transaction.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum ValidSpendPlan {
    /// Standard threshold/single spend with 1-based signer slots returning everything minus fee
    /// to the persisted return address.
    ReturnAll {
        /// 1-based key slots that sign each PQ input.
        signers: Vec<u8>,
    },
    /// Conditional branch spend (`branch == true` uses slot 1; `false` uses slot 2).
    ConditionalBranch {
        /// True takes the `OP_IF` branch, false takes the `OP_ELSE` branch.
        branch: bool,
    },
    /// Spend with non-final sequence, explicit lock_time and optional expiry height.
    Envelope {
        /// 1-based signer slots.
        signers: Vec<u8>,
        /// Input sequence number (`0xffff_fffe` for non-final).
        sequence: u32,
        /// Transaction lock_time height.
        lock_time_height: u32,
        /// Transaction expiry height (`0` = no expiry).
        expiry_height: u32,
    },
    /// PQ rollover: pays `rollover_pq_zats` to a fresh controlled PQ lock (or same lock)
    /// and the rest minus fee to the return address.
    PqRollover {
        /// 1-based signer slots.
        signers: Vec<u8>,
        /// Value of the newly created PQ output in zatoshis.
        rollover_pq_zats: i64,
    },
    /// Splits the return across two legacy return outputs.
    SplitTwoReturns {
        /// 1-based signer slots.
        signers: Vec<u8>,
        /// Value of the first legacy output; the second takes the remainder minus fee.
        first_output_zats: i64,
    },
    /// Exact single-input padded script length.
    ExactInputScriptBytes {
        /// Exact target scriptSig byte length.
        target_bytes: usize,
    },
    /// Exact total serialized transaction byte length across two padded inputs.
    ExactTransactionBytes {
        /// Exact target serialized transaction byte length.
        target_bytes: usize,
    },
    /// Fully parameterized dynamic transaction layout (used by `bonsai-fuzz fuzz`).
    Dynamic(DynamicSpendPlan),
}

/// Static or dynamically generated specification of a valid funded case.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidCaseSpec {
    /// Stable case ID.
    pub case_id: String,
    /// Lock template for each PQ input (for `shared_lock == true`, all PQ coins share lock 0).
    pub pq_locks: Vec<LockTemplate>,
    /// Default value per PQ coin in zatoshis (used when `pq_coin_values_zats` is empty).
    pub pq_coin_value_zats: i64,
    /// Optional explicit per-PQ-coin denominations (overrides `pq_coin_value_zats` when non-empty).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pq_coin_values_zats: Vec<i64>,
    /// Whether all PQ coins share the first lock (`true` for `multi-20of20-two-inputs`).
    pub shared_lock: bool,
    /// Optional single legacy coin funded alongside the PQ coin(s) for mixed legacy+PQ spends.
    pub legacy_coin_value_zats: Option<i64>,
    /// Optional multiple legacy coins funded alongside PQ coin(s) (used when non-empty).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub legacy_coin_values_zats: Vec<i64>,
    /// Optional explicit templates for controlled PQ rollover outputs created by the spend.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rollover_lock_templates: Vec<LockTemplate>,
    /// How the spending transaction is constructed.
    pub spend_plan: ValidSpendPlan,
}

/// Looks up a named valid case specification.
pub fn find_valid_case(case_id: &str) -> Result<ValidCaseSpec> {
    let slots = |n: u8| -> Vec<u8> { (1..=n).collect() };
    let make = |pq_locks: Vec<LockTemplate>,
                shared_lock: bool,
                legacy_coin_value_zats: Option<i64>,
                spend_plan: ValidSpendPlan| ValidCaseSpec {
        case_id: case_id.to_string(),
        pq_locks,
        pq_coin_value_zats: DEFAULT_CASE_COIN_ZATS,
        pq_coin_values_zats: Vec::new(),
        shared_lock,
        legacy_coin_value_zats,
        legacy_coin_values_zats: Vec::new(),
        rollover_lock_templates: Vec::new(),
        spend_plan,
    };
    let spec = match case_id {
        // --- First-release 4 cases (implementation.md) ---
        "single-valid" => make(
            vec![LockTemplate::Single],
            true,
            None,
            ValidSpendPlan::ReturnAll { signers: vec![1] },
        ),
        "multi-2of3-valid" => make(
            vec![LockTemplate::Multi { k: 2, n: 3 }],
            true,
            None,
            ValidSpendPlan::ReturnAll {
                signers: vec![1, 2],
            },
        ),
        "multi-2of3-keys-1-3" => make(
            vec![LockTemplate::Multi { k: 2, n: 3 }],
            true,
            None,
            ValidSpendPlan::ReturnAll {
                signers: vec![1, 3],
            },
        ),
        "multi-20of20-two-inputs" => make(
            vec![
                LockTemplate::Multi { k: 20, n: 20 },
                LockTemplate::Multi { k: 20, n: 20 },
            ],
            true,
            None,
            ValidSpendPlan::ReturnAll { signers: slots(20) },
        ),

        // --- Extended README.md coverage cases ---
        "multi-2of3-keys-2-3" => make(
            vec![LockTemplate::Multi { k: 2, n: 3 }],
            true,
            None,
            ValidSpendPlan::ReturnAll {
                signers: vec![2, 3],
            },
        ),
        "single-verify-valid" => make(
            vec![LockTemplate::SingleVerify],
            true,
            None,
            ValidSpendPlan::ReturnAll { signers: vec![1] },
        ),
        "conditional-if-valid" => make(
            vec![LockTemplate::Conditional],
            true,
            None,
            ValidSpendPlan::ConditionalBranch { branch: true },
        ),
        "conditional-else-valid" => make(
            vec![LockTemplate::Conditional],
            true,
            None,
            ValidSpendPlan::ConditionalBranch { branch: false },
        ),
        "cltv-satisfied-valid" => make(
            vec![LockTemplate::Cltv { lock_height: 10 }],
            true,
            None,
            ValidSpendPlan::Envelope {
                signers: vec![1],
                sequence: u32::MAX - 1,
                lock_time_height: 10,
                expiry_height: 0,
            },
        ),
        "multi-2of21-valid" => make(
            vec![LockTemplate::Multi { k: 2, n: 21 }],
            true,
            None,
            ValidSpendPlan::ReturnAll {
                signers: vec![1, 2],
            },
        ),
        "multi-15of15-valid" => make(
            vec![LockTemplate::Multi { k: 15, n: 15 }],
            true,
            None,
            ValidSpendPlan::ReturnAll { signers: slots(15) },
        ),
        "multi-16of16-valid" => make(
            vec![LockTemplate::Multi { k: 16, n: 16 }],
            true,
            None,
            ValidSpendPlan::ReturnAll { signers: slots(16) },
        ),
        "multi-20of20-valid" => make(
            vec![LockTemplate::Multi { k: 20, n: 20 }],
            true,
            None,
            ValidSpendPlan::ReturnAll { signers: slots(20) },
        ),
        "pq-rollover-valid" => make(
            vec![LockTemplate::Single],
            true,
            None,
            ValidSpendPlan::PqRollover {
                signers: vec![1],
                rollover_pq_zats: 100_000,
            },
        ),
        "pq-output-min-57" => make(
            vec![LockTemplate::Single],
            true,
            None,
            ValidSpendPlan::PqRollover {
                signers: vec![1],
                rollover_pq_zats: 57,
            },
        ),
        "pq-distinct-locks-two-inputs" => make(
            vec![LockTemplate::Single, LockTemplate::SingleVerify],
            false,
            None,
            ValidSpendPlan::ReturnAll { signers: vec![1] },
        ),
        "mixed-legacy-pq-valid" => make(
            vec![LockTemplate::Single],
            true,
            Some(100_000),
            ValidSpendPlan::ReturnAll { signers: vec![1] },
        ),
        "nonfinal-sequence-valid" => make(
            vec![LockTemplate::Single],
            true,
            None,
            ValidSpendPlan::Envelope {
                signers: vec![1],
                sequence: u32::MAX - 1,
                lock_time_height: 1,
                expiry_height: 0,
            },
        ),
        "pq-two-outputs-split" => make(
            vec![LockTemplate::Single],
            true,
            None,
            ValidSpendPlan::SplitTwoReturns {
                signers: vec![1],
                first_output_zats: 250_000,
            },
        ),
        "input-script-standard-max" => make(
            vec![LockTemplate::Padded { drops: 21 }],
            true,
            None,
            ValidSpendPlan::ExactInputScriptBytes {
                target_bytes: MAX_STANDARD_PQ_SCRIPTSIG_SIZE,
            },
        ),
        "tx-mempool-max" => make(
            vec![
                LockTemplate::Padded { drops: 20 },
                LockTemplate::Padded { drops: 20 },
            ],
            true,
            None,
            ValidSpendPlan::ExactTransactionBytes {
                target_bytes: MEMPOOL_MAX_TRANSACTION_BYTES,
            },
        ),
        other => {
            return Err(eyre!(
                "unknown valid case {other:?}; supported cases: {:?}",
                EXTENDED_VALID_CASES
            ))
        }
    };
    Ok(spec)
}

/// Persisted descriptor for one PQ lock (stored in the run journal without any secret bytes).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvisionedLock {
    /// Lock template kind.
    pub template: LockTemplate,
    /// Ordered opaque signer IDs (slot 1 at index 0, etc.) pointing to `<state>/private/signers/`.
    pub signer_ids: Vec<String>,
    /// Ordered 40-byte public keys in hex matching `signer_ids`.
    pub public_keys_hex: Vec<String>,
    /// Hex-encoded script body bytes.
    pub body_hex: String,
    /// 32-byte BLAKE2b-256 commitment hex.
    pub commitment_hex: String,
    /// Encoded PQ address for the target network (`tutest1...` or `turegtest1...`).
    pub pq_address: String,
}

impl ProvisionedLock {
    /// Decodes the committed [`PqLock`].
    pub fn pq_lock(&self) -> Result<PqLock> {
        let bytes = hex::decode(&self.commitment_hex).wrap_err("decoding lock commitment_hex")?;
        let commitment: [u8; 32] = bytes
            .try_into()
            .map_err(|_| eyre!("lock commitment must be 32 bytes"))?;
        Ok(PqLock {
            parameters: PqParameters::Bonsai,
            commitment,
        })
    }

    /// Decodes the script body bytes.
    pub fn body_bytes(&self) -> Result<Vec<u8>> {
        hex::decode(&self.body_hex).wrap_err("decoding lock body_hex")
    }
}

/// One coin that must be funded for a provisioned case instance.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvisionedCoinSlot {
    /// Index into `ProvisionedCase::locks` (for PQ coins) or `None` for legacy coins.
    pub lock_index: Option<usize>,
    /// Required funding amount in zatoshis.
    pub value_zats: i64,
    /// Recipient ordinal within the fanout transaction (assigned when planning the batch).
    pub fanout_ordinal: Option<usize>,
}

/// A fully provisioned case instance ready to be funded and spent.
///
/// Stores ONLY public descriptors and opaque signer IDs; never secret bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvisionedCase {
    /// Unique instance identifier (distinct across batches even when repeating `case_id`).
    pub instance_id: String,
    /// Logical case name (e.g. `single-valid`, `multi-20of20-two-inputs`).
    pub case_id: String,
    /// Target network mode.
    pub network: NetworkMode,
    /// Distinct provisioned PQ locks owned by this case instance.
    pub locks: Vec<ProvisionedLock>,
    /// Optional separate PQ lock for the first rollover output (keeps funds controlled by the runner).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rollover_lock: Option<ProvisionedLock>,
    /// Additional controlled PQ rollover locks when a spend creates multiple PQ outputs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_rollover_locks: Vec<ProvisionedLock>,
    /// Ordered coins to fund for this case.
    pub coin_slots: Vec<ProvisionedCoinSlot>,
    /// Spend plan executed once the coins confirm.
    pub spend_plan: ValidSpendPlan,
    /// Pre-quoted conventional spend fee in zatoshis.
    pub quoted_spend_fee_zats: i64,
}

impl ProvisionedCase {
    /// Returns all provisioned controlled rollover locks in output order.
    pub fn all_rollover_locks(&self) -> Vec<&ProvisionedLock> {
        let mut out = Vec::with_capacity(
            usize::from(self.rollover_lock.is_some()) + self.extra_rollover_locks.len(),
        );
        if let Some(rl) = &self.rollover_lock {
            out.push(rl);
        }
        out.extend(self.extra_rollover_locks.iter());
        out
    }
}

/// Builds the canonical script body bytes for `template` and `public_keys`.
pub fn build_lock_body(template: &LockTemplate, public_keys: &[Vec<u8>]) -> Result<Vec<u8>> {
    ensure!(
        public_keys.len() == template.key_count(),
        "lock template {:?} needs {} keys, got {}",
        template,
        template.key_count(),
        public_keys.len()
    );
    let mut body = Vec::new();
    match template {
        LockTemplate::Single => {
            body.extend(push_data(&public_keys[0]));
            body.push(OP_CHECKPQSIG);
        }
        LockTemplate::SingleVerify => {
            body.extend(push_data(&public_keys[0]));
            body.push(OP_CHECKPQSIGVERIFY);
            body.push(OP_1);
        }
        LockTemplate::Multi { k, n } => {
            ensure!(
                (1..=127).contains(k) && k <= n,
                "unsupported threshold {k}-of-{n}"
            );
            for (i, pk) in public_keys.iter().enumerate() {
                body.extend(push_data(pk));
                body.push(if i == 0 {
                    OP_CHECKPQSIG
                } else {
                    OP_CHECKPQSIGADD
                });
            }
            if *k <= 16 {
                body.push(0x50 + *k);
            } else {
                body.extend([1, *k]);
            }
            body.push(OP_NUMEQUAL);
        }
        LockTemplate::Conditional => {
            body.push(OP_IF);
            body.extend(push_data(&public_keys[0]));
            body.push(OP_CHECKPQSIG);
            body.push(OP_ELSE);
            body.extend(push_data(&public_keys[1]));
            body.push(OP_CHECKPQSIG);
            body.push(OP_ENDIF);
        }
        LockTemplate::Cltv { lock_height } => {
            let enc = encode_script_num(i64::from(*lock_height));
            body.extend(push_data(&enc));
            body.push(OP_CHECKLOCKTIMEVERIFY);
            body.push(OP_DROP);
            body.extend(push_data(&public_keys[0]));
            body.push(OP_CHECKPQSIG);
        }
        LockTemplate::Padded { drops } => {
            body.extend(std::iter::repeat_n(OP_DROP, *drops));
            body.extend(push_data(&public_keys[0]));
            body.push(OP_CHECKPQSIG);
        }
        LockTemplate::Custom { recipe, .. } => {
            for seg in &recipe.body_segments {
                match seg {
                    BodySegment::Bytes { hex: bytes_hex } => {
                        let raw = hex::decode(bytes_hex)
                            .wrap_err("decoding custom body segment hex")?;
                        body.extend(raw);
                    }
                    BodySegment::PubKeyPush { slot_idx } => {
                        let pk = public_keys.get(*slot_idx).ok_or_else(|| {
                            eyre!(
                                "custom body PubKeyPush slot {slot_idx} out of range (key_count={})",
                                public_keys.len()
                            )
                        })?;
                        body.extend(push_data(pk));
                    }
                }
            }
        }
    }
    Ok(body)
}

/// Encodes an integer in Bitcoin/Zcash minimal CScriptNum little-endian format.
pub fn encode_script_num(value: i64) -> Vec<u8> {
    if value == 0 {
        return Vec::new();
    }
    let mut abs = value.unsigned_abs();
    let mut out = Vec::new();
    while abs > 0 {
        out.push((abs & 0xff) as u8);
        abs >>= 8;
    }
    if out.last().copied().unwrap_or(0) & 0x80 != 0 {
        out.push(if value < 0 { 0x80 } else { 0x00 });
    } else if value < 0 {
        if let Some(last) = out.last_mut() {
            *last |= 0x80;
        }
    }
    out
}

/// Computes the Bonsai format-0 [`PqLock`] committing to `body`.
pub fn lock_for_body(body: &[u8]) -> Result<PqLock> {
    let code = zcash_script::script::Code(body.to_vec());
    let committed = output::PqOutput::committing_to(ParameterSet::Bonsai, &code)
        .map_err(|e| eyre!("committing to PQ script body: {e:?}"))?;
    Ok(PqLock {
        parameters: PqParameters::Bonsai,
        commitment: *committed.commitment(),
    })
}

/// Generates fresh private Bonsai keys in `signer_store` and provisions one [`ProvisionedLock`].
pub fn provision_lock(
    template: &LockTemplate,
    network: NetworkMode,
    signer_store: &BonsaiSignerStore,
) -> Result<ProvisionedLock> {
    let n = template.key_count();
    let mut signer_ids = Vec::with_capacity(n);
    let mut public_keys = Vec::with_capacity(n);
    let mut public_keys_hex = Vec::with_capacity(n);

    for _ in 0..n {
        let signer_ref = signer_store.generate_signer()?;
        let pk = hex::decode(&signer_ref.public_key_hex)
            .wrap_err("decoding freshly generated Bonsai public key")?;
        signer_ids.push(signer_ref.signer_id);
        public_keys_hex.push(signer_ref.public_key_hex);
        public_keys.push(pk);
    }

    let body = build_lock_body(template, &public_keys)?;
    let lock = lock_for_body(&body)?;
    let pq_address = PqAddress::new(network.network_kind(), lock).to_string();

    Ok(ProvisionedLock {
        template: template.clone(),
        signer_ids,
        public_keys_hex,
        body_hex: hex::encode(&body),
        commitment_hex: hex::encode(lock.commitment),
        pq_address,
    })
}

/// Builds a dry-run [`ProvisionedCase`] for a named case using synthetic 40-byte public keys.
pub fn dry_run_provision_case(
    case_id: &str,
    instance_id: &str,
    network: NetworkMode,
    return_address: &Address,
) -> Result<ProvisionedCase> {
    let spec = find_valid_case(case_id)?;
    dry_run_provision_case_spec(&spec, instance_id, network, return_address)
}

/// Builds a dry-run [`ProvisionedCase`] from any [`ValidCaseSpec`] using synthetic 40-byte
/// public keys solely for fast pre-funding fee/size quoting without generating Bonsai keys.
pub fn dry_run_provision_case_spec(
    spec: &ValidCaseSpec,
    instance_id: &str,
    network: NetworkMode,
    return_address: &Address,
) -> Result<ProvisionedCase> {
    let make_dummy_lock = |template: &LockTemplate, tag: u8| -> Result<ProvisionedLock> {
        let n = template.key_count();
        let mut signer_ids = Vec::with_capacity(n);
        let mut public_keys = Vec::with_capacity(n);
        let mut public_keys_hex = Vec::with_capacity(n);
        for i in 0..n {
            let mut pk = vec![tag; zcash_transparent::pq::bonsai::PUBLIC_KEY_BYTES];
            pk[0] = u8::try_from(i + 1).unwrap_or(1);
            pk[1] = tag;
            signer_ids.push(format!("dry-run-{tag}-{i}"));
            public_keys_hex.push(hex::encode(&pk));
            public_keys.push(pk);
        }
        let body = build_lock_body(template, &public_keys)?;
        let lock = lock_for_body(&body)?;
        let pq_address = PqAddress::new(network.network_kind(), lock).to_string();
        Ok(ProvisionedLock {
            template: template.clone(),
            signer_ids,
            public_keys_hex,
            body_hex: hex::encode(&body),
            commitment_hex: hex::encode(lock.commitment),
            pq_address,
        })
    };

    let pq_val = |idx: usize| -> i64 {
        spec.pq_coin_values_zats
            .get(idx)
            .copied()
            .unwrap_or(spec.pq_coin_value_zats)
    };

    let mut locks = Vec::new();
    let mut coin_slots = Vec::new();
    if spec.shared_lock {
        let first_tpl = spec
            .pq_locks
            .first()
            .ok_or_else(|| eyre!("case {} has no PQ lock", spec.case_id))?;
        locks.push(make_dummy_lock(first_tpl, 0x11)?);
        for idx in 0..spec.pq_locks.len() {
            coin_slots.push(ProvisionedCoinSlot {
                lock_index: Some(0),
                value_zats: pq_val(idx),
                fanout_ordinal: None,
            });
        }
    } else {
        for (idx, tpl) in spec.pq_locks.iter().enumerate() {
            locks.push(make_dummy_lock(tpl, u8::try_from(idx + 1).unwrap_or(1))?);
            coin_slots.push(ProvisionedCoinSlot {
                lock_index: Some(idx),
                value_zats: pq_val(idx),
                fanout_ordinal: None,
            });
        }
    }

    if !spec.legacy_coin_values_zats.is_empty() {
        for &legacy_val in &spec.legacy_coin_values_zats {
            coin_slots.push(ProvisionedCoinSlot {
                lock_index: None,
                value_zats: legacy_val,
                fanout_ordinal: None,
            });
        }
    } else if let Some(legacy_val) = spec.legacy_coin_value_zats {
        coin_slots.push(ProvisionedCoinSlot {
            lock_index: None,
            value_zats: legacy_val,
            fanout_ordinal: None,
        });
    }

    let rollover_templates: Vec<LockTemplate> = resolve_rollover_templates(spec);
    let mut rollover_locks = Vec::with_capacity(rollover_templates.len());
    for (idx, tpl) in rollover_templates.iter().enumerate() {
        rollover_locks.push(make_dummy_lock(tpl, u8::try_from(0x70 + idx).unwrap_or(0x7f))?);
    }
    let rollover_lock = if rollover_locks.is_empty() {
        None
    } else {
        Some(rollover_locks.remove(0))
    };

    let mut provisioned = ProvisionedCase {
        instance_id: instance_id.to_string(),
        case_id: spec.case_id.clone(),
        network,
        locks,
        rollover_lock,
        extra_rollover_locks: rollover_locks,
        coin_slots,
        spend_plan: spec.spend_plan.clone(),
        quoted_spend_fee_zats: 0,
    };
    provisioned.quoted_spend_fee_zats =
        quote_case_spend_and_validate_denomination(&provisioned, return_address)?;
    Ok(provisioned)
}

/// Provisions private Bonsai keys and lock descriptors for a named case instance BEFORE funding,
/// and quotes its final spend layout against relay policy to detect insufficient denominations early.
pub fn provision_case(
    case_id: &str,
    instance_id: &str,
    network: NetworkMode,
    return_address: &Address,
    signer_store: &BonsaiSignerStore,
) -> Result<ProvisionedCase> {
    let spec = find_valid_case(case_id)?;
    provision_case_spec(&spec, instance_id, network, return_address, signer_store)
}

/// Provisions private Bonsai keys and lock descriptors from any [`ValidCaseSpec`] BEFORE funding,
/// and quotes its final spend layout against relay policy.
pub fn provision_case_spec(
    spec: &ValidCaseSpec,
    instance_id: &str,
    network: NetworkMode,
    return_address: &Address,
    signer_store: &BonsaiSignerStore,
) -> Result<ProvisionedCase> {
    let pq_val = |idx: usize| -> i64 {
        spec.pq_coin_values_zats
            .get(idx)
            .copied()
            .unwrap_or(spec.pq_coin_value_zats)
    };

    let mut locks = Vec::new();
    let mut coin_slots = Vec::new();

    if spec.shared_lock {
        let first_tpl = spec
            .pq_locks
            .first()
            .ok_or_else(|| eyre!("case {} has no PQ lock", spec.case_id))?;
        let provisioned = provision_lock(first_tpl, network, signer_store)?;
        locks.push(provisioned);
        for idx in 0..spec.pq_locks.len() {
            coin_slots.push(ProvisionedCoinSlot {
                lock_index: Some(0),
                value_zats: pq_val(idx),
                fanout_ordinal: None,
            });
        }
    } else {
        for (idx, tpl) in spec.pq_locks.iter().enumerate() {
            let provisioned = provision_lock(tpl, network, signer_store)?;
            locks.push(provisioned);
            coin_slots.push(ProvisionedCoinSlot {
                lock_index: Some(idx),
                value_zats: pq_val(idx),
                fanout_ordinal: None,
            });
        }
    }

    if !spec.legacy_coin_values_zats.is_empty() {
        for &legacy_val in &spec.legacy_coin_values_zats {
            coin_slots.push(ProvisionedCoinSlot {
                lock_index: None,
                value_zats: legacy_val,
                fanout_ordinal: None,
            });
        }
    } else if let Some(legacy_val) = spec.legacy_coin_value_zats {
        coin_slots.push(ProvisionedCoinSlot {
            lock_index: None,
            value_zats: legacy_val,
            fanout_ordinal: None,
        });
    }

    let rollover_templates = resolve_rollover_templates(spec);
    let mut rollover_locks = Vec::with_capacity(rollover_templates.len());
    for tpl in &rollover_templates {
        rollover_locks.push(provision_lock(tpl, network, signer_store)?);
    }
    let rollover_lock = if rollover_locks.is_empty() {
        None
    } else {
        Some(rollover_locks.remove(0))
    };

    let mut provisioned = ProvisionedCase {
        instance_id: instance_id.to_string(),
        case_id: spec.case_id.clone(),
        network,
        locks,
        rollover_lock,
        extra_rollover_locks: rollover_locks,
        coin_slots,
        spend_plan: spec.spend_plan.clone(),
        quoted_spend_fee_zats: 0,
    };

    // Quote spend against final signed layout and relay policy BEFORE funding.
    let quoted_fee = quote_case_spend_and_validate_denomination(&provisioned, return_address)?;
    provisioned.quoted_spend_fee_zats = quoted_fee;
    Ok(provisioned)
}

fn resolve_rollover_templates(spec: &ValidCaseSpec) -> Vec<LockTemplate> {
    let needed = match &spec.spend_plan {
        ValidSpendPlan::PqRollover { .. } => 1,
        ValidSpendPlan::Dynamic(dyn_plan) => dyn_plan.pq_rollover_outputs_zats.len(),
        _ => 0,
    };
    if needed == 0 {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(needed);
    for i in 0..needed {
        if let Some(tpl) = spec.rollover_lock_templates.get(i) {
            out.push(tpl.clone());
        } else {
            out.push(LockTemplate::Single);
        }
    }
    out
}

/// Quotes a provisioned case's exact spend fee and validates that its coin denominations
/// satisfy the spend fee, non-dust outputs, standard input-script cap, and mempool tx size cap.
pub fn quote_case_spend_and_validate_denomination(
    case: &ProvisionedCase,
    return_address: &Address,
) -> Result<i64> {
    let mut pq_prevouts = Vec::new();
    let mut legacy_prevouts = Vec::new();
    for (idx, slot) in case.coin_slots.iter().enumerate() {
        let op = OutPoint {
            hash: zakura_chain::transaction::Hash([0x22; 32]),
            index: u32::try_from(idx).unwrap_or(0),
        };
        if let Some(lock_idx) = slot.lock_index {
            let lock = case.locks[lock_idx].pq_lock()?;
            pq_prevouts.push(ConfirmedPqCoin {
                outpoint: op,
                value_zats: slot.value_zats,
                lock,
            });
        } else {
            legacy_prevouts.push(ConfirmedLegacyCaseCoin {
                outpoint: op,
                value_zats: slot.value_zats,
                script_pubkey: return_address.script().as_raw_bytes().to_vec(),
            });
        }
    }

    let (tx, fee) = build_case_tx_internal(
        case,
        return_address,
        &pq_prevouts,
        &legacy_prevouts,
        None,
        None,
    )?;
    check_relay_standardness(&tx, fee).wrap_err_with(|| {
        format!(
            "case {} fails pre-funding relay/denomination policy check",
            case.case_id
        )
    })?;
    Ok(fee)
}

/// A confirmed PQ coin supplied to the case spend builder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfirmedPqCoin {
    /// Confirmed outpoint.
    pub outpoint: OutPoint,
    /// Confirmed value in zatoshis.
    pub value_zats: i64,
    /// Confirmed PQ lock.
    pub lock: PqLock,
}

/// A confirmed legacy P2PKH coin supplied to mixed legacy+PQ cases.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfirmedLegacyCaseCoin {
    /// Confirmed outpoint.
    pub outpoint: OutPoint,
    /// Confirmed value in zatoshis.
    pub value_zats: i64,
    /// Confirmed P2PKH locking script bytes.
    pub script_pubkey: Vec<u8>,
}

/// Builds, durably charges signing budget, signs, and locally verifies a provisioned case's
/// spending transaction.
///
/// Returns `(BuiltTxResult, Vec<(signer_id, new_signatures_issued)>)`.
pub fn build_signed_case_spend(
    case: &ProvisionedCase,
    return_address: &Address,
    pq_coins: &[ConfirmedPqCoin],
    legacy_coins: &[ConfirmedLegacyCaseCoin],
    signer_store: &BonsaiSignerStore,
    treasury_keys: &[TreasuryKey],
) -> Result<(BuiltTxResult, Vec<(String, u64)>)> {
    // Verify every supplied prevout matches the stored case descriptor.
    let expected_pq_slots: Vec<&ProvisionedCoinSlot> = case
        .coin_slots
        .iter()
        .filter(|s| s.lock_index.is_some())
        .collect();
    let expected_legacy_slots: Vec<&ProvisionedCoinSlot> = case
        .coin_slots
        .iter()
        .filter(|s| s.lock_index.is_none())
        .collect();

    ensure!(
        pq_coins.len() == expected_pq_slots.len(),
        "case {} expects {} PQ coins, got {}",
        case.case_id,
        expected_pq_slots.len(),
        pq_coins.len()
    );
    ensure!(
        legacy_coins.len() == expected_legacy_slots.len(),
        "case {} expects {} legacy coins, got {}",
        case.case_id,
        expected_legacy_slots.len(),
        legacy_coins.len()
    );

    let mut seen_outpoints = std::collections::HashSet::new();
    for (i, (coin, slot)) in pq_coins.iter().zip(&expected_pq_slots).enumerate() {
        ensure!(
            seen_outpoints.insert(coin.outpoint),
            "case {} has duplicate PQ outpoint {}",
            case.case_id,
            super::format_outpoint(&coin.outpoint)
        );
        let lock_idx = slot.lock_index.expect("filtered to Some");
        let expected_lock = case.locks[lock_idx].pq_lock()?;
        ensure!(
            coin.lock == expected_lock,
            "case {} PQ input {i} lock {} does not match provisioned descriptor {}",
            case.case_id,
            encode_pq_lock_hex(&coin.lock),
            encode_pq_lock_hex(&expected_lock)
        );
        ensure!(
            coin.value_zats == slot.value_zats,
            "case {} PQ input {i} value {} does not match provisioned value {}",
            case.case_id,
            coin.value_zats,
            slot.value_zats
        );
    }

    let expected_legacy_script = return_address.script();
    for (i, (coin, slot)) in legacy_coins.iter().zip(&expected_legacy_slots).enumerate() {
        ensure!(
            seen_outpoints.insert(coin.outpoint),
            "case {} has duplicate legacy/PQ outpoint {}",
            case.case_id,
            super::format_outpoint(&coin.outpoint)
        );
        ensure!(
            coin.script_pubkey == expected_legacy_script.as_raw_bytes(),
            "case {} legacy input {i} scriptPubKey does not match persisted return address",
            case.case_id
        );
        ensure!(
            coin.value_zats == slot.value_zats,
            "case {} legacy input {i} value {} does not match provisioned value {}",
            case.case_id,
            coin.value_zats,
            slot.value_zats
        );
    }

    let mut charges: Vec<(String, u64)> = Vec::new();
    let (tx, actual_fee) = build_case_tx_internal(
        case,
        return_address,
        pq_coins,
        legacy_coins,
        Some((signer_store, &mut charges)),
        Some(treasury_keys),
    )?;

    let built = describe_built_tx(&tx, actual_fee, None)?;

    // Local verification of every PQ and legacy input via Zakura's consensus script engine.
    let spent_legacy: Vec<Output> = legacy_coins
        .iter()
        .map(|c| Ok(Output::new(amount(c.value_zats)?, Script::new(&c.script_pubkey))))
        .collect::<Result<_>>()?;
    let spent_pq: Vec<PqOutput> = pq_coins
        .iter()
        .map(|c| {
            Ok(PqOutput {
                value: amount(c.value_zats)?,
                lock: c.lock,
            })
        })
        .collect::<Result<_>>()?;

    let (decoded, verified_fee) = verify_tx_locally(
        &built.raw_hex,
        &built.txid,
        &spent_legacy,
        &spent_pq,
        case.network,
    )
    .wrap_err_with(|| format!("local verification of case {} spend failed", case.case_id))?;
    ensure!(
        verified_fee == built.fee_zats,
        "verified spend fee {verified_fee} != reported fee {}",
        built.fee_zats
    );
    check_relay_standardness(&decoded, verified_fee)
        .wrap_err_with(|| format!("case {} spend failed relay standardness", case.case_id))?;

    Ok((built, charges))
}

/// Builds a placeholder-signed transaction (zero Bonsai signature charges) for local dry-run
/// script evaluation and size calibration.
pub fn build_placeholder_case_tx(
    case: &ProvisionedCase,
    return_address: &Address,
    pq_coins: &[ConfirmedPqCoin],
    legacy_coins: &[ConfirmedLegacyCaseCoin],
) -> Result<Transaction> {
    let (tx, _) = build_case_tx_internal(case, return_address, pq_coins, legacy_coins, None, None)?;
    Ok(tx)
}

/// Internal builder used for both placeholder quoting (`signer == None`) and real signing (`signer == Some`).
fn build_case_tx_internal(
    case: &ProvisionedCase,
    return_address: &Address,
    pq_coins: &[ConfirmedPqCoin],
    legacy_coins: &[ConfirmedLegacyCaseCoin],
    mut signer_ctx: Option<(&BonsaiSignerStore, &mut Vec<(String, u64)>)>,
    treasury_keys: Option<&[TreasuryKey]>,
) -> Result<(Transaction, i64)> {
    let mut total_in: i64 = 0;
    for c in pq_coins {
        total_in = total_in
            .checked_add(c.value_zats)
            .ok_or_else(|| eyre!("PQ input value overflow"))?;
    }
    for c in legacy_coins {
        total_in = total_in
            .checked_add(c.value_zats)
            .ok_or_else(|| eyre!("legacy input value overflow"))?;
    }

    let (default_seq, lock_time, expiry_height, extra_fee_zats) = match &case.spend_plan {
        ValidSpendPlan::Envelope {
            sequence,
            lock_time_height,
            expiry_height,
            ..
        } => (
            *sequence,
            if *lock_time_height == 0 {
                LockTime::unlocked()
            } else {
                LockTime::Height(Height(*lock_time_height))
            },
            Height(*expiry_height),
            0i64,
        ),
        ValidSpendPlan::Dynamic(dyn_plan) => {
            ensure!(
                dyn_plan.extra_fee_zats >= 0,
                "DynamicSpendPlan extra_fee_zats must be non-negative"
            );
            let lt: LockTime = dyn_plan
                .lock_time_raw
                .to_le_bytes()
                .as_slice()
                .zcash_deserialize_into()
                .wrap_err("deserializing dynamic lock_time_raw")?;
            (
                u32::MAX,
                lt,
                Height(dyn_plan.expiry_height),
                dyn_plan.extra_fee_zats,
            )
        }
        _ => (u32::MAX, LockTime::unlocked(), Height(0), 0i64),
    };

    let pq_slot_locks: Vec<&ProvisionedLock> = case
        .coin_slots
        .iter()
        .filter_map(|s| s.lock_index.map(|idx| &case.locks[idx]))
        .collect();

    let spent_legacy: Vec<Output> = legacy_coins
        .iter()
        .map(|c| Ok(Output::new(amount(c.value_zats)?, Script::new(&c.script_pubkey))))
        .collect::<Result<_>>()?;
    let spent_pq: Vec<PqOutput> = pq_coins
        .iter()
        .map(|c| {
            Ok(PqOutput {
                value: amount(c.value_zats)?,
                lock: c.lock,
            })
        })
        .collect::<Result<_>>()?;

    // Build unsigned tx for a given fee.
    let make_unsigned = |fee: i64| -> Result<Transaction> {
        let mut legacy_outputs = Vec::new();
        let mut pq_outputs = Vec::new();
        match &case.spend_plan {
            ValidSpendPlan::PqRollover {
                rollover_pq_zats, ..
            } => {
                let target_lock = match &case.rollover_lock {
                    Some(rl) => rl.pq_lock()?,
                    None => pq_coins[0].lock,
                };
                pq_outputs.push(PqOutput {
                    value: amount(*rollover_pq_zats)?,
                    lock: target_lock,
                });
                let remainder = total_in
                    .checked_sub(fee)
                    .and_then(|v| v.checked_sub(*rollover_pq_zats))
                    .ok_or_else(|| eyre!("insufficient coin value for rollover + fee"))?;
                ensure!(
                    remainder > 0,
                    "coin total {total_in} does not cover rollover {rollover_pq_zats} + fee {fee}"
                );
                legacy_outputs.push(Output::new(amount(remainder)?, return_address.script()));
            }
            ValidSpendPlan::SplitTwoReturns {
                first_output_zats, ..
            } => {
                let second = total_in
                    .checked_sub(fee)
                    .and_then(|v| v.checked_sub(*first_output_zats))
                    .ok_or_else(|| eyre!("insufficient coin value for split outputs + fee"))?;
                ensure!(
                    second > 0,
                    "coin total {total_in} does not cover first output {first_output_zats} + fee {fee}"
                );
                legacy_outputs.push(Output::new(
                    amount(*first_output_zats)?,
                    return_address.script(),
                ));
                legacy_outputs.push(Output::new(amount(second)?, return_address.script()));
            }
            ValidSpendPlan::Dynamic(dyn_plan) => {
                let rollover_locks = case.all_rollover_locks();
                ensure!(
                    rollover_locks.len() == dyn_plan.pq_rollover_outputs_zats.len(),
                    "DynamicSpendPlan expects {} rollover locks, got {}",
                    dyn_plan.pq_rollover_outputs_zats.len(),
                    rollover_locks.len()
                );

                let mut allocated: i64 = fee
                    .checked_add(dyn_plan.nsm_burn_zats)
                    .ok_or_else(|| eyre!("fee + nsm_burn_zats overflow"))?;
                for &v in &dyn_plan.legacy_output_splits_zats {
                    ensure!(v > 0, "dynamic legacy split value must be positive, got {v}");
                    allocated = allocated
                        .checked_add(v)
                        .ok_or_else(|| eyre!("dynamic legacy split sum overflow"))?;
                    legacy_outputs.push(Output::new(amount(v)?, return_address.script()));
                }
                if let Some(payload) = &dyn_plan.op_return_data {
                    let mut script = vec![0x6a]; // OP_RETURN
                    if !payload.is_empty() {
                        script.extend(push_data(payload));
                    }
                    legacy_outputs.push(Output::new(amount(0)?, Script::new(&script)));
                }

                if dyn_plan.pq_only_outputs && !dyn_plan.pq_rollover_outputs_zats.is_empty() {
                    ensure!(
                        dyn_plan.legacy_output_splits_zats.is_empty(),
                        "pq_only_outputs cannot combine with legacy_output_splits_zats"
                    );
                    let last_idx = dyn_plan.pq_rollover_outputs_zats.len() - 1;
                    for (idx, (&v, rl)) in dyn_plan
                        .pq_rollover_outputs_zats
                        .iter()
                        .zip(&rollover_locks)
                        .enumerate()
                    {
                        if idx < last_idx {
                            allocated = allocated
                                .checked_add(v)
                                .ok_or_else(|| eyre!("dynamic PQ rollover sum overflow"))?;
                            pq_outputs.push(PqOutput {
                                value: amount(v)?,
                                lock: rl.pq_lock()?,
                            });
                        } else {
                            let rem = total_in
                                .checked_sub(allocated)
                                .ok_or_else(|| {
                                    eyre!("insufficient coin total {total_in} for PQ-only outputs + fee")
                                })?;
                            ensure!(
                                rem >= 57,
                                "PQ-only remainder {rem} is below 57-zat PQ dust floor"
                            );
                            pq_outputs.push(PqOutput {
                                value: amount(rem)?,
                                lock: rl.pq_lock()?,
                            });
                        }
                    }
                } else {
                    for (&v, rl) in dyn_plan
                        .pq_rollover_outputs_zats
                        .iter()
                        .zip(&rollover_locks)
                    {
                        allocated = allocated
                            .checked_add(v)
                            .ok_or_else(|| eyre!("dynamic PQ rollover sum overflow"))?;
                        pq_outputs.push(PqOutput {
                            value: amount(v)?,
                            lock: rl.pq_lock()?,
                        });
                    }
                    let rem = total_in
                        .checked_sub(allocated)
                        .ok_or_else(|| {
                            eyre!(
                                "case {} coin total ({total_in}) does not cover outputs + fee ({allocated})",
                                case.case_id
                            )
                        })?;
                    ensure!(
                        rem > 0,
                        "case {} coin total ({total_in}) leaves non-positive return ({rem})",
                        case.case_id
                    );
                    legacy_outputs.push(Output::new(amount(rem)?, return_address.script()));
                }
            }
            _ => {
                let ret = total_in
                    .checked_sub(fee)
                    .ok_or_else(|| eyre!("fee subtraction overflow"))?;
                ensure!(
                    ret > 0,
                    "case {} coin total ({total_in} zats) does not cover spend fee ({fee} zats)",
                    case.case_id
                );
                legacy_outputs.push(Output::new(amount(ret)?, return_address.script()));
            }
        }

        let leg_ins = legacy_coins
            .iter()
            .enumerate()
            .map(|(idx, c)| {
                let seq = match &case.spend_plan {
                    ValidSpendPlan::Dynamic(d) => {
                        d.legacy_sequences.get(idx).copied().unwrap_or(default_seq)
                    }
                    _ => default_seq,
                };
                Input::PrevOut {
                    outpoint: c.outpoint,
                    unlock_script: Script::new(&[]),
                    sequence: seq,
                }
            })
            .collect();
        let pq_ins = pq_coins
            .iter()
            .enumerate()
            .map(|(idx, c)| {
                let seq = match &case.spend_plan {
                    ValidSpendPlan::Dynamic(d) => {
                        d.pq_sequences.get(idx).copied().unwrap_or(default_seq)
                    }
                    _ => default_seq,
                };
                PqInput {
                    outpoint: c.outpoint,
                    sequence: seq,
                    unlock_script: Script::new(&[]),
                }
            })
            .collect();

        let nsm_burn = match &case.spend_plan {
            ValidSpendPlan::Dynamic(d) => d.nsm_burn_zats,
            _ => 0,
        };
        super::build_v7_tx_with_nsm(
            leg_ins,
            legacy_outputs,
            pq_ins,
            pq_outputs,
            fee,
            nsm_burn,
            lock_time,
            expiry_height,
        )
    };

    // Helper: compute placeholder scriptSig for PQ input `input_idx` (with exact byte length!).
    let make_pq_unlock = |input_idx: usize,
                          tx: &Transaction,
                          real_sign: Option<(&BonsaiSignerStore, &mut Vec<(String, u64)>)>,
                          fillers_override: Option<&[usize]>|
     -> Result<Vec<u8>> {
        let lock = pq_slot_locks[input_idx];
        let body = lock.body_bytes()?;
        let digest = tx
            .v7_pq_input_sighash(&spent_legacy, &spent_pq, HashType::ALL, input_idx)
            .ok_or_else(|| eyre!("PQ input {input_idx} has no v7 sighash digest"))?;
        let signing_ctx = output::SIGNING_CONTEXT;

        let sign_slot = |slot_idx: usize,
                         signer: &mut Option<(&BonsaiSignerStore, &mut Vec<(String, u64)>)>|
         -> Result<Vec<u8>> {
            if let Some((store, charges)) = signer.as_mut() {
                let signer_id = &lock.signer_ids[slot_idx];
                let (sig, count) = store.charge_and_sign(signer_id, &digest.0, signing_ctx)?;
                charges.push((signer_id.clone(), count));
                Ok(sig)
            } else {
                Ok(vec![0x55; ParameterSet::Bonsai.signature_bytes()])
            }
        };

        let mut signer_opt = real_sign;
        let args: Vec<Vec<u8>> = match &case.spend_plan {
            ValidSpendPlan::ReturnAll { signers }
            | ValidSpendPlan::Envelope { signers, .. }
            | ValidSpendPlan::PqRollover { signers, .. }
            | ValidSpendPlan::SplitTwoReturns { signers, .. } => {
                let mut args = vec![Vec::new(); lock.signer_ids.len()];
                for &slot in signers {
                    let i = usize::from(slot.checked_sub(1).ok_or_else(|| eyre!("1-based slot"))?);
                    ensure!(i < args.len(), "signer slot {slot} out of bounds");
                    args[i] = sign_slot(i, &mut signer_opt)?;
                }
                args
            }
            ValidSpendPlan::ConditionalBranch { branch } => {
                let slot_idx = if *branch { 0 } else { 1 };
                let sig = sign_slot(slot_idx, &mut signer_opt)?;
                let selector = if *branch { vec![0x01] } else { Vec::new() };
                // Stack top first: selector popped by OP_IF, then sig popped by OP_CHECKPQSIG.
                vec![selector, sig]
            }
            ValidSpendPlan::ExactInputScriptBytes { target_bytes } => {
                let LockTemplate::Padded { drops } = lock.template else {
                    return Err(eyre!("ExactInputScriptBytes requires a Padded lock"));
                };
                let fillers = filler_sizes(drops, body.len(), *target_bytes)?;
                let mut args: Vec<Vec<u8>> = fillers
                    .iter()
                    .map(|push_bytes| vec![0x5a; data_bytes(*push_bytes)])
                    .collect();
                args.push(sign_slot(0, &mut signer_opt)?);
                args
            }
            ValidSpendPlan::ExactTransactionBytes { .. } => {
                let fillers = fillers_override
                    .ok_or_else(|| eyre!("fillers_override required for ExactTransactionBytes"))?;
                let mut args: Vec<Vec<u8>> = fillers
                    .iter()
                    .map(|push_bytes| vec![0x5a; data_bytes(*push_bytes)])
                    .collect();
                args.push(sign_slot(0, &mut signer_opt)?);
                args
            }
            ValidSpendPlan::Dynamic(_) => match &lock.template {
                LockTemplate::Custom { recipe, .. } => {
                    let mut args = Vec::with_capacity(recipe.witness_items.len());
                    for item in &recipe.witness_items {
                        match item {
                            WitnessItem::Literal { hex: lit_hex } => {
                                args.push(
                                    hex::decode(lit_hex)
                                        .wrap_err("decoding custom witness literal hex")?,
                                );
                            }
                            WitnessItem::Signature { slot_idx } => {
                                ensure!(
                                    *slot_idx < lock.signer_ids.len(),
                                    "custom witness signer slot {slot_idx} out of bounds"
                                );
                                args.push(sign_slot(*slot_idx, &mut signer_opt)?);
                            }
                        }
                    }
                    args
                }
                LockTemplate::Single | LockTemplate::SingleVerify | LockTemplate::Cltv { .. } => {
                    vec![sign_slot(0, &mut signer_opt)?]
                }
                LockTemplate::Multi { k, n } => {
                    let mut args = vec![Vec::new(); usize::from(*n)];
                    for (i, slot) in args.iter_mut().enumerate().take(usize::from(*k)) {
                        *slot = sign_slot(i, &mut signer_opt)?;
                    }
                    args
                }
                LockTemplate::Conditional => {
                    let sig = sign_slot(0, &mut signer_opt)?;
                    vec![vec![0x01], sig]
                }
                LockTemplate::Padded { drops } => {
                    let mut args = vec![Vec::new(); *drops];
                    args.push(sign_slot(0, &mut signer_opt)?);
                    args
                }
            },
        };

        Ok(encode_pq_unlock(&args, &body))
    };

    // For ExactTransactionBytes, first calibrate the filler sizes with placeholder signatures
    // so we never waste real Bonsai signature charges during size calibration!
    let tx_bytes_fillers: Option<(Vec<usize>, Vec<usize>)> =
        if let ValidSpendPlan::ExactTransactionBytes { target_bytes } = case.spend_plan {
            let LockTemplate::Padded { drops } = pq_slot_locks[0].template else {
                return Err(eyre!("ExactTransactionBytes requires a Padded lock"));
            };
            let body0 = pq_slot_locks[0].body_bytes()?;
            let body1 = pq_slot_locks[1].body_bytes()?;
            let first = filler_sizes(drops, body0.len(), target_bytes / 2)?;
            let mut second_bytes = target_bytes / 2;
            let mut calibrated = None;
            for _ in 0..3 {
                let second = filler_sizes(drops, body1.len(), second_bytes)?;
                let mut probe = make_unsigned(1)?;
                let u0 = make_pq_unlock(0, &probe, None, Some(&first))?;
                let u1 = make_pq_unlock(1, &probe, None, Some(&second))?;
                set_pq_unlocks(&mut probe, vec![u0, u1]);
                let actual = probe.zcash_serialize_to_vec()?.len();
                if actual == target_bytes {
                    calibrated = Some((first.clone(), second));
                    break;
                }
                second_bytes = (second_bytes + target_bytes)
                    .checked_sub(actual)
                    .ok_or_else(|| {
                        eyre!("tx size {actual} exceeds ExactTransactionBytes target {target_bytes}")
                    })?;
            }
            Some(calibrated.ok_or_else(|| {
                eyre!("could not calibrate padded fillers for {target_bytes} bytes")
            })?)
        } else {
            None
        };

    // Pass 1: size the transaction using placeholder signatures (zero real Bonsai charges!).
    let mut probe_tx = make_unsigned(1)?;
    let mut placeholder_pq_unlocks = Vec::with_capacity(pq_coins.len());
    for i in 0..pq_coins.len() {
        let fillers = tx_bytes_fillers
            .as_ref()
            .map(|(f0, f1)| if i == 0 { f0.as_slice() } else { f1.as_slice() });
        placeholder_pq_unlocks.push(make_pq_unlock(i, &probe_tx, None, fillers)?);
    }
    set_pq_unlocks(&mut probe_tx, placeholder_pq_unlocks);
    if !legacy_coins.is_empty() {
        let mut p2pkh_dummy = push_data(&[0x30; 73]);
        p2pkh_dummy.extend(push_data(&[0x02; 33]));
        set_legacy_unlocks(
            &mut probe_tx,
            vec![Script::new(&p2pkh_dummy); legacy_coins.len()],
        );
    }
    let mut fee = conventional_fee(&probe_tx)
        .checked_add(extra_fee_zats)
        .ok_or_else(|| eyre!("fee + extra_fee_zats overflow"))?;

    // If only quoting (no real signer), return the sized placeholder tx + exact target fee.
    if signer_ctx.is_none() {
        let mut quoted_tx = make_unsigned(fee)?;
        let mut unlocks = Vec::with_capacity(pq_coins.len());
        for i in 0..pq_coins.len() {
            let fillers = tx_bytes_fillers
                .as_ref()
                .map(|(f0, f1)| if i == 0 { f0.as_slice() } else { f1.as_slice() });
            unlocks.push(make_pq_unlock(i, &quoted_tx, None, fillers)?);
        }
        set_pq_unlocks(&mut quoted_tx, unlocks);
        if !legacy_coins.is_empty() {
            let mut p2pkh_dummy = push_data(&[0x30; 73]);
            p2pkh_dummy.extend(push_data(&[0x02; 33]));
            set_legacy_unlocks(
                &mut quoted_tx,
                vec![Script::new(&p2pkh_dummy); legacy_coins.len()],
            );
        }
        fee = conventional_fee(&quoted_tx)
            .checked_add(extra_fee_zats)
            .ok_or_else(|| eyre!("quoted fee + extra_fee_zats overflow"))?;
        return Ok((quoted_tx, fee));
    }

    // Pass 2: build the real transaction at the exact target fee and sign once!
    // (Note: Bonsai signatures are fixed-length 7,812 bytes; if a legacy input is also present,
    // sign legacy first so we know its exact DER length and guard against 1-byte DER oscillation
    // BEFORE charging Bonsai!)
    if !legacy_coins.is_empty() {
        let keys = treasury_keys
            .ok_or_else(|| eyre!("mixed legacy+PQ case requires treasury_keys for legacy input"))?;
        let mut seen_fees = std::collections::HashSet::new();
        for _ in 0..4 {
            seen_fees.insert(fee);
            let mut tx = make_unsigned(fee)?;
            let mut ph_unlocks = Vec::with_capacity(pq_coins.len());
            for i in 0..pq_coins.len() {
                let fillers = tx_bytes_fillers
                    .as_ref()
                    .map(|(f0, f1)| if i == 0 { f0.as_slice() } else { f1.as_slice() });
                ph_unlocks.push(make_pq_unlock(i, &tx, None, fillers)?);
            }
            set_pq_unlocks(&mut tx, ph_unlocks);
            let leg_unlocks = sign_legacy_inputs(&tx, legacy_coins, &spent_legacy, &spent_pq, keys)?;
            set_legacy_unlocks(&mut tx, leg_unlocks);
            let target = conventional_fee(&tx)
                .checked_add(extra_fee_zats)
                .ok_or_else(|| eyre!("mixed fee + extra_fee_zats overflow"))?;
            if target == fee || (target < fee && seen_fees.contains(&target)) {
                break;
            }
            fee = target;
        }
    }

    let mut final_tx = make_unsigned(fee)?;

    // Sign legacy inputs if any.
    if !legacy_coins.is_empty() {
        let keys = treasury_keys
            .ok_or_else(|| eyre!("mixed legacy+PQ case requires treasury_keys for legacy input"))?;
        let leg_unlocks = sign_legacy_inputs(&final_tx, legacy_coins, &spent_legacy, &spent_pq, keys)?;
        set_legacy_unlocks(&mut final_tx, leg_unlocks);
    }

    // Charge and sign every PQ input exactly once!
    let mut final_pq_unlocks = Vec::with_capacity(pq_coins.len());
    for i in 0..pq_coins.len() {
        let fillers = tx_bytes_fillers
            .as_ref()
            .map(|(f0, f1)| if i == 0 { f0.as_slice() } else { f1.as_slice() });
        let reborrow = signer_ctx
            .as_mut()
            .map(|(store, charges)| (*store, &mut **charges));
        final_pq_unlocks.push(make_pq_unlock(i, &final_tx, reborrow, fillers)?);
    }
    set_pq_unlocks(&mut final_tx, final_pq_unlocks);

    let conv = conventional_fee(&final_tx);
    let expected_fee = conv
        .checked_add(extra_fee_zats)
        .ok_or_else(|| eyre!("expected fee + extra_fee_zats overflow"))?;
    if legacy_coins.is_empty() {
        ensure!(
            expected_fee == fee,
            "final signed spend fee {fee} diverged from expected {expected_fee} (conventional {conv} + extra {extra_fee_zats})"
        );
    } else {
        ensure!(
            fee >= expected_fee && fee - expected_fee <= 800,
            "final signed mixed spend fee {fee} diverged outside DER-oscillation tolerance from expected {expected_fee}"
        );
    }

    if let ValidSpendPlan::ExactTransactionBytes { target_bytes } = case.spend_plan {
        let actual_len = final_tx.zcash_serialize_to_vec()?.len();
        ensure!(
            actual_len == target_bytes,
            "ExactTransactionBytes built {actual_len} bytes, expected {target_bytes}"
        );
    }

    Ok((final_tx, fee))
}

fn sign_legacy_inputs(
    tx: &Transaction,
    legacy_coins: &[ConfirmedLegacyCaseCoin],
    spent_legacy: &[Output],
    spent_pq: &[PqOutput],
    treasury_keys: &[TreasuryKey],
) -> Result<Vec<Script>> {
    let sighasher = SigHasher::new(
        tx,
        NetworkUpgrade::Nu8,
        Arc::new(spent_legacy.to_vec()),
        spent_pq,
    )
    .map_err(|e| eyre!("creating v7 sighasher for mixed legacy input: {e}"))?;

    let mut unlocks = Vec::with_capacity(legacy_coins.len());
    for (idx, coin) in legacy_coins.iter().enumerate() {
        let owner = treasury_keys
            .iter()
            .find(|k| k.p2pkh_script().as_raw_bytes() == coin.script_pubkey.as_slice())
            .ok_or_else(|| eyre!("missing treasury key for mixed legacy input {idx}"))?;
        let digest = sighasher
            .v7_transparent_sighash(HashType::ALL, idx)
            .ok_or_else(|| eyre!("no v7 transparent sighash for legacy input {idx}"))?;
        let sig = owner.sign_v7_p2pkh_digest(digest.0);
        let mut script = push_data(&sig);
        script.extend(push_data(&owner.compressed_pubkey()));
        unlocks.push(Script::new(&script));
    }
    Ok(unlocks)
}

/// Encodes a PQ input script: arguments (slot 1 on top, so pushed last) followed by `body`.
pub fn encode_pq_unlock(args: &[Vec<u8>], body: &[u8]) -> Vec<u8> {
    let mut script = Vec::new();
    for arg in args.iter().rev() {
        script.extend(push_data(arg));
    }
    script.extend(push_data(body));
    script
}

fn set_pq_unlocks(tx: &mut Transaction, unlocks: Vec<Vec<u8>>) {
    if let Transaction::V7 { v7_fields, .. } = tx {
        for (input, unlock) in v7_fields.pq_inputs.iter_mut().zip(unlocks) {
            input.unlock_script = Script::new(&unlock);
        }
    }
}

fn set_legacy_unlocks(tx: &mut Transaction, unlocks: Vec<Script>) {
    if let Transaction::V7 { inputs, .. } = tx {
        for (input, unlock) in inputs.iter_mut().zip(unlocks) {
            if let Input::PrevOut { unlock_script, .. } = input {
                *unlock_script = unlock;
            }
        }
    }
}

/// Computes `drops` minimal filler push sizes so a padded single-key input script has exact
/// length `input_bytes`.
fn filler_sizes(drops: usize, body_bytes: usize, input_bytes: usize) -> Result<Vec<usize>> {
    let body_push = push_data(&vec![0; body_bytes]).len();
    let mut rest = input_bytes
        .checked_sub(SIGNATURE_PUSH_BYTES + body_push)
        .ok_or_else(|| eyre!("{input_bytes} bytes cannot hold a signature and body"))?;
    let mut sizes = Vec::with_capacity(drops);
    for left in (1..=drops).rev() {
        let max = rest
            .saturating_sub(3 * (left - 1))
            .min(SIGNATURE_PUSH_BYTES);
        let size = (3..=max)
            .rev()
            .find(|size| {
                let after = rest - size;
                is_push_size(*size) && (left > 1 || after == 0) && (left == 1 || after >= 3)
            })
            .ok_or_else(|| eyre!("no minimal pushes fill {rest} bytes"))?;
        sizes.push(size);
        rest -= size;
    }
    ensure!(
        rest == 0,
        "{rest} bytes left over after {drops} fillers"
    );
    Ok(sizes)
}

fn is_push_size(size: usize) -> bool {
    matches!(size, 3..=76 | 78..=257 | 259..=SIGNATURE_PUSH_BYTES)
}

fn data_bytes(push_bytes: usize) -> usize {
    match push_bytes {
        3..=76 => push_bytes - 1,
        78..=257 => push_bytes - 2,
        _ => push_bytes - 3,
    }
}

/// Outcome of locally verifying an offline expected-refusal case.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalRefusalResult {
    /// Case ID.
    pub case_id: String,
    /// Whether the local verifier rejected the transaction as expected.
    pub rejected_as_expected: bool,
    /// Exact error reason produced by Zakura's local script/consensus/relay checks.
    pub refusal_reason: String,
}

/// Runs an offline expected-refusal case locally against Zakura's script evaluator and
/// relay policy without spending fork funds.
pub fn run_local_refusal_case(
    case_id: &str,
    network: NetworkMode,
) -> Result<LocalRefusalResult> {
    use zcash_transparent::pq::bonsai;

    let seed_key = |s: u64| -> bonsai::SigningKey {
        let mut bytes = [0u8; bonsai::SEED_BYTES];
        for (b, sb) in bytes.iter_mut().zip(s.to_le_bytes().iter().cycle()) {
            *b = *sb;
        }
        bonsai::SigningKey::from_seed(bonsai::KeyMode::Regular, &bytes)
    };
    let ret_key = TreasuryKey::generate(network)?;
    let ret_addr = ret_key.address();
    let ctx = output::SIGNING_CONTEXT;

    let make_single = || -> Result<(bonsai::SigningKey, Vec<u8>, PqLock, ConfirmedPqCoin)> {
        let k = seed_key(100);
        let body = build_lock_body(&LockTemplate::Single, &[k.public_key().to_vec()])?;
        let lock = lock_for_body(&body)?;
        let coin = ConfirmedPqCoin {
            outpoint: OutPoint {
                hash: zakura_chain::transaction::Hash([0x33; 32]),
                index: 1,
            },
            value_zats: DEFAULT_CASE_COIN_ZATS,
            lock,
        };
        Ok((k, body, lock, coin))
    };

    let eval = |tx: &Transaction, spent_pq: &[PqOutput], fee: i64| -> Result<(), String> {
        let raw_hex = hex::encode(tx.zcash_serialize_to_vec().map_err(|e| e.to_string())?);
        let txid = tx.hash().to_string();
        let (decoded, verified_fee) = verify_tx_locally(&raw_hex, &txid, &[], spent_pq, network)
            .map_err(|e| format!("{e:#}"))?;
        if verified_fee != fee {
            return Err(format!("fee mismatch: verified {verified_fee} != {fee}"));
        }
        check_relay_standardness(&decoded, verified_fee).map_err(|e| format!("{e:#}"))?;
        Ok(())
    };

    type RefusalMutator<'a> =
        &'a dyn Fn(&bonsai::SigningKey, &[u8], &[u8]) -> Result<(Vec<Vec<u8>>, Vec<u8>)>;
    type TxMutator<'a> = &'a dyn Fn(&mut Transaction) -> Result<()>;

    let build_single_with = |mutator: RefusalMutator<'_>,
                             extra_fee: i64,
                             tx_edit: TxMutator<'_>|
     -> Result<Result<(), String>> {
        let (k, body, lock, coin) = make_single()?;
        let spent = vec![PqOutput {
            value: amount(coin.value_zats)?,
            lock,
        }];
        let mut fee = 21_200 + extra_fee;
        for pass in 0..2 {
            let mut tx = build_v7_tx(
                Vec::new(),
                vec![Output::new(amount(coin.value_zats - fee)?, ret_addr.script())],
                vec![PqInput {
                    outpoint: coin.outpoint,
                    sequence: u32::MAX,
                    unlock_script: Script::new(&[]),
                }],
                Vec::new(),
                fee,
                LockTime::unlocked(),
                Height(0),
            )?;
            tx_edit(&mut tx)?;
            if pass == 0 {
                // Size pass with placeholder 7,812-byte signature to avoid double Bonsai signing.
                let placeholder = vec![0x55; ParameterSet::Bonsai.signature_bytes()];
                set_pq_unlocks(&mut tx, vec![encode_pq_unlock(&[placeholder], &body)]);
                fee = conventional_fee(&tx) + extra_fee;
                continue;
            }
            let digest = tx
                .v7_pq_input_sighash(&[], &spent, HashType::ALL, 0)
                .ok_or_else(|| eyre!("no digest"))?;
            let (args, use_body) = mutator(&k, &body, &digest.0)?;
            set_pq_unlocks(&mut tx, vec![encode_pq_unlock(&args, &use_body)]);
            return Ok(eval(&tx, &spent, fee));
        }
        unreachable!()
    };

    let outcome: Result<(), String> = match case_id {
        "single-outsider-signs" => {
            let outsider = seed_key(999);
            build_single_with(
                &|_, body, d| {
                    let sig = outsider.sign(d, ctx).map_err(|e| eyre!("{e:?}"))?;
                    Ok((vec![sig], body.to_vec()))
                },
                0,
                &|_| Ok(()),
            )?
        }
        "single-corrupted-sig" => build_single_with(
            &|k, body, d| {
                let mut sig = k.sign(d, ctx).map_err(|e| eyre!("{e:?}"))?;
                sig[100] ^= 0x01;
                Ok((vec![sig], body.to_vec()))
            },
            0,
            &|_| Ok(()),
        )?,
        "single-truncated-sig" => build_single_with(
            &|k, body, d| {
                let mut sig = k.sign(d, ctx).map_err(|e| eyre!("{e:?}"))?;
                sig.pop();
                Ok((vec![sig], body.to_vec()))
            },
            0,
            &|_| Ok(()),
        )?,
        "single-suffixed-signature" => build_single_with(
            &|k, body, d| {
                let mut sig = k.sign(d, ctx).map_err(|e| eyre!("{e:?}"))?;
                sig.push(0x01);
                Ok((vec![sig], body.to_vec()))
            },
            0,
            &|_| Ok(()),
        )?,
        "single-empty-sig" => {
            build_single_with(&|_, body, _| Ok((vec![Vec::new()], body.to_vec())), 0, &|_| Ok(()))?
        }
        "single-wrong-digest" => build_single_with(
            &|k, body, d| {
                let mut other = d.to_vec();
                *other.last_mut().expect("non-empty") ^= 0x01;
                let sig = k.sign(&other, ctx).map_err(|e| eyre!("{e:?}"))?;
                Ok((vec![sig], body.to_vec()))
            },
            0,
            &|_| Ok(()),
        )?,
        "single-wrong-body" => {
            let outsider = seed_key(999);
            let other_body =
                build_lock_body(&LockTemplate::Single, &[outsider.public_key().to_vec()])?;
            build_single_with(
                &|_, _, d| {
                    let sig = outsider.sign(d, ctx).map_err(|e| eyre!("{e:?}"))?;
                    Ok((vec![sig], other_body.clone()))
                },
                0,
                &|_| Ok(()),
            )?
        }
        "low-fee" => build_single_with(
            &|k, body, d| {
                let sig = k.sign(d, ctx).map_err(|e| eyre!("{e:?}"))?;
                Ok((vec![sig], body.to_vec()))
            },
            -1,
            &|_| Ok(()),
        )?,
        "fee-mismatch" => build_single_with(
            &|k, body, d| {
                let sig = k.sign(d, ctx).map_err(|e| eyre!("{e:?}"))?;
                Ok((vec![sig], body.to_vec()))
            },
            0,
            &|tx| {
                if let Transaction::V7 { v7_fields, .. } = tx {
                    let fee = -i64::from(v7_fields.value_deltas.fee);
                    v7_fields.value_deltas = ValueDeltas {
                        transparent: zakura_chain::amount::Amount::try_from(fee + 1)?,
                        fee: zakura_chain::amount::Amount::try_from(-(fee + 1))?,
                        ..ValueDeltas::default()
                    };
                }
                Ok(())
            },
        )?,
        "pq-output-dust-56" => {
            let (_, _, lock, _) = make_single()?;
            build_single_with(
                &|k, body, d| {
                    let sig = k.sign(d, ctx).map_err(|e| eyre!("{e:?}"))?;
                    Ok((vec![sig], body.to_vec()))
                },
                0,
                &move |tx| {
                    if let Transaction::V7 {
                        outputs, v7_fields, ..
                    } = tx
                    {
                        v7_fields.pq_outputs.push(PqOutput {
                            value: amount(56)?,
                            lock,
                        });
                        let paid = i64::from(outputs[0].value) - 56;
                        outputs[0] = Output::new(amount(paid)?, outputs[0].lock_script.clone());
                    }
                    Ok(())
                },
            )?
        }
        "multi-2of3-one-sig" | "multi-2of3-three-sigs" | "multi-2of3-swapped" => {
            let ks: Vec<bonsai::SigningKey> = (200..203).map(seed_key).collect();
            let pks: Vec<Vec<u8>> = ks.iter().map(|k| k.public_key().to_vec()).collect();
            let body = build_lock_body(&LockTemplate::Multi { k: 2, n: 3 }, &pks)?;
            let lock = lock_for_body(&body)?;
            let spent = vec![PqOutput {
                value: amount(DEFAULT_CASE_COIN_ZATS)?,
                lock,
            }];
            let mut tx = build_v7_tx(
                Vec::new(),
                vec![Output::new(
                    amount(DEFAULT_CASE_COIN_ZATS - 100_000)?,
                    ret_addr.script(),
                )],
                vec![PqInput {
                    outpoint: OutPoint {
                        hash: zakura_chain::transaction::Hash([0x44; 32]),
                        index: 1,
                    },
                    sequence: u32::MAX,
                    unlock_script: Script::new(&[]),
                }],
                Vec::new(),
                100_000,
                LockTime::unlocked(),
                Height(0),
            )?;
            let d = tx
                .v7_pq_input_sighash(&[], &spent, HashType::ALL, 0)
                .ok_or_else(|| eyre!("no digest"))?;
            let mut args = vec![Vec::new(); 3];
            match case_id {
                "multi-2of3-one-sig" => {
                    args[0] = ks[0].sign(&d.0, ctx).map_err(|e| eyre!("{e:?}"))?;
                }
                "multi-2of3-three-sigs" => {
                    for i in 0..3 {
                        args[i] = ks[i].sign(&d.0, ctx).map_err(|e| eyre!("{e:?}"))?;
                    }
                }
                "multi-2of3-swapped" => {
                    args[0] = ks[1].sign(&d.0, ctx).map_err(|e| eyre!("{e:?}"))?;
                    args[1] = ks[0].sign(&d.0, ctx).map_err(|e| eyre!("{e:?}"))?;
                }
                _ => unreachable!(),
            }
            set_pq_unlocks(&mut tx, vec![encode_pq_unlock(&args, &body)]);
            eval(&tx, &spent, 100_000)
        }
        "multi-21of21-too-many-checks" => {
            let ks: Vec<bonsai::SigningKey> = (300..321).map(seed_key).collect();
            let pks: Vec<Vec<u8>> = ks.iter().map(|k| k.public_key().to_vec()).collect();
            let body = build_lock_body(&LockTemplate::Multi { k: 21, n: 21 }, &pks)?;
            let lock = lock_for_body(&body)?;
            let spent = vec![PqOutput {
                value: amount(DEFAULT_CASE_COIN_ZATS)?,
                lock,
            }];
            let mut tx = build_v7_tx(
                Vec::new(),
                vec![Output::new(
                    amount(DEFAULT_CASE_COIN_ZATS - 500_000)?,
                    ret_addr.script(),
                )],
                vec![PqInput {
                    outpoint: OutPoint {
                        hash: zakura_chain::transaction::Hash([0x55; 32]),
                        index: 1,
                    },
                    sequence: u32::MAX,
                    unlock_script: Script::new(&[]),
                }],
                Vec::new(),
                500_000,
                LockTime::unlocked(),
                Height(0),
            )?;
            let d = tx
                .v7_pq_input_sighash(&[], &spent, HashType::ALL, 0)
                .ok_or_else(|| eyre!("no digest"))?;
            let args: Vec<Vec<u8>> = ks
                .iter()
                .map(|k| k.sign(&d.0, ctx).map_err(|e| eyre!("{e:?}")))
                .collect::<Result<_>>()?;
            set_pq_unlocks(&mut tx, vec![encode_pq_unlock(&args, &body)]);
            eval(&tx, &spent, 500_000)
        }
        "input-script-standard-over" => {
            let k = seed_key(400);
            let body = build_lock_body(&LockTemplate::Padded { drops: 21 }, &[k.public_key().to_vec()])?;
            let lock = lock_for_body(&body)?;
            let spent = vec![PqOutput {
                value: amount(DEFAULT_CASE_COIN_ZATS)?,
                lock,
            }];
            let fillers = filler_sizes(21, body.len(), MAX_STANDARD_PQ_SCRIPTSIG_SIZE + 1)?;
            let mut tx = build_v7_tx(
                Vec::new(),
                vec![Output::new(
                    amount(DEFAULT_CASE_COIN_ZATS - 500_000)?,
                    ret_addr.script(),
                )],
                vec![PqInput {
                    outpoint: OutPoint {
                        hash: zakura_chain::transaction::Hash([0x66; 32]),
                        index: 1,
                    },
                    sequence: u32::MAX,
                    unlock_script: Script::new(&[]),
                }],
                Vec::new(),
                500_000,
                LockTime::unlocked(),
                Height(0),
            )?;
            let d = tx
                .v7_pq_input_sighash(&[], &spent, HashType::ALL, 0)
                .ok_or_else(|| eyre!("no digest"))?;
            let mut args: Vec<Vec<u8>> = fillers
                .iter()
                .map(|pb| vec![0x5a; data_bytes(*pb)])
                .collect();
            args.push(k.sign(&d.0, ctx).map_err(|e| eyre!("{e:?}"))?);
            set_pq_unlocks(&mut tx, vec![encode_pq_unlock(&args, &body)]);
            eval(&tx, &spent, 500_000)
        }
        "tx-mempool-over" => {
            let k = seed_key(401);
            let body = build_lock_body(&LockTemplate::Padded { drops: 20 }, &[k.public_key().to_vec()])?;
            let lock = lock_for_body(&body)?;
            let target = MEMPOOL_MAX_TRANSACTION_BYTES + 1;
            let spent = vec![
                PqOutput {
                    value: amount(DEFAULT_CASE_COIN_ZATS)?,
                    lock,
                },
                PqOutput {
                    value: amount(DEFAULT_CASE_COIN_ZATS)?,
                    lock,
                },
            ];
            let first = filler_sizes(20, body.len(), target / 2)?;
            let mut second_bytes = target / 2;
            let mut built_tx = None;
            for _ in 0..3 {
                let second = filler_sizes(20, body.len(), second_bytes)?;
                let mut tx = build_v7_tx(
                    Vec::new(),
                    vec![Output::new(
                        amount(2 * DEFAULT_CASE_COIN_ZATS - 900_000)?,
                        ret_addr.script(),
                    )],
                    vec![
                        PqInput {
                            outpoint: OutPoint {
                                hash: zakura_chain::transaction::Hash([0x77; 32]),
                                index: 1,
                            },
                            sequence: u32::MAX,
                            unlock_script: Script::new(&[]),
                        },
                        PqInput {
                            outpoint: OutPoint {
                                hash: zakura_chain::transaction::Hash([0x77; 32]),
                                index: 2,
                            },
                            sequence: u32::MAX,
                            unlock_script: Script::new(&[]),
                        },
                    ],
                    Vec::new(),
                    900_000,
                    LockTime::unlocked(),
                    Height(0),
                )?;
                let mut unlocks = Vec::new();
                for (i, fl) in [&first, &second].iter().enumerate() {
                    let d = tx
                        .v7_pq_input_sighash(&[], &spent, HashType::ALL, i)
                        .ok_or_else(|| eyre!("no digest"))?;
                    let mut args: Vec<Vec<u8>> = fl
                        .iter()
                        .map(|pb| vec![0x5a; data_bytes(*pb)])
                        .collect();
                    args.push(k.sign(&d.0, ctx).map_err(|e| eyre!("{e:?}"))?);
                    unlocks.push(encode_pq_unlock(&args, &body));
                }
                set_pq_unlocks(&mut tx, unlocks);
                let actual = tx.zcash_serialize_to_vec()?.len();
                if actual == target {
                    built_tx = Some(tx);
                    break;
                }
                second_bytes = (second_bytes + target)
                    .checked_sub(actual)
                    .ok_or_else(|| eyre!("size calibration underflow"))?;
            }
            let tx = built_tx.ok_or_else(|| eyre!("failed to size tx-mempool-over"))?;
            eval(&tx, &spent, 900_000)
        }
        other => {
            return Err(eyre!("unknown local refusal case {other:?}"));
        }
    };

    match outcome {
        Err(reason) => Ok(LocalRefusalResult {
            case_id: case_id.to_string(),
            rejected_as_expected: true,
            refusal_reason: reason,
        }),
        Ok(()) => Ok(LocalRefusalResult {
            case_id: case_id.to_string(),
            rejected_as_expected: false,
            refusal_reason: "UNEXPECTEDLY ACCEPTED".to_string(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn first_release_and_extended_cases_sign_and_verify_on_testnet_and_regtest() {
        let dir = tempdir().expect("tempdir");
        let store = BonsaiSignerStore::open(dir.path()).expect("store");
        let treasury = TreasuryKey::generate(NetworkMode::Testnet).expect("treasury");

        for &case_id in &[
            "single-valid",
            "multi-2of3-valid",
            "multi-2of3-keys-1-3",
            "multi-2of3-keys-2-3",
            "multi-20of20-two-inputs",
            "single-verify-valid",
            "conditional-if-valid",
            "conditional-else-valid",
            "cltv-satisfied-valid",
            "multi-2of21-valid",
            "pq-rollover-valid",
            "pq-output-min-57",
            "pq-distinct-locks-two-inputs",
            "mixed-legacy-pq-valid",
            "nonfinal-sequence-valid",
            "pq-two-outputs-split",
            "input-script-standard-max",
            "tx-mempool-max",
        ] {
            let prov = provision_case(
                case_id,
                &format!("inst-{case_id}"),
                NetworkMode::Testnet,
                &treasury.address(),
                &store,
            )
            .unwrap_or_else(|e| panic!("provision {case_id} failed: {e:#}"));

            let mut pq_coins = Vec::new();
            let mut leg_coins = Vec::new();
            for (idx, slot) in prov.coin_slots.iter().enumerate() {
                let op = OutPoint {
                    hash: zakura_chain::transaction::Hash([0x99; 32]),
                    index: u32::try_from(idx + 1).expect("u32"),
                };
                if let Some(lock_idx) = slot.lock_index {
                    pq_coins.push(ConfirmedPqCoin {
                        outpoint: op,
                        value_zats: slot.value_zats,
                        lock: prov.locks[lock_idx].pq_lock().expect("lock"),
                    });
                } else {
                    leg_coins.push(ConfirmedLegacyCaseCoin {
                        outpoint: op,
                        value_zats: slot.value_zats,
                        script_pubkey: treasury.p2pkh_script().as_raw_bytes().to_vec(),
                    });
                }
            }

            let (built, charges) = build_signed_case_spend(
                &prov,
                &treasury.address(),
                &pq_coins,
                &leg_coins,
                &store,
                std::slice::from_ref(&treasury),
            )
            .unwrap_or_else(|e| panic!("build_signed_case_spend {case_id} failed: {e:#}"));

            assert!(!built.raw_hex.is_empty());
            assert!(!charges.is_empty());
            assert_eq!(built.fee_zats, prov.quoted_spend_fee_zats);
        }

        // Also confirm Regtest signing context verifies under Regtest.
        let reg_treasury = TreasuryKey::generate(NetworkMode::Regtest).expect("reg");
        let reg_prov = provision_case(
            "single-valid",
            "inst-reg-single",
            NetworkMode::Regtest,
            &reg_treasury.address(),
            &store,
        )
        .expect("reg prov");
        assert!(reg_prov.locks[0].pq_address.starts_with("turegtest1"));
        let coin = ConfirmedPqCoin {
            outpoint: OutPoint {
                hash: zakura_chain::transaction::Hash([0xab; 32]),
                index: 1,
            },
            value_zats: DEFAULT_CASE_COIN_ZATS,
            lock: reg_prov.locks[0].pq_lock().expect("lock"),
        };
        let (built, _) = build_signed_case_spend(
            &reg_prov,
            &reg_treasury.address(),
            &[coin],
            &[],
            &store,
            &[],
        )
        .expect("regtest spend");
        assert!(!built.txid.is_empty());
    }

    #[test]
    fn all_local_refusal_cases_reject_as_expected() {
        for &case_id in LOCAL_REFUSAL_CASES {
            let res = run_local_refusal_case(case_id, NetworkMode::Testnet)
                .unwrap_or_else(|e| panic!("local refusal {case_id} errored: {e:#}"));
            assert!(
                res.rejected_as_expected,
                "local refusal case {case_id} should have been rejected"
            );
        }
    }
}
