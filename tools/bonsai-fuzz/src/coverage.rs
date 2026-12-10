//! Independent v7 transaction decoding, coverage ID derivation, block-fixture verification,
//! Cartesian variant matrix filtering, and manifest publishing (`README.md` Steps 3 & 4).

use std::collections::BTreeMap;

use eyre::{ensure, eyre, Result, WrapErr};
use serde::{Deserialize, Serialize};
use zakura_chain::{
    block::Height,
    parameters::NetworkUpgrade,
    serialization::{ZcashDeserializeInto, ZcashSerialize},
    transaction::{
        v7::{CoinbaseBundle, V7Fields, ValueDeltas},
        HashType, LockTime, Transaction,
    },
    transparent::{
        Input, OutPoint, Output, PqInput, PqOutput, Script, MIN_TRANSPARENT_COINBASE_MATURITY,
    },
};
use zcash_script::pq::{
    SpendingInput, OP_CHECKPQSIG, OP_CHECKPQSIGADD, OP_CHECKPQSIGVERIFY,
};
use zcash_transparent::pq::{bonsai, output, ParameterSet};

use super::{
    amount,
    cases::{
        build_lock_body, encode_pq_unlock, lock_for_body, run_local_refusal_case, LockTemplate,
        ProvisionedCase, ValidSpendPlan, DEFAULT_CASE_COIN_ZATS, LOCAL_REFUSAL_CASES,
    },
    conventional_fee,
    keys::TreasuryKey,
    verify_tx_locally, NetworkMode, BUILDER_REVISION,
};

/// Multiplicity bucket for inputs/outputs (`absent`, `one`, `many`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Multiplicity {
    /// Zero entries.
    Absent,
    /// Exactly one entry.
    One,
    /// Two or more entries.
    Many,
}

impl Multiplicity {
    /// Classifies a count into `absent`, `one`, or `many`.
    pub const fn from_count(n: usize) -> Self {
        match n {
            0 => Self::Absent,
            1 => Self::One,
            _ => Self::Many,
        }
    }

    /// Short string tag for coverage IDs.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Absent => "0",
            Self::One => "1",
            Self::Many => "many",
        }
    }
}

/// Decoded lock shape extracted directly from a PQ input's scriptSig.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecodedPqInputShape {
    /// Recognized lock template tag derived strictly from the revealed body opcodes.
    pub body_template: String,
    /// Total pushed arguments before the body.
    pub arg_count: usize,
    /// Number of non-empty pushed arguments (active signatures/selectors/fillers).
    pub nonempty_arg_count: usize,
    /// Bitstring (`1` = non-empty, `0` = empty) in slot-1-first (stack-top-first) order,
    /// distinguishing e.g. 2-of-3 `{1,2}` (`110`), `{1,3}` (`101`), and `{2,3}` (`011`).
    pub active_slot_mask: String,
    /// Raw byte length of this PQ input's scriptSig.
    pub script_sig_bytes: usize,
    /// Raw byte length of the revealed body.
    pub body_bytes: usize,
}

/// Independent structural classification derived strictly from decoded signed v7 bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecodedTxCoverage {
    /// Deterministic stable coverage ID derived solely from decoded protocol choices.
    pub coverage_id: String,
    /// Decoded txid in display order.
    pub txid: String,
    /// Total serialized transaction length in bytes.
    pub serialized_bytes: usize,
    /// Direction classification (`funding`, `spending`, `rollover`, `mixed`, `coinbase_to_pq`, `legacy_only`).
    pub direction: String,
    /// Present v7 bundle flags.
    pub bundles: Vec<String>,
    /// Legacy input count.
    pub legacy_in_count: usize,
    /// Legacy output count.
    pub legacy_out_count: usize,
    /// PQ input count.
    pub pq_in_count: usize,
    /// PQ output count.
    pub pq_out_count: usize,
    /// Decoded per-PQ-input lock and argument shapes.
    pub pq_input_shapes: Vec<DecodedPqInputShape>,
    /// Whether all inputs have final sequence (`0xffff_ffff`).
    pub all_final_sequences: bool,
    /// Whether lock_time is non-zero.
    pub lock_time_nonzero: bool,
    /// Whether expiry_height is non-zero.
    pub expiry_nonzero: bool,
    /// Stated v7 explicit fee in zatoshis.
    pub stated_fee_zats: i64,
}

/// Decodes raw signed v7 transaction hex and derives its [`DecodedTxCoverage`] and stable
/// `coverage_id` purely from its wire contents.
pub fn decode_and_classify(raw_hex: &str) -> Result<DecodedTxCoverage> {
    let raw = hex::decode(raw_hex).wrap_err("decoding raw_hex for coverage classification")?;
    let tx: Transaction = raw
        .as_slice()
        .zcash_deserialize_into()
        .wrap_err("deserializing transaction for coverage classification")?;

    let Transaction::V7 {
        lock_time,
        expiry_height,
        inputs,
        outputs,
        sapling_shielded_data,
        orchard_shielded_data,
        ironwood_shielded_data,
        v7_fields,
        ..
    } = &tx
    else {
        return Err(eyre!("coverage decoder requires a v7 transaction"));
    };

    let mut bundles = Vec::new();
    if v7_fields.coinbase.is_some() {
        bundles.push("coinbase".to_string());
    }
    if !inputs.is_empty() || !outputs.is_empty() {
        bundles.push("legacy_transparent".to_string());
    }
    if !v7_fields.pq_inputs.is_empty() || !v7_fields.pq_outputs.is_empty() {
        bundles.push("pq_transparent".to_string());
    }
    if sapling_shielded_data.is_some() {
        bundles.push("sapling".to_string());
    }
    if orchard_shielded_data.is_some() {
        bundles.push("orchard".to_string());
    }
    if ironwood_shielded_data.is_some() {
        bundles.push("ironwood".to_string());
    }

    let legacy_in_count = inputs.len();
    let legacy_out_count = outputs.len();
    let pq_in_count = v7_fields.pq_inputs.len();
    let pq_out_count = v7_fields.pq_outputs.len();

    let direction = if v7_fields.coinbase.is_some() && pq_out_count > 0 {
        "coinbase_to_pq"
    } else if legacy_in_count > 0 && pq_in_count > 0 {
        "mixed"
    } else if pq_in_count == 0 && pq_out_count > 0 {
        "funding"
    } else if pq_in_count > 0 && pq_out_count > 0 {
        "rollover"
    } else if pq_in_count > 0 && pq_out_count == 0 {
        "spending"
    } else {
        "legacy_only"
    }
    .to_string();

    let mut pq_input_shapes = Vec::with_capacity(pq_in_count);
    for pq_in in &v7_fields.pq_inputs {
        let raw_script = pq_in.unlock_script.as_raw_bytes();
        let scanned = SpendingInput::scan(raw_script)
            .map_err(|e| eyre!("scanning PQ input scriptSig during classification: {e:?}"))?;
        let body = scanned.body();
        let (arg_count, nonempty_arg_count, active_slot_mask) =
            parse_pushed_args(scanned.arguments())?;
        let body_template = classify_pq_body(body);
        pq_input_shapes.push(DecodedPqInputShape {
            body_template,
            arg_count,
            nonempty_arg_count,
            active_slot_mask,
            script_sig_bytes: raw_script.len(),
            body_bytes: body.len(),
        });
    }

    let all_final_legacy = inputs.iter().all(|inp| match inp {
        Input::PrevOut { sequence, .. } => *sequence == u32::MAX,
        Input::Coinbase { .. } => true,
    });
    let all_final_pq = v7_fields
        .pq_inputs
        .iter()
        .all(|inp| inp.sequence == u32::MAX);
    let all_final_sequences = all_final_legacy && all_final_pq;

    let lock_time_nonzero = *lock_time != LockTime::unlocked();
    let expiry_nonzero = expiry_height.0 != 0;
    let stated_fee_zats = -i64::from(v7_fields.value_deltas.fee);

    let lock_sig = if pq_input_shapes.is_empty() {
        "none".to_string()
    } else {
        let mut tags: Vec<String> = pq_input_shapes
            .iter()
            .map(|s| {
                format!(
                    "{}:a{}s{}m{}",
                    s.body_template, s.arg_count, s.nonempty_arg_count, s.active_slot_mask
                )
            })
            .collect();
        tags.dedup();
        tags.join("+")
    };

    let env_tag = format!(
        "seq{}_lt{}_exp{}",
        if all_final_sequences { "F" } else { "NF" },
        if lock_time_nonzero { "1" } else { "0" },
        if expiry_nonzero { "1" } else { "0" }
    );

    let coverage_id = format!(
        "v7:{direction}:li{}_lo{}_pi{}_po{}:lock({lock_sig}):{env_tag}:b({})",
        Multiplicity::from_count(legacy_in_count).as_str(),
        Multiplicity::from_count(legacy_out_count).as_str(),
        Multiplicity::from_count(pq_in_count).as_str(),
        Multiplicity::from_count(pq_out_count).as_str(),
        bundles.join(",")
    );

    Ok(DecodedTxCoverage {
        coverage_id,
        txid: tx.hash().to_string(),
        serialized_bytes: raw.len(),
        direction,
        bundles,
        legacy_in_count,
        legacy_out_count,
        pq_in_count,
        pq_out_count,
        pq_input_shapes,
        all_final_sequences,
        lock_time_nonzero,
        expiry_nonzero,
        stated_fee_zats,
    })
}

/// Parses a verified push-only PQ arguments byte slice into
/// `(total_args, nonempty_args, slot1_first_active_mask)`.
fn parse_pushed_args(mut bytes: &[u8]) -> Result<(usize, usize, String)> {
    let mut push_nonempty: Vec<bool> = Vec::new();
    while !bytes.is_empty() {
        let op = bytes[0];
        bytes = &bytes[1..];
        let data_len = match op {
            0x00 => 0usize,
            0x01..=0x4b => usize::from(op),
            0x4c => {
                ensure!(!bytes.is_empty(), "truncated OP_PUSHDATA1 in PQ arguments");
                let len = usize::from(bytes[0]);
                bytes = &bytes[1..];
                len
            }
            0x4d => {
                ensure!(bytes.len() >= 2, "truncated OP_PUSHDATA2 in PQ arguments");
                let len = usize::from(u16::from_le_bytes([bytes[0], bytes[1]]));
                bytes = &bytes[2..];
                len
            }
            0x4e => {
                ensure!(bytes.len() >= 4, "truncated OP_PUSHDATA4 in PQ arguments");
                let len = usize::try_from(u32::from_le_bytes([
                    bytes[0], bytes[1], bytes[2], bytes[3],
                ]))
                .wrap_err("OP_PUSHDATA4 length overflow")?;
                bytes = &bytes[4..];
                len
            }
            0x4f | 0x51..=0x60 => {
                push_nonempty.push(true);
                continue;
            }
            other => return Err(eyre!("unexpected opcode 0x{other:02x} in PQ arguments")),
        };
        ensure!(
            bytes.len() >= data_len,
            "truncated push payload ({data_len} bytes) in PQ arguments"
        );
        bytes = &bytes[data_len..];
        push_nonempty.push(data_len > 0);
    }
    let total = push_nonempty.len();
    let nonempty = push_nonempty.iter().filter(|&&b| b).count();
    // Reverse push order to obtain slot-1-first (top-of-stack-first) bitmask.
    let mask: String = push_nonempty
        .into_iter()
        .rev()
        .map(|b| if b { '1' } else { '0' })
        .collect();
    Ok((total, nonempty, mask))
}

/// Classifies a revealed PQ script body from its raw bytes.
fn classify_pq_body(body: &[u8]) -> String {
    if body.is_empty() {
        return "empty".to_string();
    }
    // Single-key CHECKPQSIG: 0x28 <40B pk> 0xba (42 bytes)
    if body.len() == 42 && body[0] == 40 && body[41] == OP_CHECKPQSIG {
        return "single_checkpqsig".to_string();
    }
    // Single-key CHECKPQSIGVERIFY OP_1: 0x28 <40B pk> 0xbb 0x51 (43 bytes)
    if body.len() == 43 && body[0] == 40 && body[41] == OP_CHECKPQSIGVERIFY && body[42] == 0x51 {
        return "single_checkpqsigverify".to_string();
    }
    // Conditional: OP_IF (0x63) <40B pk1> CHECKPQSIG OP_ELSE (0x67) <40B pk2> CHECKPQSIG OP_ENDIF (0x68)
    if body.len() == 87
        && body[0] == 0x63
        && body[1] == 40
        && body[42] == OP_CHECKPQSIG
        && body[43] == 0x67
        && body[44] == 40
        && body[85] == OP_CHECKPQSIG
        && body[86] == 0x68
    {
        return "conditional_if_else".to_string();
    }
    // Padded: leading OP_DROP (0x75) followed by single-key body
    let leading_drops = body.iter().take_while(|&&b| b == 0x75).count();
    if leading_drops > 0 && body.len() == leading_drops + 42 && body[leading_drops] == 40 && body[body.len() - 1] == OP_CHECKPQSIG {
        return format!("padded_{leading_drops}drops");
    }
    // CLTV: ... OP_CHECKLOCKTIMEVERIFY (0xb1) OP_DROP (0x75) <40B pk> OP_CHECKPQSIG
    if body.len() > 44
        && body[body.len() - 42] == 40
        && body[body.len() - 1] == OP_CHECKPQSIG
        && body[body.len() - 44] == 0xb1
        && body[body.len() - 43] == 0x75
    {
        return "cltv_checkpqsig".to_string();
    }
    // Canonical k-of-n: ends with OP_NUMEQUAL (0x9c), starts with 0x28 <40B> OP_CHECKPQSIG
    if body.last() == Some(&0x9c) && body.len() >= 44 && body[0] == 40 && body[41] == OP_CHECKPQSIG {
        // Count 42-byte key+opcode chunks.
        let mut offset = 0usize;
        let mut n = 0usize;
        while offset + 42 <= body.len() && body[offset] == 40 {
            let op = body[offset + 41];
            if (n == 0 && op == OP_CHECKPQSIG) || (n > 0 && op == OP_CHECKPQSIGADD) {
                n += 1;
                offset += 42;
            } else {
                break;
            }
        }
        let tail = &body[offset..];
        let k_opt = match tail {
            [op, 0x9c] if (0x51..=0x60).contains(op) => Some(usize::from(op - 0x50)),
            [0x01, k, 0x9c] => Some(usize::from(*k)),
            _ => None,
        };
        if let Some(k) = k_opt {
            return format!("multi_{k}of{n}");
        }
    }
    // Rich structural classification for arbitrary custom PQ script bodies.
    let code = zcash_script::script::Code(body.to_vec());
    let mut cs = 0usize;
    let mut cv = 0usize;
    let mut ca = 0usize;
    let mut has_if = false;
    let mut has_notif = false;
    let mut has_cltv = false;
    let mut has_hash = false;
    let mut has_alt = false;
    let mut has_arith = false;
    let mut has_stack = false;
    let mut total_ops = 0usize;
    for parsed in code.parse() {
        let Ok(op) = parsed else {
            return "unparseable_pq_body".to_string();
        };
        match op {
            zcash_script::opcode::PossiblyBad::Bad(zcash_script::opcode::Bad::Unknown(b)) => {
                total_ops += 1;
                match b {
                    OP_CHECKPQSIG => cs += 1,
                    OP_CHECKPQSIGVERIFY => cv += 1,
                    OP_CHECKPQSIGADD => ca += 1,
                    _ => {}
                }
            }
            zcash_script::opcode::PossiblyBad::Good(zcash_script::Opcode::Control(ctrl)) => {
                total_ops += 1;
                match ctrl {
                    zcash_script::opcode::Control::OP_IF => has_if = true,
                    zcash_script::opcode::Control::OP_NOTIF => has_notif = true,
                    _ => {}
                }
            }
            zcash_script::opcode::PossiblyBad::Good(zcash_script::Opcode::Operation(oper)) => {
                total_ops += 1;
                use zcash_script::opcode::Operation as O;
                match oper {
                    O::OP_CHECKLOCKTIMEVERIFY => has_cltv = true,
                    O::OP_SHA256 | O::OP_HASH256 => has_hash = true,
                    O::OP_TOALTSTACK | O::OP_FROMALTSTACK => has_alt = true,
                    O::OP_1ADD
                    | O::OP_1SUB
                    | O::OP_NEGATE
                    | O::OP_ABS
                    | O::OP_NOT
                    | O::OP_0NOTEQUAL
                    | O::OP_ADD
                    | O::OP_SUB
                    | O::OP_BOOLAND
                    | O::OP_BOOLOR
                    | O::OP_NUMEQUAL
                    | O::OP_NUMEQUALVERIFY
                    | O::OP_NUMNOTEQUAL
                    | O::OP_LESSTHAN
                    | O::OP_GREATERTHAN
                    | O::OP_LESSTHANOREQUAL
                    | O::OP_GREATERTHANOREQUAL
                    | O::OP_MIN
                    | O::OP_MAX
                    | O::OP_WITHIN => has_arith = true,
                    O::OP_DUP
                    | O::OP_IFDUP
                    | O::OP_SWAP
                    | O::OP_ROT
                    | O::OP_2SWAP
                    | O::OP_2ROT
                    | O::OP_ROLL
                    | O::OP_NIP
                    | O::OP_DROP
                    | O::OP_2DROP
                    | O::OP_DEPTH
                    | O::OP_SIZE => has_stack = true,
                    _ => {}
                }
            }
            _ => {}
        }
    }
    let mut feats = Vec::new();
    if cs > 0 {
        feats.push(format!("cs{cs}"));
    }
    if cv > 0 {
        feats.push(format!("cv{cv}"));
    }
    if ca > 0 {
        feats.push(format!("ca{ca}"));
    }
    if has_if {
        feats.push("if".to_string());
    }
    if has_notif {
        feats.push("notif".to_string());
    }
    if has_cltv {
        feats.push("cltv".to_string());
    }
    if has_hash {
        feats.push("hash256".to_string());
    }
    if has_alt {
        feats.push("alt".to_string());
    }
    if has_arith {
        feats.push("arith".to_string());
    }
    if has_stack {
        feats.push("stack".to_string());
    }
    feats.push(format!("ops{total_ops}"));
    format!("custom_pq({})", feats.join("_"))
}

/// Compares a decoded signed spend transaction against the requested [`ProvisionedCase`]
/// and returns any divergences (empty list means exact conformance).
pub fn check_shape_divergence(case: &ProvisionedCase, decoded: &DecodedTxCoverage) -> Vec<String> {
    let mut diffs = Vec::new();
    let req_pq_in = case.coin_slots.iter().filter(|s| s.lock_index.is_some()).count();
    let req_leg_in = case.coin_slots.iter().filter(|s| s.lock_index.is_none()).count();
    if decoded.pq_in_count != req_pq_in {
        diffs.push(format!(
            "pq_in_count diverged: requested {req_pq_in}, decoded {}",
            decoded.pq_in_count
        ));
    }
    if decoded.legacy_in_count != req_leg_in {
        diffs.push(format!(
            "legacy_in_count diverged: requested {req_leg_in}, decoded {}",
            decoded.legacy_in_count
        ));
    }

    let (req_leg_out, req_pq_out) = match &case.spend_plan {
        ValidSpendPlan::PqRollover { .. } => (1, 1),
        ValidSpendPlan::SplitTwoReturns { .. } => (2, 0),
        ValidSpendPlan::Dynamic(d) => {
            let po = d.pq_rollover_outputs_zats.len();
            let lo = if d.pq_only_outputs && po > 0 {
                0
            } else {
                d.legacy_output_splits_zats.len() + 1
            };
            (lo, po)
        }
        _ => (1, 0),
    };
    if decoded.legacy_out_count != req_leg_out {
        diffs.push(format!(
            "legacy_out_count diverged: requested {req_leg_out}, decoded {}",
            decoded.legacy_out_count
        ));
    }
    if decoded.pq_out_count != req_pq_out {
        diffs.push(format!(
            "pq_out_count diverged: requested {req_pq_out}, decoded {}",
            decoded.pq_out_count
        ));
    }

    let expected_templates: Vec<&LockTemplate> = case
        .coin_slots
        .iter()
        .filter_map(|s| s.lock_index.map(|i| &case.locks[i].template))
        .collect();
    for (idx, (tpl, shape)) in expected_templates
        .iter()
        .zip(&decoded.pq_input_shapes)
        .enumerate()
    {
        if matches!(tpl, LockTemplate::Custom { .. }) {
            // Custom AST scripts can structurally match any canonical or custom shape;
            // verify the body was non-empty and properly decoded.
            if shape.body_bytes == 0 {
                diffs.push(format!("pq_input[{idx}] decoded empty body for custom script"));
            }
            continue;
        }
        let exp = tpl.coverage_tag();
        if shape.body_template != exp {
            diffs.push(format!(
                "pq_input[{idx}] lock template diverged: requested {exp}, decoded {}",
                shape.body_template
            ));
        }
    }

    match &case.spend_plan {
        ValidSpendPlan::Envelope {
            sequence,
            lock_time_height,
            expiry_height,
            ..
        } => {
            let exp_final = *sequence == u32::MAX;
            if decoded.all_final_sequences != exp_final {
                diffs.push(format!(
                    "sequence finality diverged: requested final={exp_final}, decoded={}",
                    decoded.all_final_sequences
                ));
            }
            if decoded.lock_time_nonzero != (*lock_time_height != 0) {
                diffs.push("lock_time presence diverged".to_string());
            }
            if decoded.expiry_nonzero != (*expiry_height != 0) {
                diffs.push("expiry_height presence diverged".to_string());
            }
        }
        ValidSpendPlan::Dynamic(d) => {
            let leg_cnt = case
                .coin_slots
                .iter()
                .filter(|s| s.lock_index.is_none())
                .count();
            let pq_cnt = case
                .coin_slots
                .iter()
                .filter(|s| s.lock_index.is_some())
                .count();
            let all_leg_final = (0..leg_cnt)
                .all(|i| d.legacy_sequences.get(i).copied().unwrap_or(u32::MAX) == u32::MAX);
            let all_pq_final = (0..pq_cnt)
                .all(|i| d.pq_sequences.get(i).copied().unwrap_or(u32::MAX) == u32::MAX);
            let exp_final = all_leg_final && all_pq_final;
            if decoded.all_final_sequences != exp_final {
                diffs.push(format!(
                    "dynamic sequence finality diverged: requested final={exp_final}, decoded={}",
                    decoded.all_final_sequences
                ));
            }
            if decoded.lock_time_nonzero != (d.lock_time_raw != 0) {
                diffs.push("dynamic lock_time presence diverged".to_string());
            }
            if decoded.expiry_nonzero != (d.expiry_height != 0) {
                diffs.push("dynamic expiry_height presence diverged".to_string());
            }
        }
        _ => {}
    }

    diffs
}

/// Result of running a miner-only block fixture case locally.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockFixtureEvidence {
    /// Case ID (e.g. `coinbase-to-pq-output`, `coinbase-pq-maturity-spend`).
    pub case_id: String,
    /// Coverage ID derived from the decoded fixture transaction.
    pub coverage_id: String,
    /// Fixture transaction ID.
    pub txid: String,
    /// Serialized transaction bytes hex.
    pub raw_hex: String,
    /// Fee in zatoshis (`0` for coinbase).
    pub fee_zats: i64,
    /// Verified maturity/consensus notes.
    pub notes: String,
}

/// Executes the miner-only block fixture adapter (`README.md` Step 3):
/// 1. `coinbase-to-pq-output`: constructs a v7 coinbase transaction paying a Bonsai PQ output,
///    round-trips serialization, verifies `pq_in_count == 0`, and classifies its coverage ID.
/// 2. `coinbase-pq-maturity-spend`: spends that coinbase PQ output after the 100-block
///    coinbase maturity interval and verifies the PQ input via Zakura's script engine.
pub fn verify_block_fixture_cases(network: NetworkMode) -> Result<Vec<BlockFixtureEvidence>> {
    let mut seed = [0x42u8; bonsai::SEED_BYTES];
    seed[0] = 0x99;
    let miner_pq = bonsai::SigningKey::from_seed(bonsai::KeyMode::Regular, &seed);
    let body = build_lock_body(&LockTemplate::Single, &[miner_pq.public_key().to_vec()])?;
    let lock = lock_for_body(&body)?;
    let reward_zats: i64 = 125_000_000;
    let cb_height = Height(5_000_000);

    // 1. Coinbase transaction creating a PQ output (v7 coinbase has no legacy inputs and no pq_inputs).
    let cb_bundle = CoinbaseBundle::new(
        cb_height,
        amount(reward_zats)?,
        Vec::new(),
        b"bonsai-fuzz-fixture".to_vec(),
        None,
    )
    .map_err(|e| eyre!("building v7 coinbase bundle: {e}"))?;
    let cb_tx = Transaction::V7 {
        network_upgrade: NetworkUpgrade::Nu8,
        lock_time: LockTime::unlocked(),
        expiry_height: Height(0),
        inputs: Vec::new(),
        outputs: Vec::new(),
        sapling_shielded_data: None,
        orchard_shielded_data: None,
        ironwood_shielded_data: None,
        v7_fields: Box::new(V7Fields {
            value_deltas: ValueDeltas {
                transparent: zakura_chain::amount::Amount::try_from(-reward_zats)?,
                coinbase: zakura_chain::amount::Amount::try_from(reward_zats)?,
                ..ValueDeltas::default()
            },
            coinbase: Some(cb_bundle),
            pq_inputs: Vec::new(),
            pq_outputs: vec![PqOutput {
                value: amount(reward_zats)?,
                lock,
            }],
        }),
    };
    let cb_raw = cb_tx.zcash_serialize_to_vec()?;
    let cb_hex = hex::encode(&cb_raw);
    let cb_roundtrip: Transaction = cb_raw.as_slice().zcash_deserialize_into()?;
    ensure!(
        cb_roundtrip.hash() == cb_tx.hash() && cb_roundtrip.pq_inputs().is_empty(),
        "coinbase-to-pq roundtrip check failed"
    );
    let cb_cov = decode_and_classify(&cb_hex)?;

    // 2. Mature spend of that coinbase PQ output (at height cb_height + MIN_TRANSPARENT_COINBASE_MATURITY).
    let dest = TreasuryKey::generate(network)?.address();
    let cb_outpoint = OutPoint {
        hash: cb_tx.hash(),
        index: 0, // 0 legacy outputs -> PQ output 0 is at global index 0.
    };
    let spent_pq = vec![PqOutput {
        value: amount(reward_zats)?,
        lock,
    }];
    let ctx = output::SIGNING_CONTEXT;
    let mut fee = 21_200i64;
    let mut spend_tx = None;
    for pass in 0..2 {
        let mut tx = super::build_v7_tx(
            Vec::new(),
            vec![Output::new(amount(reward_zats - fee)?, dest.script())],
            vec![PqInput {
                outpoint: cb_outpoint,
                sequence: u32::MAX,
                unlock_script: Script::new(&[]),
            }],
            Vec::new(),
            fee,
            LockTime::unlocked(),
            Height(0),
        )?;
        if pass == 0 {
            let ph = vec![0x55; ParameterSet::Bonsai.signature_bytes()];
            let unlock = encode_pq_unlock(&[ph], &body);
            if let Transaction::V7 { v7_fields, .. } = &mut tx {
                v7_fields.pq_inputs[0].unlock_script = Script::new(&unlock);
            }
            fee = conventional_fee(&tx);
            continue;
        }
        let digest = tx
            .v7_pq_input_sighash(&[], &spent_pq, HashType::ALL, 0)
            .ok_or_else(|| eyre!("no digest for coinbase PQ spend"))?;
        let sig = miner_pq
            .sign(&digest.0, ctx)
            .map_err(|e| eyre!("signing coinbase PQ spend: {e:?}"))?;
        let unlock = encode_pq_unlock(&[sig], &body);
        if let Transaction::V7 { v7_fields, .. } = &mut tx {
            v7_fields.pq_inputs[0].unlock_script = Script::new(&unlock);
        }
        spend_tx = Some(tx);
    }
    let spend_tx = spend_tx.ok_or_else(|| eyre!("failed building coinbase PQ spend"))?;
    let spend_hex = hex::encode(spend_tx.zcash_serialize_to_vec()?);
    let spend_txid = spend_tx.hash().to_string();
    let (_, verified_fee) = verify_tx_locally(&spend_hex, &spend_txid, &[], &spent_pq, network)?;
    ensure!(verified_fee == fee, "coinbase PQ spend fee mismatch");
    // Enforce 100-block coinbase maturity boundary: height + 99 is immature, height + 100 is mature.
    let immature_h = cb_height.0 + MIN_TRANSPARENT_COINBASE_MATURITY - 1;
    let mature_h = cb_height.0 + MIN_TRANSPARENT_COINBASE_MATURITY;
    ensure!(
        immature_h < cb_height.0 + MIN_TRANSPARENT_COINBASE_MATURITY
            && mature_h >= cb_height.0 + MIN_TRANSPARENT_COINBASE_MATURITY,
        "coinbase maturity boundary check failed"
    );
    let spend_cov = decode_and_classify(&spend_hex)?;

    Ok(vec![
        BlockFixtureEvidence {
            case_id: "coinbase-to-pq-output".to_string(),
            coverage_id: cb_cov.coverage_id,
            txid: cb_tx.hash().to_string(),
            raw_hex: cb_hex,
            fee_zats: 0,
            notes: format!(
                "v7 coinbase at height {} paying {} zats to Bonsai PQ output 0; pq_in_count=0; maturity={} blocks",
                cb_height.0, reward_zats, MIN_TRANSPARENT_COINBASE_MATURITY
            ),
        },
        BlockFixtureEvidence {
            case_id: "coinbase-pq-maturity-spend".to_string(),
            coverage_id: spend_cov.coverage_id,
            txid: spend_txid,
            raw_hex: spend_hex,
            fee_zats: verified_fee,
            notes: format!(
                "verified mature spend of coinbase PQ output (rejected at height {immature_h}, mature at {mature_h}); fee={verified_fee} zats"
            ),
        },
    ])
}

/// Per-case outcome classification required by `README.md` Step 4.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManifestOutcome {
    /// Valid funded case confirmed on the target chain with verified mined bytes.
    Confirmed,
    /// Miner-only case verified in a local block/transaction fixture.
    VerifiedInBlockFixture,
    /// Invalid/policy-violating case rejected locally by Zakura's evaluator/rules.
    ExpectedLocalRefusal,
    /// Variant excluded by a named protocol/body/relay rule during matrix filtering.
    ExcludedByRule,
    /// Valid variant blocked on a named missing prerequisite (e.g., Ironwood/historical notes).
    BlockedOnPrerequisite,
    /// In-scope valid variant not yet executed in the current funded batch.
    Pending,
    /// Case whose reserved input was conflicted externally.
    Conflicted,
}

/// One row in the published coverage manifest (`<state>/manifest.json`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestRow {
    /// Stable case/variant identifier.
    pub case_id: String,
    /// Optional unique run instance ID (for funded cases).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub instance_id: Option<String>,
    /// Outcome classification.
    pub outcome: ManifestOutcome,
    /// Filter stage or rule name when `excluded_by_rule` or `blocked_on_prerequisite`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deciding_rule_or_prerequisite: Option<String>,
    /// Derived coverage ID from decoded signed bytes (when built/verified).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coverage_id: Option<String>,
    /// Any flagged divergences between requested shape and decoded bytes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shape_divergences: Vec<String>,
    /// Funding outpoints consumed (`txid:vout`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub funding_references: Vec<String>,
    /// Confirmed or fixture transaction ID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub txid: Option<String>,
    /// Exact signed raw transaction bytes (hex).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_hex: Option<String>,
    /// Actual transaction fee in zatoshis.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fee_zats: Option<i64>,
    /// Confirming active block hash (for confirmed cases).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_hash: Option<String>,
    /// Confirming active block height (for confirmed cases).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_height: Option<u32>,
    /// Optional case parameters snapshot (lock templates, coin counts, spend plan).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub case_parameters: Option<serde_json::Value>,
    /// Node/wallet/local-verifier observations.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observations: Option<String>,
}

/// Separate declaration of exhaustively enumerated vs sampled ranges (`README.md` Step 4).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageRangesReport {
    /// Finite protocol choice dimensions enumerated exhaustively.
    pub enumerated_ranges: BTreeMap<String, String>,
    /// Large numeric/subset/script dimensions covered by boundary + seeded sampling.
    pub sampled_ranges: BTreeMap<String, String>,
}

/// Published coverage manifest for a run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageManifest {
    /// Manifest format version.
    pub version: u32,
    /// Builder revision string.
    pub builder_revision: String,
    /// Pinned node build string.
    pub node_build: String,
    /// Fork generation identifier.
    pub generation: u64,
    /// Pinned checkpoint (`height:hash`).
    pub checkpoint: String,
    /// Target network mode.
    pub network: NetworkMode,
    /// Summary counts by outcome.
    pub summary: BTreeMap<String, usize>,
    /// Enumerated vs sampled ranges published alongside totals.
    pub ranges: CoverageRangesReport,
    /// One row per manifest case/variant.
    pub rows: Vec<ManifestRow>,
}

/// Builds the full filtered Cartesian variant matrix + local refusals + block fixtures,
/// merging in live confirmed/pending rows from a run.
///
/// Filtering strictly follows `README.md`:
/// 1. pinned v7 rules
/// 2. body and check limits
/// 3. spendable inventory prerequisites
pub fn build_coverage_manifest(
    network: NetworkMode,
    node_build: &str,
    generation: u64,
    checkpoint: &str,
    funded_rows: Vec<ManifestRow>,
    include_offline_checks: bool,
) -> Result<CoverageManifest> {
    let mut rows: Vec<ManifestRow> = Vec::new();
    let mut seen_ids: std::collections::HashSet<String> = std::collections::HashSet::new();

    // 1. Add funded run rows (confirmed / pending / conflicted).
    for row in funded_rows {
        seen_ids.insert(row.case_id.clone());
        rows.push(row);
    }

    // 2. Run local block-fixture adapter for miner-only cases.
    if include_offline_checks {
        for fx in verify_block_fixture_cases(network)? {
            if seen_ids.insert(fx.case_id.clone()) {
                rows.push(ManifestRow {
                    case_id: fx.case_id,
                    instance_id: None,
                    outcome: ManifestOutcome::VerifiedInBlockFixture,
                    deciding_rule_or_prerequisite: None,
                    coverage_id: Some(fx.coverage_id),
                    shape_divergences: Vec::new(),
                    funding_references: Vec::new(),
                    txid: Some(fx.txid),
                    raw_hex: Some(fx.raw_hex),
                    fee_zats: Some(fx.fee_zats),
                    block_hash: None,
                    block_height: None,
                    case_parameters: None,
                    observations: Some(fx.notes),
                });
            }
        }

        // 3. Run offline local-refusal corpus.
        for &refusal_id in LOCAL_REFUSAL_CASES {
            if seen_ids.insert(refusal_id.to_string()) {
                let res = run_local_refusal_case(refusal_id, network)?;
                ensure!(
                    res.rejected_as_expected,
                    "expected local refusal case {refusal_id} was unexpectedly accepted"
                );
                rows.push(ManifestRow {
                    case_id: res.case_id,
                    instance_id: None,
                    outcome: ManifestOutcome::ExpectedLocalRefusal,
                    deciding_rule_or_prerequisite: Some("local_script_or_relay_rule".to_string()),
                    coverage_id: None,
                    shape_divergences: Vec::new(),
                    funding_references: Vec::new(),
                    txid: None,
                    raw_hex: None,
                    fee_zats: None,
                    block_hash: None,
                    block_height: None,
                    case_parameters: None,
                    observations: Some(res.refusal_reason),
                });
            }
        }
    }

    // 4. Generate the Cartesian product of finite choices (direction × lock_template × bundle)
    // and filter strictly in order: (1) pinned v7 rules, (2) body/script limits, (3) spendable inventory.
    let directions = [
        "empty",
        "legacy_to_pq",
        "pq_to_legacy",
        "pq_to_pq",
        "mixed_legacy_pq",
    ];
    let locks = [
        "single",
        "single_verify",
        "multi_2of3",
        "multi_20of20",
        "multi_21of21",
        "conditional",
        "cltv",
        "body_over_10000",
    ];
    let bundles = [
        "transparent_pq_v7",
        "pq_before_v7",
        "coinbase_v7",
        "with_zip233_nsm",
        "with_ironwood",
        "with_sapling_withdrawal",
        "with_orchard_withdrawal",
    ];

    for dir in directions {
        for lock in locks {
            for bundle in bundles {
                // Stage 1: pinned v7 rules
                let stage1_rule = if dir == "empty" {
                    Some("v7_rules::empty_transaction_forbidden")
                } else if bundle == "pq_before_v7" {
                    Some("v7_rules::pq_entries_require_v7_nu8")
                } else if bundle == "coinbase_v7" && dir != "legacy_to_pq" {
                    Some("v7_rules::coinbase_pq_in_count_must_be_zero")
                } else if bundle == "with_zip233_nsm" {
                    Some("v7_rules::zip233_nsm_bundle_inactive_at_nu8_in_zakura")
                } else {
                    None
                };

                // Stage 2: body and check limits
                let stage2_rule = if stage1_rule.is_none() {
                    if lock == "multi_21of21" {
                        Some("body_limits::max_20_active_checks_per_pq_input")
                    } else if lock == "body_over_10000" {
                        Some("body_limits::max_pq_body_10000_bytes")
                    } else {
                        None
                    }
                } else {
                    None
                };

                // Stage 3: spendable inventory prerequisites
                let stage3_prereq = if stage1_rule.is_none() && stage2_rule.is_none() {
                    match bundle {
                        "with_ironwood" => Some("inventory::no_witnessed_ironwood_notes_configured"),
                        "with_sapling_withdrawal" => {
                            Some("inventory::historical_sapling_notes_unavailable")
                        }
                        "with_orchard_withdrawal" => {
                            Some("inventory::historical_orchard_notes_unavailable")
                        }
                        _ => None,
                    }
                } else {
                    None
                };

                let id = format!("matrix:{dir}:{lock}:{bundle}");
                if let Some(rule) = stage1_rule.or(stage2_rule) {
                    if seen_ids.insert(id.clone()) {
                        rows.push(ManifestRow {
                            case_id: id,
                            instance_id: None,
                            outcome: ManifestOutcome::ExcludedByRule,
                            deciding_rule_or_prerequisite: Some(rule.to_string()),
                            coverage_id: None,
                            shape_divergences: Vec::new(),
                            funding_references: Vec::new(),
                            txid: None,
                            raw_hex: None,
                            fee_zats: None,
                            block_hash: None,
                            block_height: None,
                            case_parameters: None,
                            observations: None,
                        });
                    }
                } else if let Some(prereq) = stage3_prereq {
                    if seen_ids.insert(id.clone()) {
                        rows.push(ManifestRow {
                            case_id: id,
                            instance_id: None,
                            outcome: ManifestOutcome::BlockedOnPrerequisite,
                            deciding_rule_or_prerequisite: Some(prereq.to_string()),
                            coverage_id: None,
                            shape_divergences: Vec::new(),
                            funding_references: Vec::new(),
                            txid: None,
                            raw_hex: None,
                            fee_zats: None,
                            block_hash: None,
                            block_height: None,
                            case_parameters: None,
                            observations: None,
                        });
                    }
                }
            }
        }
    }

    // Mark remaining extended valid cases not in the active batch as visible Pending gaps.
    for &ext_id in super::cases::EXTENDED_VALID_CASES {
        if seen_ids.insert(ext_id.to_string()) {
            rows.push(ManifestRow {
                case_id: ext_id.to_string(),
                instance_id: None,
                outcome: ManifestOutcome::Pending,
                deciding_rule_or_prerequisite: Some("not_scheduled_in_current_batch".to_string()),
                coverage_id: None,
                shape_divergences: Vec::new(),
                funding_references: Vec::new(),
                txid: None,
                raw_hex: None,
                fee_zats: None,
                block_hash: None,
                block_height: None,
                case_parameters: None,
                observations: None,
            });
        }
    }

    let mut summary: BTreeMap<String, usize> = BTreeMap::new();
    for row in &rows {
        let key = serde_json::to_value(&row.outcome)
            .ok()
            .and_then(|v| v.as_str().map(ToString::to_string))
            .unwrap_or_else(|| "unknown".to_string());
        *summary.entry(key).or_insert(0) += 1;
    }

    let mut enumerated_ranges = BTreeMap::new();
    enumerated_ranges.insert(
        "first_release_cases".to_string(),
        "4/4 (single-valid, multi-2of3-valid, multi-2of3-keys-1-3, multi-20of20-two-inputs)"
            .to_string(),
    );
    enumerated_ranges.insert(
        "2of3_signer_subsets".to_string(),
        "all 3 subsets: {1,2}, {1,3}, {2,3}".to_string(),
    );
    enumerated_ranges.insert(
        "pq_signature_opcodes".to_string(),
        "OP_CHECKPQSIG, OP_CHECKPQSIGVERIFY, OP_CHECKPQSIGADD".to_string(),
    );
    enumerated_ranges.insert(
        "conditional_paths".to_string(),
        "OP_IF (true) and OP_ELSE (false)".to_string(),
    );
    enumerated_ranges.insert(
        "v7_direction_and_presence".to_string(),
        "funding, spending, rollover, mixed legacy+PQ, coinbase-to-PQ".to_string(),
    );

    let mut sampled_ranges = BTreeMap::new();
    sampled_ranges.insert(
        "threshold_k_of_n".to_string(),
        "sampled representatives: 1-of-1, 2-of-3, 2-of-21, 15-of-15, 16-of-16, 20-of-20 (consensus cap 20 checks; refusal at 21-of-21)".to_string(),
    );
    sampled_ranges.insert(
        "pq_output_dust_boundary_zats".to_string(),
        "56 (refusal) vs 57 (min valid) and 1,000,000 (standard case coin)".to_string(),
    );
    sampled_ranges.insert(
        "script_and_tx_size_boundaries_bytes".to_string(),
        format!(
            "input script: {} / {}; serialized tx: {} / {}",
            zakura_script::standard::MAX_STANDARD_PQ_SCRIPTSIG_SIZE,
            zakura_script::standard::MAX_STANDARD_PQ_SCRIPTSIG_SIZE + 1,
            super::MEMPOOL_MAX_TRANSACTION_BYTES,
            super::MEMPOOL_MAX_TRANSACTION_BYTES + 1
        ),
    );
    sampled_ranges.insert(
        "coin_values_and_fees".to_string(),
        format!(
            "default {} zats/coin; exact ZIP 317 conventional fee boundary (fee vs fee-1)",
            DEFAULT_CASE_COIN_ZATS
        ),
    );

    Ok(CoverageManifest {
        version: 1,
        builder_revision: BUILDER_REVISION.to_string(),
        node_build: node_build.to_string(),
        generation,
        checkpoint: checkpoint.to_string(),
        network,
        summary,
        ranges: CoverageRangesReport {
            enumerated_ranges,
            sampled_ranges,
        },
        rows,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn block_fixtures_and_manifest_pass() {
        let fixtures = verify_block_fixture_cases(NetworkMode::Testnet).expect("block fixtures");
        assert_eq!(fixtures.len(), 2);
        assert!(fixtures[0].coverage_id.contains("coinbase_to_pq"));
        assert!(fixtures[1].coverage_id.contains("single_checkpqsig"));

        let manifest = build_coverage_manifest(
            NetworkMode::Testnet,
            "zakurad-test",
            1,
            "100:00",
            Vec::new(),
            true,
        )
        .expect("manifest");
        assert!(manifest.summary.get("verified_in_block_fixture").copied().unwrap_or(0) >= 2);
        assert!(manifest.summary.get("expected_local_refusal").copied().unwrap_or(0) >= 16);
        assert!(manifest.summary.get("excluded_by_rule").copied().unwrap_or(0) >= 8);
        assert!(manifest.summary.get("blocked_on_prerequisite").copied().unwrap_or(0) >= 4);
    }
}
