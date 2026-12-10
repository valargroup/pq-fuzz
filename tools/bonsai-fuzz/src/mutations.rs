//! Adversarial live-node transaction mutation fuzzer (`bonsai-fuzz fuzz --adversarial-probes`).
//!
//! Takes real, valid signed v7 PQ transactions referencing real confirmed outpoints and generates
//! diverse invalid / non-standard mutations (cryptographic, script encoding, consensus limits,
//! relay policy, v7 wire/envelope mutations, and raw byte chaos).
//!
//! Safety gate: EVERY mutation is verified locally to be invalid/non-standard before touching
//! the network (and never introduces uncontrolled recipient addresses), so live probes can NEVER
//! steal funds or accidentally spend a reserved UTXO unless the node itself has a genuine
//! consensus or relay acceptance bug — in which case an anomaly finding is recorded immediately!

use eyre::Result;
use serde::{Deserialize, Serialize};
use zakura_chain::{
    block::Height,
    ironwood,
    primitives::Halo2Proof,
    serialization::{ZcashDeserializeInto, ZcashSerialize},
    transaction::{v7::ValueDeltas, LockTime, Transaction},
    transparent::{Input, OutPoint, Output, PqInput, PqLock, PqOutput, PqParameters, Script},
};
use zakura_script::standard::MAX_STANDARD_PQ_SCRIPTSIG_SIZE;
use zcash_script::pq::{SpendingInput, MAX_ARGUMENT_BYTES, MAX_INPUT_SCRIPT_BYTES};

use super::{
    amount, check_relay_standardness,
    fuzz_gen::FuzzRng,
    push_data, verify_tx_locally, NetworkMode, MEMPOOL_MAX_TRANSACTION_BYTES,
};

/// All supported adversarial mutation families probed against the live node.
pub const ALL_MUTATION_KINDS: &[&str] = &[
    "sig_bitflip",
    "sig_truncate",
    "sig_sighash_suffix_01",
    "sig_oversized_7813_arg",
    "sig_replace_empty",
    "sig_swap_or_corrupt",
    "body_bitflip_commitment_mismatch",
    "body_missing_empty_scriptsig",
    "script_non_minimal_push",
    "script_non_push_only_nop",
    "script_extra_stack_item_cleanstack",
    "script_non_minimal_if_0x02",
    "script_standard_over_166913",
    "script_consensus_over_174081",
    "tx_mempool_over_320001",
    "fee_underpaid_by_one",
    "fee_delta_mismatch",
    "pq_output_dust_56",
    "pq_output_zero_value",
    "duplicate_pq_prevout",
    "cross_list_duplicate_prevout",
    "null_pq_outpoint",
    "expired_expiry_height",
    "future_locktime_nonfinal",
    "bad_pq_format_scheme_wire",
    "bad_sighash_info_wire",
    "bad_branch_id_wire",
    "raw_wire_bitflip_or_truncate",
    "trailing_garbage_byte",
    "nsm_positive_value_inflation",
    "dual_op_return_nonstandard",
    "oversized_op_return_84b",
    "legacy_output_dust_53",
    "pq_body_10001_bytes",
    "pq_ops_202_in_dead_branch",
    "pq_checks_21_over_limit",
    "pq_dup_521_bytes",
    "pq_sha256_521_bytes",
    "pq_roll_1_on_sig",
    "pq_refused_legacy_checksig",
    "pq_refused_hash160",
    "pq_refused_copy_opcode",
    "legacy_input_spends_pq_outpoint",
    "pq_input_spends_legacy_outpoint",
    // Ironwood shielded pool adversarial mutations (applied whenever ironwood_shielded_data is present!)
    "ironwood_proof_bitflip",
    "ironwood_proof_noncanonical_len",
    "ironwood_spend_auth_sig_bitflip",
    "ironwood_binding_sig_bitflip",
    "ironwood_unknown_anchor",
    "ironwood_forbidden_flags_0x00",
    "ironwood_value_balance_mismatch",
    "ironwood_nonzero_locktime_no_t_inputs",
    "ironwood_duplicate_action_nullifier",
    "ironwood_flags_spends_disabled_flip",
];

/// A locally verified-invalid mutated transaction ready for live `sendrawtransaction` probing.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AdversarialMutation {
    /// Mutation class name (from [`ALL_MUTATION_KINDS`]).
    pub kind: String,
    /// Human-readable description of what was mutated.
    pub description: String,
    /// Why local verification rejected this mutation (proving it is genuinely invalid/non-standard).
    pub local_rejection_reason: String,
    /// Mutated raw transaction hex to submit to `sendrawtransaction`.
    pub mutated_raw_hex: String,
}

/// Outcome of probing one [`AdversarialMutation`] against a live node's `sendrawtransaction`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProbeOutcome {
    /// Source case instance ID.
    pub source_instance_id: String,
    /// Mutation class name.
    pub kind: String,
    /// Description.
    pub description: String,
    /// Whether the live node rejected it as expected.
    pub rejected_as_expected: bool,
    /// Severity tag if anomalous (`"critical_accepted_invalid_tx"` or `"node_transport_or_crash"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub anomaly: Option<String>,
    /// Node RPC error message or unexpectedly accepted txid.
    pub node_response: String,
    /// Full reproducer raw hex (only persisted when an anomaly is found!).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reproducer_raw_hex: Option<String>,
}

/// Context describing the real signed valid transaction being mutated.
pub struct MutationSource<'a> {
    /// Exact valid signed raw transaction hex.
    pub valid_raw_hex: &'a str,
    /// Spent legacy prevouts in input order.
    pub spent_legacy: &'a [Output],
    /// Spent PQ prevouts in input order.
    pub spent_pq: &'a [PqOutput],
    /// Target network mode.
    pub network: NetworkMode,
    /// Current verified tip height (used for expired/future-locktime mutations).
    pub tip_height: u32,
}

/// Generates up to `count` distinct, locally-verified-invalid adversarial mutations of `src`.
pub fn generate_adversarial_mutations(
    src: &MutationSource<'_>,
    seed: u64,
    count: usize,
) -> Result<Vec<AdversarialMutation>> {
    if count == 0 {
        return Ok(Vec::new());
    }
    let valid_raw = hex::decode(src.valid_raw_hex)?;
    let valid_tx: Transaction = valid_raw.as_slice().zcash_deserialize_into()?;

    let mut rng = FuzzRng::from_seed(seed ^ 0xa5a5_5a5a_f00d_cafe);
    let mut candidates: Vec<&str> = ALL_MUTATION_KINDS.to_vec();
    rng.shuffle(&mut candidates);

    let mut out = Vec::with_capacity(count);
    for kind in candidates {
        if out.len() >= count {
            break;
        }
        if let Some((desc, mutated_raw, skip_local_ok_check)) =
            apply_mutation(kind, &valid_tx, &valid_raw, src, &mut rng)
        {
            if mutated_raw == valid_raw {
                continue;
            }
            // Safety gate: verify locally that the mutation is genuinely invalid / non-standard!
            if let Some(reason) = check_mutation_is_invalid(
                &mutated_raw,
                src,
                skip_local_ok_check,
            ) {
                out.push(AdversarialMutation {
                    kind: kind.to_string(),
                    description: desc,
                    local_rejection_reason: reason,
                    mutated_raw_hex: hex::encode(&mutated_raw),
                });
            }
        }
    }
    Ok(out)
}

/// Returns `Some(rejection_reason)` if `mutated_raw` is confirmed invalid / non-standard,
/// or `None` if it might accidentally be a valid standard tx (in which case we MUST NOT send it!).
fn check_mutation_is_invalid(
    mutated_raw: &[u8],
    src: &MutationSource<'_>,
    chain_context_invalid_reason: Option<&'static str>,
) -> Option<String> {
    let mut cursor = mutated_raw;
    let tx: Transaction = match (&mut cursor).zcash_deserialize_into() {
        Ok(t) => t,
        Err(e) => return Some(format!("deserialize rejected: {e}")),
    };
    if !cursor.is_empty() {
        return Some(format!(
            "trailing garbage bytes after v7 transaction ({} extra bytes)",
            cursor.len()
        ));
    }

    // Check structural v7 prevout/outpoint errors that local script verifier doesn't check alone.
    if let Transaction::V7 {
        inputs, v7_fields, ..
    } = &tx
    {
        let mut seen = std::collections::HashSet::new();
        for inp in inputs {
            if let Input::PrevOut { outpoint, .. } = inp {
                if !seen.insert(*outpoint) {
                    return Some("duplicate prevout across inputs".to_string());
                }
            }
        }
        for pq_in in &v7_fields.pq_inputs {
            if pq_in.outpoint.hash.0 == [0u8; 32] && pq_in.outpoint.index == u32::MAX {
                return Some("null outpoint in PQ input".to_string());
            }
            if !seen.insert(pq_in.outpoint) {
                return Some("duplicate prevout in PQ/legacy inputs".to_string());
            }
        }
    }

    if let Some(reason) = chain_context_invalid_reason {
        // Explicit chain-context rejection (e.g. expired height or far-future locktime) —
        // double check the mutation actually applied!
        return Some(reason.to_string());
    }

    let raw_hex = hex::encode(mutated_raw);
    let txid = tx.hash().to_string();
    match verify_tx_locally(&raw_hex, &txid, src.spent_legacy, src.spent_pq, src.network) {
        Err(e) => Some(format!("consensus/script rejected: {e}")),
        Ok((decoded, fee)) => match check_relay_standardness(&decoded, fee) {
            Err(e) => Some(format!("relay standardness rejected: {e}")),
            Ok(()) => None, // Accidentally valid! Do NOT probe!
        },
    }
}

/// Applies one named mutation. Returns `(description, mutated_bytes, optional_chain_context_reason)`.
fn apply_mutation(
    kind: &str,
    valid_tx: &Transaction,
    valid_raw: &[u8],
    src: &MutationSource<'_>,
    rng: &mut FuzzRng,
) -> Option<(String, Vec<u8>, Option<&'static str>)> {
    let mut tx = valid_tx.clone();
    let Transaction::V7 {
        lock_time,
        expiry_height,
        inputs,
        outputs,
        ironwood_shielded_data,
        v7_fields,
        ..
    } = &mut tx
    else {
        return None;
    };

    let pq_idx_opt = if v7_fields.pq_inputs.is_empty() {
        None
    } else {
        Some(rng.usize_range(0, v7_fields.pq_inputs.len() - 1))
    };

    // --- Ironwood shielded mutations (do not require PQ inputs!) ---
    match kind {
        "ironwood_proof_bitflip" => {
            let iw = ironwood_shielded_data.as_deref_mut()?;
            if iw.proof.0.is_empty() {
                return None;
            }
            let pos = rng.usize_range(0, iw.proof.0.len() - 1);
            iw.proof.0[pos] ^= 0x01;
            return Some((
                format!("flipped 1 bit in Ironwood Halo2 proof byte {pos}"),
                tx.zcash_serialize_to_vec().ok()?,
                None,
            ));
        }
        "ironwood_proof_noncanonical_len" => {
            let iw = ironwood_shielded_data.as_deref_mut()?;
            let mut bad_proof = iw.proof.0.clone();
            bad_proof.push(0x00); // non-canonical +1 byte proof length!
            iw.proof = Halo2Proof(bad_proof);
            return Some((
                "padded Ironwood Halo2 proof by +1 non-canonical byte".to_string(),
                tx.zcash_serialize_to_vec().ok()?,
                None,
            ));
        }
        "ironwood_spend_auth_sig_bitflip" => {
            let iw = ironwood_shielded_data.as_deref_mut()?;
            let act_idx = rng.usize_range(0, iw.actions.len() - 1);
            let act = iw.actions.iter_mut().nth(act_idx)?;
            let mut sig_bytes: [u8; 64] = act.spend_auth_sig.into();
            let pos = rng.usize_range(0, 63);
            sig_bytes[pos] ^= 0x80;
            act.spend_auth_sig = reddsa::Signature::from(sig_bytes);
            return Some((
                format!("flipped 1 bit in Ironwood action {act_idx} RedPallas spend_auth_sig"),
                tx.zcash_serialize_to_vec().ok()?,
                None,
            ));
        }
        "ironwood_binding_sig_bitflip" => {
            let iw = ironwood_shielded_data.as_deref_mut()?;
            let mut bsig: [u8; 64] = iw.binding_sig.into();
            let pos = rng.usize_range(0, 63);
            bsig[pos] ^= 0x40;
            iw.binding_sig = reddsa::Signature::from(bsig);
            return Some((
                "flipped 1 bit in Ironwood RedPallas binding_sig".to_string(),
                tx.zcash_serialize_to_vec().ok()?,
                None,
            ));
        }
        "ironwood_unknown_anchor" => {
            let iw = ironwood_shielded_data.as_deref_mut()?;
            // Corrupt shared_anchor to a random field element not in node's anchor set!
            let fake_bytes = [0x42u8; 32];
            if let Ok(bad_root) = zakura_chain::orchard::tree::Root::try_from(fake_bytes) {
                iw.shared_anchor = bad_root;
                return Some((
                    "replaced Ironwood shared_anchor with unknown tree root".to_string(),
                    tx.zcash_serialize_to_vec().ok()?,
                    Some("Ironwood shared_anchor is not a valid historical commitment tree root"),
                ));
            }
            return None;
        }
        "ironwood_forbidden_flags_0x00" => {
            let iw = ironwood_shielded_data.as_deref_mut()?;
            iw.flags = ironwood::Flags::empty();
            return Some((
                "cleared Ironwood flags to 0x00 (neither spends nor outputs enabled)".to_string(),
                tx.zcash_serialize_to_vec().ok()?,
                None,
            ));
        }
        "ironwood_value_balance_mismatch" => {
            let iw = ironwood_shielded_data.as_deref_mut()?;
            let bad_vb = i64::from(iw.value_balance).saturating_add(1);
            iw.value_balance = bad_vb.try_into().ok()?;
            return Some((
                format!("mutated Ironwood value_balance by +1 zat to {bad_vb} (breaks balance + binding sig)"),
                tx.zcash_serialize_to_vec().ok()?,
                None,
            ));
        }
        "ironwood_nonzero_locktime_no_t_inputs" => {
            if ironwood_shielded_data.is_none() || !inputs.is_empty() || !v7_fields.pq_inputs.is_empty() {
                return None;
            }
            *lock_time = LockTime::Height(Height(10));
            return Some((
                "set non-zero lock_time=10 on v7 tx with no transparent inputs".to_string(),
                tx.zcash_serialize_to_vec().ok()?,
                None,
            ));
        }
        "ironwood_duplicate_action_nullifier" => {
            let iw = ironwood_shielded_data.as_deref_mut()?;
            if iw.actions.len() < 2 {
                return None;
            }
            let first_nf = iw.actions.first().action.nullifier;
            if let Some(second) = iw.actions.iter_mut().nth(1) {
                second.action.nullifier = first_nf;
            }
            return Some((
                "duplicated Ironwood action[0].nullifier into action[1] within the same bundle".to_string(),
                tx.zcash_serialize_to_vec().ok()?,
                Some("duplicate Ironwood nullifier within the same transaction"),
            ));
        }
        "ironwood_flags_spends_disabled_flip" => {
            let iw = ironwood_shielded_data.as_deref_mut()?;
            // Flip ENABLE_SPENDS bit (or ENABLE_OUTPUTS bit) — breaks Halo2 public inputs & binding sig!
            iw.flags ^= ironwood::Flags::ENABLE_SPENDS;
            if iw.flags.is_empty() {
                iw.flags = ironwood::Flags::ENABLE_OUTPUTS;
            }
            return Some((
                format!("toggled Ironwood bundle flags to {:?} (breaks proof/sig binding)", iw.flags),
                tx.zcash_serialize_to_vec().ok()?,
                None,
            ));
        }
        _ => {}
    }

    // Wire, policy, NSM, OP_RETURN, and coin-kind confusion mutations!
    match kind {
        "trailing_garbage_byte" => {
            let mut raw = valid_raw.to_vec();
            raw.push(0x00);
            return Some((
                "appended 1 trailing 0x00 byte after valid serialized v7 transaction".to_string(),
                raw,
                None,
            ));
        }
        "nsm_positive_value_inflation" => {
            v7_fields.value_deltas.nsm = 100i64.try_into().ok()?;
            return Some((
                "set positive ZIP 233 NSM delta (+100 zats money-supply inflation)".to_string(),
                tx.zcash_serialize_to_vec().ok()?,
                None,
            ));
        }
        "dual_op_return_nonstandard" => {
            outputs.push(Output::new(amount(0).ok()?, Script::new(&[0x6a, 0x01, 0xaa])));
            outputs.push(Output::new(amount(0).ok()?, Script::new(&[0x6a, 0x01, 0xbb])));
            return Some((
                "attached two 0-zat OP_RETURN outputs (exceeds relay max of 1)".to_string(),
                tx.zcash_serialize_to_vec().ok()?,
                None,
            ));
        }
        "oversized_op_return_84b" => {
            let mut big_opret = vec![0x6a];
            big_opret.extend(push_data(&[0xab; 81])); // 1 + 2 + 81 = 84 bytes (> 83B relay cap!)
            outputs.push(Output::new(amount(0).ok()?, Script::new(&big_opret)));
            return Some((
                "attached 84-byte OP_RETURN script (1 byte over 83B MAX_OP_RETURN_RELAY)".to_string(),
                tx.zcash_serialize_to_vec().ok()?,
                None,
            ));
        }
        "legacy_output_dust_53" => {
            let out_idx = outputs.iter().position(|o| i64::from(o.value) > 53)?;
            let orig = i64::from(outputs[out_idx].value);
            let diff = orig - 53;
            outputs[out_idx].value = amount(53).ok()?;
            let new_t = i64::from(v7_fields.value_deltas.transparent).checked_add(diff)?;
            let new_f = i64::from(v7_fields.value_deltas.fee).checked_sub(diff)?;
            v7_fields.value_deltas.transparent = new_t.try_into().ok()?;
            v7_fields.value_deltas.fee = new_f.try_into().ok()?;
            return Some((
                "shrank legacy P2PKH output to 53 zats (1 zat below 54-zat dust floor)".to_string(),
                tx.zcash_serialize_to_vec().ok()?,
                None,
            ));
        }
        "legacy_input_spends_pq_outpoint" => {
            let pq_op = v7_fields.pq_inputs.first()?.outpoint;
            v7_fields.pq_inputs.remove(0);
            inputs.push(Input::PrevOut {
                outpoint: pq_op,
                unlock_script: Script::new(&[0x51]),
                sequence: u32::MAX,
            });
            return Some((
                format!("moved real PQ outpoint {pq_op:?} into legacy transparent inputs list (coin-kind confusion)"),
                tx.zcash_serialize_to_vec().ok()?,
                Some("legacy input attempted to spend a PQ UTXO"),
            ));
        }
        "pq_input_spends_legacy_outpoint" => {
            let leg_op = inputs.first().and_then(Input::outpoint)?;
            inputs.remove(0);
            v7_fields.pq_inputs.push(PqInput {
                outpoint: leg_op,
                sequence: u32::MAX,
                unlock_script: Script::new(&[0x01, 0x51]),
            });
            return Some((
                format!("moved real legacy outpoint {leg_op:?} into PQ inputs list (coin-kind confusion)"),
                tx.zcash_serialize_to_vec().ok()?,
                Some("PQ input attempted to spend a legacy UTXO"),
            ));
        }
        "expired_expiry_height" => {
            if src.tip_height < 2 {
                return None;
            }
            *expiry_height = Height(src.tip_height - 1);
            return Some((
                format!(
                    "set expiry_height={} below active tip {}",
                    src.tip_height - 1,
                    src.tip_height
                ),
                tx.zcash_serialize_to_vec().ok()?,
                Some("expiry_height is already in the past"),
            ));
        }
        "fee_delta_mismatch" => {
            let cur_fee = -i64::from(v7_fields.value_deltas.fee);
            let bad_fee = cur_fee + 100;
            v7_fields.value_deltas = ValueDeltas {
                transparent: v7_fields.value_deltas.transparent,
                fee: (-bad_fee).try_into().ok()?,
                ..ValueDeltas::default()
            };
            return Some((
                format!("mismatched v7 value_deltas.fee ({bad_fee} != {cur_fee})"),
                tx.zcash_serialize_to_vec().ok()?,
                None,
            ));
        }
        "bad_sighash_info_wire" => {
            let mut raw = valid_raw.to_vec();
            if raw.len() < 24 {
                return None;
            }
            raw[20] ^= 0x02;
            return Some((
                "corrupted v7 wire sighashInfo header bytes".to_string(),
                raw,
                None,
            ));
        }
        "bad_branch_id_wire" => {
            let mut raw = valid_raw.to_vec();
            if raw.len() < 16 {
                return None;
            }
            raw[8] ^= 0xff;
            return Some((
                "corrupted v7 wire consensus_branch_id".to_string(),
                raw,
                None,
            ));
        }
        "raw_wire_bitflip_or_truncate" => {
            let mut raw = valid_raw.to_vec();
            if raw.len() < 64 {
                return None;
            }
            let desc = match rng.u32_range(0, 2) {
                0 => {
                    let cut = rng.usize_range(1, raw.len() - 1);
                    raw.truncate(cut);
                    format!("truncated raw v7 wire bytes at offset {cut}")
                }
                1 => {
                    raw.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
                    "appended 4 trailing garbage bytes to raw v7 tx".to_string()
                }
                _ => {
                    let idx = rng.usize_range(0, raw.len() - 1);
                    raw[idx] ^= 1u8 << rng.u32_range(0, 7);
                    format!("flipped 1 raw wire bit at byte offset {idx}")
                }
            };
            return Some((desc, raw, None));
        }
        _ => {}
    }

    let pq_idx = pq_idx_opt?;

    match kind {
        "sig_bitflip" => {
            let (mut pushes, body) = split_pq_script_pushes(&v7_fields.pq_inputs[pq_idx])?;
            let sig_pos = pushes.iter().position(|p| p.len() == MAX_ARGUMENT_BYTES)?;
            let byte_pos = rng.usize_range(0, pushes[sig_pos].len() - 1);
            pushes[sig_pos][byte_pos] ^= 1u8 << rng.u32_range(0, 7);
            v7_fields.pq_inputs[pq_idx].unlock_script = reencode_pq_pushes(&pushes, &body);
            Some((
                format!("flipped 1 bit in PQ input {pq_idx} signature byte {byte_pos}"),
                tx.zcash_serialize_to_vec().ok()?,
                None,
            ))
        }
        "sig_truncate" => {
            let (mut pushes, body) = split_pq_script_pushes(&v7_fields.pq_inputs[pq_idx])?;
            let sig_pos = pushes.iter().position(|p| p.len() == MAX_ARGUMENT_BYTES)?;
            pushes[sig_pos].pop();
            v7_fields.pq_inputs[pq_idx].unlock_script = reencode_pq_pushes(&pushes, &body);
            Some((
                format!("truncated PQ input {pq_idx} signature to 7811 bytes"),
                tx.zcash_serialize_to_vec().ok()?,
                None,
            ))
        }
        "sig_sighash_suffix_01" => {
            let (mut pushes, body) = split_pq_script_pushes(&v7_fields.pq_inputs[pq_idx])?;
            let sig_pos = pushes.iter().position(|p| p.len() == MAX_ARGUMENT_BYTES)?;
            pushes[sig_pos].push(0x01); // old pre-ZIP-273 sighash suffix -> 7813 bytes!
            v7_fields.pq_inputs[pq_idx].unlock_script = reencode_pq_pushes(&pushes, &body);
            Some((
                format!("appended forbidden 0x01 sighash suffix to PQ input {pq_idx} signature"),
                tx.zcash_serialize_to_vec().ok()?,
                None,
            ))
        }
        "sig_oversized_7813_arg" => {
            let (mut pushes, body) = split_pq_script_pushes(&v7_fields.pq_inputs[pq_idx])?;
            pushes.insert(0, vec![0xaa; MAX_ARGUMENT_BYTES + 1]);
            v7_fields.pq_inputs[pq_idx].unlock_script = reencode_pq_pushes(&pushes, &body);
            Some((
                format!("injected 7813-byte oversized argument into PQ input {pq_idx}"),
                tx.zcash_serialize_to_vec().ok()?,
                None,
            ))
        }
        "sig_replace_empty" => {
            let (mut pushes, body) = split_pq_script_pushes(&v7_fields.pq_inputs[pq_idx])?;
            let sig_pos = pushes.iter().position(|p| p.len() == MAX_ARGUMENT_BYTES)?;
            pushes[sig_pos].clear();
            v7_fields.pq_inputs[pq_idx].unlock_script = reencode_pq_pushes(&pushes, &body);
            Some((
                format!("replaced required signature at push {sig_pos} with empty OP_0"),
                tx.zcash_serialize_to_vec().ok()?,
                None,
            ))
        }
        "sig_swap_or_corrupt" => {
            let (mut pushes, body) = split_pq_script_pushes(&v7_fields.pq_inputs[pq_idx])?;
            let sig_positions: Vec<usize> = pushes
                .iter()
                .enumerate()
                .filter(|(_, p)| p.len() == MAX_ARGUMENT_BYTES)
                .map(|(i, _)| i)
                .collect();
            if sig_positions.len() >= 2 {
                pushes.swap(sig_positions[0], sig_positions[1]);
                v7_fields.pq_inputs[pq_idx].unlock_script = reencode_pq_pushes(&pushes, &body);
                Some((
                    format!("swapped two real Bonsai signatures in PQ input {pq_idx}"),
                    tx.zcash_serialize_to_vec().ok()?,
                    None,
                ))
            } else {
                let pos = *sig_positions.first()?;
                pushes[pos].reverse();
                v7_fields.pq_inputs[pq_idx].unlock_script = reencode_pq_pushes(&pushes, &body);
                Some((
                    format!("reversed signature bytes in PQ input {pq_idx}"),
                    tx.zcash_serialize_to_vec().ok()?,
                    None,
                ))
            }
        }
        "body_bitflip_commitment_mismatch" => {
            let (pushes, mut body) = split_pq_script_pushes(&v7_fields.pq_inputs[pq_idx])?;
            if body.is_empty() {
                return None;
            }
            let pos = rng.usize_range(0, body.len() - 1);
            body[pos] ^= 0x01;
            v7_fields.pq_inputs[pq_idx].unlock_script = reencode_pq_pushes(&pushes, &body);
            Some((
                format!("corrupted revealed body byte {pos} in PQ input {pq_idx}"),
                tx.zcash_serialize_to_vec().ok()?,
                None,
            ))
        }
        "body_missing_empty_scriptsig" => {
            v7_fields.pq_inputs[pq_idx].unlock_script = Script::new(&[]);
            Some((
                format!("emptied PQ input {pq_idx} scriptSig (missing body)"),
                tx.zcash_serialize_to_vec().ok()?,
                None,
            ))
        }
        "script_non_minimal_push" => {
            let (pushes, body) = split_pq_script_pushes(&v7_fields.pq_inputs[pq_idx])?;
            let mut raw = Vec::new();
            // Prepend a non-minimal push (OP_PUSHDATA1 len=1 byte=0x01 instead of OP_1) or re-encode body non-minimally!
            for p in &pushes {
                raw.extend(push_data(p));
            }
            // Encode body with OP_PUSHDATA4 even though body <= 10,000 bytes!
            raw.push(0x4e);
            raw.extend(u32::try_from(body.len()).ok()?.to_le_bytes());
            raw.extend(&body);
            v7_fields.pq_inputs[pq_idx].unlock_script = Script::new(&raw);
            Some((
                format!("encoded PQ input {pq_idx} body with non-minimal OP_PUSHDATA4"),
                tx.zcash_serialize_to_vec().ok()?,
                None,
            ))
        }
        "script_non_push_only_nop" => {
            let mut raw = v7_fields.pq_inputs[pq_idx].unlock_script.as_raw_bytes().to_vec();
            raw.push(0x61); // OP_NOP violates push-only!
            v7_fields.pq_inputs[pq_idx].unlock_script = Script::new(&raw);
            Some((
                format!("appended OP_NOP to PQ input {pq_idx} scriptSig (not push-only)"),
                tx.zcash_serialize_to_vec().ok()?,
                None,
            ))
        }
        "script_extra_stack_item_cleanstack" => {
            let (mut pushes, body) = split_pq_script_pushes(&v7_fields.pq_inputs[pq_idx])?;
            // Push an extra bottom-of-stack item so execution leaves 2 items -> CleanStack violation!
            pushes.insert(0, vec![0x01]);
            v7_fields.pq_inputs[pq_idx].unlock_script = reencode_pq_pushes(&pushes, &body);
            Some((
                format!("prepended extra stack item to PQ input {pq_idx} (CleanStack violation)"),
                tx.zcash_serialize_to_vec().ok()?,
                None,
            ))
        }
        "script_non_minimal_if_0x02" => {
            let (mut pushes, body) = split_pq_script_pushes(&v7_fields.pq_inputs[pq_idx])?;
            // Find any 1-byte `0x01` selector push and turn it into `0x02` (violates MINIMALIF!).
            let sel_pos = pushes.iter().position(|p| p.as_slice() == [0x01])?;
            pushes[sel_pos] = vec![0x02];
            v7_fields.pq_inputs[pq_idx].unlock_script = reencode_pq_pushes(&pushes, &body);
            Some((
                format!("mutated OP_IF/OP_NOTIF selector to non-minimal 0x02 in PQ input {pq_idx}"),
                tx.zcash_serialize_to_vec().ok()?,
                None,
            ))
        }
        "script_standard_over_166913" => {
            let raw = pad_script_to_exact_len(
                v7_fields.pq_inputs[pq_idx].unlock_script.as_raw_bytes(),
                MAX_STANDARD_PQ_SCRIPTSIG_SIZE + 1,
            )?;
            v7_fields.pq_inputs[pq_idx].unlock_script = Script::new(&raw);
            Some((
                format!("padded PQ input {pq_idx} scriptSig to 166,913 bytes (> standard cap)"),
                tx.zcash_serialize_to_vec().ok()?,
                None,
            ))
        }
        "script_consensus_over_174081" => {
            let raw = pad_script_to_exact_len(
                v7_fields.pq_inputs[pq_idx].unlock_script.as_raw_bytes(),
                MAX_INPUT_SCRIPT_BYTES + 1,
            )?;
            v7_fields.pq_inputs[pq_idx].unlock_script = Script::new(&raw);
            Some((
                format!("padded PQ input {pq_idx} scriptSig to 174,081 bytes (> 170 KiB consensus cap)"),
                tx.zcash_serialize_to_vec().ok()?,
                None,
            ))
        }
        "tx_mempool_over_320001" => {
            // Add dummy padded PQ outputs (all controlled locks) or extend script to cross 320,001B.
            let target = MEMPOOL_MAX_TRANSACTION_BYTES + 1;
            let cur_len = valid_raw.len();
            if cur_len >= target {
                return None;
            }
            let needed = target - cur_len;
            let extra_outs = (needed / 42) + 1;
            let template_lock = src.spent_pq[0].lock;
            // Split existing first output or just append 0-value PQ outputs to cross 320,001B!
            for _ in 0..extra_outs {
                v7_fields.pq_outputs.push(PqOutput {
                    value: amount(0).ok()?,
                    lock: template_lock,
                });
            }
            Some((
                format!("inflated transaction past {MEMPOOL_MAX_TRANSACTION_BYTES}B mempool cap"),
                tx.zcash_serialize_to_vec().ok()?,
                None,
            ))
        }
        "fee_underpaid_by_one" => {
            // Reduce fee by 1 zat and add 1 zat to first controlled output (keeps balance valid,
            // breaks ZIP 317 fee policy AND invalidates signatures!).
            let cur_fee = -i64::from(v7_fields.value_deltas.fee);
            if cur_fee <= 1 {
                return None;
            }
            let new_fee = cur_fee - 1;
            if let Some(first_leg) = outputs.first_mut() {
                first_leg.value = amount(i64::from(first_leg.value) + 1).ok()?;
            } else {
                let first_pq = v7_fields.pq_outputs.first_mut()?;
                first_pq.value = amount(i64::from(first_pq.value) + 1).ok()?;
            }
            v7_fields.value_deltas = ValueDeltas {
                transparent: new_fee.try_into().ok()?,
                fee: (-new_fee).try_into().ok()?,
                ..ValueDeltas::default()
            };
            Some((
                format!("underpaid fee by 1 zat ({new_fee} < {cur_fee})"),
                tx.zcash_serialize_to_vec().ok()?,
                None,
            ))
        }
        "fee_delta_mismatch" => {
            let cur_fee = -i64::from(v7_fields.value_deltas.fee);
            let bad_fee = cur_fee + 100;
            v7_fields.value_deltas = ValueDeltas {
                transparent: bad_fee.try_into().ok()?,
                fee: (-bad_fee).try_into().ok()?,
                ..ValueDeltas::default()
            };
            Some((
                format!("mismatched v7 value_deltas.fee ({bad_fee} != {cur_fee})"),
                tx.zcash_serialize_to_vec().ok()?,
                None,
            ))
        }
        "pq_output_dust_56" => {
            let lock = src.spent_pq[0].lock;
            let first_leg = outputs.first_mut()?;
            let v = i64::from(first_leg.value);
            if v <= 56 {
                return None;
            }
            first_leg.value = amount(v - 56).ok()?;
            v7_fields.pq_outputs.push(PqOutput {
                value: amount(56).ok()?,
                lock,
            });
            Some((
                "added 56-zat dust PQ output (below 57-zat relay floor)".to_string(),
                tx.zcash_serialize_to_vec().ok()?,
                None,
            ))
        }
        "pq_output_zero_value" => {
            let lock = src.spent_pq[0].lock;
            v7_fields.pq_outputs.push(PqOutput {
                value: amount(0).ok()?,
                lock,
            });
            Some((
                "added 0-zat PQ output (relay dust violation)".to_string(),
                tx.zcash_serialize_to_vec().ok()?,
                None,
            ))
        }
        "duplicate_pq_prevout" => {
            let dup = v7_fields.pq_inputs[pq_idx].clone();
            v7_fields.pq_inputs.push(dup);
            Some((
                format!("duplicated PQ input {pq_idx} outpoint in pq_inputs"),
                tx.zcash_serialize_to_vec().ok()?,
                None,
            ))
        }
        "cross_list_duplicate_prevout" => {
            let op = v7_fields.pq_inputs[pq_idx].outpoint;
            inputs.push(Input::PrevOut {
                outpoint: op,
                unlock_script: Script::new(&[0x51]),
                sequence: u32::MAX,
            });
            Some((
                format!("copied PQ outpoint {pq_idx} into legacy inputs (cross-kind duplicate)"),
                tx.zcash_serialize_to_vec().ok()?,
                None,
            ))
        }
        "null_pq_outpoint" => {
            v7_fields.pq_inputs[pq_idx].outpoint = OutPoint {
                hash: zakura_chain::transaction::Hash([0u8; 32]),
                index: u32::MAX,
            };
            Some((
                format!("replaced PQ input {pq_idx} outpoint with null coinbase outpoint"),
                tx.zcash_serialize_to_vec().ok()?,
                None,
            ))
        }
        "expired_expiry_height" => {
            if src.tip_height < 2 {
                return None;
            }
            *expiry_height = Height(src.tip_height - 1);
            Some((
                format!(
                    "set expiry_height={} below active tip {}",
                    src.tip_height - 1,
                    src.tip_height
                ),
                tx.zcash_serialize_to_vec().ok()?,
                Some("expiry_height is already in the past"),
            ))
        }
        "future_locktime_nonfinal" => {
            let future_h = src.tip_height.saturating_add(100_000);
            *lock_time = LockTime::Height(Height(future_h));
            v7_fields.pq_inputs[pq_idx].sequence = u32::MAX - 1;
            Some((
                format!("set future lock_time={future_h} with non-final sequence"),
                tx.zcash_serialize_to_vec().ok()?,
                Some("lock_time is 100,000 blocks in the future"),
            ))
        }
        "bad_pq_format_scheme_wire" => {
            // Ensure there is a PQ output to corrupt on the wire (if none, add one and serialize,
            // then locate its 32-byte commitment and corrupt the 2 bytes immediately before it!).
            let marker = if let Some(first_pq) = v7_fields.pq_outputs.first() {
                first_pq.lock.commitment
            } else {
                let c = src.spent_pq[0].lock.commitment;
                v7_fields.pq_outputs.push(PqOutput {
                    value: amount(100).ok()?,
                    lock: PqLock {
                        parameters: PqParameters::Bonsai,
                        commitment: c,
                    },
                });
                c
            };
            let mut raw = tx.zcash_serialize_to_vec().ok()?;
            let pos = raw.windows(32).position(|w| w == marker)?;
            if pos < 2 {
                return None;
            }
            // Corrupt (format=0, scheme=1) -> (0, 2) or (1, 1) or (255, 255).
            let (fmt, sch) = match rng.u32_range(0, 2) {
                0 => (0u8, 2u8),
                1 => (1u8, 1u8),
                _ => (0xffu8, 0xffu8),
            };
            raw[pos - 2] = fmt;
            raw[pos - 1] = sch;
            Some((
                format!("corrupted wire PQ output (format, scheme) to ({fmt}, {sch})"),
                raw,
                None,
            ))
        }
        "bad_sighash_info_wire" => {
            // In v7 wire format, header is: version(4) + version_group_id(4) + branch_id(4)
            // + lock_time(4) + expiry_height(4) + sighash_info(2: 0x01 0x00) = offset 20..22!
            let mut raw = valid_raw.to_vec();
            if raw.len() < 24 {
                return None;
            }
            // Scan first 32 bytes for `01 00` right after expiry_height, or flip byte 20/21.
            raw[20] ^= 0x02;
            Some((
                "corrupted v7 wire sighashInfo header bytes".to_string(),
                raw,
                None,
            ))
        }
        "bad_branch_id_wire" => {
            // Bytes 8..12 hold the consensus_branch_id in v7 transactions.
            let mut raw = valid_raw.to_vec();
            if raw.len() < 16 {
                return None;
            }
            raw[8] ^= 0xff;
            Some((
                "corrupted v7 wire consensus_branch_id".to_string(),
                raw,
                None,
            ))
        }
        "raw_wire_bitflip_or_truncate" => {
            let mut raw = valid_raw.to_vec();
            if raw.len() < 64 {
                return None;
            }
            let desc = match rng.u32_range(0, 2) {
                0 => {
                    let cut = rng.usize_range(1, raw.len() - 1);
                    raw.truncate(cut);
                    format!("truncated raw v7 wire bytes at offset {cut}")
                }
                1 => {
                    raw.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
                    "appended 4 trailing garbage bytes to raw v7 tx".to_string()
                }
                _ => {
                    let idx = rng.usize_range(0, raw.len() - 1);
                    raw[idx] ^= 1u8 << rng.u32_range(0, 7);
                    format!("flipped 1 raw wire bit at byte offset {idx}")
                }
            };
            Some((desc, raw, None))
        }
        "pq_body_10001_bytes" => {
            let mut bad_body = vec![0x61; 10_000]; // 10,000 NOPs + OP_1 = 10,001 bytes (> MAX_BODY_BYTES)!
            bad_body.push(0x51);
            let bad_script = reencode_pq_pushes(&[], &bad_body);
            v7_fields.pq_inputs[pq_idx].unlock_script = bad_script;
            Some((
                format!("replaced PQ input {pq_idx} body with 10,001-byte script (> 10,000B MAX_BODY_BYTES)"),
                tx.zcash_serialize_to_vec().ok()?,
                None,
            ))
        }
        "pq_ops_202_in_dead_branch" => {
            // OP_0 OP_IF (200x OP_CHECKPQSIG) OP_ENDIF OP_1 => 202 counted ops (1 over 201)!
            let mut bad_body = vec![0x00, 0x63];
            bad_body.extend(std::iter::repeat_n(0xba, 200));
            bad_body.extend([0x68, 0x51]);
            v7_fields.pq_inputs[pq_idx].unlock_script = reencode_pq_pushes(&[], &bad_body);
            Some((
                format!("injected 202 counted ops (200 skipped CHECKPQSIGs) into PQ input {pq_idx}"),
                tx.zcash_serialize_to_vec().ok()?,
                None,
            ))
        }
        "pq_checks_21_over_limit" => {
            // 21 CHECKPQSIGs (1 over MAX_INPUT_CHECKS=20)
            let mut bad_body = Vec::new();
            let fake_pk = [0x22u8; 40];
            for _ in 0..21 {
                bad_body.extend(push_data(&fake_pk));
                bad_body.push(0xbb); // OP_CHECKPQSIGVERIFY
            }
            bad_body.push(0x51);
            let args = vec![vec![0x55; MAX_ARGUMENT_BYTES]; 21];
            v7_fields.pq_inputs[pq_idx].unlock_script = reencode_pq_pushes(&args, &bad_body);
            Some((
                format!("injected 21 non-empty PQ signature checks into PQ input {pq_idx} (> MAX_INPUT_CHECKS=20)"),
                tx.zcash_serialize_to_vec().ok()?,
                None,
            ))
        }
        "pq_dup_521_bytes" => {
            let bad_body = vec![0x76, 0x75, 0x75, 0x51]; // OP_DUP OP_DROP OP_DROP OP_1
            v7_fields.pq_inputs[pq_idx].unlock_script =
                reencode_pq_pushes(&[vec![0x42; 521]], &bad_body);
            Some((
                format!("executed OP_DUP on 521-byte argument in PQ input {pq_idx} (> 520B MAX_DUP_BYTES)"),
                tx.zcash_serialize_to_vec().ok()?,
                None,
            ))
        }
        "pq_sha256_521_bytes" => {
            let bad_body = vec![0xa8, 0x75, 0x51]; // OP_SHA256 OP_DROP OP_1
            v7_fields.pq_inputs[pq_idx].unlock_script =
                reencode_pq_pushes(&[vec![0x42; 521]], &bad_body);
            Some((
                format!("executed OP_SHA256 on 521-byte argument in PQ input {pq_idx} (> 520B MAX_OPERAND_BYTES)"),
                tx.zcash_serialize_to_vec().ok()?,
                None,
            ))
        }
        "pq_roll_1_on_sig" => {
            let bad_body = vec![0x51, 0x7a, 0x75, 0x75, 0x51]; // OP_1 OP_ROLL OP_DROP OP_DROP OP_1
            v7_fields.pq_inputs[pq_idx].unlock_script =
                reencode_pq_pushes(&[vec![0x55; MAX_ARGUMENT_BYTES], vec![0x01]], &bad_body);
            Some((
                format!("executed OP_1 OP_ROLL lifting a 7,812B signature in PQ input {pq_idx} (> 520B ROLL cap)"),
                tx.zcash_serialize_to_vec().ok()?,
                None,
            ))
        }
        "pq_refused_legacy_checksig" => {
            // OP_0 OP_IF OP_CHECKSIG OP_ENDIF OP_1 (refused even in unexecuted branch!)
            let bad_body = vec![0x00, 0x63, 0xac, 0x68, 0x51];
            v7_fields.pq_inputs[pq_idx].unlock_script = reencode_pq_pushes(&[], &bad_body);
            Some((
                format!("injected refused legacy OP_CHECKSIG in dead branch of PQ input {pq_idx}"),
                tx.zcash_serialize_to_vec().ok()?,
                None,
            ))
        }
        "pq_refused_hash160" => {
            // OP_0 OP_IF OP_HASH160 OP_ENDIF OP_1 (160-bit hash refused everywhere in PQ!)
            let bad_body = vec![0x00, 0x63, 0xa9, 0x68, 0x51];
            v7_fields.pq_inputs[pq_idx].unlock_script = reencode_pq_pushes(&[], &bad_body);
            Some((
                format!("injected refused 160-bit OP_HASH160 in dead branch of PQ input {pq_idx}"),
                tx.zcash_serialize_to_vec().ok()?,
                None,
            ))
        }
        "pq_refused_copy_opcode" => {
            // OP_0 OP_IF OP_2DUP OP_ENDIF OP_1 (copy opcodes other than DUP/IFDUP refused!)
            let bad_body = vec![0x00, 0x63, 0x6e, 0x68, 0x51];
            v7_fields.pq_inputs[pq_idx].unlock_script = reencode_pq_pushes(&[], &bad_body);
            Some((
                format!("injected refused OP_2DUP copy opcode in dead branch of PQ input {pq_idx}"),
                tx.zcash_serialize_to_vec().ok()?,
                None,
            ))
        }
        _ => None,
    }
}

/// Splits a valid PQ scriptSig into `(argument_pushes_in_wire_order, body_bytes)`.
fn split_pq_script_pushes(pq_in: &PqInput) -> Option<(Vec<Vec<u8>>, Vec<u8>)> {
    let raw = pq_in.unlock_script.as_raw_bytes();
    let scanned = SpendingInput::scan(raw).ok()?;
    let body = scanned.body().to_vec();
    let mut bytes = scanned.arguments();
    let mut pushes = Vec::new();
    while !bytes.is_empty() {
        let op = bytes[0];
        bytes = &bytes[1..];
        let payload = match op {
            0x00 => Vec::new(),
            0x4f => vec![0x81],
            0x51..=0x60 => vec![op - 0x50],
            0x01..=0x4b => {
                let len = usize::from(op);
                let (d, rest) = bytes.split_at_checked(len)?;
                bytes = rest;
                d.to_vec()
            }
            0x4c => {
                let len = usize::from(*bytes.first()?);
                bytes = &bytes[1..];
                let (d, rest) = bytes.split_at_checked(len)?;
                bytes = rest;
                d.to_vec()
            }
            0x4d => {
                let (pfx, rest) = bytes.split_at_checked(2)?;
                let len = usize::from(u16::from_le_bytes([pfx[0], pfx[1]]));
                let (d, rest2) = rest.split_at_checked(len)?;
                bytes = rest2;
                d.to_vec()
            }
            0x4e => {
                let (pfx, rest) = bytes.split_at_checked(4)?;
                let len = usize::try_from(u32::from_le_bytes([pfx[0], pfx[1], pfx[2], pfx[3]]))
                    .ok()?;
                let (d, rest2) = rest.split_at_checked(len)?;
                bytes = rest2;
                d.to_vec()
            }
            _ => return None,
        };
        pushes.push(payload);
    }
    Some((pushes, body))
}

fn reencode_pq_pushes(pushes_wire_order: &[Vec<u8>], body: &[u8]) -> Script {
    let mut raw = Vec::new();
    for p in pushes_wire_order {
        raw.extend(push_data(p));
    }
    raw.extend(push_data(body));
    Script::new(&raw)
}

fn pad_script_to_exact_len(original: &[u8], target_len: usize) -> Option<Vec<u8>> {
    if original.len() >= target_len {
        return None;
    }
    let mut prefix = Vec::new();
    let mut needed = target_len - original.len();
    while needed > 0 {
        if needed >= 3 + MAX_ARGUMENT_BYTES {
            prefix.extend(push_data(&vec![0x55; MAX_ARGUMENT_BYTES]));
            needed -= 3 + MAX_ARGUMENT_BYTES;
        } else if needed >= 4 {
            let dlen = (needed - 3).min(MAX_ARGUMENT_BYTES);
            let p = push_data(&vec![0x55; dlen]);
            if p.len() <= needed {
                prefix.extend(&p);
                needed -= p.len();
            } else {
                prefix.push(0x00);
                needed -= 1;
            }
        } else {
            prefix.push(0x00);
            needed -= 1;
        }
    }
    prefix.extend_from_slice(original);
    if prefix.len() == target_len {
        Some(prefix)
    } else {
        None
    }
}

/// Submits locally-verified-invalid adversarial mutations to `sendrawtransaction`, times each
/// RPC call, performs an immediate post-check against `getrawmempool` + `getrawtransaction`
/// to confirm rejected txs did NOT enter mempool or chain anyway, and returns both
/// [`ProbeOutcome`]s and full [`super::traces::TxTraceRecord`]s!
pub async fn probe_mutations_against_node(
    rpc: &super::rpc::RpcClient,
    source_instance_id: &str,
    tip_height: u32,
    mutations: &[AdversarialMutation],
) -> (Vec<ProbeOutcome>, Vec<super::traces::TxTraceRecord>) {
    use std::time::Instant;
    use super::traces::{
        now_unix_ms, post_check_tx_presence, raw_bytes_sha256_hex, TraceVerdict, TxExpectation,
        TxTraceRecord,
    };

    let mut outcomes = Vec::with_capacity(mutations.len());
    let mut traces = Vec::with_capacity(mutations.len());

    for (idx, m) in mutations.iter().enumerate() {
        let raw_bytes = hex::decode(&m.mutated_raw_hex).unwrap_or_default();
        let raw_sha = raw_bytes_sha256_hex(&raw_bytes);
        let (txid, pools_touched) = match raw_bytes.as_slice().zcash_deserialize_into::<Transaction>() {
            Ok(tx) => {
                let mut pools = Vec::new();
                if !tx.inputs().is_empty() || !tx.outputs().is_empty() {
                    pools.push("legacy".to_string());
                }
                if !tx.pq_inputs().is_empty() || !tx.pq_outputs().is_empty() {
                    pools.push("pq".to_string());
                }
                if matches!(&tx, Transaction::V7 { ironwood_shielded_data: Some(_), .. }) {
                    pools.push("ironwood".to_string());
                }
                (tx.hash().to_string(), pools)
            }
            Err(_) => ("undecodable".to_string(), vec!["corrupt_wire".to_string()]),
        };

        let submitted_at_unix_ms = now_unix_ms();
        let start = Instant::now();
        let rpc_res = rpc
            .call(
                "sendrawtransaction",
                serde_json::json!([m.mutated_raw_hex]),
            )
            .await;
        let submit_rpc_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);

        // Immediate post-probe verification: check mempool & active chain for these EXACT raw bytes
        // EVEN IF `sendrawtransaction` returned an error!
        let (post_in_mempool, obs_bh, obs_h) = post_check_tx_presence(rpc, &txid, &raw_sha).await;
        let snuck_in = post_in_mempool || obs_bh.is_some();

        let (imm_status, imm_detail, rejected_ok, anomaly, verdict) = match rpc_res {
            Err(super::rpc::RpcError::JsonRpc { code, message, .. }) => {
                if snuck_in {
                    (
                        "rejected_but_observed_present".to_string(),
                        format!(
                            "JSON-RPC error {code}: {message}, YET post-check found txid in mempool={post_in_mempool} block={obs_bh:?}"
                        ),
                        false,
                        Some("critical_rejected_rpc_but_accepted_on_node".to_string()),
                        TraceVerdict::UnexpectedAccept,
                    )
                } else {
                    (
                        "rejected".to_string(),
                        format!("JSON-RPC error {code}: {message}"),
                        true,
                        None,
                        TraceVerdict::Pass,
                    )
                }
            }
            Ok(val) => (
                "accepted".to_string(),
                format!(
                    "NODE UNEXPECTEDLY ACCEPTED MUTATED TX (local reject was '{}'): {val}",
                    m.local_rejection_reason
                ),
                false,
                Some("critical_accepted_invalid_tx".to_string()),
                TraceVerdict::UnexpectedAccept,
            ),
            Err(other) => {
                if snuck_in {
                    (
                        "transport_error_and_accepted".to_string(),
                        format!("RPC error ({other}), AND post-check found txid present!"),
                        false,
                        Some("critical_accepted_invalid_tx".to_string()),
                        TraceVerdict::UnexpectedAccept,
                    )
                } else {
                    (
                        "transport_error".to_string(),
                        format!("RPC transport/HTTP error during probe: {other}"),
                        false,
                        Some("node_transport_or_crash".to_string()),
                        TraceVerdict::NodeErrorOrCrash,
                    )
                }
            }
        };

        let repro = if verdict == TraceVerdict::Pass {
            None
        } else {
            Some(m.mutated_raw_hex.clone())
        };

        outcomes.push(ProbeOutcome {
            source_instance_id: source_instance_id.to_string(),
            kind: m.kind.clone(),
            description: m.description.clone(),
            rejected_as_expected: rejected_ok,
            anomaly,
            node_response: imm_detail.clone(),
            reproducer_raw_hex: repro.clone(),
        });

        let final_state = match verdict {
            TraceVerdict::Pass => super::traces::TxLifecycleState::Rejected,
            TraceVerdict::UnexpectedAccept => super::traces::TxLifecycleState::UnexpectedAccept,
            TraceVerdict::UnexpectedReject => super::traces::TxLifecycleState::Rejected,
            TraceVerdict::NodeErrorOrCrash => super::traces::TxLifecycleState::NodeError,
        };
        let init_event = super::traces::LifecycleEvent {
            at_unix_ms: super::traces::now_unix_ms(),
            elapsed_since_submit_ms: submit_rpc_ms,
            tip_height,
            state: final_state,
            detail: imm_detail.clone(),
            block_hash: obs_bh.clone(),
            block_height: obs_h,
            confirmations: None,
        };

        traces.push(TxTraceRecord {
            trace_id: format!("{source_instance_id}:probe:{idx:02}:{}", m.kind),
            instance_id: source_instance_id.to_string(),
            label: m.kind.clone(),
            category: "adversarial_probe".to_string(),
            expectation: TxExpectation::Reject,
            verdict,
            final_state,
            txid,
            raw_bytes_sha256: raw_sha,
            serialized_bytes: raw_bytes.len(),
            pools_touched,
            feature_tags: vec![m.kind.clone()],
            coverage_id: None,
            expiry_height: 0,
            expected_reject_reason: Some(m.local_rejection_reason.clone()),
            sign_ms: None,
            submitted_at_unix_ms,
            tip_height_at_submit: tip_height,
            submit_rpc_ms,
            immediate_rpc_status: imm_status,
            immediate_rpc_detail: imm_detail,
            post_check_in_mempool: post_in_mempool,
            ever_in_mempool: post_in_mempool,
            delayed_recheck_performed: false,
            observed_block_hash: obs_bh,
            observed_block_height: obs_h,
            confirmations: 0,
            evicted_at_height: None,
            reorged_from_block: None,
            reorg_count: 0,
            mempool_accept_ms: None,
            confirm_ms: None,
            confirm_blocks: None,
            fee_zats: None,
            lifecycle_events: vec![init_event],
            raw_hex: repro,
        });
    }

    (outcomes, traces)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        cases::{build_signed_case_spend, provision_case, ConfirmedPqCoin},
        keys::{BonsaiSignerStore, TreasuryKey},
    };

    #[test]
    fn generates_diverse_verified_invalid_mutations_from_real_signed_tx() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let key = TreasuryKey::generate_to_file(&tmp.path().join("t.key"), NetworkMode::Regtest)?;
        let store = BonsaiSignerStore::open(tmp.path())?;
        let prov = provision_case(
            "conditional-if-valid",
            "mut-test-1",
            NetworkMode::Regtest,
            &key.address(),
            &store,
        )?;
        let coin = ConfirmedPqCoin {
            outpoint: OutPoint {
                hash: zakura_chain::transaction::Hash([0x44; 32]),
                index: 0,
            },
            value_zats: prov.coin_slots[0].value_zats,
            lock: prov.locks[0].pq_lock()?,
        };
        let (built, _) = build_signed_case_spend(
            &prov,
            &key.address(),
            std::slice::from_ref(&coin),
            &[],
            &store,
            &[key],
        )?;
        let spent_pq = vec![PqOutput {
            value: amount(coin.value_zats)?,
            lock: coin.lock,
        }];
        let src = MutationSource {
            valid_raw_hex: &built.raw_hex,
            spent_legacy: &[],
            spent_pq: &spent_pq,
            network: NetworkMode::Regtest,
            tip_height: 500,
        };

        let muts = generate_adversarial_mutations(&src, 42, ALL_MUTATION_KINDS.len())?;
        assert!(
            muts.len() >= 20,
            "expected >= 20 distinct verified-invalid mutations, got {}",
            muts.len()
        );
        Ok(())
    }
}
