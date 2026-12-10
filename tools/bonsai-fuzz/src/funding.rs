//! Treasury coin selection, batch quoting, and signed v7 fanout construction.
//!
//! Selection follows the contract in `implementation.md`:
//! - If a single eligible UTXO covers the recipients and exact fee without dust change, use it.
//! - Otherwise select eligible UTXOs in descending value order, breaking ties by displayed
//!   `txid` ascending then numeric output index ascending, stopping once selected value
//!   covers recipients + exact fee.
//! - Recompute conventional fee with the final output layout (with or without change).
//! - If change would be dust, try an exact or standard-change selection; otherwise report
//!   an unfundable layout.
//! - Use checked integer zatoshis throughout.

use std::{collections::HashMap, sync::Arc};

use eyre::{ensure, eyre, Result, WrapErr};
use serde::{Deserialize, Serialize};
use zakura_chain::{
    block::Height,
    parameters::NetworkUpgrade,
    transaction::{HashType, LockTime, SigHasher, Transaction},
    transparent::{Address, Input, OutPoint, Output, PqLock, PqOutput, Script},
};

use super::{
    amount, build_v7_tx, check_relay_standardness, conventional_fee, describe_built_tx,
    format_outpoint, keys::TreasuryKey, push_data, verify_tx_locally, BuiltTxResult, NetworkMode,
};

/// A verified spendable legacy P2PKH prevout owned by one of the supplied treasury keys.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedLegacyCoin {
    /// Outpoint (`txid:index`).
    #[serde(with = "serde_outpoint")]
    pub outpoint: OutPoint,
    /// Value in zatoshis.
    pub value_zats: i64,
    /// Exact P2PKH locking script bytes.
    pub script_pubkey: Vec<u8>,
    /// Derived P2PKH owner address string.
    pub owner_address: String,
    /// Block height at which this coin confirmed.
    pub height: u32,
    /// Active block hash containing the creating transaction.
    pub block_hash: String,
}

mod serde_outpoint {
    use serde::{Deserialize, Deserializer, Serializer};
    use zakura_chain::transparent::OutPoint;

    use crate::{format_outpoint, parse_outpoint_str};

    pub fn serialize<S: Serializer>(op: &OutPoint, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&format_outpoint(op))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<OutPoint, D::Error> {
        let s = String::deserialize(deserializer)?;
        parse_outpoint_str(&s).map_err(serde::de::Error::custom)
    }
}

/// A recipient in a funding fanout transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FanoutRecipient {
    /// Post-quantum output locked to `lock` with `value_zats` zatoshis.
    Pq {
        /// Case recipient ordinal (preserved in `BuiltOutput::recipient_ordinal`).
        ordinal: usize,
        /// Value in zatoshis.
        value_zats: i64,
        /// Target Bonsai PQ lock.
        lock: PqLock,
    },
    /// Legacy transparent output paid to `address` with `value_zats` zatoshis.
    Legacy {
        /// Case recipient ordinal.
        ordinal: usize,
        /// Value in zatoshis.
        value_zats: i64,
        /// Target legacy transparent address.
        address: Address,
    },
}

impl FanoutRecipient {
    /// Returns this recipient's value in zatoshis.
    pub fn value_zats(&self) -> i64 {
        match self {
            Self::Pq { value_zats, .. } | Self::Legacy { value_zats, .. } => *value_zats,
        }
    }
}

/// Outcome of planning coin selection for a fanout batch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FundingQuote {
    /// Sum of recipient output values in zatoshis.
    pub recipients_total_zats: i64,
    /// Estimated or exact fanout fee in zatoshis.
    pub fanout_fee_zats: i64,
    /// Total required zatoshis (`recipients_total_zats + fanout_fee_zats`).
    pub required_zats: i64,
    /// Total eligible spendable legacy zatoshis currently available.
    pub available_zats: i64,
    /// Shortfall in zatoshis (`0` when fundable).
    pub shortfall_zats: i64,
    /// Whether this quote is an estimate (depends on an incoming payment because funds are insufficient).
    pub is_estimate: bool,
    /// Assumed funding input count when `is_estimate` is `true`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assumed_inputs: Option<usize>,
    /// Assumed input descriptor kind when `is_estimate` is `true`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assumed_input_kind: Option<String>,
    /// Expected change returned to the treasury return address (`0` if exact).
    pub change_zats: i64,
    /// Selected coins (empty if insufficient or unfundable).
    #[serde(skip_serializing)]
    pub selected_coins: Vec<VerifiedLegacyCoin>,
    /// Selected outpoints in display order for reporting.
    pub selected_outpoints: Vec<String>,
    /// If funds >= required but every selection yields dust change, describes why.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unfundable_reason: Option<String>,
}

/// Canonical worst-case P2PKH unlock script placeholder (73-byte DER+sighash sig + 33-byte pubkey = 108 bytes).
fn placeholder_p2pkh_unlock() -> Script {
    let mut bytes = push_data(&[0x30; 73]);
    bytes.extend(push_data(&[0x02; 33]));
    Script::new(&bytes)
}

/// Computes the conventional ZIP 317 fee for a fanout with `input_count` P2PKH inputs,
/// `recipients`, and optional change output to `return_address`.
pub fn estimate_fanout_fee(
    input_count: usize,
    recipients: &[FanoutRecipient],
    include_change: bool,
    return_address: &Address,
) -> Result<i64> {
    ensure!(input_count > 0, "fanout requires at least one input");
    let placeholder_unlock = placeholder_p2pkh_unlock();
    let inputs: Vec<Input> = (0..input_count)
        .map(|i| Input::PrevOut {
            outpoint: OutPoint {
                hash: zakura_chain::transaction::Hash([0x11; 32]),
                index: u32::try_from(i).unwrap_or(0),
            },
            unlock_script: placeholder_unlock.clone(),
            sequence: u32::MAX,
        })
        .collect();

    let (mut outputs, pq_outputs) = build_recipient_outputs(recipients)?;
    if include_change {
        // Non-dust dummy value; value field is always 8 bytes so exact value doesn't affect size.
        outputs.push(Output::new(amount(1_000)?, return_address.script()));
    }

    let tx = build_v7_tx(
        inputs,
        outputs,
        Vec::new(),
        pq_outputs,
        0,
        LockTime::unlocked(),
        Height(0),
    )?;
    Ok(conventional_fee(&tx))
}

fn build_recipient_outputs(recipients: &[FanoutRecipient]) -> Result<(Vec<Output>, Vec<PqOutput>)> {
    let mut legacy_outputs = Vec::new();
    let mut pq_outputs = Vec::new();
    for r in recipients {
        match r {
            FanoutRecipient::Legacy {
                value_zats,
                address,
                ..
            } => {
                legacy_outputs.push(Output::new(amount(*value_zats)?, address.script()));
            }
            FanoutRecipient::Pq {
                value_zats, lock, ..
            } => {
                pq_outputs.push(PqOutput {
                    value: amount(*value_zats)?,
                    lock: *lock,
                });
            }
        }
    }
    Ok((legacy_outputs, pq_outputs))
}

fn sum_recipients(recipients: &[FanoutRecipient]) -> Result<i64> {
    let mut total: i64 = 0;
    for r in recipients {
        let v = r.value_zats();
        ensure!(v >= 0, "negative recipient value {v}");
        total = total
            .checked_add(v)
            .ok_or_else(|| eyre!("recipient total overflow"))?;
    }
    Ok(total)
}

/// Evaluates whether `selected` coins can fund `recipients` cleanly (either exact without
/// change, or with standard non-dust change to `return_address`).
/// Returns `Ok(Some((fee_zats, change_zats)))` if fundable, `Ok(None)` if insufficient or dust-trapped.
fn evaluate_selection(
    selected: &[VerifiedLegacyCoin],
    recipients: &[FanoutRecipient],
    recipients_total: i64,
    return_address: &Address,
) -> Result<Option<(i64, i64)>> {
    if selected.is_empty() {
        return Ok(None);
    }
    let mut sum_in: i64 = 0;
    for coin in selected {
        sum_in = sum_in
            .checked_add(coin.value_zats)
            .ok_or_else(|| eyre!("selected coin sum overflow"))?;
    }

    // 1. Check exact match (no change output).
    let fee_no_change = estimate_fanout_fee(selected.len(), recipients, false, return_address)?;
    let exact_needed = recipients_total
        .checked_add(fee_no_change)
        .ok_or_else(|| eyre!("exact required total overflow"))?;
    if sum_in == exact_needed {
        return Ok(Some((fee_no_change, 0)));
    }

    // 2. Check standard change layout (with change output).
    let fee_with_change = estimate_fanout_fee(selected.len(), recipients, true, return_address)?;
    let needed_with_change = recipients_total
        .checked_add(fee_with_change)
        .ok_or_else(|| eyre!("required total with change overflow"))?;
    if sum_in > needed_with_change {
        let change = sum_in
            .checked_sub(needed_with_change)
            .ok_or_else(|| eyre!("change subtraction overflow"))?;
        let change_out = Output::new(amount(change)?, return_address.script());
        if !change_out.is_dust() {
            return Ok(Some((fee_with_change, change)));
        }
    }

    Ok(None)
}

/// Sorts eligible UTXOs in canonical contract order:
/// descending value, breaking ties by displayed txid ascending, then numeric output index ascending.
pub fn sort_coins_canonical(coins: &mut [VerifiedLegacyCoin]) {
    coins.sort_by(|a, b| {
        b.value_zats
            .cmp(&a.value_zats)
            .then_with(|| a.outpoint.hash.to_string().cmp(&b.outpoint.hash.to_string()))
            .then_with(|| a.outpoint.index.cmp(&b.outpoint.index))
    });
}

/// Plans coin selection and quotes the funding transaction for `recipients`.
pub fn quote_and_select_funding(
    eligible_coins: &[VerifiedLegacyCoin],
    recipients: &[FanoutRecipient],
    return_address: &Address,
) -> Result<FundingQuote> {
    let recipients_total = sum_recipients(recipients)?;

    let mut available_zats: i64 = 0;
    for coin in eligible_coins {
        available_zats = available_zats
            .checked_add(coin.value_zats)
            .ok_or_else(|| eyre!("available balance overflow"))?;
    }

    let mut sorted = eligible_coins.to_vec();
    sort_coins_canonical(&mut sorted);

    // Strategy 1: If a single eligible UTXO covers the batch cleanly (exact or non-dust change), use it.
    for coin in &sorted {
        if let Some((fee, change)) = evaluate_selection(
            std::slice::from_ref(coin),
            recipients,
            recipients_total,
            return_address,
        )? {
            let required = recipients_total
                .checked_add(fee)
                .ok_or_else(|| eyre!("required overflow"))?;
            return Ok(FundingQuote {
                recipients_total_zats: recipients_total,
                fanout_fee_zats: fee,
                required_zats: required,
                available_zats,
                shortfall_zats: 0,
                is_estimate: false,
                assumed_inputs: None,
                assumed_input_kind: None,
                change_zats: change,
                selected_outpoints: vec![format_outpoint(&coin.outpoint)],
                selected_coins: vec![coin.clone()],
                unfundable_reason: None,
            });
        }
    }

    // Strategy 2: Accumulate descending-value coins until selected value covers recipients + fee
    // cleanly (exact or non-dust change). If a prefix lands in the dust-change gap, continue
    // adding coins to escape dust if another coin exists.
    let mut prefix: Vec<VerifiedLegacyCoin> = Vec::new();
    let mut saw_dust_gap = false;
    let mut dust_gap_fee = 0i64;
    for coin in &sorted {
        prefix.push(coin.clone());
        if let Some((fee, change)) =
            evaluate_selection(&prefix, recipients, recipients_total, return_address)?
        {
            let required = recipients_total
                .checked_add(fee)
                .ok_or_else(|| eyre!("required overflow"))?;
            let outpoints = prefix.iter().map(|c| format_outpoint(&c.outpoint)).collect();
            return Ok(FundingQuote {
                recipients_total_zats: recipients_total,
                fanout_fee_zats: fee,
                required_zats: required,
                available_zats,
                shortfall_zats: 0,
                is_estimate: false,
                assumed_inputs: None,
                assumed_input_kind: None,
                change_zats: change,
                selected_outpoints: outpoints,
                selected_coins: prefix,
                unfundable_reason: None,
            });
        }
        // Check whether this prefix covered recipients+fee_no_change but landed in dust change.
        let fee_nc = estimate_fanout_fee(prefix.len(), recipients, false, return_address)?;
        let sum_in: i64 = prefix
            .iter()
            .try_fold(0i64, |acc, c| acc.checked_add(c.value_zats))
            .ok_or_else(|| eyre!("selected coin sum overflow"))?;
        let exact_nc = recipients_total
            .checked_add(fee_nc)
            .ok_or_else(|| eyre!("recipients + fee overflow"))?;
        if sum_in > exact_nc {
            saw_dust_gap = true;
            dust_gap_fee = estimate_fanout_fee(prefix.len(), recipients, true, return_address)?;
        }
    }

    // Not fundable with current UTXO set. Distinguish dust-trapped vs insufficient balance.
    if saw_dust_gap {
        let required = recipients_total
            .checked_add(dust_gap_fee)
            .ok_or_else(|| eyre!("required overflow"))?;
        let shortfall = required.saturating_sub(available_zats);
        return Ok(FundingQuote {
            recipients_total_zats: recipients_total,
            fanout_fee_zats: dust_gap_fee,
            required_zats: required,
            available_zats,
            shortfall_zats: shortfall,
            is_estimate: false,
            assumed_inputs: None,
            assumed_input_kind: None,
            change_zats: 0,
            selected_coins: Vec::new(),
            selected_outpoints: Vec::new(),
            unfundable_reason: Some(
                "available UTXO combination produces dust change and no exact or standard-change selection exists".to_string(),
            ),
        });
    }

    // Estimate quote assuming 1 incoming P2PKH funding input (or existing + 1 incoming P2PKH input).
    // Use exact-match layout (`include_change = false`) so funding the exact reported `required_zats`
    // or `shortfall_zats` is immediately fundable without falling into the dust-change gap!
    let assumed_inputs = if sorted.is_empty() {
        1
    } else {
        sorted.len() + 1
    };
    let est_fee = estimate_fanout_fee(assumed_inputs, recipients, false, return_address)?;
    let required = recipients_total
        .checked_add(est_fee)
        .ok_or_else(|| eyre!("estimated required overflow"))?;
    let shortfall = required
        .checked_sub(available_zats)
        .unwrap_or(0)
        .max(0);

    Ok(FundingQuote {
        recipients_total_zats: recipients_total,
        fanout_fee_zats: est_fee,
        required_zats: required,
        available_zats,
        shortfall_zats: shortfall,
        is_estimate: true,
        assumed_inputs: Some(assumed_inputs),
        assumed_input_kind: Some(super::keys::TREASURY_KEY_KIND.to_string()),
        change_zats: 0,
        selected_coins: Vec::new(),
        selected_outpoints: Vec::new(),
        unfundable_reason: None,
    })
}

/// Builds, signs, and locally verifies a v7 fanout transaction spending `selected_coins`
/// with their matching `treasury_keys`, paying `recipients` and returning optional change
/// to `return_address`.
pub fn build_signed_fanout_tx(
    treasury_keys: &[TreasuryKey],
    selected_coins: &[VerifiedLegacyCoin],
    recipients: &[FanoutRecipient],
    return_address: &Address,
    network: NetworkMode,
) -> Result<BuiltTxResult> {
    ensure!(
        !selected_coins.is_empty(),
        "fanout transaction requires at least one legacy input"
    );
    ensure!(
        !recipients.is_empty(),
        "fanout transaction requires at least one recipient"
    );

    // Map each P2PKH scriptPubKey to its matching treasury key.
    let mut keys_by_script: HashMap<Vec<u8>, &TreasuryKey> = HashMap::new();
    for key in treasury_keys {
        keys_by_script.insert(key.p2pkh_script().as_raw_bytes().to_vec(), key);
    }

    let mut input_keys: Vec<&TreasuryKey> = Vec::with_capacity(selected_coins.len());
    let mut spent_legacy: Vec<Output> = Vec::with_capacity(selected_coins.len());
    let mut total_in: i64 = 0;
    for coin in selected_coins {
        let owner_key = keys_by_script.get(&coin.script_pubkey).ok_or_else(|| {
            eyre!(
                "missing treasury key for selected prevout {} (owner address {})",
                format_outpoint(&coin.outpoint),
                coin.owner_address
            )
        })?;
        ensure!(
            owner_key.address_string() == coin.owner_address,
            "prevout {} owner address {} does not match key address {}",
            format_outpoint(&coin.outpoint),
            coin.owner_address,
            owner_key.address_string()
        );
        input_keys.push(owner_key);
        spent_legacy.push(Output::new(
            amount(coin.value_zats)?,
            Script::new(&coin.script_pubkey),
        ));
        total_in = total_in
            .checked_add(coin.value_zats)
            .ok_or_else(|| eyre!("fanout input sum overflow"))?;
    }

    let recipients_total = sum_recipients(recipients)?;
    let (base_legacy_outputs, pq_outputs) = build_recipient_outputs(recipients)?;

    // Determine whether we have exact payment (no change) or standard change.
    let fee_no_change = estimate_fanout_fee(selected_coins.len(), recipients, false, return_address)?;
    let include_change = total_in != recipients_total.checked_add(fee_no_change).ok_or_else(|| eyre!("overflow"))?;
    let mut fee = if include_change {
        estimate_fanout_fee(selected_coins.len(), recipients, true, return_address)?
    } else {
        fee_no_change
    };

    // Fixed-point sign loop (at most 3 passes in case DER signature length shifts by 1-2 bytes).
    let mut final_tx: Option<(Transaction, i64)> = None;
    for _pass in 0..3 {
        let change = total_in
            .checked_sub(recipients_total)
            .and_then(|v| v.checked_sub(fee))
            .ok_or_else(|| {
                eyre!(
                    "selected inputs ({total_in} zats) cannot cover recipients ({recipients_total}) + fee ({fee})"
                )
            })?;
        ensure!(
            change >= 0,
            "selected inputs ({total_in} zats) are below recipients ({recipients_total}) + fee ({fee})"
        );

        let mut outputs = base_legacy_outputs.clone();
        if change > 0 {
            let change_out = Output::new(amount(change)?, return_address.script());
            ensure!(
                !change_out.is_dust(),
                "fanout change ({change} zats) is below dust threshold"
            );
            outputs.push(change_out);
        }

        let unsigned_inputs: Vec<Input> = selected_coins
            .iter()
            .map(|coin| Input::PrevOut {
                outpoint: coin.outpoint,
                unlock_script: Script::new(&[]),
                sequence: u32::MAX,
            })
            .collect();

        let mut tx = build_v7_tx(
            unsigned_inputs,
            outputs,
            Vec::new(),
            pq_outputs.clone(),
            fee,
            LockTime::unlocked(),
            Height(0),
        )?;

        let sighasher = SigHasher::new(&tx, NetworkUpgrade::Nu8, Arc::new(spent_legacy.clone()), &[])
            .map_err(|e| eyre!("initializing v7 sighasher: {e}"))?;

        let mut signed_unlocks = Vec::with_capacity(selected_coins.len());
        for (idx, owner_key) in input_keys.iter().enumerate() {
            let digest = sighasher
                .v7_transparent_sighash(HashType::ALL, idx)
                .ok_or_else(|| eyre!("failed to compute v7 transparent sighash for input {idx}"))?;
            let sig = owner_key.sign_v7_p2pkh_digest(digest.0);
            let mut unlock = push_data(&sig);
            unlock.extend(push_data(&owner_key.compressed_pubkey()));
            signed_unlocks.push(Script::new(&unlock));
        }

        if let Transaction::V7 { inputs, .. } = &mut tx {
            for (inp, unlock) in inputs.iter_mut().zip(signed_unlocks) {
                if let Input::PrevOut { unlock_script, .. } = inp {
                    *unlock_script = unlock;
                }
            }
        }

        let actual_conv_fee = conventional_fee(&tx);
        if actual_conv_fee == fee {
            final_tx = Some((tx, fee));
            break;
        }
        // If exact-match inputs had shorter ECDSA DER sigs dropping `actual_conv_fee` below `fee`,
        // check whether switching to `actual_conv_fee` would produce dust change; if so, keep the
        // exact no-change layout paying `fee` (>= conventional fee) to prevent oscillation.
        if !include_change && actual_conv_fee < fee {
            let rem = total_in
                .checked_sub(recipients_total)
                .and_then(|v| v.checked_sub(actual_conv_fee))
                .unwrap_or(0);
            let would_be_dust = rem > 0
                && amount(rem)
                    .map(|a| Output::new(a, return_address.script()).is_dust())
                    .unwrap_or(true);
            if would_be_dust {
                final_tx = Some((tx, fee));
                break;
            }
        }
        fee = actual_conv_fee;
    }

    let (tx, actual_fee) = final_tx.ok_or_else(|| {
        eyre!("fanout transaction fee did not converge to exact conventional fee")
    })?;

    let legacy_ordinals: Vec<usize> = recipients
        .iter()
        .filter_map(|r| match r {
            FanoutRecipient::Legacy { ordinal, .. } => Some(*ordinal),
            FanoutRecipient::Pq { .. } => None,
        })
        .collect();
    let pq_ordinals: Vec<usize> = recipients
        .iter()
        .filter_map(|r| match r {
            FanoutRecipient::Pq { ordinal, .. } => Some(*ordinal),
            FanoutRecipient::Legacy { .. } => None,
        })
        .collect();

    let mut result = describe_built_tx(&tx, actual_fee, Some(&pq_ordinals))?;
    for (idx, ord) in legacy_ordinals.iter().enumerate() {
        if let Some(out) = result.outputs.get_mut(idx) {
            if out.kind == super::OutputKind::Legacy {
                out.recipient_ordinal = Some(*ord);
            }
        }
    }

    // Recompute script ownership, totals, and verify every signature locally.
    let (decoded, verified_fee) =
        verify_tx_locally(&result.raw_hex, &result.txid, &spent_legacy, &[], network)
            .wrap_err("local verification of signed fanout transaction failed")?;
    ensure!(
        verified_fee == result.fee_zats,
        "verified fee {verified_fee} != reported fee {}",
        result.fee_zats
    );
    check_relay_standardness(&decoded, verified_fee)
        .wrap_err("signed fanout transaction failed relay standardness checks")?;

    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use zakura_chain::transparent::PqParameters;

    fn dummy_coin(val: i64, key: &TreasuryKey, txid_byte: u8, idx: u32) -> VerifiedLegacyCoin {
        VerifiedLegacyCoin {
            outpoint: OutPoint {
                hash: zakura_chain::transaction::Hash([txid_byte; 32]),
                index: idx,
            },
            value_zats: val,
            script_pubkey: key.p2pkh_script().as_raw_bytes().to_vec(),
            owner_address: key.address_string(),
            height: 100,
            block_hash: "aa".repeat(32),
        }
    }

    fn dummy_pq_recipients(n: usize, val: i64) -> Vec<FanoutRecipient> {
        (0..n)
            .map(|i| FanoutRecipient::Pq {
                ordinal: i,
                value_zats: val,
                lock: PqLock {
                    parameters: PqParameters::Bonsai,
                    commitment: [u8::try_from(i + 1).expect("small"); 32],
                },
            })
            .collect()
    }

    #[test]
    fn coin_selection_prefers_single_and_combines_multi_owner() {
        let alice = TreasuryKey::generate(NetworkMode::Testnet).expect("alice");
        let bob = TreasuryKey::generate(NetworkMode::Testnet).expect("bob");
        let recipients = dummy_pq_recipients(5, 1_000_000);

        // Two keys each holding less than 5,000,000 + fee, but enough in aggregate.
        let c_alice = dummy_coin(3_000_000, &alice, 0x01, 0);
        let c_bob = dummy_coin(3_000_000, &bob, 0x02, 0);
        let quote =
            quote_and_select_funding(&[c_bob.clone(), c_alice.clone()], &recipients, &alice.address())
                .expect("quote");
        assert!(!quote.is_estimate);
        assert_eq!(quote.shortfall_zats, 0);
        assert_eq!(quote.selected_coins.len(), 2);

        // Sign multi-owner fanout and verify both legacy signatures locally!
        let built = build_signed_fanout_tx(
            &[alice.clone(), bob.clone()],
            &quote.selected_coins,
            &recipients,
            &alice.address(),
            NetworkMode::Testnet,
        )
        .expect("build multi-owner fanout");
        assert_eq!(built.outputs.len(), 6); // 1 legacy change + 5 PQ outputs
        assert_eq!(built.outputs[0].kind, super::super::OutputKind::Legacy);
        assert_eq!(built.outputs[0].index, 0);
        for i in 0..5 {
            assert_eq!(built.outputs[1 + i].kind, super::super::OutputKind::Pq);
            assert_eq!(built.outputs[1 + i].index, u32::try_from(1 + i).expect("u32"));
            assert_eq!(built.outputs[1 + i].recipient_ordinal, Some(i));
        }
    }

    #[test]
    fn quote_reports_estimate_and_shortfall_when_unfunded() {
        let alice = TreasuryKey::generate(NetworkMode::Testnet).expect("alice");
        let recipients = dummy_pq_recipients(5, 1_000_000);
        let quote = quote_and_select_funding(&[], &recipients, &alice.address()).expect("quote");
        assert!(quote.is_estimate);
        assert_eq!(quote.available_zats, 0);
        assert_eq!(quote.shortfall_zats, quote.required_zats);
        assert_eq!(quote.assumed_inputs, Some(1));
        assert_eq!(
            quote.assumed_input_kind.as_deref(),
            Some(super::super::keys::TREASURY_KEY_KIND)
        );
    }

    #[test]
    fn quote_detects_dust_change_and_exact_selection() {
        let alice = TreasuryKey::generate(NetworkMode::Testnet).expect("alice");
        let recipients = dummy_pq_recipients(1, 1_000_000);
        let fee_exact = estimate_fanout_fee(1, &recipients, false, &alice.address()).expect("fee");
        let fee_change = estimate_fanout_fee(1, &recipients, true, &alice.address()).expect("fee");

        // Exact amount: fundable with 0 change.
        let exact_coin = dummy_coin(1_000_000 + fee_exact, &alice, 0x10, 0);
        let q_exact =
            quote_and_select_funding(&[exact_coin], &recipients, &alice.address()).expect("exact");
        assert_eq!(q_exact.change_zats, 0);
        assert_eq!(q_exact.shortfall_zats, 0);
        assert!(q_exact.unfundable_reason.is_none());

        // Dust change (10 zats left after fee_with_change): unfundable layout reported!
        let dust_coin = dummy_coin(1_000_000 + fee_change + 10, &alice, 0x11, 0);
        let q_dust =
            quote_and_select_funding(&[dust_coin], &recipients, &alice.address()).expect("dust");
        assert!(q_dust.selected_coins.is_empty());
        assert!(q_dust.unfundable_reason.is_some());
    }
}
