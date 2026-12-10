//! Transactions built in Zakura's own types and signed with Zakura's digests, as
//! pqnet-smoke builds them (`cases.rs` `Builder::finish_over`, `main.rs` `v7`).
//!
//! A [`Spend`] lists the coins to spend with how to sign each, the outputs, and the fee
//! rule. [`Spend::build`] prices the transaction in two passes, as pqnet-smoke does: the
//! first pass signs to learn the final size, and the second pays that size's fee.

use std::sync::Arc;

use zakura_chain::{
    amount::{Amount, NegativeAllowed, NonNegative},
    block::Height,
    parameters::NetworkUpgrade,
    transaction::{
        v7::{V7Fields, ValueDeltas},
        zip317, HashType, LockTime, Transaction,
    },
    transparent::{CreatedOutput, Input, OutPoint, Output, PqInput, PqOutput, Script},
};

use super::script::{pq_unlock, push, LegacyKey, PqKey, OP_0, OP_TRUE_UNLOCK};
use super::{Error, Result};
use crate::zakura::Coin;

/// How a legacy input proves it may spend its coin.
pub enum LegacySigner<'k> {
    /// The coin pays the `OP_TRUE` P2SH script: push the redeem script.
    OpTrue,
    /// The coin pays P2PKH to the key.
    P2pkh(&'k LegacyKey),
    /// The coin pays bare P2PK to the key.
    P2pk(&'k LegacyKey),
    /// The coin pays a bare `CHECKMULTISIG`; the keys sign in order.
    BareMultisig(Vec<&'k LegacyKey>),
    /// The coin pays P2SH of `redeem`, a `CHECKMULTISIG` the keys satisfy in order.
    P2shMultisig {
        /// The redeem script.
        redeem: Vec<u8>,
        /// The signing keys, in the redeem script's order.
        keys: Vec<&'k LegacyKey>,
    },
    /// The input script is these bytes, unsigned (for coins any script can spend).
    Raw(Vec<u8>),
}

/// How a PQ input proves it may spend its coin.
pub enum PqSigner<'k> {
    /// The coin commits to `<pk> OP_CHECKPQSIG` of the key.
    Single(&'k PqKey),
    /// The coin commits to `body`; each key signs in slot order, slot 1 first.
    Body {
        /// The committed script.
        body: Vec<u8>,
        /// One key per signature slot, slot 1 first.
        keys: Vec<&'k PqKey>,
    },
}

/// The fee a [`Spend`] pays.
#[derive(Clone, Copy, Debug)]
pub enum Fee {
    /// `per_action` zatoshis per ZIP 317 conventional action. Zakura's marginal fee is 400.
    PerAction(i64),
    /// Exactly this many zatoshis.
    Exact(i64),
}

/// The transaction version to build.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Version {
    /// v5, signed with the NU8 branch ID.
    V5,
    /// v6, signed with the NU8 branch ID.
    V6,
    /// v7.
    V7,
}

/// A transaction to build.
pub struct Spend<'k> {
    /// The version.
    pub version: Version,
    /// The legacy coins, with their signers.
    pub inputs: Vec<(Coin, LegacySigner<'k>)>,
    /// The PQ coins, with their signers (v7 only).
    pub pq_inputs: Vec<(Coin, PqSigner<'k>)>,
    /// The legacy outputs, without change.
    pub outputs: Vec<Output>,
    /// The PQ outputs (v7 only).
    pub pq_outputs: Vec<PqOutput>,
    /// The value the transaction removes under ZIP 233 (v7 only).
    pub nsm_removal: i64,
    /// The script that takes the value left after outputs, fee and removal, or `None` for
    /// no change output.
    pub change: Option<Script>,
    /// The fee.
    pub fee: Fee,
    /// The legacy hash type byte every legacy signature carries.
    pub hash_type: u8,
    /// Value pool deltas to state instead of the balanced ones (v7 only).
    pub deltas: Option<ValueDeltas>,
    /// The lock time.
    pub lock_time: LockTime,
    /// The sequence number of every legacy and PQ input.
    pub sequence: u32,
    /// The expiry height; 0 means none.
    pub expiry_height: u32,
}

impl<'k> Spend<'k> {
    /// A v7 spend paying Zakura's conventional fee, with change to `change`.
    pub fn v7(change: Script) -> Self {
        Self {
            version: Version::V7,
            inputs: Vec::new(),
            pq_inputs: Vec::new(),
            outputs: Vec::new(),
            pq_outputs: Vec::new(),
            nsm_removal: 0,
            change: Some(change),
            fee: Fee::PerAction(zip317::MARGINAL_FEE as i64),
            hash_type: HashType::ALL.bits() as u8,
            deltas: None,
            lock_time: LockTime::unlocked(),
            sequence: u32::MAX,
            expiry_height: 0,
        }
    }

    /// The same spend as a v5 or v6 transaction.
    pub fn with_version(mut self, version: Version) -> Self {
        self.version = version;
        self
    }

    /// Signs and prices the transaction.
    pub fn build(&self) -> Result<Transaction> {
        let mut fee = match self.fee {
            Fee::Exact(fee) => fee,
            Fee::PerAction(_) => 0,
        };
        for pass in 0..2 {
            let tx = self.signed(fee)?;
            match self.fee {
                Fee::Exact(_) => return Ok(tx),
                Fee::PerAction(per_action) => {
                    let actions =
                        i64::from(zip317::conventional_fee(&tx)) / zip317::MARGINAL_FEE as i64;
                    let wanted = actions * per_action;
                    if pass == 1 || wanted == fee {
                        if wanted != fee {
                            return Err(Error::new(format!(
                                "the fee moved from {fee} to {wanted} between passes"
                            )));
                        }
                        return Ok(tx);
                    }
                    fee = wanted;
                }
            }
        }
        unreachable!("the second pass returns")
    }

    fn spent_legacy(&self) -> Vec<Output> {
        self.inputs
            .iter()
            .map(|(coin, _)| match &coin.output {
                CreatedOutput::Legacy(output) => output.clone(),
                CreatedOutput::Pq(output) => Output::new(
                    output.value,
                    Script::new(&zakura_chain::transparent::PQ_COIN_LEGACY_SCRIPT),
                ),
            })
            .collect()
    }

    fn spent_pq(&self) -> Result<Vec<PqOutput>> {
        self.pq_inputs
            .iter()
            .map(|(coin, _)| match &coin.output {
                CreatedOutput::Pq(output) => Ok(*output),
                CreatedOutput::Legacy(output) => Ok(PqOutput {
                    value: output.value,
                    // A PQ input that names a legacy coin signs over a placeholder lock; the
                    // kind check rejects it before any script runs.
                    lock: super::script::pq_lock(&[0x51, 0x51]),
                }),
            })
            .collect()
    }

    /// The unsigned transaction paying `fee`.
    fn unsigned(&self, fee: i64) -> Result<Transaction> {
        let total_in: i64 = self
            .inputs
            .iter()
            .map(|(coin, _)| i64::from(coin.value()))
            .chain(
                self.pq_inputs
                    .iter()
                    .map(|(coin, _)| i64::from(coin.value())),
            )
            .sum();
        let total_out: i64 = self
            .outputs
            .iter()
            .map(|output| i64::from(output.value))
            .chain(self.pq_outputs.iter().map(|output| i64::from(output.value)))
            .sum();
        let mut outputs = self.outputs.clone();
        if let Some(change) = &self.change {
            let left = total_in - total_out - fee - self.nsm_removal;
            if left < 0 {
                return Err(Error::new(format!(
                    "the coins' {total_in} zats do not cover {total_out} out, {fee} fee and {} removed",
                    self.nsm_removal
                )));
            }
            outputs.push(Output::new(amount(left)?, change.clone()));
        }
        let paid_out: i64 = outputs
            .iter()
            .map(|output| i64::from(output.value))
            .chain(self.pq_outputs.iter().map(|output| i64::from(output.value)))
            .sum();
        let inputs = self
            .inputs
            .iter()
            .map(|(coin, _)| Input::PrevOut {
                outpoint: coin.outpoint,
                unlock_script: Script::new(&[]),
                sequence: self.sequence,
            })
            .collect();
        Ok(match self.version {
            Version::V7 => Transaction::V7 {
                network_upgrade: NetworkUpgrade::Nu8,
                lock_time: self.lock_time,
                expiry_height: Height(self.expiry_height),
                inputs,
                outputs,
                sapling_shielded_data: None,
                orchard_shielded_data: None,
                ironwood_shielded_data: None,
                v7_fields: Box::new(V7Fields {
                    value_deltas: match self.deltas {
                        Some(deltas) => deltas,
                        None => ValueDeltas {
                            transparent: signed(total_in - paid_out)?,
                            fee: signed(-(total_in - paid_out - self.nsm_removal))?,
                            nsm: signed(-self.nsm_removal)?,
                            ..ValueDeltas::default()
                        },
                    },
                    coinbase: None,
                    pq_inputs: self
                        .pq_inputs
                        .iter()
                        .map(|(coin, _)| PqInput {
                            outpoint: coin.outpoint,
                            sequence: self.sequence,
                            unlock_script: Script::new(&[]),
                        })
                        .collect(),
                    pq_outputs: self.pq_outputs.clone(),
                }),
            },
            Version::V5 | Version::V6
                if !self.pq_inputs.is_empty() || !self.pq_outputs.is_empty() =>
            {
                return Err(Error::new("only v7 carries PQ inputs and outputs"))
            }
            Version::V5 => Transaction::V5 {
                network_upgrade: NetworkUpgrade::Nu8,
                lock_time: self.lock_time,
                expiry_height: Height(self.expiry_height),
                inputs,
                outputs,
                sapling_shielded_data: None,
                orchard_shielded_data: None,
            },
            Version::V6 => Transaction::V6 {
                network_upgrade: NetworkUpgrade::Nu8,
                lock_time: self.lock_time,
                expiry_height: Height(self.expiry_height),
                inputs,
                outputs,
                sapling_shielded_data: None,
                orchard_shielded_data: None,
                ironwood_shielded_data: None,
            },
        })
    }

    /// The transaction paying `fee`, with every input signed.
    fn signed(&self, fee: i64) -> Result<Transaction> {
        let mut tx = self.unsigned(fee)?;
        let spent = self.spent_legacy();
        let spent_pq = self.spent_pq()?;
        let sighasher = tx
            .sighasher(NetworkUpgrade::Nu8, Arc::new(spent.clone()), &spent_pq)
            .map_err(|e| Error::new(format!("building the sighasher: {e}")))?;
        let mut unlocks = Vec::new();
        for (index, (coin, signer)) in self.inputs.iter().enumerate() {
            let script_code = match &coin.output {
                CreatedOutput::Legacy(output) => output.lock_script.as_raw_bytes().to_vec(),
                CreatedOutput::Pq(_) => Vec::new(),
            };
            let digest = |code: &[u8]| -> [u8; 32] {
                let hash_type = HashType::from_bits(u32::from(self.hash_type));
                match (self.version, hash_type) {
                    (Version::V7, Some(HashType::ALL)) => sighasher
                        .v7_transparent_sighash(HashType::ALL, index)
                        .map_or([0; 32], |digest| digest.0),
                    (Version::V7, _) => [0; 32],
                    (_, Some(ht)) if is_canonical(ht) && single_has_output(ht, index, &tx) => {
                        sighasher.sighash(ht, Some((index, code.to_vec()))).0
                    }
                    // An undefined hash type has no digest: sign zeros, which the check
                    // rejects.
                    _ => [0; 32],
                }
            };
            let sign = |key: &LegacyKey, code: &[u8]| key.sign(&digest(code), self.hash_type);
            let unlock = match signer {
                LegacySigner::OpTrue => OP_TRUE_UNLOCK.to_vec(),
                LegacySigner::Raw(bytes) => bytes.clone(),
                LegacySigner::P2pk(key) => push(&sign(key, &script_code)),
                LegacySigner::P2pkh(key) => {
                    let mut unlock = push(&sign(key, &script_code));
                    unlock.extend(push(&key.public_key()));
                    unlock
                }
                LegacySigner::BareMultisig(keys) => {
                    let mut unlock = vec![OP_0];
                    for key in keys {
                        unlock.extend(push(&sign(key, &script_code)));
                    }
                    unlock
                }
                LegacySigner::P2shMultisig { redeem, keys } => {
                    let mut unlock = vec![OP_0];
                    for key in keys {
                        unlock.extend(push(&sign(key, redeem)));
                    }
                    unlock.extend(push(redeem));
                    unlock
                }
            };
            unlocks.push(unlock);
        }
        let mut pq_unlocks = Vec::new();
        for (index, (_, signer)) in self.pq_inputs.iter().enumerate() {
            let digest = tx
                .v7_pq_input_sighash(&spent, &spent_pq, HashType::ALL, index)
                .ok_or_else(|| Error::new(format!("PQ input {index} has no signature digest")))?
                .0;
            pq_unlocks.push(match signer {
                PqSigner::Single(key) => pq_unlock(&[key.sign(&digest)?], &key.single_body()?),
                PqSigner::Body { body, keys } => {
                    let args = keys
                        .iter()
                        .map(|key| key.sign(&digest))
                        .collect::<Result<Vec<_>>>()?;
                    pq_unlock(&args, body)
                }
            });
        }
        set_unlocks(&mut tx, unlocks, pq_unlocks);
        Ok(tx)
    }
}

fn is_canonical(hash_type: HashType) -> bool {
    [
        HashType::ALL,
        HashType::NONE,
        HashType::SINGLE,
        HashType::ALL_ANYONECANPAY,
        HashType::NONE_ANYONECANPAY,
        HashType::SINGLE_ANYONECANPAY,
    ]
    .contains(&hash_type)
}

fn single_has_output(hash_type: HashType, index: usize, tx: &Transaction) -> bool {
    hash_type.bits() & 0x1f != HashType::SINGLE.bits() || index < tx.outputs().len()
}

/// Replaces the input scripts of `tx`.
pub fn set_unlocks(tx: &mut Transaction, unlocks: Vec<Vec<u8>>, pq_unlocks: Vec<Vec<u8>>) {
    match tx {
        Transaction::V5 { inputs, .. } | Transaction::V6 { inputs, .. } => {
            set_legacy(inputs, unlocks)
        }
        Transaction::V7 {
            inputs, v7_fields, ..
        } => {
            set_legacy(inputs, unlocks);
            for (input, unlock) in v7_fields.pq_inputs.iter_mut().zip(pq_unlocks) {
                input.unlock_script = Script::new(&unlock);
            }
        }
        _ => unreachable!("the builders make v5, v6 and v7 transactions"),
    }
}

fn set_legacy(inputs: &mut [Input], unlocks: Vec<Vec<u8>>) {
    for (input, unlock) in inputs.iter_mut().zip(unlocks) {
        if let Input::PrevOut { unlock_script, .. } = input {
            *unlock_script = Script::new(&unlock);
        }
    }
}

/// `zats` as a non-negative amount.
pub fn amount(zats: i64) -> Result<Amount<NonNegative>> {
    Amount::try_from(zats).map_err(|e| Error::new(format!("{zats} is not a valid amount: {e}")))
}

/// `zats` as a signed amount.
pub fn signed(zats: i64) -> Result<Amount<NegativeAllowed>> {
    Amount::try_from(zats).map_err(|e| Error::new(format!("{zats} is not a valid delta: {e}")))
}

/// A legacy output of `value` to `script`.
pub fn output(value: i64, script: &[u8]) -> Result<Output> {
    Ok(Output::new(amount(value)?, Script::new(script)))
}

/// The outpoint of output `index` of `tx`, counting legacy outputs first, then PQ outputs.
pub fn outpoint(tx: &Transaction, index: u32) -> OutPoint {
    OutPoint {
        hash: tx.hash(),
        index,
    }
}
