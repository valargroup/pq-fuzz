//! Common (`zcash_primitives` at the rev Zakura pins) as a party: its decoder and encoder,
//! its digests, its ZIP 248 transaction-local rules, and its PQ input verification
//! (`prepare_pq_inputs`). Common runs no other input or block check, so its passes in
//! [`Party::check_tx`] and [`Party::verify`] are [`Answer::Passed`]: only its rejections
//! count.

use std::io::Cursor;

use zakura_chain::transparent::CreatedOutput;
use zcash_primitives::transaction::{
    v7::{pq_parameters, PqTxOut},
    Transaction, TxVersion,
};
use zcash_protocol::{consensus::BranchId, value::Zatoshis};
use zcash_script::script::Code;
use zcash_transparent::{address::Script, bundle::TxOut};

use super::{is_v7, Answer, Context, Env, Parsed, Party, NO_AUTH_DIGEST};
use crate::zakura::Coin;

/// The Common party.
pub struct Common;

/// The Common party's one instance.
pub const COMMON: Common = Common;

/// Decodes `bytes` with Common, refusing trailing bytes. A v5 or later transaction names its
/// own branch; a v4 one is read as at NU8, which changes nothing in its encoding.
pub fn decode(bytes: &[u8]) -> Result<Transaction, String> {
    let mut cursor = Cursor::new(bytes);
    let tx = Transaction::read(&mut cursor, BranchId::Nu8).map_err(|e| e.to_string())?;
    if cursor.position() as usize != bytes.len() {
        return Err(format!(
            "{} trailing bytes",
            bytes.len() - cursor.position() as usize
        ));
    }
    Ok(tx)
}

/// The version number of a Common transaction.
pub fn version(tx: &Transaction) -> u32 {
    match tx.version() {
        TxVersion::Sprout(version) => version,
        TxVersion::V3 => 3,
        TxVersion::V4 => 4,
        TxVersion::V5 => 5,
        TxVersion::V6 => 6,
        TxVersion::V7 => 7,
    }
}

/// The parsed identity of a Common transaction.
pub fn parsed(tx: &Transaction) -> Result<Parsed, String> {
    let mut bytes = Vec::new();
    tx.write(&mut bytes).map_err(|e| format!("write: {e}"))?;
    let version = version(tx);
    // ZIP 244 defines an auth digest for v5 and later; Common's `auth_commitment` hashes
    // a header without the overwintered bit by its version number alone.
    let overwintered = !matches!(tx.version(), TxVersion::Sprout(_));
    let auth_digest = if overwintered && version >= 5 {
        let mut digest = [0; 32];
        digest.copy_from_slice(tx.auth_commitment().as_bytes());
        digest
    } else {
        NO_AUTH_DIGEST
    };
    Ok(Parsed {
        version,
        txid: *tx.txid().as_ref(),
        auth_digest,
        bytes,
    })
}

impl Party for Common {
    fn name(&self) -> &'static str {
        "common"
    }

    fn parse(&self, tx: &[u8]) -> Answer<Parsed> {
        match decode(tx).and_then(|tx| parsed(&tx)) {
            Ok(parsed) => Answer::Accept(parsed),
            Err(error) => Answer::Reject(error),
        }
    }

    fn check_tx(&self, _env: &Env, tx: &[u8], _context: Context) -> Answer<()> {
        if !is_v7(tx) {
            return Answer::Skip("Common checks the rules of v7 transactions only".into());
        }
        match decode(tx) {
            Err(error) => Answer::Reject(format!("parse: {error}")),
            Ok(tx) => match tx.check_v7_transaction_rules() {
                Ok(()) => Answer::Passed("ZIP 248 transaction-local rules"),
                Err(error) => Answer::Reject(error.to_string()),
            },
        }
    }

    /// Common's checks of a v7 transaction's PQ inputs: the ZIP 248 local rules, the
    /// transparent delta against the coins, and each PQ input script against the digest
    /// Common computes from its own decoding.
    fn verify(&self, _env: &Env, tx: &[u8], coins: &[Coin], _context: Context) -> Answer<i64> {
        if !is_v7(tx) {
            return Answer::Skip("Common verifies the PQ inputs of v7 transactions only".into());
        }
        let tx = match decode(tx) {
            Ok(tx) => tx,
            Err(error) => return Answer::Reject(format!("parse: {error}")),
        };
        if let Err(error) = tx.check_v7_transaction_rules() {
            return Answer::Reject(error.to_string());
        }
        let pq_inputs = tx.pq_parts().map_or(0, |parts| parts.inputs().len());
        if pq_inputs == 0 {
            return Answer::Skip("no PQ inputs: Common verifies PQ inputs only".into());
        }
        let legacy_inputs = tx.transparent_bundle().map_or(0, |b| b.vin.len());
        if coins.len() != legacy_inputs + pq_inputs {
            return Answer::Skip("the coins do not match the inputs".into());
        }
        let mut legacy = Vec::new();
        let mut pq = Vec::new();
        for (index, coin) in coins.iter().enumerate() {
            match (&coin.output, index < legacy_inputs) {
                (CreatedOutput::Legacy(output), true) => {
                    let Ok(value) = Zatoshis::from_u64(u64::from(output.value)) else {
                        return Answer::Skip("a coin value out of range".into());
                    };
                    legacy.push(TxOut::new(
                        value,
                        Script(Code(output.lock_script.as_raw_bytes().to_vec())),
                    ));
                }
                (CreatedOutput::Pq(output), false) => {
                    let lock = &output.lock;
                    let (Ok(value), Some(parameters)) = (
                        Zatoshis::from_u64(u64::from(output.value)),
                        pq_parameters(lock.parameters.format(), lock.parameters.scheme()),
                    ) else {
                        return Answer::Skip("Common cannot represent the PQ coin".into());
                    };
                    pq.push(PqTxOut::new(value, parameters, lock.commitment));
                }
                // Common leaves the coin kind check to the caller (`prepare_pq_inputs`).
                _ => return Answer::Skip("an input spends a coin of the other kind".into()),
            }
        }
        let prepared = match tx.prepare_pq_inputs(&legacy, &pq) {
            Ok(prepared) => prepared,
            Err(error) => return Answer::Reject(format!("prepare_pq_inputs: {error}")),
        };
        for index in 0..pq_inputs {
            if let Err(error) = prepared.verify(index) {
                return Answer::Reject(format!("PQ input {index}: {error}"));
            }
        }
        Answer::Passed("ZIP 248 local rules and PQ input scripts")
    }
}
