//! `nu8x_tx_parse`: raw bytes through the three decoders (reuses pq-fuzz #13
//! `v7_tx_roundtrip`, #18 `pq_tx_diff` and #39's raw lane).
//!
//! Oracle V: the decoders accept and reject alike. Oracle I: where all accept, the txid,
//! auth digest (so the wtxid), version and re-encoding agree, and so does the size.
//! case-183: Zakura's decoder and Common's differ only in the three ways
//! `zakura-chain/src/transaction/v7/tests/agreement.rs:1-15` names; zcashd-compat decodes
//! v7 with Common, so it sides with Common there.

use zakura_chain::{
    amount::Amount,
    block::Height,
    parameters::NetworkUpgrade,
    serialization::ZcashSerialize,
    transaction::{
        v7::{V7Fields, ValueDeltas},
        Hash, LockTime, Transaction,
    },
    transparent::{Input, OutPoint, Output, PqInput, PqLock, PqOutput, PqParameters, Script},
};

use super::Reader;
use crate::party::{
    common::COMMON, is_v7, zakura::ZAKURA, zcashd, zcashd::ZCASHD, Answer, Context, Env, Outcome,
    Parsed, Party,
};

/// The target.
pub fn tx_parse(data: &[u8]) -> Outcome {
    let mut outcome = Outcome::default();
    compare(&mut outcome, "raw", data);
    if let Some(tx) = structured_v7(data) {
        let bytes = tx
            .zcash_serialize_to_vec()
            .expect("writing to a vector succeeds");
        compare(&mut outcome, "structured", &bytes);
    }
    outcome
}

/// Which known decoder difference explains Zakura's and Common's verdicts.
fn known_difference(
    bytes: &[u8],
    zakura: &Answer<Parsed>,
    common: &Answer<Parsed>,
) -> Option<Known> {
    if let Answer::Reject(error) = zakura {
        if let Some(rule) = ZAKURA_ONLY.iter().find(|rule| (rule.applies)(bytes, error)) {
            return Some(Known::ZakuraOnly(rule));
        }
    }
    if !is_v7(bytes) {
        return None;
    }
    match (zakura, common) {
        (Answer::Accept(_), Answer::Reject(error)) => {
            let tx = crate::party::zakura::decode(bytes).ok()?;
            let has_actions =
                tx.orchard_actions().next().is_some() || tx.ironwood_actions().next().is_some();
            if has_actions && INVALID_RK.iter().any(|text| error.contains(text)) {
                return Some(Known::InvalidRk);
            }
            // The rule must then fail in Zakura's consensus checks, as one of the rules
            // that `agreement.rs` lists.
            match ZAKURA.check_tx(&Env::nu8(), bytes, Context::Block) {
                Answer::Reject(reason) if is_decode_rule(&reason) => {
                    Some(Known::ConsensusRule(reason))
                }
                _ => None,
            }
        }
        (Answer::Reject(error), Answer::Accept(_)) => {
            let tx = crate::party::common::decode(bytes).ok()?;
            let height = tx
                .coinbase_bundle()
                .map(|cb| u32::from(cb.block_height()))?;
            (height > Height::MAX.0 && error.contains("blockHeight"))
                .then_some(Known::CoinbaseHeight)
        }
        _ => None,
    }
}

/// Common's decode errors for an Orchard or Ironwood `rk` that is not a valid point
/// (`components/orchard.rs` `read_verification_key`, `Action::from_parts`).
const INVALID_RK: [&str; 2] = ["invalid verification key", "identity `rk`"];

/// Whether `reason`, a Zakura consensus rejection, is one of the rules that Common's
/// decoder checks and Zakura's leaves to consensus (`agreement.rs:8-12`): the ZIP 248
/// bundle-local rules, bundle availability, and the ZIP 203 expiry height range.
fn is_decode_rule(reason: &str) -> bool {
    const RULES: [&str; 4] = [
        "v7 ",
        "a v7 coinbase transaction MUST NOT",
        "coinbase transaction MUST NOT have",
        "must be less than the maximum",
    ];
    RULES.iter().any(|rule| reason.contains(rule))
        || (reason.contains("coinbase expiry") && reason.contains("must be the same as the block"))
}

/// A Zakura decoder rejection of an encoding that zcashd-compat and Common decode, which
/// no valid block carries. Common and zcashd-compat are still compared.
struct ZakuraOnly {
    /// What the difference is and why it stays.
    what: &'static str,
    /// Whether the difference explains Zakura's rejection `error` of `bytes`.
    applies: fn(&[u8], &str) -> bool,
}

/// The decoder differences found by the nu8x smoke runs.
const ZAKURA_ONLY: [ZakuraOnly; 3] = [
    ZakuraOnly {
        what: "Zakura's decoder refuses a proof whose size does not fit the bundle; \
               zcashd-compat and Common fail it at proof verification",
        applies: |_, error| error.contains("non-canonical shielded protocol proof size"),
    },
    ZakuraOnly {
        what: "Zakura's decoder reads a coinbase's BIP 34 height; zcashd-compat and Common \
               check the height in the block",
        applies: |_, error| error.contains("Negative coinbase height"),
    },
    ZakuraOnly {
        what: "Zakura's decoder refuses a header without the overwintered bit above version \
               2; zcashd-compat's ContextualCheckTransaction refuses every such header after \
               Overwinter",
        applies: |bytes, error| {
            let header = bytes
                .get(..4)
                .map_or(0, |b| u32::from_le_bytes(b.try_into().expect("four bytes")));
            header >> 31 == 0 && header > 2 && error.contains("bad tx header")
        },
    },
];

/// The known differences of `agreement.rs:1-15`, and the Zakura-only rejections.
enum Known {
    /// An Orchard or Ironwood `rk` that is not a valid point: Zakura keeps it as bytes,
    /// and signature verification fails it.
    InvalidRk,
    /// A rule Zakura's decoder leaves to consensus, which rejects it with this reason.
    ConsensusRule(String),
    /// A coinbase `blockHeight` above `Height::MAX`, which no block can carry.
    CoinbaseHeight,
    /// An encoding only Zakura's decoder refuses.
    ZakuraOnly(&'static ZakuraOnly),
}

/// Compares the three decoders on `bytes`.
pub fn compare_parse(label: &str, bytes: &[u8]) -> Outcome {
    let mut outcome = Outcome::default();
    compare(&mut outcome, label, bytes);
    outcome
}

fn compare(outcome: &mut Outcome, label: &str, bytes: &[u8]) {
    let zakura = ZAKURA.parse(bytes);
    let common = COMMON.parse(bytes);
    let zcashd = ZCASHD.parse(bytes);
    outcome.require(
        &format!("{label} zcashd-compat never aborts"),
        !zcashd::aborted(&zcashd),
        zcashd.describe(),
    );
    match known_difference(bytes, &zakura, &common) {
        Some(Known::ConsensusRule(reason)) => {
            let consensus: Answer<Parsed> = Answer::Reject(format!("consensus: {reason}"));
            outcome.verdicts(
                &format!("{label} verdict (known difference 2: a rule left to consensus)"),
                &[
                    ("zakura", consensus),
                    ("common", common.clone()),
                    ("zcashd", zcashd.clone()),
                ],
            );
        }
        Some(Known::InvalidRk) => outcome.verdicts(
            &format!("{label} verdict (known difference 1: rk)"),
            &[("common", common.clone()), ("zcashd", zcashd.clone())],
        ),
        Some(Known::CoinbaseHeight) => outcome.verdicts(
            &format!("{label} verdict (known difference 3: coinbase blockHeight)"),
            &[("common", common.clone()), ("zcashd", zcashd.clone())],
        ),
        Some(Known::ZakuraOnly(rule)) => outcome.verdicts(
            &format!("{label} verdict (Zakura-only rejection: {})", rule.what),
            &[("common", common.clone()), ("zcashd", zcashd.clone())],
        ),
        None => outcome.verdicts(
            &format!("{label} verdict"),
            &[
                ("zakura", zakura.clone()),
                ("common", common.clone()),
                ("zcashd", zcashd.clone()),
            ],
        ),
    }
    let all = [
        ("zakura", &zakura),
        ("common", &common),
        ("zcashd", &zcashd),
    ];
    let field = |f: &dyn Fn(&Parsed) -> Vec<u8>| -> Vec<(&str, Option<Vec<u8>>)> {
        all.iter()
            .map(|(party, answer)| (*party, answer.value().map(f)))
            .collect()
    };
    outcome.values(&format!("{label} txid"), &field(&|p| p.txid.to_vec()));
    outcome.values(
        &format!("{label} auth digest"),
        &field(&|p| p.auth_digest.to_vec()),
    );
    outcome.values(
        &format!("{label} version"),
        &field(&|p| p.version.to_le_bytes().to_vec()),
    );
    outcome.values(
        &format!("{label} re-encoding"),
        &field(&|p| p.bytes.clone()),
    );
    // case-183: each party's re-encoding decodes in the other codec to the same txid.
    if let (Answer::Accept(z), Answer::Accept(c)) = (&zakura, &common) {
        let across = [
            (
                "common reads zakura's bytes",
                COMMON.parse(&z.bytes).value().map(|p| p.txid),
            ),
            (
                "zakura reads common's bytes",
                ZAKURA.parse(&c.bytes).value().map(|p| p.txid),
            ),
        ];
        for (what, txid) in across {
            outcome.require(
                &format!("{label} cross-codec: {what}"),
                txid == Some(z.txid),
                format!("got {txid:?}, want {:?}", z.txid),
            );
        }
    }
}

/// Builds a v7 transaction from fuzz bytes, so that every input reaches the codecs and
/// digests (pq-fuzz #18 `pq_tx_diff` mode 2, ported to Zakura `b613f680f9`).
pub fn structured_v7(data: &[u8]) -> Option<Transaction> {
    if data.len() < 8 {
        return None;
    }
    let mut r = Reader::new(data);
    let flags = r.u8();
    let delta_byte = r.u8();
    let n_legacy_in = usize::from(flags & 3);
    let n_legacy_out = usize::from((flags >> 2) & 3);
    let n_pq_in = usize::from((flags >> 4) & 3);
    let n_pq_out = usize::from((flags >> 6) & 3);
    if n_legacy_in + n_legacy_out + n_pq_in + n_pq_out == 0 {
        return None;
    }
    let inputs = (0..n_legacy_in)
        .map(|i| {
            let mut hash = [0u8; 32];
            hash[0] = r.u8();
            hash[31] = i as u8;
            Input::PrevOut {
                outpoint: OutPoint {
                    hash: Hash(hash),
                    index: i as u32,
                },
                unlock_script: Script::new(&[0x51]),
                sequence: r.u32(),
            }
        })
        .collect();
    let outputs = (0..n_legacy_out)
        .map(|i| {
            Output::new(
                Amount::try_from(i64::from(r.u32()) % 10_000_000).expect("in range"),
                Script::new(&[0x51 + (i as u8 & 0x0f)]),
            )
        })
        .collect();
    let pq_inputs = (0..n_pq_in)
        .map(|i| {
            let mut hash = [0xaa; 32];
            hash[0] = r.u8();
            hash[31] = i as u8;
            let len = usize::from(r.u8() % 64);
            PqInput {
                outpoint: OutPoint {
                    hash: Hash(hash),
                    index: i as u32,
                },
                unlock_script: Script::new(r.take(len)),
                sequence: r.u32(),
            }
        })
        .collect();
    let pq_outputs = (0..n_pq_out)
        .map(|i| {
            let value = if i == 0 && delta_byte & 1 == 1 {
                0
            } else {
                i64::from(r.u32()) % 10_000_000
            };
            let mut commitment = [0u8; 32];
            commitment.copy_from_slice(&{
                let mut c = r.take(32).to_vec();
                c.resize(32, 0);
                c
            });
            PqOutput {
                value: Amount::try_from(value).expect("in range"),
                lock: PqLock {
                    parameters: PqParameters::Bonsai,
                    commitment,
                },
            }
        })
        .collect();
    let delta = (i64::from(delta_byte) - 128) * 100;
    Some(Transaction::V7 {
        network_upgrade: NetworkUpgrade::Nu8,
        inputs,
        outputs,
        lock_time: LockTime::Height(Height(r.u32() % 100_000)),
        expiry_height: Height(r.u32() % 100_000),
        sapling_shielded_data: None,
        orchard_shielded_data: None,
        ironwood_shielded_data: None,
        v7_fields: Box::new(V7Fields {
            value_deltas: ValueDeltas {
                transparent: Amount::try_from(delta).ok()?,
                fee: Amount::try_from(-delta).ok()?,
                ..ValueDeltas::default()
            },
            coinbase: None,
            pq_inputs,
            pq_outputs,
        }),
    })
}
