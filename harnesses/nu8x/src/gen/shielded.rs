//! Transactions with Sapling, Orchard or Ironwood bundles and real proofs, built by Common's
//! `zcash_primitives` builder at the rev Zakura pins, then decoded by Zakura.
//!
//! This follows Zakura's own v7 builder tests
//! (`crates/zakura-consensus/src/transaction/tests/v7.rs` `v7_builder`, `build`), except that
//! Sapling proofs are real: the builder reads the Sapling proving parameters from
//! `$NU8X_PARAMS_DIR` or `~/.zcash-params` and checks their SHA-256 first.
//!
//! The notes a transaction spends are invented, in a tree of their own. Zakura's transaction
//! verifier checks proofs and signatures but not anchors, which its state checks, so these
//! spends verify in block context and in a mempool whose state accepts every anchor. A pair
//! has no such notes, so builders refuse shielded spends with funded coins.

use std::{convert::Infallible, path::PathBuf, sync::OnceLock};

use incrementalmerkletree::{frontier::CommitmentTree, witness::IncrementalWitness};
use sha2::{Digest, Sha256};
use zakura_chain::{
    serialization::ZcashDeserializeInto,
    transaction::Transaction,
    transparent::{CreatedOutput, PqLock},
};
use zcash_primitives::transaction::{
    builder::{BuildConfig, Builder, BundlePadding},
    fees::zip317,
    v7::PqTxOut,
    TxVersion,
};
use zcash_protocol::{memo::MemoBytes, value::Zatoshis};
use zcash_transparent::{
    address::TransparentAddress,
    builder::TransparentSigningSet,
    bundle::{OutPoint as CommonOutPoint, TxOut},
    pq::ParameterSet,
};

use super::script::{hash160, LegacyKey, PqKey, OP_TRUE_REDEEM};
use super::{Error, Result};
use crate::zakura::Coin;

/// SHA-256 of `sapling-spend.params`.
const SAPLING_SPEND_SHA256: &str =
    "8e48ffd23abb3a5fd9c5589204f32d9c31285a04b78096ba40a79b75677efc13";
/// SHA-256 of `sapling-output.params`.
const SAPLING_OUTPUT_SHA256: &str =
    "2f0ebbcbb9bb0bcffe95a397e7eba89c29eb4dde6191c339db88570e3f3fb0e4";

type SaplingParams = (
    sapling_crypto::circuit::SpendParameters,
    sapling_crypto::circuit::OutputParameters,
);

/// The Sapling proving parameters, read once.
fn sapling_params() -> Result<&'static SaplingParams> {
    static PARAMS: OnceLock<std::result::Result<SaplingParams, Error>> = OnceLock::new();
    PARAMS
        .get_or_init(|| {
            let dir = std::env::var_os("NU8X_PARAMS_DIR")
                .map(PathBuf::from)
                .or_else(|| {
                    std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".zcash-params"))
                })
                .ok_or_else(|| {
                    Error::new("set NU8X_PARAMS_DIR to the Sapling parameter directory")
                })?;
            let read = |name: &str, sha256: &str| -> Result<Vec<u8>> {
                let path = dir.join(name);
                let bytes = std::fs::read(&path).map_err(|e| {
                    Error::new(format!(
                        "Sapling proofs need {}: {e}; set NU8X_PARAMS_DIR",
                        path.display()
                    ))
                })?;
                let digest = hex::encode(Sha256::digest(&bytes));
                if digest != sha256 {
                    return Err(Error::new(format!(
                        "{} has SHA-256 {digest}, expected {sha256}",
                        path.display()
                    )));
                }
                Ok(bytes)
            };
            let spend = read("sapling-spend.params", SAPLING_SPEND_SHA256)?;
            let output = read("sapling-output.params", SAPLING_OUTPUT_SHA256)?;
            Ok((
                sapling_crypto::circuit::SpendParameters::read(&spend[..], false)
                    .map_err(|e| Error::new(format!("reading the spend parameters: {e}")))?,
                sapling_crypto::circuit::OutputParameters::read(&output[..], false)
                    .map_err(|e| Error::new(format!("reading the output parameters: {e}")))?,
            ))
        })
        .as_ref()
        .map_err(Clone::clone)
}

/// Where the value left after the outputs, the removal and Zakura's conventional fee goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    /// To the `OP_TRUE` P2SH script.
    OpTrue,
    /// To a PQ output committing to this lock.
    Pq(PqLock),
    /// To an Ironwood output.
    Ironwood,
    /// To a Sapling output.
    Sapling,
    /// To an Orchard output at the spent notes' address.
    Orchard,
    /// Nowhere: the fee takes it.
    None,
}

/// A transaction for the Common builder. Values are in zatoshis.
pub struct Shielded<'k> {
    /// P2PKH coins and their keys.
    pub p2pkh_inputs: Vec<(Coin, &'k LegacyKey)>,
    /// Single-key PQ coins and their keys.
    pub pq_inputs: Vec<(Coin, &'k PqKey)>,
    /// `OP_TRUE` P2SH outputs.
    pub op_true_outputs: Vec<i64>,
    /// PQ outputs.
    pub pq_outputs: Vec<(PqLock, i64)>,
    /// Invented Sapling notes to spend.
    pub sapling_spends: Vec<i64>,
    /// Sapling outputs.
    pub sapling_outputs: Vec<i64>,
    /// Invented Orchard notes to spend.
    pub orchard_spends: Vec<i64>,
    /// Orchard outputs, to the spent notes' address (NU6.3 bars other recipients).
    pub orchard_outputs: Vec<i64>,
    /// Invented Ironwood notes to spend.
    pub ironwood_spends: Vec<i64>,
    /// Ironwood outputs.
    pub ironwood_outputs: Vec<i64>,
    /// The ZIP 233 removal.
    pub nsm_removal: i64,
    /// Where the rest goes.
    pub change: Change,
    /// The Orchard bundle's minimum number of actions, or `None` for the builder's default.
    pub orchard_pad_to: Option<u8>,
}

impl Default for Shielded<'_> {
    fn default() -> Self {
        Self {
            p2pkh_inputs: Vec::new(),
            pq_inputs: Vec::new(),
            op_true_outputs: Vec::new(),
            pq_outputs: Vec::new(),
            sapling_spends: Vec::new(),
            sapling_outputs: Vec::new(),
            orchard_spends: Vec::new(),
            orchard_outputs: Vec::new(),
            ironwood_spends: Vec::new(),
            ironwood_outputs: Vec::new(),
            nsm_removal: 0,
            change: Change::OpTrue,
            orchard_pad_to: None,
        }
    }
}

/// Zakura's fee rule: 400 zatoshis per ZIP 317 logical action.
fn fee_rule() -> zip317::FeeRule {
    zip317::FeeRule::non_standard(
        Zatoshis::const_from_u64(zakura_chain::transaction::zip317::MARGINAL_FEE),
        2,
        150,
        34,
    )
    .expect("the sizes are nonzero")
}

fn zats(value: i64) -> Result<Zatoshis> {
    u64::try_from(value)
        .ok()
        .and_then(|value| Zatoshis::from_u64(value).ok())
        .ok_or_else(|| Error::new(format!("{value} is not a valid amount")))
}

fn common_outpoint(coin: &Coin) -> CommonOutPoint {
    CommonOutPoint::new(coin.outpoint.hash.0, coin.outpoint.index)
}

fn op_true_address() -> TransparentAddress {
    TransparentAddress::ScriptHash(hash160(&OP_TRUE_REDEEM))
}

/// Invented notes of one Orchard-family pool, with their witnesses in one tree.
struct OrchardNotes {
    sk: orchard::keys::SpendingKey,
    spends: Vec<(orchard::Note, orchard::tree::MerklePath)>,
    anchor: orchard::Anchor,
}

impl OrchardNotes {
    fn new(seed: u8, values: &[i64], version: orchard::note::NoteVersion) -> Result<Self> {
        use orchard::{
            note::{RandomSeed, Rho},
            tree::MerkleHashOrchard,
            value::NoteValue,
            Note,
        };
        let sk = (seed..=u8::MAX)
            .find_map(|byte| orchard::keys::SpendingKey::from_bytes([byte; 32]).into_option())
            .ok_or_else(|| Error::new("no Orchard spending key"))?;
        let address = Self::address_of(&sk);
        let notes = values
            .iter()
            .enumerate()
            .map(|(index, value)| {
                let rho = (0u8..=u8::MAX)
                    .find_map(|byte| {
                        let mut bytes = [0; 32];
                        bytes[..3].copy_from_slice(&[index as u8 + 1, byte, seed]);
                        Rho::from_bytes(&bytes).into_option()
                    })
                    .ok_or_else(|| Error::new("no canonical rho"))?;
                let rseed = (0u8..=u8::MAX)
                    .find_map(|byte| RandomSeed::from_bytes([byte; 32], &rho).into_option())
                    .ok_or_else(|| Error::new("no valid rseed"))?;
                Note::from_parts(
                    address,
                    NoteValue::from_raw(
                        u64::try_from(*value).map_err(|_| Error::new("negative note"))?,
                    ),
                    rho,
                    rseed,
                    version,
                )
                .into_option()
                .ok_or_else(|| Error::new("the note has no commitment"))
            })
            .collect::<Result<Vec<Note>>>()?;
        let leaf = |note: &Note| MerkleHashOrchard::from_cmx(&note.commitment().into());
        let mut spends = Vec::new();
        let mut anchor = orchard::Anchor::empty_tree();
        for index in 0..notes.len() {
            let mut tree = CommitmentTree::<MerkleHashOrchard, 32>::empty();
            for note in &notes[..=index] {
                tree.append(leaf(note))
                    .map_err(|_| Error::new("the tree is full"))?;
            }
            let mut witness =
                IncrementalWitness::from_tree(tree).ok_or_else(|| Error::new("empty tree"))?;
            for note in &notes[index + 1..] {
                witness
                    .append(leaf(note))
                    .map_err(|_| Error::new("the witness is full"))?;
            }
            anchor = witness.root().into();
            spends.push((
                notes[index],
                witness
                    .path()
                    .ok_or_else(|| Error::new("the witness has no path"))?
                    .into(),
            ));
        }
        Ok(Self { sk, spends, anchor })
    }

    fn address_of(sk: &orchard::keys::SpendingKey) -> orchard::Address {
        orchard::keys::FullViewingKey::from(sk).address(
            orchard::keys::Diversifier::from_bytes([0; 11]),
            orchard::keys::Scope::External,
        )
    }

    fn fvk(&self) -> orchard::keys::FullViewingKey {
        orchard::keys::FullViewingKey::from(&self.sk)
    }
}

/// Invented Sapling notes, with their witnesses in one tree.
struct SaplingNotes {
    extsk: sapling_crypto::zip32::ExtendedSpendingKey,
    address: sapling_crypto::PaymentAddress,
    spends: Vec<(sapling_crypto::Note, sapling_crypto::MerklePath)>,
    anchor: sapling_crypto::Anchor,
}

impl SaplingNotes {
    fn new(seed: u8, values: &[i64]) -> Result<Self> {
        use sapling_crypto::{value::NoteValue, Node, Rseed};
        let extsk = sapling_crypto::zip32::ExtendedSpendingKey::master(&[seed]);
        let dfvk = extsk.to_diversifiable_full_viewing_key();
        let address = (0..=u8::MAX)
            .find_map(|first| {
                let mut diversifier = [0; 11];
                diversifier[0] = first;
                dfvk.fvk()
                    .vk
                    .to_payment_address(sapling_crypto::Diversifier(diversifier))
            })
            .ok_or_else(|| Error::new("no valid diversifier"))?;
        let notes: Vec<_> = values
            .iter()
            .enumerate()
            .map(|(index, value)| {
                address.create_note(
                    NoteValue::from_raw(*value as u64),
                    Rseed::AfterZip212([index as u8 + 1; 32]),
                )
            })
            .collect();
        let mut spends = Vec::new();
        let mut anchor = sapling_crypto::Anchor::empty_tree();
        for index in 0..notes.len() {
            let mut tree = CommitmentTree::<Node, 32>::empty();
            for note in &notes[..=index] {
                tree.append(Node::from_cmu(&note.cmu()))
                    .map_err(|_| Error::new("the tree is full"))?;
            }
            let mut witness =
                IncrementalWitness::from_tree(tree).ok_or_else(|| Error::new("empty tree"))?;
            for note in &notes[index + 1..] {
                witness
                    .append(Node::from_cmu(&note.cmu()))
                    .map_err(|_| Error::new("the witness is full"))?;
            }
            anchor = witness.root().into();
            spends.push((
                notes[index].clone(),
                witness
                    .path()
                    .ok_or_else(|| Error::new("the witness has no path"))?,
            ));
        }
        Ok(Self {
            extsk,
            address,
            spends,
            anchor,
        })
    }
}

impl Shielded<'_> {
    /// Whether the transaction spends an invented note.
    pub fn spends_notes(&self) -> bool {
        !(self.sapling_spends.is_empty()
            && self.orchard_spends.is_empty()
            && self.ironwood_spends.is_empty())
    }

    /// Builds, signs and proves the transaction, and returns it as Zakura decodes it, with
    /// the coins it spends (P2PKH inputs first, then PQ inputs).
    pub fn build(
        &self,
        network: &zakura_chain::parameters::Network,
        height: u32,
    ) -> Result<(Transaction, Vec<Coin>)> {
        let sapling = SaplingNotes::new(11, &self.sapling_spends)?;
        let orchard = OrchardNotes::new(21, &self.orchard_spends, orchard::note::NoteVersion::V2)?;
        let ironwood =
            OrchardNotes::new(31, &self.ironwood_spends, orchard::note::NoteVersion::V3)?;
        let recipient = OrchardNotes::address_of(
            &orchard::keys::SpendingKey::from_bytes([41; 32])
                .into_option()
                .ok_or_else(|| Error::new("no recipient key"))?,
        );

        let total_in: i64 = self
            .p2pkh_inputs
            .iter()
            .map(|(coin, _)| i64::from(coin.value()))
            .chain(
                self.pq_inputs
                    .iter()
                    .map(|(coin, _)| i64::from(coin.value())),
            )
            .chain(self.sapling_spends.iter().copied())
            .chain(self.orchard_spends.iter().copied())
            .chain(self.ironwood_spends.iter().copied())
            .sum();
        let total_out: i64 = self
            .op_true_outputs
            .iter()
            .copied()
            .chain(self.pq_outputs.iter().map(|(_, value)| *value))
            .chain(self.sapling_outputs.iter().copied())
            .chain(self.orchard_outputs.iter().copied())
            .chain(self.ironwood_outputs.iter().copied())
            .sum::<i64>()
            + self.nsm_removal;

        let make = |change: i64| -> Result<(Builder<_, ()>, TransparentSigningSet)> {
            let uses_ironwood = !self.ironwood_spends.is_empty()
                || !self.ironwood_outputs.is_empty()
                || self.change == Change::Ironwood;
            let mut builder = Builder::new(
                network.clone(),
                height.into(),
                BuildConfig::Standard {
                    sapling_anchor: (!self.sapling_spends.is_empty()
                        || !self.sapling_outputs.is_empty()
                        || self.change == Change::Sapling)
                        .then_some(sapling.anchor),
                    orchard_anchor: (!self.orchard_spends.is_empty()
                        || !self.orchard_outputs.is_empty()
                        || self.change == Change::Orchard)
                        .then_some(orchard.anchor),
                    ironwood_anchor: uses_ironwood.then_some(ironwood.anchor),
                    orchard_padding: BundlePadding {
                        bundle_required: false,
                        pad_to_minimum: self.orchard_pad_to,
                    },
                    ironwood_padding: BundlePadding::DEFAULT,
                },
            );
            builder
                .propose_version::<Infallible>(TxVersion::V7)
                .map_err(|e| Error::new(format!("proposing v7: {e:?}")))?;
            let mut signing_set = TransparentSigningSet::new();
            for (coin, key) in &self.p2pkh_inputs {
                let pubkey = signing_set.add_key(key.secret());
                let CreatedOutput::Legacy(output) = &coin.output else {
                    return Err(Error::new("a P2PKH input needs a legacy coin"));
                };
                builder
                    .add_transparent_p2pkh_input(
                        pubkey,
                        common_outpoint(coin),
                        TxOut::new(
                            zats(i64::from(output.value))?,
                            zcash_transparent::address::Script(zcash_script::script::Code(
                                output.lock_script.as_raw_bytes().to_vec(),
                            )),
                        ),
                    )
                    .map_err(|e| Error::new(format!("adding a P2PKH input: {e:?}")))?;
            }
            for (coin, key) in &self.pq_inputs {
                let CreatedOutput::Pq(output) = &coin.output else {
                    return Err(Error::new("a PQ input needs a PQ coin"));
                };
                builder
                    .add_transparent_pq_input::<Infallible>(
                        key.signing_key(),
                        common_outpoint(coin),
                        PqTxOut::new(
                            zats(i64::from(output.value))?,
                            ParameterSet::Bonsai,
                            output.lock.commitment,
                        ),
                    )
                    .map_err(|e| Error::new(format!("adding a PQ input: {e:?}")))?;
            }
            for value in &self.op_true_outputs {
                builder
                    .add_transparent_output(&op_true_address(), zats(*value)?)
                    .map_err(|e| Error::new(format!("adding an output: {e:?}")))?;
            }
            for (lock, value) in &self.pq_outputs {
                builder
                    .add_transparent_pq_output::<Infallible>(
                        ParameterSet::Bonsai,
                        &lock.commitment,
                        zats(*value)?,
                    )
                    .map_err(|e| Error::new(format!("adding a PQ output: {e:?}")))?;
            }
            for (note, path) in &sapling.spends {
                builder
                    .add_sapling_spend::<Infallible>(
                        sapling
                            .extsk
                            .to_diversifiable_full_viewing_key()
                            .fvk()
                            .clone(),
                        note.clone(),
                        path.clone(),
                    )
                    .map_err(|e| Error::new(format!("adding a Sapling spend: {e:?}")))?;
            }
            for value in &self.sapling_outputs {
                builder
                    .add_sapling_output::<Infallible>(
                        None,
                        sapling.address,
                        zats(*value)?,
                        MemoBytes::empty(),
                    )
                    .map_err(|e| Error::new(format!("adding a Sapling output: {e:?}")))?;
            }
            for (note, path) in &orchard.spends {
                builder
                    .add_orchard_spend::<Infallible>(orchard.fvk(), *note, path.clone())
                    .map_err(|e| Error::new(format!("adding an Orchard spend: {e:?}")))?;
            }
            for value in &self.orchard_outputs {
                builder
                    .add_orchard_change_output::<Infallible>(
                        orchard.fvk(),
                        None,
                        OrchardNotes::address_of(&orchard.sk),
                        zats(*value)?,
                        MemoBytes::empty(),
                    )
                    .map_err(|e| Error::new(format!("adding an Orchard output: {e:?}")))?;
            }
            for (note, path) in &ironwood.spends {
                builder
                    .add_ironwood_spend::<Infallible>(ironwood.fvk(), *note, path.clone())
                    .map_err(|e| Error::new(format!("adding an Ironwood spend: {e:?}")))?;
            }
            for value in &self.ironwood_outputs {
                builder
                    .add_ironwood_output::<Infallible>(
                        None,
                        recipient,
                        zats(*value)?,
                        MemoBytes::empty(),
                    )
                    .map_err(|e| Error::new(format!("adding an Ironwood output: {e:?}")))?;
            }
            if self.nsm_removal > 0 {
                builder.set_zip233_amount(zats(self.nsm_removal)?);
            }
            match self.change {
                Change::OpTrue => builder
                    .add_transparent_output(&op_true_address(), zats(change)?)
                    .map_err(|e| Error::new(format!("adding change: {e:?}")))?,
                Change::Pq(lock) => builder
                    .add_transparent_pq_output::<Infallible>(
                        ParameterSet::Bonsai,
                        &lock.commitment,
                        zats(change)?,
                    )
                    .map_err(|e| Error::new(format!("adding PQ change: {e:?}")))?,
                Change::Ironwood => builder
                    .add_ironwood_output::<Infallible>(
                        None,
                        recipient,
                        zats(change)?,
                        MemoBytes::empty(),
                    )
                    .map_err(|e| Error::new(format!("adding Ironwood change: {e:?}")))?,
                Change::Sapling => builder
                    .add_sapling_output::<Infallible>(
                        None,
                        sapling.address,
                        zats(change)?,
                        MemoBytes::empty(),
                    )
                    .map_err(|e| Error::new(format!("adding Sapling change: {e:?}")))?,
                Change::Orchard => builder
                    .add_orchard_change_output::<Infallible>(
                        orchard.fvk(),
                        None,
                        OrchardNotes::address_of(&orchard.sk),
                        zats(change)?,
                        MemoBytes::empty(),
                    )
                    .map_err(|e| Error::new(format!("adding Orchard change: {e:?}")))?,
                Change::None => {}
            }
            Ok((builder, signing_set))
        };

        let rule = fee_rule();
        let change = if self.change == Change::None {
            0
        } else {
            // A one-zatoshi change output has the same action count as the final one.
            let (builder, _) = make(1)?;
            let fee = i64::try_from(
                builder
                    .get_fee(&rule)
                    .map_err(|e| Error::new(format!("pricing the transaction: {e:?}")))?
                    .into_u64(),
            )
            .expect("fees fit in i64");
            total_in - total_out - fee
        };
        if change < 0 || (change == 0 && self.change != Change::None) {
            return Err(Error::new(format!(
                "{total_in} zats in do not cover {total_out} out and the fee"
            )));
        }
        let (builder, signing_set) = make(change)?;
        let sapling_extsks = if self.sapling_spends.is_empty() {
            Vec::new()
        } else {
            vec![sapling.extsk.clone()]
        };
        let mut saks = Vec::new();
        if !self.orchard_spends.is_empty() {
            saks.push(orchard::keys::SpendAuthorizingKey::from(&orchard.sk));
        }
        if !self.ironwood_spends.is_empty() {
            saks.push(orchard::keys::SpendAuthorizingKey::from(&ironwood.sk));
        }
        let needs_sapling = !(self.sapling_spends.is_empty()
            && self.sapling_outputs.is_empty()
            && self.change != Change::Sapling);
        let built = if needs_sapling {
            let (spend, output) = sapling_params()?;
            builder.build(
                &signing_set,
                &sapling_extsks,
                &saks,
                rand_10::rng(),
                spend,
                output,
                &rule,
            )
        } else {
            builder.build(
                &signing_set,
                &sapling_extsks,
                &saks,
                rand_10::rng(),
                &NoSaplingProofs,
                &NoSaplingProofs,
                &rule,
            )
        }
        .map_err(|e| Error::new(format!("building: {e:?}")))?;
        let mut bytes = Vec::new();
        built
            .transaction()
            .write(&mut bytes)
            .map_err(|e| Error::new(format!("writing: {e}")))?;
        let tx: Transaction = bytes
            .zcash_deserialize_into()
            .map_err(|e| Error::new(format!("Zakura cannot decode the built transaction: {e}")))?;
        let coins = self
            .p2pkh_inputs
            .iter()
            .map(|(coin, _)| coin.clone())
            .chain(self.pq_inputs.iter().map(|(coin, _)| coin.clone()))
            .collect();
        Ok((tx, coins))
    }
}

/// The prover for transactions without Sapling, which never proves anything.
pub(crate) struct NoSaplingProofs;

impl sapling_crypto::prover::SpendProver for NoSaplingProofs {
    type Proof = sapling_crypto::bundle::GrothProofBytes;

    #[allow(clippy::too_many_arguments)]
    fn prepare_circuit(
        _: sapling_crypto::ProofGenerationKey,
        _: sapling_crypto::Diversifier,
        _: sapling_crypto::Rseed,
        _: sapling_crypto::value::NoteValue,
        _: jubjub::Fr,
        _: sapling_crypto::value::ValueCommitTrapdoor,
        _: bls12_381::Scalar,
        _: sapling_crypto::MerklePath,
    ) -> Option<sapling_crypto::circuit::Spend> {
        unreachable!("the transaction has no Sapling spend")
    }

    fn create_proof<R: rand_core_10::Rng>(
        &self,
        _: sapling_crypto::circuit::Spend,
        _: &mut R,
    ) -> Self::Proof {
        unreachable!("the transaction has no Sapling spend")
    }

    fn encode_proof(proof: Self::Proof) -> sapling_crypto::bundle::GrothProofBytes {
        proof
    }
}

impl sapling_crypto::prover::OutputProver for NoSaplingProofs {
    type Proof = sapling_crypto::bundle::GrothProofBytes;

    fn prepare_circuit(
        _: &sapling_crypto::keys::EphemeralSecretKey,
        _: sapling_crypto::PaymentAddress,
        _: jubjub::Fr,
        _: sapling_crypto::value::NoteValue,
        _: sapling_crypto::value::ValueCommitTrapdoor,
    ) -> sapling_crypto::circuit::Output {
        unreachable!("the transaction has no Sapling output")
    }

    fn create_proof<R: rand_core_10::Rng>(
        &self,
        _: sapling_crypto::circuit::Output,
        _: &mut R,
    ) -> Self::Proof {
        unreachable!("the transaction has no Sapling output")
    }

    fn encode_proof(proof: Self::Proof) -> sapling_crypto::bundle::GrothProofBytes {
        proof
    }
}
