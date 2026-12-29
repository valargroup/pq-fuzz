//! Payments that are proven and signed, and wrong in one way.
//!
//! The byte-level probes in [`crate::probes`] damage a finished transaction,
//! so the node can refuse them on a bad proof or signature alone. These are
//! built by hand, the way the wallet library builds a payment, so the proof
//! and the signature hold for what the transaction says. The node has to
//! refuse each for the one rule it breaks.
//!
//! None is stored in the wallet, so a refused one leaves the wallet's notes
//! free for the next valid transaction.
//!
//! Two more were tried and cannot be made this way: a payment under another
//! upgrade's rules and a payment spending one note in both inputs. The code
//! that states what a payment does refuses both before there is anything to
//! prove or sign.
use crate::{flows, wallet::Wallet};
use anyhow::{Context, Result, anyhow};
use bonsai_reference::{KeyMode, SigningKey};
use orchard::{
    Note,
    circuit::{
        LegacyLeaf, RecoveryAnchor, RecoveryPath,
        ironwood_joinsplit::{BonsaiAuthorization, BonsaiJoinSplitKey, JoinSplitWitness},
    },
    hardware_wallet::{BONSAI_V2, DeviceSecrets, bonsai_viewing_key, payment_message},
    keys::{Diversifier, FullViewingKey, Scope, SpendingKey},
    note::{NoteVersion, Nullifier, RandomSeed, Rho},
    value::NoteValue,
};
use rand::RngExt;
use secrecy::ExposeSecret;
use tonic::transport::Channel;
use zakura_recovery_tree::{Pool, SectionLevel};
use zcash_client_backend::{
    data_api::{
        InputSource,
        wallet::input_selection::{LockFilter, LockedInputPolicy},
    },
    recovery::RecoveryTreeRead,
};
use zcash_primitives::transaction::v7::{
    Header,
    ironwood_joinsplit::{Authorization, Effects, JoinSplit, JoinSplitKind},
};
use zcash_protocol::{
    consensus::{BlockHeight, BranchId, NetworkConstants},
    value::Zatoshis,
};

/// The kind these are filed under: like unshielding, they spend post-quantum
/// Ironwood notes, though they pay only notes.
pub const FLOW: flows::Flow = flows::Flow::PqIronwoodToPqTransparent;
/// What a payment of two notes into two notes pays today.
const FEE: u64 = 64_000;
/// What the counterfeit note claims to be worth.
const COUNTERFEIT: u64 = 100_000_000;

/// The one thing wrong with a hand-built payment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wrong {
    /// Spends a note that was never on the chain. Its path leads to the root
    /// of a tree holding only that note, and the proof holds for that root.
    CounterfeitNote,
    /// Spends the wallet's notes and pays a fee far under the minimum.
    FeeBelowMinimum,
    /// Spends the wallet's notes with an expiry height that has passed.
    AlreadyExpired,
}

impl Wrong {
    pub const ALL: [Self; 3] = [
        Self::CounterfeitNote,
        Self::FeeBelowMinimum,
        Self::AlreadyExpired,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Self::CounterfeitNote => "counterfeit_note",
            Self::FeeBelowMinimum => "fee_below_minimum",
            Self::AlreadyExpired => "already_expired",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|wrong| wrong.name() == name)
    }
}

/// What came of trying to build one.
#[derive(Debug)]
pub enum Forged {
    /// The signed transaction.
    Built(Vec<u8>),
    /// The wallet lacks the notes, or the libraries refuse to make it. Nothing
    /// was sent, so the node was not tested.
    NotBuildable(String),
}

/// Build the payment that is wrong in the way `wrong` names, from `wallet`'s
/// payment account. The wallet must be scanned to the tip.
pub async fn forge(wallet: &mut Wallet, channel: Channel, wrong: Wrong) -> Result<Forged> {
    let tip = wallet
        .scanned()?
        .context("The wallet has scanned nothing")?;
    let sk = SpendingKey::from_zip32_seed(
        wallet.seed().expose_secret(),
        wallet.params.coin_type(),
        zip32::AccountId::ZERO,
    )
    .map_err(|_| anyhow!("Cannot derive the spending key"))?;
    let mut secrets = DeviceSecrets::derive(&sk);
    let signer = SigningKey::from_seed(
        KeyMode::Regular,
        &mut secrets.bonsai_secret,
        secrets.bonsai_public_seed,
    );
    let fvk = bonsai_viewing_key(&FullViewingKey::from(&sk), &signer.public_key())
        .context("Cannot derive the payment viewing key")?;
    let own = fvk.address(Diversifier::from_bytes([0; 11]), Scope::External);
    let mut rng = rand::rng();

    let mut inputs: Vec<(Note, RecoveryPath)> = vec![];
    let anchor = if wrong == Wrong::CounterfeitNote {
        // Any nullifier and seed that make a note will do: the note is new.
        let note = loop {
            let Some(nullifier) = Option::from(Nullifier::from_bytes(&rng.random())) else {
                continue;
            };
            let rho = Rho::from_nf_old(nullifier);
            let Some(seed) = Option::from(RandomSeed::from_bytes(rng.random(), &rho)) else {
                continue;
            };
            let made = Note::from_parts(
                own,
                NoteValue::from_raw(COUNTERFEIT),
                rho,
                seed,
                NoteVersion::V3,
            );
            if let Some(note) = Option::from(made) {
                break note;
            }
        };
        let path = RecoveryPath::new(0, LegacyLeaf::from(&note), [None; 32])
            .map_err(|_| anyhow!("Cannot place the counterfeit note"))?;
        let anchor = path.root();
        inputs.push((note, path));
        anchor
    } else {
        let service = flows::recovery(channel);
        let Some(tree) = flows::refreshed!(
            service
                .update_compact(&wallet.params, &mut wallet.db, Pool::Ironwood)
                .await
        )
        .map_err(|e| anyhow!("Cannot refresh the Ironwood recovery tree: {e:?}"))?
        else {
            return Ok(Forged::NotBuildable("The Ironwood pool is empty".into()));
        };
        let unspent = wallet.db.select_switched_ironwood_notes(
            wallet.account,
            BlockHeight::from(tip + 1).into(),
            flows::CONFIRMED,
            &[],
            LockFilter::Policy(&LockedInputPolicy::Exclude),
        )?;
        let mut held: Vec<(Note, u32)> = unspent
            .iter()
            .filter(|note| note.mined_height().is_some_and(|h| u32::from(h) <= tip))
            .map(|note| {
                (
                    *note.note(),
                    u64::from(note.note_commitment_tree_position()) as u32,
                )
            })
            .collect();
        held.sort_unstable_by_key(|(note, _)| std::cmp::Reverse(note.value().inner()));
        held.truncate(2);
        if held.is_empty() {
            return Ok(Forged::NotBuildable(
                "The wallet holds no post-quantum Ironwood note".into(),
            ));
        }
        let positions: Vec<u32> = held.iter().map(|(_, position)| *position).collect();
        let paths = wallet.db.get_recovery_paths(
            SectionLevel::PRODUCTION,
            Pool::Ironwood,
            &positions,
            &tree,
        )?;
        for ((note, position), path) in held.iter().zip(paths) {
            let Some(path) = path else {
                return Ok(Forged::NotBuildable(format!(
                    "No recovery path for the note at {position}"
                )));
            };
            let siblings = path
                .path()
                .siblings()
                .try_into()
                .map_err(|_| anyhow!("Unexpected recovery path depth"))?;
            let path = RecoveryPath::new(*position, LegacyLeaf::from(note), siblings)
                .map_err(|_| anyhow!("Unusable recovery path"))?;
            inputs.push((*note, path));
        }
        RecoveryAnchor::from_bytes(tree.root)
    };

    let fee = match wrong {
        Wrong::FeeBelowMinimum => 1_000,
        _ => FEE,
    };
    let total: u64 = inputs.iter().map(|(note, _)| note.value().inner()).sum();
    let Some(left) = total.checked_sub(fee) else {
        return Ok(Forged::NotBuildable(
            "The notes do not cover the fee".into(),
        ));
    };
    let header = Header {
        consensus_branch_id: BranchId::Nu9.into(),
        expiry_height: match wrong {
            // The next block is already past it.
            Wrong::AlreadyExpired => tip,
            _ => tip + 20,
        },
    };
    let outputs = [left / 2, left - left / 2].map(|value| (own, NoteValue::from_raw(value)));

    // From here on a refusal comes from the libraries, not from the chain.
    let refused = |step: &str, why: String| Ok(Forged::NotBuildable(format!("{step}: {why}")));
    let inputs: [(Note, RecoveryPath); 2] = std::array::from_fn(|i| {
        inputs
            .get(i)
            .cloned()
            .unwrap_or_else(|| JoinSplitWitness::<2>::dummy_input(&fvk, &mut rng))
    });
    let witness = match JoinSplitWitness::<2>::new(fvk, anchor, inputs, outputs, &mut rng) {
        Ok(witness) => witness,
        Err(why) => return refused("witness", why),
    };
    let (js, witness) = match JoinSplit::encrypt(witness, [(None, [0; 512]); 2], &mut rng) {
        Ok(pair) => pair,
        Err(why) => return refused("encryption", format!("{why:?}")),
    };
    let effects = match Effects::new(
        header,
        Zatoshis::const_from_u64(fee),
        JoinSplitKind::Payment,
        vec![js],
    ) {
        Ok(effects) => effects,
        Err(why) => return refused("effects", format!("{why:?}")),
    };
    let sighash = effects.sighash();
    // The one signature covers both inputs of the only JoinSplit.
    let covered = 0..2;
    let signature = BonsaiAuthorization {
        public_key: signer.public_key(),
        signature: signer
            .sign(&payment_message(&sighash, &covered), BONSAI_V2.context)
            .map_err(|_| anyhow!("Payment signing failed"))?,
        inputs: covered,
    };
    let proof = match BonsaiJoinSplitKey::<2>::new()
        .and_then(|key| key.prove(&signature, &witness, sighash, 0))
    {
        Ok(proof) => proof,
        Err(why) => return refused("proof", why),
    };
    let tx = match effects.authorize_with_transparent(
        Authorization {
            anchor: anchor.to_bytes(),
            proofs: vec![proof],
            key_switch: None,
        },
        vec![],
    ) {
        Ok(tx) => tx,
        Err(why) => return refused("authorization", format!("{why:?}")),
    };
    let mut bytes = vec![];
    tx.write(&mut bytes)
        .context("Cannot encode the transaction")?;
    Ok(Forged::Built(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_kind_has_a_name_of_its_own() {
        for wrong in Wrong::ALL {
            assert_eq!(Wrong::parse(wrong.name()), Some(wrong));
        }
        assert_eq!(Wrong::parse("fee"), None);
    }
}
