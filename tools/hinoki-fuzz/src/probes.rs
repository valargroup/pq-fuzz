//! Deliberately broken transactions. Each one is a valid, signed transaction
//! with a single thing changed, and the node must refuse every one of them:
//! one that is accepted is a finding.
//!
//! The changes work on the transaction's outer structure (its header, its
//! value changes per pool, and its effect and authorization payloads), so
//! they apply to all five kinds of transaction.
use crate::planner::Rng;
use anyhow::{Context, Result, ensure};
use std::num::NonZeroI64;
use zcash_primitives::transaction::v7::{BundleData, BundleVariant, Envelope};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Probe {
    /// One more byte after the end of the transaction.
    TrailingByte,
    /// Last block that may include it moved by one, after signing.
    ExpiryMoved,
    /// Marked for a network upgrade that does not exist.
    WrongBranch,
    /// Proofs and signatures removed.
    AuthorizationDropped,
    /// One bit of a proof or signature flipped.
    AuthorizationBitFlipped,
    /// The last byte of a proof or signature payload removed.
    AuthorizationTruncated,
    /// One bit of what the transaction does flipped, after signing.
    EffectBitFlipped,
    /// Post-quantum payloads relabelled as the ordinary bundles of the same
    /// pools, which closed at NU9.
    OrdinaryBundleLabel,
    /// One pool's value change off by one zatoshi.
    ValueChangeMoved,
}

impl Probe {
    pub const ALL: [Self; 9] = [
        Self::TrailingByte,
        Self::ExpiryMoved,
        Self::WrongBranch,
        Self::AuthorizationDropped,
        Self::AuthorizationBitFlipped,
        Self::AuthorizationTruncated,
        Self::EffectBitFlipped,
        Self::OrdinaryBundleLabel,
        Self::ValueChangeMoved,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Self::TrailingByte => "trailing_byte",
            Self::ExpiryMoved => "expiry_moved",
            Self::WrongBranch => "wrong_branch",
            Self::AuthorizationDropped => "authorization_dropped",
            Self::AuthorizationBitFlipped => "authorization_bit_flipped",
            Self::AuthorizationTruncated => "authorization_truncated",
            Self::EffectBitFlipped => "effect_bit_flipped",
            Self::OrdinaryBundleLabel => "ordinary_bundle_label",
            Self::ValueChangeMoved => "value_change_moved",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|probe| probe.name() == name)
    }

    /// Break `bytes`, a valid transaction, in this probe's way. `None` when the
    /// transaction has nothing this probe can change.
    pub fn apply(self, bytes: &[u8], rng: &mut Rng) -> Result<Option<Vec<u8>>> {
        if self == Self::TrailingByte {
            return Ok(Some([bytes, &[0]].concat()));
        }
        let mut wire = bytes;
        let envelope = Envelope::read(&mut wire).context("Not a version 7 transaction")?;
        ensure!(wire.is_empty(), "Trailing transaction bytes");
        let (mut header, mut deltas, mut effects, mut auths) = envelope.into_parts();
        let changed = match self {
            Self::TrailingByte => unreachable!("handled above"),
            Self::ExpiryMoved => {
                header.expiry_height = header.expiry_height.wrapping_add(1);
                true
            }
            Self::WrongBranch => {
                header.consensus_branch_id ^= 1;
                // Zero is not a branch at all; keep the probe about a wrong one.
                if header.consensus_branch_id == 0 {
                    header.consensus_branch_id = 2;
                }
                true
            }
            Self::AuthorizationDropped => {
                let had = !auths.is_empty();
                auths.clear();
                had
            }
            Self::AuthorizationBitFlipped => flip_bit(&mut auths, rng),
            Self::AuthorizationTruncated => match pick(&mut auths, rng) {
                Some(payload) => payload.data.pop().is_some(),
                None => false,
            },
            Self::EffectBitFlipped => flip_bit(&mut effects, rng),
            Self::OrdinaryBundleLabel => {
                let mut relabelled = false;
                let ids = deltas
                    .iter_mut()
                    .map(|delta| &mut delta.bundle)
                    .chain(effects.iter_mut().map(|payload| &mut payload.bundle))
                    .chain(auths.iter_mut().map(|payload| &mut payload.bundle));
                for id in ids {
                    if id.is_pq_shielded() {
                        id.variant = BundleVariant::V0;
                        relabelled = true;
                    }
                }
                relabelled
            }
            Self::ValueChangeMoved => match deltas.len() {
                0 => false,
                count => {
                    let delta = &mut deltas[(rng.draw() % count as u64) as usize];
                    let moved = delta.value.get().wrapping_add(1);
                    // A change of zero must be left out, so skip over it.
                    delta.value = NonZeroI64::new(moved)
                        .or(NonZeroI64::new(moved.wrapping_add(1)))
                        .context("No value to move to")?;
                    true
                }
            },
        };
        if !changed {
            return Ok(None);
        }
        // A change the outer structure itself forbids cannot be encoded, so
        // there is nothing to send.
        let Ok(envelope) = Envelope::new(header, deltas, effects, auths) else {
            return Ok(None);
        };
        let mut broken = Vec::with_capacity(bytes.len());
        envelope.write(&mut broken)?;
        ensure!(broken != bytes, "The probe {} changed nothing", self.name());
        Ok(Some(broken))
    }
}

/// A payload with at least one byte, chosen at random.
fn pick<'a>(payloads: &'a mut [BundleData], rng: &mut Rng) -> Option<&'a mut BundleData> {
    let filled: Vec<usize> = (0..payloads.len())
        .filter(|index| !payloads[*index].data.is_empty())
        .collect();
    let index = *filled.get((rng.draw() % filled.len().max(1) as u64) as usize)?;
    payloads.get_mut(index)
}

fn flip_bit(payloads: &mut [BundleData], rng: &mut Rng) -> bool {
    let Some(payload) = pick(payloads, rng) else {
        return false;
    };
    let byte = (rng.draw() % payload.data.len() as u64) as usize;
    payload.data[byte] ^= 1 << (rng.draw() % 8);
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use zcash_primitives::transaction::v7::{BundleId, Header, ValuePoolDelta};

    type Parts = (
        Header,
        Vec<ValuePoolDelta>,
        Vec<BundleData>,
        Vec<BundleData>,
    );

    /// A transaction-shaped envelope: a payment's Ironwood payload with its
    /// proofs, a fee, and a post-quantum transparent part.
    fn payment() -> Vec<u8> {
        let delta = |bundle, value| ValuePoolDelta {
            bundle,
            value: NonZeroI64::new(value).unwrap(),
        };
        let payload = |bundle, data: &[u8]| BundleData {
            bundle,
            data: data.to_vec(),
        };
        let envelope = Envelope::new(
            Header {
                consensus_branch_id: 0x3d9f_4c21,
                expiry_height: 4_796_000,
            },
            vec![
                delta(BundleId::TRANSPARENT, -100_000),
                delta(BundleId::IRONWOOD_JOINSPLIT, 36_000),
                delta(BundleId::FEE, 64_000),
            ],
            vec![
                payload(BundleId::TRANSPARENT, b"coins"),
                payload(BundleId::IRONWOOD_JOINSPLIT, b"notes"),
            ],
            vec![
                payload(BundleId::TRANSPARENT, b"signature"),
                payload(BundleId::IRONWOOD_JOINSPLIT, b"proof"),
            ],
        )
        .unwrap();
        let mut bytes = vec![];
        envelope.write(&mut bytes).unwrap();
        bytes
    }

    fn parts(bytes: &[u8]) -> Parts {
        Envelope::read(bytes).unwrap().into_parts()
    }

    fn broken(probe: Probe, seed: u64) -> Vec<u8> {
        probe
            .apply(&payment(), &mut Rng::new(seed))
            .unwrap()
            .unwrap()
    }

    #[test]
    fn every_probe_changes_the_transaction_and_only_what_it_names() {
        let original = payment();
        let (header, deltas, effects, auths) = parts(&original);
        for probe in Probe::ALL {
            assert_eq!(Probe::parse(probe.name()), Some(probe));
            for seed in 0..20 {
                let bytes = broken(probe, seed);
                assert_ne!(bytes, original, "{}", probe.name());
                if probe == Probe::TrailingByte {
                    assert_eq!(bytes[..original.len()], original[..]);
                    assert_eq!(bytes.len(), original.len() + 1);
                    continue;
                }
                let (h, d, e, a) = parts(&bytes);
                let same = [h == header, d == deltas, e == effects, a == auths];
                let expected = match probe {
                    Probe::ExpiryMoved | Probe::WrongBranch => [false, true, true, true],
                    Probe::ValueChangeMoved => [true, false, true, true],
                    Probe::EffectBitFlipped => [true, true, false, true],
                    Probe::AuthorizationDropped
                    | Probe::AuthorizationBitFlipped
                    | Probe::AuthorizationTruncated => [true, true, true, false],
                    Probe::OrdinaryBundleLabel => [true, false, false, false],
                    Probe::TrailingByte => unreachable!(),
                };
                assert_eq!(same, expected, "{} seed {seed}", probe.name());
            }
        }
    }

    #[test]
    fn the_changes_are_the_small_ones_described() {
        let (header, deltas, _, auths) = parts(&payment());

        let (h, ..) = parts(&broken(Probe::ExpiryMoved, 1));
        assert_eq!(h.expiry_height, header.expiry_height + 1);
        assert_eq!(h.consensus_branch_id, header.consensus_branch_id);
        let (h, ..) = parts(&broken(Probe::WrongBranch, 1));
        assert_eq!(h.consensus_branch_id, header.consensus_branch_id ^ 1);

        let (_, d, ..) = parts(&broken(Probe::ValueChangeMoved, 1));
        let moved: Vec<i64> = d
            .iter()
            .zip(&deltas)
            .map(|(now, before)| now.value.get() - before.value.get())
            .collect();
        assert_eq!(moved.iter().sum::<i64>(), 1);
        assert_eq!(moved.iter().filter(|by| **by != 0).count(), 1);

        let (.., a) = parts(&broken(Probe::AuthorizationDropped, 1));
        assert!(a.is_empty());
        let (.., a) = parts(&broken(Probe::AuthorizationTruncated, 1));
        let lengths = |payloads: &[BundleData]| -> usize {
            payloads.iter().map(|payload| payload.data.len()).sum()
        };
        assert_eq!(lengths(&a) + 1, lengths(&auths));
        let (.., a) = parts(&broken(Probe::AuthorizationBitFlipped, 1));
        let bits: u32 = a
            .iter()
            .zip(&auths)
            .flat_map(|(now, before)| now.data.iter().zip(&before.data))
            .map(|(now, before)| (now ^ before).count_ones())
            .sum();
        assert_eq!(bits, 1);

        let (_, d, e, a) = parts(&broken(Probe::OrdinaryBundleLabel, 1));
        let ids = d
            .iter()
            .map(|delta| delta.bundle)
            .chain(e.iter().chain(&a).map(|payload| payload.bundle));
        for id in ids {
            assert!(!id.is_pq_shielded());
        }
        assert_eq!(e[1].bundle, BundleId::IRONWOOD);
    }

    #[test]
    fn a_probe_with_nothing_to_change_is_skipped_and_garbage_is_an_error() {
        // No value changes, no authorization, and an ordinary label already.
        let envelope = Envelope::new(
            Header {
                consensus_branch_id: 7,
                expiry_height: 0,
            },
            vec![],
            vec![BundleData {
                bundle: BundleId::TRANSPARENT,
                data: vec![],
            }],
            vec![],
        )
        .unwrap();
        let mut bytes = vec![];
        envelope.write(&mut bytes).unwrap();
        let mut rng = Rng::new(3);
        for probe in [
            Probe::AuthorizationDropped,
            Probe::AuthorizationBitFlipped,
            Probe::AuthorizationTruncated,
            Probe::EffectBitFlipped,
            Probe::OrdinaryBundleLabel,
            Probe::ValueChangeMoved,
        ] {
            assert_eq!(
                probe.apply(&bytes, &mut rng).unwrap(),
                None,
                "{}",
                probe.name()
            );
        }
        assert!(
            Probe::ExpiryMoved
                .apply(&bytes, &mut rng)
                .unwrap()
                .is_some()
        );
        assert!(
            Probe::ExpiryMoved
                .apply(b"not a transaction", &mut rng)
                .is_err()
        );
        assert!(
            Probe::TrailingByte
                .apply(b"anything", &mut rng)
                .unwrap()
                .is_some()
        );
    }
}
