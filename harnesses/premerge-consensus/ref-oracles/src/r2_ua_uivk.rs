//! Clean-room ZIP 316 R0/R2 UA/UFVK/UIVK + `PqReceivers` oracle (`common#833/#834/#848`).

use std::collections::BTreeSet;

pub const PQ_RECEIVER_BYTES: usize = 33;
pub const PQ_RECEIVERS_MAX: usize = 65_536;

pub const TC_P2PKH: u32 = 0x00;
pub const TC_P2SH: u32 = 0x01;
pub const TC_SAPLING: u32 = 0x02;
pub const TC_ORCHARD: u32 = 0x03;
pub const TC_PQ_FORMAT_0: u32 = 0x04;
pub const METADATA_MIN: u32 = 0xc0;
pub const METADATA_MAX: u32 = 0xfc;
pub const MAX_COMPACT_SIZE: u32 = 0x0200_0000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RevisionOracle {
    R0,
    R2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContainerKind {
    Address,
    Ufvk,
    UivkWithPq, // common#834 (stacked on #816)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PqImportOutcome {
    Unchanged,
    Extended { added: usize },
    Conflict { index: usize },
}

/// Clean-room validation of raw bytes for a `PqReceivers` list:
/// 1..=65,536 distinct 33-byte entries.
pub fn validate_pq_receivers_bytes(data: &[u8]) -> bool {
    if data.is_empty() || data.len() % PQ_RECEIVER_BYTES != 0 {
        return false;
    }
    let count = data.len() / PQ_RECEIVER_BYTES;
    if count > PQ_RECEIVERS_MAX {
        return false;
    }
    let mut seen = BTreeSet::new();
    for chunk in data.chunks_exact(PQ_RECEIVER_BYTES) {
        if !seen.insert(chunk) {
            return false;
        }
    }
    true
}

/// Clean-room oracle for `PqReceivers::import_update(held, imported)`.
pub fn classify_pq_import(held: &[[u8; 33]], imported: &[[u8; 33]]) -> PqImportOutcome {
    for (idx, (h, n)) in held.iter().zip(imported.iter()).enumerate() {
        if h != n {
            return PqImportOutcome::Conflict { index: idx };
        }
    }
    if imported.len() <= held.len() {
        PqImportOutcome::Unchanged
    } else {
        PqImportOutcome::Extended {
            added: imported.len() - held.len(),
        }
    }
}

/// Expected validity of a unified address item list `(typecode, payload)` under `common#833/#848`.
pub fn expected_address_items_valid(
    revision: RevisionOracle,
    items: &[(u32, &[u8])],
) -> bool {
    if items.is_empty() {
        return false;
    }
    let mut seen = BTreeSet::new();
    let mut has_p2pkh = false;
    let mut has_p2sh = false;
    let mut has_sapling = false;
    let mut has_pq = false;
    let mut only_transparent = true;

    for &(tc, payload) in items {
        if tc > MAX_COMPACT_SIZE {
            return false;
        }
        // Metadata typecodes cannot identify a receiver (#848).
        if (METADATA_MIN..=METADATA_MAX).contains(&tc) {
            return false;
        }
        if !seen.insert(tc) {
            return false;
        }
        // Known typecode payload length validation (#848 applies even to opaque Receiver::Unknown).
        match tc {
            TC_P2PKH => {
                if payload.len() != 20 {
                    return false;
                }
                has_p2pkh = true;
            }
            TC_P2SH => {
                if payload.len() != 20 {
                    return false;
                }
                has_p2sh = true;
            }
            TC_SAPLING => {
                if payload.len() != 43 {
                    return false;
                }
                has_sapling = true;
                only_transparent = false;
            }
            TC_ORCHARD => {
                if payload.len() != 43 {
                    return false;
                }
                only_transparent = false;
            }
            TC_PQ_FORMAT_0 => {
                if payload.len() != 33 {
                    return false;
                }
                if revision == RevisionOracle::R0 {
                    return false;
                }
                has_pq = true;
            }
            _ => {
                // Unknown data receiver: non-transparent, allowed alongside PQ in R2.
                only_transparent = false;
            }
        }
    }
    if has_p2pkh && has_p2sh {
        return false;
    }
    if has_pq && (has_p2pkh || has_p2sh || has_sapling) {
        return false;
    }
    if revision == RevisionOracle::R0 && only_transparent {
        return false;
    }
    // ZIP 316 + F4Jumble (f4jumble 0.1.2): raw TLV bytes + 16B HRP padding must be in 38..=4_194_368.
    let compact_len = |n: usize| -> usize {
        if n < 0xfd {
            1
        } else if n <= 0xffff {
            3
        } else if n <= 0xffff_ffff {
            5
        } else {
            9
        }
    };
    let raw_len: usize = items
        .iter()
        .map(|(tc, p)| compact_len(*tc as usize) + compact_len(p.len()) + p.len())
        .sum();
    let padded_len = raw_len + 16;
    if !(38..=4_194_368).contains(&padded_len) {
        return false;
    }
    true
}

/// Clean-room rule for `(format, scheme)` defined at height (`common#831` / `zakura#2938`).
pub const fn expected_pq_pair_defined_at(
    format: u8,
    scheme: u8,
    nu8_active: bool,
) -> bool {
    format == 0 && scheme == 1 && nu8_active
}
