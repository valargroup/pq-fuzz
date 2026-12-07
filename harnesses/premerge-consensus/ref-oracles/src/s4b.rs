//! Clean-room ZIP 248 + S.4b (common#829 / zakura#2935) sighash oracle.
//!
//! Implements S.1..S.4b..S.7 directly from the specification with only `blake2b_simd`.

use blake2b_simd::{Params, State};

const SIGHASH_V7_PERSONALIZATION: &[u8; 16] = b"ZcashSigHash_v7_";
const AMOUNTS_PERSONALIZATION: &[u8; 16] = b"ZTxTrAmountsHash";
const SCRIPTS_PERSONALIZATION: &[u8; 16] = b"ZTxTrScriptsHash";
const PQ_SPENT_OUTPUTS_PERSONALIZATION: &[u8; 16] = b"ZTxPqSpentOutHsh";
const PQ_SIGNATURE_CONTEXT_TAG: &[u8; 16] = b"ZTxPqSigContext_";

pub const SIGHASH_VARIANT_0: u8 = 0;

/// BLAKE2b-256("ZTxPqSpentOutHsh", []) — empty PQ spent-outputs digest.
pub const EMPTY_PQ_SPENT_OUTPUTS_DIGEST: [u8; 32] = [
    0xa7, 0x5c, 0xa9, 0xc4, 0xc2, 0x9a, 0x38, 0x76, 0x5c, 0xe3, 0x7e, 0xea, 0xe1, 0x66, 0x02,
    0xda, 0xa6, 0x50, 0xc1, 0xb1, 0xe8, 0x9c, 0x2b, 0x08, 0x37, 0x36, 0x02, 0x76, 0x1d, 0xa3,
    0x7a, 0xa9,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BundleId {
    pub bundle_type: u64,
    pub variant: u64,
}

impl BundleId {
    pub const TRANSPARENT: Self = Self {
        bundle_type: 0,
        variant: 0,
    };
    pub const SAPLING: Self = Self {
        bundle_type: 2,
        variant: 0,
    };
    pub const ORCHARD: Self = Self {
        bundle_type: 3,
        variant: 0,
    };
    pub const IRONWOOD: Self = Self {
        bundle_type: 4,
        variant: 0,
    };
}

#[derive(Clone, Debug)]
pub struct LegacySpentCoin {
    pub value: u64,
    pub script_pubkey: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct LegacyInputMeta {
    pub prevout_txid: [u8; 32],
    pub prevout_index: u32,
    pub sequence: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PqSpentCoin {
    pub value: u64,
    pub format: u8,
    pub scheme: u8,
    pub commitment: [u8; 32],
}

#[derive(Clone, Copy, Debug)]
pub struct PqInputMeta {
    pub prevout_txid: [u8; 32],
    pub prevout_index: u32,
    pub sequence: u32,
}

fn b2b(personal: &[u8; 16]) -> State {
    Params::new().hash_length(32).personal(personal).to_state()
}

pub fn write_compact_size(out: &mut Vec<u8>, n: u64) {
    if n < 0xfd {
        out.push(n as u8);
    } else if n <= 0xffff {
        out.push(0xfd);
        out.extend_from_slice(&(n as u16).to_le_bytes());
    } else if n <= 0xffff_ffff {
        out.push(0xfe);
        out.extend_from_slice(&(n as u32).to_le_bytes());
    } else {
        out.push(0xff);
        out.extend_from_slice(&n.to_le_bytes());
    }
}

fn write_bundle_id(state: &mut State, id: BundleId) {
    let mut buf = Vec::with_capacity(18);
    write_compact_size(&mut buf, id.bundle_type);
    write_compact_size(&mut buf, id.variant);
    state.update(&buf);
}

fn encode_pq_coin(coin: &PqSpentCoin) -> [u8; 42] {
    let mut out = [0u8; 42];
    out[0..8].copy_from_slice(&coin.value.to_le_bytes());
    out[8] = coin.format;
    out[9] = coin.scheme;
    out[10..42].copy_from_slice(&coin.commitment);
    out
}

/// S.3: amounts_sig_digest (no length prefix; raw 8-byte LE values).
pub fn amounts_sig_digest(spent: &[LegacySpentCoin]) -> [u8; 32] {
    let mut h = b2b(AMOUNTS_PERSONALIZATION);
    for c in spent {
        h.update(&c.value.to_le_bytes());
    }
    h.finalize().as_bytes().try_into().unwrap()
}

/// S.4: scriptpubkeys_sig_digest (no count prefix; each script is compactSize-prefixed).
pub fn scriptpubkeys_sig_digest(spent: &[LegacySpentCoin]) -> [u8; 32] {
    let mut h = b2b(SCRIPTS_PERSONALIZATION);
    let mut buf = Vec::new();
    for c in spent {
        buf.clear();
        write_compact_size(&mut buf, c.script_pubkey.len() as u64);
        buf.extend_from_slice(&c.script_pubkey);
        h.update(&buf);
    }
    h.finalize().as_bytes().try_into().unwrap()
}

/// S.4b: pq_spent_outputs_digest (no count prefix; raw 42-byte PQ coin encodings).
pub fn pq_spent_outputs_digest(pq_spent: &[PqSpentCoin]) -> [u8; 32] {
    let mut h = b2b(PQ_SPENT_OUTPUTS_PERSONALIZATION);
    for c in pq_spent {
        h.update(&encode_pq_coin(c));
    }
    h.finalize().as_bytes().try_into().unwrap()
}

#[derive(Clone)]
pub struct V7SighashOracle {
    prefix: State,
}

impl V7SighashOracle {
    pub fn new(
        txid: [u8; 32],
        legacy_spent: &[LegacySpentCoin],
        pq_spent: &[PqSpentCoin],
    ) -> Self {
        let mut h = b2b(SIGHASH_V7_PERSONALIZATION);
        h.update(&[SIGHASH_VARIANT_0]);
        h.update(&txid);
        h.update(&amounts_sig_digest(legacy_spent));
        h.update(&scriptpubkeys_sig_digest(legacy_spent));
        h.update(&pq_spent_outputs_digest(pq_spent));
        Self { prefix: h }
    }

    fn finish(&self, bundle: BundleId, context: &[u8]) -> [u8; 32] {
        let mut h = self.prefix.clone();
        write_bundle_id(&mut h, bundle);
        h.update(context);
        h.finalize().as_bytes().try_into().unwrap()
    }

    /// Legacy transparent input sighash (only SIGHASH_ALL = 0x01 is valid).
    pub fn legacy_sighash(
        &self,
        hash_type: u8,
        input: &LegacyInputMeta,
        spent: &LegacySpentCoin,
        index: usize,
    ) -> Option<[u8; 32]> {
        if hash_type != 0x01 {
            return None;
        }
        let idx = u16::try_from(index).ok()?;
        let mut ctx = Vec::with_capacity(64 + spent.script_pubkey.len());
        ctx.extend_from_slice(&input.prevout_txid);
        ctx.extend_from_slice(&input.prevout_index.to_le_bytes());
        ctx.extend_from_slice(&spent.value.to_le_bytes());
        write_compact_size(&mut ctx, spent.script_pubkey.len() as u64);
        ctx.extend_from_slice(&spent.script_pubkey);
        ctx.extend_from_slice(&input.sequence.to_le_bytes());
        ctx.extend_from_slice(&idx.to_le_bytes());
        Some(self.finish(BundleId::TRANSPARENT, &ctx))
    }

    /// PQ input sighash: exact 100-byte context (P.2 removed; S.4b is in the shared prefix).
    pub fn pq_sighash(
        &self,
        input: &PqInputMeta,
        spent: &PqSpentCoin,
        index: usize,
    ) -> Option<[u8; 32]> {
        let idx = u16::try_from(index).ok()?;
        let mut ctx = [0u8; 100];
        ctx[0..16].copy_from_slice(PQ_SIGNATURE_CONTEXT_TAG);
        ctx[16..48].copy_from_slice(&input.prevout_txid);
        ctx[48..52].copy_from_slice(&input.prevout_index.to_le_bytes());
        ctx[52..94].copy_from_slice(&encode_pq_coin(spent));
        ctx[94..98].copy_from_slice(&input.sequence.to_le_bytes());
        ctx[98..100].copy_from_slice(&idx.to_le_bytes());
        Some(self.finish(BundleId::TRANSPARENT, &ctx))
    }

    pub fn shielded_spend_auth(&self, bundle: BundleId, index: usize) -> Option<[u8; 32]> {
        let idx = u16::try_from(index).ok()?;
        Some(self.finish(bundle, &idx.to_le_bytes()))
    }

    pub fn shielded_binding(&self, bundle: BundleId) -> [u8; 32] {
        self.finish(bundle, &[])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_pq_digest_matches_spec_constant() {
        assert_eq!(pq_spent_outputs_digest(&[]), EMPTY_PQ_SPENT_OUTPUTS_DIGEST);
    }
}
