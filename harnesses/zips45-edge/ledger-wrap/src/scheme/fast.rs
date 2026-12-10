//! Portable x86_64 host substitute for ARM Thumb `rounds.S` in `bonsai.tf-pin/ledger/src/scheme/fast.rs`
//! (bonsai main: `Short::hash` takes F's 20-byte or H's 40-byte value, BLAKE2s parents since #46).
//! Computes the exact RFC 7693 BLAKE2s-256 truncated to 20 bytes over `seed || [0; 44] || address || value`.
use blake2::{
    digest::{consts::U32, core_api::UpdateCore},
    Blake2s256, Blake2sCore, Digest,
};

pub(super) struct Short(Blake2sCore<U32>);

impl Short {
    pub(super) fn thumb(seed: &[u8; 20]) -> Self {
        let mut block = [0u8; 64];
        block[..20].copy_from_slice(seed);
        let mut core = Blake2sCore::<U32>::default();
        core.update_blocks(&[block.into()]);
        Self(core)
    }

    pub(super) fn hash(&self, address: &[u8; 22], value: &[u8]) -> [u8; 20] {
        let digest = Blake2s256::from_core(self.0.clone())
            .chain_update(address)
            .chain_update(value)
            .finalize();
        digest[..20].try_into().unwrap()
    }
}
