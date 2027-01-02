//! Keys and scripts the builders sign with.
//!
//! The PQ key, push and unlock helpers copy Zakura `main`'s pqnet-smoke
//! (`crates/zakura-utils/src/bin/pqnet-smoke/main.rs` and `cases.rs`), because that crate is
//! a binary and exports nothing.

use sha2::{Digest, Sha256};
use zakura_chain::transparent::{PqLock, PqParameters, Script};
use zcash_transparent::pq::{bonsai, output, single_key, ParameterSet};

use super::{Error, Result};

/// `OP_0`, which pushes an empty item.
pub const OP_0: u8 = 0x00;
/// `OP_TRUE`, which pushes 1.
pub const OP_TRUE: u8 = 0x51;
/// `OP_DUP`.
pub const OP_DUP: u8 = 0x76;
/// `OP_HASH160`.
pub const OP_HASH160: u8 = 0xa9;
/// `OP_EQUAL`.
pub const OP_EQUAL: u8 = 0x87;
/// `OP_EQUALVERIFY`.
pub const OP_EQUALVERIFY: u8 = 0x88;
/// `OP_CHECKSIG`.
pub const OP_CHECKSIG: u8 = 0xac;
/// `OP_CHECKMULTISIG`.
pub const OP_CHECKMULTISIG: u8 = 0xae;
/// `OP_RETURN`.
pub const OP_RETURN: u8 = 0x6a;
/// `OP_CHECKPQSIG`.
pub const OP_CHECKPQSIG: u8 = zcash_script::pq::OP_CHECKPQSIG;
/// `OP_CHECKPQSIGADD`.
pub const OP_CHECKPQSIGADD: u8 = zcash_script::pq::OP_CHECKPQSIGADD;
/// `OP_NUMEQUAL`, which ends a k-of-n PQ body.
pub const OP_NUMEQUAL: u8 = 0x9c;

/// The one-byte redeem script `OP_TRUE`, which pqnet's coinbase pays through P2SH.
pub const OP_TRUE_REDEEM: [u8; 1] = [OP_TRUE];
/// The unlock script that spends an `OP_TRUE` P2SH output: a push of the redeem script.
pub const OP_TRUE_UNLOCK: [u8; 2] = [0x01, OP_TRUE];

/// RIPEMD-160 of SHA-256.
pub fn hash160(bytes: &[u8]) -> [u8; 20] {
    use ripemd::Ripemd160;
    let sha = Sha256::digest(bytes);
    Ripemd160::digest(sha).into()
}

/// `OP_DUP OP_HASH160 <hash> OP_EQUALVERIFY OP_CHECKSIG`.
pub fn p2pkh(hash: [u8; 20]) -> Vec<u8> {
    let mut script = vec![OP_DUP, OP_HASH160, 20];
    script.extend(hash);
    script.extend([OP_EQUALVERIFY, OP_CHECKSIG]);
    script
}

/// `OP_HASH160 <hash> OP_EQUAL`.
pub fn p2sh(redeem: &[u8]) -> Vec<u8> {
    let mut script = vec![OP_HASH160, 20];
    script.extend(hash160(redeem));
    script.push(OP_EQUAL);
    script
}

/// The P2SH script that pays the `OP_TRUE` redeem script, as pqnet's coinbase does.
pub fn op_true_p2sh() -> Script {
    Script::new(&p2sh(&OP_TRUE_REDEEM))
}

/// Bare `k`-of-`n` `CHECKMULTISIG` over `keys`.
pub fn multisig(k: u8, keys: &[LegacyKey]) -> Vec<u8> {
    assert!((1..=16).contains(&k) && usize::from(k) <= keys.len() && keys.len() <= 16);
    let mut script = vec![0x50 + k];
    for key in keys {
        script.extend(push(&key.public_key()));
    }
    script.push(0x50 + u8::try_from(keys.len()).expect("at most 16 keys"));
    script.push(OP_CHECKMULTISIG);
    script
}

/// Pushes `bytes` with the shortest opcode that carries them. One-byte values from 1 to 16
/// use `OP_1` to `OP_16`, `0x81` uses `OP_1NEGATE`, and the empty value `OP_0`.
pub fn push(bytes: &[u8]) -> Vec<u8> {
    match bytes {
        [] => return vec![OP_0],
        [n @ 1..=16] => return vec![0x50 + n],
        [0x81] => return vec![0x4f],
        _ => {}
    }
    let mut encoded = match bytes.len() {
        length @ 1..=0x4b => vec![u8::try_from(length).expect("matched range fits in u8")],
        length @ 0x4c..=0xff => vec![0x4c, u8::try_from(length).expect("fits in u8")],
        length => {
            let mut prefix = vec![0x4d];
            prefix.extend(
                u16::try_from(length)
                    .expect("pushed values are shorter than 64 KiB")
                    .to_le_bytes(),
            );
            prefix
        }
    };
    encoded.extend(bytes);
    encoded
}

/// A PQ input script: the arguments with slot 1 on top of the stack, so pushed last, then
/// a push of the body (pqnet-smoke `unlock`).
pub fn pq_unlock(args: &[Vec<u8>], body: &[u8]) -> Vec<u8> {
    let mut script = Vec::new();
    for arg in args.iter().rev() {
        script.extend(push(arg));
    }
    script.extend(push(body));
    script
}

/// A Bonsai signing key (pqnet-smoke `PqKey`), with its seed so the Common builder can
/// take its own copy.
pub struct PqKey(bonsai::SigningKey, [u8; bonsai::SEED_BYTES]);

impl PqKey {
    /// The regular-mode key whose seed is `seed`'s little-endian bytes, repeated.
    pub fn from_seed(seed: u64) -> Self {
        let mut bytes = [0; bonsai::SEED_BYTES];
        for (byte, seed_byte) in bytes.iter_mut().zip(seed.to_le_bytes().iter().cycle()) {
            *byte = *seed_byte;
        }
        Self(
            bonsai::SigningKey::from_seed(bonsai::KeyMode::Regular, &bytes),
            bytes,
        )
    }

    /// A copy of the Common signing key, for the Common builder.
    pub fn signing_key(&self) -> bonsai::SigningKey {
        bonsai::SigningKey::from_seed(bonsai::KeyMode::Regular, &self.1)
    }

    /// The public key bytes.
    pub fn public_key(&self) -> Vec<u8> {
        self.0.public_key().to_vec()
    }

    /// The canonical single-key body `<pk> OP_CHECKPQSIG`.
    pub fn single_body(&self) -> Result<Vec<u8>> {
        Ok(single_key::body(ParameterSet::Bonsai, &self.public_key())
            .map_err(|e| Error::new(format!("building the single-key PQ script: {e:?}")))?
            .0)
    }

    /// The signature of `digest` under the fixed signing context, without a hash type byte.
    pub fn sign(&self, digest: &[u8]) -> Result<Vec<u8>> {
        self.0
            .sign(digest, output::SIGNING_CONTEXT)
            .map_err(|e| Error::new(format!("signing a PQ input: {e:?}")))
    }
}

/// The lock that commits to `body` (pqnet-smoke `lock_for`).
pub fn pq_lock(body: &[u8]) -> PqLock {
    PqLock {
        parameters: PqParameters::Bonsai,
        commitment: output::commitment_to(body),
    }
}

/// A secp256k1 key for legacy inputs.
pub struct LegacyKey(secp256k1::SecretKey);

impl LegacyKey {
    /// The key whose secret is 32 copies of a byte derived from `seed`.
    pub fn from_seed(seed: u8) -> Self {
        let mut secret: [u8; 32] = Sha256::digest([b'n', b'u', b'8', b'x', seed]).into();
        // Every SHA-256 output below the group order is a valid key; the chance that one is
        // not is about 2^-128.
        secret[0] &= 0x7f;
        Self(secp256k1::SecretKey::from_secret_bytes(secret).expect("below the group order"))
    }

    /// The secret key, for the Common builder.
    pub fn secret(&self) -> secp256k1::SecretKey {
        self.0
    }

    /// The compressed public key.
    pub fn pubkey(&self) -> secp256k1::PublicKey {
        secp256k1::PublicKey::from_secret_key(&self.0)
    }

    /// The compressed public key bytes.
    pub fn public_key(&self) -> Vec<u8> {
        self.pubkey().serialize().to_vec()
    }

    /// `OP_DUP OP_HASH160 <hash160(pk)> OP_EQUALVERIFY OP_CHECKSIG`.
    pub fn p2pkh(&self) -> Vec<u8> {
        p2pkh(hash160(&self.public_key()))
    }

    /// A DER signature of `sighash` followed by the hash type byte.
    pub fn sign(&self, sighash: &[u8; 32], hash_type: u8) -> Vec<u8> {
        let message = secp256k1::Message::from_digest(*sighash);
        let mut signature = secp256k1::ecdsa::sign(message, &self.0)
            .serialize_der()
            .to_vec();
        signature.push(hash_type);
        signature
    }
}
