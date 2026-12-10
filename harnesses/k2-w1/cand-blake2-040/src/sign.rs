include!(concat!(env!("OUT_DIR"), "/sign_body.rs"));

// === Fuzz-only inspection, mutation, and erasure-probe bridge (outside production API) ===

use crate::params::{FORS_PROOF_BYTES, WOTS_BYTES};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyCorruption {
    Mode,
    SkSeed { byte: usize, bit: u8 },
    SkPrf { byte: usize, bit: u8 },
    HashesPkSeed { byte: usize, bit: u8 },
    HashesShortState { seed_xor: u8 },
    HashesLongState { seed_xor: u8 },
    PublicKey { byte: usize, bit: u8 },
    KeyDigest { byte: usize, bit: u8 },
    TopTreeNode { level: usize, idx: usize, byte: usize, bit: u8 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MidSignPoint {
    AfterPreCheck,
    BetweenPasses,
    BeforeFinalChecks,
    AfterReleaseBeforeFinalCheck,
}

fn fuzz_to_signature(out: &[u8]) -> [u8; SIGNATURE_BYTES] {
    out.try_into().expect("the fields add up to a signature")
}

/// Derives `(SK.seed, SK.prf)` verbatim from `(first_secret, second_secret, mode)` so
/// `key-7` erasure tests can scan freed memory for all derived secret seeds.
pub fn fuzz_derive_secrets(first: &Node, second: &Node, mode: KeyMode) -> (Node, Node) {
    #[cfg(feature = "bonsai-pr23")]
    let (sk_seed, sk_prf) = derive_secrets(&joined_secret(first, second), mode);
    #[cfg(not(feature = "bonsai-pr23"))]
    let (sk_seed, sk_prf) = derive_secrets(first, second, mode);
    (*sk_seed, *sk_prf)
}

/// bonsai#23 (with #49) takes one 40-byte secret. Its key is `first || second`, the same
/// BLAKE2b key the two-input signer used, so the pools keep their two-half seeds.
#[cfg(feature = "bonsai-pr23")]
fn joined_secret(first: &Node, second: &Node) -> [u8; 2 * N] {
    let mut secret = [0; 2 * N];
    secret[..N].copy_from_slice(first);
    secret[N..].copy_from_slice(second);
    secret
}

/// Extracts the 4-byte one-time counter for `layer` (`0..3`) from a complete signature.
pub fn fuzz_layer_counter(sig: &[u8; SIGNATURE_BYTES], layer: usize) -> u32 {
    let mut at = N + FORS_TREES * FORS_PROOF_BYTES;
    for l in 0..layer {
        at += WOTS_BYTES + HEIGHTS[l] * N;
    }
    u32::from_be_bytes(sig[at..at + 4].try_into().unwrap())
}

impl SigningKey {
    /// bonsai#23's `from_seed` behind the two-half signature the targets call.
    #[cfg(feature = "bonsai-pr23")]
    pub fn from_seeds(
        mode: KeyMode,
        first_secret: Node,
        second_secret: Node,
        pk_seed: Node,
    ) -> Result<Self, SignError> {
        Self::from_seed(mode, joined_secret(&first_secret, &second_secret), pk_seed)
    }

    /// One unchecked build: bonsai#23 keeps `build` test-only, so derive and build directly.
    fn fuzz_build_once(
        mode: KeyMode,
        first_secret: &Node,
        second_secret: &Node,
        pk_seed: Node,
        workers: usize,
    ) -> Self {
        #[cfg(feature = "bonsai-pr23")]
        {
            let (seed, prf) = derive_secrets(&joined_secret(first_secret, second_secret), mode);
            Self::build_derived(mode, &seed, &prf, pk_seed, workers, &mut Stopwatch::off()).0
        }
        #[cfg(not(feature = "bonsai-pr23"))]
        {
            Self::build(mode, first_secret, second_secret, pk_seed, workers)
        }
    }

    /// Builds the key once without the second-build comparison (internal crate path, for
    /// single-pass fault site recording and parity/negative-control testing).
    pub fn fuzz_from_seeds_once(
        mode: KeyMode,
        first_secret: Node,
        second_secret: Node,
        pk_seed: Node,
    ) -> Self {
        Self::fuzz_build_once(mode, &first_secret, &second_secret, pk_seed, default_workers())
    }

    /// Builds the key once with an explicit worker count cap (avoids sancov 8-bit counter
    /// false-sharing across 16-24 cores during one-time 65,536-leaf Custody fixture setup).
    pub fn fuzz_from_seeds_once_workers(
        mode: KeyMode,
        first_secret: Node,
        second_secret: Node,
        pk_seed: Node,
        workers: usize,
    ) -> Self {
        Self::fuzz_build_once(mode, &first_secret, &second_secret, pk_seed, workers.max(1))
    }

    /// Computes one unchecked signature pass (internal crate path, for single-pass fault site
    /// recording, parity checks, and negative controls).
    pub fn fuzz_sign_once(&self, message: &[u8]) -> Result<[u8; SIGNATURE_BYTES], SignError> {
        let mut trace = SignTrace::default();
        let out = self.sign_choosing(message, honest_counter, &mut Stopwatch::off(), &mut trace)?;
        Ok(fuzz_to_signature(&out[..]))
    }

    pub fn fuzz_clone_for_mutation(&self) -> Self {
        Self {
            mode: self.mode,
            sk_seed: boxed(&self.sk_seed),
            sk_prf: boxed(&self.sk_prf),
            public_key: self.public_key,
            hashes: Hashes::new(&self.hashes.pk_seed),
            top: self.top.clone(),
            key_digest: self.key_digest,
        }
    }

    pub fn fuzz_sign_with(
        &self,
        message: &[u8],
        sum_ok: impl Fn(usize, bool, u32) -> bool,
    ) -> [u8; SIGNATURE_BYTES] {
        let mut trace = SignTrace::default();
        let out = self
            .sign_choosing(message, sum_ok, &mut Stopwatch::off(), &mut trace)
            .unwrap_or_else(|e| panic!("{e}"));
        fuzz_to_signature(&out[..])
    }

    pub fn fuzz_check_key_material(&self) -> Result<(), SignError> {
        self.check_key_material()
    }

    /// Executes the exact post-pass release checks of the pinned `SigningKey::sign`
    /// (`first == second`, then `check_signature_for_release` = `verify` + `smallest_counters` +
    /// `tap!(CanonicalCounters)` and the second `check_key_material`, in the pin's order:
    /// `evan/fuzz-fixes-checked` checks the key material before verification, bonsai#23 after).
    pub fn fuzz_check_release_pair(
        &self,
        message: &[u8],
        first: &[u8],
        second: &[u8],
    ) -> Result<[u8; SIGNATURE_BYTES], SignError> {
        if first != second {
            return Err(SignError::Mismatch);
        }
        #[cfg(not(feature = "bonsai-pr23"))]
        self.check_key_material()?;
        let signature: &[u8; SIGNATURE_BYTES] = first
            .try_into()
            .map_err(|_| SignError::DoesNotVerify)?;
        check_signature_for_release(&self.public_key, message, signature)?;
        #[cfg(feature = "bonsai-pr23")]
        self.check_key_material()?;
        Ok(*signature)
    }

    pub fn fuzz_top_levels(&self) -> &[Vec<Node>] {
        &self.top
    }

    pub fn fuzz_top_path_for_leaf(&self, top_leaf: u32) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEIGHTS[TOP_LAYER] * N);
        for node in sibling_path(&self.top, top_leaf).expect("top_leaf within live top tree") {
            out.extend_from_slice(node);
        }
        out
    }

    /// Negative-control helper (NEVER part of production API): exposes `count` qualifying
    /// WOTS+C counters for `(layer, position_index, node)` to prove multi-counter chain-frontier
    /// forgery on `zpq-blake2-160 0.3.0`.
    pub fn fuzz_wots_expose_multi_counters(
        &self,
        layer: usize,
        position_index: u32,
        node: &Node,
        count: usize,
    ) -> Vec<(u32, [u32; WOTS_CHAINS], [Node; WOTS_CHAINS])> {
        let key = Position::new(layer, position_index);
        let search = wots::DigitSearch::new(&self.hashes.pk_seed, key, node);
        let mut out = Vec::with_capacity(count);
        for ctr in 0u32..=u32::MAX {
            let cb = ctr.to_be_bytes();
            let (clear, sum, words) = search.try_counter(&cb);
            if clear && sum == WOTS_DIGIT_SUM {
                let digits = wots::digits_from_words(&words);
                let chains =
                    core::array::from_fn(|c| *self.secret_chain(key, c, digits[c]));
                out.push((ctr, digits, chains));
                if out.len() == count {
                    break;
                }
            }
        }
        out
    }

    /// Negative-control helper (NEVER part of production API): exposes the smallest qualifying
    /// WOTS+C signature for an arbitrary wrong `node` at `(layer, position_index)` to prove
    /// wrong-node tree-grafting chain-frontier forgery on `zpq-blake2-160 0.3.0`.
    pub fn fuzz_wots_expose_node(
        &self,
        layer: usize,
        position_index: u32,
        node: &Node,
    ) -> (u32, [u32; WOTS_CHAINS], [Node; WOTS_CHAINS]) {
        self.fuzz_wots_expose_multi_counters(layer, position_index, node, 1)
            .pop()
            .expect("qualifying counter")
    }

    pub fn fuzz_randomizer_counter(&self, message: &[u8]) -> Result<u32, SignError> {
        let (_, _, tries) = self.randomizer(message)?;
        Ok(tries - 1)
    }

    pub fn fuzz_corrupt_field(&mut self, corruption: KeyCorruption) {
        match corruption {
            KeyCorruption::Mode => {
                self.mode = match self.mode {
                    KeyMode::Regular => KeyMode::Custody,
                    KeyMode::Custody => KeyMode::Regular,
                };
            }
            KeyCorruption::SkSeed { byte, bit } => {
                self.sk_seed[byte % N] ^= 1u8 << (bit & 7);
            }
            KeyCorruption::SkPrf { byte, bit } => {
                self.sk_prf[byte % N] ^= 1u8 << (bit & 7);
            }
            KeyCorruption::HashesPkSeed { byte, bit } => {
                self.hashes.pk_seed[byte % N] ^= 1u8 << (bit & 7);
            }
            KeyCorruption::HashesShortState { seed_xor } => {
                let mut alt = self.hashes.pk_seed;
                alt[0] ^= seed_xor | 1;
                let other = Hashes::new(&alt);
                self.hashes.take_states(&other, true, false);
            }
            KeyCorruption::HashesLongState { seed_xor } => {
                let mut alt = self.hashes.pk_seed;
                alt[0] ^= seed_xor | 1;
                let other = Hashes::new(&alt);
                self.hashes.take_states(&other, false, true);
            }
            KeyCorruption::PublicKey { byte, bit } => {
                self.public_key[byte % PUBLIC_KEY_BYTES] ^= 1u8 << (bit & 7);
            }
            KeyCorruption::KeyDigest { byte, bit } => {
                #[cfg(feature = "bonsai-pr23")]
                {
                    self.key_digest[(byte / 64) % 2][byte % 64] ^= 1u8 << (bit & 7);
                }
                #[cfg(not(feature = "bonsai-pr23"))]
                {
                    self.key_digest[byte % 32] ^= 1u8 << (bit & 7);
                }
            }
            KeyCorruption::TopTreeNode {
                level,
                idx,
                byte,
                bit,
            } => {
                if !self.top.is_empty() {
                    let lv = level % self.top.len();
                    if !self.top[lv].is_empty() {
                        let i = idx % self.top[lv].len();
                        self.top[lv][i][byte % N] ^= 1u8 << (bit & 7);
                    }
                }
            }
        }
    }

    /// Executes the exact steps of the pinned `SigningKey::sign` while injecting `corruption` at
    /// `when`. `evan/fuzz-fixes-checked` runs the second key-material check before verification
    /// (FF-BONSAI-04's order fix), so there `AfterReleaseBeforeFinalCheck` falls between the
    /// comparison and that check. bonsai#23 checks after verification, as `7cc87e8` did.
    pub fn fuzz_sign_checked_midsign(
        &mut self,
        message: &[u8],
        when: MidSignPoint,
        corruption: KeyCorruption,
    ) -> Result<[u8; SIGNATURE_BYTES], SignError> {
        self.check_key_material()?;
        if when == MidSignPoint::AfterPreCheck {
            self.fuzz_corrupt_field(corruption);
        }
        let mut trace = SignTrace::default();
        let first =
            self.sign_choosing(message, honest_counter, &mut Stopwatch::off(), &mut trace)?;
        if when == MidSignPoint::BetweenPasses {
            self.fuzz_corrupt_field(corruption);
        }
        let second =
            self.sign_choosing(message, honest_counter, &mut Stopwatch::off(), &mut trace)?;
        if when == MidSignPoint::BeforeFinalChecks {
            self.fuzz_corrupt_field(corruption);
        }
        if first != second {
            return Err(SignError::Mismatch);
        }
        #[cfg(not(feature = "bonsai-pr23"))]
        {
            if when == MidSignPoint::AfterReleaseBeforeFinalCheck {
                self.fuzz_corrupt_field(corruption);
            }
            self.check_key_material()?;
        }
        let signature: &[u8; SIGNATURE_BYTES] = first
            .as_slice()
            .try_into()
            .map_err(|_| SignError::DoesNotVerify)?;
        check_signature_for_release(&self.public_key, message, signature)?;
        #[cfg(feature = "bonsai-pr23")]
        {
            if when == MidSignPoint::AfterReleaseBeforeFinalCheck {
                self.fuzz_corrupt_field(corruption);
            }
            self.check_key_material()?;
        }
        Ok(*signature)
    }
}
