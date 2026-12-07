include!(concat!(env!("OUT_DIR"), "/sign_body.rs"));

// === Fuzz-only inspection, mutation, and attack-oracle bridge (outside production API) ===

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyCorruption {
    Mode,
    SkSeed { byte: usize, bit: u8 },
    SkPrf { byte: usize, bit: u8 },
    HashesPkSeed { byte: usize, bit: u8 },
    PublicKey { byte: usize, bit: u8 },
    TopTreeNode { level: usize, idx: usize, byte: usize, bit: u8 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MidSignPoint {
    AfterPreCheck,
    BetweenPasses,
    BeforeReleaseCheck,
}

pub fn fuzz_derive_key_material(
    secret: SecretKeyMaterial,
    mode: KeyMode,
) -> ([u8; N], [u8; N], [u8; N]) {
    derive_key_material(secret, mode)
}

impl SigningKey {
    pub fn fuzz_from_secret_unchecked(mode: KeyMode, secret: SecretKeyMaterial) -> Self {
        Self::from_secret(mode, secret)
    }

    pub fn fuzz_clone_for_mutation(&self) -> Self {
        Self {
            mode: self.mode,
            sk_seed: self.sk_seed,
            sk_prf: self.sk_prf,
            public_key: self.public_key,
            hashes: Hashes::<Signer>::new(&self.hashes.pk_seed),
            top: self.top.clone(),
            key_digest: self.key_digest,
        }
    }

    pub fn fuzz_sign_unchecked(&self, message: &[u8]) -> [u8; SIGNATURE_BYTES] {
        let mut trace = SignTrace::default();
        self.sign_choosing(message, honest_counter, &mut Stopwatch::off(), &mut trace)
            .unwrap_or_else(|e| panic!("{e}"))
    }

    pub fn fuzz_sign_with(
        &self,
        message: &[u8],
        sum_ok: impl Fn(usize, bool, u32) -> bool,
    ) -> [u8; SIGNATURE_BYTES] {
        let mut trace = SignTrace::default();
        self.sign_choosing(message, sum_ok, &mut Stopwatch::off(), &mut trace)
            .unwrap_or_else(|e| panic!("{e}"))
    }

    pub fn fuzz_check_release(
        &self,
        message: &[u8],
        first: [u8; SIGNATURE_BYTES],
        second: [u8; SIGNATURE_BYTES],
    ) -> Result<[u8; SIGNATURE_BYTES], SignError> {
        self.check_release(message, first, second)
    }

    pub fn fuzz_check_key_material(&self) -> Result<(), SignError> {
        self.check_key_material()
    }

    pub fn fuzz_top_levels(&self) -> &[Vec<[u8; N]>] {
        &self.top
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
            KeyCorruption::PublicKey { byte, bit } => {
                self.public_key[byte % PUBLIC_KEY_BYTES] ^= 1u8 << (bit & 7);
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

    /// Executes the exact steps of `sign_checked` while injecting `corruption` at `when`.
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
        if when == MidSignPoint::BeforeReleaseCheck {
            self.fuzz_corrupt_field(corruption);
        }
        self.check_release(message, first, second)
    }

    /// Positive-control oracle helper (WPT-19): signs an arbitrary 20-byte `node` under
    /// the victim's WOTS key at `(layer, index)`, skipping `skip_qualifying` valid counters.
    /// Returns `(counter_be, digits, chain_values)`.
    pub fn fuzz_wots_expose_node(
        &self,
        layer: usize,
        index: u32,
        node: &[u8; N],
        skip_qualifying: usize,
    ) -> ([u8; 4], [u32; WOTS_CHAINS], [[u8; N]; WOTS_CHAINS]) {
        let key = Position::new(layer, index);
        let mut search = wots::DigitSearch::new(&self.hashes.pk_seed, key, node);
        let mut skipped = 0usize;
        let mut found = None;
        for c in 0u32..=u32::MAX {
            let cb = c.to_be_bytes();
            let (clear, sum, words) = search.try_counter(&cb);
            if clear && sum == WOTS_DIGIT_SUM {
                if skipped == skip_qualifying {
                    found = Some((cb, wots::digits_from_words(&words)));
                    break;
                }
                skipped += 1;
            }
        }
        let (counter, digits) = found.expect("qualifying counter exists");
        let chains = core::array::from_fn(|chain| {
            let secret = self.wots_secret(key, chain);
            wots::chain(&self.hashes, key, chain, secret, 0, digits[chain])
        });
        (counter, digits, chains)
    }

    /// Positive-control oracle helper (WPT-19): collects the first `count` qualifying counters
    /// and exposed chain values for `node` under `(layer, index)` in a single `DigitSearch` pass.
    pub fn fuzz_wots_expose_multi_counters(
        &self,
        layer: usize,
        index: u32,
        node: &[u8; N],
        count: usize,
    ) -> Vec<([u8; 4], [u32; WOTS_CHAINS], [[u8; N]; WOTS_CHAINS])> {
        let key = Position::new(layer, index);
        let mut search = wots::DigitSearch::new(&self.hashes.pk_seed, key, node);
        let mut out = Vec::with_capacity(count);
        for c in 0u32..=u32::MAX {
            let cb = c.to_be_bytes();
            let (clear, sum, words) = search.try_counter(&cb);
            if clear && sum == WOTS_DIGIT_SUM {
                let digits = wots::digits_from_words(&words);
                let chains = core::array::from_fn(|chain| {
                    let secret = self.wots_secret(key, chain);
                    wots::chain(&self.hashes, key, chain, secret, 0, digits[chain])
                });
                out.push((cb, digits, chains));
                if out.len() == count {
                    break;
                }
            }
        }
        out
    }

    pub fn fuzz_top_path_for_leaf(&self, leaf: u32) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEIGHTS[TOP_LAYER] * N);
        for node in sibling_path(&self.top, leaf) {
            out.extend_from_slice(node);
        }
        out
    }

    pub fn fuzz_randomizer(&self, message: &[u8]) -> Result<([u8; N], u32, u32), SignError> {
        let (r, d, tries) = self.randomizer(message)?;
        Ok((r, d.index, tries))
    }
}
