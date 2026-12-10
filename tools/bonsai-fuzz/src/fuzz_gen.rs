//! Seeded randomized crazy transaction & PQ script AST generator (`bonsai-fuzz fuzz`).
//!
//! Explores the full legal ZIP 273 / ZIP 248 v7 possibility space deterministically from a `u64`
//! seed while verifying every generated script against Zakura's actual `zcash_script::pq`
//! interpreter and relay standardness policy before touching any Bonsai keys or treasury coins.

use std::num::NonZeroUsize;

use eyre::{ensure, eyre, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zakura_chain::{
    serialization::ZcashSerialize,
    transaction::Transaction,
    transparent::Address,
};
use zakura_script::standard::MAX_STANDARD_PQ_SCRIPTSIG_SIZE;
use zcash_script::{
    interpreter,
    pq::{
        check_body, eval_script, CheckBudget, SignatureChecker, SpendingInput, MAX_ARGUMENT_BYTES,
        MAX_BODY_BYTES, MAX_INPUT_CHECKS, OP_CHECKPQSIG, OP_CHECKPQSIGADD, OP_CHECKPQSIGVERIFY,
    },
    script,
};
use zcash_transparent::pq::ParameterSet;

use super::{
    cases::{
        dry_run_provision_case_spec, encode_script_num, quote_case_spend_and_validate_denomination,
        BodySegment, CustomLockRecipe, DynamicSpendPlan, LockTemplate, ValidCaseSpec,
        ValidSpendPlan, WitnessItem,
    },
    check_relay_standardness, push_data, NetworkMode, MEMPOOL_MAX_TRANSACTION_BYTES,
};

// Standard Bitcoin/Zcash opcodes legal in ZIP 273 PQ scripts.
const OP_0: u8 = 0x00;
const OP_1: u8 = 0x51;
const OP_NOP: u8 = 0x61;
const OP_IF: u8 = 0x63;
const OP_NOTIF: u8 = 0x64;
const OP_ELSE: u8 = 0x67;
const OP_ENDIF: u8 = 0x68;
const OP_VERIFY: u8 = 0x69;
const OP_RETURN: u8 = 0x6a;
const OP_TOALTSTACK: u8 = 0x6b;
const OP_FROMALTSTACK: u8 = 0x6c;
const OP_2DROP: u8 = 0x6d;
const OP_IFDUP: u8 = 0x73;
const OP_DEPTH: u8 = 0x74;
const OP_DROP: u8 = 0x75;
const OP_DUP: u8 = 0x76;
const OP_NIP: u8 = 0x77;
const OP_ROLL: u8 = 0x7a;
const OP_ROT: u8 = 0x7b;
const OP_SWAP: u8 = 0x7c;
const OP_2SWAP: u8 = 0x72;
const OP_2ROT: u8 = 0x71;
const OP_SIZE: u8 = 0x82;
const OP_EQUAL: u8 = 0x87;
const OP_EQUALVERIFY: u8 = 0x88;
const OP_1ADD: u8 = 0x8b;
const OP_1SUB: u8 = 0x8c;
const OP_NEGATE: u8 = 0x8f;
const OP_ABS: u8 = 0x90;
const OP_NOT: u8 = 0x91;
const OP_0NOTEQUAL: u8 = 0x92;
const OP_ADD: u8 = 0x93;
const OP_SUB: u8 = 0x94;
const OP_BOOLAND: u8 = 0x9a;
const OP_BOOLOR: u8 = 0x9b;
const OP_NUMEQUAL: u8 = 0x9c;
const OP_NUMEQUALVERIFY: u8 = 0x9d;
const OP_NUMNOTEQUAL: u8 = 0x9e;
const OP_LESSTHAN: u8 = 0x9f;
const OP_GREATERTHAN: u8 = 0xa0;
const OP_LESSTHANOREQUAL: u8 = 0xa1;
const OP_GREATERTHANOREQUAL: u8 = 0xa2;
const OP_MIN: u8 = 0xa3;
const OP_MAX: u8 = 0xa4;
const OP_WITHIN: u8 = 0xa5;
const OP_SHA256: u8 = 0xa8;
const OP_HASH256: u8 = 0xaa;
const OP_CHECKLOCKTIMEVERIFY: u8 = 0xb1;

/// Maximum operand byte length for DUP/IFDUP/SHA256/HASH256/EQUAL/SWAP/ROT/ROLL.
const MAX_SCRIPT_OPERAND_BYTES: usize = 520;
/// Minimum PQ output value accepted by Zakura mempool relay policy.
pub const MIN_PQ_OUTPUT_ZATS: i64 = 57;
/// Exact minimum legacy P2PKH output value accepted by Zakura mempool relay policy (`Output::is_dust()`).
pub const MIN_LEGACY_P2PKH_DUST_ZATS: i64 = 54;
/// Default legacy P2PKH split output value safely above legacy dust.
const MIN_LEGACY_OUTPUT_ZATS: i64 = 1_000;
/// Past UNIX timestamp safely in the past for immediate timestamp-CLTV inclusion.
const PAST_UNIX_TIMESTAMP_MAX: u32 = 1_700_000_000;
/// Minimum UNIX timestamp lock_time threshold (BIP 65 / Zcash consensus).
const LOCKTIME_TIMESTAMP_THRESHOLD: u32 = 500_000_000;

/// Deterministic Xoshiro256** PRNG seeded via SplitMix64 (zero external dependencies).
#[derive(Clone, Debug)]
pub struct FuzzRng {
    s: [u64; 4],
}

impl FuzzRng {
    /// Seeds a deterministic PRNG from `seed`.
    pub fn from_seed(seed: u64) -> Self {
        let mut z = seed;
        let mut next_sm = || {
            z = z.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut x = z;
            x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            x ^ (x >> 31)
        };
        let mut s = [next_sm(), next_sm(), next_sm(), next_sm()];
        if s == [0; 4] {
            s[0] = 1;
        }
        Self { s }
    }

    /// Derives an independent child PRNG for a reproducible sub-case.
    pub fn derive_child(&self, domain: u64) -> Self {
        let mixed = self.s[0]
            ^ self.s[1].rotate_left(17)
            ^ self.s[2].rotate_left(33)
            ^ self.s[3].rotate_left(49)
            ^ domain.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        Self::from_seed(mixed)
    }

    /// Next raw `u64`.
    pub fn next_u64(&mut self) -> u64 {
        let result = self.s[1].wrapping_mul(5).rotate_left(7).wrapping_mul(9);
        let t = self.s[1] << 17;
        self.s[2] ^= self.s[0];
        self.s[3] ^= self.s[1];
        self.s[1] ^= self.s[2];
        self.s[0] ^= self.s[3];
        self.s[2] ^= t;
        self.s[3] = self.s[3].rotate_left(45);
        result
    }

    /// Uniform integer in `[lo, hi]` inclusive.
    pub fn gen_inclusive(&mut self, lo: u64, hi: u64) -> u64 {
        if lo >= hi {
            return lo;
        }
        let span = hi - lo;
        if span == u64::MAX {
            return self.next_u64();
        }
        lo + (self.next_u64() % (span + 1))
    }

    /// Uniform `usize` in `[lo, hi]` inclusive.
    pub fn usize_range(&mut self, lo: usize, hi: usize) -> usize {
        usize::try_from(self.gen_inclusive(lo as u64, hi as u64)).unwrap_or(lo)
    }

    /// Uniform `u32` in `[lo, hi]` inclusive.
    pub fn u32_range(&mut self, lo: u32, hi: u32) -> u32 {
        u32::try_from(self.gen_inclusive(u64::from(lo), u64::from(hi))).unwrap_or(lo)
    }

    /// Uniform `i64` in `[lo, hi]` inclusive.
    pub fn i64_range(&mut self, lo: i64, hi: i64) -> i64 {
        if lo >= hi {
            return lo;
        }
        let span = lo.abs_diff(hi);
        let offset = if span == u64::MAX {
            self.next_u64()
        } else {
            self.next_u64() % (span + 1)
        };
        lo.wrapping_add_unsigned(offset)
    }

    /// Returns true with probability `num / den`.
    pub fn chance(&mut self, num: u64, den: u64) -> bool {
        if den == 0 || num == 0 {
            return false;
        }
        if num >= den {
            return true;
        }
        (self.next_u64() % den) < num
    }

    /// Randomly shuffles a slice in place (Fisher-Yates).
    pub fn shuffle<T>(&mut self, slice: &mut [T]) {
        for i in (1..slice.len()).rev() {
            let j = self.usize_range(0, i);
            slice.swap(i, j);
        }
    }

    /// Generates `len` deterministic pseudo-random bytes.
    pub fn bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            let w = self.next_u64().to_le_bytes();
            let take = (len - out.len()).min(8);
            out.extend_from_slice(&w[..take]);
        }
        out
    }
}

/// Fuzzing profile controlling what region of the v7/PQ possibility space to explore.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FuzzProfile {
    /// Mixes all profiles with high entropy (default).
    #[default]
    Chaos,
    /// Deeply nested PQ script ASTs, altstack sigs, 0-ROLL on sig, 520B hashlocks, stack/arith/CLTV.
    ScriptAst,
    /// Random k-of-n thresholds (up to 25 slots / 20 checks), weird CHECKPQSIGADD bases, multi-input.
    ThresholdZoo,
    /// Exact consensus & relay limits: 201 ops, ~10KB body, 520B operands, 166,912B script, 320KB tx, 57-zat PQ dust.
    BoundarySlammer,
    /// Wild v7 topologies: 1..6 PQ + 0..3 legacy inputs, unequal values, multi-legacy + multi-PQ outputs, PQ-only outputs, locktimes/expiries.
    TopologyZoo,
    /// Dedicated Legacy <-> PQ Transparent <-> Shielded Ironwood cross-pool stress profile!
    IronwoodCrosspool,
}

impl std::str::FromStr for FuzzProfile {
    type Err = eyre::Report;

    fn from_str(s: &str) -> Result<Self> {
        match s {
            "chaos" => Ok(Self::Chaos),
            "script-ast" => Ok(Self::ScriptAst),
            "threshold-zoo" => Ok(Self::ThresholdZoo),
            "boundary-slammer" => Ok(Self::BoundarySlammer),
            "topology-zoo" => Ok(Self::TopologyZoo),
            "ironwood-crosspool" => Ok(Self::IronwoodCrosspool),
            other => Err(eyre!(
                "unknown fuzz profile {other:?}; expected chaos, script-ast, threshold-zoo, boundary-slammer, topology-zoo, or ironwood-crosspool"
            )),
        }
    }
}

impl std::fmt::Display for FuzzProfile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Chaos => f.write_str("chaos"),
            Self::ScriptAst => f.write_str("script-ast"),
            Self::ThresholdZoo => f.write_str("threshold-zoo"),
            Self::BoundarySlammer => f.write_str("boundary-slammer"),
            Self::TopologyZoo => f.write_str("topology-zoo"),
            Self::IronwoodCrosspool => f.write_str("ironwood-crosspool"),
        }
    }
}

/// Parameters guiding fuzz case generation against the active chain state.
#[derive(Clone, Debug)]
pub struct FuzzGenContext {
    /// Target network mode.
    pub network: NetworkMode,
    /// Current verified tip height (used to pick safe past CLTV/lock_time and future expiry).
    pub tip_height: u32,
    /// Return address for fee/standardness quoting.
    pub return_address: Address,
    /// Selected fuzzing profile.
    pub profile: FuzzProfile,
    /// Optional cap on total Bonsai signatures per generated tx (default 40; lower for faster dev runs).
    pub max_sigs_per_tx: usize,
}

/// A generated fuzz transaction specification with metadata for reproducible logging.
#[derive(Clone, Debug)]
pub struct GeneratedFuzzCase {
    /// Deterministic sub-seed that produced this exact case.
    pub case_seed: u64,
    /// Concrete sub-profile chosen (useful when `profile == Chaos`).
    pub sub_profile: FuzzProfile,
    /// Summary of weird features exercised in this transaction.
    pub feature_tags: Vec<String>,
    /// Fully validated, pre-sized [`ValidCaseSpec`] ready for dry-run or live provisioning.
    pub spec: ValidCaseSpec,
    /// Pre-quoted spend fee in zatoshis.
    pub quoted_spend_fee_zats: i64,
    /// Total coin value required in fanout funding for this case.
    pub required_funding_zats: i64,
}

/// Composable stack-balanced PQ script builder.
struct ScriptBuilder {
    key_count: usize,
    segments: Vec<BodySegment>,
    witness: Vec<WitnessItem>,
    tags: Vec<String>,
    /// Conservative estimate of counted opcodes so we stay safely within 201 ops.
    op_count: usize,
    /// Approximate body byte length so we stay safely within 10,000 bytes.
    body_bytes: usize,
    /// Approximate scriptSig byte length so we stay within 166,912 bytes.
    script_sig_bytes: usize,
    /// Non-empty Bonsai signatures planned in this input.
    active_sigs: usize,
    /// Whether this script requires a non-final sequence & matching CLTV lock_time.
    needs_cltv: bool,
}

impl ScriptBuilder {
    fn new() -> Self {
        Self {
            key_count: 0,
            segments: Vec::new(),
            witness: Vec::new(),
            tags: Vec::new(),
            op_count: 0,
            body_bytes: 0,
            script_sig_bytes: 0,
            active_sigs: 0,
            needs_cltv: false,
        }
    }

    fn alloc_key(&mut self) -> usize {
        let idx = self.key_count;
        self.key_count += 1;
        idx
    }

    fn push_raw_bytes(&mut self, bytes: &[u8], counted_ops: usize) {
        if bytes.is_empty() {
            return;
        }
        self.body_bytes += bytes.len();
        self.op_count += counted_ops;
        if let Some(BodySegment::Bytes { hex: last_hex }) = self.segments.last_mut() {
            last_hex.push_str(&hex::encode(bytes));
        } else {
            self.segments.push(BodySegment::Bytes {
                hex: hex::encode(bytes),
            });
        }
    }

    fn push_op(&mut self, op: u8) {
        let counted = usize::from(op > 0x60);
        self.push_raw_bytes(&[op], counted);
    }

    fn push_data_bytes(&mut self, data: &[u8]) {
        let encoded = push_data(data);
        self.push_raw_bytes(&encoded, 0);
    }

    fn push_num(&mut self, n: i64) {
        let enc = encode_script_num(n);
        self.push_data_bytes(&enc);
    }

    fn push_pk(&mut self, slot_idx: usize) {
        self.body_bytes += 41; // 0x28 + 40B pubkey
        self.segments.push(BodySegment::PubKeyPush { slot_idx });
    }

    fn add_witness_literal(&mut self, data: Vec<u8>) {
        self.script_sig_bytes += push_data(&data).len();
        self.witness.push(WitnessItem::Literal {
            hex: hex::encode(data),
        });
    }

    fn add_witness_sig(&mut self, slot_idx: usize) {
        self.script_sig_bytes += 3 + ParameterSet::Bonsai.signature_bytes();
        self.active_sigs += 1;
        self.witness.push(WitnessItem::Signature { slot_idx });
    }

    fn add_tag(&mut self, tag: impl Into<String>) {
        let t = tag.into();
        if !self.tags.contains(&t) {
            self.tags.push(t);
        }
    }

    fn finish(self) -> LockTemplate {
        let tag = if self.tags.is_empty() {
            "fuzz_custom".to_string()
        } else {
            format!("fuzz({})", self.tags.join("+"))
        };
        LockTemplate::Custom {
            tag,
            recipe: CustomLockRecipe {
                key_count: self.key_count,
                body_segments: self.segments,
                witness_items: self.witness,
            },
        }
    }
}

/// Zero-crypto `SignatureChecker` used solely during fuzz generation to verify every generated
/// PQ script against Zakura's exact `zcash_script::pq::eval_script` rules in microseconds!
struct MockConsensusChecker {
    tx_lock_time: u32,
    input_sequence: u32,
}

impl SignatureChecker for MockConsensusChecker {
    fn check_signature(
        &self,
        signature: &[u8],
        public_key: &[u8],
        _script_code: &script::Code,
    ) -> std::result::Result<bool, interpreter::Error> {
        // Mirror zcash_transparent::pq::output pubkey/signature length rules strictly!
        if public_key.len() != zcash_transparent::pq::bonsai::PUBLIC_KEY_BYTES {
            return Err(interpreter::Error::Verify);
        }
        if signature.is_empty() {
            return Ok(false);
        }
        if signature.len() != ParameterSet::Bonsai.signature_bytes() {
            return Ok(false);
        }
        Ok(true)
    }

    fn check_lock_time(&self, lock_time: i64) -> bool {
        if lock_time < 0 || self.input_sequence == u32::MAX {
            return false;
        }
        let Ok(req) = u32::try_from(lock_time) else {
            return false;
        };
        let tx_is_time = self.tx_lock_time >= LOCKTIME_TIMESTAMP_THRESHOLD;
        let req_is_time = req >= LOCKTIME_TIMESTAMP_THRESHOLD;
        if tx_is_time != req_is_time {
            return false;
        }
        req <= self.tx_lock_time
    }
}

/// Verifies every PQ input of a placeholder-signed [`Transaction`] through Zakura's exact
/// `zcash_script::pq::{check_body, SpendingInput::scan, eval_script}` engine!
pub fn verify_placeholder_pq_scripts(tx: &Transaction) -> Result<()> {
    let Transaction::V7 {
        lock_time,
        v7_fields,
        ..
    } = tx
    else {
        return Err(eyre!("expected v7 transaction"));
    };
    let lt_bytes = lock_time.zcash_serialize_to_vec()?;
    ensure!(lt_bytes.len() == 4, "lock_time must serialize to 4 bytes");
    let tx_lock_time = u32::from_le_bytes([lt_bytes[0], lt_bytes[1], lt_bytes[2], lt_bytes[3]]);
    let sig_cost = NonZeroUsize::new(ParameterSet::Bonsai.signature_bytes())
        .expect("Bonsai signature bytes is non-zero");

    for (idx, pq_in) in v7_fields.pq_inputs.iter().enumerate() {
        let raw = pq_in.unlock_script.as_raw_bytes();
        ensure!(
            raw.len() <= MAX_STANDARD_PQ_SCRIPTSIG_SIZE,
            "PQ input {idx} scriptSig {} > MAX_STANDARD_PQ_SCRIPTSIG_SIZE",
            raw.len()
        );
        let scanned = SpendingInput::scan(raw)
            .map_err(|e| eyre!("PQ input {idx} SpendingInput::scan failed: {e:?}"))?;
        let body_code = script::Code(scanned.body().to_vec());
        check_body(&body_code)
            .map_err(|e| eyre!("PQ input {idx} check_body failed: {e:?}"))?;
        let budget = CheckBudget::new(scanned.input_bytes(), sig_cost);
        let checker = MockConsensusChecker {
            tx_lock_time,
            input_sequence: pq_in.sequence,
        };
        let ok = eval_script(scanned.arguments(), &body_code, &checker, budget)
            .map_err(|e| eyre!("PQ input {idx} eval_script failed: {e:?}"))?;
        ensure!(ok, "PQ input {idx} eval_script returned false");
    }
    Ok(())
}

/// Generates one reproducible, consensus+relay-verified crazy [`GeneratedFuzzCase`].
pub fn generate_fuzz_case(
    base_seed: u64,
    case_index: u64,
    ctx: &FuzzGenContext,
) -> Result<GeneratedFuzzCase> {
    let case_seed = FuzzRng::from_seed(base_seed)
        .derive_child(case_index.wrapping_add(1))
        .next_u64();
    let mut rng = FuzzRng::from_seed(case_seed);

    let max_sigs = ctx.max_sigs_per_tx.clamp(1, 40);

    for attempt in 0..24u32 {
        let sub_profile = match ctx.profile {
            FuzzProfile::Chaos | FuzzProfile::IronwoodCrosspool => match rng.u32_range(0, 99) {
                0..=34 => FuzzProfile::ScriptAst,
                35..=54 => FuzzProfile::ThresholdZoo,
                55..=74 => FuzzProfile::BoundarySlammer,
                _ => FuzzProfile::TopologyZoo,
            },
            explicit => explicit,
        };

        if let Ok(generated) = try_generate_candidate(
            &mut rng,
            case_seed,
            case_index,
            sub_profile,
            ctx,
            max_sigs,
        ) {
            return Ok(generated);
        }
        // Reseed gently on retry so we don't spin on a dead corner.
        rng = FuzzRng::from_seed(case_seed ^ u64::from(attempt.wrapping_add(1)).wrapping_mul(0x517cc1b727220a95));
    }

    // Guaranteed-valid fallback with real AST craziness so generation never fails.
    let mut fallback_rng = FuzzRng::from_seed(case_seed ^ 0xdead_beef_cafe_babe);
    try_generate_candidate(
        &mut fallback_rng,
        case_seed,
        case_index,
        FuzzProfile::ScriptAst,
        ctx,
        max_sigs.min(4),
    )
}

/// Generates a wave of `count` diverse, self-verified crazy fuzz cases from `(base_seed, start_index)`.
pub fn generate_fuzz_wave(
    base_seed: u64,
    start_index: u64,
    count: usize,
    ctx: &FuzzGenContext,
) -> Result<Vec<GeneratedFuzzCase>> {
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let idx = start_index
            .checked_add(u64::try_from(i).unwrap_or(0))
            .ok_or_else(|| eyre!("fuzz case index overflow"))?;
        out.push(generate_fuzz_case(base_seed, idx, ctx)?);
    }
    Ok(out)
}

fn try_generate_candidate(
    rng: &mut FuzzRng,
    case_seed: u64,
    case_index: u64,
    sub_profile: FuzzProfile,
    ctx: &FuzzGenContext,
    max_sigs: usize,
) -> Result<GeneratedFuzzCase> {
    let mut feature_tags: Vec<String> = Vec::new();
    let mut add_feat = |t: String| {
        if !feature_tags.contains(&t) {
            feature_tags.push(t);
        }
    };

    // 1. Choose envelope lock_time & expiry_height first so CLTV scripts match lock_time kind!
    let safe_tip = ctx.tip_height.max(10);
    let lock_time_raw = match rng.u32_range(0, 9) {
        0..=4 => 0u32,
        5..=7 => rng.u32_range(1, safe_tip),
        _ => rng.u32_range(LOCKTIME_TIMESTAMP_THRESHOLD, PAST_UNIX_TIMESTAMP_MAX),
    };
    let expiry_height = if rng.chance(3, 10) {
        safe_tip.saturating_add(rng.u32_range(40, 400))
    } else {
        0
    };
    if lock_time_raw >= LOCKTIME_TIMESTAMP_THRESHOLD {
        add_feat("locktime_unix".to_string());
    } else if lock_time_raw > 0 {
        add_feat("locktime_height".to_string());
    }
    if expiry_height > 0 {
        add_feat("nonzero_expiry".to_string());
    }

    // 2. Choose input counts, lock templates, and sequence numbers per sub-profile!
    let (pq_count, legacy_count, shared_lock, exact_boundary_mode) = match sub_profile {
        FuzzProfile::ScriptAst => (
            rng.usize_range(1, 3),
            if rng.chance(1, 3) { rng.usize_range(1, 2) } else { 0 },
            false,
            BoundaryMode::None,
        ),
        FuzzProfile::ThresholdZoo => {
            let two_in = rng.chance(2, 5);
            let shared = two_in && rng.chance(1, 2);
            (
                if two_in { 2 } else { 1 },
                if rng.chance(1, 4) { 1 } else { 0 },
                shared,
                BoundaryMode::None,
            )
        }
        FuzzProfile::BoundarySlammer => {
            let mode = match rng.u32_range(0, 6) {
                0 => BoundaryMode::Exact201Ops,
                1 => BoundaryMode::Near10kBody,
                2 => BoundaryMode::ExactStandardInputMax,
                3 => BoundaryMode::ExactMempoolTxMax,
                4 => BoundaryMode::MaxArg7812Filler,
                5 => BoundaryMode::Exact57PqDust,
                _ => BoundaryMode::Max20ChecksInput,
            };
            let pq_n = match mode {
                BoundaryMode::ExactMempoolTxMax => 2,
                BoundaryMode::Max20ChecksInput if max_sigs >= 40 && rng.chance(1, 2) => 2,
                _ => 1,
            };
            (pq_n, 0, mode == BoundaryMode::ExactMempoolTxMax, mode)
        }
        FuzzProfile::TopologyZoo => (
            rng.usize_range(1, 5),
            rng.usize_range(0, 3),
            rng.chance(1, 4),
            BoundaryMode::None,
        ),
        FuzzProfile::Chaos | FuzzProfile::IronwoodCrosspool => unreachable!(),
    };

    // 3. Build PQ lock templates!
    let mut pq_locks: Vec<LockTemplate> = Vec::with_capacity(pq_count);
    let mut pq_needs_cltv: Vec<bool> = Vec::with_capacity(pq_count);
    let mut remaining_sig_budget = max_sigs;
    let unique_lock_count = if shared_lock { 1 } else { pq_count };

    for i in 0..unique_lock_count {
        let per_input_sig_cap = if shared_lock {
            (remaining_sig_budget / pq_count.max(1)).clamp(1, MAX_INPUT_CHECKS)
        } else {
            let inputs_left = unique_lock_count - i;
            let reserve_for_rest = inputs_left.saturating_sub(1);
            remaining_sig_budget
                .saturating_sub(reserve_for_rest)
                .clamp(1, MAX_INPUT_CHECKS)
        };

        let (tpl, sigs_used, needs_cltv, tags) = match exact_boundary_mode {
            BoundaryMode::Exact201Ops => {
                add_feat("boundary_201_ops".to_string());
                build_201_op_lock(rng)
            }
            BoundaryMode::Near10kBody => {
                add_feat("boundary_10k_body".to_string());
                build_near_10k_body_lock(rng)
            }
            BoundaryMode::ExactStandardInputMax => {
                add_feat("boundary_166912_script".to_string());
                build_exact_padded_script_lock(rng, MAX_STANDARD_PQ_SCRIPTSIG_SIZE)?
            }
            BoundaryMode::ExactMempoolTxMax => {
                add_feat("boundary_320k_tx".to_string());
                // Use two padded inputs sized cleanly near half of 320,000B each, calibrated below.
                build_exact_padded_script_lock(rng, 159_500)?
            }
            BoundaryMode::MaxArg7812Filler => {
                add_feat("boundary_7812_arg_filler".to_string());
                build_7812_filler_lock(rng)
            }
            BoundaryMode::Max20ChecksInput => {
                let k = per_input_sig_cap.min(MAX_INPUT_CHECKS);
                let n = rng.usize_range(k, (k + 3).min(24));
                add_feat(format!("boundary_{k}of{n}_checks"));
                build_threshold_lock(rng, k, n)
            }
            BoundaryMode::None | BoundaryMode::Exact57PqDust => match sub_profile {
                FuzzProfile::ThresholdZoo => {
                    let max_k = per_input_sig_cap.min(MAX_INPUT_CHECKS);
                    let k = if max_k >= 2 && rng.chance(3, 4) {
                        rng.usize_range(2, max_k.min(12))
                    } else {
                        rng.usize_range(1, max_k)
                    };
                    let n = rng.usize_range(k, (k + 6).min(25));
                    build_threshold_lock(rng, k, n)
                }
                _ => build_crazy_ast_lock(rng, per_input_sig_cap, lock_time_raw),
            },
        };

        for t in tags {
            add_feat(t);
        }
        if shared_lock {
            remaining_sig_budget = remaining_sig_budget.saturating_sub(sigs_used * pq_count);
            for _ in 0..pq_count {
                pq_locks.push(tpl.clone());
                pq_needs_cltv.push(needs_cltv);
            }
        } else {
            remaining_sig_budget = remaining_sig_budget.saturating_sub(sigs_used);
            pq_locks.push(tpl);
            pq_needs_cltv.push(needs_cltv);
        }
    }

    // 4. Choose per-input sequences (ensuring non-final for any CLTV input!).
    let mut pq_sequences = Vec::with_capacity(pq_count);
    for &cltv in &pq_needs_cltv {
        let seq = if cltv || rng.chance(1, 3) {
            match rng.u32_range(0, 4) {
                0 => 0x0000_0000,
                1 => 0x0000_0001,
                2 => 0x7fff_ffff,
                3 => 0x8000_0000,
                _ => u32::MAX - 1,
            }
        } else {
            u32::MAX
        };
        pq_sequences.push(seq);
    }
    let mut legacy_sequences = Vec::with_capacity(legacy_count);
    for _ in 0..legacy_count {
        let seq = if rng.chance(1, 3) {
            rng.u32_range(0, u32::MAX - 1)
        } else {
            u32::MAX
        };
        legacy_sequences.push(seq);
    }
    if pq_sequences.iter().any(|&s| s != u32::MAX) || legacy_sequences.iter().any(|&s| s != u32::MAX) {
        add_feat("nonfinal_seq".to_string());
    }

    // 5. Choose output topology (legacy splits + PQ rollover outputs + optional PQ-only outputs!).
    let (legacy_splits, pq_rollovers, pq_only, rollover_templates) = match exact_boundary_mode {
        BoundaryMode::Exact57PqDust => {
            add_feat("boundary_57zat_pq_dust".to_string());
            if rng.chance(1, 2) {
                add_feat("boundary_54zat_legacy_dust".to_string());
                (
                    vec![MIN_LEGACY_P2PKH_DUST_ZATS],
                    vec![MIN_PQ_OUTPUT_ZATS],
                    false,
                    vec![LockTemplate::Single],
                )
            } else {
                (vec![], vec![MIN_PQ_OUTPUT_ZATS], false, vec![LockTemplate::Single])
            }
        }
        BoundaryMode::ExactStandardInputMax | BoundaryMode::ExactMempoolTxMax => {
            (vec![], vec![], false, vec![])
        }
        _ => {
            let want_rollovers = match sub_profile {
                FuzzProfile::TopologyZoo => rng.usize_range(0, 4),
                _ => {
                    if rng.chance(2, 5) {
                        rng.usize_range(1, 2)
                    } else {
                        0
                    }
                }
            };
            let mut roll_vals = Vec::with_capacity(want_rollovers);
            let mut roll_tpls = Vec::with_capacity(want_rollovers);
            for _ in 0..want_rollovers {
                let v = match rng.u32_range(0, 4) {
                    0 => MIN_PQ_OUTPUT_ZATS,
                    1 => MIN_PQ_OUTPUT_ZATS + rng.i64_range(1, 500),
                    _ => rng.i64_range(35_000, 120_000),
                };
                roll_vals.push(v);
                // Give rollover outputs crazy locks too (kept simple/fast so next-wave sweep is cheap!).
                let r_tpl = if rng.chance(1, 2) {
                    let (t, _, _, _) = build_crazy_ast_lock(rng, 2, 0);
                    t
                } else {
                    LockTemplate::Single
                };
                roll_tpls.push(r_tpl);
            }

            let pq_only = want_rollovers > 0
                && matches!(sub_profile, FuzzProfile::TopologyZoo)
                && rng.chance(1, 3);
            let leg_splits = if pq_only {
                add_feat("pq_only_outputs".to_string());
                Vec::new()
            } else {
                let extra_leg = match sub_profile {
                    FuzzProfile::TopologyZoo => rng.usize_range(0, 4),
                    _ => {
                        if rng.chance(1, 3) {
                            rng.usize_range(1, 2)
                        } else {
                            0
                        }
                    }
                };
                (0..extra_leg)
                    .map(|_| rng.i64_range(MIN_LEGACY_OUTPUT_ZATS, 25_000))
                    .collect()
            };
            if want_rollovers > 0 {
                add_feat(format!("pq_rollover_{want_rollovers}"));
            }
            if !leg_splits.is_empty() {
                add_feat(format!("legacy_split_{}", leg_splits.len() + 1));
            }
            (leg_splits, roll_vals, pq_only, roll_tpls)
        }
    };

    let extra_fee_zats = if matches!(exact_boundary_mode, BoundaryMode::None) && rng.chance(1, 4) {
        add_feat("fee_overpay".to_string());
        rng.i64_range(1, 2_500)
    } else {
        0
    };

    // Randomly attach a ZIP 233 NSM burn (`value_deltas.nsm = -burn`) on valid v7 transactions!
    let nsm_burn_zats = if matches!(exact_boundary_mode, BoundaryMode::None) && rng.chance(1, 5) {
        let burn = match rng.u32_range(0, 3) {
            0 => 1, // exact 1-zat minimum non-zero NSM burn!
            1 => 57,
            _ => rng.i64_range(10, 250),
        };
        add_feat("zip233_nsm_burn".to_string());
        burn
    } else {
        0
    };

    // Randomly attach a standard 0-zat `OP_RETURN` data-carrier output (0B..=80B payload) when legacy outputs allowed!
    let op_return_data = if matches!(exact_boundary_mode, BoundaryMode::None)
        && !pq_only
        && rng.chance(1, 5)
    {
        let payload_len = match rng.u32_range(0, 3) {
            0 => 0,
            1 => 32,
            2 => 80, // exact 80B payload => 83B script (MAX_OP_RETURN_RELAY)!
            _ => rng.usize_range(1, 79),
        };
        add_feat(if payload_len == 80 {
            "op_return_80b".to_string()
        } else if payload_len == 0 {
            "op_return_0b".to_string()
        } else {
            "op_return".to_string()
        });
        Some(rng.bytes(payload_len))
    } else {
        None
    };

    if legacy_count > 0 {
        add_feat(format!("mixed_legacy_{legacy_count}"));
    }
    if pq_count > 1 {
        add_feat(if shared_lock {
            format!("pq_multi_in_shared_{pq_count}")
        } else {
            format!("pq_multi_in_distinct_{pq_count}")
        });
    }

    // 6. Auto-size unequal coin denominations so every tx cleanly covers fee + burn + outputs + buffer
    //    without wasting huge amounts of Testnet funds!
    let extra_out_sum: i64 = legacy_splits.iter().copied().sum::<i64>()
        + pq_rollovers.iter().copied().sum::<i64>()
        + nsm_burn_zats;
    let est_sigs_total: i64 = i64::try_from(max_sigs.min(40)).unwrap_or(20);
    // Initial generous probe budget (then shrunk cleanly to exact fee + outputs + modest return).
    let probe_total = (est_sigs_total * 26_000) + extra_out_sum + 250_000;
    let total_inputs = pq_count + legacy_count;
    let probe_per_coin = (probe_total / i64::try_from(total_inputs).unwrap_or(1)).max(100_000);

    let spend_plan = ValidSpendPlan::Dynamic(DynamicSpendPlan {
        pq_sequences,
        legacy_sequences,
        lock_time_raw,
        expiry_height,
        extra_fee_zats,
        legacy_output_splits_zats: legacy_splits,
        pq_rollover_outputs_zats: pq_rollovers,
        pq_only_outputs: pq_only,
        nsm_burn_zats,
        op_return_data,
    });

    let case_id = format!("fuzz-{sub_profile}-{case_index:04}-{case_seed:016x}");
    let probe_spec = ValidCaseSpec {
        case_id: case_id.clone(),
        pq_locks: pq_locks.clone(),
        pq_coin_value_zats: probe_per_coin,
        pq_coin_values_zats: Vec::new(),
        shared_lock,
        legacy_coin_value_zats: None,
        legacy_coin_values_zats: vec![probe_per_coin; legacy_count],
        rollover_lock_templates: rollover_templates.clone(),
        spend_plan: spend_plan.clone(),
    };

    // Pass 1: dry-run quote exact spend fee and verify placeholder scripts + relay standardness!
    let probe_prov = dry_run_provision_case_spec(
        &probe_spec,
        &format!("probe-{case_index}"),
        ctx.network,
        &ctx.return_address,
    )?;
    let exact_spend_fee = probe_prov.quoted_spend_fee_zats;

    // Pass 2: pick lean, unequal, randomly distributed input denominations covering exact_spend_fee
    //         + all explicit outputs + a healthy return remainder (>= 20_000 zats).
    let return_buffer = rng.i64_range(20_000, 60_000);
    let target_total_in = exact_spend_fee + extra_out_sum + return_buffer;
    let (pq_coin_values_zats, legacy_coin_values_zats) =
        split_unequal_coin_values(rng, pq_count, legacy_count, target_total_in);

    let mut final_spec = ValidCaseSpec {
        case_id,
        pq_locks,
        pq_coin_value_zats: pq_coin_values_zats[0],
        pq_coin_values_zats,
        shared_lock,
        legacy_coin_value_zats: None,
        legacy_coin_values_zats,
        rollover_lock_templates: rollover_templates,
        spend_plan,
    };

    // If ExactMempoolTxMax, calibrate input 1's padding to hit exact 320,000 bytes!
    if exact_boundary_mode == BoundaryMode::ExactMempoolTxMax {
        calibrate_mempool_max_spec(&mut final_spec, ctx)?;
    }

    // Pass 3: full dry-run provision + exact mock-consensus `eval_script` + relay standardness!
    let final_prov = dry_run_provision_case_spec(
        &final_spec,
        &format!("verify-{case_index}"),
        ctx.network,
        &ctx.return_address,
    )?;
    let final_fee = quote_case_spend_and_validate_denomination(&final_prov, &ctx.return_address)?;

    // Build placeholder tx and verify EVERY PQ input through `zcash_script::pq::eval_script`!
    let placeholder_tx = build_placeholder_tx_for_verify(&final_prov, &ctx.return_address)?;
    verify_placeholder_pq_scripts(&placeholder_tx)?;
    check_relay_standardness(&placeholder_tx, final_fee)?;

    let required_funding_zats: i64 = final_prov.coin_slots.iter().map(|s| s.value_zats).sum();

    Ok(GeneratedFuzzCase {
        case_seed,
        sub_profile,
        feature_tags,
        spec: final_spec,
        quoted_spend_fee_zats: final_fee,
        required_funding_zats,
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BoundaryMode {
    None,
    Exact201Ops,
    Near10kBody,
    ExactStandardInputMax,
    ExactMempoolTxMax,
    MaxArg7812Filler,
    Exact57PqDust,
    Max20ChecksInput,
}

fn split_unequal_coin_values(
    rng: &mut FuzzRng,
    pq_count: usize,
    legacy_count: usize,
    target_total: i64,
) -> (Vec<i64>, Vec<i64>) {
    let total_coins = pq_count + legacy_count;
    let mut vals = Vec::with_capacity(total_coins);
    let mut remaining = target_total;
    for i in 0..total_coins {
        let is_pq = i < pq_count;
        let min_here = if is_pq {
            MIN_PQ_OUTPUT_ZATS
        } else {
            MIN_LEGACY_OUTPUT_ZATS
        };
        let left_after = total_coins - i - 1;
        let reserve_after = i64::try_from(left_after).unwrap_or(0) * MIN_LEGACY_OUTPUT_ZATS;
        if left_after == 0 {
            vals.push(remaining.max(min_here));
        } else {
            let hi = (remaining - reserve_after).max(min_here);
            // Sometimes pick a tiny coin (even 57-zat PQ coin!) so inputs have wildly unequal values!
            let v = if is_pq && rng.chance(1, 5) {
                MIN_PQ_OUTPUT_ZATS
            } else if hi > min_here {
                let share = (hi - min_here) / i64::try_from(left_after + 1).unwrap_or(1);
                let cap = (min_here + share.saturating_mul(2)).min(hi);
                rng.i64_range(min_here, cap)
            } else {
                min_here
            };
            vals.push(v);
            remaining -= v;
        }
    }
    let leg = vals.split_off(pq_count);
    (vals, leg)
}

/// Builds a placeholder transaction using dummy keys/signatures to run `verify_placeholder_pq_scripts`.
fn build_placeholder_tx_for_verify(
    prov: &super::cases::ProvisionedCase,
    return_address: &Address,
) -> Result<Transaction> {
    use super::cases::{ConfirmedLegacyCaseCoin, ConfirmedPqCoin};
    use zakura_chain::transparent::OutPoint;

    let mut pq_prevouts = Vec::new();
    let mut legacy_prevouts = Vec::new();
    for (idx, slot) in prov.coin_slots.iter().enumerate() {
        let op = OutPoint {
            hash: zakura_chain::transaction::Hash([0x33; 32]),
            index: u32::try_from(idx).unwrap_or(0),
        };
        if let Some(lidx) = slot.lock_index {
            pq_prevouts.push(ConfirmedPqCoin {
                outpoint: op,
                value_zats: slot.value_zats,
                lock: prov.locks[lidx].pq_lock()?,
            });
        } else {
            legacy_prevouts.push(ConfirmedLegacyCaseCoin {
                outpoint: op,
                value_zats: slot.value_zats,
                script_pubkey: return_address.script().as_raw_bytes().to_vec(),
            });
        }
    }
    super::cases::build_placeholder_case_tx(prov, return_address, &pq_prevouts, &legacy_prevouts)
}

// ============================================================================
// Composable Crazy PQ Script Generators
// ============================================================================

/// Generates one standalone crazy `LockTemplate::Custom` PQ script for use in cross-pool
/// Ironwood <-> PQ transactions!
pub fn generate_random_pq_lock_template(
    rng: &mut FuzzRng,
    max_sigs: usize,
    lock_time_raw: u32,
) -> (LockTemplate, bool, Vec<String>) {
    let (tpl, _sigs, needs_cltv, tags) = build_crazy_ast_lock(rng, max_sigs.clamp(1, 6), lock_time_raw);
    (tpl, needs_cltv, tags)
}

fn build_crazy_ast_lock(
    rng: &mut FuzzRng,
    max_sigs: usize,
    lock_time_raw: u32,
) -> (LockTemplate, usize, bool, Vec<String>) {
    let mut b = ScriptBuilder::new();

    // Randomly prepend 1..=3 crazy guard gadgets BEFORE auth!
    let guard_count = rng.usize_range(1, 3);
    for _ in 0..guard_count {
        if b.op_count > 130 || b.body_bytes > 6_000 {
            break;
        }
        emit_random_guard(&mut b, rng, lock_time_raw);
    }

    // Emit the main authentication AST (depth 0..=4 recursive branching + exotic auth gadgets!).
    let depth = if rng.chance(1, 5) {
        rng.usize_range(3, 4)
    } else {
        rng.usize_range(0, 2)
    };
    emit_auth_ast(&mut b, rng, max_sigs.clamp(1, 8), depth, lock_time_raw);

    let sigs = b.active_sigs;
    let cltv = b.needs_cltv;
    let tags = b.tags.clone();
    (b.finish(), sigs, cltv, tags)
}

/// Emits a net-0 stack guard gadget (consumes its witness items, leaves stack unchanged).
fn emit_random_guard(b: &mut ScriptBuilder, rng: &mut FuzzRng, lock_time_raw: u32) {
    match rng.u32_range(0, 17) {
        0 => emit_guard_hashlock(b, rng),
        1 => emit_guard_dup_ifdup(b, rng),
        2 => emit_guard_stack_gymnastics(b, rng),
        3 => emit_guard_arithmetic(b, rng),
        4 if lock_time_raw > 0 => emit_guard_cltv(b, rng, lock_time_raw),
        5 => emit_guard_declined_pqsig(b),
        6 => emit_guard_filler_drops(b, rng, 1..=8, 600),
        7 => emit_guard_dead_decoy_branch(b, rng),
        8 => emit_guard_altstack_blob(b, rng),
        9 => emit_guard_nip_large_filler(b, rng),
        10 => emit_guard_optional_if_guard(b, rng, lock_time_raw),
        11 => emit_guard_sha256_hash256_equiv(b, rng),
        12 if lock_time_raw > 0 => emit_guard_multi_cltv_ascending(b, rng, lock_time_raw),
        13 => emit_guard_depth_and_size_large(b, rng),
        14 => emit_guard_32bit_boundary_arith(b, rng),
        15 => emit_guard_hash_branched_if(b, rng),
        16 => emit_guard_altstack_double_lifo(b, rng),
        _ => emit_guard_arithmetic(b, rng),
    }
}

/// Tests SHA256(SHA256(x)) == HASH256(x) at exact SHA-256 block boundaries (0, 1, 55, 56, 63, 64, 65, 520B)!
fn emit_guard_sha256_hash256_equiv(b: &mut ScriptBuilder, rng: &mut FuzzRng) {
    let lens = [0usize, 1, 55, 56, 63, 64, 65, MAX_SCRIPT_OPERAND_BYTES];
    let len = lens[rng.usize_range(0, lens.len() - 1)];
    let msg = rng.bytes(len);
    b.add_witness_literal(msg);
    b.push_op(OP_DUP);
    b.push_op(OP_SHA256);
    b.push_op(OP_SHA256);
    b.push_op(OP_SWAP);
    b.push_op(OP_HASH256);
    b.push_op(OP_EQUALVERIFY);
    b.add_tag(format!("sha256_hash256_equiv_{len}b"));
}

/// Chains 2..=3 ascending OP_CHECKLOCKTIMEVERIFY opcodes in the same script body!
fn emit_guard_multi_cltv_ascending(b: &mut ScriptBuilder, rng: &mut FuzzRng, lock_time_raw: u32) {
    let base = if lock_time_raw >= LOCKTIME_TIMESTAMP_THRESHOLD {
        LOCKTIME_TIMESTAMP_THRESHOLD
    } else {
        1
    };
    let mid = base.saturating_add(lock_time_raw.saturating_sub(base) / 2);
    for &t in &[base, mid, lock_time_raw] {
        if rng.chance(4, 5) || t == lock_time_raw {
            b.push_num(i64::from(t));
            b.push_op(OP_CHECKLOCKTIMEVERIFY);
            b.push_op(OP_DROP);
        }
    }
    b.needs_cltv = true;
    b.add_tag(if lock_time_raw >= LOCKTIME_TIMESTAMP_THRESHOLD {
        "multi_cltv_unix_chain"
    } else {
        "multi_cltv_height_chain"
    });
}

/// Exercises OP_SIZE directly on a >520B..7812B stack element + OP_DEPTH check (exempt from 520B operand cap!).
fn emit_guard_depth_and_size_large(b: &mut ScriptBuilder, rng: &mut FuzzRng) {
    let len = match rng.u32_range(0, 3) {
        0 => 521,
        1 => 4096,
        2 => MAX_ARGUMENT_BYTES, // exact 7,812B blob!
        _ => rng.usize_range(521, 3000),
    };
    let blob = rng.bytes(len);
    b.add_witness_literal(blob);
    b.push_op(OP_SIZE);
    b.push_num(i64::try_from(len).unwrap_or(521));
    b.push_op(OP_EQUALVERIFY);
    b.push_op(OP_DEPTH);
    b.push_op(OP_1);
    b.push_op(OP_GREATERTHANOREQUAL);
    b.push_op(OP_VERIFY);
    b.push_op(OP_DROP);
    b.add_tag(if len == MAX_ARGUMENT_BYTES {
        "op_size_7812_blob"
    } else {
        "op_size_depth_gt520"
    });
}

/// Exercises 32-bit CScriptNum edge values (i32::MAX, -i32::MAX, NEGATE, ABS, WITHIN, MIN, MAX, BOOLAND/OR).
fn emit_guard_32bit_boundary_arith(b: &mut ScriptBuilder, rng: &mut FuzzRng) {
    let big: i64 = 2_147_483_647; // i32::MAX (exact 4-byte max CScriptNum!)
    match rng.u32_range(0, 3) {
        0 => {
            // OP_NEGATE + OP_ABS on i32::MAX!
            b.add_witness_literal(encode_script_num(big));
            b.push_op(OP_NEGATE);
            b.push_num(-big);
            b.push_op(OP_NUMEQUALVERIFY);
            b.add_witness_literal(encode_script_num(-big));
            b.push_op(OP_ABS);
            b.push_num(big);
            b.push_op(OP_NUMEQUALVERIFY);
            b.add_tag("arith_i32_max_neg_abs");
        }
        1 => {
            // OP_WITHIN at negative & positive boundaries: (-100 within [-100, 100)) == 1
            let lo = rng.i64_range(-100_000, 0);
            let hi = rng.i64_range(1, 100_000);
            let x = if rng.chance(1, 2) { lo } else { hi - 1 };
            b.add_witness_literal(encode_script_num(x));
            b.push_num(lo);
            b.push_num(hi);
            b.push_op(OP_WITHIN);
            b.push_op(OP_VERIFY);
            b.add_tag("arith_within_edge");
        }
        2 => {
            // OP_MIN / OP_MAX / OP_NUMNOTEQUAL
            let x = rng.i64_range(-500_000, -1);
            let y = rng.i64_range(1, 500_000);
            b.add_witness_literal(encode_script_num(y));
            b.add_witness_literal(encode_script_num(x));
            b.push_op(OP_MIN);
            b.push_num(x);
            b.push_op(OP_NUMEQUALVERIFY);
            b.push_num(x);
            b.push_num(y);
            b.push_op(OP_MAX);
            b.push_num(y);
            b.push_op(OP_NUMEQUALVERIFY);
            b.push_num(x);
            b.push_num(y);
            b.push_op(OP_NUMNOTEQUAL);
            b.push_op(OP_VERIFY);
            b.add_tag("arith_min_max_neq");
        }
        _ => {
            // OP_BOOLAND / OP_BOOLOR / OP_NOT / OP_0NOTEQUAL
            b.add_witness_literal(encode_script_num(-42));
            b.push_op(OP_0NOTEQUAL);
            b.push_op(OP_1);
            b.push_op(OP_BOOLAND);
            b.push_op(OP_0);
            b.push_op(OP_BOOLOR);
            b.push_op(OP_NOT);
            b.push_op(OP_NOT);
            b.push_op(OP_VERIFY);
            b.add_tag("arith_bool_logic");
        }
    }
}

/// Hash-locked conditional branch: `OP_SHA256 <digest> OP_EQUAL OP_IF <check> OP_ELSE OP_RETURN OP_ENDIF`.
fn emit_guard_hash_branched_if(b: &mut ScriptBuilder, rng: &mut FuzzRng) {
    let pre_len = rng.usize_range(1, 64);
    let pre = rng.bytes(pre_len);
    let digest = Sha256::digest(&pre).to_vec();
    b.add_witness_literal(pre);
    b.push_op(OP_SHA256);
    b.push_data_bytes(&digest);
    b.push_op(OP_EQUAL);
    b.push_op(OP_IF);
    b.push_op(OP_NOP);
    b.push_op(OP_ELSE);
    b.push_op(OP_RETURN);
    b.push_op(OP_ENDIF);
    b.add_tag("hash_locked_if_branch");
}

/// Stashes TWO >520B blobs onto the altstack and verifies LIFO retrieval sizes!
fn emit_guard_altstack_double_lifo(b: &mut ScriptBuilder, rng: &mut FuzzRng) {
    let len1 = rng.usize_range(521, 1500);
    let len2 = rng.usize_range(521, 1500);
    let b1 = rng.bytes(len1);
    let b2 = rng.bytes(len2);
    b.add_witness_literal(b1); // popped first -> pushed to altstack bottom
    b.add_witness_literal(b2); // popped second -> pushed to altstack top
    b.push_op(OP_TOALTSTACK);
    b.push_op(OP_TOALTSTACK);
    b.push_op(OP_FROMALTSTACK); // retrieves b2 first (LIFO)!
    b.push_op(OP_SIZE);
    b.push_num(i64::try_from(len2).unwrap_or(521));
    b.push_op(OP_EQUALVERIFY);
    b.push_op(OP_DROP);
    b.push_op(OP_FROMALTSTACK); // retrieves b1 second!
    b.push_op(OP_SIZE);
    b.push_num(i64::try_from(len1).unwrap_or(521));
    b.push_op(OP_EQUALVERIFY);
    b.push_op(OP_DROP);
    b.add_tag("altstack_double_lifo_gt520");
}

fn emit_guard_hashlock(b: &mut ScriptBuilder, rng: &mut FuzzRng) {
    let preimage_len = match rng.u32_range(0, 5) {
        0 => 0,
        1 => 1,
        2 => 32,
        3 => 128,
        _ => MAX_SCRIPT_OPERAND_BYTES, // exact 520B boundary!
    };
    let preimage = rng.bytes(preimage_len);
    b.add_witness_literal(preimage.clone());

    if rng.chance(1, 2) {
        b.push_op(OP_SIZE);
        b.push_num(i64::try_from(preimage_len).unwrap_or(0));
        b.push_op(OP_EQUALVERIFY);
    }

    let (digest, tag) = match rng.u32_range(0, 2) {
        0 => {
            b.push_op(OP_SHA256);
            (Sha256::digest(&preimage).to_vec(), "sha256")
        }
        1 => {
            b.push_op(OP_HASH256);
            let h1 = Sha256::digest(&preimage);
            (Sha256::digest(h1).to_vec(), "hash256")
        }
        _ => {
            b.push_op(OP_SHA256);
            b.push_op(OP_HASH256);
            let h1 = Sha256::digest(&preimage);
            let h2 = Sha256::digest(h1);
            (Sha256::digest(h2).to_vec(), "sha256_hash256")
        }
    };
    b.push_data_bytes(&digest);
    b.push_op(OP_EQUALVERIFY);
    if preimage_len == MAX_SCRIPT_OPERAND_BYTES {
        b.add_tag(format!("{tag}_520b"));
    } else {
        b.add_tag(tag);
    }
}

fn emit_guard_dup_ifdup(b: &mut ScriptBuilder, rng: &mut FuzzRng) {
    if rng.chance(1, 3) {
        // Test OP_IFDUP on false (empty) item: must NOT duplicate!
        b.add_witness_literal(Vec::new());
        b.push_op(OP_IFDUP);
        b.push_op(OP_0);
        b.push_op(OP_EQUALVERIFY);
        b.add_tag("ifdup_false");
    } else {
        let len = if rng.chance(1, 2) {
            MAX_SCRIPT_OPERAND_BYTES
        } else {
            rng.usize_range(1, 64)
        };
        let mut item = rng.bytes(len);
        if item.iter().all(|&x| x == 0) {
            item[0] = 1; // ensure truthy so IFDUP duplicates!
        }
        b.add_witness_literal(item.clone());
        b.push_op(OP_DUP);
        b.push_data_bytes(&item);
        b.push_op(OP_EQUALVERIFY);
        b.push_op(OP_IFDUP);
        b.push_op(OP_EQUALVERIFY);
        b.add_tag(if len == MAX_SCRIPT_OPERAND_BYTES {
            "dup_ifdup_520b"
        } else {
            "dup_ifdup"
        });
    }
}

fn emit_guard_stack_gymnastics(b: &mut ScriptBuilder, rng: &mut FuzzRng) {
    let item_len = if rng.chance(1, 2) {
        MAX_SCRIPT_OPERAND_BYTES
    } else {
        rng.usize_range(2, 48)
    };
    match rng.u32_range(0, 4) {
        0 => {
            // OP_SWAP on 2 items (top: b_val, under: a_val) -> SWAP -> top: a_val, under: b_val
            let a = rng.bytes(item_len);
            let bv = rng.bytes(item_len);
            b.add_witness_literal(bv.clone()); // top
            b.add_witness_literal(a.clone()); // under
            b.push_op(OP_SWAP);
            b.push_data_bytes(&a);
            b.push_op(OP_EQUALVERIFY);
            b.push_data_bytes(&bv);
            b.push_op(OP_EQUALVERIFY);
            b.add_tag("swap_520");
        }
        1 => {
            // OP_ROT on 3 items (bottom->top: x1, x2, x3) -> (x2, x3, x1)
            let x1 = rng.bytes(item_len.min(128));
            let x2 = rng.bytes(item_len.min(128));
            let x3 = rng.bytes(item_len.min(128));
            b.add_witness_literal(x3.clone());
            b.add_witness_literal(x2.clone());
            b.add_witness_literal(x1.clone());
            b.push_op(OP_ROT);
            b.push_data_bytes(&x1);
            b.push_op(OP_EQUALVERIFY);
            b.push_data_bytes(&x3);
            b.push_op(OP_EQUALVERIFY);
            b.push_data_bytes(&x2);
            b.push_op(OP_EQUALVERIFY);
            b.add_tag("rot");
        }
        2 => {
            // OP_2SWAP on 4 items (x1 x2 x3 x4 -- x3 x4 x1 x2)
            let xs: Vec<Vec<u8>> = (0..4).map(|_| rng.bytes(item_len.min(100))).collect();
            for x in xs.iter().rev() {
                b.add_witness_literal(x.clone());
            }
            b.push_op(OP_2SWAP);
            b.push_data_bytes(&xs[1]);
            b.push_op(OP_EQUALVERIFY);
            b.push_data_bytes(&xs[0]);
            b.push_op(OP_EQUALVERIFY);
            b.push_op(OP_2DROP);
            b.add_tag("2swap");
        }
        3 => {
            // OP_2ROT on 6 items (x1 x2 x3 x4 x5 x6 -- x3 x4 x5 x6 x1 x2)
            let xs: Vec<Vec<u8>> = (0..6).map(|_| rng.bytes(item_len.min(80))).collect();
            for x in xs.iter().rev() {
                b.add_witness_literal(x.clone());
            }
            b.push_op(OP_2ROT);
            b.push_data_bytes(&xs[1]);
            b.push_op(OP_EQUALVERIFY);
            b.push_data_bytes(&xs[0]);
            b.push_op(OP_EQUALVERIFY);
            b.push_op(OP_2DROP);
            b.push_op(OP_2DROP);
            b.add_tag("2rot");
        }
        _ => {
            // OP_ROLL depth d in 1..=3
            let d = rng.usize_range(1, 3);
            let xs: Vec<Vec<u8>> = (0..=d).map(|_| rng.bytes(item_len.min(128))).collect();
            // xs[0] is deepest (at index d from top), xs[d] is top!
            for x in xs.iter().rev() {
                b.add_witness_literal(x.clone());
            }
            b.push_num(i64::try_from(d).unwrap_or(1));
            b.push_op(OP_ROLL);
            b.push_data_bytes(&xs[0]);
            b.push_op(OP_EQUALVERIFY);
            for _ in 0..d {
                b.push_op(OP_DROP);
            }
            b.add_tag(format!("roll_{d}"));
        }
    }
}

fn emit_guard_arithmetic(b: &mut ScriptBuilder, rng: &mut FuzzRng) {
    let pick_num = |rng: &mut FuzzRng| -> i64 {
        match rng.u32_range(0, 7) {
            0 => 0,
            1 => -1,
            2 => 1,
            3 => 16,
            4 => 127,
            5 => -128,
            6 => rng.i64_range(-50_000, 50_000),
            _ => rng.i64_range(-1_000_000_000, 1_000_000_000),
        }
    };
    let a = pick_num(rng);
    let bv = pick_num(rng);

    match rng.u32_range(0, 5) {
        0 => {
            // (a + b) - 1 + 1 == a + b
            b.add_witness_literal(encode_script_num(bv)); // top
            b.add_witness_literal(encode_script_num(a)); // under
            b.push_op(OP_ADD);
            b.push_op(OP_1SUB);
            b.push_op(OP_1ADD);
            b.push_num(a + bv);
            b.push_op(OP_NUMEQUALVERIFY);
        }
        1 => {
            // ABS(NEGATE(a - b)) == (a - b).abs()
            b.add_witness_literal(encode_script_num(bv));
            b.add_witness_literal(encode_script_num(a));
            b.push_op(OP_SUB);
            b.push_op(OP_NEGATE);
            b.push_op(OP_ABS);
            b.push_num((a - bv).abs());
            b.push_op(OP_NUMEQUALVERIFY);
        }
        2 => {
            // MIN / MAX / WITHIN
            let lo = a.min(bv);
            let hi = a.max(bv).saturating_add(1).min(i64::from(i32::MAX));
            b.add_witness_literal(encode_script_num(bv));
            b.add_witness_literal(encode_script_num(a));
            b.push_op(OP_MIN);
            b.push_num(lo);
            b.push_num(hi);
            b.push_op(OP_WITHIN);
            b.push_op(OP_VERIFY);
        }
        3 => {
            // MAX + GREATERTHANOREQUAL + LESSTHANOREQUAL + BOOLAND
            let mx = a.max(bv);
            b.add_witness_literal(encode_script_num(bv));
            b.add_witness_literal(encode_script_num(a));
            b.push_op(OP_MAX);
            b.push_op(OP_DUP);
            b.push_num(mx);
            b.push_op(OP_GREATERTHANOREQUAL);
            b.push_op(OP_SWAP);
            b.push_num(mx);
            b.push_op(OP_LESSTHANOREQUAL);
            b.push_op(OP_BOOLAND);
            b.push_op(OP_VERIFY);
        }
        4 => {
            // LESSTHAN / GREATERTHAN / NUMNOTEQUAL / BOOLOR
            let x = a.clamp(-100_000, 100_000);
            b.add_witness_literal(encode_script_num(x));
            b.push_op(OP_DUP);
            b.push_num(x + 1);
            b.push_op(OP_LESSTHAN);
            b.push_op(OP_SWAP);
            b.push_num(x - 1);
            b.push_op(OP_GREATERTHAN);
            b.push_op(OP_BOOLOR);
            b.push_op(OP_VERIFY);
            b.push_num(x);
            b.push_num(x + 1);
            b.push_op(OP_NUMNOTEQUAL);
            b.push_op(OP_VERIFY);
        }
        _ => {
            // OP_DEPTH + OP_0NOTEQUAL + OP_NOT + OP_NOT + OP_NOP (self-contained even on empty stack!)
            b.push_op(OP_1);
            b.push_op(OP_NOP);
            b.push_op(OP_DEPTH);
            b.push_op(OP_0NOTEQUAL);
            b.push_op(OP_NOT);
            b.push_op(OP_NOT);
            b.push_op(OP_VERIFY);
            b.push_op(OP_DROP);
        }
    }
    b.add_tag("arith");
}

fn emit_guard_cltv(b: &mut ScriptBuilder, rng: &mut FuzzRng, lock_time_raw: u32) {
    let req_lt = if lock_time_raw >= LOCKTIME_TIMESTAMP_THRESHOLD {
        rng.u32_range(LOCKTIME_TIMESTAMP_THRESHOLD, lock_time_raw)
    } else {
        rng.u32_range(0, lock_time_raw)
    };
    b.push_num(i64::from(req_lt));
    b.push_op(OP_CHECKLOCKTIMEVERIFY);
    b.push_op(OP_DROP);
    b.needs_cltv = true;
    b.add_tag(if lock_time_raw >= LOCKTIME_TIMESTAMP_THRESHOLD {
        "cltv_time"
    } else {
        "cltv_height"
    });
}

fn emit_guard_declined_pqsig(b: &mut ScriptBuilder) {
    let slot = b.alloc_key();
    b.add_witness_literal(Vec::new()); // empty sig -> returns false cleanly without charging budget!
    b.push_pk(slot);
    b.push_op(OP_CHECKPQSIG);
    b.push_op(OP_NOT);
    b.push_op(OP_VERIFY);
    b.add_tag("declined_empty_sig");
}

fn emit_guard_filler_drops(
    b: &mut ScriptBuilder,
    rng: &mut FuzzRng,
    count_range: std::ops::RangeInclusive<usize>,
    max_len: usize,
) {
    let n = rng.usize_range(*count_range.start(), *count_range.end());
    for _ in 0..n {
        let len = rng.usize_range(0, max_len);
        b.add_witness_literal(rng.bytes(len));
    }
    let pairs = n / 2;
    for _ in 0..pairs {
        b.push_op(OP_2DROP);
    }
    if n % 2 == 1 {
        b.push_op(OP_DROP);
    }
    b.add_tag("filler_drop");
}

fn emit_guard_dead_decoy_branch(b: &mut ScriptBuilder, rng: &mut FuzzRng) {
    // Unexecuted branch holding decoy PQ checks, 520B pushes, OP_RETURN, CLTV, arithmetic!
    let use_notif = rng.chance(1, 2);
    if use_notif {
        b.push_op(OP_1);
        b.push_op(OP_NOTIF);
    } else {
        b.push_op(OP_0);
        b.push_op(OP_IF);
    }
    let decoy_pk = rng.bytes(zcash_transparent::pq::bonsai::PUBLIC_KEY_BYTES);
    b.push_data_bytes(&decoy_pk);
    b.push_op(OP_CHECKPQSIG);
    b.push_data_bytes(&rng.bytes(MAX_SCRIPT_OPERAND_BYTES));
    b.push_op(OP_RETURN);
    b.push_op(OP_ENDIF);
    b.add_tag("dead_decoy_branch");
}

fn emit_guard_altstack_blob(b: &mut ScriptBuilder, rng: &mut FuzzRng) {
    // Stashes a large (>520B, up to 2048B!) witness blob on the altstack and brings it back!
    let len = if rng.chance(1, 2) {
        rng.usize_range(521, 2048)
    } else {
        rng.usize_range(1, 64)
    };
    let blob = rng.bytes(len);
    b.add_witness_literal(blob.clone());
    b.push_op(OP_TOALTSTACK);
    b.push_op(OP_NOP);
    b.push_op(OP_FROMALTSTACK);
    if len <= MAX_SCRIPT_OPERAND_BYTES {
        b.push_data_bytes(&blob);
        b.push_op(OP_EQUALVERIFY);
    } else {
        b.push_op(OP_DROP);
    }
    b.add_tag(if len > MAX_SCRIPT_OPERAND_BYTES {
        "altstack_gt520"
    } else {
        "altstack"
    });
}

fn emit_guard_nip_large_filler(b: &mut ScriptBuilder, rng: &mut FuzzRng) {
    // OP_NIP drops an item under top WITHOUT 520B operand cap!
    let big_len = rng.usize_range(521, 2048);
    let big = rng.bytes(big_len);
    let top = vec![0x42];
    b.add_witness_literal(top.clone()); // top
    b.add_witness_literal(big); // under (nipped!)
    b.push_op(OP_NIP);
    b.push_data_bytes(&top);
    b.push_op(OP_EQUALVERIFY);
    b.add_tag("nip_gt520");
}

fn emit_guard_optional_if_guard(b: &mut ScriptBuilder, rng: &mut FuzzRng, lock_time_raw: u32) {
    // OP_IF without OP_ELSE (taken or skipped via witness selector!)
    let take = rng.chance(1, 2);
    let use_notif = rng.chance(1, 2);
    let selector = match (take, use_notif) {
        (true, false) | (false, true) => vec![0x01],
        (false, false) | (true, true) => Vec::new(),
    };
    b.add_witness_literal(selector);
    b.push_op(if use_notif { OP_NOTIF } else { OP_IF });
    if take {
        emit_guard_arithmetic(b, rng);
        if lock_time_raw > 0 && rng.chance(1, 3) {
            emit_guard_cltv(b, rng, lock_time_raw);
        }
    } else {
        // Untaken branch decoy
        b.push_op(OP_RETURN);
    }
    b.push_op(OP_ENDIF);
    b.add_tag(if use_notif { "notif_opt" } else { "if_opt" });
}

/// Emits a composable authentication AST leaving exactly `0x01` (true) on the stack.
fn emit_auth_ast(
    b: &mut ScriptBuilder,
    rng: &mut FuzzRng,
    max_sigs: usize,
    depth: usize,
    lock_time_raw: u32,
) {
    if depth > 0 && b.op_count < 150 && b.body_bytes < 7_000 && rng.chance(3, 5) {
        // Nested OP_IF / OP_NOTIF ... OP_ELSE ... OP_ENDIF!
        let use_notif = rng.chance(1, 2);
        let take_first = rng.chance(1, 2);
        let selector = match (take_first, use_notif) {
            (true, false) | (false, true) => vec![0x01],
            (false, false) | (true, true) => Vec::new(),
        };
        b.add_witness_literal(selector);
        b.push_op(if use_notif { OP_NOTIF } else { OP_IF });
        if take_first {
            emit_auth_ast(b, rng, max_sigs, depth - 1, lock_time_raw);
            b.push_op(OP_ELSE);
            emit_decoy_auth_branch(b, rng);
        } else {
            emit_decoy_auth_branch(b, rng);
            b.push_op(OP_ELSE);
            emit_auth_ast(b, rng, max_sigs, depth - 1, lock_time_raw);
        }
        b.push_op(OP_ENDIF);
        b.add_tag(if use_notif {
            format!("notif_d{depth}")
        } else {
            format!("if_d{depth}")
        });
        return;
    }

    // Leaf auth gadget! Optionally wrap with an inner CLTV guard when lock_time is active!
    if lock_time_raw > 0 && b.op_count < 160 && rng.chance(1, 3) {
        emit_guard_cltv(b, rng, lock_time_raw);
    }
    match rng.u32_range(0, 11) {
        0 => {
            // Single key with OP_TOALTSTACK + optional 0 OP_ROLL directly on 7,812B signature!
            let slot = b.alloc_key();
            b.add_witness_sig(slot);
            b.push_op(OP_TOALTSTACK);
            if b.op_count < 160 {
                emit_guard_arithmetic(b, rng);
            }
            b.push_op(OP_FROMALTSTACK);
            if rng.chance(2, 3) {
                // `0 OP_ROLL` moves nothing, so consensus MUST allow it even on a 7,812B signature!
                b.push_op(OP_0);
                b.push_op(OP_ROLL);
                b.add_tag("zero_roll_on_sig");
            }
            b.push_pk(slot);
            b.push_op(OP_CHECKPQSIG);
            b.add_tag("altstack_sig");
        }
        1 if max_sigs >= 2 => {
            // Chained OP_CHECKPQSIGVERIFY across 2..=min(3, max_sigs) keys!
            let cnt = rng.usize_range(2, max_sigs.min(3));
            for _ in 0..cnt {
                let slot = b.alloc_key();
                b.add_witness_sig(slot);
                b.push_pk(slot);
                b.push_op(OP_CHECKPQSIGVERIFY);
            }
            b.push_op(OP_1);
            b.add_tag(format!("chained_verify_{cnt}"));
        }
        2 if max_sigs >= 2 => {
            // Weird-base OP_CHECKPQSIGADD threshold!
            let k = rng.usize_range(2, max_sigs.min(4));
            let n = rng.usize_range(k, (k + 3).min(8));
            emit_threshold_body(b, rng, k, n);
        }
        3 => {
            // Direct OP_SIZE check on a real 7,812-byte Bonsai signature before OP_CHECKPQSIG!
            let slot = b.alloc_key();
            b.add_witness_sig(slot);
            b.push_op(OP_SIZE);
            b.push_num(i64::try_from(ParameterSet::Bonsai.signature_bytes()).unwrap_or(7812));
            b.push_op(OP_EQUALVERIFY);
            b.push_pk(slot);
            b.push_op(OP_CHECKPQSIG);
            b.add_tag("sig_size_7812_check");
        }
        4 if max_sigs >= 2 => {
            // Multi-sig altstack LIFO juggler: stash TWO 7,812B signatures onto altstack,
            // run a hash/arith puzzle on the main stack, then pop & verify both in LIFO order!
            let s1 = b.alloc_key();
            let s2 = b.alloc_key();
            b.add_witness_sig(s1);
            b.add_witness_sig(s2);
            b.push_op(OP_TOALTSTACK); // s1 bottom of altstack
            b.push_op(OP_TOALTSTACK); // s2 top of altstack
            if b.op_count < 150 {
                emit_guard_hashlock(b, rng);
            }
            b.push_op(OP_FROMALTSTACK); // pops s2
            b.push_op(OP_0);
            b.push_op(OP_ROLL);
            b.push_pk(s2);
            b.push_op(OP_CHECKPQSIGVERIFY);
            b.push_op(OP_FROMALTSTACK); // pops s1
            b.push_pk(s1);
            b.push_op(OP_CHECKPQSIG);
            b.add_tag("altstack_multi_sig_juggle");
        }
        5 => {
            // Inverted declined signature: `OP_0 <pk> OP_CHECKPQSIG OP_NOT` (0 real sigs -> legal!).
            // Combine with a hashlock so the coin isn't trivially anyone-can-spend without preimage.
            if b.op_count < 160 {
                emit_guard_hashlock(b, rng);
            }
            let slot = b.alloc_key();
            b.add_witness_literal(Vec::new()); // declined empty sig!
            b.push_pk(slot);
            b.push_op(OP_CHECKPQSIG);
            b.push_op(OP_NOT);
            b.add_tag("inverted_declined_pqsig");
        }
        6 => {
            // Keyless pure hash+arith+CLTV PQ script (0 Bonsai keys, 0 CHECKPQSIG* opcodes!).
            emit_guard_hashlock(b, rng);
            if b.op_count < 160 {
                emit_guard_32bit_boundary_arith(b, rng);
            }
            b.push_op(OP_1);
            b.add_tag("keyless_pq_puzzle");
        }
        7 => {
            // 0-of-N all-declined OP_CHECKPQSIGADD threshold (`base == target`, 0 real sigs!).
            let n = rng.usize_range(2, 5);
            let base = rng.i64_range(-50, 50);
            for _ in 0..n {
                b.add_witness_literal(Vec::new()); // all declined!
            }
            b.push_num(base);
            for _ in 0..n {
                let s = b.alloc_key();
                b.push_pk(s);
                b.push_op(OP_CHECKPQSIGADD);
            }
            b.push_num(base);
            b.push_op(OP_NUMEQUAL);
            b.add_tag(format!("thresh_0of{n}_all_declined"));
        }
        8 if max_sigs >= 2 => {
            // Duplicate-pubkey threshold: same Bonsai key slot reused twice on the same digest!
            let s = b.alloc_key();
            let sign_both = rng.chance(1, 2);
            b.add_witness_sig(s);
            if sign_both {
                b.add_witness_sig(s);
            } else {
                b.add_witness_literal(Vec::new());
            }
            b.push_pk(s);
            b.push_op(OP_CHECKPQSIG);
            b.push_pk(s);
            b.push_op(OP_CHECKPQSIGADD);
            b.push_num(if sign_both { 2 } else { 1 });
            b.push_op(OP_NUMEQUAL);
            b.add_tag(if sign_both {
                "dup_pubkey_2of2_signed"
            } else {
                "dup_pubkey_1of2_mixed"
            });
        }
        9 => {
            // Sparse 1-of-N threshold (up to 1-of-25 with 24 declined OP_0 slots + 1 real sig!).
            let n = if rng.chance(1, 2) {
                25
            } else {
                rng.usize_range(4, 15)
            };
            emit_threshold_body(b, rng, 1, n);
            if n == 25 {
                b.add_tag("sparse_1of25_declined");
            }
        }
        _ => {
            // Single OP_CHECKPQSIGVERIFY OP_1 or plain OP_CHECKPQSIG
            let slot = b.alloc_key();
            b.add_witness_sig(slot);
            b.push_pk(slot);
            if rng.chance(1, 2) {
                b.push_op(OP_CHECKPQSIGVERIFY);
                b.push_op(OP_1);
                b.add_tag("single_verify");
            } else {
                b.push_op(OP_CHECKPQSIG);
                b.add_tag("single_sig");
            }
        }
    }
}

fn emit_decoy_auth_branch(b: &mut ScriptBuilder, rng: &mut FuzzRng) {
    // Syntactically valid decoy branch using synthetic pubkey bytes (never executed).
    let fake_pk = rng.bytes(zcash_transparent::pq::bonsai::PUBLIC_KEY_BYTES);
    match rng.u32_range(0, 2) {
        0 => {
            b.push_data_bytes(&fake_pk);
            b.push_op(OP_CHECKPQSIG);
        }
        1 => {
            b.push_data_bytes(&fake_pk);
            b.push_op(OP_CHECKPQSIGVERIFY);
            b.push_op(OP_1);
        }
        _ => {
            let fake_pk2 = rng.bytes(zcash_transparent::pq::bonsai::PUBLIC_KEY_BYTES);
            b.push_data_bytes(&fake_pk);
            b.push_op(OP_CHECKPQSIG);
            b.push_data_bytes(&fake_pk2);
            b.push_op(OP_CHECKPQSIGADD);
            b.push_num(2);
            b.push_op(OP_NUMEQUAL);
        }
    }
}

fn emit_threshold_body(b: &mut ScriptBuilder, rng: &mut FuzzRng, k: usize, n: usize) {
    let mut active_indices: Vec<usize> = (0..n).collect();
    rng.shuffle(&mut active_indices);
    active_indices.truncate(k);
    active_indices.sort_unstable();

    let mut slots = Vec::with_capacity(n);
    for i in 0..n {
        let s = b.alloc_key();
        slots.push(s);
        if active_indices.binary_search(&i).is_ok() {
            b.add_witness_sig(s);
        } else {
            b.add_witness_literal(Vec::new());
        }
    }

    let weird_base = rng.chance(1, 2);
    if weird_base {
        let base: i64 = match rng.u32_range(0, 4) {
            0 => -1,
            1 => 0,
            2 => -i64::try_from(k).unwrap_or(1), // target becomes 0!
            3 => i64::from(i32::MAX) - i64::try_from(n).unwrap_or(1), // 4-byte max boundary!
            _ => rng.i64_range(-500, 500),
        };
        b.push_num(base);
        for &s in &slots {
            b.push_pk(s);
            b.push_op(OP_CHECKPQSIGADD);
        }
        let target = base + i64::try_from(k).unwrap_or(0);
        b.push_num(target);
        b.push_op(if rng.chance(2, 3) {
            OP_NUMEQUAL
        } else {
            OP_GREATERTHANOREQUAL
        });
        b.add_tag(format!("thresh_base_{k}of{n}"));
    } else {
        for (i, &s) in slots.iter().enumerate() {
            b.push_pk(s);
            b.push_op(if i == 0 {
                OP_CHECKPQSIG
            } else {
                OP_CHECKPQSIGADD
            });
        }
        b.push_num(i64::try_from(k).unwrap_or(1));
        b.push_op(if rng.chance(3, 4) {
            OP_NUMEQUAL
        } else {
            OP_GREATERTHANOREQUAL
        });
        b.add_tag(format!("thresh_{k}of{n}"));
    }
}

fn build_threshold_lock(
    rng: &mut FuzzRng,
    k: usize,
    n: usize,
) -> (LockTemplate, usize, bool, Vec<String>) {
    let mut b = ScriptBuilder::new();
    emit_threshold_body(&mut b, rng, k, n);
    let sigs = b.active_sigs;
    let tags = b.tags.clone();
    (b.finish(), sigs, false, tags)
}

// ============================================================================
// Exact Consensus & Relay Boundary Slammer Locks
// ============================================================================

/// Exact 201 counted opcodes (including skipped `OP_CHECKPQSIG`s inside an unexecuted `OP_IF`!).
fn build_201_op_lock(rng: &mut FuzzRng) -> (LockTemplate, usize, bool, Vec<String>) {
    let mut b = ScriptBuilder::new();
    // 1 (`OP_IF`) + 198 skipped `OP_CHECKPQSIG` + 1 (`OP_ENDIF`) + 1 real `OP_CHECKPQSIG` = 201 ops!
    let use_skipped_pq_checks = rng.chance(2, 3);
    if use_skipped_pq_checks {
        b.push_op(OP_0); // push opcode, not counted
        b.push_op(OP_IF); // op 1
        for _ in 0..198 {
            b.push_op(OP_CHECKPQSIG); // ops 2..=199 (skipped checks still count!)
        }
        b.push_op(OP_ENDIF); // op 200
        b.add_tag("skipped_198_checkpqsig");
    } else {
        for _ in 0..200 {
            b.push_op(OP_NOP); // ops 1..=200
        }
        b.add_tag("200_nops");
    }
    let slot = b.alloc_key();
    b.add_witness_sig(slot);
    b.push_pk(slot);
    b.push_op(OP_CHECKPQSIG); // op 201!
    b.add_tag("exact_201_ops");
    let tags = b.tags.clone();
    (b.finish(), 1, false, tags)
}

/// Near/exact 10,000-byte (`MAX_BODY_BYTES`) script body using unexecuted 520B pushes!
fn build_near_10k_body_lock(rng: &mut FuzzRng) -> (LockTemplate, usize, bool, Vec<String>) {
    let mut b = ScriptBuilder::new();
    // Target body = exact 10,000 bytes (or 9,999 bytes)!
    let target_body = if rng.chance(2, 3) {
        MAX_BODY_BYTES
    } else {
        MAX_BODY_BYTES - 1
    };
    // Overhead: OP_0(1) + OP_IF(1) + ... + OP_ENDIF(1) + 40B pk push(41) + OP_CHECKPQSIG(1) = 45 bytes.
    let mut payload_budget = target_body - 45;
    b.push_op(OP_0);
    b.push_op(OP_IF);
    // Each 520-byte push takes 3 + 520 = 523 bytes and 0 counted ops!
    while payload_budget >= 523 {
        b.push_data_bytes(&rng.bytes(MAX_SCRIPT_OPERAND_BYTES));
        payload_budget -= 523;
    }
    // Fill remaining exact bytes cleanly with smaller pushes / OP_NOPs.
    while payload_budget > 0 {
        if payload_budget >= 4 {
            let chunk = (payload_budget - 3).min(MAX_SCRIPT_OPERAND_BYTES);
            let enc = push_data(&rng.bytes(chunk));
            if enc.len() <= payload_budget {
                b.push_raw_bytes(&enc, 0);
                payload_budget -= enc.len();
                continue;
            }
        }
        b.push_op(OP_NOP);
        payload_budget -= 1;
    }
    b.push_op(OP_ENDIF);
    let slot = b.alloc_key();
    b.add_witness_sig(slot);
    b.push_pk(slot);
    b.push_op(OP_CHECKPQSIG);
    b.add_tag(format!("body_{target_body}b"));
    let tags = b.tags.clone();
    (b.finish(), 1, false, tags)
}

/// Pushes an exact 7,812-byte (`MAX_ARGUMENT_BYTES`) non-signature filler dropped via `OP_DROP`.
fn build_7812_filler_lock(rng: &mut FuzzRng) -> (LockTemplate, usize, bool, Vec<String>) {
    let mut b = ScriptBuilder::new();
    let count = rng.usize_range(1, 3);
    for _ in 0..count {
        b.add_witness_literal(rng.bytes(MAX_ARGUMENT_BYTES));
    }
    for _ in 0..count {
        b.push_op(OP_DROP);
    }
    let slot = b.alloc_key();
    b.add_witness_sig(slot);
    b.push_pk(slot);
    b.push_op(OP_CHECKPQSIG);
    b.add_tag(format!("max_arg_7812x{count}"));
    let tags = b.tags.clone();
    (b.finish(), 1, false, tags)
}

/// Padded single-key lock hitting exact `target_script_sig_bytes` (up to `MAX_STANDARD_PQ_SCRIPTSIG_SIZE`).
fn build_exact_padded_script_lock(
    rng: &mut FuzzRng,
    target_script_sig_bytes: usize,
) -> Result<(LockTemplate, usize, bool, Vec<String>)> {
    let sig_push_bytes = 3 + ParameterSet::Bonsai.signature_bytes(); // 7815
    // Choose enough OP_DROP items to reach target_script_sig_bytes cleanly!
    let min_drops = ((target_script_sig_bytes.saturating_sub(sig_push_bytes + 80))
        / sig_push_bytes)
        + 1;
    let drops = min_drops.max(1);
    // Body = `drops` * OP_DROP (1B each) + 41B pk push + OP_CHECKPQSIG(1B).
    let body_len = drops + 42;
    let body_push_len = push_data(&vec![0u8; body_len]).len();

    let mut rest = target_script_sig_bytes
        .checked_sub(sig_push_bytes + body_push_len)
        .ok_or_else(|| eyre!("target scriptSig {target_script_sig_bytes} too small"))?;

    // Compute exact filler payload sizes so total scriptSig == target_script_sig_bytes!
    let mut filler_data_lens = Vec::with_capacity(drops);
    for left in (1..=drops).rev() {
        let max_push = rest.saturating_sub(3 * (left - 1)).min(sig_push_bytes);
        let push_len = (3..=max_push)
            .rev()
            .find(|&sz| {
                let dlen = match sz {
                    2..=76 => sz - 1,
                    78..=257 => sz - 2,
                    259..=7815 => sz - 3,
                    _ => return false,
                };
                if dlen > MAX_ARGUMENT_BYTES || (dlen == 1) {
                    return false;
                }
                push_data(&vec![0x5a; dlen]).len() == sz
            })
            .ok_or_else(|| eyre!("cannot partition {rest} bytes across {left} pushes"))?;
        let dlen = match push_len {
            2..=76 => push_len - 1,
            78..=257 => push_len - 2,
            _ => push_len - 3,
        };
        filler_data_lens.push(dlen);
        rest -= push_len;
    }
    ensure!(rest == 0, "residual {rest} bytes in padded script");

    let mut b = ScriptBuilder::new();
    for dlen in filler_data_lens {
        b.add_witness_literal(rng.bytes(dlen));
    }
    let slot = b.alloc_key();
    b.add_witness_sig(slot);
    for _ in 0..drops {
        b.push_op(OP_DROP);
    }
    b.push_pk(slot);
    b.push_op(OP_CHECKPQSIG);
    b.add_tag(format!("exact_script_{target_script_sig_bytes}b"));
    let tags = b.tags.clone();
    Ok((b.finish(), 1, false, tags))
}

/// Calibrates the second input of a 2-input `ExactMempoolTxMax` spec so the serialized tx is
/// **exactly** `MEMPOOL_MAX_TRANSACTION_BYTES` (320,000 bytes)!
fn calibrate_mempool_max_spec(spec: &mut ValidCaseSpec, ctx: &FuzzGenContext) -> Result<()> {
    spec.shared_lock = false;
    let mut second_target = 159_500usize;
    let mut cal_rng = FuzzRng::from_seed(0x3200_0000);
    for _ in 0..4 {
        let (tpl1, _, _, _) = build_exact_padded_script_lock(&mut cal_rng, second_target)?;
        spec.pq_locks[1] = tpl1;
        let prov = dry_run_provision_case_spec(
            spec,
            "cal-320k",
            ctx.network,
            &ctx.return_address,
        )?;
        let tx = build_placeholder_tx_for_verify(&prov, &ctx.return_address)?;
        let actual = tx.zcash_serialize_to_vec()?.len();
        if actual == MEMPOOL_MAX_TRANSACTION_BYTES {
            return Ok(());
        }
        second_target = (second_target + MEMPOOL_MAX_TRANSACTION_BYTES)
            .checked_sub(actual)
            .ok_or_else(|| eyre!("tx size {actual} exceeded 320,000B during calibration"))?;
    }
    Err(eyre!(
        "could not calibrate ExactMempoolTxMax to {MEMPOOL_MAX_TRANSACTION_BYTES} bytes"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        cases::{build_signed_case_spend, provision_case_spec, ConfirmedLegacyCaseCoin, ConfirmedPqCoin},
        keys::{BonsaiSignerStore, TreasuryKey},
    };
    use zakura_chain::transparent::OutPoint;

    #[test]
    fn fuzz_generator_produces_valid_scripts_across_all_profiles() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let key = TreasuryKey::generate_to_file(&tmp.path().join("t.key"), NetworkMode::Regtest)?;

        for profile in [
            FuzzProfile::ScriptAst,
            FuzzProfile::ThresholdZoo,
            FuzzProfile::BoundarySlammer,
            FuzzProfile::TopologyZoo,
            FuzzProfile::Chaos,
        ] {
            let ctx = FuzzGenContext {
                network: NetworkMode::Regtest,
                tip_height: 500,
                return_address: key.address(),
                profile,
                max_sigs_per_tx: 20,
            };
            let wave = generate_fuzz_wave(0x1337_cafe, 0, 20, &ctx)?;
            assert_eq!(wave.len(), 20);
            for item in &wave {
                assert!(item.quoted_spend_fee_zats > 0);
                assert!(item.required_funding_zats > item.quoted_spend_fee_zats);
            }
        }
        Ok(())
    }

    #[test]
    fn fuzz_generated_cases_pass_real_bonsai_signing_and_zakura_script() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let key = TreasuryKey::generate_to_file(&tmp.path().join("t.key"), NetworkMode::Regtest)?;
        let store = BonsaiSignerStore::open(tmp.path())?;

        // Sign and locally verify real Bonsai spends across all 5 profiles!
        for (i, profile) in [
            FuzzProfile::ScriptAst,
            FuzzProfile::ThresholdZoo,
            FuzzProfile::BoundarySlammer,
            FuzzProfile::TopologyZoo,
            FuzzProfile::Chaos,
        ]
        .into_iter()
        .enumerate()
        {
            let ctx = FuzzGenContext {
                network: NetworkMode::Regtest,
                tip_height: 500,
                return_address: key.address(),
                profile,
                max_sigs_per_tx: 6,
            };
            let gen_case = generate_fuzz_case(999, i as u64, &ctx)?;
            let prov = provision_case_spec(
                &gen_case.spec,
                &format!("real-sign-{i}"),
                NetworkMode::Regtest,
                &key.address(),
                &store,
            )?;

            let mut pq_coins = Vec::new();
            let mut leg_coins = Vec::new();
            for (slot_idx, slot) in prov.coin_slots.iter().enumerate() {
                let op = OutPoint {
                    hash: zakura_chain::transaction::Hash([0xaa + i as u8; 32]),
                    index: slot_idx as u32,
                };
                if let Some(lidx) = slot.lock_index {
                    pq_coins.push(ConfirmedPqCoin {
                        outpoint: op,
                        value_zats: slot.value_zats,
                        lock: prov.locks[lidx].pq_lock()?,
                    });
                } else {
                    leg_coins.push(ConfirmedLegacyCaseCoin {
                        outpoint: op,
                        value_zats: slot.value_zats,
                        script_pubkey: key.p2pkh_script().as_raw_bytes().to_vec(),
                    });
                }
            }

            let (built, charges) = build_signed_case_spend(
                &prov,
                &key.address(),
                &pq_coins,
                &leg_coins,
                &store,
                std::slice::from_ref(&key),
            )?;
            assert!(!charges.is_empty(), "expected real Bonsai signature charges");
            // Real ECDSA DER signatures can be 1-2 bytes shorter than the 73-byte dry-run
            // placeholder on mixed legacy+PQ cases, reducing ZIP 317 actions by at most 1 per legacy input.
            assert!(
                built.fee_zats <= gen_case.quoted_spend_fee_zats
                    && gen_case.quoted_spend_fee_zats - built.fee_zats <= 400 * (leg_coins.len() as i64).max(1),
                "unexpected fee delta: built={}, quoted={}",
                built.fee_zats,
                gen_case.quoted_spend_fee_zats
            );
        }
        Ok(())
    }
}
