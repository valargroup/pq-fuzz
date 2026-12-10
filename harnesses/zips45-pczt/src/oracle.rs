//! Independent spec oracles and observability helpers for Target #32 (`pczt_hostile_host_signer`).
//!
//! Computes ZIP 248 v7 `txid`, PQ signature digests, single-key commitments, and fees
//! directly from raw bytes / fields without calling Common's `TxIdDigester` or
//! `V7SignatureHashes`.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Once, OnceLock};

use blake2b_simd::Params;
use sha2::{Digest as _, Sha256, Sha512};
use transparent::{
    address::Script,
    bundle::{OutPoint, TxOut},
    pq::ParameterSet,
};
use zcash_primitives::transaction::{
    Authorization, TransactionData,
    v7::{PqTxOut, ValueDeltas},
};
use zcash_protocol::{
    TxId,
    consensus::BranchId,
    constants::{V7_TX_VERSION, V7_VERSION_GROUP_ID},
    value::{ZatBalance, Zatoshis},
};

/// Whether `FUZZ_TRACE=1` is set in the environment.
pub fn trace_enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var("FUZZ_TRACE").as_deref() == Ok("1"))
}

/// Whether `FUZZ_DEFER_KNOWN_BUGS=1` is set in the environment.
pub fn defer_known_bugs() -> bool {
    static DEFER: OnceLock<bool> = OnceLock::new();
    *DEFER.get_or_init(|| std::env::var("FUZZ_DEFER_KNOWN_BUGS").as_deref() == Ok("1"))
}

#[macro_export]
macro_rules! fuzz_trace {
    ($($arg:tt)*) => {
        if $crate::oracle::trace_enabled() {
            eprintln!("[pczt-hostile-trace] {}", format_args!($($arg)*));
        }
    };
}

/// Atomic reachability counter.
pub struct Counter(AtomicU64);

impl Counter {
    pub const fn new() -> Self {
        Self(AtomicU64::new(0))
    }

    pub fn inc(&self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }

    pub fn add(&self, n: u64) {
        self.0.fetch_add(n, Ordering::Relaxed);
    }

    pub fn get(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

pub fn register_atexit(once: &Once, f: extern "C" fn()) {
    once.call_once(|| unsafe {
        libc::atexit(f);
    });
}

// =============================================================================
// Minimal script push and SHA-256 single-key commitment oracle (transaction-10)
// =============================================================================

/// Format 0 script commitment on main: BLAKE2b-256 personalized `ZcashIP273Script`
/// (it was SHA-256 at the campaign's pins).
pub fn script_commitment(data: &[u8]) -> [u8; 32] {
    Params::new()
        .hash_length(32)
        .personal(b"ZcashIP273Script")
        .hash(data)
        .as_bytes()
        .try_into()
        .unwrap()
}

/// Independent single-key body `0x28 || pk || 0xba` for a 40-byte Bonsai pk.
pub fn independent_single_key_body(pk: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(pk.len() + 2);
    body.push(pk.len() as u8);
    body.extend_from_slice(pk);
    body.push(zcash_script::pq::OP_CHECKPQSIG);
    body
}

pub fn independent_single_key_commitment(pk: &[u8]) -> [u8; 32] {
    script_commitment(&independent_single_key_body(pk))
}

/// Shortest (canonical) Bitcoin/Zcash push of `value`.
pub fn minimal_push(value: &[u8]) -> Vec<u8> {
    if value.is_empty() {
        return vec![0x00];
    }
    if value.len() == 1 {
        let b = value[0];
        if b == 0x81 {
            return vec![0x4f];
        }
        if (1..=16).contains(&b) {
            return vec![0x50 + b];
        }
        return vec![0x01, b];
    }
    let mut out = Vec::with_capacity(value.len() + 5);
    if value.len() < 0x4c {
        out.push(value.len() as u8);
    } else if value.len() < 0x100 {
        out.push(0x4c);
        out.push(value.len() as u8);
    } else if value.len() < 0x10000 {
        out.push(0x4d);
        out.extend_from_slice(&(value.len() as u16).to_le_bytes());
    } else {
        out.push(0x4e);
        out.extend_from_slice(&(value.len() as u32).to_le_bytes());
    }
    out.extend_from_slice(value);
    out
}

/// Builds a canonical single-key PQ `scriptSig`: `push(sig || SIGHASH_ALL) || push(body)`.
pub fn build_single_key_script_sig(bare_sig: &[u8], body: &[u8], hash_type: u8) -> Vec<u8> {
    let mut sig_with_ht = Vec::with_capacity(bare_sig.len() + 1);
    sig_with_ht.extend_from_slice(bare_sig);
    sig_with_ht.push(hash_type);
    let mut out = minimal_push(&sig_with_ht);
    out.extend_from_slice(&minimal_push(body));
    out
}

/// Builds a valid k-of-n threshold body:
/// `<pk_0> OP_CHECKPQSIG <pk_1> OP_CHECKPQSIGADD ... <pk_{n-1}> OP_CHECKPQSIGADD OP_<k> OP_NUMEQUAL`
pub fn build_threshold_body(pks: &[&[u8]], k: u8) -> Vec<u8> {
    assert!(!pks.is_empty());
    assert!((1..=16).contains(&k));
    let mut body = Vec::new();
    for (i, pk) in pks.iter().enumerate() {
        body.extend_from_slice(&minimal_push(pk));
        if i == 0 {
            body.push(zcash_script::pq::OP_CHECKPQSIG);
        } else {
            body.push(zcash_script::pq::OP_CHECKPQSIGADD);
        }
    }
    body.push(0x50 + k); // OP_1..OP_16
    body.push(0x9c); // OP_NUMEQUAL
    body
}

/// Builds a canonical threshold `scriptSig` for `build_threshold_body(pks, k)`:
/// Arguments are pushed in REVERSE key order (`sig_{n-1}` down to `sig_0`), then `body`.
/// Because `body` starts with `pk_0 CHECKPQSIG` (consuming top of stack), then
/// `pk_1 CHECKPQSIGADD` (consuming next item below), etc.
pub fn build_threshold_script_sig(sigs: &[Option<&[u8]>], body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for sig_opt in sigs.iter().rev() {
        match sig_opt {
            Some(bare_sig) => {
                let mut with_ht = Vec::with_capacity(bare_sig.len() + 1);
                with_ht.extend_from_slice(bare_sig);
                with_ht.push(zcash_script::pq::SIGHASH_ALL);
                out.extend_from_slice(&minimal_push(&with_ht));
            }
            None => {
                out.push(0x00); // OP_0 (empty push = declined signature)
            }
        }
    }
    out.extend_from_slice(&minimal_push(body));
    out
}

// =============================================================================
// Independent ZIP 248 v7 TxId & PQ Signature Digest Oracle (transaction-1)
// =============================================================================

fn write_compact_size(buf: &mut Vec<u8>, n: u64) {
    if n < 253 {
        buf.push(n as u8);
    } else if n <= u16::MAX as u64 {
        buf.push(253);
        buf.extend_from_slice(&(n as u16).to_le_bytes());
    } else if n <= u32::MAX as u64 {
        buf.push(254);
        buf.extend_from_slice(&(n as u32).to_le_bytes());
    } else {
        buf.push(255);
        buf.extend_from_slice(&n.to_le_bytes());
    }
}

fn blake2b_256(personal: &[u8; 16], data: &[u8]) -> [u8; 32] {
    let hash = Params::new()
        .hash_length(32)
        .personal(personal)
        .hash(data);
    hash.as_bytes().try_into().unwrap()
}

fn write_bundle_id(buf: &mut Vec<u8>, bundle_type: u32, variant: u32) {
    write_compact_size(buf, u64::from(bundle_type));
    write_compact_size(buf, u64::from(variant));
}

fn write_outpoint(buf: &mut Vec<u8>, op: &OutPoint) {
    buf.extend_from_slice(op.hash());
    buf.extend_from_slice(&op.n().to_le_bytes());
}

fn write_script(buf: &mut Vec<u8>, script: &Script) {
    write_compact_size(buf, script.0.0.len() as u64);
    buf.extend_from_slice(&script.0.0);
}

fn write_pq_txout(buf: &mut Vec<u8>, out: &PqTxOut) {
    buf.extend_from_slice(&out.value().into_u64().to_le_bytes());
    buf.push(out.format());
    buf.push(out.scheme());
    buf.extend_from_slice(out.commitment());
}

/// Independent v7 `txid` calculation for transparent-only (legacy + PQ) v7 transactions.
/// (Supports transparent bundle + v7 value pool deltas, without calling `TxIdDigester`.)
pub fn independent_v7_transparent_txid<A: Authorization>(tx: &TransactionData<A>) -> TxId {
    assert!(
        tx.sapling_bundle().is_none()
            && tx.orchard_bundle().is_none()
            && tx.ironwood_bundle().is_none(),
        "independent transparent txid oracle expects no shielded bundles"
    );
    let branch_id: u32 = tx.consensus_branch_id().into();
    let expiry_height: u32 = tx.expiry_height().into();
    let v7_fields = tx.v7_fields().expect("v7 fields required");
    let deltas: &ValueDeltas = &v7_fields.value_deltas;

    // T.1: header_digest
    let mut hdr = Vec::with_capacity(16);
    hdr.extend_from_slice(&((1u32 << 31) | V7_TX_VERSION).to_le_bytes());
    hdr.extend_from_slice(&V7_VERSION_GROUP_ID.to_le_bytes());
    hdr.extend_from_slice(&branch_id.to_le_bytes());
    hdr.extend_from_slice(&expiry_height.to_le_bytes());
    let header_digest = blake2b_256(b"ZTxIdHeadersH_v7", &hdr);

    // T.2: value_pool_deltas_digest (in canonical bundle_type order, eliding zeros)
    let mut vp_buf = Vec::new();
    let delta_entries: [(u32, i64); 3] = [
        (0, i64::from(deltas.transparent)),
        (1, i64::from(deltas.coinbase)),
        (5, i64::from(deltas.fee)),
    ];
    for (bt, val) in delta_entries {
        if val != 0 {
            write_bundle_id(&mut vp_buf, bt, 0);
            vp_buf.extend_from_slice(&val.to_le_bytes());
        }
    }
    let vp_digest = blake2b_256(b"ZTxIdVPDeltaHash", &vp_buf);

    // T.3: effects_bundles_digest
    let mut eff_bundles_buf = Vec::new();
    let legacy = tx.transparent_bundle();
    let pq = tx.pq_parts();
    let has_legacy = legacy.is_some_and(|b| !(b.vin.is_empty() && b.vout.is_empty()));
    let has_pq = pq.is_some_and(|p| !p.is_empty());
    if has_legacy || has_pq {
        // Legacy prevouts / sequences / outputs digests
        let mut prevouts_buf = Vec::new();
        let mut seq_buf = Vec::new();
        let mut out_buf = Vec::new();
        if let Some(b) = legacy {
            for inp in &b.vin {
                write_outpoint(&mut prevouts_buf, inp.prevout());
                seq_buf.extend_from_slice(&inp.sequence().to_le_bytes());
            }
            for out in &b.vout {
                out_buf.extend_from_slice(&out.value().to_i64_le_bytes());
                write_script(&mut out_buf, out.script_pubkey());
            }
        }
        let prevouts_digest = blake2b_256(b"ZTxIdPrevoutHash", &prevouts_buf);
        let seq_digest = blake2b_256(b"ZTxIdSequencHash", &seq_buf);
        let outputs_digest = blake2b_256(b"ZTxIdOutputsHash", &out_buf);

        // PQ effects digest
        let mut pq_buf = Vec::new();
        if let Some(p) = pq {
            write_compact_size(&mut pq_buf, p.inputs().len() as u64);
            for inp in p.inputs() {
                write_outpoint(&mut pq_buf, inp.prevout());
                pq_buf.extend_from_slice(&inp.sequence().to_le_bytes());
            }
            write_compact_size(&mut pq_buf, p.outputs().len() as u64);
            for out in p.outputs() {
                write_pq_txout(&mut pq_buf, out);
            }
        } else {
            write_compact_size(&mut pq_buf, 0);
            write_compact_size(&mut pq_buf, 0);
        }
        let pq_effects_digest = blake2b_256(b"ZTxIdPqTrnspHash", &pq_buf);

        // Transparent effects digest
        let mut tr_buf = Vec::with_capacity(32 * 4 + 4);
        tr_buf.extend_from_slice(&prevouts_digest);
        tr_buf.extend_from_slice(&seq_digest);
        tr_buf.extend_from_slice(&outputs_digest);
        tr_buf.extend_from_slice(&pq_effects_digest);
        let has_inputs = legacy.is_some_and(|b| !b.vin.is_empty())
            || pq.is_some_and(|p| !p.inputs().is_empty());
        if has_inputs {
            tr_buf.extend_from_slice(&tx.lock_time().to_le_bytes());
        }
        let tr_digest = blake2b_256(b"ZTxIdTranspaH_v7", &tr_buf);

        write_bundle_id(&mut eff_bundles_buf, 0, 0);
        eff_bundles_buf.extend_from_slice(&tr_digest);
    }
    let effects_bundles_digest = blake2b_256(b"ZTxIdEffBnd_Hash", &eff_bundles_buf);

    // Root txid_digest
    let mut pers = [0u8; 16];
    pers[..12].copy_from_slice(b"ZcashTxHash_");
    pers[12..].copy_from_slice(&branch_id.to_le_bytes());
    let mut root = Vec::with_capacity(96);
    root.extend_from_slice(&header_digest);
    root.extend_from_slice(&vp_digest);
    root.extend_from_slice(&effects_bundles_digest);
    TxId::from_bytes(blake2b_256(&pers, &root))
}

/// Independent ZIP 248 PQ signature digest for PQ input `index` of a v7 transaction.
pub fn independent_pq_sighash<A: Authorization>(
    tx: &TransactionData<A>,
    legacy_coins: &[TxOut],
    pq_coins: &[PqTxOut],
    index: usize,
) -> [u8; 32] {
    let txid = independent_v7_transparent_txid(tx);

    // S.3: amounts_sig_digest (legacy inputs)
    let mut amounts_buf = Vec::new();
    for coin in legacy_coins {
        amounts_buf.extend_from_slice(&coin.value().to_i64_le_bytes());
    }
    let amounts_digest = blake2b_256(b"ZTxTrAmountsHash", &amounts_buf);

    // S.4: scriptpubkeys_sig_digest (legacy inputs)
    let mut spk_buf = Vec::new();
    for coin in legacy_coins {
        write_script(&mut spk_buf, coin.script_pubkey());
    }
    let spk_digest = blake2b_256(b"ZTxTrScriptsHash", &spk_buf);

    // pq_spent_outputs_digest
    let mut pq_spent_buf = Vec::with_capacity(pq_coins.len() * PqTxOut::SERIALIZED_SIZE);
    for coin in pq_coins {
        write_pq_txout(&mut pq_spent_buf, coin);
    }
    let pq_spent_digest = blake2b_256(b"ZTxPqSpentOutHsh", &pq_spent_buf);

    // PQ input details
    let pq_input = &tx.pq_parts().expect("pq parts").inputs()[index];
    let mut ctx = Vec::new();
    ctx.extend_from_slice(b"ZTxPqSigContext_");
    ctx.extend_from_slice(&pq_spent_digest);
    write_outpoint(&mut ctx, pq_input.prevout());
    write_pq_txout(&mut ctx, &pq_coins[index]);
    ctx.extend_from_slice(&pq_input.sequence().to_le_bytes());
    ctx.extend_from_slice(&(index as u16).to_le_bytes());

    let mut msg = Vec::with_capacity(1 + 32 * 3 + 2 + ctx.len());
    msg.push(0u8); // SIGHASH_VARIANT_0
    msg.extend_from_slice(txid.as_ref());
    msg.extend_from_slice(&amounts_digest);
    msg.extend_from_slice(&spk_digest);
    write_bundle_id(&mut msg, 0, 0); // BundleId::TRANSPARENT
    msg.extend_from_slice(&ctx);

    blake2b_256(b"ZcashSigHash_v7_", &msg)
}

/// Independent transparent fee computation:
/// `sum(legacy_in) + sum(pq_in) - sum(legacy_out) - sum(pq_out) + shielded_delta`.
pub fn independent_fee(
    legacy_in: &[TxOut],
    pq_in: &[PqTxOut],
    legacy_out: &[TxOut],
    pq_out: &[PqTxOut],
    shielded_balance: i128,
) -> Option<ZatBalance> {
    let sum_in: i128 = legacy_in
        .iter()
        .map(|c| i128::from(c.value().into_u64()))
        .sum::<i128>()
        + pq_in
            .iter()
            .map(|c| i128::from(c.value().into_u64()))
            .sum::<i128>();
    let sum_out: i128 = legacy_out
        .iter()
        .map(|o| i128::from(o.value().into_u64()))
        .sum::<i128>()
        + pq_out
            .iter()
            .map(|o| i128::from(o.value().into_u64()))
            .sum::<i128>();
    let fee_i128 = sum_in - sum_out + shielded_balance;
    let fee_i64 = i64::try_from(fee_i128).ok()?;
    ZatBalance::from_i64(fee_i64).ok()
}

/// Independent check for whether a single-key `PqTxOut` matches `pk`.
pub fn is_single_key_commitment_of(txout: &PqTxOut, pk: &[u8]) -> bool {
    txout.parameters() == ParameterSet::Bonsai
        && pk.len() == transparent::pq::bonsai::PUBLIC_KEY_BYTES
        && *txout.commitment() == independent_single_key_commitment(pk)
}

/// Convenience helper for `Zatoshis` construction.
pub fn zats(v: u64) -> Zatoshis {
    Zatoshis::from_u64(v).expect("valid zatoshis")
}

/// Convenience helper for `BranchId::Nu8`.
pub fn nu8() -> BranchId {
    BranchId::Nu8
}

// =============================================================================
// Clean-Room ZPQ-SHA2-160 0.2.0 WOTS+C Exposure & Non-Canonicality Oracle
// (Zero zpq-sha2-160 / Bonsai crate imports — pure sha2 per tool-10!)
// =============================================================================

const BONSAI_N: usize = 20;
const BONSAI_FORS_TREES: usize = 18;
const BONSAI_FORS_HEIGHT: usize = 10;
const BONSAI_WOTS_CHAINS: usize = 53;
const BONSAI_WOTS_DIGIT_SUM: u32 = 232;
const BONSAI_WOTS_MAX_DIGIT: u32 = 7;
const BONSAI_LAYER_HEIGHTS: [usize; 3] = [8, 8, 16];
const BONSAI_L0_OFFSET: usize = BONSAI_N + BONSAI_FORS_TREES * (1 + BONSAI_FORS_HEIGHT) * BONSAI_N; // 3980

const SHA2_PUBLISHED_PARAMETER_BLOCK: &[u8] = b"\
    \x00\x00\x00\x14\
    \x00\x00\x00\x12\
    \x00\x00\x00\x0a\
    \x00\x00\x00\x00\
    \x00\x00\x00\x03\
    \x00\x00\x00\x08\
    \x00\x00\x00\x07\
    \x00\x00\x00\x08\
    \x00\x00\x00\x07\
    \x00\x00\x00\x10\
    \x00\x00\x00\x09\
    \x00\x00\x00\x03\
    \x00\x00\x00\x35\
    \x00\x00\x00\xe8\
    \x00\x00\x00\x01\
    \x00\x00\x00\x04\
    \x00\x00\x00\x14ZPQ-SHA2-160/FORS/v1\
    \x00\x00\x00\x14ZPQ-SHA2-160/DGST/v1\
    \x00\x00\x00\x14ZPQ-SHA2-160/WOTS/v1\
    \x00\x00\x00\x1bZPQ-SHA2-160/pruned-node/v1";

fn be_bits(data: &[u8], start: usize, count: usize) -> u32 {
    (start..start + count).fold(0u32, |v, bit| {
        (v << 1) | u32::from((data[bit / 8] >> (7 - (bit % 8))) & 1)
    })
}

fn sha2_address(layer: usize, tree: u32, kind: u8, w0: u32, w1: u32, w2: u32) -> [u8; 22] {
    let mut out = [0u8; 22];
    out[0] = layer as u8;
    out[1..9].copy_from_slice(&u64::from(tree).to_be_bytes());
    out[9] = kind;
    out[10..14].copy_from_slice(&w0.to_be_bytes());
    out[14..18].copy_from_slice(&w1.to_be_bytes());
    out[18..22].copy_from_slice(&w2.to_be_bytes());
    out
}

fn sha2_f(pk_seed: &[u8; BONSAI_N], addr: &[u8; 22], val: &[u8; BONSAI_N]) -> [u8; BONSAI_N] {
    let mut pad = [0u8; 64];
    pad[..BONSAI_N].copy_from_slice(pk_seed);
    let mut h = Sha256::new();
    h.update(pad);
    h.update(addr);
    h.update(val);
    let digest = h.finalize();
    let mut out = [0u8; BONSAI_N];
    out.copy_from_slice(&digest[..BONSAI_N]);
    out
}

fn sha2_t(pk_seed: &[u8; BONSAI_N], addr: &[u8; 22], nodes: &[[u8; BONSAI_N]]) -> [u8; BONSAI_N] {
    let mut pad = [0u8; 128];
    pad[..BONSAI_N].copy_from_slice(pk_seed);
    let mut h = Sha512::new();
    h.update(pad);
    h.update(addr);
    for n in nodes {
        h.update(n);
    }
    let digest = h.finalize();
    let mut out = [0u8; BONSAI_N];
    out.copy_from_slice(&digest[..BONSAI_N]);
    out
}

fn hmac_sha512(key: &[u8], parts: &[&[u8]]) -> [u8; 64] {
    assert!(key.len() <= 128);
    let mut ipad = [0x36u8; 128];
    let mut opad = [0x5cu8; 128];
    for (i, &b) in key.iter().enumerate() {
        ipad[i] ^= b;
        opad[i] ^= b;
    }
    let mut inner = Sha512::new();
    inner.update(ipad);
    for p in parts {
        inner.update(p);
    }
    let inner_hash = inner.finalize();
    let mut outer = Sha512::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

fn sha2_message_digest(
    randomizer: &[u8; BONSAI_N],
    public_key: &[u8; 40],
    framed_msg: &[u8],
) -> ([u32; BONSAI_FORS_TREES], u32) {
    let mut inner = Sha512::new();
    inner.update(b"ZPQ-SHA2-160/FORS/v1");
    inner.update(randomizer);
    inner.update(public_key);
    inner.update(framed_msg);
    let inner_h = inner.finalize();

    let mut outer = Sha512::new();
    outer.update(b"ZPQ-SHA2-160/DGST/v1");
    outer.update(randomizer);
    outer.update(&public_key[..BONSAI_N]);
    outer.update(inner_h);
    outer.update([0u8; 4]);
    let d = outer.finalize();

    let fors_leaves = core::array::from_fn(|t| be_bits(&d, t * BONSAI_FORS_HEIGHT, BONSAI_FORS_HEIGHT));
    let index = be_bits(&d, BONSAI_FORS_TREES * BONSAI_FORS_HEIGHT, 32);
    (fors_leaves, index)
}

fn sha2_wots_digits(
    pk_seed: &[u8; BONSAI_N],
    layer: usize,
    tree: u32,
    leaf: u32,
    signed_node: &[u8; BONSAI_N],
    counter_be: [u8; 4],
) -> (bool, [u32; BONSAI_WOTS_CHAINS]) {
    let addr = sha2_address(layer, tree, 0, leaf, 0, 0);
    let mut h = Sha256::new();
    h.update(b"ZPQ-SHA2-160/WOTS/v1");
    h.update(pk_seed);
    h.update(addr);
    h.update(signed_node);
    h.update(counter_be);
    let digest = h.finalize();
    let clear = be_bits(&digest, 0, 1) == 0;
    let digits = core::array::from_fn(|c| be_bits(&digest, 1 + c * 3, 3));
    (clear, digits)
}

/// Extracted per-layer WOTS+C exposure record from a 7,812B ZPQ-SHA2-160 signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtractedWotsLayer {
    pub layer: usize,
    pub tree: u32,
    pub leaf: u32,
    pub signed_node: [u8; BONSAI_N],
    pub counter: u32,
    pub digits: [u32; BONSAI_WOTS_CHAINS],
}

/// Frames `(ctx, digest)` into the exact Bonsai message byte string: `[ctx.len() as u8] || ctx || digest`.
pub fn frame_bonsai_message(ctx: &[u8], digest: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + ctx.len() + 32);
    out.push(u8::try_from(ctx.len()).expect("ctx len <= 255"));
    out.extend_from_slice(ctx);
    out.extend_from_slice(digest);
    out
}

/// Clean-room extraction of all 3 WOTS+C layers from a 7,812B ZPQ-SHA2-160 signature.
pub fn extract_sha2_wots_layers(
    public_key: &[u8; 40],
    framed_msg: &[u8],
    sig: &[u8],
) -> Option<[ExtractedWotsLayer; 3]> {
    if sig.len() != 7812 {
        return None;
    }
    let pk_seed: [u8; BONSAI_N] = public_key[..BONSAI_N].try_into().ok()?;
    let randomizer: [u8; BONSAI_N] = sig[..BONSAI_N].try_into().ok()?;
    let (fors_leaves, mut index) = sha2_message_digest(&randomizer, public_key, framed_msg);

    let mut pos = BONSAI_N;
    let l0_tree = index >> BONSAI_LAYER_HEIGHTS[0];
    let l0_leaf = index & ((1 << BONSAI_LAYER_HEIGHTS[0]) - 1);
    let mut fors_roots = [[0u8; BONSAI_N]; BONSAI_FORS_TREES];
    for t in 0..BONSAI_FORS_TREES {
        let first = (t as u32) << BONSAI_FORS_HEIGHT;
        let mut idx = first + fors_leaves[t];
        let sec: [u8; BONSAI_N] = sig[pos..pos + BONSAI_N].try_into().ok()?;
        pos += BONSAI_N;
        let mut node = sha2_f(&pk_seed, &sha2_address(0, l0_tree, 3, l0_leaf, 0, idx), &sec);
        for h in 1..=(BONSAI_FORS_HEIGHT as u32) {
            let sib: [u8; BONSAI_N] = sig[pos..pos + BONSAI_N].try_into().ok()?;
            pos += BONSAI_N;
            let pair = if idx & 1 == 0 { [node, sib] } else { [sib, node] };
            idx >>= 1;
            node = sha2_t(&pk_seed, &sha2_address(0, l0_tree, 3, l0_leaf, h, idx), &pair);
        }
        fors_roots[t] = node;
    }
    let mut signed = sha2_t(
        &pk_seed,
        &sha2_address(0, l0_tree, 4, l0_leaf, 0, 0),
        &fors_roots,
    );

    let mut out = Vec::with_capacity(3);
    for (layer, height) in BONSAI_LAYER_HEIGHTS.into_iter().enumerate() {
        let tree = index >> height;
        let leaf = index & ((1 << height) - 1);
        let c_bytes: [u8; 4] = sig[pos..pos + 4].try_into().ok()?;
        let counter = u32::from_be_bytes(c_bytes);
        pos += 4;
        let (clear, digits) = sha2_wots_digits(&pk_seed, layer, tree, leaf, &signed, c_bytes);
        if !clear || digits.iter().sum::<u32>() != BONSAI_WOTS_DIGIT_SUM {
            return None;
        }
        let mut endpoints = [[0u8; BONSAI_N]; BONSAI_WOTS_CHAINS];
        for c in 0..BONSAI_WOTS_CHAINS {
            let mut val: [u8; BONSAI_N] = sig[pos..pos + BONSAI_N].try_into().ok()?;
            pos += BONSAI_N;
            for step in digits[c]..BONSAI_WOTS_MAX_DIGIT {
                val = sha2_f(&pk_seed, &sha2_address(layer, tree, 0, leaf, c as u32, step), &val);
            }
            endpoints[c] = val;
        }
        let mut node = sha2_t(
            &pk_seed,
            &sha2_address(layer, tree, 1, leaf, 0, 0),
            &endpoints,
        );
        let mut cur_idx = leaf;
        for h in 1..=(height as u32) {
            let sib: [u8; BONSAI_N] = sig[pos..pos + BONSAI_N].try_into().ok()?;
            pos += BONSAI_N;
            let pair = if cur_idx & 1 == 0 { [node, sib] } else { [sib, node] };
            cur_idx >>= 1;
            node = sha2_t(&pk_seed, &sha2_address(layer, tree, 2, 0, h, cur_idx), &pair);
        }
        out.push(ExtractedWotsLayer {
            layer,
            tree,
            leaf,
            signed_node: signed,
            counter,
            digits,
        });
        signed = node;
        index = tree;
    }
    if signed != public_key[BONSAI_N..] {
        return None;
    }
    out.try_into().ok()
}

/// Clean-room non-canonical L0 signature constructor for ZPQ-SHA2-160 0.2.0 (`R3.2` probe):
/// Takes an honest 7,812B signature and its 60B key material (`first || second || pk_seed`),
/// finds the SECOND qualifying L0 WOTS+C counter `c2 > c_min`, recomputes ONLY L0's 53 chains,
/// and splices them into the signature — yielding a REAL `verify() == true && is_canonical() == false`
/// signature for the exact same `(pk, framed_msg)`!
pub fn forge_noncanonical_l0_sha2(
    raw_seed_60: &[u8],
    mode_byte: u8,
    public_key: &[u8; 40],
    framed_msg: &[u8],
    honest_sig: &[u8],
) -> (Vec<u8>, u32, u32) {
    assert_eq!(raw_seed_60.len(), 60);
    assert_eq!(honest_sig.len(), 7812);
    let pk_seed: [u8; BONSAI_N] = public_key[..BONSAI_N].try_into().unwrap();
    assert_eq!(pk_seed.as_slice(), &raw_seed_60[40..60]);

    let layers = extract_sha2_wots_layers(public_key, framed_msg, honest_sig)
        .expect("honest_sig must verify in clean-room oracle");
    let l0 = &layers[0];
    let c_min = l0.counter;

    let param_hash = Sha512::digest(SHA2_PUBLISHED_PARAMETER_BLOCK);
    let mode_role = [mode_byte, 0u8];
    let mac = hmac_sha512(
        &raw_seed_60[..40],
        &[b"ZPQ-SHA2-160/key/v1", &mode_role, &param_hash],
    );
    let sk_seed: [u8; BONSAI_N] = mac[..BONSAI_N].try_into().unwrap();

    let mut c2 = c_min.checked_add(1).expect("counter space");
    let digits2 = loop {
        let (clear, digits) = sha2_wots_digits(
            &pk_seed,
            0,
            l0.tree,
            l0.leaf,
            &l0.signed_node,
            c2.to_be_bytes(),
        );
        if clear && digits.iter().sum::<u32>() == BONSAI_WOTS_DIGIT_SUM {
            break digits;
        }
        c2 = c2.checked_add(1).expect("counter search");
    };

    let mut forged = honest_sig.to_vec();
    forged[BONSAI_L0_OFFSET..BONSAI_L0_OFFSET + 4].copy_from_slice(&c2.to_be_bytes());
    let mut cursor = BONSAI_L0_OFFSET + 4;
    for chain in 0..BONSAI_WOTS_CHAINS {
        let mut val = sha2_f(
            &pk_seed,
            &sha2_address(0, l0.tree, 5, l0.leaf, chain as u32, 0),
            &sk_seed,
        );
        for step in 0..digits2[chain] {
            val = sha2_f(
                &pk_seed,
                &sha2_address(0, l0.tree, 0, l0.leaf, chain as u32, step),
                &val,
            );
        }
        forged[cursor..cursor + BONSAI_N].copy_from_slice(&val);
        cursor += BONSAI_N;
    }

    assert!(
        digits2.iter().zip(l0.digits.iter()).any(|(&d2, &d1)| d2 < d1),
        "non-canonical counter c2 must strictly reveal lower WOTS chain position on at least 1 chain"
    );
    (forged, c_min, c2)
}

// =============================================================================
// Clean-room ZPQ-BLAKE2-160 0.4.0-rc.2 oracle (2026-12-10 port; no zpq-blake2-160 imports)
// =============================================================================
//
// Same shape as the SHA2 0.2.0 oracle above. Differences in rc.2: F and H are BLAKE2s-256 over
// `pad64(pk_seed) || address || data`, T is BLAKE2b-512 over `pad128(pk_seed) || ...`, the
// message is `[0, ctx_len] || ctx || msg` under BLAKE2b personas, digits come from a BLAKE2s
// persona `ZPQWOTv1`, and SK.seed is a keyed BLAKE2b-512 of `[mode, 0] || BLAKE2b-512(params)`.

const BLAKE2_WOTS_PERSONA: &[u8; 8] = b"ZPQWOTv1";

/// Rebuilds rc.2's parameter block from the published parameters and labels.
fn blake2_parameter_block() -> Vec<u8> {
    let ints: [u32; 16] = [20, 18, 10, 0, 3, 8, 7, 8, 7, 16, 9, 3, 53, 232, 1, 4];
    let labels: [&[u8]; 6] = [
        b"ZPQMSGv1\0\0\0\0\0\0\0\0",
        b"ZPQDGSv1\0\0\0\0\0\0\0\0",
        b"ZPQRNDv1\0\0\0\0\0\0\0\0",
        b"ZPQWOTv1",
        b"ZPQPRNv1\0\0\0\0\0\0\0\0",
        b"BLAKE2s-256",
    ];
    let mut out = Vec::new();
    for i in ints {
        out.extend_from_slice(&i.to_be_bytes());
    }
    for l in labels {
        out.extend_from_slice(&(l.len() as u32).to_be_bytes());
        out.extend_from_slice(l);
    }
    out
}

fn blake2_short(pk_seed: &[u8; BONSAI_N], addr: &[u8; 22], parts: &[&[u8]]) -> [u8; BONSAI_N] {
    let mut pad = [0u8; 64];
    pad[..BONSAI_N].copy_from_slice(pk_seed);
    let mut st = blake2s_simd::Params::new().hash_length(32).to_state();
    st.update(&pad);
    st.update(addr);
    for p in parts {
        st.update(p);
    }
    st.finalize().as_bytes()[..BONSAI_N].try_into().unwrap()
}

fn blake2_t(pk_seed: &[u8; BONSAI_N], addr: &[u8; 22], nodes: &[[u8; BONSAI_N]]) -> [u8; BONSAI_N] {
    let mut pad = [0u8; 128];
    pad[..BONSAI_N].copy_from_slice(pk_seed);
    let mut st = Params::new().hash_length(64).to_state();
    st.update(&pad);
    st.update(addr);
    for n in nodes {
        st.update(n);
    }
    st.finalize().as_bytes()[..BONSAI_N].try_into().unwrap()
}

fn blake2_message_digest(
    randomizer: &[u8; BONSAI_N],
    public_key: &[u8; 40],
    ctx: &[u8],
    msg: &[u8],
) -> ([u32; BONSAI_FORS_TREES], u32) {
    let inner = Params::new()
        .hash_length(64)
        .personal(b"ZPQMSGv1\0\0\0\0\0\0\0\0")
        .to_state()
        .update(randomizer)
        .update(public_key)
        .update(&[0, u8::try_from(ctx.len()).expect("ctx <= 255")])
        .update(ctx)
        .update(msg)
        .finalize();
    let d = Params::new()
        .hash_length(64)
        .personal(b"ZPQDGSv1\0\0\0\0\0\0\0\0")
        .to_state()
        .update(randomizer)
        .update(&public_key[..BONSAI_N])
        .update(inner.as_bytes())
        .finalize();
    let d = d.as_bytes();
    let fors_leaves = core::array::from_fn(|t| be_bits(d, t * BONSAI_FORS_HEIGHT, BONSAI_FORS_HEIGHT));
    let index = be_bits(d, BONSAI_FORS_TREES * BONSAI_FORS_HEIGHT, 32);
    (fors_leaves, index)
}

fn blake2_wots_digits(
    pk_seed: &[u8; BONSAI_N],
    layer: usize,
    tree: u32,
    leaf: u32,
    signed_node: &[u8; BONSAI_N],
    counter_be: [u8; 4],
) -> (bool, [u32; BONSAI_WOTS_CHAINS]) {
    let addr = sha2_address(layer, tree, 0, leaf, 0, 0);
    let digest = blake2s_simd::Params::new()
        .hash_length(32)
        .personal(BLAKE2_WOTS_PERSONA)
        .to_state()
        .update(pk_seed)
        .update(&addr)
        .update(signed_node)
        .update(&counter_be)
        .finalize();
    let digest = digest.as_bytes();
    let clear = be_bits(digest, 0, 1) == 0;
    let digits = core::array::from_fn(|c| be_bits(digest, 1 + c * 3, 3));
    (clear, digits)
}

/// Clean-room extraction of all 3 WOTS+C layers from a 7,812-byte ZPQ-BLAKE2-160 rc.2
/// signature over `msg` under `ctx`. Returns `None` unless the signature verifies.
pub fn extract_blake2_wots_layers(
    public_key: &[u8; 40],
    ctx: &[u8],
    msg: &[u8],
    sig: &[u8],
) -> Option<[ExtractedWotsLayer; 3]> {
    if sig.len() != 7812 || ctx.len() > 255 {
        return None;
    }
    let pk_seed: [u8; BONSAI_N] = public_key[..BONSAI_N].try_into().ok()?;
    let randomizer: [u8; BONSAI_N] = sig[..BONSAI_N].try_into().ok()?;
    let (fors_leaves, mut index) = blake2_message_digest(&randomizer, public_key, ctx, msg);

    let mut pos = BONSAI_N;
    let l0_tree = index >> BONSAI_LAYER_HEIGHTS[0];
    let l0_leaf = index & ((1 << BONSAI_LAYER_HEIGHTS[0]) - 1);
    let mut fors_roots = [[0u8; BONSAI_N]; BONSAI_FORS_TREES];
    for t in 0..BONSAI_FORS_TREES {
        let mut idx = ((t as u32) << BONSAI_FORS_HEIGHT) + fors_leaves[t];
        let sec: [u8; BONSAI_N] = sig[pos..pos + BONSAI_N].try_into().ok()?;
        pos += BONSAI_N;
        let mut node = blake2_short(&pk_seed, &sha2_address(0, l0_tree, 3, l0_leaf, 0, idx), &[&sec]);
        for h in 1..=(BONSAI_FORS_HEIGHT as u32) {
            let sib: [u8; BONSAI_N] = sig[pos..pos + BONSAI_N].try_into().ok()?;
            pos += BONSAI_N;
            let pair = if idx & 1 == 0 { [node, sib] } else { [sib, node] };
            idx >>= 1;
            node = blake2_short(
                &pk_seed,
                &sha2_address(0, l0_tree, 3, l0_leaf, h, idx),
                &[&pair[0], &pair[1]],
            );
        }
        fors_roots[t] = node;
    }
    let mut signed = blake2_t(&pk_seed, &sha2_address(0, l0_tree, 4, l0_leaf, 0, 0), &fors_roots);

    let mut out = Vec::with_capacity(3);
    for (layer, height) in BONSAI_LAYER_HEIGHTS.into_iter().enumerate() {
        let tree = index >> height;
        let leaf = index & ((1 << height) - 1);
        let c_bytes: [u8; 4] = sig[pos..pos + 4].try_into().ok()?;
        pos += 4;
        let (clear, digits) = blake2_wots_digits(&pk_seed, layer, tree, leaf, &signed, c_bytes);
        if !clear || digits.iter().sum::<u32>() != BONSAI_WOTS_DIGIT_SUM {
            return None;
        }
        let mut endpoints = [[0u8; BONSAI_N]; BONSAI_WOTS_CHAINS];
        for c in 0..BONSAI_WOTS_CHAINS {
            let mut val: [u8; BONSAI_N] = sig[pos..pos + BONSAI_N].try_into().ok()?;
            pos += BONSAI_N;
            for step in digits[c]..BONSAI_WOTS_MAX_DIGIT {
                val = blake2_short(&pk_seed, &sha2_address(layer, tree, 0, leaf, c as u32, step), &[&val]);
            }
            endpoints[c] = val;
        }
        let mut node = blake2_t(&pk_seed, &sha2_address(layer, tree, 1, leaf, 0, 0), &endpoints);
        let mut cur_idx = leaf;
        for h in 1..=(height as u32) {
            let sib: [u8; BONSAI_N] = sig[pos..pos + BONSAI_N].try_into().ok()?;
            pos += BONSAI_N;
            let pair = if cur_idx & 1 == 0 { [node, sib] } else { [sib, node] };
            cur_idx >>= 1;
            node = blake2_short(
                &pk_seed,
                &sha2_address(layer, tree, 2, 0, h, cur_idx),
                &[&pair[0], &pair[1]],
            );
        }
        out.push(ExtractedWotsLayer {
            layer,
            tree,
            leaf,
            signed_node: signed,
            counter: u32::from_be_bytes(c_bytes),
            digits,
        });
        signed = node;
        index = tree;
    }
    if signed != public_key[BONSAI_N..] {
        return None;
    }
    out.try_into().ok()
}

/// Clean-room non-canonical L0 signature for ZPQ-BLAKE2-160 rc.2: takes an honest signature
/// and its 60-byte key material (`secret40 || pk_seed`), finds the next qualifying L0 counter
/// `c2 > c_min`, and replaces only L0's counter and 53 chain values. The result verifies for
/// the same `(pk, ctx, msg)` but is not what the honest signer emits. Returns
/// `(forged, c_min, c2)`. Panics if the derived chain values disagree with the honest ones.
pub fn forge_noncanonical_l0_blake2(
    raw_seed_60: &[u8],
    mode_byte: u8,
    public_key: &[u8; 40],
    ctx: &[u8],
    msg: &[u8],
    honest_sig: &[u8],
) -> (Vec<u8>, u32, u32) {
    assert_eq!(raw_seed_60.len(), 60);
    assert_eq!(honest_sig.len(), 7812);
    let pk_seed: [u8; BONSAI_N] = public_key[..BONSAI_N].try_into().unwrap();
    assert_eq!(pk_seed.as_slice(), &raw_seed_60[40..60]);

    let layers = extract_blake2_wots_layers(public_key, ctx, msg, honest_sig)
        .expect("honest_sig must verify in the clean-room oracle");
    let l0 = &layers[0];
    let c_min = l0.counter;

    let params_hash = Params::new().hash_length(64).hash(&blake2_parameter_block());
    let tag = Params::new()
        .hash_length(64)
        .key(&raw_seed_60[..40])
        .to_state()
        .update(&[mode_byte, 0])
        .update(params_hash.as_bytes())
        .finalize();
    let sk_seed: [u8; BONSAI_N] = tag.as_bytes()[..BONSAI_N].try_into().unwrap();
    let chain_to = |chain: usize, to: u32| {
        let mut val = blake2_short(
            &pk_seed,
            &sha2_address(0, l0.tree, 5, l0.leaf, chain as u32, 0),
            &[&sk_seed],
        );
        for step in 0..to {
            val = blake2_short(
                &pk_seed,
                &sha2_address(0, l0.tree, 0, l0.leaf, chain as u32, step),
                &[&val],
            );
        }
        val
    };
    // Rederived SK.seed must reproduce the honest L0 chain values.
    for chain in 0..BONSAI_WOTS_CHAINS {
        let at = BONSAI_L0_OFFSET + 4 + chain * BONSAI_N;
        assert_eq!(
            chain_to(chain, l0.digits[chain]).as_slice(),
            &honest_sig[at..at + BONSAI_N],
            "clean-room SK.seed derivation disagrees with the honest signature"
        );
    }

    let mut c2 = c_min.checked_add(1).expect("counter space");
    let digits2 = loop {
        let (clear, digits) =
            blake2_wots_digits(&pk_seed, 0, l0.tree, l0.leaf, &l0.signed_node, c2.to_be_bytes());
        if clear && digits.iter().sum::<u32>() == BONSAI_WOTS_DIGIT_SUM {
            break digits;
        }
        c2 = c2.checked_add(1).expect("counter search");
    };

    let mut forged = honest_sig.to_vec();
    forged[BONSAI_L0_OFFSET..BONSAI_L0_OFFSET + 4].copy_from_slice(&c2.to_be_bytes());
    for chain in 0..BONSAI_WOTS_CHAINS {
        let at = BONSAI_L0_OFFSET + 4 + chain * BONSAI_N;
        forged[at..at + BONSAI_N].copy_from_slice(&chain_to(chain, digits2[chain]));
    }
    assert!(
        digits2.iter().zip(l0.digits.iter()).any(|(&d2, &d1)| d2 < d1),
        "non-canonical counter c2 must reveal a lower chain position on at least one chain"
    );
    (forged, c_min, c2)
}
