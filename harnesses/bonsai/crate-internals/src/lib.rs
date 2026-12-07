//! Host-side harness wrapper exposing the unmodified internal modules of
//! pinned `valargroup/bonsai` (`3b823a81`, `zpq-blake2-160 0.3.0`) for
//! differential primitive fuzzing (`primitives_diff`, FUZZ-003) and keygen
//! parallelism checks.
//!
//! This crate is strictly the *subject under test* — it is never imported by
//! the independent from-spec reference (`refimpl.rs` / `oracle.rs`).
#![allow(dead_code, unused_imports)]

extern crate alloc;

#[path = "../../../../vendor-pins/bonsai.tf-pin/src/backend.rs"]
mod backend;
#[path = "../../../../vendor-pins/bonsai.tf-pin/src/fors.rs"]
mod fors;
#[path = "../../../../vendor-pins/bonsai.tf-pin/src/hash.rs"]
mod hash;
#[path = "../../../../vendor-pins/bonsai.tf-pin/src/params.rs"]
mod params;
#[path = "../../../../vendor-pins/bonsai.tf-pin/src/sign.rs"]
mod sign;
#[path = "../../../../vendor-pins/bonsai.tf-pin/src/trace.rs"]
mod trace;
#[path = "../../../../vendor-pins/bonsai.tf-pin/src/verify.rs"]
mod verify;
#[path = "../../../../vendor-pins/bonsai.tf-pin/src/wots.rs"]
mod wots;

use backend::KeyedBlake2b;
use hash::{inner_hash, message_digest, message_hash, Hashes, Kind, Node, Position};

/// Public `verify` re-compiled directly from `bonsai.tf-pin/src/verify.rs`
/// (with `trace` disabled by default on `bonsai-crate-internals`).
pub fn verify_untraced(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    verify::verify(public_key, message, signature)
}

/// Native keyed BLAKE2b-512 via `backend::KeyedBlake2b` (key length 20 or 40,
/// nonempty prefix, followed by arbitrary chunked updates).
pub fn keyed_blake2b(key: &[u8], prefix: &[u8], chunks: &[&[u8]]) -> [u8; 64] {
    let mut mac = KeyedBlake2b::new(key, prefix);
    for c in chunks {
        mac.update(c);
    }
    mac.finalize()
}

/// Exercise `KeyedBlake2b::clone()` mid-stream (as used in randomizer search),
/// returning two finalized tags from two independent suffixes after shared chunks.
pub fn keyed_blake2b_cloned(
    key: &[u8],
    prefix: &[u8],
    shared_chunks: &[&[u8]],
    tail_a: &[u8],
    tail_b: &[u8],
) -> ([u8; 64], [u8; 64]) {
    let mut base = KeyedBlake2b::new(key, prefix);
    for c in shared_chunks {
        base.update(c);
    }
    let mut a = base.clone();
    a.update(tail_a);
    let mut b = base;
    b.update(tail_b);
    (a.finalize(), b.finalize())
}

/// Expose `sign::derive_secrets` for differential checks against the independent spec oracle.
pub fn derive_secrets(k1: [u8; 20], k2: [u8; 20], custody: bool) -> ([u8; 20], [u8; 20]) {
    let mode = if custody {
        sign::KeyMode::Custody
    } else {
        sign::KeyMode::Regular
    };
    sign::derive_secrets(k1, k2, mode)
}

/// Expose `params::PARAMETER_BLOCK` bytes.
pub fn parameter_block() -> &'static [u8] {
    &params::PARAMETER_BLOCK
}

/// Cached-midstate `Hashes::f` (BLAKE2s-256 truncated to 20 bytes).
pub fn hashes_f(pk_seed: &[u8; 20], address: [u8; 22], value: &[u8; 20]) -> [u8; 20] {
    Hashes::new(pk_seed).f(address, value)
}

/// Cached-midstate `Hashes::t` (BLAKE2b-512 truncated to 20 bytes) over 2/18/53 nodes.
pub fn hashes_t(pk_seed: &[u8; 20], address: [u8; 22], nodes: &[[u8; 20]]) -> [u8; 20] {
    Hashes::new(pk_seed).t(address, nodes)
}

/// `wots::DigitSearch` midstate trial + `wots::digits_from_words`.
pub fn digit_search_try(
    pk_seed: &[u8; 20],
    layer: usize,
    index: u32,
    message: &[u8; 20],
    counter: u32,
) -> (bool, u32, [u32; 53]) {
    let key = Position::new(layer, index);
    let search = wots::DigitSearch::new(pk_seed, key, message);
    let (clear, sum, words) = search.try_counter(&counter.to_be_bytes());
    let digits = wots::digits_from_words(&words);
    (clear, sum, digits)
}

/// `wots::digits` + `wots::digit_sum`.
pub fn wots_digits(
    pk_seed: &[u8; 20],
    layer: usize,
    index: u32,
    message: &[u8; 20],
    counter: u32,
) -> (bool, u32, [u32; 53]) {
    let hashes = Hashes::new(pk_seed);
    let key = Position::new(layer, index);
    let (clear, digits) = wots::digits(&hashes, key, message, &counter.to_be_bytes());
    (clear, wots::digit_sum(&digits), digits)
}

/// Direct `wots::digits_from_words` and `wots::digit_sum` on 5 raw big-endian state words.
pub fn digits_from_raw_g(raw_g: &[u8; 20]) -> ([u32; 53], u32) {
    let words: [u32; 5] = core::array::from_fn(|i| {
        u32::from_be_bytes(raw_g[4 * i..4 * i + 4].try_into().unwrap())
    });
    let digits = wots::digits_from_words(&words);
    (digits, wots::digit_sum(&digits))
}

/// First stage `I = BLAKE2b-512(MESSAGE_LABEL || R || PK || M)`.
pub fn message_inner_hash(
    randomizer: &[u8; 20],
    public_key: &[u8; 40],
    message: &[u8],
) -> [u8; 64] {
    inner_hash(randomizer, public_key, message)
}

/// Full 64-byte message digest `D`.
pub fn message_digest_hash(
    randomizer: &[u8; 20],
    public_key: &[u8; 40],
    message: &[u8],
) -> [u8; 64] {
    message_hash(randomizer, public_key, message)
}

/// `hash::message_digest` unpacked into `(fors_leaves, index, grind)`.
pub fn message_digest_unpacked(
    randomizer: &[u8; 20],
    public_key: &[u8; 40],
    message: &[u8],
) -> ([u32; 18], u32, u32) {
    let md = message_digest(randomizer, public_key, message);
    (md.fors_leaves, md.index, md.grind)
}

/// `hash::bits` bit-slice unpacker on an arbitrary byte slice.
pub fn hash_bits(data: &[u8], start: usize, count: usize) -> u32 {
    hash::bits(data, start, count)
}

/// `hash::Position::new` decomposition `(tree, leaf)` for `layer` in `0..3`.
pub fn position_decompose(layer: usize, index: u32) -> (u32, u32) {
    let p = Position::new(layer, index);
    (p.tree, p.leaf)
}

/// `hash::Position::address` 22-byte ADRS encoding for `kind` in `0..=6`.
pub fn position_address(layer: usize, index: u32, kind: u8, words: [u32; 3]) -> [u8; 22] {
    let p = Position::new(layer, index);
    let k = match kind % 7 {
        0 => Kind::WotsChain,
        1 => Kind::WotsPublicKey,
        2 => Kind::Tree,
        3 => Kind::Fors,
        4 => Kind::ForsRoots,
        5 => Kind::WotsSecret,
        _ => Kind::ForsSecret,
    };
    p.address(k, words)
}

/// Expose `params::PRUNED_POSITION_BITS` for differential check in `primitives_diff`.
pub fn pruned_position_bits() -> u32 {
    params::PRUNED_POSITION_BITS
}

/// Build a `SigningKey` with an explicit worker count (exercises serial vs parallel keygen).
pub fn signing_key_build_pk(
    custody: bool,
    k1: [u8; 20],
    k2: [u8; 20],
    s: [u8; 20],
    workers: usize,
) -> [u8; 40] {
    let mode = if custody {
        sign::KeyMode::Custody
    } else {
        sign::KeyMode::Regular
    };
    sign::SigningKey::build(mode, k1, k2, s, workers).public_key()
}
