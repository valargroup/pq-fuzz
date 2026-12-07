//! Target 6 (`primitives_diff`, FUZZ-003): differential fuzzing of `zpq-blake2-160 0.3.0`'s
//! internal primitives against completely independent `blake2s_simd` / `blake2b_simd`
//! and naive one-shot RustCrypto `blake2` implementations:
//! 1. `backend::KeyedBlake2b` (key sizes 20 & 40, nonempty prefixes spanning 1..=128B,
//!    arbitrary chunk splits, and mid-stream `.clone()` branching) vs
//!    `blake2b_simd::Params::new().hash_length(64).key(k)` and `blake2::Blake2bMac512`.
//! 2. `sign::derive_secrets` (Regular & Custody) + 167-byte `PARAMETER_BLOCK` (BLAKE2b-512
//!    parents) vs `refimpl::secret_seeds` and separation from reverted 0.4.0 182-byte block.
//! 3. Cached-midstate `Hashes::f` (BLAKE2s-256, 1 node) and `Hashes::t` (BLAKE2b-512 over
//!    2-node FORS/XMSS parents, 18 FORS roots, and 53 WOTS chain ends) vs naive
//!    flat-concat `blake2s_simd` / `blake2b_simd` / `blake2`, plus `ADRS` encoding parity.
//! 4. `DigitSearch` midstate + `sum_of_digits` + `digits_from_words` + `wots::digits` vs naive
//!    one-shot `blake2s_simd` + bit-by-bit MSB reference.
//! 5. `inner_hash` / `message_hash` / `message_digest` bit unpacking vs `blake2b_simd` +
//!    bit-by-bit MSB reference, AND invariance of `(i_0..i_17, J)` under `[212..512)` flips.
//! 6. `(J & 0xFE00_8080 == 0) <=> (leaf_0 < 128 && leaf_1 < 128 && leaf_2 < 512)`.
#![no_main]

use arbitrary::Unstructured;
use blake2::{digest::Mac, Blake2b512, Blake2bMac512, Blake2s256, Digest};
use bonsai_fuzz_support::{
    internals,
    refimpl::{self, bit, bits, digits_of, Mode, DIGIT_LABEL, KEY_LABEL, REGULAR_MASK},
    util::register_exit_reporter,
};
use libfuzzer_sys::fuzz_target;
use std::sync::atomic::{AtomicU64, Ordering};

static TOTAL: AtomicU64 = AtomicU64::new(0);
static KEYED_LEN_20: AtomicU64 = AtomicU64::new(0);
static KEYED_LEN_40: AtomicU64 = AtomicU64::new(0);
static KEYED_CLONE_CHECKS: AtomicU64 = AtomicU64::new(0);
static T_2NODE: AtomicU64 = AtomicU64::new(0);
static T_18NODE: AtomicU64 = AtomicU64::new(0);
static T_53NODE: AtomicU64 = AtomicU64::new(0);
static J_IN_SLICE: AtomicU64 = AtomicU64::new(0);
static J_OUT_SLICE: AtomicU64 = AtomicU64::new(0);
static DIGIT_TOPBIT_CLEAR: AtomicU64 = AtomicU64::new(0);

extern "C" fn report_reachability() {
    eprintln!(
        "[reachability] primitives_diff total={} keyed_20={} keyed_40={} keyed_clone_checks={} t_2node={} t_18node={} t_53node={} j_in_slice={} j_out_slice={} digit_topbit_clear={}",
        TOTAL.load(Ordering::Relaxed),
        KEYED_LEN_20.load(Ordering::Relaxed),
        KEYED_LEN_40.load(Ordering::Relaxed),
        KEYED_CLONE_CHECKS.load(Ordering::Relaxed),
        T_2NODE.load(Ordering::Relaxed),
        T_18NODE.load(Ordering::Relaxed),
        T_53NODE.load(Ordering::Relaxed),
        J_IN_SLICE.load(Ordering::Relaxed),
        J_OUT_SLICE.load(Ordering::Relaxed),
        DIGIT_TOPBIT_CLEAR.load(Ordering::Relaxed),
    );
}

fn naive_f_simd(seed: &[u8; 20], adrs: &[u8; 22], val: &[u8; 20]) -> [u8; 20] {
    refimpl::blake2s_256(&[seed, &[0u8; 44], adrs, val])[..20]
        .try_into()
        .unwrap()
}

fn naive_f_rc(seed: &[u8; 20], adrs: &[u8; 22], val: &[u8; 20]) -> [u8; 20] {
    let d = Blake2s256::new()
        .chain_update(seed)
        .chain_update([0u8; 44])
        .chain_update(adrs)
        .chain_update(val)
        .finalize();
    d[..20].try_into().unwrap()
}

fn naive_t_simd(seed: &[u8; 20], adrs: &[u8; 22], nodes: &[[u8; 20]]) -> [u8; 20] {
    let mut state = blake2b_simd::Params::new().hash_length(64).to_state();
    state.update(seed);
    state.update(&[0u8; 108]);
    state.update(adrs);
    for n in nodes {
        state.update(n);
    }
    state.finalize().as_bytes()[..20].try_into().unwrap()
}

fn naive_t_rc(seed: &[u8; 20], adrs: &[u8; 22], nodes: &[[u8; 20]]) -> [u8; 20] {
    let mut h = Blake2b512::new();
    h.update(seed);
    h.update([0u8; 108]);
    h.update(adrs);
    for n in nodes {
        h.update(n);
    }
    h.finalize()[..20].try_into().unwrap()
}

fuzz_target!(|data: &[u8]| {
    register_exit_reporter(report_reachability);
    TOTAL.fetch_add(1, Ordering::Relaxed);

    let mut u = Unstructured::new(data);
    let seed: [u8; 20] = u.arbitrary().unwrap_or([0; 20]);
    let pk_root: [u8; 20] = u.arbitrary().unwrap_or([0; 20]);
    let raw_digest: [u8; 64] = u.arbitrary().unwrap_or([0; 64]);
    let raw_g: [u8; 20] = u.arbitrary().unwrap_or([0; 20]);
    let layer = usize::from(u.arbitrary::<u8>().unwrap_or(0) % 3);
    let index: u32 = u.arbitrary().unwrap_or(0);
    let kind: u8 = u.arbitrary::<u8>().unwrap_or(0) % 7;
    let words: [u32; 3] = u.arbitrary().unwrap_or([0; 3]);
    let counter: u32 = u.arbitrary().unwrap_or(0);
    let node_a: [u8; 20] = u.arbitrary().unwrap_or([0; 20]);
    let node_b: [u8; 20] = u.arbitrary().unwrap_or([0; 20]);
    let flip_sel: u16 = u.arbitrary().unwrap_or(0);
    let t_mode: u8 = u.arbitrary().unwrap_or(0);

    // Keyed BLAKE2b-512 key length: 20 or 40 (the two exact sizes permitted by KeyedBlake2b).
    let use_40_key = (t_mode & 2) != 0;
    let mut key_buf = [0u8; 40];
    let _ = u.fill_buffer(&mut key_buf);
    let key: &[u8] = if use_40_key {
        KEYED_LEN_40.fetch_add(1, Ordering::Relaxed);
        &key_buf[..40]
    } else {
        KEYED_LEN_20.fetch_add(1, Ordering::Relaxed);
        &key_buf[..20]
    };

    // Nonempty prefix spanning 1..=140 bytes (covering 1, 19, 20, 64, 127, 128, 129).
    let prefix_len = 1 + (usize::from(u.arbitrary::<u8>().unwrap_or(19)) % 140);
    let mut prefix = vec![0u8; prefix_len];
    let _ = u.fill_buffer(&mut prefix);

    let msg_len = usize::from(u.arbitrary::<u16>().unwrap_or(0)) % 513;
    let mut msg = vec![0u8; msg_len];
    let _ = u.fill_buffer(&mut msg);

    let num_splits = usize::from(u.arbitrary::<u8>().unwrap_or(0) % 8);
    let mut split_bytes = vec![0u8; num_splits];
    let _ = u.fill_buffer(&mut split_bytes);

    // Build arbitrary chunk slices covering `msg` exactly (including empty chunks).
    let mut chunks: Vec<&[u8]> = Vec::with_capacity(num_splits + 2);
    let mut offset = 0usize;
    for b in &split_bytes {
        let take = usize::from(*b).min(msg.len() - offset);
        chunks.push(&msg[offset..offset + take]);
        offset += take;
    }
    chunks.push(&msg[offset..]);

    // 1. Differential native KeyedBlake2b (20B & 40B keys, chunked updates, and clone branching).
    let ref_keyed_simd = refimpl::keyed_blake2b_512(key, &[&prefix, &msg]);
    let mut rc_mac = Blake2bMac512::new_from_slice(key).unwrap();
    rc_mac.update(&prefix);
    rc_mac.update(&msg);
    let ref_keyed_rc: [u8; 64] = rc_mac.finalize().into_bytes().into();
    assert_eq!(ref_keyed_simd, ref_keyed_rc, "blake2b_simd vs Blake2bMac512 mismatch");

    let got_keyed = internals::keyed_blake2b(key, &prefix, &chunks);
    assert_eq!(
        got_keyed,
        ref_keyed_simd,
        "KeyedBlake2b mismatch (key_len={}, prefix_len={}, msg_len={})",
        key.len(),
        prefix.len(),
        msg.len()
    );

    let tail_a = counter.to_be_bytes();
    let tail_b = counter.wrapping_add(1).to_be_bytes();
    let (clone_a, clone_b) = internals::keyed_blake2b_cloned(key, &prefix, &chunks, &tail_a, &tail_b);
    let want_a = refimpl::keyed_blake2b_512(key, &[&prefix, &msg, &tail_a]);
    let want_b = refimpl::keyed_blake2b_512(key, &[&prefix, &msg, &tail_b]);
    assert_eq!(clone_a, want_a, "KeyedBlake2b::clone branch A mismatch");
    assert_eq!(clone_b, want_b, "KeyedBlake2b::clone branch B mismatch");
    KEYED_CLONE_CHECKS.fetch_add(1, Ordering::Relaxed);

    // 2. derive_secrets (both modes) + 167-byte PARAMETER_BLOCK parity & separation from reverted PR #40.
    let custody = (t_mode & 4) != 0;
    let mode = if custody { Mode::HighVolume } else { Mode::Regular };
    let (got_sk_seed, got_sk_prf) = internals::derive_secrets(seed, pk_root, custody);
    assert_eq!(
        (got_sk_seed, got_sk_prf),
        refimpl::secret_seeds(&seed, &pk_root, mode),
        "derive_secrets mismatch vs independent refimpl"
    );
    assert_ne!(got_sk_seed, got_sk_prf, "SK.seed and SK.prf collided");
    let (other_sk_seed, other_sk_prf) = internals::derive_secrets(seed, pk_root, !custody);
    assert_ne!(got_sk_seed, other_sk_seed, "Regular and Custody SK.seed collided");
    assert_ne!(got_sk_prf, other_sk_prf, "Regular and Custody SK.prf collided");

    let ref_pb = refimpl::parameter_block();
    assert_eq!(ref_pb.len(), 167);
    assert_eq!(internals::parameter_block(), ref_pb.as_slice());
    let mut pr40_pb = ref_pb.clone();
    pr40_pb.extend_from_slice(b"\x00\x00\x00\x0bBLAKE2s-256");
    let pr40_ph = refimpl::blake2b_512(&[&pr40_pb]);
    let mut deriv_key = [0u8; 40];
    deriv_key[..20].copy_from_slice(&seed);
    deriv_key[20..].copy_from_slice(&pk_root);
    let pr40_sk_seed = refimpl::keyed_blake2b_512(&deriv_key, &[KEY_LABEL, &[mode as u8, 0], &pr40_ph]);
    let pr40_sk_prf = refimpl::keyed_blake2b_512(&deriv_key, &[KEY_LABEL, &[mode as u8, 1], &pr40_ph]);
    assert_ne!(&got_sk_seed[..], &pr40_sk_seed[..20], "0.3.0 SK.seed collided with reverted 0.4.0");
    assert_ne!(&got_sk_prf[..], &pr40_sk_prf[..20], "0.3.0 SK.prf collided with reverted 0.4.0");

    // 3. Position decomposition + ADRS encoding + Hashes::f & Hashes::t (2, 18, 53 nodes).
    let heights = [8u32, 8, 16];
    let h = heights[layer];
    let want_tree = index >> h;
    let want_leaf = index & ((1u32 << h) - 1);
    assert_eq!(
        internals::position_decompose(layer, index),
        (want_tree, want_leaf),
        "Position::new decomposition mismatch"
    );

    let adrs = internals::position_address(layer, index, kind, words);
    let ref_adrs = refimpl::address(layer as u8, u64::from(want_tree), kind, words);
    assert_eq!(adrs, ref_adrs, "ADRS encoding mismatch");

    let ref_hashes = refimpl::Hashes::new(&seed);
    let ref_f = naive_f_simd(&seed, &adrs, &node_a);
    assert_eq!(ref_f, naive_f_rc(&seed, &adrs, &node_a));
    assert_eq!(ref_f, ref_hashes.f(adrs, &node_a));
    assert_eq!(internals::hashes_f(&seed, adrs, &node_a), ref_f, "Hashes::f mismatch");

    // 2-node T (BLAKE2b-512 FORS and XMSS parents): fuzzer-chosen ADRS + explicit XMSS/FORS parent ADRS.
    let xmss_parent_adrs = internals::position_address(layer, index, 2, [0, words[1], words[2]]);
    let fors_parent_adrs = internals::position_address(0, index, 3, [want_leaf, words[1], words[2]]);
    for parent_adrs in [adrs, xmss_parent_adrs, fors_parent_adrs] {
        let pair = [node_a, node_b];
        let swapped = [node_b, node_a];
        let ref_t2 = naive_t_simd(&seed, &parent_adrs, &pair);
        assert_eq!(ref_t2, naive_t_rc(&seed, &parent_adrs, &pair));
        assert_eq!(ref_t2, ref_hashes.t(parent_adrs, &pair));
        let got_t2 = internals::hashes_t(&seed, parent_adrs, &pair);
        assert_eq!(got_t2, ref_t2, "Hashes::t(2) mismatch");
        let got_t2_swapped = internals::hashes_t(&seed, parent_adrs, &swapped);
        assert_eq!(
            got_t2_swapped,
            naive_t_simd(&seed, &parent_adrs, &swapped),
            "Hashes::t(2, swapped) mismatch"
        );
        if node_a != node_b {
            assert_ne!(got_t2, got_t2_swapped, "Hashes::t(2) must not be commutative");
        }
    }
    T_2NODE.fetch_add(1, Ordering::Relaxed);

    // 18-node (FORS roots) and 53-node (WOTS PK) T compression (BLAKE2b-512).
    if t_mode & 1 == 0 {
        let nodes18: [[u8; 20]; 18] = core::array::from_fn(|i| {
            core::array::from_fn(|j| node_a[j] ^ node_b[(j + i) % 20] ^ (i as u8))
        });
        let ref_t18 = naive_t_simd(&seed, &adrs, &nodes18);
        assert_eq!(ref_t18, naive_t_rc(&seed, &adrs, &nodes18));
        assert_eq!(ref_t18, ref_hashes.t(adrs, &nodes18));
        assert_eq!(internals::hashes_t(&seed, adrs, &nodes18), ref_t18, "Hashes::t(18) mismatch");
        T_18NODE.fetch_add(1, Ordering::Relaxed);
    } else {
        let nodes53: [[u8; 20]; 53] = core::array::from_fn(|i| {
            core::array::from_fn(|j| {
                node_a[j]
                    .wrapping_add(node_b[(j + i) % 20])
                    .wrapping_add(i as u8)
            })
        });
        let ref_t53 = naive_t_simd(&seed, &adrs, &nodes53);
        assert_eq!(ref_t53, naive_t_rc(&seed, &adrs, &nodes53));
        assert_eq!(ref_t53, ref_hashes.t(adrs, &nodes53));
        assert_eq!(internals::hashes_t(&seed, adrs, &nodes53), ref_t53, "Hashes::t(53) mismatch");
        T_53NODE.fetch_add(1, Ordering::Relaxed);
    }

    // 4. DigitSearch midstate + wots::digits + digits_from_words vs naive BLAKE2s-256.
    let wots_adrs = refimpl::address(layer as u8, u64::from(want_tree), 0, [want_leaf, 0, 0]);
    let cb = counter.to_be_bytes();
    let naive_g_full = refimpl::blake2s_256(&[DIGIT_LABEL, &seed, &wots_adrs, &node_a, &cb]);
    let naive_g: [u8; 20] = naive_g_full[..20].try_into().unwrap();
    let naive_clear = bit(&naive_g, 0) == 0;
    let naive_digits_u8 = digits_of(&naive_g);
    let naive_digits: [u32; 53] = core::array::from_fn(|i| u32::from(naive_digits_u8[i]));
    let naive_sum: u32 = naive_digits.iter().sum();
    if naive_clear {
        DIGIT_TOPBIT_CLEAR.fetch_add(1, Ordering::Relaxed);
    }

    let ds = internals::digit_search_try(&seed, layer, index, &node_a, counter);
    let wd = internals::wots_digits(&seed, layer, index, &node_a, counter);
    assert_eq!(
        ds,
        (naive_clear, naive_sum, naive_digits),
        "DigitSearch mismatch vs independent blake2s_simd"
    );
    assert_eq!(
        wd,
        (naive_clear, naive_sum, naive_digits),
        "wots::digits mismatch vs independent blake2s_simd"
    );

    // Arbitrary raw 20-byte G -> digits_from_words parity.
    let (raw_words_digits, raw_words_sum) = internals::digits_from_raw_g(&raw_g);
    let ref_raw_digits_u8 = digits_of(&raw_g);
    let ref_raw_digits: [u32; 53] = core::array::from_fn(|i| u32::from(ref_raw_digits_u8[i]));
    let ref_raw_sum: u32 = ref_raw_digits.iter().sum();
    assert_eq!(raw_words_digits, ref_raw_digits, "digits_from_words mismatch on raw_g");
    assert_eq!(raw_words_sum, ref_raw_sum, "digit_sum mismatch on raw_g");

    // 5. inner_hash / message_hash / message_digest differential + [212..512) invariance.
    let mut pk = [0u8; 40];
    pk[..20].copy_from_slice(&seed);
    pk[20..40].copy_from_slice(&pk_root);
    assert_eq!(
        internals::message_inner_hash(&node_a, &pk, &msg),
        refimpl::message_inner_bytes(&node_a, &pk, &msg),
        "inner_hash mismatch"
    );
    assert_eq!(
        internals::message_digest_hash(&node_a, &pk, &msg),
        refimpl::message_digest_bytes(&node_a, &pk, &msg),
        "message_hash mismatch"
    );
    let (ref_fors, ref_j) = refimpl::message_digest(&node_a, &pk, &msg);
    assert_eq!(
        internals::message_digest_unpacked(&node_a, &pk, &msg),
        (ref_fors, ref_j, 0),
        "message_digest unpacked mismatch"
    );

    // Direct bit unpacking on arbitrary 64-byte raw_digest + mutating bits [212..512).
    let unpacked_fors: [u32; 18] =
        core::array::from_fn(|t| internals::hash_bits(&raw_digest, t * 10, 10));
    let unpacked_j = internals::hash_bits(&raw_digest, 180, 32);
    let ref_unpacked_fors: [u32; 18] =
        core::array::from_fn(|t| bits(&raw_digest, t * 10, 10) as u32);
    let ref_unpacked_j = bits(&raw_digest, 180, 32) as u32;
    assert_eq!(unpacked_fors, ref_unpacked_fors, "FORS bit unpacking mismatch");
    assert_eq!(unpacked_j, ref_unpacked_j, "position J bit unpacking mismatch");

    let mut mutated_digest = raw_digest;
    let tail_bit = 212 + (usize::from(flip_sel) % (512 - 212));
    mutated_digest[tail_bit / 8] ^= 1u8 << (7 - tail_bit % 8);
    let mutated_fors: [u32; 18] =
        core::array::from_fn(|t| internals::hash_bits(&mutated_digest, t * 10, 10));
    let mutated_j = internals::hash_bits(&mutated_digest, 180, 32);
    assert_eq!(mutated_fors, unpacked_fors, "bits [212..512) mutation altered FORS indices");
    assert_eq!(mutated_j, unpacked_j, "bits [212..512) mutation altered position J");

    // 6. Regular-slice mask equivalence:
    //    (J & 0xFE00_8080 == 0) <=> (leaf_0 < 128 && leaf_1 < 128 && leaf_2 < 512).
    assert_eq!(internals::pruned_position_bits(), REGULAR_MASK);
    for j_cand in [index, unpacked_j, index & !REGULAR_MASK] {
        let pos = refimpl::positions(j_cand);
        let (t0, l0) = internals::position_decompose(0, j_cand);
        let (t1, l1) = internals::position_decompose(1, t0);
        let (t2, l2) = internals::position_decompose(2, t1);
        assert_eq!(t2, 0);
        assert_eq!((u64::from(t0), l0), pos[0]);
        assert_eq!((u64::from(t1), l1), pos[1]);
        assert_eq!((u64::from(t2), l2), pos[2]);

        let mask_ok = (j_cand & REGULAR_MASK) == 0;
        let leaves_ok = l0 < 128 && l1 < 128 && l2 < 512;
        assert_eq!(
            mask_ok, leaves_ok,
            "regular-slice mask disagrees with leaf bounds for J={j_cand:#010x}"
        );
        if j_cand == index {
            if mask_ok {
                J_IN_SLICE.fetch_add(1, Ordering::Relaxed);
            } else {
                J_OUT_SLICE.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
});
