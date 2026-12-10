//! Clean-room oracle for `zpq-blake2-160` 0.4.0 (BLAKE2s-256 F and H parents (bonsai#46) +
//! BLAKE2b-512 T/M + WOTS+C)
//! and Direct OTK Chain-Exposure / Frontier Forgery Oracle (`valargroup/bonsai#42`, `#47`).
//!
//! Strictly isolated (`tool-10`): imports ONLY `blake2` and `std` — zero imports from
//! `cand-blake2-040`, `zpq-blake2-160`, or any `bonsai.*` worktree.
#![forbid(unsafe_code)]

use crate::{
    address, bits, Addr, MsgDigest, Node, FORS_HEIGHT, FORS_TREES, HEIGHTS, N, PUBLIC_KEY_BYTES,
    SIG_BYTES_FS, TOTAL_HEIGHT, WOTS_COUNTER_BYTES, WOTS_DIGIT_BITS, WOTS_DIGIT_SUM,
    WOTS_FS_CHAINS, WOTS_MAX_DIGIT,
};
use blake2::{Blake2b512, Blake2s256, Digest};
use std::collections::{BTreeMap, BTreeSet};

pub const B2_SIGNATURE_BYTES: usize = SIG_BYTES_FS; // 7812
pub const B2_WOTS_CHAINS: usize = WOTS_FS_CHAINS; // 53

const B2_MESSAGE_LABEL: &[u8] = b"ZPQ-B2SB-160/FORS/v1";
const B2_DIGEST_LABEL: &[u8] = b"ZPQ-B2SB-160/DGST/v1";
const B2_WOTS_LABEL: &[u8] = b"ZPQ-B2SB-160/WOTS/v1";

/// Clean-room BLAKE2s-256 `F(pk_seed, addr, val)` truncated to `N = 20` bytes.
pub fn b2_hash_f(pk_seed: &Node, addr: &Addr, val: &Node) -> Node {
    let mut pad = [0u8; 64];
    pad[..N].copy_from_slice(pk_seed);
    let mut h = Blake2s256::new();
    h.update(pad);
    h.update(addr);
    h.update(val);
    let d = h.finalize();
    d[..N].try_into().unwrap()
}

/// Clean-room BLAKE2s-256 `H(pk_seed, addr, left, right)` for FORS and XMSS parents (bonsai#46):
/// the padded seed block, then the address and both children, truncated to `N = 20` bytes.
pub fn b2_hash_h(pk_seed: &Node, addr: &Addr, left: &Node, right: &Node) -> Node {
    let mut pad = [0u8; 64];
    pad[..N].copy_from_slice(pk_seed);
    let mut h = Blake2s256::new();
    h.update(pad);
    h.update(addr);
    h.update(left);
    h.update(right);
    let d = h.finalize();
    d[..N].try_into().unwrap()
}

/// Clean-room BLAKE2b-512 `T(pk_seed, addr, nodes)` truncated to `N = 20` bytes. Compresses the
/// FORS roots and the WOTS chain ends.
pub fn b2_hash_t(pk_seed: &Node, addr: &Addr, nodes: &[Node]) -> Node {
    let mut pad = [0u8; 128];
    pad[..N].copy_from_slice(pk_seed);
    let mut h = Blake2b512::new();
    h.update(pad);
    h.update(addr);
    for node in nodes {
        h.update(node);
    }
    let d = h.finalize();
    d[..N].try_into().unwrap()
}

/// Clean-room two-stage BLAKE2b-512 message digest (`ZPQ-B2SB-160`).
pub fn b2_message_digest(r: &Node, pk: &[u8; PUBLIC_KEY_BYTES], msg: &[u8]) -> MsgDigest {
    let mut h1 = Blake2b512::new();
    h1.update(B2_MESSAGE_LABEL);
    h1.update(r);
    h1.update(pk);
    h1.update(msg);
    let inner = h1.finalize();

    let mut h2 = Blake2b512::new();
    h2.update(B2_DIGEST_LABEL);
    h2.update(r);
    h2.update(&pk[..N]);
    h2.update(inner);
    h2.update([0u8; 4]);
    let d = h2.finalize();

    let fors_leaves = core::array::from_fn(|t| bits(&d, t * FORS_HEIGHT, FORS_HEIGHT));
    let index = bits(&d, FORS_TREES * FORS_HEIGHT, TOTAL_HEIGHT);
    MsgDigest { fors_leaves, index }
}

/// Clean-room BLAKE2s-256 WOTS+C digit derivation (`ZPQ-B2SB-160/WOTS/v1`, addr kind 0).
/// Returns `(leading_bit_clear, [d_0..d_52])` where every `d_i` is in `0..=7`.
pub fn b2_wots_digits(
    pk_seed: &Node,
    layer: usize,
    tree: u32,
    leaf: u32,
    node: &Node,
    counter_be: &[u8; WOTS_COUNTER_BYTES],
) -> (bool, [u32; B2_WOTS_CHAINS]) {
    let addr = address(layer, tree, 0, [leaf, 0, 0]);
    let mut h = Blake2s256::new();
    h.update(B2_WOTS_LABEL);
    h.update(pk_seed);
    h.update(addr);
    h.update(node);
    h.update(counter_be);
    let d = h.finalize();
    let clear = (d[0] >> 7) == 0;
    let digits = core::array::from_fn(|c| bits(&d, 1 + c * WOTS_DIGIT_BITS, WOTS_DIGIT_BITS));
    (clear, digits)
}

pub fn b2_chain_advance(
    pk_seed: &Node,
    layer: usize,
    tree: u32,
    leaf: u32,
    chain: usize,
    mut val: Node,
    from: u32,
    to: u32,
) -> Node {
    for step in from..to {
        let addr = address(layer, tree, 0, [leaf, chain as u32, step]);
        val = b2_hash_f(pk_seed, &addr, &val);
    }
    val
}

pub fn b2_fold_path(
    pk_seed: &Node,
    mut node: Node,
    mut index: u32,
    path: &[u8],
    addr_fn: impl Fn(u32, u32) -> Addr,
) -> Node {
    for (h, sib_bytes) in (1u32..).zip(path.chunks_exact(N)) {
        let sib: Node = sib_bytes.try_into().unwrap();
        let pair = if index & 1 == 0 {
            [node, sib]
        } else {
            [sib, node]
        };
        index >>= 1;
        node = b2_hash_h(pk_seed, &addr_fn(h, index), &pair[0], &pair[1]);
    }
    node
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedWotsLayer {
    pub layer: usize,
    pub tree: u32,
    pub leaf: u32,
    pub signed_node: Node,
    pub counter: u32,
    pub clear: bool,
    pub digits: [u32; B2_WOTS_CHAINS],
    pub digit_sum: u32,
    pub chain_values: [Node; B2_WOTS_CHAINS],
    pub wots_pk: Node,
    pub next_root: Node,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedB2Sig {
    pub pk: [u8; PUBLIC_KEY_BYTES],
    pub randomizer: Node,
    pub fors_leaves: [u32; FORS_TREES],
    pub index: u32,
    pub fors_secrets: [Node; FORS_TREES],
    pub fors_pk: Node,
    pub layers: [ParsedWotsLayer; 3],
    pub recomputed_root: Node,
    pub valid: bool,
}

/// Parses every FORS proof and all 3 hypertree WOTS+C layers from `(pk, msg, sig)` in clean-room
/// code without depending on `zpq-blake2-160`.
pub fn parse_b2_signature(pk: &[u8], msg: &[u8], sig: &[u8]) -> Option<ParsedB2Sig> {
    if pk.len() != PUBLIC_KEY_BYTES || sig.len() != B2_SIGNATURE_BYTES {
        return None;
    }
    let pk_arr: [u8; PUBLIC_KEY_BYTES] = pk.try_into().unwrap();
    let pk_seed: Node = pk_arr[..N].try_into().unwrap();
    let expected_root: Node = pk_arr[N..].try_into().unwrap();

    let mut pos = 0usize;
    let randomizer: Node = sig[pos..pos + N].try_into().unwrap();
    pos += N;
    let digest = b2_message_digest(&randomizer, &pk_arr, msg);

    let bot_tree = digest.index >> HEIGHTS[0];
    let bot_leaf = digest.index & ((1 << HEIGHTS[0]) - 1);
    let mut fors_secrets = [[0u8; N]; FORS_TREES];
    let mut fors_roots = [[0u8; N]; FORS_TREES];
    for t in 0..FORS_TREES {
        let first = (t as u32) << FORS_HEIGHT;
        let global_leaf = first + digest.fors_leaves[t];
        let secret: Node = sig[pos..pos + N].try_into().unwrap();
        pos += N;
        fors_secrets[t] = secret;
        let leaf_node = b2_hash_f(
            &pk_seed,
            &address(0, bot_tree, 3, [bot_leaf, 0, global_leaf]),
            &secret,
        );
        let path = &sig[pos..pos + FORS_HEIGHT * N];
        pos += FORS_HEIGHT * N;
        fors_roots[t] = b2_fold_path(&pk_seed, leaf_node, global_leaf, path, |h, idx| {
            address(0, bot_tree, 3, [bot_leaf, h, idx])
        });
    }
    let fors_pk = b2_hash_t(
        &pk_seed,
        &address(0, bot_tree, 4, [bot_leaf, 0, 0]),
        &fors_roots,
    );

    let mut signed = fors_pk;
    let mut index = digest.index;
    let mut all_layers_qualify = true;
    let mut layers_vec = Vec::with_capacity(HEIGHTS.len());

    for (layer, &height) in HEIGHTS.iter().enumerate() {
        let tree = index >> height;
        let leaf = index & ((1 << height) - 1);
        let counter_bytes: [u8; 4] = sig[pos..pos + 4].try_into().unwrap();
        pos += 4;
        let counter = u32::from_be_bytes(counter_bytes);
        let (clear, digits) = b2_wots_digits(&pk_seed, layer, tree, leaf, &signed, &counter_bytes);
        let digit_sum: u32 = digits.iter().sum();
        if !clear || digit_sum != WOTS_DIGIT_SUM {
            all_layers_qualify = false;
        }
        let mut chain_values = [[0u8; N]; B2_WOTS_CHAINS];
        let mut endpoints = [[0u8; N]; B2_WOTS_CHAINS];
        for c in 0..B2_WOTS_CHAINS {
            let v: Node = sig[pos..pos + N].try_into().unwrap();
            pos += N;
            chain_values[c] = v;
            endpoints[c] =
                b2_chain_advance(&pk_seed, layer, tree, leaf, c, v, digits[c], WOTS_MAX_DIGIT);
        }
        let wots_pk = b2_hash_t(&pk_seed, &address(layer, tree, 1, [leaf, 0, 0]), &endpoints);
        let path = &sig[pos..pos + height * N];
        pos += height * N;
        let next_root = b2_fold_path(&pk_seed, wots_pk, leaf, path, |h, idx| {
            address(layer, tree, 2, [0, h, idx])
        });
        layers_vec.push(ParsedWotsLayer {
            layer,
            tree,
            leaf,
            signed_node: signed,
            counter,
            clear,
            digits,
            digit_sum,
            chain_values,
            wots_pk,
            next_root,
        });
        signed = next_root;
        index = tree;
    }
    debug_assert_eq!(pos, B2_SIGNATURE_BYTES);
    let layers: [ParsedWotsLayer; 3] = layers_vec.try_into().unwrap();
    let valid = all_layers_qualify && signed == expected_root;
    Some(ParsedB2Sig {
        pk: pk_arr,
        randomizer,
        fors_leaves: digest.fors_leaves,
        index: digest.index,
        fors_secrets,
        fors_pk,
        layers,
        recomputed_root: signed,
        valid,
    })
}

/// Independent clean-room BLAKE2 verifier for `zpq-blake2-160 0.3.0`.
pub fn b2_verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    parse_b2_signature(pk, msg, sig).is_some_and(|p| p.valid)
}

/// Returns the smallest layer index (`0..3`) that used a non-minimal qualifying counter,
/// or `None` if all 3 layers used their smallest qualifying counter (assumes `parsed.valid`).
pub fn b2_first_noncanonical_layer(parsed: &ParsedB2Sig) -> Option<(usize, u32, u32)> {
    let pk_seed: Node = parsed.pk[..N].try_into().unwrap();
    for l in &parsed.layers {
        for smaller in 0..l.counter {
            let (clear, ds) = b2_wots_digits(
                &pk_seed,
                l.layer,
                l.tree,
                l.leaf,
                &l.signed_node,
                &smaller.to_be_bytes(),
            );
            if clear && ds.iter().sum::<u32>() == WOTS_DIGIT_SUM {
                return Some((l.layer, smaller, l.counter));
            }
        }
    }
    None
}

/// Independent clean-room BLAKE2 minimal-counter canonicality oracle (`valargroup/bonsai#47`).
pub fn b2_is_canonical(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let Some(parsed) = parse_b2_signature(pk, msg, sig) else {
        return false;
    };
    if !parsed.valid {
        return false;
    }
    b2_first_noncanonical_layer(&parsed).is_none()
}

// ======================= Direct OTK Chain-Exposure / Forgery Frontier Oracle =======================

pub type WotsOtkId = ([u8; PUBLIC_KEY_BYTES], usize, u32, u32); // (pk, layer, tree, leaf)
pub type ForsKeyId = ([u8; PUBLIC_KEY_BYTES], u32); // (pk, index)

#[derive(Clone, Debug)]
pub struct WotsFrontier {
    pub first_signed_node: Node,
    pub first_counter: u32,
    pub first_digits: [u32; B2_WOTS_CHAINS],
    pub min_digits: [u32; B2_WOTS_CHAINS],
    pub min_chain_values: [Node; B2_WOTS_CHAINS],
    pub exposures: usize,
}

impl WotsFrontier {
    pub fn frontier_sum(&self) -> u32 {
        self.min_digits.iter().sum()
    }
}

#[derive(Clone, Debug)]
pub struct ForsFrontier {
    pub fors_pk: Node,
    pub opened_leaves: BTreeMap<(usize, u32), Node>,
    pub distinct_subsets: BTreeSet<[u32; FORS_TREES]>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OtkViolation {
    InvalidSignature,
    NonCanonicalCounter {
        layer: usize,
        smallest_counter: u32,
        used_counter: u32,
    },
    NonDeterministicSameMessage {
        old_randomizer: Node,
        new_randomizer: Node,
    },
    /// Two distinct signatures emitted for the same `(pk, layer, tree, leaf)` signed DIFFERENT
    /// subtree roots (`old_signed_node != new_signed_node`), exposing incomparable WOTS+C chain
    /// vectors and strictly enlarging the attacker's known chain frontier (`new_sum < old_sum`).
    WotsTreeGrafting {
        layer: usize,
        tree: u32,
        leaf: u32,
        old_signed_node: Node,
        new_signed_node: Node,
        old_frontier_sum: u32,
        new_frontier_sum: u32,
        strictly_lowered_chains: usize,
    },
    /// Two distinct signatures emitted for the same `(pk, layer, tree, leaf)` signed the SAME
    /// subtree root with DIFFERENT qualifying counters (`old_counter != new_counter`), exposing
    /// incomparable WOTS+C chain vectors and strictly enlarging the attacker's known chain frontier.
    WotsNonCanonicalReuse {
        layer: usize,
        tree: u32,
        leaf: u32,
        old_counter: u32,
        new_counter: u32,
        old_frontier_sum: u32,
        new_frontier_sum: u32,
        strictly_lowered_chains: usize,
    },
    /// Same OTK and digit vector emitted conflicting chain value bytes.
    WotsChainValueMismatch {
        layer: usize,
        tree: u32,
        leaf: u32,
        chain: usize,
        digit: u32,
    },
    /// Same `(pk, index)` FORS key reconstructed two different FORS public keys (FORS grafting).
    ForsRootGrafting {
        index: u32,
        old_fors_pk: Node,
        new_fors_pk: Node,
    },
    /// Same `(pk, index, fors_tree, leaf)` emitted two conflicting FORS secret values.
    ForsSecretMismatch {
        index: u32,
        fors_tree: usize,
        fors_leaf: u32,
    },
}

/// Stateful Direct OTK Chain-Exposure / Forgery Frontier Oracle (`valargroup/bonsai#42`).
///
/// Tracks every emitted `(pk, msg, sig)` across arbitrary call sequences, fault schedules,
/// retries, and modes (`Regular` & `Custody`), extracting all 53 WOTS+C digits (`0..=7`),
/// chain values, and all 18 FORS subsets. Rejects ANY incomparable chain-frontier enlargement
/// (`sum(min_digits) < 232`), tree-grafting root divergence, counter non-canonicality,
/// non-determinism on repeated messages, or FORS grafting/secret mismatch.
#[derive(Default, Debug)]
pub struct OtkFrontierOracle {
    pub wots: BTreeMap<WotsOtkId, WotsFrontier>,
    pub fors: BTreeMap<ForsKeyId, ForsFrontier>,
    pub emitted_by_msg: BTreeMap<([u8; PUBLIC_KEY_BYTES], Vec<u8>), [u8; B2_SIGNATURE_BYTES]>,
    pub total_observations: u64,
}

impl OtkFrontierOracle {
    pub fn new() -> Self {
        Self::default()
    }

    /// Strict production oracle check for EVERY signature returned `Ok(sig)` by `SigningKey::sign`.
    pub fn observe_strict(
        &mut self,
        pk: &[u8; PUBLIC_KEY_BYTES],
        msg: &[u8],
        sig: &[u8; B2_SIGNATURE_BYTES],
    ) -> Result<ParsedB2Sig, OtkViolation> {
        self.observe_inner(pk, msg, sig, true)
    }

    /// Frontier-only observation (skips `is_canonical` and determinism short-circuit) for
    /// negative controls that intentionally feed unchecked single-pass grafted / non-canonical
    /// signatures to prove the oracle detects incomparable chain-frontier enlargement!
    pub fn observe_frontier_only(
        &mut self,
        pk: &[u8; PUBLIC_KEY_BYTES],
        msg: &[u8],
        sig: &[u8; B2_SIGNATURE_BYTES],
    ) -> Result<ParsedB2Sig, OtkViolation> {
        self.observe_inner(pk, msg, sig, false)
    }

    fn observe_inner(
        &mut self,
        pk: &[u8; PUBLIC_KEY_BYTES],
        msg: &[u8],
        sig: &[u8; B2_SIGNATURE_BYTES],
        strict: bool,
    ) -> Result<ParsedB2Sig, OtkViolation> {
        let Some(parsed) = parse_b2_signature(pk, msg, sig) else {
            return Err(OtkViolation::InvalidSignature);
        };
        if !parsed.valid {
            return Err(OtkViolation::InvalidSignature);
        }
        self.total_observations += 1;

        if strict {
            if let Some((layer, smallest_counter, used_counter)) =
                b2_first_noncanonical_layer(&parsed)
            {
                return Err(OtkViolation::NonCanonicalCounter {
                    layer,
                    smallest_counter,
                    used_counter,
                });
            }
            let msg_key = (*pk, msg.to_vec());
            if let Some(prev_sig) = self.emitted_by_msg.get(&msg_key) {
                if prev_sig != sig {
                    return Err(OtkViolation::NonDeterministicSameMessage {
                        old_randomizer: prev_sig[..N].try_into().unwrap(),
                        new_randomizer: parsed.randomizer,
                    });
                }
            } else {
                self.emitted_by_msg.insert(msg_key, *sig);
            }
        }

        // 1. Check & update all 3 WOTS+C layers (L0, L1, L2) for incomparable chain exposures!
        let mut first_violation: Option<OtkViolation> = None;
        for l in &parsed.layers {
            let otk_id: WotsOtkId = (*pk, l.layer, l.tree, l.leaf);
            if let Some(entry) = self.wots.get_mut(&otk_id) {
                let old_sum = entry.frontier_sum();
                let mut lowered = 0usize;
                for c in 0..B2_WOTS_CHAINS {
                    if l.digits[c] < entry.min_digits[c] {
                        entry.min_digits[c] = l.digits[c];
                        entry.min_chain_values[c] = l.chain_values[c];
                        lowered += 1;
                    } else if l.digits[c] == entry.min_digits[c]
                        && l.chain_values[c] != entry.min_chain_values[c]
                        && first_violation.is_none()
                    {
                        first_violation = Some(OtkViolation::WotsChainValueMismatch {
                            layer: l.layer,
                            tree: l.tree,
                            leaf: l.leaf,
                            chain: c,
                            digit: l.digits[c],
                        });
                    }
                }
                entry.exposures += 1;
                let new_sum = entry.frontier_sum();

                let digits_differ = l.digits != entry.first_digits;
                let node_differs = l.signed_node != entry.first_signed_node;
                let counter_differs = l.counter != entry.first_counter;

                if (lowered > 0 || digits_differ || node_differs || counter_differs)
                    && first_violation.is_none()
                {
                    if node_differs {
                        first_violation = Some(OtkViolation::WotsTreeGrafting {
                            layer: l.layer,
                            tree: l.tree,
                            leaf: l.leaf,
                            old_signed_node: entry.first_signed_node,
                            new_signed_node: l.signed_node,
                            old_frontier_sum: old_sum,
                            new_frontier_sum: new_sum,
                            strictly_lowered_chains: lowered,
                        });
                    } else {
                        first_violation = Some(OtkViolation::WotsNonCanonicalReuse {
                            layer: l.layer,
                            tree: l.tree,
                            leaf: l.leaf,
                            old_counter: entry.first_counter,
                            new_counter: l.counter,
                            old_frontier_sum: old_sum,
                            new_frontier_sum: new_sum,
                            strictly_lowered_chains: lowered,
                        });
                    }
                }
            } else {
                self.wots.insert(
                    otk_id,
                    WotsFrontier {
                        first_signed_node: l.signed_node,
                        first_counter: l.counter,
                        first_digits: l.digits,
                        min_digits: l.digits,
                        min_chain_values: l.chain_values,
                        exposures: 1,
                    },
                );
            }
        }

        // 2. Check & update FORS frontier for `(pk, index)`.
        let fors_id: ForsKeyId = (*pk, parsed.index);
        if let Some(fentry) = self.fors.get_mut(&fors_id) {
            if fentry.fors_pk != parsed.fors_pk && first_violation.is_none() {
                first_violation = Some(OtkViolation::ForsRootGrafting {
                    index: parsed.index,
                    old_fors_pk: fentry.fors_pk,
                    new_fors_pk: parsed.fors_pk,
                });
            }
            for t in 0..FORS_TREES {
                let leaf_key = (t, parsed.fors_leaves[t]);
                if let Some(prev_secret) = fentry.opened_leaves.get(&leaf_key) {
                    if *prev_secret != parsed.fors_secrets[t] && first_violation.is_none() {
                        first_violation = Some(OtkViolation::ForsSecretMismatch {
                            index: parsed.index,
                            fors_tree: t,
                            fors_leaf: parsed.fors_leaves[t],
                        });
                    }
                } else {
                    fentry.opened_leaves.insert(leaf_key, parsed.fors_secrets[t]);
                }
            }
            fentry.distinct_subsets.insert(parsed.fors_leaves);
        } else {
            let mut opened_leaves = BTreeMap::new();
            for t in 0..FORS_TREES {
                opened_leaves.insert((t, parsed.fors_leaves[t]), parsed.fors_secrets[t]);
            }
            let mut distinct_subsets = BTreeSet::new();
            distinct_subsets.insert(parsed.fors_leaves);
            self.fors.insert(
                fors_id,
                ForsFrontier {
                    fors_pk: parsed.fors_pk,
                    opened_leaves,
                    distinct_subsets,
                },
            );
        }

        if let Some(v) = first_violation {
            Err(v)
        } else {
            Ok(parsed)
        }
    }
}

// ==================== Clean-Room BLAKE2 Attacker Forgery Negative Control ====================

/// Publicly grinds a randomizer `r` for `fresh_msg` under `victim_pk` hitting `target_top_leaf`
/// (or any leaf `< max_top_leaf` when `exact_leaf` is `None`). Uses ZERO secret material.
pub fn grind_b2_public_randomizer(
    victim_pk: &[u8; PUBLIC_KEY_BYTES],
    fresh_msg: &[u8],
    nonce_seed: &Node,
    exact_top_leaf: Option<u32>,
    max_top_leaf: u32,
) -> Option<(Node, MsgDigest, u32)> {
    let mut r = *nonce_seed;
    let limit = if exact_top_leaf.is_some() {
        1_000_000u32
    } else {
        100_000u32
    };
    for trial in 0..limit {
        r[16..20].copy_from_slice(&trial.to_be_bytes());
        let d = b2_message_digest(&r, victim_pk, fresh_msg);
        let top_leaf = d.index >> 16;
        let hit = match exact_top_leaf {
            Some(want) => top_leaf == want,
            None => top_leaf < max_top_leaf,
        };
        if hit {
            return Some((r, d, top_leaf));
        }
    }
    None
}

/// Builds purely attacker-controlled FORS + L0 + L1 prefix for `zpq-blake2-160 0.3.0` using ONLY
/// public `pk_seed`, `digest`, and `attacker_tag` (ZERO victim secrets!).
/// Returns `(prefix_bytes_after_r, attacker_l1_root)`.
pub fn build_b2_attacker_lower_prefix(
    pk_seed: &Node,
    digest: &MsgDigest,
    attacker_tag: &Node,
) -> (Vec<u8>, Node) {
    let mut out = Vec::new();
    let bot_tree = digest.index >> HEIGHTS[0];
    let bot_leaf = digest.index & ((1 << HEIGHTS[0]) - 1);

    let mut fors_roots = [[0u8; N]; FORS_TREES];
    for t in 0..FORS_TREES {
        let first = (t as u32) << FORS_HEIGHT;
        let global_leaf = first + digest.fors_leaves[t];
        let mut h = Blake2s256::new();
        h.update(b"ATK-B2-FORS");
        h.update(attacker_tag);
        h.update((t as u32).to_be_bytes());
        let secret: Node = h.finalize()[..N].try_into().unwrap();
        out.extend_from_slice(&secret);

        let mut path = [0u8; FORS_HEIGHT * N];
        for p in 0..FORS_HEIGHT {
            path[p * N] = (t as u8).wrapping_add(p as u8);
            path[p * N + 1..p * N + N].copy_from_slice(&attacker_tag[1..N]);
        }
        out.extend_from_slice(&path);

        let leaf_node = b2_hash_f(
            pk_seed,
            &address(0, bot_tree, 3, [bot_leaf, 0, global_leaf]),
            &secret,
        );
        fors_roots[t] = b2_fold_path(pk_seed, leaf_node, global_leaf, &path, |h_lv, idx| {
            address(0, bot_tree, 3, [bot_leaf, h_lv, idx])
        });
    }
    let mut signed = b2_hash_t(
        pk_seed,
        &address(0, bot_tree, 4, [bot_leaf, 0, 0]),
        &fors_roots,
    );

    let mut index = digest.index;
    for layer in 0..2 {
        let height = HEIGHTS[layer];
        let tree = index >> height;
        let leaf = index & ((1 << height) - 1);
        let mut chosen = None;
        for ctr in 0u32..=u32::MAX {
            let cb = ctr.to_be_bytes();
            let (clear, ds) = b2_wots_digits(pk_seed, layer, tree, leaf, &signed, &cb);
            if clear && ds.iter().sum::<u32>() == WOTS_DIGIT_SUM {
                chosen = Some((cb, ds));
                break;
            }
        }
        let (cb, digits) = chosen.unwrap();
        out.extend_from_slice(&cb);
        let mut endpoints = [[0u8; N]; B2_WOTS_CHAINS];
        for c in 0..B2_WOTS_CHAINS {
            let mut val = *attacker_tag;
            val[0] ^= (layer as u8).wrapping_mul(53).wrapping_add(c as u8);
            out.extend_from_slice(&val);
            endpoints[c] =
                b2_chain_advance(pk_seed, layer, tree, leaf, c, val, digits[c], WOTS_MAX_DIGIT);
        }
        let wots_pk = b2_hash_t(pk_seed, &address(layer, tree, 1, [leaf, 0, 0]), &endpoints);
        let mut path = vec![0u8; height * N];
        for p in 0..height {
            path[p * N] = (layer as u8) ^ (p as u8).wrapping_mul(19);
            path[p * N + 1..p * N + N].copy_from_slice(&attacker_tag[1..N]);
        }
        out.extend_from_slice(&path);
        signed = b2_fold_path(pk_seed, wots_pk, leaf, &path, |h_lv, idx| {
            address(layer, tree, 2, [0, h_lv, idx])
        });
        index = tree;
    }
    (out, signed)
}

/// Attempts to publicly forge a complete `zpq-blake2-160 0.3.0` signature for `fresh_msg`
/// by advancing a compromised L2 WOTS+C frontier `(min_digits, min_chain_values)` using ZERO
/// victim secrets!
pub fn try_b2_forge_top_layer(
    victim_pk: &[u8; PUBLIC_KEY_BYTES],
    fresh_msg: &[u8],
    r_forge: &Node,
    digest: &MsgDigest,
    top_leaf: u32,
    top_path: &[u8],
    min_digits: &[u32; B2_WOTS_CHAINS],
    min_chain_values: &[Node; B2_WOTS_CHAINS],
    attacker_tag: &Node,
    max_ctr_trials: u32,
) -> Option<[u8; B2_SIGNATURE_BYTES]> {
    let pk_seed: Node = victim_pk[..N].try_into().unwrap();
    let (lower_prefix, attacker_l1_root) =
        build_b2_attacker_lower_prefix(&pk_seed, digest, attacker_tag);
    for ctr in 0..max_ctr_trials {
        let cb = ctr.to_be_bytes();
        let (clear, ds) = b2_wots_digits(&pk_seed, 2, 0, top_leaf, &attacker_l1_root, &cb);
        if clear
            && ds.iter().sum::<u32>() == WOTS_DIGIT_SUM
            && (0..B2_WOTS_CHAINS).all(|c| ds[c] >= min_digits[c])
        {
            let mut forged = Vec::with_capacity(B2_SIGNATURE_BYTES);
            forged.extend_from_slice(r_forge);
            forged.extend_from_slice(&lower_prefix);
            forged.extend_from_slice(&cb);
            for c in 0..B2_WOTS_CHAINS {
                let adv = b2_chain_advance(
                    &pk_seed,
                    2,
                    0,
                    top_leaf,
                    c,
                    min_chain_values[c],
                    min_digits[c],
                    ds[c],
                );
                forged.extend_from_slice(&adv);
            }
            forged.extend_from_slice(top_path);
            let arr: [u8; B2_SIGNATURE_BYTES] = forged.try_into().unwrap();
            debug_assert!(b2_verify(victim_pk, fresh_msg, &arr));
            return Some(arr);
        }
    }
    None
}
