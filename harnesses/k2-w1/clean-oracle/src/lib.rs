//! Independent clean-room oracle for `C-FS/K2/W1`, `C-CS/K2/W1`, and `C-TOP/K2/W1` (tool-10).
//!
//! Imports ONLY `sha2` and `hmac` — zero imports from any candidate or product crate.
//! Implements K2 HMAC-SHA-512 key derivation, parameter blocks, FORS, fixed-sum WOTS+C,
//! base-8 checksum WOTS+, Merkle tree folding, full `keygen`, `sign`, `verify`,
//! `is_canonical`, and the attacker-chosen zero-minima checksum construction.
#![forbid(unsafe_code)]

pub mod blake2_otk;

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256, Sha512};

type HmacSha512 = Hmac<Sha512>;

pub const N: usize = 20;
pub const SECRET_KEY_BYTES: usize = 40;
pub const PUBLIC_KEY_BYTES: usize = 40;
pub const FORS_TREES: usize = 18;
pub const FORS_HEIGHT: usize = 10;
pub const HEIGHTS: [usize; 3] = [8, 8, 16];
pub const LIVE_HEIGHTS: [usize; 3] = [7, 7, 9];
pub const TOTAL_HEIGHT: usize = 32;
pub const PRUNED_POSITION_BITS: u32 = 0xFE00_8080;

pub const WOTS_DIGIT_BITS: usize = 3;
pub const WOTS_MAX_DIGIT: u32 = 7;
pub const WOTS_FS_CHAINS: usize = 53;
pub const WOTS_DIGIT_SUM: u32 = 232;
pub const WOTS_COUNTER_BYTES: usize = 4;
pub const WOTS_CS_MSG_CHAINS: usize = 54;
pub const WOTS_CS_CHK_CHAINS: usize = 3;
pub const WOTS_CS_CHAINS: usize = 57;

pub const SIG_BYTES_FS: usize = 7812;
pub const SIG_BYTES_CS: usize = 8040;
pub const SIG_BYTES_TOP: usize = 7888;

const MESSAGE_LABEL: &[u8] = b"ZPQ-SHA2-160/FORS/v1";
const DIGEST_LABEL: &[u8] = b"ZPQ-SHA2-160/DGST/v1";
const WOTS_FS_LABEL: &[u8] = b"ZPQ-SHA2-160/WOTS/v1";
const WOTS_CS_LABEL: &[u8] = b"ZPQ-SHA2-160/WOTS+-base8/v1";
const PRUNED_NODE_LABEL: &[u8] = b"ZPQ-SHA2-160/pruned-node/v1";

pub type Node = [u8; N];
pub type Addr = [u8; 22];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Candidate {
    Fs,
    Cs,
    Top,
}

impl Candidate {
    pub const ALL: [Candidate; 3] = [Candidate::Fs, Candidate::Cs, Candidate::Top];

    pub fn name(self) -> &'static str {
        match self {
            Candidate::Fs => "C-FS/K2/W1",
            Candidate::Cs => "C-CS/K2/W1",
            Candidate::Top => "C-TOP/K2/W1",
        }
    }

    pub fn sig_bytes(self) -> usize {
        match self {
            Candidate::Fs => SIG_BYTES_FS,
            Candidate::Cs => SIG_BYTES_CS,
            Candidate::Top => SIG_BYTES_TOP,
        }
    }

    pub fn key_label(self) -> &'static [u8] {
        match self {
            Candidate::Fs => b"ZPQ-SHA2-160/review-fs-k2/key/v1",
            Candidate::Cs => b"ZPQ-SHA2-160/review-cs-k2/key/v1",
            Candidate::Top => b"ZPQ-SHA2-160/review-top-k2/key/v1",
        }
    }

    pub fn layer_is_checksum(self, layer: usize) -> bool {
        match self {
            Candidate::Fs => false,
            Candidate::Cs => true,
            Candidate::Top => layer == 2,
        }
    }

    pub fn has_fixed_sum_layers(self) -> bool {
        !matches!(self, Candidate::Cs)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Mode {
    Regular = 0,
    Custody = 1,
}

/// Independent construction of the K2 parameter block for `cand`.
pub fn parameter_block(cand: Candidate) -> Vec<u8> {
    let mut out = Vec::new();
    let push_u32 = |buf: &mut Vec<u8>, v: u32| buf.extend_from_slice(&v.to_be_bytes());
    let push_label = |buf: &mut Vec<u8>, lbl: &[u8]| {
        buf.extend_from_slice(&(lbl.len() as u32).to_be_bytes());
        buf.extend_from_slice(lbl);
    };

    push_u32(&mut out, N as u32);
    push_u32(&mut out, FORS_TREES as u32);
    push_u32(&mut out, FORS_HEIGHT as u32);
    push_u32(&mut out, 0); // GRIND_BITS
    push_u32(&mut out, HEIGHTS.len() as u32);
    for l in 0..HEIGHTS.len() {
        push_u32(&mut out, HEIGHTS[l] as u32);
        push_u32(&mut out, LIVE_HEIGHTS[l] as u32);
    }
    push_u32(&mut out, WOTS_DIGIT_BITS as u32);

    match cand {
        Candidate::Fs => {
            push_u32(&mut out, WOTS_FS_CHAINS as u32);
            push_u32(&mut out, WOTS_DIGIT_SUM);
            push_u32(&mut out, 1); // leading zero bits
            push_u32(&mut out, WOTS_COUNTER_BYTES as u32);
            push_u32(&mut out, 7); // WOTS_DIGIT_ADDRESS_TYPE
            push_u32(&mut out, 3); // KEY_DERIVATION_ROLES
            push_u32(&mut out, 1); // PUBLIC_SEED_DERIVED
            push_label(&mut out, MESSAGE_LABEL);
            push_label(&mut out, DIGEST_LABEL);
            push_label(&mut out, WOTS_FS_LABEL);
            push_label(&mut out, PRUNED_NODE_LABEL);
        }
        Candidate::Cs => {
            push_u32(&mut out, WOTS_CS_CHAINS as u32);
            push_u32(&mut out, 0); // digit sum
            push_u32(&mut out, 0); // leading zero bits
            push_u32(&mut out, 0); // counter bytes
            push_u32(&mut out, 0); // digit addr type
            push_u32(&mut out, 3); // KEY_DERIVATION_ROLES
            push_u32(&mut out, 1); // PUBLIC_SEED_DERIVED
            push_label(&mut out, MESSAGE_LABEL);
            push_label(&mut out, DIGEST_LABEL);
            push_label(&mut out, WOTS_CS_LABEL);
            push_label(&mut out, PRUNED_NODE_LABEL);
        }
        Candidate::Top => {
            push_u32(&mut out, WOTS_FS_CHAINS as u32);
            push_u32(&mut out, WOTS_DIGIT_SUM);
            push_u32(&mut out, 1); // leading zero bits
            push_u32(&mut out, WOTS_COUNTER_BYTES as u32);
            push_u32(&mut out, WOTS_CS_MSG_CHAINS as u32);
            push_u32(&mut out, WOTS_CS_CHK_CHAINS as u32);
            push_u32(&mut out, 1 << 2); // CHECKSUM_WOTS_LAYERS = 4
            push_u32(&mut out, 7); // WOTS_DIGIT_ADDRESS_TYPE
            push_u32(&mut out, 3); // KEY_DERIVATION_ROLES
            push_u32(&mut out, 1); // PUBLIC_SEED_DERIVED
            push_label(&mut out, MESSAGE_LABEL);
            push_label(&mut out, DIGEST_LABEL);
            push_label(&mut out, WOTS_FS_LABEL);
            push_label(&mut out, WOTS_CS_LABEL);
            push_label(&mut out, PRUNED_NODE_LABEL);
        }
    }
    out
}

/// Independent clean-room K2 HMAC-SHA-512 key derivation using `hmac::Hmac<sha2::Sha512>`.
pub fn derive_k2_with_block(
    secret: &[u8; SECRET_KEY_BYTES],
    key_label: &[u8],
    mode: Mode,
    param_block: &[u8],
) -> (Node, Node, Node) {
    let param_hash: [u8; 64] = Sha512::digest(param_block).into();
    let role_out = |role: u8| -> Node {
        let mut mac = HmacSha512::new_from_slice(secret).expect("HMAC accepts any key size");
        mac.update(key_label);
        mac.update(&[mode as u8, role]);
        mac.update(&param_hash);
        let tag = mac.finalize().into_bytes();
        tag[..N].try_into().unwrap()
    };
    (role_out(0), role_out(1), role_out(2))
}

pub fn derive_k2(cand: Candidate, mode: Mode, secret: &[u8; SECRET_KEY_BYTES]) -> (Node, Node, Node) {
    let block = parameter_block(cand);
    derive_k2_with_block(secret, cand.key_label(), mode, &block)
}

pub fn address(layer: usize, tree: u32, kind: u8, words: [u32; 3]) -> Addr {
    let mut out = [0u8; 22];
    out[0] = layer as u8;
    out[1..9].copy_from_slice(&u64::from(tree).to_be_bytes());
    out[9] = kind;
    out[10..14].copy_from_slice(&words[0].to_be_bytes());
    out[14..18].copy_from_slice(&words[1].to_be_bytes());
    out[18..22].copy_from_slice(&words[2].to_be_bytes());
    out
}

pub fn hash_f(pk_seed: &Node, addr: &Addr, val: &Node) -> Node {
    let mut pad = [0u8; 64];
    pad[..N].copy_from_slice(pk_seed);
    let mut h = Sha256::new();
    h.update(&pad);
    h.update(addr);
    h.update(val);
    let d = h.finalize();
    d[..N].try_into().unwrap()
}

pub fn hash_t(pk_seed: &Node, addr: &Addr, nodes: &[Node]) -> Node {
    let mut pad = [0u8; 128];
    pad[..N].copy_from_slice(pk_seed);
    let mut h = Sha512::new();
    h.update(&pad);
    h.update(addr);
    for node in nodes {
        h.update(node);
    }
    let d = h.finalize();
    d[..N].try_into().unwrap()
}

pub fn bits(data: &[u8], start: usize, count: usize) -> u32 {
    let mut v = 0u32;
    for b in start..start + count {
        v = (v << 1) | u32::from((data[b / 8] >> (7 - (b % 8))) & 1);
    }
    v
}

#[derive(Clone, Debug)]
pub struct MsgDigest {
    pub fors_leaves: [u32; FORS_TREES],
    pub index: u32,
}

pub fn message_digest(r: &Node, pk: &[u8; PUBLIC_KEY_BYTES], msg: &[u8]) -> MsgDigest {
    let mut h1 = Sha512::new();
    h1.update(MESSAGE_LABEL);
    h1.update(r);
    h1.update(pk);
    h1.update(msg);
    let inner = h1.finalize();

    let mut h2 = Sha512::new();
    h2.update(DIGEST_LABEL);
    h2.update(r);
    h2.update(&pk[..N]);
    h2.update(&inner);
    h2.update(&[0u8; 4]);
    let d = h2.finalize();

    let fors_leaves = core::array::from_fn(|t| bits(&d, t * FORS_HEIGHT, FORS_HEIGHT));
    let index = bits(&d, FORS_TREES * FORS_HEIGHT, TOTAL_HEIGHT);
    MsgDigest { fors_leaves, index }
}

pub fn fs_digits(
    pk_seed: &Node,
    layer: usize,
    tree: u32,
    leaf: u32,
    node: &Node,
    counter_be: &[u8; 4],
) -> (bool, [u32; WOTS_FS_CHAINS]) {
    let addr = address(layer, tree, 7, [leaf, 0, 0]);
    let mut h = Sha256::new();
    h.update(WOTS_FS_LABEL);
    h.update(pk_seed);
    h.update(&addr);
    h.update(node);
    h.update(counter_be);
    let d = h.finalize();
    let clear = (d[0] >> 7) == 0;
    let digits = core::array::from_fn(|c| bits(&d, 1 + c * WOTS_DIGIT_BITS, WOTS_DIGIT_BITS));
    (clear, digits)
}

pub fn checksum_digits(node: &Node) -> [u32; WOTS_CS_CHAINS] {
    let mut padded = [0u8; N + 1];
    padded[..N].copy_from_slice(node);
    let mut out = [0u32; WOTS_CS_CHAINS];
    let mut chk = 0u32;
    for c in 0..WOTS_CS_MSG_CHAINS {
        let d = bits(&padded, c * WOTS_DIGIT_BITS, WOTS_DIGIT_BITS);
        out[c] = d;
        chk += WOTS_MAX_DIGIT - d;
    }
    out[54] = (chk >> 6) & 7;
    out[55] = (chk >> 3) & 7;
    out[56] = chk & 7;
    out
}

/// Exact two attacker-chosen 20-byte nodes from `attacker-chosen-fault-boundary.md` whose
/// 57-chain base-8 checksum digits have componentwise minimum `[0; 57]`.
pub fn attacker_chosen_zero_minima_nodes() -> (Node, Node) {
    let encode = |digits: &[u32; WOTS_CS_MSG_CHAINS]| -> Node {
        assert!(digits[53] == 0 || digits[53] == 4);
        let mut out = [0u8; N];
        let mut bit_pos = 0usize;
        for &d in &digits[..53] {
            for b in (0..3).rev() {
                if ((d >> b) & 1) != 0 {
                    out[bit_pos / 8] |= 1 << (7 - (bit_pos % 8));
                }
                bit_pos += 1;
            }
        }
        // Final 160th bit is MSB of digit 53 (4 => 1, 0 => 0)
        if digits[53] == 4 {
            out[19] |= 1;
        }
        out
    };

    let mut d1 = [0u32; WOTS_CS_MSG_CHAINS];
    for slot in &mut d1[..7] {
        *slot = 7;
    }
    d1[7] = 5;
    d1[53] = 4;

    let mut d2 = [0u32; WOTS_CS_MSG_CHAINS];
    for slot in &mut d2[8..53] {
        *slot = 7;
    }

    let n1 = encode(&d1);
    let n2 = encode(&d2);
    debug_assert_eq!(&checksum_digits(&n1)[54..], &[5, 0, 0]);
    debug_assert_eq!(&checksum_digits(&n2)[54..], &[0, 7, 7]);
    (n1, n2)
}

pub fn chain_advance(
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
        val = hash_f(pk_seed, &addr, &val);
    }
    val
}

pub fn fold_path(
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
        node = hash_t(pk_seed, &addr_fn(h, index), &pair);
    }
    node
}

/// Independent clean-room verifier for `C-FS`, `C-CS`, and `C-TOP`.
pub fn verify(cand: Candidate, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    if pk.len() != PUBLIC_KEY_BYTES || sig.len() != cand.sig_bytes() {
        return false;
    }
    let pk_arr: &[u8; PUBLIC_KEY_BYTES] = pk.try_into().unwrap();
    let pk_seed: Node = pk_arr[..N].try_into().unwrap();
    let expected_root: Node = pk_arr[N..].try_into().unwrap();

    let mut pos = 0usize;
    let take = |pos: &mut usize, len: usize| -> &'static [u8] {
        // helper replaced by slice closure below
        let _ = (pos, len);
        &[]
    };
    let _ = take;

    let r: Node = sig[pos..pos + N].try_into().unwrap();
    pos += N;
    let digest = message_digest(&r, pk_arr, msg);

    let bot_tree = digest.index >> HEIGHTS[0];
    let bot_leaf = digest.index & ((1 << HEIGHTS[0]) - 1);
    let mut fors_roots = [[0u8; N]; FORS_TREES];
    for t in 0..FORS_TREES {
        let first = (t as u32) << FORS_HEIGHT;
        let global_leaf = first + digest.fors_leaves[t];
        let secret: Node = sig[pos..pos + N].try_into().unwrap();
        pos += N;
        let leaf_node = hash_f(
            &pk_seed,
            &address(0, bot_tree, 3, [bot_leaf, 0, global_leaf]),
            &secret,
        );
        let path = &sig[pos..pos + FORS_HEIGHT * N];
        pos += FORS_HEIGHT * N;
        fors_roots[t] = fold_path(&pk_seed, leaf_node, global_leaf, path, |h, idx| {
            address(0, bot_tree, 3, [bot_leaf, h, idx])
        });
    }
    let mut signed = hash_t(
        &pk_seed,
        &address(0, bot_tree, 4, [bot_leaf, 0, 0]),
        &fors_roots,
    );

    let mut index = digest.index;
    for (layer, &height) in HEIGHTS.iter().enumerate() {
        let tree = index >> height;
        let leaf = index & ((1 << height) - 1);
        let wots_pk = if cand.layer_is_checksum(layer) {
            let digits = checksum_digits(&signed);
            let mut endpoints = [[0u8; N]; WOTS_CS_CHAINS];
            for c in 0..WOTS_CS_CHAINS {
                let v: Node = sig[pos..pos + N].try_into().unwrap();
                pos += N;
                endpoints[c] = chain_advance(&pk_seed, layer, tree, leaf, c, v, digits[c], WOTS_MAX_DIGIT);
            }
            hash_t(&pk_seed, &address(layer, tree, 1, [leaf, 0, 0]), &endpoints)
        } else {
            let counter: [u8; 4] = sig[pos..pos + 4].try_into().unwrap();
            pos += 4;
            let (clear, digits) = fs_digits(&pk_seed, layer, tree, leaf, &signed, &counter);
            if !clear || digits.iter().sum::<u32>() != WOTS_DIGIT_SUM {
                return false;
            }
            let mut endpoints = [[0u8; N]; WOTS_FS_CHAINS];
            for c in 0..WOTS_FS_CHAINS {
                let v: Node = sig[pos..pos + N].try_into().unwrap();
                pos += N;
                endpoints[c] = chain_advance(&pk_seed, layer, tree, leaf, c, v, digits[c], WOTS_MAX_DIGIT);
            }
            hash_t(&pk_seed, &address(layer, tree, 1, [leaf, 0, 0]), &endpoints)
        };
        let path = &sig[pos..pos + height * N];
        pos += height * N;
        signed = fold_path(&pk_seed, wots_pk, leaf, path, |h, idx| {
            address(layer, tree, 2, [0, h, idx])
        });
        index = tree;
    }
    debug_assert_eq!(pos, sig.len());
    signed == expected_root
}

/// Independent clean-room minimal-counter canonicality oracle (WPT-08).
pub fn is_canonical(cand: Candidate, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    if !verify(cand, pk, msg, sig) {
        return false;
    }
    if !cand.has_fixed_sum_layers() {
        return true;
    }
    let pk_arr: &[u8; PUBLIC_KEY_BYTES] = pk.try_into().unwrap();
    let pk_seed: Node = pk_arr[..N].try_into().unwrap();
    let mut pos = 0usize;
    let r: Node = sig[pos..pos + N].try_into().unwrap();
    pos += N;
    let digest = message_digest(&r, pk_arr, msg);

    let bot_tree = digest.index >> HEIGHTS[0];
    let bot_leaf = digest.index & ((1 << HEIGHTS[0]) - 1);
    let mut fors_roots = [[0u8; N]; FORS_TREES];
    for t in 0..FORS_TREES {
        let first = (t as u32) << FORS_HEIGHT;
        let global_leaf = first + digest.fors_leaves[t];
        let secret: Node = sig[pos..pos + N].try_into().unwrap();
        pos += N;
        let leaf_node = hash_f(
            &pk_seed,
            &address(0, bot_tree, 3, [bot_leaf, 0, global_leaf]),
            &secret,
        );
        let path = &sig[pos..pos + FORS_HEIGHT * N];
        pos += FORS_HEIGHT * N;
        fors_roots[t] = fold_path(&pk_seed, leaf_node, global_leaf, path, |h, idx| {
            address(0, bot_tree, 3, [bot_leaf, h, idx])
        });
    }
    let mut signed = hash_t(
        &pk_seed,
        &address(0, bot_tree, 4, [bot_leaf, 0, 0]),
        &fors_roots,
    );

    let mut index = digest.index;
    for (layer, &height) in HEIGHTS.iter().enumerate() {
        let tree = index >> height;
        let leaf = index & ((1 << height) - 1);
        let wots_pk = if cand.layer_is_checksum(layer) {
            let digits = checksum_digits(&signed);
            let mut endpoints = [[0u8; N]; WOTS_CS_CHAINS];
            for c in 0..WOTS_CS_CHAINS {
                let v: Node = sig[pos..pos + N].try_into().unwrap();
                pos += N;
                endpoints[c] = chain_advance(&pk_seed, layer, tree, leaf, c, v, digits[c], WOTS_MAX_DIGIT);
            }
            hash_t(&pk_seed, &address(layer, tree, 1, [leaf, 0, 0]), &endpoints)
        } else {
            let counter_bytes: [u8; 4] = sig[pos..pos + 4].try_into().unwrap();
            pos += 4;
            let used = u32::from_be_bytes(counter_bytes);
            for smaller in 0..used {
                let (clear, ds) = fs_digits(&pk_seed, layer, tree, leaf, &signed, &smaller.to_be_bytes());
                if clear && ds.iter().sum::<u32>() == WOTS_DIGIT_SUM {
                    return false;
                }
            }
            let (_, digits) = fs_digits(&pk_seed, layer, tree, leaf, &signed, &counter_bytes);
            let mut endpoints = [[0u8; N]; WOTS_FS_CHAINS];
            for c in 0..WOTS_FS_CHAINS {
                let v: Node = sig[pos..pos + N].try_into().unwrap();
                pos += N;
                endpoints[c] = chain_advance(&pk_seed, layer, tree, leaf, c, v, digits[c], WOTS_MAX_DIGIT);
            }
            hash_t(&pk_seed, &address(layer, tree, 1, [leaf, 0, 0]), &endpoints)
        };
        let path = &sig[pos..pos + height * N];
        pos += height * N;
        signed = fold_path(&pk_seed, wots_pk, leaf, path, |h, idx| {
            address(layer, tree, 2, [0, h, idx])
        });
        index = tree;
    }
    true
}

/// Independent clean-room signing key for differential parity checks (WPT-01, WPT-07).
pub struct OracleKey {
    pub cand: Candidate,
    pub mode: Mode,
    pub sk_seed: Node,
    pub sk_prf: Node,
    pub pk_seed: Node,
    pub pk: [u8; PUBLIC_KEY_BYTES],
    pub top_levels: Vec<Vec<Node>>,
}

impl OracleKey {
    pub fn generate(cand: Candidate, mode: Mode, secret: &[u8; SECRET_KEY_BYTES]) -> Self {
        let (sk_seed, sk_prf, pk_seed) = derive_k2(cand, mode, secret);
        let top_levels = build_tree(cand, mode, &sk_seed, &sk_prf, &pk_seed, 2, 0);
        let mut pk = [0u8; PUBLIC_KEY_BYTES];
        pk[..N].copy_from_slice(&pk_seed);
        pk[N..].copy_from_slice(&top_levels.last().unwrap()[0]);
        Self {
            cand,
            mode,
            sk_seed,
            sk_prf,
            pk_seed,
            pk,
            top_levels,
        }
    }

    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        let (r, digest) = self.find_randomizer(msg);
        let mut out = Vec::with_capacity(self.cand.sig_bytes());
        out.extend_from_slice(&r);

        // FORS
        let bot_tree = digest.index >> HEIGHTS[0];
        let bot_leaf = digest.index & ((1 << HEIGHTS[0]) - 1);
        let mut fors_roots = [[0u8; N]; FORS_TREES];
        for t in 0..FORS_TREES {
            let first = (t as u32) << FORS_HEIGHT;
            let chosen = digest.fors_leaves[t];
            let leaves: Vec<Node> = (0..(1u32 << FORS_HEIGHT))
                .map(|l| {
                    let s = hash_f(
                        &self.pk_seed,
                        &address(0, bot_tree, 6, [bot_leaf, 0, first + l]),
                        &self.sk_seed,
                    );
                    hash_f(
                        &self.pk_seed,
                        &address(0, bot_tree, 3, [bot_leaf, 0, first + l]),
                        &s,
                    )
                })
                .collect();
            let levels = build_merkle(&self.pk_seed, leaves, |h, idx| {
                address(0, bot_tree, 3, [bot_leaf, h, (first >> h) + idx])
            });
            let chosen_secret = hash_f(
                &self.pk_seed,
                &address(0, bot_tree, 6, [bot_leaf, 0, first + chosen]),
                &self.sk_seed,
            );
            out.extend_from_slice(&chosen_secret);
            for h in 0..FORS_HEIGHT {
                out.extend_from_slice(&levels[h][((chosen >> h) ^ 1) as usize]);
            }
            fors_roots[t] = levels[FORS_HEIGHT][0];
        }
        let mut signed = hash_t(
            &self.pk_seed,
            &address(0, bot_tree, 4, [bot_leaf, 0, 0]),
            &fors_roots,
        );

        let mut index = digest.index;
        for (layer, &height) in HEIGHTS.iter().enumerate() {
            let tree = index >> height;
            let leaf = index & ((1 << height) - 1);
            if self.cand.layer_is_checksum(layer) {
                let digits = checksum_digits(&signed);
                for (c, &d) in digits.iter().enumerate() {
                    let s = hash_f(&self.pk_seed, &address(layer, tree, 5, [leaf, c as u32, 0]), &self.sk_seed);
                    let v = chain_advance(&self.pk_seed, layer, tree, leaf, c, s, 0, d);
                    out.extend_from_slice(&v);
                }
            } else {
                let (counter_be, digits) = find_fs_counter(&self.pk_seed, layer, tree, leaf, &signed);
                out.extend_from_slice(&counter_be);
                for (c, &d) in digits.iter().enumerate() {
                    let s = hash_f(&self.pk_seed, &address(layer, tree, 5, [leaf, c as u32, 0]), &self.sk_seed);
                    let v = chain_advance(&self.pk_seed, layer, tree, leaf, c, s, 0, d);
                    out.extend_from_slice(&v);
                }
            }

            let rebuilt;
            let levels = if layer == 2 {
                &self.top_levels
            } else {
                rebuilt = build_tree(
                    self.cand,
                    self.mode,
                    &self.sk_seed,
                    &self.sk_prf,
                    &self.pk_seed,
                    layer,
                    tree,
                );
                &rebuilt
            };
            for h in 0..height {
                out.extend_from_slice(&levels[h][((leaf >> h) ^ 1) as usize]);
            }
            signed = levels.last().unwrap()[0];
            index = tree;
        }
        assert_eq!(out.len(), self.cand.sig_bytes());
        out
    }

    fn find_randomizer(&self, msg: &[u8]) -> (Node, MsgDigest) {
        let mut base = HmacSha512::new_from_slice(&self.sk_prf).expect("HMAC key");
        base.update(&self.pk_seed);
        base.update(MESSAGE_LABEL);
        base.update(msg);
        for c in 0u32..=u32::MAX {
            let mut m = base.clone();
            m.update(&c.to_be_bytes());
            let tag = m.finalize().into_bytes();
            let r: Node = tag[..N].try_into().unwrap();
            let digest = message_digest(&r, &self.pk, msg);
            if self.mode == Mode::Custody || (digest.index & PRUNED_POSITION_BITS == 0) {
                return (r, digest);
            }
        }
        unreachable!("randomizer counter exhausted");
    }
}

fn find_fs_counter(
    pk_seed: &Node,
    layer: usize,
    tree: u32,
    leaf: u32,
    signed: &Node,
) -> ([u8; 4], [u32; WOTS_FS_CHAINS]) {
    for c in 0u32..=u32::MAX {
        let cb = c.to_be_bytes();
        let (clear, digits) = fs_digits(pk_seed, layer, tree, leaf, signed, &cb);
        if clear && digits.iter().sum::<u32>() == WOTS_DIGIT_SUM {
            return (cb, digits);
        }
    }
    unreachable!("WOTS counter exhausted");
}

fn build_merkle(
    pk_seed: &Node,
    leaves: Vec<Node>,
    addr_fn: impl Fn(u32, u32) -> Addr,
) -> Vec<Vec<Node>> {
    let mut levels = vec![leaves];
    for h in 1u32.. {
        let below = levels.last().unwrap();
        if below.len() == 1 {
            break;
        }
        let next: Vec<Node> = below
            .chunks_exact(2)
            .enumerate()
            .map(|(i, pair)| hash_t(pk_seed, &addr_fn(h, i as u32), pair))
            .collect();
        levels.push(next);
    }
    levels
}

fn build_tree(
    cand: Candidate,
    mode: Mode,
    sk_seed: &Node,
    sk_prf: &Node,
    pk_seed: &Node,
    layer: usize,
    tree: u32,
) -> Vec<Vec<Node>> {
    let full = HEIGHTS[layer];
    let live = match mode {
        Mode::Regular => LIVE_HEIGHTS[layer],
        Mode::Custody => full,
    };
    let leaf_count = 1usize << live;
    let is_cs = cand.layer_is_checksum(layer);
    let chains = if is_cs { WOTS_CS_CHAINS } else { WOTS_FS_CHAINS };
    let leaves: Vec<Node> = (0..leaf_count)
        .map(|leaf| {
            let mut endpoints = Vec::with_capacity(chains);
            for c in 0..chains {
                let s = hash_f(pk_seed, &address(layer, tree, 5, [leaf as u32, c as u32, 0]), sk_seed);
                endpoints.push(chain_advance(pk_seed, layer, tree, leaf as u32, c, s, 0, WOTS_MAX_DIGIT));
            }
            hash_t(pk_seed, &address(layer, tree, 1, [leaf as u32, 0, 0]), &endpoints)
        })
        .collect();
    let mut levels = build_merkle(pk_seed, leaves, |h, i| address(layer, tree, 2, [0, h, i]));
    for h in live..full {
        let mut mac = HmacSha512::new_from_slice(sk_prf).expect("HMAC key");
        mac.update(pk_seed);
        mac.update(PRUNED_NODE_LABEL);
        mac.update(&address(layer, tree, 2, [0, h as u32, 1]));
        let sib: Node = mac.finalize().into_bytes()[..N].try_into().unwrap();
        let own = levels.last().unwrap()[0];
        levels.last_mut().unwrap().push(sib);
        let parent = hash_t(pk_seed, &address(layer, tree, 2, [0, (h + 1) as u32, 0]), &[own, sib]);
        levels.push(vec![parent]);
    }
    levels
}
