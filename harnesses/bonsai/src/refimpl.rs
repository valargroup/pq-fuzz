//! A second, completely independent implementation of Bonsai (ZPQ-B2SB-160),
//! written strictly from `docs/spec.md` using `blake2s_simd` and `blake2b_simd`.
//!
//! Oracle independence (`tool-10`): this module defines all parameters, labels,
//! address layouts, and algorithms independently from the spec text and NEVER
//! imports `zpq_blake2_160`, `bonsai_crate_internals`, or RustCrypto `blake2`.
use crate::record::{note, Fun, Role};

pub type Node = [u8; 20];

// "Parameters" (`docs/spec.md` section 2).
pub const N: usize = 20;
pub const K: usize = 18;
pub const A: usize = 10;
pub const D: usize = 3;
pub const H: [u32; 3] = [8, 8, 16];
pub const G: [u32; 3] = [7, 7, 9];
pub const ELL: usize = 53;
pub const SIGMA: u32 = 232;
pub const MSG_LABEL: &[u8] = b"ZPQ-B2SB-160/FORS/v1";
pub const DGST_LABEL: &[u8] = b"ZPQ-B2SB-160/DGST/v1";
pub const DIGIT_LABEL: &[u8] = b"ZPQ-B2SB-160/WOTS/v1";
pub const SIBLING_LABEL: &[u8] = b"ZPQ-B2SB-160/pruned-node/v1";
pub const KEY_LABEL: &[u8] = b"ZPQ-B2SB-160/key/v1";
pub const SIG_BYTES: usize = 7812;
pub const REGULAR_MASK: u32 = 0xFE00_8080;
pub const PARAMETER_BLOCK_BLAKE2B: &str = "8c3d4d624b3141230979eac28fa52c798daaaf3c01e75f24ff2ff9c24becaf396d4439e0cc028c3da2d2f9523d31e76cf5342011da26fae838790323e945e459";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Regular = 0,
    HighVolume = 1,
}

fn first20(x: &[u8]) -> Node {
    x[..20].try_into().unwrap()
}

/// Unkeyed RFC 7693 sequential BLAKE2s-256 (32-byte digest).
pub fn blake2s_256(parts: &[&[u8]]) -> [u8; 32] {
    let mut state = blake2s_simd::Params::new().hash_length(32).to_state();
    for part in parts {
        state.update(part);
    }
    state.finalize().as_bytes().try_into().unwrap()
}

/// Unkeyed RFC 7693 sequential BLAKE2b-512 (64-byte digest).
pub fn blake2b_512(parts: &[&[u8]]) -> [u8; 64] {
    let mut state = blake2b_simd::Params::new().hash_length(64).to_state();
    for part in parts {
        state.update(part);
    }
    state.finalize().as_bytes().try_into().unwrap()
}

/// Keyed RFC 7693 sequential BLAKE2b-512 (64-byte digest).
pub fn keyed_blake2b_512(key: &[u8], parts: &[&[u8]]) -> [u8; 64] {
    let mut state = blake2b_simd::Params::new()
        .hash_length(64)
        .key(key)
        .to_state();
    for part in parts {
        state.update(part);
    }
    state.finalize().as_bytes().try_into().unwrap()
}

/// "Addresses": layer || be64(tree) || type || be32(w1) || be32(w2) || be32(w3).
pub fn address(layer: u8, tree: u64, typ: u8, w: [u32; 3]) -> [u8; 22] {
    let mut a = [0u8; 22];
    a[0] = layer;
    a[1..9].copy_from_slice(&tree.to_be_bytes());
    a[9] = typ;
    a[10..14].copy_from_slice(&w[0].to_be_bytes());
    a[14..18].copy_from_slice(&w[1].to_be_bytes());
    a[18..22].copy_from_slice(&w[2].to_be_bytes());
    a
}

/// "Hash functions" for one public seed S.
#[derive(Clone)]
pub struct Hashes {
    pub s: Node,
    f_prefix: blake2s_simd::State,
    t_prefix: blake2b_simd::State,
}

impl Hashes {
    pub fn new(s: &Node) -> Self {
        let mut f_prefix = blake2s_simd::Params::new().hash_length(32).to_state();
        f_prefix.update(s);
        f_prefix.update(&[0u8; 44]);

        let mut t_prefix = blake2b_simd::Params::new().hash_length(64).to_state();
        t_prefix.update(s);
        t_prefix.update(&[0u8; 108]);

        Self {
            s: *s,
            f_prefix,
            t_prefix,
        }
    }

    /// F(A, X) = first20(BLAKE2s-256(S || zeros(44) || A || X)).
    pub fn f(&self, a: [u8; 22], x: &Node) -> Node {
        note(Fun::Blake2s256, Role::F(a), &[&self.s, &[0u8; 44], &a, x]);
        let mut h = self.f_prefix.clone();
        h.update(&a);
        h.update(x);
        first20(h.finalize().as_bytes())
    }

    /// T(A, X) = first20(BLAKE2b-512(S || zeros(108) || A || X)), for 2-node parents, 18 FORS roots, or 53 chain ends.
    pub fn t(&self, a: [u8; 22], xs: &[Node]) -> Node {
        assert!(matches!(xs.len(), 2 | 18 | 53));
        note(
            Fun::Blake2b512,
            Role::T(a),
            &[&self.s, &[0u8; 108], &a, xs.as_flattened()],
        );
        let mut h = self.t_prefix.clone();
        h.update(&a);
        for x in xs {
            h.update(x);
        }
        first20(h.finalize().as_bytes())
    }

    /// "Digit hash": G = first20(BLAKE2s-256(digit_label || S || A || V || be32(c))).
    pub fn digit_hash(
        &self,
        layer: u8,
        tree: u64,
        leaf: u32,
        v: &Node,
        c: u32,
    ) -> (Node, Option<[u8; ELL]>) {
        let a = address(layer, tree, 0, [leaf, 0, 0]);
        let cb = c.to_be_bytes();
        note(
            Fun::Blake2s256,
            Role::Digit,
            &[DIGIT_LABEL, &self.s, &a, v, &cb],
        );
        let g = first20(&blake2s_256(&[DIGIT_LABEL, &self.s, &a, v, &cb]));
        let digits = digits_of(&g);
        let valid = bit(&g, 0) == 0 && digits.iter().map(|&m| u32::from(m)).sum::<u32>() == SIGMA;
        (g, valid.then_some(digits))
    }
}

/// Bit `i` of `x`, most significant bit of each byte first.
pub fn bit(x: &[u8], i: usize) -> u8 {
    (x[i / 8] >> (7 - i % 8)) & 1
}

/// Bits [start, start + count) of `x` as an unsigned integer, most significant first.
pub fn bits(x: &[u8], start: usize, count: usize) -> u64 {
    (start..start + count).fold(0, |v, i| (v << 1) | u64::from(bit(x, i)))
}

/// The 53 three-bit digits of a digit hash: m_i is bits [1 + 3i, 4 + 3i).
pub fn digits_of(g: &Node) -> [u8; ELL] {
    core::array::from_fn(|i| bits(g, 1 + 3 * i, 3) as u8)
}

/// "Root from a path".
pub fn root_from_path(
    hashes: &Hashes,
    mut node: Node,
    mut x: u32,
    siblings: &[Node],
    addr: impl Fn(u32, u32) -> [u8; 22],
) -> Node {
    for (j, p) in (1u32..).zip(siblings) {
        let pair = if x & 1 == 0 { [node, *p] } else { [*p, node] };
        x >>= 1;
        node = hashes.t(addr(j, x), &pair);
    }
    node
}

/// "Message digest": the 18 FORS indices and the position J.
pub fn message_digest(r: &Node, pk: &[u8; 40], m: &[u8]) -> ([u32; K], u32) {
    let d = message_digest_bytes(r, pk, m);
    (
        core::array::from_fn(|t| bits(&d, 10 * t, 10) as u32),
        bits(&d, 180, 32) as u32,
    )
}

pub fn message_inner_bytes(r: &Node, pk: &[u8; 40], m: &[u8]) -> [u8; 64] {
    note(Fun::Blake2b512, Role::MessageI, &[MSG_LABEL, r, pk, m]);
    blake2b_512(&[MSG_LABEL, r, pk, m])
}

pub fn message_digest_bytes(r: &Node, pk: &[u8; 40], m: &[u8]) -> [u8; 64] {
    let i = message_inner_bytes(r, pk, m);
    note(
        Fun::Blake2b512,
        Role::MessageD,
        &[DGST_LABEL, r, &pk[..20], &i, &[0u8; 4]],
    );
    blake2b_512(&[DGST_LABEL, r, &pk[..20], &i, &[0u8; 4]])
}

/// "Position": (tree, leaf) at each layer.
pub fn positions(j: u32) -> [(u64, u32); 3] {
    let mut out = [(0, 0); 3];
    let mut jl = j;
    for (layer, slot) in out.iter_mut().enumerate() {
        let h = H[layer];
        *slot = (u64::from(jl >> h), jl & ((1u32 << h) - 1));
        jl >>= h;
    }
    out
}

/// "Parameter block", built from `docs/spec.md` section 4 table.
pub fn parameter_block() -> Vec<u8> {
    let ints: [u32; 16] = [20, 18, 10, 0, 3, 8, 7, 8, 7, 16, 9, 3, 53, 232, 1, 4];
    let mut p: Vec<u8> = ints.iter().flat_map(|i| i.to_be_bytes()).collect();
    for label in [MSG_LABEL, DGST_LABEL, DIGIT_LABEL, SIBLING_LABEL] {
        p.extend((label.len() as u32).to_be_bytes());
        p.extend(label);
    }
    assert_eq!(p.len(), 167);
    p
}

fn keyed(kind: &'static str, key: &[u8], parts: &[&[u8]]) -> [u8; 64] {
    note(Fun::Blake2b512Keyed(key.len()), Role::Keyed(kind), parts);
    keyed_blake2b_512(key, parts)
}

/// "Secret seeds": (SK.seed, SK.prf).
pub fn secret_seeds(k1: &Node, k2: &Node, mode: Mode) -> (Node, Node) {
    let key = [&k1[..], &k2[..]].concat();
    let pb = parameter_block();
    note(Fun::Blake2b512, Role::ParameterBlock, &[&pb]);
    let ph = blake2b_512(&[&pb]);
    let seed = |role: u8| first20(&keyed("seeds", &key, &[KEY_LABEL, &[mode as u8, role], &ph]));
    (seed(0), seed(1))
}

/// Why a signature was rejected, in the order verification steps run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reject {
    PublicKeyLength,
    SignatureLength,
    DigitHash { layer: usize },
    Root,
}

/// What a verifier computes on the way to the root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transcript {
    pub fors_indices: [u32; K],
    pub position: u32,
    pub fors_public_key: Node,
    pub counters: [u32; 3],
    pub digits: [[u8; ELL]; 3],
    pub layer_roots: [Node; 3],
    pub fors_roots: [Node; K],
    pub positions: [(u64, u32); 3],
    pub signed: [Node; 3],
    pub one_time_public_keys: [Node; 3],
}

/// "Verification", steps 1 to 5 (`docs/spec.md` section 6).
pub fn verify(pk: &[u8], m: &[u8], sig: &[u8]) -> Result<Transcript, Reject> {
    let pk: &[u8; 40] = pk.try_into().map_err(|_| Reject::PublicKeyLength)?;
    if sig.len() != SIG_BYTES {
        return Err(Reject::SignatureLength);
    }
    let s = first20(&pk[..20]);
    let hashes = Hashes::new(&s);
    let mut at = 0;
    let node = |at: &mut usize| {
        let n = first20(&sig[*at..]);
        *at += 20;
        n
    };
    let r = node(&mut at);
    let (idx, j) = message_digest(&r, pk, m);
    let pos = positions(j);
    let (tree0, leaf0) = pos[0];

    let mut roots = [[0u8; 20]; K];
    for t in 0..K {
        let x = 1024 * t as u32 + idx[t];
        let secret = node(&mut at);
        let leaf = hashes.f(address(0, tree0, 3, [leaf0, 0, x]), &secret);
        let sib: Vec<Node> = (0..A).map(|_| node(&mut at)).collect();
        roots[t] = root_from_path(&hashes, leaf, x, &sib, |h, i| {
            address(0, tree0, 3, [leaf0, h, i])
        });
    }
    let fors_public_key = hashes.t(address(0, tree0, 4, [leaf0, 0, 0]), &roots);

    let mut v = fors_public_key;
    let mut counters = [0u32; 3];
    let mut all_digits = [[0u8; ELL]; 3];
    let mut layer_roots = [[0u8; 20]; 3];
    let mut signed = [[0u8; 20]; 3];
    let mut one_time_public_keys = [[0u8; 20]; 3];
    for layer in 0..D {
        let (tree, leaf) = pos[layer];
        signed[layer] = v;
        let c = u32::from_be_bytes(sig[at..at + 4].try_into().unwrap());
        at += 4;
        let (_, digits) = hashes.digit_hash(layer as u8, tree, leaf, &v, c);
        let digits = digits.ok_or(Reject::DigitHash { layer })?;
        let mut ends = [[0u8; 20]; ELL];
        for i in 0..ELL {
            let mut x = node(&mut at);
            for step in u32::from(digits[i])..7 {
                x = hashes.f(address(layer as u8, tree, 0, [leaf, i as u32, step]), &x);
            }
            ends[i] = x;
        }
        let otpk = hashes.t(address(layer as u8, tree, 1, [leaf, 0, 0]), &ends);
        one_time_public_keys[layer] = otpk;
        let sib: Vec<Node> = (0..H[layer]).map(|_| node(&mut at)).collect();
        v = root_from_path(&hashes, otpk, leaf, &sib, |h, i| {
            address(layer as u8, tree, 2, [0, h, i])
        });
        counters[layer] = c;
        all_digits[layer] = digits;
        layer_roots[layer] = v;
    }
    assert_eq!(at, SIG_BYTES);
    if v[..] != pk[20..] {
        return Err(Reject::Root);
    }
    Ok(Transcript {
        fors_indices: idx,
        position: j,
        fors_public_key,
        counters,
        digits: all_digits,
        layer_roots,
        fors_roots: roots,
        positions: pos,
        signed,
        one_time_public_keys,
    })
}

/// Choices an honest signer does not have. The default is the honest signer.
#[derive(Clone, Copy, Debug, Default)]
pub struct SignOpts {
    pub randomizer_skip: u32,
    pub force_randomizer: Option<Node>,
    pub counter_skip: [u32; 3],
    pub counter_start: [u32; 3],
    pub bent: Option<(usize, Bent)>,
    pub fault: Option<(usize, usize)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bent {
    TopBitSet,
    Sum(u32),
}

impl Bent {
    pub fn matches(self, g: &Node) -> bool {
        let sum: u32 = digits_of(g).iter().map(|&m| u32::from(m)).sum();
        match self {
            Bent::TopBitSet => bit(g, 0) == 1 && sum == SIGMA,
            Bent::Sum(want) => bit(g, 0) == 0 && sum == want,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignInfo {
    pub randomizer_counter: Option<u32>,
    pub position: u32,
    pub counters: [u32; 3],
    pub derived_siblings: Vec<Node>,
}

pub struct Key {
    pub mode: Mode,
    pub sk_seed: Node,
    pub sk_prf: Node,
    pub pk: [u8; 40],
    pub hashes: Hashes,
    pub top: Vec<Vec<Node>>,
}

impl Key {
    pub fn generate(mode: Mode, k1: &Node, k2: &Node, s: &Node) -> Self {
        let (sk_seed, sk_prf) = secret_seeds(k1, k2, mode);
        let mut key = Self {
            mode,
            sk_seed,
            sk_prf,
            pk: [0; 40],
            hashes: Hashes::new(s),
            top: Vec::new(),
        };
        key.top = key.xmss(2, 0);
        key.pk[..20].copy_from_slice(s);
        let root = key.top[16][0];
        key.pk[20..].copy_from_slice(&root);
        key
    }

    pub fn one_time_public_key(&self, layer: u8, tree: u64, leaf: u32) -> Node {
        let ends: [Node; ELL] =
            core::array::from_fn(|i| self.chain_value(layer, tree, leaf, i as u32, 7));
        self.hashes.t(address(layer, tree, 1, [leaf, 0, 0]), &ends)
    }

    pub fn chain_value(&self, layer: u8, tree: u64, leaf: u32, i: u32, steps: u32) -> Node {
        let mut x = self
            .hashes
            .f(address(layer, tree, 5, [leaf, i, 0]), &self.sk_seed);
        for s in 0..steps {
            x = self.hashes.f(address(layer, tree, 0, [leaf, i, s]), &x);
        }
        x
    }

    pub fn derived_sibling(&self, layer: u8, tree: u64, height: u32) -> Node {
        let a = address(layer, tree, 2, [0, height, 1]);
        first20(&keyed(
            "sibling",
            &self.sk_prf,
            &[&self.hashes.s, SIBLING_LABEL, &a],
        ))
    }

    pub fn xmss(&self, layer: u8, tree: u64) -> Vec<Vec<Node>> {
        let (h, g) = (H[layer as usize], G[layer as usize]);
        let live = if self.mode == Mode::Regular { g } else { h };
        let mut leaves = vec![[0u8; 20]; 1 << live];
        let workers = std::thread::available_parallelism()
            .map_or(1, usize::from)
            .min(leaves.len());
        let chunk = leaves.len().div_ceil(workers);
        std::thread::scope(|scope| {
            for (w, part) in leaves.chunks_mut(chunk).enumerate() {
                scope.spawn(move || {
                    for (o, slot) in part.iter_mut().enumerate() {
                        *slot = self.one_time_public_key(layer, tree, (w * chunk + o) as u32);
                    }
                });
            }
        });
        let mut levels = vec![leaves];
        for j in 1..=live {
            let below = &levels[j as usize - 1];
            let nodes = below
                .chunks(2)
                .enumerate()
                .map(|(i, pair)| {
                    self.hashes
                        .t(address(layer, tree, 2, [0, j, i as u32]), pair)
                })
                .collect();
            levels.push(nodes);
        }
        for j in live..h {
            let own = levels[j as usize][0];
            let derived = self.derived_sibling(layer, tree, j);
            levels[j as usize].push(derived);
            levels.push(vec![self.hashes.t(
                address(layer, tree, 2, [0, j + 1, 0]),
                &[own, derived],
            )]);
        }
        levels
    }

    pub fn randomizer_candidate(&self, m: &[u8], c: u32) -> Node {
        let cb = c.to_be_bytes();
        first20(&keyed(
            "randomizer",
            &self.sk_prf,
            &[&self.hashes.s, MSG_LABEL, m, &cb],
        ))
    }

    pub fn sign(&self, m: &[u8]) -> [u8; SIG_BYTES] {
        self.sign_with(m, SignOpts::default())
            .expect("the honest signer always finds a position")
            .0
    }

    pub fn sign_with(&self, m: &[u8], opts: SignOpts) -> Option<([u8; SIG_BYTES], SignInfo)> {
        let qualifies = |j: u32| self.mode == Mode::HighVolume || j & REGULAR_MASK == 0;
        let (r, randomizer_counter) = match opts.force_randomizer {
            Some(r) => (r, None),
            None => {
                let mut skip = opts.randomizer_skip;
                let mut found = None;
                for c in 0..=u32::MAX {
                    let r = self.randomizer_candidate(m, c);
                    if qualifies(message_digest(&r, &self.pk, m).1) {
                        if skip == 0 {
                            found = Some((r, Some(c)));
                            break;
                        }
                        skip -= 1;
                    }
                }
                found?
            }
        };
        let (idx, j) = message_digest(&r, &self.pk, m);
        if !qualifies(j) {
            return None;
        }
        let pos = positions(j);
        let (tree0, leaf0) = pos[0];
        let mut out = Vec::with_capacity(SIG_BYTES);
        out.extend(r);

        let mut roots = [[0u8; 20]; K];
        for t in 0..K {
            let base = 1024 * t as u32;
            let secret = |i: u32| {
                self.hashes
                    .f(address(0, tree0, 6, [leaf0, 0, base + i]), &self.sk_seed)
            };
            let mut level: Vec<Node> = (0..1024)
                .map(|i| {
                    self.hashes
                        .f(address(0, tree0, 3, [leaf0, 0, base + i]), &secret(i))
                })
                .collect();
            out.extend(secret(idx[t]));
            let mut x = idx[t];
            for height in 1..=A as u32 {
                out.extend(level[(x ^ 1) as usize]);
                x >>= 1;
                level = level
                    .chunks(2)
                    .enumerate()
                    .map(|(i, pair)| {
                        let index = (base >> height) + i as u32;
                        self.hashes
                            .t(address(0, tree0, 3, [leaf0, height, index]), pair)
                    })
                    .collect();
            }
            roots[t] = level[0];
        }
        let mut v = self.hashes.t(address(0, tree0, 4, [leaf0, 0, 0]), &roots);

        let mut counters = [0u32; 3];
        let mut derived_siblings = Vec::new();
        for layer in 0..D {
            let (tree, leaf) = pos[layer];
            let mut skip = opts.counter_skip[layer];
            let bent = opts
                .bent
                .filter(|&(at, _)| at == layer)
                .map(|(_, bent)| bent);
            let (c, digits) = (opts.counter_start[layer]..=u32::MAX).find_map(|c| {
                let (g, digits) = self.hashes.digit_hash(layer as u8, tree, leaf, &v, c);
                let digits = match bent {
                    Some(bent) => bent.matches(&g).then(|| digits_of(&g)),
                    None => digits,
                }?;
                if skip == 0 {
                    Some((c, digits))
                } else {
                    skip -= 1;
                    None
                }
            })?;
            counters[layer] = c;
            out.extend(c.to_be_bytes());
            for (i, &digit) in digits.iter().enumerate() {
                out.extend(self.chain_value(layer as u8, tree, leaf, i as u32, u32::from(digit)));
            }
            let rebuilt;
            let levels = if layer == 2 {
                &self.top
            } else {
                rebuilt = self.xmss(layer as u8, tree);
                &rebuilt
            };
            for height in 0..H[layer] {
                let sibling = levels[height as usize][((leaf >> height) ^ 1) as usize];
                out.extend(sibling);
                if self.mode == Mode::Regular && height >= G[layer] {
                    derived_siblings.push(sibling);
                }
            }
            v = levels[H[layer] as usize][0];
            if let Some((_, height)) = opts.fault.filter(|&(at, _)| at == layer) {
                let path = out.len() - 20 * H[layer] as usize;
                out[path + 20 * height] ^= 1;
                let siblings: Vec<Node> = out[path..].chunks(20).map(first20).collect();
                let leaf_node = self.one_time_public_key(layer as u8, tree, leaf);
                v = root_from_path(&self.hashes, leaf_node, leaf, &siblings, |h, i| {
                    address(layer as u8, tree, 2, [0, h, i])
                });
            }
        }
        if !matches!(opts.fault, Some((2, _))) {
            assert_eq!(v[..], self.pk[20..], "the signature leads to PK.root");
        }
        let info = SignInfo {
            randomizer_counter,
            position: j,
            counters,
            derived_siblings,
        };
        Some((out.try_into().unwrap(), info))
    }
}
