//! Signer-rule oracle, canonicality checker (WPT-08), and regrind mutator
//! written strictly from `docs/spec.md` (ZPQ-B2SB-160).
//! Independent of the crate under test (tool-10).
use crate::layout::{layer_start, FORS_PROOF, FORS_START, HEIGHTS, N, SIG, WOTS};
use crate::refimpl::{
    self, address, digits_of, keyed_blake2b_512, message_digest, positions, root_from_path,
    Hashes, Mode, Node, Reject, Transcript, A, D, ELL, G, H, K, MSG_LABEL, REGULAR_MASK,
    SIBLING_LABEL,
};

pub type Sig = [u8; SIG];

pub fn node(bytes: &[u8], at: usize) -> Node {
    bytes[at..at + N].try_into().unwrap()
}
pub fn randomizer(sig: &[u8]) -> Node {
    node(sig, 0)
}
pub fn fors_secret_at(tree: usize) -> usize {
    FORS_START + FORS_PROOF * tree
}
pub fn fors_sibling_at(tree: usize, height: usize) -> usize {
    fors_secret_at(tree) + N * (1 + height)
}
pub fn counter(sig: &[u8], layer: usize) -> u32 {
    u32::from_be_bytes(
        sig[layer_start(layer)..layer_start(layer) + 4]
            .try_into()
            .unwrap(),
    )
}
pub fn set_counter(sig: &mut [u8], layer: usize, c: u32) {
    sig[layer_start(layer)..layer_start(layer) + 4].copy_from_slice(&c.to_be_bytes());
}
pub fn chain_at(layer: usize, chain: usize) -> usize {
    layer_start(layer) + 4 + N * chain
}
pub fn path_at(layer: usize, height: usize) -> usize {
    layer_start(layer) + WOTS + N * height
}

fn keyed20(key: &[u8], parts: &[&[u8]]) -> Node {
    keyed_blake2b_512(key, parts)[..N].try_into().unwrap()
}

pub fn randomizer_candidate(sk_prf: &Node, s: &[u8], m: &[u8], c: u32) -> Node {
    let cb = c.to_be_bytes();
    keyed20(sk_prf, &[s, MSG_LABEL, m, &cb])
}

pub fn expected_randomizer(mode: Mode, sk_prf: &Node, pk: &[u8; 40], m: &[u8]) -> (u32, Node) {
    let mut base = blake2b_simd::Params::new()
        .hash_length(64)
        .key(sk_prf)
        .to_state();
    base.update(&pk[..N]);
    base.update(MSG_LABEL);
    base.update(m);
    for c in 0..=u32::MAX {
        let mut attempt = base.clone();
        attempt.update(&c.to_be_bytes());
        let r: Node = attempt.finalize().as_bytes()[..N].try_into().unwrap();
        if mode == Mode::HighVolume || message_digest(&r, pk, m).1 & REGULAR_MASK == 0 {
            return (c, r);
        }
    }
    unreachable!()
}

pub fn derived_sibling(sk_prf: &Node, s: &[u8], layer: usize, tree: u64, height: u32) -> Node {
    let a = address(layer as u8, tree, 2, [0, height, 1]);
    keyed20(sk_prf, &[s, SIBLING_LABEL, &a])
}

pub fn smallest_counter(hashes: &Hashes, layer: usize, tree: u64, leaf: u32, v: &Node) -> u32 {
    (0..=u32::MAX)
        .find(|&c| hashes.digit_hash(layer as u8, tree, leaf, v, c).1.is_some())
        .unwrap()
}

pub fn chain_value(
    hashes: &Hashes,
    sk_seed: &Node,
    layer: usize,
    tree: u64,
    leaf: u32,
    i: u32,
    steps: u32,
) -> Node {
    let mut x = hashes.f(address(layer as u8, tree, 5, [leaf, i, 0]), sk_seed);
    for s in 0..steps {
        x = hashes.f(address(layer as u8, tree, 0, [leaf, i, s]), &x);
    }
    x
}

/// WPT-08 counter canonicality oracle: verifies `sig` and checks whether every
/// hypertree layer uses the strictly smallest qualifying WOTS+C counter.
///
/// - Returns `Err(reject)` if the signature does not verify under ordinary rules.
/// - Returns `Ok(true)` if valid and every layer's counter is minimal (`0..c` has no qualifier).
/// - Returns `Ok(false)` if valid under permissive verification, yet at least one layer
///   uses a non-minimal (later) qualifying counter.
pub fn is_canonical(pk: &[u8], m: &[u8], sig: &[u8]) -> Result<bool, Reject> {
    let t = refimpl::verify(pk, m, sig)?;
    let hashes = Hashes::new(&node(pk, 0));
    for layer in 0..D {
        let (tree, leaf) = t.positions[layer];
        if (0..t.counters[layer])
            .any(|c| hashes.digit_hash(layer as u8, tree, leaf, &t.signed[layer], c).1.is_some())
        {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Decides every signer rule of "Signing" for one finished signature.
pub fn check_honest(
    mode: Mode,
    sk_seed: &Node,
    sk_prf: &Node,
    pk: &[u8; 40],
    m: &[u8],
    sig: &[u8],
) -> Result<(Transcript, u32), String> {
    let t = refimpl::verify(pk, m, sig).map_err(|e| format!("does not verify: {e:?}"))?;
    let hashes = Hashes::new(&node(pk, 0));
    let (candidate, r) = expected_randomizer(mode, sk_prf, pk, m);
    if r != randomizer(sig) {
        return Err(format!("randomizer is not candidate {candidate}"));
    }
    if mode == Mode::Regular && t.position & REGULAR_MASK != 0 {
        return Err(format!(
            "regular position {:#x} outside the slice",
            t.position
        ));
    }
    let (tree0, leaf0) = t.positions[0];
    for tree in 0..K {
        let x = 1024 * tree as u32 + t.fors_indices[tree];
        if hashes.f(address(0, tree0, 6, [leaf0, 0, x]), sk_seed) != node(sig, fors_secret_at(tree))
        {
            return Err(format!("FORS secret {tree} is not the specified one"));
        }
    }
    for layer in 0..D {
        let (tree, leaf) = t.positions[layer];
        if let Some(c) = (0..t.counters[layer])
            .find(|&c| hashes.digit_hash(layer as u8, tree, leaf, &t.signed[layer], c).1.is_some())
        {
            return Err(format!(
                "layer {layer}: counter {} used, {c} qualifies",
                t.counters[layer]
            ));
        }
        for i in 0..ELL {
            let want = chain_value(
                &hashes,
                sk_seed,
                layer,
                tree,
                leaf,
                i as u32,
                u32::from(t.digits[layer][i]),
            );
            if want != node(sig, chain_at(layer, i)) {
                return Err(format!(
                    "layer {layer} chain {i} is not the secret advanced by its digit"
                ));
            }
        }
        if mode == Mode::Regular {
            for height in G[layer]..H[layer] {
                if leaf >> height != 0 {
                    return Err(format!(
                        "layer {layer}: own node at height {height} has index {}",
                        leaf >> height
                    ));
                }
                if derived_sibling(sk_prf, &pk[..N], layer, tree, height)
                    != node(sig, path_at(layer, height as usize))
                {
                    return Err(format!(
                        "layer {layer} height {height}: sibling is not the derived sibling"
                    ));
                }
            }
        }
    }
    Ok((t, candidate))
}

pub fn walk(
    pk: &[u8; 40],
    m: &[u8],
    sig: &Sig,
    mut rule: impl FnMut(usize, u32, &dyn Fn(u32) -> Node) -> (u32, [u8; ELL]),
) -> (Sig, Node) {
    let mut sig = *sig;
    let hashes = Hashes::new(&node(pk, 0));
    let (idx, j) = message_digest(&randomizer(&sig), pk, m);
    let pos = positions(j);
    let (tree0, leaf0) = pos[0];
    let mut roots = [[0u8; N]; K];
    for t in 0..K {
        let x = 1024 * t as u32 + idx[t];
        let leaf = hashes.f(
            address(0, tree0, 3, [leaf0, 0, x]),
            &node(&sig, fors_secret_at(t)),
        );
        let sib: Vec<Node> = (0..A).map(|h| node(&sig, fors_sibling_at(t, h))).collect();
        roots[t] = root_from_path(&hashes, leaf, x, &sib, |h, i| {
            address(0, tree0, 3, [leaf0, h, i])
        });
    }
    let mut v = hashes.t(address(0, tree0, 4, [leaf0, 0, 0]), &roots);
    for layer in 0..D {
        let (tree, leaf) = pos[layer];
        let g = |c: u32| hashes.digit_hash(layer as u8, tree, leaf, &v, c).0;
        let (c, digits) = rule(layer, counter(&sig, layer), &g);
        set_counter(&mut sig, layer, c);
        let ends: [Node; ELL] = core::array::from_fn(|i| {
            let mut x = node(&sig, chain_at(layer, i));
            for step in u32::from(digits[i])..7 {
                x = hashes.f(address(layer as u8, tree, 0, [leaf, i as u32, step]), &x);
            }
            x
        });
        let otpk = hashes.t(address(layer as u8, tree, 1, [leaf, 0, 0]), &ends);
        let sib: Vec<Node> = (0..HEIGHTS[layer])
            .map(|h| node(&sig, path_at(layer, h)))
            .collect();
        v = root_from_path(&hashes, otpk, leaf, &sib, |h, i| {
            address(layer as u8, tree, 2, [0, h, i])
        });
    }
    (sig, v)
}

pub fn digit_rule(g: &Node) -> bool {
    g[0] & 0x80 == 0
        && digits_of(g)
            .iter()
            .map(|&d| u32::from(d))
            .sum::<u32>()
            == refimpl::SIGMA
}

pub fn regrind(pk: &[u8; 40], m: &[u8], sig: &Sig) -> Sig {
    walk(pk, m, sig, |_, _, g| {
        let c = (0..=u32::MAX).find(|&c| digit_rule(&g(c))).unwrap();
        (c, digits_of(&g(c)))
    })
    .0
}

pub fn lenient_root(pk: &[u8; 40], m: &[u8], sig: &Sig) -> Node {
    walk(pk, m, sig, |_, c, g| (c, digits_of(&g(c)))).1
}
