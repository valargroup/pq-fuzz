//! ZPQ-B2SB-160 streaming signature generation for the public Ledger fixture.
use crate::address::{Address, ForsTree, WotsHash};
use blake2::{digest::Mac, Blake2bMac512};
use blake2::{
    digest::{consts::U64, core_api::UpdateCore},
    Blake2b512, Blake2bCore, Blake2s256, Digest,
};
use core::ops::Range;
use hybrid_array::Array;
use typenum::{U18, U20};
#[cfg(feature = "bench")]
pub mod bench;
mod cache_tag;
mod fast;
mod lower_cache;
pub const N: usize = 20;
type Node = Array<u8, U20>;
const HEIGHTS: [u8; 3] = [8, 8, 16];
/// Height of each layer's live subtree, bottom layer first.
const LIVE_HEIGHTS: [u8; 3] = [7, 7, 9];
const TOTAL_HEIGHT: u32 = 32;
const LIVE_HEIGHT: usize = LIVE_HEIGHTS[HEIGHTS.len() - 1] as usize;
/// Live height of both lower trees. Each has one derived right sibling, at this height.
const LOWER_LIVE_HEIGHT: u32 = LIVE_HEIGHTS[0] as u32;
const FORS_TREES: usize = 18;
const FORS_HEIGHT: u32 = 10;
/// The device does not grind: every randomizer it accepts needs no zero digest bits.
const GRIND_BITS: u32 = 0;
const TOP_HEIGHT: usize = HEIGHTS[HEIGHTS.len() - 1] as usize;
const TOP_LEAVES: u32 = 1 << LIVE_HEIGHT;
const TOP_PATH_BYTES: usize = TOP_HEIGHT * N;
/// 53 base-8 digits and no checksum chains: the digits must add up to a fixed sum.
const WOTS_CHAINS: usize = 53;
const WOTS_DIGIT_BITS: u32 = 3;
/// Leading digit-hash bits that must be zero. [`wots_digits`] skips exactly these.
const WOTS_LEADING_ZERO_BITS: u32 = 1;
const WOTS_STEPS: u32 = 7;
const WOTS_DIGIT_SUM: u32 = 232;
const WOTS_COUNTER_BYTES: usize = 4;
const WOTS_BYTES: usize = WOTS_COUNTER_BYTES + WOTS_CHAINS * N;
/// Bytes of every message the fixture signs.
const MESSAGE_BYTES: usize = 36;
pub const MAX_PIECE_BYTES: usize = WOTS_BYTES;
const MESSAGE_LABEL: &[u8] = b"ZPQ-B2SB-160/FORS/v1";
const DIGEST_LABEL: &[u8] = b"ZPQ-B2SB-160/DGST/v1";
const WOTS_LABEL: &[u8] = b"ZPQ-B2SB-160/WOTS/v1";
const PRUNED_NODE_LABEL: &[u8] = b"ZPQ-B2SB-160/pruned-node/v1";
/// Label of the secret seed derivation. After release, change its version for changes to the
/// construction that [`PARAMETER_BLOCK`] does not describe.
const KEY_LABEL: &[u8] = b"ZPQ-B2SB-160/key/v1";

/// Position bits a randomizer must leave zero: in each layer, the bits that would select a
/// leaf outside the live subtree.
const PRUNED_POSITION_BITS: u32 = {
    let mut mask = 0u32;
    let (mut layer, mut shift) = (0, 0);
    while layer < HEIGHTS.len() {
        let mut bit = LIVE_HEIGHTS[layer] as u32;
        while bit < HEIGHTS[layer] as u32 {
            mask |= 1 << (shift + bit);
            bit += 1;
        }
        shift += HEIGHTS[layer] as u32;
        layer += 1;
    }
    mask
};

const _: () = {
    // The digit reader, the randomizer search and the lower-tree code are written for these.
    assert!(GRIND_BITS == 0);
    assert!(WOTS_LEADING_ZERO_BITS == 1 && WOTS_DIGIT_BITS == 3);
    assert!(WOTS_STEPS == (1 << WOTS_DIGIT_BITS) - 1);
    assert!(WOTS_CHAINS as u32 == (8 * N as u32 - WOTS_LEADING_ZERO_BITS) / WOTS_DIGIT_BITS);
    assert!(HEIGHTS[0] == HEIGHTS[1] && LIVE_HEIGHTS[0] == LIVE_HEIGHTS[1]);
    assert!(LIVE_HEIGHTS[0] + 1 == HEIGHTS[0]);
    assert!(PRUNED_POSITION_BITS == 0xFE00_8080);
};

/// The labels in [`PARAMETER_BLOCK`], in order.
const PARAMETER_LABELS: [&[u8]; 4] = [MESSAGE_LABEL, DIGEST_LABEL, WOTS_LABEL, PRUNED_NODE_LABEL];
const PARAMETER_BLOCK_BYTES: usize = {
    let mut bytes = 4 * (5 + 2 * HEIGHTS.len() + 5);
    let mut label = 0;
    while label < PARAMETER_LABELS.len() {
        bytes += 4 + PARAMETER_LABELS[label].len();
        label += 1;
    }
    bytes
};

/// Every parameter and label that decides what a one-time key signs, encoded as in the
/// specification and the reference signer (`src/params.rs`). Seed derivation hashes it. This
/// is the only place the device builds it, and it must equal [`PUBLISHED_PARAMETER_BLOCK`].
const PARAMETER_BLOCK: [u8; PARAMETER_BLOCK_BYTES] = {
    let mut block = BlockWriter {
        bytes: [0; PARAMETER_BLOCK_BYTES],
        len: 0,
    };
    block.integer(N as u32);
    block.integer(FORS_TREES as u32);
    block.integer(FORS_HEIGHT);
    block.integer(GRIND_BITS);
    block.integer(HEIGHTS.len() as u32);
    let mut layer = 0;
    while layer < HEIGHTS.len() {
        block.integer(HEIGHTS[layer] as u32);
        block.integer(LIVE_HEIGHTS[layer] as u32);
        layer += 1;
    }
    block.integer(WOTS_DIGIT_BITS);
    block.integer(WOTS_CHAINS as u32);
    block.integer(WOTS_DIGIT_SUM);
    block.integer(WOTS_LEADING_ZERO_BITS);
    block.integer(WOTS_COUNTER_BYTES as u32);
    let mut label = 0;
    while label < PARAMETER_LABELS.len() {
        block.label(PARAMETER_LABELS[label]);
        label += 1;
    }
    assert!(block.len == PARAMETER_BLOCK_BYTES);
    let mut at = 0;
    while at < PARAMETER_BLOCK_BYTES {
        assert!(block.bytes[at] == PUBLISHED_PARAMETER_BLOCK[at]);
        at += 1;
    }
    block.bytes
};

/// The same bytes as `PUBLISHED_PARAMETER_BLOCK` in the reference signer. If this fails to
/// compile, the device would derive different keys from the reference vectors.
const PUBLISHED_PARAMETER_BLOCK: &[u8; PARAMETER_BLOCK_BYTES] = b"\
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
    \x00\x00\x00\x14ZPQ-B2SB-160/FORS/v1\
    \x00\x00\x00\x14ZPQ-B2SB-160/DGST/v1\
    \x00\x00\x00\x14ZPQ-B2SB-160/WOTS/v1\
    \x00\x00\x00\x1bZPQ-B2SB-160/pruned-node/v1";

struct BlockWriter {
    bytes: [u8; PARAMETER_BLOCK_BYTES],
    len: usize,
}

impl BlockWriter {
    const fn integer(&mut self, value: u32) {
        let bytes = value.to_be_bytes();
        let mut i = 0;
        while i < bytes.len() {
            self.bytes[self.len] = bytes[i];
            self.len += 1;
            i += 1;
        }
    }

    const fn label(&mut self, label: &[u8]) {
        self.integer(label.len() as u32);
        let mut i = 0;
        while i < label.len() {
            self.bytes[self.len] = label[i];
            self.len += 1;
            i += 1;
        }
    }
}

/// The digit of every chain, read from the first 160 bits of a digit hash.
fn wots_digits(digest: &[u8]) -> [u32; WOTS_CHAINS] {
    let mut bytes = digest[1..N].iter();
    let mut buffer = u32::from(digest[0] & 0x7f);
    let mut held = 7;
    core::array::from_fn(|_| {
        if held < 3 {
            buffer = (buffer << 8) | u32::from(*bytes.next().unwrap());
            held += 8;
        }
        held -= 3;
        (buffer >> held) & WOTS_STEPS
    })
}

/// The seed is never the final block because every call appends an address.
struct TreeHash {
    short: fast::Short,
    long: Blake2bCore<U64>,
}
impl TreeHash {
    fn new(pk_seed: &[u8; N]) -> Self {
        Self::with_short(pk_seed, fast::Short::thumb(pk_seed))
    }

    fn with_short(pk_seed: &[u8; N], short: fast::Short) -> Self {
        let mut padded = [0; 128];
        padded[..N].copy_from_slice(pk_seed);
        let mut long = Blake2bCore::<U64>::default();
        long.update_blocks(&[padded.into()]);
        Self { short, long }
    }

    fn f(&self, address: &impl Address, value: &Node) -> Node {
        Array(self.short.hash(&address.compressed().0, &value.0))
    }
    fn t(&self, address: &impl Address, nodes: &[u8]) -> Node {
        let digest = Blake2b512::from_core(self.long.clone())
            .chain_update(address.compressed())
            .chain_update(nodes)
            .finalize();
        Array(digest[..N].try_into().unwrap())
    }
    /// The secret start of chain `chain` of the one-time key at `address`.
    fn wots_secret(&self, address: &WotsHash, chain: u32, sk_seed: &Node) -> Node {
        let mut secret = address.prf_adrs();
        secret.chain_adrs.set(chain);
        self.f(&secret, sk_seed)
    }

    /// F at each step of `steps` along chain `chain` of the one-time key at `address`, from
    /// `value`.
    fn chain(&self, address: &WotsHash, chain: u32, value: Node, steps: Range<u32>) -> Node {
        let mut address = address.clone();
        address.chain_adrs.set(chain);
        steps.fold(value, |value, step| {
            address.hash_adrs.set(step);
            self.f(&address, &value)
        })
    }

    /// The public leaf of the one-time key at `address`: its chain ends hashed together.
    fn wots_public_key(&self, address: &WotsHash, sk_seed: &Node) -> Node {
        let mut ends = [0; WOTS_CHAINS * N];
        for (chain, end) in (0..).zip(ends.chunks_exact_mut(N)) {
            let secret = self.wots_secret(address, chain, sk_seed);
            end.copy_from_slice(&self.chain(address, chain, secret, 0..WOTS_STEPS));
        }
        self.t(&address.pk_adrs(), &ends)
    }
}

/// Search from zero for a position in the live subtrees.
fn find_randomizer(
    sk_prf: &[u8; N],
    pk_seed: &[u8; N],
    root: &[u8; N],
    message: &[u8],
) -> Option<([u8; N], [u8; 31], u32)> {
    let mut mac = Blake2bMac512::new_from_slice(sk_prf).unwrap();
    mac.update(pk_seed);
    mac.update(MESSAGE_LABEL);
    mac.update(message);
    let fors_bits = FORS_TREES * FORS_HEIGHT as usize;
    (0..=u32::MAX).find_map(|counter| {
        let tag = mac.clone().chain_update(counter.to_be_bytes()).finalize();
        let randomizer: [u8; N] = tag.into_bytes()[..N].try_into().unwrap();
        let inner = Blake2b512::new()
            .chain_update(MESSAGE_LABEL)
            .chain_update(randomizer)
            .chain_update(pk_seed)
            .chain_update(root)
            .chain_update(message)
            .finalize();
        let digest = Blake2b512::new()
            .chain_update(DIGEST_LABEL)
            .chain_update(randomizer)
            .chain_update(pk_seed)
            .chain_update(inner)
            .chain_update([0; 4])
            .finalize();
        let position = bits(&digest, fors_bits, TOTAL_HEIGHT as usize);
        (position & PRUNED_POSITION_BITS == 0).then(|| {
            (
                randomizer,
                digest[..31].try_into().unwrap(),
                counter.saturating_add(1),
            )
        })
    })
}

/// Signer state bound to a seed and its computed public root. Only
/// [`KeySetup::finish`] makes one, so a key always has its root.
pub struct Key {
    sk_seed: Node,
    sk_prf: Node,
    pk_seed: Node,
    root: Node,
    hash: TreeHash,
}

/// A signature in progress that must receive the selected top authentication path.
pub struct Stream {
    randomizer: Node,
    digest: [u8; 31],
    address: u32,
    roots: Array<Node, U18>,
    message: Node,
    top_path: [u8; TOP_PATH_BYTES],
    top_path_received: usize,
    path_accepted: bool,
    piece: usize,
}

/// A key whose top tree is still being computed.
///
/// The device does not keep the top tree, and the host needs its public leaves to supply the
/// sibling path of whichever leaf a signature selects. So the leaves leave the device as they
/// are made, and only the nodes needed to reach the root stay behind.
pub struct KeySetup {
    key: Key,
    /// By height, the root of a finished subtree that still waits for its right sibling.
    waiting: [Node; LIVE_HEIGHT],
    next_leaf: u32,
}

/// SK.seed and SK.prf of a regular key. The BLAKE2b key is both secret inputs, first then second,
/// so changing either changes both secrets. The message is the key label, regular mode (0),
/// the secret role (0 for tree secrets, 1 for randomizers), then the BLAKE2b-512 hash of the
/// parameter block.
fn regular_seeds(first: &[u8; N], second: &[u8; N]) -> (Node, Node) {
    let mut key = [0; 2 * N];
    key[..N].copy_from_slice(first);
    key[N..].copy_from_slice(second);
    let parameters = Blake2b512::digest(PARAMETER_BLOCK);
    let derive = |role: u8| {
        let mut h = Blake2bMac512::new_from_slice(&key).unwrap();
        h.update(KEY_LABEL);
        h.update(&[0, role]);
        h.update(&parameters);
        Array(h.finalize().into_bytes()[..N].try_into().unwrap())
    };
    let seeds = (derive(0), derive(1));
    // Best effort: the firmware does not otherwise wipe key material.
    key.fill(0);
    core::hint::black_box(&key);
    seeds
}

impl KeySetup {
    pub fn new(sk_seed: [u8; N], sk_prf: [u8; N], pk_seed: [u8; N]) -> Self {
        let (sk_seed, sk_prf) = regular_seeds(&sk_seed, &sk_prf);
        Self {
            key: Key {
                sk_seed,
                sk_prf,
                pk_seed: Array(pk_seed),
                root: Node::default(),
                hash: TreeHash::new(&pk_seed),
            },
            waiting: Default::default(),
            next_leaf: 0,
        }
    }

    /// Computes the next top-tree leaves in order, as many as fit in `out`, and returns the
    /// number of bytes written. Zero means every leaf has been produced.
    pub fn next_leaves(&mut self, out: &mut [u8]) -> usize {
        let address = tree_address(self.key.top_layer(), 0);
        let mut written = 0;
        for slot in out.chunks_exact_mut(N) {
            if self.next_leaf == TOP_LEAVES {
                break;
            }
            let mut leaf_address = address.clone();
            leaf_address.key_pair_adrs.set(self.next_leaf);
            let mut node = self.key.wots_public_key(&leaf_address);
            slot.copy_from_slice(&node);
            written += N;

            // A leaf with an odd index completes a subtree: join it with the subtree waiting
            // on its left, and repeat one level up for as long as the result is a right child.
            let mut index = self.next_leaf;
            let mut height = 0;
            while index & 1 == 1 {
                index >>= 1;
                node = self.key.parent(
                    &address,
                    height as u32 + 1,
                    index,
                    &self.waiting[height],
                    &node,
                );
                height += 1;
            }
            if height == LIVE_HEIGHT {
                for h in LIVE_HEIGHT..TOP_HEIGHT {
                    node = self.key.parent(
                        &address,
                        h as u32 + 1,
                        0,
                        &node,
                        &self.key.surrogate(&address, h),
                    );
                }
                self.key.root = node;
            } else {
                self.waiting[height] = node;
            }
            self.next_leaf += 1;
        }
        written
    }

    pub fn is_complete(&self) -> bool {
        self.next_leaf == TOP_LEAVES
    }

    /// The key, once every leaf has been produced.
    pub fn finish(self) -> Option<Key> {
        self.is_complete().then_some(self.key)
    }
}

impl Key {
    fn surrogate(&self, tree: &WotsHash, height: usize) -> Node {
        let mut address = tree.tree_adrs();
        address.tree_height.set(height as u32);
        address.tree_index.set(1);
        let mut mac = Blake2bMac512::new_from_slice(&self.sk_prf).unwrap();
        mac.update(&self.pk_seed);
        mac.update(PRUNED_NODE_LABEL);
        mac.update(&address.compressed());
        Array(mac.finalize().into_bytes()[..N].try_into().unwrap())
    }

    pub fn upper_siblings(&self) -> [u8; (TOP_HEIGHT - LIVE_HEIGHT) * N] {
        let mut out = [0; (TOP_HEIGHT - LIVE_HEIGHT) * N];
        for (i, slot) in out.chunks_exact_mut(N).enumerate() {
            slot.copy_from_slice(
                &self.surrogate(&tree_address(self.top_layer(), 0), LIVE_HEIGHT + i),
            );
        }
        out
    }

    /// Encodes the public seed followed by the top tree root.
    pub fn public_key(&self) -> [u8; 2 * N] {
        let mut output = [0; 2 * N];
        output[..N].copy_from_slice(self.pk_seed.as_slice());
        output[N..].copy_from_slice(&self.root);
        output
    }

    /// Searches randomizers from counter zero for a position in the live subtree.
    pub fn start(&self, message: &[u8; MESSAGE_BYTES]) -> Option<Stream> {
        let (randomizer, digest, _) =
            find_randomizer(&self.sk_prf.0, &self.pk_seed.0, &self.root.0, message)?;
        let fors_bits = FORS_TREES * FORS_HEIGHT as usize;
        Some(Stream {
            randomizer: Array(randomizer),
            address: bits(&digest, fors_bits, TOTAL_HEIGHT as usize),
            digest,
            roots: Array::default(),
            message: Node::default(),
            top_path: [0; TOP_PATH_BYTES],
            top_path_received: 0,
            path_accepted: false,
            piece: 0,
        })
    }

    fn top_height(&self) -> u32 {
        u32::from(HEIGHTS[self.top_layer() as usize])
    }

    fn top_layer(&self) -> u32 {
        (HEIGHTS.len() - 1) as u32
    }

    /// The public leaf of the one-time key at `address`: its 53 chain ends hashed together.
    fn wots_public_key(&self, address: &WotsHash) -> Node {
        self.hash.wots_public_key(address, &self.sk_seed)
    }

    /// Emit each chain value at its digit and finish the chain to recover the public leaf.
    fn wots_sign(&self, address: &WotsHash, message: &Node, out: &mut [u8]) -> Option<Node> {
        let (counter, digits) = self.digit_search(address, message)?;
        out[..WOTS_COUNTER_BYTES].copy_from_slice(&counter.to_be_bytes());
        let mut ends = [0; WOTS_CHAINS * N];
        for (chain, ((slot, end), digit)) in (0..).zip(
            out[WOTS_COUNTER_BYTES..]
                .chunks_exact_mut(N)
                .zip(ends.chunks_exact_mut(N))
                .zip(digits),
        ) {
            let secret = self.hash.wots_secret(address, chain, &self.sk_seed);
            let value = self.hash.chain(address, chain, secret, 0..digit);
            slot.copy_from_slice(&value);
            end.copy_from_slice(&self.hash.chain(address, chain, value, digit..WOTS_STEPS));
        }
        Some(self.hash.t(&address.pk_adrs(), &ends))
    }

    fn digit_search(
        &self,
        address: &WotsHash,
        message: &Node,
    ) -> Option<(u32, [u32; WOTS_CHAINS])> {
        let prefix = Blake2s256::new()
            .chain_update(WOTS_LABEL)
            .chain_update(&self.pk_seed)
            .chain_update(address.compressed())
            .chain_update(message);
        (0..=u32::MAX).find_map(|counter| {
            let hash = prefix
                .clone()
                .chain_update(counter.to_be_bytes())
                .finalize();
            let digits = wots_digits(&hash);
            (hash[0] & 0x80 == 0 && digits.iter().sum::<u32>() == WOTS_DIGIT_SUM)
                .then_some((counter, digits))
        })
    }

    fn xmss_node(&self, address: &WotsHash, height: u32, index: u32) -> Node {
        if height == LOWER_LIVE_HEIGHT && index == 1 {
            return self.surrogate(address, LOWER_LIVE_HEIGHT as usize);
        }
        if height == 0 {
            let mut leaf = address.clone();
            leaf.key_pair_adrs.set(index);
            return self.wots_public_key(&leaf);
        }
        let left = self.xmss_node(address, height - 1, index * 2);
        let right = self.xmss_node(address, height - 1, index * 2 + 1);
        self.parent(address, height, index, &left, &right)
    }

    fn parent(
        &self,
        address: &WotsHash,
        height: u32,
        index: u32,
        left: &Node,
        right: &Node,
    ) -> Node {
        let mut parent = address.tree_adrs();
        parent.tree_height.set(height);
        parent.tree_index.set(index);
        self.hash.t(&parent, [left.0, right.0].as_flattened())
    }

    fn join(
        &self,
        address: &WotsHash,
        height: u32,
        index: u32,
        value: &Node,
        sibling: &Node,
    ) -> Node {
        if index & 1 == 0 {
            self.parent(address, height + 1, index >> 1, value, sibling)
        } else {
            self.parent(address, height + 1, index >> 1, sibling, value)
        }
    }
}

impl Stream {
    /// Returns the selected top leaf whose siblings the host must provide.
    pub fn top_index(&self, key: &Key) -> u16 {
        (self.address >> (TOTAL_HEIGHT - key.top_height())) as u16
    }

    /// Receives one path fragment and authenticates the complete path on the final fragment.
    pub fn accept_top_path(&mut self, key: &Key, chunk: &[u8], more: bool) -> bool {
        if self.piece != 0 {
            return false;
        }
        self.path_accepted = false;
        let path_bytes = key.top_height() as usize * N;
        let end = self.top_path_received + chunk.len();
        if chunk.is_empty() || (more && end >= path_bytes) || (!more && end != path_bytes) {
            self.top_path_received = 0;
            return false;
        }
        self.top_path[self.top_path_received..end].copy_from_slice(chunk);
        if more {
            self.top_path_received = end;
            return true;
        }
        self.top_path_received = 0;

        let mut address = tree_address(key.top_layer(), 0);
        let leaf = u32::from(self.top_index(key));
        address.key_pair_adrs.set(leaf);
        let mut node = key.wots_public_key(&address);
        for (height, sibling) in self.top_path[..path_bytes].chunks_exact(N).enumerate() {
            let height = height as u32;
            node = key.join(
                &address,
                height,
                leaf >> height,
                &node,
                &Node::try_from(sibling).unwrap(),
            );
        }
        self.path_accepted = node == key.root;
        self.path_accepted
    }

    /// Writes the next piece to a buffer of at least [`MAX_PIECE_BYTES`] after path validation.
    pub fn next_piece(&mut self, key: &Key, out: &mut [u8]) -> Option<usize> {
        if !self.path_accepted {
            return None;
        }
        // The randomizer, the FORS proofs, then a one-time signature and a path per layer.
        if self.piece >= 1 + FORS_TREES + 2 * HEIGHTS.len() {
            return Some(0);
        }
        let size = if self.piece == 0 {
            out[..N].copy_from_slice(&self.randomizer);
            N
        } else if self.piece <= FORS_TREES {
            self.fors_piece(key, self.piece - 1, out);
            (FORS_HEIGHT as usize + 1) * N
        } else {
            self.xmss_piece(key, self.piece - FORS_TREES - 1, out)?
        };
        self.piece += 1;
        Some(size)
    }

    /// Writes FORS tree `tree`'s secret for the signed leaf and that leaf's path. The tree's
    /// 1,024 leaves are hashed into a stack of subtree roots as they are made, keeping each path
    /// node as it appears. After the last tree, compresses the roots into the node the bottom
    /// layer signs.
    fn fors_piece(&mut self, key: &Key, tree: usize, out: &mut [u8]) {
        let height = FORS_HEIGHT as usize;
        let leaf = bits(&self.digest, tree * height, height);
        // FORS nodes are numbered across all FORS trees.
        let first = (tree as u32) << FORS_HEIGHT;
        let bottom_height = HEIGHTS[0];
        let tree_index = self.address >> bottom_height;
        let leaf_index = self.address & ((1 << bottom_height) - 1);
        let address = ForsTree::new(tree_index.into(), leaf_index);
        let hash = &key.hash;
        let mut secrets = address.prf_adrs();
        let mut leaves = address.clone();
        let mut parents = address.clone();
        let (secret_out, path) = out.split_at_mut(N);
        let mut stack = [Node::default(); FORS_HEIGHT as usize + 1];
        let mut depth = 0;
        for i in 0..1 << FORS_HEIGHT {
            secrets.tree_index.set(first + i);
            let secret = hash.f(&secrets, &key.sk_seed);
            if i == leaf {
                secret_out.copy_from_slice(&secret);
            }
            leaves.tree_index.set(first + i);
            let mut node = hash.f(&leaves, &secret);
            // While the node is a right child, join it with the subtree root on its left.
            let (mut z, mut index) = (0, i);
            loop {
                if index == (leaf >> z) ^ 1 {
                    path[z * N..(z + 1) * N].copy_from_slice(&node);
                }
                if index & 1 == 0 {
                    break;
                }
                depth -= 1;
                z += 1;
                index >>= 1;
                parents.tree_height.set(z as u32);
                parents.tree_index.set((first >> z) + index);
                node = hash.t(&parents, [stack[depth].0, node.0].as_flattened());
            }
            stack[depth] = node;
            depth += 1;
        }
        self.roots[tree] = stack[0];
        if tree + 1 == FORS_TREES {
            self.message = hash.t(
                &address.fors_roots(),
                self.roots.map(|node| node.0).as_flattened(),
            );
        }
    }

    fn xmss_piece(&mut self, key: &Key, layer: usize, out: &mut [u8]) -> Option<usize> {
        // Stream the one-time signature and the sibling path in separate responses.
        let path_piece = layer % 2 == 1;
        let layer = layer / 2;
        let height = u32::from(*HEIGHTS.get(layer)?);
        let shift: u32 = HEIGHTS[..layer].iter().copied().map(u32::from).sum();
        let index = self.address >> shift;
        let leaf = index & ((1 << height) - 1);
        let mut address = tree_address(layer as u32, index >> height);
        address.key_pair_adrs.set(leaf);
        if !path_piece {
            self.message = key.wots_sign(&address, &self.message, &mut out[..WOTS_BYTES])?;
            return Some(WOTS_BYTES);
        }
        let mut node = self.message.clone();
        if layer + 1 == HEIGHTS.len() {
            let bytes = height as usize * N;
            out[..bytes].copy_from_slice(&self.top_path[..bytes]);
        } else {
            for level in 0..height {
                let sibling = key.xmss_node(&address, level, (leaf >> level) ^ 1);
                let offset = level as usize * N;
                out[offset..offset + N].copy_from_slice(&sibling);
                node = key.join(&address, level, leaf >> level, &node, &sibling);
            }
            self.message = node;
        }
        Some(height as usize * N)
    }
}

fn bits(bytes: &[u8], start: usize, count: usize) -> u32 {
    (start..start + count).fold(0, |acc, i| {
        (acc << 1) | u32::from((bytes[i / 8] >> (7 - i % 8)) & 1)
    })
}

fn tree_address(layer: u32, tree: u32) -> WotsHash {
    let mut address = WotsHash::default();
    address.layer_adrs.set(layer);
    address.tree_adrs_low.set(tree.into());
    address
}
