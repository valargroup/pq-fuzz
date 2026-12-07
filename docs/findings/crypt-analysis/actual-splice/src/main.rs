use blake2::{Blake2b512, Digest};
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicU32, AtomicUsize, Ordering},
    Mutex,
};
use std::time::Instant;
use zpq_blake2_160::{is_canonical, verify, KeyMode, SigningKey, SIGNATURE_BYTES};

#[path = "../../../../../../../../../bonsai.port-erase/ledger/src/address.rs"]
mod address;
#[path = "../../../../../../../../../bonsai.port-erase/ledger/src/fixture.rs"]
mod fixture;
mod scheme {
    include!(concat!(env!("OUT_DIR"), "/scheme.rs"));

    pub struct TopWots {
        pub message: Node,
        pub digits: [u32; WOTS_CHAINS],
        pub counter: [u8; WOTS_COUNTER_BYTES],
        pub leaf: u32,
        pub smallest_counters: bool,
    }

    fn counter_qualifies(
        pk_seed: &[u8; N],
        address: &WotsHash,
        message: &Node,
        counter: [u8; WOTS_COUNTER_BYTES],
    ) -> bool {
        let digest = Blake2s256::new()
            .chain_update(WOTS_LABEL)
            .chain_update(pk_seed)
            .chain_update(address.compressed())
            .chain_update(message)
            .chain_update(counter)
            .finalize();
        digest[0] & 0x80 == 0 && wots_digits(&digest).iter().sum::<u32>() == WOTS_DIGIT_SUM
    }

    fn counter_is_smallest(
        pk_seed: &[u8; N],
        address: &WotsHash,
        message: &Node,
        counter: [u8; WOTS_COUNTER_BYTES],
    ) -> bool {
        !(0..u32::from_be_bytes(counter))
            .any(|smaller| counter_qualifies(pk_seed, address, message, smaller.to_be_bytes()))
    }

    fn take_node(signature: &[u8], at: &mut usize) -> Node {
        let node = Node::try_from(&signature[*at..*at + N]).unwrap();
        *at += N;
        node
    }

    fn fold(
        hash: &TreeHash,
        address: &WotsHash,
        mut node: Node,
        mut index: u32,
        height: u32,
        signature: &[u8],
        at: &mut usize,
    ) -> Node {
        for level in 1..=height {
            let sibling = take_node(signature, at);
            let (left, right) = if index & 1 == 0 {
                (&node, &sibling)
            } else {
                (&sibling, &node)
            };
            index >>= 1;
            let mut parent = address.tree_adrs();
            parent.tree_height.set(level);
            parent.tree_index.set(index);
            node = hash.h(&parent, left, right);
        }
        node
    }

    fn wots_leaf(
        hash: &TreeHash,
        pk_seed: &[u8; N],
        address: &WotsHash,
        message: &Node,
        signature: &[u8],
        at: &mut usize,
    ) -> (Node, bool) {
        let counter: [u8; WOTS_COUNTER_BYTES] =
            signature[*at..*at + WOTS_COUNTER_BYTES].try_into().unwrap();
        *at += WOTS_COUNTER_BYTES;
        let digest = Blake2s256::new()
            .chain_update(WOTS_LABEL)
            .chain_update(pk_seed)
            .chain_update(address.compressed())
            .chain_update(message)
            .chain_update(counter)
            .finalize();
        let digits = wots_digits(&digest);
        assert_eq!(digest[0] & 0x80, 0);
        assert_eq!(digits.iter().sum::<u32>(), WOTS_DIGIT_SUM);
        let mut ends = [0; WOTS_CHAINS * N];
        for (chain, (end, digit)) in ends.chunks_exact_mut(N).zip(digits).enumerate() {
            let value = take_node(signature, at);
            end.copy_from_slice(&hash.chain(address, chain as u32, value, digit..WOTS_STEPS));
        }
        (
            hash.t(&address.pk_adrs(), &ends),
            counter_is_smallest(pk_seed, address, message, counter),
        )
    }

    pub fn top_wots(public_key: &[u8; 2 * N], message: &[u8], signature: &[u8]) -> TopWots {
        let pk_seed: [u8; N] = public_key[..N].try_into().unwrap();
        let root: [u8; N] = public_key[N..].try_into().unwrap();
        let randomizer: [u8; N] = signature[..N].try_into().unwrap();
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
        let fors_bits = FORS_TREES * FORS_HEIGHT as usize;
        let position = bits(&digest, fors_bits, TOTAL_HEIGHT as usize);
        let hash = TreeHash::new(&pk_seed);
        let tree_index = position >> HEIGHTS[0];
        let leaf_index = position & ((1 << HEIGHTS[0]) - 1);
        let fors_address = ForsTree::new(tree_index.into(), leaf_index);
        let mut roots: Array<Node, U18> = Array::default();
        let mut at = N;
        for (tree, root) in roots.iter_mut().enumerate() {
            let secret = take_node(signature, &mut at);
            let first = (tree as u32) << FORS_HEIGHT;
            let leaf = bits(&digest, tree * FORS_HEIGHT as usize, FORS_HEIGHT as usize);
            let global = first + leaf;
            let mut leaf_address = fors_address.clone();
            leaf_address.tree_height.set(0);
            leaf_address.tree_index.set(global);
            let mut node = hash.f(&leaf_address, &secret);
            let mut index = global;
            for level in 1..=FORS_HEIGHT {
                let sibling = take_node(signature, &mut at);
                let (left, right) = if index & 1 == 0 {
                    (&node, &sibling)
                } else {
                    (&sibling, &node)
                };
                index >>= 1;
                let mut parent = fors_address.clone();
                parent.tree_height.set(level);
                parent.tree_index.set(index);
                node = hash.h(&parent, left, right);
            }
            *root = node;
        }
        let mut signed = hash.t(
            &fors_address.fors_roots(),
            roots.map(|node| node.0).as_flattened(),
        );
        let mut index = position;
        let mut smallest_counters = true;
        for layer in 0..2 {
            let height = u32::from(HEIGHTS[layer]);
            let leaf = index & ((1 << height) - 1);
            let tree = index >> height;
            let mut address = tree_address(layer as u32, tree);
            address.key_pair_adrs.set(leaf);
            let (node, smallest) =
                wots_leaf(&hash, &pk_seed, &address, &signed, signature, &mut at);
            smallest_counters &= smallest;
            signed = fold(&hash, &address, node, leaf, height, signature, &mut at);
            index = tree;
        }
        assert_eq!(at, super::AFTER_MIDDLE_LAYER);
        let mut address = tree_address(2, 0);
        address.key_pair_adrs.set(index);
        let counter: [u8; WOTS_COUNTER_BYTES] =
            signature[at..at + WOTS_COUNTER_BYTES].try_into().unwrap();
        let digit_hash = Blake2s256::new()
            .chain_update(WOTS_LABEL)
            .chain_update(pk_seed)
            .chain_update(address.compressed())
            .chain_update(&signed)
            .chain_update(counter)
            .finalize();
        let digits = wots_digits(&digit_hash);
        assert_eq!(digit_hash[0] & 0x80, 0);
        assert_eq!(digits.iter().sum::<u32>(), WOTS_DIGIT_SUM);
        TopWots {
            message: signed,
            digits,
            counter,
            leaf: index,
            smallest_counters: smallest_counters
                && counter_is_smallest(&pk_seed, &address, &signed, counter),
        }
    }

    pub fn h_site(mut occurrence: u64) -> (u32, u32) {
        for height in 1..=7 {
            let count = 128 >> height;
            if occurrence < count {
                return (height, occurrence as u32);
            }
            occurrence -= count;
        }
        assert_eq!(occurrence, 0);
        (8, 0)
    }

    pub fn middle_message_from_prefix(
        public_key: &[u8; 2 * N],
        message: &[u8],
        signature: &[u8],
        h_fault: Option<(u64, u8)>,
    ) -> ([u8; N], u32) {
        middle_message_from_prefix_with_fault(
            public_key,
            message,
            signature,
            h_fault.map(|(occurrence, bit)| (2, occurrence, bit)),
        )
    }

    pub fn middle_message_from_prefix_with_fault(
        public_key: &[u8; 2 * N],
        message: &[u8],
        signature: &[u8],
        fault: Option<(u8, u64, u8)>,
    ) -> ([u8; N], u32) {
        assert!(signature.len() >= super::AFTER_MIDDLE_LAYER);
        let pk_seed: [u8; N] = public_key[..N].try_into().unwrap();
        let root: [u8; N] = public_key[N..].try_into().unwrap();
        let randomizer: [u8; N] = signature[..N].try_into().unwrap();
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
        let fors_bits = FORS_TREES * FORS_HEIGHT as usize;
        let position = bits(&digest, fors_bits, TOTAL_HEIGHT as usize);
        let hash = TreeHash::new(&pk_seed);
        let tree_index = position >> HEIGHTS[0];
        let leaf_index = position & ((1 << HEIGHTS[0]) - 1);
        let fors_address = ForsTree::new(tree_index.into(), leaf_index);
        let mut roots: Array<Node, U18> = Array::default();
        let mut at = N;
        for (tree, root) in roots.iter_mut().enumerate() {
            let secret = take_node(signature, &mut at);
            let first = (tree as u32) << FORS_HEIGHT;
            let leaf = bits(&digest, tree * FORS_HEIGHT as usize, FORS_HEIGHT as usize);
            let global = first + leaf;
            let mut leaf_address = fors_address.clone();
            leaf_address.tree_height.set(0);
            leaf_address.tree_index.set(global);
            let mut node = hash.f(&leaf_address, &secret);
            let mut index = global;
            for level in 1..=FORS_HEIGHT {
                let sibling = take_node(signature, &mut at);
                let (left, right) = if index & 1 == 0 {
                    (&node, &sibling)
                } else {
                    (&sibling, &node)
                };
                index >>= 1;
                let mut parent = fors_address.clone();
                parent.tree_height.set(level);
                parent.tree_index.set(index);
                node = hash.h(&parent, left, right);
            }
            *root = node;
        }
        let mut signed = hash.t(
            &fors_address.fors_roots(),
            roots.map(|node| node.0).as_flattened(),
        );
        let mut index = position;
        for layer in 0..2 {
            let height = u32::from(HEIGHTS[layer]);
            let leaf = index & ((1 << height) - 1);
            let tree = index >> height;
            let mut address = tree_address(layer as u32, tree);
            address.key_pair_adrs.set(leaf);
            let (mut node, _) = wots_leaf(&hash, &pk_seed, &address, &signed, signature, &mut at);
            if layer == 1 && fault.is_some_and(|(kind, occurrence, _)| kind == 1 && occurrence == 0)
            {
                let bit = fault.unwrap().2;
                node.0[usize::from(bit / 8)] ^= 1 << (bit % 8);
            }
            let fault_site = if layer == 1 {
                fault.and_then(|(kind, occurrence, bit)| {
                    (kind == 2).then_some((h_site(occurrence), bit))
                })
            } else {
                None
            };
            let mut path_index = leaf;
            for level in 1..=height {
                let sibling = take_node(signature, &mut at);
                let (left, right) = if path_index & 1 == 0 {
                    (&node, &sibling)
                } else {
                    (&sibling, &node)
                };
                path_index >>= 1;
                let mut parent = address.tree_adrs();
                parent.tree_height.set(level);
                parent.tree_index.set(path_index);
                node = hash.h(&parent, left, right);
                if fault_site.is_some_and(|(site, _)| site == (level, path_index)) {
                    let bit = fault_site.unwrap().1;
                    node.0[usize::from(bit / 8)] ^= 1 << (bit % 8);
                }
            }
            signed = node;
            index = tree;
        }
        assert_eq!(at, super::AFTER_MIDDLE_LAYER);
        (signed.0, index)
    }

    pub fn advance_top_chain(
        pk_seed: &[u8; N],
        leaf: u32,
        chain: usize,
        value: [u8; N],
        from: u32,
        to: u32,
    ) -> [u8; N] {
        let hash = TreeHash::new(pk_seed);
        let mut address = tree_address(2, 0);
        address.key_pair_adrs.set(leaf);
        hash.chain(&address, chain as u32, Array(value), from..to).0
    }

    pub fn top_wots_for_message(
        public_key: &[u8; 2 * N],
        leaf: u32,
        message: [u8; N],
        signature: &[u8],
    ) -> TopWots {
        let pk_seed: [u8; N] = public_key[..N].try_into().unwrap();
        let message: Node = Array(message);
        let mut address = tree_address(2, 0);
        address.key_pair_adrs.set(leaf);
        let counter: [u8; WOTS_COUNTER_BYTES] = signature
            [super::AFTER_MIDDLE_LAYER..super::AFTER_MIDDLE_LAYER + WOTS_COUNTER_BYTES]
            .try_into()
            .unwrap();
        let digit_hash = Blake2s256::new()
            .chain_update(WOTS_LABEL)
            .chain_update(pk_seed)
            .chain_update(address.compressed())
            .chain_update(&message)
            .chain_update(counter)
            .finalize();
        let digits = wots_digits(&digit_hash);
        assert_eq!(digit_hash[0] & 0x80, 0);
        assert_eq!(digits.iter().sum::<u32>(), WOTS_DIGIT_SUM);
        TopWots {
            message,
            digits,
            counter,
            leaf,
            smallest_counters: counter_is_smallest(&pk_seed, &address, &message, counter),
        }
    }

    pub fn top_digits(
        public_key: &[u8; 2 * N],
        leaf: u32,
        message: [u8; N],
    ) -> ([u8; WOTS_COUNTER_BYTES], [u32; WOTS_CHAINS], u64) {
        let pk_seed: [u8; N] = public_key[..N].try_into().unwrap();
        let message: Node = Array(message);
        let mut address = tree_address(2, 0);
        address.key_pair_adrs.set(leaf);
        for counter in 0..=u32::MAX {
            let bytes = counter.to_be_bytes();
            let digest = Blake2s256::new()
                .chain_update(WOTS_LABEL)
                .chain_update(pk_seed)
                .chain_update(address.compressed())
                .chain_update(&message)
                .chain_update(bytes)
                .finalize();
            let digits = wots_digits(&digest);
            if digest[0] & 0x80 == 0 && digits.iter().sum::<u32>() == WOTS_DIGIT_SUM {
                return (bytes, digits, u64::from(counter) + 1);
            }
        }
        unreachable!("the exhaustive WOTS counter search found no qualifying counter")
    }

    pub struct TopDigitCounterSearch(Blake2s256);

    impl TopDigitCounterSearch {
        pub fn new(public_key: &[u8; 2 * N], leaf: u32, message: [u8; N]) -> Self {
            let pk_seed: [u8; N] = public_key[..N].try_into().unwrap();
            let mut address = tree_address(2, 0);
            address.key_pair_adrs.set(leaf);
            Self(
                Blake2s256::new()
                    .chain_update(WOTS_LABEL)
                    .chain_update(pk_seed)
                    .chain_update(address.compressed())
                    .chain_update(message),
            )
        }

        pub fn qualifying_digits(&self, counter: u32) -> Option<[u32; WOTS_CHAINS]> {
            let digest = self
                .0
                .clone()
                .chain_update(counter.to_be_bytes())
                .finalize();
            let digits = wots_digits(&digest);
            (digest[0] & 0x80 == 0 && digits.iter().sum::<u32>() == WOTS_DIGIT_SUM)
                .then_some(digits)
        }
    }

    pub fn reconstruct_middle_message(
        public_key: &[u8; 2 * N],
        position: u32,
        leaves: &[u8; 128 * N],
        path: &[u8; 8 * N],
        h_fault: Option<(u64, u8)>,
    ) -> [u8; N] {
        reconstruct_middle_message_with_fault(
            public_key,
            position,
            leaves,
            path,
            h_fault.map(|(occurrence, bit)| (2, occurrence, bit)),
        )
    }

    pub fn reconstruct_middle_message_with_fault(
        public_key: &[u8; 2 * N],
        position: u32,
        leaves: &[u8; 128 * N],
        path: &[u8; 8 * N],
        fault: Option<(u8, u64, u8)>,
    ) -> [u8; N] {
        let pk_seed: [u8; N] = public_key[..N].try_into().unwrap();
        let hash = TreeHash::new(&pk_seed);
        let mut address = tree_address(1, position >> 16);
        address.key_pair_adrs.set((position >> 8) & 0xff);
        let mut nodes: [Node; 128] = core::array::from_fn(|index| {
            Array(leaves[index * N..(index + 1) * N].try_into().unwrap())
        });
        if let Some((1, occurrence, bit)) = fault {
            let selected = usize::try_from((position >> 8) & 0xff).unwrap();
            assert!(selected < nodes.len());
            let leaf = if occurrence == 0 {
                selected
            } else {
                let rank = usize::try_from(occurrence - 1).unwrap();
                if rank < selected {
                    rank
                } else {
                    rank + 1
                }
            };
            let node = &mut nodes[leaf];
            node.0[usize::from(bit / 8)] ^= 1 << (bit % 8);
        }
        let mut calls = 0u64;
        let mut fired = false;
        for height in 1..=7 {
            for index in 0..(128 >> height) {
                let mut parent = address.tree_adrs();
                parent.tree_height.set(height as u32);
                parent.tree_index.set(index as u32);
                let mut node = hash.h(&parent, &nodes[2 * index], &nodes[2 * index + 1]);
                if fault.is_some_and(|(kind, occurrence, _)| kind == 2 && occurrence == calls) {
                    let bit = fault.unwrap().2;
                    node.0[usize::from(bit / 8)] ^= 1 << (bit % 8);
                    fired = true;
                }
                calls += 1;
                nodes[index] = node;
            }
        }
        let mut parent = address.tree_adrs();
        parent.tree_height.set(8);
        parent.tree_index.set(0);
        let right = Array(path[7 * N..8 * N].try_into().unwrap());
        let mut root = hash.h(&parent, &nodes[0], &right);
        if fault.is_some_and(|(kind, occurrence, _)| kind == 2 && occurrence == calls) {
            let bit = fault.unwrap().2;
            root.0[usize::from(bit / 8)] ^= 1 << (bit % 8);
            fired = true;
        }
        if fault.is_some_and(|(kind, _, _)| kind == 2) {
            assert!(fired, "public replay did not reach the declared H fault");
        }
        root.0
    }

    pub fn regular_middle_path_with_public_fault(
        public_key: &[u8; 2 * N],
        position: u32,
        public_leaves: &[u8; 128 * N],
        honest_path: &[u8; 8 * N],
        kind: u8,
        site: u64,
        bit: u8,
    ) -> [u8; 8 * N] {
        assert!(kind == 1 || kind == 2);
        let selected_leaf = (position >> HEIGHTS[0]) & 0xff;
        assert!(selected_leaf < 128);
        let pk_seed: [u8; N] = public_key[..N].try_into().unwrap();
        let hash = TreeHash::new(&pk_seed);
        let address = tree_address(1, position >> (HEIGHTS[0] + HEIGHTS[1]));
        let mut level: Vec<Node> = public_leaves
            .chunks_exact(N)
            .map(|node| Node::try_from(node).unwrap())
            .collect();
        if kind == 1 {
            assert!(site < 128);
            level[usize::try_from(site).unwrap()].0[usize::from(bit / 8)] ^= 1 << (bit % 8);
        }
        let h_fault_site = (kind == 2).then(|| h_site(site));
        let mut selected = usize::try_from(selected_leaf).unwrap();
        let mut path = Vec::with_capacity(8 * N);
        for height in 0..7 {
            path.extend_from_slice(&level[selected ^ 1]);
            let mut parents = Vec::with_capacity(level.len() / 2);
            for (index, pair) in level.chunks_exact(2).enumerate() {
                let mut parent = address.tree_adrs();
                parent.tree_height.set(height + 1);
                parent.tree_index.set(u32::try_from(index).unwrap());
                let mut node = hash.h(&parent, &pair[0], &pair[1]);
                if h_fault_site
                    .is_some_and(|fault| fault == (height + 1, u32::try_from(index).unwrap()))
                {
                    node.0[usize::from(bit / 8)] ^= 1 << (bit % 8);
                }
                parents.push(node);
            }
            level = parents;
            selected >>= 1;
        }
        path.extend_from_slice(&honest_path[7 * N..]);
        path.try_into().unwrap()
    }

    pub fn top_only_valid(
        public_key: &[u8; 2 * N],
        leaf: u32,
        message: [u8; N],
        signature: &[u8],
    ) -> bool {
        if signature.len() != super::SIGNATURE_BYTES {
            return false;
        }
        let pk_seed: [u8; N] = public_key[..N].try_into().unwrap();
        let root = Array(public_key[N..].try_into().unwrap());
        let message: Node = Array(message);
        let hash = TreeHash::new(&pk_seed);
        let mut address = tree_address(2, 0);
        address.key_pair_adrs.set(leaf);
        let mut at = super::AFTER_MIDDLE_LAYER;
        let counter: [u8; WOTS_COUNTER_BYTES] =
            signature[at..at + WOTS_COUNTER_BYTES].try_into().unwrap();
        at += WOTS_COUNTER_BYTES;
        let digest = Blake2s256::new()
            .chain_update(WOTS_LABEL)
            .chain_update(pk_seed)
            .chain_update(address.compressed())
            .chain_update(&message)
            .chain_update(counter)
            .finalize();
        let digits = wots_digits(&digest);
        if digest[0] & 0x80 != 0 || digits.iter().sum::<u32>() != WOTS_DIGIT_SUM {
            return false;
        }
        let mut ends = [0; WOTS_CHAINS * N];
        for (chain, (end, digit)) in ends.chunks_exact_mut(N).zip(digits).enumerate() {
            let value = take_node(signature, &mut at);
            end.copy_from_slice(&hash.chain(&address, chain as u32, value, digit..WOTS_STEPS));
        }
        let node = hash.t(&address.pk_adrs(), &ends);
        fold(&hash, &address, node, leaf, 16, signature, &mut at) == root
            && at == super::SIGNATURE_BYTES
    }

    pub fn fixture_positions_for_key(key_iteration: u32, limit: u32) -> Vec<u32> {
        let mut setup = KeySetup::new(
            crate::fixture::seed(5, key_iteration),
            crate::fixture::seed(6, key_iteration),
            crate::fixture::seed(7, key_iteration),
        );
        let mut page = [0; 12 * N];
        while !setup.is_complete() {
            setup.next_leaves(&mut page);
        }
        let key = setup.finish().unwrap();
        (0..limit)
            .map(|number| key.start(&crate::fixture::message(number)).unwrap().address)
            .collect()
    }

    pub fn fixture_positions(limit: u32) -> Vec<u32> {
        fixture_positions_for_key(0, limit)
    }
}
#[path = "../../../../../../../../../bonsai.port-erase/ledger/src/sign.rs"]
mod sign;

use sign::{Signer, CHUNK_BYTES, LEAF_PAGE_BYTES};

mod fault {
    use std::cell::Cell;

    std::thread_local! {
        static TRANSIENT: Cell<Option<(u8, u8, u64, u8)>> = const { Cell::new(None) };
        static COUNT: Cell<Option<(u8, u8, u64)>> = const { Cell::new(None) };
        static TOP_MESSAGE: Cell<Option<[u8; 20]>> = const { Cell::new(None) };
    }

    pub fn tap(address: &[u8; 22], node: &mut [u8; 20]) {
        COUNT.with(|count| {
            if let Some((layer, kind, matches)) = count.get() {
                if address[0] == layer && address[9] == kind {
                    count.set(Some((layer, kind, matches + 1)));
                }
            }
        });
        TRANSIENT.with(|fault| {
            let Some((layer, kind, occurrence, bit)) = fault.get() else {
                return;
            };
            if address[0] != layer || address[9] != kind {
                return;
            }
            if occurrence == 0 {
                node[usize::from(bit / 8)] ^= 1 << (bit % 8);
                fault.set(None);
            } else {
                fault.set(Some((layer, kind, occurrence - 1, bit)));
            }
        });
    }

    pub fn transient<R>(
        layer: u8,
        kind: u8,
        occurrence: u64,
        bit: u8,
        run: impl FnOnce() -> R,
    ) -> R {
        TRANSIENT.with(|fault| {
            assert!(fault
                .replace(Some((layer, kind, occurrence, bit)))
                .is_none());
            let result = run();
            assert!(
                fault.replace(None).is_none(),
                "transient fault did not fire"
            );
            result
        })
    }

    pub fn count<R>(layer: u8, kind: u8, run: impl FnOnce() -> R) -> (R, u64) {
        COUNT.with(|count| {
            assert!(count.replace(Some((layer, kind, 0))).is_none());
            let result = run();
            let (_, _, matches) = count.replace(None).unwrap();
            (result, matches)
        })
    }

    pub fn capture_wots_message(layer: usize, message: &[u8; 20]) {
        if layer == 2 {
            TOP_MESSAGE.with(|captured| captured.set(Some(*message)));
        }
    }

    pub fn take_top_message() -> [u8; 20] {
        TOP_MESSAGE.with(|captured| captured.take().unwrap())
    }
}

extern crate self as ledger_device_sdk;

pub mod random {
    use core::sync::atomic::{AtomicU8, Ordering};

    static NEXT: AtomicU8 = AtomicU8::new(1);

    pub fn rand_bytes(out: &mut [u8]) {
        let start = NEXT.fetch_add(1, Ordering::Relaxed);
        for (index, byte) in out.iter_mut().enumerate() {
            *byte = start.wrapping_add(index as u8);
        }
    }
}

const NODE_BYTES: usize = 20;
const FORS_BYTES: usize = 18 * 11 * NODE_BYTES;
const WOTS_BYTES: usize = 4 + 53 * NODE_BYTES;
const LOWER_PATH_BYTES: usize = 8 * NODE_BYTES;
const TOP_PATH_BYTES: usize = 16 * NODE_BYTES;
const AFTER_FORS: usize = NODE_BYTES + FORS_BYTES;
const AFTER_BOTTOM_WOTS: usize = AFTER_FORS + WOTS_BYTES;
const AFTER_BOTTOM_LAYER: usize = AFTER_FORS + WOTS_BYTES + LOWER_PATH_BYTES;
const AFTER_MIDDLE_WOTS: usize = AFTER_BOTTOM_LAYER + WOTS_BYTES;
const AFTER_MIDDLE_LAYER: usize = NODE_BYTES + FORS_BYTES + 2 * (WOTS_BYTES + LOWER_PATH_BYTES);
const AFTER_TOP_WOTS: usize = AFTER_MIDDLE_LAYER + WOTS_BYTES;
const WOTS_CHUNKS: [usize; 5] = [CHUNK_BYTES, CHUNK_BYTES, CHUNK_BYTES, CHUNK_BYTES, 44];

struct Record {
    number: u32,
    position: u32,
    message: Vec<u8>,
    signature: Box<[u8; SIGNATURE_BYTES]>,
}

#[derive(Clone, Copy, Debug)]
struct Candidate {
    number: u32,
    position: u32,
}

impl Record {
    fn sign(key: &SigningKey, candidate: Candidate) -> Self {
        let message = message(candidate.number);
        let signature = Box::new(key.sign(&message).unwrap());
        assert_eq!(
            position(&signature[..NODE_BYTES], &key.public_key(), &message),
            candidate.position
        );
        Self {
            number: candidate.number,
            position: candidate.position,
            message,
            signature,
        }
    }
}

fn message(number: u32) -> Vec<u8> {
    fixture::message(number).to_vec()
}

fn position(randomizer: &[u8], public_key: &[u8], message: &[u8]) -> u32 {
    let first = Blake2b512::new()
        .chain_update(b"ZPQ-B2SB-160/FORS/v1")
        .chain_update(randomizer)
        .chain_update(public_key)
        .chain_update(message)
        .finalize();
    let digest = Blake2b512::new()
        .chain_update(b"ZPQ-B2SB-160/DGST/v1")
        .chain_update(randomizer)
        .chain_update(&public_key[..NODE_BYTES])
        .chain_update(first)
        .chain_update([0; 4])
        .finalize();
    (180..212).fold(0, |value, bit| {
        (value << 1) | u32::from((digest[bit / 8] >> (7 - bit % 8)) & 1)
    })
}

fn setup_stream_signer_for_key(signer: &mut Signer, key_iteration: u32) -> [u8; 2 * NODE_BYTES] {
    signer.begin_setup(key_iteration);
    let mut page = [0; LEAF_PAGE_BYTES];
    while signer.public_key().is_none() {
        signer.top_leaf_page(&mut page).unwrap();
    }
    signer.public_key().unwrap()
}

fn setup_stream_signer(signer: &mut Signer) -> [u8; 2 * NODE_BYTES] {
    setup_stream_signer_for_key(signer, 0)
}

fn drain(signer: &mut Signer, output: &mut Vec<u8>, end: usize) {
    let mut chunk = [0; CHUNK_BYTES];
    while output.len() < end {
        let length = signer.next_chunk(&mut chunk).unwrap();
        assert!(length > 0 && output.len() + length <= end);
        output.extend_from_slice(&chunk[..length]);
    }
}

fn streamed_prefix(
    signer: &mut Signer,
    iteration: u32,
    message: &[u8],
    top_path: &[u8],
    top_leaf: u32,
    completed_lower_layers: usize,
    include_top_wots: bool,
) -> Vec<u8> {
    assert!(completed_lower_layers <= 2);
    assert_eq!(message, fixture::message(iteration));
    assert_eq!(u32::from(signer.start(iteration).unwrap()), top_leaf);
    assert!(signer.top_path(&top_path[..240], true));
    assert!(signer.top_path(&top_path[240..], false));

    let mut output = Vec::new();
    drain(signer, &mut output, AFTER_FORS);
    for layer in 0..completed_lower_layers {
        let end = output.len() + WOTS_BYTES;
        drain(signer, &mut output, end);
        let (entry, length) = signer.fill_cache(layer as u8).unwrap();
        assert!(length >= LOWER_PATH_BYTES);
        output.extend_from_slice(&entry[..LOWER_PATH_BYTES]);
    }
    if include_top_wots {
        assert_eq!(completed_lower_layers, 2);
        drain(signer, &mut output, AFTER_TOP_WOTS);
    }
    output
}

fn verify_splice(
    signer: &mut Signer,
    public_key: &[u8; 2 * NODE_BYTES],
    target: &Record,
    base: &Record,
    completed_lower_layers: usize,
    include_top_wots: bool,
    cut: usize,
) {
    let top_path = &target.signature[SIGNATURE_BYTES - TOP_PATH_BYTES..];
    let prefix = streamed_prefix(
        signer,
        target.number,
        &target.message,
        top_path,
        target.position >> 16,
        completed_lower_layers,
        include_top_wots,
    );
    assert_eq!(prefix.len(), cut);
    assert_eq!(prefix, target.signature[..cut]);
    assert_eq!(base.signature[cut..], target.signature[cut..]);

    let mut splice = [0; SIGNATURE_BYTES];
    splice[..cut].copy_from_slice(&prefix);
    splice[cut..].copy_from_slice(&base.signature[cut..]);
    assert!(verify(public_key, &target.message, &splice));
}

fn streamed_wots_prefix(
    signer: &mut Signer,
    target: &Record,
    completed_lower_layers: usize,
    chunks: usize,
) -> Vec<u8> {
    assert!(completed_lower_layers <= 2);
    assert!((1..=WOTS_CHUNKS.len()).contains(&chunks));
    let top_path = &target.signature[SIGNATURE_BYTES - TOP_PATH_BYTES..];
    assert_eq!(
        u32::from(signer.start(target.number).unwrap()),
        target.position >> 16
    );
    assert!(signer.top_path(&top_path[..240], true));
    assert!(signer.top_path(&top_path[240..], false));

    let mut output = Vec::new();
    drain(signer, &mut output, AFTER_FORS);
    for layer in 0..completed_lower_layers {
        let end = output.len() + WOTS_BYTES;
        drain(signer, &mut output, end);
        let (entry, length) = signer.fill_cache(layer as u8).unwrap();
        assert!(length >= LOWER_PATH_BYTES);
        output.extend_from_slice(&entry[..LOWER_PATH_BYTES]);
    }
    let mut chunk = [0; CHUNK_BYTES];
    for expected in WOTS_CHUNKS.into_iter().take(chunks) {
        let length = signer.next_chunk(&mut chunk).unwrap();
        assert_eq!(length, expected);
        output.extend_from_slice(&chunk[..length]);
    }
    output
}

fn verify_wots_chunk_splices(
    signer: &mut Signer,
    public_key: &[u8; 2 * NODE_BYTES],
    target: &Record,
    base: &Record,
    completed_lower_layers: usize,
) -> usize {
    let mut verified = 0;
    for chunks in 1..=WOTS_CHUNKS.len() {
        let prefix = streamed_wots_prefix(signer, target, completed_lower_layers, chunks);
        let cut = prefix.len();
        assert_eq!(prefix, target.signature[..cut]);
        if base.signature[cut..] != target.signature[cut..] {
            continue;
        }
        let mut splice = [0; SIGNATURE_BYTES];
        splice[..cut].copy_from_slice(&prefix);
        splice[cut..].copy_from_slice(&base.signature[cut..]);
        assert!(verify(public_key, &target.message, &splice));
        verified += 1;
    }
    verified
}

fn cache_entry_after_wots(
    signer: &mut Signer,
    record: &Record,
    completed_lower_layers: usize,
) -> Vec<u8> {
    let _ = streamed_wots_prefix(signer, record, completed_lower_layers, WOTS_CHUNKS.len());
    let (entry, length) = signer.fill_cache(completed_lower_layers as u8).unwrap();
    entry[..length].to_vec()
}

fn cache_replay_for_path(path: &[u8], base_entry: &[u8]) -> Vec<u8> {
    assert_eq!(path.len(), LOWER_PATH_BYTES);
    assert_eq!(base_entry.len(), LOWER_PATH_BYTES + 32);
    let mut replay = Vec::from(path);
    replay.extend_from_slice(&base_entry[LOWER_PATH_BYTES..]);
    replay
}

fn verify_public_path_bridge(
    signer: &mut Signer,
    public_key: &[u8; 2 * NODE_BYTES],
    target: &Record,
    base: &Record,
    completed_lower_layers: usize,
    wots_end: usize,
    path_end: usize,
) {
    assert!(completed_lower_layers < 2);
    let base_entry = cache_entry_after_wots(signer, base, completed_lower_layers);

    let prefix = streamed_wots_prefix(signer, target, completed_lower_layers, WOTS_CHUNKS.len());
    assert_eq!(prefix.len(), wots_end);
    let path_bytes = path_end - wots_end;
    assert_eq!(path_bytes, LOWER_PATH_BYTES);
    let public_path = &target.signature[wots_end..path_end];
    assert_eq!(base.signature[path_end..], target.signature[path_end..]);

    let replay = cache_replay_for_path(public_path, &base_entry);
    assert!(signer
        .use_cache(completed_lower_layers as u8, &replay)
        .is_some());

    let mut splice = [0; SIGNATURE_BYTES];
    splice[..wots_end].copy_from_slice(&prefix);
    splice[wots_end..path_end].copy_from_slice(public_path);
    splice[path_end..].copy_from_slice(&base.signature[path_end..]);
    assert!(verify(public_key, &target.message, &splice));
}

fn verify_cache_negative_controls(
    public_key: &[u8; 2 * NODE_BYTES],
    base: &Record,
    target: &Record,
    wrong_tree_base: &Record,
) -> usize {
    assert_eq!(base.position >> 8, target.position >> 8);
    assert_ne!(wrong_tree_base.position >> 8, target.position >> 8);
    let mut signer = Signer::new();
    assert_eq!(setup_stream_signer(&mut signer), *public_key);
    let base_entry = cache_entry_after_wots(&mut signer, base, 0);
    let target_path = &target.signature[AFTER_BOTTOM_WOTS..AFTER_BOTTOM_LAYER];
    let valid_replay = cache_replay_for_path(target_path, &base_entry);
    let mut rejected = 0;

    let _ = streamed_wots_prefix(&mut signer, target, 0, WOTS_CHUNKS.len());
    assert!(signer.use_cache(1, &valid_replay).is_none());
    rejected += 1;
    let mut wrong_path = valid_replay.clone();
    wrong_path[0] ^= 1;
    assert!(signer.use_cache(0, &wrong_path).is_none());
    rejected += 1;
    let mut wrong_tag = valid_replay.clone();
    *wrong_tag.last_mut().unwrap() ^= 1;
    assert!(signer.use_cache(0, &wrong_tag).is_none());
    rejected += 1;
    assert!(signer.use_cache(0, &valid_replay).is_some());
    assert!(signer.use_cache(0, &valid_replay).is_none());
    rejected += 1;

    let top_path = &target.signature[SIGNATURE_BYTES - TOP_PATH_BYTES..];
    assert_eq!(
        u32::from(signer.start(target.number).unwrap()),
        target.position >> 16
    );
    assert!(signer.top_path(&top_path[..240], true));
    assert!(signer.top_path(&top_path[240..], false));
    let mut fors_only = Vec::new();
    drain(&mut signer, &mut fors_only, AFTER_FORS);
    assert!(signer.use_cache(0, &valid_replay).is_none());
    rejected += 1;

    let wrong_tree_entry = cache_entry_after_wots(&mut signer, wrong_tree_base, 0);
    let wrong_tree_replay = cache_replay_for_path(target_path, &wrong_tree_entry);
    let _ = streamed_wots_prefix(&mut signer, target, 0, WOTS_CHUNKS.len());
    assert!(signer.use_cache(0, &wrong_tree_replay).is_none());
    rejected += 1;

    assert_eq!(setup_stream_signer(&mut signer), *public_key);
    let _ = streamed_wots_prefix(&mut signer, target, 0, WOTS_CHUNKS.len());
    assert!(signer.use_cache(0, &valid_replay).is_none());
    rejected += 1;
    rejected
}

fn device_signature(signer: &mut Signer, record: &Record) -> Box<[u8; SIGNATURE_BYTES]> {
    let top_path = &record.signature[SIGNATURE_BYTES - TOP_PATH_BYTES..];
    let mut output = streamed_prefix(
        signer,
        record.number,
        &record.message,
        top_path,
        record.position >> 16,
        2,
        true,
    );
    drain(signer, &mut output, SIGNATURE_BYTES);
    output.into_boxed_slice().try_into().unwrap()
}

struct PublicMiddleTree {
    leaves: Box<[u8; 128 * NODE_BYTES]>,
    path: [u8; LOWER_PATH_BYTES],
}

fn device_signature_with_middle_tree(
    signer: &mut Signer,
    record: &Record,
) -> (Box<[u8; SIGNATURE_BYTES]>, PublicMiddleTree) {
    device_signature_for_iteration_with_middle_tree(
        signer,
        record.number,
        record.position,
        &record.signature[SIGNATURE_BYTES - TOP_PATH_BYTES..],
    )
}

fn device_signature_for_iteration_with_middle_tree(
    signer: &mut Signer,
    iteration: u32,
    position: u32,
    top_path: &[u8],
) -> (Box<[u8; SIGNATURE_BYTES]>, PublicMiddleTree) {
    assert_eq!(u32::from(signer.start(iteration).unwrap()), position >> 16);
    assert!(signer.top_path(&top_path[..240], true));
    assert!(signer.top_path(&top_path[240..], false));

    let mut output = Vec::new();
    drain(signer, &mut output, AFTER_FORS);
    let mut middle = None;
    for layer in 0..2 {
        let end = output.len() + WOTS_BYTES;
        drain(signer, &mut output, end);
        let (entry, length) = signer.fill_cache(layer).unwrap();
        assert!(length >= LOWER_PATH_BYTES);
        output.extend_from_slice(&entry[..LOWER_PATH_BYTES]);
        if layer == 1 {
            let mut leaves = Vec::with_capacity(128 * NODE_BYTES);
            for page in 0..=10 {
                leaves.extend_from_slice(signer.public_leaf_page(page).unwrap());
            }
            assert_eq!(leaves.len(), 128 * NODE_BYTES);
            middle = Some(PublicMiddleTree {
                leaves: leaves.into_boxed_slice().try_into().unwrap(),
                path: entry[..LOWER_PATH_BYTES].try_into().unwrap(),
            });
        }
    }
    drain(signer, &mut output, SIGNATURE_BYTES);
    (
        output.into_boxed_slice().try_into().unwrap(),
        middle.unwrap(),
    )
}

fn middle_discovery(
    signer: &mut Signer,
    iteration: u32,
    position: u32,
    top_path: &[u8],
) -> Vec<u8> {
    assert_eq!(u32::from(signer.start(iteration).unwrap()), position >> 16);
    assert!(signer.top_path(&top_path[..240], true));
    assert!(signer.top_path(&top_path[240..], false));

    let mut prefix = Vec::new();
    drain(signer, &mut prefix, AFTER_FORS);
    for layer in 0..2 {
        let end = prefix.len() + WOTS_BYTES;
        drain(signer, &mut prefix, end);
        let (entry, length) = signer.fill_cache(layer).unwrap();
        assert!(length >= LOWER_PATH_BYTES);
        prefix.extend_from_slice(&entry[..LOWER_PATH_BYTES]);
    }
    assert_eq!(prefix.len(), AFTER_MIDDLE_LAYER);
    prefix
}

fn public_middle_tree_without_top_wots(
    signer: &mut Signer,
    candidate: Candidate,
    top_path: &[u8],
) -> PublicMiddleTree {
    assert_eq!(
        u32::from(signer.start(candidate.number).unwrap()),
        candidate.position >> 16
    );
    assert!(signer.top_path(&top_path[..240], true));
    assert!(signer.top_path(&top_path[240..], false));

    let mut prefix = Vec::new();
    drain(signer, &mut prefix, AFTER_FORS);
    let mut middle = None;
    for layer in 0..2 {
        let end = prefix.len() + WOTS_BYTES;
        drain(signer, &mut prefix, end);
        let (entry, length) = signer.fill_cache(layer).unwrap();
        assert!(length >= LOWER_PATH_BYTES);
        prefix.extend_from_slice(&entry[..LOWER_PATH_BYTES]);
        if layer == 1 {
            let mut leaves = Vec::with_capacity(128 * NODE_BYTES);
            for page in 0..=10 {
                leaves.extend_from_slice(signer.public_leaf_page(page).unwrap());
            }
            assert_eq!(leaves.len(), 128 * NODE_BYTES);
            middle = Some(PublicMiddleTree {
                leaves: leaves.into_boxed_slice().try_into().unwrap(),
                path: entry[..LOWER_PATH_BYTES].try_into().unwrap(),
            });
        }
    }
    assert_eq!(prefix.len(), AFTER_MIDDLE_LAYER);
    middle.unwrap()
}

fn target_prefix_can_verify(position: u32, kind: u8, occurrence: u64) -> bool {
    if kind == 1 {
        return occurrence != 0;
    }
    assert_eq!(kind, 2);
    let selected = (position >> 8) & 0xff;
    assert!(selected < 128);
    let (height, index) = scheme::h_site(occurrence);
    index != selected >> height
}

fn t_occurrence_for_leaf(position: u32, fault_leaf: u32) -> u64 {
    let selected = (position >> 8) & 0xff;
    assert!(selected < 128);
    assert!(fault_leaf < 128);
    if fault_leaf == selected {
        0
    } else if fault_leaf < selected {
        u64::from(fault_leaf + 1)
    } else {
        u64::from(fault_leaf)
    }
}

fn update_top_pool(
    signature: &[u8; SIGNATURE_BYTES],
    digits: &[u32; 53],
    minimum: &mut [u32; 53],
    values: &mut [[u8; NODE_BYTES]; 53],
) {
    let start = AFTER_MIDDLE_LAYER + 4;
    for chain in 0..53 {
        if digits[chain] < minimum[chain] {
            minimum[chain] = digits[chain];
            values[chain].copy_from_slice(
                &signature[start + chain * NODE_BYTES..start + (chain + 1) * NODE_BYTES],
            );
        }
    }
}

#[derive(Clone)]
struct CoverCandidate {
    mask: u64,
    source: usize,
    faults: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CoverSolution {
    sources: Vec<usize>,
    faults: u16,
}

fn minimum_cover(
    pool: &[[u32; 53]],
    target: &[u32; 53],
    fault_costs: &[u16],
    upper_bound: usize,
) -> CoverSolution {
    assert_eq!(pool.len(), fault_costs.len());
    let required = (1u64 << 53) - 1;
    let raw: Vec<_> =
        pool.iter()
            .enumerate()
            .filter_map(|(source, digits)| {
                let mask = digits.iter().zip(target).enumerate().fold(
                    0u64,
                    |mask, (chain, (&source, &target))| {
                        mask | (u64::from(source <= target) << chain)
                    },
                );
                (mask != 0).then_some(CoverCandidate {
                    mask,
                    source,
                    faults: fault_costs[source],
                })
            })
            .collect();
    let candidates: Vec<_> = raw
        .iter()
        .enumerate()
        .filter_map(|(index, candidate)| {
            let dominated = raw.iter().enumerate().any(|(other_index, other)| {
                index != other_index
                    && candidate.mask | other.mask == other.mask
                    && other.faults <= candidate.faults
                    && (candidate.mask != other.mask
                        || other.faults < candidate.faults
                        || other.source < candidate.source)
            });
            (!dominated).then_some(candidate.clone())
        })
        .collect();
    assert_eq!(
        candidates
            .iter()
            .fold(0, |union, candidate| union | candidate.mask),
        required,
        "the retained pool does not cover the target"
    );
    let by_chain: [Vec<usize>; 53] = core::array::from_fn(|chain| {
        candidates
            .iter()
            .enumerate()
            .filter_map(|(index, candidate)| {
                (candidate.mask & (1u64 << chain) != 0).then_some(index)
            })
            .collect()
    });

    fn best(
        uncovered: u64,
        slots: u8,
        candidates: &[CoverCandidate],
        by_chain: &[Vec<usize>; 53],
        memo: &mut HashMap<(u64, u8), Option<CoverSolution>>,
    ) -> Option<CoverSolution> {
        if uncovered == 0 {
            return Some(CoverSolution {
                sources: Vec::new(),
                faults: 0,
            });
        }
        if slots == 0 {
            return None;
        }
        if let Some(answer) = memo.get(&(uncovered, slots)) {
            return answer.clone();
        }
        let mut gains: Vec<_> = candidates
            .iter()
            .map(|candidate| (candidate.mask & uncovered).count_ones())
            .filter(|&gain| gain != 0)
            .collect();
        gains.sort_unstable_by(|left, right| right.cmp(left));
        if gains.iter().take(usize::from(slots)).copied().sum::<u32>() < uncovered.count_ones() {
            memo.insert((uncovered, slots), None);
            return None;
        }
        let chain = (0..53)
            .filter(|&chain| uncovered & (1u64 << chain) != 0)
            .min_by_key(|&chain| by_chain[chain].len())
            .unwrap();
        let mut branches = by_chain[chain].clone();
        branches.sort_by_key(|&index| {
            (
                candidates[index].faults,
                std::cmp::Reverse((candidates[index].mask & uncovered).count_ones()),
                candidates[index].source,
            )
        });
        let mut answer: Option<CoverSolution> = None;
        for index in branches {
            let candidate = &candidates[index];
            let next = uncovered & !candidate.mask;
            if next == uncovered {
                continue;
            }
            if let Some(mut tail) = best(next, slots - 1, candidates, by_chain, memo) {
                tail.faults += candidate.faults;
                tail.sources.push(candidate.source);
                tail.sources.sort_unstable();
                let replace = answer.as_ref().is_none_or(|current| {
                    (tail.faults, &tail.sources) < (current.faults, &current.sources)
                });
                if replace {
                    answer = Some(tail);
                }
            }
        }
        memo.insert((uncovered, slots), answer.clone());
        answer
    }

    for cardinality in 1..=upper_bound.min(candidates.len()) {
        let mut memo = HashMap::new();
        if let Some(solution) = best(
            required,
            cardinality as u8,
            &candidates,
            &by_chain,
            &mut memo,
        ) {
            assert_eq!(solution.sources.len(), cardinality);
            let union = solution.sources.iter().fold(0u64, |union, &source| {
                let candidate = raw
                    .iter()
                    .find(|candidate| candidate.source == source)
                    .unwrap();
                union | candidate.mask
            });
            assert_eq!(union, required);
            return solution;
        }
    }
    panic!("no cover exists within the supplied upper bound")
}

struct ApduFaultPool {
    covering_transcripts: usize,
    invalid_transcripts: usize,
    minimum_sum: u32,
    pool_position_probes: u32,
    selected_faulted_transcripts: usize,
    selected_invalid_transcripts: usize,
    target_position_probes: u32,
    transcripts: usize,
    target_fault_bit: u8,
    target_fault_kind: u8,
    target_fault_occurrence: u64,
    target_fault_probes: u32,
}

fn verify_fault_pool_apdu_forgery(
    key: &SigningKey,
    public_key: &[u8; 2 * NODE_BYTES],
    signer: &mut Signer,
) -> ApduFaultPool {
    let positions = scheme::fixture_positions(50_000);
    let top_leaf = positions[0] >> 16;
    let same_top: Vec<Candidate> = positions
        .into_iter()
        .enumerate()
        .filter_map(|(number, position)| {
            (position >> 16 == top_leaf).then_some(Candidate {
                number: number as u32,
                position,
            })
        })
        .collect();
    assert!(same_top.len() > 21);

    let base = Record::sign(key, same_top[0]);
    let base_device = device_signature(signer, &base);
    assert_eq!(base_device, base.signature);
    let base_top = scheme::top_wots(public_key, &base.message, &base_device[..]);
    assert_eq!(base_top.leaf, top_leaf);
    let mut minimum = [u32::MAX; 53];
    let mut values = [[0; NODE_BYTES]; 53];
    let mut pool_digits = vec![base_top.digits];
    let mut pool_messages = vec![base_top.message];
    let mut pool_labels = vec![None];
    let mut pool_valid = vec![true];
    update_top_pool(&base_device, &base_top.digits, &mut minimum, &mut values);
    let mut pool_signatures = vec![base_device];

    let faults = [
        (2, 0),
        (2, 40),
        (2, 80),
        (2, 120),
        (2, 159),
        (1, 0),
        (1, 40),
        (1, 80),
        (1, 120),
        (1, 159),
    ];
    for ((kind, bit), candidate) in faults.into_iter().zip(&same_top[1..=faults.len()]) {
        let record = Record::sign(key, *candidate);
        let occurrence = 64;
        let ((faulted, middle), count) = fault::count(1, kind, || {
            fault::transient(1, kind, occurrence, bit, || {
                device_signature_with_middle_tree(signer, &record)
            })
        });
        assert_eq!(count, 128);
        assert_ne!(faulted, record.signature);
        let captured = fault::take_top_message();
        let h_fault = (kind == 2).then_some((occurrence, bit));
        let replayed = scheme::reconstruct_middle_message(
            public_key,
            record.position,
            &middle.leaves,
            &middle.path,
            h_fault,
        );
        assert_eq!(replayed, captured);
        assert!(scheme::top_only_valid(
            public_key,
            top_leaf,
            replayed,
            &faulted[..]
        ));
        assert_ne!(
            scheme::reconstruct_middle_message(
                public_key,
                record.position ^ (1 << 16),
                &middle.leaves,
                &middle.path,
                h_fault,
            ),
            captured
        );
        if kind == 2 {
            assert_ne!(
                scheme::reconstruct_middle_message(
                    public_key,
                    record.position,
                    &middle.leaves,
                    &middle.path,
                    None,
                ),
                captured
            );
            assert_ne!(
                scheme::reconstruct_middle_message(
                    public_key,
                    record.position,
                    &middle.leaves,
                    &middle.path,
                    Some((occurrence - 1, bit)),
                ),
                captured
            );
            assert_ne!(
                scheme::reconstruct_middle_message(
                    public_key,
                    record.position,
                    &middle.leaves,
                    &middle.path,
                    Some((occurrence, bit ^ 1)),
                ),
                captured
            );
        }
        let valid = verify(public_key, &record.message, &faulted[..]);
        let top = if valid {
            let top = scheme::top_wots(public_key, &record.message, &faulted[..]);
            assert_eq!(top.message.0, replayed);
            top
        } else {
            scheme::top_wots_for_message(public_key, top_leaf, replayed, &faulted[..])
        };
        assert_eq!(top.leaf, top_leaf);
        assert!(top.smallest_counters);
        assert!(!pool_messages.contains(&top.message));
        update_top_pool(&faulted, &top.digits, &mut minimum, &mut values);
        pool_digits.push(top.digits);
        pool_messages.push(top.message);
        pool_labels.push(Some((kind, occurrence, bit)));
        pool_valid.push(valid);
        pool_signatures.push(faulted);
    }
    assert_eq!(pool_signatures.len(), 11);
    let minimum_sum = minimum.iter().sum();
    let last_pool_message = same_top[faults.len()].number;
    let pool_position_probes = last_pool_message + 1;

    let mut target_fault_probes = 0;
    for candidate in &same_top[faults.len() + 1..] {
        let honest_target = Record::sign(key, *candidate);
        for target_bit in 0..160 {
            target_fault_probes += 1;
            let (target, target_site_count) = fault::count(1, 2, || {
                fault::transient(1, 2, 64, target_bit, || {
                    device_signature(signer, &honest_target)
                })
            });
            assert_eq!(target_site_count, 128);
            assert_ne!(target, honest_target.signature);
            if !verify(public_key, &honest_target.message, &target[..]) {
                continue;
            }
            let top = scheme::top_wots(public_key, &honest_target.message, &target[..]);
            if pool_messages.contains(&top.message)
                || !(0..53).all(|chain| top.digits[chain] >= minimum[chain])
            {
                continue;
            }
            let fault_costs: Vec<u16> = pool_labels
                .iter()
                .map(|label| u16::from(label.is_some()))
                .collect();
            let solution = minimum_cover(&pool_digits, &top.digits, &fault_costs, 5);
            let selected = solution.sources;
            assert_eq!(solution.faults, 5);
            assert_eq!(selected, vec![4, 5, 7, 8, 9]);
            for removed in 0..selected.len() {
                assert!((0..53).any(|chain| {
                    selected
                        .iter()
                        .enumerate()
                        .filter(|(index, _)| *index != removed)
                        .all(|(_, &transcript)| pool_digits[transcript][chain] > top.digits[chain])
                }));
            }
            let selected_labels: Vec<_> = selected
                .iter()
                .map(|&transcript| pool_labels[transcript])
                .collect();
            assert_eq!(
                selected_labels,
                vec![
                    Some((2, 64, 120)),
                    Some((2, 64, 159)),
                    Some((1, 64, 40)),
                    Some((1, 64, 80)),
                    Some((1, 64, 120)),
                ]
            );
            assert_eq!(honest_target.number, 3_281);
            assert_eq!(target_bit, 2);
            assert_eq!(target_fault_probes, 3);
            assert!(top.smallest_counters);

            let mut selected_minimum = [u32::MAX; 53];
            let mut selected_values = [[0; NODE_BYTES]; 53];
            for transcript in selected.iter().copied() {
                update_top_pool(
                    &pool_signatures[transcript],
                    &pool_digits[transcript],
                    &mut selected_minimum,
                    &mut selected_values,
                );
            }
            let top_path = &target[SIGNATURE_BYTES - TOP_PATH_BYTES..];
            let prefix = fault::transient(1, 2, 64, target_bit, || {
                streamed_prefix(
                    signer,
                    honest_target.number,
                    &honest_target.message,
                    top_path,
                    top_leaf,
                    2,
                    false,
                )
            });
            assert_eq!(prefix.len(), AFTER_MIDDLE_LAYER);
            assert_eq!(prefix, target[..AFTER_MIDDLE_LAYER]);

            let mut forged = [0; SIGNATURE_BYTES];
            forged[..AFTER_MIDDLE_LAYER].copy_from_slice(&prefix);
            forged[AFTER_MIDDLE_LAYER..AFTER_MIDDLE_LAYER + 4].copy_from_slice(&top.counter);
            let pk_seed: &[u8; NODE_BYTES] = public_key[..NODE_BYTES].try_into().unwrap();
            let mut at = AFTER_MIDDLE_LAYER + 4;
            for chain in 0..53 {
                let value = scheme::advance_top_chain(
                    pk_seed,
                    top_leaf,
                    chain,
                    selected_values[chain],
                    selected_minimum[chain],
                    top.digits[chain],
                );
                forged[at..at + NODE_BYTES].copy_from_slice(&value);
                at += NODE_BYTES;
            }
            assert_eq!(at, AFTER_TOP_WOTS);
            forged[AFTER_TOP_WOTS..].copy_from_slice(&base.signature[AFTER_TOP_WOTS..]);
            assert!(verify(public_key, &honest_target.message, &forged));
            assert_eq!(forged, *target);
            return ApduFaultPool {
                covering_transcripts: selected.len(),
                invalid_transcripts: pool_valid.iter().filter(|&&valid| !valid).count(),
                minimum_sum,
                pool_position_probes,
                selected_faulted_transcripts: selected_labels
                    .iter()
                    .filter(|label| label.is_some())
                    .count(),
                selected_invalid_transcripts: selected
                    .iter()
                    .filter(|&&transcript| !pool_valid[transcript])
                    .count(),
                target_position_probes: honest_target.number - last_pool_message,
                transcripts: pool_signatures.len(),
                target_fault_bit: target_bit,
                target_fault_kind: 2,
                target_fault_occurrence: 64,
                target_fault_probes,
            };
        }
    }
    panic!("no covered target in the same-top candidate set")
}

struct DiscoveredTopWots {
    candidate: Candidate,
    kind: u8,
    occurrence: u64,
    bit: u8,
    message: [u8; NODE_BYTES],
    counter: [u8; 4],
    digits: [u32; 53],
    counter_probes: u64,
}

struct PublicFaultSource {
    kind: u8,
    site: u64,
    bit: u8,
    message: [u8; NODE_BYTES],
    counter: [u8; 4],
    digits: [u32; 53],
    counter_probes: u64,
}

fn derive_public_fault_sources(
    public_key: &[u8; 2 * NODE_BYTES],
    top_leaf: u32,
    target_position: u32,
    public_middle: &PublicMiddleTree,
) -> (Vec<PublicFaultSource>, u32, u64) {
    const PUBLIC_SOURCE_SCHEDULES: usize = 2 * 128 * 160;

    let mut sources = Vec::with_capacity(PUBLIC_SOURCE_SCHEDULES);
    let mut by_message: HashMap<[u8; NODE_BYTES], usize> =
        HashMap::with_capacity(PUBLIC_SOURCE_SCHEDULES);
    let mut duplicate_source_roots = 0u32;
    let mut source_counter_probes = 0u64;
    for kind in [2u8, 1] {
        for site in 0..128u64 {
            for bit in 0..160u8 {
                let occurrence = if kind == 2 {
                    site
                } else {
                    t_occurrence_for_leaf(target_position, u32::try_from(site).unwrap())
                };
                let message = scheme::reconstruct_middle_message_with_fault(
                    public_key,
                    target_position,
                    &public_middle.leaves,
                    &public_middle.path,
                    Some((kind, occurrence, bit)),
                );
                if by_message.contains_key(&message) {
                    duplicate_source_roots += 1;
                    continue;
                }
                let (counter, digits, probes) = scheme::top_digits(public_key, top_leaf, message);
                source_counter_probes += probes;
                by_message.insert(message, sources.len());
                sources.push(PublicFaultSource {
                    kind,
                    site,
                    bit,
                    message,
                    counter,
                    digits,
                    counter_probes: probes,
                });
            }
        }
        eprintln!("derived all public source roots for kind {kind}");
    }
    assert_eq!(
        sources.len() + duplicate_source_roots as usize,
        PUBLIC_SOURCE_SCHEDULES
    );
    (sources, duplicate_source_roots, source_counter_probes)
}

struct TwoSourceIndex {
    coverers: Vec<[Vec<u64>; 8]>,
    dominators: Vec<[Vec<u64>; 8]>,
    pool: Vec<[u32; 53]>,
    word_count: usize,
}

impl TwoSourceIndex {
    fn new(pool: Vec<[u32; 53]>) -> Self {
        let word_count = pool.len().div_ceil(64);
        let mut coverers: Vec<[Vec<u64>; 8]> = (0..53)
            .map(|_| core::array::from_fn(|_| vec![0; word_count]))
            .collect();
        let mut dominators: Vec<[Vec<u64>; 8]> = (0..53)
            .map(|_| core::array::from_fn(|_| vec![0; word_count]))
            .collect();
        for (source, digits) in pool.iter().enumerate() {
            for chain in 0..53 {
                for threshold in digits[chain]..=7 {
                    coverers[chain][threshold as usize][source / 64] |= 1 << (source % 64);
                }
                for lower in 0..=digits[chain] {
                    dominators[chain][lower as usize][source / 64] |= 1 << (source % 64);
                }
            }
        }
        Self {
            coverers,
            dominators,
            pool,
            word_count,
        }
    }

    fn minimum_at_most_two(&self, target: &[u32; 53]) -> Option<Vec<usize>> {
        self.minimum_at_most_two_excluding(target, &[])
    }

    fn minimum_at_most_two_excluding(
        &self,
        target: &[u32; 53],
        excluded: &[usize],
    ) -> Option<Vec<usize>> {
        let mut one = source_bits(self.pool.len(), self.word_count);
        clear_sources(&mut one, excluded);
        for chain in 0..53 {
            let allowed = &self.coverers[chain][target[chain] as usize];
            for word in 0..self.word_count {
                one[word] &= allowed[word];
            }
        }
        if let Some(source) = first_source(&one) {
            return Some(vec![source]);
        }

        let rarest = (0..53)
            .min_by_key(|&chain| {
                self.coverers[chain][target[chain] as usize]
                    .iter()
                    .map(|word| word.count_ones())
                    .sum::<u32>()
            })
            .unwrap();
        let mut left_candidates = self.coverers[rarest][target[rarest] as usize].clone();
        clear_sources(&mut left_candidates, excluded);
        while let Some(left) = take_first_source(&mut left_candidates) {
            let mut partners = source_bits(self.pool.len(), self.word_count);
            clear_sources(&mut partners, excluded);
            partners[left / 64] &= !(1 << (left % 64));
            for chain in 0..53 {
                if self.pool[left][chain] <= target[chain] {
                    continue;
                }
                let allowed = &self.coverers[chain][target[chain] as usize];
                for word in 0..self.word_count {
                    partners[word] &= allowed[word];
                }
            }
            if let Some(right) = first_source(&partners) {
                let mut pair = vec![left, right];
                pair.sort_unstable();
                return Some(pair);
            }
        }
        None
    }

    fn exact_fault_partner_for_honest(
        &self,
        honest: &[u32; 53],
        target: &[u32; 53],
        excluded: &[usize],
    ) -> Option<usize> {
        if (0..53).all(|chain| honest[chain] <= target[chain]) {
            return None;
        }

        let mut missing = (0..53)
            .filter(|&chain| honest[chain] > target[chain])
            .collect::<Vec<_>>();
        missing.sort_unstable_by_key(|&chain| {
            self.coverers[chain][target[chain] as usize]
                .iter()
                .map(|word| word.count_ones())
                .sum::<u32>()
        });
        let mut partners = source_bits(self.pool.len(), self.word_count);
        clear_sources(&mut partners, excluded);
        for chain in missing {
            let allowed = &self.coverers[chain][target[chain] as usize];
            for word in 0..self.word_count {
                partners[word] &= allowed[word];
            }
            if partners.iter().all(|&word| word == 0) {
                return None;
            }
        }
        while let Some(source) = take_first_source(&mut partners) {
            if (0..53).any(|chain| self.pool[source][chain] > target[chain]) {
                return Some(source);
            }
        }
        None
    }

    fn any_fault_partner_for_honest(&self, honest: &[u32; 53], target: &[u32; 53]) -> bool {
        let mut partners = source_bits(self.pool.len(), self.word_count);
        for chain in 0..53 {
            if honest[chain] <= target[chain] {
                continue;
            }
            let allowed = &self.coverers[chain][target[chain] as usize];
            for word in 0..self.word_count {
                partners[word] &= allowed[word];
            }
        }
        first_source(&partners).is_some()
    }

    fn targets_dominating_pair(&self, left: usize, right: usize) -> Vec<u64> {
        let mut targets = source_bits(self.pool.len(), self.word_count);
        for chain in 0..53 {
            let lower = self.pool[left][chain].min(self.pool[right][chain]);
            let allowed = &self.dominators[chain][lower as usize];
            for word in 0..self.word_count {
                targets[word] &= allowed[word];
            }
        }
        clear_sources(&mut targets, &[left, right]);
        targets
    }
}

fn clear_sources(words: &mut [u64], sources: &[usize]) {
    for &source in sources {
        words[source / 64] &= !(1 << (source % 64));
    }
}

fn source_bits(source_count: usize, word_count: usize) -> Vec<u64> {
    let mut words = vec![0u64; word_count];
    for source in 0..source_count {
        words[source / 64] |= 1 << (source % 64);
    }
    words
}

fn first_source(words: &[u64]) -> Option<usize> {
    words
        .iter()
        .enumerate()
        .find_map(|(word, &bits)| (bits != 0).then(|| word * 64 + bits.trailing_zeros() as usize))
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct BigCount([u64; 3]);

impl BigCount {
    const ZERO: Self = Self([0; 3]);
    const ONE: Self = Self([1, 0, 0]);

    fn add_assign(&mut self, other: Self) {
        let (low, carry0) = self.0[0].overflowing_add(other.0[0]);
        let (middle0, carry1) = self.0[1].overflowing_add(other.0[1]);
        let (middle, carry2) = middle0.overflowing_add(u64::from(carry0));
        let (high0, carry3) = self.0[2].overflowing_add(other.0[2]);
        let (high1, carry4) = high0.overflowing_add(u64::from(carry1));
        let (high, carry5) = high1.overflowing_add(u64::from(carry2));
        assert!(
            !(carry3 || carry4 || carry5),
            "fixed-sum count exceeded 192 bits"
        );
        self.0 = [low, middle, high];
    }

    fn sub_assign(&mut self, other: Self) {
        assert!(!big_count_less(*self, other));
        let (low, borrow0) = self.0[0].overflowing_sub(other.0[0]);
        let (middle0, borrow1) = self.0[1].overflowing_sub(other.0[1]);
        let (middle, borrow2) = middle0.overflowing_sub(u64::from(borrow0));
        let (high0, borrow3) = self.0[2].overflowing_sub(other.0[2]);
        let (high1, borrow4) = high0.overflowing_sub(u64::from(borrow1));
        let (high, borrow5) = high1.overflowing_sub(u64::from(borrow2));
        assert!(!(borrow3 || borrow4 || borrow5));
        self.0 = [low, middle, high];
    }

    fn to_f64(self) -> f64 {
        const TWO_64: f64 = 18_446_744_073_709_551_616.0;
        (self.0[2] as f64 * TWO_64 + self.0[1] as f64) * TWO_64 + self.0[0] as f64
    }
}

impl core::fmt::Display for BigCount {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        if *self == Self::ZERO {
            return formatter.write_str("0");
        }
        let mut limbs = self.0;
        let mut digits = Vec::new();
        while limbs != [0; 3] {
            let mut remainder = 0u128;
            for limb in limbs.iter_mut().rev() {
                let value = (remainder << 64) | u128::from(*limb);
                *limb = u64::try_from(value / 10).unwrap();
                remainder = value % 10;
            }
            digits.push(char::from(b'0' + u8::try_from(remainder).unwrap()));
        }
        for digit in digits.iter().rev() {
            formatter.write_fmt(format_args!("{digit}"))?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct CoverageNodeKey {
    level: u8,
    children: [u32; 8],
}

struct CoverageMdd {
    nodes: Vec<CoverageNodeKey>,
    unique: HashMap<CoverageNodeKey, u32>,
    node_limit: usize,
}

impl CoverageMdd {
    const FALSE: u32 = 0;
    const TRUE: u32 = 1;

    fn new(node_limit: usize) -> Self {
        let terminal = CoverageNodeKey {
            level: 53,
            children: [0; 8],
        };
        Self {
            nodes: vec![terminal, terminal],
            unique: HashMap::new(),
            node_limit,
        }
    }

    fn contains(&self, mut node: u32, digits: &[u32; 53]) -> bool {
        for (level, &digit) in digits.iter().enumerate() {
            if node == Self::FALSE {
                return false;
            }
            assert_ne!(node, Self::TRUE);
            let entry = self.nodes[usize::try_from(node).unwrap()];
            assert_eq!(usize::from(entry.level), level);
            node = entry.children[usize::try_from(digit).unwrap()];
        }
        node == Self::TRUE
    }

    fn add_box(&mut self, root: u32, minimum: &[u32; 53]) -> Result<u32, ()> {
        fn add(
            mdd: &mut CoverageMdd,
            node: u32,
            level: usize,
            minimum: &[u32; 53],
            memo: &mut HashMap<(u32, usize), u32>,
        ) -> Result<u32, ()> {
            if node == CoverageMdd::TRUE {
                return Ok(node);
            }
            if level == 53 {
                return Ok(CoverageMdd::TRUE);
            }
            if let Some(&known) = memo.get(&(node, level)) {
                return Ok(known);
            }
            let mut children = if node == CoverageMdd::FALSE {
                [CoverageMdd::FALSE; 8]
            } else {
                let entry = mdd.nodes[usize::try_from(node).unwrap()];
                assert_eq!(usize::from(entry.level), level);
                entry.children
            };
            for digit in minimum[level]..=7 {
                let digit = usize::try_from(digit).unwrap();
                children[digit] = add(mdd, children[digit], level + 1, minimum, memo)?;
            }
            let key = CoverageNodeKey {
                level: u8::try_from(level).unwrap(),
                children,
            };
            let result = if let Some(&known) = mdd.unique.get(&key) {
                known
            } else {
                if mdd.nodes.len() >= mdd.node_limit {
                    return Err(());
                }
                let id = u32::try_from(mdd.nodes.len()).unwrap();
                mdd.nodes.push(key);
                mdd.unique.insert(key, id);
                id
            };
            memo.insert((node, level), result);
            Ok(result)
        }

        add(self, root, 0, minimum, &mut HashMap::new())
    }

    fn fixed_sum_count(&self, root: u32, target_sum: usize) -> BigCount {
        fn count(
            mdd: &CoverageMdd,
            node: u32,
            level: usize,
            remaining: usize,
            memo: &mut HashMap<(u32, usize), BigCount>,
        ) -> BigCount {
            if node == CoverageMdd::FALSE {
                return BigCount::ZERO;
            }
            if level == 53 {
                return if node == CoverageMdd::TRUE && remaining == 0 {
                    BigCount::ONE
                } else {
                    BigCount::ZERO
                };
            }
            if let Some(&known) = memo.get(&(node, remaining)) {
                return known;
            }
            assert_ne!(node, CoverageMdd::TRUE);
            let entry = mdd.nodes[usize::try_from(node).unwrap()];
            assert_eq!(usize::from(entry.level), level);
            let mut result = BigCount::ZERO;
            for digit in 0..=7usize.min(remaining) {
                result.add_assign(count(
                    mdd,
                    entry.children[digit],
                    level + 1,
                    remaining - digit,
                    memo,
                ));
            }
            memo.insert((node, remaining), result);
            result
        }

        count(self, root, 0, target_sum, &mut HashMap::new())
    }
}

fn fixed_sum_vector_count(digits: usize, target_sum: usize) -> BigCount {
    let mut counts = vec![BigCount::ZERO; target_sum + 1];
    counts[0] = BigCount::ONE;
    for _ in 0..digits {
        let mut next = vec![BigCount::ZERO; target_sum + 1];
        for (sum, &count) in counts.iter().enumerate() {
            for digit in 0..=7usize.min(target_sum - sum) {
                next[sum + digit].add_assign(count);
            }
        }
        counts = next;
    }
    counts[target_sum]
}

fn fixed_sum_box_count(minimum: &[u32; 53], target_sum: usize) -> BigCount {
    let minimum_sum = minimum.iter().map(|&digit| digit as usize).sum::<usize>();
    if minimum_sum > target_sum {
        return BigCount::ZERO;
    }
    let remaining = target_sum - minimum_sum;
    let mut counts = vec![BigCount::ZERO; remaining + 1];
    counts[0] = BigCount::ONE;
    for &minimum_digit in minimum {
        let maximum_extra = usize::try_from(7 - minimum_digit).unwrap();
        let mut next = vec![BigCount::ZERO; remaining + 1];
        for (sum, &count) in counts.iter().enumerate() {
            for extra in 0..=maximum_extra.min(remaining - sum) {
                next[sum + extra].add_assign(count);
            }
        }
        counts = next;
    }
    counts[remaining]
}

fn big_count_less(left: BigCount, right: BigCount) -> bool {
    (left.0[2], left.0[1], left.0[0]) < (right.0[2], right.0[1], right.0[0])
}

fn verify_coverage_mdd_small_model() {
    const FIXED_SUFFIX_SUM: usize = 50 * 7;
    const FREE_SUM: usize = 10;
    let prefixes = [[1, 4, 2], [3, 0, 5], [0, 6, 1]];
    let boxes = prefixes.map(|prefix| {
        let mut minimum = [7u32; 53];
        minimum[..3].copy_from_slice(&prefix);
        minimum
    });
    let mut mdd = CoverageMdd::new(100_000);
    let mut root = CoverageMdd::FALSE;
    for minimum in &boxes {
        root = mdd.add_box(root, minimum).unwrap();
    }
    let mut brute_count = 0u64;
    for first in 0..=7u32 {
        for second in 0..=7u32 {
            for third in 0..=7u32 {
                let mut point = [7u32; 53];
                point[..3].copy_from_slice(&[first, second, third]);
                let brute = boxes
                    .iter()
                    .any(|minimum| (0..53).all(|chain| minimum[chain] <= point[chain]));
                assert_eq!(mdd.contains(root, &point), brute);
                if brute && usize::try_from(first + second + third).unwrap() == FREE_SUM {
                    brute_count += 1;
                }
            }
        }
    }
    assert_eq!(
        mdd.fixed_sum_count(root, FIXED_SUFFIX_SUM + FREE_SUM),
        BigCount([brute_count, 0, 0])
    );
}

fn take_first_source(words: &mut [u64]) -> Option<usize> {
    let source = first_source(words)?;
    words[source / 64] &= words[source / 64] - 1;
    Some(source)
}

#[cfg(any())]
fn two_source_cover(pool: &[[u32; 53]], target: &[u32; 53]) -> Option<[usize; 2]> {
    let selected = TwoSourceIndex::new(pool.to_vec()).minimum_at_most_two(target)?;
    (selected.len() == 2).then(|| [selected[0], selected[1]])
}

fn verify_expanded_midpoint_pool(
    key: &SigningKey,
    public_key: &[u8; 2 * NODE_BYTES],
    signer: &mut Signer,
) {
    const POSITION_LIMIT: u32 = 300_000;
    const TARGET_ITERATION: u32 = 3_281;
    const TARGET_KIND: u8 = 2;
    const TARGET_OCCURRENCE: u64 = 64;
    const TARGET_BIT: u8 = 20;

    let positions = scheme::fixture_positions(POSITION_LIMIT);
    let top_leaf = positions[0] >> 16;
    let target_position = positions[TARGET_ITERATION as usize];
    assert_eq!(target_position >> 16, top_leaf);
    let honest_target = Record::sign(
        key,
        Candidate {
            number: TARGET_ITERATION,
            position: target_position,
        },
    );
    let top_path = &honest_target.signature[SIGNATURE_BYTES - TOP_PATH_BYTES..];
    let ((target, target_middle), target_site_count) = fault::count(1, TARGET_KIND, || {
        fault::transient(1, TARGET_KIND, TARGET_OCCURRENCE, TARGET_BIT, || {
            device_signature_with_middle_tree(signer, &honest_target)
        })
    });
    assert_eq!(target_site_count, 128);
    assert!(verify(public_key, &honest_target.message, &target[..]));
    let target_message = scheme::reconstruct_middle_message(
        public_key,
        target_position,
        &target_middle.leaves,
        &target_middle.path,
        Some((TARGET_OCCURRENCE, TARGET_BIT)),
    );
    let (target_prefix_message, target_leaf) = scheme::middle_message_from_prefix(
        public_key,
        &honest_target.message,
        &target[..AFTER_MIDDLE_LAYER],
        Some((TARGET_OCCURRENCE, TARGET_BIT)),
    );
    assert_eq!(target_leaf, top_leaf);
    assert_eq!(target_prefix_message, target_message);
    assert_eq!(fault::take_top_message(), target_message);
    let target_top = scheme::top_wots(public_key, &honest_target.message, &target[..]);
    assert_eq!(target_top.message.0, target_message);

    let same_top: Vec<Candidate> = positions
        .into_iter()
        .enumerate()
        .filter_map(|(number, position)| {
            (position >> 16 == top_leaf && number as u32 != TARGET_ITERATION).then_some(Candidate {
                number: number as u32,
                position,
            })
        })
        .collect();
    assert!(same_top.len() >= 320);
    let schedules = (0..160u8)
        .map(|bit| (2u8, bit))
        .chain((0..160u8).map(|bit| (1u8, bit)));
    let mut discovered = Vec::with_capacity(320);
    let mut messages = HashSet::with_capacity(320);
    let mut target_message_matches = 0;
    for (index, ((kind, bit), candidate)) in schedules.zip(same_top).enumerate() {
        let (prefix, count) = fault::count(1, kind, || {
            fault::transient(1, kind, 64, bit, || {
                middle_discovery(signer, candidate.number, candidate.position, top_path)
            })
        });
        assert_eq!(count, 128);
        assert_eq!(prefix.len(), AFTER_MIDDLE_LAYER);
        let h_fault = (kind == 2).then_some((64, bit));
        let (message, leaf) = scheme::middle_message_from_prefix(
            public_key,
            &fixture::message(candidate.number),
            &prefix,
            h_fault,
        );
        assert_eq!(leaf, top_leaf);
        if message == target_message {
            target_message_matches += 1;
            continue;
        }
        assert!(messages.insert(message));
        let (counter, digits, counter_probes) = scheme::top_digits(public_key, top_leaf, message);
        discovered.push(DiscoveredTopWots {
            candidate,
            kind,
            occurrence: 64,
            bit,
            message,
            counter,
            digits,
            counter_probes,
        });
        if (index + 1) % 32 == 0 {
            eprintln!("discovered {} of 320 midpoint schedules", index + 1);
        }
    }

    let pool_digits: Vec<_> = discovered.iter().map(|entry| entry.digits).collect();
    eprintln!("searching the 320-entry exact cover");
    let solution = minimum_cover(
        &pool_digits,
        &target_top.digits,
        &vec![1; pool_digits.len()],
        5,
    );
    let selected = solution.sources;
    assert_eq!(solution.faults, selected.len() as u16);
    let mut selected_minimum = [u32::MAX; 53];
    let mut selected_values = [[0; NODE_BYTES]; 53];
    let mut invalid_selected = 0;
    for &index in &selected {
        let source = &discovered[index];
        let ((signature, middle), count) = fault::count(1, source.kind, || {
            fault::transient(1, source.kind, source.occurrence, source.bit, || {
                device_signature_for_iteration_with_middle_tree(
                    signer,
                    source.candidate.number,
                    source.candidate.position,
                    top_path,
                )
            })
        });
        assert_eq!(count, 128);
        let h_fault = (source.kind == 2).then_some((source.occurrence, source.bit));
        let message = scheme::reconstruct_middle_message(
            public_key,
            source.candidate.position,
            &middle.leaves,
            &middle.path,
            h_fault,
        );
        let (prefix_message, leaf) = scheme::middle_message_from_prefix(
            public_key,
            &fixture::message(source.candidate.number),
            &signature[..AFTER_MIDDLE_LAYER],
            h_fault,
        );
        assert_eq!(leaf, top_leaf);
        assert_eq!(prefix_message, message);
        assert_eq!(message, source.message);
        assert!(scheme::top_only_valid(
            public_key,
            top_leaf,
            message,
            &signature[..]
        ));
        invalid_selected += usize::from(!verify(
            public_key,
            &fixture::message(source.candidate.number),
            &signature[..],
        ));
        let top = scheme::top_wots_for_message(public_key, top_leaf, message, &signature[..]);
        assert_eq!(top.counter, source.counter);
        assert_eq!(top.digits, source.digits);
        assert!(top.smallest_counters);
        update_top_pool(
            &signature,
            &source.digits,
            &mut selected_minimum,
            &mut selected_values,
        );
    }
    assert!((0..53).all(|chain| selected_minimum[chain] <= target_top.digits[chain]));

    let target_prefix = fault::transient(1, TARGET_KIND, TARGET_OCCURRENCE, TARGET_BIT, || {
        streamed_prefix(
            signer,
            TARGET_ITERATION,
            &honest_target.message,
            top_path,
            top_leaf,
            2,
            false,
        )
    });
    assert_eq!(target_prefix, target[..AFTER_MIDDLE_LAYER]);
    let mut forged = [0; SIGNATURE_BYTES];
    forged[..AFTER_MIDDLE_LAYER].copy_from_slice(&target_prefix);
    forged[AFTER_MIDDLE_LAYER..AFTER_MIDDLE_LAYER + 4].copy_from_slice(&target_top.counter);
    let pk_seed: &[u8; NODE_BYTES] = public_key[..NODE_BYTES].try_into().unwrap();
    let mut at = AFTER_MIDDLE_LAYER + 4;
    for chain in 0..53 {
        let value = scheme::advance_top_chain(
            pk_seed,
            top_leaf,
            chain,
            selected_values[chain],
            selected_minimum[chain],
            target_top.digits[chain],
        );
        forged[at..at + NODE_BYTES].copy_from_slice(&value);
        at += NODE_BYTES;
    }
    forged[AFTER_TOP_WOTS..].copy_from_slice(&target[AFTER_TOP_WOTS..]);
    assert!(verify(public_key, &honest_target.message, &forged));
    assert_eq!(forged, *target);

    let selected_labels = selected
        .iter()
        .map(|&index| {
            let source = &discovered[index];
            format!(
                "{{\"kind\":{},\"occurrence\":{},\"bit\":{},\"iteration\":{}}}",
                source.kind, source.occurrence, source.bit, source.candidate.number
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let counter_probes: u64 = discovered.iter().map(|entry| entry.counter_probes).sum();
    let position_screening_computations = discovered
        .iter()
        .map(|entry| entry.candidate.number)
        .max()
        .unwrap()
        + 1;
    let attack_start_calls =
        position_screening_computations + u32::try_from(selected.len()).unwrap() + 1;
    let attack_fault_attempts = 320 + selected.len() + 1;
    println!(
        "{{\n  \"attack_fault_attempts\": {},\n  \"attack_start_calls\": {},\n  \
         \"covering_transcripts\": {},\n  \"discovery_device_payload_bytes_per_schedule\": {},\n  \
         \"discovery_fault_attempts\": 320,\n  \"discovery_fill_tag_bytes_per_schedule\": 64,\n  \
         \"discovery_leaf_page_bytes_per_schedule\": 0,\n  \"discovery_prefix_bytes\": {},\n  \
         \"discovery_schedules\": 320,\n  \"discovery_selector_bytes_per_schedule\": 2,\n  \
         \"discovery_top_wots_bytes_per_schedule\": 0,\n  \
         \"exact_minimum_within_enumerated_pool\": true,\n  \"forgery_verified\": true,\n  \
         \"invalid_selected_transcripts\": {},\n  \
         \"minimum_forgery_composition_faulted_operations\": {},\n  \
         \"position_screening_apdu_calls_exercised\": false,\n  \
         \"position_screening_computations\": {},\n  \"public_counter_probes\": {},\n  \
         \"retained_distinct_top_messages\": {},\n  \"selected\": [{}],\n  \
         \"selected_replay_calls\": {},\n  \"selected_replay_top_wots_bytes_per_call\": {},\n  \
         \"target_fault\": {{\"kind\":{},\"occurrence\":{},\"bit\":{},\"iteration\":{}}},\n  \
         \"target_fault_attempts\": 1,\n  \"target_message_matches_excluded\": {},\n  \
         \"target_prefix_bytes\": {},\n  \"unique_discovery_messages\": 320\n}}",
        attack_fault_attempts,
        attack_start_calls,
        selected.len(),
        AFTER_MIDDLE_LAYER + 64 + 2,
        AFTER_MIDDLE_LAYER,
        invalid_selected,
        selected.len() + 1,
        position_screening_computations,
        counter_probes,
        discovered.len(),
        selected_labels,
        selected.len(),
        WOTS_BYTES,
        TARGET_KIND,
        TARGET_OCCURRENCE,
        TARGET_BIT,
        TARGET_ITERATION,
        target_message_matches,
        AFTER_MIDDLE_LAYER,
    );
}

fn verify_endpoint_pool(
    key: &SigningKey,
    public_key: &[u8; 2 * NODE_BYTES],
    signer: &mut Signer,
    expanded: bool,
) {
    const TARGET_ITERATION: u32 = 3_281;
    const TARGET_KIND: u8 = 2;
    const TARGET_OCCURRENCE: u64 = 64;
    const TARGET_BIT: u8 = 20;
    let bits: Vec<u8> = if expanded {
        (0..160).collect()
    } else {
        vec![0, 40, 80, 120, 159]
    };
    let mut schedules = Vec::with_capacity(4 * bits.len());
    for occurrence in [0u64, 127] {
        for kind in [2u8, 1] {
            for &bit in &bits {
                schedules.push((kind, occurrence, bit));
            }
        }
    }
    let schedule_count = schedules.len();
    let positions = scheme::fixture_positions(if expanded { 400_000 } else { 20_000 });
    let top_leaf = positions[0] >> 16;
    let target_position = positions[TARGET_ITERATION as usize];
    assert_eq!(target_position >> 16, top_leaf);
    let honest_target = Record::sign(
        key,
        Candidate {
            number: TARGET_ITERATION,
            position: target_position,
        },
    );
    let honest_top = scheme::top_wots(
        public_key,
        &honest_target.message,
        &honest_target.signature[..],
    );
    let top_path = &honest_target.signature[SIGNATURE_BYTES - TOP_PATH_BYTES..];
    let ((target, target_middle), target_count) = fault::count(1, TARGET_KIND, || {
        fault::transient(1, TARGET_KIND, TARGET_OCCURRENCE, TARGET_BIT, || {
            device_signature_with_middle_tree(signer, &honest_target)
        })
    });
    assert_eq!(target_count, 128);
    let target_message = scheme::reconstruct_middle_message(
        public_key,
        target_position,
        &target_middle.leaves,
        &target_middle.path,
        Some((TARGET_OCCURRENCE, TARGET_BIT)),
    );
    assert_eq!(fault::take_top_message(), target_message);
    let target_top = scheme::top_wots(public_key, &honest_target.message, &target[..]);
    assert_eq!(target_top.message.0, target_message);

    let candidates: Vec<_> = positions
        .into_iter()
        .enumerate()
        .filter_map(|(number, position)| {
            (position >> 16 == top_leaf && number as u32 != TARGET_ITERATION).then_some(Candidate {
                number: number as u32,
                position,
            })
        })
        .take(schedule_count)
        .collect();
    assert_eq!(candidates.len(), schedule_count);
    let position_screening_computations = candidates.last().unwrap().number + 1;
    let mut discovered = Vec::with_capacity(schedule_count);
    let mut messages = HashMap::with_capacity(schedule_count);
    let mut duplicate_messages = 0;
    let mut duplicate_labels = Vec::new();
    for (schedule_index, ((kind, occurrence, bit), candidate)) in
        schedules.into_iter().zip(candidates).enumerate()
    {
        let (prefix, count) = fault::count(1, kind, || {
            fault::transient(1, kind, occurrence, bit, || {
                middle_discovery(signer, candidate.number, candidate.position, top_path)
            })
        });
        assert_eq!(count, 128);
        let (message, leaf) = scheme::middle_message_from_prefix_with_fault(
            public_key,
            &fixture::message(candidate.number),
            &prefix,
            Some((kind, occurrence, bit)),
        );
        assert_eq!(leaf, top_leaf);
        assert_ne!(message, honest_top.message.0);
        assert_ne!(message, target_message);
        if let Some(previous) = messages.insert(message, (kind, occurrence, bit, candidate.number))
        {
            duplicate_messages += 1;
            duplicate_labels.push((previous, (kind, occurrence, bit, candidate.number)));
            eprintln!(
                "duplicate endpoint message: previous={previous:?}, current={:?}",
                (kind, occurrence, bit, candidate.number)
            );
            continue;
        }
        let (counter, digits, counter_probes) = scheme::top_digits(public_key, top_leaf, message);
        discovered.push(DiscoveredTopWots {
            candidate,
            kind,
            occurrence,
            bit,
            message,
            counter,
            digits,
            counter_probes,
        });
        if expanded && (schedule_index + 1) % 64 == 0 {
            eprintln!(
                "discovered {} of {schedule_count} endpoint schedules",
                schedule_index + 1
            );
        }
    }
    if expanded {
        assert_eq!(
            duplicate_labels,
            vec![
                ((1, 0, 40, 93_859), (1, 127, 40, 242_496)),
                ((1, 0, 93, 116_718), (1, 127, 93, 273_265)),
            ]
        );
    } else {
        assert!(duplicate_labels.is_empty());
    }
    let pool_digits: Vec<_> = discovered.iter().map(|entry| entry.digits).collect();
    let solution = minimum_cover(
        &pool_digits,
        &target_top.digits,
        &vec![1; pool_digits.len()],
        if expanded { 4 } else { pool_digits.len() },
    );
    let selected = solution.sources;
    assert_eq!(solution.faults, selected.len() as u16);
    let mut selected_minimum = [u32::MAX; 53];
    let mut selected_values = [[0; NODE_BYTES]; 53];
    let mut invalid_selected = 0;
    for &index in &selected {
        let source = &discovered[index];
        let (signature, count) = fault::count(1, source.kind, || {
            fault::transient(1, source.kind, source.occurrence, source.bit, || {
                device_signature_for_iteration_with_middle_tree(
                    signer,
                    source.candidate.number,
                    source.candidate.position,
                    top_path,
                )
                .0
            })
        });
        assert_eq!(count, 128);
        let captured = fault::take_top_message();
        let (message, leaf) = scheme::middle_message_from_prefix_with_fault(
            public_key,
            &fixture::message(source.candidate.number),
            &signature[..AFTER_MIDDLE_LAYER],
            Some((source.kind, source.occurrence, source.bit)),
        );
        assert_eq!(leaf, top_leaf);
        assert_eq!(message, captured);
        assert_eq!(message, source.message);
        assert!(scheme::top_only_valid(
            public_key,
            top_leaf,
            message,
            &signature[..]
        ));
        invalid_selected += usize::from(!verify(
            public_key,
            &fixture::message(source.candidate.number),
            &signature[..],
        ));
        let top = scheme::top_wots_for_message(public_key, top_leaf, message, &signature[..]);
        assert_eq!(top.counter, source.counter);
        assert_eq!(top.digits, source.digits);
        update_top_pool(
            &signature,
            &source.digits,
            &mut selected_minimum,
            &mut selected_values,
        );
    }
    let target_prefix = fault::transient(1, TARGET_KIND, TARGET_OCCURRENCE, TARGET_BIT, || {
        streamed_prefix(
            signer,
            TARGET_ITERATION,
            &honest_target.message,
            top_path,
            top_leaf,
            2,
            false,
        )
    });
    let mut forged = [0; SIGNATURE_BYTES];
    forged[..AFTER_MIDDLE_LAYER].copy_from_slice(&target_prefix);
    forged[AFTER_MIDDLE_LAYER..AFTER_MIDDLE_LAYER + 4].copy_from_slice(&target_top.counter);
    let pk_seed: &[u8; NODE_BYTES] = public_key[..NODE_BYTES].try_into().unwrap();
    let mut at = AFTER_MIDDLE_LAYER + 4;
    for chain in 0..53 {
        let value = scheme::advance_top_chain(
            pk_seed,
            top_leaf,
            chain,
            selected_values[chain],
            selected_minimum[chain],
            target_top.digits[chain],
        );
        forged[at..at + NODE_BYTES].copy_from_slice(&value);
        at += NODE_BYTES;
    }
    forged[AFTER_TOP_WOTS..].copy_from_slice(&target[AFTER_TOP_WOTS..]);
    assert_eq!(forged, *target);
    assert!(verify(public_key, &honest_target.message, &forged));

    let labels = selected
        .iter()
        .map(|&index| {
            let source = &discovered[index];
            format!(
                "{{\"kind\":{},\"occurrence\":{},\"bit\":{},\"iteration\":{}}}",
                source.kind, source.occurrence, source.bit, source.candidate.number
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let counter_probes: u64 = discovered.iter().map(|entry| entry.counter_probes).sum();
    let attack_start_calls =
        position_screening_computations + u32::try_from(selected.len()).unwrap() + 1;
    println!(
        "{{\n  \"attack_start_calls\": {},\n  \"covering_transcripts\": {},\n  \
         \"discovery_fault_attempts\": {},\n  \"duplicate_internal_messages\": {},\n  \
         \"endpoint_schedules\": {},\n  \
         \"expanded_all_bits\": {},\n  \"exact_minimum_within_enumerated_pool\": true,\n  \
         \"forgery_verified\": true,\n  \"invalid_selected_transcripts\": {},\n  \
         \"position_screening_apdu_calls_exercised\": false,\n  \
         \"position_screening_computations\": {},\n  \"public_counter_probes\": {},\n  \
         \"selected\": [{}],\n  \"selected_replay_calls\": {},\n  \
         \"target_fault\": {{\"kind\":{},\"occurrence\":{},\"bit\":{},\"iteration\":{}}},\n  \
         \"total_attack_fault_attempts\": {},\n  \"unique_changed_messages\": {}\n}}",
        attack_start_calls,
        selected.len(),
        schedule_count,
        duplicate_messages,
        schedule_count,
        expanded,
        invalid_selected,
        position_screening_computations,
        counter_probes,
        labels,
        selected.len(),
        TARGET_KIND,
        TARGET_OCCURRENCE,
        TARGET_BIT,
        TARGET_ITERATION,
        schedule_count + selected.len() + 1,
        discovered.len(),
    );
}

// Kept out of the build so the corrected trace below can be compared with the first prototype.
// The prototype completed target signatures before selection and must not support an attack claim.
#[cfg(any())]
fn verify_multi_target_two_source_search_draft(
    key: &SigningKey,
    public_key: &[u8; 2 * NODE_BYTES],
    signer: &mut Signer,
) {
    const TARGET_ITERATION: u32 = 3_281;
    const ENDPOINT_SCHEDULES: usize = 640;
    let positions = scheme::fixture_positions(400_000);
    let top_leaf = positions[0] >> 16;
    let target_position = positions[TARGET_ITERATION as usize];
    assert_eq!(target_position >> 16, top_leaf);
    let honest_target = Record::sign(
        key,
        Candidate {
            number: TARGET_ITERATION,
            position: target_position,
        },
    );
    let top_path = &honest_target.signature[SIGNATURE_BYTES - TOP_PATH_BYTES..];
    let (honest_device, honest_middle) = device_signature_for_iteration_with_middle_tree(
        signer,
        TARGET_ITERATION,
        target_position,
        top_path,
    );
    assert_eq!(honest_device, honest_target.signature);

    let mut schedules = Vec::with_capacity(ENDPOINT_SCHEDULES);
    for occurrence in [0u64, 127] {
        for kind in [2u8, 1] {
            for bit in 0..160u8 {
                schedules.push((kind, occurrence, bit));
            }
        }
    }
    let candidates: Vec<_> = positions
        .iter()
        .copied()
        .enumerate()
        .filter_map(|(number, position)| {
            (position >> 16 == top_leaf && number as u32 != TARGET_ITERATION).then_some(Candidate {
                number: number as u32,
                position,
            })
        })
        .take(ENDPOINT_SCHEDULES)
        .collect();
    assert_eq!(candidates.len(), ENDPOINT_SCHEDULES);
    let position_screening_computations = candidates.last().unwrap().number + 1;
    let mut discovered = Vec::with_capacity(ENDPOINT_SCHEDULES);
    let mut source_messages = HashSet::with_capacity(ENDPOINT_SCHEDULES);
    let mut duplicate_source_messages = 0;
    for (schedule_index, ((kind, occurrence, bit), candidate)) in
        schedules.into_iter().zip(candidates).enumerate()
    {
        let (prefix, count) = fault::count(1, kind, || {
            fault::transient(1, kind, occurrence, bit, || {
                middle_discovery(signer, candidate.number, candidate.position, top_path)
            })
        });
        assert_eq!(count, 128);
        let (message, leaf) = scheme::middle_message_from_prefix_with_fault(
            public_key,
            &fixture::message(candidate.number),
            &prefix,
            Some((kind, occurrence, bit)),
        );
        assert_eq!(leaf, top_leaf);
        if !source_messages.insert(message) {
            duplicate_source_messages += 1;
            continue;
        }
        let (counter, digits, counter_probes) = scheme::top_digits(public_key, top_leaf, message);
        discovered.push(DiscoveredTopWots {
            candidate,
            kind,
            occurrence,
            bit,
            message,
            counter,
            digits,
            counter_probes,
        });
        if (schedule_index + 1) % 64 == 0 {
            eprintln!(
                "discovered {} of {ENDPOINT_SCHEDULES} endpoint sources",
                schedule_index + 1
            );
        }
    }
    assert_eq!(discovered.len(), 638);
    assert_eq!(duplicate_source_messages, 2);
    let pool_digits: Vec<_> = discovered.iter().map(|entry| entry.digits).collect();

    for (kind, occurrence, bit) in [
        (2, 0, 0),
        (2, 64, 79),
        (2, 127, 159),
        (1, 0, 0),
        (1, 64, 79),
        (1, 127, 159),
    ] {
        let ((signature, middle), count) = fault::count(1, kind, || {
            fault::transient(1, kind, occurrence, bit, || {
                device_signature_with_middle_tree(signer, &honest_target)
            })
        });
        assert_eq!(count, 128);
        let captured = fault::take_top_message();
        let public = scheme::reconstruct_middle_message_with_fault(
            public_key,
            target_position,
            &honest_middle.leaves,
            &honest_middle.path,
            Some((kind, occurrence, bit)),
        );
        assert_eq!(public, captured);
        let replayed = scheme::reconstruct_middle_message_with_fault(
            public_key,
            target_position,
            &middle.leaves,
            &middle.path,
            (kind == 2).then_some((kind, occurrence, bit)),
        );
        assert_eq!(replayed, captured);
        let top = scheme::top_wots(public_key, &honest_target.message, &signature[..]);
        assert_eq!(top.message.0, captured);
    }

    let mut targets_screened = 0u32;
    let mut unique_target_messages = HashSet::with_capacity(128 * 160 * 2);
    let mut target_counter_probes = 0u64;
    let mut invalid_two_source_candidates = 0u32;
    for kind in [2u8, 1] {
        for occurrence in 0..128u64 {
            for bit in 0..160u8 {
                let message = scheme::reconstruct_middle_message_with_fault(
                    public_key,
                    target_position,
                    &honest_middle.leaves,
                    &honest_middle.path,
                    Some((kind, occurrence, bit)),
                );
                if source_messages.contains(&message) || !unique_target_messages.insert(message) {
                    continue;
                }
                targets_screened += 1;
                let (counter, digits, probes) = scheme::top_digits(public_key, top_leaf, message);
                target_counter_probes += probes;
                let Some(selected) = two_source_cover(&pool_digits, &digits) else {
                    continue;
                };

                let ((target, target_middle), count) = fault::count(1, kind, || {
                    fault::transient(1, kind, occurrence, bit, || {
                        device_signature_with_middle_tree(signer, &honest_target)
                    })
                });
                assert_eq!(count, 128);
                let captured = fault::take_top_message();
                assert_eq!(captured, message);
                let replayed = scheme::reconstruct_middle_message_with_fault(
                    public_key,
                    target_position,
                    &target_middle.leaves,
                    &target_middle.path,
                    (kind == 2).then_some((kind, occurrence, bit)),
                );
                assert_eq!(replayed, message);
                let target_top = scheme::top_wots(public_key, &honest_target.message, &target[..]);
                assert_eq!(target_top.message.0, message);
                assert_eq!(target_top.counter, counter);
                assert_eq!(target_top.digits, digits);
                if !verify(public_key, &honest_target.message, &target[..]) {
                    invalid_two_source_candidates += 1;
                    continue;
                }

                let mut selected_minimum = [u32::MAX; 53];
                let mut selected_values = [[0; NODE_BYTES]; 53];
                let mut invalid_sources = 0;
                for &index in &selected {
                    let source = &discovered[index];
                    let (signature, count) = fault::count(1, source.kind, || {
                        fault::transient(1, source.kind, source.occurrence, source.bit, || {
                            device_signature_for_iteration_with_middle_tree(
                                signer,
                                source.candidate.number,
                                source.candidate.position,
                                top_path,
                            )
                            .0
                        })
                    });
                    assert_eq!(count, 128);
                    let source_message = fault::take_top_message();
                    assert_eq!(source_message, source.message);
                    let source_top = scheme::top_wots_for_message(
                        public_key,
                        top_leaf,
                        source_message,
                        &signature[..],
                    );
                    assert_eq!(source_top.counter, source.counter);
                    assert_eq!(source_top.digits, source.digits);
                    invalid_sources += usize::from(!verify(
                        public_key,
                        &fixture::message(source.candidate.number),
                        &signature[..],
                    ));
                    update_top_pool(
                        &signature,
                        &source.digits,
                        &mut selected_minimum,
                        &mut selected_values,
                    );
                }
                assert!((0..53).all(|chain| selected_minimum[chain] <= digits[chain]));

                let target_prefix = fault::transient(1, kind, occurrence, bit, || {
                    streamed_prefix(
                        signer,
                        TARGET_ITERATION,
                        &honest_target.message,
                        top_path,
                        top_leaf,
                        2,
                        false,
                    )
                });
                assert_eq!(target_prefix, target[..AFTER_MIDDLE_LAYER]);
                let mut forged = [0; SIGNATURE_BYTES];
                forged[..AFTER_MIDDLE_LAYER].copy_from_slice(&target_prefix);
                forged[AFTER_MIDDLE_LAYER..AFTER_MIDDLE_LAYER + 4].copy_from_slice(&counter);
                let pk_seed: &[u8; NODE_BYTES] = public_key[..NODE_BYTES].try_into().unwrap();
                let mut at = AFTER_MIDDLE_LAYER + 4;
                for chain in 0..53 {
                    let value = scheme::advance_top_chain(
                        pk_seed,
                        top_leaf,
                        chain,
                        selected_values[chain],
                        selected_minimum[chain],
                        digits[chain],
                    );
                    forged[at..at + NODE_BYTES].copy_from_slice(&value);
                    at += NODE_BYTES;
                }
                forged[AFTER_TOP_WOTS..].copy_from_slice(&target[AFTER_TOP_WOTS..]);
                assert_eq!(forged, *target);
                assert!(verify(public_key, &honest_target.message, &forged));

                let labels = selected
                    .iter()
                    .map(|&index| {
                        let source = &discovered[index];
                        format!(
                            "{{\"kind\":{},\"occurrence\":{},\"bit\":{},\"iteration\":{}}}",
                            source.kind, source.occurrence, source.bit, source.candidate.number
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(",");
                println!(
                    "{{\n  \"composition_faulted_operations\": 3,\n  \
                     \"endpoint_source_schedules\": {ENDPOINT_SCHEDULES},\n  \
                     \"forgery_verified\": true,\n  \"invalid_selected_sources\": {},\n  \
                     \"invalid_two_source_candidates_before_valid_target\": {},\n  \
                     \"position_screening_computations\": {},\n  \
                     \"public_target_counter_probes\": {},\n  \"selected\": [{}],\n  \
                     \"source_discovery_fault_attempts\": {ENDPOINT_SCHEDULES},\n  \
                     \"target_fault\": {{\"kind\":{},\"occurrence\":{},\"bit\":{},\"iteration\":{TARGET_ITERATION}}},\n  \
                     \"target_grid_order\": \"H then T; occurrence 0..127; bit 0..159\",\n  \
                     \"targets_screened_until_valid_cover\": {},\n  \
                     \"total_attack_fault_attempts\": {},\n  \
                     \"unique_source_messages\": {},\n  \"unique_target_messages\": {}\n}}",
                    invalid_sources,
                    invalid_two_source_candidates,
                    position_screening_computations,
                    target_counter_probes,
                    labels,
                    kind,
                    occurrence,
                    bit,
                    targets_screened,
                    ENDPOINT_SCHEDULES + selected.len() + 1,
                    discovered.len(),
                    unique_target_messages.len(),
                );
                return;
            }
        }
        eprintln!("screened all target schedules for kind {kind}");
    }
    panic!("no valid two-source target exists in the full H/T occurrence-bit grid")
}

fn verify_multi_target_two_source_search(
    key: &SigningKey,
    public_key: &[u8; 2 * NODE_BYTES],
    signer: &mut Signer,
    include_midpoint: bool,
) {
    const TARGET_ITERATION: u32 = 3_281;
    const ENDPOINT_SCHEDULES: usize = 640;
    const TARGET_SCHEDULES: usize = 2 * 128 * 160;

    let positions = scheme::fixture_positions(if include_midpoint { 700_000 } else { 400_000 });
    let top_leaf = positions[0] >> 16;
    let target_position = positions[TARGET_ITERATION as usize];
    assert_eq!(target_position >> 16, top_leaf);
    assert!(((target_position >> 8) & 0xff) < 128);
    let honest_target = Record::sign(
        key,
        Candidate {
            number: TARGET_ITERATION,
            position: target_position,
        },
    );
    let top_path = &honest_target.signature[SIGNATURE_BYTES - TOP_PATH_BYTES..];
    let base = positions
        .iter()
        .copied()
        .enumerate()
        .find_map(|(number, position)| {
            (position >> 16 == top_leaf
                && number as u32 != TARGET_ITERATION
                && ((position >> 8) & 0xff) < 128)
                .then_some(Candidate {
                    number: number as u32,
                    position,
                })
        })
        .unwrap();
    let public_middle = public_middle_tree_without_top_wots(signer, base, top_path);

    let mut schedules = Vec::with_capacity(if include_midpoint { 960 } else { 640 });
    for occurrence in [0u64, 127] {
        for kind in [2u8, 1] {
            for bit in 0..160u8 {
                schedules.push((kind, occurrence, bit));
            }
        }
    }
    if include_midpoint {
        for kind in [2u8, 1] {
            for bit in 0..160u8 {
                schedules.push((kind, 64, bit));
            }
        }
    }
    let source_schedule_count = schedules.len();
    let candidates: Vec<_> = positions
        .iter()
        .copied()
        .enumerate()
        .filter_map(|(number, position)| {
            (position >> 16 == top_leaf && number as u32 != TARGET_ITERATION).then_some(Candidate {
                number: number as u32,
                position,
            })
        })
        .take(source_schedule_count)
        .collect();
    assert_eq!(candidates.len(), source_schedule_count);
    let position_screening_computations = candidates.last().unwrap().number + 1;
    let mut discovered: Vec<DiscoveredTopWots> = Vec::with_capacity(source_schedule_count);
    let mut source_by_message: HashMap<[u8; NODE_BYTES], usize> =
        HashMap::with_capacity(source_schedule_count);
    let mut duplicate_source_messages = 0;
    let mut source_counter_probes = 0u64;
    for (schedule_index, ((kind, occurrence, bit), candidate)) in
        schedules.into_iter().zip(candidates).enumerate()
    {
        let (prefix, count) = fault::count(1, kind, || {
            fault::transient(1, kind, occurrence, bit, || {
                middle_discovery(signer, candidate.number, candidate.position, top_path)
            })
        });
        assert_eq!(count, 128);
        let (message, leaf) = scheme::middle_message_from_prefix_with_fault(
            public_key,
            &fixture::message(candidate.number),
            &prefix,
            Some((kind, occurrence, bit)),
        );
        assert_eq!(leaf, top_leaf);
        let (counter, digits, probes) = scheme::top_digits(public_key, top_leaf, message);
        source_counter_probes += probes;
        if let Some(&previous) = source_by_message.get(&message) {
            duplicate_source_messages += 1;
            assert_eq!(discovered[previous].counter, counter);
            assert_eq!(discovered[previous].digits, digits);
            continue;
        }
        source_by_message.insert(message, discovered.len());
        discovered.push(DiscoveredTopWots {
            candidate,
            kind,
            occurrence,
            bit,
            message,
            counter,
            digits,
            counter_probes: probes,
        });
        if (schedule_index + 1) % 64 == 0 {
            eprintln!(
                "discovered {} of {source_schedule_count} source schedules",
                schedule_index + 1
            );
        }
    }
    if include_midpoint {
        assert!(discovered.len() <= 958);
        assert!(duplicate_source_messages >= 2);
    } else {
        assert_eq!(discovered.len(), 638);
        assert_eq!(duplicate_source_messages, 2);
    }
    let index = TwoSourceIndex::new(discovered.iter().map(|entry| entry.digits).collect());

    let mut cardinality_counts = [0u32; 3];
    let mut valid_cardinality_counts = [0u32; 3];
    let mut digit_cache = HashMap::with_capacity(TARGET_SCHEDULES);
    let mut target_counter_probes = 0u64;
    let mut same_root_aliases = 0u32;
    let mut valid_same_root_aliases = 0u32;
    let mut same_root_splice = None;
    let mut novel_attack = None;
    for kind in [2u8, 1] {
        for occurrence in 0..128u64 {
            for bit in 0..160u8 {
                let message = scheme::reconstruct_middle_message_with_fault(
                    public_key,
                    target_position,
                    &public_middle.leaves,
                    &public_middle.path,
                    Some((kind, occurrence, bit)),
                );
                let (counter, digits) = if let Some(&(counter, digits)) = digit_cache.get(&message)
                {
                    (counter, digits)
                } else {
                    let (counter, digits, probes) =
                        scheme::top_digits(public_key, top_leaf, message);
                    target_counter_probes += probes;
                    digit_cache.insert(message, (counter, digits));
                    (counter, digits)
                };
                if let Some(&source) = source_by_message.get(&message) {
                    same_root_aliases += 1;
                    if target_prefix_can_verify(target_position, kind, occurrence) {
                        valid_same_root_aliases += 1;
                        if same_root_splice.is_none() {
                            same_root_splice = Some((
                                kind,
                                occurrence,
                                bit,
                                message,
                                counter,
                                digits,
                                vec![source],
                            ));
                        }
                    }
                    continue;
                }
                let selected = index.minimum_at_most_two(&digits);
                let bucket = selected.as_ref().map_or(2, |sources| sources.len() - 1);
                cardinality_counts[bucket] += 1;
                if !target_prefix_can_verify(target_position, kind, occurrence) {
                    continue;
                }
                valid_cardinality_counts[bucket] += 1;
                if let Some(sources) = selected {
                    let replace = novel_attack.as_ref().is_none_or(
                        |(_, _, _, _, _, _, current): &(
                            u8,
                            u64,
                            u8,
                            [u8; NODE_BYTES],
                            [u8; 4],
                            [u32; 53],
                            Vec<usize>,
                        )| sources.len() < current.len(),
                    );
                    if replace {
                        novel_attack =
                            Some((kind, occurrence, bit, message, counter, digits, sources));
                    }
                }
            }
        }
        eprintln!("screened all target schedules for kind {kind}");
    }
    assert_eq!(
        cardinality_counts.iter().sum::<u32>() + same_root_aliases,
        TARGET_SCHEDULES as u32
    );
    let novel_attack_found = novel_attack.is_some();
    let (kind, occurrence, bit, target_message, counter, target_digits, selected) = novel_attack
        .or(same_root_splice)
        .expect("no verifier-compatible splice target");

    let target_prefix = fault::transient(1, kind, occurrence, bit, || {
        streamed_prefix(
            signer,
            TARGET_ITERATION,
            &honest_target.message,
            top_path,
            top_leaf,
            2,
            false,
        )
    });
    let (verifier_message, verifier_leaf) = scheme::middle_message_from_prefix_with_fault(
        public_key,
        &honest_target.message,
        &target_prefix,
        None,
    );
    assert_eq!(verifier_leaf, top_leaf);
    assert_eq!(verifier_message, target_message);

    let mut selected_minimum = [u32::MAX; 53];
    let mut selected_values = [[0; NODE_BYTES]; 53];
    let mut invalid_sources = 0;
    for &source_index in &selected {
        let source = &discovered[source_index];
        let (signature, count) = fault::count(1, source.kind, || {
            fault::transient(1, source.kind, source.occurrence, source.bit, || {
                device_signature_for_iteration_with_middle_tree(
                    signer,
                    source.candidate.number,
                    source.candidate.position,
                    top_path,
                )
                .0
            })
        });
        assert_eq!(count, 128);
        let captured = fault::take_top_message();
        assert_eq!(captured, source.message);
        assert!(scheme::top_only_valid(
            public_key,
            top_leaf,
            captured,
            &signature[..]
        ));
        let top = scheme::top_wots_for_message(public_key, top_leaf, captured, &signature[..]);
        assert_eq!(top.counter, source.counter);
        assert_eq!(top.digits, source.digits);
        assert!(top.smallest_counters);
        invalid_sources += usize::from(!verify(
            public_key,
            &fixture::message(source.candidate.number),
            &signature[..],
        ));
        update_top_pool(
            &signature,
            &source.digits,
            &mut selected_minimum,
            &mut selected_values,
        );
    }
    assert!((0..53).all(|chain| selected_minimum[chain] <= target_digits[chain]));

    let mut forged = [0; SIGNATURE_BYTES];
    forged[..AFTER_MIDDLE_LAYER].copy_from_slice(&target_prefix);
    forged[AFTER_MIDDLE_LAYER..AFTER_MIDDLE_LAYER + 4].copy_from_slice(&counter);
    let pk_seed: &[u8; NODE_BYTES] = public_key[..NODE_BYTES].try_into().unwrap();
    let mut at = AFTER_MIDDLE_LAYER + 4;
    for chain in 0..53 {
        let value = scheme::advance_top_chain(
            pk_seed,
            top_leaf,
            chain,
            selected_values[chain],
            selected_minimum[chain],
            target_digits[chain],
        );
        forged[at..at + NODE_BYTES].copy_from_slice(&value);
        at += NODE_BYTES;
    }
    forged[AFTER_TOP_WOTS..].copy_from_slice(top_path);
    assert!(verify(public_key, &honest_target.message, &forged));

    let labels = selected
        .iter()
        .map(|&source_index| {
            let source = &discovered[source_index];
            format!(
                "{{\"kind\":{},\"occurrence\":{},\"bit\":{},\"iteration\":{}}}",
                source.kind, source.occurrence, source.bit, source.candidate.number
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    println!(
        "{{\n  \"demonstrated_attack_fault_attempts\": {},\n  \
         \"demonstrated_splice_composition_faulted_operations\": {},\n  \
         \"duplicate_source_messages\": {},\n  \
         \"endpoint_source_schedules\": {ENDPOINT_SCHEDULES},\n  \
         \"forgery_verified\": true,\n  \"full_target_grid_scanned\": true,\n  \
         \"included_midpoint_sources\": {},\n  \
         \"invalid_selected_sources\": {},\n  \
         \"novel_root_cover_found\": {},\n  \"novel_root_forgery_verified\": {},\n  \
         \"position_screening_computations\": {},\n  \
         \"public_base_released_top_wots_bytes\": 0,\n  \
         \"public_target_counter_probes\": {},\n  \"selected\": [{}],\n  \
         \"same_root_aliases\": {},\n  \"same_root_splice_forgery_verified\": {},\n  \
         \"source_counter_probes\": {},\n  \"source_schedules\": {},\n  \
         \"exploratory_source_fault_attempts\": {},\n  \
         \"novel_target_cardinality_counts\": {{\"one\":{},\"two\":{},\"greater_than_two_or_uncovered\":{}}},\n  \
         \"target_fault\": {{\"kind\":{},\"occurrence\":{},\"bit\":{},\"iteration\":{TARGET_ITERATION}}},\n  \
         \"target_grid_schedules\": {TARGET_SCHEDULES},\n  \
         \"total_experiment_fault_attempts\": {},\n  \
         \"unique_source_messages\": {},\n  \"unique_target_messages\": {},\n  \
         \"valid_novel_target_cardinality_counts\": {{\"one\":{},\"two\":{},\"greater_than_two_or_uncovered\":{}}},\n  \
         \"valid_same_root_aliases\": {}\n}}",
        selected.len() + 1,
        selected.len() + 1,
        duplicate_source_messages,
        include_midpoint,
        invalid_sources,
        novel_attack_found,
        novel_attack_found,
        position_screening_computations,
        target_counter_probes,
        labels,
        same_root_aliases,
        !novel_attack_found,
        source_counter_probes,
        source_schedule_count,
        source_schedule_count,
        cardinality_counts[0],
        cardinality_counts[1],
        cardinality_counts[2],
        kind,
        occurrence,
        bit,
        source_schedule_count + selected.len() + 1,
        discovered.len(),
        digit_cache.len(),
        valid_cardinality_counts[0],
        valid_cardinality_counts[1],
        valid_cardinality_counts[2],
        valid_same_root_aliases,
    );
}

fn verify_full_public_source_cover(
    key: &SigningKey,
    public_key: &[u8; 2 * NODE_BYTES],
    signer: &mut Signer,
) {
    const TARGET_ITERATION: u32 = 3_281;
    const PUBLIC_SOURCE_SCHEDULES: usize = 2 * 128 * 160;

    let positions = scheme::fixture_positions(20_000);
    let target_position = positions[TARGET_ITERATION as usize];
    let top_leaf = target_position >> 16;
    let mut target = Record::sign(
        key,
        Candidate {
            number: TARGET_ITERATION,
            position: target_position,
        },
    );
    let top_path: [u8; TOP_PATH_BYTES] = target.signature[SIGNATURE_BYTES - TOP_PATH_BYTES..]
        .try_into()
        .unwrap();
    target.signature.fill(0);
    assert!(target.signature.iter().all(|&byte| byte == 0));
    let candidates: Vec<_> = positions
        .iter()
        .copied()
        .enumerate()
        .filter_map(|(number, position)| {
            (position >> 16 == top_leaf
                && number as u32 != TARGET_ITERATION
                && ((position >> 8) & 0xff) < 128)
                .then_some(Candidate {
                    number: number as u32,
                    position,
                })
        })
        .take(2)
        .collect();
    assert_eq!(candidates.len(), 2);
    let public_middle = public_middle_tree_without_top_wots(signer, candidates[0], &top_path);
    let (sources, duplicate_source_roots, source_counter_probes) =
        derive_public_fault_sources(public_key, top_leaf, target_position, &public_middle);

    let index = TwoSourceIndex::new(sources.iter().map(|source| source.digits).collect());
    let mut targets_screened = 0u32;
    let mut chosen = None;
    let discovery_mode = std::env::var_os("BONSAI_DISCOVER_FULL_SOURCE").is_some();
    if discovery_mode {
        let mut first_by_digits: HashMap<[u32; 53], usize> = HashMap::with_capacity(sources.len());
        for (target_source, source) in sources.iter().enumerate() {
            if let Some(&other) = first_by_digits.get(&source.digits) {
                let target_occurrence = if source.kind == 2 {
                    source.site
                } else {
                    t_occurrence_for_leaf(target_position, u32::try_from(source.site).unwrap())
                };
                if target_prefix_can_verify(target_position, source.kind, target_occurrence) {
                    chosen = Some((target_source, target_occurrence, vec![other]));
                    break;
                }
                let other_source = &sources[other];
                let other_occurrence = if other_source.kind == 2 {
                    other_source.site
                } else {
                    t_occurrence_for_leaf(
                        target_position,
                        u32::try_from(other_source.site).unwrap(),
                    )
                };
                if target_prefix_can_verify(target_position, other_source.kind, other_occurrence) {
                    chosen = Some((other, other_occurrence, vec![target_source]));
                    break;
                }
            } else {
                first_by_digits.insert(source.digits, target_source);
            }
        }
    }

    if !discovery_mode {
        let fixed_target_source = sources
            .iter()
            .position(|source| source.kind == 1 && source.site == 127 && source.bit == 36)
            .unwrap();
        let fixed_target = &sources[fixed_target_source];
        let fixed_target_occurrence =
            t_occurrence_for_leaf(target_position, u32::try_from(fixed_target.site).unwrap());
        assert!(target_prefix_can_verify(
            target_position,
            fixed_target.kind,
            fixed_target_occurrence
        ));
        let fixed_selected = index
            .minimum_at_most_two_excluding(&fixed_target.digits, &[fixed_target_source])
            .expect("the fixed new-root target has no one- or two-source cover");
        assert_eq!(fixed_selected.len(), 2);
        assert_eq!(
            fixed_selected
                .iter()
                .map(|&source| (
                    sources[source].kind,
                    sources[source].site,
                    sources[source].bit
                ))
                .collect::<Vec<_>>(),
            vec![(2, 54, 58), (1, 74, 24)]
        );
        chosen = Some((fixed_target_source, fixed_target_occurrence, fixed_selected));
    }

    const PAIR_SAMPLES: usize = 5_000_000;
    const RETAINED_PAIRS: usize = 16_384;
    let mut retained = BinaryHeap::with_capacity(RETAINED_PAIRS + 1);
    let mut random = 0x9e37_79b9_7f4a_7c15u64;
    if chosen.is_none() {
        for _ in 0..PAIR_SAMPLES {
            random ^= random << 13;
            random ^= random >> 7;
            random ^= random << 17;
            let mut left = random as usize % sources.len();
            random ^= random << 13;
            random ^= random >> 7;
            random ^= random << 17;
            let mut right = random as usize % sources.len();
            if left == right {
                right = (right + 1) % sources.len();
            }
            if left > right {
                core::mem::swap(&mut left, &mut right);
            }
            let score = (0..53)
                .map(|chain| sources[left].digits[chain].min(sources[right].digits[chain]))
                .sum::<u32>();
            let entry = (score, left, right);
            if retained.len() < RETAINED_PAIRS {
                retained.push(entry);
            } else if entry < *retained.peek().unwrap() {
                retained.pop();
                retained.push(entry);
            }
        }
    }

    let mut pairs_tested = 0u32;
    let mut tested_pairs = HashSet::with_capacity(retained.len());
    for (_, left, right) in retained.into_sorted_vec() {
        if chosen.is_some() || !tested_pairs.insert((left, right)) {
            continue;
        }
        pairs_tested += 1;
        let mut targets = index.targets_dominating_pair(left, right);
        while let Some(target_source) = take_first_source(&mut targets) {
            let source = &sources[target_source];
            let target_occurrence = if source.kind == 2 {
                source.site
            } else {
                t_occurrence_for_leaf(target_position, u32::try_from(source.site).unwrap())
            };
            targets_screened += 1;
            if target_prefix_can_verify(target_position, source.kind, target_occurrence) {
                chosen = Some((target_source, target_occurrence, vec![left, right]));
                break;
            }
        }
    }

    let exact_targets_screened = AtomicU32::new(0);
    if chosen.is_none() {
        let next = AtomicUsize::new(0);
        let parallel_chosen = Mutex::new(None);
        let thread_count = std::thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(1)
            .min(24);
        std::thread::scope(|scope| {
            for _ in 0..thread_count {
                scope.spawn(|| loop {
                    let target_source = next.fetch_add(1, Ordering::Relaxed);
                    if target_source >= sources.len() {
                        break;
                    }
                    let source = &sources[target_source];
                    let target_occurrence = if source.kind == 2 {
                        source.site
                    } else {
                        t_occurrence_for_leaf(target_position, u32::try_from(source.site).unwrap())
                    };
                    if !target_prefix_can_verify(target_position, source.kind, target_occurrence) {
                        continue;
                    }
                    exact_targets_screened.fetch_add(1, Ordering::Relaxed);
                    if let Some(selected) =
                        index.minimum_at_most_two_excluding(&source.digits, &[target_source])
                    {
                        let mut result = parallel_chosen.lock().unwrap();
                        if result.is_none() {
                            *result = Some((target_source, target_occurrence, selected));
                            next.store(sources.len(), Ordering::Relaxed);
                        }
                        break;
                    }
                });
            }
        });
        chosen = parallel_chosen.into_inner().unwrap();
    }
    targets_screened += exact_targets_screened.load(Ordering::Relaxed);
    let Some((target_source, target_occurrence, selected)) = chosen else {
        println!(
            "{{\n  \"distinct_source_roots\": {},\n  \
             \"duplicate_source_roots\": {},\n  \
             \"exact_full_target_scan\": true,\n  \
             \"forgery_verified\": false,\n  \
             \"new_root_one_or_two_source_cover_found\": false,\n  \
             \"pair_candidates_tested\": {},\n  \"pair_samples\": {PAIR_SAMPLES},\n  \
             \"public_base_released_top_wots_bytes\": 0,\n  \
             \"public_source_counter_probes\": {},\n  \
             \"public_source_root_schedules\": {PUBLIC_SOURCE_SCHEDULES},\n  \
             \"verifier_compatible_targets_screened\": {}\n}}",
            sources.len(),
            duplicate_source_roots,
            pairs_tested,
            source_counter_probes,
            targets_screened,
        );
        return;
    };
    assert!(selected.len() <= 2);
    let target_fault = &sources[target_source];
    let target_message = target_fault.message;
    let target_counter = target_fault.counter;
    let target_digits = target_fault.digits;
    let target_counter_probes = target_fault.counter_probes;

    let mut selected_minimum = [u32::MAX; 53];
    let mut selected_values = [[0; NODE_BYTES]; 53];
    let mut invalid_sources = 0usize;
    let mut selected_labels = Vec::new();
    for (&source_index, &candidate) in selected.iter().zip(&candidates) {
        let source = &sources[source_index];
        assert_ne!(source.message, target_message);
        let occurrence = if source.kind == 2 {
            source.site
        } else {
            t_occurrence_for_leaf(candidate.position, u32::try_from(source.site).unwrap())
        };
        let (signature, count) = fault::count(1, source.kind, || {
            fault::transient(1, source.kind, occurrence, source.bit, || {
                device_signature_for_iteration_with_middle_tree(
                    signer,
                    candidate.number,
                    candidate.position,
                    &top_path,
                )
                .0
            })
        });
        assert_eq!(count, 128);
        let captured = fault::take_top_message();
        assert_eq!(captured, source.message);
        let (replayed, leaf) = scheme::middle_message_from_prefix_with_fault(
            public_key,
            &fixture::message(candidate.number),
            &signature[..AFTER_MIDDLE_LAYER],
            Some((source.kind, occurrence, source.bit)),
        );
        assert_eq!(leaf, top_leaf);
        assert_eq!(replayed, captured);
        assert!(scheme::top_only_valid(
            public_key,
            top_leaf,
            captured,
            &signature[..]
        ));
        let top = scheme::top_wots_for_message(public_key, top_leaf, captured, &signature[..]);
        assert_eq!(top.counter, source.counter);
        assert_eq!(top.digits, source.digits);
        assert!(top.smallest_counters);
        invalid_sources += usize::from(!verify(
            public_key,
            &fixture::message(candidate.number),
            &signature[..],
        ));
        update_top_pool(
            &signature,
            &source.digits,
            &mut selected_minimum,
            &mut selected_values,
        );
        selected_labels.push(format!(
            "{{\"kind\":{},\"site\":{},\"occurrence\":{},\"bit\":{},\"iteration\":{}}}",
            source.kind, source.site, occurrence, source.bit, candidate.number
        ));
    }
    assert!((0..53).all(|chain| selected_minimum[chain] <= target_digits[chain]));

    let target_prefix = fault::transient(
        1,
        target_fault.kind,
        target_occurrence,
        target_fault.bit,
        || {
            streamed_prefix(
                signer,
                TARGET_ITERATION,
                &target.message,
                &top_path,
                top_leaf,
                2,
                false,
            )
        },
    );
    let (verifier_message, verifier_leaf) = scheme::middle_message_from_prefix_with_fault(
        public_key,
        &target.message,
        &target_prefix,
        None,
    );
    assert_eq!(verifier_leaf, top_leaf);
    assert_eq!(verifier_message, target_message);

    let mut forged = [0; SIGNATURE_BYTES];
    forged[..AFTER_MIDDLE_LAYER].copy_from_slice(&target_prefix);
    forged[AFTER_MIDDLE_LAYER..AFTER_MIDDLE_LAYER + 4].copy_from_slice(&target_counter);
    let pk_seed: &[u8; NODE_BYTES] = public_key[..NODE_BYTES].try_into().unwrap();
    let mut at = AFTER_MIDDLE_LAYER + 4;
    for chain in 0..53 {
        let value = scheme::advance_top_chain(
            pk_seed,
            top_leaf,
            chain,
            selected_values[chain],
            selected_minimum[chain],
            target_digits[chain],
        );
        forged[at..at + NODE_BYTES].copy_from_slice(&value);
        at += NODE_BYTES;
    }
    forged[AFTER_TOP_WOTS..].copy_from_slice(&top_path);
    assert!(verify(public_key, &target.message, &forged));

    let last_required_iteration = candidates
        .iter()
        .map(|candidate| candidate.number)
        .chain(core::iter::once(TARGET_ITERATION))
        .max()
        .unwrap();
    let selected_counter_probes: u64 = selected
        .iter()
        .map(|&source| sources[source].counter_probes)
        .sum();
    println!(
        "{{\n  \"attack_fault_attempts\": {},\n  \
         \"composition_faulted_operations\": {},\n  \
         \"distinct_source_roots\": {},\n  \
         \"duplicate_source_roots\": {},\n  \"forgery_verified\": true,\n  \
         \"exact_minimum_at_most_two\": true,\n  \
         \"invalid_selected_sources\": {},\n  \
         \"minimum_source_transcripts\": {},\n  \
         \"modeled_start_calls\": {},\n  \
         \"fixed_target_exact_solver\": true,\n  \
         \"position_screening_computations\": {},\n  \
         \"position_screening_apdu_calls_exercised\": false,\n  \
         \"public_base_released_top_wots_bytes\": 0,\n  \
         \"public_source_counter_probes\": {},\n  \
         \"public_source_root_schedules\": {PUBLIC_SOURCE_SCHEDULES},\n  \
         \"selected\": [{}],\n  \"selected_counter_probes\": {},\n  \
         \"selected_replay_fault_attempts\": {},\n  \
         \"software_target_oracle_signature_poisoned\": true,\n  \
         \"target_counter_probes\": {},\n  \
         \"target_fault\": {{\"kind\":{},\"site\":{},\"occurrence\":{},\"bit\":{},\"iteration\":{TARGET_ITERATION}}},\n  \
         \"target_fault_attempts\": 1,\n  \"target_root_aliases_excluded\": {}\n}}",
        selected.len() + 1,
        selected.len() + 1,
        sources.len(),
        duplicate_source_roots,
        invalid_sources,
        selected.len(),
        last_required_iteration + u32::try_from(selected.len()).unwrap() + 3,
        last_required_iteration + 1,
        source_counter_probes,
        selected_labels.join(","),
        selected_counter_probes,
        selected.len(),
        target_counter_probes,
        target_fault.kind,
        target_fault.site,
        target_occurrence,
        target_fault.bit,
        1,
    );
}

struct ContextSurveyResult {
    label: &'static str,
    key_iteration: u32,
    top_leaf: u32,
    public_base_iteration: u32,
    source_iterations: [u32; 2],
    target_iteration: u32,
    target_kind: u8,
    target_site: u64,
    target_occurrence: u64,
    target_bit: u8,
    distinct_source_roots: usize,
    duplicate_source_roots: u32,
    source_counter_probes: u64,
    target_counter_probes: u64,
    target_root_aliases_excluded: usize,
    minimum_source_transcripts: Option<usize>,
    selected_labels: Vec<String>,
    invalid_selected_sources: usize,
    composition_faulted_operations: Option<usize>,
    forgery_verified: bool,
}

#[derive(Clone, Copy, Debug)]
struct FaultSchedule {
    kind: u8,
    site: u64,
    bit: u8,
}

fn candidates_for_top(positions: &[u32], top_leaf: u32, exclude: &[u32]) -> Vec<Candidate> {
    positions
        .iter()
        .copied()
        .enumerate()
        .filter_map(|(number, position)| {
            let number = u32::try_from(number).unwrap();
            (position >> 16 == top_leaf
                && ((position >> 8) & 0xff) < 128
                && !exclude.contains(&number))
            .then_some(Candidate { number, position })
        })
        .collect()
}

fn first_distinct_four_candidate_top(positions: &[u32], excluded_top_leaf: u32) -> [Candidate; 4] {
    let mut buckets: Vec<Vec<Candidate>> = vec![Vec::new(); 512];
    for (number, position) in positions.iter().copied().enumerate() {
        let top_leaf = position >> 16;
        let middle_leaf = (position >> 8) & 0xff;
        if top_leaf == excluded_top_leaf || middle_leaf >= 128 || middle_leaf == 127 {
            continue;
        }
        let bucket = &mut buckets[usize::try_from(top_leaf).unwrap()];
        bucket.push(Candidate {
            number: u32::try_from(number).unwrap(),
            position,
        });
        if bucket.len() == 4 {
            return bucket.clone().try_into().unwrap();
        }
    }
    panic!("no second top address accumulated four eligible candidates")
}

fn four_candidates_at_top(positions: &[u32], top_leaf: u32) -> [Candidate; 4] {
    candidates_for_top(positions, top_leaf, &[])
        .into_iter()
        .filter(|candidate| ((candidate.position >> 8) & 0xff) != 127)
        .take(4)
        .collect::<Vec<_>>()
        .try_into()
        .unwrap_or_else(|_| panic!("top address {top_leaf} did not get four eligible candidates"))
}

fn verify_context_survey_cell(
    label: &'static str,
    key_iteration: u32,
    public_base: Candidate,
    source_candidates: [Candidate; 2],
    target_candidate: Candidate,
    target_schedule: FaultSchedule,
) -> ContextSurveyResult {
    let seeds = [5, 6, 7].map(|role| fixture::seed(role, key_iteration));
    let key = SigningKey::from_seeds(KeyMode::Regular, seeds[0], seeds[1], seeds[2]).unwrap();
    let public_key = key.public_key();
    let top_leaf = target_candidate.position >> 16;
    assert_eq!(public_base.position >> 16, top_leaf);
    assert!(source_candidates
        .iter()
        .all(|candidate| candidate.position >> 16 == top_leaf));
    if target_schedule.kind == 1 {
        assert_ne!(
            (target_candidate.position >> 8) & 0xff,
            target_schedule.site as u32
        );
    }

    let mut target = Record::sign(&key, target_candidate);
    let top_path: [u8; TOP_PATH_BYTES] = target.signature[SIGNATURE_BYTES - TOP_PATH_BYTES..]
        .try_into()
        .unwrap();
    target.signature.fill(0);
    assert!(target.signature.iter().all(|&byte| byte == 0));

    let mut signer = Signer::new();
    assert_eq!(
        setup_stream_signer_for_key(&mut signer, key_iteration),
        public_key
    );
    let public_middle = public_middle_tree_without_top_wots(&mut signer, public_base, &top_path);
    let (sources, duplicate_source_roots, source_counter_probes) = derive_public_fault_sources(
        &public_key,
        top_leaf,
        target_candidate.position,
        &public_middle,
    );
    let target_occurrence = if target_schedule.kind == 2 {
        target_schedule.site
    } else {
        t_occurrence_for_leaf(
            target_candidate.position,
            u32::try_from(target_schedule.site).unwrap(),
        )
    };
    assert!(target_prefix_can_verify(
        target_candidate.position,
        target_schedule.kind,
        target_occurrence
    ));
    let target_root = scheme::reconstruct_middle_message_with_fault(
        &public_key,
        target_candidate.position,
        &public_middle.leaves,
        &public_middle.path,
        Some((target_schedule.kind, target_occurrence, target_schedule.bit)),
    );
    let (target_counter, target_digits, target_counter_probes) =
        scheme::top_digits(&public_key, top_leaf, target_root);
    let target_aliases: Vec<usize> = sources
        .iter()
        .enumerate()
        .filter_map(|(index, source)| (source.message == target_root).then_some(index))
        .collect();
    assert!(!target_aliases.is_empty());
    let index = TwoSourceIndex::new(sources.iter().map(|source| source.digits).collect());
    let selected = index.minimum_at_most_two_excluding(&target_digits, &target_aliases);
    let Some(selected) = selected else {
        return ContextSurveyResult {
            label,
            key_iteration,
            top_leaf,
            public_base_iteration: public_base.number,
            source_iterations: source_candidates.map(|candidate| candidate.number),
            target_iteration: target_candidate.number,
            target_kind: target_schedule.kind,
            target_site: target_schedule.site,
            target_occurrence,
            target_bit: target_schedule.bit,
            distinct_source_roots: sources.len(),
            duplicate_source_roots,
            source_counter_probes,
            target_counter_probes,
            target_root_aliases_excluded: target_aliases.len(),
            minimum_source_transcripts: None,
            selected_labels: Vec::new(),
            invalid_selected_sources: 0,
            composition_faulted_operations: None,
            forgery_verified: false,
        };
    };
    assert!(!selected.is_empty() && selected.len() <= 2);

    let mut selected_minimum = [u32::MAX; 53];
    let mut selected_values = [[0; NODE_BYTES]; 53];
    let mut selected_labels = Vec::new();
    let mut invalid_selected_sources = 0usize;
    for (&source_index, &candidate) in selected.iter().zip(&source_candidates) {
        let source = &sources[source_index];
        assert_ne!(source.message, target_root);
        let occurrence = if source.kind == 2 {
            source.site
        } else {
            t_occurrence_for_leaf(candidate.position, u32::try_from(source.site).unwrap())
        };
        let (signature, count) = fault::count(1, source.kind, || {
            fault::transient(1, source.kind, occurrence, source.bit, || {
                device_signature_for_iteration_with_middle_tree(
                    &mut signer,
                    candidate.number,
                    candidate.position,
                    &top_path,
                )
                .0
            })
        });
        assert_eq!(count, 128);
        let captured = fault::take_top_message();
        assert_eq!(captured, source.message);
        let (replayed, leaf) = scheme::middle_message_from_prefix_with_fault(
            &public_key,
            &fixture::message(candidate.number),
            &signature[..AFTER_MIDDLE_LAYER],
            Some((source.kind, occurrence, source.bit)),
        );
        assert_eq!(leaf, top_leaf);
        assert_eq!(replayed, captured);
        assert!(scheme::top_only_valid(
            &public_key,
            top_leaf,
            captured,
            &signature[..]
        ));
        let top = scheme::top_wots_for_message(&public_key, top_leaf, captured, &signature[..]);
        assert_eq!(top.counter, source.counter);
        assert_eq!(top.digits, source.digits);
        assert!(top.smallest_counters);
        invalid_selected_sources += usize::from(!verify(
            &public_key,
            &fixture::message(candidate.number),
            &signature[..],
        ));
        update_top_pool(
            &signature,
            &source.digits,
            &mut selected_minimum,
            &mut selected_values,
        );
        selected_labels.push(format!(
            "{{\"kind\":{},\"site\":{},\"occurrence\":{},\"bit\":{},\"iteration\":{}}}",
            source.kind, source.site, occurrence, source.bit, candidate.number
        ));
    }
    assert!((0..53).all(|chain| selected_minimum[chain] <= target_digits[chain]));
    if selected.len() == 2 {
        for removed in 0..2 {
            assert!((0..53).any(|chain| {
                let retained = selected[1 - removed];
                sources[retained].digits[chain] > target_digits[chain]
            }));
        }
    }

    let target_prefix = fault::transient(
        1,
        target_schedule.kind,
        target_occurrence,
        target_schedule.bit,
        || {
            streamed_prefix(
                &mut signer,
                target_candidate.number,
                &target.message,
                &top_path,
                top_leaf,
                2,
                false,
            )
        },
    );
    assert_eq!(target_prefix.len(), AFTER_MIDDLE_LAYER);
    let (verifier_root, verifier_leaf) = scheme::middle_message_from_prefix_with_fault(
        &public_key,
        &target.message,
        &target_prefix,
        None,
    );
    assert_eq!(verifier_leaf, top_leaf);
    assert_eq!(verifier_root, target_root);

    let mut forged = [0; SIGNATURE_BYTES];
    forged[..AFTER_MIDDLE_LAYER].copy_from_slice(&target_prefix);
    forged[AFTER_MIDDLE_LAYER..AFTER_MIDDLE_LAYER + 4].copy_from_slice(&target_counter);
    let pk_seed: &[u8; NODE_BYTES] = public_key[..NODE_BYTES].try_into().unwrap();
    let mut at = AFTER_MIDDLE_LAYER + 4;
    for chain in 0..53 {
        let value = scheme::advance_top_chain(
            pk_seed,
            top_leaf,
            chain,
            selected_values[chain],
            selected_minimum[chain],
            target_digits[chain],
        );
        forged[at..at + NODE_BYTES].copy_from_slice(&value);
        at += NODE_BYTES;
    }
    assert_eq!(at, AFTER_TOP_WOTS);
    forged[AFTER_TOP_WOTS..].copy_from_slice(&top_path);
    assert!(verify(&public_key, &target.message, &forged));

    ContextSurveyResult {
        label,
        key_iteration,
        top_leaf,
        public_base_iteration: public_base.number,
        source_iterations: source_candidates.map(|candidate| candidate.number),
        target_iteration: target_candidate.number,
        target_kind: target_schedule.kind,
        target_site: target_schedule.site,
        target_occurrence,
        target_bit: target_schedule.bit,
        distinct_source_roots: sources.len(),
        duplicate_source_roots,
        source_counter_probes,
        target_counter_probes,
        target_root_aliases_excluded: target_aliases.len(),
        minimum_source_transcripts: Some(selected.len()),
        selected_labels,
        invalid_selected_sources,
        composition_faulted_operations: Some(selected.len() + 1),
        forgery_verified: true,
    }
}

type ControlledContext = (&'static str, u32, Candidate, [Candidate; 2], Candidate);

fn controlled_contexts() -> [ControlledContext; 3] {
    const POSITION_LIMIT: u32 = 50_000;
    const BASELINE_SOURCES: [u32; 2] = [0, 551];
    const BASELINE_TARGET: u32 = 3_281;

    let positions_0 = scheme::fixture_positions_for_key(0, POSITION_LIMIT);
    let baseline_top_leaf = positions_0[BASELINE_TARGET as usize] >> 16;
    assert!(BASELINE_SOURCES
        .iter()
        .all(|&iteration| positions_0[iteration as usize] >> 16 == baseline_top_leaf));
    let baseline_base = candidates_for_top(
        &positions_0,
        baseline_top_leaf,
        &[BASELINE_SOURCES[0], BASELINE_SOURCES[1], BASELINE_TARGET],
    )[0];
    let baseline_sources = BASELINE_SOURCES.map(|number| Candidate {
        number,
        position: positions_0[number as usize],
    });
    let baseline_target = Candidate {
        number: BASELINE_TARGET,
        position: positions_0[BASELINE_TARGET as usize],
    };

    let address_1 = first_distinct_four_candidate_top(&positions_0, baseline_top_leaf);
    let positions_1 = scheme::fixture_positions_for_key(1, POSITION_LIMIT);
    let key_1_address_0 = four_candidates_at_top(&positions_1, baseline_top_leaf);
    [
        ("K0/A0", 0, baseline_base, baseline_sources, baseline_target),
        (
            "K0/A1",
            0,
            address_1[0],
            [address_1[1], address_1[2]],
            address_1[3],
        ),
        (
            "K1/A0",
            1,
            key_1_address_0[0],
            [key_1_address_0[1], key_1_address_0[2]],
            key_1_address_0[3],
        ),
    ]
}

struct ContextDiscoveryResult {
    label: &'static str,
    key_iteration: u32,
    top_leaf: u32,
    distinct_source_roots: usize,
    duplicate_source_roots: u32,
    source_counter_probes: u64,
    verifier_compatible_targets: u32,
    one_source_targets: u32,
    two_source_targets: u32,
    schedule: Option<FaultSchedule>,
    minimum_source_transcripts: Option<usize>,
}

fn discover_context_target(
    label: &'static str,
    key_iteration: u32,
    public_base: Candidate,
    target_candidate: Candidate,
) -> ContextDiscoveryResult {
    let seeds = [5, 6, 7].map(|role| fixture::seed(role, key_iteration));
    let key = SigningKey::from_seeds(KeyMode::Regular, seeds[0], seeds[1], seeds[2]).unwrap();
    let public_key = key.public_key();
    let top_leaf = target_candidate.position >> 16;
    let mut target = Record::sign(&key, target_candidate);
    let top_path: [u8; TOP_PATH_BYTES] = target.signature[SIGNATURE_BYTES - TOP_PATH_BYTES..]
        .try_into()
        .unwrap();
    target.signature.fill(0);
    assert!(target.signature.iter().all(|&byte| byte == 0));
    let mut signer = Signer::new();
    assert_eq!(
        setup_stream_signer_for_key(&mut signer, key_iteration),
        public_key
    );
    let public_middle = public_middle_tree_without_top_wots(&mut signer, public_base, &top_path);
    let (sources, duplicate_source_roots, source_counter_probes) = derive_public_fault_sources(
        &public_key,
        top_leaf,
        target_candidate.position,
        &public_middle,
    );
    let index = TwoSourceIndex::new(sources.iter().map(|source| source.digits).collect());
    let next = AtomicUsize::new(0);
    let verifier_compatible = AtomicU32::new(0);
    let matches = Mutex::new(Vec::<(usize, Vec<usize>)>::new());
    let thread_count = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1)
        .min(24);
    std::thread::scope(|scope| {
        for _ in 0..thread_count {
            scope.spawn(|| loop {
                let target_source = next.fetch_add(1, Ordering::Relaxed);
                if target_source >= sources.len() {
                    break;
                }
                let source = &sources[target_source];
                let occurrence = if source.kind == 2 {
                    source.site
                } else {
                    t_occurrence_for_leaf(
                        target_candidate.position,
                        u32::try_from(source.site).unwrap(),
                    )
                };
                if !target_prefix_can_verify(target_candidate.position, source.kind, occurrence) {
                    continue;
                }
                verifier_compatible.fetch_add(1, Ordering::Relaxed);
                if let Some(selected) =
                    index.minimum_at_most_two_excluding(&source.digits, &[target_source])
                {
                    matches.lock().unwrap().push((target_source, selected));
                }
            });
        }
    });
    let mut matches = matches.into_inner().unwrap();
    matches.sort_by_key(|(target, selected)| (selected.len(), *target));
    let one_source_targets = u32::try_from(
        matches
            .iter()
            .filter(|(_, selected)| selected.len() == 1)
            .count(),
    )
    .unwrap();
    let two_source_targets = u32::try_from(
        matches
            .iter()
            .filter(|(_, selected)| selected.len() == 2)
            .count(),
    )
    .unwrap();
    let (schedule, minimum_source_transcripts) = matches.first().map_or((None, None), |result| {
        let source = &sources[result.0];
        (
            Some(FaultSchedule {
                kind: source.kind,
                site: source.site,
                bit: source.bit,
            }),
            Some(result.1.len()),
        )
    });
    ContextDiscoveryResult {
        label,
        key_iteration,
        top_leaf,
        distinct_source_roots: sources.len(),
        duplicate_source_roots,
        source_counter_probes,
        verifier_compatible_targets: verifier_compatible.load(Ordering::Relaxed),
        one_source_targets,
        two_source_targets,
        schedule,
        minimum_source_transcripts,
    }
}

fn verify_context_discovery() {
    let cells = controlled_contexts();
    let mut output = Vec::new();
    for &(label, key_iteration, base, sources, target) in &cells[1..] {
        let discovery = discover_context_target(label, key_iteration, base, target);
        let verified = discovery.schedule.map(|schedule| {
            let result =
                verify_context_survey_cell(label, key_iteration, base, sources, target, schedule);
            assert_eq!(
                result.minimum_source_transcripts,
                discovery.minimum_source_transcripts
            );
            result
        });
        output.push((discovery, verified));
    }
    let all_contexts_have_cover = output
        .iter()
        .all(|(discovery, _)| discovery.minimum_source_transcripts.is_some());
    let all_selected_forged = output.iter().all(|(_, verified)| {
        verified
            .as_ref()
            .is_some_and(|result| result.forgery_verified)
    });
    let contexts_json = output
        .iter()
        .map(|(discovery, verified)| {
            let schedule = discovery.schedule.map_or_else(
                || "null".to_owned(),
                |schedule| {
                    format!(
                        "{{\"kind\":{},\"site\":{},\"bit\":{}}}",
                        schedule.kind, schedule.site, schedule.bit
                    )
                },
            );
            let minimum = discovery
                .minimum_source_transcripts
                .map_or_else(|| "null".to_owned(), |value| value.to_string());
            let verification = verified.as_ref().map_or_else(
                || "null".to_owned(),
                |result| {
                    format!(
                        "{{\"target_occurrence\":{},\"source_iterations\":[{},{}],\"selected\":[{}],\"invalid_selected_sources\":{},\"composition_faulted_operations\":{},\"forgery_verified\":{}}}",
                        result.target_occurrence,
                        result.source_iterations[0],
                        result.source_iterations[1],
                        result.selected_labels.join(","),
                        result.invalid_selected_sources,
                        result.composition_faulted_operations.unwrap(),
                        result.forgery_verified,
                    )
                },
            );
            format!(
                "{{\"label\":\"{}\",\"key_iteration\":{},\"top_leaf\":{},\"distinct_source_roots\":{},\"duplicate_source_roots\":{},\"source_counter_probes\":{},\"verifier_compatible_targets\":{},\"one_source_targets\":{},\"two_source_targets\":{},\"selected_target\":{},\"minimum_source_transcripts\":{},\"verification\":{}}}",
                discovery.label,
                discovery.key_iteration,
                discovery.top_leaf,
                discovery.distinct_source_roots,
                discovery.duplicate_source_roots,
                discovery.source_counter_probes,
                discovery.verifier_compatible_targets,
                discovery.one_source_targets,
                discovery.two_source_targets,
                schedule,
                minimum,
                verification,
            )
        })
        .collect::<Vec<_>>()
        .join(",\n    ");
    println!(
        "{{\n  \"all_contexts_have_one_or_two_source_cover\": {all_contexts_have_cover},\n  \
         \"all_selected_forged\": {all_selected_forged},\n  \
         \"full_target_grid_scanned_per_context\": true,\n  \
         \"searched_context_count\": {},\n  \"contexts\": [\n    {contexts_json}\n  ]\n}}",
        output.len(),
    );
}

fn verify_context_survey() {
    let cells = controlled_contexts();
    let results: Vec<_> = cells
        .into_iter()
        .map(|(label, key_iteration, base, sources, target)| {
            verify_context_survey_cell(
                label,
                key_iteration,
                base,
                sources,
                target,
                FaultSchedule {
                    kind: 1,
                    site: 127,
                    bit: 36,
                },
            )
        })
        .collect();
    assert_eq!(results[0].top_leaf, results[2].top_leaf);
    assert_ne!(results[0].top_leaf, results[1].top_leaf);
    let all_fixed_targets_exact_two = results
        .iter()
        .all(|result| result.minimum_source_transcripts == Some(2));
    let all_forged = results.iter().all(|result| result.forgery_verified);
    let cells_json = results
        .iter()
        .map(|result| {
            let minimum = result
                .minimum_source_transcripts
                .map_or_else(|| "null".to_owned(), |value| value.to_string());
            let composition = result
                .composition_faulted_operations
                .map_or_else(|| "null".to_owned(), |value| value.to_string());
            format!(
                "{{\"label\":\"{}\",\"key_iteration\":{},\"top_leaf\":{},\"public_base_iteration\":{},\"source_iterations\":[{},{}],\"target_iteration\":{},\"target_fault\":{{\"kind\":{},\"site\":{},\"occurrence\":{},\"bit\":{}}},\"distinct_source_roots\":{},\"duplicate_source_roots\":{},\"source_counter_probes\":{},\"target_counter_probes\":{},\"target_root_aliases_excluded\":{},\"minimum_source_transcripts\":{},\"selected\":[{}],\"invalid_selected_sources\":{},\"composition_faulted_operations\":{},\"forgery_verified\":{}}}",
                result.label,
                result.key_iteration,
                result.top_leaf,
                result.public_base_iteration,
                result.source_iterations[0],
                result.source_iterations[1],
                result.target_iteration,
                result.target_kind,
                result.target_site,
                result.target_occurrence,
                result.target_bit,
                result.distinct_source_roots,
                result.duplicate_source_roots,
                result.source_counter_probes,
                result.target_counter_probes,
                result.target_root_aliases_excluded,
                minimum,
                result.selected_labels.join(","),
                result.invalid_selected_sources,
                composition,
                result.forgery_verified,
            )
        })
        .collect::<Vec<_>>()
        .join(",\n    ");
    println!(
        "{{\n  \"all_fixed_targets_exact_two\": {all_fixed_targets_exact_two},\n  \
         \"all_forged\": {all_forged},\n  \"context_count\": {},\n  \
         \"predeclared_target\": {{\"kind\":1,\"site\":127,\"bit\":36}},\n  \
         \"contexts\": [\n    {cells_json}\n  ]\n}}",
        results.len(),
    );
}

fn simple_exact_fault_partner(
    pool: &[[u32; 53]],
    honest: &[u32; 53],
    target: &[u32; 53],
    excluded: &[usize],
) -> Option<usize> {
    if (0..53).all(|chain| honest[chain] <= target[chain]) {
        return None;
    }
    pool.iter().enumerate().find_map(|(source, digits)| {
        (!excluded.contains(&source)
            && (0..53).all(|chain| honest[chain].min(digits[chain]) <= target[chain])
            && (0..53).any(|chain| digits[chain] > target[chain]))
        .then_some(source)
    })
}

fn bytes_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut result = String::with_capacity(2 * bytes.len());
    for &byte in bytes {
        result.push(char::from(HEX[usize::from(byte >> 4)]));
        result.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    result
}

const CA_PT_25_PREDICATE_VERSION: &str = "ca-pt-25/honest-plus-one-fault/exact-v1";
const CA_PT_25_CHECKPOINT_VERSION: &str = "CA_PT_25_CHECKPOINT_V2";

#[derive(Clone, Debug, Eq, PartialEq)]
struct CaPt25Checkpoint {
    manifest_hash: String,
    shard_start: u128,
    shard_end: u128,
    next_cell: u128,
    cells_scanned: u128,
    qualifying_counters: u128,
    hit_cell: Option<u128>,
    hit_source_index: Option<u128>,
}

impl CaPt25Checkpoint {
    fn body(&self) -> String {
        format!(
            "{CA_PT_25_CHECKPOINT_VERSION}\nmanifest_hash={}\nshard_start={}\nshard_end={}\nnext_cell={}\ncells_scanned={}\nqualifying_counters={}\nhit_cell={}\nhit_source_index={}\n",
            self.manifest_hash,
            self.shard_start,
            self.shard_end,
            self.next_cell,
            self.cells_scanned,
            self.qualifying_counters,
            self.hit_cell.map_or("none".to_owned(), |value| value.to_string()),
            self.hit_source_index
                .map_or("none".to_owned(), |value| value.to_string()),
        )
    }

    fn checksum(body: &str) -> String {
        let digest = Blake2b512::new()
            .chain_update(b"CA-PT-25/checkpoint-checksum/v1")
            .chain_update(body.as_bytes())
            .finalize();
        bytes_hex(&digest[..32])
    }

    fn encode(&self) -> String {
        let body = self.body();
        format!("{body}checksum={}\n", Self::checksum(&body))
    }

    fn decode(text: &str) -> Result<Self, String> {
        let mut lines = text.lines();
        if lines.next() != Some(CA_PT_25_CHECKPOINT_VERSION) {
            return Err("checkpoint version mismatch".to_owned());
        }
        fn field<'a>(
            lines: &mut impl Iterator<Item = &'a str>,
            name: &str,
        ) -> Result<&'a str, String> {
            let line = lines
                .next()
                .ok_or_else(|| format!("checkpoint is missing {name}"))?;
            line.strip_prefix(name)
                .ok_or_else(|| format!("checkpoint field order mismatch at {name}"))
        }
        let manifest_hash = field(&mut lines, "manifest_hash=")?.to_owned();
        let parse = |value: &str, name: &str| {
            value
                .parse::<u128>()
                .map_err(|_| format!("checkpoint {name} is not a u128"))
        };
        let shard_start = parse(field(&mut lines, "shard_start=")?, "shard_start")?;
        let shard_end = parse(field(&mut lines, "shard_end=")?, "shard_end")?;
        let next_cell = parse(field(&mut lines, "next_cell=")?, "next_cell")?;
        let cells_scanned = parse(field(&mut lines, "cells_scanned=")?, "cells_scanned")?;
        let qualifying_counters = parse(
            field(&mut lines, "qualifying_counters=")?,
            "qualifying_counters",
        )?;
        let parse_optional = |value: &str, name: &str| {
            if value == "none" {
                Ok(None)
            } else {
                parse(value, name).map(Some)
            }
        };
        let hit_cell = parse_optional(field(&mut lines, "hit_cell=")?, "hit_cell")?;
        let hit_source_index =
            parse_optional(field(&mut lines, "hit_source_index=")?, "hit_source_index")?;
        let checksum = field(&mut lines, "checksum=")?;
        if lines.next().is_some() {
            return Err("checkpoint has trailing fields".to_owned());
        }
        let checkpoint = Self {
            manifest_hash,
            shard_start,
            shard_end,
            next_cell,
            cells_scanned,
            qualifying_counters,
            hit_cell,
            hit_source_index,
        };
        if checksum != Self::checksum(&checkpoint.body()) {
            return Err("checkpoint checksum mismatch".to_owned());
        }
        Ok(checkpoint)
    }

    fn validate(
        &self,
        manifest_hash: &str,
        shard_start: u128,
        shard_end: u128,
    ) -> Result<(), String> {
        if self.manifest_hash != manifest_hash {
            return Err("checkpoint manifest mismatch".to_owned());
        }
        if self.shard_start != shard_start || self.shard_end != shard_end {
            return Err("checkpoint shard bounds mismatch".to_owned());
        }
        if !(shard_start..=shard_end).contains(&self.next_cell) {
            return Err("checkpoint next cell lies outside its shard".to_owned());
        }
        if self.cells_scanned != self.next_cell - shard_start {
            return Err("checkpoint scanned count does not match next cell".to_owned());
        }
        match (self.hit_cell, self.hit_source_index) {
            (None, None) => {}
            (Some(cell), Some(_))
                if (shard_start..shard_end).contains(&cell)
                    && cell.checked_add(1) == Some(self.next_cell) => {}
            (Some(_), Some(_)) => return Err("checkpoint hit position is invalid".to_owned()),
            _ => return Err("checkpoint hit fields are incomplete".to_owned()),
        }
        Ok(())
    }
}

fn ca_pt_25_mul_div_floor(factor: u128, multiplier: u128, divisor: u128) -> u128 {
    assert!(factor < divisor && divisor > 0);
    let mut quotient = 0u128;
    let mut remainder = 0u128;
    let first_bit = 128 - multiplier.leading_zeros();
    for bit in (0..first_bit).rev() {
        quotient = quotient.checked_mul(2).unwrap();
        if remainder >= divisor - remainder {
            remainder -= divisor - remainder;
            quotient += 1;
        } else {
            remainder *= 2;
        }
        if multiplier & (1u128 << bit) != 0 {
            if remainder >= divisor - factor {
                remainder -= divisor - factor;
                quotient += 1;
            } else {
                remainder += factor;
            }
        }
    }
    quotient
}

fn ca_pt_25_shard_bounds(total: u128, q: u128, shard_count: u128) -> (u128, u128) {
    assert!(shard_count > 0 && q < shard_count);
    (
        ca_pt_25_mul_div_floor(q, total, shard_count),
        if q + 1 == shard_count {
            total
        } else {
            ca_pt_25_mul_div_floor(q + 1, total, shard_count)
        },
    )
}

fn ca_pt_25_cell(cell_id: u128) -> (usize, u32) {
    let root = usize::try_from(cell_id >> 32).unwrap();
    let counter = u32::try_from(cell_id & u128::from(u32::MAX)).unwrap();
    (root, counter)
}

fn atomic_write_checkpoint(path: &Path, checkpoint: &CaPt25Checkpoint) -> std::io::Result<()> {
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("checkpoint");
    let mut temporary = None;
    let mut file = None;
    for attempt in 0..1_024 {
        let candidate = path.with_file_name(format!(
            ".{file_name}.{}.{}.tmp",
            std::process::id(),
            attempt
        ));
        match OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&candidate)
        {
            Ok(created) => {
                temporary = Some(candidate);
                file = Some(created);
                break;
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
    let temporary = temporary.ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "no unused checkpoint temporary name",
        )
    })?;
    let mut file = file.unwrap();
    let write_result = (|| {
        file.write_all(checkpoint.encode().as_bytes())?;
        file.sync_all()?;
        fs::rename(&temporary, path)?;
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        OpenOptions::new().read(true).open(parent)?.sync_all()?;
        Ok(())
    })();
    if write_result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    write_result
}

fn verify_ca_pt_25_pure_self_tests() {
    for total in [0u128, 1, 2, 17, 257] {
        for shard_count in [1u128, 2, 3, 5, 20] {
            let mut previous_end = 0;
            let mut visits = vec![0u8; usize::try_from(total).unwrap()];
            for q in 0..shard_count {
                let (start, end) = ca_pt_25_shard_bounds(total, q, shard_count);
                assert_eq!(start, q * total / shard_count);
                assert_eq!(end, (q + 1) * total / shard_count);
                assert_eq!(start, previous_end);
                assert!(start <= end && end <= total);
                for cell in start..end {
                    visits[usize::try_from(cell).unwrap()] += 1;
                }
                previous_end = end;
            }
            assert_eq!(previous_end, total);
            assert!(visits.into_iter().all(|visits| visits == 1));
        }
    }
    assert_eq!(ca_pt_25_cell(0), (0, 0));
    assert_eq!(ca_pt_25_cell(u128::from(u32::MAX)), (0, u32::MAX));
    assert_eq!(ca_pt_25_cell(1u128 << 32), (1, 0));
    let toy_total = 2u128 << 32;
    assert_eq!(ca_pt_25_cell(toy_total - 1), (1, u32::MAX));
    assert_eq!(
        ca_pt_25_shard_bounds(257, u128::MAX - 2, u128::MAX),
        (256, 256)
    );
    assert_eq!(
        ca_pt_25_shard_bounds(257, u128::MAX - 1, u128::MAX),
        (256, 257)
    );

    let checkpoint = CaPt25Checkpoint {
        manifest_hash: "0123456789abcdef".to_owned(),
        shard_start: 10,
        shard_end: 20,
        next_cell: 14,
        cells_scanned: 4,
        qualifying_counters: 2,
        hit_cell: None,
        hit_source_index: None,
    };
    let decoded = CaPt25Checkpoint::decode(&checkpoint.encode()).unwrap();
    assert_eq!(decoded, checkpoint);
    decoded.validate("0123456789abcdef", 10, 20).unwrap();
    assert!(decoded.validate("different", 10, 20).is_err());
    assert!(decoded.validate("0123456789abcdef", 11, 20).is_err());
    assert!(decoded.validate("0123456789abcdef", 10, 21).is_err());
    let mut bad_next = decoded.clone();
    bad_next.next_cell = 21;
    assert!(bad_next.validate("0123456789abcdef", 10, 20).is_err());
    let mut hit = decoded.clone();
    hit.hit_cell = Some(13);
    hit.hit_source_index = Some(7);
    hit.validate("0123456789abcdef", 10, 20).unwrap();
    let mut corrupt = checkpoint.encode();
    corrupt.replace_range(
        corrupt.find("cells_scanned=4").unwrap() + 14
            ..corrupt.find("cells_scanned=4").unwrap() + 15,
        "5",
    );
    assert!(CaPt25Checkpoint::decode(&corrupt).is_err());
}

#[allow(clippy::too_many_arguments)]
fn replay_ca_pt_25_hit(
    signer: &mut Signer,
    public_key: &[u8; 2 * NODE_BYTES],
    sources: &[PublicFaultSource],
    candidates: &[Candidate],
    honest_candidate: Candidate,
    public_middle: &PublicMiddleTree,
    target: &Record,
    target_position: u32,
    top_leaf: u32,
    top_path: &[u8; TOP_PATH_BYTES],
    honest_root: [u8; NODE_BYTES],
    honest_counter: [u8; 4],
    honest_digits: [u32; 53],
    target_schedule: CaPt25Target,
    target_counter_number: u32,
    target_digits: [u32; 53],
    source_index: usize,
    source_schedule: CaPt25Target,
) -> (bool, bool) {
    let target_source = &sources[target_schedule.source_index];
    let source = &sources[source_index];
    assert_eq!(source_schedule.source_index, source_index);
    assert_ne!(target_source.message, source.message);
    assert!((0..53)
        .all(|chain| { honest_digits[chain].min(source.digits[chain]) <= target_digits[chain] }));
    let fault_candidate = candidates
        .iter()
        .copied()
        .find(|candidate| candidate.number != honest_candidate.number)
        .unwrap();
    let (honest_signature, _) = device_signature_for_iteration_with_middle_tree(
        signer,
        honest_candidate.number,
        honest_candidate.position,
        top_path,
    );
    assert!(verify(
        public_key,
        &fixture::message(honest_candidate.number),
        &honest_signature[..]
    ));
    let honest_top = scheme::top_wots(
        public_key,
        &fixture::message(honest_candidate.number),
        &honest_signature[..],
    );
    assert_eq!(honest_top.message.0, honest_root);
    assert_eq!(honest_top.counter, honest_counter);
    assert_eq!(honest_top.digits, honest_digits);
    assert!(honest_top.smallest_counters);

    let source_occurrence = if source_schedule.kind == 2 {
        source_schedule.site
    } else {
        t_occurrence_for_leaf(
            fault_candidate.position,
            u32::try_from(source_schedule.site).unwrap(),
        )
    };
    let ((faulted_signature, _), source_site_count) = fault::count(1, source_schedule.kind, || {
        fault::transient(
            1,
            source_schedule.kind,
            source_occurrence,
            source_schedule.bit,
            || {
                device_signature_for_iteration_with_middle_tree(
                    signer,
                    fault_candidate.number,
                    fault_candidate.position,
                    top_path,
                )
            },
        )
    });
    assert_eq!(source_site_count, 128);
    assert_eq!(fault::take_top_message(), source.message);
    let faulted_source_verifies = verify(
        public_key,
        &fixture::message(fault_candidate.number),
        &faulted_signature[..],
    );
    let faulted_top =
        scheme::top_wots_for_message(public_key, top_leaf, source.message, &faulted_signature[..]);
    assert_eq!(faulted_top.counter, source.counter);
    assert_eq!(faulted_top.digits, source.digits);
    assert!(faulted_top.smallest_counters);

    let mut minimum = [u32::MAX; 53];
    let mut values = [[0; NODE_BYTES]; 53];
    update_top_pool(&honest_signature, &honest_digits, &mut minimum, &mut values);
    update_top_pool(
        &faulted_signature,
        &source.digits,
        &mut minimum,
        &mut values,
    );
    let mut target_prefix = streamed_prefix(
        signer,
        target.number,
        &target.message,
        top_path,
        top_leaf,
        2,
        false,
    );
    assert_eq!(target_prefix.len(), AFTER_MIDDLE_LAYER);
    let honest_middle_path: &[u8; LOWER_PATH_BYTES] = target_prefix
        [AFTER_MIDDLE_WOTS..AFTER_MIDDLE_LAYER]
        .try_into()
        .unwrap();
    let target_faulted_path = scheme::regular_middle_path_with_public_fault(
        public_key,
        target_position,
        &public_middle.leaves,
        honest_middle_path,
        target_schedule.kind,
        target_schedule.site,
        target_schedule.bit,
    );
    assert_ne!(honest_middle_path, &target_faulted_path);
    target_prefix[AFTER_MIDDLE_WOTS..AFTER_MIDDLE_LAYER].copy_from_slice(&target_faulted_path);
    let (reconstructed_target, reconstructed_leaf) = scheme::middle_message_from_prefix_with_fault(
        public_key,
        &target.message,
        &target_prefix,
        None,
    );
    assert_eq!(reconstructed_leaf, top_leaf);
    assert_eq!(reconstructed_target, target_source.message);
    assert_eq!(
        target_schedule.occurrence,
        if target_schedule.kind == 2 {
            target_schedule.site
        } else {
            t_occurrence_for_leaf(
                target_position,
                u32::try_from(target_schedule.site).unwrap(),
            )
        }
    );

    let mut forged = [0; SIGNATURE_BYTES];
    forged[..AFTER_MIDDLE_LAYER].copy_from_slice(&target_prefix);
    forged[AFTER_MIDDLE_LAYER..AFTER_MIDDLE_LAYER + 4]
        .copy_from_slice(&target_counter_number.to_be_bytes());
    let pk_seed: &[u8; NODE_BYTES] = public_key[..NODE_BYTES].try_into().unwrap();
    let mut at = AFTER_MIDDLE_LAYER + 4;
    for chain in 0..53 {
        assert!(minimum[chain] <= target_digits[chain]);
        let value = scheme::advance_top_chain(
            pk_seed,
            top_leaf,
            chain,
            values[chain],
            minimum[chain],
            target_digits[chain],
        );
        forged[at..at + NODE_BYTES].copy_from_slice(&value);
        at += NODE_BYTES;
    }
    assert_eq!(at, AFTER_TOP_WOTS);
    forged[AFTER_TOP_WOTS..].copy_from_slice(top_path);
    assert!(verify(public_key, &target.message, &forged));
    (
        is_canonical(public_key, &target.message, &forged),
        faulted_source_verifies,
    )
}

#[derive(Clone, Copy)]
struct CaPt25Target {
    source_index: usize,
    kind: u8,
    site: u64,
    bit: u8,
    occurrence: u64,
}

fn verify_ca_pt_25_fleet_gate(
    key: &SigningKey,
    public_key: &[u8; 2 * NODE_BYTES],
    signer: &mut Signer,
) {
    const TARGET_ITERATION: u32 = 3_281;
    const ALL_SCHEDULES: usize = 2 * 128 * 160;

    verify_ca_pt_25_pure_self_tests();
    let q = std::env::var("BONSAI_CA_PT_25_SHARD_Q")
        .map(|value| value.parse::<u128>().expect("shard q must be a u128"))
        .unwrap_or(0);
    let shard_count = std::env::var("BONSAI_CA_PT_25_SHARD_COUNT")
        .map(|value| value.parse::<u128>().expect("shard count must be a u128"))
        .unwrap_or(1);
    assert!(shard_count > 0 && q < shard_count);
    let checkpoint_interval = std::env::var("BONSAI_CA_PT_25_CHECKPOINT_INTERVAL")
        .map(|value| {
            value
                .parse::<u128>()
                .expect("checkpoint interval must be a u128")
        })
        .unwrap_or(1_000_000);
    assert!(checkpoint_interval > 0);
    let checkpoint_path = std::env::var_os("BONSAI_CA_PT_25_CHECKPOINT").map(PathBuf::from);
    let run = std::env::var_os("BONSAI_CA_PT_25_RUN").is_some();
    assert!(!run || checkpoint_path.is_some());

    let positions = scheme::fixture_positions(20_000);
    let target_position = positions[TARGET_ITERATION as usize];
    let top_leaf = target_position >> 16;
    let mut target = Record::sign(
        key,
        Candidate {
            number: TARGET_ITERATION,
            position: target_position,
        },
    );
    let top_path: [u8; TOP_PATH_BYTES] = target.signature[SIGNATURE_BYTES - TOP_PATH_BYTES..]
        .try_into()
        .unwrap();
    target.signature.fill(0);
    assert!(target.signature.iter().all(|&byte| byte == 0));
    let candidates = positions
        .iter()
        .copied()
        .enumerate()
        .filter_map(|(number, position)| {
            (position >> 16 == top_leaf
                && number as u32 != TARGET_ITERATION
                && ((position >> 8) & 0xff) < 128)
                .then_some(Candidate {
                    number: u32::try_from(number).unwrap(),
                    position,
                })
        })
        .collect::<Vec<_>>();
    let honest_candidate = candidates[0];
    let public_middle = public_middle_tree_without_top_wots(signer, honest_candidate, &top_path);
    let (sources, duplicate_source_roots, source_counter_probes) =
        derive_public_fault_sources(public_key, top_leaf, target_position, &public_middle);
    assert_eq!(
        sources.len() + duplicate_source_roots as usize,
        ALL_SCHEDULES
    );
    let honest_root = scheme::reconstruct_middle_message_with_fault(
        public_key,
        target_position,
        &public_middle.leaves,
        &public_middle.path,
        None,
    );
    assert!(sources.iter().all(|source| source.message != honest_root));
    let (honest_counter, honest_digits, honest_counter_probes) =
        scheme::top_digits(public_key, top_leaf, honest_root);
    let (honest_signature, _) = device_signature_for_iteration_with_middle_tree(
        signer,
        honest_candidate.number,
        honest_candidate.position,
        &top_path,
    );
    assert!(verify(
        public_key,
        &fixture::message(honest_candidate.number),
        &honest_signature[..]
    ));
    let honest_top = scheme::top_wots(
        public_key,
        &fixture::message(honest_candidate.number),
        &honest_signature[..],
    );
    assert_eq!(honest_top.message.0, honest_root);
    assert_eq!(honest_top.counter, honest_counter);
    assert_eq!(honest_top.digits, honest_digits);

    let source_by_root = sources
        .iter()
        .enumerate()
        .map(|(index, source)| (source.message, index))
        .collect::<HashMap<_, _>>();
    let mut all_schedule_aliases = Vec::with_capacity(ALL_SCHEDULES);
    for kind in [2u8, 1] {
        for site in 0..128u64 {
            for bit in 0..160u8 {
                let occurrence = if kind == 2 {
                    site
                } else {
                    t_occurrence_for_leaf(target_position, u32::try_from(site).unwrap())
                };
                let root = scheme::reconstruct_middle_message_with_fault(
                    public_key,
                    target_position,
                    &public_middle.leaves,
                    &public_middle.path,
                    Some((kind, occurrence, bit)),
                );
                let source_index = source_by_root[&root];
                all_schedule_aliases.push(CaPt25Target {
                    source_index,
                    kind,
                    site,
                    bit,
                    occurrence,
                });
            }
        }
    }
    assert_eq!(all_schedule_aliases.len(), ALL_SCHEDULES);
    let mut targets = all_schedule_aliases
        .iter()
        .copied()
        .filter(|schedule| {
            target_prefix_can_verify(target_position, schedule.kind, schedule.occurrence)
        })
        .collect::<Vec<_>>();
    targets.sort_unstable_by(|left, right| {
        sources[left.source_index]
            .message
            .cmp(&sources[right.source_index].message)
            .then_with(|| {
                (
                    left.kind,
                    left.site,
                    left.bit,
                    left.occurrence,
                    left.source_index,
                )
                    .cmp(&(
                        right.kind,
                        right.site,
                        right.bit,
                        right.occurrence,
                        right.source_index,
                    ))
            })
    });
    targets.dedup_by(|left, right| {
        sources[left.source_index].message == sources[right.source_index].message
    });
    assert_eq!(targets.len(), 39_520);

    let mut aliases_by_root = HashMap::<[u8; NODE_BYTES], Vec<usize>>::new();
    for (source_index, source) in sources.iter().enumerate() {
        aliases_by_root
            .entry(source.message)
            .or_default()
            .push(source_index);
    }
    let executable_bytes = fs::read(std::env::current_exe().unwrap()).unwrap();
    let executable_identity = Blake2b512::new()
        .chain_update(b"CA-PT-25/executable-identity/v1")
        .chain_update(env!("CARGO_PKG_NAME").as_bytes())
        .chain_update(env!("CARGO_PKG_VERSION").as_bytes())
        .chain_update(u64::try_from(executable_bytes.len()).unwrap().to_be_bytes())
        .chain_update(&executable_bytes)
        .chain_update(include_bytes!("main.rs"))
        .chain_update(include_bytes!("../build.rs"))
        .chain_update(include_bytes!("../Cargo.toml"))
        .chain_update(include_bytes!("../Cargo.lock"))
        .chain_update(include_bytes!(concat!(env!("OUT_DIR"), "/scheme.rs")))
        .chain_update(include_bytes!(concat!(env!("OUT_DIR"), "/fast.rs")))
        .finalize();
    let mut manifest = Blake2b512::new()
        .chain_update(b"CA-PT-25/manifest/v1")
        .chain_update(CA_PT_25_PREDICATE_VERSION.as_bytes())
        .chain_update(&executable_identity[..32])
        .chain_update(public_key)
        .chain_update(TARGET_ITERATION.to_be_bytes())
        .chain_update(target_position.to_be_bytes())
        .chain_update(top_leaf.to_be_bytes())
        .chain_update(u64::try_from(target.message.len()).unwrap().to_be_bytes())
        .chain_update(&target.message)
        .chain_update(top_path)
        .chain_update(honest_candidate.number.to_be_bytes())
        .chain_update(honest_candidate.position.to_be_bytes())
        .chain_update(fixture::message(honest_candidate.number))
        .chain_update(honest_root)
        .chain_update(honest_counter)
        .chain_update(&honest_signature[AFTER_MIDDLE_LAYER..AFTER_TOP_WOTS]);
    for digit in honest_digits {
        manifest.update(digit.to_be_bytes());
    }
    for source in &sources {
        manifest.update(source.message);
        manifest.update(source.counter);
        for digit in source.digits {
            manifest.update(digit.to_be_bytes());
        }
        manifest.update([source.kind]);
        manifest.update(source.site.to_be_bytes());
        manifest.update([source.bit]);
        manifest.update(source.counter_probes.to_be_bytes());
    }
    for schedule in &all_schedule_aliases {
        manifest.update(u64::try_from(schedule.source_index).unwrap().to_be_bytes());
        manifest.update([schedule.kind]);
        manifest.update(schedule.site.to_be_bytes());
        manifest.update([schedule.bit]);
        manifest.update(schedule.occurrence.to_be_bytes());
    }
    for schedule in &targets {
        manifest.update(sources[schedule.source_index].message);
        manifest.update(u64::try_from(schedule.source_index).unwrap().to_be_bytes());
        manifest.update([schedule.kind]);
        manifest.update(schedule.site.to_be_bytes());
        manifest.update([schedule.bit]);
        manifest.update(schedule.occurrence.to_be_bytes());
        let aliases = &aliases_by_root[&sources[schedule.source_index].message];
        manifest.update(u64::try_from(aliases.len()).unwrap().to_be_bytes());
        for alias in aliases {
            manifest.update(u64::try_from(*alias).unwrap().to_be_bytes());
        }
    }
    let manifest_digest = manifest.finalize();
    let manifest_hash = bytes_hex(&manifest_digest[..32]);
    let executable_identity_hash = bytes_hex(&executable_identity[..32]);

    let total_cells = u128::try_from(targets.len()).unwrap() << 32;
    let expected_total = 39_520u128 << 32;
    assert_eq!(total_cells, expected_total);
    let (shard_start, shard_end) = ca_pt_25_shard_bounds(total_cells, q, shard_count);
    assert!(shard_start <= shard_end && shard_end <= total_cells);
    let first_cell = (shard_start < shard_end).then_some(shard_start);
    let last_cell = (shard_start < shard_end).then_some(shard_end - 1);
    let checkpoint_loaded = checkpoint_path
        .as_ref()
        .is_some_and(|path| path.try_exists().unwrap());
    let mut checkpoint = if let Some(path) = checkpoint_path
        .as_ref()
        .filter(|path| path.try_exists().unwrap())
    {
        CaPt25Checkpoint::decode(&fs::read_to_string(path).unwrap()).unwrap()
    } else {
        CaPt25Checkpoint {
            manifest_hash: manifest_hash.clone(),
            shard_start,
            shard_end,
            next_cell: shard_start,
            cells_scanned: 0,
            qualifying_counters: 0,
            hit_cell: None,
            hit_source_index: None,
        }
    };
    checkpoint
        .validate(&manifest_hash, shard_start, shard_end)
        .unwrap();
    println!(
        "CA_PT_25_FLEET_GATE={{\"checkpoint_loaded\":{checkpoint_loaded},\"checkpoint_version\":\"{CA_PT_25_CHECKPOINT_VERSION}\",\"executable_identity_hash\":\"{executable_identity_hash}\",\"first_cell_id\":{},\"hit_resume_supported\":true,\"honest_counter_probes\":{honest_counter_probes},\"last_cell_id\":{},\"manifest_hash\":\"{manifest_hash}\",\"next_cell_id\":{},\"predicate_version\":\"{CA_PT_25_PREDICATE_VERSION}\",\"q\":{q},\"run_requested\":{run},\"self_tests_passed\":true,\"shard_count\":{shard_count},\"shard_end_exclusive\":{shard_end},\"shard_start\":{shard_start},\"source_counter_probes\":{source_counter_probes},\"source_exposure_model\":\"streamed_top_wots_even_if_complete_source_rejects\",\"source_revision_bound_by_generated_bytes\":true,\"target_count\":{},\"total_cells\":{total_cells},\"u32_max_in_domain\":true}}",
        first_cell.map_or("null".to_owned(), |cell| cell.to_string()),
        last_cell.map_or("null".to_owned(), |cell| cell.to_string()),
        checkpoint.next_cell,
        targets.len(),
    );
    if !run {
        return;
    }

    let checkpoint_path = checkpoint_path.unwrap();
    let pool = sources
        .iter()
        .map(|source| source.digits)
        .collect::<Vec<_>>();
    let index = TwoSourceIndex::new(pool.clone());
    let replay_hit = |signer: &mut Signer, cell_id: u128, source_index: usize| {
        let (root_index, counter) = ca_pt_25_cell(cell_id);
        let target_schedule = targets[root_index];
        let target_source = &sources[target_schedule.source_index];
        let digits =
            scheme::TopDigitCounterSearch::new(public_key, top_leaf, target_source.message)
                .qualifying_digits(counter)
                .expect("checkpointed hit counter must qualify");
        let aliases = &aliases_by_root[&target_source.message];
        assert_eq!(
            index.exact_fault_partner_for_honest(&honest_digits, &digits, aliases),
            Some(source_index)
        );
        assert_ne!(sources[source_index].message, honest_root);
        assert_ne!(target_source.message, honest_root);
        assert_ne!(sources[source_index].message, target_source.message);
        let (canonical, faulted_source_verifies) = replay_ca_pt_25_hit(
            signer,
            public_key,
            &sources,
            &candidates,
            honest_candidate,
            &public_middle,
            &target,
            target_position,
            top_leaf,
            &top_path,
            honest_root,
            honest_counter,
            honest_digits,
            target_schedule,
            counter,
            digits,
            source_index,
            CaPt25Target {
                source_index,
                kind: sources[source_index].kind,
                site: sources[source_index].site,
                bit: sources[source_index].bit,
                occurrence: if sources[source_index].kind == 2 {
                    sources[source_index].site
                } else {
                    t_occurrence_for_leaf(
                        target_position,
                        u32::try_from(sources[source_index].site).unwrap(),
                    )
                },
            },
        );
        (
            canonical,
            faulted_source_verifies,
            root_index,
            counter,
            target_schedule,
        )
    };
    if let (Some(cell_id), Some(source_index)) = (checkpoint.hit_cell, checkpoint.hit_source_index)
    {
        let source_index = usize::try_from(source_index).unwrap();
        let (canonical, faulted_source_verifies, root_index, counter, target_schedule) =
            replay_hit(signer, cell_id, source_index);
        println!(
            "CA_PT_25_FLEET_RESULT={{\"cell_id\":{cell_id},\"counter\":{counter},\"faulted_source_signature_verifies\":{faulted_source_verifies},\"forgery_claim\":true,\"forgery_verified\":true,\"hit_replayed_from_checkpoint\":true,\"manifest_hash\":\"{manifest_hash}\",\"q\":{q},\"root_index\":{root_index},\"shard_count\":{shard_count},\"signature_canonical\":{canonical},\"source_index\":{source_index},\"source_root\":\"{}\",\"target_root\":\"{}\",\"target_schedule\":{{\"kind\":{},\"site\":{},\"bit\":{},\"occurrence\":{}}}}}",
            bytes_hex(&sources[source_index].message),
            bytes_hex(&sources[target_schedule.source_index].message),
            target_schedule.kind,
            target_schedule.site,
            target_schedule.bit,
            target_schedule.occurrence,
        );
        return;
    }
    let mut since_checkpoint = 0u128;
    let mut last_cross_checked_root = None;
    while checkpoint.next_cell < shard_end {
        let (root_index, _) = ca_pt_25_cell(checkpoint.next_cell);
        let target_schedule = targets[root_index];
        let target_source = &sources[target_schedule.source_index];
        let search =
            scheme::TopDigitCounterSearch::new(public_key, top_leaf, target_source.message);
        let root_end = shard_end.min((u128::try_from(root_index).unwrap() + 1) << 32);
        while checkpoint.next_cell < root_end {
            let cell_id = checkpoint.next_cell;
            let (_, counter) = ca_pt_25_cell(cell_id);
            let digits = search.qualifying_digits(counter);
            checkpoint.next_cell += 1;
            checkpoint.cells_scanned += 1;
            since_checkpoint += 1;
            if let Some(digits) = digits {
                checkpoint.qualifying_counters += 1;
                let aliases = &aliases_by_root[&target_source.message];
                let selected =
                    index.exact_fault_partner_for_honest(&honest_digits, &digits, aliases);
                if last_cross_checked_root != Some(root_index) {
                    assert_eq!(
                        selected,
                        simple_exact_fault_partner(&pool, &honest_digits, &digits, aliases)
                    );
                    last_cross_checked_root = Some(root_index);
                }
                if let Some(source_index) = selected {
                    let (
                        canonical,
                        faulted_source_verifies,
                        root_index,
                        replayed_counter,
                        target_schedule,
                    ) = replay_hit(signer, cell_id, source_index);
                    assert_eq!(replayed_counter, counter);
                    checkpoint.hit_cell = Some(cell_id);
                    checkpoint.hit_source_index = Some(u128::try_from(source_index).unwrap());
                    atomic_write_checkpoint(&checkpoint_path, &checkpoint).unwrap();
                    println!(
                        "CA_PT_25_FLEET_RESULT={{\"cell_id\":{cell_id},\"counter\":{counter},\"faulted_source_signature_verifies\":{faulted_source_verifies},\"forgery_claim\":true,\"forgery_verified\":true,\"hit_replayed_from_checkpoint\":false,\"manifest_hash\":\"{manifest_hash}\",\"q\":{q},\"root_index\":{root_index},\"shard_count\":{shard_count},\"signature_canonical\":{canonical},\"source_index\":{source_index},\"source_root\":\"{}\",\"target_root\":\"{}\",\"target_schedule\":{{\"kind\":{},\"site\":{},\"bit\":{},\"occurrence\":{}}}}}",
                        bytes_hex(&sources[source_index].message),
                        bytes_hex(&sources[target_schedule.source_index].message),
                        target_schedule.kind,
                        target_schedule.site,
                        target_schedule.bit,
                        target_schedule.occurrence,
                    );
                    return;
                }
            }
            if since_checkpoint >= checkpoint_interval {
                atomic_write_checkpoint(&checkpoint_path, &checkpoint).unwrap();
                since_checkpoint = 0;
                eprintln!(
                    "CA_PT_25_FLEET_PROGRESS={{\"cells_scanned\":{},\"manifest_hash\":\"{manifest_hash}\",\"next_cell_id\":{},\"qualifying_counters\":{}}}",
                    checkpoint.cells_scanned,
                    checkpoint.next_cell,
                    checkpoint.qualifying_counters,
                );
            }
        }
    }
    atomic_write_checkpoint(&checkpoint_path, &checkpoint).unwrap();
    println!(
        "CA_PT_25_FLEET_RESULT={{\"cells_scanned\":{},\"forgery_claim\":false,\"forgery_verified\":false,\"manifest_hash\":\"{manifest_hash}\",\"q\":{q},\"qualifying_counters\":{},\"shard_count\":{shard_count},\"shard_end_exclusive\":{shard_end},\"shard_exhausted\":true,\"shard_start\":{shard_start}}}",
        checkpoint.cells_scanned,
        checkpoint.qualifying_counters,
    );
}

fn verify_ca_pt_25_source_exposures(
    key: &SigningKey,
    public_key: &[u8; 2 * NODE_BYTES],
    signer: &mut Signer,
) {
    const TARGET_ITERATION: u32 = 3_281;
    const SCHEDULES_PER_KIND: usize = 128 * 160;
    const ALL_SCHEDULES: usize = 2 * SCHEDULES_PER_KIND;

    let schedule_start = std::env::var("BONSAI_CA_PT_25_EXPOSURE_START")
        .map(|value| {
            value
                .parse::<usize>()
                .expect("exposure start must be a usize")
        })
        .unwrap_or(0);
    let schedule_count = std::env::var("BONSAI_CA_PT_25_EXPOSURE_COUNT")
        .map(|value| {
            value
                .parse::<usize>()
                .expect("exposure count must be a usize")
        })
        .unwrap_or(1);
    assert!(schedule_count > 0);
    let schedule_end = schedule_start.checked_add(schedule_count).unwrap();
    assert!(schedule_start < ALL_SCHEDULES && schedule_end <= ALL_SCHEDULES);

    let positions = scheme::fixture_positions(20_000);
    let target_position = positions[TARGET_ITERATION as usize];
    let top_leaf = target_position >> 16;
    let target = Record::sign(
        key,
        Candidate {
            number: TARGET_ITERATION,
            position: target_position,
        },
    );
    let top_path: [u8; TOP_PATH_BYTES] = target.signature[SIGNATURE_BYTES - TOP_PATH_BYTES..]
        .try_into()
        .unwrap();
    let replay_candidate = positions
        .iter()
        .copied()
        .enumerate()
        .find_map(|(number, position)| {
            (position >> 16 == top_leaf
                && number as u32 != TARGET_ITERATION
                && ((position >> 8) & 0xff) < 128)
                .then_some(Candidate {
                    number: u32::try_from(number).unwrap(),
                    position,
                })
        })
        .unwrap();
    let public_middle = public_middle_tree_without_top_wots(signer, replay_candidate, &top_path);
    let (sources, duplicate_source_roots, source_counter_probes) =
        derive_public_fault_sources(public_key, top_leaf, target_position, &public_middle);
    assert_eq!(
        sources.len() + duplicate_source_roots as usize,
        ALL_SCHEDULES
    );
    let source_by_root = sources
        .iter()
        .enumerate()
        .map(|(index, source)| (source.message, index))
        .collect::<HashMap<_, _>>();

    let mut complete_valid = 0usize;
    let mut complete_invalid = 0usize;
    let mut top_wots_exposures_valid = 0usize;
    for schedule_id in schedule_start..schedule_end {
        let (kind, within_kind) = if schedule_id < SCHEDULES_PER_KIND {
            (2u8, schedule_id)
        } else {
            (1u8, schedule_id - SCHEDULES_PER_KIND)
        };
        let site = u64::try_from(within_kind / 160).unwrap();
        let bit = u8::try_from(within_kind % 160).unwrap();
        let oracle_occurrence = if kind == 2 {
            site
        } else {
            t_occurrence_for_leaf(target_position, u32::try_from(site).unwrap())
        };
        let expected_root = scheme::reconstruct_middle_message_with_fault(
            public_key,
            target_position,
            &public_middle.leaves,
            &public_middle.path,
            Some((kind, oracle_occurrence, bit)),
        );
        let source = &sources[source_by_root[&expected_root]];
        let replay_occurrence = if kind == 2 {
            site
        } else {
            t_occurrence_for_leaf(replay_candidate.position, u32::try_from(site).unwrap())
        };
        let (prefix, source_site_count) = fault::count(1, kind, || {
            fault::transient(1, kind, replay_occurrence, bit, || {
                streamed_prefix(
                    signer,
                    replay_candidate.number,
                    &fixture::message(replay_candidate.number),
                    &top_path,
                    top_leaf,
                    2,
                    true,
                )
            })
        });
        assert_eq!(source_site_count, 128);
        assert_eq!(prefix.len(), AFTER_TOP_WOTS);
        assert_eq!(fault::take_top_message(), expected_root);
        let exposed = scheme::top_wots_for_message(public_key, top_leaf, expected_root, &prefix);
        assert_eq!(exposed.counter, source.counter);
        assert_eq!(exposed.digits, source.digits);
        assert!(exposed.smallest_counters);

        let mut signature = prefix;
        drain(signer, &mut signature, SIGNATURE_BYTES);
        assert!(scheme::top_only_valid(
            public_key,
            top_leaf,
            expected_root,
            &signature
        ));
        top_wots_exposures_valid += 1;
        let complete_verifies = verify(
            public_key,
            &fixture::message(replay_candidate.number),
            &signature,
        );
        assert_eq!(
            complete_verifies,
            target_prefix_can_verify(replay_candidate.position, kind, replay_occurrence)
        );
        if complete_verifies {
            complete_valid += 1;
        } else {
            complete_invalid += 1;
        }
    }

    println!(
        "CA_PT_25_SOURCE_EXPOSURE_RESULT={{\"complete_invalid\":{complete_invalid},\"complete_valid\":{complete_valid},\"duplicate_source_roots\":{duplicate_source_roots},\"expected_full_universe_complete_invalid\":1440,\"expected_full_universe_complete_valid\":39520,\"full_universe\":{},\"replay_iteration\":{},\"replay_middle_leaf\":{},\"schedule_count\":{schedule_count},\"schedule_end_exclusive\":{schedule_end},\"schedule_start\":{schedule_start},\"source_counter_probes\":{source_counter_probes},\"top_wots_exposures_valid\":{top_wots_exposures_valid}}}",
        schedule_start == 0 && schedule_end == ALL_SCHEDULES,
        replay_candidate.number,
        (replay_candidate.position >> 8) & 0xff,
    );
}

fn verify_multi_root_honest_fault_search(
    key: &SigningKey,
    public_key: &[u8; 2 * NODE_BYTES],
    signer: &mut Signer,
) {
    const TARGET_ITERATION: u32 = 3_281;
    const PUBLIC_SOURCE_SCHEDULES: usize = 2 * 128 * 160;
    const CROSS_CHECK_CELLS: u64 = 16;

    let counter_start = std::env::var("BONSAI_MULTI_ROOT_COUNTER_START")
        .map(|value| {
            value
                .parse::<u32>()
                .expect("BONSAI_MULTI_ROOT_COUNTER_START must be a u32")
        })
        .unwrap_or(0);
    let counter_count = std::env::var("BONSAI_MULTI_ROOT_COUNTER_COUNT")
        .map(|value| {
            value
                .parse::<u64>()
                .expect("BONSAI_MULTI_ROOT_COUNTER_COUNT must be a u64")
        })
        .unwrap_or(100_000);
    assert!(counter_count > 0);
    let counter_end = u64::from(counter_start)
        .checked_add(counter_count)
        .expect("counter rectangle overflowed u64");
    assert!(counter_end <= u64::from(u32::MAX) + 1);
    let requested_root_start = std::env::var("BONSAI_MULTI_ROOT_ROOT_START")
        .map(|value| {
            value
                .parse::<usize>()
                .expect("BONSAI_MULTI_ROOT_ROOT_START must be a usize")
        })
        .unwrap_or(0);
    let requested_root_count = std::env::var("BONSAI_MULTI_ROOT_ROOT_COUNT")
        .map(|value| {
            value
                .parse::<usize>()
                .expect("BONSAI_MULTI_ROOT_ROOT_COUNT must be a usize")
        })
        .unwrap_or(64);
    assert!(requested_root_count > 0);

    let positions = scheme::fixture_positions(20_000);
    let target_position = positions[TARGET_ITERATION as usize];
    let top_leaf = target_position >> 16;
    let mut target = Record::sign(
        key,
        Candidate {
            number: TARGET_ITERATION,
            position: target_position,
        },
    );
    let top_path: [u8; TOP_PATH_BYTES] = target.signature[SIGNATURE_BYTES - TOP_PATH_BYTES..]
        .try_into()
        .unwrap();
    target.signature.fill(0);
    assert!(target.signature.iter().all(|&byte| byte == 0));
    let candidates = positions
        .iter()
        .copied()
        .enumerate()
        .filter_map(|(number, position)| {
            (position >> 16 == top_leaf
                && number as u32 != TARGET_ITERATION
                && ((position >> 8) & 0xff) < 128)
                .then_some(Candidate {
                    number: u32::try_from(number).unwrap(),
                    position,
                })
        })
        .collect::<Vec<_>>();
    let honest_candidate = candidates[0];
    let source_derivation_started = Instant::now();
    let public_middle = public_middle_tree_without_top_wots(signer, honest_candidate, &top_path);
    let (sources, duplicate_source_roots, source_counter_probes) =
        derive_public_fault_sources(public_key, top_leaf, target_position, &public_middle);
    let source_derivation_seconds = source_derivation_started.elapsed().as_secs_f64();
    assert_eq!(
        sources.len() + usize::try_from(duplicate_source_roots).unwrap(),
        PUBLIC_SOURCE_SCHEDULES
    );
    let honest_root = scheme::reconstruct_middle_message_with_fault(
        public_key,
        target_position,
        &public_middle.leaves,
        &public_middle.path,
        None,
    );
    let (honest_counter, honest_digits, honest_counter_probes) =
        scheme::top_digits(public_key, top_leaf, honest_root);
    let pool = sources
        .iter()
        .map(|source| source.digits)
        .collect::<Vec<_>>();
    let index = TwoSourceIndex::new(pool.clone());
    let mut aliases_by_root = HashMap::<[u8; NODE_BYTES], Vec<usize>>::new();
    for (source_index, source) in sources.iter().enumerate() {
        aliases_by_root
            .entry(source.message)
            .or_default()
            .push(source_index);
    }
    let mut compatible_roots = sources
        .iter()
        .enumerate()
        .filter_map(|(source_index, source)| {
            let occurrence = if source.kind == 2 {
                source.site
            } else {
                t_occurrence_for_leaf(target_position, u32::try_from(source.site).unwrap())
            };
            target_prefix_can_verify(target_position, source.kind, occurrence)
                .then_some((source_index, occurrence))
        })
        .collect::<Vec<_>>();
    compatible_roots.sort_unstable_by(|&(left, left_occurrence), &(right, right_occurrence)| {
        sources[left]
            .message
            .cmp(&sources[right].message)
            .then_with(|| {
                (
                    sources[left].kind,
                    sources[left].site,
                    sources[left].bit,
                    left_occurrence,
                )
                    .cmp(&(
                        sources[right].kind,
                        sources[right].site,
                        sources[right].bit,
                        right_occurrence,
                    ))
            })
            .then_with(|| left.cmp(&right))
    });
    compatible_roots.dedup_by(|left, right| sources[left.0].message == sources[right.0].message);
    assert_eq!(compatible_roots.len(), 39_520);
    assert!(requested_root_start < compatible_roots.len());
    let root_end = requested_root_start
        .checked_add(requested_root_count)
        .unwrap()
        .min(compatible_roots.len());
    let root_count = root_end - requested_root_start;
    let exact_rectangle_cells = u64::try_from(root_count).unwrap() * counter_count;
    let first_cell_id =
        (u64::try_from(requested_root_start).unwrap() << 32) | u64::from(counter_start);
    let last_cell_id = (u64::try_from(root_end - 1).unwrap() << 32) | (counter_end - 1);
    let mut target_table_hasher = Blake2b512::new().chain_update(b"CA08/multi-root-table/v1");
    for &(source_index, occurrence) in &compatible_roots {
        let source = &sources[source_index];
        target_table_hasher.update(source.message);
        target_table_hasher.update([source.kind]);
        target_table_hasher.update(source.site.to_be_bytes());
        target_table_hasher.update([source.bit]);
        target_table_hasher.update(occurrence.to_be_bytes());
        target_table_hasher.update(u64::try_from(source_index).unwrap().to_be_bytes());
    }
    let target_table_digest = target_table_hasher.finalize();
    let target_table_hash = bytes_hex(&target_table_digest[..32]);
    let manifest_digest = Blake2b512::new()
        .chain_update(b"CA08/multi-root-manifest/v1")
        .chain_update(&target_table_digest[..32])
        .chain_update(u64::try_from(requested_root_start).unwrap().to_be_bytes())
        .chain_update(u64::try_from(root_count).unwrap().to_be_bytes())
        .chain_update(counter_start.to_be_bytes())
        .chain_update(counter_count.to_be_bytes())
        .finalize();
    let manifest_hash = bytes_hex(&manifest_digest[..32]);

    let search_started = Instant::now();
    let mut cells = 0u64;
    let mut qualifying_counters = 0u64;
    let mut cross_checked = 0u64;
    let mut hit = None;
    'roots: for compatible_root_index in requested_root_start..root_end {
        let (target_source_index, target_occurrence) = compatible_roots[compatible_root_index];
        let target_source = &sources[target_source_index];
        let target_aliases = &aliases_by_root[&target_source.message];
        let search =
            scheme::TopDigitCounterSearch::new(public_key, top_leaf, target_source.message);
        for raw_counter in u64::from(counter_start)..counter_end {
            cells += 1;
            let counter = u32::try_from(raw_counter).unwrap();
            let Some(digits) = search.qualifying_digits(counter) else {
                continue;
            };
            qualifying_counters += 1;
            let selected =
                index.exact_fault_partner_for_honest(&honest_digits, &digits, target_aliases);
            if cross_checked < CROSS_CHECK_CELLS {
                let simple =
                    simple_exact_fault_partner(&pool, &honest_digits, &digits, target_aliases);
                assert_eq!(selected, simple);
                cross_checked += 1;
            }
            if let Some(source_index) = selected {
                hit = Some((
                    compatible_root_index,
                    target_source_index,
                    target_occurrence,
                    counter,
                    digits,
                    source_index,
                ));
                break 'roots;
            }
        }
        let completed = compatible_root_index - requested_root_start + 1;
        if completed % 16 == 0 || compatible_root_index + 1 == root_end {
            eprintln!(
                "CA_08_MULTI_ROOT_PROGRESS={{\"counter_end_exclusive\":{counter_end},\"counter_start\":{counter_start},\"qualifying_counters\":{qualifying_counters},\"root_end_exclusive\":{root_end},\"root_start\":{requested_root_start},\"roots_completed\":{completed},\"search_cells\":{cells}}}"
            );
        }
    }
    let search_seconds = search_started.elapsed().as_secs_f64();
    let end_to_end_cells_per_second = cells as f64 / search_seconds;
    let estimate_low_seconds = 2f64.powf(40.718) / end_to_end_cells_per_second;
    let estimate_high_seconds = 2f64.powf(43.649) / end_to_end_cells_per_second;

    let Some((
        compatible_root_index,
        target_source_index,
        target_occurrence,
        target_counter_number,
        target_digits,
        source_index,
    )) = hit
    else {
        assert_eq!(cells, exact_rectangle_cells);
        println!(
            "CA_08_MULTI_ROOT_HONEST_FAULT_RESULT={{\"benchmark_rectangle_not_checkpointed_fleet_search\":true,\"counter_count\":{counter_count},\"counter_end_exclusive\":{counter_end},\"counter_start\":{counter_start},\"cross_checked_qualifying_cells\":{cross_checked},\"distinct_source_roots\":{},\"duplicate_source_roots\":{duplicate_source_roots},\"end_to_end_search_cells_per_second\":{end_to_end_cells_per_second:.3},\"estimated_2_pow_40_718_seconds\":{estimate_low_seconds:.6},\"estimated_2_pow_43_649_seconds\":{estimate_high_seconds:.6},\"exact_rectangle_cells\":{exact_rectangle_cells},\"first_cell_id\":{first_cell_id},\"forgery_claim\":false,\"forgery_verified\":false,\"hit_found\":false,\"honest_counter_probes\":{honest_counter_probes},\"last_cell_id\":{last_cell_id},\"manifest_hash\":\"{manifest_hash}\",\"qualifying_counters\":{qualifying_counters},\"rectangle_exhausted\":true,\"root_count\":{root_count},\"root_end_exclusive\":{root_end},\"root_start\":{requested_root_start},\"search_seconds\":{search_seconds:.6},\"source_counter_probes\":{source_counter_probes},\"source_derivation_seconds\":{source_derivation_seconds:.6},\"target_table_hash\":\"{target_table_hash}\",\"total_verifier_compatible_roots\":{}}}",
            sources.len(),
            compatible_roots.len(),
        );
        return;
    };

    let target_source = &sources[target_source_index];
    let source = &sources[source_index];
    assert_ne!(target_source.message, source.message);
    assert!((0..53).any(|chain| honest_digits[chain] > target_digits[chain]));
    assert!((0..53).any(|chain| source.digits[chain] > target_digits[chain]));
    assert!((0..53)
        .all(|chain| { honest_digits[chain].min(source.digits[chain]) <= target_digits[chain] }));

    let fault_candidate = candidates
        .iter()
        .copied()
        .find(|candidate| {
            candidate.number != honest_candidate.number && {
                let occurrence = if source.kind == 2 {
                    source.site
                } else {
                    t_occurrence_for_leaf(candidate.position, u32::try_from(source.site).unwrap())
                };
                target_prefix_can_verify(candidate.position, source.kind, occurrence)
            }
        })
        .unwrap();
    let (honest_signature, _) = device_signature_for_iteration_with_middle_tree(
        signer,
        honest_candidate.number,
        honest_candidate.position,
        &top_path,
    );
    assert!(verify(
        public_key,
        &fixture::message(honest_candidate.number),
        &honest_signature[..]
    ));
    let honest_top = scheme::top_wots(
        public_key,
        &fixture::message(honest_candidate.number),
        &honest_signature[..],
    );
    assert_eq!(honest_top.message.0, honest_root);
    assert_eq!(honest_top.counter, honest_counter);
    assert_eq!(honest_top.digits, honest_digits);

    let source_occurrence = if source.kind == 2 {
        source.site
    } else {
        t_occurrence_for_leaf(
            fault_candidate.position,
            u32::try_from(source.site).unwrap(),
        )
    };
    let ((faulted_signature, _), source_site_count) = fault::count(1, source.kind, || {
        fault::transient(1, source.kind, source_occurrence, source.bit, || {
            device_signature_for_iteration_with_middle_tree(
                signer,
                fault_candidate.number,
                fault_candidate.position,
                &top_path,
            )
        })
    });
    assert_eq!(source_site_count, 128);
    assert_eq!(fault::take_top_message(), source.message);
    let faulted_source_verifies = verify(
        public_key,
        &fixture::message(fault_candidate.number),
        &faulted_signature[..],
    );
    assert!(faulted_source_verifies);
    let faulted_top =
        scheme::top_wots_for_message(public_key, top_leaf, source.message, &faulted_signature[..]);
    assert_eq!(faulted_top.digits, source.digits);

    let mut minimum = [u32::MAX; 53];
    let mut values = [[0; NODE_BYTES]; 53];
    update_top_pool(&honest_signature, &honest_digits, &mut minimum, &mut values);
    update_top_pool(
        &faulted_signature,
        &source.digits,
        &mut minimum,
        &mut values,
    );
    let mut target_prefix = streamed_prefix(
        signer,
        TARGET_ITERATION,
        &target.message,
        &top_path,
        top_leaf,
        2,
        false,
    );
    let honest_middle_path: &[u8; LOWER_PATH_BYTES] = target_prefix
        [AFTER_MIDDLE_WOTS..AFTER_MIDDLE_LAYER]
        .try_into()
        .unwrap();
    let target_faulted_path = scheme::regular_middle_path_with_public_fault(
        public_key,
        target_position,
        &public_middle.leaves,
        honest_middle_path,
        target_source.kind,
        target_source.site,
        target_source.bit,
    );
    target_prefix[AFTER_MIDDLE_WOTS..AFTER_MIDDLE_LAYER].copy_from_slice(&target_faulted_path);
    let (reconstructed_target, reconstructed_leaf) = scheme::middle_message_from_prefix_with_fault(
        public_key,
        &target.message,
        &target_prefix,
        None,
    );
    assert_eq!(reconstructed_leaf, top_leaf);
    assert_eq!(reconstructed_target, target_source.message);

    let mut forged = [0; SIGNATURE_BYTES];
    forged[..AFTER_MIDDLE_LAYER].copy_from_slice(&target_prefix);
    forged[AFTER_MIDDLE_LAYER..AFTER_MIDDLE_LAYER + 4]
        .copy_from_slice(&target_counter_number.to_be_bytes());
    let pk_seed: &[u8; NODE_BYTES] = public_key[..NODE_BYTES].try_into().unwrap();
    let mut at = AFTER_MIDDLE_LAYER + 4;
    for chain in 0..53 {
        let value = scheme::advance_top_chain(
            pk_seed,
            top_leaf,
            chain,
            values[chain],
            minimum[chain],
            target_digits[chain],
        );
        forged[at..at + NODE_BYTES].copy_from_slice(&value);
        at += NODE_BYTES;
    }
    forged[AFTER_TOP_WOTS..].copy_from_slice(&top_path);
    assert!(verify(public_key, &target.message, &forged));
    let canonical = is_canonical(public_key, &target.message, &forged);
    println!(
        "CA_08_MULTI_ROOT_HONEST_FAULT_RESULT={{\"benchmark_rectangle_not_checkpointed_fleet_search\":true,\"compatible_root_index\":{compatible_root_index},\"counter\":{target_counter_number},\"counter_count\":{counter_count},\"counter_end_exclusive\":{counter_end},\"counter_start\":{counter_start},\"cross_checked_qualifying_cells\":{cross_checked},\"end_to_end_search_cells_per_second\":{end_to_end_cells_per_second:.3},\"estimated_2_pow_40_718_seconds\":{estimate_low_seconds:.6},\"estimated_2_pow_43_649_seconds\":{estimate_high_seconds:.6},\"faulted_source_signature_verifies\":{faulted_source_verifies},\"first_cell_id\":{first_cell_id},\"forgery_claim\":true,\"forgery_verified\":true,\"hit_found\":true,\"honest_signature_verifies\":true,\"last_cell_id\":{last_cell_id},\"manifest_hash\":\"{manifest_hash}\",\"path_mutation_count\":1,\"qualifying_counters\":{qualifying_counters},\"rectangle_exhausted\":false,\"root_end_exclusive\":{root_end},\"root_start\":{requested_root_start},\"search_cells_before_hit\":{cells},\"search_seconds\":{search_seconds:.6},\"signature_canonical\":{canonical},\"source_derivation_seconds\":{source_derivation_seconds:.6},\"source_device_faults\":1,\"target_device_faults\":0,\"target_fault\":{{\"kind\":{},\"site\":{},\"occurrence\":{target_occurrence},\"bit\":{}}},\"target_path_mutations\":1,\"target_table_hash\":\"{target_table_hash}\"}}",
        target_source.kind,
        target_source.site,
        target_source.bit,
    );
}

fn verify_honest_fault_digit_coverage(
    key: &SigningKey,
    public_key: &[u8; 2 * NODE_BYTES],
    signer: &mut Signer,
) {
    const TARGET_ITERATION: u32 = 3_281;
    const TARGET_SUM: usize = 232;
    const PUBLIC_SOURCE_SCHEDULES: usize = 2 * 128 * 160;

    verify_coverage_mdd_small_model();

    let node_limit = std::env::var("BONSAI_COVERAGE_NODE_LIMIT")
        .map(|value| {
            value
                .parse::<usize>()
                .expect("BONSAI_COVERAGE_NODE_LIMIT must be a usize")
        })
        .unwrap_or(2_000_000);
    let sample_target = std::env::var("BONSAI_COVERAGE_SAMPLE_SIZE")
        .map(|value| {
            value
                .parse::<u32>()
                .expect("BONSAI_COVERAGE_SAMPLE_SIZE must be a u32")
        })
        .unwrap_or(10);
    let positions = scheme::fixture_positions(20_000);
    let target_position = positions[TARGET_ITERATION as usize];
    let top_leaf = target_position >> 16;
    let mut target = Record::sign(
        key,
        Candidate {
            number: TARGET_ITERATION,
            position: target_position,
        },
    );
    let top_path: [u8; TOP_PATH_BYTES] = target.signature[SIGNATURE_BYTES - TOP_PATH_BYTES..]
        .try_into()
        .unwrap();
    target.signature.fill(0);
    assert!(target.signature.iter().all(|&byte| byte == 0));
    let public_base = positions
        .iter()
        .copied()
        .enumerate()
        .find_map(|(number, position)| {
            (position >> 16 == top_leaf
                && number as u32 != TARGET_ITERATION
                && ((position >> 8) & 0xff) < 128)
                .then_some(Candidate {
                    number: u32::try_from(number).unwrap(),
                    position,
                })
        })
        .unwrap();
    let public_middle = public_middle_tree_without_top_wots(signer, public_base, &top_path);
    let (sources, duplicate_source_roots, source_counter_probes) =
        derive_public_fault_sources(public_key, top_leaf, target_position, &public_middle);
    assert_eq!(
        sources.len() + usize::try_from(duplicate_source_roots).unwrap(),
        PUBLIC_SOURCE_SCHEDULES
    );
    let honest_root = scheme::reconstruct_middle_message_with_fault(
        public_key,
        target_position,
        &public_middle.leaves,
        &public_middle.path,
        None,
    );
    let (_, honest_digits, honest_counter_probes) =
        scheme::top_digits(public_key, top_leaf, honest_root);

    let mut minima = sources
        .iter()
        .map(|source| core::array::from_fn(|chain| honest_digits[chain].min(source.digits[chain])))
        .collect::<Vec<[u32; 53]>>();
    minima.sort_unstable();
    minima.dedup();
    let distinct_minima = minima.len();
    let mut coordinate_order = (0..53).collect::<Vec<_>>();
    let coordinate_entropy = (0..53)
        .map(|chain| {
            let mut counts = [0usize; 8];
            for minimum in &minima {
                counts[usize::try_from(minimum[chain]).unwrap()] += 1;
            }
            counts
                .into_iter()
                .filter(|&count| count != 0)
                .map(|count| {
                    let probability = count as f64 / minima.len() as f64;
                    -probability * probability.log2()
                })
                .sum::<f64>()
        })
        .collect::<Vec<_>>();
    coordinate_order.sort_unstable_by(|&left, &right| {
        honest_digits[right]
            .cmp(&honest_digits[left])
            .then_with(|| {
                coordinate_entropy[right]
                    .partial_cmp(&coordinate_entropy[left])
                    .unwrap()
            })
            .then_with(|| left.cmp(&right))
    });

    let total_vectors = fixed_sum_vector_count(53, TARGET_SUM);
    let mut box_cache = HashMap::<[u8; 8], BigCount>::new();
    let mut maximum_box = BigCount::ZERO;
    let mut box_sum = BigCount::ZERO;
    let mut box_counts = Vec::with_capacity(minima.len());
    let mut box_count_by_minimum = HashMap::with_capacity(minima.len());
    for minimum in &minima {
        let mut histogram = [0u8; 8];
        for &digit in minimum {
            histogram[usize::try_from(digit).unwrap()] += 1;
        }
        let count = *box_cache
            .entry(histogram)
            .or_insert_with(|| fixed_sum_box_count(minimum, TARGET_SUM));
        if big_count_less(maximum_box, count) {
            maximum_box = count;
        }
        box_sum.add_assign(count);
        box_counts.push(count);
        box_count_by_minimum.insert(*minimum, count);
    }
    box_counts.sort_unstable_by(|left, right| {
        (left.0[2], left.0[1], left.0[0]).cmp(&(right.0[2], right.0[1], right.0[0]))
    });
    let union_upper_bound = if big_count_less(total_vectors, box_sum) {
        total_vectors
    } else {
        box_sum
    };
    let mut anchor_indices = (0..minima.len()).collect::<Vec<_>>();
    anchor_indices.sort_unstable_by(|&left, &right| {
        let left_count = box_count_by_minimum[&minima[left]];
        let right_count = box_count_by_minimum[&minima[right]];
        (right_count.0[2], right_count.0[1], right_count.0[0])
            .cmp(&(left_count.0[2], left_count.0[1], left_count.0[0]))
            .then_with(|| left.cmp(&right))
    });
    let hunter_anchor_count = 8usize.min(anchor_indices.len());
    let mut hunter_upper_bound = union_upper_bound;
    for &anchor_index in anchor_indices.iter().take(hunter_anchor_count) {
        let anchor = &minima[anchor_index];
        let mut star_bound = box_sum;
        for (other_index, other) in minima.iter().enumerate() {
            if other_index == anchor_index {
                continue;
            }
            let intersection: [u32; 53] =
                core::array::from_fn(|chain| anchor[chain].max(other[chain]));
            let mut histogram = [0u8; 8];
            for &digit in &intersection {
                histogram[usize::try_from(digit).unwrap()] += 1;
            }
            let count = *box_cache
                .entry(histogram)
                .or_insert_with(|| fixed_sum_box_count(&intersection, TARGET_SUM));
            star_bound.sub_assign(count);
        }
        if big_count_less(star_bound, hunter_upper_bound) {
            hunter_upper_bound = star_bound;
        }
    }

    let mut ordered_minima = minima
        .iter()
        .map(|minimum| {
            (
                core::array::from_fn(|chain| minimum[coordinate_order[chain]]),
                box_count_by_minimum[minimum],
            )
        })
        .collect::<Vec<([u32; 53], BigCount)>>();
    ordered_minima.sort_unstable_by(|(left, left_count), (right, right_count)| {
        (right_count.0[2], right_count.0[1], right_count.0[0])
            .cmp(&(left_count.0[2], left_count.0[1], left_count.0[0]))
            .then_with(|| left.iter().sum::<u32>().cmp(&right.iter().sum::<u32>()))
            .then_with(|| left.cmp(right))
    });
    let mut mdd = CoverageMdd::new(node_limit);
    let mut root = CoverageMdd::FALSE;
    let mut pareto_minima = 0usize;
    let mut exact = true;
    let mut minima_processed = 0usize;
    for (minimum, _) in &ordered_minima {
        minima_processed += 1;
        if mdd.contains(root, minimum) {
            continue;
        }
        match mdd.add_box(root, minimum) {
            Ok(next) => {
                root = next;
                pareto_minima += 1;
            }
            Err(()) => {
                exact = false;
                break;
            }
        }
        if pareto_minima % 250 == 0 {
            eprintln!(
                "coverage Pareto minima: {pareto_minima}, MDD nodes: {}",
                mdd.nodes.len()
            );
        }
    }

    let represented_vectors = mdd.fixed_sum_count(root, TARGET_SUM);
    let represented_probability = represented_vectors.to_f64() / total_vectors.to_f64();
    if exact {
        println!(
            "CA_08_HONEST_FAULT_COVERAGE_RESULT={{\"box_count_cache_entries\":{},\"coordinate_order\":{:?},\"coordinate_order_rule\":\"honest_digit_desc_then_threshold_entropy_desc\",\"coverage_exact\":true,\"covered_probability\":{represented_probability:.17e},\"covered_vectors\":\"{represented_vectors}\",\"distinct_minima\":{distinct_minima},\"distinct_source_roots\":{},\"duplicate_source_roots\":{duplicate_source_roots},\"honest_counter_probes\":{honest_counter_probes},\"mdd_box_order\":\"box_count_desc\",\"mdd_node_limit\":{node_limit},\"mdd_nodes\":{},\"pareto_minima\":{pareto_minima},\"public_source_schedules\":{PUBLIC_SOURCE_SCHEDULES},\"small_model_bruteforce_cross_check\":true,\"source_counter_probes\":{source_counter_probes},\"total_fixed_sum_vectors\":\"{total_vectors}\",\"target_digit_sum\":{TARGET_SUM}}}",
            box_cache.len(),
            coordinate_order,
            sources.len(),
            mdd.nodes.len(),
        );
        return;
    }

    let index = TwoSourceIndex::new(sources.iter().map(|source| source.digits).collect());
    let search = scheme::TopDigitCounterSearch::new(public_key, top_leaf, honest_root);
    let mut sampled_valid_vectors = 0u32;
    let mut sampled_covered_vectors = 0u32;
    let mut sample_counter = 0u32;
    let mut first_sample_hit_counter = None;
    while sampled_valid_vectors < sample_target {
        if let Some(digits) = search.qualifying_digits(sample_counter) {
            sampled_valid_vectors += 1;
            let indexed = index.any_fault_partner_for_honest(&honest_digits, &digits);
            if sampled_valid_vectors <= 10 || indexed {
                let direct = minima
                    .iter()
                    .any(|minimum| (0..53).all(|chain| minimum[chain] <= digits[chain]));
                assert_eq!(indexed, direct);
            }
            if indexed {
                sampled_covered_vectors += 1;
                first_sample_hit_counter.get_or_insert(sample_counter);
            }
        }
        sample_counter = sample_counter
            .checked_add(1)
            .expect("the deterministic coverage sample exhausted all counters");
    }
    let sampled_control_hit_rate =
        f64::from(sampled_covered_vectors) / f64::from(sampled_valid_vectors);
    let median_box = box_counts[box_counts.len() / 2];
    let all_box_lower_probability = represented_vectors.to_f64() / total_vectors.to_f64();
    let exact_predicate_endpoint_subtraction = BigCount([40_960, 0, 0]);
    let mut rigorous_lower_vectors = represented_vectors;
    rigorous_lower_vectors.sub_assign(maximum_box);
    rigorous_lower_vectors.sub_assign(exact_predicate_endpoint_subtraction);
    let rigorous_lower_probability = rigorous_lower_vectors.to_f64() / total_vectors.to_f64();
    let rigorous_upper_probability = hunter_upper_bound.to_f64() / total_vectors.to_f64();
    let qualifying_probability = total_vectors.to_f64() / 2f64.powi(160);
    let log2_work_lower = -(qualifying_probability * rigorous_upper_probability).log2();
    let log2_work_upper = -(qualifying_probability * rigorous_lower_probability).log2();
    let full_grid_cells = 39_520f64 * 2f64.powi(32);
    let full_grid_hits_lower =
        full_grid_cells * qualifying_probability * rigorous_lower_probability;
    let full_grid_hits_upper =
        full_grid_cells * qualifying_probability * rigorous_upper_probability;
    let first_sample_hit =
        first_sample_hit_counter.map_or("null".to_owned(), |counter| counter.to_string());
    println!(
        "CA_08_HONEST_FAULT_COVERAGE_RESULT={{\"all_box_mdd_covered_vector_lower_bound\":\"{represented_vectors}\",\"all_box_mdd_probability_lower_bound\":{all_box_lower_probability:.17e},\"box_count_cache_entries\":{},\"box_count_max\":\"{maximum_box}\",\"box_count_median\":\"{median_box}\",\"box_count_sum\":\"{box_sum}\",\"coordinate_order\":{:?},\"coordinate_order_rule\":\"honest_digit_desc_then_threshold_entropy_desc\",\"coverage_exact\":false,\"deterministic_control_counter_probes\":{sample_counter},\"deterministic_control_covered_vectors\":{sampled_covered_vectors},\"deterministic_control_first_hit_counter\":{first_sample_hit},\"deterministic_control_hit_rate_not_estimator\":{sampled_control_hit_rate:.17e},\"deterministic_control_valid_vectors\":{sampled_valid_vectors},\"direct_index_control_cross_check\":true,\"distinct_minima\":{distinct_minima},\"distinct_source_roots\":{},\"duplicate_source_roots\":{duplicate_source_roots},\"exact_predicate_endpoint_vector_subtraction\":40960,\"fleet_predicate\":\"exact_two_distinct_root\",\"honest_counter_probes\":{honest_counter_probes},\"hunter_anchor_count\":{hunter_anchor_count},\"hunter_star_upper_bound\":\"{hunter_upper_bound}\",\"largest_removed_alias_box_upper_bound\":\"{maximum_box}\",\"log2_expected_raw_cells_to_first_hit_lower_bound\":{log2_work_lower:.17e},\"log2_expected_raw_cells_to_first_hit_upper_bound\":{log2_work_upper:.17e},\"mdd_box_order\":\"box_count_desc\",\"mdd_node_limit\":{node_limit},\"mdd_nodes\":{},\"minima_processed_before_limit\":{minima_processed},\"modeled_full_grid_expected_hits_lower_bound\":{full_grid_hits_lower:.17e},\"modeled_full_grid_expected_hits_upper_bound\":{full_grid_hits_upper:.17e},\"pareto_minima_before_limit\":{pareto_minima},\"plain_sum_upper_bound\":\"{union_upper_bound}\",\"public_source_schedules\":{PUBLIC_SOURCE_SCHEDULES},\"rigorous_covered_probability_lower_bound\":{rigorous_lower_probability:.17e},\"rigorous_covered_probability_upper_bound\":{rigorous_upper_probability:.17e},\"rigorous_covered_vector_lower_bound\":\"{rigorous_lower_vectors}\",\"rigorous_covered_vector_upper_bound\":\"{hunter_upper_bound}\",\"small_model_bruteforce_cross_check\":true,\"source_counter_probes\":{source_counter_probes},\"target_digit_sum\":{TARGET_SUM},\"total_fixed_sum_vectors\":\"{total_vectors}\"}}",
        box_cache.len(),
        coordinate_order,
        sources.len(),
        mdd.nodes.len(),
    );
}

fn verify_honest_plus_faulted_source_counter(
    key: &SigningKey,
    public_key: &[u8; 2 * NODE_BYTES],
    signer: &mut Signer,
) {
    const TARGET_ITERATION: u32 = 3_281;
    const TARGET_T_LEAF: u32 = 127;
    const TARGET_T_BIT: u8 = 36;
    const PUBLIC_SOURCE_SCHEDULES: usize = 2 * 128 * 160;
    const COUNTER_BATCH: u64 = 1 << 20;
    const PROGRESS_INTERVAL: u64 = 1 << 24;

    let counter_limit = std::env::var("BONSAI_HONEST_PLUS_FAULT_COUNTER_LIMIT")
        .map(|value| {
            value
                .parse::<u32>()
                .expect("BONSAI_HONEST_PLUS_FAULT_COUNTER_LIMIT must be a u32")
        })
        .unwrap_or(1_000_000);
    let positions = scheme::fixture_positions(20_000);
    let target_position = positions[TARGET_ITERATION as usize];
    let top_leaf = target_position >> 16;
    let mut target_kind = 1u8;
    let mut target_site = u64::from(TARGET_T_LEAF);
    let mut target_bit = TARGET_T_BIT;
    let mut target_occurrence = t_occurrence_for_leaf(target_position, TARGET_T_LEAF);
    assert!(target_prefix_can_verify(
        target_position,
        1,
        target_occurrence
    ));

    let mut target = Record::sign(
        key,
        Candidate {
            number: TARGET_ITERATION,
            position: target_position,
        },
    );
    let top_path: [u8; TOP_PATH_BYTES] = target.signature[SIGNATURE_BYTES - TOP_PATH_BYTES..]
        .try_into()
        .unwrap();
    target.signature.fill(0);
    assert!(target.signature.iter().all(|&byte| byte == 0));

    let candidates = positions
        .iter()
        .copied()
        .enumerate()
        .filter_map(|(number, position)| {
            (position >> 16 == top_leaf
                && number as u32 != TARGET_ITERATION
                && ((position >> 8) & 0xff) < 128)
                .then_some(Candidate {
                    number: u32::try_from(number).unwrap(),
                    position,
                })
        })
        .collect::<Vec<_>>();
    let honest_candidate = candidates[0];
    let public_middle = public_middle_tree_without_top_wots(signer, honest_candidate, &top_path);
    let (sources, duplicate_source_roots, source_counter_probes) =
        derive_public_fault_sources(public_key, top_leaf, target_position, &public_middle);
    assert_eq!(
        sources.len() + usize::try_from(duplicate_source_roots).unwrap(),
        PUBLIC_SOURCE_SCHEDULES
    );

    let honest_root = scheme::reconstruct_middle_message_with_fault(
        public_key,
        target_position,
        &public_middle.leaves,
        &public_middle.path,
        None,
    );
    let (honest_counter, honest_digits, honest_counter_probes) =
        scheme::top_digits(public_key, top_leaf, honest_root);
    let mut target_root = scheme::reconstruct_middle_message_with_fault(
        public_key,
        target_position,
        &public_middle.leaves,
        &public_middle.path,
        Some((1, target_occurrence, TARGET_T_BIT)),
    );
    assert_ne!(target_root, honest_root);
    let (mut canonical_counter, mut canonical_digits, mut canonical_counter_probes) =
        scheme::top_digits(public_key, top_leaf, target_root);
    let mut canonical_counter_number = u32::from_be_bytes(canonical_counter);
    assert!(counter_limit >= canonical_counter_number);

    let mut target_aliases = sources
        .iter()
        .enumerate()
        .filter_map(|(source, entry)| (entry.message == target_root).then_some(source))
        .collect::<Vec<_>>();
    assert!(!target_aliases.is_empty());
    let index = TwoSourceIndex::new(sources.iter().map(|source| source.digits).collect());
    let canonical_partner =
        index.exact_fault_partner_for_honest(&honest_digits, &canonical_digits, &target_aliases);
    let mut found =
        canonical_partner.map(|source| (canonical_counter_number, canonical_digits, source));
    let fixed_canonical_partner_found = found.is_some();
    let mut canonical_grid_targets_screened = 0u32;
    let mut verifier_compatible_canonical_targets = 0u32;
    let mut canonical_target_matches = 0u32;
    if found.is_none() {
        let mut first_match = None;
        for (target_source, source) in sources.iter().enumerate() {
            canonical_grid_targets_screened += 1;
            let occurrence = if source.kind == 2 {
                source.site
            } else {
                t_occurrence_for_leaf(target_position, u32::try_from(source.site).unwrap())
            };
            if !target_prefix_can_verify(target_position, source.kind, occurrence) {
                continue;
            }
            verifier_compatible_canonical_targets += 1;
            let Some(partner) = index.exact_fault_partner_for_honest(
                &honest_digits,
                &source.digits,
                &[target_source],
            ) else {
                continue;
            };
            canonical_target_matches += 1;
            first_match.get_or_insert((target_source, partner, occurrence));
        }
        assert_eq!(
            canonical_grid_targets_screened,
            u32::try_from(sources.len()).unwrap()
        );
        if let Some((target_source, partner, occurrence)) = first_match {
            let source = &sources[target_source];
            target_kind = source.kind;
            target_site = source.site;
            target_bit = source.bit;
            target_occurrence = occurrence;
            target_root = source.message;
            canonical_counter = source.counter;
            canonical_digits = source.digits;
            canonical_counter_probes = source.counter_probes;
            canonical_counter_number = u32::from_be_bytes(canonical_counter);
            target_aliases = vec![target_source];
            found = Some((canonical_counter_number, canonical_digits, partner));
        }
    }
    let mut raw_counter_probes = u64::from(canonical_counter_number) + 1;
    let mut parallel_counter_evaluations = 0u64;
    let mut qualifying_counters = 1u64;

    if found.is_none() && canonical_counter_number < counter_limit {
        let thread_count = std::thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(1)
            .min(24);
        let counter_limit = u64::from(counter_limit);
        let mut batch_start = u64::from(canonical_counter_number) + 1;
        while batch_start <= counter_limit {
            let batch_end = (batch_start + COUNTER_BATCH - 1).min(counter_limit);
            let batch_len = usize::try_from(batch_end - batch_start + 1).unwrap();
            parallel_counter_evaluations += u64::try_from(batch_len).unwrap();
            let (mut batch_qualifying, mut batch_hits) = std::thread::scope(|scope| {
                let mut handles = Vec::with_capacity(thread_count);
                for lane in 0..thread_count {
                    let index = &index;
                    let target_aliases = &target_aliases;
                    handles.push(scope.spawn(move || {
                        let search =
                            scheme::TopDigitCounterSearch::new(public_key, top_leaf, target_root);
                        let mut qualifying = Vec::new();
                        let mut hits = Vec::new();
                        for offset in (lane..batch_len).step_by(thread_count) {
                            let counter = u32::try_from(batch_start + offset as u64).unwrap();
                            let Some(digits) = search.qualifying_digits(counter) else {
                                continue;
                            };
                            qualifying.push(counter);
                            if let Some(source) = index.exact_fault_partner_for_honest(
                                &honest_digits,
                                &digits,
                                target_aliases,
                            ) {
                                hits.push((counter, digits, source));
                            }
                        }
                        (qualifying, hits)
                    }));
                }
                let mut qualifying = Vec::new();
                let mut hits = Vec::new();
                for handle in handles {
                    let (mut lane_qualifying, mut lane_hits) = handle.join().unwrap();
                    qualifying.append(&mut lane_qualifying);
                    hits.append(&mut lane_hits);
                }
                (qualifying, hits)
            });
            batch_qualifying.sort_unstable();
            batch_hits.sort_by_key(|(counter, _, _)| *counter);
            if let Some(hit) = batch_hits.into_iter().next() {
                qualifying_counters +=
                    u64::try_from(batch_qualifying.partition_point(|&counter| counter <= hit.0))
                        .unwrap();
                raw_counter_probes = u64::from(hit.0) + 1;
                found = Some(hit);
                break;
            }
            qualifying_counters += u64::try_from(batch_qualifying.len()).unwrap();
            raw_counter_probes = batch_end + 1;
            if raw_counter_probes % PROGRESS_INTERVAL == 0 || batch_end == counter_limit {
                eprintln!(
                    "honest-plus-fault counter probes: {raw_counter_probes}, qualifying: {qualifying_counters}"
                );
            }
            batch_start = batch_end + 1;
        }
    }

    let Some((target_counter_number, target_digits, source_index)) = found else {
        println!(
            "CA_08_HONEST_PLUS_FAULT_RESULT={{\"canonical_grid_matches\":{canonical_target_matches},\"canonical_grid_targets_screened\":{canonical_grid_targets_screened},\"distinct_source_roots\":{},\"duplicate_source_roots\":{duplicate_source_roots},\"fixed_canonical_partner_found\":{fixed_canonical_partner_found},\"fixed_target_canonical_counter\":{canonical_counter_number},\"fixed_target_counter_limit\":{counter_limit},\"fixed_target_later_match_found\":false,\"fixed_target_qualifying_counters\":{qualifying_counters},\"fixed_target_t_bit\":{TARGET_T_BIT},\"fixed_target_t_leaf\":{TARGET_T_LEAF},\"forgery_claim\":false,\"forgery_verified\":false,\"honest_transcripts\":1,\"modeled_multi_root_counter_search_attempted\":false,\"parallel_counter_evaluations\":{parallel_counter_evaluations},\"path_mutation_count\":0,\"raw_counter_probes\":{raw_counter_probes},\"source_device_faults\":0,\"source_root_schedules\":{PUBLIC_SOURCE_SCHEDULES},\"target_device_faults\":0,\"target_root_aliases_excluded\":{},\"two_transcript_cover_found\":false,\"verifier_compatible_canonical_targets\":{verifier_compatible_canonical_targets}}}",
            sources.len(),
            target_aliases.len(),
        );
        return;
    };

    let source = &sources[source_index];
    assert_ne!(source.message, honest_root);
    assert_ne!(source.message, target_root);
    assert!((0..53).any(|chain| honest_digits[chain] > target_digits[chain]));
    assert!((0..53).any(|chain| source.digits[chain] > target_digits[chain]));
    assert!((0..53)
        .all(|chain| { honest_digits[chain].min(source.digits[chain]) <= target_digits[chain] }));

    let fault_candidate = candidates
        .iter()
        .copied()
        .find(|candidate| {
            candidate.number != honest_candidate.number && {
                let occurrence = if source.kind == 2 {
                    source.site
                } else {
                    t_occurrence_for_leaf(candidate.position, u32::try_from(source.site).unwrap())
                };
                target_prefix_can_verify(candidate.position, source.kind, occurrence)
            }
        })
        .expect("the selected source needs a verifier-compatible replay candidate");

    let (honest_signature, _) = device_signature_for_iteration_with_middle_tree(
        signer,
        honest_candidate.number,
        honest_candidate.position,
        &top_path,
    );
    assert!(verify(
        public_key,
        &fixture::message(honest_candidate.number),
        &honest_signature[..]
    ));
    let honest_top = scheme::top_wots(
        public_key,
        &fixture::message(honest_candidate.number),
        &honest_signature[..],
    );
    assert_eq!(honest_top.message.0, honest_root);
    assert_eq!(honest_top.counter, honest_counter);
    assert_eq!(honest_top.digits, honest_digits);
    assert!(honest_top.smallest_counters);

    let source_occurrence = if source.kind == 2 {
        source.site
    } else {
        t_occurrence_for_leaf(
            fault_candidate.position,
            u32::try_from(source.site).unwrap(),
        )
    };
    let ((faulted_signature, _), source_site_count) = fault::count(1, source.kind, || {
        fault::transient(1, source.kind, source_occurrence, source.bit, || {
            device_signature_for_iteration_with_middle_tree(
                signer,
                fault_candidate.number,
                fault_candidate.position,
                &top_path,
            )
        })
    });
    assert_eq!(source_site_count, 128);
    let captured_source_root = fault::take_top_message();
    assert_eq!(captured_source_root, source.message);
    let (replayed_source_root, replayed_source_leaf) =
        scheme::middle_message_from_prefix_with_fault(
            public_key,
            &fixture::message(fault_candidate.number),
            &faulted_signature[..AFTER_MIDDLE_LAYER],
            Some((source.kind, source_occurrence, source.bit)),
        );
    assert_eq!(replayed_source_leaf, top_leaf);
    assert_eq!(replayed_source_root, source.message);
    let faulted_source_verifies = verify(
        public_key,
        &fixture::message(fault_candidate.number),
        &faulted_signature[..],
    );
    assert!(faulted_source_verifies);
    let faulted_top =
        scheme::top_wots_for_message(public_key, top_leaf, source.message, &faulted_signature[..]);
    assert_eq!(faulted_top.counter, source.counter);
    assert_eq!(faulted_top.digits, source.digits);
    assert!(faulted_top.smallest_counters);

    let mut selected_minimum = [u32::MAX; 53];
    let mut selected_values = [[0; NODE_BYTES]; 53];
    update_top_pool(
        &honest_signature,
        &honest_digits,
        &mut selected_minimum,
        &mut selected_values,
    );
    update_top_pool(
        &faulted_signature,
        &source.digits,
        &mut selected_minimum,
        &mut selected_values,
    );
    assert!((0..53).all(|chain| selected_minimum[chain] <= target_digits[chain]));

    let mut target_prefix = streamed_prefix(
        signer,
        TARGET_ITERATION,
        &target.message,
        &top_path,
        top_leaf,
        2,
        false,
    );
    assert_eq!(target_prefix.len(), AFTER_MIDDLE_LAYER);
    let (honest_prefix_root, honest_prefix_leaf) = scheme::middle_message_from_prefix_with_fault(
        public_key,
        &target.message,
        &target_prefix,
        None,
    );
    assert_eq!(honest_prefix_leaf, top_leaf);
    assert_eq!(honest_prefix_root, honest_root);
    let honest_middle_path: &[u8; LOWER_PATH_BYTES] = target_prefix
        [AFTER_MIDDLE_WOTS..AFTER_MIDDLE_LAYER]
        .try_into()
        .unwrap();
    let public_faulted_path = scheme::regular_middle_path_with_public_fault(
        public_key,
        target_position,
        &public_middle.leaves,
        honest_middle_path,
        target_kind,
        target_site,
        target_bit,
    );
    let path_mutated_bytes = honest_middle_path
        .iter()
        .zip(public_faulted_path.iter())
        .filter(|(honest, faulted)| honest != faulted)
        .count();
    assert!(path_mutated_bytes > 0);
    target_prefix[AFTER_MIDDLE_WOTS..AFTER_MIDDLE_LAYER].copy_from_slice(&public_faulted_path);
    let (mutated_prefix_root, mutated_prefix_leaf) = scheme::middle_message_from_prefix_with_fault(
        public_key,
        &target.message,
        &target_prefix,
        None,
    );
    assert_eq!(mutated_prefix_leaf, top_leaf);
    assert_eq!(mutated_prefix_root, target_root);

    let target_counter = target_counter_number.to_be_bytes();
    let mut forged = [0; SIGNATURE_BYTES];
    forged[..AFTER_MIDDLE_LAYER].copy_from_slice(&target_prefix);
    forged[AFTER_MIDDLE_LAYER..AFTER_MIDDLE_LAYER + 4].copy_from_slice(&target_counter);
    let pk_seed: &[u8; NODE_BYTES] = public_key[..NODE_BYTES].try_into().unwrap();
    let mut at = AFTER_MIDDLE_LAYER + 4;
    for chain in 0..53 {
        let value = scheme::advance_top_chain(
            pk_seed,
            top_leaf,
            chain,
            selected_values[chain],
            selected_minimum[chain],
            target_digits[chain],
        );
        forged[at..at + NODE_BYTES].copy_from_slice(&value);
        at += NODE_BYTES;
    }
    assert_eq!(at, AFTER_TOP_WOTS);
    forged[AFTER_TOP_WOTS..].copy_from_slice(&top_path);
    assert!(verify(public_key, &target.message, &forged));
    let canonical = is_canonical(public_key, &target.message, &forged);
    assert_eq!(canonical, target_counter_number == canonical_counter_number);

    println!(
        "CA_08_HONEST_PLUS_FAULT_RESULT={{\"canonical_counter\":{canonical_counter_number},\"canonical_counter_probes\":{canonical_counter_probes},\"canonical_grid_matches\":{canonical_target_matches},\"canonical_grid_targets_screened\":{canonical_grid_targets_screened},\"counter_limit\":{counter_limit},\"distinct_source_roots\":{},\"duplicate_source_roots\":{duplicate_source_roots},\"faulted_source_signature_verifies\":{faulted_source_verifies},\"fixed_canonical_partner_found\":{fixed_canonical_partner_found},\"forgery_verified\":true,\"honest_counter_probes\":{honest_counter_probes},\"honest_signature_verifies\":true,\"honest_transcripts\":1,\"parallel_counter_evaluations\":{parallel_counter_evaluations},\"path_mutated_bytes\":{path_mutated_bytes},\"path_mutation_count\":1,\"qualifying_counters\":{qualifying_counters},\"raw_counter_probes\":{raw_counter_probes},\"selected_counter\":{target_counter_number},\"selected_source\":{{\"kind\":{},\"site\":{},\"occurrence\":{source_occurrence},\"bit\":{},\"iteration\":{}}},\"signature_canonical\":{canonical},\"source_counter_probes\":{source_counter_probes},\"source_device_faults\":1,\"source_root_schedules\":{PUBLIC_SOURCE_SCHEDULES},\"target_device_faults\":0,\"target_fault\":{{\"kind\":{target_kind},\"site\":{target_site},\"occurrence\":{target_occurrence},\"bit\":{target_bit},\"iteration\":{TARGET_ITERATION}}},\"target_path_mutations\":1,\"target_root_aliases_excluded\":{},\"two_transcript_cover_found\":true,\"verifier_compatible_canonical_targets\":{verifier_compatible_canonical_targets}}}",
        sources.len(),
        source.kind,
        source.site,
        source.bit,
        fault_candidate.number,
        target_aliases.len(),
    );
}

fn verify_adaptive_honest_root_counter(
    key: &SigningKey,
    public_key: &[u8; 2 * NODE_BYTES],
    signer: &mut Signer,
) {
    const TARGET_ITERATION: u32 = 3_281;
    const PUBLIC_SOURCE_SCHEDULES: usize = 2 * 128 * 160;
    const PROGRESS_INTERVAL: u64 = 1 << 24;

    let counter_limit = std::env::var("BONSAI_HONEST_COUNTER_LIMIT")
        .map(|value| {
            value
                .parse::<u32>()
                .expect("BONSAI_HONEST_COUNTER_LIMIT must be a u32")
        })
        .unwrap_or(u32::MAX);
    let positions = scheme::fixture_positions(20_000);
    let target_position = positions[TARGET_ITERATION as usize];
    let top_leaf = target_position >> 16;
    let mut target = Record::sign(
        key,
        Candidate {
            number: TARGET_ITERATION,
            position: target_position,
        },
    );
    let top_path: [u8; TOP_PATH_BYTES] = target.signature[SIGNATURE_BYTES - TOP_PATH_BYTES..]
        .try_into()
        .unwrap();
    target.signature.fill(0);
    assert!(target.signature.iter().all(|&byte| byte == 0));

    let source_candidates: [Candidate; 2] = positions
        .iter()
        .copied()
        .enumerate()
        .filter_map(|(number, position)| {
            (position >> 16 == top_leaf
                && number as u32 != TARGET_ITERATION
                && ((position >> 8) & 0xff) < 128)
                .then_some(Candidate {
                    number: u32::try_from(number).unwrap(),
                    position,
                })
        })
        .take(2)
        .collect::<Vec<_>>()
        .try_into()
        .expect("the honest-root trace needs two source operations at the target top address");
    let public_middle =
        public_middle_tree_without_top_wots(signer, source_candidates[0], &top_path);
    let (sources, duplicate_source_roots, source_counter_probes) =
        derive_public_fault_sources(public_key, top_leaf, target_position, &public_middle);
    assert_eq!(
        sources.len() + usize::try_from(duplicate_source_roots).unwrap(),
        PUBLIC_SOURCE_SCHEDULES
    );
    let honest_root = scheme::reconstruct_middle_message_with_fault(
        public_key,
        target_position,
        &public_middle.leaves,
        &public_middle.path,
        None,
    );
    assert!(sources.iter().all(|source| source.message != honest_root));
    let (canonical_counter, canonical_digits, canonical_counter_probes) =
        scheme::top_digits(public_key, top_leaf, honest_root);
    let canonical_counter_number = u32::from_be_bytes(canonical_counter);
    assert_eq!(
        canonical_counter_probes,
        u64::from(canonical_counter_number) + 1
    );

    let index = TwoSourceIndex::new(sources.iter().map(|source| source.digits).collect());
    let mut raw_counter_probes = 0u64;
    let mut parallel_counter_evaluations = 0u64;
    let mut qualifying_counters = 0u64;
    let mut one_source_counters = 0u64;
    let mut found = None;
    let thread_count = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1)
        .min(24);
    const COUNTER_BATCH: u64 = 1 << 20;
    let mut batch_start = 0u64;
    let counter_limit = u64::from(counter_limit);
    while batch_start <= counter_limit {
        let batch_end = (batch_start + COUNTER_BATCH - 1).min(counter_limit);
        let batch_len = usize::try_from(batch_end - batch_start + 1).unwrap();
        parallel_counter_evaluations += u64::try_from(batch_len).unwrap();
        let (mut batch_qualifying, mut batch_one_source, mut batch_hits) =
            std::thread::scope(|scope| {
                let mut handles = Vec::with_capacity(thread_count);
                for lane in 0..thread_count {
                    let index = &index;
                    handles.push(scope.spawn(move || {
                        let search =
                            scheme::TopDigitCounterSearch::new(public_key, top_leaf, honest_root);
                        let mut qualifying = Vec::new();
                        let mut one_source = Vec::new();
                        let mut hits = Vec::new();
                        for offset in (lane..batch_len).step_by(thread_count) {
                            let counter = u32::try_from(batch_start + offset as u64).unwrap();
                            let Some(digits) = search.qualifying_digits(counter) else {
                                continue;
                            };
                            qualifying.push(counter);
                            if counter == canonical_counter_number {
                                assert_eq!(digits, canonical_digits);
                                continue;
                            }
                            let Some(selected) = index.minimum_at_most_two(&digits) else {
                                continue;
                            };
                            if selected.len() == 1 {
                                one_source.push(counter);
                                continue;
                            }
                            assert_eq!(selected.len(), 2);
                            hits.push((counter, digits, selected));
                        }
                        (qualifying, one_source, hits)
                    }));
                }
                let mut qualifying = Vec::new();
                let mut one_source = Vec::new();
                let mut hits = Vec::new();
                for handle in handles {
                    let (mut lane_qualifying, mut lane_one_source, mut lane_hits) =
                        handle.join().unwrap();
                    qualifying.append(&mut lane_qualifying);
                    one_source.append(&mut lane_one_source);
                    hits.append(&mut lane_hits);
                }
                (qualifying, one_source, hits)
            });
        batch_qualifying.sort_unstable();
        batch_one_source.sort_unstable();
        batch_hits.sort_by_key(|(counter, _, _)| *counter);
        if let Some(hit) = batch_hits.into_iter().next() {
            assert!(hit.0 > canonical_counter_number);
            qualifying_counters +=
                u64::try_from(batch_qualifying.partition_point(|&counter| counter <= hit.0))
                    .unwrap();
            one_source_counters +=
                u64::try_from(batch_one_source.partition_point(|&counter| counter <= hit.0))
                    .unwrap();
            raw_counter_probes = u64::from(hit.0) + 1;
            found = Some(hit);
            break;
        }
        qualifying_counters += u64::try_from(batch_qualifying.len()).unwrap();
        one_source_counters += u64::try_from(batch_one_source.len()).unwrap();
        raw_counter_probes = batch_end + 1;
        if raw_counter_probes % PROGRESS_INTERVAL == 0 || batch_end == counter_limit {
            eprintln!(
                "honest-root counter probes: {raw_counter_probes}, qualifying: {qualifying_counters}"
            );
        }
        batch_start = batch_end + 1;
    }

    let Some((target_counter_number, target_digits, selected)) = found else {
        println!(
            "CA_08_HONEST_ROOT_COUNTER_RESULT={{\n  \"counter_limit\": {counter_limit},\n  \
             \"distinct_source_roots\": {},\n  \"duplicate_source_roots\": {},\n  \
             \"forgery_verified\": false,\n  \"honest_target_root\": true,\n  \
             \"one_source_covered_counters\": {one_source_counters},\n  \
             \"parallel_counter_evaluations\": {parallel_counter_evaluations},\n  \
             \"path_mutation_count\": 0,\n  \"qualifying_counters\": {qualifying_counters},\n  \
             \"raw_counter_probes\": {raw_counter_probes},\n  \
             \"source_device_faults\": 0,\n  \"source_root_schedules\": {PUBLIC_SOURCE_SCHEDULES},\n  \
             \"target_device_faults\": 0,\n  \"two_source_counter_found\": false\n}}",
            sources.len(),
            duplicate_source_roots,
        );
        return;
    };

    let mut selected_minimum = [u32::MAX; 53];
    let mut selected_values = [[0; NODE_BYTES]; 53];
    let mut selected_labels = Vec::new();
    let mut invalid_selected_sources = 0usize;
    for (&source_index, &candidate) in selected.iter().zip(&source_candidates) {
        let source = &sources[source_index];
        assert_ne!(source.message, honest_root);
        let occurrence = if source.kind == 2 {
            source.site
        } else {
            t_occurrence_for_leaf(candidate.position, u32::try_from(source.site).unwrap())
        };
        let (signature, count) = fault::count(1, source.kind, || {
            fault::transient(1, source.kind, occurrence, source.bit, || {
                device_signature_for_iteration_with_middle_tree(
                    signer,
                    candidate.number,
                    candidate.position,
                    &top_path,
                )
                .0
            })
        });
        assert_eq!(count, 128);
        let captured = fault::take_top_message();
        assert_eq!(captured, source.message);
        let (replayed, leaf) = scheme::middle_message_from_prefix_with_fault(
            public_key,
            &fixture::message(candidate.number),
            &signature[..AFTER_MIDDLE_LAYER],
            Some((source.kind, occurrence, source.bit)),
        );
        assert_eq!(leaf, top_leaf);
        assert_eq!(replayed, captured);
        assert!(scheme::top_only_valid(
            public_key,
            top_leaf,
            captured,
            &signature[..]
        ));
        let top = scheme::top_wots_for_message(public_key, top_leaf, captured, &signature[..]);
        assert_eq!(top.counter, source.counter);
        assert_eq!(top.digits, source.digits);
        assert!(top.smallest_counters);
        invalid_selected_sources += usize::from(!verify(
            public_key,
            &fixture::message(candidate.number),
            &signature[..],
        ));
        update_top_pool(
            &signature,
            &source.digits,
            &mut selected_minimum,
            &mut selected_values,
        );
        selected_labels.push(format!(
            "{{\"kind\":{},\"site\":{},\"occurrence\":{},\"bit\":{},\"iteration\":{}}}",
            source.kind, source.site, occurrence, source.bit, candidate.number
        ));
    }
    assert!((0..53).all(|chain| selected_minimum[chain] <= target_digits[chain]));
    for removed in 0..2 {
        assert!((0..53).any(|chain| {
            let retained = selected[1 - removed];
            sources[retained].digits[chain] > target_digits[chain]
        }));
    }

    let target_prefix = streamed_prefix(
        signer,
        TARGET_ITERATION,
        &target.message,
        &top_path,
        top_leaf,
        2,
        false,
    );
    assert_eq!(target_prefix.len(), AFTER_MIDDLE_LAYER);
    let (prefix_root, prefix_leaf) = scheme::middle_message_from_prefix_with_fault(
        public_key,
        &target.message,
        &target_prefix,
        None,
    );
    assert_eq!(prefix_leaf, top_leaf);
    assert_eq!(prefix_root, honest_root);

    let target_counter = target_counter_number.to_be_bytes();
    let mut forged = [0; SIGNATURE_BYTES];
    forged[..AFTER_MIDDLE_LAYER].copy_from_slice(&target_prefix);
    forged[AFTER_MIDDLE_LAYER..AFTER_MIDDLE_LAYER + 4].copy_from_slice(&target_counter);
    let pk_seed: &[u8; NODE_BYTES] = public_key[..NODE_BYTES].try_into().unwrap();
    let mut at = AFTER_MIDDLE_LAYER + 4;
    for chain in 0..53 {
        let value = scheme::advance_top_chain(
            pk_seed,
            top_leaf,
            chain,
            selected_values[chain],
            selected_minimum[chain],
            target_digits[chain],
        );
        forged[at..at + NODE_BYTES].copy_from_slice(&value);
        at += NODE_BYTES;
    }
    assert_eq!(at, AFTER_TOP_WOTS);
    forged[AFTER_TOP_WOTS..].copy_from_slice(&top_path);
    assert!(verify(public_key, &target.message, &forged));
    let canonical = is_canonical(public_key, &target.message, &forged);
    assert!(!canonical);

    println!(
        "CA_08_HONEST_ROOT_COUNTER_RESULT={{\n  \"canonical_counter\": {canonical_counter_number},\n  \
         \"counter_limit\": {counter_limit},\n  \"device_fault_count\": 2,\n  \
         \"distinct_source_roots\": {},\n  \"duplicate_source_roots\": {},\n  \
         \"forgery_verified\": true,\n  \"honest_target_prefix_bytes\": {AFTER_MIDDLE_LAYER},\n  \
         \"honest_target_root\": true,\n  \"invalid_selected_sources\": {invalid_selected_sources},\n  \
         \"one_source_covered_counters_before_hit\": {one_source_counters},\n  \
         \"parallel_counter_evaluations\": {parallel_counter_evaluations},\n  \
         \"path_mutation_count\": 0,\n  \"qualifying_counters\": {qualifying_counters},\n  \
         \"raw_counter_probes\": {raw_counter_probes},\n  \"selected\": [{}],\n  \
         \"selected_counter\": {target_counter_number},\n  \"signature_canonical\": {canonical},\n  \
         \"source_counter_probes\": {source_counter_probes},\n  \
         \"source_device_faults\": 2,\n  \"source_root_schedules\": {PUBLIC_SOURCE_SCHEDULES},\n  \
         \"source_signatures_verify\": {},\n  \
         \"target_device_faults\": 0,\n  \"target_path_mutations\": 0,\n  \
         \"two_source_counter_found\": true\n}}",
        sources.len(),
        duplicate_source_roots,
        selected_labels.join(","),
        invalid_selected_sources == 0,
    );
}

fn verify_public_target_fault_oracle(
    key: &SigningKey,
    public_key: &[u8; 2 * NODE_BYTES],
    signer: &mut Signer,
) {
    const TARGET_ITERATION: u32 = 3_281;
    let positions = scheme::fixture_positions(20_000);
    let target_position = positions[TARGET_ITERATION as usize];
    let top_leaf = target_position >> 16;
    let target = Record::sign(
        key,
        Candidate {
            number: TARGET_ITERATION,
            position: target_position,
        },
    );
    let top_path = &target.signature[SIGNATURE_BYTES - TOP_PATH_BYTES..];
    let base = positions
        .iter()
        .copied()
        .enumerate()
        .find_map(|(number, position)| {
            (position >> 16 == top_leaf
                && number as u32 != TARGET_ITERATION
                && ((position >> 8) & 0xff) < 128)
                .then_some(Candidate {
                    number: number as u32,
                    position,
                })
        })
        .unwrap();
    let public_middle = public_middle_tree_without_top_wots(signer, base, top_path);
    let schedules = [
        (2, 0, 0),
        (2, 64, 79),
        (2, 127, 159),
        (1, 0, 0),
        (1, 64, 79),
        (1, 127, 159),
    ];
    for (kind, occurrence, bit) in schedules {
        let ((signature, actual_middle), count) = fault::count(1, kind, || {
            fault::transient(1, kind, occurrence, bit, || {
                device_signature_with_middle_tree(signer, &target)
            })
        });
        assert_eq!(count, 128);
        let captured = fault::take_top_message();
        let predicted = scheme::reconstruct_middle_message_with_fault(
            public_key,
            target_position,
            &public_middle.leaves,
            &public_middle.path,
            Some((kind, occurrence, bit)),
        );
        assert_eq!(predicted, captured);
        let actual_replay = scheme::reconstruct_middle_message_with_fault(
            public_key,
            target_position,
            &actual_middle.leaves,
            &actual_middle.path,
            (kind == 2).then_some((kind, occurrence, bit)),
        );
        assert_eq!(actual_replay, captured);
        let top = scheme::top_wots_for_message(public_key, top_leaf, captured, &signature[..]);
        assert_eq!(top.message.0, captured);
        assert_eq!(
            verify(public_key, &target.message, &signature[..]),
            target_prefix_can_verify(target_position, kind, occurrence)
        );
    }
    println!(
        "{{\n  \"oracle_only_full_target_signatures\": {},\n  \
         \"public_base_released_top_wots_bytes\": 0,\n  \
         \"sampled_h_schedules\": 3,\n  \"sampled_t_schedules\": 3,\n  \
         \"target_fault_oracle_verified\": true\n}}",
        schedules.len()
    );
}

fn main() {
    if std::env::var_os("BONSAI_CA_PT_25_SELF_TEST").is_some() {
        verify_ca_pt_25_pure_self_tests();
        println!(
            "CA_PT_25_SELF_TEST={{\"checkpoint_checksum_rejection\":true,\"checkpoint_metadata_rejection\":true,\"durable_hit_marker_validation\":true,\"global_cell_boundaries\":true,\"no_partition_gaps_or_overlaps\":true,\"u128_shard_arithmetic\":true,\"u32_max_included\":true}}"
        );
        return;
    }
    let seeds = [5, 6, 7].map(|role| fixture::seed(role, 0));
    let key = SigningKey::from_seeds(KeyMode::Regular, seeds[0], seeds[1], seeds[2]).unwrap();
    let public_key = key.public_key();
    if std::env::var_os("BONSAI_CA_PT_25_SOURCE_EXPOSURE").is_some() {
        let mut signer = Signer::new();
        assert_eq!(setup_stream_signer(&mut signer), public_key);
        verify_ca_pt_25_source_exposures(&key, &public_key, &mut signer);
        return;
    }
    if std::env::var_os("BONSAI_CA_PT_25_FLEET_GATE").is_some() {
        let mut signer = Signer::new();
        assert_eq!(setup_stream_signer(&mut signer), public_key);
        verify_ca_pt_25_fleet_gate(&key, &public_key, &mut signer);
        return;
    }
    if std::env::var_os("BONSAI_MULTI_ROOT_HONEST_FAULT").is_some() {
        let mut signer = Signer::new();
        assert_eq!(setup_stream_signer(&mut signer), public_key);
        verify_multi_root_honest_fault_search(&key, &public_key, &mut signer);
        return;
    }
    if std::env::var_os("BONSAI_HONEST_FAULT_COVERAGE").is_some() {
        let mut signer = Signer::new();
        assert_eq!(setup_stream_signer(&mut signer), public_key);
        verify_honest_fault_digit_coverage(&key, &public_key, &mut signer);
        return;
    }
    if std::env::var_os("BONSAI_HONEST_PLUS_FAULT").is_some() {
        let mut signer = Signer::new();
        assert_eq!(setup_stream_signer(&mut signer), public_key);
        verify_honest_plus_faulted_source_counter(&key, &public_key, &mut signer);
        return;
    }
    if std::env::var_os("BONSAI_ADAPTIVE_HONEST_COUNTER").is_some() {
        let mut signer = Signer::new();
        assert_eq!(setup_stream_signer(&mut signer), public_key);
        verify_adaptive_honest_root_counter(&key, &public_key, &mut signer);
        return;
    }
    if std::env::var_os("BONSAI_TARGET_ORACLE").is_some() {
        let mut signer = Signer::new();
        assert_eq!(setup_stream_signer(&mut signer), public_key);
        verify_public_target_fault_oracle(&key, &public_key, &mut signer);
        return;
    }
    if std::env::var_os("BONSAI_CONTEXT_SURVEY").is_some() {
        verify_context_survey();
        return;
    }
    if std::env::var_os("BONSAI_CONTEXT_DISCOVERY").is_some() {
        verify_context_discovery();
        return;
    }
    if std::env::var_os("BONSAI_FULL_SOURCE_COVER").is_some() {
        let mut signer = Signer::new();
        assert_eq!(setup_stream_signer(&mut signer), public_key);
        verify_full_public_source_cover(&key, &public_key, &mut signer);
        return;
    }
    if std::env::var_os("BONSAI_MULTI_TARGET").is_some() {
        let mut signer = Signer::new();
        assert_eq!(setup_stream_signer(&mut signer), public_key);
        verify_multi_target_two_source_search(
            &key,
            &public_key,
            &mut signer,
            std::env::var_os("BONSAI_INCLUDE_MIDPOINT_SOURCES").is_some(),
        );
        return;
    }
    if std::env::var_os("BONSAI_ENDPOINT_EXPANDED").is_some() {
        let mut signer = Signer::new();
        assert_eq!(setup_stream_signer(&mut signer), public_key);
        verify_endpoint_pool(&key, &public_key, &mut signer, true);
        return;
    }
    if std::env::var_os("BONSAI_ENDPOINT_SAMPLE").is_some() {
        let mut signer = Signer::new();
        assert_eq!(setup_stream_signer(&mut signer), public_key);
        verify_endpoint_pool(&key, &public_key, &mut signer, false);
        return;
    }
    if std::env::var_os("BONSAI_EXPANDED_POOL").is_some() {
        let mut signer = Signer::new();
        assert_eq!(setup_stream_signer(&mut signer), public_key);
        verify_expanded_midpoint_pool(&key, &public_key, &mut signer);
        return;
    }
    let v03_key = zpq_blake2_160_v03::SigningKey::from_seeds(
        zpq_blake2_160_v03::KeyMode::Regular,
        seeds[0],
        seeds[1],
        seeds[2],
    );
    let v03_public_key = v03_key.public_key();
    assert_ne!(v03_public_key, public_key);
    let revision_message = message(0);
    let v03_signature = v03_key.sign(&revision_message);
    let v04_signature = key.sign(&revision_message).unwrap();
    assert!(!verify(&v03_public_key, &revision_message, &v03_signature));
    assert!(!zpq_blake2_160_v03::verify(
        &public_key,
        &revision_message,
        &v04_signature
    ));
    let mut candidates = Vec::new();
    let mut first_exact: HashMap<u32, usize> = HashMap::new();
    let mut first_upper: HashMap<u32, usize> = HashMap::new();
    let mut first_top: HashMap<u32, usize> = HashMap::new();
    let mut exact_pair = None;
    let mut upper_pair = None;
    let mut top_pair = None;

    for (number, target_position) in scheme::fixture_positions(20_000).into_iter().enumerate() {
        let number = number as u32;
        candidates.push(Candidate {
            number,
            position: target_position,
        });
        let target_index = candidates.len() - 1;

        if exact_pair.is_none() {
            if let Some(&base) = first_exact.get(&target_position) {
                exact_pair = Some((base, target_index));
            }
        }
        first_exact.entry(target_position).or_insert(target_index);

        let upper = target_position >> 8;
        if upper_pair.is_none() {
            if let Some(&base) = first_upper.get(&upper) {
                if candidates[base].position != target_position {
                    upper_pair = Some((base, target_index));
                }
            }
        }
        first_upper.entry(upper).or_insert(target_index);

        let top = target_position >> 16;
        if top_pair.is_none() {
            if let Some(&base) = first_top.get(&top) {
                if candidates[base].position != target_position {
                    top_pair = Some((base, target_index));
                }
            }
        }
        first_top.entry(top).or_insert(target_index);

        if exact_pair.is_some() && upper_pair.is_some() && top_pair.is_some() {
            break;
        }
    }

    let (exact_base, exact_target) = exact_pair.expect("no exact-position collision");
    let (upper_base, upper_target) = upper_pair.expect("no upper-position collision");
    let (top_base, top_target) = top_pair.expect("no top-leaf collision");
    let exact_base = Record::sign(&key, candidates[exact_base]);
    let exact_target = Record::sign(&key, candidates[exact_target]);
    let upper_base = Record::sign(&key, candidates[upper_base]);
    let upper_target = Record::sign(&key, candidates[upper_target]);
    let top_base = Record::sign(&key, candidates[top_base]);
    let top_target = Record::sign(&key, candidates[top_target]);
    let mut stream_signer = Signer::new();
    assert_eq!(setup_stream_signer(&mut stream_signer), public_key);

    verify_splice(
        &mut stream_signer,
        &public_key,
        &exact_target,
        &exact_base,
        0,
        false,
        AFTER_FORS,
    );
    verify_splice(
        &mut stream_signer,
        &public_key,
        &upper_target,
        &upper_base,
        1,
        false,
        AFTER_BOTTOM_LAYER,
    );
    verify_splice(
        &mut stream_signer,
        &public_key,
        &top_target,
        &top_base,
        2,
        false,
        AFTER_MIDDLE_LAYER,
    );
    verify_splice(
        &mut stream_signer,
        &public_key,
        &top_target,
        &top_base,
        2,
        true,
        AFTER_TOP_WOTS,
    );
    let bottom_wots_chunk_splices = verify_wots_chunk_splices(
        &mut stream_signer,
        &public_key,
        &exact_target,
        &exact_base,
        0,
    );
    let middle_wots_chunk_splices = verify_wots_chunk_splices(
        &mut stream_signer,
        &public_key,
        &upper_target,
        &upper_base,
        1,
    );
    let top_wots_chunk_splices =
        verify_wots_chunk_splices(&mut stream_signer, &public_key, &top_target, &top_base, 2);
    verify_public_path_bridge(
        &mut stream_signer,
        &public_key,
        &upper_target,
        &upper_base,
        0,
        AFTER_BOTTOM_WOTS,
        AFTER_BOTTOM_LAYER,
    );
    verify_public_path_bridge(
        &mut stream_signer,
        &public_key,
        &top_target,
        &top_base,
        1,
        AFTER_MIDDLE_WOTS,
        AFTER_MIDDLE_LAYER,
    );
    let cache_negative_controls =
        verify_cache_negative_controls(&public_key, &upper_base, &upper_target, &top_base);
    assert_eq!(cache_negative_controls, 7);
    assert!(bottom_wots_chunk_splices >= 1);
    assert_eq!(middle_wots_chunk_splices, WOTS_CHUNKS.len());
    assert_eq!(top_wots_chunk_splices, WOTS_CHUNKS.len());
    assert_eq!(AFTER_BOTTOM_WOTS, AFTER_FORS + WOTS_BYTES);
    assert_eq!(AFTER_MIDDLE_WOTS, AFTER_BOTTOM_LAYER + WOTS_BYTES);
    assert_eq!(SIGNATURE_BYTES - AFTER_TOP_WOTS, TOP_PATH_BYTES);
    let fault_pool = verify_fault_pool_apdu_forgery(&key, &public_key, &mut stream_signer);

    println!(
        "{{\n  \"after_bottom_layer_bytes\": {AFTER_BOTTOM_LAYER},\n  \
         \"after_bottom_wots_bytes\": {AFTER_BOTTOM_WOTS},\n  \
         \"after_fors_bytes\": {AFTER_FORS},\n  \
         \"after_middle_layer_bytes\": {AFTER_MIDDLE_LAYER},\n  \
         \"after_middle_wots_bytes\": {AFTER_MIDDLE_WOTS},\n  \
         \"after_top_wots_bytes\": {AFTER_TOP_WOTS},\n  \
         \"bottom_layer_base_message\": {bottom_base},\n  \
         \"bottom_layer_splice_verified\": true,\n  \
         \"bottom_layer_target_message\": {bottom_target},\n  \
         \"bottom_public_path_bridge_verified\": true,\n  \
         \"bottom_wots_chunk_splices_verified\": {bottom_wots_chunk_splices},\n  \
         \"cache_negative_controls_rejected\": {cache_negative_controls},\n  \
         \"cross_session_cache_replays_verified\": 2,\n  \
         \"fors_base_message\": {fors_base},\n  \
         \"fors_shared_position\": {fors_position},\n  \
         \"fors_splice_verified\": true,\n  \
         \"fors_target_message\": {fors_target},\n  \
         \"fault_pool_apdu_forgery_verified\": true,\n  \
         \"fault_pool_apdu_covering_transcripts\": {fault_pool_covering},\n  \
         \"fault_pool_apdu_invalid_transcripts\": {fault_pool_invalid},\n  \
         \"fault_pool_apdu_minimum_digit_sum\": {fault_pool_minimum},\n  \
         \"fault_pool_apdu_pool_position_probes\": {fault_pool_pool_probes},\n  \
         \"fault_pool_apdu_prefix_bytes\": {AFTER_MIDDLE_LAYER},\n  \
         \"fault_pool_apdu_public_middle_reconstruction_verified\": true,\n  \
         \"fault_pool_apdu_selected_faulted_transcripts\": {fault_pool_selected_faulted},\n  \
         \"fault_pool_apdu_selected_invalid_transcripts\": {fault_pool_selected_invalid},\n  \
         \"fault_pool_apdu_target_position_probes\": {fault_pool_target_probes},\n  \
         \"fault_pool_apdu_target_fault_bit\": {fault_pool_target_fault_bit},\n  \
         \"fault_pool_apdu_target_fault_kind\": {fault_pool_target_fault_kind},\n  \
         \"fault_pool_apdu_target_fault_occurrence\": {fault_pool_target_fault_occurrence},\n  \
         \"fault_pool_apdu_target_fault_probes\": {fault_pool_target_fault_probes},\n  \
         \"fault_pool_apdu_transcripts\": {fault_pool_transcripts},\n  \
         \"generated_signatures\": {generated},\n  \
         \"middle_layer_base_message\": {middle_base},\n  \
         \"middle_layer_splice_verified\": true,\n  \
         \"middle_layer_target_message\": {middle_target},\n  \
         \"middle_public_path_bridge_verified\": true,\n  \
         \"middle_wots_chunk_splices_verified\": {middle_wots_chunk_splices},\n  \
         \"shared_top_leaf\": {top_leaf},\n  \
         \"shared_upper_position\": {upper_position},\n  \
         \"stream_stopped_before_every_target_suffix\": true,\n  \
         \"top_path_bytes_supplied_by_host\": {TOP_PATH_BYTES},\n  \
         \"top_wots_chunk_splices_verified\": {top_wots_chunk_splices},\n  \
         \"top_wots_splice_verified\": true,\n  \
         \"v03_signature_rejected_by_v04\": true,\n  \
         \"v04_signature_rejected_by_v03\": true,\n  \
         \"version_change_with_same_inputs_changes_public_key\": true,\n  \
         \"wots_apdu_chunk_bytes\": [255, 255, 255, 255, 44]\n}}",
        bottom_base = upper_base.number,
        bottom_target = upper_target.number,
        fors_base = exact_base.number,
        fors_position = exact_base.position,
        fors_target = exact_target.number,
        fault_pool_covering = fault_pool.covering_transcripts,
        fault_pool_invalid = fault_pool.invalid_transcripts,
        fault_pool_minimum = fault_pool.minimum_sum,
        fault_pool_pool_probes = fault_pool.pool_position_probes,
        fault_pool_selected_faulted = fault_pool.selected_faulted_transcripts,
        fault_pool_selected_invalid = fault_pool.selected_invalid_transcripts,
        fault_pool_target_probes = fault_pool.target_position_probes,
        fault_pool_target_fault_bit = fault_pool.target_fault_bit,
        fault_pool_target_fault_kind = fault_pool.target_fault_kind,
        fault_pool_target_fault_occurrence = fault_pool.target_fault_occurrence,
        fault_pool_target_fault_probes = fault_pool.target_fault_probes,
        fault_pool_transcripts = fault_pool.transcripts,
        generated = candidates.len(),
        middle_base = top_base.number,
        middle_target = top_target.number,
        top_leaf = top_base.position >> 16,
        upper_position = upper_base.position >> 8,
    );
}
