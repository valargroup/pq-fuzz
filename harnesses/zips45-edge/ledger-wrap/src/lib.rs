//! Host-side wrapper compiling verbatim `bonsai.tf-pin/ledger/src/` (`3b823a81`, ZPQ-B2SB-160 0.3.0,
//! PR #45 restored BLAKE2b parents) with the exact APDU dispatch table from `bonsai.tf-pin/ledger/src/main.rs`.
#![allow(dead_code)]

#[path = "../../../../vendor-pins/bonsai.tf-pin/ledger/src/address.rs"]
pub mod address;
#[path = "../../../../vendor-pins/bonsai.tf-pin/ledger/src/fixture.rs"]
pub mod fixture;
pub mod scheme;
#[path = "../../../../vendor-pins/bonsai.tf-pin/ledger/src/sign.rs"]
pub mod sign;

use blake2::{Blake2s256, Digest};
pub use ledger_device_sdk::reset_rng;
use sign::{Signer, CHUNK_BYTES, LEAF_PAGE_BYTES};
pub use zpq_blake2_160;

pub const EXPECTED_CLA: u8 = 0xE0;
pub const TOTAL_TOP_LEAF_PAGES: usize = 43;
pub const TOTAL_LOWER_LEAF_PAGES: usize = 11;
/// Exact fixed message length hardcoded in `bonsai.tf-pin/ledger/src/scheme.rs:42`.
pub const LEDGER_HARDCODED_MESSAGE_BYTES: usize = 36;

#[derive(Clone, Copy, Debug)]
pub struct ApduHeader {
    pub cla: u8,
    pub ins: u8,
    pub p1: u8,
    pub p2: u8,
}

#[repr(u16)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppSW {
    NotReady = 0x6985,
    WrongP1P2 = 0x6A86,
    InsNotSupported = 0x6D00,
    BadCachePath = 0x6A80,
    BadCla = 0x6E00,
    WrongApduLength = 0x6E03,
    CommError = 0x6F00,
    Ok = 0x9000,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Instruction {
    Nop,
    Next,
    Setup,
    UpperSiblings,
    TopLeaves,
    PublicKey,
    Start,
    TopPath { more: bool },
    Fill(u8),
    CachedPath(u8),
    LeafPage(u8),
}

impl TryFrom<ApduHeader> for Instruction {
    type Error = AppSW;

    fn try_from(value: ApduHeader) -> Result<Self, Self::Error> {
        match (value.ins, value.p1, value.p2) {
            (0x29, layer @ 0..=1, 0) => Ok(Instruction::Fill(layer)),
            (0x2a, layer @ 0..=1, 0) => Ok(Instruction::CachedPath(layer)),
            (0x2b, page @ 0..=10, 0) => Ok(Instruction::LeafPage(page)),
            (0x03, 0, 0) => Ok(Instruction::Nop),
            (0x21, 0, 0) => Ok(Instruction::Next),
            (0x24, 0, 0) => Ok(Instruction::Setup),
            (0x25, 0, 0) => Ok(Instruction::Start),
            (0x26, part @ 0..=1, 0) => Ok(Instruction::TopPath { more: part == 1 }),
            (0x2c, 0, 0) => Ok(Instruction::UpperSiblings),
            (0x27, 0, 0) => Ok(Instruction::TopLeaves),
            (0x28, 0, 0) => Ok(Instruction::PublicKey),
            (0x03 | 0x21 | 0x24..=0x2c, _, _) => Err(AppSW::WrongP1P2),
            _ => Err(AppSW::InsNotSupported),
        }
    }
}

fn iteration(data: &[u8]) -> Result<u32, AppSW> {
    let data: [u8; 4] = data.try_into().map_err(|_| AppSW::WrongApduLength)?;
    Ok(u32::from_be_bytes(data))
}

pub fn dispatch_apdu(signer: &mut Signer, header: ApduHeader, data: &[u8]) -> (AppSW, Vec<u8>) {
    if header.cla != EXPECTED_CLA {
        return (AppSW::BadCla, Vec::new());
    }
    if data.len() > 255 {
        return (AppSW::WrongApduLength, Vec::new());
    }
    let ins = match Instruction::try_from(header) {
        Ok(ins) => ins,
        Err(sw) => return (sw, Vec::new()),
    };
    if matches!(
        ins,
        Instruction::Nop
            | Instruction::Next
            | Instruction::UpperSiblings
            | Instruction::TopLeaves
            | Instruction::PublicKey
            | Instruction::Fill(_)
            | Instruction::LeafPage(_)
    ) && !data.is_empty()
    {
        return (AppSW::WrongApduLength, Vec::new());
    }
    match ins {
        Instruction::Nop => (AppSW::Ok, Vec::new()),
        Instruction::Next => {
            let mut chunk = [0u8; CHUNK_BYTES];
            match signer.next_chunk(&mut chunk) {
                Some(len) => (AppSW::Ok, chunk[..len].to_vec()),
                None => (AppSW::NotReady, Vec::new()),
            }
        }
        Instruction::UpperSiblings => match signer.upper_siblings() {
            Some(sibs) => (AppSW::Ok, sibs.to_vec()),
            None => (AppSW::NotReady, Vec::new()),
        },
        Instruction::Setup => match iteration(data) {
            Ok(iter) => {
                signer.begin_setup(iter);
                (AppSW::Ok, Vec::new())
            }
            Err(sw) => (sw, Vec::new()),
        },
        Instruction::TopLeaves => {
            let mut page = [0u8; LEAF_PAGE_BYTES];
            match signer.top_leaf_page(&mut page) {
                Some(len) => (AppSW::Ok, page[..len].to_vec()),
                None => (AppSW::NotReady, Vec::new()),
            }
        }
        Instruction::PublicKey => match signer.public_key() {
            Some(pk) => (AppSW::Ok, pk.to_vec()),
            None => (AppSW::NotReady, Vec::new()),
        },
        Instruction::Start => match iteration(data) {
            Ok(iter) => match signer.start(iter) {
                Some(index) => (AppSW::Ok, index.to_be_bytes().to_vec()),
                None => (AppSW::NotReady, Vec::new()),
            },
            Err(sw) => (sw, Vec::new()),
        },
        Instruction::TopPath { more } => {
            if !signer.top_path(data, more) {
                (AppSW::BadCachePath, Vec::new())
            } else {
                (AppSW::Ok, Vec::new())
            }
        }
        Instruction::Fill(layer) => match signer.fill_cache(layer) {
            Some((entry, length)) => (AppSW::Ok, entry[..length].to_vec()),
            None => (AppSW::BadCachePath, Vec::new()),
        },
        Instruction::CachedPath(layer) => match signer.use_cache(layer, data) {
            Some(()) => (AppSW::Ok, Vec::new()),
            None => (AppSW::BadCachePath, Vec::new()),
        },
        Instruction::LeafPage(page) => match signer.public_leaf_page(page) {
            Some(slice) => (AppSW::Ok, slice.to_vec()),
            None => (AppSW::BadCachePath, Vec::new()),
        },
    }
}

fn b2b_t2(
    pk_seed: &[u8; 20],
    layer: u8,
    tree: u64,
    h: u32,
    idx: u32,
    left: &[u8; 20],
    right: &[u8; 20],
) -> [u8; 20] {
    // bonsai#46: BLAKE2s-256 parents over the public seed padded to one 64-byte block.
    let mut padded = [0u8; 64];
    padded[..20].copy_from_slice(pk_seed);
    let mut addr = [0u8; 22];
    addr[0] = layer;
    addr[1..9].copy_from_slice(&tree.to_be_bytes());
    addr[9] = 2; // Tree
    addr[14..18].copy_from_slice(&h.to_be_bytes());
    addr[18..22].copy_from_slice(&idx.to_be_bytes());
    let d = Blake2s256::new()
        .chain_update(&padded)
        .chain_update(&addr)
        .chain_update(left)
        .chain_update(right)
        .finalize();
    d[..20].try_into().unwrap()
}

pub fn build_tree_levels(
    pk_seed: &[u8; 20],
    layer: u8,
    tree: u64,
    raw_leaves: &[u8],
    live_height: usize,
    upper_siblings: &[u8],
) -> Vec<Vec<[u8; 20]>> {
    let leaf_count = 1usize << live_height;
    assert_eq!(raw_leaves.len(), leaf_count * 20);
    let leaves: Vec<[u8; 20]> = raw_leaves
        .chunks_exact(20)
        .map(|c| c.try_into().unwrap())
        .collect();
    let mut levels = vec![leaves];
    for h in 1..=live_height {
        let below = &levels[h - 1];
        let next: Vec<[u8; 20]> = below
            .chunks_exact(2)
            .enumerate()
            .map(|(i, pair)| b2b_t2(pk_seed, layer, tree, h as u32, i as u32, &pair[0], &pair[1]))
            .collect();
        levels.push(next);
    }
    for sib_bytes in upper_siblings.chunks_exact(20) {
        let sib: [u8; 20] = sib_bytes.try_into().unwrap();
        let own = levels.last().unwrap()[0];
        levels.last_mut().unwrap().push(sib);
        let h = levels.len() as u32;
        let parent = b2b_t2(pk_seed, layer, tree, h, 0, &own, &sib);
        levels.push(vec![parent]);
    }
    levels
}

pub fn path_for(levels: &[Vec<[u8; 20]>], leaf: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity((levels.len() - 1) * 20);
    for (h, nodes) in levels[..levels.len() - 1].iter().enumerate() {
        out.extend_from_slice(&nodes[((leaf as usize) >> h) ^ 1]);
    }
    out
}

/// Compile-time probe confirming `scheme::Key::start` takes `&[u8; 36]`.
pub fn start_with_36b(key: &scheme::Key, msg: &[u8; 36]) -> Option<scheme::Stream> {
    key.start(msg)
}

/// Complete a Ledger `KeySetup` from an explicit 40-byte secret and public seed (bonsai#49) and
/// return the finished `Key` plus all 512 streamed top leaves (`device-4` transfer check).
pub fn setup_key_from_seeds(secret: [u8; 40], pk_seed: [u8; 20]) -> (scheme::Key, Vec<u8>) {
    let mut setup = scheme::KeySetup::new(secret, pk_seed);
    let mut leaves = Vec::with_capacity(512 * 20);
    let mut page = [0u8; LEAF_PAGE_BYTES];
    loop {
        let len = setup.next_leaves(&mut page);
        if len == 0 {
            break;
        }
        leaves.extend_from_slice(&page[..len]);
        if setup.is_complete() {
            break;
        }
    }
    let key = setup.finish().expect("512 leaves complete regular KeySetup");
    (key, leaves)
}
