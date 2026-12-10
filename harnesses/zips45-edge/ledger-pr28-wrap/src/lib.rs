//! Host-side wrapper compiling verbatim `valargroup/bonsai` PR #28
//! (`evan/bf-s12-ledger-real-messages`, pin `bonsai.tf-ledger-pr28`, BLAKE2 `zpq-blake2-160`
//! 0.4.0-rc.1 since `cb52acc`) `ledger/src/{address,fixture,scheme,sign}.rs` together with the
//! APDU dispatch table from `bonsai.tf-ledger-pr28/ledger/src/main.rs`. The same wrapper also
//! builds bonsai#57 (`Signer::start` returns `Result<u16, StartError>`), see [`StartReply`].
//!
//! Zero files in `bonsai.tf-ledger-pr28` are modified.
#![allow(dead_code)]

#[path = "../../../../vendor-pins/bonsai.tf-ledger-pr28/ledger/src"]
mod firmware {
    pub mod address;
    pub mod fixture;
    pub mod scheme;
    pub mod sign;
}
pub use firmware::{address, fixture, scheme, sign};

use blake2::{digest::Mac, Blake2b512, Blake2bMac512, Blake2s256, Digest};
pub use ledger_device_sdk::reset_rng;
use sign::{Signer, CHUNK_BYTES, LEAF_PAGE_BYTES};
pub use zpq_blake2_160;

pub const EXPECTED_CLA: u8 = 0xE0;
pub const TOTAL_TOP_LEAF_PAGES: usize = 43; // ceil(512 / 12) = 43
pub const TOTAL_LOWER_LEAF_PAGES: usize = 11; // ceil(128 / 12) = 11
pub const MAX_MESSAGE_BYTES: usize = scheme::MAX_MESSAGE_BYTES; // 67

#[derive(Clone, Copy, Debug)]
pub struct ApduHeader {
    pub cla: u8,
    pub ins: u8,
    pub p1: u8,
    pub p2: u8,
}

/// Exact status words from `bonsai.tf-ledger-pr28/ledger/src/main.rs` (lines 25-37)
/// plus `BadCla` (`0x6E00`, enforced by `comm.set_expected_cla(0xe0)` at line 108).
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

/// What `Signer::start` returns on each pin: `Option<u16>` on bonsai#28, `Result<u16,
/// StartError>` on bonsai#57.
pub trait StartReply {
    /// Whether `main.rs` refuses a message longer than `MAX_MESSAGE_BYTES` before calling
    /// `Signer::start` (bonsai#28) instead of inside it (bonsai#57).
    const EARLY_LENGTH_CHECK: bool;
    /// The status word and selected top leaf `main.rs` sends for this result.
    fn reply(self) -> Result<u16, AppSW>;
}

impl StartReply for Option<u16> {
    const EARLY_LENGTH_CHECK: bool = true;
    fn reply(self) -> Result<u16, AppSW> {
        self.ok_or(AppSW::NotReady)
    }
}

impl<E: core::fmt::Debug> StartReply for Result<u16, E> {
    const EARLY_LENGTH_CHECK: bool = false;
    fn reply(self) -> Result<u16, AppSW> {
        // bonsai#57 `main.rs`: `MessageTooLong` -> 0x6E03, `NotReady` -> 0x6985.
        self.map_err(|error| match format!("{error:?}").as_str() {
            "MessageTooLong" => AppSW::WrongApduLength,
            _ => AppSW::NotReady,
        })
    }
}

/// Reads [`StartReply::EARLY_LENGTH_CHECK`] from the type of `Signer::start`.
fn early_length_check<R: StartReply>(_start: fn(&mut Signer, &[u8]) -> R) -> bool {
    R::EARLY_LENGTH_CHECK
}

/// Exact `handle_apdu` dispatch from `bonsai.tf-ledger-pr28/ledger/src/main.rs` (lines 138-222),
/// including `INS 0x25 Start` accepting messages of `0..=MAX_MESSAGE_BYTES` (67B).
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
        Instruction::Start => {
            // bonsai#28 `main.rs` refuses a long message before `signer.start`; bonsai#57 moved
            // that check into `Signer::start`, which ends the signature in progress first.
            if early_length_check(Signer::start) && data.len() > MAX_MESSAGE_BYTES {
                return (AppSW::WrongApduLength, Vec::new());
            }
            match signer.start(data).reply() {
                Ok(index) => (AppSW::Ok, index.to_be_bytes().to_vec()),
                Err(sw) => (sw, Vec::new()),
            }
        }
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

/// Volatile snapshot of every byte in `Signer` (for post-abort & post-setup erasure audits).
pub fn snapshot_signer_bytes(signer: &Signer) -> Vec<u8> {
    let size = core::mem::size_of::<Signer>();
    let base = (signer as *const Signer).cast::<u8>();
    let mut snapshot = vec![0u8; size];
    for (off, dst) in snapshot.iter_mut().enumerate() {
        // SAFETY: `off < size_of::<Signer>()` lies strictly within the live `Signer` object.
        *dst = unsafe { core::ptr::read_volatile(base.add(off)) };
    }
    snapshot
}

/// Return the first byte offset where non-zero `needle` appears in `Signer`, or `None`.
pub fn find_retained_bytes_in_signer(signer: &Signer, needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.iter().all(|&b| b == 0) {
        return None;
    }
    let snapshot = snapshot_signer_bytes(signer);
    snapshot.windows(needle.len()).position(|w| w == needle)
}

/// Return all non-overlapping byte offsets where non-zero `needle` appears in `Signer`.
pub fn find_all_retained_offsets_in_signer(signer: &Signer, needle: &[u8]) -> Vec<usize> {
    if needle.is_empty() || needle.iter().all(|&b| b == 0) {
        return Vec::new();
    }
    let snapshot = snapshot_signer_bytes(signer);
    let mut offsets = Vec::new();
    let mut i = 0usize;
    while i + needle.len() <= snapshot.len() {
        if &snapshot[i..i + needle.len()] == needle {
            offsets.push(i);
            i += needle.len();
        } else {
            i += 1;
        }
    }
    offsets
}

/// Count non-overlapping occurrences of non-zero `needle` in `Signer` memory via volatile reads.
pub fn count_retained_occurrences_in_signer(signer: &Signer, needle: &[u8]) -> usize {
    find_all_retained_offsets_in_signer(signer, needle).len()
}

/// Independently derive the ZPQ-B2SB-160 `(SK.seed, SK.prf)` for Regular mode from the 40-byte
/// fixture secret, as `ledger/src/scheme.rs` `regular_seeds` does (used solely as needles for
/// volatile memory-erasure verification).
pub fn derive_regular_secret_needles(secret: &[u8; 40]) -> ([u8; 20], [u8; 20]) {
    const PUBLISHED_PARAMETER_BLOCK: &[u8] = b"\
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
        \x00\x00\x00\x1bZPQ-B2SB-160/pruned-node/v1\
        \x00\x00\x00\x0bBLAKE2s-256";
    let param_hash = Blake2b512::digest(PUBLISHED_PARAMETER_BLOCK);
    let derive = |role: u8| -> [u8; 20] {
        let mut mac = <Blake2bMac512 as Mac>::new_from_slice(secret).unwrap();
        mac.update(b"ZPQ-B2SB-160/key/v1");
        mac.update(&[0u8, role]);
        mac.update(&param_hash);
        mac.finalize().into_bytes()[..20].try_into().unwrap()
    };
    (derive(0), derive(1))
}

/// Complete a PR #28 `KeySetup` from an explicit 40-byte secret and public seed, and return the
/// completed setup (which owns the key on both bonsai#28 and bonsai#57) plus all 512 streamed
/// top leaves.
pub fn setup_key_from_secret(secret: [u8; 40], pk_seed: [u8; 20]) -> (scheme::KeySetup, Vec<u8>) {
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
    assert!(setup.is_complete(), "512 leaves complete regular KeySetup");
    (setup, leaves)
}

/// Drop a completed PR #28 `scheme::KeySetup` in place and volatile-scan its dead storage for
/// `sk_seed` / `sk_prf`. Returns `(sk_seed_retained, sk_prf_retained)`.
pub fn verify_key_drop_erasure(
    setup: scheme::KeySetup,
    sk_seed: &[u8; 20],
    sk_prf: &[u8; 20],
) -> (bool, bool) {
    let mut slot = core::mem::MaybeUninit::new(setup);
    let size = core::mem::size_of::<scheme::KeySetup>();
    // Confirm the secrets were actually present before drop (preventing vacuous checks!).
    let mut before = vec![0u8; size];
    let base = slot.as_ptr().cast::<u8>();
    for (i, dst) in before.iter_mut().enumerate() {
        *dst = unsafe { core::ptr::read_volatile(base.add(i)) };
    }
    assert!(
        before.windows(20).any(|w| w == sk_seed),
        "pre-drop KeySetup did not contain expected SK.seed needle (check derivation)"
    );
    assert!(
        before.windows(20).any(|w| w == sk_prf),
        "pre-drop KeySetup did not contain expected SK.prf needle (check derivation)"
    );

    // Drop in place and volatile-read the dead bytes (`Key::drop` writes zeros, frees nothing).
    unsafe { slot.assume_init_drop() };
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    let mut after = vec![0u8; size];
    for (i, dst) in after.iter_mut().enumerate() {
        *dst = unsafe { core::ptr::read_volatile(base.add(i)) };
    }
    let seed_left = after.windows(20).any(|w| w == sk_seed);
    let prf_left = after.windows(20).any(|w| w == sk_prf);
    (seed_left, prf_left)
}

/// BLAKE2s-256 parent `H` (bonsai#46): the public seed padded to one 64-byte block, the
/// compressed 22-byte tree address, then both children.
fn blake2s_h(
    pk_seed: &[u8; 20],
    layer: u8,
    tree: u64,
    h: u32,
    idx: u32,
    left: &[u8; 20],
    right: &[u8; 20],
) -> [u8; 20] {
    let mut padded = [0u8; 64];
    padded[..20].copy_from_slice(pk_seed);
    let mut addr = [0u8; 22];
    addr[0] = layer;
    addr[1..9].copy_from_slice(&tree.to_be_bytes());
    addr[9] = 2; // Tree
    addr[14..18].copy_from_slice(&h.to_be_bytes());
    addr[18..22].copy_from_slice(&idx.to_be_bytes());
    let d = Blake2s256::new()
        .chain_update(padded)
        .chain_update(addr)
        .chain_update(left)
        .chain_update(right)
        .finalize();
    d[..20].try_into().unwrap()
}

/// Host-side ZPQ-B2SB-160 Merkle tree builder mirroring `bonsai.tf-ledger-pr28/host/sign_fixture.py`.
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
            .map(|(i, pair)| blake2s_h(pk_seed, layer, tree, h as u32, i as u32, &pair[0], &pair[1]))
            .collect();
        levels.push(next);
    }
    for sib_bytes in upper_siblings.chunks_exact(20) {
        let sib: [u8; 20] = sib_bytes.try_into().unwrap();
        let own = levels.last().unwrap()[0];
        levels.last_mut().unwrap().push(sib);
        let h = levels.len() as u32;
        let parent = blake2s_h(pk_seed, layer, tree, h, 0, &own, &sib);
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
