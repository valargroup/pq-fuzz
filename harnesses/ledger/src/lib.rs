//! Host-side harness wrapping the REAL Ledger Bonsai firmware implementation
//! in pinned `valargroup/bonsai` (`3b823a81`, `zpq-blake2-160 0.3.0`, PR #45
//! restored BLAKE2b parents) without modifying the pinned checkout.
//!
//! Exact pinned files compiled verbatim via `#[path]` or relative symlinks:
//! - `bonsai.tf-pin/ledger/src/address.rs`
//! - `bonsai.tf-pin/ledger/src/fixture.rs`
//! - `bonsai.tf-pin/ledger/src/scheme.rs`
//! - `bonsai.tf-pin/ledger/src/scheme/fast.rs` (verbatim via symlink; on host
//!   non-ARM builds `local-fuzz/ledger/src/scheme/rounds.S` is an empty stub
//!   and `b2s_rounds` is linked to the pure-Rust `extern "C"` implementation
//!   below so `fast.rs`'s `OFFSETS`, `IV`, `midstate`, `compress`, and `Short`
//!   execute verbatim!)
//! - `bonsai.tf-pin/ledger/src/scheme/cache_tag.rs` (verbatim via symlink)
//! - `bonsai.tf-pin/ledger/src/scheme/lower_cache.rs` (verbatim via symlink)
//! - `bonsai.tf-pin/ledger/src/sign.rs` (only line 52 calls `ledger_device_sdk::random::rand_bytes`)
//!
//! Exact APDU framing logic mirrored verbatim from `bonsai.tf-pin/ledger/src/main.rs`:
//! - `AppSW`, `Instruction` & `TryFrom<ApduHeader>`, `handle_apdu` & `iteration`,
//!   and `comm.set_expected_cla(0xe0)`.
//!
//! Set `FUZZ_TRACE=1` to print every decoded APDU command and response status
//! word to `stderr` during replay.
#![allow(dead_code)]

#[path = "../../../vendor-pins/bonsai.tf-pin/ledger/src/address.rs"]
pub mod address;
#[path = "../../../vendor-pins/bonsai.tf-pin/ledger/src/fixture.rs"]
pub mod fixture;
pub mod scheme;
#[path = "../../../vendor-pins/bonsai.tf-pin/ledger/src/sign.rs"]
pub mod sign;

use bonsai_fuzz_support::refimpl::{self, Hashes, Node};
use sign::{Signer, CHUNK_BYTES, LEAF_PAGE_BYTES};
use std::sync::OnceLock;

pub use ledger_device_sdk::reset_rng;

pub const EXPECTED_CLA: u8 = 0xE0;
pub const TOTAL_TOP_LEAF_PAGES: usize = 43; // ceil(512 / 12) = 43
pub const TOTAL_LOWER_LEAF_PAGES: usize = 11; // ceil(128 / 12) = 11

/// Host non-ARM pure-Rust implementation of the Thumb-2 `b2s_rounds` symbol
/// (`bonsai.tf-pin/ledger/src/scheme/rounds.S`) called verbatim by
/// `bonsai.tf-pin/ledger/src/scheme/fast.rs::thumb_rounds`.
///
/// Consumes the exact caller-supplied `offsets` table (`SIGMA * 4` byte offsets)
/// just like `rounds.S`, matching RFC 7693 section 3.2 BLAKE2s mixing.
#[cfg(not(target_arch = "arm"))]
#[no_mangle]
pub unsafe extern "C" fn b2s_rounds(
    v: &mut [u32; 16],
    m: &[u32; 16],
    offsets: &[[u8; 16]; 10],
) {
    macro_rules! g {
        ($row:ident, $i:literal, $a:literal, $b:literal, $c:literal, $d:literal) => {{
            debug_assert_eq!($row[$i] % 4, 0);
            debug_assert_eq!($row[$i + 1] % 4, 0);
            let m0 = m[($row[$i] / 4) as usize];
            let m1 = m[($row[$i + 1] / 4) as usize];
            v[$a] = v[$a].wrapping_add(v[$b]).wrapping_add(m0);
            v[$d] = (v[$d] ^ v[$a]).rotate_right(16);
            v[$c] = v[$c].wrapping_add(v[$d]);
            v[$b] = (v[$b] ^ v[$c]).rotate_right(12);
            v[$a] = v[$a].wrapping_add(v[$b]).wrapping_add(m1);
            v[$d] = (v[$d] ^ v[$a]).rotate_right(8);
            v[$c] = v[$c].wrapping_add(v[$d]);
            v[$b] = (v[$b] ^ v[$c]).rotate_right(7);
        }};
    }
    for row in offsets {
        g!(row, 0, 0, 4, 8, 12);
        g!(row, 2, 1, 5, 9, 13);
        g!(row, 4, 2, 6, 10, 14);
        g!(row, 6, 3, 7, 11, 15);
        g!(row, 8, 0, 5, 10, 15);
        g!(row, 10, 1, 6, 11, 12);
        g!(row, 12, 2, 7, 8, 13);
        g!(row, 14, 3, 4, 9, 14);
    }
}

/// Whether `FUZZ_TRACE=1` is set in the environment.
pub fn fuzz_trace_enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var("FUZZ_TRACE").as_deref() == Ok("1"))
}

/// Volatile scan of `Signer`'s in-memory representation for a non-empty secret/scratch
/// byte pattern `needle` (used by WPT-13 post-abort scratch zeroization checks).
///
/// Returns `Some(byte_offset)` if `needle` is still retained verbatim in `signer`'s
/// memory, or `None` if erased/overwritten.
pub fn find_retained_bytes_in_signer(signer: &Signer, needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.iter().all(|&b| b == 0) {
        return None;
    }
    let size = core::mem::size_of::<Signer>();
    if needle.len() > size {
        return None;
    }
    let base = (signer as *const Signer).cast::<u8>();
    let mut snapshot = vec![0u8; size];
    for (off, dst) in snapshot.iter_mut().enumerate() {
        // SAFETY: `off < size_of::<Signer>()` is within the live `Signer` object.
        *dst = unsafe { core::ptr::read_volatile(base.add(off)) };
    }
    snapshot.windows(needle.len()).position(|w| w == needle)
}

/// APDU header matching `ledger_device_sdk::io::ApduHeader`.
#[derive(Clone, Copy, Debug)]
pub struct ApduHeader {
    pub cla: u8,
    pub ins: u8,
    pub p1: u8,
    pub p2: u8,
}

/// Exact status words from `bonsai.tf-pin/ledger/src/main.rs` (lines 24–36)
/// plus `BadCla` (`0x6E00`, enforced by `comm.set_expected_cla(0xe0)` at line 107)
/// and `StatusWords::BadLen = 0x6E03` (verified by `host/check_emulator.py:53`).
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

/// Exact instructions from `bonsai.tf-pin/ledger/src/main.rs` (lines 51–63).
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

/// Exact `TryFrom<ApduHeader>` from `bonsai.tf-pin/ledger/src/main.rs` (lines 65–85).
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

fn trace_apdu(header: ApduHeader, data_len: usize, cmd: &str, sw: AppSW, resp_len: usize) {
    if fuzz_trace_enabled() {
        eprintln!(
            "[apdu-trace] CLA={:#04x} INS={:#04x} P1={:#04x} P2={:#04x} lc={} cmd={} -> SW={:#06x} ({:?}) resp_len={}",
            header.cla,
            header.ins,
            header.p1,
            header.p2,
            data_len,
            cmd,
            sw as u16,
            sw,
            resp_len
        );
    }
}

/// Dispatch one APDU frame through the exact `bonsai.tf-pin/ledger/src/main.rs`
/// `handle_apdu` logic (lines 137–223) backed by the REAL `sign::Signer`.
pub fn dispatch_apdu(signer: &mut Signer, header: ApduHeader, data: &[u8]) -> (AppSW, Vec<u8>) {
    if header.cla != EXPECTED_CLA {
        trace_apdu(header, data.len(), "BadCla", AppSW::BadCla, 0);
        return (AppSW::BadCla, Vec::new());
    }
    if data.len() > 255 {
        trace_apdu(header, data.len(), "OversizeLc", AppSW::WrongApduLength, 0);
        return (AppSW::WrongApduLength, Vec::new());
    }
    let ins = match Instruction::try_from(header) {
        Ok(ins) => ins,
        Err(sw) => {
            trace_apdu(header, data.len(), "InvalidHeader", sw, 0);
            return (sw, Vec::new());
        }
    };
    let (sw, resp) = if matches!(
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
        (AppSW::WrongApduLength, Vec::new())
    } else {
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
    };
    if fuzz_trace_enabled() {
        trace_apdu(header, data.len(), &format!("{ins:?}"), sw, resp.len());
    }
    (sw, resp)
}

/// Host-side Merkle tree builder (mirroring `bonsai.tf-pin/host/sign_fixture.py`)
/// using the independent `refimpl::Hashes` to rebuild a public tree from streamed leaves.
pub fn build_tree_levels(
    pk_seed: &Node,
    layer: u8,
    tree: u64,
    raw_leaves: &[u8],
    live_height: usize,
    upper_siblings: &[u8],
) -> Vec<Vec<Node>> {
    let hashes = Hashes::new(pk_seed);
    let leaf_count = 1usize << live_height;
    assert_eq!(raw_leaves.len(), leaf_count * 20);
    let leaves: Vec<Node> = raw_leaves
        .chunks_exact(20)
        .map(|c| c.try_into().unwrap())
        .collect();
    let mut levels = vec![leaves];
    for h in 1..=live_height {
        let below = &levels[h - 1];
        let next: Vec<Node> = below
            .chunks_exact(2)
            .enumerate()
            .map(|(i, pair)| {
                hashes.t(
                    refimpl::address(layer, tree, 2, [0, h as u32, i as u32]),
                    &[pair[0], pair[1]],
                )
            })
            .collect();
        levels.push(next);
    }
    for sib_bytes in upper_siblings.chunks_exact(20) {
        let sib: Node = sib_bytes.try_into().unwrap();
        let own = levels.last().unwrap()[0];
        levels.last_mut().unwrap().push(sib);
        let h = levels.len() as u32;
        let parent = hashes.t(refimpl::address(layer, tree, 2, [0, h, 0]), &[own, sib]);
        levels.push(vec![parent]);
    }
    levels
}

/// Extract the authentication path (lowest sibling first) for `leaf` from `levels`.
pub fn path_for(levels: &[Vec<Node>], leaf: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity((levels.len() - 1) * 20);
    for (h, nodes) in levels[..levels.len() - 1].iter().enumerate() {
        out.extend_from_slice(&nodes[((leaf as usize) >> h) ^ 1]);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ledger_firmware_reproduces_fixture_130_verbatim() {
        reset_rng(1);
        let mut signer = Signer::new();
        let send = |signer: &mut Signer, ins: u8, p1: u8, p2: u8, data: &[u8]| {
            dispatch_apdu(
                signer,
                ApduHeader {
                    cla: EXPECTED_CLA,
                    ins,
                    p1,
                    p2,
                },
                data,
            )
        };

        assert_eq!(send(&mut signer, 0x24, 0, 0, &0u32.to_be_bytes()).0, AppSW::Ok);
        let mut raw_leaves = Vec::new();
        for _ in 0..TOTAL_TOP_LEAF_PAGES {
            let (sw, page) = send(&mut signer, 0x27, 0, 0, &[]);
            assert_eq!(sw, AppSW::Ok);
            raw_leaves.extend_from_slice(&page);
        }
        assert_eq!(raw_leaves.len(), 512 * 20);

        let (sw, pk) = send(&mut signer, 0x28, 0, 0, &[]);
        assert_eq!(sw, AppSW::Ok);
        let vectors_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../vendor-pins/bonsai.tf-pin/vectors");
        let want_pk = std::fs::read(vectors_dir.join("pk.bin")).unwrap();
        assert_eq!(pk, want_pk, "Ledger 0x28 PublicKey differs from vectors/pk.bin");

        let (sw, upper) = send(&mut signer, 0x2c, 0, 0, &[]);
        assert_eq!(sw, AppSW::Ok);
        assert_eq!(upper.len(), 7 * 20);
        let pk_seed: Node = pk[..20].try_into().unwrap();
        let levels = build_tree_levels(&pk_seed, 2, 0, &raw_leaves, 9, &upper);
        assert_eq!(&levels.last().unwrap()[0][..], &pk[20..40]);

        let (sw, idx_bytes) = send(&mut signer, 0x25, 0, 0, &130u32.to_be_bytes());
        assert_eq!(sw, AppSW::Ok);
        let top_leaf = u16::from_be_bytes([idx_bytes[0], idx_bytes[1]]);
        let path = path_for(&levels, u32::from(top_leaf));
        assert_eq!(send(&mut signer, 0x26, 1, 0, &path[..240]).0, AppSW::Ok);
        assert_eq!(send(&mut signer, 0x26, 0, 0, &path[240..]).0, AppSW::Ok);

        let mut sig = Vec::new();
        loop {
            let (sw, chunk) = send(&mut signer, 0x21, 0, 0, &[]);
            assert_eq!(sw, AppSW::Ok);
            if chunk.is_empty() {
                break;
            }
            sig.extend_from_slice(&chunk);
        }
        let want_sig = std::fs::read(vectors_dir.join("130.sig")).unwrap();
        let want_msg = std::fs::read(vectors_dir.join("130.msg")).unwrap();
        assert_eq!(sig, want_sig, "Ledger streamed 130.sig differs from vectors/130.sig");
        assert!(zpq_blake2_160::verify(&pk, &want_msg, &sig));
        assert!(refimpl::verify(&pk, &want_msg, &sig).is_ok());
        assert_eq!(
            bonsai_fuzz_support::oracle::is_canonical(&pk, &want_msg, &sig),
            Ok(true)
        );
    }
}
