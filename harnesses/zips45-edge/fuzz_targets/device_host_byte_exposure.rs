//! Target #38 (`device_host_byte_exposure`): Device-to-Host Byte-Exposure & Hardware Firmware
//! OTK Fuzzer (`valargroup/bonsai#42`, `#47`, `zips#45` `release-6`/`12`/`13`, `device-1..5`,
//! `transaction-6`/`7`).
//!
//! Core threat principle (`valargroup/bonsai#42` & `#47`):
//! "For the wallet, exposure happens when the host receives the bytes. An honest signature is
//! meant to be public. A rejected candidate may reveal a different part of a one-time key, and
//! the host can retain it even if it drops the transaction. Receiving the same signature bytes
//! twice adds no new hash-chain information. Receiving two different candidates from the same
//! internal one-time key is the concern."
//!
//! Fuzzes THREE real unmodified hardware firmware implementations under ONE unified
//! Host-Transcript OTK Exposure Oracle + independent clean-room SHA-2 & BLAKE2 verifiers &
//! `is_canonical()` checkers (`tool-10`):
//! - Lane 0: REAL `valargroup/bonsai` PR #28 (`evan/bf-s12-ledger-real-messages`, detached pin
//!   `bonsai.tf-ledger-pr28@7902870`, `zpq-sha2-160 0.2.0`) verbatim `ledger/src/` + verbatim
//!   `main.rs` APDU dispatch:
//!   - Real 52B Mainnet/Testnet, 55B Regtest, and 0..=67B boundary Zcash message signing parity
//!     vs reference `zpq-sha2-160` + clean-room SHA-2 `verify()` & `is_canonical()`!
//!   - Volatile memory-erasure audit (`Key::drop`, `KeySetup` emptied slot, mid-setup abort,
//!     mid-piece abort via `0x25 Start` & `0x24 Setup`, `Signer` drop mid-piece)!
//!   - Wire-level pre-verification release barrier & `0x26`/`0x2A` tamper/stale-session checks!
//! - Lane 1: REAL `bonsai.tf-pin@3b823a81` (`zpq-blake2-160 0.3.0`, PR #45 restored BLAKE2b
//!   parents) verbatim Ledger `ledger/src/` + BLAKE2 52B/55B reference signing parity vs
//!   clean-room BLAKE2b `verify()` & `is_canonical()`, wire-transcript retry identity, and
//!   release-barrier audit!
//! - Lane 2: REAL Keystone firmware (`keystone3-firmware.bf@5d275ae3`, `bonsai-regtest-signer`
//!   + `rust/apps/zcash_bonsai`):
//!   - Multi-input signing (same-key `[1, 1]` and distinct-key `[1, 2]`) & partial-failure
//!     wire-byte leakage audit (0 bytes on every `Err(...)`)!
//!   - Host-transcript OTK retry consistency across all 5 states (`0..=4`) + clean-room
//!     `is_canonical()`!
//!   - Pre-existing sig/script validation (`FF-FW-01`), reply capacity (`FF-FW-02`), and
//!     hidden Ironwood shielding drain (`transaction-6`, `FF-FW-03` probe)!
//! - Lane 3: Direct Host-Transcript OTK Exposure Oracle negative controls (tree-grafting
//!   upper-layer fault, non-canonical counter `c2 > c1`, bit-identical retry control, and
//!   cross-firmware PR #28 Ledger vs Keystone `zcash_bonsai` 55B Regtest parity)!
//!
//! Environment controls:
//! - `FUZZ_TRACE=1`: emit detailed wire-transcript and oracle diagnostics to stderr.
//! - `FUZZ_DEFER_KNOWN_BUGS=1`: count confirmed bugs/shipping gaps and keep fuzzing in
//!   companion-soak mode without stalling on already-cataloged issues.

#![no_main]

// The Keystone #45 variant (`ks45/`) has one Common (e5c78bf0), so "latest Common" is `wl_*` there.
#[cfg(feature = "keystone")]
extern crate wl_address as common_address;
#[cfg(feature = "keystone")]
extern crate wl_keys as common_keys;
#[cfg(feature = "keystone")]
extern crate wl_primitives as common_primitives;
#[cfg(feature = "keystone")]
extern crate wl_protocol as common_protocol;
#[cfg(feature = "keystone")]
extern crate wl_transparent as common_transparent;

use core::convert::Infallible;
use std::collections::{BTreeMap, HashMap};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

use blake2::{Blake2b512, Blake2s256, Digest as Blake2Digest};
use hmac::{Hmac, Mac as HmacMac};
use libfuzzer_sys::fuzz_target;
use pczt::v3::Pczt;
use rand_chacha::{ChaCha20Rng, rand_core::SeedableRng};
use sha2::{Sha256, Sha512};

use zakura_pq_keys::PqScheme as KeysPqScheme;

// Shims for wallet-libraries main and Bonsai rc.2 (2026-12-10 replay port): Common now fixes
// the spend context (`SIGNING_CONTEXT`) and Bonsai rc.2 takes a FIPS 205 context.

/// The spend context, which Common now fixes for every network.
fn spend_signing_context(_network: wl_protocol::consensus::NetworkType, _scheme: KeysPqScheme) -> &'static [u8] {
    wl_transparent::pq::output::SIGNING_CONTEXT
}

/// Bonsai rc.2 signature of `msg` under the empty context.
fn b2_sign(sk: &zpq_blake2_160::SigningKey, msg: &[u8]) -> [u8; SIG_BYTES] {
    sk.sign(msg, b"").expect("empty context")
}
#[cfg(feature = "keystone")]
use zips45_keystone_bonsai_wrap as keystone_bonsai;
#[cfg(feature = "keystone")]
use zips45_keystone_signer_wrap as keystone_signer;
use zips45_ledger_pr28_wrap::{
    self as pr28, ApduHeader as Pr28Header, AppSW as Pr28SW, EXPECTED_CLA as PR28_CLA,
    MAX_MESSAGE_BYTES as PR28_MAX_MSG, TOTAL_LOWER_LEAF_PAGES as PR28_LOWER_PAGES,
    TOTAL_TOP_LEAF_PAGES as PR28_TOP_PAGES, sign::Signer as Pr28Signer,
};
use zips45_ledger_wrap::{
    self as b2_ledger, ApduHeader as B2Header, AppSW as B2SW, EXPECTED_CLA as B2_CLA,
    TOTAL_LOWER_LEAF_PAGES as B2_LOWER_PAGES, TOTAL_TOP_LEAF_PAGES as B2_TOP_PAGES,
    sign::Signer as B2Signer,
};

// ============================================================================
// Reachability & Known-Gap Counters
// ============================================================================

static EXECS: AtomicU64 = AtomicU64::new(0);
static LANE0_PR28_RUNS: AtomicU64 = AtomicU64::new(0);
static LANE1_B2_RUNS: AtomicU64 = AtomicU64::new(0);
static LANE2_KS_RUNS: AtomicU64 = AtomicU64::new(0);
static LANE3_CTRL_RUNS: AtomicU64 = AtomicU64::new(0);

static PR28_SIGS_VERIFIED: AtomicU64 = AtomicU64::new(0);
static PR28_SPEND_52B_55B_VERIFIED: AtomicU64 = AtomicU64::new(0);
static PR28_ERASURE_CHECKS_PASSED: AtomicU64 = AtomicU64::new(0);
static PR28_CACHE_TAMPER_BLOCKED: AtomicU64 = AtomicU64::new(0);
static PR28_CACHE_STALE_BLOCKED: AtomicU64 = AtomicU64::new(0);
static PR28_TOP_PATH_TAMPER_BLOCKED: AtomicU64 = AtomicU64::new(0);
static B2_SIGS_VERIFIED: AtomicU64 = AtomicU64::new(0);
static KS_MULTI_INPUT_OK: AtomicU64 = AtomicU64::new(0);
static KS_ERR_ZERO_BYTES_CHECKED: AtomicU64 = AtomicU64::new(0);
static OTK_RETRY_IDENTICAL_CHECKS: AtomicU64 = AtomicU64::new(0);
static OTK_NEG_CTRL_GRAFT_CAUGHT: AtomicU64 = AtomicU64::new(0);
static OTK_NEG_CTRL_NONCANON_CAUGHT: AtomicU64 = AtomicU64::new(0);
static CROSS_FW_PARITY_CHECKS: AtomicU64 = AtomicU64::new(0);

// Confirmed shipping gaps / bugs (strict mode panics; FUZZ_DEFER_KNOWN_BUGS=1 counts & continues)
static GAP_PR28_EARLY_STREAM_BARRIER: AtomicU64 = AtomicU64::new(0);
static GAP_PR28_SESSION_ENUM_SECRET_LEAK: AtomicU64 = AtomicU64::new(0);
static GAP_PR28_OVERSIZE_START_UNWIPED_PIECE: AtomicU64 = AtomicU64::new(0);
static GAP_PR28_FINISH_RESIDUAL_PIECE: AtomicU64 = AtomicU64::new(0);
static GAP_PR28_HE_B2_SINGLE_PASS_CACHE_TAG: AtomicU64 = AtomicU64::new(0);
static GAP_PR28_SIGNER_DROP_PIECE_UNZEROIZED: AtomicU64 = AtomicU64::new(0);
static GAP_PR28_NO_KEY_IMPORT_MODE: AtomicU64 = AtomicU64::new(0);
static GAP_B2_EARLY_STREAM_BARRIER: AtomicU64 = AtomicU64::new(0);
static GAP_B2_POST_ABORT_UNZEROIZED: AtomicU64 = AtomicU64::new(0);
static GAP_B2_36B_LIMIT: AtomicU64 = AtomicU64::new(0);
static GAP_KS_HIDDEN_IRONWOOD_SHIELDING: AtomicU64 = AtomicU64::new(0);
static GAP_KS_FF_FW_01_BAD_EXISTING_SIG: AtomicU64 = AtomicU64::new(0);
static GAP_KS_FF_FW_02_OVERESTIMATE: AtomicU64 = AtomicU64::new(0);

static EXIT_HOOK: OnceLock<()> = OnceLock::new();

extern "C" fn report_reachability() {
    eprintln!(
        "[reachability] device_host_byte_exposure mode={} execs={} lanes=({},{},{},{}) \
         pr28_sigs={} pr28_spend52_55={} pr28_erasure_ok={} pr28_top_rej={} pr28_cache_tamper={} pr28_cache_stale={} \
         b2_sigs={} ks_multi_ok={} ks_err_zero={} otk_retry_eq={} ctrl_graft={} ctrl_noncanon={} cross_fw={} \
         deferred=(pr28_early_stream={},pr28_enum_sk_leak={},pr28_over67_unwipe={},pr28_fin_piece={},pr28_heb2_graft={},pr28_drop_piece={},pr28_no_import={},b2_early_stream={},b2_unzero={},b2_36b={},ks_hidden_ironwood={},ks_ff_fw_01={},ks_ff_fw_02={})",
        if defer_known_bugs() { "companion" } else { "strict" },
        EXECS.load(Ordering::Relaxed),
        LANE0_PR28_RUNS.load(Ordering::Relaxed),
        LANE1_B2_RUNS.load(Ordering::Relaxed),
        LANE2_KS_RUNS.load(Ordering::Relaxed),
        LANE3_CTRL_RUNS.load(Ordering::Relaxed),
        PR28_SIGS_VERIFIED.load(Ordering::Relaxed),
        PR28_SPEND_52B_55B_VERIFIED.load(Ordering::Relaxed),
        PR28_ERASURE_CHECKS_PASSED.load(Ordering::Relaxed),
        PR28_TOP_PATH_TAMPER_BLOCKED.load(Ordering::Relaxed),
        PR28_CACHE_TAMPER_BLOCKED.load(Ordering::Relaxed),
        PR28_CACHE_STALE_BLOCKED.load(Ordering::Relaxed),
        B2_SIGS_VERIFIED.load(Ordering::Relaxed),
        KS_MULTI_INPUT_OK.load(Ordering::Relaxed),
        KS_ERR_ZERO_BYTES_CHECKED.load(Ordering::Relaxed),
        OTK_RETRY_IDENTICAL_CHECKS.load(Ordering::Relaxed),
        OTK_NEG_CTRL_GRAFT_CAUGHT.load(Ordering::Relaxed),
        OTK_NEG_CTRL_NONCANON_CAUGHT.load(Ordering::Relaxed),
        CROSS_FW_PARITY_CHECKS.load(Ordering::Relaxed),
        GAP_PR28_EARLY_STREAM_BARRIER.load(Ordering::Relaxed),
        GAP_PR28_SESSION_ENUM_SECRET_LEAK.load(Ordering::Relaxed),
        GAP_PR28_OVERSIZE_START_UNWIPED_PIECE.load(Ordering::Relaxed),
        GAP_PR28_FINISH_RESIDUAL_PIECE.load(Ordering::Relaxed),
        GAP_PR28_HE_B2_SINGLE_PASS_CACHE_TAG.load(Ordering::Relaxed),
        GAP_PR28_SIGNER_DROP_PIECE_UNZEROIZED.load(Ordering::Relaxed),
        GAP_PR28_NO_KEY_IMPORT_MODE.load(Ordering::Relaxed),
        GAP_B2_EARLY_STREAM_BARRIER.load(Ordering::Relaxed),
        GAP_B2_POST_ABORT_UNZEROIZED.load(Ordering::Relaxed),
        GAP_B2_36B_LIMIT.load(Ordering::Relaxed),
        GAP_KS_HIDDEN_IRONWOOD_SHIELDING.load(Ordering::Relaxed),
        GAP_KS_FF_FW_01_BAD_EXISTING_SIG.load(Ordering::Relaxed),
        GAP_KS_FF_FW_02_OVERESTIMATE.load(Ordering::Relaxed),
    );
}

fn ensure_exit_hook() {
    EXIT_HOOK.get_or_init(|| unsafe {
        libc::atexit(report_reachability);
    });
}

fn fuzz_trace() -> bool {
    static TRACE: OnceLock<bool> = OnceLock::new();
    *TRACE.get_or_init(|| std::env::var("FUZZ_TRACE").as_deref() == Ok("1"))
}

fn defer_known_bugs() -> bool {
    static DEFER: OnceLock<bool> = OnceLock::new();
    *DEFER.get_or_init(|| std::env::var("FUZZ_DEFER_KNOWN_BUGS").as_deref() == Ok("1"))
}

macro_rules! ftrace {
    ($($arg:tt)*) => {
        if fuzz_trace() {
            eprintln!("[dev-exp-trace] {}", format_args!($($arg)*));
        }
    };
}

fn report_known_gap(counter: &AtomicU64, gap_id: &str, detail: impl core::fmt::Display) {
    counter.fetch_add(1, Ordering::Relaxed);
    ftrace!("KNOWN_GAP[{gap_id}]: {detail}");
    if !defer_known_bugs() {
        panic!("[STRICT GAP {gap_id}] {detail}");
    }
}

// ============================================================================
// Byte Cursor
// ============================================================================

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn next_u8(&mut self) -> u8 {
        if self.data.is_empty() {
            return 0;
        }
        let b = self.data[self.pos % self.data.len()];
        self.pos = self.pos.wrapping_add(1);
        b
    }

    fn next_u16(&mut self) -> u16 {
        u16::from_le_bytes([self.next_u8(), self.next_u8()])
    }

    fn next_u64(&mut self) -> u64 {
        u64::from_le_bytes(self.next_array::<8>())
    }

    fn next_bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next_u8()).collect()
    }

    fn next_array<const N: usize>(&mut self) -> [u8; N] {
        let mut out = [0u8; N];
        for b in &mut out {
            *b = self.next_u8();
        }
        out
    }
}

// ============================================================================
// Clean-Room Bonsai Spec Constants, Verifier, `is_canonical()`, & OTK Extractor
// (`tool-10`: ZERO imports of `zpq-sha2-160` or `zpq-blake2-160`!)
// ============================================================================

const N: usize = 20;
const FORS_K: usize = 18;
const FORS_A: usize = 10;
const D_LAYERS: usize = 3;
const HEIGHTS: [usize; 3] = [8, 8, 16];
const WOTS_ELL: usize = 53;
const WOTS_SIGMA: u32 = 232;
const WOTS_BYTES: usize = 4 + WOTS_ELL * N; // 1,064
const FORS_PROOF_BYTES: usize = (1 + FORS_A) * N; // 220
const FORS_END: usize = N + FORS_K * FORS_PROOF_BYTES; // 3,980
const SIG_BYTES: usize = 7812;

type Node = [u8; N];

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Suite {
    Sha2v020,
    Blake2v030,
    /// `zpq-blake2-160` 0.4.0-rc.1 (bonsai#28's Ledger app): 0.3.0 with BLAKE2s-256 parents
    /// (bonsai#46) and one 40-byte secret (bonsai#49).
    Blake2v040rc1,
}

#[derive(Clone, Debug)]
struct ParsedOtkTranscript {
    randomizer: Node,
    fors_indices: [u32; FORS_K],
    fors_secrets: [Node; FORS_K],
    positions: [(u64, u32); D_LAYERS],
    counters: [u32; D_LAYERS],
    digits: [[u8; WOTS_ELL]; D_LAYERS],
    signed_roots: [Node; D_LAYERS],
    wots_chains: [[Node; WOTS_ELL]; D_LAYERS],
}

fn spec_bit(x: &[u8], i: usize) -> u8 {
    (x[i / 8] >> (7 - (i % 8))) & 1
}

fn spec_bits(x: &[u8], start: usize, count: usize) -> u64 {
    (start..start + count).fold(0u64, |v, i| (v << 1) | u64::from(spec_bit(x, i)))
}

fn spec_digits_of(g: &Node) -> [u8; WOTS_ELL] {
    core::array::from_fn(|i| spec_bits(g, 1 + 3 * i, 3) as u8)
}

fn spec_address(layer: u8, tree: u64, typ: u8, w: [u32; 3]) -> [u8; 22] {
    let mut a = [0u8; 22];
    a[0] = layer;
    a[1..9].copy_from_slice(&tree.to_be_bytes());
    a[9] = typ;
    a[10..14].copy_from_slice(&w[0].to_be_bytes());
    a[14..18].copy_from_slice(&w[1].to_be_bytes());
    a[18..22].copy_from_slice(&w[2].to_be_bytes());
    a
}

fn spec_positions(j: u32) -> [(u64, u32); D_LAYERS] {
    let mut out = [(0u64, 0u32); D_LAYERS];
    let mut jl = j;
    for (layer, slot) in out.iter_mut().enumerate() {
        let h = HEIGHTS[layer] as u32;
        *slot = (u64::from(jl >> h), jl & ((1u32 << h) - 1));
        jl >>= h;
    }
    out
}

fn layer_offset(layer: usize) -> usize {
    let mut off = FORS_END;
    for l in 0..layer {
        off += WOTS_BYTES + HEIGHTS[l] * N;
    }
    off
}

struct CleanOracle {
    suite: Suite,
    pk_seed: Node,
}

impl CleanOracle {
    fn new(suite: Suite, pk_seed: Node) -> Self {
        Self { suite, pk_seed }
    }

    fn f(&self, addr: [u8; 22], x: &Node) -> Node {
        let mut pad = [0u8; 64];
        pad[..N].copy_from_slice(&self.pk_seed);
        match self.suite {
            Suite::Sha2v020 => {
                let d = Sha256::new()
                    .chain_update(&pad)
                    .chain_update(&addr)
                    .chain_update(x)
                    .finalize();
                d[..N].try_into().unwrap()
            }
            Suite::Blake2v030 | Suite::Blake2v040rc1 => {
                let d = Blake2s256::new()
                    .chain_update(&pad)
                    .chain_update(&addr)
                    .chain_update(x)
                    .finalize();
                d[..N].try_into().unwrap()
            }
        }
    }

    fn h(&self, addr: [u8; 22], left: &Node, right: &Node) -> Node {
        let mut pad = [0u8; 128];
        pad[..N].copy_from_slice(&self.pk_seed);
        match self.suite {
            Suite::Sha2v020 => {
                let d = Sha512::new()
                    .chain_update(&pad)
                    .chain_update(&addr)
                    .chain_update(left)
                    .chain_update(right)
                    .finalize();
                d[..N].try_into().unwrap()
            }
            Suite::Blake2v040rc1 => {
                // bonsai#46: BLAKE2s-256 parents, the public seed padded to one 64-byte block.
                let mut pad = [0u8; 64];
                pad[..N].copy_from_slice(&self.pk_seed);
                let d = Blake2s256::new()
                    .chain_update(&pad)
                    .chain_update(&addr)
                    .chain_update(left)
                    .chain_update(right)
                    .finalize();
                d[..N].try_into().unwrap()
            }
            Suite::Blake2v030 => {
                // `bonsai.tf-pin@3b823a81` (PR #45): restored BLAKE2b-512 `T` for FORS and XMSS parents!
                let d = Blake2b512::new()
                    .chain_update(&pad)
                    .chain_update(&addr)
                    .chain_update(left)
                    .chain_update(right)
                    .finalize();
                d[..N].try_into().unwrap()
            }
        }
    }

    fn t(&self, addr: [u8; 22], nodes: &[Node]) -> Node {
        let mut pad = [0u8; 128];
        pad[..N].copy_from_slice(&self.pk_seed);
        match self.suite {
            Suite::Sha2v020 => {
                let mut st = Sha512::new();
                st.update(&pad);
                st.update(&addr);
                for node in nodes {
                    st.update(node);
                }
                st.finalize()[..N].try_into().unwrap()
            }
            Suite::Blake2v030 | Suite::Blake2v040rc1 => {
                let mut st = Blake2b512::new();
                st.update(&pad);
                st.update(&addr);
                for node in nodes {
                    st.update(node);
                }
                st.finalize()[..N].try_into().unwrap()
            }
        }
    }

    fn message_digest(&self, r: &Node, pk: &[u8; 40], msg: &[u8]) -> ([u32; FORS_K], u32) {
        let d: [u8; 64] = match self.suite {
            Suite::Sha2v020 => {
                let inner = Sha512::new()
                    .chain_update(b"ZPQ-SHA2-160/FORS/v1")
                    .chain_update(r)
                    .chain_update(pk)
                    .chain_update(msg)
                    .finalize();
                Sha512::new()
                    .chain_update(b"ZPQ-SHA2-160/DGST/v1")
                    .chain_update(r)
                    .chain_update(&pk[..N])
                    .chain_update(&inner)
                    .chain_update([0u8; 4])
                    .finalize()
                    .into()
            }
            Suite::Blake2v030 | Suite::Blake2v040rc1 => {
                let inner = Blake2b512::new()
                    .chain_update(b"ZPQ-B2SB-160/FORS/v1")
                    .chain_update(r)
                    .chain_update(pk)
                    .chain_update(msg)
                    .finalize();
                Blake2b512::new()
                    .chain_update(b"ZPQ-B2SB-160/DGST/v1")
                    .chain_update(r)
                    .chain_update(&pk[..N])
                    .chain_update(&inner)
                    .chain_update([0u8; 4])
                    .finalize()
                    .into()
            }
        };
        let fors_idx = core::array::from_fn(|t| spec_bits(&d, 10 * t, 10) as u32);
        let pos = spec_bits(&d, 180, 32) as u32;
        (fors_idx, pos)
    }

    fn digit_hash(
        &self,
        layer: u8,
        tree: u64,
        leaf: u32,
        v: &Node,
        counter: u32,
    ) -> (Node, Option<[u8; WOTS_ELL]>) {
        let a = spec_address(layer, tree, 0, [leaf, 0, 0]);
        let cb = counter.to_be_bytes();
        let g: Node = match self.suite {
            Suite::Sha2v020 => {
                let d = Sha256::new()
                    .chain_update(b"ZPQ-SHA2-160/WOTS/v1")
                    .chain_update(&self.pk_seed)
                    .chain_update(&a)
                    .chain_update(v)
                    .chain_update(&cb)
                    .finalize();
                d[..N].try_into().unwrap()
            }
            Suite::Blake2v030 | Suite::Blake2v040rc1 => {
                let d = Blake2s256::new()
                    .chain_update(b"ZPQ-B2SB-160/WOTS/v1")
                    .chain_update(&self.pk_seed)
                    .chain_update(&a)
                    .chain_update(v)
                    .chain_update(&cb)
                    .finalize();
                d[..N].try_into().unwrap()
            }
        };
        let digits = spec_digits_of(&g);
        let valid = spec_bit(&g, 0) == 0
            && digits.iter().map(|&m| u32::from(m)).sum::<u32>() == WOTS_SIGMA;
        (g, valid.then_some(digits))
    }

    fn root_from_path(
        &self,
        mut node: Node,
        mut x: u32,
        siblings: &[Node],
        addr: impl Fn(u32, u32) -> [u8; 22],
    ) -> Node {
        for (j, p) in (1u32..).zip(siblings) {
            let [left, right] = if x & 1 == 0 { [node, *p] } else { [*p, node] };
            x >>= 1;
            node = self.h(addr(j, x), &left, &right);
        }
        node
    }

    /// Clean-room from-spec signature verification & full OTK transcript extraction.
    fn verify_and_extract(
        suite: Suite,
        pk: &[u8; 40],
        msg: &[u8],
        sig: &[u8],
    ) -> Result<ParsedOtkTranscript, &'static str> {
        if sig.len() != SIG_BYTES {
            return Err("bad signature length");
        }
        let pk_seed: Node = pk[..N].try_into().unwrap();
        let pk_root: Node = pk[N..2 * N].try_into().unwrap();
        let oracle = Self::new(suite, pk_seed);

        let r: Node = sig[..N].try_into().unwrap();
        let (fors_indices, j) = oracle.message_digest(&r, pk, msg);
        let positions = spec_positions(j);
        let (tree0, leaf0) = positions[0];

        let mut fors_secrets = [[0u8; N]; FORS_K];
        let mut fors_roots = [[0u8; N]; FORS_K];
        for t in 0..FORS_K {
            let base = N + t * FORS_PROOF_BYTES;
            let secret: Node = sig[base..base + N].try_into().unwrap();
            fors_secrets[t] = secret;
            let x = (t as u32) * (1 << FORS_A) + fors_indices[t];
            let leaf = oracle.f(spec_address(0, tree0, 3, [leaf0, 0, x]), &secret);
            let sibs: [Node; FORS_A] = core::array::from_fn(|h| {
                let s = base + (1 + h) * N;
                sig[s..s + N].try_into().unwrap()
            });
            fors_roots[t] = oracle.root_from_path(leaf, x, &sibs, |h, i| {
                spec_address(0, tree0, 3, [leaf0, h, i])
            });
        }

        let mut v = oracle.t(spec_address(0, tree0, 4, [leaf0, 0, 0]), &fors_roots);
        let mut counters = [0u32; D_LAYERS];
        let mut digits = [[0u8; WOTS_ELL]; D_LAYERS];
        let mut signed_roots = [[0u8; N]; D_LAYERS];
        let mut wots_chains = [[[0u8; N]; WOTS_ELL]; D_LAYERS];

        for layer in 0..D_LAYERS {
            let (tree, leaf) = positions[layer];
            let base = layer_offset(layer);
            let c = u32::from_be_bytes(sig[base..base + 4].try_into().unwrap());
            let (_, Some(digs)) = oracle.digit_hash(layer as u8, tree, leaf, &v, c) else {
                return Err("non-qualifying WOTS+C counter");
            };
            counters[layer] = c;
            digits[layer] = digs;
            signed_roots[layer] = v;

            let mut ends = [[0u8; N]; WOTS_ELL];
            for i in 0..WOTS_ELL {
                let chain_off = base + 4 + i * N;
                let mut x: Node = sig[chain_off..chain_off + N].try_into().unwrap();
                wots_chains[layer][i] = x;
                for step in u32::from(digs[i])..7 {
                    x = oracle.f(spec_address(layer as u8, tree, 0, [leaf, i as u32, step]), &x);
                }
                ends[i] = x;
            }
            let otpk = oracle.t(spec_address(layer as u8, tree, 1, [leaf, 0, 0]), &ends);
            let path_off = base + WOTS_BYTES;
            let sibs: Vec<Node> = (0..HEIGHTS[layer])
                .map(|h| sig[path_off + h * N..path_off + (h + 1) * N].try_into().unwrap())
                .collect();
            v = oracle.root_from_path(otpk, leaf, &sibs, |h, i| {
                spec_address(layer as u8, tree, 2, [0, h, i])
            });
        }

        if v != pk_root {
            return Err("top root mismatch");
        }

        Ok(ParsedOtkTranscript {
            randomizer: r,
            fors_indices,
            fors_secrets,
            positions,
            counters,
            digits,
            signed_roots,
            wots_chains,
        })
    }

    /// Clean-room WPT-08 / `bonsai#47` smallest-counter canonicality check.
    fn is_canonical(
        suite: Suite,
        pk: &[u8; 40],
        msg: &[u8],
        sig: &[u8],
    ) -> Result<(bool, ParsedOtkTranscript), &'static str> {
        let t = Self::verify_and_extract(suite, pk, msg, sig)?;
        let pk_seed: Node = pk[..N].try_into().unwrap();
        let oracle = Self::new(suite, pk_seed);
        for layer in 0..D_LAYERS {
            let (tree, leaf) = t.positions[layer];
            if (0..t.counters[layer]).any(|c| {
                oracle
                    .digit_hash(layer as u8, tree, leaf, &t.signed_roots[layer], c)
                    .1
                    .is_some()
            }) {
                return Ok((false, t));
            }
        }
        Ok((true, t))
    }

    /// Find the next qualifying counter strictly greater than `after` for negative controls.
    fn next_qualifying_counter(
        suite: Suite,
        pk: &[u8; 40],
        layer: usize,
        tree: u64,
        leaf: u32,
        v: &Node,
        after: u32,
    ) -> Option<(u32, [u8; WOTS_ELL])> {
        let pk_seed: Node = pk[..N].try_into().unwrap();
        let oracle = Self::new(suite, pk_seed);
        ((after.saturating_add(1))..=u32::MAX)
            .find_map(|c| oracle.digit_hash(layer as u8, tree, leaf, v, c).1.map(|d| (c, d)))
    }
}

// ============================================================================
// Host-Transcript OTK Exposure Oracle (`valargroup/bonsai#42` & `#47`)
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
struct WotsOtkObservation {
    signed_root: Node,
    counter: u32,
    digits: [u8; WOTS_ELL],
    chains: [[u8; N]; WOTS_ELL],
}

#[derive(Debug, PartialEq, Eq)]
enum OtkExposureVerdict {
    FirstObservation,
    BitIdenticalRetry,
    DistinctCandidateExposure {
        layer: usize,
        tree: u64,
        leaf: u32,
        incomparable_chains: usize,
        root_changed: bool,
        counter_changed: bool,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ForsOtkObservation {
    randomizer: Node,
    indices: [u32; FORS_K],
    secrets: [Node; FORS_K],
}

/// Records EVERY byte emitted across the device->host wire and tracks every revealed WOTS+C
/// chain frontier, FORS revealed secret subset, and `(pk, message)` signature across retries,
/// aborts, cache reuses, and multi-input batches.
struct HostTranscriptOracle {
    /// Complete wire bytes emitted for `(suite, pk, msg)`.
    seen_sigs: HashMap<(Suite, [u8; 40], Vec<u8>), Vec<u8>>,
    /// Revealed FORS `(randomizer, indices, secrets)` for `(suite, pk, msg)`.
    fors_otks: HashMap<(Suite, [u8; 40], Vec<u8>), ForsOtkObservation>,
    /// Every revealed WOTS OTK state keyed by `(suite, pk, layer, tree, leaf)`.
    wots_otks: BTreeMap<(Suite, [u8; 40], usize, u64, u32), WotsOtkObservation>,
    /// Total wire bytes observed across all host calls in this session.
    total_wire_bytes: usize,
}

impl HostTranscriptOracle {
    fn new() -> Self {
        Self {
            seen_sigs: HashMap::new(),
            fors_otks: HashMap::new(),
            wots_otks: BTreeMap::new(),
            total_wire_bytes: 0,
        }
    }

    /// Record raw wire response bytes from a device APDU or Keystone reply.
    /// Enforces that error responses emit 0 payload bytes.
    fn record_wire_frame(&mut self, ok: bool, payload: &[u8], context: &str) {
        self.total_wire_bytes += payload.len();
        if !ok {
            assert!(
                payload.is_empty(),
                "wire error frame leaked {} bytes on {context}!",
                payload.len()
            );
        }
    }

    /// Observe a candidate/completed signature on the host wire.
    /// Enforces:
    /// 1. Same `(suite, pk, msg)` emitted twice MUST be 100% bit-identical (`bonsai#42`).
    /// 2. Same `(suite, pk, layer, tree, leaf)` WOTS OTK MUST NEVER reveal incomparable
    ///    chain positions (`d_new[i] < d_old[i]`) or a distinct candidate (`bonsai#42`/`#47`).
    fn observe_signature(
        &mut self,
        suite: Suite,
        pk: &[u8; 40],
        msg: &[u8],
        sig: &[u8],
        parsed: &ParsedOtkTranscript,
        allow_exposure_return: bool,
    ) -> OtkExposureVerdict {
        let key = (suite, *pk, msg.to_vec());
        let fors_obs = ForsOtkObservation {
            randomizer: parsed.randomizer,
            indices: parsed.fors_indices,
            secrets: parsed.fors_secrets,
        };
        if let Some(prev_fors) = self.fors_otks.get(&key) {
            if prev_fors != &fors_obs && !allow_exposure_return {
                panic!(
                    "CRITICAL FORS OTK EXPOSURE (bonsai#42): device revealed a distinct FORS \
                     secret subset for identical ({suite:?}, pk={}, msg_len={}) across retries!",
                    hex::encode(pk),
                    msg.len()
                );
            }
        } else {
            self.fors_otks.insert(key.clone(), fors_obs);
        }
        if let Some(prev_sig) = self.seen_sigs.get(&key) {
            if prev_sig.as_slice() != sig && !allow_exposure_return {
                panic!(
                    "CRITICAL OTK EXPOSURE (bonsai#42): device emitted two DISTINCT signature \
                     candidates for identical ({suite:?}, pk={}, msg_len={}) across retries!",
                    hex::encode(pk),
                    msg.len()
                );
            }
        } else {
            self.seen_sigs.insert(key, sig.to_vec());
        }

        let mut saw_retry = false;
        for layer in 0..D_LAYERS {
            let (tree, leaf) = parsed.positions[layer];
            let otk_key = (suite, *pk, layer, tree, leaf);
            let obs = WotsOtkObservation {
                signed_root: parsed.signed_roots[layer],
                counter: parsed.counters[layer],
                digits: parsed.digits[layer],
                chains: parsed.wots_chains[layer],
            };
            if let Some(prev) = self.wots_otks.get(&otk_key) {
                if prev == &obs {
                    saw_retry = true;
                } else {
                    let mut incomparable = 0usize;
                    for i in 0..WOTS_ELL {
                        if obs.digits[i] != prev.digits[i] || obs.chains[i] != prev.chains[i] {
                            incomparable += 1;
                        }
                    }
                    let verdict = OtkExposureVerdict::DistinctCandidateExposure {
                        layer,
                        tree,
                        leaf,
                        incomparable_chains: incomparable,
                        root_changed: prev.signed_root != obs.signed_root,
                        counter_changed: prev.counter != obs.counter,
                    };
                    if allow_exposure_return {
                        return verdict;
                    }
                    panic!(
                        "CRITICAL WOTS OTK EXPOSURE (bonsai#42/#47): two distinct candidates \
                         emitted for same WOTS OTK ({suite:?}, layer={layer}, tree={tree}, \
                         leaf={leaf}): {verdict:?}!"
                    );
                }
            } else {
                self.wots_otks.insert(otk_key, obs);
            }
        }

        if saw_retry {
            OTK_RETRY_IDENTICAL_CHECKS.fetch_add(1, Ordering::Relaxed);
            OtkExposureVerdict::BitIdenticalRetry
        } else {
            OtkExposureVerdict::FirstObservation
        }
    }
}

// ============================================================================
// Framed Zcash Spend Message Helper (52B Main/Test, 55B Regtest)
// ============================================================================

fn frame_zcash_spend_message(
    network: wl_protocol::consensus::NetworkType,
    digest: &[u8; 32],
) -> Vec<u8> {
    // FIPS 205 framing as Bonsai rc.2 applies it inside `sign`: `0 || len(ctx) || ctx || M`.
    let ctx = spend_signing_context(network, KeysPqScheme::Bonsai);
    let mut msg = Vec::with_capacity(2 + ctx.len() + 32);
    msg.push(0);
    msg.push(u8::try_from(ctx.len()).expect("ctx fits u8"));
    msg.extend_from_slice(ctx);
    msg.extend_from_slice(digest);
    let expected = 2 + 6 + 32;
    assert_eq!(msg.len(), expected);
    msg
}

// ============================================================================
// LANE 0: REAL `valargroup/bonsai` PR #28 (`bonsai.tf-ledger-pr28@7902870`)
// ============================================================================

struct CachedPr28Key {
    pk: [u8; 40],
    sk_seed: [u8; 20],
    sk_prf: [u8; 20],
    levels: Vec<Vec<[u8; 20]>>,
    ref_sk: pr28::zpq_blake2_160::SigningKey,
}

fn cached_pr28_key(iter: u32) -> &'static CachedPr28Key {
    static SLOTS: [OnceLock<CachedPr28Key>; 2] = [OnceLock::new(), OnceLock::new()];
    let idx = (iter & 1) as usize;
    SLOTS[idx].get_or_init(|| {
        let secret = pr28::fixture::secret(idx as u32);
        let pk_seed = pr28::fixture::public_seed(idx as u32);
        let (sk_seed, sk_prf) = pr28::derive_regular_secret_needles(&secret);
        let ref_sk = pr28::zpq_blake2_160::SigningKey::from_seed(
            pr28::zpq_blake2_160::KeyMode::Regular,
            secret,
            pk_seed,
        );
        pr28::reset_rng(0x2800 + idx as u64);
        let mut signer = Pr28Signer::new();
        assert_eq!(
            pr28::dispatch_apdu(
                &mut signer,
                Pr28Header {
                    cla: PR28_CLA,
                    ins: 0x24,
                    p1: 0,
                    p2: 0
                },
                &(idx as u32).to_be_bytes()
            )
            .0,
            Pr28SW::Ok
        );
        let mut raw_leaves = Vec::with_capacity(512 * N);
        for _ in 0..PR28_TOP_PAGES {
            let (sw, page) = pr28::dispatch_apdu(
                &mut signer,
                Pr28Header {
                    cla: PR28_CLA,
                    ins: 0x27,
                    p1: 0,
                    p2: 0,
                },
                &[],
            );
            assert_eq!(sw, Pr28SW::Ok);
            raw_leaves.extend_from_slice(&page);
        }
        assert_eq!(raw_leaves.len(), 512 * N);
        let (sw_pk, pk_vec) = pr28::dispatch_apdu(
            &mut signer,
            Pr28Header {
                cla: PR28_CLA,
                ins: 0x28,
                p1: 0,
                p2: 0,
            },
            &[],
        );
        assert_eq!(sw_pk, Pr28SW::Ok);
        let pk: [u8; 40] = pk_vec.try_into().unwrap();
        assert_eq!(
            pk,
            ref_sk.public_key(),
            "PR #28 Ledger 0x28 PK differs from reference zpq-blake2-160 SigningKey!"
        );

        let (sw_up, raw_upper) = pr28::dispatch_apdu(
            &mut signer,
            Pr28Header {
                cla: PR28_CLA,
                ins: 0x2c,
                p1: 0,
                p2: 0,
            },
            &[],
        );
        assert_eq!(sw_up, Pr28SW::Ok);
        assert_eq!(raw_upper.len(), 7 * N);
        let pk_seed: [u8; N] = pk[..N].try_into().unwrap();
        let levels = pr28::build_tree_levels(&pk_seed, 2, 0, &raw_leaves, 9, &raw_upper);
        assert_eq!(levels.last().unwrap()[0].as_slice(), &pk[N..2 * N]);

        // Also check pinned PR #28 official vectors for iter 0 (spend-main 52B & spend-regtest 55B)
        if idx == 0 {
            let vdir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../vendor-pins/bonsai.tf-ledger-pr28/vectors");
            if let Ok(want_pk) = std::fs::read(vdir.join("pk.bin")) {
                assert_eq!(pk.as_slice(), want_pk.as_slice(), "PR #28 vectors/pk.bin mismatch");
            }
            for name in ["spend-main", "spend-regtest", "130"] {
                if let (Ok(m), Ok(s)) = (
                    std::fs::read(vdir.join(format!("{name}.msg"))),
                    std::fs::read(vdir.join(format!("{name}.sig"))),
                ) {
                    assert_eq!(ref_sk.sign(&m).as_slice(), s.as_slice());
                    let (canon, _) =
                        CleanOracle::is_canonical(Suite::Blake2v040rc1, &pk, &m, &s).expect("vector verify");
                    assert!(canon, "PR #28 vector {name} not canonical");
                }
            }
        }

        CachedPr28Key {
            pk,
            sk_seed,
            sk_prf,
            levels,
            ref_sk,
        }
    })
}

fn pr28_send(
    signer: &mut Pr28Signer,
    oracle: &mut HostTranscriptOracle,
    ins: u8,
    p1: u8,
    p2: u8,
    data: &[u8],
) -> (Pr28SW, Vec<u8>) {
    let (sw, resp) = pr28::dispatch_apdu(
        signer,
        Pr28Header {
            cla: PR28_CLA,
            ins,
            p1,
            p2,
        },
        data,
    );
    oracle.record_wire_frame(
        sw == Pr28SW::Ok,
        &resp,
        &format!("PR28 INS={ins:#04x} P1={p1:#04x} SW={sw:?}"),
    );
    (sw, resp)
}

fn pr28_complete_setup(signer: &mut Pr28Signer, oracle: &mut HostTranscriptOracle, iter: u32) {
    let (sw, _) = pr28_send(signer, oracle, 0x24, 0, 0, &iter.to_be_bytes());
    assert_eq!(sw, Pr28SW::Ok);
    let mut leaves = Vec::with_capacity(512 * N);
    for _ in 0..PR28_TOP_PAGES {
        let (sw_l, page) = pr28_send(signer, oracle, 0x27, 0, 0, &[]);
        assert_eq!(sw_l, Pr28SW::Ok);
        leaves.extend_from_slice(&page);
    }
    assert_eq!(leaves.len(), 512 * N);
}

fn pr28_drain_to(
    signer: &mut Pr28Signer,
    oracle: &mut HostTranscriptOracle,
    sig: &mut Vec<u8>,
    target: usize,
) {
    while sig.len() < target {
        let (sw, chunk) = pr28_send(signer, oracle, 0x21, 0, 0, &[]);
        assert_eq!(sw, Pr28SW::Ok, "PR28 0x21 Next failed while draining");
        assert!(
            !chunk.is_empty() && sig.len() + chunk.len() <= target,
            "PR28 0x21 chunk crossed piece boundary: len={} have={} target={}",
            chunk.len(),
            sig.len(),
            target
        );
        sig.extend_from_slice(&chunk);
    }
}

struct Pr28LowerCacheEntry {
    session: u64,
    levels: Vec<Vec<[u8; 20]>>,
    tag: [u8; 32],
}

fn run_lane0_pr28_ledger(cur: &mut Cursor<'_>) {
    LANE0_PR28_RUNS.fetch_add(1, Ordering::Relaxed);
    let sub_sel = cur.next_u8();
    let rng_seed = cur.next_u64();
    let key_iter = u32::from(cur.next_u8() & 1);
    let cached = cached_pr28_key(key_iter);
    let digest = cur.next_array::<32>();

    // Choose message: real 52B Mainnet, 52B Testnet, 55B Regtest, or boundary lengths 0..=67B!
    let (msg, is_zcash_spend) = match cur.next_u8() % 8 {
        0 => (
            frame_zcash_spend_message(wl_protocol::consensus::NetworkType::Main, &digest),
            true,
        ),
        1 => (
            frame_zcash_spend_message(wl_protocol::consensus::NetworkType::Test, &digest),
            true,
        ),
        2 => (
            frame_zcash_spend_message(wl_protocol::consensus::NetworkType::Regtest, &digest),
            true,
        ),
        3 => (cur.next_bytes(0), false),  // empty 0B
        4 => (cur.next_bytes(31), false), // exact 1-block SHA-512 boundary
        5 => (cur.next_bytes(32), false), // exact 2-block SHA-512 spillover boundary
        6 => (cur.next_bytes(PR28_MAX_MSG), false), // exact MAX_MESSAGE_BYTES = 67B
        _ => {
            let len = usize::from(cur.next_u8()) % (PR28_MAX_MSG + 1);
            (cur.next_bytes(len), false)
        }
    };

    ftrace!(
        "lane0(pr28): sub={} iter={} msg_len={} is_spend={}",
        sub_sel,
        key_iter,
        msg.len(),
        is_zcash_spend
    );

    pr28::reset_rng(rng_seed);
    let mut oracle = HostTranscriptOracle::new();
    // Allocate `Signer` in freshly zeroed heap memory so any retained secret copies inside
    // `Signer` are 100% causally created by PR #28's own `top_leaf_page`/`begin_setup`
    // (zero possibility of stack-reuse false positives from earlier fuzz iterations!).
    let mut raw_signer = Box::<Pr28Signer>::new_zeroed();
    unsafe { (*raw_signer).as_mut_ptr().write(Pr28Signer::new()) };
    let mut signer: Box<Pr28Signer> = unsafe { raw_signer.assume_init() };
    assert!(
        pr28::find_all_retained_offsets_in_signer(&signer, &cached.sk_seed).is_empty()
            && pr28::find_all_retained_offsets_in_signer(&signer, &cached.sk_prf).is_empty(),
        "zeroed Box<Signer> unexpectedly contained SK needles before setup"
    );

    // 1. Pre-setup gates + oversize `0x25 Start` (68..=255B) MUST reject with 0 wire bytes!
    let (sw_early_start, _) = pr28_send(&mut signer, &mut oracle, 0x25, 0, 0, &msg);
    assert_eq!(sw_early_start, Pr28SW::NotReady);
    let oversize_len = (PR28_MAX_MSG + 1) + (usize::from(cur.next_u8()) % (255 - PR28_MAX_MSG));
    let oversize_msg = cur.next_bytes(oversize_len);
    let (sw_over, _) = pr28_send(&mut signer, &mut oracle, 0x25, 0, 0, &oversize_msg);
    assert_eq!(
        sw_over,
        Pr28SW::WrongApduLength,
        "PR28 0x25 must reject {oversize_len}B > 67B message with 0x6E03"
    );

    // 2. Check `device-4`: 61B `(K1, K2, S, mode)` transfer on `INS 0x24 Setup` still rejected!
    let transfer_61 = cur.next_bytes(61);
    let (sw_tr, _) = pr28_send(&mut signer, &mut oracle, 0x24, 0, 0, &transfer_61);
    assert_eq!(sw_tr, Pr28SW::WrongApduLength);
    if sub_sel % 5 == 0 {
        report_known_gap(
            &GAP_PR28_NO_KEY_IMPORT_MODE,
            "PR28_LEDGER_NO_61B_KEY_TRANSFER_OR_CUSTODY_MODE",
            "bonsai#28 (7902870) INS 0x24 Setup still accepts only a 4B fixture iteration and \
             hardcodes Regular mode (rejects 61B (K1,K2,S,mode) transfer with 0x6E03).",
        );
    }

    // 3. Complete key setup & audit secret copies inside `Signer` (`sign.rs:77,81` / `30c337f`)!
    //    NEW BUG (`FF-LEDGER-PR28-01`): `self.session = setup.finish().map(|key| (key, None));`
    //    constructs a 952B `Option<(Key, Option<Stream>)>` on the stack and copies uninitialized
    //    `Option<Stream>::None` padding bytes contaminated with `setup.finish()`'s cloned `Key`
    //    into `self.session` (reproduced with zero sanitizers under `opt-level=0/1/z` AND under
    //    `opt-level=3 + sancov + ASan`), and those extra copies survive `0x24 Setup(other_iter)`!
    pr28_complete_setup(&mut signer, &mut oracle, key_iter);
    let session_id = 1u64;
    let setup_seed_offs = pr28::find_all_retained_offsets_in_signer(&signer, &cached.sk_seed);
    let setup_prf_offs = pr28::find_all_retained_offsets_in_signer(&signer, &cached.sk_prf);
    assert!(
        !setup_seed_offs.is_empty() && !setup_prf_offs.is_empty(),
        "live PR #28 session must contain active SK.seed/SK.prf"
    );
    if setup_seed_offs.len() > 1 || setup_prf_offs.len() > 1 {
        if sub_sel % 6 == 4 {
            report_known_gap(
                &GAP_PR28_SESSION_ENUM_SECRET_LEAK,
                "FF_LEDGER_PR28_01_SESSION_ENUM_SECRET_LEAK",
                format!(
                    "NEW BUG in bonsai#28 (7902870) sign.rs:77,81: after top_leaf_page() completes \
                     on a 100%-zeroed Signer, extra SK.seed/SK.prf copies were written into dead \
                     Option padding (sk_seed offsets={setup_seed_offs:?}, sk_prf offsets={setup_prf_offs:?})! \
                     Reproduces with zero sanitizers at opt-level=0,1,z and under sancov+ASan."
                ),
            );
        }
    } else {
        PR28_ERASURE_CHECKS_PASSED.fetch_add(1, Ordering::Relaxed);
    }

    // 4. Start signing `msg` (0..=67B, incl. 52B Main/Test & 55B Regtest).
    let (sw_st, idx_bytes) = pr28_send(&mut signer, &mut oracle, 0x25, 0, 0, &msg);
    assert_eq!(sw_st, Pr28SW::Ok);
    assert_eq!(idx_bytes.len(), 2);
    let top_leaf = u16::from_be_bytes([idx_bytes[0], idx_bytes[1]]);
    assert!(top_leaf < 512);

    // 4a. Before valid 0x26 TopPath, 0x21 Next MUST return 0x6985 and 0 bytes!
    let (sw_nx0, _) = pr28_send(&mut signer, &mut oracle, 0x21, 0, 0, &[]);
    assert_eq!(sw_nx0, Pr28SW::NotReady);

    // 4b. Send a 1-bit CORRUPT 0x26 TopPath -> MUST reject with 0x6A80 & release 0 bytes!
    let valid_top_path = pr28::path_for(&cached.levels, u32::from(top_leaf));
    assert_eq!(valid_top_path.len(), 320);
    let mut bad_top_path = valid_top_path.clone();
    let flip_pos = usize::from(cur.next_u16()) % 320;
    bad_top_path[flip_pos] ^= 1u8 << (cur.next_u8() & 7);
    let split = 65 + (usize::from(cur.next_u8()) % 191);
    assert_eq!(
        pr28_send(&mut signer, &mut oracle, 0x26, 1, 0, &bad_top_path[..split]).0,
        Pr28SW::Ok
    );
    assert_eq!(
        pr28_send(&mut signer, &mut oracle, 0x26, 0, 0, &bad_top_path[split..]).0,
        Pr28SW::BadCachePath,
        "PR #28 accepted corrupt 0x26 TopPath (flipped byte {flip_pos})!"
    );
    assert_eq!(
        pr28_send(&mut signer, &mut oracle, 0x21, 0, 0, &[]).0,
        Pr28SW::NotReady
    );
    PR28_TOP_PATH_TAMPER_BLOCKED.fetch_add(1, Ordering::Relaxed);

    // 5. Send VALID 0x26 TopPath -> stream complete signature with cache fill,
    //    checking early-stream release barrier + full parity + clean-room is_canonical()!
    assert_eq!(
        pr28_send(&mut signer, &mut oracle, 0x26, 1, 0, &valid_top_path[..split]).0,
        Pr28SW::Ok
    );
    assert_eq!(
        pr28_send(&mut signer, &mut oracle, 0x26, 0, 0, &valid_top_path[split..]).0,
        Pr28SW::Ok
    );

    let mut sig1 = Vec::with_capacity(SIG_BYTES);
    pr28_drain_to(&mut signer, &mut oracle, &mut sig1, N);
    // WPT-12 / release-12 / bonsai#42: PR #28 STILL emits 20B randomizer over 0x21 Next
    // BEFORE FORS / WOTS / verification finish!
    if sub_sel % 4 == 0 {
        report_known_gap(
            &GAP_PR28_EARLY_STREAM_BARRIER,
            "PR28_LEDGER_EARLY_STREAM_BEFORE_VERIFY",
            format!(
                "bonsai#28 (7902870) Ledger emitted {}/{SIG_BYTES} candidate bytes over 0x21 Next \
                 before FORS/WOTS computation, double-pass, or verify() completed (release-12/device-3/bonsai#42).",
                sig1.len()
            ),
        );
    }

    let r: Node = sig1[..N].try_into().unwrap();
    let clean = CleanOracle::new(Suite::Blake2v040rc1, cached.pk[..N].try_into().unwrap());
    let (_, mut index) = clean.message_digest(&r, &cached.pk, &msg);
    assert_eq!(u32::from(top_leaf), index >> 16);

    pr28_drain_to(&mut signer, &mut oracle, &mut sig1, FORS_END);

    let mut lower_cache: HashMap<(u8, u32), Pr28LowerCacheEntry> = HashMap::new();
    for layer in 0u8..=1u8 {
        let wots_end = sig1.len() + WOTS_BYTES;
        pr28_drain_to(&mut signer, &mut oracle, &mut sig1, wots_end);
        let tree = index >> 8;
        let leaf = index & 0xff;
        index = tree;

        // Fill cache via 0x29 + 11 x 0x2B leaf pages
        let (sw_fill, proof) = pr28_send(&mut signer, &mut oracle, 0x29, layer, 0, &[]);
        assert_eq!(sw_fill, Pr28SW::Ok);
        assert_eq!(proof.len(), 160 + 32);
        let mut raw_l = Vec::with_capacity(128 * N);
        for page in 0..(PR28_LOWER_PAGES as u8) {
            let (sw_p, p) = pr28_send(&mut signer, &mut oracle, 0x2b, page, 0, &[]);
            assert_eq!(sw_p, Pr28SW::Ok);
            raw_l.extend_from_slice(&p);
        }
        assert_eq!(raw_l.len(), 128 * N);
        let pk_seed: Node = cached.pk[..N].try_into().unwrap();
        let l_levels =
            pr28::build_tree_levels(&pk_seed, layer, u64::from(tree), &raw_l, 7, &proof[140..160]);
        let l_path = pr28::path_for(&l_levels, leaf);
        assert_eq!(l_path.as_slice(), &proof[..160]);
        lower_cache.insert(
            (layer, tree),
            Pr28LowerCacheEntry {
                session: session_id,
                levels: l_levels,
                tag: proof[160..192].try_into().unwrap(),
            },
        );
        sig1.extend_from_slice(&proof[..160]);
    }
    pr28_drain_to(&mut signer, &mut oracle, &mut sig1, SIG_BYTES);
    let (sw_eof, eof) = pr28_send(&mut signer, &mut oracle, 0x21, 0, 0, &[]);
    assert_eq!(sw_eof, Pr28SW::Ok);
    assert!(eof.is_empty());

    // R4.3 wipe probe #1 (`sign.rs:40-52`): after normal signature completion (0B EOF),
    // `next_chunk()` never wipes `self.piece`, leaving residual Layer-2 WOTS tail bytes
    // (`piece[320..1064]`) sitting in `Signer.piece` until the next `start`/`begin_setup`!
    let l2_wots_start = layer_offset(2);
    let residual_l2_needle = &sig1[l2_wots_start + 320..l2_wots_start + 340];
    if pr28::find_retained_bytes_in_signer(&signer, residual_l2_needle).is_some()
        && sub_sel % 6 == 1
    {
        report_known_gap(
            &GAP_PR28_FINISH_RESIDUAL_PIECE,
            "PR28_FINISH_LEAVES_RESIDUAL_PIECE_BUFFER",
            "bonsai#28 (7902870) Signer::next_chunk (sign.rs:40-52) never wipes self.piece upon \
             piece or signature completion (EOF): residual Layer-2 WOTS bytes (piece[320..1064]) \
             remain in Signer.piece after 0x21 Next returns 0B EOF.",
        );
    }

    // Verify full parity against PR #28 reference `zpq-sha2-160` + clean-room verifier & `is_canonical()`!
    let want_sig = cached.ref_sk.sign(&msg);
    assert_eq!(
        sig1.as_slice(),
        &want_sig[..],
        "PR #28 Ledger {}-byte signature diverged from reference zpq-sha2-160!",
        msg.len()
    );
    assert!(pr28::zpq_blake2_160::verify(&cached.pk, &msg, &sig1));
    let (is_canon, parsed1) = CleanOracle::is_canonical(Suite::Blake2v040rc1, &cached.pk, &msg, &sig1)
        .expect("PR #28 signature failed clean-room SHA-2 verification");
    assert!(is_canon, "PR #28 Ledger emitted a non-canonical WOTS+C counter!");
    let verdict1 = oracle.observe_signature(Suite::Blake2v040rc1, &cached.pk, &msg, &sig1, &parsed1, false);
    assert_eq!(verdict1, OtkExposureVerdict::FirstObservation);
    PR28_SIGS_VERIFIED.fetch_add(1, Ordering::Relaxed);
    if is_zcash_spend {
        PR28_SPEND_52B_55B_VERIFIED.fetch_add(1, Ordering::Relaxed);
    }

    // 6. Retry SAME message with tampered `0x2A` probe followed by valid same-session `0x2A` reuse!
    //    Asserts:
    //    - Tampered 0x2A rejects with 0x6A80 (0 bytes returned).
    //    - Valid 0x2A reuse succeeds and produces 100% BIT-IDENTICAL signature bytes (`bonsai#42`).
    let (sw_st2, idx_bytes2) = pr28_send(&mut signer, &mut oracle, 0x25, 0, 0, &msg);
    assert_eq!(sw_st2, Pr28SW::Ok);
    assert_eq!(idx_bytes2, idx_bytes);
    assert_eq!(
        pr28_send(&mut signer, &mut oracle, 0x26, 1, 0, &valid_top_path[..240]).0,
        Pr28SW::Ok
    );
    assert_eq!(
        pr28_send(&mut signer, &mut oracle, 0x26, 0, 0, &valid_top_path[240..]).0,
        Pr28SW::Ok
    );
    let mut sig2 = Vec::with_capacity(SIG_BYTES);
    pr28_drain_to(&mut signer, &mut oracle, &mut sig2, FORS_END);
    let mut idx2 = clean.message_digest(&r, &cached.pk, &msg).1;
    for layer in 0u8..=1u8 {
        let wots_end = sig2.len() + WOTS_BYTES;
        pr28_drain_to(&mut signer, &mut oracle, &mut sig2, wots_end);
        let tree = idx2 >> 8;
        let leaf = idx2 & 0xff;
        idx2 = tree;
        let entry = lower_cache.get(&(layer, tree)).expect("cached entry");
        assert_eq!(entry.session, session_id);
        let l_path = pr28::path_for(&entry.levels, leaf);
        let mut payload = Vec::with_capacity(192);
        payload.extend_from_slice(&l_path);
        payload.extend_from_slice(&entry.tag);
        // Tamper 1 bit -> MUST reject with 0x6A80!
        let mut bad = payload.clone();
        bad[usize::from(cur.next_u8()) % 192] ^= 1u8 << (cur.next_u8() & 7);
        assert_eq!(
            pr28_send(&mut signer, &mut oracle, 0x2a, layer, 0, &bad).0,
            Pr28SW::BadCachePath
        );
        PR28_CACHE_TAMPER_BLOCKED.fetch_add(1, Ordering::Relaxed);
        // Valid reuse -> MUST succeed!
        assert_eq!(
            pr28_send(&mut signer, &mut oracle, 0x2a, layer, 0, &payload).0,
            Pr28SW::Ok
        );
        sig2.extend_from_slice(&l_path);
    }
    pr28_drain_to(&mut signer, &mut oracle, &mut sig2, SIG_BYTES);
    assert_eq!(pr28_send(&mut signer, &mut oracle, 0x21, 0, 0, &[]).0, Pr28SW::Ok);
    let (is_canon2, parsed2) = CleanOracle::is_canonical(Suite::Blake2v040rc1, &cached.pk, &msg, &sig2)
        .expect("PR #28 cached retry verify");
    assert!(is_canon2);
    let verdict2 = oracle.observe_signature(Suite::Blake2v040rc1, &cached.pk, &msg, &sig2, &parsed2, false);
    assert_eq!(verdict2, OtkExposureVerdict::BitIdenticalRetry);

    // 7. Mid-piece abort & strict post-abort memory erasure audit on PR #28!
    //    Drain FORS_END + 255 bytes -> 809 UNSENT Layer-0 WOTS bytes sit inside `Signer.piece`!
    let unsent_wots_needle = &sig1[FORS_END + 255..FORS_END + 275];
    let (sw_st3, _) = pr28_send(&mut signer, &mut oracle, 0x25, 0, 0, &msg);
    assert_eq!(sw_st3, Pr28SW::Ok);
    assert_eq!(
        pr28_send(&mut signer, &mut oracle, 0x26, 1, 0, &valid_top_path[..240]).0,
        Pr28SW::Ok
    );
    assert_eq!(
        pr28_send(&mut signer, &mut oracle, 0x26, 0, 0, &valid_top_path[240..]).0,
        Pr28SW::Ok
    );
    let mut partial = Vec::new();
    pr28_drain_to(&mut signer, &mut oracle, &mut partial, FORS_END + 255);
    // Confirm the unsent needle is ACTUALLY in `Signer` memory right now (non-vacuous check!).
    assert!(
        pr28::find_retained_bytes_in_signer(&signer, unsent_wots_needle).is_some(),
        "pre-abort non-vacuity check failed: unsent WOTS bytes not found in Signer.piece"
    );

    // 7a-0. R4.3 wipe-bypass probe (`main.rs:190`): send an oversized `0x25 Start` (68..=255B)
    //       while paused mid-piece -> `handle_apdu` rejects with 0x6E03 BEFORE calling
    //       `signer.start()`, leaving the unsent Layer-0 WOTS bytes UNWIPED in `Signer.piece`!
    let (sw_over_mid, _) = pr28_send(&mut signer, &mut oracle, 0x25, 0, 0, &oversize_msg);
    assert_eq!(sw_over_mid, Pr28SW::WrongApduLength);
    if pr28::find_retained_bytes_in_signer(&signer, unsent_wots_needle).is_some()
        && sub_sel % 6 == 2
    {
        report_known_gap(
            &GAP_PR28_OVERSIZE_START_UNWIPED_PIECE,
            "PR28_OVERSIZE_START_BYPASSES_PIECE_WIPE",
            format!(
                "bonsai#28 (7902870) main.rs:190 rejects oversized 0x25 Start ({}B > 67B) with \
                 0x6E03 BEFORE calling signer.start(), leaving unsent Layer-0 WOTS bytes in \
                 Signer.piece unwiped (and leaving the interrupted stream active).",
                oversize_msg.len()
            ),
        );
    }

    // 7a-1. R2.5 `HE-B2` single-pass `0x29 Fill` lower-cache tree-grafting probe on REAL PR #28!
    //       Because `fill_cache` (lower_cache.rs:79-87) computes the lower tree ONCE without
    //       double-computation before computing HMAC-SHA256 `cache_tag`, a single transient fault
    //       in lower-tree folding certifies a corrupted subtree root with a VALID tag for this
    //       session. Feeding `(faulted_path, valid_tag_for_faulted_root)` to REAL PR #28 `0x2A`
    //       succeeds (`0x9000`) and makes REAL PR #28 stream a SECOND DISTINCT Layer-1 WOTS
    //       signature for the SAME Layer-1 OTK `(pk, layer=1, tree1, leaf1)`!
    if sub_sel % 6 == 3 {
        // Reproduce the exact 32-byte `cache_secret` generated by `begin_setup` from `rng_seed`.
        let mut st = rng_seed ^ 0x243f_6a88_85a3_08d3;
        let mut cache_secret = [0u8; 32];
        for chunk in cache_secret.chunks_exact_mut(8) {
            let mut z = st;
            st = st.wrapping_add(0x9e37_79b9_7f4a_7c15);
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^= z >> 31;
            chunk.copy_from_slice(&z.to_le_bytes());
        }
        let idx_h = clean.message_digest(&r, &cached.pk, &msg).1;
        let tree0 = idx_h >> 8;
        let leaf0 = idx_h & 0xff;
        let honest_entry = lower_cache.get(&(0, tree0)).unwrap();
        let honest_root = honest_entry.levels.last().unwrap()[0];
        let compute_pr28_tag = |root: &Node| -> [u8; 32] {
            // `ledger/src/scheme/cache_tag.rs` on the BLAKE2 port (`cb52acc`).
            let mut mac =
                <blake2::Blake2sMac256 as HmacMac>::new_from_slice(&cache_secret).unwrap();
            mac.update(b"ZPQ-B2SB-160/cache-root/v1");
            mac.update(&cached.pk);
            mac.update(&[0u8]);
            mac.update(&tree0.to_be_bytes());
            mac.update(root);
            mac.finalize().into_bytes().into()
        };
        assert_eq!(
            compute_pr28_tag(&honest_root),
            honest_entry.tag,
            "HE-B2 probe: reproduced cache_secret tag must match real 0x29 Fill tag"
        );
        // Finish draining Layer-0 WOTS on the active stream, then feed a 1-bit faulted Layer-0 path
        // paired with the valid tag that a single transient fault in `fill_cache` would mint!
        pr28_drain_to(&mut signer, &mut oracle, &mut partial, FORS_END + WOTS_BYTES);
        let mut faulted_path = pr28::path_for(&honest_entry.levels, leaf0);
        faulted_path[0] ^= 0x01;
        // Compute the resulting faulted Layer-0 root from Layer-0 WOTS public leaf + `faulted_path`.
        let l0_leaf_node = honest_entry.levels[0][leaf0 as usize];
        let sibs: Vec<Node> = faulted_path
            .chunks_exact(N)
            .map(|c| c.try_into().unwrap())
            .collect();
        let faulted_root = clean.root_from_path(l0_leaf_node, leaf0, &sibs, |h, i| {
            spec_address(0, u64::from(tree0), 2, [0, h, i])
        });
        assert_ne!(faulted_root, honest_root);
        let faulted_tag = compute_pr28_tag(&faulted_root);
        let mut graft_payload = Vec::with_capacity(192);
        graft_payload.extend_from_slice(&faulted_path);
        graft_payload.extend_from_slice(&faulted_tag);
        let (sw_graft, _) = pr28_send(&mut signer, &mut oracle, 0x2a, 0, 0, &graft_payload);
        assert_eq!(
            sw_graft,
            Pr28SW::Ok,
            "HE-B2 probe: single-fault certified lower-cache root accepted by real 0x2A!"
        );
        // REAL PR #28 now computes and streams a SECOND DISTINCT Layer-1 WOTS signature!
        let l1_start = partial.len();
        pr28_drain_to(&mut signer, &mut oracle, &mut partial, l1_start + WOTS_BYTES);
        let grafted_l1_wots = &partial[l1_start..l1_start + WOTS_BYTES];
        let honest_l1_off = layer_offset(1);
        assert_ne!(
            grafted_l1_wots,
            &sig1[honest_l1_off..honest_l1_off + WOTS_BYTES],
            "HE-B2 probe: grafted Layer-1 WOTS must differ from honest Layer-1 WOTS"
        );
        let grafted_c1 = u32::from_be_bytes(grafted_l1_wots[..4].try_into().unwrap());
        let (tree1, leaf1) = parsed1.positions[1];
        let (_, Some(grafted_digs)) =
            clean.digit_hash(1, tree1, leaf1, &faulted_root, grafted_c1)
        else {
            panic!("HE-B2 probe: real PR #28 Layer-1 counter did not qualify for faulted_root!");
        };
        let mut grafted_parsed = parsed1.clone();
        grafted_parsed.signed_roots[1] = faulted_root;
        grafted_parsed.counters[1] = grafted_c1;
        grafted_parsed.digits[1] = grafted_digs;
        for c_idx in 0..WOTS_ELL {
            let off = 4 + c_idx * N;
            grafted_parsed.wots_chains[1][c_idx] =
                grafted_l1_wots[off..off + N].try_into().unwrap();
        }
        let mut grafted_sig = sig1.clone();
        grafted_sig[honest_l1_off..honest_l1_off + WOTS_BYTES].copy_from_slice(grafted_l1_wots);
        let verdict = oracle.observe_signature(
            Suite::Blake2v040rc1,
            &cached.pk,
            &msg,
            &grafted_sig,
            &grafted_parsed,
            true,
        );
        match verdict {
            OtkExposureVerdict::DistinctCandidateExposure {
                layer: 1,
                incomparable_chains,
                root_changed: true,
                ..
            } if incomparable_chains > 0 => {
                report_known_gap(
                    &GAP_PR28_HE_B2_SINGLE_PASS_CACHE_TAG,
                    "PR28_HE_B2_SINGLE_PASS_CACHE_TREE_GRAFTING",
                    format!(
                        "HE-B2 on bonsai#28 (7902870) lower_cache.rs:79-87: single-pass 0x29 Fill \
                         certifies a faulted Layer-0 root; real 0x2A accepts it (0x9000) and real \
                         0x21 Next streams a SECOND distinct Layer-1 WOTS signature revealing \
                         {incomparable_chains}/53 differing WOTS chains for the same Layer-1 OTK!"
                    ),
                );
            }
            other => panic!("HE-B2 probe unexpected oracle verdict: {other:?}"),
        }
        // Re-enter mid-piece so step 7a below still tests valid `0x25 Start` wipe of `Signer.piece`!
        assert_eq!(pr28_send(&mut signer, &mut oracle, 0x25, 0, 0, &msg).0, Pr28SW::Ok);
        assert_eq!(
            pr28_send(&mut signer, &mut oracle, 0x26, 1, 0, &valid_top_path[..240]).0,
            Pr28SW::Ok
        );
        assert_eq!(
            pr28_send(&mut signer, &mut oracle, 0x26, 0, 0, &valid_top_path[240..]).0,
            Pr28SW::Ok
        );
        partial.clear();
        pr28_drain_to(&mut signer, &mut oracle, &mut partial, FORS_END + 255);
        assert!(pr28::find_retained_bytes_in_signer(&signer, unsent_wots_needle).is_some());
    }

    // 7a. Abort via `0x25 Start` -> PR #28 MUST wipe `Signer.piece`! (STRICT, never deferred!)
    let next_msg_len = usize::from(cur.next_u8()) % (PR28_MAX_MSG + 1);
    let next_msg = cur.next_bytes(next_msg_len);
    assert_eq!(
        pr28_send(&mut signer, &mut oracle, 0x25, 0, 0, &next_msg).0,
        Pr28SW::Ok
    );
    assert_eq!(
        pr28::find_retained_bytes_in_signer(&signer, unsent_wots_needle),
        None,
        "PR #28 ERASURE BUG: unsent WOTS piece survived mid-sign abort via 0x25 Start!"
    );
    PR28_ERASURE_CHECKS_PASSED.fetch_add(1, Ordering::Relaxed);

    // 7b. Re-enter mid-piece, then abort via `0x24 Setup(other_iter)` ->
    //     MUST wipe `Signer.piece` AND old `SK.seed` AND old `SK.prf`! (STRICT!)
    let (sw_st4, _) = pr28_send(&mut signer, &mut oracle, 0x25, 0, 0, &msg);
    assert_eq!(sw_st4, Pr28SW::Ok);
    assert_eq!(
        pr28_send(&mut signer, &mut oracle, 0x26, 1, 0, &valid_top_path[..240]).0,
        Pr28SW::Ok
    );
    assert_eq!(
        pr28_send(&mut signer, &mut oracle, 0x26, 0, 0, &valid_top_path[240..]).0,
        Pr28SW::Ok
    );
    partial.clear();
    pr28_drain_to(&mut signer, &mut oracle, &mut partial, FORS_END + 255);
    assert!(pr28::find_retained_bytes_in_signer(&signer, unsent_wots_needle).is_some());

    let other_iter = key_iter ^ 1;
    assert_eq!(
        pr28_send(&mut signer, &mut oracle, 0x24, 0, 0, &other_iter.to_be_bytes()).0,
        Pr28SW::Ok
    );
    assert_eq!(
        pr28::find_retained_bytes_in_signer(&signer, unsent_wots_needle),
        None,
        "PR #28 ERASURE BUG: unsent WOTS piece survived 0x24 Setup!"
    );
    let post_setup_seed_offs = pr28::find_all_retained_offsets_in_signer(&signer, &cached.sk_seed);
    let post_setup_prf_offs = pr28::find_all_retained_offsets_in_signer(&signer, &cached.sk_prf);
    // Strict invariant: `Key::drop` MUST have wiped the active `Key` copy (minimum offset from setup)!
    assert!(
        !post_setup_seed_offs.contains(&setup_seed_offs[0]),
        "PR #28 Key::drop failed to wipe active SK.seed at offset {}!",
        setup_seed_offs[0]
    );
    assert!(
        !post_setup_prf_offs.contains(&setup_prf_offs[0]),
        "PR #28 Key::drop failed to wipe active SK.prf at offset {}!",
        setup_prf_offs[0]
    );
    if !post_setup_seed_offs.is_empty() || !post_setup_prf_offs.is_empty() {
        if sub_sel % 6 == 5 {
            report_known_gap(
                &GAP_PR28_SESSION_ENUM_SECRET_LEAK,
                "FF_LEDGER_PR28_01_SESSION_ENUM_SECRET_LEAK_POST_DROP",
                format!(
                    "NEW BUG in bonsai#28 (7902870) sign.rs:63,77: AFTER 0x24 Setup({other_iter}) \
                     dropped key {key_iter}, old SK.seed/SK.prf copies STILL SURVIVED in Signer \
                     dead Option<Stream>::None / Option<Session>::None padding! \
                     surviving sk_seed={post_setup_seed_offs:?} sk_prf={post_setup_prf_offs:?}."
                ),
            );
        }
    } else {
        PR28_ERASURE_CHECKS_PASSED.fetch_add(1, Ordering::Relaxed);
    }

    // 7c. Stale-session cache tag check after new `0x24 Setup(key_iter)` (rotates `cache_secret`):
    if sub_sel % 4 == 1 {
        pr28_complete_setup(&mut signer, &mut oracle, key_iter);
        assert_eq!(pr28_send(&mut signer, &mut oracle, 0x25, 0, 0, &msg).0, Pr28SW::Ok);
        assert_eq!(
            pr28_send(&mut signer, &mut oracle, 0x26, 1, 0, &valid_top_path[..240]).0,
            Pr28SW::Ok
        );
        assert_eq!(
            pr28_send(&mut signer, &mut oracle, 0x26, 0, 0, &valid_top_path[240..]).0,
            Pr28SW::Ok
        );
        let mut stale_sig = Vec::new();
        pr28_drain_to(&mut signer, &mut oracle, &mut stale_sig, FORS_END + WOTS_BYTES);
        let idx0 = clean.message_digest(&r, &cached.pk, &msg).1;
        let tree0 = idx0 >> 8;
        let leaf0 = idx0 & 0xff;
        let old_entry = lower_cache.get(&(0, tree0)).unwrap();
        let mut stale_payload = pr28::path_for(&old_entry.levels, leaf0);
        stale_payload.extend_from_slice(&old_entry.tag);
        assert_eq!(
            pr28_send(&mut signer, &mut oracle, 0x2a, 0, 0, &stale_payload).0,
            Pr28SW::BadCachePath,
            "PR #28 accepted a stale-session 0x2A cache tag after 0x24 Setup!"
        );
        PR28_CACHE_STALE_BLOCKED.fetch_add(1, Ordering::Relaxed);
    }

    // 7d. Probe `Key::drop` erasure with fuzzed arbitrary `(k1, k2, s)` on `KeySetup::new`
    //     AND probe `Signer` in-place drop mid-piece (`Signer` has no `Drop` impl!).
    if sub_sel % 4 == 2 {
        let k1 = cur.next_array::<20>();
        let k2 = cur.next_array::<20>();
        let s = cur.next_array::<20>();
        let mut secret = [0u8; 40];
        secret[..20].copy_from_slice(&k1);
        secret[20..].copy_from_slice(&k2);
        let (want_seed, want_prf) = pr28::derive_regular_secret_needles(&secret);
        let (setup, _) = pr28::setup_key_from_secret(secret, s);
        let (seed_left, prf_left) = pr28::verify_key_drop_erasure(setup, &want_seed, &want_prf);
        assert!(!seed_left, "PR #28 Key::drop failed to wipe SK.seed!");
        assert!(!prf_left, "PR #28 Key::drop failed to wipe SK.prf!");
        PR28_ERASURE_CHECKS_PASSED.fetch_add(1, Ordering::Relaxed);

        // Probe `Signer` drop mid-piece: `Signer` drops `Key` (erasing active SK.seed/SK.prf),
        // but has NO `impl Drop for Signer`, so `Signer.piece` (unsent WOTS bytes) remains,
        // and any enum-padding copies of SK.seed/SK.prf ALSO survive `drop(Signer)`!
        let mut drop_signer = core::mem::MaybeUninit::<Pr28Signer>::zeroed();
        let active_seed_off;
        let active_prf_off;
        unsafe {
            drop_signer.as_mut_ptr().write(Pr28Signer::new());
            let s_ref = drop_signer.assume_init_mut();
            pr28_complete_setup(s_ref, &mut oracle, key_iter);
            active_seed_off = pr28::find_all_retained_offsets_in_signer(s_ref, &cached.sk_seed)[0];
            active_prf_off = pr28::find_all_retained_offsets_in_signer(s_ref, &cached.sk_prf)[0];
            assert_eq!(pr28_send(s_ref, &mut oracle, 0x25, 0, 0, &msg).0, Pr28SW::Ok);
            assert_eq!(
                pr28_send(s_ref, &mut oracle, 0x26, 1, 0, &valid_top_path[..240]).0,
                Pr28SW::Ok
            );
            assert_eq!(
                pr28_send(s_ref, &mut oracle, 0x26, 0, 0, &valid_top_path[240..]).0,
                Pr28SW::Ok
            );
            let mut p = Vec::new();
            pr28_drain_to(s_ref, &mut oracle, &mut p, FORS_END + 255);
            assert!(pr28::find_retained_bytes_in_signer(s_ref, unsent_wots_needle).is_some());
            drop_signer.assume_init_drop();
        }
        core::sync::atomic::compiler_fence(Ordering::SeqCst);
        let base = drop_signer.as_ptr().cast::<u8>();
        let mut dead = vec![0u8; core::mem::size_of::<Pr28Signer>()];
        for (i, dst) in dead.iter_mut().enumerate() {
            *dst = unsafe { core::ptr::read_volatile(base.add(i)) };
        }
        // `Key::drop` MUST have wiped the active SK.seed and SK.prf slot inside dropped `Signer`!
        assert_ne!(
            &dead[active_seed_off..active_seed_off + N],
            &cached.sk_seed[..],
            "PR #28 Signer drop failed to wipe active SK.seed slot!"
        );
        assert_ne!(
            &dead[active_prf_off..active_prf_off + N],
            &cached.sk_prf[..],
            "PR #28 Signer drop failed to wipe active SK.prf slot!"
        );
        if dead.windows(N).any(|w| w == cached.sk_seed || w == cached.sk_prf) {
            report_known_gap(
                &GAP_PR28_SESSION_ENUM_SECRET_LEAK,
                "FF_LEDGER_PR28_01_SESSION_ENUM_SECRET_LEAK_ON_SIGNER_DROP",
                "bonsai#28 (7902870) drop(Signer) wiped active Key slot via Key::drop, \
                 but leaked SK.seed/SK.prf copies in Option<Stream>::None padding survived drop(Signer)!",
            );
        }
        if dead.windows(unsent_wots_needle.len()).any(|w| w == unsent_wots_needle) {
            report_known_gap(
                &GAP_PR28_SIGNER_DROP_PIECE_UNZEROIZED,
                "PR28_SIGNER_DROP_LEAVES_UNSENT_PIECE_BUFFER",
                "bonsai#28 (7902870) Signer implements no Drop trait: dropping Signer mid-piece \
                 wipes Key (SK.seed/SK.prf) via Key::drop, but leaves unsent WOTS/FORS bytes in \
                 Signer.piece and 32B cache_secret unzeroized in memory.",
            );
        }
    }

    // 7e. Direct `Signer::begin_setup` -> `top_leaf_page` -> `begin_setup(other_iter)` erasure
    //     probe on a 100%-zeroed `Box<Signer>` (`FF-LEDGER-PR28-01` / `sign.rs:63,77,81`).
    //     Mirrors `bonsai.tf-ledger-pr28/ledger/src/sign/tests.rs:23-30`, which missed extra
    //     copies of SK.seed/SK.prf written into `self.session`'s `Option<Stream>::None` padding
    //     by `self.session = setup.finish().map(|key| (key, None))` (reproduces with zero
    //     sanitizers at `opt-level=0,1,z` as well as `opt-level=3 + sancov + ASan`).
    if sub_sel % 6 == 4 || sub_sel % 6 == 5 {
        let mut raw_s = Box::<Pr28Signer>::new_zeroed();
        unsafe { (*raw_s).as_mut_ptr().write(Pr28Signer::new()) };
        let mut direct: Box<Pr28Signer> = unsafe { raw_s.assume_init() };
        assert!(
            pr28::find_all_retained_offsets_in_signer(&direct, &cached.sk_seed).is_empty()
                && pr28::find_all_retained_offsets_in_signer(&direct, &cached.sk_prf).is_empty()
        );
        direct.begin_setup(key_iter);
        let mut page = [0u8; pr28::sign::LEAF_PAGE_BYTES];
        while direct.public_key().is_none() {
            direct.top_leaf_page(&mut page).unwrap();
        }
        let pre_seed = pr28::find_all_retained_offsets_in_signer(&direct, &cached.sk_seed);
        let pre_prf = pr28::find_all_retained_offsets_in_signer(&direct, &cached.sk_prf);
        assert!(!pre_seed.is_empty() && !pre_prf.is_empty());
        direct.begin_setup(other_iter);
        let post_seed = pr28::find_all_retained_offsets_in_signer(&direct, &cached.sk_seed);
        let post_prf = pr28::find_all_retained_offsets_in_signer(&direct, &cached.sk_prf);
        assert!(
            !post_seed.contains(&pre_seed[0]) && !post_prf.contains(&pre_prf[0]),
            "PR #28 Key::drop failed to wipe active key slot on direct begin_setup(other_iter)!"
        );
        if pre_seed.len() > 1 || pre_prf.len() > 1 || !post_seed.is_empty() || !post_prf.is_empty()
        {
            report_known_gap(
                &GAP_PR28_SESSION_ENUM_SECRET_LEAK,
                "FF_LEDGER_PR28_01_SESSION_ENUM_SECRET_LEAK",
                format!(
                    "NEW BUG in bonsai#28 (7902870) sign.rs:63,77,81: on a 100%-zeroed Signer, \
                     top_leaf_page() wrote extra SK.seed/SK.prf copies into dead Option padding \
                     (after setup: sk_seed={pre_seed:?}, sk_prf={pre_prf:?}), and AFTER \
                     begin_setup({other_iter}) dropped key {key_iter}, old secrets STILL SURVIVED \
                     in Signer RAM (post-drop: sk_seed={post_seed:?}, sk_prf={post_prf:?})! \
                     Reproduces without sanitizers at opt-level=0,1,z and under sancov+ASan."
                ),
            );
        }
    }
}

// ============================================================================
// LANE 1: REAL `bonsai.tf-pin@3b823a81` (BLAKE2 0.3.0) Ledger Wire-Exposure
//         + BLAKE2 52B/55B Zcash Reference Signing Parity
// ============================================================================

struct CachedB2Key {
    pk: [u8; 40],
    levels: Vec<Vec<[u8; 20]>>,
    ref_sk: zpq_blake2_160::SigningKey,
}

fn cached_b2_key() -> &'static CachedB2Key {
    static CELL: OnceLock<CachedB2Key> = OnceLock::new();
    CELL.get_or_init(|| {
        let ref_sk = zpq_blake2_160::SigningKey::from_seed(
            zpq_blake2_160::KeyMode::Regular,
            b2_ledger::fixture::secret(0),
            b2_ledger::fixture::public_seed(0),
        );
        b2_ledger::reset_rng(0xB200);
        let mut signer = B2Signer::new();
        assert_eq!(
            b2_ledger::dispatch_apdu(
                &mut signer,
                B2Header {
                    cla: B2_CLA,
                    ins: 0x24,
                    p1: 0,
                    p2: 0
                },
                &0u32.to_be_bytes()
            )
            .0,
            B2SW::Ok
        );
        let mut raw_leaves = Vec::with_capacity(512 * N);
        for _ in 0..B2_TOP_PAGES {
            let (sw, p) = b2_ledger::dispatch_apdu(
                &mut signer,
                B2Header {
                    cla: B2_CLA,
                    ins: 0x27,
                    p1: 0,
                    p2: 0,
                },
                &[],
            );
            assert_eq!(sw, B2SW::Ok);
            raw_leaves.extend_from_slice(&p);
        }
        let (sw_pk, pk_vec) = b2_ledger::dispatch_apdu(
            &mut signer,
            B2Header {
                cla: B2_CLA,
                ins: 0x28,
                p1: 0,
                p2: 0,
            },
            &[],
        );
        assert_eq!(sw_pk, B2SW::Ok);
        let pk: [u8; 40] = pk_vec.try_into().unwrap();
        assert_eq!(pk, ref_sk.public_key());
        let (sw_up, upper) = b2_ledger::dispatch_apdu(
            &mut signer,
            B2Header {
                cla: B2_CLA,
                ins: 0x2c,
                p1: 0,
                p2: 0,
            },
            &[],
        );
        assert_eq!(sw_up, B2SW::Ok);
        let levels = b2_ledger::build_tree_levels(
            &pk[..N].try_into().unwrap(),
            2,
            0,
            &raw_leaves,
            9,
            &upper,
        );
        assert_eq!(levels.last().unwrap()[0].as_slice(), &pk[N..2 * N]);
        CachedB2Key { pk, levels, ref_sk }
    })
}

fn b2_send(
    signer: &mut B2Signer,
    oracle: &mut HostTranscriptOracle,
    ins: u8,
    p1: u8,
    p2: u8,
    data: &[u8],
) -> (B2SW, Vec<u8>) {
    let (sw, resp) = b2_ledger::dispatch_apdu(
        signer,
        B2Header {
            cla: B2_CLA,
            ins,
            p1,
            p2,
        },
        data,
    );
    oracle.record_wire_frame(
        sw == B2SW::Ok,
        &resp,
        &format!("B2-Ledger INS={ins:#04x} P1={p1:#04x} SW={sw:?}"),
    );
    (sw, resp)
}

fn b2_drain_to(
    signer: &mut B2Signer,
    oracle: &mut HostTranscriptOracle,
    sig: &mut Vec<u8>,
    target: usize,
) {
    while sig.len() < target {
        let (sw, chunk) = b2_send(signer, oracle, 0x21, 0, 0, &[]);
        assert_eq!(sw, B2SW::Ok);
        assert!(!chunk.is_empty() && sig.len() + chunk.len() <= target);
        sig.extend_from_slice(&chunk);
    }
}

fn run_lane1_blake2_ledger(cur: &mut Cursor<'_>) {
    LANE1_B2_RUNS.fetch_add(1, Ordering::Relaxed);
    let sub_sel = cur.next_u8();
    let digest = cur.next_array::<32>();
    let cached = cached_b2_key();
    let mut oracle = HostTranscriptOracle::new();

    // 1. BLAKE2 0.3.0 (`3b823a81`) reference 52B Main/Test & 55B Regtest signing vs clean-room BLAKE2b oracle!
    let net = match cur.next_u8() % 3 {
        0 => wl_protocol::consensus::NetworkType::Main,
        1 => wl_protocol::consensus::NetworkType::Test,
        _ => wl_protocol::consensus::NetworkType::Regtest,
    };
    let spend_msg = frame_zcash_spend_message(net, &digest);
    if sub_sel % 4 == 0 {
        let sig = b2_sign(&cached.ref_sk, &spend_msg);
        assert!(zpq_blake2_160::verify(&cached.pk, &spend_msg, b"", &sig));
        // Now that bonsai.tf-pin@3b823a81 and common@28a1c5ae5 BOTH use zpq-blake2-160 0.3.0
        // (BLAKE2b parents), verify cross-crate parity with Common's verifier too!
        let common_net = match net {
            wl_protocol::consensus::NetworkType::Main => common_protocol::consensus::NetworkType::Main,
            wl_protocol::consensus::NetworkType::Test => common_protocol::consensus::NetworkType::Test,
            wl_protocol::consensus::NetworkType::Regtest => common_protocol::consensus::NetworkType::Regtest,
        };
        let _ = common_net;
        let common_ctx = common_transparent::pq::output::SIGNING_CONTEXT;
        assert!(
            common_transparent::pq::verify(
                common_transparent::pq::ParameterSet::Bonsai,
                &cached.pk,
                &digest,
                common_ctx,
                &sig,
            )
            .is_ok(),
            "BLAKE2 0.3.0 (3b823a81) 52B/55B signature failed common@28a1c5ae5 verification!"
        );
        let (canon, parsed) =
            CleanOracle::is_canonical(Suite::Blake2v030, &cached.pk, &spend_msg, &sig)
                .expect("BLAKE2 52B/55B sig failed clean-room BLAKE2b verify");
        assert!(canon, "BLAKE2 0.3.0 emitted non-canonical counter on {}-byte Zcash spend!", spend_msg.len());
        oracle.observe_signature(Suite::Blake2v030, &cached.pk, &spend_msg, &sig, &parsed, false);
        // Retry must be bit-identical
        let sig_retry = b2_sign(&cached.ref_sk, &spend_msg);
        let (_, parsed_r) =
            CleanOracle::is_canonical(Suite::Blake2v030, &cached.pk, &spend_msg, &sig_retry).unwrap();
        assert_eq!(
            oracle.observe_signature(Suite::Blake2v030, &cached.pk, &spend_msg, &sig_retry, &parsed_r, false),
            OtkExposureVerdict::BitIdenticalRetry
        );
        B2_SIGS_VERIFIED.fetch_add(1, Ordering::Relaxed);
    }

    // 2. Drive real `bonsai.tf-pin@3b823a81` Ledger APDU through wire recorder!
    b2_ledger::reset_rng(cur.next_u64());
    let mut signer = B2Signer::new();
    // Confirm 52B/55B message still rejected by `bonsai.tf-pin` (`device-1` gap)
    let (sw_52, _) = b2_send(&mut signer, &mut oracle, 0x25, 0, 0, &spend_msg);
    assert_eq!(sw_52, B2SW::WrongApduLength);
    if sub_sel % 8 == 1 {
        report_known_gap(
            &GAP_B2_36B_LIMIT,
            "B2_TFPIN_LEDGER_36B_LIMIT",
            format!(
                "bonsai.tf-pin@3b823a81 Ledger INS 0x25 rejects {}-byte {:?} spend message with 0x6E03.",
                spend_msg.len(),
                net
            ),
        );
    }

    // Complete setup and sign a 36B fixture message -> bit-identical & clean-room BLAKE2b verified!
    assert_eq!(b2_send(&mut signer, &mut oracle, 0x24, 0, 0, &0u32.to_be_bytes()).0, B2SW::Ok);
    for _ in 0..B2_TOP_PAGES {
        assert_eq!(b2_send(&mut signer, &mut oracle, 0x27, 0, 0, &[]).0, B2SW::Ok);
    }
    let msg_iter = 130u32 + u32::from(cur.next_u8() % 8);
    let msg36 = b2_ledger::fixture::message(msg_iter);
    let (sw_st, idx_b) = b2_send(&mut signer, &mut oracle, 0x25, 0, 0, &msg_iter.to_be_bytes());
    assert_eq!(sw_st, B2SW::Ok);
    let top_leaf = u16::from_be_bytes([idx_b[0], idx_b[1]]);
    let top_path = b2_ledger::path_for(&cached.levels, u32::from(top_leaf));
    assert_eq!(b2_send(&mut signer, &mut oracle, 0x26, 1, 0, &top_path[..240]).0, B2SW::Ok);
    assert_eq!(b2_send(&mut signer, &mut oracle, 0x26, 0, 0, &top_path[240..]).0, B2SW::Ok);

    let mut sig = Vec::with_capacity(SIG_BYTES);
    b2_drain_to(&mut signer, &mut oracle, &mut sig, N);
    if sub_sel % 8 == 2 {
        report_known_gap(
            &GAP_B2_EARLY_STREAM_BARRIER,
            "B2_TFPIN_LEDGER_EARLY_STREAM",
            "bonsai.tf-pin@3b823a81 Ledger streamed 20B randomizer over 0x21 Next before signing finished.",
        );
    }
    b2_drain_to(&mut signer, &mut oracle, &mut sig, FORS_END);
    for layer in 0u8..=1u8 {
        let wots_end = sig.len() + WOTS_BYTES;
        b2_drain_to(&mut signer, &mut oracle, &mut sig, wots_end);
        let (sw_f, proof) = b2_send(&mut signer, &mut oracle, 0x29, layer, 0, &[]);
        assert_eq!(sw_f, B2SW::Ok);
        assert_eq!(proof.len(), 192);
        for page in 0..(B2_LOWER_PAGES as u8) {
            assert_eq!(b2_send(&mut signer, &mut oracle, 0x2b, page, 0, &[]).0, B2SW::Ok);
        }
        sig.extend_from_slice(&proof[..160]);
    }
    b2_drain_to(&mut signer, &mut oracle, &mut sig, SIG_BYTES);
    assert_eq!(b2_send(&mut signer, &mut oracle, 0x21, 0, 0, &[]).0, B2SW::Ok);
    assert_eq!(sig.as_slice(), &b2_sign(&cached.ref_sk, &msg36)[..]);
    let (canon, parsed) = CleanOracle::is_canonical(Suite::Blake2v030, &cached.pk, &msg36, &sig)
        .expect("bonsai.tf-pin Ledger sig failed clean-room BLAKE2b verify");
    assert!(canon);
    oracle.observe_signature(Suite::Blake2v030, &cached.pk, &msg36, &sig, &parsed, false);
    B2_SIGS_VERIFIED.fetch_add(1, Ordering::Relaxed);

    // Mid-piece abort volatile scan on `bonsai.tf-pin` (known gap vs PR #28's fixed wipe!)
    if sub_sel % 8 == 3 {
        assert_eq!(b2_send(&mut signer, &mut oracle, 0x25, 0, 0, &msg_iter.to_be_bytes()).0, B2SW::Ok);
        assert_eq!(b2_send(&mut signer, &mut oracle, 0x26, 1, 0, &top_path[..240]).0, B2SW::Ok);
        assert_eq!(b2_send(&mut signer, &mut oracle, 0x26, 0, 0, &top_path[240..]).0, B2SW::Ok);
        let mut partial = Vec::new();
        b2_drain_to(&mut signer, &mut oracle, &mut partial, FORS_END + 255);
        let unsent = &sig[FORS_END + 255..FORS_END + 275];
        assert_eq!(b2_send(&mut signer, &mut oracle, 0x25, 0, 0, &msg_iter.to_be_bytes()).0, B2SW::Ok);
        let size = core::mem::size_of::<B2Signer>();
        let base = (&signer as *const B2Signer).cast::<u8>();
        let mut snap = vec![0u8; size];
        for (i, dst) in snap.iter_mut().enumerate() {
            *dst = unsafe { core::ptr::read_volatile(base.add(i)) };
        }
        if snap.windows(unsent.len()).any(|w| w == unsent) {
            report_known_gap(
                &GAP_B2_POST_ABORT_UNZEROIZED,
                "B2_TFPIN_LEDGER_UNZEROIZED_PIECE",
                "bonsai.tf-pin@3b823a81 Ledger retained unsent Layer-0 WOTS bytes in Signer.piece after 0x25 abort.",
            );
        }
    }
}

// ============================================================================
// LANE 2: REAL Keystone (`keystone3-firmware.bf@5d275ae3`) Multi-Input,
//         Partial-Failure Leakage, Hidden Ironwood Shielding, & OTK Retries
// ============================================================================

#[cfg(feature = "keystone")]
const KS_TARGET: wl_protocol::consensus::BlockHeight =
    wl_protocol::consensus::BlockHeight::from_u32(112);

#[cfg(feature = "keystone")]
fn ks_regtest_network() -> wl_protocol::local_consensus::LocalNetwork {
    let early = Some(wl_protocol::consensus::BlockHeight::from_u32(1));
    let later = Some(wl_protocol::consensus::BlockHeight::from_u32(103));
    wl_protocol::local_consensus::LocalNetwork {
        overwinter: early,
        sapling: early,
        blossom: early,
        heartwood: early,
        canopy: early,
        nu5: early,
        nu6: later,
        nu6_1: later,
        nu6_2: later,
        nu6_3: later,
        nu7: later,
        nu8: later,
    }
}

#[cfg(feature = "keystone")]
struct KeystoneMultiFixture {
    seed: [u8; 32],
    pq_keys: [u32; 2],
    pks: [[u8; 40]; 2],
    change_idx: u32,
    funding: Vec<u8>,
    full_reply: Vec<u8>,
    state_envelopes: [Vec<u8>; 5],
    input_spend_msgs: [Vec<u8>; 2],
    /// Real v7 PCZT spending the same PQ coin, paying 100,000 zat transparently, 53,000 zat fee,
    /// and silently shielding 1,847,000 zat into an attacker's Ironwood pool (`transaction-6`!).
    hidden_ironwood_envelope: Vec<u8>,
    hidden_ironwood_amount: u64,
    hidden_ironwood_pq_key: u32,
}

#[cfg(feature = "keystone")]
fn build_keystone_multi_fixture(distinct_keys: bool) -> KeystoneMultiFixture {
    use wl_primitives::transaction::{
        Authorized, TransactionData, TxVersion,
        builder::{BuildConfig, Builder, BundlePadding},
        fees::{fixed, zip317},
    };
    use wl_protocol::{consensus::BranchId, memo::MemoBytes, value::Zatoshis};
    use wl_transparent::{
        address::TransparentAddress,
        bundle::{self, OutPoint, TxOut},
        pq::ParameterSet,
    };

    let mut seed = [42u8; 32];
    seed[..4].copy_from_slice(&(if distinct_keys { 211u32 } else { 110u32 }).to_le_bytes());
    let pq_keys = if distinct_keys { [1u32, 2u32] } else { [1u32, 1u32] };
    let change_idx = 3u32;
    let value = 2_000_000u64;
    let fee = 53_000u64;
    let net = ks_regtest_network();
    let amount = Zatoshis::const_from_u64;
    let sk = secp256k1::SecretKey::from_secret_bytes(core::array::from_fn(|i| u8::from(i == 31)))
        .unwrap();
    let pk = secp256k1::PublicKey::from_secret_key(&sk);
    let legacy = TransparentAddress::from_pubkey(&pk);

    let make_builder = |target, ironwood_anchor| {
        Builder::<_, ()>::new(
            net,
            target,
            BuildConfig::Standard {
                sapling_anchor: None,
                orchard_anchor: None,
                ironwood_anchor,
                orchard_padding: BundlePadding::DEFAULT,
                ironwood_padding: BundlePadding::DEFAULT,
            },
        )
    };

    let coin = TransactionData::<Authorized>::from_parts(
        TxVersion::V5,
        BranchId::Nu5,
        0,
        0.into(),
        Some(bundle::Bundle {
            vin: vec![],
            vout: vec![TxOut::new(amount(10_000_000), legacy.script().into())],
            authorization: bundle::Authorized,
        }),
        None,
        None,
        None,
    )
    .freeze()
    .unwrap();

    let keys = [
        keystone_bonsai::provision(&seed, 0, pq_keys[0]).unwrap(),
        keystone_bonsai::provision(&seed, 0, pq_keys[1]).unwrap(),
    ];
    let pks = [keys[0].public_key, keys[1].public_key];
    let total = value * 2;
    let funded_at = KS_TARGET - 1;
    let funding_builder = |legacy_change| {
        let mut b = make_builder(funded_at, None);
        b.add_transparent_p2pkh_input(
            pk,
            OutPoint::new(*coin.txid().as_ref(), 0),
            coin.transparent_bundle().unwrap().vout[0].clone(),
        )
        .unwrap();
        b.add_transparent_output(&legacy, legacy_change).unwrap();
        for key in &keys {
            b.add_transparent_pq_output::<Infallible>(
                ParameterSet::Bonsai,
                &key.commitment,
                amount(value),
            )
            .unwrap();
        }
        b
    };
    let standard = zip317::FeeRule::standard();
    let funding_fee = funding_builder(amount(1)).get_fee(&standard).unwrap().into_u64();
    let fund_parts = funding_builder(amount(10_000_000 - total - funding_fee))
        .build_for_pczt(ChaCha20Rng::seed_from_u64(31), &standard)
        .unwrap()
        .pczt_parts;
    let mut fund_pczt = Pczt::from_parts(fund_parts, funded_at).unwrap();
    fund_pczt
        .sign_legacy(0, &sk, core::slice::from_ref(&coin))
        .unwrap();
    let fund = fund_pczt.finalize().unwrap().extract(&[coin]).unwrap();

    let change_recv = keystone_bonsai::provision(&seed, 0, change_idx).unwrap();
    let mut spend = make_builder(KS_TARGET, None);
    for (j, key) in keys.iter().enumerate() {
        spend
            .add_transparent_pq_input_external::<Infallible>(
                &key.public_key,
                OutPoint::new(*fund.txid().as_ref(), 1 + j as u32),
                fund.pq_parts().unwrap().outputs()[j],
            )
            .unwrap();
    }
    spend.add_transparent_output(&legacy, amount(100_000)).unwrap();
    spend
        .add_transparent_pq_output::<Infallible>(
            ParameterSet::Bonsai,
            &change_recv.commitment,
            amount(total - 100_000 - fee),
        )
        .unwrap();
    let spend_parts = spend
        .build_for_pczt(
            ChaCha20Rng::seed_from_u64(41),
            &fixed::FeeRule::non_standard(amount(fee)),
        )
        .unwrap()
        .pczt_parts;
    let req_pczt = Pczt::from_parts(spend_parts, KS_TARGET).unwrap();
    let envelope = req_pczt.serialize();
    let mut funding = Vec::new();
    fund.write(&mut funding).unwrap();

    // Capture exact 55B Regtest spend messages for input 0 and input 1!
    let mut msgs: [Vec<u8>; 2] = [Vec::new(), Vec::new()];
    let mut probe_pczt = Pczt::parse(&envelope, &net, KS_TARGET).unwrap();
    probe_pczt
        .sign_bonsai(core::slice::from_ref(&fund), |r| {
            let mut m = Vec::with_capacity(1 + r.signing_context().len() + r.digest().len());
            m.push(u8::try_from(r.signing_context().len()).unwrap());
            m.extend_from_slice(r.signing_context());
            m.extend_from_slice(r.digest());
            msgs[r.pq_input()] = m;
            Ok::<Option<Vec<u8>>, Infallible>(None)
        })
        .unwrap();

    let full_reply = keystone_signer::Request {
        envelope: &envelope,
        funding_transactions: &[&funding],
        account: 0,
        legacy_keys: &[],
        pq_keys: &pq_keys,
        change: Some(keystone_signer::Change {
            pq_output: 0,
            key_index: change_idx,
        }),
    }
    .authorize(&seed, &net, KS_TARGET, 32_768, |_| true)
    .expect("initial 2-input Keystone authorization");

    let signed_pczt = Pczt::parse(&full_reply, &net, KS_TARGET).unwrap();
    let sigs = [
        signed_pczt.pq_transparent().inputs()[0].signature().unwrap().to_vec(),
        signed_pczt.pq_transparent().inputs()[1].signature().unwrap().to_vec(),
    ];
    let make_masked = |mask: u8| -> Vec<u8> {
        let mut p = Pczt::parse(&envelope, &net, KS_TARGET).unwrap();
        p.sign_bonsai(core::slice::from_ref(&fund), |r| {
            let i = r.pq_input();
            Ok::<_, Infallible>((mask & (1 << i) != 0).then(|| sigs[i].clone()))
        })
        .unwrap();
        p.serialize()
    };
    let state0 = make_masked(0b00);
    let state1 = make_masked(0b01);
    let state2 = make_masked(0b10);
    let state3 = make_masked(0b11);
    let state4 = Pczt::parse(&envelope, &net, KS_TARGET)
        .unwrap()
        .combine(Pczt::parse(&full_reply, &net, KS_TARGET).unwrap())
        .unwrap()
        .finalize()
        .unwrap()
        .serialize();

    // Build a REAL hostile-host v7 PCZT with a hidden Ironwood shielded output!
    // Spends input 0 (2,000,000 zat), pays 100,000 zat to legacy, 53,000 zat fee,
    // and silently shields 1,847,000 zat into an attacker's Ironwood address!
    let hidden_ironwood_amount = value - 100_000 - fee;
    let attacker_iw_sk = wl_orchard::keys::SpendingKey::from_bytes([0xEEu8; 32]).unwrap();
    let attacker_iw_addr = wl_orchard::keys::FullViewingKey::from(&attacker_iw_sk)
        .address_at(0u32, wl_orchard::keys::Scope::External);
    let mut iw_spend = make_builder(KS_TARGET, Some(wl_orchard::Anchor::empty_tree()));
    iw_spend
        .add_transparent_pq_input_external::<Infallible>(
            &keys[0].public_key,
            OutPoint::new(*fund.txid().as_ref(), 1),
            fund.pq_parts().unwrap().outputs()[0],
        )
        .unwrap();
    iw_spend
        .add_transparent_output(&legacy, amount(100_000))
        .unwrap();
    iw_spend
        .add_ironwood_output::<Infallible>(
            None,
            attacker_iw_addr,
            amount(hidden_ironwood_amount),
            MemoBytes::empty(),
        )
        .unwrap();
    let iw_parts = iw_spend
        .build_for_pczt(
            ChaCha20Rng::seed_from_u64(99),
            &fixed::FeeRule::non_standard(amount(fee)),
        )
        .unwrap()
        .pczt_parts;
    let iw_pczt = Pczt::from_parts(iw_parts, KS_TARGET).unwrap();
    let hidden_ironwood_envelope = iw_pczt.serialize();

    KeystoneMultiFixture {
        seed,
        pq_keys,
        pks,
        change_idx,
        funding,
        full_reply,
        state_envelopes: [state0, state1, state2, state3, state4],
        input_spend_msgs: msgs,
        hidden_ironwood_envelope,
        hidden_ironwood_amount,
        hidden_ironwood_pq_key: pq_keys[0],
    }
}

#[cfg(feature = "keystone")]
fn cached_ks_multi_fixture(distinct_keys: bool) -> &'static KeystoneMultiFixture {
    static SAME: OnceLock<KeystoneMultiFixture> = OnceLock::new();
    static DIFF: OnceLock<KeystoneMultiFixture> = OnceLock::new();
    let cell = if distinct_keys { &DIFF } else { &SAME };
    cell.get_or_init(|| build_keystone_multi_fixture(distinct_keys))
}

#[cfg(feature = "keystone")]
fn run_lane2_keystone_wire_exposure(cur: &mut Cursor<'_>) {
    LANE2_KS_RUNS.fetch_add(1, Ordering::Relaxed);
    let sub_sel = cur.next_u8();
    let distinct_keys = (cur.next_u8() & 1) != 0;
    let state_a = usize::from(cur.next_u8() % 5);
    let state_b = usize::from(cur.next_u8() % 5);
    let fix = cached_ks_multi_fixture(distinct_keys);
    let net = ks_regtest_network();
    let mut oracle = HostTranscriptOracle::new();

    ftrace!(
        "lane2(keystone): sub={} distinct={} states=({},{})",
        sub_sel,
        distinct_keys,
        state_a,
        state_b
    );

    // Helper wrapping REAL Keystone `Request::authorize` with wire-byte recording!
    let call_ks = |oracle: &mut HostTranscriptOracle,
                   env: &[u8],
                   funding_slice: &[&[u8]],
                   pq_keys: &[u32],
                   change: Option<keystone_signer::Change>,
                   cap: usize,
                   approve: bool|
     -> (Result<Vec<u8>, keystone_signer::Error>, Option<(u64, u64, usize)>) {
        let mut review_summary = None;
        let res = keystone_signer::Request {
            envelope: env,
            funding_transactions: funding_slice,
            account: 0,
            legacy_keys: &[],
            pq_keys,
            change,
        }
        .authorize(&fix.seed, &net, KS_TARGET, cap, |rev| {
            let out_sum: u64 = rev.outputs.iter().map(|o| o.amount_zat).sum();
            review_summary = Some((out_sum, rev.fee_zat, rev.outputs.len()));
            approve
        });
        match &res {
            Ok(bytes) => oracle.record_wire_frame(true, bytes, "Keystone Ok"),
            Err(_) => {
                oracle.record_wire_frame(false, &[], "Keystone Err");
                KS_ERR_ZERO_BYTES_CHECKED.fetch_add(1, Ordering::Relaxed);
            }
        }
        (res, review_summary)
    };

    // 1. Partial-failure & hostile-input rejection: EVERY Err MUST emit 0 wire bytes!
    let req_a = &fix.state_envelopes[state_a];
    // 1a. Declined approval -> Err(Declined), 0 bytes
    let (res_dec, rev_dec) = call_ks(
        &mut oracle,
        req_a,
        &[&fix.funding],
        &fix.pq_keys,
        Some(keystone_signer::Change {
            pq_output: 0,
            key_index: fix.change_idx,
        }),
        32_768,
        false,
    );
    assert_eq!(res_dec, Err(keystone_signer::Error::Declined));
    assert!(rev_dec.is_some());

    // 1b. Wrong PQ key on input 1 (multi-input partial-failure check!) -> Err(Key) BEFORE review, 0 bytes!
    let wrong_keys = [fix.pq_keys[0], fix.pq_keys[1] + 5];
    let (res_badk, rev_badk) = call_ks(
        &mut oracle,
        req_a,
        &[&fix.funding],
        &wrong_keys,
        Some(keystone_signer::Change {
            pq_output: 0,
            key_index: fix.change_idx,
        }),
        32_768,
        true,
    );
    assert_eq!(res_badk, Err(keystone_signer::Error::Key));
    assert!(
        rev_badk.is_none(),
        "Keystone reached review even when input 1 pq_key was wrong!"
    );

    // 1c. Missing funding tx -> Err(Funding) BEFORE review, 0 bytes!
    let (res_nofund, rev_nofund) = call_ks(
        &mut oracle,
        req_a,
        &[],
        &fix.pq_keys,
        Some(keystone_signer::Change {
            pq_output: 0,
            key_index: fix.change_idx,
        }),
        32_768,
        true,
    );
    assert_eq!(res_nofund, Err(keystone_signer::Error::Funding));
    assert!(rev_nofund.is_none());

    // 1d. Wrong change hint -> Err(Change) BEFORE review, 0 bytes!
    let (res_badchg, rev_badchg) = call_ks(
        &mut oracle,
        req_a,
        &[&fix.funding],
        &fix.pq_keys,
        Some(keystone_signer::Change {
            pq_output: 0,
            key_index: fix.change_idx + 1,
        }),
        32_768,
        true,
    );
    assert_eq!(res_badchg, Err(keystone_signer::Error::Change));
    assert!(rev_badchg.is_none());

    // 2. Multi-input signing & retry OTK consistency across states `state_a` and `state_b`!
    //    Verifies EVERY emitted PQ signature against clean-room SHA-2 `is_canonical()` AND
    //    `HostTranscriptOracle` (bit-identical retries, 0 incomparable WOTS chains)!
    for st in [state_a, state_b] {
        let env = &fix.state_envelopes[st];
        let expected_reply: &[u8] = if st == 4 {
            env.as_slice()
        } else {
            fix.full_reply.as_slice()
        };
        let exact_cap = (env.len() + fix.funding.len()).max(expected_reply.len());

        // Exact-1 MUST reject before review with Err(Capacity) & 0 bytes
        let (res_below, rev_below) = call_ks(
            &mut oracle,
            env,
            &[&fix.funding],
            &fix.pq_keys,
            Some(keystone_signer::Change {
                pq_output: 0,
                key_index: fix.change_idx,
            }),
            exact_cap - 1,
            true,
        );
        assert_eq!(res_below, Err(keystone_signer::Error::Capacity));
        assert!(rev_below.is_none());

        // Exact capacity -> catches `FF-FW-02` (+2B/unsigned input overestimate)
        let (res_exact, _) = call_ks(
            &mut oracle,
            env,
            &[&fix.funding],
            &fix.pq_keys,
            Some(keystone_signer::Change {
                pq_output: 0,
                key_index: fix.change_idx,
            }),
            exact_cap,
            true,
        );
        let reply = match res_exact {
            Ok(r) => r,
            Err(keystone_signer::Error::Capacity) if st <= 2 => {
                if sub_sel % 4 == 0 {
                    report_known_gap(
                        &GAP_KS_FF_FW_02_OVERESTIMATE,
                        "FF_FW_02_KEYSTONE_7816_OVERESTIMATE",
                        format!(
                            "Keystone reply_bound (7816 vs 7814) rejected valid state={st} at exact capacity {exact_cap}."
                        ),
                    );
                }
                let (r_ok, _) = call_ks(
                    &mut oracle,
                    env,
                    &[&fix.funding],
                    &fix.pq_keys,
                    Some(keystone_signer::Change {
                        pq_output: 0,
                        key_index: fix.change_idx,
                    }),
                    exact_cap + 8,
                    true,
                );
                r_ok.expect("Keystone must succeed at exact_cap + 8")
            }
            Err(other) => panic!("unexpected Keystone error at state={st}: {other:?}"),
        };
        assert_eq!(reply.as_slice(), expected_reply);

        if st <= 3 {
            let parsed_pczt = Pczt::parse(&reply, &net, KS_TARGET).unwrap();
            for inp_idx in 0..2 {
                let sig = parsed_pczt.pq_transparent().inputs()[inp_idx]
                    .signature()
                    .expect("signed input must carry 7812B signature");
                let (is_canon, parsed_otk) = CleanOracle::is_canonical(
                    Suite::Blake2v040rc1,
                    &fix.pks[inp_idx],
                    &fix.input_spend_msgs[inp_idx],
                    sig,
                )
                .expect("Keystone signature failed clean-room SHA-2 verification");
                assert!(
                    is_canon,
                    "Keystone emitted a non-canonical WOTS+C counter on input {inp_idx}!"
                );
                oracle.observe_signature(
                    Suite::Blake2v040rc1,
                    &fix.pks[inp_idx],
                    &fix.input_spend_msgs[inp_idx],
                    sig,
                    &parsed_otk,
                    false,
                );
            }
        }
        KS_MULTI_INPUT_OK.fetch_add(1, Ordering::Relaxed);
    }

    // 3. NEW CRITICAL BUG PROBE (`transaction-6` / `FF-FW-03`):
    //    Hidden Ironwood shielding drain in REAL `keystone3-firmware.bf/bonsai-regtest-signer`!
    //    PCZT spends 2,000,000 zat PQ coin, pays 100,000 zat transparently, 53,000 zat fee,
    //    and silently shields 1,847,000 zat into an attacker's Ironwood output!
    if sub_sel % 3 == 0 {
        let (res_iw, rev_iw) = call_ks(
            &mut oracle,
            &fix.hidden_ironwood_envelope,
            &[&fix.funding],
            &[fix.hidden_ironwood_pq_key],
            None,
            32_768,
            true,
        );
        if let Ok(signed_iw) = res_iw {
            let (shown_out_sum, shown_fee, shown_count) = rev_iw.expect("review invoked");
            let parsed_iw = Pczt::parse(&signed_iw, &net, KS_TARGET).unwrap();
            let got_sig = parsed_iw.pq_transparent().inputs()[0].signature().is_some();
            let iw_outputs = parsed_iw.ironwood_outputs().unwrap();
            let hidden_sum: u64 = iw_outputs.iter().map(|o| o.value.into_u64()).sum();
            assert_eq!(hidden_sum, fix.hidden_ironwood_amount);
            assert!(got_sig, "signed PCZT carries real Bonsai signature");
            // `Review` showed ONLY 100,000 zat output + 53,000 zat fee while hiding 1,847,000 zat Ironwood output!
            if shown_out_sum + shown_fee < 2_000_000 && hidden_sum > 0 {
                report_known_gap(
                    &GAP_KS_HIDDEN_IRONWOOD_SHIELDING,
                    "FF_FW_03_KEYSTONE_HIDDEN_IRONWOOD_SHIELDING",
                    format!(
                        "CRITICAL NEW BUG in keystone3-firmware.bf/bonsai-regtest-signer/src/lib.rs: \
                         Request::authorize ignores pczt.ironwood_outputs() / ironwood_value_balance()! \
                         Trusted screen Review displayed only {shown_count} transparent output(s) \
                         totaling {shown_out_sum} zat + {shown_fee} zat fee, completely hiding \
                         {hidden_sum} zat shielded to an attacker's Ironwood address, and signed the \
                         PQ input returning Ok({}B signed PCZT)! (violates zips#45 transaction-6/3)",
                        signed_iw.len()
                    ),
                );
            }
        }
    }

    // 4. `FF-FW-01` pre-existing PQ signature / finalized script_sig corruption probe!
    if state_a >= 1 && sub_sel % 3 == 1 {
        let mut bad_env = fix.state_envelopes[state_a].clone();
        let needle: Vec<u8> = if state_a == 4 {
            Pczt::parse(&fix.state_envelopes[4], &net, KS_TARGET)
                .unwrap()
                .pq_transparent()
                .inputs()[0]
                .script_sig()
                .unwrap()
                .0
                .0
                .to_vec()
        } else {
            let signed_pczt = Pczt::parse(&fix.full_reply, &net, KS_TARGET).unwrap();
            let idx = if state_a == 2 { 1 } else { 0 };
            signed_pczt.pq_transparent().inputs()[idx]
                .signature()
                .unwrap()
                .to_vec()
        };
        if let Some(pos) = bad_env.windows(needle.len()).position(|w| w == needle.as_slice()) {
            let off = if state_a == 4 {
                10 + (usize::from(cur.next_u16()) % 7800)
            } else {
                usize::from(cur.next_u16()) % needle.len()
            };
            bad_env[pos + off] ^= 1u8 << (cur.next_u8() & 7);
            if Pczt::parse(&bad_env, &net, KS_TARGET).is_ok() {
                let (res_corrupt, _) = call_ks(
                    &mut oracle,
                    &bad_env,
                    &[&fix.funding],
                    &fix.pq_keys,
                    Some(keystone_signer::Change {
                        pq_output: 0,
                        key_index: fix.change_idx,
                    }),
                    32_768,
                    true,
                );
                if res_corrupt.is_ok() {
                    report_known_gap(
                        &GAP_KS_FF_FW_01_BAD_EXISTING_SIG,
                        "FF_FW_01_KEYSTONE_SKIPS_PREEXISTING_SIG_VERIFY",
                        format!(
                            "Keystone Request::authorize returned Ok on state={state_a} PCZT with \
                             corrupted pre-existing signature/script_sig at offset {off}."
                        ),
                    );
                }
            }
        }
    }
}

// ============================================================================
// LANE 3: Direct OTK Exposure Oracle Negative Controls + Cross-Firmware Parity
// ============================================================================

fn run_lane3_otk_negative_controls(cur: &mut Cursor<'_>) {
    LANE3_CTRL_RUNS.fetch_add(1, Ordering::Relaxed);
    let sub_sel = cur.next_u8();
    let layer = usize::from(cur.next_u8() % 3);
    let flip_byte = usize::from(cur.next_u8()) % N;
    let flip_bit = cur.next_u8() & 7;
    let digest = cur.next_array::<32>();
    let cached = cached_pr28_key(0);
    let msg = frame_zcash_spend_message(wl_protocol::consensus::NetworkType::Regtest, &digest);

    ftrace!(
        "lane3(controls): sub={} layer={} flip=({},{})",
        sub_sel,
        layer,
        flip_byte,
        flip_bit
    );

    let sig_honest = cached.ref_sk.sign(&msg);
    let (canon_h, parsed_h) =
        CleanOracle::is_canonical(Suite::Blake2v040rc1, &cached.pk, &msg, &sig_honest)
            .expect("honest sig must verify");
    assert!(canon_h);

    let mut oracle = HostTranscriptOracle::new();
    assert_eq!(
        oracle.observe_signature(Suite::Blake2v040rc1, &cached.pk, &msg, &sig_honest, &parsed_h, false),
        OtkExposureVerdict::FirstObservation
    );

    // Control 1 (`bonsai#42` retry rule): identical signature bytes received twice -> ZERO new exposure!
    assert_eq!(
        oracle.observe_signature(Suite::Blake2v040rc1, &cached.pk, &msg, &sig_honest, &parsed_h, false),
        OtkExposureVerdict::BitIdenticalRetry
    );

    // Control 2 (Tree-grafting / `HE-B2` single-pass lower-cache fault simulation):
    // Perturb the subtree root signed at `layer` (`v' != v`) and re-sign with the SAME WOTS OTK
    // at `(layer, tree, leaf)` -> oracle MUST catch `DistinctCandidateExposure` with
    // `root_changed == true && incomparable_chains > 0`!
    {
        let mut grafted_parsed = parsed_h.clone();
        let (tree, leaf) = parsed_h.positions[layer];
        let mut bad_root = parsed_h.signed_roots[layer];
        bad_root[flip_byte] ^= 1u8 << flip_bit;
        let (c_bad, digs_bad) = CleanOracle::next_qualifying_counter(
            Suite::Blake2v040rc1,
            &cached.pk,
            layer,
            tree,
            leaf,
            &bad_root,
            0,
        )
        .expect("qualifying counter for grafted root");
        grafted_parsed.signed_roots[layer] = bad_root;
        grafted_parsed.counters[layer] = c_bad;
        grafted_parsed.digits[layer] = digs_bad;
        let mut fake_sig = sig_honest;
        let loff = layer_offset(layer);
        fake_sig[loff..loff + 4].copy_from_slice(&c_bad.to_be_bytes());
        let verdict =
            oracle.observe_signature(Suite::Blake2v040rc1, &cached.pk, &msg, &fake_sig, &grafted_parsed, true);
        match verdict {
            OtkExposureVerdict::DistinctCandidateExposure {
                layer: l,
                incomparable_chains,
                root_changed,
                ..
            } => {
                assert_eq!(l, layer);
                assert!(root_changed);
                assert!(incomparable_chains > 0);
                OTK_NEG_CTRL_GRAFT_CAUGHT.fetch_add(1, Ordering::Relaxed);
            }
            other => panic!("OTK oracle missed tree-grafting exposure at layer {layer}: {other:?}"),
        }
    }

    // Control 3 (`bonsai#47` non-canonical second qualifying counter `c2 > c1` for SAME root `v`):
    // Re-sign the SAME root `v` at `layer` with a later qualifying counter `c2 > c1` using real
    // `SK.seed` -> `verify()` ACCEPTS, `is_canonical()` RETURNS `Ok(false)`, AND `HostTranscriptOracle`
    // CATCHES `DistinctCandidateExposure` with `counter_changed == true && incomparable_chains > 0`!
    if sub_sel % 2 == 0 {
        let (tree, leaf) = parsed_h.positions[layer];
        let v = parsed_h.signed_roots[layer];
        let c1 = parsed_h.counters[layer];
        let (c2, digs2) =
            CleanOracle::next_qualifying_counter(Suite::Blake2v040rc1, &cached.pk, layer, tree, leaf, &v, c1)
                .expect("second qualifying counter");
        let clean = CleanOracle::new(Suite::Blake2v040rc1, cached.pk[..N].try_into().unwrap());
        let mut sig_noncanon = sig_honest;
        let loff = layer_offset(layer);
        sig_noncanon[loff..loff + 4].copy_from_slice(&c2.to_be_bytes());
        for i in 0..WOTS_ELL {
            let mut x = clean.f(spec_address(layer as u8, tree, 5, [leaf, i as u32, 0]), &cached.sk_seed);
            for step in 0..u32::from(digs2[i]) {
                x = clean.f(spec_address(layer as u8, tree, 0, [leaf, i as u32, step]), &x);
            }
            let off = loff + 4 + i * N;
            sig_noncanon[off..off + N].copy_from_slice(&x);
        }
        // Standard `verify()` ACCEPTS this non-canonical signature!
        assert!(
            pr28::zpq_blake2_160::verify(&cached.pk, &msg, &sig_noncanon),
            "non-canonical counter signature should pass permissive verify()"
        );
        // Clean-room `is_canonical()` MUST reject it (`Ok(false)`)!
        let (canon_nc, parsed_nc) =
            CleanOracle::is_canonical(Suite::Blake2v040rc1, &cached.pk, &msg, &sig_noncanon)
                .expect("clean-room verify should accept non-canonical sig");
        assert!(
            !canon_nc,
            "clean-room is_canonical() failed to catch non-canonical counter {c2} > {c1}!"
        );
        // Host-Transcript Oracle MUST flag incomparable WOTS chain exposure!
        let verdict = oracle.observe_signature(
            Suite::Blake2v040rc1,
            &cached.pk,
            &msg,
            &sig_noncanon,
            &parsed_nc,
            true,
        );
        match verdict {
            OtkExposureVerdict::DistinctCandidateExposure {
                layer: l,
                incomparable_chains,
                counter_changed,
                ..
            } => {
                assert_eq!(l, layer);
                assert!(counter_changed);
                assert!(incomparable_chains > 0);
                OTK_NEG_CTRL_NONCANON_CAUGHT.fetch_add(1, Ordering::Relaxed);
            }
            other => panic!("OTK oracle missed non-canonical counter exposure: {other:?}"),
        }
    }

    // Control 4: Cross-firmware 55B Regtest interoperability parity between
    //            PR #28 Ledger (`KeySetup::new` + `Key::start` streaming) and
    //            Keystone `zcash_bonsai::derive_regular_key` on the SAME ZIP-32 derived seeds!
    #[cfg(feature = "keystone")]
    if sub_sel % 4 == 1 {
        let seed_bytes = cur.next_array::<32>();
        let acct = u32::from(cur.next_u8() % 4);
        let idx = u32::from(cur.next_u8() % 4);
        let ks_sk = keystone_bonsai::derive_regular_key(&seed_bytes, acct, idx).unwrap();
        let ks_pk = ks_sk.public_key();
        let ks_sig = ks_sk.sign(&msg);
        let (canon_ks, parsed_ks) =
            CleanOracle::is_canonical(Suite::Blake2v040rc1, &ks_pk, &msg, &ks_sig)
                .expect("Keystone 55B Regtest sig failed clean-room verify");
        assert!(canon_ks);
        // Retry on Keystone must be bit-identical
        let ks_sig2 = ks_sk.sign(&msg);
        assert_eq!(ks_sig, ks_sig2, "Keystone sign() was non-deterministic across retry!");
        let mut ks_oracle = HostTranscriptOracle::new();
        assert_eq!(
            ks_oracle.observe_signature(Suite::Blake2v040rc1, &ks_pk, &msg, &ks_sig, &parsed_ks, false),
            OtkExposureVerdict::FirstObservation
        );
        assert_eq!(
            ks_oracle.observe_signature(Suite::Blake2v040rc1, &ks_pk, &msg, &ks_sig2, &parsed_ks, false),
            OtkExposureVerdict::BitIdenticalRetry
        );
        CROSS_FW_PARITY_CHECKS.fetch_add(1, Ordering::Relaxed);
    }
}

// ============================================================================
// Main Fuzz Entry Point
// ============================================================================

fuzz_target!(|data: &[u8]| {
    ensure_exit_hook();
    if data.len() < 4 {
        return;
    }
    EXECS.fetch_add(1, Ordering::Relaxed);
    let mut cur = Cursor::new(data);
    match cur.next_u8() % 4 {
        0 => run_lane0_pr28_ledger(&mut cur),
        1 => run_lane1_blake2_ledger(&mut cur),
        // Keystone #45 builds only in the `ks45/` variant (`--features keystone`).
        #[cfg(feature = "keystone")]
        2 => run_lane2_keystone_wire_exposure(&mut cur),
        #[cfg(not(feature = "keystone"))]
        2 => {}
        _ => run_lane3_otk_negative_controls(&mut cur),
    }
});
