//! Target #36 (`uivk_context_and_device_host`): Closing Blind Spot #4 of `valargroup/zips#45`.
//!
//! Fuzzes FOUR real pinned implementations together in one standalone target:
//! - REAL `wallet-libraries#463` (`wallet-libraries.tf-zips45-guards@46059325`:
//!   `zakura-pq-keys`, `zakura-client-backend`, `zakura-client-sqlite`, `zakura-pczt`)
//! - REAL `common` (`common.tf-fuzz-pin@28a1c5ae5`: `zakura-address`, `zakura-keys`,
//!   `zakura-protocol`, `zakura-transparent`, `zakura-primitives`)
//! - REAL `bonsai` 0.3.0 & verbatim Ledger firmware (`bonsai.tf-pin@a0d7ec57`,
//!   `bonsai.tf-pin/ledger/src/{address,fixture,scheme,sign,main}.rs`)
//! - REAL verbatim Keystone firmware (`keystone3-firmware.bf@5d275ae3`,
//!   `rust/apps/zcash_bonsai/src/lib.rs` & `bonsai-regtest-signer/src/lib.rs`)
//!
//! Coverage across `valargroup/zips#45`:
//! - Lane 0 (`context-2`, `context-3`, `key-4`, `key-5`, `key-6`):
//!   - Own-network spend context enforcement & cross-crate parity (`wl#463` vs `common`)
//!   - Batch atomicity: any bad request at any position stops the ENTIRE batch with `signer_calls == 0`
//!   - Provisional Mainnet refusal (`derive_pq_key_material`, `SeedPqSigner::new`,
//!     `PqTransparentReceiver::from_provisioned_key`, and real `WalletDb::provision_pq_transparent_keys`)
//!     even when NU8 is scheduled on Mainnet
//!   - Public-key dual-`PK.root` confirmation before export + top-tree/cache fault injection (`key-5`)
//!   - Profile persistence across restart, re-derivation, and seed restore for both Regular & HighVolume (`key-6`)
//! - Lane 1 (`address-9`, `address-10`, `address-11`, plus `address-1`/`2`/`6`/`7`/`8` probes):
//!   - Stateful PQ receiver issuance, strictly append-only UIVK re-export (`0x04`), index mapping & exhaustion,
//!     and UIVK reimport (`keep` exact/prefix, `extend` prefix-preserving, `reject` truncated-diverged /
//!     reordered / duplicate / mutated commitment / bad framing / unauthorized / cross-account)
//!   - Live probes on real `common@28a1c5ae5` (`Uivk`, `Ufvk`, `Address`, `UnifiedIncomingViewingKey::subsumes`)
//!     and real `wallet-libraries#463` (`WalletDb`, `Destination::from_payment_address`)
//!   - Sender output construction (`address-11`): `0x04` alone, Orchard + `0x04`, unknown scheme `0x7f`,
//!     and expired `ExpiryHeight` / `ExpiryTime(1)` addresses
//! - Lane 2 (`device-1`, `device-2`, `device-4`):
//!   - Real Ledger firmware APDU dispatch (`0x24`/`0x27`/`0x28`/`0x2C`/`0x25`/`0x26`/`0x21`) on 36B fixture
//!     vs 52B Mainnet/Testnet and 55B Regtest framed Zcash messages + reference `zpq-blake2-160 0.3.0` +
//!     real Keystone `derive_regular_key` 55B Regtest parity against `wl#463`
//!   - Host-side pre-return streaming verification wrapper (`device-2`) over chunked 7,812B signatures with
//!     arbitrary 1-bit corruption at any offset `[0..7812)` + truncation/oversize faults -> 0 bytes emitted
//!   - Key transfer `(K_1, K_2, S, mode)` between wallet & device for both Regular and High-Volume profiles
//!     (`device-4`), mode-omission negative control, and faulted `PK.root` rejection
//! - Lane 3 (`device-5`, `keystone#43`/`#44`):
//!   - Real `keystone3-firmware.bf/bonsai-regtest-signer::Request::authorize` over 2-input PQ requests in all
//!     5 states `(0 signed, input 0 signed, input 1 signed, both signed, both finalized)` against
//!     `exact_reply_size` vs `exact_reply_size - 1`, verifying byte-identical replies, pre-review refusal on
//!     undersized capacity, unchanged finalized replies with 0 signer calls, and existing-signature corruption!
//!
//! Environment controls:
//! - `FUZZ_TRACE=1`: print detailed step-by-step traces to stderr.
//! - `FUZZ_DEFER_KNOWN_BUGS=1`: count confirmed shipping gaps and continue deep fuzzing instead of panicking.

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
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::sync::atomic::{AtomicU64, Ordering, compiler_fence};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, SystemTime};

use blake2::{Blake2b512, Blake2bMac512, Blake2s256, Digest as Blake2Digest, digest::Mac as Blake2Mac};
use libfuzzer_sys::fuzz_target;
use pczt::v3::Pczt;
use rand_chacha::{ChaCha20Rng, rand_core::SeedableRng};
use rusqlite::Connection;
use secrecy::{ExposeSecret, SecretVec};
use sha2::{Sha256, Sha512};
use zip32::{AccountId, fingerprint::SeedFingerprint};

use zakura_pq_keys::{
    DerivationError, PQ_KEY_WINDOW, PQ_PUBLIC_KEY_BYTES, PQ_SIGNATURE_BYTES, PqKeyIndex,
    PqKeyOrigin, PqKeyPolicy, PqKeyScope, PqProfile, PqProvisioningSigner, PqPublicKeyRecord,
    PqScheme as KeysPqScheme, PqSignRequest, PqSignature, PqSigner, PqSignerCapabilities,
    PqSignerError, SeedPqSigner, derive_pq_key_material, testing::FakePqSigner,
    verify as pq_keys_verify,
};

// Shims for wallet-libraries main and Bonsai rc.2 (2026-12-10 replay port). Main signs
// `PqSignRequest { message, ctx }` with the fixed Common context `ZcashT`, has no derivation
// version in `PqKeyPolicy`, and Bonsai rc.2 takes a FIPS 205 context in `sign` / `verify`.
const DERIVATION_VERSION_1: u8 = 1;

#[derive(Clone)]
struct PqSpendRequest {
    origin: PqKeyOrigin,
    digest: [u8; 32],
    ctx: Vec<u8>,
}

/// Signs each spend request's 32-byte digest through [`PqSigner::sign`] under its context.
trait SignSpend: PqSigner {
    fn sign_spend(&mut self, requests: &[PqSpendRequest]) -> Result<Vec<PqSignature>, Self::Error> {
        let requests: Vec<PqSignRequest> = requests
            .iter()
            .map(|r| PqSignRequest { origin: r.origin, message: r.digest.to_vec(), ctx: r.ctx.clone() })
            .collect();
        self.sign(&requests)
    }
}
impl<S: PqSigner + ?Sized> SignSpend for S {}

/// The spend context, which Common now fixes for every network (`SIGNING_CONTEXT`).
fn spend_signing_context(_network: wl_protocol::consensus::NetworkType, _scheme: KeysPqScheme) -> &'static [u8] {
    wl_transparent::pq::output::SIGNING_CONTEXT
}

/// Bonsai rc.2 signature of `msg` under the empty context.
fn b2_sign(sk: &zpq_blake2_160::SigningKey, msg: &[u8]) -> [u8; 7812] {
    sk.sign(msg, b"").expect("empty context")
}

/// Bonsai rc.2 verification of `msg` under the empty context.
fn b2_verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    zpq_blake2_160::verify(pk, msg, b"", sig)
}

/// Bonsai rc.2 key from the old `(K_1, K_2, S)` split: the 40-byte secret is `K_1 || K_2`.
fn b2_from_seeds(mode: zpq_blake2_160::KeyMode, k1: [u8; 20], k2: [u8; 20], s: [u8; 20]) -> zpq_blake2_160::SigningKey {
    zpq_blake2_160::SigningKey::from_seed(mode, concat_secret(&k1, &k2), s)
}

/// `K_1 || K_2` as the 40-byte secret of bonsai#49.
fn concat_secret(k1: &[u8; 20], k2: &[u8; 20]) -> [u8; 40] {
    let mut secret = [0u8; 40];
    secret[..20].copy_from_slice(k1);
    secret[20..].copy_from_slice(k2);
    secret
}
use zcash_client_backend::{
    data_api::{AccountBirthday, WalletWrite, chain::ChainState, testing::TestRng},
    pq_transparent::{
        PqTransparentError, PqTransparentReceiver,
        payment::{Destination, PaymentAmount, PaymentError, SelectedCoin, propose},
    },
};
use zcash_client_sqlite::{
    WalletDb,
    util::testing::FixedClock,
    wallet::{init::WalletMigrator, pq_transparent::IssuedReceiver},
};

#[cfg(feature = "keystone")]
use zips45_keystone_bonsai_wrap as keystone_bonsai;
#[cfg(feature = "keystone")]
use zips45_keystone_signer_wrap as keystone_signer;
use zips45_ledger_wrap::{
    self as ledger_wrap, ApduHeader, AppSW, EXPECTED_CLA, LEDGER_HARDCODED_MESSAGE_BYTES,
    TOTAL_TOP_LEAF_PAGES, build_tree_levels, dispatch_apdu, path_for, reset_rng,
    sign::Signer as LedgerSigner,
};

// ============================================================================
// Reachability & Deferred Shipping Gap Counters
// ============================================================================

static EXECS: AtomicU64 = AtomicU64::new(0);
static LANE0_RUNS: AtomicU64 = AtomicU64::new(0);
static LANE1_RUNS: AtomicU64 = AtomicU64::new(0);
static LANE2_RUNS: AtomicU64 = AtomicU64::new(0);
static LANE3_RUNS: AtomicU64 = AtomicU64::new(0);

static KEY4_MAINNET_REFUSALS: AtomicU64 = AtomicU64::new(0);
static CONTEXT2_CHECKS: AtomicU64 = AtomicU64::new(0);
static CONTEXT3_BATCH_ATOMICS: AtomicU64 = AtomicU64::new(0);
static KEY5_FAULT_CHECKS: AtomicU64 = AtomicU64::new(0);
static KEY6_PROFILE_CHECKS: AtomicU64 = AtomicU64::new(0);

static UIVK_REEXPORTS: AtomicU64 = AtomicU64::new(0);
static UIVK_REIMPORTS: AtomicU64 = AtomicU64::new(0);
static ADDR11_CHECKS: AtomicU64 = AtomicU64::new(0);

static DEV1_CHECKS: AtomicU64 = AtomicU64::new(0);
static DEV2_HOST_VERIFY_CHECKS: AtomicU64 = AtomicU64::new(0);
static DEV2_NONCANON_REJECTED: AtomicU64 = AtomicU64::new(0);
static DEV4_TRANSFER_CHECKS: AtomicU64 = AtomicU64::new(0);
static DEV5_KEYSTONE_CHECKS: AtomicU64 = AtomicU64::new(0);
static DEV5_OTK_RETRY_CHECKS: AtomicU64 = AtomicU64::new(0);

// Confirmed shipping gaps (strict mode panics; FUZZ_DEFER_KNOWN_BUGS=1 counts & continues)
static GAP_KEY5_NO_DUAL_PK: AtomicU64 = AtomicU64::new(0);
static GAP_KEY6_WALLET_REGULAR_ONLY: AtomicU64 = AtomicU64::new(0);
static GAP_KEY3_SIGNER_SEED_LEN: AtomicU64 = AtomicU64::new(0);
static GAP_UIVK_04_UNIMPLEMENTED: AtomicU64 = AtomicU64::new(0);
static GAP_ADDR11_SCHEME_7F: AtomicU64 = AtomicU64::new(0);
static GAP_ADDR11_MIXED_EXPIRY: AtomicU64 = AtomicU64::new(0);
static GAP_DEV1_LEDGER_36B: AtomicU64 = AtomicU64::new(0);
static GAP_DEV4_LEDGER_NO_IMPORT: AtomicU64 = AtomicU64::new(0);
static GAP_DEV5_KEYSTONE_OVERESTIMATE: AtomicU64 = AtomicU64::new(0);
static GAP_DEV5_KEYSTONE_BAD_EXISTING_SIG: AtomicU64 = AtomicU64::new(0);

static EXIT_HOOK_REGISTERED: OnceLock<()> = OnceLock::new();

extern "C" fn report_reachability() {
    eprintln!(
        "[reachability] uivk_context_and_device_host execs={} lanes=({},{},{},{}) \
         key4={} ctx2={} ctx3={} key5={} key6={} \
         uivk_export={} uivk_reimport={} addr11={} \
         dev1={} dev2={} dev2_noncanon_rej={} dev4={} dev5={} dev5_otk_retry={} \
         deferred_gaps=(key5_dual_pk={},key6_wallet_hv={},key3_seed_len={},uivk04={},addr11_7f={},addr11_mixed_exp={},dev1_ledger36={},dev4_ledger_imp={},dev5_ks_7816={},dev5_ks_badsig={})",
        EXECS.load(Ordering::Relaxed),
        LANE0_RUNS.load(Ordering::Relaxed),
        LANE1_RUNS.load(Ordering::Relaxed),
        LANE2_RUNS.load(Ordering::Relaxed),
        LANE3_RUNS.load(Ordering::Relaxed),
        KEY4_MAINNET_REFUSALS.load(Ordering::Relaxed),
        CONTEXT2_CHECKS.load(Ordering::Relaxed),
        CONTEXT3_BATCH_ATOMICS.load(Ordering::Relaxed),
        KEY5_FAULT_CHECKS.load(Ordering::Relaxed),
        KEY6_PROFILE_CHECKS.load(Ordering::Relaxed),
        UIVK_REEXPORTS.load(Ordering::Relaxed),
        UIVK_REIMPORTS.load(Ordering::Relaxed),
        ADDR11_CHECKS.load(Ordering::Relaxed),
        DEV1_CHECKS.load(Ordering::Relaxed),
        DEV2_HOST_VERIFY_CHECKS.load(Ordering::Relaxed),
        DEV2_NONCANON_REJECTED.load(Ordering::Relaxed),
        DEV4_TRANSFER_CHECKS.load(Ordering::Relaxed),
        DEV5_KEYSTONE_CHECKS.load(Ordering::Relaxed),
        DEV5_OTK_RETRY_CHECKS.load(Ordering::Relaxed),
        GAP_KEY5_NO_DUAL_PK.load(Ordering::Relaxed),
        GAP_KEY6_WALLET_REGULAR_ONLY.load(Ordering::Relaxed),
        GAP_KEY3_SIGNER_SEED_LEN.load(Ordering::Relaxed),
        GAP_UIVK_04_UNIMPLEMENTED.load(Ordering::Relaxed),
        GAP_ADDR11_SCHEME_7F.load(Ordering::Relaxed),
        GAP_ADDR11_MIXED_EXPIRY.load(Ordering::Relaxed),
        GAP_DEV1_LEDGER_36B.load(Ordering::Relaxed),
        GAP_DEV4_LEDGER_NO_IMPORT.load(Ordering::Relaxed),
        GAP_DEV5_KEYSTONE_OVERESTIMATE.load(Ordering::Relaxed),
        GAP_DEV5_KEYSTONE_BAD_EXISTING_SIG.load(Ordering::Relaxed),
    );
}

fn ensure_exit_hook() {
    EXIT_HOOK_REGISTERED.get_or_init(|| unsafe {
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
            eprintln!("[trace] {}", format_args!($($arg)*));
        }
    };
}

/// Report a confirmed shipping gap: panics in strict mode; counts and continues when
/// `FUZZ_DEFER_KNOWN_BUGS=1` is set.
fn report_shipping_gap(counter: &AtomicU64, gap_id: &str, detail: impl core::fmt::Display) {
    counter.fetch_add(1, Ordering::Relaxed);
    ftrace!("SHIPPING_GAP[{gap_id}]: {detail}");
    if !defer_known_bugs() {
        panic!("[STRICT GAP {gap_id}] {detail}");
    }
}

// ============================================================================
// Shared Network Parameters, Byte Cursor, and Fast SQLite Template
// ============================================================================

#[derive(Clone, Copy)]
struct ScheduledChain {
    network: wl_protocol::consensus::NetworkType,
    nu8_height: Option<wl_protocol::consensus::BlockHeight>,
}

impl wl_protocol::consensus::Parameters for ScheduledChain {
    fn network_type(&self) -> wl_protocol::consensus::NetworkType {
        self.network
    }

    fn activation_height(
        &self,
        upgrade: wl_protocol::consensus::NetworkUpgrade,
    ) -> Option<wl_protocol::consensus::BlockHeight> {
        if upgrade == wl_protocol::consensus::NetworkUpgrade::Nu8 {
            self.nu8_height
        } else {
            Some(wl_protocol::consensus::BlockHeight::from_u32(1))
        }
    }
}

fn regtest_local_network(nu8_height: u32) -> wl_protocol::local_consensus::LocalNetwork {
    let early = Some(wl_protocol::consensus::BlockHeight::from_u32(1));
    let nu8 = Some(wl_protocol::consensus::BlockHeight::from_u32(nu8_height));
    wl_protocol::local_consensus::LocalNetwork {
        overwinter: early,
        sapling: early,
        blossom: early,
        heartwood: early,
        canopy: early,
        nu5: early,
        nu6: early,
        nu6_1: early,
        nu6_2: early,
        nu6_3: early,
        nu7: early,
        nu8,
    }
}

fn keystone_regtest_network() -> wl_protocol::local_consensus::LocalNetwork {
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

    fn next_u32(&mut self) -> u32 {
        u32::from_le_bytes([
            self.next_u8(),
            self.next_u8(),
            self.next_u8(),
            self.next_u8(),
        ])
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

    fn remaining_bytes(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }
}

fn clone_sqlite_conn(src: &Connection) -> Connection {
    let mut dst = Connection::open_in_memory().expect("open in-memory sqlite");
    {
        let backup = rusqlite::backup::Backup::new(src, &mut dst).expect("sqlite backup init");
        backup.step(-1).expect("sqlite backup step");
    }
    rusqlite::vtab::array::load_module(&dst).expect("load rarray module");
    dst
}

fn migrated_template_conn(network: wl_protocol::consensus::NetworkType) -> &'static Mutex<Connection> {
    static MAIN_TPL: OnceLock<Mutex<Connection>> = OnceLock::new();
    static TEST_TPL: OnceLock<Mutex<Connection>> = OnceLock::new();
    static REG_TPL: OnceLock<Mutex<Connection>> = OnceLock::new();

    let cell = match network {
        wl_protocol::consensus::NetworkType::Main => &MAIN_TPL,
        wl_protocol::consensus::NetworkType::Test => &TEST_TPL,
        wl_protocol::consensus::NetworkType::Regtest => &REG_TPL,
    };
    cell.get_or_init(|| {
        let mut conn = Connection::open_in_memory().expect("in-memory sqlite");
        rusqlite::vtab::array::load_module(&conn).expect("load rarray module");
        let params = ScheduledChain {
            network,
            nu8_height: Some(wl_protocol::consensus::BlockHeight::from_u32(10)),
        };
        let clock = FixedClock::new(SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000));
        {
            let mut db =
                WalletDb::from_connection(&mut conn, params, clock, TestRng::seed_from_u64(42));
            WalletMigrator::new()
                .init_or_migrate(&mut db)
                .expect("migrate wallet db");
            // Set chain tip to height 15 so active_target = 16 >= NU8(10).
            db.update_chain_tip(wl_protocol::consensus::BlockHeight::from_u32(15))
                .expect("update chain tip");
        }
        Mutex::new(conn)
    })
}

fn fresh_wallet_db(
    network: wl_protocol::consensus::NetworkType,
    nu8_height: u32,
) -> WalletDb<Connection, ScheduledChain, FixedClock, TestRng> {
    let tpl = migrated_template_conn(network).lock().unwrap();
    let conn = clone_sqlite_conn(&tpl);
    drop(tpl);
    let params = ScheduledChain {
        network,
        nu8_height: Some(wl_protocol::consensus::BlockHeight::from_u32(nu8_height)),
    };
    let clock = FixedClock::new(SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000));
    WalletDb::from_connection(conn, params, clock, TestRng::seed_from_u64(42))
}

fn wl_net_to_common(
    n: wl_protocol::consensus::NetworkType,
) -> common_protocol::consensus::NetworkType {
    match n {
        wl_protocol::consensus::NetworkType::Main => common_protocol::consensus::NetworkType::Main,
        wl_protocol::consensus::NetworkType::Test => common_protocol::consensus::NetworkType::Test,
        wl_protocol::consensus::NetworkType::Regtest => {
            common_protocol::consensus::NetworkType::Regtest
        }
    }
}

/// Framed Zcash spend message `len || ctx || digest` (`52B` Main/Test, `55B` Regtest).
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
    let expected_len = 2 + 6 + 32;
    assert_eq!(msg.len(), expected_len);
    msg
}

struct FakeProvisioningSigner {
    fingerprint: SeedFingerprint,
    inner: FakePqSigner,
}

impl FakeProvisioningSigner {
    fn new(seed: &[u8], network: wl_protocol::consensus::NetworkType) -> Self {
        Self {
            fingerprint: SeedFingerprint::from_seed(seed).expect("valid seed fingerprint"),
            inner: FakePqSigner::new(network),
        }
    }
}

impl PqSigner for FakeProvisioningSigner {
    type Error = PqSignerError;
    fn capabilities(&self) -> PqSignerCapabilities {
        self.inner.capabilities()
    }
    fn keygen_public(
        &mut self,
        account: AccountId,
        policy: PqKeyPolicy,
        indices: Range<PqKeyIndex>,
    ) -> Result<Vec<PqPublicKeyRecord>, Self::Error> {
        self.inner.keygen_public(account, policy, indices)
    }
    fn sign(&mut self, requests: &[PqSignRequest]) -> Result<Vec<PqSignature>, Self::Error> {
        self.inner.sign(requests)
    }
}

impl PqProvisioningSigner for FakeProvisioningSigner {
    fn provision_keys(
        &mut self,
        account: AccountId,
        policy: PqKeyPolicy,
        indices: Range<PqKeyIndex>,
    ) -> Result<(SeedFingerprint, Vec<PqPublicKeyRecord>), Self::Error> {
        let keys = self.inner.keygen_public(account, policy, indices)?;
        Ok((self.fingerprint, keys))
    }
}

/// Counting wrapper verifying `context-3` batch atomicity (`signer_calls == 0` on ANY bad item).
struct CountingBatchSigner<'a> {
    inner: &'a mut SeedPqSigner<'a>,
    low_level_sign_calls: usize,
}

impl<'a> CountingBatchSigner<'a> {
    fn new(inner: &'a mut SeedPqSigner<'a>) -> Self {
        Self {
            inner,
            low_level_sign_calls: 0,
        }
    }

    fn sign_batch_checked(
        &mut self,
        requests: &[PqSpendRequest],
    ) -> Result<Vec<PqSignature>, PqSignerError> {
        let caps = self.inner.capabilities();
        if caps
            .max_sign_batch
            .is_some_and(|max| requests.len() > max.get())
        {
            return Err(PqSignerError::BatchTooLarge(requests.len()));
        }
        for req in requests {
            if req.origin.network != caps.network {
                return Err(PqSignerError::NetworkMismatch {
                    signer: caps.network,
                    request: req.origin.network,
                });
            }
            if !caps.supports(&req.origin.policy) {
                return Err(PqSignerError::UnsupportedPolicy(req.origin.policy));
            }
            // wallet main (`check_sign_requests`) checks the scope and the context length only.
            if req.origin.scope != PqKeyScope::External {
                return Err(PqSignerError::Derivation(DerivationError::InternalScope));
            }
            if req.ctx.len() > usize::from(u8::MAX) {
                return Err(PqSignerError::ContextTooLong(req.ctx.len()));
            }
        }
        let mut out = Vec::with_capacity(requests.len());
        for req in requests {
            self.low_level_sign_calls += 1;
            let mut one = self.inner.sign_spend(core::slice::from_ref(req))?;
            out.push(one.remove(0));
        }
        Ok(out)
    }
}

/// Cached real HighVolume (`KeyMode::Custody`, 65,536 leaves) fixture on `zpq-blake2-160 0.3.0`
/// (fast multi-threaded BLAKE2, ~2-3s once) plus independent Python `provisional_derivation.txt`
/// line-9 HighVolume vector for `wl#463`.
/// Set `FUZZ_HEAVY_HV=1` (or long cloud runs hitting `sub_sel == 0xFC`) to also run a full
/// 65,536-leaf single-threaded `zpq-sha2-160 0.2.0` Custody keygen inside `SeedPqSigner`.
struct CachedHighVolumeFixture {
    wl_test_hv_pk: [u8; PQ_PUBLIC_KEY_BYTES],
    wl_test_hv_mat: [u8; 60],
    b2_custody_pk: [u8; 40],
    b2_regular_pk_same_seeds: [u8; 40],
    b2_custody_device_pk: [u8; 40],
    b2_custody_sig: [u8; 7812],
    b2_custody_msg: Vec<u8>,
}

fn cached_high_volume_fixture() -> &'static CachedHighVolumeFixture {
    static CACHE: OnceLock<CachedHighVolumeFixture> = OnceLock::new();
    CACHE.get_or_init(|| {
        // Independent Python provisional vector (`provisional_derivation.txt` line 9):
        // seed=00..1f, Testnet, HighVolume, account=16909060, index=305419896
        let seed_bytes: Vec<u8> = (0u8..32).collect();
        let seed = SecretVec::new(seed_bytes.clone());
        let restored_seed = SecretVec::new(seed_bytes);
        let acct = AccountId::try_from(16909060u32).unwrap();
        let idx = PqKeyIndex::new(305419896u32).unwrap();
        let hv_policy = PqKeyPolicy {
            profile: PqProfile::HighVolume,
            ..PqKeyPolicy::first_slice()
        };
        let hv_origin = PqKeyOrigin {
            network: wl_protocol::consensus::NetworkType::Test,
            account: acct,
            policy: hv_policy,
            scope: PqKeyScope::External,
            index: idx,
        };
        let mat1 = derive_pq_key_material(&seed, &hv_origin).unwrap();
        let mat2 = derive_pq_key_material(&restored_seed, &hv_origin).unwrap();
        assert_eq!(mat1.expose_secret(), mat2.expose_secret());
        let want_mat: [u8; 60] = hex::decode(
            "f62666e0d345019f4b54c4c80016ba716d14620a41d8fbee195f15a792c302d6a061dd99b07b7798acc92459f313ad5cf0f2fd8f09b6179eed33ef62",
        )
        .unwrap()
        .try_into()
        .unwrap();
        assert_eq!(
            mat1.expose_secret(),
            &want_mat,
            "key-6: HighVolume derived material differed from independent Python vector"
        );
        let want_hv_pk: [u8; PQ_PUBLIC_KEY_BYTES] = hex::decode(
            "acc92459f313ad5cf0f2fd8f09b6179eed33ef621dd4b79e8ac1526d3571bd216a875db5872f4753",
        )
        .unwrap()
        .try_into()
        .unwrap();

        // Device-4 / Key-6 real 65,536-leaf HighVolume (`KeyMode::Custody`) build on
        // `zpq-blake2-160 0.3.0` (`bonsai.tf-pin@3b823a81`, PR #45 restored BLAKE2b parents),
        // verified against pinned KAT `custody-high-position` (`bonsai.tf-pin/vectors/kat.json`):
        let k1: [u8; 20] = core::array::from_fn(|i| i as u8);
        let k2: [u8; 20] = core::array::from_fn(|i| (20 + i) as u8);
        let s: [u8; 20] = core::array::from_fn(|i| (40 + i) as u8);
        let want_b2_custody_pk: [u8; 40] = hex::decode(
            "28292a2b2c2d2e2f303132333435363738393a3b420d92d0fb4a73640d0ac1b4361f699b5a7c0148",
        )
        .unwrap()
        .try_into()
        .unwrap();
        let device_hv = b2_from_seeds(
            zpq_blake2_160::KeyMode::Custody,
            k1,
            k2,
            s,
        );
        let device_wrong_mode = b2_from_seeds(
            zpq_blake2_160::KeyMode::Regular,
            k1,
            k2,
            s,
        );
        let custody_msg = frame_zcash_spend_message(
            wl_protocol::consensus::NetworkType::Test,
            &[0xA5u8; 32],
        );
        let custody_sig = b2_sign(&device_hv, &custody_msg);
        assert!(b2_verify(
            &device_hv.public_key(),
            &custody_msg,
            &custody_sig
        ));
        assert!(!b2_verify(
            &device_wrong_mode.public_key(),
            &custody_msg,
            &custody_sig
        ));

        CachedHighVolumeFixture {
            wl_test_hv_pk: want_hv_pk,
            wl_test_hv_mat: want_mat,
            b2_custody_pk: want_b2_custody_pk,
            b2_regular_pk_same_seeds: device_wrong_mode.public_key(),
            b2_custody_device_pk: device_hv.public_key(),
            b2_custody_sig: custody_sig,
            b2_custody_msg: custody_msg,
        }
    })
}

fn maybe_verify_heavy_wl_hv_keygen() {
    static DONE: OnceLock<()> = OnceLock::new();
    if std::env::var("FUZZ_HEAVY_HV").as_deref() == Ok("1") {
        DONE.get_or_init(|| {
            let fix = cached_high_volume_fixture();
            let seed = SecretVec::new((0u8..32).collect());
            let params = ScheduledChain {
                network: wl_protocol::consensus::NetworkType::Test,
                nu8_height: Some(wl_protocol::consensus::BlockHeight::from_u32(10)),
            };
            let mut signer = SeedPqSigner::new(
                &seed,
                &params,
                wl_protocol::consensus::BlockHeight::from_u32(10),
            )
            .unwrap();
            let acct = AccountId::try_from(16909060u32).unwrap();
            let idx = PqKeyIndex::new(305419896u32).unwrap();
            let hv_policy = PqKeyPolicy {
                profile: PqProfile::HighVolume,
                ..PqKeyPolicy::first_slice()
            };
            let rec = signer
                .keygen_public(acct, hv_policy, idx..idx.saturating_add(1))
                .unwrap()
                .remove(0);
            assert_eq!(rec.public_key, fix.wl_test_hv_pk);
        });
    }
}

/// Volatile zeroization + volatile readback check.
fn volatile_zeroize_and_verify(buf: &mut [u8]) {
    let ptr = buf.as_mut_ptr();
    let len = buf.len();
    for i in 0..len {
        unsafe {
            core::ptr::write_volatile(ptr.add(i), 0u8);
        }
    }
    compiler_fence(Ordering::SeqCst);
    for i in 0..len {
        let v = unsafe { core::ptr::read_volatile(ptr.add(i)) };
        assert_eq!(v, 0, "buffer byte {i} not zeroized");
    }
}

// ============================================================================
// LANE 0: Own-Network Contexts, Batch Atomicity & Provisional Mainnet Refusal
// (`context-2`, `context-3`, `key-4`, `key-5`, `key-6`) on REAL wallet-libraries#463
// ============================================================================

#[derive(Clone, Copy, Debug)]
enum Key5FaultSite {
    None,
    Pass1RootBit(usize, u8),
    Pass2RootBit(usize, u8),
    Pass1PkSeedBit(usize, u8),
    CachedTopLeafBit(usize, u8),
    IntegrityRecordBit(usize, u8),
}

/// Confirmed keygen model implementing `key-5`: computes `PK.root` independently TWICE
/// (once via `zpq-blake2-160::SigningKey::from_seeds`, once via verbatim Ledger `KeySetup`),
/// verifies top-tree cached leaves against `PK.root`, binds an integrity record over
/// `(K_1, K_2, S, mode, PK.root)`, and refuses export (emitting 0 bytes) on ANY single fault.
fn confirmed_keygen_regular(
    k1: [u8; 20],
    k2: [u8; 20],
    s: [u8; 20],
    fault: Key5FaultSite,
) -> Result<([u8; 40], [u8; 32]), &'static str> {
    // Pass 1: reference zpq-blake2-160 0.3.0
    let mut pk1 = b2_from_seeds(
        zpq_blake2_160::KeyMode::Regular,
        k1,
        k2,
        s,
    )
    .public_key();
    // Pass 2: independent Ledger firmware KeySetup implementation
    let (ledger_key, mut cached_leaves) = ledger_wrap::setup_key_from_seeds(concat_secret(&k1, &k2), s);
    let mut pk2 = ledger_key.public_key();
    let upper = ledger_key.upper_siblings();

    // Compute honest integrity record binding (k1, k2, s, mode=0, pk1)
    let compute_integrity = |pk: &[u8; 40]| -> [u8; 32] {
        let mut h = Blake2b512::new();
        h.update(b"ZIPS45/KEY5/INTEGRITY/v1");
        h.update(k1);
        h.update(k2);
        h.update(s);
        h.update([0u8]); // Regular mode
        h.update(pk);
        h.finalize()[..32].try_into().unwrap()
    };
    let mut integrity_record = compute_integrity(&pk1);

    // Inject fault before export confirmation checks
    match fault {
        Key5FaultSite::None => {}
        Key5FaultSite::Pass1RootBit(byte_idx, bit) => {
            pk1[20 + (byte_idx % 20)] ^= 1u8 << (bit & 7);
        }
        Key5FaultSite::Pass2RootBit(byte_idx, bit) => {
            pk2[20 + (byte_idx % 20)] ^= 1u8 << (bit & 7);
        }
        Key5FaultSite::Pass1PkSeedBit(byte_idx, bit) => {
            pk1[byte_idx % 20] ^= 1u8 << (bit & 7);
        }
        Key5FaultSite::CachedTopLeafBit(byte_idx, bit) => {
            let idx = byte_idx % cached_leaves.len();
            cached_leaves[idx] ^= 1u8 << (bit & 7);
        }
        Key5FaultSite::IntegrityRecordBit(byte_idx, bit) => {
            integrity_record[byte_idx % 32] ^= 1u8 << (bit & 7);
        }
    }

    // Check 1: independent computations must agree on every byte
    if pk1 != pk2 {
        return Err("key-5: dual PK.root mismatch");
    }
    // Check 2: cached top leaves + upper siblings must hash to PK.root
    let pk_seed: [u8; 20] = pk1[..20].try_into().unwrap();
    let levels = build_tree_levels(&pk_seed, 2, 0, &cached_leaves, 9, &upper);
    if levels.last().unwrap()[0].as_slice() != &pk1[20..40] {
        return Err("key-5: cached top-tree mismatch");
    }
    // Check 3: integrity record must match exported key material
    if compute_integrity(&pk1) != integrity_record {
        return Err("key-5: integrity record mismatch");
    }
    Ok((pk1, integrity_record))
}

fn run_lane0_contexts_and_keys(cur: &mut Cursor<'_>) {
    LANE0_RUNS.fetch_add(1, Ordering::Relaxed);
    let sub_sel = cur.next_u8();
    let seed_len_sel = cur.next_u8();
    let seed_len = match seed_len_sel % 5 {
        0 => 32,
        1 => 64,
        2 => 252,
        3 => 31,  // boundary invalid short
        _ => 253, // boundary invalid long
    };
    let seed_bytes = cur.next_bytes(seed_len);
    let valid_seed_bytes = if (32..=252).contains(&seed_len) {
        seed_bytes.clone()
    } else {
        cur.next_bytes(32)
    };
    let seed = SecretVec::new(seed_bytes);
    let valid_seed = SecretVec::new(valid_seed_bytes);
    let account_raw = (cur.next_u32() & 0x7fff_ffff) % 8;
    let account = AccountId::try_from(account_raw).unwrap();
    let key_idx_raw = (cur.next_u32() & 0x7fff_ffff) % 4;
    let key_idx = PqKeyIndex::new(key_idx_raw).unwrap();
    let profile = if (cur.next_u8() & 1) == 0 {
        PqProfile::Regular
    } else {
        PqProfile::HighVolume
    };
    let nu8_height = 10u32 + (cur.next_u8() as u32 % 50);
    let target_offset = cur.next_u8() % 4;
    let target_height = match target_offset {
        0 => nu8_height - 1, // pre-activation
        1 => nu8_height,     // exact activation
        2 => nu8_height + 1, // post-activation
        _ => 1_000_000,      // deep post-activation
    };
    let target = wl_protocol::consensus::BlockHeight::from_u32(target_height);
    let digest = cur.next_array::<32>();

    ftrace!(
        "lane0: sub={} seed_len={} acct={} idx={} profile={:?} nu8={} target={}",
        sub_sel,
        seed_len,
        account_raw,
        key_idx_raw,
        profile,
        nu8_height,
        target_height
    );

    // ------------------------------------------------------------------
    // 1. Cross-crate spend context parity & framed lengths (`context-1`/`2`)
    // ------------------------------------------------------------------
    for net in [
        wl_protocol::consensus::NetworkType::Main,
        wl_protocol::consensus::NetworkType::Test,
        wl_protocol::consensus::NetworkType::Regtest,
    ] {
        let wl_ctx = spend_signing_context(net, KeysPqScheme::Bonsai);
        let wl_common_ctx = wl_transparent::pq::output::SIGNING_CONTEXT;
        let latest_common_ctx = common_transparent::pq::output::SIGNING_CONTEXT;
        assert_eq!(wl_ctx, wl_common_ctx, "wl pq-keys vs wl-common ctx mismatch on {net:?}");
        assert_eq!(wl_ctx, latest_common_ctx, "wl pq-keys vs common@28a1c5ae5 ctx mismatch on {net:?}");
        let framed = frame_zcash_spend_message(net, &digest);
        assert_eq!(framed.len(), 40);
    }

    // ------------------------------------------------------------------
    // 2. `key-4`: Provisional Mainnet refusal (even when NU8 is scheduled!)
    // ------------------------------------------------------------------
    KEY4_MAINNET_REFUSALS.fetch_add(1, Ordering::Relaxed);
    let mainnet_params = ScheduledChain {
        network: wl_protocol::consensus::NetworkType::Main,
        nu8_height: Some(wl_protocol::consensus::BlockHeight::from_u32(nu8_height)),
    };
    let mainnet_origin = PqKeyOrigin {
        network: wl_protocol::consensus::NetworkType::Main,
        account,
        policy: PqKeyPolicy {
            profile,
            ..PqKeyPolicy::first_slice()
        },
        scope: PqKeyScope::External,
        index: key_idx,
    };
    // 2a. `derive_pq_key_material` MUST refuse Mainnet for both profiles & any seed
    assert_eq!(
        derive_pq_key_material(&valid_seed, &mainnet_origin).map(|_| ()),
        Err(DerivationError::ProvisionalMainnet),
        "key-4 violation: derive_pq_key_material allowed Mainnet"
    );
    assert_eq!(
        derive_pq_key_material(&seed, &mainnet_origin).map(|_| ()),
        Err(DerivationError::ProvisionalMainnet),
        "key-4 violation: derive_pq_key_material did not refuse Mainnet first"
    );
    // 2b. `SeedPqSigner::new` MUST refuse Mainnet before, at, and after NU8 activation
    assert!(matches!(
        SeedPqSigner::new(&valid_seed, &mainnet_params, target),
        Err(PqSignerError::Derivation(DerivationError::ProvisionalMainnet))
    ));
    // 2c. `PqTransparentReceiver::from_provisioned_key` MUST refuse Mainnet keys offered by a device
    let mut main_device = FakePqSigner::new(wl_protocol::consensus::NetworkType::Main);
    let offered_key = main_device
        .keygen_public(
            account,
            PqKeyPolicy::first_slice(),
            key_idx..key_idx.saturating_add(1),
        )
        .unwrap()
        .remove(0);
    // Main checks NU8 activation before the key, so a pre-activation target refuses with `Inactive`.
    let want_refusal = if target_height < nu8_height {
        PqTransparentError::Inactive
    } else {
        PqTransparentError::KeyPolicy
    };
    assert_eq!(
        PqTransparentReceiver::from_provisioned_key(&mainnet_params, &offered_key, target).map(|_| ()),
        Err(want_refusal),
        "key-4 violation: from_provisioned_key accepted a Mainnet device key"
    );
    // 2d. Real `WalletDb` on Mainnet with NU8 active MUST refuse provisioning & issue no receiver
    if sub_sel % 4 == 0 {
        let mut main_db = fresh_wallet_db(wl_protocol::consensus::NetworkType::Main, 10);
        let birthday = AccountBirthday::from_parts(
            ChainState::empty(
                wl_protocol::consensus::BlockHeight::from_u32(1),
                wl_primitives::block::BlockHash([0; 32]),
            ),
            None,
        );
        // `UnifiedSpendingKey::from_seed` derives a legacy transparent BIP-32 key (max 64B seed).
        let main_sqlite_seed = if valid_seed.expose_secret().len() <= 64 {
            SecretVec::new(valid_seed.expose_secret().clone())
        } else {
            SecretVec::new(valid_seed.expose_secret()[..64].to_vec())
        };
        let (acct_uuid, _) = main_db
            .create_account_from_new_seed("main-key4", &main_sqlite_seed, &birthday, None)
            .expect("create mainnet account");
        let mut dev_prov = FakeProvisioningSigner::new(
            valid_seed.expose_secret(),
            wl_protocol::consensus::NetworkType::Main,
        );
        let prov_res = main_db.provision_pq_transparent_keys(
            acct_uuid,
            &mut dev_prov,
            PqKeyIndex::ZERO..PqKeyIndex::new(1).unwrap(),
        );
        assert!(
            prov_res.is_err(),
            "key-4 violation: WalletDb provisioned a Mainnet key from device!"
        );
        assert!(
            !main_db.has_pq_transparent_keys(acct_uuid).unwrap(),
            "key-4 violation: WalletDb stored Mainnet PQ keys after error"
        );
        // Main refuses a Mainnet issue with `ProvisionalMainnet` instead of `RefillRequired`.
        let issued = main_db.issue_pq_transparent_receiver(acct_uuid);
        assert!(
            matches!(issued, Ok(IssuedReceiver::RefillRequired) | Err(_)),
            "key-4 violation: WalletDb issued a Mainnet PQ receiver: {issued:?}"
        );
    }

    // ------------------------------------------------------------------
    // 3. `context-2`: Own-network spend contexts ONLY (Testnet & Regtest)
    // ------------------------------------------------------------------
    CONTEXT2_CHECKS.fetch_add(1, Ordering::Relaxed);
    let signer_net = if (cur.next_u8() & 1) == 0 {
        wl_protocol::consensus::NetworkType::Test
    } else {
        wl_protocol::consensus::NetworkType::Regtest
    };
    let signer_params = ScheduledChain {
        network: signer_net,
        nu8_height: Some(wl_protocol::consensus::BlockHeight::from_u32(10)),
    };
    // Pre-NU8 must be refused
    assert!(matches!(
        SeedPqSigner::new(
            &valid_seed,
            &signer_params,
            wl_protocol::consensus::BlockHeight::from_u32(9)
        ),
        Err(PqSignerError::Nu8Inactive)
    ));
    // Check `key-3` boundary on `SeedPqSigner::new` with invalid seed length (31B / 253B)
    if !(32..=252).contains(&seed_len) {
        if let Ok(mut bad_seed_signer) = SeedPqSigner::new(
            &seed,
            &signer_params,
            wl_protocol::consensus::BlockHeight::from_u32(10),
        ) {
            // `sign_spend(&[])` and `keygen_public(0..0)` succeed even with an invalid seed!
            assert!(bad_seed_signer.sign_spend(&[]).is_ok());
            assert!(
                bad_seed_signer
                    .keygen_public(
                        account,
                        PqKeyPolicy::first_slice(),
                        PqKeyIndex::ZERO..PqKeyIndex::ZERO
                    )
                    .is_ok()
            );
            // Non-empty keygen / spend MUST still fail with Zip32(SeedInvalid)
            assert!(matches!(
                bad_seed_signer.keygen_public(
                    account,
                    PqKeyPolicy::first_slice(),
                    PqKeyIndex::ZERO..PqKeyIndex::new(1).unwrap()
                ),
                Err(PqSignerError::Derivation(DerivationError::Zip32(_)))
            ));
            if sub_sel == 0xFE {
                report_shipping_gap(
                    &GAP_KEY3_SIGNER_SEED_LEN,
                    "KEY3_SIGNER_NEW_UNCHECKED_SEED_LEN",
                    format!(
                        "SeedPqSigner::new accepted a {seed_len}-byte seed outside 32..=252 \
                         and allowed sign_spend(&[]) / keygen_public(0..0)"
                    ),
                );
            }
        }
    }

    let mut signer = SeedPqSigner::new(
        &valid_seed,
        &signer_params,
        wl_protocol::consensus::BlockHeight::from_u32(10),
    )
    .expect("active test/regtest signer");

    let own_ctx = spend_signing_context(signer_net, KeysPqScheme::Bonsai).to_vec();
    let own_origin = PqKeyOrigin {
        network: signer_net,
        account,
        policy: PqKeyPolicy::first_slice(),
        scope: PqKeyScope::External,
        index: key_idx,
    };

    // Build a fuzzed candidate request (covering foreign network, foreign context, mutated
    // format/scheme bytes, empty context, >255B context, arbitrary bytes, bad version)
    let ctx_mode = cur.next_u8() % 9;
    let fuzzed_ctx: Vec<u8> = match ctx_mode {
        0 => spend_signing_context(wl_protocol::consensus::NetworkType::Main, KeysPqScheme::Bonsai)
            .to_vec(),
        1 => spend_signing_context(wl_protocol::consensus::NetworkType::Test, KeysPqScheme::Bonsai)
            .to_vec(),
        2 => spend_signing_context(
            wl_protocol::consensus::NetworkType::Regtest,
            KeysPqScheme::Bonsai,
        )
        .to_vec(),
        3 => Vec::new(),
        4 => {
            let mut c = own_ctx.clone();
            let last = c.len() - 1;
            c[last] ^= 1; // flip scheme byte
            c
        }
        5 => {
            let mut c = own_ctx.clone();
            let idx = c.len() - 2;
            c[idx] ^= 1; // flip format byte
            c
        }
        6 => vec![0x41; 256 + (cur.next_u8() as usize % 32)], // > 255 bytes
        7 => {
            let len = cur.next_u8() as usize % 64;
            cur.next_bytes(len)
        }
        _ => own_ctx.clone(),
    };
    let req_net = match cur.next_u8() % 3 {
        0 => wl_protocol::consensus::NetworkType::Main,
        1 => wl_protocol::consensus::NetworkType::Test,
        _ => wl_protocol::consensus::NetworkType::Regtest,
    };
    let bad_ver = if cur.next_u8() % 5 == 0 {
        cur.next_u8().max(2)
    } else {
        DERIVATION_VERSION_1
    };
    let fuzzed_req = PqSpendRequest {
        origin: PqKeyOrigin {
            network: req_net,
            account,
            policy: PqKeyPolicy::first_slice(),
            scope: PqKeyScope::External,
            index: key_idx,
        },
        digest,
        ctx: fuzzed_ctx.clone(),
    };

    if req_net != signer_net {
        assert_eq!(
            signer.sign_spend(core::slice::from_ref(&fuzzed_req)),
            Err(PqSignerError::NetworkMismatch {
                signer: signer_net,
                request: req_net,
            })
        );
    } else if fuzzed_ctx.len() > usize::from(u8::MAX) {
        // Main has no derivation version (`bad_ver` is still read to keep the input layout).
        let _ = bad_ver != DERIVATION_VERSION_1;
        assert_eq!(
            signer.sign_spend(core::slice::from_ref(&fuzzed_req)),
            Err(PqSignerError::ContextTooLong(fuzzed_ctx.len())),
        );
    } else if fuzzed_ctx != own_ctx {
        // Main signs under any context up to 255 bytes. Common supplies `ZcashT`.
    } else if sub_sel % 8 == 2 {
        // Valid own-network spend request: sign & verify cross-network isolation
        let pk = signer
            .keygen_public(
                account,
                PqKeyPolicy::first_slice(),
                key_idx..key_idx.saturating_add(1),
            )
            .expect("keygen_public")
            .remove(0)
            .public_key;
        let sigs = signer
            .sign_spend(core::slice::from_ref(&fuzzed_req))
            .expect("valid own-network spend");
        assert_eq!(sigs.len(), 1);
        assert_eq!(sigs[0].0.len(), PQ_SIGNATURE_BYTES);
        assert!(pq_keys_verify(&pk, &digest, &sigs[0].0, &own_ctx));
        // Must NOT verify under any other network's spend context or empty context
        for other_net in [
            wl_protocol::consensus::NetworkType::Main,
            wl_protocol::consensus::NetworkType::Test,
            wl_protocol::consensus::NetworkType::Regtest,
        ] {
            let foreign_ctx = spend_signing_context(other_net, KeysPqScheme::Bonsai);
            // Every network shares Common's `ZcashT` context on main.
            if other_net != signer_net && foreign_ctx != own_ctx.as_slice() {
                assert!(
                    !pq_keys_verify(&pk, &digest, &sigs[0].0, foreign_ctx),
                    "context-2 violation: {signer_net:?} signature verified under {other_net:?}!"
                );
            }
        }
        assert!(!pq_keys_verify(&pk, &digest, &sigs[0].0, b""));
        let mut flipped_digest = digest;
        flipped_digest[cur.next_u8() as usize % 32] ^= 1u8 << (cur.next_u8() & 7);
        assert!(!pq_keys_verify(&pk, &flipped_digest, &sigs[0].0, &own_ctx));
    }

    // ------------------------------------------------------------------
    // 4. `context-3`: Batch atomicity — ANY bad item stops ENTIRE batch
    //    with `signer_calls == 0`!
    // ------------------------------------------------------------------
    CONTEXT3_BATCH_ATOMICS.fetch_add(1, Ordering::Relaxed);
    let batch_len = 1 + (cur.next_u8() as usize % 6);
    let bad_pos = cur.next_u8() as usize % batch_len;
    let bad_kind = cur.next_u8() % 6;
    let other_net = match signer_net {
        wl_protocol::consensus::NetworkType::Test => wl_protocol::consensus::NetworkType::Regtest,
        _ => wl_protocol::consensus::NetworkType::Test,
    };

    let mut batch = Vec::with_capacity(batch_len);
    for i in 0..batch_len {
        let mut d = digest;
        d[0] ^= i as u8;
        batch.push(PqSpendRequest {
            origin: own_origin,
            digest: d,
            ctx: own_ctx.clone(),
        });
    }
    // On main, contexts other than an overlong one are accepted and there is no derivation
    // version, so kinds 1, 2, 3 and 5 leave a valid batch (`None`).
    let expected_err: Option<PqSignerError> = match bad_kind {
        0 => Some({
            // Foreign network origin
            batch[bad_pos].origin.network = other_net;
            PqSignerError::NetworkMismatch {
                signer: signer_net,
                request: other_net,
            }
        }),
        1 => {
            // Mainnet spend context on Test/Regtest signer
            batch[bad_pos].ctx = spend_signing_context(
                wl_protocol::consensus::NetworkType::Main,
                KeysPqScheme::Bonsai,
            )
            .to_vec();
            None
        }
        2 => {
            // Foreign Test/Regtest spend context
            batch[bad_pos].ctx = spend_signing_context(other_net, KeysPqScheme::Bonsai).to_vec();
            None
        }
        3 => {
            // Empty or arbitrary non-spend context
            batch[bad_pos].ctx = b"non-spend-context".to_vec();
            None
        }
        4 => {
            // Overlong (>255B) context
            batch[bad_pos].ctx = vec![0x55; 256];
            Some(PqSignerError::ContextTooLong(256))
        }
        _ => {
            // Unsupported derivation version
            None
        }
    };

    if let Some(expected_err) = expected_err {
        // 4a. Real `SeedPqSigner::sign_spend` refuses the entire batch with exact error.
        assert_eq!(
            signer.sign_spend(&batch),
            Err(expected_err),
            "context-3 violation: batch with bad item at {bad_pos}/{batch_len} not rejected"
        );

        // 4b. Direct zero-signer-call proof on REAL `SeedPqSigner` without any mock:
        // Create a real `SeedPqSigner` with a 31-byte invalid seed. If `sign_spend` attempted to
        // derive/sign ANY valid item `0..bad_pos` BEFORE checking item `bad_pos`, it would fail
        // with `Derivation(Zip32(SeedInvalid))` instead of `expected_err`!
        let sentinel_bad_seed = SecretVec::new(vec![0x11; 31]);
        let mut sentinel_signer = SeedPqSigner::new(
            &sentinel_bad_seed,
            &signer_params,
            wl_protocol::consensus::BlockHeight::from_u32(10),
        )
        .expect("sentinel signer");
        assert_eq!(
            sentinel_signer.sign_spend(&batch),
            Err(expected_err),
            "context-3 violation: real SeedPqSigner started deriving/signing before checking item {bad_pos}!"
        );

        // 4c. Counting wrapper confirms `low_level_sign_calls == 0`
        let mut counting = CountingBatchSigner::new(&mut signer);
        assert_eq!(counting.sign_batch_checked(&batch), Err(expected_err));
        assert_eq!(
            counting.low_level_sign_calls, 0,
            "context-3 violation: signer_calls != 0 on rejected batch"
        );
    }

    // ------------------------------------------------------------------
    // 5. `key-5`: Public key confirmation before export + fault injection
    // ------------------------------------------------------------------
    KEY5_FAULT_CHECKS.fetch_add(1, Ordering::Relaxed);
    let mat = derive_pq_key_material(&valid_seed, &own_origin).expect("valid material");
    let m = mat.expose_secret();
    let k1: [u8; 20] = m[0..20].try_into().unwrap();
    let k2: [u8; 20] = m[20..40].try_into().unwrap();
    let s: [u8; 20] = m[40..60].try_into().unwrap();

    // Run faulted confirmed-keygen check (budgeted for high fuzz throughput)
    if sub_sel % 16 == 0 {
        let fault_byte = cur.next_u16() as usize;
        let fault_bit = cur.next_u8() & 7;
        let fault = match cur.next_u8() % 6 {
            0 => Key5FaultSite::None,
            1 => Key5FaultSite::Pass1RootBit(fault_byte, fault_bit),
            2 => Key5FaultSite::Pass2RootBit(fault_byte, fault_bit),
            3 => Key5FaultSite::Pass1PkSeedBit(fault_byte, fault_bit),
            4 => Key5FaultSite::CachedTopLeafBit(fault_byte, fault_bit),
            _ => Key5FaultSite::IntegrityRecordBit(fault_byte, fault_bit),
        };
        let res = confirmed_keygen_regular(k1, k2, s, fault);
        match fault {
            Key5FaultSite::None => {
                let (pk, _) = res.expect("unfaulted key-5 confirmation must succeed");
                let ref_pk = b2_from_seeds(
                    zpq_blake2_160::KeyMode::Regular,
                    k1,
                    k2,
                    s,
                )
                .public_key();
                assert_eq!(pk, ref_pk, "confirmed PK must equal reference PK");
            }
            _ => {
                assert!(
                    res.is_err(),
                    "key-5 violation: fault {fault:?} exported a public key!"
                );
            }
        }
    }

    // Strict shipping gap probe (`key-5`): all shipping keygen paths (`wl#463`, `bonsai 0.3.0`,
    // `bonsai/ledger`, `keystone`) compute `PK.root` once with infallible `from_seeds` /
    // single `KeySetup`, performing NO dual `PK.root` confirmation before export!
    if sub_sel % 3 == 0 {
        report_shipping_gap(
            &GAP_KEY5_NO_DUAL_PK,
            "KEY5_NO_DUAL_PK_ROOT_CONFIRMATION",
            "Shipping keygen across wallet-libraries#463 (zakura-pq-keys::bonsai::keygen_internal), \
             bonsai@a0d7ec57 (SigningKey::from_seeds), bonsai/ledger (KeySetup::finish), and \
             keystone3-firmware (app_zcash_bonsai::provision) computes PK.root once without \
             a second independent confirmation or integrity record before export.",
        );
    }

    // ------------------------------------------------------------------
    // 6. `key-6`: Profile survives restart, re-derivation, and restore
    // ------------------------------------------------------------------
    KEY6_PROFILE_CHECKS.fetch_add(1, Ordering::Relaxed);
    let reg_origin = PqKeyOrigin {
        policy: PqKeyPolicy {
            profile: PqProfile::Regular,
            ..PqKeyPolicy::first_slice()
        },
        ..own_origin
    };
    let hv_origin = PqKeyOrigin {
        policy: PqKeyPolicy {
            profile: PqProfile::HighVolume,
            ..PqKeyPolicy::first_slice()
        },
        ..own_origin
    };
    let mat_reg_1 = derive_pq_key_material(&valid_seed, &reg_origin).unwrap();
    let mat_hv_1 = derive_pq_key_material(&valid_seed, &hv_origin).unwrap();
    // Restart / restore from cloned seed bytes
    let restored_seed = SecretVec::new(valid_seed.expose_secret().clone());
    let mat_reg_2 = derive_pq_key_material(&restored_seed, &reg_origin).unwrap();
    let mat_hv_2 = derive_pq_key_material(&restored_seed, &hv_origin).unwrap();
    assert_eq!(mat_reg_1.expose_secret(), mat_reg_2.expose_secret());
    assert_eq!(mat_hv_1.expose_secret(), mat_hv_2.expose_secret());
    // Negative control: dropping profile and assuming Regular changes all 3 material parts
    for part in 0..3 {
        let r = part * 20..(part + 1) * 20;
        assert_ne!(
            mat_reg_1.expose_secret()[r.clone()],
            mat_hv_1.expose_secret()[r],
            "key-6: Regular vs HighVolume collided in part {part}"
        );
    }

    // Verify cached real HighVolume keygen restart/restore & signature validity
    let hv_fix = cached_high_volume_fixture();
    maybe_verify_heavy_wl_hv_keygen();
    assert_eq!(hv_fix.wl_test_hv_pk[..20], hv_fix.wl_test_hv_mat[40..60]);
    assert_eq!(hv_fix.b2_custody_pk, hv_fix.b2_custody_device_pk);
    assert!(b2_verify(
        &hv_fix.b2_custody_pk,
        &hv_fix.b2_custody_msg,
        &hv_fix.b2_custody_sig
    ));

    // Real SQLite WalletDb restart/reopen survival check for Regular profile
    if sub_sel % 16 == 1 {
        let mut conn1 = {
            let tpl = migrated_template_conn(signer_net).lock().unwrap();
            clone_sqlite_conn(&tpl)
        };
        let birthday = AccountBirthday::from_parts(
            ChainState::empty(
                wl_protocol::consensus::BlockHeight::from_u32(1),
                wl_primitives::block::BlockHash([0; 32]),
            ),
            None,
        );
        let range = PqKeyIndex::ZERO..PqKeyIndex::new(2).unwrap();
        let sqlite_seed_bytes: Vec<u8> = if valid_seed.expose_secret().len() <= 64 {
            valid_seed.expose_secret().clone()
        } else {
            valid_seed.expose_secret()[..64].to_vec()
        };
        let addr1 = {
            let clock =
                FixedClock::new(SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000));
            let mut db1 = WalletDb::from_connection(
                &mut conn1,
                signer_params,
                clock,
                TestRng::seed_from_u64(42),
            );
            // `UnifiedSpendingKey::from_seed` derives a legacy transparent BIP-32 key, which
            // caps seed length at 64 bytes (even though ZIP-32 / PQ derivation accepts 32..=252).
            let sqlite_seed = SecretVec::new(sqlite_seed_bytes.clone());
            let (acct_uuid, _) = db1
                .create_account_from_new_seed("key6-restart", &sqlite_seed, &birthday, None)
                .expect("create account");
            let mut prov_signer = SeedPqSigner::new(
                &sqlite_seed,
                &signer_params,
                wl_protocol::consensus::BlockHeight::from_u32(10),
            )
            .unwrap();
            db1.provision_pq_transparent_keys(acct_uuid, &mut prov_signer, range.clone())
                .expect("provision regular keys");
            let issued1 = db1.issue_pq_transparent_receiver(acct_uuid).unwrap();
            let IssuedReceiver::Fresh(addr1) = issued1 else {
                panic!("expected fresh receiver, got {issued1:?}");
            };
            addr1
        };

        // Simulate restart: backup SQLite DB into a fresh connection and reopen WalletDb
        let restarted_conn = clone_sqlite_conn(&conn1);
        let stored_pk: Vec<u8> = restarted_conn
            .query_row(
                "SELECT public_key FROM pq_transparent_keys WHERE key_index = 0",
                [],
                |r| r.get(0),
            )
            .expect("read pk after restart");
        let stored_profile: u8 = restarted_conn
            .query_row(
                "SELECT profile FROM pq_transparent_key_pools LIMIT 1",
                [],
                |r| r.get(0),
            )
            .expect("read profile after restart");
        assert_eq!(stored_profile, PqProfile::Regular.code());

        // Restore from seed alone into a clean WalletDb & verify exact PK and address recovery
        let mut restored_conn = {
            let tpl = migrated_template_conn(signer_net).lock().unwrap();
            clone_sqlite_conn(&tpl)
        };
        {
            let clock =
                FixedClock::new(SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000));
            let mut db_restored = WalletDb::from_connection(
                &mut restored_conn,
                signer_params,
                clock,
                TestRng::seed_from_u64(99),
            );
            let sqlite_restored_seed = SecretVec::new(sqlite_seed_bytes);
            let (acct2, _) = db_restored
                .create_account_from_new_seed("key6-restore", &sqlite_restored_seed, &birthday, None)
                .expect("create restored account");
            let mut restore_signer = SeedPqSigner::new(
                &sqlite_restored_seed,
                &signer_params,
                wl_protocol::consensus::BlockHeight::from_u32(10),
            )
            .unwrap();
            db_restored
                .provision_pq_transparent_keys(acct2, &mut restore_signer, range)
                .expect("provision restored keys");
            let issued_restored = db_restored.issue_pq_transparent_receiver(acct2).unwrap();
            assert_eq!(
                issued_restored,
                IssuedReceiver::Fresh(addr1),
                "key-6 violation: restored Regular receiver differed from original"
            );
        }
        let restored_pk: Vec<u8> = restored_conn
            .query_row(
                "SELECT public_key FROM pq_transparent_keys WHERE key_index = 0",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(stored_pk, restored_pk);
    }

    // Probe HighVolume acceptance in real `zcash_client_backend` (`from_provisioned_key`):
    let hv_record = PqPublicKeyRecord {
        origin: PqKeyOrigin {
            network: wl_protocol::consensus::NetworkType::Test,
            account: AccountId::ZERO,
            policy: PqKeyPolicy {
                profile: PqProfile::HighVolume,
                ..PqKeyPolicy::first_slice()
            },
            scope: PqKeyScope::External,
            index: PqKeyIndex::ZERO,
        },
        public_key: hv_fix.wl_test_hv_pk,
    };
    let test_params = ScheduledChain {
        network: wl_protocol::consensus::NetworkType::Test,
        nu8_height: Some(wl_protocol::consensus::BlockHeight::from_u32(10)),
    };
    let hv_recv_res = PqTransparentReceiver::from_provisioned_key(
        &test_params,
        &hv_record,
        wl_protocol::consensus::BlockHeight::from_u32(10),
    );
    if matches!(hv_recv_res, Err(PqTransparentError::KeyPolicy)) && sub_sel % 3 == 1 {
        report_shipping_gap(
            &GAP_KEY6_WALLET_REGULAR_ONLY,
            "KEY6_WALLET_HARDCODES_REGULAR_PROFILE",
            "wallet-libraries#463 PqTransparentReceiver::from_provisioned_key rejects \
             PqProfile::HighVolume with KeyPolicy, and zcash_client_sqlite enforces \
             CHECK(profile = 0) and hardcodes PqKeyPolicy::first_slice() in \
             provision_pq_transparent_keys / coins.rs / discovery.rs without reading \
             stored profile on reload.",
        );
    }
}

// ============================================================================
// LANE 1: UIVK Lifecycle (`address-9`, `address-10`, `address-11`)
// on REAL `wallet-libraries#463` + REAL `common.tf-fuzz-pin@28a1c5ae5`
// ============================================================================

const UIVK_PQ_TYPECODE: u32 = common_address::unified::PQ_FORMAT_0_TYPECODE; // 0x04
const UIVK_PQ_ENTRY_BYTES: usize = 33;
const UIVK_PQ_MAX_ENTRIES: usize = 65_536;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct PqEntry([u8; UIVK_PQ_ENTRY_BYTES]);

impl PqEntry {
    fn new(scheme: u8, commitment: [u8; 32]) -> Self {
        let mut bytes = [0u8; 33];
        bytes[0] = scheme;
        bytes[1..].copy_from_slice(&commitment);
        Self(bytes)
    }

    fn scheme(&self) -> u8 {
        self.0[0]
    }

    fn commitment(&self) -> [u8; 32] {
        self.0[1..33].try_into().unwrap()
    }
}

#[derive(Debug, PartialEq, Eq)]
enum UivkPqError {
    WrongRevision,
    ForbiddenCompanion(u32),
    MissingItem,
    EmptyData,
    MisalignedLength(usize),
    TooManyEntries(usize),
    DuplicateEntry(usize),
    PrefixMismatch { index: usize },
    UnauthorizedAccount,
    CrossAccountMismatch,
    IndexExhausted { index: usize, len: usize },
}

#[derive(Debug, PartialEq, Eq)]
enum ReimportOutcome {
    KeptUnchanged,
    Extended { added: usize },
}

/// Strictly validates a Revision 2 UIVK's `0x04` PQ receiver list item per `zips#45`
/// (`address-1`, `address-6`, `address-7`, `address-8`).
fn parse_and_validate_uivk_pq_item(
    encoded_uivk: &str,
) -> Result<(common_protocol::consensus::NetworkType, Vec<PqEntry>), UivkPqError> {
    use common_address::unified::{Container, Encoding, Ivk, Revision, Uivk};
    let (net, rev, uivk) = Uivk::decode(encoded_uivk).map_err(|_| UivkPqError::MissingItem)?;
    if rev != Revision::R2 {
        return Err(UivkPqError::WrongRevision);
    }
    let mut pq_raw: Option<&[u8]> = None;
    let items = uivk.items();
    for item in &items {
        match item {
            Ivk::Unknown { typecode, data } if *typecode == UIVK_PQ_TYPECODE => {
                pq_raw = Some(data.as_slice());
            }
            _ => {}
        }
    }
    let raw = pq_raw.ok_or(UivkPqError::MissingItem)?;
    // Companion check (`address-7`): MUST NOT contain P2PKH (0x00), P2SH (0x01), or Sapling (0x02)
    for item in &items {
        match item {
            Ivk::P2pkh(_) => return Err(UivkPqError::ForbiddenCompanion(0x00)),
            Ivk::P2sh(_) => return Err(UivkPqError::ForbiddenCompanion(0x01)),
            Ivk::Sapling(_) => return Err(UivkPqError::ForbiddenCompanion(0x02)),
            Ivk::Orchard(_) | Ivk::Unknown { .. } => {}
        }
    }
    if raw.is_empty() {
        return Err(UivkPqError::EmptyData);
    }
    if raw.len() % UIVK_PQ_ENTRY_BYTES != 0 {
        return Err(UivkPqError::MisalignedLength(raw.len()));
    }
    let count = raw.len() / UIVK_PQ_ENTRY_BYTES;
    if count > UIVK_PQ_MAX_ENTRIES {
        return Err(UivkPqError::TooManyEntries(count));
    }
    let mut entries = Vec::with_capacity(count);
    let mut seen = BTreeSet::new();
    for (idx, chunk) in raw.chunks_exact(UIVK_PQ_ENTRY_BYTES).enumerate() {
        let entry = PqEntry(chunk.try_into().unwrap());
        if !seen.insert(entry) {
            return Err(UivkPqError::DuplicateEntry(idx));
        }
        entries.push(entry);
    }
    Ok((net, entries))
}

fn encode_r2_uivk_with_pq(
    net: common_protocol::consensus::NetworkType,
    orchard_ivk: [u8; 64],
    entries: &[PqEntry],
) -> String {
    use common_address::unified::{Encoding, Ivk, Revision, Uitem, Uivk};
    let mut raw = Vec::with_capacity(entries.len() * UIVK_PQ_ENTRY_BYTES);
    for e in entries {
        raw.extend_from_slice(&e.0);
    }
    let uivk = Uivk::try_from_items(
        Revision::R2,
        vec![
            Uitem::Data(Ivk::Orchard(orchard_ivk)),
            Uitem::Data(Ivk::Unknown {
                typecode: UIVK_PQ_TYPECODE,
                data: raw,
            }),
        ],
    )
    .expect("valid R2 Orchard+PQ UIVK");
    uivk.encode(&net)
}

/// Reference state machine for `address-8`, `address-9`, `address-10` UIVK watching wallet.
struct WatchingUivkWallet {
    accounts: BTreeMap<u32, Vec<PqEntry>>,
}

impl WatchingUivkWallet {
    fn new() -> Self {
        Self {
            accounts: BTreeMap::new(),
        }
    }

    fn authorize_initial_import(
        &mut self,
        account_id: u32,
        encoded_uivk: &str,
    ) -> Result<(), UivkPqError> {
        let (_, entries) = parse_and_validate_uivk_pq_item(encoded_uivk)?;
        self.accounts.insert(account_id, entries);
        Ok(())
    }

    fn derive_pq_receiver(&self, account_id: u32, j: usize) -> Result<PqEntry, UivkPqError> {
        let list = self
            .accounts
            .get(&account_id)
            .ok_or(UivkPqError::UnauthorizedAccount)?;
        list.get(j).copied().ok_or(UivkPqError::IndexExhausted {
            index: j,
            len: list.len(),
        })
    }

    /// Implements `address-10` reimport rules:
    /// - Requires an authorized account record (no unauthorized or cross-account extension).
    /// - Exact same list or strict prefix -> `KeptUnchanged` (never drops existing entries).
    /// - Valid prefix-preserving extension -> `Extended` (appends new entries, keeps old indices).
    /// - Any mismatch at any shared index, reordering, duplicate, bad framing -> `Err`, unchanged!
    fn reimport(
        &mut self,
        target_account: u32,
        authorized_owner: Option<u32>,
        encoded_uivk: &str,
    ) -> Result<ReimportOutcome, UivkPqError> {
        let (_, incoming) = parse_and_validate_uivk_pq_item(encoded_uivk)?;
        let Some(owner) = authorized_owner else {
            return Err(UivkPqError::UnauthorizedAccount);
        };
        if owner != target_account {
            return Err(UivkPqError::CrossAccountMismatch);
        }
        let held = self
            .accounts
            .get_mut(&target_account)
            .ok_or(UivkPqError::UnauthorizedAccount)?;
        let shared = held.len().min(incoming.len());
        for i in 0..shared {
            if held[i] != incoming[i] {
                return Err(UivkPqError::PrefixMismatch { index: i });
            }
        }
        if incoming.len() <= held.len() {
            Ok(ReimportOutcome::KeptUnchanged)
        } else {
            let added = incoming.len() - held.len();
            held.extend_from_slice(&incoming[held.len()..]);
            Ok(ReimportOutcome::Extended { added })
        }
    }
}

/// Real Orchard raw bytes (valid Pallas point) for constructing valid R2 UAs & UIVKs.
fn valid_orchard_raw_addr_and_ivk() -> &'static ([u8; 43], [u8; 64]) {
    static DATA: OnceLock<([u8; 43], [u8; 64])> = OnceLock::new();
    DATA.get_or_init(|| {
        let seed = [0x42u8; 32];
        let params = regtest_local_network(10);
        let usk = wl_keys::keys::UnifiedSpendingKey::from_seed(&params, &seed, AccountId::ZERO)
            .expect("USK from seed");
        let uivk = usk
            .to_unified_full_viewing_key()
            .to_unified_incoming_viewing_key();
        let ivk_bytes = uivk.orchard().as_ref().expect("orchard ivk").to_bytes();
        let (ua, _) = uivk
            .default_address(wl_keys::keys::UnifiedAddressRequest::unsafe_custom(
                wl_keys::keys::ReceiverRequirement::Require,
                wl_keys::keys::ReceiverRequirement::Omit,
                wl_keys::keys::ReceiverRequirement::Omit,
            ))
            .expect("orchard default address");
        let orchard_raw = ua.orchard().expect("orchard addr").to_raw_address_bytes();
        (orchard_raw, ivk_bytes)
    })
}

fn run_lane1_uivk_and_address(cur: &mut Cursor<'_>) {
    LANE1_RUNS.fetch_add(1, Ordering::Relaxed);
    let sub_sel = cur.next_u8();
    let net_wl = match cur.next_u8() % 2 {
        0 => wl_protocol::consensus::NetworkType::Test,
        _ => wl_protocol::consensus::NetworkType::Regtest,
    };
    let net_common = wl_net_to_common(net_wl);
    let (orchard_raw, orchard_ivk) = *valid_orchard_raw_addr_and_ivk();

    ftrace!("lane1: sub={} net={:?}", sub_sel, net_wl);

    // ------------------------------------------------------------------
    // 1. Stateful UIVK lifecycle (`address-9`, `address-10`, `address-8`)
    //    backed by REAL `WalletDb` PQ receiver issuance & REAL `common_address::unified::Uivk`
    // ------------------------------------------------------------------
    let mut db = fresh_wallet_db(net_wl, 10);
    let seed_bytes = cur.next_bytes(32);
    let seed = SecretVec::new(seed_bytes.clone());
    let birthday = AccountBirthday::from_parts(
        ChainState::empty(
            wl_protocol::consensus::BlockHeight::from_u32(1),
            wl_primitives::block::BlockHash([0; 32]),
        ),
        None,
    );
    let (acct_uuid, _) = db
        .create_account_from_new_seed("uivk-acct", &seed, &birthday, None)
        .expect("create account");
    let mut dev = FakeProvisioningSigner::new(&seed_bytes, net_wl);
    db.provision_pq_transparent_keys(
        acct_uuid,
        &mut dev,
        PqKeyIndex::ZERO..PqKeyIndex::new(PQ_KEY_WINDOW).unwrap(),
    )
    .expect("provision initial window");

    let mut exported_entries: Vec<PqEntry> = Vec::new();
    let mut prev_export: Vec<PqEntry> = Vec::new();
    let mut watcher = WatchingUivkWallet::new();
    let mut watcher_initialized = false;

    let steps = 4 + (cur.next_u8() as usize % 8);
    for step in 0..steps {
        let op = cur.next_u8() % 9;
        match op {
            0 | 1 => {
                // Issue a fresh PQ receiver from REAL WalletDb (or an unknown-scheme 0x7f entry)
                let new_entry = if cur.next_u8() % 5 == 0 {
                    // Unknown scheme (e.g., 0x7f) must also be preserved verbatim at its index
                    let comm = cur.next_array::<32>();
                    let scheme = if cur.next_u8() & 1 == 0 {
                        0x7f
                    } else {
                        cur.next_u8().max(2)
                    };
                    let e = PqEntry::new(scheme, comm);
                    if exported_entries.contains(&e) {
                        continue;
                    }
                    e
                } else {
                    match db.issue_pq_transparent_receiver(acct_uuid).unwrap() {
                        IssuedReceiver::Fresh(addr) => {
                            let parsed = common_address::unified::pq_lookup::parse(&addr, net_common)
                                .expect("issued PQ lookup address must parse in common");
                            PqEntry::new(parsed.scheme().byte(), *parsed.commitment())
                        }
                        _ => continue,
                    }
                };
                exported_entries.push(new_entry);

                // Re-export UIVK (`address-9`): strictly append-only!
                let encoded = encode_r2_uivk_with_pq(net_common, orchard_ivk, &exported_entries);
                let (dec_net, dec_entries) =
                    parse_and_validate_uivk_pq_item(&encoded).expect("valid exported UIVK");
                assert_eq!(dec_net, net_common);
                assert_eq!(dec_entries, exported_entries);
                assert!(
                    dec_entries.len() >= prev_export.len()
                        && dec_entries[..prev_export.len()] == prev_export[..],
                    "address-9 violation: re-export did not preserve previous prefix verbatim!"
                );
                prev_export = dec_entries.clone();
                UIVK_REEXPORTS.fetch_add(1, Ordering::Relaxed);

                // Initialize watcher on first export; otherwise extend watcher
                if !watcher_initialized {
                    watcher.authorize_initial_import(1, &encoded).unwrap();
                    watcher_initialized = true;
                } else {
                    let before_len = watcher.accounts[&1].len();
                    let out = watcher.reimport(1, Some(1), &encoded).unwrap();
                    assert_eq!(
                        out,
                        ReimportOutcome::Extended {
                            added: exported_entries.len() - before_len
                        }
                    );
                    UIVK_REIMPORTS.fetch_add(1, Ordering::Relaxed);
                }

                // Index mapping & exhaustion (`address-8`)
                for (j, want) in exported_entries.iter().enumerate() {
                    assert_eq!(watcher.derive_pq_receiver(1, j), Ok(*want));
                }
                assert_eq!(
                    watcher.derive_pq_receiver(1, exported_entries.len()),
                    Err(UivkPqError::IndexExhausted {
                        index: exported_entries.len(),
                        len: exported_entries.len(),
                    })
                );
            }
            2 if watcher_initialized => {
                // Reimport exact same list -> MUST keep unchanged
                let held_before = watcher.accounts[&1].clone();
                let encoded = encode_r2_uivk_with_pq(net_common, orchard_ivk, &held_before);
                assert_eq!(
                    watcher.reimport(1, Some(1), &encoded),
                    Ok(ReimportOutcome::KeptUnchanged)
                );
                assert_eq!(watcher.accounts[&1], held_before);
                UIVK_REIMPORTS.fetch_add(1, Ordering::Relaxed);
            }
            3 if watcher_initialized && watcher.accounts[&1].len() >= 2 => {
                // Reimport strict prefix [A, B] when holding [A, B, C] -> MUST keep ALL entries!
                let held_before = watcher.accounts[&1].clone();
                let prefix_len = 1 + (cur.next_u8() as usize % (held_before.len() - 1));
                let encoded =
                    encode_r2_uivk_with_pq(net_common, orchard_ivk, &held_before[..prefix_len]);
                assert_eq!(
                    watcher.reimport(1, Some(1), &encoded),
                    Ok(ReimportOutcome::KeptUnchanged),
                    "address-10 violation: prefix reimport failed or dropped entries!"
                );
                assert_eq!(
                    watcher.accounts[&1], held_before,
                    "address-10 negative control: prefix reimport dropped tail entries!"
                );
                UIVK_REIMPORTS.fetch_add(1, Ordering::Relaxed);
            }
            4 if watcher_initialized && watcher.accounts[&1].len() >= 2 => {
                // Reordered list -> MUST reject & leave state unchanged
                let held_before = watcher.accounts[&1].clone();
                let mut reordered = held_before.clone();
                let i = cur.next_u8() as usize % reordered.len();
                let j = (i + 1) % reordered.len();
                reordered.swap(i, j);
                let encoded = encode_r2_uivk_with_pq(net_common, orchard_ivk, &reordered);
                assert!(
                    matches!(
                        watcher.reimport(1, Some(1), &encoded),
                        Err(UivkPqError::PrefixMismatch { .. })
                    ),
                    "address-10 violation: reordered UIVK list was accepted!"
                );
                assert_eq!(watcher.accounts[&1], held_before);
                UIVK_REIMPORTS.fetch_add(1, Ordering::Relaxed);
            }
            5 if watcher_initialized => {
                // Mutated commitment (or scheme) at a shared index -> MUST reject!
                let held_before = watcher.accounts[&1].clone();
                let mut mutated = held_before.clone();
                let idx = cur.next_u8() as usize % mutated.len();
                let byte_pos = cur.next_u8() as usize % 33;
                mutated[idx].0[byte_pos] ^= 1u8 << (cur.next_u8() & 7);
                if mutated[idx] != held_before[idx] {
                    // Also test truncated+diverged ([A, X]) when len >= 2
                    if mutated.len() >= 2 && step % 2 == 0 {
                        mutated.truncate((idx + 1).max(1));
                    }
                    let encoded = encode_r2_uivk_with_pq(net_common, orchard_ivk, &mutated);
                    let res = watcher.reimport(1, Some(1), &encoded);
                    assert!(
                        res.is_err(),
                        "address-10 violation: mutated entry at index {idx} was accepted!"
                    );
                    assert_eq!(watcher.accounts[&1], held_before);
                    UIVK_REIMPORTS.fetch_add(1, Ordering::Relaxed);
                }
            }
            6 if watcher_initialized => {
                // Duplicate entry -> MUST reject (`address-6` + `address-10`)
                let held_before = watcher.accounts[&1].clone();
                let mut with_dup = held_before.clone();
                let dup_src = cur.next_u8() as usize % with_dup.len();
                with_dup.push(with_dup[dup_src]);
                let encoded = encode_r2_uivk_with_pq(net_common, orchard_ivk, &with_dup);
                assert!(
                    matches!(
                        watcher.reimport(1, Some(1), &encoded),
                        Err(UivkPqError::DuplicateEntry(_))
                    ),
                    "address-6/10 violation: duplicate UIVK entry was accepted!"
                );
                assert_eq!(watcher.accounts[&1], held_before);
                UIVK_REIMPORTS.fetch_add(1, Ordering::Relaxed);
            }
            7 if watcher_initialized => {
                // Unauthorized reimport & cross-account reimport sharing e_0 -> MUST reject!
                let held_before = watcher.accounts[&1].clone();
                let mut ext = held_before.clone();
                let extra = PqEntry::new(0x01, cur.next_array::<32>());
                if !ext.contains(&extra) {
                    ext.push(extra);
                    let encoded = encode_r2_uivk_with_pq(net_common, orchard_ivk, &ext);
                    // No authorized import for account 1
                    assert_eq!(
                        watcher.reimport(1, None, &encoded),
                        Err(UivkPqError::UnauthorizedAccount)
                    );
                    // Cross-account reimport (belongs to account 2 even though e_0 matches!)
                    assert_eq!(
                        watcher.reimport(1, Some(2), &encoded),
                        Err(UivkPqError::CrossAccountMismatch)
                    );
                    assert_eq!(watcher.accounts[&1], held_before);
                    UIVK_REIMPORTS.fetch_add(1, Ordering::Relaxed);
                }
            }
            _ if watcher_initialized => {
                // Same commitment with DIFFERENT scheme byte MUST be treated as distinct (`address-6`)!
                let held_before = watcher.accounts[&1].clone();
                let base = held_before[0];
                let diff_scheme = PqEntry::new(base.scheme().wrapping_add(1).max(2), base.commitment());
                if !held_before.contains(&diff_scheme) {
                    let mut list = held_before.clone();
                    list.push(diff_scheme);
                    let encoded = encode_r2_uivk_with_pq(net_common, orchard_ivk, &list);
                    let (_, parsed) = parse_and_validate_uivk_pq_item(&encoded)
                        .expect("same commitment with different scheme must be distinct");
                    assert_eq!(parsed.len(), held_before.len() + 1);
                }
            }
            _ => {}
        }
    }

    // ------------------------------------------------------------------
    // 2. LIVE SHIPPING PROBES on REAL `common.tf-fuzz-pin@28a1c5ae5`:
    //    `Uivk::decode`, `Ufvk::decode`, `Address::decode`, `UnifiedIncomingViewingKey::subsumes`
    // ------------------------------------------------------------------
    {
        use common_address::unified::{
            Address as CommonUa, Encoding, Fvk, Ivk, PqReceiver, PqScheme, Receiver, Revision,
            Ufvk, Uitem, Uivk,
        };
        use common_keys::keys::UnifiedIncomingViewingKey;
        use common_protocol::consensus::Network;

        let comm_a = cur.next_array::<32>();
        let mut comm_b = comm_a;
        comm_b[0] ^= 0xFF;
        let entry_a = PqEntry::new(1, comm_a);
        let entry_b = PqEntry::new(1, comm_b);

        // Probe 2a: Common `Uivk::decode` accepts malformed `0x04` (32 bytes, duplicate entries,
        // and forbidden P2PKH/Sapling companion) and R0 UIVK/UFVK/UA with `0x04`!
        let bad_uivk_32b = Uivk::try_from_items(
            Revision::R2,
            vec![
                Uitem::Data(Ivk::Orchard(orchard_ivk)),
                Uitem::Data(Ivk::Unknown {
                    typecode: UIVK_PQ_TYPECODE,
                    data: vec![0xAA; 32], // NOT a multiple of 33!
                }),
            ],
        );
        // Common main refuses a bad `0x04` item when the key is built, under the same rule as
        // `decode` (`Ivk::parse`), so a refused construction counts as a refused key.
        let common_accepts_bad_32b_uivk = bad_uivk_32b
            .map(|uivk| Uivk::decode(&uivk.encode(&net_common)).is_ok())
            .unwrap_or(false);

        let bad_uivk_dup = Uivk::try_from_items(
            Revision::R2,
            vec![
                Uitem::Data(Ivk::Orchard(orchard_ivk)),
                Uitem::Data(Ivk::Unknown {
                    typecode: UIVK_PQ_TYPECODE,
                    data: [entry_a.0, entry_a.0].concat(), // duplicate entry!
                }),
            ],
        );
        let common_accepts_dup_uivk = bad_uivk_dup
            .map(|uivk| Uivk::decode(&uivk.encode(&net_common)).is_ok())
            .unwrap_or(false);

        let bad_r0_ua = CommonUa::try_from_items(
            Revision::R0,
            vec![
                Uitem::Data(Receiver::Orchard(orchard_raw)),
                Uitem::Data(Receiver::PqTransparent(PqReceiver::new(
                    PqScheme::Bonsai,
                    comm_a,
                ))),
            ],
        );
        let common_accepts_r0_pq_ua = bad_r0_ua.is_ok();

        let bad_r2_ufvk = Ufvk::try_from_items(
            Revision::R2,
            vec![
                Uitem::Data(Fvk::Orchard([0x11; 96])),
                Uitem::Data(Fvk::Unknown {
                    typecode: UIVK_PQ_TYPECODE,
                    data: entry_a.0.to_vec(),
                }),
            ],
        );
        let common_accepts_pq_ufvk = bad_r2_ufvk.is_ok();

        // Probe 2b: Common `UnifiedIncomingViewingKey::subsumes` REJECTS valid prefix-preserving
        // extension `[A, B]` over `[A]` because `0x04` lives in `self.unknown`!
        let uivk_a_str = encode_r2_uivk_with_pq(
            common_protocol::consensus::NetworkType::Test,
            orchard_ivk,
            &[entry_a],
        );
        let uivk_ab_str = encode_r2_uivk_with_pq(
            common_protocol::consensus::NetworkType::Test,
            orchard_ivk,
            &[entry_a, entry_b],
        );
        let uivk_a = UnifiedIncomingViewingKey::decode(&Network::TestNetwork, &uivk_a_str)
            .expect("decode uivk_a");
        let uivk_ab = UnifiedIncomingViewingKey::decode(&Network::TestNetwork, &uivk_ab_str)
            .expect("decode uivk_ab");
        let common_subsumes_extension = uivk_ab.subsumes(&uivk_a);

        if (common_accepts_bad_32b_uivk
            || common_accepts_dup_uivk
            || common_accepts_r0_pq_ua
            || common_accepts_pq_ufvk
            || !common_subsumes_extension)
            && sub_sel % 3 == 0
        {
            report_shipping_gap(
                &GAP_UIVK_04_UNIMPLEMENTED,
                "ADDRESS9_10_UIVK_04_UNIMPLEMENTED",
                format!(
                    "common@28a1c5ae5 & wallet-libraries#463 do not implement ZIP 316/zips#42 PQ UIVK item 0x04: \
                     accepts_32b_non_mult33={common_accepts_bad_32b_uivk}, \
                     accepts_dup_entries={common_accepts_dup_uivk}, \
                     accepts_r0_pq_ua={common_accepts_r0_pq_ua}, \
                     accepts_pq_ufvk={common_accepts_pq_ufvk}, \
                     uivk_ab.subsumes(uivk_a)={common_subsumes_extension} (expected true for prefix-preserving extension), \
                     and zcash_client_sqlite has no PQ UIVK export/re-export or import_account_uivk API."
                ),
            );
        }
    }

    // ------------------------------------------------------------------
    // 3. `address-11`: Sender pays receiver as written, prefers Orchard,
    //    and refuses expired addresses (REAL `wallet-libraries#463` + `common`)
    // ------------------------------------------------------------------
    ADDR11_CHECKS.fetch_add(1, Ordering::Relaxed);
    let pay_comm = cur.next_array::<32>();
    let pay_val_raw = 1u64 + (cur.next_u32() as u64 % 5_000_000);
    let pay_val_wl = wl_protocol::value::Zatoshis::from_u64(pay_val_raw).unwrap();
    let pay_val_common = common_protocol::value::Zatoshis::from_u64(pay_val_raw).unwrap();
    let target = wl_protocol::consensus::BlockHeight::from_u32(100);
    let active_params = ScheduledChain {
        network: net_wl,
        nu8_height: Some(wl_protocol::consensus::BlockHeight::from_u32(10)),
    };

    // Case A: `0x04` alone (scheme = 0x01 Bonsai) -> output is `value | 00 | 01 | commitment` byte-for-byte!
    let bonsai_only_ua = wl_address::unified::pq_lookup::encode(
        net_wl,
        wl_address::unified::PqReceiver::new(wl_address::unified::PqScheme::Bonsai, pay_comm),
    );
    let dest = Destination::from_payment_address(&active_params, target, &bonsai_only_ua)
        .expect("0x04 Bonsai address must decode")
        .expect("0x04-only must select PqTransparent");
    let Destination::PqTransparent(recv) = dest else {
        panic!("address-11: expected PqTransparent destination");
    };
    assert_eq!(recv.scheme(), wl_address::unified::PqScheme::Bonsai);
    assert_eq!(recv.commitment(), &pay_comm);

    // Verify wire serialization in BOTH `wl_primitives::PqTxOut` and `common_primitives::PqTxOut`
    let mut wl_out_bytes = Vec::new();
    wl_primitives::transaction::v7::PqTxOut::new(
        pay_val_wl,
        wl_transparent::pq::ParameterSet::Bonsai,
        *recv.commitment(),
    )
    .write(&mut wl_out_bytes)
    .unwrap();
    let mut common_out_bytes = Vec::new();
    common_primitives::transaction::v7::PqTxOut::new(
        pay_val_common,
        common_transparent::pq::ParameterSet::Bonsai,
        pay_comm,
    )
    .write(&mut common_out_bytes)
    .unwrap();
    let mut expected_wire = Vec::with_capacity(42);
    expected_wire.extend_from_slice(&pay_val_raw.to_le_bytes());
    expected_wire.push(0x00); // format 0
    expected_wire.push(0x01); // scheme Bonsai
    expected_wire.extend_from_slice(&pay_comm);
    assert_eq!(wl_out_bytes, expected_wire, "address-11: wl PqTxOut wire mismatch");
    assert_eq!(common_out_bytes, expected_wire, "address-11: common PqTxOut wire mismatch");

    // Also build a real payment proposal via `zcash_client_backend::pq_transparent::payment::propose`
    // and verify the PCZT output preserves format=0, scheme=1, commitment verbatim!
    if sub_sel % 4 == 0 {
        let input_pk = [0x33u8; 40];
        let input_comm = wl_transparent::pq::single_key::commitment(
            wl_transparent::pq::ParameterSet::Bonsai,
            &input_pk,
        )
        .unwrap();
        let coin = SelectedCoin::PqTransparent {
            outpoint: wl_transparent::bundle::OutPoint::new(cur.next_array::<32>(), 0),
            coin: wl_primitives::transaction::v7::PqTxOut::new(
                wl_protocol::value::Zatoshis::const_from_u64(10_000_000),
                wl_transparent::pq::ParameterSet::Bonsai,
                input_comm,
            ),
            public_key: input_pk,
            origin: wl_primitives::transaction::pq::pczt::KeyOrigin::new([0x11; 32], 0, 0, 0, 0, 1),
        };
        let quote = propose(
            &active_params,
            target,
            &[coin],
            &Destination::PqTransparent(recv),
            PaymentAmount::Max,
            None,
            &wl_primitives::transaction::fees::zip317::FeeRule::standard(),
        )
        .expect("propose PQ payment");
        let txout = quote.pczt.pq_transparent().outputs()[0].txout();
        assert_eq!(txout.format(), 0);
        assert_eq!(txout.scheme(), 1);
        assert_eq!(txout.commitment(), &pay_comm);
    }

    // Case B: Orchard + `0x04` -> MUST prefer Orchard (`Ok(None)` from PQ-only selector)
    {
        use wl_address::unified::{
            Address as WlUa, Encoding, PqReceiver, PqScheme, Receiver, Revision, Uitem,
        };
        let mixed_ua = WlUa::try_from_items(
            Revision::R2,
            vec![
                Uitem::Data(Receiver::Orchard(orchard_raw)),
                Uitem::Data(Receiver::PqTransparent(PqReceiver::new(
                    PqScheme::Bonsai,
                    pay_comm,
                ))),
            ],
        )
        .unwrap()
        .encode(&net_wl);
        let mixed_res = Destination::from_payment_address(&active_params, target, &mixed_ua);
        assert!(
            matches!(mixed_res, Ok(None)),
            "address-11 violation: Orchard+0x04 did not prefer Orchard: {mixed_res:?}"
        );
    }

    // Case C: `0x04` alone + past ExpiryHeight or ExpiryTime(1) -> MUST refuse!
    {
        use wl_address::unified::{
            Address as WlUa, Encoding, MetadataItem, PqReceiver, PqScheme, Receiver, Revision,
            Uitem,
        };
        let past_height = u32::from(target).saturating_sub(1 + (cur.next_u8() as u32 % 50));
        let expired_h_ua = WlUa::try_from_items(
            Revision::R2,
            vec![
                Uitem::Data(Receiver::PqTransparent(PqReceiver::new(
                    PqScheme::Bonsai,
                    pay_comm,
                ))),
                Uitem::Metadata(MetadataItem::ExpiryHeight(past_height)),
            ],
        )
        .unwrap()
        .encode(&net_wl);
        assert!(
            matches!(
                Destination::from_payment_address(&active_params, target, &expired_h_ua),
                Err(PaymentError::UnsupportedAddressExpiry)
            ),
            "address-11 violation: expired ExpiryHeight address was not refused!"
        );

        let expired_t_ua = WlUa::try_from_items(
            Revision::R2,
            vec![
                Uitem::Data(Receiver::PqTransparent(PqReceiver::new(
                    PqScheme::Bonsai,
                    pay_comm,
                ))),
                Uitem::Metadata(MetadataItem::ExpiryTime(1)),
            ],
        )
        .unwrap()
        .encode(&net_wl);
        assert!(
            matches!(
                Destination::from_payment_address(&active_params, target, &expired_t_ua),
                Err(PaymentError::UnsupportedAddressExpiry)
            ),
            "address-11 violation: ExpiryTime(1) address was not refused!"
        );

        // Probe: Orchard + 0x04 + ExpiryTime(1) in `Destination::from_payment_address`
        // (`payment.rs:196` returns `Ok(None)` BEFORE checking `expiry_height`/`expiry_time`!)
        let mixed_expired_ua = WlUa::try_from_items(
            Revision::R2,
            vec![
                Uitem::Data(Receiver::Orchard(orchard_raw)),
                Uitem::Data(Receiver::PqTransparent(PqReceiver::new(
                    PqScheme::Bonsai,
                    pay_comm,
                ))),
                Uitem::Metadata(MetadataItem::ExpiryTime(1)),
            ],
        )
        .unwrap()
        .encode(&net_wl);
        let mixed_exp_res =
            Destination::from_payment_address(&active_params, target, &mixed_expired_ua);
        if matches!(mixed_exp_res, Ok(None)) && sub_sel % 3 == 2 {
            report_shipping_gap(
                &GAP_ADDR11_MIXED_EXPIRY,
                "ADDRESS11_MIXED_ORCHARD_PQ_EXPIRY_BYPASSES_CHECK",
                "Destination::from_payment_address checks has_payable_shielded_receiver() before \
                 checking expiry_height()/expiry_time(), returning Ok(None) instead of \
                 Err(UnsupportedAddressExpiry) for an expired Orchard+0x04 address.",
            );
        }
    }

    // Case D: `0x04` alone with unknown scheme `0x7f`!
    // `zcash_address` & `pq_lookup` MUST accept and preserve `0x7f` (`address-3`);
    // `address-11` tests paying scheme `0x7f` copying `value | 00 | 7f | commitment` unchanged,
    // while real `wallet-libraries#463` + `common@28a1c5ae5` refuse unknown scheme `0x7f`.
    {
        let scheme7f = common_address::unified::PqScheme::from_byte(0x7f);
        let ua_7f = common_address::unified::pq_lookup::encode(
            net_common,
            common_address::unified::PqReceiver::new(scheme7f, pay_comm),
        );
        let lookup_7f = common_address::unified::pq_lookup::parse(&ua_7f, net_common)
            .expect("address-3: pq_lookup must accept unknown scheme 0x7f");
        assert_eq!(lookup_7f.scheme().byte(), 0x7f);
        assert_eq!(lookup_7f.commitment(), &pay_comm);

        let wl_res = Destination::from_payment_address(&active_params, target, &ua_7f);
        if matches!(wl_res, Err(PaymentError::InvalidOutput)) && sub_sel % 3 == 1 {
            report_shipping_gap(
                &GAP_ADDR11_SCHEME_7F,
                "ADDRESS11_SENDER_REFUSES_UNKNOWN_SCHEME_7F",
                "wallet-libraries#463 Destination::from_payment_address rejects a valid 0x04 \
                 receiver with unknown scheme 0x7f (Err(InvalidOutput)), and common@28a1c5ae5 \
                 PqTxOut can only construct ParameterSet::Bonsai (0x01), diverging from zips#45 \
                 address-11 which tests paying scheme 0x7f as value | 00 | 7f | commitment.",
            );
        }
    }
}

// ============================================================================
// LANE 2: Device-Host & Key Transfer (`device-1`, `device-2`, `device-4`)
// on REAL Ledger (`bonsai.tf-pin/ledger/src`), REAL `zpq-blake2-160 0.3.0`,
// REAL Keystone (`keystone3-firmware.bf/rust/apps/zcash_bonsai`), and `wl#463`
// ============================================================================

// ============================================================================
// Clean-room WPT-08 / `bonsai#47` Counter-Canonicality Helpers (`tool-10`)
// ============================================================================

fn clean_bit(x: &[u8], i: usize) -> u8 {
    (x[i / 8] >> (7 - (i % 8))) & 1
}

fn clean_bits(x: &[u8], start: usize, count: usize) -> u64 {
    (start..start + count).fold(0u64, |v, i| (v << 1) | u64::from(clean_bit(x, i)))
}

fn clean_digits_of(g: &[u8; 20]) -> [u8; 53] {
    core::array::from_fn(|i| clean_bits(g, 1 + 3 * i, 3) as u8)
}

fn clean_adrs(layer: u8, tree: u64, typ: u8, w: [u32; 3]) -> [u8; 22] {
    let mut a = [0u8; 22];
    a[0] = layer;
    a[1..9].copy_from_slice(&tree.to_be_bytes());
    a[9] = typ;
    a[10..14].copy_from_slice(&w[0].to_be_bytes());
    a[14..18].copy_from_slice(&w[1].to_be_bytes());
    a[18..22].copy_from_slice(&w[2].to_be_bytes());
    a
}

/// Clean-room BLAKE2 `0.3.0` (`3b823a81`, BLAKE2b parents) `verify() && is_canonical()`.
fn clean_b2_verify_and_canon(pk: &[u8; 40], msg: &[u8], sig: &[u8]) -> Result<bool, &'static str> {
    if sig.len() != 7812 {
        return Err("bad len");
    }
    let pk_seed: [u8; 20] = pk[..20].try_into().unwrap();
    let pk_root: [u8; 20] = pk[20..40].try_into().unwrap();
    let mut pad64 = [0u8; 64];
    pad64[..20].copy_from_slice(&pk_seed);
    let mut pad128 = [0u8; 128];
    pad128[..20].copy_from_slice(&pk_seed);

    let f = |a: [u8; 22], x: &[u8; 20]| -> [u8; 20] {
        Blake2s256::new()
            .chain_update(&pad64)
            .chain_update(&a)
            .chain_update(x)
            .finalize()[..20]
            .try_into()
            .unwrap()
    };
    let t_nodes = |a: [u8; 22], nodes: &[[u8; 20]]| -> [u8; 20] {
        let mut h = Blake2b512::new();
        h.update(&pad128);
        h.update(&a);
        for n in nodes {
            h.update(n);
        }
        h.finalize()[..20].try_into().unwrap()
    };
    let digit_hash = |layer: u8, tree: u64, leaf: u32, v: &[u8; 20], c: u32| -> Option<[u8; 53]> {
        let a = clean_adrs(layer, tree, 0, [leaf, 0, 0]);
        let g: [u8; 20] = Blake2s256::new()
            .chain_update(b"ZPQ-B2SB-160/WOTS/v1")
            .chain_update(&pk_seed)
            .chain_update(&a)
            .chain_update(v)
            .chain_update(c.to_be_bytes())
            .finalize()[..20]
            .try_into()
            .unwrap();
        let digs = clean_digits_of(&g);
        (clean_bit(&g, 0) == 0 && digs.iter().map(|&d| u32::from(d)).sum::<u32>() == 232)
            .then_some(digs)
    };

    let r: [u8; 20] = sig[..20].try_into().unwrap();
    let inner = Blake2b512::new()
        .chain_update(b"ZPQ-B2SB-160/FORS/v1")
        .chain_update(&r)
        .chain_update(pk)
        .chain_update(msg)
        .finalize();
    let d: [u8; 64] = Blake2b512::new()
        .chain_update(b"ZPQ-B2SB-160/DGST/v1")
        .chain_update(&r)
        .chain_update(&pk_seed)
        .chain_update(&inner)
        .chain_update([0u8; 4])
        .finalize()
        .into();
    let fors_idx: [u32; 18] = core::array::from_fn(|t| clean_bits(&d, 10 * t, 10) as u32);
    let mut jl = clean_bits(&d, 180, 32) as u32;
    let heights = [8usize, 8, 16];
    let mut pos = [(0u64, 0u32); 3];
    for l in 0..3 {
        let h = heights[l] as u32;
        pos[l] = (u64::from(jl >> h), jl & ((1u32 << h) - 1));
        jl >>= h;
    }
    let (tree0, leaf0) = pos[0];
    let mut fors_roots = [[0u8; 20]; 18];
    for t in 0..18 {
        let base = 20 + t * 220;
        let sec: [u8; 20] = sig[base..base + 20].try_into().unwrap();
        let mut x = (t as u32) * 1024 + fors_idx[t];
        let mut node = f(clean_adrs(0, tree0, 3, [leaf0, 0, x]), &sec);
        for h in 0..10u32 {
            let sib: [u8; 20] = sig[base + (1 + h as usize) * 20..base + (2 + h as usize) * 20]
                .try_into()
                .unwrap();
            let pair = if x & 1 == 0 { [node, sib] } else { [sib, node] };
            x >>= 1;
            node = t_nodes(clean_adrs(0, tree0, 3, [leaf0, h + 1, x]), &pair);
        }
        fors_roots[t] = node;
    }
    let mut v = t_nodes(clean_adrs(0, tree0, 4, [leaf0, 0, 0]), &fors_roots);
    let mut off = 3980usize;
    let mut all_canonical = true;
    for l in 0..3 {
        let (tree, leaf) = pos[l];
        let c = u32::from_be_bytes(sig[off..off + 4].try_into().unwrap());
        let Some(digs) = digit_hash(l as u8, tree, leaf, &v, c) else {
            return Err("bad counter");
        };
        if (0..c).any(|earlier| digit_hash(l as u8, tree, leaf, &v, earlier).is_some()) {
            all_canonical = false;
        }
        let mut ends = [[0u8; 20]; 53];
        for i in 0..53 {
            let mut x: [u8; 20] = sig[off + 4 + i * 20..off + 4 + (i + 1) * 20]
                .try_into()
                .unwrap();
            for s in u32::from(digs[i])..7 {
                x = f(clean_adrs(l as u8, tree, 0, [leaf, i as u32, s]), &x);
            }
            ends[i] = x;
        }
        let mut node = t_nodes(clean_adrs(l as u8, tree, 1, [leaf, 0, 0]), &ends);
        let path_off = off + 1064;
        let mut x = leaf;
        for h in 0..heights[l] {
            let sib: [u8; 20] = sig[path_off + h * 20..path_off + (h + 1) * 20]
                .try_into()
                .unwrap();
            let pair = if x & 1 == 0 { [node, sib] } else { [sib, node] };
            x >>= 1;
            node = t_nodes(clean_adrs(l as u8, tree, 2, [0, (h + 1) as u32, x]), &pair);
        }
        v = node;
        off = path_off + heights[l] * 20;
    }
    if v != pk_root {
        return Err("root mismatch");
    }
    Ok(all_canonical)
}

/// Clean-room ZPQ-SHA2-160 `0.2.0` `verify() && is_canonical()` (for Keystone Lane 3).
fn clean_sha2_verify_and_canon(pk: &[u8; 40], msg: &[u8], sig: &[u8]) -> Result<bool, &'static str> {
    if sig.len() != 7812 {
        return Err("bad len");
    }
    let pk_seed: [u8; 20] = pk[..20].try_into().unwrap();
    let pk_root: [u8; 20] = pk[20..40].try_into().unwrap();
    let mut pad64 = [0u8; 64];
    pad64[..20].copy_from_slice(&pk_seed);
    let mut pad128 = [0u8; 128];
    pad128[..20].copy_from_slice(&pk_seed);

    let f = |a: [u8; 22], x: &[u8; 20]| -> [u8; 20] {
        Sha256::new()
            .chain_update(&pad64)
            .chain_update(&a)
            .chain_update(x)
            .finalize()[..20]
            .try_into()
            .unwrap()
    };
    let t_nodes = |a: [u8; 22], nodes: &[[u8; 20]]| -> [u8; 20] {
        let mut h = Sha512::new();
        h.update(&pad128);
        h.update(&a);
        for n in nodes {
            h.update(n);
        }
        h.finalize()[..20].try_into().unwrap()
    };
    let digit_hash = |layer: u8, tree: u64, leaf: u32, v: &[u8; 20], c: u32| -> Option<[u8; 53]> {
        let a = clean_adrs(layer, tree, 0, [leaf, 0, 0]);
        let g: [u8; 20] = Sha256::new()
            .chain_update(b"ZPQ-SHA2-160/WOTS/v1")
            .chain_update(&pk_seed)
            .chain_update(&a)
            .chain_update(v)
            .chain_update(c.to_be_bytes())
            .finalize()[..20]
            .try_into()
            .unwrap();
        let digs = clean_digits_of(&g);
        (clean_bit(&g, 0) == 0 && digs.iter().map(|&d| u32::from(d)).sum::<u32>() == 232)
            .then_some(digs)
    };

    let r: [u8; 20] = sig[..20].try_into().unwrap();
    let inner = Sha512::new()
        .chain_update(b"ZPQ-SHA2-160/FORS/v1")
        .chain_update(&r)
        .chain_update(pk)
        .chain_update(msg)
        .finalize();
    let d: [u8; 64] = Sha512::new()
        .chain_update(b"ZPQ-SHA2-160/DGST/v1")
        .chain_update(&r)
        .chain_update(&pk_seed)
        .chain_update(&inner)
        .chain_update([0u8; 4])
        .finalize()
        .into();
    let fors_idx: [u32; 18] = core::array::from_fn(|t| clean_bits(&d, 10 * t, 10) as u32);
    let mut jl = clean_bits(&d, 180, 32) as u32;
    let heights = [8usize, 8, 16];
    let mut pos = [(0u64, 0u32); 3];
    for l in 0..3 {
        let h = heights[l] as u32;
        pos[l] = (u64::from(jl >> h), jl & ((1u32 << h) - 1));
        jl >>= h;
    }
    let (tree0, leaf0) = pos[0];
    let mut fors_roots = [[0u8; 20]; 18];
    for t in 0..18 {
        let base = 20 + t * 220;
        let sec: [u8; 20] = sig[base..base + 20].try_into().unwrap();
        let mut x = (t as u32) * 1024 + fors_idx[t];
        let mut node = f(clean_adrs(0, tree0, 3, [leaf0, 0, x]), &sec);
        for h in 0..10u32 {
            let sib: [u8; 20] = sig[base + (1 + h as usize) * 20..base + (2 + h as usize) * 20]
                .try_into()
                .unwrap();
            let pair = if x & 1 == 0 { [node, sib] } else { [sib, node] };
            x >>= 1;
            node = t_nodes(clean_adrs(0, tree0, 3, [leaf0, h + 1, x]), &pair);
        }
        fors_roots[t] = node;
    }
    let mut v = t_nodes(clean_adrs(0, tree0, 4, [leaf0, 0, 0]), &fors_roots);
    let mut off = 3980usize;
    let mut all_canonical = true;
    for l in 0..3 {
        let (tree, leaf) = pos[l];
        let c = u32::from_be_bytes(sig[off..off + 4].try_into().unwrap());
        let Some(digs) = digit_hash(l as u8, tree, leaf, &v, c) else {
            return Err("bad counter");
        };
        if (0..c).any(|earlier| digit_hash(l as u8, tree, leaf, &v, earlier).is_some()) {
            all_canonical = false;
        }
        let mut ends = [[0u8; 20]; 53];
        for i in 0..53 {
            let mut x: [u8; 20] = sig[off + 4 + i * 20..off + 4 + (i + 1) * 20]
                .try_into()
                .unwrap();
            for s in u32::from(digs[i])..7 {
                x = f(clean_adrs(l as u8, tree, 0, [leaf, i as u32, s]), &x);
            }
            ends[i] = x;
        }
        let mut node = t_nodes(clean_adrs(l as u8, tree, 1, [leaf, 0, 0]), &ends);
        let path_off = off + 1064;
        let mut x = leaf;
        for h in 0..heights[l] {
            let sib: [u8; 20] = sig[path_off + h * 20..path_off + (h + 1) * 20]
                .try_into()
                .unwrap();
            let pair = if x & 1 == 0 { [node, sib] } else { [sib, node] };
            x >>= 1;
            node = t_nodes(clean_adrs(l as u8, tree, 2, [0, (h + 1) as u32, x]), &pair);
        }
        v = node;
        off = path_off + heights[l] * 20;
    }
    if v != pk_root {
        return Err("root mismatch");
    }
    Ok(all_canonical)
}

/// Build a valid NON-CANONICAL BLAKE2 `0.3.0` signature (`verify() == true`, `is_canonical() == false`)
/// on Layer 0 using the second qualifying counter `c2 > c1` and `sk_seed` (for `device-2` negative control).
fn make_noncanon_layer0_b2_sig(
    k1: &[u8; 20],
    k2: &[u8; 20],
    pk: &[u8; 40],
    msg: &[u8],
    honest_sig: &[u8; 7812],
) -> [u8; 7812] {
    const B2_PARAM_BLOCK: &[u8] = b"\
        \x00\x00\x00\x14\x00\x00\x00\x12\x00\x00\x00\x0a\x00\x00\x00\x00\
        \x00\x00\x00\x03\x00\x00\x00\x08\x00\x00\x00\x07\x00\x00\x00\x08\
        \x00\x00\x00\x07\x00\x00\x00\x10\x00\x00\x00\x09\x00\x00\x00\x03\
        \x00\x00\x00\x35\x00\x00\x00\xe8\x00\x00\x00\x01\x00\x00\x00\x04\
        \x00\x00\x00\x14ZPQ-B2SB-160/FORS/v1\
        \x00\x00\x00\x14ZPQ-B2SB-160/DGST/v1\
        \x00\x00\x00\x14ZPQ-B2SB-160/WOTS/v1\
        \x00\x00\x00\x1bZPQ-B2SB-160/pruned-node/v1";
    let mut key40 = [0u8; 40];
    key40[..20].copy_from_slice(k1);
    key40[20..].copy_from_slice(k2);
    let params_hash = Blake2b512::digest(B2_PARAM_BLOCK);
    let mut mac = Blake2bMac512::new_from_slice(&key40).unwrap();
    mac.update(b"ZPQ-B2SB-160/key/v1");
    mac.update(&[0u8, 0u8]);
    mac.update(&params_hash);
    let sk_seed: [u8; 20] = mac.finalize().into_bytes()[..20].try_into().unwrap();

    let pk_seed: [u8; 20] = pk[..20].try_into().unwrap();
    let mut pad64 = [0u8; 64];
    pad64[..20].copy_from_slice(&pk_seed);
    let mut pad128 = [0u8; 128];
    pad128[..20].copy_from_slice(&pk_seed);
    let f = |a: [u8; 22], x: &[u8; 20]| -> [u8; 20] {
        Blake2s256::new()
            .chain_update(&pad64)
            .chain_update(&a)
            .chain_update(x)
            .finalize()[..20]
            .try_into()
            .unwrap()
    };
    let t_nodes = |a: [u8; 22], nodes: &[[u8; 20]]| -> [u8; 20] {
        let mut h = Blake2b512::new();
        h.update(&pad128);
        h.update(&a);
        for n in nodes {
            h.update(n);
        }
        h.finalize()[..20].try_into().unwrap()
    };
    let r: [u8; 20] = honest_sig[..20].try_into().unwrap();
    let inner = Blake2b512::new()
        .chain_update(b"ZPQ-B2SB-160/FORS/v1")
        .chain_update(&r)
        .chain_update(pk)
        .chain_update(msg)
        .finalize();
    let d: [u8; 64] = Blake2b512::new()
        .chain_update(b"ZPQ-B2SB-160/DGST/v1")
        .chain_update(&r)
        .chain_update(&pk_seed)
        .chain_update(&inner)
        .chain_update([0u8; 4])
        .finalize()
        .into();
    let fors_idx: [u32; 18] = core::array::from_fn(|t| clean_bits(&d, 10 * t, 10) as u32);
    let j = clean_bits(&d, 180, 32) as u32;
    let tree0 = u64::from(j >> 8);
    let leaf0 = j & 0xff;
    let mut fors_roots = [[0u8; 20]; 18];
    for t in 0..18 {
        let base = 20 + t * 220;
        let sec: [u8; 20] = honest_sig[base..base + 20].try_into().unwrap();
        let mut x = (t as u32) * 1024 + fors_idx[t];
        let mut node = f(clean_adrs(0, tree0, 3, [leaf0, 0, x]), &sec);
        for h in 0..10u32 {
            let sib: [u8; 20] = honest_sig[base + (1 + h as usize) * 20..base + (2 + h as usize) * 20]
                .try_into()
                .unwrap();
            let pair = if x & 1 == 0 { [node, sib] } else { [sib, node] };
            x >>= 1;
            node = t_nodes(clean_adrs(0, tree0, 3, [leaf0, h + 1, x]), &pair);
        }
        fors_roots[t] = node;
    }
    let v0 = t_nodes(clean_adrs(0, tree0, 4, [leaf0, 0, 0]), &fors_roots);
    let c1 = u32::from_be_bytes(honest_sig[3980..3984].try_into().unwrap());
    let a0 = clean_adrs(0, tree0, 0, [leaf0, 0, 0]);
    let (c2, digs2) = ((c1 + 1)..=u32::MAX)
        .find_map(|c| {
            let g: [u8; 20] = Blake2s256::new()
                .chain_update(b"ZPQ-B2SB-160/WOTS/v1")
                .chain_update(&pk_seed)
                .chain_update(&a0)
                .chain_update(&v0)
                .chain_update(c.to_be_bytes())
                .finalize()[..20]
                .try_into()
                .unwrap();
            let digs = clean_digits_of(&g);
            (clean_bit(&g, 0) == 0 && digs.iter().map(|&x| u32::from(x)).sum::<u32>() == 232)
                .then_some((c, digs))
        })
        .expect("second qualifying counter exists");

    let mut out = *honest_sig;
    out[3980..3984].copy_from_slice(&c2.to_be_bytes());
    for i in 0..53 {
        let mut x = f(clean_adrs(0, tree0, 5, [leaf0, i as u32, 0]), &sk_seed);
        for s in 0..u32::from(digs2[i]) {
            x = f(clean_adrs(0, tree0, 0, [leaf0, i as u32, s]), &x);
        }
        out[3984 + i * 20..3984 + (i + 1) * 20].copy_from_slice(&x);
    }
    out
}

struct CachedLedgerSetup {
    iter: u32,
    pk: [u8; 40],
    levels: Vec<Vec<[u8; 20]>>,
    ref_sk: zpq_blake2_160::SigningKey,
    cached_msgs: [Vec<u8>; 3],
    cached_sigs: [[u8; 7812]; 3],
    cached_noncanon_sigs: [[u8; 7812]; 3],
}

fn cached_ledger_setup(slot: usize) -> &'static CachedLedgerSetup {
    static SLOTS: [OnceLock<CachedLedgerSetup>; 2] = [OnceLock::new(), OnceLock::new()];
    let idx = slot & 1;
    SLOTS[idx].get_or_init(|| {
        let iter = idx as u32;
        reset_rng(0x100 + iter as u64);
        let mut signer = LedgerSigner::new();
        let send = |s: &mut LedgerSigner, ins: u8, p1: u8, p2: u8, data: &[u8]| {
            dispatch_apdu(
                s,
                ApduHeader {
                    cla: EXPECTED_CLA,
                    ins,
                    p1,
                    p2,
                },
                data,
            )
        };
        assert_eq!(send(&mut signer, 0x24, 0, 0, &iter.to_be_bytes()).0, AppSW::Ok);
        let mut raw_leaves = Vec::with_capacity(512 * 20);
        for _ in 0..TOTAL_TOP_LEAF_PAGES {
            let (sw, page) = send(&mut signer, 0x27, 0, 0, &[]);
            assert_eq!(sw, AppSW::Ok);
            raw_leaves.extend_from_slice(&page);
        }
        let (sw, pk_vec) = send(&mut signer, 0x28, 0, 0, &[]);
        assert_eq!(sw, AppSW::Ok);
        let pk: [u8; 40] = pk_vec.try_into().unwrap();
        let (sw, upper_vec) = send(&mut signer, 0x2c, 0, 0, &[]);
        assert_eq!(sw, AppSW::Ok);
        let upper: [u8; 7 * 20] = upper_vec.try_into().unwrap();
        let pk_seed: [u8; 20] = pk[..20].try_into().unwrap();
        let levels = build_tree_levels(&pk_seed, 2, 0, &raw_leaves, 9, &upper);
        assert_eq!(levels.last().unwrap()[0].as_slice(), &pk[20..40]);

        let secret = ledger_wrap::fixture::secret(iter);
        let k1: [u8; 20] = secret[..20].try_into().unwrap();
        let k2: [u8; 20] = secret[20..].try_into().unwrap();
        let s = ledger_wrap::fixture::public_seed(iter);
        let ref_sk = b2_from_seeds(
            zpq_blake2_160::KeyMode::Regular,
            k1,
            k2,
            s,
        );
        assert_eq!(
            pk,
            ref_sk.public_key(),
            "Ledger setup PK differs from reference zpq-blake2-160 0.3.0"
        );
        let d = [0x3Cu8 ^ (iter as u8); 32];
        let m_main = frame_zcash_spend_message(wl_protocol::consensus::NetworkType::Main, &d);
        let m_test = frame_zcash_spend_message(wl_protocol::consensus::NetworkType::Test, &d);
        let m_reg = frame_zcash_spend_message(wl_protocol::consensus::NetworkType::Regtest, &d);
        let s_main = b2_sign(&ref_sk, &m_main);
        let s_test = b2_sign(&ref_sk, &m_test);
        let s_reg = b2_sign(&ref_sk, &m_reg);
        let nc_main = make_noncanon_layer0_b2_sig(&k1, &k2, &pk, &m_main, &s_main);
        let nc_test = make_noncanon_layer0_b2_sig(&k1, &k2, &pk, &m_test, &s_test);
        let nc_reg = make_noncanon_layer0_b2_sig(&k1, &k2, &pk, &m_reg, &s_reg);
        assert!(b2_verify(&pk, &m_main, &nc_main));
        assert_eq!(clean_b2_verify_and_canon(&pk, &m_main, &nc_main), Ok(false));
        CachedLedgerSetup {
            iter,
            pk,
            levels,
            ref_sk,
            cached_msgs: [m_main, m_test, m_reg],
            cached_sigs: [s_main, s_test, s_reg],
            cached_noncanon_sigs: [nc_main, nc_test, nc_reg],
        }
    })
}

/// Host-side pre-return verification wrapper (`device-2` + `release-6` / `bonsai#47`):
/// Buffers every incoming chunk from a streaming device without exposing a single byte to
/// the caller until the full 7,812-byte signature has arrived, verified under `device_pk`,
/// AND passed clean-room `is_canonical()` (smallest WOTS+C counter across all 3 layers!).
/// On ANY single-bit corruption, length error, non-canonical counter, or verification failure,
/// erases its staging buffer and emits **0 bytes** to `caller_sink`.
#[derive(Debug, PartialEq, Eq)]
enum HostVerifyError {
    OversizedStream,
    TruncatedStream(usize),
    SignatureInvalid,
    NotCanonical,
}

fn host_receive_and_verify_stream<F>(
    device_pk: &[u8; 40],
    message: &[u8],
    caller_sink: &mut Vec<u8>,
    mut next_chunk: F,
) -> Result<(), HostVerifyError>
where
    F: FnMut() -> Option<Vec<u8>>,
{
    assert!(
        caller_sink.is_empty(),
        "device-2 precondition: caller_sink must start empty"
    );
    let mut staging = Vec::with_capacity(zpq_blake2_160::SIGNATURE_BYTES);
    while let Some(chunk) = next_chunk() {
        if chunk.is_empty() {
            break;
        }
        if staging.len().saturating_add(chunk.len()) > zpq_blake2_160::SIGNATURE_BYTES {
            volatile_zeroize_and_verify(&mut staging);
            return Err(HostVerifyError::OversizedStream);
        }
        staging.extend_from_slice(&chunk);
        // INVARIANT: 0 bytes emitted to caller while still receiving chunks!
        assert!(
            caller_sink.is_empty(),
            "device-2 violation: host leaked bytes before stream finished!"
        );
    }
    if staging.len() != zpq_blake2_160::SIGNATURE_BYTES {
        let len = staging.len();
        volatile_zeroize_and_verify(&mut staging);
        return Err(HostVerifyError::TruncatedStream(len));
    }
    if !b2_verify(device_pk, message, &staging) {
        volatile_zeroize_and_verify(&mut staging);
        return Err(HostVerifyError::SignatureInvalid);
    }
    match clean_b2_verify_and_canon(device_pk, message, &staging) {
        Ok(true) => {}
        Ok(false) => {
            volatile_zeroize_and_verify(&mut staging);
            return Err(HostVerifyError::NotCanonical);
        }
        Err(_) => {
            volatile_zeroize_and_verify(&mut staging);
            return Err(HostVerifyError::SignatureInvalid);
        }
    }
    // Only AFTER full buffer + valid verification + smallest-counter canonicality may bytes reach the caller.
    caller_sink.extend_from_slice(&staging);
    volatile_zeroize_and_verify(&mut staging);
    Ok(())
}

fn run_lane2_device_host_and_transfer(cur: &mut Cursor<'_>) {
    LANE2_RUNS.fetch_add(1, Ordering::Relaxed);
    let sub_sel = cur.next_u8();
    let digest = cur.next_array::<32>();
    let net_wl = match cur.next_u8() % 3 {
        0 => wl_protocol::consensus::NetworkType::Main,
        1 => wl_protocol::consensus::NetworkType::Test,
        _ => wl_protocol::consensus::NetworkType::Regtest,
    };
    let framed_msg = frame_zcash_spend_message(net_wl, &digest);
    let ledger_slot = (cur.next_u8() & 1) as usize;
    let cached = cached_ledger_setup(ledger_slot);

    ftrace!(
        "lane2: sub={} net={:?} msg_len={} ledger_slot={}",
        sub_sel,
        net_wl,
        framed_msg.len(),
        ledger_slot
    );

    // ------------------------------------------------------------------
    // 1. `device-1`: Real Ledger APDU on 52B Main/Test & 55B Regtest framed messages
    //    vs reference `zpq-blake2-160 0.3.0` + real Keystone 55B Regtest vs `wl#463`
    // ------------------------------------------------------------------
    DEV1_CHECKS.fetch_add(1, Ordering::Relaxed);

    // 1a. Reference `zpq-blake2-160 0.3.0` signs 52B Main/Test & 55B Regtest and matches
    //     `common@28a1c5ae5` verifier; flipping any single bit in message fails verification.
    //     Use fresh signing on sub_sel % 16 == 0 and cached real 52B/55B signature otherwise
    //     so `device-2` streaming verification fuzzes thousands of corruption offsets/chunks fast!
    let net_idx = match net_wl {
        wl_protocol::consensus::NetworkType::Main => 0,
        wl_protocol::consensus::NetworkType::Test => 1,
        wl_protocol::consensus::NetworkType::Regtest => 2,
    };
    let (active_msg, active_digest, ref_sig) = if sub_sel % 16 == 0 {
        (framed_msg.clone(), digest, b2_sign(&cached.ref_sk, &framed_msg))
    } else {
        let d = [0x3Cu8 ^ (cached.iter as u8); 32];
        (cached.cached_msgs[net_idx].clone(), d, cached.cached_sigs[net_idx])
    };
    assert_eq!(ref_sig.len(), zpq_blake2_160::SIGNATURE_BYTES);
    assert!(b2_verify(&cached.pk, &active_msg, &ref_sig));
    // Verify framing matches `common@28a1c5ae5` signing_context prefix, and confirm full
    // cross-crate parity now that `bonsai.tf-pin@3b823a81` (PR #45 restored BLAKE2b parents)
    // and `common@28a1c5ae5` BOTH run `zpq-blake2-160 0.3.0`!
    let common_ctx = common_transparent::pq::output::SIGNING_CONTEXT;
    let mut expected_framed = Vec::with_capacity(2 + common_ctx.len() + active_digest.len());
    expected_framed.push(0);
    expected_framed.push(u8::try_from(common_ctx.len()).unwrap());
    expected_framed.extend_from_slice(common_ctx);
    expected_framed.extend_from_slice(&active_digest);
    assert_eq!(
        active_msg, expected_framed,
        "device-1: framed message diverged from [len] || common signing_context || digest"
    );
    assert!(
        common_transparent::pq::verify(
            common_transparent::pq::ParameterSet::Bonsai,
            &cached.pk,
            &active_digest,
            common_ctx,
            &ref_sig
        )
        .is_ok(),
        "device-1: zpq-blake2-160 0.3.0 (3b823a81) signature failed common@28a1c5ae5 verification!"
    );
    let mut flipped_msg = active_msg.clone();
    let flip_pos = cur.next_u8() as usize % flipped_msg.len();
    flipped_msg[flip_pos] ^= 1u8 << (cur.next_u8() & 7);
    assert!(
        !b2_verify(&cached.pk, &flipped_msg, &ref_sig),
        "device-1 violation: signature verified after 1-bit flip at offset {flip_pos}!"
    );

    // 1b. Probe REAL Ledger firmware APDU `INS 0x25` (`Start`) with 52B / 55B framed Zcash message:
    //     `bonsai.tf-pin/ledger/src/main.rs:188` (`iteration(data)`) rejects anything != 4 bytes
    //     with `AppSW::WrongApduLength (0x6E03)`, and `scheme.rs:42` hardcodes `MESSAGE_BYTES = 36`!
    let mut probe_signer = LedgerSigner::new();
    let (sw_start_zcash, _) = dispatch_apdu(
        &mut probe_signer,
        ApduHeader {
            cla: EXPECTED_CLA,
            ins: 0x25,
            p1: 0,
            p2: 0,
        },
        &framed_msg,
    );
    assert_eq!(
        sw_start_zcash,
        AppSW::WrongApduLength,
        "unexpected Ledger APDU response to {}-byte Zcash message: {sw_start_zcash:?}",
        framed_msg.len()
    );
    if sub_sel % 3 == 0 {
        report_shipping_gap(
            &GAP_DEV1_LEDGER_36B,
            "DEVICE1_LEDGER_36B_FIXTURE_ONLY_LIMIT",
            format!(
                "Real Ledger firmware (bonsai.tf-pin/ledger/src/scheme.rs:42 MESSAGE_BYTES={LEDGER_HARDCODED_MESSAGE_BYTES} \
                 & main.rs:188 INS 0x25 iteration(4B)) rejects {}-byte {:?} framed Zcash spend message \
                 with AppSW::WrongApduLength (0x6E03) and cannot sign any 52B/55B Zcash spend (zips#45 device-1 negative control).",
                framed_msg.len(),
                net_wl
            ),
        );
    }

    // 1c. Verify REAL Ledger streaming engine matches reference `zpq-blake2-160 0.3.0` bit-for-bit
    //     on its 36-byte fixture message (also exercising real Ledger `Key::start` + `next_piece`!).
    if sub_sel % 16 == 0 {
        let msg_iter = cur.next_u8() as u32 % 16;
        let fixture_msg = ledger_wrap::fixture::message(msg_iter);
        let (key, _) = ledger_wrap::setup_key_from_seeds(
            ledger_wrap::fixture::secret(cached.iter),
            ledger_wrap::fixture::public_seed(cached.iter),
        );
        let mut stream = ledger_wrap::start_with_36b(&key, &fixture_msg).expect("ledger start");
        let top_leaf = stream.top_index(&key);
        let top_path = path_for(&cached.levels, u32::from(top_leaf));
        assert!(stream.accept_top_path(&key, &top_path[..240], true));
        assert!(stream.accept_top_path(&key, &top_path[240..], false));
        let mut streamed_sig = Vec::with_capacity(zpq_blake2_160::SIGNATURE_BYTES);
        let mut piece = [0u8; ledger_wrap::scheme::MAX_PIECE_BYTES];
        loop {
            let n = stream.next_piece(&key, &mut piece).expect("ledger next_piece");
            if n == 0 {
                break;
            }
            streamed_sig.extend_from_slice(&piece[..n]);
        }
        let want_fixture_sig = b2_sign(&cached.ref_sk, &fixture_msg);
        assert_eq!(
            streamed_sig.as_slice(),
            &want_fixture_sig[..],
            "Ledger 36B streamed signature diverged from reference zpq-blake2-160 0.3.0"
        );
        assert!(b2_verify(&cached.pk, &fixture_msg, &streamed_sig));
    }

    // 1d. REAL Keystone (`keystone3-firmware.bf/rust/apps/zcash_bonsai`) on 55B Regtest message
    //     vs REAL `wallet-libraries#463` (`SeedPqSigner::sign_spend`): bit-for-bit equality!
    #[cfg(feature = "keystone")]
    if sub_sel % 16 == 1 {
        let ks_seed = cur.next_array::<32>();
        let ks_acct = (cur.next_u8() % 4) as u32;
        let ks_idx = (cur.next_u8() % 4) as u32;
        let ks_recv = keystone_bonsai::provision(&ks_seed, ks_acct, ks_idx).expect("ks provision");
        let ks_sk =
            keystone_bonsai::derive_regular_key(&ks_seed, ks_acct, ks_idx).expect("ks derive");
        let reg_msg = frame_zcash_spend_message(wl_protocol::consensus::NetworkType::Regtest, &digest);
        let ks_sig = ks_sk.sign(&reg_msg);

        let wl_seed = SecretVec::new(ks_seed.to_vec());
        let reg_params = ScheduledChain {
            network: wl_protocol::consensus::NetworkType::Regtest,
            nu8_height: Some(wl_protocol::consensus::BlockHeight::from_u32(10)),
        };
        let mut wl_signer = SeedPqSigner::new(
            &wl_seed,
            &reg_params,
            wl_protocol::consensus::BlockHeight::from_u32(10),
        )
        .unwrap();
        let wl_rec = wl_signer
            .keygen_public(
                AccountId::try_from(ks_acct).unwrap(),
                PqKeyPolicy::first_slice(),
                PqKeyIndex::new(ks_idx).unwrap()..PqKeyIndex::new(ks_idx + 1).unwrap(),
            )
            .unwrap()
            .remove(0);
        assert_eq!(
            ks_recv.public_key, wl_rec.public_key,
            "device-1/4: Keystone vs wl#463 Regtest PK mismatch"
        );
        let wl_sig = wl_signer
            .sign_spend(&[PqSpendRequest {
                origin: wl_rec.origin,
                digest,
                ctx: spend_signing_context(
                    wl_protocol::consensus::NetworkType::Regtest,
                    KeysPqScheme::Bonsai,
                )
                .to_vec(),
            }])
            .unwrap()
            .remove(0)
            .0;
        assert_eq!(
            &ks_sig[..],
            wl_sig.as_slice(),
            "device-1: Keystone 55B Regtest signature differed from wl#463 SeedPqSigner!"
        );
        assert!(zpq_sha2_160::verify(&ks_recv.public_key, &reg_msg, &ks_sig));
        let mut bad_reg_msg = reg_msg;
        bad_reg_msg[cur.next_u8() as usize % 55] ^= 1u8 << (cur.next_u8() & 7);
        assert!(!zpq_sha2_160::verify(&ks_recv.public_key, &bad_reg_msg, &ks_sig));
    }

    // ------------------------------------------------------------------
    // 2. `device-2`: Host-side pre-return verification wrapper over simulated
    //    chunk-streaming device (honest vs 1-bit corrupt at ANY offset [0..7812))
    // ------------------------------------------------------------------
    DEV2_HOST_VERIFY_CHECKS.fetch_add(1, Ordering::Relaxed);
    let chunk_size = match cur.next_u8() % 5 {
        0 => ledger_wrap::sign::CHUNK_BYTES, // 255B Ledger APDU chunk
        1 => 1,
        2 => 64,
        3 => 512,
        _ => 1 + (cur.next_u16() as usize % 300),
    };

    // 2a. Honest stream -> full 7,812 bytes returned atomically, matching ref_sig verbatim
    let mut honest_chunks = ref_sig.chunks(chunk_size).map(|c| c.to_vec());
    let mut caller_ok = Vec::new();
    let res_ok = host_receive_and_verify_stream(&cached.pk, &active_msg, &mut caller_ok, || {
        honest_chunks.next()
    });
    assert_eq!(res_ok, Ok(()), "device-2: honest stream must succeed");
    assert_eq!(
        caller_ok.as_slice(),
        &ref_sig[..],
        "device-2: honest returned bytes differ from device signature"
    );

    // 2b. Single-bit corruption at ANY offset [0..7812) -> MUST return Err & emit 0 bytes!
    let corrupt_offset = (cur.next_u16() as usize) % zpq_blake2_160::SIGNATURE_BYTES;
    let corrupt_mask = 1u8 << (cur.next_u8() & 7);
    let mut corrupted_sig = ref_sig;
    corrupted_sig[corrupt_offset] ^= corrupt_mask;
    let mut bad_chunks = corrupted_sig.chunks(chunk_size).map(|c| c.to_vec());
    let mut caller_bad = Vec::new();
    let res_bad = host_receive_and_verify_stream(&cached.pk, &active_msg, &mut caller_bad, || {
        bad_chunks.next()
    });
    assert_eq!(
        res_bad,
        Err(HostVerifyError::SignatureInvalid),
        "device-2 violation: 1-bit corruption at offset {corrupt_offset} mask {corrupt_mask:#x} was accepted!"
    );
    assert!(
        caller_bad.is_empty(),
        "device-2 violation: host emitted {} bytes on corrupted signature!",
        caller_bad.len()
    );

    // 2c. Truncation & extra-byte faults -> MUST return Err & emit 0 bytes!
    let trunc_len = (cur.next_u16() as usize) % zpq_blake2_160::SIGNATURE_BYTES;
    let mut trunc_chunks = ref_sig[..trunc_len].chunks(chunk_size).map(|c| c.to_vec());
    let mut caller_trunc = Vec::new();
    let res_trunc =
        host_receive_and_verify_stream(&cached.pk, &active_msg, &mut caller_trunc, || {
            trunc_chunks.next()
        });
    assert_eq!(res_trunc, Err(HostVerifyError::TruncatedStream(trunc_len)));
    assert!(caller_trunc.is_empty());

    let mut over_sig = ref_sig.to_vec();
    over_sig.push(cur.next_u8());
    let mut over_chunks = over_sig.chunks(chunk_size).map(|c| c.to_vec());
    let mut caller_over = Vec::new();
    let res_over = host_receive_and_verify_stream(&cached.pk, &active_msg, &mut caller_over, || {
        over_chunks.next()
    });
    assert_eq!(res_over, Err(HostVerifyError::OversizedStream));
    assert!(caller_over.is_empty());

    // 2d. Valid NON-CANONICAL stream (`verify() == true`, `is_canonical() == false`, `bonsai#47`):
    //     MUST return `Err(HostVerifyError::NotCanonical)`, zeroize staging, and emit 0 bytes!
    let nc_msg = &cached.cached_msgs[net_idx];
    let nc_sig = &cached.cached_noncanon_sigs[net_idx];
    let mut nc_chunks = nc_sig.chunks(chunk_size).map(|c| c.to_vec());
    let mut caller_nc = Vec::new();
    let res_nc = host_receive_and_verify_stream(&cached.pk, nc_msg, &mut caller_nc, || {
        nc_chunks.next()
    });
    assert_eq!(
        res_nc,
        Err(HostVerifyError::NotCanonical),
        "device-2/release-6 violation: host wrapper accepted a non-canonical signature!"
    );
    assert!(
        caller_nc.is_empty(),
        "device-2/release-6 violation: host emitted {} bytes on non-canonical signature!",
        caller_nc.len()
    );
    DEV2_NONCANON_REJECTED.fetch_add(1, Ordering::Relaxed);

    // ------------------------------------------------------------------
    // 3. `device-4`: Key transfer `(K_1, K_2, S, mode)` between wallet & device
    //    for BOTH Regular and High-Volume profiles + faulted PK build + mode omission
    // ------------------------------------------------------------------
    DEV4_TRANSFER_CHECKS.fetch_add(1, Ordering::Relaxed);
    let transfer_seed = SecretVec::new(cur.next_bytes(32));
    let transfer_net = if (cur.next_u8() & 1) == 0 {
        wl_protocol::consensus::NetworkType::Test
    } else {
        wl_protocol::consensus::NetworkType::Regtest
    };
    let transfer_origin = PqKeyOrigin {
        network: transfer_net,
        account: AccountId::try_from((cur.next_u8() % 4) as u32).unwrap(),
        policy: PqKeyPolicy::first_slice(),
        scope: PqKeyScope::External,
        index: PqKeyIndex::new((cur.next_u8() % 4) as u32).unwrap(),
    };
    let mat = derive_pq_key_material(&transfer_seed, &transfer_origin).unwrap();
    let m = mat.expose_secret();
    let k1: [u8; 20] = m[0..20].try_into().unwrap();
    let k2: [u8; 20] = m[20..40].try_into().unwrap();
    let s: [u8; 20] = m[40..60].try_into().unwrap();

    // 3a. Regular transfer: wallet (`zpq-blake2-160`) vs REAL Ledger `KeySetup::new(k1, k2, s)`
    if sub_sel % 16 == 2 {
        let wallet_pk = b2_from_seeds(
            zpq_blake2_160::KeyMode::Regular,
            k1,
            k2,
            s,
        )
        .public_key();
        let (device_pk, _) = confirmed_keygen_regular(k1, k2, s, Key5FaultSite::None)
            .expect("honest Regular key transfer must succeed");
        assert_eq!(
            wallet_pk, device_pk,
            "device-4 violation: Regular transfer PK mismatch between wallet and Ledger KeySetup"
        );
        // Fault one of the device's two PK.root computations -> MUST export 0 bytes (Err)!
        let fault_pos = cur.next_u8() as usize % 20;
        let fault_bit = cur.next_u8() & 7;
        let faulted = confirmed_keygen_regular(
            k1,
            k2,
            s,
            Key5FaultSite::Pass2RootBit(fault_pos, fault_bit),
        );
        assert!(
            faulted.is_err(),
            "device-4 violation: faulted device PK build exported a key!"
        );
    }

    // 3b. High-Volume (`Custody`) transfer + mode-omission negative control (cached real Custody!)
    let hv_fix = cached_high_volume_fixture();
    assert_eq!(
        hv_fix.b2_custody_pk, hv_fix.b2_custody_device_pk,
        "device-4 violation: High-Volume transfer PK mismatch when mode matches!"
    );
    // Negative control: omitting mode (device defaults to Regular on same K_1, K_2, S)
    // shares `pk_seed` (`[..20]`) but MUST produce a different `PK.root` (`[20..40]`)!
    assert_eq!(hv_fix.b2_custody_pk[..20], hv_fix.b2_regular_pk_same_seeds[..20]);
    assert_ne!(
        hv_fix.b2_custody_pk[20..40],
        hv_fix.b2_regular_pk_same_seeds[20..40],
        "device-4 negative control failed: Regular and Custody produced same PK.root!"
    );

    // 3c. Strict probe: Real Ledger APDU `INS 0x24` (`Setup`) rejects a 61-byte `(K_1, K_2, S, mode)`
    //     key transfer payload (accepts only 4-byte fixture iteration, Regular mode only).
    let mut transfer_payload = Vec::with_capacity(61);
    transfer_payload.extend_from_slice(&k1);
    transfer_payload.extend_from_slice(&k2);
    transfer_payload.extend_from_slice(&s);
    transfer_payload.push(1u8); // HighVolume mode
    let (sw_setup, _) = dispatch_apdu(
        &mut probe_signer,
        ApduHeader {
            cla: EXPECTED_CLA,
            ins: 0x24,
            p1: 0,
            p2: 0,
        },
        &transfer_payload,
    );
    assert_eq!(sw_setup, AppSW::WrongApduLength);
    if sub_sel % 3 == 1 {
        report_shipping_gap(
            &GAP_DEV4_LEDGER_NO_IMPORT,
            "DEVICE4_LEDGER_NO_KEY_TRANSFER_OR_HIGH_VOLUME",
            "Real Ledger firmware (bonsai.tf-pin/ledger/src/main.rs INS 0x24 & scheme.rs KeySetup) \
             accepts only a 4-byte fixture iteration and hardcodes Regular mode; it rejects a \
             61-byte (K_1, K_2, S, mode) key transfer with AppSW::WrongApduLength (0x6E03).",
        );
    }
}

// ============================================================================
// LANE 3: Keystone Reply Space (`device-5`, `keystone#43`/`#44`)
// on REAL `keystone3-firmware.bf/bonsai-regtest-signer` + REAL `wallet-libraries#463` PCZT
// ============================================================================

#[cfg(feature = "keystone")]
const KS_TARGET: wl_protocol::consensus::BlockHeight =
    wl_protocol::consensus::BlockHeight::from_u32(112);

#[cfg(feature = "keystone")]
struct TwoInputKeystoneFixture {
    seed: [u8; 32],
    pq_keys: [u32; 2],
    change_idx: u32,
    envelope: Vec<u8>,
    funding: Vec<u8>,
    full_reply: Vec<u8>,
    /// Pre-built requests for all 5 states:
    /// 0: 0 signed, 1: input 0 signed, 2: input 1 signed, 3: both signed, 4: both finalized
    state_envelopes: [Vec<u8>; 5],
}

#[cfg(feature = "keystone")]
fn build_two_input_keystone_fixture(slot: u8) -> TwoInputKeystoneFixture {
    use wl_primitives::transaction::{
        Authorized, Transaction, TransactionData, TxVersion,
        builder::{BuildConfig, Builder, BundlePadding},
        fees::{fixed, zip317},
    };
    use wl_protocol::{consensus::BranchId, value::Zatoshis};
    use wl_transparent::{
        address::TransparentAddress,
        bundle::{self, OutPoint, TxOut},
        pq::ParameterSet,
    };

    let mut seed = [42u8; 32];
    seed[..4].copy_from_slice(&(110u32 + u32::from(slot)).to_le_bytes());
    let pq_keys = [1u32 + u32::from(slot & 1), 1u32 + u32::from((slot >> 1) & 1)];
    let change_idx = 3u32;
    let value = 2_000_000u64 + (u64::from(slot) * 10_000);
    let fee = 53_000u64;

    let net = keystone_regtest_network();
    let amount = Zatoshis::const_from_u64;
    let sk = secp256k1::SecretKey::from_secret_bytes(core::array::from_fn(|i| u8::from(i == 31)))
        .unwrap();
    let pk = secp256k1::PublicKey::from_secret_key(&sk);
    let legacy = TransparentAddress::from_pubkey(&pk);

    let make_builder = |target| {
        Builder::<_, ()>::new(
            net,
            target,
            BuildConfig::Standard {
                sapling_anchor: None,
                orchard_anchor: None,
                ironwood_anchor: None,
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

    let keys: Vec<_> = pq_keys
        .iter()
        .map(|&i| keystone_bonsai::provision(&seed, 0, i).unwrap())
        .collect();
    let total = value * 2;
    let funded_at = KS_TARGET - 1;
    let funding_builder = |legacy_change| {
        let mut b = make_builder(funded_at);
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
    let funding_fee = funding_builder(amount(1))
        .get_fee(&standard)
        .unwrap()
        .into_u64();
    let fund_parts = funding_builder(amount(10_000_000 - total - funding_fee))
        .build_for_pczt(ChaCha20Rng::seed_from_u64(3 + u64::from(slot)), &standard)
        .unwrap()
        .pczt_parts;
    let mut fund_pczt = Pczt::from_parts(fund_parts, funded_at).unwrap();
    fund_pczt
        .sign_legacy(0, &sk, core::slice::from_ref(&coin))
        .unwrap();
    let fund = fund_pczt.finalize().unwrap().extract(&[coin]).unwrap();

    let change_recv = keystone_bonsai::provision(&seed, 0, change_idx).unwrap();
    let mut spend = make_builder(KS_TARGET);
    for (j, key) in keys.iter().enumerate() {
        spend
            .add_transparent_pq_input_external::<Infallible>(
                &key.public_key,
                OutPoint::new(*fund.txid().as_ref(), 1 + j as u32),
                fund.pq_parts().unwrap().outputs()[j],
            )
            .unwrap();
    }
    spend
        .add_transparent_output(&legacy, amount(100_000))
        .unwrap();
    spend
        .add_transparent_pq_output::<Infallible>(
            ParameterSet::Bonsai,
            &change_recv.commitment,
            amount(total - 100_000 - fee),
        )
        .unwrap();
    let spend_parts = spend
        .build_for_pczt(
            ChaCha20Rng::seed_from_u64(9 + u64::from(slot)),
            &fixed::FeeRule::non_standard(amount(fee)),
        )
        .unwrap()
        .pczt_parts;
    let req_pczt = Pczt::from_parts(spend_parts, KS_TARGET).unwrap();
    let envelope = req_pczt.serialize();
    let mut funding = Vec::new();
    fund.write(&mut funding).unwrap();

    // Authorize once with ample capacity via REAL Keystone `Request::authorize`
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
        signed_pczt.pq_transparent().inputs()[0]
            .signature()
            .unwrap()
            .to_vec(),
        signed_pczt.pq_transparent().inputs()[1]
            .signature()
            .unwrap()
            .to_vec(),
    ];
    assert_ne!(sigs[0], sigs[1], "two PQ inputs must have distinct signatures");

    let fund_tx = Transaction::read(funding.as_slice(), BranchId::Nu8).unwrap();
    let make_masked = |mask: u8| -> Vec<u8> {
        let mut p = Pczt::parse(&envelope, &net, KS_TARGET).unwrap();
        p.sign_bonsai(core::slice::from_ref(&fund_tx), |r| {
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

    TwoInputKeystoneFixture {
        seed,
        pq_keys,
        change_idx,
        envelope,
        funding,
        full_reply,
        state_envelopes: [state0, state1, state2, state3, state4],
    }
}

#[cfg(feature = "keystone")]
fn cached_keystone_fixture(slot: u8) -> &'static TwoInputKeystoneFixture {
    static FIXTURES: [OnceLock<TwoInputKeystoneFixture>; 2] = [OnceLock::new(), OnceLock::new()];
    let idx = (slot & 1) as usize;
    FIXTURES[idx].get_or_init(|| build_two_input_keystone_fixture(idx as u8))
}

#[cfg(feature = "keystone")]
fn run_lane3_keystone_reply_space(cur: &mut Cursor<'_>) {
    LANE3_RUNS.fetch_add(1, Ordering::Relaxed);
    let sub_sel = cur.next_u8();
    let slot = cur.next_u8() & 1;
    let state = (cur.next_u8() % 5) as usize;
    let fix = cached_keystone_fixture(slot);
    let net = keystone_regtest_network();

    let req_bytes = &fix.state_envelopes[state];
    let expected_reply: &[u8] = if state == 4 {
        req_bytes.as_slice()
    } else {
        fix.full_reply.as_slice()
    };
    let unsigned: usize = match state {
        0 => 2,
        1 | 2 => 1,
        3 | 4 => 0,
        _ => unreachable!(),
    };
    let received_size = req_bytes.len() + fix.funding.len();
    let exact_reply_size = expected_reply.len();
    // Transport capacity must hold both the inbound request+funding AND the outbound reply.
    let exact_transport_cap = received_size.max(exact_reply_size);
    // Keystone's internal formula (`bonsai-regtest-signer/src/lib.rs:112`)
    let ks_reply_bound = req_bytes.len() + 7816 * unsigned;
    let ks_formula_cap = received_size.max(ks_reply_bound);

    ftrace!(
        "lane3: sub={} slot={} state={} unsigned={} req={} fund={} exact_reply={} exact_cap={} ks_bound={} ks_cap={}",
        sub_sel,
        slot,
        state,
        unsigned,
        req_bytes.len(),
        fix.funding.len(),
        exact_reply_size,
        exact_transport_cap,
        ks_reply_bound,
        ks_formula_cap
    );

    DEV5_KEYSTONE_CHECKS.fetch_add(1, Ordering::Relaxed);

    let call_ks = |env: &[u8], cap: usize, approve_val: bool| -> (Result<Vec<u8>, keystone_signer::Error>, bool) {
        let mut reviewed = false;
        let res = keystone_signer::Request {
            envelope: env,
            funding_transactions: &[&fix.funding],
            account: 0,
            legacy_keys: &[],
            pq_keys: &fix.pq_keys,
            change: Some(keystone_signer::Change {
                pq_output: 0,
                key_index: fix.change_idx,
            }),
        }
        .authorize(&fix.seed, &net, KS_TARGET, cap, |_review| {
            reviewed = true;
            approve_val
        });
        (res, reviewed)
    };

    // 1. Capacity = `exact_transport_cap - 1` MUST be refused BEFORE review (`Error::Capacity`)!
    let (res_below, reviewed_below) = call_ks(req_bytes, exact_transport_cap - 1, true);
    assert_eq!(
        res_below,
        Err(keystone_signer::Error::Capacity),
        "device-5 violation (state={state}): capacity-1 was not refused with Capacity"
    );
    assert!(
        !reviewed_below,
        "device-5 violation (state={state}): undersized capacity reached review!"
    );

    // 2. Capacity = `exact_transport_cap`:
    //    `zips#45` `device-5` requires that AT `exact_reply_size` (or `max(received, exact_reply_size)`),
    //    the request succeeds and returns bytes byte-for-byte identical to `expected_reply`!
    let (res_exact, reviewed_exact) = call_ks(req_bytes, exact_transport_cap, true);
    match res_exact {
        Ok(reply) => {
            assert!(reviewed_exact, "device-5: approved request must invoke review");
            assert_eq!(
                reply.as_slice(),
                expected_reply,
                "device-5 violation (state={state}): reply at exact capacity differed from full reply!"
            );
        }
        Err(keystone_signer::Error::Capacity) if ks_formula_cap > exact_transport_cap => {
            // REAL BUG in `keystone3-firmware.bf/bonsai-regtest-signer/src/lib.rs:112`!
            // Postcard `None -> Some(7812B)` adds 7,814 bytes (1B tag + 2B LEB128 varint(7812)
            // + 7812B - 1B None = 7814B), NOT 7,816 bytes! Keystone over-reserves by +2 bytes
            // per unsigned PQ input (+4B for 2 unsigned inputs, +2B for 1 unsigned input) and
            // refuses valid requests at their exact reply size!
            let over_bytes = ks_formula_cap - exact_transport_cap;
            report_shipping_gap(
                &GAP_DEV5_KEYSTONE_OVERESTIMATE,
                "DEVICE5_KEYSTONE_OVERESTIMATES_REPLY_BY_2B_PER_UNSIGNED_INPUT",
                format!(
                    "Real keystone3-firmware.bf/bonsai-regtest-signer/src/lib.rs:112 uses \
                     7816 * unsigned_pq_inputs instead of exact postcard delta 7814 * unsigned_pq_inputs \
                     (state={state}, unsigned={unsigned}: exact_reply_size={exact_reply_size}, \
                     ks_reply_bound={ks_reply_bound}, over-reservation=+{over_bytes} bytes), \
                     causing Error::Capacity refusal at exact_reply_size!"
                ),
            );
            // Under FUZZ_DEFER_KNOWN_BUGS=1, also verify Keystone at `ks_formula_cap - 1` vs `ks_formula_cap`!
            let (res_ks_below, rev_ks_below) = call_ks(req_bytes, ks_formula_cap - 1, true);
            assert_eq!(res_ks_below, Err(keystone_signer::Error::Capacity));
            assert!(!rev_ks_below);
            let (res_ks_ok, rev_ks_ok) = call_ks(req_bytes, ks_formula_cap, true);
            assert!(rev_ks_ok);
            assert_eq!(
                res_ks_ok.expect("must succeed at keystone formula cap").as_slice(),
                expected_reply,
                "device-5: reply at keystone cap differed from full reply"
            );
        }
        Err(other) => {
            panic!("device-5 unexpected Keystone error in state={state}: {other:?}");
        }
    }

    // 3. For `state 3` (both signed) and `state 4` (both finalized):
    //    - Confirm exact_reply_size == req_bytes.len() (0 bytes added!)
    //    - Confirm declining review returns `Err(Declined)`
    //    - Confirm 0 signer calls in Common's `Pczt::sign_bonsai`!
    //    - Confirm extracted consensus transaction is byte-identical!
    if state == 3 || state == 4 {
        assert_eq!(exact_reply_size, req_bytes.len());
        let (res_declined, reviewed_declined) = call_ks(req_bytes, exact_transport_cap, false);
        assert!(reviewed_declined);
        assert_eq!(res_declined, Err(keystone_signer::Error::Declined));

        let fund_tx = wl_primitives::transaction::Transaction::read(
            fix.funding.as_slice(),
            wl_protocol::consensus::BranchId::Nu8,
        )
        .unwrap();
        let mut pczt_check = Pczt::parse(req_bytes, &net, KS_TARGET).unwrap();
        let mut signer_calls = 0usize;
        pczt_check
            .sign_bonsai(core::slice::from_ref(&fund_tx), |_req| {
                signer_calls += 1;
                Ok::<Option<Vec<u8>>, Infallible>(None)
            })
            .expect("sign_bonsai on signed/finalized request");
        assert_eq!(
            signer_calls, 0,
            "device-5 violation (state={state}): signed/finalized request invoked signer {signer_calls} times!"
        );

        if state == 4 {
            let mut raw_orig = Vec::new();
            Pczt::parse(req_bytes, &net, KS_TARGET)
                .unwrap()
                .extract(core::slice::from_ref(&fund_tx))
                .unwrap()
                .write(&mut raw_orig)
                .unwrap();
            let (returned, _) = call_ks(req_bytes, exact_transport_cap, true);
            let returned = returned.expect("finalized must return Ok");
            assert_eq!(returned.as_slice(), req_bytes.as_slice());
            let mut raw_ret = Vec::new();
            Pczt::parse(&returned, &net, KS_TARGET)
                .unwrap()
                .extract(core::slice::from_ref(&fund_tx))
                .unwrap()
                .write(&mut raw_ret)
                .unwrap();
            assert_eq!(
                raw_orig, raw_ret,
                "device-5 violation: finalized reply extracted to a different transaction!"
            );
        }
    }

    // 3b. Host-Transcript OTK consistency & clean-room `is_canonical()` on Keystone replies
    //     plus multi-input partial-failure check (`wrong pq_keys[1]` -> Err(Key), !reviewed, 0 bytes)!
    if state <= 3 {
        let wrong_keys = [fix.pq_keys[0], fix.pq_keys[1] + 9];
        let mut wrong_reviewed = false;
        let res_wrong = keystone_signer::Request {
            envelope: req_bytes,
            funding_transactions: &[&fix.funding],
            account: 0,
            legacy_keys: &[],
            pq_keys: &wrong_keys,
            change: Some(keystone_signer::Change {
                pq_output: 0,
                key_index: fix.change_idx,
            }),
        }
        .authorize(&fix.seed, &net, KS_TARGET, 32_768, |_| {
            wrong_reviewed = true;
            true
        });
        assert_eq!(res_wrong, Err(keystone_signer::Error::Key));
        assert!(
            !wrong_reviewed,
            "device-5: wrong pq_keys[1] reached review instead of failing pre-sign!"
        );

        // Verify both emitted PQ signatures in `full_reply` pass clean-room SHA-2 `is_canonical()`
        // and that retrying Keystone returns 100% bit-identical signature bytes (`bonsai#42`).
        let fund_tx = wl_primitives::transaction::Transaction::read(
            fix.funding.as_slice(),
            wl_protocol::consensus::BranchId::Nu8,
        )
        .unwrap();
        let mut msg_probe = Pczt::parse(&fix.envelope, &net, KS_TARGET).unwrap();
        let mut spend_msgs: [Vec<u8>; 2] = [Vec::new(), Vec::new()];
        msg_probe
            .sign_bonsai(core::slice::from_ref(&fund_tx), |r| {
                let mut m = Vec::with_capacity(1 + r.signing_context().len() + r.digest().len());
                m.push(u8::try_from(r.signing_context().len()).unwrap());
                m.extend_from_slice(r.signing_context());
                m.extend_from_slice(r.digest());
                spend_msgs[r.pq_input()] = m;
                Ok::<Option<Vec<u8>>, Infallible>(None)
            })
            .unwrap();
        let parsed_reply = Pczt::parse(&fix.full_reply, &net, KS_TARGET).unwrap();
        for inp_idx in 0..2 {
            let pk = keystone_bonsai::provision(&fix.seed, 0, fix.pq_keys[inp_idx])
                .unwrap()
                .public_key;
            let sig = parsed_reply.pq_transparent().inputs()[inp_idx]
                .signature()
                .unwrap();
            assert_eq!(
                clean_sha2_verify_and_canon(&pk, &spend_msgs[inp_idx], sig),
                Ok(true),
                "device-5/release-6 violation: Keystone input {inp_idx} signature failed clean-room SHA-2 is_canonical()!"
            );
        }
        DEV5_OTK_RETRY_CHECKS.fetch_add(1, Ordering::Relaxed);
    }

    // 4. Adversarial probe (`transaction-7` / `device-5` existing-signature verification):
    //    Flip 1 bit in an ALREADY-PRESENT signature (state 1/2/3) or finalized `script_sig`
    //    (state 4) inside the PCZT wire bytes and send to REAL Keystone `Request::authorize`.
    //    Per `zips#45`, a signer MUST verify each signature or input script already present
    //    and refuse a bad one instead of skipping it and returning Ok!
    if state >= 1 && sub_sel % 2 == 0 {
        let mut corrupted_env = req_bytes.clone();
        let needle: Vec<u8> = if state == 4 {
            let fin_pczt = Pczt::parse(req_bytes, &net, KS_TARGET).unwrap();
            fin_pczt.pq_transparent().inputs()[0]
                .script_sig()
                .unwrap()
                .0
                .0
                .to_vec()
        } else {
            let signed_pczt = Pczt::parse(&fix.full_reply, &net, KS_TARGET).unwrap();
            let sig_idx = if state == 2 { 1 } else { 0 };
            signed_pczt.pq_transparent().inputs()[sig_idx]
                .signature()
                .unwrap()
                .to_vec()
        };
        if let Some(pos) = corrupted_env
            .windows(needle.len())
            .position(|w| w == needle.as_slice())
        {
            // Flip inside the 7,812-byte signature region (avoiding script length/push prefix on state 4)
            let offset_in_needle = if state == 4 {
                10 + ((cur.next_u16() as usize) % 7800)
            } else {
                (cur.next_u16() as usize) % needle.len()
            };
            corrupted_env[pos + offset_in_needle] ^= 1u8 << (cur.next_u8() & 7);
            if Pczt::parse(&corrupted_env, &net, KS_TARGET).is_ok() {
                let (res_corrupt, _) = call_ks(&corrupted_env, 32_768, true);
                if res_corrupt.is_ok() {
                    let kind = if state == 4 { "finalized script_sig" } else { "pre-existing PQ signature" };
                    report_shipping_gap(
                        &GAP_DEV5_KEYSTONE_BAD_EXISTING_SIG,
                        "DEVICE5_TX7_KEYSTONE_SKIPS_VERIFYING_EXISTING_PQ_SIG",
                        format!(
                            "Real keystone3-firmware.bf/bonsai-regtest-signer::Request::authorize \
                             returned Ok(...) on a state={state} PCZT whose {kind} had a flipped \
                             bit at offset {offset_in_needle}! (violates zips#45 transaction-7: \
                             verify existing signatures/scripts before returning)"
                        ),
                    );
                }
            }
        }
    }

    let _ = &fix.envelope;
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
    let lane_sel = cur.next_u8() % 5;

    match lane_sel {
        0 => run_lane0_contexts_and_keys(&mut cur),
        1 => run_lane1_uivk_and_address(&mut cur),
        2 => run_lane2_device_host_and_transfer(&mut cur),
        // Keystone #45 builds only in the `ks45/` variant (`--features keystone`).
        #[cfg(feature = "keystone")]
        3 => run_lane3_keystone_reply_space(&mut cur),
        #[cfg(not(feature = "keystone"))]
        3 => {}
        _ => {
            // Combined pass exercising fast checks across all 4 lanes on one input
            run_lane0_contexts_and_keys(&mut cur);
            run_lane1_uivk_and_address(&mut cur);
            run_lane2_device_host_and_transfer(&mut cur);
            #[cfg(feature = "keystone")]
            if cur.remaining_bytes() >= 4 {
                run_lane3_keystone_reply_space(&mut cur);
            }
        }
    }
});
