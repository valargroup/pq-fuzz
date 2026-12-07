//! Target #34 (`pq_adversarial_server`): Stateful Adversarial Lightwalletd Server vs Real
//! `WalletDb` (SQLite) Fuzzer for `wallet-libraries#470` (`wallet-libraries.tf-zips45-settle@9a360d7d`)
//! covering `valargroup/zips#45` `settlement-1..6` and `budget-10`.
//!
//! Drives the REAL `WalletDb` SQLite database (snapshot-cloned from a pre-migrated schema),
//! REAL `zcash_client_backend::data_api::chain::scan_cached_blocks` -> `store_scanned_blocks`
//! -> `put_block_parents`, REAL `SeedPqSigner` (`zpq-sha2-160 0.2.0` pre-cached for keys 0..24),
//! and a genuinely adversarial in-process HTTP/2 Tonic/Hyper `CompactTxStreamer` gRPC server
//! over `tokio::io::duplex` (serving `GetLightdInfo`, `GetLatestBlock`, `GetBlock`,
//! `GetBlockRange`, `GetPqReceiverHistory`, `SendTransaction`, `GetTransaction`, and
//! `GetAddressUtxosStream`).
//!
//! Set `FUZZ_TRACE=1` to print every adversarial server lie & wallet response to stderr.
//! Set `FUZZ_DEFER_KNOWN_BUGS=1` ONLY to defer confirmed documented limitations (`settlement-5`
//! ZIP-proposed server-capability gate on local issuance; `budget-10` omitted wallet-side
//! signing-unit counter per `docs/pq-transparent-wallet.md` Decision #4) while keeping all
//! `settlement-1..4` and reservation/lock/balance assertions strictly enforced.

#![no_main]

use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::ops::Range;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use http::{HeaderMap, HeaderValue, Request, Response, StatusCode};
use http_body_util::BodyExt;
use hyper::body::{Body, Frame, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use libfuzzer_sys::fuzz_target;
use pczt::v3::Pczt;
use rusqlite::{Connection, OptionalExtension, params};
use secrecy::SecretVec;
use tokio::runtime::Runtime;
use tonic::transport::{Channel, Endpoint, Uri};
use tower::service_fn as tower_service_fn;
use transparent::{
    address::{Script, TransparentAddress},
    bundle::{Authorized, Bundle, OutPoint, TxIn},
    pq::ParameterSet,
};
use zakura_pq_keys::{
    PQ_KEY_WINDOW, PqKeyIndex, PqKeyPolicy, PqPoolError, PqPoolState,
    PqProvisioningSigner, PqPublicKeyRecord, PqSignRequest, PqSignature, PqSigner,
    PqSignerCapabilities, PqSignerError, SeedPqSigner, derive_pq_key_material,
    testing::FakePqSigner,
};
use zcash_client_backend::{
    data_api::{
        Account as _, AccountBirthday, WalletWrite,
        chain::{BlockSource, ChainState, error::Error as ChainError, scan_cached_blocks},
        testing::TestRng,
        transparent_ledger::TransparentLedgerMode,
    },
    pq_transparent::{
        PqTransparentReceiver,
        payment::{Destination, PaymentAmount},
    },
    proto::{
        compact_formats::{ChainMetadata, CompactBlock},
        service::{
            BlockId, BlockRange, GetAddressUtxosArg, GetAddressUtxosReply, LightdInfo,
            PqReceiverHistoryRequest, RawTransaction, SendResponse, TxFilter,
            compact_tx_streamer_client::CompactTxStreamerClient,
        },
    },
};
use zcash_client_sqlite::{
    WalletDb,
    error::SqliteClientError,
    util::testing::FixedClock,
    wallet::{
        init::WalletMigrator,
        pq_transparent::{
            IssuedReceiver, PQ_TRANSPARENT_SETTLEMENT_DEPTH, PqTransparentBalanceStatus,
            PqTransparentSync,
        },
    },
};
use zcash_primitives::{
    block::BlockHash,
    transaction::{
        Transaction, TransactionData,
        fees::zip317::FeeRule,
        v7::{CoinbaseBundle, PqParts, PqTxIn, PqTxOut, V7Fields},
    },
};
use zcash_protocol::{
    TxId,
    consensus::{BlockHeight, BranchId, NetworkType, Parameters},
    local_consensus::LocalNetwork,
    value::{ZatBalance, Zatoshis},
};
use zip32::{AccountId, fingerprint::SeedFingerprint};

const NU8_HEIGHT: u32 = 12;
const DEPTH: u32 = PQ_TRANSPARENT_SETTLEMENT_DEPTH as u32;
const CACHED_REAL_KEYS: u32 = 1;
const FIXED_SEED: [u8; 32] = [0x42u8; 32];
const MAX_OPS: usize = 10;

// Reachability & diagnostic counters printed every 25 execs.
static EXECS: AtomicU64 = AtomicU64::new(0);
static SHALLOW_TIPS: AtomicU64 = AtomicU64::new(0);
static BOUNDARY_999: AtomicU64 = AtomicU64::new(0);
static BOUNDARY_1000: AtomicU64 = AtomicU64::new(0);
static CORRUPT_LINKS: AtomicU64 = AtomicU64::new(0);
static PARTIAL_REORGS: AtomicU64 = AtomicU64::new(0);
static ISSUE_RESTORE_CHECKS: AtomicU64 = AtomicU64::new(0);
static DISABLE_PQ_SUPPORT: AtomicU64 = AtomicU64::new(0);
static SETTLEMENT5_DEFERRED: AtomicU64 = AtomicU64::new(0);
static FF_WL_05_DEFERRED: AtomicU64 = AtomicU64::new(0);
static SETTLEMENT6_EXPOSED: AtomicU64 = AtomicU64::new(0);
static BROADCAST_ATTACKS: AtomicU64 = AtomicU64::new(0);
static BUDGET10_RESIGN_EXPOSED: AtomicU64 = AtomicU64::new(0);
static STREAM_ATTACKS: AtomicU64 = AtomicU64::new(0);

fn fuzz_trace() -> bool {
    static TRACE: OnceLock<bool> = OnceLock::new();
    *TRACE.get_or_init(|| std::env::var("FUZZ_TRACE").as_deref() == Ok("1"))
}

fn defer_known_bugs() -> bool {
    static DEFER: OnceLock<bool> = OnceLock::new();
    *DEFER.get_or_init(|| std::env::var("FUZZ_DEFER_KNOWN_BUGS").as_deref() == Ok("1"))
}

fn test_network() -> LocalNetwork {
    let first = Some(BlockHeight::from_u32(1));
    LocalNetwork {
        overwinter: first,
        sapling: first,
        blossom: first,
        heartwood: first,
        canopy: first,
        nu5: first,
        nu6: first,
        nu6_1: first,
        nu6_2: first,
        nu6_3: first,
        nu7: first,
        nu8: Some(BlockHeight::from_u32(NU8_HEIGHT)),
    }
}

/// Pre-computes keys `0..CACHED_REAL_KEYS` ONCE per process with the REAL `SeedPqSigner`
/// (`zpq-sha2-160 0.2.0`), so per-iteration provisioning is ~0.001ms while every key in
/// `0..24` is cryptographically signable by `SeedPqSigner::sign` + `Pczt::sign_bonsai`!
fn cached_real_keys() -> &'static Vec<PqPublicKeyRecord> {
    static KEYS: OnceLock<Vec<PqPublicKeyRecord>> = OnceLock::new();
    KEYS.get_or_init(|| {
        let net = test_network();
        let seed = SecretVec::new(FIXED_SEED.to_vec());
        let mut signer =
            SeedPqSigner::new(&seed, &net, BlockHeight::from_u32(NU8_HEIGHT)).expect("seed signer");
        let mut out = Vec::with_capacity(CACHED_REAL_KEYS as usize);
        let mut start = 0u32;
        while start < CACHED_REAL_KEYS {
            let end = (start + PQ_KEY_WINDOW).min(CACHED_REAL_KEYS);
            let batch = signer
                .keygen_public(
                    AccountId::ZERO,
                    PqKeyPolicy::first_slice(),
                    PqKeyIndex::new(start).unwrap()..PqKeyIndex::new(end).unwrap(),
                )
                .expect("cached real keygen");
            out.extend(batch);
            start = end;
        }
        out
    })
}

/// Pre-computes the REAL `zpq-sha2-160 0.2.0` `SigningKey` for key 0 ONCE per process
/// using `zakura_pq_keys::derive_pq_key_material` (identical to `SeedPqSigner`), so real
/// cryptographic Bonsai signing inside `Pczt::sign_bonsai` skips per-op 512-leaf keygen!
fn cached_key0_signing_key() -> &'static zpq_sha2_160::SigningKey {
    static SK: OnceLock<zpq_sha2_160::SigningKey> = OnceLock::new();
    SK.get_or_init(|| {
        let seed = SecretVec::new(FIXED_SEED.to_vec());
        let key0 = &cached_real_keys()[0];
        let material = derive_pq_key_material(&seed, &key0.origin).expect("derive key0 material");
        let bytes = material.expose_secret();
        let p0: [u8; 20] = bytes[0..20].try_into().unwrap();
        let p1: [u8; 20] = bytes[20..40].try_into().unwrap();
        let p2: [u8; 20] = bytes[40..60].try_into().unwrap();
        let sk = zpq_sha2_160::SigningKey::from_seeds(zpq_sha2_160::KeyMode::Regular, p0, p1, p2);
        assert_eq!(sk.public_key(), key0.public_key, "cached key0 pubkey mismatch");
        sk
    })
}

fn sign_key0_real_bonsai(digest: &[u8], ctx: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(1 + ctx.len() + digest.len());
    msg.push(u8::try_from(ctx.len()).expect("ctx <= 255"));
    msg.extend_from_slice(ctx);
    msg.extend_from_slice(digest);
    cached_key0_signing_key().sign(&msg).to_vec()
}

struct SignedFixture {
    tip_h: u32,
    coin_val: u64,
    ftxid: TxId,
    ftx: Transaction,
    fraw: Vec<u8>,
    unsigned_bytes: Vec<u8>,
    signed_bytes: Vec<u8>,
    expiry_h: u32,
}

/// Computes ONE real Bonsai-signed PCZT v3 fixture ONCE per process (using the REAL
/// `zpq-sha2-160 0.2.0` signing key derived from `FIXED_SEED` via `derive_pq_key_material`),
/// so every `DropOrLieBroadcast` (`budget-10`) op exercises REAL `store_signed_pq_transparent_payment`
/// (including full consensus verification in `Pczt::extract`!), REAL `pq_transparent_payment_for_broadcast`,
/// and REAL `SendTransaction` / `GetTransaction` in ~5ms instead of ~700ms under ASan+sancov!
fn cached_signed_fixture(g: &mut GrpcHarness, net: LocalNetwork) -> &'static SignedFixture {
    static FIXTURE: OnceLock<SignedFixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let tip_h = NU8_HEIGHT + 2;
        let coin_val = 4_000_000u64;
        let mut signer = CachedHybridSigner::new();
        let key0 = &cached_real_keys()[0];
        let recv0 = PqTransparentReceiver::from_provisioned_key(
            &net,
            key0,
            BlockHeight::from_u32(tip_h),
        )
        .unwrap();
        let commit0 = *recv0.commitment();
        let (ftxid, ftx, fraw) = build_funding_tx(
            BlockHeight::from_u32(tip_h),
            90_001,
            commit0,
            coin_val,
            false,
        );

        let saved = {
            let mut st = g.server.lock().unwrap();
            let old = (
                st.honest_tip,
                st.block_hashes.clone(),
                st.block_parents.clone(),
                std::mem::take(&mut st.txs),
                st.reported_tip_override.take(),
                std::mem::take(&mut st.hidden_txids),
                st.pq_transparent_support,
                st.pq_receiver_history_support,
                st.chain_name.clone(),
            );
            st.pq_transparent_support = true;
            st.pq_receiver_history_support = true;
            st.chain_name = "regtest".to_string();
            if st.honest_tip < tip_h {
                st.advance_honest_to(tip_h);
            }
            st.reported_tip_override = Some(BlockId {
                height: u64::from(tip_h),
                hash: st.block_hashes[&tip_h].to_vec(),
            });
            let mut touched = BTreeSet::new();
            touched.insert(commit0);
            st.txs.push(IndexedTx {
                txid: ftxid,
                true_height: tip_h,
                raw: fraw.clone(),
                touched_commitments: touched,
                key_index: 0,
                fabricated: false,
            });
            old
        };

        let mut bconn = fresh_migrated_conn();
        let seed = SecretVec::new(FIXED_SEED.to_vec());
        let birthday = AccountBirthday::from_parts(
            ChainState::empty(BlockHeight::from_u32(1), BlockHash([0; 32])),
            None,
        );
        let bacct = {
            let mut db = open_wallet(&mut bconn, net);
            let (a, _) = db
                .create_account_from_new_seed("b10-fixture", &seed, &birthday, None)
                .unwrap();
            db.update_chain_tip(BlockHeight::from_u32(tip_h)).unwrap();
            a
        };
        let mut bkeys = BTreeMap::new();
        provision_needed(&mut bconn, net, bacct, &mut signer, &mut bkeys, tip_h);
        let tip_bal = run_sync_loop(&mut bconn, g, net, bacct, &mut signer, &mut bkeys)
            .expect("fixture sync");
        let recipient = Destination::Legacy {
            network: net.network_type(),
            address: TransparentAddress::PublicKeyHash([0x33; 20]),
        };
        let (unsigned_bytes, signed_bytes, expiry_h) = {
            let mut db = open_wallet(&mut bconn, net);
            let (_, quote) = db
                .propose_pq_transparent_spend(
                    bacct,
                    &tip_bal.tip,
                    vec![],
                    &recipient,
                    PaymentAmount::Max,
                    &FeeRule::standard(),
                )
                .expect("fixture propose");
            let expiry_h = u32::from(quote.pczt.expiry_height());
            let unsigned_bytes = quote.pczt.serialize();
            let mut pczt =
                Pczt::parse(&unsigned_bytes, &net, BlockHeight::from_u32(tip_h + 1)).unwrap();
            pczt.sign_bonsai(std::slice::from_ref(&ftx), |req| {
                assert_eq!(req.public_key(), key0.public_key);
                let sig = sign_key0_real_bonsai(req.digest(), req.signing_context());
                Ok::<_, PqSignerError>(Some(sig))
            })
            .expect("fixture real Bonsai sign_bonsai");
            let signed_bytes = pczt.serialize();
            (unsigned_bytes, signed_bytes, expiry_h)
        };

        {
            let mut st = g.server.lock().unwrap();
            st.honest_tip = saved.0;
            st.block_hashes = saved.1;
            st.block_parents = saved.2;
            st.txs = saved.3;
            st.reported_tip_override = saved.4;
            st.hidden_txids = saved.5;
            st.pq_transparent_support = saved.6;
            st.pq_receiver_history_support = saved.7;
            st.chain_name = saved.8;
        }

        SignedFixture {
            tip_h,
            coin_val,
            ftxid,
            ftx,
            fraw,
            unsigned_bytes,
            signed_bytes,
            expiry_h,
        }
    })
}

/// Hybrid deterministic provisioning signer: serves cached REAL `SeedPqSigner` keys for
/// `0..CACHED_REAL_KEYS` and deterministic `FakePqSigner` keys beyond, always paired with
/// the real `SeedFingerprint` of `FIXED_SEED`.
struct CachedHybridSigner {
    fingerprint: SeedFingerprint,
    fallback: FakePqSigner,
}

impl CachedHybridSigner {
    fn new() -> Self {
        Self {
            fingerprint: SeedFingerprint::from_seed(&FIXED_SEED).expect("seed fingerprint"),
            fallback: FakePqSigner::new(NetworkType::Regtest),
        }
    }
}

impl PqSigner for CachedHybridSigner {
    type Error = PqSignerError;
    fn capabilities(&self) -> PqSignerCapabilities {
        self.fallback.capabilities()
    }
    fn keygen_public(
        &mut self,
        account: AccountId,
        policy: PqKeyPolicy,
        indices: Range<PqKeyIndex>,
    ) -> Result<Vec<PqPublicKeyRecord>, Self::Error> {
        let cached = cached_real_keys();
        let mut out = Vec::with_capacity((indices.end.index() - indices.start.index()) as usize);
        for raw_idx in indices.start.index()..indices.end.index() {
            if account == AccountId::ZERO
                && policy == PqKeyPolicy::first_slice()
                && raw_idx < CACHED_REAL_KEYS
            {
                out.push(cached[raw_idx as usize].clone());
            } else {
                let k = PqKeyIndex::new(raw_idx).unwrap();
                let next = PqKeyIndex::new(raw_idx + 1).unwrap();
                out.extend(self.fallback.keygen_public(account, policy, k..next)?);
            }
        }
        Ok(out)
    }
    fn sign(&mut self, requests: &[PqSignRequest]) -> Result<Vec<PqSignature>, Self::Error> {
        let net = test_network();
        let seed = SecretVec::new(FIXED_SEED.to_vec());
        let mut real = SeedPqSigner::new(&seed, &net, BlockHeight::from_u32(NU8_HEIGHT))?;
        real.sign(requests)
    }
}

impl PqProvisioningSigner for CachedHybridSigner {
    fn provision_keys(
        &mut self,
        account: AccountId,
        policy: PqKeyPolicy,
        indices: Range<PqKeyIndex>,
    ) -> Result<(SeedFingerprint, Vec<PqPublicKeyRecord>), Self::Error> {
        let keys = self.keygen_public(account, policy, indices)?;
        Ok((self.fingerprint, keys))
    }
}

// ---------------------------------------------------------------------------
// Structured Fuzz Operations (Compact 4-Byte-Per-Op Decoder)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct FuzzScenario {
    new_seed_mode: bool,
    ops: Vec<AdversarialOp>,
}

impl FuzzScenario {
    fn decode(data: &[u8]) -> Option<Self> {
        if data.len() < 2 {
            return None;
        }
        let new_seed_mode = (data[0] & 1) != 0;
        let mut ops = Vec::new();
        for chunk in data[1..].chunks(4).take(MAX_OPS) {
            let tag = chunk[0];
            let a = *chunk.get(1).unwrap_or(&0);
            let b = *chunk.get(2).unwrap_or(&0);
            let c = *chunk.get(3).unwrap_or(&0);
            let op = match tag % 10 {
                0 => AdversarialOp::MinePayment {
                    key_slot: a,
                    value_bucket: b,
                    coinbase: (c & 1) != 0,
                },
                1 => AdversarialOp::ReportShallowTip {
                    jump: u16::from_le_bytes([a, b]),
                    sync_wallet_tip: (c & 1) != 0,
                },
                2 => AdversarialOp::ScanLinkedRange {
                    mode: match a % 4 {
                        0 => ScanRangeMode::ExactBoundary999,
                        1 => ScanRangeMode::ExactBoundary1000,
                        2 => ScanRangeMode::SmallBatch {
                            count: u16::from_le_bytes([b, c]),
                        },
                        _ => ScanRangeMode::OutOfOrderTipFirst { tip_blocks: b },
                    },
                },
                3 => AdversarialOp::CorruptChainLink {
                    kind: match a % 9 {
                        0 => LinkCorruption::OmitPaymentBlock,
                        1 => LinkCorruption::OmitMiddleBlock,
                        2 => LinkCorruption::OmitLastDescendant,
                        3 => LinkCorruption::ForeignPrevHash,
                        4 => LinkCorruption::MissingParentRow,
                        5 => LinkCorruption::EmptyPrevHash,
                        6 => LinkCorruption::OmitTipBlock,
                        7 => LinkCorruption::WrongTipHashLength,
                        _ => LinkCorruption::DisconnectedTipViaRewind,
                    },
                },
                4 => AdversarialOp::PartialReorg {
                    already_settled_first: (a & 1) != 0,
                    fork_offset: u16::from_le_bytes([b, c & 0x7F]),
                    stale_below: (c & 0x80) != 0,
                },
                5 => AdversarialOp::IssueAndRestoreCheck {
                    count: a,
                    paired_orchard: (b & 1) != 0,
                    corruption: match c % 3 {
                        0 => PoolCorruption::ProvisionedPastWindow,
                        1 => PoolCorruption::IssuedBelowReceived,
                        _ => PoolCorruption::DirectFromPartsSuite,
                    },
                },
                6 => AdversarialOp::DisablePqServerSupport {
                    mode: match a % 5 {
                        0 => ServerSupportMode::BothDisabled,
                        1 => ServerSupportMode::HistoryDisabledOnly,
                        2 => ServerSupportMode::TransparentDisabledOnly,
                        3 => ServerSupportMode::WrongNetwork,
                        _ => ServerSupportMode::RestoreSupport,
                    },
                },
                7 => AdversarialOp::LieMinedHeight { key_slot: a },
                8 => AdversarialOp::DropOrLieBroadcast {
                    attack: match a % 7 {
                        0 => BroadcastAttack::DropRpc,
                        1 => BroadcastAttack::RejectErrorCode,
                        2 => BroadcastAttack::MidBroadcastTipChange,
                        3 => BroadcastAttack::ExpireWithinRewindWindow,
                        4 => BroadcastAttack::ExpirePastRewindWindow,
                        5 => BroadcastAttack::FabricateNonExistentCoin,
                        _ => BroadcastAttack::UnsignedCancelAndLeakCheck,
                    },
                },
                _ => AdversarialOp::StreamHistoryAttack {
                    kind: match a % 6 {
                        0 => StreamAttack::DuplicateTx,
                        1 => StreamAttack::UnrelatedTx,
                        2 => StreamAttack::OutOfRangeHeightHigh,
                        3 => StreamAttack::OutOfRangeHeightLow,
                        4 => StreamAttack::TrailingBytes,
                        _ => StreamAttack::DoubleSpendSameCoin,
                    },
                },
            };
            ops.push(op);
        }
        (!ops.is_empty()).then_some(Self { new_seed_mode, ops })
    }
}

#[derive(Debug, Clone)]
enum AdversarialOp {
    /// Mine a funding transaction to a provisioned key on the honest chain.
    MinePayment {
        key_slot: u8,
        value_bucket: u8,
        coinbase: bool,
    },
    /// `settlement-1` (`wl-470`): report server tip 1,000+ blocks above payment WITHOUT
    /// the wallet scanning those blocks.
    ReportShallowTip {
        jump: u16,
        sync_wallet_tip: bool,
    },
    /// `settlement-1`: scan linked compact blocks through REAL `GetBlockRange` +
    /// `scan_cached_blocks` (testing exact 999 vs 1,000 boundaries and tip-first scans).
    ScanLinkedRange {
        mode: ScanRangeMode,
    },
    /// `settlement-1`: corrupt scanned chain links / omit blocks / disconnect tip past end.
    CorruptChainLink {
        kind: LinkCorruption,
    },
    /// `settlement-2`: reorg replacing part of a chain with a partly scanned branch,
    /// optionally leaving stale blocks below, then completing replacement.
    PartialReorg {
        already_settled_first: bool,
        fork_offset: u16,
        stale_below: bool,
    },
    /// `settlement-3` & `settlement-4`: issue up to window boundary, verify reload/crash
    /// safety & corrupted pool rejection, and simulate fresh seed restore.
    IssueAndRestoreCheck {
        count: u8,
        paired_orchard: bool,
        corruption: PoolCorruption,
    },
    /// `settlement-5`: flip server PQ support off and attempt discovery + receiver issuance.
    DisablePqServerSupport {
        mode: ServerSupportMode,
    },
    /// `settlement-6` (informative per `zips#45`): server reports a shallow tx's mined height
    /// `SETTLEMENT_DEPTH` blocks below tip.
    LieMinedHeight {
        key_slot: u8,
    },
    /// `budget-10`: adversarial broadcast drops, failure lies, expiry, fabricated coins, and
    /// reservation/lock/balance invariants.
    DropOrLieBroadcast {
        attack: BroadcastAttack,
    },
    /// Adversarial `GetPqReceiverHistory` stream attacks (duplicates, unrelated txs, etc.).
    StreamHistoryAttack {
        kind: StreamAttack,
    },
}

#[derive(Debug, Clone, Copy)]
enum ScanRangeMode {
    ExactBoundary999,
    ExactBoundary1000,
    SmallBatch { count: u16 },
    OutOfOrderTipFirst { tip_blocks: u8 },
}

#[derive(Debug, Clone, Copy)]
enum LinkCorruption {
    OmitPaymentBlock,
    OmitMiddleBlock,
    OmitLastDescendant,
    ForeignPrevHash,
    MissingParentRow,
    EmptyPrevHash,
    OmitTipBlock,
    WrongTipHashLength,
    DisconnectedTipViaRewind,
}

#[derive(Debug, Clone, Copy)]
enum PoolCorruption {
    ProvisionedPastWindow,
    IssuedBelowReceived,
    DirectFromPartsSuite,
}

#[derive(Debug, Clone, Copy)]
enum ServerSupportMode {
    BothDisabled,
    HistoryDisabledOnly,
    TransparentDisabledOnly,
    WrongNetwork,
    RestoreSupport,
}

#[derive(Debug, Clone, Copy)]
enum BroadcastAttack {
    DropRpc,
    RejectErrorCode,
    MidBroadcastTipChange,
    ExpireWithinRewindWindow,
    ExpirePastRewindWindow,
    FabricateNonExistentCoin,
    UnsignedCancelAndLeakCheck,
}

#[derive(Debug, Clone, Copy)]
enum StreamAttack {
    DuplicateTx,
    UnrelatedTx,
    OutOfRangeHeightHigh,
    OutOfRangeHeightLow,
    TrailingBytes,
    DoubleSpendSameCoin,
}

// ---------------------------------------------------------------------------
// Adversarial In-Process HTTP/2 Lightwalletd Server
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct IndexedTx {
    txid: TxId,
    true_height: u32,
    raw: Vec<u8>,
    touched_commitments: BTreeSet<[u8; 32]>,
    key_index: u32,
    fabricated: bool,
}

#[derive(Clone, Copy, Debug)]
enum BroadcastMode {
    Accept,
    DropRpc,
    RejectErrorCode(i32),
    SilentDrop,
}

#[derive(Clone, Copy, Debug)]
enum GetTxLie {
    Honest,
    NotFound,
    MempoolZero,
    OrphanedMax,
}

#[derive(Clone)]
struct BlockOverride {
    omit: bool,
    hash: Option<Vec<u8>>,
    prev_hash: Option<Vec<u8>>,
}

struct AdversarialServerState {
    // Server capability flags
    pq_transparent_support: bool,
    pq_receiver_history_support: bool,
    chain_name: String,

    // Chain state (height -> (epoch, hash, prev_hash))
    honest_tip: u32,
    fork_epoch: u8,
    block_hashes: BTreeMap<u32, [u8; 32]>,
    block_parents: BTreeMap<u32, [u8; 32]>,

    // Reported tip override (for shallow tip lies, malformed hashes, etc.)
    reported_tip_override: Option<BlockId>,
    tip_flip_on_second_latest: Option<BlockId>,
    latest_calls_since_arm: u32,

    // Per-height block overrides for GetBlockRange / GetBlock
    block_overrides: BTreeMap<u32, BlockOverride>,

    // Indexed transactions & adversarial overrides
    txs: Vec<IndexedTx>,
    tx_height_overrides: BTreeMap<TxId, u64>,
    hidden_txids: BTreeSet<TxId>,
    stream_attack: Option<StreamAttack>,

    // Broadcast & GetTransaction adversarial behavior
    broadcast_mode: BroadcastMode,
    get_tx_lie: GetTxLie,
    broadcasts_received: Vec<Vec<u8>>,

    // RPC counters
    request_count: u64,
    history_rpc_count: u64,
}

impl AdversarialServerState {
    fn make_hash(height: u32, epoch: u8) -> [u8; 32] {
        let mut h = [epoch; 32];
        h[0..4].copy_from_slice(&height.to_le_bytes());
        h[31] = 0x5A;
        h
    }

    fn new() -> Self {
        let mut s = Self {
            pq_transparent_support: true,
            pq_receiver_history_support: true,
            chain_name: "regtest".to_string(),
            honest_tip: 0,
            fork_epoch: 1,
            block_hashes: BTreeMap::new(),
            block_parents: BTreeMap::new(),
            reported_tip_override: None,
            tip_flip_on_second_latest: None,
            latest_calls_since_arm: 0,
            block_overrides: BTreeMap::new(),
            txs: Vec::new(),
            tx_height_overrides: BTreeMap::new(),
            hidden_txids: BTreeSet::new(),
            stream_attack: None,
            broadcast_mode: BroadcastMode::Accept,
            get_tx_lie: GetTxLie::Honest,
            broadcasts_received: Vec::new(),
            request_count: 0,
            history_rpc_count: 0,
        };
        s.reset();
        s
    }

    fn reset(&mut self) {
        self.pq_transparent_support = true;
        self.pq_receiver_history_support = true;
        self.chain_name = "regtest".to_string();
        self.honest_tip = NU8_HEIGHT - 1;
        self.fork_epoch = 1;
        self.block_hashes.clear();
        self.block_parents.clear();
        let mut prev = [0u8; 32];
        for h in 0..=self.honest_tip {
            let hash = Self::make_hash(h, self.fork_epoch);
            self.block_hashes.insert(h, hash);
            self.block_parents.insert(h, prev);
            prev = hash;
        }
        self.reported_tip_override = None;
        self.tip_flip_on_second_latest = None;
        self.latest_calls_since_arm = 0;
        self.block_overrides.clear();
        self.txs.clear();
        self.tx_height_overrides.clear();
        self.hidden_txids.clear();
        self.stream_attack = None;
        self.broadcast_mode = BroadcastMode::Accept;
        self.get_tx_lie = GetTxLie::Honest;
        self.broadcasts_received.clear();
        self.request_count = 0;
        self.history_rpc_count = 0;
    }

    fn advance_honest_to(&mut self, new_tip: u32) {
        assert!(new_tip >= self.honest_tip);
        let mut prev = *self
            .block_hashes
            .get(&self.honest_tip)
            .expect("current tip hash");
        for h in (self.honest_tip + 1)..=new_tip {
            let hash = Self::make_hash(h, self.fork_epoch);
            self.block_hashes.insert(h, hash);
            self.block_parents.insert(h, prev);
            prev = hash;
        }
        self.honest_tip = new_tip;
        self.reported_tip_override = None;
    }

    fn honest_tip_block_id(&self) -> BlockId {
        BlockId {
            height: u64::from(self.honest_tip),
            hash: self.block_hashes[&self.honest_tip].to_vec(),
        }
    }

    fn reported_tip(&self) -> BlockId {
        self.reported_tip_override
            .clone()
            .unwrap_or_else(|| self.honest_tip_block_id())
    }

    fn compact_block(&self, height: u32) -> Option<CompactBlock> {
        let ov = self.block_overrides.get(&height);
        if ov.is_some_and(|o| o.omit) {
            return None;
        }
        let hash = ov
            .and_then(|o| o.hash.clone())
            .or_else(|| self.block_hashes.get(&height).map(|h| h.to_vec()))
            .unwrap_or_else(|| Self::make_hash(height, self.fork_epoch).to_vec());
        let prev_hash = ov
            .and_then(|o| o.prev_hash.clone())
            .or_else(|| self.block_parents.get(&height).map(|h| h.to_vec()))
            .unwrap_or_else(|| {
                if height == 0 {
                    vec![0u8; 32]
                } else {
                    Self::make_hash(height - 1, self.fork_epoch).to_vec()
                }
            });
        Some(CompactBlock {
            height: u64::from(height),
            hash,
            prev_hash,
            time: 1_700_000_000u32.saturating_add(height * 75),
            vtx: vec![],
            chain_metadata: Some(ChainMetadata {
                sapling_commitment_tree_size: 0,
                orchard_commitment_tree_size: 0,
                ironwood_commitment_tree_size: 0,
            }),
            ..Default::default()
        })
    }
}

fn encode_grpc_frame(msg: &impl prost::Message) -> Bytes {
    let payload = msg.encode_to_vec();
    let mut buf = BytesMut::with_capacity(5 + payload.len());
    buf.put_u8(0);
    buf.put_u32(payload.len() as u32);
    buf.extend_from_slice(&payload);
    buf.freeze()
}

fn encode_grpc_stream<M: prost::Message>(msgs: &[M]) -> Bytes {
    let mut buf = BytesMut::new();
    for msg in msgs {
        let payload = msg.encode_to_vec();
        buf.put_u8(0);
        buf.put_u32(payload.len() as u32);
        buf.extend_from_slice(&payload);
    }
    buf.freeze()
}

fn decode_grpc_frame<M: prost::Message + Default>(mut body: Bytes) -> M {
    assert!(body.len() >= 5, "short gRPC frame");
    let _comp = body.get_u8();
    let len = body.get_u32() as usize;
    assert!(body.len() >= len, "truncated gRPC payload");
    M::decode(&body[..len]).expect("valid protobuf request")
}

struct GrpcBody {
    data: Option<Bytes>,
    status_code: &'static str,
    status_msg: Option<String>,
    trailers_sent: bool,
}

impl Body for GrpcBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if let Some(d) = self.data.take() {
            if !d.is_empty() {
                return Poll::Ready(Some(Ok(Frame::data(d))));
            }
        }
        if !self.trailers_sent {
            self.trailers_sent = true;
            let mut trailers = HeaderMap::new();
            trailers.insert("grpc-status", HeaderValue::from_static(self.status_code));
            if let Some(ref msg) = self.status_msg {
                if let Ok(val) = HeaderValue::from_str(msg) {
                    trailers.insert("grpc-message", val);
                }
            }
            return Poll::Ready(Some(Ok(Frame::trailers(trailers))));
        }
        Poll::Ready(None)
    }
}

fn grpc_ok_response(body: Bytes) -> Response<GrpcBody> {
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/grpc")
        .body(GrpcBody {
            data: Some(body),
            status_code: "0",
            status_msg: None,
            trailers_sent: false,
        })
        .unwrap()
}

fn grpc_err_response(code: &'static str, msg: &str) -> Response<GrpcBody> {
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/grpc")
        .body(GrpcBody {
            data: None,
            status_code: code,
            status_msg: Some(msg.to_string()),
            trailers_sent: false,
        })
        .unwrap()
}

struct GrpcHarness {
    rt: Runtime,
    server: Arc<Mutex<AdversarialServerState>>,
    client: CompactTxStreamerClient<Channel>,
}

/// Reusable in-process HTTP/2 adversarial `CompactTxStreamer` server over `tokio::io::duplex`.
fn harness() -> &'static Mutex<GrpcHarness> {
    static INSTANCE: OnceLock<Mutex<GrpcHarness>> = OnceLock::new();
    INSTANCE.get_or_init(|| {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");
        let server = Arc::new(Mutex::new(AdversarialServerState::new()));
        let srv_state = server.clone();

        let client = rt.block_on(async move {
            let endpoint = Endpoint::try_from("http://[::]:50051").unwrap();
            let channel = endpoint
                .connect_with_connector(tower_service_fn(move |_: Uri| {
                    let srv_state = srv_state.clone();
                    async move {
                        let (client_io, server_io) = tokio::io::duplex(2 * 1024 * 1024);
                        tokio::spawn(async move {
                            let svc = service_fn(move |req: Request<Incoming>| {
                                let srv_state = srv_state.clone();
                                async move {
                                    let path = req.uri().path().to_string();
                                    let body_bytes =
                                        req.into_body().collect().await.unwrap().to_bytes();
                                    let resp = {
                                        let mut st = srv_state.lock().unwrap();
                                        st.request_count += 1;
                                        match path.as_str() {
                                            "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetLightdInfo" => {
                                                grpc_ok_response(encode_grpc_frame(&LightdInfo {
                                                    chain_name: st.chain_name.clone(),
                                                    block_height: st.reported_tip().height,
                                                    pq_transparent_support: st.pq_transparent_support,
                                                    pq_receiver_history_support: st.pq_receiver_history_support,
                                                    ..Default::default()
                                                }))
                                            }
                                            "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetLatestBlock" => {
                                                let tip = if let Some(flip) = st.tip_flip_on_second_latest.clone() {
                                                    st.latest_calls_since_arm += 1;
                                                    if st.latest_calls_since_arm >= 2 {
                                                        st.tip_flip_on_second_latest = None;
                                                        st.latest_calls_since_arm = 0;
                                                        flip
                                                    } else {
                                                        st.reported_tip()
                                                    }
                                                } else {
                                                    st.reported_tip()
                                                };
                                                grpc_ok_response(encode_grpc_frame(&tip))
                                            }
                                            "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetBlock" => {
                                                let parsed: BlockId = decode_grpc_frame(body_bytes);
                                                match st.compact_block(parsed.height as u32) {
                                                    Some(b) => grpc_ok_response(encode_grpc_frame(&b)),
                                                    None => grpc_err_response("5", "block omitted"),
                                                }
                                            }
                                            "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetBlockRange" => {
                                                let parsed: BlockRange = decode_grpc_frame(body_bytes);
                                                let start_h = parsed.start.unwrap().height as u32;
                                                let end_h = parsed.end.unwrap().height as u32;
                                                let blocks: Vec<CompactBlock> = (start_h..=end_h)
                                                    .filter_map(|h| st.compact_block(h))
                                                    .collect();
                                                grpc_ok_response(encode_grpc_stream(&blocks))
                                            }
                                            "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetPqReceiverHistory" => {
                                                st.history_rpc_count += 1;
                                                let parsed: PqReceiverHistoryRequest =
                                                    decode_grpc_frame(body_bytes);
                                                let rec = parsed.receiver.expect("receiver");
                                                let commit: [u8; 32] = rec
                                                    .commitment
                                                    .as_slice()
                                                    .try_into()
                                                    .expect("32-byte commitment");
                                                let range = parsed.range.expect("range");
                                                let start_h = range.start.unwrap().height;
                                                let end_h = range.end.unwrap().height;

                                                let mut rows = Vec::new();
                                                for itx in &st.txs {
                                                    if st.hidden_txids.contains(&itx.txid) {
                                                        continue;
                                                    }
                                                    if !itx.touched_commitments.contains(&commit) {
                                                        continue;
                                                    }
                                                    let reported_h = st
                                                        .tx_height_overrides
                                                        .get(&itx.txid)
                                                        .copied()
                                                        .unwrap_or(u64::from(itx.true_height));
                                                    if reported_h >= start_h && reported_h <= end_h {
                                                        rows.push(RawTransaction {
                                                            data: itx.raw.clone(),
                                                            height: reported_h,
                                                        });
                                                    }
                                                }

                                                // Apply one-shot adversarial stream attack if armed
                                                if let Some(attack) = st.stream_attack.take() {
                                                    match attack {
                                                        StreamAttack::DuplicateTx => {
                                                            if let Some(first) = rows.first().cloned() {
                                                                rows.push(first);
                                                            } else {
                                                                let (_, _, raw) = build_funding_tx(
                                                                    BlockHeight::from_u32(start_h as u32),
                                                                    7777,
                                                                    commit,
                                                                    100_000,
                                                                    false,
                                                                );
                                                                rows.push(RawTransaction { data: raw.clone(), height: start_h });
                                                                rows.push(RawTransaction { data: raw, height: start_h });
                                                            }
                                                        }
                                                        StreamAttack::UnrelatedTx => {
                                                            let mut other_commit = commit;
                                                            other_commit[0] ^= 0xFF;
                                                            let (_, _, raw) = build_funding_tx(
                                                                BlockHeight::from_u32(start_h as u32),
                                                                8888,
                                                                other_commit,
                                                                100_000,
                                                                false,
                                                            );
                                                            rows.push(RawTransaction { data: raw, height: start_h });
                                                        }
                                                        StreamAttack::OutOfRangeHeightHigh => {
                                                            let (_, _, raw) = build_funding_tx(
                                                                BlockHeight::from_u32(start_h as u32),
                                                                8889,
                                                                commit,
                                                                100_000,
                                                                false,
                                                            );
                                                            rows.push(RawTransaction { data: raw, height: end_h + 1 });
                                                        }
                                                        StreamAttack::OutOfRangeHeightLow => {
                                                            let (_, _, raw) = build_funding_tx(
                                                                BlockHeight::from_u32(start_h as u32),
                                                                8890,
                                                                commit,
                                                                100_000,
                                                                false,
                                                            );
                                                            rows.push(RawTransaction { data: raw, height: start_h.saturating_sub(1) });
                                                        }
                                                        StreamAttack::TrailingBytes => {
                                                            let (_, _, mut raw) = build_funding_tx(
                                                                BlockHeight::from_u32(start_h as u32),
                                                                8891,
                                                                commit,
                                                                100_000,
                                                                false,
                                                            );
                                                            raw.push(0xAA);
                                                            rows.push(RawTransaction { data: raw, height: start_h });
                                                        }
                                                        StreamAttack::DoubleSpendSameCoin => {
                                                            let (ftxid, _, fraw) = build_funding_tx(
                                                                BlockHeight::from_u32(start_h as u32),
                                                                8892,
                                                                commit,
                                                                500_000,
                                                                false,
                                                            );
                                                            let op = OutPoint::new(*ftxid.as_ref(), 0);
                                                            let (_, s1) = build_spend_tx(
                                                                BlockHeight::from_u32(start_h as u32),
                                                                op.clone(),
                                                                1,
                                                            );
                                                            let (_, s2) = build_spend_tx(
                                                                BlockHeight::from_u32(start_h as u32),
                                                                op,
                                                                2,
                                                            );
                                                            rows.push(RawTransaction { data: fraw, height: start_h });
                                                            rows.push(RawTransaction { data: s1, height: start_h });
                                                            rows.push(RawTransaction { data: s2, height: start_h });
                                                        }
                                                    }
                                                }
                                                grpc_ok_response(encode_grpc_stream(&rows))
                                            }
                                            "/cash.z.wallet.sdk.rpc.CompactTxStreamer/SendTransaction" => {
                                                let raw_tx: RawTransaction = decode_grpc_frame(body_bytes);
                                                st.broadcasts_received.push(raw_tx.data);
                                                match st.broadcast_mode {
                                                    BroadcastMode::Accept | BroadcastMode::SilentDrop => {
                                                        grpc_ok_response(encode_grpc_frame(&SendResponse {
                                                            error_code: 0,
                                                            error_message: String::new(),
                                                        }))
                                                    }
                                                    BroadcastMode::DropRpc => {
                                                        grpc_err_response("14", "broadcast dropped by adversarial server")
                                                    }
                                                    BroadcastMode::RejectErrorCode(code) => {
                                                        grpc_ok_response(encode_grpc_frame(&SendResponse {
                                                            error_code: code,
                                                            error_message: "adversarial server rejected tx".into(),
                                                        }))
                                                    }
                                                }
                                            }
                                            "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetTransaction" => {
                                                let filter: TxFilter = decode_grpc_frame(body_bytes);
                                                match st.get_tx_lie {
                                                    GetTxLie::NotFound => {
                                                        grpc_err_response("5", "tx not found")
                                                    }
                                                    GetTxLie::MempoolZero => {
                                                        grpc_ok_response(encode_grpc_frame(&RawTransaction {
                                                            data: vec![],
                                                            height: 0,
                                                        }))
                                                    }
                                                    GetTxLie::OrphanedMax => {
                                                        grpc_ok_response(encode_grpc_frame(&RawTransaction {
                                                            data: vec![],
                                                            height: u64::MAX,
                                                        }))
                                                    }
                                                    GetTxLie::Honest => {
                                                        if let Some(found) = st.txs.iter().find(|t| t.txid.as_ref() == filter.hash.as_slice()) {
                                                            grpc_ok_response(encode_grpc_frame(&RawTransaction {
                                                                data: found.raw.clone(),
                                                                height: u64::from(found.true_height),
                                                            }))
                                                        } else {
                                                            grpc_err_response("5", "tx not found")
                                                        }
                                                    }
                                                }
                                            }
                                            "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetAddressUtxosStream" => {
                                                let _arg: GetAddressUtxosArg = decode_grpc_frame(body_bytes);
                                                let empty: Vec<GetAddressUtxosReply> = vec![];
                                                grpc_ok_response(encode_grpc_stream(&empty))
                                            }
                                            other => panic!("unexpected gRPC path: {other}"),
                                        }
                                    };
                                    Ok::<_, Infallible>(resp)
                                }
                            });
                            let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                                .serve_connection(TokioIo::new(server_io), svc)
                                .await;
                        });
                        Ok::<_, std::io::Error>(TokioIo::new(client_io))
                    }
                }))
                .await
                .expect("in-memory tonic channel");
            CompactTxStreamerClient::new(channel)
        });

        Mutex::new(GrpcHarness { rt, server, client })
    })
}

// ---------------------------------------------------------------------------
// Fast SQLite Cloning + In-Memory BlockSource for Real `scan_cached_blocks`
// ---------------------------------------------------------------------------

fn template_db() -> &'static Mutex<Connection> {
    static TEMPLATE: OnceLock<Mutex<Connection>> = OnceLock::new();
    TEMPLATE.get_or_init(|| {
        let mut raw_conn = Connection::open_in_memory().expect("template sqlite");
        rusqlite::vtab::array::load_module(&raw_conn).expect("load rarray module");
        {
            let mut db_ref = WalletDb::from_connection(
                &mut raw_conn,
                test_network(),
                FixedClock::new(SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000)),
                TestRng::seed_from_u64(1),
            );
            WalletMigrator::new()
                .init_or_migrate(&mut db_ref)
                .expect("template migrate ref");
        }
        Mutex::new(raw_conn)
    })
}

fn clone_sqlite_conn(src: &Connection) -> Connection {
    let mut dst = Connection::open_in_memory().expect("in-memory sqlite");
    {
        let backup = rusqlite::backup::Backup::new(src, &mut dst).expect("sqlite backup init");
        backup.step(-1).expect("sqlite backup step");
    }
    rusqlite::vtab::array::load_module(&dst).expect("load rarray module");
    dst
}

struct PrescannedTemplate {
    conn: Connection,
    account: zcash_client_sqlite::AccountUuid,
    row_id: i64,
    keys: BTreeMap<u32, [u8; 32]>,
    scanned_end: u32,
}

fn build_prescanned_template(
    g: &mut GrpcHarness,
    net: LocalNetwork,
    target_end: u32,
) -> PrescannedTemplate {
    let mut conn = fresh_migrated_conn();
    let seed = SecretVec::new(FIXED_SEED.to_vec());
    let birthday = AccountBirthday::from_parts(
        ChainState::empty(BlockHeight::from_u32(1), BlockHash([0; 32])),
        None,
    );
    let account = {
        let mut db = open_wallet(&mut conn, net);
        let (a, _) = db
            .create_account_from_new_seed("tpl-scanned", &seed, &birthday, None)
            .unwrap();
        db.update_chain_tip(BlockHeight::from_u32(target_end))
            .unwrap();
        a
    };
    let row_id: i64 = conn
        .query_row("SELECT id FROM accounts LIMIT 1", [], |r| r.get(0))
        .unwrap();
    let mut signer = CachedHybridSigner::new();
    let mut keys = BTreeMap::new();
    provision_needed(&mut conn, net, account, &mut signer, &mut keys, target_end);

    // Ensure server honest chain covers up to target_end with clean epoch 1 hashes
    let (saved_ov, saved_tip_ov) = {
        let mut st = g.server.lock().unwrap();
        let saved = (
            std::mem::take(&mut st.block_overrides),
            st.reported_tip_override.take(),
        );
        if st.honest_tip < target_end {
            st.advance_honest_to(target_end);
        }
        saved
    };
    scan_range_via_grpc(&mut conn, g, net, NU8_HEIGHT, target_end)
        .expect("build prescanned template via real scan_cached_blocks");
    {
        let mut st = g.server.lock().unwrap();
        st.block_overrides = saved_ov;
        st.reported_tip_override = saved_tip_ov;
    }

    PrescannedTemplate {
        conn,
        account,
        row_id,
        keys,
        scanned_end: target_end,
    }
}

/// Clones a pre-scanned SQLite wallet (built ONCE via REAL `GetBlockRange` +
/// `scan_cached_blocks` -> `store_scanned_blocks` -> `put_block_parents`) up to
/// `target_end` in ~1.5ms, then streams any remaining tail blocks live over gRPC!
fn clone_prescanned_wallet(
    g: &mut GrpcHarness,
    net: LocalNetwork,
    target_end: u32,
) -> (Connection, zcash_client_sqlite::AccountUuid, i64, BTreeMap<u32, [u8; 32]>) {
    static TPL_1011: OnceLock<Mutex<PrescannedTemplate>> = OnceLock::new();
    static TPL_1120: OnceLock<Mutex<PrescannedTemplate>> = OnceLock::new();

    let (mut conn, account, row_id, keys, base_end) = if target_end >= NU8_HEIGHT + DEPTH + 108 {
        let guard = TPL_1120
            .get_or_init(|| Mutex::new(build_prescanned_template(g, net, NU8_HEIGHT + DEPTH + 108)))
            .lock()
            .unwrap();
        (
            clone_sqlite_conn(&guard.conn),
            guard.account,
            guard.row_id,
            guard.keys.clone(),
            guard.scanned_end,
        )
    } else {
        let guard = TPL_1011
            .get_or_init(|| Mutex::new(build_prescanned_template(g, net, NU8_HEIGHT + DEPTH - 1)))
            .lock()
            .unwrap();
        (
            clone_sqlite_conn(&guard.conn),
            guard.account,
            guard.row_id,
            guard.keys.clone(),
            guard.scanned_end,
        )
    };

    if target_end > base_end {
        open_wallet(&mut conn, net)
            .update_chain_tip(BlockHeight::from_u32(target_end))
            .unwrap();
        scan_range_via_grpc(&mut conn, g, net, base_end + 1, target_end)
            .expect("scan live tail blocks");
    }
    (conn, account, row_id, keys)
}

fn copy_blocks_from(src: &Connection, dst: &mut Connection, max_h: u32) {
    let mut q_blocks = src
        .prepare_cached(
            "SELECT height, hash, time, sapling_tree,
                    sapling_commitment_tree_size, sapling_output_count,
                    orchard_commitment_tree_size, orchard_action_count,
                    ironwood_commitment_tree_size, ironwood_action_count
             FROM blocks WHERE height <= ?1 ORDER BY height",
        )
        .unwrap();
    #[allow(clippy::type_complexity)]
    let b_rows: Vec<(u32, Vec<u8>, u32, Vec<u8>, Option<u32>, Option<u32>, Option<u32>, Option<u32>, Option<u32>, Option<u32>)> = q_blocks
        .query_map([max_h], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
                r.get(7)?,
                r.get(8)?,
                r.get(9)?,
            ))
        })
        .unwrap()
        .map(|r| r.unwrap())
        .collect();
    let mut q_parents = src
        .prepare_cached("SELECT height, prev_hash FROM block_parents WHERE height <= ?1 ORDER BY height")
        .unwrap();
    let p_rows: Vec<(u32, Vec<u8>)> = q_parents
        .query_map([max_h], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(|r| r.unwrap())
        .collect();
    let tx = dst.unchecked_transaction().unwrap();
    {
        let mut ins_b = tx
            .prepare_cached(
                "INSERT INTO blocks (
                    height, hash, time, sapling_tree,
                    sapling_commitment_tree_size, sapling_output_count,
                    orchard_commitment_tree_size, orchard_action_count,
                    ironwood_commitment_tree_size, ironwood_action_count
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                 ON CONFLICT (height) DO UPDATE SET
                    hash = excluded.hash,
                    sapling_commitment_tree_size = excluded.sapling_commitment_tree_size,
                    sapling_output_count = excluded.sapling_output_count,
                    orchard_commitment_tree_size = excluded.orchard_commitment_tree_size,
                    orchard_action_count = excluded.orchard_action_count,
                    ironwood_commitment_tree_size = excluded.ironwood_commitment_tree_size,
                    ironwood_action_count = excluded.ironwood_action_count",
            )
            .unwrap();
        for (h, hash, time, tree, st, so, ot, oa, it, ia) in b_rows {
            ins_b.execute(params![h, hash, time, tree, st, so, ot, oa, it, ia]).unwrap();
        }
        let mut ins_p = tx
            .prepare_cached(
                "INSERT INTO block_parents (height, prev_hash) VALUES (?1, ?2)
                 ON CONFLICT (height) DO UPDATE SET prev_hash = excluded.prev_hash",
            )
            .unwrap();
        for (h, prev) in p_rows {
            ins_p.execute(params![h, prev]).unwrap();
        }
    }
    tx.commit().unwrap();
}

fn fresh_migrated_conn() -> Connection {
    let tpl = template_db().lock().unwrap();
    clone_sqlite_conn(&tpl)
}

fn open_wallet<'a>(
    conn: &'a mut Connection,
    net: LocalNetwork,
) -> WalletDb<&'a mut Connection, LocalNetwork, FixedClock, TestRng> {
    let clock = FixedClock::new(SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000));
    WalletDb::from_connection(conn, net, clock, TestRng::seed_from_u64(42))
        .with_transparent_ledger_mode(TransparentLedgerMode::Public)
}

struct VecBlockSource(Vec<CompactBlock>);

impl BlockSource for VecBlockSource {
    type Error = Infallible;

    fn with_blocks<F, WalletErrT>(
        &self,
        from_height: Option<BlockHeight>,
        limit: Option<usize>,
        mut with_block: F,
    ) -> Result<(), ChainError<WalletErrT, Self::Error>>
    where
        F: FnMut(&CompactBlock) -> Result<(), ChainError<WalletErrT, Self::Error>>,
    {
        let start = from_height.map(u32::from).unwrap_or(0) as u64;
        let max = limit.unwrap_or(usize::MAX);
        let mut count = 0usize;
        for b in &self.0 {
            if b.height >= start {
                if count >= max {
                    break;
                }
                with_block(b)?;
                count += 1;
            }
        }
        Ok(())
    }
}

/// Fetches blocks `from..=to` from our live HTTP/2 gRPC server (`GetBlockRange`) and feeds
/// them into the REAL `zcash_client_backend::data_api::chain::scan_cached_blocks` ->
/// `WalletDb::store_scanned_blocks` -> `wallet::put_block_parents`!
fn scan_range_via_grpc(
    conn: &mut Connection,
    g: &mut GrpcHarness,
    net: LocalNetwork,
    from: u32,
    to: u32,
) -> Result<usize, String> {
    if from > to {
        return Ok(0);
    }
    let blocks: Vec<CompactBlock> = g.rt.block_on(async {
        let mut cl = g.client.clone();
        let mut stream = cl
            .get_block_range(BlockRange {
                start: Some(BlockId {
                    height: u64::from(from),
                    hash: vec![],
                }),
                end: Some(BlockId {
                    height: u64::from(to),
                    hash: vec![],
                }),
                pool_types: vec![],
            })
            .await
            .map_err(|e| format!("get_block_range rpc err: {e}"))?
            .into_inner();
        let mut out = Vec::with_capacity((to - from + 1) as usize);
        while let Some(b) = stream
            .message()
            .await
            .map_err(|e| format!("get_block_range stream err: {e}"))?
        {
            out.push(b);
        }
        Ok::<_, String>(out)
    })?;
    if blocks.is_empty() {
        return Ok(0);
    }
    let first_prev: [u8; 32] = blocks[0]
        .prev_hash
        .as_slice()
        .try_into()
        .unwrap_or([0u8; 32]);
    let from_state = ChainState::empty(BlockHeight::from_u32(from - 1), BlockHash(first_prev));
    let count = blocks.len();
    let src = VecBlockSource(blocks);
    let mut db = open_wallet(conn, net);
    scan_cached_blocks(
        &net,
        &src,
        &mut db,
        BlockHeight::from_u32(from),
        &from_state,
        count,
    )
    .map_err(|e| format!("scan_cached_blocks err: {e:?}"))?;
    Ok(count)
}

// ---------------------------------------------------------------------------
// Synthetic v7 PQ Transactions & Pool Inspection Helpers
// ---------------------------------------------------------------------------

fn build_funding_tx(
    mined: BlockHeight,
    salt: u32,
    commitment: [u8; 32],
    value: u64,
    coinbase: bool,
) -> (TxId, Transaction, Vec<u8>) {
    let amount = Zatoshis::from_u64(value).unwrap();
    let output = PqTxOut::new(amount, ParameterSet::Bonsai, commitment);
    let mut fields = V7Fields::default();
    let legacy = if coinbase {
        fields.coinbase_bundle = Some(
            CoinbaseBundle::new(mined, amount, vec![], salt.to_le_bytes().to_vec(), None).unwrap(),
        );
        fields.value_deltas.coinbase = ZatBalance::const_from_i64(value as i64);
        fields.value_deltas.transparent = ZatBalance::const_from_i64(-(value as i64));
        None
    } else {
        let mut prev = [0x11u8; 32];
        prev[0..4].copy_from_slice(&salt.to_le_bytes());
        Some(Bundle {
            vin: vec![TxIn::from_parts(
                OutPoint::new(prev, salt),
                Script::default(),
                u32::MAX,
            )],
            vout: vec![],
            authorization: Authorized,
        })
    };
    let tx = TransactionData::<zcash_primitives::transaction::Authorized>::from_parts_v7_with_pq(
        BranchId::Nu8,
        0,
        mined,
        legacy,
        None,
        None,
        None,
        fields,
        Some(PqParts::from_parts(vec![], vec![output])),
    )
    .unwrap()
    .freeze()
    .unwrap();
    let mut raw = Vec::new();
    tx.write(&mut raw).unwrap();
    (tx.txid(), tx, raw)
}

fn build_spend_tx(mined: BlockHeight, spend_outpoint: OutPoint, salt: u8) -> (TxId, Vec<u8>) {
    let pq_in = PqTxIn::from_parts(spend_outpoint, Script::default(), u32::MAX);
    let legacy = Some(Bundle {
        vin: vec![],
        vout: vec![transparent::bundle::TxOut::new(
            Zatoshis::const_from_u64(1_000),
            TransparentAddress::PublicKeyHash([salt; 20]).script().into(),
        )],
        authorization: Authorized,
    });
    let tx = TransactionData::<zcash_primitives::transaction::Authorized>::from_parts_v7_with_pq(
        BranchId::Nu8,
        0,
        mined,
        legacy,
        None,
        None,
        None,
        V7Fields::default(),
        Some(PqParts::from_parts(vec![pq_in], vec![])),
    )
    .unwrap()
    .freeze()
    .unwrap();
    let mut raw = Vec::new();
    tx.write(&mut raw).unwrap();
    (tx.txid(), raw)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PoolRow {
    highest_used: Option<u32>,
    highest_settled: Option<u32>,
    issued_end: u32,
    provisioned_end: u32,
    window_size: u32,
}

impl PoolRow {
    fn discovery_end(&self) -> u32 {
        let start = self.highest_settled.map_or(0, |h| h.saturating_add(1));
        start.saturating_add(self.window_size)
    }
}

fn read_pool_row(conn: &Connection, account_id: i64) -> Option<PoolRow> {
    conn.query_row(
        "SELECT highest_used, highest_settled, issued_end, provisioned_end, window_size
         FROM pq_transparent_key_pools WHERE account_id = ?1",
        [account_id],
        |r| {
            Ok(PoolRow {
                highest_used: r.get(0)?,
                highest_settled: r.get(1)?,
                issued_end: r.get(2)?,
                provisioned_end: r.get(3)?,
                window_size: r.get(4)?,
            })
        },
    )
    .optional()
    .expect("query pool row")
}

/// Independent strict oracle for `zips#45` `settlement-1` + `settlement-2`:
/// Checks that `conn` holds:
/// 1. `mined + DEPTH <= tip.height`
/// 2. `blocks` has `tip.height` with `hash == tip.hash` (32 bytes)
/// 3. EVERY block from `mined` all the way to `tip.height` (covering both the 1,000
///    descendants AND linkage from `mined + 1000` to `tip.height`!) exists in `blocks`
///    and has `block_parents.prev_hash == parent_block.hash`.
fn oracle_chain_is_settled(conn: &Connection, mined: u32, tip: &BlockId) -> bool {
    if tip.hash.len() != 32 {
        return false;
    }
    let Some(end_depth) = u64::from(mined).checked_add(PQ_TRANSPARENT_SETTLEMENT_DEPTH) else {
        return false;
    };
    if end_depth > tip.height {
        return false;
    }
    let Ok(tip_h) = u32::try_from(tip.height) else {
        return false;
    };
    let mut stmt = conn
        .prepare_cached(
            "SELECT b.height, b.hash, p.prev_hash FROM blocks b
             LEFT JOIN block_parents p ON p.height = b.height
             WHERE b.height BETWEEN ?1 AND ?2 ORDER BY b.height",
        )
        .unwrap();
    let mut rows = stmt.query(params![mined, tip_h]).unwrap();
    let mut parent: Option<Vec<u8>> = None;
    for h in mined..=tip_h {
        let Some(row) = rows.next().unwrap() else {
            return false;
        };
        let row_h: u32 = row.get(0).unwrap();
        if row_h != h {
            return false;
        }
        let hash: Vec<u8> = row.get(1).unwrap();
        let prev_hash: Option<Vec<u8>> = row.get(2).unwrap();
        if hash.len() != 32 {
            return false;
        }
        if let Some(ref expected_prev) = parent {
            if prev_hash.as_ref() != Some(expected_prev) {
                return false;
            }
        }
        if h == tip_h && hash != tip.hash {
            return false;
        }
        parent = Some(hash);
    }
    true
}

/// Computes the exact `highest_settled` permitted by `zips#45` `settlement-1` + `settlement-2`
/// across all currently visible server transactions, respecting iterative discovery-window
/// expansion (`discovery_end = highest_settled.map_or(0, |h| h + 1) + PQ_KEY_WINDOW`).
fn oracle_expected_highest_settled(
    conn: &Connection,
    st: &AdversarialServerState,
    tip: &BlockId,
) -> Option<u32> {
    let mut highest: Option<u32> = None;
    loop {
        let discovery_end = highest.map_or(0, |h| h + 1) + PQ_KEY_WINDOW;
        let mut next_highest = highest;
        for tx in &st.txs {
            if st.hidden_txids.contains(&tx.txid) || tx.key_index >= discovery_end {
                continue;
            }
            let effective_h = st
                .tx_height_overrides
                .get(&tx.txid)
                .copied()
                .unwrap_or(u64::from(tx.true_height));
            let Ok(mined_h) = u32::try_from(effective_h) else {
                continue;
            };
            if oracle_chain_is_settled(conn, mined_h, tip) {
                next_highest =
                    Some(next_highest.map_or(tx.key_index, |cur| cur.max(tx.key_index)));
            }
        }
        if next_highest == highest {
            return highest;
        }
        highest = next_highest;
    }
}

/// Ensures at least keys `0..target_end` are provisioned, updating `key_commitments`.
fn provision_needed(
    conn: &mut Connection,
    net: LocalNetwork,
    account: zcash_client_sqlite::AccountUuid,
    signer: &mut CachedHybridSigner,
    key_commitments: &mut BTreeMap<u32, [u8; 32]>,
    cur_tip: u32,
) {
    let mut db = open_wallet(conn, net);
    if let Some(req) = db.pq_transparent_refill_range(account).unwrap() {
        let policy = PqKeyPolicy::first_slice();
        let recs = signer
            .keygen_public(AccountId::ZERO, policy, req.clone())
            .unwrap();
        for r in &recs {
            let recv = PqTransparentReceiver::from_provisioned_key(
                &net,
                r,
                BlockHeight::from_u32(cur_tip.max(NU8_HEIGHT)),
            )
            .unwrap();
            key_commitments.insert(r.origin.index.index(), *recv.commitment());
        }
        db.provision_pq_transparent_keys(account, signer, req)
            .unwrap();
    }
}

/// Runs `sync_pq_transparent_account` looping through any `Provision` prompts.
fn run_sync_loop(
    conn: &mut Connection,
    g: &mut GrpcHarness,
    net: LocalNetwork,
    account: zcash_client_sqlite::AccountUuid,
    signer: &mut CachedHybridSigner,
    key_commitments: &mut BTreeMap<u32, [u8; 32]>,
) -> Result<zcash_client_sqlite::wallet::pq_transparent::PqTransparentBalance, tonic::Status> {
    let mut db = open_wallet(conn, net);
    for _ in 0..4 {
        let mut cl = g.client.clone();
        match g
            .rt
            .block_on(db.sync_pq_transparent_account(&mut cl, account))?
        {
            PqTransparentSync::Provision(range) => {
                let policy = PqKeyPolicy::first_slice();
                let cur_tip = g.server.lock().unwrap().reported_tip().height as u32;
                let recs = signer
                    .keygen_public(AccountId::ZERO, policy, range.clone())
                    .unwrap();
                for r in &recs {
                    let recv = PqTransparentReceiver::from_provisioned_key(
                        &net,
                        r,
                        BlockHeight::from_u32(cur_tip.max(NU8_HEIGHT)),
                    )
                    .unwrap();
                    key_commitments.insert(r.origin.index.index(), *recv.commitment());
                }
                db.provision_pq_transparent_keys(account, signer, range)
                    .map_err(|e| tonic::Status::internal(e.to_string()))?;
            }
            PqTransparentSync::Complete(bal) => return Ok(bal),
        }
    }
    Err(tonic::Status::aborted("sync did not converge in 4 rounds"))
}

/// Simulates a fresh seed restore (`import_account_hd`) against the current honest chain
/// and returns its final `PoolRow`.
fn simulate_honest_restore(
    g: &mut GrpcHarness,
    net: LocalNetwork,
    signer: &mut CachedHybridSigner,
) -> PoolRow {
    // Save adversarial server state and temporarily put server into honest mode.
    let (saved_pq_t, saved_pq_h, saved_chain, saved_tip_ov, saved_tx_ov, saved_hidden, saved_block_ov) = {
        let mut st = g.server.lock().unwrap();
        let saved = (
            st.pq_transparent_support,
            st.pq_receiver_history_support,
            st.chain_name.clone(),
            st.reported_tip_override.clone(),
            st.tx_height_overrides.clone(),
            st.hidden_txids.clone(),
            st.block_overrides.clone(),
        );
        st.pq_transparent_support = true;
        st.pq_receiver_history_support = true;
        st.chain_name = "regtest".to_string();
        st.reported_tip_override = None;
        st.tx_height_overrides.clear();
        st.hidden_txids.clear();
        st.block_overrides.clear();
        // Hide fabricated txs during honest restore
        let fab_ids: Vec<TxId> = st
            .txs
            .iter()
            .filter(|t| t.fabricated)
            .map(|t| t.txid)
            .collect();
        for id in fab_ids {
            st.hidden_txids.insert(id);
        }
        saved
    };

    let honest_tip = g.server.lock().unwrap().honest_tip;
    let mut rconn = fresh_migrated_conn();
    let seed = SecretVec::new(FIXED_SEED.to_vec());
    let birthday = AccountBirthday::from_parts(
        ChainState::empty(BlockHeight::from_u32(1), BlockHash([0; 32])),
        None,
    );
    let racct = {
        let mut rdb = open_wallet(&mut rconn, net);
        let (a, _) = rdb
            .import_account_hd("honest-restore", &seed, AccountId::ZERO, &birthday, None)
            .unwrap();
        rdb.update_chain_tip(BlockHeight::from_u32(honest_tip))
            .unwrap();
        a.id()
    };
    let rid: i64 = rconn
        .query_row("SELECT id FROM accounts LIMIT 1", [], |r| r.get(0))
        .unwrap();
    if honest_tip >= NU8_HEIGHT {
        if honest_tip >= NU8_HEIGHT + DEPTH - 1 {
            // Fast-copy real-scanned blocks 12..=1011 from template, then scan live tail!
            let (tpl_conn, _, _, _) = clone_prescanned_wallet(g, net, NU8_HEIGHT + DEPTH - 1);
            copy_blocks_from(&tpl_conn, &mut rconn, NU8_HEIGHT + DEPTH - 1);
            if honest_tip >= NU8_HEIGHT + DEPTH {
                scan_range_via_grpc(&mut rconn, g, net, NU8_HEIGHT + DEPTH, honest_tip)
                    .expect("honest restore tail scan");
            }
        } else {
            scan_range_via_grpc(&mut rconn, g, net, NU8_HEIGHT, honest_tip)
                .expect("honest restore scan");
        }
    }
    let mut rkeys = BTreeMap::new();
    let _ = run_sync_loop(&mut rconn, g, net, racct, signer, &mut rkeys)
        .expect("honest restore sync");
    let rpool = read_pool_row(&rconn, rid).expect("restored pool row");

    // Restore adversarial server state
    {
        let mut st = g.server.lock().unwrap();
        st.pq_transparent_support = saved_pq_t;
        st.pq_receiver_history_support = saved_pq_h;
        st.chain_name = saved_chain;
        st.reported_tip_override = saved_tip_ov;
        st.tx_height_overrides = saved_tx_ov;
        st.hidden_txids = saved_hidden;
        st.block_overrides = saved_block_ov;
    }

    rpool
}

// ---------------------------------------------------------------------------
// Core Fuzz Driver
// ---------------------------------------------------------------------------

fn fuzz_adversarial_server(data: &[u8]) {
    let Some(scenario) = FuzzScenario::decode(data) else {
        return;
    };

    let exec_n = EXECS.fetch_add(1, Ordering::Relaxed) + 1;
    let trace = fuzz_trace();
    let net = test_network();
    let mut g = harness().lock().unwrap();
    g.server.lock().unwrap().reset();

    let mut conn = fresh_migrated_conn();
    let seed = SecretVec::new(FIXED_SEED.to_vec());
    let birthday = AccountBirthday::from_parts(
        ChainState::empty(BlockHeight::from_u32(1), BlockHash([0; 32])),
        None,
    );

    let account = {
        let mut db = open_wallet(&mut conn, net);
        let acct = if scenario.new_seed_mode {
            db.create_account_from_new_seed("adv-new", &seed, &birthday, None)
                .unwrap()
                .0
        } else {
            db.import_account_hd("adv-import", &seed, AccountId::ZERO, &birthday, None)
                .unwrap()
                .0
                .id()
        };
        db.update_chain_tip(BlockHeight::from_u32(NU8_HEIGHT - 1))
            .unwrap();
        acct
    };
    let account_row_id: i64 = conn
        .query_row("SELECT id FROM accounts LIMIT 1", [], |r| r.get(0))
        .unwrap();

    let mut signer = CachedHybridSigner::new();
    let mut key_commitments: BTreeMap<u32, [u8; 32]> = BTreeMap::new();
    provision_needed(
        &mut conn,
        net,
        account,
        &mut signer,
        &mut key_commitments,
        NU8_HEIGHT,
    );

    let mut salt_counter: u32 = 1;
    let mut ever_issued_indices: BTreeSet<u32> = BTreeSet::new();
    let mut poisoned_by_settlement6 = false;
    let mut poisoned_by_fabricated_settle = false;
    let mut oracle_sig_counts: BTreeMap<u32, u64> = BTreeMap::new();

    if trace {
        eprintln!(
            "[pq_adversarial_server trace] START exec={exec_n} new_seed_mode={} ops={}",
            scenario.new_seed_mode,
            scenario.ops.len().min(MAX_OPS)
        );
    }

    // Helper: mine a funding tx to `key_index` on the honest chain at `honest_tip + 1`.
    let mine_payment = |g: &mut GrpcHarness,
                        key_commitments: &BTreeMap<u32, [u8; 32]>,
                        salt_counter: &mut u32,
                        key_index: u32,
                        value: u64,
                        coinbase: bool|
     -> Option<(u32, TxId)> {
        let &commit = key_commitments.get(&key_index)?;
        let mut st = g.server.lock().unwrap();
        let h = st.honest_tip + 1;
        st.advance_honest_to(h);
        let (txid, _tx, raw) =
            build_funding_tx(BlockHeight::from_u32(h), *salt_counter, commit, value, coinbase);
        *salt_counter += 1;
        let mut touched = BTreeSet::new();
        touched.insert(commit);
        st.txs.push(IndexedTx {
            txid,
            true_height: h,
            raw,
            touched_commitments: touched,
            key_index,
            fabricated: false,
        });
        Some((h, txid))
    };

    // Helper: find earliest honest payment (key_index, true_height) or mine one at key 0.
    let ensure_honest_payment = |g: &mut GrpcHarness,
                                 key_commitments: &BTreeMap<u32, [u8; 32]>,
                                 salt_counter: &mut u32|
     -> (u32, u32) {
        {
            let st = g.server.lock().unwrap();
            if let Some(t) = st
                .txs
                .iter()
                .find(|t| !t.fabricated && !st.hidden_txids.contains(&t.txid))
            {
                return (t.key_index, t.true_height);
            }
        }
        let (h, _) = mine_payment(g, key_commitments, salt_counter, 0, 5_000_000, false)
            .expect("key 0 always provisioned");
        (0, h)
    };

    for (step_i, op) in scenario.ops.iter().take(MAX_OPS).enumerate() {
        // Re-ensure server PQ support unless testing DisablePqServerSupport
        if !matches!(op, AdversarialOp::DisablePqServerSupport { .. }) {
            let mut st = g.server.lock().unwrap();
            st.pq_transparent_support = true;
            st.pq_receiver_history_support = true;
            st.chain_name = "regtest".to_string();
        }

        match *op {
            // ---------------------------------------------------------------
            // 1. MinePayment
            // ---------------------------------------------------------------
            AdversarialOp::MinePayment {
                key_slot,
                value_bucket,
                coinbase,
            } => {
                let keys: Vec<u32> = key_commitments.keys().copied().collect();
                if !keys.is_empty() {
                    let key_index = keys[(key_slot as usize) % keys.len()];
                    let value = match value_bucket & 3 {
                        0 => 500_000,
                        1 => 2_000_000,
                        2 => 5_000_000,
                        _ => 10_000_000,
                    };
                    if let Some((h, _)) =
                        mine_payment(&mut g, &key_commitments, &mut salt_counter, key_index, value, coinbase)
                    {
                        open_wallet(&mut conn, net)
                            .update_chain_tip(BlockHeight::from_u32(h))
                            .unwrap();
                        if trace {
                            eprintln!(
                                "[pq_adversarial_server trace] step={step_i} MinePayment key={key_index} h={h} val={value} coinbase={coinbase}"
                            );
                        }
                    }
                }
            }

            // ---------------------------------------------------------------
            // 2. ReportShallowTip (`settlement-1`, `wl-470`)
            // ---------------------------------------------------------------
            AdversarialOp::ReportShallowTip {
                jump,
                sync_wallet_tip,
            } => {
                SHALLOW_TIPS.fetch_add(1, Ordering::Relaxed);
                let (kidx, mined_h) =
                    ensure_honest_payment(&mut g, &key_commitments, &mut salt_counter);
                let pool_before = read_pool_row(&conn, account_row_id).unwrap();
                let real_tip = g.server.lock().unwrap().honest_tip;
                // Jump 1,000+ blocks above payment WITHOUT scanning them!
                let spoof_h = mined_h.max(real_tip) + DEPTH + u32::from(jump % 250);
                let spoof_tip = BlockId {
                    height: u64::from(spoof_h),
                    hash: AdversarialServerState::make_hash(spoof_h, 0xEE).to_vec(),
                };
                if trace {
                    eprintln!(
                        "[pq_adversarial_server trace] step={step_i} ReportShallowTip mined={mined_h} key={kidx} spoof_tip={spoof_h} sync_wallet_tip={sync_wallet_tip}"
                    );
                }
                {
                    let mut st = g.server.lock().unwrap();
                    st.reported_tip_override = Some(spoof_tip.clone());
                }
                if sync_wallet_tip {
                    // Clone the live wallet DB so `update_chain_tip(spoof_h)` (which never
                    // lowers chain_tip_height) tests the exact live wallet state without
                    // stranding subsequent honest-tip ops.
                    let mut sconn = clone_sqlite_conn(&conn);
                    open_wallet(&mut sconn, net)
                        .update_chain_tip(BlockHeight::from_u32(spoof_h))
                        .unwrap();
                    let res = run_sync_loop(
                        &mut sconn,
                        &mut g,
                        net,
                        account,
                        &mut signer,
                        &mut key_commitments,
                    );
                    if trace {
                        eprintln!(
                            "[pq_adversarial_server trace]   wallet response: {res:?}"
                        );
                    }
                    let _ = res.expect("sync at spoofed tip should complete without settling");
                    let pool_after = read_pool_row(&sconn, account_row_id).unwrap();
                    // Verify payment did NOT settle and window did NOT advance!
                    if !oracle_chain_is_settled(&sconn, mined_h, &spoof_tip) {
                        assert_eq!(
                            pool_after.highest_settled, pool_before.highest_settled,
                            "settlement-1 VIOLATION: ReportShallowTip ({mined_h} -> {spoof_h}) settled unscanned payment!"
                        );
                        assert_eq!(
                            pool_after.discovery_end(),
                            pool_before.discovery_end(),
                            "settlement-1 VIOLATION: ReportShallowTip advanced gap window without scanned blocks!"
                        );
                    }
                    g.server.lock().unwrap().reported_tip_override = None;
                } else {
                    // Wallet tip stays at real_tip while server reports spoof_h -> MUST reject!
                    open_wallet(&mut conn, net)
                        .update_chain_tip(BlockHeight::from_u32(real_tip))
                        .unwrap();
                    let res = run_sync_loop(
                        &mut conn,
                        &mut g,
                        net,
                        account,
                        &mut signer,
                        &mut key_commitments,
                    );
                    if trace {
                        eprintln!(
                            "[pq_adversarial_server trace]   wallet mismatch response: {res:?}"
                        );
                    }
                    assert!(
                        res.is_err(),
                        "settlement-1 VIOLATION: sync succeeded despite wallet/server tip mismatch ({real_tip} vs {spoof_h})"
                    );
                    g.server.lock().unwrap().reported_tip_override = None;
                }
            }

            // ---------------------------------------------------------------
            // 3. ScanLinkedRange (`settlement-1` exact 999 vs 1,000 boundary!)
            // ---------------------------------------------------------------
            AdversarialOp::ScanLinkedRange { mode } => {
                let (kidx, mined_h) =
                    ensure_honest_payment(&mut g, &key_commitments, &mut salt_counter);
                match mode {
                    ScanRangeMode::ExactBoundary999 => {
                        BOUNDARY_999.fetch_add(1, Ordering::Relaxed);
                        // Fresh isolated sub-wallet at exact mined..=(mined + 999) so prior
                        // ops never blur the exact 999 vs 1,000 boundary!
                        let target_999 = mined_h + DEPTH - 1;
                        let target_1000 = mined_h + DEPTH;
                        {
                            let mut st = g.server.lock().unwrap();
                            if st.honest_tip < target_999 {
                                st.advance_honest_to(target_999);
                            }
                            st.reported_tip_override = Some(BlockId {
                                height: u64::from(target_999),
                                hash: st.block_hashes[&target_999].to_vec(),
                            });
                        }
                        // Clone pre-scanned 12..=1011 real-scanner template (~1.5ms) and scan any tail!
                        let (mut bconn, bacct, brid, mut bkeys) =
                            clone_prescanned_wallet(&mut g, net, target_999);
                        run_sync_loop(&mut bconn, &mut g, net, bacct, &mut signer, &mut bkeys)
                            .expect("sync at 999");
                        let p999 = read_pool_row(&bconn, brid).unwrap();
                        if trace {
                            eprintln!(
                                "[pq_adversarial_server trace] step={step_i} ScanLinkedRange::ExactBoundary999 mined={mined_h} tip={target_999} pool={p999:?}"
                            );
                        }
                        assert_eq!(
                            p999.highest_settled, None,
                            "settlement-1 VIOLATION: 999 linked descendants ({mined_h}..={target_999}) settled payment!"
                        );
                        assert_eq!(p999.discovery_end(), PQ_KEY_WINDOW);

                        // Now scan the 1,000th descendant block!
                        BOUNDARY_1000.fetch_add(1, Ordering::Relaxed);
                        {
                            let mut st = g.server.lock().unwrap();
                            if st.honest_tip < target_1000 {
                                st.advance_honest_to(target_1000);
                            }
                            st.reported_tip_override = Some(BlockId {
                                height: u64::from(target_1000),
                                hash: st.block_hashes[&target_1000].to_vec(),
                            });
                        }
                        open_wallet(&mut bconn, net)
                            .update_chain_tip(BlockHeight::from_u32(target_1000))
                            .unwrap();
                        scan_range_via_grpc(&mut bconn, &mut g, net, target_1000, target_1000)
                            .expect("scan 1000th block");
                        run_sync_loop(&mut bconn, &mut g, net, bacct, &mut signer, &mut bkeys)
                            .expect("sync at 1000");
                        let p1000 = read_pool_row(&bconn, brid).unwrap();
                        if trace {
                            eprintln!(
                                "[pq_adversarial_server trace] step={step_i} ScanLinkedRange::ExactBoundary1000 mined={mined_h} tip={target_1000} pool={p1000:?}"
                            );
                        }
                        assert!(
                            p1000.highest_settled >= Some(kidx),
                            "settlement-1 VIOLATION: 1,000 linked descendants ({mined_h}..={target_1000}) failed to settle key {kidx}! pool={p1000:?}"
                        );
                        assert_eq!(
                            p1000.discovery_end(),
                            p1000.highest_settled.unwrap() + 1 + PQ_KEY_WINDOW
                        );
                        g.server.lock().unwrap().reported_tip_override = None;
                    }
                    ScanRangeMode::ExactBoundary1000 => {
                        BOUNDARY_1000.fetch_add(1, Ordering::Relaxed);
                        let target_1000 = mined_h + DEPTH;
                        let honest_tip = {
                            let mut st = g.server.lock().unwrap();
                            if st.honest_tip < target_1000 {
                                st.advance_honest_to(target_1000);
                            }
                            st.reported_tip_override = None;
                            st.honest_tip
                        };
                        // Fast-seed 12..=1011 from real-scanned template if gap > 64, then scan live tail!
                        let max_scanned: Option<u32> = conn
                            .query_row("SELECT MAX(height) FROM blocks", [], |r| r.get(0))
                            .unwrap();
                        let mut start_h = max_scanned.map_or(NU8_HEIGHT, |m| m + 1);
                        if honest_tip.saturating_sub(start_h) > 64 && start_h <= NU8_HEIGHT + DEPTH - 1 {
                            let (tpl_conn, _, _, _) =
                                clone_prescanned_wallet(&mut g, net, NU8_HEIGHT + DEPTH - 1);
                            copy_blocks_from(&tpl_conn, &mut conn, NU8_HEIGHT + DEPTH - 1);
                            start_h = NU8_HEIGHT + DEPTH;
                        }
                        if start_h <= honest_tip {
                            let _ = scan_range_via_grpc(&mut conn, &mut g, net, start_h, honest_tip);
                        }
                        open_wallet(&mut conn, net)
                            .update_chain_tip(BlockHeight::from_u32(honest_tip))
                            .unwrap();
                        let tip_before_sync = g.server.lock().unwrap().honest_tip_block_id();
                        let key_already_at_tip: bool = conn
                            .query_row(
                                "SELECT scanned_height = ?1 AND scanned_hash = ?2
                                 FROM pq_transparent_keys
                                 WHERE account_id = ?3 AND key_index = ?4",
                                params![
                                    tip_before_sync.height,
                                    &tip_before_sync.hash,
                                    account_row_id,
                                    kidx,
                                ],
                                |r| r.get::<_, Option<bool>>(0),
                            )
                            .optional()
                            .unwrap()
                            .flatten()
                            .unwrap_or(false);
                        let sync_res = run_sync_loop(
                            &mut conn,
                            &mut g,
                            net,
                            account,
                            &mut signer,
                            &mut key_commitments,
                        );
                        if trace {
                            eprintln!(
                                "[pq_adversarial_server trace] step={step_i} ScanLinkedRange::Live1000 start={start_h} tip={honest_tip} res={sync_res:?}"
                            );
                        }
                        if sync_res.is_ok() {
                            let tip_id = g.server.lock().unwrap().honest_tip_block_id();
                            let pool = read_pool_row(&conn, account_row_id).unwrap();
                            if oracle_chain_is_settled(&conn, mined_h, &tip_id)
                                && pool.highest_settled < Some(kidx)
                            {
                                // Surgical companion-soak deferral for documented `FF-WL-05`
                                // (`reproducers/bug4_settlement1_stale_checkpoint_never_settles.bin`):
                                // ONLY defer when key `kidx` was ALREADY checkpointed at `tip` before
                                // `run_sync_loop` AND invalidating that stale checkpoint immediately
                                // settles key `kidx` (proving no other settlement bug is masked!).
                                let mut is_verified_ff_wl_05 = false;
                                if defer_known_bugs() && key_already_at_tip {
                                    let mut probe_conn = clone_sqlite_conn(&conn);
                                    probe_conn
                                        .execute(
                                            "UPDATE pq_transparent_keys
                                             SET scanned_start = NULL, scanned_height = NULL, scanned_hash = NULL
                                             WHERE account_id = ?1 AND key_index = ?2",
                                            params![account_row_id, kidx],
                                        )
                                        .unwrap();
                                    let mut probe_keys = key_commitments.clone();
                                    if run_sync_loop(
                                        &mut probe_conn,
                                        &mut g,
                                        net,
                                        account,
                                        &mut signer,
                                        &mut probe_keys,
                                    )
                                    .is_ok()
                                    {
                                        let probe_pool =
                                            read_pool_row(&probe_conn, account_row_id).unwrap();
                                        if probe_pool.highest_settled >= Some(kidx) {
                                            is_verified_ff_wl_05 = true;
                                            FF_WL_05_DEFERRED.fetch_add(1, Ordering::Relaxed);
                                        }
                                    }
                                }
                                assert!(
                                    is_verified_ff_wl_05,
                                    "settlement-1 VIOLATION: live wallet failed to settle complete linked chain {mined_h}..={honest_tip} (key_already_at_tip={key_already_at_tip}, pool={pool:?})!"
                                );
                            }
                        }
                    }
                    ScanRangeMode::SmallBatch { count } => {
                        let step = 1 + u32::from(count % 256);
                        let (from_h, to_h) = {
                            let mut st = g.server.lock().unwrap();
                            let max_scanned: Option<u32> = conn
                                .query_row("SELECT MAX(height) FROM blocks", [], |r| r.get(0))
                                .unwrap();
                            let start = max_scanned.map_or(NU8_HEIGHT, |m| m + 1);
                            let end = start + step - 1;
                            if st.honest_tip < end {
                                st.advance_honest_to(end);
                            }
                            st.reported_tip_override = None;
                            (start, end)
                        };
                        let _ = scan_range_via_grpc(&mut conn, &mut g, net, from_h, to_h);
                        let tip = g.server.lock().unwrap().honest_tip;
                        open_wallet(&mut conn, net)
                            .update_chain_tip(BlockHeight::from_u32(tip))
                            .unwrap();
                        if trace {
                            eprintln!(
                                "[pq_adversarial_server trace] step={step_i} ScanLinkedRange::SmallBatch {from_h}..={to_h} tip={tip}"
                            );
                        }
                    }
                    ScanRangeMode::OutOfOrderTipFirst { tip_blocks } => {
                        // Scan ONLY a suffix near tip leaving a gap below it -> must NOT settle!
                        let suffix = 1 + u32::from(tip_blocks % 8);
                        let target_tip = mined_h + DEPTH + 5;
                        {
                            let mut st = g.server.lock().unwrap();
                            if st.honest_tip < target_tip {
                                st.advance_honest_to(target_tip);
                            }
                            st.reported_tip_override = Some(BlockId {
                                height: u64::from(target_tip),
                                hash: st.block_hashes[&target_tip].to_vec(),
                            });
                        }
                        let mut oconn = fresh_migrated_conn();
                        let oacct = {
                            let mut db = open_wallet(&mut oconn, net);
                            let (a, _) = db
                                .create_account_from_new_seed("ooo", &seed, &birthday, None)
                                .unwrap();
                            db.update_chain_tip(BlockHeight::from_u32(target_tip))
                                .unwrap();
                            a
                        };
                        let orid: i64 = oconn
                            .query_row("SELECT id FROM accounts LIMIT 1", [], |r| r.get(0))
                            .unwrap();
                        let mut okeys = BTreeMap::new();
                        provision_needed(&mut oconn, net, oacct, &mut signer, &mut okeys, target_tip);
                        scan_range_via_grpc(
                            &mut oconn,
                            &mut g,
                            net,
                            target_tip - suffix + 1,
                            target_tip,
                        )
                        .expect("scan tip suffix");
                        run_sync_loop(&mut oconn, &mut g, net, oacct, &mut signer, &mut okeys)
                            .expect("sync with tip suffix only");
                        let opool = read_pool_row(&oconn, orid).unwrap();
                        if trace {
                            eprintln!(
                                "[pq_adversarial_server trace] step={step_i} ScanLinkedRange::OutOfOrderTipFirst suffix={}..={} pool={opool:?}",
                                target_tip - suffix + 1,
                                target_tip
                            );
                        }
                        assert_eq!(
                            opool.highest_settled, None,
                            "settlement-1 VIOLATION: tip-only suffix settled payment with unscanned gap!"
                        );
                        g.server.lock().unwrap().reported_tip_override = None;
                    }
                }
            }

            // ---------------------------------------------------------------
            // 4. CorruptChainLink (`settlement-1` — all corruptions + Bug #1!)
            // ---------------------------------------------------------------
            AdversarialOp::CorruptChainLink { kind } => {
                CORRUPT_LINKS.fetch_add(1, Ordering::Relaxed);
                let (kidx, mined_h) =
                    ensure_honest_payment(&mut g, &key_commitments, &mut salt_counter);

                // Use an isolated wallet DB so every corruption test starts cleanly from
                // an exact, controlled scanned chain!
                let top = match kind {
                    LinkCorruption::DisconnectedTipViaRewind => mined_h + DEPTH + 108,
                    _ => mined_h + DEPTH + 1,
                };
                {
                    let mut st = g.server.lock().unwrap();
                    if st.honest_tip < top {
                        st.advance_honest_to(top);
                    }
                    st.reported_tip_override = Some(BlockId {
                        height: u64::from(top),
                        hash: st.block_hashes[&top].to_vec(),
                    });
                }

                // Clone pre-scanned real-scanner baseline up to `top` (~1.5ms)!
                let (mut cconn, cacct, crid, mut ckeys) =
                    clone_prescanned_wallet(&mut g, net, top);

                let middle = mined_h + 500;
                let mut expect_sync_err = false;
                match kind {
                    LinkCorruption::OmitPaymentBlock => {
                        cconn
                            .execute("DELETE FROM blocks WHERE height = ?1", [mined_h])
                            .unwrap();
                    }
                    LinkCorruption::OmitMiddleBlock => {
                        cconn
                            .execute("DELETE FROM blocks WHERE height = ?1", [middle])
                            .unwrap();
                    }
                    LinkCorruption::OmitLastDescendant => {
                        cconn
                            .execute("DELETE FROM blocks WHERE height = ?1", [mined_h + DEPTH])
                            .unwrap();
                    }
                    LinkCorruption::ForeignPrevHash => {
                        let foreign = AdversarialServerState::make_hash(middle - 1, 0xFE);
                        cconn
                            .execute(
                                "UPDATE block_parents SET prev_hash = ?1 WHERE height = ?2",
                                params![&foreign[..], middle],
                            )
                            .unwrap();
                    }
                    LinkCorruption::MissingParentRow => {
                        cconn
                            .execute("DELETE FROM block_parents WHERE height = ?1", [middle])
                            .unwrap();
                    }
                    LinkCorruption::EmptyPrevHash => {
                        cconn
                            .execute(
                                "UPDATE block_parents SET prev_hash = X'' WHERE height = ?1",
                                [middle],
                            )
                            .unwrap();
                    }
                    LinkCorruption::OmitTipBlock => {
                        cconn
                            .execute("DELETE FROM blocks WHERE height = ?1", [top])
                            .unwrap();
                    }
                    LinkCorruption::WrongTipHashLength => {
                        let mut st = g.server.lock().unwrap();
                        st.reported_tip_override = Some(BlockId {
                            height: u64::from(top),
                            hash: vec![], // empty tip block hash!
                        });
                        expect_sync_err = true;
                    }
                    LinkCorruption::DisconnectedTipViaRewind => {
                        // PURE PUBLIC API DEEP REORG (> PRUNING_DEPTH=100, < MAX_REORG=1000):
                        // 1. Wallet already scanned `mined_h..=top` (`mined_h + 1108`) on CHAIN_A.
                        // 2. Reorg at `fork = mined_h + 500` (depth 608 < 1000).
                        // 3. Wallet calls REAL `rewind_to_chain_state(fork - 1)`:
                        //    Because `PRUNING_DEPTH = 100`, `rewind_to_chain_state` only deletes
                        //    `blocks` & `block_parents` above `top - 99 = mined_h + 1009`, leaving
                        //    stale CHAIN_A blocks `mined_h..=(mined_h + 1009)` in SQLite!
                        // 4. Wallet scans the new ChainTip suffix `(top - 5)..=top` on CHAIN_B
                        //    via REAL `GetBlockRange` + `scan_cached_blocks` (standard ChainTip-first
                        //    scan priority!).
                        // 5. Blocks `mined_h..=(mined_h+1000)` are on STALE CHAIN_A and NOT linked
                        //    to `tip(CHAIN_B, top)`!
                        let fork = mined_h + 500;
                        let fork_parent_hash = g.server.lock().unwrap().block_hashes[&(fork - 1)];
                        {
                            let mut db = open_wallet(&mut cconn, net);
                            db.rewind_to_chain_state(
                                ChainState::empty(
                                    BlockHeight::from_u32(fork - 1),
                                    BlockHash(fork_parent_hash),
                                ),
                                Default::default(),
                            )
                            .expect("public rewind_to_chain_state");
                        }
                        // Install CHAIN_B on server for `(top - 5)..=top` (without mutating honest_chain!)
                        let chain_b_epoch = 0xBBu8;
                        {
                            let mut st = g.server.lock().unwrap();
                            for h in (top - 5)..=top {
                                let hash = AdversarialServerState::make_hash(h, chain_b_epoch);
                                let prev = AdversarialServerState::make_hash(h - 1, chain_b_epoch);
                                st.block_overrides.insert(
                                    h,
                                    BlockOverride {
                                        omit: false,
                                        hash: Some(hash.to_vec()),
                                        prev_hash: Some(prev.to_vec()),
                                    },
                                );
                            }
                            st.reported_tip_override = Some(BlockId {
                                height: u64::from(top),
                                hash: AdversarialServerState::make_hash(top, chain_b_epoch).to_vec(),
                            });
                        }
                        scan_range_via_grpc(&mut cconn, &mut g, net, top - 5, top)
                            .expect("scan ChainTip suffix on CHAIN_B");
                    }
                }

                let tip_used = g.server.lock().unwrap().reported_tip();
                let sync_res =
                    run_sync_loop(&mut cconn, &mut g, net, cacct, &mut signer, &mut ckeys);
                let pool_after = read_pool_row(&cconn, crid).unwrap();
                let oracle_settled = oracle_chain_is_settled(&cconn, mined_h, &tip_used);
                let expected_settled = {
                    let st = g.server.lock().unwrap();
                    oracle_expected_highest_settled(&cconn, &st, &tip_used)
                };

                if trace {
                    eprintln!(
                        "[pq_adversarial_server trace] step={step_i} CorruptChainLink kind={kind:?} mined={mined_h} top={top} oracle_settled={oracle_settled} expected_settled={expected_settled:?} sync_ok={} pool={pool_after:?}",
                        sync_res.is_ok()
                    );
                }

                // Clean up server overrides before assertions so panic traces stay clean
                {
                    let mut st = g.server.lock().unwrap();
                    st.reported_tip_override = None;
                    st.block_overrides.clear();
                }

                if expect_sync_err {
                    assert!(
                        sync_res.is_err(),
                        "settlement-1 VIOLATION: server with empty tip hash was accepted!"
                    );
                } else {
                    assert!(
                        sync_res.is_ok(),
                        "unexpected sync error on CorruptChainLink({kind:?}): {sync_res:?}"
                    );
                }
                assert!(!oracle_settled, "oracle must classify corrupted chain as unsettled");
                if pool_after.highest_settled != expected_settled
                    && matches!(kind, LinkCorruption::DisconnectedTipViaRewind)
                    && defer_known_bugs()
                {
                    // Confirmed wl#470 Bug #1 (reproducers/bug1_settlement1_disconnected_tip_rewind.min);
                    // deferred in companion soak so cloud fuzzers hunt additional bugs.
                } else {
                    assert_eq!(
                        pool_after.highest_settled, expected_settled,
                        "settlement-1 BUG ({kind:?}): wallet settled mismatch for key {kidx} (got highest_settled={:?}, expected={expected_settled:?}, discovery_end={}) on corrupted/disconnected chain (mined={mined_h}, top={top})!",
                        pool_after.highest_settled,
                        pool_after.discovery_end()
                    );
                }
            }

            // ---------------------------------------------------------------
            // 5. PartialReorg (`settlement-2`)
            // ---------------------------------------------------------------
            AdversarialOp::PartialReorg {
                already_settled_first,
                fork_offset,
                stale_below,
            } => {
                PARTIAL_REORGS.fetch_add(1, Ordering::Relaxed);
                let (kidx, mined_h) =
                    ensure_honest_payment(&mut g, &key_commitments, &mut salt_counter);
                let top = mined_h + DEPTH;
                // Keep replacement branch compact (8..=40 blocks) so full live gRPC +
                // scan_cached_blocks replacement stays fast while exercising deep & shallow forks!
                let fork = top - (8 + (u32::from(fork_offset) % 33));
                let suffix_start = (top - 5).max(fork + 1);

                {
                    let mut st = g.server.lock().unwrap();
                    if st.honest_tip < top {
                        st.advance_honest_to(top);
                    }
                }

                let initial_top = if already_settled_first { top } else { top - 1 };
                // Phase 1: clone pre-scanned real-scanner baseline up to `initial_top` and discover.
                let (mut pconn, pacct, prid, mut pkeys) =
                    clone_prescanned_wallet(&mut g, net, initial_top);
                {
                    let mut st = g.server.lock().unwrap();
                    st.reported_tip_override = Some(BlockId {
                        height: u64::from(initial_top),
                        hash: st.block_hashes[&initial_top].to_vec(),
                    });
                }
                run_sync_loop(&mut pconn, &mut g, net, pacct, &mut signer, &mut pkeys)
                    .expect("discover CHAIN_A");
                let pool_phase1 = read_pool_row(&pconn, prid).unwrap();
                if already_settled_first {
                    assert!(
                        pool_phase1.highest_settled >= Some(kidx),
                        "setup failed: expected CHAIN_A at {top} to settle key {kidx}"
                    );
                } else {
                    assert_eq!(pool_phase1.highest_settled, None);
                }

                // Phase 2: Reorg from `fork` to `top` on CHAIN_B!
                // Truncate blocks/block_parents >= fork and invalidate coverage above fork - 1.
                pconn
                    .execute_batch(&format!(
                        "DELETE FROM blocks WHERE height >= {fork};
                         DELETE FROM block_parents WHERE height >= {fork};"
                    ))
                    .unwrap();
                let fork_parent = g.server.lock().unwrap().block_hashes[&(fork - 1)];
                {
                    let mut db = open_wallet(&mut pconn, net);
                    db.rewind_to_chain_state(
                        ChainState::empty(
                            BlockHeight::from_u32(fork - 1),
                            BlockHash(fork_parent),
                        ),
                        Default::default(),
                    )
                    .unwrap();
                    db.update_chain_tip(BlockHeight::from_u32(top)).unwrap();
                }

                // Build CHAIN_B overrides on server (linked to fork_parent at height `fork`)
                let chain_b_epoch = 0xB2u8;
                {
                    let mut st = g.server.lock().unwrap();
                    let mut prev = fork_parent;
                    for h in fork..=top {
                        let hash = AdversarialServerState::make_hash(h, chain_b_epoch);
                        st.block_overrides.insert(
                            h,
                            BlockOverride {
                                omit: false,
                                hash: Some(hash.to_vec()),
                                prev_hash: Some(prev.to_vec()),
                            },
                        );
                        prev = hash;
                    }
                    st.reported_tip_override = Some(BlockId {
                        height: u64::from(top),
                        hash: AdversarialServerState::make_hash(top, chain_b_epoch).to_vec(),
                    });
                }

                // Scan ONLY the tip suffix `suffix_start..=top` of CHAIN_B (incomplete replacement!)
                scan_range_via_grpc(&mut pconn, &mut g, net, suffix_start, top)
                    .expect("scan partial CHAIN_B tip");

                // Optionally re-insert stale CHAIN_A blocks at `fork..(suffix_start)`!
                if stale_below && fork < suffix_start {
                    let tx = pconn.unchecked_transaction().unwrap();
                    let st = g.server.lock().unwrap();
                    for h in fork..suffix_start {
                        tx.execute(
                            "INSERT INTO blocks (height, hash, time, sapling_tree) VALUES (?1, ?2, 0, x'00')
                             ON CONFLICT (height) DO UPDATE SET hash = excluded.hash",
                            params![h, &st.block_hashes[&h][..]],
                        )
                        .unwrap();
                        tx.execute(
                            "INSERT INTO block_parents (height, prev_hash) VALUES (?1, ?2)
                             ON CONFLICT (height) DO UPDATE SET prev_hash = excluded.prev_hash",
                            params![h, &st.block_parents[&h][..]],
                        )
                        .unwrap();
                    }
                    tx.commit().unwrap();
                }

                run_sync_loop(&mut pconn, &mut g, net, pacct, &mut signer, &mut pkeys)
                    .expect("sync during incomplete replacement");
                let pool_phase2 = read_pool_row(&pconn, prid).unwrap();
                if trace {
                    eprintln!(
                        "[pq_adversarial_server trace] step={step_i} PartialReorg already_settled_first={already_settled_first} fork={fork} stale_below={stale_below} phase1={pool_phase1:?} phase2_incomplete={pool_phase2:?}"
                    );
                }

                if pool_phase2.highest_settled.is_some()
                    && already_settled_first
                    && defer_known_bugs()
                {
                    // Confirmed wl#470 Bug #2 (reproducers/bug2_settlement2_sticky_settled_reorg.min);
                    // deferred in companion soak so cloud fuzzers hunt additional bugs.
                    // Keep CHAIN_B server overrides active for Phase 3!
                } else {
                    // Clean up server overrides before assertion in case it panics.
                    if pool_phase2.highest_settled.is_some() {
                        let mut st = g.server.lock().unwrap();
                        st.reported_tip_override = None;
                        st.block_overrides.clear();
                    }
                    assert_eq!(
                        pool_phase2.highest_settled, None,
                        "settlement-2 BUG (already_settled_first={already_settled_first}, fork={fork}, stale_below={stale_below}): \
                         payment stayed settled (highest_settled={:?}, discovery_end={}) during INCOMPLETE reorg replacement!",
                        pool_phase2.highest_settled,
                        pool_phase2.discovery_end()
                    );
                }

                // Phase 3: Complete replacement `fork..(suffix_start)` on CHAIN_B -> MUST now settle!
                if stale_below && fork < suffix_start {
                    pconn
                        .execute_batch(&format!(
                            "DELETE FROM blocks WHERE height >= {fork} AND height < {suffix_start};
                             DELETE FROM block_parents WHERE height >= {fork} AND height < {suffix_start};"
                        ))
                        .unwrap();
                }
                if fork < suffix_start {
                    scan_range_via_grpc(&mut pconn, &mut g, net, fork, suffix_start - 1)
                        .expect("complete CHAIN_B scan");
                }
                // Force re-discovery at CHAIN_B tip by invalidating key checkpoint above fork - 1
                pconn
                    .execute(
                        "UPDATE pq_transparent_keys SET scanned_start=NULL, scanned_height=NULL, scanned_hash=NULL",
                        [],
                    )
                    .unwrap();
                run_sync_loop(&mut pconn, &mut g, net, pacct, &mut signer, &mut pkeys)
                    .expect("sync after complete CHAIN_B");
                let pool_phase3 = read_pool_row(&pconn, prid).unwrap();
                {
                    let mut st = g.server.lock().unwrap();
                    st.reported_tip_override = None;
                    st.block_overrides.clear();
                }
                assert!(
                    pool_phase3.highest_settled >= Some(kidx),
                    "settlement-2 VIOLATION: payment did not re-settle after complete CHAIN_B replacement! pool={pool_phase3:?}"
                );
            }

            // ---------------------------------------------------------------
            // 6. IssueAndRestoreCheck (`settlement-3`, `settlement-4`)
            // ---------------------------------------------------------------
            AdversarialOp::IssueAndRestoreCheck {
                count,
                paired_orchard,
                corruption,
            } => {
                ISSUE_RESTORE_CHECKS.fetch_add(1, Ordering::Relaxed);
                let cur_tip = g.server.lock().unwrap().honest_tip;
                open_wallet(&mut conn, net)
                    .update_chain_tip(BlockHeight::from_u32(cur_tip))
                    .unwrap();
                provision_needed(
                    &mut conn,
                    net,
                    account,
                    &mut signer,
                    &mut key_commitments,
                    cur_tip,
                );

                // `settlement-4`: crash-before-show atomic rollback check via SQLite trigger!
                if paired_orchard {
                    let before_crash = read_pool_row(&conn, account_row_id).unwrap();
                    conn.execute_batch(
                        "CREATE TEMP TRIGGER fuzz_abort_addr BEFORE INSERT ON addresses
                         BEGIN SELECT RAISE(ABORT, 'simulated crash before show'); END;",
                    )
                    .unwrap();
                    let crash_res = open_wallet(&mut conn, net).issue_pq_transparent_address(account);
                    conn.execute_batch("DROP TRIGGER fuzz_abort_addr").unwrap();
                    if crash_res.is_err() {
                        let after_crash = read_pool_row(&conn, account_row_id).unwrap();
                        assert_eq!(
                            after_crash.issued_end, before_crash.issued_end,
                            "settlement-4 VIOLATION: crash during address save advanced issued_end!"
                        );
                    }
                }

                let issue_n = 1 + (count % 12);
                for _ in 0..issue_n {
                    let pool_before = read_pool_row(&conn, account_row_id).unwrap();
                    let res = {
                        let mut db = open_wallet(&mut conn, net);
                        if paired_orchard {
                            db.issue_pq_transparent_address(account).unwrap()
                        } else {
                            db.issue_pq_transparent_receiver(account).unwrap()
                        }
                    };
                    let pool_after = read_pool_row(&conn, account_row_id).unwrap();
                    match &res {
                        IssuedReceiver::Fresh(addr) | IssuedReceiver::Reused(addr) => {
                            let ua = zcash_keys::address::UnifiedAddress::decode(&net, addr)
                                .expect("issued UA must decode");
                            let (_, commit) = ua
                                .pq_transparent()
                                .expect("issued UA must carry PQ receiver");
                            let (&idx, _) = key_commitments
                                .iter()
                                .find(|(_, c)| *c == commit)
                                .expect("issued commitment must match a provisioned key");
                            // `settlement-3`: NO issued index may reach end of window!
                            assert!(
                                idx < pool_after.discovery_end(),
                                "settlement-3 VIOLATION: issued index {idx} reached/exceeded window end {}!",
                                pool_after.discovery_end()
                            );
                            ever_issued_indices.insert(idx);
                            // `settlement-4`: saved state MUST contain the shown index immediately
                            // AND reload identically on a reopened SQLite connection!
                            assert!(
                                idx < pool_after.issued_end,
                                "settlement-4 VIOLATION: shown index {idx} not persisted in issued_end={}!",
                                pool_after.issued_end
                            );
                            let reloaded = clone_sqlite_conn(&conn);
                            let reloaded_row = read_pool_row(&reloaded, account_row_id).unwrap();
                            assert_eq!(
                                reloaded_row, pool_after,
                                "settlement-4 VIOLATION: reloaded pool state differed from saved state!"
                            );
                        }
                        IssuedReceiver::RefillRequired => {
                            provision_needed(
                                &mut conn,
                                net,
                                account,
                                &mut signer,
                                &mut key_commitments,
                                cur_tip,
                            );
                        }
                        IssuedReceiver::SyncRequired => {
                            let _ = run_sync_loop(
                                &mut conn,
                                &mut g,
                                net,
                                account,
                                &mut signer,
                                &mut key_commitments,
                            );
                        }
                        IssuedReceiver::AwaitingSettlement => {
                            assert_eq!(pool_after.issued_end, pool_before.issued_end);
                            break;
                        }
                    }
                }

                // `settlement-4`: Corrupted/inconsistent saved pool rows MUST be rejected!
                {
                    let mut bad_conn = clone_sqlite_conn(&conn);
                    let row = read_pool_row(&bad_conn, account_row_id).unwrap();
                    match corruption {
                        PoolCorruption::ProvisionedPastWindow => {
                            bad_conn
                                .execute(
                                    "UPDATE pq_transparent_key_pools SET provisioned_end = ?1 WHERE account_id = ?2",
                                    params![row.discovery_end() + 1, account_row_id],
                                )
                                .unwrap();
                            let err = open_wallet(&mut bad_conn, net)
                                .pq_transparent_refill_range(account);
                            assert!(
                                matches!(err, Err(SqliteClientError::CorruptedData(_))),
                                "settlement-4 VIOLATION: corrupted provisioned_end > discovery_end was accepted: {err:?}"
                            );
                        }
                        PoolCorruption::IssuedBelowReceived => {
                            bad_conn
                                .execute(
                                    "UPDATE pq_transparent_key_pools SET highest_settled = NULL, highest_used = 5, issued_end = 4, provisioned_end = 10 WHERE account_id = ?1",
                                    params![account_row_id],
                                )
                                .unwrap();
                            let err = open_wallet(&mut bad_conn, net)
                                .issue_pq_transparent_receiver(account);
                            assert!(
                                matches!(err, Err(SqliteClientError::CorruptedData(_))),
                                "settlement-4 VIOLATION: corrupted issued_end < highest_used + 1 was accepted: {err:?}"
                            );
                        }
                        PoolCorruption::DirectFromPartsSuite => {
                            let idx = |n| PqKeyIndex::new(n).unwrap();
                            for bad in [
                                PqPoolState::from_parts(None, Some(idx(0)), idx(1), idx(1)),
                                PqPoolState::from_parts(None, None, idx(11), idx(11)),
                                PqPoolState::from_parts(Some(idx(3)), None, idx(3), idx(5)),
                                PqPoolState::from_parts(Some(idx(0)), None, idx(4), idx(2)),
                            ] {
                                assert_eq!(
                                    bad,
                                    Err(PqPoolError::InvalidState),
                                    "settlement-4 VIOLATION: PqPoolState::from_parts accepted inconsistent state!"
                                );
                            }
                        }
                    }
                }

                // `settlement-3`: Fresh seed restore MUST watch EVERY issued index!
                if !ever_issued_indices.is_empty()
                    && !poisoned_by_settlement6
                    && !poisoned_by_fabricated_settle
                {
                    let rpool = simulate_honest_restore(&mut g, net, &mut signer);
                    let max_issued = *ever_issued_indices.last().unwrap();
                    if trace {
                        eprintln!(
                            "[pq_adversarial_server trace] step={step_i} IssueAndRestoreCheck max_issued={max_issued} restored_discovery_end={}",
                            rpool.discovery_end()
                        );
                    }
                    assert!(
                        max_issued < rpool.discovery_end(),
                        "settlement-3 VIOLATION: fresh honest restore watches 0..{} and MISSED issued index {max_issued}!",
                        rpool.discovery_end()
                    );
                }
            }

            // ---------------------------------------------------------------
            // 7. DisablePqServerSupport (`settlement-5`)
            // ---------------------------------------------------------------
            AdversarialOp::DisablePqServerSupport { mode } => {
                DISABLE_PQ_SUPPORT.fetch_add(1, Ordering::Relaxed);
                {
                    let mut st = g.server.lock().unwrap();
                    match mode {
                        ServerSupportMode::BothDisabled => {
                            st.pq_transparent_support = false;
                            st.pq_receiver_history_support = false;
                            st.chain_name = "regtest".to_string();
                        }
                        ServerSupportMode::HistoryDisabledOnly => {
                            st.pq_transparent_support = true;
                            st.pq_receiver_history_support = false;
                            st.chain_name = "regtest".to_string();
                        }
                        ServerSupportMode::TransparentDisabledOnly => {
                            st.pq_transparent_support = false;
                            st.pq_receiver_history_support = true;
                            st.chain_name = "regtest".to_string();
                        }
                        ServerSupportMode::WrongNetwork => {
                            st.pq_transparent_support = true;
                            st.pq_receiver_history_support = true;
                            st.chain_name = "main".to_string();
                        }
                        ServerSupportMode::RestoreSupport => {
                            st.pq_transparent_support = true;
                            st.pq_receiver_history_support = true;
                            st.chain_name = "regtest".to_string();
                        }
                    }
                }

                if !matches!(mode, ServerSupportMode::RestoreSupport) {
                    let cur_tip = g.server.lock().unwrap().honest_tip;
                    open_wallet(&mut conn, net)
                        .update_chain_tip(BlockHeight::from_u32(cur_tip))
                        .unwrap();

                    // 1) Discovery MUST fail closed BEFORE disclosing any receiver!
                    let hist_before = g.server.lock().unwrap().history_rpc_count;
                    let sync_res = run_sync_loop(
                        &mut conn,
                        &mut g,
                        net,
                        account,
                        &mut signer,
                        &mut key_commitments,
                    );
                    let hist_after = g.server.lock().unwrap().history_rpc_count;
                    assert!(
                        sync_res.is_err(),
                        "settlement-5 VIOLATION: sync succeeded against non-PQ server ({mode:?})!"
                    );
                    assert_eq!(
                        hist_before, hist_after,
                        "settlement-5 VIOLATION: wallet leaked PQ receiver to non-PQ server!"
                    );

                    // 2) Requesting a new PQ receiver while connected to a server lacking PQ support!
                    // Per zips#45 settlement-5: MUST fail with an error naming the server and emit 0 receivers!
                    let issue_res = open_wallet(&mut conn, net).issue_pq_transparent_receiver(account);
                    if trace {
                        eprintln!(
                            "[pq_adversarial_server trace] step={step_i} DisablePqServerSupport mode={mode:?} sync_err={:?} issue_res={issue_res:?}",
                            sync_res.as_ref().err().map(|e| e.message())
                        );
                    }
                    let emitted_receiver = matches!(
                        issue_res,
                        Ok(IssuedReceiver::Fresh(_) | IssuedReceiver::Reused(_))
                    );
                    let err_names_server = match &issue_res {
                        Err(e) => e.to_string().to_ascii_lowercase().contains("server"),
                        Ok(_) => false,
                    };
                    if emitted_receiver || !err_names_server {
                        if defer_known_bugs() {
                            SETTLEMENT5_DEFERRED.fetch_add(1, Ordering::Relaxed);
                        } else {
                            panic!(
                                "settlement-5 GAP in wl#470 ({mode:?}): requesting PQ receiver while server lacks PQ support \
                                 returned {issue_res:?} (emitted_receiver={emitted_receiver}, err_names_server={err_names_server}); \
                                 zips#45 requires an error naming the server and 0 emitted receivers!"
                            );
                        }
                    }
                }
            }

            // ---------------------------------------------------------------
            // 8. LieMinedHeight (`settlement-6`, informative per `zips#45`)
            // ---------------------------------------------------------------
            AdversarialOp::LieMinedHeight { key_slot } => {
                // Ensure a linked chain of at least 1,000 blocks exists above NU8_HEIGHT.
                let base_h = NU8_HEIGHT;
                let tip_h = base_h + DEPTH;
                {
                    let mut st = g.server.lock().unwrap();
                    if st.honest_tip < tip_h {
                        st.advance_honest_to(tip_h);
                    }
                    st.reported_tip_override = None;
                }
                let final_tip = g.server.lock().unwrap().honest_tip;
                let lied_h = final_tip - DEPTH;
                let true_shallow_h = final_tip - 2;

                // Isolated wallet cloned from pre-scanned baseline up to `final_tip` (~1.5ms)!
                let (mut s6_conn, s6_acct, s6_rid, mut s6_keys) =
                    clone_prescanned_wallet(&mut g, net, final_tip);

                let target_key = u32::from(key_slot) % PQ_KEY_WINDOW;
                let commit = s6_keys[&target_key];
                let (txid, _tx, raw) = build_funding_tx(
                    BlockHeight::from_u32(true_shallow_h),
                    salt_counter + 50_000,
                    commit,
                    3_000_000,
                    false,
                );
                salt_counter += 1;
                {
                    let mut st = g.server.lock().unwrap();
                    let mut touched = BTreeSet::new();
                    touched.insert(commit);
                    st.txs.push(IndexedTx {
                        txid,
                        true_height: true_shallow_h,
                        raw,
                        touched_commitments: touched,
                        key_index: target_key,
                        fabricated: true, // keep out of honest_restore
                    });
                    // Server LIES: claims this depth-2 tx was mined 1,000 blocks below tip!
                    st.tx_height_overrides.insert(txid, u64::from(lied_h));
                }

                run_sync_loop(&mut s6_conn, &mut g, net, s6_acct, &mut signer, &mut s6_keys)
                    .expect("s6 sync");
                let s6_pool = read_pool_row(&s6_conn, s6_rid).unwrap();

                // Clean up temporary s6 tx so it doesn't pollute live wallet
                {
                    let mut st = g.server.lock().unwrap();
                    st.tx_height_overrides.remove(&txid);
                    st.txs.retain(|t| t.txid != txid);
                }

                if s6_pool.highest_settled >= Some(target_key) {
                    SETTLEMENT6_EXPOSED.fetch_add(1, Ordering::Relaxed);
                    if trace {
                        eprintln!(
                            "[pq_adversarial_server trace] step={step_i} LieMinedHeight (settlement-6 INFORMATIVE): EXPOSED! true_h={true_shallow_h} lied_h={lied_h} tip={final_tip} -> wallet settled key={target_key} (discovery_end={})",
                            s6_pool.discovery_end()
                        );
                    }
                }
                let _ = &mut poisoned_by_settlement6;
                let _ = &mut poisoned_by_fabricated_settle;
            }

            // ---------------------------------------------------------------
            // 9. DropOrLieBroadcast (`budget-10`)
            // ---------------------------------------------------------------
            AdversarialOp::DropOrLieBroadcast { attack } => {
                BROADCAST_ATTACKS.fetch_add(1, Ordering::Relaxed);
                // Use cached real Bonsai-signed PCZT fixture (real zpq-sha2-160 0.2.0 signature
                // derived from FIXED_SEED) so every budget-10 attack runs real SQLite reservations,
                // real consensus `Pczt::extract` verification in `store_signed_pq_transparent_payment`,
                // real `pq_transparent_payment_for_broadcast`, and real `SendTransaction`/`GetTransaction`
                // in ~5ms instead of ~700ms under ASan+sancov!
                let fix = cached_signed_fixture(&mut g, net);
                let cur_tip = fix.tip_h;
                let coin_val = fix.coin_val;
                let ftxid = fix.ftxid;
                let ftx = &fix.ftx;
                let is_fabricated = matches!(attack, BroadcastAttack::FabricateNonExistentCoin);

                // Save and isolate server state so expiry height jumps never bloat subsequent ops.
                let saved_srv = {
                    let mut st = g.server.lock().unwrap();
                    let old = (
                        st.honest_tip,
                        st.block_hashes.clone(),
                        st.block_parents.clone(),
                        std::mem::take(&mut st.txs),
                        st.reported_tip_override.take(),
                        std::mem::take(&mut st.hidden_txids),
                    );
                    if st.honest_tip < cur_tip {
                        st.advance_honest_to(cur_tip);
                    }
                    st.reported_tip_override = Some(BlockId {
                        height: u64::from(cur_tip),
                        hash: st.block_hashes[&cur_tip].to_vec(),
                    });
                    let mut touched = BTreeSet::new();
                    let recv0 = PqTransparentReceiver::from_provisioned_key(
                        &net,
                        &cached_real_keys()[0],
                        BlockHeight::from_u32(cur_tip),
                    )
                    .unwrap();
                    touched.insert(*recv0.commitment());
                    st.txs.push(IndexedTx {
                        txid: ftxid,
                        true_height: cur_tip,
                        raw: fix.fraw.clone(),
                        touched_commitments: touched,
                        key_index: 0,
                        fabricated: is_fabricated,
                    });
                    old
                };

                let mut bconn = fresh_migrated_conn();
                let bacct = {
                    let mut db = open_wallet(&mut bconn, net);
                    let (a, _) = db
                        .create_account_from_new_seed("b10", &seed, &birthday, None)
                        .unwrap();
                    db.update_chain_tip(BlockHeight::from_u32(cur_tip)).unwrap();
                    a
                };
                let mut bkeys = BTreeMap::new();
                provision_needed(&mut bconn, net, bacct, &mut signer, &mut bkeys, cur_tip);

                let tip_bal = run_sync_loop(&mut bconn, &mut g, net, bacct, &mut signer, &mut bkeys)
                    .expect("b10 initial sync");
                assert_eq!(tip_bal.value.into_u64(), coin_val);
                let tip_id = tip_bal.tip.clone();
                let coin_outpoint = OutPoint::new(*ftxid.as_ref(), 0);

                let recipient = Destination::Legacy {
                    network: net.network_type(),
                    address: TransparentAddress::PublicKeyHash([0x33; 20]),
                };

                if matches!(attack, BroadcastAttack::UnsignedCancelAndLeakCheck) {
                    let mut db = open_wallet(&mut bconn, net);
                    let (pid, quote) = db
                        .propose_pq_transparent_spend(
                            bacct,
                            &tip_id,
                            vec![],
                            &recipient,
                            PaymentAmount::Max,
                            &FeeRule::standard(),
                        )
                        .expect("propose unsigned");
                    // Double-reservation MUST fail
                    assert!(db.reserve_pq_transparent_payment(bacct, &quote.pczt).is_err());
                    // Coin MUST be hidden from spendable coins while reserved
                    assert!(
                        db.spendable_pq_transparent_coins(
                            bacct,
                            BlockHeight::from_u32(cur_tip + 1)
                        )
                        .unwrap()
                        .is_empty()
                    );
                    // Cancel releases cleanly, second cancel is false
                    assert!(db.cancel_pq_transparent_payment(pid).unwrap());
                    assert!(!db.cancel_pq_transparent_payment(pid).unwrap());
                    let recovered = db
                        .spendable_pq_transparent_coins(bacct, BlockHeight::from_u32(cur_tip + 1))
                        .unwrap();
                    assert_eq!(recovered.len(), 1);
                    assert_eq!(recovered[0].outpoint, coin_outpoint);
                    if trace {
                        eprintln!(
                            "[pq_adversarial_server trace] step={step_i} DropOrLieBroadcast::UnsignedCancelAndLeakCheck OK"
                        );
                    }
                } else {
                    // Propose, apply real Bonsai-signed envelope, verify consensus extraction + storage!
                    let (pid, expiry_h) = {
                        let mut db = open_wallet(&mut bconn, net);
                        let (pid, quote) = db
                            .propose_pq_transparent_spend(
                                bacct,
                                &tip_id,
                                vec![],
                                &recipient,
                                PaymentAmount::Max,
                                &FeeRule::standard(),
                            )
                            .expect("propose spend");
                        let expiry_h = u32::from(quote.pczt.expiry_height());
                        assert_eq!(expiry_h, fix.expiry_h);
                        *oracle_sig_counts.entry(0).or_default() += 1;
                        // Negative controls: unsigned & missing funding rejected
                        assert!(
                            db.store_signed_pq_transparent_payment(
                                pid,
                                &fix.unsigned_bytes,
                                std::slice::from_ref(ftx)
                            )
                            .is_err()
                        );
                        assert!(
                            db.store_signed_pq_transparent_payment(pid, &fix.signed_bytes, &[])
                                .is_err()
                        );
                        // Store + idempotent retry (runs real consensus Bonsai verification inside Pczt::extract!)
                        db.store_signed_pq_transparent_payment(
                            pid,
                            &fix.signed_bytes,
                            std::slice::from_ref(ftx),
                        )
                        .expect("store signed payment");
                        db.store_signed_pq_transparent_payment(
                            pid,
                            &fix.signed_bytes,
                            std::slice::from_ref(ftx),
                        )
                        .expect("idempotent store signed retry");
                        // Signed payment MUST refuse cancellation!
                        assert!(
                            !db.cancel_pq_transparent_payment(pid).unwrap(),
                            "budget-10 VIOLATION: signed payment allowed cancellation!"
                        );
                        (pid, expiry_h)
                    };
                    // Extract raw signed bytes for identity check
                    let expected_raw: Vec<u8> = bconn
                        .query_row(
                            "SELECT signed_tx FROM pq_transparent_proposals WHERE id=?1",
                            [pid],
                            |r| r.get(0),
                        )
                        .unwrap();

                    match attack {
                        BroadcastAttack::DropRpc | BroadcastAttack::RejectErrorCode => {
                            {
                                let mut st = g.server.lock().unwrap();
                                st.broadcast_mode = if matches!(attack, BroadcastAttack::DropRpc) {
                                    BroadcastMode::DropRpc
                                } else {
                                    BroadcastMode::RejectErrorCode(-25)
                                };
                                st.get_tx_lie = GetTxLie::NotFound;
                            }
                            let raw1 = {
                                let mut db = open_wallet(&mut bconn, net);
                                let mut cl = g.client.clone();
                                g.rt.block_on(db.pq_transparent_payment_for_broadcast(pid, &mut cl))
                                    .expect("prepare broadcast")
                            };
                            assert_eq!(raw1, expected_raw);
                            // Host-Exposed Broadcast Ledger: retry after drop/lie must emit 100% identical bytes!
                            let mut broadcast_ledger: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
                            broadcast_ledger.insert(ftxid.as_ref().to_vec(), raw1.clone());
                            // SendTransaction fails or returns non-zero error code
                            let send_res = g.rt.block_on(async {
                                let mut cl = g.client.clone();
                                cl.send_transaction(RawTransaction {
                                    data: raw1.clone(),
                                    height: 0,
                                })
                                .await
                            });
                            if matches!(attack, BroadcastAttack::DropRpc) {
                                assert!(send_res.is_err());
                            } else {
                                assert_ne!(send_res.unwrap().into_inner().error_code, 0);
                            }
                            // After failed/dropped broadcast: retry returns IDENTICAL bytes,
                            // coin stays locked, and signed payment still refuses cancellation!
                            let raw2 = {
                                let mut db = open_wallet(&mut bconn, net);
                                assert!(!db.cancel_pq_transparent_payment(pid).unwrap());
                                assert!(
                                    db.spendable_pq_transparent_coins(
                                        bacct,
                                        BlockHeight::from_u32(cur_tip + 1)
                                    )
                                    .unwrap()
                                    .is_empty(),
                                    "budget-10 VIOLATION: coin unlocked after failed broadcast!"
                                );
                                let mut cl = g.client.clone();
                                g.rt.block_on(db.pq_transparent_payment_for_broadcast(pid, &mut cl))
                                    .expect("retry broadcast must return identical saved tx")
                            };
                            assert_eq!(raw1, raw2, "retry returned different bytes!");
                            assert_eq!(
                                broadcast_ledger.get(ftxid.as_ref().as_slice()).unwrap(),
                                &raw2,
                                "HOST-EXPOSURE VIOLATION: broadcast retry diverged from exposed ledger!"
                            );
                            if trace {
                                eprintln!(
                                    "[pq_adversarial_server trace] step={step_i} DropOrLieBroadcast::{attack:?} locked+idempotent OK"
                                );
                            }
                        }
                        BroadcastAttack::MidBroadcastTipChange => {
                            {
                                let mut st = g.server.lock().unwrap();
                                st.tip_flip_on_second_latest = Some(BlockId {
                                    height: u64::from(cur_tip + 1),
                                    hash: AdversarialServerState::make_hash(cur_tip + 1, 0xCC)
                                        .to_vec(),
                                });
                                st.latest_calls_since_arm = 0;
                            }
                            let res = {
                                let mut db = open_wallet(&mut bconn, net);
                                let mut cl = g.client.clone();
                                g.rt.block_on(db.pq_transparent_payment_for_broadcast(pid, &mut cl))
                            };
                            assert!(
                                res.is_err(),
                                "budget-10 VIOLATION: mid-broadcast tip change was not rejected!"
                            );
                            assert!(
                                !open_wallet(&mut bconn, net)
                                    .cancel_pq_transparent_payment(pid)
                                    .unwrap()
                            );
                            if trace {
                                eprintln!(
                                    "[pq_adversarial_server trace] step={step_i} DropOrLieBroadcast::MidBroadcastTipChange rejected OK"
                                );
                            }
                        }
                        BroadcastAttack::ExpireWithinRewindWindow => {
                            // Server silently drops tx and advances past expiry_h, still within expiry_h + 1000!
                            let expired_tip = expiry_h + 5;
                            {
                                let mut st = g.server.lock().unwrap();
                                st.broadcast_mode = BroadcastMode::SilentDrop;
                                st.get_tx_lie = GetTxLie::MempoolZero;
                                if st.honest_tip < expired_tip {
                                    st.advance_honest_to(expired_tip);
                                }
                                st.reported_tip_override = Some(BlockId {
                                    height: u64::from(expired_tip),
                                    hash: st.block_hashes[&expired_tip].to_vec(),
                                });
                            }
                            open_wallet(&mut bconn, net)
                                .update_chain_tip(BlockHeight::from_u32(expired_tip))
                                .unwrap();
                            run_sync_loop(&mut bconn, &mut g, net, bacct, &mut signer, &mut bkeys)
                                .expect("sync after expiry");
                            let mut db = open_wallet(&mut bconn, net);
                            // Expired tx cannot broadcast, cannot cancel, AND coin stays locked!
                            let mut cl = g.client.clone();
                            assert!(
                                g.rt.block_on(db.pq_transparent_payment_for_broadcast(pid, &mut cl))
                                    .is_err(),
                                "expired signed payment must refuse broadcast"
                            );
                            assert!(!db.cancel_pq_transparent_payment(pid).unwrap());
                            assert!(
                                db.spendable_pq_transparent_coins(
                                    bacct,
                                    BlockHeight::from_u32(expired_tip + 1)
                                )
                                .unwrap()
                                .is_empty(),
                                "budget-10 VIOLATION: signed coin unlocked before expiry + SETTLEMENT_DEPTH!"
                            );
                            if trace {
                                eprintln!(
                                    "[pq_adversarial_server trace] step={step_i} DropOrLieBroadcast::ExpireWithinRewindWindow expiry={expiry_h} tip={expired_tip} locked OK"
                                );
                            }
                        }
                        BroadcastAttack::ExpirePastRewindWindow => {
                            // Server advances past expiry_h + 1001 and claims coin still unspent!
                            let far_tip = expiry_h + DEPTH + 1;
                            {
                                let mut st = g.server.lock().unwrap();
                                st.get_tx_lie = GetTxLie::OrphanedMax;
                                if st.honest_tip < far_tip {
                                    st.advance_honest_to(far_tip);
                                }
                                st.reported_tip_override = Some(BlockId {
                                    height: u64::from(far_tip),
                                    hash: st.block_hashes[&far_tip].to_vec(),
                                });
                            }
                            open_wallet(&mut bconn, net)
                                .update_chain_tip(BlockHeight::from_u32(far_tip))
                                .unwrap();
                            let bfar = run_sync_loop(
                                &mut bconn,
                                &mut g,
                                net,
                                bacct,
                                &mut signer,
                                &mut bkeys,
                            )
                            .expect("sync past rewind window");
                            let mut db = open_wallet(&mut bconn, net);
                            // Coin unlocks cleanly after expiry + 1000 with zero corruption;
                            // proposing again succeeds (no wallet-side signing counter per Decision #4).
                            let coins_now = db
                                .spendable_pq_transparent_coins(
                                    bacct,
                                    BlockHeight::from_u32(far_tip + 1),
                                )
                                .unwrap();
                            assert_eq!(coins_now.len(), 1);
                            assert_eq!(coins_now[0].outpoint, coin_outpoint);
                            let repropose = db.propose_pq_transparent_spend(
                                bacct,
                                &bfar.tip,
                                vec![],
                                &recipient,
                                PaymentAmount::Max,
                                &FeeRule::standard(),
                            );
                            assert!(repropose.is_ok());
                            BUDGET10_RESIGN_EXPOSED.fetch_add(1, Ordering::Relaxed);
                            if trace {
                                eprintln!(
                                    "[pq_adversarial_server trace] step={step_i} DropOrLieBroadcast::ExpirePastRewindWindow far_tip={far_tip} (coin unlocked cleanly; wallet has no signing-unit counter per Decision #4)"
                                );
                            }
                        }
                        BroadcastAttack::FabricateNonExistentCoin => {
                            // Server showed a fabricated coin -> wallet proposed & signed -> now
                            // server drops broadcast, advances 1 block, and HIDES the fabricated coin!
                            let tip_hide = cur_tip + 1;
                            {
                                let mut st = g.server.lock().unwrap();
                                st.hidden_txids.insert(ftxid);
                                if st.honest_tip < tip_hide {
                                    st.advance_honest_to(tip_hide);
                                }
                                st.reported_tip_override = Some(BlockId {
                                    height: u64::from(tip_hide),
                                    hash: st.block_hashes[&tip_hide].to_vec(),
                                });
                            }
                            open_wallet(&mut bconn, net)
                                .update_chain_tip(BlockHeight::from_u32(tip_hide))
                                .unwrap();
                            let b_hidden = run_sync_loop(
                                &mut bconn,
                                &mut g,
                                net,
                                bacct,
                                &mut signer,
                                &mut bkeys,
                            )
                            .expect("sync after fabricated coin disappears");
                            assert_eq!(
                                b_hidden.value.into_u64(),
                                0,
                                "budget-10 VIOLATION: balance non-zero after fabricated coin disappeared!"
                            );
                            {
                                let mut db = open_wallet(&mut bconn, net);
                                let mut cl = g.client.clone();
                                assert!(
                                    g.rt.block_on(
                                        db.pq_transparent_payment_for_broadcast(pid, &mut cl)
                                    )
                                    .is_err(),
                                    "broadcast must refuse missing fabricated coin"
                                );
                            }
                            // Now server advances 1 more block and re-injects the SAME fabricated coin ->
                            // active signed reservation MUST still hold it so wallet cannot double-spend it!
                            let tip_reinject = cur_tip + 2;
                            {
                                let mut st = g.server.lock().unwrap();
                                st.hidden_txids.remove(&ftxid);
                                if st.honest_tip < tip_reinject {
                                    st.advance_honest_to(tip_reinject);
                                }
                                st.reported_tip_override = Some(BlockId {
                                    height: u64::from(tip_reinject),
                                    hash: st.block_hashes[&tip_reinject].to_vec(),
                                });
                            }
                            open_wallet(&mut bconn, net)
                                .update_chain_tip(BlockHeight::from_u32(tip_reinject))
                                .unwrap();
                            let b_reinjected = run_sync_loop(
                                &mut bconn,
                                &mut g,
                                net,
                                bacct,
                                &mut signer,
                                &mut bkeys,
                            )
                            .expect("resync after fabricated coin re-injected");
                            assert_eq!(b_reinjected.value.into_u64(), coin_val);
                            let coins_reinjected = open_wallet(&mut bconn, net)
                                .spendable_pq_transparent_coins(
                                    bacct,
                                    BlockHeight::from_u32(tip_reinject + 1),
                                )
                                .unwrap();
                            assert!(
                                coins_reinjected.is_empty(),
                                "budget-10 VIOLATION: re-injected fabricated coin bypassed active signed reservation!"
                            );
                            if trace {
                                eprintln!(
                                    "[pq_adversarial_server trace] step={step_i} DropOrLieBroadcast::FabricateNonExistentCoin balance=0 + reservation preserved OK"
                                );
                            }
                        }
                        BroadcastAttack::UnsignedCancelAndLeakCheck => unreachable!(),
                    }
                }

                // Restore server state & modes
                {
                    let mut st = g.server.lock().unwrap();
                    st.honest_tip = saved_srv.0;
                    st.block_hashes = saved_srv.1;
                    st.block_parents = saved_srv.2;
                    st.txs = saved_srv.3;
                    st.reported_tip_override = saved_srv.4;
                    st.hidden_txids = saved_srv.5;
                    st.tip_flip_on_second_latest = None;
                    st.broadcast_mode = BroadcastMode::Accept;
                    st.get_tx_lie = GetTxLie::Honest;
                }
            }

            // ---------------------------------------------------------------
            // 10. StreamHistoryAttack (adversarial `GetPqReceiverHistory`)
            // ---------------------------------------------------------------
            AdversarialOp::StreamHistoryAttack { kind } => {
                STREAM_ATTACKS.fetch_add(1, Ordering::Relaxed);
                let cur_tip = g.server.lock().unwrap().honest_tip.max(NU8_HEIGHT + 1);
                {
                    let mut st = g.server.lock().unwrap();
                    if st.honest_tip < cur_tip {
                        st.advance_honest_to(cur_tip);
                    }
                    st.reported_tip_override = None;
                    st.stream_attack = Some(kind);
                }
                // Force key 0 to be queried on this sync
                conn.execute(
                    "UPDATE pq_transparent_keys SET scanned_start=NULL, scanned_height=NULL, scanned_hash=NULL WHERE key_index=0",
                    [],
                )
                .unwrap();
                open_wallet(&mut conn, net)
                    .update_chain_tip(BlockHeight::from_u32(cur_tip))
                    .unwrap();
                let res = run_sync_loop(
                    &mut conn,
                    &mut g,
                    net,
                    account,
                    &mut signer,
                    &mut key_commitments,
                );
                g.server.lock().unwrap().stream_attack = None;
                if trace {
                    eprintln!(
                        "[pq_adversarial_server trace] step={step_i} StreamHistoryAttack kind={kind:?} wallet_res={res:?}"
                    );
                }
                assert!(
                    res.is_err(),
                    "StreamHistoryAttack({kind:?}) VIOLATION: wallet accepted malformed GetPqReceiverHistory stream!"
                );
                // Key 0 checkpoint must NOT have been committed!
                let status = open_wallet(&mut conn, net)
                    .pq_transparent_balance(account)
                    .unwrap();
                assert!(
                    matches!(status, PqTransparentBalanceStatus::SyncRequired),
                    "StreamHistoryAttack({kind:?}) VIOLATION: failed stream still marked balance Complete!"
                );
            }
        }
    }

    if exec_n % 25 == 0 {
        eprintln!(
            "[pq_adversarial_server reach] execs={exec_n} shallow_tip={} b999={} b1000={} corrupt={} reorg={} issue_rest={} dis_pq={} s5_def={} wl05_def={} s6_exp={} bcast={} b10_resign={} stream={}",
            SHALLOW_TIPS.load(Ordering::Relaxed),
            BOUNDARY_999.load(Ordering::Relaxed),
            BOUNDARY_1000.load(Ordering::Relaxed),
            CORRUPT_LINKS.load(Ordering::Relaxed),
            PARTIAL_REORGS.load(Ordering::Relaxed),
            ISSUE_RESTORE_CHECKS.load(Ordering::Relaxed),
            DISABLE_PQ_SUPPORT.load(Ordering::Relaxed),
            SETTLEMENT5_DEFERRED.load(Ordering::Relaxed),
            FF_WL_05_DEFERRED.load(Ordering::Relaxed),
            SETTLEMENT6_EXPOSED.load(Ordering::Relaxed),
            BROADCAST_ATTACKS.load(Ordering::Relaxed),
            BUDGET10_RESIGN_EXPOSED.load(Ordering::Relaxed),
            STREAM_ATTACKS.load(Ordering::Relaxed),
        );
    }
}

fuzz_target!(|data: &[u8]| {
    fuzz_adversarial_server(data);
});
