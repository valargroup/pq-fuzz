//! FUZZ-016 (Target 22): `zcash_client_sqlite` PQ Transparent Storage, Discovery,
//! Reservation, Signing, Backup/Restore Rollback, Rewind & Balance-Oracle Stateful Fuzzer.
//! Pinned to `wallet-libraries` `1d39fed4aa` (Common `3ac49081e1`, `zpq-blake2-160 0.3.0`).
//!
//! Drives the REAL `WalletDb` PQ transparent APIs over an in-memory SQLite database
//! (fast snapshot-cloned from a pre-migrated schema) + an in-process HTTP/2 mock
//! `CompactTxStreamer` gRPC service over `tokio::io::duplex` (zero TCP sockets, serving
//! `GetLightdInfo`, `GetLatestBlock`, `GetBlock`, `GetBlockRange`, and
//! `GetTaddressTransactions` — `GetPqReceiverHistory` was dropped in #473):
//! - `create_account_from_new_seed` vs `import_account_hd`
//! - `provision_pq_transparent_keys` (pre-NU8 rejection, wrong-seed rejection, idempotency)
//! - `issue_pq_transparent_receiver` & `issue_pq_transparent_address` (PQ+Orchard pairing)
//! - `sync_pq_transparent_account` (incremental resume #475, PrivateRequired fail-closed,
//!   funding + spending v7 transactions, coinbase maturity, settlement depth 1000 window advance)
//! - `pq_transparent_balance` (4-bucket exact oracle: spendable/locked/pending/total) &
//!   `spendable_pq_transparent_coins`
//! - `propose_pq_transparent_spend`, `reserve_pq_transparent_payment` (double-reserve conflict),
//!   and `cancel_pq_transparent_payment`
//! - `rewind_to_chain_state` (coverage invalidation -> SyncRequired -> resync oracle recovery!)
//! - Stage E WPT-14/15/16 upgrade:
//!   - Live per-iteration real SQLite `SaveDbBackup` / `RestoreDbBackup` snapshot rollback ops
//!     with full recovery & 4-bucket balance oracle checks + strict rollback-erasure probe;
//!   - Cached real end-to-end `SeedPqSigner` + `Pczt::sign_bonsai` +
//!     `store_signed_pq_transparent_payment` (WB-5 idempotent retry + unsigned/missing-funding
//!     negative controls + post-sign non-cancellability) + SQLite backup/restore `[0, 0]`
//!     duplicate-signing strict probe (deferrable with `FUZZ_DEFER_KNOWN_BUGS=1`).
//! - Set `FUZZ_TRACE=1` to print every decoded wallet operation to stderr.

#![no_main]

use std::collections::{BTreeMap, BTreeSet};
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
use rusqlite::Connection;
use secrecy::SecretVec;
use tokio::runtime::Runtime;
use tonic::transport::{Channel, Endpoint, Uri};
use tower::service_fn as tower_service_fn;
use transparent::{
    address::{Script, TransparentAddress},
    bundle::{Authorized, Bundle, OutPoint, TxIn},
    pq::ParameterSet,
};
use uuid::Uuid;
use zakura_pq_keys::{
    PQ_KEY_WINDOW, PqKeyIndex, PqKeyPolicy, PqProvisioningSigner, PqPublicKeyRecord,
    PqSignRequest, PqSignature, PqSigner, PqSignerCapabilities, PqSignerError, SeedPqSigner,
    testing::FakePqSigner,
};
use zcash_address::unified::pq_lookup;
use zcash_client_backend::{
    data_api::{
        Account as _, AccountBirthday, WalletWrite, chain::ChainState, testing::TestRng,
        transparent_ledger::TransparentLedgerMode, wallet::ConfirmationsPolicy,
    },
    pq_transparent::{
        PqTransparentReceiver,
        payment::{Destination, PaymentAmount},
    },
    proto::{
        compact_formats::CompactBlock,
        service::{
            BlockId, BlockRange, LightdInfo, RawTransaction, TransparentAddressBlockFilter,
            compact_tx_streamer_client::CompactTxStreamerClient,
        },
    },
};
use zcash_client_sqlite::{
    WalletDb,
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
    consensus::{BlockHeight, BranchId, COINBASE_MATURITY_BLOCKS, NetworkType, Parameters},
    local_consensus::LocalNetwork,
    value::{ZatBalance, Zatoshis},
};
use zip32::{AccountId, fingerprint::SeedFingerprint};

static EXECS: AtomicU64 = AtomicU64::new(0);
static PROVISIONS: AtomicU64 = AtomicU64::new(0);
static ISSUES: AtomicU64 = AtomicU64::new(0);
static MINED_FUNDS: AtomicU64 = AtomicU64::new(0);
static MINED_SPENDS: AtomicU64 = AtomicU64::new(0);
static SYNCS: AtomicU64 = AtomicU64::new(0);
static PROPOSALS: AtomicU64 = AtomicU64::new(0);
static REWINDS: AtomicU64 = AtomicU64::new(0);
static SETTLE_JUMPS: AtomicU64 = AtomicU64::new(0);
static BACKUPS_SAVED: AtomicU64 = AtomicU64::new(0);
static BACKUPS_RESTORED: AtomicU64 = AtomicU64::new(0);
static STAGE_E_DEFERRED: AtomicU64 = AtomicU64::new(0);

const NU8_HEIGHT: u32 = 12;

fn fuzz_trace() -> bool {
    static TRACE: OnceLock<bool> = OnceLock::new();
    *TRACE.get_or_init(|| std::env::var("FUZZ_TRACE").as_deref() == Ok("1"))
}

fn defer_known_bugs() -> bool {
    static DEFER: OnceLock<bool> = OnceLock::new();
    *DEFER.get_or_init(|| std::env::var("FUZZ_DEFER_KNOWN_BUGS").as_deref() == Ok("1"))
}

fn one_conf() -> ConfirmationsPolicy {
    ConfirmationsPolicy::new_symmetrical_unchecked(1, false)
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

/// Fast deterministic `PqProvisioningSigner` wrapping `FakePqSigner` so the per-iteration
/// SQLite state-machine fuzzer achieves high throughput without per-iteration Bonsai keygen
/// overhead under ASan+sancov, while validating real seed fingerprints, origins, and
/// commitments in SQLite. Real Bonsai BLAKE2 0.3.0 signing + `store_signed_pq_transparent_payment`
/// WB-5 retry + SQLite backup/restore `[0, 0]` rollback is verified in `real_signed_rollback_probe()`.
struct FakeProvisioningSigner {
    fingerprint: SeedFingerprint,
    inner: FakePqSigner,
}

impl FakeProvisioningSigner {
    fn new(seed: &[u8], network: NetworkType) -> Self {
        Self {
            fingerprint: SeedFingerprint::from_seed(seed).expect("32-byte seed fingerprint"),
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

#[derive(Clone)]
struct MinedTx {
    height: u32,
    raw: Vec<u8>,
    touched_commitments: BTreeSet<[u8; 32]>,
}

#[derive(Clone)]
struct OracleCoin {
    outpoint: OutPoint,
    key_index: u32,
    commitment: [u8; 32],
    value: u64,
    mined_height: u32,
    coinbase: bool,
    spent_at_height: Option<u32>,
}

#[derive(Clone)]
struct OracleReservation {
    outpoints: BTreeSet<OutPoint>,
    expiry_height: u32,
    signed: bool,
}

impl OracleReservation {
    fn is_active_at(&self, target_h: u32) -> bool {
        if self.expiry_height == 0 || self.expiry_height >= target_h {
            return true;
        }
        self.signed
            && u64::from(self.expiry_height) + PQ_TRANSPARENT_SETTLEMENT_DEPTH
                >= u64::from(target_h)
    }
}

struct DbBackupSnapshot {
    conn: Connection,
    ever_provisioned: u32,
    active_reservations: BTreeMap<Uuid, OracleReservation>,
    synced_tip: Option<BlockId>,
    chain_tip_at_backup: u32,
    proposals_created_at_backup: u64,
}

struct MockChain {
    tip_height: u32,
    fork_epoch: u8,
    block_hashes: BTreeMap<u32, Vec<u8>>,
    txs: Vec<MinedTx>,
    request_count: u64,
}

impl MockChain {
    fn make_hash(height: u32, epoch: u8) -> Vec<u8> {
        let mut h = [0u8; 32];
        h[0..4].copy_from_slice(&height.to_le_bytes());
        h[4] = epoch;
        h[31] = 0x5A;
        h.to_vec()
    }

    fn new() -> Self {
        let mut s = Self {
            tip_height: 0,
            fork_epoch: 1,
            block_hashes: BTreeMap::new(),
            txs: Vec::new(),
            request_count: 0,
        };
        s.reset();
        s
    }

    fn reset(&mut self) {
        self.tip_height = NU8_HEIGHT - 1;
        self.fork_epoch = 1;
        self.block_hashes.clear();
        for h in 0..=self.tip_height {
            self.block_hashes.insert(h, Self::make_hash(h, self.fork_epoch));
        }
        self.txs.clear();
        self.request_count = 0;
    }

    fn advance_to(&mut self, new_tip: u32) {
        assert!(new_tip >= self.tip_height);
        for h in (self.tip_height + 1)..=new_tip {
            self.block_hashes.insert(h, Self::make_hash(h, self.fork_epoch));
        }
        self.tip_height = new_tip;
    }

    fn reorg_above(&mut self, fork_point: u32) {
        self.fork_epoch = self.fork_epoch.wrapping_add(1).max(1);
        for h in (fork_point + 1)..=self.tip_height {
            self.block_hashes.insert(h, Self::make_hash(h, self.fork_epoch));
        }
        self.txs.retain(|t| t.height <= fork_point);
    }

    fn tip_block_id(&self) -> BlockId {
        BlockId {
            height: u64::from(self.tip_height),
            hash: self.block_hashes[&self.tip_height].clone(),
        }
    }

    fn compact_block(&self, height: u32) -> CompactBlock {
        let hash = self
            .block_hashes
            .get(&height)
            .cloned()
            .unwrap_or_else(|| Self::make_hash(height, self.fork_epoch));
        let prev_hash = if height == 0 {
            vec![0u8; 32]
        } else {
            self.block_hashes
                .get(&(height - 1))
                .cloned()
                .unwrap_or_else(|| Self::make_hash(height - 1, self.fork_epoch))
        };
        CompactBlock {
            height: u64::from(height),
            hash,
            prev_hash,
            ..Default::default()
        }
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
    trailers_sent: bool,
}

impl Body for GrpcBody {
    type Data = Bytes;
    type Error = std::convert::Infallible;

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
            trailers.insert("grpc-status", HeaderValue::from_static("0"));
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
            trailers_sent: false,
        })
        .unwrap()
}

struct GrpcHarness {
    rt: Runtime,
    chain: Arc<Mutex<MockChain>>,
    client: CompactTxStreamerClient<Channel>,
}

/// Reusable in-process HTTP/2 mock `CompactTxStreamer` server over `tokio::io::duplex`.
fn harness() -> &'static Mutex<GrpcHarness> {
    static INSTANCE: OnceLock<Mutex<GrpcHarness>> = OnceLock::new();
    INSTANCE.get_or_init(|| {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");
        let chain = Arc::new(Mutex::new(MockChain::new()));
        let chain_srv = chain.clone();

        let client = rt.block_on(async move {
            let endpoint = Endpoint::try_from("http://[::]:50051").unwrap();
            let channel = endpoint
                .connect_with_connector(tower_service_fn(move |_: Uri| {
                    let chain = chain_srv.clone();
                    async move {
                        let (client_io, server_io) = tokio::io::duplex(256 * 1024);
                        tokio::spawn(async move {
                            let svc = service_fn(move |req: Request<Incoming>| {
                                let chain = chain.clone();
                                async move {
                                    let path = req.uri().path().to_string();
                                    let body_bytes =
                                        req.into_body().collect().await.unwrap().to_bytes();
                                    let resp_bytes = {
                                        let mut st = chain.lock().unwrap();
                                        st.request_count += 1;
                                        match path.as_str() {
                                            "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetLightdInfo" => {
                                                encode_grpc_frame(&LightdInfo {
                                                    chain_name: "regtest".to_string(),
                                                    pq_transparent_support: true,
                                                    ..Default::default()
                                                })
                                            }
                                            "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetLatestBlock" => {
                                                encode_grpc_frame(&st.tip_block_id())
                                            }
                                            "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetBlock" => {
                                                let parsed: BlockId = decode_grpc_frame(body_bytes);
                                                encode_grpc_frame(
                                                    &st.compact_block(parsed.height as u32),
                                                )
                                            }
                                            "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetBlockRange" => {
                                                let parsed: BlockRange =
                                                    decode_grpc_frame(body_bytes);
                                                let start_h = parsed.start.unwrap().height as u32;
                                                let end_h = parsed.end.unwrap().height as u32;
                                                let blocks: Vec<CompactBlock> = (start_h..=end_h)
                                                    .map(|h| st.compact_block(h))
                                                    .collect();
                                                encode_grpc_stream(&blocks)
                                            }
                                            "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetTaddressTransactions" => {
                                                let parsed: TransparentAddressBlockFilter =
                                                    decode_grpc_frame(body_bytes);
                                                let lookup = pq_lookup::parse(
                                                    &parsed.address,
                                                    NetworkType::Regtest,
                                                )
                                                .expect("valid Regtest PQ address in filter");
                                                let commit = *lookup.commitment();
                                                let range = parsed.range.unwrap();
                                                let start_h = range.start.unwrap().height as u32;
                                                let end_h = range.end.unwrap().height as u32;
                                                let mut rows = Vec::new();
                                                for mtx in &st.txs {
                                                    if mtx.height >= start_h
                                                        && mtx.height <= end_h
                                                        && mtx.touched_commitments.contains(&commit)
                                                    {
                                                        rows.push(RawTransaction {
                                                            data: mtx.raw.clone(),
                                                            height: u64::from(mtx.height),
                                                        });
                                                    }
                                                }
                                                encode_grpc_stream(&rows)
                                            }
                                            other => panic!("unexpected gRPC path: {other}"),
                                        }
                                    };
                                    Ok::<_, std::convert::Infallible>(grpc_ok_response(resp_bytes))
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

        Mutex::new(GrpcHarness { rt, chain, client })
    })
}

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

fn copy_sqlite_into(src: &Connection, dst: &mut Connection) {
    let backup = rusqlite::backup::Backup::new(src, dst).expect("sqlite restore init");
    backup.step(-1).expect("sqlite restore step");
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

fn build_spend_tx(
    mined: BlockHeight,
    spend_outpoint: OutPoint,
    change: Option<([u8; 32], u64)>,
) -> (TxId, Vec<u8>) {
    let pq_in = PqTxIn::from_parts(spend_outpoint, Script::default(), u32::MAX);
    let mut pq_outs = Vec::new();
    let legacy = if let Some((commit, val)) = change {
        pq_outs.push(PqTxOut::new(
            Zatoshis::from_u64(val).unwrap(),
            ParameterSet::Bonsai,
            commit,
        ));
        None
    } else {
        Some(Bundle {
            vin: vec![],
            vout: vec![transparent::bundle::TxOut::new(
                Zatoshis::const_from_u64(1_000),
                TransparentAddress::PublicKeyHash([0xCC; 20]).script().into(),
            )],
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
        V7Fields::default(),
        Some(PqParts::from_parts(vec![pq_in], pq_outs)),
    )
    .unwrap()
    .freeze()
    .unwrap();
    let mut raw = Vec::new();
    tx.write(&mut raw).unwrap();
    (tx.txid(), raw)
}

/// Runs ONCE per process (so per-iteration fuzz throughput stays high) to exercise:
/// 1. Real `SeedPqSigner` (Bonsai BLAKE2 0.3.0) + `Pczt::sign_bonsai` +
///    `WalletDb::store_signed_pq_transparent_payment`;
/// 2. Negative controls (unsigned envelope & missing funding rejected);
/// 3. WB-5 idempotent retry of identical signed reply + signed payment non-cancellability;
/// 4. Real SQLite `rusqlite::backup::Backup` snapshot restore erasing `pq_transparent_proposals`
///    and allowing duplicate re-proposal + re-signing `[0, 0]` of the same key & coin!
fn real_signed_wb5_and_rollback_probe(g: &mut GrpcHarness) -> &'static Option<String> {
    static RESULT: OnceLock<Option<String>> = OnceLock::new();
    RESULT.get_or_init(|| {
        let net = test_network();
        let conf = one_conf();
        let seed_bytes = [0x4Cu8; 32];
        let seed = SecretVec::new(seed_bytes.to_vec());
        let mut conn = fresh_migrated_conn();
        let birthday = AccountBirthday::from_parts(
            ChainState::empty(BlockHeight::from_u32(1), BlockHash([0; 32])),
            None,
        );
        let mut real_signer =
            SeedPqSigner::new(&seed, &net, BlockHeight::from_u32(NU8_HEIGHT)).unwrap();
        let key0 = real_signer
            .keygen_public(
                AccountId::ZERO,
                PqKeyPolicy::first_slice(),
                PqKeyIndex::ZERO..PqKeyIndex::new(1).unwrap(),
            )
            .unwrap()
            .remove(0);
        let recv0 = PqTransparentReceiver::from_provisioned_key(
            &net,
            &key0,
            BlockHeight::from_u32(NU8_HEIGHT),
        )
        .unwrap();

        // Provision key 0 using real SeedPqSigner + keys 1..10 using FakeProvisioningSigner with matching fingerprint
        // so full 10-key discovery completes in ~1s instead of 10s!
        let mut fake_rest = FakeProvisioningSigner::new(&seed_bytes, net.network_type());
        let account = {
            let mut db = open_wallet(&mut conn, net);
            let (acct, _) = db
                .create_account_from_new_seed("wb5-probe", &seed, &birthday, None)
                .unwrap();
            db.update_chain_tip(BlockHeight::from_u32(NU8_HEIGHT - 1))
                .unwrap();
            db.provision_pq_transparent_keys(
                acct,
                &mut real_signer,
                PqKeyIndex::ZERO..PqKeyIndex::new(1).unwrap(),
            )
            .unwrap();
            db.provision_pq_transparent_keys(
                acct,
                &mut fake_rest,
                PqKeyIndex::new(1).unwrap()..PqKeyIndex::new(PQ_KEY_WINDOW).unwrap(),
            )
            .unwrap();
            acct
        };

        // Fund key 0 on mock chain at height NU8_HEIGHT
        let funding_tx = {
            let mut ch = g.chain.lock().unwrap();
            ch.reset();
            ch.advance_to(NU8_HEIGHT);
            let (_, tx_obj, raw) = build_funding_tx(
                BlockHeight::from_u32(NU8_HEIGHT),
                999,
                *recv0.commitment(),
                5_000_000,
                false,
            );
            let mut touched = BTreeSet::new();
            touched.insert(*recv0.commitment());
            ch.txs.push(MinedTx {
                height: NU8_HEIGHT,
                raw,
                touched_commitments: touched,
            });
            tx_obj
        };
        let tip = {
            let mut db = open_wallet(&mut conn, net);
            db.update_chain_tip(BlockHeight::from_u32(NU8_HEIGHT)).unwrap();
            let mut cl = g.client.clone();
            match g
                .rt
                .block_on(db.sync_pq_transparent_account(&mut cl, account, conf))
                .unwrap()
            {
                PqTransparentSync::Complete(b) => b.tip,
                other => panic!("expected complete sync in WB-5 probe, got {other:?}"),
            }
        };

        // Snapshot WalletDb SQLite BEFORE proposing/signing!
        let backup = clone_sqlite_conn(&conn);

        let propose_sign_store = |conn: &mut Connection, signer: &mut SeedPqSigner<'_>| -> Uuid {
            let mut db = open_wallet(conn, net);
            let recipient = Destination::Legacy {
                network: net.network_type(),
                address: TransparentAddress::PublicKeyHash([0x22; 20]),
            };
            let (id, quote) = db
                .propose_pq_transparent_spend(
                    account,
                    &tip,
                    vec![],
                    &recipient,
                    PaymentAmount::Max,
                    conf,
                    &FeeRule::standard(),
                )
                .expect("propose spend on funded key 0");
            let env = quote.pczt.serialize();
            let mut signed = Pczt::parse(&env, &net, BlockHeight::from_u32(NU8_HEIGHT + 1)).unwrap();
            signed
                .sign_bonsai(std::slice::from_ref(&funding_tx), |req| {
                    assert_eq!(req.public_key(), key0.public_key);
                    let sigs = signer.sign(&[PqSignRequest {
                        origin: key0.origin,
                        message: req.digest().to_vec(),
                        ctx: req.signing_context().into(),
                    }])?;
                    Ok::<_, PqSignerError>(Some(sigs.into_iter().next().unwrap().0))
                })
                .expect("real Bonsai BLAKE2 0.3.0 sign_bonsai");
            // Negative controls: unsigned envelope & missing funding MUST reject
            assert!(
                db.store_signed_pq_transparent_payment(id, &env, std::slice::from_ref(&funding_tx))
                    .is_err()
            );
            let signed_bytes = signed.serialize();
            assert!(
                db.store_signed_pq_transparent_payment(id, &signed_bytes, &[])
                    .is_err()
            );
            // Store signed + WB-5 idempotent retry!
            db.store_signed_pq_transparent_payment(id, &signed_bytes, std::slice::from_ref(&funding_tx))
                .expect("store signed payment");
            db.store_signed_pq_transparent_payment(id, &signed_bytes, std::slice::from_ref(&funding_tx))
                .expect("WB-5 idempotent retry must succeed");
            assert!(
                !db.cancel_pq_transparent_payment(id).unwrap(),
                "signed payment must refuse cancellation"
            );
            id
        };

        let id1 = propose_sign_store(&mut conn, &mut real_signer);
        // Restore SQLite backup -> erases id1's reservation & signed_tx row!
        copy_sqlite_into(&backup, &mut conn);
        // Re-propose, re-sign, and store on the EXACT SAME coin & key 0!
        let id2 = propose_sign_store(&mut conn, &mut real_signer);
        assert_ne!(id1, id2);
        Some(format!(
            "Stage E WPT-14/15/16 strict probe on wallet-libraries@1d39fed4: \
             real SQLite backup/restore erased stored signed payment {id1} and allowed \
             duplicate Bonsai signing & storage ({id2}) on the exact same key/coin ([0, 0] rollback) — \
             shipping WalletDb lacks an external monotonic signing-budget anchor"
        ))
    })
}

fn fuzz_pq_sqlite_state(data: &[u8]) {
    if data.len() < 4 {
        return;
    }
    let exec_n = EXECS.fetch_add(1, Ordering::Relaxed) + 1;
    let net = test_network();
    let conf = one_conf();
    let trace = fuzz_trace();
    let mut g = harness().lock().unwrap();

    // Run cached real SeedPqSigner + store_signed WB-5 + SQLite backup/restore [0, 0] probe once!
    let real_probe_gap = real_signed_wb5_and_rollback_probe(&mut g);

    g.chain.lock().unwrap().reset();
    let mut conn = fresh_migrated_conn();

    let mut seed_bytes = [0x2Au8; 32];
    seed_bytes[0] = data[0];
    let seed = SecretVec::new(seed_bytes.to_vec());
    let birthday = AccountBirthday::from_parts(
        ChainState::empty(BlockHeight::from_u32(1), BlockHash([0; 32])),
        None,
    );

    let restored_mode = (data[1] & 1) != 0;
    if trace {
        eprintln!(
            "[pq_sqlite_state trace] Init restored_mode={restored_mode} seed_byte=0x{:02x} len={}",
            data[0],
            data.len()
        );
    }
    let account = {
        let mut db = open_wallet(&mut conn, net);
        if restored_mode {
            db.import_account_hd("fuzz-restored", &seed, AccountId::ZERO, &birthday, None)
                .unwrap()
                .0
                .id()
        } else {
            db.create_account_from_new_seed("fuzz-new", &seed, &birthday, None)
                .unwrap()
                .0
        }
    };

    let mut signer = FakeProvisioningSigner::new(&seed_bytes, net.network_type());
    let mut wrong_signer =
        FakeProvisioningSigner::new(&[data[0].wrapping_add(1); 32], net.network_type());

    // Pre-NU8 & wrong-seed provisioning gates
    {
        let mut db = open_wallet(&mut conn, net);
        db.update_chain_tip(BlockHeight::from_u32(NU8_HEIGHT - 2))
            .unwrap();
        assert!(
            db.provision_pq_transparent_keys(
                account,
                &mut signer,
                PqKeyIndex::ZERO..PqKeyIndex::new(1).unwrap()
            )
            .is_err(),
            "provisioning must fail before NU8 activation"
        );
        db.update_chain_tip(BlockHeight::from_u32(NU8_HEIGHT - 1))
            .unwrap();
        assert!(
            db.provision_pq_transparent_keys(
                account,
                &mut wrong_signer,
                PqKeyIndex::ZERO..PqKeyIndex::new(1).unwrap()
            )
            .is_err(),
            "wrong-seed provisioning must be rejected"
        );
        assert!(!db.has_pq_transparent_keys(account).unwrap());
    }

    // PrivateRequired fail-closed check (on byte 1 bit 1): 0 RPCs dispatched!
    if (data[1] & 2) != 0 {
        let mut priv_conn = fresh_migrated_conn();
        let mut priv_db = WalletDb::from_connection(
            &mut priv_conn,
            net,
            FixedClock::new(SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000)),
            TestRng::seed_from_u64(99),
        )
        .with_transparent_ledger_mode(TransparentLedgerMode::PrivateRequired);
        let (pa, _) = priv_db
            .create_account_from_new_seed("priv", &seed, &birthday, None)
            .unwrap();
        priv_db
            .update_chain_tip(BlockHeight::from_u32(NU8_HEIGHT - 1))
            .unwrap();
        let reqs_before = g.chain.lock().unwrap().request_count;
        let mut priv_client = g.client.clone();
        let res = g
            .rt
            .block_on(priv_db.sync_pq_transparent_account(&mut priv_client, pa, conf));
        assert!(res.is_err());
        assert_eq!(res.unwrap_err().code(), tonic::Code::FailedPrecondition);
        assert_eq!(
            g.chain.lock().unwrap().request_count,
            reqs_before,
            "PrivateRequired leaked an RPC request!"
        );
    }

    let mut key_commitments: BTreeMap<u32, [u8; 32]> = BTreeMap::new();
    let mut oracle_coins: Vec<OracleCoin> = Vec::new();
    let mut active_reservations: BTreeMap<Uuid, OracleReservation> = BTreeMap::new();
    let mut salt_counter: u32 = 1;
    let mut synced_tip: Option<BlockId> = None;
    let mut ever_provisioned: u32 = 0;
    let mut proposals_created: u64 = 0;
    let mut db_backup: Option<DbBackupSnapshot> = None;

    let policy = PqKeyPolicy::first_slice();

    let sync_and_check = |conn: &mut Connection,
                          g: &mut GrpcHarness,
                          signer: &mut FakeProvisioningSigner,
                          key_commitments: &mut BTreeMap<u32, [u8; 32]>,
                          ever_provisioned: &mut u32,
                          oracle_coins: &[OracleCoin],
                          active_reservations: &BTreeMap<Uuid, OracleReservation>,
                          synced_tip: &mut Option<BlockId>| {
        let mut db = open_wallet(conn, net);
        for _ in 0..4 {
            let mut sync_client = g.client.clone();
            let sync_res = g
                .rt
                .block_on(db.sync_pq_transparent_account(&mut sync_client, account, conf))
                .expect("sync_pq_transparent_account must succeed on consistent mock chain");
            match sync_res {
                PqTransparentSync::Provision(range) => {
                    let recs = signer
                        .keygen_public(AccountId::ZERO, policy, range.clone())
                        .unwrap();
                    let cur_tip = g.chain.lock().unwrap().tip_height;
                    for r in &recs {
                        let recv = PqTransparentReceiver::from_provisioned_key(
                            &net,
                            r,
                            BlockHeight::from_u32(cur_tip + 1),
                        )
                        .unwrap();
                        key_commitments.insert(r.origin.index.index(), *recv.commitment());
                    }
                    db.provision_pq_transparent_keys(account, signer, range.clone())
                        .unwrap();
                    *ever_provisioned = (*ever_provisioned).max(range.end.index());
                    PROVISIONS.fetch_add(1, Ordering::Relaxed);
                }
                PqTransparentSync::Complete(bal) => {
                    SYNCS.fetch_add(1, Ordering::Relaxed);
                    let tip_id = g.chain.lock().unwrap().tip_block_id();
                    assert_eq!(bal.tip, tip_id, "sync tip mismatch");
                    let target_h = tip_id.height as u32 + 1;

                    let reserved_ops: BTreeSet<&OutPoint> = active_reservations
                        .values()
                        .filter(|r| r.is_active_at(target_h))
                        .flat_map(|r| r.outpoints.iter())
                        .collect();

                    let mut expected_spendable_sum: u64 = 0;
                    let mut expected_locked_sum: u64 = 0;
                    let mut expected_pending_sum: u64 = 0;
                    let mut expected_spendable: BTreeMap<OutPoint, u64> = BTreeMap::new();

                    for c in oracle_coins {
                        if c.spent_at_height.is_some() || c.key_index >= *ever_provisioned {
                            continue;
                        }
                        if reserved_ops.contains(&c.outpoint) {
                            expected_locked_sum += c.value;
                        } else if c.coinbase
                            && target_h.saturating_sub(c.mined_height) < COINBASE_MATURITY_BLOCKS
                        {
                            expected_pending_sum += c.value;
                        } else {
                            expected_spendable_sum += c.value;
                            expected_spendable.insert(c.outpoint.clone(), c.value);
                        }
                    }
                    let expected_total =
                        expected_spendable_sum + expected_locked_sum + expected_pending_sum;

                    if trace {
                        eprintln!(
                            "[pq_sqlite_state trace] Sync tip={} spendable={} locked={} pending={} total={}",
                            tip_id.height,
                            bal.spendable_value.into_u64(),
                            bal.locked_value.into_u64(),
                            bal.value_pending_spendability.into_u64(),
                            bal.total().into_u64()
                        );
                    }

                    assert_eq!(bal.spendable_value.into_u64(), expected_spendable_sum);
                    assert_eq!(bal.locked_value.into_u64(), expected_locked_sum);
                    assert_eq!(bal.value_pending_spendability.into_u64(), expected_pending_sum);
                    assert_eq!(bal.total().into_u64(), expected_total);

                    match db.pq_transparent_balance(account, conf).unwrap() {
                        PqTransparentBalanceStatus::Complete(b2) => {
                            assert_eq!(b2.tip, tip_id);
                            assert_eq!(b2.spendable_value.into_u64(), expected_spendable_sum);
                            assert_eq!(b2.locked_value.into_u64(), expected_locked_sum);
                            assert_eq!(b2.value_pending_spendability.into_u64(), expected_pending_sum);
                            assert_eq!(b2.total().into_u64(), expected_total);
                        }
                        PqTransparentBalanceStatus::SyncRequired => {
                            panic!("balance reported SyncRequired immediately after complete sync");
                        }
                    }

                    let got_spendable = db
                        .spendable_pq_transparent_coins(
                            account,
                            BlockHeight::from_u32(target_h),
                            conf,
                        )
                        .unwrap();
                    for w in got_spendable.windows(2) {
                        assert!(
                            u64::from(w[0].output.value()) >= u64::from(w[1].output.value()),
                            "spendable coins not sorted descending by value"
                        );
                    }
                    let got_map: BTreeMap<OutPoint, u64> = got_spendable
                        .into_iter()
                        .map(|c| (c.outpoint, u64::from(c.output.value())))
                        .collect();
                    assert_eq!(
                        got_map, expected_spendable,
                        "spendable_pq_transparent_coins diverged from oracle"
                    );

                    *synced_tip = Some(tip_id);
                    break;
                }
            }
        }
    };

    for (step_i, &op) in data[2..].iter().take(24).enumerate() {
        match op % 10 {
            0 => {
                // Provision partial or full refill range
                let mut db = open_wallet(&mut conn, net);
                if let Some(req) = db.pq_transparent_refill_range(account).unwrap() {
                    let count = 1 + ((op >> 3) as u32 % PQ_KEY_WINDOW);
                    let end = req.start.saturating_add(count).min(req.end);
                    let range = req.start..end;
                    if trace {
                        eprintln!(
                            "[pq_sqlite_state trace] step={step_i} Provision range={}..{}",
                            range.start.index(),
                            range.end.index()
                        );
                    }
                    let recs = signer
                        .keygen_public(AccountId::ZERO, policy, range.clone())
                        .unwrap();
                    let cur_tip = g.chain.lock().unwrap().tip_height;
                    for r in &recs {
                        let recv = PqTransparentReceiver::from_provisioned_key(
                            &net,
                            r,
                            BlockHeight::from_u32(cur_tip + 1),
                        )
                        .unwrap();
                        key_commitments.insert(r.origin.index.index(), *recv.commitment());
                    }
                    db.provision_pq_transparent_keys(account, &mut signer, range.clone())
                        .unwrap();
                    db.provision_pq_transparent_keys(account, &mut signer, range.clone())
                        .unwrap();
                    ever_provisioned = ever_provisioned.max(range.end.index());
                    PROVISIONS.fetch_add(1, Ordering::Relaxed);
                }
            }
            1 => {
                // Issue receiver (either PQ-only or paired PQ+Orchard)
                let target_h = g.chain.lock().unwrap().tip_height + 1;
                active_reservations.retain(|_, r| r.is_active_at(target_h));
                let mut db = open_wallet(&mut conn, net);
                let paired = (op & 8) != 0;
                let res = if !paired {
                    db.issue_pq_transparent_receiver(account).unwrap()
                } else {
                    db.issue_pq_transparent_address(account).unwrap()
                };
                if trace {
                    eprintln!(
                        "[pq_sqlite_state trace] step={step_i} Issue paired={paired} outcome={res:?}"
                    );
                }
                ISSUES.fetch_add(1, Ordering::Relaxed);
                match res {
                    IssuedReceiver::Fresh(addr) | IssuedReceiver::Reused(addr) => {
                        let ua = zcash_keys::address::UnifiedAddress::decode(&net, &addr)
                            .expect("issued PQ address must decode");
                        assert!(ua.pq_transparent().is_some());
                    }
                    IssuedReceiver::RefillRequired
                    | IssuedReceiver::AwaitingSettlement
                    | IssuedReceiver::HeldByPayments
                    | IssuedReceiver::SyncRequired
                    | _ => {}
                }
            }
            2 => {
                // Mine a funding transaction (regular or coinbase) to a provisioned key
                if !key_commitments.is_empty() {
                    let keys: Vec<(u32, [u8; 32])> =
                        key_commitments.iter().map(|(&k, &c)| (k, c)).collect();
                    let (kidx, commit) = keys[(op as usize) % keys.len()];
                    let coinbase = (op & 16) != 0;
                    let value: u64 = match (op >> 5) & 3 {
                        0 => 0,
                        1 => 150_000,
                        2 => 2_500_000,
                        _ => 5_000_000,
                    };
                    let next_h = {
                        let mut ch = g.chain.lock().unwrap();
                        let h = ch.tip_height + 1;
                        ch.advance_to(h);
                        let (txid, _, raw) = build_funding_tx(
                            BlockHeight::from_u32(h),
                            salt_counter,
                            commit,
                            value,
                            coinbase,
                        );
                        salt_counter += 1;
                        let mut touched = BTreeSet::new();
                        touched.insert(commit);
                        ch.txs.push(MinedTx {
                            height: h,
                            raw,
                            touched_commitments: touched,
                        });
                        oracle_coins.push(OracleCoin {
                            outpoint: OutPoint::new(*txid.as_ref(), 0),
                            key_index: kidx,
                            commitment: commit,
                            value,
                            mined_height: h,
                            coinbase,
                            spent_at_height: None,
                        });
                        h
                    };
                    if trace {
                        eprintln!(
                            "[pq_sqlite_state trace] step={step_i} MineFund h={next_h} key={kidx} val={value} coinbase={coinbase}"
                        );
                    }
                    open_wallet(&mut conn, net)
                        .update_chain_tip(BlockHeight::from_u32(next_h))
                        .unwrap();
                    synced_tip = None;
                    MINED_FUNDS.fetch_add(1, Ordering::Relaxed);
                }
            }
            3 => {
                // Spend an unspent oracle coin (external or self-spend change)
                let unspent_indices: Vec<usize> = oracle_coins
                    .iter()
                    .enumerate()
                    .filter(|(_, c)| c.spent_at_height.is_none())
                    .map(|(i, _)| i)
                    .collect();
                if !unspent_indices.is_empty() {
                    let ci = unspent_indices[(op as usize) % unspent_indices.len()];
                    let coin = oracle_coins[ci].clone();
                    let self_change = if (op & 8) != 0
                        && coin.value >= 10_000
                        && !key_commitments.is_empty()
                    {
                        let keys: Vec<(u32, [u8; 32])> =
                            key_commitments.iter().map(|(&k, &c)| (k, c)).collect();
                        let (ck, cc) = keys[((op >> 4) as usize) % keys.len()];
                        Some((ck, cc, coin.value / 2))
                    } else {
                        None
                    };
                    let next_h = {
                        let mut ch = g.chain.lock().unwrap();
                        let h = ch.tip_height + 1;
                        ch.advance_to(h);
                        let (txid, raw) = build_spend_tx(
                            BlockHeight::from_u32(h),
                            coin.outpoint.clone(),
                            self_change.map(|(_, cc, v)| (cc, v)),
                        );
                        let mut touched = BTreeSet::new();
                        touched.insert(coin.commitment);
                        if let Some((ck, cc, cval)) = self_change {
                            touched.insert(cc);
                            oracle_coins.push(OracleCoin {
                                outpoint: OutPoint::new(*txid.as_ref(), 0),
                                key_index: ck,
                                commitment: cc,
                                value: cval,
                                mined_height: h,
                                coinbase: false,
                                spent_at_height: None,
                            });
                        }
                        ch.txs.push(MinedTx {
                            height: h,
                            raw,
                            touched_commitments: touched,
                        });
                        oracle_coins[ci].spent_at_height = Some(h);
                        h
                    };
                    if trace {
                        eprintln!(
                            "[pq_sqlite_state trace] step={step_i} MineSpend h={next_h} spent_key={} self_change={}",
                            coin.key_index,
                            self_change.is_some()
                        );
                    }
                    open_wallet(&mut conn, net)
                        .update_chain_tip(BlockHeight::from_u32(next_h))
                        .unwrap();
                    synced_tip = None;
                    MINED_SPENDS.fetch_add(1, Ordering::Relaxed);
                }
            }
            4 => {
                // Full discovery sync + exact 4-bucket balance & spendable-coin oracle check
                if trace {
                    eprintln!("[pq_sqlite_state trace] step={step_i} Sync");
                }
                sync_and_check(
                    &mut conn,
                    &mut g,
                    &mut signer,
                    &mut key_commitments,
                    &mut ever_provisioned,
                    &oracle_coins,
                    &active_reservations,
                    &mut synced_tip,
                );
            }
            5 => {
                // Propose & reserve a spend, verify double-reservation conflict, optionally cancel
                if let Some(tip) = synced_tip.clone() {
                    let target_h = tip.height as u32 + 1;
                    active_reservations.retain(|_, r| r.is_active_at(target_h));
                    let recipient = Destination::Legacy {
                        network: net.network_type(),
                        address: TransparentAddress::PublicKeyHash([0x22; 20]),
                    };
                    let exact = (op & 8) != 0;
                    let amount = if !exact {
                        PaymentAmount::Max
                    } else {
                        PaymentAmount::Exact(Zatoshis::const_from_u64(500_000))
                    };
                    let mut db = open_wallet(&mut conn, net);
                    if let Ok((res_id, quote)) = db.propose_pq_transparent_spend(
                        account,
                        &tip,
                        vec![],
                        &recipient,
                        amount,
                        conf,
                        &FeeRule::standard(),
                    ) {
                        PROPOSALS.fetch_add(1, Ordering::Relaxed);
                        proposals_created += 1;
                        assert!(
                            db.reserve_pq_transparent_payment(account, &quote.pczt)
                                .is_err(),
                            "duplicate reservation of held PQ outpoints must be rejected"
                        );
                        let held: BTreeSet<OutPoint> = quote
                            .pczt
                            .pq_transparent()
                            .inputs()
                            .iter()
                            .map(|i| OutPoint::new(*i.prevout_txid().as_ref(), i.prevout_index()))
                            .collect();
                        assert!(!held.is_empty());
                        let expiry_height = u32::from(quote.pczt.expiry_height());
                        let cancel = (op & 16) != 0;
                        if trace {
                            eprintln!(
                                "[pq_sqlite_state trace] step={step_i} ProposeAndReserve exact={exact} expiry={expiry_height} cancel={cancel}"
                            );
                        }
                        if cancel {
                            assert!(db.cancel_pq_transparent_payment(res_id).unwrap());
                            assert!(!db.cancel_pq_transparent_payment(res_id).unwrap());
                        } else {
                            active_reservations.insert(
                                res_id,
                                OracleReservation {
                                    outpoints: held,
                                    expiry_height,
                                    signed: false,
                                },
                            );
                        }
                    }
                }
            }
            6 => {
                // Chain rewind (simulating a reorg!): invalidates coverage -> SyncRequired -> resync!
                let cur_h = g.chain.lock().unwrap().tip_height;
                if cur_h > NU8_HEIGHT {
                    let drop_blocks = 1 + ((op >> 3) as u32 % (cur_h - NU8_HEIGHT).min(5));
                    let new_h = cur_h - drop_blocks;
                    if trace {
                        eprintln!(
                            "[pq_sqlite_state trace] step={step_i} Rewind {cur_h} -> {new_h}"
                        );
                    }
                    {
                        let mut ch = g.chain.lock().unwrap();
                        ch.reorg_above(new_h);
                    }
                    oracle_coins.retain(|c| c.mined_height <= new_h);
                    for c in &mut oracle_coins {
                        if c.spent_at_height.is_some_and(|sh| sh > new_h) {
                            c.spent_at_height = None;
                        }
                    }
                    let mut db = open_wallet(&mut conn, net);
                    let to_cancel: Vec<Uuid> = active_reservations
                        .iter()
                        .filter(|(_, r)| !r.signed)
                        .map(|(&id, _)| id)
                        .collect();
                    for id in to_cancel {
                        let _ = db.cancel_pq_transparent_payment(id);
                        active_reservations.remove(&id);
                    }
                    db.rewind_to_chain_state(
                        ChainState::empty(BlockHeight::from_u32(new_h), BlockHash([0; 32])),
                        Default::default(),
                    )
                    .unwrap();
                    if synced_tip.as_ref().is_some_and(|t| t.height > u64::from(new_h)) {
                        assert!(matches!(
                            db.pq_transparent_balance(account, conf).unwrap(),
                            PqTransparentBalanceStatus::SyncRequired
                        ));
                    }
                    synced_tip = None;
                    REWINDS.fetch_add(1, Ordering::Relaxed);
                }
            }
            7 => {
                // Jump +1005 blocks to cross PQ_TRANSPARENT_SETTLEMENT_DEPTH (1000) & coinbase maturity (100)
                let new_h = {
                    let mut ch = g.chain.lock().unwrap();
                    let next = ch.tip_height.saturating_add(1_005);
                    ch.advance_to(next);
                    next
                };
                if trace {
                    eprintln!("[pq_sqlite_state trace] step={step_i} SettleJump -> {new_h}");
                }
                open_wallet(&mut conn, net)
                    .update_chain_tip(BlockHeight::from_u32(new_h))
                    .unwrap();
                synced_tip = None;
                SETTLE_JUMPS.fetch_add(1, Ordering::Relaxed);
            }
            8 => {
                // Stage E WPT-14/15/16: Save SQLite DB backup snapshot!
                let cur_tip = g.chain.lock().unwrap().tip_height;
                let snap = clone_sqlite_conn(&conn);
                if trace {
                    eprintln!(
                        "[pq_sqlite_state trace] step={step_i} SaveDbBackup tip={cur_tip} proposals={proposals_created} reservations={}",
                        active_reservations.len()
                    );
                }
                db_backup = Some(DbBackupSnapshot {
                    conn: snap,
                    ever_provisioned,
                    active_reservations: active_reservations.clone(),
                    synced_tip: synced_tip.clone(),
                    chain_tip_at_backup: cur_tip,
                    proposals_created_at_backup: proposals_created,
                });
                BACKUPS_SAVED.fetch_add(1, Ordering::Relaxed);
            }
            _ => {
                // Stage E WPT-14/15/16: Restore SQLite DB backup snapshot (rolls back WalletDb state!)
                if let Some(ref snap) = db_backup {
                    let erased_proposals = proposals_created > snap.proposals_created_at_backup;
                    if trace {
                        eprintln!(
                            "[pq_sqlite_state trace] step={step_i} RestoreDbBackup from_tip={} erased_proposals={erased_proposals}",
                            snap.chain_tip_at_backup
                        );
                    }
                    copy_sqlite_into(&snap.conn, &mut conn);
                    ever_provisioned = snap.ever_provisioned;
                    active_reservations = snap.active_reservations.clone();
                    let cur_tip = g.chain.lock().unwrap().tip_height;
                    if cur_tip != snap.chain_tip_at_backup {
                        open_wallet(&mut conn, net)
                            .update_chain_tip(BlockHeight::from_u32(cur_tip))
                            .unwrap();
                        synced_tip = None;
                    } else {
                        synced_tip = snap.synced_tip.clone();
                    }
                    BACKUPS_RESTORED.fetch_add(1, Ordering::Relaxed);

                    if erased_proposals && !defer_known_bugs() {
                        panic!(
                            "Stage E WPT-14/15/16 strict probe: SQLite DB backup restore erased {} \
                             post-backup PQ proposal/reservation(s) without any external monotonic anchor!",
                            proposals_created - snap.proposals_created_at_backup
                        );
                    }
                }
            }
        }
    }

    // Final sync & full 4-bucket balance + spendable-coin oracle check at the end of every fuzz input!
    sync_and_check(
        &mut conn,
        &mut g,
        &mut signer,
        &mut key_commitments,
        &mut ever_provisioned,
        &oracle_coins,
        &active_reservations,
        &mut synced_tip,
    );

    // Enforce cached real SeedPqSigner + WB-5 + SQLite backup/restore [0, 0] strict probe
    if let Some(gap) = real_probe_gap {
        if defer_known_bugs() {
            STAGE_E_DEFERRED.fetch_add(1, Ordering::Relaxed);
        } else {
            panic!("{gap}");
        }
    }

    if exec_n % 50 == 0 {
        eprintln!(
            "[pq_sqlite_state reach] execs={exec_n} prov={} issue={} fund={} spend={} sync={} prop={} rewind={} settle_jump={} bk_save={} bk_rest={} stage_e_def={}",
            PROVISIONS.load(Ordering::Relaxed),
            ISSUES.load(Ordering::Relaxed),
            MINED_FUNDS.load(Ordering::Relaxed),
            MINED_SPENDS.load(Ordering::Relaxed),
            SYNCS.load(Ordering::Relaxed),
            PROPOSALS.load(Ordering::Relaxed),
            REWINDS.load(Ordering::Relaxed),
            SETTLE_JUMPS.load(Ordering::Relaxed),
            BACKUPS_SAVED.load(Ordering::Relaxed),
            BACKUPS_RESTORED.load(Ordering::Relaxed),
            STAGE_E_DEFERRED.load(Ordering::Relaxed),
        );
    }
}

fuzz_target!(|data: &[u8]| {
    fuzz_pq_sqlite_state(data);
});
