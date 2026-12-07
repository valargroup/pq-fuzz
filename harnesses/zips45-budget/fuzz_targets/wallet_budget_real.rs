//! Target 35: Real `wallet-libraries#469` (`cd9209b6`) SQLite Signing-Budget Ledger &
//! `zips#45` (`budget-1..12`) Stateful Fuzzer.
//!
//! Links and drives the REAL `zakura-pq-keys`, `zcash_client_sqlite` (`WalletDb`),
//! `zcash_client_backend`, and `pczt` crates from `wallet-libraries.tf-zips45-budget`:
//! - `PQ_SHARES_PER_BUDGET = 16`, `PqProfile::{Regular,HighVolume}::copy_share()` (`2^17` / `2^24`)
//! - `WalletDb::sign_pq_transparent_input` (`pq_transparent_keys.signatures_charged`)
//! - `Pczt::sign_bonsai`, `propose_pq_transparent_spend`, `reserve_pq_transparent_payment`,
//!   `store_signed_pq_transparent_payment`, `cancel_pq_transparent_payment`,
//!   `issue_pq_transparent_receiver`, `delete_account`, `import_account_hd`
//! - Real SQLite commit-before-sign observation through a SEPARATE `rusqlite::Connection`
//!   (`ObservedRealSigner`), real file-backed DB reopen, real fresh seed restore with prior
//!   on-chain spends, real concurrent two-handle race on the last unit, and real SQLite
//!   `rusqlite::backup::Backup` rollback probes!
//!
//! Strict mode (default) fails on any real `zips#45` `budget-1..12` gap or bug in `wl#469`.
//! Companion mode (`FUZZ_DEFER_KNOWN_BUGS=1`) defers documented/discovered `wl#469` gaps
//! (counting each hit) while strictly enforcing all implemented `wl#469` invariants across
//! deep fuzzing. Set `FUZZ_TRACE=1` to print every op, DB count, and signer call count to stderr.

#![no_main]

use core::convert::Infallible;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime};

use arbitrary::{Arbitrary, Unstructured};
use libfuzzer_sys::fuzz_target;
use pczt::v3::{BonsaiSigningError, Pczt};
use rusqlite::{Connection, OpenFlags, params};
use secrecy::{ExposeSecret, SecretVec};
use transparent::{
    address::{Script, TransparentAddress},
    bundle::{Authorized, Bundle, OutPoint, TxIn},
    pq::ParameterSet,
};
use zakura_pq_keys::{
    PQ_HIGH_VOLUME_SIGNING_BUDGET, PQ_KEY_WINDOW, PQ_SHARES_PER_BUDGET,
    PQ_REGULAR_SIGNING_BUDGET, PqKeyIndex, PqKeyPolicy, PqProfile,
    PqProvisioningSigner, PqPublicKeyRecord, PqSignRequest, PqSignature, PqSigner,
    PqSignerCapabilities, PqSignerError, SeedPqSigner, derive_pq_key_material,
};
use zcash_client_backend::{
    data_api::{
        Account as _, AccountBirthday, WalletWrite,
        chain::ChainState,
        testing::TestRng,
        transparent_ledger::{TransparentLedgerMode, TransparentLedgerWrite},
        wallet::ConfirmationsPolicy,
    },
    pq_transparent::{
        PqTransparentReceiver,
        payment::{Destination, PaymentAmount},
    },
    proto::service::BlockId,
};
use zcash_client_sqlite::{
    AccountUuid, WalletDb,
    util::testing::FixedClock,
    wallet::{
        init::WalletMigrator,
        pq_transparent::{IssuedReceiver, PQ_TRANSPARENT_SETTLEMENT_DEPTH, PqSigningError},
    },
};
use zcash_primitives::{
    block::BlockHash,
    transaction::{
        Transaction, TransactionData,
        builder::{BuildConfig, Builder, BundlePadding},
        fees::{
            self,
            transparent::InputSize,
            zip317::{self, FeeRule},
        },
        pq::pczt::SignerError,
        v7::{PqParts, PqTxOut, V7Fields},
    },
};
use zcash_protocol::{
    consensus::{BlockHeight, BranchId, Parameters},
    local_consensus::LocalNetwork,
    value::Zatoshis,
};
use zip32::AccountId;

type Db = WalletDb<Connection, LocalNetwork, FixedClock, TestRng>;
type Refusal = PqSigningError<PqSignerError>;

const SEED_BYTES: [u8; 32] = [0x42; 32];
const NU8_HEIGHT: u32 = 12;
const INITIAL_TIP: u32 = 11;
const NUM_FUNDED_KEYS: usize = 4; // keys 0..4 funded; key 0 holds 2 coins, keys 1..3 hold 1 coin each
const MAX_OPS: usize = 18;

static EXECS: AtomicU64 = AtomicU64::new(0);
static TOTAL_OPS: AtomicU64 = AtomicU64::new(0);
static SINGLE_SIGNS: AtomicU64 = AtomicU64::new(0);
static SINGLE_FAULTS: AtomicU64 = AtomicU64::new(0);
static BATCH_OPS: AtomicU64 = AtomicU64::new(0);
static CANCEL_MUTATE_OPS: AtomicU64 = AtomicU64::new(0);
static STORE_RETRY_OPS: AtomicU64 = AtomicU64::new(0);
static REOPEN_OPS: AtomicU64 = AtomicU64::new(0);
static FRESH_RESTORE_OPS: AtomicU64 = AtomicU64::new(0);
static SHARE_LIMIT_OPS: AtomicU64 = AtomicU64::new(0);
static FIELD_MUT_OPS: AtomicU64 = AtomicU64::new(0);
static EXIT_RESERVE_OPS: AtomicU64 = AtomicU64::new(0);
static BACKUP_RESTORE_OPS: AtomicU64 = AtomicU64::new(0);
static CONCURRENT_RACES: AtomicU64 = AtomicU64::new(0);
static SQLITE_FAULT_OPS: AtomicU64 = AtomicU64::new(0);
static WAL_CRASH_OPS: AtomicU64 = AtomicU64::new(0);
static MULTICOPY_OPS: AtomicU64 = AtomicU64::new(0);
static LEDGER_EXPORTS: AtomicU64 = AtomicU64::new(0);
static LEDGER_IDEMPOTENT_RETRIES: AtomicU64 = AtomicU64::new(0);

// Deferred known `wallet-libraries#469` (`cd9209b6`) gaps/bugs (counted under `FUZZ_DEFER_KNOWN_BUGS=1`)
static DEFERRED_EXIT_RESERVE: AtomicU64 = AtomicU64::new(0);
static DEFERRED_BACKUP_ROLLBACK: AtomicU64 = AtomicU64::new(0);
static DEFERRED_BATCH_PARTIAL: AtomicU64 = AtomicU64::new(0);
static DEFERRED_DELETE_ACCOUNT_WIPE: AtomicU64 = AtomicU64::new(0);
static DEFERRED_NO_SIGN_REPLY_CACHE: AtomicU64 = AtomicU64::new(0);
static DEFERRED_HIGH_VOLUME_SCHEMA: AtomicU64 = AtomicU64::new(0);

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

fn test_clock() -> FixedClock {
    FixedClock::new(SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000))
}

fn test_birthday() -> AccountBirthday {
    AccountBirthday::from_parts(
        ChainState::empty(BlockHeight::from_u32(1), BlockHash([0; 32])),
        None,
    )
}

fn one_confirmation() -> ConfirmationsPolicy {
    ConfirmationsPolicy::new_symmetrical_unchecked(1, false)
}

fn tip_block_id(height: u32) -> BlockId {
    BlockId {
        height: u64::from(height),
        hash: vec![7u8; 32],
    }
}

/// Disk-backed per-PID scratch directory (tool-6: strictly refuses `/tmp`, `/dev/shm`, `/run`).
fn scratch_dir() -> &'static PathBuf {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    DIR.get_or_init(|| {
        let base = std::env::var("TMPDIR")
            .ok()
            .filter(|p| {
                !p.is_empty()
                    && !p.starts_with("/tmp")
                    && !p.starts_with("/dev/shm")
                    && !p.starts_with("/run")
            })
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                let home =
                    std::env::var("HOME").expect("HOME or non-/tmp TMPDIR required (tool-6)");
                PathBuf::from(home).join(".tmp").join("scratch-budget")
            });
        let dir = base.join(format!("wallet_budget_real_{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create disk-backed scratch dir");
        dir
    })
}

#[derive(Clone)]
struct CoinInfo {
    key_index: u32,
    public_key: [u8; 40],
    outpoint: OutPoint,
    txout: PqTxOut,
    raw_tx: Vec<u8>,
    tx: Transaction,
}

struct TemplateFixture {
    seed: SecretVec<u8>,
    seed_fingerprint: zip32::fingerprint::SeedFingerprint,
    account_uuid: AccountUuid,
    account_id: i64,
    keys: Vec<PqPublicKeyRecord>,
    /// Pre-derived real Bonsai signing keys for keys `0..NUM_FUNDED_KEYS` (identical to
    /// `SeedPqSigner`, avoiding redundant 512-leaf tree rebuilds on every single-input sign).
    signing_keys: Vec<zpq_blake2_160::SigningKey>,
    commitments: Vec<[u8; 32]>,
    pq_only_addresses: Vec<String>,
    coins: Vec<CoinInfo>,
    funding_txs: Vec<Transaction>,
    unknown_coin: CoinInfo,
    live_template: Mutex<Connection>,
    restored_template: Mutex<Connection>,
}

fn pq_only_address(net: &LocalNetwork, commitment: [u8; 32]) -> String {
    zcash_keys::address::UnifiedAddress::from_pq_transparent_receiver(
        zcash_address::unified::PqScheme::Bonsai,
        commitment,
        None,
        None,
    )
    .to_zcash_address(net.network_type())
    .to_string()
}

fn build_funding_coin(
    key_index: u32,
    public_key: [u8; 40],
    commitment: [u8; 32],
    value: u64,
    nonce: u8,
    mined: BlockHeight,
) -> CoinInfo {
    let amount = Zatoshis::from_u64(value).unwrap();
    let txout = PqTxOut::new(amount, ParameterSet::Bonsai, commitment);
    let legacy = Some(Bundle {
        vin: vec![TxIn::from_parts(
            OutPoint::new([nonce; 32], key_index),
            Script::default(),
            u32::MAX,
        )],
        vout: vec![],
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
        Some(PqParts::from_parts(vec![], vec![txout])),
    )
    .unwrap()
    .freeze()
    .unwrap();
    let mut raw_tx = Vec::new();
    tx.write(&mut raw_tx).unwrap();
    let outpoint = OutPoint::new(*tx.txid().as_ref(), 0);
    CoinInfo {
        key_index,
        public_key,
        outpoint,
        txout,
        raw_tx,
        tx,
    }
}

fn insert_coin(conn: &Connection, account_id: i64, coin: &CoinInfo, mined: u32, spent: bool) {
    conn.execute(
        "INSERT INTO pq_transparent_transactions (txid, mined_height, raw)
         VALUES (?1, ?2, ?3) ON CONFLICT(txid) DO NOTHING",
        params![coin.tx.txid().as_ref(), mined, &coin.raw_tx],
    )
    .unwrap();
    let spent_by: Option<[u8; 32]> = spent.then_some([0x99u8; 32]);
    conn.execute(
        "INSERT INTO pq_transparent_receipts (txid, output_index, account_id, key_index, value_zat, spent_by)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6) ON CONFLICT(txid, output_index) DO NOTHING",
        params![
            coin.tx.txid().as_ref(),
            coin.outpoint.n(),
            account_id,
            coin.key_index,
            coin.txout.value().into_u64(),
            spent_by,
        ],
    )
    .unwrap();
}

fn mark_scanned(conn: &Connection, account_id: i64, height: u32) -> BlockId {
    let tip = tip_block_id(height);
    conn.execute(
        "UPDATE pq_transparent_key_pools
         SET target_height = ?2, target_hash = ?3,
             scan_generation = scan_generation + 1,
             initial_scan_required = 0
         WHERE account_id = ?1",
        params![account_id, tip.height, &tip.hash],
    )
    .unwrap();
    conn.execute(
        "UPDATE pq_transparent_keys
         SET scanned_start = ?2, scanned_height = ?3, scanned_hash = ?4
         WHERE account_id = ?1",
        params![account_id, NU8_HEIGHT, tip.height, &tip.hash],
    )
    .unwrap();
    tip
}

fn fixture() -> &'static TemplateFixture {
    static FIX: OnceLock<TemplateFixture> = OnceLock::new();
    FIX.get_or_init(|| {
        // Verify compile-time/runtime `zakura-pq-keys` copy-share invariants (`budget-12`) once.
        assert_eq!(PQ_SHARES_PER_BUDGET, 16);
        assert_eq!(PQ_REGULAR_SIGNING_BUDGET, 1 << 21);
        assert_eq!(PQ_HIGH_VOLUME_SIGNING_BUDGET, 1 << 28);
        assert_eq!(PqProfile::Regular.copy_share(), 1 << 17);
        assert_eq!(PqProfile::HighVolume.copy_share(), 1 << 24);
        assert_eq!(
            PqProfile::Regular.copy_share() * PQ_SHARES_PER_BUDGET,
            PqProfile::Regular.signing_budget()
        );
        assert_eq!(
            PqProfile::HighVolume.copy_share() * PQ_SHARES_PER_BUDGET,
            PqProfile::HighVolume.signing_budget()
        );

        let net = test_network();
        let seed = SecretVec::new(SEED_BYTES.to_vec());
        let seed_fingerprint =
            zip32::fingerprint::SeedFingerprint::from_seed(seed.expose_secret()).unwrap();
        let mut signer =
            SeedPqSigner::new(&seed, &net, BlockHeight::from_u32(NU8_HEIGHT)).unwrap();
        let window = PqKeyIndex::ZERO..PqKeyIndex::new(PQ_KEY_WINDOW).unwrap();
        let keys = signer
            .keygen_public(AccountId::ZERO, PqKeyPolicy::first_slice(), window.clone())
            .unwrap();
        // Pre-derive real Bonsai `SigningKey`s for keys 0..NUM_FUNDED_KEYS using the exact
        // `zakura_pq_keys::derive_pq_key_material` and assert bit-identity with `SeedPqSigner`!
        let signing_keys: Vec<zpq_blake2_160::SigningKey> = (0..NUM_FUNDED_KEYS)
            .map(|i| {
                let origin = keys[i].origin;
                let mat = derive_pq_key_material(&seed, &origin).unwrap();
                let bytes = mat.expose_secret();
                let sk = zpq_blake2_160::SigningKey::from_seeds(
                    zpq_blake2_160::KeyMode::Regular,
                    bytes[0..20].try_into().unwrap(),
                    bytes[20..40].try_into().unwrap(),
                    bytes[40..60].try_into().unwrap(),
                );
                assert_eq!(sk.public_key(), keys[i].public_key);
                sk
            })
            .collect();
        // Differential sanity check: cached SigningKey produces bit-identical Bonsai sig to SeedPqSigner!
        {
            let probe_req = PqSignRequest {
                origin: keys[0].origin,
                message: b"fixture-self-check-digest-32byte".to_vec(),
                ctx: b"ZCASH/PQ/OUT/regtest\x00\x01".to_vec(),
            };
            let ref_sig = signer.sign(std::slice::from_ref(&probe_req)).unwrap().remove(0).0;
            let mut framed = Vec::with_capacity(1 + probe_req.ctx.len() + probe_req.message.len());
            framed.push(probe_req.ctx.len() as u8);
            framed.extend_from_slice(&probe_req.ctx);
            framed.extend_from_slice(&probe_req.message);
            let fast_sig = signing_keys[0].sign(&framed).to_vec();
            assert_eq!(fast_sig, ref_sig, "cached Bonsai SigningKey diverged from SeedPqSigner");
        }
        let commitments: Vec<[u8; 32]> = keys
            .iter()
            .map(|rec| {
                *PqTransparentReceiver::from_provisioned_key(
                    &net,
                    rec,
                    BlockHeight::from_u32(NU8_HEIGHT),
                )
                .unwrap()
                .commitment()
            })
            .collect();
        let pq_only_addresses: Vec<String> = commitments
            .iter()
            .map(|&c| pq_only_address(&net, c))
            .collect();

        // Build 5 real v7 funding coins: 2 coins on key 0, 1 coin each on keys 1, 2, 3.
        let coin_specs: [(u32, u64, u8); 5] = [
            (0, 1_000_000, 0x11),
            (0, 900_000, 0x12),
            (1, 1_000_000, 0x21),
            (2, 1_100_000, 0x31),
            (3, 1_200_000, 0x41),
        ];
        let coins: Vec<CoinInfo> = coin_specs
            .into_iter()
            .map(|(k, val, nonce)| {
                build_funding_coin(
                    k,
                    keys[k as usize].public_key,
                    commitments[k as usize],
                    val,
                    nonce,
                    BlockHeight::from_u32(INITIAL_TIP),
                )
            })
            .collect();
        let funding_txs: Vec<Transaction> = coins.iter().map(|c| c.tx.clone()).collect();

        // Unprovisioned key (account 7 index 0) for real `UnknownKey` negative control.
        let unknown_rec = signer
            .keygen_public(
                AccountId::try_from(7).unwrap(),
                PqKeyPolicy::first_slice(),
                PqKeyIndex::ZERO..PqKeyIndex::new(1).unwrap(),
            )
            .unwrap()
            .remove(0);
        let unknown_commit = *PqTransparentReceiver::from_provisioned_key(
            &net,
            &unknown_rec,
            BlockHeight::from_u32(NU8_HEIGHT),
        )
        .unwrap()
        .commitment();
        let unknown_coin = build_funding_coin(
            0,
            unknown_rec.public_key,
            unknown_commit,
            1_000_000,
            0xee,
            BlockHeight::from_u32(INITIAL_TIP),
        );

        // 1. Build live template DB in memory
        let mut live_conn = Connection::open_in_memory().unwrap();
        rusqlite::vtab::array::load_module(&live_conn).unwrap();
        let account_uuid = {
            let mut db = WalletDb::from_connection(
                &mut live_conn,
                net,
                test_clock(),
                TestRng::seed_from_u64(7),
            )
            .with_transparent_ledger_mode(TransparentLedgerMode::Public);
            WalletMigrator::new().init_or_migrate(&mut db).unwrap();
            db.apply_transparent_policy(TransparentLedgerMode::Public)
                .unwrap();
            let (acct, _) = db
                .create_account_from_new_seed("BudgetFuzz", &seed, &test_birthday(), None)
                .unwrap();
            db.update_chain_tip(BlockHeight::from_u32(INITIAL_TIP))
                .unwrap();
            db.provision_pq_transparent_keys(acct, &mut signer, window.clone())
                .unwrap();
            acct
        };
        let account_id: i64 = live_conn
            .query_row("SELECT id FROM accounts LIMIT 1", [], |r| r.get(0))
            .unwrap();
        for c in &coins {
            insert_coin(&live_conn, account_id, c, INITIAL_TIP, false);
        }
        mark_scanned(&live_conn, account_id, INITIAL_TIP);

        // 2. Build fresh seed-restored template DB in memory (same seed, NO prior DB state!)
        let mut restored_conn = Connection::open_in_memory().unwrap();
        rusqlite::vtab::array::load_module(&restored_conn).unwrap();
        {
            let mut db = WalletDb::from_connection(
                &mut restored_conn,
                net,
                test_clock(),
                TestRng::seed_from_u64(99),
            )
            .with_transparent_ledger_mode(TransparentLedgerMode::Public);
            WalletMigrator::new().init_or_migrate(&mut db).unwrap();
            db.apply_transparent_policy(TransparentLedgerMode::Public)
                .unwrap();
            let (acct, _) = db
                .import_account_hd("RestoredCopy", &seed, AccountId::ZERO, &test_birthday(), None)
                .unwrap();
            db.update_chain_tip(BlockHeight::from_u32(INITIAL_TIP))
                .unwrap();
            db.provision_pq_transparent_keys(acct.id(), &mut signer, window)
                .unwrap();
        }
        let rest_acct_id: i64 = restored_conn
            .query_row("SELECT id FROM accounts LIMIT 1", [], |r| r.get(0))
            .unwrap();
        insert_coin(&restored_conn, rest_acct_id, &coins[0], INITIAL_TIP, false);
        mark_scanned(&restored_conn, rest_acct_id, INITIAL_TIP);

        TemplateFixture {
            seed,
            seed_fingerprint,
            account_uuid,
            account_id,
            keys,
            signing_keys,
            commitments,
            pq_only_addresses,
            coins,
            funding_txs,
            unknown_coin,
            live_template: Mutex::new(live_conn),
            restored_template: Mutex::new(restored_conn),
        }
    })
}

fn clone_template_to_file(template: &Mutex<Connection>, path: &PathBuf) {
    let tmpl = template.lock().unwrap();
    let mut dst = Connection::open(path).expect("open target sqlite file");
    dst.execute_batch("PRAGMA synchronous = OFF; PRAGMA journal_mode = WAL;")
        .unwrap();
    {
        let backup = rusqlite::backup::Backup::new(&*tmpl, &mut dst).expect("init sqlite backup");
        backup.step(-1).expect("run sqlite backup");
    }
    dst.execute_batch("PRAGMA synchronous = OFF; PRAGMA journal_mode = WAL;")
        .unwrap();
}

fn open_wallet(path: &PathBuf) -> Db {
    let db = WalletDb::for_path(path, test_network(), test_clock(), TestRng::seed_from_u64(7))
        .expect("open WalletDb")
        .with_transparent_ledger_mode(TransparentLedgerMode::Public);
    db
}

fn read_charged(conn: &Connection, account_id: i64, key_index: u32) -> u64 {
    conn.query_row(
        "SELECT signatures_charged FROM pq_transparent_keys
         WHERE account_id = ?1 AND key_index = ?2",
        params![account_id, key_index],
        |row| row.get(0),
    )
    .unwrap()
}

fn read_all_charged(conn: &Connection, account_id: i64) -> [u64; PQ_KEY_WINDOW as usize] {
    std::array::from_fn(|k| read_charged(conn, account_id, k as u32))
}

fn set_charged(conn: &Connection, account_id: i64, key_index: u32, count: u64) {
    conn.execute(
        "UPDATE pq_transparent_keys SET signatures_charged = ?3
         WHERE account_id = ?1 AND key_index = ?2",
        params![account_id, key_index, count],
    )
    .unwrap();
}

fn count_unspent_coins(conn: &Connection, account_id: i64, key_index: u32) -> u64 {
    conn.query_row(
        "SELECT COUNT(*) FROM pq_transparent_receipts
         WHERE account_id = ?1 AND key_index = ?2 AND spent_by IS NULL",
        params![account_id, key_index],
        |row| row.get(0),
    )
    .unwrap()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SignerFault {
    None,
    ReturnError,
    ReturnEmpty,
    ReturnDuplicateTwo,
    FailOnCallNumber(usize),
}

#[derive(Clone, Debug)]
struct ExposedSigRecord {
    copy_id: u32,
    key_index: u32,
    public_key: [u8; 40],
    framed_msg: Vec<u8>,
    sig_bytes: Vec<u8>,
    committed_charged: u64,
}

/// Exact Host-Exposed Signature Ledger: records every `(copy_id, pk, M, sig_bytes)` that leaves
/// the signer to the host (even on aborted multi-input batches, failed
/// `store_signed_pq_transparent_payment`, extra-reply faults, or prior to DB crash/WAL rollback).
///
/// Continuously enforces:
/// 1. **Deterministic retry idempotency (0 new OTK chain exposure):** repeating the exact same
///    `(pk, M)` across ANY copy, crash, rollback, or abort MUST emit 100% byte-identical
///    `sig_bytes`.
/// 2. **Distinct-message distinctness:** signing a mutated `(pk, M')` with `M' != M` MUST emit
///    distinct bytes and MUST commit a fresh charge BEFORE the signer runs.
/// 3. **Per-copy charge-before-export conservation:** within any non-rolled-back copy `c`,
///    `distinct_M_exposed(c, k) <= exports_since_baseline(c, k) <= committed_charged(c, k)`.
#[derive(Default)]
struct HostExposureLedger {
    exports: Vec<ExposedSigRecord>,
    by_pk_msg: BTreeMap<([u8; 40], Vec<u8>), Vec<u8>>,
    distinct_per_copy_key: BTreeMap<(u32, u32), BTreeSet<Vec<u8>>>,
    exports_per_copy_key: BTreeMap<(u32, u32), u64>,
    distinct_global: BTreeMap<[u8; 40], BTreeSet<Vec<u8>>>,
}

impl HostExposureLedger {
    fn total_exports(&self) -> usize {
        self.exports.len()
    }

    fn record_export(
        &mut self,
        copy_id: u32,
        key_index: u32,
        public_key: [u8; 40],
        framed_msg: Vec<u8>,
        sig_bytes: Vec<u8>,
        committed_charged: u64,
    ) {
        assert!(
            !sig_bytes.is_empty(),
            "HOST-EXPOSURE VIOLATION: empty signature bytes exported for key {key_index}"
        );
        // 1. Exact retry idempotency across ALL copies, crashes, rollbacks, and aborted batches:
        if let Some(prev_sig) = self.by_pk_msg.get(&(public_key, framed_msg.clone())) {
            assert_eq!(
                prev_sig.as_slice(),
                sig_bytes.as_slice(),
                "HOST-EXPOSURE VIOLATION: signer emitted DISTINCT candidate bytes for identical (pk, M) on key {key_index} (copy {copy_id}) — leaks fresh OTK chain positions!"
            );
            LEDGER_IDEMPOTENT_RETRIES.fetch_add(1, Ordering::Relaxed);
        } else {
            // Check no accidental signature collision with a distinct message for the same pk
            if let Some(prev_msgs) = self.distinct_global.get(&public_key) {
                if let Some(sample_old_m) = prev_msgs.iter().next() {
                    if let Some(old_sig) = self.by_pk_msg.get(&(public_key, sample_old_m.clone())) {
                        assert_ne!(
                            old_sig.as_slice(),
                            sig_bytes.as_slice(),
                            "HOST-EXPOSURE VIOLATION: distinct messages M != M' yielded identical signature bytes on key {key_index}!"
                        );
                    }
                }
            }
            self.by_pk_msg
                .insert((public_key, framed_msg.clone()), sig_bytes.clone());
        }
        self.distinct_per_copy_key
            .entry((copy_id, key_index))
            .or_default()
            .insert(framed_msg.clone());
        self.distinct_global
            .entry(public_key)
            .or_default()
            .insert(framed_msg.clone());
        let copy_exports = self
            .exports_per_copy_key
            .entry((copy_id, key_index))
            .or_insert(0);
        *copy_exports += 1;
        // 2. Per-copy charge-before-export conservation:
        assert!(
            committed_charged >= *copy_exports,
            "CHARGE-BEFORE-EXPORT VIOLATION: copy {copy_id} key {key_index} exported {} signatures while SQLite committed_charged={committed_charged}!",
            *copy_exports
        );
        let copy_distinct = self.distinct_per_copy_key[&(copy_id, key_index)].len() as u64;
        assert!(
            committed_charged >= copy_distinct,
            "CHARGE-BEFORE-EXPORT VIOLATION: copy {copy_id} key {key_index} exposed {copy_distinct} distinct messages while SQLite committed_charged={committed_charged}!"
        );
        self.exports.push(ExposedSigRecord {
            copy_id,
            key_index,
            public_key,
            framed_msg,
            sig_bytes,
            committed_charged,
        });
        LEDGER_EXPORTS.fetch_add(1, Ordering::Relaxed);
    }

    fn verify_exposed_sig(&self, public_key: [u8; 40], framed_msg: &[u8], observed: &[u8]) {
        let recorded = self
            .by_pk_msg
            .get(&(public_key, framed_msg.to_vec()))
            .expect("host-observed signature must be recorded in HostExposureLedger");
        assert_eq!(
            recorded.as_slice(),
            observed,
            "HOST-EXPOSURE VIOLATION: host-observed signature bytes diverged from signer ledger!"
        );
    }

    fn distinct_for_copy(&self, copy_id: u32, key_index: u32) -> u64 {
        self.distinct_per_copy_key
            .get(&(copy_id, key_index))
            .map_or(0, |s| s.len() as u64)
    }

    fn exports_for_copy(&self, copy_id: u32, key_index: u32) -> u64 {
        self.exports_per_copy_key
            .get(&(copy_id, key_index))
            .copied()
            .unwrap_or(0)
    }

    fn verify_all_records(&self) {
        for rec in &self.exports {
            assert!(
                rec.committed_charged >= 1,
                "HOST-EXPOSURE INVARIANT: record for copy {} key {} had committed_charged == 0",
                rec.copy_id,
                rec.key_index
            );
            let canonical = self
                .by_pk_msg
                .get(&(rec.public_key, rec.framed_msg.clone()))
                .expect("every exported record must exist in canonical (pk, M) map");
            assert_eq!(
                canonical.as_slice(),
                rec.sig_bytes.as_slice(),
                "HOST-EXPOSURE INVARIANT: exported bytes for copy {} key {} diverged from canonical (pk, M)",
                rec.copy_id,
                rec.key_index
            );
            assert!(
                self.distinct_per_copy_key
                    .get(&(rec.copy_id, rec.key_index))
                    .is_some_and(|s| s.contains(&rec.framed_msg)),
                "HOST-EXPOSURE INVARIANT: missing distinct (copy, key) message entry"
            );
        }
    }
}

fn frame_pq_message(ctx: &[u8], digest: &[u8]) -> Vec<u8> {
    let mut framed = Vec::with_capacity(1 + ctx.len() + digest.len());
    framed.push(u8::try_from(ctx.len()).expect("ctx len <= 255"));
    framed.extend_from_slice(ctx);
    framed.extend_from_slice(digest);
    framed
}

/// Real Bonsai signer wrapper that reads `pq_transparent_keys.signatures_charged` through a
/// SEPARATE SQLite connection BEFORE executing secret-key work, proving the charge committed
/// durably before signing starts (`budget-1`), AND records every emitted `(pk, M, sig_bytes)`
/// into the shared `HostExposureLedger`. Uses the pre-derived `zpq_blake2_160::SigningKey`s
/// verified bit-identical to `SeedPqSigner` in `fixture()` for high fuzzing throughput.
struct ObservedRealSigner {
    fix: &'static TemplateFixture,
    observer: Connection,
    account_id: i64,
    copy_id: u32,
    ledger: Arc<Mutex<HostExposureLedger>>,
    /// `(key_index, committed_charged_before_secret_work)`
    calls: Vec<(u32, u64)>,
    fault: SignerFault,
}

impl ObservedRealSigner {
    fn new(
        fix: &'static TemplateFixture,
        path: &PathBuf,
        account_id: i64,
        copy_id: u32,
        ledger: Arc<Mutex<HostExposureLedger>>,
    ) -> Self {
        let observer = Connection::open(path).expect("open observer sqlite conn");
        Self {
            fix,
            observer,
            account_id,
            copy_id,
            ledger,
            calls: Vec::new(),
            fault: SignerFault::None,
        }
    }

    fn sign_real(
        &self,
        requests: &[PqSignRequest],
        committed_counts: &[u64],
    ) -> Result<Vec<PqSignature>, PqSignerError> {
        let mut out = Vec::with_capacity(requests.len());
        for (req, &committed) in requests.iter().zip(committed_counts.iter()) {
            let len = u8::try_from(req.ctx.len())
                .map_err(|_| PqSignerError::ContextTooLong(req.ctx.len()))?;
            let idx = req.origin.index.index() as usize;
            let mut framed = Vec::with_capacity(1 + req.ctx.len() + req.message.len());
            framed.push(len);
            framed.extend_from_slice(&req.ctx);
            framed.extend_from_slice(&req.message);
            let (pk, sig_bytes) = if idx < self.fix.signing_keys.len()
                && req.origin == self.fix.keys[idx].origin
            {
                (
                    self.fix.keys[idx].public_key,
                    self.fix.signing_keys[idx].sign(&framed).to_vec(),
                )
            } else {
                let mut fallback = SeedPqSigner::new(
                    &self.fix.seed,
                    &test_network(),
                    BlockHeight::from_u32(NU8_HEIGHT),
                )?;
                let mut sigs = fallback.sign(std::slice::from_ref(req))?;
                let pk = if idx < self.fix.keys.len() {
                    self.fix.keys[idx].public_key
                } else {
                    [0u8; 40]
                };
                (pk, sigs.remove(0).0)
            };
            self.ledger.lock().unwrap().record_export(
                self.copy_id,
                idx as u32,
                pk,
                framed,
                sig_bytes.clone(),
                committed,
            );
            out.push(PqSignature(sig_bytes));
        }
        Ok(out)
    }
}

impl PqSigner for ObservedRealSigner {
    type Error = PqSignerError;

    fn capabilities(&self) -> PqSignerCapabilities {
        SeedPqSigner::new(
            &self.fix.seed,
            &test_network(),
            BlockHeight::from_u32(NU8_HEIGHT),
        )
        .unwrap()
        .capabilities()
    }

    fn keygen_public(
        &mut self,
        account: AccountId,
        policy: PqKeyPolicy,
        indices: std::ops::Range<PqKeyIndex>,
    ) -> Result<Vec<PqPublicKeyRecord>, PqSignerError> {
        let start = indices.start.index() as usize;
        let end = indices.end.index() as usize;
        if account == AccountId::ZERO
            && policy == PqKeyPolicy::first_slice()
            && end <= self.fix.keys.len()
        {
            return Ok(self.fix.keys[start..end].to_vec());
        }
        let mut fallback = SeedPqSigner::new(
            &self.fix.seed,
            &test_network(),
            BlockHeight::from_u32(NU8_HEIGHT),
        )?;
        fallback.keygen_public(account, policy, indices)
    }

    fn sign(&mut self, requests: &[PqSignRequest]) -> Result<Vec<PqSignature>, PqSignerError> {
        let mut committed_counts = Vec::with_capacity(requests.len());
        for req in requests {
            let idx = req.origin.index.index();
            let committed = read_charged(&self.observer, self.account_id, idx);
            // `budget-1`: committed count MUST already be >= 1 BEFORE signing work starts!
            assert!(
                committed >= 1,
                "budget-1 violation: signer invoked for key {idx} while committed signatures_charged == 0!"
            );
            self.calls.push((idx, committed));
            committed_counts.push(committed);
        }
        let call_num = self.calls.len();
        match self.fault {
            SignerFault::None => self.sign_real(requests, &committed_counts),
            SignerFault::ReturnError => Err(PqSignerError::InvalidRange),
            SignerFault::ReturnEmpty => Ok(Vec::new()),
            SignerFault::ReturnDuplicateTwo => {
                let mut sigs = self.sign_real(requests, &committed_counts)?;
                if let Some(first) = sigs.first().cloned() {
                    sigs.push(first);
                }
                Ok(sigs)
            }
            SignerFault::FailOnCallNumber(n) if call_num == n => Err(PqSignerError::InvalidRange),
            SignerFault::FailOnCallNumber(_) => self.sign_real(requests, &committed_counts),
        }
    }
}

impl PqProvisioningSigner for ObservedRealSigner {
    fn provision_keys(
        &mut self,
        account: AccountId,
        policy: PqKeyPolicy,
        indices: std::ops::Range<PqKeyIndex>,
    ) -> Result<(zip32::fingerprint::SeedFingerprint, Vec<PqPublicKeyRecord>), PqSignerError> {
        let keys = self.keygen_public(account, policy, indices)?;
        Ok((self.fix.seed_fingerprint, keys))
    }
}

struct ExtraFeeRule {
    extra_zat: u64,
}

impl fees::FeeRule for ExtraFeeRule {
    type Error = zip317::FeeError;

    fn fee_required<P: Parameters>(
        &self,
        params: &P,
        target_height: BlockHeight,
        transparent_input_sizes: impl IntoIterator<Item = InputSize>,
        transparent_output_sizes: impl IntoIterator<Item = usize>,
        sapling_input_count: usize,
        sapling_output_count: usize,
        orchard_action_count: usize,
        ironwood_action_count: usize,
    ) -> Result<Zatoshis, Self::Error> {
        let base = FeeRule::standard().fee_required(
            params,
            target_height,
            transparent_input_sizes,
            transparent_output_sizes,
            sapling_input_count,
            sapling_output_count,
            orchard_action_count,
            ironwood_action_count,
        )?;
        Ok((base + Zatoshis::from_u64(self.extra_zat).unwrap()).unwrap())
    }
}

/// Constructs a real v3 PCZT spending `coins` directly via Common's `Builder` + `Pczt::from_parts`.
fn build_pczt_for_coins(
    coins: &[&CoinInfo],
    target_height: u32,
    dest_tag: u8,
    extra_output_split: Option<(u8, u64)>,
    extra_fee_zat: Option<u64>,
    expiry_override: Option<u32>,
    lock_time_override: Option<u32>,
) -> Result<Pczt, pczt::v3::Error> {
    let net = test_network();
    let target = BlockHeight::from_u32(target_height);
    let rule = ExtraFeeRule {
        extra_zat: extra_fee_zat.unwrap_or(0),
    };
    let total: u64 = coins.iter().map(|c| c.txout.value().into_u64()).sum();
    let dest = TransparentAddress::PublicKeyHash([dest_tag; 20]);

    let make_builder = |primary_val: u64, split: Option<(TransparentAddress, u64)>| {
        let mut b = Builder::new(
            net,
            target,
            BuildConfig::Standard {
                sapling_anchor: None,
                orchard_anchor: None,
                ironwood_anchor: None,
                orchard_padding: BundlePadding::DEFAULT,
                ironwood_padding: BundlePadding::DEFAULT,
            },
        );
        for c in coins {
            b.add_transparent_pq_input_external::<Infallible>(
                &c.public_key,
                c.outpoint.clone(),
                c.txout,
            )
            .unwrap();
        }
        b.add_transparent_output(&dest, Zatoshis::from_u64(primary_val).unwrap())
            .unwrap();
        if let Some((split_addr, split_val)) = split {
            b.add_transparent_output(&split_addr, Zatoshis::from_u64(split_val).unwrap())
                .unwrap();
        }
        b
    };

    let split_param =
        extra_output_split.map(|(tag, val)| (TransparentAddress::PublicKeyHash([tag; 20]), val));
    let fee = make_builder(1, split_param)
        .get_fee(&rule)
        .unwrap()
        .into_u64();
    let split_sum = split_param.map_or(0, |(_, v)| v);
    let primary_val = total
        .checked_sub(fee + split_sum)
        .expect("funding covers fee + split");
    let mut parts = make_builder(primary_val, split_param)
        .build_for_pczt(TestRng::seed_from_u64(17), &rule)
        .unwrap()
        .pczt_parts;
    if let Some(exp) = expiry_override {
        parts.expiry_height = BlockHeight::from_u32(exp);
    }
    if let Some(lt) = lock_time_override {
        parts.lock_time = lt;
    }
    Pczt::from_parts(parts, target)
}

fn sign_pczt(
    db: &mut Db,
    signer: &mut ObservedRealSigner,
    pczt: &mut Pczt,
    funding: &[Transaction],
    only_pk: Option<&[u8]>,
) -> Result<(Vec<[u8; 32]>, Vec<Vec<u8>>), Refusal> {
    let mut digests = Vec::new();
    let mut sigs = Vec::new();
    pczt.sign_bonsai(funding, |request| -> Result<Option<Vec<u8>>, Refusal> {
        if only_pk.is_some_and(|pk| request.public_key() != pk) {
            return Ok(None);
        }
        digests.push(*request.digest());
        let sig = db.sign_pq_transparent_input(signer, request)?;
        sigs.push(sig.clone());
        Ok(Some(sig))
    })
    .map_err(|err| match err {
        BonsaiSigningError::Signing(SignerError::Signer(refusal)) => refusal,
        other => panic!("unexpected BonsaiSigningError: {other:?}"),
    })?;
    Ok((digests, sigs))
}

#[derive(Clone, Copy, Debug, Arbitrary)]
enum SingleFaultMode {
    Normal,
    SignerErr,
    EmptyReply,
    ExtraReply,
    ReadOnlyDb,
    UnknownKey,
    RetrySameRequestUnchanged,
}

#[derive(Clone, Copy, Debug, Arbitrary)]
enum BatchKind {
    TwoKeysBothHaveBudget,
    TwoKeysSecondExhausted,
    SameKeyTwoInputsOneLeft,
    TwoKeysSecondSignerFails,
}

#[derive(Clone, Copy, Debug, Arbitrary)]
enum PaymentMutationKind {
    CancelAfterSign,
    ReviseDestination,
    PartialApproveReopen,
    ExpirePastRewindWindow,
    DeleteAccountReimportSameDb,
}

#[derive(Clone, Copy, Debug, Arbitrary)]
enum RealTxMutation {
    OutputValue,
    OutputReceiver,
    Fee,
    LockTime,
    ExpiryHeight,
    ExtraInput,
}

#[derive(Clone, Debug, Arbitrary)]
enum WalletBudgetOp {
    ReserveSingle {
        key_idx: u8,
        fault: SingleFaultMode,
        dest_tag: u8,
    },
    ReserveBatch {
        kind: BatchKind,
        dest_tag: u8,
    },
    MutateOrCancelPayment {
        kind: PaymentMutationKind,
        dest_a: u8,
        dest_b: u8,
    },
    StoreSignedPaymentAgain {
        reopen_between: bool,
        dest_tag: u8,
    },
    ReopenWithDb,
    RestoreSeedFreshDb {
        prior_spends: u8,
        exhaust_original_first: bool,
    },
    HitCopyShareLimit {
        key_idx: u8,
        check_high_volume_schema: bool,
        run_race: bool,
        dest_tag: u8,
    },
    FieldMutatedRetry {
        mutation: RealTxMutation,
        dest_tag: u8,
    },
    ExitReserveCheck {
        check_change: bool,
        dest_tag: u8,
    },
    SaveAndRestoreDbBackup {
        key_idx: u8,
        dest_tag: u8,
    },
}

struct Session {
    live_path: PathBuf,
    restored_path: PathBuf,
    db: Db,
    admin: Connection,
    signer: ObservedRealSigner,
    ledger: Arc<Mutex<HostExposureLedger>>,
    copy_id: u32,
    next_copy_id: u32,
    account_uuid: AccountUuid,
    account_id: i64,
    tip_height: u32,
    /// Authoritative expected count for each key (tracks non-decreasing monotonicity).
    expected_charged: [u64; PQ_KEY_WINDOW as usize],
}

impl Session {
    fn new(fix: &'static TemplateFixture) -> Self {
        let dir = scratch_dir();
        let live_path = dir.join("live.sqlite");
        let restored_path = dir.join("restored.sqlite");
        clone_template_to_file(&fix.live_template, &live_path);
        let db = open_wallet(&live_path);
        let admin = Connection::open(&live_path).expect("open admin conn");
        let ledger = Arc::new(Mutex::new(HostExposureLedger::default()));
        let signer = ObservedRealSigner::new(fix, &live_path, fix.account_id, 0, Arc::clone(&ledger));
        Self {
            live_path,
            restored_path,
            db,
            admin,
            signer,
            ledger,
            copy_id: 0,
            next_copy_id: 1,
            account_uuid: fix.account_uuid,
            account_id: fix.account_id,
            tip_height: INITIAL_TIP,
            expected_charged: [0u64; PQ_KEY_WINDOW as usize],
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn reopen_after_file_restore(
        fix: &'static TemplateFixture,
        live_path: PathBuf,
        restored_path: PathBuf,
        ledger: Arc<Mutex<HostExposureLedger>>,
        copy_id: u32,
        next_copy_id: u32,
        account_uuid: AccountUuid,
        account_id: i64,
        tip_height: u32,
        expected_charged: [u64; PQ_KEY_WINDOW as usize],
    ) -> Self {
        let db = open_wallet(&live_path);
        let admin = Connection::open(&live_path).expect("reopen admin conn");
        let signer =
            ObservedRealSigner::new(fix, &live_path, account_id, copy_id, Arc::clone(&ledger));
        Self {
            live_path,
            restored_path,
            db,
            admin,
            signer,
            ledger,
            copy_id,
            next_copy_id,
            account_uuid,
            account_id,
            tip_height,
            expected_charged,
        }
    }

    fn alloc_copy_id(&mut self) -> u32 {
        let id = self.next_copy_id;
        self.next_copy_id += 1;
        id
    }

    fn target_height(&self) -> u32 {
        self.tip_height + 1
    }

    fn advance_tip_and_scan(&mut self, new_height: u32) -> BlockId {
        assert!(new_height >= self.tip_height);
        self.tip_height = new_height;
        self.db
            .update_chain_tip(BlockHeight::from_u32(new_height))
            .unwrap();
        mark_scanned(&self.admin, self.account_id, new_height)
    }

    /// Ensures coins are not held by expired/older signed proposals (never touches `signatures_charged`).
    fn ensure_free_coins(&mut self) -> BlockId {
        let count_resv: i64 = self
            .admin
            .query_row(
                "SELECT COUNT(*) FROM transparent_outpoint_reservations",
                [],
                |r| r.get(0),
            )
            .unwrap();
        if count_resv > 0 {
            let max_exp: u32 = self
                .admin
                .query_row(
                    "SELECT COALESCE(MAX(expiry_height), 0) FROM pq_transparent_proposals",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            let needed = max_exp
                .saturating_add(PQ_TRANSPARENT_SETTLEMENT_DEPTH as u32 + 5)
                .max(self.tip_height + 1);
            self.advance_tip_and_scan(needed)
        } else {
            tip_block_id(self.tip_height)
        }
    }

    fn reopen(&mut self, fix: &'static TemplateFixture) {
        let before = read_all_charged(&self.admin, self.account_id);
        // Drop and recreate Db handle from the same SQLite file (same copy_id).
        self.db = open_wallet(&self.live_path);
        self.signer = ObservedRealSigner::new(
            fix,
            &self.live_path,
            self.account_id,
            self.copy_id,
            Arc::clone(&self.ledger),
        );
        let after = read_all_charged(&self.admin, self.account_id);
        assert_eq!(
            after, before,
            "budget-8 violation: reopening WalletDb changed signatures_charged!"
        );
    }

    fn verify_monotonic_and_sync(&mut self) {
        let actual = read_all_charged(&self.admin, self.account_id);
        let ledger = self.ledger.lock().unwrap();
        for k in 0..PQ_KEY_WINDOW as usize {
            assert!(
                actual[k] >= self.expected_charged[k],
                "MONOTONICITY VIOLATION on key {k}: DB count {} < expected {}",
                actual[k],
                self.expected_charged[k]
            );
            let distinct = ledger.distinct_for_copy(self.copy_id, k as u32);
            let exports = ledger.exports_for_copy(self.copy_id, k as u32);
            assert!(
                actual[k] >= exports && actual[k] >= distinct,
                "LEDGER CONSERVATION VIOLATION on copy {} key {k}: DB count {} < exports={exports} distinct={distinct}",
                self.copy_id,
                actual[k]
            );
            self.expected_charged[k] = actual[k];
        }
        ledger.verify_all_records();
    }

    fn apply(mut self, step: usize, op: &WalletBudgetOp, fix: &'static TemplateFixture, trace: bool) -> Self {
        let share = PqProfile::Regular.copy_share();
        match op {
            WalletBudgetOp::ReserveSingle {
                key_idx,
                fault,
                dest_tag,
            } => {
                let k = (*key_idx as usize) % NUM_FUNDED_KEYS;
                // High bits `(key_idx >> 2) % 7` unlock SQLite crash/WAL/trigger/SQLITE_FULL/BUSY
                // durability fault modes while preserving 100% backward compatibility with
                // existing `seed_01..seed_10` (all of which have `key_idx < 4`, i.e. ext == 0).
                let fault_ext = (*key_idx >> 2) % 7;
                let coin = if k == 0 {
                    &fix.coins[0]
                } else {
                    &fix.coins[k + 1]
                };
                let before = read_charged(&self.admin, self.account_id, k as u32);
                let calls_before = self.signer.calls.len();
                let exports_before = self.ledger.lock().unwrap().total_exports();

                if fault_ext != 0 {
                    match fault_ext {
                        1 | 2 => {
                            // SQLite BEFORE/AFTER UPDATE trigger abort (simulating write/commit failure):
                            // `charge_signature` MUST abort BEFORE signer runs with ZERO host-exposed bytes!
                            let timing = if fault_ext == 1 { "BEFORE" } else { "AFTER" };
                            self.admin
                                .execute_batch(&format!(
                                    "DROP TRIGGER IF EXISTS fuzz_abort_charge;
                                     CREATE TRIGGER fuzz_abort_charge {timing} UPDATE OF signatures_charged ON pq_transparent_keys
                                     BEGIN SELECT RAISE(ABORT, 'simulated sqlite write failure'); END;"
                                ))
                                .unwrap();
                            let mut pczt = build_pczt_for_coins(
                                &[coin],
                                self.target_height(),
                                *dest_tag,
                                None,
                                None,
                                None,
                                None,
                            )
                            .unwrap();
                            let res = sign_pczt(
                                &mut self.db,
                                &mut self.signer,
                                &mut pczt,
                                &fix.funding_txs,
                                None,
                            );
                            self.admin
                                .execute_batch("DROP TRIGGER IF EXISTS fuzz_abort_charge;")
                                .unwrap();
                            if before >= share {
                                assert!(matches!(res, Err(PqSigningError::ShareExhausted { .. })));
                            } else {
                                assert!(
                                    matches!(res, Err(PqSigningError::Wallet(_))),
                                    "SQLite {timing} UPDATE trigger abort must fail with Wallet error, got {res:?}"
                                );
                            }
                            assert_eq!(self.signer.calls.len(), calls_before);
                            assert_eq!(
                                self.ledger.lock().unwrap().total_exports(),
                                exports_before,
                                "CHARGE-BEFORE-EXPORT VIOLATION: {timing} UPDATE abort leaked signature bytes!"
                            );
                            assert_eq!(read_charged(&self.admin, self.account_id, k as u32), before);
                            assert!(pczt.pq_transparent().inputs()[0].signature().is_none());
                            SQLITE_FAULT_OPS.fetch_add(1, Ordering::Relaxed);
                        }
                        3 => {
                            // Uncheckpointed SQLite WAL crash & recovery under `PRAGMA synchronous = FULL` (`R1.1`):
                            // Checkpoint clean baseline, enable FULL sync durability, sign once so charge lives
                            // ONLY in `-wal`, copy live.sqlite + -wal + -shm WITHOUT checkpointing to
                            // crash_wal.sqlite, and verify fresh `WalletDb::for_path` recovers `before + 1`!
                            if before + 2 <= share {
                                let _ = self.admin.execute_batch(
                                    "PRAGMA synchronous = FULL; PRAGMA wal_checkpoint(TRUNCATE);",
                                );
                                let mut pczt = build_pczt_for_coins(
                                    &[coin],
                                    self.target_height(),
                                    *dest_tag,
                                    None,
                                    None,
                                    None,
                                    None,
                                )
                                .unwrap();
                                let pczt_bytes = pczt.serialize();
                                let (d1, s1) = sign_pczt(
                                    &mut self.db,
                                    &mut self.signer,
                                    &mut pczt,
                                    &fix.funding_txs,
                                    None,
                                )
                                .unwrap();
                                let after_sign = read_charged(&self.admin, self.account_id, k as u32);
                                assert_eq!(after_sign, before + 1);

                                let dir = scratch_dir();
                                let crash_base = dir.join("crash_wal.sqlite");
                                for suffix in ["", "-wal", "-shm"] {
                                    let dst = PathBuf::from(format!("{}{}", crash_base.display(), suffix));
                                    let _ = std::fs::remove_file(&dst);
                                    let src = PathBuf::from(format!("{}{}", self.live_path.display(), suffix));
                                    if src.exists() {
                                        std::fs::copy(&src, &dst).expect("copy wal crash image");
                                    }
                                }
                                let mut crash_db = open_wallet(&crash_base);
                                let crash_admin = Connection::open(&crash_base).unwrap();
                                let recovered = read_charged(&crash_admin, self.account_id, k as u32);
                                assert_eq!(
                                    recovered, after_sign,
                                    "WAL CRASH RECOVERY VIOLATION: recovered count {recovered} != committed {after_sign}!"
                                );
                                // Retrying identical `(pk, M)` on recovered DB must emit identical bytes (0 new exposure)
                                // and mutated `(pk, M')` must charge before signing!
                                let crash_copy_id = self.alloc_copy_id();
                                let mut crash_signer = ObservedRealSigner::new(
                                    fix,
                                    &crash_base,
                                    self.account_id,
                                    crash_copy_id,
                                    Arc::clone(&self.ledger),
                                );
                                let mut p_retry = Pczt::parse(
                                    &pczt_bytes,
                                    &test_network(),
                                    BlockHeight::from_u32(self.target_height()),
                                )
                                .unwrap();
                                let (d2, s2) = sign_pczt(
                                    &mut crash_db,
                                    &mut crash_signer,
                                    &mut p_retry,
                                    &fix.funding_txs,
                                    None,
                                )
                                .unwrap();
                                assert_eq!(d1, d2);
                                assert_eq!(s1, s2, "WAL recovery retry emitted different bytes for same (pk, M)!");
                                // Mutated `(pk, M')` MUST charge before signing and emit distinct bytes!
                                if read_charged(&crash_admin, self.account_id, k as u32) < share {
                                    let mut p_mut = build_pczt_for_coins(
                                        &[coin],
                                        self.target_height(),
                                        dest_tag.wrapping_add(1),
                                        None,
                                        None,
                                        None,
                                        None,
                                    )
                                    .unwrap();
                                    let c_pre_mut = read_charged(&crash_admin, self.account_id, k as u32);
                                    let (d_mut, s_mut) = sign_pczt(
                                        &mut crash_db,
                                        &mut crash_signer,
                                        &mut p_mut,
                                        &fix.funding_txs,
                                        None,
                                    )
                                    .unwrap();
                                    assert_ne!(d_mut, d1);
                                    assert_ne!(s_mut, s1);
                                    assert_eq!(
                                        read_charged(&crash_admin, self.account_id, k as u32),
                                        c_pre_mut + 1
                                    );
                                }
                                drop(crash_db);
                                drop(crash_signer);
                                drop(crash_admin);
                                for suffix in ["", "-wal", "-shm"] {
                                    let _ = std::fs::remove_file(format!("{}{}", crash_base.display(), suffix));
                                }
                                WAL_CRASH_OPS.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        4 => {
                            // WAL-lost file-only copy (simulating uncheckpointed file copy omitting `-wal`):
                            // Host already received `sig_bytes` for `(pk, M)`. On the stale WAL-less copy,
                            // retrying identical `(pk, M)` MUST emit 100% byte-identical `sig_bytes` (0 new
                            // OTK chain exposure), and mutated `(pk, M')` MUST charge before exporting!
                            if before + 2 <= share {
                                let _ = self.admin.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
                                let mut pczt = build_pczt_for_coins(
                                    &[coin],
                                    self.target_height(),
                                    *dest_tag,
                                    None,
                                    None,
                                    None,
                                    None,
                                )
                                .unwrap();
                                let pczt_bytes = pczt.serialize();
                                let (d1, s1) = sign_pczt(
                                    &mut self.db,
                                    &mut self.signer,
                                    &mut pczt,
                                    &fix.funding_txs,
                                    None,
                                )
                                .unwrap();
                                let dir = scratch_dir();
                                let stale_base = dir.join("wal_lost.sqlite");
                                for suffix in ["", "-wal", "-shm"] {
                                    let _ = std::fs::remove_file(format!("{}{}", stale_base.display(), suffix));
                                }
                                // Deliberately copy ONLY the main DB file without `-wal`!
                                std::fs::copy(&self.live_path, &stale_base).expect("copy main db only");
                                let mut stale_db = open_wallet(&stale_base);
                                let stale_admin = Connection::open(&stale_base).unwrap();
                                let stale_copy_id = self.alloc_copy_id();
                                let mut stale_signer = ObservedRealSigner::new(
                                    fix,
                                    &stale_base,
                                    self.account_id,
                                    stale_copy_id,
                                    Arc::clone(&self.ledger),
                                );
                                let c_stale_start = read_charged(&stale_admin, self.account_id, k as u32);
                                let mut p_retry = Pczt::parse(
                                    &pczt_bytes,
                                    &test_network(),
                                    BlockHeight::from_u32(self.target_height()),
                                )
                                .unwrap();
                                let (d2, s2) = sign_pczt(
                                    &mut stale_db,
                                    &mut stale_signer,
                                    &mut p_retry,
                                    &fix.funding_txs,
                                    None,
                                )
                                .unwrap();
                                assert_eq!(d1, d2);
                                assert_eq!(s1, s2, "WAL-lost copy retry emitted distinct bytes for same (pk, M)!");
                                assert_eq!(
                                    read_charged(&stale_admin, self.account_id, k as u32),
                                    c_stale_start + 1
                                );
                                // Mutated `(pk, M')` charges a fresh unit before exporting!
                                let mut p_mut = build_pczt_for_coins(
                                    &[coin],
                                    self.target_height(),
                                    dest_tag.wrapping_add(3),
                                    None,
                                    None,
                                    None,
                                    None,
                                )
                                .unwrap();
                                let (d_mut, s_mut) = sign_pczt(
                                    &mut stale_db,
                                    &mut stale_signer,
                                    &mut p_mut,
                                    &fix.funding_txs,
                                    None,
                                )
                                .unwrap();
                                assert_ne!(d_mut, d1);
                                assert_ne!(s_mut, s1);
                                assert_eq!(
                                    read_charged(&stale_admin, self.account_id, k as u32),
                                    c_stale_start + 2
                                );
                                drop(stale_db);
                                drop(stale_signer);
                                drop(stale_admin);
                                for suffix in ["", "-wal", "-shm"] {
                                    let _ = std::fs::remove_file(format!("{}{}", stale_base.display(), suffix));
                                }
                                WAL_CRASH_OPS.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        5 => {
                            // Real `SQLITE_FULL` (`ErrorCode::DiskFull`) via `PRAGMA max_page_count` +
                            // schema `CHECK(signatures_charged >= 0)` defense!
                            assert!(
                                self.admin
                                    .execute(
                                        "UPDATE pq_transparent_keys SET signatures_charged = -1 WHERE account_id = ?1 AND key_index = ?2",
                                        params![self.account_id, k as u32],
                                    )
                                    .is_err(),
                                "SCHEMA VIOLATION: pq_transparent_keys accepted negative signatures_charged!"
                            );
                            let full_path = scratch_dir().join("sqlite_full.sqlite");
                            for suffix in ["", "-wal", "-shm", "-journal"] {
                                let _ = std::fs::remove_file(format!("{}{}", full_path.display(), suffix));
                            }
                            {
                                let mut dst = Connection::open(&full_path).expect("open full_path");
                                {
                                    let bk = rusqlite::backup::Backup::new(&self.admin, &mut dst).unwrap();
                                    bk.step(-1).unwrap();
                                }
                                dst.execute_batch(
                                    "PRAGMA journal_mode = DELETE;
                                     CREATE TABLE IF NOT EXISTS _fuzz_disk_pad (b BLOB);",
                                )
                                .unwrap();
                            }
                            let mut full_conn = Connection::open(&full_path).expect("reopen full_conn");
                            rusqlite::vtab::array::load_module(&full_conn).unwrap();
                            let page_count: i64 = full_conn
                                .query_row("PRAGMA page_count;", [], |r| r.get(0))
                                .unwrap();
                            full_conn
                                .execute_batch(&format!(
                                    "PRAGMA max_page_count = {page_count};
                                     CREATE TEMP TRIGGER _fuzz_force_full
                                     AFTER UPDATE OF signatures_charged ON pq_transparent_keys
                                     BEGIN INSERT INTO _fuzz_disk_pad VALUES (zeroblob(65536)); END;"
                                ))
                                .unwrap();
                            let full_before = read_charged(&full_conn, self.account_id, k as u32);
                            let full_copy_id = self.alloc_copy_id();
                            let mut full_signer = ObservedRealSigner::new(
                                fix,
                                &full_path,
                                self.account_id,
                                full_copy_id,
                                Arc::clone(&self.ledger),
                            );
                            let mut full_db = WalletDb::from_connection(
                                &mut full_conn,
                                test_network(),
                                test_clock(),
                                TestRng::seed_from_u64(31),
                            );
                            let mut pczt = build_pczt_for_coins(
                                &[coin],
                                self.target_height(),
                                *dest_tag,
                                None,
                                None,
                                None,
                                None,
                            )
                            .unwrap();
                            let res = pczt.sign_bonsai(&fix.funding_txs, |req| {
                                full_db
                                    .sign_pq_transparent_input(&mut full_signer, req)
                                    .map(Some)
                            });
                            if full_before >= share {
                                assert!(matches!(
                                    res,
                                    Err(BonsaiSigningError::Signing(SignerError::Signer(
                                        PqSigningError::ShareExhausted { .. }
                                    )))
                                ));
                            } else {
                                assert!(
                                    matches!(
                                        res,
                                        Err(BonsaiSigningError::Signing(SignerError::Signer(
                                            PqSigningError::Wallet(_)
                                        )))
                                    ),
                                    "SQLITE_FULL must fail with Wallet error, got {res:?}"
                                );
                            }
                            assert_eq!(full_signer.calls.len(), 0);
                            assert_eq!(
                                self.ledger.lock().unwrap().total_exports(),
                                exports_before,
                                "CHARGE-BEFORE-EXPORT VIOLATION: SQLITE_FULL leaked signature bytes!"
                            );
                            drop(full_db);
                            drop(full_signer);
                            assert_eq!(read_charged(&full_conn, self.account_id, k as u32), full_before);
                            drop(full_conn);
                            for suffix in ["", "-wal", "-shm", "-journal"] {
                                let _ = std::fs::remove_file(format!("{}{}", full_path.display(), suffix));
                            }
                            SQLITE_FAULT_OPS.fetch_add(1, Ordering::Relaxed);
                        }
                        _ => {
                            // Real `SQLITE_BUSY` write-lock contention (`R1.1`): hold `BEGIN EXCLUSIVE`
                            // on `self.admin` while a zero-busy-timeout `WalletDb` attempts to charge
                            // and sign -> MUST fail with `PqSigningError::Wallet(_)` (0 signer calls,
                            // 0 host-exposed bytes, `signatures_charged` unchanged)!
                            let mut busy_conn = Connection::open(&self.live_path).unwrap();
                            rusqlite::vtab::array::load_module(&busy_conn).unwrap();
                            busy_conn.busy_timeout(Duration::from_millis(0)).unwrap();
                            let busy_copy_id = self.alloc_copy_id();
                            let mut busy_signer = ObservedRealSigner::new(
                                fix,
                                &self.live_path,
                                self.account_id,
                                busy_copy_id,
                                Arc::clone(&self.ledger),
                            );
                            let mut busy_db = WalletDb::from_connection(
                                &mut busy_conn,
                                test_network(),
                                test_clock(),
                                TestRng::seed_from_u64(41),
                            );
                            let mut pczt = build_pczt_for_coins(
                                &[coin],
                                self.target_height(),
                                *dest_tag,
                                None,
                                None,
                                None,
                                None,
                            )
                            .unwrap();
                            let lock_tx = self
                                .admin
                                .transaction_with_behavior(rusqlite::TransactionBehavior::Exclusive)
                                .unwrap();
                            let res = pczt.sign_bonsai(&fix.funding_txs, |req| {
                                busy_db
                                    .sign_pq_transparent_input(&mut busy_signer, req)
                                    .map(Some)
                            });
                            drop(lock_tx);
                            assert!(
                                matches!(
                                    res,
                                    Err(BonsaiSigningError::Signing(SignerError::Signer(
                                        PqSigningError::Wallet(_)
                                    )))
                                ),
                                "SQLITE_BUSY contention must fail with Wallet error, got {res:?}"
                            );
                            assert_eq!(busy_signer.calls.len(), 0);
                            assert_eq!(
                                self.ledger.lock().unwrap().total_exports(),
                                exports_before,
                                "CHARGE-BEFORE-EXPORT VIOLATION: SQLITE_BUSY leaked signature bytes!"
                            );
                            assert_eq!(read_charged(&self.admin, self.account_id, k as u32), before);
                            SQLITE_FAULT_OPS.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    if trace {
                        eprintln!(
                            "[wallet_budget_real trace] step={step} ReserveSingle(sqlite_fault_ext={fault_ext}) k={k} db_count={} exports={}",
                            read_charged(&self.admin, self.account_id, k as u32),
                            self.ledger.lock().unwrap().total_exports()
                        );
                    }
                } else {
                match fault {
                    SingleFaultMode::ReadOnlyDb => {
                        // `budget-1`: unreadable/unwritable budget owner MUST NOT sign!
                        let mut ro_conn = Connection::open_with_flags(
                            &self.live_path,
                            OpenFlags::SQLITE_OPEN_READ_ONLY,
                        )
                        .expect("open read-only sqlite conn");
                        rusqlite::vtab::array::load_module(&ro_conn).unwrap();
                        let mut ro_db = WalletDb::from_connection(
                            &mut ro_conn,
                            test_network(),
                            test_clock(),
                            TestRng::seed_from_u64(13),
                        );
                        let mut pczt = build_pczt_for_coins(
                            &[coin],
                            self.target_height(),
                            *dest_tag,
                            None,
                            None,
                            None,
                            None,
                        )
                        .unwrap();
                        let res = pczt.sign_bonsai(&fix.funding_txs, |req| {
                            ro_db
                                .sign_pq_transparent_input(&mut self.signer, req)
                                .map(Some)
                        });
                        if before >= share {
                            assert!(
                                matches!(
                                    res,
                                    Err(BonsaiSigningError::Signing(SignerError::Signer(
                                        PqSigningError::Wallet(_)
                                            | PqSigningError::ShareExhausted { .. }
                                    )))
                                ),
                                "budget-1 violation: read-only DB at exhausted share must refuse with Wallet or ShareExhausted error, got {res:?}"
                            );
                        } else {
                            assert!(
                                matches!(
                                    res,
                                    Err(BonsaiSigningError::Signing(SignerError::Signer(
                                        PqSigningError::Wallet(_)
                                    )))
                                ),
                                "budget-1 violation: read-only DB must refuse with Wallet error, got {res:?}"
                            );
                        }
                        assert_eq!(self.signer.calls.len(), calls_before);
                        assert_eq!(
                            self.ledger.lock().unwrap().total_exports(),
                            exports_before,
                            "CHARGE-BEFORE-EXPORT VIOLATION: ReadOnlyDb leaked signature bytes!"
                        );
                        assert_eq!(read_charged(&self.admin, self.account_id, k as u32), before);
                        SINGLE_FAULTS.fetch_add(1, Ordering::Relaxed);
                    }
                    SingleFaultMode::UnknownKey => {
                        let mut pczt = build_pczt_for_coins(
                            &[&fix.unknown_coin],
                            self.target_height(),
                            *dest_tag,
                            None,
                            None,
                            None,
                            None,
                        )
                        .unwrap();
                        let res = sign_pczt(
                            &mut self.db,
                            &mut self.signer,
                            &mut pczt,
                            std::slice::from_ref(&fix.unknown_coin.tx),
                            None,
                        );
                        assert!(
                            matches!(res, Err(PqSigningError::UnknownKey)),
                            "unknown key must fail with UnknownKey, got {res:?}"
                        );
                        assert_eq!(self.signer.calls.len(), calls_before);
                        assert_eq!(
                            self.ledger.lock().unwrap().total_exports(),
                            exports_before,
                            "CHARGE-BEFORE-EXPORT VIOLATION: UnknownKey leaked signature bytes!"
                        );
                        SINGLE_FAULTS.fetch_add(1, Ordering::Relaxed);
                    }
                    SingleFaultMode::RetrySameRequestUnchanged => {
                        if before + 2 <= share {
                            let mut p1 = build_pczt_for_coins(
                                &[coin],
                                self.target_height(),
                                *dest_tag,
                                None,
                                None,
                                None,
                                None,
                            )
                            .unwrap();
                            let mut p2 = Pczt::parse(
                                &p1.serialize(),
                                &test_network(),
                                BlockHeight::from_u32(self.target_height()),
                            )
                            .unwrap();
                            self.signer.fault = SignerFault::None;
                            let (d1, s1) =
                                sign_pczt(&mut self.db, &mut self.signer, &mut p1, &fix.funding_txs, None)
                                    .unwrap();
                            let mid = read_charged(&self.admin, self.account_id, k as u32);
                            assert_eq!(mid, before + 1);
                            let (d2, s2) =
                                sign_pczt(&mut self.db, &mut self.signer, &mut p2, &fix.funding_txs, None)
                                    .unwrap();
                            assert_eq!(d1, d2);
                            assert_eq!(s1, s2);
                            let after = read_charged(&self.admin, self.account_id, k as u32);
                            let calls_delta = self.signer.calls.len() - calls_before;
                            // Count must NEVER undercount signer calls!
                            assert_eq!(after - before, calls_delta as u64);
                            if calls_delta == 2 {
                                if defer_known_bugs() {
                                    DEFERRED_NO_SIGN_REPLY_CACHE.fetch_add(1, Ordering::Relaxed);
                                } else {
                                    panic!(
                                        "zips#45 budget-3 gap in wl#469@cd9209b6: \
                                         WalletDb::sign_pq_transparent_input does not cache completed \
                                         signing replies by (pk, M); retrying identical (pk, M) burned \
                                         a 2nd signing unit and called signer twice (count {before} -> {after})."
                                    );
                                }
                            }
                            SINGLE_SIGNS.fetch_add(2, Ordering::Relaxed);
                        }
                    }
                    SingleFaultMode::Normal
                    | SingleFaultMode::SignerErr
                    | SingleFaultMode::EmptyReply
                    | SingleFaultMode::ExtraReply => {
                        let mut pczt = build_pczt_for_coins(
                            &[coin],
                            self.target_height(),
                            *dest_tag,
                            None,
                            None,
                            None,
                            None,
                        )
                        .unwrap();
                        self.signer.fault = match fault {
                            SingleFaultMode::Normal => SignerFault::None,
                            SingleFaultMode::SignerErr => SignerFault::ReturnError,
                            SingleFaultMode::EmptyReply => SignerFault::ReturnEmpty,
                            SingleFaultMode::ExtraReply => SignerFault::ReturnDuplicateTwo,
                            _ => unreachable!(),
                        };
                        let res = sign_pczt(
                            &mut self.db,
                            &mut self.signer,
                            &mut pczt,
                            &fix.funding_txs,
                            None,
                        );
                        self.signer.fault = SignerFault::None;
                        let after = read_charged(&self.admin, self.account_id, k as u32);
                        if before >= share {
                            assert!(
                                matches!(
                                    res,
                                    Err(PqSigningError::ShareExhausted { charged, share: s })
                                        if charged == before && s == share
                                ),
                                "at copy share must refuse with ShareExhausted, got {res:?}"
                            );
                            assert_eq!(after, before);
                            assert_eq!(self.signer.calls.len(), calls_before);
                        } else {
                            // Charge MUST have committed BEFORE signer ran!
                            assert_eq!(after, before + 1);
                            assert_eq!(self.signer.calls.len(), calls_before + 1);
                            assert_eq!(self.signer.calls[calls_before], (k as u32, before + 1));
                            match fault {
                                SingleFaultMode::Normal => {
                                    assert!(res.is_ok());
                                    SINGLE_SIGNS.fetch_add(1, Ordering::Relaxed);
                                }
                                SingleFaultMode::SignerErr => {
                                    assert!(matches!(res, Err(PqSigningError::Signer(_))));
                                    SINGLE_FAULTS.fetch_add(1, Ordering::Relaxed);
                                }
                                SingleFaultMode::EmptyReply => {
                                    assert!(matches!(res, Err(PqSigningError::SignatureCount(0))));
                                    SINGLE_FAULTS.fetch_add(1, Ordering::Relaxed);
                                }
                                SingleFaultMode::ExtraReply => {
                                    assert!(matches!(res, Err(PqSigningError::SignatureCount(2))));
                                    SINGLE_FAULTS.fetch_add(1, Ordering::Relaxed);
                                }
                                _ => unreachable!(),
                            }
                        }
                    }
                }
                if trace {
                    eprintln!(
                        "[wallet_budget_real trace] step={step} ReserveSingle k={k} fault={fault:?} db_count={} signer_calls={} exports={}",
                        read_charged(&self.admin, self.account_id, k as u32),
                        self.signer.calls.len(),
                        self.ledger.lock().unwrap().total_exports()
                    );
                }
                }
            }
            WalletBudgetOp::ReserveBatch { kind, dest_tag } => {
                BATCH_OPS.fetch_add(1, Ordering::Relaxed);
                match kind {
                    BatchKind::TwoKeysBothHaveBudget => {
                        let c0 = read_charged(&self.admin, self.account_id, 0);
                        let c1 = read_charged(&self.admin, self.account_id, 1);
                        if c0 < share && c1 < share {
                            let mut pczt = build_pczt_for_coins(
                                &[&fix.coins[0], &fix.coins[2]],
                                self.target_height(),
                                *dest_tag,
                                None,
                                None,
                                None,
                                None,
                            )
                            .unwrap();
                            let calls_before = self.signer.calls.len();
                            self.signer.fault = SignerFault::None;
                            let res = sign_pczt(
                                &mut self.db,
                                &mut self.signer,
                                &mut pczt,
                                &fix.funding_txs,
                                None,
                            );
                            assert!(res.is_ok());
                            assert_eq!(self.signer.calls.len(), calls_before + 2);
                            assert_eq!(self.signer.calls[calls_before], (0, c0 + 1));
                            assert_eq!(self.signer.calls[calls_before + 1], (1, c1 + 1));
                            assert_eq!(read_charged(&self.admin, self.account_id, 0), c0 + 1);
                            assert_eq!(read_charged(&self.admin, self.account_id, 1), c1 + 1);
                        }
                    }
                    BatchKind::TwoKeysSecondExhausted => {
                        // Set key 1 to copy_share while key 0 still has budget -> batch CANNOT complete!
                        let c0 = read_charged(&self.admin, self.account_id, 0);
                        if c0 < share {
                            set_charged(&self.admin, self.account_id, 1, share);
                            self.expected_charged[1] = share;
                            let mut pczt = build_pczt_for_coins(
                                &[&fix.coins[0], &fix.coins[2]],
                                self.target_height(),
                                *dest_tag,
                                None,
                                None,
                                None,
                                None,
                            )
                            .unwrap();
                            let calls_before = self.signer.calls.len();
                            self.signer.fault = SignerFault::None;
                            let res = sign_pczt(
                                &mut self.db,
                                &mut self.signer,
                                &mut pczt,
                                &fix.funding_txs,
                                None,
                            );
                            assert!(matches!(
                                res,
                                Err(PqSigningError::ShareExhausted { charged, share: s })
                                    if charged == share && s == share
                            ));
                            // Key 1 MUST NOT be called or incremented!
                            assert_eq!(read_charged(&self.admin, self.account_id, 1), share);
                            let partial_sigs = pczt
                                .pq_transparent()
                                .inputs()
                                .iter()
                                .filter(|i| i.signature().is_some())
                                .count();
                            let c0_after = read_charged(&self.admin, self.account_id, 0);
                            if partial_sigs > 0 || c0_after > c0 {
                                // Every partial signature that DID run must still have committed BEFORE signing!
                                assert_eq!(c0_after, c0 + 1);
                                assert_eq!(self.signer.calls.len(), calls_before + 1);
                                assert_eq!(self.signer.calls[calls_before], (0, c0 + 1));
                                if defer_known_bugs() {
                                    DEFERRED_BATCH_PARTIAL.fetch_add(1, Ordering::Relaxed);
                                } else {
                                    panic!(
                                        "zips#45 budget-7 gap in wl#469@cd9209b6: \
                                         failed 2-input batch (key 1 already ShareExhausted={share}) \
                                         left {partial_sigs} partial signature(s) in PCZT and burned 1 \
                                         signing unit on key 0 ({c0} -> {c0_after}) because WalletDb \
                                         lacks an atomic all-or-nothing batch reservation API."
                                    );
                                }
                            }
                        }
                    }
                    BatchKind::SameKeyTwoInputsOneLeft => {
                        // Two coins on key 2? Use key 0's two coins (coins[0] & coins[1]) with 1 unit left!
                        let c0 = read_charged(&self.admin, self.account_id, 0);
                        if c0 < share {
                            set_charged(&self.admin, self.account_id, 0, share - 1);
                            self.expected_charged[0] = share - 1;
                            let mut pczt = build_pczt_for_coins(
                                &[&fix.coins[0], &fix.coins[1]],
                                self.target_height(),
                                *dest_tag,
                                None,
                                None,
                                None,
                                None,
                            )
                            .unwrap();
                            let calls_before = self.signer.calls.len();
                            let res = sign_pczt(
                                &mut self.db,
                                &mut self.signer,
                                &mut pczt,
                                &fix.funding_txs,
                                None,
                            );
                            assert!(matches!(
                                res,
                                Err(PqSigningError::ShareExhausted { charged, share: s })
                                    if charged == share && s == share
                            ));
                            let partial_sigs = pczt
                                .pq_transparent()
                                .inputs()
                                .iter()
                                .filter(|i| i.signature().is_some())
                                .count();
                            assert_eq!(read_charged(&self.admin, self.account_id, 0), share);
                            if partial_sigs > 0 {
                                assert_eq!(self.signer.calls.len(), calls_before + 1);
                                assert_eq!(self.signer.calls[calls_before], (0, share));
                                if defer_known_bugs() {
                                    DEFERRED_BATCH_PARTIAL.fetch_add(1, Ordering::Relaxed);
                                } else {
                                    panic!(
                                        "zips#45 budget-7 gap in wl#469@cd9209b6: \
                                         2-input batch on key 0 with only 1 unit left ({}) left \
                                         {partial_sigs} partial signature and exhausted key 0 without \
                                         atomic pre-check.",
                                        share - 1
                                    );
                                }
                            }
                        }
                    }
                    BatchKind::TwoKeysSecondSignerFails => {
                        let c2 = read_charged(&self.admin, self.account_id, 2);
                        let c3 = read_charged(&self.admin, self.account_id, 3);
                        if c2 + 1 <= share && c3 + 2 <= share {
                            let mut pczt = build_pczt_for_coins(
                                &[&fix.coins[3], &fix.coins[4]],
                                self.target_height(),
                                *dest_tag,
                                None,
                                None,
                                None,
                                None,
                            )
                            .unwrap();
                            let calls_before = self.signer.calls.len();
                            let exports_before = self.ledger.lock().unwrap().total_exports();
                            self.signer.fault = SignerFault::FailOnCallNumber(calls_before + 2);
                            let res = sign_pczt(
                                &mut self.db,
                                &mut self.signer,
                                &mut pczt,
                                &fix.funding_txs,
                                None,
                            );
                            self.signer.fault = SignerFault::None;
                            assert!(matches!(res, Err(PqSigningError::Signer(_))));
                            // Both keys committed BEFORE their signer calls and keep their charges!
                            assert_eq!(self.signer.calls.len(), calls_before + 2);
                            assert_eq!(self.signer.calls[calls_before], (2, c2 + 1));
                            assert_eq!(self.signer.calls[calls_before + 1], (3, c3 + 1));
                            assert_eq!(read_charged(&self.admin, self.account_id, 2), c2 + 1);
                            assert_eq!(read_charged(&self.admin, self.account_id, 3), c3 + 1);
                            // Exact Host-Exposed Signature Ledger: input 0's signature left the
                            // signer and sits in `pczt` even though input 1 failed!
                            let exposed_in0 = pczt.pq_transparent().inputs()[0]
                                .signature()
                                .expect("aborted batch left input 0 signature exposed in PCZT")
                                .to_vec();
                            assert!(pczt.pq_transparent().inputs()[1].signature().is_none());
                            assert_eq!(
                                self.ledger.lock().unwrap().total_exports(),
                                exports_before + 1
                            );
                            // Retrying the SAME partially-signed PCZT MUST skip input 0 (0 new
                            // charges / 0 new calls on key 2) and finish ONLY input 1 (key 3)!
                            let calls_before_retry = self.signer.calls.len();
                            sign_pczt(
                                &mut self.db,
                                &mut self.signer,
                                &mut pczt,
                                &fix.funding_txs,
                                None,
                            )
                            .expect("retry of partially-signed PCZT must complete cleanly");
                            assert_eq!(self.signer.calls.len(), calls_before_retry + 1);
                            assert_eq!(self.signer.calls[calls_before_retry], (3, c3 + 2));
                            assert_eq!(read_charged(&self.admin, self.account_id, 2), c2 + 1);
                            assert_eq!(read_charged(&self.admin, self.account_id, 3), c3 + 2);
                            assert_eq!(
                                pczt.pq_transparent().inputs()[0].signature().unwrap(),
                                exposed_in0.as_slice(),
                                "retry altered already-exposed signature on input 0!"
                            );
                        }
                    }
                }
                if trace {
                    eprintln!(
                        "[wallet_budget_real trace] step={step} ReserveBatch kind={kind:?} counts={:?} signer_calls={}",
                        &read_all_charged(&self.admin, self.account_id)[..NUM_FUNDED_KEYS],
                        self.signer.calls.len()
                    );
                }
            }
            WalletBudgetOp::MutateOrCancelPayment {
                kind,
                dest_a,
                dest_b,
            } => {
                CANCEL_MUTATE_OPS.fetch_add(1, Ordering::Relaxed);
                let before_all = read_all_charged(&self.admin, self.account_id);
                let tip = self.ensure_free_coins();
                match kind {
                    PaymentMutationKind::CancelAfterSign => {
                        let (pid, quote) = self
                            .db
                            .propose_pq_transparent_spend(
                                self.account_uuid,
                                &tip,
                                vec![],
                                &Destination::Legacy {
                                    network: test_network().network_type(),
                                    address: TransparentAddress::PublicKeyHash([*dest_a; 20]),
                                },
                                PaymentAmount::Max,
                                one_confirmation(),
                                &FeeRule::standard(),
                            )
                            .unwrap();
                        let mut pczt = quote.pczt;
                        let _ = sign_pczt(
                            &mut self.db,
                            &mut self.signer,
                            &mut pczt,
                            &fix.funding_txs,
                            Some(&fix.keys[2].public_key),
                        );
                        // Cancel unsigned payment (reply lost/discarded) -> count MUST NOT drop!
                        assert!(self.db.cancel_pq_transparent_payment(pid).unwrap());
                        let after_all = read_all_charged(&self.admin, self.account_id);
                        for k in 0..PQ_KEY_WINDOW as usize {
                            assert!(after_all[k] >= before_all[k]);
                        }
                    }
                    PaymentMutationKind::ReviseDestination => {
                        let c2 = read_charged(&self.admin, self.account_id, 2);
                        if c2 + 2 <= share {
                            let dest1 = *dest_a;
                            let dest2 = if *dest_b == dest1 {
                                dest1.wrapping_add(1)
                            } else {
                                *dest_b
                            };
                            let (p1, q1) = self
                                .db
                                .propose_pq_transparent_spend(
                                    self.account_uuid,
                                    &tip,
                                    vec![],
                                    &Destination::Legacy {
                                        network: test_network().network_type(),
                                        address: TransparentAddress::PublicKeyHash([dest1; 20]),
                                    },
                                    PaymentAmount::Max,
                                    one_confirmation(),
                                    &FeeRule::standard(),
                                )
                                .unwrap();
                            let mut pczt1 = q1.pczt;
                            let (d1, _) = sign_pczt(
                                &mut self.db,
                                &mut self.signer,
                                &mut pczt1,
                                &fix.funding_txs,
                                Some(&fix.keys[2].public_key),
                            )
                            .unwrap();
                            assert!(self.db.cancel_pq_transparent_payment(p1).unwrap());
                            assert_eq!(read_charged(&self.admin, self.account_id, 2), c2 + 1);

                            let (p2, q2) = self
                                .db
                                .propose_pq_transparent_spend(
                                    self.account_uuid,
                                    &tip,
                                    vec![],
                                    &Destination::Legacy {
                                        network: test_network().network_type(),
                                        address: TransparentAddress::PublicKeyHash([dest2; 20]),
                                    },
                                    PaymentAmount::Max,
                                    one_confirmation(),
                                    &FeeRule::standard(),
                                )
                                .unwrap();
                            let mut pczt2 = q2.pczt;
                            let (d2, _) = sign_pczt(
                                &mut self.db,
                                &mut self.signer,
                                &mut pczt2,
                                &fix.funding_txs,
                                Some(&fix.keys[2].public_key),
                            )
                            .unwrap();
                            assert_ne!(d1, d2);
                            assert_eq!(read_charged(&self.admin, self.account_id, 2), c2 + 2);
                            assert!(self.db.cancel_pq_transparent_payment(p2).unwrap());
                            assert_eq!(read_charged(&self.admin, self.account_id, 2), c2 + 2);
                        }
                    }
                    PaymentMutationKind::PartialApproveReopen => {
                        let c2 = read_charged(&self.admin, self.account_id, 2);
                        let c3 = read_charged(&self.admin, self.account_id, 3);
                        if c2 < share && c3 < share {
                            let mut pczt = build_pczt_for_coins(
                                &[&fix.coins[3], &fix.coins[4]],
                                self.target_height(),
                                *dest_a,
                                None,
                                None,
                                None,
                                None,
                            )
                            .unwrap();
                            let pid = self
                                .db
                                .reserve_pq_transparent_payment(self.account_uuid, &pczt)
                                .unwrap();
                            // Sign only key 2; storing partial reply MUST fail!
                            sign_pczt(
                                &mut self.db,
                                &mut self.signer,
                                &mut pczt,
                                &fix.funding_txs,
                                Some(&fix.keys[2].public_key),
                            )
                            .unwrap();
                            let partial_bytes = pczt.serialize();
                            assert!(
                                self.db
                                    .store_signed_pq_transparent_payment(
                                        pid,
                                        &partial_bytes,
                                        &fix.funding_txs
                                    )
                                    .is_err()
                            );
                            // Reopen DB -> key 2 kept its charge, key 3 still untouched!
                            self.reopen(fix);
                            assert_eq!(read_charged(&self.admin, self.account_id, 2), c2 + 1);
                            assert_eq!(read_charged(&self.admin, self.account_id, 3), c3);
                            // Finish signing key 3 and store!
                            let mut pczt_re = Pczt::parse(
                                &partial_bytes,
                                &test_network(),
                                BlockHeight::from_u32(self.target_height()),
                            )
                            .unwrap();
                            sign_pczt(
                                &mut self.db,
                                &mut self.signer,
                                &mut pczt_re,
                                &fix.funding_txs,
                                Some(&fix.keys[3].public_key),
                            )
                            .unwrap();
                            self.db
                                .store_signed_pq_transparent_payment(
                                    pid,
                                    &pczt_re.serialize(),
                                    &fix.funding_txs,
                                )
                                .unwrap();
                            assert_eq!(read_charged(&self.admin, self.account_id, 2), c2 + 1);
                            assert_eq!(read_charged(&self.admin, self.account_id, 3), c3 + 1);
                        }
                    }
                    PaymentMutationKind::ExpirePastRewindWindow => {
                        let c3 = read_charged(&self.admin, self.account_id, 3);
                        if c3 + 2 <= share {
                            let mut pczt = build_pczt_for_coins(
                                &[&fix.coins[4]],
                                self.target_height(),
                                *dest_a,
                                None,
                                None,
                                None,
                                None,
                            )
                            .unwrap();
                            let expiry = u32::from(pczt.expiry_height());
                            let pid = self
                                .db
                                .reserve_pq_transparent_payment(self.account_uuid, &pczt)
                                .unwrap();
                            sign_pczt(
                                &mut self.db,
                                &mut self.signer,
                                &mut pczt,
                                &fix.funding_txs,
                                None,
                            )
                            .unwrap();
                            self.db
                                .store_signed_pq_transparent_payment(
                                    pid,
                                    &pczt.serialize(),
                                    &fix.funding_txs,
                                )
                                .unwrap();
                            // Signed payment cannot be cancelled!
                            assert!(!self.db.cancel_pq_transparent_payment(pid).unwrap());
                            // Simulate server reporting "not mined" + chain advancing past expiry + rewind window!
                            self.advance_tip_and_scan(
                                expiry + PQ_TRANSPARENT_SETTLEMENT_DEPTH as u32 + 5,
                            );
                            let mut pczt2 = build_pczt_for_coins(
                                &[&fix.coins[4]],
                                self.target_height(),
                                dest_b.wrapping_add(1),
                                None,
                                None,
                                None,
                                None,
                            )
                            .unwrap();
                            let pid2 = self
                                .db
                                .reserve_pq_transparent_payment(self.account_uuid, &pczt2)
                                .unwrap();
                            assert_ne!(pid2, pid);
                            // Old expired proposal was purged, yet count stayed at c3 + 1!
                            assert_eq!(read_charged(&self.admin, self.account_id, 3), c3 + 1);
                            sign_pczt(
                                &mut self.db,
                                &mut self.signer,
                                &mut pczt2,
                                &fix.funding_txs,
                                None,
                            )
                            .unwrap();
                            assert_eq!(read_charged(&self.admin, self.account_id, 3), c3 + 2);
                            assert!(self.db.cancel_pq_transparent_payment(pid2).unwrap());
                            assert_eq!(read_charged(&self.admin, self.account_id, 3), c3 + 2);
                        }
                    }
                    PaymentMutationKind::DeleteAccountReimportSameDb => {
                        // Ensure key 3 has at least 1 signature charged before testing delete_account + reimport!
                        let mut c3 = read_charged(&self.admin, self.account_id, 3);
                        if c3 == 0 {
                            let mut pczt = build_pczt_for_coins(
                                &[&fix.coins[4]],
                                self.target_height(),
                                *dest_a,
                                None,
                                None,
                                None,
                                None,
                            )
                            .unwrap();
                            sign_pczt(
                                &mut self.db,
                                &mut self.signer,
                                &mut pczt,
                                &fix.funding_txs,
                                None,
                            )
                            .unwrap();
                            c3 = read_charged(&self.admin, self.account_id, 3);
                            self.expected_charged[3] = c3;
                        }
                        assert!(c3 >= 1);
                        self.db.delete_account(self.account_uuid).unwrap();
                        let (new_acct, _) = self
                            .db
                            .import_account_hd(
                                "ReimportedSameDb",
                                &fix.seed,
                                AccountId::ZERO,
                                &test_birthday(),
                                None,
                            )
                            .unwrap();
                        let new_uuid = new_acct.id();
                        self.db
                            .provision_pq_transparent_keys(
                                new_uuid,
                                &mut self.signer,
                                PqKeyIndex::ZERO..PqKeyIndex::new(PQ_KEY_WINDOW).unwrap(),
                            )
                            .unwrap();
                        let new_id: i64 = self
                            .admin
                            .query_row(
                                "SELECT id FROM accounts ORDER BY id DESC LIMIT 1",
                                [],
                                |r| r.get(0),
                            )
                            .unwrap();
                        let c3_after = read_charged(&self.admin, new_id, 3);
                        if c3_after < c3 {
                            if defer_known_bugs() {
                                DEFERRED_DELETE_ACCOUNT_WIPE.fetch_add(1, Ordering::Relaxed);
                                self.account_uuid = new_uuid;
                                self.account_id = new_id;
                                self.copy_id = self.alloc_copy_id();
                                self.signer = ObservedRealSigner::new(
                                    fix,
                                    &self.live_path,
                                    self.account_id,
                                    self.copy_id,
                                    Arc::clone(&self.ledger),
                                );
                                for c in &fix.coins {
                                    insert_coin(
                                        &self.admin,
                                        self.account_id,
                                        c,
                                        INITIAL_TIP,
                                        false,
                                    );
                                }
                                mark_scanned(&self.admin, self.account_id, self.tip_height);
                                self.expected_charged =
                                    read_all_charged(&self.admin, self.account_id);
                            } else {
                                panic!(
                                    "REAL BUG in wl#469@cd9209b6 (violates zips#45 budget-2/budget-8 \
                                     and budget.rs:23 'no code path lowers it'): \
                                     WalletDb::delete_account + import_account_hd + provision_pq_transparent_keys \
                                     on the SAME SQLite database WIPED pq_transparent_keys.signatures_charged \
                                     on key 3 from {c3} down to {c3_after}!"
                                );
                            }
                        } else {
                            self.account_uuid = new_uuid;
                            self.account_id = new_id;
                            self.signer = ObservedRealSigner::new(
                                fix,
                                &self.live_path,
                                self.account_id,
                                self.copy_id,
                                Arc::clone(&self.ledger),
                            );
                        }
                    }
                }
                if trace {
                    eprintln!(
                        "[wallet_budget_real trace] step={step} MutateOrCancelPayment kind={kind:?} counts={:?} signer_calls={}",
                        &read_all_charged(&self.admin, self.account_id)[..NUM_FUNDED_KEYS],
                        self.signer.calls.len()
                    );
                }
            }
            WalletBudgetOp::StoreSignedPaymentAgain {
                reopen_between,
                dest_tag,
            } => {
                // `budget-4`: idempotent re-store triggers 0 signer calls and 0 count delta,
                // preserving byte-identical `signed_tx`!
                let c2 = read_charged(&self.admin, self.account_id, 2);
                if c2 < share {
                    self.ensure_free_coins();
                    let mut pczt = build_pczt_for_coins(
                        &[&fix.coins[3]],
                        self.target_height(),
                        *dest_tag,
                        None,
                        None,
                        None,
                        None,
                    )
                    .unwrap();
                    let unsigned_bytes = pczt.serialize();
                    let pid = self
                        .db
                        .reserve_pq_transparent_payment(self.account_uuid, &pczt)
                        .unwrap();
                    sign_pczt(&mut self.db, &mut self.signer, &mut pczt, &fix.funding_txs, None)
                        .unwrap();
                    let signed_bytes = pczt.serialize();
                    let charged_after_sign = read_charged(&self.admin, self.account_id, 2);
                    assert_eq!(charged_after_sign, c2 + 1);

                    // Empty funding MUST fail!
                    assert!(
                        self.db
                            .store_signed_pq_transparent_payment(pid, &signed_bytes, &[])
                            .is_err()
                    );
                    self.db
                        .store_signed_pq_transparent_payment(pid, &signed_bytes, &fix.funding_txs)
                        .unwrap();
                    let tx_bytes_1: Vec<u8> = self
                        .admin
                        .query_row(
                            "SELECT signed_tx FROM pq_transparent_proposals WHERE id = ?1",
                            [pid],
                            |r| r.get(0),
                        )
                        .unwrap();

                    if *reopen_between {
                        self.reopen(fix);
                    }
                    let calls_before_retry = self.signer.calls.len();
                    // Unsigned envelope MUST still fail!
                    assert!(
                        self.db
                            .store_signed_pq_transparent_payment(
                                pid,
                                &unsigned_bytes,
                                &fix.funding_txs
                            )
                            .is_err()
                    );
                    // Idempotent re-store succeeds with 0 signer calls & 0 count delta!
                    self.db
                        .store_signed_pq_transparent_payment(pid, &signed_bytes, &fix.funding_txs)
                        .unwrap();
                    let tx_bytes_2: Vec<u8> = self
                        .admin
                        .query_row(
                            "SELECT signed_tx FROM pq_transparent_proposals WHERE id = ?1",
                            [pid],
                            |r| r.get(0),
                        )
                        .unwrap();
                    assert_eq!(tx_bytes_1, tx_bytes_2, "budget-4 violation: signed_tx drifted!");
                    assert_eq!(self.signer.calls.len(), calls_before_retry);
                    assert_eq!(
                        read_charged(&self.admin, self.account_id, 2),
                        charged_after_sign
                    );
                    STORE_RETRY_OPS.fetch_add(1, Ordering::Relaxed);
                }
                if trace {
                    eprintln!(
                        "[wallet_budget_real trace] step={step} StoreSignedPaymentAgain reopen={reopen_between} k2_count={} signer_calls={}",
                        read_charged(&self.admin, self.account_id, 2),
                        self.signer.calls.len()
                    );
                }
            }
            WalletBudgetOp::ReopenWithDb => {
                // `budget-8`: DB-preserving reopen keeps exact stored count for every key!
                self.reopen(fix);
                REOPEN_OPS.fetch_add(1, Ordering::Relaxed);
                if trace {
                    eprintln!(
                        "[wallet_budget_real trace] step={step} ReopenWithDb counts={:?} signer_calls={}",
                        &read_all_charged(&self.admin, self.account_id)[..NUM_FUNDED_KEYS],
                        self.signer.calls.len()
                    );
                }
            }
            WalletBudgetOp::RestoreSeedFreshDb {
                prior_spends,
                exhaust_original_first,
            } => {
                // `budget-8` & `budget-12`: fresh seed restore starts at 0 with full copy share
                // even when chain shows `k` prior spends by earlier copies!
                let orig_before = read_charged(&self.admin, self.account_id, 0);
                if *exhaust_original_first && orig_before < share {
                    set_charged(&self.admin, self.account_id, 0, share);
                    self.expected_charged[0] = share;
                    let mut pczt = build_pczt_for_coins(
                        &[&fix.coins[0]],
                        self.target_height(),
                        0x55,
                        None,
                        None,
                        None,
                        None,
                    )
                    .unwrap();
                    let calls_before = self.signer.calls.len();
                    let res = sign_pczt(
                        &mut self.db,
                        &mut self.signer,
                        &mut pczt,
                        &fix.funding_txs,
                        None,
                    );
                    assert!(matches!(res, Err(PqSigningError::ShareExhausted { .. })));
                    assert_eq!(self.signer.calls.len(), calls_before);
                }
                let orig_locked_count = read_charged(&self.admin, self.account_id, 0);

                // Clone fresh seed-only restored DB (no previous DB state!)
                clone_template_to_file(&fix.restored_template, &self.restored_path);
                let mut rest_db = open_wallet(&self.restored_path);
                let rest_admin = Connection::open(&self.restored_path).unwrap();
                let rest_acct_id: i64 = rest_admin
                    .query_row("SELECT id FROM accounts LIMIT 1", [], |r| r.get(0))
                    .unwrap();
                // Inject `k` prior on-chain spent coins on key 0!
                let k_spends = 1 + (*prior_spends % 4);
                for s in 0..k_spends {
                    let spent_coin = build_funding_coin(
                        0,
                        fix.keys[0].public_key,
                        fix.commitments[0],
                        2_000_000 + u64::from(s) * 100_000,
                        0xa0u8.wrapping_add(s),
                        BlockHeight::from_u32(INITIAL_TIP),
                    );
                    insert_coin(&rest_admin, rest_acct_id, &spent_coin, INITIAL_TIP, true);
                }
                mark_scanned(&rest_admin, rest_acct_id, INITIAL_TIP);
                // `budget-8`: fresh copy MUST start at 0 (NOT k_spends)!
                assert_eq!(
                    read_charged(&rest_admin, rest_acct_id, 0),
                    0,
                    "budget-8 violation: fresh restored copy did not start at 0!"
                );
                let rest_copy_id = self.alloc_copy_id();
                let mut rest_signer = ObservedRealSigner::new(
                    fix,
                    &self.restored_path,
                    rest_acct_id,
                    rest_copy_id,
                    Arc::clone(&self.ledger),
                );
                let mut pczt = build_pczt_for_coins(
                    &[&fix.coins[0]],
                    INITIAL_TIP + 1,
                    0x66,
                    None,
                    None,
                    None,
                    None,
                )
                .unwrap();
                sign_pczt(&mut rest_db, &mut rest_signer, &mut pczt, &fix.funding_txs, None)
                    .expect("fresh restored copy must sign with its own fresh copy share");
                assert_eq!(rest_signer.calls, vec![(0, 1)]);
                assert_eq!(read_charged(&rest_admin, rest_acct_id, 0), 1);
                // Original copy's count MUST remain untouched!
                assert_eq!(
                    read_charged(&self.admin, self.account_id, 0),
                    orig_locked_count
                );
                FRESH_RESTORE_OPS.fetch_add(1, Ordering::Relaxed);

                // Multi-copy fleet budget conservation (`16 * copy_share <= budget`), triggered
                // via unused high bits `prior_spends >> 2` (preserving `seed_05` where `prior_spends == 3`)!
                let mc_selector = *prior_spends >> 2;
                if mc_selector != 0 {
                    // Verify global profile conservation bounds:
                    assert!(
                        PQ_SHARES_PER_BUDGET * PqProfile::Regular.copy_share()
                            <= PqProfile::Regular.signing_budget()
                    );
                    assert!(
                        PQ_SHARES_PER_BUDGET * PqProfile::HighVolume.copy_share()
                            <= PqProfile::HighVolume.signing_budget()
                    );
                    let n_copies = 2 + (mc_selector as usize % 3); // 2..=4 real independent DB copies
                    let shared_pczt_bytes = build_pczt_for_coins(
                        &[&fix.coins[0]],
                        INITIAL_TIP + 1,
                        0x70u8.wrapping_add(mc_selector),
                        None,
                        None,
                        None,
                        None,
                    )
                    .unwrap()
                    .serialize();
                    let mut shared_sig_ref: Option<Vec<u8>> = None;
                    let mut sum_charged_fleet: u64 = 0;
                    let mut sum_distinct_fleet: u64 = 0;
                    for ci in 0..n_copies {
                        let copy_path = scratch_dir().join(format!("fleet_copy_{ci}.sqlite"));
                        for suffix in ["", "-wal", "-shm"] {
                            let _ = std::fs::remove_file(format!("{}{}", copy_path.display(), suffix));
                        }
                        clone_template_to_file(&fix.restored_template, &copy_path);
                        let mut cdb = open_wallet(&copy_path);
                        let cadmin = Connection::open(&copy_path).unwrap();
                        let cacct_id: i64 = cadmin
                            .query_row("SELECT id FROM accounts LIMIT 1", [], |r| r.get(0))
                            .unwrap();
                        let cid = self.alloc_copy_id();
                        let mut csigner = ObservedRealSigner::new(
                            fix,
                            &copy_path,
                            cacct_id,
                            cid,
                            Arc::clone(&self.ledger),
                        );
                        // 1. Every copy signs the SAME `(pk, M_shared)` -> MUST emit byte-identical sigs!
                        let mut p_shared = Pczt::parse(
                            &shared_pczt_bytes,
                            &test_network(),
                            BlockHeight::from_u32(INITIAL_TIP + 1),
                        )
                        .unwrap();
                        let (d_sh, s_sh) =
                            sign_pczt(&mut cdb, &mut csigner, &mut p_shared, &fix.funding_txs, None)
                                .unwrap();
                        if let Some(ref expected_sig) = shared_sig_ref {
                            assert_eq!(
                                &s_sh[0], expected_sig,
                                "MULTI-COPY VIOLATION: copy {ci} emitted different bytes for identical (pk, M)!"
                            );
                        } else {
                            shared_sig_ref = Some(s_sh[0].clone());
                        }
                        // Verify ledger recorded the exact exposed sig bytes for `(pk, framed_M)`
                        let ctx = transparent::pq::output::signing_context(
                            test_network().network_type(),
                            ParameterSet::Bonsai,
                        );
                        self.ledger.lock().unwrap().verify_exposed_sig(
                            fix.keys[0].public_key,
                            &frame_pq_message(ctx, &d_sh[0]),
                            &s_sh[0],
                        );
                        // 2. Each copy signs its own distinct `(pk, M_ci)` -> charges +1 before signing!
                        let mut p_uniq = build_pczt_for_coins(
                            &[&fix.coins[0]],
                            INITIAL_TIP + 1,
                            0x90u8.wrapping_add(ci as u8).wrapping_add(mc_selector),
                            None,
                            None,
                            None,
                            None,
                        )
                        .unwrap();
                        let (_d_u, _s_u) =
                            sign_pczt(&mut cdb, &mut csigner, &mut p_uniq, &fix.funding_txs, None)
                                .unwrap();
                        assert_eq!(read_charged(&cadmin, cacct_id, 0), 2);
                        // 3. Advance copy to `copy_share` and verify strict refusal with 0 new exports!
                        set_charged(&cadmin, cacct_id, 0, share);
                        let exp_pre = self.ledger.lock().unwrap().total_exports();
                        let mut p_over = build_pczt_for_coins(
                            &[&fix.coins[0]],
                            INITIAL_TIP + 1,
                            0xb0u8.wrapping_add(ci as u8),
                            None,
                            None,
                            None,
                            None,
                        )
                        .unwrap();
                        let over_res =
                            sign_pczt(&mut cdb, &mut csigner, &mut p_over, &fix.funding_txs, None);
                        assert!(matches!(
                            over_res,
                            Err(PqSigningError::ShareExhausted { charged, share: s })
                                if charged == share && s == share
                        ));
                        assert_eq!(self.ledger.lock().unwrap().total_exports(), exp_pre);
                        sum_charged_fleet += share;
                        sum_distinct_fleet += self.ledger.lock().unwrap().distinct_for_copy(cid, 0);
                        drop(cdb);
                        drop(csigner);
                        drop(cadmin);
                        for suffix in ["", "-wal", "-shm"] {
                            let _ = std::fs::remove_file(format!("{}{}", copy_path.display(), suffix));
                        }
                    }
                    assert!(
                        sum_distinct_fleet <= sum_charged_fleet
                            && sum_charged_fleet <= (n_copies as u64) * share
                            && (n_copies as u64) * share <= PqProfile::Regular.signing_budget(),
                        "MULTI-COPY BUDGET CONSERVATION VIOLATION: distinct={sum_distinct_fleet} charged={sum_charged_fleet} n={n_copies}"
                    );
                    MULTICOPY_OPS.fetch_add(1, Ordering::Relaxed);
                }
                if trace {
                    eprintln!(
                        "[wallet_budget_real trace] step={step} RestoreSeedFreshDb prior_spends={k_spends} mc={mc_selector} restored_count=1 orig_count={orig_locked_count}"
                    );
                }
            }
            WalletBudgetOp::HitCopyShareLimit {
                key_idx,
                check_high_volume_schema,
                run_race,
                dest_tag,
            } => {
                // `budget-12`: advance to `copy_share - 1` (131,071), sign once -> 131,072,
                // then request again at 131,072 and 131,073 -> MUST refuse with 0 signer calls!
                let k = (*key_idx as usize) % NUM_FUNDED_KEYS;
                let coin = if k == 0 {
                    &fix.coins[0]
                } else {
                    &fix.coins[k + 1]
                };
                let cur = read_charged(&self.admin, self.account_id, k as u32);
                if cur < share {
                    set_charged(&self.admin, self.account_id, k as u32, share - 1);
                    self.expected_charged[k] = share - 1;
                    let mut pczt = build_pczt_for_coins(
                        &[coin],
                        self.target_height(),
                        *dest_tag,
                        None,
                        None,
                        None,
                        None,
                    )
                    .unwrap();
                    let calls_before = self.signer.calls.len();
                    sign_pczt(&mut self.db, &mut self.signer, &mut pczt, &fix.funding_txs, None)
                        .expect("signing at copy_share - 1 must succeed");
                    assert_eq!(read_charged(&self.admin, self.account_id, k as u32), share);
                    assert_eq!(self.signer.calls.len(), calls_before + 1);
                    assert_eq!(self.signer.calls[calls_before], (k as u32, share));
                    self.expected_charged[k] = share;
                }
                // Now at `share` (and `share + 1`): MUST refuse with 0 signer calls!
                for probe in [share, share + 1] {
                    set_charged(&self.admin, self.account_id, k as u32, probe);
                    self.expected_charged[k] = probe;
                    let mut pczt = build_pczt_for_coins(
                        &[coin],
                        self.target_height(),
                        dest_tag.wrapping_add(1),
                        None,
                        None,
                        None,
                        None,
                    )
                    .unwrap();
                    let calls_before = self.signer.calls.len();
                    let res = sign_pczt(
                        &mut self.db,
                        &mut self.signer,
                        &mut pczt,
                        &fix.funding_txs,
                        None,
                    );
                    assert!(
                        matches!(
                            res,
                            Err(PqSigningError::ShareExhausted { charged, share: s })
                                if charged == probe && s == share
                        ),
                        "budget-12 violation: key {k} at {probe} did not refuse with ShareExhausted: {res:?}"
                    );
                    assert_eq!(self.signer.calls.len(), calls_before);
                    assert_eq!(read_charged(&self.admin, self.account_id, k as u32), probe);
                }

                // Concurrent two-handle race on last unit (`budget-5` single-copy concurrency)
                if *run_race {
                    let kr = (k + 1) % NUM_FUNDED_KEYS;
                    let race_cur = read_charged(&self.admin, self.account_id, kr as u32);
                    if race_cur < share {
                        set_charged(&self.admin, self.account_id, kr as u32, share - 1);
                        self.expected_charged[kr] = share - 1;
                        let race_coin = if kr == 0 {
                            &fix.coins[0]
                        } else {
                            &fix.coins[kr + 1]
                        };
                        let pczt_bytes = build_pczt_for_coins(
                            &[race_coin],
                            self.target_height(),
                            *dest_tag,
                            None,
                            None,
                            None,
                            None,
                        )
                        .unwrap()
                        .serialize();
                        let path = &self.live_path;
                        let acct_id = self.account_id;
                        let tgt = self.target_height();
                        let copy_id = self.copy_id;
                        let ledger_ref = &self.ledger;
                        let exports_pre_race = ledger_ref.lock().unwrap().total_exports();
                        let run_contender = |seed_u64: u64| {
                            let mut wdb = WalletDb::for_path(
                                path,
                                test_network(),
                                test_clock(),
                                TestRng::seed_from_u64(seed_u64),
                            )
                            .unwrap();
                            let mut obs = ObservedRealSigner::new(
                                fix,
                                path,
                                acct_id,
                                copy_id,
                                Arc::clone(ledger_ref),
                            );
                            let mut p =
                                Pczt::parse(&pczt_bytes, &test_network(), BlockHeight::from_u32(tgt))
                                    .unwrap();
                            let res =
                                sign_pczt(&mut wdb, &mut obs, &mut p, &fix.funding_txs, None);
                            (res.is_ok(), obs.calls.len())
                        };
                        let (r1, r2) = std::thread::scope(|scope| {
                            let t1 = scope.spawn(|| run_contender(101));
                            let t2 = scope.spawn(|| run_contender(202));
                            (t1.join().unwrap(), t2.join().unwrap())
                        });
                        // At most ONE contender may win the last unit!
                        let total_wins = usize::from(r1.0) + usize::from(r2.0);
                        let total_calls = r1.1 + r2.1;
                        let exports_post_race = ledger_ref.lock().unwrap().total_exports();
                        assert!(
                            total_wins <= 1
                                && total_calls <= 1
                                && exports_post_race - exports_pre_race <= 1,
                            "budget-5 concurrency violation: two handles both won last slot! r1={r1:?} r2={r2:?} exports_delta={}",
                            exports_post_race - exports_pre_race
                        );
                        assert!(
                            read_charged(&self.admin, self.account_id, kr as u32) <= share,
                            "budget-5 concurrency violation: count exceeded share!"
                        );
                        CONCURRENT_RACES.fetch_add(1, Ordering::Relaxed);
                    }
                }

                // Probe whether `WalletDb` schema allows storing `HighVolume` (`profile = 1`, `2^24` share)
                if *check_high_volume_schema {
                    let probe_res = self.admin.execute(
                        "UPDATE pq_transparent_key_pools SET profile = 1 WHERE account_id = ?1",
                        [self.account_id],
                    );
                    if probe_res.is_ok() {
                        // Roll back profile change if schema ever supports HighVolume
                        self.admin
                            .execute(
                                "UPDATE pq_transparent_key_pools SET profile = 0 WHERE account_id = ?1",
                                [self.account_id],
                            )
                            .unwrap();
                    } else if defer_known_bugs() {
                        DEFERRED_HIGH_VOLUME_SCHEMA.fetch_add(1, Ordering::Relaxed);
                    } else {
                        panic!(
                            "zips#45 budget-12 gap in wl#469@cd9209b6: \
                             pq_transparent_key_pools schema hardcodes CHECK(profile = 0), \
                             preventing WalletDb from storing or enforcing HighVolume (2^24) keys \
                             even though zakura-pq-keys::PqProfile::HighVolume::copy_share() == {} \
                             and budget.rs parses PqProfile::from_code(profile).",
                            PqProfile::HighVolume.copy_share()
                        );
                    }
                }

                SHARE_LIMIT_OPS.fetch_add(1, Ordering::Relaxed);
                if trace {
                    eprintln!(
                        "[wallet_budget_real trace] step={step} HitCopyShareLimit k={k} db_count={} signer_calls={}",
                        read_charged(&self.admin, self.account_id, k as u32),
                        self.signer.calls.len()
                    );
                }
            }
            WalletBudgetOp::FieldMutatedRetry { mutation, dest_tag } => {
                // `budget-11`: mutate ANY committed field (value, receiver, fee, lock time,
                // expiry, extra input) under the same payment -> MUST NOT reuse prior signature
                // or reservation!
                let c0 = read_charged(&self.admin, self.account_id, 0);
                let c1 = read_charged(&self.admin, self.account_id, 1);
                if c0 + 2 <= share && c1 < share {
                    self.ensure_free_coins();
                    let target = self.target_height();
                    let base_expiry = target + 20;
                    let mut pczt_base = build_pczt_for_coins(
                        &[&fix.coins[0]],
                        target,
                        *dest_tag,
                        None,
                        None,
                        Some(base_expiry),
                        None,
                    )
                    .unwrap();
                    let pid = self
                        .db
                        .reserve_pq_transparent_payment(self.account_uuid, &pczt_base)
                        .unwrap();
                    let (d_base, sig_base) = sign_pczt(
                        &mut self.db,
                        &mut self.signer,
                        &mut pczt_base,
                        &fix.funding_txs,
                        None,
                    )
                    .unwrap();
                    self.db
                        .store_signed_pq_transparent_payment(
                            pid,
                            &pczt_base.serialize(),
                            &fix.funding_txs,
                        )
                        .unwrap();
                    let stored_base_tx: Vec<u8> = self
                        .admin
                        .query_row(
                            "SELECT signed_tx FROM pq_transparent_proposals WHERE id = ?1",
                            [pid],
                            |r| r.get(0),
                        )
                        .unwrap();
                    let count_after_base = read_charged(&self.admin, self.account_id, 0);
                    assert_eq!(count_after_base, c0 + 1);

                    let calls_before_mut = self.signer.calls.len();
                    let mut_pczt_res = match mutation {
                        RealTxMutation::OutputValue => build_pczt_for_coins(
                            &[&fix.coins[0]],
                            target,
                            *dest_tag,
                            Some((dest_tag.wrapping_add(7), 50_000)),
                            None,
                            Some(base_expiry),
                            None,
                        ),
                        RealTxMutation::OutputReceiver => build_pczt_for_coins(
                            &[&fix.coins[0]],
                            target,
                            dest_tag.wrapping_add(1),
                            None,
                            None,
                            Some(base_expiry),
                            None,
                        ),
                        RealTxMutation::Fee => build_pczt_for_coins(
                            &[&fix.coins[0]],
                            target,
                            *dest_tag,
                            None,
                            Some(7_500),
                            Some(base_expiry),
                            None,
                        ),
                        RealTxMutation::LockTime => build_pczt_for_coins(
                            &[&fix.coins[0]],
                            target,
                            *dest_tag,
                            None,
                            None,
                            Some(base_expiry),
                            Some(42),
                        ),
                        RealTxMutation::ExpiryHeight => build_pczt_for_coins(
                            &[&fix.coins[0]],
                            target,
                            *dest_tag,
                            None,
                            None,
                            Some(base_expiry + 10),
                            None,
                        ),
                        RealTxMutation::ExtraInput => build_pczt_for_coins(
                            &[&fix.coins[0], &fix.coins[2]],
                            target,
                            *dest_tag,
                            None,
                            None,
                            Some(base_expiry),
                            None,
                        ),
                    };

                    match mutation {
                        RealTxMutation::LockTime => {
                            // v3 PCZT refuses non-zero lock time BEFORE any signing!
                            assert!(matches!(
                                mut_pczt_res,
                                Err(pczt::v3::Error::UnsupportedLockTime)
                            ));
                            assert_eq!(self.signer.calls.len(), calls_before_mut);
                            assert_eq!(
                                read_charged(&self.admin, self.account_id, 0),
                                count_after_base
                            );
                        }
                        _ => {
                            let mut pczt_mut = mut_pczt_res.unwrap();
                            let (d_mut, sig_mut) = sign_pczt(
                                &mut self.db,
                                &mut self.signer,
                                &mut pczt_mut,
                                &fix.funding_txs,
                                None,
                            )
                            .unwrap();
                            // Every committed field mutation MUST change M and reserve a NEW signing unit!
                            assert_ne!(
                                d_mut[0], d_base[0],
                                "budget-11 violation: mutation {mutation:?} did not change digest M!"
                            );
                            assert_ne!(
                                sig_mut[0], sig_base[0],
                                "budget-11 violation: mutated tx reused original signature bytes!"
                            );
                            assert_eq!(
                                read_charged(&self.admin, self.account_id, 0),
                                count_after_base + 1,
                                "budget-11 violation: mutated tx did not reserve a new unit on key 0!"
                            );
                            // Attempting to store mutated signed PCZT under SAME `pid` MUST FAIL
                            // and MUST NOT overwrite `signed_tx` or lower `signatures_charged`!
                            assert!(
                                self.db
                                    .store_signed_pq_transparent_payment(
                                        pid,
                                        &pczt_mut.serialize(),
                                        &fix.funding_txs
                                    )
                                    .is_err(),
                                "budget-11 violation: store_signed accepted mutated tx under original payment ID!"
                            );
                            let stored_after: Vec<u8> = self
                                .admin
                                .query_row(
                                    "SELECT signed_tx FROM pq_transparent_proposals WHERE id = ?1",
                                    [pid],
                                    |r| r.get(0),
                                )
                                .unwrap();
                            assert_eq!(stored_after, stored_base_tx);
                            assert_eq!(
                                read_charged(&self.admin, self.account_id, 0),
                                count_after_base + 1
                            );
                        }
                    }
                    FIELD_MUT_OPS.fetch_add(1, Ordering::Relaxed);
                }
                if trace {
                    eprintln!(
                        "[wallet_budget_real trace] step={step} FieldMutatedRetry mut={mutation:?} k0_count={} signer_calls={}",
                        read_charged(&self.admin, self.account_id, 0),
                        self.signer.calls.len()
                    );
                }
            }
            WalletBudgetOp::ExitReserveCheck {
                check_change,
                dest_tag,
            } => {
                // `budget-9`: once remaining units <= unspent coins of key, wallet MUST NOT
                // issue that key's receiver or send change to that key!
                EXIT_RESERVE_OPS.fetch_add(1, Ordering::Relaxed);
                let issued_end: u32 = self
                    .admin
                    .query_row(
                        "SELECT issued_end FROM pq_transparent_key_pools WHERE account_id = ?1",
                        [self.account_id],
                        |r| r.get(0),
                    )
                    .unwrap();
                // Find the next unpaid fresh key `target_k` (starting at max(issued_end, 4))
                let target_k = issued_end.max(NUM_FUNDED_KEYS as u32);
                if target_k < PQ_KEY_WINDOW {
                    // Exhaust `target_k` completely: remaining = 0 <= unspent (0)!
                    set_charged(&self.admin, self.account_id, target_k, share);
                    self.expected_charged[target_k as usize] = share;

                    if !*check_change {
                        // Also exhaust keys 0..target_k so no non-exhausted key is picked first,
                        // OR observe whether the issued key has remaining <= unspent!
                        if let Ok(IssuedReceiver::Fresh(addr) | IssuedReceiver::Reused(addr)) =
                            self.db.issue_pq_transparent_receiver(self.account_uuid)
                        {
                            if let Some(issued_k) =
                                fix.pq_only_addresses.iter().position(|a| a == &addr)
                            {
                                let ch = read_charged(&self.admin, self.account_id, issued_k as u32);
                                let unspent =
                                    count_unspent_coins(&self.admin, self.account_id, issued_k as u32);
                                let rem = share.saturating_sub(ch);
                                if rem <= unspent {
                                    if defer_known_bugs() {
                                        DEFERRED_EXIT_RESERVE.fetch_add(1, Ordering::Relaxed);
                                    } else {
                                        panic!(
                                            "zips#45 budget-9 gap in wl#469@cd9209b6: \
                                             WalletDb::issue_pq_transparent_receiver issued key {issued_k} \
                                             with remaining={rem} <= unspent_coins={unspent} \
                                             (signatures_charged={ch}, copy_share={share}) — \
                                             exit reserve is not enforced, allowing coins to be trapped!"
                                        );
                                    }
                                }
                            }
                        }
                    } else {
                        // Check change output selection: propose an exact spend that needs change!
                        let tip = self.ensure_free_coins();
                        if let Ok((pid, quote)) = self.db.propose_pq_transparent_spend(
                            self.account_uuid,
                            &tip,
                            vec![],
                            &Destination::Legacy {
                                network: test_network().network_type(),
                                address: TransparentAddress::PublicKeyHash([*dest_tag; 20]),
                            },
                            PaymentAmount::Exact(Zatoshis::const_from_u64(500_000)),
                            one_confirmation(),
                            &FeeRule::standard(),
                        ) {
                            let mut violated_key = None;
                            for out in quote.pczt.pq_transparent().outputs() {
                                let commit = *out.txout().commitment();
                                if let Some(change_k) =
                                    fix.commitments.iter().position(|c| *c == commit)
                                {
                                    let ch =
                                        read_charged(&self.admin, self.account_id, change_k as u32);
                                    let unspent = count_unspent_coins(
                                        &self.admin,
                                        self.account_id,
                                        change_k as u32,
                                    );
                                    let rem = share.saturating_sub(ch);
                                    if rem <= unspent {
                                        violated_key = Some((change_k, ch, rem, unspent));
                                    }
                                }
                            }
                            let _ = self.db.cancel_pq_transparent_payment(pid);
                            if let Some((ck, ch, rem, unspent)) = violated_key {
                                if defer_known_bugs() {
                                    DEFERRED_EXIT_RESERVE.fetch_add(1, Ordering::Relaxed);
                                } else {
                                    panic!(
                                        "zips#45 budget-9 gap in wl#469@cd9209b6: \
                                         WalletDb::propose_pq_transparent_spend routed change to key {ck} \
                                         with remaining={rem} <= unspent_coins={unspent} \
                                         (signatures_charged={ch}, copy_share={share}) — \
                                         change output is immediately unspendable!"
                                    );
                                }
                            }
                        }
                    }
                }
                if trace {
                    eprintln!(
                        "[wallet_budget_real trace] step={step} ExitReserveCheck check_change={check_change} target_k={target_k}"
                    );
                }
            }
            WalletBudgetOp::SaveAndRestoreDbBackup { key_idx, dest_tag } => {
                // `budget-5`: snapshot live SQLite DB, sign once, restore backup ->
                // check whether `signatures_charged` rolls back!
                BACKUP_RESTORE_OPS.fetch_add(1, Ordering::Relaxed);
                let k = (*key_idx as usize) % NUM_FUNDED_KEYS;
                let coin = if k == 0 {
                    &fix.coins[0]
                } else {
                    &fix.coins[k + 1]
                };
                let before = read_charged(&self.admin, self.account_id, k as u32);
                if before < share {
                    // Snapshot live DB into in-memory backup
                    let mut backup_mem = Connection::open_in_memory().unwrap();
                    {
                        let bk =
                            rusqlite::backup::Backup::new(&self.admin, &mut backup_mem).unwrap();
                        bk.step(-1).unwrap();
                    }
                    // Sign once on live DB -> advances `signatures_charged` to `before + 1`!
                    let mut pczt = build_pczt_for_coins(
                        &[coin],
                        self.target_height(),
                        *dest_tag,
                        None,
                        None,
                        None,
                        None,
                    )
                    .unwrap();
                    let pczt_pre_backup_bytes = pczt.serialize();
                    let (d_pre_bk, s_pre_bk) = sign_pczt(
                        &mut self.db,
                        &mut self.signer,
                        &mut pczt,
                        &fix.funding_txs,
                        None,
                    )
                    .unwrap();
                    let after_sign = read_charged(&self.admin, self.account_id, k as u32);
                    assert_eq!(after_sign, before + 1);

                    // Close ALL handles to `live_path` before SQLite online backup restore so
                    // WAL-mode restore can never hit SQLITE_BUSY!
                    let live_path = self.live_path;
                    let restored_path = self.restored_path;
                    let ledger = self.ledger;
                    let new_copy_id = self.next_copy_id;
                    let next_copy_id = self.next_copy_id + 1;
                    let account_uuid = self.account_uuid;
                    let account_id = self.account_id;
                    let tip_height = self.tip_height;
                    let expected_charged = self.expected_charged;
                    drop(self.db);
                    drop(self.signer);
                    drop(self.admin);
                    {
                        let mut dst = Connection::open(&live_path).expect("open live for restore");
                        dst.execute_batch("PRAGMA synchronous = OFF; PRAGMA journal_mode = WAL;")
                            .unwrap();
                        let restore = rusqlite::backup::Backup::new(&backup_mem, &mut dst).unwrap();
                        restore.step(-1).unwrap();
                    }
                    self = Session::reopen_after_file_restore(
                        fix,
                        live_path,
                        restored_path,
                        ledger,
                        new_copy_id,
                        next_copy_id,
                        account_uuid,
                        account_id,
                        tip_height,
                        expected_charged,
                    );
                    let after_restore = read_charged(&self.admin, self.account_id, k as u32);

                    if after_restore < after_sign {
                        if defer_known_bugs() {
                            // Documented non-anchor copy-share behavior: backup restore starts a
                            // new copy share (consuming 1 of MaxSignerCopies = 16).
                            DEFERRED_BACKUP_ROLLBACK.fetch_add(1, Ordering::Relaxed);
                            self.expected_charged = read_all_charged(&self.admin, self.account_id);
                            // Verify post-rollback retry of identical `(pk, M)` emits byte-identical
                            // signature bytes (0 new OTK chain exposure in HostExposureLedger)!
                            let mut p_retry = Pczt::parse(
                                &pczt_pre_backup_bytes,
                                &test_network(),
                                BlockHeight::from_u32(self.target_height()),
                            )
                            .unwrap();
                            let (d_post_bk, s_post_bk) = sign_pczt(
                                &mut self.db,
                                &mut self.signer,
                                &mut p_retry,
                                &fix.funding_txs,
                                None,
                            )
                            .unwrap();
                            assert_eq!(d_post_bk, d_pre_bk);
                            assert_eq!(
                                s_post_bk, s_pre_bk,
                                "HOST-EXPOSURE VIOLATION: post-backup-rollback retry emitted distinct bytes for identical (pk, M)!"
                            );
                        } else {
                            panic!(
                                "zips#45 budget-5 non-anchor DB backup rollback in wl#469@cd9209b6: \
                                 restoring SQLite backup lowered key {k} signatures_charged from \
                                 {after_sign} back to {after_restore} (no external monotonic anchor; \
                                 relies on operational MaxSignerCopies=16 copy-share limit)."
                            );
                        }
                    }
                }
                if trace {
                    eprintln!(
                        "[wallet_budget_real trace] step={step} SaveAndRestoreDbBackup k={k} db_count={} signer_calls={}",
                        read_charged(&self.admin, self.account_id, k as u32),
                        self.signer.calls.len()
                    );
                }
            }
        }
        self.verify_monotonic_and_sync();
        self
    }
}

fn fuzz_wallet_budget_real(data: &[u8]) {
    if data.is_empty() {
        return;
    }
    let exec_n = EXECS.fetch_add(1, Ordering::Relaxed) + 1;
    let trace = fuzz_trace();
    let fix = fixture();

    let mut u = Unstructured::new(data);
    let mut sess = Session::new(fix);
    let mut count = 0usize;
    while count < MAX_OPS && !u.is_empty() {
        let Ok(op) = WalletBudgetOp::arbitrary(&mut u) else {
            break;
        };
        sess = sess.apply(count, &op, fix, trace);
        count += 1;
    }
    TOTAL_OPS.fetch_add(count as u64, Ordering::Relaxed);

    if exec_n % 50 == 0 || trace {
        eprintln!(
            "[wallet_budget_real reach] execs={exec_n} ops={} single={} faults={} batch={} cancel_mut={} store_retry={} reopen={} fresh_rest={} share_lim={} field_mut={} exit_chk={} backup={} races={} sqlite_flt={} wal_crash={} multicopy={} ledger_exp={} idemp_retry={} | deferred: exit={} bk_roll={} batch_part={} del_wipe={} no_cache={} hv_schema={}",
            TOTAL_OPS.load(Ordering::Relaxed),
            SINGLE_SIGNS.load(Ordering::Relaxed),
            SINGLE_FAULTS.load(Ordering::Relaxed),
            BATCH_OPS.load(Ordering::Relaxed),
            CANCEL_MUTATE_OPS.load(Ordering::Relaxed),
            STORE_RETRY_OPS.load(Ordering::Relaxed),
            REOPEN_OPS.load(Ordering::Relaxed),
            FRESH_RESTORE_OPS.load(Ordering::Relaxed),
            SHARE_LIMIT_OPS.load(Ordering::Relaxed),
            FIELD_MUT_OPS.load(Ordering::Relaxed),
            EXIT_RESERVE_OPS.load(Ordering::Relaxed),
            BACKUP_RESTORE_OPS.load(Ordering::Relaxed),
            CONCURRENT_RACES.load(Ordering::Relaxed),
            SQLITE_FAULT_OPS.load(Ordering::Relaxed),
            WAL_CRASH_OPS.load(Ordering::Relaxed),
            MULTICOPY_OPS.load(Ordering::Relaxed),
            LEDGER_EXPORTS.load(Ordering::Relaxed),
            LEDGER_IDEMPOTENT_RETRIES.load(Ordering::Relaxed),
            DEFERRED_EXIT_RESERVE.load(Ordering::Relaxed),
            DEFERRED_BACKUP_ROLLBACK.load(Ordering::Relaxed),
            DEFERRED_BATCH_PARTIAL.load(Ordering::Relaxed),
            DEFERRED_DELETE_ACCOUNT_WIPE.load(Ordering::Relaxed),
            DEFERRED_NO_SIGN_REPLY_CACHE.load(Ordering::Relaxed),
            DEFERRED_HIGH_VOLUME_SCHEMA.load(Ordering::Relaxed),
        );
    }
}

fuzz_target!(|data: &[u8]| {
    fuzz_wallet_budget_real(data);
});
