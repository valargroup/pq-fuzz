//! Cached cryptographic fixtures and in-memory SQLite wallet snapshot for Target #32.
//!
//! Generating Bonsai keys from scratch on every fuzz execution would limit throughput to
//! ~10 execs/s. Precomputing a rich pool of REAL `SeedPqSigner` / `bonsai::SigningKey`
//! keys, host keys, threshold keys, legacy secp256k1 keys, Ironwood keys, funding v7
//! transactions, and a pre-migrated in-memory `WalletDb` snapshot once via `OnceLock`
//! preserves 100% real cryptography while running hundreds to thousands of fuzz execs/s
//! with zero `/tmp` disk I/O.

use std::sync::{Mutex, OnceLock};

use orchard::keys::{FullViewingKey, SpendingKey};
use rusqlite::{Connection, backup::Backup, params};
use secrecy::SecretVec;
use transparent::{
    address::{Script, TransparentAddress},
    bundle::{Authorized, Bundle as LegacyBundle, OutPoint, TxIn, TxOut},
    pq::{ParameterSet, bonsai, single_key},
};
use zakura_pq_keys::{
    PqKeyIndex, PqKeyOrigin, PqKeyPolicy, PqKeyScope, PqProfile, PqPublicKeyRecord, PqScheme,
    SeedPqSigner, derive_pq_key_material,
};
use zcash_client_backend::{
    data_api::{AccountBirthday, WalletWrite, chain::ChainState, testing::TestRng},
    pq_transparent::PqTransparentReceiver,
    proto::service::BlockId,
};
use zcash_client_sqlite::{
    AccountUuid, WalletDb,
    util::testing::FixedClock,
    wallet::init::WalletMigrator,
};
use zcash_primitives::{
    block::BlockHash,
    transaction::{
        Authorized as TxAuthorized, Transaction, TransactionData,
        pq::pczt::KeyOrigin,
        v7::{PqParts, PqTxOut, V7Fields},
    },
};
use zcash_protocol::{
    consensus::{BlockHeight, BranchId, NetworkType, Parameters},
    local_consensus::LocalNetwork,
    value::Zatoshis,
};
use zip32::{AccountId, fingerprint::SeedFingerprint};

/// The `derivation_version` that wallet main writes into every Common `KeyOrigin`
/// (`zcash_client_sqlite::wallet::pq_transparent::selection::SIGNING_REQUEST_DERIVATION_VERSION`).
pub const SIGNING_REQUEST_DERIVATION_VERSION: u8 = 1;

/// Stand-in for the removed `zcash_client_backend::pq_transparent::signing::PqWatchedKeys`
/// (wallet#465): resolves a Common `KeyOrigin` to a watched public key with the same rules
/// (seed fingerprint, account, key index, scheme, profile, derivation version), plus the
/// external scope that main's `KeyOrigin` now carries.
pub struct PqWatchedKeys {
    seed_fingerprint: [u8; 32],
    keys: std::collections::BTreeMap<(u32, u32), PqPublicKeyRecord>,
}

impl PqWatchedKeys {
    pub fn new(seed_fingerprint: SeedFingerprint, keys: impl IntoIterator<Item = PqPublicKeyRecord>) -> Self {
        Self {
            seed_fingerprint: seed_fingerprint.to_bytes(),
            keys: keys
                .into_iter()
                .map(|key| ((u32::from(key.origin.account), key.origin.index.index()), key))
                .collect(),
        }
    }

    pub fn public_key(&self, origin: &KeyOrigin, parameters: ParameterSet) -> Option<Vec<u8>> {
        if origin.seed_fingerprint() != &self.seed_fingerprint {
            return None;
        }
        let key = self.keys.get(&(origin.account(), origin.key_index()))?;
        let policy = key.origin.policy;
        let scheme = match parameters {
            ParameterSet::Bonsai => PqScheme::Bonsai,
        };
        (policy.scheme == scheme
            && policy.profile.code() == origin.profile()
            && key.origin.scope.code() == origin.scope()
            && origin.derivation_version() == SIGNING_REQUEST_DERIVATION_VERSION)
            .then(|| key.public_key.to_vec())
    }
}

/// Height at which NU8 activates on our local regtest network.
pub const NU8_HEIGHT: u32 = 12;

/// Funded coin amount in the in-memory SQLite wallet fixture (`transaction-6`).
pub const WALLET_COIN_ZATS: u64 = 4_000_000;

/// Local regtest network with NU8 activated at `NU8_HEIGHT`.
pub fn local_network() -> LocalNetwork {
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

/// A real Bonsai key with its exact origin, body, and commitment.
pub struct CachedKey {
    pub origin: KeyOrigin,
    pub wallet_origin: Option<PqKeyOrigin>,
    pub public_key: [u8; bonsai::PUBLIC_KEY_BYTES],
    pub body: Vec<u8>,
    pub commitment: [u8; 32],
    pub signing_key: bonsai::SigningKey,
}

impl CachedKey {
    pub fn from_raw_seed(
        seed_fp: [u8; 32],
        account: u32,
        index: u32,
        profile: u8,
        derivation_version: u8,
        raw_seed: [u8; bonsai::SEED_BYTES],
    ) -> Self {
        let mode = if profile == 1 {
            bonsai::KeyMode::Custody
        } else {
            bonsai::KeyMode::Regular
        };
        let signing_key = bonsai::SigningKey::from_seed(mode, &raw_seed);
        let public_key = signing_key.public_key();
        let body = single_key::body(ParameterSet::Bonsai, &public_key)
            .expect("valid Bonsai pk")
            .0;
        let commitment = single_key::commitment(ParameterSet::Bonsai, &public_key)
            .expect("valid Bonsai commitment");
        Self {
            origin: KeyOrigin::new(seed_fp, account, 0, index, profile, derivation_version),
            wallet_origin: None,
            public_key,
            body,
            commitment,
            signing_key,
        }
    }

    pub fn from_wallet_derivation(
        seed: &SecretVec<u8>,
        seed_fp: SeedFingerprint,
        network: NetworkType,
        account: AccountId,
        policy: PqKeyPolicy,
        index: u32,
    ) -> Self {
        let key_index = PqKeyIndex::new(index).expect("valid key index");
        let wallet_origin = PqKeyOrigin {
            network,
            account,
            policy,
            scope: PqKeyScope::External,
            index: key_index,
        };
        let material = derive_pq_key_material(seed, &wallet_origin).expect("derive PQ material");
        let mode = match policy.profile {
            PqProfile::Regular => bonsai::KeyMode::Regular,
            PqProfile::HighVolume => bonsai::KeyMode::Custody,
        };
        let signing_key = bonsai::SigningKey::from_seed(mode, material.expose_secret());
        let public_key = signing_key.public_key();
        let body = single_key::body(ParameterSet::Bonsai, &public_key)
            .expect("valid Bonsai pk")
            .0;
        let commitment = single_key::commitment(ParameterSet::Bonsai, &public_key)
            .expect("valid Bonsai commitment");
        let origin = KeyOrigin::new(
            seed_fp.to_bytes(),
            u32::from(account),
            PqKeyScope::External.code(),
            index,
            policy.profile.code(),
            SIGNING_REQUEST_DERIVATION_VERSION,
        );
        Self {
            origin,
            wallet_origin: Some(wallet_origin),
            public_key,
            body,
            commitment,
            signing_key,
        }
    }

    pub fn sign_bare(&self, digest: &[u8; 32], ctx: &[u8]) -> Vec<u8> {
        self.signing_key
            .sign(digest, ctx)
            .expect("Bonsai sign succeeds")
    }

    pub fn receiver(&self, network: NetworkType) -> PqTransparentReceiver {
        PqTransparentReceiver::from_commitment(
            network,
            zcash_address::unified::PqScheme::Bonsai,
            self.commitment,
        )
    }
}

/// Complete precomputed fixture pool shared across all fuzz iterations.
pub struct Fixtures {
    pub network: LocalNetwork,
    pub wallet_seed: Vec<u8>,
    pub seed_fp: SeedFingerprint,
    /// Watched signer keys `0..10` (`W = 10`, `PqKeyPolicy::first_slice()`).
    pub watched: Vec<CachedKey>,
    /// Unwatched key at index 10 (`>= W`) derived from the SAME wallet seed.
    pub unwatched_idx10: CachedKey,
    /// Unwatched key at index 11 (`>= W`) derived from the SAME wallet seed.
    pub unwatched_idx11: CachedKey,
    /// Unwatched key at index 1 under `PqProfile::HighVolume` (`profile = 1`) from SAME seed.
    pub unwatched_high_vol: CachedKey,
    /// Unwatched key at account 1, index 0 from SAME seed.
    pub unwatched_acct1: CachedKey,
    /// Host/attacker keys from a completely separate seed (`[0xAA; 32]`).
    pub host_keys: Vec<CachedKey>,
    /// 3 threshold co-signer keys for 2-of-3 threshold scripts (`transaction-11`).
    pub threshold_keys: Vec<CachedKey>,
    /// Watched keys lookup table matching the SQLite wallet's provisioned window `0..10`.
    pub watched_keys: PqWatchedKeys,
    /// Legacy transparent secp256k1 keypair & address.
    pub secp_sk: secp256k1::SecretKey,
    pub secp_pk: secp256k1::PublicKey,
    pub legacy_addr: TransparentAddress,
    /// Host legacy transparent address.
    pub host_legacy_addr: TransparentAddress,
    /// Host Ironwood FVK for `transaction-6` shielding redirect attack.
    pub host_ironwood_fvk: FullViewingKey,
    /// Pre-built real funding transaction paying `legacy_addr` + `watched[0..5]`.
    pub multi_funding_tx: Transaction,
    /// Pre-migrated in-memory SQLite DB template for real `WalletDb` tests, or why it
    /// could not be built against this wallet revision.
    pub sqlite: Result<SqliteFixture, String>,
}

/// A funded, pre-migrated in-memory wallet database.
pub struct SqliteFixture {
    pub template: Mutex<Connection>,
    pub account: AccountUuid,
    pub funding_tx: Transaction,
    pub tip: BlockId,
}

impl Fixtures {
    pub fn get() -> &'static Self {
        static FIXTURES: OnceLock<Fixtures> = OnceLock::new();
        FIXTURES.get_or_init(Self::build)
    }

    fn build() -> Self {
        let network = local_network();
        let net_type = network.network_type();
        let wallet_seed = vec![0x42u8; 32];
        let secret_seed = SecretVec::new(wallet_seed.clone());
        let seed_fp = SeedFingerprint::from_seed(&wallet_seed).expect("valid seed");
        let first_slice = PqKeyPolicy::first_slice();

        // Derive real watched window 0..10 matching SeedPqSigner
        let watched: Vec<CachedKey> = (0..10u32)
            .map(|idx| {
                CachedKey::from_wallet_derivation(
                    &secret_seed,
                    seed_fp,
                    net_type,
                    AccountId::ZERO,
                    first_slice,
                    idx,
                )
            })
            .collect();

        let provisioned_records: Vec<zakura_pq_keys::PqPublicKeyRecord> = watched
            .iter()
            .map(|k| zakura_pq_keys::PqPublicKeyRecord {
                origin: k.wallet_origin.expect("watched wallet origin"),
                public_key: k.public_key,
            })
            .collect();
        let watched_keys = PqWatchedKeys::new(seed_fp, provisioned_records);
        let mut seed_signer =
            SeedPqSigner::new(&secret_seed, &network, BlockHeight::from_u32(NU8_HEIGHT))
                .expect("SeedPqSigner");

        let unwatched_idx10 = CachedKey::from_wallet_derivation(
            &secret_seed,
            seed_fp,
            net_type,
            AccountId::ZERO,
            first_slice,
            10,
        );
        let unwatched_idx11 = CachedKey::from_wallet_derivation(
            &secret_seed,
            seed_fp,
            net_type,
            AccountId::ZERO,
            first_slice,
            11,
        );
        let high_vol_policy = PqKeyPolicy {
            profile: PqProfile::HighVolume,
            ..first_slice
        };
        let unwatched_high_vol = CachedKey::from_wallet_derivation(
            &secret_seed,
            seed_fp,
            net_type,
            AccountId::ZERO,
            high_vol_policy,
            1,
        );
        let unwatched_acct1 = CachedKey::from_wallet_derivation(
            &secret_seed,
            seed_fp,
            net_type,
            AccountId::try_from(1u32).unwrap(),
            first_slice,
            0,
        );

        let host_fp = [0xAA; 32];
        let host_keys: Vec<CachedKey> = (0..3u8)
            .map(|i| {
                let mut raw = [0xA0u8.wrapping_add(i); bonsai::SEED_BYTES];
                raw[0] = 0xEE;
                raw[1] = i;
                CachedKey::from_raw_seed(host_fp, 0, u32::from(i), 0, 1, raw)
            })
            .collect();

        let thresh_fp = [0x77; 32];
        let threshold_keys: Vec<CachedKey> = (0..3u8)
            .map(|i| {
                let mut raw = [0x70u8.wrapping_add(i); bonsai::SEED_BYTES];
                raw[0] = 0xCC;
                raw[1] = i;
                CachedKey::from_raw_seed(thresh_fp, 0, u32::from(i), 0, 1, raw)
            })
            .collect();

        let secp_sk = secp256k1::SecretKey::from_secret_bytes([0x11; 32]).unwrap();
        let secp_pk = secp256k1::PublicKey::from_secret_key(&secp_sk);
        let legacy_addr = TransparentAddress::from_pubkey(&secp_pk);
        let host_legacy_addr = TransparentAddress::PublicKeyHash([0xBB; 20]);

        let host_ironwood_fvk =
            FullViewingKey::from(&SpendingKey::from_bytes([0x77; 32]).unwrap());

        // Real multi-output v7 funding tx:
        // legacy vout[0]: 500_000 zats to legacy_addr
        // pq vout[0..5] (outpoint indices 1..6): 2_000_000 zats each to watched[0..5]
        let legacy_vout = vec![TxOut::new(
            Zatoshis::const_from_u64(500_000),
            legacy_addr.script().into(),
        )];
        let pq_vout: Vec<PqTxOut> = (0..5)
            .map(|i| {
                PqTxOut::new(
                    Zatoshis::const_from_u64(2_000_000 + (i as u64) * 100_000),
                    ParameterSet::Bonsai,
                    watched[i].commitment,
                )
            })
            .collect();
        let multi_funding_tx = TransactionData::<TxAuthorized>::from_parts_v7_with_pq(
            BranchId::Nu8,
            0,
            BlockHeight::from_u32(11),
            Some(LegacyBundle {
                vin: vec![TxIn::from_parts(
                    OutPoint::new([0x99; 32], 0),
                    Script::default(),
                    u32::MAX,
                )],
                vout: legacy_vout,
                authorization: Authorized,
            }),
            None,
            None,
            None,
            V7Fields::default(),
            Some(PqParts::from_parts(vec![], pq_vout)),
        )
        .expect("build multi funding tx")
        .freeze()
        .expect("freeze multi funding tx");

        // Build in-memory SQLite WalletDb template once (zero /tmp files!). Only
        // `host_exposure` mode 3 uses it, so a schema mismatch with wallet main is recorded
        // there instead of aborting every input.
        let sqlite = (|| -> Result<SqliteFixture, String> {
        let mut conn = Connection::open_in_memory().map_err(|e| format!("{}: {e:?}", "open in-memory sqlite"))?;
        rusqlite::vtab::array::load_module(&conn).map_err(|e| format!("{}: {e:?}", "load rarray module"))?;
        let (account, funding_tx, tip) = {
            let mut db = WalletDb::from_connection(
                &mut conn,
                network,
                FixedClock::new(std::time::SystemTime::UNIX_EPOCH),
                TestRng::seed_from_u64(42),
            );
            WalletMigrator::new()
                .init_or_migrate(&mut db)
                .map_err(|e| format!("{}: {e:?}", "migrate wallet db"))?;
            let birthday = AccountBirthday::from_parts(
                ChainState::empty(BlockHeight::from_u32(1), BlockHash([0; 32])),
                None,
            );
            let (account, _) = db
                .create_account("HostileHostFuzz", &secret_seed, &birthday, None)
                .map_err(|e| format!("{}: {e:?}", "create account"))?;
            db.update_chain_tip(BlockHeight::from_u32(11))
                .map_err(|e| format!("{}: {e:?}", "update chain tip"))?;
            db.provision_pq_transparent_keys(
                account,
                &mut seed_signer,
                // Wallet main provisions one key past the last paid one (`PQ_KEY_WINDOW` = 1).
                PqKeyIndex::new(0).unwrap()..PqKeyIndex::new(1).unwrap(),
            )
            .map_err(|e| format!("{}: {e:?}", "provision pq key 0"))?;

            // Drop db borrow so we can insert the funded PQ receipt directly on `conn`
            drop(db);

            let account_id: i64 = conn
                .query_row(
                    "SELECT id FROM accounts WHERE uuid = ?1",
                    [account.expose_uuid().as_bytes().as_slice()],
                    |r| r.get(0),
                )
                .map_err(|e| format!("{}: {e:?}", "account row"))?;
            let funding_coin = PqTxOut::new(
                Zatoshis::const_from_u64(WALLET_COIN_ZATS),
                ParameterSet::Bonsai,
                watched[0].commitment,
            );
            let funding_tx = TransactionData::<TxAuthorized>::from_parts_v7_with_pq(
                BranchId::Nu8,
                0,
                BlockHeight::from_u32(11),
                Some(LegacyBundle {
                    vin: vec![TxIn::from_parts(
                        OutPoint::new([0x11; 32], 0),
                        Script::default(),
                        u32::MAX,
                    )],
                    vout: vec![],
                    authorization: Authorized,
                }),
                None,
                None,
                None,
                V7Fields::default(),
                Some(PqParts::from_parts(vec![], vec![funding_coin])),
            )
            .map_err(|e| format!("{}: {e:?}", "wallet funding tx"))?
            .freeze()
            .map_err(|e| format!("{}: {e:?}", "freeze wallet funding tx"))?;

            let mut raw = Vec::new();
            funding_tx.write(&mut raw).map_err(|e| format!("{}: {e:?}", "write funding tx"))?;
            let txid = funding_tx.txid();
            conn.execute(
                "INSERT INTO pq_transparent_transactions (account_id, key_index, txid, mined_height, raw)
                 VALUES (?1, 0, ?2, 11, ?3)",
                params![account_id, txid.as_ref(), raw],
            )
            .map_err(|e| format!("{}: {e:?}", "insert pq tx"))?;
            conn.execute(
                "INSERT INTO pq_transparent_receipts (account_id, key_index, txid, output_index, mined_height, value_zat)
                 VALUES (?1, 0, ?2, 0, 11, ?3)",
                params![account_id, txid.as_ref(), WALLET_COIN_ZATS],
            )
            .map_err(|e| format!("{}: {e:?}", "insert pq receipt"))?;

            let tip = BlockId {
                height: 11,
                hash: vec![7u8; 32],
            };
            // Mark discovery coverage complete at tip height 11 (scan_start = max(1, 12) = 12).
            conn.execute(
                "UPDATE pq_transparent_key_pools
                 SET target_height = ?2, target_hash = ?3, scan_generation = scan_generation + 1, initial_scan_required = 0
                 WHERE account_id = ?1",
                params![account_id, tip.height, &tip.hash],
            )
            .map_err(|e| format!("{}: {e:?}", "update pool scan coverage"))?;
            conn.execute(
                "UPDATE pq_transparent_keys
                 SET scanned_height = ?1, scanned_hash = ?2, scanned_start = ?3
                 WHERE account_id = ?4",
                params![tip.height, &tip.hash, NU8_HEIGHT, account_id],
            )
            .map_err(|e| format!("{}: {e:?}", "update key scan coverage"))?;

            (account, funding_tx, tip)
        };
        Ok(SqliteFixture {
            template: Mutex::new(conn),
            account,
            funding_tx,
            tip,
        })
        })();

        Self {
            network,
            wallet_seed,
            seed_fp,
            watched,
            unwatched_idx10,
            unwatched_idx11,
            unwatched_high_vol,
            unwatched_acct1,
            host_keys,
            threshold_keys,
            watched_keys,
            secp_sk,
            secp_pk,
            legacy_addr,
            host_legacy_addr,
            host_ironwood_fvk,
            multi_funding_tx,
            sqlite,
        }
    }

    /// Clones the pre-migrated, funded in-memory SQLite database into a fresh `:memory:` `WalletDb`.
    pub fn clone_wallet_db(&self) -> WalletDb<Connection, LocalNetwork, FixedClock, TestRng> {
        let src = self
            .sqlite
            .as_ref()
            .expect("wallet DB fixture")
            .template
            .lock()
            .expect("template lock");
        let mut dst = Connection::open_in_memory().expect("open dst memory sqlite");
        {
            let backup = Backup::new(&src, &mut dst).expect("sqlite backup init");
            backup.step(-1).expect("sqlite backup step");
        }
        rusqlite::vtab::array::load_module(&dst).expect("load dst rarray module");
        WalletDb::from_connection(
            dst,
            self.network,
            FixedClock::new(std::time::SystemTime::UNIX_EPOCH),
            TestRng::seed_from_u64(42),
        )
    }

    /// Resolves any watched key `0..10` (returns `None` for unwatched/foreign origins).
    pub fn resolve_watched(&self, origin: &KeyOrigin, parameters: ParameterSet) -> Option<Vec<u8>> {
        self.watched_keys.public_key(origin, parameters)
    }

    /// Signs a request using our cached real Bonsai keys (matching by public key).
    pub fn sign_for_public_key(
        &self,
        pk: &[u8],
        digest: &[u8; 32],
        ctx: &[u8],
    ) -> Option<Vec<u8>> {
        self.watched
            .iter()
            .chain(std::iter::once(&self.unwatched_idx10))
            .chain(std::iter::once(&self.unwatched_idx11))
            .chain(std::iter::once(&self.unwatched_high_vol))
            .chain(std::iter::once(&self.unwatched_acct1))
            .chain(self.host_keys.iter())
            .chain(self.threshold_keys.iter())
            .find(|k| k.public_key.as_slice() == pk)
            .map(|k| k.sign_bare(digest, ctx))
    }
}
