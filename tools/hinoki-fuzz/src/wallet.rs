//! One fuzz wallet: an on-disk database holding one account with two keys.
//!
//! The account's own key owns what the seed received before NU9: Sapling,
//! Orchard and old-key Ironwood notes. Its *switched* key owns the notes the
//! seed receives at its post-quantum Ironwood address. A key switch moves value
//! from the first to the second; payments spend the second.
use crate::{
    chain::Devnet,
    net::{self, Client},
};
use anyhow::{Context, Result, anyhow, ensure};
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use secrecy::{ExposeSecret, SecretVec};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use zcash_client_backend::{
    data_api::{
        AccountBirthday, InputSource, WalletRead, WalletWrite,
        chain::{BlockSource, error::Error as ChainError, scan_cached_blocks},
        wallet::{
            ConfirmationsPolicy,
            input_selection::{LockFilter, LockedInputPolicy},
        },
    },
    pq_shielded::SpendingKeys,
    proto::{compact_formats::CompactBlock, service::TreeState},
};
use zcash_client_sqlite::{AccountUuid, WalletDb, util::SystemClock, wallet::init::init_wallet_db};
use zcash_protocol::{ShieldedPool, consensus::BlockHeight};

pub type Db = WalletDb<rusqlite::Connection, Devnet, SystemClock, UnwrapErr<SysRng>>;

/// Blocks fetched and scanned per round trip.
const BATCH: u32 = 500;
/// How far to step back when the chain no longer continues what was scanned.
const REWIND: u32 = 20;

/// Compact blocks held in memory for one scan.
struct Blocks<'a>(&'a [CompactBlock]);

impl BlockSource for Blocks<'_> {
    type Error = std::convert::Infallible;

    fn with_blocks<F, WalletErrT>(
        &self,
        from_height: Option<BlockHeight>,
        limit: Option<usize>,
        with_block: F,
    ) -> Result<(), ChainError<WalletErrT, Self::Error>>
    where
        F: FnMut(&CompactBlock) -> Result<(), ChainError<WalletErrT, Self::Error>>,
    {
        let from = from_height.map_or(0, |h| u64::from(u32::from(h)));
        self.0
            .iter()
            .filter(|block| block.height >= from)
            .take(limit.unwrap_or(usize::MAX))
            .try_for_each(with_block)
    }
}

/// Unspent, mined, unlocked notes of one pool under one of the account's keys.
/// In the pools closed at NU9, notes of 5,000 zatoshis or less are left out:
/// the wallet library never selects them there.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Notes {
    pub count: usize,
    pub zatoshis: u64,
    /// Value of the two largest notes, or of the only one. The wallet spends
    /// at most two notes in one transaction.
    pub largest_pair: u64,
}

impl Notes {
    fn of(mut values: Vec<u64>) -> Self {
        values.sort_unstable_by(|a, b| b.cmp(a));
        Self {
            count: values.len(),
            zatoshis: values.iter().sum(),
            largest_pair: values.iter().take(2).sum(),
        }
    }
}

/// What a wallet can still spend, by source.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Inventory {
    pub height: u32,
    pub sapling: Notes,
    pub orchard: Notes,
    /// Ironwood notes at the seed's pre-NU9 address.
    pub ironwood_old_key: Notes,
    /// Ironwood notes at the seed's post-quantum address.
    pub ironwood_pq: Notes,
}

pub struct Wallet {
    pub id: String,
    pub db: Db,
    pub params: Devnet,
    pub account: AccountUuid,
    seed: SecretVec<u8>,
    birthday: u32,
    path: PathBuf,
}

/// A throwaway copy of a wallet. Its file is removed when it is dropped.
pub struct Twin(pub Wallet);

impl Twin {
    fn remove(path: &Path) {
        for suffix in ["", "-journal", "-wal", "-shm"] {
            let mut file = path.as_os_str().to_owned();
            file.push(suffix);
            let _ = std::fs::remove_file(file);
        }
    }
}

impl Drop for Twin {
    fn drop(&mut self) {
        Self::remove(&self.0.path);
    }
}

impl Wallet {
    /// Open or create the wallet database at `path`. `prior` is the tree state at
    /// the end of the block before the wallet's first block.
    pub fn open(
        path: &Path,
        id: &str,
        params: Devnet,
        seed: SecretVec<u8>,
        prior: &TreeState,
    ) -> Result<Self> {
        let mut db = WalletDb::for_path(path, params, SystemClock, UnwrapErr(SysRng))
            .with_context(|| format!("Cannot open {}", path.display()))?;
        init_wallet_db(&mut db, None)
            .map_err(|e| anyhow!("Cannot initialize the wallet database: {e:?}"))?;
        let birthday = AccountBirthday::from_treestate(prior.clone(), None)
            .map_err(|_| anyhow!("Invalid tree state for the wallet birthday"))?;
        let first_block = u32::try_from(prior.height + 1).context("Invalid birthday")?;
        let keys = keys(&params, &seed)?;
        let switched = keys
            .payment_viewing_key()
            .context("This seed has no post-quantum payment key")?;
        let account = match db.get_account_ids()?.as_slice() {
            [] => db.create_account("fuzz", &seed, &birthday, None)?.0,
            [account] => *account,
            _ => anyhow::bail!("{} holds accounts this tool did not create", path.display()),
        };
        // Recording the same key again does nothing. A key of another seed is
        // refused, so one file serves one seed.
        db.set_switched_ironwood_key(account, &switched)
            .with_context(|| format!("{} belongs to another seed", path.display()))?;
        Ok(Self {
            id: id.to_owned(),
            db,
            params,
            account,
            seed,
            birthday: first_block,
            path: path.to_owned(),
        })
    }

    /// Spending keys for both of the account's keys.
    pub fn keys(&self) -> Result<SpendingKeys> {
        keys(&self.params, &self.seed)
    }

    pub fn seed(&self) -> &SecretVec<u8> {
        &self.seed
    }

    /// A copy of this wallet at `path`, with the same keys and everything this
    /// wallet has recorded so far. What the copy builds is unknown to this
    /// wallet, so the copy can spend what this wallet is about to spend. The
    /// file is removed when the copy is dropped.
    pub fn twin(&self, path: &Path) -> Result<Twin> {
        Twin::remove(path);
        // A copy made by the database itself is whole whatever was last written.
        rusqlite::Connection::open_with_flags(
            &self.path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .and_then(|conn| {
            conn.execute(
                "VACUUM INTO ?1",
                rusqlite::params![path.to_string_lossy().as_ref()],
            )
        })
        .with_context(|| format!("Cannot copy {}", self.path.display()))?;
        let db = WalletDb::for_path(path, self.params, SystemClock, UnwrapErr(SysRng))
            .with_context(|| format!("Cannot open {}", path.display()))?;
        Ok(Twin(Self {
            id: self.id.clone(),
            db,
            params: self.params,
            account: self.account,
            seed: SecretVec::new(self.seed.expose_secret().clone()),
            birthday: self.birthday,
            path: path.to_owned(),
        }))
    }

    /// The last block scanned, if any.
    pub fn scanned(&self) -> Result<Option<u32>> {
        Ok(self
            .db
            .block_fully_scanned()?
            .map(|block| u32::from(block.block_height())))
    }

    /// Scan every block from the last scanned one to the server's tip, and return
    /// that tip. A chain that no longer continues the scanned blocks is rescanned
    /// from a few blocks back.
    pub async fn sync(&mut self, client: &mut Client) -> Result<u32> {
        let (_, tip) = net::tip(client).await?;
        let tip = u32::try_from(tip.height).context("Invalid tip height")?;
        ensure!(
            tip >= self.birthday,
            "The chain is behind the wallet birthday"
        );
        self.db.update_chain_tip(tip.into())?;
        let mut rewinds = 0;
        loop {
            let next = self.scanned()?.map_or(self.birthday, |height| height + 1);
            if next > tip {
                return Ok(tip);
            }
            let end = tip.min(next + BATCH - 1);
            let blocks = net::blocks(client, next, end).await?;
            let prior = net::tree_state(client, next - 1)
                .await?
                .to_chain_state()
                .context("Unreadable tree state")?;
            let scan = scan_cached_blocks(
                &self.params,
                &Blocks(&blocks),
                &mut self.db,
                next.into(),
                &prior,
                blocks.len(),
            );
            if let Err(error) = scan {
                rewinds += 1;
                ensure!(
                    rewinds <= 3,
                    "Wallet scan failed at block {next}: {error:?}"
                );
                let back = self.birthday.max(next.saturating_sub(REWIND + 1));
                self.db.truncate_to_height(back.into())?;
            }
        }
    }

    /// Notes under the account's own key. Its switched key's notes are left out.
    fn notes(&self, pool: ShieldedPool, tip: u32) -> Result<Notes> {
        let notes = self.db.select_unspent_notes(
            self.account,
            &[pool],
            BlockHeight::from(tip + 1).into(),
            &[],
            LockFilter::Policy(&LockedInputPolicy::Exclude),
        )?;
        // (mined height, value) for the one pool asked for.
        let found: Vec<(Option<BlockHeight>, u64)> = match pool {
            ShieldedPool::Sapling => notes
                .sapling()
                .iter()
                .map(|note| (note.mined_height(), note.note().value().inner()))
                .collect(),
            ShieldedPool::Orchard => notes
                .orchard()
                .iter()
                .map(|note| (note.mined_height(), note.note().value().inner()))
                .collect(),
            ShieldedPool::Ironwood => notes
                .ironwood()
                .iter()
                .map(|note| (note.mined_height(), note.note().value().inner()))
                .collect(),
        };
        let values = found
            .iter()
            .filter(|(height, _)| height.is_some_and(|h| u32::from(h) <= tip))
            .map(|(_, value)| *value)
            .collect();
        Ok(Notes::of(values))
    }

    /// Notes at the post-quantum address that a payment built on `tip` can
    /// spend, however small.
    fn switched_notes(&self, tip: u32) -> Result<Notes> {
        let notes = self.db.select_switched_ironwood_notes(
            self.account,
            BlockHeight::from(tip + 1).into(),
            ConfirmationsPolicy::MIN,
            &[],
            LockFilter::Policy(&LockedInputPolicy::Exclude),
        )?;
        let values = notes
            .iter()
            .map(|note| note.note().value().inner())
            .collect();
        Ok(Notes::of(values))
    }

    /// Values of every Ironwood note the mined transaction `txid` paid to the
    /// post-quantum address, spent since or not and however small. Read straight
    /// from the wallet's tables, because the library's note selection leaves
    /// out notes too small to be worth spending.
    pub fn received(&self, txid: &zcash_protocol::TxId) -> Result<Vec<u64>> {
        let conn = rusqlite::Connection::open_with_flags(
            &self.path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .with_context(|| format!("Cannot read {}", self.path.display()))?;
        let mut query = conn.prepare(
            "SELECT rn.value FROM ironwood_received_notes rn
             JOIN transactions t ON t.id_tx = rn.transaction_id
             JOIN accounts a ON a.id = rn.account_id
             WHERE t.txid = ?1 AND a.uuid = ?2 AND t.mined_height IS NOT NULL
               AND rn.switched_recipient IS NOT NULL
             ORDER BY rn.value",
        )?;
        let account = self.account.expose_uuid();
        let values = query
            .query_map(
                rusqlite::params![txid.as_ref().as_slice(), account.as_bytes().as_slice()],
                |row| row.get::<_, u64>(0),
            )?
            .collect::<Result<Vec<u64>, _>>()?;
        Ok(values)
    }

    /// Count what each key can spend as of the last scanned block.
    pub fn inventory(&self) -> Result<Inventory> {
        let height = self.scanned()?.context("Scan the wallet first")?;
        Ok(Inventory {
            height,
            sapling: self.notes(ShieldedPool::Sapling, height)?,
            orchard: self.notes(ShieldedPool::Orchard, height)?,
            ironwood_old_key: self.notes(ShieldedPool::Ironwood, height)?,
            ironwood_pq: self.switched_notes(height)?,
        })
    }
}

fn keys(params: &Devnet, seed: &SecretVec<u8>) -> Result<SpendingKeys> {
    SpendingKeys::from_seed(params, seed.expose_secret(), zip32::AccountId::ZERO)
        .context("The seed cannot derive spending keys")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open(dir: &Path, seed: u8) -> Result<Wallet> {
        // The state of empty note trees, as the wallet server would report it.
        let prior = TreeState {
            network: "test".into(),
            height: 4_793_852,
            hash: "00".repeat(32),
            time: 0,
            sapling_tree: "000000".into(),
            orchard_tree: "000000".into(),
            ironwood_tree: "000000".into(),
        };
        Wallet::open(
            &dir.join("wallet.sqlite"),
            "w",
            Devnet::new(4_726_000, 4_795_153).unwrap(),
            SecretVec::new(vec![seed; 32]),
            &prior,
        )
    }

    #[test]
    fn a_wallet_file_serves_one_seed_and_answers_which_notes_a_transaction_paid() {
        let dir = tempfile::tempdir().unwrap();
        let wallet = open(dir.path(), 7).unwrap();
        let account = wallet.account;
        // The query runs against the wallet's real tables; nothing was received yet.
        let unknown = zcash_protocol::TxId::from_bytes([1; 32]);
        assert!(wallet.received(&unknown).unwrap().is_empty());
        drop(wallet);

        let again = open(dir.path(), 7).unwrap();
        assert_eq!(again.account, account);

        // Four different testnet addresses, the same every time for one seed.
        let addresses = crate::flows::addresses(&again).unwrap();
        let sapling = addresses.legacy_sapling.clone().unwrap();
        let orchard = addresses.legacy_orchard.clone().unwrap();
        assert!(sapling.starts_with("ztestsapling1"), "{sapling}");
        for unified in [&addresses.legacy_unified, &orchard, &addresses.pq_ironwood] {
            assert!(unified.starts_with("utest1"), "{unified}");
        }
        assert_ne!(orchard, addresses.pq_ironwood);
        assert_ne!(orchard, addresses.legacy_unified);
        drop(again);
        assert!(open(dir.path(), 8).is_err());
    }

    #[test]
    fn a_copy_of_a_wallet_has_the_same_keys_and_leaves_no_file_behind() {
        let dir = tempfile::tempdir().unwrap();
        let wallet = open(dir.path(), 7).unwrap();
        let path = dir.path().join("copy.sqlite");
        // A file left by a run that was cut short is replaced.
        std::fs::write(&path, b"left over").unwrap();
        let twin = wallet.twin(&path).unwrap();
        assert_eq!(twin.0.account, wallet.account);
        assert_eq!(
            crate::flows::addresses(&twin.0).unwrap().pq_ironwood,
            crate::flows::addresses(&wallet).unwrap().pq_ironwood
        );
        // The copy has the wallet's tables.
        let unknown = zcash_protocol::TxId::from_bytes([1; 32]);
        assert!(twin.0.received(&unknown).unwrap().is_empty());
        drop(twin);
        assert!(!path.exists());
        // The wallet itself is untouched.
        assert!(wallet.received(&unknown).unwrap().is_empty());
    }
}
