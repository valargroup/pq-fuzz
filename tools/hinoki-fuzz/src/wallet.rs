//! One fuzz wallet: an on-disk database holding two accounts for the same seed.
//!
//! The *legacy* account owns what the seed received before NU9: Sapling,
//! Orchard and old-key Ironwood notes. The *payment* account owns the notes the
//! seed receives at its post-quantum Ironwood address. A key switch moves value
//! from the first to the second; payments spend the second.
use crate::{
    chain::Devnet,
    net::{self, Client},
};
use anyhow::{Context, Result, anyhow, ensure};
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use secrecy::{ExposeSecret, SecretVec};
use serde::Serialize;
use std::path::Path;
use zcash_client_backend::{
    data_api::{
        Account, AccountBirthday, AccountPurpose, InputSource, WalletRead, WalletWrite,
        chain::{BlockSource, error::Error as ChainError, scan_cached_blocks},
        wallet::input_selection::{LockFilter, LockedInputPolicy},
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

/// Unspent, mined, unlocked notes of one pool in one account.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Notes {
    pub count: usize,
    pub zatoshis: u64,
    /// Value of the two largest notes, or of the only one. The wallet spends
    /// at most two notes in one transaction.
    pub largest_pair: u64,
}

/// What a wallet can still spend, by source.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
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
    pub legacy: AccountUuid,
    pub payment: AccountUuid,
    seed: SecretVec<u8>,
    birthday: u32,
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
        let payment_key = keys
            .payment_account()
            .context("This seed has no post-quantum payment account")?;
        let payment = match db.get_account_for_ufvk(&payment_key)? {
            Some(account) => account.id(),
            None => db
                .import_account_ufvk(
                    "payment",
                    &payment_key,
                    &birthday,
                    AccountPurpose::Spending { derivation: None },
                    None,
                )?
                .id(),
        };
        let others: Vec<_> = db
            .get_account_ids()?
            .into_iter()
            .filter(|account| *account != payment)
            .collect();
        let legacy = match others.as_slice() {
            [] => db.create_account("legacy", &seed, &birthday, None)?.0,
            [account] => *account,
            _ => anyhow::bail!("{} holds accounts this tool did not create", path.display()),
        };
        Ok(Self {
            id: id.to_owned(),
            db,
            params,
            legacy,
            payment,
            seed,
            birthday: first_block,
        })
    }

    /// Spending keys for both accounts.
    pub fn keys(&self) -> Result<SpendingKeys> {
        keys(&self.params, &self.seed)
    }

    pub fn seed(&self) -> &SecretVec<u8> {
        &self.seed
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

    fn notes(&self, account: AccountUuid, pool: ShieldedPool, tip: u32) -> Result<Notes> {
        let notes = self.db.select_unspent_notes(
            account,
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
        let mut values: Vec<u64> = found
            .iter()
            .filter(|(height, _)| height.is_some_and(|h| u32::from(h) <= tip))
            .map(|(_, value)| *value)
            .collect();
        values.sort_unstable_by(|a, b| b.cmp(a));
        Ok(Notes {
            count: values.len(),
            zatoshis: values.iter().sum(),
            largest_pair: values.iter().take(2).sum(),
        })
    }

    /// Values of the unspent notes `txid` paid to the payment account.
    pub fn received(&self, txid: &zcash_protocol::TxId) -> Result<Vec<u64>> {
        let tip = self.scanned()?.context("Scan the wallet first")?;
        let notes = self.db.select_unspent_notes(
            self.payment,
            &[ShieldedPool::Ironwood],
            BlockHeight::from(tip + 1).into(),
            &[],
            LockFilter::Policy(&LockedInputPolicy::Exclude),
        )?;
        Ok(notes
            .ironwood()
            .iter()
            .filter(|note| note.txid() == txid)
            .map(|note| note.note().value().inner())
            .collect())
    }

    /// Count what each account can spend as of the last scanned block.
    pub fn inventory(&self) -> Result<Inventory> {
        let height = self.scanned()?.context("Scan the wallet first")?;
        Ok(Inventory {
            height,
            sapling: self.notes(self.legacy, ShieldedPool::Sapling, height)?,
            orchard: self.notes(self.legacy, ShieldedPool::Orchard, height)?,
            ironwood_old_key: self.notes(self.legacy, ShieldedPool::Ironwood, height)?,
            ironwood_pq: self.notes(self.payment, ShieldedPool::Ironwood, height)?,
        })
    }
}

fn keys(params: &Devnet, seed: &SecretVec<u8>) -> Result<SpendingKeys> {
    SpendingKeys::from_seed(params, seed.expose_secret(), zip32::AccountId::ZERO)
        .context("The seed cannot derive spending keys")
}
