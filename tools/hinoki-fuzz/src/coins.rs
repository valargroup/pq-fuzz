//! Each wallet's post-quantum transparent coins.
//!
//! The wallet server has no index of these coins by owner, so the tool records
//! the ones its own transactions create and removes the ones it spends. The
//! book also hands out coin key numbers: a key receives one coin and signs
//! once, and a number is saved before it is used so a crash cannot reuse it.
use crate::flows::Coin;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Coin keys start here, clear of the low numbers wallet apps hand out for the
/// same seed.
pub const FIRST_KEY: u32 = 1_000_000;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Saved {
    next_key: u32,
    coins: Vec<Coin>,
}

pub struct CoinBook {
    path: PathBuf,
    saved: Saved,
}

impl CoinBook {
    /// Load the book at `path`, or start an empty one.
    pub fn open(path: &Path) -> Result<Self> {
        let saved = match std::fs::read(path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .with_context(|| format!("Unreadable coin book {}", path.display()))?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Saved {
                next_key: FIRST_KEY,
                coins: vec![],
            },
            Err(error) => {
                return Err(error).with_context(|| format!("Cannot read {}", path.display()));
            }
        };
        Ok(Self {
            path: path.to_owned(),
            saved,
        })
    }

    fn save(&self) -> Result<()> {
        let staged = self.path.with_extension("json.tmp");
        std::fs::write(&staged, serde_json::to_vec_pretty(&self.saved)?)
            .and_then(|()| std::fs::rename(&staged, &self.path))
            .with_context(|| format!("Cannot save {}", self.path.display()))
    }

    /// A coin key number that has never been handed out. Saved before returning.
    pub fn reserve_key(&mut self) -> Result<u32> {
        let key = self.saved.next_key;
        self.saved.next_key = key.checked_add(1).context("Out of coin keys")?;
        self.save()?;
        Ok(key)
    }

    /// Never hand out `key`, which is in use, or a lower number.
    pub fn used_key(&mut self, key: u32) -> Result<()> {
        if self.saved.next_key <= key {
            self.saved.next_key = key.checked_add(1).context("Out of coin keys")?;
            self.save()?;
        }
        Ok(())
    }

    pub fn coins(&self) -> &[Coin] {
        &self.saved.coins
    }

    pub fn total(&self) -> u64 {
        self.saved.coins.iter().map(|coin| coin.zatoshis).sum()
    }

    /// Apply a mined transaction: drop the coins it spent, add the ones it made.
    pub fn settle(&mut self, spent: &[Coin], made: &[Coin]) -> Result<()> {
        self.saved.coins.retain(|coin| !spent.contains(coin));
        for coin in made {
            if !self.saved.coins.contains(coin) {
                self.saved.coins.push(coin.clone());
            }
        }
        self.save()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn coin(txid: &str, zatoshis: u64, key_index: u32) -> Coin {
        Coin {
            txid: txid.into(),
            index: 0,
            zatoshis,
            key_index,
        }
    }

    #[test]
    fn key_numbers_survive_a_restart_and_are_never_handed_out_twice() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("coins-w.json");
        let mut book = CoinBook::open(&path).unwrap();
        assert_eq!(book.reserve_key().unwrap(), FIRST_KEY);
        assert_eq!(book.reserve_key().unwrap(), FIRST_KEY + 1);
        let mut reopened = CoinBook::open(&path).unwrap();
        assert_eq!(reopened.reserve_key().unwrap(), FIRST_KEY + 2);
    }

    #[test]
    fn settling_a_transaction_removes_spent_coins_and_adds_new_ones_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("coins-w.json");
        let mut book = CoinBook::open(&path).unwrap();
        let (a, b) = (coin("aa", 5, 1), coin("bb", 7, 2));
        book.settle(&[], std::slice::from_ref(&a)).unwrap();
        book.settle(&[], std::slice::from_ref(&a)).unwrap();
        assert_eq!((book.coins().len(), book.total()), (1, 5));
        book.settle(&[a], std::slice::from_ref(&b)).unwrap();
        assert_eq!(CoinBook::open(&path).unwrap().coins(), [b]);
        std::fs::write(&path, b"not json").unwrap();
        assert!(CoinBook::open(&path).is_err());
    }
}
