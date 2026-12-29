//! What every command needs first: the devnet's current generation and rules,
//! a channel to the wallet server, and the wallets it may spend.
use crate::{
    chain::{Devnet, PinDrift},
    net::{self, Client, Status},
    seeds::Seed,
    wallet::Wallet,
};
use anyhow::{Context, Result, ensure};
use std::path::{Path, PathBuf};
use tonic::transport::Channel;

pub struct Session {
    pub params: Devnet,
    /// Identifies the chain. A reset gives the devnet a new one.
    pub generation: String,
    /// Empty when this build can make proofs the node accepts.
    pub drift: Vec<PinDrift>,
    pub channel: Channel,
    /// Everything kept for this generation.
    pub dir: PathBuf,
    pub birthday: u32,
}

impl Session {
    /// Read the status feed, connect, and prepare this generation's directory
    /// under `state`. A command that sends asks for a devnet whose nodes
    /// agree on the tip (`must_be_synced`); one that only reads does not, so
    /// it also works while one node is a block behind.
    pub async fn start(
        status_url: &str,
        ztreamer: &str,
        state: &Path,
        birthday: u32,
        must_be_synced: bool,
    ) -> Result<Self> {
        let status = Status::fetch(status_url).await?;
        ensure!(
            status.network.synced || !must_be_synced,
            "The devnet reports it is not synced"
        );
        let params = Devnet::new(status.height_of("NU8")?, status.height_of("NU9")?)
            .context("The status feed lists NU9 before NU8")?;
        ensure!(
            birthday < params.nu9(),
            "The wallet birthday must precede NU9 so the closed pools' last block is scanned"
        );
        let channel = net::connect(ztreamer).await?;
        let (chain, tip) = net::tip(&mut Client::new(channel.clone())).await?;
        ensure!(
            chain == "test",
            "Expected a Testnet fork, found chain {chain:?}"
        );
        ensure!(
            tip.height >= u64::from(params.nu9()),
            "NU9 activates at {} and the chain is at {}",
            params.nu9(),
            tip.height
        );
        let generation = status.network.generation.clone();
        ensure!(
            !generation.is_empty()
                && generation
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
            "Unusable generation name"
        );
        let dir = state.join(&generation);
        std::fs::create_dir_all(&dir)
            .with_context(|| format!("Cannot create {}", dir.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
        }
        Ok(Self {
            params,
            generation,
            drift: status.pin_drift(),
            channel,
            dir,
            birthday,
        })
    }

    pub fn client(&self) -> Client {
        Client::new(self.channel.clone())
    }

    /// Open this generation's database for each seed.
    pub async fn wallets(&self, seeds: Vec<Seed>) -> Result<Vec<Wallet>> {
        let prior = net::tree_state(&mut self.client(), self.birthday - 1).await?;
        seeds
            .into_iter()
            .map(|Seed { id, seed }| {
                ensure!(
                    !id.is_empty()
                        && id
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
                    "Wallet id {id:?} cannot name a file"
                );
                let path = self.dir.join(format!("wallet-{id}.sqlite"));
                Wallet::open(&path, &id, self.params, seed, &prior)
            })
            .collect()
    }
}
