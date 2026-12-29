//! Checks the private recovery-path service against the wallet server.
//!
//! A wallet can learn the path of an Ironwood note in two ways: from the
//! blocks the wallet server streams, or from the recovery witness service,
//! which answers encrypted queries so that it cannot tell which note was asked
//! about. Both must give the same path for the same note at the same block.
//! A difference is a finding; a service that is down or behind is only noted.
use crate::{flows::NETWORK, wallet::Wallet};
use anyhow::{Context, Result};
use serde::Serialize;
use std::time::Duration;
use tonic::transport::Channel;
use zakura_pir_client::recovery_witness::{
    Error as PirError, UpdateError,
    transport::{self, Transport},
    update_recovery_witnesses,
};
use zcash_client_backend::{
    data_api::WalletRead,
    proto::{
        recovery::{Block, block::Selector, recovery_client::RecoveryClient},
        service::compact_tx_streamer_client::CompactTxStreamerClient,
    },
    recovery::{
        RecoveryHeadRead, RecoveryRoots, RecoveryTreeRead, update_recovery_trees,
        zakura_recovery_tree::{Pool, RecoveryFrontier, SectionLevel, TreeState},
    },
};

const LEVEL: SectionLevel = SectionLevel::PRODUCTION;

/// Plain HTTPS with a time limit and no redirects, as the service's client asks.
struct Http(reqwest::Client);

impl Http {
    fn new() -> Result<Self> {
        Ok(Self(
            reqwest::Client::builder()
                .timeout(Duration::from_secs(60))
                .redirect(reqwest::redirect::Policy::none())
                .build()?,
        ))
    }

    async fn read(
        reply: reqwest::Result<reqwest::Response>,
        limit: usize,
    ) -> Result<Vec<u8>, PirError> {
        let reply = reply.map_err(|error| PirError::Transport(error.to_string()))?;
        if reply.status() == reqwest::StatusCode::GONE {
            return Err(PirError::Revision);
        }
        if !reply.status().is_success() {
            return Err(PirError::Transport(format!("HTTP {}", reply.status())));
        }
        if reply
            .content_length()
            .is_some_and(|length| length > limit as u64)
        {
            return Err(PirError::Transport("The answer is too large".into()));
        }
        let body = reply
            .bytes()
            .await
            .map_err(|error| PirError::Transport(error.to_string()))?;
        if body.len() > limit {
            return Err(PirError::Transport("The answer is too large".into()));
        }
        Ok(body.to_vec())
    }
}

impl Transport for Http {
    async fn get(&self, url: &str, limit: usize) -> Result<Vec<u8>, PirError> {
        Self::read(self.0.get(url).send().await, limit).await
    }

    async fn post(&self, url: &str, body: Vec<u8>, limit: usize) -> Result<Vec<u8>, PirError> {
        Self::read(self.0.post(url).body(body).send().await, limit).await
    }
}

/// What one comparison found.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case", tag = "result")]
pub enum Check {
    /// Both sources were read at the block `height`, which is `behind` blocks
    /// under the wallet's tip.
    Compared {
        height: u32,
        behind: u32,
        /// Notes whose two paths were compared.
        compared: usize,
        /// Notes one source had no path for, so nothing could be compared.
        missing: usize,
        /// Tree positions of the notes whose two paths differ.
        differing: Vec<u32>,
    },
    /// The service's description of the tree, or a row it served, does not fit
    /// the tree the wallet server reports for the same block.
    Disagrees { height: u32, why: String },
    /// Nothing could be compared: the service is down, ahead of the wallet, or
    /// on a block the wallet does not know.
    Unavailable { why: String },
}

impl Check {
    /// Whether the two sources contradict each other.
    pub fn is_finding(&self) -> bool {
        match self {
            Self::Compared { differing, .. } => !differing.is_empty(),
            Self::Disagrees { .. } => true,
            Self::Unavailable { .. } => false,
        }
    }
}

/// Compare the paths of `wallet`'s unspent Ironwood notes as the service at
/// `origin` gives them with the paths built from the wallet server's blocks.
/// The wallet must be scanned to the tip.
pub async fn cross_check(wallet: &mut Wallet, channel: Channel, origin: &str) -> Result<Check> {
    let unavailable = |why: String| Ok(Check::Unavailable { why });
    let http = Http::new()?;
    let head = match transport::head(origin, &http, NETWORK, Pool::Ironwood).await {
        Ok(head) => head,
        Err(error) => return unavailable(format!("No head: {error}")),
    };
    let height = head.block().height;
    let tip = wallet
        .scanned()?
        .context("The wallet has scanned nothing")?;
    let Some(hash) = wallet.db.get_block_hash(height.into())? else {
        return unavailable(format!(
            "The service is at block {height}, which the wallet at {tip} has not scanned"
        ));
    };

    // The tree the wallet server reports after the same block.
    let reply = match RecoveryClient::new(channel.clone())
        .get_recovery_tree_state(Block {
            selector: Some(Selector::Hash(hash.0.to_vec())),
        })
        .await
    {
        Ok(reply) => reply.into_inner(),
        Err(status) => return unavailable(format!("No tree at block {height}: {status}")),
    };
    let Some(state) = reply.ironwood else {
        return unavailable(format!(
            "The wallet server has no Ironwood tree at {height}"
        ));
    };
    let frontier = RecoveryFrontier::from_bytes(Pool::Ironwood, &state.frontier)
        .context("Unreadable Ironwood frontier")?;
    let Some(root) = frontier.root() else {
        return unavailable("The Ironwood pool is empty".into());
    };
    anyhow::ensure!(
        frontier.notes() == state.notes && reply.height == height,
        "The wallet server's tree does not match its own frontier"
    );
    let trusted = TreeState {
        height,
        block_hash: hash.0,
        notes: state.notes,
        root,
    };

    match update_recovery_witnesses(origin, &http, NETWORK, &mut wallet.db, &head, &trusted).await {
        Ok(()) => {}
        Err(UpdateError::Pir(error)) => return unavailable(format!("No rows: {error}")),
        Err(UpdateError::NotInWalletChain(at)) => {
            return unavailable(format!("Block {at} left the wallet's chain"));
        }
        Err(UpdateError::Wallet(error)) => return Err(error.into()),
        Err(error) => {
            return Ok(Check::Disagrees {
                height,
                why: error.to_string(),
            });
        }
    }

    // The other way to the same paths, anchored at the same block.
    let roots = RecoveryRoots::stored(Pool::Ironwood, LEVEL).trust(trusted);
    let mut blocks = CompactTxStreamerClient::new(channel);
    if let Err(error) =
        update_recovery_trees(&mut blocks, &wallet.params, &mut wallet.db, &[roots]).await
    {
        return unavailable(format!("No paths from blocks at {height}: {error:?}"));
    }
    let positions: Vec<u32> = wallet
        .db
        .recovery_head_notes()?
        .into_iter()
        .map(|note| note.position)
        .filter(|position| u64::from(*position) < trusted.notes)
        .collect();
    let from_blocks = wallet
        .db
        .get_recovery_paths(LEVEL, Pool::Ironwood, &positions, &trusted)?;
    let (mut compared, mut missing, mut differing) = (0, 0, vec![]);
    for (position, from_blocks) in positions.iter().zip(from_blocks) {
        let private = wallet.db.get_recovery_path_at_head(*position, &trusted)?;
        match (private, from_blocks) {
            (Some(private), Some(from_blocks)) => {
                compared += 1;
                if private != from_blocks {
                    differing.push(*position);
                }
            }
            _ => missing += 1,
        }
    }
    Ok(Check::Compared {
        height,
        behind: tip.saturating_sub(height),
        compared,
        missing,
        differing,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_contradiction_is_a_finding() {
        let compared = |differing| Check::Compared {
            height: 10,
            behind: 2,
            compared: 3,
            missing: 0,
            differing,
        };
        assert!(!compared(vec![]).is_finding());
        assert!(compared(vec![7]).is_finding());
        assert!(
            Check::Disagrees {
                height: 10,
                why: "wrong root".into()
            }
            .is_finding()
        );
        assert!(
            !Check::Unavailable {
                why: "HTTP 503".into()
            }
            .is_finding()
        );
    }
}
