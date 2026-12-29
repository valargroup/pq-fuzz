//! Checks the private recovery-path service against the wallet server.
//!
//! A wallet can learn the path of an Ironwood note in two ways: from the
//! blocks the wallet server streams, or from the recovery witness service,
//! which answers encrypted queries so that it cannot tell which note was asked
//! about. Both must give the same path for the same note at the same block.
//!
//! Each check asks the service afresh: its description of the tree is held
//! against the tree the wallet server reports for the same block, and a row
//! is fetched for every note of the wallet, whatever the wallet has stored.
//! Nothing the service says is written to the wallet. A service that
//! contradicts the wallet server is a finding; one that is down, behind or on
//! another block is only noted.
use crate::{flows::NETWORK, wallet::Wallet};
use anyhow::{Context, Result};
use rand::RngExt;
use serde::Serialize;
use std::{collections::BTreeMap, time::Duration};
use tonic::transport::Channel;
use zakura_pir_client::recovery_witness::{
    Error as PirError, LAYOUT,
    transport::{self, Transport},
};
use zcash_client_backend::{
    data_api::WalletRead,
    proto::{
        recovery::{Block, block::Selector, recovery_client::RecoveryClient},
        service::compact_tx_streamer_client::CompactTxStreamerClient,
    },
    recovery::{
        RecoveryHeadRead, RecoveryRoots, RecoveryTreeRead, update_recovery_trees,
        zakura_recovery_tree::{
            Head, HeadCheckError, Pool, RecoveryFrontier, SectionLevel, TreeState,
        },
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
        // The table was replaced since the head was read: an outage for
        // this check, not a statement about the service's data.
        if reply.status() == reqwest::StatusCode::GONE {
            return Err(PirError::Transport("HTTP 410: the table changed".into()));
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
        /// Full groups of notes in the tree, each with a row at the service.
        full_groups: u32,
        /// Rows fetched from the service that fit the wallet server's tree:
        /// one for each full group holding a note of the wallet, or one
        /// picked at random when the wallet has no note in a full group.
        rows: usize,
        /// Notes whose two paths were compared. A note in the last,
        /// unfinished group needs no row: the service's description of the
        /// tree gives its path.
        compared: usize,
        /// Notes the blocks gave no path for, so nothing could be compared.
        missing: usize,
        /// Tree positions of the notes whose two paths differ, or for which
        /// the service gave no usable path.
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

/// Whether a failed request says nothing about the service's data: it could
/// not be reached, it moved to a new table in between, or it speaks a format
/// this build does not.
fn outage(error: &PirError) -> bool {
    matches!(error, PirError::Transport(_) | PirError::Unsupported)
}

/// Whether the service has moved to another block or table since `head` was
/// read. An answer that does not fit `head` then proves nothing.
async fn moved_on(origin: &str, http: &Http, head: &Head) -> bool {
    transport::head(origin, http, NETWORK, Pool::Ironwood)
        .await
        .map_or(true, |now| now.block() != head.block())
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
    let disagrees = |why: String| Ok(Check::Disagrees { height, why });
    let checked = match head.check(&trusted) {
        Ok(checked) => checked,
        // Another block at the same height: a fork, or a block since replaced.
        Err(HeadCheckError::WrongBlockHash) => {
            return unavailable(format!(
                "The service holds another block at height {height}"
            ));
        }
        Err(error) => return disagrees(error.to_string()),
    };

    // A row for every note in a full group, asked for afresh.
    let notes: Vec<_> = wallet
        .db
        .recovery_head_notes()?
        .into_iter()
        .filter(|note| u64::from(note.position) < trusted.notes)
        .collect();
    let full_groups = checked.table_groups();
    let mut groups: Vec<u32> = notes
        .iter()
        .map(|note| LAYOUT.group_of(note.position))
        .filter(|group| *group < full_groups)
        .collect();
    // The wallet needs no row: ask for one anyway, so the service's answers
    // are held against the wallet server's tree in every check.
    if groups.is_empty() && full_groups > 0 {
        groups.push(rand::rng().random_range(0..full_groups));
    }
    let mut rows = BTreeMap::new();
    if !groups.is_empty() {
        let client = match transport::open(origin, &http, &checked, NETWORK).await {
            Ok(Some(client)) => client,
            Ok(None) => return disagrees("The service names no table for its full groups".into()),
            Err(PirError::Endpoint(error)) => return Err(error.into()),
            Err(error) if outage(&error) || moved_on(origin, &http, &head).await => {
                return unavailable(format!("No table: {error}"));
            }
            Err(error) => return disagrees(format!("Table: {error}")),
        };
        rows = match transport::fetch(origin, &http, &client, groups).await {
            Ok(rows) => rows,
            Err(error) if outage(&error) || moved_on(origin, &http, &head).await => {
                return unavailable(format!("No rows: {error}"));
            }
            Err(error) => return disagrees(format!("Rows: {error}")),
        };
    }

    // The other way to the same paths, anchored at the same block.
    let roots = RecoveryRoots::stored(Pool::Ironwood, LEVEL).trust(trusted);
    let mut blocks = CompactTxStreamerClient::new(channel);
    if let Err(error) =
        update_recovery_trees(&mut blocks, &wallet.params, &mut wallet.db, &[roots]).await
    {
        return unavailable(format!("No paths from blocks at {height}: {error:?}"));
    }
    let positions: Vec<u32> = notes.iter().map(|note| note.position).collect();
    let from_blocks = wallet
        .db
        .get_recovery_paths(LEVEL, Pool::Ironwood, &positions, &trusted)?;
    let (mut compared, mut missing, mut differing) = (0, 0, vec![]);
    for (note, from_blocks) in notes.iter().zip(from_blocks) {
        let Some(from_blocks) = from_blocks else {
            missing += 1;
            continue;
        };
        // The lower part of the path comes from the row just fetched, never
        // from what the wallet has stored.
        let row = rows.get(&LAYOUT.group_of(note.position));
        let private = row
            .map(|row| row.siblings(note.position, &note.leaf))
            .transpose()
            .and_then(|lower| checked.path(note.position, &note.leaf, lower.as_ref()));
        compared += 1;
        if private.as_ref().ok() != Some(from_blocks.path()) {
            differing.push(note.position);
        }
    }
    Ok(Check::Compared {
        height,
        behind: tip.saturating_sub(height),
        full_groups,
        rows: rows.len(),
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
            full_groups: 4,
            rows: 2,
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
