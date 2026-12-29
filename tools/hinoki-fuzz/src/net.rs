//! The two services the fuzzer talks to: the wallet server (Ztreamer, a
//! lightwalletd-compatible gRPC service) and the devnet's status feed. There is
//! no node RPC on the devnet, so everything is done as a wallet would do it.
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use std::{collections::BTreeMap, time::Duration};
use tonic::transport::{Channel, ClientTlsConfig, Endpoint};
use zcash_client_backend::proto::{
    compact_formats::CompactBlock,
    service::{
        BlockId, BlockRange, ChainSpec, Empty, PoolType, RawTransaction, TreeState, TxFilter,
        compact_tx_streamer_client::CompactTxStreamerClient,
    },
};

pub type Client = CompactTxStreamerClient<Channel>;

/// Open one channel to the wallet server. `https` URLs use the public web roots.
pub async fn connect(url: &str) -> Result<Channel> {
    let mut endpoint = Endpoint::from_shared(url.to_owned())?
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(120));
    if url.starts_with("https://") {
        endpoint = endpoint.tls_config(ClientTlsConfig::new().with_webpki_roots())?;
    }
    endpoint
        .connect()
        .await
        .with_context(|| format!("Cannot reach the wallet server at {url}"))
}

/// The server's chain name and tip.
pub async fn tip(client: &mut Client) -> Result<(String, BlockId)> {
    let info = client.get_lightd_info(Empty {}).await?.into_inner();
    let tip = client.get_latest_block(ChainSpec {}).await?.into_inner();
    Ok((info.chain_name, tip))
}

/// The note commitment trees as of the end of `height`.
pub async fn tree_state(client: &mut Client, height: u32) -> Result<TreeState> {
    let state = client
        .get_tree_state(BlockId {
            height: height.into(),
            hash: vec![],
        })
        .await
        .with_context(|| format!("No tree state at block {height}"))?
        .into_inner();
    ensure!(state.height == u64::from(height), "Wrong tree state height");
    Ok(state)
}

/// Compact blocks `start..=end`, in order, with the outputs of all three shielded pools.
pub async fn blocks(client: &mut Client, start: u32, end: u32) -> Result<Vec<CompactBlock>> {
    let id = |height: u32| {
        Some(BlockId {
            height: height.into(),
            hash: vec![],
        })
    };
    let mut stream = client
        .get_block_range(BlockRange {
            start: id(start),
            end: id(end),
            pool_types: vec![
                PoolType::Sapling as i32,
                PoolType::Orchard as i32,
                PoolType::Ironwood as i32,
            ],
        })
        .await?
        .into_inner();
    let mut blocks = vec![];
    while let Some(block) = stream.message().await? {
        ensure!(
            block.height == u64::from(start) + blocks.len() as u64,
            "Missing or reordered block {}",
            block.height
        );
        blocks.push(block);
    }
    ensure!(
        blocks.len() as u64 == u64::from(end - start) + 1,
        "The wallet server returned {} of {} blocks",
        blocks.len(),
        end - start + 1
    );
    Ok(blocks)
}

/// Where the wallet server says a transaction is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Seen {
    /// Neither mined nor in the mempool.
    Absent,
    /// In the mempool, with these bytes.
    Mempool(Vec<u8>),
    /// Mined on the best chain at this height, with these bytes.
    Mined(u32, Vec<u8>),
    /// Mined, but in a block that is no longer on the best chain.
    Orphaned(Vec<u8>),
}

/// Look a transaction up by ID. A transport failure is an error, never
/// [`Seen::Absent`]: an outage must not look like an eviction.
pub async fn lookup(client: &mut Client, txid: [u8; 32]) -> Result<Seen> {
    let filter = TxFilter {
        block: None,
        index: 0,
        hash: txid.to_vec(),
    };
    match client.get_transaction(filter).await {
        Ok(reply) => {
            let RawTransaction { data, height } = reply.into_inner();
            Ok(match height {
                0 => Seen::Mempool(data),
                u64::MAX => Seen::Orphaned(data),
                mined => Seen::Mined(u32::try_from(mined).context("Invalid mined height")?, data),
            })
        }
        Err(status) if status.code() == tonic::Code::NotFound => Ok(Seen::Absent),
        Err(status) => Err(status).context("Transaction lookup failed"),
    }
}

/// The node's answer to a submission: `Ok` when it entered the mempool, or
/// the node's rejection code and message.
pub async fn submit(
    client: &mut Client,
    data: Vec<u8>,
) -> Result<std::result::Result<(), (i32, String)>> {
    let reply = client
        .send_transaction(RawTransaction { data, height: 0 })
        .await
        .context("Submission failed before the node answered")?
        .into_inner();
    Ok(if reply.error_code == 0 {
        Ok(())
    } else {
        Err((reply.error_code, reply.error_message))
    })
}

/// The devnet status feed.
#[derive(Clone, Debug, Deserialize)]
pub struct Status {
    pub network: Network,
    #[serde(default)]
    pub sources: Sources,
}

#[derive(Clone, Debug, Deserialize)]
pub struct Network {
    /// Changes whenever the devnet is reset to an earlier chain.
    pub generation: String,
    pub height: u32,
    /// Hash of the block at `height`, in display order.
    pub tip: String,
    pub synced: bool,
    /// Upgrade name to activation height.
    pub schedule: BTreeMap<String, u32>,
    /// The newest blocks, with their sizes.
    #[serde(default)]
    pub blocks: Vec<FeedBlock>,
}

/// What the feed says about one block.
#[derive(Clone, Debug, Deserialize)]
pub struct FeedBlock {
    pub height: u32,
    /// In display order.
    #[serde(default)]
    pub hash: String,
    /// All of them, the miner's own included.
    pub transactions: u64,
    /// The whole block.
    pub bytes: u64,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct Sources {
    /// Repository to the builds running on the devnet.
    #[serde(default)]
    pub deployed: BTreeMap<String, Vec<Deployed>>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct Deployed {
    pub commit: String,
    #[serde(default)]
    pub base: Option<String>,
}

impl Status {
    pub async fn fetch(url: &str) -> Result<Self> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(20))
            .build()?;
        let reply = http.get(url).send().await?.error_for_status()?;
        reply.json().await.context("Unreadable devnet status feed")
    }

    pub fn height_of(&self, upgrade: &str) -> Result<u32> {
        self.network
            .schedule
            .get(upgrade)
            .copied()
            .with_context(|| format!("The status feed has no {upgrade} height"))
    }

    fn deployed(&self, repository: &str) -> Option<&Deployed> {
        self.sources.deployed.get(repository)?.first()
    }

    /// Differences between the deployed commits and this build's pins.
    pub fn pin_drift(&self) -> Vec<crate::chain::PinDrift> {
        crate::chain::pin_drift(
            self.deployed("zakura-core/common")
                .map(|d| d.commit.as_str()),
            self.deployed("zakura-core/wallet-libraries")
                .map(|d| (d.commit.as_str(), d.base.as_deref())),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::{COMMON_PIN, WALLET_PIN};

    #[test]
    fn the_feed_gives_the_generation_the_schedule_and_the_deployed_commits() {
        let feed = format!(
            r#"{{"now":1,"network":{{"generation":"g1","height":10,"tip":"ab","synced":true,
            "schedule":{{"NU8":4726000,"NU9":4795153}},"extra":[1,2]}},
            "sources":{{"deployed":{{
              "zakura-core/common":[{{"commit":"{COMMON_PIN}","pr":1308}}],
              "zakura-core/wallet-libraries":[{{"commit":"local","base":"{WALLET_PIN}"}}]}}}}}}"#
        );
        let status: Status = serde_json::from_str(&feed).unwrap();
        assert_eq!(status.network.generation, "g1");
        assert_eq!(status.height_of("NU9").unwrap(), 4_795_153);
        assert!(status.height_of("NU10").is_err());
        assert!(status.pin_drift().is_empty());

        let moved = feed.replace(COMMON_PIN, "0000");
        let status: Status = serde_json::from_str(&moved).unwrap();
        assert_eq!(status.pin_drift()[0].repository, "zakura-core/common");
    }

    #[test]
    fn a_feed_without_sources_checks_no_pins() {
        let status: Status = serde_json::from_str(
            r#"{"network":{"generation":"g","height":1,"tip":"","synced":false,"schedule":{}}}"#,
        )
        .unwrap();
        assert!(status.pin_drift().is_empty());
    }
}
