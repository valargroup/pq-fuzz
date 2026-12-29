//! Claims from the devnet's faucet.
//!
//! The faucet pays post-quantum transparent coins, which is enough to shield
//! and then unshield. It cannot make Sapling, Orchard or old-key Ironwood
//! notes: those pools closed at NU9.
use crate::flows::{Coin, txid_bytes};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use zcash_client_backend::pq_transparent::PqExportedReceiver;
use zcash_primitives::transaction::{Transaction, v7::pq_output_index};

/// The faucet's answer to a claim.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Receipt {
    /// Zatoshis paid, which can be less than asked for.
    pub sent: u64,
    #[serde(default)]
    pub confirmed: bool,
    /// The paying transactions, in display order.
    pub txids: Vec<String>,
}

/// The faucet beside the status feed at `status_url`.
pub fn url(status_url: &str) -> Result<String> {
    let base = status_url
        .strip_suffix("/api/status")
        .context("The status feed's address does not end in /api/status")?;
    Ok(format!("{base}/api/faucet"))
}

/// Ask the faucet for `taz` whole TAZ at `address`. `id` names the claim, so
/// asking again with the same `id` returns the first answer instead of paying twice.
pub async fn claim(
    status_url: &str,
    generation: &str,
    address: &str,
    taz: u64,
    id: &str,
) -> Result<Receipt> {
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(120))
        .build()?;
    let reply = http
        .post(url(status_url)?)
        .json(&serde_json::json!({
            "generation": generation,
            "address": address,
            "amount": taz,
            "id": id,
        }))
        .send()
        .await
        .context("The faucet did not answer")?;
    let status = reply.status();
    let body: serde_json::Value = reply.json().await.context("Unreadable faucet answer")?;
    if !status.is_success() {
        let reason = body["error"].as_str().unwrap_or("no reason given");
        bail!("The faucet refused ({status}): {reason}");
    }
    ensure!(
        body["generation"].as_str() == Some(generation),
        "The faucet answered for another generation"
    );
    serde_json::from_value(body).context("Unexpected faucet answer")
}

/// The coins that the mined transaction `tx` pays to `key`.
pub fn paid(tx: &Transaction, key: &PqExportedReceiver, key_index: u32) -> Result<Vec<Coin>> {
    let txid = tx.txid().to_string();
    // Proves the ID survives the trip back to the bytes a lookup needs.
    txid_bytes(&txid)?;
    let legacy = tx
        .transparent_bundle()
        .map_or(0, |bundle| bundle.vout.len());
    let outputs = tx.pq_parts().map_or(&[][..], |parts| parts.outputs());
    outputs
        .iter()
        .enumerate()
        .filter(|(_, output)| output.commitment() == key.receiver.commitment())
        .map(|(j, output)| {
            Ok(Coin {
                txid: txid.clone(),
                index: pq_output_index(legacy, j).context("Output index out of range")?,
                zatoshis: u64::from(output.value()),
                key_index,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_faucet_sits_beside_the_status_feed() {
        assert_eq!(
            url("https://devnet.example/api/status").unwrap(),
            "https://devnet.example/api/faucet"
        );
        assert!(url("https://devnet.example/status").is_err());
    }

    #[test]
    fn a_receipt_reads_with_or_without_the_confirmed_flag() {
        let receipt: Receipt =
            serde_json::from_str(r#"{"generation":"g","sent":100,"requested":1,"txids":["ab"]}"#)
                .unwrap();
        assert_eq!((receipt.sent, receipt.confirmed), (100, false));
        assert_eq!(receipt.txids, ["ab"]);
    }
}
