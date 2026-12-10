//! Tip-consistent, raw-transaction-verified treasury UTXO inventory discovery.

use std::collections::{HashMap, HashSet};

use eyre::{ensure, eyre, Result, WrapErr};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use zakura_chain::{
    serialization::ZcashDeserializeInto,
    transaction::Transaction,
    transparent::OutPoint,
};

use super::{
    format_outpoint,
    funding::{sort_coins_canonical, VerifiedLegacyCoin},
    keys::TreasuryKey,
    rpc::{normalize_block_hash, RpcClient},
    state::{RunState, TrackedUtxo},
    OutputKind,
};

/// Maximum number of snapshot retry attempts if the chain tip advances mid-read.
const MAX_SNAPSHOT_RETRIES: usize = 6;

/// Per-owner inventory summary.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerBalanceSummary {
    /// Owner P2PKH address.
    pub address: String,
    /// Compressed secp256k1 public key hex.
    pub pubkey_hex: String,
    /// Confirmed eligible spendable balance in zatoshis.
    pub eligible_zats: i64,
    /// Number of eligible unspent UTXOs.
    pub eligible_utxo_count: usize,
    /// Number of confirmed UTXOs excluded because they are reserved by pending run work.
    pub reserved_utxo_count: usize,
    /// Balance excluded because it is reserved.
    pub reserved_zats: i64,
    /// True when this key currently has zero eligible and zero reserved confirmed balance.
    pub awaiting_funds: bool,
}

/// Complete tip-consistent inventory snapshot.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InventorySnapshot {
    /// Active chain tip height at which this snapshot was verified.
    pub tip_height: u32,
    /// Active chain tip block hash at which this snapshot was verified.
    pub tip_hash: String,
    /// Total eligible spendable legacy balance across all supplied keys in zatoshis.
    pub total_eligible_legacy_zats: i64,
    /// Total reserved legacy balance across supplied keys in zatoshis.
    pub total_reserved_legacy_zats: i64,
    /// Total controlled unspent PQ balance tracked in the journal (awaiting spend/rollover).
    pub total_controlled_pq_zats: i64,
    /// Per-owner balances (preserving deduplicated `--key-file` order).
    pub owners: Vec<OwnerBalanceSummary>,
    /// All eligible verified legacy coins (canonical descending-value order).
    pub eligible_coins: Vec<VerifiedLegacyCoin>,
    /// All active-chain verified legacy coins (eligible + reserved), used for opening/receipt tracking.
    #[serde(skip_serializing)]
    pub all_verified_legacy_coins: Vec<VerifiedLegacyCoin>,
    /// Controlled unspent PQ outputs tracked in the journal.
    pub controlled_pq_coins: Vec<TrackedUtxo>,
    /// Diagnostic counts of filtered candidates.
    pub excluded_coinbase: usize,
    /// Candidates excluded at or below `seed.height`.
    pub excluded_at_or_below_seed: usize,
    /// Candidates excluded because a mempool transaction spends them.
    pub excluded_mempool_spent: usize,
    /// Candidates excluded because they are reserved in the journal.
    pub excluded_reserved: usize,
    /// Candidates excluded because their script did not match the owner's P2PKH descriptor.
    pub excluded_non_p2pkh: usize,
}

/// Returns every outpoint spent by any transaction currently in the node's mempool
/// (checking both legacy `inputs` and `pq_inputs`).
pub async fn fetch_mempool_spent_outpoints(rpc: &RpcClient) -> Result<HashSet<OutPoint>> {
    let txids: Vec<String> = serde_json::from_value(
        rpc.call("getrawmempool", json!([]))
            .await
            .wrap_err("querying getrawmempool")?,
    )
    .wrap_err("parsing getrawmempool array")?;

    let mut spent = HashSet::new();
    for txid in txids {
        // A transaction can confirm or leave the mempool between getrawmempool and getrawtransaction.
        let Ok(raw_val) = rpc.call("getrawtransaction", json!([txid, 0])).await else {
            continue;
        };
        let Some(raw_hex) = raw_val.as_str() else {
            continue;
        };
        let Ok(bytes) = hex::decode(raw_hex) else {
            continue;
        };
        let Ok(tx) = bytes.as_slice().zcash_deserialize_into::<Transaction>() else {
            continue;
        };
        for inp in tx.inputs() {
            if let Some(op) = inp.outpoint() {
                spent.insert(op);
            }
        }
        for pq_in in tx.pq_inputs() {
            spent.insert(pq_in.outpoint);
        }
    }
    Ok(spent)
}

/// Queries the node's current tip `(height, best_block_hash)` atomically via
/// `getblockchaininfo` (falling back to `getblockcount`/`getbestblockhash`), and checks
/// that the node is not lagging headers when `headers` is reported.
pub async fn fetch_tip(rpc: &RpcClient) -> Result<(u32, String)> {
    if let Ok(info) = rpc.call("getblockchaininfo", json!([])).await {
        if let Some(blocks) = info
            .get("blocks")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
        {
            if let Some(headers) = info
                .get("headers")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok())
            {
                ensure!(
                    headers.saturating_sub(blocks) <= 2,
                    "node or address index appears unsynchronized (blocks={blocks}, headers={headers})"
                );
            }
            if let Some(hash_str) = info.get("bestblockhash").and_then(Value::as_str) {
                let hash = normalize_block_hash(hash_str)?;
                return Ok((blocks, hash));
            }
        }
    }
    let height: u32 = serde_json::from_value(
        rpc.call("getblockcount", json!([]))
            .await
            .wrap_err("querying getblockcount")?,
    )
    .wrap_err("parsing getblockcount")?;
    let hash_str: String = serde_json::from_value(
        rpc.call("getbestblockhash", json!([]))
            .await
            .wrap_err("querying getbestblockhash")?,
    )
    .wrap_err("parsing getbestblockhash")?;
    let hash = normalize_block_hash(&hash_str).wrap_err("normalizing getbestblockhash")?;
    Ok((height, hash))
}

/// Fetches a tip-consistent, raw-tx-verified inventory snapshot for `treasury_keys`.
///
/// Deduplicates repeated keys by compressed public key internally, and fails with a distinct
/// error if the node's address index is unavailable or unsynchronized (never silently returning zero).
pub async fn snapshot_inventory(
    rpc: &RpcClient,
    state: &RunState,
    treasury_keys: &[TreasuryKey],
) -> Result<InventorySnapshot> {
    ensure!(!treasury_keys.is_empty(), "no treasury keys supplied");

    // Deduplicate supplied keys by compressed public key preserving first occurrence.
    let mut seen_pks: HashSet<[u8; 33]> = HashSet::new();
    let mut dedup_keys: Vec<&TreasuryKey> = Vec::with_capacity(treasury_keys.len());
    for key in treasury_keys {
        if seen_pks.insert(key.compressed_pubkey()) {
            dedup_keys.push(key);
        }
    }

    let address_list: Vec<String> = dedup_keys
        .iter()
        .map(|k| k.address_string())
        .collect();

    let seed_height = state.manifest.seed.height;

    'snapshot: for _attempt in 0..MAX_SNAPSHOT_RETRIES {
        let (tip_h_before, tip_hash_before) = fetch_tip(rpc).await?;

        // Batch all owner addresses through getaddressutxos.
        // Any RPC/HTTP/schema failure here is reported as an address-index error (NOT zero!).
        let utxos_val = rpc
            .call("getaddressutxos", json!([{ "addresses": address_list }]))
            .await
            .map_err(|e| {
                eyre!("address index unavailable or unsynchronized during getaddressutxos: {e}")
            })?;
        let utxo_entries = utxos_val.as_array().ok_or_else(|| {
            eyre!(
                "address index unavailable or malformed: getaddressutxos did not return an array"
            )
        })?;

        let mempool_spent = fetch_mempool_spent_outpoints(rpc).await?;

        let mut seen_outpoints: HashSet<OutPoint> = HashSet::new();
        let mut raw_tx_cache: HashMap<String, (Transaction, String, u32)> = HashMap::new();
        let mut block_hash_cache: HashMap<u32, String> = HashMap::new();

        let mut eligible_coins: Vec<VerifiedLegacyCoin> = Vec::new();
        let mut all_verified_legacy_coins: Vec<VerifiedLegacyCoin> = Vec::new();
        let mut excluded_coinbase = 0usize;
        let mut excluded_at_or_below_seed = 0usize;
        let mut excluded_mempool_spent = 0usize;
        let mut excluded_reserved = 0usize;
        let mut excluded_non_p2pkh = 0usize;

        let mut eligible_by_owner: HashMap<String, (i64, usize)> = HashMap::new();
        let mut reserved_by_owner: HashMap<String, (i64, usize)> = HashMap::new();

        for entry in utxo_entries {
            let txid_str = entry
                .get("txid")
                .and_then(Value::as_str)
                .ok_or_else(|| eyre!("getaddressutxos entry missing string `txid`"))?;
            let output_index: u32 = entry
                .get("outputIndex")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok())
                .ok_or_else(|| eyre!("getaddressutxos entry missing integer `outputIndex`"))?;
            let satoshis: i64 = entry
                .get("satoshis")
                .and_then(Value::as_i64)
                .ok_or_else(|| eyre!("getaddressutxos entry missing integer `satoshis`"))?;
            let height: u32 = entry
                .get("height")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok())
                .ok_or_else(|| eyre!("getaddressutxos entry missing integer `height`"))?;
            let reported_addr = entry
                .get("address")
                .and_then(Value::as_str)
                .unwrap_or_default();

            let outpoint = OutPoint {
                hash: txid_str
                    .parse()
                    .wrap_err_with(|| format!("invalid txid {txid_str:?} in getaddressutxos"))?,
                index: output_index,
            };

            // Deduplicate candidate outpoints.
            if !seen_outpoints.insert(outpoint) {
                continue;
            }

            // Exclude outputs at or below the fork seed height (and require >= 1 confirmation).
            if height <= seed_height {
                excluded_at_or_below_seed += 1;
                continue;
            }
            if height > tip_h_before {
                // Tip moved ahead of our initial read; retry the full snapshot!
                continue 'snapshot;
            }

            // Verify creating transaction and active block inclusion.
            let (tx, active_bh, tx_height) =
                if let Some(cached) = raw_tx_cache.get(txid_str) {
                    cached.clone()
                } else {
                    let verbose = rpc
                        .call("getrawtransaction", json!([txid_str, 1]))
                        .await
                        .wrap_err_with(|| format!("fetching creating transaction {txid_str}"))?;
                    let raw_hex = match verbose.get("hex").and_then(Value::as_str) {
                        Some(h) => h.to_string(),
                        None => serde_json::from_value(
                            rpc.call("getrawtransaction", json!([txid_str, 0]))
                                .await
                                .wrap_err_with(|| format!("fetching raw hex for {txid_str}"))?,
                        )?,
                    };
                    let raw_bytes = hex::decode(&raw_hex)
                        .wrap_err_with(|| format!("decoding raw hex for {txid_str}"))?;
                    let decoded: Transaction = raw_bytes
                        .as_slice()
                        .zcash_deserialize_into()
                        .wrap_err_with(|| format!("deserializing creating tx {txid_str}"))?;
                    ensure!(
                        decoded.hash().to_string() == txid_str,
                        "creating txid mismatch: decoded {} vs indexed {txid_str}",
                        decoded.hash()
                    );

                    // Confirm active-chain block hash at `height`.
                    let active_block_hash = if let Some(bh) = block_hash_cache.get(&height) {
                        bh.clone()
                    } else {
                        let bh_str: String = serde_json::from_value(
                            rpc.call("getblockhash", json!([height]))
                                .await
                                .wrap_err_with(|| format!("getblockhash({height})"))?,
                        )?;
                        let norm = normalize_block_hash(&bh_str)?;
                        block_hash_cache.insert(height, norm.clone());
                        norm
                    };

                    if let Some(tx_bh) = verbose.get("blockhash").and_then(Value::as_str) {
                        let tx_bh_norm = normalize_block_hash(tx_bh)?;
                        if tx_bh_norm != active_block_hash {
                            // Chain tip likely reorged mid-read; retry full snapshot!
                            continue 'snapshot;
                        }
                    } else {
                        // Fallback: verify txid appears in active block's transaction list.
                        let blk = rpc
                            .call("getblock", json!([active_block_hash, 1]))
                            .await
                            .wrap_err_with(|| format!("fetching active block {active_block_hash}"))?;
                        let blk_txs: Vec<String> = blk
                            .get("tx")
                            .and_then(|v| serde_json::from_value(v.clone()).ok())
                            .ok_or_else(|| eyre!("missing `tx` list in block {active_block_hash}"))?;
                        if !blk_txs.iter().any(|t| t == txid_str) {
                            continue 'snapshot;
                        }
                    }

                    let tuple = (decoded, active_block_hash, height);
                    raw_tx_cache.insert(txid_str.to_string(), tuple.clone());
                    tuple
                };

            // Exclude coinbase outputs.
            if tx.is_coinbase() {
                excluded_coinbase += 1;
                continue;
            }

            // Verify legacy output index, value, and exact P2PKH script match against an owned key.
            let Some(out) = tx.outputs().get(usize::try_from(output_index).unwrap_or(usize::MAX))
            else {
                excluded_non_p2pkh += 1;
                continue;
            };
            let actual_val = i64::from(out.value);
            ensure!(
                actual_val == satoshis,
                "UTXO {}:{} value mismatch: index reports {satoshis}, raw tx has {actual_val}",
                txid_str,
                output_index
            );

            // Find exact matching treasury owner by scriptPubKey (never trusting `address` alone).
            let matched_key = dedup_keys
                .iter()
                .copied()
                .find(|k| k.p2pkh_script() == &out.lock_script);
            let Some(owner_key) = matched_key else {
                excluded_non_p2pkh += 1;
                continue;
            };
            if !reported_addr.is_empty() && reported_addr != owner_key.address_string() {
                // Index address label disagreed with actual P2PKH script owner.
                excluded_non_p2pkh += 1;
                continue;
            }

            let coin = VerifiedLegacyCoin {
                outpoint,
                value_zats: actual_val,
                script_pubkey: out.lock_script.as_raw_bytes().to_vec(),
                owner_address: owner_key.address_string(),
                height: tx_height,
                block_hash: active_bh,
            };

            // Exclude mempool-spent outputs from spendable eligibility and active owned reconciliation.
            if mempool_spent.contains(&outpoint) {
                excluded_mempool_spent += 1;
                continue;
            }

            let op_str = format_outpoint(&outpoint);
            if state.is_outpoint_reserved(&op_str) {
                excluded_reserved += 1;
                let entry = reserved_by_owner
                    .entry(owner_key.address_string())
                    .or_insert((0, 0));
                entry.0 = entry
                    .0
                    .checked_add(actual_val)
                    .ok_or_else(|| eyre!("reserved balance overflow"))?;
                entry.1 += 1;
                all_verified_legacy_coins.push(coin);
                continue;
            }

            let entry = eligible_by_owner
                .entry(owner_key.address_string())
                .or_insert((0, 0));
            entry.0 = entry
                .0
                .checked_add(actual_val)
                .ok_or_else(|| eyre!("eligible balance overflow"))?;
            entry.1 += 1;
            eligible_coins.push(coin.clone());
            all_verified_legacy_coins.push(coin);
        }

        // Verify chain tip did not change during the read.
        let (tip_h_after, tip_hash_after) = fetch_tip(rpc).await?;
        if tip_h_before != tip_h_after || tip_hash_before != tip_hash_after {
            continue;
        }

        sort_coins_canonical(&mut eligible_coins);
        sort_coins_canonical(&mut all_verified_legacy_coins);

        let mut total_eligible_legacy_zats: i64 = 0;
        let mut total_reserved_legacy_zats: i64 = 0;
        let mut owners = Vec::with_capacity(dedup_keys.len());
        for key in &dedup_keys {
            let addr = key.address_string();
            let (elig_zats, elig_cnt) = eligible_by_owner.get(&addr).copied().unwrap_or((0, 0));
            let (res_zats, res_cnt) = reserved_by_owner.get(&addr).copied().unwrap_or((0, 0));
            total_eligible_legacy_zats = total_eligible_legacy_zats
                .checked_add(elig_zats)
                .ok_or_else(|| eyre!("total eligible overflow"))?;
            total_reserved_legacy_zats = total_reserved_legacy_zats
                .checked_add(res_zats)
                .ok_or_else(|| eyre!("total reserved overflow"))?;
            owners.push(OwnerBalanceSummary {
                address: addr,
                pubkey_hex: key.compressed_pubkey_hex(),
                eligible_zats: elig_zats,
                eligible_utxo_count: elig_cnt,
                reserved_utxo_count: res_cnt,
                reserved_zats: res_zats,
                awaiting_funds: elig_zats == 0 && res_zats == 0,
            });
        }

        // Include controlled unspent PQ coins tracked in the journal.
        let mut controlled_pq_coins = Vec::new();
        let mut total_controlled_pq_zats: i64 = 0;
        for u in state.tracked_utxos.values() {
            if u.kind == OutputKind::Pq && u.spent_by_txid.is_none() {
                total_controlled_pq_zats = total_controlled_pq_zats
                    .checked_add(u.value_zats)
                    .ok_or_else(|| eyre!("controlled PQ balance overflow"))?;
                controlled_pq_coins.push(u.clone());
            }
        }

        return Ok(InventorySnapshot {
            tip_height: tip_h_after,
            tip_hash: tip_hash_after,
            total_eligible_legacy_zats,
            total_reserved_legacy_zats,
            total_controlled_pq_zats,
            owners,
            eligible_coins,
            all_verified_legacy_coins,
            controlled_pq_coins,
            excluded_coinbase,
            excluded_at_or_below_seed,
            excluded_mempool_spent,
            excluded_reserved,
            excluded_non_p2pkh,
        });
    }

    Err(eyre!(
        "chain tip kept changing during inventory snapshot after {MAX_SNAPSHOT_RETRIES} retries"
    ))
}

/// Cross-checks that all unspent controlled PQ coins tracked in `state` are also listed as
/// unspent on the live node's PQ address index (`getaddressutxos`), returning their verified sum.
pub async fn verify_controlled_pq_total(rpc: &RpcClient, state: &RunState) -> Result<i64> {
    let pq_utxos: Vec<&TrackedUtxo> = state
        .tracked_utxos
        .values()
        .filter(|u| u.kind == OutputKind::Pq && u.spent_by_txid.is_none())
        .collect();
    if pq_utxos.is_empty() {
        return Ok(0);
    }

    let mut addrs: Vec<String> = pq_utxos.iter().map(|u| u.owner_address.clone()).collect();
    addrs.sort();
    addrs.dedup();

    let utxos_val = rpc
        .call("getaddressutxos", json!([{ "addresses": addrs }]))
        .await
        .wrap_err("querying getaddressutxos for controlled PQ addresses")?;
    let entries = utxos_val
        .as_array()
        .ok_or_else(|| eyre!("PQ getaddressutxos did not return an array"))?;

    let mut node_map: HashMap<String, i64> = HashMap::new();
    for entry in entries {
        if let (Some(txid), Some(idx), Some(sats)) = (
            entry.get("txid").and_then(Value::as_str),
            entry.get("outputIndex").and_then(Value::as_u64),
            entry.get("satoshis").and_then(Value::as_i64),
        ) {
            node_map.insert(format!("{txid}:{idx}"), sats);
        }
    }

    let mut total: i64 = 0;
    for u in pq_utxos {
        let node_val = node_map.get(&u.outpoint).copied().ok_or_else(|| {
            eyre!(
                "controlled PQ coin {} ({} zats) missing from live node address index",
                u.outpoint,
                u.value_zats
            )
        })?;
        ensure!(
            node_val == u.value_zats,
            "controlled PQ coin {} value mismatch: journal {}, node {node_val}",
            u.outpoint,
            u.value_zats
        );
        total = total
            .checked_add(node_val)
            .ok_or_else(|| eyre!("controlled PQ total overflow"))?;
    }
    Ok(total)
}
