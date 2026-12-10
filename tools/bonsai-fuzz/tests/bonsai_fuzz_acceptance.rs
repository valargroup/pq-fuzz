//! End-to-end acceptance and regression tests for `bonsai-fuzz`.
//!
//! Uses an in-process mock Testnet-fork / Regtest RPC & manifest server that validates
//! every submitted transaction with Zakura's real `zakura-script` and `zakura-chain`
//! consensus/standardness checks.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    convert::Infallible,
    fs,
    net::SocketAddr,
    path::Path,
    process::Command,
    sync::{Arc, Mutex},
    time::Duration,
};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{
    server::conn::http1, service::service_fn, Method, Request, Response, StatusCode,
};
use hyper_util::rt::TokioIo;
use serde_json::{json, Value};
use tempfile::tempdir;
use tokio::net::TcpListener;
use halo2::pasta::group::ff::PrimeField;
use incrementalmerkletree::frontier::CommitmentTree;
use orchard::{
    note::ExtractedNoteCommitment,
    tree::{Anchor as IronwoodAnchor, MerkleHashOrchard},
};
use zakura_chain::{
    amount::Amount,
    block::Height,
    parameters::NetworkUpgrade,
    serialization::{ZcashDeserializeInto, ZcashSerialize},
    transaction::{
        v7::{CoinbaseBundle, V7Fields, ValueDeltas},
        LockTime, Transaction,
    },
    transparent::{Address, Input, OutPoint, Output, PqAddress, PqOutput, Script},
};
use bonsai_fuzz::{
    amount, build_v7_tx, check_relay_standardness,
    coverage::{CoverageManifest, ManifestOutcome},
    format_outpoint,
    fuzz_gen::FuzzProfile,
    keys::TreasuryKey,
    rpc::Checkpoint,
    runner::{
        cmd_dry_fuzz, cmd_fuzz, cmd_init, cmd_inventory, cmd_plan, cmd_resume, cmd_run,
        FuzzOptions, RunOptions, StopAfter,
    },
    state::{CaseRunStatus, JournalLock, RunState, TxAttemptStatus},
    traces::TraceVerdict,
    verify_tx_locally, NetworkMode,
};

const SEED_HEIGHT: u32 = 4_726_000;
const NU8_HEIGHT: u32 = 4_726_005;
const CKPT_HEIGHT: u32 = 4_726_010;

#[derive(Clone)]
struct UtxoEntry {
    outpoint: OutPoint,
    address: String,
    satoshis: i64,
    height: u32,
    is_pq: bool,
    legacy_output: Option<Output>,
    pq_output: Option<PqOutput>,
}

#[derive(Clone)]
struct BlockRecord {
    height: u32,
    hash: String,
    txids: Vec<String>,
}

struct MockChainState {
    network: NetworkMode,
    network_kind: String,
    generation: u64,
    magic: String,
    seed_height: u32,
    nu8_height: u32,
    blocks: Vec<BlockRecord>,
    /// All known transactions by txid: (raw_hex, tx, blockhash_if_confirmed)
    txs: HashMap<String, (String, Transaction, Option<String>)>,
    /// Active unspent outputs keyed by `txid:vout`.
    utxos: BTreeMap<String, UtxoEntry>,
    /// Mempool txids in insertion order.
    mempool: Vec<String>,
    /// Address history txids.
    addr_txids: HashMap<String, Vec<String>>,
    /// When true, `sendrawtransaction` immediately mines a block containing the tx.
    auto_mine: bool,
    /// Fault injection: return RPC error on `getaddressutxos`.
    fail_address_index: bool,
    /// Fault injection: mine an empty block mid-`getaddressutxos` once to test snapshot retry.
    advance_tip_on_utxos_once: bool,
    /// Fault injection: hang next `sendrawtransaction` (`Some(true)` = accept to mempool then hang, `Some(false)` = drop & hang).
    timeout_next_send: Option<bool>,
    /// Fault injection: tamper one byte in `getrawtransaction` hex for this txid to simulate v7 auth tampering.
    tamper_raw_txid: Option<String>,
    /// Counter for deterministic unique block hashes.
    block_nonce: u64,
    /// Total `sendrawtransaction` RPC invocations observed.
    sendrawtx_calls: usize,
    /// Ironwood commitment tree & anchor/nullifier state for real 3-pool tests.
    ironwood_tree: CommitmentTree<MerkleHashOrchard, 32>,
    ironwood_anchors: HashSet<[u8; 32]>,
    ironwood_nullifiers: HashSet<[u8; 32]>,
    /// Per-height Ironwood treestate snapshots `(finalRoot_hex, finalState_hex)`.
    ironwood_treestate: HashMap<u32, (String, String)>,
    /// Fault injection: accept the next invalid tx (simulating a real consensus/relay bug!)
    /// to verify that our expectation-trace & post-check oracle catches `UnexpectedAccept`!
    buggy_accept_next_invalid: bool,
    buggy_mempool: HashMap<String, String>,
}

impl MockChainState {
    fn new(network: NetworkMode) -> Self {
        let (seed_h, nu8_h, ckpt_h, kind) = match network {
            NetworkMode::Testnet => (SEED_HEIGHT, NU8_HEIGHT, CKPT_HEIGHT, "testnet-fork"),
            NetworkMode::Regtest => (10, 15, 20, "regtest"),
        };
        let mut st = Self {
            network,
            network_kind: kind.to_string(),
            generation: 1,
            magic: "fa1a0001".to_string(),
            seed_height: seed_h,
            nu8_height: nu8_h,
            blocks: Vec::new(),
            txs: HashMap::new(),
            utxos: BTreeMap::new(),
            mempool: Vec::new(),
            addr_txids: HashMap::new(),
            auto_mine: true,
            fail_address_index: false,
            advance_tip_on_utxos_once: false,
            timeout_next_send: None,
            tamper_raw_txid: None,
            block_nonce: 1,
            sendrawtx_calls: 0,
            ironwood_tree: CommitmentTree::empty(),
            ironwood_anchors: {
                let mut set = HashSet::new();
                set.insert(IronwoodAnchor::empty_tree().to_bytes());
                set
            },
            ironwood_nullifiers: HashSet::new(),
            ironwood_treestate: HashMap::new(),
            buggy_accept_next_invalid: false,
            buggy_mempool: HashMap::new(),
        };
        for h in seed_h..=ckpt_h {
            st.push_empty_block(h);
        }
        st
    }

    fn next_block_hash(&mut self, height: u32) -> String {
        self.block_nonce += 1;
        let mut raw = [0u8; 32];
        raw[0..4].copy_from_slice(&height.to_be_bytes());
        raw[4..12].copy_from_slice(&self.block_nonce.to_be_bytes());
        raw[12..20].copy_from_slice(&self.generation.to_be_bytes());
        hex::encode(raw)
    }

    fn snapshot_ironwood_treestate(&mut self, height: u32) {
        let root_bytes = IronwoodAnchor::from(self.ironwood_tree.root()).to_bytes();
        self.ironwood_anchors.insert(root_bytes);
        let mut state_bytes = Vec::new();
        zcash_primitives::merkle_tree::write_commitment_tree(&self.ironwood_tree, &mut state_bytes)
            .expect("write_commitment_tree");
        self.ironwood_treestate.insert(
            height,
            (hex::encode(root_bytes), hex::encode(state_bytes)),
        );
    }

    fn push_empty_block(&mut self, height: u32) -> String {
        let hash = self.next_block_hash(height);
        self.blocks.push(BlockRecord {
            height,
            hash: hash.clone(),
            txids: Vec::new(),
        });
        self.snapshot_ironwood_treestate(height);
        hash
    }

    fn tip(&self) -> &BlockRecord {
        self.blocks.last().expect("at least one block")
    }

    fn block_hash_at(&self, height: u32) -> Option<String> {
        self.blocks
            .iter()
            .find(|b| b.height == height)
            .map(|b| b.hash.clone())
    }

    fn manifest_json(&self) -> Value {
        let seed_hash = self.block_hash_at(self.seed_height).expect("seed hash");
        json!({
            "schemaVersion": 1,
            "network": {
                "kind": self.network_kind,
                "name": format!("nu8-fork-{}", self.generation),
                "generation": self.generation,
                "magic": self.magic,
                "chain": if self.network == NetworkMode::Testnet { "test" } else { "regtest" },
                "nu8Height": self.nu8_height,
                "blockIntervalSeconds": 5,
                "proofOfWork": false
            },
            "seed": {
                "height": self.seed_height,
                "hash": seed_hash,
                "time": 1700000000
            },
            "resetAt": "2026-12-09T00:00:00Z",
            "nodeBuild": "zakurad-mock-nu8",
            "endpoints": {}
        })
    }

    /// Rebuilds active UTXO set and address txid index from blocks after a reorg or injection.
    fn rebuild_utxos_from_blocks(&mut self) {
        self.utxos.clear();
        self.addr_txids.clear();
        self.ironwood_tree = CommitmentTree::empty();
        self.ironwood_anchors.clear();
        self.ironwood_anchors.insert(IronwoodAnchor::empty_tree().to_bytes());
        self.ironwood_nullifiers.clear();
        self.ironwood_treestate.clear();
        let active_blocks = self.blocks.clone();
        // Reset confirmed blockhash on all txs first.
        for (_, _, bh) in self.txs.values_mut() {
            *bh = None;
        }
        for blk in &active_blocks {
            for txid in &blk.txids {
                if let Some((_, tx, bh_slot)) = self.txs.get_mut(txid) {
                    *bh_slot = Some(blk.hash.clone());
                    let tx_clone = tx.clone();
                    self.apply_confirmed_tx_to_utxos(&tx_clone, blk.height);
                }
            }
            self.snapshot_ironwood_treestate(blk.height);
        }
    }

    fn apply_confirmed_tx_to_utxos(&mut self, tx: &Transaction, height: u32) {
        let txid = tx.hash().to_string();
        for inp in tx.inputs() {
            if let Some(op) = inp.outpoint() {
                let key = format_outpoint(&op);
                if let Some(removed) = self.utxos.remove(&key) {
                    self.addr_txids
                        .entry(removed.address)
                        .or_default()
                        .push(txid.clone());
                }
            }
        }
        for pq_in in tx.pq_inputs() {
            let key = format_outpoint(&pq_in.outpoint);
            if let Some(removed) = self.utxos.remove(&key) {
                self.addr_txids
                    .entry(removed.address)
                    .or_default()
                    .push(txid.clone());
            }
        }

        let legacy_len = tx.outputs().len();
        for (idx, out) in tx.outputs().iter().enumerate() {
            let addr = p2pkh_address_from_script(&out.lock_script, self.network)
                .unwrap_or_else(|| "nonstandard".to_string());
            let op = OutPoint {
                hash: tx.hash(),
                index: u32::try_from(idx).expect("u32"),
            };
            let key = format_outpoint(&op);
            self.addr_txids
                .entry(addr.clone())
                .or_default()
                .push(txid.clone());
            self.utxos.insert(
                key,
                UtxoEntry {
                    outpoint: op,
                    address: addr,
                    satoshis: i64::from(out.value),
                    height,
                    is_pq: false,
                    legacy_output: Some(out.clone()),
                    pq_output: None,
                },
            );
        }
        for (j, pq_out) in tx.pq_outputs().iter().enumerate() {
            let global_idx = u32::try_from(legacy_len + j).expect("u32");
            let addr = PqAddress::new(self.network.network_kind(), pq_out.lock).to_string();
            let op = OutPoint {
                hash: tx.hash(),
                index: global_idx,
            };
            let key = format_outpoint(&op);
            self.addr_txids
                .entry(addr.clone())
                .or_default()
                .push(txid.clone());
            self.utxos.insert(
                key,
                UtxoEntry {
                    outpoint: op,
                    address: addr,
                    satoshis: i64::from(pq_out.value),
                    height,
                    is_pq: true,
                    legacy_output: None,
                    pq_output: Some(*pq_out),
                },
            );
        }
        if let Some(iw) = tx.ironwood_shielded_data() {
            for nf in iw.nullifiers() {
                self.ironwood_nullifiers.insert((*nf).into());
            }
            for act in iw.actions() {
                let cmx = ExtractedNoteCommitment::from_bytes(&act.cm_x.to_repr())
                    .into_option()
                    .expect("valid cm_x");
                self.ironwood_tree
                    .append(MerkleHashOrchard::from_cmx(&cmx))
                    .expect("append ironwood leaf");
            }
        }
    }

    /// Injects a confirmed external payment (or coinbase / seed-era output) paying `to_addr`.
    fn inject_payment(
        &mut self,
        to_addr: &Address,
        value_zats: i64,
        is_coinbase: bool,
        at_seed_block: bool,
    ) -> OutPoint {
        let nonce = self.block_nonce;
        self.block_nonce += 1;
        let tx = if is_coinbase {
            let h = Height(self.tip().height + 1);
            let cb_bundle = CoinbaseBundle::new(
                h,
                amount(value_zats).expect("amt"),
                Vec::new(),
                nonce.to_le_bytes().to_vec(),
                None,
            )
            .expect("coinbase bundle");
            Transaction::V7 {
                network_upgrade: NetworkUpgrade::Nu8,
                lock_time: LockTime::unlocked(),
                expiry_height: Height(0),
                inputs: Vec::new(),
                outputs: vec![Output::new(amount(value_zats).expect("amt"), to_addr.script())],
                sapling_shielded_data: None,
                orchard_shielded_data: None,
                ironwood_shielded_data: None,
                v7_fields: Box::new(V7Fields {
                    value_deltas: ValueDeltas {
                        transparent: Amount::try_from(-value_zats).expect("amt"),
                        coinbase: Amount::try_from(value_zats).expect("amt"),
                        ..ValueDeltas::default()
                    },
                    coinbase: Some(cb_bundle),
                    pq_inputs: Vec::new(),
                    pq_outputs: Vec::new(),
                }),
            }
        } else {
            let mut fake_prev = [0u8; 32];
            fake_prev[0..8].copy_from_slice(&nonce.to_be_bytes());
            build_v7_tx(
                vec![Input::PrevOut {
                    outpoint: OutPoint {
                        hash: zakura_chain::transaction::Hash(fake_prev),
                        index: 0,
                    },
                    unlock_script: Script::new(&[0x01, 0x51]),
                    sequence: u32::MAX,
                }],
                vec![Output::new(amount(value_zats).expect("amt"), to_addr.script())],
                Vec::new(),
                Vec::new(),
                1_000,
                LockTime::unlocked(),
                Height(0),
            )
            .expect("build external payment")
        };

        let raw_hex = hex::encode(tx.zcash_serialize_to_vec().expect("ser"));
        let txid = tx.hash().to_string();
        let target_height = if at_seed_block {
            let blk = self
                .blocks
                .iter_mut()
                .find(|b| b.height == self.seed_height)
                .expect("seed block");
            blk.txids.push(txid.clone());
            let bh = blk.hash.clone();
            self.txs.insert(txid.clone(), (raw_hex, tx.clone(), Some(bh)));
            self.seed_height
        } else {
            let h = self.tip().height + 1;
            let bh = self.next_block_hash(h);
            self.blocks.push(BlockRecord {
                height: h,
                hash: bh.clone(),
                txids: vec![txid.clone()],
            });
            self.txs.insert(txid.clone(), (raw_hex, tx.clone(), Some(bh)));
            h
        };
        self.apply_confirmed_tx_to_utxos(&tx, target_height);
        self.snapshot_ironwood_treestate(target_height);
        OutPoint {
            hash: tx.hash(),
            index: 0,
        }
    }

    /// Injects an unconfirmed mempool transaction spending `outpoint`.
    fn inject_mempool_spend(&mut self, outpoint: OutPoint, dest: &Address) -> String {
        let key = format_outpoint(&outpoint);
        let entry = self.utxos.get(&key).expect("utxo exists").clone();
        let val = (entry.satoshis - 10_000).max(1_000);
        let tx = if entry.is_pq {
            build_v7_tx(
                Vec::new(),
                vec![Output::new(amount(val).expect("amt"), dest.script())],
                vec![zakura_chain::transparent::PqInput {
                    outpoint,
                    sequence: u32::MAX,
                    unlock_script: Script::new(&[0x51]),
                }],
                Vec::new(),
                entry.satoshis - val,
                LockTime::unlocked(),
                Height(0),
            )
            .expect("mempool pq spend")
        } else {
            build_v7_tx(
                vec![Input::PrevOut {
                    outpoint,
                    unlock_script: Script::new(&[0x51]),
                    sequence: u32::MAX,
                }],
                vec![Output::new(amount(val).expect("amt"), dest.script())],
                Vec::new(),
                Vec::new(),
                entry.satoshis - val,
                LockTime::unlocked(),
                Height(0),
            )
            .expect("mempool leg spend")
        };
        let raw_hex = hex::encode(tx.zcash_serialize_to_vec().expect("ser"));
        let txid = tx.hash().to_string();
        self.txs.insert(txid.clone(), (raw_hex, tx, None));
        self.mempool.push(txid.clone());
        txid
    }

    /// Validates a submitted v7 transaction with Zakura's real script verifier & relay rules!
    fn accept_raw_transaction(&mut self, raw_hex: &str) -> Result<String, String> {
        let bytes = hex::decode(raw_hex).map_err(|e| format!("bad hex: {e}"))?;
        let mut cursor = bytes.as_slice();
        let tx: Transaction = (&mut cursor)
            .zcash_deserialize_into()
            .map_err(|e| format!("deserialize failed: {e}"))?;
        if !cursor.is_empty() {
            return Err(format!("trailing bytes after transaction ({} bytes)", cursor.len()));
        }
        let txid = tx.hash().to_string();

        if let Some((_, _, Some(_))) = self.txs.get(&txid) {
            return Err("any transaction with the same effects will be rejected from the mempool until a chain reset: transaction was committed to the best chain".to_string());
        }
        if self.mempool.contains(&txid) {
            return Err("transaction already exists in mempool".to_string());
        }

        // Resolve spent legacy & PQ prevouts strictly from active UTXOs OR unmined mempool parents
        // (matching Zakura PR #2965!), strictly checking coin kind!
        let mut spent_legacy = Vec::new();
        let mut spent_pq = Vec::new();
        let mut seen = HashSet::new();

        for inp in tx.inputs() {
            let op = inp.outpoint().ok_or("unexpected coinbase input")?;
            let key = format_outpoint(&op);
            if !seen.insert(key.clone()) {
                return Err(format!("duplicate input {key}"));
            }
            if let Some(utxo) = self.utxos.get(&key) {
                if utxo.is_pq {
                    return Err(format!("legacy input cannot spend PQ coin {key}"));
                }
                spent_legacy.push(utxo.legacy_output.clone().expect("legacy out"));
            } else if let Some((_, parent_tx, None)) = self.txs.get(&op.hash.to_string()) {
                if !self.mempool.contains(&op.hash.to_string()) {
                    return Err(format!("missing or spent legacy UTXO {key}"));
                }
                let idx = usize::try_from(op.index).map_err(|_| "bad index")?;
                if idx < parent_tx.outputs().len() {
                    spent_legacy.push(parent_tx.outputs()[idx].clone());
                } else {
                    return Err(format!("legacy input cannot spend PQ mempool coin {key}"));
                }
            } else {
                return Err(format!("missing or spent legacy UTXO {key}"));
            }
        }
        for pq_in in tx.pq_inputs() {
            let key = format_outpoint(&pq_in.outpoint);
            if !seen.insert(key.clone()) {
                return Err(format!("duplicate PQ input {key}"));
            }
            if let Some(utxo) = self.utxos.get(&key) {
                if !utxo.is_pq {
                    return Err(format!("PQ input cannot spend legacy coin {key}"));
                }
                spent_pq.push(utxo.pq_output.expect("pq out"));
            } else if let Some((_, parent_tx, None)) = self.txs.get(&pq_in.outpoint.hash.to_string()) {
                if !self.mempool.contains(&pq_in.outpoint.hash.to_string()) {
                    return Err(format!("missing or spent PQ UTXO {key}"));
                }
                let idx = usize::try_from(pq_in.outpoint.index).map_err(|_| "bad index")?;
                let leg_n = parent_tx.outputs().len();
                if idx >= leg_n && idx - leg_n < parent_tx.pq_outputs().len() {
                    spent_pq.push(parent_tx.pq_outputs()[idx - leg_n]);
                } else {
                    return Err(format!("PQ input cannot spend legacy mempool coin {key}"));
                }
            } else {
                return Err(format!("missing or spent PQ UTXO {key}"));
            }
        }

        // Enforce Ironwood anchor validity & nullifier double-spend rules just like zakurad!
        if let Some(iw) = tx.ironwood_shielded_data() {
            let anchor_bytes: [u8; 32] = iw.shared_anchor.into();
            if !self.ironwood_anchors.contains(&anchor_bytes) {
                return Err("unknown Ironwood shared_anchor".to_string());
            }
            let mut seen_nf = HashSet::new();
            for nf in iw.nullifiers() {
                let nf_b: [u8; 32] = (*nf).into();
                if !seen_nf.insert(nf_b) || self.ironwood_nullifiers.contains(&nf_b) {
                    return Err("duplicate or already-spent Ironwood nullifier".to_string());
                }
            }
        }

        // Enforce expiry_height and non-final future lock_time just like zakurad mempool!
        let next_height = self.tip().height + 1;
        if let Transaction::V7 {
            lock_time,
            expiry_height,
            inputs,
            v7_fields,
            ..
        } = &tx
        {
            if expiry_height.0 != 0 && next_height > expiry_height.0 {
                return Err(format!(
                    "transaction expired: next_height={next_height} > expiry_height={}",
                    expiry_height.0
                ));
            }
            let any_nonfinal = inputs.iter().any(|i| match i {
                Input::PrevOut { sequence, .. } => *sequence != u32::MAX,
                Input::Coinbase { .. } => false,
            }) || v7_fields.pq_inputs.iter().any(|p| p.sequence != u32::MAX);
            if any_nonfinal {
                if let LockTime::Height(h) = lock_time {
                    if h.0 > next_height {
                        return Err(format!(
                            "transaction not yet final: lock_time={} > next_height={next_height}",
                            h.0
                        ));
                    }
                }
            }
        }

        // Verify with Zakura's REAL consensus script engine + Halo2/RedPallas + relay standardness!
        let validation_res = verify_tx_locally(raw_hex, &txid, &spent_legacy, &spent_pq, self.network)
            .map_err(|e| format!("consensus script verification failed: {e:#}"))
            .and_then(|(decoded, fee)| {
                check_relay_standardness(&decoded, fee)
                    .map_err(|e| format!("relay standardness failed: {e:#}"))
            });

        if let Err(err_msg) = validation_res {
            if self.buggy_accept_next_invalid {
                // Fault-injection: simulate a buggy node accepting an invalid tx into mempool
                // (without corrupting UTXOs or blocking the subsequent valid tx) so our
                // UnexpectedAccept oracle gets tested end-to-end!
                self.buggy_accept_next_invalid = false;
                self.buggy_mempool.insert(txid.clone(), raw_hex.to_string());
                return Ok(txid);
            }
            return Err(err_msg);
        }

        self.txs.insert(txid.clone(), (raw_hex.to_string(), tx, None));
        self.mempool.push(txid.clone());

        if self.auto_mine {
            self.mine_mempool_block();
        }

        Ok(txid)
    }

    fn mine_mempool_block(&mut self) -> String {
        let txs_to_mine = std::mem::take(&mut self.mempool);
        let h = self.tip().height + 1;
        let bh = self.next_block_hash(h);
        self.blocks.push(BlockRecord {
            height: h,
            hash: bh.clone(),
            txids: txs_to_mine.clone(),
        });
        for txid in txs_to_mine {
            if let Some((_, tx, bh_slot)) = self.txs.get_mut(&txid) {
                *bh_slot = Some(bh.clone());
                let tx_clone = tx.clone();
                self.apply_confirmed_tx_to_utxos(&tx_clone, h);
            }
        }
        self.snapshot_ironwood_treestate(h);
        bh
    }

    /// Serializes a minimal valid Zcash block carrying `block_record.txids` for `getblock(..., 0)`.
    fn serialize_raw_block(&self, blk: &BlockRecord) -> String {
        let mut raw = Vec::with_capacity(1500);
        raw.extend_from_slice(&4u32.to_le_bytes()); // version 4
        raw.extend_from_slice(&[0u8; 32]); // previous_block_hash
        raw.extend_from_slice(&[0u8; 32]); // merkle_root
        raw.extend_from_slice(&[0u8; 32]); // commitment_bytes
        raw.extend_from_slice(&1_700_000_000u32.to_le_bytes()); // time
        raw.extend_from_slice(&0x1f07_ffffu32.to_le_bytes()); // nBits
        raw.extend_from_slice(&[0u8; 32]); // nonce
        // Equihash solution (1344 bytes prefixed by CompactSize 0xfd 0x40 0x05)
        raw.extend_from_slice(&[0xfd, 0x40, 0x05]);
        raw.extend_from_slice(&[0u8; 1344]);
        // Transaction count (CompactSize) + raw serialized transactions
        let txs: Vec<Vec<u8>> = blk
            .txids
            .iter()
            .filter_map(|id| self.txs.get(id).and_then(|(h, _, _)| hex::decode(h).ok()))
            .collect();
        let n = txs.len();
        assert!(n < 253);
        raw.push(n as u8);
        for t in txs {
            raw.extend_from_slice(&t);
        }
        hex::encode(raw)
    }

    /// Reorgs chain back to `keep_height` (above checkpoint), disconnecting blocks > keep_height
    /// and mining one empty replacement block on the new fork branch.
    fn reorg_above(&mut self, keep_height: u32, drop_mempool: bool) {
        let mut disconnected_txids = Vec::new();
        self.blocks.retain(|b| {
            if b.height > keep_height {
                disconnected_txids.extend(b.txids.clone());
                false
            } else {
                true
            }
        });
        self.rebuild_utxos_from_blocks();
        if drop_mempool {
            self.mempool.clear();
        } else {
            for txid in disconnected_txids {
                if !self.mempool.contains(&txid) {
                    self.mempool.push(txid);
                }
            }
        }
        // Mine one empty replacement block at `keep_height + 1` with a new hash.
        let new_h = self.tip().height + 1;
        self.push_empty_block(new_h);
    }

    /// Simulates mempool eviction of `txid` (drops it from mempool & tx store without mining it).
    fn evict_from_mempool(&mut self, txid: &str) {
        self.mempool.retain(|id| id != txid);
        self.txs.remove(txid);
    }
}

fn p2pkh_address_from_script(script: &Script, network: NetworkMode) -> Option<String> {
    let bytes = script.as_raw_bytes();
    if bytes.len() == 25
        && bytes[0] == 0x76
        && bytes[1] == 0xa9
        && bytes[2] == 0x14
        && bytes[23] == 0x88
        && bytes[24] == 0xac
    {
        let mut pkh = [0u8; 20];
        pkh.copy_from_slice(&bytes[3..23]);
        Some(Address::from_pub_key_hash(network.network_kind(), pkh).to_string())
    } else {
        None
    }
}

struct MockForkServer {
    addr: SocketAddr,
    state: Arc<Mutex<MockChainState>>,
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for MockForkServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

impl MockForkServer {
    async fn start(network: NetworkMode) -> Self {
        let state = Arc::new(Mutex::new(MockChainState::new(network)));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let st_clone = Arc::clone(&state);

        let handle = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let st_conn = Arc::clone(&st_clone);
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let svc = service_fn(move |req| handle_http(req, Arc::clone(&st_conn)));
                    let _ = http1::Builder::new().serve_connection(io, svc).await;
                });
            }
        });

        Self {
            addr,
            state,
            handle,
        }
    }

    fn manifest_url(&self) -> String {
        format!("http://{}/v1/network", self.addr)
    }

    fn rpc_url(&self) -> String {
        format!("http://{}/", self.addr)
    }

    fn checkpoint(&self) -> Checkpoint {
        let st = self.state.lock().expect("lock");
        let ckpt_h = match st.network {
            NetworkMode::Testnet => CKPT_HEIGHT,
            NetworkMode::Regtest => 20,
        };
        Checkpoint {
            height: ckpt_h,
            hash: st.block_hash_at(ckpt_h).expect("ckpt hash"),
        }
    }
}

async fn handle_http(
    req: Request<hyper::body::Incoming>,
    state: Arc<Mutex<MockChainState>>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    if req.method() == Method::GET && req.uri().path() == "/v1/network" {
        let body = {
            let st = state.lock().expect("lock");
            serde_json::to_string(&st.manifest_json()).expect("json")
        };
        return Ok(Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(body)))
            .expect("resp"));
    }

    let body_bytes = match req.into_body().collect().await {
        Ok(b) => b.to_bytes(),
        Err(_) => {
            return Ok(Response::builder()
                .status(StatusCode::BAD_REQUEST)
                .body(Full::new(Bytes::from("bad body")))
                .expect("resp"));
        }
    };
    let parsed: Value = match serde_json::from_slice(&body_bytes) {
        Ok(v) => v,
        Err(e) => {
            return Ok(Response::builder()
                .status(StatusCode::BAD_REQUEST)
                .body(Full::new(Bytes::from(e.to_string())))
                .expect("resp"));
        }
    };
    let method = parsed
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let params = parsed.get("params").cloned().unwrap_or(json!([]));

    // Simulate RPC timeout on sendrawtransaction when configured.
    if method == "sendrawtransaction" {
        let maybe_hang = {
            let mut st = state.lock().expect("lock");
            st.sendrawtx_calls += 1;
            let hang = st.timeout_next_send.take();
            if let Some(accept_first) = hang {
                if accept_first {
                    if let Some(raw_hex) = params.get(0).and_then(Value::as_str) {
                        let _ = st.accept_raw_transaction(raw_hex);
                    }
                }
                true
            } else {
                false
            }
        };
        if maybe_hang {
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    }

    let rpc_resp = {
        let mut st = state.lock().expect("lock");
        dispatch_rpc(&mut st, &method, &params)
    };

    let body = serde_json::to_string(&rpc_resp).expect("json");
    Ok(Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body)))
        .expect("resp"))
}

fn dispatch_rpc(st: &mut MockChainState, method: &str, params: &Value) -> Value {
    let ok = |res: Value| json!({ "jsonrpc": "2.0", "id": 1, "result": res, "error": null });
    let err = |code: i64, msg: &str| {
        json!({ "jsonrpc": "2.0", "id": 1, "result": null, "error": { "code": code, "message": msg } })
    };

    match method {
        "getblockcount" => ok(json!(st.tip().height)),
        "getbestblockhash" => ok(json!(st.tip().hash)),
        "getblockhash" => {
            let h = params.get(0).and_then(Value::as_u64).unwrap_or(0) as u32;
            match st.block_hash_at(h) {
                Some(bh) => ok(json!(bh)),
                None => err(-8, &format!("Block height {h} out of range")),
            }
        }
        "getblockchaininfo" => {
            let nu8 = NetworkUpgrade::Nu8
                .branch_id()
                .expect("nu8")
                .to_string();
            let tip = st.tip();
            ok(json!({
                "chain": if st.network == NetworkMode::Testnet { "test" } else { "regtest" },
                "blocks": tip.height,
                "bestblockhash": tip.hash,
                "consensus": {
                    "chaintip": nu8,
                    "nextblock": nu8,
                }
            }))
        }
        "getinfo" => ok(json!({ "build": "zakurad-mock-nu8" })),
        "getblock" => {
            let id = params.get(0).and_then(Value::as_str).unwrap_or_default();
            let verbosity = params.get(1).and_then(Value::as_u64).unwrap_or(1);
            let blk_opt = st
                .blocks
                .iter()
                .find(|b| b.hash == id || b.height.to_string() == id)
                .cloned();
            match blk_opt {
                Some(b) if verbosity == 0 => ok(json!(st.serialize_raw_block(&b))),
                Some(b) => ok(json!({
                    "hash": b.hash,
                    "height": b.height,
                    "tx": b.txids,
                })),
                None => err(-5, "Block not found"),
            }
        }
        "z_gettreestate" => {
            let id = params.get(0).and_then(Value::as_str).unwrap_or_default();
            let blk_opt = st
                .blocks
                .iter()
                .find(|b| b.hash == id || b.height.to_string() == id)
                .cloned();
            match blk_opt {
                Some(b) => {
                    let (final_root, final_state) = st
                        .ironwood_treestate
                        .get(&b.height)
                        .cloned()
                        .unwrap_or_else(|| {
                            (hex::encode(IronwoodAnchor::empty_tree().to_bytes()), String::new())
                        });
                    ok(json!({
                        "hash": b.hash,
                        "height": b.height,
                        "time": 1700000000,
                        "ironwood": {
                            "commitments": {
                                "finalRoot": final_root,
                                "finalState": final_state,
                            }
                        }
                    }))
                }
                None => err(-8, "Block not found for z_gettreestate"),
            }
        }
        "getaddressutxos" => {
            if st.fail_address_index {
                return err(-32603, "address index unavailable or unsynchronized");
            }
            if st.advance_tip_on_utxos_once {
                st.advance_tip_on_utxos_once = false;
                let h = st.tip().height + 1;
                st.push_empty_block(h);
            }
            let addrs: HashSet<String> = params
                .get(0)
                .and_then(|o| o.get("addresses"))
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(ToString::to_string)
                        .collect()
                })
                .unwrap_or_default();
            let res: Vec<Value> = st
                .utxos
                .values()
                .filter(|u| addrs.contains(&u.address))
                .map(|u| {
                    json!({
                        "address": u.address,
                        "txid": u.outpoint.hash.to_string(),
                        "outputIndex": u.outpoint.index,
                        "satoshis": u.satoshis,
                        "height": u.height,
                    })
                })
                .collect();
            ok(Value::Array(res))
        }
        "getaddresstxids" => {
            let addrs: HashSet<String> = params
                .get(0)
                .and_then(|o| o.get("addresses"))
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(ToString::to_string)
                        .collect()
                })
                .unwrap_or_default();
            let mut out = Vec::new();
            for a in addrs {
                if let Some(list) = st.addr_txids.get(&a) {
                    out.extend(list.clone());
                }
            }
            ok(json!(out))
        }
        "getrawmempool" => {
            let mut ids = st.mempool.clone();
            for k in st.buggy_mempool.keys() {
                if !ids.contains(k) {
                    ids.push(k.clone());
                }
            }
            ok(json!(ids))
        }
        "getrawtransaction" => {
            let txid = params.get(0).and_then(Value::as_str).unwrap_or_default();
            let verbose = params.get(1).and_then(Value::as_u64).unwrap_or(0);
            match st.txs.get(txid) {
                Some((raw_hex, _, bh_opt)) => {
                    let returned_hex = if st.tamper_raw_txid.as_deref() == Some(txid) {
                        let mut bytes = hex::decode(raw_hex).expect("hex");
                        if let Some(last) = bytes.last_mut() {
                            *last ^= 0xff;
                        }
                        hex::encode(bytes)
                    } else {
                        raw_hex.clone()
                    };
                    if verbose == 0 {
                        ok(json!(returned_hex))
                    } else {
                        let mut obj = json!({
                            "txid": txid,
                            "hex": returned_hex,
                        });
                        let in_mp = st.mempool.iter().any(|id| id == txid);
                        if !in_mp {
                            if let Some(bh) = bh_opt {
                                obj["blockhash"] = json!(bh);
                                if let Some(b) = st.blocks.iter().find(|b| &b.hash == bh) {
                                    let confs = st.tip().height.saturating_sub(b.height).saturating_add(1);
                                    obj["height"] = json!(b.height);
                                    obj["confirmations"] = json!(confs);
                                    obj["in_active_chain"] = json!(true);
                                } else {
                                    obj["confirmations"] = json!(0);
                                    obj["in_active_chain"] = json!(false);
                                }
                            }
                        }
                        ok(obj)
                    }
                }
                None => {
                    if let Some(raw_hex) = st.buggy_mempool.get(txid) {
                        if verbose == 0 {
                            ok(json!(raw_hex))
                        } else {
                            ok(json!({
                                "txid": txid,
                                "hex": raw_hex,
                            }))
                        }
                    } else {
                        err(-5, "No information available about transaction")
                    }
                }
            }
        }
        "sendrawtransaction" => {
            let raw_hex = params.get(0).and_then(Value::as_str).unwrap_or_default();
            match st.accept_raw_transaction(raw_hex) {
                Ok(txid) => ok(json!(txid)),
                Err(e) => err(-26, &e),
            }
        }
        other => err(-32601, &format!("method not found: {other}")),
    }
}

fn fast_opts() -> RunOptions {
    RunOptions {
        workers: 2,
        poll_interval: Duration::from_millis(20),
        max_wait: Duration::from_secs(10),
        batches: 1,
        stop_after: StopAfter::Complete,
        include_offline_matrix: true,
        rpc_timeout: Duration::from_secs(5),
        ..RunOptions::default()
    }
}

fn bonsai_fuzz_bin() -> &'static str {
    env!("CARGO_BIN_EXE_bonsai-fuzz")
}

/// Acceptance bullet 1:
/// Offline keygen (0600, exclusive, preserves original bytes), address recovery across restart,
/// and public-only payment request JSON.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn acceptance_1_offline_keygen_permissions_and_public_request() {
    let dir = tempdir().expect("tempdir");
    let alice_key = dir.path().join("alice.key");
    let state_dir = dir.path().join("run");

    // 1. Offline keygen via CLI binary.
    let out1 = Command::new(bonsai_fuzz_bin())
        .args(["keygen", "--out", alice_key.to_str().expect("str")])
        .output()
        .expect("run keygen");
    assert!(out1.status.success(), "keygen failed: {:?}", out1.stderr);
    let info1: Value = serde_json::from_slice(&out1.stdout).expect("json");
    let addr1 = info1["address"].as_str().expect("addr").to_string();
    assert!(addr1.starts_with("tm"), "expected Testnet P2PKH address, got {addr1}");

    #[cfg(unix)]
    {
        let mode = fs::metadata(&alice_key).expect("meta").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "key file must be mode 0600");
    }
    let original_bytes = fs::read(&alice_key).expect("read key");

    // 2. Second keygen targeting same path must fail and preserve original bytes.
    let out2 = Command::new(bonsai_fuzz_bin())
        .args(["keygen", "--out", alice_key.to_str().expect("str")])
        .output()
        .expect("run second keygen");
    assert!(!out2.status.success(), "second keygen must refuse overwrite");
    assert_eq!(fs::read(&alice_key).expect("reread"), original_bytes);

    // 3. Restart & recover address via `addresses` CLI.
    let out_addr = Command::new(bonsai_fuzz_bin())
        .args(["addresses", "--key-file", alice_key.to_str().expect("str")])
        .output()
        .expect("run addresses");
    assert!(out_addr.status.success());
    let addrs_json: Value = serde_json::from_slice(&out_addr.stdout).expect("json");
    assert_eq!(addrs_json["owners"][0]["address"], addr1);

    // 4. Init against mock fork & emit public payment request.
    let server = MockForkServer::start(NetworkMode::Testnet).await;
    let ckpt = server.checkpoint();
    let ckpt_arg = format!("{}:{}", ckpt.height, ckpt.hash);
    let rpc_with_creds = format!("http://user:supersecret@{}/", server.addr);

    let out_init = Command::new(bonsai_fuzz_bin())
        .args([
            "init",
            "--state",
            state_dir.to_str().expect("str"),
            "--manifest-url",
            &server.manifest_url(),
            "--rpc",
            &rpc_with_creds,
            "--checkpoint",
            &ckpt_arg,
        ])
        .output()
        .expect("run init");
    assert!(
        out_init.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&out_init.stderr)
    );

    let out_req = Command::new(bonsai_fuzz_bin())
        .args([
            "request",
            "--state",
            state_dir.to_str().expect("str"),
            "--key-file",
            alice_key.to_str().expect("str"),
            "--amount-zats",
            "10000000",
        ])
        .output()
        .expect("run request");
    assert!(out_req.status.success());
    let req_text = String::from_utf8(out_req.stdout).expect("utf8");
    let req_json: Value = serde_json::from_str(&req_text).expect("json");
    let obj = req_json.as_object().expect("obj");

    // Must contain ONLY the 8 public fields listed in implementation.md.
    let expected_keys: HashSet<&str> = [
        "version",
        "address",
        "manifest_url",
        "generation",
        "magic",
        "checkpoint_height",
        "checkpoint_hash",
        "amount_zats",
    ]
    .into_iter()
    .collect();
    let actual_keys: HashSet<&str> = obj.keys().map(String::as_str).collect();
    assert_eq!(actual_keys, expected_keys);
    assert_eq!(obj["address"], addr1);
    assert_eq!(obj["amount_zats"], 10_000_000);
    assert!(!req_text.contains("alice.key"));
    assert!(!req_text.contains("supersecret"));
    assert!(!req_text.contains("secret_hex"));

    // Verify state.json also stripped credentials from RPC URL!
    let state_text = fs::read_to_string(state_dir.join("state.json")).expect("state.json");
    assert!(!state_text.contains("supersecret"));
}

/// Acceptance bullet 2:
/// External payment discovery with funded + empty key, duplicate key dedup, exclusions
/// (coinbase, seed-era, mempool-spent), tip-change retry, and index-failure vs zero balance.
#[tokio::test]
async fn acceptance_2_inventory_discovery_dedup_exclusions_and_index_failure() {
    let dir = tempdir().expect("tempdir");
    let alice_path = dir.path().join("alice.key");
    let bob_path = dir.path().join("bob.key");
    let state_dir = dir.path().join("run");

    let alice = TreasuryKey::generate_to_file(&alice_path, NetworkMode::Testnet).expect("alice");
    let bob = TreasuryKey::generate_to_file(&bob_path, NetworkMode::Testnet).expect("bob");

    let server = MockForkServer::start(NetworkMode::Testnet).await;
    cmd_init(
        &state_dir,
        &server.manifest_url(),
        &server.rpc_url(),
        server.checkpoint(),
        None,
        false,
        Duration::from_secs(5),
    )
    .await
    .expect("init");

    // Empty query succeeds with 0 zatoshis.
    let empty_inv = cmd_inventory(
        &state_dir,
        &[alice.clone(), bob.clone()],
        None,
        None,
        Duration::from_secs(5),
    )
    .await
    .expect("empty inv");
    assert_eq!(empty_inv.total_eligible_legacy_zats, 0);
    assert!(empty_inv.owners.iter().all(|o| o.awaiting_funds));

    // Simulate index failure -> must error, NOT report 0 balance!
    server.state.lock().expect("lock").fail_address_index = true;
    let err = cmd_inventory(
        &state_dir,
        std::slice::from_ref(&alice),
        None,
        None,
        Duration::from_secs(5),
    )
    .await
    .expect_err("index failure must error");
    assert!(
        format!("{err:#}").contains("address index unavailable"),
        "unexpected error: {err:#}"
    );
    server.state.lock().expect("lock").fail_address_index = false;

    // Inject: 1 valid post-seed payment to alice, 1 coinbase to alice, 1 seed-height payment,
    // and 1 mempool-spent payment to alice!
    {
        let mut st = server.state.lock().expect("lock");
        let _valid = st.inject_payment(&alice.address(), 7_500_000, false, false);
        let _cb = st.inject_payment(&alice.address(), 5_000_000, true, false);
        let _seed_era = st.inject_payment(&alice.address(), 4_000_000, false, true);
        let to_spend = st.inject_payment(&alice.address(), 3_000_000, false, false);
        let _ = st.inject_mempool_spend(to_spend, &bob.address());
        // Force a tip advance mid-read to test snapshot retry.
        st.advance_tip_on_utxos_once = true;
    }

    // Load alice twice + bob once through CLI deduplication loader.
    let dedup_keys = bonsai_fuzz::keys::load_treasury_keys(
        &[alice_path.clone(), alice_path.clone(), bob_path.clone()],
        Some(NetworkMode::Testnet),
    )
    .expect("load dedup");
    assert_eq!(dedup_keys.len(), 2);

    let inv = cmd_inventory(
        &state_dir,
        &dedup_keys,
        None,
        None,
        Duration::from_secs(5),
    )
    .await
    .expect("inv");
    assert_eq!(inv.total_eligible_legacy_zats, 7_500_000);
    assert_eq!(inv.eligible_coins.len(), 1);
    assert_eq!(inv.excluded_coinbase, 1);
    assert_eq!(inv.excluded_at_or_below_seed, 1);
    assert_eq!(inv.excluded_mempool_spent, 1);
    assert!(!inv.owners[0].awaiting_funds);
    assert!(inv.owners[1].awaiting_funds);
}

/// Acceptance bullet 3:
/// Two keys each below quoted requirement but enough in aggregate; verify both legacy
/// signatures and return address; with inadequate aggregate funds report deficit and submit 0 txs.
#[tokio::test]
async fn acceptance_3_multi_owner_funding_and_insufficient_shortfall() {
    let dir = tempdir().expect("tempdir");
    let state_dir = dir.path().join("run");
    let alice = TreasuryKey::generate(NetworkMode::Testnet).expect("alice");
    let bob = TreasuryKey::generate(NetworkMode::Testnet).expect("bob");

    let server = MockForkServer::start(NetworkMode::Testnet).await;
    cmd_init(
        &state_dir,
        &server.manifest_url(),
        &server.rpc_url(),
        server.checkpoint(),
        None,
        false,
        Duration::from_secs(5),
    )
    .await
    .expect("init");

    // Fund alice with 3,000,000 zats (< 5,000,000 batch requirement).
    server
        .state
        .lock()
        .expect("lock")
        .inject_payment(&alice.address(), 3_000_000, false, false);

    // Plan with alice alone -> estimate + shortfall!
    let plan = cmd_plan(
        &state_dir,
        std::slice::from_ref(&alice),
        &[],
        None,
        None,
        Duration::from_secs(5),
    )
    .await
    .expect("plan");
    assert!(plan.funding_quote.is_estimate);
    assert_eq!(plan.funding_quote.available_zats, 3_000_000);
    assert!(plan.funding_quote.shortfall_zats > 2_000_000);

    // Run with alice alone -> fails with deficit and submits ZERO transactions!
    let err = cmd_run(
        &state_dir,
        std::slice::from_ref(&alice),
        &[],
        None,
        None,
        fast_opts(),
    )
    .await
    .expect_err("must fail with insufficient funds");
    assert!(format!("{err:#}").contains("shortfall"));
    assert_eq!(server.state.lock().expect("lock").sendrawtx_calls, 0);

    // Now give bob 3,000,000 zats (each < 5M, aggregate 6M > required!).
    server
        .state
        .lock()
        .expect("lock")
        .inject_payment(&bob.address(), 3_000_000, false, false);

    let report = cmd_run(
        &state_dir,
        &[alice.clone(), bob.clone()],
        &[],
        None,
        None,
        fast_opts(),
    )
    .await
    .expect("multi-owner run succeeds");

    assert_eq!(report.return_address, alice.address_string());
    assert_eq!(report.fanout_txids.len(), 1);
    assert_eq!(report.confirmed_case_txids.len(), 4);
    assert!(report.reconciliation.balanced);
    assert_eq!(report.reconciliation.discrepancy_zats, 0);

    // Verify fanout spent BOTH alice's and bob's UTXOs (2 legacy inputs verified by zakura-script!).
    let st = RunState::load(&state_dir).expect("load state");
    assert_eq!(st.batches[0].fanout.inputs.len(), 2);
}

/// Acceptance bullet 4 + README Steps 1-4:
/// Full 4-case first-release batch with restart after fanout submit, restart after signing spend,
/// exclusive journal lock check, reordered keys on resume preserving return address,
/// concurrent 2-worker execution, second batch reusing confirmed returns, exact reconciliation,
/// and full coverage manifest verification.
#[tokio::test]
async fn acceptance_4_first_release_restarts_workers_return_reuse_and_manifest() {
    let dir = tempdir().expect("tempdir");
    let state_dir = dir.path().join("run");
    let alice = TreasuryKey::generate(NetworkMode::Testnet).expect("alice");
    let bob = TreasuryKey::generate(NetworkMode::Testnet).expect("bob");

    let server = MockForkServer::start(NetworkMode::Testnet).await;
    // Turn off auto_mine first so we control exact mining around restart points!
    server.state.lock().expect("lock").auto_mine = false;
    server
        .state
        .lock()
        .expect("lock")
        .inject_payment(&alice.address(), 10_000_000, false, false);

    cmd_init(
        &state_dir,
        &server.manifest_url(),
        &server.rpc_url(),
        server.checkpoint(),
        None,
        false,
        Duration::from_secs(5),
    )
    .await
    .expect("init");

    // 1. Run and stop right after fanout submission (before confirmation).
    let mut opts1 = fast_opts();
    opts1.stop_after = StopAfter::FanoutSubmit;
    let r1 = cmd_run(
        &state_dir,
        &[alice.clone(), bob.clone()],
        &[],
        None,
        None,
        opts1,
    )
    .await
    .expect("run stop after fanout submit");
    assert_eq!(
        r1.stopped_early.as_deref(),
        Some("stopped_after_fanout_submit")
    );
    assert_eq!(r1.return_address, alice.address_string());

    // Verify exclusive journal lock blocks a second concurrent runner BEFORE signing.
    {
        let _held = JournalLock::acquire(&state_dir).expect("acquire lock");
        let err = cmd_resume(
            &state_dir,
            &[alice.clone(), bob.clone()],
            None,
            None,
            fast_opts(),
        )
        .await
        .expect_err("second runner must exit when lock is held");
        assert!(format!("{err:#}").contains("exclusive lock"));
    }

    // Mine the submitted fanout transaction!
    server.state.lock().expect("lock").mine_mempool_block();

    // 2. Resume and stop right after signing the first case spend (before broadcast).
    let mut opts2 = fast_opts();
    opts2.stop_after = StopAfter::SpendSign;
    let r2 = cmd_resume(
        &state_dir,
        &[bob.clone(), alice.clone()], // Reordered keys!
        None,
        None,
        opts2,
    )
    .await
    .expect("resume stop after spend sign");
    assert!(r2
        .stopped_early
        .as_deref()
        .is_some_and(|s| s.starts_with("stopped_after_spend_sign:")));
    assert_eq!(
        r2.return_address,
        alice.address_string(),
        "reordering keys on resume must preserve stored return address"
    );

    // Check that case 0 is Signed & persisted with durable signer charge == 1, NOT yet broadcast!
    let st_mid = RunState::load(&state_dir).expect("load mid state");
    assert_eq!(st_mid.batches[0].fanout.status, TxAttemptStatus::Confirmed);
    assert_eq!(st_mid.batches[0].cases[0].status, CaseRunStatus::Signed);
    let c0_signer_id = st_mid.batches[0].cases[0].provisioned.locks[0].signer_ids[0].clone();
    assert_eq!(st_mid.signer_ledger[&c0_signer_id].signatures_issued, 1);

    // Check that controlled PQ coins are counted as owned while awaiting spend!
    assert_eq!(r2.reconciliation.closing_pq_zats, 5_000_000);
    assert!(r2.reconciliation.balanced);

    // 3. Re-enable auto_mine and resume with REORDERED keys -> completes all 4 cases concurrently!
    server.state.lock().expect("lock").auto_mine = true;
    let r3 = cmd_resume(
        &state_dir,
        &[bob.clone(), alice.clone()],
        None,
        None,
        fast_opts(),
    )
    .await
    .expect("resume to completion");
    assert!(r3.stopped_early.is_none());
    assert_eq!(r3.return_address, alice.address_string());
    assert_eq!(r3.confirmed_case_txids.len(), 4);
    assert!(r3.reconciliation.balanced);
    assert_eq!(r3.reconciliation.discrepancy_zats, 0);
    assert_eq!(r3.reconciliation.closing_pq_zats, 0);

    // Verify case 0 did NOT re-sign / double-charge on resume!
    let st_after1 = RunState::load(&state_dir).expect("load after batch 1");
    assert_eq!(st_after1.signer_ledger[&c0_signer_id].signatures_issued, 1);

    // 4. Start a SECOND batch spending confirmed returns from batch 1 (proving fund reuse)!
    let r4 = cmd_run(
        &state_dir,
        &[bob.clone(), alice.clone()],
        &[],
        None,
        None,
        fast_opts(),
    )
    .await
    .expect("second batch from confirmed returns");
    assert_eq!(r4.batches_total, 2);
    assert_eq!(r4.fanout_txids.len(), 2);
    assert_eq!(r4.confirmed_case_txids.len(), 8);
    assert_eq!(r4.return_address, alice.address_string());
    assert!(r4.reconciliation.balanced);
    assert_eq!(r4.reconciliation.discrepancy_zats, 0);
    assert_eq!(r4.reconciliation.opening_owned_zats, 10_000_000);
    assert_eq!(r4.reconciliation.external_receipts_zats, 0);

    // Verify manifest.json has all required outcome categories and zero shape divergences!
    let manifest_raw = fs::read_to_string(r4.manifest_path.expect("manifest path")).expect("read");
    let manifest: CoverageManifest = serde_json::from_str(&manifest_raw).expect("parse manifest");
    assert_eq!(manifest.summary.get("confirmed").copied(), Some(8));
    assert!(
        manifest
            .summary
            .get("verified_in_block_fixture")
            .copied()
            .unwrap_or(0)
            >= 2
    );
    assert!(
        manifest
            .summary
            .get("expected_local_refusal")
            .copied()
            .unwrap_or(0)
            >= 16
    );
    assert!(
        manifest
            .summary
            .get("excluded_by_rule")
            .copied()
            .unwrap_or(0)
            >= 8
    );
    assert!(
        manifest
            .summary
            .get("blocked_on_prerequisite")
            .copied()
            .unwrap_or(0)
            >= 4
    );
    for row in &manifest.rows {
        if row.outcome == ManifestOutcome::Confirmed {
            assert!(row.shape_divergences.is_empty(), "diverged: {:?}", row);
            assert!(row.coverage_id.is_some());
            assert!(row.raw_hex.is_some());
            assert!(row.block_hash.is_some());
        }
    }
    assert!(!manifest.ranges.enumerated_ranges.is_empty());
    assert!(!manifest.ranges.sampled_ranges.is_empty());

    // Confirm no secret bytes leaked into state.json or manifest.json!
    let state_raw = fs::read_to_string(state_dir.join("state.json")).expect("state.json");
    assert!(!state_raw.contains("seed_hex"));
    assert!(!state_raw.contains("secret_hex"));
    assert!(!manifest_raw.contains("seed_hex"));
    assert!(!manifest_raw.contains("secret_hex"));
}

/// Acceptance bullet 5:
/// Reorg a confirmed parent in a fixture, check rollback removes credits and recovers cleanly,
/// switch manifest generation and verify old journal cannot broadcast against new generation,
/// and check missing required treasury key preserves reservations and names public address.
#[tokio::test]
async fn acceptance_5_reorg_rollback_generation_switch_and_missing_key() {
    let dir = tempdir().expect("tempdir");
    let state_dir = dir.path().join("run");
    let alice = TreasuryKey::generate(NetworkMode::Testnet).expect("alice");
    let bob = TreasuryKey::generate(NetworkMode::Testnet).expect("bob");

    let server = MockForkServer::start(NetworkMode::Testnet).await;
    cmd_init(
        &state_dir,
        &server.manifest_url(),
        &server.rpc_url(),
        server.checkpoint(),
        None,
        false,
        Duration::from_secs(5),
    )
    .await
    .expect("init");

    // Inject external payment above checkpoint; record its confirming height.
    let ext_height = {
        let mut st = server.state.lock().expect("lock");
        let _ = st.inject_payment(&alice.address(), 10_000_000, false, false);
        st.tip().height
    };

    // Confirm a 1-case batch (single-valid).
    let r1 = cmd_run(
        &state_dir,
        std::slice::from_ref(&alice),
        &["single-valid".to_string()],
        None,
        None,
        fast_opts(),
    )
    .await
    .expect("run batch");
    assert_eq!(r1.confirmed_case_txids.len(), 1);
    assert!(r1.reconciliation.balanced);

    // Reorg the fanout & spend blocks out (back to ext_height, dropping mempool so runner must resubmit!).
    server
        .state
        .lock()
        .expect("lock")
        .reorg_above(ext_height, true);

    // Resume after reorg: rolls back disconnected credits, keeps monotonic signer ledger,
    // resubmits identical saved fanout & spend bytes on new branch, and reconciles!
    let r2 = cmd_resume(
        &state_dir,
        std::slice::from_ref(&alice),
        None,
        None,
        fast_opts(),
    )
    .await
    .expect("resume after reorg");
    assert!(!r2.reorg_rollback.disconnected_blocks.is_empty());
    assert!(r2.reorg_rollback.rolled_back_utxos >= 2);
    assert!(r2.reconciliation.balanced);
    assert_eq!(r2.reconciliation.discrepancy_zats, 0);

    // Verify Bonsai signer ledger stayed monotonic (1 signature, reused saved spend bytes!).
    let st_reorg = RunState::load(&state_dir).expect("load state");
    let sid = st_reorg.batches[0].cases[0].provisioned.locks[0].signer_ids[0].clone();
    assert_eq!(st_reorg.signer_ledger[&sid].signatures_issued, 1);

    // Now switch manifest generation (gen 1 -> gen 2)!
    let sends_before_switch = server.state.lock().expect("lock").sendrawtx_calls;
    {
        let mut st = server.state.lock().expect("lock");
        st.generation = 2;
        st.magic = "fa1a0002".to_string();
    }
    let state_before_switch = fs::read(state_dir.join("state.json")).expect("read old state");

    // 1) `init` into existing state directory MUST refuse adopting a new generation.
    assert!(cmd_init(
        &state_dir,
        &server.manifest_url(),
        &server.rpc_url(),
        server.checkpoint(),
        None,
        false,
        Duration::from_secs(5),
    )
    .await
    .is_err());

    // 2) `resume` MUST stop submissions and preserve the old journal!
    let gen_err = cmd_resume(
        &state_dir,
        std::slice::from_ref(&alice),
        None,
        None,
        fast_opts(),
    )
    .await
    .expect_err("resume must refuse generation mismatch");
    assert!(format!("{gen_err:#}").contains("generation mismatch"));
    assert_eq!(
        server.state.lock().expect("lock").sendrawtx_calls,
        sends_before_switch,
        "must not broadcast after generation switch"
    );
    assert_eq!(
        fs::read(state_dir.join("state.json")).expect("reread"),
        state_before_switch
    );

    // Test missing required treasury key on resume: keeps reservations and names public address!
    let dir2 = tempdir().expect("tempdir2");
    let state2 = dir2.path().join("run2");
    let server2 = MockForkServer::start(NetworkMode::Testnet).await;
    cmd_init(
        &state2,
        &server2.manifest_url(),
        &server2.rpc_url(),
        server2.checkpoint(),
        None,
        false,
        Duration::from_secs(5),
    )
    .await
    .expect("init2");
    // Simulate a planned unsigned fanout requiring bob's key.
    {
        let mut st = RunState::load(&state2).expect("load2");
        st.return_address = Some(alice.address_string());
        let inp = bonsai_fuzz::state::AttemptInputRef {
            outpoint: format!("{}:0", "aa".repeat(32)),
            kind: bonsai_fuzz::OutputKind::Legacy,
            value_zats: 10_000_000,
            locking_hex: hex::encode(bob.p2pkh_script().as_raw_bytes()),
            owner_address: bob.address_string(),
        };
        st.reserve_inputs_atomic("batch-0001", std::slice::from_ref(&inp))
            .expect("reserve");
        st.batches.push(bonsai_fuzz::state::BatchRecord {
            batch_id: "batch-0001".to_string(),
            fanout: bonsai_fuzz::state::TxAttemptRecord {
                attempt_id: "batch-0001-fanout-1".to_string(),
                status: TxAttemptStatus::Planned,
                inputs: vec![inp],
                built_tx: None,
                expiry_height: 0,
                confirmed_block_hash: None,
                confirmed_height: None,
                conflict_txid: None,
                last_note: None,
            },
            cases: Vec::new(),
        });
        st.save(&state2).expect("save2");
    }
    let missing_err = cmd_resume(&state2, std::slice::from_ref(&alice), None, None, fast_opts())
        .await
        .expect_err("must report missing bob key");
    let err_str = format!("{missing_err:#}");
    assert!(
        err_str.contains(&bob.address_string()),
        "error must name missing public address: {err_str}"
    );
    // Reservations must remain intact!
    let st_after_missing = RunState::load(&state2).expect("reload2");
    assert!(st_after_missing.is_outpoint_reserved(&format!("{}:0", "aa".repeat(32))));
}

/// Tests RPC timeout recovery (resubmit identical bytes without re-signing), external conflict
/// detection, extended README.md cases (including PQ rollover, conditional IF/ELSE, CLTV,
/// CHECKPQSIGVERIFY, mixed legacy+PQ, distinct locks), and Regtest mode!
#[tokio::test]
async fn acceptance_6_timeout_conflict_extended_cases_and_regtest() {
    // Part A: RPC timeout where tx was dropped before reaching node -> identical bytes resubmitted!
    let dir = tempdir().expect("tempdir");
    let state_dir = dir.path().join("run-timeout");
    let alice = TreasuryKey::generate(NetworkMode::Testnet).expect("alice");
    let server = MockForkServer::start(NetworkMode::Testnet).await;
    server
        .state
        .lock()
        .expect("lock")
        .inject_payment(&alice.address(), 15_000_000, false, false);
    cmd_init(
        &state_dir,
        &server.manifest_url(),
        &server.rpc_url(),
        server.checkpoint(),
        None,
        false,
        Duration::from_secs(5),
    )
    .await
    .expect("init");

    // Inject timeout (drop tx & hang) on the very first sendrawtransaction!
    server.state.lock().expect("lock").timeout_next_send = Some(false);
    let mut opts = fast_opts();
    opts.rpc_timeout = Duration::from_millis(200);
    opts.include_offline_matrix = false;

    let extended_sample: Vec<String> = [
        "multi-2of3-keys-2-3",
        "single-verify-valid",
        "conditional-if-valid",
        "conditional-else-valid",
        "cltv-satisfied-valid",
        "pq-rollover-valid",
        "pq-output-min-57",
        "pq-distinct-locks-two-inputs",
        "mixed-legacy-pq-valid",
        "pq-two-outputs-split",
    ]
    .iter()
    .map(|s| (*s).to_string())
    .collect();

    let report = cmd_run(
        &state_dir,
        std::slice::from_ref(&alice),
        &extended_sample,
        None,
        None,
        opts,
    )
    .await
    .expect("extended cases + timeout recovery must succeed");

    assert_eq!(report.confirmed_case_txids.len(), extended_sample.len());
    // Rollover cases created controlled PQ outputs (100,000 + 57 = 100,057 zats) counted as owned!
    assert_eq!(report.reconciliation.closing_pq_zats, 100_057);
    assert!(report.reconciliation.balanced);
    assert_eq!(report.reconciliation.discrepancy_zats, 0);

    // Part B: External conflict on a reserved case PQ outpoint.
    let dir_c = tempdir().expect("tempdir-conflict");
    let state_c = dir_c.path().join("run-conflict");
    let server_c = MockForkServer::start(NetworkMode::Testnet).await;
    server_c.state.lock().expect("lock").auto_mine = false;
    server_c
        .state
        .lock()
        .expect("lock")
        .inject_payment(&alice.address(), 5_000_000, false, false);
    cmd_init(
        &state_c,
        &server_c.manifest_url(),
        &server_c.rpc_url(),
        server_c.checkpoint(),
        None,
        false,
        Duration::from_secs(5),
    )
    .await
    .expect("init conflict");

    let mut stop_fan = fast_opts();
    stop_fan.stop_after = StopAfter::FanoutSubmit;
    stop_fan.include_offline_matrix = false;
    let _ = cmd_run(
        &state_c,
        std::slice::from_ref(&alice),
        &["single-valid".to_string()],
        None,
        None,
        stop_fan,
    )
    .await
    .expect("fanout submit");
    server_c.state.lock().expect("lock").mine_mempool_block();

    // Sign spend without broadcasting.
    let mut stop_sign = fast_opts();
    stop_sign.stop_after = StopAfter::SpendSign;
    stop_sign.include_offline_matrix = false;
    let _ = cmd_resume(&state_c, std::slice::from_ref(&alice), None, None, stop_sign)
        .await
        .expect("sign spend");

    // Externally consume the reserved PQ coin in mempool & mine it!
    let st_c = RunState::load(&state_c).expect("load conflict state");
    let pq_op_str = &st_c.batches[0].cases[0].funded_coins[0].outpoint;
    let pq_op = bonsai_fuzz::parse_outpoint_str(pq_op_str).expect("op");
    let conflict_txid = {
        let mut s = server_c.state.lock().expect("lock");
        let cid = s.inject_mempool_spend(pq_op, &alice.address());
        s.mine_mempool_block();
        cid
    };

    // Simulate our signed spend already having been submitted (status = Submitted) before checking conflict.
    {
        let mut s = RunState::load(&state_c).expect("load");
        s.batches[0].cases[0].status = CaseRunStatus::Submitted;
        s.batches[0].cases[0].attempts[0].status = TxAttemptStatus::Submitted;
        s.save(&state_c).expect("save");
    }

    let mut opts_c = fast_opts();
    opts_c.include_offline_matrix = false;
    // Resume detects conflict cleanly and records the conflicting txid!
    let _rep_c = cmd_resume(&state_c, std::slice::from_ref(&alice), None, None, opts_c)
        .await
        .expect("resume after external conflict must complete cleanly");
    let st_after_c = RunState::load(&state_c).expect("reload conflict");
    assert_eq!(st_after_c.batches[0].cases[0].status, CaseRunStatus::Conflicted);
    assert_eq!(
        st_after_c.batches[0].cases[0].attempts[0].conflict_txid.as_deref(),
        Some(conflict_txid.as_str())
    );

    // Part C: Private Regtest regression flow (`allow_regtest = true`, `turegtest1...`).
    let dir_r = tempdir().expect("tempdir-reg");
    let state_r = dir_r.path().join("run-regtest");
    let reg_key = TreasuryKey::generate(NetworkMode::Regtest).expect("reg key");
    let server_r = MockForkServer::start(NetworkMode::Regtest).await;
    server_r
        .state
        .lock()
        .expect("lock")
        .inject_payment(&reg_key.address(), 10_000_000, false, false);
    cmd_init(
        &state_r,
        &server_r.manifest_url(),
        &server_r.rpc_url(),
        server_r.checkpoint(),
        None,
        true,
        Duration::from_secs(5),
    )
    .await
    .expect("regtest init");
    let mut reg_opts = fast_opts();
    reg_opts.include_offline_matrix = false;
    let reg_rep = cmd_run(
        &state_r,
        &[reg_key],
        &["single-valid".to_string()],
        None,
        None,
        reg_opts,
    )
    .await
    .expect("regtest run");
    assert!(reg_rep.reconciliation.balanced);
    let st_r = RunState::load(&state_r).expect("load reg state");
    assert!(st_r.batches[0].cases[0].provisioned.locks[0]
        .pq_address
        .starts_with("turegtest1"));
}

#[test]
fn acceptance_7_pqnet_smoke_preserves_regtest_and_supports_testnet_and_return_address() {
    let smoke = Path::new(bonsai_fuzz_bin())
        .parent()
        .expect("bin dir")
        .join("pqnet-smoke");
    if !smoke.exists() {
        return;
    }

    // Default preserves Regtest `turegtest1...` address.
    let reg = Command::new(&smoke)
        .args(["--case", "single-valid", "--seed", "41", "--address-only"])
        .output()
        .expect("pqnet-smoke regtest");
    assert!(reg.status.success());
    let reg_json: Value = serde_json::from_slice(&reg.stdout).expect("json");
    assert!(reg_json["address"]
        .as_str()
        .expect("addr")
        .starts_with("turegtest1"));

    // `--network testnet` derives Testnet `tutest1...` address and signs with Testnet context!
    let test = Command::new(&smoke)
        .args([
            "--case",
            "single-valid",
            "--seed",
            "41",
            "--network",
            "testnet",
            "--address-only",
        ])
        .output()
        .expect("pqnet-smoke testnet");
    assert!(test.status.success());
    let test_json: Value = serde_json::from_slice(&test.stdout).expect("json");
    let tutest_addr = test_json["address"].as_str().expect("addr");
    assert!(tutest_addr.starts_with("tutest1"));

    let ret_key = TreasuryKey::generate(NetworkMode::Testnet).expect("ret key");
    let coin_arg = format!("{}:1:1000000", "44".repeat(32));
    let built = Command::new(&smoke)
        .args([
            "--case",
            "single-valid",
            "--seed",
            "41",
            "--network",
            "testnet",
            "--return-address",
            &ret_key.address_string(),
            "--coins",
            &coin_arg,
        ])
        .output()
        .expect("pqnet-smoke build testnet");
    assert!(
        built.status.success(),
        "pqnet-smoke build failed: {}",
        String::from_utf8_lossy(&built.stderr)
    );
    let built_json: Value = serde_json::from_slice(&built.stdout).expect("json");
    // Preserves old smoke JSON schema (`raw`, `conventional_fee`).
    let tx_obj = &built_json["txs"][0];
    assert!(tx_obj.get("raw").and_then(Value::as_str).is_some());
    assert!(tx_obj.get("conventional_fee").and_then(Value::as_i64).is_some());

    // `--network testnet` without `--return-address` must refuse building a spend.
    let missing_ret = Command::new(&smoke)
        .args([
            "--case",
            "single-valid",
            "--seed",
            "41",
            "--network",
            "testnet",
            "--coins",
            &coin_arg,
        ])
        .output()
        .expect("pqnet-smoke missing return addr");
    assert!(!missing_ret.status.success());
}

/// Tests remaining audit contract items:
/// - Exact-quote funding round-trip (`plan` when empty -> fund exact `required_zats` -> `run`)
/// - Mined raw bytes / authorization tampering rejection even with matching v7 txid
/// - Transaction expiry recovery (old attempt Expired, new attempt + monotonic +1 signer charge)
/// - RPC timeout where tx WAS accepted (`timeout_next_send = Some(true)`)
/// - Checkpoint hash mismatch rejection (same generation, wrong hash)
/// - Distinct `coverage_id`s across all three 2-of-3 signer subsets (`{1,2}`, `{1,3}`, `{2,3}`)
/// - Resume recovery after adding a previously missing treasury key
#[tokio::test]
async fn acceptance_8_exact_quote_expiry_tamper_checkpoint_and_distinct_2of3_ids() {
    // 1. Exact-quote funding round-trip (`plan` -> fund exact `required_zats` -> `run`)
    //    plus distinct `coverage_id`s across all 3 2-of-3 subsets!
    {
        let dir = tempdir().expect("tempdir");
        let state_dir = dir.path().join("exact");
        let alice = TreasuryKey::generate(NetworkMode::Testnet).expect("alice");
        let server = MockForkServer::start(NetworkMode::Testnet).await;
        cmd_init(
            &state_dir,
            &server.manifest_url(),
            &server.rpc_url(),
            server.checkpoint(),
            None,
            false,
            Duration::from_secs(5),
        )
        .await
        .expect("init");

        let three_subsets: Vec<String> = [
            "multi-2of3-valid",
            "multi-2of3-keys-1-3",
            "multi-2of3-keys-2-3",
        ]
        .iter()
        .map(|s| (*s).to_string())
        .collect();

        // Quote BEFORE funding -> exact required_zats!
        let plan = cmd_plan(
            &state_dir,
            std::slice::from_ref(&alice),
            &three_subsets,
            None,
            None,
            Duration::from_secs(5),
        )
        .await
        .expect("plan before funding");
        assert!(plan.funding_quote.is_estimate);
        let exact_req = plan.funding_quote.required_zats;

        // Also test RPC timeout where tx WAS accepted into mempool (`timeout_next_send = Some(true)`)!
        {
            let mut st = server.state.lock().expect("lock");
            st.inject_payment(&alice.address(), exact_req, false, false);
            st.timeout_next_send = Some(true);
        }

        let mut opts = fast_opts();
        opts.rpc_timeout = Duration::from_millis(200);
        opts.include_offline_matrix = false;
        let rep = cmd_run(
            &state_dir,
            std::slice::from_ref(&alice),
            &three_subsets,
            None,
            None,
            opts,
        )
        .await
        .expect("exact-quote funded run + accepted-timeout must succeed");
        assert!(rep.reconciliation.balanced);
        assert_eq!(rep.confirmed_case_txids.len(), 3);

        // Verify all three 2-of-3 subsets produced DISTINCT coverage_ids!
        let st = RunState::load(&state_dir).expect("load state");
        let cov_ids: HashSet<String> = st.batches[0]
            .cases
            .iter()
            .map(|c| {
                c.decoded_coverage
                    .as_ref()
                    .expect("decoded")
                    .coverage_id
                    .clone()
            })
            .collect();
        assert_eq!(
            cov_ids.len(),
            3,
            "all three 2-of-3 signer subsets must have distinct coverage_ids: {cov_ids:?}"
        );
    }

    // 2. Mined raw bytes / v7 authorization tampering detection!
    {
        let dir = tempdir().expect("tempdir");
        let state_dir = dir.path().join("tamper");
        let alice = TreasuryKey::generate(NetworkMode::Testnet).expect("alice");
        let server = MockForkServer::start(NetworkMode::Testnet).await;
        server.state.lock().expect("lock").auto_mine = false;
        server
            .state
            .lock()
            .expect("lock")
            .inject_payment(&alice.address(), 5_000_000, false, false);
        cmd_init(
            &state_dir,
            &server.manifest_url(),
            &server.rpc_url(),
            server.checkpoint(),
            None,
            false,
            Duration::from_secs(5),
        )
        .await
        .expect("init");

        let mut opts = fast_opts();
        opts.stop_after = StopAfter::FanoutSubmit;
        opts.include_offline_matrix = false;
        let r1 = cmd_run(
            &state_dir,
            std::slice::from_ref(&alice),
            &["single-valid".to_string()],
            None,
            None,
            opts,
        )
        .await
        .expect("fanout submit");
        let fanout_txid = r1.fanout_txids[0].clone();

        // Mine fanout, then tamper raw bytes returned by node while keeping identical txid!
        {
            let mut s = server.state.lock().expect("lock");
            s.mine_mempool_block();
            s.tamper_raw_txid = Some(fanout_txid);
        }

        let mut opts2 = fast_opts();
        opts2.include_offline_matrix = false;
        let err = cmd_resume(&state_dir, std::slice::from_ref(&alice), None, None, opts2)
            .await
            .expect_err("must reject mined raw bytes mismatch");
        assert!(
            format!("{err:#}").contains("authorization mismatch"),
            "expected authorization mismatch error, got: {err:#}"
        );
    }

    // 3. Transaction expiry recovery: old attempt marked Expired, fresh attempt signed with +1 monotonic charge!
    {
        let dir = tempdir().expect("tempdir");
        let state_dir = dir.path().join("expiry");
        let alice = TreasuryKey::generate(NetworkMode::Testnet).expect("alice");
        let server = MockForkServer::start(NetworkMode::Testnet).await;
        server.state.lock().expect("lock").auto_mine = false;
        server
            .state
            .lock()
            .expect("lock")
            .inject_payment(&alice.address(), 5_000_000, false, false);
        cmd_init(
            &state_dir,
            &server.manifest_url(),
            &server.rpc_url(),
            server.checkpoint(),
            None,
            false,
            Duration::from_secs(5),
        )
        .await
        .expect("init");

        let mut stop_fan = fast_opts();
        stop_fan.stop_after = StopAfter::FanoutSubmit;
        stop_fan.include_offline_matrix = false;
        let _ = cmd_run(
            &state_dir,
            std::slice::from_ref(&alice),
            &["nonfinal-sequence-valid".to_string()],
            None,
            None,
            stop_fan,
        )
        .await
        .expect("fanout submit");
        server.state.lock().expect("lock").mine_mempool_block();

        let mut stop_sign = fast_opts();
        stop_sign.stop_after = StopAfter::SpendSign;
        stop_sign.include_offline_matrix = false;
        let _ = cmd_resume(&state_dir, std::slice::from_ref(&alice), None, None, stop_sign)
            .await
            .expect("spend sign");

        // Mark attempt 1 as Submitted with an already-passed expiry height while absent from chain & mempool.
        let tip_now = server.state.lock().expect("lock").tip().height;
        let sid = {
            let mut st = RunState::load(&state_dir).expect("load");
            st.batches[0].cases[0].status = CaseRunStatus::Submitted;
            st.batches[0].cases[0].attempts[0].status = TxAttemptStatus::Submitted;
            st.batches[0].cases[0].attempts[0].expiry_height = tip_now;
            if let bonsai_fuzz::cases::ValidSpendPlan::Envelope {
                ref mut expiry_height,
                ..
            } = st.batches[0].cases[0].provisioned.spend_plan
            {
                *expiry_height = tip_now;
            }
            st.save(&state_dir).expect("save");
            st.batches[0].cases[0].provisioned.locks[0].signer_ids[0].clone()
        };
        server.state.lock().expect("lock").auto_mine = true;

        let mut opts_res = fast_opts();
        opts_res.include_offline_matrix = false;
        let rep = cmd_resume(&state_dir, std::slice::from_ref(&alice), None, None, opts_res)
            .await
            .expect("resume after expiry must build fresh attempt and confirm");
        assert!(rep.reconciliation.balanced);

        let st_final = RunState::load(&state_dir).expect("load final");
        assert_eq!(st_final.batches[0].cases[0].attempts.len(), 2);
        assert_eq!(
            st_final.batches[0].cases[0].attempts[0].status,
            TxAttemptStatus::Expired
        );
        assert_eq!(
            st_final.batches[0].cases[0].attempts[1].status,
            TxAttemptStatus::Confirmed
        );
        // Monotonic signer charge incremented from 1 -> 2!
        assert_eq!(st_final.signer_ledger[&sid].signatures_issued, 2);
    }

    // 4. Checkpoint hash mismatch (same generation, altered block hash at checkpoint height)!
    {
        let dir = tempdir().expect("tempdir");
        let state_dir = dir.path().join("ckpt-mismatch");
        let alice = TreasuryKey::generate(NetworkMode::Testnet).expect("alice");
        let server = MockForkServer::start(NetworkMode::Testnet).await;
        cmd_init(
            &state_dir,
            &server.manifest_url(),
            &server.rpc_url(),
            server.checkpoint(),
            None,
            false,
            Duration::from_secs(5),
        )
        .await
        .expect("init");

        // Mutate block hash at checkpoint height while keeping generation == 1!
        {
            let mut s = server.state.lock().expect("lock");
            if let Some(b) = s.blocks.iter_mut().find(|b| b.height == CKPT_HEIGHT) {
                b.hash = "ff".repeat(32);
            }
        }
        let err = cmd_resume(&state_dir, std::slice::from_ref(&alice), None, None, fast_opts())
            .await
            .expect_err("checkpoint mismatch must stop submissions");
        assert!(format!("{err:#}").contains("checkpoint hash mismatch"));
    }

    // 5. Missing key on resume -> adding the missing key completes the planned fanout!
    {
        let dir = tempdir().expect("tempdir");
        let state_dir = dir.path().join("add-key");
        let alice = TreasuryKey::generate(NetworkMode::Testnet).expect("alice");
        let bob = TreasuryKey::generate(NetworkMode::Testnet).expect("bob");
        let server = MockForkServer::start(NetworkMode::Testnet).await;
        let bob_op = server
            .state
            .lock()
            .expect("lock")
            .inject_payment(&bob.address(), 5_000_000, false, false);
        cmd_init(
            &state_dir,
            &server.manifest_url(),
            &server.rpc_url(),
            server.checkpoint(),
            None,
            false,
            Duration::from_secs(5),
        )
        .await
        .expect("init");

        // Create a planned unsigned batch (crash-before-signing) using bob's coin, return to alice.
        let store = bonsai_fuzz::keys::BonsaiSignerStore::open(&state_dir).expect("store");
        let mut prov = bonsai_fuzz::cases::provision_case(
            "single-valid",
            "batch-0001-00-single-valid",
            NetworkMode::Testnet,
            &alice.address(),
            &store,
        )
        .expect("prov");
        prov.coin_slots[0].fanout_ordinal = Some(0);
        {
            let mut st = RunState::load(&state_dir).expect("load");
            st.return_address = Some(alice.address_string());
            let inp = bonsai_fuzz::state::AttemptInputRef {
                outpoint: format_outpoint(&bob_op),
                kind: bonsai_fuzz::OutputKind::Legacy,
                value_zats: 5_000_000,
                locking_hex: hex::encode(bob.p2pkh_script().as_raw_bytes()),
                owner_address: bob.address_string(),
            };
            st.reserve_inputs_atomic("batch-0001", std::slice::from_ref(&inp))
                .expect("reserve");
            st.batches.push(bonsai_fuzz::state::BatchRecord {
                batch_id: "batch-0001".to_string(),
                fanout: bonsai_fuzz::state::TxAttemptRecord {
                    attempt_id: "batch-0001-fanout-1".to_string(),
                    status: TxAttemptStatus::Planned,
                    inputs: vec![inp],
                    built_tx: None,
                    expiry_height: 0,
                    confirmed_block_hash: None,
                    confirmed_height: None,
                    conflict_txid: None,
                    last_note: None,
                },
                cases: vec![bonsai_fuzz::state::CaseExecutionRecord {
                    provisioned: prov,
                    status: CaseRunStatus::PendingFunding,
                    funded_coins: Vec::new(),
                    attempts: Vec::new(),
                    decoded_coverage: None,
                    shape_divergences: Vec::new(),
                }],
            });
            st.save(&state_dir).expect("save");
        }

        // First resume without bob fails and keeps reservations.
        assert!(cmd_resume(&state_dir, std::slice::from_ref(&alice), None, None, fast_opts())
            .await
            .is_err());

        // Adding bob on resume recovers the planned fanout, revalidates input, signs, confirms, and reconciles!
        let mut opts = fast_opts();
        opts.include_offline_matrix = false;
        let rep = cmd_resume(&state_dir, &[alice.clone(), bob.clone()], None, None, opts)
            .await
            .expect("resume after adding bob key must succeed");
        assert_eq!(rep.confirmed_case_txids.len(), 1);
        assert_eq!(rep.return_address, alice.address_string());
        assert!(rep.reconciliation.balanced);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn acceptance_9_live_randomized_fuzz_waves_and_adversarial_probes() {
    let dir = tempdir().expect("tempdir");
    let state_dir = dir.path().join("fuzz-run");
    let alice = TreasuryKey::generate(NetworkMode::Testnet).expect("alice");
    let bob = TreasuryKey::generate(NetworkMode::Testnet).expect("bob");

    let server = MockForkServer::start(NetworkMode::Testnet).await;
    {
        let mut s = server.state.lock().expect("lock");
        s.inject_payment(&alice.address(), 15_000_000, false, false);
        s.inject_payment(&bob.address(), 15_000_000, false, false);
    }

    cmd_init(
        &state_dir,
        &server.manifest_url(),
        &server.rpc_url(),
        server.checkpoint(),
        None,
        false,
        Duration::from_secs(10),
    )
    .await
    .expect("init");

    // Run 3 waves of live randomized crazy v7/PQ transactions (4 per wave, Chaos profile)
    // with 8 live adversarial invalid-tx RPC probes per case + automatic multi-hop PQ rollover sweeping!
    let fuzz_opts = FuzzOptions {
        seed: Some(0xface_b00c_2026),
        profile: FuzzProfile::Chaos,
        duration: None,
        waves: Some(3),
        per_wave: 4,
        max_sigs_per_tx: 8,
        adversarial_probes: 8,
        workers: 2,
        poll_interval: Duration::from_millis(20),
        max_wait: Duration::from_secs(60),
        wave_cooldown: Duration::ZERO,
        stop_when_empty: true,
        sweep_rollovers: true,
        include_ironwood: false,
        include_mempool_chains: true,
        include_offline_matrix: false,
        quiet: true,
        rpc_timeout: Duration::from_secs(10),
        ..FuzzOptions::default()
    };

    let report = cmd_fuzz(
        &state_dir,
        &[alice.clone(), bob.clone()],
        None,
        None,
        fuzz_opts,
    )
    .await
    .expect("live fuzz waves must succeed");

    assert_eq!(report.seed, 0xface_b00c_2026);
    assert_eq!(report.waves_executed, 3);
    assert!(
        report.cases_confirmed >= 12,
        "expected >= 12 confirmed crazy cases, got {}",
        report.cases_confirmed
    );
    assert!(
        report.unique_coverage_ids >= 4,
        "expected diverse wire coverage IDs, got {}",
        report.unique_coverage_ids
    );
    assert!(
        !report.feature_histogram.is_empty(),
        "expected rich feature tags recorded"
    );
    assert!(
        report.adversarial_probes_sent >= 50,
        "expected >= 50 live adversarial probes sent, got {}",
        report.adversarial_probes_sent
    );
    assert_eq!(
        report.adversarial_probes_rejected, report.adversarial_probes_sent,
        "every adversarial invalid-tx probe must be rejected by the node; anomalies={:?}",
        report.adversarial_anomalies
    );
    assert!(report.adversarial_anomalies.is_empty());
    assert!(
        report.reconciliation.balanced,
        "exact zatoshi reconciliation failed: {:?}",
        report.reconciliation
    );
    assert!(
        RunState::fuzz_log_path(&state_dir).exists(),
        "fuzz-log.jsonl must be written"
    );
    assert!(
        RunState::fuzz_traces_path(&state_dir).exists(),
        "fuzz-traces.jsonl must be written"
    );
    assert!(
        report.expectations.expected_accept_passed >= 12,
        "expected >= 12 passing valid tx traces, got {:?}",
        report.expectations
    );
    assert_eq!(report.expectations.expected_accept_failed, 0);
    assert_eq!(
        report.expectations.expected_reject_passed,
        report.adversarial_probes_sent
    );
    assert_eq!(report.expectations.unexpected_accepts, 0);
    assert_eq!(report.expectations.node_errors_or_crashes, 0);
    assert!(report.expectations.timing.sign_and_prove_ms.count >= 12);
    assert!(report.expectations.timing.valid_submit_rpc_ms.count >= 12);
    assert!(report.expectations.timing.valid_confirm_ms.count >= 12);
    assert!(report.expectations.timing.valid_confirm_blocks.count >= 12);
    assert!(report.expectations.timing.probe_reject_rpc_ms.count >= 50);

    // Also verify offline `cmd_dry_fuzz` across 40 generated cases + real Bonsai sign sample!
    let dry = cmd_dry_fuzz(Some(777), FuzzProfile::Chaos, NetworkMode::Testnet, 40, 4, 8)
        .expect("dry-fuzz must succeed");
    assert_eq!(dry.generated_and_verified, 40);
    assert_eq!(dry.real_bonsai_signed_and_verified, 4);
    assert!(dry.adversarial_mutations_generated >= 40);
    assert!(dry.distinct_mutation_kinds >= 15);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn acceptance_10_three_pool_ironwood_pq_legacy_fuzz_and_unexpected_accept_detection() {
    // Part A: Full 3-pool fuzzing across Legacy Transparent <-> Crazy PQ Transparent <-> Shielded Ironwood!
    {
        let dir = tempdir().expect("tempdir");
        let state_dir = dir.path().join("three-pool");
        let alice = TreasuryKey::generate(NetworkMode::Testnet).expect("alice");
        let bob = TreasuryKey::generate(NetworkMode::Testnet).expect("bob");

        let server = MockForkServer::start(NetworkMode::Testnet).await;
        {
            let mut s = server.state.lock().expect("lock");
            s.inject_payment(&alice.address(), 15_000_000, false, false);
            s.inject_payment(&bob.address(), 15_000_000, false, false);
        }

        cmd_init(
            &state_dir,
            &server.manifest_url(),
            &server.rpc_url(),
            server.checkpoint(),
            None,
            false,
            Duration::from_secs(10),
        )
        .await
        .expect("init");

        let fuzz_opts = FuzzOptions {
            seed: Some(0x1200_7777_2026),
            profile: FuzzProfile::IronwoodCrosspool,
            duration: None,
            waves: Some(3),
            per_wave: 2,
            max_sigs_per_tx: 4,
            adversarial_probes: 6,
            workers: 2,
            poll_interval: Duration::from_millis(20),
            max_wait: Duration::from_secs(60),
            wave_cooldown: Duration::ZERO,
            stop_when_empty: true,
            sweep_rollovers: true,
            include_ironwood: true,
            include_mempool_chains: false,
            include_offline_matrix: false,
            quiet: true,
            rpc_timeout: Duration::from_secs(10),
            ..FuzzOptions::default()
        };

        let report = cmd_fuzz(
            &state_dir,
            &[alice.clone(), bob.clone()],
            None,
            None,
            fuzz_opts,
        )
        .await
        .expect("3-pool Ironwood+PQ+Legacy fuzzing must succeed");

        assert_eq!(report.waves_executed, 3);
        assert!(
            report.ironwood_txs_confirmed >= 6,
            "expected >= 6 confirmed Ironwood/3-pool txs, got {}",
            report.ironwood_txs_confirmed
        );
        assert!(
            report.ironwood_scenarios_exercised.len() >= 3,
            "expected >= 3 distinct Ironwood cross-pool scenarios, got {:?}",
            report.ironwood_scenarios_exercised
        );
        assert_eq!(report.expectations.unexpected_accepts, 0);
        assert_eq!(
            report.expectations.expected_reject_passed,
            report.adversarial_probes_sent
        );
        assert!(
            report.expectations.timing.sign_and_prove_ms.count >= 12,
            "expected timing samples across PQ + Halo2 Ironwood txs"
        );
        assert!(
            report.reconciliation.balanced,
            "exact 3-pool zatoshi reconciliation failed: {:?}",
            report.reconciliation
        );
        // Verify private Ironwood key exists at 0600 and NEVER appears in state.json or traces!
        assert!(
            bonsai_fuzz::ironwood::IronwoodWalletKey::key_path(&state_dir).exists()
        );
        let state_raw = fs::read_to_string(RunState::state_path(&state_dir)).expect("read state");
        assert!(!state_raw.contains("ironwood-spending-key"));
    }

    // Part B: Fault-inject a buggy node that ACCEPTS an expected-to-fail adversarial mutation,
    // proving our expectation-trace & post-check oracle catches `UnexpectedAccept` and records
    // the exact reproducer in `fuzz-findings.jsonl` and `fuzz-traces.jsonl`!
    {
        let dir = tempdir().expect("tempdir");
        let state_dir = dir.path().join("buggy-node");
        let alice = TreasuryKey::generate(NetworkMode::Testnet).expect("alice");
        let server = MockForkServer::start(NetworkMode::Testnet).await;
        {
            let mut s = server.state.lock().expect("lock");
            s.inject_payment(&alice.address(), 10_000_000, false, false);
            s.buggy_accept_next_invalid = true;
        }

        cmd_init(
            &state_dir,
            &server.manifest_url(),
            &server.rpc_url(),
            server.checkpoint(),
            None,
            false,
            Duration::from_secs(10),
        )
        .await
        .expect("init");

        let fuzz_opts = FuzzOptions {
            seed: Some(0xbad_c0de_1234),
            profile: FuzzProfile::ScriptAst,
            duration: None,
            waves: Some(1),
            per_wave: 1,
            max_sigs_per_tx: 3,
            adversarial_probes: 6,
            workers: 1,
            poll_interval: Duration::from_millis(20),
            max_wait: Duration::from_secs(30),
            wave_cooldown: Duration::ZERO,
            stop_when_empty: true,
            sweep_rollovers: false,
            include_ironwood: false,
            include_mempool_chains: false,
            include_offline_matrix: false,
            quiet: true,
            rpc_timeout: Duration::from_secs(10),
            ..FuzzOptions::default()
        };

        let report = cmd_fuzz(&state_dir, std::slice::from_ref(&alice), None, None, fuzz_opts)
            .await
            .expect("fuzz run should complete and report the unexpected accept anomaly");

        assert!(
            report.expectations.unexpected_accepts >= 1,
            "oracle MUST detect the buggy node accepting an expected-to-fail tx! report={:?}",
            report.expectations
        );
        assert!(
            !report.adversarial_anomalies.is_empty(),
            "adversarial_anomalies must record the buggy acceptance"
        );
        assert!(
            RunState::fuzz_findings_path(&state_dir).exists(),
            "fuzz-findings.jsonl must be written with reproducer"
        );
        let traces_text = fs::read_to_string(RunState::fuzz_traces_path(&state_dir)).expect("traces");
        let parsed_traces: Vec<bonsai_fuzz::traces::TxTraceRecord> = traces_text
            .lines()
            .map(|l| serde_json::from_str(l).expect("valid trace jsonl"))
            .collect();
        assert!(
            parsed_traces
                .iter()
                .any(|t| t.verdict == TraceVerdict::UnexpectedAccept && t.raw_hex.is_some()),
            "fuzz-traces.jsonl must contain UnexpectedAccept trace with reproducer raw_hex"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn acceptance_11_duration_campaign_lifecycle_followthrough_eviction_reorg_and_mempool_chains() {
    use bonsai_fuzz::traces::{
        CampaignStatusSnapshot, LifecycleTracker, LifecycleTransitionRecord, TxExpectation,
        TxLifecycleState, TxTraceRecord,
    };

    // Part A: Explicit duration-based campaign (mirroring the default 24h mode over a 3s window!)
    // verifying continuous wave rotation, unmined PQ mempool chains, DeeplyConfirmed follow-through,
    // atomic `campaign-status.json`, `fuzz-lifecycle.jsonl`, and exact 3-pool + NSM reconciliation!
    {
        let dir = tempdir().expect("tempdir");
        let state_dir = dir.path().join("duration-campaign");
        let alice = TreasuryKey::generate(NetworkMode::Testnet).expect("alice");
        let bob = TreasuryKey::generate(NetworkMode::Testnet).expect("bob");

        let server = MockForkServer::start(NetworkMode::Testnet).await;
        {
            let mut s = server.state.lock().expect("lock");
            s.inject_payment(&alice.address(), 25_000_000, false, false);
            s.inject_payment(&bob.address(), 25_000_000, false, false);
        }

        cmd_init(
            &state_dir,
            &server.manifest_url(),
            &server.rpc_url(),
            server.checkpoint(),
            None,
            false,
            Duration::from_secs(10),
        )
        .await
        .expect("init");

        // Verify default FuzzOptions is 24 hours straight!
        let defaults = FuzzOptions::default();
        assert_eq!(defaults.duration, Some(Duration::from_secs(86_400)));
        assert_eq!(defaults.waves, None);
        assert!(defaults.include_ironwood);
        assert!(defaults.include_mempool_chains);

        let fuzz_opts = FuzzOptions {
            seed: Some(0x24_0000_7777),
            profile: FuzzProfile::Chaos,
            duration: Some(Duration::from_secs(3)),
            waves: None,
            per_wave: 2,
            max_sigs_per_tx: 4,
            adversarial_probes: 6,
            workers: 2,
            poll_interval: Duration::from_millis(15),
            max_wait: Duration::from_secs(30),
            wave_cooldown: Duration::ZERO,
            deep_confirm_depth: 2,
            stop_when_empty: true,
            sweep_rollovers: true,
            include_ironwood: true,
            include_mempool_chains: true,
            include_offline_matrix: false,
            quiet: true,
            rpc_timeout: Duration::from_secs(10),
        };

        let report = cmd_fuzz(
            &state_dir,
            &[alice.clone(), bob.clone()],
            None,
            None,
            fuzz_opts,
        )
        .await
        .expect("duration-based campaign must succeed");

        assert_eq!(report.stop_reason, "completed_duration");
        assert!(report.waves_executed >= 1);
        assert!(
            report.mempool_chain_txs_confirmed >= 3,
            "expected >= 3 confirmed unmined PQ mempool chain txs, got {}",
            report.mempool_chain_txs_confirmed
        );
        assert!(
            report.expectations.lifecycle.committed >= 3,
            "expected committed lifecycle count >= 3, got {:?}",
            report.expectations.lifecycle
        );
        assert!(
            report.expectations.lifecycle.deeply_confirmed >= 1,
            "expected deeply_confirmed follow-through >= 1, got {:?}",
            report.expectations.lifecycle
        );
        assert_eq!(report.expectations.unexpected_accepts, 0);
        assert!(
            report.reconciliation.balanced,
            "exact 3-pool + NSM reconciliation failed: {:?}",
            report.reconciliation
        );

        let status_path = RunState::campaign_status_path(&state_dir);
        assert!(status_path.exists(), "campaign-status.json must exist");
        let snap: CampaignStatusSnapshot =
            serde_json::from_str(&fs::read_to_string(&status_path).expect("read status"))
                .expect("valid campaign-status.json");
        assert_eq!(snap.status, "completed_duration");
        assert_eq!(snap.target_duration_secs, Some(3));

        let lifecycle_path = RunState::fuzz_lifecycle_path(&state_dir);
        assert!(lifecycle_path.exists(), "fuzz-lifecycle.jsonl must exist");
        let events: Vec<LifecycleTransitionRecord> = fs::read_to_string(&lifecycle_path)
            .expect("read lifecycle")
            .lines()
            .map(|l| serde_json::from_str(l).expect("valid lifecycle jsonl"))
            .collect();
        assert!(
            events.iter().any(|e| e.to_state == TxLifecycleState::DeeplyConfirmed),
            "fuzz-lifecycle.jsonl must record DeeplyConfirmed follow-through transitions"
        );
    }

    // Part B: Direct end-to-end LifecycleTracker follow-through verification covering:
    //   1. Submitted -> MempoolAccepted -> Evicted (mempool eviction detection!)
    //   2. Submitted -> MempoolAccepted -> Committed -> ReorgedOut -> ReCommitted -> DeeplyConfirmed
    //   3. Submitted -> Expired (expiry past expiry_height)
    //   4. Rejected -> UnexpectedAccept (delayed acceptance of expected-reject probe!)
    {
        let dir = tempdir().expect("tempdir");
        let lifecycle_log = dir.path().join("fuzz-lifecycle.jsonl");
        let findings_log = dir.path().join("fuzz-findings.jsonl");

        let alice = TreasuryKey::generate(NetworkMode::Testnet).expect("alice");
        let server = MockForkServer::start(NetworkMode::Testnet).await;
        let rpc = bonsai_fuzz::rpc::RpcClient::new(&server.rpc_url(), None, Duration::from_secs(5))
            .expect("rpc");

        // Disable auto_mine so we explicitly control mempool admission, eviction, mining, and reorgs!
        let (op_evict, op_reorg) = {
            let mut s = server.state.lock().expect("lock");
            s.auto_mine = false;
            let o1 = s.inject_payment(&alice.address(), 1_000_000, false, false);
            let o2 = s.inject_payment(&alice.address(), 1_000_000, false, false);
            (o1, o2)
        };

        let tx_evict_id = {
            let mut s = server.state.lock().expect("lock");
            s.inject_mempool_spend(op_evict, &alice.address())
        };
        let tx_reorg_id = {
            let mut s = server.state.lock().expect("lock");
            s.inject_mempool_spend(op_reorg, &alice.address())
        };
        let (evict_hex, reorg_hex, tip0) = {
            let s = server.state.lock().expect("lock");
            (
                s.txs.get(&tx_evict_id).expect("evict tx").0.clone(),
                s.txs.get(&tx_reorg_id).expect("reorg tx").0.clone(),
                s.tip().height,
            )
        };

        let make_trace = |id: &str, txid: &str, raw_hex: &str, exp: TxExpectation, expiry: u32| TxTraceRecord {
            trace_id: id.to_string(),
            instance_id: id.to_string(),
            label: id.to_string(),
            category: "lifecycle_test".to_string(),
            expectation: exp,
            verdict: TraceVerdict::Pass,
            final_state: if exp == TxExpectation::Reject {
                TxLifecycleState::Rejected
            } else {
                TxLifecycleState::Submitted
            },
            txid: txid.to_string(),
            raw_bytes_sha256: bonsai_fuzz::traces::raw_bytes_sha256_hex(
                &hex::decode(raw_hex).expect("hex"),
            ),
            serialized_bytes: raw_hex.len() / 2,
            pools_touched: vec!["legacy".to_string()],
            feature_tags: Vec::new(),
            coverage_id: None,
            expiry_height: expiry,
            expected_reject_reason: None,
            sign_ms: None,
            submitted_at_unix_ms: bonsai_fuzz::traces::now_unix_ms(),
            tip_height_at_submit: tip0,
            submit_rpc_ms: 1,
            immediate_rpc_status: "accepted".to_string(),
            immediate_rpc_detail: "ok".to_string(),
            post_check_in_mempool: false,
            ever_in_mempool: false,
            delayed_recheck_performed: false,
            observed_block_hash: None,
            observed_block_height: None,
            confirmations: 0,
            evicted_at_height: None,
            reorged_from_block: None,
            reorg_count: 0,
            mempool_accept_ms: None,
            confirm_ms: None,
            confirm_blocks: None,
            fee_zats: None,
            lifecycle_events: Vec::new(),
            raw_hex: Some(raw_hex.to_string()),
        };

        let mut tracker = LifecycleTracker::new(2);
        let tr_evict = make_trace("evict-case", &tx_evict_id, &evict_hex, TxExpectation::AcceptAndConfirm, 0);
        let tr_reorg = make_trace("reorg-case", &tx_reorg_id, &reorg_hex, TxExpectation::AcceptAndConfirm, 0);
        let tr_expire = make_trace("expire-case", &"ee".repeat(32), "deadbeef", TxExpectation::AcceptAndConfirm, tip0 + 1);
        let fake_bad_txid = "ff".repeat(32);
        let tr_delayed_bad = make_trace("delayed-bad", &fake_bad_txid, "cafebabe", TxExpectation::Reject, 0);

        tracker.register(&tr_evict, Some(evict_hex.clone()));
        tracker.register(&tr_reorg, Some(reorg_hex.clone()));
        tracker.register(&tr_expire, Some("deadbeef".to_string()));
        tracker.register(&tr_delayed_bad, Some("cafebabe".to_string()));

        // Poll 1: Both valid txs observed in mempool (`MempoolAccepted`).
        let t1 = tracker
            .poll_follow_through(&rpc, tip0, Some(&lifecycle_log), Some(&findings_log))
            .await;
        assert!(t1.iter().any(|t| t.trace_id == "evict-case" && t.to_state == TxLifecycleState::MempoolAccepted));
        assert!(t1.iter().any(|t| t.trace_id == "reorg-case" && t.to_state == TxLifecycleState::MempoolAccepted));

        // Evict `evict-case` from mempool, mine `reorg-case`, and sneak `delayed-bad` into buggy_mempool!
        let tip1 = {
            let mut s = server.state.lock().expect("lock");
            s.evict_from_mempool(&tx_evict_id);
            s.mine_mempool_block();
            s.buggy_mempool.insert(fake_bad_txid.clone(), "cafebabe".to_string());
            s.tip().height
        };

        // Poll 2: `evict-case` -> Evicted, `reorg-case` -> Committed, `delayed-bad` -> UnexpectedAccept!
        let t2 = tracker
            .poll_follow_through(&rpc, tip1, Some(&lifecycle_log), Some(&findings_log))
            .await;
        assert!(t2.iter().any(|t| t.trace_id == "evict-case" && t.to_state == TxLifecycleState::Evicted));
        assert!(t2.iter().any(|t| t.trace_id == "reorg-case" && t.to_state == TxLifecycleState::Committed));
        assert!(t2.iter().any(|t| t.trace_id == "delayed-bad" && t.to_state == TxLifecycleState::UnexpectedAccept));

        // Now REORG out the block containing `reorg-case` (returning it to mempool) & advance tip past `expire-case`!
        let tip2 = {
            let mut s = server.state.lock().expect("lock");
            s.reorg_above(tip0, false); // disconnects tip1 -> puts reorg-case back in mempool + empty block at tip0+1
            let h_next = s.tip().height + 1;
            s.push_empty_block(h_next); // tip0 + 2 > expire-case expiry_height (tip0 + 1)
            s.tip().height
        };

        // Poll 3: `reorg-case` -> ReorgedOut, `expire-case` -> Expired!
        let t3 = tracker
            .poll_follow_through(&rpc, tip2, Some(&lifecycle_log), Some(&findings_log))
            .await;
        assert!(t3.iter().any(|t| t.trace_id == "reorg-case" && t.to_state == TxLifecycleState::ReorgedOut));
        assert!(t3.iter().any(|t| t.trace_id == "expire-case" && t.to_state == TxLifecycleState::Expired));

        // Re-mine `reorg-case` + 1 more confirmation block => ReCommitted -> DeeplyConfirmed!
        let tip3 = {
            let mut s = server.state.lock().expect("lock");
            s.mine_mempool_block();
            let h_next = s.tip().height + 1;
            s.push_empty_block(h_next);
            s.tip().height
        };
        let t4 = tracker
            .poll_follow_through(&rpc, tip3, Some(&lifecycle_log), Some(&findings_log))
            .await;
        assert!(t4.iter().any(|t| t.trace_id == "reorg-case" && t.to_state == TxLifecycleState::ReCommitted));
        assert!(t4.iter().any(|t| t.trace_id == "reorg-case" && t.to_state == TxLifecycleState::DeeplyConfirmed));

        // Confirm anomalous transitions (Evicted, ReorgedOut, Expired, UnexpectedAccept) were logged to findings!
        let findings_text = fs::read_to_string(&findings_log).expect("read findings");
        assert!(findings_text.contains("\"evicted\""));
        assert!(findings_text.contains("\"reorged_out\""));
        assert!(findings_text.contains("\"expired\""));
        assert!(findings_text.contains("\"unexpected_accept\""));
    }
}
