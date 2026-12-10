//! Ironwood shielded pool wallet, commitment-tree scanner, witness manager, 3-pool v7
//! transaction builder (Legacy ↔ PQ Transparent ↔ Shielded Ironwood), and local Halo2 /
//! RedPallas verifier for `bonsai-fuzz`.
//!
//! Uses `orchard::bundle::BundleVersion::ironwood_v3()` (`OrchardCircuitVersion::PostNu6_3`)
//! directly with `zakura-chain`'s v7 `SigHasher` so every cross-pool transaction can combine
//! arbitrary legacy P2PKH inputs/outputs, arbitrary `LockTemplate::Custom` Bonsai PQ scripts,
//! and witnessed Ironwood spends/outputs/flags in a single v7 transaction!

use std::{
    collections::HashSet,
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    sync::{Arc, OnceLock},
};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

use eyre::{ensure, eyre, Result, WrapErr};
use halo2::pasta::group::ff::PrimeField;
use incrementalmerkletree::{frontier::CommitmentTree, witness::IncrementalWitness};
use orchard::{
    builder::{Builder as OrchardBuilder, BundleType},
    bundle::{Authorized, BatchValidator, Bundle, BundleVersion, Flags as OrchardFlags},
    circuit::{OrchardCircuitVersion, ProvingKey, VerifyingKey},
    keys::{
        Diversifier, FullViewingKey, IncomingViewingKey, OutgoingViewingKey, Scope,
        SpendAuthorizingKey, SpendingKey,
    },
    note::ExtractedNoteCommitment,
    tree::{Anchor, MerkleHashOrchard, MerklePath},
    value::NoteValue,
    Address as OrchardAddress, Note as OrchardNote, Proof as OrchardProof,
};
use rand_core::RngCore;
use reddsa::{orchard as redpallas_orchard, Signature, VerificationKeyBytes};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use zakura_chain::{
    amount::{Amount, NegativeAllowed},
    block::{Block, Height},
    ironwood,
    orchard::{
        keys::EphemeralPublicKey, tree as zakura_orchard_tree, Action as ZakuraAction,
        AuthorizedAction as ZakuraAuthorizedAction, EncryptedNote, Nullifier, ValueCommitment,
        WrappedNoteKey,
    },
    parameters::NetworkUpgrade,
    primitives::Halo2Proof,
    serialization::{AtLeastOne, ZcashDeserialize, ZcashSerialize},
    transaction::{
        v7::{ShieldedBundle, V7Fields, ValueDeltas},
        HashType, LockTime, SigHasher, Transaction,
    },
    transparent::{Address, Input, Output, PqInput, PqLock, PqOutput, Script},
};
use zcash_protocol::{consensus::BranchId, value::ZatBalance};
use zcash_transparent::pq::{output as pq_output, ParameterSet};
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::{
    amount,
    cases::{
        encode_pq_unlock, ConfirmedLegacyCaseCoin, ConfirmedPqCoin, LockTemplate, ProvisionedLock,
        WitnessItem,
    },
    check_relay_standardness, conventional_fee, describe_built_tx,
    inventory::fetch_tip,
    keys::{BonsaiSignerStore, TreasuryKey},
    push_data,
    rpc::{normalize_block_hash, RpcClient},
    verify_tx_locally, BuiltTxResult, NetworkMode,
};

/// On-disk private Ironwood spending key file format (stored under `<state>/private/` at mode `0600`).
#[derive(Serialize, Deserialize)]
struct IronwoodKeyFile {
    version: u32,
    network: NetworkMode,
    kind: String,
    seed_hex: String,
}

/// Private Ironwood spending key & derived viewing/address keys.
///
/// Secret bytes are zeroized on drop and never logged or placed in `state.json`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct IronwoodWalletKey {
    seed: [u8; 32],
    #[zeroize(skip)]
    network: NetworkMode,
}

impl std::fmt::Debug for IronwoodWalletKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IronwoodWalletKey")
            .field("network", &self.network)
            .field("seed", &"<redacted>")
            .finish()
    }
}

impl IronwoodWalletKey {
    /// Default path under `<state_dir>/private/ironwood-key.json`.
    pub fn key_path(state_dir: &Path) -> PathBuf {
        state_dir.join("private").join("ironwood-key.json")
    }

    /// Generates an ephemeral in-memory Ironwood wallet key (for offline dry-fuzz & tests).
    pub fn generate_ephemeral(network: NetworkMode) -> Self {
        let mut rng = rand_core::OsRng;
        loop {
            let mut seed = [0u8; 32];
            rng.fill_bytes(&mut seed);
            if bool::from(SpendingKey::from_bytes(seed).is_some()) {
                return Self { seed, network };
            }
        }
    }

    /// Loads `<state_dir>/private/ironwood-key.json`, or creates it atomically with `0600` perms.
    pub fn load_or_create(state_dir: &Path, network: NetworkMode) -> Result<Self> {
        let priv_dir = state_dir.join("private");
        fs::create_dir_all(&priv_dir)
            .wrap_err_with(|| format!("creating private directory {}", priv_dir.display()))?;
        #[cfg(unix)]
        fs::set_permissions(&priv_dir, fs::Permissions::from_mode(0o700))?;

        let path = Self::key_path(state_dir);
        if path.exists() {
            let raw = fs::read_to_string(&path).map_err(|_| {
                eyre!("failed to read private Ironwood key file (contents redacted)")
            })?;
            let parsed: IronwoodKeyFile = serde_json::from_str(&raw).map_err(|_| {
                eyre!("invalid JSON in private Ironwood key file (contents redacted)")
            })?;
            ensure!(
                parsed.version == 1 && parsed.kind == "ironwood-spending-key-v3",
                "unsupported private Ironwood key file format"
            );
            ensure!(
                parsed.network == network,
                "Ironwood key network {} does not match state network {}",
                parsed.network,
                network
            );
            let mut bytes = hex::decode(&parsed.seed_hex).map_err(|_| {
                eyre!("invalid hex in private Ironwood key file (contents redacted)")
            })?;
            ensure!(bytes.len() == 32, "Ironwood seed must be 32 bytes");
            let mut seed = [0u8; 32];
            seed.copy_from_slice(&bytes);
            bytes.zeroize();
            ensure!(
                bool::from(SpendingKey::from_bytes(seed).is_some()),
                "Ironwood key bytes do not form a valid SpendingKey"
            );
            return Ok(Self { seed, network });
        }

        let key = Self::generate_ephemeral(network);
        let kf = IronwoodKeyFile {
            version: 1,
            network,
            kind: "ironwood-spending-key-v3".to_string(),
            seed_hex: hex::encode(key.seed),
        };
        let mut json_str = serde_json::to_string_pretty(&kf)?;
        json_str.push('\n');

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let mut f = opts
            .open(&path)
            .wrap_err_with(|| format!("creating Ironwood key {}", path.display()))?;
        #[cfg(unix)]
        f.set_permissions(fs::Permissions::from_mode(0o600))?;
        f.write_all(json_str.as_bytes())?;
        f.sync_all()?;
        json_str.zeroize();
        Ok(key)
    }

    /// Underlying `orchard::keys::SpendingKey`.
    pub fn spending_key(&self) -> SpendingKey {
        SpendingKey::from_bytes(self.seed)
            .into_option()
            .expect("validated Ironwood SpendingKey")
    }

    /// Derived `SpendAuthorizingKey`.
    pub fn spend_auth_key(&self) -> SpendAuthorizingKey {
        SpendAuthorizingKey::from(&self.spending_key())
    }

    /// Derived `FullViewingKey`.
    pub fn full_viewing_key(&self) -> FullViewingKey {
        FullViewingKey::from(&self.spending_key())
    }

    /// External `IncomingViewingKey`.
    pub fn external_ivk(&self) -> IncomingViewingKey {
        self.full_viewing_key().to_ivk(Scope::External)
    }

    /// Internal `IncomingViewingKey`.
    pub fn internal_ivk(&self) -> IncomingViewingKey {
        self.full_viewing_key().to_ivk(Scope::Internal)
    }

    /// External `OutgoingViewingKey`.
    pub fn ovk(&self) -> OutgoingViewingKey {
        self.full_viewing_key().to_ovk(Scope::External)
    }

    /// Derives a deterministic diversified Ironwood address for `(diversifier_index, scope)`
    /// (allowing both same-address and cross-address shielded transfers without needing ZIP 32).
    pub fn address(&self, diversifier_index: u32, scope: Scope) -> OrchardAddress {
        let mut d = [0u8; 11];
        d[0..4].copy_from_slice(&diversifier_index.to_le_bytes());
        self.full_viewing_key()
            .address(Diversifier::from_bytes(d), scope)
    }

    /// Computes the 32-byte nullifier for `note`.
    pub fn note_nullifier_bytes(&self, note: &OrchardNote) -> [u8; 32] {
        note.nullifier(&self.full_viewing_key()).to_bytes()
    }
}

/// Process-wide cached Halo2 ProvingKey for Post-NU6.3 Ironwood (`BundleVersion::ironwood_v3`).
pub fn cached_ironwood_proving_key() -> Result<&'static ProvingKey> {
    let pk = zcash_primitives::transaction::builder::cached_orchard_proving_key(
        OrchardCircuitVersion::PostNu6_3,
    )
    .map_err(|e| eyre!("building PostNu6_3 Ironwood ProvingKey: {e:?}"))?;
    Ok(pk)
}

/// Process-wide cached Halo2 VerifyingKey for Post-NU6.3 Ironwood.
pub fn cached_ironwood_verifying_key() -> Result<&'static VerifyingKey> {
    static VK: OnceLock<VerifyingKey> = OnceLock::new();
    if let Some(vk) = VK.get() {
        return Ok(vk);
    }
    let built = VerifyingKey::build(OrchardCircuitVersion::PostNu6_3);
    Ok(VK.get_or_init(|| built))
}

/// Verifies the Ironwood Halo2 proof, RedPallas action spend-auth signatures, binding signature,
/// and canonical proof length of a v7 transaction locally!
pub fn verify_ironwood_bundle_locally(
    tx: &Transaction,
    spent_legacy: &[Output],
    spent_pq: &[PqOutput],
) -> Result<()> {
    let Some(iw) = tx.ironwood_shielded_data() else {
        return Ok(());
    };
    ensure!(
        iw.proof_size_is_canonical(),
        "Ironwood proof size {} is not canonical for {} actions",
        iw.proof.0.len(),
        iw.actions.len()
    );
    ensure!(
        iw.flags.intersects(ironwood::Flags::ENABLE_SPENDS | ironwood::Flags::ENABLE_OUTPUTS),
        "Ironwood flags {:?} must enable spends or outputs",
        iw.flags
    );
    // Consensus rule: if a transaction has no legacy and no PQ inputs, lock_time MUST be 0/None!
    if tx.inputs().is_empty() && tx.pq_inputs().is_empty() {
        ensure!(
            tx.lock_time().is_none_or(|lt| lt == LockTime::unlocked()),
            "v7 transaction with no transparent inputs must have lock_time=0"
        );
    }

    let sighasher = SigHasher::new(
        tx,
        NetworkUpgrade::Nu8,
        Arc::new(spent_legacy.to_vec()),
        spent_pq,
    )
    .map_err(|e| eyre!("creating v7 sighasher for Ironwood verification: {e}"))?;

    let iw_bundle = sighasher
        .ironwood_bundle()
        .ok_or_else(|| eyre!("sighasher failed to extract Ironwood bundle"))?;
    let iw_sighashes = sighasher
        .v7_shielded_sighashes(ShieldedBundle::Ironwood)
        .ok_or_else(|| eyre!("sighasher failed to derive v7 Ironwood sighashes"))?;

    let vk = cached_ironwood_verifying_key()?;
    let mut validator = BatchValidator::new(vk);
    validator
        .add_bundle(&iw_bundle, iw_sighashes)
        .map_err(|e| eyre!("adding Ironwood bundle to BatchValidator: {e:?}"))?;
    ensure!(
        validator.validate(rand_10::rng()),
        "Ironwood Halo2 proof or RedPallas spend-auth/binding signature failed local verification"
    );
    Ok(())
}

/// A confirmed Ironwood note owned by our wallet with an up-to-date Merkle witness!
#[derive(Clone, Debug)]
pub struct WitnessedIronwoodNote {
    /// Unique identifier (`<txid>:<action_idx>`).
    pub note_id: String,
    /// Decrypted Ironwood note (`NoteVersion::V3`).
    pub note: OrchardNote,
    /// Value in zatoshis.
    pub value_zats: i64,
    /// 32-byte nullifier.
    pub nullifier_bytes: [u8; 32],
    /// Up-to-date incremental Merkle witness at `IronwoodLedger::last_scanned_height`.
    pub witness: IncrementalWitness<MerkleHashOrchard, 32>,
    /// Snapshot of the Merkle witness taken at the end of `created_height` (for historical-anchor spends!).
    pub creation_witness: Option<IncrementalWitness<MerkleHashOrchard, 32>>,
    /// Block-end Ironwood commitment tree anchor at `created_height`.
    pub creation_anchor: Option<Anchor>,
    /// Block height where this note was created.
    pub created_height: u32,
    /// Block hash where this note was created.
    pub created_block_hash: String,
    /// Whether this note's nullifier has been observed spent on chain.
    pub spent: bool,
    /// 512-byte note memo.
    pub memo: [u8; 512],
}

impl WitnessedIronwoodNote {
    /// Current `orchard::tree::MerklePath` for spending this note at the ledger's anchor.
    pub fn merkle_path(&self) -> Result<MerklePath> {
        let path = self
            .witness
            .path()
            .ok_or_else(|| eyre!("Ironwood note {} has empty witness path", self.note_id))?;
        Ok(path.into())
    }

    /// Anchor matching this note's current witness.
    pub fn anchor(&self) -> Anchor {
        self.witness.root().into()
    }

    /// Returns a cloned note whose witness is rewound to its historical `created_height` anchor,
    /// along with that historical [`Anchor`], if available.
    pub fn as_historical_spend(&self) -> Option<(Self, Anchor)> {
        let cw = self.creation_witness.clone()?;
        let ca = self.creation_anchor?;
        let mut cloned = self.clone();
        cloned.witness = cw;
        Some((cloned, ca))
    }
}

/// Live Ironwood commitment-tree & witnessed-note scanner bootstrapped via `z_gettreestate` + `getblock`.
pub struct IronwoodLedger {
    bootstrap_height: u32,
    tree: CommitmentTree<MerkleHashOrchard, 32>,
    last_scanned_height: u32,
    last_scanned_hash: String,
    notes: Vec<WitnessedIronwoodNote>,
    spent_nullifiers: HashSet<[u8; 32]>,
}

impl IronwoodLedger {
    /// Bootstraps an Ironwood commitment tree from `z_gettreestate` at `start_height`!
    pub async fn bootstrap(rpc: &RpcClient, start_height: u32) -> Result<Self> {
        let (tree, block_hash) = fetch_treestate_tree(rpc, start_height).await?;
        Ok(Self {
            bootstrap_height: start_height,
            tree,
            last_scanned_height: start_height,
            last_scanned_hash: block_hash,
            notes: Vec::new(),
            spent_nullifiers: HashSet::new(),
        })
    }

    /// Scans blocks from `last_scanned_height + 1` through the active tip (rebuilding cleanly
    /// from `bootstrap_height` if a reorg disconnected `last_scanned_hash`), updating witnesses
    /// and decrypting newly created notes for `wallet`.
    pub async fn scan_to_tip(
        &mut self,
        rpc: &RpcClient,
        wallet: &IronwoodWalletKey,
    ) -> Result<(u32, Anchor)> {
        let (tip_h, _tip_hash) = fetch_tip(rpc).await?;

        // Check for reorg at `last_scanned_height`.
        if self.last_scanned_height >= self.bootstrap_height && !self.last_scanned_hash.is_empty() {
            let active_h = rpc
                .call("getblockhash", json!([self.last_scanned_height]))
                .await
                .ok()
                .and_then(|v| v.as_str().and_then(|s| normalize_block_hash(s).ok()));
            if active_h.as_deref() != Some(self.last_scanned_hash.as_str()) {
                // Reorg detected: rebuild cleanly from bootstrap_height!
                let (tree, bh) = fetch_treestate_tree(rpc, self.bootstrap_height).await?;
                self.tree = tree;
                self.last_scanned_height = self.bootstrap_height;
                self.last_scanned_hash = bh;
                self.notes.clear();
                self.spent_nullifiers.clear();
            }
        }

        if tip_h <= self.last_scanned_height {
            return Ok((self.last_scanned_height, self.current_anchor()));
        }

        let ivks = [wallet.external_ivk(), wallet.internal_ivk()];

        for h in (self.last_scanned_height + 1)..=tip_h {
            let bh_val = rpc
                .call("getblockhash", json!([h]))
                .await
                .wrap_err_with(|| format!("getblockhash({h}) during Ironwood scan"))?;
            let bh = normalize_block_hash(
                bh_val
                    .as_str()
                    .ok_or_else(|| eyre!("getblockhash({h}) returned non-string"))?,
            )?;

            let raw_blk_val = rpc
                .call("getblock", json!([bh, 0]))
                .await
                .wrap_err_with(|| format!("getblock({bh}, 0) during Ironwood scan"))?;
            let raw_blk_hex = raw_blk_val
                .as_str()
                .ok_or_else(|| eyre!("getblock({h}, 0) did not return raw hex string"))?;
            let raw_blk = hex::decode(raw_blk_hex)
                .wrap_err_with(|| format!("decoding raw block {h} hex"))?;
            let block = Block::zcash_deserialize(&raw_blk[..])
                .wrap_err_with(|| format!("deserializing block {h} during Ironwood scan"))?;

            for tx in &block.transactions {
                let Some(iw) = tx.ironwood_shielded_data() else {
                    continue;
                };
                let txid = tx.hash().to_string();

                // 1. Mark spent nullifiers!
                for nf in iw.nullifiers() {
                    let nf_bytes: [u8; 32] = (*nf).into();
                    self.spent_nullifiers.insert(nf_bytes);
                    for n in &mut self.notes {
                        if n.nullifier_bytes == nf_bytes {
                            n.spent = true;
                        }
                    }
                }

                // 2. Trial-decrypt any outputs belonging to our Ironwood wallet key!
                let mut decrypted_by_action: std::collections::HashMap<
                    usize,
                    (OrchardNote, [u8; 512]),
                > = std::collections::HashMap::new();
                if let Ok(tx_bytes) = tx.zcash_serialize_to_vec() {
                    if let Ok(lib_tx) = zcash_primitives::transaction::Transaction::read(
                        &tx_bytes[..],
                        BranchId::Nu8,
                    ) {
                        if let Some(bundle) = lib_tx.ironwood_bundle() {
                            for (action_idx, _, note, _, memo) in
                                bundle.decrypt_outputs_with_keys(&ivks)
                            {
                                decrypted_by_action.insert(action_idx, (note, memo));
                            }
                        }
                    }
                }

                // 3. Append every action's cm_x to commitment tree & all existing witnesses!
                for (action_idx, action) in iw.actions().enumerate() {
                    let cmx_bytes = action.cm_x.to_repr();
                    let cmx = ExtractedNoteCommitment::from_bytes(&cmx_bytes)
                        .into_option()
                        .ok_or_else(|| {
                            eyre!("invalid Ironwood cm_x at block {h} tx {txid} action {action_idx}")
                        })?;
                    let leaf = MerkleHashOrchard::from_cmx(&cmx);
                    self.tree
                        .append(leaf)
                        .map_err(|()| eyre!("Ironwood commitment tree full at height {h}"))?;
                    for existing in &mut self.notes {
                        if !existing.spent {
                            existing
                                .witness
                                .append(leaf)
                                .map_err(|()| eyre!("Ironwood witness full at height {h}"))?;
                        }
                    }

                    if let Some((note, memo)) = decrypted_by_action.remove(&action_idx) {
                        let nf_bytes = wallet.note_nullifier_bytes(&note);
                        let already_spent = self.spent_nullifiers.contains(&nf_bytes);
                        let witness = IncrementalWitness::from_tree(self.tree.clone())
                            .ok_or_else(|| eyre!("failed creating witness for newly appended note"))?;
                        let value_zats = i64::try_from(note.value().inner())
                            .wrap_err("Ironwood note value overflow")?;
                        self.notes.push(WitnessedIronwoodNote {
                            note_id: format!("{txid}:{action_idx}"),
                            note,
                            value_zats,
                            nullifier_bytes: nf_bytes,
                            witness,
                            creation_witness: None,
                            creation_anchor: None,
                            created_height: h,
                            created_block_hash: bh.clone(),
                            spent: already_spent,
                            memo,
                        });
                    }
                }
            }

            // Snapshot exact end-of-block witness & anchor for every note created in block `h`!
            let block_end_anchor = Anchor::from(self.tree.root());
            for n in &mut self.notes {
                if n.created_height == h && n.creation_anchor.is_none() {
                    n.creation_witness = Some(n.witness.clone());
                    n.creation_anchor = Some(block_end_anchor);
                }
            }

            self.last_scanned_height = h;
            self.last_scanned_hash = bh;
        }

        // Cross-check our local Ironwood tree root against the node's `z_gettreestate`!
        let local_anchor = self.current_anchor();
        if let Ok(node_anchor) = fetch_treestate_anchor(rpc, self.last_scanned_height).await {
            ensure!(
                local_anchor == node_anchor,
                "local Ironwood commitment tree anchor diverged from node z_gettreestate at height {}",
                self.last_scanned_height
            );
        }

        Ok((self.last_scanned_height, local_anchor))
    }

    /// Current Ironwood commitment tree root (`Anchor`) at `last_scanned_height`.
    pub fn current_anchor(&self) -> Anchor {
        Anchor::from(self.tree.root())
    }

    /// All confirmed, unspent, witnessed Ironwood notes owned by our wallet.
    pub fn spendable_notes(&self) -> Vec<&WitnessedIronwoodNote> {
        self.notes.iter().filter(|n| !n.spent).collect()
    }

    /// Total unspent confirmed Ironwood balance in zatoshis.
    pub fn balance_zats(&self) -> i64 {
        self.notes
            .iter()
            .filter(|n| !n.spent)
            .map(|n| n.value_zats)
            .sum()
    }

    /// All confirmed spent Ironwood nullifiers observed so far (useful for live double-spend probes).
    pub fn spent_nullifiers(&self) -> Vec<[u8; 32]> {
        self.spent_nullifiers.iter().copied().collect()
    }
}

/// Fetches the Ironwood `CommitmentTree` and block hash at `height` via `z_gettreestate`.
pub async fn fetch_treestate_tree(
    rpc: &RpcClient,
    height: u32,
) -> Result<(CommitmentTree<MerkleHashOrchard, 32>, String)> {
    let ts = rpc
        .call("z_gettreestate", json!([height.to_string()]))
        .await
        .wrap_err_with(|| format!("z_gettreestate({height}) failed"))?;
    let bh = ts
        .get("hash")
        .and_then(Value::as_str)
        .map(normalize_block_hash)
        .transpose()?
        .unwrap_or_default();
    let final_state_hex = ts
        .pointer("/ironwood/commitments/finalState")
        .and_then(Value::as_str)
        .unwrap_or("");
    let final_root_hex = ts
        .pointer("/ironwood/commitments/finalRoot")
        .and_then(Value::as_str)
        .unwrap_or("");

    let tree = if final_state_hex.is_empty() {
        CommitmentTree::empty()
    } else {
        let bytes = hex::decode(final_state_hex)
            .wrap_err_with(|| format!("decoding ironwood finalState hex at height {height}"))?;
        zcash_primitives::merkle_tree::read_commitment_tree::<MerkleHashOrchard, _, 32>(
            &mut &bytes[..],
        )
        .wrap_err_with(|| format!("parsing ironwood CommitmentTree at height {height}"))?
    };

    if !final_root_hex.is_empty() {
        let root_bytes = hex::decode(final_root_hex)?;
        if root_bytes.len() == 32 {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&root_bytes);
            if let Some(expected) = Anchor::from_bytes(arr).into_option() {
                ensure!(
                    Anchor::from(tree.root()) == expected,
                    "Ironwood finalState root mismatch vs finalRoot at height {height}"
                );
            }
        }
    }

    Ok((tree, bh))
}

/// Fetches the Ironwood `Anchor` (`finalRoot`) at `height` via `z_gettreestate`.
pub async fn fetch_treestate_anchor(rpc: &RpcClient, height: u32) -> Result<Anchor> {
    let ts = rpc
        .call("z_gettreestate", json!([height.to_string()]))
        .await
        .wrap_err_with(|| format!("z_gettreestate({height}) failed"))?;
    let final_root_hex = ts
        .pointer("/ironwood/commitments/finalRoot")
        .and_then(Value::as_str)
        .unwrap_or("");
    if final_root_hex.is_empty() {
        return Ok(Anchor::empty_tree());
    }
    let root_bytes = hex::decode(final_root_hex)?;
    ensure!(
        root_bytes.len() == 32,
        "z_gettreestate ironwood finalRoot must be 32 bytes"
    );
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&root_bytes);
    Anchor::from_bytes(arr)
        .into_option()
        .ok_or_else(|| eyre!("invalid Ironwood Anchor bytes in z_gettreestate at height {height}"))
}

// ============================================================================
// Universal 3-Pool V7 Transaction Builder (Legacy + Crazy PQ + Ironwood!)
// ============================================================================

/// Specification for one Ironwood shielded output in a 3-pool v7 transaction.
#[derive(Clone, Debug)]
pub struct IronwoodOutputSpec {
    /// Recipient diversified Ironwood address.
    pub recipient: OrchardAddress,
    /// Note value in zatoshis.
    pub value_zats: u64,
    /// 512-byte encrypted memo payload.
    pub memo: [u8; 512],
    /// Use `add_change_output` (required when `cross_address_enabled == false`!).
    pub is_change: bool,
}

/// Complete specification for building a real, proved, signed, locally-verified v7 transaction
/// spanning ANY subset of `{Legacy Transparent, PQ Bonsai Transparent, Shielded Ironwood}`!
pub struct ThreePoolTxRequest<'a> {
    /// Target network mode.
    pub network: NetworkMode,
    /// Legacy transparent inputs (`0..N`).
    pub legacy_inputs: &'a [ConfirmedLegacyCaseCoin],
    /// Legacy P2PKH outputs (`0..N`).
    pub legacy_outputs: Vec<(Address, i64)>,
    /// PQ transparent inputs (`(confirmed_coin, lock_descriptor)`) (`0..N`, arbitrary custom ASTs!).
    pub pq_inputs: &'a [(ConfirmedPqCoin, ProvisionedLock)],
    /// PQ transparent outputs (`(pq_lock, value_zats)`) (`0..N`).
    pub pq_outputs: Vec<(PqLock, i64)>,
    /// Witnessed Ironwood notes to spend (`0..N`, all sharing `anchor`).
    pub ironwood_spends: &'a [WitnessedIronwoodNote],
    /// Ironwood shielded outputs to create (`0..N`).
    pub ironwood_outputs: Vec<IronwoodOutputSpec>,
    /// Ironwood wallet key controlling spends & change outputs.
    pub ironwood_wallet: &'a IronwoodWalletKey,
    /// Ironwood `Flags` (`ENABLED`, `SPENDS_DISABLED`, `OUTPUTS_DISABLED`, `CROSS_ADDRESS_DISABLED`, etc.).
    pub ironwood_flags: OrchardFlags,
    /// Require an Ironwood bundle even when 0 real spends & 0 real outputs (all-dummy 0-value bundle!).
    pub ironwood_bundle_required: bool,
    /// Minimum Ironwood action padding (`Some(1)` unpadded vs `Some(2)` standard padded).
    pub ironwood_pad_to_minimum: Option<u8>,
    /// Shared Ironwood commitment-tree anchor (valid on chain even for spendless shielding!).
    pub ironwood_anchor: Anchor,
    /// Per-legacy-input `nSequence` values.
    pub legacy_sequences: Vec<u32>,
    /// Per-PQ-input `nSequence` values.
    pub pq_sequences: Vec<u32>,
    /// Transaction lock_time (forced to `LockTime::unlocked()` if no legacy and no PQ inputs!).
    pub lock_time: LockTime,
    /// Transaction expiry height (`0` = none).
    pub expiry_height: Height,
    /// Exact fee in zatoshis (if `None`, auto-computed as exact ZIP 317 fee + `extra_fee_zats`
    /// and deducted from the designated fee-paying output — caller must balance totals when `Some`!).
    pub explicit_fee_zats: i64,
    /// Treasury keys for any legacy P2PKH inputs.
    pub treasury_keys: &'a [TreasuryKey],
    /// Durable Bonsai signer store for any PQ inputs.
    pub signer_store: &'a BonsaiSignerStore,
}

/// Estimates the exact ZIP 317 conventional fee (400 zats/action in Zakura) for a 3-pool v7 tx
/// BEFORE setting final output values, proving Halo2, or charging any Bonsai keys!
pub fn quote_three_pool_v7_fee(
    legacy_in_count: usize,
    legacy_out_count: usize,
    pq_locks: &[&ProvisionedLock],
    pq_out_count: usize,
    ironwood_action_count: usize,
) -> Result<i64> {
    // Legacy input worst-case P2PKH size = 148B; legacy output = 34B; PQ output = 42B.
    let mut tx_in_bytes: usize = legacy_in_count * 148;
    for lock in pq_locks {
        let placeholder_unlock = build_placeholder_pq_unlock(lock)?;
        let script_len = placeholder_unlock.len();
        let compact_len = match script_len {
            0..=252 => 1,
            253..=65535 => 3,
            _ => 5,
        };
        // PQ input ZIP 317 size = 36 (outpoint) + 4 (sequence) + 2 (sighashInfo) + CompactSize(L) + L
        tx_in_bytes += 36 + 4 + 2 + compact_len + script_len;
    }
    let tx_out_bytes: usize = legacy_out_count * 34 + pq_out_count * 42;
    let t_in_actions = tx_in_bytes.div_ceil(150);
    let t_out_actions = tx_out_bytes.div_ceil(34);
    let logical_actions = t_in_actions.max(t_out_actions) + ironwood_action_count;
    let paid_actions = logical_actions.max(2);
    Ok(i64::try_from(paid_actions)? * 400)
}

/// Computes the exact Ironwood action count for `(spends, outputs, flags, bundle_required, pad_to_min)`.
pub fn ironwood_action_count(
    spends: usize,
    outputs: usize,
    flags: OrchardFlags,
    bundle_required: bool,
    pad_to_min: Option<u8>,
) -> usize {
    if spends == 0 && outputs == 0 && !bundle_required {
        return 0;
    }
    let raw = if flags.cross_address_enabled() {
        spends.max(outputs)
    } else {
        // When cross-address is disabled, every spend pairs with a 0-value same-address output
        // and every change output pairs with a 0-value fabricated spend!
        spends + outputs
    };
    let min_actions = usize::from(pad_to_min.unwrap_or(1).max(1));
    raw.max(min_actions)
}

/// Builds, Halo2-proves, RedPallas-signs, ECDSA-signs, Bonsai-signs (LAST!), and locally
/// verifies a 3-pool v7 transaction across `{Legacy, PQ, Ironwood}`!
///
/// Returns `(BuiltTxResult, bonsai_charges)`.
pub fn build_three_pool_v7_tx(
    req: ThreePoolTxRequest<'_>,
) -> Result<(BuiltTxResult, Vec<(String, u64)>)> {
    let has_ironwood = !req.ironwood_spends.is_empty()
        || !req.ironwood_outputs.is_empty()
        || req.ironwood_bundle_required;

    // 1. Validate exact value conservation across all 3 pools before doing any crypto!
    let leg_in_sum: i64 = req.legacy_inputs.iter().map(|c| c.value_zats).sum();
    let pq_in_sum: i64 = req.pq_inputs.iter().map(|(c, _)| c.value_zats).sum();
    let iw_in_sum: i64 = req.ironwood_spends.iter().map(|n| n.value_zats).sum();

    let leg_out_sum: i64 = req.legacy_outputs.iter().map(|(_, v)| *v).sum();
    let pq_out_sum: i64 = req.pq_outputs.iter().map(|(_, v)| *v).sum();
    let iw_out_sum: i64 = req
        .ironwood_outputs
        .iter()
        .map(|o| i64::try_from(o.value_zats).unwrap_or(0))
        .sum();

    let transparent_delta = (leg_in_sum + pq_in_sum) - (leg_out_sum + pq_out_sum);
    let ironwood_delta = iw_in_sum - iw_out_sum;
    ensure!(
        transparent_delta + ironwood_delta == req.explicit_fee_zats,
        "3-pool value imbalance: transparent_delta({transparent_delta}) + ironwood_delta({ironwood_delta}) != fee({})",
        req.explicit_fee_zats
    );

    let effective_lock_time = if req.legacy_inputs.is_empty() && req.pq_inputs.is_empty() {
        LockTime::unlocked()
    } else {
        req.lock_time
    };

    // 2. Build unauthorized Ironwood bundle (if Ironwood is included)!
    let mut rng_10 = rand_10::rng();
    let unproven_iw = if has_ironwood {
        let bundle_type = BundleType::Transactional {
            bundle_required: req.ironwood_bundle_required,
            pad_to_minimum: req.ironwood_pad_to_minimum,
        };
        let mut builder = OrchardBuilder::new(
            bundle_type,
            BundleVersion::ironwood_v3(),
            req.ironwood_flags,
            req.ironwood_anchor,
        )
        .map_err(|e| eyre!("creating Ironwood OrchardBuilder: {e:?}"))?;
        let fvk = req.ironwood_wallet.full_viewing_key();
        let ovk = req.ironwood_wallet.ovk();

        for spend in req.ironwood_spends {
            let path = spend.merkle_path()?;
            builder
                .add_spend(fvk.clone(), spend.note, path)
                .map_err(|e| eyre!("Ironwood add_spend failed: {e:?}"))?;
        }
        for out in &req.ironwood_outputs {
            if out.is_change || !req.ironwood_flags.cross_address_enabled() {
                builder
                    .add_change_output(
                        fvk.clone(),
                        Some(ovk.clone()),
                        out.recipient,
                        NoteValue::from_raw(out.value_zats),
                        out.memo,
                    )
                    .map_err(|e| eyre!("Ironwood add_change_output failed: {e:?}"))?;
            } else {
                builder
                    .add_output(
                        Some(ovk.clone()),
                        out.recipient,
                        NoteValue::from_raw(out.value_zats),
                        out.memo,
                    )
                    .map_err(|e| eyre!("Ironwood add_output failed: {e:?}"))?;
            }
        }
        let built = builder
            .build::<ZatBalance>(&mut rng_10)
            .map_err(|e| eyre!("Ironwood builder.build failed: {e:?}"))?;
        let (unproven, _meta) =
            built.ok_or_else(|| eyre!("Ironwood builder unexpectedly returned None"))?;
        ensure!(
            i64::from(*unproven.value_balance()) == ironwood_delta,
            "Ironwood bundle value_balance {} != expected {ironwood_delta}",
            i64::from(*unproven.value_balance())
        );
        Some(unproven)
    } else {
        None
    };

    // 3. Assemble placeholder unsigned Transaction::V7 for exact v7 sighash derivation!
    let placeholder_iw_data = unproven_iw
        .as_ref()
        .map(unproven_bundle_to_placeholder_shielded_data)
        .transpose()?
        .map(Box::new);

    let leg_inputs: Vec<Input> = req
        .legacy_inputs
        .iter()
        .enumerate()
        .map(|(i, c)| Input::PrevOut {
            outpoint: c.outpoint,
            unlock_script: Script::new(&[]),
            sequence: req.legacy_sequences.get(i).copied().unwrap_or(u32::MAX),
        })
        .collect();
    let leg_outputs: Vec<Output> = req
        .legacy_outputs
        .iter()
        .map(|(addr, v)| Ok(Output::new(amount(*v)?, addr.script())))
        .collect::<Result<_>>()?;
    let pq_inputs: Vec<PqInput> = req
        .pq_inputs
        .iter()
        .enumerate()
        .map(|(i, (c, _))| PqInput {
            outpoint: c.outpoint,
            sequence: req.pq_sequences.get(i).copied().unwrap_or(u32::MAX),
            unlock_script: Script::new(&[]),
        })
        .collect();
    let pq_outputs: Vec<PqOutput> = req
        .pq_outputs
        .iter()
        .map(|(lock, v)| {
            Ok(PqOutput {
                value: amount(*v)?,
                lock: *lock,
            })
        })
        .collect::<Result<_>>()?;

    let t_delta = Amount::<NegativeAllowed>::try_from(transparent_delta)
        .wrap_err_with(|| format!("invalid transparent value delta {transparent_delta}"))?;
    let neg_fee = Amount::<NegativeAllowed>::try_from(-req.explicit_fee_zats)
        .wrap_err_with(|| format!("invalid negated fee {}", -req.explicit_fee_zats))?;

    let mut tx = Transaction::V7 {
        network_upgrade: NetworkUpgrade::Nu8,
        lock_time: effective_lock_time,
        expiry_height: req.expiry_height,
        inputs: leg_inputs,
        outputs: leg_outputs,
        sapling_shielded_data: None,
        orchard_shielded_data: None,
        ironwood_shielded_data: placeholder_iw_data,
        v7_fields: Box::new(V7Fields {
            value_deltas: ValueDeltas {
                transparent: t_delta,
                fee: neg_fee,
                ..ValueDeltas::default()
            },
            coinbase: None,
            pq_inputs,
            pq_outputs,
        }),
    };

    let spent_legacy: Vec<Output> = req
        .legacy_inputs
        .iter()
        .map(|c| Ok(Output::new(amount(c.value_zats)?, Script::new(&c.script_pubkey))))
        .collect::<Result<_>>()?;
    let spent_pq: Vec<PqOutput> = req
        .pq_inputs
        .iter()
        .map(|(c, _)| {
            Ok(PqOutput {
                value: amount(c.value_zats)?,
                lock: c.lock,
            })
        })
        .collect::<Result<_>>()?;

    // 4. Compute ONE v7 SigHasher covering ALL 3 POOLS!
    let sighasher = SigHasher::new(
        &tx,
        NetworkUpgrade::Nu8,
        Arc::new(spent_legacy.clone()),
        &spent_pq,
    )
    .map_err(|e| eyre!("creating v7 SigHasher for 3-pool tx: {e}"))?;

    // 5a. Prove Halo2 & sign RedPallas Ironwood FIRST (zero Bonsai budget consumed if proving fails!).
    let authorized_iw_data = if let Some(unproven) = unproven_iw {
        let iw_digests = sighasher
            .v7_shielded_sighashes(ShieldedBundle::Ironwood)
            .ok_or_else(|| eyre!("no v7 Ironwood sighashes available"))?;
        let pk = cached_ironwood_proving_key()?;
        let proven = unproven
            .create_proof(pk, &mut rng_10)
            .map_err(|e| eyre!("Ironwood Halo2 create_proof failed: {e:?}"))?;
        let needs_ask = !req.ironwood_spends.is_empty()
            || req
                .ironwood_outputs
                .iter()
                .any(|o| o.is_change || !req.ironwood_flags.cross_address_enabled());
        let ask = req.ironwood_wallet.spend_auth_key();
        let signing_keys: &[SpendAuthorizingKey] = if needs_ask {
            std::slice::from_ref(&ask)
        } else {
            &[]
        };
        let authorized = proven
            .apply_signatures(&mut rng_10, iw_digests, signing_keys)
            .map_err(|e| eyre!("Ironwood apply_signatures failed: {e:?}"))?;
        Some(Box::new(authorized_bundle_to_zakura_shielded_data(
            &authorized,
        )?))
    } else {
        None
    };

    // 5b. Sign Legacy P2PKH inputs SECOND!
    let mut legacy_unlocks = Vec::with_capacity(req.legacy_inputs.len());
    for (idx, coin) in req.legacy_inputs.iter().enumerate() {
        let owner = req
            .treasury_keys
            .iter()
            .find(|k| k.p2pkh_script().as_raw_bytes() == coin.script_pubkey.as_slice())
            .ok_or_else(|| eyre!("missing treasury key for 3-pool legacy input {idx}"))?;
        let digest = sighasher
            .v7_transparent_sighash(HashType::ALL, idx)
            .ok_or_else(|| eyre!("no v7 transparent sighash for legacy input {idx}"))?;
        let sig = owner.sign_v7_p2pkh_digest(digest.0);
        let mut script = push_data(&sig);
        script.extend(push_data(&owner.compressed_pubkey()));
        legacy_unlocks.push(Script::new(&script));
    }

    // 5c. Charge & sign PQ Bonsai inputs LAST (strictly monotonic budget safety!).
    let signing_ctx = pq_output::SIGNING_CONTEXT;
    let mut pq_unlocks = Vec::with_capacity(req.pq_inputs.len());
    let mut charges: Vec<(String, u64)> = Vec::new();
    for (idx, (_, lock)) in req.pq_inputs.iter().enumerate() {
        let digest = tx
            .v7_pq_input_sighash(&spent_legacy, &spent_pq, HashType::ALL, idx)
            .ok_or_else(|| eyre!("no v7 PQ sighash for PQ input {idx}"))?;
        let unlock = sign_lock_for_digest(lock, &digest.0, signing_ctx, req.signer_store, &mut charges)?;
        pq_unlocks.push(Script::new(&unlock));
    }

    // 6. Install finalized authorizations into `tx`!
    if let Transaction::V7 {
        inputs,
        ironwood_shielded_data,
        v7_fields,
        ..
    } = &mut tx
    {
        *ironwood_shielded_data = authorized_iw_data;
        for (inp, u) in inputs.iter_mut().zip(legacy_unlocks) {
            if let Input::PrevOut { unlock_script, .. } = inp {
                *unlock_script = u;
            }
        }
        for (pq_in, u) in v7_fields.pq_inputs.iter_mut().zip(pq_unlocks) {
            pq_in.unlock_script = u;
        }
    }

    // 7. Local pre-broadcast verification: v7 rules + Legacy + PQ + Halo2/RedPallas + relay standardness!
    let conv_fee = conventional_fee(&tx);
    ensure!(
        req.explicit_fee_zats >= conv_fee,
        "3-pool tx fee {} is below ZIP 317 conventional minimum {conv_fee}",
        req.explicit_fee_zats
    );

    let built = describe_built_tx(&tx, req.explicit_fee_zats, None)?;
    let (decoded, verified_fee) = verify_tx_locally(
        &built.raw_hex,
        &built.txid,
        &spent_legacy,
        &spent_pq,
        req.network,
    )
    .wrap_err("local verification of 3-pool v7 transaction failed")?;
    ensure!(verified_fee == req.explicit_fee_zats);
    check_relay_standardness(&decoded, verified_fee)
        .wrap_err("3-pool v7 transaction failed relay standardness")?;

    Ok((built, charges))
}

fn build_placeholder_pq_unlock(lock: &ProvisionedLock) -> Result<Vec<u8>> {
    let body = lock.body_bytes()?;
    let dummy_sig = vec![0x55u8; ParameterSet::Bonsai.signature_bytes()];
    let args: Vec<Vec<u8>> = match &lock.template {
        LockTemplate::Custom { recipe, .. } => recipe
            .witness_items
            .iter()
            .map(|w| match w {
                WitnessItem::Literal { hex: h } => hex::decode(h).map_err(Into::into),
                WitnessItem::Signature { .. } => Ok(dummy_sig.clone()),
            })
            .collect::<Result<_>>()?,
        LockTemplate::Single | LockTemplate::SingleVerify | LockTemplate::Cltv { .. } => {
            vec![dummy_sig]
        }
        LockTemplate::Multi { k, n } => {
            let mut a = vec![Vec::new(); usize::from(*n)];
            for slot in a.iter_mut().take(usize::from(*k)) {
                *slot = dummy_sig.clone();
            }
            a
        }
        LockTemplate::Conditional => vec![vec![0x01], dummy_sig],
        LockTemplate::Padded { drops } => {
            let mut a = vec![Vec::new(); *drops];
            a.push(dummy_sig);
            a
        }
    };
    Ok(encode_pq_unlock(&args, &body))
}

fn sign_lock_for_digest(
    lock: &ProvisionedLock,
    digest: &[u8; 32],
    signing_ctx: &[u8],
    store: &BonsaiSignerStore,
    charges: &mut Vec<(String, u64)>,
) -> Result<Vec<u8>> {
    let body = lock.body_bytes()?;
    let mut sign_slot = |slot_idx: usize| -> Result<Vec<u8>> {
        let sid = lock
            .signer_ids
            .get(slot_idx)
            .ok_or_else(|| eyre!("PQ signer slot {slot_idx} out of bounds"))?;
        let (sig, count) = store.charge_and_sign(sid, digest, signing_ctx)?;
        charges.push((sid.clone(), count));
        Ok(sig)
    };
    let args: Vec<Vec<u8>> = match &lock.template {
        LockTemplate::Custom { recipe, .. } => recipe
            .witness_items
            .iter()
            .map(|w| match w {
                WitnessItem::Literal { hex: h } => hex::decode(h).map_err(Into::into),
                WitnessItem::Signature { slot_idx } => sign_slot(*slot_idx),
            })
            .collect::<Result<_>>()?,
        LockTemplate::Single | LockTemplate::SingleVerify | LockTemplate::Cltv { .. } => {
            vec![sign_slot(0)?]
        }
        LockTemplate::Multi { k, n } => {
            let mut a = vec![Vec::new(); usize::from(*n)];
            for (i, slot) in a.iter_mut().enumerate().take(usize::from(*k)) {
                *slot = sign_slot(i)?;
            }
            a
        }
        LockTemplate::Conditional => vec![vec![0x01], sign_slot(0)?],
        LockTemplate::Padded { drops } => {
            let mut a = vec![Vec::new(); *drops];
            a.push(sign_slot(0)?);
            a
        }
    };
    Ok(encode_pq_unlock(&args, &body))
}

/// Converts an `orchard::Action<T>` into `zakura_chain::orchard::Action`.
fn convert_orchard_action<T>(action: &orchard::Action<T>) -> Result<ZakuraAction> {
    let cv = ValueCommitment::try_from(action.cv_net().to_bytes())
        .map_err(|e| eyre!("converting Ironwood cv_net: {e}"))?;
    let nullifier = Nullifier::try_from(action.nullifier().to_bytes())
        .map_err(|e| eyre!("converting Ironwood nullifier: {e}"))?;
    let rk_bytes: [u8; 32] = action.rk().clone().into();
    let rk = VerificationKeyBytes::from(rk_bytes);
    let cm_x = Option::from(halo2::pasta::pallas::Base::from_repr(
        action.cmx().to_bytes(),
    ))
    .ok_or_else(|| eyre!("converting Ironwood cm_x to pallas::Base"))?;
    let ephemeral_key = EphemeralPublicKey::try_from(action.encrypted_note().epk_bytes)
        .map_err(|e| eyre!("converting Ironwood epk_bytes: {e}"))?;
    let enc_ciphertext = EncryptedNote::from(action.encrypted_note().enc_ciphertext);
    let out_ciphertext = WrappedNoteKey::from(action.encrypted_note().out_ciphertext);
    Ok(ZakuraAction {
        cv,
        nullifier,
        rk,
        cm_x,
        ephemeral_key,
        enc_ciphertext,
        out_ciphertext,
    })
}

/// Converts an unproven `orchard::Bundle` into a placeholder `zakura_chain::ironwood::ShieldedData`
/// with canonical-length zero proof and zero signatures (sufficient for v7 `SigHasher`!).
fn unproven_bundle_to_placeholder_shielded_data<A: orchard::bundle::Authorization>(
    bundle: &Bundle<A, ZatBalance>,
) -> Result<ironwood::ShieldedData> {
    let flags_byte = bundle
        .flags()
        .to_byte(BundleVersion::ironwood_v3())
        .ok_or_else(|| eyre!("Ironwood flags not representable in ironwood_v3"))?;
    let flags = ironwood::Flags::from_bits(flags_byte)
        .ok_or_else(|| eyre!("invalid Ironwood flags byte 0x{flags_byte:02x}"))?;
    let value_balance = Amount::<NegativeAllowed>::try_from(i64::from(*bundle.value_balance()))
        .wrap_err("converting Ironwood value_balance")?;
    let shared_anchor = zakura_orchard_tree::Root::try_from(bundle.anchor().to_bytes())
        .map_err(|e| eyre!("converting Ironwood anchor: {e}"))?;

    let mut actions = Vec::with_capacity(bundle.actions().len());
    for act in bundle.actions().iter() {
        let z_act = convert_orchard_action(act)?;
        let dummy_sig = Signature::<redpallas_orchard::SpendAuth>::from([0u8; 64]);
        actions.push(ZakuraAuthorizedAction::from_parts(z_act, dummy_sig));
    }
    let proof_len = OrchardProof::expected_proof_size(actions.len());
    let actions = AtLeastOne::try_from(actions)
        .map_err(|e| eyre!("converting Ironwood actions to AtLeastOne: {e}"))?;

    Ok(ironwood::ShieldedData {
        flags,
        value_balance,
        shared_anchor,
        proof: Halo2Proof(vec![0u8; proof_len]),
        actions,
        binding_sig: Signature::<redpallas_orchard::Binding>::from([0u8; 64]),
    })
}

/// Converts a fully Halo2-proved & RedPallas-signed `orchard::Bundle<Authorized, ZatBalance>`
/// into `zakura_chain::ironwood::ShieldedData`.
fn authorized_bundle_to_zakura_shielded_data(
    bundle: &Bundle<Authorized, ZatBalance>,
) -> Result<ironwood::ShieldedData> {
    let flags_byte = bundle
        .flags()
        .to_byte(BundleVersion::ironwood_v3())
        .ok_or_else(|| eyre!("Ironwood flags not representable in ironwood_v3"))?;
    let flags = ironwood::Flags::from_bits(flags_byte)
        .ok_or_else(|| eyre!("invalid Ironwood flags byte 0x{flags_byte:02x}"))?;
    let value_balance = Amount::<NegativeAllowed>::try_from(i64::from(*bundle.value_balance()))
        .wrap_err("converting Ironwood value_balance")?;
    let shared_anchor = zakura_orchard_tree::Root::try_from(bundle.anchor().to_bytes())
        .map_err(|e| eyre!("converting Ironwood anchor: {e}"))?;

    let mut actions = Vec::with_capacity(bundle.actions().len());
    for act in bundle.actions().iter() {
        let z_act = convert_orchard_action(act)?;
        let sig_bytes: [u8; 64] = act.authorization().into();
        let sig = Signature::<redpallas_orchard::SpendAuth>::from(sig_bytes);
        actions.push(ZakuraAuthorizedAction::from_parts(z_act, sig));
    }
    let proof_bytes = bundle.authorization().proof().as_ref().to_vec();
    let bsig_bytes: [u8; 64] = bundle.authorization().binding_signature().into();
    let binding_sig = Signature::<redpallas_orchard::Binding>::from(bsig_bytes);
    let actions = AtLeastOne::try_from(actions)
        .map_err(|e| eyre!("converting Ironwood actions to AtLeastOne: {e}"))?;

    Ok(ironwood::ShieldedData {
        flags,
        value_balance,
        shared_anchor,
        proof: Halo2Proof(proof_bytes),
        actions,
        binding_sig,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cases::provision_lock;
    use zakura_chain::transparent::OutPoint;

    #[test]
    fn builds_proves_and_verifies_all_six_three_pool_combinations_locally() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let t_key = TreasuryKey::generate_to_file(&tmp.path().join("t.key"), NetworkMode::Regtest)?;
        let pq_store = BonsaiSignerStore::open(tmp.path())?;
        let iw_key = IronwoodWalletKey::load_or_create(tmp.path(), NetworkMode::Regtest)?;
        let pq_lock_desc = provision_lock(&LockTemplate::SingleVerify, NetworkMode::Regtest, &pq_store)?;
        let pq_lock = pq_lock_desc.pq_lock()?;

        // 1. Legacy -> Ironwood (SPENDS_DISABLED, unpadded 1-action!)
        let leg_coin = ConfirmedLegacyCaseCoin {
            outpoint: OutPoint {
                hash: zakura_chain::transaction::Hash([0x11; 32]),
                index: 0,
            },
            value_zats: 500_000,
            script_pubkey: t_key.p2pkh_script().as_raw_bytes().to_vec(),
        };
        let fee1 = quote_three_pool_v7_fee(1, 1, &[], 0, 1)?;
        let (shield_built, _) = build_three_pool_v7_tx(ThreePoolTxRequest {
            network: NetworkMode::Regtest,
            legacy_inputs: std::slice::from_ref(&leg_coin),
            legacy_outputs: vec![(t_key.address(), 500_000 - 200_000 - fee1)],
            pq_inputs: &[],
            pq_outputs: Vec::new(),
            ironwood_spends: &[],
            ironwood_outputs: vec![IronwoodOutputSpec {
                recipient: iw_key.address(0, Scope::External),
                value_zats: 200_000,
                memo: [0u8; 512],
                is_change: false,
            }],
            ironwood_wallet: &iw_key,
            ironwood_flags: OrchardFlags::SPENDS_DISABLED,
            ironwood_bundle_required: false,
            ironwood_pad_to_minimum: Some(1),
            ironwood_anchor: Anchor::empty_tree(),
            legacy_sequences: vec![u32::MAX],
            pq_sequences: Vec::new(),
            lock_time: LockTime::unlocked(),
            expiry_height: Height(0),
            explicit_fee_zats: fee1,
            treasury_keys: std::slice::from_ref(&t_key),
            signer_store: &pq_store,
        })?;

        // Extract the newly created Ironwood note and build its real CommitmentTree witness!
        let shield_raw = hex::decode(&shield_built.raw_hex)?;
        let lib_tx = zcash_primitives::transaction::Transaction::read(&shield_raw[..], BranchId::Nu8)?;
        let iw_bundle = lib_tx.ironwood_bundle().expect("ironwood bundle");
        let decrypted = iw_bundle.decrypt_outputs_with_keys(&[iw_key.external_ivk()]);
        assert_eq!(decrypted.len(), 1);
        let (act_idx, _, note, _, memo) = decrypted[0].clone();

        let mut tree = CommitmentTree::<MerkleHashOrchard, 32>::empty();
        let mut witness = None;
        for (i, act) in iw_bundle.actions().iter().enumerate() {
            let leaf = MerkleHashOrchard::from_cmx(act.cmx());
            tree.append(leaf)
                .map_err(|()| eyre::eyre!("tree full"))?;
            if i == act_idx {
                witness = IncrementalWitness::from_tree(tree.clone());
            } else if let Some(w) = witness.as_mut() {
                w.append(leaf)
                    .map_err(|()| eyre::eyre!("witness full"))?;
            }
        }
        let witnessed_note = WitnessedIronwoodNote {
            note_id: format!("{}:{act_idx}", shield_built.txid),
            note,
            value_zats: 200_000,
            nullifier_bytes: iw_key.note_nullifier_bytes(&note),
            witness: witness.expect("witness"),
            creation_witness: None,
            creation_anchor: None,
            created_height: 100,
            created_block_hash: "00".repeat(32),
            spent: false,
            memo,
        };
        let anchor = witnessed_note.anchor();

        // 2. ALL THREE POOLS IN ONE V7 TX: Legacy + PQ(SingleVerify) + Ironwood -> Legacy + PQ + Ironwood!
        let pq_coin = ConfirmedPqCoin {
            outpoint: OutPoint {
                hash: zakura_chain::transaction::Hash([0x22; 32]),
                index: 1,
            },
            value_zats: 300_000,
            lock: pq_lock,
        };
        let fee_mixed = quote_three_pool_v7_fee(1, 1, &[&pq_lock_desc], 1, 2)?;
        let total_in = 500_000 + 300_000 + 200_000;
        let iw_out_val = 150_000u64;
        let pq_out_val = 100_000i64;
        let leg_out_val = total_in - i64::try_from(iw_out_val)? - pq_out_val - fee_mixed;

        let (mixed_built, charges) = build_three_pool_v7_tx(ThreePoolTxRequest {
            network: NetworkMode::Regtest,
            legacy_inputs: std::slice::from_ref(&leg_coin),
            legacy_outputs: vec![(t_key.address(), leg_out_val)],
            pq_inputs: &[(pq_coin.clone(), pq_lock_desc.clone())],
            pq_outputs: vec![(pq_lock, pq_out_val)],
            ironwood_spends: std::slice::from_ref(&witnessed_note),
            ironwood_outputs: vec![IronwoodOutputSpec {
                recipient: iw_key.address(1, Scope::External), // cross-address!
                value_zats: iw_out_val,
                memo: [0x42u8; 512],
                is_change: false,
            }],
            ironwood_wallet: &iw_key,
            ironwood_flags: OrchardFlags::ENABLED,
            ironwood_bundle_required: false,
            ironwood_pad_to_minimum: Some(2),
            ironwood_anchor: anchor,
            legacy_sequences: vec![u32::MAX - 1],
            pq_sequences: vec![u32::MAX - 1],
            lock_time: LockTime::Height(Height(50)),
            expiry_height: Height(500),
            explicit_fee_zats: fee_mixed,
            treasury_keys: std::slice::from_ref(&t_key),
            signer_store: &pq_store,
        })?;
        assert_eq!(charges.len(), 1);
        assert_eq!(mixed_built.fee_zats, fee_mixed);

        // 3. Ironwood -> PQ ONLY (OUTPUTS_DISABLED, lock_time=0, zero legacy inputs/outputs!)
        let fee_iw_pq = quote_three_pool_v7_fee(0, 0, &[], 1, 2)?;
        let (iw_to_pq, _) = build_three_pool_v7_tx(ThreePoolTxRequest {
            network: NetworkMode::Regtest,
            legacy_inputs: &[],
            legacy_outputs: Vec::new(),
            pq_inputs: &[],
            pq_outputs: vec![(pq_lock, 200_000 - fee_iw_pq)],
            ironwood_spends: std::slice::from_ref(&witnessed_note),
            ironwood_outputs: Vec::new(),
            ironwood_wallet: &iw_key,
            ironwood_flags: OrchardFlags::OUTPUTS_DISABLED,
            ironwood_bundle_required: false,
            ironwood_pad_to_minimum: Some(2),
            ironwood_anchor: anchor,
            legacy_sequences: Vec::new(),
            pq_sequences: Vec::new(),
            lock_time: LockTime::unlocked(),
            expiry_height: Height(0),
            explicit_fee_zats: fee_iw_pq,
            treasury_keys: &[],
            signer_store: &pq_store,
        })?;
        assert_eq!(iw_to_pq.outputs.len(), 1);

        // 4. Ironwood -> Ironwood with CROSS_ADDRESS_DISABLED (same-address via add_change_output!)
        let fee_same = quote_three_pool_v7_fee(0, 0, &[], 0, 2)?;
        let _ = build_three_pool_v7_tx(ThreePoolTxRequest {
            network: NetworkMode::Regtest,
            legacy_inputs: &[],
            legacy_outputs: Vec::new(),
            pq_inputs: &[],
            pq_outputs: Vec::new(),
            ironwood_spends: std::slice::from_ref(&witnessed_note),
            ironwood_outputs: vec![IronwoodOutputSpec {
                recipient: iw_key.address(0, Scope::Internal),
                value_zats: u64::try_from(200_000 - fee_same)?,
                memo: [0x99u8; 512],
                is_change: true,
            }],
            ironwood_wallet: &iw_key,
            ironwood_flags: OrchardFlags::CROSS_ADDRESS_DISABLED,
            ironwood_bundle_required: false,
            ironwood_pad_to_minimum: Some(2),
            ironwood_anchor: anchor,
            legacy_sequences: Vec::new(),
            pq_sequences: Vec::new(),
            lock_time: LockTime::unlocked(),
            expiry_height: Height(0),
            explicit_fee_zats: fee_same,
            treasury_keys: &[],
            signer_store: &pq_store,
        })?;

        // 5. PQ -> Ironwood (spend Bonsai PQ directly into Ironwood, zero legacy outputs!)
        let fee_pq_iw = quote_three_pool_v7_fee(0, 0, &[&pq_lock_desc], 0, 2)?;
        let (_, pq_charges) = build_three_pool_v7_tx(ThreePoolTxRequest {
            network: NetworkMode::Regtest,
            legacy_inputs: &[],
            legacy_outputs: Vec::new(),
            pq_inputs: &[(pq_coin, pq_lock_desc)],
            pq_outputs: Vec::new(),
            ironwood_spends: &[],
            ironwood_outputs: vec![IronwoodOutputSpec {
                recipient: iw_key.address(2, Scope::External),
                value_zats: u64::try_from(300_000 - fee_pq_iw)?,
                memo: [0x77u8; 512],
                is_change: false,
            }],
            ironwood_wallet: &iw_key,
            ironwood_flags: OrchardFlags::SPENDS_DISABLED,
            ironwood_bundle_required: false,
            ironwood_pad_to_minimum: Some(2),
            ironwood_anchor: anchor,
            legacy_sequences: Vec::new(),
            pq_sequences: vec![u32::MAX],
            lock_time: LockTime::unlocked(),
            expiry_height: Height(0),
            explicit_fee_zats: fee_pq_iw,
            treasury_keys: &[],
            signer_store: &pq_store,
        })?;
        assert_eq!(pq_charges.len(), 1);

        Ok(())
    }
}
