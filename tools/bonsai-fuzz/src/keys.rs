//! Treasury secp256k1 key files and private per-case Bonsai signer storage.
//!
//! Treasury keys follow the v1 JSON contract:
//! - `version`: integer `1`
//! - `network`: `"testnet"` (or `"regtest"` in private Regtest regression runs)
//! - `kind`: `"p2pkh-secp256k1-compressed"`
//! - `secret_hex`: 64 hexadecimal digits for the 32-byte big-endian scalar
//!
//! Secret bytes are zeroized on drop and never printed or included in errors.

use std::{
    collections::{HashMap, HashSet},
    fs::{self, File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

use eyre::{ensure, eyre, Result, WrapErr};
use rand_core::{OsRng, RngCore};
use ripemd::{Digest as _, Ripemd160};
use secp256k1::{Message, PublicKey, SecretKey};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zakura_chain::transparent::{Address, Script};
use zcash_transparent::pq::bonsai::{self, KeyMode};
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::NetworkMode;

/// Treasury key file format version.
pub const TREASURY_KEY_VERSION: u32 = 1;

/// Treasury key file kind identifier.
pub const TREASURY_KEY_KIND: &str = "p2pkh-secp256k1-compressed";

/// Signing budget for a regular-mode Bonsai key (`2^21` signatures per ZIP 274).
pub const BONSAI_REGULAR_SIGNING_BUDGET: u64 = 1 << 21;

/// Raw on-disk v1 treasury key JSON representation.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TreasuryKeyFileJson {
    version: u32,
    network: String,
    kind: String,
    secret_hex: String,
}

impl Drop for TreasuryKeyFileJson {
    fn drop(&mut self) {
        self.secret_hex.zeroize();
    }
}

/// A validated treasury secp256k1 key owner.
#[derive(Clone)]
pub struct TreasuryKey {
    network: NetworkMode,
    secret_bytes: SecretBytes32,
    secret_key: SecretKey,
    public_key: PublicKey,
    address: Address,
    p2pkh_script: Script,
    source_path: Option<PathBuf>,
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
struct SecretBytes32([u8; 32]);

impl std::fmt::Debug for TreasuryKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TreasuryKey")
            .field("network", &self.network)
            .field("address", &self.address.to_string())
            .field("pubkey_hex", &self.compressed_pubkey_hex())
            .finish()
    }
}

impl TreasuryKey {
    /// Generates a new treasury key using the OS RNG for `network`.
    pub fn generate(network: NetworkMode) -> Result<Self> {
        let mut raw = [0u8; 32];
        loop {
            OsRng
                .try_fill_bytes(&mut raw)
                .map_err(|_| eyre!("OS RNG failed while generating treasury key"))?;
            if let Ok(secret_key) = SecretKey::from_secret_bytes(raw) {
                let res = Self::from_secret_key(network, raw, secret_key, None);
                raw.zeroize();
                return Ok(res);
            }
            raw.zeroize();
        }
    }

    fn from_secret_key(
        network: NetworkMode,
        raw: [u8; 32],
        secret_key: SecretKey,
        source_path: Option<PathBuf>,
    ) -> Self {
        let public_key = PublicKey::from_secret_key(&secret_key);
        let sha = Sha256::digest(public_key.serialize());
        let pkh_bytes = Ripemd160::digest(sha);
        let mut pkh = [0u8; 20];
        pkh.copy_from_slice(&pkh_bytes);
        let address = Address::from_pub_key_hash(network.network_kind(), pkh);
        let p2pkh_script = address.script();
        Self {
            network,
            secret_bytes: SecretBytes32(raw),
            secret_key,
            public_key,
            address,
            p2pkh_script,
            source_path,
        }
    }

    /// Exclusive-creates `path` at mode `0600`, writes the v1 JSON key file, fsyncs it,
    /// and returns the key. Preserves any preexisting file and deletes partial files on failure.
    pub fn generate_to_file(path: &Path, network: NetworkMode) -> Result<Self> {
        let key = Self::generate(network)?;
        key.write_exclusive(path)?;
        Ok(Self {
            source_path: Some(path.to_path_buf()),
            ..key
        })
    }

    /// Writes this key exclusively to `path` at mode `0600`. Refuses existing paths and
    /// cleans up a newly created partial file on write/sync failure.
    pub fn write_exclusive(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).wrap_err_with(|| {
                    format!("creating parent directory for {}", path.display())
                })?;
            }
        }

        let payload = TreasuryKeyFileJson {
            version: TREASURY_KEY_VERSION,
            network: self.network.as_str().to_string(),
            kind: TREASURY_KEY_KIND.to_string(),
            secret_hex: hex::encode(self.secret_bytes.0),
        };
        let mut json_bytes = serde_json::to_string_pretty(&payload)
            .map_err(|_| eyre!("serializing treasury key JSON"))?;
        json_bytes.push('\n');

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);

        // Open exclusively: if the file already exists, this returns AlreadyExists
        // without touching the existing file.
        let mut file = opts.open(path).map_err(|e| {
            json_bytes.zeroize();
            eyre!(
                "refusing to overwrite or unable to create key file {}: {e}",
                path.display()
            )
        })?;

        let write_result = (|| -> std::io::Result<()> {
            #[cfg(unix)]
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
            file.write_all(json_bytes.as_bytes())?;
            file.sync_all()?;
            Ok(())
        })();
        json_bytes.zeroize();
        drop(file);

        if let Err(err) = write_result {
            let _ = fs::remove_file(path);
            return Err(eyre!("writing treasury key file {}: {err}", path.display()));
        }

        // Best-effort parent directory sync for durability (use `.` for bare relative filenames).
        let sync_dir = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        if let Ok(dir) = File::open(sync_dir) {
            let _ = dir.sync_all();
        }

        Ok(())
    }

    /// Loads and validates a v1 treasury key file. Rejects invalid JSON, unknown fields,
    /// unknown versions, unsupported kinds, invalid scalars, and network mismatches
    /// WITHOUT echoing any file contents.
    pub fn load_from_file(path: &Path, expected_network: Option<NetworkMode>) -> Result<Self> {
        let mut contents = fs::read_to_string(path)
            .map_err(|e| eyre!("reading treasury key file {}: {e}", path.display()))?;
        let parsed: TreasuryKeyFileJson = serde_json::from_str(&contents).map_err(|_| {
            contents.zeroize();
            eyre!(
                "invalid treasury key file {}: expected v1 JSON with exactly version, network, kind, and secret_hex",
                path.display()
            )
        })?;
        contents.zeroize();

        if parsed.version != TREASURY_KEY_VERSION {
            return Err(eyre!(
                "unsupported treasury key version {} in {} (expected {TREASURY_KEY_VERSION})",
                parsed.version,
                path.display()
            ));
        }

        let network: NetworkMode = parsed.network.parse().map_err(|_| {
            eyre!(
                "unsupported network in treasury key file {} (expected testnet or regtest)",
                path.display()
            )
        })?;
        if let Some(expected) = expected_network {
            if network != expected {
                return Err(eyre!(
                    "network mismatch in treasury key file {}: key is for {network}, expected {expected}",
                    path.display()
                ));
            }
        }

        if parsed.kind != TREASURY_KEY_KIND {
            return Err(eyre!(
                "unsupported treasury key kind in {} (expected {TREASURY_KEY_KIND})",
                path.display()
            ));
        }

        if parsed.secret_hex.len() != 64
            || !parsed.secret_hex.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(eyre!(
                "invalid secret_hex format in treasury key file {}: expected 64 hexadecimal digits",
                path.display()
            ));
        }

        let mut raw = [0u8; 32];
        if hex::decode_to_slice(&parsed.secret_hex, &mut raw).is_err() {
            raw.zeroize();
            return Err(eyre!(
                "invalid secret_hex encoding in treasury key file {}",
                path.display()
            ));
        }

        let secret_key = match SecretKey::from_secret_bytes(raw) {
            Ok(sk) => sk,
            Err(_) => {
                raw.zeroize();
                return Err(eyre!(
                    "invalid secp256k1 scalar in treasury key file {}",
                    path.display()
                ));
            }
        };

        let key = Self::from_secret_key(network, raw, secret_key, Some(path.to_path_buf()));
        raw.zeroize();
        Ok(key)
    }

    /// Network this key belongs to.
    pub fn network(&self) -> NetworkMode {
        self.network
    }

    /// Compressed 33-byte secp256k1 public key.
    pub fn compressed_pubkey(&self) -> [u8; 33] {
        self.public_key.serialize()
    }

    /// Lowercase hex encoding of the 33-byte compressed public key.
    pub fn compressed_pubkey_hex(&self) -> String {
        hex::encode(self.compressed_pubkey())
    }

    /// Transparent P2PKH address derived from this key.
    pub fn address(&self) -> Address {
        self.address
    }

    /// String form of the transparent P2PKH address.
    pub fn address_string(&self) -> String {
        self.address.to_string()
    }

    /// Standard P2PKH locking script for this key.
    pub fn p2pkh_script(&self) -> &Script {
        &self.p2pkh_script
    }

    /// Optional source file path (internal only; never emitted in public payment requests).
    pub fn source_path(&self) -> Option<&Path> {
        self.source_path.as_deref()
    }

    /// Signs a 32-byte v7 transparent sighash digest with ECDSA, returning DER + `SIGHASH_ALL (0x01)`.
    pub fn sign_v7_p2pkh_digest(&self, digest: [u8; 32]) -> Vec<u8> {
        let mut sig = secp256k1::ecdsa::sign(Message::from_digest(digest), &self.secret_key)
            .serialize_der()
            .to_vec();
        sig.push(0x01); // SIGHASH_ALL
        sig
    }
}

/// Public summary of a loaded treasury owner (safe for stdout/JSON).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerInfo {
    /// Transparent P2PKH address.
    pub address: String,
    /// 33-byte compressed secp256k1 public key hex.
    pub pubkey_hex: String,
    /// Network identifier (`testnet` or `regtest`).
    pub network: NetworkMode,
}

impl From<&TreasuryKey> for OwnerInfo {
    fn from(key: &TreasuryKey) -> Self {
        Self {
            address: key.address_string(),
            pubkey_hex: key.compressed_pubkey_hex(),
            network: key.network(),
        }
    }
}

/// Loads one or more treasury key files, deduplicating aliases by compressed public key
/// while preserving first occurrence.
pub fn load_treasury_keys(
    paths: &[PathBuf],
    expected_network: Option<NetworkMode>,
) -> Result<Vec<TreasuryKey>> {
    ensure!(!paths.is_empty(), "at least one --key-file must be supplied");
    let mut seen_pubkeys: HashSet<[u8; 33]> = HashSet::new();
    let mut keys = Vec::new();
    let mut inferred_network = expected_network;

    for path in paths {
        let key = TreasuryKey::load_from_file(path, inferred_network)?;
        if inferred_network.is_none() {
            inferred_network = Some(key.network());
        }
        if seen_pubkeys.insert(key.compressed_pubkey()) {
            keys.push(key);
        }
    }
    Ok(keys)
}

/// On-disk private Bonsai signer material (persisted at mode `0600` under `<state>/private/signers/`).
#[derive(Serialize, Deserialize)]
struct PrivateBonsaiSignerJson {
    version: u32,
    signer_id: String,
    mode: String,
    seed_hex: String,
    public_key_hex: String,
    signatures_issued: u64,
    budget_limit: u64,
}

impl Drop for PrivateBonsaiSignerJson {
    fn drop(&mut self) {
        self.seed_hex.zeroize();
    }
}

/// Public metadata for a stored Bonsai signer (safe to store in the run journal).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BonsaiSignerRef {
    /// Opaque signer identifier referencing `<state>/private/signers/<signer_id>.json`.
    pub signer_id: String,
    /// 40-byte Bonsai public key hex.
    pub public_key_hex: String,
    /// Durable monotonic signature counter.
    pub signatures_issued: u64,
    /// Maximum signatures permitted for this key.
    pub budget_limit: u64,
}

/// Private filesystem store for per-case, per-slot Bonsai signing keys.
///
/// The run journal references signers only by opaque `signer_id` and stores no secret bytes.
#[derive(Clone)]
pub struct BonsaiSignerStore {
    signers_dir: PathBuf,
    /// In-memory cache of expanded `SigningKey` top-trees (still zeroized on drop).
    /// Every signing operation still persists the incremented counter durably to disk first.
    key_cache: Arc<Mutex<HashMap<String, bonsai::SigningKey>>>,
}

impl std::fmt::Debug for BonsaiSignerStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BonsaiSignerStore")
            .field("signers_dir", &self.signers_dir)
            .finish()
    }
}

impl BonsaiSignerStore {
    /// Creates or opens the private signer directory under `state_dir/private/signers`
    /// with mode `0700`.
    pub fn open(state_dir: &Path) -> Result<Self> {
        let private_dir = state_dir.join("private");
        let signers_dir = private_dir.join("signers");
        create_private_dir(&private_dir)?;
        create_private_dir(&signers_dir)?;
        Ok(Self {
            signers_dir,
            key_cache: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    fn signer_path(&self, signer_id: &str) -> Result<PathBuf> {
        ensure!(
            !signer_id.is_empty()
                && signer_id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
            "invalid signer_id {signer_id:?}"
        );
        Ok(self.signers_dir.join(format!("{signer_id}.json")))
    }

    /// Generates a fresh Bonsai key from OS RNG (`SEED_BYTES = 60` bytes: 40B secret + 20B
    /// public seed), persists it durably at mode `0600`, and returns its public reference.
    pub fn generate_signer(&self) -> Result<BonsaiSignerRef> {
        let mut id_bytes = [0u8; 16];
        OsRng
            .try_fill_bytes(&mut id_bytes)
            .map_err(|_| eyre!("OS RNG failed generating signer ID"))?;
        let signer_id = format!("bs-{}", hex::encode(id_bytes));

        let mut seed = [0u8; bonsai::SEED_BYTES];
        OsRng
            .try_fill_bytes(&mut seed)
            .map_err(|_| eyre!("OS RNG failed generating Bonsai key seed"))?;

        let signing_key = bonsai::SigningKey::from_seed(KeyMode::Regular, &seed);
        let public_key_hex = hex::encode(signing_key.public_key());

        let record = PrivateBonsaiSignerJson {
            version: 1,
            signer_id: signer_id.clone(),
            mode: "regular".to_string(),
            seed_hex: hex::encode(seed),
            public_key_hex: public_key_hex.clone(),
            signatures_issued: 0,
            budget_limit: BONSAI_REGULAR_SIGNING_BUDGET,
        };
        seed.zeroize();

        let path = self.signer_path(&signer_id)?;
        write_private_json_atomic(&path, &record, true)?;

        if let Ok(mut cache) = self.key_cache.lock() {
            cache.insert(signer_id.clone(), signing_key);
        }

        Ok(BonsaiSignerRef {
            signer_id,
            public_key_hex,
            signatures_issued: 0,
            budget_limit: BONSAI_REGULAR_SIGNING_BUDGET,
        })
    }

    /// Reads the public key bytes for an existing `signer_id`.
    pub fn public_key(&self, signer_id: &str) -> Result<Vec<u8>> {
        let record = self.load_record(signer_id)?;
        let pk = hex::decode(&record.public_key_hex)
            .map_err(|_| eyre!("corrupt public_key_hex for signer {signer_id}"))?;
        ensure!(
            pk.len() == bonsai::PUBLIC_KEY_BYTES,
            "unexpected Bonsai public key length {} for signer {signer_id}",
            pk.len()
        );
        Ok(pk)
    }

    /// Reads the durable signature count for `signer_id`.
    pub fn signatures_issued(&self, signer_id: &str) -> Result<u64> {
        Ok(self.load_record(signer_id)?.signatures_issued)
    }

    /// Durably increments and persists the signer's signature counter BEFORE producing or
    /// returning signature bytes, enforcing the Bonsai signing budget monotonically.
    pub fn charge_and_sign(
        &self,
        signer_id: &str,
        message: &[u8],
        context: &[u8],
    ) -> Result<(Vec<u8>, u64)> {
        let mut record = self.load_record(signer_id)?;
        ensure!(
            record.signatures_issued < record.budget_limit,
            "Bonsai signer {signer_id} exhausted signing budget ({}/{})",
            record.signatures_issued,
            record.budget_limit
        );

        let mut seed = [0u8; bonsai::SEED_BYTES];
        if hex::decode_to_slice(&record.seed_hex, &mut seed).is_err() {
            seed.zeroize();
            return Err(eyre!("corrupt seed in signer {signer_id}"));
        }

        // Charge signing usage durably BEFORE producing/releasing signature bytes.
        record.signatures_issued = record
            .signatures_issued
            .checked_add(1)
            .ok_or_else(|| eyre!("signature counter overflow for signer {signer_id}"))?;
        let charged_count = record.signatures_issued;
        let path = self.signer_path(signer_id)?;
        write_private_json_atomic(&path, &record, false)?;

        let signature = if let Ok(mut cache) = self.key_cache.lock() {
            let signing_key = cache
                .entry(signer_id.to_string())
                .or_insert_with(|| bonsai::SigningKey::from_seed(KeyMode::Regular, &seed));
            seed.zeroize();
            signing_key
                .sign(message, context)
                .map_err(|e| eyre!("Bonsai signing failed for signer {signer_id}: {e:?}"))?
        } else {
            let signing_key = bonsai::SigningKey::from_seed(KeyMode::Regular, &seed);
            seed.zeroize();
            signing_key
                .sign(message, context)
                .map_err(|e| eyre!("Bonsai signing failed for signer {signer_id}: {e:?}"))?
        };
        Ok((signature, charged_count))
    }

    fn load_record(&self, signer_id: &str) -> Result<PrivateBonsaiSignerJson> {
        let path = self.signer_path(signer_id)?;
        let mut raw = fs::read_to_string(&path).map_err(|e| {
            eyre!(
                "missing or unreadable private Bonsai signer {signer_id} ({}): {e}",
                path.display()
            )
        })?;
        let record: PrivateBonsaiSignerJson = serde_json::from_str(&raw).map_err(|_| {
            raw.zeroize();
            eyre!("corrupt private Bonsai signer file for {signer_id}")
        })?;
        raw.zeroize();
        ensure!(
            record.version == 1 && record.signer_id == signer_id && record.mode == "regular",
            "invalid private Bonsai signer metadata for {signer_id}"
        );
        Ok(record)
    }
}

fn create_private_dir(path: &Path) -> Result<()> {
    if !path.exists() {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        builder.mode(0o700);
        builder
            .create(path)
            .wrap_err_with(|| format!("creating private directory {}", path.display()))?;
    }
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .wrap_err_with(|| format!("setting 0700 permissions on {}", path.display()))?;
    Ok(())
}

fn write_private_json_atomic<T: Serialize>(
    path: &Path,
    value: &T,
    exclusive_new: bool,
) -> Result<()> {
    let mut json = serde_json::to_string_pretty(value)
        .map_err(|_| eyre!("serializing private signer JSON"))?;
    json.push('\n');

    if exclusive_new {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let mut file = opts.open(path).map_err(|e| {
            json.zeroize();
            eyre!("creating private file {}: {e}", path.display())
        })?;
        let res = (|| -> std::io::Result<()> {
            #[cfg(unix)]
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
            file.write_all(json.as_bytes())?;
            file.sync_all()?;
            Ok(())
        })();
        json.zeroize();
        drop(file);
        if let Err(err) = res {
            let _ = fs::remove_file(path);
            return Err(eyre!("writing private file {}: {err}", path.display()));
        }
        let sync_dir = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        if let Ok(dir) = File::open(sync_dir) {
            let _ = dir.sync_all();
        }
        return Ok(());
    }

    let tmp_path = path.with_extension("json.tmp");
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut file = opts.open(&tmp_path).map_err(|e| {
        json.zeroize();
        eyre!("creating temp private file {}: {e}", tmp_path.display())
    })?;
    let res = (|| -> std::io::Result<()> {
        #[cfg(unix)]
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        file.write_all(json.as_bytes())?;
        file.sync_all()?;
        Ok(())
    })();
    json.zeroize();
    drop(file);
    if let Err(err) = res {
        let _ = fs::remove_file(&tmp_path);
        return Err(eyre!("writing temp private file {}: {err}", tmp_path.display()));
    }
    fs::rename(&tmp_path, path)
        .wrap_err_with(|| format!("atomically replacing {}", path.display()))?;
    if let Some(parent) = path.parent() {
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn keygen_exclusive_permissions_and_reload() {
        let dir = tempdir().expect("tempdir");
        let key_path = dir.path().join("alice.key");

        let key = TreasuryKey::generate_to_file(&key_path, NetworkMode::Testnet).expect("keygen");
        let original_bytes = fs::read(&key_path).expect("read key file");

        // Verify mode 0600 on Unix.
        #[cfg(unix)]
        {
            let mode = fs::metadata(&key_path).expect("metadata").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Verify exact 4 JSON fields.
        let v: serde_json::Value = serde_json::from_slice(&original_bytes).expect("json");
        let obj = v.as_object().expect("object");
        assert_eq!(obj.len(), 4);
        assert_eq!(obj["version"], 1);
        assert_eq!(obj["network"], "testnet");
        assert_eq!(obj["kind"], "p2pkh-secp256k1-compressed");
        assert_eq!(obj["secret_hex"].as_str().expect("str").len(), 64);

        // Reload derives identical address and pubkey.
        let reloaded = TreasuryKey::load_from_file(&key_path, Some(NetworkMode::Testnet))
            .expect("reload key");
        assert_eq!(key.address_string(), reloaded.address_string());
        assert_eq!(key.compressed_pubkey(), reloaded.compressed_pubkey());

        // Second keygen targeting the same path must fail and preserve original bytes.
        assert!(TreasuryKey::generate_to_file(&key_path, NetworkMode::Testnet).is_err());
        assert_eq!(fs::read(&key_path).expect("reread"), original_bytes);
    }

    #[test]
    fn key_load_rejects_bad_inputs_without_echoing_contents() {
        let dir = tempdir().expect("tempdir");
        let secret_marker = "SUPER_SECRET_MARKER_VALUE_12345";

        let cases = [
            // Invalid scalar (all zeros)
            format!(
                r#"{{"version":1,"network":"testnet","kind":"p2pkh-secp256k1-compressed","secret_hex":"{}"}}"#,
                "0".repeat(64)
            ),
            // Unknown version
            format!(
                r#"{{"version":2,"network":"testnet","kind":"p2pkh-secp256k1-compressed","secret_hex":"{}"}}"#,
                "1".repeat(64)
            ),
            // Network mismatch
            format!(
                r#"{{"version":1,"network":"regtest","kind":"p2pkh-secp256k1-compressed","secret_hex":"{}"}}"#,
                "1".repeat(64)
            ),
            // Extra field
            format!(
                r#"{{"version":1,"network":"testnet","kind":"p2pkh-secp256k1-compressed","secret_hex":"{}","extra":"{secret_marker}"}}"#,
                "1".repeat(64)
            ),
            // Garbage / WIF / marker
            format!("WIF:{secret_marker}"),
        ];

        for (i, content) in cases.iter().enumerate() {
            let p = dir.path().join(format!("bad-{i}.key"));
            fs::write(&p, content).expect("write");
            let err = TreasuryKey::load_from_file(&p, Some(NetworkMode::Testnet))
                .expect_err("must reject invalid key");
            let msg = format!("{err:#}");
            assert!(
                !msg.contains(secret_marker) && !msg.contains(&"1".repeat(64)),
                "error leaked file contents: {msg}"
            );
        }
    }

    #[test]
    fn load_deduplicates_aliases_preserving_order() {
        let dir = tempdir().expect("tempdir");
        let k1_path = dir.path().join("k1.key");
        let k1_copy = dir.path().join("k1-copy.key");
        let k2_path = dir.path().join("k2.key");
        let k1 = TreasuryKey::generate_to_file(&k1_path, NetworkMode::Testnet).expect("k1");
        fs::copy(&k1_path, &k1_copy).expect("copy");
        let k2 = TreasuryKey::generate_to_file(&k2_path, NetworkMode::Testnet).expect("k2");

        let loaded = load_treasury_keys(
            &[k1_path.clone(), k2_path.clone(), k1_copy, k1_path],
            Some(NetworkMode::Testnet),
        )
        .expect("load");
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded[0].address_string(), k1.address_string());
        assert_eq!(loaded[1].address_string(), k2.address_string());
    }

    #[test]
    fn bonsai_signer_store_charges_durably_and_signs() {
        let dir = tempdir().expect("tempdir");
        let store = BonsaiSignerStore::open(dir.path()).expect("open");
        let signer = store.generate_signer().expect("generate");
        assert_eq!(signer.signatures_issued, 0);

        let ctx = zcash_transparent::pq::output::SIGNING_CONTEXT;
        let (sig, count) = store
            .charge_and_sign(&signer.signer_id, &[0x42; 32], ctx)
            .expect("sign");
        assert_eq!(count, 1);
        assert_eq!(sig.len(), bonsai::SIGNATURE_BYTES);
        assert_eq!(store.signatures_issued(&signer.signer_id).expect("count"), 1);

        let pk = store.public_key(&signer.signer_id).expect("pk");
        bonsai::verify(&pk, &[0x42; 32], ctx, &sig).expect("signature verifies");
    }
}
