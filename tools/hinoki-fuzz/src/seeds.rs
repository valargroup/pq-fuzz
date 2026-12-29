//! Reading wallet seeds from the devnet's `wallets.json`.
//!
//! The file holds recovery phrases. They are read at run time, kept in memory
//! only, and never written to state, traces or logs. Wallet IDs are not secret.
use anyhow::{Context, Result, bail, ensure};
use bip0039::{English, Mnemonic};
use secrecy::SecretVec;
use serde::Deserialize;
use std::{collections::BTreeMap, path::Path};

/// The `app` value that marks a wallet as reserved for this tool.
pub const FUZZ_APP: &str = "fuzz";

/// Field names a wallet entry may use for its recovery phrase.
const PHRASE_FIELDS: [&str; 4] = ["mnemonic", "phrase", "seed_phrase", "seedPhrase"];

#[derive(Deserialize)]
struct Entry {
    id: String,
    #[serde(default)]
    app: Option<String>,
    #[serde(flatten)]
    rest: BTreeMap<String, serde_json::Value>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum File {
    List(Vec<Entry>),
    Wrapped { wallets: Vec<Entry> },
}

/// A wallet's ID and seed. Deliberately not `Debug`.
pub struct Seed {
    pub id: String,
    pub seed: SecretVec<u8>,
}

/// Select wallets from the file's JSON text. With no `ids`, the wallets marked
/// for this tool are used; if there are none the caller must name the wallets it
/// may spend, and the error lists the IDs on offer.
pub fn select(json: &str, ids: &[String]) -> Result<Vec<Seed>> {
    let entries = match serde_json::from_str(json).context("Unreadable wallets file")? {
        File::List(entries) | File::Wrapped { wallets: entries } => entries,
    };
    let chosen: Vec<&Entry> = if ids.is_empty() {
        entries
            .iter()
            .filter(|entry| entry.app.as_deref() == Some(FUZZ_APP))
            .collect()
    } else {
        ids.iter()
            .map(|id| {
                entries
                    .iter()
                    .find(|entry| &entry.id == id)
                    .with_context(|| format!("No wallet with id {id}"))
            })
            .collect::<Result<_>>()?
    };
    if chosen.is_empty() {
        let offered: Vec<String> = entries
            .iter()
            .map(|entry| {
                format!(
                    "{} ({})",
                    entry.id,
                    entry.app.as_deref().unwrap_or("no app")
                )
            })
            .collect();
        bail!(
            "No wallet is marked app \"{FUZZ_APP}\". Name the wallets to spend with --wallet-id. Available: {}",
            offered.join(", ")
        );
    }
    chosen.into_iter().map(seed).collect()
}

/// Read and select from a wallets file.
pub fn load(path: &Path, ids: &[String]) -> Result<Vec<Seed>> {
    let json =
        std::fs::read_to_string(path).with_context(|| format!("Cannot read {}", path.display()))?;
    select(&json, ids)
}

fn seed(entry: &Entry) -> Result<Seed> {
    let phrase = PHRASE_FIELDS
        .iter()
        .find_map(|field| entry.rest.get(*field)?.as_str())
        .with_context(|| format!("Wallet {} has no recovery phrase", entry.id))?;
    // The error must not echo the phrase.
    let mnemonic = Mnemonic::<English>::from_phrase(phrase)
        .ok()
        .with_context(|| format!("Wallet {} has an invalid recovery phrase", entry.id))?;
    let seed = mnemonic.to_seed("");
    ensure!(seed.len() == 64, "Unexpected seed length");
    Ok(Seed {
        id: entry.id.clone(),
        seed: SecretVec::new(seed.to_vec()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    fn file() -> String {
        format!(
            r#"[{{"id":"a","app":"vizor","mnemonic":"{PHRASE}"}},
                {{"id":"b","app":"fuzz","phrase":"{PHRASE}"}},
                {{"id":"reserve","mnemonic":"not a phrase"}}]"#
        )
    }

    fn ids(result: Result<Vec<Seed>>) -> Vec<String> {
        result.unwrap().into_iter().map(|s| s.id).collect()
    }

    #[test]
    fn fuzz_wallets_are_used_by_default_and_named_wallets_override_them() {
        assert_eq!(ids(select(&file(), &[])), ["b"]);
        assert_eq!(ids(select(&file(), &["a".into()])), ["a"]);
        let wrapped = format!(r#"{{"birthday":1,"wallets":{}}}"#, file());
        assert_eq!(ids(select(&wrapped, &["a".into(), "b".into()])), ["a", "b"]);
    }

    #[test]
    fn without_fuzz_wallets_the_error_lists_ids_and_never_a_phrase() {
        let only_app = file().replace(r#""app":"fuzz""#, r#""app":"zodl""#);
        let error = select(&only_app, &[]).err().unwrap().to_string();
        assert!(error.contains("a (vizor)") && error.contains("reserve (no app)"));
        assert!(!error.contains("abandon"));

        let error = format!("{:#}", select(&file(), &["reserve".into()]).err().unwrap());
        assert!(error.contains("invalid recovery phrase") && !error.contains("not a phrase"));
        assert!(select(&file(), &["missing".into()]).is_err());
    }
}
