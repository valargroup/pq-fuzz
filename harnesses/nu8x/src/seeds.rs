//! Seed inputs per target (`fuzz-plan.md` A.4): the `[TV]` vectors in `vectors/`
//! (zcash-test-vectors `14c33fc`), `fz-gen` records built in process, the `zt` rows, and the
//! run1 corpora under `results/pq-fuzz-20261206-run1/corpora/` of pqf #8, #9, #13, #14, #18,
//! #19, #20, #39 and #40.
//!
//! A run1 v7 header carries the version group ID of the run1 pins; the seeds rewrite it to
//! the current one. Every target decodes any byte string, so a run1 corpus seeds its nu8x target as entropy
//! even where the input layouts differ (decision recorded on the board).

use std::path::PathBuf;

use zakura_chain::serialization::ZcashSerialize;

use crate::{
    gen::{self, CoinSource, Ctx},
    replay::repo_root,
    targets::zt,
};

/// One seed input.
pub struct Seed {
    /// Where it came from.
    pub source: String,
    /// The input bytes.
    pub data: Vec<u8>,
}

fn seed(source: impl Into<String>, data: Vec<u8>) -> Seed {
    Seed {
        source: source.into(),
        data,
    }
}

/// A test vector transaction with the txid and auth digest the vector gives.
pub struct Vector {
    /// `<file>#<row>`.
    pub name: String,
    /// The transaction.
    pub tx: Vec<u8>,
    /// The txid, as the vector prints it.
    pub txid: [u8; 32],
    /// The auth digest, as the vector prints it.
    pub auth_digest: [u8; 32],
}

/// The ZIP 244 and ZIP 248 vectors' transactions.
pub fn vectors() -> Vec<Vector> {
    let files: [(&str, &str, usize); 3] = [
        ("zip_0244", include_str!("../vectors/zip_0244.json"), 0),
        (
            "zip_0248_pq",
            include_str!("../vectors/zip_0248_pq.json"),
            1,
        ),
        (
            "zip_0248_zakura",
            include_str!("../vectors/zip_0248_zakura.json"),
            0,
        ),
    ];
    let mut out = Vec::new();
    for (file, text, first) in files {
        let rows: Vec<serde_json::Value> =
            serde_json::from_str(text).expect("the vectors are JSON");
        for (row, value) in rows.iter().enumerate().skip(2) {
            let field = |k: usize| -> Vec<u8> {
                hex::decode(value[first + k].as_str().expect("a hex field")).expect("hex")
            };
            out.push(Vector {
                name: format!("{file}#{}", row - 2),
                tx: field(0),
                txid: field(1).try_into().expect("32 bytes"),
                auth_digest: field(2).try_into().expect("32 bytes"),
            });
        }
    }
    out
}

/// The `fz-gen` cases the seeds leave out: `fee-sweep` builds 1,807 transactions that
/// differ only in their fee (a minute), and `full-block` fills 2 MB blocks (20 seconds).
pub const SLOW_CASES: [&str; 2] = ["fee-sweep", "full-block"];

/// The transactions of every `fz-gen` case but [`SLOW_CASES`] on the default chain, built
/// once. A case that needs Sapling parameters it cannot find is left out.
pub fn generated() -> Vec<Seed> {
    static GENERATED: std::sync::OnceLock<Vec<(String, Vec<u8>)>> = std::sync::OnceLock::new();
    GENERATED
        .get_or_init(build_generated)
        .iter()
        .map(|(source, data)| seed(source.clone(), data.clone()))
        .collect()
}

fn build_generated() -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    for case in gen::cases() {
        if SLOW_CASES.contains(&case.name.as_str()) {
            continue;
        }
        let mut ctx = Ctx::new(
            crate::zakura::DEFAULT_NU8_HEIGHT,
            1,
            CoinSource::Synthetic { next: 0 },
        );
        let Ok(steps) = (case.build)(&mut ctx) else {
            continue;
        };
        for step in steps {
            let bytes = step
                .tx
                .zcash_serialize_to_vec()
                .expect("writing to a vector succeeds");
            out.push((format!("fz-gen {}/{}", case.name, step.label), bytes));
        }
    }
    out
}

/// The run1 corpus directory of `target`.
pub fn run1(target: &str) -> PathBuf {
    repo_root()
        .join("results/pq-fuzz-20261206-run1/corpora")
        .join(target)
}

/// Up to `limit` inputs of a run1 corpus, in name order, with run1 v7 headers ported
/// (`replay::port_run1_v7`).
pub fn corpus(target: &str, limit: usize) -> Vec<Seed> {
    let Ok(entries) = std::fs::read_dir(run1(target)) else {
        return Vec::new();
    };
    let mut paths: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|e| e.path())).collect();
    paths.sort();
    paths
        .into_iter()
        .take(limit)
        .filter_map(|path| {
            let data = crate::replay::port_run1_v7(&std::fs::read(&path).ok()?);
            let name = path.file_name()?.to_string_lossy().into_owned();
            Some(seed(format!("run1 {target}/{name}"), data))
        })
        .collect()
}

/// Inputs every target gets.
fn constants() -> Vec<Seed> {
    vec![
        seed("constant empty", Vec::new()),
        seed("constant zeros", vec![0; 64]),
        seed("constant ones", vec![0xff; 64]),
        seed("constant counter", (0..=255).collect()),
    ]
}

fn prefixed(prefix: &[u8], seeds: Vec<Seed>) -> Vec<Seed> {
    seeds
        .into_iter()
        .map(|s| {
            let mut data = prefix.to_vec();
            data.extend(s.data);
            seed(s.source, data)
        })
        .collect()
}

/// The run1 corpora that seed each target.
pub fn run1_sources(target: &str) -> &'static [&'static str] {
    match target {
        "nu8x_tx_parse" => &["v7_tx_roundtrip", "pq_tx_diff"],
        "nu8x_tx_rules" => &["premerge_nu8_consensus_diff"],
        "nu8x_tx_inputs" => &["pq_consensus_check"],
        "nu8x_pq_script" => &["pq_script_eval", "premerge_pq_script_pairs_r2"],
        "nu8x_legacy_script" => &["pq_vs_legacy"],
        "nu8x_sighash" => &["v7_pq_sighash_diff"],
        "nu8x_coins" => &["pq_index_reorg"],
        _ => &[],
    }
}

/// The seeds of `target`, with at most `corpus_limit` inputs from each run1 corpus.
pub fn seeds(target: &str, corpus_limit: usize) -> Vec<Seed> {
    let vector_txs = || -> Vec<Seed> {
        vectors()
            .into_iter()
            .map(|v| seed(format!("[TV] {}", v.name), v.tx))
            .collect()
    };
    let txs = || -> Vec<Seed> {
        let mut all = vector_txs();
        all.extend(generated());
        all
    };
    let mut out = constants();
    match target {
        "nu8x_tx_parse" => out.extend(txs()),
        // Selector 2: the first NU8 block; selector 6: the mempool at that height.
        "nu8x_tx_rules" => {
            out.extend(prefixed(&[2], txs()));
            out.extend(prefixed(&[6], generated()));
        }
        // The zt rows, and threshold bodies up to case-85 (c)'s 20 checks.
        "nu8x_pq_script" => {
            out.extend(
                zt::rows()
                    .iter()
                    .map(|row| seed(format!("zt {}", row.name), row.input())),
            );
            out.extend([1, 2, 3, 20].map(|n| {
                seed(
                    format!("threshold {n} of {n}"),
                    crate::targets::pq_script_threshold_input(n),
                )
            }));
        }
        "nu8x_sigops" => out.extend(prefixed(&[0], txs())),
        // Selector 0 (raw bytes) and a 10,000-zatoshi fee.
        "nu8x_policy" => out.extend(prefixed(&[0, 0x10, 0x27, 0, 0], txs())),
        // Entry 11 is the v7 parser; 12 to 24 take a v7 transaction too.
        "nu8x_bridge_abort" => {
            for entry in 0..crate::targets::BRIDGE_ENTRIES {
                out.push(seed(format!("entry {entry}"), vec![entry; 33]));
            }
            for entry in 11..crate::targets::BRIDGE_ENTRIES {
                out.extend(prefixed(&[entry], vector_txs()));
            }
        }
        _ => {}
    }
    for source in run1_sources(target) {
        out.extend(corpus(source, corpus_limit));
    }
    out
}
