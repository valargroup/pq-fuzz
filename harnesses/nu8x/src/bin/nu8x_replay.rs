//! `nu8x_replay`: runs all three parties on records, seeds and corpora.
//!
//! ```text
//! nu8x_replay <records.jsonl>...            replay nu8x-repro-v1 records
//! nu8x_replay --reproducers                 replay the four tier 4 reproducers
//! nu8x_replay --project <target> <dir>      convert a run1 corpus into records (stdout)
//! nu8x_replay --target <name> [<path>...]   run a target once per input (-runs=0);
//!                                           without paths, over its seeds
//! nu8x_replay --write-seeds <dir>           write every target's seeds to <dir>/<target>/
//! nu8x_replay --sweep-bitflip [--limit N]   case-66: flip each signature bit in turn
//! ```
//!
//! `--corpus-limit N` bounds the run1 inputs per corpus in `--target` and `--write-seeds`
//! (default: all). The exit status is 1 when a divergence or an oracle Z mismatch is found.

use std::{
    path::{Path, PathBuf},
    process::ExitCode,
};

use nu8x::{
    party::Outcome,
    record, replay,
    seeds::{self, Seed},
    targets,
};
use sha2::{Digest, Sha256};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(error) => {
            eprintln!("nu8x_replay: {error}");
            ExitCode::from(2)
        }
    }
}

/// The value of `--flag N`, removed from `args`.
fn take_number(args: &mut Vec<String>, flag: &str) -> Result<Option<usize>, String> {
    let Some(at) = args.iter().position(|a| a == flag) else {
        return Ok(None);
    };
    let value = args.get(at + 1).ok_or(format!("{flag} needs a number"))?;
    let n = value.parse().map_err(|e| format!("{flag} {value}: {e}"))?;
    args.drain(at..=at + 1);
    Ok(Some(n))
}

fn run(args: &[String]) -> Result<bool, String> {
    let mut args = args.to_vec();
    let corpus_limit = take_number(&mut args, "--corpus-limit")?.unwrap_or(usize::MAX);
    let limit = take_number(&mut args, "--limit")?;
    match args.first().map(String::as_str) {
        None | Some("--help") => {
            println!(
                "{}",
                include_str!("nu8x_replay.rs")
                    .lines()
                    .take(13)
                    .collect::<Vec<_>>()
                    .join("\n")
            );
            Ok(true)
        }
        Some("--reproducers") => Ok(replay_records(&replay::reproducers()?)),
        Some("--project") => {
            let [_, target, dir] = &args[..] else {
                return Err("--project <target> <corpus-dir>".into());
            };
            project(target, Path::new(dir))
        }
        Some("--target") => {
            let name = args.get(1).ok_or("--target <name> [<path>...]")?;
            let target = targets::find(name).ok_or(format!("no target {name}"))?;
            let inputs = if args.len() > 2 {
                read_inputs(&args[2..])?
            } else {
                seeds::seeds(name, corpus_limit)
            };
            Ok(run_target(name, target, &inputs))
        }
        Some("--write-seeds") => {
            let dir = args.get(1).ok_or("--write-seeds <dir>")?;
            write_seeds(Path::new(dir), corpus_limit)
        }
        Some("--sweep-bitflip") => {
            let limit = limit.unwrap_or(targets::BITFLIP_BITS);
            let outcome = targets::bitflip_sweep(limit, |bit| {
                if bit % 4096 == 4095 {
                    eprintln!("bit {}", bit + 1);
                }
            });
            report("sweep:bitflip", "sweep:bitflip", &outcome);
            Ok(outcome.divergences.is_empty())
        }
        Some(_) => {
            let mut records = Vec::new();
            for path in &args {
                let file = std::fs::File::open(path).map_err(|e| format!("{path}: {e}"))?;
                records.extend(
                    record::parse(std::io::BufReader::new(file))
                        .map_err(|e| format!("{path}: {e}"))?,
                );
            }
            Ok(replay_records(&records))
        }
    }
}

/// Prints a divergence, labelled with its owner when it is known.
fn show(target: &str, divergence: &str) {
    match targets::known::known(target, divergence) {
        Some(known) => println!("  KNOWN ({}): {divergence}", known.owner),
        None => println!("  DIVERGENCE: {divergence}"),
    }
}

fn report(target: &str, what: &str, outcome: &Outcome) {
    println!(
        "{what}: {} agreed, {} skipped, {} divergent ({} unexplained)",
        outcome.agreed,
        outcome.skips.len(),
        outcome.divergences.len(),
        targets::known::unexplained(target, outcome).len()
    );
    let mut skips = outcome.skips.clone();
    skips.sort();
    skips.dedup();
    for skip in skips.iter().take(8) {
        println!("  skip: {skip}");
    }
    let mut divergences = outcome.divergences.clone();
    divergences.sort();
    divergences.dedup();
    for divergence in &divergences {
        show(target, divergence);
    }
}

fn replay_records(records: &[record::Record]) -> bool {
    let mut clean = true;
    for record in records {
        match replay::replay(record) {
            Ok(replayed) => {
                let matches = replayed.zakura_matches();
                println!(
                    "{} ({}): Zakura {} (expected {}){}",
                    replayed.id,
                    replayed.case,
                    replayed.zakura.unwrap_or("no verdict"),
                    replayed.expect_zakura,
                    if matches { "" } else { "  MISMATCH" }
                );
                for (party, answer) in &replayed.answers {
                    println!("  {party}: {answer}");
                }
                let mut unexplained = 0;
                for divergence in &replayed.outcome.divergences {
                    // A record names no target, so any target's known divergence applies.
                    match targets::known::known_any(divergence) {
                        Some(known) => println!("  KNOWN ({}): {divergence}", known.owner),
                        None => {
                            println!("  DIVERGENCE: {divergence}");
                            unexplained += 1;
                        }
                    }
                }
                clean &= matches && unexplained == 0;
            }
            Err(error) => {
                println!("{}: cannot replay: {error}", record.id);
                clean = false;
            }
        }
    }
    clean
}

fn project(target: &str, dir: &Path) -> Result<bool, String> {
    let mut paths: Vec<PathBuf> = std::fs::read_dir(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.is_file())
        .collect();
    paths.sort();
    let mut records = Vec::new();
    for path in paths {
        let data = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let name = path
            .file_name()
            .expect("a file")
            .to_string_lossy()
            .into_owned();
        if let Some(record) = replay::project(target, &name, &data)? {
            records.push(record);
        }
    }
    record::write(std::io::stdout().lock(), &records).map_err(|e| e.to_string())?;
    eprintln!("{} records", records.len());
    Ok(true)
}

fn read_inputs(paths: &[String]) -> Result<Vec<Seed>, String> {
    let mut inputs = Vec::new();
    for path in paths {
        let path = Path::new(path);
        let files: Vec<PathBuf> = if path.is_dir() {
            let mut files: Vec<PathBuf> = std::fs::read_dir(path)
                .map_err(|e| format!("{}: {e}", path.display()))?
                .filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|p| p.is_file())
                .collect();
            files.sort();
            files
        } else {
            vec![path.to_path_buf()]
        };
        for file in files {
            let data = std::fs::read(&file).map_err(|e| format!("{}: {e}", file.display()))?;
            inputs.push(Seed {
                source: file.display().to_string(),
                data,
            });
        }
    }
    Ok(inputs)
}

fn run_target(name: &str, target: targets::Target, inputs: &[Seed]) -> bool {
    let mut total = Outcome::default();
    let mut divergent = 0;
    for input in inputs {
        let outcome = target(&input.data);
        if !targets::known::unexplained(name, &outcome).is_empty() {
            divergent += 1;
            println!("{}:", input.source);
            for divergence in &outcome.divergences {
                show(name, divergence);
            }
        }
        total.extend(outcome);
    }
    report(
        name,
        &format!(
            "{name} over {} inputs, {divergent} with unexplained divergences",
            inputs.len()
        ),
        &total,
    );
    divergent == 0
}

fn write_seeds(dir: &Path, corpus_limit: usize) -> Result<bool, String> {
    for (name, _) in targets::TARGETS {
        let target_dir = dir.join(name);
        std::fs::create_dir_all(&target_dir)
            .map_err(|e| format!("{}: {e}", target_dir.display()))?;
        let started = std::time::Instant::now();
        let seeds = seeds::seeds(name, corpus_limit);
        for seed in &seeds {
            let file = target_dir.join(hex::encode(&Sha256::digest(&seed.data)[..20]));
            std::fs::write(&file, &seed.data).map_err(|e| format!("{}: {e}", file.display()))?;
        }
        eprintln!("{name}: {} seeds in {:.1?}", seeds.len(), started.elapsed());
    }
    Ok(true)
}
