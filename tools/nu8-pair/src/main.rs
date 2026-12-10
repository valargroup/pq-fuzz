//! `nu8-pair`: the tier 3 NU8 pair runner (`fuzz-plan.md` A.4 to A.7).
//!
//! It drives a Regtest zakurad (stock, from the pinned Zakura commit) that supervises a
//! Regtest zcashd-compat over a real sidecar link, and compares the two nodes after every
//! step. `run` executes fixed scripts, `walk` runs seeded operations, and `start` checks
//! that a pair starts and syncs.

mod chainio;
mod config;
mod crafting;
mod ctx;
mod modeb;
mod oracle;
mod packages;
mod pair;
mod peer;
mod repro;
mod rpc;
mod scripts;
mod tools;
mod walk;

use std::{
    path::{Path, PathBuf},
    process::{Command, ExitCode},
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand};

use crate::{
    config::{Axis, Profile, DEFAULT_NU8_HEIGHT},
    ctx::{Blocked, Ctx, Divergence},
    packages::Packages,
    pair::Binaries,
    repro::Pins,
    scripts::{Script, Tool},
};

/// The Common rev that Zakura `b613f680f9` pins.
const DEFAULT_COMMON_PIN: &str = "38ce631413d609bbd5878c7c848d622db301ddf2";

#[derive(Parser)]
#[command(
    about = "Tier 3 NU8 pair runner: Regtest zakurad and zcashd-compat over a real sidecar link"
)]
struct Cli {
    #[command(flatten)]
    global: Global,
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Args)]
struct Global {
    /// Stock zakurad.
    #[arg(
        long,
        env = "NU8_PAIR_ZAKURAD",
        global = true,
        default_value = "zakurad"
    )]
    zakurad: PathBuf,
    /// The zcashd-compat zcashd under test.
    #[arg(long, env = "NU8_PAIR_ZCASHD", global = true, default_value = "zcashd")]
    zcashd: PathBuf,
    /// Stock pqnet-smoke.
    #[arg(
        long,
        env = "NU8_PAIR_PQNET_SMOKE",
        global = true,
        default_value = "pqnet-smoke"
    )]
    pqnet_smoke: PathBuf,
    /// nu8x-gen from harnesses/nu8x.
    #[arg(
        long,
        env = "NU8_PAIR_NU8X_GEN",
        global = true,
        default_value = "nu8x-gen"
    )]
    nu8x_gen: PathBuf,
    /// nu8x-craft from harnesses/nu8x, the block crafter of mode B. Scripts that craft
    /// blocks skip without it.
    #[arg(long, env = "NU8_PAIR_NU8X_CRAFT", global = true)]
    nu8x_craft: Option<PathBuf>,
    /// A pre-NU8 zcashd-compat build (84bd3b49f), for the upgrade and wallet-file cases.
    #[arg(long, env = "NU8_PAIR_ZCASHD_OLD", global = true)]
    zcashd_old: Option<PathBuf>,
    /// The packages the zcashd-compat build holds: `all`, `none`, or a comma list such as
    /// `declare-1,codec-1`. A script that needs a missing package skips with its name.
    #[arg(long, env = "NU8_PAIR_PACKAGES", global = true, default_value = "none")]
    packages: Packages,
    /// Where pairs, logs and step logs go. Defaults to `$TMPDIR/nu8-pair`.
    #[arg(long, global = true)]
    workdir: Option<PathBuf>,
    /// The record file divergences are appended to. Defaults to `<workdir>/records.jsonl`.
    #[arg(long, global = true)]
    records: Option<PathBuf>,
    /// The Common rev for record pins.
    #[arg(long, env = "NU8_PAIR_COMMON_PIN", global = true, default_value = DEFAULT_COMMON_PIN)]
    common_pin: String,
}

#[derive(Subcommand)]
enum Cmd {
    /// List the scripts, with the packages and harnesses each needs.
    List,
    /// Start a pair, mine to `--blocks`, check every oracle, and stop.
    Start {
        #[arg(long, default_value = "without-nu8")]
        axis: String,
        #[arg(long, default_value_t = DEFAULT_NU8_HEIGHT)]
        nu8_height: u32,
        #[arg(long, default_value_t = 5)]
        blocks: u32,
    },
    /// Run fixed scripts by name (`case-N`, `wal:case-N`, `nu8:<test>`), or `all`.
    Run {
        #[arg(required = true)]
        names: Vec<String>,
        #[arg(long, default_value_t = 1)]
        seed: u64,
    },
    /// Check mode B on a short pair: the replay peer's handshake, a crafted block that
    /// rebuilds zakurad's template byte for byte, and a `tx` message with a trailing byte.
    PeerCheck {
        #[arg(long, default_value = "without-nu8")]
        axis: String,
        #[arg(long, default_value_t = DEFAULT_NU8_HEIGHT)]
        nu8_height: u32,
    },
    /// Export a node's chain (raw blocks, value pools, tree roots) for `replay-chain`. Runs
    /// on the campaign node, against its zakurad or zcashd RPC.
    ExportChain {
        /// The node's RPC address, `HOST:PORT`.
        #[arg(long)]
        rpc: String,
        /// RPC user and password, `USER:PASS`, for zcashd.
        #[arg(long)]
        auth: Option<String>,
        /// The last height to export; the tip when absent.
        #[arg(long)]
        to: Option<u32>,
        /// The export file.
        #[arg(long)]
        out: PathBuf,
        /// The zcashd-compat network arguments the chain was made with, such as
        /// `-nuparams=42e13092:150` (Regtest); `replay-chain` passes them on.
        #[arg(long = "zcashd-arg", allow_hyphen_values = true)]
        zcashd_args: Vec<String>,
    },
    /// Replay an export into a fresh zcashd-compat through the replay peer and compare
    /// each height. Runs on the campaign node.
    ReplayChain {
        /// The export file.
        #[arg(long)]
        chain: PathBuf,
        /// Run the replayed node on public Testnet (case-178) instead of Regtest.
        #[arg(long)]
        testnet: bool,
        /// The first height to compare.
        #[arg(long, default_value_t = 0)]
        from: u32,
    },
    /// Run a seeded walk.
    Walk {
        #[arg(long)]
        seed: u64,
        #[arg(long, default_value_t = 20)]
        steps: u32,
        /// The configuration axis; drawn from the seed when absent.
        #[arg(long)]
        axis: Option<String>,
        #[arg(long, default_value_t = DEFAULT_NU8_HEIGHT)]
        nu8_height: u32,
    },
}

/// How a script ended.
#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Pass,
    /// The build lacks these packages or harnesses.
    Skip(String),
    /// Another lane's harness or a funded mode the pair lacks.
    Blocked(String),
    Fail(String),
}

/// The packages and harnesses a script needs that this run lacks, or `None`.
fn missing(script: &Script, packages: &Packages, tools: &[Tool]) -> Option<String> {
    let mut lacking: Vec<String> = packages
        .missing(script.needs)
        .iter()
        .map(|package| package.name().to_string())
        .collect();
    lacking.extend(
        script
            .tools
            .iter()
            .filter(|tool| !tools.contains(tool))
            .map(|tool| tool.name().to_string()),
    );
    (!lacking.is_empty()).then(|| lacking.join(", "))
}

fn default_workdir() -> PathBuf {
    std::env::var_os("TMPDIR")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".tmp")))
        .unwrap_or_else(|| PathBuf::from("."))
        .join("nu8-pair")
}

/// The commit in a `--version` line: the `g<hash>` suffix, or the last token.
fn version_commit(text: &str) -> String {
    let line = text.lines().next().unwrap_or_default();
    if let Some((_, hash)) = line.rsplit_once(".g") {
        return hash.trim().to_string();
    }
    line.split_whitespace()
        .last()
        .unwrap_or("unknown")
        .trim_start_matches('v')
        .to_string()
}

fn binary_commit(path: &Path) -> String {
    Command::new(path)
        .arg("--version")
        .output()
        .map(|output| version_commit(&String::from_utf8_lossy(&output.stdout)))
        .unwrap_or_else(|_| "unknown".into())
}

struct Runner {
    bins: Binaries,
    packages: Packages,
    tools: Vec<Tool>,
    dir: PathBuf,
    records: PathBuf,
    pins: Pins,
}

impl Runner {
    fn new(global: Global) -> Result<Self> {
        let stamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let workdir = global.workdir.unwrap_or_else(default_workdir);
        let dir = workdir.join(format!("run-{stamp}"));
        std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
        let records = global
            .records
            .unwrap_or_else(|| workdir.join("records.jsonl"));
        let pins = Pins {
            zakura: binary_commit(&global.zakurad),
            common: global.common_pin,
            zcashd: binary_commit(&global.zcashd),
        };
        let mut tools = Vec::new();
        if global.zcashd_old.is_some() {
            tools.push(Tool::OldZcashd);
        }
        if global.nu8x_craft.is_some() {
            tools.push(Tool::Crafter);
        }
        Ok(Self {
            bins: Binaries {
                zakurad: global.zakurad,
                zcashd: global.zcashd,
                pqnet_smoke: global.pqnet_smoke,
                nu8x_gen: global.nu8x_gen,
                nu8x_craft: global.nu8x_craft,
                zcashd_old: global.zcashd_old,
            },
            packages: global.packages,
            tools,
            dir,
            records,
            pins,
        })
    }

    /// Turns a script's or walk's error into an outcome, writing a record for a
    /// divergence.
    fn conclude(&self, ctx: Option<&Ctx>, case: &str, id: &str, result: Result<()>) -> Outcome {
        if let Some(ctx) = ctx {
            if let Ok(path) = ctx.pair.write_log() {
                eprintln!("nu8-pair: step log {}", path.display());
            }
        }
        let error = match result {
            Ok(()) => return Outcome::Pass,
            Err(error) => error,
        };
        if let Some(blocked) = error.downcast_ref::<Blocked>() {
            return Outcome::Blocked(blocked.0.clone());
        }
        if let (Some(divergence), Some(ctx)) = (error.downcast_ref::<Divergence>(), ctx) {
            match repro::record(ctx, case, divergence, &self.pins, id)
                .and_then(|record| repro::append(&self.records, &record))
            {
                Ok(()) => eprintln!("nu8-pair: record {id} in {}", self.records.display()),
                Err(record_error) => {
                    eprintln!("nu8-pair: could not write a record: {record_error:#}")
                }
            }
        }
        Outcome::Fail(format!("{error:#}"))
    }

    fn run_script(&self, script: &Script, seed: u64) -> Outcome {
        if let Some(lacking) = missing(script, &self.packages, &self.tools) {
            return Outcome::Skip(lacking);
        }
        let dir = self.dir.join(script.name.replace(':', "_"));
        let mut ctx = match Ctx::start(
            &self.bins,
            script.profile(),
            dir,
            self.packages.clone(),
            seed,
        ) {
            Ok(ctx) => ctx,
            Err(error) => return Outcome::Fail(format!("start: {error:#}")),
        };
        let result = (script.run)(&mut ctx);
        let id = format!("{}-seed-{seed}", script.name.replace(':', "-"));
        self.conclude(Some(&ctx), script.case, &id, result)
    }

    fn walk(&self, seed: u64, steps: u32, axis: Option<Axis>, nu8_height: u32) -> Outcome {
        let mut rng = walk::Rng::new(seed);
        let axis = walk::axis(&mut rng, &self.packages, axis);
        let dir = self.dir.join(format!("walk-{seed}"));
        let mut ctx = match Ctx::start(
            &self.bins,
            walk::profile(axis, nu8_height),
            dir,
            self.packages.clone(),
            seed,
        ) {
            Ok(ctx) => ctx,
            Err(error) => return Outcome::Fail(format!("start: {error:#}")),
        };
        let result = walk::walk(&mut ctx, &mut rng, steps)
            .map(|ops| eprintln!("nu8-pair: walk ran {ops:?}"));
        self.conclude(Some(&ctx), "walk", &format!("walk-seed-{seed}"), result)
    }

    fn peer_check(&self, profile: Profile) -> Outcome {
        let mut ctx = match Ctx::start(
            &self.bins,
            profile,
            self.dir.join("peer-check"),
            self.packages.clone(),
            1,
        ) {
            Ok(ctx) => ctx,
            Err(error) => return Outcome::Fail(format!("start: {error:#}")),
        };
        let result = scripts::peer_check(&mut ctx);
        self.conclude(Some(&ctx), "peer-check", "peer-check", result)
    }

    fn replay(&self, chain: &Path, testnet: bool, from: u32) -> Outcome {
        let network = if testnet {
            modeb::Network::Testnet
        } else {
            match chainio::read(chain) {
                Ok((header, _)) => modeb::Network::RegtestArgs(
                    header["meta"]["zcashd_args"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|value| value.as_str().map(str::to_string))
                        .collect(),
                ),
                Err(error) => return Outcome::Fail(format!("{error:#}")),
            }
        };
        match chainio::replay(
            chain,
            &self.bins.zcashd,
            network,
            &self.dir.join("replay"),
            from,
        ) {
            Ok(tip) => {
                eprintln!("nu8-pair: replayed heights 0 to {tip}");
                Outcome::Pass
            }
            Err(error) => Outcome::Fail(format!("{error:#}")),
        }
    }

    fn start(&self, profile: Profile, blocks: u32) -> Outcome {
        let mut ctx = match Ctx::start(
            &self.bins,
            profile,
            self.dir.join("start"),
            self.packages.clone(),
            1,
        ) {
            Ok(ctx) => ctx,
            Err(error) => return Outcome::Fail(format!("start: {error:#}")),
        };
        let result = ctx
            .check_all("start")
            .and_then(|()| ctx.mine(blocks))
            .and_then(|_| ctx.restart());
        self.conclude(Some(&ctx), "start", "start", result)
    }
}

fn parse_axis(text: &str) -> Result<Axis> {
    Axis::parse(text).with_context(|| format!("unknown axis {text}"))
}

fn print_outcome(name: &str, outcome: &Outcome) {
    match outcome {
        Outcome::Pass => println!("pass    {name}"),
        Outcome::Skip(lacking) => println!("skip    {name}: needs {lacking}"),
        Outcome::Blocked(why) => println!("blocked {name}: {why}"),
        Outcome::Fail(why) => println!("FAIL    {name}: {why}"),
    }
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(error) => {
            eprintln!("nu8-pair: {error:#}");
            ExitCode::FAILURE
        }
    }
}

/// Runs the command; `Ok(false)` when a script or the walk failed.
fn run(cli: Cli) -> Result<bool> {
    if let Cmd::List = cli.command {
        for script in scripts::all() {
            let tools: Vec<&str> = script.tools.iter().map(|tool| tool.name()).collect();
            println!(
                "{:<40} needs {}{}  {}",
                script.name,
                packages::names(script.needs),
                if tools.is_empty() {
                    String::new()
                } else {
                    format!(" + {}", tools.join(", "))
                },
                script.about
            );
        }
        return Ok(true);
    }
    let runner = Runner::new(cli.global)?;
    eprintln!("nu8-pair: workdir {}", runner.dir.display());
    // `run` prints each script's outcome as it ends; the others print theirs below.
    let printed = matches!(cli.command, Cmd::Run { .. });
    let outcomes: Vec<(String, Outcome)> = match cli.command {
        Cmd::List => unreachable!("handled above"),
        Cmd::Start {
            axis,
            nu8_height,
            blocks,
        } => {
            let profile = Profile::standard(nu8_height).with_axis(parse_axis(&axis)?);
            vec![("start".into(), runner.start(profile, blocks))]
        }
        Cmd::PeerCheck { axis, nu8_height } => {
            let profile = Profile::standard(nu8_height).with_axis(parse_axis(&axis)?);
            vec![("peer-check".into(), runner.peer_check(profile))]
        }
        Cmd::ExportChain {
            rpc,
            auth,
            to,
            out,
            zcashd_args,
        } => {
            let auth = auth.as_deref().and_then(|auth| auth.split_once(':'));
            let client = rpc::Client::new("export", &rpc, auth);
            let meta = serde_json::json!({"zcashd_args": zcashd_args, "rpc": rpc});
            let to = chainio::export(&client, to, &out, meta)?;
            println!("exported heights 0 to {to} to {}", out.display());
            return Ok(true);
        }
        Cmd::ReplayChain {
            chain,
            testnet,
            from,
        } => {
            let outcome = runner.replay(&chain, testnet, from);
            vec![("replay-chain".into(), outcome)]
        }
        Cmd::Walk {
            seed,
            steps,
            axis,
            nu8_height,
        } => {
            let axis = axis.as_deref().map(parse_axis).transpose()?;
            vec![(
                format!("walk --seed {seed}"),
                runner.walk(seed, steps, axis, nu8_height),
            )]
        }
        Cmd::Run { names, seed } => {
            let all = scripts::all();
            let chosen: Vec<&Script> = if names.iter().any(|name| name == "all") {
                all.iter().collect()
            } else {
                let mut chosen = Vec::new();
                for name in &names {
                    let Some(script) = all.iter().find(|script| script.name == name) else {
                        bail!("no script {name}; see `nu8-pair list`");
                    };
                    chosen.push(script);
                }
                chosen
            };
            chosen
                .into_iter()
                .map(|script| {
                    let outcome = runner.run_script(script, seed);
                    print_outcome(script.name, &outcome);
                    (script.name.to_string(), outcome)
                })
                .collect()
        }
    };
    let mut counts = [0usize; 4];
    for (name, outcome) in &outcomes {
        if !printed {
            print_outcome(name, outcome);
        }
        counts[match outcome {
            Outcome::Pass => 0,
            Outcome::Skip(_) => 1,
            Outcome::Blocked(_) => 2,
            Outcome::Fail(_) => 3,
        }] += 1;
    }
    println!(
        "{} pass, {} skip, {} blocked, {} fail",
        counts[0], counts[1], counts[2], counts[3]
    );
    Ok(counts[3] == 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_build_without_packages_skips_every_script_with_package_names() {
        let none: Packages = "none".parse().expect("none");
        for script in scripts::all() {
            let lacking = missing(&script, &none, &[])
                .unwrap_or_else(|| panic!("{} ran without packages", script.name));
            assert!(
                lacking.contains("pools-1") || lacking.contains("wallet"),
                "{}: {lacking}",
                script.name
            );
        }
    }

    #[test]
    fn a_full_build_skips_only_for_missing_harnesses() {
        let all = Packages::all();
        for script in scripts::all() {
            match missing(&script, &all, &[]) {
                None => assert!(script.tools.is_empty()),
                Some(lacking) => assert!(!script.tools.is_empty(), "{}: {lacking}", script.name),
            }
        }
        let case_209 = scripts::all()
            .into_iter()
            .find(|script| script.name == "wal:case-209")
            .expect("wal:case-209");
        assert_eq!(missing(&case_209, &all, &[Tool::OldZcashd]), None);
    }

    #[test]
    fn skip_names_the_missing_packages_in_stack_order() {
        let packages: Packages = "declare-1,codec-1,coins-1".parse().expect("packages");
        let script = scripts::all()
            .into_iter()
            .find(|script| script.name == "case-169")
            .expect("case-169");
        let lacking = missing(&script, &packages, &[]).expect("lacks packages");
        assert_eq!(
            lacking,
            "digests-1, scripts-1, coinbase-1, pools-1, mempool-1, rpc-1"
        );
        assert!(
            lacking.contains("rpc-1") && lacking.contains("mempool-1"),
            "{lacking}"
        );
    }

    #[test]
    fn version_commits() {
        assert_eq!(
            version_commit("zakurad 1.9.0-rc2+149.gb613f680f9\n"),
            "b613f680f9"
        );
        assert_eq!(
            version_commit("Zcash Daemon version v6.20.0-88220dfa5-dirty\n"),
            "6.20.0-88220dfa5-dirty"
        );
    }
}
