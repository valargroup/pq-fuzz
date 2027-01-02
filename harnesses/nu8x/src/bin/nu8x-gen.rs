//! `nu8x-gen --case NAME`: builds a case's transactions, asks stock Zakura for its verdict
//! on each, and prints them as JSON. `--emit-record PATH` also writes them as
//! `nu8x-repro-v1` records.
//!
//! Coins come from `--coins TXID:INDEX:VALUE[:HEIGHT:KIND]` (`OP_TRUE` P2SH coins funded on a pair, as
//! pqnet-smoke takes them) or `--synthetic-coins` (invented coins, for tier 2 seeds).

#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::{fs::File, io::BufWriter, path::PathBuf, process::ExitCode};

use clap::Parser;
use serde_json::json;
use zakura_chain::serialization::ZcashSerialize;

use nu8x::{
    gen::{self, CoinSource, Ctx},
    record, zakura,
};

#[derive(Debug, Parser)]
#[command(about = "Build NU8 differential cases and their nu8x-repro-v1 records")]
struct Args {
    /// The builder to run; `--list` names them all.
    #[arg(long, required_unless_present = "list")]
    case: Option<String>,

    /// List the builders and exit.
    #[arg(long)]
    list: bool,

    /// Funded `OP_TRUE` P2SH coins, as `TXID:INDEX:VALUE[:HEIGHT:KIND]`.
    #[arg(long, num_args = 1.., conflicts_with = "synthetic_coins")]
    coins: Vec<String>,

    /// Invent the coins instead.
    #[arg(long)]
    synthetic_coins: bool,

    /// The seed of every key the builder makes.
    #[arg(long, default_value_t = 1)]
    seed: u64,

    /// The Regtest NU8 activation height; the transactions are for the next block.
    #[arg(long, default_value_t = zakura::DEFAULT_NU8_HEIGHT)]
    nu8_height: u32,

    /// Write the transactions as nu8x-repro-v1 records to this file.
    #[arg(long)]
    emit_record: Option<PathBuf>,
}

fn main() -> ExitCode {
    let args = Args::parse();
    if args.list {
        for case in gen::cases() {
            println!(
                "{}",
                json!({"case": case.name, "for": case.case, "about": case.about})
            );
        }
        return ExitCode::SUCCESS;
    }
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("nu8x-gen: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &Args) -> Result<(), Box<dyn std::error::Error>> {
    let name = args
        .case
        .as_deref()
        .expect("clap requires --case without --list");
    let case = gen::find(name)?;
    let coins = if args.synthetic_coins {
        CoinSource::Synthetic { next: 0 }
    } else if args.coins.is_empty() {
        return Err("give --coins TXID:INDEX:VALUE[:HEIGHT:KIND] ... or --synthetic-coins".into());
    } else {
        let mut funded = std::collections::VecDeque::new();
        for text in &args.coins {
            let (coin, described) = gen::parse_coin(text)?;
            if !described {
                eprintln!(
                    "nu8x-gen: {text} gives no HEIGHT:KIND; its records say a non-coinbase coin at height 1"
                );
            }
            funded.push_back(coin);
        }
        CoinSource::Funded(funded)
    };
    let mut ctx = Ctx::new(args.nu8_height, args.seed, coins);
    let steps = (case.build)(&mut ctx)?;
    let outcomes = gen::run(&ctx, &steps);
    let mut mismatches = 0;
    for outcome in &outcomes {
        let step = &outcome.step;
        let expected = matches!(step.expect, gen::Expected::Accept);
        if outcome.zakura.accepted() != expected {
            mismatches += 1;
        }
        let bytes = step.tx.zcash_serialize_to_vec()?;
        println!(
            "{}",
            json!({
                "case": case.name,
                "for": case.case,
                "label": step.label,
                "context": format!("{:?}", step.context).to_lowercase(),
                "txid": step.tx.hash().to_string(),
                "bytes": bytes.len(),
                "raw": hex::encode(&bytes),
                "expect": format!("{:?}", step.expect).to_lowercase(),
                "zakura": format!("{:?}", outcome.zakura),
                "set": step.set.as_ref().map(|set| set.id.clone()),
            })
        );
    }
    for set in gen::sets(&ctx, &outcomes) {
        let expected = steps
            .iter()
            .find_map(|step| step.set.as_ref().filter(|info| info.id == set.id))
            .map(|info| info.expect == gen::Expected::Accept);
        if expected != Some(set.accepted) {
            mismatches += 1;
        }
        println!(
            "{}",
            json!({"set": set.id, "sigops": set.sigops, "block_bytes": set.block_bytes, "coinbase_error": set.coinbase_error, "zakura": if set.accepted { "accept" } else { "reject" }})
        );
    }
    if let Some(path) = &args.emit_record {
        let records = gen::records(&ctx, &case, &outcomes);
        record::write(BufWriter::new(File::create(path)?), &records)?;
        eprintln!(
            "nu8x-gen: wrote {} records to {}",
            records.len(),
            path.display()
        );
    }
    if mismatches > 0 {
        return Err(format!(
            "{mismatches} step(s) got a Zakura verdict other than the case expects; the \
             records carry Zakura's verdict"
        )
        .into());
    }
    Ok(())
}
