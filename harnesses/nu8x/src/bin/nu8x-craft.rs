//! `nu8x-craft`: reads a crafter request (JSON) on standard input and prints the crafted
//! block as JSON (`nu8x::craft`). `nu8-pair`'s mode B runs it.

#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::{io::Read, process::ExitCode};

fn main() -> ExitCode {
    let mut input = String::new();
    if let Err(error) = std::io::stdin().read_to_string(&mut input) {
        eprintln!("nu8x-craft: reading the request: {error}");
        return ExitCode::FAILURE;
    }
    let request: nu8x::craft::Request = match serde_json::from_str(&input) {
        Ok(request) => request,
        Err(error) => {
            eprintln!("nu8x-craft: bad request: {error}");
            return ExitCode::FAILURE;
        }
    };
    match nu8x::craft::craft(&request) {
        Ok(crafted) => {
            println!(
                "{}",
                serde_json::to_string(&crafted).expect("a crafted block serializes")
            );
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("nu8x-craft: {error}");
            ExitCode::FAILURE
        }
    }
}
