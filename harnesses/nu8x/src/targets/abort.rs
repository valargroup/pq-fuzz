//! `nu8x_bridge_abort` and `nu8x_wallet_build`: zcashd-compat's own surfaces, with no
//! counterpart to compare against.
//!
//! - `nu8x_bridge_abort` (case-181, oracle A): every Rust bridge entry point that
//!   `nu8diff_bridge_call` reaches, called with arbitrary bytes. An error is fine; a caught
//!   panic (stage FATAL) or a C++ exception is a finding (D-16 option 1).
//! - `nu8x_wallet_build` (case-218, oracles W and A): zcashd-compat's wallet builds a
//!   transaction from a fuzz request, and stock Zakura's verifier must accept every built
//!   transaction over the coins the request held. The library at `f4f76368c` is built with
//!   `--disable-wallet` and `im-wallet-4` has not filled the export, so this target skips.

use crate::party::Outcome;

#[cfg(not(feature = "zcashd"))]
mod linked {
    use super::Outcome;

    pub fn bridge_abort(_data: &[u8]) -> Outcome {
        let mut outcome = Outcome::default();
        outcome.skip("bridge", "built without the zcashd feature");
        outcome
    }

    pub fn wallet_build(_data: &[u8]) -> Outcome {
        let mut outcome = Outcome::default();
        outcome.skip("wallet", "built without the zcashd feature");
        outcome
    }
}

#[cfg(feature = "zcashd")]
mod linked {
    use super::Outcome;
    use crate::party::{ffi, zakura::ZAKURA, zcashd, Answer, Context, Env, Party};

    /// The target `nu8x_bridge_abort`: the first byte picks the entry point, the rest is
    /// its input.
    pub fn bridge_abort(data: &[u8]) -> Outcome {
        let mut outcome = Outcome::default();
        let Some((&selector, input)) = data.split_first() else {
            return outcome;
        };
        let entry = u32::from(selector) % ffi::BRIDGE_COUNT;
        let (stage, reason) = zcashd::bridge_call(entry, input);
        outcome.require(
            &format!("bridge entry {entry} never aborts"),
            stage != ffi::STAGE_FATAL && stage != ffi::STAGE_EXCEPTION,
            format!("{}: {reason}", ffi::stage_name(stage)),
        );
        outcome
    }

    /// The target `nu8x_wallet_build`.
    pub fn wallet_build(data: &[u8]) -> Outcome {
        let mut outcome = Outcome::default();
        let built = match zcashd::wallet_build(data) {
            Ok(built) => built,
            Err(error) => {
                outcome.require("the wallet result decodes", false, error);
                return outcome;
            }
        };
        match built.stage {
            ffi::STAGE_UNAVAILABLE => {
                outcome.skip(
                    "wallet build",
                    format!("im-wallet-4 fills nu8diff_wallet_build: {}", built.reason),
                );
                return outcome;
            }
            ffi::STAGE_EXCEPTION | ffi::STAGE_FATAL => {
                outcome.require(
                    "the wallet never aborts",
                    false,
                    format!("{}: {}", ffi::stage_name(built.stage), built.reason),
                );
                return outcome;
            }
            ffi::STAGE_OK => {}
            other => {
                outcome.skip(
                    "wallet build",
                    format!("{}: {}", ffi::stage_name(other), built.reason),
                );
                return outcome;
            }
        }
        // Status 0 is NU8DIFF_WALLET_BUILT; a refusal or a malformed request builds nothing.
        if built.status != 0 {
            outcome.agreed += 1;
            return outcome;
        }
        let coins: Option<Vec<_>> = built.coins.iter().map(crate::party::zakura::coin).collect();
        let Some(coins) = coins else {
            outcome.require(
                "the wallet's coins convert",
                false,
                "a coin Zakura cannot represent",
            );
            return outcome;
        };
        let env = match built.network {
            ffi::NETWORK_TESTNET => Env::testnet_nu8().at(built.next_height),
            _ => Env::nu8().at(built.next_height),
        };
        // The verifier takes the spent coins in input order.
        let Ok(tx) = crate::party::zakura::decode(&built.tx) else {
            outcome.require(
                "Zakura decodes the built transaction",
                false,
                "parse failed",
            );
            return outcome;
        };
        let ordered: Option<Vec<_>> = tx
            .inputs()
            .iter()
            .filter_map(zakura_chain::transparent::Input::outpoint)
            .chain(tx.pq_inputs().iter().map(|input| input.outpoint))
            .map(|outpoint| coins.iter().find(|c| c.outpoint == outpoint).cloned())
            .collect();
        let Some(ordered) = ordered else {
            outcome.require(
                "the request held every spent coin",
                false,
                "a coin is missing",
            );
            return outcome;
        };
        let verdict = ZAKURA.verify(&env, &built.tx, &ordered, Context::Mempool);
        outcome.require(
            "Zakura accepts the wallet's transaction (oracle W)",
            !matches!(verdict, Answer::Reject(_)),
            verdict.describe(),
        );
        outcome
    }
}

pub use linked::{bridge_abort, wallet_build};
