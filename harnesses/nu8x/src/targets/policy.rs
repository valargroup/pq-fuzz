//! `nu8x_sigops`, `nu8x_coinbase` and `nu8x_policy`: the targets that compare numbers.
//!
//! - `nu8x_sigops` (case-63, case-64, case-208, oracle F): the legacy, P2SH and PQ signature
//!   operation counts of a raw or structured transaction over stand-in coins (an `OP_TRUE`
//!   P2SH coin per legacy input, so the count reads each input's last push as its redeem
//!   script, and a PQ coin committing to each PQ input's revealed body). Parties:
//!   `zakura-script` and `nu8diff_sigops`. The v7 PQ count waits for `scripts-1`.
//! - `nu8x_coinbase` (case-20 to case-27, case-151 to case-155, case-216, oracle V): a v5 or
//!   v7 coinbase from Zakura's and Common's builders with a changed value, fee or NSM
//!   balance. Parties: Zakura's coinbase rules, `block_subsidy` and `miner_fees_are_valid`,
//!   and `nu8diff_check_coinbase`, which waits for `pools-1`.
//! - `nu8x_policy` (case-205 to case-207, case-209, oracle V on standardness, F on the
//!   numbers): Zakura's `standardness` and ZIP 317 numbers against `nu8diff_policy`.

use zakura_chain::{amount::Amount, serialization::ZcashSerialize, transaction::Transaction};

use super::{spend, structured_v7, Reader};
use crate::{
    gen::{coinbase, CoinSource, Ctx},
    party::{
        zakura::{decode, stand_in_coins, ZAKURA},
        zcashd,
        zcashd::ZCASHD,
        Answer, Env, Outcome, Party, Policy,
    },
    zakura::DEFAULT_NU8_HEIGHT,
};

/// The target `nu8x_sigops`. The first byte picks raw bytes or the structured v7 builder.
pub fn sigops(data: &[u8]) -> Outcome {
    let mut outcome = Outcome::default();
    let Some((&selector, rest)) = data.split_first() else {
        return outcome;
    };
    let bytes = if selector & 1 == 0 {
        rest.to_vec()
    } else {
        match structured_v7(rest) {
            Some(tx) => tx
                .zcash_serialize_to_vec()
                .expect("writing to a vector succeeds"),
            None => return outcome,
        }
    };
    let Ok(tx) = decode(&bytes) else {
        return outcome;
    };
    let coins = stand_in_coins(&tx, Env::nu8().height);
    let zakura = ZAKURA.sigops(&bytes, &coins);
    let zcashd = ZCASHD.sigops(&bytes, &coins);
    outcome.require(
        "zcashd-compat never aborts",
        !zcashd::aborted(&zcashd),
        zcashd.describe(),
    );
    if let Answer::Skip(reason) = &zcashd {
        outcome.skip("sigops", format!("zcashd: {reason}"));
    }
    let (z, d) = (zakura.value(), zcashd.value());
    outcome.values(
        "legacy sigops",
        &[
            ("zakura", z.map(|s| s.legacy)),
            ("zcashd", d.map(|s| s.legacy)),
        ],
    );
    outcome.values(
        "P2SH sigops",
        &[("zakura", z.map(|s| s.p2sh)), ("zcashd", d.map(|s| s.p2sh))],
    );
    outcome.values(
        "PQ sigops",
        &[("zakura", z.map(|s| s.pq)), ("zcashd", d.map(|s| s.pq))],
    );
    outcome
}
