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
        is_v7,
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

/// The target `nu8x_coinbase`.
pub fn coinbase(data: &[u8]) -> Outcome {
    let mut outcome = Outcome::default();
    let mut r = Reader::new(data);
    let ctx = Ctx::new(DEFAULT_NU8_HEIGHT, 1, CoinSource::Synthetic { next: 0 });
    let env = Env::nu8().at(ctx.height().0);
    let fees = i64::from(r.below(100_000));
    let data_len = usize::from(r.small(100));
    let coinbase_data = r.take(data_len).to_vec();
    let built = if r.small(4) == 0 {
        coinbase::v5(&ctx, fees, coinbase_data)
    } else {
        coinbase::v7(&ctx, fees, coinbase_data)
    };
    let Ok(mut tx) = built else {
        return outcome;
    };
    // Claimed fees: those the coinbase collects, or a nearby amount.
    let claimed = match r.small(4) {
        0 => fees.saturating_sub(1 + i64::from(r.small(100))).max(0),
        1 => fees + 1 + i64::from(r.small(100)),
        _ => fees,
    };
    if r.small(4) == 0 {
        let change = i64::from(r.small(3)) - 1;
        if let Transaction::V5 { outputs, .. } | Transaction::V7 { outputs, .. } = &mut tx {
            if let Some(output) = outputs.first_mut() {
                if let Ok(value) = Amount::try_from(i64::from(output.value) + change) {
                    output.value = value;
                }
            }
        }
    }
    let nsm = if r.small(8) == 0 {
        i64::from(r.below(1_000_000))
    } else {
        0
    };
    let bytes = tx
        .zcash_serialize_to_vec()
        .expect("writing to a vector succeeds");
    let zakura = ZAKURA.coinbase(&env, &bytes, claimed, nsm, 0);
    let zcashd = ZCASHD.coinbase(&env, &bytes, claimed, nsm, 0);
    outcome.require(
        "zcashd-compat never aborts",
        !zcashd::aborted(&zcashd),
        zcashd.describe(),
    );
    outcome.verdicts(
        &format!(
            "coinbase at height {} with fees {claimed} and NSM balance {nsm}",
            env.height
        ),
        &[("zakura", zakura), ("zcashd", zcashd)],
    );
    outcome
}

/// The target `nu8x_policy`. The first byte picks a signed spend plan or raw bytes; the
/// next four give the fee.
pub fn policy(data: &[u8]) -> Outcome {
    let mut outcome = Outcome::default();
    let mut r = Reader::new(data);
    let selector = r.u8();
    let fee = i64::from(r.below(1_000_000));
    let (env, bytes) = if selector & 1 == 0 {
        (Env::nu8(), r.rest().to_vec())
    } else {
        match spend::any_plan(r.rest()) {
            Some(plan) => (plan.env, plan.bytes()),
            None => return outcome,
        }
    };
    // Zakura's mempool refuses a v7 transaction before NU8 in its verifier, before its
    // policy runs, so Zakura's policy takes no height; `nu8x_tx_rules` compares that.
    if is_v7(&bytes) && env.height < env.nu8_height() {
        outcome.skip(
            "policy",
            "a v7 transaction before NU8: compared by nu8x_tx_rules",
        );
        return outcome;
    }
    let zakura = ZAKURA.policy(&env, &bytes, fee);
    let zcashd = ZCASHD.policy(&env, &bytes, fee);
    outcome.require(
        "zcashd-compat never aborts",
        !zcashd::aborted(&zcashd),
        zcashd.describe(),
    );
    if let Answer::Skip(reason) = &zcashd {
        outcome.skip("policy", format!("zcashd: {reason}"));
    }
    let both = |f: &dyn Fn(&Policy) -> String| -> Vec<(&str, Option<String>)> {
        vec![
            ("zakura", zakura.value().map(f)),
            ("zcashd", zcashd.value().map(f)),
        ]
    };
    outcome.values("standard", &both(&|p| p.nonstandard.is_none().to_string()));
    outcome.values("dust outputs", &both(&|p| p.dust_outputs.to_string()));
    outcome.values(
        "conventional actions",
        &both(&|p| p.conventional_actions.to_string()),
    );
    outcome.values(
        "conventional fee",
        &both(&|p| p.conventional_fee.to_string()),
    );
    outcome.values("unpaid actions", &both(&|p| p.unpaid_actions.to_string()));
    outcome
}
