//! `nu8x_tx_rules`: a transaction's own rules at a height around NU8, in block and
//! mempool context (reuses #39's lanes; cases 1, 3, 6, 95, 114, 120, 216 and the layout
//! rows).
//!
//! Input: one selector byte, then the transaction. The selector's low two bits pick the
//! height (H − 1, H, H + 1 or H + 10, for NU8 at H), and bit 2 the context.
//!
//! Parties: Zakura's quick checks (its verifier with stand-in coins, counting only the
//! errors of the checks before the coin lookup, `party::zakura::is_rule_error`), Common's
//! ZIP 248 local rules, and zcashd-compat's `CheckTransactionWithoutProofVerification` and
//! `ContextualCheckTransaction` with `isMined` true (block) or false (mempool). Oracle V.

use crate::party::{
    common::COMMON, zakura::ZAKURA, zcashd, zcashd::ZCASHD, Context, Env, Outcome, Party,
};

/// The height offsets from NU8 activation that the selector picks.
pub const OFFSETS: [i64; 4] = [-1, 0, 1, 10];

/// The target.
pub fn tx_rules(data: &[u8]) -> Outcome {
    let Some((&selector, tx)) = data.split_first() else {
        return Outcome::default();
    };
    let base = Env::nu8();
    let height = i64::from(base.nu8_height()) + OFFSETS[usize::from(selector & 3)];
    let env = base.at(u32::try_from(height).expect("positive"));
    let context = if selector & 4 == 0 {
        Context::Block
    } else {
        Context::Mempool
    };
    check(&env, tx, context)
}

/// Compares the three parties' rule verdicts on `tx`.
pub fn check(env: &Env, tx: &[u8], context: Context) -> Outcome {
    let mut outcome = Outcome::default();
    let zcashd = ZCASHD.check_tx(env, tx, context);
    outcome.require(
        "zcashd-compat never aborts",
        !zcashd::aborted(&zcashd),
        zcashd.describe(),
    );
    outcome.verdicts(
        &format!("rules at height {} in {context:?}", env.height),
        &[
            ("zakura", ZAKURA.check_tx(env, tx, context)),
            ("common", COMMON.check_tx(env, tx, context)),
            ("zcashd", zcashd),
        ],
    );
    outcome
}
