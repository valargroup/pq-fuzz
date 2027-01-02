//! case-89: fees between 400 and 1,000 zatoshis per ZIP 317 action, on a single-key PQ
//! spend (B1), a legacy v7 spend (B2) and a v5 P2PKH spend, each relayed to a mempool.
//!
//! Zakura's mempool takes 400 per action (`zip317::MARGINAL_FEE`), so it accepts every
//! row. zcashd-compat's mempool counts 1,000 per action unpaid, so the pair splits below
//! 1,000 (G5). A 399-per-action row is the control that Zakura rejects.

use zakura_chain::transparent::PqOutput;

use super::{
    case,
    script::{op_true_p2sh, pq_lock},
    tx::{amount, output, Fee, LegacySigner, PqSigner, Spend, Version},
    Case, Ctx, Expected, Result, Step,
};

/// The value of each funded coin. A PQ spend at 1,000 per action pays about 53,000, and the
/// full sweep's 1,806 coins fit in one 10 ZEC coin.
const VALUE: i64 = 100_000;

/// The per-action fees of the full sweep: the 399 control, 400 to 999, and 1,000.
pub fn full_sweep() -> Vec<i64> {
    (399..=1_000).collect()
}

/// One transaction of each kind per fee in `per_action`.
pub fn fee_sweep(ctx: &mut Ctx, per_action: &[i64]) -> Result<Vec<Step>> {
    let key = ctx.legacy_key(0);
    let pq_key = ctx.pq_key(0);
    let n = per_action.len();
    let legacy = (0..2 * n)
        .map(|_| output(VALUE, &key.p2pkh()))
        .collect::<Result<Vec<_>>>()?;
    let lock = pq_lock(&pq_key.single_body()?);
    let pq = (0..n)
        .map(|_| {
            Ok(PqOutput {
                value: amount(VALUE)?,
                lock,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let (fund, legacy_coins, pq_coins) = super::fund(ctx, "fund", legacy, pq)?;
    let mut steps = vec![fund];
    for (i, &fee) in per_action.iter().enumerate() {
        let expect = if fee >= 400 {
            Expected::Accept
        } else {
            Expected::Reject
        };
        let rows: [(&str, Spend); 3] = [
            ("b1", {
                let mut spend = Spend::v7(op_true_p2sh());
                spend
                    .pq_inputs
                    .push((pq_coins[i].clone(), PqSigner::Single(&pq_key)));
                spend
            }),
            ("b2", {
                let mut spend = Spend::v7(op_true_p2sh());
                spend
                    .inputs
                    .push((legacy_coins[2 * i].clone(), LegacySigner::P2pkh(&key)));
                spend
            }),
            ("v5", {
                let mut spend = Spend::v7(op_true_p2sh()).with_version(Version::V5);
                spend
                    .inputs
                    .push((legacy_coins[2 * i + 1].clone(), LegacySigner::P2pkh(&key)));
                spend
            }),
        ];
        for (kind, mut spend) in rows {
            spend.fee = Fee::PerAction(fee);
            let coins = spend
                .inputs
                .iter()
                .map(|(coin, _)| coin.clone())
                .chain(spend.pq_inputs.iter().map(|(coin, _)| coin.clone()))
                .collect();
            let mut step =
                Step::accept(format!("{kind}-{fee}"), spend.build()?, coins).in_mempool();
            step.expect = expect;
            steps.push(step);
        }
    }
    Ok(steps)
}

/// The builders of this module.
pub fn cases() -> Vec<Case> {
    vec![case(
        "fee-sweep",
        "case-89",
        "B1, B2 and v5 spends paying 399 (control) and 400 to 1,000 zatoshis per action, into a mempool",
        |ctx| fee_sweep(ctx, &full_sweep()),
    )]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gen::{run, CoinSource};

    /// The case's three fees and the control, without the 600 rows between.
    #[test]
    fn zakura_takes_400_per_action() {
        let mut ctx = Ctx::new(300, 1, CoinSource::Synthetic { next: 0 });
        let steps = fee_sweep(&mut ctx, &[399, 400, 999, 1_000]).unwrap();
        for outcome in run(&ctx, &steps) {
            assert_eq!(
                outcome.zakura.accepted(),
                outcome.step.expect == Expected::Accept,
                "{}: {:?}",
                outcome.step.label,
                outcome.zakura
            );
        }
    }

    /// The full sweep's coins fit in one funding coin.
    #[test]
    fn the_full_sweep_builds() {
        let mut ctx = Ctx::new(300, 1, CoinSource::Synthetic { next: 0 });
        let steps = fee_sweep(&mut ctx, &full_sweep()).unwrap();
        assert_eq!(steps.len(), 1 + 3 * 602);
    }
}
