//! case-148: unmined PQ parents and package depth. A mempool holds a chain of PQ spends:
//! parent P pays a PQ output, child C spends it with a PQ input, grandchild G spends C's,
//! and great-grandchild D spends G's. Zakura's mempool holds a package of at most three
//! transactions (`MAX_MEMPOOL_PACKAGE_TRANSACTIONS`), so it takes P, C and G and refuses
//! D. A legacy input that names P's PQ output fails the coin-kind check.

use zakura_chain::{
    transaction::Transaction,
    transparent::{CreatedOutput, PqOutput},
};

use super::{
    case,
    script::{op_true_p2sh, pq_lock, PqKey},
    tx::{amount, LegacySigner, PqSigner, Spend},
    Case, Ctx, Expected, Result, Step,
};
use crate::zakura::Coin;

/// A spend of the PQ coin `coin` to one PQ output for `next`, with no change.
fn pass_on(coin: &Coin, key: &PqKey, next: &PqKey) -> Result<Transaction> {
    let mut spend = Spend::v7(op_true_p2sh());
    spend.change = None;
    spend.pq_inputs.push((coin.clone(), PqSigner::Single(key)));
    // Price the spend, then pay the rest to the next key.
    let lock = pq_lock(&next.single_body()?);
    spend.pq_outputs.push(PqOutput {
        value: amount(1)?,
        lock,
    });
    let fee = i64::from(zakura_chain::transaction::zip317::conventional_fee(
        &spend.build()?,
    ));
    spend.pq_outputs[0].value = amount(i64::from(coin.value()) - fee)?;
    spend.build()
}

/// The PQ output of `step`, as an unmined coin.
fn pq_coin(ctx: &Ctx, step: &Step) -> Coin {
    step.created(ctx.height())
        .into_iter()
        .find(|coin| matches!(coin.output, CreatedOutput::Pq(_)))
        .expect("the step pays a PQ output")
}

fn pq_package(ctx: &mut Ctx) -> Result<Vec<Step>> {
    let keys: Vec<PqKey> = (0..4).map(|n| ctx.pq_key(n)).collect();
    let coin = ctx.coins.take()?;
    let mut parent = Spend::v7(op_true_p2sh());
    parent.inputs.push((coin.clone(), LegacySigner::OpTrue));
    parent.pq_outputs.push(PqOutput {
        value: amount(10_000_000)?,
        lock: pq_lock(&keys[0].single_body()?),
    });
    let parent = Step::accept("parent", parent.build()?, vec![coin]).in_mempool();
    let mut steps = vec![parent.clone()];

    // A legacy input naming P's PQ output fails the kind check before any script runs.
    let parent_pq = pq_coin(ctx, &parent);
    let mut wrong_kind = Spend::v7(op_true_p2sh());
    wrong_kind
        .inputs
        .push((parent_pq.clone(), LegacySigner::OpTrue));
    let mut wrong_kind = Step::accept(
        "legacy-input-spends-pq",
        wrong_kind.build()?,
        vec![parent_pq.clone()],
    )
    .in_mempool();
    wrong_kind.expect = Expected::Reject;
    steps.push(wrong_kind);

    let mut coin = parent_pq;
    for (depth, label) in ["child", "grandchild", "great-grandchild"]
        .iter()
        .enumerate()
    {
        let tx = pass_on(&coin, &keys[depth], &keys[depth + 1])?;
        let mut step = Step::accept(*label, tx, vec![coin.clone()]).in_mempool();
        if depth == 2 {
            step.expect = Expected::Reject;
        }
        coin = pq_coin(ctx, &step);
        steps.push(step);
    }
    Ok(steps)
}

/// The builders of this module.
pub fn cases() -> Vec<Case> {
    vec![case(
        "pq-package",
        "case-148",
        "an unmined chain of PQ spends of three (accepted) and four (the fourth refused), and a legacy input naming a PQ coin",
        pq_package,
    )]
}

#[cfg(test)]
mod tests {
    use crate::gen::test_support::check;

    #[test]
    fn a_package_holds_three_transactions() {
        let outcomes = check("pq-package");
        let refused = &outcomes[4].zakura;
        assert!(
            format!("{refused:?}").contains("package")
                || format!("{refused:?}").contains("unconfirmed"),
            "{refused:?}"
        );
    }
}
