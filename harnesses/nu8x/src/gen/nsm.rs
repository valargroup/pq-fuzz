//! case-95: the ZIP 233 NSM delta of a non-coinbase v7 transaction.

use zakura_chain::transaction::v7::ValueDeltas;

use super::{
    case,
    script::{op_true_p2sh, p2sh, OP_RETURN},
    tx::{output, signed, LegacySigner, Spend},
    Case, Ctx, Expected, Result, Step,
};

/// One spend of a fresh `OP_TRUE` coin, adjusted by `edit`.
fn nsm_spend(
    ctx: &mut Ctx,
    label: &str,
    expect: Expected,
    edit: impl FnOnce(&mut Spend, i64),
) -> Result<Step> {
    let coin = ctx.coins.take()?;
    let value = i64::from(coin.value());
    let mut spend = Spend::v7(op_true_p2sh());
    spend.inputs.push((coin.clone(), LegacySigner::OpTrue));
    edit(&mut spend, value);
    let mut step = Step::accept(label, spend.build()?, vec![coin]);
    step.expect = expect;
    Ok(step)
}

fn nsm_remove(ctx: &mut Ctx) -> Result<Vec<Step>> {
    // A fixed fee keeps the deltas of (c) and (e) exact.
    const FEE: i64 = 10_000;
    Ok(vec![
        // (a) No removal: no NSM delta.
        nsm_spend(ctx, "absent", Expected::Accept, |_, _| {})?,
        // (b) Remove one zatoshi.
        nsm_spend(ctx, "remove-1", Expected::Accept, |spend, _| {
            spend.nsm_removal = 1
        })?,
        // (c) Remove all that the fee leaves, with no output besides the removal.
        nsm_spend(ctx, "remove-all", Expected::Accept, |spend, value| {
            spend.change = None;
            spend.fee = super::tx::Fee::Exact(FEE);
            spend.nsm_removal = value - FEE;
        })?,
        // (d) An NSM delta of +1 adds value: V7NsmAddsValue.
        nsm_spend(ctx, "adds-1", Expected::Reject, |spend, _| {
            spend.nsm_removal = -1
        })?,
        // (e) Remove the inputs plus one: the deltas cannot balance.
        nsm_spend(ctx, "unbalanced", Expected::Reject, |spend, value| {
            spend.change = None;
            spend.fee = super::tx::Fee::Exact(0);
            spend.deltas = Some(ValueDeltas {
                transparent: signed(value).expect("a valid delta"),
                nsm: signed(-(value + 1)).expect("a valid delta"),
                ..ValueDeltas::default()
            });
        })?,
        // (f) A payment to ZIP 1018's NSM removal address, P2SH of `OP_RETURN`, is an
        // ordinary output.
        nsm_spend(ctx, "removal-address", Expected::Accept, |spend, _| {
            spend
                .outputs
                .push(output(50_000, &p2sh(&[OP_RETURN])).expect("a valid output"));
        })?,
    ])
}

/// The builders of this module.
pub fn cases() -> Vec<Case> {
    vec![case(
        "nsm-remove",
        "case-95",
        "ZIP 233 removals in non-coinbase v7 transactions: absent, 1, all, +1, unbalanced, and the ZIP 1018 removal address",
        nsm_remove,
    )]
}

#[cfg(test)]
mod tests {
    use crate::gen::test_support::check;

    #[test]
    fn removals_follow_zip_233() {
        let outcomes = check("nsm-remove");
        assert_eq!(outcomes.len(), 6);
        assert!(
            outcomes[3].zakura != outcomes[4].zakura,
            "(d) and (e) fail different rules"
        );
    }
}
