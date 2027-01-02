//! case-29: legacy output kinds in v7. One v7 transaction pays each kind, and a later v7
//! transaction spends every spendable one and pays an `OP_RETURN` output.

use super::{
    case,
    script::{multisig, op_true_p2sh, p2sh, push, LegacyKey, OP_RETURN, OP_TRUE},
    tx::{output, LegacySigner, Spend},
    Case, Ctx, Result, Step,
};

/// The value of each paid output.
const VALUE: i64 = 100_000;

/// `OP_RETURN` followed by a push of `len` bytes.
fn op_return(len: usize) -> Vec<u8> {
    let mut script = vec![OP_RETURN];
    if len > 0 {
        script.extend(push(&vec![0x5a; len]));
    }
    script
}

/// A script no standard template matches, which `OP_1` satisfies: `OP_1 OP_EQUAL`.
const NONSTANDARD: [u8; 2] = [OP_TRUE, 0x87];

fn legacy_kinds(ctx: &mut Ctx) -> Result<Vec<Step>> {
    let keys: Vec<LegacyKey> = (0..3).map(|n| ctx.legacy_key(n)).collect();
    let redeem = multisig(2, &keys);
    let p2pk = {
        let mut script = push(&keys[0].public_key());
        script.push(super::script::OP_CHECKSIG);
        script
    };
    let bare: Vec<Vec<u8>> = (1..=3u8)
        .map(|n| multisig(n, &keys[..usize::from(n)]))
        .collect();

    // The spendable kinds, in output order, with how to spend each.
    let mut kinds: Vec<(Vec<u8>, LegacySigner)> = vec![
        (keys[0].p2pkh(), LegacySigner::P2pkh(&keys[0])),
        (
            p2sh(&redeem),
            LegacySigner::P2shMultisig {
                redeem: redeem.clone(),
                keys: vec![&keys[0], &keys[1]],
            },
        ),
        (p2pk, LegacySigner::P2pk(&keys[0])),
    ];
    for (n, script) in bare.into_iter().enumerate() {
        kinds.push((
            script,
            LegacySigner::BareMultisig(keys[..=n].iter().collect()),
        ));
    }
    kinds.push((NONSTANDARD.to_vec(), LegacySigner::Raw(vec![OP_TRUE])));
    kinds.push((Vec::new(), LegacySigner::Raw(vec![OP_TRUE])));
    let spendable = kinds.len();

    let coin = ctx.coins.take()?;
    let mut pay = Spend::v7(op_true_p2sh());
    pay.inputs.push((coin.clone(), LegacySigner::OpTrue));
    for (script, _) in &kinds {
        pay.outputs.push(output(VALUE, script)?);
    }
    // OP_RETURN outputs of 0, 80 and 81 data bytes carry no value and leave no coin.
    for len in [0, 80, 81] {
        pay.outputs.push(output(0, &op_return(len))?);
    }
    let pay = Step::accept("pay", pay.build()?, vec![coin]);
    let created = pay.created(ctx.height());

    let mut spend = Spend::v7(op_true_p2sh());
    for ((_, signer), coin) in kinds.into_iter().zip(created.into_iter().take(spendable)) {
        spend.inputs.push((coin, signer));
    }
    spend.outputs.push(output(0, &op_return(80))?);
    let coins = spend.inputs.iter().map(|(coin, _)| coin.clone()).collect();
    let spend = Step::accept("spend", spend.build()?, coins);
    Ok(vec![pay, spend])
}

/// The builders of this module.
pub fn cases() -> Vec<Case> {
    vec![case(
        "legacy-kinds",
        "case-29",
        "v7 pays P2PKH, P2SH multisig, P2PK, bare 1-of-1 to 3-of-3 multisig, nonstandard, empty and OP_RETURN outputs, then spends every spendable one",
        legacy_kinds,
    )]
}

#[cfg(test)]
mod tests {
    use crate::gen::test_support::check;

    #[test]
    fn every_spendable_kind_is_spent_in_v7() {
        let outcomes = check("legacy-kinds");
        assert_eq!(outcomes[1].step.tx.inputs().len(), 8);
    }
}
