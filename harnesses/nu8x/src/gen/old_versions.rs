//! v5 and v6 transactions at NU8, signed with the NU8 branch ID: B2 rebuilt as v5 and v6
//! (case-2), and every ZIP 244 hash type on each (case-77).

use zakura_chain::transaction::HashType;

use super::{
    case,
    script::{op_true_p2sh, LegacyKey},
    tx::{output, LegacySigner, Spend, Version},
    Case, Ctx, Expected, Result, Step,
};

/// The value of each P2PKH coin.
const VALUE: i64 = 1_000_000;

/// Funds `count` P2PKH coins to `key` in one v7 transaction.
fn fund_p2pkh(
    ctx: &mut Ctx,
    key: &LegacyKey,
    count: usize,
) -> Result<(Step, Vec<crate::zakura::Coin>)> {
    let outputs = (0..count)
        .map(|_| output(VALUE, &key.p2pkh()))
        .collect::<Result<Vec<_>>>()?;
    let (step, coins, _) = super::fund(ctx, "fund", outputs, Vec::new())?;
    Ok((step, coins))
}

/// A one-input, one-output spend of `coin` signed with `hash_type`.
fn spend(
    key: &LegacyKey,
    coin: crate::zakura::Coin,
    version: Version,
    hash_type: u8,
) -> Result<zakura_chain::transaction::Transaction> {
    let mut spend = Spend::v7(op_true_p2sh()).with_version(version);
    spend.hash_type = hash_type;
    spend.inputs.push((coin, LegacySigner::P2pkh(key)));
    spend.build()
}

/// case-2: B2 as `version`, at the first block after NU8 activates.
fn at_nu8(ctx: &mut Ctx, version: Version) -> Result<Vec<Step>> {
    let key = ctx.legacy_key(0);
    let (fund, coins) = fund_p2pkh(ctx, &key, 1)?;
    let coin = coins[0].clone();
    let tx = spend(&key, coin.clone(), version, HashType::ALL.bits() as u8)?;
    Ok(vec![fund, Step::accept("spend", tx, vec![coin])])
}

/// The defined ZIP 244 hash types, which verify, and undefined ones, which give no digest.
const DEFINED: [u8; 6] = [0x01, 0x02, 0x03, 0x81, 0x82, 0x83];
const UNDEFINED: [u8; 3] = [0x00, 0x04, 0x84];

/// case-77: v5 and v6 legacy inputs at NU8 under each hash type.
fn sighash_types(ctx: &mut Ctx) -> Result<Vec<Step>> {
    let key = ctx.legacy_key(0);
    let types: Vec<u8> = DEFINED.iter().chain(&UNDEFINED).copied().collect();
    let (fund, coins) = fund_p2pkh(ctx, &key, 2 * types.len())?;
    let mut steps = vec![fund];
    let mut coins = coins.into_iter();
    for (version, name) in [(Version::V5, "v5"), (Version::V6, "v6")] {
        for &hash_type in &types {
            let coin = coins.next().expect("funded one coin per spend");
            let tx = spend(&key, coin.clone(), version, hash_type)?;
            let mut step = Step::accept(format!("{name}-hashtype-{hash_type:02x}"), tx, vec![coin]);
            if UNDEFINED.contains(&hash_type) {
                step.expect = Expected::Reject;
            }
            steps.push(step);
        }
    }
    Ok(steps)
}

/// The builders of this module.
pub fn cases() -> Vec<Case> {
    vec![
        case("v5-at-nu8", "case-2", "B2 as a v5 transaction signed with the NU8 branch ID", |ctx| {
            at_nu8(ctx, Version::V5)
        }),
        case("v6-at-nu8", "case-2", "B2 as a v6 transaction signed with the NU8 branch ID", |ctx| {
            at_nu8(ctx, Version::V6)
        }),
        case(
            "v5-v6-nu8-sighash",
            "case-77",
            "v5 and v6 P2PKH spends at NU8 under the six ZIP 244 hash types and the undefined 0x00, 0x04 and 0x84",
            sighash_types,
        ),
    ]
}

#[cfg(test)]
mod tests {
    use crate::gen::test_support::check;

    #[test]
    fn v5_is_accepted_at_nu8() {
        let outcomes = check("v5-at-nu8");
        assert!(matches!(
            outcomes[1].step.tx,
            zakura_chain::transaction::Transaction::V5 { .. }
        ));
    }

    #[test]
    fn v6_is_accepted_at_nu8() {
        let outcomes = check("v6-at-nu8");
        assert!(matches!(
            outcomes[1].step.tx,
            zakura_chain::transaction::Transaction::V6 { .. }
        ));
    }

    #[test]
    fn defined_hash_types_verify_and_undefined_ones_fail() {
        assert_eq!(check("v5-v6-nu8-sighash").len(), 19);
    }
}
