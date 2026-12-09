//! Transactions that move value between pools: every pool at once (case-84), every subset
//! of the effect bundles (case-11), and PQ value into and out of shielded pools (case-85).

use zakura_chain::{
    transaction::{v7::V7Fields, LockTime, Transaction},
    transparent::PqOutput,
};

use super::{
    case, fund, needs_synthetic,
    script::{pq_lock, LegacyKey, PqKey},
    shielded::{Change, Shielded},
    tx::{amount, output},
    Case, Ctx, Error, Result, Step,
};

/// The P2PKH and PQ coins a mixed transaction spends.
struct Funded {
    steps: Vec<Step>,
    legacy: Option<(zakura_chain::transparent::Output, crate::zakura::Coin)>,
    pq: Option<crate::zakura::Coin>,
}

/// Funds a P2PKH coin of `legacy` zatoshis to `key` and a single-key PQ coin of `pq`
/// zatoshis to `pq_key`, skipping either when its value is zero.
fn fund_pair(
    ctx: &mut Ctx,
    key: &LegacyKey,
    pq_key: &PqKey,
    legacy: i64,
    pq: i64,
) -> Result<Funded> {
    let legacy_outputs = if legacy > 0 {
        vec![output(legacy, &key.p2pkh())?]
    } else {
        Vec::new()
    };
    let pq_outputs = if pq > 0 {
        vec![PqOutput {
            value: amount(pq)?,
            lock: pq_lock(&pq_key.single_body()?),
        }]
    } else {
        Vec::new()
    };
    let (step, legacy_coins, pq_coins) = fund(ctx, "fund", legacy_outputs.clone(), pq_outputs)?;
    Ok(Funded {
        steps: vec![step],
        legacy: legacy_outputs.into_iter().zip(legacy_coins).next(),
        pq: pq_coins.into_iter().next(),
    })
}

/// case-84: one v7 transaction with a legacy input, a PQ input, a legacy output, a PQ
/// output, a Sapling spend and output, Orchard actions, Ironwood actions with cross-address
/// transfers enabled, and a fee delta, every slot signed and proven.
fn all_pools(ctx: &mut Ctx) -> Result<Vec<Step>> {
    needs_synthetic(ctx, "all-pools")?;
    let key = ctx.legacy_key(0);
    let pq_key = ctx.pq_key(0);
    let payee = ctx.pq_key(1);
    let Funded {
        mut steps,
        legacy,
        pq,
    } = fund_pair(ctx, &key, &pq_key, 1_000_000, 1_000_000)?;
    let (_, legacy) = legacy.expect("funded");
    let shielded = Shielded {
        p2pkh_inputs: vec![(legacy, &key)],
        pq_inputs: vec![(pq.expect("funded"), &pq_key)],
        pq_outputs: vec![(pq_lock(&payee.single_body()?), 600_000)],
        sapling_spends: vec![200_000],
        sapling_outputs: vec![150_000],
        orchard_spends: vec![200_000],
        orchard_outputs: vec![150_000],
        ironwood_spends: vec![200_000],
        ironwood_outputs: vec![300_000],
        change: Change::OpTrue,
        ..Shielded::default()
    };
    let (tx, coins) = shielded.build(&ctx.network, ctx.height().0)?;
    steps.push(Step::accept("all-pools", tx, coins));
    Ok(steps)
}

/// The effect bundles a presence mask selects: bit 0 transparent, bit 1 Sapling, bit 2
/// Orchard, bit 3 Ironwood.
const TRANSPARENT: u8 = 1;
const SAPLING: u8 = 2;
const ORCHARD: u8 = 4;
const IRONWOOD: u8 = 8;

/// case-11: one transaction with exactly the effect bundles in `mask`, each moving value,
/// and a fee delta. Mask 0 has no effect bundle, so no input or output.
fn presence(ctx: &mut Ctx, mask: u8) -> Result<Vec<Step>> {
    if mask == 0 {
        // No bundle moves value, so the transaction states no delta at all.
        let tx = Transaction::V7 {
            network_upgrade: zakura_chain::parameters::NetworkUpgrade::Nu8,
            lock_time: LockTime::unlocked(),
            expiry_height: zakura_chain::block::Height(0),
            inputs: Vec::new(),
            outputs: Vec::new(),
            sapling_shielded_data: None,
            orchard_shielded_data: None,
            ironwood_shielded_data: None,
            v7_fields: Box::new(V7Fields::default()),
        };
        return Ok(vec![Step::reject("presence-0", tx, Vec::new())]);
    }
    if mask & (SAPLING | ORCHARD | IRONWOOD) != 0 {
        needs_synthetic(ctx, "a presence mask with a shielded bundle")?;
    }
    let key = ctx.legacy_key(0);
    let pq_key = ctx.pq_key(0);
    let mut steps = Vec::new();
    let mut shielded = Shielded::default();
    if mask & TRANSPARENT != 0 {
        let funded = fund_pair(ctx, &key, &pq_key, 1_000_000, 0)?;
        steps = funded.steps;
        shielded.p2pkh_inputs = vec![(funded.legacy.expect("funded").1, &key)];
    }
    if mask & SAPLING != 0 {
        shielded.sapling_spends = vec![200_000];
        // With Orchard and no transparent or Ironwood bundle, the change goes to Orchard.
        // Sapling then keeps its value, so that no net value enters Orchard (NU6.3).
        let sapling_out = if mask & (TRANSPARENT | IRONWOOD | ORCHARD) == ORCHARD {
            200_000
        } else {
            100_000
        };
        shielded.sapling_outputs = vec![sapling_out];
    }
    if mask & ORCHARD != 0 {
        shielded.orchard_spends = vec![200_000];
        shielded.orchard_outputs = vec![100_000];
    }
    if mask & IRONWOOD != 0 {
        shielded.ironwood_spends = vec![200_000];
        shielded.ironwood_outputs = vec![100_000];
    }
    // The change stays in a bundle the mask selects, so no other bundle appears.
    shielded.change = if mask & TRANSPARENT != 0 {
        Change::OpTrue
    } else if mask & IRONWOOD != 0 {
        Change::Ironwood
    } else if mask & ORCHARD != 0 {
        Change::Orchard
    } else {
        Change::Sapling
    };
    let (tx, coins) = shielded.build(&ctx.network, ctx.height().0)?;
    steps.push(Step::accept(format!("presence-{mask}"), tx, coins));
    Ok(steps)
}

/// case-85 (a): a single-key PQ input pays only into `change`'s pool, Ironwood here.
fn pq_into(ctx: &mut Ctx, change: Change, label: &str) -> Result<Vec<Step>> {
    let key = ctx.legacy_key(0);
    let pq_key = ctx.pq_key(0);
    let Funded { mut steps, pq, .. } = fund_pair(ctx, &key, &pq_key, 0, 1_000_000)?;
    let shielded = Shielded {
        pq_inputs: vec![(pq.expect("funded"), &pq_key)],
        change,
        ..Shielded::default()
    };
    let (tx, coins) = shielded.build(&ctx.network, ctx.height().0)?;
    steps.push(Step::accept(label, tx, coins));
    Ok(steps)
}

/// PQ value into Sapling or Orchard. Zakura's pin cannot build either: Common's builder
/// refuses a net Sapling deposit from NU8 (`SaplingDeposit`) and a negative Orchard balance
/// from NU6.3 (`OrchardBalanceNegative`). Zakura's
/// verifier rejects both as well (`check::disabled_add_to_sapling_pool`,
/// `check::disabled_add_to_orchard_pool`). So this builder reports the refusal.
fn pq_into_closed_pool(ctx: &mut Ctx, change: Change, label: &str) -> Result<Vec<Step>> {
    match pq_into(ctx, change, label) {
        Ok(_) => Err(Error::new(format!(
            "{label}: Common built a transaction that NU8 forbids; update this builder"
        ))),
        Err(refusal)
            if refusal.0.contains("SaplingDeposit")
                || refusal.0.contains("OrchardBalanceNegative") =>
        {
            Err(Error::new(format!(
                "{label}: Zakura's pin refuses to build it ({refusal}); NU8 accepts no net value \
             into Sapling and NU6.3 none into Orchard"
            )))
        }
        Err(other) => Err(other),
    }
}

/// case-85 (b): a Sapling spend funds PQ outputs only, so the transparent bundle has
/// outputs only and no `lock_time`.
fn shielded_to_pq(ctx: &mut Ctx) -> Result<Vec<Step>> {
    needs_synthetic(ctx, "shielded-to-pq")?;
    let payee = ctx.pq_key(1);
    let lock = pq_lock(&payee.single_body()?);
    let shielded = Shielded {
        sapling_spends: vec![500_000],
        pq_outputs: vec![(lock, 200_000)],
        change: Change::Pq(lock),
        ..Shielded::default()
    };
    let (tx, coins) = shielded.build(&ctx.network, ctx.height().0)?;
    Ok(vec![Step::accept("shielded-to-pq", tx, coins)])
}

/// The builders of this module.
pub fn cases() -> Vec<Case> {
    let mut cases = vec![
        case(
            "all-pools",
            "case-84",
            "one v7 transaction with legacy, PQ, Sapling, Orchard and Ironwood parts and real proofs",
            all_pools,
        ),
        case(
            "pq-to-sapling",
            "case-85",
            "a PQ input pays a Sapling output only; Zakura's pin refuses to build it (NU8)",
            |ctx| pq_into_closed_pool(ctx, Change::Sapling, "pq-to-sapling"),
        ),
        case(
            "pq-to-orchard",
            "case-85",
            "(a) a PQ input pays an Orchard output only; Zakura's pin refuses to build it (NU6.3)",
            |ctx| pq_into_closed_pool(ctx, Change::Orchard, "pq-to-orchard"),
        ),
        case(
            "pq-to-ironwood",
            "case-85",
            "(a) a PQ input pays an Ironwood output only",
            |ctx| pq_into(ctx, Change::Ironwood, "pq-to-ironwood"),
        ),
        case(
            "shielded-to-pq",
            "case-85",
            "(b) a Sapling spend pays PQ outputs only, so the transaction has no lock_time",
            shielded_to_pq,
        ),
    ];
    for mask in 0..16u8 {
        cases.push(case(
            format!("presence-{mask}"),
            "case-11",
            format!(
                "effect bundles {}{}{}{} (bits transparent, Sapling, Orchard, Ironwood) with a fee delta",
                mask & TRANSPARENT,
                (mask & SAPLING) >> 1,
                (mask & ORCHARD) >> 2,
                (mask & IRONWOOD) >> 3
            ),
            move |ctx| presence(ctx, mask),
        ));
    }
    cases
}

#[cfg(test)]
mod tests {
    use crate::gen::test_support::check;

    /// One transaction carries every pool, with real Sapling, Orchard and Ironwood proofs.
    #[test]
    fn all_pools_is_accepted() {
        let outcomes = check("all-pools");
        let tx = &outcomes.last().expect("two steps").step.tx;
        assert!(tx.has_sapling_shielded_data());
        assert!(tx.orchard_shielded_data().is_some());
        assert!(!tx.pq_inputs().is_empty() && !tx.pq_outputs().is_empty());
        assert!(!tx.inputs().is_empty() && !tx.outputs().is_empty());
    }

    /// Mask 0 has nothing to spend, and a transparent-only mask needs no proof.
    #[test]
    fn presence_without_shielded_bundles() {
        check("presence-0");
        check("presence-1");
    }

    /// One shielded bundle with one proof, beside a transparent bundle.
    #[test]
    fn presence_with_ironwood() {
        let outcomes = check("presence-9");
        let tx = &outcomes.last().expect("two steps").step.tx;
        assert!(tx.ironwood_shielded_data().is_some());
        assert!(!tx.has_sapling_shielded_data() && tx.orchard_shielded_data().is_none());
    }

    /// Without a transparent or Ironwood bundle, no net value may enter Orchard.
    #[test]
    fn presence_with_sapling_and_orchard() {
        let outcomes = check("presence-6");
        let tx = &outcomes.last().expect("one step").step.tx;
        assert!(tx.has_sapling_shielded_data() && tx.orchard_shielded_data().is_some());
        assert!(tx.inputs().is_empty() && tx.ironwood_shielded_data().is_none());
    }

    /// Builds `name` and returns its error.
    fn refusal(name: &str) -> String {
        let case = crate::gen::find(name).expect("the case exists");
        let mut ctx = crate::gen::Ctx::new(300, 1, crate::gen::CoinSource::Synthetic { next: 0 });
        match (case.build)(&mut ctx) {
            Ok(_) => panic!("{name} built a transaction NU8 forbids"),
            Err(error) => error.0,
        }
    }

    #[test]
    fn pq_into_sapling_cannot_be_built() {
        assert!(refusal("pq-to-sapling").contains("SaplingDeposit"));
    }

    #[test]
    fn pq_into_orchard_cannot_be_built() {
        assert!(refusal("pq-to-orchard").contains("OrchardBalanceNegative"));
    }

    #[test]
    fn pq_into_ironwood_is_accepted() {
        check("pq-to-ironwood");
    }

    #[test]
    fn sapling_into_pq_is_accepted() {
        let outcomes = check("shielded-to-pq");
        let tx = &outcomes[0].step.tx;
        assert!(tx.inputs().is_empty() && tx.pq_inputs().is_empty());
        assert_eq!(tx.pq_outputs().len(), 2);
    }
}
