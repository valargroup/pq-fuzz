//! Block sigop totals: transaction sets whose signature operations, as Zakura's block
//! verifier sums them, total 19,999, 20,000 and 20,001 (case-123), and sets whose bytes
//! hold check opcodes that are not script (case-172).
//!
//! Each set's last member is a filler: a spend of an `OP_TRUE` coin whose outputs carry
//! `OP_CHECKSIG` bytes, one legacy sigop each. The builder asks Zakura how many sigops the
//! other members have, then sizes the filler to reach the target. Each set starts with a
//! coinbase that claims the subsidy and every member's fee. A set's records name it in
//! `set`; `fz-peer`'s crafter assembles each set into one block.

use zakura_chain::{
    transaction::Transaction,
    transparent::{PqLock, PqOutput, PqParameters},
};
use zcash_transparent::pq::output::commitment_to;

use super::{
    case, coinbase,
    script::{multisig, op_true_p2sh, p2sh, pq_lock, PqKey, OP_CHECKSIG},
    tx::{amount, output, LegacySigner, PqSigner, Spend},
    Case, Ctx, Error, Expected, Result, SetInfo, Step,
};
use crate::zakura::{self, Coin, Verdict};

/// Zakura's sigop count and fee for `tx` spending `coins`, from its block verifier's view.
fn sigops_and_fee(ctx: &Ctx, tx: &Transaction, coins: &[Coin]) -> Result<(u32, i64)> {
    match zakura::verify_in_block(&ctx.network, tx, coins, ctx.height()) {
        Verdict::Accept { sigops, fee } => Ok((sigops, fee.unwrap_or(0))),
        Verdict::Reject(error) => Err(Error::new(format!("a set member is invalid: {error}"))),
    }
}

/// Builds a set's coinbase from the fees of its other transactions.
type MakeCoinbase<'a> = &'a dyn Fn(&Ctx, i64) -> Result<Transaction>;

/// A spend of a fresh `OP_TRUE` coin whose outputs carry `checks` `OP_CHECKSIG` bytes, plus
/// `p2pkh` P2PKH outputs.
fn filler(ctx: &mut Ctx, checks: u32, p2pkh: u32) -> Result<(Transaction, Vec<Coin>)> {
    let coin = ctx.coins.take()?;
    let mut spend = Spend::v7(op_true_p2sh());
    spend.inputs.push((coin.clone(), LegacySigner::OpTrue));
    // Keep each script under 10,000 bytes, as a script a node might execute would be.
    let mut left = checks as usize;
    while left > 0 {
        let n = left.min(9_000);
        spend.outputs.push(output(1_000, &vec![OP_CHECKSIG; n])?);
        left -= n;
    }
    let key = ctx.legacy_key(15);
    for _ in 0..p2pkh {
        spend.outputs.push(output(1_000, &key.p2pkh())?);
    }
    Ok((spend.build()?, vec![coin]))
}

/// Adds a coinbase, `members` and a filler to `steps` as set `id`, so the set totals
/// `target` sigops. `extra_p2pkh` P2PKH outputs on the filler count toward the target. The
/// coinbase claims the fees of the members and the filler.
#[allow(clippy::too_many_arguments)]
fn finish_set(
    ctx: &mut Ctx,
    steps: &mut Vec<Step>,
    id: &str,
    coinbase: MakeCoinbase,
    members: &[(String, Transaction, Vec<Coin>)],
    target: u32,
    extra_p2pkh: u32,
    expect: Expected,
    note: &str,
) -> Result<()> {
    // A coinbase's sigops do not depend on the fees it claims.
    let (mut total, _) = sigops_and_fee(ctx, &coinbase(ctx, 0)?, &[])?;
    let mut fees = 0;
    for (_, tx, coins) in members {
        let (sigops, fee) = sigops_and_fee(ctx, tx, coins)?;
        total += sigops;
        fees += fee;
    }
    let checks = target
        .checked_sub(total + extra_p2pkh)
        .ok_or_else(|| Error::new(format!("set {id} already has {total} sigops")))?;
    let (filler, filler_coins) = filler(ctx, checks, extra_p2pkh)?;
    fees += sigops_and_fee(ctx, &filler, &filler_coins)?.1;
    let set = SetInfo {
        id: id.to_string(),
        expect,
        note: format!("{note}; Zakura sums {target} sigops"),
    };
    let all = std::iter::once(("coinbase".to_string(), coinbase(ctx, fees)?, Vec::new()))
        .chain(members.iter().cloned())
        .chain([("filler".to_string(), filler, filler_coins)]);
    for (label, tx, coins) in all {
        let mut step = Step::accept(format!("{id}-{label}"), tx, coins);
        step.set = Some(set.clone());
        steps.push(step);
    }
    Ok(())
}

/// The keys of a 2-of-3 P2SH multisig.
fn p2sh_keys(ctx: &Ctx) -> Vec<super::script::LegacyKey> {
    (0..3).map(|n| ctx.legacy_key(n)).collect()
}

/// case-123: PQ checks, P2SH and legacy sigops totalling 19,999, 20,000 and 20,001.
fn sigop_block(ctx: &mut Ctx) -> Result<Vec<Step>> {
    let pq_keys: Vec<PqKey> = (0..4).map(|n| ctx.pq_key(n)).collect();
    let keys = p2sh_keys(ctx);
    let redeem = multisig(2, &keys);
    let pq = pq_keys
        .iter()
        .map(|key| {
            Ok(PqOutput {
                value: amount(1_000_000)?,
                lock: pq_lock(&key.single_body()?),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let (fund, legacy_coins, pq_coins) =
        super::fund(ctx, "fund", vec![output(1_000_000, &p2sh(&redeem))?], pq)?;
    let mut steps = vec![fund];

    // Four single-key PQ inputs and one P2SH 2-of-3 input: PQ checks and P2SH sigops.
    let mut spend = Spend::v7(op_true_p2sh());
    spend.inputs.push((
        legacy_coins[0].clone(),
        LegacySigner::P2shMultisig {
            redeem,
            keys: vec![&keys[0], &keys[1]],
        },
    ));
    for (coin, key) in pq_coins.iter().zip(&pq_keys) {
        spend.pq_inputs.push((coin.clone(), PqSigner::Single(key)));
    }
    let coins: Vec<Coin> = legacy_coins.iter().chain(&pq_coins).cloned().collect();
    let members = vec![("pq-p2sh".to_string(), spend.build()?, coins)];

    for (target, expect) in [
        (19_999, Expected::Accept),
        (20_000, Expected::Accept),
        (20_001, Expected::Reject),
    ] {
        finish_set(
            ctx,
            &mut steps,
            &format!("sigops-{target}"),
            &|ctx, fees| coinbase::v7(ctx, fees, Vec::new()),
            &members,
            target,
            0,
            expect,
            "legacy, P2SH and PQ checks",
        )?;
    }
    Ok(steps)
}

/// The sigops a legacy counter that reads `bytes` as a script would count, as zcashd's
/// `GetSigOpCount(false)` does: 1 for each `OP_CHECKSIG(VERIFY)` and 20 for each
/// `OP_CHECKMULTISIG(VERIFY)` outside push data.
pub fn naive_sigops(bytes: &[u8]) -> u32 {
    let mut count = 0;
    let mut i = 0;
    while i < bytes.len() {
        let op = bytes[i];
        i += 1;
        let skip = match op {
            0x01..=0x4b => usize::from(op),
            0x4c => {
                let Some(&len) = bytes.get(i) else { break };
                i += 1;
                usize::from(len)
            }
            0x4d => {
                let Some(len) = bytes.get(i..i + 2) else {
                    break;
                };
                i += 2;
                usize::from(u16::from_le_bytes([len[0], len[1]]))
            }
            0x4e => {
                let Some(len) = bytes.get(i..i + 4) else {
                    break;
                };
                i += 4;
                u32::from_le_bytes([len[0], len[1], len[2], len[3]]) as usize
            }
            0xac | 0xad => {
                count += 1;
                0
            }
            0xae | 0xaf => {
                count += 20;
                0
            }
            _ => 0,
        };
        i += skip;
    }
    count
}

/// A PQ lock whose 34-byte lookup key, read as a script, holds at least `min` naive sigops:
/// the commitment of a body ground by a counter. Nobody spends it.
pub fn ground_lock(seed: u64, min: u32) -> PqLock {
    (0u64..)
        .map(|nonce| {
            let mut body = seed.to_le_bytes().to_vec();
            body.extend(nonce.to_le_bytes());
            pq_lock_raw(commitment_to(&body))
        })
        .find(|lock| naive_sigops(&lock.lookup_key()) >= min)
        .expect("some commitment holds the opcodes")
}

fn pq_lock_raw(commitment: [u8; 32]) -> PqLock {
    PqLock {
        parameters: PqParameters::Bonsai,
        commitment,
    }
}

/// case-172: sets whose bytes hold check opcodes that Zakura does not count.
fn sigop_grind(ctx: &mut Ctx) -> Result<Vec<Step>> {
    // The number of ground PQ outputs, and the naive sigops each must hold.
    const GROUND_OUTPUTS: usize = 50;
    const GROUND_MIN: u32 = 40;
    let pq_keys: Vec<PqKey> = (0..2).map(|n| ctx.pq_key(n)).collect();
    let pq = pq_keys
        .iter()
        .map(|key| {
            Ok(PqOutput {
                value: amount(1_000_000)?,
                lock: pq_lock(&key.single_body()?),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let (fund, _, pq_coins) = super::fund(ctx, "fund", Vec::new(), pq)?;
    let mut steps = vec![fund];

    // (b) PQ outputs whose commitments hold 0xac to 0xaf outside push spans.
    let coin = ctx.coins.take()?;
    let mut ground = Spend::v7(op_true_p2sh());
    ground.inputs.push((coin.clone(), LegacySigner::OpTrue));
    for n in 0..GROUND_OUTPUTS {
        ground.pq_outputs.push(PqOutput {
            value: amount(10_000)?,
            lock: ground_lock(
                ctx.seed.wrapping_mul(1_000).wrapping_add(n as u64),
                GROUND_MIN,
            ),
        });
    }
    let ground = ground.build()?;
    let naive: u32 = ground
        .pq_outputs()
        .iter()
        .map(|o| naive_sigops(&o.lock.lookup_key()))
        .sum();
    // (c) The control: PQ inputs, whose scripts are push-only.
    let mut control = Spend::v7(op_true_p2sh());
    for (coin, key) in pq_coins.iter().zip(&pq_keys) {
        control
            .pq_inputs
            .push((coin.clone(), PqSigner::Single(key)));
    }
    let control = control.build()?;

    // (a) A v7 coinbase whose 94-byte `coinbaseData` is all `OP_CHECKMULTISIG`.
    let grind_coinbase = |ctx: &Ctx, fees| coinbase::v7(ctx, fees, vec![0xae; 94]);
    let members = vec![
        ("ground-pq-outputs".to_string(), ground, vec![coin]),
        ("pq-inputs".to_string(), control, pq_coins),
    ];
    let note = format!(
        "coinbaseData of 94 0xae bytes (naive 1,880), {GROUND_OUTPUTS} ground PQ outputs (naive {naive}); Zakura counts neither"
    );
    finish_set(
        ctx,
        &mut steps,
        "grind-20000",
        &grind_coinbase,
        &members,
        20_000,
        0,
        Expected::Accept,
        &note,
    )?;
    // (d) The same plus one P2PKH output: 20,001.
    finish_set(
        ctx,
        &mut steps,
        "grind-20001",
        &grind_coinbase,
        &members,
        20_001,
        1,
        Expected::Reject,
        &format!("{note}; one P2PKH output over"),
    )?;

    // (e) A v5 coinbase whose script holds 0xae bytes: zcashd counts a coinbase script's
    // sigops, and so does Zakura.
    let v5_coinbase = |ctx: &Ctx, fees| coinbase::v5(ctx, fees, vec![0xae; 10]);
    let (counted, _) = sigops_and_fee(ctx, &v5_coinbase(ctx, 0)?, &[])?;
    finish_set(
        ctx,
        &mut steps,
        "v5-coinbase-20000",
        &v5_coinbase,
        &[],
        20_000,
        0,
        Expected::Accept,
        &format!("a v5 coinbase script with ten 0xae bytes, which Zakura counts as {counted}"),
    )?;
    Ok(steps)
}

/// The builders of this module.
pub fn cases() -> Vec<Case> {
    vec![
        case(
            "sigop-block",
            "case-123",
            "block sets whose legacy, P2SH and PQ sigops total 19,999, 20,000 and 20,001",
            sigop_block,
        ),
        case(
            "sigop-grind",
            "case-172",
            "block sets at 20,000 and 20,001 sigops with a 94-byte 0xae coinbaseData, ground PQ commitments, PQ inputs, and a v5 coinbase",
            sigop_grind,
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gen::{
        run, sets,
        test_support::{check, test_ctx},
    };

    #[test]
    fn naive_counts_skip_push_data() {
        assert_eq!(naive_sigops(&[0xac, 0xae]), 21);
        assert_eq!(naive_sigops(&[0x02, 0xac, 0xae, 0xaf]), 20);
        assert_eq!(naive_sigops(&[0x4c, 0x01, 0xae]), 0);
    }

    fn set_verdicts(name: &str) -> Vec<(String, u32, bool)> {
        let outcomes = check(name);
        sets(&test_ctx(), &outcomes)
            .into_iter()
            .map(|s| (s.id, s.sigops, s.accepted))
            .collect()
    }

    #[test]
    fn block_sigops_stop_at_20000() {
        assert_eq!(
            set_verdicts("sigop-block"),
            vec![
                ("sigops-19999".to_string(), 19_999, true),
                ("sigops-20000".to_string(), 20_000, true),
                ("sigops-20001".to_string(), 20_001, false),
            ]
        );
    }

    #[test]
    fn ground_bytes_add_no_sigops() {
        let verdicts = set_verdicts("sigop-grind");
        assert_eq!(verdicts[0], ("grind-20000".to_string(), 20_000, true));
        assert_eq!(verdicts[1], ("grind-20001".to_string(), 20_001, false));
        assert_eq!(verdicts[2], ("v5-coinbase-20000".to_string(), 20_000, true));
        // The coinbase and the ground outputs count nothing in Zakura.
        let mut ctx = Ctx::new(300, 1, crate::gen::CoinSource::Synthetic { next: 0 });
        let steps = (crate::gen::find("sigop-grind").unwrap().build)(&mut ctx).unwrap();
        for outcome in run(&ctx, &steps) {
            if outcome.step.label.ends_with("-coinbase") && outcome.step.label.starts_with("grind")
                || outcome.step.label.ends_with("ground-pq-outputs")
            {
                assert!(
                    matches!(outcome.zakura, Verdict::Accept { sigops: 0, .. }),
                    "{}",
                    outcome.step.label
                );
            }
        }
    }
}
