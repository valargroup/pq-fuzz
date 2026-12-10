//! The lane `fz-party` tests: each target over its seeds (`-runs=0`), the four tier 4
//! reproducers, the `zt` rows, and corpus projection. They need `libzcashd_nu8diff.so`:
//! `NU8DIFF_LIB_DIR=<dir> cargo test --features zcashd`.

#![cfg(feature = "zcashd")]

use nu8x::{
    party::{zakura::ZAKURA, Party},
    record, replay, seeds,
    targets::{self, known, zt},
};

/// Run1 inputs per corpus in the seed replays: enough to cover each source, few enough
/// for seconds.
const CORPUS_LIMIT: usize = 4;

/// Runs `target` over its seeds, and returns the skip reasons.
fn replay_seeds(name: &str) -> Vec<String> {
    let target = targets::find(name).expect("a target");
    let seeds = seeds::seeds(name, CORPUS_LIMIT);
    assert!(!seeds.is_empty(), "{name} has seeds");
    let mut skips = Vec::new();
    for seed in &seeds {
        let outcome = target(&seed.data);
        let left = known::unexplained(name, &outcome);
        assert!(
            left.is_empty(),
            "{name} on {}:\n{}",
            seed.source,
            left.join("\n")
        );
        skips.extend(outcome.skips);
    }
    skips
}

macro_rules! seed_test {
    ($test:ident, $name:literal) => {
        #[test]
        fn $test() {
            replay_seeds($name);
        }
    };
}

seed_test!(tx_parse_seeds, "nu8x_tx_parse");
seed_test!(tx_rules_seeds, "nu8x_tx_rules");
seed_test!(tx_inputs_seeds, "nu8x_tx_inputs");
seed_test!(pq_script_seeds, "nu8x_pq_script");
seed_test!(legacy_script_seeds, "nu8x_legacy_script");
seed_test!(sighash_seeds, "nu8x_sighash");
seed_test!(sigops_seeds, "nu8x_sigops");
seed_test!(coins_seeds, "nu8x_coins");
seed_test!(policy_seeds, "nu8x_policy");
seed_test!(bridge_abort_seeds, "nu8x_bridge_abort");

/// The coinbase export waits for `pools-1`, and the target says so.
#[test]
fn coinbase_seeds_skip_for_pools_1() {
    let skips = replay_seeds("nu8x_coinbase");
    assert!(skips.iter().any(|s| s.contains("pools-1")), "{skips:?}");
}

/// The wallet export waits for `im-wallet-4`, and the target says so.
#[test]
fn wallet_build_seeds_skip_for_im_wallet_4() {
    let skips = replay_seeds("nu8x_wallet_build");
    assert!(
        !skips.is_empty() && skips.iter().all(|s| s.contains("im-wallet-4")),
        "{skips:?}"
    );
}

/// The four reproducers of `fuzz-plan.md` A.4 (tier 4) get the verdicts `cases.md`
/// gives: case-4, case-35 and case-131 reject; case-134 accepts the spend after the
/// rollback.
#[test]
fn reproducers_return_the_case_verdicts() {
    let records = replay::reproducers().expect("the reproducers load");
    let verdicts: Vec<(String, Option<&str>)> = records
        .iter()
        .map(|record| {
            let replayed = replay::replay(record).expect("the record replays");
            assert!(
                replayed.outcome.divergences.is_empty(),
                "{:?}",
                replayed.outcome.divergences
            );
            (replayed.case, replayed.zakura)
        })
        .collect();
    assert_eq!(
        verdicts,
        [
            ("case-4".to_string(), Some("reject")),
            ("case-35".to_string(), Some("reject")),
            ("case-131".to_string(), Some("reject")),
            ("case-134".to_string(), Some("accept")),
        ]
    );
}

/// case-131's reproducer is FF-COMMON-08: Zakura's decoder rejects the coinbase height,
/// Common's accepts it (known difference 3 of case-183).
#[test]
fn case_131_is_known_difference_3() {
    let records = replay::reproducers().expect("the reproducers load");
    let bytes = hex::decode(&records[2].bytes).expect("hex");
    let zakura = ZAKURA.parse(&bytes);
    let common = nu8x::party::common::COMMON.parse(&bytes);
    assert!(
        matches!(&zakura, nu8x::party::Answer::Reject(r) if r.contains("blockHeight")),
        "{zakura:?}"
    );
    assert!(common.is_pass(), "{common:?}");
}

/// case-134: after the rollback, the zero-value PQ coin is spendable again, and the
/// spend removes it.
#[test]
fn case_134_spends_the_zero_value_coin_after_the_rollback() {
    let (start, ops) = targets::coins::rollback_spend();
    match ZAKURA.coins(&start, &ops) {
        nu8x::party::Answer::Accept(sets) => {
            assert!(targets::coins::rollback_spend_accepted(&sets), "{sets:?}")
        }
        other => panic!("{other:?}"),
    }
}

/// Every `zt` row gets the Zakura verdict `cases.md` gives, with no unexplained
/// divergence.
#[test]
fn zt_rows_get_their_zakura_verdicts() {
    let rows = zt::rows();
    assert_eq!(rows.len(), 2 + 2 + 2 * 10 + 2 * 67);
    for row in rows {
        let outcome = row.check();
        let left = known::unexplained("nu8x_pq_script", &outcome);
        assert!(left.is_empty(), "{}:\n{}", row.name, left.join("\n"));
    }
}

/// Projection turns run1 corpus inputs into records that replay with Zakura's verdict.
#[test]
fn projected_records_replay() {
    for target in replay::PROJECTORS {
        let mut records = Vec::new();
        for seed in seeds::corpus(target, 2) {
            let name = seed.source.rsplit('/').next().expect("a name").to_string();
            if let Some(record) = replay::project(target, &name, &seed.data).expect("a projector") {
                records.push(record);
            }
        }
        assert!(!records.is_empty(), "{target} projects records");
        let mut bytes = Vec::new();
        record::write(&mut bytes, &records).expect("writing succeeds");
        for record in record::parse(&bytes[..]).expect("the records parse") {
            let replayed = replay::replay(&record).expect("the record replays");
            assert!(replayed.zakura_matches(), "{target}: {replayed:?}");
        }
    }
    assert!(replay::project("verify_raw", "x", &[]).is_err());
}
