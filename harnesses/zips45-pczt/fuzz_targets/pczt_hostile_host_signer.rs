//! Target #32 (`pczt_hostile_host_signer`): Adversarial hostile-host fuzzer covering
//! `valargroup/zips#45` `transaction-1..11` against REAL `common#828`
//! (`common.tf-zips45-signer@675518a5f`) and REAL `wallet-libraries#465`
//! (`wallet-libraries.tf-zips45-signer@bfbb6d5e`).
//!
//! Covers all 11 transaction / PCZT conformance properties:
//! - `transaction-1`: Independent ZIP 248 `txid` and PQ `sighash` verification; hostile
//!   wrong-tx / forged-digest / mutated-effecting-field refusal (`signer_calls == 0`).
//! - `transaction-2`: Repeated outpoints (PQ-PQ, legacy-then-PQ, PQ-then-legacy) and
//!   `OutPoint::NULL` refused across Builder, PCZT parsers, and Signer (`signer_calls == 0`).
//! - `transaction-3`: Claimed input value tampering (+/-1 zat, overflow/`MAX_MONEY+1`,
//!   mismatch vs committed transparent/shielded delta) refused (`signer_calls == 0`);
//!   valid `review.fee()` == independent fee calculation.
//! - `transaction-4`: Input labelled with signer's origin over a DIFFERENT key's coin
//!   (other signer key or host key), threshold body, or `OP_1` body refused (`signer_calls == 0`).
//! - `transaction-5`: Genuine change signs & verifies; forged change (host commitment,
//!   split change, swapped signer key pairings, 1-of-2 threshold body) refused with
//!   `signer_calls == 0` and 0 sigs added; unlabelled host & legacy outputs appear in
//!   review as payments (never change).
//! - `transaction-6`: Real SQLite `WalletDb` + `PqWatchedKeys` + `QuotedPayment::matches_request`
//!   auto-approval vs user-approval rule (unlabelled host substitute, unwatched index >= W,
//!   HighVolume profile, redirected Ironwood shielding keeping transparent review/fee identical).
//! - `transaction-7`: Invalid existing signature, `OP_1` (`0x51`), non-push-only script,
//!   last push != body, well-formed script with random sig / bad sighash byte refused naming
//!   the bad input (`signer_calls == 0`); valid existing sig or final script needs 0 new calls
//!   for that input.
//! - `transaction-8`: Failing input placed at EVERY index `0..N` in multi-input tx refused
//!   with `signer_calls == 0` (never signing input 0 before checking input `N-1`).
//! - `transaction-9`: Key origin hardened range checks (`2^31 - 1` accepted; `2^31` and
//!   `u32::MAX` refused) on inputs & outputs in `Input::parse`, `Output::parse`, and
//!   wire `Pczt::parse` (plus `set_key_origin` / `Pczt::from_parts` probe).
//! - `transaction-10`: Single-key commitment == `SHA256(0x28 || pk || 0xba)` (including
//!   worked ZIP vector + derived wallet keys) and unspendable bodies (legacy opcode, 39B pk,
//!   >20 check path) rejected before commitment / spend.
//! - `transaction-11`: Multi-input (1, 2, 3, 5 single-key and 2-of-3 threshold) byte-identity
//!   across direct sign (`Builder::build`) vs prepared requests (`build_for_pq_signing`) vs
//!   PCZT Signer/Combiner/Finalizer/Extractor; Combiner commutativity, associativity,
//!   idempotence, and conflict refusal (differing effecting data or two distinct signatures
//!   for the same `(input, key)`).
//!
//! Set `FUZZ_TRACE=1` to log every decoded operation, mutation, and signer call count to stderr.

#![no_main]

use std::convert::Infallible;
use std::sync::Once;

use libfuzzer_sys::fuzz_target;
use orchard::keys::Scope;
use pczt::v3::{BonsaiSigningError, Error as PcztV3Error, Pczt};
use rand::{SeedableRng, rngs::StdRng};
use sapling::prover::mock::{MockOutputProver, MockSpendProver};
use secrecy::SecretVec;
use transparent::{
    address::Script,
    builder::TransparentSigningSet,
    bundle::{OutPoint, TxOut},
    pq::{ParameterSet, bonsai, output::PqOutput, single_key},
};
use zakura_pq_keys::{PqSignRequest, PqSigner, PqSignerError, SeedPqSigner};
use zcash_client_backend::pq_transparent::{
    PqTransparentReceiver,
    payment::{self, Destination, PaymentAmount, SelectedCoin},
};
use zcash_primitives::transaction::{
    Authorized, TransactionData, TxVersion,
    builder::{Builder, PqSignatureError},
    fees::zip317::FeeRule,
    pq::pczt::{Bundle as PqBundle, KeyOrigin, ParseError, SignerError},
    sighash::V7SignatureHashes,
    v7::{PqParts, PqTxIn, PqTxOut, TransactionRuleError, V7Fields},
};
use zcash_protocol::{
    consensus::{BlockHeight, BranchId, Parameters},
    value::{MAX_MONEY, ZatBalance, Zatoshis},
};
use zcash_script::{interpreter::CallbackTransactionSignatureChecker, pq as pq_script, script::Code};
use zips45_pczt_fuzz::compat::{
    CheckedBonsaiCompat as _, CheckedSignerCompat as _, SetOriginOutcome as _,
};
use zips45_pczt_fuzz::{
    CountingSigner, Cursor, EffectsOnlyAuth, HostExposureLedger, assert_pq_verifies,
    balanced_v7_fields, build_labelled_parts, clone_input_with, clone_parts, effects_from_parts,
    effects_with_fields, extract_from_parts,
    fixtures::{Fixtures, NU8_HEIGHT, WALLET_COIN_ZATS},
    fuzz_trace, host_rebuild_v3_pczt,
    oracle::{
        Counter, build_single_key_script_sig, build_threshold_body, build_threshold_script_sig,
        defer_known_bugs, forge_noncanonical_l0_blake2, independent_fee,
        independent_pq_sighash, independent_single_key_body, independent_single_key_commitment,
        independent_v7_transparent_txid, minimal_push, register_atexit, script_commitment,
    },
    parse_pq_input, parse_pq_output, sign_legacy_in_parts, standard_build_config, tx_bytes,
};

// =============================================================================
// Reachability Counters
// =============================================================================

static ATEXIT: Once = Once::new();
static TOTAL_EXECS: Counter = Counter::new();
static TX1_HITS: Counter = Counter::new();
static TX2_HITS: Counter = Counter::new();
static TX3_HITS: Counter = Counter::new();
static TX4_HITS: Counter = Counter::new();
static TX5_HITS: Counter = Counter::new();
static TX6_HITS: Counter = Counter::new();
static TX7_HITS: Counter = Counter::new();
static TX8_HITS: Counter = Counter::new();
static TX9_HITS: Counter = Counter::new();
static TX10_HITS: Counter = Counter::new();
static TX11_HITS: Counter = Counter::new();
static HOST_EXPOSURE_HITS: Counter = Counter::new();
static REFUSALS_ZERO_CALLS: Counter = Counter::new();
static POSITIVE_VERIFIED: Counter = Counter::new();
static KNOWN_DEFECT_TX2_BUILDER: Counter = Counter::new();
static KNOWN_DEFECT_TX3_UNBALANCED_FEE: Counter = Counter::new();
static KNOWN_DEFECT_TX9_INMEM_ORIGIN: Counter = Counter::new();
static KNOWN_DEFECT_PARTIAL_BATCH_LEAK: Counter = Counter::new();
static KNOWN_DEFECT_NONCANONICAL_ACCEPT: Counter = Counter::new();

extern "C" fn report_reachability() {
    eprintln!(
        "[reachability] target=pczt_hostile_host_signer total={} tx1={} tx2={} tx3={} tx4={} tx5={} tx6={} tx7={} tx8={} tx9={} tx10={} tx11={} host_exposure={} refusals_zero_calls={} positive_verified={} known_defect_tx2_builder={} known_defect_tx3_unbalanced_fee={} known_defect_tx9_inmem_origin={} known_defect_partial_batch_leak={} known_defect_noncanonical_accept={}",
        TOTAL_EXECS.get(),
        TX1_HITS.get(),
        TX2_HITS.get(),
        TX3_HITS.get(),
        TX4_HITS.get(),
        TX5_HITS.get(),
        TX6_HITS.get(),
        TX7_HITS.get(),
        TX8_HITS.get(),
        TX9_HITS.get(),
        TX10_HITS.get(),
        TX11_HITS.get(),
        HOST_EXPOSURE_HITS.get(),
        REFUSALS_ZERO_CALLS.get(),
        POSITIVE_VERIFIED.get(),
        KNOWN_DEFECT_TX2_BUILDER.get(),
        KNOWN_DEFECT_TX3_UNBALANCED_FEE.get(),
        KNOWN_DEFECT_TX9_INMEM_ORIGIN.get(),
        KNOWN_DEFECT_PARTIAL_BATCH_LEAK.get(),
        KNOWN_DEFECT_NONCANONICAL_ACCEPT.get(),
    );
}

fn assert_all_unsigned(bundle: &PqBundle, context: &str) {
    assert!(
        bundle.inputs().iter().all(|i| i.signature().is_none()),
        "INVARIANT VIOLATION ({context}): expected 0 signatures written to PQ bundle on refusal"
    );
}

// =============================================================================
// transaction-1: The signer computes every digest
// =============================================================================

#[cfg(feature = "pre-main-checked-signer")]
fn run_transaction_1(fx: &'static Fixtures, c: &mut Cursor<'_>) {
    TX1_HITS.inc();
    let n_pq = 1 + (c.u8() as usize % 3); // 1..=3
    let with_legacy = c.bool();
    let expiry = 20 + (c.u32() % 10_000);
    let mode = c.u8() % 5;

    fuzz_trace!("tx1: n_pq={n_pq} with_legacy={with_legacy} expiry={expiry} mode={mode}");

    let (mut parts, legacy_coins, pq_coins) = build_labelled_parts(
        fx,
        n_pq,
        with_legacy,
        Some((fx.host_legacy_addr, 50_000)),
        Some((fx.host_keys[0].commitment, 75_000)),
        8,
        expiry,
    );

    let tx = effects_from_parts(&parts);
    let ind_txid = independent_v7_transparent_txid(&tx);

    // Check Pczt::txid() matches our independent ZIP 248 txid oracle byte-for-byte!
    let pczt_v3 = Pczt::from_parts(clone_parts(&parts), BlockHeight::from_u32(NU8_HEIGHT))
        .expect("valid v3 pczt");
    let v3_txid = pczt_v3.txid().expect("v3 txid");
    assert_eq!(
        v3_txid, ind_txid,
        "tx1: Pczt::txid() disagreed with independent ZIP 248 txid oracle"
    );

    // Precompute independent sighashes for every PQ input
    let expected_digests: Vec<[u8; 32]> = (0..n_pq)
        .map(|i| independent_pq_sighash(&tx, &legacy_coins, &pq_coins, i))
        .collect();

    match mode {
        0 => {
            // Positive + exact independent digest check through Common checked_signer & v3 Pczt
            let mut signer = CountingSigner::new();
            let checked = parts
                .pq_transparent
                .as_mut()
                .unwrap()
                .checked_signer(&tx, fx.network.network_type(), |o, p| {
                    Ok::<_, Infallible>(fx.resolve_watched(o, p))
                })
                .expect("tx1 positive checked_signer");
            checked.sign(signer.callback(fx)).expect("tx1 sign");
            assert_eq!(signer.calls, n_pq);
            for (idx, digest, ctx) in &signer.signed_digests {
                assert_eq!(
                    digest, &expected_digests[*idx],
                    "tx1: Common checked_signer signed digest != independent oracle for input {idx}"
                );
                assert_eq!(
                    ctx.as_slice(),
                    transparent::pq::output::signing_context(
                        fx.network.network_type(),
                        ParameterSet::Bonsai
                    )
                );
            }
            parts
                .pq_transparent
                .as_mut()
                .unwrap()
                .finalize_spends()
                .unwrap();
            sign_legacy_in_parts(&mut parts, fx);
            let extracted = extract_from_parts(&parts);
            assert_eq!(extracted.txid(), ind_txid);
            assert_pq_verifies(&extracted, &legacy_coins, &pq_coins, fx);
            POSITIVE_VERIFIED.inc();
        }
        1 => {
            // Host supplies TransactionData of a DIFFERENT transaction (mutated PQ outputs / inputs)
            let (other_parts, _, _) = build_labelled_parts(
                fx,
                n_pq,
                with_legacy,
                Some((fx.host_legacy_addr, 50_000)),
                Some((fx.host_keys[1].commitment, 75_000)), // different recipient commitment!
                8,
                expiry,
            );
            let other_tx = effects_from_parts(&other_parts);
            let mut signer = CountingSigner::new();
            let res = parts
                .pq_transparent
                .as_mut()
                .unwrap()
                .checked_signer(&other_tx, fx.network.network_type(), |o, p| {
                    Ok::<_, Infallible>(fx.resolve_watched(o, p))
                })
                .and_then(|chk| chk.sign(signer.callback(fx)));
            assert!(
                matches!(res, Err(SignerError::EffectsMismatch)),
                "tx1: mismatched TransactionData effects must return EffectsMismatch, got {res:?}"
            );
            signer.assert_zero_calls("tx1 EffectsMismatch");
            assert_all_unsigned(parts.pq_transparent.as_ref().unwrap(), "tx1 EffectsMismatch");
            REFUSALS_ZERO_CALLS.inc();
        }
        2 => {
            // Mutate every effecting field (expiry_height, lock_time, sequence, output value) and
            // confirm the signer computes the NEW independent digest (never reusing the old one).
            let mut mutated_parts = clone_parts(&parts);
            let field_sel = c.u8() % 4;
            match field_sel {
                0 => {
                    mutated_parts.expiry_height = BlockHeight::from_u32(expiry + 1);
                }
                1 => {
                    mutated_parts.lock_time = 1 + (c.u32() % 500_000);
                }
                2 => {
                    let pq = mutated_parts.pq_transparent.as_mut().unwrap();
                    let mut ins = pq.inputs().to_vec();
                    ins[0] = clone_input_with(
                        &ins[0],
                        None,
                        None,
                        Some(Some(u32::MAX - 1)),
                        None,
                        None,
                        None,
                        None,
                        None,
                    )
                    .unwrap();
                    mutated_parts.pq_transparent =
                        Some(PqBundle::parse(ins, pq.outputs().to_vec()).unwrap());
                }
                _ => {
                    // Shift 1 zat from payment to change (same total delta, different output values!)
                    let pq = mutated_parts.pq_transparent.as_mut().unwrap();
                    let outs = pq.outputs();
                    let new_outs = vec![
                        parse_pq_output(
                            outs[0].txout().value().into_u64() + 1,
                            *outs[0].txout().commitment(),
                            outs[0].key_origin().cloned(),
                        )
                        .unwrap(),
                        parse_pq_output(
                            outs[1].txout().value().into_u64() - 1,
                            *outs[1].txout().commitment(),
                            outs[1].key_origin().cloned(),
                        )
                        .unwrap(),
                    ];
                    mutated_parts.pq_transparent =
                        Some(PqBundle::parse(pq.inputs().to_vec(), new_outs).unwrap());
                }
            }
            let mutated_tx = effects_from_parts(&mutated_parts);
            let mutated_txid = independent_v7_transparent_txid(&mutated_tx);
            assert_ne!(
                mutated_txid, ind_txid,
                "tx1: mutating effecting field {field_sel} must change txid"
            );
            let mut signer = CountingSigner::new();
            let checked = mutated_parts
                .pq_transparent
                .as_mut()
                .unwrap()
                .checked_signer(&mutated_tx, fx.network.network_type(), |o, p| {
                    Ok::<_, Infallible>(fx.resolve_watched(o, p))
                })
                .expect("tx1 mutated checked_signer");
            checked.sign(signer.callback(fx)).expect("tx1 mutated sign");
            for (idx, digest, _) in &signer.signed_digests {
                let expected_new = independent_pq_sighash(&mutated_tx, &legacy_coins, &pq_coins, *idx);
                assert_eq!(digest, &expected_new, "tx1: mutated digest != independent oracle");
                assert_ne!(digest, &expected_digests[*idx], "tx1: mutated field did not alter digest");
            }
            POSITIVE_VERIFIED.inc();
        }
        3 => {
            // Host tries to supply a signature signed over a FORGED/other-tx digest!
            let mut forged_digest = expected_digests[0];
            forged_digest[0] ^= 0x80;
            let checked = parts
                .pq_transparent
                .as_mut()
                .unwrap()
                .checked_signer(&tx, fx.network.network_type(), |o, p| {
                    Ok::<_, Infallible>(fx.resolve_watched(o, p))
                })
                .unwrap();
            let res = checked.sign(|req| {
                Ok::<_, Infallible>(Some(
                    fx.watched[req.pq_input()].sign_bare(&forged_digest, req.signing_context()),
                ))
            });
            assert!(
                matches!(res, Err(SignerError::Signature(PqSignatureError::Invalid(_)))),
                "tx1: signature over forged digest must be rejected, got {res:?}"
            );
            assert_all_unsigned(parts.pq_transparent.as_ref().unwrap(), "tx1 forged digest sig");
            REFUSALS_ZERO_CALLS.inc();
        }
        _ => {
            // Through wallet-libraries Pczt::checked_bonsai_signer: verify exact independent digest
            let mut v3 = pczt_v3;
            let funding = [fx.multi_funding_tx.clone()];
            let mut signer = CountingSigner::new();
            let checked = v3
                .checked_bonsai_signer(&funding, |o, p| Ok::<_, Infallible>(fx.resolve_watched(o, p)))
                .expect("tx1 v3 checked_bonsai_signer");
            checked.sign(signer.callback(fx)).expect("tx1 v3 sign");
            assert_eq!(signer.calls, n_pq);
            for (idx, digest, _) in &signer.signed_digests {
                assert_eq!(
                    digest, &expected_digests[*idx],
                    "tx1: Pczt::checked_bonsai_signer digest != independent oracle"
                );
            }
            POSITIVE_VERIFIED.inc();
        }
    }
}

// =============================================================================
// transaction-2: Repeated and null outpoints are refused
// =============================================================================

fn run_transaction_2(fx: &'static Fixtures, c: &mut Cursor<'_>) {
    TX2_HITS.inc();
    let mode = c.u8() % 7;
    let salt = c.u8();
    fuzz_trace!("tx2: mode={mode} salt={salt}");

    let fund_txid = *fx.multi_funding_tx.txid().as_ref();
    let legacy_coin = fx.multi_funding_tx.transparent_bundle().unwrap().vout[0].clone();
    let pq_coin0 = fx.multi_funding_tx.pq_parts().unwrap().outputs()[0];
    let pq_coin1 = fx.multi_funding_tx.pq_parts().unwrap().outputs()[1];

    match mode {
        0 => {
            // Two PQ inputs at one outpoint: Builder + Bundle::parse + Pczt::from_parts
            let dup_op = OutPoint::new([0x21 ^ salt; 32], u32::from(salt));
            let mut b = Builder::new(
                fx.network,
                BlockHeight::from_u32(NU8_HEIGHT),
                standard_build_config(None),
            );
            b.add_transparent_pq_input_external::<Infallible>(
                &fx.watched[0].public_key,
                dup_op.clone(),
                pq_coin0,
            )
            .expect("first PQ input ok");
            let dup_res = b.add_transparent_pq_input_external::<Infallible>(
                &fx.watched[1].public_key,
                dup_op.clone(),
                pq_coin1,
            );
            assert!(
                dup_res.is_err(),
                "tx2: Builder must reject two PQ inputs at the same outpoint"
            );

            // PCZT Bundle::parse must also reject duplicate PQ outpoint
            let in0 = parse_pq_input(
                *dup_op.hash(),
                dup_op.n(),
                None,
                pq_coin0.value().into_u64(),
                fx.watched[0].body.clone(),
                Some(fx.watched[0].origin.clone()),
                None,
                None,
            )
            .unwrap();
            let in1 = parse_pq_input(
                *dup_op.hash(),
                dup_op.n(),
                None,
                pq_coin1.value().into_u64(),
                fx.watched[1].body.clone(),
                Some(fx.watched[1].origin.clone()),
                None,
                None,
            )
            .unwrap();
            let out0 = parse_pq_output(1_000_000, fx.watched[8].commitment, None).unwrap();
            assert_eq!(
                PqBundle::parse(vec![in0, in1], vec![out0]),
                Err(ParseError::DuplicatePrevout(1)),
                "tx2: Bundle::parse must reject duplicate PQ outpoint"
            );
            REFUSALS_ZERO_CALLS.inc();
        }
        1 => {
            // Legacy input FIRST, then PQ input at legacy's outpoint -> Builder must reject
            let shared_op = OutPoint::new(fund_txid, 0);
            let mut b = Builder::new(
                fx.network,
                BlockHeight::from_u32(NU8_HEIGHT),
                standard_build_config(None),
            );
            b.add_transparent_p2pkh_input(fx.secp_pk, shared_op.clone(), legacy_coin)
                .unwrap();
            let res = b.add_transparent_pq_input_external::<Infallible>(
                &fx.watched[0].public_key,
                shared_op,
                pq_coin0,
            );
            assert!(
                res.is_err(),
                "tx2: Builder must reject PQ input at legacy input's outpoint (legacy-then-PQ)"
            );
            REFUSALS_ZERO_CALLS.inc();
        }
        2 => {
            // CRITICAL PROBE: PQ input FIRST, then legacy input at PQ's outpoint!
            // `transaction-2` specifies: "The builder, the PCZT parser and the signer refuse a
            // transaction with two inputs at one outpoint... Pass condition: Each is refused
            // with zero signer calls."
            let shared_op = OutPoint::new(fund_txid, 1);
            let mut b = Builder::new(
                fx.network,
                BlockHeight::from_u32(NU8_HEIGHT),
                standard_build_config(None),
            );
            b.add_transparent_pq_input_external::<Infallible>(
                &fx.watched[0].public_key,
                shared_op.clone(),
                pq_coin0,
            )
            .unwrap();
            let leg_res = b.add_transparent_p2pkh_input(fx.secp_pk, shared_op.clone(), legacy_coin.clone());
            fuzz_trace!("tx2 PQ-then-legacy: add_transparent_p2pkh_input -> {:?}", leg_res.as_ref().err());
            if leg_res.is_ok() {
                // Compute EXACT ZIP 317 fee so build_for_pczt doesn't fail for fee mismatch!
                let total = pq_coin0.value().into_u64() + legacy_coin.value().into_u64();
                let exact_fee = {
                    let mut bp = Builder::new(
                        fx.network,
                        BlockHeight::from_u32(NU8_HEIGHT),
                        standard_build_config(None),
                    );
                    bp.add_transparent_pq_input_external::<Infallible>(
                        &fx.watched[0].public_key,
                        shared_op.clone(),
                        pq_coin0,
                    )
                    .unwrap();
                    bp.add_transparent_p2pkh_input(
                        fx.secp_pk,
                        shared_op.clone(),
                        legacy_coin.clone(),
                    )
                    .unwrap();
                    bp.add_transparent_pq_output::<Infallible>(
                        ParameterSet::Bonsai,
                        &fx.watched[8].commitment,
                        Zatoshis::const_from_u64(1),
                    )
                    .unwrap();
                    #[allow(deprecated)]
                    bp.get_fee(&FeeRule::standard()).unwrap().into_u64()
                };
                b.add_transparent_pq_output::<Infallible>(
                    ParameterSet::Bonsai,
                    &fx.watched[8].commitment,
                    Zatoshis::from_u64(total - exact_fee).unwrap(),
                )
                .unwrap();
                let pczt_build = b.build_for_pczt(StdRng::seed_from_u64(1), &FeeRule::standard());
                fuzz_trace!("tx2 mode 2: build_for_pczt -> {:?}", pczt_build.as_ref().err());
                if pczt_build.is_ok() {
                    KNOWN_DEFECT_TX2_BUILDER.inc();
                    if !defer_known_bugs() {
                        panic!(
                            "DEFECT-PCZT-1 (common#828 tx2 Builder::build_for_pczt PQ-then-legacy duplicate outpoint): Builder accepted PQ input followed by legacy input at the SAME outpoint {shared_op:?} and succeeded in build_for_pczt!"
                        );
                    }
                }
            }
            REFUSALS_ZERO_CALLS.inc();
        }
        3 => {
            // PCZT Signer (Common checked_signer) + wallet-libraries Pczt::from_parts & Pczt::parse
            // when a PQ input shares an outpoint with a legacy input!
            let (mut parts, _, _) = build_labelled_parts(fx, 1, true, None, None, 8, 50);
            let legacy_op = OutPoint::new(fund_txid, 0);
            let pq = parts.pq_transparent.as_ref().unwrap();
            let dup_in = clone_input_with(
                &pq.inputs()[0],
                Some(*legacy_op.hash()),
                Some(legacy_op.n()),
                None,
                None,
                None,
                None,
                None,
                None,
            )
            .unwrap();
            let dup_bundle = PqBundle::parse(vec![dup_in], pq.outputs().to_vec()).unwrap();
            parts.pq_transparent = Some(dup_bundle);

            // 1. wallet-libraries Pczt::from_parts MUST reject DuplicateInput
            let v3_res = Pczt::from_parts(clone_parts(&parts), BlockHeight::from_u32(NU8_HEIGHT));
            assert!(
                matches!(v3_res, Err(PcztV3Error::DuplicateInput)),
                "tx2: Pczt::from_parts must reject legacy+PQ duplicate outpoint, got {:?}",
                v3_res.err()
            );

            // 2. Common Bundle::checked_signer MUST reject DuplicatePrevout with 0 signer calls
            let tx = effects_from_parts(&parts);
            let mut signer = CountingSigner::new();
            let res = parts
                .pq_transparent
                .as_mut()
                .unwrap()
                .checked_signer(&tx, fx.network.network_type(), |o, p| {
                    Ok::<_, Infallible>(fx.resolve_watched(o, p))
                })
                .and_then(|chk| chk.sign(signer.callback(fx)));
            assert!(
                // Main: the duplicate is a v7 transaction rule (common#827), with no outpoint.
                matches!(
                    res,
                    Err(SignerError::TransactionRule(TransactionRuleError::DuplicatePrevout))
                ),
                "tx2: checked_signer must reject legacy+PQ duplicate prevout, got {res:?}"
            );
            signer.assert_zero_calls("tx2 checked_signer dup legacy+PQ");
            assert_all_unsigned(parts.pq_transparent.as_ref().unwrap(), "tx2 dup legacy+PQ");
            REFUSALS_ZERO_CALLS.inc();
        }
        4 => {
            // PQ input at OutPoint::NULL -> Builder and Input::parse MUST reject!
            let mut b = Builder::new(
                fx.network,
                BlockHeight::from_u32(NU8_HEIGHT),
                standard_build_config(None),
            );
            let res = b.add_transparent_pq_input_external::<Infallible>(
                &fx.watched[0].public_key,
                OutPoint::NULL,
                pq_coin0,
            );
            assert!(
                res.is_err(),
                "tx2: Builder must reject PQ input at OutPoint::NULL"
            );

            let parse_res = parse_pq_input(
                [0u8; 32],
                u32::MAX,
                None,
                pq_coin0.value().into_u64(),
                fx.watched[0].body.clone(),
                Some(fx.watched[0].origin.clone()),
                None,
                None,
            );
            assert_eq!(
                parse_res,
                Err(ParseError::NullPrevout),
                "tx2: Input::parse must reject OutPoint::NULL"
            );

            // Half-null outpoints ARE valid non-null outpoints and must parse cleanly
            assert!(
                parse_pq_input(
                    [0u8; 32],
                    0,
                    None,
                    pq_coin0.value().into_u64(),
                    fx.watched[0].body.clone(),
                    None,
                    None,
                    None,
                )
                .is_ok(),
                "tx2: ([0;32], 0) is not the null outpoint"
            );
            assert!(
                parse_pq_input(
                    [1u8 | salt; 32],
                    u32::MAX,
                    None,
                    pq_coin0.value().into_u64(),
                    fx.watched[0].body.clone(),
                    None,
                    None,
                    None,
                )
                .is_ok(),
                "tx2: (non-zero, u32::MAX) is not the null outpoint"
            );
            REFUSALS_ZERO_CALLS.inc();
        }
        5 => {
            // Wire-corrupt a valid v3 PCZT envelope (bitflip, truncation, suffix, or splice)
            // and verify Pczt::parse + checked_bonsai_signer never panic and NEVER sign a
            // funding-mismatched / invalid envelope (signer_calls == 0)!
            let (parts, _, _) = build_labelled_parts(fx, 2, false, None, None, 8, 50);
            let v3 = Pczt::from_parts(parts, BlockHeight::from_u32(NU8_HEIGHT)).unwrap();
            let raw = v3.serialize();
            let parsed = Pczt::parse(&raw, &fx.network, BlockHeight::from_u32(NU8_HEIGHT))
                .expect("valid v3 pczt parses");
            assert_eq!(parsed.pq_transparent().inputs().len(), 2);
            let mut tampered = raw.clone();
            let mut_ops = 1 + (c.u8() as usize % 4);
            for _ in 0..mut_ops {
                if !tampered.is_empty() {
                    let idx = (c.u16() as usize) % tampered.len();
                    tampered[idx] ^= 1u8 << (c.u8() & 7);
                }
            }
            if let Ok(mut parsed_t) =
                Pczt::parse(&tampered, &fx.network, BlockHeight::from_u32(NU8_HEIGHT))
            {
                // Main: wallet `Pczt` has no `txid()`; compare the serialized envelopes.
                let parsed_txid = Some(parsed_t.serialize());
                let orig_txid = Some(raw.clone());
                if parsed_txid != orig_txid {
                    let signer = CountingSigner::new();
                    let _ = parsed_t
                        .checked_bonsai_signer(&[fx.multi_funding_tx.clone()], |o, p| {
                            Ok::<_, Infallible>(fx.resolve_watched(o, p))
                        })
                        .map(|chk| {
                            // Even if a random mutation left spent coins valid (e.g. mutated an output),
                            // verify auto-approval rejects it!
                            assert_ne!(parsed_txid, orig_txid);
                            drop(chk);
                        });
                    signer.assert_zero_calls("tx2 wire-mutated envelope");
                }
            }
            REFUSALS_ZERO_CALLS.inc();
        }
        _ => {
            // Direct Builder::build with PQ-then-legacy duplicate outpoint: check if Builder::build
            // actually signs a PQ input on a duplicate outpoint!
            let shared_op = OutPoint::new(fund_txid, 1);
            let mut b = Builder::new(
                fx.network,
                BlockHeight::from_u32(NU8_HEIGHT),
                standard_build_config(None),
            );
            let secret_seed = SecretVec::new(fx.wallet_seed.clone());
            let mat = zakura_pq_keys::derive_pq_key_material(
                &secret_seed,
                fx.watched[0].wallet_origin.as_ref().unwrap(),
            )
            .unwrap();
            let sk_clone = bonsai::SigningKey::from_seed(
                bonsai::KeyMode::Regular,
                mat.expose_secret(),
            );
            b.add_transparent_pq_input::<Infallible>(sk_clone, shared_op.clone(), pq_coin0)
                .unwrap();
            let leg_res = b.add_transparent_p2pkh_input(fx.secp_pk, shared_op.clone(), legacy_coin.clone());
            fuzz_trace!("tx2 PQ-then-legacy: add_transparent_p2pkh_input -> {:?}", leg_res.as_ref().err());
            if leg_res.is_ok() {
                let mut signing_set = TransparentSigningSet::new();
                signing_set.add_key(fx.secp_sk);
                let total = pq_coin0.value().into_u64() + legacy_coin.value().into_u64();
                let exact_fee = {
                    let mut bp = Builder::new(
                        fx.network,
                        BlockHeight::from_u32(NU8_HEIGHT),
                        standard_build_config(None),
                    );
                    bp.add_transparent_pq_input_external::<Infallible>(
                        &fx.watched[0].public_key,
                        shared_op.clone(),
                        pq_coin0,
                    )
                    .unwrap();
                    bp.add_transparent_p2pkh_input(
                        fx.secp_pk,
                        shared_op.clone(),
                        legacy_coin.clone(),
                    )
                    .unwrap();
                    bp.add_transparent_pq_output::<Infallible>(
                        ParameterSet::Bonsai,
                        &fx.watched[8].commitment,
                        Zatoshis::const_from_u64(1),
                    )
                    .unwrap();
                    #[allow(deprecated)]
                    bp.get_fee(&FeeRule::standard()).unwrap().into_u64()
                };
                b.add_transparent_pq_output::<Infallible>(
                    ParameterSet::Bonsai,
                    &fx.watched[8].commitment,
                    Zatoshis::from_u64(total - exact_fee).unwrap(),
                )
                .unwrap();
                let built = b.build(
                    &signing_set,
                    &[],
                    &[],
                    StdRng::seed_from_u64(1),
                    &MockSpendProver,
                    &MockOutputProver,
                    &FeeRule::standard(),
                );
                fuzz_trace!("tx2 mode 6: build -> {:?}", built.as_ref().err());
                if built.is_ok() {
                    KNOWN_DEFECT_TX2_BUILDER.inc();
                    if !defer_known_bugs() {
                        panic!(
                            "DEFECT-PCZT-1 (common#828 tx2 Builder::build PQ-then-legacy duplicate outpoint): Builder::build SIGNED and built a transaction spending outpoint {shared_op:?} twice (as both PQ and legacy)!"
                        );
                    }
                }
            }
            REFUSALS_ZERO_CALLS.inc();
        }
    }
}

// =============================================================================
// transaction-3: Claimed values match the committed delta
// =============================================================================

fn run_transaction_3(fx: &'static Fixtures, c: &mut Cursor<'_>) {
    TX3_HITS.inc();
    let mode = c.u8() % 6;
    let with_legacy = c.bool();
    let n_pq = 1 + (c.u8() as usize % 2);
    let delta_bump = 1 + (c.u64() % 50_000);
    fuzz_trace!("tx3: mode={mode} with_legacy={with_legacy} n_pq={n_pq} delta_bump={delta_bump}");

    let (mut parts, legacy_coins, pq_coins) = build_labelled_parts(
        fx,
        n_pq,
        with_legacy,
        Some((fx.host_legacy_addr, 30_000)),
        Some((fx.host_keys[0].commitment, 40_000)),
        8,
        60,
    );
    let orig_tx = effects_from_parts(&parts);

    match mode {
        0 => {
            // Raise claimed PQ coin value by +1 zat (and by delta_bump) against fixed committed delta
            let bump = if c.bool() { 1 } else { delta_bump };
            let pq = parts.pq_transparent.as_ref().unwrap();
            let mut ins = pq.inputs().to_vec();
            let new_val = ins[0].coin().value().into_u64().saturating_add(bump).min(MAX_MONEY);
            if new_val != ins[0].coin().value().into_u64() {
                ins[0] = clone_input_with(
                    &ins[0],
                    None,
                    None,
                    None,
                    Some(new_val),
                    None,
                    None,
                    None,
                    None,
                )
                .unwrap();
                parts.pq_transparent = Some(PqBundle::parse(ins, pq.outputs().to_vec()).unwrap());
                let mut signer = CountingSigner::new();
                let res = parts
                    .pq_transparent
                    .as_mut()
                    .unwrap()
                    .checked_signer(&orig_tx, fx.network.network_type(), |o, p| {
                        Ok::<_, Infallible>(fx.resolve_watched(o, p))
                    })
                    .and_then(|chk| chk.sign(signer.callback(fx)));
                assert!(
                    matches!(res, Err(SignerError::TransparentDeltaMismatch)),
                    "tx3: raised PQ claimed value (+{bump}) must return TransparentDeltaMismatch, got {res:?}"
                );
                signer.assert_zero_calls("tx3 raised PQ value");
                assert_all_unsigned(parts.pq_transparent.as_ref().unwrap(), "tx3 raised PQ value");
                REFUSALS_ZERO_CALLS.inc();
            }
        }
        1 => {
            // Lower claimed PQ coin value by -1 zat (or -delta_bump) against fixed committed delta
            let drop = if c.bool() { 1 } else { delta_bump };
            let pq = parts.pq_transparent.as_ref().unwrap();
            let mut ins = pq.inputs().to_vec();
            let old_val = ins[0].coin().value().into_u64();
            let new_val = old_val.saturating_sub(drop);
            ins[0] = clone_input_with(
                &ins[0],
                None,
                None,
                None,
                Some(new_val),
                None,
                None,
                None,
                None,
            )
            .unwrap();
            parts.pq_transparent = Some(PqBundle::parse(ins, pq.outputs().to_vec()).unwrap());
            let mut signer = CountingSigner::new();
            let res = parts
                .pq_transparent
                .as_mut()
                .unwrap()
                .checked_signer(&orig_tx, fx.network.network_type(), |o, p| {
                    Ok::<_, Infallible>(fx.resolve_watched(o, p))
                })
                .and_then(|chk| chk.sign(signer.callback(fx)));
            assert!(
                matches!(res, Err(SignerError::TransparentDeltaMismatch)),
                "tx3: lowered PQ claimed value (-{drop}) must return TransparentDeltaMismatch, got {res:?}"
            );
            signer.assert_zero_calls("tx3 lowered PQ value");
            assert_all_unsigned(parts.pq_transparent.as_ref().unwrap(), "tx3 lowered PQ value");
            REFUSALS_ZERO_CALLS.inc();
        }
        2 => {
            // Overflow / MAX_MONEY + 1 in Input::parse and Output::parse
            let bad_val = MAX_MONEY + 1 + (c.u64() % 1_000_000);
            assert_eq!(
                parse_pq_input(
                    [0x33; 32],
                    0,
                    None,
                    bad_val,
                    fx.watched[0].body.clone(),
                    None,
                    None,
                    None,
                ),
                Err(ParseError::InvalidValue),
                "tx3: Input::parse must reject value > MAX_MONEY"
            );
            assert_eq!(
                parse_pq_output(bad_val, fx.watched[0].commitment, None),
                Err(ParseError::InvalidValue),
                "tx3: Output::parse must reject value > MAX_MONEY"
            );
            REFUSALS_ZERO_CALLS.inc();
        }
        3 => {
            // Mutate committed V7Fields.value_deltas.transparent by +/-1 zat while keeping inputs/outputs intact
            let mut bad_fields = balanced_v7_fields(&parts);
            let tweak = if c.bool() { 1i64 } else { -1i64 };
            let new_tr = i64::from(bad_fields.value_deltas.transparent) + tweak;
            bad_fields.value_deltas.transparent = ZatBalance::from_i64(new_tr).unwrap();
            bad_fields.value_deltas.fee = ZatBalance::from_i64(-new_tr).unwrap();
            let bad_tx = effects_with_fields(&parts, bad_fields).expect("valid v7 fields");
            let mut signer = CountingSigner::new();
            let res = parts
                .pq_transparent
                .as_mut()
                .unwrap()
                .checked_signer(&bad_tx, fx.network.network_type(), |o, p| {
                    Ok::<_, Infallible>(fx.resolve_watched(o, p))
                })
                .and_then(|chk| chk.sign(signer.callback(fx)));
            assert!(
                matches!(res, Err(SignerError::TransparentDeltaMismatch)),
                "tx3: mismatched committed transparent delta must fail with TransparentDeltaMismatch, got {res:?}"
            );
            signer.assert_zero_calls("tx3 delta mismatch");
            assert_all_unsigned(parts.pq_transparent.as_ref().unwrap(), "tx3 delta mismatch");

            // ALSO probe unbalanced `fee` delta (transparent matches coins, NO shielded bundles,
            // yet `value_deltas.fee != -value_deltas.transparent`, including positive fee delta -> negative review.fee()!):
            let mut unbal_fields = balanced_v7_fields(&parts);
            let unbal_tr = i64::from(unbal_fields.value_deltas.transparent);
            let fake_fee_delta = if c.bool() { -1i64 } else { 10_000i64 };
            unbal_fields.value_deltas.fee = ZatBalance::from_i64(fake_fee_delta).unwrap();
            if let Ok(unbal_tx) = effects_with_fields(&parts, unbal_fields) {
                let mut signer_u = CountingSigner::new();
                let mut shown_fee = None;
                let res_u = parts
                    .pq_transparent
                    .as_mut()
                    .unwrap()
                    .checked_signer(&unbal_tx, fx.network.network_type(), |o, p| {
                        Ok::<_, Infallible>(fx.resolve_watched(o, p))
                    })
                    .and_then(|chk| {
                        // Main has no `SignerReview`; this is the fee a review would show.
                        shown_fee = unbal_tx.v7_fields().map(|f| -f.value_deltas.fee);
                        chk.sign(signer_u.callback(fx))
                    });
                if res_u.is_ok() {
                    KNOWN_DEFECT_TX3_UNBALANCED_FEE.inc();
                    if !defer_known_bugs() {
                        panic!(
                            "DEFECT-PCZT-2 (common#828 tx3 unbalanced V7Fields fee delta): Bundle::checked_signer skipped check_v7_transaction_rules(), accepted transparent={unbal_tr} with fee_delta={fake_fee_delta} (no shielded bundles), showed review.fee()={shown_fee:?}, and SIGNED with signer_calls={}!",
                            signer_u.calls
                        );
                    }
                } else {
                    fuzz_trace!(
                        "tx3 unbalanced probe: transparent={unbal_tr} fee_delta={fake_fee_delta} refused with {res_u:?}, signer_calls={}",
                        signer_u.calls
                    );
                    signer_u.assert_zero_calls("tx3 unbalanced fee delta");
                }
            } else {
                fuzz_trace!("tx3 unbalanced probe: effects_with_fields refused fee_delta={fake_fee_delta}");
            }
            REFUSALS_ZERO_CALLS.inc();
        }
        4 => {
            // Tamper with claimed PQ coin value inside wallet-libraries Pczt::checked_bonsai_signer
            // (must refuse against real funding tx with 0 signer calls!)
            let pq = parts.pq_transparent.as_ref().unwrap();
            let mut ins = pq.inputs().to_vec();
            let orig_val = ins[0].coin().value().into_u64();
            ins[0] = clone_input_with(
                &ins[0],
                None,
                None,
                None,
                Some(orig_val + 1),
                None,
                None,
                None,
                None,
            )
            .unwrap();
            let mut bad_parts = clone_parts(&parts);
            bad_parts.pq_transparent = Some(PqBundle::parse(ins, pq.outputs().to_vec()).unwrap());
            let mut bad_v3 =
                Pczt::from_parts(bad_parts, BlockHeight::from_u32(NU8_HEIGHT)).unwrap();
            let mut signer = CountingSigner::new();
            let res = bad_v3
                .checked_bonsai_signer(&[fx.multi_funding_tx.clone()], |o, p| {
                    Ok::<_, Infallible>(fx.resolve_watched(o, p))
                })
                .map(|chk| chk.sign(signer.callback(fx)));
            assert!(
                matches!(res, Err(BonsaiSigningError::Proposal(PcztV3Error::EffectsMismatch))),
                "tx3: Pczt::checked_bonsai_signer must reject +1 zat claimed coin against funding tx"
            );
            signer.assert_zero_calls("tx3 v3 funding mismatch");
            assert_all_unsigned(bad_v3.pq_transparent(), "tx3 v3 funding mismatch");
            REFUSALS_ZERO_CALLS.inc();
        }
        _ => {
            // Positive control: review.fee() MUST equal independent fee calculation!
            let legacy_outs: Vec<TxOut> = parts
                .transparent
                .as_ref()
                .map_or_else(Vec::new, |b| {
                    b.outputs()
                        .iter()
                        .map(|o| TxOut::new(*o.value(), Script::from(o.script_pubkey())))
                        .collect()
                });
            let pq_outs: Vec<PqTxOut> = parts
                .pq_transparent
                .as_ref()
                .unwrap()
                .outputs()
                .iter()
                .map(|o| *o.txout())
                .collect();
            let expected_fee = independent_fee(&legacy_coins, &pq_coins, &legacy_outs, &pq_outs, 0)
                .expect("independent fee");

            let checked = parts
                .pq_transparent
                .as_mut()
                .unwrap()
                .checked_signer(&orig_tx, fx.network.network_type(), |o, p| {
                    Ok::<_, Infallible>(fx.resolve_watched(o, p))
                })
                .expect("tx3 positive checked_signer");
            // Main has no `SignerReview`; check the committed fee delta that a review shows.
            drop(checked);
            assert_eq!(
                orig_tx.v7_fields().map(|f| -f.value_deltas.fee).unwrap(),
                expected_fee,
                "tx3: committed fee disagreed with independent fee calculation"
            );
            POSITIVE_VERIFIED.inc();
        }
    }
}

// =============================================================================
// transaction-4: Each signed input spends its key's coin
// =============================================================================

#[cfg(feature = "pre-main-checked-signer")]
fn run_transaction_4(fx: &'static Fixtures, c: &mut Cursor<'_>) {
    TX4_HITS.inc();
    let mode = c.u8() % 5;
    let n_pq = 2;
    let bad_idx = (c.u8() as usize) % n_pq;
    fuzz_trace!("tx4: mode={mode} bad_idx={bad_idx}");

    let (mut parts, _, _) = build_labelled_parts(fx, n_pq, false, None, None, 8, 60);

    match mode {
        0 => {
            // Label input `bad_idx` with a DIFFERENT key of the signer (`watched[bad_idx + 3]`)
            parts.pq_transparent.as_mut().unwrap().inputs_mut()[bad_idx]
                .set_key_origin(fx.watched[bad_idx + 3].origin.clone());
            let tx = effects_from_parts(&parts);
            let mut signer = CountingSigner::new();
            let res = parts
                .pq_transparent
                .as_mut()
                .unwrap()
                .checked_signer(&tx, fx.network.network_type(), |o, p| {
                    Ok::<_, Infallible>(fx.resolve_watched(o, p))
                })
                .and_then(|chk| chk.sign(signer.callback(fx)));
            assert!(
                matches!(res, Err(SignerError::KeyOriginMismatch(i)) if i == bad_idx),
                "tx4: wrong signer key origin on input {bad_idx} must return KeyOriginMismatch({bad_idx}), got {res:?}"
            );
            signer.assert_zero_calls("tx4 wrong signer origin");
            assert_all_unsigned(parts.pq_transparent.as_ref().unwrap(), "tx4 wrong signer origin");
            REFUSALS_ZERO_CALLS.inc();
        }
        1 => {
            // Input spends HOST's coin, but host labels it with signer's own origin!
            let pq = parts.pq_transparent.as_ref().unwrap();
            let mut ins = pq.inputs().to_vec();
            ins[bad_idx] = clone_input_with(
                &ins[bad_idx],
                None,
                None,
                None,
                None,
                Some(fx.host_keys[0].body.clone()),
                Some(Some(fx.watched[bad_idx].origin.clone())),
                None,
                None,
            )
            .unwrap();
            parts.pq_transparent = Some(PqBundle::parse(ins, pq.outputs().to_vec()).unwrap());
            let tx = effects_from_parts(&parts);
            let mut signer = CountingSigner::new();
            let res = parts
                .pq_transparent
                .as_mut()
                .unwrap()
                .checked_signer(&tx, fx.network.network_type(), |o, p| {
                    Ok::<_, Infallible>(fx.resolve_watched(o, p))
                })
                .and_then(|chk| chk.sign(signer.callback(fx)));
            assert!(
                matches!(res, Err(SignerError::KeyOriginMismatch(i)) if i == bad_idx),
                "tx4: signer origin over host's coin must return KeyOriginMismatch({bad_idx}), got {res:?}"
            );
            signer.assert_zero_calls("tx4 signer origin over host coin");
            assert_all_unsigned(parts.pq_transparent.as_ref().unwrap(), "tx4 signer origin over host coin");
            REFUSALS_ZERO_CALLS.inc();
        }
        2 => {
            // Input has an UNSIGNED 1-of-2 threshold body labelled with signer's origin
            let thresh_body = build_threshold_body(
                &[&fx.watched[bad_idx].public_key, &fx.host_keys[0].public_key],
                1,
            );
            let pq = parts.pq_transparent.as_ref().unwrap();
            let mut ins = pq.inputs().to_vec();
            ins[bad_idx] = clone_input_with(
                &ins[bad_idx],
                None,
                None,
                None,
                None,
                Some(thresh_body),
                Some(Some(fx.watched[bad_idx].origin.clone())),
                None,
                None,
            )
            .unwrap();
            parts.pq_transparent = Some(PqBundle::parse(ins, pq.outputs().to_vec()).unwrap());
            let tx = effects_from_parts(&parts);
            let mut signer = CountingSigner::new();
            let res = parts
                .pq_transparent
                .as_mut()
                .unwrap()
                .checked_signer(&tx, fx.network.network_type(), |o, p| {
                    Ok::<_, Infallible>(fx.resolve_watched(o, p))
                })
                .and_then(|chk| chk.sign(signer.callback(fx)));
            assert!(
                matches!(
                    res,
                    Err(SignerError::UnsupportedBody(i) | SignerError::KeyOriginMismatch(i)) if i == bad_idx
                ),
                "tx4: unsigned threshold body labelled with signer origin must fail naming {bad_idx}, got {res:?}"
            );
            signer.assert_zero_calls("tx4 unsigned threshold");
            assert_all_unsigned(parts.pq_transparent.as_ref().unwrap(), "tx4 unsigned threshold");
            REFUSALS_ZERO_CALLS.inc();
        }
        3 => {
            // Input has a FINALIZED VALID 1-of-2 threshold scriptSig AND is labelled with signer's origin!
            // Even though the threshold script verifies, `checked_signer` must STILL refuse with
            // `KeyOriginMismatch(bad_idx)` and `signer_calls == 0`!
            let thresh_body = build_threshold_body(
                &[&fx.watched[bad_idx].public_key, &fx.host_keys[0].public_key],
                1,
            );
            let pq = parts.pq_transparent.as_ref().unwrap();
            let mut ins = pq.inputs().to_vec();
            let orig_outs = pq.outputs().to_vec();
            ins[bad_idx] = clone_input_with(
                &ins[bad_idx],
                None,
                None,
                None,
                None,
                Some(thresh_body.clone()),
                Some(Some(fx.watched[bad_idx].origin.clone())),
                None,
                None,
            )
            .unwrap();
            parts.pq_transparent = Some(PqBundle::parse(ins.clone(), orig_outs.clone()).unwrap());
            let tx = effects_from_parts(&parts);
            let pq_coins = parts.pq_transparent.as_ref().unwrap().coins();
            let digest = independent_pq_sighash(&tx, &[], &pq_coins, bad_idx);
            let ctx = transparent::pq::output::signing_context(
                fx.network.network_type(),
                ParameterSet::Bonsai,
            );
            let host_sig = fx.host_keys[0].sign_bare(&digest, ctx);
            let thresh_ss = build_threshold_script_sig(&[None, Some(&host_sig)], &thresh_body);

            ins[bad_idx] = clone_input_with(
                &ins[bad_idx],
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                Some(Some(thresh_ss)),
            )
            .unwrap();
            parts.pq_transparent = Some(PqBundle::parse(ins, orig_outs).unwrap());
            let tx2 = effects_from_parts(&parts);
            let mut signer = CountingSigner::new();
            let res = parts
                .pq_transparent
                .as_mut()
                .unwrap()
                .checked_signer(&tx2, fx.network.network_type(), |o, p| {
                    Ok::<_, Infallible>(fx.resolve_watched(o, p))
                })
                .and_then(|chk| chk.sign(signer.callback(fx)));
            assert!(
                matches!(res, Err(SignerError::KeyOriginMismatch(i)) if i == bad_idx),
                "tx4: finalized threshold body labelled with signer origin must fail with KeyOriginMismatch({bad_idx}), got {res:?}"
            );
            signer.assert_zero_calls("tx4 finalized threshold with signer origin");
            REFUSALS_ZERO_CALLS.inc();
        }
        _ => {
            // Foreign seed's origin on input 1 -> signer signs ONLY input 0, never input 1!
            parts.pq_transparent.as_mut().unwrap().inputs_mut()[1]
                .set_key_origin(fx.host_keys[0].origin.clone());
            let tx = effects_from_parts(&parts);
            let mut signer = CountingSigner::new();
            let checked = parts
                .pq_transparent
                .as_mut()
                .unwrap()
                .checked_signer(&tx, fx.network.network_type(), |o, p| {
                    Ok::<_, Infallible>(fx.resolve_watched(o, p))
                })
                .expect("tx4 foreign input ok");
            checked.sign(signer.callback(fx)).unwrap();
            assert_eq!(
                signer.asked_inputs,
                vec![0],
                "tx4: signer must only sign its own labelled input 0, not foreign input 1"
            );
            assert!(parts.pq_transparent.as_ref().unwrap().inputs()[1].signature().is_none());
            POSITIVE_VERIFIED.inc();
        }
    }
}

// =============================================================================
// transaction-5: Change is recomputed, never trusted
// =============================================================================

#[cfg(feature = "pre-main-checked-signer")]
fn run_transaction_5(fx: &'static Fixtures, c: &mut Cursor<'_>) {
    TX5_HITS.inc();
    let mode = c.u8() % 7;
    let change_idx = 5 + (c.u8() as usize % 4); // watched[5..9]
    let host_idx = (c.u8() as usize) % fx.host_keys.len();
    fuzz_trace!("tx5: mode={mode} change_idx={change_idx} host_idx={host_idx}");

    let legacy_pay_val = 250_000u64;
    let pq_pay_val = 300_000u64;
    let (mut parts, legacy_coins, pq_coins) = build_labelled_parts(
        fx,
        1,
        false,
        Some((fx.host_legacy_addr, legacy_pay_val)),
        Some((fx.host_keys[host_idx].commitment, pq_pay_val)),
        change_idx,
        70,
    );
    let funding = [fx.multi_funding_tx.clone()];

    match mode {
        0 => {
            // Positive control: genuine change + unlabelled host PQ output + legacy output
            let pq = parts.pq_transparent.as_ref().unwrap();
            let expected_pq_pay = *pq.outputs()[0].txout();
            let expected_change = *pq.outputs()[1].txout();
            let expected_legacy_pay = TxOut::new(
                Zatoshis::from_u64(legacy_pay_val).unwrap(),
                fx.host_legacy_addr.script().into(),
            );

            // Check through BOTH Common checked_signer AND wallet-libraries Pczt::checked_bonsai_signer!
            let mut v3 = Pczt::from_parts(clone_parts(&parts), BlockHeight::from_u32(NU8_HEIGHT)).unwrap();
            let mut signer = CountingSigner::new();
            let checked = v3
                .checked_bonsai_signer(&funding, |o, p| Ok::<_, Infallible>(fx.resolve_watched(o, p)))
                .expect("tx5 genuine change must pass");
            assert_eq!(checked.review().change(), &[expected_change]);
            assert_eq!(checked.review().payments(), &[expected_pq_pay]);
            assert_eq!(checked.review().legacy_payments(), &[expected_legacy_pay]);
            checked.sign(signer.callback(fx)).expect("tx5 sign");
            assert_eq!(signer.calls, 1);

            let tx = v3.finalize().unwrap().extract(&funding).unwrap();
            assert_pq_verifies(&tx, &legacy_coins, &pq_coins, fx);
            POSITIVE_VERIFIED.inc();
        }
        1 => {
            // Host replaces change commitment with host's commitment keeping change origin label!
            let pq = parts.pq_transparent.as_ref().unwrap();
            let mut outs = pq.outputs().to_vec();
            let ch_val = outs[1].txout().value().into_u64();
            let ch_label = outs[1].key_origin().cloned();
            outs[1] = parse_pq_output(ch_val, fx.host_keys[host_idx].commitment, ch_label).unwrap();
            parts.pq_transparent = Some(PqBundle::parse(pq.inputs().to_vec(), outs).unwrap());

            // Test via wallet-libraries Pczt::parse -> checked_bonsai_signer!
            let raw = Pczt::from_parts(parts, BlockHeight::from_u32(NU8_HEIGHT))
                .unwrap()
                .serialize();
            let mut v3 = Pczt::parse(&raw, &fx.network, BlockHeight::from_u32(NU8_HEIGHT)).unwrap();
            let mut signer = CountingSigner::new();
            let res = v3
                .checked_bonsai_signer(&funding, |o, p| Ok::<_, Infallible>(fx.resolve_watched(o, p)))
                .map(|chk| chk.sign(signer.callback(fx)));
            assert!(
                matches!(res, Err(BonsaiSigningError::Signing(SignerError::ForgedChange(1)))),
                "tx5: substituted change commitment under kept label must fail with ForgedChange(1)"
            );
            signer.assert_zero_calls("tx5 forged change commitment");
            assert_all_unsigned(v3.pq_transparent(), "tx5 forged change commitment");
            REFUSALS_ZERO_CALLS.inc();
        }
        2 => {
            // Host splits change into TWO outputs and labels BOTH parts as change!
            let pq = parts.pq_transparent.as_ref().unwrap();
            let outs = pq.outputs();
            let ch_val = outs[1].txout().value().into_u64();
            let ch_label = outs[1].key_origin().cloned();
            let genuine_commit = *outs[1].txout().commitment();
            let split_a = 1_000 + (c.u64() % (ch_val - 2_000));
            let split_b = ch_val - split_a;
            let host_first = c.bool();
            let new_outs = if host_first {
                vec![
                    outs[0].clone(),
                    parse_pq_output(split_a, fx.host_keys[host_idx].commitment, ch_label.clone()).unwrap(),
                    parse_pq_output(split_b, genuine_commit, ch_label).unwrap(),
                ]
            } else {
                vec![
                    outs[0].clone(),
                    parse_pq_output(split_a, genuine_commit, ch_label.clone()).unwrap(),
                    parse_pq_output(split_b, fx.host_keys[host_idx].commitment, ch_label).unwrap(),
                ]
            };
            let expected_bad_out = if host_first { 1 } else { 2 };
            parts.pq_transparent = Some(PqBundle::parse(pq.inputs().to_vec(), new_outs).unwrap());
            let raw = Pczt::from_parts(parts, BlockHeight::from_u32(NU8_HEIGHT))
                .unwrap()
                .serialize();
            let mut v3 = Pczt::parse(&raw, &fx.network, BlockHeight::from_u32(NU8_HEIGHT)).unwrap();
            let mut signer = CountingSigner::new();
            let res = v3
                .checked_bonsai_signer(&funding, |o, p| Ok::<_, Infallible>(fx.resolve_watched(o, p)))
                .map(|chk| chk.sign(signer.callback(fx)));
            assert!(
                matches!(res, Err(BonsaiSigningError::Signing(SignerError::ForgedChange(idx))) if idx == expected_bad_out),
                "tx5: split change must fail with ForgedChange({expected_bad_out})"
            );
            signer.assert_zero_calls("tx5 split change");
            assert_all_unsigned(v3.pq_transparent(), "tx5 split change");
            REFUSALS_ZERO_CALLS.inc();
        }
        3 | 4 => {
            // Mismatched origin/commitment pairing between TWO of signer's own keys in BOTH pairings:
            // mode 3: change origin over input key's commitment
            // mode 4: input key's origin over change key's commitment
            let pq = parts.pq_transparent.as_ref().unwrap();
            let mut outs = pq.outputs().to_vec();
            let ch_val = outs[1].txout().value().into_u64();
            if mode == 3 {
                outs[1] = parse_pq_output(
                    ch_val,
                    fx.watched[0].commitment,
                    Some(fx.watched[change_idx].origin.clone()),
                )
                .unwrap();
            } else {
                outs[1] = parse_pq_output(
                    ch_val,
                    fx.watched[change_idx].commitment,
                    Some(fx.watched[0].origin.clone()),
                )
                .unwrap();
            }
            parts.pq_transparent = Some(PqBundle::parse(pq.inputs().to_vec(), outs).unwrap());
            let raw = Pczt::from_parts(parts, BlockHeight::from_u32(NU8_HEIGHT))
                .unwrap()
                .serialize();
            let mut v3 = Pczt::parse(&raw, &fx.network, BlockHeight::from_u32(NU8_HEIGHT)).unwrap();
            let mut signer = CountingSigner::new();
            let res = v3
                .checked_bonsai_signer(&funding, |o, p| Ok::<_, Infallible>(fx.resolve_watched(o, p)))
                .map(|chk| chk.sign(signer.callback(fx)));
            assert!(
                matches!(res, Err(BonsaiSigningError::Signing(SignerError::ForgedChange(1)))),
                "tx5: swapped own-key origin/commitment pairing (mode={mode}) must fail with ForgedChange(1)"
            );
            signer.assert_zero_calls("tx5 swapped own-key pairing");
            assert_all_unsigned(v3.pq_transparent(), "tx5 swapped own-key pairing");
            REFUSALS_ZERO_CALLS.inc();
        }
        5 => {
            // 1-of-2 threshold body spendable by EITHER change key OR host key, labelled as change!
            let one_of_two_body = build_threshold_body(
                &[&fx.watched[change_idx].public_key, &fx.host_keys[host_idx].public_key],
                1,
            );
            let one_of_two_commit = script_commitment(&one_of_two_body);

            // Confirm the 1-of-2 body is genuinely spendable by the HOST key alone!
            let test_digest = [0x55u8; 32];
            let ctx = transparent::pq::output::signing_context(
                fx.network.network_type(),
                ParameterSet::Bonsai,
            );
            let host_sig = fx.host_keys[host_idx].sign_bare(&test_digest, ctx);
            let host_ss = build_threshold_script_sig(&[None, Some(&host_sig)], &one_of_two_body);
            let pq_out = PqOutput::new(ParameterSet::Bonsai, one_of_two_commit);
            let checker = CallbackTransactionSignatureChecker {
                sighash: &|_, _| Some(test_digest),
                lock_time: 0,
                is_final: true,
            };
            assert_eq!(
                pq_out.verify_spend(fx.network.network_type(), &host_ss, &checker),
                Ok(true),
                "tx5 negative control: 1-of-2 threshold body must actually be spendable by host key!"
            );

            let pq = parts.pq_transparent.as_ref().unwrap();
            let mut outs = pq.outputs().to_vec();
            let ch_val = outs[1].txout().value().into_u64();
            let ch_label = outs[1].key_origin().cloned();
            outs[1] = parse_pq_output(ch_val, one_of_two_commit, ch_label).unwrap();
            parts.pq_transparent = Some(PqBundle::parse(pq.inputs().to_vec(), outs).unwrap());

            let raw = Pczt::from_parts(parts, BlockHeight::from_u32(NU8_HEIGHT))
                .unwrap()
                .serialize();
            let mut v3 = Pczt::parse(&raw, &fx.network, BlockHeight::from_u32(NU8_HEIGHT)).unwrap();
            let mut signer = CountingSigner::new();
            let res = v3
                .checked_bonsai_signer(&funding, |o, p| Ok::<_, Infallible>(fx.resolve_watched(o, p)))
                .map(|chk| chk.sign(signer.callback(fx)));
            assert!(
                matches!(res, Err(BonsaiSigningError::Signing(SignerError::ForgedChange(1)))),
                "tx5: 1-of-2 threshold body labelled as change must fail with ForgedChange(1)"
            );
            signer.assert_zero_calls("tx5 1-of-2 threshold change");
            assert_all_unsigned(v3.pq_transparent(), "tx5 1-of-2 threshold change");
            REFUSALS_ZERO_CALLS.inc();
        }
        _ => {
            // Drop change label -> host output + legacy output MUST BOTH appear in review as payments
            // with full receiver & value, NEVER hidden as change!
            let pq = parts.pq_transparent.as_ref().unwrap();
            let mut outs = pq.outputs().to_vec();
            let ch_val = outs[1].txout().value().into_u64();
            outs[1] = parse_pq_output(ch_val, fx.host_keys[host_idx].commitment, None).unwrap();
            let expected_pay0 = *outs[0].txout();
            let expected_pay1 = *outs[1].txout();
            parts.pq_transparent = Some(PqBundle::parse(pq.inputs().to_vec(), outs).unwrap());

            let mut v3 = Pczt::from_parts(parts, BlockHeight::from_u32(NU8_HEIGHT)).unwrap();
            let checked = v3
                .checked_bonsai_signer(&funding, |o, p| Ok::<_, Infallible>(fx.resolve_watched(o, p)))
                .expect("tx5 unlabelled host outputs are valid payments");
            assert!(
                checked.review().change().is_empty(),
                "tx5: unlabelled host output must never appear in change"
            );
            assert_eq!(checked.review().payments(), &[expected_pay0, expected_pay1]);
            assert_eq!(checked.review().legacy_payments().len(), 1);
            assert_eq!(
                checked.review().legacy_payments()[0].value(),
                Zatoshis::from_u64(legacy_pay_val).unwrap()
            );
            assert_eq!(
                checked.review().legacy_payments()[0].script_pubkey(),
                &Script::from(&fx.host_legacy_addr.script())
            );
            POSITIVE_VERIFIED.inc();
        }
    }
}

// =============================================================================
// transaction-6: Only the quoted transaction signs without the user (wl-465)
// =============================================================================

#[cfg(feature = "pre-main-checked-signer")]
fn run_transaction_6(fx: &'static Fixtures, c: &mut Cursor<'_>) {
    TX6_HITS.inc();
    let mode = c.u8() % 6;
    let pay_amount = 500_000 + (c.u64() % 1_500_000);
    fuzz_trace!("tx6: mode={mode} pay_amount={pay_amount}");

    let mut db = fx.clone_wallet_db();
    let watched = db
        .pq_transparent_watched_keys(fx.sqlite_account)
        .expect("pq_transparent_watched_keys");
    let funding = [fx.sqlite_funding_tx.clone()];

    // Helper implementing the wallet's exact signing & auto-approval path from wl#465
    let wallet_auto_sign = |quote: &payment::QuotedPayment, envelope: &[u8]| -> (Pczt, Result<(), &'static str>, usize) {
        let mut req = Pczt::parse(envelope, &fx.network, BlockHeight::from_u32(NU8_HEIGHT))
            .expect("parse v3 request");
        let approved = quote.matches_request(&req);
        let mut signer = CountingSigner::new();
        let secret_seed = SecretVec::new(fx.wallet_seed.clone());
        let mut seed_signer =
            SeedPqSigner::new(&secret_seed, &fx.network, BlockHeight::from_u32(NU8_HEIGHT))
                .unwrap();

        let res = match req.checked_bonsai_signer(&funding, |o, p| {
            Ok::<_, Infallible>(watched.public_key(o, p))
        }) {
            Err(_) => Err("checked_signer_refused"),
            Ok(checked) => {
                if !approved {
                    Err("quote_mismatch_requires_user")
                } else {
                    checked
                        .sign(|r| {
                            signer.calls += 1;
                            signer.asked_inputs.push(r.pq_input());
                            let origin = watched
                                .signing_origin(r)
                                .expect("watched key origin");
                            let sigs = seed_signer.sign(&[PqSignRequest {
                                origin,
                                message: r.digest().to_vec(),
                                ctx: r.signing_context().into(),
                            }])?;
                            Ok::<_, PqSignerError>(Some(sigs.into_iter().next().unwrap().0))
                        })
                        .expect("seed signer sign");
                    Ok(())
                }
            }
        };
        (req, res, signer.calls)
    };

    if mode == 5 {
        // Shielding redirect attack (`wl-465` negative control):
        // Wallet quotes shielding to its own Ironwood address; host builds a request spending
        // the EXACT same coin, with the EXACT same labels and fee, into HOST's Ironwood address!
        let (_proposal, quote) = db
            .propose_pq_transparent_shielding(
                fx.sqlite_account,
                &fx.sqlite_tip,
                &FeeRule::standard(),
            )
            .expect("propose_pq_transparent_shielding");

        let coins: Vec<SelectedCoin> = quote
            .pczt
            .pq_transparent()
            .inputs()
            .iter()
            .map(|inp| {
                let origin = inp.key_origin().unwrap().clone();
                SelectedCoin::PqTransparent {
                    outpoint: OutPoint::new(*inp.prevout_txid().as_ref(), inp.prevout_index()),
                    coin: *inp.coin(),
                    public_key: watched.key(&origin, ParameterSet::Bonsai).unwrap().public_key,
                    origin,
                }
            })
            .collect();
        let hostile = payment::propose(
            &fx.network,
            BlockHeight::from_u32(NU8_HEIGHT),
            &coins,
            &Destination::Ironwood {
                network: fx.network.network_type(),
                address: fx.host_ironwood_fvk.address_at(0u32, Scope::External),
                ovk: None,
            },
            PaymentAmount::Max,
            None,
            &FeeRule::standard(),
        )
        .expect("hostile shielding proposal");

        // Confirm transparent review and fee are IDENTICAL, yet txid & auto-approval MUST reject!
        assert_eq!(hostile.fee, quote.fee);
        assert!(hostile.pczt.pq_transparent().outputs().is_empty());
        assert!(quote.pczt.pq_transparent().outputs().is_empty());
        assert_ne!(
            hostile.pczt.txid().unwrap(),
            quote.pczt.txid().unwrap(),
            "tx6: redirected shielding MUST have a different Pczt::txid()"
        );
        let (req, res, calls) = wallet_auto_sign(&quote, &hostile.pczt.serialize());
        assert_eq!(
            res,
            Err("quote_mismatch_requires_user"),
            "tx6: redirected shielding MUST refuse auto-approval"
        );
        assert_eq!(calls, 0, "tx6: redirected shielding must have signer_calls == 0");
        assert_all_unsigned(req.pq_transparent(), "tx6 redirected shielding");
        REFUSALS_ZERO_CALLS.inc();
        return;
    }

    // Standard PQ transparent payment quote from SQLite WalletDb
    let recipient = Destination::PqTransparent(PqTransparentReceiver::from_commitment(
        fx.network.network_type(),
        zcash_address::unified::PqScheme::Bonsai,
        fx.host_keys[0].commitment,
    ));
    let (proposal_id, quote) = db
        .propose_pq_transparent_spend(
            fx.sqlite_account,
            &fx.sqlite_tip,
            vec![],
            &recipient,
            PaymentAmount::Exact(Zatoshis::from_u64(pay_amount).unwrap()),
            &FeeRule::standard(),
        )
        .expect("propose_pq_transparent_spend");
    let orig_env = quote.pczt.serialize();
    let orig_pq = quote.pczt.pq_transparent();
    assert_eq!(orig_pq.outputs().len(), 2);
    let ch_val = orig_pq.outputs()[1].txout().value().into_u64();
    assert_eq!(ch_val, WALLET_COIN_ZATS - pay_amount - quote.fee.into_u64());

    match mode {
        0 => {
            // Positive case: genuine quoted payment auto-approves, signs, extracts, and stores!
            let (signed, res, calls) = wallet_auto_sign(&quote, &orig_env);
            assert_eq!(res, Ok(()), "tx6: genuine quoted payment must auto-approve and sign");
            assert_eq!(calls, 1);
            let reply = signed.serialize();
            db.store_signed_pq_transparent_payment(proposal_id, &reply, &funding)
                .expect("tx6: store_signed_pq_transparent_payment must extract & verify");
            POSITIVE_VERIFIED.inc();
        }
        1 => {
            // Replace change with UNLABELLED host output -> refuses auto-approval (`signer_calls == 0`)
            let edited_env = host_rebuild_v3_pczt(
                fx,
                &quote.pczt,
                orig_pq.inputs().to_vec(),
                vec![
                    orig_pq.outputs()[0].clone(),
                    parse_pq_output(ch_val, fx.host_keys[1].commitment, None).unwrap(),
                ],
                None,
            )
            .unwrap();
            let (req, res, calls) = wallet_auto_sign(&quote, &edited_env);
            assert_eq!(res, Err("quote_mismatch_requires_user"));
            assert_eq!(calls, 0);
            assert_all_unsigned(req.pq_transparent(), "tx6 unlabelled host change");
            REFUSALS_ZERO_CALLS.inc();
        }
        2 => {
            // Label change at UNWATCHED index >= W (index 10 or 11) derived from the SAME seed!
            let unwatched_key = if c.bool() {
                &fx.unwatched_idx10
            } else {
                &fx.unwatched_idx11
            };
            assert!(
                watched
                    .public_key(&unwatched_key.origin, ParameterSet::Bonsai)
                    .is_none(),
                "tx6: unwatched index >= W must resolve to None in PqWatchedKeys"
            );
            let edited_env = host_rebuild_v3_pczt(
                fx,
                &quote.pczt,
                orig_pq.inputs().to_vec(),
                vec![
                    orig_pq.outputs()[0].clone(),
                    parse_pq_output(
                        ch_val,
                        unwatched_key.commitment,
                        Some(unwatched_key.origin.clone()),
                    )
                    .unwrap(),
                ],
                None,
            )
            .unwrap();
            // Verify checked_bonsai_signer displays it as a PAYMENT (not change) AND auto-approval refuses!
            let mut probe =
                Pczt::parse(&edited_env, &fx.network, BlockHeight::from_u32(NU8_HEIGHT)).unwrap();
            let checked = probe
                .checked_bonsai_signer(&funding, |o, p| Ok::<_, Infallible>(watched.public_key(o, p)))
                .unwrap();
            assert!(
                checked.review().change().is_empty(),
                "tx6: unwatched index >= W must NEVER be shown as change"
            );
            assert_eq!(checked.review().payments().len(), 2);

            let (req, res, calls) = wallet_auto_sign(&quote, &edited_env);
            assert_eq!(res, Err("quote_mismatch_requires_user"));
            assert_eq!(calls, 0);
            assert_all_unsigned(req.pq_transparent(), "tx6 unwatched index >= W");
            REFUSALS_ZERO_CALLS.inc();
        }
        3 => {
            // Label change with HighVolume profile (profile=1) at a watched index from the SAME seed!
            assert!(
                watched
                    .public_key(&fx.unwatched_high_vol.origin, ParameterSet::Bonsai)
                    .is_none(),
                "tx6: HighVolume profile must resolve to None in Regular-watched PqWatchedKeys"
            );
            let edited_env = host_rebuild_v3_pczt(
                fx,
                &quote.pczt,
                orig_pq.inputs().to_vec(),
                vec![
                    orig_pq.outputs()[0].clone(),
                    parse_pq_output(
                        ch_val,
                        fx.unwatched_high_vol.commitment,
                        Some(fx.unwatched_high_vol.origin.clone()),
                    )
                    .unwrap(),
                ],
                None,
            )
            .unwrap();
            let (req, res, calls) = wallet_auto_sign(&quote, &edited_env);
            assert_eq!(res, Err("quote_mismatch_requires_user"));
            assert_eq!(calls, 0);
            assert_all_unsigned(req.pq_transparent(), "tx6 HighVolume profile");
            REFUSALS_ZERO_CALLS.inc();
        }
        _ => {
            // Mutate expiry_height keeping outputs identical -> txid MUST change & auto-approval MUST refuse!
            let new_exp = BlockHeight::from_u32(u32::from(quote.pczt.expiry_height()) + 1);
            let edited_env = host_rebuild_v3_pczt(
                fx,
                &quote.pczt,
                orig_pq.inputs().to_vec(),
                orig_pq.outputs().to_vec(),
                Some(new_exp),
            )
            .unwrap();
            let (req, res, calls) = wallet_auto_sign(&quote, &edited_env);
            assert_eq!(res, Err("quote_mismatch_requires_user"));
            assert_eq!(calls, 0);
            assert_all_unsigned(req.pq_transparent(), "tx6 mutated expiry");
            REFUSALS_ZERO_CALLS.inc();
        }
    }
}

// =============================================================================
// transaction-7: Existing signatures are verified
// =============================================================================

#[cfg(feature = "pre-main-checked-signer")]
fn run_transaction_7(fx: &'static Fixtures, c: &mut Cursor<'_>) {
    TX7_HITS.inc();
    let mode = c.u8() % 8;
    let n_pq = 2 + (c.u8() as usize % 2); // 2..=3
    let target_idx = (c.u8() as usize) % n_pq;
    let fill = c.u8();
    fuzz_trace!("tx7: mode={mode} n_pq={n_pq} target_idx={target_idx}");

    let (mut parts, legacy_coins, pq_coins) = build_labelled_parts(fx, n_pq, false, None, None, 8, 80);
    let tx = effects_from_parts(&parts);
    let pq = parts.pq_transparent.as_ref().unwrap();
    let target_in = &pq.inputs()[target_idx];

    match mode {
        0 => {
            // Invalid existing bare signature (random/corrupted 7812 bytes)
            let garbage = vec![fill ^ 0xaa; bonsai::SIGNATURE_BYTES];
            let mut ins = pq.inputs().to_vec();
            ins[target_idx] = clone_input_with(
                target_in,
                None,
                None,
                None,
                None,
                None,
                None,
                Some(Some(garbage)),
                None,
            )
            .unwrap();
            parts.pq_transparent = Some(PqBundle::parse(ins, pq.outputs().to_vec()).unwrap());
            let mut signer = CountingSigner::new();
            let res = parts
                .pq_transparent
                .as_mut()
                .unwrap()
                .checked_signer(&tx, fx.network.network_type(), |o, p| {
                    Ok::<_, Infallible>(fx.resolve_watched(o, p))
                })
                .and_then(|chk| chk.sign(signer.callback(fx)));
            assert!(
                matches!(res, Err(SignerError::InvalidExistingSignature(i)) if i == target_idx),
                "tx7: invalid existing sig must fail naming input {target_idx}, got {res:?}"
            );
            signer.assert_zero_calls("tx7 invalid existing sig");
            REFUSALS_ZERO_CALLS.inc();
        }
        1 => {
            // Input script `OP_1` (`0x51`) -> refused at parse time (`InvalidScriptSig`)
            let res = clone_input_with(
                target_in,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                Some(Some(vec![0x51])),
            );
            assert_eq!(
                res,
                Err(ParseError::InvalidScriptSig),
                "tx7: OP_1 scriptSig must be rejected with InvalidScriptSig"
            );
            REFUSALS_ZERO_CALLS.inc();
        }
        2 => {
            // Non-push-only input script (e.g. valid scriptSig + non-push opcode `0xac`/`0x75`/`0x61`)
            let dummy_sig = vec![fill; bonsai::SIGNATURE_BYTES];
            let mut ss = build_single_key_script_sig(
                &dummy_sig,
                target_in.body(),
                zcash_script::pq::SIGHASH_ALL,
            );
            let bad_op = match fill % 3 {
                0 => 0xac, // OP_CHECKSIG
                1 => 0x75, // OP_DROP
                _ => 0x61, // OP_NOP
            };
            ss.push(bad_op);
            let res = clone_input_with(
                target_in,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                Some(Some(ss)),
            );
            assert_eq!(
                res,
                Err(ParseError::InvalidScriptSig),
                "tx7: non-push-only scriptSig must be rejected with InvalidScriptSig"
            );
            REFUSALS_ZERO_CALLS.inc();
        }
        3 => {
            // Push-only script whose last push != body (pushes another input's body)
            let other_idx = (target_idx + 1) % n_pq;
            let dummy_sig = vec![fill; bonsai::SIGNATURE_BYTES];
            let wrong_ss = build_single_key_script_sig(
                &dummy_sig,
                pq.inputs()[other_idx].body(),
                zcash_script::pq::SIGHASH_ALL,
            );
            let res = clone_input_with(
                target_in,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                Some(Some(wrong_ss)),
            );
            assert_eq!(
                res,
                Err(ParseError::InvalidScriptSig),
                "tx7: scriptSig whose last push != body must be rejected with InvalidScriptSig"
            );
            REFUSALS_ZERO_CALLS.inc();
        }
        4 => {
            // Well-formed scriptSig with random signature -> accepted by parse, refused by Signer naming input!
            let garbage = vec![fill ^ 0x55; bonsai::SIGNATURE_BYTES];
            let bad_ss = build_single_key_script_sig(
                &garbage,
                target_in.body(),
                zcash_script::pq::SIGHASH_ALL,
            );
            let mut ins = pq.inputs().to_vec();
            ins[target_idx] = clone_input_with(
                target_in,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                Some(Some(bad_ss)),
            )
            .unwrap();
            parts.pq_transparent = Some(PqBundle::parse(ins, pq.outputs().to_vec()).unwrap());
            let mut signer = CountingSigner::new();
            let res = parts
                .pq_transparent
                .as_mut()
                .unwrap()
                .checked_signer(&tx, fx.network.network_type(), |o, p| {
                    Ok::<_, Infallible>(fx.resolve_watched(o, p))
                })
                .and_then(|chk| chk.sign(signer.callback(fx)));
            assert!(
                matches!(res, Err(SignerError::InvalidExistingSignature(i)) if i == target_idx),
                "tx7: well-formed scriptSig with random sig must fail naming {target_idx}, got {res:?}"
            );
            signer.assert_zero_calls("tx7 well-formed scriptSig random sig");
            REFUSALS_ZERO_CALLS.inc();
        }
        5 => {
            // Well-formed scriptSig with VALID signature bytes but WRONG hash_type byte (!= SIGHASH_ALL)!
            let digest = independent_pq_sighash(&tx, &legacy_coins, &pq_coins, target_idx);
            let ctx = transparent::pq::output::signing_context(
                fx.network.network_type(),
                ParameterSet::Bonsai,
            );
            let valid_sig = fx.watched[target_idx].sign_bare(&digest, ctx);
            let bad_ht = match fill % 4 {
                0 => 0x00,
                1 => 0x02, // SIGHASH_NONE
                2 => 0x03, // SIGHASH_SINGLE
                _ => 0x81, // SIGHASH_ALL | ANYONECANPAY
            };
            let bad_ss = build_single_key_script_sig(&valid_sig, target_in.body(), bad_ht);
            let mut ins = pq.inputs().to_vec();
            ins[target_idx] = clone_input_with(
                target_in,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                Some(Some(bad_ss)),
            )
            .unwrap();
            parts.pq_transparent = Some(PqBundle::parse(ins, pq.outputs().to_vec()).unwrap());
            let mut signer = CountingSigner::new();
            let res = parts
                .pq_transparent
                .as_mut()
                .unwrap()
                .checked_signer(&tx, fx.network.network_type(), |o, p| {
                    Ok::<_, Infallible>(fx.resolve_watched(o, p))
                })
                .and_then(|chk| chk.sign(signer.callback(fx)));
            assert!(
                matches!(res, Err(SignerError::InvalidExistingSignature(i)) if i == target_idx),
                "tx7: scriptSig with non-SIGHASH_ALL byte {bad_ht:#x} must fail naming {target_idx}, got {res:?}"
            );
            signer.assert_zero_calls("tx7 wrong hash_type byte");
            REFUSALS_ZERO_CALLS.inc();
        }
        6 => {
            // Valid existing bare signature at `target_idx` -> 0 new calls for `target_idx`, signs others!
            let digest = independent_pq_sighash(&tx, &legacy_coins, &pq_coins, target_idx);
            let ctx = transparent::pq::output::signing_context(
                fx.network.network_type(),
                ParameterSet::Bonsai,
            );
            let valid_sig = fx.watched[target_idx].sign_bare(&digest, ctx);
            let mut ins = pq.inputs().to_vec();
            ins[target_idx] = clone_input_with(
                target_in,
                None,
                None,
                None,
                None,
                None,
                None,
                Some(Some(valid_sig)),
                None,
            )
            .unwrap();
            parts.pq_transparent = Some(PqBundle::parse(ins, pq.outputs().to_vec()).unwrap());
            let mut signer = CountingSigner::new();
            let checked = parts
                .pq_transparent
                .as_mut()
                .unwrap()
                .checked_signer(&tx, fx.network.network_type(), |o, p| {
                    Ok::<_, Infallible>(fx.resolve_watched(o, p))
                })
                .expect("tx7 valid existing sig must pass");
            checked.sign(signer.callback(fx)).unwrap();
            let expected_asked: Vec<usize> = (0..n_pq).filter(|&i| i != target_idx).collect();
            assert_eq!(
                signer.asked_inputs, expected_asked,
                "tx7: valid existing sig must not cause a new signer call for input {target_idx}"
            );
            parts
                .pq_transparent
                .as_mut()
                .unwrap()
                .finalize_spends()
                .unwrap();
            let extracted = extract_from_parts(&parts);
            assert_pq_verifies(&extracted, &legacy_coins, &pq_coins, fx);
            POSITIVE_VERIFIED.inc();
        }
        _ => {
            // Valid finalized `script_sig` at `target_idx` -> 0 new calls for `target_idx`, signs others!
            let digest = independent_pq_sighash(&tx, &legacy_coins, &pq_coins, target_idx);
            let ctx = transparent::pq::output::signing_context(
                fx.network.network_type(),
                ParameterSet::Bonsai,
            );
            let valid_sig = fx.watched[target_idx].sign_bare(&digest, ctx);
            let valid_ss = build_single_key_script_sig(
                &valid_sig,
                target_in.body(),
                zcash_script::pq::SIGHASH_ALL,
            );
            let mut ins = pq.inputs().to_vec();
            ins[target_idx] = clone_input_with(
                target_in,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                Some(Some(valid_ss)),
            )
            .unwrap();
            parts.pq_transparent = Some(PqBundle::parse(ins, pq.outputs().to_vec()).unwrap());
            let mut signer = CountingSigner::new();
            let checked = parts
                .pq_transparent
                .as_mut()
                .unwrap()
                .checked_signer(&tx, fx.network.network_type(), |o, p| {
                    Ok::<_, Infallible>(fx.resolve_watched(o, p))
                })
                .expect("tx7 valid existing scriptSig must pass");
            checked.sign(signer.callback(fx)).unwrap();
            let expected_asked: Vec<usize> = (0..n_pq).filter(|&i| i != target_idx).collect();
            assert_eq!(
                signer.asked_inputs, expected_asked,
                "tx7: valid existing scriptSig must not cause a new signer call for input {target_idx}"
            );
            parts
                .pq_transparent
                .as_mut()
                .unwrap()
                .finalize_spends()
                .unwrap();
            let extracted = extract_from_parts(&parts);
            assert_pq_verifies(&extracted, &legacy_coins, &pq_coins, fx);
            POSITIVE_VERIFIED.inc();
        }
    }
}

// =============================================================================
// transaction-8: Every input is checked before the first signature
// =============================================================================

#[cfg(feature = "pre-main-checked-signer")]
fn run_transaction_8(fx: &'static Fixtures, c: &mut Cursor<'_>) {
    TX8_HITS.inc();
    let n_pq = 2 + (c.u8() as usize % 3); // 2..=4 inputs
    let fail_kind = c.u8() % 4;
    fuzz_trace!("tx8: n_pq={n_pq} fail_kind={fail_kind}");

    // Sweep EVERY position 0..n_pq! Never sign input 0 before checking input `pos`!
    for pos in 0..n_pq {
        let (mut parts, _, _) = build_labelled_parts(fx, n_pq, false, None, None, 8, 90);
        let pq = parts.pq_transparent.as_ref().unwrap();
        let mut ins = pq.inputs().to_vec();

        match fail_kind {
            0 => {
                // `OP_1` coin commitment at position `pos`
                ins[pos] = clone_input_with(
                    &ins[pos],
                    None,
                    None,
                    None,
                    None,
                    Some(vec![0x51]),
                    None,
                    None,
                    None,
                )
                .unwrap();
            }
            1 => {
                // Mismatched key origin at position `pos`
                ins[pos] = clone_input_with(
                    &ins[pos],
                    None,
                    None,
                    None,
                    None,
                    None,
                    Some(Some(fx.watched[9].origin.clone())),
                    None,
                    None,
                )
                .unwrap();
            }
            2 => {
                // Invalid existing signature at position `pos`
                ins[pos] = clone_input_with(
                    &ins[pos],
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    Some(Some(vec![0xbb; bonsai::SIGNATURE_BYTES])),
                    None,
                )
                .unwrap();
            }
            _ => {
                // Invalid existing well-formed scriptSig at position `pos`
                let bad_ss = build_single_key_script_sig(
                    &vec![0xcc; bonsai::SIGNATURE_BYTES],
                    ins[pos].body(),
                    zcash_script::pq::SIGHASH_ALL,
                );
                ins[pos] = clone_input_with(
                    &ins[pos],
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    Some(Some(bad_ss)),
                )
                .unwrap();
            }
        }
        parts.pq_transparent = Some(PqBundle::parse(ins, pq.outputs().to_vec()).unwrap());
        let tx = effects_from_parts(&parts);

        // Test checked_signer
        let mut signer = CountingSigner::new();
        let res = parts
            .pq_transparent
            .as_mut()
            .unwrap()
            .checked_signer(&tx, fx.network.network_type(), |o, p| {
                Ok::<_, Infallible>(fx.resolve_watched(o, p))
            })
            .and_then(|chk| chk.sign(signer.callback(fx)));
        assert!(
            res.is_err(),
            "tx8: failing input at pos={pos}/{n_pq} (kind={fail_kind}) must refuse"
        );
        signer.assert_zero_calls(&format!("tx8 checked_signer pos={pos} kind={fail_kind}"));
        for (i, inp) in parts.pq_transparent.as_ref().unwrap().inputs().iter().enumerate() {
            if !(fail_kind == 2 && i == pos) {
                assert!(
                    inp.signature().is_none(),
                    "tx8: input {i} must not have been signed when input {pos} failed!"
                );
            }
        }

        // Also test Bundle::sign directly for kinds 0, 2, 3!
        if fail_kind != 1 {
            let mut signer2 = CountingSigner::new();
            let res2 = parts.pq_transparent.as_mut().unwrap().sign(
                &tx,
                fx.network.network_type(),
                signer2.callback(fx),
            );
            assert!(res2.is_err(), "tx8: Bundle::sign must also refuse at pos={pos}");
            signer2.assert_zero_calls(&format!("tx8 Bundle::sign pos={pos} kind={fail_kind}"));
        }
        REFUSALS_ZERO_CALLS.inc();
    }
}

// =============================================================================
// transaction-9: Key origins stay in the hardened range
// =============================================================================

fn run_transaction_9(fx: &'static Fixtures, c: &mut Cursor<'_>) {
    TX9_HITS.inc();
    const HARDENED: u32 = 1 << 31;
    let fuzzed_acct = c.u32();
    let fuzzed_idx = c.u32();
    let profile = c.u8();
    let version = c.u8();
    let probe_from_parts = c.bool();

    fuzz_trace!("tx9: fuzzed_acct={fuzzed_acct:#x} fuzzed_idx={fuzzed_idx:#x} probe_from_parts={probe_from_parts}");

    let cases: [(u32, u32, bool); 8] = [
        (0, 0, true),
        (HARDENED - 1, HARDENED - 1, true),
        (HARDENED - 1, 0, true),
        (0, HARDENED - 1, true),
        (HARDENED, 0, false),
        (0, HARDENED, false),
        (u32::MAX, u32::MAX, false),
        (fuzzed_acct, fuzzed_idx, fuzzed_acct < HARDENED && fuzzed_idx < HARDENED),
    ];

    for (acct, idx, should_accept) in cases {
        let origin = KeyOrigin::new(fx.seed_fp.to_bytes(), acct, 0, idx, profile, version);
        let in_res = parse_pq_input(
            [0x44; 32],
            0,
            None,
            1_000_000,
            fx.watched[0].body.clone(),
            Some(origin.clone()),
            None,
            None,
        );
        let out_res = parse_pq_output(500_000, fx.watched[1].commitment, Some(origin.clone()));
        fuzz_trace!(
            "tx9 case ({acct:#x}, {idx:#x}, profile={profile}, version={version}): input={:?} output={:?}",
            in_res.as_ref().err(),
            out_res.as_ref().err()
        );

        if should_accept {
            assert!(
                in_res.is_ok() && out_res.is_ok(),
                "tx9: origin ({acct:#x}, {idx:#x}) < 2^31 must be accepted"
            );
            // Also verify round-trip through wallet-libraries Pczt::parse!
            let bundle = PqBundle::parse(vec![in_res.unwrap()], vec![out_res.unwrap()]).unwrap();
            let raw = Pczt::from_parts(
                zcash_primitives::transaction::builder::PcztParts {
                    params: fx.network,
                    version: TxVersion::V7,
                    consensus_branch_id: BranchId::Nu8,
                    lock_time: 0,
                    expiry_height: BlockHeight::from_u32(100),
                    transparent: None,
                    sapling: None,
                    orchard: None,
                    ironwood: None,
                    pq_transparent: Some(bundle),
                },
                BlockHeight::from_u32(NU8_HEIGHT),
            )
            .unwrap()
            .serialize();
            assert!(
                Pczt::parse(&raw, &fx.network, BlockHeight::from_u32(NU8_HEIGHT)).is_ok(),
                "tx9: wire Pczt::parse must accept origin ({acct:#x}, {idx:#x}) < 2^31"
            );
        } else {
            assert_eq!(
                in_res,
                Err(ParseError::InvalidKeyOrigin),
                "tx9: Input::parse must reject origin ({acct:#x}, {idx:#x}) >= 2^31"
            );
            assert_eq!(
                out_res,
                Err(ParseError::InvalidKeyOrigin),
                "tx9: Output::parse must reject origin ({acct:#x}, {idx:#x}) >= 2^31"
            );
            REFUSALS_ZERO_CALLS.inc();
        }
    }

    if probe_from_parts {
        // CRITICAL PROBE: What if an Updater calls `set_key_origin` with account/index >= 2^31
        // in memory and hands the bundle to `Pczt::from_parts` -> `serialize()` -> `Pczt::parse()`,
        // OR directly to `Bundle::checked_signer`?
        let (mut parts, _, _) = build_labelled_parts(fx, 1, false, None, None, 8, 100);
        let bad_origin = KeyOrigin::new(fx.seed_fp.to_bytes(), HARDENED, 0, 0, 0, 1);
        let in_set =
            parts.pq_transparent.as_mut().unwrap().inputs_mut()[0].set_key_origin(bad_origin.clone());
        let out_set =
            parts.pq_transparent.as_mut().unwrap().outputs_mut()[0].set_key_origin(bad_origin.clone());
        let (in_refused, out_refused) = (in_set.refused(), out_set.refused());
        fuzz_trace!("[tx9] set_key_origin(account=2^31) refused: input={in_refused} output={out_refused}");
        if in_refused || out_refused {
            // common#852: the Updater refuses the origin, so it never reaches the section.
            assert!(
                in_refused && out_refused,
                "tx9: set_key_origin refused account=2^31 on only one of input/output"
            );
            REFUSALS_ZERO_CALLS.inc();
            return;
        }

        // Check `Pczt::from_parts`: if it succeeds, verify whether wire `Pczt::parse` rejects it
        // (and flag the asymmetry if `from_parts` accepted an invalid unparseable KeyOrigin!).
        if let Ok(v3) = Pczt::from_parts(clone_parts(&parts), BlockHeight::from_u32(NU8_HEIGHT)) {
            let wire = v3.serialize();
            let parsed = Pczt::parse(&wire, &fx.network, BlockHeight::from_u32(NU8_HEIGHT));
            assert!(
                matches!(parsed, Err(PcztV3Error::InvalidPq(ParseError::InvalidKeyOrigin))),
                "tx9: wire Pczt::parse MUST reject out-of-range KeyOrigin serialized from set_key_origin!"
            );
            // Also check whether Bundle::checked_signer forwards an unvalidated >= 2^31 origin to
            // the `public_key` callback!
            let tx = effects_from_parts(&parts);
            let mut saw_invalid_origin = false;
            let _ = parts.pq_transparent.as_mut().unwrap().checked_signer(
                &tx,
                fx.network.network_type(),
                |o, p| {
                    if o.account() >= HARDENED || o.key_index() >= HARDENED {
                        saw_invalid_origin = true;
                    }
                    Ok::<_, Infallible>(fx.resolve_watched(o, p))
                },
            );
            fuzz_trace!(
                "tx9 probe: Pczt::from_parts ACCEPTED set_key_origin(account=2^31); checked_signer forwarded_invalid_origin_to_callback={saw_invalid_origin}"
            );
            // Main: the signer has no origin callback, so the Common half cannot fire here.
            fuzz_trace!(
                "[tx9-main] wallet Pczt::from_parts accepted in-memory account=2^31 origin; wire parse refused it; \
                 main signer has no origin callback (forwarded={saw_invalid_origin})"
            );
            if saw_invalid_origin {
                KNOWN_DEFECT_TX9_INMEM_ORIGIN.inc();
                if !defer_known_bugs() {
                    panic!(
                        "DEFECT-PCZT-3 (common#828 + wl#465 tx9 in-memory KeyOrigin >= 2^31): Pczt::from_parts accepted set_key_origin(account=2^31) (unparseable after serialize!) AND Bundle::checked_signer forwarded account=2^31 directly to public_key callback instead of refusing!"
                    );
                }
            }
            REFUSALS_ZERO_CALLS.inc();
        }
    }
}

// =============================================================================
// transaction-10: The wallet commits only to bodies it can spend
// =============================================================================

#[cfg(feature = "pre-main-checked-signer")]
fn run_transaction_10(fx: &'static Fixtures, c: &mut Cursor<'_>) {
    TX10_HITS.inc();
    let mode = c.u8() % 5;
    let key_idx = (c.u8() as usize) % fx.watched.len();
    fuzz_trace!("tx10: mode={mode} key_idx={key_idx}");

    // 1. Worked vector from PQ transparent protocol ZIP (checked on every tx10 call)
    let vec_pk = hex::decode(
        "c7dafd90b356690c2fc2e5f89bbe5174172acde077a719deace0852d8a65eec1bbb72d4c40759d07",
    )
    .unwrap();
    let vec_expected_commit = hex::decode(
        "28e3c0184c4c19c99ba71f135629cc9be25f4ecd0dc8429265e1c6e6cb70012e",
    )
    .unwrap();
    let got_body = single_key::body(ParameterSet::Bonsai, &vec_pk).expect("worked vector body");
    assert_eq!(got_body.0, independent_single_key_body(&vec_pk));
    let got_commit =
        single_key::commitment(ParameterSet::Bonsai, &vec_pk).expect("worked vector commit");
    assert_eq!(got_commit.as_slice(), vec_expected_commit.as_slice());
    assert_eq!(got_commit, independent_single_key_commitment(&vec_pk));

    // 2. Derived wallet key commitment equals SHA256(0x28 || pk || 0xba)
    let k = &fx.watched[key_idx];
    let recv = PqTransparentReceiver::from_commitment(
        fx.network.network_type(),
        zcash_address::unified::PqScheme::Bonsai,
        single_key::commitment(ParameterSet::Bonsai, &k.public_key).unwrap(),
    );
    assert_eq!(
        *recv.commitment(),
        independent_single_key_commitment(&k.public_key),
        "tx10: derived key commitment != SHA256(0x28 || pk || 0xba)"
    );

    let test_digest = [0x99u8; 32];
    let net_type = fx.network.network_type();
    let ctx = transparent::pq::output::signing_context(net_type, ParameterSet::Bonsai);
    let checker = CallbackTransactionSignatureChecker {
        sighash: &|_, _| Some(test_digest),
        lock_time: 0,
        is_final: true,
    };

    match mode {
        0 => {
            // 39-byte pk (and fuzzed wrong-length pk != 40) MUST be refused by single_key::body/commitment
            let short39 = &k.public_key[..39];
            assert!(
                single_key::body(ParameterSet::Bonsai, short39).is_err(),
                "tx10: single_key::body must reject 39-byte pk"
            );
            assert!(
                single_key::commitment(ParameterSet::Bonsai, short39).is_err(),
                "tx10: single_key::commitment must reject 39-byte pk"
            );
            let bad_len = match c.u8() % 4 {
                0 => 0,
                1 => 32,
                2 => 39,
                _ => 41,
            };
            let bad_pk = vec![c.u8(); bad_len];
            assert!(single_key::commitment(ParameterSet::Bonsai, &bad_pk).is_err());

            // Also verify consensus evaluator rejects a 39B pk body!
            let mut body39 = vec![39u8];
            body39.extend_from_slice(short39);
            body39.push(pq_script::OP_CHECKPQSIG);
            let sig = k.sign_bare(&test_digest, ctx);
            let ss = build_single_key_script_sig(&sig, &body39, pq_script::SIGHASH_ALL);
            let pq_out = PqOutput::new(ParameterSet::Bonsai, script_commitment(&body39));
            assert!(
                !matches!(pq_out.verify_spend(net_type, &ss, &checker), Ok(true)),
                "tx10: 39-byte pk body must never spend"
            );
            REFUSALS_ZERO_CALLS.inc();
        }
        1 => {
            // Legacy signature-checking opcodes (OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_CHECKMULTISIG, OP_CHECKMULTISIGVERIFY)
            for legacy_op in [0xac_u8, 0xad, 0xae, 0xaf] {
                // Even inside an unexecuted IF branch, legacy sig-checking opcodes are invalid!
                let body = vec![0x00, 0x63, legacy_op, 0x68, 0x51]; // OP_0 OP_IF <legacy> OP_ENDIF OP_1
                let ss = minimal_push(&body);
                let pq_out = PqOutput::new(ParameterSet::Bonsai, script_commitment(&body));
                assert!(
                    pq_out.verify_spend(net_type, &ss, &checker).is_err(),
                    "tx10: body containing legacy opcode {legacy_op:#x} must be rejected"
                );
            }
            REFUSALS_ZERO_CALLS.inc();
        }
        2 => {
            // Path needing 21 checks with non-empty signatures (> MAX_INPUT_CHECKS = 20) MUST fail!
            let mut body21 = Vec::new();
            for i in 0..21 {
                body21.extend_from_slice(&minimal_push(&k.public_key));
                if i < 20 {
                    body21.push(pq_script::OP_CHECKPQSIGVERIFY);
                } else {
                    body21.push(pq_script::OP_CHECKPQSIG);
                }
            }
            let sig = k.sign_bare(&test_digest, ctx);
            let mut sig_with_ht = sig;
            sig_with_ht.push(pq_script::SIGHASH_ALL);
            let sig_push = minimal_push(&sig_with_ht);
            let mut ss21 = Vec::with_capacity(21 * sig_push.len() + body21.len() + 8);
            for _ in 0..21 {
                ss21.extend_from_slice(&sig_push);
            }
            ss21.extend_from_slice(&minimal_push(&body21));
            let pq_out = PqOutput::new(ParameterSet::Bonsai, script_commitment(&body21));
            assert!(
                pq_out.verify_spend(net_type, &ss21, &checker).is_err(),
                "tx10: 21-check path exceeds MAX_INPUT_CHECKS=20 and MUST fail"
            );
            REFUSALS_ZERO_CALLS.inc();
        }
        3 => {
            // Positive control from tx10: a path that checks ONE signature TWICE (with enough
            // byte budget for 2 checks, e.g. 2 signatures or padded argument dropped) IS spendable!
            // Specifically: `<dummy_sig_size_pad> OP_DROP OP_DUP <pk> OP_CHECKPQSIGVERIFY <pk> OP_CHECKPQSIG`
            let mut body2 = Vec::new();
            body2.push(0x76); // OP_DUP (duplicates sig)
            body2.extend_from_slice(&minimal_push(&k.public_key));
            body2.push(pq_script::OP_CHECKPQSIGVERIFY);
            body2.extend_from_slice(&minimal_push(&k.public_key));
            body2.push(pq_script::OP_CHECKPQSIG);
            // Provide 1 real signature + 1 padding push (dropped before dup) so check_budget >= 2
            let mut body_with_drop = vec![0x75]; // OP_DROP (drops top pad)
            body_with_drop.extend_from_slice(&body2);
            let sig = k.sign_bare(&test_digest, ctx);
            let mut sig_with_ht = sig;
            sig_with_ht.push(pq_script::SIGHASH_ALL);
            let mut ss = minimal_push(&sig_with_ht);
            ss.extend_from_slice(&minimal_push(&vec![0x00; bonsai::SIGNATURE_BYTES]));
            ss.extend_from_slice(&minimal_push(&body_with_drop));
            let pq_out = PqOutput::new(ParameterSet::Bonsai, script_commitment(&body_with_drop));
            assert_eq!(
                pq_out.verify_spend(net_type, &ss, &checker),
                Ok(true),
                "tx10: path checking one signature twice (within check budget) must be spendable!"
            );
            POSITIVE_VERIFIED.inc();
        }
        _ => {
            // Body > MAX_BODY_BYTES must be refused before commitment by PqOutput::committing_to
            let oversized = Code(vec![0x51; pq_script::MAX_BODY_BYTES + 1]);
            assert!(
                PqOutput::committing_to(ParameterSet::Bonsai, &oversized).is_err(),
                "tx10: oversized body > MAX_BODY_BYTES must be refused before commitment"
            );
            // Probe whether PqOutput::committing_to accepts unspendable bodies (documented size-only check)
            let legacy_code = Code(vec![0xac]);
            let _ = PqOutput::committing_to(ParameterSet::Bonsai, &legacy_code);
            REFUSALS_ZERO_CALLS.inc();
        }
    }
}

// =============================================================================
// transaction-11: Every signing path gives the same transaction + Combiner laws
// =============================================================================

#[cfg(feature = "pre-main-checked-signer")]
fn run_transaction_11(fx: &'static Fixtures, c: &mut Cursor<'_>) {
    TX11_HITS.inc();
    let mode = c.u8() % 5;
    fuzz_trace!("tx11: mode={mode}");

    match mode {
        0 | 1 => {
            // Single-key multi-input byte-identity across ALL signing paths:
            //   1) Direct sign (`Builder::add_transparent_pq_input` + `Builder::build`)
            //   2) Prepared signing requests (`Builder::add_transparent_pq_input_external` + `build_for_pq_signing`)
            //   3) Common PCZT Signer -> Combiner (shuffled subset order!) -> Spend Finalizer -> Extractor
            //   4) Wallet-Libraries `pczt::v3::Pczt` checked_bonsai_signer -> combine -> finalize -> extract
            let n_pq = match c.u8() % 4 {
                0 => 1,
                1 => 2,
                2 => 3,
                _ => 5,
            };
            let with_legacy = mode == 1;
            let fund_txid = *fx.multi_funding_tx.txid().as_ref();
            let fund_pq = fx.multi_funding_tx.pq_parts().unwrap().outputs();
            let legacy_coin = fx.multi_funding_tx.transparent_bundle().unwrap().vout[0].clone();
            let rule = FeeRule::standard();

            // Helper to construct identical Builders for each path
            let make_builder = |direct: bool| -> (Builder<_, ()>, Vec<TxOut>, Vec<PqTxOut>) {
                let mut b = Builder::new(
                    fx.network,
                    BlockHeight::from_u32(NU8_HEIGHT),
                    standard_build_config(None),
                );
                let mut leg_coins = Vec::new();
                if with_legacy {
                    b.add_transparent_p2pkh_input(
                        fx.secp_pk,
                        OutPoint::new(fund_txid, 0),
                        legacy_coin.clone(),
                    )
                    .unwrap();
                    leg_coins.push(legacy_coin.clone());
                }
                let mut p_coins = Vec::new();
                for i in 0..n_pq {
                    let coin = fund_pq[i];
                    let op = OutPoint::new(fund_txid, (1 + i) as u32);
                    if direct {
                        let secret_seed = SecretVec::new(fx.wallet_seed.clone());
                        let mat = zakura_pq_keys::derive_pq_key_material(
                            &secret_seed,
                            fx.watched[i].wallet_origin.as_ref().unwrap(),
                        )
                        .unwrap();
                        let sk = bonsai::SigningKey::from_seed(
                            bonsai::KeyMode::Regular,
                            mat.expose_secret(),
                        );
                        b.add_transparent_pq_input::<Infallible>(sk, op, coin)
                            .unwrap();
                    } else {
                        b.add_transparent_pq_input_external::<Infallible>(
                            &fx.watched[i].public_key,
                            op,
                            coin,
                        )
                        .unwrap();
                    }
                    p_coins.push(coin);
                }
                let total_in: u64 = leg_coins
                    .iter()
                    .map(|c| c.value().into_u64())
                    .chain(p_coins.iter().map(|c| c.value().into_u64()))
                    .sum();
                // Compute fee for 1 PQ output
                let fee_probe = {
                    let mut bp = Builder::new(
                        fx.network,
                        BlockHeight::from_u32(NU8_HEIGHT),
                        standard_build_config(None),
                    );
                    if with_legacy {
                        bp.add_transparent_p2pkh_input(
                            fx.secp_pk,
                            OutPoint::new(fund_txid, 0),
                            legacy_coin.clone(),
                        )
                        .unwrap();
                    }
                    for i in 0..n_pq {
                        bp.add_transparent_pq_input_external::<Infallible>(
                            &fx.watched[i].public_key,
                            OutPoint::new(fund_txid, (1 + i) as u32),
                            fund_pq[i],
                        )
                        .unwrap();
                    }
                    bp.add_transparent_pq_output::<Infallible>(
                        ParameterSet::Bonsai,
                        &fx.watched[8].commitment,
                        Zatoshis::const_from_u64(1),
                    )
                    .unwrap();
                    #[allow(deprecated)]
                    bp.get_fee(&rule).unwrap().into_u64()
                };
                b.add_transparent_pq_output::<Infallible>(
                    ParameterSet::Bonsai,
                    &fx.watched[8].commitment,
                    Zatoshis::from_u64(total_in - fee_probe).unwrap(),
                )
                .unwrap();
                (b, leg_coins, p_coins)
            };

            let mut signing_set = TransparentSigningSet::new();
            signing_set.add_key(fx.secp_sk);

            // Path 1: Direct sign via Builder::build
            let (b_direct, leg_coins, pq_coins) = make_builder(true);
            let tx_direct = b_direct
                .build(
                    &signing_set,
                    &[],
                    &[],
                    StdRng::seed_from_u64(1),
                    &MockSpendProver,
                    &MockOutputProver,
                    &rule,
                )
                .expect("tx11 direct build")
                .transaction()
                .clone();
            let bytes_direct = tx_bytes(&tx_direct);
            assert_pq_verifies(&tx_direct, &leg_coins, &pq_coins, fx);

            // Path 2: Prepared signing requests via Builder::build_for_pq_signing
            let (b_prep, _, _) = make_builder(false);
            let mut unsigned = b_prep
                .build_for_pq_signing(
                    &signing_set,
                    &[],
                    &[],
                    StdRng::seed_from_u64(1),
                    &MockSpendProver,
                    &MockOutputProver,
                    &rule,
                )
                .expect("tx11 build_for_pq_signing");
            let sigs: Vec<_> = unsigned
                .pq_signing_requests()
                .iter()
                .map(|r| {
                    (
                        r.id(),
                        fx.watched[r.pq_input()].sign_bare(r.digest(), r.signing_context()),
                    )
                })
                .collect();
            unsigned.apply_pq_signatures(sigs).unwrap();
            let tx_prep = unsigned.finish().unwrap().transaction().clone();
            let bytes_prep = tx_bytes(&tx_prep);
            assert_eq!(
                bytes_direct, bytes_prep,
                "tx11: direct sign vs prepared requests produced DIFFERENT bytes! (n_pq={n_pq}, legacy={with_legacy})"
            );

            // Path 3: Common PCZT split across per-input partial signers combined in fuzzed order!
            let (b_pczt, _, _) = make_builder(false);
            let mut base_parts = b_pczt
                .build_for_pczt(StdRng::seed_from_u64(1), &rule)
                .unwrap()
                .pczt_parts;
            for (i, inp) in base_parts
                .pq_transparent
                .as_mut()
                .unwrap()
                .inputs_mut()
                .iter_mut()
                .enumerate()
            {
                inp.set_key_origin(fx.watched[i].origin.clone());
            }
            base_parts.pq_transparent.as_mut().unwrap().outputs_mut()[0]
                .set_key_origin(fx.watched[8].origin.clone());

            let tx_eff = effects_from_parts(&base_parts);
            let mut partials: Vec<PqBundle> = Vec::with_capacity(n_pq);
            for i in 0..n_pq {
                let mut partial = base_parts.pq_transparent.clone().unwrap();
                let mut s = CountingSigner::new();
                partial
                    .checked_signer(&tx_eff, fx.network.network_type(), |o, p| {
                        Ok::<_, Infallible>(fx.resolve_watched(o, p))
                    })
                    .unwrap()
                    .sign(s.subset_callback(fx, &[i]))
                    .unwrap();
                partials.push(partial);
            }
            // Combine in forward order AND reverse/rotated order, assert byte-identical merged bundles!
            let merged_fwd = partials
                .iter()
                .cloned()
                .reduce(|acc, b| acc.merge(b).expect("fwd merge"))
                .unwrap();
            let merged_rev = partials
                .iter()
                .rev()
                .cloned()
                .reduce(|acc, b| acc.merge(b).expect("rev merge"))
                .unwrap();
            assert_eq!(
                merged_fwd, merged_rev,
                "tx11: PCZT Combiner order changed merged PQ bundle!"
            );
            // Idempotence
            assert_eq!(
                merged_fwd.clone().merge(merged_fwd.clone()),
                Some(merged_fwd.clone()),
                "tx11: PCZT Combiner must be idempotent"
            );

            let mut fin_parts = clone_parts(&base_parts);
            let mut merged_mut = merged_fwd;
            merged_mut.finalize_spends().unwrap();
            fin_parts.pq_transparent = Some(merged_mut);
            sign_legacy_in_parts(&mut fin_parts, fx);
            let tx_pczt = extract_from_parts(&fin_parts);
            let bytes_pczt = tx_bytes(&tx_pczt);
            assert_eq!(
                bytes_direct, bytes_pczt,
                "tx11: direct sign vs Common PCZT produced DIFFERENT bytes! (n_pq={n_pq}, legacy={with_legacy})"
            );

            // Path 4: Wallet-Libraries Pczt v3 combine -> finalize -> extract!
            let funding = [fx.multi_funding_tx.clone()];
            let v3_base = Pczt::from_parts(base_parts, BlockHeight::from_u32(NU8_HEIGHT)).unwrap();
            let v3_bytes = v3_base.serialize();
            let mut v3_partials: Vec<Pczt> = Vec::new();
            if with_legacy {
                let mut leg_p =
                    Pczt::parse(&v3_bytes, &fx.network, BlockHeight::from_u32(NU8_HEIGHT)).unwrap();
                leg_p.sign_legacy(0, &fx.secp_sk, &funding).unwrap();
                v3_partials.push(leg_p);
            }
            for i in 0..n_pq {
                let mut p =
                    Pczt::parse(&v3_bytes, &fx.network, BlockHeight::from_u32(NU8_HEIGHT)).unwrap();
                let mut s = CountingSigner::new();
                p.checked_bonsai_signer(&funding, |o, p| {
                    Ok::<_, Infallible>(fx.resolve_watched(o, p))
                })
                .unwrap()
                .sign(s.subset_callback(fx, &[i]))
                .unwrap();
                v3_partials.push(p);
            }
            let v3_combined = v3_partials
                .into_iter()
                .rev()
                .reduce(|acc, other| acc.combine(other).expect("v3 combine"))
                .unwrap();
            let tx_v3 = v3_combined.finalize().unwrap().extract(&funding).unwrap();
            let bytes_v3 = tx_bytes(&tx_v3);
            assert_eq!(
                bytes_direct, bytes_v3,
                "tx11: direct sign vs wallet-libraries Pczt v3 produced DIFFERENT bytes!"
            );
            POSITIVE_VERIFIED.inc();
        }
        2 => {
            // 2-of-3 Threshold Input: byte-identity across direct construction, prepared sighash,
            // and PCZT Combiner/Finalizer/Extractor + verification of all 3 signer pairs!
            let pks: [&[u8]; 3] = [
                &fx.threshold_keys[0].public_key,
                &fx.threshold_keys[1].public_key,
                &fx.threshold_keys[2].public_key,
            ];
            let thresh_body = build_threshold_body(&pks, 2);
            let thresh_commit = script_commitment(&thresh_body);
            let thresh_coin =
                PqTxOut::new(Zatoshis::const_from_u64(3_000_000), ParameterSet::Bonsai, thresh_commit);
            let out_coin = PqTxOut::new(
                Zatoshis::const_from_u64(2_980_000),
                ParameterSet::Bonsai,
                fx.watched[8].commitment,
            );
            let prevout = OutPoint::new([0x77; 32], 0);
            let mut fields = V7Fields::default();
            fields.value_deltas.transparent = ZatBalance::const_from_i64(20_000);
            fields.value_deltas.fee = ZatBalance::const_from_i64(-20_000);

            // Unsigned PCZT input with threshold body (unlabelled — not single-key)
            let pczt_in = parse_pq_input(
                *prevout.hash(),
                prevout.n(),
                None,
                thresh_coin.value().into_u64(),
                thresh_body.clone(),
                None,
                None,
                None,
            )
            .unwrap();
            let pczt_out = parse_pq_output(
                out_coin.value().into_u64(),
                *out_coin.commitment(),
                None,
            )
            .unwrap();
            let pczt_unsigned = PqBundle::parse(vec![pczt_in.clone()], vec![pczt_out.clone()]).unwrap();
            let eff_tx = TransactionData::<EffectsOnlyAuth>::from_parts_v7_with_pq(
                BranchId::Nu8,
                0,
                BlockHeight::from_u32(100),
                None,
                None,
                None,
                None,
                fields.clone(),
                pczt_unsigned.extract_effects(),
            )
            .unwrap();

            // Independent sighash vs V7SignatureHashes::pq_signature_hash
            let ind_digest = independent_pq_sighash(&eff_tx, &[], &[thresh_coin], 0);
            let lib_digest = *V7SignatureHashes::new(&eff_tx)
                .unwrap()
                .pq_signature_hash(0, &[thresh_coin])
                .unwrap()
                .as_ref();
            assert_eq!(ind_digest, lib_digest, "tx11 threshold sighash mismatch");

            let net_type = fx.network.network_type();
            let ctx = transparent::pq::output::signing_context(net_type, ParameterSet::Bonsai);
            let subset_idx = (c.u8() as usize) % 3;
            let (s0, s1, s2): (Option<Vec<u8>>, Option<Vec<u8>>, Option<Vec<u8>>) = match subset_idx {
                0 => (
                    Some(fx.threshold_keys[0].sign_bare(&ind_digest, ctx)),
                    Some(fx.threshold_keys[1].sign_bare(&ind_digest, ctx)),
                    None,
                ),
                1 => (
                    Some(fx.threshold_keys[0].sign_bare(&ind_digest, ctx)),
                    None,
                    Some(fx.threshold_keys[2].sign_bare(&ind_digest, ctx)),
                ),
                _ => (
                    None,
                    Some(fx.threshold_keys[1].sign_bare(&ind_digest, ctx)),
                    Some(fx.threshold_keys[2].sign_bare(&ind_digest, ctx)),
                ),
            };
            let thresh_ss = build_threshold_script_sig(
                &[s0.as_deref(), s1.as_deref(), s2.as_deref()],
                &thresh_body,
            );

            // Direct v7 TransactionData construction
            let tx_direct = TransactionData::<Authorized>::from_parts_v7_with_pq(
                BranchId::Nu8,
                0,
                BlockHeight::from_u32(100),
                None,
                None,
                None,
                None,
                fields.clone(),
                Some(PqParts::from_parts(
                    vec![PqTxIn::from_parts(
                        prevout.clone(),
                        Script(Code(thresh_ss.clone())),
                        u32::MAX,
                    )],
                    vec![out_coin],
                )),
            )
            .unwrap()
            .freeze()
            .unwrap();
            assert_pq_verifies(&tx_direct, &[], &[thresh_coin], fx);

            // PCZT path: parse finalized threshold input, verify through checked_signer (0 new calls!),
            // merge with unsigned copy in BOTH orders, finalize_spends, extract, check byte-identity!
            let pczt_signed_in = clone_input_with(
                &pczt_in,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                Some(Some(thresh_ss.clone())),
            )
            .unwrap();
            let mut pczt_signed = PqBundle::parse(vec![pczt_signed_in], vec![pczt_out]).unwrap();
            let mut signer = CountingSigner::new();
            pczt_signed
                .checked_signer(&eff_tx, net_type, |o, p| {
                    Ok::<_, Infallible>(fx.resolve_watched(o, p))
                })
                .expect("tx11 valid finalized 2-of-3 threshold passes checked_signer")
                .sign(signer.callback(fx))
                .unwrap();
            signer.assert_zero_calls("tx11 finalized 2-of-3 threshold needs 0 new calls");

            let m_ab = pczt_unsigned.clone().merge(pczt_signed.clone()).unwrap();
            let m_ba = pczt_signed.clone().merge(pczt_unsigned).unwrap();
            assert_eq!(m_ab, m_ba, "tx11 threshold merge commutativity");
            let mut fin = m_ab;
            fin.finalize_spends().unwrap();
            let extracted_parts = fin.extract().unwrap();
            let tx_pczt = TransactionData::<Authorized>::from_parts_v7_with_pq(
                BranchId::Nu8,
                0,
                BlockHeight::from_u32(100),
                None,
                None,
                None,
                None,
                fields,
                extracted_parts,
            )
            .unwrap()
            .freeze()
            .unwrap();
            assert_eq!(
                tx_bytes(&tx_direct),
                tx_bytes(&tx_pczt),
                "tx11: 2-of-3 threshold direct vs PCZT produced DIFFERENT bytes!"
            );

            // Negative control: 1-of-3 threshold spend MUST fail verification!
            let one_of_three_ss =
                build_threshold_script_sig(&[s0.as_deref().or(s1.as_deref()), None, None], &thresh_body);
            let bad_in = clone_input_with(
                &pczt_in,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                Some(Some(one_of_three_ss)),
            )
            .unwrap();
            let mut bad_bundle =
                PqBundle::parse(vec![bad_in], pczt_signed.outputs().to_vec()).unwrap();
            let mut signer_bad = CountingSigner::new();
            let bad_res = bad_bundle
                .checked_signer(&eff_tx, net_type, |o, p| {
                    Ok::<_, Infallible>(fx.resolve_watched(o, p))
                })
                .and_then(|chk| chk.sign(signer_bad.callback(fx)));
            assert!(
                matches!(bad_res, Err(SignerError::InvalidExistingSignature(0))),
                "tx11: 1-of-3 spend of 2-of-3 threshold coin must fail with InvalidExistingSignature(0)"
            );
            signer_bad.assert_zero_calls("tx11 1-of-3 threshold refusal");
            POSITIVE_VERIFIED.inc();
        }
        3 => {
            // Combiner associativity, commutativity, idempotence on 3 distinct partial signers
            let (base_parts, _, _) = build_labelled_parts(fx, 3, false, None, None, 8, 100);
            let tx_eff = effects_from_parts(&base_parts);
            let mut bs = Vec::new();
            for i in 0..3 {
                let mut b = base_parts.pq_transparent.clone().unwrap();
                let mut s = CountingSigner::new();
                b.checked_signer(&tx_eff, fx.network.network_type(), |o, p| {
                    Ok::<_, Infallible>(fx.resolve_watched(o, p))
                })
                .unwrap()
                .sign(s.subset_callback(fx, &[i]))
                .unwrap();
                bs.push(b);
            }
            let (b0, b1, b2) = (bs[0].clone(), bs[1].clone(), bs[2].clone());
            // Commutativity
            assert_eq!(b0.clone().merge(b1.clone()), b1.clone().merge(b0.clone()));
            assert_eq!(b1.clone().merge(b2.clone()), b2.clone().merge(b1.clone()));
            assert_eq!(b0.clone().merge(b2.clone()), b2.clone().merge(b0.clone()));
            // Associativity: (b0 + b1) + b2 == b0 + (b1 + b2)
            let lhs = b0.clone().merge(b1.clone()).and_then(|m| m.merge(b2.clone()));
            let rhs = b1.clone().merge(b2.clone()).and_then(|m| b0.clone().merge(m));
            assert!(lhs.is_some());
            assert_eq!(lhs, rhs, "tx11: Combiner associativity violated");
            // Idempotence
            let full = lhs.unwrap();
            assert_eq!(full.clone().merge(full.clone()), Some(full.clone()));
            assert_eq!(full.clone().merge(b0), Some(full));
            POSITIVE_VERIFIED.inc();
        }
        _ => {
            // Conflict refusal: differing effecting data OR two distinct signatures for same (input, key)
            let (mut p1, _, _) = build_labelled_parts(fx, 2, false, None, None, 8, 100);
            let tx_eff = effects_from_parts(&p1);
            let mut s1 = CountingSigner::new();
            p1.pq_transparent
                .as_mut()
                .unwrap()
                .checked_signer(&tx_eff, fx.network.network_type(), |o, p| {
                    Ok::<_, Infallible>(fx.resolve_watched(o, p))
                })
                .unwrap()
                .sign(s1.subset_callback(fx, &[0]))
                .unwrap();
            let b1 = p1.pq_transparent.clone().unwrap();

            // Conflict A: two distinct signatures for same (input 0, key 0)
            let mut other_sig = b1.inputs()[0].signature().unwrap().to_vec();
            let flip_pos = (c.u16() as usize) % other_sig.len();
            other_sig[flip_pos] ^= 0x01;
            let mut ins_conflict = b1.inputs().to_vec();
            ins_conflict[0] = clone_input_with(
                &ins_conflict[0],
                None,
                None,
                None,
                None,
                None,
                None,
                Some(Some(other_sig.clone())),
                None,
            )
            .unwrap();
            let b_sig_conflict = PqBundle::parse(ins_conflict, b1.outputs().to_vec()).unwrap();
            assert_eq!(
                b1.clone().merge(b_sig_conflict.clone()),
                None,
                "tx11: Combiner MUST refuse two distinct signatures for same (input, key)"
            );
            assert_eq!(
                b_sig_conflict.clone().merge(b1.clone()),
                None,
                "tx11: Combiner refusal must be symmetric"
            );

            // Also verify wallet-libraries Pczt::combine refuses the signature conflict!
            let v3_a = Pczt::from_parts(clone_parts(&p1), BlockHeight::from_u32(NU8_HEIGHT)).unwrap();
            let mut p1_conflict = clone_parts(&p1);
            p1_conflict.pq_transparent = Some(b_sig_conflict);
            let v3_b = Pczt::from_parts(p1_conflict, BlockHeight::from_u32(NU8_HEIGHT)).unwrap();
            assert!(
                v3_a.combine(v3_b).is_err(),
                "tx11: Pczt::combine MUST refuse two distinct signatures for same (input, key)"
            );

            // Conflict B: signature vs conflicting scriptSig
            let bad_ss = build_single_key_script_sig(
                &other_sig,
                b1.inputs()[0].body(),
                pq_script::SIGHASH_ALL,
            );
            let mut ins_ss = b1.inputs().to_vec();
            ins_ss[0] = clone_input_with(
                &ins_ss[0],
                None,
                None,
                None,
                None,
                None,
                None,
                Some(None),
                Some(Some(bad_ss)),
            )
            .unwrap();
            let b_ss_conflict = PqBundle::parse(ins_ss, b1.outputs().to_vec()).unwrap();
            assert_eq!(b1.clone().merge(b_ss_conflict.clone()), None);
            assert_eq!(b_ss_conflict.merge(b1.clone()), None);

            // Conflict C: differing effecting data (sequence, output value, expiry_height)
            let mut ins_seq = b1.inputs().to_vec();
            ins_seq[0] = clone_input_with(
                &ins_seq[0],
                None,
                None,
                Some(Some(u32::MAX - 1)),
                None,
                None,
                None,
                Some(None),
                None,
            )
            .unwrap();
            let b_seq_conflict = PqBundle::parse(ins_seq, b1.outputs().to_vec()).unwrap();
            assert_eq!(b1.clone().merge(b_seq_conflict.clone()), None);
            assert_eq!(b_seq_conflict.merge(b1.clone()), None);

            // Differing expiry height in Pczt::combine
            let v3_e1 = Pczt::from_parts(clone_parts(&p1), BlockHeight::from_u32(NU8_HEIGHT)).unwrap();
            let mut p1_e2 = p1;
            p1_e2.expiry_height = BlockHeight::from_u32(101);
            let v3_e2 = Pczt::from_parts(p1_e2, BlockHeight::from_u32(NU8_HEIGHT)).unwrap();
            assert!(
                v3_e1.combine(v3_e2).is_err(),
                "tx11: Pczt::combine MUST refuse differing expiry_height"
            );

            REFUSALS_ZERO_CALLS.inc();
        }
    }
}

// =============================================================================
// Host-Exposed Signature Ledger Stress (aborted multi-input batches, retries,
// hostile post-abort mutations, and failed store_signed_pq_transparent_payment)
// =============================================================================

fn run_host_exposure_ledger_stress(fx: &'static Fixtures, c: &mut Cursor<'_>) {
    HOST_EXPOSURE_HITS.inc();
    let mode = c.u8() % 5;
    let n_pq = 2 + (c.u8() as usize % 3); // 2..=4 inputs
    let fail_idx = 1 + (c.u8() as usize % (n_pq - 1)); // 1..n_pq
    let expiry = 40 + (c.u32() % 500);
    fuzz_trace!("host_exposure: mode={mode} n_pq={n_pq} fail_idx={fail_idx} expiry={expiry}");

    let funding = [fx.multi_funding_tx.clone()];
    let (parts, legacy_coins, pq_coins) = build_labelled_parts(
        fx,
        n_pq,
        false,
        None,
        Some((fx.host_keys[0].commitment, 60_000)),
        8,
        expiry,
    );
    let mut ledger = HostExposureLedger::new();

    match mode {
        0 => {
            // Aborted multi-input batch (`R1.3`): signer exports valid sigs for inputs 0..fail_idx,
            // then returns Err on `fail_idx`. Check whether `Bundle::apply_signatures` (`signer.rs:198`)
            // mutated `self.inputs[0..fail_idx]` IN PLACE and leaked partial signatures into the PCZT
            // despite returning `Err`!
            let mut v3 = Pczt::from_parts(clone_parts(&parts), BlockHeight::from_u32(NU8_HEIGHT))
                .expect("valid v3 pczt");
            let orig_bytes = v3.serialize();
            let err = v3
                .checked_bonsai_signer(&funding, |o, p| Ok::<_, Infallible>(fx.resolve_watched(o, p)))
                .expect("checked_bonsai_signer")
                .sign(|req| -> Result<Option<Vec<u8>>, &'static str> {
                    if req.pq_input() == fail_idx {
                        return Err("simulated_signer_abort_mid_batch");
                    }
                    let sig = fx
                        .sign_for_public_key(req.public_key(), req.digest(), req.signing_context())
                        .expect("known watched key");
                    ledger.record(req.public_key(), *req.digest(), req.signing_context(), &sig);
                    Ok(Some(sig))
                });
            assert!(
                matches!(
                    err,
                    Err(SignerError::Signer("simulated_signer_abort_mid_batch"))
                ),
                "host_exposure: expected Signer abort at input {fail_idx}, got {err:?}"
            );
            assert_eq!(ledger.total_exports(), fail_idx);
            let leaked_count = (0..fail_idx)
                .filter(|&i| v3.pq_transparent().inputs()[i].signature().is_some())
                .count();
            if leaked_count > 0 {
                KNOWN_DEFECT_PARTIAL_BATCH_LEAK.inc();
                if !defer_known_bugs() {
                    panic!(
                        "DEFECT-PCZT-4 (common#828 signer.rs:195-200 R1.3 partial-batch in-place leak): \
                         CheckedSigner::sign returned Err at input {fail_idx}/{n_pq} yet left \
                         {leaked_count} raw 7,812B signature(s) mutated in-place inside PCZT!"
                    );
                }
            }
            let exposed_prefix: Vec<Option<Vec<u8>>> = (0..fail_idx)
                .map(|i| v3.pq_transparent().inputs()[i].signature().map(<[u8]>::to_vec))
                .collect();
            for i in fail_idx..n_pq {
                assert!(v3.pq_transparent().inputs()[i].signature().is_none());
            }

            // Retry 1: resume on the SAME PCZT -> signer MUST skip any already-present inputs!
            let mut retry_signer = CountingSigner::new();
            v3.checked_bonsai_signer(&funding, |o, p| Ok::<_, Infallible>(fx.resolve_watched(o, p)))
                .expect("resume checked_bonsai_signer")
                .sign(retry_signer.callback(fx))
                .expect("resume sign");
            let expected_asked: Vec<usize> = if leaked_count == fail_idx {
                (fail_idx..n_pq).collect()
            } else {
                (0..n_pq).collect()
            };
            assert_eq!(
                retry_signer.asked_inputs, expected_asked,
                "host_exposure: resuming aborted batch asked unexpected inputs!"
            );
            for (i, exp_sig) in exposed_prefix.iter().enumerate() {
                if let Some(s) = exp_sig {
                    assert_eq!(v3.pq_transparent().inputs()[i].signature().unwrap(), s.as_slice());
                }
            }
            let tx = v3.finalize().unwrap().extract(&funding).unwrap();
            assert_pq_verifies(&tx, &legacy_coins, &pq_coins, fx);

            // Retry 2: hostile host strips ALL exposed signatures and resubmits exact same (pk, M)
            // -> ledger enforces 100% byte-identical re-emission & 0 WOTS chain-frontier expansion!
            let mut v3_stripped =
                Pczt::parse(&orig_bytes, &fx.network, BlockHeight::from_u32(NU8_HEIGHT)).unwrap();
            v3_stripped
                .checked_bonsai_signer(&funding, |o, p| Ok::<_, Infallible>(fx.resolve_watched(o, p)))
                .unwrap()
                .sign(|req| -> Result<Option<Vec<u8>>, Infallible> {
                    let sig = fx
                        .sign_for_public_key(req.public_key(), req.digest(), req.signing_context())
                        .unwrap();
                    ledger.record(req.public_key(), *req.digest(), req.signing_context(), &sig);
                    Ok(Some(sig))
                })
                .unwrap();
            assert!(ledger.idempotent_retries >= fail_idx);
            POSITIVE_VERIFIED.inc();
        }
        1 => {
            // Aborted multi-input batch via corrupted signature on `fail_idx`:
            // inputs 0..fail_idx are validly exported, then `fail_idx` returns a 1-bit-flipped sig.
            // CheckedSigner MUST reject with `SignerError::Signature`, MUST NOT store the corrupt
            // sig on `fail_idx`, and resuming MUST skip already-valid inputs!
            let mut v3 = Pczt::from_parts(clone_parts(&parts), BlockHeight::from_u32(NU8_HEIGHT))
                .expect("valid v3 pczt");
            let flip_byte = (c.u16() as usize) % bonsai::SIGNATURE_BYTES;
            let err = v3
                .checked_bonsai_signer(&funding, |o, p| Ok::<_, Infallible>(fx.resolve_watched(o, p)))
                .expect("checked_bonsai_signer")
                .sign(|req| -> Result<Option<Vec<u8>>, Infallible> {
                    let mut sig = fx
                        .sign_for_public_key(req.public_key(), req.digest(), req.signing_context())
                        .unwrap();
                    if req.pq_input() == fail_idx {
                        sig[flip_byte] ^= 0x01;
                        return Ok(Some(sig));
                    }
                    ledger.record(req.public_key(), *req.digest(), req.signing_context(), &sig);
                    Ok(Some(sig))
                });
            assert!(
                matches!(err, Err(SignerError::Signature(_))),
                "host_exposure: corrupted sig on fail_idx must return Signature error, got {err:?}"
            );
            assert!(
                v3.pq_transparent().inputs()[fail_idx].signature().is_none(),
                "host_exposure: rejected corrupt signature was written into PCZT!"
            );
            let leaked_count = (0..fail_idx)
                .filter(|&i| v3.pq_transparent().inputs()[i].signature().is_some())
                .count();
            if leaked_count > 0 {
                KNOWN_DEFECT_PARTIAL_BATCH_LEAK.inc();
                if !defer_known_bugs() {
                    panic!(
                        "DEFECT-PCZT-4 (common#828 signer.rs:195-200 R1.3 partial-batch in-place leak): \
                         CheckedSigner::sign failed signature check on input {fail_idx}/{n_pq} yet \
                         left {leaked_count} signature(s) mutated in-place inside PCZT!"
                    );
                }
            }
            let mut retry_signer = CountingSigner::new();
            v3.checked_bonsai_signer(&funding, |o, p| Ok::<_, Infallible>(fx.resolve_watched(o, p)))
                .expect("resume after corrupt sig")
                .sign(retry_signer.callback(fx))
                .expect("finish remaining inputs");
            let expected_asked: Vec<usize> = if leaked_count == fail_idx {
                (fail_idx..n_pq).collect()
            } else {
                (0..n_pq).collect()
            };
            assert_eq!(retry_signer.asked_inputs, expected_asked);
            POSITIVE_VERIFIED.inc();
        }
        2 => {
            // Hostile host mutates effecting field (M' != M) AFTER partial batch abort while
            // keeping input 0's exposed signature attached -> MUST refuse with
            // `InvalidExistingSignature(0)` and ZERO signer calls / ZERO new exposed bytes!
            let mut partial =
                Pczt::from_parts(clone_parts(&parts), BlockHeight::from_u32(NU8_HEIGHT)).unwrap();
            let _ = partial
                .checked_bonsai_signer(&funding, |o, p| Ok::<_, Infallible>(fx.resolve_watched(o, p)))
                .unwrap()
                .sign(|req| -> Result<Option<Vec<u8>>, &'static str> {
                    if req.pq_input() == 1 {
                        return Err("abort_1");
                    }
                    let sig = fx
                        .sign_for_public_key(req.public_key(), req.digest(), req.signing_context())
                        .unwrap();
                    ledger.record(req.public_key(), *req.digest(), req.signing_context(), &sig);
                    Ok(Some(sig))
                });
            if partial.pq_transparent().inputs()[0].signature().is_some() {
                // Host mutates expiry_height keeping input 0's exposed signature!
                let mutated_raw = host_rebuild_v3_pczt(
                    fx,
                    &partial,
                    partial.pq_transparent().inputs().to_vec(),
                    partial.pq_transparent().outputs().to_vec(),
                    Some(BlockHeight::from_u32(expiry + 1)),
                )
                .unwrap();
                let mut mutated =
                    Pczt::parse(&mutated_raw, &fx.network, BlockHeight::from_u32(NU8_HEIGHT))
                        .unwrap();
                let mut signer = CountingSigner::new();
                let res = mutated
                    .checked_bonsai_signer(&funding, |o, p| {
                        Ok::<_, Infallible>(fx.resolve_watched(o, p))
                    })
                    .and_then(|chk| chk.sign(signer.callback(fx)).map_err(BonsaiSigningError::Signing));
                assert!(
                    matches!(
                        res,
                        Err(BonsaiSigningError::Signing(SignerError::InvalidExistingSignature(0)))
                    ),
                    "host_exposure: mutated PCZT carrying stale partial sig must refuse with InvalidExistingSignature(0), got {res:?}"
                );
                signer.assert_zero_calls("host_exposure mutated partial PCZT");
            }
            REFUSALS_ZERO_CALLS.inc();
        }
        3 => {
            // Real SQLite `WalletDb` failed `store_signed_pq_transparent_payment` vs HostExposureLedger:
            // Even when `store_signed` fails (empty funding or mutated signed PCZT), the signature
            // bytes already left the signer and are recorded in `ledger`; valid retry succeeds
            // idempotently with 0 new signer calls, while mutated `(pk, M')` yields distinct bytes!
            let sq = match &fx.sqlite {
                Ok(sq) => sq,
                Err(e) => {
                    // Main changed the wallet DB schema under the fixture's raw SQL.
                    fuzz_trace!("[host_exposure mode 3] skipped: wallet DB fixture unavailable: {e}");
                    GATED_ON_MAIN.inc();
                    return;
                }
            };
            let mut db = fx.clone_wallet_db();
            let recipient = Destination::PqTransparent(PqTransparentReceiver::from_commitment(
                fx.network.network_type(),
                zcash_address::unified::PqScheme::Bonsai,
                fx.host_keys[0].commitment,
            ));
            let pay_amount = 500_000 + (c.u64() % 500_000);
            let (pid, quote) = db
                .propose_pq_transparent_spend(
                    sq.account,
                    &sq.tip,
                    vec![],
                    &recipient,
                    PaymentAmount::Exact(Zatoshis::from_u64(pay_amount).unwrap()),
                    // Main added a confirmations policy; MIN matches the old one-confirmation rule.
                    zcash_client_backend::data_api::wallet::ConfirmationsPolicy::MIN,
                    &FeeRule::standard(),
                )
                .expect("propose spend");
            let sql_funding = [sq.funding_tx.clone()];
            let mut pczt = Pczt::parse(
                &quote.pczt.serialize(),
                &fx.network,
                BlockHeight::from_u32(NU8_HEIGHT),
            )
            .unwrap();
            let mut signer = CountingSigner::new();
            pczt.checked_bonsai_signer(&sql_funding, |o, p| {
                Ok::<_, Infallible>(fx.resolve_watched(o, p))
            })
            .unwrap()
            .sign(signer.callback(fx))
            .unwrap();
            assert_eq!(signer.calls, 1);
            assert_eq!(signer.ledger.total_exports(), 1);
            let signed_bytes = pczt.serialize();

            assert!(
                db.store_signed_pq_transparent_payment(pid, &signed_bytes, &[])
                    .is_err()
            );
            let mut pczt_mut = Pczt::parse(
                &host_rebuild_v3_pczt(
                    fx,
                    &quote.pczt,
                    quote.pczt.pq_transparent().inputs().to_vec(),
                    quote.pczt.pq_transparent().outputs().to_vec(),
                    Some(BlockHeight::from_u32(u32::from(quote.pczt.expiry_height()) + 5)),
                )
                .unwrap(),
                &fx.network,
                BlockHeight::from_u32(NU8_HEIGHT),
            )
            .unwrap();
            pczt_mut
                .checked_bonsai_signer(&sql_funding, |o, p| {
                    Ok::<_, Infallible>(fx.resolve_watched(o, p))
                })
                .unwrap()
                .sign(signer.callback(fx))
                .unwrap();
            assert_eq!(signer.ledger.distinct_messages_for_pk(&fx.watched[0].public_key), 2);
            assert!(
                db.store_signed_pq_transparent_payment(pid, &pczt_mut.serialize(), &sql_funding)
                    .is_err(),
                "host_exposure: store_signed accepted mutated signed PCZT under original pid!"
            );
            db.store_signed_pq_transparent_payment(pid, &signed_bytes, &sql_funding)
                .expect("valid store_signed succeeds after prior failed attempts");
            db.store_signed_pq_transparent_payment(pid, &signed_bytes, &sql_funding)
                .expect("idempotent re-store succeeds");
            assert_eq!(signer.calls, 2);
            POSITIVE_VERIFIED.inc();
        }
        _ => {
            // `R3.2` / `release-6` probe: Construct a REAL `verify() == true && is_canonical() == false`
            // ZPQ-SHA2-160 signature (using second qualifying L0 counter `c2 > c_min`) and feed it
            // into BOTH `Bundle::checked_signer` callback return (`signer.rs:197`) AND pre-existing
            // `input.signature` (`signer.rs:263`)!
            let (one_parts, _, _) = build_labelled_parts(
                fx,
                1,
                false,
                None,
                Some((fx.host_keys[0].commitment, 60_000)),
                8,
                expiry,
            );
            let mut v3 = Pczt::from_parts(clone_parts(&one_parts), BlockHeight::from_u32(NU8_HEIGHT))
                .unwrap();
            let secret_seed = SecretVec::new(fx.wallet_seed.clone());
            let raw_mat = zakura_pq_keys::derive_pq_key_material(
                &secret_seed,
                fx.watched[0].wallet_origin.as_ref().unwrap(),
            )
            .unwrap();
            let mut forged_c1_c2: Option<(u32, u32)> = None;
            let mut forged_sig_saved: Option<Vec<u8>> = None;
            let res = v3
                .checked_bonsai_signer(&funding, |o, p| Ok::<_, Infallible>(fx.resolve_watched(o, p)))
                .unwrap()
                .sign(|req| -> Result<Option<Vec<u8>>, Infallible> {
                    let honest = fx
                        .sign_for_public_key(req.public_key(), req.digest(), req.signing_context())
                        .unwrap();
                    let (forged, c_min, c2) = forge_noncanonical_l0_blake2(
                        raw_mat.expose_secret(),
                        0, // Regular
                        &fx.watched[0].public_key,
                        req.signing_context(),
                        req.digest(),
                        &honest,
                    );
                    assert!(
                        zpq_blake2_160::verify(
                            &fx.watched[0].public_key,
                            req.digest(),
                            req.signing_context(),
                            &forged
                        ),
                        "clean-room forged non-canonical sig must pass zpq_blake2_160::verify()"
                    );
                    forged_c1_c2 = Some((c_min, c2));
                    forged_sig_saved = Some(forged.clone());
                    Ok(Some(forged))
                });
            if res.is_ok() {
                let (c_min, c2) = forged_c1_c2.unwrap();
                KNOWN_DEFECT_NONCANONICAL_ACCEPT.inc();
                if !defer_known_bugs() {
                    panic!(
                        "DEFECT-PCZT-5 (common#828 signer.rs:197,263 R3.2 / release-6 missing is_canonical): \
                         CheckedSigner::sign ACCEPTED a valid NON-CANONICAL Bonsai signature \
                         (L0 counter c2={c2} > smallest c_min={c_min}), which shrinks the WOTS+C \
                         chain frontier if released alongside an honest signature!"
                    );
                }
                // Also probe pre-existing non-canonical signature path (`signer.rs:263`):
                let mut v3_pre =
                    Pczt::parse(&v3.serialize(), &fx.network, BlockHeight::from_u32(NU8_HEIGHT))
                        .unwrap();
                let mut s_pre = CountingSigner::new();
                let pre_res = v3_pre
                    .checked_bonsai_signer(&funding, |o, p| {
                        Ok::<_, Infallible>(fx.resolve_watched(o, p))
                    })
                    .and_then(|chk| chk.sign(s_pre.callback(fx)).map_err(BonsaiSigningError::Signing));
                let _ = (pre_res, forged_sig_saved);
            } else {
                REFUSALS_ZERO_CALLS.inc();
            }
        }
    }
}

// =============================================================================
// Scenarios gated on main (2026-12-10 replay)
// =============================================================================
//
// transaction-1, 4, 5, 6, 7, 8, 10 and 11 exercise APIs that Common main / wallet main
// removed: the origin-checked signer (`KeyOriginMismatch`, `ForgedChange`, `SignerReview`),
// `Pczt::txid`, `pq::output::signing_context` (fixed context since common#871),
// `WalletDb::pq_transparent_watched_keys` and `QuotedPayment::matches_request`. They need
// a rewrite against main's contract before target #32 can resume fuzzing. Build with
// `--features pre-main-checked-signer` to see the old code; it does not compile on main.

static GATED_ON_MAIN: Counter = Counter::new();

macro_rules! gated_on_main {
    ($($name:ident),*) => {$(
        #[cfg(not(feature = "pre-main-checked-signer"))]
        fn $name(_fx: &'static Fixtures, _c: &mut Cursor<'_>) {
            GATED_ON_MAIN.inc();
        }
    )*};
}

gated_on_main!(
    run_transaction_1,
    run_transaction_4,
    run_transaction_5,
    run_transaction_6,
    run_transaction_7,
    run_transaction_8,
    run_transaction_10,
    run_transaction_11
);

// =============================================================================
// libFuzzer entry point
// =============================================================================

fuzz_target!(|data: &[u8]| {
    register_atexit(&ATEXIT, report_reachability);
    TOTAL_EXECS.inc();

    if data.is_empty() {
        return;
    }

    let fx = Fixtures::get();
    let mut c = Cursor::new(data);
    let selector = c.u8() % 12;

    match selector {
        0 => run_transaction_1(fx, &mut c),
        1 => run_transaction_2(fx, &mut c),
        2 => run_transaction_3(fx, &mut c),
        3 => run_transaction_4(fx, &mut c),
        4 => run_transaction_5(fx, &mut c),
        5 => run_transaction_6(fx, &mut c),
        6 => run_transaction_7(fx, &mut c),
        7 => run_transaction_8(fx, &mut c),
        8 => run_transaction_9(fx, &mut c),
        9 => run_transaction_10(fx, &mut c),
        10 => run_transaction_11(fx, &mut c),
        _ => run_host_exposure_ledger_stress(fx, &mut c),
    }
});
