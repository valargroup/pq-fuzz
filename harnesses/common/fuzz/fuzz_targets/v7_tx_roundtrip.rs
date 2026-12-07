//! Target 13: `v7_tx_roundtrip`
//!
//! Fuzzes v7 transaction decoding, canonical round-tripping, envelope agreement, auth-edit
//! non-malleability of `txid`, independent from-ZIP `txid`/`auth_commitment` verification,
//! and `prepare_pq_inputs` / `PreparedPqInputs::verify` determinism.
#![no_main]

use std::sync::Once;

use common_fuzz_support::{
    reach::{Counter, register_atexit},
    script_support::sha256,
};
use common_ref_oracles::ref_digest;
use libfuzzer_sys::fuzz_target;
use transparent::{
    address::Script,
    bundle::{Authorized, Bundle, TxIn, TxOut},
    pq::ParameterSet,
};
use zcash_primitives::transaction::{
    Transaction, TransactionData, TxVersion,
    v7::{Envelope, PqParts, PqTxIn, PqTxOut},
};
use zcash_protocol::{
    consensus::{BranchId, NetworkType},
    value::Zatoshis,
};
use zcash_script::script::Code;

static ATEXIT: Once = Once::new();
static TOTAL: Counter = Counter::new();
static READ_OK: Counter = Counter::new();
static V7_ROUNDTRIP_OK: Counter = Counter::new();
static V7_WITH_PQ: Counter = Counter::new();
static AUTH_EDIT_CHECKED: Counter = Counter::new();
static REF_WIRE_DIGESTS_MATCHED: Counter = Counter::new();
static RULES_OK: Counter = Counter::new();
static PREPARED_OK: Counter = Counter::new();

extern "C" fn report_reachability() {
    eprintln!(
        "[reachability] target=v7_tx_roundtrip total={} read_ok={} v7_roundtrip_ok={} v7_with_pq={} auth_edit_checked={} ref_wire_digests_matched={} rules_ok={} prepared_ok={}",
        TOTAL.get(),
        READ_OK.get(),
        V7_ROUNDTRIP_OK.get(),
        V7_WITH_PQ.get(),
        AUTH_EDIT_CHECKED.get(),
        REF_WIRE_DIGESTS_MATCHED.get(),
        RULES_OK.get(),
        PREPARED_OK.get(),
    );
}

fuzz_target!(|data: &[u8]| {
    register_atexit(&ATEXIT, report_reachability);
    TOTAL.inc();

    let mut r = data;
    let Ok(tx) = Transaction::read(&mut r, BranchId::Nu8) else {
        return;
    };
    READ_OK.inc();

    let consumed = &data[..data.len() - r.len()];
    let mut out = Vec::new();
    tx.write(&mut out).expect("decoded tx must serialize");

    if tx.version() != TxVersion::V7 {
        return;
    }

    assert_eq!(out, consumed, "accepted v7 transaction bytes are not canonical");
    let again = Transaction::read(&out[..], BranchId::Nu8).expect("written v7 tx must re-read");
    assert_eq!(again.txid(), tx.txid());
    assert_eq!(again.auth_commitment(), tx.auth_commitment());
    V7_ROUNDTRIP_OK.inc();

    // Envelope reader must agree on acceptance and txid.
    let env = Envelope::read(consumed).expect("Envelope::read must accept typed v7 transaction");
    assert_eq!(env.txid(|_| None).ok(), Some(tx.txid()));

    // Independent from-ZIP wire digest oracle for transparent/PQ/coinbase-only v7 txs.
    if let Some(ref_d) = ref_digest::ref_v7_wire_digests(consumed) {
        assert_eq!(
            ref_d.txid,
            *tx.txid().as_ref(),
            "independent ZIP 248 txid disagreed with Common"
        );
        assert_eq!(
            ref_d.auth_digest,
            *tx.auth_commitment().as_ref(),
            "independent ZIP 248 auth_commitment disagreed with Common"
        );
        REF_WIRE_DIGESTS_MATCHED.inc();
    }

    let orig_txid = tx.txid();
    let orig_auth = tx.auth_commitment();
    let data_tx = tx.into_data();

    if data_tx.check_v7_transaction_rules().is_ok() {
        RULES_OK.inc();
    }

    // Auth-edit invariant: mutating a PQ or legacy scriptSig on a transparent/PQ-only v7 tx
    // MUST preserve `txid` and MUST change `auth_commitment`.
    let has_shielded = data_tx.sapling_bundle().is_some()
        || data_tx.orchard_bundle().is_some()
        || data_tx.ironwood_bundle().is_some();
    if !has_shielded {
        let has_pq_in = data_tx.pq_parts().is_some_and(|p| !p.inputs().is_empty());
        let has_leg_in = data_tx.transparent_bundle().is_some_and(|b| !b.vin.is_empty());
        if (has_pq_in || has_leg_in) && data_tx.v7_fields().is_some() {
            let mut new_legacy = data_tx.transparent_bundle().map(|b| Bundle {
                vin: b
                    .vin
                    .iter()
                    .map(|i| {
                        TxIn::from_parts(
                            i.prevout().clone(),
                            i.script_sig().clone(),
                            i.sequence(),
                        )
                    })
                    .collect(),
                vout: b.vout.clone(),
                authorization: Authorized,
            });
            let mut new_pq = data_tx.pq_parts().map(|p| {
                let mut ins: Vec<PqTxIn<Authorized>> = p
                    .inputs()
                    .iter()
                    .map(|i| {
                        PqTxIn::from_parts(
                            i.prevout().clone(),
                            i.script_sig().clone(),
                            i.sequence(),
                        )
                    })
                    .collect();
                if let Some(first) = ins.first_mut() {
                    let mut ss = first.script_sig().0 .0.clone();
                    ss.push(0x51);
                    *first = PqTxIn::from_parts(
                        first.prevout().clone(),
                        Script(Code(ss)),
                        first.sequence(),
                    );
                }
                PqParts::from_parts(ins, p.outputs().to_vec())
            });
            if !has_pq_in {
                if let Some(ref mut b) = new_legacy {
                    if let Some(first) = b.vin.first_mut() {
                        let mut ss = first.script_sig().0 .0.clone();
                        ss.push(0x51);
                        *first = TxIn::from_parts(
                            first.prevout().clone(),
                            Script(Code(ss)),
                            first.sequence(),
                        );
                    }
                }
            }
            if let Ok(edited_data) = TransactionData::from_parts_v7_with_pq(
                data_tx.consensus_branch_id(),
                data_tx.lock_time(),
                data_tx.expiry_height(),
                new_legacy,
                None,
                None,
                None,
                data_tx.v7_fields().unwrap().clone(),
                new_pq.take(),
            ) {
                if let Ok(edited_tx) = edited_data.freeze() {
                    assert_eq!(
                        edited_tx.txid(),
                        orig_txid,
                        "authorizing scriptSig edit MUST preserve txid"
                    );
                    assert_ne!(
                        edited_tx.auth_commitment(),
                        orig_auth,
                        "authorizing scriptSig edit MUST change auth_commitment"
                    );
                    AUTH_EDIT_CHECKED.inc();
                }
            }
        }
    }

    let Some(parts) = data_tx.pq_parts() else {
        return;
    };
    V7_WITH_PQ.inc();

    let legacy_n = data_tx.transparent_bundle().map_or(0, |b| b.vin.len());
    let legacy: Vec<TxOut> = (0..legacy_n)
        .map(|_| TxOut::new(Zatoshis::const_from_u64(0), Script::default()))
        .collect();
    // Choose spent coin values so that spent - created == v7_fields.value_deltas.transparent
    // whenever possible, allowing prepare_pq_inputs to reach PreparedPqInputs::verify!
    let created: i128 = data_tx
        .transparent_bundle()
        .into_iter()
        .flat_map(|b| b.vout.iter().map(|o| i128::from(u64::from(o.value()))))
        .sum::<i128>()
        + parts
            .outputs()
            .iter()
            .map(|o| i128::from(u64::from(o.value())))
            .sum::<i128>();
    let delta: i128 = data_tx
        .v7_fields()
        .map_or(0, |f| i128::from(i64::from(f.value_deltas.transparent)));
    let needed_spent = created + delta;
    let first_coin_val = u64::try_from(needed_spent)
        .ok()
        .and_then(|v| Zatoshis::from_u64(v).ok())
        .unwrap_or(Zatoshis::const_from_u64(0));

    let coins: Vec<PqTxOut> = parts
        .inputs()
        .iter()
        .enumerate()
        .map(|(idx, i)| {
            let commitment = zcash_script::pq::SpendingInput::scan(&i.script_sig().0 .0)
                .map(|s| sha256(s.body()))
                .unwrap_or([0u8; 32]);
            let val = if idx == 0 {
                first_coin_val
            } else {
                Zatoshis::const_from_u64(0)
            };
            PqTxOut::new(val, ParameterSet::Bonsai, commitment)
        })
        .collect();

    if let Ok(prepared) = data_tx.prepare_pq_inputs(&legacy, &coins) {
        PREPARED_OK.inc();
        for i in 0..coins.len() {
            let a = prepared.verify(NetworkType::Main, i);
            let b = prepared.verify(NetworkType::Main, i);
            assert_eq!(a, b, "PreparedPqInputs::verify must be deterministic");
        }
    }
});
