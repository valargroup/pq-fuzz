//! Target 14: `v7_pq_sighash_diff`
//!
//! Differential fuzzer comparing Common's `V7SignatureHashes::pq_signature_hash` against
//! the completely independent from-ZIP `common_ref_oracles::ref_digest` calculator (which
//! has zero imports from Common, per tool-10).
//!
//! Supports two seamlessly integrated modes:
//! 1. Raw wire v7 mode: triggers automatically on `codex/single-key-v7*.bin` seeds and any
//!    valid v7 wire transaction with PQ inputs.
//! 2. Structured v7 builder mode: builds arbitrary mixed legacy+PQ v7 transactions directly
//!    from fuzz bytes (without Bonsai keygen overhead), verifying full from-wire `ref_txid`,
//!    `ref_auth_digest`, every PQ input's `ref_pq_digest`, and field-binding properties.
#![no_main]

use std::sync::Once;

use common_fuzz_support::reach::{Counter, register_atexit};
use common_ref_oracles::ref_digest::{self, RefLegacyCoin, RefPqCoin};
use libfuzzer_sys::fuzz_target;
use transparent::{
    address::Script,
    bundle::{self as tb, Authorized, Bundle, OutPoint, TxIn, TxOut},
    pq::ParameterSet,
    sighash::TransparentAuthorizingContext,
};
use zcash_primitives::transaction::{
    Authorization, Transaction, TransactionData, TxVersion,
    sighash::V7SignatureHashes,
    v7::{PqParts, PqTxIn, PqTxOut, V7Fields},
};
use zcash_protocol::{
    consensus::BranchId,
    value::{ZatBalance, Zatoshis},
};
use zcash_script::script::Code;

static ATEXIT: Once = Once::new();
static TOTAL: Counter = Counter::new();
static WIRE_MODE_COMPARED: Counter = Counter::new();
static STRUCTURED_MODE_COMPARED: Counter = Counter::new();
static SIGHASHES_MATCHED: Counter = Counter::new();
static WIRE_TXID_MATCHED: Counter = Counter::new();
static BINDING_CHECKS_PASSED: Counter = Counter::new();

extern "C" fn report_reachability() {
    eprintln!(
        "[reachability] target=v7_pq_sighash_diff total={} wire_mode_compared={} structured_mode_compared={} sighashes_matched={} wire_txid_matched={} binding_checks_passed={}",
        TOTAL.get(),
        WIRE_MODE_COMPARED.get(),
        STRUCTURED_MODE_COMPARED.get(),
        SIGHASHES_MATCHED.get(),
        WIRE_TXID_MATCHED.get(),
        BINDING_CHECKS_PASSED.get(),
    );
}

#[derive(Clone, Debug)]
struct SpentAuth {
    legacy_spent: Vec<TxOut>,
}

impl tb::Authorization for SpentAuth {
    type ScriptSig = ();
}

impl TransparentAuthorizingContext for SpentAuth {
    fn input_amounts(&self) -> Vec<Zatoshis> {
        self.legacy_spent.iter().map(TxOut::value).collect()
    }

    fn input_scriptpubkeys(&self) -> Vec<Script> {
        self.legacy_spent
            .iter()
            .map(|o| o.script_pubkey().clone())
            .collect()
    }
}

struct FuzzSighashAuth;

impl Authorization for FuzzSighashAuth {
    type TransparentAuth = SpentAuth;
    type SaplingAuth = <zcash_primitives::transaction::Authorized as Authorization>::SaplingAuth;
    type OrchardAuth = <zcash_primitives::transaction::Authorized as Authorization>::OrchardAuth;
}

const MAX_MONEY: u64 = 21_000_000 * 100_000_000;

fn check_tx_sighashes(
    branch: BranchId,
    lock_time: u32,
    expiry: u32,
    legacy_in: &[(OutPoint, u32, Vec<u8>)],
    legacy_spent: &[TxOut],
    legacy_out: &[TxOut],
    pq_in: &[(OutPoint, u32, Vec<u8>)],
    pq_spent: &[PqTxOut],
    pq_out: &[PqTxOut],
    fields: V7Fields,
) -> Option<Vec<[u8; 32]>> {
    // 1. Build effects-auth tx for Common's V7SignatureHashes
    let leg_eff = (!legacy_in.is_empty() || !legacy_out.is_empty()).then(|| Bundle {
        vin: legacy_in
            .iter()
            .map(|(o, s, _)| TxIn::from_parts(o.clone(), (), *s))
            .collect(),
        vout: legacy_out.to_vec(),
        authorization: SpentAuth {
            legacy_spent: legacy_spent.to_vec(),
        },
    });
    let pq_eff = (!pq_in.is_empty() || !pq_out.is_empty()).then(|| {
        PqParts::from_parts(
            pq_in
                .iter()
                .map(|(o, s, _)| PqTxIn::from_parts(o.clone(), (), *s))
                .collect(),
            pq_out.to_vec(),
        )
    });
    let effects_tx = TransactionData::<FuzzSighashAuth>::from_parts_v7_with_pq(
        branch,
        lock_time,
        expiry.into(),
        leg_eff,
        None,
        None,
        None,
        fields.clone(),
        pq_eff,
    )
    .ok()?;

    // 2. Build Authorized wire tx so our independent from-ZIP wire parser computes txid from scratch!
    let leg_auth = (!legacy_in.is_empty() || !legacy_out.is_empty()).then(|| Bundle {
        vin: legacy_in
            .iter()
            .map(|(o, s, ss)| TxIn::from_parts(o.clone(), Script(Code(ss.clone())), *s))
            .collect(),
        vout: legacy_out.to_vec(),
        authorization: Authorized,
    });
    let pq_auth = (!pq_in.is_empty() || !pq_out.is_empty()).then(|| {
        PqParts::from_parts(
            pq_in
                .iter()
                .map(|(o, s, ss)| PqTxIn::from_parts(o.clone(), Script(Code(ss.clone())), *s))
                .collect(),
            pq_out.to_vec(),
        )
    });
    let auth_tx = TransactionData::<zcash_primitives::transaction::Authorized>::from_parts_v7_with_pq(
        branch,
        lock_time,
        expiry.into(),
        leg_auth,
        None,
        None,
        None,
        fields,
        pq_auth,
    )
    .ok()?
    .freeze()
    .ok()?;

    let mut wire = Vec::new();
    auth_tx.write(&mut wire).expect("serialize v7 tx");

    let ref_wire =
        ref_digest::ref_v7_wire_digests(&wire).expect("independent ZIP 248 wire parser must parse");
    assert_eq!(
        ref_wire.txid,
        *auth_tx.txid().as_ref(),
        "independent wire txid mismatch"
    );
    assert_eq!(
        ref_wire.auth_digest,
        *auth_tx.auth_commitment().as_ref(),
        "independent wire auth_commitment mismatch"
    );
    WIRE_TXID_MATCHED.inc();

    let hashes = V7SignatureHashes::new(&effects_tx).expect("V7SignatureHashes::new");

    let ref_legacy: Vec<RefLegacyCoin<'_>> = legacy_spent
        .iter()
        .map(|o| RefLegacyCoin {
            value: u64::from(o.value()),
            script_pubkey: &o.script_pubkey().0 .0,
        })
        .collect();
    let ref_pq: Vec<RefPqCoin> = pq_spent
        .iter()
        .map(|o| RefPqCoin {
            value: u64::from(o.value()),
            format: o.format(),
            scheme: o.scheme(),
            commitment: *o.commitment(),
        })
        .collect();

    let mut out_hashes = Vec::with_capacity(pq_in.len());
    for (idx, (op, seq, _)) in pq_in.iter().enumerate() {
        let common_h = hashes
            .pq_signature_hash(idx, pq_spent)
            .expect("Common pq_signature_hash");
        let ref_h = ref_digest::ref_pq_digest(
            &ref_wire.txid,
            &ref_legacy,
            &ref_pq,
            op.hash(),
            op.n(),
            *seq,
            idx,
        )
        .expect("ref_pq_digest");
        assert_eq!(
            common_h.as_ref(),
            &ref_h[..],
            "v7 PQ sighash mismatch at input {idx}"
        );
        SIGHASHES_MATCHED.inc();
        out_hashes.push(ref_h);
    }

    // Also verify out-of-range index returns Err cleanly.
    assert!(hashes.pq_signature_hash(pq_in.len(), pq_spent).is_err());

    Some(out_hashes)
}

fn try_wire_mode(data: &[u8]) -> bool {
    let mut r = data;
    let Ok(tx) = Transaction::read(&mut r, BranchId::Nu8) else {
        return false;
    };
    if tx.version() != TxVersion::V7 {
        return false;
    }
    let data_tx = tx.into_data();
    if data_tx.sapling_bundle().is_some()
        || data_tx.orchard_bundle().is_some()
        || data_tx.ironwood_bundle().is_some()
    {
        return false;
    }
    let Some(parts) = data_tx.pq_parts() else {
        return false;
    };
    if parts.inputs().is_empty() || parts.inputs().len() > 64 {
        return false;
    }
    let Some(fields) = data_tx.v7_fields().cloned() else {
        return false;
    };

    let legacy_in: Vec<(OutPoint, u32, Vec<u8>)> = data_tx
        .transparent_bundle()
        .map(|b| {
            b.vin
                .iter()
                .map(|i| (i.prevout().clone(), i.sequence(), i.script_sig().0 .0.clone()))
                .collect()
        })
        .unwrap_or_default();
    let legacy_out: Vec<TxOut> = data_tx
        .transparent_bundle()
        .map(|b| b.vout.clone())
        .unwrap_or_default();
    let legacy_spent: Vec<TxOut> = legacy_in
        .iter()
        .enumerate()
        .map(|(i, _)| {
            TxOut::new(
                Zatoshis::const_from_u64(1_000 + i as u64),
                Script(Code(vec![0x76, 0xa9, 0x14, i as u8])),
            )
        })
        .collect();
    let pq_in: Vec<(OutPoint, u32, Vec<u8>)> = parts
        .inputs()
        .iter()
        .map(|i| (i.prevout().clone(), i.sequence(), i.script_sig().0 .0.clone()))
        .collect();
    let pq_out = parts.outputs().to_vec();
    let pq_spent: Vec<PqTxOut> = pq_in
        .iter()
        .enumerate()
        .map(|(i, (op, _, _))| {
            let mut commit = *op.hash();
            commit[0] ^= (i as u8).wrapping_add(1);
            PqTxOut::new(
                Zatoshis::const_from_u64(50_000 + i as u64),
                ParameterSet::Bonsai,
                commit,
            )
        })
        .collect();

    if check_tx_sighashes(
        data_tx.consensus_branch_id(),
        data_tx.lock_time(),
        u32::from(data_tx.expiry_height()),
        &legacy_in,
        &legacy_spent,
        &legacy_out,
        &pq_in,
        &pq_spent,
        &pq_out,
        fields,
    )
    .is_some()
    {
        WIRE_MODE_COMPARED.inc();
        return true;
    }
    false
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn u8(&mut self) -> u8 {
        if self.pos < self.data.len() {
            let b = self.data[self.pos];
            self.pos += 1;
            b
        } else {
            0
        }
    }

    fn u32(&mut self) -> u32 {
        u32::from_le_bytes([self.u8(), self.u8(), self.u8(), self.u8()])
    }

    fn u64(&mut self) -> u64 {
        u64::from_le_bytes([
            self.u8(),
            self.u8(),
            self.u8(),
            self.u8(),
            self.u8(),
            self.u8(),
            self.u8(),
            self.u8(),
        ])
    }

    fn bytes32(&mut self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for b in &mut out {
            *b = self.u8();
        }
        out
    }
}

fuzz_target!(|data: &[u8]| {
    register_atexit(&ATEXIT, report_reachability);
    TOTAL.inc();

    if data.len() < 12 {
        return;
    }

    // First try raw wire v7 mode (matches codex/single-key-v7*.bin and mutations directly).
    if try_wire_mode(data) {
        return;
    }

    // Structured mode: build arbitrary mixed legacy + PQ v7 transactions directly from bytes.
    let mut rd = Reader { data, pos: 0 };
    let counts = rd.u8();
    let n_pq_in = ((counts & 0x03) as usize) + 1; // 1..=4 PQ inputs
    let n_pq_out = ((counts >> 2) & 0x03) as usize; // 0..=3 PQ outputs
    let n_leg_in = ((counts >> 4) & 0x03) as usize; // 0..=3 legacy inputs
    let n_leg_out = ((counts >> 6) & 0x03) as usize; // 0..=3 legacy outputs

    let branch = match rd.u8() % 3 {
        0 => BranchId::Nu8,
        1 => BranchId::Nu7,
        _ => BranchId::Nu6_1,
    };
    let lock_time = rd.u32();
    let expiry = rd.u32();

    let mut legacy_in = Vec::with_capacity(n_leg_in);
    let mut legacy_spent = Vec::with_capacity(n_leg_in);
    let mut total_in: i64 = 0;
    for i in 0..n_leg_in {
        let hash = rd.bytes32();
        let n = rd.u32();
        let seq = rd.u32();
        let val = rd.u64() % (MAX_MONEY / 16);
        total_in += val as i64;
        let spk_len = (rd.u8() as usize) % 32;
        let mut spk = vec![0u8; spk_len];
        for b in &mut spk {
            *b = rd.u8();
        }
        legacy_in.push((OutPoint::new(hash, n), seq, vec![0x51, i as u8]));
        legacy_spent.push(TxOut::new(Zatoshis::from_u64(val).unwrap(), Script(Code(spk))));
    }

    let mut pq_in = Vec::with_capacity(n_pq_in);
    let mut pq_spent = Vec::with_capacity(n_pq_in);
    for i in 0..n_pq_in {
        let hash = rd.bytes32();
        let n = rd.u32();
        let seq = rd.u32();
        let val = rd.u64() % (MAX_MONEY / 16);
        total_in += val as i64;
        let commit = rd.bytes32();
        pq_in.push((OutPoint::new(hash, n), seq, vec![0x01, 0x51 + (i as u8)]));
        pq_spent.push(PqTxOut::new(
            Zatoshis::from_u64(val).unwrap(),
            ParameterSet::Bonsai,
            commit,
        ));
    }

    let mut legacy_out = Vec::with_capacity(n_leg_out);
    let mut total_out: i64 = 0;
    for _ in 0..n_leg_out {
        let val = rd.u64() % (MAX_MONEY / 16);
        total_out += val as i64;
        let spk_len = (rd.u8() as usize) % 24;
        let mut spk = vec![0u8; spk_len];
        for b in &mut spk {
            *b = rd.u8();
        }
        legacy_out.push(TxOut::new(Zatoshis::from_u64(val).unwrap(), Script(Code(spk))));
    }

    let mut pq_out = Vec::with_capacity(n_pq_out);
    for _ in 0..n_pq_out {
        let val = rd.u64() % (MAX_MONEY / 16);
        total_out += val as i64;
        let commit = rd.bytes32();
        pq_out.push(PqTxOut::new(
            Zatoshis::from_u64(val).unwrap(),
            ParameterSet::Bonsai,
            commit,
        ));
    }

    let delta = total_in - total_out;
    let Ok(trans_delta) = ZatBalance::from_i64(delta) else {
        return;
    };
    let Ok(fee_delta) = ZatBalance::from_i64(-delta) else {
        return;
    };
    let mut fields = V7Fields::default();
    fields.value_deltas.transparent = trans_delta;
    fields.value_deltas.fee = fee_delta;

    let Some(base_hashes) = check_tx_sighashes(
        branch,
        lock_time,
        expiry,
        &legacy_in,
        &legacy_spent,
        &legacy_out,
        &pq_in,
        &pq_spent,
        &pq_out,
        fields.clone(),
    ) else {
        return;
    };
    STRUCTURED_MODE_COMPARED.inc();

    // Field-binding checks:
    // 1. Two distinct PQ inputs (different indices) MUST have distinct digests.
    if base_hashes.len() >= 2 {
        assert_ne!(
            base_hashes[0], base_hashes[1],
            "distinct PQ input indices must produce distinct sighashes"
        );
    }
    // 2. Mutating a spent PQ coin's commitment MUST change EVERY PQ input's sighash (via P.2).
    let mut pq_spent_mut = pq_spent.clone();
    let mut flipped = *pq_spent_mut[0].commitment();
    flipped[0] ^= 0x01;
    pq_spent_mut[0] = PqTxOut::new(pq_spent_mut[0].value(), ParameterSet::Bonsai, flipped);
    if let Some(mut_hashes) = check_tx_sighashes(
        branch,
        lock_time,
        expiry,
        &legacy_in,
        &legacy_spent,
        &legacy_out,
        &pq_in,
        &pq_spent_mut,
        &pq_out,
        fields.clone(),
    ) {
        for (a, b) in base_hashes.iter().zip(mut_hashes.iter()) {
            assert_ne!(a, b, "changing spent PQ coin must change every PQ sighash");
        }
        BINDING_CHECKS_PASSED.inc();
    }
    // 3. Mutating scriptSig (authorizing data) MUST NOT change any PQ sighash.
    let mut pq_in_mut = pq_in.clone();
    pq_in_mut[0].2.push(0xaa);
    if let Some(auth_mut_hashes) = check_tx_sighashes(
        branch,
        lock_time,
        expiry,
        &legacy_in,
        &legacy_spent,
        &legacy_out,
        &pq_in_mut,
        &pq_spent,
        &pq_out,
        fields,
    ) {
        assert_eq!(
            base_hashes, auth_mut_hashes,
            "mutating scriptSig must not change PQ sighash"
        );
        BINDING_CHECKS_PASSED.inc();
    }
});
