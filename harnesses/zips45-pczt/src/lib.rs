//! Shared harness utilities for Target #32 (`pczt_hostile_host_signer`).

pub mod fixtures;
pub mod oracle;

use std::collections::BTreeMap;
use std::convert::Infallible;

use rand::{SeedableRng, rngs::StdRng};
use transparent::{
    address::{Script, TransparentAddress},
    bundle::{self as tbundle, MapAuth, OutPoint, TxOut},
    pczt::Unbound,
    pq::ParameterSet,
};
use zcash_primitives::transaction::{
    Authorization, Authorized, Transaction, TransactionData, TxVersion,
    builder::{BuildConfig, Builder, BundlePadding, PcztParts, PqSigningRequest},
    fees::zip317,
    pq::pczt::{Bundle as PqBundle, Input as PqInput, KeyOrigin, Output as PqOutput},
    sighash::{SignableInput, V7SignatureHashes},
    v7::{BundleRuleError, PQ_FORMAT_0, PqTxOut, V7Fields},
};
use zcash_protocol::{
    consensus::{BlockHeight, BranchId, Parameters},
    local_consensus::LocalNetwork,
    value::{ZatBalance, Zatoshis},
};

use crate::fixtures::{Fixtures, NU8_HEIGHT};

/// Deterministic byte cursor for structured fuzz decoding.
pub struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    pub fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    pub fn u8(&mut self) -> u8 {
        if self.pos < self.data.len() {
            let v = self.data[self.pos];
            self.pos += 1;
            v
        } else {
            0
        }
    }

    pub fn bool(&mut self) -> bool {
        (self.u8() & 1) != 0
    }

    pub fn u16(&mut self) -> u16 {
        u16::from_le_bytes([self.u8(), self.u8()])
    }

    pub fn u32(&mut self) -> u32 {
        u32::from_le_bytes([self.u8(), self.u8(), self.u8(), self.u8()])
    }

    pub fn u64(&mut self) -> u64 {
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

    pub fn bytes32(&mut self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for b in &mut out {
            *b = self.u8();
        }
        out
    }

    pub fn take(&mut self, n: usize) -> Vec<u8> {
        let end = (self.pos + n).min(self.data.len());
        let v = self.data[self.pos..end].to_vec();
        self.pos = end;
        v
    }
}

/// Exact Host-Exposed Signature Ledger: records every `(pk, digest, ctx, sig_bytes)` that leaves
/// the signer to the host (including partial/aborted multi-input batches, retries, and failed
/// `store_signed` attempts), AND tracks the clean-room per-layer WOTS+C OTK chain frontier.
///
/// Enforces:
/// 1. Same `(pk, digest, ctx)` -> 100% byte-identical `sig_bytes` (zero new OTK chain exposure).
/// 2. Mutated `(pk, digest', ctx)` -> distinct `sig_bytes`.
/// 3. Same `(pk, layer, tree, leaf)` -> identical `(signed_node, counter, digits)` (zero
///    WOTS+C chain-frontier expansion / zero tree-grafting / zero non-canonicality).
#[derive(Default, Debug, Clone)]
pub struct HostExposureLedger {
    pub exports: Vec<(Vec<u8>, [u8; 32], Vec<u8>, Vec<u8>)>,
    pub by_pk_msg: BTreeMap<(Vec<u8>, [u8; 32], Vec<u8>), Vec<u8>>,
    pub wots_frontier: BTreeMap<([u8; 40], usize, u32, u32), ([u8; 20], u32, [u32; 53])>,
    pub idempotent_retries: usize,
}

impl HostExposureLedger {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record(&mut self, pk: &[u8], digest: [u8; 32], ctx: &[u8], sig: &[u8]) {
        assert!(!sig.is_empty(), "HOST-EXPOSURE VIOLATION: empty signature exported");
        let key = (pk.to_vec(), digest, ctx.to_vec());
        if let Some(prev) = self.by_pk_msg.get(&key) {
            assert_eq!(
                prev.as_slice(),
                sig,
                "HOST-EXPOSURE VIOLATION: signer emitted DISTINCT signature bytes for identical (pk, digest, ctx) — leaks fresh OTK chain positions!"
            );
            self.idempotent_retries += 1;
        } else {
            for ((other_pk, other_digest, other_ctx), other_sig) in &self.by_pk_msg {
                if other_pk.as_slice() == pk && (*other_digest != digest || other_ctx.as_slice() != ctx) {
                    assert_ne!(
                        other_sig.as_slice(),
                        sig,
                        "HOST-EXPOSURE VIOLATION: distinct messages yielded identical signature bytes!"
                    );
                }
            }
            self.by_pk_msg.insert(key, sig.to_vec());
        }
        // Clean-room WOTS+C OTK chain-frontier check across all 3 layers (L0, L1, L2):
        if let Ok(pk_arr) = <[u8; 40]>::try_from(pk) {
            if let Some(layers) = crate::oracle::extract_blake2_wots_layers(&pk_arr, ctx, &digest, sig) {
                for l in layers {
                    let slot = (pk_arr, l.layer, l.tree, l.leaf);
                    if let Some((prev_node, prev_ctr, prev_digits)) = self.wots_frontier.get(&slot) {
                        if *prev_node != l.signed_node || *prev_ctr != l.counter || *prev_digits != l.digits {
                            let shrunk = l
                                .digits
                                .iter()
                                .zip(prev_digits.iter())
                                .filter(|(d_new, d_old)| d_new < d_old)
                                .count();
                            panic!(
                                "OTK WOTS+C CHAIN-FRONTIER VIOLATION on layer={} tree={} leaf={}: \
                                 two distinct candidates exposed (ctr {prev_ctr} vs {}, shrunk_chains={shrunk}/53)!",
                                l.layer, l.tree, l.leaf, l.counter
                            );
                        }
                    } else {
                        self.wots_frontier
                            .insert(slot, (l.signed_node, l.counter, l.digits));
                    }
                }
            }
        }
        self.exports
            .push((pk.to_vec(), digest, ctx.to_vec(), sig.to_vec()));
    }

    pub fn total_exports(&self) -> usize {
        self.exports.len()
    }

    pub fn distinct_messages_for_pk(&self, pk: &[u8]) -> usize {
        self.by_pk_msg
            .keys()
            .filter(|(k, _, _)| k.as_slice() == pk)
            .count()
    }
}

/// Counting signer wrapper that strictly tracks every signer callback invocation,
/// every requested PQ input index, every `(input_index, digest, signing_context)` signed,
/// AND the exact `HostExposureLedger` of every `(pk, digest, ctx, sig_bytes)` exported to host.
#[derive(Default, Debug)]
pub struct CountingSigner {
    pub calls: usize,
    pub asked_inputs: Vec<usize>,
    pub signed_digests: Vec<(usize, [u8; 32], Vec<u8>)>,
    pub ledger: HostExposureLedger,
}

impl CountingSigner {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns a closure suitable for `CheckedSigner::sign` / `Bundle::sign` that signs
    /// any known key in `Fixtures`, counting EVERY invocation and recording every exported sig.
    pub fn callback<'a>(
        &'a mut self,
        fx: &'static Fixtures,
    ) -> impl FnMut(&PqSigningRequest) -> Result<Option<Vec<u8>>, Infallible> + 'a {
        move |req: &PqSigningRequest| {
            self.calls += 1;
            self.asked_inputs.push(req.pq_input());
            self.signed_digests.push((
                req.pq_input(),
                *req.digest(),
                req.signing_context().to_vec(),
            ));
            let sig = fx.sign_for_public_key(req.public_key(), req.digest(), req.signing_context());
            if let Some(ref s) = sig {
                self.ledger
                    .record(req.public_key(), *req.digest(), req.signing_context(), s);
            }
            Ok(sig)
        }
    }

    /// Returns a closure that only signs requests whose input index is in `allowed_inputs`.
    pub fn subset_callback<'a>(
        &'a mut self,
        fx: &'static Fixtures,
        allowed_inputs: &'a [usize],
    ) -> impl FnMut(&PqSigningRequest) -> Result<Option<Vec<u8>>, Infallible> + 'a {
        move |req: &PqSigningRequest| {
            self.calls += 1;
            self.asked_inputs.push(req.pq_input());
            if !allowed_inputs.contains(&req.pq_input()) {
                return Ok(None);
            }
            self.signed_digests.push((
                req.pq_input(),
                *req.digest(),
                req.signing_context().to_vec(),
            ));
            let sig = fx.sign_for_public_key(req.public_key(), req.digest(), req.signing_context());
            if let Some(ref s) = sig {
                self.ledger
                    .record(req.public_key(), *req.digest(), req.signing_context(), s);
            }
            Ok(sig)
        }
    }

    /// Asserts that zero signer calls were made and zero signature bytes were exported.
    pub fn assert_zero_calls(&self, context: &str) {
        assert_eq!(
            self.calls, 0,
            "INVARIANT VIOLATION ({context}): expected signer_calls == 0 on refusal, got {} (asked={:?})",
            self.calls, self.asked_inputs
        );
        assert_eq!(
            self.ledger.total_exports(),
            0,
            "HOST-EXPOSURE VIOLATION ({context}): expected 0 exposed signature bytes on refusal, got {}",
            self.ledger.total_exports()
        );
    }
}

/// Authorization carrying transparent `EffectsOnly` (like `pczt::v3::roles::Effects`).
pub struct EffectsOnlyAuth;

impl Authorization for EffectsOnlyAuth {
    type TransparentAuth = tbundle::EffectsOnly;
    type SaplingAuth = <Authorized as Authorization>::SaplingAuth;
    type OrchardAuth = <Authorized as Authorization>::OrchardAuth;
}

/// Maps transparent `Unbound` to `Authorized` for PCZT extraction.
pub struct Bind;

impl MapAuth<Unbound, tbundle::Authorized> for Bind {
    fn map_script_sig(&self, script_sig: zcash_script::script::Sig) -> Script {
        Script::from(&script_sig)
    }
    fn map_authorization(&self, _: Unbound) -> tbundle::Authorized {
        tbundle::Authorized
    }
}

/// Standard v7 `BuildConfig` without shielded anchors.
pub fn standard_build_config(ironwood_anchor: Option<orchard::Anchor>) -> BuildConfig {
    BuildConfig::Standard {
        sapling_anchor: None,
        orchard_anchor: None,
        ironwood_anchor,
        orchard_padding: BundlePadding::DEFAULT,
        ironwood_padding: BundlePadding::DEFAULT,
    }
}

/// Computes balanced transparent `V7Fields` from `PcztParts` (no shielded bundles).
pub fn balanced_v7_fields(parts: &PcztParts<LocalNetwork>) -> V7Fields {
    let sum_zats = |vals: Vec<Zatoshis>| -> ZatBalance {
        vals.into_iter()
            .map(ZatBalance::from)
            .sum::<Option<ZatBalance>>()
            .expect("balance sum")
    };
    let legacy = parts.transparent.as_ref().map_or(ZatBalance::zero(), |b| {
        let ins = sum_zats(b.inputs().iter().map(|i| *i.value()).collect());
        let outs = sum_zats(b.outputs().iter().map(|o| *o.value()).collect());
        (ins - outs).expect("legacy delta")
    });
    let pq = parts
        .pq_transparent
        .as_ref()
        .map_or(ZatBalance::zero(), |b| {
            let ins = sum_zats(b.inputs().iter().map(|i| i.coin().value()).collect());
            let outs = sum_zats(b.outputs().iter().map(|o| o.txout().value()).collect());
            (ins - outs).expect("pq delta")
        });
    let transparent = (legacy + pq).expect("transparent delta");
    let mut fields = V7Fields::default();
    fields.value_deltas.transparent = transparent;
    fields.value_deltas.fee = -transparent;
    fields
}

/// Builds `TransactionData<EffectsOnlyAuth>` from `PcztParts` and explicit `V7Fields`.
pub fn effects_with_fields(
    parts: &PcztParts<LocalNetwork>,
    fields: V7Fields,
) -> Result<TransactionData<EffectsOnlyAuth>, BundleRuleError> {
    TransactionData::from_parts_v7_with_pq(
        parts.consensus_branch_id,
        parts.lock_time,
        parts.expiry_height,
        parts
            .transparent
            .as_ref()
            .and_then(|b| b.extract_effects().unwrap()),
        None,
        None,
        None,
        fields,
        parts
            .pq_transparent
            .as_ref()
            .and_then(PqBundle::extract_effects),
    )
}

/// Builds balanced `TransactionData<EffectsOnlyAuth>` from `PcztParts`.
pub fn effects_from_parts(parts: &PcztParts<LocalNetwork>) -> TransactionData<EffectsOnlyAuth> {
    effects_with_fields(parts, balanced_v7_fields(parts)).expect("valid EffectsOnlyAuth tx")
}

/// Signs and finalizes any legacy transparent inputs in `parts` with `fx.secp_sk`.
pub fn sign_legacy_in_parts(parts: &mut PcztParts<LocalNetwork>, fx: &Fixtures) {
    let tx = effects_from_parts(parts);
    let pq_coins = parts
        .pq_transparent
        .as_ref()
        .map_or_else(Vec::new, PqBundle::coins);
    let sighashes = V7SignatureHashes::new(&tx, &pq_coins).expect("v7 sighashes");
    if let Some(bundle) = parts.transparent.as_mut() {
        for (index, input) in bundle.inputs_mut().iter_mut().enumerate() {
            input
                .sign(
                    index,
                    |inp| {
                        *sighashes
                            .signature_hash(&SignableInput::Transparent(inp))
                            .unwrap()
                            .as_ref()
                    },
                    &fx.secp_sk,
                )
                .expect("legacy sign");
        }
        bundle.finalize_spends().expect("legacy finalize");
    }
}

/// Extracts and wire-roundtrips a finalized v7 `Transaction` from `PcztParts`.
pub fn extract_from_parts(parts: &PcztParts<LocalNetwork>) -> Transaction {
    let tx = TransactionData::<Authorized>::from_parts_v7_with_pq(
        parts.consensus_branch_id,
        parts.lock_time,
        parts.expiry_height,
        parts
            .transparent
            .as_ref()
            .and_then(|b| b.extract().unwrap())
            .map(|b| b.map_authorization(Bind)),
        None,
        None,
        None,
        balanced_v7_fields(parts),
        parts
            .pq_transparent
            .as_ref()
            .and_then(|b| b.extract().unwrap()),
    )
    .expect("from_parts_v7_with_pq")
    .freeze()
    .expect("freeze");
    let mut raw = Vec::new();
    tx.write(&mut raw).expect("write v7 tx");
    let reparsed = Transaction::read(&raw[..], BranchId::Nu8).expect("read v7 tx");
    assert_eq!(reparsed.txid(), tx.txid());
    reparsed
}

/// Serializes a `Transaction` to raw consensus bytes.
pub fn tx_bytes(tx: &Transaction) -> Vec<u8> {
    let mut out = Vec::new();
    tx.write(&mut out).expect("tx write");
    out
}

/// Verifies every PQ input of `tx` against `legacy_coins` and `pq_coins` via `PreparedPqInputs::verify`.
pub fn assert_pq_verifies(
    tx: &Transaction,
    legacy_coins: &[TxOut],
    pq_coins: &[PqTxOut],
    fx: &Fixtures,
) {
    if pq_coins.is_empty() {
        return;
    }
    let prepared = tx
        .prepare_pq_inputs(legacy_coins, pq_coins)
        .expect("prepare_pq_inputs must succeed");
    let _ = fx;
    for i in 0..pq_coins.len() {
        prepared
            .verify(i)
            .unwrap_or_else(|e| panic!("PQ input {i} failed consensus verify: {e}"));
    }
}

/// Builds a fresh `PcztParts` spending `n_pq` watched coins (from `multi_funding_tx`),
/// optionally 1 legacy coin (from `multi_funding_tx`), optional legacy payment,
/// optional PQ payment to host, and change to `watched[change_key_idx]`.
/// Labels PQ inputs with their real `KeyOrigin`s and change output with `watched[change_key_idx].origin`.
pub fn build_labelled_parts(
    fx: &Fixtures,
    n_pq: usize,
    with_legacy_in: bool,
    legacy_pay: Option<(TransparentAddress, u64)>,
    pq_pay: Option<([u8; 32], u64)>,
    change_key_idx: usize,
    expiry_height: u32,
) -> (PcztParts<LocalNetwork>, Vec<TxOut>, Vec<PqTxOut>) {
    assert!((1..=5).contains(&n_pq));
    let mut b = Builder::new(
        fx.network,
        BlockHeight::from_u32(NU8_HEIGHT),
        standard_build_config(None),
    );
    if expiry_height > 0 {
        b = b.with_expiry_height(BlockHeight::from_u32(expiry_height));
    }

    let fund_txid = *fx.multi_funding_tx.txid().as_ref();
    let mut legacy_coins = Vec::new();
    if with_legacy_in {
        let coin = fx.multi_funding_tx.transparent_bundle().unwrap().vout[0].clone();
        b.add_transparent_p2pkh_input(fx.secp_pk, OutPoint::new(fund_txid, 0), coin.clone())
            .expect("add legacy input");
        legacy_coins.push(coin);
    }

    let mut pq_coins = Vec::new();
    let fund_pq = fx.multi_funding_tx.pq_parts().unwrap().outputs();
    for i in 0..n_pq {
        let coin = fund_pq[i];
        // Outpoint index = legacy_vout.len() (1) + i
        b.add_transparent_pq_input_external::<Infallible>(
            &fx.watched[i].public_key,
            OutPoint::new(fund_txid, (1 + i) as u32),
            coin,
        )
        .expect("add pq external input");
        pq_coins.push(coin);
    }

    let mut paid: u64 = 0;
    if let Some((addr, val)) = legacy_pay {
        b.add_transparent_output(&addr, Zatoshis::from_u64(val).unwrap())
            .expect("add legacy output");
        paid += val;
    }
    if let Some((commit, val)) = pq_pay {
        b.add_transparent_pq_output::<Infallible>(
            ParameterSet::Bonsai,
            &commit,
            Zatoshis::from_u64(val).unwrap(),
        )
        .expect("add pq payment output");
        paid += val;
    }

    // Reserve change output so fee accounts for it
    let total_in: u64 = legacy_coins
        .iter()
        .map(|c| c.value().into_u64())
        .chain(pq_coins.iter().map(|c| c.value().into_u64()))
        .sum();
    let rule = zip317::FeeRule::standard();
    #[allow(deprecated)]
    let prelim_fee = b.get_fee(&rule).expect("prelim fee").into_u64();
    // Adding 1 PQ output adds at most 1 logical action (5000 zats); compute exact fee by probing
    let change_commit = fx.watched[change_key_idx].commitment;
    // Build with exact fee:
    let mut b_probe = Builder::new(
        fx.network,
        BlockHeight::from_u32(NU8_HEIGHT),
        standard_build_config(None),
    );
    if expiry_height > 0 {
        b_probe = b_probe.with_expiry_height(BlockHeight::from_u32(expiry_height));
    }
    if with_legacy_in {
        b_probe
            .add_transparent_p2pkh_input(
                fx.secp_pk,
                OutPoint::new(fund_txid, 0),
                legacy_coins[0].clone(),
            )
            .unwrap();
    }
    for (i, &coin) in pq_coins.iter().enumerate() {
        b_probe
            .add_transparent_pq_input_external::<Infallible>(
                &fx.watched[i].public_key,
                OutPoint::new(fund_txid, (1 + i) as u32),
                coin,
            )
            .unwrap();
    }
    if let Some((addr, val)) = legacy_pay {
        b_probe
            .add_transparent_output(&addr, Zatoshis::from_u64(val).unwrap())
            .unwrap();
    }
    if let Some((commit, val)) = pq_pay {
        b_probe
            .add_transparent_pq_output::<Infallible>(
                ParameterSet::Bonsai,
                &commit,
                Zatoshis::from_u64(val).unwrap(),
            )
            .unwrap();
    }
    let dummy_change = total_in.saturating_sub(paid + prelim_fee).max(1);
    b_probe
        .add_transparent_pq_output::<Infallible>(
            ParameterSet::Bonsai,
            &change_commit,
            Zatoshis::from_u64(dummy_change).unwrap(),
        )
        .unwrap();
    #[allow(deprecated)]
    let exact_fee = b_probe.get_fee(&rule).expect("exact fee").into_u64();

    let change_val = total_in
        .checked_sub(paid + exact_fee)
        .expect("sufficient funds for change");
    b.add_transparent_pq_output::<Infallible>(
        ParameterSet::Bonsai,
        &change_commit,
        Zatoshis::from_u64(change_val).unwrap(),
    )
    .expect("add change output");

    let mut parts = b
        .build_for_pczt(StdRng::seed_from_u64(1), &rule)
        .expect("build_for_pczt")
        .pczt_parts;

    // Label PQ inputs and the change output (always the last PQ output)
    let pq = parts.pq_transparent.as_mut().expect("pq bundle");
    for (i, inp) in pq.inputs_mut().iter_mut().enumerate() {
        inp.set_key_origin(fx.watched[i].origin.clone());
    }
    if let Some(last_out) = pq.outputs_mut().last_mut() {
        last_out.set_key_origin(fx.watched[change_key_idx].origin.clone());
    }

    (parts, legacy_coins, pq_coins)
}

/// Helper to construct a parsed `PqInput` from components.
#[allow(clippy::too_many_arguments)]
pub fn parse_pq_input(
    prevout_txid: [u8; 32],
    prevout_index: u32,
    sequence: Option<u32>,
    value: u64,
    body: Vec<u8>,
    key_origin: Option<KeyOrigin>,
    signature: Option<Vec<u8>>,
    script_sig: Option<Vec<u8>>,
) -> Result<PqInput, zcash_primitives::transaction::pq::pczt::ParseError> {
    let commitment = crate::oracle::script_commitment(&body);
    PqInput::parse(
        prevout_txid,
        prevout_index,
        sequence,
        value,
        PQ_FORMAT_0,
        ParameterSet::Bonsai.scheme(),
        commitment,
        body,
        key_origin,
        signature,
        script_sig,
        BTreeMap::new(),
    )
}

/// Helper to construct a parsed `PqOutput` from components.
pub fn parse_pq_output(
    value: u64,
    commitment: [u8; 32],
    key_origin: Option<KeyOrigin>,
) -> Result<PqOutput, zcash_primitives::transaction::pq::pczt::ParseError> {
    PqOutput::parse(
        value,
        PQ_FORMAT_0,
        ParameterSet::Bonsai.scheme(),
        commitment,
        key_origin,
        BTreeMap::new(),
    )
}

/// Rebuilds a `PqInput` replacing selected fields (going through `PqInput::parse`).
#[allow(clippy::too_many_arguments)]
pub fn clone_input_with(
    inp: &PqInput,
    prevout_txid: Option<[u8; 32]>,
    prevout_index: Option<u32>,
    sequence: Option<Option<u32>>,
    value: Option<u64>,
    body: Option<Vec<u8>>,
    key_origin: Option<Option<KeyOrigin>>,
    signature: Option<Option<Vec<u8>>>,
    script_sig: Option<Option<Vec<u8>>>,
) -> Result<PqInput, zcash_primitives::transaction::pq::pczt::ParseError> {
    let body_bytes = body.unwrap_or_else(|| inp.body().to_vec());
    let commitment = crate::oracle::script_commitment(&body_bytes);
    PqInput::parse(
        prevout_txid.unwrap_or(*inp.prevout_txid().as_ref()),
        prevout_index.unwrap_or(inp.prevout_index()),
        sequence.unwrap_or(inp.sequence()),
        value.unwrap_or(inp.coin().value().into_u64()),
        inp.coin().format(),
        inp.coin().scheme(),
        commitment,
        body_bytes,
        key_origin.unwrap_or_else(|| inp.key_origin().cloned()),
        signature.unwrap_or_else(|| inp.signature().map(<[u8]>::to_vec)),
        script_sig.unwrap_or_else(|| inp.script_sig().map(|s| s.0.0.clone())),
        inp.proprietary().clone(),
    )
}

/// Clones a `transparent::pczt::Bundle` via its public accessors and parsers.
pub fn clone_transparent_pczt_bundle(b: &transparent::pczt::Bundle) -> transparent::pczt::Bundle {
    let inputs = b
        .inputs()
        .iter()
        .map(|i| {
            let derivs = i
                .bip32_derivation()
                .iter()
                .map(|(&k, v)| {
                    (
                        k,
                        transparent::pczt::Bip32Derivation::parse(
                            *v.seed_fingerprint(),
                            v.derivation_path().iter().map(|c| u32::from(*c)).collect(),
                        )
                        .expect("valid bip32 derivation"),
                    )
                })
                .collect();
            transparent::pczt::Input::parse(
                *i.prevout_txid().as_ref(),
                *i.prevout_index(),
                *i.sequence(),
                *i.required_time_lock_time(),
                *i.required_height_lock_time(),
                i.script_sig().as_ref().map(|s| Script::from(s).0.0),
                i.value().into_u64(),
                Script::from(i.script_pubkey()).0.0,
                i.redeem_script().as_ref().map(|s| Script::from(s).0.0),
                i.partial_signatures().clone(),
                i.sighash_type().encode(),
                derivs,
                i.ripemd160_preimages().clone(),
                i.sha256_preimages().clone(),
                i.hash160_preimages().clone(),
                i.hash256_preimages().clone(),
                i.proprietary().clone(),
            )
            .expect("valid transparent pczt input")
        })
        .collect();
    let outputs = b
        .outputs()
        .iter()
        .map(|o| {
            let derivs = o
                .bip32_derivation()
                .iter()
                .map(|(&k, v)| {
                    (
                        k,
                        transparent::pczt::Bip32Derivation::parse(
                            *v.seed_fingerprint(),
                            v.derivation_path().iter().map(|c| u32::from(*c)).collect(),
                        )
                        .expect("valid bip32 derivation"),
                    )
                })
                .collect();
            transparent::pczt::Output::parse(
                o.value().into_u64(),
                Script::from(o.script_pubkey()).0.0,
                o.redeem_script().as_ref().map(|s| Script::from(s).0.0),
                derivs,
                o.user_address().clone(),
                o.proprietary().clone(),
            )
            .expect("valid transparent pczt output")
        })
        .collect();
    transparent::pczt::Bundle::parse(inputs, outputs).expect("valid transparent pczt bundle")
}

/// Clones a transparent+PQ `PcztParts<LocalNetwork>`.
pub fn clone_parts(parts: &PcztParts<LocalNetwork>) -> PcztParts<LocalNetwork> {
    assert!(
        parts.sapling.is_none() && parts.orchard.is_none() && parts.ironwood.is_none(),
        "clone_parts only clones transparent+PQ PcztParts"
    );
    PcztParts {
        params: parts.params,
        version: parts.version,
        consensus_branch_id: parts.consensus_branch_id,
        lock_time: parts.lock_time,
        expiry_height: parts.expiry_height,
        transparent: parts.transparent.as_ref().map(clone_transparent_pczt_bundle),
        sapling: None,
        orchard: None,
        ironwood: None,
        pq_transparent: parts.pq_transparent.clone(),
    }
}

/// Re-encodes a `pczt::v3::Pczt` envelope after replacing its PQ inputs and/or outputs.
pub fn host_rebuild_v3_pczt(
    fx: &Fixtures,
    base: &pczt::v3::Pczt,
    new_pq_inputs: Vec<PqInput>,
    new_pq_outputs: Vec<PqOutput>,
    override_expiry: Option<BlockHeight>,
) -> Result<Vec<u8>, pczt::v3::Error> {
    let edited = PqBundle::parse(new_pq_inputs, new_pq_outputs).map_err(pczt::v3::Error::InvalidPq)?;
    let pczt = pczt::v3::Pczt::from_parts(
        PcztParts {
            params: fx.network,
            version: TxVersion::V7,
            consensus_branch_id: BranchId::Nu8,
            lock_time: 0,
            expiry_height: override_expiry.unwrap_or_else(|| base.expiry_height()),
            transparent: None,
            sapling: None,
            orchard: None,
            ironwood: None,
            pq_transparent: Some(edited),
        },
        BlockHeight::from_u32(NU8_HEIGHT),
    )?;
    Ok(pczt.serialize())
}

// =============================================================================
// Main-API compatibility (2026-12-10 replay on Common main b8d7b60e1, wallet main 3277adfc)
// =============================================================================

/// Call-shape shims for the campaign's Common #828 head (`675518a5f`) and wallet#465.
///
/// Main merged a smaller #828: `Bundle::prepare_signing(tx)` checks the effects, the v7
/// transaction rules (including `DuplicatePrevout`, `FeePositive` and `Unbalanced`) and the
/// transparent delta, then asks for every unsigned input. It has no key-origin resolver, no
/// `KeyOriginMismatch` / `ForgedChange`, and no `SignerReview`. Wallet main replaced
/// `Pczt::checked_bonsai_signer` with `Pczt::sign_bonsai`. These shims keep the old call
/// sites compiling. The resolver argument is accepted and ignored: the origin checks it fed
/// are gone from main and are not re-implemented here.
pub mod compat {
    use pczt::v3::{BonsaiSigningError, Pczt};
    use transparent::{pq::ParameterSet, sighash::TransparentAuthorizingContext};
    use zcash_primitives::transaction::{
        Authorization, Transaction, TransactionData,
        builder::PqSigningRequest,
        pq::pczt::{Bundle as PqBundle, KeyOrigin, PreparedSigner, SignerError},
    };
    use zcash_protocol::consensus::NetworkType;

    /// `Bundle::checked_signer(tx, network, resolver)` mapped to main's `prepare_signing(tx)`.
    pub trait CheckedSignerCompat {
        fn checked_signer<A, E>(
            &mut self,
            tx: &TransactionData<A>,
            network: NetworkType,
            public_key: impl FnMut(&KeyOrigin, ParameterSet) -> Result<Option<Vec<u8>>, E>,
        ) -> Result<PreparedSigner<'_>, SignerError<E>>
        where
            A: Authorization,
            A::TransparentAuth: TransparentAuthorizingContext;
    }

    impl CheckedSignerCompat for PqBundle {
        fn checked_signer<A, E>(
            &mut self,
            tx: &TransactionData<A>,
            _network: NetworkType,
            _public_key: impl FnMut(&KeyOrigin, ParameterSet) -> Result<Option<Vec<u8>>, E>,
        ) -> Result<PreparedSigner<'_>, SignerError<E>>
        where
            A: Authorization,
            A::TransparentAuth: TransparentAuthorizingContext,
        {
            self.prepare_signing(tx)
        }
    }

    /// What `set_key_origin` returned: `()` on main, `Result` once common#852 makes the
    /// Updater refuse an origin at or above 2^31. Lets one harness source replay both.
    pub trait SetOriginOutcome {
        fn refused(&self) -> bool;
    }

    impl SetOriginOutcome for () {
        fn refused(&self) -> bool {
            false
        }
    }

    impl<E> SetOriginOutcome for Result<(), E> {
        fn refused(&self) -> bool {
            self.is_err()
        }
    }

    /// The old wallet `CheckedBonsaiSigner`: funding is checked up front, signing runs
    /// main's `Pczt::sign_bonsai`.
    pub struct CompatBonsaiSigner<'a> {
        pczt: &'a mut Pczt,
        funding: &'a [Transaction],
    }

    impl CompatBonsaiSigner<'_> {
        pub fn sign<E>(
            self,
            sign: impl FnMut(&PqSigningRequest) -> Result<Option<Vec<u8>>, E>,
        ) -> Result<(), SignerError<E>> {
            match self.pczt.sign_bonsai(self.funding, sign) {
                Ok(()) => Ok(()),
                Err(BonsaiSigningError::Signing(e)) => Err(e),
                Err(BonsaiSigningError::Proposal(e)) => {
                    panic!("compat: sign_bonsai refused the proposal after funding passed: {e:?}")
                }
            }
        }
    }

    /// `Pczt::checked_bonsai_signer(funding, resolver)` mapped to main's `sign_bonsai`.
    pub trait CheckedBonsaiCompat {
        fn checked_bonsai_signer<'a, E>(
            &'a mut self,
            funding: &'a [Transaction],
            public_key: impl FnMut(&KeyOrigin, ParameterSet) -> Result<Option<Vec<u8>>, E>,
        ) -> Result<CompatBonsaiSigner<'a>, BonsaiSigningError<E>>;
    }

    impl CheckedBonsaiCompat for Pczt {
        fn checked_bonsai_signer<'a, E>(
            &'a mut self,
            funding: &'a [Transaction],
            _public_key: impl FnMut(&KeyOrigin, ParameterSet) -> Result<Option<Vec<u8>>, E>,
        ) -> Result<CompatBonsaiSigner<'a>, BonsaiSigningError<E>> {
            self.verify_spent_coins(funding)
                .map_err(BonsaiSigningError::Proposal)?;
            Ok(CompatBonsaiSigner {
                pczt: self,
                funding,
            })
        }
    }
}
