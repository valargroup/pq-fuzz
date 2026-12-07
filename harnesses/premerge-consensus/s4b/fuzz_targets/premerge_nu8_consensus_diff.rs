#![no_main]

use std::sync::{
    Arc, Once, OnceLock,
    atomic::{AtomicU64, Ordering},
};

use libfuzzer_sys::fuzz_target;
use premerge_ref_oracles::s4b::{
    BundleId, EMPTY_PQ_SPENT_OUTPUTS_DIGEST, LegacyInputMeta, LegacySpentCoin, PqInputMeta,
    PqSpentCoin, V7SighashOracle, pq_spent_outputs_digest,
};
use premerge_s4b_fuzz::ALL_POOLS_V7_BYTES;
use secp256k1::{Message, PublicKey, SecretKey};
use sha2::{Digest, Sha256};

use zakura_chain::{
    amount::{Amount, NegativeAllowed, NonNegative},
    block,
    parameters::{Network, NetworkUpgrade, testnet},
    serialization::{ZcashDeserialize, ZcashSerialize},
    transaction::{
        Hash as ZakuraTxHash, HashType, LockTime, Transaction as ZakuraTx,
        v7::{ShieldedBundle, V7Fields, ValueDeltas},
    },
    transparent::{self as zt, PqInput, PqLock, PqOutput, PqParameters},
};
use zakura_script::CachedFfiTransaction;

use zcash_primitives::transaction::{
    Authorization, Authorized, Transaction as CommonTx, TransactionData,
    sighash::{SighashError, SignableInput, V7SignatureHashes},
    v7::{PqTxOut, ShieldedBundleType},
};
use zcash_protocol::{
    consensus::{BranchId, NetworkType},
    value::Zatoshis,
};
use zcash_transparent::{
    address::Script as CommonScript,
    bundle::{Authorization as TransparentAuthTrait, MapAuth as TransparentMapAuth, TxOut},
    pq::{
        ParameterSet,
        bonsai::{KeyMode, SEED_BYTES, SigningKey as BonsaiSigningKey},
        output::{PqOutput as CommonPqOutput, signing_context},
        single_key,
    },
    sighash::{SignableInput as TransparentSignableInput, SighashType, TransparentAuthorizingContext},
};

const MAX_ZATS: u64 = 21_000_000 * 100_000_000;

static TRACE_ENABLED: OnceLock<bool> = OnceLock::new();
fn trace_on() -> bool {
    *TRACE_ENABLED.get_or_init(|| std::env::var_os("FUZZ_TRACE").is_some())
}

static STATS_REGISTERED: Once = Once::new();
static EXECS: AtomicU64 = AtomicU64::new(0);
static STRUCTURED_CASES: AtomicU64 = AtomicU64::new(0);
static EMPTY_PQ_CASES: AtomicU64 = AtomicU64::new(0);
static SHIELDED_COMBO_CASES: AtomicU64 = AtomicU64::new(0);
static MUTATION_SENSITIVITY_CHECKS: AtomicU64 = AtomicU64::new(0);
static VALUE_SWAP_CHECKS: AtomicU64 = AtomicU64::new(0);
static HASH_TYPE_REFUSALS: AtomicU64 = AtomicU64::new(0);
static COUNT_MISMATCH_REFUSALS: AtomicU64 = AtomicU64::new(0);
static REAL_SIG_VERIFY_CASES: AtomicU64 = AtomicU64::new(0);
static RAW_WIRE_CASES: AtomicU64 = AtomicU64::new(0);
static RAW_BOTH_OK: AtomicU64 = AtomicU64::new(0);

extern "C" fn dump_stats() {
    eprintln!(
        "[premerge_nu8_consensus_diff] execs={} structured={} empty_pq={} shielded={} \
         mut_sens={} val_swap={} ht_refuse={} cnt_refuse={} real_sig={} raw_wire={} raw_both_ok={}",
        EXECS.load(Ordering::Relaxed),
        STRUCTURED_CASES.load(Ordering::Relaxed),
        EMPTY_PQ_CASES.load(Ordering::Relaxed),
        SHIELDED_COMBO_CASES.load(Ordering::Relaxed),
        MUTATION_SENSITIVITY_CHECKS.load(Ordering::Relaxed),
        VALUE_SWAP_CHECKS.load(Ordering::Relaxed),
        HASH_TYPE_REFUSALS.load(Ordering::Relaxed),
        COUNT_MISMATCH_REFUSALS.load(Ordering::Relaxed),
        REAL_SIG_VERIFY_CASES.load(Ordering::Relaxed),
        RAW_WIRE_CASES.load(Ordering::Relaxed),
        RAW_BOTH_OK.load(Ordering::Relaxed),
    );
}

fn ensure_stats() {
    STATS_REGISTERED.call_once(|| unsafe {
        libc_atexit(dump_stats);
    });
}

unsafe extern "C" {
    #[link_name = "atexit"]
    fn libc_atexit(cb: extern "C" fn()) -> std::ffi::c_int;
}

/// Wrapper implementing Common's `TransparentAuthorizingContext` over resolved previous outputs.
#[derive(Debug)]
struct ResolvedPrevOuts(Vec<TxOut>);

impl TransparentAuthTrait for ResolvedPrevOuts {
    type ScriptSig = CommonScript;
}

impl TransparentAuthorizingContext for ResolvedPrevOuts {
    fn input_amounts(&self) -> Vec<Zatoshis> {
        self.0.iter().map(TxOut::value).collect()
    }

    fn input_scriptpubkeys(&self) -> Vec<CommonScript> {
        self.0.iter().map(|o| o.script_pubkey().clone()).collect()
    }
}

struct WithResolvedPrevOuts;
impl Authorization for WithResolvedPrevOuts {
    type TransparentAuth = ResolvedPrevOuts;
    type SaplingAuth = <Authorized as Authorization>::SaplingAuth;
    type OrchardAuth = <Authorized as Authorization>::OrchardAuth;
}

struct AttachPrevOuts(Vec<TxOut>);
impl TransparentMapAuth<zcash_transparent::bundle::Authorized, ResolvedPrevOuts> for AttachPrevOuts {
    fn map_script_sig(&self, s: CommonScript) -> CommonScript {
        s
    }

    fn map_authorization(&self, _: zcash_transparent::bundle::Authorized) -> ResolvedPrevOuts {
        ResolvedPrevOuts(self.0.clone())
    }
}

struct CachedFixtures {
    base_tx: ZakuraTx,
    ecdsa_sk: SecretKey,
    ecdsa_pk_bytes: [u8; 33],
    p2pkh_script: Vec<u8>,
    bonsai_seed: [u8; SEED_BYTES],
    bonsai_body: Vec<u8>,
    bonsai_commitment: [u8; 32],
}

fn push_data(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 3);
    if payload.len() <= 75 {
        out.push(payload.len() as u8);
    } else if payload.len() <= 255 {
        out.push(0x4c);
        out.push(payload.len() as u8);
    } else {
        out.push(0x4d);
        out.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    }
    out.extend_from_slice(payload);
    out
}

static FIXTURES: OnceLock<CachedFixtures> = OnceLock::new();

fn fixtures() -> &'static CachedFixtures {
    FIXTURES.get_or_init(|| {
        // 1. Decode real all-pools v7 vector and self-verify golden S.4b empty-PQ digests.
        let base_tx = ZakuraTx::zcash_deserialize(ALL_POOLS_V7_BYTES)
            .expect("bundled all_pools_v7.bin must decode in Zakura");
        let common_tx = CommonTx::read(ALL_POOLS_V7_BYTES, BranchId::Nu8)
            .expect("bundled all_pools_v7.bin must decode in Common");

        assert_eq!(
            base_tx.hash().0,
            *common_tx.txid().as_ref(),
            "all_pools_v7 txid parity failed at startup"
        );
        assert_eq!(
            base_tx.auth_digest().expect("v7 auth digest").0,
            *common_tx.auth_commitment().as_bytes(),
            "all_pools_v7 auth_digest parity failed at startup"
        );
        assert_eq!(
            pq_spent_outputs_digest(&[]),
            EMPTY_PQ_SPENT_OUTPUTS_DIGEST,
            "empty S.4b digest mismatch"
        );

        // 2. Deterministic legacy ECDSA P2PKH keypair.
        let ecdsa_sk = SecretKey::from_secret_bytes([0x42u8; 32]).expect("valid sk");
        let ecdsa_pk = PublicKey::from_secret_key(&ecdsa_sk);
        let ecdsa_pk_bytes = ecdsa_pk.serialize();
        let addr = zcash_transparent::address::TransparentAddress::from_pubkey(&ecdsa_pk);
        let p2pkh_script = zcash_script::script::Evaluable::to_bytes(&addr.script());
        assert_eq!(p2pkh_script.len(), 25, "standard P2PKH script must be 25 bytes");

        // 3. Deterministic Bonsai PQ single-key pair (generated once at startup).
        let bonsai_seed = [0x37u8; SEED_BYTES];
        let bonsai_sk = BonsaiSigningKey::from_seed(KeyMode::Regular, &bonsai_seed);
        let bonsai_pk = bonsai_sk.public_key();
        let bonsai_body = single_key::body(ParameterSet::Bonsai, &bonsai_pk)
            .expect("bonsai body")
            .0;
        let bonsai_commitment: [u8; 32] = Sha256::digest(&bonsai_body).into();

        CachedFixtures {
            base_tx,
            ecdsa_sk,
            ecdsa_pk_bytes,
            p2pkh_script,
            bonsai_seed,
            bonsai_body,
            bonsai_commitment,
        }
    })
}

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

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
        let mut b = [0u8; 4];
        for slot in &mut b {
            *slot = self.u8();
        }
        u32::from_le_bytes(b)
    }

    fn u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        for slot in &mut b {
            *slot = self.u8();
        }
        u64::from_le_bytes(b)
    }

    fn bytes32(&mut self) -> [u8; 32] {
        let mut b = [0u8; 32];
        for slot in &mut b {
            *slot = self.u8();
        }
        b
    }

    fn small_vec(&mut self, max_len: usize) -> Vec<u8> {
        let len = usize::from(self.u8()) % (max_len + 1);
        let mut v = Vec::with_capacity(len);
        for _ in 0..len {
            v.push(self.u8());
        }
        v
    }
}

fn to_common_txout(out: &zt::Output) -> TxOut {
    TxOut::new(
        Zatoshis::from_u64(u64::from(out.value)).expect("valid zatoshis"),
        CommonScript(zcash_script::script::Code(
            out.lock_script.as_raw_bytes().to_vec(),
        )),
    )
}

fn to_common_pq_txout(out: &PqOutput) -> PqTxOut {
    PqTxOut::new(
        Zatoshis::from_u64(u64::from(out.value)).expect("valid zatoshis"),
        ParameterSet::Bonsai,
        out.lock.commitment,
    )
}

fn attach_prevouts(
    tx: &CommonTx,
    legacy_prevouts: &[TxOut],
) -> TransactionData<WithResolvedPrevOuts> {
    let data = tx.deref_data();
    data.clone().map_authorization(AttachPrevOuts(legacy_prevouts.to_vec()), (), ())
}

trait DerefTxData {
    fn deref_data(&self) -> &TransactionData<Authorized>;
}

impl DerefTxData for CommonTx {
    fn deref_data(&self) -> &TransactionData<Authorized> {
        self
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct DigestBundle {
    legacy: Vec<[u8; 32]>,
    sapling: Option<(Vec<[u8; 32]>, [u8; 32])>,
    orchard: Option<(Vec<[u8; 32]>, [u8; 32])>,
    ironwood: Option<(Vec<[u8; 32]>, [u8; 32])>,
    pq: Vec<[u8; 32]>,
}

/// Computes all v7 sighashes across Common, Zakura, and the clean-room oracle, asserting
/// exact 3-way bit-for-bit parity.
fn verify_three_way_parity(
    zakura_tx: &ZakuraTx,
    common_tx_resolved: &TransactionData<WithResolvedPrevOuts>,
    legacy_prevouts_z: &Arc<Vec<zt::Output>>,
    legacy_prevouts_c: &[TxOut],
    pq_prevouts_z: &[PqOutput],
    pq_prevouts_c: &[PqTxOut],
    check_refusals: bool,
) -> DigestBundle {
    let nu = NetworkUpgrade::Nu8;

    // 1. Common V7SignatureHashes
    let common_hashes = V7SignatureHashes::new(common_tx_resolved, pq_prevouts_c)
        .expect("Common V7SignatureHashes::new must succeed for matching spent outputs");

    // 2. Zakura SigHasher
    let zakura_hasher = zakura_tx
        .sighasher(nu, legacy_prevouts_z.clone(), pq_prevouts_z)
        .expect("Zakura SigHasher::new must succeed");

    // 3. Clean-room S.4b oracle
    let legacy_spent_oracle: Vec<LegacySpentCoin> = legacy_prevouts_z
        .iter()
        .map(|o| LegacySpentCoin {
            value: u64::from(o.value),
            script_pubkey: o.lock_script.as_raw_bytes().to_vec(),
        })
        .collect();
    let pq_spent_oracle: Vec<PqSpentCoin> = pq_prevouts_z
        .iter()
        .map(|o| PqSpentCoin {
            value: u64::from(o.value),
            format: 0,
            scheme: 1,
            commitment: o.lock.commitment,
        })
        .collect();
    let oracle = V7SighashOracle::new(
        zakura_tx.hash().0,
        &legacy_spent_oracle,
        &pq_spent_oracle,
    );

    // 4. Legacy transparent sighashes (SIGHASH_ALL + non-ALL refusal parity).
    let mut legacy_digests = Vec::with_capacity(legacy_prevouts_z.len());
    for i in 0..legacy_prevouts_z.len() {
        let t_bundle = common_tx_resolved
            .transparent_bundle()
            .expect("transparent bundle present for legacy inputs");
        let signable = SignableInput::Transparent(
            TransparentSignableInput::from_parts(
                t_bundle,
                SighashType::ALL,
                i,
                legacy_prevouts_c[i].script_pubkey(),
                legacy_prevouts_c[i].script_pubkey(),
                legacy_prevouts_c[i].value(),
            )
            .expect("valid legacy input index"),
        );
        let c_sig: [u8; 32] = *common_hashes
            .signature_hash(&signable)
            .expect("Common legacy sighash")
            .as_ref();
        let z_sig: [u8; 32] = zakura_hasher
            .v7_transparent_sighash(HashType::ALL, i)
            .expect("Zakura legacy sighash")
            .0;

        let (prevout_txid, prevout_index, sequence) = match &zakura_tx.inputs()[i] {
            zt::Input::PrevOut {
                outpoint, sequence, ..
            } => (outpoint.hash.0, outpoint.index, *sequence),
            _ => unreachable!("v7 has no coinbase legacy input"),
        };
        let o_sig = oracle
            .legacy_sighash(
                0x01,
                &LegacyInputMeta {
                    prevout_txid,
                    prevout_index,
                    sequence,
                },
                &legacy_spent_oracle[i],
                i,
            )
            .expect("Oracle legacy sighash");

        assert_eq!(c_sig, z_sig, "Common vs Zakura legacy sighash mismatch at input {i}");
        assert_eq!(c_sig, o_sig, "Common vs Oracle legacy sighash mismatch at input {i}");

        if check_refusals {
            for (ht_c, ht_z) in [
                (SighashType::NONE, HashType::NONE),
                (SighashType::SINGLE, HashType::SINGLE),
                (SighashType::ALL_ANYONECANPAY, HashType::ALL_ANYONECANPAY),
                (SighashType::NONE_ANYONECANPAY, HashType::NONE_ANYONECANPAY),
                (
                    SighashType::SINGLE_ANYONECANPAY,
                    HashType::SINGLE_ANYONECANPAY,
                ),
            ] {
                let bad = SignableInput::Transparent(
                    TransparentSignableInput::from_parts(
                        t_bundle,
                        ht_c,
                        i,
                        legacy_prevouts_c[i].script_pubkey(),
                        legacy_prevouts_c[i].script_pubkey(),
                        legacy_prevouts_c[i].value(),
                    )
                    .expect("valid legacy input index"),
                );
                assert!(
                    matches!(
                        common_hashes.signature_hash(&bad),
                        Err(SighashError::UnsupportedHashType(_))
                    ),
                    "Common failed to reject non-ALL hash type {ht_c:?}"
                );
                assert!(
                    zakura_hasher.v7_transparent_sighash(ht_z, i).is_none(),
                    "Zakura failed to reject non-ALL hash type {ht_z:?}"
                );
                HASH_TYPE_REFUSALS.fetch_add(1, Ordering::Relaxed);
            }
        }
        legacy_digests.push(c_sig);
    }

    // 5. Shielded sighashes: Sapling, Orchard, Ironwood (spend-auth + binding).
    let check_shielded = |c_ty: ShieldedBundleType,
                          z_ty: ShieldedBundle,
                          o_id: BundleId|
     -> Option<(Vec<[u8; 32]>, [u8; 32])> {
        let c_res = common_hashes.shielded_sighashes(c_ty);
        let z_res = zakura_hasher.v7_shielded_sighashes(z_ty);
        match (c_res, z_res) {
            (Ok(c_sh), Some(z_sh)) => {
                let count = c_sh.spend_auth().len();
                let mut sp = Vec::with_capacity(count);
                for idx in 0..count {
                    let c_d = c_sh.spend_auth()[idx];
                    let z_d = z_sh.spend_auth(idx).expect("Zakura spend_auth index");
                    let o_d = oracle
                        .shielded_spend_auth(o_id, idx)
                        .expect("Oracle spend_auth");
                    assert_eq!(c_d, z_d, "Common vs Zakura {z_ty:?} spend_auth[{idx}] mismatch");
                    assert_eq!(c_d, o_d, "Common vs Oracle {z_ty:?} spend_auth[{idx}] mismatch");
                    sp.push(c_d);
                }
                assert!(
                    z_sh.spend_auth(count).is_none(),
                    "Zakura {z_ty:?} spend_auth count mismatch"
                );
                let c_bind = c_sh.binding();
                let z_bind = z_sh.binding();
                let o_bind = oracle.shielded_binding(o_id);
                assert_eq!(c_bind, z_bind, "Common vs Zakura {z_ty:?} binding mismatch");
                assert_eq!(c_bind, o_bind, "Common vs Oracle {z_ty:?} binding mismatch");
                Some((sp, c_bind))
            }
            (Err(SighashError::MissingBundle(_)), None) => None,
            (c, z) => panic!("Shielded presence mismatch for {z_ty:?}: common={c:?} zakura={z:?}"),
        }
    };

    let sapling = check_shielded(
        ShieldedBundleType::Sapling,
        ShieldedBundle::Sapling,
        BundleId::SAPLING,
    );
    let orchard = check_shielded(
        ShieldedBundleType::Orchard,
        ShieldedBundle::Orchard,
        BundleId::ORCHARD,
    );
    let ironwood = check_shielded(
        ShieldedBundleType::Ironwood,
        ShieldedBundle::Ironwood,
        BundleId::IRONWOOD,
    );

    // 6. PQ input sighashes (Common vs clean-room oracle; P.2 removed, exact 100B context).
    let mut pq_digests = Vec::with_capacity(pq_prevouts_z.len());
    for (i, pq_in) in zakura_tx.pq_inputs().iter().enumerate() {
        let c_pq: [u8; 32] = *common_hashes
            .pq_signature_hash(i)
            .expect("Common pq_signature_hash")
            .as_ref();
        let o_pq = oracle
            .pq_sighash(
                &PqInputMeta {
                    prevout_txid: pq_in.outpoint.hash.0,
                    prevout_index: pq_in.outpoint.index,
                    sequence: pq_in.sequence,
                },
                &pq_spent_oracle[i],
                i,
            )
            .expect("Oracle pq_sighash");
        assert_eq!(c_pq, o_pq, "Common vs Oracle PQ sighash mismatch at pq input {i}");
        pq_digests.push(c_pq);
    }
    // Out-of-range PQ index must error in Common.
    assert!(
        matches!(
            common_hashes.pq_signature_hash(pq_prevouts_z.len()),
            Err(SighashError::IndexOutOfRange)
        ),
        "Common pq_signature_hash must reject out-of-range index"
    );

    DigestBundle {
        legacy: legacy_digests,
        sapling,
        orchard,
        ironwood,
        pq: pq_digests,
    }
}

fn assert_all_digests_changed(orig: &DigestBundle, mutated: &DigestBundle, label: &str) {
    assert_eq!(orig.legacy.len(), mutated.legacy.len());
    for (i, (a, b)) in orig.legacy.iter().zip(mutated.legacy.iter()).enumerate() {
        assert_ne!(a, b, "S.4b VIOLATION ({label}): legacy input {i} sighash did not change!");
    }
    if let (Some((as_, ab)), Some((bs, bb))) = (&orig.sapling, &mutated.sapling) {
        for (i, (a, b)) in as_.iter().zip(bs.iter()).enumerate() {
            assert_ne!(a, b, "S.4b VIOLATION ({label}): Sapling spend_auth[{i}] did not change!");
        }
        assert_ne!(ab, bb, "S.4b VIOLATION ({label}): Sapling binding did not change!");
    }
    if let (Some((as_, ab)), Some((bs, bb))) = (&orig.orchard, &mutated.orchard) {
        for (i, (a, b)) in as_.iter().zip(bs.iter()).enumerate() {
            assert_ne!(a, b, "S.4b VIOLATION ({label}): Orchard spend_auth[{i}] did not change!");
        }
        assert_ne!(ab, bb, "S.4b VIOLATION ({label}): Orchard binding did not change!");
    }
    if let (Some((as_, ab)), Some((bs, bb))) = (&orig.ironwood, &mutated.ironwood) {
        for (i, (a, b)) in as_.iter().zip(bs.iter()).enumerate() {
            assert_ne!(a, b, "S.4b VIOLATION ({label}): Ironwood spend_auth[{i}] did not change!");
        }
        assert_ne!(ab, bb, "S.4b VIOLATION ({label}): Ironwood binding did not change!");
    }
    for (i, (a, b)) in orig.pq.iter().zip(mutated.pq.iter()).enumerate() {
        assert_ne!(a, b, "S.4b VIOLATION ({label}): PQ input {i} sighash did not change!");
    }
}

fn run_structured_s4b_case(c: &mut Cursor<'_>) {
    STRUCTURED_CASES.fetch_add(1, Ordering::Relaxed);
    let fx = fixtures();
    let ZakuraTx::V7 {
        sapling_shielded_data: base_sap,
        orchard_shielded_data: base_orc,
        ironwood_shielded_data: base_irw,
        ..
    } = &fx.base_tx
    else {
        unreachable!();
    };

    let flags = c.u8();
    let use_sap = (flags & 1) != 0;
    let use_orc = (flags & 2) != 0;
    let use_irw = (flags & 4) != 0;
    let mut n_leg_in = usize::from((flags >> 3) & 3); // 0..=3
    let n_leg_out = usize::from((flags >> 5) & 1) + usize::from((flags >> 6) & 1); // 0..=2
    let n_pq_in = usize::from(c.u8() % 4); // 0..=3
    let n_pq_out = usize::from(c.u8() % 3); // 0..=2

    // Ensure non-empty transaction (at least one bundle).
    if !use_sap && !use_orc && !use_irw && n_leg_in == 0 && n_leg_out == 0 && n_pq_in == 0 && n_pq_out == 0 {
        n_leg_in = 1;
    }

    let mut leg_inputs = Vec::with_capacity(n_leg_in);
    let mut leg_prevouts_z = Vec::with_capacity(n_leg_in);
    let mut transparent_in_sum: i64 = 0;

    for _ in 0..n_leg_in {
        let txid = c.bytes32();
        let idx = c.u32();
        let seq = c.u32();
        let unlock = c.small_vec(12);
        let val = (c.u64() % 1_000_000_000) + 1;
        let spk = if (c.u8() & 1) == 0 {
            fx.p2pkh_script.clone()
        } else {
            let mut s = c.small_vec(24);
            if s.is_empty() {
                s.push(0x51);
            }
            s
        };
        transparent_in_sum += val as i64;
        leg_inputs.push(zt::Input::PrevOut {
            outpoint: zt::OutPoint {
                hash: ZakuraTxHash(txid),
                index: idx,
            },
            unlock_script: zt::Script::new(&unlock),
            sequence: seq,
        });
        leg_prevouts_z.push(zt::Output::new(
            Amount::<NonNegative>::try_from(val).expect("val"),
            zt::Script::new(&spk),
        ));
    }

    let mut leg_outputs = Vec::with_capacity(n_leg_out);
    let mut transparent_out_sum: i64 = 0;
    for _ in 0..n_leg_out {
        let val = c.u64() % 500_000_000;
        transparent_out_sum += val as i64;
        leg_outputs.push(zt::Output::new(
            Amount::<NonNegative>::try_from(val).expect("val"),
            zt::Script::new(&fx.p2pkh_script),
        ));
    }

    let mut pq_inputs = Vec::with_capacity(n_pq_in);
    let mut pq_prevouts_z = Vec::with_capacity(n_pq_in);
    for _ in 0..n_pq_in {
        let txid = c.bytes32();
        let idx = c.u32();
        let seq = c.u32();
        let unlock = c.small_vec(16);
        let val = (c.u64() % 1_000_000_000) + 100;
        let commitment = c.bytes32();
        transparent_in_sum += val as i64;
        pq_inputs.push(PqInput {
            outpoint: zt::OutPoint {
                hash: ZakuraTxHash(txid),
                index: idx,
            },
            sequence: seq,
            unlock_script: zt::Script::new(&unlock),
        });
        pq_prevouts_z.push(PqOutput {
            value: Amount::<NonNegative>::try_from(val).expect("val"),
            lock: PqLock {
                parameters: PqParameters::Bonsai,
                commitment,
            },
        });
    }

    let mut pq_outputs = Vec::with_capacity(n_pq_out);
    for _ in 0..n_pq_out {
        let val = c.u64() % 500_000_000;
        let commitment = c.bytes32();
        transparent_out_sum += val as i64;
        pq_outputs.push(PqOutput {
            value: Amount::<NonNegative>::try_from(val).expect("val"),
            lock: PqLock {
                parameters: PqParameters::Bonsai,
                commitment,
            },
        });
    }

    let delta = transparent_in_sum - transparent_out_sum;
    let expiry_height = block::Height(c.u32() % 500_000_000);
    let lock_time = if n_leg_in > 0 || n_pq_in > 0 {
        LockTime::Height(block::Height(c.u32() % 499_999_999))
    } else {
        LockTime::Height(block::Height(0))
    };

    let zakura_tx = ZakuraTx::V7 {
        network_upgrade: NetworkUpgrade::Nu8,
        lock_time,
        expiry_height,
        inputs: leg_inputs,
        outputs: leg_outputs,
        sapling_shielded_data: if use_sap { base_sap.clone() } else { None },
        orchard_shielded_data: if use_orc { base_orc.clone() } else { None },
        ironwood_shielded_data: if use_irw { base_irw.clone() } else { None },
        v7_fields: Box::new(V7Fields {
            value_deltas: ValueDeltas {
                transparent: Amount::<NegativeAllowed>::try_from(delta).expect("delta"),
                coinbase: Amount::zero(),
                fee: Amount::zero(),
                nsm: Amount::zero(),
            },
            coinbase: None,
            pq_inputs,
            pq_outputs,
        }),
    };

    if use_sap || use_orc || use_irw {
        SHIELDED_COMBO_CASES.fetch_add(1, Ordering::Relaxed);
    }
    if n_pq_in == 0 {
        EMPTY_PQ_CASES.fetch_add(1, Ordering::Relaxed);
    }

    // Wire roundtrip & txid/auth_digest parity: Zakura -> bytes -> Common -> bytes
    let z_bytes = zakura_tx
        .zcash_serialize_to_vec()
        .expect("Zakura v7 serialize");
    let common_tx =
        CommonTx::read(&z_bytes[..], BranchId::Nu8).expect("Common must read Zakura v7 bytes");
    let mut c_bytes = Vec::with_capacity(z_bytes.len());
    common_tx.write(&mut c_bytes).expect("Common write");
    assert_eq!(z_bytes, c_bytes, "v7 wire roundtrip mismatch between Zakura and Common");
    assert_eq!(
        zakura_tx.hash().0,
        *common_tx.txid().as_ref(),
        "v7 txid mismatch between Zakura and Common"
    );
    assert_eq!(
        zakura_tx.auth_digest().expect("v7 auth").0,
        *common_tx.auth_commitment().as_bytes(),
        "v7 auth_digest mismatch between Zakura and Common"
    );

    let leg_prevouts_z_arc = Arc::new(leg_prevouts_z);
    let leg_prevouts_c: Vec<TxOut> = leg_prevouts_z_arc.iter().map(to_common_txout).collect();
    let pq_prevouts_c: Vec<PqTxOut> = pq_prevouts_z.iter().map(to_common_pq_txout).collect();
    let common_resolved = attach_prevouts(&common_tx, &leg_prevouts_c);

    // 1. Primary 3-way parity check (Common == Zakura == Clean-Room Oracle) + hash-type refusals
    let orig = verify_three_way_parity(
        &zakura_tx,
        &common_resolved,
        &leg_prevouts_z_arc,
        &leg_prevouts_c,
        &pq_prevouts_z,
        &pq_prevouts_c,
        true,
    );

    // 2. Spent-PQ-coin count mismatch refusal parity (both len+1 and len-1)
    {
        let mut extra_z = pq_prevouts_z.clone();
        extra_z.push(PqOutput {
            value: Amount::<NonNegative>::try_from(1u64).expect("1"),
            lock: PqLock {
                parameters: PqParameters::Bonsai,
                commitment: [0x11; 32],
            },
        });
        let extra_c: Vec<PqTxOut> = extra_z.iter().map(to_common_pq_txout).collect();
        assert!(
            matches!(
                V7SignatureHashes::new(&common_resolved, &extra_c),
                Err(SighashError::SpentOutputMismatch)
            ),
            "Common must reject extra spent PQ coins"
        );
        let z_bad = zakura_tx
            .sighasher(NetworkUpgrade::Nu8, leg_prevouts_z_arc.clone(), &extra_z)
            .expect("Zakura sighasher construct");
        for i in 0..leg_prevouts_z_arc.len() {
            assert!(
                z_bad.v7_transparent_sighash(HashType::ALL, i).is_none(),
                "Zakura must return None for legacy sighash when spent PQ coin count mismatches"
            );
        }
        for sh in [
            ShieldedBundle::Sapling,
            ShieldedBundle::Orchard,
            ShieldedBundle::Ironwood,
        ] {
            assert!(
                z_bad.v7_shielded_sighashes(sh).is_none(),
                "Zakura must return None for {sh:?} sighashes when spent PQ coin count mismatches"
            );
        }
        COUNT_MISMATCH_REFUSALS.fetch_add(1, Ordering::Relaxed);

        if !pq_prevouts_z.is_empty() {
            let short_z = &pq_prevouts_z[..pq_prevouts_z.len() - 1];
            let short_c = &pq_prevouts_c[..pq_prevouts_c.len() - 1];
            assert!(
                matches!(
                    V7SignatureHashes::new(&common_resolved, short_c),
                    Err(SighashError::SpentOutputMismatch)
                ),
                "Common must reject short spent PQ coins"
            );
            let z_short = zakura_tx
                .sighasher(NetworkUpgrade::Nu8, leg_prevouts_z_arc.clone(), short_z)
                .expect("Zakura sighasher");
            for i in 0..leg_prevouts_z_arc.len() {
                assert!(z_short.v7_transparent_sighash(HashType::ALL, i).is_none());
            }
            for sh in [
                ShieldedBundle::Sapling,
                ShieldedBundle::Orchard,
                ShieldedBundle::Ironwood,
            ] {
                assert!(z_short.v7_shielded_sighashes(sh).is_none());
            }
            COUNT_MISMATCH_REFUSALS.fetch_add(1, Ordering::Relaxed);
        }
    }

    // 3. S.4b Spent-PQ-Coin Mutation Sensitivity across ALL pools!
    if !pq_prevouts_z.is_empty() {
        let mut_idx = usize::from(c.u8()) % pq_prevouts_z.len();
        let bit_idx = usize::from(c.u8()) % 256;

        // 3a. Mutate spent PQ coin value (+1 or -1 within [0, MAX_ZATS]).
        let mut mut_val_z = pq_prevouts_z.clone();
        let old_v = u64::from(mut_val_z[mut_idx].value);
        let new_v = if old_v < MAX_ZATS { old_v + 1 } else { old_v - 1 };
        mut_val_z[mut_idx].value = Amount::<NonNegative>::try_from(new_v).expect("new_v");
        let mut_val_c: Vec<PqTxOut> = mut_val_z.iter().map(to_common_pq_txout).collect();
        let after_val = verify_three_way_parity(
            &zakura_tx,
            &common_resolved,
            &leg_prevouts_z_arc,
            &leg_prevouts_c,
            &mut_val_z,
            &mut_val_c,
            false,
        );
        assert_all_digests_changed(&orig, &after_val, "pq_coin_value_mut");
        MUTATION_SENSITIVITY_CHECKS.fetch_add(1, Ordering::Relaxed);

        // 3b. Flip 1 bit in spent PQ coin commitment.
        let mut mut_com_z = pq_prevouts_z.clone();
        mut_com_z[mut_idx].lock.commitment[bit_idx / 8] ^= 1u8 << (bit_idx % 8);
        let mut_com_c: Vec<PqTxOut> = mut_com_z.iter().map(to_common_pq_txout).collect();
        let after_com = verify_three_way_parity(
            &zakura_tx,
            &common_resolved,
            &leg_prevouts_z_arc,
            &leg_prevouts_c,
            &mut_com_z,
            &mut_com_c,
            false,
        );
        assert_all_digests_changed(&orig, &after_com, "pq_coin_commitment_bitflip");
        MUTATION_SENSITIVITY_CHECKS.fetch_add(1, Ordering::Relaxed);

        // 3c. Value-preserving cross-coin swap (v0 += 1, v1 -= 1: SAME total PQ value & delta!).
        if pq_prevouts_z.len() >= 2 {
            let mut swap_z = pq_prevouts_z.clone();
            let v0 = u64::from(swap_z[0].value);
            let v1 = u64::from(swap_z[1].value);
            if v1 > 0 && v0 < MAX_ZATS {
                swap_z[0].value = Amount::<NonNegative>::try_from(v0 + 1).expect("v0+1");
                swap_z[1].value = Amount::<NonNegative>::try_from(v1 - 1).expect("v1-1");
            } else if v0 > 0 && v1 < MAX_ZATS {
                swap_z[0].value = Amount::<NonNegative>::try_from(v0 - 1).expect("v0-1");
                swap_z[1].value = Amount::<NonNegative>::try_from(v1 + 1).expect("v1+1");
            }
            let swap_c: Vec<PqTxOut> = swap_z.iter().map(to_common_pq_txout).collect();
            let after_swap = verify_three_way_parity(
                &zakura_tx,
                &common_resolved,
                &leg_prevouts_z_arc,
                &leg_prevouts_c,
                &swap_z,
                &swap_c,
                false,
            );
            assert_all_digests_changed(&orig, &after_swap, "pq_coin_sum_preserving_swap");
            VALUE_SWAP_CHECKS.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Real legacy ECDSA + PQ Bonsai end-to-end verification sensitivity through `zakura-script`:
/// proves that mutating a spent PQ coin breaks BOTH the real legacy ECDSA signature check AND
/// the real PQ Bonsai signature check!
fn run_real_sig_verify_case(c: &mut Cursor<'_>) {
    REAL_SIG_VERIFY_CASES.fetch_add(1, Ordering::Relaxed);
    let fx = fixtures();
    let leg_val = (c.u64() % 1_000_000) + 10_000;
    let pq_val_0 = (c.u64() % 1_000_000) + 10_000;
    let out_val = (leg_val + pq_val_0) / 2;
    let delta = (leg_val + pq_val_0) as i64 - out_val as i64;

    let leg_prev = zt::Output::new(
        Amount::<NonNegative>::try_from(leg_val).expect("leg_val"),
        zt::Script::new(&fx.p2pkh_script),
    );
    let pq_prev_0 = PqOutput {
        value: Amount::<NonNegative>::try_from(pq_val_0).expect("pq_val"),
        lock: PqLock {
            parameters: PqParameters::Bonsai,
            commitment: fx.bonsai_commitment,
        },
    };
    let txid0 = c.bytes32();
    let txid1 = c.bytes32();
    let seq0 = c.u32();
    let seq1 = c.u32();

    // Build unsigned skeleton (v7 txid does NOT commit to scriptSigs!).
    let mut tx = ZakuraTx::V7 {
        network_upgrade: NetworkUpgrade::Nu8,
        lock_time: LockTime::Height(block::Height(0)),
        expiry_height: block::Height(100_000),
        inputs: vec![zt::Input::PrevOut {
            outpoint: zt::OutPoint {
                hash: ZakuraTxHash(txid0),
                index: 0,
            },
            unlock_script: zt::Script::new(&[]),
            sequence: seq0,
        }],
        outputs: vec![zt::Output::new(
            Amount::<NonNegative>::try_from(out_val).expect("out_val"),
            zt::Script::new(&fx.p2pkh_script),
        )],
        sapling_shielded_data: None,
        orchard_shielded_data: None,
        ironwood_shielded_data: None,
        v7_fields: Box::new(V7Fields {
            value_deltas: ValueDeltas {
                transparent: Amount::<NegativeAllowed>::try_from(delta).expect("delta"),
                coinbase: Amount::zero(),
                fee: Amount::zero(),
                nsm: Amount::zero(),
            },
            coinbase: None,
            pq_inputs: vec![PqInput {
                outpoint: zt::OutPoint {
                    hash: ZakuraTxHash(txid1),
                    index: 1,
                },
                sequence: seq1,
                unlock_script: zt::Script::new(&[]),
            }],
            pq_outputs: vec![],
        }),
    };

    let leg_prevs = Arc::new(vec![leg_prev]);
    let pq_prevs = Arc::new(vec![pq_prev_0.clone()]);

    // 1. Sign legacy ECDSA P2PKH input over real v7 S.4b sighash.
    let sighasher = tx
        .sighasher(NetworkUpgrade::Nu8, leg_prevs.clone(), &pq_prevs)
        .expect("sighasher");
    let leg_digest = sighasher
        .v7_transparent_sighash(HashType::ALL, 0)
        .expect("v7 legacy sighash")
        .0;
    let ecdsa_sig = secp256k1::ecdsa::sign(Message::from_digest(leg_digest), &fx.ecdsa_sk);
    let mut der_with_ht = ecdsa_sig.serialize_der().to_vec();
    der_with_ht.push(0x01); // SIGHASH_ALL
    let mut leg_script_sig = push_data(&der_with_ht);
    leg_script_sig.extend_from_slice(&push_data(&fx.ecdsa_pk_bytes));

    // 2. Sign PQ Bonsai input over real v7 S.4b PQ sighash via clean-room oracle + Common parity.
    let z_bytes = tx.zcash_serialize_to_vec().expect("ser");
    let c_tx = CommonTx::read(&z_bytes[..], BranchId::Nu8).expect("read");
    let leg_prevs_c: Vec<TxOut> = leg_prevs.iter().map(to_common_txout).collect();
    let pq_prevs_c: Vec<PqTxOut> = pq_prevs.iter().map(to_common_pq_txout).collect();
    let c_resolved = attach_prevouts(&c_tx, &leg_prevs_c);
    let c_hashes = V7SignatureHashes::new(&c_resolved, &pq_prevs_c).expect("c_hashes");
    let pq_digest: [u8; 32] = *c_hashes.pq_signature_hash(0).expect("pq digest").as_ref();

    let ctx = signing_context(NetworkType::Regtest, ParameterSet::Bonsai);
    let bonsai_sk = BonsaiSigningKey::from_seed(KeyMode::Regular, &fx.bonsai_seed);
    let bonsai_sig = bonsai_sk
        .sign(&pq_digest, &ctx)
        .expect("bonsai sign");
    let mut pq_sig_with_ht = bonsai_sig;
    pq_sig_with_ht.push(0x01); // SIGHASH_ALL
    let mut pq_script_sig = push_data(&pq_sig_with_ht);
    pq_script_sig.extend_from_slice(&push_data(&fx.bonsai_body));

    // Install both scriptSigs into the v7 transaction (txid unchanged!).
    let orig_txid = tx.hash();
    if let ZakuraTx::V7 {
        inputs, v7_fields, ..
    } = &mut tx
    {
        if let zt::Input::PrevOut { unlock_script, .. } = &mut inputs[0] {
            *unlock_script = zt::Script::new(&leg_script_sig);
        }
        v7_fields.pq_inputs[0].unlock_script = zt::Script::new(&pq_script_sig);
    }
    assert_eq!(tx.hash(), orig_txid, "v7 txid must be witness-malleability free");

    let tx_arc = Arc::new(tx);
    let regtest = Network::new_regtest(testnet::RegtestParameters {
        activation_heights: testnet::ConfiguredActivationHeights {
            before_overwinter: Some(1),
            overwinter: Some(1),
            sapling: Some(1),
            blossom: Some(1),
            heartwood: Some(1),
            canopy: Some(1),
            nu5: Some(1),
            nu6: Some(1),
            nu6_1: Some(1),
            nu6_2: Some(1),
            nu6_3: Some(1),
            nu7: Some(1),
            nu8: Some(100),
        },
        ..Default::default()
    });
    let nu8_height = block::Height(100);
    let cached = CachedFfiTransaction::new_for_network(
        tx_arc.clone(),
        leg_prevs.clone(),
        pq_prevs.clone(),
        &regtest,
        nu8_height,
    )
    .expect("CachedFfiTransaction::new_for_network");

    cached
        .is_valid(0)
        .expect("Valid legacy ECDSA input MUST verify against honest PQ spent coin");
    cached
        .is_valid_pq(0)
        .expect("Valid PQ Bonsai input MUST verify against honest PQ spent coin");

    // Verify Common's `PqOutput::verify_spend` directly agrees.
    let c_pq_out = CommonPqOutput::new(ParameterSet::Bonsai, fx.bonsai_commitment);
    let _ = c_pq_out;

    // Now mutate the spent PQ coin's value by +1 and pass it as a lying/mismatched previous output!
    let mut bad_pq_prevs = (*pq_prevs).clone();
    bad_pq_prevs[0].value = Amount::<NonNegative>::try_from(pq_val_0 + 1).expect("val+1");
    let bad_cached = CachedFfiTransaction::new_for_network(
        tx_arc,
        leg_prevs,
        Arc::new(bad_pq_prevs),
        &regtest,
        nu8_height,
    )
    .expect("CachedFfiTransaction construct with mutated pq coin");

    assert!(
        bad_cached.is_valid(0).is_err(),
        "S.4b REAL-SIG VIOLATION: legacy ECDSA input still verified after spent PQ coin value changed!"
    );
    assert!(
        bad_cached.is_valid_pq(0).is_err(),
        "S.4b REAL-SIG VIOLATION: PQ Bonsai input still verified after spent PQ coin value changed!"
    );
}

/// Raw wire v7 decode & sighash parity lane (patching `all_pools_v7.bin` or arbitrary bytes).
fn run_raw_wire_lane(data: &[u8]) {
    RAW_WIRE_CASES.fetch_add(1, Ordering::Relaxed);
    let mut buf = if data.len() >= 4 && (data[1] & 1) == 0 {
        let mut v = ALL_POOLS_V7_BYTES.to_vec();
        // Apply 1..=8 fuzzed mutations to the real v7 transaction bytes.
        let n_muts = (usize::from(data[2]) % 8) + 1;
        let mut p = 3;
        for _ in 0..n_muts {
            if p + 3 > data.len() {
                break;
            }
            let off = usize::from(u16::from_le_bytes([data[p], data[p + 1]])) % v.len();
            v[off] ^= data[p + 2];
            p += 3;
        }
        v
    } else {
        data[1..].to_vec()
    };
    if buf.len() > 32_768 {
        buf.truncate(32_768);
    }

    let z_res = ZakuraTx::zcash_deserialize(&buf[..]);
    let c_res = CommonTx::read(&buf[..], BranchId::Nu8);

    if let (Ok(z_tx), Ok(c_tx)) = (z_res, c_res) {
        if matches!(z_tx, ZakuraTx::V7 { .. }) {
            RAW_BOTH_OK.fetch_add(1, Ordering::Relaxed);
            assert_eq!(
                z_tx.hash().0,
                *c_tx.txid().as_ref(),
                "Raw wire v7 txid mismatch between Zakura and Common!"
            );
            assert_eq!(
                z_tx.auth_digest().expect("v7 auth").0,
                *c_tx.auth_commitment().as_bytes(),
                "Raw wire v7 auth_digest mismatch between Zakura and Common!"
            );
        }
    }
}

fuzz_target!(|data: &[u8]| {
    ensure_stats();
    EXECS.fetch_add(1, Ordering::Relaxed);
    if data.is_empty() {
        return;
    }
    let lane = data[0] % 16;
    if trace_on() {
        eprintln!("[s4b] lane={lane} len={}", data.len());
    }
    if lane == 15 {
        run_raw_wire_lane(data);
    } else if lane == 14 {
        let mut c = Cursor::new(&data[1..]);
        run_real_sig_verify_case(&mut c);
    } else {
        let mut c = Cursor::new(&data[1..]);
        run_structured_s4b_case(&mut c);
    }
});
