//! FUZZ-013 (Target 19): Zakura Consensus PQ Validation, Activation Gate, Coin-Kind
//! Isolation, Value Conservation, 170 KiB Cap, Multisig Relay & Script Budget Fuzzer.
//! Pinned to `zakura` `8e37f7d735` (Common `ae5f68ebe`).
//!
//! Exercises real `zakura_consensus::transaction::Verifier`, `zakura_script::CachedFfiTransaction`,
//! `pq_input_sigop_count`, `pq_sigop_count`, `are_pq_inputs_standard`,
//! `check::mempool_standard_pq_inputs`, and `check::mempool_standard_sigops`:
//! 1. Activation gate (#2933): PQ activates at NU8; pre-NU8 rejects PQ tx BEFORE coin lookup;
//!    at-NU8 accepts valid spend.
//! 2. Coin-kind isolation: PQ input spending legacy coin MUST reject; legacy input spending PQ coin MUST reject.
//! 3. Value conservation: off-by-nonzero transparent value delta MUST reject; exact sum with valid sig MUST accept.
//! 4. Coinbase PQ input & non-final PQ input locktime rules MUST reject.
//! 5. 170 KiB cap (#2930), multisig relay up to 20 checks (#2942), and mempool PQ sigop gate (#2939):
//!    - `MAX_INPUT_SCRIPT_BYTES == 174_080` boundary (standard vs non-standard vs consensus script error).
//!    - 16..=20 check PQ multisig spends within `MAX_STANDARD_PQ_SCRIPTSIG_SIZE` relay as standard.
//!    - `mempool_standard_sigops` combines legacy + PQ checks against `MAX_STANDARD_TX_SIGOPS` (4000).
//! 6. Script VM & sigop budget theorem: `pq_input_sigop_count <= min(L / 7812, MAX_INPUT_CHECKS)` ALWAYS;
//!    trichotomy of `are_pq_inputs_standard` matches `mempool_standard_pq_inputs`.

#![no_main]

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use chrono::{DateTime, Utc};
use libfuzzer_sys::fuzz_target;
use sha2::{Digest, Sha256};
use tokio::runtime::Runtime;
use tower::{service_fn, ServiceExt};
use zakura_chain::{
    amount::Amount,
    block::Height,
    parameters::{
        testnet::{ConfiguredActivationHeights, RegtestParameters},
        Network, NetworkUpgrade,
    },
    serialization::{ZcashDeserializeInto, ZcashSerialize},
    transaction::{
        v7::{CoinbaseBundle, V7Fields, ValueDeltas},
        Hash, HashType, LockTime, Transaction,
    },
    transparent::{Input, OutPoint, Output, PqInput, PqLock, PqOutput, PqParameters, Script, Utxo},
};
use zakura_consensus::{
    error::TransactionError,
    transaction::{check, Request, Response, Verifier},
    BoxError,
};
use zakura_script::{
    pq_input_sigop_count, pq_sigop_count,
    standard::{
        are_pq_inputs_standard, MAX_STANDARD_PQ_SCRIPTSIG_SIZE, MAX_STANDARD_TX_SIGOPS,
    },
    CachedFfiTransaction, Sigops,
};
use zcash_protocol::consensus::NetworkType;
use zcash_script::pq::{
    MAX_ARGUMENT_BYTES, MAX_INPUT_CHECKS, MAX_INPUT_SCRIPT_BYTES, OP_CHECKPQSIG,
};
use zcash_transparent::pq::{bonsai, output, single_key, ParameterSet};

const ACTIVATION: Height = Height(10);
const DECIDED_MAX_PQ_INPUT_SCRIPT_BYTES: usize = 174_080;

static EXECS: AtomicU64 = AtomicU64::new(0);
static VALID_ACCEPTED: AtomicU64 = AtomicU64::new(0);
static PRE_ACT_REJECTED: AtomicU64 = AtomicU64::new(0);
static WRONG_KIND_REJECTED: AtomicU64 = AtomicU64::new(0);
static VALUE_MISMATCH_REJECTED: AtomicU64 = AtomicU64::new(0);
static SCRIPT_VM_EVALS: AtomicU64 = AtomicU64::new(0);
static STANDARD_ACCEPTS: AtomicU64 = AtomicU64::new(0);
static BOUNDARY_CHECKS: AtomicU64 = AtomicU64::new(0);
static MULTISIG_RELAY_CHECKS: AtomicU64 = AtomicU64::new(0);
static SIGOP_GATE_CHECKS: AtomicU64 = AtomicU64::new(0);

struct CachedFixture {
    rt: Runtime,
    network: Network,
    op: OutPoint,
    valid_tx: Transaction,
    pq_coin: PqOutput,
}

fn minimal_push(bytes: &[u8]) -> Vec<u8> {
    let mut out = match bytes.len() {
        0 => vec![0x00],
        1 if (1..=16).contains(&bytes[0]) => return vec![0x50 + bytes[0]],
        1 if bytes[0] == 0x81 => return vec![0x4f],
        len @ 1..=0x4b => vec![len as u8],
        len @ 0x4c..=0xff => vec![0x4c, len as u8],
        len => {
            let mut p = vec![0x4d];
            p.extend_from_slice(&(len as u16).to_le_bytes());
            p
        }
    };
    out.extend_from_slice(bytes);
    out
}

fn build_exact_len_pq_unlock(target_len: usize, body: &[u8]) -> Vec<u8> {
    let body_push = minimal_push(body);
    assert!(target_len >= body_push.len() + 10);
    let mut rem = target_len - body_push.len();
    let full_push = MAX_ARGUMENT_BYTES + 3;
    let mut out = Vec::with_capacity(target_len);
    let max_arg = vec![0u8; MAX_ARGUMENT_BYTES];
    while rem >= full_push + 10 {
        out.extend(minimal_push(&max_arg));
        rem -= full_push;
    }
    if rem > full_push {
        let mid_arg = vec![0u8; 4_000];
        let mid_push = minimal_push(&mid_arg);
        rem -= mid_push.len();
        out.extend(mid_push);
    }
    let payload_len = if rem >= 259 {
        rem - 3
    } else if rem >= 78 {
        rem - 2
    } else {
        rem - 1
    };
    let tail_arg = vec![0u8; payload_len];
    out.extend(minimal_push(&tail_arg));
    out.extend(body_push);
    assert_eq!(out.len(), target_len);
    out
}

fn fixture() -> &'static CachedFixture {
    static FIXTURE: OnceLock<CachedFixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        assert_eq!(
            MAX_INPUT_SCRIPT_BYTES, DECIDED_MAX_PQ_INPUT_SCRIPT_BYTES,
            "locked Common must enforce the 170 KiB (174,080B) PQ input script cap (#2930)"
        );
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");
        let network = Network::new_regtest(RegtestParameters {
            activation_heights: ConfiguredActivationHeights {
                nu8: Some(ACTIVATION.0),
                ..Default::default()
            },
            ..Default::default()
        });
        let key = bonsai::SigningKey::from_seed(bonsai::KeyMode::Regular, &[7u8; bonsai::SEED_BYTES]);
        let body = single_key::body(ParameterSet::Bonsai, &key.public_key()).unwrap();
        let commitment = *output::PqOutput::committing_to(ParameterSet::Bonsai, &body)
            .unwrap()
            .commitment();
        let pq_coin = PqOutput {
            value: Amount::try_from(100_000i64).unwrap(),
            lock: PqLock {
                parameters: PqParameters::Bonsai,
                commitment,
            },
        };
        let op = OutPoint {
            hash: Hash([0x33; 32]),
            index: 0,
        };
        let mut tx = Transaction::V7 {
            network_upgrade: NetworkUpgrade::Nu8,
            inputs: Vec::new(),
            outputs: vec![Output::new(
                Amount::try_from(80_000i64).unwrap(),
                Script::new(&[0x51]),
            )],
            lock_time: LockTime::unlocked(),
            expiry_height: Height(100),
            sapling_shielded_data: None,
            orchard_shielded_data: None,
            ironwood_shielded_data: None,
            v7_fields: Box::new(V7Fields {
                value_deltas: ValueDeltas {
                    transparent: 20_000.try_into().unwrap(),
                    fee: (-20_000).try_into().unwrap(),
                    ..ValueDeltas::default()
                },
                coinbase: None,
                pq_inputs: vec![PqInput {
                    outpoint: op,
                    sequence: u32::MAX,
                    unlock_script: Script::new(&[]),
                }],
                pq_outputs: Vec::new(),
            }),
        };

        // Sign the single-key PQ spend using Zakura's v7 PQ sighash & Bonsai signer
        let digest = tx
            .v7_pq_input_sighash(&[], &[pq_coin], HashType::ALL, 0)
            .expect("v7 pq sighash");
        // Common #865/#871: fixed `ZcashT` context, no trailing hash-type byte.
        let sig = key.sign(&digest.0, output::SIGNING_CONTEXT).unwrap();
        let mut script_bytes = minimal_push(&sig);
        script_bytes.extend(minimal_push(&body.0));
        if let Transaction::V7 { v7_fields, .. } = &mut tx {
            v7_fields.pq_inputs[0].unlock_script = Script::new(&script_bytes);
        }
        let valid_tx: Transaction = tx
            .zcash_serialize_to_vec()
            .unwrap()
            .as_slice()
            .zcash_deserialize_into()
            .unwrap();

        CachedFixture {
            rt,
            network,
            op,
            valid_tx,
            pq_coin,
        }
    })
}

fn verify_block_tx(
    f: &CachedFixture,
    tx: &Transaction,
    coins: HashMap<OutPoint, Utxo>,
    height: Height,
) -> Result<Response, TransactionError> {
    let state = service_fn(move |req| {
        let zakura_state::Request::AwaitUtxo(outpoint) = req else {
            panic!("unexpected state request: {req:?}");
        };
        let maybe = coins.get(&outpoint).cloned();
        async move {
            match maybe {
                Some(utxo) => Ok::<_, BoxError>(zakura_state::Response::Utxo(utxo)),
                None => Err::<_, BoxError>("missing utxo".into()),
            }
        }
    });
    let mempool = service_fn(|_: zakura_node_services::mempool::Request| async {
        Err::<zakura_node_services::mempool::Response, BoxError>(
            "block verification must not query mempool".into(),
        )
    });
    let (tx_chan, rx_chan) = tokio::sync::oneshot::channel();
    tx_chan.send(mempool).ok().unwrap();
    let verifier = Verifier::new(&f.network, state, rx_chan);
    f.rt.block_on(async {
        verifier
            .oneshot(Request::Block {
                transaction_id: tx.unmined_id(),
                transaction: Arc::new(tx.clone()).into(),
                known_utxos: Arc::new(HashMap::new()),
                known_outpoint_hashes: Arc::default(),
                parent_utxos: Arc::new(HashMap::new()),
                height,
                time: DateTime::<Utc>::MAX_UTC,
            })
            .await
    })
}

fn fuzz_pq_consensus_check(data: &[u8]) {
    if data.len() < 4 {
        return;
    }
    let exec_n = EXECS.fetch_add(1, Ordering::Relaxed) + 1;
    let f = fixture();
    let scenario = data[0] % 6;

    // Part A: Structured consensus invariant checks through real `zakura_consensus::transaction::Verifier`
    match scenario {
        0 => {
            // Activation gate: pre-activation MUST reject BEFORE coin lookup (empty UTXO map);
            // at-activation valid signed spend MUST accept!
            let pre_h = Height(ACTIVATION.0 - 1 - (data[1] as u32 % 3));
            let pre = verify_block_tx(f, &f.valid_tx, HashMap::new(), pre_h);
            assert!(pre.is_err(), "pre-activation PQ spend accepted at {pre_h:?}");
            PRE_ACT_REJECTED.fetch_add(1, Ordering::Relaxed);

            let act_h = Height(ACTIVATION.0 + (data[2] as u32 % 5));
            let coins = HashMap::from([(f.op, Utxo::new_pq(f.pq_coin, Height(1), false))]);
            let post = verify_block_tx(f, &f.valid_tx, coins, act_h);
            assert!(post.is_ok(), "valid PQ spend rejected at {act_h:?}: {post:?}");
            VALID_ACCEPTED.fetch_add(1, Ordering::Relaxed);
        }
        1 => {
            // Coin-kind isolation: PQ input spending legacy coin MUST reject;
            // legacy input spending PQ coin MUST reject!
            let wrong_legacy = HashMap::from([(
                f.op,
                Utxo::new(
                    Output::new(Amount::try_from(100_000i64).unwrap(), Script::new(&[0x51])),
                    Height(1),
                    false,
                ),
            )]);
            assert!(
                verify_block_tx(f, &f.valid_tx, wrong_legacy, ACTIVATION).is_err(),
                "PQ input spending legacy UTXO must reject"
            );

            let legacy_spending_pq = Transaction::V7 {
                network_upgrade: NetworkUpgrade::Nu8,
                inputs: vec![Input::PrevOut {
                    outpoint: f.op,
                    unlock_script: Script::new(&[0x51]),
                    sequence: u32::MAX,
                }],
                outputs: vec![Output::new(
                    Amount::try_from(80_000i64).unwrap(),
                    Script::new(&[0x51]),
                )],
                lock_time: LockTime::unlocked(),
                expiry_height: Height(100),
                sapling_shielded_data: None,
                orchard_shielded_data: None,
                ironwood_shielded_data: None,
                v7_fields: Box::new(V7Fields {
                    value_deltas: ValueDeltas {
                        transparent: 20_000.try_into().unwrap(),
                        fee: (-20_000).try_into().unwrap(),
                        ..ValueDeltas::default()
                    },
                    ..V7Fields::default()
                }),
            };
            let pq_utxo = HashMap::from([(f.op, Utxo::new_pq(f.pq_coin, Height(1), false))]);
            assert!(
                verify_block_tx(f, &legacy_spending_pq, pq_utxo, ACTIVATION).is_err(),
                "legacy input spending PQ UTXO must reject"
            );
            WRONG_KIND_REJECTED.fetch_add(1, Ordering::Relaxed);
        }
        2 => {
            // Value conservation: any non-zero perturbation to transparent/fee delta MUST reject!
            let raw_off = (data[1] as i64) - 128;
            let offset = if raw_off == 0 { 1 } else { raw_off };
            let mut bad = f.valid_tx.clone();
            if let Transaction::V7 { v7_fields, .. } = &mut bad {
                let new_t = 20_000i64 + offset;
                if let (Ok(td), Ok(fd)) = (new_t.try_into(), (-new_t).try_into()) {
                    v7_fields.value_deltas.transparent = td;
                    v7_fields.value_deltas.fee = fd;
                    let coins = HashMap::from([(f.op, Utxo::new_pq(f.pq_coin, Height(1), false))]);
                    assert!(
                        verify_block_tx(f, &bad, coins, ACTIVATION).is_err(),
                        "value delta off by {offset} must reject"
                    );
                    VALUE_MISMATCH_REJECTED.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        3 => {
            // Coinbase carrying PQ input MUST reject; non-final PQ input with future locktime MUST reject!
            let cb_bad = Transaction::V7 {
                network_upgrade: NetworkUpgrade::Nu8,
                inputs: Vec::new(),
                outputs: Vec::new(),
                lock_time: LockTime::unlocked(),
                expiry_height: ACTIVATION,
                sapling_shielded_data: None,
                orchard_shielded_data: None,
                ironwood_shielded_data: None,
                v7_fields: Box::new(V7Fields {
                    coinbase: Some(
                        CoinbaseBundle::new(
                            ACTIVATION,
                            Amount::try_from(50_000i64).unwrap(),
                            Vec::new(),
                            vec![data[1]],
                            None,
                        )
                        .unwrap(),
                    ),
                    value_deltas: ValueDeltas {
                        transparent: (-50_000).try_into().unwrap(),
                        coinbase: 50_000.try_into().unwrap(),
                        ..Default::default()
                    },
                    pq_inputs: vec![PqInput {
                        outpoint: f.op,
                        sequence: u32::MAX,
                        unlock_script: Script::new(&[0x51]),
                    }],
                    pq_outputs: vec![f.pq_coin],
                }),
            };
            assert!(
                verify_block_tx(f, &cb_bad, HashMap::new(), ACTIVATION).is_err(),
                "coinbase with PQ input must reject"
            );

            let mut locked = f.valid_tx.clone();
            if let Transaction::V7 {
                lock_time,
                v7_fields,
                ..
            } = &mut locked
            {
                *lock_time = LockTime::Height(Height(ACTIVATION.0 + 1 + (data[2] as u32 % 50)));
                v7_fields.pq_inputs[0].sequence = u32::MAX - 1 - (data[3] as u32 % 10);
            }
            let coins = HashMap::from([(f.op, Utxo::new_pq(f.pq_coin, Height(1), false))]);
            assert!(
                verify_block_tx(f, &locked, coins, ACTIVATION).is_err(),
                "future locktime with non-final PQ input must reject"
            );
        }
        4 => {
            // #2942 (20-check PQ multisig relay) + #2930 (170 KiB consensus cap vs standardness cap)
            let checks = 16 + (data[1] as usize % 5); // 16..=20, above legacy MAX_P2SH_SIGOPS (15)
            let ms_body = vec![OP_CHECKPQSIG; checks];
            let ms_commit: [u8; 32] = output::commitment_to(&ms_body); // common#862: personalized BLAKE2b-256
            let ms_coin = PqOutput {
                value: Amount::try_from(100_000i64).unwrap(),
                lock: PqLock {
                    parameters: PqParameters::Bonsai,
                    commitment: ms_commit,
                },
            };
            let dummy_sig = vec![0x01u8; MAX_ARGUMENT_BYTES];
            let mut ms_unlock = Vec::with_capacity(checks * (MAX_ARGUMENT_BYTES + 3) + ms_body.len() + 3);
            for _ in 0..checks {
                ms_unlock.extend(minimal_push(&dummy_sig));
            }
            ms_unlock.extend(minimal_push(&ms_body));
            assert!(ms_unlock.len() <= MAX_STANDARD_PQ_SCRIPTSIG_SIZE);
            let ms_in = PqInput {
                outpoint: OutPoint {
                    hash: Hash([0x66; 32]),
                    index: 0,
                },
                sequence: u32::MAX,
                unlock_script: Script::new(&ms_unlock),
            };
            assert_eq!(pq_input_sigop_count(&ms_in, &ms_coin), checks as u32);
            let ms_tx = Transaction::V7 {
                network_upgrade: NetworkUpgrade::Nu8,
                inputs: Vec::new(),
                outputs: Vec::new(),
                lock_time: LockTime::unlocked(),
                expiry_height: Height(100),
                sapling_shielded_data: None,
                orchard_shielded_data: None,
                ironwood_shielded_data: None,
                v7_fields: Box::new(V7Fields {
                    value_deltas: ValueDeltas {
                        transparent: 100_000.try_into().unwrap(),
                        fee: (-100_000).try_into().unwrap(),
                        ..ValueDeltas::default()
                    },
                    pq_inputs: vec![ms_in],
                    ..V7Fields::default()
                }),
            };
            assert_eq!(
                are_pq_inputs_standard(&ms_tx, &[ms_coin]),
                Ok(true),
                "{checks}-check PQ multisig must be standard (#2942)"
            );
            assert_eq!(
                check::mempool_standard_pq_inputs(&ms_tx, &[ms_coin]),
                Ok(())
            );
            assert_eq!(
                check::mempool_standard_sigops(&ms_tx, &[], &[ms_coin]),
                Ok(())
            );
            MULTISIG_RELAY_CHECKS.fetch_add(1, Ordering::Relaxed);

            // Check exact boundary sizes: standard cap, standard cap + 1, 170 KiB cap, 170 KiB cap + 1
            let cap_body = [0x51u8, 0x51u8];
            let cap_commit: [u8; 32] = output::commitment_to(&cap_body); // common#862: personalized BLAKE2b-256
            let cap_coin = PqOutput {
                value: Amount::try_from(100_000i64).unwrap(),
                lock: PqLock {
                    parameters: PqParameters::Bonsai,
                    commitment: cap_commit,
                },
            };
            let sizes = [
                (MAX_STANDARD_PQ_SCRIPTSIG_SIZE, 0u8),
                (MAX_STANDARD_PQ_SCRIPTSIG_SIZE + 1, 1u8),
                (MAX_INPUT_SCRIPT_BYTES, 1u8),
                (MAX_INPUT_SCRIPT_BYTES + 1, 2u8),
            ];
            let (target_len, expected_class) = sizes[(data[2] as usize) % sizes.len()];
            let cap_unlock = build_exact_len_pq_unlock(target_len, &cap_body);
            let cap_tx = Transaction::V7 {
                network_upgrade: NetworkUpgrade::Nu8,
                inputs: Vec::new(),
                outputs: Vec::new(),
                lock_time: LockTime::unlocked(),
                expiry_height: Height(100),
                sapling_shielded_data: None,
                orchard_shielded_data: None,
                ironwood_shielded_data: None,
                v7_fields: Box::new(V7Fields {
                    value_deltas: ValueDeltas {
                        transparent: 100_000.try_into().unwrap(),
                        fee: (-100_000).try_into().unwrap(),
                        ..ValueDeltas::default()
                    },
                    pq_inputs: vec![PqInput {
                        outpoint: OutPoint {
                            hash: Hash([0x77; 32]),
                            index: 0,
                        },
                        sequence: u32::MAX,
                        unlock_script: Script::new(&cap_unlock),
                    }],
                    ..V7Fields::default()
                }),
            };
            let s_res = are_pq_inputs_standard(&cap_tx, &[cap_coin]);
            let g_res = check::mempool_standard_pq_inputs(&cap_tx, &[cap_coin]);
            match expected_class {
                0 => {
                    assert_eq!(s_res, Ok(true), "len={target_len} must be standard");
                    assert_eq!(g_res, Ok(()));
                }
                1 => {
                    assert_eq!(s_res, Ok(false), "len={target_len} must be consensus-valid non-standard");
                    assert_eq!(g_res, Err(TransactionError::NonStandardInputs));
                }
                _ => {
                    assert!(s_res.is_err(), "len={target_len} (>170 KiB) must fail authenticate_spend");
                    assert!(
                        matches!(g_res, Err(TransactionError::Script(zakura_script::Error::Pq(_)))),
                        "over-170KiB PQ script must return bannable TransactionError::Script(Pq), got {g_res:?}"
                    );
                }
            }
            BOUNDARY_CHECKS.fetch_add(1, Ordering::Relaxed);
        }
        5 => {
            // #2939: mempool_standard_sigops combines legacy + PQ sigops against MAX_STANDARD_TX_SIGOPS (4000)
            let pq_checks = 1 + (data[1] as usize % MAX_INPUT_CHECKS);
            let body = vec![OP_CHECKPQSIG; pq_checks];
            let commit: [u8; 32] = output::commitment_to(&body); // common#862: personalized BLAKE2b-256
            let coin = PqOutput {
                value: Amount::try_from(100_000i64).unwrap(),
                lock: PqLock {
                    parameters: PqParameters::Bonsai,
                    commitment: commit,
                },
            };
            let dummy_sig = vec![0x01u8; MAX_ARGUMENT_BYTES];
            let mut unlock = Vec::with_capacity(pq_checks * (MAX_ARGUMENT_BYTES + 3) + body.len() + 3);
            for _ in 0..pq_checks {
                unlock.extend(minimal_push(&dummy_sig));
            }
            unlock.extend(minimal_push(&body));
            let pq_in = PqInput {
                outpoint: OutPoint {
                    hash: Hash([0x88; 32]),
                    index: 0,
                },
                sequence: u32::MAX,
                unlock_script: Script::new(&unlock),
            };
            let legacy_needed = (MAX_STANDARD_TX_SIGOPS as usize) - pq_checks;
            let make_sigop_tx = |legacy_ops: usize| Transaction::V7 {
                network_upgrade: NetworkUpgrade::Nu8,
                inputs: Vec::new(),
                outputs: vec![Output::new(
                    Amount::try_from(80_000i64).unwrap(),
                    Script::new(&vec![0xac; legacy_ops]), // OP_CHECKSIG
                )],
                lock_time: LockTime::unlocked(),
                expiry_height: Height(100),
                sapling_shielded_data: None,
                orchard_shielded_data: None,
                ironwood_shielded_data: None,
                v7_fields: Box::new(V7Fields {
                    value_deltas: ValueDeltas {
                        transparent: 20_000.try_into().unwrap(),
                        fee: (-20_000).try_into().unwrap(),
                        ..ValueDeltas::default()
                    },
                    pq_inputs: vec![pq_in.clone()],
                    ..V7Fields::default()
                }),
            };
            let at_limit = make_sigop_tx(legacy_needed);
            assert_eq!(
                at_limit.sigops().saturating_add(pq_sigop_count(&at_limit, &[coin])),
                MAX_STANDARD_TX_SIGOPS
            );
            assert_eq!(
                check::mempool_standard_sigops(&at_limit, &[], &[coin]),
                Ok(())
            );
            let over_limit = make_sigop_tx(legacy_needed + 1);
            assert_eq!(
                check::mempool_standard_sigops(&over_limit, &[], &[coin]),
                Err(TransactionError::NonStandardSigops {
                    sigops: MAX_STANDARD_TX_SIGOPS + 1
                })
            );
            SIGOP_GATE_CHECKS.fetch_add(1, Ordering::Relaxed);
        }
        _ => {}
    }

    // Part B: Commitment-matched & raw PQ script VM + sigop budget + standardness fuzzer
    let mode = data[1] & 1;
    let body_len = (data[2] as usize).min(data.len().saturating_sub(3)).min(512);
    let body = &data[3..3 + body_len];
    let arg_bytes = &data[3 + body_len..];

    let commitment: [u8; 32] = output::commitment_to(body); // common#862: personalized BLAKE2b-256
    let coin = PqOutput {
        value: Amount::try_from(100_000i64).unwrap(),
        lock: PqLock {
            parameters: PqParameters::Bonsai,
            commitment,
        },
    };

    let unlock = if mode == 0 {
        let mut s = Vec::new();
        if !arg_bytes.is_empty() {
            let capped = &arg_bytes[..arg_bytes.len().min(7_813)];
            s.extend(minimal_push(capped));
        }
        s.extend(minimal_push(body));
        s
    } else {
        data[3..].to_vec()
    };

    let pq_input = PqInput {
        outpoint: OutPoint {
            hash: Hash([0x55; 32]),
            index: 0,
        },
        sequence: u32::MAX,
        unlock_script: Script::new(&unlock),
    };

    // Universal budget theorem: sigops <= min(L / 7812, MAX_INPUT_CHECKS)
    let sigops = pq_input_sigop_count(&pq_input, &coin);
    let cap = (unlock.len() / 7_812).min(MAX_INPUT_CHECKS) as u32;
    assert!(
        sigops <= cap,
        "sigop count {sigops} exceeded check budget cap {cap} for len {}",
        unlock.len()
    );

    let tx = Transaction::V7 {
        network_upgrade: NetworkUpgrade::Nu8,
        inputs: Vec::new(),
        outputs: Vec::new(),
        lock_time: LockTime::unlocked(),
        expiry_height: Height(100),
        sapling_shielded_data: None,
        orchard_shielded_data: None,
        ironwood_shielded_data: None,
        v7_fields: Box::new(V7Fields {
            value_deltas: ValueDeltas {
                transparent: 100_000.try_into().unwrap(),
                fee: (-100_000).try_into().unwrap(),
                ..ValueDeltas::default()
            },
            pq_inputs: vec![pq_input],
            ..V7Fields::default()
        }),
    };

    let std_res = are_pq_inputs_standard(&tx, &[coin]);
    let gate_res = check::mempool_standard_pq_inputs(&tx, &[coin]);
    match (&std_res, &gate_res) {
        (Ok(true), Ok(())) => {
            STANDARD_ACCEPTS.fetch_add(1, Ordering::Relaxed);
        }
        (Ok(false), Err(TransactionError::NonStandardInputs)) => {}
        (Err(_), Err(TransactionError::Script(zakura_script::Error::Pq(_)))) => {}
        _ => panic!(
            "standardness vs mempool gate trichotomy mismatch: std={std_res:?} gate={gate_res:?}"
        ),
    }
    if unlock.len() > MAX_STANDARD_PQ_SCRIPTSIG_SIZE {
        assert!(
            !matches!(std_res, Ok(true)),
            "over-standard-limit PQ input accepted as standard (len={})",
            unlock.len()
        );
    }
    if unlock.len() > MAX_INPUT_SCRIPT_BYTES {
        assert!(
            std_res.is_err(),
            "over-170KiB PQ input passed authenticate_spend (len={})",
            unlock.len()
        );
    }
    let total_sigops = tx.sigops().saturating_add(pq_sigop_count(&tx, &[coin]));
    assert_eq!(total_sigops, sigops);
    assert_eq!(
        check::mempool_standard_sigops(&tx, &[], &[coin]).is_ok(),
        total_sigops <= MAX_STANDARD_TX_SIGOPS
    );

    if let Ok(cached) = CachedFfiTransaction::new_for_network(
        Arc::new(tx),
        Arc::new(Vec::new()),
        Arc::new(vec![coin]),
        &f.network,
        ACTIVATION,
    ) {
        assert_eq!(cached.p2sh_sigops(), sigops);
        let _ = cached.is_valid_pq(0);
        SCRIPT_VM_EVALS.fetch_add(1, Ordering::Relaxed);
    }

    if exec_n % 5_000 == 0 {
        eprintln!(
            "[pq_consensus_check reach] execs={exec_n} valid_ok={} pre_act_rej={} kind_rej={} val_rej={} vm_evals={} std_ok={} boundary={} ms20={} sigop_gate={}",
            VALID_ACCEPTED.load(Ordering::Relaxed),
            PRE_ACT_REJECTED.load(Ordering::Relaxed),
            WRONG_KIND_REJECTED.load(Ordering::Relaxed),
            VALUE_MISMATCH_REJECTED.load(Ordering::Relaxed),
            SCRIPT_VM_EVALS.load(Ordering::Relaxed),
            STANDARD_ACCEPTS.load(Ordering::Relaxed),
            BOUNDARY_CHECKS.load(Ordering::Relaxed),
            MULTISIG_RELAY_CHECKS.load(Ordering::Relaxed),
            SIGOP_GATE_CHECKS.load(Ordering::Relaxed),
        );
    }
}

fuzz_target!(|data: &[u8]| {
    fuzz_pq_consensus_check(data);
});
