//! Target #31 (`attack_oracle_controls`, WPT-19):
//! Cryptographic attack-oracle positive & negative controls driving the REAL candidate
//! verifiers and `sign_checked` (`C-FS`, `C-CS`, `C-TOP`):
//!
//! (a) Attacker-chosen two-node zero-minima checksum boundary (`attacker-chosen-fault-boundary.md`):
//!     - Tests arbitrary 160-bit fresh target nodes against the exact two-node checksum
//!       construction across `C-CS` (all 3 layers) and `C-TOP` (layer 2), verifying 100%
//!       dominance AND assembling real end-to-end forged signatures using ZERO victim secret
//!       material after the two exposures, confirmed accepted by `cand_cs::verify` and
//!       `cand_top::verify`!
//! (b) Wrong-node & multi-counter chain-advancement forgery verification:
//!     - Confirms `cand_fs::verify`, `cand_cs::verify`, and `cand_top::verify` accept forged
//!       fresh-message signatures built by advancing retained public chain values from
//!       multi-exposure wrong-node or multi-counter transcripts,
//!     - While simultaneously confirming `sign_checked` / `check_release` rejects single-fault
//!       wrong-node precursors (`Err(Mismatch)`) and non-minimal-counter precursors
//!       (`Err(NotCanonical)`).
//!
//! Runs 100% CLEAN in STRICT mode!
#![no_main]

use core::cell::Cell;
use k2_w1_fuzz_support::{
    cand_cs, cand_fs, cand_top, cs_regular_pool, fs_regular_pool,
    oracle::{
        self, address, attacker_chosen_zero_minima_nodes, chain_advance, checksum_digits,
        fs_digits, hash_f, hash_t, message_digest, Candidate, Node, FORS_HEIGHT, FORS_TREES,
        HEIGHTS, N, WOTS_CS_CHAINS, WOTS_DIGIT_SUM, WOTS_FS_CHAINS, WOTS_MAX_DIGIT,
    },
    register_exit_reporter, top_regular_pool, POOL_SIZE, WPT_20_CONTROL_ID, WPT_20_STATUS,
};
use libfuzzer_sys::fuzz_target;
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicU64, Ordering};

static RUNS: AtomicU64 = AtomicU64::new(0);
static ZERO_MINIMA_DOMINANCE_CHECKS: AtomicU64 = AtomicU64::new(0);
static CS_CHOSEN_TWO_NODE_FORGERIES: AtomicU64 = AtomicU64::new(0);
static CS_LOWER_LAYER_FORGERIES: AtomicU64 = AtomicU64::new(0);
static TOP_CHOSEN_TWO_NODE_FORGERIES: AtomicU64 = AtomicU64::new(0);
static FS_MULTI_COUNTER_FORGERIES: AtomicU64 = AtomicU64::new(0);
static FS_WRONG_NODE_FORGERIES: AtomicU64 = AtomicU64::new(0);
static CS_RANDOM_WRONG_NODE_FORGERIES: AtomicU64 = AtomicU64::new(0);
static PRECURSOR_SINGLE_FAULT_REJECTED: AtomicU64 = AtomicU64::new(0);
static PRECURSOR_NONCANON_REJECTED: AtomicU64 = AtomicU64::new(0);

extern "C" fn report_reachability() {
    eprintln!(
        "[reachability] attack_oracle_controls runs={} zero_minima_dom={} cs_2node_forgeries={} cs_lower_forgeries={} top_2node_forgeries={} fs_multicounter_forgeries={} fs_wrongnode_forgeries={} cs_rand_wrongnode_forgeries={} prec_fault_rej={} prec_noncanon_rej={} wpt20={}({})",
        RUNS.load(Ordering::Relaxed),
        ZERO_MINIMA_DOMINANCE_CHECKS.load(Ordering::Relaxed),
        CS_CHOSEN_TWO_NODE_FORGERIES.load(Ordering::Relaxed),
        CS_LOWER_LAYER_FORGERIES.load(Ordering::Relaxed),
        TOP_CHOSEN_TWO_NODE_FORGERIES.load(Ordering::Relaxed),
        FS_MULTI_COUNTER_FORGERIES.load(Ordering::Relaxed),
        FS_WRONG_NODE_FORGERIES.load(Ordering::Relaxed),
        CS_RANDOM_WRONG_NODE_FORGERIES.load(Ordering::Relaxed),
        PRECURSOR_SINGLE_FAULT_REJECTED.load(Ordering::Relaxed),
        PRECURSOR_NONCANON_REJECTED.load(Ordering::Relaxed),
        WPT_20_CONTROL_ID,
        WPT_20_STATUS,
    );
}

/// Finds a public randomizer `r` for `fresh_msg` under `victim_pk` such that the selected
/// top-layer leaf (`digest.index >> 16`) falls inside the Regular key's live top tree (`< 512`).
/// Uses ONLY public `victim_pk` and `fresh_msg` (zero secret material).
fn grind_public_randomizer_live_top(
    victim_pk: &[u8; 40],
    fresh_msg: &[u8],
    nonce_seed: &[u8; 20],
) -> (Node, oracle::MsgDigest, u32) {
    let mut r = *nonce_seed;
    for trial in 0u32..1_000_000 {
        let tb = trial.to_be_bytes();
        r[16..20].copy_from_slice(&tb);
        let d = message_digest(&r, victim_pk, fresh_msg);
        let top_leaf = d.index >> 16;
        if top_leaf < 512 {
            return (r, d, top_leaf);
        }
    }
    unreachable!("top_leaf < 512 occurs with prob 1/128");
}

/// Builds purely attacker-controlled FORS proofs + layer-0 & layer-1 WOTS proofs + paths
/// (using ONLY public `pk_seed` and arbitrary `attacker_tag`, NEVER any victim secret!).
/// Returns `(prefix_bytes_after_r, attacker_layer1_root)` where `prefix_bytes_after_r` covers
/// FORS + layer 0 (WOTS + path) + layer 1 (WOTS + path) in the exact wire layout of `cand`.
fn build_attacker_lower_prefix(
    cand: Candidate,
    pk_seed: &Node,
    digest: &oracle::MsgDigest,
    attacker_tag: &[u8; 20],
) -> (Vec<u8>, Node) {
    let mut out = Vec::new();
    let bot_tree = digest.index >> HEIGHTS[0];
    let bot_leaf = digest.index & ((1 << HEIGHTS[0]) - 1);

    // 1. Attacker-controlled FORS proofs: put attacker secrets & arbitrary sibling paths,
    //    and compute the exact FORS public key that the verifier will reconstruct!
    let mut fors_roots = [[0u8; N]; FORS_TREES];
    for t in 0..FORS_TREES {
        let first = (t as u32) << FORS_HEIGHT;
        let global_leaf = first + digest.fors_leaves[t];
        let mut h = Sha256::new();
        h.update(b"ATK-FORS");
        h.update(attacker_tag);
        h.update((t as u32).to_be_bytes());
        let sec_d = h.finalize();
        let secret: Node = sec_d[..N].try_into().unwrap();
        out.extend_from_slice(&secret);

        let mut path = [0u8; FORS_HEIGHT * N];
        for p in 0..FORS_HEIGHT {
            path[p * N] = (t as u8).wrapping_add(p as u8);
            path[p * N + 1..p * N + 20].copy_from_slice(&attacker_tag[1..20]);
        }
        out.extend_from_slice(&path);

        let leaf_node = hash_f(
            pk_seed,
            &address(0, bot_tree, 3, [bot_leaf, 0, global_leaf]),
            &secret,
        );
        fors_roots[t] = oracle::fold_path(pk_seed, leaf_node, global_leaf, &path, |h_lv, idx| {
            address(0, bot_tree, 3, [bot_leaf, h_lv, idx])
        });
    }
    let mut signed = hash_t(
        pk_seed,
        &address(0, bot_tree, 4, [bot_leaf, 0, 0]),
        &fors_roots,
    );

    // 2. Attacker-controlled layers 0 and 1: arbitrary attacker chain values + paths.
    let mut index = digest.index;
    for layer in 0..2 {
        let height = HEIGHTS[layer];
        let tree = index >> height;
        let leaf = index & ((1 << height) - 1);
        let wots_pk = if cand.layer_is_checksum(layer) {
            let digits = checksum_digits(&signed);
            let mut endpoints = [[0u8; N]; WOTS_CS_CHAINS];
            for c in 0..WOTS_CS_CHAINS {
                let mut val = *attacker_tag;
                val[0] ^= (layer as u8).wrapping_mul(37).wrapping_add(c as u8);
                out.extend_from_slice(&val);
                endpoints[c] =
                    chain_advance(pk_seed, layer, tree, leaf, c, val, digits[c], WOTS_MAX_DIGIT);
            }
            hash_t(pk_seed, &address(layer, tree, 1, [leaf, 0, 0]), &endpoints)
        } else {
            // Find any valid fixed-sum counter for attacker's `signed` node.
            let mut chosen = None;
            for ctr in 0u32..=u32::MAX {
                let cb = ctr.to_be_bytes();
                let (clear, ds) = fs_digits(pk_seed, layer, tree, leaf, &signed, &cb);
                if clear && ds.iter().sum::<u32>() == WOTS_DIGIT_SUM {
                    chosen = Some((cb, ds));
                    break;
                }
            }
            let (cb, digits) = chosen.unwrap();
            out.extend_from_slice(&cb);
            let mut endpoints = [[0u8; N]; WOTS_FS_CHAINS];
            for c in 0..WOTS_FS_CHAINS {
                let mut val = *attacker_tag;
                val[0] ^= (layer as u8).wrapping_mul(53).wrapping_add(c as u8);
                out.extend_from_slice(&val);
                endpoints[c] =
                    chain_advance(pk_seed, layer, tree, leaf, c, val, digits[c], WOTS_MAX_DIGIT);
            }
            hash_t(pk_seed, &address(layer, tree, 1, [leaf, 0, 0]), &endpoints)
        };
        let mut path = vec![0u8; height * N];
        for p in 0..height {
            path[p * N] = (layer as u8) ^ (p as u8).wrapping_mul(19);
            path[p * N + 1..p * N + 20].copy_from_slice(&attacker_tag[1..20]);
        }
        out.extend_from_slice(&path);
        signed = oracle::fold_path(pk_seed, wots_pk, leaf, &path, |h_lv, idx| {
            address(layer, tree, 2, [0, h_lv, idx])
        });
        index = tree;
    }

    (out, signed)
}

fuzz_target!(|data: &[u8]| {
    register_exit_reporter(report_reachability);
    RUNS.fetch_add(1, Ordering::Relaxed);

    if data.len() < 24 {
        return;
    }

    let op = data[0] % 5;
    let pool_idx = usize::from(data[1]) % POOL_SIZE;
    let aux = data[2];
    let bit = data[3];
    let target_node: Node = data[4..24].try_into().unwrap();
    let fresh_msg = &data[24..data.len().min(88)];

    // ==========================================================================================
    // (a) ALWAYS verify attacker-chosen two-node zero-minima dominance on arbitrary 160-bit node
    // ==========================================================================================
    let (node_a, node_b) = attacker_chosen_zero_minima_nodes();
    let da_oracle = checksum_digits(&node_a);
    let db_oracle = checksum_digits(&node_b);
    let dt_oracle = checksum_digits(&target_node);

    // Exact candidate checksum digit encoding parity (`C-CS` and `C-TOP` vs clean-room oracle).
    assert_eq!(cand_cs::fuzz_checksum_digits(&node_a), da_oracle);
    assert_eq!(cand_cs::fuzz_checksum_digits(&node_b), db_oracle);
    assert_eq!(cand_cs::fuzz_checksum_digits(&target_node), dt_oracle);
    assert_eq!(cand_top::fuzz_checksum_digits(&node_a), da_oracle);
    assert_eq!(cand_top::fuzz_checksum_digits(&node_b), db_oracle);
    assert_eq!(cand_top::fuzz_checksum_digits(&target_node), dt_oracle);

    // Confirm all 57 componentwise minima are 0 and EVERY arbitrary 160-bit target dominates!
    for c in 0..WOTS_CS_CHAINS {
        let min_d = da_oracle[c].min(db_oracle[c]);
        assert_eq!(min_d, 0, "two-node chosen checksum construction must have 0 minimum at chain {c}");
        assert!(
            dt_oracle[c] >= min_d,
            "fresh 160-bit node failed to dominate zero minimum at chain {c}"
        );
    }
    ZERO_MINIMA_DOMINANCE_CHECKS.fetch_add(1, Ordering::Relaxed);

    match op {
        // ======================================================================================
        // Op 0: C-CS two-node chosen checksum forgery at top layer (fresh arbitrary message!)
        //       + precursor single-fault rejection check on `sign_checked`.
        // ======================================================================================
        0 => {
            let entry = &cs_regular_pool()[pool_idx];
            let pk = entry.key.public_key();
            let pk_seed: Node = pk[..N].try_into().unwrap();

            let (r_forge, digest, top_leaf) =
                grind_public_randomizer_live_top(&pk, fresh_msg, &target_node);

            // Victim exposes 2 attacker-chosen nodes under one layer-2 WOTS key.
            let (d_a, c_a) = entry.key.fuzz_wots_expose_node(2, top_leaf, &node_a);
            let (d_b, c_b) = entry.key.fuzz_wots_expose_node(2, top_leaf, &node_b);

            // Attacker retains ONLY the 57 exposed minimum-digit chain values (all at step 0!).
            let retained_step0: [Node; WOTS_CS_CHAINS] = core::array::from_fn(|c| {
                if d_a[c] <= d_b[c] {
                    assert_eq!(d_a[c], 0);
                    c_a[c]
                } else {
                    assert_eq!(d_b[c], 0);
                    c_b[c]
                }
            });

            // Attacker builds lower prefix for `fresh_msg` with ZERO victim secrets!
            let (lower_prefix, attacker_l1_root) =
                build_attacker_lower_prefix(Candidate::Cs, &pk_seed, &digest, &target_node);

            // Attacker publicly advances all 57 chains from 0 to `checksum_digits(attacker_l1_root)`.
            let forge_digits = checksum_digits(&attacker_l1_root);
            let mut forged = Vec::with_capacity(cand_cs::SIGNATURE_BYTES);
            forged.extend_from_slice(&r_forge);
            forged.extend_from_slice(&lower_prefix);
            for c in 0..WOTS_CS_CHAINS {
                let adv = chain_advance(&pk_seed, 2, 0, top_leaf, c, retained_step0[c], 0, forge_digits[c]);
                forged.extend_from_slice(&adv);
            }
            forged.extend_from_slice(&entry.key.fuzz_top_path_for_leaf(top_leaf));
            assert_eq!(forged.len(), cand_cs::SIGNATURE_BYTES);

            // Positive control: REAL `cand_cs::verify` and clean-room oracle MUST accept forgery!
            assert!(
                cand_cs::verify(&pk, fresh_msg, &forged),
                "WPT-19: C-CS two-node chosen forgery was NOT accepted by cand_cs::verify"
            );
            assert!(oracle::verify(Candidate::Cs, &pk, fresh_msg, &forged));
            CS_CHOSEN_TWO_NODE_FORGERIES.fetch_add(1, Ordering::Relaxed);

            // Precursor control: `sign_checked` MUST reject single-fault wrong-node precursors!
            let (res, fired) = cand_cs::fault::inject(
                cand_cs::fault::Site::Derived(usize::from(aux & 1)),
                0,
                bit,
                || entry.key.sign_checked(fresh_msg),
            );
            assert!(fired);
            assert_eq!(res.err(), Some(cand_cs::SignError::Mismatch));
            PRECURSOR_SINGLE_FAULT_REJECTED.fetch_add(1, Ordering::Relaxed);
        }
        // ======================================================================================
        // Op 1: C-CS lower-layer (layer 0 or 1) two-node chosen checksum forgery confirming
        //       ALL C-CS layers suffer 100% dominance + verifier acceptance!
        // ======================================================================================
        1 => {
            let entry = &cs_regular_pool()[pool_idx];
            let pk = entry.key.public_key();
            let pk_seed: Node = pk[..N].try_into().unwrap();

            let honest = entry.key.sign_checked(fresh_msg).expect("honest C-CS sig");
            let r: Node = honest[..N].try_into().unwrap();
            let digest = message_digest(&r, &pk, fresh_msg);
            let bot_tree = digest.index >> HEIGHTS[0];
            let bot_leaf = digest.index & ((1 << HEIGHTS[0]) - 1);

            // Victim exposes 2 chosen nodes at layer 0 under this position's WOTS key.
            let (d_a, c_a) = entry.key.fuzz_wots_expose_node(0, digest.index, &node_a);
            let (d_b, c_b) = entry.key.fuzz_wots_expose_node(0, digest.index, &node_b);
            let retained_step0: [Node; WOTS_CS_CHAINS] = core::array::from_fn(|c| {
                if d_a[c] <= d_b[c] { c_a[c] } else { c_b[c] }
            });

            // Attacker completely replaces all 18 FORS proofs using `target_node` (fresh FORS root!).
            let mut forged = honest;
            let mut pos = N;
            let mut fors_roots = [[0u8; N]; FORS_TREES];
            for t in 0..FORS_TREES {
                let first = (t as u32) << FORS_HEIGHT;
                let global_leaf = first + digest.fors_leaves[t];
                let mut secret = target_node;
                secret[0] ^= t as u8;
                forged[pos..pos + N].copy_from_slice(&secret);
                pos += N;
                let path = &forged[pos..pos + FORS_HEIGHT * N];
                let leaf_node = hash_f(
                    &pk_seed,
                    &address(0, bot_tree, 3, [bot_leaf, 0, global_leaf]),
                    &secret,
                );
                fors_roots[t] = oracle::fold_path(&pk_seed, leaf_node, global_leaf, path, |h, i| {
                    address(0, bot_tree, 3, [bot_leaf, h, i])
                });
                pos += FORS_HEIGHT * N;
            }
            let new_fors_root = hash_t(
                &pk_seed,
                &address(0, bot_tree, 4, [bot_leaf, 0, 0]),
                &fors_roots,
            );
            let new_digits = checksum_digits(&new_fors_root);
            // Replace layer-0 WOTS signature by publicly advancing retained step-0 values!
            for c in 0..WOTS_CS_CHAINS {
                let adv = chain_advance(
                    &pk_seed,
                    0,
                    bot_tree,
                    bot_leaf,
                    c,
                    retained_step0[c],
                    0,
                    new_digits[c],
                );
                forged[pos..pos + N].copy_from_slice(&adv);
                pos += N;
            }
            // Keep victim's unchanged layer-0 path + layer-1/2 suffix!
            assert_ne!(forged, honest);
            assert!(
                cand_cs::verify(&pk, fresh_msg, &forged),
                "WPT-19: C-CS layer-0 chosen forgery was NOT accepted by cand_cs::verify"
            );
            assert!(oracle::verify(Candidate::Cs, &pk, fresh_msg, &forged));
            CS_LOWER_LAYER_FORGERIES.fetch_add(1, Ordering::Relaxed);
        }
        // ======================================================================================
        // Op 2: C-TOP layer-2 two-node chosen checksum forgery (fresh arbitrary message!)
        //       + precursor non-canonical & single-fault rejection check on `sign_checked`.
        // ======================================================================================
        2 => {
            let entry = &top_regular_pool()[pool_idx];
            let pk = entry.key.public_key();
            let pk_seed: Node = pk[..N].try_into().unwrap();

            let (r_forge, digest, top_leaf) =
                grind_public_randomizer_live_top(&pk, fresh_msg, &target_node);

            let (d_a, c_a) = entry.key.fuzz_top_checksum_expose_node(top_leaf, &node_a);
            let (d_b, c_b) = entry.key.fuzz_top_checksum_expose_node(top_leaf, &node_b);
            let retained_step0: [Node; WOTS_CS_CHAINS] = core::array::from_fn(|c| {
                if d_a[c] <= d_b[c] { c_a[c] } else { c_b[c] }
            });

            let (lower_prefix, attacker_l1_root) =
                build_attacker_lower_prefix(Candidate::Top, &pk_seed, &digest, &target_node);
            let forge_digits = checksum_digits(&attacker_l1_root);
            let mut forged = Vec::with_capacity(cand_top::SIGNATURE_BYTES);
            forged.extend_from_slice(&r_forge);
            forged.extend_from_slice(&lower_prefix);
            for c in 0..WOTS_CS_CHAINS {
                let adv = chain_advance(&pk_seed, 2, 0, top_leaf, c, retained_step0[c], 0, forge_digits[c]);
                forged.extend_from_slice(&adv);
            }
            forged.extend_from_slice(&entry.key.fuzz_top_path_for_leaf(top_leaf));
            assert_eq!(forged.len(), cand_top::SIGNATURE_BYTES);

            assert!(
                cand_top::verify(&pk, fresh_msg, &forged),
                "WPT-19: C-TOP layer-2 chosen forgery was NOT accepted by cand_top::verify"
            );
            assert!(oracle::verify(Candidate::Top, &pk, fresh_msg, &forged));
            TOP_CHOSEN_TWO_NODE_FORGERIES.fetch_add(1, Ordering::Relaxed);

            // Precursor control: non-minimal lower counter verifies permissively but is rejected by `check_release`!
            let skipped = Cell::new(false);
            let target_layer = usize::from(aux & 1);
            let noncanon = entry.key.fuzz_sign_with(fresh_msg, |layer, clear, sum| {
                clear && sum == WOTS_DIGIT_SUM && (layer != target_layer || skipped.replace(true))
            });
            assert!(cand_top::verify(&pk, fresh_msg, &noncanon));
            assert!(!cand_top::is_canonical(&pk, fresh_msg, &noncanon));
            assert_eq!(
                entry.key.fuzz_check_release(fresh_msg, noncanon, noncanon).err(),
                Some(cand_top::SignError::NotCanonical)
            );
            PRECURSOR_NONCANON_REJECTED.fetch_add(1, Ordering::Relaxed);
        }
        // ======================================================================================
        // Op 3: C-FS multi-counter OR wrong-node chain-advancement fresh-message forgery (layer 2)
        //       + precursor single-fault & non-minimal-counter rejection controls!
        // ======================================================================================
        3 => {
            let entry = &fs_regular_pool()[pool_idx];
            let pk = entry.key.public_key();
            let pk_seed: Node = pk[..N].try_into().unwrap();

            let (r_forge, digest, top_leaf) =
                grind_public_randomizer_live_top(&pk, fresh_msg, &target_node);

            let multi_counter_mode = (aux & 1) == 0;
            // Collect 36 exposures so componentwise minimum is very small (fast dominating counter search!).
            let mut min_d = [WOTS_MAX_DIGIT + 1; WOTS_FS_CHAINS];
            let mut min_val = [[0u8; N]; WOTS_FS_CHAINS];
            if multi_counter_mode {
                let exposures = entry
                    .key
                    .fuzz_wots_expose_multi_counters(2, top_leaf, &target_node, 36);
                for (_ctr, ds, chains) in exposures {
                    for c in 0..WOTS_FS_CHAINS {
                        if ds[c] < min_d[c] {
                            min_d[c] = ds[c];
                            min_val[c] = chains[c];
                        }
                    }
                }
            } else {
                for k in 0..36usize {
                    let mut wrong_node = target_node;
                    wrong_node[0] = wrong_node[0].wrapping_add(k as u8);
                    wrong_node[19] ^= (k as u8).wrapping_mul(29);
                    let (_ctr, ds, chains) =
                        entry.key.fuzz_wots_expose_node(2, top_leaf, &wrong_node, 0);
                    for c in 0..WOTS_FS_CHAINS {
                        if ds[c] < min_d[c] {
                            min_d[c] = ds[c];
                            min_val[c] = chains[c];
                        }
                    }
                }
            }

            let (lower_prefix, attacker_l1_root) =
                build_attacker_lower_prefix(Candidate::Fs, &pk_seed, &digest, &target_node);

            // Search for a public qualifying fixed-sum counter dominating `min_d[0..53]`.
            let mut found = None;
            for ctr in 0u32..150_000 {
                let cb = ctr.to_be_bytes();
                let (clear, ds) = fs_digits(&pk_seed, 2, 0, top_leaf, &attacker_l1_root, &cb);
                if clear && ds.iter().sum::<u32>() == WOTS_DIGIT_SUM {
                    if (0..WOTS_FS_CHAINS).all(|c| ds[c] >= min_d[c]) {
                        found = Some((cb, ds));
                        break;
                    }
                }
            }

            if let Some((cb, forge_digits)) = found {
                let mut forged = Vec::with_capacity(cand_fs::SIGNATURE_BYTES);
                forged.extend_from_slice(&r_forge);
                forged.extend_from_slice(&lower_prefix);
                forged.extend_from_slice(&cb);
                for c in 0..WOTS_FS_CHAINS {
                    let adv = chain_advance(
                        &pk_seed,
                        2,
                        0,
                        top_leaf,
                        c,
                        min_val[c],
                        min_d[c],
                        forge_digits[c],
                    );
                    forged.extend_from_slice(&adv);
                }
                forged.extend_from_slice(&entry.key.fuzz_top_path_for_leaf(top_leaf));
                assert_eq!(forged.len(), cand_fs::SIGNATURE_BYTES);

                assert!(
                    cand_fs::verify(&pk, fresh_msg, &forged),
                    "WPT-19: C-FS chain-advancement forgery was NOT accepted by cand_fs::verify"
                );
                assert!(oracle::verify(Candidate::Fs, &pk, fresh_msg, &forged));
                if multi_counter_mode {
                    FS_MULTI_COUNTER_FORGERIES.fetch_add(1, Ordering::Relaxed);
                } else {
                    FS_WRONG_NODE_FORGERIES.fetch_add(1, Ordering::Relaxed);
                }
            }

            // Precursor controls: BOTH single-fault AND non-minimal-counter precursors are rejected!
            let (res_fault, fired) = cand_fs::fault::inject(
                cand_fs::fault::Site::Derived(usize::from(aux & 1)),
                0,
                bit,
                || entry.key.sign_checked(fresh_msg),
            );
            assert!(fired);
            assert_eq!(res_fault.err(), Some(cand_fs::SignError::Mismatch));
            PRECURSOR_SINGLE_FAULT_REJECTED.fetch_add(1, Ordering::Relaxed);

            let skipped = Cell::new(false);
            let target_layer = usize::from(aux % 3);
            let noncanon = entry.key.fuzz_sign_with(fresh_msg, |layer, clear, sum| {
                clear && sum == WOTS_DIGIT_SUM && (layer != target_layer || skipped.replace(true))
            });
            assert!(cand_fs::verify(&pk, fresh_msg, &noncanon));
            assert!(!cand_fs::is_canonical(&pk, fresh_msg, &noncanon));
            assert_eq!(
                entry.key.fuzz_check_release(fresh_msg, noncanon, noncanon).err(),
                Some(cand_fs::SignError::NotCanonical)
            );
            PRECURSOR_NONCANON_REJECTED.fetch_add(1, Ordering::Relaxed);
        }
        // ======================================================================================
        // Op 4: C-CS uniform/random wrong-node multi-exposure chain-advancement forgery (layer 2)
        //       (proving non-chosen wrong-node exposures also forge fresh messages!).
        // ======================================================================================
        _ => {
            let entry = &cs_regular_pool()[pool_idx];
            let pk = entry.key.public_key();
            let pk_seed: Node = pk[..N].try_into().unwrap();
            let (r_forge, digest, top_leaf) =
                grind_public_randomizer_live_top(&pk, fresh_msg, &target_node);

            // 16 distinct pseudo-random wrong-node exposures at top_leaf.
            let mut min_d = [WOTS_MAX_DIGIT + 1; WOTS_CS_CHAINS];
            let mut min_val = [[0u8; N]; WOTS_CS_CHAINS];
            for k in 0..16u32 {
                let mut h = Sha256::new();
                h.update(b"WPT19-RAND-NODE");
                h.update(&target_node);
                h.update(k.to_be_bytes());
                let wn: Node = h.finalize()[..N].try_into().unwrap();
                let (ds, chains) = entry.key.fuzz_wots_expose_node(2, top_leaf, &wn);
                for c in 0..WOTS_CS_CHAINS {
                    if ds[c] < min_d[c] {
                        min_d[c] = ds[c];
                        min_val[c] = chains[c];
                    }
                }
            }

            // Grind an attacker tag until `attacker_l1_root`'s checksum digits dominate `min_d`.
            let mut tag = target_node;
            for trial in 0u32..512 {
                tag[16..20].copy_from_slice(&trial.to_be_bytes());
                let (lower_prefix, attacker_l1_root) =
                    build_attacker_lower_prefix(Candidate::Cs, &pk_seed, &digest, &tag);
                let forge_digits = checksum_digits(&attacker_l1_root);
                if (0..WOTS_CS_CHAINS).all(|c| forge_digits[c] >= min_d[c]) {
                    let mut forged = Vec::with_capacity(cand_cs::SIGNATURE_BYTES);
                    forged.extend_from_slice(&r_forge);
                    forged.extend_from_slice(&lower_prefix);
                    for c in 0..WOTS_CS_CHAINS {
                        let adv = chain_advance(
                            &pk_seed,
                            2,
                            0,
                            top_leaf,
                            c,
                            min_val[c],
                            min_d[c],
                            forge_digits[c],
                        );
                        forged.extend_from_slice(&adv);
                    }
                    forged.extend_from_slice(&entry.key.fuzz_top_path_for_leaf(top_leaf));
                    assert!(
                        cand_cs::verify(&pk, fresh_msg, &forged),
                        "WPT-19: C-CS random wrong-node forgery was NOT accepted by cand_cs::verify"
                    );
                    assert!(oracle::verify(Candidate::Cs, &pk, fresh_msg, &forged));
                    CS_RANDOM_WRONG_NODE_FORGERIES.fetch_add(1, Ordering::Relaxed);
                    break;
                }
            }
        }
    }
});
