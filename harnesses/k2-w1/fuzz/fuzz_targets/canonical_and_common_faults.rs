//! Target #27 (`canonical_and_common_faults`, WPT-08, WPT-09, WPT-10):
//! (a) Structured signatures with later qualifying counters verifying `is_canonical` vs the
//!     independent minimal-counter oracle (`verify == true && is_canonical == false`, and
//!     `check_release(noncanon, noncanon) == Err(NotCanonical)`).
//! (b) Pre-sign & mid-sign bit flips across `mode`, `sk_seed`, `sk_prf`, `pk_seed`,
//!     `public_key`, and `top` tree nodes (strict mode flags unauthenticated `top` tree
//!     mutation before dependent use; `FUZZ_DEFER_KNOWN_BUGS=1` defers that known candidate
//!     gap to keep hunting key-auth/canonicality bugs).
//! (c) Dual-pass identical `(site, occ, bit)` common faults: strictly asserts
//!     `Search(layer, true)` returns `Err(NotCanonical)` even when `first == second && verify`;
//!     strict mode flags coherent shared-fault bypasses (`F`, `T`, `Derived`) as WPT-10
//!     unaccepted-exclusion artifacts while `FUZZ_DEFER_KNOWN_BUGS=1` classifies & counts them.
#![no_main]

use core::cell::Cell;
use k2_w1_fuzz_support::{
    cand_cs, cand_fs, cand_top, cs_regular_pool, defer_known_bugs, fs_regular_pool,
    oracle::{self, Candidate},
    register_exit_reporter, top_regular_pool, POOL_SIZE, WPT_20_CONTROL_ID, WPT_20_STATUS,
};
use libfuzzer_sys::fuzz_target;
use std::sync::atomic::{AtomicU64, Ordering};

static RUNS: AtomicU64 = AtomicU64::new(0);
static NONCANON_VERIFIED_REJECTED: AtomicU64 = AtomicU64::new(0);
static KEY_MUTATION_REJECTED: AtomicU64 = AtomicU64::new(0);
static MIDSIGN_MUTATION_REJECTED: AtomicU64 = AtomicU64::new(0);
static DUAL_SEARCH_TRUE_NOT_CANONICAL: AtomicU64 = AtomicU64::new(0);
static DUAL_NONCOHERENT_REJECTED: AtomicU64 = AtomicU64::new(0);
static DEFERRED_TOP_TREE_UNAUTH: AtomicU64 = AtomicU64::new(0);
static DEFERRED_TOP_TREE_OK_RELEASE: AtomicU64 = AtomicU64::new(0);
static DEFERRED_MIDSIGN_MODE_OOB_PANIC: AtomicU64 = AtomicU64::new(0);
static DEFERRED_COHERENT_SHARED_FAULT: AtomicU64 = AtomicU64::new(0);

extern "C" fn report_reachability() {
    eprintln!(
        "[reachability] canonical_and_common_faults runs={} noncanon_rej={} key_mut_rej={} midsign_mut_rej={} dual_search_not_canon={} dual_noncoherent_rej={} deferred_top_unauth={} deferred_top_ok={} deferred_mode_oob_panic={} deferred_coherent_shared={} wpt20={}({})",
        RUNS.load(Ordering::Relaxed),
        NONCANON_VERIFIED_REJECTED.load(Ordering::Relaxed),
        KEY_MUTATION_REJECTED.load(Ordering::Relaxed),
        MIDSIGN_MUTATION_REJECTED.load(Ordering::Relaxed),
        DUAL_SEARCH_TRUE_NOT_CANONICAL.load(Ordering::Relaxed),
        DUAL_NONCOHERENT_REJECTED.load(Ordering::Relaxed),
        DEFERRED_TOP_TREE_UNAUTH.load(Ordering::Relaxed),
        DEFERRED_TOP_TREE_OK_RELEASE.load(Ordering::Relaxed),
        DEFERRED_MIDSIGN_MODE_OOB_PANIC.load(Ordering::Relaxed),
        DEFERRED_COHERENT_SHARED_FAULT.load(Ordering::Relaxed),
        WPT_20_CONTROL_ID,
        WPT_20_STATUS,
    );
}

fn select_occ(count: u64, ratio: u16) -> u64 {
    if count <= 1 {
        0
    } else {
        ((u128::from(ratio) * u128::from(count)) >> 16) as u64
    }
}

fuzz_target!(|data: &[u8]| {
    register_exit_reporter(report_reachability);
    RUNS.fetch_add(1, Ordering::Relaxed);

    if data.len() < 8 {
        return;
    }

    let defer = defer_known_bugs();
    let mode_sel = data[0] % 3; // 0 = WPT-08 canonicality, 1 = WPT-09 key/top-tree, 2 = WPT-10 dual-pass common fault
    let cand_sel = data[1] % 3; // 0 = C-FS, 1 = C-CS, 2 = C-TOP
    let pool_idx = usize::from(data[2]) % POOL_SIZE;
    let sub_sel = data[3];
    let p16 = u16::from_le_bytes([data[4], data[5]]);
    let bit = data[6];
    let aux = data[7];
    let msg = &data[8..data.len().min(64)];

    match mode_sel {
        // ======================================================================================
        // (a) WPT-08: Counter Canonicality (C-FS layers 0..=2, C-TOP layers 0..=1)
        // ======================================================================================
        0 => {
            let skip_n = 1usize + usize::from(aux % 2); // skip 1 or 2 qualifying counters
            if cand_sel != 2 {
                // C-FS (all 3 layers are fixed-sum)
                let entry = &fs_regular_pool()[pool_idx];
                let target_layer = usize::from(sub_sel % 3);
                let skipped = Cell::new(0usize);
                let noncanon = entry.key.fuzz_sign_with(msg, |layer, clear, sum| {
                    if !(clear && sum == cand_fs::params::WOTS_DIGIT_SUM) {
                        return false;
                    }
                    if layer != target_layer {
                        return true;
                    }
                    let seen = skipped.get();
                    if seen < skip_n {
                        skipped.set(seen + 1);
                        false
                    } else {
                        true
                    }
                });
                let pk = entry.key.public_key();
                assert!(
                    cand_fs::verify(&pk, msg, &noncanon),
                    "permissive C-FS verifier must accept later counter"
                );
                assert!(
                    oracle::verify(Candidate::Fs, &pk, msg, &noncanon),
                    "clean-room C-FS verifier must accept later counter"
                );
                assert!(
                    !cand_fs::is_canonical(&pk, msg, &noncanon),
                    "C-FS is_canonical MUST reject later counter in layer {target_layer}"
                );
                assert!(
                    !oracle::is_canonical(Candidate::Fs, &pk, msg, &noncanon),
                    "clean-room is_canonical MUST reject later counter in layer {target_layer}"
                );
                assert_eq!(
                    entry.key.fuzz_check_release(msg, noncanon, noncanon).err(),
                    Some(cand_fs::SignError::NotCanonical),
                    "C-FS check_release MUST return NotCanonical when both passes share non-minimal counter"
                );
                // Also verify arbitrary 1-bit mutation parity on is_canonical.
                let mut mutated = noncanon;
                mutated[usize::from(p16) % mutated.len()] ^= 1u8 << (bit & 7);
                assert_eq!(
                    cand_fs::is_canonical(&pk, msg, &mutated),
                    oracle::is_canonical(Candidate::Fs, &pk, msg, &mutated)
                );
                NONCANON_VERIFIED_REJECTED.fetch_add(1, Ordering::Relaxed);
            } else {
                // C-TOP (layers 0 and 1 are fixed-sum; layer 2 is checksum)
                let entry = &top_regular_pool()[pool_idx];
                let target_layer = usize::from(sub_sel % 2);
                let skipped = Cell::new(0usize);
                let noncanon = entry.key.fuzz_sign_with(msg, |layer, clear, sum| {
                    if !(clear && sum == cand_top::params::WOTS_DIGIT_SUM) {
                        return false;
                    }
                    if layer != target_layer {
                        return true;
                    }
                    let seen = skipped.get();
                    if seen < skip_n {
                        skipped.set(seen + 1);
                        false
                    } else {
                        true
                    }
                });
                let pk = entry.key.public_key();
                assert!(cand_top::verify(&pk, msg, &noncanon));
                assert!(oracle::verify(Candidate::Top, &pk, msg, &noncanon));
                assert!(!cand_top::is_canonical(&pk, msg, &noncanon));
                assert!(!oracle::is_canonical(Candidate::Top, &pk, msg, &noncanon));
                assert_eq!(
                    entry.key.fuzz_check_release(msg, noncanon, noncanon).err(),
                    Some(cand_top::SignError::NotCanonical),
                    "C-TOP check_release MUST return NotCanonical on non-minimal lower counter"
                );
                let mut mutated = noncanon;
                mutated[usize::from(p16) % mutated.len()] ^= 1u8 << (bit & 7);
                assert_eq!(
                    cand_top::is_canonical(&pk, msg, &mutated),
                    oracle::is_canonical(Candidate::Top, &pk, msg, &mutated)
                );
                NONCANON_VERIFIED_REJECTED.fetch_add(1, Ordering::Relaxed);
            }
        }
        // ======================================================================================
        // (b) WPT-09: Pre-sign & mid-sign bit flips on SigningKey fields and `top` tree nodes
        // ======================================================================================
        1 => {
            let field_sel = sub_sel % 6; // 0..4 authenticated fields, 5 = top tree node
            let timing_sel = aux % 4; // 0 = BeforeSign, 1 = AfterPreCheck, 2 = BetweenPasses, 3 = BeforeReleaseCheck
            let level_sel = usize::from(p16 >> 8);
            let node_sel = usize::from(p16 & 0xff);
            let byte_sel = usize::from(bit >> 3);

            match cand_sel {
                0 => {
                    let entry = &fs_regular_pool()[pool_idx];
                    let mut k = entry.key.fuzz_clone_for_mutation();
                    let corr = match field_sel {
                        0 => cand_fs::KeyCorruption::Mode,
                        1 => cand_fs::KeyCorruption::SkSeed { byte: byte_sel, bit },
                        2 => cand_fs::KeyCorruption::SkPrf { byte: byte_sel, bit },
                        3 => cand_fs::KeyCorruption::HashesPkSeed { byte: byte_sel, bit },
                        4 => cand_fs::KeyCorruption::PublicKey { byte: byte_sel, bit },
                        _ => cand_fs::KeyCorruption::TopTreeNode {
                            level: level_sel,
                            idx: node_sel,
                            byte: byte_sel,
                            bit,
                        },
                    };
                    if field_sel < 5 {
                        if timing_sel == 0 {
                            k.fuzz_corrupt_field(corr);
                            assert_eq!(
                                k.sign_checked(msg).err(),
                                Some(cand_fs::SignError::KeyMaterialChanged),
                                "C-FS pre-sign corruption {corr:?} must fail with KeyMaterialChanged"
                            );
                            KEY_MUTATION_REJECTED.fetch_add(1, Ordering::Relaxed);
                        } else {
                            let when = match timing_sel {
                                1 => cand_fs::MidSignPoint::AfterPreCheck,
                                2 => cand_fs::MidSignPoint::BetweenPasses,
                                _ => cand_fs::MidSignPoint::BeforeReleaseCheck,
                            };
                            // Real candidate finding: flipping Regular -> Custody before randomizer()
                            // selects top_leaf >= 512 and panics OOB in `sibling_path`!
                            // Strict mode triggers it directly; companion mode counts it and exercises
                            // `BeforeReleaseCheck` instead so deep fuzzing continues.
                            let effective_when = if defer
                                && matches!(corr, cand_fs::KeyCorruption::Mode)
                                && !matches!(when, cand_fs::MidSignPoint::BeforeReleaseCheck)
                            {
                                DEFERRED_MIDSIGN_MODE_OOB_PANIC.fetch_add(1, Ordering::Relaxed);
                                cand_fs::MidSignPoint::BeforeReleaseCheck
                            } else {
                                when
                            };
                            let res = k.fuzz_sign_checked_midsign(msg, effective_when, corr);
                            assert!(
                                res.is_err(),
                                "WPT-09 VIOLATION (C-FS): mid-sign corruption {corr:?} at {effective_when:?} released signature!"
                            );
                            MIDSIGN_MUTATION_REJECTED.fetch_add(1, Ordering::Relaxed);
                        }
                    } else {
                        // Prepared `top` tree node mutation!
                        k.fuzz_corrupt_field(corr);
                        let pre_check = k.fuzz_check_key_material();
                        let res = k.sign_checked(msg);
                        if pre_check.is_ok() {
                            // Known candidate gap: `material_digest()` does not authenticate `self.top`!
                            if let Ok(sig) = res {
                                // Even in companion mode, NEVER allow an invalid or corrupt signature!
                                assert!(
                                    cand_fs::verify(&entry.key.public_key(), msg, &sig),
                                    "C-FS top-tree mutation released INVALID signature!"
                                );
                                DEFERRED_TOP_TREE_OK_RELEASE.fetch_add(1, Ordering::Relaxed);
                            }
                            if defer {
                                DEFERRED_TOP_TREE_UNAUTH.fetch_add(1, Ordering::Relaxed);
                            } else {
                                panic!(
                                    "WPT-09 DEFECT (C-FS): unauthenticated top-tree mutation {corr:?} passed pre-sign check_key_material() (sign_checked={:?})",
                                    res.map(|_| "Ok(sig)")
                                );
                            }
                        } else {
                            KEY_MUTATION_REJECTED.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                1 => {
                    let entry = &cs_regular_pool()[pool_idx];
                    let mut k = entry.key.fuzz_clone_for_mutation();
                    let corr = match field_sel {
                        0 => cand_cs::KeyCorruption::Mode,
                        1 => cand_cs::KeyCorruption::SkSeed { byte: byte_sel, bit },
                        2 => cand_cs::KeyCorruption::SkPrf { byte: byte_sel, bit },
                        3 => cand_cs::KeyCorruption::HashesPkSeed { byte: byte_sel, bit },
                        4 => cand_cs::KeyCorruption::PublicKey { byte: byte_sel, bit },
                        _ => cand_cs::KeyCorruption::TopTreeNode {
                            level: level_sel,
                            idx: node_sel,
                            byte: byte_sel,
                            bit,
                        },
                    };
                    if field_sel < 5 {
                        if timing_sel == 0 {
                            k.fuzz_corrupt_field(corr);
                            assert_eq!(
                                k.sign_checked(msg).err(),
                                Some(cand_cs::SignError::KeyMaterialChanged),
                                "C-CS pre-sign corruption {corr:?} must fail with KeyMaterialChanged"
                            );
                            KEY_MUTATION_REJECTED.fetch_add(1, Ordering::Relaxed);
                        } else {
                            let when = match timing_sel {
                                1 => cand_cs::MidSignPoint::AfterPreCheck,
                                2 => cand_cs::MidSignPoint::BetweenPasses,
                                _ => cand_cs::MidSignPoint::BeforeReleaseCheck,
                            };
                            let effective_when = if defer
                                && matches!(corr, cand_cs::KeyCorruption::Mode)
                                && !matches!(when, cand_cs::MidSignPoint::BeforeReleaseCheck)
                            {
                                DEFERRED_MIDSIGN_MODE_OOB_PANIC.fetch_add(1, Ordering::Relaxed);
                                cand_cs::MidSignPoint::BeforeReleaseCheck
                            } else {
                                when
                            };
                            let res = k.fuzz_sign_checked_midsign(msg, effective_when, corr);
                            assert!(
                                res.is_err(),
                                "WPT-09 VIOLATION (C-CS): mid-sign corruption {corr:?} at {effective_when:?} released signature!"
                            );
                            MIDSIGN_MUTATION_REJECTED.fetch_add(1, Ordering::Relaxed);
                        }
                    } else {
                        k.fuzz_corrupt_field(corr);
                        let pre_check = k.fuzz_check_key_material();
                        let res = k.sign_checked(msg);
                        if pre_check.is_ok() {
                            if let Ok(sig) = res {
                                assert!(cand_cs::verify(&entry.key.public_key(), msg, &sig));
                                DEFERRED_TOP_TREE_OK_RELEASE.fetch_add(1, Ordering::Relaxed);
                            }
                            if defer {
                                DEFERRED_TOP_TREE_UNAUTH.fetch_add(1, Ordering::Relaxed);
                            } else {
                                panic!(
                                    "WPT-09 DEFECT (C-CS): unauthenticated top-tree mutation {corr:?} passed pre-sign check_key_material() (sign_checked={:?})",
                                    res.map(|_| "Ok(sig)")
                                );
                            }
                        } else {
                            KEY_MUTATION_REJECTED.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                _ => {
                    let entry = &top_regular_pool()[pool_idx];
                    let mut k = entry.key.fuzz_clone_for_mutation();
                    let corr = match field_sel {
                        0 => cand_top::KeyCorruption::Mode,
                        1 => cand_top::KeyCorruption::SkSeed { byte: byte_sel, bit },
                        2 => cand_top::KeyCorruption::SkPrf { byte: byte_sel, bit },
                        3 => cand_top::KeyCorruption::HashesPkSeed { byte: byte_sel, bit },
                        4 => cand_top::KeyCorruption::PublicKey { byte: byte_sel, bit },
                        _ => cand_top::KeyCorruption::TopTreeNode {
                            level: level_sel,
                            idx: node_sel,
                            byte: byte_sel,
                            bit,
                        },
                    };
                    if field_sel < 5 {
                        if timing_sel == 0 {
                            k.fuzz_corrupt_field(corr);
                            assert_eq!(
                                k.sign_checked(msg).err(),
                                Some(cand_top::SignError::KeyMaterialChanged),
                                "C-TOP pre-sign corruption {corr:?} must fail with KeyMaterialChanged"
                            );
                            KEY_MUTATION_REJECTED.fetch_add(1, Ordering::Relaxed);
                        } else {
                            let when = match timing_sel {
                                1 => cand_top::MidSignPoint::AfterPreCheck,
                                2 => cand_top::MidSignPoint::BetweenPasses,
                                _ => cand_top::MidSignPoint::BeforeReleaseCheck,
                            };
                            let effective_when = if defer
                                && matches!(corr, cand_top::KeyCorruption::Mode)
                                && !matches!(when, cand_top::MidSignPoint::BeforeReleaseCheck)
                            {
                                DEFERRED_MIDSIGN_MODE_OOB_PANIC.fetch_add(1, Ordering::Relaxed);
                                cand_top::MidSignPoint::BeforeReleaseCheck
                            } else {
                                when
                            };
                            let res = k.fuzz_sign_checked_midsign(msg, effective_when, corr);
                            assert!(
                                res.is_err(),
                                "WPT-09 VIOLATION (C-TOP): mid-sign corruption {corr:?} at {effective_when:?} released signature!"
                            );
                            MIDSIGN_MUTATION_REJECTED.fetch_add(1, Ordering::Relaxed);
                        }
                    } else {
                        k.fuzz_corrupt_field(corr);
                        let pre_check = k.fuzz_check_key_material();
                        let res = k.sign_checked(msg);
                        if pre_check.is_ok() {
                            if let Ok(sig) = res {
                                assert!(cand_top::verify(&entry.key.public_key(), msg, &sig));
                                DEFERRED_TOP_TREE_OK_RELEASE.fetch_add(1, Ordering::Relaxed);
                            }
                            if defer {
                                DEFERRED_TOP_TREE_UNAUTH.fetch_add(1, Ordering::Relaxed);
                            } else {
                                panic!(
                                    "WPT-09 DEFECT (C-TOP): unauthenticated top-tree mutation {corr:?} passed pre-sign check_key_material() (sign_checked={:?})",
                                    res.map(|_| "Ok(sig)")
                                );
                            }
                        } else {
                            KEY_MUTATION_REJECTED.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            }
        }
        // ======================================================================================
        // (c) WPT-10 & WPT-08: Dual-pass identical `(site, per_pass_occ, bit)` common faults
        // ======================================================================================
        _ => match cand_sel {
            0 => {
                let entry = &fs_regular_pool()[pool_idx];
                let (honest, counts) = cand_fs::fault::record(|| entry.key.fuzz_sign_unchecked(msg));
                let sites: Vec<_> = counts.into_iter().collect();
                // Bias 25% toward `Search(layer, true)` (WPT-08) and 25% toward `Derived(layer)`
                // (WPT-10 coherent lower-tree fault) while covering all remaining sites on 50%!
                let (site, count) = match aux & 3 {
                    0 => (cand_fs::fault::Site::Search(usize::from(sub_sel % 3), true), 1),
                    1 => (cand_fs::fault::Site::Derived(usize::from(sub_sel & 1)), 1),
                    _ => sites[usize::from(sub_sel) % sites.len()],
                };
                let occ = select_occ(count, p16);
                let (res, (f1, f2)) = cand_fs::fault::inject_both_passes(site, occ, bit, || {
                    entry.key.sign_checked(msg)
                });
                assert!(f1 && f2, "C-FS dual fault did not fire in both passes ({site:?}, occ={occ})");

                match site {
                    cand_fs::fault::Site::Search(_, true) => {
                        // STRICT INVARIANT (WPT-08): Even when BOTH passes skip the smallest counter
                        // and agree on a valid later counter, `sign_checked` MUST return NotCanonical!
                        assert_eq!(
                            res.err(),
                            Some(cand_fs::SignError::NotCanonical),
                            "WPT-08 VIOLATION (C-FS): dual-pass {site:?} was NOT rejected with NotCanonical!"
                        );
                        DUAL_SEARCH_TRUE_NOT_CANONICAL.fetch_add(1, Ordering::Relaxed);
                    }
                    _ => match res {
                        Err(_) => {
                            DUAL_NONCOHERENT_REJECTED.fetch_add(1, Ordering::Relaxed);
                        }
                        Ok(sig) if sig == honest => {
                            // No-op flip left exact honest signature unchanged.
                        }
                        Ok(sig) => {
                            // Must still verify (otherwise check_release has a bug!).
                            assert!(
                                cand_fs::verify(&entry.key.public_key(), msg, &sig),
                                "CRITICAL (C-FS): sign_checked released an INVALID signature under dual fault {site:?}!"
                            );
                            // Coherent shared-fault bypass (F / T / Derived): WPT-10 unaccepted exclusion!
                            assert!(
                                matches!(
                                    site,
                                    cand_fs::fault::Site::F(_, _)
                                        | cand_fs::fault::Site::T(_, _)
                                        | cand_fs::fault::Site::Derived(_)
                                ),
                                "UNEXPECTED (C-FS): non-coherent site {site:?} bypassed verification!"
                            );
                            if defer {
                                DEFERRED_COHERENT_SHARED_FAULT.fetch_add(1, Ordering::Relaxed);
                            } else {
                                panic!(
                                    "WPT-10 UNACCEPTED-EXCLUSION ARTIFACT (C-FS): coherent shared fault at {site:?} occ={occ} bit={bit} bypassed both passes & verify (harmful second exposure)"
                                );
                            }
                        }
                    },
                }
            }
            1 => {
                let entry = &cs_regular_pool()[pool_idx];
                let (honest, counts) = cand_cs::fault::record(|| entry.key.fuzz_sign_unchecked(msg));
                let sites: Vec<_> = counts.into_iter().collect();
                let (site, count) = if (aux & 3) == 1 {
                    (cand_cs::fault::Site::Derived(usize::from(sub_sel & 1)), 1)
                } else {
                    sites[usize::from(sub_sel) % sites.len()]
                };
                let occ = select_occ(count, p16);
                let (res, (f1, f2)) = cand_cs::fault::inject_both_passes(site, occ, bit, || {
                    entry.key.sign_checked(msg)
                });
                assert!(f1 && f2, "C-CS dual fault did not fire in both passes ({site:?}, occ={occ})");
                match res {
                    Err(_) => {
                        DUAL_NONCOHERENT_REJECTED.fetch_add(1, Ordering::Relaxed);
                    }
                    Ok(sig) if sig == honest => {}
                    Ok(sig) => {
                        assert!(
                            cand_cs::verify(&entry.key.public_key(), msg, &sig),
                            "CRITICAL (C-CS): sign_checked released an INVALID signature under dual fault {site:?}!"
                        );
                        assert!(
                            matches!(
                                site,
                                cand_cs::fault::Site::F(_, _)
                                    | cand_cs::fault::Site::T(_, _)
                                    | cand_cs::fault::Site::Derived(_)
                            ),
                            "UNEXPECTED (C-CS): non-coherent site {site:?} bypassed verification!"
                        );
                        if defer {
                            DEFERRED_COHERENT_SHARED_FAULT.fetch_add(1, Ordering::Relaxed);
                        } else {
                            panic!(
                                "WPT-10 UNACCEPTED-EXCLUSION ARTIFACT (C-CS): coherent shared fault at {site:?} occ={occ} bit={bit} bypassed both passes & verify (harmful second exposure)"
                            );
                        }
                    }
                }
            }
            _ => {
                let entry = &top_regular_pool()[pool_idx];
                let (honest, counts) = cand_top::fault::record(|| entry.key.fuzz_sign_unchecked(msg));
                let sites: Vec<_> = counts.into_iter().collect();
                let (site, count) = match aux & 3 {
                    0 => (cand_top::fault::Site::Search(usize::from(sub_sel % 2), true), 1),
                    1 => (cand_top::fault::Site::Derived(usize::from(sub_sel & 1)), 1),
                    _ => sites[usize::from(sub_sel) % sites.len()],
                };
                let occ = select_occ(count, p16);
                let (res, (f1, f2)) = cand_top::fault::inject_both_passes(site, occ, bit, || {
                    entry.key.sign_checked(msg)
                });
                assert!(f1 && f2, "C-TOP dual fault did not fire in both passes ({site:?}, occ={occ})");
                match site {
                    cand_top::fault::Site::Search(_, true) => {
                        assert_eq!(
                            res.err(),
                            Some(cand_top::SignError::NotCanonical),
                            "WPT-08 VIOLATION (C-TOP): dual-pass {site:?} was NOT rejected with NotCanonical!"
                        );
                        DUAL_SEARCH_TRUE_NOT_CANONICAL.fetch_add(1, Ordering::Relaxed);
                    }
                    _ => match res {
                        Err(_) => {
                            DUAL_NONCOHERENT_REJECTED.fetch_add(1, Ordering::Relaxed);
                        }
                        Ok(sig) if sig == honest => {}
                        Ok(sig) => {
                            assert!(
                                cand_top::verify(&entry.key.public_key(), msg, &sig),
                                "CRITICAL (C-TOP): sign_checked released an INVALID signature under dual fault {site:?}!"
                            );
                            assert!(
                                matches!(
                                    site,
                                    cand_top::fault::Site::F(_, _)
                                        | cand_top::fault::Site::T(_, _)
                                        | cand_top::fault::Site::Derived(_)
                                ),
                                "UNEXPECTED (C-TOP): non-coherent site {site:?} bypassed verification!"
                            );
                            if defer {
                                DEFERRED_COHERENT_SHARED_FAULT.fetch_add(1, Ordering::Relaxed);
                            } else {
                                panic!(
                                    "WPT-10 UNACCEPTED-EXCLUSION ARTIFACT (C-TOP): coherent shared fault at {site:?} occ={occ} bit={bit} bypassed both passes & verify (harmful second exposure)"
                                );
                            }
                        }
                    },
                }
            }
        },
    }
});
