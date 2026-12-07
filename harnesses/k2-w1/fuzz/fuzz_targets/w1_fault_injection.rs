//! Target #26 (`w1_fault_injection`, WPT-03, WPT-04, WPT-05, WPT-06):
//! Drives all 3 K2/W1 candidates (`C-FS`, `C-CS`, `C-TOP`) with single transient fault
//! injection across EVERY fault site class (11 for C-FS/C-TOP, 8 for C-CS) in pass 1,
//! pass 2, or key generation, plus arbitrary byte-diff injection at any `[0..SIGNATURE_BYTES)`
//! offset between pass 1 & pass 2, plus pass-1/pass-2 state isolation verification.
//!
//! Runs 100% CLEAN in STRICT mode!
#![no_main]

use k2_w1_fuzz_support::{
    cand_cs, cand_fs, cand_top, cs_regular_pool, fs_regular_pool,
    oracle::SECRET_KEY_BYTES,
    pool_secret, register_exit_reporter, top_regular_pool, POOL_SIZE, WPT_20_CONTROL_ID,
    WPT_20_STATUS,
};
use libfuzzer_sys::fuzz_target;
use std::sync::atomic::{AtomicU64, Ordering};

static RUNS: AtomicU64 = AtomicU64::new(0);
static PASS1_FAULTS_WITHHELD: AtomicU64 = AtomicU64::new(0);
static PASS2_FAULTS_WITHHELD: AtomicU64 = AtomicU64::new(0);
static KEYGEN_FAULTS_WITHHELD: AtomicU64 = AtomicU64::new(0);
static BYTE_DIFF_MISMATCHES: AtomicU64 = AtomicU64::new(0);
static PASS_ISOLATION_CHECKS: AtomicU64 = AtomicU64::new(0);
static UNCHECKED_NEG_CTRL_VALID_CHANGED: AtomicU64 = AtomicU64::new(0);
static HONEST_UNCHANGED_PASSTHROUGH: AtomicU64 = AtomicU64::new(0);

extern "C" fn report_reachability() {
    eprintln!(
        "[reachability] w1_fault_injection runs={} pass1_withheld={} pass2_withheld={} keygen_withheld={} byte_diff_mismatch={} pass_isolation={} neg_ctrl_valid_changed={} honest_passthrough={} wpt20={}({})",
        RUNS.load(Ordering::Relaxed),
        PASS1_FAULTS_WITHHELD.load(Ordering::Relaxed),
        PASS2_FAULTS_WITHHELD.load(Ordering::Relaxed),
        KEYGEN_FAULTS_WITHHELD.load(Ordering::Relaxed),
        BYTE_DIFF_MISMATCHES.load(Ordering::Relaxed),
        PASS_ISOLATION_CHECKS.load(Ordering::Relaxed),
        UNCHECKED_NEG_CTRL_VALID_CHANGED.load(Ordering::Relaxed),
        HONEST_UNCHANGED_PASSTHROUGH.load(Ordering::Relaxed),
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

    let cand_sel = data[0] % 3;
    let phase = data[1] % 6; // 0=Pass1, 1=Pass2, 2=KeygenP1, 3=KeygenP2, 4=ByteDiff, 5=PassIsolation
    let pool_idx = usize::from(data[2]) % POOL_SIZE;
    let site_sel = usize::from(data[3]);
    let occ_ratio = u16::from_le_bytes([data[4], data[5]]);
    let bit = data[6];
    let diff_off_raw = u16::from_le_bytes([data[4], data[5]]) as usize;
    let do_neg_ctrl = (data[7] & 0x03) == 0;
    let msg = &data[8..data.len().min(72)];

    match cand_sel {
        // ========================== C-FS/K2/W1 (11 fault site classes) ==========================
        0 => {
            let entry = &fs_regular_pool()[pool_idx];
            match phase {
                // Pass 1 or Pass 2 single transient signing fault (WPT-05).
                0 | 1 => {
                    let (honest, counts) =
                        cand_fs::fault::record(|| entry.key.fuzz_sign_unchecked(msg));
                    let sites: Vec<_> = counts.into_iter().collect();
                    assert!(!sites.is_empty());
                    let (site, count) = sites[site_sel % sites.len()];
                    let occ_in_pass = select_occ(count, occ_ratio);
                    let occurrence = if phase == 0 {
                        occ_in_pass
                    } else {
                        count + occ_in_pass
                    };

                    let (res, fired) = cand_fs::fault::inject(site, occurrence, bit, || {
                        entry.key.sign_checked(msg)
                    });
                    if phase == 1 {
                        assert!(fired, "C-FS pass-2 fault failed to fire at {site:?} occ={occurrence}");
                    }
                    match res {
                        Ok(sig) => {
                            assert_eq!(
                                sig, honest,
                                "WPT-05 VIOLATION (C-FS): faulted sign_checked released changed bytes at {site:?} occ={occurrence} bit={bit}"
                            );
                            HONEST_UNCHANGED_PASSTHROUGH.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(_) => {
                            if phase == 0 {
                                PASS1_FAULTS_WITHHELD.fetch_add(1, Ordering::Relaxed);
                            } else {
                                PASS2_FAULTS_WITHHELD.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }

                    // Negative control: unchecked single pass may release verifier-valid changed sig!
                    if do_neg_ctrl {
                        let (faulty, neg_fired) = cand_fs::fault::inject(site, occ_in_pass, bit, || {
                            entry.key.fuzz_sign_unchecked(msg)
                        });
                        if neg_fired && faulty != honest && cand_fs::verify(&entry.key.public_key(), msg, &faulty) {
                            UNCHECKED_NEG_CTRL_VALID_CHANGED.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                // Keygen Pass 1 or Pass 2 single transient fault (WPT-03, WPT-05).
                2 | 3 => {
                    let mut secret = pool_secret(pool_idx);
                    if data.len() >= 12 {
                        secret[0] ^= data[8];
                        secret[1] ^= data[9];
                    }
                    let (honest_key, counts) = cand_fs::fault::record(|| {
                        cand_fs::SigningKey::fuzz_from_secret_unchecked(
                            cand_fs::KeyMode::Regular,
                            secret,
                        )
                    });
                    let sites: Vec<_> = counts.into_iter().collect();
                    let (site, count) = sites[site_sel % sites.len()];
                    let occ_in_pass = select_occ(count, occ_ratio);
                    let occurrence = if phase == 2 {
                        occ_in_pass
                    } else {
                        count + occ_in_pass
                    };
                    let (res, fired) = cand_fs::fault::inject(site, occurrence, bit, || {
                        cand_fs::SigningKey::from_secret_checked(cand_fs::KeyMode::Regular, secret)
                    });
                    assert!(fired, "C-FS keygen fault did not fire at {site:?} occ={occurrence}");
                    match res {
                        Ok(k) => {
                            assert_eq!(k.public_key(), honest_key.public_key());
                            assert_eq!(k.fuzz_top_levels(), honest_key.fuzz_top_levels());
                            HONEST_UNCHANGED_PASSTHROUGH.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(e) => {
                            assert_eq!(e, cand_fs::SignError::Mismatch);
                            KEYGEN_FAULTS_WITHHELD.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                // Arbitrary [0..SIGNATURE_BYTES) byte diff between pass 1 & pass 2 (WPT-06).
                4 => {
                    let honest = entry.key.fuzz_sign_unchecked(msg);
                    let off = diff_off_raw % cand_fs::SIGNATURE_BYTES;
                    let mask = 1u8 << (bit & 7);
                    let (mut first, mut second) = (honest, honest);
                    if (bit & 0x80) == 0 {
                        first[off] ^= mask;
                    } else {
                        second[off] ^= mask;
                    }
                    let res = entry.key.fuzz_check_release(msg, first, second);
                    assert_eq!(
                        res.err(),
                        Some(cand_fs::SignError::Mismatch),
                        "WPT-06 VIOLATION (C-FS): 1-bit diff at offset {off} did not fail with Mismatch"
                    );
                    BYTE_DIFF_MISMATCHES.fetch_add(1, Ordering::Relaxed);
                }
                // Pass-1 fault MUST NEVER mutate pass-2 state or SigningKey (WPT-04).
                _ => {
                    let (honest, counts) =
                        cand_fs::fault::record(|| entry.key.fuzz_sign_unchecked(msg));
                    let sites: Vec<_> = counts.into_iter().collect();
                    let (site, count) = sites[site_sel % sites.len()];
                    let occ = select_occ(count, occ_ratio);
                    let pk_before = entry.key.public_key();
                    let (_faulty_p1, fired) = cand_fs::fault::inject(site, occ, bit, || {
                        entry.key.fuzz_sign_unchecked(msg)
                    });
                    assert!(fired);
                    let clean_p2 = entry.key.fuzz_sign_unchecked(msg);
                    assert_eq!(clean_p2, honest, "WPT-04 VIOLATION (C-FS): pass-1 fault leaked into pass-2!");
                    assert_eq!(entry.key.public_key(), pk_before);
                    assert!(entry.key.fuzz_check_key_material().is_ok());
                    PASS_ISOLATION_CHECKS.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        // ========================== C-CS/K2/W1 (8 fault site classes) ===========================
        1 => {
            let entry = &cs_regular_pool()[pool_idx];
            match phase {
                0 | 1 => {
                    let (honest, counts) =
                        cand_cs::fault::record(|| entry.key.fuzz_sign_unchecked(msg));
                    let sites: Vec<_> = counts.into_iter().collect();
                    assert!(!sites.is_empty());
                    let (site, count) = sites[site_sel % sites.len()];
                    let occ_in_pass = select_occ(count, occ_ratio);
                    let occurrence = if phase == 0 {
                        occ_in_pass
                    } else {
                        count + occ_in_pass
                    };

                    let (res, fired) = cand_cs::fault::inject(site, occurrence, bit, || {
                        entry.key.sign_checked(msg)
                    });
                    if phase == 1 {
                        assert!(fired, "C-CS pass-2 fault failed to fire at {site:?} occ={occurrence}");
                    }
                    match res {
                        Ok(sig) => {
                            assert_eq!(
                                sig, honest,
                                "WPT-05 VIOLATION (C-CS): faulted sign_checked released changed bytes at {site:?} occ={occurrence} bit={bit}"
                            );
                            HONEST_UNCHANGED_PASSTHROUGH.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(_) => {
                            if phase == 0 {
                                PASS1_FAULTS_WITHHELD.fetch_add(1, Ordering::Relaxed);
                            } else {
                                PASS2_FAULTS_WITHHELD.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }

                    if do_neg_ctrl {
                        let (faulty, neg_fired) = cand_cs::fault::inject(site, occ_in_pass, bit, || {
                            entry.key.fuzz_sign_unchecked(msg)
                        });
                        if neg_fired && faulty != honest && cand_cs::verify(&entry.key.public_key(), msg, &faulty) {
                            UNCHECKED_NEG_CTRL_VALID_CHANGED.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                2 | 3 => {
                    let mut secret: [u8; SECRET_KEY_BYTES] = pool_secret(pool_idx);
                    if data.len() >= 12 {
                        secret[0] ^= data[8];
                        secret[1] ^= data[9];
                    }
                    let (honest_key, counts) = cand_cs::fault::record(|| {
                        cand_cs::SigningKey::fuzz_from_secret_unchecked(
                            cand_cs::KeyMode::Regular,
                            secret,
                        )
                    });
                    let sites: Vec<_> = counts.into_iter().collect();
                    let (site, count) = sites[site_sel % sites.len()];
                    let occ_in_pass = select_occ(count, occ_ratio);
                    let occurrence = if phase == 2 {
                        occ_in_pass
                    } else {
                        count + occ_in_pass
                    };
                    let (res, fired) = cand_cs::fault::inject(site, occurrence, bit, || {
                        cand_cs::SigningKey::from_secret_checked(cand_cs::KeyMode::Regular, secret)
                    });
                    assert!(fired, "C-CS keygen fault did not fire at {site:?} occ={occurrence}");
                    match res {
                        Ok(k) => {
                            assert_eq!(k.public_key(), honest_key.public_key());
                            assert_eq!(k.fuzz_top_levels(), honest_key.fuzz_top_levels());
                            HONEST_UNCHANGED_PASSTHROUGH.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(e) => {
                            assert_eq!(e, cand_cs::SignError::Mismatch);
                            KEYGEN_FAULTS_WITHHELD.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                4 => {
                    let honest = entry.key.fuzz_sign_unchecked(msg);
                    let off = diff_off_raw % cand_cs::SIGNATURE_BYTES;
                    let mask = 1u8 << (bit & 7);
                    let (mut first, mut second) = (honest, honest);
                    if (bit & 0x80) == 0 {
                        first[off] ^= mask;
                    } else {
                        second[off] ^= mask;
                    }
                    let res = entry.key.fuzz_check_release(msg, first, second);
                    assert_eq!(
                        res.err(),
                        Some(cand_cs::SignError::Mismatch),
                        "WPT-06 VIOLATION (C-CS): 1-bit diff at offset {off} did not fail with Mismatch"
                    );
                    BYTE_DIFF_MISMATCHES.fetch_add(1, Ordering::Relaxed);
                }
                _ => {
                    let (honest, counts) =
                        cand_cs::fault::record(|| entry.key.fuzz_sign_unchecked(msg));
                    let sites: Vec<_> = counts.into_iter().collect();
                    let (site, count) = sites[site_sel % sites.len()];
                    let occ = select_occ(count, occ_ratio);
                    let pk_before = entry.key.public_key();
                    let (_faulty_p1, fired) = cand_cs::fault::inject(site, occ, bit, || {
                        entry.key.fuzz_sign_unchecked(msg)
                    });
                    assert!(fired);
                    let clean_p2 = entry.key.fuzz_sign_unchecked(msg);
                    assert_eq!(clean_p2, honest, "WPT-04 VIOLATION (C-CS): pass-1 fault leaked into pass-2!");
                    assert_eq!(entry.key.public_key(), pk_before);
                    assert!(entry.key.fuzz_check_key_material().is_ok());
                    PASS_ISOLATION_CHECKS.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        // ========================= C-TOP/K2/W1 (11 fault site classes) ==========================
        _ => {
            let entry = &top_regular_pool()[pool_idx];
            match phase {
                0 | 1 => {
                    let (honest, counts) =
                        cand_top::fault::record(|| entry.key.fuzz_sign_unchecked(msg));
                    let sites: Vec<_> = counts.into_iter().collect();
                    assert!(!sites.is_empty());
                    let (site, count) = sites[site_sel % sites.len()];
                    let occ_in_pass = select_occ(count, occ_ratio);
                    let occurrence = if phase == 0 {
                        occ_in_pass
                    } else {
                        count + occ_in_pass
                    };

                    let (res, fired) = cand_top::fault::inject(site, occurrence, bit, || {
                        entry.key.sign_checked(msg)
                    });
                    if phase == 1 {
                        assert!(fired, "C-TOP pass-2 fault failed to fire at {site:?} occ={occurrence}");
                    }
                    match res {
                        Ok(sig) => {
                            assert_eq!(
                                sig, honest,
                                "WPT-05 VIOLATION (C-TOP): faulted sign_checked released changed bytes at {site:?} occ={occurrence} bit={bit}"
                            );
                            HONEST_UNCHANGED_PASSTHROUGH.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(_) => {
                            if phase == 0 {
                                PASS1_FAULTS_WITHHELD.fetch_add(1, Ordering::Relaxed);
                            } else {
                                PASS2_FAULTS_WITHHELD.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }

                    if do_neg_ctrl {
                        let (faulty, neg_fired) = cand_top::fault::inject(site, occ_in_pass, bit, || {
                            entry.key.fuzz_sign_unchecked(msg)
                        });
                        if neg_fired && faulty != honest && cand_top::verify(&entry.key.public_key(), msg, &faulty) {
                            UNCHECKED_NEG_CTRL_VALID_CHANGED.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                2 | 3 => {
                    let mut secret = pool_secret(pool_idx);
                    if data.len() >= 12 {
                        secret[0] ^= data[8];
                        secret[1] ^= data[9];
                    }
                    let (honest_key, counts) = cand_top::fault::record(|| {
                        cand_top::SigningKey::fuzz_from_secret_unchecked(
                            cand_top::KeyMode::Regular,
                            secret,
                        )
                    });
                    let sites: Vec<_> = counts.into_iter().collect();
                    let (site, count) = sites[site_sel % sites.len()];
                    let occ_in_pass = select_occ(count, occ_ratio);
                    let occurrence = if phase == 2 {
                        occ_in_pass
                    } else {
                        count + occ_in_pass
                    };
                    let (res, fired) = cand_top::fault::inject(site, occurrence, bit, || {
                        cand_top::SigningKey::from_secret_checked(cand_top::KeyMode::Regular, secret)
                    });
                    assert!(fired, "C-TOP keygen fault did not fire at {site:?} occ={occurrence}");
                    match res {
                        Ok(k) => {
                            assert_eq!(k.public_key(), honest_key.public_key());
                            assert_eq!(k.fuzz_top_levels(), honest_key.fuzz_top_levels());
                            HONEST_UNCHANGED_PASSTHROUGH.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(e) => {
                            assert_eq!(e, cand_top::SignError::Mismatch);
                            KEYGEN_FAULTS_WITHHELD.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                4 => {
                    let honest = entry.key.fuzz_sign_unchecked(msg);
                    let off = diff_off_raw % cand_top::SIGNATURE_BYTES;
                    let mask = 1u8 << (bit & 7);
                    let (mut first, mut second) = (honest, honest);
                    if (bit & 0x80) == 0 {
                        first[off] ^= mask;
                    } else {
                        second[off] ^= mask;
                    }
                    let res = entry.key.fuzz_check_release(msg, first, second);
                    assert_eq!(
                        res.err(),
                        Some(cand_top::SignError::Mismatch),
                        "WPT-06 VIOLATION (C-TOP): 1-bit diff at offset {off} did not fail with Mismatch"
                    );
                    BYTE_DIFF_MISMATCHES.fetch_add(1, Ordering::Relaxed);
                }
                _ => {
                    let (honest, counts) =
                        cand_top::fault::record(|| entry.key.fuzz_sign_unchecked(msg));
                    let sites: Vec<_> = counts.into_iter().collect();
                    let (site, count) = sites[site_sel % sites.len()];
                    let occ = select_occ(count, occ_ratio);
                    let pk_before = entry.key.public_key();
                    let (_faulty_p1, fired) = cand_top::fault::inject(site, occ, bit, || {
                        entry.key.fuzz_sign_unchecked(msg)
                    });
                    assert!(fired);
                    let clean_p2 = entry.key.fuzz_sign_unchecked(msg);
                    assert_eq!(clean_p2, honest, "WPT-04 VIOLATION (C-TOP): pass-1 fault leaked into pass-2!");
                    assert_eq!(entry.key.public_key(), pk_before);
                    assert!(entry.key.fuzz_check_key_material().is_ok());
                    PASS_ISOLATION_CHECKS.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }
});
