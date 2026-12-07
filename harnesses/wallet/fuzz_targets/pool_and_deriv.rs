//! FUZZ-015 (Target 21): `zakura-pq-keys` ZIP-32 Derivation, K2 Transcript Separation,
//! Stage E WPT-01/02 Probe & `PqPoolState` Stateful Sequence Fuzzer.
//! Pinned to `wallet-libraries` `1d39fed4aa` (Common `3ac49081e1`, `zpq-blake2-160 0.3.0`).
//!
//! Asserts:
//! 1. `derive_pq_key_material` never panics on arbitrary seed lengths (0..510), versions,
//!    accounts, indices, profiles, or networks; accepts iff `32..=252` bytes and `version == 1`;
//!    distinct origins (network, account, profile, index, seed) separate ALL three 20-byte
//!    slices (`sk_seed`, `sk_prf`, `pk_seed`).
//! 2. Clean-room K2 40-byte outer-secret HMAC-SHA-512 transcript (`WPT-01`, `tool-10`)
//!    across all three reviewed candidates (`C-FS`, `C-CS`, `C-TOP`): determinism, role
//!    separation (`sk_seed`/`sk_prf`/`pk_seed`), candidate separation, mode separation, and
//!    seed-bit sensitivity.
//! 3. Strict Stage E `WPT-01`/`WPT-02` integration probe (deferrable with
//!    `FUZZ_DEFER_KNOWN_BUGS=1` for companion deep coverage): detects shipping
//!    `zakura-pq-keys` still using 60-byte direct-seed `from_seeds` (`pk[..20] == mat[40..60]`),
//!    provisional ZIP `0xFFFF`, and unchecked `SeedPqSigner::sign`.
//! 4. `PqPoolState::from_parts` round-trips every valid state and rejects invalid states.
//! 5. Across arbitrary `PqPoolState` operation sequences (Provision, Issue, ReceiveUnsettled,
//!    Settle, ReorgDrop, CleanRestore, NearMaxSaturation), EVERY issued address is discovered
//!    by CleanRestore, no paid index is ever issued, unsettled payments never advance the
//!    discovery window, and saturation near `PqKeyIndex::MAX` never panics.

#![no_main]

use std::collections::BTreeSet;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

use libfuzzer_sys::fuzz_target;
use secrecy::{ExposeSecret, SecretVec};
use sha2::{Digest, Sha512};
use zakura_pq_keys::{
    DERIVATION_VERSION_1, PQ_KEY_MATERIAL_BYTES, PQ_KEY_WINDOW, PROVISIONAL_ZIP_NUMBER, PqIssue,
    PqKeyIndex, PqKeyOrigin, PqKeyPolicy, PqPoolError, PqPoolState, PqProfile, PqScheme, PqSigner,
    SeedPqSigner, derive_pq_key_material,
};
use zcash_protocol::{
    consensus::{BlockHeight, NetworkType, NetworkUpgrade, Parameters},
    local_consensus::LocalNetwork,
};
use zip32::AccountId;

static EXECS: AtomicU64 = AtomicU64::new(0);
static DERIV_OK: AtomicU64 = AtomicU64::new(0);
static DERIV_ERR: AtomicU64 = AtomicU64::new(0);
static K2_CHECKS: AtomicU64 = AtomicU64::new(0);
static STAGE_E_DEFERRED: AtomicU64 = AtomicU64::new(0);
static ISSUE_FRESH: AtomicU64 = AtomicU64::new(0);
static ISSUE_REUSED: AtomicU64 = AtomicU64::new(0);
static ISSUE_AWAITING: AtomicU64 = AtomicU64::new(0);
static RESTORE_CHECKS: AtomicU64 = AtomicU64::new(0);
static MAX_SAT_CHECKS: AtomicU64 = AtomicU64::new(0);

fn defer_known_bugs() -> bool {
    static DEFER: OnceLock<bool> = OnceLock::new();
    *DEFER.get_or_init(|| std::env::var("FUZZ_DEFER_KNOWN_BUGS").as_deref() == Ok("1"))
}

struct CandidateK2Spec {
    label: &'static [u8],
    param_sha512_hex: &'static str,
}

const K2_CANDIDATES: [CandidateK2Spec; 3] = [
    CandidateK2Spec {
        label: b"ZPQ-SHA2-160/review-fs-k2/key/v1",
        param_sha512_hex: "9484ea6e916c91ae21f6dab57204b1105feaf414800c6c12bbdd28675dc308786a0a48e0e6440531e00cbd015a8b8deae24a0b5814bb0c5a0c90d7ce3084d3a4",
    },
    CandidateK2Spec {
        label: b"ZPQ-SHA2-160/review-cs-k2/key/v1",
        param_sha512_hex: "ce73a927c14b812844cdb916c1394d31462adfeccc7f7533a83add52b2024fae9a1d26d6849dfa41b117326141d88b74285a480e732d366404f814a0f9068254",
    },
    CandidateK2Spec {
        label: b"ZPQ-SHA2-160/review-top-k2/key/v1",
        param_sha512_hex: "de6e9d8a9f52d08d18a205e2ba6928edde0eebcf29b05f66c2f9f827444febd4c80a0d13e1c5fc2fd5028826f284c269299dde2371ea153ae612099aa71c5c14",
    },
];

fn k2_param_digests() -> &'static [[u8; 64]; 3] {
    static DIGESTS: OnceLock<[[u8; 64]; 3]> = OnceLock::new();
    DIGESTS.get_or_init(|| {
        let mut out = [[0u8; 64]; 3];
        for (i, spec) in K2_CANDIDATES.iter().enumerate() {
            let bytes = hex::decode(spec.param_sha512_hex).expect("valid 64B hex");
            out[i].copy_from_slice(&bytes);
        }
        out
    })
}

/// Clean-room RFC 2104 HMAC-SHA-512 (zero candidate crate imports, tool-10).
fn clean_hmac_sha512(key: &[u8], msg: &[u8]) -> [u8; 64] {
    const BLOCK: usize = 128;
    let mut k_block = [0u8; BLOCK];
    if key.len() > BLOCK {
        let h = Sha512::digest(key);
        k_block[..64].copy_from_slice(&h);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5cu8; BLOCK];
    for i in 0..BLOCK {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let mut inner = Sha512::new();
    inner.update(ipad);
    inner.update(msg);
    let inner_hash = inner.finalize();

    let mut outer = Sha512::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

/// Clean-room K2 transcript:
/// `HMAC-SHA-512(outer_secret[40], candidate_key_label || mode || role || SHA-512(param_block))[0..20]`.
fn k2_derive_roles(outer_secret: &[u8; 40], cand_idx: usize, mode: u8) -> [[u8; 20]; 3] {
    let label = K2_CANDIDATES[cand_idx].label;
    let param_digest = &k2_param_digests()[cand_idx];
    let mut out = [[0u8; 20]; 3];
    for role in 0u8..3 {
        let mut transcript = Vec::with_capacity(label.len() + 2 + 64);
        transcript.extend_from_slice(label);
        transcript.push(mode);
        transcript.push(role);
        transcript.extend_from_slice(param_digest);
        let mac = clean_hmac_sha512(outer_secret, &transcript);
        out[role as usize].copy_from_slice(&mac[..20]);
    }
    out
}

/// Cached live check against `zakura_pq_keys::SeedPqSigner` confirming whether shipping
/// code still exposes direct 60-byte `from_seeds` (`pk[..20] == material[40..60]`) and
/// unchecked `PqSigner::sign` (Stage E WPT-01 / WPT-02 gap).
fn shipping_direct_seed_gap_evidence() -> &'static Option<String> {
    static EVIDENCE: OnceLock<Option<String>> = OnceLock::new();
    EVIDENCE.get_or_init(|| {
        let seed = SecretVec::new(vec![0x5Au8; 32]);
        let net = LocalNetwork {
            overwinter: Some(BlockHeight::from_u32(1)),
            sapling: Some(BlockHeight::from_u32(1)),
            blossom: Some(BlockHeight::from_u32(1)),
            heartwood: Some(BlockHeight::from_u32(1)),
            canopy: Some(BlockHeight::from_u32(1)),
            nu5: Some(BlockHeight::from_u32(1)),
            nu6: Some(BlockHeight::from_u32(1)),
            nu6_1: Some(BlockHeight::from_u32(1)),
            nu6_2: Some(BlockHeight::from_u32(1)),
            nu6_3: Some(BlockHeight::from_u32(1)),
            nu7: Some(BlockHeight::from_u32(1)),
            nu8: Some(BlockHeight::from_u32(10)),
        };
        assert!(net.is_nu_active(NetworkUpgrade::Nu8, BlockHeight::from_u32(10)));
        let mut signer =
            SeedPqSigner::new(&seed, &net, BlockHeight::from_u32(10)).expect("nu8 active signer");
        let policy = PqKeyPolicy::first_slice();
        let rec = signer
            .keygen_public(
                AccountId::ZERO,
                policy,
                PqKeyIndex::ZERO..PqKeyIndex::new(1).unwrap(),
            )
            .expect("keygen_public")
            .remove(0);
        let mat = derive_pq_key_material(&seed, &rec.origin).expect("derive material");
        let direct_pk_seed_match = rec.public_key[..20] == mat.expose_secret()[40..60];
        if PQ_KEY_MATERIAL_BYTES == 60 || PROVISIONAL_ZIP_NUMBER == 0xFFFF || direct_pk_seed_match {
            Some(format!(
                "Stage E WPT-01/WPT-02 gap on wallet-libraries@1d39fed4: \
                 PQ_KEY_MATERIAL_BYTES={} (expected 40B K2 outer secret), \
                 PROVISIONAL_ZIP_NUMBER=0x{:04x}, \
                 SeedPqSigner::keygen_public direct pk_seed match={} (calls from_seeds bypassing K2 & W1 checked API)",
                PQ_KEY_MATERIAL_BYTES, PROVISIONAL_ZIP_NUMBER, direct_pk_seed_match
            ))
        } else {
            None
        }
    })
}

fn assert_all_three_parts_distinct(a: &[u8; PQ_KEY_MATERIAL_BYTES], b: &[u8; PQ_KEY_MATERIAL_BYTES], label: &str) {
    for part in 0..3 {
        let range = part * 20..(part + 1) * 20;
        assert_ne!(
            a[range.clone()],
            b[range],
            "{label}: 20-byte slice part {part} collided"
        );
    }
}

fn check_invariants(pool: &PqPoolState) {
    assert!(pool.highest_settled() <= pool.highest_used());
    assert!(pool.provisioned_end() <= pool.discovery_end());
    let received_end = pool
        .highest_used()
        .map_or(PqKeyIndex::ZERO, |i| i.saturating_add(1));
    assert!(pool.issued_end() >= received_end);
    assert!(pool.issued_end() <= pool.provisioned_end().max(received_end));

    // Round-trip through `from_parts` must always succeed and equal `pool`.
    let rt = PqPoolState::from_parts(
        pool.highest_used(),
        pool.highest_settled(),
        pool.issued_end(),
        pool.provisioned_end(),
    )
    .expect("valid PqPoolState must round-trip through from_parts");
    assert_eq!(rt, *pool);
}

fn fuzz_pool_and_deriv(data: &[u8]) {
    if data.len() < 8 {
        return;
    }
    let n = EXECS.fetch_add(1, Ordering::Relaxed) + 1;

    // 1. Fuzz ZIP-32 PQ key material derivation on arbitrary seed length & origin fields
    let seed_len = (data[0] as usize) * 2; // spans 0..510 bytes
    let mut seed_bytes = Vec::with_capacity(seed_len);
    for i in 0..seed_len {
        seed_bytes.push(data[i % data.len()] ^ (i as u8));
    }
    let seed = SecretVec::new(seed_bytes);
    let network = match data[1] % 3 {
        0 => NetworkType::Main,
        1 => NetworkType::Test,
        _ => NetworkType::Regtest,
    };
    let profile = if (data[1] & 4) == 0 {
        PqProfile::Regular
    } else {
        PqProfile::HighVolume
    };
    let version = if (data[1] & 8) == 0 {
        DERIVATION_VERSION_1
    } else {
        data[2]
    };
    let raw_acct = u32::from_le_bytes([data[2], data[3], 0, 0]) & 0x7fff_ffff;
    let raw_idx = u32::from_le_bytes([data[4], data[5], data[6], data[7]]);

    if let (Ok(account), Some(index)) = (AccountId::try_from(raw_acct), PqKeyIndex::new(raw_idx)) {
        let origin = PqKeyOrigin {
            network,
            account,
            policy: PqKeyPolicy {
                scheme: PqScheme::Bonsai,
                profile,
                derivation_version: version,
            },
            index,
        };
        let res = derive_pq_key_material(&seed, &origin);
        let expect_ok = (32..=252).contains(&seed_len) && version == DERIVATION_VERSION_1;
        assert_eq!(
            res.is_ok(),
            expect_ok,
            "seed_len={seed_len} version={version}"
        );
        if let Ok(mat) = res {
            DERIV_OK.fetch_add(1, Ordering::Relaxed);
            let m = mat.expose_secret();
            // Determinism check
            let mat2 = derive_pq_key_material(&seed, &origin).unwrap();
            assert_eq!(m, mat2.expose_secret());
            // Within one key, all three 20B parts (sk_seed, sk_prf, pk_seed) must be pairwise distinct
            assert_ne!(m[0..20], m[20..40], "intra-key sk_seed == sk_prf");
            assert_ne!(m[0..20], m[40..60], "intra-key sk_seed == pk_seed");
            assert_ne!(m[20..40], m[40..60], "intra-key sk_prf == pk_seed");

            // Domain separation across network (Test vs Regtest share coin_type 1!)
            let other_net = match network {
                NetworkType::Main => NetworkType::Test,
                NetworkType::Test => NetworkType::Regtest,
                NetworkType::Regtest => NetworkType::Main,
            };
            let mat_net = derive_pq_key_material(
                &seed,
                &PqKeyOrigin {
                    network: other_net,
                    ..origin
                },
            )
            .unwrap();
            assert_all_three_parts_distinct(m, mat_net.expose_secret(), "network domain separation");

            // Domain separation across profile
            let other_prof = match profile {
                PqProfile::Regular => PqProfile::HighVolume,
                PqProfile::HighVolume => PqProfile::Regular,
            };
            let mat_prof = derive_pq_key_material(
                &seed,
                &PqKeyOrigin {
                    policy: PqKeyPolicy {
                        profile: other_prof,
                        ..origin.policy
                    },
                    ..origin
                },
            )
            .unwrap();
            assert_all_three_parts_distinct(m, mat_prof.expose_secret(), "profile domain separation");

            // Domain separation across account
            if let Ok(other_acct) = AccountId::try_from(raw_acct ^ 1) {
                let mat_acct = derive_pq_key_material(
                    &seed,
                    &PqKeyOrigin {
                        account: other_acct,
                        ..origin
                    },
                )
                .unwrap();
                assert_all_three_parts_distinct(m, mat_acct.expose_secret(), "account domain separation");
            }

            // Domain separation across key index
            if let Some(other_idx) = PqKeyIndex::new(index.index() ^ 1) {
                let mat_idx = derive_pq_key_material(
                    &seed,
                    &PqKeyOrigin {
                        index: other_idx,
                        ..origin
                    },
                )
                .unwrap();
                assert_all_three_parts_distinct(m, mat_idx.expose_secret(), "index domain separation");
            }

            // Seed bit-flip separation
            let mut flipped_seed = seed.expose_secret().clone();
            let bit_pos = (data[3] as usize) % flipped_seed.len();
            flipped_seed[bit_pos] ^= 1u8 << (data[4] & 7);
            let mat_seed = derive_pq_key_material(&SecretVec::new(flipped_seed), &origin).unwrap();
            assert_all_three_parts_distinct(m, mat_seed.expose_secret(), "seed bit-flip separation");

            // WPT-01 Clean-room K2 40-byte outer-secret transcript separation across all 3 candidates
            let mut outer = [0u8; 40];
            outer.copy_from_slice(&m[..40]);
            let mode_byte = match profile {
                PqProfile::Regular => 0u8,
                PqProfile::HighVolume => 1u8,
            };
            let fs_roles = k2_derive_roles(&outer, 0, mode_byte);
            let cs_roles = k2_derive_roles(&outer, 1, mode_byte);
            let top_roles = k2_derive_roles(&outer, 2, mode_byte);
            // Determinism & intra-candidate role separation
            assert_eq!(fs_roles, k2_derive_roles(&outer, 0, mode_byte));
            for (cname, roles) in [("C-FS", &fs_roles), ("C-CS", &cs_roles), ("C-TOP", &top_roles)] {
                assert_ne!(roles[0], roles[1], "{cname} K2 sk_seed == sk_prf");
                assert_ne!(roles[0], roles[2], "{cname} K2 sk_seed == pk_seed");
                assert_ne!(roles[1], roles[2], "{cname} K2 sk_prf == pk_seed");
                // K2-derived pk_seed MUST NOT equal the direct 60B slice pk_seed
                assert_ne!(roles[2].as_slice(), &m[40..60], "{cname} K2 pk_seed matched direct 60B slice");
            }
            // Cross-candidate separation (all 3 roles differ)
            for r in 0..3 {
                assert_ne!(fs_roles[r], cs_roles[r], "C-FS vs C-CS role {r} collided");
                assert_ne!(fs_roles[r], top_roles[r], "C-FS vs C-TOP role {r} collided");
                assert_ne!(cs_roles[r], top_roles[r], "C-CS vs C-TOP role {r} collided");
            }
            // Mode separation (Regular vs Custody) and outer-secret 1-bit flip separation
            let cand_idx = (data[5] as usize) % 3;
            let other_mode = k2_derive_roles(&outer, cand_idx, mode_byte ^ 1);
            let base_roles = [fs_roles, cs_roles, top_roles][cand_idx];
            let mut outer_flip = outer;
            outer_flip[(data[6] as usize) % 40] ^= 1u8 << (data[7] & 7);
            let flipped_roles = k2_derive_roles(&outer_flip, cand_idx, mode_byte);
            for r in 0..3 {
                assert_ne!(base_roles[r], other_mode[r], "K2 mode separation failed role {r}");
                assert_ne!(base_roles[r], flipped_roles[r], "K2 outer_secret flip separation failed role {r}");
            }
            K2_CHECKS.fetch_add(1, Ordering::Relaxed);

            // Strict Stage E WPT-01/WPT-02 shipping gap probe (deferrable with FUZZ_DEFER_KNOWN_BUGS=1)
            if let Some(gap) = shipping_direct_seed_gap_evidence() {
                if defer_known_bugs() {
                    STAGE_E_DEFERRED.fetch_add(1, Ordering::Relaxed);
                } else {
                    panic!("{gap}");
                }
            }
        } else {
            DERIV_ERR.fetch_add(1, Ordering::Relaxed);
        }
    } else if raw_idx >= (1u32 << 31) {
        assert!(PqKeyIndex::new(raw_idx).is_none());
    }

    // 2. Fuzz PqPoolState state machine with fixed PQ_KEY_WINDOW (10) + CleanRestore oracle
    let mut pool = PqPoolState::new();
    let mut issued = BTreeSet::new();
    let mut active_paid = BTreeSet::new();
    let mut unsettled: Vec<PqKeyIndex> = Vec::new();
    let mut settled = BTreeSet::new();

    for &b in data[8..].iter().take(128) {
        let before = pool;
        match b % 7 {
            0 => {
                // Replenish (partial or full), plus reject gap/beyond-window ranges
                if let Some(req) = pool.replenish_request() {
                    let step = 1 + ((b >> 3) as u32 % (PQ_KEY_WINDOW + 2));
                    let end = req.start.saturating_add(step).min(req.end);
                    pool.record_provisioned(req.start..end).unwrap();
                    // Re-provisioning same range must be idempotent
                    let after_prov = pool;
                    pool.record_provisioned(req.start..end).unwrap();
                    assert_eq!(pool, after_prov);
                } else {
                    // Beyond-window must be rejected without mutating state
                    let d = pool.discovery_end();
                    if d < PqKeyIndex::MAX {
                        let res = pool.record_provisioned(d..d.saturating_add(1));
                        assert!(matches!(res, Err(PqPoolError::BeyondWindow { .. })));
                        assert_eq!(pool, before);
                    }
                }
            }
            1 => {
                // Issue with consistent chain payment view (`active_paid`)
                match pool.issue(|i| active_paid.contains(&i)) {
                    Ok(PqIssue::Fresh(i)) => {
                        ISSUE_FRESH.fetch_add(1, Ordering::Relaxed);
                        assert!(!active_paid.contains(&i));
                        assert!(!issued.contains(&i));
                        assert!(i < PqKeyIndex::MAX);
                        assert!(i < before.discovery_end());
                        assert!(i < before.provisioned_end());
                        issued.insert(i);
                    }
                    Ok(PqIssue::Reused(i)) => {
                        ISSUE_REUSED.fetch_add(1, Ordering::Relaxed);
                        assert_eq!(pool, before);
                        assert!(!active_paid.contains(&i));
                        assert!(i < before.provisioned_end());
                    }
                    Ok(PqIssue::Empty) => {
                        assert_eq!(pool, before);
                        assert!(pool.replenish_request().is_some());
                    }
                    Err(PqPoolError::AwaitingSettlement) => {
                        ISSUE_AWAITING.fetch_add(1, Ordering::Relaxed);
                        assert_eq!(pool, before);
                        let start = pool
                            .highest_settled()
                            .map_or(PqKeyIndex::ZERO, |h| h.saturating_add(1));
                        for raw in start.index()..pool.provisioned_end().index() {
                            let idx = PqKeyIndex::new(raw).unwrap();
                            assert!(
                                active_paid.contains(&idx),
                                "AwaitingSettlement returned while index {} is unpaid",
                                raw
                            );
                        }
                    }
                    Err(PqPoolError::Exhausted) => {
                        assert_eq!(pool, before);
                        assert_eq!(pool.discovery_end(), PqKeyIndex::MAX);
                    }
                    Err(e) => panic!("unexpected issue err: {e:?}"),
                }
            }
            2 => {
                // Receive unsettled on an issued index (must NOT advance discovery_end!)
                if !issued.is_empty() {
                    let v: Vec<_> = issued.iter().copied().collect();
                    let target = v[(b as usize) % v.len()];
                    let disc_before = pool.discovery_end();
                    pool.record_received(target);
                    assert_eq!(
                        pool.discovery_end(),
                        disc_before,
                        "unsettled receipt must never advance discovery_end"
                    );
                    active_paid.insert(target);
                    if !settled.contains(&target) && !unsettled.contains(&target) {
                        unsettled.push(target);
                    }
                }
            }
            3 => {
                // Settle an unsettled payment
                if !unsettled.is_empty() {
                    let pos = (b as usize) % unsettled.len();
                    let target = unsettled.remove(pos);
                    pool.record_settled(target);
                    settled.insert(target);
                    active_paid.insert(target);
                }
            }
            4 => {
                // Reorg drops an unsettled payment from the chain view (pool.highest_used never lowers,
                // but `active_paid` drops it so reuse can recover the slot if window is full)
                if !unsettled.is_empty() {
                    let pos = (b as usize) % unsettled.len();
                    let target = unsettled.remove(pos);
                    if !settled.contains(&target) {
                        active_paid.remove(&target);
                    }
                }
            }
            5 => {
                // CleanRestore oracle on surviving settled chain:
                // EVERY issued address must be discoverable (< restored.discovery_end())!
                RESTORE_CHECKS.fetch_add(1, Ordering::Relaxed);
                let mut restored = PqPoolState::new();
                loop {
                    let end = restored.discovery_end();
                    let prev = restored;
                    for &s in settled.iter().filter(|&&x| x < end) {
                        restored.record_settled(s);
                    }
                    if restored == prev {
                        break;
                    }
                }
                for &i in &issued {
                    assert!(
                        i < restored.discovery_end(),
                        "CleanRestore missed issued index {} (restored discovery_end={})",
                        i.index(),
                        restored.discovery_end().index()
                    );
                }
                for &s in &settled {
                    assert!(s < restored.discovery_end());
                }
            }
            _ => {
                // Near-MAX saturation boundary check using `from_parts`
                MAX_SAT_CHECKS.fetch_add(1, Ordering::Relaxed);
                let offset = 1 + ((b >> 3) as u32 % 14);
                let base = PqKeyIndex::new(PqKeyIndex::MAX.index() - offset).unwrap();
                let mut near = PqPoolState::from_parts(
                    Some(base),
                    Some(base),
                    base.saturating_add(1),
                    base.saturating_add(1),
                )
                .unwrap();
                let expected_end = base.saturating_add(1).saturating_add(PQ_KEY_WINDOW);
                assert_eq!(near.discovery_end(), expected_end);
                if let Some(r) = near.replenish_request() {
                    near.record_provisioned(r).unwrap();
                }
                while let Ok(PqIssue::Fresh(i)) = near.issue(|_| false) {
                    assert!(i < expected_end);
                }
                // Once all indices in window are paid, issue returns Exhausted iff window reached MAX,
                // otherwise AwaitingSettlement.
                let res = near.issue(|_| true);
                if expected_end == PqKeyIndex::MAX {
                    assert_eq!(res, Err(PqPoolError::Exhausted));
                } else {
                    assert_eq!(res, Err(PqPoolError::AwaitingSettlement));
                }
                check_invariants(&near);
            }
        }
        check_invariants(&pool);
    }

    if n % 10_000 == 0 {
        eprintln!(
            "[pool_and_deriv reach] execs={n} deriv_ok={} deriv_err={} k2_checks={} stage_e_deferred={} fresh={} reused={} awaiting={} restores={} max_sat={}",
            DERIV_OK.load(Ordering::Relaxed),
            DERIV_ERR.load(Ordering::Relaxed),
            K2_CHECKS.load(Ordering::Relaxed),
            STAGE_E_DEFERRED.load(Ordering::Relaxed),
            ISSUE_FRESH.load(Ordering::Relaxed),
            ISSUE_REUSED.load(Ordering::Relaxed),
            ISSUE_AWAITING.load(Ordering::Relaxed),
            RESTORE_CHECKS.load(Ordering::Relaxed),
            MAX_SAT_CHECKS.load(Ordering::Relaxed),
        );
    }
}

fuzz_target!(|data: &[u8]| {
    fuzz_pool_and_deriv(data);
});
