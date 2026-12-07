//! Deterministic seed corpus generator for Bonsai & Ledger fuzz targets 1–7
//! (`zpq-blake2-160 0.3.0`). Writes seeds into `local-fuzz/corpora/<target>/`
//! relative to `CARGO_MANIFEST_DIR`.
use bonsai_fuzz_support::util::load_all_pinned_kats;
use std::fs;
use std::path::{Path, PathBuf};

fn clear_dir(dir: &Path) {
    if dir.exists() {
        for entry in fs::read_dir(dir).expect("read corpus dir") {
            let entry = entry.expect("dir entry");
            let path = entry.path();
            if path.is_file() {
                fs::remove_file(&path).expect("remove stale seed file");
            }
        }
    }
    fs::create_dir_all(dir).expect("create corpus dir");
}

fn write_seed(dir: &Path, name: &str, bytes: &[u8]) {
    fs::create_dir_all(dir).expect("create corpus dir");
    fs::write(dir.join(name), bytes).expect("write seed file");
}

fn encode_verify_raw(pk: &[u8], msg: &[u8], sig: &[u8]) -> Vec<u8> {
    let pk_byte: u8 = if pk.len() == 40 {
        0
    } else if (12..=67).contains(&pk.len()) {
        (pk.len() - 12 + 200) as u8
    } else {
        200
    };
    let msg_len = (msg.len() % 512) as u16;
    let mut out = Vec::with_capacity(3 + pk.len() + msg.len() + sig.len());
    out.push(pk_byte);
    out.extend_from_slice(&msg_len.to_be_bytes());
    out.extend_from_slice(pk);
    out.extend_from_slice(&msg[..usize::from(msg_len).min(msg.len())]);
    out.extend_from_slice(sig);
    out
}

fn gen_verify_raw(corpora: &Path) {
    let dir = corpora.join("verify_raw");
    clear_dir(&dir);
    let kats = load_all_pinned_kats();
    assert!(!kats.is_empty(), "expected pinned KATs in bonsai.tf-pin/vectors");

    for (idx, (valid, pk, msg, sig)) in kats.iter().enumerate() {
        let tag = if *valid { "valid" } else { "neg" };
        let raw = encode_verify_raw(pk, msg, sig);
        write_seed(&dir, &format!("kat_{idx:02}_{tag}"), &raw);

        // Near-valid 1-bit-flipped variants for the first 4 valid KATs.
        if *valid && idx < 4 && sig.len() == 7812 {
            for (label, off) in [
                ("flip_r", 0usize),
                ("flip_fors", 40),
                ("flip_l0_ctr", 3980),
                ("flip_l1_ctr", 5204),
                ("flip_l2_ctr", 6428),
                ("flip_root_path", 7800),
            ] {
                let mut mutated = sig.clone();
                mutated[off] ^= 0x01;
                let enc = encode_verify_raw(pk, msg, &mutated);
                write_seed(&dir, &format!("near_{idx:02}_{label}"), &enc);
            }
        }
    }

    // Boundary lengths: empty, short pk (39/41), short/long sig (7811/7813/7860).
    write_seed(&dir, "empty", &[]);
    write_seed(&dir, "pk_39", &encode_verify_raw(&[0x11; 39], b"m", &[0x22; 7812]));
    write_seed(&dir, "pk_41", &encode_verify_raw(&[0x11; 41], b"m", &[0x22; 7812]));
    write_seed(&dir, "sig_7811", &encode_verify_raw(&[0x11; 40], b"m", &[0x22; 7811]));
    write_seed(&dir, "sig_7813", &encode_verify_raw(&[0x11; 40], b"m", &[0x22; 7813]));
    write_seed(&dir, "sig_7860", &encode_verify_raw(&[0x11; 40], b"m", &[0x22; 7860]));
}

fn gen_verify_structured(corpora: &Path) {
    let dir = corpora.join("verify_structured");
    clear_dir(&dir);

    // Pool indices: 0..8 Regular honest, 8 Custody honest, 9 second-counter-in-layer-0 KAT.
    write_seed(&dir, "untouched_reg_0", &[0]);
    write_seed(&dir, "untouched_reg_3", &[3]);
    write_seed(&dir, "untouched_custody_0", &[8]);
    write_seed(&dir, "untouched_nonminimal_kat", &[9]);

    // Single-op seeds for each of the 11 SigMutation variants (op % 11).
    write_seed(&dir, "op0_flip_field_bit", &[0, 0, 0, 5, 3, 2]);
    write_seed(&dir, "op1_copy_field_other", &[1, 1, 0, 200]);
    write_seed(&dir, "op2_counter_advance_l0", &[0, 2, 0, 0, 1]);
    write_seed(&dir, "op2_counter_advance_l1", &[1, 2, 1, 0, 1]);
    write_seed(&dir, "op2_counter_advance_l2", &[2, 2, 2, 0, 1]);
    write_seed(&dir, "op2_custody_counter_advance", &[8, 2, 0, 1, 1]);
    write_seed(&dir, "op3_overwrite_counter", &[0, 3, 1, 0xde, 0xad, 0xbe, 0xef]);
    write_seed(&dir, "op4_flip_pk_bit", &[0, 4, 0, 160]);
    write_seed(&dir, "op5_msg_append_zero", &[0, 5, 1, 0, 0, 0]);
    write_seed(&dir, "op5_msg_truncate", &[3, 5, 2, 0, 10, 0]);
    write_seed(&dir, "op6_change_len_7860", &[0, 6, 2, 0, 0]);
    write_seed(&dir, "op6_change_pk_len", &[0, 6, 3, 0, 1]);
    write_seed(&dir, "op7_swap_fors", &[0, 7, 1, 7, 3]);
    write_seed(&dir, "op7_swap_wots", &[0, 7, 2, 19, 1]);
    write_seed(&dir, "op8_swap_mode_pk", &[0, 19]); // 19 % 11 == 8, (19/11)&1 == 1
    write_seed(&dir, "op8_whole_other", &[8, 8]);
    write_seed(&dir, "op9_flip_then_regrind", &[0, 0, 0, 250, 0, 0, 9]);
    write_seed(&dir, "op9_custody_flip_then_regrind", &[8, 0, 0, 10, 0, 1, 9]);

    // WPT-08 non-minimal counter seeds (op 10: ResignNonMinimalCounter { layer, skip }).
    write_seed(&dir, "op10_nonminimal_l0", &[0, 10, 0, 0]);
    write_seed(&dir, "op10_nonminimal_l1", &[1, 10, 1, 0]);
    write_seed(&dir, "op10_nonminimal_l2", &[2, 10, 2, 1]);
    write_seed(&dir, "op10_nonminimal_multi_layer", &[0, 10, 0, 0, 10, 2, 0]);
    write_seed(&dir, "op10_nonminimal_then_flip", &[0, 10, 0, 0, 0, 0, 5, 3, 2]);
    write_seed(&dir, "nonminimal_kat_then_flip", &[9, 0, 0, 5, 3, 2]);
}

fn gen_regrind_verify(corpora: &Path) {
    let dir = corpora.join("regrind_verify");
    clear_dir(&dir);
    let kats = load_all_pinned_kats();
    for (idx, (valid, pk, msg, sig)) in kats.iter().enumerate() {
        if *valid && pk.len() == 40 && idx < 4 {
            let mut buf = Vec::new();
            buf.extend_from_slice(pk);
            let mlen = msg.len().min(255);
            buf.push(mlen as u8);
            buf.extend_from_slice(&msg[..mlen]);
            buf.extend_from_slice(&sig[..sig.len().min(256)]);
            write_seed(&dir, &format!("kat_body_{idx:02}"), &buf);
        }
    }
    let mut empty_msg = vec![0x42u8; 40];
    empty_msg.push(0);
    empty_msg.extend_from_slice(&[0xaa, 0x55, 0x0f, 0xf0]);
    write_seed(&dir, "empty_msg_pattern", &empty_msg);

    let mut long_msg = vec![0x99u8; 40];
    long_msg.push(64);
    long_msg.extend_from_slice(&[0x33u8; 64]);
    long_msg.extend_from_slice(&[0x77u8; 128]);
    write_seed(&dir, "msg64_pattern", &long_msg);
}

fn gen_sign_roundtrip(corpora: &Path) {
    let dir = corpora.join("sign_roundtrip");
    clear_dir(&dir);
    for (i, len) in [0usize, 1, 32, 36, 52, 55, 64, 128, 512].into_iter().enumerate() {
        let mut buf = Vec::with_capacity(1 + len);
        buf.push((i % 8) as u8);
        buf.extend((0..len).map(|j| ((j * 13 + i) & 0xff) as u8));
        write_seed(&dir, &format!("pool_k{}_len{len}", i % 8), &buf);
    }

    let mut sv0 = vec![0x0f];
    sv0.extend_from_slice(&[0x10; 20]);
    sv0.extend_from_slice(&[0x20; 20]);
    sv0.extend_from_slice(&[0x30; 20]);
    write_seed(&dir, "seed_varying_empty", &sv0);

    let mut sv36 = vec![0x1f];
    sv36.extend((0..60u8).map(|b| b.wrapping_mul(7).wrapping_add(3)));
    sv36.extend_from_slice(b"seed-varying-36-byte-message-fixture");
    write_seed(&dir, "seed_varying_len36", &sv36);
}

fn gen_signer_rules(corpora: &Path) {
    let dir = corpora.join("signer_rules");
    clear_dir(&dir);
    for k in 0u8..4 {
        for m in 0u8..3 {
            let mut buf = vec![k];
            buf.extend_from_slice(format!("signer-rules-k{k}-m{m}").as_bytes());
            write_seed(&dir, &format!("pool_k{k}_m{m}"), &buf);
        }
    }
    write_seed(&dir, "pool_empty_msg", &[0]);

    let mut sv = vec![15];
    sv.extend((0..60u8).map(|b| b.wrapping_mul(11).wrapping_add(5)));
    sv.extend_from_slice(b"seed-varying-signer-rules");
    write_seed(&dir, "seed_varying", &sv);
}

fn gen_primitives_diff(corpora: &Path) {
    let dir = corpora.join("primitives_diff");
    clear_dir(&dir);
    let make_seed = |prefix_len: u8, msg_len: u16, layer: u8, index: u32, kind: u8, t_mode: u8| {
        let mut buf = Vec::new();
        buf.extend_from_slice(&[0x11; 20]); // seed
        buf.extend_from_slice(&[0x22; 20]); // pk_root
        buf.extend_from_slice(&[0x33; 64]); // raw_digest
        buf.extend_from_slice(&[0x44; 20]); // raw_g
        buf.push(layer);
        buf.extend_from_slice(&index.to_le_bytes());
        buf.push(kind);
        buf.extend_from_slice(&1u32.to_le_bytes());
        buf.extend_from_slice(&2u32.to_le_bytes());
        buf.extend_from_slice(&3u32.to_le_bytes());
        buf.extend_from_slice(&42u32.to_le_bytes()); // counter
        buf.extend_from_slice(&[0x55; 20]); // node_a
        buf.extend_from_slice(&[0x66; 20]); // node_b
        buf.extend_from_slice(&7u16.to_le_bytes()); // flip_sel
        buf.push(t_mode);
        buf.extend_from_slice(&[0x77; 40]); // key_buf
        buf.push(prefix_len);
        let actual_prefix_len = 1 + (usize::from(prefix_len) % 140);
        buf.extend((0..actual_prefix_len).map(|i| (i & 0xff) as u8));
        buf.extend_from_slice(&msg_len.to_le_bytes());
        buf.extend((0..msg_len).map(|i| ((i * 5) & 0xff) as u8));
        buf.push(3); // 3 chunk split points
        buf.extend_from_slice(&[0, 17, 64]);
        buf
    };

    write_seed(&dir, "k20_reg_p1_m0_t18", &make_seed(0, 0, 0, 0, 0, 0));
    write_seed(&dir, "k40_reg_p19_m64_t53", &make_seed(18, 64, 1, 0x0000_007f, 2, 3));
    write_seed(&dir, "k20_cust_p20_m127_t18", &make_seed(19, 127, 2, 0x01ff_7f7f, 3, 4));
    write_seed(&dir, "k40_cust_p128_m128_t53", &make_seed(127, 128, 0, 0x0200_0000, 4, 7));
    write_seed(&dir, "k20_reg_p129_m256_all", &make_seed(128, 256, 1, 0xffff_ffff, 5, 0));
    write_seed(&dir, "k40_cust_p64_m512_k6", &make_seed(63, 512, 2, 0x0000_8080, 6, 7));
}

fn gen_apdu_state_machine(corpora: &Path) {
    let dir = corpora.join("apdu_state_machine");
    clear_dir(&dir);

    // Opcodes in apdu_state_machine.rs (`op % 15`, flag `(op / 15) & 1`):
    //   0 (+1B iter): Setup (0x24)
    //   1: Read 1 page of TopLeaves (0x27); 16 (1+15): finish all remaining pages!
    //   2: Probe PublicKey (0x28) & UpperSiblings (0x2C) + bad P1/P2 on 0x27/0x2C
    //   3 (+1B msg): Start (0x25)
    //   4 (+3B flip_hi, flip_lo, split): Corrupt TopPath (0x26); 19 (4+15): wrong-len
    //   5 (+1B split): Valid TopPath (0x26)
    //   6: Full drain uncached; 21 (6+15): Full drain with 0x29 Fill / 0x2B / 0x2A CachedPath!
    //   7: Probe 0x21 Next when disallowed
    //   8 (+1B layer): Out-of-phase 0x29 / 0x2A
    //   9 (+1B which): Trailing data -> 0x6E03
    //  10 (+5+len B): Raw arbitrary APDU frame
    //  11 (+1B len): Truncated 0x24/0x25/0x2A
    //  12 (+3B): Corrupt 0x27 TopLeaves -> 0x26 reject; 27 (12+15): Corrupt 0x2C -> 0x26 reject
    //  13 (+3B): Mid-sign partial stream + abort (0x25 or 0x24) + scratch zeroization check
    //  14 (+1B): Mid-sign stream 5,044B + corrupt 0x2A failure + abort + zeroization check

    // Seed 0: Cold pre-setup gates, trailing data, truncated lengths, raw bad CLA/INS.
    write_seed(
        &dir,
        "00_cold_gates_and_malformed",
        &[
            2, 7, 1, 3, 0, 8, 0, 8, 1, 9, 0, 9, 1, 9, 3, 11, 2, 10, 0x00, 0x28, 0, 0, 0, 10, 0xe0,
            0xff, 0, 0, 0, 10, 0xe0, 0x28, 1, 0, 0,
        ],
    );

    // Seed 1: Partial setup -> gate check -> finish setup -> Start -> corrupt 2-part TopPath -> wrong-len TopPath -> 0x21 blocked.
    write_seed(
        &dir,
        "01_partial_setup_and_corrupt_top_path",
        &[
            0, 0, // Setup(0)
            1, // 1 page -> checks 0x6985 on PK/UpperSiblings/Start/Next
            2, // Probe PK/UpperSiblings -> 0x6985 + bad P1/P2
            16, // Finish remaining 42 pages -> verifies PK, 0x2C & top tree
            3, 0, // Start(130)
            4, 1, 63, 175, // Corrupt byte 319 of 320B top path (2 fragments) -> 0x6A80 + 0x21 0x6985
            19, 0, 0, 180, // Wrong-length 180B top path -> 0x6A80 + 0x21 0x6985
            7, // Probe 0x21 again -> 0x6985
        ],
    );

    // Seed 2: Complete uncached signature & full cryptographic verification.
    write_seed(
        &dir,
        "02_full_sign_uncached",
        &[
            0, 0, // Setup(0)
            16, // Finish all 43 pages
            3, 0, // Start(130)
            5, 175, // Valid 320B TopPath
            6, // Drain full 7,812B uncached & verify
        ],
    );

    // Seed 3: Cache fill (0x29 + 0x2B) then same-session cache reuse (0x2A tampered + valid).
    write_seed(
        &dir,
        "03_cache_fill_and_same_session_reuse",
        &[
            0, 0, // Setup(0)
            16, // Finish 43 pages
            3, 0, // Start(130)
            5, 175, // Valid TopPath
            21, // Drain using cache protocol -> 0x29 Fill + 11x 0x2B LeafPage
            3, 0, // Start(130) again in SAME session
            5, 120, // Valid TopPath (different split)
            21, // Drain using cache protocol -> tampered 0x2A rejected, valid 0x2A reused!
        ],
    );

    // Seed 4: Cache fill -> re-Setup (rotates cache_secret) -> stale 0x2A tag MUST reject -> refill!
    write_seed(
        &dir,
        "04_stale_session_cache_rejected",
        &[
            0, 0, // Setup(0) session 1
            16, // Finish 43 pages
            3, 0, // Start(130)
            5, 175, // Valid TopPath
            21, // Fill lower caches for session 1
            0, 0, // Setup(0) session 2 -> rotates cache_secret!
            16, // Finish 43 pages
            3, 0, // Start(130)
            5, 100, // Valid TopPath
            21, // Attempts stale session 1 tags -> MUST get 0x6A80 -> refills fresh!
        ],
    );

    // Seed 5: Valid TopPath followed by corrupt TopPath revokes path_accepted and blocks 0x21!
    write_seed(
        &dir,
        "05_valid_then_corrupt_top_path_revokes",
        &[
            0, 1, // Setup(1)
            16, // Finish 43 pages
            3, 1, // Start(131)
            5, 150, // Valid TopPath -> accepted
            4, 0, 10, 200, // Corrupt TopPath BEFORE piece 0 -> revokes path_accepted & blocks 0x21!
            7, // Confirm 0x21 still 0x6985
            5, 150, // Re-send valid TopPath -> accepted again
            6, // Drain & verify full sig
        ],
    );

    // Seed 6 (WPT-09): Corrupt 0x27 TopLeaves & corrupt 0x2C UpperSiblings rebuilt into 0x26 -> rejected!
    write_seed(
        &dir,
        "06_corrupt_0x27_and_0x2c_top_tree",
        &[
            0, 0, // Setup(0)
            16, // Finish 43 pages
            3, 0, // Start(130)
            12, 3, 7, 2, // Corrupt 0x27 leaf -> 0x26 0x6A80 + 0x21 0x6985
            27, 5, 11, 4, // Corrupt 0x2C upper sibling -> 0x26 0x6A80 + 0x21 0x6985
            5, 175, // Recover with valid TopPath
        ],
    );

    // Seed 7 (WPT-12/WPT-13): Mid-sign partial stream -> abort via 0x25 Start -> scratch zeroization check.
    write_seed(
        &dir,
        "07_mid_sign_partial_abort_start",
        &[
            0, 0, // Setup(0)
            16, // Finish 43 pages
            3, 0, // Start(130)
            5, 175, // Valid TopPath
            13, 2, 0, 1, // Stream 3 chunks (20B R + 2x 220B FORS) -> abort via 0x25 Start(131)
        ],
    );

    // Seed 8 (WPT-12/WPT-13): Mid-sign partial stream -> abort via 0x24 Setup -> scratch zeroization check.
    write_seed(
        &dir,
        "08_mid_sign_partial_abort_setup",
        &[
            0, 0, // Setup(0)
            16, // Finish 43 pages
            3, 2, // Start(132)
            5, 160, // Valid TopPath
            13, 1, 1, 2, // Stream 2 chunks (20B R + 220B FORS) -> abort via 0x24 Setup(2)
        ],
    );

    // Seed 9 (WPT-12/WPT-13): Stream 5,044B -> corrupt 0x2A failure -> abort -> WOTS scratch zeroization check.
    write_seed(
        &dir,
        "09_mid_sign_0x2a_fail_abort",
        &[
            0, 0, // Setup(0)
            16, // Finish 43 pages
            3, 0, // Start(130)
            5, 175, // Valid TopPath
            14, 0, // Stream 5,044B -> corrupt 0x2A(0) -> abort via 0x25 Start
        ],
    );
}

fn main() {
    let corpora = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../corpora");
    let args: Vec<String> = std::env::args().skip(1).collect();
    let targets: Vec<&str> = if args.is_empty() {
        vec![
            "verify_raw",
            "verify_structured",
            "regrind_verify",
            "sign_roundtrip",
            "signer_rules",
            "primitives_diff",
            "apdu_state_machine",
        ]
    } else {
        args.iter().map(String::as_str).collect()
    };
    for target in &targets {
        match *target {
            "verify_raw" => gen_verify_raw(&corpora),
            "verify_structured" => gen_verify_structured(&corpora),
            "regrind_verify" => gen_regrind_verify(&corpora),
            "sign_roundtrip" => gen_sign_roundtrip(&corpora),
            "signer_rules" => gen_signer_rules(&corpora),
            "primitives_diff" => gen_primitives_diff(&corpora),
            "apdu_state_machine" => gen_apdu_state_machine(&corpora),
            other => panic!("unknown gen_seeds target: {other}"),
        }
    }
    println!(
        "Generated seed corpora for [{}] in {}",
        targets.join(", "),
        corpora.display()
    );
}
