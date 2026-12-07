//! Deterministically generates seed corpora for Common local fuzz targets 8–17 in
//! `../corpora/<target>/` using relative paths only (tool-7).

use std::fs;
use std::path::{Path, PathBuf};

use common_fuzz_support::{
    script_support::{ModelMock, input_script, push, sha256},
    zip316_raw::{self, RawItem},
};
use transparent::{
    address::Script,
    bundle::{Authorized, Bundle, OutPoint, TxIn, TxOut},
    pq::ParameterSet,
};
use zcash_address::unified::pq_lookup::TEST_VECTORS_JSON;
use zcash_primitives::transaction::{
    TransactionData,
    v7::{PqParts, PqTxIn, PqTxOut, V7Fields},
};
use zcash_protocol::{
    consensus::BranchId,
    value::{ZatBalance, Zatoshis},
};
use zcash_script::script::Code;

fn write_seed(dir: &Path, name: &str, bytes: &[u8]) {
    fs::create_dir_all(dir).expect("create corpus dir");
    fs::write(dir.join(name), bytes).expect("write seed");
}

fn single_key_body(id: u8) -> Vec<u8> {
    let mut b = vec![0x28];
    b.extend_from_slice(&ModelMock::key(id));
    b.push(0xba);
    b
}

fn threshold_body(k: u8, n: u8) -> Vec<u8> {
    let mut b = Vec::new();
    for id in 1..=n {
        b.extend_from_slice(&push(&ModelMock::key(id)));
        b.push(if id == 1 { 0xba } else { 0xbc });
    }
    b.extend_from_slice(&push(&[k]));
    b.push(0x9c);
    b
}

/// Constructs a valid evaluating PQ body of exact length `target_len` that drops `n_args`
/// stack arguments and leaves `OP_1` on the stack, using minimal pushes (<= 520B) and <= 201 ops.
fn sized_valid_body(n_args: usize, target_len: usize) -> Vec<u8> {
    let mut b = vec![0x6d; n_args / 2]; // OP_2DROP
    if n_args % 2 == 1 {
        b.push(0x75); // OP_DROP
    }
    let chunk = {
        let mut c = push(&[0xaa; 520]);
        c.push(0x75); // OP_DROP
        c
    };
    while target_len.saturating_sub(b.len()) >= chunk.len() + 3 {
        b.extend_from_slice(&chunk);
    }
    let rem = target_len
        .checked_sub(b.len())
        .expect("target_len too small for argument drops");
    if rem == 1 {
        b.push(0x51);
    } else {
        assert!((3..=77).contains(&rem), "unexpected remainder {rem}");
        b.extend_from_slice(&push(&vec![0xbb; rem - 3]));
        b.push(0x75); // OP_DROP
        b.push(0x51); // OP_1
    }
    assert_eq!(b.len(), target_len);
    b
}

fn make_compact_v7_tx(
    n_leg_in: usize,
    n_leg_out: usize,
    n_pq_in: usize,
    n_pq_out: usize,
) -> Vec<u8> {
    let leg_in: Vec<TxIn<Authorized>> = (0..n_leg_in)
        .map(|i| {
            TxIn::from_parts(
                OutPoint::new([0x10 + i as u8; 32], i as u32),
                Script(Code(vec![0x51])),
                0xffff_fffe,
            )
        })
        .collect();
    let leg_out: Vec<TxOut> = (0..n_leg_out)
        .map(|i| {
            TxOut::new(
                Zatoshis::const_from_u64(1_000 + i as u64),
                Script(Code(vec![0x51])),
            )
        })
        .collect();
    let pq_in: Vec<PqTxIn<Authorized>> = (0..n_pq_in)
        .map(|i| {
            PqTxIn::from_parts(
                OutPoint::new([0x20 + i as u8; 32], i as u32),
                Script(Code(input_script(&[], &[0x51]))),
                0xffff_ffff,
            )
        })
        .collect();
    let pq_out: Vec<PqTxOut> = (0..n_pq_out)
        .map(|i| {
            PqTxOut::new(
                Zatoshis::const_from_u64(5_000 + i as u64),
                ParameterSet::Bonsai,
                sha256(&[0x51, i as u8]),
            )
        })
        .collect();

    let legacy = (!leg_in.is_empty() || !leg_out.is_empty()).then(|| Bundle {
        vin: leg_in,
        vout: leg_out,
        authorization: Authorized,
    });
    let pq = (!pq_in.is_empty() || !pq_out.is_empty()).then(|| PqParts::from_parts(pq_in, pq_out));

    let mut fields = V7Fields::default();
    if legacy.is_some() || pq.is_some() {
        fields.value_deltas.transparent = ZatBalance::const_from_i64(10_000);
        fields.value_deltas.fee = ZatBalance::const_from_i64(-10_000);
    }

    let tx = TransactionData::<zcash_primitives::transaction::Authorized>::from_parts_v7_with_pq(
        BranchId::Nu8,
        42,
        500u32.into(),
        legacy,
        None,
        None,
        None,
        fields,
        pq,
    )
    .expect("valid v7 tx")
    .freeze()
    .expect("freeze v7 tx");

    let mut bytes = Vec::new();
    tx.write(&mut bytes).expect("serialize v7 tx");
    bytes
}

fn main() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let corpora_root = manifest_dir.join("../corpora");
    let codex_dir = manifest_dir.join("../../codex");

    // -------------------------------------------------------------------------
    // Target 8: pq_script_eval
    // -------------------------------------------------------------------------
    let dir = corpora_root.join("pq_script_eval");
    // Mode 0 raw scripts
    let mut s0 = vec![0x00];
    s0.extend_from_slice(&input_script(&[], &[0x51])); // OP_1
    write_seed(&dir, "mode0_op1.bin", &s0);

    let mut s0_sig = vec![0x00];
    s0_sig.extend_from_slice(&input_script(
        &[ModelMock::signature(1, 0x22)],
        &single_key_body(1),
    ));
    write_seed(&dir, "mode0_single_key_valid.bin", &s0_sig);

    let mut s0_thresh = vec![0x00];
    s0_thresh.extend_from_slice(&input_script(
        &[
            ModelMock::signature(3, 0x33),
            vec![],
            ModelMock::signature(1, 0x11),
        ],
        &threshold_body(2, 3),
    ));
    write_seed(&dir, "mode0_thresh_2of3.bin", &s0_thresh);

    // Mode 1 structured scripts: [header=1 | flags][n_args][compact args...][body...]
    // Single-key valid (arg tag = (1<<3)|1 = 0x09 => valid sig for key 1)
    let mut s1_single = vec![0x01, 1, (1 << 3) | 1];
    s1_single.extend_from_slice(&single_key_body(1));
    write_seed(&dir, "mode1_single_key.bin", &s1_single);

    // 2-of-3 threshold: args in reverse order [sig3, empty, sig1]
    let mut s1_thresh = vec![0x01, 3, (3 << 3) | 1, 3, (1 << 3) | 1];
    s1_thresh.extend_from_slice(&threshold_body(2, 3));
    write_seed(&dir, "mode1_thresh_2of3.bin", &s1_thresh);

    // 20-of-20 max budget spend
    let mut s1_20 = vec![0x01, 20];
    for id in (1u8..=20).rev() {
        s1_20.push(((id & 7) << 3) | 1);
    }
    let mut b20 = Vec::new();
    for id in 1u8..=20 {
        b20.extend_from_slice(&push(&ModelMock::key(id & 7)));
        b20.push(if id == 1 { 0xba } else { 0xbc });
    }
    b20.extend_from_slice(&push(&[20]));
    b20.push(0x9c);
    s1_20.extend_from_slice(&b20);
    write_seed(&dir, "mode1_20of20_budget.bin", &s1_20);

    // Stack-byte cap (>1 MiB) via OP_DUP over 7,813B arg: 135 DUPs
    let mut s1_stack = vec![0x01, 1, (1 << 3) | 1];
    s1_stack.extend_from_slice(&vec![0x76u8; 140]); // OP_DUP x 140
    write_seed(&dir, "mode1_stack_cap_bomb.bin", &s1_stack);

    // CLTV + accept_all + locktime_ok
    let mut s1_cltv = vec![0x07, 1, (1 << 3) | 1];
    s1_cltv.extend_from_slice(&[0x51, 0xb1, 0x75]); // OP_1 CLTV DROP
    s1_cltv.extend_from_slice(&single_key_body(1));
    write_seed(&dir, "mode1_cltv_and_sig.bin", &s1_cltv);

    // 170 KiB (174,080B) input-script cap boundary seeds (Common PR #822)
    // 20 full signature pushes + 10,000B body = 166,323B <= 174,080B (valid)
    let body_20_10k = sized_valid_body(20, 10_000);
    assert_eq!(
        input_script(&vec![ModelMock::signature(1, 17); 20], &body_20_10k).len(),
        166_323
    );
    let mut s1_20_10k = vec![0x01, 20];
    s1_20_10k.extend(std::iter::repeat((1u8 << 3) | 1).take(20));
    s1_20_10k.extend_from_slice(&body_20_10k);
    write_seed(&dir, "mode1_20sigs_10k_body.bin", &s1_20_10k);

    // 22 full signature pushes + 2,125B body = 174,080B exact (valid)
    let body_170k_exact = sized_valid_body(22, 2_125);
    assert_eq!(
        input_script(&vec![ModelMock::signature(1, 17); 22], &body_170k_exact).len(),
        174_080
    );
    let mut s1_170k_exact = vec![0x01, 22];
    s1_170k_exact.extend(std::iter::repeat((1u8 << 3) | 1).take(22));
    s1_170k_exact.extend_from_slice(&body_170k_exact);
    write_seed(&dir, "mode1_170k_exact_174080.bin", &s1_170k_exact);

    // 22 full signature pushes + 2,126B body = 174,081B (1 byte over cap -> rejected)
    let body_170k_over = sized_valid_body(22, 2_126);
    assert_eq!(
        input_script(&vec![ModelMock::signature(1, 17); 22], &body_170k_over).len(),
        174_081
    );
    let mut s1_170k_over = vec![0x01, 22];
    s1_170k_over.extend(std::iter::repeat((1u8 << 3) | 1).take(22));
    s1_170k_over.extend_from_slice(&body_170k_over);
    write_seed(&dir, "mode1_170k_over_174081.bin", &s1_170k_over);

    // 23 full signature pushes + OP_1 body = 179,770B (over 170 KiB cap -> rejected)
    let mut s1_23_over = vec![0x01, 23];
    s1_23_over.extend(std::iter::repeat((1u8 << 3) | 1).take(23));
    s1_23_over.push(0x51);
    write_seed(&dir, "mode1_23args_over_170k.bin", &s1_23_over);

    // -------------------------------------------------------------------------
    // Target 9: pq_vs_legacy
    // -------------------------------------------------------------------------
    let dir = corpora_root.join("pq_vs_legacy");
    // Mode 0: [0][n][args][body]
    write_seed(&dir, "mode0_op1.bin", &[0x00, 0x00, 0x51]);
    write_seed(&dir, "mode0_arith.bin", &[0x00, 0x02, 0x52, 0x53, 0x93, 0x55, 0x87]);
    write_seed(&dir, "mode0_cond.bin", &[0x00, 0x01, 0x51, 0x63, 0x51, 0x67, 0x00, 0x68]);
    write_seed(&dir, "mode0_hash.bin", &[0x00, 0x02, 0x01, 0xaa, 0xa8, 0x82, 0x01, 0x20, 0x9c]);
    write_seed(&dir, "mode0_stack.bin", &[0x00, 0x03, 0x51, 0x52, 0x53, 0x7b, 0x7c, 0x6d]);
    // Mode 1: [1][n_args][compact args...][body]
    write_seed(&dir, "mode1_numbers.bin", &[0x01, 2, (5 << 3) | 6, (7 << 3) | 6, 0x93, 0x50 + 8, 0x9c]);
    write_seed(&dir, "mode1_altstack.bin", &[0x01, 2, (3 << 3) | 6, (4 << 3) | 6, 0x6b, 0x76, 0x6c, 0x93, 0x75, 0x51]);

    // -------------------------------------------------------------------------
    // Target 10: pq_model
    // -------------------------------------------------------------------------
    let dir = corpora_root.join("pq_model");
    // Layout: [mode%3][lock_limit: u32 LE][flags: u8][rest...]
    let mut m0 = vec![0, 100, 0, 0, 0, 0];
    m0.extend_from_slice(&input_script(&[ModelMock::signature(1, 0x11)], &single_key_body(1)));
    write_seed(&dir, "mode0_single_key.bin", &m0);

    let mut m1_sk = vec![1, 100, 0, 0, 0, 0, 1, (1 << 3) | 1];
    m1_sk.extend_from_slice(&single_key_body(1));
    write_seed(&dir, "mode1_single_key.bin", &m1_sk);

    let mut m1_thresh = vec![1, 100, 0, 0, 0, 0, 3, (3 << 3) | 1, 3, (1 << 3) | 1];
    m1_thresh.extend_from_slice(&threshold_body(2, 3));
    write_seed(&dir, "mode1_thresh_2of3.bin", &m1_thresh);

    let mut m1_cltv = vec![1, 200, 0, 0, 0, 0, 1, (1 << 3) | 1];
    m1_cltv.extend_from_slice(&[0x01, 150, 0xb1, 0x75]);
    m1_cltv.extend_from_slice(&single_key_body(1));
    write_seed(&dir, "mode1_cltv.bin", &m1_cltv);

    let mut m1_cond = vec![1, 0, 0, 0, 0, 0, 2, (3 << 3) | 6, (1 << 3) | 1];
    m1_cond.extend_from_slice(&[0x51, 0x63]);
    m1_cond.extend_from_slice(&single_key_body(1));
    m1_cond.extend_from_slice(&[0x67, 0x50, 0x68, 0x77]); // skipped OP_RESERVED + NIP
    write_seed(&dir, "mode1_conditional_skipped.bin", &m1_cond);

    for seed_id in 0u64..8 {
        let mut m2 = vec![2, 100, 0, 0, 0, (seed_id as u8) & 3];
        m2.extend_from_slice(&(seed_id + 1).to_le_bytes());
        m2.extend_from_slice(&[0, 1, 2, 1, 3, 4]);
        write_seed(&dir, &format!("mode2_gen_{seed_id}.bin"), &m2);
    }

    // 170 KiB (174,080B) boundary differential seeds for pq_model Mode 1
    let mut m1_20_10k = vec![1, 100, 0, 0, 0, 0, 20];
    m1_20_10k.extend(std::iter::repeat((1u8 << 3) | 1).take(20));
    m1_20_10k.extend_from_slice(&body_20_10k);
    write_seed(&dir, "mode1_20sigs_10k_body.bin", &m1_20_10k);

    let mut m1_170k_exact = vec![1, 100, 0, 0, 0, 0, 22];
    m1_170k_exact.extend(std::iter::repeat((1u8 << 3) | 1).take(22));
    m1_170k_exact.extend_from_slice(&body_170k_exact);
    write_seed(&dir, "mode1_170k_exact_174080.bin", &m1_170k_exact);

    let mut m1_170k_over = vec![1, 100, 0, 0, 0, 0, 22];
    m1_170k_over.extend(std::iter::repeat((1u8 << 3) | 1).take(22));
    m1_170k_over.extend_from_slice(&body_170k_over);
    write_seed(&dir, "mode1_170k_over_174081.bin", &m1_170k_over);

    let mut m1_23_over = vec![1, 100, 0, 0, 0, 0, 23];
    m1_23_over.extend(std::iter::repeat((1u8 << 3) | 1).take(23));
    m1_23_over.push(0x51);
    write_seed(&dir, "mode1_23args_over_170k.bin", &m1_23_over);

    // -------------------------------------------------------------------------
    // Target 11: pq_spending_input_scan
    // -------------------------------------------------------------------------
    let dir = corpora_root.join("pq_spending_input_scan");
    write_seed(&dir, "empty_body.bin", &[0x00]);
    write_seed(&dir, "op1_body.bin", &input_script(&[], &[0x51]));
    write_seed(&dir, "op1negate_body.bin", &[0x4f]);
    write_seed(&dir, "push75.bin", &push(&vec![0xaa; 75]));
    write_seed(&dir, "push76_pushdata1.bin", &push(&vec![0xbb; 76]));
    write_seed(&dir, "push256_pushdata2.bin", &push(&vec![0xcc; 256]));
    write_seed(&dir, "arg_7813_exact.bin", &input_script(&[vec![0x11; 7_813]], &[0x51]));
    write_seed(&dir, "arg_7814_oversized.bin", &input_script(&[vec![0x22; 7_814]], &[0x51]));
    write_seed(&dir, "body_10000_exact.bin", &input_script(&[], &vec![0x51; 10_000]));
    write_seed(&dir, "body_10001_oversized.bin", &input_script(&[], &vec![0x51; 10_001]));
    write_seed(&dir, "pushes_1000_exact.bin", &vec![0x51u8; 1_000]);
    write_seed(&dir, "pushes_1001_too_many.bin", &vec![0x51u8; 1_001]);
    write_seed(&dir, "nonminimal_01_01.bin", &[0x01, 0x01]);
    write_seed(&dir, "nonminimal_pushdata1.bin", &[0x4c, 0x01, 0xaa]);
    write_seed(&dir, "truncated_pushdata2.bin", &[0x4d, 0x05, 0x00, 0xaa]);
    write_seed(&dir, "nonpush_nop.bin", &[0x61]);

    // -------------------------------------------------------------------------
    // Target 12: pq_context_framing
    // -------------------------------------------------------------------------
    let dir = corpora_root.join("pq_context_framing");
    for (name, hdr, ctx_len, msg) in [
        ("ctx_0_empty.bin", 0u8, 0u16, vec![0x11; 32]),
        ("ctx_19_mainnet.bin", 0x04, 19, vec![0x22; 32]),
        ("ctx_254.bin", 0x01, 254, vec![0x33; 32]),
        ("ctx_255_max_ok.bin", 0x02, 255, vec![0x44; 32]),
        ("ctx_256_reject.bin", 0x03, 256, vec![0x55; 32]),
        ("ctx_299_reject.bin", 0x00, 299, vec![0x66; 16]),
        ("ctx_empty_msg.bin", 0x04, 10, vec![]),
    ] {
        let mut v = vec![hdr];
        v.extend_from_slice(&ctx_len.to_le_bytes());
        v.extend_from_slice(&vec![0x42; usize::from(ctx_len).min(32)]);
        v.extend_from_slice(&msg);
        write_seed(&dir, name, &v);
    }

    // -------------------------------------------------------------------------
    // Target 13: v7_tx_roundtrip  &  Target 14: v7_pq_sighash_diff
    // -------------------------------------------------------------------------
    let dir13 = corpora_root.join("v7_tx_roundtrip");
    let dir14 = corpora_root.join("v7_pq_sighash_diff");
    for fname in [
        "single-key-v7.bin",
        "single-key-v7-testnet.bin",
        "single-key-v7-regtest.bin",
    ] {
        let bytes = fs::read(codex_dir.join(fname))
            .unwrap_or_else(|e| panic!("failed to read codex/{fname}: {e}"));
        write_seed(&dir13, fname, &bytes);
        write_seed(&dir14, fname, &bytes);
    }
    // Compact synthetic v7 transactions for fast structural mutation in both targets 13 and 14
    for (name, li, lo, pi, po) in [
        ("v7_pq_1in_1out.bin", 0, 0, 1, 1),
        ("v7_pq_2in_2out.bin", 0, 0, 2, 2),
        ("v7_mixed_1l1p.bin", 1, 1, 1, 1),
        ("v7_mixed_2l2p.bin", 2, 1, 2, 2),
        ("v7_pq_out_only.bin", 0, 0, 0, 2),
        ("v7_empty.bin", 0, 0, 0, 0),
    ] {
        let tx_bytes = make_compact_v7_tx(li, lo, pi, po);
        write_seed(&dir13, name, &tx_bytes);
        if pi > 0 {
            write_seed(&dir14, name, &tx_bytes);
        }
    }
    // Additional structured mode seeds for target 14
    write_seed(&dir14, "struct_1pq.bin", &[0x04, 0x00, 1, 0, 0, 0, 100, 0, 0, 0, 7, 8, 9, 10]);
    write_seed(&dir14, "struct_mixed_2pq_1leg.bin", &[0x55, 0x01, 2, 0, 0, 0, 200, 0, 0, 0, 1, 2, 3, 4, 5, 6]);

    // -------------------------------------------------------------------------
    // Target 15: unified_address_pq (all 74 lookup vectors + structured seeds)
    // -------------------------------------------------------------------------
    let dir15 = corpora_root.join("unified_address_pq");
    let vjson: serde_json::Value =
        serde_json::from_str(TEST_VECTORS_JSON).expect("parse pq_ua_lookup_vectors.json");
    let cases = vjson["cases"].as_array().expect("cases array");
    assert_eq!(cases.len(), 74, "expected 74 lookup vectors");
    for (idx, case) in cases.iter().enumerate() {
        let name = case["name"].as_str().unwrap();
        let net = case["network"].as_str().unwrap();
        let addr = case["address"].as_str().unwrap();
        write_seed(
            &dir15,
            &format!("vec_{idx:02}_{net}_{name}.txt"),
            addr.as_bytes(),
        );
    }
    // Structured seeds (prefix 0x00): valid PQ+Orchard, Unknown(0x03) common-7 trigger, uppercase & pad triggers
    let mut s15_ok = vec![0x00, 0x00, 0, 1];
    s15_ok.extend_from_slice(&[0x22; 32]);
    s15_ok.push(4); // Orchard companion
    write_seed(&dir15, "struct_pq_orchard.bin", &s15_ok);

    let mut s15_c7 = vec![0x00, 0x80, 0, 1]; // flags=0x80 => Unknown receiver in try_from_items
    s15_c7.extend_from_slice(&[0x77; 32]);
    s15_c7.push(0x03); // extra & 0x0f == 0x03 => Unknown(0x03)!
    s15_c7.push(5); // 5-byte payload
    write_seed(&dir15, "struct_unknown_0x03_common7.bin", &s15_c7);

    let mut s15_pad = vec![0x00, 0x02, 0, 1]; // flags & 7 == 2 => non-zero Bech32m padding
    s15_pad.extend_from_slice(&[0x20; 32]);
    s15_pad.push(9);
    write_seed(&dir15, "struct_nonzero_pad_common10.bin", &s15_pad);

    // -------------------------------------------------------------------------
    // Target 16: ufvk_uivk_decode (codex/viewing-keys*.tsv + structured seeds)
    // -------------------------------------------------------------------------
    let dir16 = corpora_root.join("ufvk_uivk_decode");
    for tsv_name in ["viewing-keys.tsv", "viewing-keys-shared-width.tsv"] {
        let content = fs::read_to_string(codex_dir.join(tsv_name))
            .unwrap_or_else(|e| panic!("failed to read codex/{tsv_name}: {e}"));
        for (idx, line) in content.lines().enumerate() {
            let cols: Vec<&str> = line.split('\t').collect();
            if cols.len() >= 4 {
                let kind = cols[0];
                let label = cols[1];
                let encoded = cols[3];
                write_seed(
                    &dir16,
                    &format!("tsv_{kind}_{idx:02}_{label}.txt"),
                    encoded.as_bytes(),
                );
            }
        }
    }
    // Valid baseline UFVK & UIVK without 0x04 so panic-free paths start warm too
    if let Some(ufvk_ok) = zip316_raw::try_encode_items("uvf", &[RawItem::new(3, vec![0x11; 96])]) {
        write_seed(&dir16, "valid_ufvk_orchard.txt", ufvk_ok.as_bytes());
    }
    if let Some(uivk_ok) = zip316_raw::try_encode_items("uvi", &[RawItem::new(3, vec![0x22; 64])]) {
        write_seed(&dir16, "valid_uivk_orchard.txt", uivk_ok.as_bytes());
    }
    write_seed(&dir16, "struct_uivk_33.bin", &[0x00, 0x00, 0, 3, 0, 1, 2, 3]);
    write_seed(&dir16, "struct_ufvk_0x04.bin", &[0x00, 0x01, 0, 3, 0, 1, 2, 3]);
    write_seed(&dir16, "struct_uivk_32_bad.bin", &[0x00, 0x00, 0, 2, 0, 1, 2, 3]);

    // -------------------------------------------------------------------------
    // Target 17: pczt_pq_roles
    // -------------------------------------------------------------------------
    let dir17 = corpora_root.join("pczt_pq_roles");
    // 2 inputs, 1 output, complementary signers (merges, finalizes, extracts, round-trips!)
    let mut p17_2in = vec![0x06]; // n_in=2, n_out=1, conflict=0, dup=0
    p17_2in.extend_from_slice(&[0x11, 0, 0, 0, 0]); // first_txid, first_idx
    for i in 0u8..2 {
        // flags=0 (valid val/fmt/sch, single-key body, matching commit, seq=None)
        p17_2in.push(0x00);
        p17_2in.push(0x20 + i); // txid fill
        p17_2in.extend_from_slice(&(u32::from(i)).to_le_bytes()); // prevout_idx
        p17_2in.extend_from_slice(&500_000u64.to_le_bytes()); // value
        p17_2in.push(0x30 + i); // pk fill
        p17_2in.push(0x40 + i); // sig fill
        p17_2in.push(0x08); // opt_sig_kind % 8 == 0 (complementary signers), bit 3 = key_origin
    }
    // 1 output
    p17_2in.push(0x08); // oflags=valid, with proprietary
    p17_2in.extend_from_slice(&400_000u64.to_le_bytes());
    p17_2in.push(0x55); // commitment fill
    write_seed(&dir17, "comp_2in_1out_extract.bin", &p17_2in);

    // 1 input with signature + matching script_sig across b1/b2 (opt_sig_kind % 8 == 3)
    let mut p17_1in_agree = vec![0x05, 0x11, 0, 0, 0, 0, 0x00, 0x21, 1, 0, 0, 0];
    p17_1in_agree.extend_from_slice(&200_000u64.to_le_bytes());
    p17_1in_agree.extend_from_slice(&[0x31, 0x41, 0x03, 0x00]);
    p17_1in_agree.extend_from_slice(&100_000u64.to_le_bytes());
    p17_1in_agree.push(0x66);
    write_seed(&dir17, "sig_and_scriptsig_merge.bin", &p17_1in_agree);

    // Conflicting sequence / proprietary / signature seeds (test symmetric merge == None)
    let mut p17_conflict = p17_2in.clone();
    p17_conflict[0] = 0x16; // conflict_mode = 1
    write_seed(&dir17, "conflict_sequence.bin", &p17_conflict);

    // common-2 probe: garbage script_sig with signature=None (opt_sig_kind % 8 == 5 at byte 22)
    let mut p17_c2 = p17_1in_agree.clone();
    p17_c2[22] = 0x05;
    write_seed(&dir17, "probe_common2_garbage_scriptsig.bin", &p17_c2);

    // common-3 probe: duplicate prevout (header bit 7 set, first_txid byte matches input 0's 0x20)
    let mut p17_c3 = p17_2in.clone();
    p17_c3[0] |= 0x80;
    p17_c3[1] = 0x20;
    write_seed(&dir17, "probe_common3_dup_prevout.bin", &p17_c3);

    println!("Generated seed corpora for all 10 targets under {}", corpora_root.display());
}
