//! Target 16: `ufvk_uivk_decode`
//!
//! Fuzzes `zcash_address::unified::Ufvk::decode` and `Uivk::decode`, seeded with
//! `codex/viewing-keys.tsv` and structured ZIP 316 viewing-key encodings.
//!
//! Real spec invariants asserted directly:
//! - No panics on any input; every accepted UFVK/UIVK round-trips through `encode`/`decode`.
//! - UFVK MUST reject typecode `0x04` (no PQ items in a UFVK).
//! - UIVK typecode `0x04` MUST satisfy:
//!   - `Revision::R2` only (`uvi*`), never Revision 0 (`uivk*`);
//!   - payload length is a non-empty multiple of 33 bytes (`33 * N`, `N >= 1`);
//!   - only `Orchard` may appear as a companion data item (no P2PKH, P2SH, Sapling, or unknown).
//!
//! Note: Common `origin/main` (`28a1c5ae5`) lacks PR #816 (`common-5`), so these ZIP
//! viewing-key assertions catch `common-5` immediately in default strict mode.
//! Set `FUZZ_DEFER_KNOWN_BUGS=1` ONLY for the companion deep-coverage pass after preserving
//! minimized strict reproducers in `local-fuzz/artifacts/ufvk_uivk_decode/`.
#![no_main]

use std::sync::Once;

use common_fuzz_support::{
    defer_known_bugs,
    reach::{Counter, register_atexit},
    zip316_raw::{self, RawItem, UIVK0, UVF, UVI, UVIEW0},
};
use libfuzzer_sys::fuzz_target;
use zcash_address::unified::{self, Container, Encoding, Fvk, Ivk, Revision};

static ATEXIT: Once = Once::new();
static TOTAL: Counter = Counter::new();
static UFVK_DECODED: Counter = Counter::new();
static UIVK_DECODED: Counter = Counter::new();
static STRUCTURED_ENCODED: Counter = Counter::new();
static KNOWN_COMMON5_UFVK_0X04_HITS: Counter = Counter::new();
static KNOWN_COMMON5_UIVK_LEN_HITS: Counter = Counter::new();
static KNOWN_COMMON5_UIVK_COMPANION_HITS: Counter = Counter::new();
static KNOWN_COMMON5_UIVK_R0_HITS: Counter = Counter::new();

extern "C" fn report_reachability() {
    eprintln!(
        "[reachability] target=ufvk_uivk_decode total={} ufvk_decoded={} uivk_decoded={} structured_encoded={} known_common5_ufvk_0x04_hits={} known_common5_uivk_len_hits={} known_common5_uivk_companion_hits={} known_common5_uivk_r0_hits={}",
        TOTAL.get(),
        UFVK_DECODED.get(),
        UIVK_DECODED.get(),
        STRUCTURED_ENCODED.get(),
        KNOWN_COMMON5_UFVK_0X04_HITS.get(),
        KNOWN_COMMON5_UIVK_LEN_HITS.get(),
        KNOWN_COMMON5_UIVK_COMPANION_HITS.get(),
        KNOWN_COMMON5_UIVK_R0_HITS.get(),
    );
}

fn check_vk_string(s: &str) {
    // 1. UFVK decode + roundtrip + no-0x04 rule
    if let Ok((net, rev, ufvk)) = unified::Ufvk::decode(s) {
        UFVK_DECODED.inc();
        let reenc = ufvk.encode(&net);
        let (net2, rev2, ufvk2) =
            unified::Ufvk::decode(&reenc).expect("re-encoded UFVK must decode");
        assert_eq!((net, rev, &ufvk), (net2, rev2, &ufvk2), "UFVK round-trip mismatch");

        for item in ufvk.items() {
            if let Fvk::Unknown { typecode: 0x04, data } = item {
                KNOWN_COMMON5_UFVK_0X04_HITS.inc();
                if !defer_known_bugs() {
                    panic!(
                        "DEFECT common-5 (UFVK 0x04 forbidden): Ufvk::decode accepted typecode 0x04 ({} bytes) in {:?} (rev={:?})",
                        data.len(),
                        s,
                        rev
                    );
                }
            }
        }
    }

    // 2. UIVK decode + roundtrip + 33*N / companion / R2 rules
    if let Ok((net, rev, uivk)) = unified::Uivk::decode(s) {
        UIVK_DECODED.inc();
        let reenc = uivk.encode(&net);
        let (net2, rev2, uivk2) =
            unified::Uivk::decode(&reenc).expect("re-encoded UIVK must decode");
        assert_eq!((net, rev, &uivk), (net2, rev2, &uivk2), "UIVK round-trip mismatch");

        let items = uivk.items();
        let pq_item = items.iter().find_map(|item| match item {
            Ivk::Unknown { typecode: 0x04, data } => Some(data.as_slice()),
            _ => None,
        });
        if let Some(data) = pq_item {
            if rev != Revision::R2 {
                KNOWN_COMMON5_UIVK_R0_HITS.inc();
                if !defer_known_bugs() {
                    panic!(
                        "DEFECT common-5 (UIVK 0x04 in R0): Uivk::decode accepted typecode 0x04 in {:?} UIVK {:?}",
                        rev, s
                    );
                }
            }
            if data.is_empty() || data.len() % 33 != 0 {
                KNOWN_COMMON5_UIVK_LEN_HITS.inc();
                if !defer_known_bugs() {
                    panic!(
                        "DEFECT common-5 (UIVK 0x04 33*N rule): Uivk::decode accepted typecode 0x04 with invalid length {} in {:?}",
                        data.len(),
                        s
                    );
                }
            }
            for companion in &items {
                let allowed = matches!(
                    companion,
                    Ivk::Orchard(_) | Ivk::Unknown { typecode: 0x04, .. }
                );
                if !allowed {
                    KNOWN_COMMON5_UIVK_COMPANION_HITS.inc();
                    if !defer_known_bugs() {
                        panic!(
                            "DEFECT common-5 (UIVK 0x04 companion rule): Uivk::decode accepted forbidden companion {:?} alongside typecode 0x04 in {:?}",
                            companion, s
                        );
                    }
                }
            }
        }
    }
}

fn check_structured(data: &[u8]) {
    if data.len() < 4 {
        return;
    }
    let kind = data[0];
    let net_idx = (data[1] as usize) % 3;
    let pq_len_sel = data[2];
    let extra = data[3];
    let payload_seed = &data[4..];

    let hrp = match kind & 3 {
        0 => UVI[net_idx],
        1 => UVF[net_idx],
        2 => UIVK0[net_idx],
        _ => UVIEW0[net_idx],
    };
    let is_fvk = (kind & 1) != 0;

    let mut items = Vec::new();
    // Companion item(s)
    match (kind >> 2) % 5 {
        0 => {
            // Orchard FVK (96B) or IVK (64B)
            items.push(RawItem::new(3, vec![0x11; if is_fvk { 96 } else { 64 }]));
        }
        1 => {
            // Sapling FVK (128B) or IVK (64B)
            items.push(RawItem::new(2, vec![0x22; if is_fvk { 128 } else { 64 }]));
        }
        2 => {
            // P2PKH FVK/IVK (65B) + Orchard
            items.push(RawItem::new(0, vec![0x33; 65]));
            items.push(RawItem::new(3, vec![0x11; if is_fvk { 96 } else { 64 }]));
        }
        3 => {
            // Orchard + unknown data typecode 0x05
            items.push(RawItem::new(3, vec![0x11; if is_fvk { 96 } else { 64 }]));
            items.push(RawItem::new(5, vec![0x44; 32]));
        }
        _ => {
            // PQ-only (no companion)
        }
    }

    // Optional typecode 0x04 item with interesting boundary lengths (0, 1, 32, 33, 34, 65, 66, 99, ...)
    if (kind >> 5) & 1 == 0 {
        let len = match pq_len_sel % 12 {
            0 => 0,
            1 => 1,
            2 => 32,
            3 => 33,
            4 => 34,
            5 => 65,
            6 => 66,
            7 => 67,
            8 => 99,
            9 => 132,
            10 => 1_056, // 32 * 33 shared-width boundary
            _ => usize::from(pq_len_sel) % 140,
        };
        let mut pq_bytes = vec![0x01; len];
        for (dst, src) in pq_bytes.iter_mut().zip(payload_seed.iter().cycle()) {
            *dst = *src;
        }
        let mut item = RawItem::new(4, pq_bytes);
        if extra & 1 != 0 {
            item.nonminimal_length = true;
        }
        if extra & 2 != 0 {
            item.nonminimal_typecode = true;
        }
        items.push(item);
    }

    // Optional metadata item
    if extra & 4 != 0 {
        items.push(RawItem::new(0xc0 + u64::from((extra >> 3) & 0x1f), vec![0x77; 4]));
    }

    // Sort by typecode unless testing out-of-order rejection
    if extra & 8 == 0 {
        items.sort_by_key(|i| i.typecode);
    }

    if let Some(s) = zip316_raw::try_encode_items(hrp, &items) {
        STRUCTURED_ENCODED.inc();
        check_vk_string(&s);
    }
}

fuzz_target!(|data: &[u8]| {
    register_atexit(&ATEXIT, report_reachability);
    TOTAL.inc();

    if data.is_empty() {
        return;
    }

    if data[0] == 0x00 {
        check_structured(&data[1..]);
    } else {
        if let Ok(s) = std::str::from_utf8(data) {
            check_vk_string(s);
        }
        if data[0] >= 0x80 {
            check_structured(&data[1..]);
        }
    }
});
