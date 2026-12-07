//! Target 15: `unified_address_pq`
//!
//! Fuzzes ZIP 316 R2 Unified Addresses with PQ transparent receivers (`0x04`) and
//! `zcash_address::unified::pq_lookup` (combining gemini `fuzz_009`, claude
//! `wallet/tests/lookup_fuzz.rs`, and all 74 lookup vectors as seeds).
//!
//! Real spec invariants asserted directly:
//! - Accepted UAs round-trip through `encode` and `decode` and satisfy ZIP 316 companion
//!   and HRP rules (no P2PKH/P2SH/Sapling beside PQ; no `zu` HRP with transparent receivers).
//! - `pq_lookup::parse` canonical form is lowercase, fixed-length (91/95/98), idempotent,
//!   network-exclusive, and decodes as a single-PQ R2 `tu` Unified Address.
//! - `pq_lookup::parse` and `unified::Address::decode` agree per BIP 350 (uppercase and
//!   strict zero Bech32m padding). [Exposes `common-10` on pinned `28a1c5ae5`.]
//! - `Address::try_from_items` only accepts containers that round-trip through `encode` and
//!   `decode` (rejects spoofed `Receiver::Unknown { typecode: 0x03 }`). [Exposes `common-7`
//!   on pinned `28a1c5ae5`.]
//!
//! Set `FUZZ_DEFER_KNOWN_BUGS=1` ONLY for companion deep-coverage measurement after
//! capturing strict minimized artifacts for `common-7` and `common-10`.
#![no_main]

use std::sync::Once;

use common_fuzz_support::{
    defer_known_bugs,
    reach::{Counter, register_atexit},
    zip316_raw::{self, RawItem, TU, U0, ZU},
};
use libfuzzer_sys::fuzz_target;
use zcash_address::unified::{
    Address, Container, Encoding, PqReceiver, PqScheme, Receiver, Revision, Uitem,
    pq_lookup::{self, PqLookupError},
};
use zcash_protocol::consensus::NetworkType;

const NETS: [NetworkType; 3] = [NetworkType::Main, NetworkType::Test, NetworkType::Regtest];

static ATEXIT: Once = Once::new();
static TOTAL: Counter = Counter::new();
static UA_DECODED: Counter = Counter::new();
static UA_WITH_PQ_DECODED: Counter = Counter::new();
static LOOKUP_ACCEPTED: Counter = Counter::new();
static STRUCTURED_ENCODED: Counter = Counter::new();
static TRY_FROM_ITEMS_OK: Counter = Counter::new();
static KNOWN_COMMON7_HITS: Counter = Counter::new();
static KNOWN_COMMON10_UPPER_HITS: Counter = Counter::new();
static KNOWN_COMMON10_PAD_HITS: Counter = Counter::new();

extern "C" fn report_reachability() {
    eprintln!(
        "[reachability] target=unified_address_pq total={} ua_decoded={} ua_with_pq_decoded={} lookup_accepted={} structured_encoded={} try_from_items_ok={} known_common7_hits={} known_common10_upper_hits={} known_common10_pad_hits={}",
        TOTAL.get(),
        UA_DECODED.get(),
        UA_WITH_PQ_DECODED.get(),
        LOOKUP_ACCEPTED.get(),
        STRUCTURED_ENCODED.get(),
        TRY_FROM_ITEMS_OK.get(),
        KNOWN_COMMON7_HITS.get(),
        KNOWN_COMMON10_UPPER_HITS.get(),
        KNOWN_COMMON10_PAD_HITS.get(),
    );
}

fn check_address_string(s: &str) {
    // 1. General Unified Address decoder
    if let Ok((net, rev, ua)) = Address::decode(s) {
        UA_DECODED.inc();

        // Round-trip invariant
        let reenc = ua.encode(&net);
        let (n2, r2, ua2) = Address::decode(&reenc).expect("re-encoded UA must decode");
        assert_eq!((net, rev, &ua), (n2, r2, &ua2), "UA round-trip mismatch");

        let data_items: Vec<Receiver> = ua.items();
        assert!(!data_items.is_empty(), "decoded UA must have at least one data item");

        // No decoded container should yield Unknown for defined typecodes 0x00..=0x04
        for item in &data_items {
            if let Receiver::Unknown { typecode, .. } = item {
                assert!(
                    *typecode > 0x04,
                    "decoded UA yielded Unknown for defined typecode {typecode:#x}"
                );
            }
        }

        let pq_rec = data_items.iter().find_map(|r| match r {
            Receiver::PqTransparent(pq) => Some(*pq),
            _ => None,
        });
        if let Some(pq) = pq_rec {
            UA_WITH_PQ_DECODED.inc();
            // Companion rule: only Orchard may appear alongside PqTransparent.
            for item in &data_items {
                assert!(
                    matches!(item, Receiver::PqTransparent(_) | Receiver::Orchard(_)),
                    "decoded UA has forbidden PQ companion: {item:?}"
                );
            }
            if rev == Revision::R2 {
                // HRP must be transparent-including (`tu*`), not `zu*`.
                let lower = s.to_ascii_lowercase();
                assert!(
                    lower.starts_with("tu"),
                    "R2 UA with PQ receiver must use tu* HRP, got {s}"
                );
                // If single data item and within MAX_LENGTH, check agreement with pq_lookup::parse.
                if data_items.len() == 1 && s.len() <= pq_lookup::MAX_LENGTH {
                    match pq_lookup::parse(s, net) {
                        Ok(lookup) => {
                            assert_eq!(lookup.receiver(), pq);
                        }
                        Err(PqLookupError::InvalidPadding) => {
                            KNOWN_COMMON10_PAD_HITS.inc();
                            if !defer_known_bugs() {
                                panic!(
                                    "DEFECT common-10 (BIP 350 non-zero padding divergence): Address::decode accepted {:?} while pq_lookup::parse rejected with InvalidPadding",
                                    s
                                );
                            }
                        }
                        Err(e) => {
                            panic!(
                                "Address::decode accepted single-PQ R2 UA {:?} but pq_lookup::parse failed with {:?}",
                                s, e
                            );
                        }
                    }
                }
            }
        }
    }

    // 2. pq_lookup::parse invariants (claude wallet/tests/lookup_fuzz.rs)
    for net in NETS {
        let Ok(lookup) = pq_lookup::parse(s, net) else {
            continue;
        };
        LOOKUP_ACCEPTED.inc();

        let canonical = lookup.canonical().to_owned();
        assert!(s.len() <= pq_lookup::MAX_LENGTH);
        assert!(s.is_ascii());
        assert_eq!(canonical, canonical.to_ascii_lowercase());
        assert_eq!(canonical, pq_lookup::encode(net, lookup.receiver()));

        let again = pq_lookup::parse(&canonical, net).expect("canonical lookup must re-parse");
        assert_eq!(again.canonical(), canonical);
        assert_eq!(again.receiver(), lookup.receiver());

        let want_len = match net {
            NetworkType::Main => 91,
            NetworkType::Test => 95,
            NetworkType::Regtest => 98,
        };
        assert_eq!(canonical.len(), want_len);

        // Canonical string is a valid R2 `tu` UA with exactly one PQ item.
        let (found, rev, address) = Address::decode(&canonical).expect("canonical lookup is a UA");
        assert_eq!(found, net);
        assert_eq!(rev, Revision::R2);
        let parsed = address.items_as_parsed();
        assert_eq!(parsed.len(), 1);
        assert!(matches!(
            &parsed[0],
            Uitem::Data(Receiver::PqTransparent(r)) if *r == lookup.receiver()
        ));

        // Any second spelling differs only by case or metadata items.
        if s.to_ascii_lowercase() != canonical {
            let (_, _, a) =
                Address::decode(&s.to_ascii_lowercase()).expect("lowercased lookup is a UA");
            assert!(
                a.items_as_parsed().len() > 1,
                "a second spelling must differ by metadata"
            );
        }

        // Network exclusivity.
        for other in NETS.into_iter().filter(|n| *n != net) {
            assert!(
                pq_lookup::parse(s, other).is_err(),
                "lookup string accepted on two networks ({net:?} and {other:?})"
            );
        }

        // Agreement with general Address::decode(s) on the exact input string `s`.
        match Address::decode(s) {
            Ok((d_net, d_rev, _)) => {
                assert_eq!(d_net, net);
                assert_eq!(d_rev, Revision::R2);
            }
            Err(e) => {
                let is_upper = s.bytes().any(|b| b.is_ascii_uppercase())
                    && s == s.to_ascii_uppercase()
                    && Address::decode(&s.to_ascii_lowercase()).is_ok();
                if is_upper {
                    KNOWN_COMMON10_UPPER_HITS.inc();
                    if !defer_known_bugs() {
                        panic!(
                            "DEFECT common-10 (BIP 350 uppercase divergence): pq_lookup::parse accepted uppercase {:?} while Address::decode rejected with {:?}",
                            s, e
                        );
                    }
                } else {
                    panic!(
                        "pq_lookup::parse accepted {:?} but Address::decode rejected with {:?}",
                        s, e
                    );
                }
            }
        }
    }
}

fn check_structured_raw(data: &[u8]) {
    if data.len() < 36 {
        return;
    }
    let flags = data[0];
    let net_idx = (data[1] as usize) % 3;
    let net = NETS[net_idx];
    let scheme = data[2];
    let mut commit = [0u8; 32];
    commit.copy_from_slice(&data[3..35]);
    let mut raw_33 = [0u8; 33];
    raw_33[0] = scheme;
    raw_33[1..].copy_from_slice(&commit);
    let pq_rec = PqReceiver::from_bytes(raw_33);
    assert_eq!(pq_rec.commitment(), &commit);
    assert_eq!(pq_rec.scheme(), PqScheme::from_byte(scheme));

    // Direct encode/decode parity
    let encoded = pq_lookup::encode(net, pq_rec);
    check_address_string(&encoded);

    // Structured raw ZIP 316 builder (reaches deep decoder & BIP 350 checks)
    let hrp = match (flags >> 4) % 5 {
        0 | 1 | 2 => TU[net_idx],
        3 => ZU[net_idx],
        _ => U0[net_idx],
    };
    let mut items = vec![RawItem::new(4, raw_33.to_vec())];
    let extra = data[35];
    match extra % 10 {
        0 => items.push(RawItem::new(0xe0, vec![1, 2, 3, 4])),
        1 => {
            items.push(RawItem::new(0xe0, vec![1, 2, 3, 4]));
            items.push(RawItem::new(0xe1, vec![5; 8]));
        }
        2 => items.push(RawItem::new(0xc0 + u64::from(extra & 0x1f), vec![7; 12])),
        3 => items.push(RawItem::new(0xe2, vec![7; 4])),
        4 => items.insert(0, RawItem::new(3, vec![9; 43])),
        5 => items.insert(0, RawItem::new(u64::from(extra % 3), vec![9; 20])),
        6 => items[0].nonminimal_length = true,
        7 => items[0].nonminimal_typecode = true,
        8 => items[0].data.truncate(32),
        _ => {}
    }

    if let Some(mut s) = zip316_raw::try_encode_items(hrp, &items) {
        STRUCTURED_ENCODED.inc();
        match flags & 0x07 {
            1 => s = s.to_uppercase(),
            2 => {
                if let Some(padded) = zip316_raw::set_nonzero_bech32m_padding(&s) {
                    s = padded;
                }
            }
            3 => {
                if let Some(b) = s.as_bytes().first().copied() {
                    let mut bytes = s.into_bytes();
                    bytes[0] = b.to_ascii_uppercase();
                    s = String::from_utf8(bytes).unwrap();
                }
            }
            _ => {}
        }
        check_address_string(&s);
    }

    // Structured `Address::try_from_items` round-trip check (covers `common-7`)
    let rev = if flags & 8 == 0 {
        Revision::R2
    } else {
        Revision::R0
    };
    let unk_tc = u32::from(extra & 0x0f);
    let unk_len = (usize::from(data.get(36).copied().unwrap_or(5)) % 45).max(1);
    let mut try_items = vec![Uitem::Data(Receiver::PqTransparent(pq_rec))];
    if flags & 0x80 != 0 {
        try_items.push(Uitem::Data(Receiver::Unknown {
            typecode: unk_tc,
            data: vec![0xab; unk_len],
        }));
    } else if extra & 1 != 0 {
        try_items.push(Uitem::Data(Receiver::Orchard([0x33; 43])));
    }

    if let Ok(ua) = Address::try_from_items(rev, try_items) {
        TRY_FROM_ITEMS_OK.inc();
        let has_spoofed_03 = ua
            .items()
            .iter()
            .any(|r| matches!(r, Receiver::Unknown { typecode: 0x03, .. }));
        let enc = ua.encode(&net);
        match Address::decode(&enc) {
            Ok((dn, dr, dua)) => {
                if (dn, dr, &dua) != (net, rev, &ua) {
                    let normalized_match = ua.items_as_parsed().len() == dua.items_as_parsed().len()
                        && ua
                            .items_as_parsed()
                            .iter()
                            .zip(dua.items_as_parsed().iter())
                            .all(|(orig, dec)| match (orig, dec) {
                                (
                                    Uitem::Data(Receiver::Unknown { typecode: 0x03, data }),
                                    Uitem::Data(Receiver::Orchard(o)),
                                ) => data.as_slice() == o.as_slice(),
                                _ => orig == dec,
                            });
                    if has_spoofed_03 && (dn, dr) == (net, rev) && normalized_match {
                        KNOWN_COMMON7_HITS.inc();
                        if !defer_known_bugs() {
                            panic!(
                                "DEFECT common-7 (Unknown(0x03) companion spoofing): Address::try_from_items accepted 43-byte Receiver::Unknown {{ typecode: 0x03 }} alongside PQ without normalizing to Orchard (round-trip mismatch on {:?})",
                                enc
                            );
                        }
                    } else {
                        assert_eq!(
                            (dn, dr, dua),
                            (net, rev, ua),
                            "try_from_items round-trip mismatch"
                        );
                    }
                }
            }
            Err(e) => {
                if has_spoofed_03 {
                    KNOWN_COMMON7_HITS.inc();
                    if !defer_known_bugs() {
                        panic!(
                            "DEFECT common-7 (Unknown(0x03) companion spoofing): Address::try_from_items accepted Receiver::Unknown {{ typecode: 0x03 }} alongside PQ and encoded undecodable string {:?}: decode err={:?}",
                            enc, e
                        );
                    }
                } else {
                    panic!(
                        "Address::try_from_items accepted container that failed decode: enc={:?} err={:?}",
                        enc, e
                    );
                }
            }
        }
    }
}

fuzz_target!(|data: &[u8]| {
    register_atexit(&ATEXIT, report_reachability);
    TOTAL.inc();

    if data.is_empty() {
        return;
    }

    if data[0] == 0x00 {
        check_structured_raw(&data[1..]);
    } else {
        if let Ok(s) = std::str::from_utf8(data) {
            check_address_string(s);
        }
        // Also exercise structured encoder on non-UTF8 / longer inputs so mutations explore both.
        if data.len() >= 36 && data[0] >= 0x80 {
            check_structured_raw(&data[1..]);
        }
    }
});
