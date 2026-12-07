//! Target 2 (`verify_structured`, FUZZ-002 + WPT-08): field-aware structured
//! mutations of valid Regular, Custody, and non-minimal-counter signatures for
//! `zpq-blake2-160 0.3.0`.
//!
//! Asserts:
//! 1. Exact agreement between `zpq_blake2_160::verify`, `internals::verify_untraced`,
//!    and independent from-spec `refimpl::verify` (`blake2s_simd`/`blake2b_simd`).
//! 2. Strict non-malleability on BOTH canonical and valid non-minimal signatures:
//!    any field tamper, attacker counter-swap + chain advance, PK/msg edit, swap,
//!    or regrind MUST reject.
//! 3. WPT-08 counter canonicality separation:
//!    - Honest Regular & Custody signatures verify (`verify == true`) AND are
//!      canonical (`oracle::is_canonical == Ok(true)`).
//!    - Valid non-minimal counter signatures (both the published
//!      `second-counter-in-layer-0` KAT and dynamically resigned multi-layer
//!      non-minimal signatures via `ResignNonMinimalCounter`) verify permissively
//!      (`verify == true`) while `oracle::is_canonical == Ok(false)`.
#![no_main]

use bonsai_fuzz_support::{
    internals,
    layout::{fields, layer_start, N},
    oracle,
    refimpl::{self, Hashes, Mode, Node, Reject, Transcript},
    util::{
        load_pinned_custody_kats, load_pinned_nonminimal_kats, pool_seeds, register_exit_reporter,
    },
};
use libfuzzer_sys::fuzz_target;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use zpq_blake2_160::{KeyMode, SigningKey};

struct Triple {
    custody: bool,
    is_canonical: bool,
    pk: [u8; 40],
    alt_mode_pk: [u8; 40],
    msg: Vec<u8>,
    sig: [u8; 7812],
    other: [u8; 7812],
    sk_seed: Option<Node>,
    transcript: Transcript,
}

fn pool() -> &'static Vec<Triple> {
    static POOL: OnceLock<Vec<Triple>> = OnceLock::new();
    POOL.get_or_init(|| {
        register_exit_reporter(report_reachability);
        let [k1, k2, s] = pool_seeds(0);
        let reg = SigningKey::from_seeds(KeyMode::Regular, k1, k2, s);
        let reg_pk = reg.public_key();
        let (reg_sk_seed, _) = refimpl::secret_seeds(&k1, &k2, Mode::Regular);

        let custody_kats = load_pinned_custody_kats();
        assert!(
            !custody_kats.is_empty(),
            "expected valid Custody KAT in bonsai.tf-pin/vectors/kat.json"
        );
        let cust_pk = custody_kats[0].0;

        let nonminimal_kats = load_pinned_nonminimal_kats();
        assert!(
            !nonminimal_kats.is_empty(),
            "expected valid second-counter KAT in bonsai.tf-pin/vectors/kat.json"
        );

        let mut items = Vec::with_capacity(8 + custody_kats.len() + nonminimal_kats.len());
        // 8 Regular honest triples across varied message lengths (0..112 bytes).
        for i in 0..8usize {
            let msg: Vec<u8> = (0..i * 16).map(|b| (b * 7 + i) as u8).collect();
            let sig = reg.sign(&msg);
            let other = reg.sign(&[&msg[..], b"/other"].concat());
            let transcript = refimpl::verify(&reg_pk, &msg, &sig)
                .expect("regular pool sig must verify under refimpl");
            items.push(Triple {
                custody: false,
                is_canonical: true,
                pk: reg_pk,
                alt_mode_pk: cust_pk,
                msg,
                sig,
                other,
                sk_seed: Some(reg_sk_seed),
                transcript,
            });
        }
        let transplant = items[0].sig;
        // Valid Custody KAT triple(s) loaded straight from pinned `kat.json`.
        for (pk, msg, sig) in custody_kats {
            let transcript = refimpl::verify(&pk, &msg, &sig)
                .expect("custody KAT must verify under refimpl");
            items.push(Triple {
                custody: true,
                is_canonical: true,
                pk,
                alt_mode_pk: reg_pk,
                msg,
                sig,
                other: transplant,
                sk_seed: None,
                transcript,
            });
        }
        // Valid non-minimal counter KAT (`second-counter-in-layer-0`).
        for (pk, msg, sig) in nonminimal_kats {
            let transcript = refimpl::verify(&pk, &msg, &sig)
                .expect("second-counter KAT must verify under refimpl");
            assert_eq!(
                oracle::is_canonical(&pk, &msg, &sig),
                Ok(false),
                "second-counter KAT must be detected as non-canonical"
            );
            items.push(Triple {
                custody: false,
                is_canonical: false,
                pk,
                alt_mode_pk: cust_pk,
                msg,
                sig,
                other: transplant,
                sk_seed: None,
                transcript,
            });
        }
        items
    })
}

static TOTAL: AtomicU64 = AtomicU64::new(0);
static REGULAR_RUNS: AtomicU64 = AtomicU64::new(0);
static CUSTODY_RUNS: AtomicU64 = AtomicU64::new(0);
static NONMINIMAL_SEED_RUNS: AtomicU64 = AtomicU64::new(0);
static UNTOUCHED_CANONICAL_ACCEPTED: AtomicU64 = AtomicU64::new(0);
static NONMINIMAL_VALID_ACCEPTED: AtomicU64 = AtomicU64::new(0);
static REJ_LEN: AtomicU64 = AtomicU64::new(0);
static REJ_L0: AtomicU64 = AtomicU64::new(0);
static REJ_L1: AtomicU64 = AtomicU64::new(0);
static REJ_L2: AtomicU64 = AtomicU64::new(0);
static REJ_ROOT: AtomicU64 = AtomicU64::new(0);
static COUNTER_ADVANCE_OPS: AtomicU64 = AtomicU64::new(0);
static RESIGN_NONMINIMAL_OPS: AtomicU64 = AtomicU64::new(0);
static REGRIND_OPS: AtomicU64 = AtomicU64::new(0);

extern "C" fn report_reachability() {
    eprintln!(
        "[reachability] verify_structured total={} regular={} custody={} nonminimal_kat={} canonical_accepted={} nonminimal_valid_accepted={} rej_len={} rej_l0={} rej_l1={} rej_l2={} rej_root={} counter_advance_ops={} resign_nonminimal_ops={} regrind_ops={}",
        TOTAL.load(Ordering::Relaxed),
        REGULAR_RUNS.load(Ordering::Relaxed),
        CUSTODY_RUNS.load(Ordering::Relaxed),
        NONMINIMAL_SEED_RUNS.load(Ordering::Relaxed),
        UNTOUCHED_CANONICAL_ACCEPTED.load(Ordering::Relaxed),
        NONMINIMAL_VALID_ACCEPTED.load(Ordering::Relaxed),
        REJ_LEN.load(Ordering::Relaxed),
        REJ_L0.load(Ordering::Relaxed),
        REJ_L1.load(Ordering::Relaxed),
        REJ_L2.load(Ordering::Relaxed),
        REJ_ROOT.load(Ordering::Relaxed),
        COUNTER_ADVANCE_OPS.load(Ordering::Relaxed),
        RESIGN_NONMINIMAL_OPS.load(Ordering::Relaxed),
        REGRIND_OPS.load(Ordering::Relaxed),
    );
}

struct Input<'a>(&'a [u8]);

impl Input<'_> {
    fn byte(&mut self) -> Option<u8> {
        let (&first, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(first)
    }
    fn u16(&mut self) -> Option<usize> {
        Some((usize::from(self.byte()?) << 8) | usize::from(self.byte()?))
    }
}

/// FUZZ-002 + WPT-08 field-aware mutation operators.
enum SigMutation {
    FlipFieldBit { field_idx: usize, byte_off: u8, bit: u8 },
    CopyFieldFromOther { field_idx: usize },
    /// Attacker-side (no secret): swap to a different qualifying counter and
    /// advance chains where new digit > old digit. Must ALWAYS reject.
    MutateCounterAndAdvance { layer: u8, skip: u8, advance: bool },
    OverwriteCounter { layer: u8, bytes: [u8; 4] },
    MutatePkBit { bit: usize },
    MutateMsg { mode: u8, idx: usize, byte: u8 },
    ChangeLength { which: u8, len: usize },
    SwapForsOrWots { a: u8, b: u8, region: u8 },
    SwapModePkOrWholeOther { swap_pk: bool },
    RegrindAllLayers,
    /// WPT-08 signer-side non-minimal counter construction: using `sk_seed`,
    /// legitimately resign one layer with a later qualifying counter `c' > c_min`.
    /// Must verify permissively (`verify == true`) and fail canonicality
    /// (`oracle::is_canonical == Ok(false)`), while any further tampering rejects.
    ResignNonMinimalCounter { layer: u8, skip: u8 },
}

impl SigMutation {
    fn decode(input: &mut Input<'_>) -> Option<Self> {
        let op = input.byte()?;
        match op % 11 {
            0 => Some(Self::FlipFieldBit {
                field_idx: input.u16()?,
                byte_off: input.byte()?,
                bit: input.byte()?,
            }),
            1 => Some(Self::CopyFieldFromOther {
                field_idx: input.u16()?,
            }),
            2 => Some(Self::MutateCounterAndAdvance {
                layer: input.byte()?,
                skip: input.byte()?,
                advance: input.byte()? & 1 == 1,
            }),
            3 => Some(Self::OverwriteCounter {
                layer: input.byte()?,
                bytes: [input.byte()?, input.byte()?, input.byte()?, input.byte()?],
            }),
            4 => Some(Self::MutatePkBit { bit: input.u16()? }),
            5 => Some(Self::MutateMsg {
                mode: input.byte()?,
                idx: input.u16()?,
                byte: input.byte()?,
            }),
            6 => Some(Self::ChangeLength {
                which: input.byte()?,
                len: input.u16()?,
            }),
            7 => Some(Self::SwapForsOrWots {
                a: input.byte()?,
                b: input.byte()?,
                region: input.byte()?,
            }),
            8 => Some(Self::SwapModePkOrWholeOther {
                swap_pk: ((op / 11) & 1) != 0,
            }),
            9 => Some(Self::RegrindAllLayers),
            _ => Some(Self::ResignNonMinimalCounter {
                layer: input.byte()?,
                skip: input.byte()?,
            }),
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let items = pool();
    let mut input = Input(data);
    let Some(choice) = input.byte() else { return };
    TOTAL.fetch_add(1, Ordering::Relaxed);

    let item = &items[usize::from(choice) % items.len()];
    if item.custody {
        CUSTODY_RUNS.fetch_add(1, Ordering::Relaxed);
    } else if !item.is_canonical {
        NONMINIMAL_SEED_RUNS.fetch_add(1, Ordering::Relaxed);
    } else {
        REGULAR_RUNS.fetch_add(1, Ordering::Relaxed);
    }
    let all_fields = fields();

    let mut pk2 = item.pk.to_vec();
    let mut msg2 = item.msg.clone();
    let mut sig2 = item.sig.to_vec();
    let mut reground = false;
    // Exact set of valid `(signature, is_canonical)` states reachable by legitimate
    // signing (the initial triple plus any valid `ResignNonMinimalCounter` states).
    let mut known_valid_sigs: Vec<([u8; 7812], bool)> = vec![(item.sig, item.is_canonical)];

    for _ in 0..6 {
        let Some(m) = SigMutation::decode(&mut input) else {
            break;
        };
        match m {
            SigMutation::FlipFieldBit {
                field_idx,
                byte_off,
                bit,
            } => {
                let range = all_fields[field_idx % all_fields.len()].1.clone();
                if range.start < sig2.len() {
                    let at =
                        (range.start + usize::from(byte_off) % range.len()).min(sig2.len() - 1);
                    sig2[at] ^= 1 << (bit % 8);
                }
            }
            SigMutation::CopyFieldFromOther { field_idx } => {
                let range = all_fields[field_idx % all_fields.len()].1.clone();
                if range.end <= sig2.len() {
                    sig2[range.clone()].copy_from_slice(&item.other[range]);
                }
            }
            SigMutation::MutateCounterAndAdvance {
                layer,
                skip,
                advance,
            } => {
                let layer = usize::from(layer) % 3;
                if sig2.len() != 7812 {
                    continue;
                }
                let hashes = Hashes::new(&item.pk[..20].try_into().unwrap());
                let (tree, leaf) = item.transcript.positions[layer];
                let signed = item.transcript.signed[layer];
                let cur_counter = oracle::counter(&sig2, layer);
                let found = (0..25_000u32)
                    .filter(|&c| c != cur_counter)
                    .filter_map(|c| {
                        Some((c, hashes.digit_hash(layer as u8, tree, leaf, &signed, c).1?))
                    })
                    .nth(usize::from(skip) % 3);
                if let Some((c, digits)) = found {
                    COUNTER_ADVANCE_OPS.fetch_add(1, Ordering::Relaxed);
                    let start = layer_start(layer);
                    sig2[start..start + 4].copy_from_slice(&c.to_be_bytes());
                    if advance {
                        for i in 0..53 {
                            let at = start + 4 + N * i;
                            let mut x: [u8; 20] = sig2[at..at + N].try_into().unwrap();
                            for step in item.transcript.digits[layer][i]..digits[i] {
                                let a = refimpl::address(
                                    layer as u8,
                                    tree,
                                    0,
                                    [leaf, i as u32, u32::from(step)],
                                );
                                x = hashes.f(a, &x);
                            }
                            sig2[at..at + N].copy_from_slice(&x);
                        }
                    }
                }
            }
            SigMutation::OverwriteCounter { layer, bytes } => {
                let start = layer_start(usize::from(layer) % 3);
                if start + 4 <= sig2.len() {
                    sig2[start..start + 4].copy_from_slice(&bytes);
                }
            }
            SigMutation::MutatePkBit { bit } => {
                if !pk2.is_empty() {
                    let bit = bit % (pk2.len() * 8);
                    pk2[bit / 8] ^= 1 << (bit % 8);
                }
            }
            SigMutation::MutateMsg { mode, idx, byte } => match mode % 4 {
                0 => {
                    if !msg2.is_empty() {
                        let bit = idx % (msg2.len() * 8);
                        msg2[bit / 8] ^= 1 << (bit % 8);
                    } else {
                        msg2.push(byte);
                    }
                }
                1 => msg2.push(0x00),
                2 => {
                    if !msg2.is_empty() {
                        msg2.truncate(idx % msg2.len());
                    }
                }
                _ => msg2.push(byte),
            },
            SigMutation::ChangeLength { which, len } => match which % 4 {
                0 => sig2.resize(7810 + len % 5, 0),
                1 => sig2.truncate(len % 7813),
                2 => sig2.resize(7860, 0),
                _ => pk2.resize(38 + len % 5, 0),
            },
            SigMutation::SwapForsOrWots { a, b, region } => {
                if sig2.len() != 7812 {
                    continue;
                }
                let (start, width, count) = match region % 4 {
                    3 => (20, 220, 18),
                    l => (layer_start(usize::from(l)) + 4, N, 53),
                };
                let (a, b) = (usize::from(a) % count, usize::from(b) % count);
                for k in 0..width {
                    sig2.swap(start + a * width + k, start + b * width + k);
                }
            }
            SigMutation::SwapModePkOrWholeOther { swap_pk } => {
                if swap_pk {
                    pk2 = item.alt_mode_pk.to_vec();
                } else {
                    sig2 = item.other.to_vec();
                }
            }
            SigMutation::RegrindAllLayers => {
                if !reground && pk2.len() == 40 && sig2.len() == 7812 {
                    let pk_arr: [u8; 40] = pk2.as_slice().try_into().unwrap();
                    let sig_arr: [u8; 7812] = sig2.as_slice().try_into().unwrap();
                    let g = oracle::regrind(&pk_arr, &msg2, &sig_arr);
                    sig2 = g.to_vec();
                    reground = true;
                    REGRIND_OPS.fetch_add(1, Ordering::Relaxed);
                }
            }
            SigMutation::ResignNonMinimalCounter { layer, skip } => {
                // Only construct a genuine non-minimal counter signature from an untampered
                // valid state of a key whose `sk_seed` is in the pool.
                let Some(sk_seed) = item.sk_seed else {
                    continue;
                };
                let currently_valid = pk2.as_slice() == &item.pk[..]
                    && msg2.as_slice() == item.msg.as_slice()
                    && known_valid_sigs
                        .iter()
                        .any(|(s, _)| s.as_slice() == sig2.as_slice());
                if !currently_valid || sig2.len() != 7812 {
                    continue;
                }
                let layer = usize::from(layer) % 3;
                let hashes = Hashes::new(&item.pk[..20].try_into().unwrap());
                let (tree, leaf) = item.transcript.positions[layer];
                let signed = item.transcript.signed[layer];
                let min_counter = item.transcript.counters[layer];
                // Find a strictly larger qualifying counter `c > min_counter`.
                let skip_idx = usize::from(skip) % 2;
                let found = ((min_counter.saturating_add(1))..min_counter.saturating_add(30_000))
                    .filter_map(|c| {
                        Some((c, hashes.digit_hash(layer as u8, tree, leaf, &signed, c).1?))
                    })
                    .nth(skip_idx);
                if let Some((c, digits)) = found {
                    let start = layer_start(layer);
                    sig2[start..start + 4].copy_from_slice(&c.to_be_bytes());
                    for (i, &d) in digits.iter().enumerate() {
                        let val = oracle::chain_value(
                            &hashes,
                            &sk_seed,
                            layer,
                            tree,
                            leaf,
                            i as u32,
                            u32::from(d),
                        );
                        let at = start + 4 + N * i;
                        sig2[at..at + N].copy_from_slice(&val);
                    }
                    let arr: [u8; 7812] = sig2.as_slice().try_into().unwrap();
                    if !known_valid_sigs.iter().any(|(s, _)| s == &arr) {
                        known_valid_sigs.push((arr, false));
                    }
                    RESIGN_NONMINIMAL_OPS.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }

    let accepted = zpq_blake2_160::verify(&pk2, &msg2, &sig2);
    let untraced = internals::verify_untraced(&pk2, &msg2, &sig2);
    let second = refimpl::verify(&pk2, &msg2, &sig2);

    assert_eq!(accepted, untraced, "traced vs untraced crate verify disagreement");
    assert_eq!(
        accepted,
        second.is_ok(),
        "crate vs independent refimpl disagreement: {second:?}"
    );

    let matched = if pk2.as_slice() == &item.pk[..] && msg2.as_slice() == item.msg.as_slice() {
        known_valid_sigs
            .iter()
            .find(|(s, _)| s.as_slice() == sig2.as_slice())
            .map(|&(_, canonical)| canonical)
    } else {
        // LibFuzzer can reconstruct another valid pool triple (e.g., truncating a Custody KAT
        // message to `""` and applying both `SwapModePkOrWholeOther` ops to land on `items[0]`).
        items
            .iter()
            .find(|t| {
                pk2.as_slice() == &t.pk[..]
                    && msg2.as_slice() == t.msg.as_slice()
                    && sig2.as_slice() == &t.sig[..]
            })
            .map(|t| t.is_canonical)
    };

    assert_eq!(
        accepted,
        matched.is_some(),
        "a tampered triple verified, or a valid triple rejected"
    );

    match second {
        Ok(_) => {
            let want_canonical = matched.expect("accepted must be in known_valid_sigs");
            let got_canonical = oracle::is_canonical(&pk2, &msg2, &sig2)
                .expect("valid signature must not return Reject from is_canonical");
            assert_eq!(
                got_canonical, want_canonical,
                "WPT-08 canonicality mismatch: expected canonical={want_canonical}, got {got_canonical}"
            );
            if want_canonical {
                UNTOUCHED_CANONICAL_ACCEPTED.fetch_add(1, Ordering::Relaxed);
            } else {
                NONMINIMAL_VALID_ACCEPTED.fetch_add(1, Ordering::Relaxed);
            }
        }
        Err(Reject::PublicKeyLength | Reject::SignatureLength) => {
            REJ_LEN.fetch_add(1, Ordering::Relaxed);
        }
        Err(Reject::DigitHash { layer: 0 }) => {
            REJ_L0.fetch_add(1, Ordering::Relaxed);
        }
        Err(Reject::DigitHash { layer: 1 }) => {
            REJ_L1.fetch_add(1, Ordering::Relaxed);
        }
        Err(Reject::DigitHash { layer: 2 }) => {
            REJ_L2.fetch_add(1, Ordering::Relaxed);
        }
        Err(Reject::DigitHash { .. }) => unreachable!(),
        Err(Reject::Root) => {
            REJ_ROOT.fetch_add(1, Ordering::Relaxed);
        }
    }
});
