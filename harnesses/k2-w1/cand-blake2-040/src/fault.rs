//! Fault-injection hook for `cand-blake2-040`, mirroring every site class of the pinned checked
//! signer's `src/fault.rs` (`bonsai.fuzz-fixes-checked`, or `bonsai.pr23` with feature
//! `bonsai-pr23`), including `H` for the BLAKE2s parents of bonsai#46, and adding synchronized
//! dual-pass fault injection (`inject_both_passes`, `inject_both_passes_skip_k`) and
//! `digest.index` bit-flip injection (`inject_digest_index`).
use crate::hash::{MessageDigest, Node};
use crate::params::{FORS_HEIGHT, FORS_TREES, HEIGHTS, WOTS_CHAINS, WOTS_DIGIT_BITS};
use crate::sign::SignError;
use core::cell::RefCell;
use core::ops::RangeInclusive;
use std::collections::BTreeMap;

const TOP_LAYER: usize = HEIGHTS.len() - 1;
const TOP_PATH_NODES: u32 = HEIGHTS[TOP_LAYER] as u32;

/// Every fault site class of the pinned checked signer (exact match to its `src/fault.rs`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Site {
    /// `SK.seed` or `SK.prf` as key generation derives it from the two secret inputs.
    Secret,
    /// An output of F at an address with this layer and kind byte.
    F(u8, u8),
    /// An output of H (BLAKE2s FORS and XMSS parents, bonsai#46) at an address with this layer
    /// and kind byte.
    H(u8, u8),
    /// An output of T at an address with this layer and kind byte.
    T(u8, u8),
    /// A derived right sibling of a regular key's tree in this layer.
    Derived(usize),
    /// The randomizer search's decision on a counter that it accepts (`true`) or rejects (`false`).
    RandomizerSearch(bool),
    /// The message digest of the randomizer that the search accepted.
    Digest,
    /// The counter search's decision in this layer on a counter that qualifies (`true`) or not (`false`).
    Search(usize, bool),
    /// The digit words of the counter that the search in this layer accepted.
    Digits(usize),
    /// The randomizer as the signer copies it into the signature.
    RandomizerOut,
    /// A revealed FORS secret as the signer copies it into the signature.
    ForsSecretOut,
    /// A FORS authentication path as the signer copies it into the signature.
    ForsPathOut,
    /// The counter of this layer as the signer copies it into the signature.
    CounterOut(usize),
    /// A chain value of this layer as the signer copies it into the signature.
    ChainOut(usize),
    /// A hypertree sibling of this layer as the signer copies it into the signature.
    PathOut(usize),
    /// The decision of a key-material check. A fault passes a changed key material or fails an
    /// intact one.
    KeyMaterialCheck,
    /// The signer's decision that every layer used its smallest qualifying counter (`#47`).
    CanonicalCounters,
}

impl Site {
    pub fn class_name(self) -> &'static str {
        match self {
            Site::Secret => "Secret",
            Site::F(_, _) => "F",
            Site::H(_, _) => "H",
            Site::T(_, _) => "T",
            Site::Derived(_) => "Derived",
            Site::RandomizerSearch(_) => "RandomizerSearch",
            Site::Digest => "Digest",
            Site::Search(_, _) => "Search",
            Site::Digits(_) => "Digits",
            Site::RandomizerOut => "RandomizerOut",
            Site::ForsSecretOut => "ForsSecretOut",
            Site::ForsPathOut => "ForsPathOut",
            Site::CounterOut(_) => "CounterOut",
            Site::ChainOut(_) => "ChainOut",
            Site::PathOut(_) => "PathOut",
            Site::KeyMaterialCheck => "KeyMaterialCheck",
            Site::CanonicalCounters => "CanonicalCounters",
        }
    }
}

pub(crate) trait Flip {
    fn flip(&mut self, bit: u8, flip_digest_index: bool);
}

impl<const LEN: usize> Flip for [u8; LEN] {
    fn flip(&mut self, bit: u8, _: bool) {
        self[usize::from(bit / 8) % LEN] ^= 1 << (bit % 8);
    }
}

impl<const LEN: usize> Flip for [Node; LEN] {
    fn flip(&mut self, bit: u8, _: bool) {
        self[usize::from(bit) % LEN].flip(bit, false);
    }
}

/// bonsai#23 taps the digit words (FF-BONSAI-R1 still open there).
impl Flip for [u32; 5] {
    fn flip(&mut self, bit: u8, _: bool) {
        self[usize::from(bit / 32) % 5] ^= 1 << (bit % 32);
    }
}

/// `evan/fuzz-fixes-checked` taps the digits (FF-BONSAI-R1 fix `31c06bb`).
impl Flip for [u32; WOTS_CHAINS] {
    fn flip(&mut self, bit: u8, _: bool) {
        self[usize::from(bit) % WOTS_CHAINS] ^= 1 << (usize::from(bit) % WOTS_DIGIT_BITS);
    }
}

impl Flip for MessageDigest {
    fn flip(&mut self, bit: u8, flip_digest_index: bool) {
        if flip_digest_index {
            self.index ^= 1u32 << (bit & 31);
        } else {
            self.fors_leaves[usize::from(bit) % FORS_TREES] ^=
                1 << (usize::from(bit) % FORS_HEIGHT);
        }
    }
}

impl Flip for bool {
    fn flip(&mut self, _: u8, _: bool) {
        *self = !*self;
    }
}

#[derive(Default)]
struct State {
    armed: Option<(Site, u64, u8)>,
    flip_digest_index: bool,
    fired: bool,
    /// Synchronized dual-pass mode: fires `(site, per_pass_occ..per_pass_occ+fire_span, bit)`
    /// in BOTH pass 1 and pass 2, advancing pass boundary strictly after the 16th
    /// `PathOut(TOP_LAYER)` (the final tap of `sign_choosing`) so `verify()`,
    /// `smallest_counters()`, `CanonicalCounters`, and final `KeyMaterialCheck` (`pass_idx == 3`)
    /// remain completely unfaulted!
    dual: Option<DualFault>,
    counts: Option<BTreeMap<Site, u64>>,
    bound: Option<(SignError, RangeInclusive<u32>)>,
}

struct DualFault {
    site: Site,
    per_pass_occ: u64,
    fire_span: u64,
    bit: u8,
    pass_idx: u32,
    top_path_seen: u32,
    pass_counts: BTreeMap<Site, u64>,
    fired_pass1: u64,
    fired_pass2: u64,
}

std::thread_local! {
    static STATE: RefCell<Option<State>> = const { RefCell::new(None) };
}

pub(crate) fn tap<T: Flip>(site: Site, mut value: T) -> T {
    tap_in_place(site, &mut value);
    value
}

/// Corrupts `value` in place if this is the armed occurrence of `site` (bonsai#23's
/// `tap_mut!`).
pub(crate) fn tap_in_place<T: Flip>(site: Site, value: &mut T) {
    let action = STATE.with_borrow_mut(|state| {
        let state = state.as_mut()?;
        if let Some(counts) = &mut state.counts {
            *counts.entry(site).or_default() += 1;
        }
        if let Some(dual) = &mut state.dual {
            let mut fire_bit = None;
            if dual.pass_idx == 1 || dual.pass_idx == 2 {
                if dual.site == site {
                    let occ = *dual.pass_counts.entry(site).or_default();
                    *dual.pass_counts.entry(site).or_default() = occ + 1;
                    if occ >= dual.per_pass_occ && occ < dual.per_pass_occ.saturating_add(dual.fire_span)
                    {
                        if dual.pass_idx == 1 {
                            dual.fired_pass1 += 1;
                            fire_bit = Some((dual.bit, state.flip_digest_index));
                        } else if dual.pass_idx == 2 {
                            dual.fired_pass2 += 1;
                            fire_bit = Some((dual.bit, state.flip_digest_index));
                        }
                    }
                }
                if site == Site::PathOut(TOP_LAYER) {
                    dual.top_path_seen += 1;
                    if dual.top_path_seen == TOP_PATH_NODES {
                        dual.pass_idx += 1;
                        dual.top_path_seen = 0;
                        dual.pass_counts.clear();
                    }
                }
            }
            return fire_bit;
        }
        let (armed, skip, bit) = state.armed.as_mut()?;
        if *armed != site {
            return None;
        }
        if *skip > 0 {
            *skip -= 1;
            return None;
        }
        let bit = *bit;
        let flip_idx = state.flip_digest_index;
        state.armed = None;
        state.fired = true;
        Some((bit, flip_idx))
    });
    if let Some((bit, flip_idx)) = action {
        value.flip(bit, flip_idx);
    }
}

pub(crate) fn bound(exhausted: SignError) -> Option<RangeInclusive<u32>> {
    STATE.with_borrow(|state| {
        let (search, range) = state.as_ref()?.bound.as_ref()?;
        (*search == exhausted).then(|| range.clone())
    })
}

struct ResetGuard;

impl Drop for ResetGuard {
    fn drop(&mut self) {
        STATE.set(None);
    }
}

fn with<R>(state: State, run: impl FnOnce() -> R) -> (R, State) {
    STATE.set(Some(state));
    let _guard = ResetGuard;
    let result = run();
    let taken = STATE.take().expect("the state stays installed");
    (result, taken)
}

pub fn record<R>(run: impl FnOnce() -> R) -> (R, BTreeMap<Site, u64>) {
    let state = State {
        counts: Some(BTreeMap::new()),
        ..State::default()
    };
    let (result, state) = with(state, run);
    (result, state.counts.expect("recording"))
}

pub fn inject<R>(site: Site, occurrence: u64, bit: u8, run: impl FnOnce() -> R) -> (R, bool) {
    let state = State {
        armed: Some((site, occurrence, bit)),
        ..State::default()
    };
    let (result, state) = with(state, run);
    (result, state.fired)
}

/// Injects a 1-bit flip directly into `MessageDigest.index` (hypertree leaf/tree selector)
/// at `Site::Digest` occurrence `occurrence`.
pub fn inject_digest_index<R>(occurrence: u64, bit: u8, run: impl FnOnce() -> R) -> (R, bool) {
    let state = State {
        armed: Some((Site::Digest, occurrence, bit)),
        flip_digest_index: true,
        ..State::default()
    };
    let (result, state) = with(state, run);
    (result, state.fired)
}

/// Injects the identical `(site, per_pass_occ, bit)` fault into BOTH pass 1 and pass 2
/// of `SigningKey::sign`, leaving final `verify()`, `smallest_counters()`, and `KeyMaterialCheck`
/// unfaulted.
pub fn inject_both_passes<R>(
    site: Site,
    per_pass_occ: u64,
    bit: u8,
    run: impl FnOnce() -> R,
) -> (R, (bool, bool)) {
    let (res, (c1, c2)) = inject_both_passes_span(site, per_pass_occ, 1, bit, false, run);
    (res, (c1 > 0, c2 > 0))
}

/// Injects `fire_span` consecutive identical faults starting at `per_pass_occ` into BOTH pass 1
/// and pass 2 of `SigningKey::sign` (e.g. skipping `1..=3` qualifying WOTS+C counters in both
/// passes so both passes agree on the `(fire_span + 1)`-th qualifying counter!).
pub fn inject_both_passes_span<R>(
    site: Site,
    per_pass_occ: u64,
    fire_span: u64,
    bit: u8,
    flip_digest_index: bool,
    run: impl FnOnce() -> R,
) -> (R, (u64, u64)) {
    let state = State {
        flip_digest_index,
        dual: Some(DualFault {
            site,
            per_pass_occ,
            fire_span,
            bit,
            pass_idx: 1,
            top_path_seen: 0,
            pass_counts: BTreeMap::new(),
            fired_pass1: 0,
            fired_pass2: 0,
        }),
        ..State::default()
    };
    let (result, state) = with(state, run);
    let dual = state.dual.expect("dual state installed");
    (result, (dual.fired_pass1, dual.fired_pass2))
}

pub fn bounded<R>(exhausted: SignError, range: RangeInclusive<u32>, run: impl FnOnce() -> R) -> R {
    let state = State {
        bound: Some((exhausted, range)),
        ..State::default()
    };
    with(state, run).0
}
