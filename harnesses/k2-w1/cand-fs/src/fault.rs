//! Fault-injection hook for `cand-fs` (`C-FS/K2/W1`), mirroring `bonsai.crypto-w1/src/fault.rs`
//! and adding synchronized dual-pass fault injection (`inject_both_passes`) for WPT-10.
use crate::hash::Node;
use crate::sign::SignError;
use core::cell::RefCell;
use core::ops::RangeInclusive;
use std::collections::BTreeMap;

/// All 11 fault site classes of `C-FS/K2/W1` (exact match to `bonsai.crypto-w1/src/fault.rs`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Site {
    F(u8, u8),
    T(u8, u8),
    Derived(usize),
    Search(usize, bool),
    Digits(usize),
    RandomizerOut,
    ForsSecretOut,
    ForsPathOut,
    CounterOut(usize),
    ChainOut(usize),
    PathOut(usize),
}

impl Site {
    pub fn class_name(self) -> &'static str {
        match self {
            Site::F(_, _) => "F",
            Site::T(_, _) => "T",
            Site::Derived(_) => "Derived",
            Site::Search(_, _) => "Search",
            Site::Digits(_) => "Digits",
            Site::RandomizerOut => "RandomizerOut",
            Site::ForsSecretOut => "ForsSecretOut",
            Site::ForsPathOut => "ForsPathOut",
            Site::CounterOut(_) => "CounterOut",
            Site::ChainOut(_) => "ChainOut",
            Site::PathOut(_) => "PathOut",
        }
    }
}

pub(crate) trait Flip {
    fn flip(&mut self, bit: u8);
}

impl<const LEN: usize> Flip for [u8; LEN] {
    fn flip(&mut self, bit: u8) {
        self[usize::from(bit / 8) % LEN] ^= 1 << (bit % 8);
    }
}

impl<const LEN: usize> Flip for [Node; LEN] {
    fn flip(&mut self, bit: u8) {
        self[usize::from(bit) % LEN].flip(bit);
    }
}

impl Flip for [u32; 5] {
    fn flip(&mut self, bit: u8) {
        self[usize::from(bit / 32) % 5] ^= 1 << (bit % 32);
    }
}

impl Flip for bool {
    fn flip(&mut self, _: u8) {
        *self = !*self;
    }
}

#[derive(Default)]
struct State {
    armed: Option<(Site, u64, u8)>,
    fired: bool,
    /// Synchronized dual-pass mode: fires `(site, per_pass_occ, bit)` once in pass 1 and
    /// once in pass 2, using `Site::RandomizerOut` as the exact pass boundary.
    dual: Option<DualFault>,
    counts: Option<BTreeMap<Site, u64>>,
    bound: Option<(SignError, RangeInclusive<u32>)>,
}

struct DualFault {
    site: Site,
    per_pass_occ: u64,
    bit: u8,
    pass_idx: u32,
    pass_counts: BTreeMap<Site, u64>,
    fired_pass1: bool,
    fired_pass2: bool,
}

std::thread_local! {
    static STATE: RefCell<Option<State>> = const { RefCell::new(None) };
}

pub(crate) fn tap<T: Flip>(site: Site, mut value: T) -> T {
    let bit = STATE.with_borrow_mut(|state| {
        let state = state.as_mut()?;
        if let Some(counts) = &mut state.counts {
            *counts.entry(site).or_default() += 1;
        }
        if let Some(dual) = &mut state.dual {
            if matches!(site, Site::RandomizerOut) {
                dual.pass_idx += 1;
                dual.pass_counts.clear();
            }
            if dual.site == site {
                let occ = *dual.pass_counts.entry(site).or_default();
                *dual.pass_counts.entry(site).or_default() = occ + 1;
                if occ == dual.per_pass_occ {
                    if dual.pass_idx == 1 && !dual.fired_pass1 {
                        dual.fired_pass1 = true;
                        return Some(dual.bit);
                    }
                    if dual.pass_idx == 2 && !dual.fired_pass2 {
                        dual.fired_pass2 = true;
                        return Some(dual.bit);
                    }
                }
            }
            return None;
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
        state.armed = None;
        state.fired = true;
        Some(bit)
    });
    if let Some(bit) = bit {
        value.flip(bit);
    }
    value
}

pub(crate) fn bound(exhausted: SignError) -> Option<RangeInclusive<u32>> {
    STATE.with_borrow(|state| {
        let (search, range) = state.as_ref()?.bound.as_ref()?;
        (*search == exhausted).then(|| range.clone())
    })
}

fn with<R>(state: State, run: impl FnOnce() -> R) -> (R, State) {
    STATE.set(Some(state));
    let result = run();
    (result, STATE.take().expect("the state stays installed"))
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

/// Injects the identical `(site, per_pass_occ, bit)` fault into BOTH pass 1 and pass 2
/// of `sign_checked`. Returns `(result, (fired_pass1, fired_pass2))`.
pub fn inject_both_passes<R>(
    site: Site,
    per_pass_occ: u64,
    bit: u8,
    run: impl FnOnce() -> R,
) -> (R, (bool, bool)) {
    let state = State {
        dual: Some(DualFault {
            site,
            per_pass_occ,
            bit,
            pass_idx: 0,
            pass_counts: BTreeMap::new(),
            fired_pass1: false,
            fired_pass2: false,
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
