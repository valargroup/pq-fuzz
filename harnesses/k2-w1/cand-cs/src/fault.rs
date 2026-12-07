//! Fault-injection hook for `cand-cs` (`C-CS/K2/W1`, 8 site classes), adding synchronized
//! dual-pass fault injection (`inject_both_passes`) for WPT-10.
use crate::hash::Node;
use core::{cell::RefCell, ops::RangeInclusive};
use std::collections::BTreeMap;

/// All 8 fault site classes of `C-CS/K2/W1` (exact match to `bonsai.crypto-cs-k2-w1/src/fault.rs`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Site {
    F(u8, u8),
    T(u8, u8),
    Derived(usize),
    RandomizerOut,
    ForsSecretOut,
    ForsPathOut,
    ChainOut(usize),
    PathOut(usize),
}

impl Site {
    pub fn class_name(self) -> &'static str {
        match self {
            Site::F(_, _) => "F",
            Site::T(_, _) => "T",
            Site::Derived(_) => "Derived",
            Site::RandomizerOut => "RandomizerOut",
            Site::ForsSecretOut => "ForsSecretOut",
            Site::ForsPathOut => "ForsPathOut",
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

#[derive(Default)]
struct State {
    armed: Option<(Site, u64, u8)>,
    fired: bool,
    dual: Option<DualFault>,
    counts: Option<BTreeMap<Site, u64>>,
    randomizer_bound: Option<RangeInclusive<u32>>,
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

pub(crate) fn randomizer_bound() -> Option<RangeInclusive<u32>> {
    STATE.with_borrow(|state| state.as_ref()?.randomizer_bound.clone())
}

fn with<R>(state: State, run: impl FnOnce() -> R) -> (R, State) {
    STATE.set(Some(state));
    let result = run();
    (result, STATE.take().expect("fault state remains installed"))
}

pub fn record<R>(run: impl FnOnce() -> R) -> (R, BTreeMap<Site, u64>) {
    let state = State {
        counts: Some(BTreeMap::new()),
        ..State::default()
    };
    let (result, state) = with(state, run);
    (result, state.counts.expect("recording remains enabled"))
}

pub fn inject<R>(site: Site, occurrence: u64, bit: u8, run: impl FnOnce() -> R) -> (R, bool) {
    let state = State {
        armed: Some((site, occurrence, bit)),
        ..State::default()
    };
    let (result, state) = with(state, run);
    (result, state.fired)
}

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

pub fn bounded<R>(range: RangeInclusive<u32>, run: impl FnOnce() -> R) -> R {
    let state = State {
        randomizer_bound: Some(range),
        ..State::default()
    };
    with(state, run).0
}
