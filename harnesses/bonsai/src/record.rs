//! Optional hash-input recording hook used by [`crate::refimpl`].
//! Independent of the crate under test (tool-10).
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Fun {
    Blake2s256,
    Blake2b512,
    Blake2b512Keyed(usize),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Role {
    F([u8; 22]),
    T([u8; 22]),
    Digit,
    MessageI,
    MessageD,
    ParameterBlock,
    Keyed(&'static str),
}

#[derive(Default)]
pub struct Report {
    pub calls: HashMap<&'static str, u64>,
    pub inputs: usize,
    pub shared_inputs: Vec<String>,
    pub reused_addresses: Vec<String>,
    pub lengths: HashMap<&'static str, Vec<usize>>,
}

#[derive(Default)]
struct State {
    by_input: HashMap<(Fun, [u8; 32]), Role>,
    by_address: HashMap<Role, [u8; 32]>,
    report: Report,
}

static ENABLED: AtomicBool = AtomicBool::new(false);
static STATE: Mutex<Option<State>> = Mutex::new(None);

#[inline(always)]
pub fn enabled() -> bool {
    ENABLED.load(Ordering::Relaxed)
}

pub fn start() {
    *STATE.lock().unwrap() = Some(State::default());
    ENABLED.store(true, Ordering::SeqCst);
}

pub fn stop() -> Report {
    ENABLED.store(false, Ordering::SeqCst);
    let state = STATE.lock().unwrap().take().expect("recording was started");
    let mut report = state.report;
    report.inputs = state.by_input.len();
    report
}

fn name(role: &Role) -> &'static str {
    match role {
        Role::F(a) => {
            ["F type 0", "F type 1", "F type 2", "F type 3", "F type 4", "F type 5", "F type 6"]
                [a[9] as usize]
        }
        Role::T(a) => {
            ["T type 0", "T type 1", "T type 2", "T type 3", "T type 4", "T type 5", "T type 6"]
                [a[9] as usize]
        }
        Role::Digit => "digit hash",
        Role::MessageI => "I",
        Role::MessageD => "D",
        Role::ParameterBlock => "BLAKE2b-512(P)",
        Role::Keyed(kind) => match *kind {
            "seeds" => "Keyed BLAKE2b: seeds",
            "sibling" => "Keyed BLAKE2b: sibling",
            _ => "Keyed BLAKE2b: randomizer",
        },
    }
}

#[inline]
pub fn note(fun: Fun, role: Role, parts: &[&[u8]]) {
    if !enabled() {
        return;
    }
    let mut h = Sha256::new();
    let mut len = 0;
    for part in parts {
        h.update(part);
        len += part.len();
    }
    let digest: [u8; 32] = h.finalize().into();
    let mut guard = STATE.lock().unwrap();
    let Some(state) = guard.as_mut() else { return };
    *state.report.calls.entry(name(&role)).or_default() += 1;
    let lengths = state.report.lengths.entry(name(&role)).or_default();
    if !lengths.contains(&len) {
        lengths.push(len);
    }
    if let Some(old) = state.by_input.insert((fun, digest), role) {
        if old != role && state.report.shared_inputs.len() < 20 {
            state
                .report
                .shared_inputs
                .push(format!("{old:?} and {role:?} hash one {len}-byte input"));
        }
    }
    if matches!(role, Role::F(_) | Role::T(_)) {
        if let Some(old) = state.by_address.insert(role, digest) {
            if old != digest && state.report.reused_addresses.len() < 20 {
                state
                    .report
                    .reused_addresses
                    .push(format!("{role:?} hashed two different inputs"));
            }
        }
    }
}
