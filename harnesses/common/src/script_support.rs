//! Helpers for PQ script evaluation, scanning, and differential comparison against
//! `common_ref_oracles::refinterp`.

use std::cell::{Cell, RefCell};
use std::num::NonZeroUsize;

use common_ref_oracles::refinterp::{
    self, Oracle, PUBLIC_KEY_BYTES, Reason, SIGNATURE_BYTES, Verdict, Verification,
};
use sha2::Digest;
use transparent::pq::{ParameterSet, output::PqOutput};
use zcash_script::{interpreter, pq, script::Code};

pub const SIG: usize = SIGNATURE_BYTES;
pub const PK: usize = PUBLIC_KEY_BYTES;

pub fn sha256(data: &[u8]) -> [u8; 32] {
    sha2::Sha256::digest(data).into()
}

/// Shortest push encoding of `value`.
pub fn push(value: &[u8]) -> Vec<u8> {
    refinterp::shortest_push(value)
}

/// Input script pushing `arguments` then `body`, each minimally encoded.
pub fn input_script(arguments: &[Vec<u8>], body: &[u8]) -> Vec<u8> {
    let mut s: Vec<u8> = arguments.iter().flat_map(|a| push(a)).collect();
    s.extend(push(body));
    s
}

/// Decodes a push-only script without checking minimality.
pub fn pushes(mut s: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    while let Some((&op, rest)) = s.split_first() {
        s = rest;
        let len = match op {
            0x00 => {
                out.push(vec![]);
                continue;
            }
            0x4f => {
                out.push(vec![0x81]);
                continue;
            }
            0x51..=0x60 => {
                out.push(vec![op - 0x50]);
                continue;
            }
            0x01..=0x4b => op as usize,
            0x4c => {
                let (l, r) = s.split_first()?;
                s = r;
                *l as usize
            }
            0x4d => {
                if s.len() < 2 {
                    return None;
                }
                let l = u16::from_le_bytes([s[0], s[1]]) as usize;
                s = &s[2..];
                l
            }
            0x4e => {
                if s.len() < 4 {
                    return None;
                }
                let l = u32::from_le_bytes([s[0], s[1], s[2], s[3]]) as usize;
                s = &s[4..];
                l
            }
            _ => return None,
        };
        if s.len() < len {
            return None;
        }
        out.push(s[..len].to_vec());
        s = &s[len..];
    }
    Some(out)
}

/// The ZIP check budget for an input script of `input_bytes`.
pub fn budget(input_bytes: usize) -> pq::CheckBudget {
    pq::CheckBudget::new(input_bytes, NonZeroUsize::new(SIG).unwrap())
}

/// A `PqOutput` committing to `body` (personalized BLAKE2b-256 on Common main, #862).
pub fn pq_output(body: &[u8]) -> PqOutput {
    PqOutput::new(ParameterSet::Bonsai, commitment(body))
}

/// The output commitment to `body`, as Common main computes it.
pub fn commitment(body: &[u8]) -> [u8; 32] {
    transparent::pq::output::commitment_to(body)
}

/// Mock signature checker enforcing Bonsai length rules (`40B` pk, raw `7812B` non-empty sig;
/// Common main dropped the trailing hash-type byte in #865).
pub struct MockChecker {
    pub calls: Cell<usize>,
    pub non_empty: Cell<usize>,
    pub accept_all_sized: bool,
    pub locktime_ok: bool,
}

impl MockChecker {
    pub fn new() -> Self {
        Self {
            calls: Cell::new(0),
            non_empty: Cell::new(0),
            accept_all_sized: false,
            locktime_ok: false,
        }
    }

    pub fn with_flags(accept_all_sized: bool, locktime_ok: bool) -> Self {
        Self {
            calls: Cell::new(0),
            non_empty: Cell::new(0),
            accept_all_sized,
            locktime_ok,
        }
    }
}

impl Default for MockChecker {
    fn default() -> Self {
        Self::new()
    }
}

impl pq::SignatureChecker for MockChecker {
    fn check_signature(
        &self,
        signature: &[u8],
        public_key: &[u8],
        _: &Code,
    ) -> Result<bool, interpreter::Error> {
        self.calls.set(self.calls.get() + 1);
        if public_key.len() != PK {
            return Err(interpreter::Error::PubKeyType);
        }
        if signature.is_empty() {
            return Ok(false);
        }
        self.non_empty.set(self.non_empty.get() + 1);
        if signature.len() != SIG {
            return Err(interpreter::Error::PqSignatureSize);
        }
        if self.accept_all_sized {
            Ok(true)
        } else {
            Ok(signature[0] == public_key[0])
        }
    }

    fn check_lock_time(&self, _: i64) -> bool {
        self.locktime_ok
    }
}

/// Shared mock oracle for differential comparison between `refinterp` and Common.
pub struct ModelMock {
    pub lock_limit: i64,
    pub verified: RefCell<Vec<Verification>>,
    pub non_empty_calls: RefCell<usize>,
}

impl ModelMock {
    pub fn new(lock_limit: i64) -> Self {
        Self {
            lock_limit,
            verified: RefCell::new(Vec::new()),
            non_empty_calls: RefCell::new(0),
        }
    }

    pub fn key(id: u8) -> Vec<u8> {
        vec![id; PK]
    }

    pub fn signature(id: u8, filler: u8) -> Vec<u8> {
        let mut s = vec![filler; SIG];
        s[0] = id;
        s
    }
}

impl Oracle for ModelMock {
    fn verify(&self, signature: &[u8], public_key: &[u8]) -> bool {
        signature[0] == public_key[0]
    }

    fn lock_time(&self, n: i64) -> bool {
        n <= self.lock_limit
    }
}

impl pq::SignatureChecker for ModelMock {
    fn check_signature(
        &self,
        signature: &[u8],
        public_key: &[u8],
        _: &Code,
    ) -> Result<bool, interpreter::Error> {
        if public_key.len() != PK {
            return Err(interpreter::Error::PubKeyType);
        }
        if signature.is_empty() {
            return Ok(false);
        }
        *self.non_empty_calls.borrow_mut() += 1;
        if signature.len() != SIG {
            return Err(interpreter::Error::PqSignatureSize);
        }
        let body = &signature[..];
        self.verified.borrow_mut().push(Verification {
            signature: body.to_vec(),
            public_key: public_key.to_vec(),
        });
        Ok(body[0] == public_key[0])
    }

    fn check_lock_time(&self, lock_time: i64) -> bool {
        lock_time <= self.lock_limit
    }
}

/// Common's verdict normalized to compare with `refinterp::Verdict`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommonVerdict {
    Valid,
    FinalFalse,
    Invalid(String),
}

impl CommonVerdict {
    pub fn agrees_with(&self, reference: Verdict) -> bool {
        match (self, reference) {
            (Self::Valid, Verdict::Valid) => true,
            (Self::FinalFalse, Verdict::Invalid(Reason::FinalFalse)) => true,
            (Self::Invalid(_), Verdict::Invalid(r)) => r != Reason::FinalFalse,
            _ => false,
        }
    }
}

/// Runs Common's `authenticate_spend` + `eval_script` with `mock`.
pub fn common_spend(input_script: &[u8], commitment: &[u8; 32], mock: &ModelMock) -> CommonVerdict {
    let output = PqOutput::new(ParameterSet::Bonsai, *commitment);
    let spend = match output.authenticate_spend(input_script) {
        Ok(spend) => spend,
        Err(e) => return CommonVerdict::Invalid(format!("{e:?}")),
    };
    let scanned = pq::SpendingInput::scan(input_script).expect("authenticated");
    assert_eq!(scanned.body(), spend.body());
    let b = ParameterSet::Bonsai.check_budget(scanned.input_bytes());
    match pq::eval_script(scanned.arguments(), &Code(spend.body().to_vec()), mock, b) {
        Ok(true) => CommonVerdict::Valid,
        Ok(false) => CommonVerdict::FinalFalse,
        Err(e) => CommonVerdict::Invalid(format!("{e:?}")),
    }
}

/// Common's `sig_op_count` for an authenticated spend.
pub fn common_sig_op_count(input_script: &[u8], commitment: &[u8; 32]) -> Option<u32> {
    PqOutput::new(ParameterSet::Bonsai, *commitment)
        .authenticate_spend(input_script)
        .ok()
        .map(|s| s.sig_op_count())
}

/// Compares `refinterp::spend` and Common's `common_spend` on `(input, commitment, lock_limit)`.
pub fn compare_with_ref(
    input: &[u8],
    commitment: &[u8; 32],
    lock_limit: i64,
) -> Result<refinterp::Outcome, String> {
    let ref_mock = ModelMock::new(lock_limit);
    let reference = refinterp::spend(input, commitment, &ref_mock);
    let mock = ModelMock::new(lock_limit);
    let common = common_spend(input, commitment, &mock);
    if !common.agrees_with(reference.verdict) {
        return Err(format!(
            "verdict mismatch: reference {:?}, Common {:?}",
            reference.verdict, common
        ));
    }
    let calls = *mock.non_empty_calls.borrow();
    if calls > reference.budget {
        return Err(format!(
            "Common made {calls} checks exceeding budget {}",
            reference.budget
        ));
    }
    if reference.verdict == Verdict::Valid && *mock.verified.borrow() != reference.verifications {
        return Err(format!(
            "verifications differ: reference {}, Common {}",
            reference.verifications.len(),
            mock.verified.borrow().len()
        ));
    }
    Ok(reference)
}

/// Decodes compact structured arguments from fuzz bytes so libFuzzer can produce full
/// 7,813-byte mock signatures, 40-byte keys, and near-limit blobs without needing to
/// synthesize 8 KiB of raw input per argument.
pub fn decode_compact_args(data: &[u8], max_args: usize) -> (Vec<Vec<u8>>, usize) {
    if data.is_empty() {
        return (Vec::new(), 0);
    }
    let n_args = (data[0] as usize) % (max_args + 1);
    let mut pos = 1usize;
    let mut args = Vec::with_capacity(n_args);
    for _ in 0..n_args {
        if pos >= data.len() {
            break;
        }
        let tag = data[pos];
        pos += 1;
        match tag & 0x07 {
            0 => {
                // Short literal item
                if pos >= data.len() {
                    break;
                }
                let len = (data[pos] as usize).min(data.len() - pos - 1);
                pos += 1;
                args.push(data[pos..pos + len].to_vec());
                pos += len;
            }
            1 => {
                // Valid 7,813-byte mock signature for key id = (tag >> 3) & 0x07
                let id = (tag >> 3) & 0x07;
                args.push(ModelMock::signature(id, id.wrapping_mul(17)));
            }
            2 => {
                // 7,812-byte mock signature with a fuzzed last byte (was the hash type)
                let id = (tag >> 3) & 0x07;
                let ht = data.get(pos).copied().unwrap_or(0x02);
                pos = (pos + 1).min(data.len());
                let mut s = ModelMock::signature(id, 0x33);
                s[SIG - 1] = ht;
                args.push(s);
            }
            3 => {
                // Empty declined signature
                args.push(Vec::new());
            }
            4 => {
                // 40-byte mock public key
                let id = (tag >> 3) & 0x07;
                args.push(ModelMock::key(id));
            }
            5 => {
                // Boundary-size argument: 7811, 7812, 7813, or 7814 bytes
                let delta = (tag >> 3) & 0x03;
                let len = 7_811 + usize::from(delta);
                let fill = data.get(pos).copied().unwrap_or(0x41);
                pos = (pos + 1).min(data.len());
                let mut v = vec![fill; len];
                if let Some(last) = v.last_mut() {
                    *last = 0x01;
                }
                args.push(v);
            }
            6 => {
                // Minimal script number in -2..=29
                let n = i64::from((tag >> 3) & 0x1f) - 2;
                args.push(refinterp::write_number(n));
            }
            _ => {
                // Medium literal up to 600 bytes (tests >520B arg vs body push)
                let len = (usize::from(tag >> 3) * 20).min(600);
                let fill = data.get(pos).copied().unwrap_or(0x55);
                pos = (pos + 1).min(data.len());
                args.push(vec![fill; len]);
            }
        }
    }
    (args, pos)
}
