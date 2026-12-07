//! Clean-room closed PQ script language evaluator oracle (`common#830`).
//!
//! Uses ONLY `sha2` (zero `zcash_script` imports).

use sha2::{Digest, Sha256};

pub const MAX_INPUT_SCRIPT_BYTES: usize = 170 * 1024;
pub const MAX_ARGUMENT_BYTES: usize = 7_813;
pub const MAX_COPY_BYTES: usize = 520;
pub const MAX_BODY_PUSH_BYTES: usize = 520;
pub const MAX_STACK_BYTES: usize = 1024 * 1024;
pub const MAX_BODY_BYTES: usize = 10_000;
pub const MAX_STACK_DEPTH: usize = 1000;
pub const MAX_OPERATIONS: usize = 201;
pub const MAX_INPUT_CHECKS: usize = 20;
pub const SIGHASH_ALL: u8 = 0x01;

/// Exact 256-byte allowlist from `common#830` `opcode_table.json`.
pub const fn is_defined_body_opcode(byte: u8) -> bool {
    matches!(
        byte,
        0x00..=0x4d
            | 0x4f
            | 0x51..=0x60
            | 0x63
            | 0x64
            | 0x67
            | 0x68
            | 0x69
            | 0x75
            | 0x76
            | 0x7c
            | 0x82
            | 0x87
            | 0x88
            | 0x91..=0x93
            | 0x9a..=0x9d
            | 0xa8
            | 0xb1
            | 0xba..=0xbc
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OracleError {
    InputSize,
    BodySize,
    PushSize,
    PushEncoding,
    TruncatedPush,
    NotPushOnly,
    MissingBody,
    UndefinedOpcode(u8),
    UnbalancedConditional,
    OpCount,
    StackSize,
    StackBytes,
    StackUnderflow,
    MinimalIf,
    CopySize,
    MinimalNumber,
    NumberRange,
    Verify,
    CheckLockTime,
    CheckBudget,
    HashType,
    NullFail,
    CheckerErr,
    CleanStack,
}

pub trait OracleChecker {
    fn check_signature(&self, sig: &[u8], pubkey: &[u8], body: &[u8]) -> Result<bool, ()>;
    fn check_lock_time(&self, lock_time: i64) -> bool;
}

fn is_minimal_push(op: u8, payload: &[u8]) -> bool {
    match op {
        0x4c => payload.len() >= 76,
        0x4d => payload.len() >= 256,
        0x4e => payload.len() >= 65536,
        0x01..=0x4b => match payload {
            [b] => *b != 0x81 && (*b < 1 || *b > 16),
            _ => true,
        },
        _ => true,
    }
}

fn read_push<'a>(bytes: &'a [u8], max_payload: usize) -> Result<(Vec<u8>, &'a [u8]), OracleError> {
    let (&op, mut rest) = bytes.split_first().ok_or(OracleError::TruncatedPush)?;
    match op {
        0x00 => Ok((Vec::new(), rest)),
        0x4f => Ok((vec![0x81], rest)),
        0x51..=0x60 => Ok((vec![op - 0x50], rest)),
        0x01..=0x4e => {
            let len: usize = match op {
                0x01..=0x4b => usize::from(op),
                0x4c => {
                    let (&b, r) = rest.split_first().ok_or(OracleError::TruncatedPush)?;
                    rest = r;
                    usize::from(b)
                }
                0x4d => {
                    if rest.len() < 2 {
                        return Err(OracleError::TruncatedPush);
                    }
                    let (p, r) = rest.split_at(2);
                    rest = r;
                    usize::from(u16::from_le_bytes([p[0], p[1]]))
                }
                0x4e => {
                    if rest.len() < 4 {
                        return Err(OracleError::TruncatedPush);
                    }
                    let (p, r) = rest.split_at(4);
                    rest = r;
                    usize::try_from(u32::from_le_bytes([p[0], p[1], p[2], p[3]]))
                        .map_err(|_| OracleError::PushSize)?
                }
                _ => unreachable!(),
            };
            if len > max_payload {
                return Err(OracleError::PushSize);
            }
            if rest.len() < len {
                return Err(OracleError::TruncatedPush);
            }
            let (payload, tail) = rest.split_at(len);
            if !is_minimal_push(op, payload) {
                return Err(OracleError::PushEncoding);
            }
            Ok((payload.to_vec(), tail))
        }
        _ => Err(OracleError::NotPushOnly),
    }
}

/// Clean-room equivalent of `SpendingInput::scan`.
pub fn scan_spending_input(input: &[u8]) -> Result<(&[u8], Vec<u8>), OracleError> {
    if input.len() > MAX_INPUT_SCRIPT_BYTES {
        return Err(OracleError::InputSize);
    }
    let mut rem = input;
    let mut last: Option<(&[u8], Vec<u8>)> = None;
    let mut pushes = 0usize;
    while !rem.is_empty() {
        if pushes == MAX_STACK_DEPTH {
            return Err(OracleError::StackSize);
        }
        let args = &input[..input.len() - rem.len()];
        let (val, tail) = read_push(rem, MAX_INPUT_SCRIPT_BYTES)?;
        rem = tail;
        last = Some((args, val));
        pushes += 1;
    }
    let (args, body) = last.ok_or(OracleError::MissingBody)?;
    if body.len() > MAX_BODY_BYTES {
        return Err(OracleError::BodySize);
    }
    Ok((args, body))
}

#[derive(Clone, Debug)]
enum Instr {
    Push(Vec<u8>),
    Op(u8),
}

/// Static closed-language check (`check_language` equivalent).
fn parse_and_check_body(body: &[u8]) -> Result<Vec<Instr>, OracleError> {
    if body.len() > MAX_BODY_BYTES {
        return Err(OracleError::BodySize);
    }
    let mut open_branches: Vec<bool> = Vec::new();
    let mut instrs = Vec::new();
    let mut rem = body;
    while let Some(&b) = rem.first() {
        if !is_defined_body_opcode(b) {
            return Err(OracleError::UndefinedOpcode(b));
        }
        if matches!(b, 0x00..=0x4d | 0x4f | 0x51..=0x60) {
            let (val, tail) = read_push(rem, MAX_BODY_PUSH_BYTES)?;
            rem = tail;
            instrs.push(Instr::Push(val));
        } else {
            rem = &rem[1..];
            match b {
                0x63 | 0x64 => open_branches.push(false),
                0x67 => match open_branches.last_mut() {
                    Some(had_else @ false) => *had_else = true,
                    _ => return Err(OracleError::UnbalancedConditional),
                },
                0x68 => {
                    open_branches
                        .pop()
                        .ok_or(OracleError::UnbalancedConditional)?;
                }
                _ => {}
            }
            instrs.push(Instr::Op(b));
        }
    }
    if !open_branches.is_empty() {
        return Err(OracleError::UnbalancedConditional);
    }
    Ok(instrs)
}

fn cast_to_bool(item: &[u8]) -> bool {
    for (i, &b) in item.iter().enumerate() {
        if b != 0 {
            if i == item.len() - 1 && b == 0x80 {
                return false;
            }
            return true;
        }
    }
    false
}

fn parse_script_num(item: &[u8], max_len: usize) -> Result<i64, OracleError> {
    if item.len() > max_len {
        return Err(OracleError::NumberRange);
    }
    if item.is_empty() {
        return Ok(0);
    }
    // Minimal encoding check (BIP 62 / zcash_script num::parse require_minimal = true).
    let last = *item.last().unwrap();
    if (last & 0x7f) == 0 && (item.len() <= 1 || (item[item.len() - 2] & 0x80) == 0) {
        return Err(OracleError::MinimalNumber);
    }
    let mut v: i64 = 0;
    for (i, &b) in item.iter().enumerate() {
        v |= i64::from(b) << (8 * i);
    }
    if (last & 0x80) != 0 {
        let mask = !(0x80i64 << (8 * (item.len() - 1)));
        Ok(-(v & mask))
    } else {
        Ok(v)
    }
}

fn serialize_script_num(v: i64) -> Vec<u8> {
    if v == 0 {
        return Vec::new();
    }
    let neg = v < 0;
    let mut abs = v.unsigned_abs();
    let mut out = Vec::with_capacity(9);
    while abs > 0 {
        out.push((abs & 0xff) as u8);
        abs >>= 8;
    }
    if (*out.last().unwrap() & 0x80) != 0 {
        out.push(if neg { 0x80 } else { 0x00 });
    } else if neg {
        *out.last_mut().unwrap() |= 0x80;
    }
    out
}

fn stack_total_bytes(stack: &[Vec<u8>]) -> usize {
    stack.iter().map(Vec::len).sum()
}

fn check_sig_budgeted(
    sig: &[u8],
    pubkey: &[u8],
    body: &[u8],
    checker: &dyn OracleChecker,
    checks_left: &mut usize,
) -> Result<bool, OracleError> {
    let Some(&ht) = sig.last() else {
        checker
            .check_signature(sig, pubkey, body)
            .map_err(|()| OracleError::CheckerErr)?;
        return Ok(false);
    };
    *checks_left = checks_left
        .checked_sub(1)
        .ok_or(OracleError::CheckBudget)?;
    if !matches!(ht, 0x01 | 0x02 | 0x03 | 0x81 | 0x82 | 0x83) {
        return Err(OracleError::HashType);
    }
    if ht != SIGHASH_ALL {
        return Err(OracleError::HashType);
    }
    let ok = checker
        .check_signature(sig, pubkey, body)
        .map_err(|()| OracleError::CheckerErr)?;
    if ok {
        Ok(true)
    } else {
        Err(OracleError::NullFail)
    }
}

/// Clean-room equivalent of `zcash_script::pq::eval_script`.
pub fn eval_closed_pq_script(
    args_bytes: &[u8],
    body: &[u8],
    checker: &dyn OracleChecker,
    max_checks: usize,
) -> Result<bool, OracleError> {
    if args_bytes.len() > MAX_INPUT_SCRIPT_BYTES {
        return Err(OracleError::InputSize);
    }
    let instrs = parse_and_check_body(body)?;
    // Parse initial stack from input arguments.
    let mut stack: Vec<Vec<u8>> = Vec::new();
    let mut rem = args_bytes;
    while !rem.is_empty() {
        let (v, tail) = read_push(rem, MAX_ARGUMENT_BYTES)?;
        rem = tail;
        if stack.len() == MAX_STACK_DEPTH {
            return Err(OracleError::StackSize);
        }
        stack.push(v);
    }
    // Check initial stack bytes only after each instruction (matches shared loop) — wait:
    // check whether zcash_script checks MAX_STACK_BYTES before first instruction or after each op!
    // In zcash_script::script::iter::eval, it checks after each instruction (not before loop if body empty).
    let mut vexec: Vec<bool> = Vec::new();
    let mut op_count: usize = 0;
    let mut checks_left = max_checks;

    for instr in instrs {
        let exec = vexec.iter().all(|&b| b);
        match instr {
            Instr::Push(v) => {
                if exec {
                    stack.push(v);
                }
            }
            Instr::Op(op) => {
                op_count += 1;
                if op_count > MAX_OPERATIONS {
                    return Err(OracleError::OpCount);
                }
                match op {
                    0x63 | 0x64 => {
                        let cond = if exec {
                            let arg = stack.pop().ok_or(OracleError::StackUnderflow)?;
                            if !matches!(arg.as_slice(), [] | [1]) {
                                return Err(OracleError::MinimalIf);
                            }
                            let truth = arg.as_slice() == [1];
                            if op == 0x63 { truth } else { !truth }
                        } else {
                            false
                        };
                        vexec.push(cond);
                    }
                    0x67 => {
                        let top = vexec.last_mut().ok_or(OracleError::UnbalancedConditional)?;
                        *top = !*top;
                    }
                    0x68 => {
                        vexec.pop().ok_or(OracleError::UnbalancedConditional)?;
                    }
                    _ if !exec => {}
                    0x69 => {
                        let top = stack.pop().ok_or(OracleError::StackUnderflow)?;
                        if !cast_to_bool(&top) {
                            return Err(OracleError::Verify);
                        }
                    }
                    0x75 => {
                        stack.pop().ok_or(OracleError::StackUnderflow)?;
                    }
                    0x76 => {
                        let top = stack.last().ok_or(OracleError::StackUnderflow)?;
                        if top.len() > MAX_COPY_BYTES {
                            return Err(OracleError::CopySize);
                        }
                        let dup = top.clone();
                        stack.push(dup);
                    }
                    0x7c => {
                        let len = stack.len();
                        if len < 2 {
                            return Err(OracleError::StackUnderflow);
                        }
                        stack.swap(len - 1, len - 2);
                    }
                    0x82 => {
                        let top = stack.last().ok_or(OracleError::StackUnderflow)?;
                        stack.push(serialize_script_num(top.len() as i64));
                    }
                    0x87 | 0x88 => {
                        if stack.len() < 2 {
                            return Err(OracleError::StackUnderflow);
                        }
                        let a = stack.pop().unwrap();
                        let b = stack.pop().unwrap();
                        let eq = a == b;
                        if op == 0x87 {
                            stack.push(if eq { vec![1] } else { Vec::new() });
                        } else if !eq {
                            return Err(OracleError::Verify);
                        }
                    }
                    0x91 => {
                        let a = stack.pop().ok_or(OracleError::StackUnderflow)?;
                        let n = parse_script_num(&a, 4)?;
                        stack.push(if n == 0 { vec![1] } else { Vec::new() });
                    }
                    0x92 => {
                        let a = stack.pop().ok_or(OracleError::StackUnderflow)?;
                        let n = parse_script_num(&a, 4)?;
                        stack.push(if n != 0 { vec![1] } else { Vec::new() });
                    }
                    0x93 => {
                        if stack.len() < 2 {
                            return Err(OracleError::StackUnderflow);
                        }
                        let b = stack.pop().unwrap();
                        let a = stack.pop().unwrap();
                        let nb = parse_script_num(&b, 4)?;
                        let na = parse_script_num(&a, 4)?;
                        stack.push(serialize_script_num(na + nb));
                    }
                    0x9a | 0x9b | 0x9c | 0x9d => {
                        if stack.len() < 2 {
                            return Err(OracleError::StackUnderflow);
                        }
                        let b = stack.pop().unwrap();
                        let a = stack.pop().unwrap();
                        let nb = parse_script_num(&b, 4)?;
                        let na = parse_script_num(&a, 4)?;
                        let res = match op {
                            0x9a => na != 0 && nb != 0,
                            0x9b => na != 0 || nb != 0,
                            0x9c | 0x9d => na == nb,
                            _ => unreachable!(),
                        };
                        if op == 0x9d {
                            if !res {
                                return Err(OracleError::Verify);
                            }
                        } else {
                            stack.push(if res { vec![1] } else { Vec::new() });
                        }
                    }
                    0xa8 => {
                        let a = stack.pop().ok_or(OracleError::StackUnderflow)?;
                        let digest = Sha256::digest(&a);
                        stack.push(digest.to_vec());
                    }
                    0xb1 => {
                        let top = stack.last().ok_or(OracleError::StackUnderflow)?;
                        let lock_time = parse_script_num(top, 5)?;
                        if lock_time < 0 || !checker.check_lock_time(lock_time) {
                            return Err(OracleError::CheckLockTime);
                        }
                    }
                    0xba | 0xbb => {
                        if stack.len() < 2 {
                            return Err(OracleError::StackUnderflow);
                        }
                        let pk = stack.pop().unwrap();
                        let sig = stack.pop().unwrap();
                        let signed = check_sig_budgeted(&sig, &pk, body, checker, &mut checks_left)?;
                        if op == 0xba {
                            stack.push(if signed { vec![1] } else { Vec::new() });
                        } else if !signed {
                            return Err(OracleError::Verify);
                        }
                    }
                    0xbc => {
                        if stack.len() < 3 {
                            return Err(OracleError::StackUnderflow);
                        }
                        let pk = stack.pop().unwrap();
                        let n_bytes = stack.pop().unwrap();
                        let sig = stack.pop().unwrap();
                        let n = parse_script_num(&n_bytes, 4)?;
                        let signed = check_sig_budgeted(&sig, &pk, body, checker, &mut checks_left)?;
                        stack.push(serialize_script_num(n + i64::from(signed)));
                    }
                    other => return Err(OracleError::UndefinedOpcode(other)),
                }
            }
        }
        if stack.len() > MAX_STACK_DEPTH {
            return Err(OracleError::StackSize);
        }
        if stack_total_bytes(&stack) > MAX_STACK_BYTES {
            return Err(OracleError::StackBytes);
        }
    }

    if !vexec.is_empty() {
        return Err(OracleError::UnbalancedConditional);
    }
    if stack.len() != 1 {
        return Err(OracleError::CleanStack);
    }
    Ok(stack[0].as_slice() == [1])
}
