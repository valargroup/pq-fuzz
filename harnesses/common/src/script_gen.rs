//! Structured PQ script generator (adapted from `claude/harness/matrix-proto/src/gen.rs`)
//! driven by fuzz bytes for `pq_model` Mode 2.

use common_ref_oracles::refinterp::{self, SIGNATURE_BYTES, State};

use crate::script_support::{ModelMock, input_script, push, sha256};

#[derive(Clone)]
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    pub fn range(&mut self, lo: usize, hi: usize) -> usize {
        lo + self.below(hi - lo + 1)
    }

    pub fn chance(&mut self, percent: usize) -> bool {
        self.below(100) < percent
    }

    pub fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }

    pub fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }
}

#[derive(Clone, Debug)]
pub struct Case {
    pub arguments: Vec<Vec<u8>>,
    pub body: Vec<u8>,
    pub lock_limit: i64,
}

impl Case {
    pub fn input_script(&self) -> Vec<u8> {
        input_script(&self.arguments, &self.body)
    }

    pub fn commitment(&self) -> [u8; 32] {
        sha256(&self.body)
    }
}

fn number(rng: &mut Rng) -> i64 {
    match rng.below(10) {
        0..=4 => rng.below(20) as i64 - 3,
        5 => 0x7f + rng.below(3) as i64 - 1,
        6 => 0x7fff + rng.below(3) as i64 - 1,
        7 => 0x7fff_ffff - rng.below(2) as i64,
        8 => -(0x7fff_ffff - rng.below(2) as i64),
        _ => (rng.next() as i32) as i64,
    }
}

fn encode_number(n: i64) -> Vec<u8> {
    refinterp::write_number(n)
}

pub fn arguments(rng: &mut Rng) -> Vec<Vec<u8>> {
    let n = match rng.below(10) {
        0 => 0,
        1..=6 => rng.range(1, 4),
        7..=8 => rng.range(5, 8),
        _ => rng.range(9, 16),
    };
    (0..n)
        .map(|_| match rng.below(20) {
            0..=8 => ModelMock::signature(rng.range(1, 4) as u8, rng.next() as u8),
            9..=11 => vec![],
            12..=13 => vec![1],
            14 => match rng.below(5) {
                0 => vec![0x80],
                1 => vec![0x00, 0x80],
                2 => [encode_number(rng.range(1, 100) as i64), vec![0x00]].concat(),
                _ => encode_number(number(rng)),
            },
            15 => {
                let n = rng.range(1, 80);
                rng.bytes(n)
            }
            16 => {
                let mut s = ModelMock::signature(rng.range(1, 4) as u8, 7);
                match rng.below(4) {
                    0 => *s.last_mut().unwrap() = *rng.pick(&[0x00, 0x02, 0x03, 0x81, 0x41]),
                    1 => {
                        s.remove(1);
                    }
                    2 if rng.chance(30) => s.insert(1, 0),
                    _ => s[0] = 9,
                }
                s
            }
            17 => vec![0x55; SIGNATURE_BYTES - 3],
            18 => vec![1; rng.range(500, 600)],
            _ => vec![rng.next() as u8; rng.range(7_800, 7_813)],
        })
        .collect()
}

const STACK_OPS: &[u8] = &[
    0x6b, 0x6c, 0x6d, 0x6e, 0x6f, 0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x7b,
    0x7c, 0x7d, 0x82,
];
const UNARY: &[u8] = &[0x8b, 0x8c, 0x8f, 0x90, 0x91, 0x92];
const BINARY: &[u8] = &[
    0x93, 0x94, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f, 0xa0, 0xa1, 0xa2, 0xa3, 0xa4,
];
const HASHES: &[u8] = &[0xa6, 0xa7, 0xa8, 0xa9, 0xaa];
const HOSTILE: &[u8] = &[
    0x50, 0x62, 0x65, 0x66, 0x6a, 0x7e, 0x7f, 0x80, 0x81, 0x83, 0x84, 0x85, 0x86, 0x89, 0x8a,
    0x8d, 0x8e, 0x95, 0x96, 0x97, 0x98, 0x99, 0xab, 0xac, 0xad, 0xae, 0xaf, 0xbd, 0xbe, 0xc0,
    0xfe, 0xff,
];

fn looks_like_signature(item: &[u8]) -> bool {
    item.is_empty() || item.len() >= SIGNATURE_BYTES
}

fn fragment(rng: &mut Rng, state: &State, lock_limit: i64) -> Vec<u8> {
    let top = state.stack.last();
    let second = state.stack.len().checked_sub(2).map(|i| &state.stack[i]);
    if let Some(sig) = top.filter(|t| looks_like_signature(t)) {
        if rng.chance(70) {
            let id = if sig.is_empty() || rng.chance(12) {
                rng.range(1, 4) as u8
            } else {
                sig[0]
            };
            let key = if rng.chance(3) {
                vec![id; *rng.pick(&[39, 41, 0, 1])]
            } else {
                ModelMock::key(id)
            };
            return match rng.below(10) {
                0..=3 => [push(&key), vec![0xba]].concat(),
                4..=5 => [push(&key), vec![0xbb]].concat(),
                _ => {
                    let n = encode_number(rng.below(4) as i64);
                    [push(&n), push(&key), vec![0xbc]].concat()
                }
            };
        }
    }
    if second.is_some_and(|s| looks_like_signature(s))
        && top.is_some_and(|t| t.len() <= 4)
        && rng.chance(70)
    {
        let sig = second.unwrap();
        let id = if sig.is_empty() {
            rng.range(1, 4) as u8
        } else {
            sig[0]
        };
        return [push(&ModelMock::key(id)), vec![0xbc]].concat();
    }
    match rng.below(40) {
        0..=5 => push(&encode_number(rng.below(18) as i64 - 1)),
        6..=7 => push(&encode_number(number(rng))),
        8 => {
            let n = *rng.pick(&[1, 2, 20, 32, 75, 76, 255, 256, 519, 520]);
            push(&rng.bytes(n))
        }
        9..=13 => vec![*rng.pick(STACK_OPS)],
        14..=15 => vec![*rng.pick(UNARY)],
        16..=18 => vec![*rng.pick(BINARY)],
        19 => vec![0xa5],
        20..=21 => vec![*rng.pick(HASHES)],
        22 => vec![0x87],
        23 => vec![0x76, 0x88],
        24 => vec![0x51, 0x69],
        25..=27 if !state.stack.is_empty() => {
            let index = rng.below(state.stack.len());
            [push(&encode_number(index as i64)), vec![*rng.pick(&[0x79, 0x7a])]].concat()
        }
        28..=29 => {
            let flag = if rng.chance(50) { 0x51 } else { 0x00 };
            vec![flag, *rng.pick(&[0x63, 0x64])]
        }
        30 if state.open_conditionals > 0 => vec![0x67],
        31..=32 if state.open_conditionals > 0 => vec![0x68],
        33 => {
            let operand = match rng.below(4) {
                0 => lock_limit,
                1 => lock_limit + 1,
                2 => rng.below(1_000) as i64,
                _ => 0x7f_ffff_ffff,
            };
            [push(&encode_number(operand)), vec![0xb1, 0x75]].concat()
        }
        34 => match rng.below(8) {
            0 => vec![*rng.pick(HOSTILE)],
            1 => vec![*rng.pick(&[0x01, 0x4c]), 0x01, 0x05][..if rng.chance(50) { 2 } else { 3 }]
                .to_vec(),
            2 => vec![0x02, 0x05, 0x00, *rng.pick(UNARY)],
            _ => vec![*rng.pick(&[0x61, 0xb0, 0xb2, 0xb5, 0xb9])],
        },
        35 if !state.executing => {
            vec![*rng.pick(&[0x50, 0x62, 0x89, 0x8a, 0xbd, 0xff, 0xba, 0xbb, 0xbc])]
        }
        36 if !state.executing => vec![0x01, 0x05],
        37 if !state.executing => vec![0x4c, 0x02, 0xaa, 0xbb],
        _ => vec![*rng.pick(STACK_OPS)],
    }
}

pub fn body(rng: &mut Rng, arguments: &[Vec<u8>], lock_limit: i64) -> Vec<u8> {
    let oracle = ModelMock::new(lock_limit);
    let run = |body: &[u8]| refinterp::run_prefix(arguments, body, usize::MAX, &oracle);
    let mut body = Vec::new();
    let mut state = run(&body).expect("empty body runs");
    let fragments = if rng.chance(3) {
        rng.range(80, 220)
    } else {
        rng.range(0, 24)
    };
    for _ in 0..fragments {
        let mut next = body.clone();
        next.extend(fragment(rng, &state, lock_limit));
        match run(&next) {
            Ok(s) => {
                body = next;
                state = s;
            }
            Err(_) if rng.chance(6) => return next,
            Err(_) => {}
        }
    }
    for _ in 0..state.open_conditionals {
        body.push(0x68);
    }
    let Ok(mut state) = run(&body) else {
        return body;
    };
    if rng.chance(92) {
        while !state.alt.is_empty() && rng.chance(80) {
            body.push(0x6c);
            state.stack.push(state.alt.pop().unwrap());
        }
        while state.stack.len() > 1 {
            if state.stack.len() > 2 && rng.chance(50) {
                body.push(0x6d);
                state.stack.truncate(state.stack.len() - 2);
            } else if rng.chance(50) {
                body.push(0x75);
                state.stack.pop();
            } else {
                body.push(0x77);
                let n = state.stack.len();
                state.stack.remove(n - 2);
            }
        }
        match state.stack.last() {
            None => body.push(0x51),
            Some(top) if !refinterp::is_true(top) && rng.chance(85) => body.extend([0x75, 0x51]),
            _ => {}
        }
    }
    body
}

pub fn case(rng: &mut Rng) -> Case {
    let lock_limit = *rng.pick(&[0, 100, 499_999_999, 500_000_000, 0xffff_ffff]);
    let arguments = arguments(rng);
    let body = body(rng, &arguments, lock_limit);
    Case {
        arguments,
        body,
        lock_limit,
    }
}

pub fn mutate_bytes(bytes: &mut Vec<u8>, ops: &[u8]) {
    let mut i = 0usize;
    while i + 2 < ops.len() && i < 18 {
        if bytes.is_empty() {
            bytes.push(ops[i]);
            i += 3;
            continue;
        }
        let kind = ops[i];
        let at = usize::from(ops[i + 1]) % bytes.len();
        let val = ops[i + 2];
        match kind % 5 {
            0 => bytes[at] ^= 1u8 << (val & 7),
            1 => bytes[at] = val,
            2 => bytes.insert(at, val),
            3 => {
                bytes.remove(at);
            }
            _ => bytes.truncate(at),
        }
        i += 3;
    }
}
