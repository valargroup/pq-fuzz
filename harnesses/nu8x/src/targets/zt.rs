//! The `zt` rows: PQ script rows that stock Zakura has no test for (`cases.md` gap
//! column), as `nu8x_pq_script` seeds. Each row spends a PQ coin committed to its body with
//! no signature, so the body alone decides. Oracle Z: Zakura's verdict must be the one
//! `cases.md` gives; the other parties are compared as in every seed.
//!
//! - case-49: the operation count. `OP_0 OP_IF OP_RESERVED OP_ENDIF`, then k `OP_NOP`s, then
//!   `OP_TRUE`. `OP_IF`, `OP_ENDIF` and the `OP_NOP`s count; pushes and the skipped
//!   `OP_RESERVED` do not (`[Cop]:1205-1208`). k = 199 makes 201 operations (accept),
//!   k = 200 makes 202 (reject).
//! - case-51: a non-minimal push (`OP_PUSHDATA1` of 5 bytes) executed (reject,
//!   `MinimalData`) and in an unexecuted branch (accept).
//! - case-55: the no-op bytes `0x61`, `0xb0` and `0xb2`–`0xb9`, executed and unexecuted
//!   (accept both); the unknown bytes `0xbd`–`0xff`, executed (reject) and unexecuted
//!   (accept). The rows run each byte without B1's key and signature, which the other
//!   case-55 rows need.
//! - case-48 (c): no row. A body cannot reach a 1,048,577-byte stack: an input holds at most
//!   174,080 bytes, and the at most 201 operations can each copy at most 520 bytes
//!   (`OP_DUP` and `OP_IFDUP` refuse larger items, and the other copying opcodes are
//!   refused), so the stack stays below 280,000 bytes. `MAX_STACK_BYTES` is unreachable.

use super::spend::{pq_script_input, pq_script_spend};
use crate::party::{zakura::ZAKURA, Answer, Context, Outcome, Party};

const OP_0: u8 = 0x00;
const OP_PUSHDATA1: u8 = 0x4c;
const OP_RESERVED: u8 = 0x50;
const OP_TRUE: u8 = 0x51;
const OP_NOP: u8 = 0x61;
const OP_IF: u8 = 0x63;
const OP_ENDIF: u8 = 0x68;
const OP_DROP: u8 = 0x75;

/// One row.
pub struct Row {
    /// The row's name, `<case>-<what>`.
    pub name: String,
    /// The PQ body.
    pub body: Vec<u8>,
    /// Zakura's verdict per `cases.md`.
    pub accept: bool,
}

fn row(name: impl Into<String>, body: Vec<u8>, accept: bool) -> Row {
    Row {
        name: name.into(),
        body,
        accept,
    }
}

/// `body` in a branch that never runs, then `OP_TRUE`.
fn unexecuted(body: &[u8]) -> Vec<u8> {
    let mut script = vec![OP_0, OP_IF];
    script.extend(body);
    script.extend([OP_ENDIF, OP_TRUE]);
    script
}

/// Every row.
pub fn rows() -> Vec<Row> {
    let mut rows = Vec::new();
    for (k, accept) in [(199, true), (200, false)] {
        let mut body = vec![OP_0, OP_IF, OP_RESERVED, OP_ENDIF];
        body.extend(std::iter::repeat_n(OP_NOP, k));
        body.push(OP_TRUE);
        rows.push(row(
            format!("case-49-skipped-reserved-{}-ops", k + 2),
            body,
            accept,
        ));
    }
    let non_minimal = [OP_PUSHDATA1, 5, 1, 2, 3, 4, 5];
    let mut executed = non_minimal.to_vec();
    executed.extend([OP_DROP, OP_TRUE]);
    rows.push(row("case-51-non-minimal-executed", executed, false));
    rows.push(row(
        "case-51-non-minimal-unexecuted",
        unexecuted(&non_minimal),
        true,
    ));
    let nops = [0x61u8, 0xb0].into_iter().chain(0xb2..=0xb9);
    for byte in nops {
        rows.push(row(
            format!("case-55-{byte:02x}-executed"),
            vec![byte, OP_TRUE],
            true,
        ));
        rows.push(row(
            format!("case-55-{byte:02x}-unexecuted"),
            unexecuted(&[byte]),
            true,
        ));
    }
    for byte in 0xbd..=0xffu8 {
        rows.push(row(
            format!("case-55-{byte:02x}-executed"),
            vec![byte, OP_TRUE],
            false,
        ));
        rows.push(row(
            format!("case-55-{byte:02x}-unexecuted"),
            unexecuted(&[byte]),
            true,
        ));
    }
    rows
}

impl Row {
    /// The `nu8x_pq_script` input of this row.
    pub fn input(&self) -> Vec<u8> {
        pq_script_input(&self.body)
    }

    /// Checks Zakura's verdict in block context against the row (oracle Z), and the
    /// parties against each other through `nu8x_pq_script`.
    pub fn check(&self) -> Outcome {
        let mut outcome = super::pq_script(&self.input());
        let (_, env, bytes, coin) = pq_script_spend(&self.input()).expect("a row builds");
        let zakura = ZAKURA.verify(&env, &bytes, &[coin], Context::Block);
        outcome.require(
            &format!(
                "{}: Zakura {} (cases.md)",
                self.name,
                if self.accept { "accepts" } else { "rejects" }
            ),
            matches!(zakura, Answer::Accept(_)) == self.accept,
            zakura.describe(),
        );
        outcome
    }
}
