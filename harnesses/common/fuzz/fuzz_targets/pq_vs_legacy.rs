//! Target 9: `pq_vs_legacy`
//!
//! Differential target: PQ evaluator against the legacy evaluator of `zcash_script`.
//! For any body without PQ checking opcodes (`0xba..=0xbc`), PQ rules are a strict
//! restriction of legacy rules (`CHECKLOCKTIMEVERIFY | MinimalData`), so whenever PQ
//! accepts with result `b`, legacy MUST accept with the exact same `b`.
#![no_main]

use std::sync::Once;

use common_fuzz_support::{
    reach::{Counter, register_atexit},
    script_support::{MockChecker, budget, decode_compact_args, push},
};
use libfuzzer_sys::fuzz_target;
use zcash_script::{
    interpreter::{Flags, NullSignatureChecker},
    pq,
    script::{self, Code},
};

static ATEXIT: Once = Once::new();
static TOTAL: Counter = Counter::new();
static SKIPPED_PQ_OPCODE: Counter = Counter::new();
static PQ_OK_TRUE: Counter = Counter::new();
static PQ_OK_FALSE: Counter = Counter::new();
static PQ_ERR: Counter = Counter::new();
static LEGACY_AGREED: Counter = Counter::new();

extern "C" fn report_reachability() {
    eprintln!(
        "[reachability] target=pq_vs_legacy total={} skipped_pq_opcode={} pq_ok_true={} pq_ok_false={} pq_err={} legacy_agreed={}",
        TOTAL.get(),
        SKIPPED_PQ_OPCODE.get(),
        PQ_OK_TRUE.get(),
        PQ_OK_FALSE.get(),
        PQ_ERR.get(),
        LEGACY_AGREED.get(),
    );
}

fn check_pair(args: &[u8], body: &[u8]) {
    if body.iter().any(|b| (0xba..=0xbc).contains(b)) {
        SKIPPED_PQ_OPCODE.inc();
        return;
    }
    let c = MockChecker::new();
    let r = pq::eval_script(args, &Code(body.to_vec()), &c, budget(0));
    assert_eq!(c.calls.get(), 0, "no PQ opcode present, yet checker was called");
    match r {
        Ok(result) => {
            if result {
                PQ_OK_TRUE.inc();
            } else {
                PQ_OK_FALSE.inc();
            }
            let legacy = script::Raw::from_raw_parts(args.to_vec(), body.to_vec())
                .eval(Flags::CHECKLOCKTIMEVERIFY | Flags::MinimalData, &NullSignatureChecker());
            assert_eq!(
                legacy.ok(),
                Some(result),
                "PQ evaluator accepted ({result}) what legacy evaluator refused or evaluated differently"
            );
            LEGACY_AGREED.inc();
        }
        Err(_) => PQ_ERR.inc(),
    }
}

fuzz_target!(|data: &[u8]| {
    register_atexit(&ATEXIT, report_reachability);
    TOTAL.inc();

    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    if mode & 1 == 0 {
        // Mode 0: raw (n, args, body) layout (claude proto-impl/fuzz)
        let Some((&n, tail)) = rest.split_first() else {
            return;
        };
        let n = (n as usize).min(tail.len());
        let (args, body) = tail.split_at(n);
        check_pair(args, body);
    } else {
        // Mode 1: canonical push-only arguments + raw body (reaches deeper eval paths)
        let (items, consumed) = decode_compact_args(rest, 8);
        // Keep legacy-compatible <= 520 byte items so legacy push limit doesn't diverge trivially
        let args: Vec<u8> = items
            .into_iter()
            .filter(|i| i.len() <= 520)
            .flat_map(|i| push(&i))
            .collect();
        let body = &rest[consumed..];
        check_pair(&args, body);
    }
});
