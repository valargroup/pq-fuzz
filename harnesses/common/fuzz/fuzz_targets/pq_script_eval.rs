//! Target 8: `pq_script_eval`
//!
//! Combines raw PQ input-script evaluation (claude `proto-impl/fuzz`) and structured
//! commitment-matched evaluation (gemini `fuzz_006`), asserting:
//! - no panic on any opcode sequence or stack growth;
//! - canonical push-only input script encoding;
//! - non-empty signature checks <= min(floor(L / 7812), 20);
//! - total checker calls <= static PQ opcode count;
//! - `sig_op_count` == min(static PQ opcode count, budget);
//! - deterministic evaluation;
//! - stack-item cap (1,000) and stack-byte cap (1,048,576) enforced cleanly without panic.
#![no_main]

use std::sync::Once;

use common_fuzz_support::{
    reach::{Counter, register_atexit},
    script_support::{
        MockChecker, budget, decode_compact_args, input_script, pq_output, push, pushes,
    },
};
use libfuzzer_sys::fuzz_target;
use zcash_script::{pq, script::Code};

static ATEXIT: Once = Once::new();
static TOTAL: Counter = Counter::new();
static MODE0_SCANNED: Counter = Counter::new();
static MODE1_STRUCTURED: Counter = Counter::new();
static EVAL_TRUE: Counter = Counter::new();
static EVAL_FALSE: Counter = Counter::new();
static EVAL_ERR: Counter = Counter::new();
static NON_EMPTY_CHECKS: Counter = Counter::new();
static MAX_CHECKS_SEEN: Counter = Counter::new();
static OVER_170K_REJECTED: Counter = Counter::new();

extern "C" fn report_reachability() {
    eprintln!(
        "[reachability] target=pq_script_eval total={} mode0_scanned={} mode1_structured={} eval_true={} eval_false={} eval_err={} non_empty_checks={} max_checks_seen={} over_170k_rejected={}",
        TOTAL.get(),
        MODE0_SCANNED.get(),
        MODE1_STRUCTURED.get(),
        EVAL_TRUE.get(),
        EVAL_FALSE.get(),
        EVAL_ERR.get(),
        NON_EMPTY_CHECKS.get(),
        MAX_CHECKS_SEEN.get(),
        OVER_170K_REJECTED.get(),
    );
}

fn check_scanned_script(script_sig: &[u8], accept_all: bool, locktime_ok: bool) {
    let Ok(scanned) = pq::SpendingInput::scan(script_sig) else {
        return;
    };
    let body = scanned.body().to_vec();
    let args = scanned.arguments().to_vec();
    assert_eq!(scanned.input_bytes(), script_sig.len());
    assert!(scanned.input_bytes() <= pq::MAX_INPUT_SCRIPT_BYTES);

    // Canonical: shortest push encoding of every item reproduces the exact input script.
    let items = pushes(script_sig).expect("accepted input script is push-only");
    assert!(!items.is_empty() && items.len() <= 1_000);
    let reencoded: Vec<u8> = items.iter().flat_map(|i| push(i)).collect();
    assert_eq!(reencoded, script_sig, "accepted input script is not canonical");
    assert_eq!(items.last().unwrap(), &body);
    assert!(body.len() <= pq::MAX_BODY_BYTES);

    let code = Code(body.clone());
    let b = budget(script_sig.len());
    let run = || {
        let c = MockChecker::with_flags(accept_all, locktime_ok);
        let r = pq::eval_script(&args, &code, &c, b);
        (r, c.calls.get(), c.non_empty.get())
    };
    let (r1, calls, non_empty) = run();
    let (r2, calls2, non_empty2) = run();
    assert_eq!(r1, r2, "PQ script evaluation must be deterministic");
    assert_eq!((calls, non_empty), (calls2, non_empty2));

    let cap = (script_sig.len() / 7_812).min(pq::MAX_INPUT_CHECKS);
    assert!(
        non_empty <= cap,
        "{non_empty} non-empty checks under budget cap {cap}"
    );
    let static_count = pq::signature_check_count(&code) as usize;
    assert!(
        calls <= static_count,
        "{calls} checker calls exceeded static count {static_count}"
    );

    if non_empty > 0 {
        NON_EMPTY_CHECKS.add(non_empty as u64);
        MAX_CHECKS_SEEN.max_with(non_empty as u64);
    }

    match &r1 {
        Ok(true) => {
            EVAL_TRUE.inc();
            for a in &items[..items.len() - 1] {
                assert!(a.len() <= pq::MAX_ARGUMENT_BYTES);
            }
        }
        Ok(false) => {
            EVAL_FALSE.inc();
            for a in &items[..items.len() - 1] {
                assert!(a.len() <= pq::MAX_ARGUMENT_BYTES);
            }
        }
        Err(_) => EVAL_ERR.inc(),
    }

    let spend = pq_output(&body)
        .authenticate_spend(script_sig)
        .expect("body hashes to its own commitment");
    assert_eq!(spend.sig_op_count() as usize, static_count.min(cap));
}

fuzz_target!(|data: &[u8]| {
    register_atexit(&ATEXIT, report_reachability);
    TOTAL.inc();

    let Some((&header, rest)) = data.split_first() else {
        return;
    };

    if header & 1 == 0 {
        // Mode 0: raw input script (claude proto-impl/fuzz)
        if pq::SpendingInput::scan(rest).is_ok() {
            MODE0_SCANNED.inc();
            check_scanned_script(rest, (header & 2) != 0, (header & 4) != 0);
        }
    } else {
        // Mode 1: structured commitment-matched mode (gemini fuzz_006 + compact signatures/stack caps)
        let accept_all = (header & 2) != 0;
        let locktime_ok = (header & 4) != 0;
        let (args, consumed) = decode_compact_args(rest, 24);
        let body_raw = &rest[consumed..];
        let body = &body_raw[..body_raw.len().min(pq::MAX_BODY_BYTES)];
        let script_sig = input_script(&args, body);

        if script_sig.len() > pq::MAX_INPUT_SCRIPT_BYTES {
            OVER_170K_REJECTED.inc();
            assert!(
                pq::SpendingInput::scan(&script_sig).is_err(),
                "input script > 174,080 bytes (170 KiB) must be rejected by SpendingInput::scan"
            );
            return;
        }
        MODE1_STRUCTURED.inc();
        check_scanned_script(&script_sig, accept_all, locktime_ok);
    }
});
