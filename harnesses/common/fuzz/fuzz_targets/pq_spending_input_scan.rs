//! Target 11: `pq_spending_input_scan`
//!
//! Fuzzes `zcash_script::pq::SpendingInput::scan` against the independent push scanner in
//! `common_ref_oracles::refinterp`, verifying:
//! - scan round-trip (`arguments || minimal_push(body) == input`);
//! - exact agreement with the independent scanner on canonical push-only / 1..=1000 pushes /
//!   174,080-byte (170 KiB) input cap / 10,000-byte body cap;
//! - argument cap (`MAX_ARGUMENT_BYTES = 7,813`) enforced by `eval_script` whenever any
//!   non-final push exceeds 7,813 bytes (while `scan` accepts up to the script cap by design).
#![no_main]

use std::sync::Once;

use common_fuzz_support::{
    reach::{Counter, register_atexit},
    script_support::{MockChecker, budget, push},
};
use common_ref_oracles::refinterp;
use libfuzzer_sys::fuzz_target;
use zcash_script::{
    pq::{self, MAX_ARGUMENT_BYTES, MAX_BODY_BYTES, MAX_INPUT_SCRIPT_BYTES, SpendingInput},
    script::Code,
};

static ATEXIT: Once = Once::new();
static TOTAL: Counter = Counter::new();
static SCAN_OK: Counter = Counter::new();
static SCAN_ERR: Counter = Counter::new();
static OVERSIZED_ARG_REJECTED_BY_EVAL: Counter = Counter::new();
static MAX_PUSHES_SEEN: Counter = Counter::new();

extern "C" fn report_reachability() {
    eprintln!(
        "[reachability] target=pq_spending_input_scan total={} scan_ok={} scan_err={} oversized_arg_rejected_by_eval={} max_pushes_seen={}",
        TOTAL.get(),
        SCAN_OK.get(),
        SCAN_ERR.get(),
        OVERSIZED_ARG_REJECTED_BY_EVAL.get(),
        MAX_PUSHES_SEEN.get(),
    );
}

fuzz_target!(|data: &[u8]| {
    register_atexit(&ATEXIT, report_reachability);
    TOTAL.inc();

    let ref_scan = refinterp::split_input_script_scan_only(data);
    let common_scan = SpendingInput::scan(data);

    assert_eq!(
        common_scan.is_ok(),
        ref_scan.is_ok(),
        "SpendingInput::scan ({:?}) disagreed with independent scanner ({:?})",
        common_scan.as_ref().err(),
        ref_scan.as_ref().err(),
    );

    match (common_scan, ref_scan) {
        (Ok(parsed), Ok((ref_args, ref_body))) => {
            SCAN_OK.inc();
            MAX_PUSHES_SEEN.max_with((ref_args.len() + 1) as u64);

            assert_eq!(parsed.input_bytes(), data.len());
            assert!(parsed.input_bytes() <= MAX_INPUT_SCRIPT_BYTES);
            assert!(parsed.body().len() <= MAX_BODY_BYTES);
            assert!(parsed.arguments().len() < data.len());
            assert_eq!(parsed.body(), ref_body.as_slice());

            // Exact round-trip: raw arguments prefix + shortest push(body) == original input.
            let mut rebuilt = parsed.arguments().to_vec();
            rebuilt.extend_from_slice(&push(parsed.body()));
            assert_eq!(rebuilt, data, "accepted SpendingInput must be canonical");
            let reparsed = SpendingInput::scan(&rebuilt).expect("rebuilt input must scan");
            assert_eq!(reparsed.body(), parsed.body());
            assert_eq!(reparsed.arguments(), parsed.arguments());

            // Argument cap: if any argument exceeds MAX_ARGUMENT_BYTES (7,813), eval_script
            // MUST reject it even on a trivial `OP_1` body.
            if ref_args.iter().any(|a| a.len() > MAX_ARGUMENT_BYTES) {
                let checker = MockChecker::new();
                let res = pq::eval_script(
                    parsed.arguments(),
                    &Code(vec![0x51]),
                    &checker,
                    budget(data.len()),
                );
                assert!(
                    res.is_err(),
                    "eval_script accepted an argument exceeding MAX_ARGUMENT_BYTES ({MAX_ARGUMENT_BYTES})"
                );
                OVERSIZED_ARG_REJECTED_BY_EVAL.inc();
            }
        }
        (Err(_), Err(_)) => SCAN_ERR.inc(),
        _ => unreachable!(),
    }
});
