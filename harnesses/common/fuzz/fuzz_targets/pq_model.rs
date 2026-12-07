//! Target 10: `pq_model` (NEW — claude C-6)
//!
//! Differential model fuzzer comparing Common's PQ spend evaluation (`authenticate_spend`,
//! `eval_script`, `sig_op_count`) against the completely independent clean-room reference
//! interpreter `common_ref_oracles::refinterp` (which has ZERO imports from Common or
//! `zcash_script`, per tool-10).
#![no_main]

use std::sync::Once;

use common_fuzz_support::{
    reach::{Counter, register_atexit},
    script_gen::{self, Rng},
    script_support::{
        common_sig_op_count, compare_with_ref, decode_compact_args, input_script, sha256,
    },
};
use common_ref_oracles::refinterp::{self, Reason, Verdict};
use libfuzzer_sys::fuzz_target;
use zcash_script::pq;

static ATEXIT: Once = Once::new();
static TOTAL: Counter = Counter::new();
static MODE0_RAW: Counter = Counter::new();
static MODE1_STRUCTURED: Counter = Counter::new();
static MODE2_GEN: Counter = Counter::new();
static VALID_AGREED: Counter = Counter::new();
static FINAL_FALSE_AGREED: Counter = Counter::new();
static INVALID_AGREED: Counter = Counter::new();
static VERIFICATIONS_CHECKED: Counter = Counter::new();
static SIGOPS_COMPARED: Counter = Counter::new();

extern "C" fn report_reachability() {
    eprintln!(
        "[reachability] target=pq_model total={} mode0_raw={} mode1_structured={} mode2_gen={} valid_agreed={} final_false_agreed={} invalid_agreed={} verifications_checked={} sigops_compared={}",
        TOTAL.get(),
        MODE0_RAW.get(),
        MODE1_STRUCTURED.get(),
        MODE2_GEN.get(),
        VALID_AGREED.get(),
        FINAL_FALSE_AGREED.get(),
        INVALID_AGREED.get(),
        VERIFICATIONS_CHECKED.get(),
        SIGOPS_COMPARED.get(),
    );
}

fn check_and_tally(input: &[u8], commitment: &[u8; 32], body_opt: Option<&[u8]>, lock_limit: i64) {
    let outcome = compare_with_ref(input, commitment, lock_limit).unwrap_or_else(|err| {
        panic!(
            "pq_model disagreement (lock_limit={lock_limit}, input_len={}): {err}",
            input.len()
        )
    });

    match outcome.verdict {
        Verdict::Valid => {
            VALID_AGREED.inc();
            if !outcome.verifications.is_empty() {
                VERIFICATIONS_CHECKED.add(outcome.verifications.len() as u64);
            }
        }
        Verdict::Invalid(Reason::FinalFalse) => FINAL_FALSE_AGREED.inc(),
        Verdict::Invalid(_) => INVALID_AGREED.inc(),
    }

    if let Some(body) = body_opt {
        if let Some(common_ops) = common_sig_op_count(input, commitment) {
            if let Some(ref_ops) = refinterp::sig_op_count(body, input.len()) {
                // Common stops counting at a push > 520 bytes (unspendable body).
                if !refinterp::has_oversized_body_push(body) {
                    assert_eq!(
                        common_ops as usize, ref_ops,
                        "sig_op_count mismatch: common={common_ops}, ref={ref_ops}"
                    );
                    SIGOPS_COMPARED.inc();
                }
            }
        }
    }
}

fuzz_target!(|data: &[u8]| {
    register_atexit(&ATEXIT, report_reachability);
    TOTAL.inc();

    if data.len() < 6 {
        return;
    }
    let mode = data[0] % 3;
    let lock_limit = i64::from(u32::from_le_bytes([data[1], data[2], data[3], data[4]]));
    let flags = data[5];
    let rest = &data[6..];

    match mode {
        0 => {
            // Mode 0: raw input script bytes
            MODE0_RAW.inc();
            let scanned_body = pq::SpendingInput::scan(rest).ok().map(|s| s.body().to_vec());
            let mut commitment = scanned_body
                .as_deref()
                .map(sha256)
                .unwrap_or([0x42u8; 32]);
            if flags & 1 != 0 {
                commitment[0] ^= 0xff; // Exercise commitment mismatch
            }
            check_and_tally(rest, &commitment, scanned_body.as_deref(), lock_limit);
        }
        1 => {
            // Mode 1: compact structured arguments + arbitrary body (with optional input mutation)
            MODE1_STRUCTURED.inc();
            let (args, consumed) = decode_compact_args(rest, 24);
            let body = &rest[consumed..rest.len().min(consumed + refinterp::MAX_BODY_BYTES + 16)];
            let mut input = input_script(&args, body);
            let mut commitment = sha256(body);
            if flags & 1 != 0 && !input.is_empty() {
                // Corrupt one input byte to test scanner/commitment error parity
                let idx = usize::from(flags >> 2) % input.len();
                input[idx] ^= 1;
            } else if flags & 2 != 0 {
                commitment[0] ^= 1;
            }
            check_and_tally(&input, &commitment, Some(body), lock_limit);
        }
        _ => {
            // Mode 2: generator-guided valid-adjacent cases mutated by fuzz bytes
            MODE2_GEN.inc();
            if rest.len() < 8 {
                return;
            }
            let seed = u64::from_le_bytes(rest[..8].try_into().unwrap());
            let mut rng = Rng(seed);
            let mut case = script_gen::case(&mut rng);
            let mut_ops = &rest[8..];
            match flags & 3 {
                0 => {
                    // Unmutated generated case
                    let input = case.input_script();
                    let commitment = case.commitment();
                    check_and_tally(&input, &commitment, Some(&case.body), case.lock_limit);
                }
                1 => {
                    // Mutate body with matching commitment
                    script_gen::mutate_bytes(&mut case.body, mut_ops);
                    let input = case.input_script();
                    let commitment = case.commitment();
                    check_and_tally(&input, &commitment, Some(&case.body), case.lock_limit);
                }
                2 => {
                    // Mutate serialized input script keeping original commitment
                    let mut input = case.input_script();
                    let commitment = case.commitment();
                    script_gen::mutate_bytes(&mut input, mut_ops);
                    check_and_tally(&input, &commitment, None, case.lock_limit);
                }
                _ => {
                    // Mutate one argument
                    if !case.arguments.is_empty() {
                        let at = usize::from(flags >> 2) % case.arguments.len();
                        script_gen::mutate_bytes(&mut case.arguments[at], mut_ops);
                    }
                    let input = case.input_script();
                    let commitment = case.commitment();
                    check_and_tally(&input, &commitment, Some(&case.body), case.lock_limit);
                }
            }
        }
    }
});
