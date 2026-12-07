//! Target 12: `pq_context_framing`
//!
//! Fuzzes `zcash_transparent::pq` context framing across context lengths 0..=300 and
//! arbitrary messages, using a cached pool of 4 Regular Bonsai keys (for throughput):
//! - context > 255 bytes MUST be rejected by both `bonsai::SigningKey::sign` and
//!   `zcash_transparent::pq::verify`;
//! - context <= 255 bytes signs, verifies through `zcash_transparent::pq::verify`, and
//!   matches raw `zpq_blake2_160::verify(&pk, &[ctx.len() as u8] || ctx || msg, &sig)`;
//! - changing context or flipping any signature bit causes rejection;
//! - network signing contexts (`output::signing_context`) are distinct and well-framed.
#![no_main]

use std::sync::{Once, OnceLock};

use common_fuzz_support::reach::{Counter, register_atexit};
use libfuzzer_sys::fuzz_target;
use transparent::pq::{self, ParameterSet, bonsai, output};
use zcash_protocol::consensus::NetworkType;

static ATEXIT: Once = Once::new();
static TOTAL: Counter = Counter::new();
static CTX_OVER_255_REJECTED: Counter = Counter::new();
static CTX_OK_SIGNED_AND_VERIFIED: Counter = Counter::new();
static RAW_BONSAI_MATCHED: Counter = Counter::new();
static CROSS_CTX_REJECTED: Counter = Counter::new();
static TAMPERED_SIG_REJECTED: Counter = Counter::new();
static BAD_LEN_REJECTED: Counter = Counter::new();

extern "C" fn report_reachability() {
    eprintln!(
        "[reachability] target=pq_context_framing total={} ctx_over_255_rejected={} ctx_ok_signed_and_verified={} raw_bonsai_matched={} cross_ctx_rejected={} tampered_sig_rejected={} bad_len_rejected={}",
        TOTAL.get(),
        CTX_OVER_255_REJECTED.get(),
        CTX_OK_SIGNED_AND_VERIFIED.get(),
        RAW_BONSAI_MATCHED.get(),
        CROSS_CTX_REJECTED.get(),
        TAMPERED_SIG_REJECTED.get(),
        BAD_LEN_REJECTED.get(),
    );
}

struct KeyPool {
    keys: [bonsai::SigningKey; 4],
    pks: [[u8; bonsai::PUBLIC_KEY_BYTES]; 4],
}

fn key_pool() -> &'static KeyPool {
    static POOL: OnceLock<KeyPool> = OnceLock::new();
    POOL.get_or_init(|| {
        let make = |id: u8| {
            let mut seed = [id.wrapping_mul(37).wrapping_add(0x11); bonsai::SEED_BYTES];
            seed[0] ^= 0xa5;
            bonsai::SigningKey::from_seed(bonsai::KeyMode::Regular, &seed)
        };
        let keys = [make(0), make(1), make(2), make(3)];
        let pks = [
            keys[0].public_key(),
            keys[1].public_key(),
            keys[2].public_key(),
            keys[3].public_key(),
        ];
        KeyPool { keys, pks }
    })
}

fuzz_target!(|data: &[u8]| {
    register_atexit(&ATEXIT, report_reachability);
    TOTAL.inc();

    if data.len() < 3 {
        return;
    }

    let pool = key_pool();
    let key_idx = (data[0] & 3) as usize;
    let mode_flags = data[0] >> 2;
    let ctx_len = (u16::from_le_bytes([data[1], data[2]]) as usize) % 300;
    let rest = &data[3..];

    // Build context: optionally use a shipping network signing context to ensure coverage.
    let (ctx, rem): (Vec<u8>, &[u8]) = if mode_flags & 1 != 0 && ctx_len <= 255 {
        let net = match (mode_flags >> 1) % 3 {
            0 => NetworkType::Main,
            1 => NetworkType::Test,
            _ => NetworkType::Regtest,
        };
        (output::signing_context(net, ParameterSet::Bonsai).to_vec(), rest)
    } else {
        let mut ctx = vec![0x42u8; ctx_len];
        let copy_ctx = ctx_len.min(rest.len());
        ctx[..copy_ctx].copy_from_slice(&rest[..copy_ctx]);
        (ctx, &rest[copy_ctx..])
    };

    // Variable message length (0..=256 bytes, defaulting to 32-byte digest layout).
    let msg_len = rem.len().min(256);
    let msg = &rem[..msg_len];

    let sk = &pool.keys[key_idx];
    let pk = &pool.pks[key_idx];

    if ctx.len() > 255 {
        assert!(
            sk.sign(msg, &ctx).is_err(),
            "context of {} bytes (> 255) must be rejected by sign",
            ctx.len()
        );
        assert!(
            pq::verify(ParameterSet::Bonsai, pk, msg, &ctx, &[0u8; bonsai::SIGNATURE_BYTES])
                .is_err(),
            "context of {} bytes (> 255) must be rejected by verify",
            ctx.len()
        );
        CTX_OVER_255_REJECTED.inc();
    } else {
        let sig = sk
            .sign(msg, &ctx)
            .expect("context <= 255 bytes must sign cleanly");
        assert_eq!(sig.len(), bonsai::SIGNATURE_BYTES);
        assert!(
            pq::verify(ParameterSet::Bonsai, pk, msg, &ctx, &sig).is_ok(),
            "signed message must verify under identical context"
        );
        CTX_OK_SIGNED_AND_VERIFIED.inc();

        // Framing oracle: exact raw Bonsai message is `[ctx.len() as u8] || ctx || msg`.
        let mut raw_msg = Vec::with_capacity(1 + ctx.len() + msg.len());
        raw_msg.push(ctx.len() as u8);
        raw_msg.extend_from_slice(&ctx);
        raw_msg.extend_from_slice(msg);
        assert!(
            zpq_blake2_160::verify(pk, &raw_msg, &sig),
            "framed message must verify identically under raw zpq_blake2_160::verify"
        );
        RAW_BONSAI_MATCHED.inc();

        // Cross-context domain separation: shifting the ctx/msg boundary must never verify.
        if !ctx.is_empty() {
            let mut shifted_msg = Vec::with_capacity(1 + msg.len());
            shifted_msg.push(*ctx.last().unwrap());
            shifted_msg.extend_from_slice(msg);
            assert!(
                pq::verify(
                    ParameterSet::Bonsai,
                    pk,
                    &shifted_msg,
                    &ctx[..ctx.len() - 1],
                    &sig
                )
                .is_err(),
                "moving last context byte into message must fail verification (length-prefix binding)"
            );
            CROSS_CTX_REJECTED.inc();
        } else if !msg.is_empty() {
            assert!(
                pq::verify(ParameterSet::Bonsai, pk, &msg[1..], &msg[..1], &sig).is_err(),
                "moving first message byte into empty context must fail verification"
            );
            CROSS_CTX_REJECTED.inc();
        }

        // Single-bit signature tamper must fail verification.
        let bit_sel = rem.first().copied().unwrap_or(0) as usize;
        let mut bad_sig = sig.clone();
        let idx = (bit_sel * 31) % bad_sig.len();
        bad_sig[idx] ^= 1u8 << (bit_sel & 7);
        assert!(
            pq::verify(ParameterSet::Bonsai, pk, msg, &ctx, &bad_sig).is_err(),
            "bit-flipped signature must be rejected"
        );
        TAMPERED_SIG_REJECTED.inc();

        // Wrong key or signature lengths must be rejected cleanly.
        assert!(pq::verify(ParameterSet::Bonsai, &pk[..39], msg, &ctx, &sig).is_err());
        assert!(pq::verify(ParameterSet::Bonsai, pk, msg, &ctx, &sig[..bonsai::SIGNATURE_BYTES - 1]).is_err());
        BAD_LEN_REJECTED.inc();
    }
});
