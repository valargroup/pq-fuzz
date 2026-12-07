//! Support library for Bonsai local fuzz targets 1–6 (`zpq-blake2-160 0.3.0`).
//!
//! Oracle independence (`tool-10`):
//! - [`layout`], [`record`], [`refimpl`], and [`oracle`] are written strictly
//!   from the Bonsai specification (`docs/spec.md`, ZPQ-B2SB-160) using
//!   independent `blake2b_simd` / `blake2s_simd` implementations and MUST NEVER
//!   import `zpq_blake2_160` or `bonsai_crate_internals`.
//! - [`internals`] re-exports the unmodified pinned `valargroup/bonsai`
//!   (`3b823a81`, `zpq-blake2-160 0.3.0`) internal primitive entrypoints.
//! - [`util`] holds deterministic key pools, KAT loaders, and reachability
//!   instrumentation for libFuzzer logs.

pub mod layout;
pub mod oracle;
pub mod record;
pub mod refimpl;
pub mod util;

pub use bonsai_crate_internals as internals;

#[cfg(test)]
mod tests {
    use super::*;
    use zpq_blake2_160::{KeyMode, SigningKey};

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn refimpl_matches_parameter_block_and_all_kats() {
        let p = refimpl::parameter_block();
        assert_eq!(p.as_slice(), internals::parameter_block());
        let ph = blake2b_simd::Params::new().hash_length(64).hash(&p);
        assert_eq!(hex(ph.as_bytes()), refimpl::PARAMETER_BLOCK_BLAKE2B);

        // Check all 10 numbered fixture vectors 130..=139.
        let vectors_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../vendor-pins/bonsai.tf-pin/vectors");
        let pk_bin = std::fs::read(vectors_dir.join("pk.bin")).expect("read pk.bin");
        for n in 130..=139 {
            let msg = std::fs::read(vectors_dir.join(format!("{n}.msg"))).unwrap();
            let sig = std::fs::read(vectors_dir.join(format!("{n}.sig"))).unwrap();
            assert!(zpq_blake2_160::verify(&pk_bin, &msg, &sig), "crate verify {n}");
            assert!(refimpl::verify(&pk_bin, &msg, &sig).is_ok(), "refimpl verify {n}");
            assert_eq!(
                oracle::is_canonical(&pk_bin, &msg, &sig),
                Ok(true),
                "fixture {n} must be canonical"
            );
        }

        // Check all cases in kat.json.
        let raw = std::fs::read_to_string(vectors_dir.join("kat.json")).expect("read kat.json");
        let val: serde_json::Value = serde_json::from_str(&raw).expect("parse kat.json");
        assert_eq!(
            val.get("parameter_block_blake2b").and_then(|v| v.as_str()),
            Some(refimpl::PARAMETER_BLOCK_BLAKE2B)
        );
        let cases = val
            .get("cases")
            .and_then(|v| v.as_array())
            .expect("cases array");
        assert_eq!(cases.len(), 27, "expected all 27 kat.json cases");

        let mut saw_second_counter = false;
        let mut saw_custody = false;
        for case in cases {
            let name = case["name"].as_str().unwrap();
            let valid = case["valid"].as_bool().unwrap();
            let pk = util::unhex(case["public_key"].as_str().unwrap());
            let msg = util::unhex(case["message"].as_str().unwrap());
            let sig = util::unhex(case["signature"].as_str().unwrap());

            let crate_ok = zpq_blake2_160::verify(&pk, &msg, &sig);
            let ref_res = refimpl::verify(&pk, &msg, &sig);
            assert_eq!(crate_ok, valid, "crate verify mismatch on {name}");
            assert_eq!(ref_res.is_ok(), valid, "refimpl verify mismatch on {name}");

            if name == "second-counter-in-layer-0" {
                saw_second_counter = true;
                assert!(valid);
                assert_eq!(
                    oracle::is_canonical(&pk, &msg, &sig),
                    Ok(false),
                    "second-counter-in-layer-0 must be non-canonical"
                );
            } else if valid {
                assert_eq!(
                    oracle::is_canonical(&pk, &msg, &sig),
                    Ok(true),
                    "honest KAT {name} must be canonical"
                );
            }

            if case.get("mode").and_then(|v| v.as_str()) == Some("custody") {
                saw_custody = true;
                // Verify derived secrets match kat.json without running full 65,536-leaf keygen.
                let k1: [u8; 20] = util::unhex(case["sk_seed"].as_str().unwrap()).try_into().unwrap();
                let k2: [u8; 20] = util::unhex(case["sk_prf"].as_str().unwrap()).try_into().unwrap();
                let want_sk_seed = util::unhex(case["derived_sk_seed"].as_str().unwrap());
                let want_sk_prf = util::unhex(case["derived_sk_prf"].as_str().unwrap());
                let (got_sk_seed, got_sk_prf) = refimpl::secret_seeds(&k1, &k2, refimpl::Mode::HighVolume);
                assert_eq!(got_sk_seed.as_slice(), want_sk_seed.as_slice(), "custody derived_sk_seed");
                assert_eq!(got_sk_prf.as_slice(), want_sk_prf.as_slice(), "custody derived_sk_prf");
                assert_eq!(
                    internals::derive_secrets(k1, k2, true),
                    (got_sk_seed, got_sk_prf)
                );
            } else if case.get("mode").and_then(|v| v.as_str()) == Some("regular") {
                let k1: [u8; 20] = util::unhex(case["sk_seed"].as_str().unwrap()).try_into().unwrap();
                let k2: [u8; 20] = util::unhex(case["sk_prf"].as_str().unwrap()).try_into().unwrap();
                let s: [u8; 20] = util::unhex(case["pk_seed"].as_str().unwrap()).try_into().unwrap();
                let want_sk_seed = util::unhex(case["derived_sk_seed"].as_str().unwrap());
                let want_sk_prf = util::unhex(case["derived_sk_prf"].as_str().unwrap());

                let ref_key = refimpl::Key::generate(refimpl::Mode::Regular, &k1, &k2, &s);
                assert_eq!(ref_key.sk_seed.as_slice(), want_sk_seed.as_slice(), "{name} derived_sk_seed");
                assert_eq!(ref_key.sk_prf.as_slice(), want_sk_prf.as_slice(), "{name} derived_sk_prf");
                assert_eq!(ref_key.pk.as_slice(), pk.as_slice(), "{name} refimpl pk");

                let crate_key = SigningKey::from_seeds(KeyMode::Regular, k1, k2, s);
                assert_eq!(crate_key.public_key().as_slice(), pk.as_slice(), "{name} crate pk");

                let ref_sig = ref_key.sign(&msg);
                let crate_sig = crate_key.sign(&msg);
                assert_eq!(ref_sig.as_slice(), sig.as_slice(), "{name} refimpl sig");
                assert_eq!(crate_sig.as_slice(), sig.as_slice(), "{name} crate sig");

                let pk_arr: [u8; 40] = pk.try_into().unwrap();
                let (_, rand_cand) = oracle::check_honest(
                    refimpl::Mode::Regular,
                    &ref_key.sk_seed,
                    &ref_key.sk_prf,
                    &pk_arr,
                    &msg,
                    &sig,
                )
                .unwrap_or_else(|e| panic!("check_honest failed on {name}: {e}"));
                let want_rc = case["randomizer_counter"].as_u64().unwrap() as u32;
                assert_eq!(rand_cand, want_rc, "{name} randomizer_counter");
            }
        }
        assert!(saw_second_counter, "second-counter-in-layer-0 case missing");
        assert!(saw_custody, "custody case missing");
    }
}
