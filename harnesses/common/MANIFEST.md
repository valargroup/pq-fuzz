# Local Fuzz Manifest: Common Targets 8–17

## Environment & Pinning

- **Product repository**: `zakura-core/common`
- **Pinned revision**: `28a1c5ae5da427c5a674859481df64b29e44b42b` (`28a1c5ae5`, `v7.0.0-alpha.4`, read-only detached worktree `../../../../../../common.tf-fuzz-pin`, `origin/main` including PR #822 170 KiB / `174_080`-byte PQ input script cap and PR #838 `zpq-blake2-160 0.3.0`, plus prior PR #820 `PreparedPqInputs`, PR #817 shielded v7 PCZTs, PR #809 ZIP 219)
- **Fuzzer toolchain**: `cargo +nightly-2026-07-15 fuzz` (`cargo-fuzz 0.13.2`, libFuzzer + ASan + sanitizer-coverage)
- **Feature set**:
  - `zakura-zcash-script`: `["std", "signature-validation"]`
  - `zakura-transparent`: `["std", "wallet", "pczt", "transparent-inputs"]`
  - `zakura-primitives`: `default-features = false`, `["backend-halo2", "std", "pczt", "transparent-inputs", "wallet"]`
  - `zakura-protocol`: `["local-consensus"]`
  - `zakura-address`: `["std", "test-dependencies"]`
  - `zpq-blake2-160 0.3.0`: `default-features = false`, `["sign", "std"]` — verified via `cargo tree -e features -i zpq-blake2-160` (`zpq-sha2-160` completely removed)
- **Resource & hygiene controls**:
  - Target directory: `$HOME/.tmp/target-resource-tf-fuzz-common` (disk-backed ext4; `scripts/run_target.sh` rejects `/tmp`, `/dev/shm`, and `tmpfs` per `tool-6`)
  - Concurrency / memory cap: acquires `$HOME/.tmp/resource-cargo.{0,1,2}.lock` via `flock` and executes under `timeout 1800` (no `ulimit -v` under ASan)
  - Exit-code discipline: strict `set -euo pipefail`, zero swallowed exit codes (`tool-9`)
  - Oracle independence (`tool-10`): independent reference crate `common/ref-oracles/` (`refinterp.rs`, `ref_digest.rs`) depends only on `blake2b_simd`, `ripemd`, `sha1`, `sha2` — zero dependencies or imports from any `zakura-*` / Common crate or `zpq-blake2-160`
  - Portable paths (`tool-7`): zero hardcoded `/home/...` machine paths in `Cargo.toml`, Rust sources, or runner scripts

---

## Summary Table (Targets 8–17, Refreshed on `28a1c5ae5` — 10s Local Smoke)

| # | Target | Elapsed | Execs | Exec/s | Edge `cov:` (`ft:`) | Strict Default Verdict | Companion Deep-Coverage Verdict (`FUZZ_DEFER_KNOWN_BUGS=1`) | Cloud Soak Flag |
|---|---|---|---|---|---|---|---|---|
| 8 | `pq_script_eval` | 10s | 873 | 79 | 1,235 (3,117) | **PASS** (`over_170k_rejected=3`, `max_checks_seen=20`) | — | strict (default) |
| 9 | `pq_vs_legacy` | 10s | 175,454 | 15,950 | 1,473 (7,211) | **PASS** (`legacy_agreed=11,726`) | — | strict (default) |
| 10 | `pq_model` | 10s | 2,150 | 195 | 2,852 (10,656) | **PASS** (`valid_agreed=585`, `invalid_agreed=1,506`, `sigops_compared=1,392`) | — | strict (default) |
| 11 | `pq_spending_input_scan` | 10s | 100,360 | 9,123 | 257 (756) | **PASS** (`scan_ok=23,008`, `scan_err=77,352`, 174,080/174,081 exact verified) | — | strict (default) |
| 12 | `pq_context_framing` | 10s | 84 | 7 | 493 (1,133) | **PASS** (`raw_bonsai_matched=75` via `zpq-blake2-160 0.3.0`) | — | strict (default) |
| 13 | `v7_tx_roundtrip` | 10s | 69,287 | 6,298 | 3,605 (6,747) | **PASS** (`v7_roundtrip_ok=1,673`, `prepared_ok=1,232`) | — | strict (default) |
| 14 | `v7_pq_sighash_diff` | 10s | 46,350 | 4,213 | 3,454 (8,977) | **PASS** (`sighashes_matched=93,396`, `wire_txid_matched=36,788`) | — | strict (default) |
| 15 | `unified_address_pq` | 10s | 62,713 | 5,701 | 1,769 (4,674) | **DEFECTS STILL REPRODUCE** (`common-7`, `common-10`; crashes at 49 execs) | **PASS** (62,713 execs, 0 panics, 0 new bugs) | `FUZZ_DEFER_KNOWN_BUGS=1` |
| 16 | `ufvk_uivk_decode` | 10s | 81,522 | 7,411 | 1,379 (2,972) | **DEFECT STILL REPRODUCES** (`common-5`; crashes at 12 execs) | **PASS** (81,522 execs, 0 panics, 0 new bugs) | `FUZZ_DEFER_KNOWN_BUGS=1` |
| 17 | `pczt_pq_roles` | 10s | 8,872 | 806 | 2,378 (4,739) | **DEFECTS STILL REPRODUCE** (`common-2`, `common-3`; crashes at 5 execs) | **PASS** (8,872 execs, combine laws & extract round-trip 100%) | `FUZZ_DEFER_KNOWN_BUGS=1` |

> **Note on strict vs companion runs (targets 15–17):** By default (no environment variables), every target directly asserts the intended specification invariants without weakening or inverting checks. On refreshed `28a1c5ae5` (`v7.0.0-alpha.4`), all five known product defects (`common-2`, `common-3`, `common-5`, `common-7`, `common-10`) still reproduce immediately on their minimized reproducers and in strict smoke runs. In companion mode (`FUZZ_DEFER_KNOWN_BUGS=1`), `unified_address_pq` also defers the 43-byte `Receiver::Unknown { typecode: 0x03 }` normalization-mismatch facet of `common-7` (verified in wire order via `items_as_parsed()`) while still strictly asserting all other invariants. Targets 15, 16, and 17 require `FUZZ_DEFER_KNOWN_BUGS=1` for cloud soak runs; Targets 8–14 run in strict default mode.

---

## Per-Target Details

### Target 8: `pq_script_eval`
- **Source path**: `common/fuzz/fuzz_targets/pq_script_eval.rs`
- **Pinned revision**: `1e80812d8`
- **Features**: `zakura-zcash-script/{std,signature-validation}`, `zakura-transparent/{std,wallet,pczt,transparent-inputs}`, `zpq-sha2-160/{sign,std}` (portable)
- **Seed corpus**: `corpora/pq_script_eval/` (8 initial seeds covering Mode 0 raw inputs, single-key, 2-of-3 threshold, 20-of-20 budget cap, 140× `OP_DUP` 1 MiB stack-byte bomb, CLTV; grew to 280 corpus entries)
- **Log**: `logs/pq_script_eval.log`
- **Exact replay command** (run from `local-fuzz/common/`):
  ```bash
  ./scripts/run_target.sh cargo +nightly fuzz run --fuzz-dir fuzz pq_script_eval ../corpora/pq_script_eval -- -artifact_prefix=../artifacts/pq_script_eval/ -max_total_time=30 -max_len=16384 -print_final_stats=1
  ```
- **Elapsed / Execs / Coverage**: `31s` | `2,129` runs (`68 exec/s`) | `cov: 1136`, `ft: 2752`, peak RSS `365 MiB`
- **Reachability observation**: `total=2129 mode0_scanned=28 mode1_structured=1903 eval_true=56 eval_false=0 eval_err=1875 non_empty_checks=1617 max_checks_seen=20 over_240k_rejected=0` — reached full 20-check budget cap (`max_checks_seen=20`), 1,617 non-empty PQ signature checks, and 56 accepting evaluations.
- **Oracle**: Canonical shortest-push round-trip, determinism across repeated `eval_script`, check budget bound `non_empty <= min(L / 7812, 20)`, `calls <= static_count`, `sig_op_count == static_count.min(cap)`, `MAX_ARGUMENT_BYTES` on accepted spends, stack-item & stack-byte caps without panic.
- **Verdict**: **PASS** (0 crashes, 0 invariant violations).

### Target 9: `pq_vs_legacy`
- **Source path**: `common/fuzz/fuzz_targets/pq_vs_legacy.rs`
- **Pinned revision**: `1e80812d8`
- **Features**: `zakura-zcash-script/{std,signature-validation}`
- **Seed corpus**: `corpora/pq_vs_legacy/` (7 initial seeds across Mode 0 raw and Mode 1 push-only args covering arithmetic, conditionals, hashes, stack & altstack ops; grew to 1,244 corpus entries)
- **Log**: `logs/pq_vs_legacy.log`
- **Exact replay command** (run from `local-fuzz/common/`):
  ```bash
  ./scripts/run_target.sh cargo +nightly fuzz run --fuzz-dir fuzz pq_vs_legacy ../corpora/pq_vs_legacy -- -artifact_prefix=../artifacts/pq_vs_legacy/ -max_total_time=20 -max_len=4096 -print_final_stats=1
  ```
- **Elapsed / Execs / Coverage**: `21s` | `232,077` runs (`11,051 exec/s`) | `cov: 1460`, `ft: 6711`, peak RSS `441 MiB`
- **Reachability observation**: `total=232077 skipped_pq_opcode=1673 pq_ok_true=12612 pq_ok_false=4467 pq_err=212972 legacy_agreed=17079` — 17,079 accepted PQ scripts (`12,612` true + `4,467` false) were differentially cross-checked against legacy `script::Raw::eval(CHECKLOCKTIMEVERIFY | MinimalData, NullSignatureChecker)`.
- **Oracle**: Differential against legacy `zcash_script` evaluator: for bodies without `0xba..=0xbc`, PQ `Ok(b)` implies legacy `Ok(b)` and 0 PQ checker calls.
- **Verdict**: **PASS** (0 crashes, 0 disagreements across 17,079 accepted scripts).

### Target 10: `pq_model` (NEW — claude C-6)
- **Source path**: `common/fuzz/fuzz_targets/pq_model.rs` + independent oracle `common/ref-oracles/src/refinterp.rs`
- **Pinned revision**: `1e80812d8`
- **Features**: `zakura-zcash-script/{std,signature-validation}`, `zakura-transparent/{std,wallet,pczt,transparent-inputs}`; `common-ref-oracles` depends ONLY on `sha2`, `sha1`, `ripemd`, `blake2b_simd` (`tool-10` enforced at compile time)
- **Seed corpus**: `corpora/pq_model/` (13 initial seeds across Mode 0 raw, Mode 1 structured single-key / 2-of-3 / CLTV / skipped conditional, and Mode 2 generator-guided seeds; grew to 617 corpus entries)
- **Log**: `logs/pq_model.log`
- **Exact replay command** (run from `local-fuzz/common/`):
  ```bash
  ./scripts/run_target.sh cargo +nightly fuzz run --fuzz-dir fuzz pq_model ../corpora/pq_model -- -artifact_prefix=../artifacts/pq_model/ -max_total_time=30 -max_len=16384 -print_final_stats=1
  ```
- **Elapsed / Execs / Coverage**: `31s` | `4,240` runs (`136 exec/s`) | `cov: 2803`, `ft: 10321`, peak RSS `400 MiB`
- **Reachability observation**: `total=4240 mode0_raw=352 mode1_structured=1664 mode2_gen=2223 valid_agreed=1117 final_false_agreed=29 invalid_agreed=3023 verifications_checked=991 sigops_compared=2647` — all 3 modes exercised deeply (`1,117` valid agrees, `29` `FinalFalse` agrees, `3,023` invalid agrees, `991` exact signature verification traces matched, `2,647` `sig_op_count` checks matched).
- **Oracle**: Completely independent clean-room `common_ref_oracles::refinterp` written from the protocol ZIP text (`e3a35a32` + D-05 / #815 `245,760`-byte input cap), zero imports from `zcash_script` or Common. Compares verdict, exact ordered signature verification list on valid spends, budget cap, and `sig_op_count`.
- **Verdict**: **PASS** (0 crashes, 0 disagreements between Common and independent `refinterp`).

### Target 11: `pq_spending_input_scan`
- **Source path**: `common/fuzz/fuzz_targets/pq_spending_input_scan.rs`
- **Pinned revision**: `1e80812d8`
- **Features**: `zakura-zcash-script/{std,signature-validation}`
- **Seed corpus**: `corpora/pq_spending_input_scan/` (16 boundary seeds: empty body, `OP_1`, `OP_1NEGATE`, 75/76/256B pushes, 7,813/7,814B arg cap boundary, 10,000/10,001B body cap boundary, 1,000/1,001 push count boundary, non-minimal/truncated/non-push rejections; grew to 118 corpus entries)
- **Log**: `logs/pq_spending_input_scan.log`
- **Exact replay command** (run from `local-fuzz/common/`):
  ```bash
  ./scripts/run_target.sh cargo +nightly fuzz run --fuzz-dir fuzz pq_spending_input_scan ../corpora/pq_spending_input_scan -- -artifact_prefix=../artifacts/pq_spending_input_scan/ -max_total_time=10 -max_len=16384 -print_final_stats=1
  ```
- **Elapsed / Execs / Coverage**: `11s` | `43,624` runs (`3,965 exec/s`) | `cov: 256`, `ft: 680`, peak RSS `513 MiB`
- **Reachability observation**: `total=43624 scan_ok=8112 scan_err=35512 oversized_arg_rejected_by_eval=615 max_pushes_seen=1000` — hit exact 1,000-push limit, 8,112 canonical round-trips, and 615 oversized-argument (>7,813B) inputs confirmed rejected by `eval_script`.
- **Oracle**: Independent push scanner `common_ref_oracles::refinterp::split_input_script_scan_only` (245,760B input cap, 10,000B body cap, 1..=1,000 minimal pushes), exact `arguments || push(body) == input` round-trip, plus `eval_script` rejection of any argument exceeding `MAX_ARGUMENT_BYTES = 7,813`.
- **Verdict**: **PASS** (0 crashes, 0 disagreements).

### Target 12: `pq_context_framing`
- **Source path**: `common/fuzz/fuzz_targets/pq_context_framing.rs`
- **Pinned revision**: `1e80812d8`
- **Features**: `zakura-transparent/{std,wallet,pczt,transparent-inputs}`, `zpq-sha2-160/{sign,std}` (portable verifier backend)
- **Seed corpus**: `corpora/pq_context_framing/` (7 seeds covering `ctx_len` 0, 19 mainnet context, 254, 255, 256, 299, empty message; grew to 45 corpus entries)
- **Log**: `logs/pq_context_framing.log`
- **Exact replay command** (run from `local-fuzz/common/`):
  ```bash
  ./scripts/run_target.sh cargo +nightly fuzz run --fuzz-dir fuzz pq_context_framing ../corpora/pq_context_framing -- -artifact_prefix=../artifacts/pq_context_framing/ -max_total_time=10 -max_len=1024 -print_final_stats=1
  ```
- **Elapsed / Execs / Coverage**: `11s` | `124` runs (`11 exec/s`; each valid run performs a full Regular Bonsai signature under ASan using a cached 4-key pool) | `cov: 418`, `ft: 718`, peak RSS `55 MiB`
- **Reachability observation**: `total=124 ctx_over_255_rejected=13 ctx_ok_signed_and_verified=110 raw_bonsai_matched=110 cross_ctx_rejected=110 tampered_sig_rejected=110 bad_len_rejected=110` — every single `<=255B` input completed real signing, framed verification, raw `zpq_sha2_160::verify(&pk, &[len]||ctx||msg, &sig)` parity, context-boundary shift rejection, 1-bit tamper rejection, and wrong-length rejection; all 13 `>255B` contexts rejected by both `sign` and `verify`.
- **Oracle**: Raw `zpq_sha2_160::verify` on `[ctx.len() as u8] || ctx || msg`, `>255` length cap, domain-separation shift check, single-bit tamper rejection.
- **Verdict**: **PASS** (0 crashes, 0 disagreements).

### Target 13: `v7_tx_roundtrip`
- **Source path**: `common/fuzz/fuzz_targets/v7_tx_roundtrip.rs`
- **Pinned revision**: `1e80812d8`
- **Features**: `zakura-primitives/{backend-halo2,std,pczt,transparent-inputs,wallet}`, `zakura-transparent/{std,wallet,pczt,transparent-inputs}`, `zakura-zcash-script/{std,signature-validation}`
- **Seed corpus**: `corpora/v7_tx_roundtrip/` (9 initial seeds: `codex/single-key-v7.bin`, `codex/single-key-v7-testnet.bin`, `codex/single-key-v7-regtest.bin` + 6 compact synthetic v7 shapes; grew to 736 corpus entries)
- **Log**: `logs/v7_tx_roundtrip.log`
- **Exact replay command** (run from `local-fuzz/common/`):
  ```bash
  ./scripts/run_target.sh cargo +nightly fuzz run --fuzz-dir fuzz v7_tx_roundtrip ../corpora/v7_tx_roundtrip -- -artifact_prefix=../artifacts/v7_tx_roundtrip/ -max_total_time=20 -max_len=16384 -print_final_stats=1
  ```
- **Elapsed / Execs / Coverage**: `21s` | `81,395` runs (`3,875 exec/s`) | `cov: 3549`, `ft: 6721`, peak RSS `426 MiB`
- **Reachability observation**: `total=81395 read_ok=6045 v7_roundtrip_ok=1619 v7_with_pq=1308 auth_edit_checked=1256 ref_wire_digests_matched=1619 rules_ok=1130 prepared_ok=1256` — 1,619 canonical v7 round-trips (all matched by independent ZIP 248 `ref_v7_wire_digests`), 1,256 auth-edit `txid`-invariance checks, 1,130 passing `check_v7_transaction_rules`, and 1,256 full `prepare_pq_inputs` + deterministic `PreparedPqInputs::verify` calls!
- **Oracle**: Canonical `write(read(b)) == b`, `Envelope::read` `txid` parity, independent from-ZIP `common_ref_oracles::ref_digest::ref_v7_wire_digests` (`txid` & `auth_commitment`), auth-edit preserves `txid` while changing `auth_commitment`, `PreparedPqInputs::verify` determinism.
- **Verdict**: **PASS** (0 crashes, 0 disagreements).

### Target 14: `v7_pq_sighash_diff`
- **Source path**: `common/fuzz/fuzz_targets/v7_pq_sighash_diff.rs` + independent oracle `common/ref-oracles/src/ref_digest.rs`
- **Pinned revision**: `1e80812d8`
- **Features**: `zakura-primitives/{backend-halo2,std,pczt,transparent-inputs,wallet}`, `zakura-transparent/{std,wallet,pczt,transparent-inputs}`; `common-ref-oracles` depends ONLY on `blake2b_simd` (`tool-10`)
- **Seed corpus**: `corpora/v7_pq_sighash_diff/` (9 initial seeds: all 3 `codex/single-key-v7*.bin` signed spends + 4 compact wire v7 txs + 2 structured seeds; grew to 542 corpus entries)
- **Log**: `logs/v7_pq_sighash_diff.log`
- **Exact replay command** (run from `local-fuzz/common/`):
  ```bash
  ./scripts/run_target.sh cargo +nightly fuzz run --fuzz-dir fuzz v7_pq_sighash_diff ../corpora/v7_pq_sighash_diff -- -artifact_prefix=../artifacts/v7_pq_sighash_diff/ -max_total_time=20 -max_len=16384 -print_final_stats=1
  ```
- **Elapsed / Execs / Coverage**: `21s` | `59,991` runs (`2,856 exec/s`) | `cov: 3382`, `ft: 8819`, peak RSS `487 MiB`
- **Reachability observation**: `total=59991 wire_mode_compared=135 structured_mode_compared=13898 sighashes_matched=106893 wire_txid_matched=41829 binding_checks_passed=27796` — 106,893 PQ signature digests and 41,829 full wire `txid`/`auth_digest` pairs cross-checked against independent ZIP 248 `ref_digest` (`e3a35a32` P.2 layout currently implemented on `1e80812d8`; note D-07 S.4b has not yet landed on `main`), plus 27,796 field-binding / auth-invariance checks.
- **Oracle**: Completely independent from-ZIP `common_ref_oracles::ref_digest::{ref_v7_wire_digests, ref_pq_digest}` (zero Common imports), plus per-input index separation, spent-coin commitment sensitivity, and `scriptSig` invariance.
- **Verdict**: **PASS** (0 crashes, 0 disagreements across 106,893 sighashes).

### Target 15: `unified_address_pq`
- **Source path**: `common/fuzz/fuzz_targets/unified_address_pq.rs`
- **Pinned revision**: `1e80812d8`
- **Features**: `zakura-address/{std,test-dependencies}`, `zakura-protocol/{local-consensus}`
- **Seed corpus**: `corpora/unified_address_pq/` (77 initial seeds: all **74 vectors** from `crates/zcash_address/src/kind/unified/pq_ua_lookup_vectors.json` + 3 structured seeds; grew to 270 corpus entries)
- **Log**: `logs/unified_address_pq.log` (20s companion deep-coverage run) + `artifacts/unified_address_pq/*.crash.log` (3 verified strict crash logs)
- **Exact replay commands** (run from `local-fuzz/common/`):
  - Strict defect reproduction (default mode — fails immediately on unfixed `common-7` / `common-10`):
    ```bash
    ./scripts/run_target.sh cargo +nightly fuzz run --fuzz-dir fuzz unified_address_pq ../artifacts/unified_address_pq/repro_common10_uppercase.txt -- -runs=1
    ./scripts/run_target.sh cargo +nightly fuzz run --fuzz-dir fuzz unified_address_pq ../artifacts/unified_address_pq/repro_common10_nonzero_padding.txt -- -runs=1
    ./scripts/run_target.sh cargo +nightly fuzz run --fuzz-dir fuzz unified_address_pq ../artifacts/unified_address_pq/repro_common7_unknown_0x03.bin -- -runs=1
    ```
  - Companion 20s deep-coverage smoke run (defers known `common-7`/`common-10` into counters while strictly enforcing all other invariants):
    ```bash
    FUZZ_DEFER_KNOWN_BUGS=1 ./scripts/run_target.sh cargo +nightly fuzz run --fuzz-dir fuzz unified_address_pq ../corpora/unified_address_pq -- -artifact_prefix=../artifacts/unified_address_pq/ -max_total_time=20 -max_len=4096 -print_final_stats=1
    ```
- **Elapsed / Execs / Coverage (companion 20s pass)**: `21s` | `52,623` runs (`2,505 exec/s`) | `cov: 1755`, `ft: 4647`, peak RSS `285 MiB`
- **Reachability observation**: `total=52623 ua_decoded=18366 ua_with_pq_decoded=18361 lookup_accepted=17187 structured_encoded=13673 try_from_items_ok=7347 known_common7_hits=1012 known_common10_upper_hits=624 known_common10_pad_hits=919` — deep coverage across 18,366 decoded UAs and 17,187 accepted lookups, exposing `common-7` (1,012 hits), `common-10` uppercase (624 hits), and `common-10` non-zero padding (919 hits), with **zero** panics or other invariant failures.
- **Oracle**: ZIP 316 R2 UA companion & `tu`/`zu` HRP rules, `pq_lookup::parse` canonical/length/exclusivity invariants (from `lookup_fuzz.rs`), BIP 350 parity between `pq_lookup::parse` and `Address::decode`, and `try_from_items` → `encode` → `decode` round-trip.
- **Verdict**: **DEFECTS FOUND** (`common-7`, `common-10` reproduced and minimized in strict default mode; 0 panics / 0 additional bugs in 52,623-run companion pass).
- **Minimized artifacts**:
  1. `artifacts/unified_address_pq/repro_common10_uppercase.txt` (91B) — `pq_lookup::parse` accepts `TU1YWEAD...` while `Address::decode` returns `Err(UnknownPrefix("TU"))`.
  2. `artifacts/unified_address_pq/repro_common10_nonzero_padding.txt` (101B) — `Address::decode` accepts `tu1hqlp...pxvtmsk` (non-zero Bech32m padding bits) while `pq_lookup::parse` returns `Err(InvalidPadding)`.
  3. `artifacts/unified_address_pq/repro_common7_unknown_0x03.bin` (37B) — `Address::try_from_items` accepts `Receiver::Unknown { typecode: 0x03 }` alongside `PqTransparent` and encodes an undecodable string (`InvalidEncoding("Invalid address for typecode 3: could not convert slice to array")`).

### Target 16: `ufvk_uivk_decode`
- **Source path**: `common/fuzz/fuzz_targets/ufvk_uivk_decode.rs`
- **Pinned revision**: `1e80812d8`
- **Features**: `zakura-address/{std,test-dependencies}`, `zakura-protocol/{local-consensus}`
- **Seed corpus**: `corpora/ufvk_uivk_decode/` (18 initial seeds: all 11 vectors from `codex/viewing-keys.tsv`, both 1,056B vectors from `codex/viewing-keys-shared-width.tsv`, 2 clean Orchard baselines, 3 structured seeds; grew to 241 corpus entries)
- **Log**: `logs/ufvk_uivk_decode.log` (15s companion deep-coverage run) + `artifacts/ufvk_uivk_decode/*.crash.log` (4 verified strict crash logs)
- **Exact replay commands** (run from `local-fuzz/common/`):
  - Strict defect reproduction (default mode — fails immediately on unfixed `common-5`):
    ```bash
    ./scripts/run_target.sh cargo +nightly fuzz run --fuzz-dir fuzz ufvk_uivk_decode ../artifacts/ufvk_uivk_decode/repro_common5_ufvk_0x04.txt -- -runs=1
    ./scripts/run_target.sh cargo +nightly fuzz run --fuzz-dir fuzz ufvk_uivk_decode ../artifacts/ufvk_uivk_decode/repro_common5_uivk_invalid_len0.txt -- -runs=1
    ./scripts/run_target.sh cargo +nightly fuzz run --fuzz-dir fuzz ufvk_uivk_decode ../artifacts/ufvk_uivk_decode/repro_common5_uivk_sapling_companion.txt -- -runs=1
    ./scripts/run_target.sh cargo +nightly fuzz run --fuzz-dir fuzz ufvk_uivk_decode ../artifacts/ufvk_uivk_decode/repro_common5_uivk_r0_0x04.bin -- -runs=1
    ```
  - Companion 15s deep-coverage smoke run:
    ```bash
    FUZZ_DEFER_KNOWN_BUGS=1 ./scripts/run_target.sh cargo +nightly fuzz run --fuzz-dir fuzz ufvk_uivk_decode ../corpora/ufvk_uivk_decode -- -artifact_prefix=../artifacts/ufvk_uivk_decode/ -max_total_time=15 -max_len=4096 -print_final_stats=1
    ```
- **Elapsed / Execs / Coverage (companion 15s pass)**: `16s` | `57,363` runs (`3,585 exec/s`) | `cov: 1375`, `ft: 2950`, peak RSS `318 MiB`
- **Reachability observation**: `total=57363 ufvk_decoded=8853 uivk_decoded=8368 structured_encoded=31271 known_common5_ufvk_0x04_hits=4719 known_common5_uivk_len_hits=4066 known_common5_uivk_companion_hits=1775 known_common5_uivk_r0_hits=1698` — 8,853 UFVKs and 8,368 UIVKs decoded & round-tripped without any panic; all four `common-5` violation classes hit thousands of times because `origin/main` `1e80812d8` lacks PR #816.
- **Oracle**: UFVK/UIVK decode→encode→decode round-trip + protocol ZIP viewing-key rules (no `0x04` in UFVK; UIVK `0x04` is R2-only, non-empty multiple of 33 bytes, Orchard-only companion).
- **Verdict**: **DEFECTS FOUND** (`common-5` reproduced across all 4 facets in strict default mode; 0 panics / 0 round-trip failures in 57,363-run companion pass).
- **Minimized artifacts**:
  1. `artifacts/ufvk_uivk_decode/repro_common5_ufvk_0x04.txt` (249B) — `Ufvk::decode` accepts `0x04` (33B) as `Fvk::Unknown { typecode: 4 }`.
  2. `artifacts/ufvk_uivk_decode/repro_common5_uivk_invalid_len0.txt` (145B) — `Uivk::decode` accepts 0-byte `0x04` payload as `Ivk::Unknown { typecode: 4 }`.
  3. `artifacts/ufvk_uivk_decode/repro_common5_uivk_sapling_companion.txt` (198B) — `Uivk::decode` accepts `0x04` alongside `Ivk::Sapling`.
  4. `artifacts/ufvk_uivk_decode/repro_common5_uivk_r0_0x04.bin` (5B) — `Uivk::decode` accepts `0x04` inside a Revision 0 (`uivk1...`) UIVK.

### Target 17: `pczt_pq_roles`
- **Source path**: `common/fuzz/fuzz_targets/pczt_pq_roles.rs`
- **Pinned revision**: `1e80812d8`
- **Features**: `zakura-primitives/{backend-halo2,std,pczt,transparent-inputs,wallet}`, `zakura-transparent/{std,wallet,pczt,transparent-inputs}`, `zakura-zcash-script/{std,signature-validation}`
- **Seed corpus**: `corpora/pczt_pq_roles/` (5 initial seeds: 2-in complementary signers + finalize + extract, sig+scriptSig merge, sequence conflict, `common-2` probe, `common-3` probe; grew to 167 corpus entries)
- **Log**: `logs/pczt_pq_roles.log` (20s companion deep-coverage run) + `artifacts/pczt_pq_roles/*.crash.log` (2 verified strict crash logs)
- **Exact replay commands** (run from `local-fuzz/common/`):
  - Strict defect reproduction (default mode — fails immediately on unfixed `common-2` / `common-3`):
    ```bash
    ./scripts/run_target.sh cargo +nightly fuzz run --fuzz-dir fuzz pczt_pq_roles ../artifacts/pczt_pq_roles/repro_common2_unchecked_scriptsig.bin -- -runs=1
    ./scripts/run_target.sh cargo +nightly fuzz run --fuzz-dir fuzz pczt_pq_roles ../artifacts/pczt_pq_roles/repro_common3_duplicate_prevout.bin -- -runs=1
    ```
  - Companion 20s deep-coverage smoke run:
    ```bash
    FUZZ_DEFER_KNOWN_BUGS=1 ./scripts/run_target.sh cargo +nightly fuzz run --fuzz-dir fuzz pczt_pq_roles ../corpora/pczt_pq_roles -- -artifact_prefix=../artifacts/pczt_pq_roles/ -max_total_time=20 -max_len=4096 -print_final_stats=1
    ```
- **Elapsed / Execs / Coverage (companion 20s pass)**: `21s` | `8,607` runs (`409 exec/s`) | `cov: 2373`, `ft: 4590`, peak RSS `391 MiB`
- **Reachability observation**: `total=8607 input_parsed_ok=8240 bundle_parsed_ok=3384 merge_some=2986 merge_none=398 finalized_ok=2592 finalized_err_atomic=394 extracted_roundtripped=2340 known_common2_hits=202 known_common3_hits=266` — 2,986 successful merges and 398 conflict-rejection merges all satisfied idempotence, commutativity, and associativity; 2,592 finalizations and 394 atomic error rollbacks succeeded; 2,340 extracted bundles round-tripped through v7 `Transaction::write`/`read` with identical `txid` to `extract_effects`.
- **Oracle**: Algebraic laws of `Bundle::merge` (idempotence, commutativity on `Some`/`None`, associativity), `finalize_spends` atomicity and idempotence, `extract()` v7 wire round-trip and `extract_effects` `txid` equality, plus strict `Input::parse` `script_sig` scan check (`common-2`) and `Bundle::parse` duplicate-prevout rejection (`common-3`).
- **Verdict**: **DEFECTS FOUND** (`common-2`, `common-3` reproduced and minimized in strict default mode; combine algebraic laws, finalize atomicity, and extract round-trip **PASS** 100% across 8,607 runs).
- **Minimized artifacts**:
  1. `artifacts/pczt_pq_roles/repro_common2_unchecked_scriptsig.bin` (33B) — `pczt::Input::parse` accepts garbage `script_sig = [0x51, 0x52, 0x6a]` (fails `SpendingInput::scan`, does not reveal `body`) when `signature` is `None`.
  2. `artifacts/pczt_pq_roles/repro_common3_duplicate_prevout.bin` (16B) — `pczt::Bundle::parse` accepts duplicate `(prevout_txid, prevout_index)` across PQ inputs.

---

## Defects Exposed & Concrete Suggested Fixes

Every defect exposed by targets 15–17 on pinned `zakura-core/common` `1e80812d8` is documented below with affected file/function, root cause, proposed fix, and consensus impact.

### 1. `common-10` — BIP 350 Divergence Between `Encoding::decode` and `pq_lookup::parse`
- **Exposed by**: Target 15 (`unified_address_pq`), artifacts `repro_common10_uppercase.txt` (91B) and `repro_common10_nonzero_padding.txt` (101B)
- **Affected file & function**: `crates/zcash_address/src/kind/unified.rs`, `Encoding::decode` (lines 1283–1297)
- **Root cause**: `Encoding::decode` looks up `Self::hrp_network(parsed.hrp().as_str())` without lowercasing the HRP (rejecting valid all-uppercase BIP 350 strings such as `TU1...` with `UnknownPrefix("TU")`), and calls `parsed.byte_iter()` without calling `parsed.validate_segwit_padding()` (accepting non-zero trailing Bech32m padding bits, allowing multiple distinct strings to decode to the same address). By contrast, `pq_lookup::parse` (`crates/zcash_address/src/kind/unified/pq_lookup.rs:186-200`) lowercases the HRP and enforces `validate_segwit_padding()`.
- **Proposed fix**: In `Encoding::decode`:
  1. Lowercase `let hrp = parsed.hrp().to_lowercase();` before `Self::hrp_network(&hrp)` (note `CheckedHrpstring::new` already rejects mixed case).
  2. For Revision 2 HRPs (`revision == Revision::R2`, per D-11 / D8; and optionally Revision 0 after measuring deployed strings), call `parsed.validate_segwit_padding().map_err(|_| ParseError::InvalidEncoding(...))?;` before `parsed.byte_iter()`.
  3. Empty `GENERAL_DECODER_DIVERGENCES` in `pq_lookup.rs:257` and remove the divergence-pinning test once fixed.
- **Consensus classification**: **Non-consensus** (address wire/encoding layer; prevents address-string aliasing and RPC/indexer split-brain).

### 2. `common-7` — `Address::try_from_items` Accepts `Receiver::Unknown { typecode: 0x03 }` Beside PQ
- **Exposed by**: Target 15 (`unified_address_pq`), artifact `repro_common7_unknown_0x03.bin` (37B)
- **Affected file & function**: `crates/zcash_address/src/kind/unified.rs`, `Encoding::try_from_items` (lines 1254–1278) and `try_from_items_internal` (lines 1007–1018)
- **Root cause**: `Encoding::try_from_items` only re-parses `DataTypecode::Unknown(PQ_FORMAT_0_TYPECODE)` (`0x04`), leaving `Receiver::Unknown { typecode: 0x03, data }` unparsed. Then `try_from_items_internal` checks `u32::from(dt) != u32::from(DataTypecode::Orchard)`, which treats `Unknown(0x03)` as a valid Orchard companion regardless of payload length. Encoding succeeds and emits a string whose `0x03` item fails `Address::decode` (`InvalidEncoding("Invalid address for typecode 3: could not convert slice to array")`).
- **Proposed fix**: In `Encoding::try_from_items`, re-parse (or reject) any `Uitem::Data(d)` whose `d.typecode()` is `DataTypecode::Unknown(tc)` where `tc` maps to a defined `DataTypecode` (`0x00..=0x04`, via `Typecode::try_from(tc)`) across all container kinds (`Address`, `Ufvk`, `Uivk`). Invariant: every container accepted by `try_from_items` must round-trip cleanly through `encode` and `decode`.
- **Consensus classification**: **Non-consensus** (wallet/address construction layer; prevents emitting permanently undecodable addresses).

### 3. `common-5` — Missing ZIP Viewing-Key Rules for Typecode `0x04` in `Ufvk` and `Uivk`
- **Exposed by**: Target 16 (`ufvk_uivk_decode`), artifacts `repro_common5_ufvk_0x04.txt` (249B), `repro_common5_uivk_invalid_len0.txt` (145B), `repro_common5_uivk_sapling_companion.txt` (198B), `repro_common5_uivk_r0_0x04.bin` (5B)
- **Affected files & functions**:
  - `crates/zcash_address/src/kind/unified/fvk.rs`, `impl Item for Fvk` (`Fvk::parse`, line 72)
  - `crates/zcash_address/src/kind/unified/ivk.rs`, `impl Item for Ivk` (`Ivk::parse`, line 77)
  - `crates/zcash_address/src/kind/unified.rs`, `try_from_items_internal` (lines 938–1018)
- **Root cause**: `origin/main` (`1e80812d8`) does not yet include PR #816; `Fvk::parse` and `Ivk::parse` fall through on `DataTypecode::PqTransparent` (`0x04`) and wrap arbitrary bytes as opaque `Fvk::Unknown { typecode: 4, .. }` / `Ivk::Unknown { typecode: 4, .. }` with zero length, revision, or companion validation. As a result, `Ufvk::decode` accepts `0x04`, and `Uivk::decode` accepts empty/non-`33*N` payloads, forbidden companions (`P2pkh`, `P2sh`, `Sapling`, unknown), and Revision 0 (`uivk1...`) encodings.
- **Proposed fix**: Land PR #816 (typed PQ receiver list in `Ivk`, explicit rejection of `0x04` in `Fvk::parse` and Revision 0 containers, enforcement of non-empty `33 * N` length bounded by D-11's `65,536`-entry / aggregate container cap, and Orchard-only companion check in `try_from_items_internal`).
- **Consensus classification**: **Non-consensus** (wallet viewing-key wire encoding and interoperability layer).

### 4. `common-2` — `pczt::Input::parse` Accepts Unchecked Finalized `script_sig`
- **Exposed by**: Target 17 (`pczt_pq_roles`), artifact `repro_common2_unchecked_scriptsig.bin` (33B)
- **Affected file & function**: `crates/zcash_primitives/src/transaction/pq/pczt/parse.rs`, `Input::parse` (lines 55–88); `crates/zcash_primitives/src/transaction/pq/pczt.rs`, `Input::script_sig_agrees_with_signature` (lines 253–261)
- **Root cause**: `Input::parse` checks only `bytes.len() <= pq::MAX_INPUT_SCRIPT_BYTES` on a present `script_sig`, and `script_sig_agrees_with_signature` returns `true` whenever `signature` is `None`. Garbage or non-canonical `script_sig` bytes (e.g. `[0x51, 0x52, 0x6a]`) are therefore accepted by `Input::parse`, skipped by `Bundle::sign` and `finalize_spends`, and extracted into an invalid transaction that only fails late at node admission.
- **Proposed fix**: In `Input::parse`, when `script_sig` is `Some(bytes)`, validate via `zcash_script::pq::SpendingInput::scan(bytes)` that it is a canonical push-only PQ spending input whose final push equals `body` (returning a new `ParseError::InvalidScriptSig` variant otherwise); additionally have `Bundle::sign` verify any pre-filled signature or `script_sig` against the transaction digest before skipping it (`SignerError::InvalidExistingSignature(index)`).
- **Consensus classification**: **Non-consensus** (PCZT wallet/signer role safety; prevents silent signing stalls and late extraction failures).

### 5. `common-3` — `pczt::Bundle::parse` Accepts Duplicate Outpoints Across PQ Inputs
- **Exposed by**: Target 17 (`pczt_pq_roles`), artifact `repro_common3_duplicate_prevout.bin` (16B)
- **Affected file & function**: `crates/zcash_primitives/src/transaction/pq/pczt/parse.rs`, `Bundle::parse` (lines 19–24)
- **Root cause**: `Bundle::parse` checks `inputs.len() <= 65_536` but never checks that `(input.prevout_txid, input.prevout_index)` pairs are unique across `inputs`. A malicious or buggy Constructor can pass a duplicate prevout to a Signer, wasting precious few-time Bonsai signatures before the node rejects the transaction in `spend_conflicts`.
- **Proposed fix**: In `Bundle::parse`, track seen `(input.prevout_txid, input.prevout_index)` pairs in a `BTreeSet` and return `Err(ParseError::DuplicatePrevout)` on collision (and pair with the consensus-layer check across both `tx_in` and `pq_in` in `check_v7_transaction_rules` per D-06).
- **Consensus classification**: **Non-consensus** in `pczt::Bundle::parse` (prevents wasting few-time Bonsai key budget; the companion rule in `check_v7_transaction_rules` / node validation is **consensus-critical** per D-06).

---

## Verification & Hygiene Checklist

- **Real `cargo +nightly fuzz` (tool-5)**: All 10 targets compiled and executed with libFuzzer + ASan + sancov; full logs saved under `local-fuzz/logs/<target>.log` with `cov:`, `ft:`, exec count, elapsed time, and `[reachability]` observations.
- **Oracle independence (tool-10)**: `grep -rn "zpq_blake2_160\|zpq_sha2_160\|zcash_script\|zcash_primitives\|zcash_transparent\|zcash_address\|zakura" common/ref-oracles/src/` → **0 matches**; `common/ref-oracles/Cargo.toml` has zero product dependencies.
- **No `/tmp` / `tmpfs` (tool-6)**: `CARGO_TARGET_DIR=/tmp/x ./scripts/run_target.sh true` exits non-zero (`64`) before building.
- **No hardcoded machine paths (tool-7)**: `grep -rn "/home/<user>" local-fuzz/common/` → **0 matches** across all Cargo manifests, Rust sources, and shell scripts.
- **No swallowed exit codes (tool-9)**: All scripts use `set -euo pipefail` without piped `|| true`; `capture_defects.sh` asserts non-zero exit codes and exact defect messages on all 9 artifacts.
- **Read-only pinned checkout untouched**: `git -C common.tf-fuzz-pin status --short` → clean at `28a1c5ae5da427c5a674859481df64b29e44b42b`.
