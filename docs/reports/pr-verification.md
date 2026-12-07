# PR Verification Report — First v7 Post-Quantum Transparent Test Campaign

Verified by `pr-verifier` on 2026-12-06 (read-only verification against local branches before push/draft PR creation per board #19). Both PRs remain **draft** (do **not** run `gh pr ready`) because they intentionally include spec-correct tests that fail cleanly on `origin/main` to expose unfixed defects, per board #9 and #10.

## Executive Summary

| Repository | Branch | Base (`origin/main`) | Verified Head | Diff | New Tests (Pass / Spec-Fail) | Lints & Fmt | Mutation Checks | Verdict |
|---|---|---|---|---|---|---|---|---|
| `zakura-core/common` | `evan/tf-common-v7-tests` | `ae5f68ebefe38b8f7381b55741a487f0827295d6` (`#822`, 170 KiB cap) | `1db3cfaa31b441fb41b8ed4398195a99e72ab5a0` | 11 files, `+9,573/-0` (strictly test-only) | **75** (65 pass, 10 spec-fail) | Clippy PASS, Fmt PASS, `--no-default-features` PASS | **3 / 3 killed** | **PASS (keep draft)** |
| `zakura-core/zakura` | `evan/tf-zakura-v7-tests` | `48aa022509413f64d3ec6af908845353e2b25c81` (`#2930`, Common `ae5f68ebe`) | `072d8cf594be85661255a3c481fb0508625d0f2c` | 9 files, `+5,391/-0` (strictly test-only, 0 binaries) | **44** (36 pass, 8 spec-fail; 132/8 across full PQ suites) | Clippy PASS, Fmt PASS | **3 / 3 killed** | **PASS (keep draft)** |

- **PR body files verified**:
  - Common: `/home/evan/src/valar/art/inbox/pq-trans/property-testing/local-fuzz/pr-bodies/common-v7-tests.md`
  - Zakura: `/home/evan/src/valar/art/inbox/pq-trans/property-testing/local-fuzz/pr-bodies/zakura-v7-tests.md`
- **Build environment**: Rust `1.97.0` offline (`CARGO_TARGET_DIR=$HOME/.tmp/target-resource-tf-pr-verify`, `CARGO_PROFILE_DEV_DEBUG=0`, `CARGO_PROFILE_TEST_DEBUG=0`, `CARGO_INCREMENTAL=0`, lock slots `$HOME/.tmp/resource-cargo.{0,1,2}.lock`, `CXXFLAGS="-include cstdint"` for Zakura; zero `/tmp` usage). Note: `/home/evan/.tmp/resource-cargo` failed inside the sandbox because `capped` (`systemd-run --user`) lacks `$XDG_RUNTIME_DIR`/`$DBUS_SESSION_BUS_ADDRESS`, so commands ran inside the sandbox under `flock` on the same machine-wide lock slots + `timeout 2400` + `CARGO_BUILD_JOBS=8` (consistent with #14).

---

## 1. Independent Python Ground Truth Verification

Before verifying either Rust branch, we independently executed the stdlib-only Python calculators under `PYTHONDONTWRITEBYTECODE=1 python3 -I`:

1. **`claude/harness/verify-proto/check_vectors.py`** (inspected all 233 lines; imports only `hashlib`, `json`, `os`, `sys` — zero Common imports):
   - Executed in an isolated scratch copy against `vectors/common_output.json`.
   - Output: `OK: 5 transactions, 6 PQ signature digests, txid and auth digest of each match Common`.
   - `diff -u` against `claude/harness/verify-proto/vectors/pq_vectors.json` exited 0 (byte-for-byte identical).
2. **`codex/single-key-v7{,-testnet,-regtest}.bin`** cross-checked with `check_vectors.py` + **`claude/harness/sig-cleanroom/bonsai_ref.py`** (stdlib only: `hashlib`, `hmac`):
   - Verified `ver=0x80000007`, `vgid=f7ffffff`, `branch=9230e142`, `expiry=100`, `deltas=[(0, 0, 10), (5, 0, -10)]`, `locktime=00000000`, `prevout=[0x07; 32]:0`, `seq=0`, `len=7,969` bytes, `pk=0303...6a1e`, `commitment=e8ef3f88...83d286`, `txid=5f1376dc...3e4b32`, `digest=5edddc6a...9f90b5`.
   - Verified distinct `auth_digest` and `file_sha256` per network matching `codex/spend-digests.json` byte-for-byte.
   - Confirmed 3×3 network domain separation identity matrix using clean-room `bonsai_ref.py`:
     - `main`: `(True, False, False)`
     - `test`: `(False, True, False)`
     - `regtest`: `(False, False, True)`
3. **Cross-check against PR code**: Automated Python check confirmed all 3 empty-list digests, all 5 `pq_vectors.json` transaction/auth/signature digests (Common), and all 3 signed-spend fixture tuples (`txid`, `auth`, `digest`, `commitment`, `public_key`, `file_sha256`) in both Common and Zakura PR diffs match the independent Python ground truth byte-for-byte.

---

## 2. Verification of `zakura-core/common` (`evan/tf-common-v7-tests`)

### 2.1 Diff, Git Structure, and Hygiene
- **Strictly test-only**: `git diff --stat ae5f68ebe..1db3cfaa3` touches 11 files (`+9,573/-0`), zero production files, zero `Cargo.toml`/`Cargo.lock` edits. The single file under `src/` (`crates/zcash_primitives/src/transaction/v7/tests/builder/shielded_pczt.rs`) lives inside `#[cfg(test)] pub(crate) mod tests;` (`crates/zcash_primitives/src/transaction/v7/mod.rs:102-103`).
- **Four logical commits**:
  1. `3e10a3648` — `test(primitives): add v7 PQ codec, digest vectors, wire matrix, and replay tests`
  2. `9f236c656` — `test(script,transparent): add PQ script boundary tests and 256-opcode sweep`
  3. `609bf40ee` — `test(primitives,transparent,address): add v7 rules, fees, sigops, scheme registry, and threshold tests`
  4. `1db3cfaa3` — `test(script,primitives): add independent reference interpreter model test and proptest tx properties`
- **Property tags & inline docs**: Every new test carries `// Properties:` tags (`112` unique `PP-*` IDs confirmed) and explanatory comments on boundaries and intentional failures.
- **Oracle independence (`tool-10`)**: `grep -rnE 'zcash_script|zpq_sha2_160|zcash_transparent|zcash_primitives|zakura_' crates/zcash_script/tests/pq_model/refinterp.rs` returned 0 matches (also enforced in-test by `reference_interpreter_has_no_zcash_script_imports`). `ref_oracle` in `pq_v7_codec_and_vectors.rs` and `ref_pq_digest` in `pq_tx_props.rs` hash raw bytes with BLAKE2b-256 personalizations directly from ZIP 248 / `zcash/zips#1518` without calling Common's digest/sighash code.
- **Hygiene**: Zero `Co-Authored-By`, AI attribution, local paths, audit-effort names, or H1 headings across commit messages, diff, and PR body.
- **Review finding fixed during verification (#22 -> #23)**: Lines 83 and 124 of `common-v7-tests.md` initially overstated `common-7` as accepting malformed `0x00..=0x03` beside PQ, whereas the test's observed failure (and its own inline comment at `pq_address_conformance.rs:575`) rejects `0x00..=0x02` beside PQ via `InvalidPqCompanion` and accepts `0x03`. `@common-pr` corrected lines 83 and 124 accurately; re-verified clean.

### 2.2 Full Test, Clippy, and Formatting Rerun

| Command | Observed Result | Matches PR Body |
|---|---|---|
| `cargo +1.97.0 test --offline -p zakura-zcash-script --test pq_script_boundaries` | **14 passed, 0 failed** (1.92s) | Yes |
| `cargo +1.97.0 test --offline -p zakura-zcash-script --test pq_model` | **10 passed, 0 failed** (2.36s) | Yes |
| `cargo +1.97.0 test --offline -p zakura-transparent --test pq_spend_boundaries` | **7 passed, 0 failed** (3.57s) | Yes |
| `cargo +1.97.0 test --offline -p zakura-transparent --test pq_thresholds_and_constants` | **3 passed, 0 failed** (0.27s) | Yes |
| `cargo +1.97.0 test --offline -p zakura-primitives --test pq_tx_props` | **8 passed, 0 failed** (8.60s) | Yes |
| `cargo +1.97.0 test --offline -p zakura-primitives --features transparent-inputs --lib each_bonsai_input_binds_the_ironwood_output_randomness` | **1 passed, 0 failed** (1.76s) | Yes |
| `cargo +1.97.0 test --offline -p zakura-primitives --features transparent-inputs --test pq_v7_codec_and_vectors` | **8 passed, 1 failed** (0.54s) | Yes |
| `cargo +1.97.0 test --offline -p zakura-primitives --features transparent-inputs --test pq_v7_rules_fees_and_thresholds` | **10 passed, 5 failed** (2.50s) | Yes |
| `cargo +1.97.0 test --offline -p zakura-address --test pq_address_conformance` | **4 passed, 4 failed** (0.57s) | Yes |
| Existing `--lib` suites (`zakura-zcash-script`, `zakura-transparent`, `zakura-address`) | **49/0**, **35/0**, **90/0** | Yes |
| `python3 -I -m unittest discover -s scripts/tests -p 'test_*.py'` | **44 passed, 0 failed** (0.07s) | Yes |
| `clippy --no-deps --all-targets -- -D warnings` (all 4 crates; `-A clippy::collapsible_if` only for 2 untouched lines in `zcash_script`) | **PASS** (exit 0) | Yes |
| `check --all-targets --no-default-features` (all 4 crates; `--features backend-halo2` for `zakura-primitives`) | **PASS** (exit 0) | Yes |
| `rustfmt +1.97.0 --edition 2024 --check` on all 11 touched files | **PASS** (exit 0) | Yes |

### 2.3 Critical-Boundary Mutation Checks (Common)

Executed in temporary detached worktree `/home/evan/src/valar/common.tf-mutcheck` at `1db3cfaa3`, then removed cleanly (`git worktree remove --force`):

| Mutant | Production Change | Killing Tests | Observed Failure | Result |
|---|---|---|---|---|
| **C-M1** | `crates/zcash_script/src/pq.rs` (`>` -> `>=` on `MAX_INPUT_SCRIPT_BYTES = 174_080` at lines 586, 624, 690) | `pq_script_boundaries::limit_max_input_script_bytes_170kib` and `pq_model::input_script_size_boundary` | Both exit 101 on exact 174,080 equality case (`size 174080: InputSize` / `reference Valid, Common Invalid("InputSize")`) | **KILLED** |
| **C-M2** | `crates/zcash_script/src/pq.rs:216-219` (`CheckBudget::new` cap `MAX_INPUT_CHECKS` -> `MAX_INPUT_CHECKS + 1`) | `pq_script_boundaries::check_budget_formula_boundaries_and_max_input_checks` and `pq_model::signature_checks_budget_and_thresholds_agree_with_reference` | Both exit 101 (`left: 21, right: 20` / `21-of-21: reference Invalid(Budget), Common Valid`) | **KILLED** |
| **C-M3** | `crates/zcash_primitives/src/transaction/sighash_v7.rs:36` (`ZTxPqSpentOutHsh` -> `ZTxPqSpentOutHsX`) | `pq_v7_codec_and_vectors::three_network_signed_spends_match_pinned_digests_and_network_domains` and `five_signed_protocol_vectors_match_independent_zip_digests` | Both exit 101 (`signed for Main, checked on Main: left: false, right: true` / `Err(Output(Pq(Script(Interpreter(..., PqNullFail)))))`) | **KILLED** |

### 2.4 Spec-Correct Failures on `ae5f68ebe` & Verified Suggested Fixes (Common, 10 tests)

Every failing test failed cleanly on its spec assertion (zero test bugs, zero compile/clippy/fmt issues):

| Test | IDs | Class | Affected File & Function | Root Cause & Suggested Fix |
|---|---|---|---|---|
| `pq_v7_codec_and_vectors::legacy_sighash_commits_to_spent_pq_coins_s4b` | D-07, `pzip-26` | Consensus-critical | `crates/zcash_primitives/src/transaction/sighash_v7.rs` (`SighashPrefix::new`, `pq_digest`, `V7SignatureHashes::new`) | `SighashPrefix::new` omits `pq_spent_outputs_digest` (`S.4b`). Add shared `S.4b` to `SighashPrefix::new`, drop redundant `P.2`, pass spent PQ outputs into `V7SignatureHashes::new`, and regenerate vectors. |
| `pq_v7_rules_fees_and_thresholds::d06_common_3_duplicate_pq_outpoints_rejected_by_rules_builder_and_pczt` | D-06, `common-3`, `pzip-17` | Consensus-critical (rules) + non-consensus (builder/PCZT) | `v7/rules.rs` (`check_transaction_local_rules`), `builder.rs` (`PqBuilder::add_input`), `pq/pczt/parse.rs` (`Bundle::parse`) | No prevout uniqueness tracking. Reject repeated outpoints via a `BTreeSet<&OutPoint>` across both input lists in `check_transaction_local_rules`, eagerly in `Builder`, and in `pczt::Bundle::parse`. |
| `pq_v7_rules_fees_and_thresholds::d06_common_3_cross_list_duplicate_outpoint_rejected_by_rules` | D-06, `common-3`, `pzip-17` | Consensus-critical | `crates/zcash_primitives/src/transaction/v7/rules.rs` (`check_transaction_local_rules`) | Legacy `tx_in` and PQ `pq_in` checked separately. Deduplicate across `transparent_inputs.iter().chain(pq_inputs.iter())` and return `TransactionRuleError::DuplicatePrevout`. |
| `pq_v7_rules_fees_and_thresholds::common_14_null_prevout_rejected_at_builder_add_input` | `common-14` | Non-consensus | `crates/zcash_primitives/src/transaction/builder.rs` (`PqBuilder::add_input`) | `OutPoint::NULL` accepted until `build()`. Reject `utxo == OutPoint::NULL` immediately in `PqBuilder::add_input`. |
| `pq_v7_rules_fees_and_thresholds::d06_common_8_pq_input_count_cap_65536_accepts_and_65537_rejects` | D-06, `common-8`, `pzip-6` | Consensus-critical | `v7/transparent.rs` (`Effects::read`), `v7/pq.rs` (`Effects::read`), `v7/rules.rs` (`check_transaction_local_rules`) | Unbounded input lists decoded while sighash indices are `u16`. Enforce `inputs.len() <= 65_536` for both `tx_in` and `pq_in` at decode and in `check_transaction_local_rules`. |
| `pq_v7_rules_fees_and_thresholds::d06_pzip_18_combined_transparent_output_total_above_max_money_rejected` | D-06, `pzip-18` | Consensus-critical | `crates/zcash_primitives/src/transaction/v7/rules.rs` (`check_transaction_local_rules`) | `output_total: i128` is unbounded against `MAX_MONEY`. Return `TransactionRuleError::TransparentOutputTotalTooLarge` when `output_total > i128::from(MAX_MONEY)`. |
| `pq_address_conformance::common_5_viewing_key_pq_rules_and_fixtures` | D-11, `common-5`, `pzip-13` | Non-consensus | `crates/zcash_address/src/kind/unified.rs` (`Ivk::parse`, `Fvk::parse`, `try_from_items_internal`) | Viewing keys treat `0x04` as opaque `Unknown` (10 departures observed). Land `#816` typed `33*N` (`N >= 1`, capped per D-11) PQ list in `Uivk` with Orchard-only companions and reject `0x04` in `Ufvk`. |
| `pq_address_conformance::common_6_uivk_container_exceeding_bech32m_code_length_rejected_at_construction` | D-11, `common-6` | Non-consensus | `crates/zcash_address/src/kind/unified.rs` (`Encoding::try_from_items`, `try_from_items_internal`) | Raw byte limit checked against F4Jumble (`4,194,368` B) instead of Bech32m 5-bit characters (`CODE_LENGTH = 4,194,368` chars). Enforce Bech32m character ceiling and D-11 65,536-entry cap in `try_from_items_internal`. |
| `pq_address_conformance::common_7_unknown_receiver_with_known_typecode_rejected_at_construction` | `common-7` | Non-consensus | `crates/zcash_address/src/kind/unified.rs` (`Encoding::try_from_items`) | Only `Unknown(0x04)` is re-parsed; `Unknown { typecode: 0x03, data: [1; 5] }` bypasses length checks beside PQ. Re-parse every `Unknown` item with defined typecode `0x00..=0x04` via `Self::Item::parse` across all containers. |
| `pq_address_conformance::common_10_general_decoder_conforms_to_bip350_on_r2_pq_addresses` | D-11, `common-10` | Non-consensus | `crates/zcash_address/src/kind/unified.rs` (`Encoding::decode`) | Diverges on 4 of 74 vectors (rejects 3 all-uppercase R2 addresses; accepts `nonzero_padding_bits`). Lowercase R2 HRPs (accepting all-uppercase, rejecting mixed case) and reject non-zero / `>= 5`-bit padding, then empty `GENERAL_DECODER_DIVERGENCES`. |

---

## 3. Verification of `zakura-core/zakura` (`evan/tf-zakura-v7-tests`)

### 3.1 Diff, Git Structure, and Hygiene
- **Strictly test-only**: `git diff --stat 48aa022509..072d8cf594` touches 9 files (`+5,391/-0`), zero production edits, zero `Cargo.toml`/`Cargo.lock` edits, zero `zakura-sim/src/seed/` edits, zero committed binary fixtures (confirmed via `git diff --numstat`). Every one of the 9 files sits behind `#[cfg(test)] mod tests;`.
- **Four logical commits**:
  1. `e98bc72601` — `test(v7): add signed-spend admission, differential, ZIP 317 and PQ script conformance tests`
  2. `1ca41e5dc7` — `test(consensus): add PQ activation boundary, fork reorg, devnet and mempool reset tests`
  3. `3fbee2c0da` — `test(consensus,state,mempool): add block sigop totals, coinbase matrix and spend limit tests`
  4. `072d8cf594` — `test(mempool,state): add PQ relay policy boundaries and stateful PQ index model tests`
- **Property tags & inline docs**: Confirmed 44 new `#[test]`/`#[tokio::test]` functions with 45 `/// Properties:` tags, clear inline boundary/verdict comments, and explicit consensus vs relay policy separation in both tests and PR body.
- **Oracle independence (`tool-10`)**: `independent_zip_pq_sighash` in `crates/zakura-chain/src/transaction/v7/tests/pq.rs` computes the ZIP 248 PQ sighash directly via BLAKE2b-256 without invoking Zakura's `v7_pq_input_sighash` or Common's `sighash_v7`. Signed single-key spends reconstruct all 3 network fixtures in code and match the independent Python oracle constants (`txid`, `auth_digest`, `sighash`, `SHA-256(wire)`). `zakura-state` property tests compare against both an independent `PqIndexModel` and a fresh RocksDB synced to the surviving chain.
- **Hygiene**: Zero `Co-Authored-By`, AI attribution, local paths, audit-effort names, or H1 headings across commit messages, diff, and PR body.
- **Review finding fixed during verification (#28 -> #29)**: Line 15 of `zakura-v7-tests.md` had a typo `seed = [3; 32]` instead of `seed = [3; 60]` (Bonsai `SEED_BYTES = 60`, matching `transaction/tests/pq.rs:1204`). `@zakura-pr` fixed line 15 to `seed = [3; 60]`; re-verified clean.

### 3.2 Full Test, Clippy, and Formatting Rerun

| Command | Observed Result | Matches PR Body |
|---|---|---|
| `cargo +1.97.0 fmt --check -p zakura-chain -p zakura-script -p zakura-consensus -p zakura-mempool -p zakura-state` | **PASS** (exit 0) | Yes |
| `CXXFLAGS="-include cstdint" cargo +1.97.0 clippy --offline -p zakura-chain -p zakura-script -p zakura-consensus -p zakura-mempool -p zakura-state --tests -- -D warnings` | **PASS** (exit 0, 0 warnings) | Yes |
| `cargo +1.97.0 test --offline -p zakura-chain --lib -- transaction::v7::tests::pq transaction::unmined::zip317::tests` | **38 passed, 1 failed** (0.04s) | Yes |
| `cargo +1.97.0 test --offline -p zakura-script --lib -- tests::pq_conformance` | **4 passed, 0 failed** (2.62s) | Yes |
| `cargo +1.97.0 test --offline -p zakura-consensus --lib -- transaction::tests::pq block::tests::v7_coinbase bonsai_block_totals_include_the_last_transaction_at_the_limit` | **55 passed, 4 failed** (1.95s) | Yes |
| `cargo +1.97.0 test --offline -p zakura-mempool --lib -- storage::tests::standardness` | **18 passed, 0 failed** (0.07s) | Yes |
| `cargo +1.97.0 test --offline -p zakura-state --lib -- non_finalized_state::tests::pq_coins finalized_state::tests::pq_key_index` | **17 passed, 3 failed** (13.88s) | Yes |
| **Total across 5 PQ suites** | **132 passed, 8 failed** (44 new tests: 36 pass, 8 spec-fail) | Yes |

### 3.3 Critical-Boundary Mutation Checks (Zakura)

Executed in temporary detached worktree `/home/evan/src/valar/zakura.tf-mutcheck` at `072d8cf594`, then removed cleanly (`git worktree remove --force`):

| Mutant | Production Change | Killing Tests | Observed Failure | Result |
|---|---|---|---|---|
| **Z-M1** | `crates/zakura-script/src/lib.rs:355` (omit PQ term in `CachedFfiTransaction::p2sh_sigops()`, per `plans/node.md` N-T4) | `block_proposal_sigop_limit_counts_real_pq_inputs_at_19999_20000_and_20001` and `bonsai_block_response_charges_legacy_and_pq_operations` | Both exit 101 (`19,998 legacy + 3 PQ = 20,001 sigops must reject: Ok(block::Hash(...))` / `left: 0, right: 2`) | **KILLED** |
| **Z-M2** | `crates/zakura-script/src/lib.rs:39` (`pq_active`: `height >= activation` -> `height > activation`) | `block_proposal_pq_activation_boundaries_and_devnet_at_height_1` | Exit 101 at exact activation height (`PQ block must pass at height Height(2): Err("...not active at the height of the block")`) | **KILLED** |
| **Z-M3** | `crates/zakura-state/src/service/check/utxo.rs:82` (disable `utxo.utxo.is_pq() != pq_input` guard, per `plans/node.md` N-T10) | `pq_and_cross_kind_double_spends_are_rejected_in_block_and_across_blocks` | Exit 101 (`assertion failed: matches!(contextual(cross_kind_same_block, ...), Err(ValidateContextError::TransparentSpendKindMismatch ...))`) | **KILLED** |

### 3.4 Spec-Correct Failures on `48aa022509` & Verified Suggested Fixes (Zakura, 8 tests)

Every failing test failed cleanly for its documented node defect (verified including `--nocapture` run for `N-B4` confirming exact panic location):

| Test | ID | Class | Affected File & Function | Root Cause & Suggested Fix |
|---|---|---|---|---|
| `utxo_arbitrary_samples_pq_coins` | `N-I5` | Non-consensus | `crates/zakura-chain/src/transparent/utxo.rs:38` (`struct Utxo`) | `#[proptest(value = "None")]` hardcodes `pq_lock = None` (0/256 PQ samples). Replace with a strategy emitting both legacy and valid `Utxo::new_pq(...)` coins. |
| `pq_activates_automatically_at_nu8_height_without_separate_pq_setting` | `N-I1` (`N-D1`) | Consensus-critical (once public networks activate NU8) | `crates/zakura-chain/src/parameters/network/testnet.rs` (`Parameters::pq_activation_height`), `crates/zakura-script/src/lib.rs:36-40` (`pq_active`) | Separate Regtest-only knob defaults to `None` and ignores NU8 schedule. Wire `pq_active` / `pq_activation_height()` to `NetworkUpgrade::Nu8.activation_height(network)`. |
| `mempool_response_sigops_matches_block_sigops_for_pq_spend` | `N-B8` | Non-consensus | `crates/zakura-consensus/src/transaction.rs:443-448` (`Response::sigops`) | `Response::Mempool` returns only `legacy_sigop_count` (`1` vs `2`). Return `legacy_sigop_count.saturating_add(p2sh_sigop_count)` and update doc comment. |
| `mempool_preverify_sigop_gate_counts_pq_checks_before_script_verification` | `N-B3` | Non-consensus | `crates/zakura-consensus/src/transaction/check.rs:890-916`, `transaction.rs:664-665` | Pre-verify 4,000-sigop gate omits PQ checks; 4,010-sigop tx runs Bonsai verification and returns `Script(Pq(...))`. Sum `legacy + p2sh + pq <= MAX_STANDARD_TX_SIGOPS` before script verification, returning `NonStandardSigops { sigops }`. |
| `mempool_consensus_invalid_pq_input_reports_script_error_not_non_standard` | `N-B5` | Non-consensus | `crates/zakura-script/src/standard.rs:205-222` (`are_pq_inputs_standard`), `transaction/check.rs:908-916` | `are_pq_inputs_standard` folds consensus `authenticate_spend` errors into `false` -> `NonStandardInputs`. Propagate `authenticate_spend` errors as `TransactionError::Script(Error::Pq(...))` and reserve `NonStandardInputs` for policy caps (`15` checks / `127,243` B). |
| `zero_value_pq_output_survives_finalized_rollback_and_spends_cleanly` | `N-B1` | Non-consensus (DB corruption / panic) | `crates/zakura-state/src/service/finalized_state/zakura_db/rollback.rs:1079` (`write_pq_key_balances`), `pq_index.rs:422` | Deletes `BALANCE_BY_PQ_KEY` when `balance == 0 && received == 0`, even with surviving 0-zat coin. Delete only when `balance.address_location().height() > target_height` (tracked in `zakura#2927`). |
| `zero_value_legacy_address_output_survives_finalized_rollback_and_spends_cleanly` | `N-B2` | Non-consensus (DB corruption / panic) | `crates/zakura-state/src/service/finalized_state/zakura_db/rollback.rs:1049` (`write_address_balances`) | Identical `balance == 0 && received == 0` deletion bug for legacy addresses. Apply `balance.address_location().height() > target_height` in `write_address_balances` (`zakura#2927`). |
| `non_finalized_pq_received_total_saturates_above_u64_max` | `N-B4` | Non-consensus (panic / wrap) | `crates/zakura-state/src/service/non_finalized_state/chain/index.rs:236` (`AddressBlockTransfers::receive`), `chain.rs:2299` (`sum_balance_changes`) | Unchecked `u64` addition panics at `index.rs:236:9` (`attempt to add with overflow`) in debug/test and wraps in release. Replace both sites with `saturating_add`. |

---

## 4. Push & Draft PR Commands (Ready for Coordinator / User)

Both local branches are clean, unsigned locally (`commit.gpgsign=false` per #19), and verified ready to sign (if desired), push, and open as **draft** PRs (do **not** mark ready via `gh pr ready` until companion fixes land):

```sh
# 1. zakura-core/common (draft PR)
git -C /home/evan/src/valar/common.tf-tests push -u origin HEAD:evan/tf-common-v7-tests
gh pr create --draft -R zakura-core/common --base main --head evan/tf-common-v7-tests \
  --title "test(pq): add v7 codec, script boundary, rule, and differential model tests" \
  --label pq-transparent \
  --body-file /home/evan/src/valar/art/inbox/pq-trans/property-testing/local-fuzz/pr-bodies/common-v7-tests.md

# 2. zakura-core/zakura (draft PR)
git -C /home/evan/src/valar/zakura.tf-tests push -u origin HEAD:evan/tf-zakura-v7-tests
gh pr create --draft -R zakura-core/zakura --base main --head evan/tf-zakura-v7-tests \
  --title "test(pq): add v7 signed-spend, activation, sigop, relay, and stateful index tests" \
  --label pq-transparent --label nu8 --label consensus-not-critical \
  --body-file /home/evan/src/valar/art/inbox/pq-trans/property-testing/local-fuzz/pr-bodies/zakura-v7-tests.md
```
