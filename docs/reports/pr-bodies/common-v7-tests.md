This strictly test-only draft PR adds 75 post-quantum transparent v7 conformance, boundary, differential-model, and property tests across `zakura-primitives`, `zakura-zcash-script`, `zakura-transparent`, and `zakura-address` in four logical commits, without modifying production code, `Cargo.toml`, or `Cargo.lock`. All tests encode specification requirements from `zcash/zips#1518`, `valargroup/zips#25`, `ZIP 219`, `ZIP 244`, `ZIP 248`, `ZIP 316`, and `ZIP 317`: 65 tests pass on `main` (`ae5f68ebe`) and 10 spec-correct tests fail cleanly to document unfixed issues with concrete suggested fixes. Because `#822` (`ae5f68ebe`) tightened `MAX_INPUT_SCRIPT_BYTES` from the earlier 245,760-byte (240 KiB) value (`#815`, Decision D-05) to 174,080 bytes (170 KiB) matching `zcash/zips#1518` at `5e23a411`, the input-script boundary tests, reference interpreter, and compile-time constant assertions in this PR enforce 174,080 bytes.

## Independent verification of signed v7 spends

Before adding tests to this repository, an independent Python ZIP 248 / `zcash/zips#1518` digest calculator (importing only Python standard-library modules `hashlib`, `json`, `os`, and `sys`, with zero imports from Common) and a clean-room Python Bonsai verifier (`valargroup/zips#25`) checked all five protocol vector transactions and three signed single-key v7 spend binaries across mainnet, testnet, and regtest against Common. Both independent implementations and Common agreed on every digest and verification outcome.

### Transaction context and spent coin

| Field | Value |
|---|---|
| Transaction version / version group ID | `0x80000007` / `0xfffffff7` |
| Consensus branch ID | `0x42e13092` (NU8) |
| Lock time / expiry height | `0` / `100` |
| Value pool deltas | `[(0, 0, +10), (5, 0, -10)]` (transparent `+10`, fee `-10`) |
| Legacy inputs / outputs | `0` inputs; `1` output (`value = 90`, `script_pubkey = 0x51`) |
| PQ inputs / outputs | `1` input (`prevout = 07..07:0`, `sequence = 0`); `0` outputs |
| Spent PQ coin | `value = 100`, `format = 0`, `scheme = 1` (Bonsai) |
| Spent public key (`KeyMode::Regular`, seed `[3; 60]`) | `0303030303030303030303030303030303030303b37e1fd7722ed227ae13fc82f1c0d74746416a1e` |
| Spent script-body commitment (`SHA256`) | `e8ef3f88459f159017211b181e1e4a7e135ca174cd5e06e29eb54de86083d286` |

### Digest agreement and 3x3 cross-network domain separation

All three signed transactions share one transaction ID and one PQ signature digest, while producing distinct authorizing commitments and verifying strictly on their target network (3x3 identity matrix in both the clean-room Python verifier and Common):

| Network | `txid` | PQ `digest` | `auth_digest` | `file_sha256` | Verifies on (Main, Test, Regtest) |
|---|---|---|---|---|---|
| Main | `5f1376dc451a0b0102e0ca1d6603d006ab716513b0dc2cfc19f12b78043e4b32` | `5edddc6a851deac7d84e56eae6329800ce248f4371616923f612c050c89f90b5` | `21317c1af1a88ff19cc1e44f12c41b6fb3b9985913404b102143b29030b7cb0e` | `efbb6664427d00c07913a264b67aa2f3ca290a4a30859a012bc97b8c35e2a77d` | `(true, false, false)` |
| Test | `5f1376dc451a0b0102e0ca1d6603d006ab716513b0dc2cfc19f12b78043e4b32` | `5edddc6a851deac7d84e56eae6329800ce248f4371616923f612c050c89f90b5` | `fb6a9aa01c9baa73cbb35021df9278cb464cf825112ed15d9f57154afd8fb5b3` | `f6f0638ac5ac9aa7a3af5cf4374f785b98ed8190e76821456cb7f224344e530d` | `(false, true, false)` |
| Regtest | `5f1376dc451a0b0102e0ca1d6603d006ab716513b0dc2cfc19f12b78043e4b32` | `5edddc6a851deac7d84e56eae6329800ce248f4371616923f612c050c89f90b5` | `3db901b61398a383cdc0652517dae2ea8d9d6e301d1f18b55833ee1aaab54d41` | `2c0409f3323f2377ea6f7a42ad1e7623ea0f14e686a5e1dfb41464bd3a224c0a` | `(false, false, true)` |

## Independent sources of expected results

Each test suite checks Common against an oracle derived from the specifications rather than from Common's own helpers:

- **Python ZIP 248 digest calculator and clean-room Bonsai verifier**: Independently verified the five protocol vector transactions (6 PQ digests) and three signed spend binaries from raw bytes using only Python standard-library primitives.
- **Standalone wire-to-digest oracle (`ref_oracle`)**: Implemented directly from `ZIP 244`, `ZIP 248`, and `zcash/zips#1518` inside `crates/zcash_primitives/tests/pq_v7_codec_and_vectors.rs`, hashing raw wire bytes with BLAKE2b-256 personalizations without calling `zcash_primitives::transaction::sighash_v7`.
- **Standalone PQ script reference interpreter (`refinterp`)**: Implemented in `crates/zcash_script/tests/pq_model/refinterp.rs` directly from `zcash/zips#1518` with zero imports from `zcash_script`, enforced by both `reference_interpreter_has_no_zcash_script_imports` and static source inspection.
- **Independent raw ZIP 316 F4Jumble + Bech32m encoder**: Implemented inside `crates/zcash_address/tests/pq_address_conformance.rs` to construct Revision 0 and Revision 2 addresses and viewing keys (including malformed TLV payloads, duplicate/unordered typecodes, and non-minimal `CompactSize` encodings) without calling `zcash_address`'s serializer.
- **Closed-form fee, sigop-budget, and BIP 65 oracles**: Implemented directly from `ZIP 317`, `zcash/zips#1518`, and `BIP 65` in `crates/zcash_primitives/tests/pq_v7_rules_fees_and_thresholds.rs` and `crates/zcash_primitives/tests/pq_tx_props.rs`.

## Scope, property IDs, and shipping paths

This PR covers **112 unique protocol properties** (`PP-1` through `PP-147`) from the pre-deployment audit across four commits:

1. **Commit 1 — `test(primitives): add v7 PQ codec, digest vectors, wire matrix, and replay tests`**
   - Files: `crates/zcash_primitives/tests/pq_v7_codec_and_vectors.rs` (9 tests), `crates/zcash_primitives/src/transaction/v7/tests/builder/shielded_pczt.rs` (+1 test).
   - Property IDs: `PP-2`, `PP-4`, `PP-5`, `PP-6`, `PP-7`, `PP-9`, `PP-10`, `PP-11`, `PP-13`, `PP-14`, `PP-15`, `PP-17`, `PP-18`, `PP-29`, `PP-30`, `PP-31`, `PP-32`, `PP-33`, `PP-34`, `PP-35`, `PP-38`, `PP-39`, `PP-83`, `PP-84`, `PP-87`, `PP-88`, `PP-89`, `PP-97`, `PP-99`, `PP-100`, `PP-134`, `PP-135`, `PP-136`, `PP-137`, `PP-138`, `PP-139`, `PP-140`, `PP-141`, `PP-142`, `PP-143`, `PP-144`, `PP-145`.
   - Coverage: empty-list digest constants, 5 signed protocol vectors (including mixed legacy/PQ, multi-input, and PQ coinbase), 3-network signed spends, 69-case wire matrix, codec canonicity and sighash-info/coinbase rules, single-field mutation isolation, replay protection across branch ID / expiry / network / input index / commitment, distinct signing contexts across all `3 x 65,536` `(network, pq_input_index)` tuples, PCZT Ironwood output randomness binding across Bonsai inputs, and the shared `S.4b` legacy-sighash commitment check (Decision D-07).
   - Shipping paths: `zcash_primitives::transaction::{Transaction, TransactionData, v7, sighash_v7, pq}`, `zcash_transparent::pq::verify`.

2. **Commit 2 — `test(script,transparent): add PQ script boundary tests and 256-opcode sweep`**
   - Files: `crates/zcash_script/tests/pq_script_boundaries.rs` (14 tests), `crates/zcash_transparent/tests/pq_spend_boundaries.rs` (7 tests).
   - Property IDs: `PP-1`, `PP-2`, `PP-7`, `PP-28`, `PP-36`, `PP-38`, `PP-39`, `PP-41`, `PP-42`, `PP-43`, `PP-44`, `PP-45`, `PP-47`, `PP-48`, `PP-50`, `PP-51`, `PP-52`, `PP-53`, `PP-54`, `PP-55`, `PP-56`, `PP-57`, `PP-58`, `PP-59`, `PP-60`, `PP-61`, `PP-62`, `PP-63`, `PP-64`, `PP-65`, `PP-66`, `PP-67`, `PP-68`, `PP-69`, `PP-70`, `PP-71`, `PP-72`, `PP-73`, `PP-74`, `PP-75`, `PP-76`, `PP-77`, `PP-78`, `PP-79`, `PP-80`, `PP-90`, `PP-91`, `PP-93`, `PP-100`, `PP-138`, `PP-142`, `PP-144`, `PP-145`.
   - Coverage: 174,080-byte (`170 KiB`) input-script boundary (`#822`), 7,812/7,813/7,814-byte argument and 9,999/10,000/10,001-byte body boundaries, 1,048,575/1,048,576/1,048,577-byte combined stack+altstack boundaries, push counts and 201-op limits, `CheckBudget` formula and 20-of-200 vs 21-check / 201-candidate bounds, `OP_CHECKPQSIGADD` and `OP_CHECKLOCKTIMEVERIFY` 5-byte signed endpoints, exhaustive 256-opcode executed and skipped sweep, 40-byte Bonsai key containing legacy opcode bytes (`FOOT-008`), single-key script non-malleability, and legacy `eval` regression bound.
   - Shipping paths: `zcash_script::pq::{eval_input_script, eval_script, parse_input_script, sig_op_count, CheckBudget}`, `zcash_transparent::pq::verify`.

3. **Commit 3 — `test(primitives,transparent,address): add v7 rules, fees, sigops, scheme registry, and threshold tests`**
   - Files: `crates/zcash_primitives/tests/pq_v7_rules_fees_and_thresholds.rs` (15 tests), `crates/zcash_transparent/tests/pq_thresholds_and_constants.rs` (3 tests), `crates/zcash_address/tests/pq_address_conformance.rs` (8 tests).
   - Property IDs: `PP-1`, `PP-3`, `PP-4`, `PP-5`, `PP-6`, `PP-9`, `PP-10`, `PP-11`, `PP-12`, `PP-15`, `PP-22`, `PP-23`, `PP-24`, `PP-25`, `PP-31`, `PP-32`, `PP-37`, `PP-38`, `PP-39`, `PP-46`, `PP-83`, `PP-84`, `PP-87`, `PP-90`, `PP-91`, `PP-94`, `PP-95`, `PP-96`, `PP-97`, `PP-99`, `PP-100`, `PP-102`, `PP-103`, `PP-104`, `PP-105`, `PP-106`, `PP-107`, `PP-108`, `PP-109`, `PP-111`, `PP-112`, `PP-116`, `PP-119`, `PP-137`, `PP-139`, `PP-140`, `PP-146`.
   - Coverage: presence matrix, null prevout rules, transparent delta lower bound and 64-bit non-wrapping sums, exhaustive 65,536 `(format, scheme)` scheme-registry pairs and `u64` value endpoints, ZIP 317 fee worked examples / monotonicity / wire parity / builder fee parity, sigop count table, 64-subset `k`-of-`n` Bonsai threshold evaluation and same-txid threshold authorization round-trips, ZIP literal constant assertions (`const _: () = assert!`), `PreparedPqInputs: Send + Sync + Clone` parallel verification, 74 `pq_lookup` address vectors, 256-scheme address validation and proptest round-trip/corruption checks, plus the spec-correct tests for unfixed D-06 / `common-3` / `common-5` / `common-6` / `common-7` / `common-8` / `common-10` / `common-14` / `pzip-18` issues.
   - Shipping paths: `zcash_primitives::transaction::{v7::rules, fees::zip317, builder, pq::pczt}`, `zcash_transparent::pq::{PqParams, PqScheme, single_key, verify}`, `zcash_address::unified::{Address, Uivk, Ufvk, pq_lookup}`.

4. **Commit 4 — `test(script,primitives): add independent reference interpreter model test and proptest tx properties`**
   - Files: `crates/zcash_script/tests/pq_model.rs` (10 tests), `crates/zcash_script/tests/pq_model/refinterp.rs`, `crates/zcash_script/tests/pq_model/script_gen.rs`, `crates/zcash_primitives/tests/pq_tx_props.rs` (8 tests).
   - Property IDs: `PP-1`, `PP-2`, `PP-3`, `PP-7`, `PP-8`, `PP-9`, `PP-13`, `PP-14`, `PP-17`, `PP-18`, `PP-23`, `PP-28`, `PP-29`, `PP-30`, `PP-31`, `PP-32`, `PP-33`, `PP-34`, `PP-35`, `PP-36`, `PP-38`, `PP-39`, `PP-41`, `PP-42`, `PP-43`, `PP-44`, `PP-45`, `PP-46`, `PP-47`, `PP-48`, `PP-50`, `PP-51`, `PP-52`, `PP-53`, `PP-54`, `PP-55`, `PP-56`, `PP-57`, `PP-58`, `PP-59`, `PP-60`, `PP-61`, `PP-62`, `PP-63`, `PP-64`, `PP-65`, `PP-66`, `PP-67`, `PP-68`, `PP-69`, `PP-70`, `PP-71`, `PP-72`, `PP-73`, `PP-74`, `PP-75`, `PP-76`, `PP-77`, `PP-78`, `PP-79`, `PP-88`, `PP-89`, `PP-90`, `PP-93`, `PP-94`, `PP-95`, `PP-100`, `PP-134`, `PP-135`, `PP-136`, `PP-137`, `PP-138`, `PP-139`, `PP-140`, `PP-141`, `PP-142`, `PP-145`, `PP-146`, `PP-147`.
   - Coverage: differential agreement between `zcash_script::pq` and `refinterp` across boundary cases, every opcode on representative stacks, structured generated programs, mutated programs, and unstructured random bodies; fast `proptest` generated v7 transaction round-trips, fee/sigop parity, effecting-field mutation invalidation, spent-coin value-shift invalidation, authorizing-field txid invariance, wire bit-flips, cross-input/tx/body replay checks, input-script malleability, and BIP 65 CLTV parity.
   - Shipping paths: `zcash_script::pq`, `zcash_primitives::transaction::{Transaction, v7, sighash_v7, fees::zip317}`, `zcash_transparent::pq::verify`.

## Spec-correct tests exposing unfixed issues on main

Ten spec-correct tests fail on `ae5f68ebe` because the underlying production fixes have not yet landed. Each failing test records its expected behavior, observed behavior, shipping path, and suggested fix inline and below.

| Test | IDs | Class | Summary on `ae5f68ebe` |
|---|---|---|---|
| `pq_v7_codec_and_vectors::legacy_sighash_commits_to_spent_pq_coins_s4b` | D-07, `pzip-26`, `PP-34`, `PP-35`, `PP-136` | Consensus-critical | Legacy v7 sighash omits `pq_spent_outputs_digest` (`S.4b`). |
| `pq_v7_rules_fees_and_thresholds::d06_common_3_duplicate_pq_outpoints_rejected_by_rules_builder_and_pczt` | D-06, `common-3`, `pzip-17`, `PP-22` | Consensus-critical + non-consensus | Duplicate PQ prevout accepted by rules, builder, and PCZT parser. |
| `pq_v7_rules_fees_and_thresholds::d06_common_3_cross_list_duplicate_outpoint_rejected_by_rules` | D-06, `common-3`, `pzip-17`, `PP-22` | Consensus-critical | Same prevout in `tx_in` and `pq_in` accepted by rules. |
| `pq_v7_rules_fees_and_thresholds::common_14_null_prevout_rejected_at_builder_add_input` | `common-14`, `PP-12` | Non-consensus | Builder accepts `OutPoint::NULL` and defers rejection until `build()`. |
| `pq_v7_rules_fees_and_thresholds::d06_common_8_pq_input_count_cap_65536_accepts_and_65537_rejects` | D-06, `common-8`, `pzip-6`, `PP-37`, `PP-139` | Consensus-critical | 65,537 PQ inputs decode and pass local rules. |
| `pq_v7_rules_fees_and_thresholds::d06_pzip_18_combined_transparent_output_total_above_max_money_rejected` | D-06, `pzip-18`, `PP-25` | Consensus-critical | Combined `tx_out + pq_out` values above `MAX_MONEY` pass local rules. |
| `pq_address_conformance::common_5_viewing_key_pq_rules_and_fixtures` | D-11, `common-5`, `pzip-13`, `PP-109`, `PP-111`, `PP-112` | Non-consensus | Viewing keys treat `0x04` as opaque `Unknown` (10 departures; addressed in `#816`). |
| `pq_address_conformance::common_6_uivk_container_exceeding_bech32m_code_length_rejected_at_construction` | D-11, `common-6`, `PP-109`, `PP-111` | Non-consensus | 80,000-entry UIVK passes `try_from_items` and panics in `encode()`. |
| `pq_address_conformance::common_7_unknown_receiver_with_known_typecode_rejected_at_construction` | `common-7`, `PP-105` | Non-consensus | `Receiver::Unknown { typecode: 0x03, data: [1; 5] }` beside a PQ receiver passes `try_from_items` (`0x00..=0x02` fail beside PQ via `InvalidPqCompanion`, unvalidated on non-PQ containers). |
| `pq_address_conformance::common_10_general_decoder_conforms_to_bip350_on_r2_pq_addresses` | D-11, `common-10`, `PP-102` | Non-consensus | `Address::decode` rejects 3 uppercase R2 cases and accepts 1 non-zero-padding case. |

### Detailed failure breakdown and suggested fixes

1. **D-07 / `pzip-26` (`legacy_sighash_commits_to_spent_pq_coins_s4b`) — Consensus-critical**
   - **Expected vs observed**: Legacy v7 `V7SignatureHashes::signature_hash` must include `pq_spent_outputs_digest` in shared `S.4b` so shifting spent PQ coin values changes legacy and shielded signature digests. On `ae5f68ebe`, `V7SignatureHashes::signature_hash` returns the pre-`S.4b` digest and does not bind spent PQ coin values or commitments.
   - **Shipping path**: `crates/zcash_primitives/src/transaction/sighash_v7.rs` (`SighashPrefix::new`, `SighashPrefix::pq_digest`, `V7SignatureHashes::new`).
   - **Suggested fix**: Hash `pq_spent_outputs_digest` inside `SighashPrefix::new` as shared `S.4b`, remove the redundant `P.2` hash from `SighashPrefix::pq_digest`, supply spent PQ coins to `V7SignatureHashes::new` / `SpentOutputs`, and regenerate affected v7 signing vectors.

2. **D-06 / `common-3` / `pzip-17` (`d06_common_3_duplicate_pq_outpoints_rejected_by_rules_builder_and_pczt` and `d06_common_3_cross_list_duplicate_outpoint_rejected_by_rules`) — Consensus-critical in rules, non-consensus in builder and PCZT**
   - **Expected vs observed**: Duplicate prevouts within `pq_in` or across `tx_in` and `pq_in` must fail in `check_v7_transaction_rules`, `Builder::add_transparent_pq_input(_external)`, and `pczt::Bundle::parse`. On `ae5f68ebe`, all three paths accept repeated outpoints.
   - **Shipping path**: `crates/zcash_primitives/src/transaction/v7/rules.rs` (`check_transaction_local_rules`), `crates/zcash_primitives/src/transaction/builder.rs` (`PqBuilder::add_input`), and `crates/zcash_primitives/src/transaction/pq/pczt/parse.rs` (`Bundle::parse`).
   - **Suggested fix**: Track a `BTreeSet<&OutPoint>` across `transparent_inputs.iter().chain(pq_inputs.iter())` inside `check_transaction_local_rules` returning a new `TransactionRuleError::DuplicatePrevout`, and reject duplicate prevouts eagerly in `Builder` (checking both legacy and PQ input lists) and in `pczt::Bundle::parse` (`ParseError::DuplicatePrevout`).

3. **`common-14` (`common_14_null_prevout_rejected_at_builder_add_input`) — Non-consensus**
   - **Expected vs observed**: `Builder::add_transparent_pq_input_external` (and `add_transparent_pq_input`) must reject `OutPoint::NULL` at input-addition time. On `ae5f68ebe`, `PqBuilder::add_input` accepts `OutPoint::NULL` and defers rejection to `check_transaction_local_rules` during `build()`.
   - **Shipping path**: `crates/zcash_primitives/src/transaction/builder.rs` (`PqBuilder::add_input`).
   - **Suggested fix**: Reject `utxo == OutPoint::NULL` at entry to `PqBuilder::add_input`.

4. **D-06 / `common-8` / `pzip-6` (`d06_common_8_pq_input_count_cap_65536_accepts_and_65537_rejects`) — Consensus-critical**
   - **Expected vs observed**: 65,536 PQ inputs (indices `0..=65,535`) must decode and pass local rules, while 65,537 PQ inputs must fail at decode or local rules regardless of body contents. On `ae5f68ebe`, 65,537 check-free PQ inputs decode and pass `check_v7_transaction_rules`, making validity depend on whether input 65,536 executes a signature check (`sighash_v7::index_bytes`).
   - **Shipping path**: `crates/zcash_primitives/src/transaction/v7/transparent.rs` (`Effects::read`), `crates/zcash_primitives/src/transaction/v7/pq.rs` (`Effects::read`), and `crates/zcash_primitives/src/transaction/v7/rules.rs` (`check_transaction_local_rules`).
   - **Suggested fix**: Enforce `inputs.len() <= 65_536` (`usize::from(u16::MAX) + 1`) for both `tx_in` and `pq_in` during v7 effecting decode (`InvalidData`) and in `check_transaction_local_rules` (`TooManyInputs`), matching `pczt::Bundle::parse`.

5. **D-06 / `pzip-18` (`d06_pzip_18_combined_transparent_output_total_above_max_money_rejected`) — Consensus-critical**
   - **Expected vs observed**: Combined transparent output values (`sum(tx_out.value) + sum(pq_out.value)`) above `MAX_MONEY` (tested for `2 * MAX_MONEY` PQ outputs and `MAX_MONEY` legacy + `1` zatoshi PQ) must fail `check_v7_transaction_rules`. On `ae5f68ebe`, both transactions pass.
   - **Shipping path**: `crates/zcash_primitives/src/transaction/v7/rules.rs` (`check_transaction_local_rules`).
   - **Suggested fix**: Immediately after summing `output_total: i128` across legacy and PQ outputs, return a new `TransactionRuleError::TransparentOutputTotalTooLarge` when `output_total > i128::from(MAX_MONEY)`.

6. **D-11 / `common-5` / `pzip-13` (`common_5_viewing_key_pq_rules_and_fixtures`) — Non-consensus**
   - **Expected vs observed**: `Uivk::decode` must accept non-empty `33 * N`-byte `0x04` items alone or beside Orchard IVKs and reject lengths `0`, `1`, `32`, `34`, `65`, `67` as well as P2PKH (`0x00`) and Sapling (`0x02`) companions; `Ufvk::decode` must reject `0x04` in both Revision 2 (`uvf`) and Revision 0 (`uview`). On `ae5f68ebe`, `Ivk::parse` and `Fvk::parse` keep `0x04` as opaque `Unknown`, producing 10 departures (8 fixtures plus `uivk/p2pkh-companion` and `ufvk/r0-forbidden-item`; `uivk/shared-width-1056` passes).
   - **Shipping path**: `crates/zcash_address/src/kind/unified.rs` (`Ivk::parse`, `Fvk::parse`, `try_from_items_internal`).
   - **Suggested fix**: Land `#816`'s typed `0x04` PQ receiver list parsing in `Uivk` (`len > 0 && len % 33 == 0`, Orchard-only companion check, D-11 list cap) and unconditionally reject typecode `0x04` in `Ufvk`.

7. **D-11 / `common-6` (`common_6_uivk_container_exceeding_bech32m_code_length_rejected_at_construction`) — Non-consensus**
   - **Expected vs observed**: `Uivk::try_from_items` must reject an 80,000-entry PQ list (`2,640,000` raw bytes, ~`4,224,000` Bech32m characters > `Bech32mZip316::CODE_LENGTH = 4,194,368`). On `ae5f68ebe`, `try_from_items` checks only the `4,194,368`-byte F4Jumble limit, accepts the container, and panics inside `Encoding::encode`.
   - **Shipping path**: `crates/zcash_address/src/kind/unified.rs` (`Encoding::try_from_items`, `try_from_items_internal`, `Bech32mZip316::CODE_LENGTH`).
   - **Suggested fix**: Enforce the Bech32m 5-bit character ceiling and the D-11 65,536-entry UIVK PQ list cap inside `try_from_items_internal` so `encode()` never panics on a constructed value.

8. **`common-7` (`common_7_unknown_receiver_with_known_typecode_rejected_at_construction`) — Non-consensus**
   - **Expected vs observed**: `Address::try_from_items` must reject `Receiver::Unknown` carrying any defined data typecode (`0x00..=0x03`) with invalid payload length (5 bytes). On `ae5f68ebe`, `try_from_items` re-parses only `DataTypecode::Unknown(0x04)`: beside a PQ receiver, `0x00..=0x02` fail via `InvalidPqCompanion` (though unvalidated on non-PQ containers), while `Receiver::Unknown { typecode: 0x03, data: [1; 5] }` passes `try_from_items` and produces an encoded string that `Address::decode` rejects.
   - **Shipping path**: `crates/zcash_address/src/kind/unified.rs` (`Encoding::try_from_items`).
   - **Suggested fix**: Re-parse every `Unknown` item whose numeric typecode is defined (`0x00..=0x04`) through `Self::Item::parse` across all unified container kinds.

9. **D-11 / `common-10` (`common_10_general_decoder_conforms_to_bip350_on_r2_pq_addresses`) — Non-consensus**
   - **Expected vs observed**: `Address::decode` must conform to BIP 350 and agree with `pq_lookup::parse` on all 74 vectors. On `ae5f68ebe`, `Address::decode` diverges on 4 vectors: it rejects the 3 all-uppercase Revision 2 `pq_only_uppercase` cases (mainnet, testnet, regtest) and accepts `nonzero_padding_bits`.
   - **Shipping path**: `crates/zcash_address/src/kind/unified.rs` (`Encoding::decode`).
   - **Suggested fix**: Lowercase Revision 2 HRPs before `Self::hrp_network(hrp)` (accepting all-uppercase and rejecting mixed case per BIP 350) and reject non-zero or excess (`>= 5`-bit) Bech32m padding bits as `pq_lookup::parse` does, then empty `GENERAL_DECODER_DIVERGENCES`.

## Verification commands and observed results

All commands ran on `HEAD` (`1db3cfaa3`) rebased onto `origin/main` (`ae5f68ebe`) using Rust `1.97.0`:

### New test targets (65 passed, 10 intentional spec-correct failures)

| Command | Result | Notes |
|---|---|---|
| `cargo test -p zakura-zcash-script --test pq_script_boundaries` | **14 passed, 0 failed** (0.87s) | All green |
| `cargo test -p zakura-zcash-script --test pq_model` | **10 passed, 0 failed** (1.81s) | Includes `refinterp` zero-import guard |
| `cargo test -p zakura-transparent --test pq_spend_boundaries` | **7 passed, 0 failed** (4.05s) | All green |
| `cargo test -p zakura-transparent --test pq_thresholds_and_constants` | **3 passed, 0 failed** (0.35s) | All green |
| `cargo test -p zakura-primitives --test pq_tx_props` | **8 passed, 0 failed** (6.08s) | Fast default `proptest` case counts |
| `cargo test -p zakura-primitives --features transparent-inputs --lib each_bonsai_input_binds_the_ironwood_output_randomness` | **1 passed, 0 failed** (1.42s) | All green |
| `cargo test -p zakura-primitives --features transparent-inputs --test pq_v7_codec_and_vectors` | **8 passed, 1 failed** (0.38s) | 1 intentional failure: D-07 (`legacy_sighash_commits_to_spent_pq_coins_s4b`) |
| `cargo test -p zakura-primitives --features transparent-inputs --test pq_v7_rules_fees_and_thresholds` | **10 passed, 5 failed** (1.59s) | 5 intentional failures: D-06/`common-3` (x2), `common-14`, D-06/`common-8`, D-06/`pzip-18` |
| `cargo test -p zakura-address --test pq_address_conformance` | **4 passed, 4 failed** (0.41s) | 4 intentional failures: `common-5`, `common-6`, `common-7`, `common-10` |

### Existing suites, lints, feature checks, and hygiene

| Command | Result |
|---|---|
| `cargo test -p zakura-address --lib` | **90 passed, 0 failed** (27.94s) |
| `cargo test -p zakura-transparent --lib` | **35 passed, 0 failed** (0.39s) |
| `cargo test -p zakura-zcash-script --lib` | **49 passed, 0 failed** (0.01s) |
| `python3 -m unittest discover -s scripts/tests -p 'test_*.py'` | **44 passed, 0 failed** (0.13s) |
| `cargo clippy --no-deps -p zakura-zcash-script --all-targets -- -D warnings -A clippy::collapsible_if` | **PASS** (0 warnings in new tests; `-A clippy::collapsible_if` suppresses 2 pre-existing warnings in untouched `crates/zcash_script/src/num.rs` and `crates/zcash_script/src/opcode/push_value.rs` under Rust 1.97) |
| `cargo clippy --no-deps -p zakura-transparent -p zakura-address --all-targets -- -D warnings` | **PASS** |
| `cargo clippy --no-deps -p zakura-primitives --all-targets --features transparent-inputs -- -D warnings` | **PASS** |
| `cargo check -p zakura-zcash-script -p zakura-transparent -p zakura-address --all-targets --no-default-features` | **PASS** |
| `cargo check -p zakura-primitives --all-targets --no-default-features --features backend-halo2` | **PASS** |
| `rustfmt --edition 2024 --check` on all 11 touched files | **PASS** |
| `! grep -rn "zcash_script" crates/zcash_script/tests/pq_model/refinterp.rs` | **PASS** (0 matches) |

## Revisions

- **Base (`origin/main`)**: `ae5f68ebefe38b8f7381b55741a487f0827295d6` (includes `#809` at `1e80812d8`, `#815` at `0eeee5f9b`, `#817` at `7e8cd8abe`, `#820` at `41da2f110`, and `#822` at `ae5f68ebe`)
- **Head (`evan/tf-common-v7-tests`)**: `1db3cfaa31b441fb41b8ed4398195a99e72ab5a0`
- **Commits**:
  1. `3e10a36486528d322d4da37abb39dabd10d0ab4f` — `test(primitives): add v7 PQ codec, digest vectors, wire matrix, and replay tests`
  2. `9f236c656c311cf7962d162331a02e8fe5b8788b` — `test(script,transparent): add PQ script boundary tests and 256-opcode sweep`
  3. `609bf40eec79847c801854ac8665c7e8d3783efa` — `test(primitives,transparent,address): add v7 rules, fees, sigops, scheme registry, and threshold tests`
  4. `1db3cfaa31b441fb41b8ed4398195a99e72ab5a0` — `test(script,primitives): add independent reference interpreter model test and proptest tx properties`
- **Pinned reference specifications and crates**: `zcash/zips#1518` (`5e23a411`), `valargroup/zips#25` (`d7112ed7`), `valargroup/bonsai` (`289d172e`, `0.2.0`).

## Dependencies and follow-ups

- Keep this PR in draft until the follow-up fix PRs for the 10 failing spec-correct tests merge (separate PRs for consensus-critical D-06 and D-07 items; batched non-consensus fixes including `#816` for `common-5`, `common-6`, `common-7`, `common-10`, and `common-14`).
- Add `docs/changelog/unreleased/<PR-number>.md` containing `<!-- changelog: none -->` once GitHub assigns a PR number, as required by `.github/workflows/changelog.yml`.
- **Decision D-04 (closed body opcode allow-list)**: The 256-opcode sweep pins the current `ae5f68ebe` interpreter behavior while the specification finalizes skipped-opcode rules; update the opcode table assertions when the D-04 fix lands.
- **`common-12` (`PqScheme::Unknown(1)`)**: `PqScheme::Unknown(u8)` is a public enum variant and cannot be made unconstructible without a breaking API change, so this PR leaves that API design item to a dedicated follow-up.
