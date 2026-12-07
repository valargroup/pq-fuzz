This strictly test-only pull request adds 44 tests across `zakura-chain`, `zakura-script`, `zakura-consensus`, `zakura-mempool`, and `zakura-state` for v7 post-quantum (PQ) transparent transactions (ZIP 248, ZIP 317, `zcash/zips#1518`, `valargroup/zips#25`) from the pre-deployment audit. The diff modifies nine test files (`+5,391/-0` lines) with zero production code edits, zero `Cargo.toml` or `Cargo.lock` edits, and zero committed binary fixtures (every test input is constructed in code). Thirty-six new tests pass on `main` (`48aa022509`), and eight spec-correct tests fail intentionally on `main` to expose eight open node defects (`N-B1`, `N-B2`, `N-B3`, `N-B4`, `N-B5`, `N-B8`, `N-I1`, `N-I5`), keeping this pull request in draft until the corresponding fixes land.

## Revisions and pinned dependencies

- Base (`zakura-core/zakura` `main`): `48aa022509413f64d3ec6af908845353e2b25c81` (`build(deps): pin Common at the 170 KiB PQ input script cap (#2930)`)
- Head (`evan/tf-zakura-v7-tests`): `072d8cf594be85661255a3c481fb0508625d0f2c`
- Pinned `zakura-core/common` revision in `Cargo.toml` / `Cargo.lock`: `ae5f68ebefe38b8f7381b55741a487f0827295d6` (`zakura-core/common#822`)

`#2930` bumped the Common pin from `70148e5a` (524,288-byte PQ input script cap) to `ae5f68ebe` (174,080-byte / 170 KiB cap matching `zcash/zips#1518` HEAD) and removed the redundant transaction argument from `PreparedPqInputs::verify`. That update resolved pre-deployment audit finding `N-B9` (stale 512 KiB script cap). Note that `zcash/zips#1518` HEAD and `#2930` tighten `MAX_INPUT_SCRIPT_BYTES` to `174,080` bytes (170 KiB), superseding the earlier 245,760-byte (240 KiB) cap recorded in pre-deployment audit decision `D-05`; the script-size conformance and block-admission tests pin `const _: () = assert!(MAX_INPUT_SCRIPT_BYTES == 174_080)` and assert exact accept/reject verdicts at `174,079`, `174,080`, and `174,081` bytes.

## Independent source of expected results

Three independent oracles back the test assertions rather than mirroring Zakura production code:

1. **Independent Python ZIP 248 / `zcash/zips#1518` digest calculator and Bonsai verifier**: A standalone Python implementation using only the Python standard library (zero imports from Common or Zakura) verified all five baseline v7 protocol vectors (six PQ signature digests) and the deterministic single-key v7 Bonsai spend (`seed = [3; 60]`, outpoint `[7; 32]:0`, 100-zatoshi coin paying 90 zatoshis to `OP_1` and 10 zatoshis fee, `expiry_height = 100`, `lock_time = 0`, `sequence = 0`, branch ID `0x42e13092`) across Mainnet, Testnet, and Regtest:
   - Wire length: `7,969` bytes
   - Public key: `0303030303030303030303030303030303030303b37e1fd7722ed227ae13fc82f1c0d74746416a1e`
   - Commitment: `e8ef3f88459f159017211b181e1e4a7e135ca174cd5e06e29eb54de86083d286`
   - `txid`: `5f1376dc451a0b0102e0ca1d6603d006ab716513b0dc2cfc19f12b78043e4b32`
   - PQ sighash (`SIGHASH_ALL`): `5edddc6a851deac7d84e56eae6329800ce248f4371616923f612c050c89f90b5`
   - Mainnet: `auth_digest = 21317c1af1a88ff19cc1e44f12c41b6fb3b9985913404b102143b29030b7cb0e`, `SHA-256(wire) = efbb6664427d00c07913a264b67aa2f3ca290a4a30859a012bc97b8c35e2a77d`
   - Testnet: `auth_digest = fb6a9aa01c9baa73cbb35021df9278cb464cf825112ed15d9f57154afd8fb5b3`, `SHA-256(wire) = f6f0638ac5ac9aa7a3af5cf4374f785b98ed8190e76821456cb7f224344e530d`
   - Regtest: `auth_digest = 3db901b61398a383cdc0652517dae2ea8d9d6e301d1f18b55833ee1aaab54d41`, `SHA-256(wire) = 2c0409f3323f2377ea6f7a42ad1e7623ea0f14e686a5e1dfb41464bd3a224c0a`
   - Independent Python Bonsai verification confirmed the 3x3 identity matrix across Mainnet, Testnet, and Regtest signing contexts.
   - Commit 1 reconstructs those exact 7,969-byte spends in Rust, checks `SHA-256(wire)`, `txid`, `auth_digest`, and PQ sighash against the independent Python constants, cross-checks Common decode/verify, and admits the spend through both `transaction::Verifier` and `SemanticBlockVerifier`.
2. **Independent ZIP 248 BLAKE2b sighash and Common differential oracle**: `zakura-chain` property tests compare Zakura v7 serialization, `txid`, `auth_digest`, PQ sighash (against an in-test BLAKE2b implementation of the ZIP formula), outpoint numbering, `pq_lookup` address conversion, and ZIP 317 conventional actions against `zcash_primitives` / `zcash_transparent`.
3. **Independent stateful `PqIndexModel` and fresh-RocksDB oracle**: `zakura-state` property tests compare every coin by outpoint, spendability, balance, cumulative `received`, history, and raw RocksDB column-family entries after connect, competing forks, reorg (`invalidate_block`), finalization, reopen, and finalized rollback against both an in-memory ground-truth model and a fresh RocksDB database synced only to the surviving chain.

## Commits and property coverage

1. **`e98bc72601` — `test(v7): add signed-spend admission, differential, ZIP 317 and PQ script conformance tests`**
   - Properties: `N-T8`, `N-T15`, `N-I5`, `PP-1`, `PP-29`, `PP-30`, `PP-31`, `PP-32`, `PP-34`, `PP-36`, `PP-41`, `PP-82`.
   - Files: `crates/zakura-consensus/src/transaction/tests/pq.rs`, `crates/zakura-consensus/src/block/tests/v7_coinbase.rs`, `crates/zakura-chain/src/transaction/v7/tests/pq.rs`, `crates/zakura-chain/src/transaction/unmined/zip317/tests.rs`, `crates/zakura-script/src/tests.rs`.
   - Covers: signed single-key v7 spend admission across `transaction::Verifier`, `SemanticBlockVerifier`, Common, and independent Python oracle; Zakura vs Common v7 encoding/digest differential; outpoint numbering (legacy then PQ); exhaustive 65,536 `(format, scheme)` pair sweep; ZIP 317 PQ input/output size vectors and fee-rule differential; Common PQ script conformance through `CachedFfiTransaction::is_valid_pq` (signature opcodes, NullFail, domain separation, 10,000B body, 7,813B argument, 201 non-push ops, 1,048,576B combined main+alt stack, CLTV, check budget, 1-of-3/2-of-3 thresholds, 20/21-check boundary, and 174,079/174,080/174,081B input script cap); `Arbitrary::<Utxo>` PQ coverage check (`N-I5`).
2. **`1ca41e5dc7` — `test(consensus): add PQ activation boundary, fork reorg, devnet and mempool reset tests`**
   - Properties: `N-T5`, `N-I1`, `N-D1`, `PP-81`, `PP-121`, `PP-123`, `PP-124`.
   - Files: `crates/zakura-consensus/src/transaction/tests/pq.rs`, `crates/zakura-consensus/src/block/tests/v7_coinbase.rs`.
   - Covers: block and mempool admission across `h - 1`, `h`, and `h + 1`; v7 transactions without PQ entries unaffected before activation and when disabled; fork across activation with `ChainTipSender` / `TipAction::Reset` verification; devnet starting at NU8/PQ height 1 through both `Verifier` and `SemanticBlockVerifier` (`CheckProposal`); Regtest `PqBeforeV7` validation; automatic NU8 PQ activation without a separate Regtest-only knob (`N-I1`).
3. **`3fbee2c0da` — `test(consensus,state,mempool): add block sigop totals, coinbase matrix and spend limit tests`**
   - Properties: `N-T4`, `N-T10`, `N-T11`, `N-B8`, `PP-50`, `PP-51`, `PP-84`, `PP-86`, `PP-87`, `PP-88`, `PP-89`, `PP-91`, `PP-92`, `PP-93`, `PP-95`, `PP-96`.
   - Files: `crates/zakura-consensus/src/block/tests.rs`, `crates/zakura-consensus/src/block/tests/v7_coinbase.rs`, `crates/zakura-consensus/src/transaction/tests/pq.rs`, `crates/zakura-state/src/service/non_finalized_state/tests/pq_coins.rs`, `crates/zakura-mempool/src/storage/tests/standardness.rs`.
   - Covers: block sigop totals at 19,999 / 20,000 / 20,001 in `SemanticBlockVerifier` (`Prepare` and `CheckProposal`) with real signed 1-of-1, 2-of-2, 3-of-3, 1-of-3 threshold, and 25-opcode/20-capped PQ inputs; mixed legacy + P2SH + PQ sigop accounting and `proptest` budget bound; `Response::Mempool::sigops()` parity (`N-B8`); 16-case Mainnet coinbase maturity/shielding matrix at ages 99 and 100 plus Regtest mempool coinbase maturity; duplicate outpoints within/across legacy and PQ before state lookup, in-block, across blocks, and in mempool `Storage`; coin-kind isolation across all four coin sources (`known_utxos`, `parent_utxos`, `AwaitUtxo`, `UnspentBestChainUtxo`); null prevout in `pq_inputs` with non-null neighbors, coinbase `pq_inputs`, and coinbase funding-stream legacy isolation; locktime finality across mixed sequences and PQ CLTV sequence binding; `u64`/`i64` transparent sum overflow resistance and off-by-1 deltas; 174,079 / 174,080 / 174,081-byte block input cap vs relay rejection.
4. **`072d8cf594` — `test(mempool,state): add PQ relay policy boundaries and stateful PQ index model tests`**
   - Properties: `N-T1`, `N-T2`, `N-T3`, `N-T7`, `N-B1`, `N-B2`, `N-B3`, `N-B4`, `N-B5`, `PP-31`, `PP-50`, `PP-51`, `PP-94`, `PP-95`, `PP-97`, `PP-98`, `PP-99`, `PP-100`.
   - Files: `crates/zakura-consensus/src/transaction/tests/pq.rs`, `crates/zakura-mempool/src/storage/tests/standardness.rs`, `crates/zakura-state/src/service/finalized_state/tests/pq_key_index.rs`.
   - Covers: side-by-side relay policy vs block admission boundaries; five same-`txid` witness-mutated variants followed by a valid spend in both `Verifier` and `Storage`; pooled PQ output isolation (`created_output`); pre-verify mempool sigop gate (`N-B3`); consensus-invalid PQ input error classification (`N-B5`); stateful node PQ index `proptest` model across connect, competing forks, reorg (`invalidate_block`), finalization, disk reopen, and finalized rollback compared against fresh RocksDB; 0-zatoshi finalized rollback regressions for PQ keys (`N-B1`) and legacy addresses (`N-B2`); non-finalized `received` saturation above `u64::MAX` (`N-B4`).

## Consensus vs relay policy (recorded separately)

The tests record consensus verdicts and mempool relay-policy verdicts separately on the same signed transactions:

| Boundary | Block consensus (`Request::Block`) | Mempool relay policy (`Request::Mempool` / `Storage`) |
|---|---|---|
| PQ checks per input: 15 vs 16 | Accept (15 and 16) | Accept at 15 (`MAX_P2SH_SIGOPS`); reject at 16 (`NonStandardInputs`) |
| PQ checks per input: 20 vs 21 | Accept at 20; reject at 21 (`Script(Pq(_))`) | Reject (`NonStandardInputs`) |
| PQ input script bytes: 127,243 vs 127,244 | Accept (both) | Accept at 127,243 (`MAX_STANDARD_PQ_SCRIPTSIG_SIZE`); reject at 127,244 (`NonStandardInputs` / `ScriptSigTooLarge`) |
| PQ input script bytes: 174,080 vs 174,081 | Accept at 174,080 (`MAX_INPUT_SCRIPT_BYTES`); reject at 174,081 (`Script(Pq(_))`) | Reject (`NonStandardInputs` / `ScriptSigTooLarge`) |
| PQ output dust: 0, 56 vs 57 zatoshis | Accept (0, 56, and 57) | Reject 0 and 56 (`IsDust`); accept 57 |
| Unmined PQ parent spend | N/A (intra-block `known_utxos` accepted in chain order) | Reject (`TransparentInputNotFound`) without querying mempool; `Storage::created_output` hides pooled PQ outputs |
| Same-`txid` witness variants (5 invalid/non-standard, distinct `wtxid`) | Reject 4 consensus-invalid variants; accept 127,244B variant and valid spend | Reject all 5 under exact `wtxid`; none blocks inserting the valid spend with the same `txid` |

## Shipping paths exercised

- `zakura_consensus::block::SemanticBlockVerifier` (`Request::CheckProposal` and `Request::Prepare`) and `block::check::{coinbase_is_first, subsidy_is_valid}`
- `zakura_consensus::transaction::Verifier` (`Request::Block` and `Request::Mempool`), `transaction::zip248::check_spent_outputs`, and `transaction::check::{mempool_standard_pq_inputs, non_coinbase_has_no_null_prevout, tx_transparent_coinbase_spends_maturity}`
- `zakura_script::{CachedFfiTransaction::is_valid_pq, pq_active, pq_input_sigop_count, standard::are_pq_inputs_standard}`
- `zakura_chain` v7 transaction serialization, `hash()`, `auth_digest()`, `v7_pq_input_sighash()`, `Utxo::new_pq`, `zip317::conventional_actions`, and `transparent::Address::from_pq_lock`
- `zakura_mempool::Storage` (`insert`, `standardness`, `reject_exact`, `rejection`, `connect_block`, `created_output`)
- `zakura_state` `NonFinalizedState` (`commit_new_chain`, `commit_block`, `invalidate_block`, `finalize`), `FinalizedState` (`commit_finalized_direct`, persistent RocksDB reopen), `rollback_finalized_state`, `check::utxo::transparent_spend`, and merged `read::{pq_key_balance, pq_key_utxos, pq_key_tx_ids}`

## Tests and observed results

All commands ran on `072d8cf594` (base `48aa022509`) with `CXXFLAGS="-include cstdint" CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0`:

- Formatting (`exit 0`):
  ```sh
  cargo +1.97.0 fmt --check -p zakura-chain -p zakura-script -p zakura-consensus -p zakura-mempool -p zakura-state
  ```
- Clippy (`exit 0`, zero warnings across all five crates):
  ```sh
  cargo +1.97.0 clippy -p zakura-chain -p zakura-script -p zakura-consensus -p zakura-mempool -p zakura-state --tests -- -D warnings
  ```
- Unit and property test suites (`132 passed; 8 failed` total across the five touched PQ test suites; of the 44 newly added tests, `36 passed` and `8 failed` intentionally on open base defects):
  - `cargo +1.97.0 test -p zakura-chain --lib -- transaction::v7::tests::pq transaction::unmined::zip317::tests` -> **38 passed, 1 failed** (0.04s): fails `utxo_arbitrary_samples_pq_coins` (`N-I5`).
  - `cargo +1.97.0 test -p zakura-script --lib -- tests::pq_conformance` -> **4 passed, 0 failed** (2.64s).
  - `cargo +1.97.0 test -p zakura-consensus --lib -- transaction::tests::pq block::tests::v7_coinbase bonsai_block_totals_include_the_last_transaction_at_the_limit` -> **55 passed, 4 failed** (2.65s): fails `pq_activates_automatically_at_nu8_height_without_separate_pq_setting` (`N-I1`), `mempool_response_sigops_matches_block_sigops_for_pq_spend` (`N-B8`), `mempool_preverify_sigop_gate_counts_pq_checks_before_script_verification` (`N-B3`), and `mempool_consensus_invalid_pq_input_reports_script_error_not_non_standard` (`N-B5`).
  - `cargo +1.97.0 test -p zakura-mempool --lib -- storage::tests::standardness` -> **18 passed, 0 failed** (0.06s).
  - `cargo +1.97.0 test -p zakura-state --lib -- non_finalized_state::tests::pq_coins finalized_state::tests::pq_key_index` -> **17 passed, 3 failed** (7.87s): fails `zero_value_pq_output_survives_finalized_rollback_and_spends_cleanly` (`N-B1`), `zero_value_legacy_address_output_survives_finalized_rollback_and_spends_cleanly` (`N-B2`), and `non_finalized_pq_received_total_saturates_above_u64_max` (`N-B4`).

## Failing tests on base and suggested fixes

Each of the eight failing tests asserts intended specification or node-safety behavior on `48aa022509` without weakening the assertion to force green CI.

### 1. `N-B1` — `zero_value_pq_output_survives_finalized_rollback_and_spends_cleanly` (`consensus-not-critical`, state index corruption / node panic)

- **Observed failure**: After rolling back from height 3 to height 2 while a 0-zatoshi PQ coin from height 2 survives, `rolled.db.pq_key_balance(&key_k)` returns `Ok(None)` instead of `Ok(Some((Amount(0), 0)))`. Further rollback fails with `MissingPqKeyBalance`, and spending the surviving coin panics at `prepare_pq_key_balance_updates`.
- **Affected file and function**: `crates/zakura-state/src/service/finalized_state/zakura_db/rollback.rs` (`write_pq_key_balances`, line 1079) and `crates/zakura-state/src/service/finalized_state/zakura_db/transparent/pq_index.rs` (`prepare_pq_key_balance_updates`, line 422).
- **Root cause**: `write_pq_key_balances` deletes the `BALANCE_BY_PQ_KEY` row whenever `balance.balance().is_zero() && balance.received() == 0`, even when the key's first output location (`address_location().height()`) is at or below `target_height` because it holds a surviving 0-zatoshi coin.
- **Suggested fix**: Pass `target_height` into `write_pq_key_balances` and delete a key's balance row only when `balance.address_location().height() > target_height` (preserving the row whenever any output or transaction for that key remains at or below `target_height`). Tracked in `zakura#2927`.

### 2. `N-B2` — `zero_value_legacy_address_output_survives_finalized_rollback_and_spends_cleanly` (`consensus-not-critical`, state index corruption / node panic)

- **Observed failure**: Legacy-address twin of `N-B1`. Rolling back from height 3 to height 2 while a 0-zatoshi P2SH output from height 2 survives causes `rolled.db.address_balance(&target_addr)` to return `Ok(None)` instead of `Ok(Some((Amount(0), 0)))`, and spending the surviving coin panics in transparent address balance updates.
- **Affected file and function**: `crates/zakura-state/src/service/finalized_state/zakura_db/rollback.rs` (`write_address_balances`, line 1049).
- **Root cause**: `write_address_balances` uses the identical `balance.balance().is_zero() && balance.received() == 0` deletion predicate instead of checking whether the address's first location was created above `target_height`.
- **Suggested fix**: Apply the identical `balance.address_location().height() > target_height` deletion invariant in `write_address_balances` alongside `write_pq_key_balances`. Tracked in `zakura#2927`.

### 3. `N-B3` — `mempool_preverify_sigop_gate_counts_pq_checks_before_script_verification` (`consensus-not-critical`, mempool DoS / pre-verification bypass)

- **Observed failure**: A 4,010-sigop mempool transaction (3,995 legacy output sigops + 15 PQ checks) with an invalid Bonsai signature bypasses the pre-verification sigop gate, runs Bonsai signature verification, and returns `Err(TransactionError::Script(Pq(...)))` instead of `Err(TransactionError::NonStandardSigops { sigops: 4_010 })`.
- **Affected file and function**: `crates/zakura-consensus/src/transaction/check.rs` (`mempool_standard_input_scripts`, lines 890–895, and `mempool_standard_pq_inputs`, lines 908–916) and `crates/zakura-consensus/src/transaction.rs` (lines 664–665).
- **Root cause**: `mempool_standard_input_scripts` sums only `tx.sigops().saturating_add(p2sh_sigop_count(tx, spent_outputs))` against `MAX_STANDARD_TX_SIGOPS` (4,000), while `mempool_standard_pq_inputs` enforces only the per-input 15-check bound and never adds PQ checks to the transaction total before dispatching script verification.
- **Suggested fix**: Compute `pq_sigop_count` across `tx.pq_inputs()` (already parsed by `authenticate_spend`) and enforce `legacy + p2sh + pq <= MAX_STANDARD_TX_SIGOPS` inside the pre-verification standardness check, returning `Err(TransactionError::NonStandardSigops { sigops })` before script verification runs.

### 4. `N-B4` — `non_finalized_pq_received_total_saturates_above_u64_max` (`consensus-not-critical`, non-finalized state panic / wrapping)

- **Observed failure**: Committing a non-finalized block with 8,785 chained intra-block `MAX_MONEY` PQ self-spends (net balance delta `0`, cumulative received `18,448,500,000,000,000,000 > u64::MAX`) panics at `crates/zakura-state/src/service/non_finalized_state/chain/index.rs:236` with `attempt to add with overflow` (and silently wraps in release builds).
- **Affected file and function**: `crates/zakura-state/src/service/non_finalized_state/chain/index.rs` (`AddressBlockTransfers::receive`, line 236) and `crates/zakura-state/src/service/non_finalized_state/chain.rs` (`sum_balance_changes`, line 2299).
- **Root cause**: Both sites accumulate `received` with unchecked `u64` addition (`self.received += u64::from(value)` and `received + transfers.received()`), whereas finalized `AddressBalanceLocation` uses saturating addition.
- **Suggested fix**: Replace both unchecked additions with `saturating_add` so non-finalized and finalized `received` totals obey the same saturation invariant without panicking or wrapping.

### 5. `N-B5` — `mempool_consensus_invalid_pq_input_reports_script_error_not_non_standard` (`consensus-not-critical`, mempool error classification / peer misbehavior scoring)

- **Observed failure**: Consensus-invalid PQ inputs (wrong body hash, non-push opcode, non-minimal push, 7,814-byte argument, empty unlock script) return `Err(TransactionError::NonStandardInputs)` (0 peer misbehavior score) instead of `Err(TransactionError::Script(zakura_script::Error::Pq(_)))`.
- **Affected file and function**: `crates/zakura-script/src/standard.rs` (`are_pq_inputs_standard`, lines 205–222) and `crates/zakura-consensus/src/transaction/check.rs` (`mempool_standard_pq_inputs`, lines 908–916).
- **Root cause**: `are_pq_inputs_standard` collapses `PqOutput::authenticate_spend(...)` consensus errors into `false`, making `mempool_standard_pq_inputs` treat consensus-invalid encodings identically to relay-policy violations (16 checks or 127,244 bytes).
- **Suggested fix**: Distinguish consensus `authenticate_spend` errors from relay-policy limits in `mempool_standard_pq_inputs`: propagate `authenticate_spend` failures as `TransactionError::Script(zakura_script::Error::Pq(err.to_string()))` and return `TransactionError::NonStandardInputs` only when a consensus-authentic PQ spend exceeds the relay size (`127,243` bytes) or check (`15`) cap.

### 6. `N-B8` — `mempool_response_sigops_matches_block_sigops_for_pq_spend` (`consensus-not-critical`, verifier API inconsistency)

- **Observed failure**: For a standard signed PQ spend with one P2PKH output (1 legacy sigop + 1 PQ sigop = 2 total sigops), `Response::Block::sigops()` returns `2`, `VerifiedUnminedTx` stores `legacy_sigop_count = 1` and `p2sh_sigop_count = 1`, yet `Response::Mempool::sigops()` returns `1`.
- **Affected file and function**: `crates/zakura-consensus/src/transaction.rs` (`Response::sigops`, lines 443–448).
- **Root cause**: `Response::Block` returns `sigops` (already summed as `legacy + p2sh/PQ`), whereas `Response::Mempool` returns only `transaction.legacy_sigop_count`, omitting `transaction.p2sh_sigop_count`.
- **Suggested fix**: Return `transaction.legacy_sigop_count.saturating_add(transaction.p2sh_sigop_count)` in `Response::Mempool` (and update the doc comment on `Response::sigops`) so `Response::sigops()` reports total transparent sigops consistently across block and mempool paths.

### 7. `N-I1` — `pq_activates_automatically_at_nu8_height_without_separate_pq_setting` (`consensus-critical` once public networks activate NU8, activation configuration drift)

- **Observed failure**: A Regtest devnet configured with `nu8: Some(1)` and `pq_activation_height: None` returns `false` from `zakura_script::pq_active(&devnet, Height(1))`, and a configured Testnet with `nu8: Some(10)` returns `false` at height 10.
- **Affected file and function**: `crates/zakura-chain/src/parameters/network/testnet.rs` (`Parameters::pq_activation_height`) and `crates/zakura-script/src/lib.rs` (`pq_active`, lines 36–40).
- **Root cause**: `Network::pq_activation_height()` reads a separate Regtest-only option defaulting to `None` and ignores `NetworkUpgrade::Nu8.activation_height(network)`, diverging from `zcash/zips#1518` and pre-deployment audit decision `N-D1` (PQ activates with NU8 through the standard network-upgrade table).
- **Suggested fix**: Wire `pq_active` / `Network::pq_activation_height()` to `NetworkUpgrade::Nu8.activation_height(network)` (retaining explicit test overrides only where needed, if at all) so devnets and configured testnets starting at NU8 activate PQ automatically and trigger mempool tip resets at NU8 activation.

### 8. `N-I5` — `utxo_arbitrary_samples_pq_coins` (`consensus-not-critical`, test generator blind spot)

- **Observed failure**: Sampling 256 values from `Arbitrary::<Utxo>` produces `0` PQ coins (`pq_lock.is_some()`).
- **Affected file and function**: `crates/zakura-chain/src/transparent/utxo.rs` (`struct Utxo`, line 38: `#[proptest(value = "None")]`).
- **Root cause**: `Utxo::pq_lock` is hardcoded to `None` in the `Arbitrary` derive, leaving all downstream property tests that sample `any::<Utxo>()` unable to exercise PQ coins.
- **Suggested fix**: Replace the hardcoded `#[proptest(value = "None")]` with a `proptest` strategy generating both legacy coins (`pq_lock: None`) and valid PQ coins (`Utxo::new_pq(...)` carrying `PQ_COIN_LEGACY_SCRIPT` and a `PqLock`) so `Utxo` invariants always hold on generated coins.

## Dependencies and follow-ups

- Keep this pull request in draft until the companion fix pull requests resolve `N-B1`/`N-B2` (`zakura#2927`), `N-B3`, `N-B4`, `N-B5`, `N-B8`, `N-I1`, and `N-I5`, after which all 44 new tests pass with zero modifications to test assertions.
- Companion `zakura-core/common` test-only pull request (`evan/tf-common-v7-tests`) covers the lower-layer Common codec, script interpreter, reference interpreter model, UA/UIVK, and PCZT suites against the same pinned `ae5f68ebe` revision.
