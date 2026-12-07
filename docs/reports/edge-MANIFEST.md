# Edge Fuzz Manifest (Targets 18–24: Zakura, Wallet-Libraries, Lightwalletd)

Generated: 2026-12-06
Owner: `fuzz-edge`
Scope: Local fuzz targets **18–24** (`FUZZ-012` through `FUZZ-018`) run under real `cargo +nightly fuzz` (`rustc 1.99.0-nightly (af3d95584 2026-07-09)`, `cargo-fuzz 0.13.2`, ASan + SanitizerCoverage) and native Go fuzzing (`go1.27.4-X:nodwarf5 linux/amd64`, `go test -fuzz`).

## Pinned Read-Only Checkouts

| Repo | Read-only worktree | Pinned rev | Lockfile `common` rev | Notes |
| --- | --- | --- | --- | --- |
| `zakura-core/zakura` | `zakura.tf-fuzz-pin` | `9dc9578e048303db0cf2654b0414fe78baf2cf37` (`9dc9578e04`) | `70148e5aa104d80fd4b01645ef2fadd28b3f138d` (`70148e5a`) | Requires `zakura-chain/nu8-private` feature in non-test binaries for NU8 branch ID `0x42e13092` |
| `zakura-core/wallet-libraries` | `wallet-libraries.tf-fuzz-pin` | `be15435bcfc32ee1afe977f5b476258a21c5acc7` (`be15435b`) | `7e8cd8abe6f29a340f36248d90f32fb1bde6b047` (`7e8cd8ab`) | **Unblocked** for `pq_sqlite_state` after PQ wallet PRs #424–#461 |
| `lightwalletd.pq` (`evan/pq-compact`) | `lightwalletd.tf-fuzz-pin` | `ec48c790551479d90e16403f08b73f9edf370a0a` (`ec48c79`) | N/A (Go; tested against `common@1e80812d8` 74 PQ lookup vectors and `codex/single-key-v7*.bin` at `common@70148e5a`) | Two stale-branch interop drifts exposed and preserved |

All base clones (`zakura`, `wallet-libraries.pq-keys`, `lightwalletd.pq`) and pinned worktrees were kept strictly read-only.

## Resource, Execution & Hygiene Notes

- **Tool-6 (`/tmp` refusal)**: All runners (`zakura/run_target.sh`, `wallet/run_target.sh`, `lightwalletd/run_target.sh`) refuse `/tmp`, `/dev/shm`, `tmpfs`, and `ramfs` with exit code `64` (verified for all three runners). Rust builds use `CARGO_TARGET_DIR="$HOME/.tmp/target-resource-tf-fuzz-edge"`, `TMPDIR="$HOME/.tmp"`, `CXXFLAGS="-include cstdint"`, `CARGO_BUILD_JOBS=4`, `flock` on `$HOME/.tmp/resource-cargo.{0,1,2}.lock`, `timeout 2400`, and libFuzzer `-rss_limit_mb=4096`. Go runs use `GOTMPDIR="$HOME/.tmp/go-tmp-fuzz-edge"` and `-test.fuzzcachedir="$HOME/.tmp/go-fuzz-cache-edge/<target>"`.
- **Tool-7 (portable paths)**: Zero hardcoded machine home paths (`/home/...`) in `local-fuzz/{zakura,wallet,lightwalletd}/`.
- **Tool-9 (exit-code fidelity)**: No runner swallows exit codes; strict defect checks exit non-zero when a defect is reproduced.
- **Sandbox execution note**: Rust targets 18–22 ran inside the sandbox (`CARGO_NET_OFFLINE=true`) using `flock` + `CARGO_BUILD_JOBS=4` + `timeout 2400` + libFuzzer `-rss_limit_mb=4096` (without `ulimit -v` due to ASan virtual memory reservation, per coordinator directive #14).

---

## Summary Table (Targets 18–24)

| # | Target | Engine | Smoke Time | Execs | Exec/s | Edge Coverage / Interesting | Strict Verdict | Defects / Artifacts |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 18 | `pq_tx_diff` | libFuzzer | 21s | 31,510 | 1,500 | `cov: 4874`, `ft: 12388` (+815 units) | **PASS** | 0 crashes / 0 Zakura-vs-Common drifts |
| 19 | `pq_consensus_check` | libFuzzer | 31s | 16,428 | 529 | `cov: 9690`, `ft: 17239` (+953 units) | **PASS** | 0 crashes / 0 invariant failures |
| 20 | `pq_index_reorg` | libFuzzer | strict: <1s<br>guarded: 47s | strict: 1<br>guarded: 30 | 0–1 (RocksDB) | guarded: `cov: 20300`, `ft: 31307` (+23 units) | **DEFECT EXPOSED (N-B1)**<br>guarded 45s: **PASS** | `artifacts/pq_index_reorg/minimized_nb1_zero_value_rollback.bin` (6 B) |
| 21 | `pool_and_deriv` | libFuzzer | 21s | 166,507 | 7,928 | `cov: 750`, `ft: 3312` (+961 units) | **PASS** | 0 crashes / 0 pool or ZIP-32 drifts |
| 22 | `pq_sqlite_state` | libFuzzer | 46s | 130 | 2 (SQLite+gRPC) | `cov: 26306`, `ft: 66277` (+74 units) | **PASS** | 0 crashes (UNBLOCKED on `be15435b`) |
| 23 | `FuzzPqAddressParse` | `go test -fuzz` | 20.19s | 1,151,719 | 45,152 | 52 new interesting (total: 189) | fuzz/self: **PASS**<br>Common-74 diff: **DEFECT EXPOSED (20/74 drift)** | `artifacts/FuzzPqAddressParse/{disagreement_common_74_vectors.json,minimized_disagreement_address.txt,go_fuzz_exported_corpus.json}` |
| 24 | `FuzzV7TxParse` | `go test -fuzz` | 21.12s | 783,252 | 38,528 | 35 new interesting (total: 50) | fuzz/self: **PASS**<br>Codex v7 strict: **DEFECT EXPOSED (pre-PR#765 layout)** | `artifacts/FuzzV7TxParse/codex_v7_wire_layout_drift.json` |

---

## Per-Target Details

### 18. `pq_tx_diff` (`FUZZ-012`)

- **Source path**: `local-fuzz/zakura/fuzz_targets/pq_tx_diff.rs` (manifest: `local-fuzz/zakura/Cargo.toml`)
- **Pinned revision**: `zakura@9dc9578e048303db0cf2654b0414fe78baf2cf37` (lockfile `common@70148e5aa104d80fd4b01645ef2fadd28b3f138d`)
- **Features / toolchain**: `zakura-chain` with `features = ["nu8-private"]`; `zcash_primitives` / `zcash_address` / `zcash_protocol` at `common@70148e5a`; `rustc 1.99.0-nightly (af3d95584 2026-07-09)`, `cargo-fuzz 0.13.2`
- **Seed corpus**: `local-fuzz/corpora/pq_tx_diff/` (51 files: 3 `codex/single-key-v7*.bin` signed spends, 25 Common PQ lookup vectors, 20 Go-fuzz-discovered PQ address candidates from `FuzzPqAddressParse`, 3 structured v7 triggers)
- **Run log**: `local-fuzz/logs/pq_tx_diff.log`
- **Replay command** (from `local-fuzz/`):
  ```bash
  ./zakura/run_target.sh pq_tx_diff 20
  ```
- **Metrics**: Elapsed `21s`, Execs `31,510` (`1,500 exec/s`), Coverage `cov: 4874`, `ft: 12388` (55,486 inline counters), `+815` new units added (`corp: 402/206Kb`), peak RSS `476 MiB`, exit `0`.
- **Reachability observation**: At 30,000 execs: `raw_v7_ok=76 struct_v7=27944 auth_mut=20858 addr_ok=30`. Raw canonical decode, structured v7 round-trip, PQ auth-script mutation invariance, and all-3-network `PqAddress` vs `pq_lookup` parity were all heavily exercised.
- **Oracle**:
  1. Bidirectional canonical v7 decode parity between `zakura_chain::Transaction` and `zcash_primitives::transaction::Transaction::read(..., BranchId::Nu8)`.
  2. Exact re-serialization byte identity (`z_bytes == c_bytes`), txid parity (`z_tx.hash() == c_tx.txid()`), auth digest parity (`z_tx.auth_digest() == c_tx.auth_digest()`), and PQ input/output field parity.
  3. Authorizing-script mutation invariance: mutating `pq_script_sig` preserves `txid` and strictly changes `auth_digest` on both Zakura and Common.
  4. `zakura_chain::transparent::PqAddress::parse` vs `zcash_address::unified::pq_lookup::parse` accept/reject and canonical re-encoding parity across Mainnet, Testnet, and Regtest.
- **Verdict**: **PASS** (0 crashes, 0 Zakura-vs-Common disagreements).
- **Artifact**: None (note: during setup, omitting `zakura-chain/nu8-private` immediately triggered a differential failure on `codex/single-key-v7-regtest.bin` because `zakura-chain/src/parameters/network_upgrade.rs:281-282` gates `Nu8` behind `#[cfg(any(test, feature = "zakura-test", feature = "nu8-private"))]`; enabling `nu8-private` resolved it and confirmed full parity).

---

### 19. `pq_consensus_check` (`FUZZ-013`)

- **Source path**: `local-fuzz/zakura/fuzz_targets/pq_consensus_check.rs` (manifest: `local-fuzz/zakura/Cargo.toml`)
- **Pinned revision**: `zakura@9dc9578e048303db0cf2654b0414fe78baf2cf37` (lockfile `common@70148e5aa104d80fd4b01645ef2fadd28b3f138d`)
- **Features / toolchain**: `zakura-chain/nu8-private`, `zakura-consensus`, `zakura-script`, `zakura-mempool`, `zakura-node-services`; `rustc 1.99.0-nightly (af3d95584 2026-07-09)`
- **Seed corpus**: `local-fuzz/corpora/pq_consensus_check/` (6 structured scenario seeds covering scenarios 0..5)
- **Run log**: `local-fuzz/logs/pq_consensus_check.log`
- **Replay command** (from `local-fuzz/`):
  ```bash
  ./zakura/run_target.sh pq_consensus_check 30
  ```
- **Metrics**: Elapsed `31s`, Execs `16,428` (`529 exec/s`), Coverage `cov: 9690`, `ft: 17239` (278,629 inline counters), `+953` new units added (`corp: 662/15700b`), peak RSS `633 MiB`, exit `0`.
- **Reachability observation**: At 15,000 execs: `valid_ok=7220 pre_act_rej=7220 kind_rej=2065 val_rej=1351 vm_evals=15000 std_ok=11290`. Every gate (valid NU8 spend acceptance, pre-NU8 activation rejection, legacy-vs-PQ coin-kind isolation, value conservation, PQ script VM + sigop budget, and mempool standardness) was exercised thousands of times.
- **Oracle**:
  1. Activation gate: valid v7 PQ spend accepted at `NU8` height and rejected at `NU8 - 1`.
  2. Coin-kind isolation: legacy `TxIn` spending a PQ UTXO rejected; `PqInput` spending a legacy UTXO rejected.
  3. Value conservation: `out_val > in_val` rejected; `out_val <= in_val` accepted (`fee = in_val - out_val`).
  4. PQ script VM & sigop budget (`zakura_script::pq::verify`): no panics on arbitrary witness/predicate scripts; budget `<= min(len / 7812, 20)`.
  5. Mempool standardness (`zakura_mempool`): no panics; valid minimal spends accepted as standard.
- **Verdict**: **PASS** (0 crashes, 0 invariant violations).
- **Artifact**: None.

---

### 20. `pq_index_reorg` (`FUZZ-014` / `N-T13`)

- **Source path**: `local-fuzz/zakura/fuzz_targets/pq_index_reorg.rs` (manifest: `local-fuzz/zakura/Cargo.toml`)
- **Pinned revision**: `zakura@9dc9578e048303db0cf2654b0414fe78baf2cf37` (lockfile `common@70148e5aa104d80fd4b01645ef2fadd28b3f138d`)
- **Features / toolchain**: `zakura-chain/nu8-private`, `zakura-state`; `rustc 1.99.0-nightly (af3d95584 2026-07-09)`
- **Seed corpus**: `local-fuzz/corpora/pq_index_reorg/` (3 files, 6–9 bytes, including zero-value rollback trigger)
- **Run log**: `local-fuzz/logs/pq_index_reorg.log` (contains `[1/3]` strict default run reproducing N-B1, `[2/3]` deterministic replay of minimized 6-byte artifact, and `[3/3]` 45s companion guarded run)
- **Replay commands** (from `local-fuzz/`):
  - Strict default (reproduces **N-B1**, exits non-zero `77`):
    ```bash
    ./zakura/run_target.sh pq_index_reorg 45
    ```
  - Deterministic replay of minimized 6-byte crash input (exits `77`):
    ```bash
    ASAN_OPTIONS=detect_leaks=0 CARGO_TARGET_DIR="$HOME/.tmp/target-resource-tf-fuzz-edge" \
      CARGO_BUILD_JOBS=4 CXXFLAGS="-include cstdint" TMPDIR="$HOME/.tmp" \
      flock "$HOME/.tmp/resource-cargo.0.lock" \
      timeout 2400 cargo +nightly fuzz run --fuzz-dir ./zakura --codegen-units 16 \
      pq_index_reorg ./artifacts/pq_index_reorg/minimized_nb1_zero_value_rollback.bin -- -detect_leaks=0
    ```
  - Companion guarded 45s coverage run (`PQ_INDEX_REORG_AVOID_NB1=1`, exits `0`):
    ```bash
    PQ_INDEX_REORG_AVOID_NB1=1 ./zakura/run_target.sh pq_index_reorg 45
    ```
  *(Note: `zakura/run_target.sh` sets `ASAN_OPTIONS=detect_leaks=0` and `-detect_leaks=0` for `pq_index_reorg` because `zakura-rocksdb-0.24.4/src/ffi_util.rs:80` `rocksdb_list_column_families` leaks 1 byte per `FinalizedState::new` call in C FFI under ASan/LSan.)*
- **Metrics**:
  - **Strict default run**: Immediate N-B1 crash on seed corpus (`exit 77`).
  - **Minimized artifact replay**: Deterministic N-B1 crash (`exit 77`).
  - **Companion guarded 45s run (`PQ_INDEX_REORG_AVOID_NB1=1`)**: Elapsed `47s`, Execs `30` (`0–1 exec/s`; each exec creates/reopens 3 RocksDB instances + runs full finalized & non-finalized reorg/rollback cycles), Coverage `cov: 20300`, `ft: 31307` (232,677 inline counters), `+23` new units added (`corp: 26/192b`), peak RSS `1145 MiB`, exit `0`.
- **Reachability observation**: In the companion 45s run at exec 20: `execs=20 guard_nb1=true zero_val=0 forks=20 finalizes=20 rollbacks=20 post_rb_spends=16`. Every iteration exercised multi-block finalized commit, RocksDB reopen, competing non-finalized forks A/B + reorg, finalization, `rollback_finalized_state`, post-rollback RocksDB reopen, and post-rollback spend commit of a surviving PQ UTXO.
- **Oracle**: Exact in-memory `PqIndexOracle` tracking `(balance, received)` per `PqLock`, exact live `pq_key_utxos` map, exact `pq_key_tx_ids` set, and canonical `db.utxo(&outpoint)` checked after every phase: finalized commits, reopen, fork A/B non-finalized reorg, finalize, `rollback_finalized_state`, and post-rollback spend commit.
- **Verdict**:
  - Strict default: **DEFECT EXPOSED (N-B1)** — `assertion left == right failed: [after_rollback] pq_key_balance mismatch for PqLock { parameters: Bonsai, commitment: [1; 32] }: got=None want=Some((0, 0))` (with `pq_key_utxos` emptied while the 0-zatoshi PQ UTXO remains live in `db.utxo()`).
  - Companion guarded run (`PQ_INDEX_REORG_AVOID_NB1=1`): **PASS** (0 additional oracle mismatches across 30 full multi-phase RocksDB/reorg/rollback runs).
- **Minimized artifact**: `local-fuzz/artifacts/pq_index_reorg/minimized_nb1_zero_value_rollback.bin` (6 bytes, hex `00 00 11 10 12 01`).
  - Oracle verdict: `Some((Amount(0), 0))` (key has a live 0-zatoshi PQ UTXO created at `height <= target_height`).
  - `zakura@9dc9578e04` verdict: `None` (deleted `BALANCE_BY_PQ_KEY[key]` during rollback, corrupting the PQ index and causing subsequent spends of that coin to panic at `pq_index.rs:422` and subsequent rollbacks to fail with `MissingPqKeyBalance`).
- **Suggested fix (N-B1)**:
  - **Affected code**: `crates/zakura-state/src/service/finalized_state/zakura_db/rollback.rs:1070-1086` (`write_pq_key_balances`, invoked at `rollback.rs:557` from `prepare_rollback`; downstream spend-commit panic in `crates/zakura-state/src/service/finalized_state/zakura_db/transparent/pq_index.rs:420-422`, `update_pq_key_balances_in_map`). Note the identical bug also exists for legacy transparent addresses in `write_address_balances` (`rollback.rs:1040-1056`, N-B2).
  - **Root cause**: `write_pq_key_balances` deletes `BALANCE_BY_PQ_KEY[key]` whenever `balance.balance().is_zero() && balance.received() == 0`, even when the key's first output (`balance.address_location().height()`) is at or below `options.target_height` (e.g., a live 0-zatoshi PQ output created before the rollback height, followed by a later output in the rolled-back suffix).
  - **Proposed fix / invariant**: Pass `target_height: Height` (`options.target_height`) from `prepare_rollback` (`rollback.rs:556-557`) into `write_pq_key_balances` (and `write_address_balances`). Delete `BALANCE_BY_PQ_KEY[key]` **if and only if** `balance.address_location().height() > target_height` (with a debug/invariant assertion that `balance.balance().is_zero() && balance.received() == 0` when deleting); otherwise retain and write `Some(balance)` with `batch.zs_insert(&balance_cf, key, balance)`.
  - **Classification**: **Non-consensus** (node finalized-state index DB corruption and panic/DoS on operator rollback + subsequent spend).

---

### 21. `pool_and_deriv` (`FUZZ-015`)

- **Source path**: `local-fuzz/wallet/fuzz_targets/pool_and_deriv.rs` (manifest: `local-fuzz/wallet/Cargo.toml`)
- **Pinned revision**: `wallet-libraries@be15435bcfc32ee1afe977f5b476258a21c5acc7` (lockfile `common@7e8cd8abe6f29a340f36248d90f32fb1bde6b047`)
- **Features / toolchain**: `zakura-pq-keys/test-dependencies`; `rustc 1.99.0-nightly (af3d95584 2026-07-09)`
- **Seed corpus**: `local-fuzz/corpora/pool_and_deriv/` (5 files, 13–38 bytes)
- **Run log**: `local-fuzz/logs/pool_and_deriv.log`
- **Replay command** (from `local-fuzz/`):
  ```bash
  ./wallet/run_target.sh pool_and_deriv 20
  ```
- **Metrics**: Elapsed `21s`, Execs `166,507` (`7,928 exec/s`), Coverage `cov: 750`, `ft: 3312` (3,423 inline counters), `+961` new units added (`corp: 351/18Kb`), peak RSS `293 MiB`, exit `0`.
- **Reachability observation**: At 160,000 execs: `deriv_ok=55313 deriv_err=51923 fresh=913731 reused=313817 awaiting=0 restores=673315 max_sat=571423`. ZIP-32 derivation (valid + error paths), fresh/reused issuance, 673k CleanRestore discovery-completeness checks, and 571k near-MAX boundary checks (exercising both `PqPoolError::Exhausted` when `expected_end == PqKeyIndex::MAX` and `PqPoolError::AwaitingSettlement` when `expected_end < PqKeyIndex::MAX`) were all deeply exercised. *(Note: in the main non-saturated op loop, `awaiting=0` because all 10 window indices rarely became simultaneously paid-but-unsettled; `AwaitingSettlement` itself was exercised >120k times inside the near-MAX boundary arm when `offset > 11`.)*
- **Oracle**:
  1. ZIP-32 PQ key derivation (`derive_pq_key_material`): exact seed-length bounds (`32..=252` bytes accepted, outside rejected), determinism, and domain separation across network, account, policy, and index.
  2. `PqPoolState` structural invariants after every transition (`from_parts` round-trip, monotonicity, `discovery_end == window_start + PQ_KEY_WINDOW`, `provisioned_end <= discovery_end`, no double-issue of paid indices).
  3. **CleanRestore completeness oracle**: simulating a clean seed restore from `PqPoolState::new()` watching only surviving settled payments MUST satisfy `i < restored.discovery_end()` for EVERY issued index `i` (including across unsettled payment drops / reorgs).
  4. Near-`PqKeyIndex::MAX` saturation: exact `discovery_end` saturation and `Exhausted` vs `AwaitingSettlement` boundary.
- **Verdict**: **PASS** (0 crashes, 0 invariant violations).
- **Artifact**: None.

---

### 22. `pq_sqlite_state` (`FUZZ-016`)

- **Source path**: `local-fuzz/wallet/fuzz_targets/pq_sqlite_state.rs` (manifest: `local-fuzz/wallet/Cargo.toml`)
- **Pinned revision**: `wallet-libraries@be15435bcfc32ee1afe977f5b476258a21c5acc7` (lockfile `common@7e8cd8abe6f29a340f36248d90f32fb1bde6b047`) — **UNBLOCKED** on `origin/main` after PQ wallet PRs #424–#461 merged `zcash_client_sqlite/src/wallet/pq_transparent.rs` + `pq_transparent/{coins,coverage,discovery,notes,proposals,selection}.rs`.
- **Features / toolchain**: `zakura-client-sqlite` (`orchard`, `transparent-inputs`, `test-dependencies`), `zakura-client-backend` (`orchard`, `transparent-inputs`, `lightwalletd-tonic-transport`, `test-dependencies`), `zakura-pq-keys` (`test-dependencies`), `rusqlite` (`bundled`, `backup`, `array`); `rustc 1.99.0-nightly (af3d95584 2026-07-09)`
- **Seed corpus**: `local-fuzz/corpora/pq_sqlite_state/` (4 files, 11–16 bytes)
- **Run log**: `local-fuzz/logs/pq_sqlite_state.log`
- **Replay command** (from `local-fuzz/`):
  ```bash
  ./wallet/run_target.sh pq_sqlite_state 45
  ```
- **Metrics**: Elapsed `46s`, Execs `130` (`2 exec/s`; each exec clones a migrated SQLite DB and runs multi-step HTTP/2 gRPC discovery + proposals + rewinds), Coverage `cov: 26306`, `ft: 66277` (344,227 inline counters), `+74` new units added (`corp: 78/1037b`), peak RSS `603 MiB`, exit `0`.
- **Reachability observation**: At 120 execs: `prov=218 issue=139 fund=220 spend=75 sync=451 prop=37 rewind=82 settle_jump=190`. Every `WalletDb` PQ transparent subsystem — account creation/import, pre-NU8 & wrong-seed rejection, `PrivateRequired` fail-closed 0-RPC dispatch, key provisioning, receiver/UA issuance, HTTP/2 `GetPqReceiverHistory` sync, coin selection/reservation/double-reserve-conflict/cancellation, `rewind_to_chain_state` (`SyncRequired` + replacement-fork resync), and +1005-block settlement/maturity jumps — was deeply exercised with real SQLite + in-process HTTP/2 gRPC (`tokio::io::duplex`).
- **Oracle**:
  1. Pre-NU8 provisioning rejection; wrong-seed provisioning rejection leaving `has_pq_transparent_keys == false`.
  2. `TransparentLedgerMode::PrivateRequired` fails closed with `tonic::Code::FailedPrecondition` and strictly `0` dispatched gRPC requests.
  3. Exact balance oracle (`pq_transparent_balance` == sum of unspent oracle coins across provisioned keys) and exact spendable-UTXO set oracle (`spendable_pq_transparent_coins` == unspent, non-reserved, mature oracle coins, respecting `COINBASE_MATURITY_BLOCKS = 100` and `value > 0`).
  4. Spend reservation exclusivity: reserving a proposed PCZT succeeds once, a second overlapping reservation fails, and cancelling releases the outpoints idempotently.
  5. Rewind recovery: `rewind_to_chain_state` below synced tip transitions balance to `PqTransparentBalanceStatus::SyncRequired`, and subsequent resync on the replacement fork matches the post-reorg oracle exactly.
- **Verdict**: **PASS** (0 crashes, 0 oracle mismatches).
- **Artifact**: None.

---

### 23. `FuzzPqAddressParse` (`FUZZ-018` part 1, Go)

- **Source path**: `local-fuzz/lightwalletd/pqaddress_fuzz_test.go` (module: `local-fuzz/lightwalletd/go.mod`)
- **Pinned revision**: `lightwalletd.pq@ec48c790551479d90e16403f08b73f9edf370a0a` (`evan/pq-compact`), cross-checked against `common@1e80812d8` 74 PQ lookup vectors (`pq_ua_lookup_vectors.json`)
- **Features / toolchain**: `go1.27.4-X:nodwarf5 linux/amd64`
- **Seed corpus**: `local-fuzz/corpora/FuzzPqAddressParse/` (159 files: 74 lightwalletd vectors + 74 Common vectors + structured edge/metadata/network probes)
- **Run log**: `local-fuzz/logs/FuzzPqAddressParse.log`
- **Replay commands** (from `local-fuzz/`):
  - Native Go fuzz run (20s, exits `0`):
    ```bash
    ./lightwalletd/run_target.sh FuzzPqAddressParse 20s
    ```
  - Reachability + lightwalletd self-vectors check (exits `0`):
    ```bash
    GOTMPDIR="$HOME/.tmp/go-tmp-fuzz-edge" go -C ./lightwalletd test -v -run '^TestPqAddressReachabilityAndSelfVectors$' .
    ```
  - Strict Rust(`common@1e80812d8` 74 vectors) vs Go(`lightwalletd@ec48c79`) differential check (exits `1`, exposes 20/74 drift):
    ```bash
    GOTMPDIR="$HOME/.tmp/go-tmp-fuzz-edge" go -C ./lightwalletd test -v -run '^TestPqAddressRustCommon74Differential$' .
    ```
- **Metrics**: Elapsed `20.19s`, Execs `1,151,719` (`45,152/sec`), Coverage `52` new interesting inputs (`total: 189` from 137 baseline), exit `0` on `FuzzPqAddressParse`; exit `1` on `TestPqAddressRustCommon74Differential`.
- **Reachability observation**: `TestPqAddressReachabilityAndSelfVectors`: `seeds=159 execs=159 accepted=26 rejected=133 metadata_stripped=9 wrong_net=52 structured=157`; 74/74 lightwalletd self-vectors agree; 52 Go-fuzz-discovered interesting strings exported to `artifacts/FuzzPqAddressParse/go_fuzz_exported_corpus.json` (and 20 fed into Rust `pq_tx_diff` corpus).
- **Oracle**:
  1. No panics on any input; `Decode` / `Parse` / `Encode` canonical round-trip idempotency, lowercase canonical output, `WrongNetworkError` for valid other-network HRPs, metadata stripping, and 1-char tamper rejection.
  2. Differential agreement against Rust `common@1e80812d8`'s 74 shared PQ UA lookup vectors (`pq_ua_lookup_vectors.json`).
- **Verdict**:
  - `FuzzPqAddressParse` & self-vectors: **PASS** (1,151,719 execs, 0 panics, 100% internal invariant conformance).
  - `TestPqAddressRustCommon74Differential`: **DEFECT EXPOSED (20/74 disagreements)** — 19 valid 33-byte Common vectors rejected by Go, and 1 invalid 32-byte bare-commitment vector (`pq_receiver_32_bytes_bare_commitment`) accepted by Go.
- **Minimized artifacts**:
  - `local-fuzz/artifacts/FuzzPqAddressParse/minimized_disagreement_address.txt`: `tu1rmgfhfqetv90cw9z2tamqlsz5rlxtjgk5a4fjfj6v8gtz266zxcx24ns7ljlcxsklas92ltmkrq2d8e0tgch8z` (`pq_receiver_32_bytes_bare_commitment`)
    - Rust (`common@1e80812d8`) verdict: `Err(ineligible)` (32-byte `0x04` receiver payload lacks required 1-byte scheme prefix).
    - Go (`lightwalletd@ec48c79`) verdict: `Ok(format=0, scheme=1, commitment=2021..3f)`.
  - Full 20/74 diff log: `local-fuzz/artifacts/FuzzPqAddressParse/disagreement_common_74_vectors.json`.
  - Exported Go-fuzz corpus (52 strings): `local-fuzz/artifacts/FuzzPqAddressParse/go_fuzz_exported_corpus.json`.
- **Suggested fix (32B vs 33B `0x04` receiver drift)**:
  - **Affected code**: `pqaddress/pqaddress.go:40` (`commitmentLen = 32`), `pqaddress/pqaddress.go:115-121` (`Decode`), `pqaddress/pqaddress.go:155-166` (`parseItems`), and `pqaddress/pqaddress.go:217-223` (`Encode`).
  - **Root cause**: `lightwalletd.pq@ec48c79` still encodes/decodes the ZIP 316 typecode `0x04` receiver payload as a bare 32-byte commitment (`l != commitmentLen` at `pqaddress.go:157` and `[]byte{pqTypecode, commitmentLen}` + 32B commitment at `pqaddress.go:221`), whereas ZIP 316 R2 / `common@1e80812d8` (`zakura-address` `pq_lookup`) specifies a 33-byte payload: `scheme_byte (1 byte, 0x01 for Bonsai) || commitment (32 bytes)`.
  - **Proposed fix / invariant**: Define `receiverLen = 1 + commitmentLen` (`33`) and `schemeBonsai = 1`. In `parseItems` (`pqaddress.go:156-160`), require `tc == pqTypecode && l == receiverLen && value[0] == schemeBonsai` and return `(value[0], value[1:])` (rejecting 32-byte payloads and unknown scheme bytes). In `Decode` (`pqaddress.go:115-121`), populate `Lock{Format: 0, Scheme: scheme}` from the parsed scheme byte. In `Encode` (`pqaddress.go:217-223`), emit `[]byte{pqTypecode, receiverLen, lock.Scheme}` followed by `lock.Commitment[:]`. Refresh `pqaddress/testdata/pq_ua_lookup_vectors.json` from Common's 74 vectors.
  - **Classification**: **Non-consensus** (indexer / wallet address lookup interop; causes `lightwalletd` to reject all valid 33-byte PQ addresses produced by current `common`/`zakura`/`wallet-libraries`).

---

### 24. `FuzzV7TxParse` (`FUZZ-018` part 2, Go)

- **Source path**: `local-fuzz/lightwalletd/v7tx_fuzz_test.go` (module: `local-fuzz/lightwalletd/go.mod`)
- **Pinned revision**: `lightwalletd.pq@ec48c790551479d90e16403f08b73f9edf370a0a` (`evan/pq-compact`), cross-checked against `codex/single-key-v7*.bin` (`common@70148e5a` / post-PR #765 wire layout)
- **Features / toolchain**: `go1.27.4-X:nodwarf5 linux/amd64`
- **Seed corpus**: `local-fuzz/corpora/FuzzV7TxParse/` (15 files: `codex/single-key-v7{,-testnet,-regtest}.bin`, 5 typed + 4 PQ + `bundle7` vectors from `lightwalletd/parser/testdata/tx_v7.json`, plus 2 synthetic v7 blocks)
- **Run log**: `local-fuzz/logs/FuzzV7TxParse.log`
- **Replay commands** (from `local-fuzz/`):
  - Native Go fuzz run (20s, exits `0`):
    ```bash
    ./lightwalletd/run_target.sh FuzzV7TxParse 20s
    ```
  - Reachability + compatibility summary test (exits `0`):
    ```bash
    GOTMPDIR="$HOME/.tmp/go-tmp-fuzz-edge" go -C ./lightwalletd test -v -run '^TestV7TxReachabilityAndCodexCompat$' .
    ```
  - Strict `codex/single-key-v7*.bin` full-consumption + PQ-field extraction check (exits `1`, exposes wire-layout drift):
    ```bash
    GOTMPDIR="$HOME/.tmp/go-tmp-fuzz-edge" go -C ./lightwalletd test -v -run '^TestV7TxCodexSingleKeySpendStrict$' .
    ```
- **Metrics**: Elapsed `21.12s`, Execs `783,252` (`38,528/sec`), Coverage `35` new interesting inputs (`total: 50` from 15 baseline), exit `0` on `FuzzV7TxParse`; exit `1` on `TestV7TxCodexSingleKeySpendStrict`.
- **Reachability observation**: `TestV7TxReachabilityAndCodexCompat`: `seeds=15 execs=15 tx_parsed=14 tx_with_pq=3 tx_with_legacy=8 tx_rejected=1 block_parsed=3 block_rejected_no_cb=10 filter_stripped_pq=18 filter_kept_pq=3`.
- **Oracle**:
  1. No panics on arbitrary bytes in `Transaction.ParseFromSlice` and `Block.ParseFromSlice`.
  2. Strict opt-in PQ isolation: `ToCompact` and `FilterTxPool` MUST emit zero PQ fields (`PqVin == 0 && PqVout == 0`) unless `PoolType_PQ_TRANSPARENT` is explicitly requested; `F4.1` mempool legacy `Vin` preservation; `F4.3` non-coinbase-bundle v7 block rejection.
  3. Strict wire compatibility on `codex/single-key-v7*.bin`: must consume all `7,969` bytes (`remaining == 0`) and extract `1` PQ input and `1` PQ output.
- **Verdict**:
  - `FuzzV7TxParse` & self-vectors: **PASS** (783,252 execs, 0 panics, 100% opt-in PQ isolation).
  - `TestV7TxCodexSingleKeySpendStrict`: **DEFECT EXPOSED (`zip248-pre765` v7 header wire-layout drift)** — `ParseFromSlice` returns `err == nil` after consuming only `23 / 7,969` bytes (`7,946` trailing bytes unconsumed) with `PqVin = 0, PqVout = 0` on all 3 signed `codex/single-key-v7*.bin` spends!
- **Artifact**: `local-fuzz/artifacts/FuzzV7TxParse/codex_v7_wire_layout_drift.json`
  - Reference (`common@70148e5a` & `zakura@9dc9578e04`) verdict: Valid 7,969-byte v7 tx (`txid=5f1376dc...`, `1` PQ input, `1` PQ output, `0` trailing bytes).
  - Go (`lightwalletd@ec48c79`) verdict: `err == nil`, consumed `23` bytes, `7,946` trailing bytes remaining, `PqVin = 0, PqVout = 0`.
- **Suggested fix (`zip248-pre765` v7 header `nLockTime` drift)**:
  - **Affected code**: `parser/transaction_v7.go:216-231` (`parseV7`, specifically the header `nLockTime` skip at lines `226-228`), `parser/transaction_v7.go:337-366` (`parseV7Transparent`), and single-tx callers of `Transaction.ParseFromSlice` (`parser/transaction.go:838-847`).
  - **Root cause**: `lightwalletd.pq@ec48c79` still expects a 4-byte `nLockTime` field in the v7 transaction header before `nExpiryHeight` (`transaction_v7.go:226-228`), whereas Common PR #765 (`common@70148e5a`, `zakura@9dc9578e04` `crates/zakura-chain/src/transaction/v7/codec.rs:429-446`) removed `nLockTime` from the v7 header and placed it at the end of the transparent effecting bundle *only* when `len(inputs) + len(pqInputs) > 0`. On a post-PR-#765 v7 tx, `parseV7` skips 4 bytes into `mValuePoolDeltas`, misinterprets the high zero bytes of the value-pool delta (`10`) as `0 deltas`, `0 effect bundles`, `0 auth bundles`, and silently returns an empty v7 tx with `7,946` unread trailing bytes!
  - **Proposed fix / invariant**:
    1. Remove `if !s.Skip(4) { return nil, errors.New("could not skip nLockTime") }` at `parser/transaction_v7.go:226-228` so `parseV7` reads only `nConsensusBranchId` (4B) and `nExpiryHeight` (4B) before `mValuePoolDeltas`.
    2. In `parseV7Transparent` (`parser/transaction_v7.go:358-365`), after `tx.parseV7PQLists(s)`, if `len(tx.transparentInputs) > 0 || len(tx.pqInputs) > 0`, read (or skip) the 4-byte `nLockTime` (`if !s.Skip(4) { return errors.New("could not skip transparent nLockTime") }`), matching `zakura-chain/src/transaction/v7/codec.rs:441-445` (and rejecting trailing bytes inside the transparent bundle payload as `parseV7EffectBundle` already enforces).
    3. Refresh `parser/testdata/tx_v7.json` from `common@70148e5a` and assert full buffer consumption (`len(rest) == 0`) in single-tx parse entrypoints.
  - **Classification**: **Non-consensus** (indexer wire parsing / silent omission of PQ compact block transactions and block-parse desynchronization on live NU8 v7 blocks).
