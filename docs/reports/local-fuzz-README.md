# Local 24-Target PQ Transparent Fuzz Suite

This directory holds all **24 local fuzz targets**, seed corpora, run logs, minimized defect artifacts, pinned revisions, and unified smoke runner for the Bonsai / Post-Quantum Transparent Protocol pre-deployment campaign (per `plans/tests-and-fuzzers-entry.md` and `plans/tooling-ci.md`).

All 24 targets execute under real coverage-guided fuzzers — `cargo +nightly fuzz` (`libFuzzer` + AddressSanitizer + SanitizerCoverage) for Rust targets 1–22 and native `go test -fuzz` for Go targets 23–24 — against read-only pinned checkouts (`tool-5`).

## Directory Layout

| Path | Contents |
|---|---|
| `pins.toml` | Machine-readable pin manifest: product SHAs, transitive `Cargo.lock` pins, verifier backend features, ZIP SHA-256 pins, toolchains, CPU/host metadata, and 24-target index (`tool-14`). |
| `run_all_smoke.sh` | Unified local smoke & replay runner for all 24 targets (`tool-6` `/tmp`/`tmpfs` refusal, machine-wide lock slots, `tool-9` exit-code fidelity). |
| `REPORT.md` | Complete 24-target campaign report, verification audit, minimized defect catalog, concrete suggested fixes, and open coverage for freeze review. |
| `bonsai/` & `ledger/` | Targets 1–7 (`valargroup/bonsai` @ `289d172e`, incl. real `ledger/src/` host build) + `bonsai/MANIFEST.md`. |
| `common/` | Targets 8–17 (`zakura-core/common` @ `1e80812d8`) + compile-time isolated `common/ref-oracles/` (`tool-10`) + `common/MANIFEST.md`. |
| `zakura/`, `wallet/`, `lightwalletd/` | Targets 18–24 (`zakura` @ `9dc9578e04`, `wallet-libraries` @ `be15435b`, `lightwalletd.pq` @ `ec48c79`) + `edge-MANIFEST.md`. |
| `corpora/<target>/` | Initial + smoke-discovered seed corpora for all 24 targets. |
| `logs/<target>.log` | Recorded libFuzzer / `go test -fuzz` logs with exec counts, edge coverage (`cov:` / `ft:` or Go interesting count), elapsed time, and reachability summaries. |
| `artifacts/<target>/` | Minimized crash and cross-implementation disagreement artifacts with `.crash.log` / JSON diagnostics. |

## Prerequisites & Hygiene Rules

- **Toolchains**: `cargo +nightly` (`rustc 1.99.0-nightly`) + `cargo-fuzz 0.13.2`, `go 1.27+`, `clang`, `CXXFLAGS="-include cstdint"` (for RocksDB/SQLite builds).
- **Disk-backed build outputs (`tool-6`)**: Never place `CARGO_TARGET_DIR`, `TMPDIR`, or `GOTMPDIR` on `/tmp`, `/dev/shm`, or any `tmpfs`/`ramfs`. Defaults use `$HOME/.tmp/target-resource-tf-fuzz-{bonsai,common,edge}` and `$HOME/.tmp/go-tmp-fuzz-edge`. Setting `CARGO_TARGET_DIR=/tmp/x` causes `./run_all_smoke.sh` (and every lane runner) to exit `64` before starting any build.
- **Concurrency & memory caps**: Every runner acquires one of the 3 machine-wide lock slots (`$HOME/.tmp/resource-cargo.{0,1,2}.lock`) via `flock`. On desktop/interactive sessions with a systemd user bus, commands run under `capped 28G timeout 2400`; in headless/sandbox environments without a systemd user bus, `./run_all_smoke.sh` falls back to `timeout 2400` + libFuzzer `-rss_limit_mb=4096` (never `ulimit -v`, which breaks ASan virtual reservations).
- **Exit-code fidelity (`tool-9`)**: All runners use `set -euo pipefail` and propagate non-zero exit codes without swallowing failures.
- **Oracle independence (`tool-10`)**: Reference oracles (`bonsai/src/{refimpl,oracle,layout,record}.rs` and the standalone crate `common/ref-oracles/`) contain zero imports or dependencies on the product crates under test.

## Running Targets

Run from `local-fuzz/`:

```bash
# List all 24 targets and default smoke durations
./run_all_smoke.sh --list

# Strict default smoke run across all 24 targets
# (Exits non-zero because targets 15-17, 20, 23-24 expose known unfixed defects on the pinned checkouts.)
./run_all_smoke.sh

# Companion deep-coverage smoke run across all 24 targets
# (Defers ONLY the named known bugs into reachability counters while keeping all other invariants strict.)
./run_all_smoke.sh --mode=companion

# Run specific targets with a custom per-target duration (in seconds)
./run_all_smoke.sh --time=15 verify_raw pq_model pq_tx_diff FuzzPqAddressParse

# Replay saved corpora deterministically (-runs=0 for Rust, deterministic tests for Go)
./run_all_smoke.sh --replay --mode=companion
./run_all_smoke.sh --replay --mode=strict unified_address_pq pq_index_reorg FuzzPqAddressParse FuzzV7TxParse

# Verify tool-6 refusal of RAM-backed target directories (must exit 64)
CARGO_TARGET_DIR=/tmp/x ./run_all_smoke.sh --list
```

## Replaying Minimized Defect Artifacts

Each minimized defect reproduces deterministically in strict default mode (exiting `77` for libFuzzer panics or `1` for Go differential tests):

```bash
# Common targets 15-17 (from local-fuzz/common/, with FUZZ_DEFER_KNOWN_BUGS unset)
./scripts/run_target.sh cargo +nightly fuzz run --fuzz-dir fuzz unified_address_pq ../artifacts/unified_address_pq/repro_common10_uppercase.txt -- -runs=1
./scripts/run_target.sh cargo +nightly fuzz run --fuzz-dir fuzz unified_address_pq ../artifacts/unified_address_pq/repro_common10_nonzero_padding.txt -- -runs=1
./scripts/run_target.sh cargo +nightly fuzz run --fuzz-dir fuzz unified_address_pq ../artifacts/unified_address_pq/repro_common7_unknown_0x03.bin -- -runs=1
./scripts/run_target.sh cargo +nightly fuzz run --fuzz-dir fuzz ufvk_uivk_decode ../artifacts/ufvk_uivk_decode/repro_common5_ufvk_0x04.txt -- -runs=1
./scripts/run_target.sh cargo +nightly fuzz run --fuzz-dir fuzz ufvk_uivk_decode ../artifacts/ufvk_uivk_decode/repro_common5_uivk_invalid_len0.txt -- -runs=1
./scripts/run_target.sh cargo +nightly fuzz run --fuzz-dir fuzz ufvk_uivk_decode ../artifacts/ufvk_uivk_decode/repro_common5_uivk_sapling_companion.txt -- -runs=1
./scripts/run_target.sh cargo +nightly fuzz run --fuzz-dir fuzz ufvk_uivk_decode ../artifacts/ufvk_uivk_decode/repro_common5_uivk_r0_0x04.bin -- -runs=1
./scripts/run_target.sh cargo +nightly fuzz run --fuzz-dir fuzz pczt_pq_roles ../artifacts/pczt_pq_roles/repro_common2_unchecked_scriptsig.bin -- -runs=1
./scripts/run_target.sh cargo +nightly fuzz run --fuzz-dir fuzz pczt_pq_roles ../artifacts/pczt_pq_roles/repro_common3_duplicate_prevout.bin -- -runs=1

# Zakura target 20: N-B1 zero-value finalized rollback (from local-fuzz/)
ASAN_OPTIONS=detect_leaks=0 CARGO_TARGET_DIR="$HOME/.tmp/target-resource-tf-fuzz-edge" \
  CARGO_BUILD_JOBS=4 CXXFLAGS="-include cstdint" TMPDIR="$HOME/.tmp" \
  flock "$HOME/.tmp/resource-cargo.0.lock" \
  timeout 2400 cargo +nightly fuzz run --fuzz-dir ./zakura --codegen-units 16 \
  pq_index_reorg ./artifacts/pq_index_reorg/minimized_nb1_zero_value_rollback.bin -- -detect_leaks=0

# Lightwalletd targets 23-24: Rust-vs-Go 32B/33B and pre-PR#765 v7 header drifts (from local-fuzz/)
GOTMPDIR="$HOME/.tmp/go-tmp-fuzz-edge" go -C ./lightwalletd test -v -run '^TestPqAddressRustCommon74Differential$' .
GOTMPDIR="$HOME/.tmp/go-tmp-fuzz-edge" go -C ./lightwalletd test -v -run '^TestV7TxCodexSingleKeySpendStrict$' .
```

## Interpreting Verdicts

- **PASS**: Ran for the full smoke window under real `cargo +nightly fuzz` or `go test -fuzz`, reached deep post-decoder checks (confirmed by `[reachability]` counters), and found zero crashes, panics, or oracle disagreements.
- **DEFECTS EXPOSED**: In strict default mode, a real spec-correct invariant exposed an unfixed product or stale-branch defect on the pinned checkout. The minimized artifact, both oracle verdicts, root cause, and concrete suggested fix are recorded in `REPORT.md` and the lane manifest. A companion deep-coverage run (deferring only that named defect) then confirmed zero panics and zero additional bugs on deeper paths.

See [`REPORT.md`](REPORT.md), [`pins.toml`](pins.toml), [`bonsai/MANIFEST.md`](bonsai/MANIFEST.md), [`common/MANIFEST.md`](common/MANIFEST.md), and [`edge-MANIFEST.md`](edge-MANIFEST.md) for full details.

## Planned Expansion: Targets 25–31 (Stage E / `WPT-01`..`WPT-20`)

Before launching extended fuzz campaigns, [plans/wpt-fuzz-expansion.md](../plans/wpt-fuzz-expansion.md) specifies **7 additional targets (`#25`–`#31`)** plus targeted upgrades to existing Targets `2`, `7`, `21`, and `22` to cover all 20 properties and 33 Stage E controls in [wallet-property-test-plan.json](../../reviews/crypto/wallet-property-test-plan.json):

- `25. k2_w1_candidate_diff` (`WPT-01`, `WPT-02`, `WPT-07`): 40B K2 derivation & checked sign/verify differential across `C-FS`, `C-CS`, and `C-TOP` + strict wallet/Keystone probe.
- `26. w1_fault_injection` (`WPT-03`..`WPT-06`): single-pass/keygen fault injection across all 11 `fault-map.json` site classes + complete byte-compare sweep.
- `27. canonical_and_common_faults` (`WPT-08`..`WPT-10`): `is_canonical` fuzzing, common `Search(layer, true)` rejection, long-lived key/top-tree mutation, and coherent shared-fault classification.
- `28. firmware_release_barrier` (`WPT-02`, `WPT-11`..`WPT-13`): Ledger & Keystone late output barrier, branch-skip checks, and post-failure buffer erasure.
- `29. signing_budget_owner` (`WPT-14`..`WPT-16`): key-wide monotonic anchor before secret work, 7 crash points, failure burn, cached replay vs. unknown retry, DB backup/restore rollback, and clone races.
- `30. offline_grants_and_traces` (`WPT-17`, `WPT-18`): disjoint authenticated offline grants, anchor-loss retirement, reserve-to-release trace grammar, and release-manifest binding.
- `31. attack_oracle_controls` (`WPT-19`): executable negative controls for chosen-node checksum collapse and multi-exposure/wrong-node forgery transcripts vs. checked-release withholding.
- `WPT-20` (`fault.physical-and-side-channel`): kept explicitly `platform-required` / unclosed by host software fuzzers.
