# `pq-fuzz` — Bonsai & Post-Quantum Transparent Protocol Fuzzing Suite

Self-contained fuzzing harnesses, clean-room oracles, DigitalOcean fleet automation, property catalog & traceability tools, minimized crash reproducers, findings documentation, and the complete archived cloud campaign (`pq-fuzz-20261206-run1`) for the Zcash / Zakura Post-Quantum Transparent Protocol (NU8 / ZIP 248 v7 / Bonsai / `valargroup/zips#45`).

> **Campaign status (`pq-fuzz-20261206-run1`):** `completed-archived` (provisioned `2026-12-06T23:19:07Z`, final harvest & guarded teardown `2026-12-07T18:31:40Z`).  
> **Scale:** **38 active Rust `libFuzzer` targets** (60 parallel workers across `4 × c2-16vcpu-32gb` = 64 dedicated vCPUs, zero rotation) + **2 deferred Go targets** (`lightwalletd`).  
> **Throughput:** **`2,111,904,016` total fuzz executions** (~2.11 billion), **`36,862` evolved corpus files (`16.22 MiB`)**, **`1,538` raw artifacts**, **`151` deduplicated watcher records (`13` unique signatures)**, and **`73` curated reproducers**.

---

## Architecture Overview

1. **12 Harness Suites (`harnesses/`):** Coverage-guided Rust `libFuzzer` + AddressSanitizer + SanitizerCoverage harnesses spanning the entire PQ stack:
   - **Bonsai & Ledger firmware (`bonsai/`, `ledger/`):** BLAKE2b `0.3.0` (`zpq-blake2-160`), clean-room reference verification oracle, and host-compiled real Ledger APDU firmware (`#1`–`#7`).
   - **Common protocol & scripts (`common/`):** ZIP 248 v7 transactions, S.4b/v7 sighash differential, PQ script engine vs. clean-room interpreter, unified addresses, UFVK/UIVK, and PCZT roles (`#8`–`#17`).
   - **Zakura node & Wallet-Libraries (`zakura/`, `wallet/`):** Common-vs-Zakura v7 codec differential, consensus rules, stateful RocksDB reorg/rollback, key derivation, SQLite state, signing budget owner, and offline grants (`#18`–`#22`, `#29`–`#30`).
   - **Stage E K2/W1, Checked Signer & OTK Grafting (`k2-w1/`):** Multi-candidate differential (`C-FS`, `C-CS`, `C-TOP`), 11-class fault injection, `Regular` + `Custody` checked signing & heap erasure (`WatchAlloc`), Direct WOTS+C Chain-Frontier Oracle, and canonicality (`bonsai#42`, `#47`) (`#25`–`#28`, `#31`, `#33`, `#37`).
   - **`valargroup/zips#45` Hostile-Host & Device-Host Exposure (`zips45-pczt/`, `zips45-budget/`, `zips45-settle/`, `zips45-edge/`):** Hostile-host PCZT signer (`common#828` + `wallet-libraries#465`), real SQLite WAL/crash/trigger budget durability (`wl#469`), adversarial lightwalletd settlement/reorg (`wl#470`), and Host-Transcript OTK Byte Exposure across Ledger `bonsai#28` and Keystone firmware (`#32`, `#34`–`#36`, `#38`).
   - **Pre-Merge NU8 Consensus PRs (`premerge-consensus/`):** 3-way differential fuzzing (`common` ≡ `zakura` ≡ clean-room oracle) covering S.4b (`common#829` + `zakura#2935`), closed PQ script (`common#830`), all 65,536 raw `(format, scheme)` pairs by height (`common#831` + `zakura#2938`), and Revision 2 UA/UFVK/UIVK (`common#833/#834/#848`) (`#39`–`#40`).
   - **Deferred Go targets (`lightwalletd/`):** Native `go test -fuzz` targets `#23`–`#24` (`FuzzPqAddressParse`, `FuzzV7TxParse`), deferred pending `lightwalletd.pq` alignment to 33B typecode `0x04` and post-PR#765 v7 layout.
2. **Portable Fleet Automation (`deploy/`):** End-to-end DigitalOcean orchestration (`provision.py`, `bootstrap.py`, `sync_and_build.py`, `launch.py`, `status.py`, `triage.py`, `harvest.py`) with an **ultra-guarded `teardown.py`** enforcing 7 independent two-phase deletion invariants verified by 14 unit tests ([deploy/test_teardown_guards.py](deploy/test_teardown_guards.py)).
3. **Property Catalog & Release-Pin Tools (`tools/`):** Structured 368-item verification catalog ([tools/catalog.json](tools/catalog.json), [tools/BY-CATEGORY.md](tools/BY-CATEGORY.md)), interactive query CLI ([tools/query_catalog.py](tools/query_catalog.py)), traceability checker ([tools/traceability_check.py](tools/traceability_check.py)), and cross-repo release pin auditor ([tools/release-pins/README.md](tools/release-pins/README.md)).
4. **Verified Archive & Findings (`results/`, `reproducers/`, `docs/`):** Complete evolved corpora, raw artifacts, logs, watcher state, scrubbed `.env` files, curated reproducers, and severity-ranked findings writeups.

---

## 38 Active Targets — Final Cloud Campaign Metrics (`pq-fuzz-20261206-run1`)

Full breakdown and watcher triage notes live in [results/pq-fuzz-20261206-run1/SUMMARY.md](results/pq-fuzz-20261206-run1/SUMMARY.md).

| # | Target | Harness Dir | Droplet | Mode | Workers | Total Execs | Peak `cov` | Peak `ft` | Evolved Corpus | Findings |
|---:|---|---|---|---|---:|---:|---:|---:|---:|---:|
| 1 | `verify_raw` | `harnesses/bonsai/fuzz` | `pq-fuzz-bonsai` | `strict` | 1 | 150,715,021 | 1,929 | 3,142 | 227 (860 KiB) | 0 |
| 2 | `verify_structured` | `harnesses/bonsai/fuzz` | `pq-fuzz-bonsai` | `strict` | 1 | 1,651,325 | 2,545 | 5,888 | 765 (8 KiB) | 2 |
| 3 | `regrind_verify` | `harnesses/bonsai/fuzz` | `pq-fuzz-bonsai` | `strict` | 2 | 1,781,162 | 1,029 | 3,059 | 352 (81 KiB) | 0 |
| 4 | `sign_roundtrip` | `harnesses/bonsai/fuzz` | `pq-fuzz-bonsai` | `strict` | 2 | 71,522 | 2,073 | 7,330 | 653 (88 KiB) | 0 |
| 5 | `signer_rules` | `harnesses/bonsai/fuzz` | `pq-fuzz-bonsai` | `strict` | 2 | 68,926 | 2,288 | 7,468 | 650 (23 KiB) | 0 |
| 6 | `primitives_diff` | `harnesses/bonsai/fuzz` | `pq-fuzz-bonsai` | `strict` | 1 | 177,773,324 | 1,713 | 2,050 | 203 (49 KiB) | 0 |
| 7 | `apdu_state_machine` | `harnesses/ledger/fuzz` | `pq-fuzz-bonsai` | `companion` | 2 | 98,894 | 3,517 | 13,107 | 554 (16 KiB) | 0 |
| 8 | `pq_script_eval` | `harnesses/common/fuzz` | `pq-fuzz-common` | `strict` | 1 | 8,218,076 | 1,847 | 7,773 | 1,626 (1.3 MiB) | 0 |
| 9 | `pq_vs_legacy` | `harnesses/common/fuzz` | `pq-fuzz-common` | `strict` | 1 | 299,022,684 | 1,575 | 8,711 | 2,229 (132 KiB) | 0 |
| 10 | `pq_model` | `harnesses/common/fuzz` | `pq-fuzz-common` | `strict` | 2 | 26,124,665 | 3,206 | 15,903 | 2,393 (617 KiB) | 0 |
| 11 | `pq_spending_input_scan` | `harnesses/common/fuzz` | `pq-fuzz-common` | `strict` | 1 | 419,613,509 | 271 | 805 | 332 (530 KiB) | 0 |
| 12 | `pq_context_framing` | `harnesses/common/fuzz` | `pq-fuzz-common` | `strict` | 1 | 230,516 | 520 | 1,625 | 145 (6 KiB) | 0 |
| 13 | `v7_tx_roundtrip` | `harnesses/common/fuzz` | `pq-fuzz-common` | `strict` | 1 | 69,128,404 | 6,508 | 16,313 | 2,418 (8.5 MiB) | 134 |
| 14 | `v7_pq_sighash_diff` | `harnesses/common/fuzz` | `pq-fuzz-common` | `strict` | 1 | 103,561,227 | 5,582 | 14,179 | 1,529 (1.4 MiB) | 0 |
| 15 | `unified_address_pq` | `harnesses/common/fuzz` | `pq-fuzz-common` | `companion` | 1 | 99,408,350 | 1,793 | 4,772 | 551 (49 KiB) | 0 |
| 16 | `ufvk_uivk_decode` | `harnesses/common/fuzz` | `pq-fuzz-common` | `companion` | 1 | 171,142,747 | 1,397 | 3,027 | 440 (26 KiB) | 0 |
| 17 | `pczt_pq_roles` | `harnesses/common/fuzz` | `pq-fuzz-common` | `companion` | 1 | 41,631,129 | 2,465 | 5,463 | 360 (16 KiB) | 0 |
| 18 | `pq_tx_diff` | `harnesses/zakura` | `pq-fuzz-state` | `strict` | 1 | 59,680,829 | 7,669 | 17,612 | 1,708 (1.5 MiB) | 1 |
| 19 | `pq_consensus_check` | `harnesses/zakura` | `pq-fuzz-state` | `strict` | 1 | 25,905,966 | 7,476 | 16,945 | 1,519 (50 KiB) | 0 |
| 20 | `pq_index_reorg` | `harnesses/zakura` | `pq-fuzz-state` | `strict` | 3 | 64,150 | 13,789 | 26,651 | 625 (5 KiB) | 0 |
| 21 | `pool_and_deriv` | `harnesses/wallet` | `pq-fuzz-state` | `companion` | 1 | 238,439,477 | 1,186 | 3,862 | 508 (37 KiB) | 0 |
| 22 | `pq_sqlite_state` | `harnesses/wallet` | `pq-fuzz-state` | `companion` | 3 | 382,605 | 23,201 | 97,777 | 2,113 (30 KiB) | 1 |
| 25 | `k2_w1_candidate_diff` | `harnesses/k2-w1/fuzz` | `pq-fuzz-k2w1` | `companion` | 2 | 81,639 | 3,637 | 7,785 | 452 (25 KiB) | 0 |
| 26 | `w1_fault_injection` | `harnesses/k2-w1/fuzz` | `pq-fuzz-k2w1` | `strict` | 2 | 115,016 | 2,858 | 7,490 | 713 (13 KiB) | 0 |
| 27 | `canonical_and_common_faults` | `harnesses/k2-w1/fuzz` | `pq-fuzz-k2w1` | `companion` | 2 | 142,701 | 3,380 | 8,153 | 748 (14 KiB) | 0 |
| 28 | `firmware_release_barrier` | `harnesses/k2-w1/fuzz` | `pq-fuzz-k2w1` | `companion` | 2 | 84,143 | 5,886 | 16,165 | 865 (16 KiB) | 0 |
| 29 | `signing_budget_owner` | `harnesses/wallet` | `pq-fuzz-state` | `companion` | 1 | 67,964,782 | 17,513 | 28,855 | 2,233 (431 KiB) | 0 |
| 30 | `offline_grants_and_traces` | `harnesses/wallet` | `pq-fuzz-state` | `strict` | 1 | 136,445,664 | 1,552 | 4,574 | 955 (151 KiB) | 0 |
| 31 | `attack_oracle_controls` | `harnesses/k2-w1/fuzz` | `pq-fuzz-k2w1` | `strict` | 1 | 123,804 | 2,677 | 6,262 | 717 (25 KiB) | 0 |
| 32 | `pczt_hostile_host_signer` | `harnesses/zips45-pczt` | `pq-fuzz-common` | `companion` | 2 | 119,553 | 23,165 | 48,955 | 802 (8 KiB) | 0 |
| 33 | `blake2_w1_checked_and_erase` | `harnesses/k2-w1/fuzz` | `pq-fuzz-k2w1` | `companion` | 2 | 140,509 | 4,481 | 11,198 | 834 (11 KiB) | 0 |
| 34 | `pq_adversarial_server` | `harnesses/zips45-settle` | `pq-fuzz-state` | `companion` | 2 | 64,665 | 45,974 | 161,332 | 1,503 (45 KiB) | 11 |
| 35 | `wallet_budget_real` | `harnesses/zips45-budget` | `pq-fuzz-state` | `companion` | 2 | 28,756 | 27,794 | 97,599 | 816 (33 KiB) | 0 |
| 36 | `uivk_context_and_device_host` | `harnesses/zips45-edge` | `pq-fuzz-bonsai` | `companion` | 2 | 57,334 | 47,514 | 92,083 | 1,208 (83 KiB) | 0 |
| 37 | `bonsai_otk_grafting_and_canon` | `harnesses/k2-w1/fuzz` | `pq-fuzz-k2w1` | `companion` | 2 | 18,008 | 3,008 | 7,783 | 548 (4 KiB) | 2 |
| 38 | `device_host_byte_exposure` | `harnesses/zips45-edge` | `pq-fuzz-bonsai` | `companion` | 2 | 25,637 | 11,828 | 22,744 | 423 (16 KiB) | 0 |
| 39 | `premerge_nu8_consensus_diff` | `harnesses/premerge-consensus/s4b` | `pq-fuzz-k2w1` | `strict` | 2 | 1,000,680 | 9,331 | 22,176 | 733 (71 KiB) | 0 |
| 40 | `premerge_pq_script_pairs_r2` | `harnesses/premerge-consensus/script-pairs-r2` | `pq-fuzz-common` | `companion` | 2 | 10,776,617 | 7,652 | 17,002 | 1,412 (52 KiB) | 0 |
| **Total** | **38 active targets** | **11 Rust suites** | **4 droplets** | **18 strict / 20 comp.** | **60** | **2,111,904,016** | — | — | **36,862 (16.22 MiB)** | **151** |

**Deferred targets (`#23`–`#24`, excluded from cloud campaign):** `FuzzPqAddressParse` and `FuzzV7TxParse` in `harnesses/lightwalletd/` (174 seed files retained in `harnesses/lightwalletd/seed-corpora/`).

---

## Key Findings Summary

Complete severity-ranked catalog, root causes, and live fix PR tracking live in [docs/findings/README.md](docs/findings/README.md), [docs/findings/fixes.md](docs/findings/fixes.md), and [docs/findings/failures-and-fuzz-todos.md](docs/findings/failures-and-fuzz-todos.md). Every reproducer is indexed in [reproducers/README.md](reproducers/README.md).

- **1 CRITICAL finding:**
  - `FF-FW-03` (`keystone3-firmware @ 5d275ae3`, `#38`): **Hidden Ironwood shielding drain** — `Request::authorize` builds the trusted review screen only from `legacy.outputs()` and `pq.outputs()` while `pczt.fee()` includes `ironwood_value_balance()`, hiding 1,847,000 zat shielded to an attacker output while signing.
- **10 HIGH findings (plus 3 Bonsai HIGH findings confirmed FIXED during the campaign):**
  - `FF-LEDGER-PR28-01` (`bonsai#28 @ 7902870e`, `#38`): `Key::clone()` secret retention (`SK.seed` / `SK.prf`) in dead `Option` enum padding surviving `Key::drop` even at `opt-level=z`.
  - `FF-COMMON-01` (`common @ 28a1c5ae5`, `#13` cloud): `read_v6_bundle` omits `check_v6_bundle_version()`, accepting v6/v7 Orchard bundles under pre-NU6.3 branch IDs before failing serialization.
  - `FF-COMMON-02`, `FF-COMMON-05`, `FF-COMMON-06` (`common#828 @ 675518a5f`, `#32`): Spoofed/negative fee display without `check_v7_transaction_rules()`, in-place partial-batch signature leak on input 1 failure, and missing `is_canonical()` in `SigningRequest::check`.
  - `FF-WL-01` (`wallet-libraries#469 @ 1fc8dcca`, `#35`): `delete_account` + `import_account_hd` resets `signatures_charged` back to `0` on the same SQLite DB.
  - `FF-WL-02`, `FF-WL-03`, `FF-WL-05` (`wallet-libraries#470 @ 9a360d7d`, `#34` local & cloud): disconnected tip settlement, sticky `highest_settled` across reorgs, and stale `scanned_height` freezing settlement.
  - `FF-FW-01` (`keystone3-firmware @ 5d275ae3`, `#36`/`#38`): `Request::authorize` skips verifying pre-existing PQ signatures and finalized `script_sig`, burning a signing unit.
  - **Confirmed FIXED by strict fuzzing:** `FF-BONSAI-01` (`bonsai#47` canonical counters), `FF-BONSAI-02`, `FF-BONSAI-03` (on `0.3.0`/`0.4.0 @ 7cc87e82`), `zakura` `N-B1` (`zakura#2927`), and `bonsai` PR `#45` BLAKE2b parent alignment (`3b823a81`).
- **Additional MEDIUM / LOW findings, review-round findings & pre-existing shipping gaps:** `FF-COMMON-03`, `FF-COMMON-04`, `FF-COMMON-07` (`common#848`), `FF-COMMON-08` (`#18` cloud), `FF-FW-02`, `FF-BONSAI-04`, `FF-BONSAI-05`, `FF-WL-04`, `FF-LEDGER-PR28-02..04`, `FF-SPEC-01`, review-round `FF-WL-R1`, `FF-FW-R1`, `FF-BONSAI-R1`, `FF-SPEC-R1`/`R2`, and `PR28-HE-B2` lower-cache tree-grafting.
- **Companion Cryptanalysis:** Paired-fault release matrix, Ledger stream-splicing (`CA-02` / `CA-08`), and verification scripts live under [docs/findings/crypt-analysis/README.md](docs/findings/crypt-analysis/README.md).

---

## Explicit Security Boundary: `WPT-20` / `device-6`

`WPT-20` / `device-6` (`fault.physical-and-side-channel`) is explicitly **`platform-required` / `unaccepted-exclusion`** (`software_closed = false` in [pins.toml](pins.toml)). Host and cloud software fuzzing verify software fault-tolerance, canonicality, erasure, and protocol boundaries, and **never** close physical fault-injection or side-channel requirements.

---

## Quickstart: Reproducing Builds & Running Fuzzers Locally

### 1. Prerequisites

- Rust nightly `nightly-2026-07-15` + `llvm-tools-preview` + `cargo-fuzz 0.13.2` (see `[toolchains]` in [pins.toml](pins.toml))
- `clang`, `lld`, `cmake`, `pkg-config`, `libssl-dev`, `libclang-dev`, `libsqlite3-dev`, `python3` (3.11+)
- Disk-backed `CARGO_TARGET_DIR` and `TMPDIR` (never `/tmp`, `/dev/shm`, or `tmpfs`, per `tool-6` in [docs/plans/tooling-ci.md](docs/plans/tooling-ci.md))

### 2. Populate Pinned Repositories (`./vendor-pins/`)

All harness `Cargo.toml`, `build.rs`, `#[path = ...]`, and `go.mod` references resolve relative to `./vendor-pins/<worktree>`:

```bash
# Option A: Fetch exact 40-char commit SHAs into ./vendor-pins/. The harnesses build against
# the 2026-12-10 main pins. pins.toml keeps the revisions the Dec 6 campaign ran on.
python3 scripts/fetch_pinned_repos.py --pins-toml pins.main-20261210.toml
# (pass --ssh to use git@github.com URLs, or --include-deferred to include lightwalletd)

# Option B: Symlink an existing local workspace holding the detached worktrees (instant + SHA-verified)
python3 scripts/fetch_pinned_repos.py --symlink-from /path/to/valar

# Option C: Point harnesses directly at a custom pins directory instead of ./vendor-pins
python3 scripts/rewrite_cargo_paths.py --pins-dir /path/to/custom-pins
```

### 3. Run Local Smoke Tests or Replay Reproducers

```bash
# List all 38 active Rust targets (add --include-deferred for the 2 Go targets)
./scripts/run_all_smoke.sh --list

# Run companion smoke tests on selected targets (20s each)
./scripts/run_all_smoke.sh --mode=companion --time=20 verify_raw pq_model premerge_nu8_consensus_diff

# Replay evolved campaign corpora deterministically (-runs=0)
./scripts/run_all_smoke.sh --replay --mode=companion verify_raw pq_index_reorg

# Replay any curated reproducer in strict mode (see reproducers/README.md for the full table)
CARGO_TARGET_DIR="$HOME/.tmp/target-pq-fuzz" TMPDIR="$HOME/.tmp" CXXFLAGS="-include cstdint" \
  bash -c 'cd harnesses/zips45-edge && env -u FUZZ_DEFER_KNOWN_BUGS RUST_BACKTRACE=1 FUZZ_TRACE=1 \
  cargo +nightly-2026-07-15 fuzz run --fuzz-dir . device_host_byte_exposure \
  ../../reproducers/firmware/repro_01_ff_fw_03_keystone_hidden_ironwood.bin -- -runs=1'
```

### 4. Query the 368-Item Property Catalog & Run Teardown Guard Tests

```bash
# Property catalog statistics & queries
python3 tools/query_catalog.py --stats
python3 tools/query_catalog.py --category fuzz --priority P0

# Verify all 14 DigitalOcean teardown safety guard unit tests
python3 deploy/test_teardown_guards.py -v
```

### 5. Cloud Fleet Operations (DigitalOcean)

See [deploy/README.md](deploy/README.md) and [docs/deployment/droplet-provisioning-and-runbook.md](docs/deployment/droplet-provisioning-and-runbook.md) for provisioning, bootstrapping, syncing (`deploy/sync_and_build.py`), monitoring (`deploy/status.py`), harvesting (`deploy/harvest.py`), and ultra-guarded dry-run-by-default teardown (`deploy/teardown.py`).

---

## Repository Layout

| Path | Description |
|---|---|
| [pins.toml](pins.toml) | Exact pinned commit SHAs, branches/PRs, toolchains, fleet metadata, and `WPT-20` boundary |
| [manifest.toml](manifest.toml) | 4-droplet, 38-target, 60-worker DigitalOcean campaign manifest (`bonsai-do-fuzz-campaign-v2`) |
| `harnesses/` | All 12 fuzz harness suites (38 active Rust + 2 deferred Go targets), zero `target/` dirs |
| [deploy/README.md](deploy/README.md) | Portable DigitalOcean fleet lifecycle tooling + 7-invariant guarded teardown & unit tests |
| `scripts/` | [run_all_smoke.sh](scripts/run_all_smoke.sh), [fetch_pinned_repos.py](scripts/fetch_pinned_repos.py), [rewrite_cargo_paths.py](scripts/rewrite_cargo_paths.py) |
| [tools/CATALOG_README.md](tools/CATALOG_README.md) | 368-item property catalog ([tools/catalog.json](tools/catalog.json), [tools/BY-CATEGORY.md](tools/BY-CATEGORY.md)), query/traceability CLI, and [tools/release-pins/README.md](tools/release-pins/README.md) |
| [tools/bonsai-fuzz/README.md](tools/bonsai-fuzz/README.md) | Funded live 3-pool (PQ Transparent Bonsai ↔ Legacy Transparent ↔ Shielded Ironwood) NU8 Testnet fork & Regtest fuzzer, 36-class adversarial mutation prober, expectation/post-check trace oracle, and latency telemetry |
| [reproducers/README.md](reproducers/README.md) | Curated index & copies of 73 minimized crash reproducers mapped to `FF-*` finding IDs |
| [results/pq-fuzz-20261206-run1/SUMMARY.md](results/pq-fuzz-20261206-run1/SUMMARY.md) | Complete verified cloud campaign archive (38 corpora, 1,538 artifacts, 38 logs, watcher state, env files, audit trail) |
| [docs/findings/README.md](docs/findings/README.md) | Severity-ranked findings catalog, per-repo writeups, fix PR tracking, and companion cryptanalysis |
| [docs/fuzz-expansion/README.md](docs/fuzz-expansion/README.md) | Pre-ship OTK & consensus expansion strategy, exposure matrix, deployment log, and verification report |
| [docs/deployment/README.md](docs/deployment/README.md) | DigitalOcean fleet sizing, cost analysis, and provisioning runbook |
| [docs/reports/REPORT.md](docs/reports/REPORT.md) | Baseline 24-target campaign report, manifests, PR verification, and PR bodies |
| [docs/plans/README.md](docs/plans/README.md) | Core property-testing & fuzzing plans ([tooling-ci.md](docs/plans/tooling-ci.md), [wpt-fuzz-expansion.md](docs/plans/wpt-fuzz-expansion.md), [budget-first-principles.md](docs/plans/budget-first-principles.md), [decisions.md](docs/plans/decisions.md), [open.md](docs/plans/open.md)) |
