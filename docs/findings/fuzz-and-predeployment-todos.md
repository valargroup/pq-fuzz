# High-Priority Fuzzing & Pre-Deployment TODOs (Audit Coverage Tracker)

Updated 2026-12-06. Companion to [`README.md`](README.md) (first v7 test-failure review queue), [`../manually-covered/README.md`](../manually-covered/README.md) (findings explicitly discussed and concluded with Evan), and [`../open.md`](../open.md) (46 fix PRs across 7 repos).

---

## 1. Completed in the Testing & Fuzzing Workstream

- **First two deterministic test-only PRs:**
  - `zakura-core/common#832` (open draft, 75 new tests: 65 pass, 10 intentional spec-correct failures, 3/3 mutation checks killed; rebased onto `ae5f68ebe` `#822` 170 KiB cap).
  - `zakura-core/zakura#2934` (merged onto `main` after fixes landed per [`README.md`](README.md); 44 new tests, 3/3 mutation checks killed).
  - Independent verification report: [`../../local-fuzz/reports/pr-verification.md`](../../local-fuzz/reports/pr-verification.md).
- **24 / 24 local fuzz targets built, seeded, smoke-run, and independently verified:**
  - 2,821,136 total real fuzz executions (`cargo +nightly fuzz` libFuzzer + ASan on `#1`–`#22`, `go test -fuzz` on `#23`–`#24`; zero PRNG loops; `tool-5`/`6`/`7`/`9`/`10`/`14` clean).
  - Unblocked Target `#22` (`pq_sqlite_state`) on `wallet-libraries@be15435b`; rebuilt Target `#7` (`apdu_state_machine`) on verbatim `bonsai@289d172e/ledger/src/*`; implemented missing Targets `#6`, `#10`, `#23`, `#24`.
  - Exposed and minimized 8 real defects (`common-2`, `common-3`, `common-5`, `common-7`, `common-10`, Zakura `N-B1`, Lightwalletd 32B/33B & pre-#765 drifts). Full report: [`../../local-fuzz/REPORT.md`](../../local-fuzz/REPORT.md).
- **Stage E (`WPT-01`..`WPT-20`) fuzz expansion & DigitalOcean Deep Pre-Freeze plans written:**
  - [`../wpt-fuzz-expansion.md`](../wpt-fuzz-expansion.md) (maps all 20 WPT properties / 33 Stage E controls to Targets `#25`–`#31` + upgrades to `#2, #7, #21, #22` + 4 `installation_targets`).
  - [`../deployment/README.md`](../deployment/README.md), [`../deployment/fleet-sizing-and-cost.md`](../deployment/fleet-sizing-and-cost.md), [`../deployment/droplet-provisioning-and-runbook.md`](../deployment/droplet-provisioning-and-runbook.md), [`../deployment/campaign-manifest-template.toml`](../deployment/campaign-manifest-template.toml).
- **Existing DO fuzz droplet audited, archived, and destroyed:**
  - `zakura-sim-nov06` (`616687825`, `c-32`, `SHA_NI=NO`, idle since Nov 24–28): verified all `bpv1` findings archived locally (`BUG-001` fixed in `#2707`), saved `routine/state` JSONs to `smoke-results/zakura-sim-nov06-archive/routine/`, and destroyed droplet `616687825`.

---

## 2. Immediate P0 TODOs: Cloud Deep Pre-Freeze Fuzzing (`4 × c2-16vcpu-32gb`)

Execute in order right after context compaction:

1. **Refresh local fuzz pins onto current `origin/main` (170 KiB cap + merged node fixes):**
   - Bump `common.tf-fuzz-pin` from `1e80812d8` → `ae5f68ebe` (`#822`, update `common/ref-oracles/src/refinterp.rs` `MAX_INPUT_SCRIPT_BYTES` from `245_760` → `174_080`).
   - Bump `zakura.tf-fuzz-pin` from `9dc9578e04` → current `origin/main` (includes `#2927` `N-B1` fix, `#2930`/`#2932` 170 KiB Common pin, `#2933` NU8 activation, `#2934` tests).
   - Update `local-fuzz/pins.toml` and verify `#8`–`#20` build & smoke-pass on refreshed pins (`pq_index_reorg` should now pass strict `N-B1`!).
2. **Implement & locally smoke-verify Stage E Targets `#25`–`#31` + upgrades to `#2, #7, #21, #22`** (per [`../wpt-fuzz-expansion.md`](../wpt-fuzz-expansion.md)):
   - `#25 k2_w1_candidate_diff` (`C-FS@a4c011e`, `C-CS@26b5ca4`, `C-TOP@b81cb1a` + wallet/Keystone probe; `WPT-01`, `WPT-02`, `WPT-07`).
   - `#26 w1_fault_injection` (all 11 `fault-map.json` site classes in keygen & both signing passes + byte-diff sweep; `WPT-03`..`WPT-06`).
   - `#27 canonical_and_common_faults` (`is_canonical`, dual-pass `Search(layer, true)`, `SigningKey`/top-tree mutation, shared coherent-fault classification; `WPT-08`..`WPT-10`).
   - `#28 firmware_release_barrier` (verbatim Ledger + Keystone `app_zcash_bonsai` observer sink, branch-skip checks, volatile failure-buffer erasure; `WPT-02`, `WPT-11`..`WPT-13`).
   - `#29 signing_budget_owner` (Rust monotonic-anchor state machine + 7 crash points + backup/restore/clone races + strict `WalletDb` probe; `WPT-14`..`WPT-16`).
   - `#30 offline_grants_and_traces` (disjoint offline grants, anchor-loss retirement, reserve-to-release trace grammar, release-manifest binding & `WPT-20` guard; `WPT-17`, `WPT-18`).
   - `#31 attack_oracle_controls` (two-chosen-node checksum collapse + multi-exposure/wrong-node forgery controls vs. checked-release withholding; `WPT-19`).
   - Upgrades to `#2` (`is_canonical` non-minimal counter), `#7` (`0x27`/`0x2C`, zeroization, early-stream check), `#21` (K2 probe), `#22` (SQLite snapshot rollback, `WB-5` retry, pre-sign budget check).
   - Keep `reviews/crypto/` untouched and confirm `check-wallet-property-test-plan.py` passes.
   - *(Optional parallel path: spin up `pq-fuzz-bonsai`, `pq-fuzz-common`, `pq-fuzz-state` on `#1`–`#22` immediately while building `#25`–`#31` for `pq-fuzz-k2w1`.)*
3. **Provision & launch Deep Pre-Freeze fleet (`4 × c2-16vcpu-32gb` in `nyc3`/`nyc1`, 64 dedicated vCPUs, `$2.24/hr`):**
   - Tag every droplet `pq-fuzz-campaign` with SSH key `evan` (`56505483`).
   - Run mandatory `SHA_NI=YES` hardware gate before compiling.
   - Run 60s strict gate → 24–72h `systemd`-supervised soak (strict on clean targets, companion on known-defect targets).
   - Harvest artifacts/logs via `tar | ssh`, run `-merge=1`, minimize & triage any new crashes, and destroy all `pq-fuzz-campaign` droplets immediately on completion.
4. **Post-fix strict regression soak:** once the open fix PRs merge, refresh pins and run all 29 active targets in **strict mode** (target: 29 / 29 PASS, 0 deferred bugs).

---

## 3. High-Priority Findings & Release Gates Still Open Beyond Cloud Fuzzing

Launching the 29-target cloud fuzzing campaign covers a large fraction of the **software verification surface** across all three audit efforts (Gemini + Claude + Codex + Stage E crypto review), **but it does NOT close the following six categories**, which remain high-priority pre-deployment TODOs:

| Priority | Category | Specific Open Items Still Requiring Action | Tracking Location |
|---|---|---|---|
| **P0** | **Merge & review 42 open fix PRs + missing `common-7` fix** | 42 of 46 fix PRs remain open drafts (`common#824`–`#835`, `zakura#2935`/`#2938`–`#2940`, `bonsai#23`/`#25`–`#29`, `wallet#463`/`#465`/`#469`/`#470`, `zips#28`–`#45`). **Gap:** `common-7` (`Unknown(0x03)` beside PQ) still has **no confirmed fix PR**. Also finish the 5-item manual review queue (`N-B5` honest-peer penalty at NU8, `D-06` input count, `common-5/7/10`, `common-6`, `common-14`) and fix `common#832` test review items (`test-failure-review.md`). | [`README.md`](README.md) · [`../open.md`](../open.md) |
| **P0** | **Stage E crypto, K2, W1, and monotonic-anchor shipping closures** | Fuzzing tests the candidate crates and models, but deployment stays blocked until: (1) D-01/D-02/D-03 selects one candidate (`C-FS`/`C-CS`/`C-TOP`) & external cryptographer reviews `bonsai#27`/`zips#38` and persistent/shared coherent faults; (2) wallet + firmware switch from 60B `from_seeds` to 40B K2 `from_secret_checked`/`sign_checked` (`d03-integration-audit.md`); (3) a real non-rewindable key-wide budget anchor (not SQLite alone) replaces the missing `budget.*` controls (`signing-budget-contract.md`); (4) release-manifest binding & observed trace checks land (`WPT-18`). **2026-12-06:** Bonsai main moved to `zpq-blake2-160` 0.3.0, whose `sign()` has no check, and the wallet calls it directly. **2026-12-07:** the tree-parent hash flip-flopped (#40 BLAKE2s, #45 back to BLAKE2b, #46 BLAKE2s again; main `54bf462` after #49 made `from_seed` unchecked); Bonsai never returned to SHA-2, but Zakura main and Keystone #43 still resolve `zpq-sha2-160` 0.2.0. `bonsai#23`/`#25` are now on 0.4.0, and checked signing and key generation are the crate's only public calls (`cbb5ccd`/`6747f4c`); they need a 0.5.0 release and the wallet's move to it. Issues: [bonsai#42](https://github.com/valargroup/bonsai/issues/42) (crate) · [wallet-libraries#478](https://github.com/zakura-core/wallet-libraries/issues/478) (budget and retry contract). | [`../../reviews/crypto/shipping-control-matrix.json`](../../reviews/crypto/shipping-control-matrix.json) · [`../wpt-fuzz-expansion.md`](../wpt-fuzz-expansion.md) |
| **P0** | **Open Evan / protocol-freeze decisions** | `WD-8(b)` narrowed 2026-12-06: the PoW header check and payment binding are out of scope and no longer a ship gate. [zips#47](https://github.com/valargroup/zips/issues/47) covers only restores that miss payments: a watch margin past the issue window (wallet-only, not release-blocking). `WD-4` decided 2026-12-06: a fixed share of the budget per copy, implemented on `wallet#469`, tracked in [wallet-libraries#478](https://github.com/zakura-core/wallet-libraries/issues/478). `BF-C11` (ZIP 248 variant 0 editor coordination); `BF-C18` (official ZIP number & final derivation constants, D-12); `N-B5`/`D-16` honest-peer penalty at NU8 activation; `N-D6` (`gettxout` RPC contract for unspent PQ coins, currently returns `null`); `N-D5` (PQ dust policy); upstream librustzcash encode-panic & Keystone `#43` posting approvals. | [`../open.md#decisions-waiting-on-evan`](../open.md#decisions-waiting-on-evan) · [`../node.md#decisions-needed`](../node.md#decisions-needed) |
| **P1** | **Remaining deterministic test PR batches** | Planned 2026-12-07 in [`../test-batches/README.md`](../test-batches/README.md): seven draft PRs (Bonsai scheme tests, Bonsai checked-release tests, ZIP vectors, Ledger app, wallet-libraries, Keystone, lightwalletd) plus a local cross-repository pin auditor. Inventories: Bonsai 63 rows, wallet 80, Ledger 27, Keystone 11, lightwalletd 26, ZIP vectors 31, release checks 6. Failing spec-correct tests are kept and debugged into [`../test-batches/failures.md`](../test-batches/failures.md). The Common and Zakura remainder (117 rows plus 12 changes to `#832`) is in [`../test-batches/common-node.md`](../test-batches/common-node.md), deferred to a later goal. **2026-12-07 delivered:** seven test-only drafts (bonsai#61, #63, #65, #55; wallet-libraries#490; keystone3-firmware#48; lightwalletd#4), stacked branches on wallet #465/#469/#470 and lightwalletd #2, and the local auditor `tools/release-pins/`. Every row is landed, stacked, covered or deferred for a device, a decision or an unmerged change. New issues: bonsai#51–#54, #58, #62, #66; wallet-libraries#484–#486, #493, #494. Still open: the questions in the batch README, and the wallet scheduled workflow (needs a `workflow`-scoped push). | [`../test-batches/README.md`](../test-batches/README.md) |
| **P1** | **Non-fuzz release gates: mutation testing, cross-CPU benchmarks, hardware (`WPT-20`), CI tooling** | (1) **Code mutation testing** (`cargo mutants` on Bonsai `verify`/`wots`/`fors`/`hash` & Common `zcash_script/src/pq.rs` + M01–M13, Gate 12 — zero production runs yet); (2) **Missing CPU-class benchmarks** (x86 without SHA-NI, ARM64, slowest validator to settle portable vs. `ring` backend, Gate 10) + 32-bit ARM / big-endian PowerPC CI checks (`tool-17`); (3) **Physical hardware & side-channel (`WPT-20`, Gate 13):** physical Ledger / Speculos tests for 52/55B signing (`bonsai#28` never run on device), Keystone end-to-end signed spend + QR retry, timing/power/EM/remanence boundary; (4) **Tooling gates:** cross-repo pin & backend auditor (`tool-35`), vector `SHA256SUMS` guard (`tool-33`), MUST-to-test traceability checker (`Gate 11`), `cargo-deny`/`cargo-vet` replacing `zpq-sha2-160` exemption (`tool-37`). | [`../tooling-ci.md#merged-release-checklist`](../tooling-ci.md#merged-release-checklist) |
| **P1** | **Launch-dependent ecosystem integration** | `lightwalletd` handoff package [`../lightwalletd/`](../lightwalletd/README.md) (12 items). The `pqReceiverHistorySupport` gap closed with wallet-libraries#471/#473. The end-to-end blocker is now the v7 version group ID ([common#844](https://github.com/zakura-core/common/issues/844)). Also re-enabling deferred Go fuzzers `#23`–`#24` once rebased; Vizor local commit `d8ff9743c` (`BF-S11`) if Vizor ships; full Regtest end-to-end payment → indexer → wallet restore → spend (`WT-12`). | [`../entry-point.md#launch-dependent-blockers`](../entry-point.md#launch-dependent-blockers) · [`../open.md`](../open.md) |
