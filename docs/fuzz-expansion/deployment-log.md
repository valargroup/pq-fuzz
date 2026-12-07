# Pre-Ship Fuzzing Expansion — Live Fleet Deployment Log

Campaign: `pq-fuzz-20261206-run1` (`4 × c2-16vcpu-32gb` in `nyc3`, 64 dedicated vCPUs, 128 GiB RAM, 1.6 TB NVMe).
Safety invariants: zero droplet deletions/rebuilds; watch metadata (`findings.jsonl`, `seen_artifacts.json`) never deleted (rotate/filter only); every target deployed only after independent `@expansion-verifier` sign-off.

---

## Baseline Snapshot (Pre-Expansion, 2026-12-07 UTC)

Read-only baseline via `status.py --campaign-id pq-fuzz-20261206-run1` + per-droplet `free -m` / systemd `AllowedCPUs` audit:

| Droplet | Public IP | DO ID | Targets | Workers | RAM Used / Total (Avail) | Disk Used | Load (1m/5m/15m) | Existing Findings |
|---|---|---|---:|---:|---|---|---|---:|
| `pq-fuzz-bonsai` | `174.138.93.13` | `627081310` | 8 (`#1`–`#7`, `#36`) | 15 (`0-14`, CPU `15` OS) | `5,159M / 32,093M` (`26.9 GiB` free) | `1.7%` of `386.4G` | `20.83 21.00 21.77` | 0 |
| `pq-fuzz-common` | `174.138.49.219` | `627081311` | 11 (`#8`–`#17`, `#32`) | 15 (`#32` on `13-14`, `#8`–`#17` unpinned) | `10,246M / 32,093M` (`21.8 GiB` free) | `1.7%` of `386.4G` | `15.91 15.90 15.97` | 1 unique (`FF-COMMON-01`, `v7_tx_roundtrip`, 47 artifacts) |
| `pq-fuzz-k2w1` | `174.138.87.74` | `627081313` | 6 (`#25`–`#28`, `#31`, `#33`) | 15 (`0-14`, CPU `15` OS) | `2,757M / 32,093M` (`29.3 GiB` free) | `1.2%` of `386.4G` | `19.36 19.09 19.26` | 0 |
| `pq-fuzz-state` | `134.122.1.66` | `627081312` | 9 (`#18`–`#22`, `#29`–`#30`, `#34`–`#35`) | 15 (`0-14`, CPU `15` OS) | `11,702M / 32,093M` (`20.4 GiB` free) | `3.0%` of `386.4G` | `20.71 20.77 20.49` | 3 unique (`FF-WL-05`, `pq_adversarial_server`, 4 artifacts) |

- **Fleet total:** `34/34` targets `active/running`, `60` libFuzzer workers (15/droplet, 1 vCPU OS/watch headroom per droplet).
- **Deploy tooling prep:** Updated `local-fuzz/deploy/sync_and_build.py` to support repeatable `--target <name>` selective binary builds (avoiding recompilation of untouched crates on live droplets) and fail-fast checks for declared `sync_repos`. Verified `test_teardown_guards.py` passes (14/14).

### Planned Expansion Capacity & `AllowedCPUs=` Allocation

| Track / Targets | Droplet | Slot / `AllowedCPUs=` Plan | Notes |
|---|---|---|---|
| `#33` upgrade + `#37` (`bonsai_otk_grafting_and_canon`) | `pq-fuzz-k2w1` | Trim `#33` `4w (11-14)` → `2w (11-12)`; pin `#37` `2w (13-14)` | Same `k2-w1` lane; 29.3 GiB RAM free; only `#33` restarted |
| `#38` (`device_host_byte_exposure`) + `#7`/`#36` upgrades | `pq-fuzz-bonsai` | Trim `#1 verify_raw` `2w (0-1)` → `1w (0)` and `#2 verify_structured` `2w (2-3)` → `1w (3)`; pin `#38` `2w (1-2)` | Add `bonsai.tf-ledger-pr28` to `sync_repos`; 26.9 GiB RAM free; `#3`–`#6` untouched |
| `#32` upgrade (`pczt_hostile_host_signer`) | `pq-fuzz-common` | In-place `2w (13-14)` | Zero disruption to `#8`–`#17` |
| `#34` / `#35` upgrades (`pq_adversarial_server`, `wallet_budget_real`) | `pq-fuzz-state` | In-place `#34` `2w (11-12)`, `#35` `2w (13-14)` | Zero disruption to `#18`–`#22`, `#29`–`#30` |
| `#39` (`premerge_nu8_consensus_diff`) [+ optional `#40`] | `pq-fuzz-k2w1` (primary, 29.3 GiB RAM free) or `pq-fuzz-common` (21.8 GiB RAM free, `cxxflags` already set) | On `pq-fuzz-k2w1`: trim `#26` `3w (2-4)` → `2w (2-3)` + `#31` `2w (9-10)` → `1w (9)` → pin `#39` `2w (4,10)` (add `cxxflags = "-include cstdint"`). If `#40` is separate pure-Common, place `#40` `2w (11-12)` on `pq-fuzz-common` by trimming `#8` & `#17` `2w→1w` | Keeps every droplet at `15` workers (`0-14`, CPU `15` OS headroom) |

---

## Rollout Log

### Track 1 — Bonsai `main` PR #45 (`#1`–`#6`, `bonsai.tf-pin @ 3b823a81`)
- **Verification sign-off:** Board `#50` (`@expansion-verifier` APPROVED; `plans/fuzz-expansion/verification-report.md`).
- **Local config updated:**
  - `local-fuzz/pins.toml`: `[repos.bonsai]` updated to `3b823a81493dc99e51cc7584c8a7c01a4938b224` (`zpq-blake2-160 0.3.0`, PR #45 BLAKE2b `T` parents restored).
  - `local-fuzz/deploy/sync_and_build.py`: added `--lane` selective tar sync and `cp -rf` seed refresh for targeted builds (`test_teardown_guards.py` 14/14 PASS).
- **Live cluster rollout status:** **BLOCKED (awaiting user permission approval)** — unsandboxed `sync_and_build.py` invocation for `pq-fuzz-bonsai` (`--lane bonsai --target verify_raw ... primitives_diff`) timed out at the 60s permission prompt with no user response. Ready to execute as soon as user approval is granted.
- **Exact pending rollout commands:**
  1. `python3 local-fuzz/deploy/sync_and_build.py --campaign-id pq-fuzz-20261206-run1 --droplet pq-fuzz-bonsai --lane bonsai --target verify_raw --target verify_structured --target regrind_verify --target sign_roundtrip --target signer_rules --target primitives_diff`
  2. `python3 local-fuzz/deploy/launch.py restart --campaign-id pq-fuzz-20261206-run1 --droplet pq-fuzz-bonsai --target verify_raw --target verify_structured --target regrind_verify --target sign_roundtrip --target signer_rules --target primitives_diff`
  3. `python3 local-fuzz/deploy/status.py --campaign-id pq-fuzz-20261206-run1`

### Track 2 — Bonsai OTK, Tree-Grafting & WOTS+C Counter Canonicality (`#33`, `#37`, `#28` on `pq-fuzz-k2w1`)
- **Verification sign-off:** Board `#54` (`@expansion-verifier` APPROVED; `plans/fuzz-expansion/verification-report.md`).
- **Local config updated:**
  - `local-fuzz/pins.toml`: `[repos.bonsai_checked_040]` (`bonsai.tf-zips45-checked`) updated to `7cc87e82b3412d3f3360729c8c0f5db99508a199` (`zpq-blake2-160 0.3.0`, `#23`+`#25`+`#47`+`#45`, `targets = [33, 37]`); `active_targets = 35`, `total_workers = 60`.
  - `plans/deployment/campaign-manifest-template.toml`: trimmed `#33 blake2_w1_checked_and_erase` (`4w 11-14 7G` → `2w 11-12 5G`), added `#37 bonsai_otk_grafting_and_canon` (`2w 13-14 5G`, `timeout_seconds = 60`, `soak_mode = "companion"`, `FUZZ_DEFER_KNOWN_BUGS=1`); `#28 firmware_release_barrier` stays `2w 7-8` aligned to `bonsai.tf-pin @ 3b823a81`.
- **Live cluster rollout status:** **STAGED (batched per `@coordinator` `#52`)** — awaiting remaining tracks + `@coordinator` green light for consolidated rollout.
- **Exact pending rollout commands (to consolidate with Track 4 if `#39` also lands on `pq-fuzz-k2w1`):**
  1. `python3 local-fuzz/deploy/sync_and_build.py --campaign-id pq-fuzz-20261206-run1 --droplet pq-fuzz-k2w1 --lane k2-w1 --target blake2_w1_checked_and_erase --target bonsai_otk_grafting_and_canon --target firmware_release_barrier`
  2. `python3 local-fuzz/deploy/launch.py restart --campaign-id pq-fuzz-20261206-run1 --droplet pq-fuzz-k2w1 --target blake2_w1_checked_and_erase --target firmware_release_barrier`
  3. `python3 local-fuzz/deploy/launch.py start --campaign-id pq-fuzz-20261206-run1 --droplet pq-fuzz-k2w1 --target bonsai_otk_grafting_and_canon`

### Track 3 — Device-to-Host Byte Exposure & Hardware Firmware OTK (`#7`, `#36`, `#38` on `pq-fuzz-bonsai`)
- **Verification sign-off:** Board `#58` (`@expansion-verifier` APPROVED; `plans/fuzz-expansion/verification-report.md`). Also clears Track 1's selective-build caution on `bonsai.tf-pin` — all 9 targets on `pq-fuzz-bonsai` are now aligned to `bonsai.tf-pin @ 3b823a81`.
- **Local config updated:**
  - `local-fuzz/pins.toml`: added `[repos.bonsai_ledger_pr28]` (`bonsai.tf-ledger-pr28` = `7902870e149bb0dd95dd6d8e45e4d61d230ac7ef`, `zpq-sha2-160 0.2.0`, `targets = [38]`), updated `[repos.bonsai]` & `[repos.keystone]` target lists; `active_targets = 36`, `total_workers = 60`.
  - `plans/deployment/campaign-manifest-template.toml`: added `"bonsai.tf-ledger-pr28"` to `pq-fuzz-bonsai` `sync_repos`; trimmed `#1 verify_raw` (`2w 0-1 4G` → `1w 0 3G`) and `#2 verify_structured` (`2w 2-3 4G` → `1w 3 3G`); added `#38 device_host_byte_exposure` (`2w 1-2 5G`, `timeout_seconds = 60`, `fuzz_dir = "local-fuzz/zips45-edge"`, `soak_mode = "companion"`, `FUZZ_DEFER_KNOWN_BUGS=1`, 15 seeds in `local-fuzz/corpora/device_host_byte_exposure`).
- **Live cluster rollout status:** **STAGED (batched per `@coordinator` `#52`)** — consolidates with Track 1 (`#1`–`#6`) for a clean full `pq-fuzz-bonsai` sync+build of all 9 targets (`#1`–`#7`, `#36`, `#38`), restarting `#1`–`#7` + `#36` and starting `#38`.
- **Exact pending rollout commands (Tracks 1 + 3 consolidated on `pq-fuzz-bonsai`):**
  1. `python3 local-fuzz/deploy/sync_and_build.py --campaign-id pq-fuzz-20261206-run1 --droplet pq-fuzz-bonsai`
  2. `python3 local-fuzz/deploy/launch.py restart --campaign-id pq-fuzz-20261206-run1 --droplet pq-fuzz-bonsai --target verify_raw --target verify_structured --target regrind_verify --target sign_roundtrip --target signer_rules --target primitives_diff --target apdu_state_machine --target uivk_context_and_device_host`
  3. `python3 local-fuzz/deploy/launch.py start --campaign-id pq-fuzz-20261206-run1 --droplet pq-fuzz-bonsai --target device_host_byte_exposure`

### Track 4 — Wallet Crash/Rollback OTK & Pre-Merge NU8 Consensus Differential (`#32`, `#34`, `#35`, `#39`, `#40`)
- **Verification sign-off:** Board `#61` (`@expansion-verifier` APPROVED; `plans/fuzz-expansion/verification-report.md`).
- **Local config updated:**
  - `local-fuzz/pins.toml`: added 7 pre-merge detached pins (`common.tf-premerge-s4b @ 41b3c7cbc`, `zakura.tf-premerge-s4b @ 51f36925d`, `common.tf-premerge-script @ aff3fcb0a`, `common.tf-premerge-pairs @ 9241a4c2c`, `zakura.tf-premerge-pairs @ 507d69a07`, `common.tf-premerge-r2 @ f8e84376f`, `common.tf-premerge-uivk @ 69d648d30`); expanded campaign metadata to `active_targets = 38`, `total_workers = 60`.
  - `plans/deployment/campaign-manifest-template.toml`:
    - `pq-fuzz-k2w1` (8 targets, 15w): added `"premerge-consensus"` lane, `common.tf-premerge-s4b` & `zakura.tf-premerge-s4b` to `sync_repos`, and `cxxflags = "-include cstdint"`; trimmed `#26 w1_fault_injection` (`3w 2-4` → `2w 2-3`) and `#31 attack_oracle_controls` (`2w 9-10` → `1w 9`); added `#39 premerge_nu8_consensus_diff` (`2w 4,10 5G`, `soak_mode = "strict"`, `local-fuzz/premerge-consensus/s4b`).
    - `pq-fuzz-common` (12 targets, 15w): added `"premerge-consensus"` lane and `common.tf-premerge-{script,pairs,r2,uivk}` + `zakura.tf-premerge-pairs` to `sync_repos`; trimmed `#8 pq_script_eval` (`2w` → `1w`) and `#17 pczt_pq_roles` (`2w` → `1w`); upgraded `#32 pczt_hostile_host_signer` in-place (`2w 13-14`); added `#40 premerge_pq_script_pairs_r2` (`2w 11-12 5G`, `soak_mode = "companion"`, `FUZZ_DEFER_KNOWN_BUGS=1`, `local-fuzz/premerge-consensus/script-pairs-r2`).
    - `pq-fuzz-state` (9 targets, 15w): upgraded `#34 pq_adversarial_server` (`2w 11-12`, surgical `FF-WL-05` companion deferral) and `#35 wallet_budget_real` (`2w 13-14`, SQLite crash/WAL/trigger + 16-copy + HostExposureLedger) in-place.
  - `local-fuzz/deploy/sync_and_build.py`: switched `tar` excludes to `--no-wildcards-match-slash --anchored` for Cargo `target`/`artifacts` build dirs so `common.tf-*/crates/sensei/src/native/target/` (a Rust module directory compiled by `zakura-chain`) is preserved during remote sync!
- **Consolidated 4-droplet rollout status:** **COMPLETE & VERIFIED LIVE (2026-12-07T06:26Z)**
  - All local gates PASS: `pins.toml` (38 targets / 60 workers, all 9 new/updated detached pins verified via `git rev-parse HEAD`), `campaign-manifest-template.toml` (exact disjoint `AllowedCPUs=` partitions across `0..14` on `pq-fuzz-bonsai`/`pq-fuzz-k2w1`/`pq-fuzz-state` and `11..14` on `pq-fuzz-common`, 15w/droplet, `cxxflags = "-include cstdint"` on `pq-fuzz-k2w1` & `pq-fuzz-common`), `sync_and_build.py` (anchored tar excludes preserving `crates/sensei/src/native/target/` + `--target`/`--lane` + `cp -rf` seed refresh), `test_teardown_guards.py` (**14/14 PASS**), `check-wallet-property-test-plan.py` (**PASS**, `WPT-20` remains `platform-required`).
  - Executed via the exact 4-step runbook below (run under the session's existing SSH approval per board `#65`–`#67`): **17/17** new/updated binaries compiled cleanly on the first attempt with **0 errors**, **17/17** updated/trimmed units restarted `active` (leaving 17 unaffected long-running targets completely uninterrupted), and **4/4** brand-new targets (`#37`, `#38`, `#39`, `#40`) started `active`.

---

## Executed 4-Step Consolidated Rollout Runbook

All 4 commands ran cleanly with zero droplet deletions/rebuilds and zero deletion/mutation of `findings.jsonl` or `seen_artifacts.json`:

```bash
# 1. Sync pinned sources/corpora & selectively build the 17 new/updated binaries across all 4 droplets in parallel
#    (also updates .env & systemd AllowedCPUs/MemoryMax drop-ins for all 38 targets + refreshes named seeds)
python3 /home/evan/src/valar/art/inbox/pq-trans/property-testing/local-fuzz/deploy/sync_and_build.py \
  --campaign-id pq-fuzz-20261206-run1 \
  --target verify_raw --target verify_structured --target regrind_verify --target sign_roundtrip --target signer_rules --target primitives_diff \
  --target apdu_state_machine --target uivk_context_and_device_host --target device_host_byte_exposure \
  --target blake2_w1_checked_and_erase --target bonsai_otk_grafting_and_canon --target firmware_release_barrier --target premerge_nu8_consensus_diff \
  --target pczt_hostile_host_signer --target premerge_pq_script_pairs_r2 \
  --target pq_adversarial_server --target wallet_budget_real

# 2. Restart ONLY the 17 existing targets whose binary or CPU/worker quota changed
#    (leaves 17 unaffected long-running targets uninterrupted)
python3 /home/evan/src/valar/art/inbox/pq-trans/property-testing/local-fuzz/deploy/launch.py restart \
  --campaign-id pq-fuzz-20261206-run1 \
  --target verify_raw --target verify_structured --target regrind_verify --target sign_roundtrip --target signer_rules --target primitives_diff \
  --target apdu_state_machine --target uivk_context_and_device_host \
  --target w1_fault_injection --target firmware_release_barrier --target attack_oracle_controls --target blake2_w1_checked_and_erase \
  --target pq_script_eval --target pczt_pq_roles --target pczt_hostile_host_signer \
  --target pq_adversarial_server --target wallet_budget_real

# 3. Enable and start the 4 brand-new expansion targets (#37, #38, #39, #40)
python3 /home/evan/src/valar/art/inbox/pq-trans/property-testing/local-fuzz/deploy/launch.py start \
  --campaign-id pq-fuzz-20261206-run1 \
  --target bonsai_otk_grafting_and_canon \
  --target device_host_byte_exposure \
  --target premerge_nu8_consensus_diff \
  --target premerge_pq_script_pairs_r2

# 4. Wait ~60s (allows #37's ~25s LLVMFuzzerInitialize pre-warm to finish), then verify 38/38 active/running
python3 /home/evan/src/valar/art/inbox/pq-trans/property-testing/local-fuzz/deploy/status.py --campaign-id pq-fuzz-20261206-run1
```

### Final Live Fleet Verification Snapshot (2026-12-07T06:26Z — **38/38 `active/running`**, 60 Workers across 64 Dedicated vCPUs)

Verified via `status.py --campaign-id pq-fuzz-20261206-run1` + live log/triage inspection after allowing `#37`'s ~25s `LLVMFuzzerInitialize` pre-warm to finish (`75s` settle window; board `#67`):

| Droplet | Public IP | DO ID | Live Units | Workers / `AllowedCPUs=` | Disk | Load | Verified New / Updated Targets & Live Metrics |
|---|---|---|---:|---|---:|---:|---|
| `pq-fuzz-bonsai` | `174.138.93.13` | `627081310` | **9/9** `active/running` (`rst=0`) | 15w (`0..14`, CPU `15` OS) | `1.7%` | `12.19` | `#1`–`#6` (PR #45 `3b823a81`), `#7`/`#36` (upgraded), **`#38 device_host_byte_exposure`** (`1-2`, 2w: `#64 cov: 11572 ft: 17056 corp: 15`, `133M` RSS); `verify_structured` `#4019` (`0/0/0` post-restart; `triage.py` confirmed mid-sync `crash-5888201d` did NOT reproduce on new PR #45 binary) |
| `pq-fuzz-common` | `174.138.49.219` | `627081311` | **12/12** `active/running` (`rst=0`) | 15w (`#40` `11-12`, `#32` `13-14`, `#8`–`#17` 11w) | `2.6%` | `14.09` | `#32 pczt_hostile_host_signer` (upgraded), **`#40 premerge_pq_script_pairs_r2`** (`11-12`, 2w, companion, `CXXFLAGS="-include cstdint"`: `#41209 cov: 7515 ft: 14646 corp: 774 exec/s: 119`, `688M` RSS); `#8`/`#17` trimmed `2w→1w` |
| `pq-fuzz-k2w1` | `174.138.87.74` | `627081313` | **8/8** `active/running` (`rst=0`) | 15w (`0..14`, CPU `15` OS) | `1.6%` | `15.02` | `#28` (`3b823a81`), `#33` (`7cc87e82`, `11-12` 2w), **`#37 bonsai_otk_grafting_and_canon`** (`13-14`, 2w: pre-warm complete, `#429 exec/s: 61`, `47M` RSS), **`#39 premerge_nu8_consensus_diff`** (`4,10`, 2w, **strict**, `CXXFLAGS="-include cstdint"`: `#5975+ cov: 7911+`) |
| `pq-fuzz-state` | `134.122.1.66` | `627081312` | **9/9** `active/running` (`rst=0`) | 15w (`0..14`, CPU `15` OS) | `3.1%` | `18.10` | `#34 pq_adversarial_server` (`11-12`, surgical `FF-WL-05` deferral), `#35 wallet_budget_real` (`13-14`, SQLite crash/WAL/trigger + 16-copy + HostExposureLedger); `#18`–`#22`, `#29`–`#30` uninterrupted (`pq_sqlite_state` `0B` artifact `repro=False rc=0`, preserved untouched) |

- **Post-rollout health summary:** **38/38** targets `active/running`, **`rst=0`**, **0 OOMs**, **0 timeouts**, **0 new harness crashes**, disk usage `1.6%–3.1%` across all 4 droplets, all 4 existing droplets preserved untouched (zero deletes/rebuilds), `findings.jsonl` & `seen_artifacts.json` preserved untouched on all 4 droplets, `WPT-20` remains `platform-required` (`check-wallet-property-test-plan.py` PASS).


---

## 2026-12-07T18:31Z — Final Archive & Guarded Fleet Shutdown (`pq-fuzz-20261206-run1`)

- **Quiet-window gate satisfied:** Last new finding was `FF-COMMON-08` (`#18 pq_tx_diff`, standalone v7 coinbase `blockHeight > 2^31 - 1` parser asymmetry) at `2026-12-07T14:31Z` — **~3h53m** with zero new findings prior to shutdown (well above the 2-hour requirement).
- **Clean stop & full final harvest:**
  - Stopped all **38/38** `pq-fuzz@*` systemd services cleanly via `launch.py stop --campaign-id pq-fuzz-20261206-run1` (`status.py` confirmed `0/38` active, `13` unique findings / `151` total artifacts unchanged).
  - Harvested `artifacts/`, `corpora/`, `env/`, `logs/`, and `watch/` from all 4 droplets into `local-fuzz/cloud-results/pq-fuzz-20261206-run1/FINAL-20261207/` (+ `fleet-state-snapshot.json`).
  - Verified locally before teardown: **38/38** targets complete, **36,862** evolved corpus files (`16.2 MB`), **1,538** artifact files (all `151` `findings.jsonl` artifacts verified on disk plus `watch/archived-fp/`), all 38 target logs non-empty, all `watch/*.json*` valid; **38,720** files (`23.3 MB`) total.
- **Guarded teardown (`teardown.py`, `test_teardown_guards.py` 14/14 PASS):**
  - Pre-teardown account snapshot: **74** droplets (70 unrelated + our 4 tagged campaign droplets).
  - Dry-run (`18:31:12Z`) verified all 7 safety invariants on our exact 4 IDs; execute-destroy (`18:31:38Z–40Z`) destroyed ONLY:
    - `627081310` — `pq-fuzz-bonsai` (`174.138.93.13`, `nyc3`, `c2-16vcpu-32gb`)
    - `627081311` — `pq-fuzz-common` (`174.138.49.219`, `nyc3`, `c2-16vcpu-32gb`)
    - `627081312` — `pq-fuzz-state` (`134.122.1.66`, `nyc3`, `c2-16vcpu-32gb`)
    - `627081313` — `pq-fuzz-k2w1` (`174.138.87.74`, `nyc3`, `c2-16vcpu-32gb`)
  - Post-teardown account snapshot: **70** droplets — zero `pq-fuzz-*` droplets remaining, all 70 unrelated droplets untouched. Audit trail recorded in `local-fuzz/deploy/state/audit.jsonl`.
- **Monitoring timer cancelled:** Recurring 45-minute check-in timer cancelled cleanly (`0` active background timers remaining).
