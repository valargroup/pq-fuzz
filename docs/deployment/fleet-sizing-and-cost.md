# Fleet Sizing, Target Packing, and Cost Model

This document derives the optimal DigitalOcean droplet types, droplet count, and per-target worker packing for the **29 active Rust libFuzzer targets** (`#1`–`#22` + `#25`–`#31`; Lightwalletd Go `#23`–`#24` deferred) from real measured build footprints and smoke-run telemetry recorded in [`../../local-fuzz/REPORT.md`](../../local-fuzz/REPORT.md).

---

## 1. Measured Resource Profile of the 29 Active Targets

### Compiled Disk & Linker Memory Footprint (Measured Locally on x86_64 ASan)

| Build Lane | Targets | `CARGO_TARGET_DIR` Size | Largest Binary (ASan + sancov) | Peak Build RAM |
|---|---:|---:|---:|---:|
| Bonsai 0.2.0 + Ledger (`local-fuzz/{bonsai,ledger}`) | 7 (`1–7`) | **598 MiB** | `apdu_state_machine` (30 MiB), `verify_raw` (29 MiB) | ~3 GiB |
| Common (`local-fuzz/common`) | 10 (`8–17`) | **1.7 GiB** | `v7_tx_roundtrip` (50 MiB), `pq_model` (32 MiB) | ~5 GiB |
| Stage E K2/W1 + Firmware (`local-fuzz/k2-w1`) | 5 (`25–28, 31`) | ~1.5 GiB (est.) | ~35–50 MiB | ~4 GiB |
| Zakura + Wallet + Budget (`local-fuzz/{zakura,wallet}`) | 7 (`18–22, 29–30`) | **7.0 GiB** | **`pq_index_reorg` (465 MiB)**, `pq_sqlite_state` (221 MiB), `pq_tx_diff` (109 MiB) | **~16–22 GiB** (RocksDB + C++ + ASan link) |

**Key takeaway #1:** Only the Zakura+Wallet lane needs >16 GiB RAM at link time (`pq_index_reorg` links RocksDB + `zakura-state` + ASan into a 465 MiB binary). Giving that lane a **32 GiB droplet (`c2-16vcpu-32gb`)** avoids OOM kills during builds AND gives plenty of RSS headroom during fuzzing, while Bonsai, K2/W1, and Common build and run comfortably on **16 GiB droplets (`c2-8vcpu-16gb`)**.

### Runtime Target Classes

| Class | Targets | Typical Speed (per worker) | RSS / Worker | Hardware Sensitivity |
|---|---|---:|---:|---|
| **Class A — Fast Pure CPU (19 targets)** | `1, 2, 3, 6, 8, 9, 10, 11, 13, 14, 15, 16, 17, 18, 19, 21, 29, 30, 31` | 500 – 10,000+ exec/s | 150 – 500 MiB | Pure dedicated CPU clock; tiny disk I/O; benefits modestly from `sha_ni` on `1,2,3,6,14,18,31`. |
| **Class B — SHA-256 / Signing / Fault-Heavy (8 targets)** | `4, 5, 7, 12, 25, 26, 27, 28` | 2 – 50 exec/s | 300 – 800 MiB | **Strongly `sha_ni`-sensitive (~2–3× faster with SHA-NI).** Each checked signature runs 2 full passes + verify + canonical check. Benefits directly from `-fork=2` on slow targets (`26, 27`). |
| **Class C — Heavy Stateful DB / RocksDB & SQLite (2 targets)** | `20` (`pq_index_reorg`), `22` (`pq_sqlite_state`) | 1 – 3 exec/s | **1.5 – 3.5 GiB** | **RAM + NVMe I/O sensitive.** Target 20 opens 3 RocksDB instances per exec (needs `ASAN_OPTIONS=detect_leaks=0` for RocksDB C FFI 1B leak and fast NVMe scratch). Target 22 runs SQLite + Tokio + HTTP/2 gRPC mock. Needs `-fork=3..4` to reach deep stateful coverage over 24–72h. |

---

## 2. DigitalOcean Tier Comparison (Per-vCPU Economics & Pitfalls)

Prices verified against current DigitalOcean schedules (billed per second, 60s minimum, monthly cap at 672 hours):

| Tier & Slug | vCPU / RAM / Disk | $/hr | $/24h | $/7d | $/vCPU-hr | Verdict for Fuzzing |
|---|---|---:|---:|---:|---:|---|
| Basic Regular `s-8vcpu-16gb` | 8 shared / 16 GiB / 320 GiB SSD | $0.143 | $3.43 | $24.00 | $0.0179 | **Avoid.** Shared CPU steal + DO throttles sustained 100% CPU; older CPUs often lack `sha_ni`. |
| Basic Premium AMD `s-8vcpu-16gb-amd` | 8 shared EPYC / 16 GiB / 320 GiB NVMe | $0.167 | $4.00 | $28.00 | $0.0208 | **Caution (short bursts only).** Has `sha_ni` + fast NVMe, but sustained 100% CPU on Basic shared droplets risks hypervisor throttling and unpredictable `%st` steal over multi-day soaks. |
| CPU-Optimized Regular `c-8` / `c-16` / `c-32` | 8/16/32 dedicated / 16/32/64 GiB / 100/200/400 GiB SSD | $0.25 / $0.50 / $1.00 | $6 / $12 / $24 | $42 / $84 / $168 | $0.0313 | **Fallback only.** Zero CPU steal, but Regular `c-*` frequently provisions older Intel Cascade Lake CPUs **without `sha_ni`** (cutting Bonsai exec/s by 2–3×) and gives half the disk of `c2-*`. |
| **CPU-Optimized Premium Intel `c2-8vcpu-16gb` / `c2-16vcpu-32gb`** | **8/16 dedicated / 16/32 GiB / 200/400 GiB NVMe** | **$0.28 / $0.56** | **$6.71 / $13.43** | **$47 / $94** | **$0.0350** | **Best overall bang-for-buck.** Dedicated zero-steal cores (24/7 100% load explicitly supported), newer Intel CPUs with `sha_ni`/AVX-512, 2× NVMe disk vs `c-*`, for only +12% over `c-*`. |
| General Purpose `g-8vcpu-32gb` | 8 dedicated / 32 GiB / 250 GiB SSD | $0.375 | $9.00 | $63.00 | $0.0469 | Only needed if a workload demands 4 GiB/vCPU; `c2-16vcpu-32gb` gives 2× the vCPUs + 400 GiB NVMe for $0.56/hr (far better fuzz throughput). |

**Why `c2-*` wins on actual executions per dollar:**
A Bonsai/K2-W1 signing or fault-injection fuzzer on a `c2-*` host with `sha_ni` runs ~2.5× faster than on a non-SHA-NI `c-*` host while costing only 1.12× more per hour — roughly **2.2× more fuzz executions per dollar**, plus 0% CPU steal and 2× NVMe capacity.

*(Optional cross-architecture check for Release Gate 10: if you also want non-SHA-NI verification timings, run a separate 15-minute benchmark on a single `c-8` after confirming `sha_ni` is absent — do not hobble a 72h fuzz campaign on it.)*

---

## 3. Why 3–4 Droplets Beats 1 Giant Droplet or 29 Small Droplets

- **Why not 1 droplet (`c2-32vcpu-64gb`)?**
  - Single blast radius: a RocksDB temp-dir leak or ASan OOM in `pq_index_reorg` can disrupt all 28 other fuzzers.
  - Regional capacity: `c2-32vcpu-64gb` is more frequently out of stock in `nyc1`/`nyc3`/`sfo3` than `c2-8vcpu-16gb` and `c2-16vcpu-32gb`.
  - No early teardown: once fast targets (like `pq_spending_input_scan` or `primitives_diff`) plateau after 6–12 hours, you still pay for all 32 vCPUs while waiting on slow stateful/fault targets.
- **Why not 29 droplets (1 per target)?**
  - Linear pricing stops helping below `c2-2vcpu-4gb` (and `pq_index_reorg` won't even link in 4 GiB RAM), while creating 29× the SSH, corpus-sync, monitoring, and crash-triage overhead.
- **Why 3 or 4 lane-aligned droplets is optimal:**
  - Zero per-vCPU price penalty (`c2-*` pricing is strictly linear in vCPUs).
  - Each droplet matches one build workspace (`bonsai`, `k2-w1`, `common`, `zakura+wallet`), keeping compile times short (~5–15 min) and disk usage isolated.
  - Each lane can be started, refreshed on a new PR commit, or torn down independently.

---

## 4. Concrete Fleet Topologies and Target Packing

### Recommended Option A: 4-Droplet Zero-Rotation Fleet (40 Dedicated vCPUs — `$1.40/hr` | `$33.57/24h` | `$100.71/72h`)

Every high-priority target runs continuously with zero rotation, and the slowest fault/stateful targets get multi-process `-fork` parallelism:

| Droplet Name | Slug | vCPU / RAM / NVMe | $/hr | Assigned Targets | Concurrency Plan (leaving 1–2 vCPU OS headroom) | Peak Est. RSS |
|---|---|---|---:|---|---|---:|
| `pq-fuzz-bonsai` | `c2-8vcpu-16gb` | 8 / 16 GiB / 200 GiB | $0.28 | **7 targets:** `1..7` (`verify_raw`, `verify_structured`, `regrind_verify`, `sign_roundtrip`, `signer_rules`, `primitives_diff`, `apdu_state_machine`) | 7 simultaneous processes (1 vCPU each); 1 spare vCPU for OS/rsync | ~3.5 GiB |
| `pq-fuzz-k2w1` | `c2-8vcpu-16gb` | 8 / 16 GiB / 200 GiB | $0.28 | **5 targets:** `25, 26, 27, 28, 31` (`k2_w1_candidate_diff`, `w1_fault_injection`, `canonical_and_common_faults`, `firmware_release_barrier`, `attack_oracle_controls`) | 7 workers: `-fork=2` on `26` & `27`, 1 worker each on `25, 28, 31`; 1 spare vCPU | ~4.5 GiB |
| `pq-fuzz-common` | `c2-8vcpu-16gb` | 8 / 16 GiB / 200 GiB | $0.28 | **10 targets:** `8..17` (`pq_script_eval`, `pq_vs_legacy`, `pq_model`, `pq_spending_input_scan`, `pq_context_framing`, `v7_tx_roundtrip`, `v7_pq_sighash_diff`, `unified_address_pq`, `ufvk_uivk_decode`, `pczt_pq_roles`) | 7 continuous slots (`8, 9, 10, 13, 14, 15, 17`) + 1 rotating slot (`11, 12, 16`, 30m slices — these 3 saturate fast) | ~3.5 GiB |
| `pq-fuzz-state` | `c2-16vcpu-32gb` | 16 / 32 GiB / 400 GiB | $0.56 | **7 targets:** `18, 19, 20, 21, 22, 29, 30` (`pq_tx_diff`, `pq_consensus_check`, `pq_index_reorg`, `pool_and_deriv`, `pq_sqlite_state`, `signing_budget_owner`, `offline_grants_and_traces`) | 13 workers: **`-fork=4` on `20` (`pq_index_reorg`)**, **`-fork=4` on `22` (`pq_sqlite_state`)**, 1 worker each on `18, 19, 21, 29, 30`; 3 spare vCPUs for RocksDB compaction/OS | ~22–24 GiB |
| **Total** | **3× `c2-8` + 1× `c2-16`** | **40 vCPU / 80 GiB / 1.0 TB** | **$1.40** | **All 29 active targets** | **35 concurrent fuzz workers** | — |

### Recommended Option B: 3-Droplet Sweet-Spot Fleet (32 Dedicated vCPUs — `$1.12/hr` | `$26.86/24h` | `$80.57/72h`)

Best when you want minimum spend while still isolating the heavy RocksDB/SQLite droplet (or before Targets 25–31 are built):
- Merge `pq-fuzz-bonsai` + `pq-fuzz-k2w1` onto one `c2-8vcpu-16gb` (running 7 continuous high-value crypto/fault targets `2, 3, 5, 7, 25, 26, 27` + 1 rotating slot across `1, 4, 6, 28, 31`), keep `pq-fuzz-common` (`c2-8vcpu-16gb`) and `pq-fuzz-state` (`c2-16vcpu-32gb`).
- If launching **today with Targets 1–22 only**, this 3-droplet fleet has **zero rotation on Bonsai (7/8 vCPUs)** and **4× `-fork` on both RocksDB (`#20`) and SQLite (`#22`)**!

### Option C: 1-Droplet Overnight Validation Sprint (16 Dedicated vCPUs — `$0.56/hr` | `$13.43/24h`)

- `1 × c2-16vcpu-32gb` running 2 × 12-hour waves (Wave 1: Targets `1..14`; Wave 2: Targets `15..22, 25..31` with `-fork=2` on `20, 22`). Ideal as a cheap dry run to validate automation and harvest initial cloud corpora before scaling to 3–4 droplets.

### Option D: 4-Droplet Deep Pre-Freeze Soak (64 Dedicated vCPUs — `$2.24/hr` | `$53.71/24h` | `$161.14/72h`)

- Upgrade all 4 lanes to `c2-16vcpu-32gb` (`bonsai`, `k2w1`, `common`, `state`): zero rotation across all 10 Common targets, `-fork=3` on every K2/W1 fault/canonicality target, and `-fork=4` on `pq_index_reorg` & `pq_sqlite_state`.

---

## 5. Recommended Campaign Phasing (Maximum Bug-Finding per Dollar)

Coverage in libFuzzer follows a steep log curve: ~80% of edge coverage happens in the first 1–4 hours, while deep stateful/fault bugs show up over 12–72 hours. Phasing saves >50% vs. leaving all droplets running flat for a week:

1. **Phase 1 — 6-hour Shakedown (3 or 4 droplets, ~$6.70–$8.40):**
   - Run 60s strict gate on every target to confirm all known defects reproduce cleanly on cloud pins.
   - Switch to companion / `-ignore_crashes=1` mode for 6 hours, harvest corpora & any new crashes, triage immediately.
   - Fast Class A targets (`1, 6, 11, 12, 16, 21`) typically plateau here.
2. **Phase 2 — 24–48-hour Focused Soak (tear down saturated lanes, ~$27–$54):**
   - Keep `pq-fuzz-common` (`pq_model`, `v7_tx_roundtrip`, `v7_pq_sighash_diff`, `pczt_pq_roles`), `pq-fuzz-k2w1` (`w1_fault_injection`, `canonical_and_common_faults`, `firmware_release_barrier`), and `pq-fuzz-state` (`pq_index_reorg`, `pq_sqlite_state`, `signing_budget_owner`, `offline_grants_and_traces`) running continuously.
   - Periodically run `-merge=1` to compact corpora and sync minimized artifacts back locally.
3. **Phase 3 — Post-Fix Strict Regression Campaign (12–24 hours, ~$13–$27):**
   - After bug fixes land (`common-2/3/5/7/10`, `N-B1`, K2/W1 integration, monotonic budget anchor), bump pins and run **strict mode** across all 29 targets with carried corpora; target verdict is **29 / 29 PASS** with zero artifacts.
