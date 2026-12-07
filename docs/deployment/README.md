# DigitalOcean Fuzzing Deployment Plans

Scope: deploy and run the **29 active Rust libFuzzer targets** (`#1`–`#22` implemented in [`../../local-fuzz/`](../../local-fuzz/) + `#25`–`#31` Stage E `WPT-01`..`WPT-20` expansion in [`../wpt-fuzz-expansion.md`](../wpt-fuzz-expansion.md)) across DigitalOcean Droplets.

**Deferred for now:** Targets `#23` (`FuzzPqAddressParse`) and `#24` (`FuzzV7TxParse`) for `lightwalletd` Go remain archived in `local-fuzz/lightwalletd/` and are excluded from active droplet campaigns until the Go branch is rebased onto the 33-byte `0x04` receiver and post-PR-#765 v7 transaction header.

## Documents in This Directory

| File | Purpose |
|---|---|
| [`fleet-sizing-and-cost.md`](fleet-sizing-and-cost.md) | Measured binary/RAM/disk footprints, target workload classes, why dedicated `c2-*` beats shared `s-*` and older `c-*`, exact 1-/3-/4-droplet target packing, and hourly/24h/72h/7d cost tables. |
| [`droplet-provisioning-and-runbook.md`](droplet-provisioning-and-runbook.md) | Step-by-step `doctl` provisioning (aligned with Valar's `nyc1`/`sfo3`/`nyc3` & tag/reaper conventions), SHA-NI CPU gate, build/sync layout, `systemd` supervision, strict-gate → companion-soak workflow, artifact harvesting, and teardown. |
| [`campaign-manifest-template.toml`](campaign-manifest-template.toml) | Machine-readable fleet and per-target configuration for all 29 active Rust targets (droplet assignment, `-fork`/`-rss_limit_mb`/`-max_len`/`-detect_leaks`, strict vs. companion flags). |

## TL;DR — Recommended Fleet & Bang-for-Your-Buck Choice

1. **Use DigitalOcean CPU-Optimized Premium Intel (`c2-*`), NOT Basic shared (`s-*`) and NOT older Regular (`c-*`):**
   - **Avoid Basic shared (`s-8vcpu-16gb-amd`):** DigitalOcean monitors shared hosts for sustained 100% CPU utilization and throttles or degrades noisy VMs (`%st` steal). Shared droplets are fine for bursty web servers, not 24h–7d libFuzzer campaigns.
   - **Prefer `c2-*` over `c-*`:** `c2-*` costs only **+12%** over `c-*` ($0.0350 vs. $0.0313 per dedicated vCPU-hr), gives **2× NVMe storage** (200 GiB per 8 vCPUs vs. 100 GiB), and lands on newer Intel CPUs with **`sha_ni`**, which delivers **~2–3× more executions/sec** on Bonsai SHA-256 signing and fault-injection targets.
   - **Linear pricing means splitting costs $0 extra:** `2 × c2-8vcpu-16gb` costs the exact same per hour as `1 × c2-16vcpu-32gb` ($0.5595/hr), so grouping into 3–4 droplets isolates RocksDB/ASan OOM blast radius and lets you tear down saturated lanes early at zero per-core premium.

2. **Recommended fleet options (all 29 active Rust targets, zero Lightwalletd Go):**

| Fleet Profile | Droplets | Total Compute | $/hr | 24h Sprint | 72h Weekend | 7d Pre-Freeze | Best For |
|---|---|---|---:|---:|---:|---:|---|
| **Starter (1 droplet)** | `1 × c2-16vcpu-32gb` | 16 vCPU, 32 GiB, 400 GiB NVMe | **$0.56** | **$13.43** | $40.29 | $94.00 | First end-to-end cloud test / cheap overnight campaign (2 rotating waves). |
| **Sweet Spot (3 droplets)** | `2 × c2-8vcpu-16gb` + `1 × c2-16vcpu-32gb` | 32 vCPU, 64 GiB, 800 GiB NVMe | **$1.12** | **$26.86** | **$80.57** | **$188.00** | **Best overall bang-for-buck.** 3 isolated lanes (Crypto+K2/W1, Common, Stateful Node/Wallet/Budget); 32 GiB RAM for RocksDB+SQLite build & `-fork=4`. |
| **Zero-Rotation (4 droplets)** | `3 × c2-8vcpu-16gb` + `1 × c2-16vcpu-32gb` | 40 vCPU, 80 GiB, 1.0 TB NVMe | **$1.40** | **$33.57** | **$100.71** | **$235.00** | **Optimal full-parallelism fleet.** Separates Bonsai 0.2.0 (`1–7`), Stage E K2/W1 (`25–28, 31`), Common (`8–17`), and Stateful (`18–22, 29–30`) with multi-worker `-fork` on slow targets. |
| **Deep Soak (4 droplets)** | `4 × c2-16vcpu-32gb` | 64 vCPU, 128 GiB, 1.6 TB NVMe | **$2.24** | **$53.71** | **$161.14** | **$376.00** | Maximum pre-freeze coverage: 1–4 dedicated libFuzzer workers per target across all 29 targets simultaneously. |

*(DigitalOcean bills per second with a 60-second minimum, capped at the monthly rate; destroy droplets immediately after corpus harvest so you only pay for active hours.)*

## Prerequisites & Existing Droplet Audit (2026-12-06)

### Existing Fuzzing Droplets Found Under `VALAR_DO_TOKEN`

Audited all 71 active droplets under `VALAR_DO_TOKEN`. Only **one** property-testing / v2 P2P (`bpv1`) fuzzing droplet exists:

- **`zakura-sim-nov06`** (ID `616687825`, IP `159.65.41.34`, private `10.70.0.7`, `nyc3`, slug `c-32`, 32 vCPU / 64 GiB RAM / 400 GiB disk, `$1.00/hr` = `$672/mo`, tags `evan,goal-nov06,property-testing`, `Intel Xeon Platinum 8280` — **`SHA_NI=NO`**).
- **Status:** 100% idle (`load 0.00`) since Nov 24–28 (`198 GiB` used of `387 GiB`). **Destroyed on 2026-12-06** (`doctl compute droplet delete 616687825 --force`) after confirming all results were archived locally and `BUG-001` (`bpv1-28`) was already fixed in `c1bf9f22b1` (`#2707`).
- **Results examined & verified saved locally:**
  - `bpv1_peer` (`9952a04a4e`): **284,169,282 runs** across 32 workers, **0 crashes** — `peer-campaign-final.tar.zst` (SHA-256 `c7df4e13...`) matches [`art/inbox/zakura/bpv1/experiments/bpv1-fuzz-9952a04a4e/peer-campaign-final.tar.zst`](../../../../zakura/bpv1/experiments/bpv1-fuzz-9952a04a4e/peer-campaign-final.tar.zst) byte-for-byte.
  - `bpv1_block` (`9952a04a4e`): all 14 crashes hit the same `bpv1-28` invariant (`held (5) + pending (0) > k (4)`) — all 14 crash inputs match [`art/inbox/zakura/bpv1/fuzz/BUG-001/crashes/`](../../../../zakura/bpv1/fuzz/BUG-001/crashes/) byte-for-byte, and the invariant was already fixed + regression-tested (`bpv1_28_pull_budget_binds_only_a_collecting_block`) in `c1bf9f22b1` (`#2707`).
  - `bpv1-property-9952a04a4e`: `Native exit 0`, `Simulator exit 0` — already archived under `art/inbox/zakura/bpv1/experiments/bpv1-property-9952a04a4e/`.
  - `routine/state/runs/20261114T060335Z-ccb62f0621a5`: 16 sim/wire targets complete with 0 new findings (3 `slow-unit` bundles all `not-reproduced`) — JSON summaries saved to `smoke-results/zakura-sim-nov06-archive/routine/`.

### Selected Deep Pre-Freeze Fleet & Pre-Launch Checklist

1. **Selected fleet:** Pure `c2` Deep Pre-Freeze (**4 × `c2-16vcpu-32gb`** in `nyc3` / `nyc1` — 64 dedicated vCPUs, 128 GiB RAM, 1.6 TB NVMe, `SHA_NI=YES` on all 4 hosts, `$2.24/hr`, tagged `pq-fuzz-campaign`).
2. **Stage E Targets `#25`–`#31` + upgrades (`#2, #7, #21, #22`):** currently planned in [`../wpt-fuzz-expansion.md`](../wpt-fuzz-expansion.md), not yet coded in Rust. Decide whether to (a) implement and locally smoke-verify `#25`–`#31` first, then launch all 29 targets together, or (b) launch `#1`–`#22` on the fleet immediately and deploy `#25`–`#31` onto `pq-fuzz-k2w1` once coded.
3. **Refresh pins onto latest `origin/main`:** bump `common.tf-fuzz-pin` (`1e80812d8` → `ae5f68ebe`, `#822` 170 KiB cap, updating `refinterp.rs` to `174_080`) and `zakura.tf-fuzz-pin` (`9dc9578e04` → `c9ec2bbcfb`, `#2930`/`#2932` pinning `common@ae5f68ebe`).
4. **Confirmed Valar DO credentials & SSH key:** `DIGITALOCEAN_ACCESS_TOKEN="$VALAR_DO_TOKEN"`, SSH key `evan` (ID `56505483`, MD5 fingerprint `be:60:7e:f6:51:d6:e1:c3:aa:47:e0:b1:c6:d4:a8:66`), workstation transfers via `scp` / `tar | ssh` (`rsync` not installed on workstation).
