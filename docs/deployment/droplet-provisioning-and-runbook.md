# DigitalOcean Provisioning and Campaign Runbook

Operational runbook for deploying, monitoring, harvesting, and tearing down the **29 active Rust libFuzzer targets** (`#1`–`#22` + `#25`–`#31`; Lightwalletd Go `#23`–`#24` deferred) on DigitalOcean Droplets. Aligns with Valar's existing `doctl` provisioning conventions in `zakura/.github/workflows/scripts/do_provision.py` (regions `nyc1`, `sfo3`, `nyc3`; mandatory tagging at creation; strict teardown).

---

## 1. Conventions & Safety Guardrails

- **Regions (ordered preference):** `nyc1`, `sfo3`, `nyc3` (pick ONE region for the entire fleet so droplets share a VPC for free 10 Gbps private networking if distributing binaries).
- **Mandatory creation tag:** apply `--tag-names pq-fuzz-campaign` at `doctl compute droplet create` time so every droplet is trivially listable and sweepable. Never create untagged droplets.
- **Image:** `ubuntu-24-04-x64` (standard LTS; glibc compatible with Rust nightly + RocksDB C++ toolchain).
- **Disk hygiene (`tool-6`):** put ALL builds, corpora, artifacts, and logs on the NVMe root disk under `/var/lib/pq-fuzz` (never `/tmp` or `/dev/shm`). Exception: `pq_index_reorg` (#20) opens 3 tiny RocksDB directories per exec and deletes them immediately — pointing its per-exec `TMPDIR` to a bounded 4 GiB `/var/lib/pq-fuzz/scratch/pq_index_reorg` directory on NVMe keeps I/O fast without touching `/tmp` tmpfs.
- **Zero secrets on droplets:** fuzz droplets test deterministic/synthetic keys and public/private source code only. Never copy real signing keys, wallet seeds, or production credentials onto fuzz droplets. Use a dedicated deploy key or `rsync` tarballs from the workstation so no GitHub write tokens live on the droplets.

---

## 2. Provisioning the Fleet (`doctl`)

Example for the **4-Droplet Zero-Rotation Fleet** (`3 × c2-8vcpu-16gb` + `1 × c2-16vcpu-32gb` = 40 dedicated vCPUs, `$1.40/hr`; drop `pq-fuzz-k2w1` for the 3-droplet `$1.12/hr` fleet):

```bash
REGION="nyc3" # matches zakura-sim-nov06 VPC if taking it over; fallback: nyc1, sfo3
SSH_KEY_FP="be:60:7e:f6:51:d6:e1:c3:aa:47:e0:b1:c6:d4:a8:66" # Valar DO key `evan` (ID 56505483)
TAG="pq-fuzz-campaign"
IMAGE="ubuntu-24-04-x64"
export DIGITALOCEAN_ACCESS_TOKEN="${VALAR_DO_TOKEN:?set VALAR_DO_TOKEN}"

# Verify no stale campaign droplets exist first
doctl compute droplet list --tag-name "${TAG}"

# Deep Pre-Freeze Hybrid (reuse zakura-sim-nov06 for Common+State, add 2x c2-16vcpu-32gb for SHA-NI Crypto+K2/W1):
for name in pq-fuzz-bonsai pq-fuzz-k2w1; do
  doctl compute droplet create "${name}" \
    --region "${REGION}" --image "${IMAGE}" --size c2-16vcpu-32gb \
    --ssh-keys "${SSH_KEY_FP}" --tag-names "${TAG}" --enable-monitoring --wait
done

# Or Pure c2 Deep Pre-Freeze (4x c2-16vcpu-32gb after deleting zakura-sim-nov06):
# for name in pq-fuzz-bonsai pq-fuzz-k2w1 pq-fuzz-common pq-fuzz-state; do ...

# Record IPs
doctl compute droplet list --tag-name "${TAG}" --format ID,Name,PublicIPv4,PrivateIPv4,Region,Status,Tags
```

### Mandatory Hardware Check (Right After Boot)

Confirm every droplet has **`sha_ni`**, dedicated CPU (0% steal), and disk-backed NVMe before spending time compiling:

```bash
for ip in $DROPLET_IPS; do
  ssh -o StrictHostKeyChecking=accept-new "root@${ip}" '
    echo "=== $(hostname) ==="
    lscpu | grep -E "Model name|CPU\(s\):|Flags" | head -n 3
    grep -qm1 sha_ni /proc/cpuinfo && echo "SHA_NI=YES" || echo "SHA_NI=NO (RECREATE!)"
    df -h /
    free -h
  '
done
```

If any droplet prints `SHA_NI=NO` (rare on `c2-*`, common on regular `c-*`), delete and recreate it in the fallback region (`sfo3` or `nyc3`) before building.

---

## 3. One-Time Droplet Bootstrap

Run on each droplet (or pass via `--user-data-file` cloud-init):

```bash
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends \
  build-essential clang llvm lld pkg-config cmake git curl rsync \
  libssl-dev libclang-dev libsqlite3-dev ca-certificates python3 tmux htop

# Dedicated non-root user & NVMe state tree
id -u fuzz >/dev/null 2>&1 || useradd -m -s /bin/bash fuzz
mkdir -p /var/lib/pq-fuzz/{src,target,corpora,artifacts,logs,scratch,bin}
chown -R fuzz:fuzz /var/lib/pq-fuzz

# Pin the exact Rust nightly + cargo-fuzz 0.13.2 recorded in local-fuzz/pins.toml
su - fuzz -c '
  curl --proto "=https" --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain none
  source "$HOME/.cargo/env"
  rustup toolchain install nightly-2026-07-15 --profile minimal --component llvm-tools-preview
  rustup default nightly-2026-07-15
  cargo +nightly-2026-07-15 install cargo-fuzz --version 0.13.2 --locked
'
```

*(Note: pin the exact nightly matching `local-fuzz/pins.toml` and `zakura/scripts/suite_fuzz_run.py` so ASan/SanitizerCoverage behavior is reproducible across workstation and droplets.)*

---

## 4. Syncing Sources & Building (Per-Lane vs. Build-Once)

### Recommended Default: Build Only Each Droplet's Own Lane

Each droplet receives only `local-fuzz/` + the read-only pinned repo(s) for its lane via `tar -cf - ... | ssh ...` or `scp` from the workstation (`rsync` is not installed on the local workstation, though installed on droplets for VPC transfers; zero git credentials needed on droplets):

- `pq-fuzz-bonsai`: `local-fuzz/{bonsai,ledger,corpora,pins.toml}` + `bonsai.tf-pin`
- `pq-fuzz-k2w1`: `local-fuzz/{k2-w1,bonsai,ledger,corpora,pins.toml}` + `bonsai.crypto-{w1,cs-k2-w1,top-k2-w1}` + `keystone3-firmware.bf`
- `pq-fuzz-common`: `local-fuzz/{common,corpora,pins.toml}` + `common.tf-fuzz-pin`
- `pq-fuzz-state`: `local-fuzz/{zakura,wallet,corpora,pins.toml}` + `zakura.tf-fuzz-pin` + `wallet-libraries.tf-fuzz-pin`

Build all binaries for the lane up front (with `CARGO_TARGET_DIR=/var/lib/pq-fuzz/target`, `CXXFLAGS="-include cstdint"`, and `RUSTFLAGS="-C link-arg=-fuse-ld=lld"` for fast linking of `pq_index_reorg`):

```bash
# Example on pq-fuzz-state (16 vCPU / 32 GiB):
export CARGO_TARGET_DIR=/var/lib/pq-fuzz/target
export TMPDIR=/var/lib/pq-fuzz/scratch
export CXXFLAGS="-include cstdint"
export CARGO_BUILD_JOBS=12

cd /var/lib/pq-fuzz/src/local-fuzz/zakura
for t in pq_tx_diff pq_consensus_check pq_index_reorg; do
  cargo +nightly fuzz build --fuzz-dir . --codegen-units 16 "$t"
done

cd /var/lib/pq-fuzz/src/local-fuzz/wallet
for t in pool_and_deriv pq_sqlite_state signing_budget_owner offline_grants_and_traces; do
  cargo +nightly fuzz build --fuzz-dir . --codegen-units 16 "$t"
done
```

### Alternative: Build-Once on `pq-fuzz-state` (32 GiB) & Distribute Over VPC

If all droplets run identical `ubuntu-24-04-x64`, you can compile all 29 release fuzz binaries on `pq-fuzz-state` (`c2-16vcpu-32gb`) and `rsync` `/var/lib/pq-fuzz/target/x86_64-unknown-linux-gnu/release/<target>` (~1.5 GiB total) to the other droplets over their `10.x.x.x` VPC PrivateIPv4 addresses ($0 transfer cost, ~2 seconds per droplet).

---

## 5. Two-Stage Execution Policy (Strict Gate → Companion Soak)

Several targets (`15, 16, 17, 20` and Stage E probes `25, 28, 29`) intentionally expose **known unfixed defects** on current `origin/main` pins. Running them in strict stop-on-first-crash mode would halt a 72-hour droplet in under 1 second! Use this exact two-stage sequence on every droplet:

1. **Stage 1 — 60-Second Strict Verification Gate (before soak):**
   - Replay saved minimized artifacts + run a 60s strict check (`FUZZ_DEFER_KNOWN_BUGS` unset) to verify the cloud binary reproduces every known defect identically to local verification.
2. **Stage 2 — Continuous Multi-Hour Soak (`systemd` supervised):**
   - Run clean targets (`1–14, 18–19, 21–22, 26, 27, 30, 31`) in **strict mode** with `-ignore_crashes=0` (or `-fork=N -ignore_crashes=1` when using libFuzzer fork mode so one crash doesn't kill sibling workers, while recording every unique crash artifact under `/var/lib/pq-fuzz/artifacts/<target>/`).
   - Run targets with known unfixed defects (`15–17, 20, 25, 28, 29`) with `FUZZ_DEFER_KNOWN_BUGS=1` (or `PQ_INDEX_REORG_AVOID_NB1=1` on `#20`) so libFuzzer hunts **new** panics, memory bugs, and unknown oracle disagreements for the full 24–72h window.

### `systemd` Template Unit (`/etc/systemd/system/pq-fuzz@.service`)

```ini
[Unit]
Description=Bonsai PQ LibFuzzer Target (%i)
After=network.target

[Service]
Type=simple
User=fuzz
Group=fuzz
WorkingDirectory=/var/lib/pq-fuzz
EnvironmentFile=/var/lib/pq-fuzz/env/%i.env
# Hard safety caps so no single target can starve the droplet
MemoryMax=4500M
OOMPolicy=kill
Nice=5
ExecStart=/var/lib/pq-fuzz/bin/run-one-target.sh %i
Restart=on-failure
RestartSec=10
StandardOutput=append:/var/lib/pq-fuzz/logs/%i.log
StandardError=append:/var/lib/pq-fuzz/logs/%i.log

[Install]
WantedBy=multi-user.target
```

Where `/var/lib/pq-fuzz/env/<target>.env` sets `BIN_PATH`, `CORPUS_DIR`, `ARTIFACT_DIR`, `MAX_TOTAL_TIME`, `FORK_WORKERS`, `RSS_LIMIT_MB`, `MAX_LEN`, `ASAN_OPTIONS`, and any target-specific env var (`FUZZ_DEFER_KNOWN_BUGS=1`, `PQ_INDEX_REORG_AVOID_NB1=1`) directly from [`campaign-manifest-template.toml`](campaign-manifest-template.toml).

---

## 6. Monitoring, Periodic Harvest, and Crash Triage

### Live Fleet Health Check (from Workstation, 1 Command)

```bash
for host in $DROPLET_IPS; do
  ssh "root@${host}" '
    echo "=== $(hostname) | load=$(cut -d" " -f1-3 /proc/loadavg) | disk=$(df -h / | awk "NR==2{print \$5}") ==="
    systemctl list-units "pq-fuzz@*" --no-pager --plain | awk "{print \$1, \$3, \$4}"
    find /var/lib/pq-fuzz/artifacts -type f -name "crash-*" -o -name "oom-*" -o -name "timeout-*" | sed "s/^/  ARTIFACT: /"
    for f in /var/lib/pq-fuzz/logs/*.log; do
      [ -f "$f" ] || continue
      printf "  %-30s %s\n" "$(basename "$f")" "$(grep -E "cov:|DONE|pulse|stat::" "$f" | tail -n 1)"
    done
  '
done
```

### Periodic Harvest & Corpus Compaction (Every 6–12 Hours & Before Teardown)

1. **Pull new crash/timeout/OOM artifacts immediately** (never wait until campaign end; uses `tar | ssh` / `scp` since `rsync` is absent on the workstation):
   ```bash
   mkdir -p "./cloud-results/${RUN_ID}/${name}/"{artifacts,logs}
   ssh "fuzz@${host}" 'tar -C /var/lib/pq-fuzz -czf - artifacts logs' \
     | tar -C "./cloud-results/${RUN_ID}/${name}" -xzf -
   ```
2. **Compact corpora on the droplet before final sync** (`-merge=1` shrinks thousands of redundant corpus files down to the minimal coverage-maximizing set):
   ```bash
   mkdir -p "/var/lib/pq-fuzz/corpora-merged/${target}"
   "${BIN}" -merge=1 "/var/lib/pq-fuzz/corpora-merged/${target}" "/var/lib/pq-fuzz/corpora/${target}"
   ```
3. **Minimize & verify every newly discovered crash locally** against the exact pinned revision (`-minimize_crash=1 -max_total_time=120`), verify deterministic 1-run replay (`-runs=1`), and open/update the owning repo's fix issue with the minimized artifact, context, and both oracle verdicts.

---

## 7. Mandatory Teardown Checklist (Zero Leaked Spend)

1. Stop all fuzz services (`systemctl stop 'pq-fuzz@*'`) so corpora flush cleanly.
2. Run `-merge=1` and `rsync` final merged corpora, artifacts, logs, and `pins.toml` back to local disk.
3. Destroy all campaign droplets by tag:
   ```bash
   doctl compute droplet list --tag-name pq-fuzz-campaign --format ID --no-header \
     | xargs -r doctl compute droplet delete -f
   ```
4. **Verify zero remaining resources:**
   ```bash
   doctl compute droplet list --tag-name pq-fuzz-campaign
   doctl compute volume list
   ```
   Both commands must show zero campaign droplets and zero leftover volumes.
