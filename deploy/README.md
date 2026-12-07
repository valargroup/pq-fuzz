# DigitalOcean PQ Fuzz Fleet Operations (`deploy/`)

Executable provisioning, bootstrapping, building, monitoring, crash-triage, and ultra-guarded teardown scripts for the **Deep Pre-Freeze 4-droplet cluster** (`4 × c2-16vcpu-32gb` = 64 dedicated vCPUs, 128 GiB RAM, 1.6 TB NVMe, `$2.24/hr`, **38 active Rust libFuzzer targets** across **60 parallel workers**).

## Portable Path Resolution

- `manifest.toml` at the repository root is the default campaign manifest (`DEFAULT_MANIFEST`).
- Pinned upstream repositories are resolved by `fleet_lib.resolve_pins_dir()` in order:
  1. `--pins-dir <path>` CLI argument
  2. `PQ_FUZZ_PINS_DIR` environment variable
  3. `./vendor-pins/` (populated via `python3 scripts/fetch_pinned_repos.py`)
  4. `../` (sibling worktrees alongside this repository, if present)
- Seed corpora default to `./corpora/` if present, otherwise the evolved archive in `./results/pq-fuzz-20261206-run1/corpora/`.
- Live fleet state (`deploy/state/fleet-*.json`, `current_campaign.txt`, `audit.jsonl`) is gitignored; archived state and audit logs for completed campaigns live under `results/<campaign-id>/metadata/`.

## Droplet Deletion Safety Guarantees (`teardown.py`)

`teardown.py` is engineered so it is **impossible** to accidentally delete any non-campaign droplet in the DigitalOcean account:

1. **Dry-run by default:** invoking `teardown.py` without `--execute-destroy --confirm-campaign=<EXACT_ID> --i-verified-fleet-state` performs zero destructive calls.
2. **No tag-only bulk deletes:** `teardown.py` NEVER lists droplets by tag to construct a delete list and NEVER passes `--tag-name` to `doctl compute droplet delete`. It ONLY considers droplet IDs recorded in `deploy/state/fleet-<campaign-id>.json` when `provision.py` created them.
3. **Two-phase 7-invariant verification on EVERY droplet before ANY delete:**
   - Strict numeric DO ID equality
   - Strict `pq-fuzz-` name prefix + exact name match + protected-name denylist (`prod`, `mainnet`, `testnet`, `validator`, `rpc`, `seed`, `bootnode`, `explorer`, `lightwalletd`, `sim`, `zakura`, `zebra`, `wallet`, `indexer`, `monitor`, `backup`, `nov06`, etc.)
   - **Exact tag set equality:** live droplet tags MUST equal `{"pq-fuzz-campaign", "<campaign-id>"}` (refuses droplets with missing OR extra/foreign tags)
   - Exact `created_at` timestamp match (blocks recycled names)
   - Exact `region`, `size_slug`, and `public_ipv4` match
   - Hard upper bound of `<= 6` droplets
   - If **any** droplet fails **any** check, the entire run aborts with **zero** deletions.
4. **`provision.py` never deletes droplets** (even if a host lacks `sha_ni`; it only records status).
5. **Audit log:** every provision, dry-run, refusal, and deletion is logged to `deploy/state/audit.jsonl`.
6. **Verified by unit tests:** run `python3 deploy/test_teardown_guards.py -v` (14/14 guard tests).

## Standard Lifecycle

```bash
export VALAR_DO_TOKEN=...
# Optional: override SSH key fingerprint for a different DO account
# export PQ_FUZZ_SSH_KEY_FP="aa:bb:..."

# 0. Populate ./vendor-pins from pins.toml (or symlink existing sibling worktrees)
python3 scripts/fetch_pinned_repos.py

# 1. Provision 4x c2-16vcpu-32gb droplets tagged pq-fuzz-campaign + <campaign-id>
python3 deploy/provision.py --campaign-id pq-fuzz-20261208-run2

# 2. Bootstrap Ubuntu 24.04 + nightly-2026-07-15 + cargo-fuzz 0.13.2 + systemd + 60s watcher
python3 deploy/bootstrap.py

# 3. Sync harnesses + pinned sources + seed corpora via tar|ssh and compile all 38 targets in parallel
python3 deploy/sync_and_build.py

# 4. Launch all 38 targets (60 parallel libFuzzer workers) + 60s deduplicating watcher
python3 deploy/launch.py start

# 5. Monitor fleet health, coverage, exec/s, and deduplicated findings
python3 deploy/status.py

# 6. Minimize & deterministically replay any crash with RUST_BACKTRACE=full + FUZZ_TRACE=1
python3 deploy/triage.py --droplet pq-fuzz-state --target pq_adversarial_server --artifact crash-<sha1>

# 7. Harvest artifacts, triage traces, logs, and optionally raw or -merge=1 compacted corpora
python3 deploy/harvest.py --include-corpora

# 8. Ultra-guarded teardown (dry-run first!)
python3 deploy/teardown.py --campaign-id pq-fuzz-20261208-run2
```
