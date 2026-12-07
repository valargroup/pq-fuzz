#!/usr/bin/env python3
"""Bootstrap Ubuntu 24.04 fuzz droplets with Rust nightly, cargo-fuzz, systemd units, and crash watcher."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import subprocess
import sys
from typing import Any

from fleet_lib import (
    DEFAULT_MANIFEST,
    DEPLOY_DIR,
    load_fleet_state,
    load_manifest,
    ssh_base_args,
)

REMOTE_DIR = DEPLOY_DIR / "remote"


def bootstrap_droplet(rec: dict[str, Any], manifest: dict[str, Any], slack_webhook: str) -> tuple[str, bool, str]:
    name = rec["name"]
    ip = rec["public_ipv4"]
    nightly = manifest["rust_nightly"]
    cf_ver = manifest["cargo_fuzz_version"]
    state_root = manifest["state_root"]

    script = f"""set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
# Wait for first-boot cloud-init / unattended-upgrades apt locks cleanly
for _i in $(seq 1 60); do
  if ! fuser /var/lib/dpkg/lock-frontend /var/lib/apt/lists/lock >/dev/null 2>&1; then
    break
  fi
  sleep 3
done
apt-get -o DPkg::Lock::Timeout=180 update -qq
apt-get -o DPkg::Lock::Timeout=180 install -y -qq --no-install-recommends \\
  build-essential clang llvm lld pkg-config cmake git curl rsync \\
  libssl-dev libclang-dev libsqlite3-dev ca-certificates python3 tmux htop

id -u fuzz >/dev/null 2>&1 || useradd -m -s /bin/bash fuzz
mkdir -p "{state_root}"/{{src,target,corpora,artifacts,logs,scratch,bin,env,watch}}
chown -R fuzz:fuzz "{state_root}"

# Install Rust toolchain + cargo-fuzz under fuzz user (idempotent)
su - fuzz -c '
  set -euo pipefail
  if [ ! -x "$HOME/.cargo/bin/rustup" ]; then
    curl --proto "=https" --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain none
  fi
  source "$HOME/.cargo/env"
  rustup toolchain install {nightly} --profile minimal --component llvm-tools-preview
  rustup default {nightly}
  if ! cargo +{nightly} fuzz --version 2>/dev/null | grep -q "{cf_ver}"; then
    cargo +{nightly} install cargo-fuzz --version {cf_ver} --locked
  fi
  rustc --version
  cargo fuzz --version
'
"""
    proc = subprocess.run(
        [*ssh_base_args("root", ip, connect_timeout=20), "bash -s"],
        input=script,
        text=True,
        capture_output=True,
    )
    if proc.returncode != 0:
        return name, False, f"apt/rustup failed (rc={proc.returncode}):\n{proc.stdout[-2000:]}\n{proc.stderr[-2000:]}"

    # Upload helper scripts & systemd units
    uploads = [
        (REMOTE_DIR / "run-one-target.sh", f"{state_root}/bin/run-one-target.sh", "0755", "fuzz:fuzz"),
        (REMOTE_DIR / "pq-fuzz-watch.py", f"{state_root}/bin/pq-fuzz-watch.py", "0755", "root:root"),
        (REMOTE_DIR / "pq-fuzz@.service", "/etc/systemd/system/pq-fuzz@.service", "0644", "root:root"),
        (REMOTE_DIR / "pq-fuzz-watch.service", "/etc/systemd/system/pq-fuzz-watch.service", "0644", "root:root"),
        (REMOTE_DIR / "pq-fuzz-watch.timer", "/etc/systemd/system/pq-fuzz-watch.timer", "0644", "root:root"),
    ]
    for src, dst, mode, owner in uploads:
        content = src.read_text(encoding="utf-8")
        p = subprocess.run(
            [
                *ssh_base_args("root", ip, connect_timeout=15),
                f"cat > {dst} && chmod {mode} {dst} && chown {owner} {dst}",
            ],
            input=content,
            text=True,
            capture_output=True,
        )
        if p.returncode != 0:
            return name, False, f"upload {dst} failed: {p.stderr}"

    watch_env = f"STATE_ROOT={state_root}\n"
    if slack_webhook:
        watch_env += f"PQ_FUZZ_SLACK_WEBHOOK={slack_webhook}\n"
    p2 = subprocess.run(
        [
            *ssh_base_args("root", ip, connect_timeout=15),
            f"cat > {state_root}/env/watch.env && chmod 0600 {state_root}/env/watch.env && systemctl daemon-reload && systemctl enable --now pq-fuzz-watch.timer",
        ],
        input=watch_env,
        text=True,
        capture_output=True,
    )
    if p2.returncode != 0:
        return name, False, f"systemd reload/timer failed: {p2.stderr}"

    tail = "\n".join(proc.stdout.strip().splitlines()[-4:])
    return name, True, tail


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Bootstrap all droplets in the active PQ fuzz campaign.")
    parser.add_argument("--campaign-id", default=None)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--slack-webhook", default="", help="Optional Slack incoming webhook for unique findings")
    parser.add_argument("--droplet", action="append", dest="droplets", help="Restrict to named droplet(s)")
    args = parser.parse_args(argv)

    _, state = load_fleet_state(args.campaign_id)
    manifest = load_manifest(args.manifest)
    recs = list(state["droplets"].values())
    if args.droplets:
        wanted = set(args.droplets)
        recs = [r for r in recs if r["name"] in wanted]

    print(f"Bootstrapping {len(recs)} droplet(s) in parallel...")
    ok_all = True
    with ThreadPoolExecutor(max_workers=len(recs)) as ex:
        futs = [ex.submit(bootstrap_droplet, r, manifest, args.slack_webhook) for r in recs]
        for fut in futs:
            name, ok, msg = fut.result()
            tag = "OK" if ok else "FAIL"
            print(f"=== {name}: {tag} ===")
            print(msg)
            if not ok:
                ok_all = False
    return 0 if ok_all else 1


if __name__ == "__main__":
    raise SystemExit(main())
