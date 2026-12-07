#!/usr/bin/env python3
"""Harvest artifacts, triage traces, logs, watch snapshots, and optionally merged corpora."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import datetime as dt
from pathlib import Path
import subprocess
from typing import Any

from fleet_lib import RESULTS_DIR, load_fleet_state, ssh_base_args


def harvest_droplet(
    rec: dict[str, Any],
    out_root: Path,
    *,
    merge_corpora: bool = False,
    include_corpora: bool = False,
) -> tuple[str, bool, str]:
    name = rec["name"]
    ip = rec["public_ipv4"]
    dst = out_root / name
    dst.mkdir(parents=True, exist_ok=True)

    include = ["artifacts", "watch", "logs", "env"]
    if include_corpora:
        include.append("corpora")
    if merge_corpora:
        merge_script = r"""set -euo pipefail
mkdir -p /var/lib/pq-fuzz/corpora-merged
for envf in /var/lib/pq-fuzz/env/*.env; do
  [ -f "$envf" ] || continue
  source "$envf"
  t="$(basename "$envf" .env)"
  mkdir -p "/var/lib/pq-fuzz/corpora-merged/$t"
  TMPDIR="/var/lib/pq-fuzz/scratch/$t" ASAN_OPTIONS="detect_leaks=0" \
    "$BIN_PATH" -merge=1 "/var/lib/pq-fuzz/corpora-merged/$t" "$CORPUS_DIR" >/dev/null 2>&1 || true
done
"""
        p_m = subprocess.run(
            [*ssh_base_args("root", ip, connect_timeout=20), "bash -s"],
            input=merge_script,
            text=True,
            capture_output=True,
        )
        if p_m.returncode != 0:
            return name, False, f"corpus merge failed: {p_m.stderr[-1000:]}"
        include.append("corpora-merged")

    tar_targets = " ".join(include)
    p_ssh = subprocess.Popen(
        [*ssh_base_args("root", ip, connect_timeout=20), f"tar -C /var/lib/pq-fuzz -czf - {tar_targets}"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    p_tar = subprocess.Popen(
        ["tar", "-C", str(dst), "-xzf", "-"],
        stdin=p_ssh.stdout,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    assert p_ssh.stdout is not None
    p_ssh.stdout.close()
    _, tar_err = p_tar.communicate()
    ssh_err = p_ssh.stderr.read() if p_ssh.stderr else b""
    p_ssh.wait()
    if p_ssh.returncode != 0 or p_tar.returncode != 0:
        return (
            name,
            False,
            f"harvest failed ssh_rc={p_ssh.returncode} tar_rc={p_tar.returncode}\n"
            f"ssh_err={ssh_err.decode(errors='replace')[-1000:]}\n"
            f"tar_err={tar_err.decode(errors='replace')[-1000:]}",
        )
    return name, True, str(dst)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Harvest artifacts, logs, and watch snapshots from all droplets.")
    parser.add_argument("--campaign-id", default=None)
    parser.add_argument("--merge-corpora", action="store_true", help="Also run libFuzzer -merge=1 and pull compacted corpora")
    parser.add_argument("--include-corpora", action="store_true", help="Pull raw /var/lib/pq-fuzz/corpora (all evolved seeds) directly")
    parser.add_argument("--out-dir", type=Path, default=None)
    args = parser.parse_args(argv)

    _, state = load_fleet_state(args.campaign_id)
    ts = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out_root = args.out_dir or (RESULTS_DIR / state["campaign_id"] / ts)
    out_root.mkdir(parents=True, exist_ok=True)

    recs = list(state["droplets"].values())
    ok_all = True
    with ThreadPoolExecutor(max_workers=max(1, len(recs))) as ex:
        futs = [
            ex.submit(
                harvest_droplet,
                r,
                out_root,
                merge_corpora=args.merge_corpora,
                include_corpora=args.include_corpora,
            )
            for r in recs
        ]
        for fut in futs:
            name, ok, msg = fut.result()
            print(f"[harvest] {name}: {'OK' if ok else 'FAIL'} -> {msg}")
            if not ok:
                ok_all = False
    return 0 if ok_all else 1


if __name__ == "__main__":
    raise SystemExit(main())
