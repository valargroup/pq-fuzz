#!/usr/bin/env python3
"""Minimize and deterministically replay a crash artifact on its droplet with FUZZ_TRACE=1."""

from __future__ import annotations

import argparse
import shlex
import subprocess
import sys

from fleet_lib import load_fleet_state, ssh_base_args


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Minimize and replay a remote crash artifact with full backtrace and FUZZ_TRACE=1."
    )
    parser.add_argument("--droplet", required=True, help="Droplet name (e.g. pq-fuzz-state)")
    parser.add_argument("--target", required=True, help="Target name (e.g. pq_index_reorg)")
    parser.add_argument("--artifact", required=True, help="Artifact filename inside /var/lib/pq-fuzz/artifacts/<target>/")
    parser.add_argument("--minimize-secs", type=int, default=60)
    parser.add_argument("--campaign-id", default=None)
    args = parser.parse_args(argv)

    _, state = load_fleet_state(args.campaign_id)
    rec = state["droplets"].get(args.droplet)
    if not rec:
        raise SystemExit(f"Droplet {args.droplet!r} not in fleet state")

    ip = rec["public_ipv4"]
    t = shlex.quote(args.target)
    art = shlex.quote(args.artifact)
    secs = int(args.minimize_secs)

    script = f"""set -euo pipefail
source /var/lib/pq-fuzz/env/{t}.env
ART="/var/lib/pq-fuzz/artifacts/{t}/{art}"
MIN="${{ART}}.min"
export TMPDIR="/var/lib/pq-fuzz/scratch/{t}"
export RUST_BACKTRACE=full
export FUZZ_TRACE=1
export ASAN_SYMBOLIZER_PATH=/usr/bin/llvm-symbolizer
export ASAN_OPTIONS="symbolize=1:abort_on_error=1:detect_leaks=${{DETECT_LEAKS:-1}}"

echo "=== Original artifact: $ART ($(stat -c%s "$ART") bytes) ==="
"$BIN_PATH" -minimize_crash=1 -max_total_time={secs} -exact_artifact_path="$MIN" -detect_leaks="${{DETECT_LEAKS:-1}}" "$ART" || true

REPLAY="$ART"
if [ -f "$MIN" ]; then
  echo "=== Minimized artifact: $MIN ($(stat -c%s "$MIN") bytes) ==="
  REPLAY="$MIN"
fi
echo "=== Deterministic replay with FUZZ_TRACE=1 + RUST_BACKTRACE=full ==="
"$BIN_PATH" "$REPLAY" -runs=1 -detect_leaks="${{DETECT_LEAKS:-1}}" || true
echo "=== Hex dump (first 256 bytes) ==="
xxd -l 256 "$REPLAY" || hexdump -C -n 256 "$REPLAY"
"""
    p = subprocess.run(
        [*ssh_base_args("root", ip, connect_timeout=20), "bash -s"],
        input=script,
        text=True,
    )
    return p.returncode


if __name__ == "__main__":
    raise SystemExit(main())
