#!/usr/bin/env python3
"""Start, restart, or stop all 38 pq-fuzz@<target> systemd services across the fleet."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import subprocess
from typing import Any

from fleet_lib import DEFAULT_MANIFEST, load_fleet_state, load_manifest, ssh_base_args


def control_droplet(
    rec: dict[str, Any],
    targets: list[dict[str, Any]],
    action: str,
) -> tuple[str, bool, str]:
    name = rec["name"]
    ip = rec["public_ipv4"]
    units = [f"pq-fuzz@{t['name']}.service" for t in targets]
    if not units:
        return name, True, "no targets"

    unit_str = " ".join(units)
    if action == "start":
        cmd = f"systemctl enable --now {unit_str} pq-fuzz-watch.timer && systemctl start pq-fuzz-watch.service"
    elif action == "restart":
        cmd = f"systemctl restart {unit_str} && systemctl start pq-fuzz-watch.service"
    elif action == "stop":
        cmd = f"systemctl stop {unit_str}"
    else:
        raise ValueError(f"Unknown action: {action}")

    p = subprocess.run(
        [*ssh_base_args("root", ip, connect_timeout=20), cmd],
        text=True,
        capture_output=True,
    )
    if p.returncode != 0:
        return name, False, f"{action} failed (rc={p.returncode}): {p.stderr[-1500:]}"

    p2 = subprocess.run(
        [
            *ssh_base_args("root", ip, connect_timeout=15),
            f"systemctl is-active {unit_str} || true",
        ],
        text=True,
        capture_output=True,
    )
    states = p2.stdout.strip().splitlines()
    summary = ", ".join(f"{t['name']}={st}" for t, st in zip(targets, states))
    return name, True, summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Start/restart/stop PQ fuzz services across the fleet.")
    parser.add_argument("action", choices=["start", "restart", "stop"])
    parser.add_argument("--campaign-id", default=None)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--droplet", action="append", dest="droplets")
    parser.add_argument("--target", action="append", dest="targets")
    args = parser.parse_args(argv)

    _, state = load_fleet_state(args.campaign_id)
    manifest = load_manifest(args.manifest)
    by_droplet: dict[str, list[dict[str, Any]]] = {}
    for t in manifest["targets"]:
        if args.targets and t["name"] not in set(args.targets):
            continue
        by_droplet.setdefault(t["droplet"], []).append(t)

    recs = list(state["droplets"].values())
    if args.droplets:
        wanted = set(args.droplets)
        recs = [r for r in recs if r["name"] in wanted]

    ok_all = True
    with ThreadPoolExecutor(max_workers=len(recs)) as ex:
        futs = [ex.submit(control_droplet, r, by_droplet.get(r["name"], []), args.action) for r in recs]
        for fut in futs:
            name, ok, msg = fut.result()
            print(f"[{args.action}] {name}: {'OK' if ok else 'FAIL'} — {msg}")
            if not ok:
                ok_all = False
    return 0 if ok_all else 1


if __name__ == "__main__":
    raise SystemExit(main())
