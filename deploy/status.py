#!/usr/bin/env python3
"""Fleet health, coverage, and deduplicated findings monitor across all PQ fuzz droplets."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import subprocess
import sys
from typing import Any

from fleet_lib import load_fleet_state, ssh_base_args


def poll_droplet(rec: dict[str, Any], *, refresh: bool = True) -> dict[str, Any]:
    name = rec["name"]
    ip = rec["public_ipv4"]
    refresh_cmd = "python3 /var/lib/pq-fuzz/bin/pq-fuzz-watch.py; " if refresh else ""
    remote_cmd = (
        f"{refresh_cmd}"
        "cat /var/lib/pq-fuzz/watch/health.json 2>/dev/null || echo '{}'; "
        "echo '---FINDINGS_DELIM---'; "
        "cat /var/lib/pq-fuzz/watch/findings.jsonl 2>/dev/null || true"
    )
    p = subprocess.run(
        [*ssh_base_args("root", ip, connect_timeout=15), remote_cmd],
        text=True,
        capture_output=True,
    )
    if p.returncode != 0:
        return {
            "name": name,
            "ip": ip,
            "ok": False,
            "error": (p.stderr or p.stdout).strip()[-500:],
            "health": {},
            "findings": [],
        }
    parts = p.stdout.split("---FINDINGS_DELIM---", 1)
    health_raw = parts[0].strip() or "{}"
    findings_raw = parts[1].strip() if len(parts) > 1 else ""
    try:
        health = json.loads(health_raw)
    except Exception:
        health = {"raw": health_raw[:500]}
    findings: list[dict[str, Any]] = []
    for line in findings_raw.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            findings.append(json.loads(line))
        except Exception:
            pass
    return {
        "name": name,
        "ip": ip,
        "ok": True,
        "health": health,
        "findings": findings,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check live status and findings across all PQ fuzz droplets.")
    parser.add_argument("--campaign-id", default=None)
    parser.add_argument("--no-refresh", action="store_true", help="Read cached health.json without running watcher first")
    parser.add_argument("--json", action="store_true", dest="as_json")
    parser.add_argument("--fail-on-issue", action="store_true")
    args = parser.parse_args(argv)

    _, state = load_fleet_state(args.campaign_id)
    recs = list(state["droplets"].values())

    results: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=max(1, len(recs))) as ex:
        futs = [ex.submit(poll_droplet, r, refresh=not args.no_refresh) for r in recs]
        for fut in futs:
            results.append(fut.result())
    results.sort(key=lambda r: r["name"])

    if args.as_json:
        print(json.dumps({"campaign_id": state["campaign_id"], "droplets": results}, indent=2))
        return 0

    total_units = 0
    active_units = 0
    unhealthy_units: list[str] = []
    all_findings: list[dict[str, Any]] = []

    print(f"=== PQ Fuzz Fleet Status ({state['campaign_id']}) ===")
    for r in results:
        if not r["ok"]:
            print(f"\n[UNREACHABLE] {r['name']} ({r['ip']}): {r['error']}")
            unhealthy_units.append(f"{r['name']}:unreachable")
            continue
        h = r["health"]
        load = " ".join(h.get("loadavg") or [])
        disk = f"{h.get('disk_used_pct', '?')}% of {h.get('disk_total_gb', '?')}G"
        units = h.get("units") or []
        act = sum(1 for u in units if u.get("active") == "active")
        total_units += len(units)
        active_units += act
        print(
            f"\n[{r['name']}] ip={r['ip']} load=({load}) disk={disk} "
            f"units={act}/{len(units)} artifacts={h.get('total_artifacts', 0)} "
            f"unique_sigs={h.get('unique_signatures', 0)}"
        )
        for u in units:
            mem_mb = round((u.get("memory_bytes") or 0) / (1024 * 1024))
            age = f"{u['log_age_secs']}s" if u.get("log_age_secs") is not None else "n/a"
            st = f"{u.get('active')}/{u.get('sub')}"
            flag = ""
            if u.get("active") != "active":
                flag = " [DOWN]"
                unhealthy_units.append(f"{r['name']}/{u['target']}={st}")
            elif u.get("log_age_secs") is not None and u["log_age_secs"] > 600:
                flag = " [STALE_LOG]"
            print(
                f"  {u['target']:<28} {st:<16} rst={u.get('restarts', 0):<2} "
                f"rss={mem_mb:>4}M age={age:>7} art={u.get('artifact_count', 0):<3}{flag}"
            )
            if u.get("last_stat"):
                print(f"      {u['last_stat']}")
        all_findings.extend(r["findings"])

    unique_findings = [f for f in all_findings if f.get("unique_signature")]
    print(f"\n=== Summary: {active_units}/{total_units} targets active | {len(unique_findings)} unique findings ({len(all_findings)} total artifacts) ===")
    if unique_findings:
        print("\n--- Unique Findings ---")
        for f in unique_findings:
            print(
                f"  * [{f.get('hostname')}] {f.get('target')} ({f.get('kind')}, {f.get('size_bytes')}B) "
                f"sig={f.get('signature')} repro={f.get('reproduced')} rc={f.get('exit_code')}\n"
                f"    summary:  {f.get('summary')}\n"
                f"    artifact: {f.get('artifact_path')}"
            )

    if args.fail_on_issue and (unhealthy_units or unique_findings):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
