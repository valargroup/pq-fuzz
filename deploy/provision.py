#!/usr/bin/env python3
"""Provision the 4-droplet PQ fuzzing cluster on DigitalOcean.

Safety properties:
- Never deletes any droplet (even on hardware mismatch; only records status).
- Validates every droplet name against the `pq-fuzz-` prefix and protected-name denylist.
- Tags every droplet with BOTH `pq-fuzz-campaign` AND `<campaign_id>` at creation.
- Refuses to proceed if an existing droplet with the same name does NOT carry both exact tags.
- Persists every created droplet's exact numeric ID, name, region, size, IPs, created_at,
  and tags to state/fleet-<campaign_id>.json + state/audit.jsonl.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from typing import Any

from fleet_lib import (
    DEFAULT_MANIFEST,
    MAX_FLEET_DROPLETS,
    REQUIRED_COMMON_TAG,
    audit_event,
    load_manifest,
    run_doctl,
    save_fleet_state,
    ssh_base_args,
    utc_now,
    validate_campaign_id,
    validate_droplet_name_safe,
)


def list_all_account_droplets() -> list[dict[str, Any]]:
    proc = run_doctl(["compute", "droplet", "list", "--output", "json"], check=True)
    return json.loads(proc.stdout) if proc.stdout.strip() else []


def extract_ips(droplet: dict[str, Any]) -> tuple[str, str]:
    pub = ""
    priv = ""
    for net in (droplet.get("networks") or {}).get("v4") or []:
        if net.get("type") == "public" and not pub:
            pub = net.get("ip_address", "")
        elif net.get("type") == "private" and not priv:
            priv = net.get("ip_address", "")
    return pub, priv


def create_one_droplet(
    *,
    name: str,
    size: str,
    region: str,
    image: str,
    ssh_key_fp: str,
    campaign_id: str,
) -> dict[str, Any]:
    validate_droplet_name_safe(name)
    validate_campaign_id(campaign_id)
    tags = f"{REQUIRED_COMMON_TAG},{campaign_id}"
    proc = run_doctl(
        [
            "compute",
            "droplet",
            "create",
            name,
            "--region",
            region,
            "--image",
            image,
            "--size",
            size,
            "--ssh-keys",
            ssh_key_fp,
            "--tag-names",
            tags,
            "--enable-monitoring",
            "--wait",
            "--output",
            "json",
        ],
        check=True,
    )
    created = json.loads(proc.stdout)
    droplet = created[0] if isinstance(created, list) else created
    pub, priv = extract_ips(droplet)
    region_obj = droplet.get("region")
    region_slug = region_obj.get("slug", region) if isinstance(region_obj, dict) else str(region_obj or region)
    record = {
        "id": str(droplet["id"]),
        "name": droplet["name"],
        "region": region_slug,
        "size_slug": droplet.get("size_slug", size),
        "public_ipv4": pub,
        "private_ipv4": priv,
        "created_at": droplet["created_at"],
        "tags": sorted(droplet.get("tags") or [REQUIRED_COMMON_TAG, campaign_id]),
        "campaign_id": campaign_id,
        "ssh_key_fp": ssh_key_fp,
    }
    audit_event("provision_created_droplet", record)
    return record


def wait_for_ssh_and_check_hw(rec: dict[str, Any], timeout_secs: int = 180) -> dict[str, Any]:
    ip = rec["public_ipv4"]
    deadline = time.time() + timeout_secs
    last_err = ""
    while time.time() < deadline:
        proc = subprocess.run(
            [
                *ssh_base_args("root", ip, connect_timeout=10),
                (
                    "echo HOST=$(hostname); "
                    "lscpu | grep -E 'Model name|CPU\\(s\\):' | head -n 2; "
                    "grep -qm1 sha_ni /proc/cpuinfo && echo SHA_NI=YES || echo SHA_NI=NO; "
                    "df -h / | awk 'NR==2{print \"DISK=\" $2 \" used=\" $5}'; "
                    "free -h | awk '/^Mem:/{print \"MEM=\" $2}'"
                ),
            ],
            capture_output=True,
            text=True,
        )
        if proc.returncode == 0 and "SHA_NI=" in proc.stdout:
            lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
            sha_ni = any(ln == "SHA_NI=YES" for ln in lines)
            return {"ssh_ready": True, "sha_ni": sha_ni, "hw_lines": lines}
        last_err = (proc.stderr or proc.stdout).strip()
        time.sleep(5)
    return {"ssh_ready": False, "sha_ni": False, "error": last_err}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Provision tagged PQ fuzzing droplets on DigitalOcean.")
    parser.add_argument("--campaign-id", required=True, help="Unique campaign tag (e.g. pq-fuzz-20261206-run1)")
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--region", default=None, help="Override DigitalOcean region (default: first in manifest)")
    parser.add_argument("--ssh-key-fp", default=None, help="Override DigitalOcean SSH key fingerprint (or set PQ_FUZZ_SSH_KEY_FP)")
    parser.add_argument("--skip-hw-check", action="store_true")
    args = parser.parse_args(argv)

    validate_campaign_id(args.campaign_id)
    manifest = load_manifest(args.manifest)
    droplets_spec: dict[str, dict[str, Any]] = manifest["droplets"]
    if len(droplets_spec) > MAX_FLEET_DROPLETS:
        raise SystemExit(f"Refused: manifest defines {len(droplets_spec)} droplets (> cap {MAX_FLEET_DROPLETS})")

    for name in droplets_spec:
        validate_droplet_name_safe(name)

    region = args.region or manifest["regions_priority"][0]
    image = manifest["image"]
    ssh_key_fp = args.ssh_key_fp or os.environ.get("PQ_FUZZ_SSH_KEY_FP") or manifest["ssh_key_fp"]
    expected_tags = {REQUIRED_COMMON_TAG, args.campaign_id}

    existing_all = list_all_account_droplets()
    existing_by_name = {d["name"]: d for d in existing_all}

    to_create: list[tuple[str, dict[str, Any]]] = []
    adopted: dict[str, dict[str, Any]] = {}
    for name, spec in droplets_spec.items():
        if name in existing_by_name:
            d = existing_by_name[name]
            live_tags = set(d.get("tags") or [])
            if live_tags != expected_tags:
                raise SystemExit(
                    f"REFUSED: droplet {name!r} (id={d['id']}) already exists with tags {sorted(live_tags)} "
                    f"!= expected {sorted(expected_tags)}. Will NOT touch or reuse it."
                )
            pub, priv = extract_ips(d)
            region_obj = d.get("region")
            rslug = region_obj.get("slug", region) if isinstance(region_obj, dict) else str(region_obj or region)
            adopted[name] = {
                "id": str(d["id"]),
                "name": d["name"],
                "region": rslug,
                "size_slug": d.get("size_slug", spec["size"]),
                "public_ipv4": pub,
                "private_ipv4": priv,
                "created_at": d["created_at"],
                "tags": sorted(live_tags),
                "campaign_id": args.campaign_id,
                "ssh_key_fp": ssh_key_fp,
            }
        else:
            to_create.append((name, spec))

    records: dict[str, dict[str, Any]] = dict(adopted)
    if to_create:
        print(f"Creating {len(to_create)} droplet(s) in {region} with tags {sorted(expected_tags)}...")
        with ThreadPoolExecutor(max_workers=len(to_create)) as ex:
            futs = {
                ex.submit(
                    create_one_droplet,
                    name=name,
                    size=spec["size"],
                    region=region,
                    image=image,
                    ssh_key_fp=ssh_key_fp,
                    campaign_id=args.campaign_id,
                ): name
                for name, spec in to_create
            }
            for fut, name in futs.items():
                rec = fut.result()
                records[name] = rec
                print(f"  created {rec['name']} id={rec['id']} ip={rec['public_ipv4']} ({rec['size_slug']})")

    state = {
        "schema": "pq-fuzz-fleet-state-v1",
        "campaign_id": args.campaign_id,
        "manifest": str(args.manifest),
        "created_at": utc_now(),
        "region": region,
        "required_tags": sorted(expected_tags),
        "droplets": records,
    }
    state_path = save_fleet_state(state, set_current=True)
    print(f"Saved immutable fleet state to {state_path}")

    if not args.skip_hw_check:
        print("Waiting for SSH and verifying hardware (SHA-NI, RAM, NVMe)...")
        with ThreadPoolExecutor(max_workers=len(records)) as ex:
            hw_futs = {
                ex.submit(wait_for_ssh_and_check_hw, rec): name
                for name, rec in records.items()
            }
            for fut, name in hw_futs.items():
                hw = fut.result()
                records[name]["hardware"] = hw
                status = "OK" if hw.get("ssh_ready") else "SSH_TIMEOUT"
                sha = "YES" if hw.get("sha_ni") else "NO (NOTE: not auto-deleted)"
                print(f"  {name} ({records[name]['public_ipv4']}): ssh={status} sha_ni={sha}")
                for ln in hw.get("hw_lines", []):
                    print(f"    {ln}")
        save_fleet_state(state, set_current=True)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
