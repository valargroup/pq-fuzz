#!/usr/bin/env python3
"""Shared library and droplet deletion safety invariants for the PQ fuzz fleet."""

from __future__ import annotations

import datetime as dt
import json
import os
from pathlib import Path
import re
import subprocess
import tomllib
from typing import Any

DEPLOY_DIR = Path(__file__).resolve().parent
REPO_ROOT = DEPLOY_DIR.parent
HARNESSES_DIR = REPO_ROOT / "harnesses"
RESULTS_DIR = REPO_ROOT / "results"
DEFAULT_MANIFEST = REPO_ROOT / "manifest.toml"
STATE_DIR = DEPLOY_DIR / "state"
AUDIT_LOG = STATE_DIR / "audit.jsonl"

# Backwards-compatible aliases
LOCAL_FUZZ_DIR = REPO_ROOT


def resolve_pins_dir(explicit: Path | None = None) -> Path:
    """Resolve the directory holding pinned upstream repository worktrees.

    Resolution order:
      1. Explicit argument (e.g. ``--pins-dir``)
      2. ``PQ_FUZZ_PINS_DIR`` environment variable
      3. ``<REPO_ROOT>/vendor-pins`` if populated
      4. ``<REPO_ROOT>.parent`` if pinned worktrees (e.g. ``bonsai.tf-pin``) exist alongside the repo
      5. Default ``<REPO_ROOT>/vendor-pins``
    """
    if explicit is not None:
        return explicit.expanduser().resolve()
    env_dir = os.environ.get("PQ_FUZZ_PINS_DIR", "").strip()
    if env_dir:
        return Path(env_dir).expanduser().resolve()
    vendor_pins = REPO_ROOT / "vendor-pins"
    if vendor_pins.is_dir() and any(vendor_pins.iterdir()):
        return vendor_pins
    parent = REPO_ROOT.parent
    if (parent / "bonsai.tf-pin").exists() or (parent / "common.tf-fuzz-pin").exists():
        return parent
    return vendor_pins


PINS_DIR = resolve_pins_dir()

REQUIRED_COMMON_TAG = "pq-fuzz-campaign"
REQUIRED_NAME_PREFIX = "pq-fuzz-"
MAX_FLEET_DROPLETS = 6

CAMPAIGN_ID_RE = re.compile(r"^pq-fuzz-[0-9]{8}-[a-z0-9]{2,16}$")
DROPLET_NAME_RE = re.compile(r"^pq-fuzz-[a-z0-9][a-z0-9-]{1,30}$")
NUMERIC_ID_RE = re.compile(r"^[1-9][0-9]{4,18}$")

# Protected substrings that must NEVER appear in any droplet name we create or delete.
PROTECTED_SUBSTRINGS = (
    "prod",
    "mainnet",
    "testnet",
    "regtest",
    "validator",
    "rpc",
    "seed",
    "bootnode",
    "explorer",
    "lightwalletd",
    "sim",
    "zakura",
    "zebra",
    "wallet",
    "indexer",
    "monitor",
    "grafana",
    "prom",
    "backup",
    "gateway",
    "bridge",
    "bastion",
    "staging",
    "infra",
    "dns",
    "vpn",
    "nov06",
)


class SafetyGuardError(RuntimeError):
    """Raised whenever any droplet safety invariant fails."""


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def audit_event(event: str, payload: dict[str, Any], audit_path: Path = AUDIT_LOG) -> None:
    audit_path.parent.mkdir(parents=True, exist_ok=True)
    record = {"timestamp": utc_now(), "event": event, **payload}
    with audit_path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(record, sort_keys=True) + "\n")


def load_manifest(path: Path = DEFAULT_MANIFEST) -> dict[str, Any]:
    with path.open("rb") as f:
        return tomllib.load(f)


def validate_campaign_id(campaign_id: str) -> None:
    if not isinstance(campaign_id, str) or not CAMPAIGN_ID_RE.fullmatch(campaign_id):
        raise SafetyGuardError(
            f"Invalid campaign_id {campaign_id!r}: must match {CAMPAIGN_ID_RE.pattern}"
        )


def validate_droplet_name_safe(name: str) -> None:
    if not isinstance(name, str) or not DROPLET_NAME_RE.fullmatch(name):
        raise SafetyGuardError(
            f"Unsafe droplet name {name!r}: must start with {REQUIRED_NAME_PREFIX!r} and match {DROPLET_NAME_RE.pattern}"
        )
    lower = name.lower()
    for bad in PROTECTED_SUBSTRINGS:
        if bad in lower:
            raise SafetyGuardError(
                f"Refused droplet name {name!r}: matches protected substring {bad!r}"
            )


def get_do_env() -> dict[str, str]:
    token = os.environ.get("DIGITALOCEAN_ACCESS_TOKEN") or os.environ.get("VALAR_DO_TOKEN")
    if not token:
        raise RuntimeError(
            "Missing DigitalOcean token: set VALAR_DO_TOKEN or DIGITALOCEAN_ACCESS_TOKEN"
        )
    env = os.environ.copy()
    env["DIGITALOCEAN_ACCESS_TOKEN"] = token
    return env


def run_doctl(args: list[str], *, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["doctl", *args],
        env=get_do_env(),
        capture_output=True,
        text=True,
        check=check,
    )


def state_path_for(campaign_id: str, state_dir: Path = STATE_DIR) -> Path:
    validate_campaign_id(campaign_id)
    return state_dir / f"fleet-{campaign_id}.json"


def current_state_pointer(state_dir: Path = STATE_DIR) -> Path:
    return state_dir / "current_campaign.txt"


def load_fleet_state(campaign_id: str | None = None, state_dir: Path = STATE_DIR) -> tuple[Path, dict[str, Any]]:
    if campaign_id is None:
        ptr = current_state_pointer(state_dir)
        if not ptr.is_file():
            raise FileNotFoundError(f"No active campaign pointer at {ptr}")
        campaign_id = ptr.read_text().strip()
    path = state_path_for(campaign_id, state_dir)
    if not path.is_file():
        raise FileNotFoundError(f"Fleet state file not found: {path}")
    data = json.loads(path.read_text())
    if data.get("campaign_id") != campaign_id:
        raise SafetyGuardError(
            f"State file {path} campaign_id mismatch: {data.get('campaign_id')!r} != {campaign_id!r}"
        )
    return path, data


def save_fleet_state(data: dict[str, Any], state_dir: Path = STATE_DIR, *, set_current: bool = True) -> Path:
    campaign_id = data["campaign_id"]
    validate_campaign_id(campaign_id)
    state_dir.mkdir(parents=True, exist_ok=True)
    path = state_path_for(campaign_id, state_dir)
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    tmp.replace(path)
    if set_current:
        ptr = current_state_pointer(state_dir)
        ptr_tmp = ptr.with_suffix(".txt.tmp")
        ptr_tmp.write_text(campaign_id + "\n", encoding="utf-8")
        ptr_tmp.replace(ptr)
    return path


def verify_single_droplet_for_deletion(
    *,
    campaign_id: str,
    recorded: dict[str, Any],
    live: dict[str, Any],
) -> None:
    """Enforce ALL 7 independent safety invariants on a single droplet before deletion.

    Raises SafetyGuardError on ANY discrepancy.
    """
    validate_campaign_id(campaign_id)

    # Invariant 1: strict numeric ID equality
    rec_id = str(recorded.get("id", ""))
    live_id = str(live.get("id", ""))
    if not NUMERIC_ID_RE.fullmatch(rec_id):
        raise SafetyGuardError(f"Recorded droplet ID {rec_id!r} is not a valid numeric DO ID")
    if live_id != rec_id:
        raise SafetyGuardError(f"Live DO ID {live_id!r} != recorded ID {rec_id!r}")

    # Invariant 2: strict name prefix, exact match, and protected-name denylist
    rec_name = str(recorded.get("name", ""))
    live_name = str(live.get("name", ""))
    validate_droplet_name_safe(rec_name)
    validate_droplet_name_safe(live_name)
    if live_name != rec_name:
        raise SafetyGuardError(f"Live name {live_name!r} != recorded name {rec_name!r} for ID {rec_id}")

    # Invariant 3: exact tag set equality — MUST have BOTH common + campaign tags and ZERO foreign tags
    expected_tags = {REQUIRED_COMMON_TAG, campaign_id}
    rec_tags = set(recorded.get("tags") or [])
    live_tags = set(live.get("tags") or [])
    if rec_tags != expected_tags:
        raise SafetyGuardError(
            f"Recorded tags {sorted(rec_tags)} != expected {sorted(expected_tags)} for {rec_name} ({rec_id})"
        )
    if live_tags != expected_tags:
        raise SafetyGuardError(
            f"Live tags {sorted(live_tags)} != expected {sorted(expected_tags)} for {live_name} ({rec_id}); "
            "refusing to touch droplet with missing or extra tags"
        )

    # Invariant 4: exact creation timestamp equality (guards against recycled names or spoofed IDs)
    rec_created = str(recorded.get("created_at", "")).strip()
    live_created = str(live.get("created_at", "")).strip()
    if not rec_created or not live_created or live_created != rec_created:
        raise SafetyGuardError(
            f"created_at mismatch for {live_name} ({rec_id}): live={live_created!r} != recorded={rec_created!r}"
        )

    # Invariant 5: region slug matches
    rec_region = str(recorded.get("region", "")).strip()
    live_region_obj = live.get("region")
    live_region = (
        live_region_obj.get("slug", "")
        if isinstance(live_region_obj, dict)
        else str(live_region_obj or "")
    ).strip()
    if not rec_region or live_region != rec_region:
        raise SafetyGuardError(
            f"Region mismatch for {live_name} ({rec_id}): live={live_region!r} != recorded={rec_region!r}"
        )

    # Invariant 6: size_slug matches
    rec_size = str(recorded.get("size_slug", "")).strip()
    live_size = str(live.get("size_slug", "")).strip()
    if not rec_size or live_size != rec_size:
        raise SafetyGuardError(
            f"Size mismatch for {live_name} ({rec_id}): live={live_size!r} != recorded={rec_size!r}"
        )

    # Invariant 7: public IPv4 matches if recorded
    rec_ip = str(recorded.get("public_ipv4", "")).strip()
    live_ips = [
        net.get("ip_address", "")
        for net in (live.get("networks") or {}).get("v4") or []
        if net.get("type") == "public"
    ]
    if rec_ip and rec_ip not in live_ips:
        raise SafetyGuardError(
            f"Public IPv4 mismatch for {live_name} ({rec_id}): recorded {rec_ip!r} not in live {live_ips!r}"
        )


def ssh_base_args(user: str, ip: str, *, connect_timeout: int = 15) -> list[str]:
    return [
        "ssh",
        "-o",
        "BatchMode=yes",
        "-o",
        f"ConnectTimeout={connect_timeout}",
        "-o",
        "StrictHostKeyChecking=accept-new",
        f"{user}@{ip}",
    ]
