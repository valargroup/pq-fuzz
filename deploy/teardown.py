#!/usr/bin/env python3
"""Ultra-guarded teardown script for the PQ fuzzing fleet.

SAFETY DESIGN (DEFENSE IN DEPTH):
1. DRY-RUN BY DEFAULT. Will never delete any droplet unless ALL THREE explicit
   flags are passed:
     --execute-destroy
     --confirm-campaign=<EXACT_CAMPAIGN_ID>
     --i-verified-fleet-state
2. NEVER queries DigitalOcean by tag alone to build a deletion list. Every
   candidate droplet MUST exist in local state/fleet-<campaign_id>.json.
3. TWO-PHASE VERIFICATION: fetches EVERY candidate droplet individually via
   `doctl compute droplet get <ID> --output json` and validates ALL 7 invariants
   (numeric ID, `pq-fuzz-` name + denylist, EXACT tag set == {pq-fuzz-campaign,
   <campaign_id>}, exact created_at, region, size_slug, public IPv4) across the
   ENTIRE batch before deleting even a single droplet. If ANY droplet fails ANY
   check, the ENTIRE operation aborts with zero deletions.
4. Hard upper bound: refuses to delete more than MAX_FLEET_DROPLETS (6) droplets.
5. Deletes strictly one verified numeric ID at a time (`doctl compute droplet
   delete <ID> --force`). Never passes `--tag-name` to delete.
6. Writes a complete audit trail to state/audit.jsonl.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any, Callable

from fleet_lib import (
    AUDIT_LOG,
    MAX_FLEET_DROPLETS,
    STATE_DIR,
    SafetyGuardError,
    audit_event,
    load_fleet_state,
    run_doctl,
    save_fleet_state,
    utc_now,
    validate_campaign_id,
    verify_single_droplet_for_deletion,
)


def fetch_live_droplet(droplet_id: str) -> dict[str, Any] | None:
    proc = run_doctl(["compute", "droplet", "get", droplet_id, "--output", "json"], check=False)
    if proc.returncode != 0:
        stderr = (proc.stderr or "").lower()
        if "404" in stderr or "not found" in stderr:
            return None
        raise RuntimeError(f"doctl get {droplet_id} failed (rc={proc.returncode}): {proc.stderr.strip()}")
    parsed = json.loads(proc.stdout)
    if isinstance(parsed, list):
        if len(parsed) != 1:
            raise SafetyGuardError(f"Expected exactly 1 droplet for ID {droplet_id}, got {len(parsed)}")
        return parsed[0]
    if isinstance(parsed, dict):
        return parsed
    raise SafetyGuardError(f"Unexpected doctl output type for ID {droplet_id}: {type(parsed)}")


def delete_live_droplet(droplet_id: str) -> None:
    # Final paranoid check right at the syscall boundary
    if not droplet_id.isdigit() or len(droplet_id) < 5:
        raise SafetyGuardError(f"Refused non-numeric droplet ID at delete boundary: {droplet_id!r}")
    run_doctl(["compute", "droplet", "delete", droplet_id, "--force"], check=True)


def plan_and_optionally_destroy(
    *,
    campaign_id: str,
    execute_destroy: bool,
    confirm_campaign: str | None,
    verified_flag: bool,
    only_ids: list[str] | None = None,
    state_dir: Path = STATE_DIR,
    audit_path: Path = AUDIT_LOG,
    fetcher: Callable[[str], dict[str, Any] | None] = fetch_live_droplet,
    deleter: Callable[[str], None] = delete_live_droplet,
) -> dict[str, Any]:
    validate_campaign_id(campaign_id)
    state_path, state = load_fleet_state(campaign_id, state_dir=state_dir)
    droplets_map: dict[str, dict[str, Any]] = state.get("droplets") or {}
    if not droplets_map:
        raise SafetyGuardError(f"Fleet state {state_path} contains zero droplets")

    candidates: list[dict[str, Any]] = list(droplets_map.values())
    if only_ids:
        wanted = set(only_ids)
        recorded_ids = {str(d.get("id", "")) for d in candidates}
        unknown = wanted - recorded_ids
        if unknown:
            raise SafetyGuardError(
                f"Refused --only-id values NOT present in {state_path}: {sorted(unknown)}"
            )
        candidates = [d for d in candidates if str(d.get("id", "")) in wanted]

    if len(candidates) > MAX_FLEET_DROPLETS:
        raise SafetyGuardError(
            f"Candidate deletion count {len(candidates)} exceeds hard safety cap {MAX_FLEET_DROPLETS}"
        )

    # PHASE 1: Verify EVERY candidate droplet against live DigitalOcean API before deleting ANY.
    verified: list[tuple[dict[str, Any], dict[str, Any]]] = []
    already_gone: list[dict[str, Any]] = []
    for rec in candidates:
        rec_id = str(rec.get("id", ""))
        live = fetcher(rec_id)
        if live is None:
            already_gone.append(rec)
            continue
        verify_single_droplet_for_deletion(campaign_id=campaign_id, recorded=rec, live=live)
        verified.append((rec, live))

    plan_summary = {
        "campaign_id": campaign_id,
        "state_file": str(state_path),
        "mode": "EXECUTE" if execute_destroy else "DRY_RUN",
        "verified_for_deletion": [
            {
                "id": str(rec["id"]),
                "name": rec["name"],
                "region": rec["region"],
                "size_slug": rec["size_slug"],
                "public_ipv4": rec.get("public_ipv4"),
                "created_at": rec["created_at"],
                "tags": sorted(live.get("tags") or []),
            }
            for rec, live in verified
        ],
        "already_deleted": [
            {"id": str(rec["id"]), "name": rec.get("name")} for rec in already_gone
        ],
        "deleted": [],
    }

    if not execute_destroy:
        audit_event("teardown_dry_run", plan_summary, audit_path=audit_path)
        return plan_summary

    # Require ALL explicit confirmation interlocks before executing any deletion
    if confirm_campaign != campaign_id:
        audit_event(
            "teardown_refused_bad_confirmation",
            {"campaign_id": campaign_id, "confirm_campaign": confirm_campaign},
            audit_path=audit_path,
        )
        raise SafetyGuardError(
            f"Refused destroy: --confirm-campaign={confirm_campaign!r} does not exactly match {campaign_id!r}"
        )
    if not verified_flag:
        audit_event(
            "teardown_refused_missing_verified_flag",
            {"campaign_id": campaign_id},
            audit_path=audit_path,
        )
        raise SafetyGuardError("Refused destroy: --i-verified-fleet-state is required")

    # PHASE 2: Delete one verified numeric ID at a time, re-verifying right before each delete.
    deleted: list[dict[str, Any]] = []
    for rec, live in verified:
        verify_single_droplet_for_deletion(campaign_id=campaign_id, recorded=rec, live=live)
        did = str(rec["id"])
        deleter(did)
        deleted.append({"id": did, "name": rec["name"], "deleted_at": utc_now()})
        state["droplets"][rec["name"]]["destroyed_at"] = utc_now()
        audit_event(
            "teardown_deleted_droplet",
            {"campaign_id": campaign_id, "id": did, "name": rec["name"], "tags": sorted(live.get("tags") or [])},
            audit_path=audit_path,
        )

    plan_summary["deleted"] = deleted
    save_fleet_state(state, state_dir=state_dir, set_current=False)
    audit_event("teardown_complete", plan_summary, audit_path=audit_path)
    return plan_summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Ultra-guarded teardown for PQ fuzzing droplets (dry-run by default)."
    )
    parser.add_argument("--campaign-id", required=True, help="Exact campaign ID (e.g. pq-fuzz-20261206-run1)")
    parser.add_argument(
        "--only-id",
        action="append",
        dest="only_ids",
        help="Optionally restrict to specific numeric droplet ID(s) already listed in fleet state",
    )
    parser.add_argument(
        "--execute-destroy",
        action="store_true",
        help="Actually delete verified droplets (omit for safe dry-run)",
    )
    parser.add_argument(
        "--confirm-campaign",
        default=None,
        help="Must exactly equal --campaign-id when --execute-destroy is set",
    )
    parser.add_argument(
        "--i-verified-fleet-state",
        action="store_true",
        help="Explicit acknowledgment that you inspected the dry-run output",
    )
    args = parser.parse_args(argv)

    try:
        result = plan_and_optionally_destroy(
            campaign_id=args.campaign_id,
            execute_destroy=args.execute_destroy,
            confirm_campaign=args.confirm_campaign,
            verified_flag=args.i_verified_fleet_state,
            only_ids=args.only_ids,
        )
    except SafetyGuardError as exc:
        print(f"SAFETY GUARD ABORTED TEARDOWN (ZERO DROPLETS DELETED): {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
