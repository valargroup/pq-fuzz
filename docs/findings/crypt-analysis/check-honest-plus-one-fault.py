#!/usr/bin/env python3
"""Check the bounded honest-plus-one-fault search."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
from pathlib import Path


PREFIX = "CA_08_HONEST_PLUS_FAULT_RESULT="


def directory() -> Path:
    return Path(__file__).resolve().parent


def expected() -> tuple[Path, dict[str, object]]:
    path = directory() / "honest-plus-one-fault-search-output.json"
    return path, json.loads(path.read_text())


def check(result: dict[str, object]) -> None:
    required = {
        "canonical_grid_matches": 0,
        "canonical_grid_targets_screened": 40_960,
        "distinct_source_roots": 40_960,
        "duplicate_source_roots": 0,
        "fixed_canonical_partner_found": False,
        "fixed_target_canonical_counter": 224,
        "fixed_target_counter_limit": 1_000_000,
        "fixed_target_later_match_found": False,
        "fixed_target_qualifying_counters": 250,
        "fixed_target_t_bit": 36,
        "fixed_target_t_leaf": 127,
        "forgery_claim": False,
        "forgery_verified": False,
        "honest_transcripts": 1,
        "modeled_multi_root_counter_search_attempted": False,
        "parallel_counter_evaluations": 999_776,
        "path_mutation_count": 0,
        "raw_counter_probes": 1_000_001,
        "source_device_faults": 0,
        "source_root_schedules": 40_960,
        "target_device_faults": 0,
        "target_root_aliases_excluded": 1,
        "two_transcript_cover_found": False,
        "verifier_compatible_canonical_targets": 39_520,
    }
    if result != required:
        raise AssertionError(f"honest-plus-one-fault result changed: {result!r}")


def check_source() -> None:
    source = (directory() / "actual-splice/src/main.rs").read_text()
    for marker in [
        "exact_fault_partner_for_honest",
        "verify_honest_plus_faulted_source_counter",
        "BONSAI_HONEST_PLUS_FAULT",
        "modeled_multi_root_counter_search_attempted",
        PREFIX,
    ]:
        if marker not in source:
            raise AssertionError(f"missing one-fault search evidence: {marker!r}")


def rerun() -> dict[str, object]:
    environment = os.environ.copy()
    environment["BONSAI_HONEST_PLUS_FAULT"] = "1"
    environment["CARGO_NET_OFFLINE"] = "true"
    completed = subprocess.run(
        [
            "cargo",
            "run",
            "--release",
            "--locked",
            "--offline",
            "--manifest-path",
            "actual-splice/Cargo.toml",
        ],
        cwd=directory(),
        env=environment,
        capture_output=True,
        text=True,
    )
    if completed.returncode != 0:
        raise AssertionError(
            "honest-plus-one-fault run failed:\n"
            f"stdout:\n{completed.stdout}\n"
            f"stderr:\n{completed.stderr}"
        )
    output = completed.stdout + "\n" + completed.stderr
    at = output.find(PREFIX)
    if at < 0:
        raise AssertionError("honest-plus-one-fault run did not print its result")
    result, _ = json.JSONDecoder().raw_decode(output[at + len(PREFIX) :])
    return result


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--run", action="store_true", help="repeat the bounded search")
    args = parser.parse_args()
    path, result = expected()
    check(result)
    check_source()
    output = {
        "artifact_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "canonical_grid_matches": 0,
        "forgery_claim": False,
        "rerun": False,
    }
    if args.run:
        actual = rerun()
        if actual != result:
            raise AssertionError("honest-plus-one-fault output changed")
        output["rerun"] = True
    print(json.dumps(output, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
