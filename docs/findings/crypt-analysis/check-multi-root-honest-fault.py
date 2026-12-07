#!/usr/bin/env python3
"""Check the bounded multi-root honest-plus-one-fault search."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
from pathlib import Path


PREFIX = "CA_08_MULTI_ROOT_HONEST_FAULT_RESULT="
STABLE_FIELDS = {
    "benchmark_rectangle_not_checkpointed_fleet_search": True,
    "counter_count": 1_600_000,
    "counter_end_exclusive": 1_600_000,
    "counter_start": 0,
    "cross_checked_qualifying_cells": 16,
    "distinct_source_roots": 40_960,
    "duplicate_source_roots": 0,
    "exact_rectangle_cells": 102_400_000,
    "first_cell_id": 0,
    "forgery_claim": False,
    "forgery_verified": False,
    "hit_found": False,
    "honest_counter_probes": 3_560,
    "last_cell_id": 270_584_539_647,
    "manifest_hash": "9ef1b86b95c75ffb0824caa380ba08cd0256248666cc1605a3c346e5886cd5c0",
    "qualifying_counters": 24_699,
    "rectangle_exhausted": True,
    "root_count": 64,
    "root_end_exclusive": 64,
    "root_start": 0,
    "source_counter_probes": 168_989_329,
    "target_table_hash": "9b658fb7a097a15f89e9b4c40cae8c6eb0b8726024d0b0fe13cc746ba2d7e164",
    "total_verifier_compatible_roots": 39_520,
}


def directory() -> Path:
    return Path(__file__).resolve().parent


def expected() -> tuple[Path, dict[str, object]]:
    path = directory() / "multi-root-honest-fault-search-output.json"
    return path, json.loads(path.read_text())


def check(result: dict[str, object]) -> None:
    for name, value in STABLE_FIELDS.items():
        if result.get(name) != value:
            raise AssertionError(f"multi-root search field changed: {name}")
    if result["end_to_end_search_cells_per_second"] <= 0:
        raise AssertionError("multi-root search throughput is invalid")
    if result["search_seconds"] <= 0 or result["source_derivation_seconds"] <= 0:
        raise AssertionError("multi-root search timing is invalid")


def check_source() -> None:
    source = (directory() / "actual-splice/src/main.rs").read_text()
    for marker in [
        "simple_exact_fault_partner",
        "verify_multi_root_honest_fault_search",
        "aliases_by_root",
        "compatible_roots.sort_unstable_by",
        "BONSAI_MULTI_ROOT_HONEST_FAULT",
        PREFIX,
    ]:
        if marker not in source:
            raise AssertionError(f"missing multi-root search evidence: {marker!r}")


def rerun() -> dict[str, object]:
    environment = os.environ.copy()
    environment.update(
        {
            "BONSAI_MULTI_ROOT_HONEST_FAULT": "1",
            "BONSAI_MULTI_ROOT_COUNTER_START": "0",
            "BONSAI_MULTI_ROOT_COUNTER_COUNT": "1600000",
            "BONSAI_MULTI_ROOT_ROOT_START": "0",
            "BONSAI_MULTI_ROOT_ROOT_COUNT": "64",
            "CARGO_NET_OFFLINE": "true",
        }
    )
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
            "multi-root search failed:\n"
            f"stdout:\n{completed.stdout}\n"
            f"stderr:\n{completed.stderr}"
        )
    output = completed.stdout + "\n" + completed.stderr
    at = output.find(PREFIX)
    if at < 0:
        raise AssertionError("multi-root search did not print its result")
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
        "exact_rectangle_cells": result["exact_rectangle_cells"],
        "forgery_claim": False,
        "hit_found": False,
        "rerun": False,
    }
    if args.run:
        actual = rerun()
        check(actual)
        output["rerun"] = True
    print(json.dumps(output, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
