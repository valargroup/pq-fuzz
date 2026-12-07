#!/usr/bin/env python3
"""Check the two-source forgery with an honest publicly mutated target prefix."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
from pathlib import Path


PREFIX = "CA_08_PUBLIC_TARGET_RESULT="
TEST = "ca_08_the_apdu_handler_reproduces_the_two_source_complete_root_forgery"


def workspace() -> Path:
    for parent in Path(__file__).resolve().parents:
        if (parent / "bonsai.tests-ledger").is_dir():
            return parent
    raise RuntimeError("cannot find the Valar workspace")


def expected() -> tuple[Path, dict[str, object]]:
    path = Path(__file__).with_name("two-source-public-target-output.json")
    return path, json.loads(path.read_text())


def check_result(result: dict[str, object]) -> None:
    required = {
        "profile": "regular",
        "exact_apdu_handler": True,
        "source_device_faults": 2,
        "source_complete_signatures": 2,
        "source_signatures_verify": True,
        "target_device_faults": 0,
        "target_stream_honest": True,
        "target_prefix_bytes": 6_428,
        "public_middle_leaf_bytes": 2_560,
        "public_path_mutations": 1,
        "public_mutation_matches_faulted_prefix": True,
        "target_root_distinct_from_sources": True,
        "minimum_source_transcripts": 2,
        "target_counter_probes": 225,
        "attack_faulted_operations": 2,
        "attack_signing_operations": 3,
        "forgery_verified": True,
        "physical_fault_injection_exercised": False,
    }
    if result != required:
        raise AssertionError(f"two-source public-target result changed: {result!r}")


def check_source(root: Path) -> None:
    source = (root / "bonsai.tests-ledger/ledger/host-test/src/app_tests.rs").read_text()
    scheme = (root / "bonsai.tests-ledger/ledger/host-test/src/scheme_tests.rs").read_text()
    for marker in [
        TEST,
        "regular_middle_path_with_public_t_fault",
        "assert_eq!(honest_target_prefix, target_prefix)",
        "assert_eq!(public_path_forged, forged)",
        PREFIX,
    ]:
        if marker not in source and marker not in scheme:
            raise AssertionError(f"missing public-target source evidence: {marker!r}")


def rerun(root: Path) -> dict[str, object]:
    environment = os.environ.copy()
    environment["CARGO_NET_OFFLINE"] = "true"
    completed = subprocess.run(
        [
            "cargo",
            "test",
            "--manifest-path",
            "ledger/host-test/Cargo.toml",
            "--release",
            "--locked",
            "--offline",
            TEST,
            "--",
            "--nocapture",
        ],
        cwd=root / "bonsai.tests-ledger",
        env=environment,
        capture_output=True,
        text=True,
    )
    if completed.returncode != 0:
        raise AssertionError(
            "two-source public-target test failed:\n"
            f"stdout:\n{completed.stdout}\n"
            f"stderr:\n{completed.stderr}"
        )
    for line in (completed.stdout + "\n" + completed.stderr).splitlines():
        if PREFIX in line:
            return json.loads(line.split(PREFIX, 1)[1])
    raise AssertionError("two-source public-target test did not print its result")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--run", action="store_true", help="rerun the exact APDU regression")
    args = parser.parse_args()
    root = workspace()
    path, result = expected()
    check_result(result)
    check_source(root)
    output = {
        "artifact_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "forgery_verified": True,
        "rerun": False,
        "source_device_faults": 2,
        "target_device_faults": 0,
    }
    if args.run:
        actual = rerun(root)
        if actual != result:
            raise AssertionError("two-source public-target output changed")
        output["rerun"] = True
    print(json.dumps(output, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
