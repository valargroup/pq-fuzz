#!/usr/bin/env python3
"""Check the adaptive honest-root counter forgery evidence."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
from pathlib import Path


PREFIX = "CA_08_HONEST_ROOT_COUNTER_RESULT="
APDU_PREFIX = "CA_08_APDU_HONEST_ROOT_COUNTER_RESULT="
APDU_TEST = "ca_08_the_apdu_handler_reproduces_the_honest_root_noncanonical_counter_forgery"


def root() -> Path:
    return Path(__file__).resolve().parent


def workspace() -> Path:
    for parent in Path(__file__).resolve().parents:
        if (parent / "bonsai.tests-ledger").is_dir():
            return parent
    raise RuntimeError("cannot find the Valar workspace")


def expected() -> tuple[Path, dict[str, object]]:
    path = root() / "honest-root-noncanonical-output.json"
    return path, json.loads(path.read_text())


def expected_apdu() -> tuple[Path, dict[str, object]]:
    path = root() / "honest-root-noncanonical-apdu-output.json"
    return path, json.loads(path.read_text())


def check_result(result: dict[str, object]) -> None:
    required = {
        "canonical_counter": 3_559,
        "counter_limit": 2**32 - 1,
        "device_fault_count": 2,
        "distinct_source_roots": 40_960,
        "duplicate_source_roots": 0,
        "forgery_verified": True,
        "honest_target_prefix_bytes": 6_428,
        "honest_target_root": True,
        "invalid_selected_sources": 0,
        "one_source_covered_counters_before_hit": 0,
        "parallel_counter_evaluations": 8_388_608,
        "path_mutation_count": 0,
        "qualifying_counters": 1_952,
        "raw_counter_probes": 8_320_978,
        "selected": [
            {"kind": 1, "site": 5, "occurrence": 6, "bit": 25, "iteration": 0},
            {
                "kind": 1,
                "site": 55,
                "occurrence": 55,
                "bit": 134,
                "iteration": 551,
            },
        ],
        "selected_counter": 8_320_977,
        "signature_canonical": False,
        "source_counter_probes": 168_989_329,
        "source_device_faults": 2,
        "source_root_schedules": 40_960,
        "source_signatures_verify": True,
        "target_device_faults": 0,
        "target_path_mutations": 0,
        "two_source_counter_found": True,
    }
    if result != required:
        raise AssertionError(f"honest-root counter result changed: {result!r}")


def check_source() -> None:
    source = (root() / "actual-splice/src/main.rs").read_text()
    for marker in [
        "verify_adaptive_honest_root_counter",
        "BONSAI_ADAPTIVE_HONEST_COUNTER",
        "TopDigitCounterSearch",
        "assert_eq!(prefix_root, honest_root)",
        "assert!(!canonical)",
        PREFIX,
    ]:
        if marker not in source:
            raise AssertionError(f"missing honest-root source evidence: {marker!r}")


def check_apdu_result(result: dict[str, object]) -> None:
    required = {
        "profile": "regular",
        "exact_apdu_handler": True,
        "source_device_faults": 2,
        "source_complete_signatures": 2,
        "source_signatures_verify": True,
        "source_a_iteration": 0,
        "source_a_t_leaf": 5,
        "source_a_occurrence": 6,
        "source_a_bit": 25,
        "source_b_iteration": 551,
        "source_b_t_leaf": 55,
        "source_b_occurrence": 55,
        "source_b_bit": 134,
        "target_iteration": 3_281,
        "target_device_faults": 0,
        "target_stream_honest": True,
        "target_prefix_bytes": 6_428,
        "target_path_mutations": 0,
        "canonical_counter": 3_559,
        "selected_counter": 8_320_977,
        "signature_canonical": False,
        "attack_faulted_operations": 2,
        "attack_signing_operations": 3,
        "forgery_verified": True,
        "physical_fault_injection_exercised": False,
    }
    if result != required:
        raise AssertionError(f"honest-root APDU result changed: {result!r}")


def check_apdu_source() -> None:
    tests = (
        workspace() / "bonsai.tests-ledger/ledger/host-test/src/app_tests.rs"
    ).read_text()
    scheme = (
        workspace() / "bonsai.tests-ledger/ledger/host-test/src/scheme_tests.rs"
    ).read_text()
    for marker in [
        APDU_TEST,
        "top_digits_for_counter",
        "assert_eq!(forged[TOP_WOTS_END..], target_top_path)",
        "assert!(!signature_canonical)",
        APDU_PREFIX,
    ]:
        if marker not in tests and marker not in scheme:
            raise AssertionError(f"missing honest-root APDU evidence: {marker!r}")


def rerun() -> dict[str, object]:
    environment = os.environ.copy()
    environment["BONSAI_ADAPTIVE_HONEST_COUNTER"] = "1"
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
        cwd=root(),
        env=environment,
        capture_output=True,
        text=True,
    )
    if completed.returncode != 0:
        raise AssertionError(
            "honest-root counter run failed:\n"
            f"stdout:\n{completed.stdout}\n"
            f"stderr:\n{completed.stderr}"
        )
    output = completed.stdout + "\n" + completed.stderr
    at = output.find(PREFIX)
    if at < 0:
        raise AssertionError("honest-root counter run did not print its result")
    result, _ = json.JSONDecoder().raw_decode(output[at + len(PREFIX) :])
    return result


def rerun_apdu() -> dict[str, object]:
    environment = os.environ.copy()
    environment["CARGO_NET_OFFLINE"] = "true"
    completed = subprocess.run(
        [
            "cargo",
            "test",
            "--release",
            "--locked",
            "--offline",
            "--manifest-path",
            "ledger/host-test/Cargo.toml",
            APDU_TEST,
            "--",
            "--nocapture",
        ],
        cwd=workspace() / "bonsai.tests-ledger",
        env=environment,
        capture_output=True,
        text=True,
    )
    if completed.returncode != 0:
        raise AssertionError(
            "honest-root APDU test failed:\n"
            f"stdout:\n{completed.stdout}\n"
            f"stderr:\n{completed.stderr}"
        )
    output = completed.stdout + "\n" + completed.stderr
    at = output.find(APDU_PREFIX)
    if at < 0:
        raise AssertionError("honest-root APDU test did not print its result")
    result, _ = json.JSONDecoder().raw_decode(output[at + len(APDU_PREFIX) :])
    return result


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--run", action="store_true", help="repeat the full adaptive search")
    parser.add_argument("--run-apdu", action="store_true", help="repeat the exact APDU test")
    args = parser.parse_args()
    path, result = expected()
    apdu_path, apdu_result = expected_apdu()
    check_result(result)
    check_source()
    check_apdu_result(apdu_result)
    check_apdu_source()
    output = {
        "apdu_artifact_sha256": hashlib.sha256(apdu_path.read_bytes()).hexdigest(),
        "apdu_rerun": False,
        "artifact_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "exact_apdu_handler": True,
        "forgery_verified": True,
        "rerun": False,
        "signature_canonical": False,
        "source_device_faults": 2,
        "target_device_faults": 0,
        "target_path_mutations": 0,
    }
    if args.run:
        actual = rerun()
        if actual != result:
            raise AssertionError("honest-root counter output changed")
        output["rerun"] = True
    if args.run_apdu:
        actual_apdu = rerun_apdu()
        if actual_apdu != apdu_result:
            raise AssertionError("honest-root APDU output changed")
        output["apdu_rerun"] = True
    print(json.dumps(output, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
