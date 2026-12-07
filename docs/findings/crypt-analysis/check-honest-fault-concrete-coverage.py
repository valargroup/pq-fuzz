#!/usr/bin/env python3
"""Check the rigorous concrete-pool honest-plus-fault coverage bounds."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
from pathlib import Path


PREFIX = "CA_08_HONEST_FAULT_COVERAGE_RESULT="


def directory() -> Path:
    return Path(__file__).resolve().parent


def expected() -> tuple[Path, dict[str, object]]:
    path = directory() / "honest-fault-concrete-coverage-output.json"
    return path, json.loads(path.read_text())


def check(result: dict[str, object]) -> None:
    total = int(result["total_fixed_sum_vectors"])
    lower = int(result["rigorous_covered_vector_lower_bound"])
    upper = int(result["rigorous_covered_vector_upper_bound"])
    all_box_lower = int(result["all_box_mdd_covered_vector_lower_bound"])
    maximum_box = int(result["largest_removed_alias_box_upper_bound"])
    endpoint_subtraction = int(result["exact_predicate_endpoint_vector_subtraction"])
    if result["coverage_exact"]:
        raise AssertionError("frozen concrete coverage unexpectedly claims an exact result")
    if result["mdd_nodes"] != result["mdd_node_limit"]:
        raise AssertionError("concrete coverage no longer records the MDD cap")
    if not 0 < lower <= upper < total:
        raise AssertionError("concrete coverage bounds are invalid")
    if lower != all_box_lower - maximum_box - endpoint_subtraction:
        raise AssertionError("exact-predicate lower-bound correction changed")
    if result["fleet_predicate"] != "exact_two_distinct_root":
        raise AssertionError("concrete coverage predicate changed")
    if endpoint_subtraction != 40_960:
        raise AssertionError("exact-predicate endpoint subtraction changed")
    if result["distinct_minima"] != 40_960:
        raise AssertionError("concrete minimum-vector count changed")
    if result["pareto_minima_before_limit"] != 20:
        raise AssertionError("represented concrete minima changed")
    if not result["small_model_bruteforce_cross_check"]:
        raise AssertionError("small MDD brute-force cross-check did not run")
    if result["deterministic_control_hit_rate_not_estimator"] != 0.1:
        raise AssertionError("deterministic control changed")


def check_source() -> None:
    source = (directory() / "actual-splice/src/main.rs").read_text()
    for marker in [
        "verify_coverage_mdd_small_model",
        "verify_honest_fault_digit_coverage",
        "honest_digit_desc_then_threshold_entropy_desc",
        "hunter_star_upper_bound",
        "exact_predicate_endpoint_subtraction",
        "rigorous_lower_vectors.sub_assign(maximum_box)",
        "deterministic_control_hit_rate_not_estimator",
        "BONSAI_HONEST_FAULT_COVERAGE",
        PREFIX,
    ]:
        if marker not in source:
            raise AssertionError(f"missing concrete coverage evidence: {marker!r}")


def rerun() -> dict[str, object]:
    environment = os.environ.copy()
    environment["BONSAI_HONEST_FAULT_COVERAGE"] = "1"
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
            "concrete coverage run failed:\n"
            f"stdout:\n{completed.stdout}\n"
            f"stderr:\n{completed.stderr}"
        )
    output = completed.stdout + "\n" + completed.stderr
    at = output.find(PREFIX)
    if at < 0:
        raise AssertionError("concrete coverage run did not print its result")
    result, _ = json.JSONDecoder().raw_decode(output[at + len(PREFIX) :])
    return result


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--run", action="store_true", help="repeat the capped exact count")
    args = parser.parse_args()
    path, result = expected()
    check(result)
    check_source()
    output = {
        "artifact_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "coverage_exact": False,
        "rerun": False,
        "rigorous_lower_probability": result[
            "rigorous_covered_probability_lower_bound"
        ],
        "rigorous_upper_probability": result[
            "rigorous_covered_probability_upper_bound"
        ],
    }
    if args.run:
        actual = rerun()
        if actual != result:
            raise AssertionError("concrete coverage output changed")
        output["rerun"] = True
    print(json.dumps(output, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
