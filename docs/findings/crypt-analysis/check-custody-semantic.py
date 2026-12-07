#!/usr/bin/env python3
"""Check the Custody semantic and public-disclosure results."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
from pathlib import Path


RESULT_PREFIX = "CUSTODY_SEMANTIC_RESULT="
PUBLIC_PATH_PREFIX = "CUSTODY_PUBLIC_PATH_RESULT="
PUBLIC_TREE_PREFIX = "CUSTODY_PUBLIC_TREE_RESULT="


def workspace() -> Path:
    for parent in Path(__file__).resolve().parents:
        if (parent / "bonsai.tests-ledger").is_dir():
            return parent
    raise RuntimeError("cannot find the Valar workspace")


def expected_result() -> tuple[Path, dict[str, object]]:
    path = Path(__file__).with_name("custody-semantic-output.json")
    return path, json.loads(path.read_text())


def expected_public_result() -> tuple[Path, dict[str, object]]:
    path = Path(__file__).with_name("custody-public-disclosure-output.json")
    return path, json.loads(path.read_text())


def check_result(result: dict[str, object]) -> None:
    expected = {
        "profile": "custody",
        "semantic_oracle_only": True,
        "public_source_schedules": 81_760,
        "distinct_source_roots": 81_760,
        "duplicate_source_roots": 0,
        "public_middle_leaf_bytes": 5_120,
        "public_source_top_wots_bytes": 0,
        "position_screening_start_calls": 11_371,
        "top_leaf": 18_475,
        "public_base_iteration": 1_578,
        "source_iterations": [4_585, 5_255],
        "target_iteration": 11_370,
        "verifier_compatible_targets": 80_320,
        "one_source_targets": 0,
        "two_source_targets": 14,
        "minimum_source_transcripts": 2,
        "source_counter_probes": 340_367_914,
        "selected_counter_probes": 4_521,
        "selected_replay_fault_attempts": 2,
        "target_fault_attempts": 1,
        "composition_faulted_operations": 3,
        "forgery_verified": True,
        "adapter_public_leaf_export_used": False,
    }
    for field, value in expected.items():
        if result.get(field) != value:
            raise AssertionError(
                f"Custody semantic result changed at {field}: "
                f"expected {value!r}, got {result.get(field)!r}"
            )
    if result.get("selected_target") != {
        "kind": "H",
        "height": 1,
        "index": 83,
        "bit": 102,
    }:
        raise AssertionError("Custody semantic target changed")
    if result.get("selected_sources") != [
        {
            "fault": {"kind": "H", "height": 5, "index": 6, "bit": 5},
            "iteration": 4_585,
        },
        {
            "fault": {"kind": "H", "height": 7, "index": 0, "bit": 92},
            "iteration": 5_255,
        },
    ]:
        raise AssertionError("Custody semantic source pair changed")


def check_public_result(result: dict[str, object]) -> None:
    if not result["tree_material_from_ordinary_complete_signatures_only"]:
        raise AssertionError("Custody public tree regained a private leaf dependency")
    if not result["screening_uses_private_position_oracle"]:
        raise AssertionError("Custody screening scope changed")
    selected = result["selected_trace"]
    complete = result["complete_tree"]
    if selected != {
        "top_leaf": 18_475,
        "screening_start_calls": 1_270_671,
        "target_iteration": 471_449,
        "target_middle_leaf": 165,
        "source_iteration": 1_270_670,
        "source_middle_leaf": 229,
        "complete_signatures": 2,
        "disclosed_selected_semantic_nodes": 3,
        "fault_roots_match_private_oracle": True,
        "two_source_digits_cover_target": True,
        "partial_target_bytes_exposed": False,
    }:
        raise AssertionError("Custody selected public-path result changed")
    if complete != {
        "top_leaf": 18_475,
        "middle_leaf_pair_classes": 128,
        "public_middle_leaf_bytes": 5_120,
        "top_selector_start_calls": 53_491_150,
        "position_revealing_prefix_attempts": 846,
        "complete_acquisition_signatures": 128,
        "complete_signatures_if_position_hidden_until_completion": 53_491_150,
        "identical_honest_top_suffixes": True,
        "public_tree_matches_private_tree": True,
        "dedicated_leaf_export_required": False,
    }:
        raise AssertionError("Custody complete public-tree result changed")
    remaining = result["remaining_attack_requirements"]
    if remaining["production_partial_target_release_proven"]:
        raise AssertionError("Custody public evidence claimed a production target release")
    if remaining["physical_fault_targeting_proven"]:
        raise AssertionError("Custody public evidence claimed physical fault targeting")


def check_source(root: Path) -> None:
    source = (root / "bonsai.tests-ledger/src/sign/custody_analysis_tests.rs").read_text()
    required = [
        "custody_complete_semantic_source_universe",
        "custody_complete_signatures_expose_selected_semantic_nodes",
        "custody_complete_signatures_reconstruct_middle_tree",
        "assert_eq!(sources.len(), 81_760)",
        "assert_eq!(source_counter_probes, 340_367_914)",
        "assert_eq!(compatible.load(Ordering::Relaxed), 80_320)",
        "assert_eq!(two_source_targets, 14)",
        "assert_eq!(selected_counter_probes, 4_521)",
        "assert_eq!(composition_faulted_operations, Some(3))",
        "assert_eq!(screening_start_calls, 1_270_671)",
        "assert_eq!(screening_start_calls, 53_491_150)",
        "assert_eq!(matching_top_attempts, 846)",
        PUBLIC_PATH_PREFIX,
        PUBLIC_TREE_PREFIX,
        "assert!(forgery_verified)",
        RESULT_PREFIX,
    ]
    for marker in required:
        if marker not in source:
            raise AssertionError(f"missing Custody source assertion: {marker!r}")


def rerun(root: Path, test: str, prefix: str) -> dict[str, object]:
    environment = os.environ.copy()
    environment["CARGO_NET_OFFLINE"] = "true"
    completed = subprocess.run(
        [
            "cargo",
            "test",
            "--release",
            "--locked",
            "--offline",
            test,
            "--",
            "--ignored",
            "--nocapture",
        ],
        cwd=root / "bonsai.tests-ledger",
        env=environment,
        capture_output=True,
        text=True,
    )
    if completed.returncode != 0:
        raise AssertionError(
            f"Custody test {test} failed:\n"
            f"stdout:\n{completed.stdout}\n"
            f"stderr:\n{completed.stderr}"
        )
    for line in (completed.stdout + "\n" + completed.stderr).splitlines():
        if prefix in line:
            return json.loads(line.split(prefix, 1)[1])
    raise AssertionError(f"Custody test {test} did not print {prefix}")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--run",
        action="store_true",
        help="rerun the approximately 47-minute exhaustive test",
    )
    parser.add_argument(
        "--run-public",
        action="store_true",
        help="rerun the approximately 40-second public-disclosure controls",
    )
    args = parser.parse_args()

    root = workspace()
    path, expected = expected_result()
    public_path, expected_public = expected_public_result()
    check_result(expected)
    check_public_result(expected_public)
    check_source(root)
    result = {
        "artifact_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "exhaustive_rerun": False,
        "forgery_verified": True,
        "minimum_source_transcripts": 2,
        "public_disclosure_artifact_sha256": hashlib.sha256(
            public_path.read_bytes()
        ).hexdigest(),
        "public_disclosure_rerun": False,
        "public_tree_matches_private_tree": True,
        "semantic_oracle_only": True,
        "semantic_oracle_public_tree_bridged": True,
        "source_device_faults_required_if_transport_matches_model": 2,
        "source_schedules": 81_760,
        "target_device_faults_required": 0,
        "two_source_targets": 14,
    }
    if args.run:
        actual = rerun(root, "custody_complete_semantic_source_universe", RESULT_PREFIX)
        if actual != expected:
            raise AssertionError("Custody exhaustive output changed")
        result["exhaustive_rerun"] = True
    if args.run_public:
        actual_path = rerun(
            root,
            "custody_complete_signatures_expose_selected_semantic_nodes",
            PUBLIC_PATH_PREFIX,
        )
        if actual_path != expected_public["selected_trace"]:
            raise AssertionError("Custody selected public-path output changed")
        actual_tree = rerun(
            root,
            "custody_complete_signatures_reconstruct_middle_tree",
            PUBLIC_TREE_PREFIX,
        )
        if actual_tree != expected_public["complete_tree"]:
            raise AssertionError("Custody complete public-tree output changed")
        result["public_disclosure_rerun"] = True
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
