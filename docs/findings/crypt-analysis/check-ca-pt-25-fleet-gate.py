#!/usr/bin/env python3
"""Check the CA-PT-25 global-shard and durable-checkpoint gate."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import tempfile
from pathlib import Path


SELF_TEST_PREFIX = "CA_PT_25_SELF_TEST="
GATE_PREFIX = "CA_PT_25_FLEET_GATE="
RESULT_PREFIX = "CA_PT_25_FLEET_RESULT="
TOTAL_CELLS = 169_737_107_537_920


def directory() -> Path:
    return Path(__file__).resolve().parent


def decode_prefixed(output: str, prefix: str) -> dict[str, object]:
    at = output.find(prefix)
    if at < 0:
        raise AssertionError(f"missing result prefix: {prefix}")
    result, _ = json.JSONDecoder().raw_decode(output[at + len(prefix) :])
    return result


def run_harness(extra: dict[str, str]) -> str:
    environment = os.environ.copy()
    environment.update(extra)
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
            f"fleet gate failed:\nstdout:\n{completed.stdout}\nstderr:\n{completed.stderr}"
        )
    return completed.stdout + "\n" + completed.stderr


def checkpoint_checksum(path: Path) -> str:
    text = path.read_text()
    body, checksum_line = text.rsplit("checksum=", 1)
    recorded = checksum_line.strip()
    digest = hashlib.blake2b(
        b"CA-PT-25/checkpoint-checksum/v1" + body.encode(), digest_size=64
    ).digest()[:32]
    if recorded != digest.hex():
        raise AssertionError(f"checkpoint checksum changed: {path.name}")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_frozen() -> tuple[Path, dict[str, object]]:
    artifact_path = directory() / "ca-pt-25-fleet-gate-output.json"
    artifact = json.loads(artifact_path.read_text())
    gate = artifact["dry_gate"]
    required_gate = {
        "checkpoint_version": "CA_PT_25_CHECKPOINT_V2",
        "first_cell_id": 0,
        "hit_resume_supported": True,
        "last_cell_id": TOTAL_CELLS - 1,
        "next_cell_id": 0,
        "predicate_version": "ca-pt-25/honest-plus-one-fault/exact-v1",
        "run_requested": False,
        "self_tests_passed": True,
        "shard_count": 1,
        "shard_end_exclusive": TOTAL_CELLS,
        "shard_start": 0,
        "source_exposure_model": "streamed_top_wots_even_if_complete_source_rejects",
        "source_revision_bound_by_generated_bytes": True,
        "target_count": 39_520,
        "total_cells": TOTAL_CELLS,
        "u32_max_in_domain": True,
    }
    for name, value in required_gate.items():
        if gate.get(name) != value:
            raise AssertionError(f"fleet gate field changed: {name}")
    for name in ["executable_identity_hash", "manifest_hash"]:
        value = gate[name]
        if not isinstance(value, str) or len(value) != 64:
            raise AssertionError(f"fleet gate hash is invalid: {name}")
    if not artifact["bounded_search_shard_run"]:
        raise AssertionError("frozen gate lost its completed bounded shard")
    if artifact["full_counter_search_run"] or artifact["hit_replay_exercised"]:
        raise AssertionError("frozen gate overclaims fleet-search or hit-replay coverage")
    completed = artifact["completed_search_shard"]
    if completed["shard_start"] != 102_400_058:
        raise AssertionError("completed search shard start changed")
    if completed["shard_end_exclusive"] != 204_800_116:
        raise AssertionError("completed search shard end changed")
    if completed["cells_scanned"] != 102_400_058:
        raise AssertionError("completed search shard cell count changed")
    if completed["qualifying_counters"] != 24_792:
        raise AssertionError("completed search shard qualifier count changed")
    if completed["forgery_claim"] or completed["forgery_verified"]:
        raise AssertionError("completed search shard overclaims a forgery")
    if not completed["checkpoint_loaded_on_resume"]:
        raise AssertionError("completed search shard resume was not exercised")
    if completed["new_cells_scanned_on_resume"] != 0:
        raise AssertionError("completed search shard resume changed coverage")
    if artifact["first_cell_resume"]["new_cells_scanned"] != 0:
        raise AssertionError("checkpoint resume scanned a completed cell again")
    last = artifact["last_cell_run"]
    if last["root_index"] != 39_519 or last["counter"] != 2**32 - 1:
        raise AssertionError("last-cell boundary changed")
    if last["cell_id"] != TOTAL_CELLS - 1:
        raise AssertionError("last-cell ID changed")
    for name in ["first_cell_run", "last_cell_run"]:
        result = artifact[name]
        if result["cells_scanned"] != 1 or not result["shard_exhausted"]:
            raise AssertionError(f"boundary shard changed: {name}")
        if result["forgery_claim"] or result["forgery_verified"]:
            raise AssertionError(f"boundary shard overclaims a forgery: {name}")

    first = directory() / "ca-pt-25-first-cell.checkpoint"
    last_checkpoint = directory() / "ca-pt-25-last-cell.checkpoint"
    if checkpoint_checksum(first) != artifact["first_cell_checkpoint_sha256"]:
        raise AssertionError("first-cell checkpoint artifact changed")
    if checkpoint_checksum(last_checkpoint) != artifact["last_cell_checkpoint_sha256"]:
        raise AssertionError("last-cell checkpoint artifact changed")
    search_checkpoint = directory() / "ca-pt-25-shard-1-of-1657588.checkpoint"
    if checkpoint_checksum(search_checkpoint) != completed["checkpoint_sha256"]:
        raise AssertionError("completed search checkpoint artifact changed")

    source = (directory() / "actual-splice/src/main.rs").read_text()
    for marker in [
        "CA_PT_25_CHECKPOINT_V2",
        "checkpoint checksum mismatch",
        "ca_pt_25_mul_div_floor",
        "ca_pt_25_shard_bounds",
        "atomic_write_checkpoint",
        "hit_source_index",
        "hit_replayed_from_checkpoint",
        "streamed_top_wots_even_if_complete_source_rejects",
        "last_cross_checked_root",
        "BONSAI_CA_PT_25_FLEET_GATE",
    ]:
        if marker not in source:
            raise AssertionError(f"missing fleet-gate source evidence: {marker!r}")
    return artifact_path, artifact


def check_gate_shape(actual: dict[str, object]) -> None:
    if actual["target_count"] != 39_520 or actual["total_cells"] != TOTAL_CELLS:
        raise AssertionError("rerun table dimensions changed")
    if actual["first_cell_id"] != 0 or actual["last_cell_id"] != TOTAL_CELLS - 1:
        raise AssertionError("rerun global boundaries changed")
    if actual["run_requested"]:
        raise AssertionError("dry gate unexpectedly launched a search")


def run_boundaries(manifest_hash: str) -> None:
    with tempfile.TemporaryDirectory(prefix="ca-pt-25-checkpoint-") as temporary:
        first = Path(temporary) / "first.checkpoint"
        base = {
            "BONSAI_CA_PT_25_FLEET_GATE": "1",
            "BONSAI_CA_PT_25_RUN": "1",
            "BONSAI_CA_PT_25_SHARD_COUNT": str(TOTAL_CELLS),
        }
        first_env = base | {
            "BONSAI_CA_PT_25_SHARD_Q": "0",
            "BONSAI_CA_PT_25_CHECKPOINT": str(first),
        }
        first_output = run_harness(first_env)
        first_gate = decode_prefixed(first_output, GATE_PREFIX)
        first_result = decode_prefixed(first_output, RESULT_PREFIX)
        if first_gate["manifest_hash"] != manifest_hash:
            raise AssertionError("first-cell manifest differs from the dry gate")
        if first_gate["checkpoint_loaded"] or first_result["cells_scanned"] != 1:
            raise AssertionError("first-cell shard did not execute exactly once")
        if first_result["shard_end_exclusive"] != 1:
            raise AssertionError("first-cell shard boundary changed")

        resume_output = run_harness(first_env)
        resume_gate = decode_prefixed(resume_output, GATE_PREFIX)
        resume_result = decode_prefixed(resume_output, RESULT_PREFIX)
        if not resume_gate["checkpoint_loaded"] or resume_gate["next_cell_id"] != 1:
            raise AssertionError("completed first-cell checkpoint did not resume")
        if resume_result != first_result:
            raise AssertionError("resumed first-cell result changed")

        last_path = Path(temporary) / "last.checkpoint"
        last_output = run_harness(
            base
            | {
                "BONSAI_CA_PT_25_SHARD_Q": str(TOTAL_CELLS - 1),
                "BONSAI_CA_PT_25_CHECKPOINT": str(last_path),
            }
        )
        last_gate = decode_prefixed(last_output, GATE_PREFIX)
        last_result = decode_prefixed(last_output, RESULT_PREFIX)
        if last_gate["first_cell_id"] != TOTAL_CELLS - 1:
            raise AssertionError("last-cell shard decoded the wrong cell")
        if last_result["cells_scanned"] != 1 or not last_result["shard_exhausted"]:
            raise AssertionError("last-cell shard did not complete")
        checkpoint_checksum(first)
        checkpoint_checksum(last_path)


def run_search_shard(manifest_hash: str) -> None:
    with tempfile.TemporaryDirectory(prefix="ca-pt-25-search-") as temporary:
        checkpoint = Path(temporary) / "shard.checkpoint"
        environment = {
            "BONSAI_CA_PT_25_FLEET_GATE": "1",
            "BONSAI_CA_PT_25_RUN": "1",
            "BONSAI_CA_PT_25_SHARD_Q": "1",
            "BONSAI_CA_PT_25_SHARD_COUNT": "1657588",
            "BONSAI_CA_PT_25_CHECKPOINT_INTERVAL": "10000000",
            "BONSAI_CA_PT_25_CHECKPOINT": str(checkpoint),
        }
        first_output = run_harness(environment)
        first_gate = decode_prefixed(first_output, GATE_PREFIX)
        first_result = decode_prefixed(first_output, RESULT_PREFIX)
        if first_gate["manifest_hash"] != manifest_hash:
            raise AssertionError("search-shard manifest differs from the dry gate")
        expected = {
            "cells_scanned": 102_400_058,
            "forgery_claim": False,
            "forgery_verified": False,
            "manifest_hash": manifest_hash,
            "q": 1,
            "qualifying_counters": 24_792,
            "shard_count": 1_657_588,
            "shard_end_exclusive": 204_800_116,
            "shard_exhausted": True,
            "shard_start": 102_400_058,
        }
        if first_result != expected:
            raise AssertionError("completed search-shard result changed")
        resume_output = run_harness(environment)
        resume_gate = decode_prefixed(resume_output, GATE_PREFIX)
        resume_result = decode_prefixed(resume_output, RESULT_PREFIX)
        if not resume_gate["checkpoint_loaded"]:
            raise AssertionError("completed search-shard checkpoint did not load")
        if resume_gate["next_cell_id"] != expected["shard_end_exclusive"]:
            raise AssertionError("completed search-shard resume position changed")
        if resume_result != expected:
            raise AssertionError("completed search-shard resume result changed")
        checkpoint_checksum(checkpoint)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--run-self-test", action="store_true")
    parser.add_argument("--run-dry-gate", action="store_true")
    parser.add_argument("--run-boundaries", action="store_true")
    parser.add_argument("--run-search-shard", action="store_true")
    args = parser.parse_args()
    artifact_path, artifact = check_frozen()
    output = {
        "artifact_sha256": hashlib.sha256(artifact_path.read_bytes()).hexdigest(),
        "boundaries_rerun": False,
        "dry_gate_rerun": False,
        "full_counter_search_run": False,
        "search_shard_rerun": False,
        "self_test_rerun": False,
        "total_cells": TOTAL_CELLS,
    }
    if args.run_self_test:
        actual = decode_prefixed(
            run_harness({"BONSAI_CA_PT_25_SELF_TEST": "1"}), SELF_TEST_PREFIX
        )
        if actual != artifact["self_test"]:
            raise AssertionError("fleet self-test output changed")
        output["self_test_rerun"] = True
    manifest_hash = artifact["dry_gate"]["manifest_hash"]
    if args.run_dry_gate or args.run_boundaries or args.run_search_shard:
        actual_gate = decode_prefixed(
            run_harness({"BONSAI_CA_PT_25_FLEET_GATE": "1"}), GATE_PREFIX
        )
        check_gate_shape(actual_gate)
        manifest_hash = actual_gate["manifest_hash"]
        output["dry_gate_rerun"] = True
    if args.run_boundaries:
        run_boundaries(manifest_hash)
        output["boundaries_rerun"] = True
    if args.run_search_shard:
        run_search_shard(manifest_hash)
        output["search_shard_rerun"] = True
    print(json.dumps(output, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
