#!/usr/bin/env python3
"""Validate and reconcile CA-PT-25 V2 fleet checkpoints."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Callable, NoReturn, Sequence


CHECKPOINT_VERSION = "CA_PT_25_CHECKPOINT_V2"
CHECKSUM_DOMAIN = b"CA-PT-25/checkpoint-checksum/v1"
RESULT_PREFIX = "CA_PT_25_CHECKPOINT_RECONCILE="
U128_MAX = 2**128 - 1


class ReconcileError(ValueError):
    """The checkpoint set cannot support a coverage claim."""


@dataclass(frozen=True)
class Checkpoint:
    source: str
    manifest_hash: str
    shard_start: int
    shard_end: int
    next_cell: int
    cells_scanned: int
    qualifying_counters: int
    hit_cell: int | None
    hit_source_index: int | None

    def body(self) -> str:
        hit_cell = "none" if self.hit_cell is None else str(self.hit_cell)
        hit_source = (
            "none" if self.hit_source_index is None else str(self.hit_source_index)
        )
        return (
            f"{CHECKPOINT_VERSION}\n"
            f"manifest_hash={self.manifest_hash}\n"
            f"shard_start={self.shard_start}\n"
            f"shard_end={self.shard_end}\n"
            f"next_cell={self.next_cell}\n"
            f"cells_scanned={self.cells_scanned}\n"
            f"qualifying_counters={self.qualifying_counters}\n"
            f"hit_cell={hit_cell}\n"
            f"hit_source_index={hit_source}\n"
        )

    def encode(self) -> str:
        body = self.body()
        return f"{body}checksum={checkpoint_checksum(body)}\n"


def checkpoint_checksum(body: str) -> str:
    digest = hashlib.blake2b(CHECKSUM_DOMAIN + body.encode(), digest_size=64).digest()
    return digest[:32].hex()


def parse_u128(value: str, field: str, source: str) -> int:
    if not value or not value.isascii() or not value.isdecimal():
        raise ReconcileError(f"{source}: {field} is not a canonical u128")
    parsed = int(value)
    if parsed > U128_MAX:
        raise ReconcileError(f"{source}: {field} exceeds u128")
    return parsed


def parse_optional_u128(value: str, field: str, source: str) -> int | None:
    if value == "none":
        return None
    return parse_u128(value, field, source)


def parse_checkpoint(text: str, source: str) -> Checkpoint:
    lines = text.splitlines()
    names = [
        "manifest_hash",
        "shard_start",
        "shard_end",
        "next_cell",
        "cells_scanned",
        "qualifying_counters",
        "hit_cell",
        "hit_source_index",
        "checksum",
    ]
    if len(lines) != len(names) + 1:
        raise ReconcileError(f"{source}: checkpoint is truncated or has trailing fields")
    if lines[0] != CHECKPOINT_VERSION:
        raise ReconcileError(f"{source}: checkpoint version mismatch")
    values: dict[str, str] = {}
    for line, name in zip(lines[1:], names, strict=True):
        prefix = f"{name}="
        if not line.startswith(prefix):
            raise ReconcileError(f"{source}: expected field {name}")
        values[name] = line[len(prefix) :]

    manifest_hash = values["manifest_hash"]
    if len(manifest_hash) != 64 or any(
        character not in "0123456789abcdef" for character in manifest_hash
    ):
        raise ReconcileError(f"{source}: manifest_hash is not 32-byte lowercase hex")
    checkpoint = Checkpoint(
        source=source,
        manifest_hash=manifest_hash,
        shard_start=parse_u128(values["shard_start"], "shard_start", source),
        shard_end=parse_u128(values["shard_end"], "shard_end", source),
        next_cell=parse_u128(values["next_cell"], "next_cell", source),
        cells_scanned=parse_u128(values["cells_scanned"], "cells_scanned", source),
        qualifying_counters=parse_u128(
            values["qualifying_counters"], "qualifying_counters", source
        ),
        hit_cell=parse_optional_u128(values["hit_cell"], "hit_cell", source),
        hit_source_index=parse_optional_u128(
            values["hit_source_index"], "hit_source_index", source
        ),
    )
    if values["checksum"] != checkpoint_checksum(checkpoint.body()):
        raise ReconcileError(f"{source}: checkpoint checksum mismatch")
    return checkpoint


def validate_checkpoint(
    checkpoint: Checkpoint, expected_manifest: str, total_cells: int
) -> None:
    source = checkpoint.source
    if checkpoint.manifest_hash != expected_manifest:
        raise ReconcileError(f"{source}: checkpoint manifest mismatch")
    if checkpoint.shard_start > checkpoint.shard_end:
        raise ReconcileError(f"{source}: shard start exceeds shard end")
    if checkpoint.shard_end > total_cells:
        raise ReconcileError(f"{source}: shard lies outside the global domain")
    if not checkpoint.shard_start <= checkpoint.next_cell <= checkpoint.shard_end:
        raise ReconcileError(f"{source}: next cell lies outside the shard")
    expected_scanned = checkpoint.next_cell - checkpoint.shard_start
    if checkpoint.cells_scanned != expected_scanned:
        raise ReconcileError(f"{source}: scanned count does not match next cell")
    if checkpoint.qualifying_counters > checkpoint.cells_scanned:
        raise ReconcileError(f"{source}: qualifying count exceeds scanned count")
    hit = checkpoint.hit_cell
    hit_source = checkpoint.hit_source_index
    if (hit is None) != (hit_source is None):
        raise ReconcileError(f"{source}: checkpoint hit fields are incomplete")
    if hit is not None:
        if not checkpoint.shard_start <= hit < checkpoint.shard_end:
            raise ReconcileError(f"{source}: hit cell lies outside the shard")
        if checkpoint.next_cell != hit + 1:
            raise ReconcileError(f"{source}: next cell does not follow the hit cell")
        if checkpoint.qualifying_counters == 0:
            raise ReconcileError(f"{source}: hit checkpoint has no qualifying counter")


def complement(ranges: Sequence[tuple[int, int]], total_cells: int) -> list[list[int]]:
    gaps: list[list[int]] = []
    cursor = 0
    for start, end in ranges:
        if cursor < start:
            gaps.append([cursor, start])
        cursor = max(cursor, end)
    if cursor < total_cells:
        gaps.append([cursor, total_cells])
    return gaps


def reconcile(
    checkpoints: Sequence[Checkpoint], expected_manifest: str, total_cells: int
) -> dict[str, object]:
    if not checkpoints:
        raise ReconcileError("no checkpoints supplied")
    if total_cells < 0 or total_cells > U128_MAX:
        raise ReconcileError("total_cells is not a u128")
    if len(expected_manifest) != 64 or any(
        character not in "0123456789abcdef" for character in expected_manifest
    ):
        raise ReconcileError("expected manifest is not 32-byte lowercase hex")
    for checkpoint in checkpoints:
        validate_checkpoint(checkpoint, expected_manifest, total_cells)

    ordered = sorted(
        checkpoints,
        key=lambda checkpoint: (
            checkpoint.shard_start,
            checkpoint.shard_end,
            checkpoint.source,
        ),
    )
    seen_ranges: dict[tuple[int, int], str] = {}
    nonempty: list[Checkpoint] = []
    for checkpoint in ordered:
        shard = (checkpoint.shard_start, checkpoint.shard_end)
        if shard in seen_ranges:
            raise ReconcileError(
                f"{checkpoint.source}: duplicate shard range also used by "
                f"{seen_ranges[shard]}"
            )
        seen_ranges[shard] = checkpoint.source
        if checkpoint.shard_start < checkpoint.shard_end:
            nonempty.append(checkpoint)
    for previous, current in zip(nonempty, nonempty[1:]):
        if current.shard_start < previous.shard_end:
            raise ReconcileError(f"{current.source}: shard overlaps {previous.source}")

    processed = sorted(
        (checkpoint.shard_start, checkpoint.next_cell)
        for checkpoint in ordered
        if checkpoint.shard_start < checkpoint.next_cell
    )
    merged: list[tuple[int, int]] = []
    for start, end in processed:
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    gaps = complement(merged, total_cells)
    covered_cells = sum(end - start for start, end in merged)
    full_coverage = (
        not gaps
        and covered_cells == total_cells
        and (merged == [(0, total_cells)] if total_cells else not merged)
    )
    return {
        "checkpoint_count": len(ordered),
        "checkpoint_version": CHECKPOINT_VERSION,
        "covered_cells": covered_cells,
        "coverage_ranges": [[start, end] for start, end in merged],
        "declared_shard_cells": sum(
            checkpoint.shard_end - checkpoint.shard_start for checkpoint in ordered
        ),
        "empty_shard_count": sum(
            checkpoint.shard_start == checkpoint.shard_end for checkpoint in ordered
        ),
        "full_coverage": full_coverage,
        "gaps": gaps,
        "hit_checkpoint_count": sum(
            checkpoint.hit_cell is not None for checkpoint in ordered
        ),
        "incomplete_checkpoint_count": sum(
            checkpoint.next_cell != checkpoint.shard_end for checkpoint in ordered
        ),
        "manifest_hash": expected_manifest,
        "qualifying_counters": sum(
            checkpoint.qualifying_counters for checkpoint in ordered
        ),
        "total_cells": total_cells,
    }


def expect_error(action: Callable[[], object], contains: str) -> None:
    try:
        action()
    except ReconcileError as error:
        if contains not in str(error):
            raise AssertionError(f"unexpected error: {error}") from error
    else:
        raise AssertionError(f"expected error containing {contains!r}")


def run_self_tests() -> None:
    manifest = "11" * 32
    stale_manifest = "22" * 32

    def checkpoint(
        source: str,
        start: int,
        end: int,
        next_cell: int | None = None,
        *,
        manifest_hash: str = manifest,
        qualifying: int = 0,
        hit: int | None = None,
        hit_source: int | None = None,
    ) -> Checkpoint:
        next_cell = end if next_cell is None else next_cell
        return Checkpoint(
            source=source,
            manifest_hash=manifest_hash,
            shard_start=start,
            shard_end=end,
            next_cell=next_cell,
            cells_scanned=next_cell - start,
            qualifying_counters=qualifying,
            hit_cell=hit,
            hit_source_index=hit_source,
        )

    encoded = checkpoint("valid", 0, 3).encode()
    roundtrip = parse_checkpoint(encoded, "roundtrip")
    assert replace(roundtrip, source="valid") == checkpoint("valid", 0, 3)
    checksum_at = encoded.index("checksum=") + len("checksum=")
    replacement = "0" if encoded[checksum_at] != "0" else "1"
    corrupt = encoded[:checksum_at] + replacement + encoded[checksum_at + 1 :]
    expect_error(lambda: parse_checkpoint(corrupt, "corrupt"), "checksum mismatch")
    expect_error(
        lambda: parse_checkpoint("\n".join(encoded.splitlines()[:-1]), "truncated"),
        "truncated",
    )
    expect_error(
        lambda: reconcile(
            [checkpoint("stale", 0, 3, manifest_hash=stale_manifest)], manifest, 3
        ),
        "manifest mismatch",
    )
    expect_error(
        lambda: reconcile(
            [checkpoint("left", 0, 4), checkpoint("right", 3, 6)], manifest, 6
        ),
        "overlaps",
    )
    expect_error(
        lambda: reconcile(
            [checkpoint("first", 0, 3), checkpoint("duplicate", 0, 3)],
            manifest,
            3,
        ),
        "duplicate shard",
    )

    gap = reconcile(
        [checkpoint("left", 0, 3), checkpoint("right", 4, 6)], manifest, 6
    )
    assert gap["gaps"] == [[3, 4]] and not gap["full_coverage"]
    incomplete = reconcile([checkpoint("incomplete", 0, 5, 3)], manifest, 5)
    assert incomplete["gaps"] == [[3, 5]]
    assert incomplete["covered_cells"] == 3
    assert incomplete["incomplete_checkpoint_count"] == 1
    empty = reconcile([checkpoint("empty", 0, 0)], manifest, 3)
    assert empty["gaps"] == [[0, 3]] and not empty["full_coverage"]
    adjacent = reconcile(
        [checkpoint("left", 0, 3), checkpoint("right", 3, 5)], manifest, 5
    )
    assert adjacent["coverage_ranges"] == [[0, 5]]
    assert adjacent["full_coverage"]
    full = reconcile(
        [
            checkpoint("zero", 0, 2),
            checkpoint("one", 2, 5),
            checkpoint("two", 5, 7),
        ],
        manifest,
        7,
    )
    assert full["covered_cells"] == 7
    assert full["gaps"] == [] and full["full_coverage"]

    bad_scanned = replace(checkpoint("bad-scanned", 0, 3), cells_scanned=2)
    expect_error(lambda: reconcile([bad_scanned], manifest, 3), "scanned count")
    incomplete_hit = checkpoint("incomplete-hit", 0, 3, hit=2)
    expect_error(
        lambda: reconcile([incomplete_hit], manifest, 3), "hit fields are incomplete"
    )
    bad_hit = checkpoint(
        "bad-hit", 0, 5, 4, qualifying=1, hit=2, hit_source=7
    )
    expect_error(lambda: reconcile([bad_hit], manifest, 5), "does not follow")
    outside_hit = checkpoint(
        "outside-hit", 0, 5, qualifying=1, hit=5, hit_source=7
    )
    expect_error(lambda: reconcile([outside_hit], manifest, 5), "outside the shard")
    unqualified_hit = checkpoint(
        "unqualified-hit", 0, 5, 3, hit=2, hit_source=7
    )
    expect_error(
        lambda: reconcile([unqualified_hit], manifest, 5), "no qualifying counter"
    )
    valid_hit = reconcile(
        [checkpoint("valid-hit", 0, 5, 3, qualifying=1, hit=2, hit_source=7)],
        manifest,
        5,
    )
    assert valid_hit["hit_checkpoint_count"] == 1
    assert valid_hit["gaps"] == [[3, 5]]

    print(
        "CA_PT_25_CHECKPOINT_RECONCILE_SELF_TEST="
        + json.dumps(
            {
                "boundary_adjacency": True,
                "corrupt_checksum_rejected": True,
                "duplicate_rejected": True,
                "empty_shard_checked": True,
                "full_toy_coverage": True,
                "gap_reported": True,
                "hit_fields_checked": True,
                "incomplete_shard_reported": True,
                "overlap_rejected": True,
                "stale_manifest_rejected": True,
                "truncated_checkpoint_rejected": True,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
    )


def fail(message: str) -> NoReturn:
    print(f"checkpoint reconciliation failed: {message}", file=sys.stderr)
    raise SystemExit(2)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--self-test", action="store_true", help="run deterministic in-memory tests"
    )
    parser.add_argument(
        "--manifest-hash", help="required 32-byte manifest hash in lowercase hex"
    )
    parser.add_argument("--total-cells", type=int, help="size of the global cell domain")
    parser.add_argument("checkpoints", nargs="*", type=Path)
    arguments = parser.parse_args()

    if arguments.self_test:
        if arguments.manifest_hash is not None or arguments.total_cells is not None:
            fail("--self-test does not accept reconciliation options")
        if arguments.checkpoints:
            fail("--self-test does not accept checkpoint paths")
        run_self_tests()
        return
    if arguments.manifest_hash is None:
        fail("--manifest-hash is required")
    if arguments.total_cells is None:
        fail("--total-cells is required")
    if not arguments.checkpoints:
        fail("at least one checkpoint path is required")
    try:
        checkpoints = [
            parse_checkpoint(path.read_text(), str(path))
            for path in arguments.checkpoints
        ]
        result = reconcile(
            checkpoints, arguments.manifest_hash, arguments.total_cells
        )
    except (OSError, ReconcileError) as error:
        fail(str(error))
    print(RESULT_PREFIX + json.dumps(result, sort_keys=True, separators=(",", ":")))


if __name__ == "__main__":
    main()
