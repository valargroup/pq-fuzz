#!/usr/bin/env python3
"""Reduced model of the Ledger Start, partial-FORS, and restart oracle."""

from __future__ import annotations

import hashlib
import json
import math
from dataclasses import dataclass


POSITIONS = 256
FORS_TREES = 4
FORS_LEAVES = 16
EXPOSURES = 64
CHARGED_START_BUDGET = 64
SECRET = b"reduced-bonsai-position-oracle"


def digest(label: bytes, *parts: bytes) -> bytes:
    value = hashlib.sha256()
    value.update(label)
    for part in parts:
        value.update(len(part).to_bytes(4, "big"))
        value.update(part)
    return value.digest()


def message(number: int) -> bytes:
    return number.to_bytes(8, "big")


@dataclass(frozen=True)
class Selection:
    randomizer: bytes
    position: int
    leaves: tuple[int, ...]


@dataclass(frozen=True)
class Signature:
    message: bytes
    selection: Selection
    fors: tuple[bytes, ...]
    suffix: bytes


class ReducedSigner:
    """Models only the secret position selection and fixed-position FORS key."""

    def start(self, signed_message: bytes) -> Selection:
        randomizer = digest(b"R", SECRET, signed_message)
        position = int.from_bytes(randomizer[:4], "big") % POSITIONS
        leaf_bytes = digest(b"D", randomizer, signed_message)
        leaves = tuple(leaf_bytes[tree] % FORS_LEAVES for tree in range(FORS_TREES))
        return Selection(randomizer, position, leaves)

    def fors_secret(self, position: int, tree: int, leaf: int) -> bytes:
        return digest(
            b"FORS",
            SECRET,
            position.to_bytes(4, "big"),
            tree.to_bytes(4, "big"),
            leaf.to_bytes(4, "big"),
        )

    def partial_fors(self, selection: Selection) -> tuple[bytes, ...]:
        return tuple(
            self.fors_secret(selection.position, tree, leaf)
            for tree, leaf in enumerate(selection.leaves)
        )

    def suffix(self, position: int) -> bytes:
        # A real signature reuses a valid WOTS and authentication-path suffix at the same
        # position because the FORS public key is fixed for that FORS key.
        return digest(b"SUFFIX", SECRET, position.to_bytes(4, "big"))

    def verify(self, signature: Signature) -> bool:
        expected = self.start(signature.message)
        return (
            signature.selection == expected
            and signature.fors == self.partial_fors(expected)
            and signature.suffix == self.suffix(expected.position)
        )


def collect_uncharged(signer: ReducedSigner, target: int) -> dict[str, object]:
    exposed: list[dict[int, bytes]] = [dict() for _ in range(FORS_TREES)]
    signed_messages: set[bytes] = set()
    probes = 0
    matches = 0
    completed = 0
    suffix = b""
    number = 0
    while matches < EXPOSURES:
        candidate = message(number)
        number += 1
        probes += 1
        selection = signer.start(candidate)
        if selection.position != target:
            continue
        proof = signer.partial_fors(selection)
        for tree, (leaf, secret) in enumerate(zip(selection.leaves, proof, strict=True)):
            exposed[tree][leaf] = secret
        signed_messages.add(candidate)
        if not suffix:
            # The attacker completes one matching signature to obtain its fixed-position suffix.
            suffix = signer.suffix(target)
            completed += 1
        matches += 1

    fresh_probes = 0
    while True:
        candidate = message(number)
        number += 1
        probes += 1
        fresh_probes += 1
        selection = signer.start(candidate)
        if selection.position != target or candidate in signed_messages:
            continue
        if not all(leaf in exposed[tree] for tree, leaf in enumerate(selection.leaves)):
            continue
        forged = Signature(
            candidate,
            selection,
            tuple(exposed[tree][leaf] for tree, leaf in enumerate(selection.leaves)),
            suffix,
        )
        assert signer.verify(forged)
        return {
            "forgery_verified": True,
            "completed_signatures": completed,
            "fresh_message": candidate.hex(),
            "fresh_search_probes": fresh_probes,
            "matching_partial_exposures": matches,
            "start_probes": probes,
            "target_position": target,
            "unique_leaves_by_tree": [len(tree) for tree in exposed],
        }


def collect_with_precharge(signer: ReducedSigner, target: int) -> dict[str, object]:
    matches = 0
    for number in range(CHARGED_START_BUDGET):
        # The production fix burns one unit before this call returns any selector.
        if signer.start(message(number)).position == target:
            matches += 1
    return {
        "budget_exhausted_before_forgery": matches < EXPOSURES,
        "charged_start_budget": CHARGED_START_BUDGET,
        "matching_partial_exposures": matches,
        "target_position": target,
    }


def main() -> None:
    signer = ReducedSigner()
    target = 7
    result = {
        "full_parameter_estimate": {
            "coverage_probability": (1 - (1 - 1 / 1024) ** 4096) ** 18,
            "expected_start_probes": 4096 * 2**23,
            "expected_start_probes_log2": math.log2(4096 * 2**23),
            "matching_partial_exposures": 4096,
            "regular_live_positions": 2**23,
        },
        "model": {
            "exposures": EXPOSURES,
            "fors_leaves": FORS_LEAVES,
            "fors_trees": FORS_TREES,
            "positions": POSITIONS,
        },
        "precharged": collect_with_precharge(signer, target),
        "uncharged": collect_uncharged(signer, target),
    }
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
