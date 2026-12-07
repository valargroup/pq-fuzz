#!/usr/bin/env python3
"""Quantify Bonsai's expected FORS security under fresh wallet copy shares."""

from __future__ import annotations

import json
import math


FORS_HEIGHT = 10
FORS_TREES = 18
POSITION_BITS = 32
SHARES_PER_POLICY_BUDGET = 16
PROFILES = {
    "high_volume": {"position_bits": 32, "share_log2": 24},
    "regular": {"position_bits": 23, "share_log2": 17},
}


def coverage(uses: int) -> float:
    return (1 - (1 - 2.0**-FORS_HEIGHT) ** uses) ** FORS_TREES


def poisson_probabilities(mean: float) -> list[float]:
    last = int(mean + 14 * math.sqrt(mean + 1) + 40)
    return [
        math.exp(-mean + uses * math.log(mean) - math.lgamma(uses + 1))
        for uses in range(last)
    ]


def expected_security_bits(position_bits: int, log2_signatures: float) -> float:
    mean = 2.0 ** (log2_signatures - position_bits)
    used = sum(
        probability * coverage(uses)
        for uses, probability in enumerate(poisson_probabilities(mean))
    )
    return (POSITION_BITS - position_bits) - math.log2(used)


def profile_result(position_bits: int, share_log2: int) -> dict[str, int | float]:
    def bits(copies: int) -> float:
        return expected_security_bits(position_bits, share_log2 + math.log2(copies))

    crossing = next(copies for copies in range(1, 10_000) if bits(copies) <= 160)
    return {
        "bits_at_128_copies": round(bits(128), 6),
        "bits_at_policy_budget": round(bits(SHARES_PER_POLICY_BUDGET), 6),
        "copies_at_or_below_160_bits": crossing,
        "copies_before_160_bit_crossing": crossing - 1,
        "first_copy_over_policy_budget": SHARES_PER_POLICY_BUDGET + 1,
        "security_bits_at_crossing": round(bits(crossing), 6),
        "security_bits_before_crossing": round(bits(crossing - 1), 6),
        "signatures_per_copy": 1 << share_log2,
    }


def main() -> None:
    result = {
        "model": "Bonsai expected FORS coverage",
        "profiles": {
            name: profile_result(**profile) for name, profile in PROFILES.items()
        },
        "shares_per_policy_budget": SHARES_PER_POLICY_BUDGET,
    }
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
