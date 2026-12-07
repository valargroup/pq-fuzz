#!/usr/bin/env python3
"""Quantify fixed-base and multi-target screening for the Ledger splice positions."""

from __future__ import annotations

import json
import math


CASES = {
    "exact_position": {"bits": 23, "observed_first_collision": 4974},
    "upper_position": {"bits": 16, "observed_first_collision": 219},
    "top_leaf": {"bits": 9, "observed_first_collision": 18},
}


def target_match_probability(bits: int, bases: int) -> float:
    buckets = 1 << bits
    return -math.expm1(bases * math.log1p(-1 / buckets))


def fixed_pool_strategy(bits: int) -> tuple[int, float, float]:
    limit = 4 * math.isqrt(1 << bits) + 4
    best = (0, math.inf, 0.0)
    for bases in range(1, limit + 1):
        probability = target_match_probability(bits, bases)
        expected = bases + 1 / probability
        if expected < best[1]:
            best = (bases, expected, probability)
    return best


def birthday_collision_probability(bits: int, samples: int) -> float:
    buckets = 1 << bits
    if samples > buckets:
        return 1.0
    log_no_collision = sum(math.log1p(-used / buckets) for used in range(samples))
    return -math.expm1(log_no_collision)


def median_birthday_samples(bits: int) -> int:
    samples = 1
    while birthday_collision_probability(bits, samples) < 0.5:
        samples += 1
    return samples


def expected_birthday_samples(bits: int) -> float:
    buckets = 1 << bits
    samples = 0
    survival = 1.0
    expected = 0.0
    while survival > 1e-15:
        expected += survival
        samples += 1
        survival *= 1 - (samples - 1) / buckets
    return expected


def main() -> None:
    cases = {}
    for name, case in CASES.items():
        bits = case["bits"]
        bases, expected, probability = fixed_pool_strategy(bits)
        observed = case["observed_first_collision"]
        cases[name] = {
            "bits": bits,
            "buckets": 1 << bits,
            "expected_birthday_sessions": round(expected_birthday_samples(bits), 6),
            "fixed_base_expected_start_probes": 1 << bits,
            "fixed_pool_complete_bases": bases,
            "fixed_pool_expected_total_operations": round(expected, 6),
            "fixed_pool_fresh_target_match_probability": round(probability, 12),
            "median_birthday_sessions": median_birthday_samples(bits),
            "observed_first_collision_session": observed,
            "observed_collision_cumulative_probability": round(
                birthday_collision_probability(bits, observed), 12
            ),
        }
    print(
        json.dumps(
            {
                "assumptions": {
                    "base_cost": "one operation per retained complete signature",
                    "bucket_model": "independent uniform live position bits",
                    "target_cost": "one Start operation per fresh target",
                },
                "cases": cases,
            },
            indent=2,
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    main()
