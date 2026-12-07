#!/usr/bin/env python3
"""Model one honest plus one faulted fixed-sum WOTS transcript."""

from __future__ import annotations

import json
import math


CHAINS = 53
MAX_DIGIT = 7
DIGIT_SUM = 232
FAULT_SOURCES = 40_960
TARGET_ROOTS = 40_960
COUNTERS_PER_ROOT = 1 << 32
SAMPLES = 10_000
SEED = 0x6A09_E667_F3BC_C909
MASK64 = (1 << 64) - 1


class SplitMix64:
    """A version-stable generator used only to make the model reproducible."""

    def __init__(self, seed: int) -> None:
        self.state = seed & MASK64

    def next_u64(self) -> int:
        self.state = (self.state + 0x9E37_79B9_7F4A_7C15) & MASK64
        value = self.state
        value = ((value ^ (value >> 30)) * 0xBF58_476D_1CE4_E5B9) & MASK64
        value = ((value ^ (value >> 27)) * 0x94D0_49BB_1331_11EB) & MASK64
        return value ^ (value >> 31)

    def randbelow(self, stop: int) -> int:
        if stop <= 0:
            raise ValueError("stop must be positive")
        bits = stop.bit_length()
        words = (bits + 63) // 64
        excess = words * 64 - bits
        while True:
            value = 0
            for _ in range(words):
                value = (value << 64) | self.next_u64()
            value >>= excess
            if value < stop:
                return value


def suffix_counts() -> list[list[int]]:
    counts = [[0] * (DIGIT_SUM + 1) for _ in range(CHAINS + 1)]
    counts[0][0] = 1
    for length in range(1, CHAINS + 1):
        for total in range(DIGIT_SUM + 1):
            counts[length][total] = sum(
                counts[length - 1][total - digit]
                for digit in range(MAX_DIGIT + 1)
                if total >= digit
            )
    return counts


def sample_vector(random: SplitMix64, counts: list[list[int]]) -> list[int]:
    digits = []
    remaining = DIGIT_SUM
    for length in range(CHAINS, 0, -1):
        choices = [
            counts[length - 1][remaining - digit]
            if remaining >= digit
            else 0
            for digit in range(MAX_DIGIT + 1)
        ]
        selected = random.randbelow(sum(choices))
        for digit, weight in enumerate(choices):
            if selected < weight:
                digits.append(digit)
                remaining -= digit
                break
            selected -= weight
    assert remaining == 0
    return digits


def bounded_compositions(bounds: list[int], total: int) -> int:
    """Count vectors whose coordinates are within 0..bound and sum to total."""
    counts = [0] * (total + 1)
    counts[0] = 1
    for bound in bounds:
        following = [0] * (total + 1)
        window = 0
        for subtotal in range(total + 1):
            window += counts[subtotal]
            if subtotal > bound:
                window -= counts[subtotal - bound - 1]
            following[subtotal] = window
        counts = following
    return counts[total]


def coverage_count(honest: list[int], faulted: list[int]) -> int:
    minimum = [min(h, f) for h, f in zip(honest, faulted)]
    remaining = DIGIT_SUM - sum(minimum)
    return bounded_compositions([MAX_DIGIT - digit for digit in minimum], remaining)


def partner_probability(
    honest: list[int], target: list[int], valid_vectors: int
) -> float:
    bounds = [
        target_digit if target_digit < honest_digit else MAX_DIGIT
        for honest_digit, target_digit in zip(honest, target)
    ]
    return bounded_compositions(bounds, DIGIT_SUM) / valid_vectors


def percentile(sorted_values: list[float], numerator: int, denominator: int) -> float:
    index = numerator * (len(sorted_values) - 1) // denominator
    return sorted_values[index]


def main() -> None:
    counts = suffix_counts()
    valid_vectors = counts[CHAINS][DIGIT_SUM]
    random = SplitMix64(SEED)
    pair_log2 = []
    pair_count_sum = 0
    union_probability_sum = 0.0

    for _ in range(SAMPLES):
        honest = sample_vector(random, counts)
        faulted = sample_vector(random, counts)
        target = sample_vector(random, counts)

        covered = coverage_count(honest, faulted)
        pair_count_sum += covered
        pair_log2.append(math.log2(covered / valid_vectors))

        probability = partner_probability(honest, target, valid_vectors)
        union_probability_sum += -math.expm1(
            FAULT_SOURCES * math.log1p(-probability)
        )

    pair_log2.sort()
    mean_pair_probability = pair_count_sum / (SAMPLES * valid_vectors)
    mean_union_probability = union_probability_sum / SAMPLES
    qualifying_probability = valid_vectors / (1 << 160)
    raw_hit_probability = qualifying_probability * mean_union_probability
    full_grid_cells = TARGET_ROOTS * COUNTERS_PER_ROOT
    expected_full_grid_hits = full_grid_cells * raw_hit_probability
    one_source_collision_expectation = (
        FAULT_SOURCES * TARGET_ROOTS * COUNTERS_PER_ROOT / (1 << 160)
    )

    result = {
        "constants": {
            "chains": CHAINS,
            "counters_per_target_root": COUNTERS_PER_ROOT,
            "digit_sum": DIGIT_SUM,
            "fault_sources": FAULT_SOURCES,
            "max_digit": MAX_DIGIT,
            "samples": SAMPLES,
            "seed": f"0x{SEED:016x}",
            "target_roots": TARGET_ROOTS,
        },
        "fixed_sum_space": {
            "count": valid_vectors,
            "log2_count": math.log2(valid_vectors),
            "mean_raw_counters_per_qualifying_vector": 1 / qualifying_probability,
            "qualifying_probability": qualifying_probability,
        },
        "full_grid_estimate": {
            "cells": full_grid_cells,
            "expected_counters_per_root_to_first_hit": 1
            / (raw_hit_probability * TARGET_ROOTS),
            "expected_full_grid_hits": expected_full_grid_hits,
            "expected_raw_cells_to_first_hit": 1 / raw_hit_probability,
            "log2_expected_counters_per_root_to_first_hit": -math.log2(
                raw_hit_probability * TARGET_ROOTS
            ),
            "log2_expected_raw_cells_to_first_hit": -math.log2(
                raw_hit_probability
            ),
            "log2_raw_hit_probability": math.log2(raw_hit_probability),
        },
        "honest_plus_one_fault": {
            "conditional_coverage_log2_mean_probability": math.log2(
                mean_pair_probability
            ),
            "conditional_coverage_log2_median": (
                pair_log2[SAMPLES // 2 - 1] + pair_log2[SAMPLES // 2]
            )
            / 2,
            "conditional_coverage_log2_p10": percentile(pair_log2, 1, 10),
            "conditional_coverage_log2_p90": percentile(pair_log2, 9, 10),
            "median_raw_counter_work_log2": (
                pair_log2[SAMPLES // 2 - 1] + pair_log2[SAMPLES // 2]
            )
            / -2
            - math.log2(qualifying_probability),
            "shared_honest_40960_source_union_probability": mean_union_probability,
            "shared_honest_40960_source_union_probability_log2": math.log2(
                mean_union_probability
            ),
        },
        "model": {
            "digit_vectors": "uniform among fixed-sum vectors",
            "fault_sources": "independent conditioned digit vectors sharing one honest transcript",
            "hash_outputs": "independent across roots and counters",
            "union_estimator": "mean of 1-(1-q(h,t))^40960 with q counted exactly",
        },
        "one_source_condition": {
            "coordinatewise_cover_and_equal_sum_implies_identical": True,
            "proof": "s_i <= t_i and sum(s)=sum(t)=232 imply sum(t_i-s_i)=0, so every t_i-s_i=0",
            "strict_one_source_cover_exists": False,
            "full_grid_exact_digit_collision_expectation": one_source_collision_expectation,
            "full_grid_exact_digit_collision_expectation_log2": math.log2(
                one_source_collision_expectation
            ),
        },
        "sampling": {
            "generator": "SplitMix64 with unbiased rejection sampling",
            "percentile_index": "floor(p*(samples-1))",
            "vectors_per_sample": 3,
        },
    }
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
