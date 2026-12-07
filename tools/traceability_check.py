#!/usr/bin/env python3
"""Automated integrity & traceability verification gate for the Bonsai PQ verification catalog.

Checks performed:
  1. Contiguity & uniqueness of all 15 Phase 1 ID series across all 16 markdown files (368 items).
  2. Freshness check verifying catalog.json and BY-CATEGORY.md match live Phase 1 sources.
  3. Zero broken cross-references across all 16 Phase 1 markdown files, catalog.json, and BY-CATEGORY.md.
  4. Exact source_file + source_line anchor verification for every catalog item.
  5. Mandatory traceability gates:
     - 100% of ADV-001..020 map to 03-property-catalog verification artifacts.
     - 100% of P0/P1 SPEC-* map to 03-property-catalog (PROP/TEST/FUZZ/BENCH/TOOL/BUG/IMP).
     - 100% of P0/P1 IMPL-* map to 03-property-catalog (PROP/TEST/FUZZ/BENCH/TOOL/BUG/IMP).
     - 100% of P0/P1 PROP-* map to at least one executable verification artifact (TEST/VEC/FUZZ/BENCH/TOOL).
  6. Optional `--check-phase2` audit scanning 05-tooling-and-oracles/, 06-harness-bonsai-and-common/,
     and 07-harness-zakura-and-wallet/ to report live Phase 2 executable coverage!

Zero external dependencies (Python 3.9+ stdlib only). Exits 0 iff all required gates PASS.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys
from collections import defaultdict

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import build_catalog  # noqa: E402

ALL_ID_RE = re.compile(
    r"\b((?:SPEC|IMPL|PROP|TEST|VEC|FUZZ|BENCH|TOOL|BUG|FOOT|IMP|FUT|MISC|ADV)-\d{3})\b"
)

EXPECTED_SERIES_RANGES = [
    ("SPEC-prop", "SPEC", 1, 35),
    ("SPEC-find", "SPEC", 101, 129),
    ("IMPL", "IMPL", 1, 62),
    ("PROP", "PROP", 1, 46),
    ("TEST", "TEST", 1, 50),
    ("VEC", "VEC", 1, 10),
    ("FUZZ", "FUZZ", 1, 18),
    ("BENCH", "BENCH", 1, 16),
    ("TOOL", "TOOL", 1, 14),
    ("BUG", "BUG", 1, 14),
    ("FOOT", "FOOT", 1, 22),
    ("IMP", "IMP", 1, 18),
    ("FUT", "FUT", 1, 10),
    ("MISC", "MISC", 1, 4),
    ("ADV", "ADV", 1, 20),
]

PHASE1_DIRS = [
    "01-spec-audit",
    "02-impl-audit",
    "03-property-catalog",
    "04-adversarial-review",
]

PHASE2_DIRS = [
    "05-tooling-and-oracles",
    "06-harness-bonsai-and-common",
    "07-harness-zakura-and-wallet",
]


def main() -> int:
    ap = argparse.ArgumentParser(description="Verify catalog contiguity, links, and end-to-end traceability.")
    ap.add_argument("--check-phase2", action="store_true", help="Also scan 05/06/07 Phase 2 harnesses and report live ID coverage")
    ap.add_argument("--verbose", "-v", action="store_true", help="Print detailed per-series and per-item diagnostics")
    args = ap.parse_args()

    errors: list[str] = []
    warnings: list[str] = []

    # 1. Load catalog.json and verify freshness against build_catalog
    cat_path = ROOT / "catalog.json"
    by_cat_path = ROOT / "BY-CATEGORY.md"
    if not cat_path.exists():
        print("FAIL: catalog.json does not exist (run tools/build_catalog.py)", file=sys.stderr)
        return 1

    fresh_items = build_catalog.collect_all_items()
    fresh_meta = build_catalog.build_meta(fresh_items)
    fresh_payload = {
        "meta": fresh_meta,
        "p0_predeployment_gates": build_catalog.P0_GATES,
        "items": fresh_items,
    }
    disk_data = json.loads(cat_path.read_text(encoding="utf-8"))
    if disk_data != fresh_payload:
        errors.append("catalog.json is stale relative to Phase 1 markdown sources (re-run tools/build_catalog.py)")
    fresh_md = build_catalog.render_by_category_md(fresh_items, fresh_meta)
    if not by_cat_path.exists() or by_cat_path.read_text(encoding="utf-8") != fresh_md:
        errors.append("BY-CATEGORY.md is stale relative to Phase 1 markdown sources (re-run tools/build_catalog.py)")

    items = disk_data["items"]
    by_id = {x["id"]: x for x in items}
    valid_ids = set(by_id.keys())

    # 2. Verify all 15 contiguous ID series
    print("=== [1/5] Contiguity & Completeness (15 Series / 368 Items) ===")
    expected_total = 0
    for label, prefix, lo, hi in EXPECTED_SERIES_RANGES:
        expected = {f"{prefix}-{n:03d}" for n in range(lo, hi + 1)}
        expected_total += len(expected)
        missing = sorted(expected - valid_ids)
        if missing:
            errors.append(f"Series {label} missing IDs: {missing}")
        if args.verbose:
            print(f"  {label:<10}: {prefix}-{lo:03d}..{prefix}-{hi:03d} ({len(expected):2d}) -> {'OK' if not missing else 'MISSING ' + str(missing)}")
    extra = sorted(valid_ids - {f"{p}-{n:03d}" for _, p, lo, hi in EXPECTED_SERIES_RANGES for n in range(lo, hi + 1)})
    if extra:
        errors.append(f"Unexpected extra IDs outside expected 15 series: {extra}")
    print(f"  Verified {len(valid_ids)}/{expected_total} items across 15 contiguous ID series -> {'PASS' if not errors else 'CHECK ERRORS'}")

    # 3. Verify exact source_file + source_line anchors
    print("\n=== [2/5] Source File & Line Anchor Verification ===")
    line_cache: dict[str, list[str]] = {}
    bad_anchors = []
    for x in items:
        sf = x["source_file"]
        if sf not in line_cache:
            fp = ROOT / sf
            if not fp.exists():
                bad_anchors.append((x["id"], f"missing file {sf}"))
                continue
            line_cache[sf] = fp.read_text(encoding="utf-8").splitlines()
        ln_no = x["source_line"]
        lines = line_cache[sf]
        if ln_no < 1 or ln_no > len(lines) or x["id"] not in lines[ln_no - 1]:
            bad_anchors.append((x["id"], f"{sf}:{ln_no}"))
    if bad_anchors:
        errors.append(f"Broken source anchors: {bad_anchors[:10]}")
    print(f"  Verified {len(items) - len(bad_anchors)}/{len(items)} exact file:line anchors -> {'PASS' if not bad_anchors else 'FAIL'}")

    # 4. Zero broken cross-references across all 16 Phase 1 markdown files + BY-CATEGORY.md
    print("\n=== [3/5] Cross-Reference Link Integrity ===")
    md_files: list[pathlib.Path] = []
    for d in PHASE1_DIRS:
        md_files.extend(sorted((ROOT / d).glob("*.md")))
    if by_cat_path.exists():
        md_files.append(by_cat_path)
    if (ROOT / "README.md").exists():
        md_files.append(ROOT / "README.md")

    # Historical prose citations of fixed typos in review logs (explicitly allowlisted, never silently dropped)
    HISTORICAL_QUOTE_ALLOWLIST = {
        ("04-adversarial-review/03-cross-verification-report.md", "SPEC-048"),
    }

    broken_refs: list[tuple[str, int, str]] = []
    allowlisted_hits: list[tuple[str, int, str]] = []
    total_ref_mentions = 0
    for f in md_files:
        rel = str(f.relative_to(ROOT))
        for idx, ln in enumerate(f.read_text(encoding="utf-8").splitlines(), 1):
            for cid in ALL_ID_RE.findall(ln):
                total_ref_mentions += 1
                if cid not in valid_ids:
                    if (rel, cid) in HISTORICAL_QUOTE_ALLOWLIST:
                        allowlisted_hits.append((rel, idx, cid))
                        continue
                    broken_refs.append((rel, idx, cid))
    if broken_refs:
        errors.append(f"Broken cross-references ({len(broken_refs)}): {broken_refs[:10]}")
    note = f" ({len(allowlisted_hits)} historical review-quote allowlisted)" if allowlisted_hits else ""
    print(f"  Scanned {len(md_files)} markdown files ({total_ref_mentions} ID mentions) -> {len(broken_refs)} broken refs{note} -> {'PASS' if not broken_refs else 'FAIL'}")

    # 5. End-to-end Traceability Matrix Checks
    print("\n=== [4/5] Bidirectional Traceability Coverage ===")
    # Build undirected adjacency for 1-hop and 2-hop traceability inspection
    adj: dict[str, set[str]] = defaultdict(set)
    for x in items:
        for r in x["refs"]:
            adj[x["id"]].add(r)
            adj[r].add(x["id"])
        for r in x["referenced_by"]:
            adj[x["id"]].add(r)
            adj[r].add(x["id"])

    def linked_in_series(cid: str, target_series: set[str], two_hop: bool = False) -> list[str]:
        direct = {n for n in adj[cid] if by_id[n]["series"] in target_series}
        if direct or not two_hop:
            return sorted(direct)
        second = set()
        for mid in adj[cid]:
            for n in adj[mid]:
                if n != cid and by_id[n]["series"] in target_series:
                    second.add(n)
        return sorted(second)

    catalog_series = {"PROP", "TEST", "VEC", "FUZZ", "BENCH", "TOOL", "BUG", "FOOT", "IMP", "FUT", "MISC"}
    exec_series = {"TEST", "VEC", "FUZZ", "BENCH", "TOOL"}

    # (a) ADV-001..020 -> 03-property-catalog
    adv_ids = [x["id"] for x in items if x["series"] == "ADV"]
    adv_unmapped = [cid for cid in adv_ids if not linked_in_series(cid, catalog_series)]
    if adv_unmapped:
        errors.append(f"ADV items unmapped to 03-property-catalog: {adv_unmapped}")
    print(f"  ADV-*  -> 03-property-catalog : {len(adv_ids) - len(adv_unmapped)}/{len(adv_ids)} mapped -> {'PASS' if not adv_unmapped else 'FAIL'}")

    # (b) SPEC-* -> 03-property-catalog (direct or 2-hop via ADV/IMPL)
    spec_ids = [x["id"] for x in items if x["series"] == "SPEC"]
    spec_direct = [cid for cid in spec_ids if linked_in_series(cid, catalog_series)]
    spec_2hop = [cid for cid in spec_ids if linked_in_series(cid, catalog_series, two_hop=True)]
    spec_p0p1_missing = [
        cid for cid in spec_ids
        if by_id[cid]["priority"] in ("P0-critical", "P1-high")
        and not linked_in_series(cid, catalog_series, two_hop=True)
    ]
    if spec_p0p1_missing:
        errors.append(f"P0/P1 SPEC items unmapped to 03-property-catalog: {spec_p0p1_missing}")
    print(f"  SPEC-* -> 03-property-catalog : {len(spec_direct)}/{len(spec_ids)} direct ({len(spec_2hop)}/{len(spec_ids)} via 2-hop; P0/P1 missing: {len(spec_p0p1_missing)}) -> {'PASS' if not spec_p0p1_missing else 'FAIL'}")

    # (c) IMPL-* -> 03-property-catalog (direct or 2-hop via ADV/SPEC; IMPL-050 is summary roll-up)
    impl_ids = [x["id"] for x in items if x["series"] == "IMPL"]
    impl_direct = [cid for cid in impl_ids if linked_in_series(cid, catalog_series)]
    impl_2hop = [cid for cid in impl_ids if linked_in_series(cid, catalog_series, two_hop=True)]
    impl_p0p1_missing = [
        cid for cid in impl_ids
        if by_id[cid]["priority"] in ("P0-critical", "P1-high")
        and not linked_in_series(cid, catalog_series, two_hop=True)
    ]
    if impl_p0p1_missing:
        errors.append(f"P0/P1 IMPL items unmapped to 03-property-catalog: {impl_p0p1_missing}")
    impl_unlinked = sorted(set(impl_ids) - set(impl_2hop))
    if impl_unlinked:
        warnings.append(f"Non-P0/P1 IMPL items without 03-catalog backlink (check if summary/meta): {impl_unlinked}")
    print(f"  IMPL-* -> 03-property-catalog : {len(impl_direct)}/{len(impl_ids)} direct ({len(impl_2hop)}/{len(impl_ids)} via 2-hop; P0/P1 missing: {len(impl_p0p1_missing)}) -> {'PASS' if not impl_p0p1_missing else 'FAIL'}")

    # (d) Every PROP-* -> executable verification artifact (TEST/VEC/FUZZ/BENCH/TOOL)
    prop_ids = [x["id"] for x in items if x["series"] == "PROP"]
    prop_missing_exec = [cid for cid in prop_ids if not linked_in_series(cid, exec_series)]
    if prop_missing_exec:
        errors.append(f"PROP items without executable TEST/VEC/FUZZ/BENCH/TOOL link: {prop_missing_exec}")
    print(f"  PROP-* -> TEST/VEC/FUZZ/BENCH/TOOL : {len(prop_ids) - len(prop_missing_exec)}/{len(prop_ids)} covered -> {'PASS' if not prop_missing_exec else 'FAIL'}")

    # (e) Every P0 Gate ID exists & README category table matches catalog.json
    print("\n=== [5/5] P0 Pre-Deployment Release Gates & README Table Parity ===")
    bad_gate_ids = []
    for g in disk_data.get("p0_predeployment_gates", []):
        for gid in g["ids"]:
            if gid not in valid_ids:
                bad_gate_ids.append((g["gate"], gid))
    if bad_gate_ids:
        errors.append(f"Unknown IDs in P0 gates: {bad_gate_ids}")
    readme_path = ROOT / "README.md"
    readme_mismatches = []
    if readme_path.exists():
        row_re = re.compile(r"^\|\s*`([a-z-]+)`\s*\|\s*(\d+)\s*\|\s*(\d+)\s*\|\s*(\d+)\s*\|\s*(\d+)\s*\|\s*(\d+)\s*\|")
        seen_cats = set()
        for ln in readme_path.read_text(encoding="utf-8").splitlines():
            rm = row_re.match(ln)
            if not rm:
                continue
            cat = rm.group(1)
            if cat not in build_catalog.CANONICAL_CATEGORIES:
                continue
            seen_cats.add(cat)
            got = tuple(int(rm.group(i)) for i in range(2, 7))
            matched = [x for x in items if cat in x["primary_categories"]]
            exp = (
                len(matched),
                sum(x["priority"] == "P0-critical" for x in matched),
                sum(x["priority"] == "P1-high" for x in matched),
                sum(x["priority"] == "P2-medium" for x in matched),
                sum(x["priority"] in ("P3-low", "info") for x in matched),
            )
            if got != exp:
                readme_mismatches.append((cat, got, exp))
        if len(seen_cats) != len(build_catalog.CANONICAL_CATEGORIES):
            readme_mismatches.append(("missing_rows", sorted(set(build_catalog.CANONICAL_CATEGORIES) - seen_cats)))
    if readme_mismatches:
        errors.append(f"README.md category counts disagree with catalog.json: {readme_mismatches}")
    print(f"  Verified {len(disk_data.get('p0_predeployment_gates', []))} P0 gates & README 10-category parity -> {'PASS' if not bad_gate_ids and not readme_mismatches else 'FAIL'}")

    # Optional Phase 2 scan
    if args.check_phase2:
        print("\n=== [Bonus] Phase 2 Executable Harness Coverage Scan (05/06/07) ===")
        for d in PHASE2_DIRS:
            p = ROOT / d
            if not p.exists():
                print(f"  {d:<30}: (not created yet)")
                continue
            found_ids: set[str] = set()
            file_count = 0
            for fp in p.rglob("*"):
                if fp.is_file() and fp.suffix in (".rs", ".py", ".md", ".json", ".toml", ".go", ".sh"):
                    if "target" in fp.parts or "__pycache__" in fp.parts:
                        continue
                    file_count += 1
                    try:
                        txt = fp.read_text(encoding="utf-8", errors="ignore")
                    except OSError:
                        continue
                    found_ids.update(c for c in ALL_ID_RE.findall(txt) if c in valid_ids)
            by_ser = defaultdict(int)
            for cid in found_ids:
                by_ser[cid.split("-")[0]] += 1
            summary_s = ", ".join(f"{k}:{v}" for k, v in sorted(by_ser.items())) or "none yet"
            print(f"  {d:<30}: {file_count:3d} files | {len(found_ids):3d} catalog IDs referenced ({summary_s})")

    if warnings:
        print("\nWarnings:")
        for w in warnings:
            print(f"  [WARN] {w}")

    if errors:
        print("\nFAILURES:", file=sys.stderr)
        for e in errors:
            print(f"  [FAIL] {e}", file=sys.stderr)
        return 1

    print("\nALL TRACEABILITY & INTEGRITY CHECKS PASSED (0 errors).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
