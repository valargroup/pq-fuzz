#!/usr/bin/env python3
"""Interactive CLI query & statistics tool for the Bonsai PQ master catalog (catalog.json).

Examples:
  python3 tools/query_catalog.py --stats
  python3 tools/query_catalog.py --category fuzz --priority P0
  python3 tools/query_catalog.py --repo zakura --category bugs
  python3 tools/query_catalog.py --layer script-consensus --priority P0
  python3 tools/query_catalog.py --search OP_CODESEPARATOR
  python3 tools/query_catalog.py --id ADV-001 PROP-012 --format md
  python3 tools/query_catalog.py --gates

Zero external dependencies (Python 3.9+ stdlib only).
"""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys
from collections import Counter
from typing import Any

TOOLS_DIR = pathlib.Path(__file__).resolve().parent
ROOT = TOOLS_DIR.parent
DEFAULT_CATALOG = (
    TOOLS_DIR / "catalog.json"
    if (TOOLS_DIR / "catalog.json").is_file()
    else ROOT / "catalog.json"
)

PRIORITY_ALIASES = {
    "p0": "P0-critical",
    "p0-critical": "P0-critical",
    "critical": "P0-critical",
    "p1": "P1-high",
    "p1-high": "P1-high",
    "high": "P1-high",
    "p2": "P2-medium",
    "p2-medium": "P2-medium",
    "medium": "P2-medium",
    "p3": "P3-low",
    "p3-low": "P3-low",
    "low": "P3-low",
    "info": "info",
}

PRIORITY_ORDER = {
    "P0-critical": 0,
    "P1-high": 1,
    "P2-medium": 2,
    "P3-low": 3,
    "info": 4,
}


def load_catalog(path: pathlib.Path) -> dict[str, Any]:
    if not path.exists():
        print(f"ERROR: {path} not found. Run `python3 tools/build_catalog.py` first.", file=sys.stderr)
        sys.exit(2)
    return json.loads(path.read_text(encoding="utf-8"))


def split_multi(vals: list[str] | None) -> list[str]:
    if not vals:
        return []
    out: list[str] = []
    for v in vals:
        for part in v.split(","):
            s = part.strip()
            if s:
                out.append(s)
    return out


REPO_ALIASES = {
    "bonsai": "valargroup/bonsai",
    "common": "zakura-core/common",
    "zakura": "zakura-core/zakura",
    "wallet": "zakura-core/wallet-libraries",
    "wallet-libraries": "zakura-core/wallet-libraries",
    "zips": "zcash/zips",
    "zip": "zcash/zips",
    "lightwalletd": "lightwalletd",
    "lwd": "lightwalletd",
    "vizor": "vizor-wallet",
    "vizor-wallet": "vizor-wallet",
    "hardware": "hardware",
    "hw": "hardware",
}


def match_repo(item_repos: list[str], queries: list[str]) -> bool:
    item_low = [r.lower() for r in item_repos]
    for q in queries:
        ql = q.lower()
        target = REPO_ALIASES.get(ql)
        if target:
            if target in item_low:
                return True
            continue
        for rl in item_low:
            base = rl.split("/")[-1]
            if ql == rl or ql == base or ql in base:
                return True
    return False


def match_layer(item_layers: list[str], queries: list[str]) -> bool:
    for q in queries:
        ql = q.lower()
        if not ql.startswith("layer:"):
            ql_pref = f"layer:{ql}"
        else:
            ql_pref = ql
        for l in item_layers:
            ll = l.lower()
            if ql == ll or ql_pref == ll or ql in ll:
                return True
    return False


def match_category(item: dict[str, Any], queries: list[str], strict_primary: bool) -> bool:
    pool = item["primary_categories"] if strict_primary else item["tags"]
    pool_low = {t.lower() for t in pool}
    return any(q.lower() in pool_low for q in queries)


def print_stats(data: dict[str, Any]) -> None:
    meta = data["meta"]
    items = data["items"]
    print(f"=== {meta['project']} ===")
    print(f"Total items: {meta['total_items']} | Phase 1 files: {meta['phase1_files']} | Contiguous ID series: {meta['id_series_count']}")
    print()

    def block(title: str, counts: dict[str, int]) -> None:
        print(f"{title}:")
        width = max((len(k) for k in counts), default=10)
        for k, v in counts.items():
            bar = "#" * max(1, round(v * 24 / max(counts.values())))
            print(f"  {k:<{width}}  {v:4d}  {bar}")
        print()

    block("By Audit Track", meta["counts_by_track"])
    block("By ID Series", meta["counts_by_series"])
    block("By Priority", meta["counts_by_priority"])
    block("By Canonical Category (multi-labeled)", meta["counts_by_primary_category"])
    block("By Target Repository (multi-labeled)", meta["counts_by_repo"])
    block("By Architecture Layer (multi-labeled)", meta["counts_by_layer"])

    # Cross-link density
    total_edges = sum(len(x["refs"]) for x in items)
    connected = sum(1 for x in items if x["refs"] or x["referenced_by"])
    print(f"Cross-Reference Graph: {total_edges} directed edges | {connected}/{len(items)} items linked")


def print_gates(data: dict[str, Any]) -> None:
    print("=== 7 P0 Pre-Deployment Release Gates (HARD NO-GO for Mainnet / ZIP Freeze Until Closed) ===\n")
    for g in data.get("p0_predeployment_gates", []):
        print(f"[{g['gate']}] {g['name']}")
        print(f"  Repos : {', '.join(g['repos'])}")
        print(f"  IDs   : {', '.join(g['ids'])}")
        print(f"  Action: {g['summary']}")
        print()


def print_detail(item: dict[str, Any]) -> None:
    print(f"=== {item['id']} [{item['priority']}] ===")
    print(f"Title       : {item['title']}")
    print(f"Track       : {item['track']}")
    print(f"Source      : {item['source_file']}:{item['source_line']}")
    print(f"Categories  : {', '.join(item['primary_categories'])}")
    extra_tags = [t for t in item["tags"] if t not in item["primary_categories"]]
    if extra_tags:
        print(f"Extra Tags  : {', '.join(extra_tags)}")
    print(f"Repos       : {', '.join(item['repos'])}")
    print(f"Layers      : {', '.join(item['layers'])}")
    print(f"Summary     : {item['summary']}")
    print(f"Refs ({len(item['refs'])})    : {', '.join(item['refs']) if item['refs'] else '—'}")
    print(f"Ref By ({len(item['referenced_by'])})  : {', '.join(item['referenced_by']) if item['referenced_by'] else '—'}")
    print()


def format_table(items: list[dict[str, Any]]) -> str:
    if not items:
        return "No matching items."
    lines = [
        f"Matched {len(items)} item(s):",
        f"{'ID':<10} {'PRIORITY':<12} {'CATEGORIES':<28} {'REPOS':<26} TITLE",
        "-" * 118,
    ]
    for x in items:
        cats = ",".join(x["primary_categories"])
        if len(cats) > 27:
            cats = cats[:24] + "..."
        repos = ",".join(r.split("/")[-1] for r in x["repos"])
        if len(repos) > 25:
            repos = repos[:22] + "..."
        title = x["title"]
        if len(title) > 64:
            title = title[:61] + "..."
        lines.append(f"{x['id']:<10} {x['priority']:<12} {cats:<28} {repos:<26} {title}")
    return "\n".join(lines)


def format_md(items: list[dict[str, Any]]) -> str:
    if not items:
        return "_No matching items._"
    lines = [
        "| ID | Priority | Categories | Target Repo(s) | Title & Source |",
        "|---|---|---|---|---|",
    ]
    for x in items:
        cats = ", ".join(f"`{c}`" for c in x["primary_categories"])
        repos = ", ".join(f"`{r.split('/')[-1]}`" for r in x["repos"])
        link = f"[{x['title'].replace('|', '/')}]({x['source_file']}#L{x['source_line']})"
        lines.append(f"| **`{x['id']}`** | `{x['priority']}` | {cats} | {repos} | {link} |")
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Query and filter the unified Bonsai PQ verification catalog (catalog.json)."
    )
    ap.add_argument("--catalog", type=pathlib.Path, default=DEFAULT_CATALOG, help="Path to catalog.json")
    ap.add_argument("--stats", action="store_true", help="Print catalog statistics summary")
    ap.add_argument("--gates", action="store_true", help="Print the 7 P0 pre-deployment release gates")
    ap.add_argument("--id", nargs="+", help="Show detailed cards for specific item ID(s), e.g. ADV-001 PROP-012")
    ap.add_argument("--category", "-c", action="append", help="Filter by category/tag (repeatable or comma-separated)")
    ap.add_argument("--strict-category", action="store_true", help="Match only canonical 10 primary categories (not secondary tags)")
    ap.add_argument("--priority", "-p", action="append", help="Filter by priority: P0, P1, P2, P3, info (repeatable or comma-separated)")
    ap.add_argument("--repo", "-r", action="append", help="Filter by target repo: bonsai, common, zakura, wallet-libraries, zips, lightwalletd, vizor, hardware")
    ap.add_argument("--layer", "-l", action="append", help="Filter by layer: primitive, scheme, tree-state, encoding, address-ua, script-consensus, tx-sighash, wallet-pool, hardware-pczt, network-indexer")
    ap.add_argument("--series", "-s", action="append", help="Filter by ID series: SPEC, IMPL, PROP, TEST, VEC, FUZZ, BENCH, TOOL, BUG, FOOT, IMP, FUT, MISC, ADV")
    ap.add_argument("--track", "-t", action="append", help="Filter by audit track folder name")
    ap.add_argument("--search", "-q", help="Case-insensitive regex/substring search across id, title, summary, tags, and refs")
    ap.add_argument("--sort", choices=["id", "priority"], default="priority", help="Sort results by priority (default) or id")
    ap.add_argument("--format", "-f", choices=["table", "md", "json", "ids", "detail"], default="table", help="Output format")
    ap.add_argument("--limit", type=int, default=0, help="Limit number of displayed results (0 = unlimited)")
    args = ap.parse_args()

    data = load_catalog(args.catalog)
    items: list[dict[str, Any]] = data["items"]

    if args.stats:
        print_stats(data)
        return 0
    if args.gates:
        print_gates(data)
        return 0

    if args.id:
        want = [i.upper() for i in split_multi(args.id)]
        by_id = {x["id"]: x for x in items}
        missing = [w for w in want if w not in by_id]
        found = [by_id[w] for w in want if w in by_id]
        if missing:
            print(f"WARNING: Unknown ID(s): {', '.join(missing)}", file=sys.stderr)
        if args.format == "json":
            print(json.dumps(found, indent=2))
        elif args.format == "md":
            print(format_md(found))
        elif args.format == "ids":
            print(" ".join(x["id"] for x in found))
        else:
            for x in found:
                print_detail(x)
        return 1 if missing and not found else 0

    cats = split_multi(args.category)
    prios = [PRIORITY_ALIASES.get(p.lower(), p) for p in split_multi(args.priority)]
    repos = split_multi(args.repo)
    layers = split_multi(args.layer)
    series = [s.upper() for s in split_multi(args.series)]
    tracks = [t.lower() for t in split_multi(args.track)]
    search_re = re.compile(args.search, re.I) if args.search else None

    filtered: list[dict[str, Any]] = []
    for x in items:
        if cats and not match_category(x, cats, args.strict_category):
            continue
        if prios and x["priority"] not in prios:
            continue
        if repos and not match_repo(x["repos"], repos):
            continue
        if layers and not match_layer(x["layers"], layers):
            continue
        if series and x["series"] not in series:
            continue
        if tracks and not any(t in x["track"].lower() for t in tracks):
            continue
        if search_re:
            blob = " ".join([
                x["id"], x["title"], x["summary"],
                " ".join(x["tags"]), " ".join(x["repos"]),
                " ".join(x["refs"]), " ".join(x["referenced_by"]),
            ])
            if not search_re.search(blob):
                continue
        filtered.append(x)

    if args.sort == "priority":
        filtered.sort(key=lambda x: (PRIORITY_ORDER.get(x["priority"], 9), x["series"], int(x["id"].split("-")[1])))

    if args.limit and args.limit > 0:
        filtered = filtered[: args.limit]

    if args.format == "json":
        print(json.dumps(filtered, indent=2))
    elif args.format == "md":
        print(format_md(filtered))
    elif args.format == "ids":
        print(" ".join(x["id"] for x in filtered))
    elif args.format == "detail":
        for x in filtered:
            print_detail(x)
    else:
        print(format_table(filtered))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
