#!/usr/bin/env python3
"""Deterministic extractor and master catalog generator for the Bonsai PQ verification workspace.

Parses all 16 Phase 1 audit/catalog markdown documents across:
  - 01-spec-audit/        (SPEC-001..035, SPEC-101..129)
  - 02-impl-audit/        (IMPL-001..062)
  - 03-property-catalog/  (PROP, TEST, VEC, FUZZ, BENCH, TOOL, BUG, FOOT, IMP, FUT, MISC)
  - 04-adversarial-review/(ADV-001..020 + 03-cross-verification-report.md traceability)

Emits:
  - catalog.json          (structured machine-readable catalog of all 368 items)
  - BY-CATEGORY.md        (unified master index grouped by all 10 categories, target repo & priority)

Zero external dependencies (Python 3.9+ stdlib only). Never modifies source repositories.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys
from collections import Counter, defaultdict
from typing import Any

ROOT = pathlib.Path(__file__).resolve().parent.parent

CANONICAL_CATEGORIES = [
    "property",
    "test-case",
    "fuzz",
    "benchmark",
    "tooling",
    "footgun",
    "improvements",
    "future-ideas",
    "bugs",
    "misc",
]

CATEGORY_LABELS = {
    "property": ("Properties (`property`)", "Formal MUST-hold algebraic, cryptographic, protocol, consensus, state, and wallet invariants."),
    "test-case": ("Test Cases & Vectors (`test-case`)", "Concrete edge/boundary/negative tests, state-machine scenarios, and canonical cross-repo KAT vector suites."),
    "fuzz": ("Fuzzing (`fuzz`)", "Raw-byte, structured `Arbitrary`, differential, and stateful sequence fuzz targets across Rust and Go."),
    "benchmark": ("Benchmarks & DoS Profiling (`benchmark`)", "Keygen/sign/verify throughput, backend shootouts (`sha2` vs `ring` vs AVX2), hardware timings, and worst-case 2 MB/3 MB block DoS suites."),
    "tooling": ("Developer, Auditor & CI Tooling (`tooling`)", "Vector generators, mutation testing, static lints, inspector CLI, pin-drift auditor, and tiered CI gates."),
    "footgun": ("Footguns & Security Cliffs (`footgun`)", "Cryptographic, protocol, wallet, hardware, and operational pitfalls that silently compromise security or funds."),
    "improvements": ("Pre-Deployment Improvements (`improvements`)", "Actionable specification, API, and implementation changes to land before ZIP/NU8 freeze."),
    "future-ideas": ("Future Roadmap & Research (`future-ideas`)", "Post-deployment extensions: grouped same-key auth, SNARK/STARK aggregation, composite schemes, hardware hardening, Lean 4 proofs, PIR."),
    "bugs": ("Confirmed Bugs & Spec/Code Drifts (`bugs`)", "Live defects, consensus splits, wire-format mismatches, and state/wallet bugs confirmed in source or draft ZIPs."),
    "misc": ("Governance, Process & Meta (`misc`)", "Phase 2 build sequencing, ZIP editor checklists, external audit packets, editorial polish, and hygiene."),
}

CANONICAL_REPOS = [
    "valargroup/bonsai",
    "zakura-core/common",
    "zakura-core/zakura",
    "zakura-core/wallet-libraries",
    "zcash/zips",
    "lightwalletd",
    "vizor-wallet",
    "hardware",
]

REPO_ORDER = {r: i for i, r in enumerate(CANONICAL_REPOS)}

PRIORITY_ORDER = {
    "P0-critical": 0,
    "P1-high": 1,
    "P2-medium": 2,
    "P3-low": 3,
    "info": 4,
}

SERIES_DEFAULT_CATEGORY = {
    "PROP": "property",
    "TEST": "test-case",
    "VEC": "test-case",
    "FUZZ": "fuzz",
    "BENCH": "benchmark",
    "TOOL": "tooling",
    "BUG": "bugs",
    "FOOT": "footgun",
    "IMP": "improvements",
    "FUT": "future-ideas",
    "MISC": "misc",
    "SPEC": "property",
    "IMPL": "bugs",
    "ADV": "footgun",
}

ALL_ID_RE = re.compile(
    r"\b((?:SPEC|IMPL|PROP|TEST|VEC|FUZZ|BENCH|TOOL|BUG|FOOT|IMP|FUT|MISC|ADV)-\d{3})\b"
)


def clean_md(text: str) -> str:
    """Strip light markdown emphasis/links while keeping readable code identifiers."""
    text = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", text)
    text = text.replace("**", "").strip()
    text = re.sub(r"\s+", " ", text)
    return text


def normalize_priority(raw: str | None) -> str:
    if not raw:
        return "P1-high"
    r = raw.strip().strip("`* ").lower()
    if r.startswith("p0"):
        return "P0-critical"
    if r.startswith("p1"):
        return "P1-high"
    if r.startswith("p2"):
        return "P2-medium"
    if r.startswith("p3"):
        return "P3-low"
    if r == "info":
        return "info"
    return "P1-high"


def split_tags(raw: str) -> list[str]:
    cleaned = raw.replace("[", " ").replace("]", " ").replace("`", " ")
    parts = [p.strip().lower() for p in re.split(r"[,;]+", cleaned) if p.strip()]
    out: list[str] = []
    for p in parts:
        # strip prefixes like threat: or layer:
        if ":" in p:
            continue
        p = re.sub(r"[^a-z0-9_-]", "", p)
        if p and p not in out:
            out.append(p)
    return out


def infer_primary_categories(series: str, raw_tags: list[str], item_id: str) -> list[str]:
    prim = [t for t in raw_tags if t in CANONICAL_CATEGORIES]
    # Add natural series category if missing
    if series == "VEC" and "test-case" not in prim:
        prim.insert(0, "test-case")
    elif series in ("PROP", "TEST", "FUZZ", "BENCH", "TOOL", "BUG", "FOOT", "IMP", "FUT", "MISC"):
        dc = SERIES_DEFAULT_CATEGORY[series]
        if dc not in prim:
            prim.insert(0, dc)
    elif series == "SPEC":
        num = int(item_id.split("-")[1])
        if num < 100 and "property" not in prim:
            prim.insert(0, "property")
    if not prim:
        # Map secondary domain tags cleanly when no explicit primary category appeared
        if any(t in raw_tags for t in ("spec-divergence", "spec-ambiguity")):
            prim.append("bugs")
        elif any(t in raw_tags for t in ("perf",)):
            prim.append("benchmark")
        elif any(t in raw_tags for t in ("api", "consensus", "crypto", "wallet", "script", "dos", "encoding", "state-safety")):
            prim.append(SERIES_DEFAULT_CATEGORY.get(series, "misc"))
        else:
            prim.append("misc")
    # Preserve canonical ordering
    return [c for c in CANONICAL_CATEGORIES if c in prim]


def has_word(text: str, word: str) -> bool:
    return re.search(rf"\b{re.escape(word)}\b", text) is not None


def infer_repos(text: str, series: str) -> list[str]:
    low = text.lower()
    repos: list[str] = []

    def add(r: str) -> None:
        if r not in repos:
            repos.append(r)

    if any(k in low for k in (
        "valargroup/bonsai", "zpq-sha2-160", "zpq_sha2_160", "`bonsai`",
        "bonsai/", "bonsai#", "host/", "ledger/", "ring-verifier", "sha2backend",
        "sha512-m4-asm", "lib25519", "parameter_block", "sha-512(p)",
        "derived-sibling", "derived sibling", "signingkey", "pr #25", "zips#25",
        "src/hash.rs", "src/sign.rs", "src/verify.rs", "src/backend.rs",
        "src/params.rs", "src/trace.rs", "host/verify.py",
    )) or any(has_word(low, w) for w in ("wots", "fors", "hypertree", "adrs")):
        add("valargroup/bonsai")

    if any(k in low for k in (
        "zakura-core/common", "`common`", "common@", "common#", "common/",
        "common pr", "common & zakura", "common and zakura", "common/zakura",
        "zcash_script", "zakura-zcash-script", "zcash_transparent", "zakura-transparent",
        "zcash_primitives", "zakura-primitives", "zcash_address", "zakura-address",
        "zcash_keys", "zakura-keys", "sighash_v7", "sighashvariant", "preparedpqinputs",
        "op_checkpqsig", "op_codeseparator", "op_ripemd160", "pq_lookup",
        "unifiedaddress", "bech32mzip316", "pqoutput", "pqtxout",
        "maxinputchecks", "maxinputscriptbytes", "max_stack_bytes",
    )) or any(has_word(low, w) for w in ("pczt", "uivk", "ufvk")):
        add("zakura-core/common")

    if any(k in low for k in (
        "zakura-core/zakura", "`zakura`", "zakura.pqt", "zakura-chain",
        "zakura-consensus", "zakura-state", "zakura-mempool", "zakura-rpc",
        "zakura-script", "zakurad", "qa/fuzz", "rollback.rs", "pq_index",
        "balance_by_pq_key", "utxo::pq_lock", "worst_case_tx_verification",
        "getaddressutxos", "getaddressbalance", "getaddresstxids",
        "max_standard_tx_sigops", "coinbase", "regtest",
        "common & zakura", "common and zakura", "common/zakura",
    )) or has_word(low, "nu8"):
        add("zakura-core/zakura")

    if any(k in low for k in (
        "wallet-libraries", "zakura-pq-keys", "zakura_pq_keys",
        "zcash_client_sqlite", "zcash_client_backend", "pq-backend",
        "pq-keys", "pqpoolstate", "seedpqsigner", "fakepqsigner",
        "propose_pq_sweep", "put_public_keys", "put_pq_observations",
        "zakura-pczt", "pqkeyindex", "pqkeymaterial", "pq_keys",
    )) or has_word(low, "pir"):
        add("zakura-core/wallet-libraries")

    if series == "SPEC" or any(k in low for k in (
        "zcash/zips", "valargroup/zips", "pr #1518", "pr #25", "pr #27",
        "zips#1518", "zips#25", "zips#27", "zip-0248", "zip-0316",
        "zip 248", "zip 316", "zip editors", "draft zip",
    )):
        add("zcash/zips")

    if any(k in low for k in ("lightwalletd", "pqaddress", "probepqsupport", "compactpqtxout", "go test")):
        add("lightwalletd")

    if any(k in low for k in ("vizor", "vizor-wallet")):
        add("vizor-wallet")

    if any(k in low for k in ("ledger", "speculos", "keystone", "nano s", "cortex-m", "thumbv7", "hardware wallet")) or any(
        has_word(low, w) for w in ("apdu", "hsm")
    ):
        add("hardware")

    if not repos:
        if series == "SPEC":
            add("zcash/zips")
        else:
            add("valargroup/bonsai")

    repos.sort(key=lambda r: REPO_ORDER.get(r, 99))
    return repos


CANONICAL_LAYERS = {
    "layer:primitive",
    "layer:scheme",
    "layer:tree-state",
    "layer:encoding",
    "layer:address-ua",
    "layer:script-consensus",
    "layer:tx-sighash",
    "layer:wallet-pool",
    "layer:hardware-pczt",
    "layer:network-indexer",
}


def infer_layers(text: str, explicit_layers: list[str]) -> list[str]:
    layers = [l for l in dict.fromkeys(explicit_layers) if l in CANONICAL_LAYERS]
    if layers:
        return layers
    low = text.lower()
    mapping = [
        ("layer:primitive", ("adrs", "sha-256", "sha-512", "hmac", "ring-verifier", "sha2backend", "sha512-m4-asm", "lib25519", "domain-sep", "zeroiz", "backend")),
        ("layer:scheme", ("wots", "fors", "hypertree", "parameter_block", "sha-512(p)", "derived sibling", "regular", "custody", "62,496", "7,812", "zpq-sha2-160")),
        ("layer:tree-state", ("parallel", "thread", "cache", "budget", "counter", "rollback", "reorg", "state machine", "pool", "crash", "snapshot")),
        ("layer:encoding", ("compactsize", "bech32m", "f4jumble", "wire", "roundtrip", "serialize", "deserialize", "codec", "33-byte", "42-byte")),
        ("layer:address-ua", ("unified address", "uivk", "ufvk", "0x04", "pq_lookup", "pqaddress", "zip 316", "tu1", "expirytime", "receiver::unknown")),
        ("layer:script-consensus", ("script", "op_checkpqsig", "op_codeseparator", "op_ripemd160", "checkbudget", "cleanstack", "minimalif", "cltv", "maxinput", "sigop", "coinbase", "nu8", "consensus")),
        ("layer:tx-sighash", ("sighash", "v7", "txid", "auth_digest", "bundlevariant", "pq_input_index", "preparedpqinputs", "s.3", "s.4", "value pool", "zip 248", "zip 317", "dust", "mempool")),
        ("layer:wallet-pool", ("wallet", "zip-32", "zip 32", "derivation", "pqpoolstate", "seedpqsigner", "fakepqsigner", "sqlite", "sweep", "restore", "lookahead")),
        ("layer:hardware-pczt", ("pczt", "ledger", "keystone", "speculos", "apdu", "hardware", "external signing", "combiner")),
        ("layer:network-indexer", ("lightwalletd", "rpc", "getaddress", "pq_index", "probepqsupport", "compactpqtxout", "pir", "indexer")),
    ]
    for layer, keywords in mapping:
        if any(k in low for k in keywords):
            layers.append(layer)
    if not layers:
        layers.append("layer:spec" if "zip" in low or "spec" in low else "layer:ci-build")
    return layers[:4]


def extract_refs(text: str, self_id: str) -> list[str]:
    found = ALL_ID_RE.findall(text)
    out: list[str] = []
    for fid in found:
        if fid != self_id and fid not in out:
            out.append(fid)
    return out


def parse_block_sections(
    path: pathlib.Path,
    heading_re: re.Pattern[str],
    track: str,
    start_after_heading: str | None = None,
) -> list[dict[str, Any]]:
    lines = path.read_text(encoding="utf-8").splitlines()
    rel = str(path.relative_to(ROOT))
    start_idx = 0
    if start_after_heading:
        for i, ln in enumerate(lines):
            if start_after_heading in ln:
                start_idx = i + 1
                break

    matches: list[tuple[int, str, str]] = []
    for idx in range(start_idx, len(lines)):
        m = heading_re.match(lines[idx])
        if m:
            matches.append((idx, m.group(1), m.group(2).strip()))

    items: list[dict[str, Any]] = []
    for pos, (idx, cid, raw_title) in enumerate(matches):
        end_idx = matches[pos + 1][0] if pos + 1 < len(matches) else len(lines)
        # stop before next higher-level section separator heading (`## `)
        for j in range(idx + 1, end_idx):
            if lines[j].startswith("## "):
                end_idx = j
                break
        block = "\n".join(lines[idx:end_idx])
        series = cid.split("-")[0]

        # Priority
        pm = re.search(r"\*\*Priority:\*\*\s*`?([^`|*\n]+)`?", block)
        priority = normalize_priority(pm.group(1) if pm else None)

        # Tags / Categories
        cm = re.search(r"\*\*(?:Categories|Tags):\*\*\s*([^\n|]+)", block)
        raw_tags = split_tags(cm.group(1)) if cm else []
        primary_cats = infer_primary_categories(series, raw_tags, cid)

        # Explicit layers
        explicit_layers = re.findall(r"`?(layer:[a-z0-9-]+)`?", block)
        layers = infer_layers(block, explicit_layers)

        # Target repos (prefer explicit Target Repo line if present)
        rm = re.search(r"\*\*Target Repo[^*]*:\*\*\s*([^\n]+)", block)
        repo_hint = (rm.group(1) + "\n" if rm else "") + raw_title + "\n" + block
        repos = infer_repos(repo_hint, series)

        # Summary: first substantive bullet after metadata
        summary = ""
        for pat in (
            r"\*\*(?:Why It Matters|Exact Defect|Gap|Details|What It Does|What It Enforces|Property|Impact|Scenario|Model|Concrete Cases|Assertions|Gate Specification):\*\*\s*([^\n]+)",
            r"\*\*Summary:\*\*\s*([^\n]+)",
        ):
            sm = re.search(pat, block)
            if sm and sm.group(1).strip():
                summary = clean_md(sm.group(1))
                break
        if not summary:
            # Grab first non-metadata content line
            for ln in lines[idx + 1 : end_idx]:
                s = ln.strip()
                if not s or s == "---" or re.match(r"^[-*]\s*\*\*(Priority|Categories|Tags|Layer|Threats|Verification|Spec|Code|Target|Citations|Verifies|Status)", s):
                    continue
                if s.startswith("|") or s.startswith("```"):
                    continue
                summary = clean_md(re.sub(r"^[-*0-9.]+\s+", "", s))
                if len(summary) > 12:
                    break
        if len(summary) > 220:
            summary = summary[:217].rstrip() + "..."

        items.append(
            {
                "id": cid,
                "series": series,
                "track": track,
                "title": clean_md(raw_title),
                "priority": priority,
                "primary_categories": primary_cats,
                "tags": sorted(set(primary_cats + raw_tags)),
                "layers": layers,
                "repos": repos,
                "source_file": rel,
                "source_line": idx + 1,
                "summary": summary or clean_md(raw_title),
                "refs": extract_refs(block, cid),
            }
        )
    return items


def parse_table_items(
    path: pathlib.Path,
    id_prefix: str,
    track: str,
    mode: str,
) -> list[dict[str, Any]]:
    """Parse table-defined items (`VEC`, `BENCH`, `BUG`, `IMP`, `FUT`)."""
    lines = path.read_text(encoding="utf-8").splitlines()
    rel = str(path.relative_to(ROOT))
    row_re = re.compile(rf"^\|\s*\*\*`({id_prefix}-\d{{3}})`\*\*\s*\|(.*)$")
    items: list[dict[str, Any]] = []

    for idx, ln in enumerate(lines):
        m = row_re.match(ln)
        if not m:
            continue
        cid = m.group(1)
        cols = [c.strip() for c in m.group(2).strip().rstrip("|").split("|")]

        if mode == "VEC":
            # | VEC | Source | What It Pins | Target Verifying Repos |
            src_col = clean_md(cols[0])
            pins_col = clean_md(cols[1]) if len(cols) > 1 else src_col
            title = pins_col if len(pins_col) <= 115 else pins_col[:112].rstrip() + "..."
            summary = f"{src_col}: {pins_col}"
            repo_text = (cols[2] if len(cols) > 2 else "") + " " + ln
            priority = "P0-critical" if int(cid.split("-")[1]) in (1, 2, 3, 4, 6, 7, 8, 9, 10) else "P1-high"
            raw_tags = ["test-case", "tooling"]
        elif mode == "BENCH":
            # | BENCH | Benchmark | Target Repo / Crate | Metrics & Target | Categories & Priority |
            title = clean_md(cols[0])
            repo_text = (cols[1] if len(cols) > 1 else "") + " " + title + " " + (cols[2] if len(cols) > 2 else "")
            summary = clean_md(cols[2]) if len(cols) > 2 else title
            cat_prio = cols[3] if len(cols) > 3 else ""
            pm = re.search(r"`(P\d-[a-z]+)`", cat_prio)
            priority = normalize_priority(pm.group(1) if pm else "P1-high")
            cm = re.search(r"`\[([^\]]+)\]`", cat_prio)
            raw_tags = split_tags(cm.group(1)) if cm else ["benchmark"]
        elif mode in ("BUG", "IMP"):
            # | ID | Priority | Target Repo(s) | Categories | Summary |
            priority = normalize_priority(cols[0])
            repo_text = (cols[1] if len(cols) > 1 else "") + " " + (cols[3] if len(cols) > 3 else "")
            raw_tags = split_tags(cols[2]) if len(cols) > 2 else []
            desc = cols[3] if len(cols) > 3 else ""
            tm = re.match(r"\*\*([^*]+)\*\*(.*)", desc)
            if tm:
                title = clean_md(tm.group(1)).rstrip(".:")
                summary = clean_md(desc)
            else:
                title = clean_md(desc[:90])
                summary = clean_md(desc)
        elif mode == "FUT":
            # | ID | Priority | Target Layer(s) | Categories | Description |
            priority = normalize_priority(cols[0])
            explicit_layers = re.findall(r"layer:[a-z0-9-]+", cols[1] if len(cols) > 1 else "")
            raw_tags = split_tags(cols[2]) if len(cols) > 2 else []
            desc = cols[3] if len(cols) > 3 else ""
            tm = re.match(r"\*\*([^*]+)\*\*(.*)", desc)
            title = clean_md(tm.group(1)).rstrip(".:") if tm else clean_md(desc[:90])
            summary = clean_md(desc)
            repo_text = desc
        else:
            raise ValueError(mode)

        if len(summary) > 240:
            summary = summary[:237].rstrip() + "..."
        primary_cats = infer_primary_categories(id_prefix, raw_tags, cid)
        explicit_layers = re.findall(r"layer:[a-z0-9-]+", ln)
        layers = infer_layers(ln, explicit_layers)
        repos = infer_repos(repo_text, id_prefix)

        items.append(
            {
                "id": cid,
                "series": id_prefix,
                "track": track,
                "title": title,
                "priority": priority,
                "primary_categories": primary_cats,
                "tags": sorted(set(primary_cats + raw_tags)),
                "layers": layers,
                "repos": repos,
                "source_file": rel,
                "source_line": idx + 1,
                "summary": summary,
                "refs": extract_refs(ln, cid),
            }
        )
    return items


def parse_footguns(path: pathlib.Path) -> list[dict[str, Any]]:
    lines = path.read_text(encoding="utf-8").splitlines()
    rel = str(path.relative_to(ROOT))
    foot_re = re.compile(
        r"^- \*\*`(FOOT-\d{3})`\s*\(`(P\d-[a-z]+)`,\s*`\[([^\]]+)\]`\s*—\s*(.+?)\):\*\*"
    )
    items: list[dict[str, Any]] = []
    for idx, ln in enumerate(lines):
        m = foot_re.match(ln)
        if not m:
            continue
        cid, prio, tags_s, title = m.group(1), m.group(2), m.group(3), m.group(4)
        # Collect following indented bullet lines
        block_lines = [ln]
        j = idx + 1
        while j < len(lines) and (lines[j].startswith("  ") or lines[j].strip() == ""):
            if lines[j].strip() == "":
                break
            block_lines.append(lines[j])
            j += 1
        block = "\n".join(block_lines)
        trap_m = re.search(r"\*Trap:\*\s*(.+)", block)
        summary = clean_md(trap_m.group(1)) if trap_m else clean_md(title)
        if len(summary) > 240:
            summary = summary[:237].rstrip() + "..."
        raw_tags = split_tags(tags_s)
        primary_cats = infer_primary_categories("FOOT", raw_tags, cid)
        items.append(
            {
                "id": cid,
                "series": "FOOT",
                "track": "03-property-catalog",
                "title": clean_md(title),
                "priority": normalize_priority(prio),
                "primary_categories": primary_cats,
                "tags": sorted(set(primary_cats + raw_tags)),
                "layers": infer_layers(block, []),
                "repos": infer_repos(block, "FOOT"),
                "source_file": rel,
                "source_line": idx + 1,
                "summary": summary,
                "refs": extract_refs(block, cid),
            }
        )
    return items


def parse_cross_verification_links(path: pathlib.Path) -> dict[str, list[str]]:
    """Extract authoritative ADV-* traceability edges from 03-cross-verification-report.md."""
    edges: dict[str, list[str]] = defaultdict(list)
    row_re = re.compile(r"^\|\s*\*\*`(ADV-\d{3})`\*\*\s*\|(.*)$")
    for ln in path.read_text(encoding="utf-8").splitlines():
        m = row_re.match(ln)
        if not m:
            continue
        adv_id = m.group(1)
        for ref in extract_refs(ln, adv_id):
            if ref not in edges[adv_id]:
                edges[adv_id].append(ref)
    return edges


def collect_all_items() -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []

    # 01-spec-audit/
    items.extend(
        parse_block_sections(
            ROOT / "01-spec-audit/02-must-hold-properties.md",
            re.compile(r"^### `(SPEC-\d{3})`\s*—\s*(.+)$"),
            "01-spec-audit",
        )
    )
    items.extend(
        parse_block_sections(
            ROOT / "01-spec-audit/03-findings-and-critique.md",
            re.compile(r"^### `(SPEC-\d{3})`\s*—\s*(.+)$"),
            "01-spec-audit",
            start_after_heading="## 1. P0-Critical Findings",
        )
    )

    # 02-impl-audit/
    items.extend(
        parse_block_sections(
            ROOT / "02-impl-audit/01-existing-tests-inventory.md",
            re.compile(r"^### `(IMPL-\d{3})`\s*—\s*(.+)$"),
            "02-impl-audit",
        )
    )
    items.extend(
        parse_block_sections(
            ROOT / "02-impl-audit/02-impl-vs-spec-audit.md",
            re.compile(r"^### `(IMPL-\d{3})`\s*—\s*(.+)$"),
            "02-impl-audit",
        )
    )
    items.extend(
        parse_block_sections(
            ROOT / "02-impl-audit/03-high-level-harness-entrypoints.md",
            re.compile(r"^#### `(IMPL-\d{3})`\s*—\s*(.+)$"),
            "02-impl-audit",
        )
    )

    # 03-property-catalog/
    p1 = ROOT / "03-property-catalog/01-must-hold-properties-catalog.md"
    prop_items = parse_block_sections(
        p1,
        re.compile(r"^### `(PROP-\d{3})`\s*—\s*(.+)$"),
        "03-property-catalog",
        start_after_heading="## Layer 1",
    )
    # Also merge cross-references from the top Placement Matrix in 01-must-hold-properties-catalog.md
    mat_re = re.compile(r"^\|\s*`(PROP-\d{3})`\s*\|(.*)$")
    mat_refs: dict[str, list[str]] = {}
    mat_repos: dict[str, list[str]] = {}
    for ln in p1.read_text(encoding="utf-8").splitlines():
        mm = mat_re.match(ln)
        if mm:
            pid = mm.group(1)
            cols = [c.strip() for c in mm.group(2).strip().rstrip("|").split("|")]
            mat_refs[pid] = extract_refs(ln, pid)
            if len(cols) >= 2:
                mat_repos[pid] = infer_repos(cols[1], "PROP")
    for it in prop_items:
        pid = it["id"]
        for r in mat_refs.get(pid, []):
            if r not in it["refs"]:
                it["refs"].append(r)
        if mat_repos.get(pid):
            it["repos"] = sorted(set(it["repos"]) | set(mat_repos[pid]), key=lambda x: REPO_ORDER.get(x, 99))
    items.extend(prop_items)

    p2 = ROOT / "03-property-catalog/02-test-cases-and-vectors.md"
    items.extend(
        parse_block_sections(
            p2,
            re.compile(r"^### `(TEST-\d{3})`\s*—\s*(.+)$"),
            "03-property-catalog",
        )
    )
    items.extend(parse_table_items(p2, "VEC", "03-property-catalog", "VEC"))

    p3 = ROOT / "03-property-catalog/03-fuzz-bench-and-tooling.md"
    items.extend(
        parse_block_sections(
            p3,
            re.compile(r"^#### `(FUZZ-\d{3})`\s*—\s*(.+)$"),
            "03-property-catalog",
        )
    )
    items.extend(parse_table_items(p3, "BENCH", "03-property-catalog", "BENCH"))
    items.extend(
        parse_block_sections(
            p3,
            re.compile(r"^### `(TOOL-\d{3})`\s*—\s*(.+)$"),
            "03-property-catalog",
        )
    )

    p4 = ROOT / "03-property-catalog/04-footguns-improvements-future.md"
    items.extend(parse_table_items(p4, "BUG", "03-property-catalog", "BUG"))
    items.extend(parse_footguns(p4))
    items.extend(parse_table_items(p4, "IMP", "03-property-catalog", "IMP"))
    items.extend(parse_table_items(p4, "FUT", "03-property-catalog", "FUT"))
    items.extend(
        parse_block_sections(
            p4,
            re.compile(r"^### `(MISC-\d{3})`\s*—\s*(.+)$"),
            "03-property-catalog",
        )
    )

    # 04-adversarial-review/
    adv_items = parse_block_sections(
        ROOT / "04-adversarial-review/02-adversarial-findings.md",
        re.compile(r"^### (ADV-\d{3}):\s*(.+)$"),
        "04-adversarial-review",
        start_after_heading="## Detailed Adversarial Findings",
    )
    cv_edges = parse_cross_verification_links(
        ROOT / "04-adversarial-review/03-cross-verification-report.md"
    )
    for it in adv_items:
        for r in cv_edges.get(it["id"], []):
            if r not in it["refs"]:
                it["refs"].append(r)
    items.extend(adv_items)

    # Validate uniqueness and build reverse back-links
    by_id: dict[str, dict[str, Any]] = {}
    for it in items:
        if it["id"] in by_id:
            raise ValueError(f"Duplicate item ID detected: {it['id']}")
        by_id[it["id"]] = it

    valid_ids = set(by_id.keys())
    rev: dict[str, list[str]] = defaultdict(list)
    for it in items:
        it["refs"] = sorted([r for r in set(it["refs"]) if r in valid_ids])
        for r in it["refs"]:
            rev[r].append(it["id"])

    for it in items:
        it["referenced_by"] = sorted(set(rev.get(it["id"], [])))

    # Stable deterministic ordering by track, series order, numeric ID
    series_order = {
        "SPEC": 0, "IMPL": 1, "PROP": 2, "TEST": 3, "VEC": 4,
        "FUZZ": 5, "BENCH": 6, "TOOL": 7, "BUG": 8, "FOOT": 9,
        "IMP": 10, "FUT": 11, "MISC": 12, "ADV": 13,
    }
    items.sort(key=lambda x: (series_order.get(x["series"], 99), int(x["id"].split("-")[1])))
    return items


P0_GATES = [
    {
        "gate": "Gate 1",
        "name": "Crypto Architecture (WOTS+C vs Standard FIPS 205 WOTS+)",
        "summary": "Evaluate switching from WOTS+C (7,812 B, unverifiable smallest-counter cliff at ~27 Regular sigs) to standard FIPS 205 WOTS+ (8,040 B < 8,500 B budget, ~3,796 weighted SHA-256 blks faster Regular warm signing) via BENCH-006.",
        "ids": ["ADV-001", "SPEC-105", "IMPL-023", "PROP-012", "BENCH-006", "IMP-001"],
        "repos": ["valargroup/bonsai", "zcash/zips"],
    },
    {
        "gate": "Gate 2",
        "name": "ZIP 248 & Sighash Amendments",
        "summary": "Amend ZIP 248 §7.1.2 (pure-PQ tx validity) & coinbase output-value accounting; lock NU7-vs-NU8 bundleVariant=0 coordination; bind pq_spent_outputs_digest into Variant 0 shared prefix (S.3/S.4) + 1-byte S.7 tag; widen pq_input_index to u32 for 3 MB blocks.",
        "ids": ["ADV-009", "ADV-012", "SPEC-101", "SPEC-102", "SPEC-103", "SPEC-104", "SPEC-106", "BUG-003", "IMP-002", "IMP-003", "IMP-004"],
        "repos": ["zcash/zips", "zakura-core/common", "zakura-core/zakura"],
    },
    {
        "gate": "Gate 3",
        "name": "PQ Script Consensus Split & DoS Closures",
        "summary": "Explicitly forbid OP_CODESEPARATOR (0xab) in PR #1518 (closing live split vs zcash_script); settle remaining 6 script ambiguities + OP_NOP1/OP_NOP3..10; align MaxInputScriptBytes=240 KiB; cap non-PQ-check script hash-op operands at 520 B (closing 164.7 MB/block OP_RIPEMD160 DoS); add PQ sigops to zakura-consensus pre-verify gate.",
        "ids": ["ADV-004", "ADV-005", "ADV-006", "SPEC-128", "SPEC-129", "IMPL-030", "IMPL-031", "IMPL-036", "BUG-005", "BUG-011", "IMP-009"],
        "repos": ["zcash/zips", "zakura-core/common", "zakura-core/zakura"],
    },
    {
        "gate": "Gate 4",
        "name": "Ecosystem Wire, Crypto & ZIP-32 Alignment",
        "summary": "Unify bonsai, common, zakura, wallet-libraries, lightwalletd.pq, and vizor-wallet onto zpq-sha2-160 0.2.0 (v1 labels), 33-byte 0x04 UA/UIVK, NU8, and normative valargroup/zips#27 context ('Zcash PQ transparent keys' + official ZIP number).",
        "ids": ["ADV-010", "IMPL-024", "IMPL-042", "IMPL-047", "IMPL-049", "BUG-001", "BUG-002", "BUG-007", "BUG-008", "IMP-011"],
        "repos": ["valargroup/bonsai", "zakura-core/common", "zakura-core/zakura", "zakura-core/wallet-libraries", "lightwalletd", "vizor-wallet", "zcash/zips"],
    },
    {
        "gate": "Gate 5",
        "name": "ZIP 316 R2 Address & Viewing Key Compliance",
        "summary": "Land common#794 (33 B UIVK 0x04, reject UFVK 0x04), fix Encoding::decode BIP-350 split-brain, fix Bech32mZip316::CODE_LENGTH 2.62 MB panic, reject Receiver::Unknown(0x00..0x04) spoofing, and replace unknown-receiver ban with pre-PQ blocklist {0x00, 0x01, 0x02}.",
        "ids": ["ADV-011", "SPEC-110", "SPEC-111", "SPEC-118", "IMPL-025", "IMPL-026", "IMPL-027", "IMPL-028", "BUG-010", "IMP-008"],
        "repos": ["zakura-core/common", "zakura-core/zakura", "zcash/zips"],
    },
    {
        "gate": "Gate 6",
        "name": "Node State Integrity & Wallet Pool/Settlement Safety",
        "summary": "Fix zakura rollback.rs:1079 0-zat PQ corruption & unchecked received overflow; enable Utxo::pq_lock in Zakura proptests; fix PqPoolState changing-window/pub-fields/PqKeyIndex::MAX; gate settlement on verified headers (never untrusted lightwalletd chain_tip()); enforce ExpiryTime (0xE1) & sweep dust check.",
        "ids": ["ADV-015", "ADV-017", "ADV-018", "ADV-019", "IMPL-035", "IMPL-038", "IMPL-041", "IMPL-044", "IMPL-045", "IMPL-046", "BUG-006", "BUG-013", "IMP-013"],
        "repos": ["zakura-core/zakura", "zakura-core/wallet-libraries"],
    },
    {
        "gate": "Gate 7",
        "name": "Signer & Verifier Hardening + Intentional Backend Selection",
        "summary": "Add signed==PK.root self-check, fallible Result signing API, complete stack/HMAC/Ledger secret zeroization, Regular-mode budget enforcement, Cortex-M3 dsp guard, and cross-CPU sha2 vs ring-verifier vs AVX2 benchmark decision (BENCH-003).",
        "ids": ["ADV-002", "ADV-007", "ADV-008", "IMPL-017", "IMPL-018", "IMPL-019", "IMPL-020", "IMPL-022", "IMPL-048", "BUG-004", "BUG-009", "IMP-005", "IMP-006", "IMP-007", "IMP-014"],
        "repos": ["valargroup/bonsai", "zakura-core/common", "zakura-core/zakura", "zakura-core/wallet-libraries", "hardware"],
    },
]


def build_meta(items: list[dict[str, Any]]) -> dict[str, Any]:
    by_track = Counter(x["track"] for x in items)
    by_series = Counter(x["series"] for x in items)
    by_priority = Counter(x["priority"] for x in items)
    by_primary_cat = Counter(c for x in items for c in x["primary_categories"])
    by_repo = Counter(r for x in items for r in x["repos"])
    by_layer = Counter(l for x in items for l in x["layers"])
    return {
        "schema_version": "1.0.0",
        "project": "Bonsai (ZPQ-SHA2-160 0.2.0) & Zcash PQ Transparent Protocol (ZIP PR #1518)",
        "total_items": len(items),
        "phase1_files": 16,
        "id_series_count": 15,
        "counts_by_track": dict(sorted(by_track.items())),
        "counts_by_series": dict(by_series),
        "counts_by_priority": {k: by_priority[k] for k in PRIORITY_ORDER if k in by_priority},
        "counts_by_primary_category": {c: by_primary_cat[c] for c in CANONICAL_CATEGORIES},
        "counts_by_repo": {r: by_repo[r] for r in CANONICAL_REPOS if r in by_repo},
        "counts_by_layer": dict(sorted(by_layer.items())),
    }


def render_by_category_md(items: list[dict[str, Any]], meta: dict[str, Any]) -> str:
    out: list[str] = []
    out.append("# Bonsai & PQ Transparent Protocol — Master Categorized Catalog (`BY-CATEGORY.md`)")
    out.append("")
    out.append(
        "> **Auto-generated deterministically by [`tools/build_catalog.py`](tools/build_catalog.py) from all 16 Phase 1 audit documents (`01-spec-audit/` – `04-adversarial-review/`).**  "
    )
    out.append(
        "> **Machine-readable source:** [`catalog.json`](catalog.json) | **CLI query tool:** [`tools/query_catalog.py`](tools/query_catalog.py) | **Traceability gate:** [`tools/traceability_check.py`](tools/traceability_check.py)"
    )
    out.append("")
    out.append(
        f"Total cataloged items: **{meta['total_items']}** across **15 contiguous ID series** (multi-labeled across all 10 categories; items with multiple category tags appear in each matching section with full cross-links)."
    )
    out.append("")

    # Table of Contents & Overview Counts
    out.append("## 1. Category & Multi-Label Overview")
    out.append("")
    out.append("| # | Category Tag | Matched Items | `P0` | `P1` | `P2` | `P3`/`info` | Jump |")
    out.append("|---:|---|---:|---:|---:|---:|---:|---|")
    for idx, cat in enumerate(CANONICAL_CATEGORIES, 1):
        matched = [x for x in items if cat in x["primary_categories"]]
        p0 = sum(x["priority"] == "P0-critical" for x in matched)
        p1 = sum(x["priority"] == "P1-high" for x in matched)
        p2 = sum(x["priority"] == "P2-medium" for x in matched)
        p3 = sum(x["priority"] in ("P3-low", "info") for x in matched)
        anchor = f"cat-{cat}"
        out.append(
            f"| {idx} | `{cat}` | **{len(matched)}** | {p0} | {p1} | {p2} | {p3} | [Section 3.{idx}](#{anchor}) |"
        )
    out.append("")

    # Target Repo Breakdown
    out.append("## 2. Target Repository Placement Summary")
    out.append("")
    out.append("| Target Repository | Total Tagged Items | `P0-critical` | `P1-high` | `P2-medium` | CLI Filter Command |")
    out.append("|---|---:|---:|---:|---:|---|")
    for repo in CANONICAL_REPOS:
        matched = [x for x in items if repo in x["repos"]]
        p0 = sum(x["priority"] == "P0-critical" for x in matched)
        p1 = sum(x["priority"] == "P1-high" for x in matched)
        p2 = sum(x["priority"] == "P2-medium" for x in matched)
        short = repo.split("/")[-1]
        out.append(
            f"| **`{repo}`** | **{len(matched)}** | {p0} | {p1} | {p2} | `python3 tools/query_catalog.py --repo {short}` |"
        )
    out.append("")

    # Section 3: All 10 categories
    out.append("## 3. Complete Catalog Grouped by Category (All 10 Categories)")
    out.append("")
    for idx, cat in enumerate(CANONICAL_CATEGORIES, 1):
        heading, blurb = CATEGORY_LABELS[cat]
        matched = [x for x in items if cat in x["primary_categories"]]
        matched.sort(
            key=lambda x: (
                PRIORITY_ORDER.get(x["priority"], 9),
                x["series"],
                int(x["id"].split("-")[1]),
            )
        )
        out.append(f"<a id=\"cat-{cat}\"></a>")
        out.append(f"### 3.{idx} {heading} — {len(matched)} items")
        out.append("")
        out.append(f"*{blurb}*")
        out.append("")
        out.append("| ID | Priority | Target Repo(s) | Multi-Label Tags | Title & Source Link | Cross-Refs |")
        out.append("|---|---|---|---|---|---|")
        for x in matched:
            repos_s = ", ".join(f"`{r.split('/')[-1]}`" for r in x["repos"][:3])
            if len(x["repos"]) > 3:
                repos_s += f" +{len(x['repos']) - 3}"
            tags_s = ", ".join(f"`{t}`" for t in x["primary_categories"])
            link = f"[{x['title'].replace('|', '/')}]({x['source_file']}#L{x['source_line']})"
            all_links = sorted(set(x["refs"] + x["referenced_by"]))
            refs_s = ", ".join(f"`{r}`" for r in all_links[:5])
            if len(all_links) > 5:
                refs_s += f" *(+{len(all_links) - 5})*"
            out.append(
                f"| **`{x['id']}`** | `{x['priority']}` | {repos_s} | {tags_s} | {link} | {refs_s or '—'} |"
            )
        out.append("")

    # Section 4: Target Repo Matrix (P0 & P1 focus + complete ID lists)
    out.append("## 4. Complete ID Index by Target Repository")
    out.append("")
    for repo in CANONICAL_REPOS:
        matched = [x for x in items if repo in x["repos"]]
        by_ser: dict[str, list[str]] = defaultdict(list)
        for x in matched:
            by_ser[x["series"]].append(x["id"])
        out.append(f"### `{repo}` ({len(matched)} items)")
        out.append("")
        for ser, id_list in by_ser.items():
            joined = ", ".join(f"`{i}`" for i in id_list)
            out.append(f"- **{ser}** ({len(id_list)}): {joined}")
        out.append("")

    return "\n".join(out).rstrip() + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description="Build catalog.json and BY-CATEGORY.md from Phase 1 docs.")
    ap.add_argument("--check", action="store_true", help="Verify existing catalog.json and BY-CATEGORY.md are up-to-date without writing.")
    args = ap.parse_args()

    items = collect_all_items()
    meta = build_meta(items)
    payload = {
        "meta": meta,
        "p0_predeployment_gates": P0_GATES,
        "items": items,
    }
    json_str = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    md_str = render_by_category_md(items, meta)

    cat_json = ROOT / "catalog.json"
    by_cat_md = ROOT / "BY-CATEGORY.md"

    if args.check:
        ok = True
        if not cat_json.exists() or cat_json.read_text(encoding="utf-8") != json_str:
            print("STALE: catalog.json differs from generated output (run tools/build_catalog.py)", file=sys.stderr)
            ok = False
        if not by_cat_md.exists() or by_cat_md.read_text(encoding="utf-8") != md_str:
            print("STALE: BY-CATEGORY.md differs from generated output (run tools/build_catalog.py)", file=sys.stderr)
            ok = False
        if ok:
            print(f"OK: catalog.json and BY-CATEGORY.md are up-to-date ({len(items)} items).")
        return 0 if ok else 1

    cat_json.write_text(json_str, encoding="utf-8")
    by_cat_md.write_text(md_str, encoding="utf-8")
    print(f"Generated {cat_json.name} ({len(items)} items) and {by_cat_md.name} ({len(md_str.splitlines())} lines).")
    print("Series counts:", meta["counts_by_series"])
    print("Primary category counts:", meta["counts_by_primary_category"])
    print("Priority counts:", meta["counts_by_priority"])
    print("Repo counts:", meta["counts_by_repo"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
