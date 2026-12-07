#!/usr/bin/env python3
"""Rewrite pinned-repository path references across all harnesses.

Updates every path reference to pinned upstream worktrees (listed in pins.toml)
across Cargo.toml, build.rs, Rust #[path = ...] / CARGO_MANIFEST_DIR joins, and
lightwalletd/go.mod so harnesses resolve cleanly against either:
  - the default in-repo ./vendor-pins/<worktree> directory, or
  - any external directory holding the pinned worktrees (e.g. a sibling valar workspace).

Examples:
  # Default: point all harnesses at ./vendor-pins/<worktree>
  python3 scripts/rewrite_cargo_paths.py

  # Point all harnesses directly at an external workspace (e.g. /path/to/valar)
  python3 scripts/rewrite_cargo_paths.py --pins-dir /path/to/valar

  # Check without writing
  python3 scripts/rewrite_cargo_paths.py --dry-run
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import sys
import tomllib

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
DEFAULT_PINS_TOML = REPO_ROOT / "pins.toml"
DEFAULT_HARNESSES = REPO_ROOT / "harnesses"
DEFAULT_PINS_DIR = REPO_ROOT / "vendor-pins"


def load_worktrees(pins_toml: Path) -> list[str]:
    data = tomllib.loads(pins_toml.read_text(encoding="utf-8"))
    worktrees = sorted(
        {entry["worktree"] for entry in data.get("repos", {}).values() if "worktree" in entry},
        key=len,
        reverse=True,
    )
    if not worktrees:
        raise RuntimeError(f"No [repos.*.worktree] entries found in {pins_toml}")
    return worktrees


def nearest_manifest_dir(path: Path, stop_at: Path) -> Path:
    cur = path.parent
    while True:
        if (cur / "Cargo.toml").is_file():
            return cur
        if cur == stop_at or cur.parent == cur:
            return path.parent
        cur = cur.parent


def compute_anchor(file_path: Path, line: str, harnesses_dir: Path) -> Path:
    name = file_path.name
    if name in ("Cargo.toml", "build.rs", "go.mod"):
        return file_path.parent
    if file_path.suffix == ".rs":
        stripped = line.lstrip()
        if stripped.startswith("#[path") or "#[path" in line:
            return file_path.parent
        # Runtime / compile-time joins anchored on env!("CARGO_MANIFEST_DIR")
        return nearest_manifest_dir(file_path, harnesses_dir)
    return file_path.parent


def build_pattern(worktrees: list[str]) -> re.Pattern[str]:
    wt_alt = "|".join(re.escape(w) for w in worktrees)
    # Match quoted path strings (Rust/TOML) or unquoted `replace ... => <path>` in go.mod
    # Captures: (1) prefix before worktree (relative ../..[/vendor-pins]/ or /abs/path/), (2) worktree, (3) optional /subpath
    return re.compile(
        rf'(?P<lead>["\s=])(?P<prefix>(?:\.\./)+(?:[A-Za-z0-9_.\-]+/)*|/[A-Za-z0-9_.\-/]+/)(?P<wt>{wt_alt})(?P<tail>(?:/[A-Za-z0-9_.\-/]+)?)(?P<end>["\s]|$)'
    )


def rewrite_file(
    file_path: Path,
    *,
    pattern: re.Pattern[str],
    pins_dir: Path,
    harnesses_dir: Path,
    use_absolute: bool,
    dry_run: bool,
) -> int:
    original = file_path.read_text(encoding="utf-8")
    lines = original.splitlines(keepends=True)
    changed_refs = 0
    new_lines: list[str] = []

    for line in lines:
        # Skip pure comments in .rs / .toml so doc prose isn't churned unnecessarily
        lstripped = line.lstrip()
        if file_path.suffix == ".rs" and (lstripped.startswith("//") or lstripped.startswith("/*")):
            new_lines.append(line)
            continue
        if file_path.suffix == ".toml" and lstripped.startswith("#"):
            new_lines.append(line)
            continue

        anchor = compute_anchor(file_path, line, harnesses_dir)
        if use_absolute:
            rel_prefix = str(pins_dir.resolve()).rstrip("/") + "/"
        else:
            rel = os.path.relpath(pins_dir.resolve(), anchor.resolve())
            rel_prefix = rel.replace(os.sep, "/").rstrip("/") + "/"

        def _repl(m: re.Match[str]) -> str:
            nonlocal changed_refs
            old_full = m.group("prefix") + m.group("wt") + m.group("tail")
            new_full = rel_prefix + m.group("wt") + m.group("tail")
            if new_full != old_full:
                changed_refs += 1
            return m.group("lead") + new_full + m.group("end")

        new_lines.append(pattern.sub(_repl, line))

    updated = "".join(new_lines)
    if updated != original and not dry_run:
        file_path.write_text(updated, encoding="utf-8")
    return changed_refs


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Rewrite harness pinned-repository path references to point at --pins-dir."
    )
    parser.add_argument(
        "--pins-dir",
        type=Path,
        default=None,
        help="Target directory holding pinned worktrees (default: $PQ_FUZZ_PINS_DIR or ./vendor-pins)",
    )
    parser.add_argument("--pins-toml", type=Path, default=DEFAULT_PINS_TOML)
    parser.add_argument("--harnesses-dir", type=Path, default=DEFAULT_HARNESSES)
    parser.add_argument("--absolute", action="store_true", help="Write absolute paths instead of relative paths")
    parser.add_argument("--dry-run", action="store_true", help="Report changes without modifying files")
    parser.add_argument("--check", action="store_true", help="Exit non-zero if any path differs from target")
    args = parser.parse_args(argv)

    env_pins = os.environ.get("PQ_FUZZ_PINS_DIR", "").strip()
    pins_dir = (
        args.pins_dir.expanduser().resolve()
        if args.pins_dir is not None
        else (Path(env_pins).expanduser().resolve() if env_pins else DEFAULT_PINS_DIR.resolve())
    )

    worktrees = load_worktrees(args.pins_toml)
    pattern = build_pattern(worktrees)

    total_files = 0
    total_refs = 0
    for p in sorted(args.harnesses_dir.rglob("*")):
        if not p.is_file():
            continue
        if any(part in ("target", "__pycache__", ".git", "seed-corpora") for part in p.parts):
            continue
        if p.name not in ("Cargo.toml", "build.rs", "go.mod") and p.suffix != ".rs":
            continue
        n = rewrite_file(
            p,
            pattern=pattern,
            pins_dir=pins_dir,
            harnesses_dir=args.harnesses_dir,
            use_absolute=args.absolute,
            dry_run=args.dry_run or args.check,
        )
        if n > 0:
            total_files += 1
            total_refs += n
            mode = "WOULD UPDATE" if (args.dry_run or args.check) else "UPDATED"
            print(f"[{mode}] {p.relative_to(REPO_ROOT)} ({n} ref(s))")

    print(f"Summary: {total_refs} reference(s) across {total_files} file(s) -> pins_dir={pins_dir}")
    if args.check and total_refs > 0:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
