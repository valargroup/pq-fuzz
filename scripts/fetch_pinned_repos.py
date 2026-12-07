#!/usr/bin/env python3
"""Fetch or symlink exact pinned upstream repository worktrees declared in pins.toml.

Populates ./vendor-pins/<worktree> (or $PQ_FUZZ_PINS_DIR) at the exact 40-character
commit SHAs from pins.toml so all 38 Rust libFuzzer targets (+ 2 deferred Go targets)
build cleanly out of the box without modifying any harness paths.

Modes:
  1. Clone / fetch from GitHub into shared bare mirrors + detached worktrees:
       python3 scripts/fetch_pinned_repos.py
       python3 scripts/fetch_pinned_repos.py --ssh              # use git@github.com:...
       python3 scripts/fetch_pinned_repos.py --include-deferred # also fetch lightwalletd

  2. Symlink existing local worktrees (zero network, verifies exact HEAD SHA):
       python3 scripts/fetch_pinned_repos.py --symlink-from /path/to/valar

  3. Verify existing checkouts match pins.toml without network:
       python3 scripts/fetch_pinned_repos.py --verify-only
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import subprocess
import sys
import tomllib

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
DEFAULT_PINS_TOML = REPO_ROOT / "pins.toml"
DEFAULT_DEST = REPO_ROOT / "vendor-pins"

# Canonical upstream GitHub slug for each repository label in pins.toml
REPO_SLUGS = {
    "valargroup/bonsai": "valargroup/bonsai",
    "zakura-core/common": "zakura-core/common",
    "zakura-core/zakura": "zakura-core/zakura",
    "zakura-core/wallet-libraries": "zakura-core/wallet-libraries",
    "keystone3-firmware": "valargroup/keystone3-firmware",
    "lightwalletd.pq": "valargroup/lightwalletd",
}

PR_RE = re.compile(r"#(\d+)")


def parse_repo_slug(repo_field: str) -> str:
    prefix = repo_field.split("(", 1)[0].strip()
    if prefix in REPO_SLUGS:
        return REPO_SLUGS[prefix]
    if "/" in prefix:
        return prefix
    raise ValueError(f"Unrecognized repository field in pins.toml: {repo_field!r}")


def repo_url(slug: str, *, use_ssh: bool) -> str:
    if use_ssh:
        return f"git@github.com:{slug}.git"
    return f"https://github.com/{slug}.git"


def run_git(args: list[str], *, cwd: Path | None = None, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=str(cwd) if cwd else None,
        text=True,
        capture_output=True,
        check=check,
    )


def git_head_rev(path: Path) -> str | None:
    if not path.exists():
        return None
    p = run_git(["rev-parse", "HEAD"], cwd=path, check=False)
    if p.returncode != 0:
        return None
    return p.stdout.strip()


def ensure_mirror(slug: str, mirror_dir: Path, *, use_ssh: bool) -> Path:
    mirror = mirror_dir / f"{slug.replace('/', '__')}.git"
    url = repo_url(slug, use_ssh=use_ssh)
    if not mirror.exists():
        mirror.parent.mkdir(parents=True, exist_ok=True)
        print(f"  [clone] {url} -> {mirror}")
        run_git(["clone", "--bare", url, str(mirror)])
    return mirror


def ensure_commit_in_mirror(mirror: Path, rev: str, repo_field: str) -> bool:
    p = run_git(["cat-file", "-e", f"{rev}^{{commit}}"], cwd=mirror, check=False)
    if p.returncode == 0:
        return True
    # Try fetching exact commit SHA directly (supported by GitHub uploadpack.allowReachableSHA1InWant)
    p2 = run_git(["fetch", "origin", rev], cwd=mirror, check=False)
    if p2.returncode == 0:
        if run_git(["cat-file", "-e", f"{rev}^{{commit}}"], cwd=mirror, check=False).returncode == 0:
            return True
    # Fallback: fetch any PR head refs mentioned in the repository description (e.g. "PR #828")
    for pr_num in PR_RE.findall(repo_field):
        run_git(["fetch", "origin", f"+refs/pull/{pr_num}/head:refs/pull/{pr_num}/head"], cwd=mirror, check=False)
    # Final fallback: fetch all heads/tags
    run_git(["fetch", "--all", "--tags"], cwd=mirror, check=False)
    return run_git(["cat-file", "-e", f"{rev}^{{commit}}"], cwd=mirror, check=False).returncode == 0


def checkout_worktree(mirror: Path, dst: Path, rev: str) -> None:
    if dst.exists():
        cur = git_head_rev(dst)
        if cur == rev:
            return
        raise RuntimeError(
            f"Destination {dst} already exists at {cur!r}, expected {rev}. Remove it or run --verify-only."
        )
    run_git(["worktree", "add", "--detach", str(dst), rev], cwd=mirror)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Fetch or symlink pinned upstream repos from pins.toml.")
    parser.add_argument("--pins-toml", type=Path, default=DEFAULT_PINS_TOML)
    parser.add_argument(
        "--dest",
        type=Path,
        default=None,
        help="Destination directory for pinned worktrees (default: $PQ_FUZZ_PINS_DIR or ./vendor-pins)",
    )
    parser.add_argument(
        "--symlink-from",
        type=Path,
        default=None,
        help="Symlink existing worktrees from this local directory (e.g. parent valar workspace) instead of cloning",
    )
    parser.add_argument("--ssh", action="store_true", help="Use SSH git@github.com URLs instead of HTTPS")
    parser.add_argument("--include-deferred", action="store_true", help="Also fetch deferred repos (e.g. lightwalletd)")
    parser.add_argument("--repo", action="append", dest="repos", help="Only process named [repos.<key>] or worktree(s)")
    parser.add_argument("--verify-only", action="store_true", help="Only verify existing checkouts match pins.toml")
    args = parser.parse_args(argv)

    env_dest = os.environ.get("PQ_FUZZ_PINS_DIR", "").strip()
    dest = (
        args.dest.expanduser().resolve()
        if args.dest is not None
        else (Path(env_dest).expanduser().resolve() if env_dest else DEFAULT_DEST.resolve())
    )

    pins = tomllib.loads(args.pins_toml.read_text(encoding="utf-8"))
    entries = pins.get("repos", {})
    wanted = set(args.repos) if args.repos else None

    selected: list[tuple[str, dict]] = []
    for key, info in entries.items():
        if info.get("status") == "deferred" and not args.include_deferred and (wanted is None or (key not in wanted and info.get("worktree") not in wanted)):
            continue
        if wanted is not None and key not in wanted and info.get("worktree") not in wanted:
            continue
        selected.append((key, info))

    if not selected:
        print("No matching repository entries selected.", file=sys.stderr)
        return 1

    dest.mkdir(parents=True, exist_ok=True)
    mirrors_dir = dest / ".mirrors"

    ok_count = 0
    fail_count = 0

    for key, info in selected:
        wt = info["worktree"]
        rev = info["rev"]
        repo_desc = info["repository"]
        target_path = dest / wt

        if args.verify_only:
            cur = git_head_rev(target_path)
            if cur == rev:
                print(f"[OK]   {wt:<34} {rev[:12]} ({key})")
                ok_count += 1
            else:
                print(f"[FAIL] {wt:<34} expected {rev[:12]}, found {cur!r} ({target_path})", file=sys.stderr)
                fail_count += 1
            continue

        if args.symlink_from is not None:
            src_wt = args.symlink_from.expanduser().resolve() / wt
            if not src_wt.exists():
                print(f"[MISS] {wt:<34} not found at {src_wt}", file=sys.stderr)
                fail_count += 1
                continue
            if target_path.is_symlink() or target_path.exists():
                if target_path.is_symlink() and target_path.resolve() == src_wt.resolve():
                    pass
                else:
                    print(f"[SKIP] {wt:<34} already exists at {target_path}", file=sys.stderr)
                    fail_count += 1
                    continue
            else:
                target_path.symlink_to(src_wt)
            cur = git_head_rev(target_path)
            if cur == rev:
                print(f"[LINK] {wt:<34} -> {src_wt} (verified {rev[:12]})")
                ok_count += 1
            else:
                print(f"[WARN] {wt:<34} -> {src_wt} (HEAD={cur!r}, pins.toml={rev[:12]})", file=sys.stderr)
                fail_count += 1
            continue

        # Clone / fetch mode
        try:
            slug = parse_repo_slug(repo_desc)
            mirror = ensure_mirror(slug, mirrors_dir, use_ssh=args.ssh)
            if not ensure_commit_in_mirror(mirror, rev, repo_desc):
                print(
                    f"[FAIL] {wt:<34} commit {rev} not reachable on {slug} (may be a private/unpushed branch)",
                    file=sys.stderr,
                )
                fail_count += 1
                continue
            checkout_worktree(mirror, target_path, rev)
            print(f"[OK]   {wt:<34} checked out {rev[:12]} ({slug})")
            ok_count += 1
        except Exception as exc:
            print(f"[FAIL] {wt:<34} {exc}", file=sys.stderr)
            fail_count += 1

    print(f"\nDone: {ok_count} OK, {fail_count} failed/missing (dest={dest})")
    return 0 if fail_count == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
