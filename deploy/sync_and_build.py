#!/usr/bin/env python3
"""Sync pinned sources + seed corpora via tar|ssh and build all fuzz targets per droplet."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import shlex
import subprocess
from typing import Any

from fleet_lib import (
    DEFAULT_MANIFEST,
    REPO_ROOT,
    RESULTS_DIR,
    load_fleet_state,
    load_manifest,
    resolve_pins_dir,
    ssh_base_args,
)

DEFAULT_ARCHIVE_CORPORA = RESULTS_DIR / "pq-fuzz-20261206-run1" / "corpora"


def normalize_fuzz_dir(raw: str) -> str:
    cleaned = raw.strip().lstrip("/")
    if cleaned.startswith("local-fuzz/"):
        cleaned = "harnesses/" + cleaned.removeprefix("local-fuzz/")
    elif not cleaned.startswith("harnesses/"):
        cleaned = "harnesses/" + cleaned
    return cleaned


def resolve_corpora_root(explicit: Path | None = None) -> Path:
    if explicit is not None:
        return explicit.expanduser().resolve()
    local_corp = REPO_ROOT / "corpora"
    if local_corp.is_dir() and any(local_corp.iterdir()):
        return local_corp
    return DEFAULT_ARCHIVE_CORPORA


def build_repo_tar_paths(
    droplet_spec: dict[str, Any],
    targets: list[dict[str, Any]],
    corpora_root: Path,
    *,
    lanes_filter: set[str] | None = None,
    targets_filter: set[str] | None = None,
) -> tuple[list[str], str | None]:
    paths: list[str] = ["pins.toml"]
    if (REPO_ROOT / "manifest.toml").is_file():
        paths.append("manifest.toml")

    for lane in droplet_spec["lanes"]:
        if lanes_filter is not None and lane not in lanes_filter:
            continue
        paths.append(f"harnesses/{lane}")
        if lane == "ledger" and "harnesses/bonsai" not in paths:
            # ledger depends on ../bonsai support crate
            paths.append("harnesses/bonsai")

    corpora_rel: str | None = None
    try:
        corpora_rel = str(corpora_root.resolve().relative_to(REPO_ROOT.resolve()))
    except ValueError:
        corpora_rel = None

    if corpora_rel is not None:
        for t in targets:
            if targets_filter is not None and t["name"] not in targets_filter:
                continue
            cdir = corpora_root / t["name"]
            if cdir.is_dir():
                paths.append(f"{corpora_rel}/{t['name']}")

    # Deduplicate preserving order
    seen: set[str] = set()
    uniq: list[str] = []
    for p in paths:
        if p not in seen:
            seen.add(p)
            uniq.append(p)
    return uniq, corpora_rel


def build_pins_tar_paths(
    droplet_spec: dict[str, Any],
    pins_dir: Path,
) -> list[str]:
    paths: list[str] = []
    for repo in droplet_spec.get("sync_repos", []):
        if repo == "keystone3-firmware.bf":
            # Only sync the tiny Rust zcash_bonsai app & bonsai-regtest-signer to avoid huge C firmware blobs
            for sub in (
                "keystone3-firmware.bf/rust/apps/zcash_bonsai",
                "keystone3-firmware.bf/bonsai-regtest-signer",
            ):
                if not (pins_dir / sub).exists():
                    raise FileNotFoundError(f"Configured sync_repo subpath missing locally: {pins_dir / sub}")
                paths.append(f"{sub}/.")
        else:
            if not (pins_dir / repo).exists():
                raise FileNotFoundError(
                    f"Configured sync_repo missing locally: {pins_dir / repo} "
                    f"(run scripts/fetch_pinned_repos.py or set PQ_FUZZ_PINS_DIR)"
                )
            # Trailing "/." ensures top-level symlinks under vendor-pins/ are traversed without dereferencing internal symlinks.
            paths.append(f"{repo}/.")

    seen: set[str] = set()
    uniq: list[str] = []
    for p in paths:
        if p not in seen:
            seen.add(p)
            uniq.append(p)
    return uniq


def _pipe_tar_ssh(tar_cmd: list[str], ip: str, remote_cmd: str) -> tuple[bool, str]:
    ssh_cmd = [*ssh_base_args("root", ip, connect_timeout=20), remote_cmd]
    p_tar = subprocess.Popen(tar_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    p_ssh = subprocess.Popen(ssh_cmd, stdin=p_tar.stdout, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    assert p_tar.stdout is not None
    p_tar.stdout.close()
    _, ssh_err = p_ssh.communicate()
    tar_err = p_tar.stderr.read() if p_tar.stderr else b""
    p_tar.wait()
    if p_tar.returncode != 0 or p_ssh.returncode != 0:
        return (
            False,
            f"sync failed tar_rc={p_tar.returncode} ssh_rc={p_ssh.returncode}\n"
            f"tar_err: {tar_err.decode(errors='replace')[-1500:]}\n"
            f"ssh_err: {ssh_err.decode(errors='replace')[-1500:]}",
        )
    return True, ""


def sync_droplet(
    rec: dict[str, Any],
    droplet_spec: dict[str, Any],
    targets: list[dict[str, Any]],
    manifest: dict[str, Any],
    *,
    pins_dir: Path,
    corpora_root: Path,
    lanes_filter: set[str] | None = None,
    targets_filter: set[str] | None = None,
) -> tuple[str, bool, str]:
    name = rec["name"]
    ip = rec["public_ipv4"]
    state_root = manifest["state_root"]

    repo_paths, corpora_rel = build_repo_tar_paths(
        droplet_spec,
        targets,
        corpora_root,
        lanes_filter=lanes_filter,
        targets_filter=targets_filter,
    )
    pin_paths = build_pins_tar_paths(droplet_spec, pins_dir)

    # 1. Sync harnesses, manifests, and in-repo seed corpora -> {state_root}/src/
    repo_tar_cmd = [
        "tar",
        "-C",
        str(REPO_ROOT),
        # Anchor target/artifacts excludes so Rust source dirs like crates/sensei/src/native/target are preserved!
        "--no-wildcards-match-slash",
        "--anchored",
        "--exclude=harnesses/*/target",
        "--exclude=harnesses/*/fuzz/target",
        "--exclude=harnesses/*/*/target",
        "--exclude=harnesses/*/artifacts",
        "--exclude=harnesses/*/fuzz/artifacts",
        "--exclude=harnesses/*/*/artifacts",
        "--no-anchored",
        "--exclude=.git",
        "--exclude=__pycache__",
        "--exclude=*.o",
        "--exclude=*.a",
        "-czf",
        "-",
        *repo_paths,
    ]
    ok, err = _pipe_tar_ssh(
        repo_tar_cmd,
        ip,
        f"mkdir -p {state_root}/src/vendor-pins && tar -C {state_root}/src -xzf -",
    )
    if not ok:
        return name, False, f"[harnesses] {err}"

    # 2. Sync external corpora_root if outside REPO_ROOT
    if corpora_rel is None and corpora_root.is_dir():
        ext_corp = [
            f"{t['name']}/."
            for t in targets
            if (targets_filter is None or t["name"] in targets_filter)
            and (corpora_root / t["name"]).is_dir()
        ]
        if ext_corp:
            corp_tar_cmd = ["tar", "-C", str(corpora_root), "-czf", "-", *ext_corp]
            ok, err = _pipe_tar_ssh(
                corp_tar_cmd,
                ip,
                f"mkdir -p {state_root}/src/corpora && tar -C {state_root}/src/corpora -xzf -",
            )
            if not ok:
                return name, False, f"[corpora] {err}"

    # 3. Sync pinned upstream repos -> {state_root}/src/vendor-pins/
    if pin_paths:
        pins_tar_cmd = [
            "tar",
            "-C",
            str(pins_dir),
            "--no-wildcards-match-slash",
            "--anchored",
            "--exclude=*/target",
            "--no-anchored",
            "--exclude=.git",
            "--exclude=*.o",
            "--exclude=*.a",
            "-czf",
            "-",
            *pin_paths,
        ]
        ok, err = _pipe_tar_ssh(
            pins_tar_cmd,
            ip,
            f"mkdir -p {state_root}/src/vendor-pins && "
            f"tar -C {state_root}/src/vendor-pins -xzf - && "
            f"chown -R fuzz:fuzz {state_root}/src",
        )
        if not ok:
            return name, False, f"[vendor-pins] {err}"
    else:
        subprocess.run(
            [*ssh_base_args("root", ip, connect_timeout=20), f"chown -R fuzz:fuzz {state_root}/src"],
            check=False,
            capture_output=True,
        )

    return name, True, f"synced {len(repo_paths)} repo path(s) + {len(pin_paths)} pinned repo(s) to {state_root}/src"


def write_env_and_build_droplet(
    rec: dict[str, Any],
    droplet_spec: dict[str, Any],
    targets: list[dict[str, Any]],
    manifest: dict[str, Any],
    *,
    corpora_rel: str | None,
    skip_build: bool = False,
    build_targets: set[str] | None = None,
) -> tuple[str, bool, str]:
    name = rec["name"]
    ip = rec["public_ipv4"]
    state_root = manifest["state_root"]
    nightly = manifest["rust_nightly"]
    defaults = manifest["defaults"]
    build_jobs = droplet_spec.get("build_jobs", 12)
    cxxflags = droplet_spec.get("cxxflags", "")
    remote_corpora_base = f"{state_root}/src/{corpora_rel}" if corpora_rel else f"{state_root}/src/corpora"

    # 1. Write per-target .env files, systemd MemoryMax drop-ins, and seed corpora
    setup_lines = [
        "set -euo pipefail",
        f"mkdir -p {state_root}/env {state_root}/corpora {state_root}/artifacts {state_root}/logs {state_root}/scratch",
    ]
    for t in targets:
        tname = t["name"]
        rel_fdir = normalize_fuzz_dir(t["fuzz_dir"])
        fuzz_dir = f"{state_root}/src/{rel_fdir}"
        bin_path = f"{state_root}/target/x86_64-unknown-linux-gnu/release/{tname}"
        seed_src = f"{remote_corpora_base}/{tname}"
        corpus_dst = f"{state_root}/corpora/{tname}"
        art_dst = f"{state_root}/artifacts/{tname}"
        fork_w = t.get("fork_workers", defaults["fork_workers"])
        rss = t.get("rss_limit_mb", defaults["rss_limit_mb"])
        max_len = t.get("max_len", defaults["max_len"])
        detect_leaks = t.get("detect_leaks", defaults["detect_leaks"])
        timeout_s = t.get("timeout_seconds", defaults["timeout_seconds"])
        max_time = t.get("campaign_seconds", defaults["campaign_seconds"])
        soak_mode = t.get("soak_mode", "strict")
        unit_mem = t.get("unit_memory_max", "4500M")

        env_lines = [
            f"TARGET={tname}",
            f"BIN_PATH={bin_path}",
            f"FUZZ_DIR={fuzz_dir}",
            f"CORPUS_DIR={corpus_dst}",
            f"ARTIFACT_DIR={art_dst}",
            f"FORK_WORKERS={fork_w}",
            f"RSS_LIMIT_MB={rss}",
            f"MAX_LEN={max_len}",
            f"DETECT_LEAKS={detect_leaks}",
            f"TIMEOUT_SECONDS={timeout_s}",
            f"MAX_TOTAL_TIME={max_time}",
            f"SOAK_MODE={soak_mode}",
            "IGNORE_CRASHES=1",
            "IGNORE_OOMS=1",
            "IGNORE_TIMEOUTS=1",
        ]
        for ek, ev in (t.get("extra_env") or {}).items():
            env_lines.append(f"{ek}={ev}")
        if soak_mode == "companion":
            for ek, ev in (t.get("companion_env") or {}).items():
                env_lines.append(f"{ek}={ev}")

        env_blob = "\n".join(env_lines) + "\n"
        dropin_dir = f"/etc/systemd/system/pq-fuzz@{tname}.service.d"
        dropin_lines = ["[Service]", f"MemoryMax={unit_mem}"]
        if t.get("allowed_cpus"):
            dropin_lines.append(f"AllowedCPUs={t['allowed_cpus']}")
        dropin_blob = "\n".join(dropin_lines) + "\n"

        setup_lines.append(f"cat > {state_root}/env/{tname}.env <<'EOF_ENV'\n{env_blob}EOF_ENV")
        setup_lines.append(f"mkdir -p {corpus_dst} {art_dst} {state_root}/scratch/{tname} {dropin_dir}")
        setup_lines.append(f"cat > {dropin_dir}/limits.conf <<'EOF_DROP'\n{dropin_blob}EOF_DROP")
        # Copy seeds: refresh named seeds for targeted builds while preserving SHA1-named grown corpus files
        cp_flag = "-rf" if (build_targets is None or tname in build_targets) else "-rn"
        setup_lines.append(f"if [ -d {seed_src} ]; then cp {cp_flag} {seed_src}/. {corpus_dst}/ || true; fi")

    setup_lines.append(
        f"chown -R fuzz:fuzz {state_root}/env {state_root}/corpora {state_root}/artifacts && "
        f"chown fuzz:fuzz {state_root}/logs {state_root}/scratch {state_root}/scratch/*"
    )
    setup_lines.append("systemctl daemon-reload")

    p_cfg = subprocess.run(
        [*ssh_base_args("root", ip, connect_timeout=20), "bash -s"],
        input="\n".join(setup_lines) + "\n",
        text=True,
        capture_output=True,
    )
    if p_cfg.returncode != 0:
        return name, False, f"env/seed setup failed: {p_cfg.stderr[-2000:]}"

    if skip_build:
        return name, True, f"configured {len(targets)} target(s) (build skipped)"

    # 2. Build selected (or all) targets for this droplet under user `fuzz`
    by_dir: dict[str, list[str]] = {}
    for t in targets:
        if build_targets is not None and t["name"] not in build_targets:
            continue
        fdir = f"{state_root}/src/{normalize_fuzz_dir(t['fuzz_dir'])}"
        by_dir.setdefault(fdir, []).append(t["name"])

    if not by_dir:
        return name, True, f"configured {len(targets)} target(s) (0 matching --target to build)"

    build_lines = [
        "set -euo pipefail",
        'source "$HOME/.cargo/env"',
        f"export CARGO_TARGET_DIR={state_root}/target",
        f"export TMPDIR={state_root}/scratch",
        f"export CARGO_BUILD_JOBS={build_jobs}",
        'export RUSTFLAGS="-C link-arg=-fuse-ld=lld"',
    ]
    if cxxflags:
        build_lines.append(f"export CXXFLAGS={shlex.quote(cxxflags)}")
    for fdir, tnames in by_dir.items():
        build_lines.append(f"echo '>>> Building targets in {fdir}: {' '.join(tnames)}'")
        build_lines.append(f"cd {shlex.quote(fdir)}")
        if build_targets is not None:
            for tname in tnames:
                build_lines.append(f"cargo +{nightly} fuzz build --fuzz-dir . {shlex.quote(tname)}")
        else:
            build_lines.append(f"cargo +{nightly} fuzz build --fuzz-dir .")
        for tname in tnames:
            build_lines.append(f"ls -lh {state_root}/target/x86_64-unknown-linux-gnu/release/{shlex.quote(tname)}")

    remote_script = "su - fuzz -c " + shlex.quote("\n".join(build_lines))
    p_build = subprocess.run(
        [*ssh_base_args("root", ip, connect_timeout=20), remote_script],
        text=True,
        capture_output=True,
    )
    if p_build.returncode != 0:
        return (
            name,
            False,
            f"build failed (rc={p_build.returncode}):\n{p_build.stdout[-2500:]}\n{p_build.stderr[-3500:]}",
        )
    summary = "\n".join(p_build.stdout.strip().splitlines()[-15:])
    return name, True, summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Sync sources and build all fuzz targets on droplets.")
    parser.add_argument("--campaign-id", default=None)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--pins-dir", type=Path, default=None, help="Directory holding pinned worktrees (default: $PQ_FUZZ_PINS_DIR or ./vendor-pins)")
    parser.add_argument("--corpora-dir", type=Path, default=None, help="Seed corpora root (default: ./corpora or ./results/pq-fuzz-20261206-run1/corpora)")
    parser.add_argument("--droplet", action="append", dest="droplets")
    parser.add_argument("--lane", action="append", dest="lanes", help="Restrict tar sync to named lane(s)")
    parser.add_argument("--target", action="append", dest="targets", help="Build only these target binary name(s) (still writes env/limits for the droplet)")
    parser.add_argument("--skip-sync", action="store_true")
    parser.add_argument("--skip-build", action="store_true")
    args = parser.parse_args(argv)
    lanes_filter = set(args.lanes) if args.lanes else None
    build_targets = set(args.targets) if args.targets else None
    pins_dir = resolve_pins_dir(args.pins_dir)
    corpora_root = resolve_corpora_root(args.corpora_dir)

    try:
        corpora_rel: str | None = str(corpora_root.resolve().relative_to(REPO_ROOT.resolve()))
    except ValueError:
        corpora_rel = None

    _, state = load_fleet_state(args.campaign_id)
    manifest = load_manifest(args.manifest)
    droplet_specs = manifest["droplets"]
    targets_by_droplet: dict[str, list[dict[str, Any]]] = {}
    for t in manifest["targets"]:
        targets_by_droplet.setdefault(t["droplet"], []).append(t)

    recs = list(state["droplets"].values())
    if args.droplets:
        wanted = set(args.droplets)
        recs = [r for r in recs if r["name"] in wanted]

    ok_all = True
    if not args.skip_sync:
        print(f"Syncing harnesses + pinned sources ({pins_dir}) + corpora ({corpora_root}) to {len(recs)} droplet(s)...")
        with ThreadPoolExecutor(max_workers=max(1, len(recs))) as ex:
            futs = [
                ex.submit(
                    sync_droplet,
                    r,
                    droplet_specs[r["name"]],
                    targets_by_droplet.get(r["name"], []),
                    manifest,
                    pins_dir=pins_dir,
                    corpora_root=corpora_root,
                    lanes_filter=lanes_filter,
                    targets_filter=build_targets,
                )
                for r in recs
            ]
            for fut in futs:
                name, ok, msg = fut.result()
                print(f"  [sync] {name}: {'OK' if ok else 'FAIL'} — {msg}")
                if not ok:
                    ok_all = False
        if not ok_all:
            return 1

    print(f"Configuring env/seeds and building binaries on {len(recs)} droplet(s) in parallel...")
    with ThreadPoolExecutor(max_workers=max(1, len(recs))) as ex:
        futs = [
            ex.submit(
                write_env_and_build_droplet,
                r,
                droplet_specs[r["name"]],
                targets_by_droplet.get(r["name"], []),
                manifest,
                corpora_rel=corpora_rel,
                skip_build=args.skip_build,
                build_targets=build_targets,
            )
            for r in recs
        ]
        for fut in futs:
            name, ok, msg = fut.result()
            print(f"=== [build] {name}: {'OK' if ok else 'FAIL'} ===")
            print(msg)
            if not ok:
                ok_all = False
    return 0 if ok_all else 1


if __name__ == "__main__":
    raise SystemExit(main())
