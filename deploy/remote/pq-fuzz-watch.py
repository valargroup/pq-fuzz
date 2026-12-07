#!/usr/bin/env python3
"""Deduplicating crash/OOM/timeout/stall watcher for Bonsai PQ fuzz droplets.

Runs every 60s via pq-fuzz-watch.timer on each droplet.
- Scans /var/lib/pq-fuzz/artifacts/<target>/{crash-*,oom-*,timeout-*}
- Replays each newly seen artifact once (-runs=1) with RUST_BACKTRACE=full and FUZZ_TRACE=1
  (bounded to 20s) to capture a clean symbolized trace beside the artifact (<artifact>.triage.txt).
- Extracts a normalized panic/ASan signature hash to deduplicate repeated triggers.
- Appends structured JSON records to /var/lib/pq-fuzz/watch/findings.jsonl.
- Writes a live health snapshot to /var/lib/pq-fuzz/watch/health.json.
- Optionally posts unique new findings to Slack if PQ_FUZZ_SLACK_WEBHOOK is configured.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import urllib.request

STATE_ROOT = Path(os.environ.get("STATE_ROOT", "/var/lib/pq-fuzz"))
ARTIFACTS_DIR = STATE_ROOT / "artifacts"
ENV_DIR = STATE_ROOT / "env"
LOGS_DIR = STATE_ROOT / "logs"
WATCH_DIR = STATE_ROOT / "watch"
FINDINGS_FILE = WATCH_DIR / "findings.jsonl"
SEEN_FILE = WATCH_DIR / "seen_artifacts.json"
HEALTH_FILE = WATCH_DIR / "health.json"
SLACK_WEBHOOK = os.environ.get("PQ_FUZZ_SLACK_WEBHOOK", "").strip()

ARTIFACT_PREFIXES = ("crash-", "oom-", "timeout-")
REPLAY_TIMEOUT_SECS = 20

PANIC_RE = re.compile(r"panicked at ([^:\n]+:\d+:\d+):\s*(.+)")
PANIC_ALT_RE = re.compile(r"thread '[^']+' panicked at '([^']+)', ([^\n]+)")
ASAN_RE = re.compile(r"SUMMARY: (AddressSanitizer|LeakSanitizer|UndefinedBehaviorSanitizer): ([^\n]+)")
LIBFUZZER_ERR_RE = re.compile(r"ERROR: libFuzzer: ([^\n]+)")
FRAME_RE = re.compile(r"^\s*#\d+\s+0x[0-9a-f]+\s+in\s+([^\n]+)", re.MULTILINE)


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_env_file(path: Path) -> dict[str, str]:
    env: dict[str, str] = {}
    if not path.exists():
        return env
    for raw in path.read_text(errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip()
        v = v.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
            v = v[1:-1]
        env[k] = v
    return env


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def extract_signature(target: str, kind: str, output: str) -> tuple[str, str]:
    m = PANIC_RE.search(output)
    if m:
        loc, msg = m.group(1).strip(), m.group(2).strip()[:160]
        summary = f"panic@{loc}: {msg}"
    else:
        m2 = PANIC_ALT_RE.search(output)
        if m2:
            msg, loc = m2.group(1).strip()[:160], m2.group(2).strip()
            summary = f"panic@{loc}: {msg}"
        else:
            m3 = ASAN_RE.search(output)
            if m3:
                summary = f"{m3.group(1)}: {m3.group(2).strip()[:160]}"
            else:
                m4 = LIBFUZZER_ERR_RE.search(output)
                if m4:
                    summary = f"libFuzzer: {m4.group(1).strip()[:160]}"
                else:
                    frames = FRAME_RE.findall(output)
                    top = frames[0][:140] if frames else "unclassified"
                    summary = f"{kind}: {top}"
    sig_hash = hashlib.sha256(f"{target}|{summary}".encode()).hexdigest()[:16]
    return sig_hash, summary


def replay_artifact(target: str, artifact: Path) -> dict:
    env_cfg = parse_env_file(ENV_DIR / f"{target}.env")
    bin_path = env_cfg.get("BIN_PATH", "")
    triage_path = artifact.with_name(artifact.name + ".triage.txt")
    if not bin_path or not Path(bin_path).is_file():
        return {
            "reproduced": False,
            "exit_code": None,
            "summary": f"{artifact.name.split('-')[0]}: binary missing ({bin_path})",
            "signature": hashlib.sha256(f"{target}|missing-bin".encode()).hexdigest()[:16],
            "triage_file": str(triage_path),
            "excerpt": "",
        }

    run_env = os.environ.copy()
    run_env.update(env_cfg)
    run_env["RUST_BACKTRACE"] = "full"
    run_env["FUZZ_TRACE"] = "1"
    run_env["TMPDIR"] = str(STATE_ROOT / "scratch" / target)
    Path(run_env["TMPDIR"]).mkdir(parents=True, exist_ok=True)
    if Path("/usr/bin/llvm-symbolizer").is_file():
        run_env["ASAN_SYMBOLIZER_PATH"] = "/usr/bin/llvm-symbolizer"
    detect_leaks = env_cfg.get("DETECT_LEAKS", "1")
    run_env["ASAN_OPTIONS"] = f"symbolize=1:abort_on_error=1:detect_leaks={detect_leaks}"

    cmd = [bin_path, str(artifact), "-runs=1", f"-detect_leaks={detect_leaks}"]
    try:
        proc = subprocess.run(
            cmd,
            env=run_env,
            capture_output=True,
            text=True,
            timeout=REPLAY_TIMEOUT_SECS,
        )
        combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
        rc = proc.returncode
        reproduced = rc != 0
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout.decode(errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        err = exc.stderr.decode(errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        combined = out + "\n" + err + f"\n[watcher] replay timed out after {REPLAY_TIMEOUT_SECS}s\n"
        rc = 124
        reproduced = True

    triage_path.write_text(combined[-65536:], encoding="utf-8", errors="replace")
    kind = artifact.name.split("-", 1)[0]
    sig_hash, summary = extract_signature(target, kind, combined)
    excerpt_lines = [ln for ln in combined.splitlines() if ln.strip()][-25:]
    return {
        "reproduced": reproduced,
        "exit_code": rc,
        "summary": summary,
        "signature": sig_hash,
        "triage_file": str(triage_path),
        "excerpt": "\n".join(excerpt_lines)[-2000:],
    }


def notify_slack(record: dict) -> None:
    if not SLACK_WEBHOOK:
        return
    host = socket.gethostname()
    text = (
        f":rotating_light: *PQ Fuzzer Finding* on `{host}`\n"
        f"*Target:* `{record['target']}` (`{record['kind']}`, {record['size_bytes']}B)\n"
        f"*Signature:* `{record['signature']}`\n"
        f"*Summary:* `{record['summary']}`\n"
        f"*Artifact:* `{record['artifact_path']}` (reproduced={record['reproduced']}, rc={record['exit_code']})"
    )
    req = urllib.request.Request(
        SLACK_WEBHOOK,
        data=json.dumps({"text": text}).encode(),
        headers={"Content-Type": "application/json"},
    )
    try:
        urllib.request.urlopen(req, timeout=10).read()
    except Exception:
        pass


def collect_health() -> dict:
    units: list[dict] = []
    if ENV_DIR.is_dir():
        for env_file in sorted(ENV_DIR.glob("*.env")):
            target = env_file.stem
            if target == "watch":
                continue
            unit = f"pq-fuzz@{target}.service"
            p = subprocess.run(
                [
                    "systemctl",
                    "show",
                    unit,
                    "--property=ActiveState,SubState,NRestarts,MainPID,MemoryCurrent",
                ],
                capture_output=True,
                text=True,
            )
            props: dict[str, str] = {}
            for line in p.stdout.splitlines():
                if "=" in line:
                    k, v = line.split("=", 1)
                    props[k] = v
            log_path = LOGS_DIR / f"{target}.log"
            last_stat = ""
            log_age_secs = None
            if log_path.is_file():
                log_age_secs = round(
                    max(0.0, dt.datetime.now(dt.timezone.utc).timestamp() - log_path.stat().st_mtime), 1
                )
                try:
                    with log_path.open("rb") as f:
                        f.seek(0, os.SEEK_END)
                        size = f.tell()
                        f.seek(max(0, size - 65536))
                        tail = f.read().decode(errors="replace")
                    for line in reversed(tail.splitlines()):
                        if "cov:" in line or "stat::" in line or "DONE" in line or "INFO:" in line:
                            last_stat = line.strip()[:240]
                            break
                except OSError:
                    pass
            art_dir = ARTIFACTS_DIR / target
            art_count = 0
            if art_dir.is_dir():
                art_count = sum(
                    1
                    for f in art_dir.iterdir()
                    if f.is_file()
                    and f.name.startswith(ARTIFACT_PREFIXES)
                    and not f.name.endswith(".triage.txt")
                )
            units.append(
                {
                    "target": target,
                    "active": props.get("ActiveState", "unknown"),
                    "sub": props.get("SubState", "unknown"),
                    "restarts": int(props.get("NRestarts", "0") or 0),
                    "memory_bytes": int(props.get("MemoryCurrent", "0") or 0)
                    if props.get("MemoryCurrent", "").isdigit()
                    else 0,
                    "log_age_secs": log_age_secs,
                    "last_stat": last_stat,
                    "artifact_count": art_count,
                }
            )
    loadavg = Path("/proc/loadavg").read_text().strip().split()[:3]
    st = os.statvfs(str(STATE_ROOT))
    disk_total_gb = round((st.f_blocks * st.f_frsize) / (1024**3), 1)
    disk_used_pct = round(100.0 * (1.0 - (st.f_bavail / max(1, st.f_blocks))), 1)
    return {
        "hostname": socket.gethostname(),
        "checked_at": utc_now(),
        "loadavg": loadavg,
        "disk_total_gb": disk_total_gb,
        "disk_used_pct": disk_used_pct,
        "units": units,
    }


def main() -> int:
    WATCH_DIR.mkdir(parents=True, exist_ok=True)
    seen: dict[str, dict] = {}
    if SEEN_FILE.is_file():
        try:
            seen = json.loads(SEEN_FILE.read_text())
        except Exception:
            seen = {}
    seen_signatures = {v.get("signature") for v in seen.values() if isinstance(v, dict)}

    new_records: list[dict] = []
    if ARTIFACTS_DIR.is_dir():
        for target_dir in sorted(ARTIFACTS_DIR.iterdir()):
            if not target_dir.is_dir():
                continue
            target = target_dir.name
            for artifact in sorted(target_dir.iterdir()):
                if not artifact.is_file():
                    continue
                if not artifact.name.startswith(ARTIFACT_PREFIXES):
                    continue
                if artifact.name.endswith(".triage.txt") or artifact.name.endswith(".min"):
                    continue
                key = f"{target}/{artifact.name}"
                if key in seen:
                    continue
                info = replay_artifact(target, artifact)
                is_unique = info["signature"] not in seen_signatures
                rec = {
                    "discovered_at": utc_now(),
                    "hostname": socket.gethostname(),
                    "target": target,
                    "kind": artifact.name.split("-", 1)[0],
                    "artifact_name": artifact.name,
                    "artifact_path": str(artifact),
                    "size_bytes": artifact.stat().st_size,
                    "sha256": sha256_file(artifact),
                    "unique_signature": is_unique,
                    **info,
                }
                seen[key] = {
                    "discovered_at": rec["discovered_at"],
                    "signature": rec["signature"],
                    "summary": rec["summary"],
                    "reproduced": rec["reproduced"],
                }
                seen_signatures.add(rec["signature"])
                new_records.append(rec)

    if new_records:
        with FINDINGS_FILE.open("a", encoding="utf-8") as f:
            for rec in new_records:
                f.write(json.dumps(rec) + "\n")
                if rec["unique_signature"]:
                    notify_slack(rec)
        tmp = SEEN_FILE.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(seen, indent=2, sort_keys=True) + "\n")
        tmp.replace(SEEN_FILE)

    health = collect_health()
    health["total_artifacts"] = len(seen)
    health["unique_signatures"] = len(seen_signatures)
    tmp_h = HEALTH_FILE.with_suffix(".json.tmp")
    tmp_h.write_text(json.dumps(health, indent=2) + "\n")
    tmp_h.replace(HEALTH_FILE)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
