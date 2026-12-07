#!/usr/bin/env bash
# Tool-6 / tool-7 / tool-9 compliant runner for local-fuzz/zips45-edge (Target #36).
# Refuses /tmp and tmpfs target directories; acquires cargo lock slot; never sets ulimit -v under ASan.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
TARGET="${1:-uivk_context_and_device_host}"
shift || true
MAX_TIME="${1:-15}"
if [ $# -ge 1 ]; then shift; fi

TARGET_DIR="${CARGO_TARGET_DIR:-$HOME/.tmp/target-resource-tf-fuzz-edge45}"
case "$TARGET_DIR" in
  /tmp|/tmp/*|/dev/shm|/dev/shm/*)
    echo "ERROR (tool-6): refusing RAM-backed CARGO_TARGET_DIR='$TARGET_DIR'" >&2
    exit 64
    ;;
esac
mkdir -p "$TARGET_DIR"
FS_TYPE="$(df -T "$TARGET_DIR" | awk 'NR==2 {print $2}')"
if [ "$FS_TYPE" = "tmpfs" ] || [ "$FS_TYPE" = "ramfs" ]; then
  echo "ERROR (tool-6): refusing $FS_TYPE filesystem at CARGO_TARGET_DIR='$TARGET_DIR'" >&2
  exit 64
fi

export CARGO_TARGET_DIR="$TARGET_DIR"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-6}"
export CARGO_NET_OFFLINE="${CARGO_NET_OFFLINE:-true}"
export CXXFLAGS="${CXXFLAGS:--include cstdint}"
export TMPDIR="${TMPDIR:-$HOME/.tmp/scratch-edge45}"
case "$TMPDIR" in
  /tmp|/tmp/*|/dev/shm|/dev/shm/*)
    echo "ERROR (tool-6): refusing RAM-backed TMPDIR='$TMPDIR'" >&2
    exit 64
    ;;
esac
mkdir -p "$TMPDIR"

WORK_CORPUS="$HOME/.tmp/fuzz-work-edge45/$TARGET"
SEED_CORPUS="${SEED_CORPUS:-$SCRIPT_DIR/../../results/pq-fuzz-20261206-run1/corpora/$TARGET}"
ARTIFACT_DIR="${ARTIFACT_DIR:-$HOME/.tmp/pq-fuzz-artifacts/$TARGET}"
mkdir -p "$WORK_CORPUS" "$SEED_CORPUS" "$ARTIFACT_DIR"

exec 9>"$HOME/.tmp/resource-cargo.1.lock"
flock 9

cd "$SCRIPT_DIR"
exec timeout 1800 cargo +nightly-2026-07-15 fuzz run --fuzz-dir . --codegen-units 16 "$TARGET" \
  "$WORK_CORPUS" "$SEED_CORPUS" -- \
  -max_total_time="$MAX_TIME" -rss_limit_mb=4096 -print_final_stats=1 \
  -artifact_prefix="$ARTIFACT_DIR/" "$@"
