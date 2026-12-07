#!/usr/bin/env bash
# Tool-6 / tool-7 / tool-9 compliant runner for Target #32 (pczt_hostile_host_signer).
# Refuses /tmp and tmpfs target directories; acquires resource-cargo.1.lock; never sets ulimit -v.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
MAX_TIME="${1:-30}"
if [ $# -ge 1 ]; then shift; fi

TARGET_DIR="${CARGO_TARGET_DIR:-$HOME/.tmp/target-resource-tf-fuzz-pczt}"
TMP_DIR="${TMPDIR:-$HOME/.tmp/scratch-pczt}"
for d in "$TARGET_DIR" "$TMP_DIR"; do
  case "$d" in
    /tmp|/tmp/*|/dev/shm|/dev/shm/*)
      echo "ERROR (tool-6): refusing RAM-backed directory '$d'" >&2
      exit 64
      ;;
  esac
  mkdir -p "$d"
  FS_TYPE="$(df -T "$d" | awk 'NR==2 {print $2}')"
  if [ "$FS_TYPE" = "tmpfs" ] || [ "$FS_TYPE" = "ramfs" ]; then
    echo "ERROR (tool-6): refusing $FS_TYPE filesystem at '$d'" >&2
    exit 64
  fi
done

export CARGO_TARGET_DIR="$TARGET_DIR"
export TMPDIR="$TMP_DIR"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-6}"
export CARGO_NET_OFFLINE="${CARGO_NET_OFFLINE:-true}"
export CXXFLAGS="${CXXFLAGS:--include cstdint}"
export ASAN_OPTIONS="${ASAN_OPTIONS:-detect_odr_violation=0}"

WORK_CORPUS="$TMP_DIR/work-corpus-pczt"
SEED_CORPUS="${SEED_CORPUS:-$SCRIPT_DIR/../../results/pq-fuzz-20261206-run1/corpora/pczt_hostile_host_signer}"
ARTIFACT_DIR="${ARTIFACT_DIR:-$HOME/.tmp/pq-fuzz-artifacts/pczt_hostile_host_signer}"
mkdir -p "$WORK_CORPUS" "$ARTIFACT_DIR"

cd "$SCRIPT_DIR"
flock "$HOME/.tmp/resource-cargo.1.lock" timeout 1800 \
  cargo +nightly-2026-07-15 fuzz build --fuzz-dir . pczt_hostile_host_signer

BIN="$CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release/pczt_hostile_host_signer"
exec timeout 1800 "$BIN" "$WORK_CORPUS" "$SEED_CORPUS" \
  -max_total_time="$MAX_TIME" -rss_limit_mb=4096 -print_final_stats=1 \
  -artifact_prefix="$ARTIFACT_DIR/" "$@"
