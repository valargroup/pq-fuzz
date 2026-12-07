#!/usr/bin/env bash
# Tool-6 / tool-7 / tool-9 compliant runner for local-fuzz/zakura targets (18-20).
# Refuses /tmp and tmpfs target directories; acquires a cargo lock slot; never swallows exit codes.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
TARGET="${1:-}"
if [ -z "$TARGET" ]; then
  echo "usage: $0 <pq_tx_diff|pq_consensus_check|pq_index_reorg> [max_total_time_secs] [extra libFuzzer args...]" >&2
  exit 64
fi
shift
MAX_TIME="${1:-20}"
if [ $# -ge 1 ]; then shift; fi

TARGET_DIR="${CARGO_TARGET_DIR:-$HOME/.tmp/target-resource-tf-fuzz-edge}"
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
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}"
export CXXFLAGS="${CXXFLAGS:--include cstdint}"
export TMPDIR="${TMPDIR:-$HOME/.tmp}"
case "$TMPDIR" in
  /tmp|/tmp/*|/dev/shm|/dev/shm/*)
    echo "ERROR (tool-6): refusing RAM-backed TMPDIR='$TMPDIR'" >&2
    exit 64
    ;;
esac

WORK_CORPUS="$HOME/.tmp/fuzz-work-edge/$TARGET"
SEED_CORPUS="${SEED_CORPUS:-$SCRIPT_DIR/../../results/pq-fuzz-20261206-run1/corpora/$TARGET}"
ARTIFACT_DIR="${ARTIFACT_DIR:-$HOME/.tmp/pq-fuzz-artifacts/$TARGET}"
mkdir -p "$WORK_CORPUS" "$ARTIFACT_DIR"

LOCK_FILE=""
for s in 0 1 2; do
  if exec 9>"$HOME/.tmp/resource-cargo.$s.lock" && flock -n 9; then
    LOCK_FILE="$HOME/.tmp/resource-cargo.$s.lock"
    break
  fi
done
if [ -z "$LOCK_FILE" ]; then
  exec 9>"$HOME/.tmp/resource-cargo.0.lock"
  flock 9
  LOCK_FILE="$HOME/.tmp/resource-cargo.0.lock"
fi

EXTRA_FUZZ_ARGS=()
if [ "$TARGET" = "pq_index_reorg" ]; then
  # zakura-rocksdb-0.24.4/src/ffi_util.rs:80 (rocksdb_list_column_families) leaks 1B/call in C FFI
  # under ASan/LSan; disable leak detection for pq_index_reorg so at-exit LSan does not mask fuzz results.
  export ASAN_OPTIONS="${ASAN_OPTIONS:+$ASAN_OPTIONS:}detect_leaks=0"
  EXTRA_FUZZ_ARGS+=(-detect_leaks=0)
fi

cd "$SCRIPT_DIR"
exec timeout 2400 cargo +nightly fuzz run --fuzz-dir . --codegen-units 16 "$TARGET" \
  "$WORK_CORPUS" "$SEED_CORPUS" -- \
  "${EXTRA_FUZZ_ARGS[@]}" \
  -max_total_time="$MAX_TIME" -rss_limit_mb=4096 -print_final_stats=1 \
  -artifact_prefix="$ARTIFACT_DIR/" "$@"
