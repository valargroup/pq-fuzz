#!/usr/bin/env bash
# Runs cargo +nightly fuzz (build or run) for Common local fuzz targets 8-17 under:
# - disk-backed CARGO_TARGET_DIR ($HOME/.tmp/target-resource-tf-fuzz-common), refusing /tmp or tmpfs (tool-6)
# - one of the 3 machine-wide lock slots ($HOME/.tmp/resource-cargo.{0,1,2}.lock) via flock
# - memory & wall-clock cap (capped 28G timeout 2400)
# - strict exit-code propagation (tool-9: never swallows exit codes)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMMON_FUZZ_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$HOME/.tmp/target-resource-tf-fuzz-common}"

# Enforce tool-6: refuse /tmp or any tmpfs target directory.
case "$CARGO_TARGET_DIR" in
  /tmp|/tmp/*|/dev/shm|/dev/shm/*)
    echo "run_target.sh: refused: CARGO_TARGET_DIR ($CARGO_TARGET_DIR) must not be under /tmp or /dev/shm" >&2
    exit 64
    ;;
esac
mkdir -p "$CARGO_TARGET_DIR"
fstype="$(df -PT "$CARGO_TARGET_DIR" | awk 'NR==2 {print $2}')"
if [ "$fstype" = "tmpfs" ]; then
  echo "run_target.sh: refused: CARGO_TARGET_DIR ($CARGO_TARGET_DIR) is on tmpfs" >&2
  exit 64
fi

export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-12}"

# Acquire one of the 3 machine-wide cargo lock slots.
mkdir -p "$HOME/.tmp"
lock=""
while [ -z "$lock" ]; do
  for i in 0 1 2; do
    exec {fd}>"$HOME/.tmp/resource-cargo.$i.lock"
    if flock -n "$fd"; then
      lock=$i
      break
    fi
    exec {fd}>&-
  done
  [ -z "$lock" ] && sleep 2
done

cd "$COMMON_FUZZ_ROOT"
exec capped 28G timeout 2400 "$@"
