#!/usr/bin/env bash
# Acquire one of the 3 machine-wide resource-cargo lock slots and run a command
# under `capped 28G timeout 2400` with CARGO_TARGET_DIR strictly on disk (tool-6).
set -euo pipefail

export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$HOME/.tmp/target-resource-tf-fuzz-bonsai}"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-16}"
export CARGO_INCREMENTAL="${CARGO_INCREMENTAL:-0}"
export CARGO_NET_OFFLINE="${CARGO_NET_OFFLINE:-true}"

# Refuse /tmp or any tmpfs target directory (tool-6).
case "$CARGO_TARGET_DIR" in
  /tmp|/tmp/*)
    echo "run_locked.sh: refused CARGO_TARGET_DIR under /tmp: $CARGO_TARGET_DIR" >&2
    exit 64
    ;;
esac
mkdir -p "$CARGO_TARGET_DIR"
fs_type="$(stat -f -c %T "$CARGO_TARGET_DIR")"
if [ "$fs_type" = "tmpfs" ]; then
  echo "run_locked.sh: refused tmpfs CARGO_TARGET_DIR: $CARGO_TARGET_DIR" >&2
  exit 64
fi

mkdir -p "$HOME/.tmp"
lock=""
while [ -z "$lock" ]; do
  for i in 0 1 2; do
    exec {fd}>"$HOME/.tmp/resource-cargo.$i.lock"
    if flock -n "$fd"; then
      lock="$i"
      break
    fi
    exec {fd}>&-
  done
  [ -z "$lock" ] && sleep 2
done

exec capped 28G timeout 2400 "$@"
