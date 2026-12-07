#!/usr/bin/env bash
# Tool-6 / tool-7 / tool-9 compliant runner for local-fuzz/lightwalletd Go targets (23-24).
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
TARGET="${1:-}"
if [ -z "$TARGET" ]; then
  echo "usage: $0 <FuzzPqAddressParse|FuzzV7TxParse> [fuzztime e.g. 20s]" >&2
  exit 64
fi
FUZZTIME="${2:-20s}"

GO_TMP="${GOTMPDIR:-$HOME/.tmp/go-tmp-fuzz-edge}"
case "$GO_TMP" in
  /tmp|/tmp/*|/dev/shm|/dev/shm/*)
    echo "ERROR (tool-6): refusing RAM-backed GOTMPDIR='$GO_TMP'" >&2
    exit 64
    ;;
esac
mkdir -p "$GO_TMP" "$HOME/.tmp/go-fuzz-cache-edge/$TARGET"
FS_TYPE="$(df -T "$GO_TMP" | awk 'NR==2 {print $2}')"
if [ "$FS_TYPE" = "tmpfs" ] || [ "$FS_TYPE" = "ramfs" ]; then
  echo "ERROR (tool-6): refusing $FS_TYPE filesystem at GOTMPDIR='$GO_TMP'" >&2
  exit 64
fi

export GOTMPDIR="$GO_TMP"
cd "$SCRIPT_DIR"
exec go test -v -run='^$' -fuzz="^${TARGET}\$" -fuzztime="$FUZZTIME" \
  -test.fuzzcachedir="$HOME/.tmp/go-fuzz-cache-edge/$TARGET" .
