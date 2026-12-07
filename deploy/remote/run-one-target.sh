#!/usr/bin/env bash
set -euo pipefail

TARGET="${1:?usage: run-one-target.sh <target>}"
STATE_ROOT="${STATE_ROOT:-/var/lib/pq-fuzz}"
ENV_FILE="${STATE_ROOT}/env/${TARGET}.env"

if [[ ! -f "${ENV_FILE}" ]]; then
  echo "ERROR: missing env file ${ENV_FILE}" >&2
  exit 64
fi

# shellcheck disable=SC1090
source "${ENV_FILE}"

: "${BIN_PATH:?BIN_PATH must be set in ${ENV_FILE}}"
: "${CORPUS_DIR:?CORPUS_DIR must be set in ${ENV_FILE}}"
: "${ARTIFACT_DIR:?ARTIFACT_DIR must be set in ${ENV_FILE}}"

if [[ ! -x "${BIN_PATH}" ]]; then
  echo "ERROR: fuzz binary not executable: ${BIN_PATH}" >&2
  exit 66
fi

SCRATCH_DIR="${STATE_ROOT}/scratch/${TARGET}"
mkdir -p "${CORPUS_DIR}" "${ARTIFACT_DIR}" "${SCRATCH_DIR}"

# Enforce NVMe-backed TMPDIR (never /tmp or /dev/shm; tool-6)
export TMPDIR="${SCRATCH_DIR}"
export TEMP="${SCRATCH_DIR}"
export TMP="${SCRATCH_DIR}"

export RUST_BACKTRACE="${RUST_BACKTRACE:-1}"
if [[ -x /usr/bin/llvm-symbolizer ]]; then
  export ASAN_SYMBOLIZER_PATH="/usr/bin/llvm-symbolizer"
elif command -v llvm-symbolizer >/dev/null 2>&1; then
  export ASAN_SYMBOLIZER_PATH="$(command -v llvm-symbolizer)"
fi

DETECT_LEAKS="${DETECT_LEAKS:-1}"
BASE_ASAN="symbolize=1:abort_on_error=1:detect_leaks=${DETECT_LEAKS}"
if [[ -n "${ASAN_OPTIONS:-}" ]]; then
  export ASAN_OPTIONS="${BASE_ASAN}:${ASAN_OPTIONS}"
else
  export ASAN_OPTIONS="${BASE_ASAN}"
fi

FORK_WORKERS="${FORK_WORKERS:-1}"
RSS_LIMIT_MB="${RSS_LIMIT_MB:-2048}"
MAX_LEN="${MAX_LEN:-0}"
TIMEOUT_SECONDS="${TIMEOUT_SECONDS:-60}"
MAX_TOTAL_TIME="${MAX_TOTAL_TIME:-0}"
IGNORE_CRASHES="${IGNORE_CRASHES:-1}"
IGNORE_OOMS="${IGNORE_OOMS:-1}"
IGNORE_TIMEOUTS="${IGNORE_TIMEOUTS:-1}"

ARGS=(
  "${CORPUS_DIR}"
  "-artifact_prefix=${ARTIFACT_DIR}/"
  "-fork=${FORK_WORKERS}"
  "-ignore_crashes=${IGNORE_CRASHES}"
  "-ignore_ooms=${IGNORE_OOMS}"
  "-ignore_timeouts=${IGNORE_TIMEOUTS}"
  "-rss_limit_mb=${RSS_LIMIT_MB}"
  "-timeout=${TIMEOUT_SECONDS}"
  "-detect_leaks=${DETECT_LEAKS}"
  "-print_final_stats=1"
)

if [[ "${MAX_LEN}" != "0" ]]; then
  ARGS+=("-max_len=${MAX_LEN}")
fi
if [[ "${MAX_TOTAL_TIME}" != "0" ]]; then
  ARGS+=("-max_total_time=${MAX_TOTAL_TIME}")
fi
if [[ -n "${DICT_FILE:-}" && -f "${DICT_FILE}" ]]; then
  ARGS+=("-dict=${DICT_FILE}")
fi

echo "[$(date -u +%Y-%m-%dT%H:%M:%SZ)] launching ${TARGET} bin=${BIN_PATH} fork=${FORK_WORKERS} rss=${RSS_LIMIT_MB}MB leaks=${DETECT_LEAKS} soak_mode=${SOAK_MODE:-strict}"
exec "${BIN_PATH}" "${ARGS[@]}"
