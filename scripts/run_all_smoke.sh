#!/usr/bin/env bash
# Unified portable local smoke runner for all 38 active Rust libFuzzer targets
# (+ 2 optional deferred Go targets for lightwalletd).
#
# Enforces docs/plans/tooling-ci.md rules:
# - tool-5: runs real `cargo +nightly fuzz` (libFuzzer) and native `go test -fuzz`
# - tool-6: refuses /tmp, /dev/shm, tmpfs, and ramfs for CARGO_TARGET_DIR, TMPDIR,
#           and GOTMPDIR (exits 64 BEFORE any build or run)
# - tool-7: relative paths only (no hardcoded machine paths)
# - tool-9: strict `set -euo pipefail`; never swallows exit codes
#
# Usage:
#   ./scripts/run_all_smoke.sh [options] [target ...]
#
# Options:
#   --mode=strict       Default. Runs real spec invariants directly; exits non-zero if
#                       any target exposes a product defect on the pinned checkouts.
#   --mode=companion    Enables known-bug deferral (`FUZZ_DEFER_KNOWN_BUGS=1`) for
#                       documented companion targets so all 38 active targets complete
#                       deep smoke coverage.
#   --replay            Replays each target's saved corpus with `-runs=0` (Rust) or
#                       runs deterministic reachability/strict tests (Go) without fuzzing.
#   --include-deferred  Include deferred Go targets #23-#24 (FuzzPqAddressParse, FuzzV7TxParse).
#   --time=SECS         Override per-target smoke duration (default: plan durations).
#   --fail-fast         Stop immediately on the first non-zero target exit code.
#   --list              Print all targets with default durations and exit 0.
#   -h, --help          Show this help text.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
HARNESSES_DIR="${REPO_ROOT}/harnesses"

ACTIVE_RUST_TARGETS=(
  verify_raw
  verify_structured
  regrind_verify
  sign_roundtrip
  signer_rules
  primitives_diff
  apdu_state_machine
  pq_script_eval
  pq_vs_legacy
  pq_model
  pq_spending_input_scan
  pq_context_framing
  v7_tx_roundtrip
  v7_pq_sighash_diff
  unified_address_pq
  ufvk_uivk_decode
  pczt_pq_roles
  pq_tx_diff
  pq_consensus_check
  pq_index_reorg
  pool_and_deriv
  pq_sqlite_state
  k2_w1_candidate_diff
  w1_fault_injection
  canonical_and_common_faults
  firmware_release_barrier
  signing_budget_owner
  offline_grants_and_traces
  attack_oracle_controls
  pczt_hostile_host_signer
  blake2_w1_checked_and_erase
  pq_adversarial_server
  wallet_budget_real
  uivk_context_and_device_host
  bonsai_otk_grafting_and_canon
  device_host_byte_exposure
  premerge_nu8_consensus_diff
  premerge_pq_script_pairs_r2
)

DEFERRED_GO_TARGETS=(
  FuzzPqAddressParse
  FuzzV7TxParse
)

default_time_for() {
  case "$1" in
    verify_raw)                    echo 20 ;;
    verify_structured)             echo 25 ;;
    regrind_verify)                echo 20 ;;
    sign_roundtrip)                echo 15 ;;
    signer_rules)                  echo 30 ;;
    primitives_diff)               echo 20 ;;
    apdu_state_machine)            echo 20 ;;
    pq_script_eval)                echo 30 ;;
    pq_vs_legacy)                  echo 20 ;;
    pq_model)                      echo 30 ;;
    pq_spending_input_scan)        echo 10 ;;
    pq_context_framing)            echo 10 ;;
    v7_tx_roundtrip)               echo 20 ;;
    v7_pq_sighash_diff)            echo 20 ;;
    unified_address_pq)            echo 20 ;;
    ufvk_uivk_decode)              echo 15 ;;
    pczt_pq_roles)                 echo 20 ;;
    pq_tx_diff)                    echo 20 ;;
    pq_consensus_check)            echo 30 ;;
    pq_index_reorg)                echo 45 ;;
    pool_and_deriv)                echo 20 ;;
    pq_sqlite_state)               echo 45 ;;
    k2_w1_candidate_diff)          echo 20 ;;
    w1_fault_injection)            echo 20 ;;
    canonical_and_common_faults)   echo 20 ;;
    firmware_release_barrier)      echo 20 ;;
    signing_budget_owner)          echo 20 ;;
    offline_grants_and_traces)     echo 20 ;;
    attack_oracle_controls)        echo 15 ;;
    pczt_hostile_host_signer)      echo 30 ;;
    blake2_w1_checked_and_erase)   echo 25 ;;
    pq_adversarial_server)         echo 30 ;;
    wallet_budget_real)            echo 30 ;;
    uivk_context_and_device_host)  echo 30 ;;
    bonsai_otk_grafting_and_canon) echo 25 ;;
    device_host_byte_exposure)     echo 25 ;;
    premerge_nu8_consensus_diff)   echo 25 ;;
    premerge_pq_script_pairs_r2)   echo 25 ;;
    FuzzPqAddressParse)            echo 20 ;;
    FuzzV7TxParse)                 echo 20 ;;
    *) echo "Unknown target: $1" >&2; exit 64 ;;
  esac
}

# tool-6: refuse RAM-backed directories BEFORE creating or building anything.
check_disk_dir() {
  local var_name="$1"
  local path="$2"
  case "$path" in
    ""|/tmp|/tmp/*|/dev/shm|/dev/shm/*|/run|/run/*)
      echo "run_all_smoke.sh: refused RAM-backed ${var_name}='${path}' (tool-6)" >&2
      exit 64
      ;;
  esac
  local probe="$path"
  while [ ! -e "$probe" ] && [ "$probe" != "/" ]; do
    probe="$(dirname -- "$probe")"
  done
  local fstype=""
  if command -v stat >/dev/null 2>&1; then
    if ! fstype="$(stat -f -c %T "$probe" 2>/dev/null)"; then
      fstype=""
    fi
  fi
  if [ -z "$fstype" ] && command -v df >/dev/null 2>&1; then
    fstype="$(df -PT "$probe" | awk 'NR==2 {print $2}')"
  fi
  case "$fstype" in
    tmpfs|ramfs)
      echo "run_all_smoke.sh: refused ${fstype} filesystem for ${var_name}='${path}' (ancestor '${probe}', tool-6)" >&2
      exit 64
      ;;
  esac
}

MODE="strict"
REPLAY=0
INCLUDE_DEFERRED=0
TIME_OVERRIDE=""
FAIL_FAST=0
LIST_ONLY=0
SELECTED=()

for arg in "$@"; do
  case "$arg" in
    --mode=strict)      MODE="strict" ;;
    --mode=companion)   MODE="companion" ;;
    --replay)           REPLAY=1 ;;
    --include-deferred) INCLUDE_DEFERRED=1 ;;
    --time=*)
      TIME_OVERRIDE="${arg#--time=}"
      if ! [[ "$TIME_OVERRIDE" =~ ^[0-9]+$ ]] || [ "$TIME_OVERRIDE" -lt 1 ]; then
        echo "run_all_smoke.sh: invalid --time value: $TIME_OVERRIDE" >&2
        exit 64
      fi
      ;;
    --fail-fast) FAIL_FAST=1 ;;
    --list)      LIST_ONLY=1 ;;
    -h|--help)
      sed -n '2,28p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    -*)
      echo "run_all_smoke.sh: unknown option: $arg" >&2
      exit 64
      ;;
    *)
      SELECTED+=("$arg")
      ;;
  esac
done

# Validate tool-6 paths immediately on every invocation (even before --list or builds)
if [ -n "${CARGO_TARGET_DIR:-}" ]; then
  check_disk_dir "CARGO_TARGET_DIR" "$CARGO_TARGET_DIR"
fi
if [ -n "${TMPDIR:-}" ]; then
  check_disk_dir "TMPDIR" "$TMPDIR"
fi
if [ -n "${GOTMPDIR:-}" ]; then
  check_disk_dir "GOTMPDIR" "$GOTMPDIR"
fi

if [ "$LIST_ONLY" -eq 1 ]; then
  idx=1
  for t in "${ACTIVE_RUST_TARGETS[@]}"; do
    printf "%2d. %-30s (default %2ds, active Rust)\n" "$idx" "$t" "$(default_time_for "$t")"
    idx=$((idx + 1))
  done
  if [ "$INCLUDE_DEFERRED" -eq 1 ]; then
    for t in "${DEFERRED_GO_TARGETS[@]}"; do
      printf "%2d. %-30s (default %2ds, deferred Go)\n" "$idx" "$t" "$(default_time_for "$t")"
      idx=$((idx + 1))
    done
  fi
  exit 0
fi

if [ "${#SELECTED[@]}" -eq 0 ]; then
  SELECTED=("${ACTIVE_RUST_TARGETS[@]}")
  if [ "$INCLUDE_DEFERRED" -eq 1 ]; then
    SELECTED+=("${DEFERRED_GO_TARGETS[@]}")
  fi
else
  for t in "${SELECTED[@]}"; do
    default_time_for "$t" >/dev/null
  done
fi

# Verify pinned repos exist under ./vendor-pins (or remind user)
if [ ! -d "${REPO_ROOT}/vendor-pins" ] || [ -z "$(ls -A "${REPO_ROOT}/vendor-pins" 2>/dev/null || true)" ]; then
  echo "WARNING: ${REPO_ROOT}/vendor-pins is missing or empty." >&2
  echo "  Run 'python3 scripts/fetch_pinned_repos.py' (or '--symlink-from <workspace>') first." >&2
fi

DISK_TMP="${TMPDIR:-$HOME/.tmp}"
GO_DISK_TMP="${GOTMPDIR:-$HOME/.tmp/go-tmp-pq-fuzz}"
SMOKE_OUT="${PQ_FUZZ_SMOKE_OUT:-$HOME/.tmp/pq-fuzz-smoke}"
TARGET_DIR_DEFAULT="${CARGO_TARGET_DIR:-$HOME/.tmp/target-pq-fuzz}"

check_disk_dir "TMPDIR" "$DISK_TMP"
check_disk_dir "GOTMPDIR" "$GO_DISK_TMP"
check_disk_dir "PQ_FUZZ_SMOKE_OUT" "$SMOKE_OUT"
check_disk_dir "CARGO_TARGET_DIR" "$TARGET_DIR_DEFAULT"

mkdir -p "$DISK_TMP" "$GO_DISK_TMP" "$TARGET_DIR_DEFAULT" "$SMOKE_OUT/logs" "$SMOKE_OUT/artifacts" "$SMOKE_OUT/work-corpora"

export TMPDIR="$DISK_TMP"
export GOTMPDIR="$GO_DISK_TMP"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}"
export CARGO_INCREMENTAL="${CARGO_INCREMENTAL:-0}"
export CXXFLAGS="${CXXFLAGS:--include cstdint}"
RUST_NIGHTLY="${PQ_FUZZ_RUST_NIGHTLY:-nightly-2026-07-15}"

# Resolve seed corpus directory (prefer repo ./corpora/<t> if present, else archived evolved corpus)
seed_corpus_for() {
  local target="$1"
  if [ -d "${REPO_ROOT}/corpora/${target}" ]; then
    echo "${REPO_ROOT}/corpora/${target}"
  elif [ -d "${REPO_ROOT}/results/pq-fuzz-20261206-run1/corpora/${target}" ]; then
    echo "${REPO_ROOT}/results/pq-fuzz-20261206-run1/corpora/${target}"
  else
    mkdir -p "${SMOKE_OUT}/empty-seed/${target}"
    echo "${SMOKE_OUT}/empty-seed/${target}"
  fi
}

# Use `capped 28G timeout 2400` when available and systemd user bus is reachable; otherwise `timeout 2400`
USE_CAPPED=0
if command -v capped >/dev/null 2>&1 && { [ -n "${DBUS_SESSION_BUS_ADDRESS:-}" ] || [ -n "${XDG_RUNTIME_DIR:-}" ]; }; then
  USE_CAPPED=1
fi

run_bounded() {
  if [ "$USE_CAPPED" -eq 1 ]; then
    capped 28G timeout 2400 "$@"
  else
    timeout 2400 "$@"
  fi
}

run_rust_target() {
  local target="$1"
  local fuzz_dir="$2"
  local secs="$3"
  local max_len="$4"
  local companion_capable="$5"

  local seed_corpus
  seed_corpus="$(seed_corpus_for "$target")"
  local work_corpus="${SMOKE_OUT}/work-corpora/${target}"
  local art_dir="${SMOKE_OUT}/artifacts/${target}"
  mkdir -p "$work_corpus" "$art_dir"

  local env_args=("CARGO_TARGET_DIR=${TARGET_DIR_DEFAULT}")
  local fuzz_extra=()

  if [ "$companion_capable" = "1" ]; then
    if [ "$MODE" = "companion" ]; then
      env_args+=("FUZZ_DEFER_KNOWN_BUGS=1")
    else
      env_args+=("-u" "FUZZ_DEFER_KNOWN_BUGS")
    fi
  fi

  if [ "$target" = "pq_index_reorg" ]; then
    # zakura-rocksdb C FFI leaks 1B/call under LSan
    env_args+=("ASAN_OPTIONS=${ASAN_OPTIONS:+$ASAN_OPTIONS:}detect_leaks=0")
    fuzz_extra+=("-detect_leaks=0")
  fi

  local corpora_args=()
  if [ "$REPLAY" -eq 1 ]; then
    corpora_args=("$seed_corpus")
    fuzz_extra+=("-runs=0" "-rss_limit_mb=4096")
  else
    corpora_args=("$work_corpus" "$seed_corpus")
    fuzz_extra+=(
      "-max_total_time=$secs"
      "-max_len=$max_len"
      "-rss_limit_mb=4096"
      "-print_final_stats=1"
      "-artifact_prefix=$art_dir/"
    )
  fi

  (
    cd "${HARNESSES_DIR}/${fuzz_dir}"
    run_bounded env "${env_args[@]}" cargo "+${RUST_NIGHTLY}" fuzz run \
      --fuzz-dir . \
      --target-dir "${TARGET_DIR_DEFAULT}" \
      "$target" "${corpora_args[@]}" -- "${fuzz_extra[@]}"
  )
}

run_go_target() {
  local target="$1"
  local secs="$2"
  local cache_dir="${SMOKE_OUT}/go-fuzz-cache/${target}"
  mkdir -p "$cache_dir"

  (
    cd "${HARNESSES_DIR}/lightwalletd"
    if [ "$REPLAY" -eq 0 ]; then
      run_bounded go test -v -run='^$' -fuzz="^${target}\$" \
        -fuzztime="${secs}s" -test.fuzzcachedir="$cache_dir" .
    fi
    case "$target" in
      FuzzPqAddressParse)
        run_bounded go test -v -run '^TestPqAddressReachabilityAndSelfVectors$' .
        if [ "$MODE" = "strict" ]; then
          run_bounded go test -v -run '^TestPqAddressRustCommon74Differential$' .
        fi
        ;;
      FuzzV7TxParse)
        run_bounded go test -v -run '^TestV7TxReachabilityAndCodexCompat$' .
        if [ "$MODE" = "strict" ]; then
          run_bounded go test -v -run '^TestV7TxCodexSingleKeySpendStrict$' .
        fi
        ;;
    esac
  )
}

dispatch_target() {
  local target="$1"
  local secs="${TIME_OVERRIDE:-$(default_time_for "$target")}"
  case "$target" in
    verify_raw)                    run_rust_target "$target" "bonsai/fuzz"                        "$secs" 16384 0 ;;
    verify_structured)             run_rust_target "$target" "bonsai/fuzz"                        "$secs" 4096  0 ;;
    regrind_verify)                run_rust_target "$target" "bonsai/fuzz"                        "$secs" 8192  0 ;;
    sign_roundtrip)                run_rust_target "$target" "bonsai/fuzz"                        "$secs" 4200  0 ;;
    signer_rules)                  run_rust_target "$target" "bonsai/fuzz"                        "$secs" 2200  0 ;;
    primitives_diff)               run_rust_target "$target" "bonsai/fuzz"                        "$secs" 4096  0 ;;
    apdu_state_machine)            run_rust_target "$target" "ledger/fuzz"                        "$secs" 512   1 ;;
    pq_script_eval)                run_rust_target "$target" "common/fuzz"                        "$secs" 16384 0 ;;
    pq_vs_legacy)                  run_rust_target "$target" "common/fuzz"                        "$secs" 4096  0 ;;
    pq_model)                      run_rust_target "$target" "common/fuzz"                        "$secs" 16384 0 ;;
    pq_spending_input_scan)        run_rust_target "$target" "common/fuzz"                        "$secs" 16384 0 ;;
    pq_context_framing)            run_rust_target "$target" "common/fuzz"                        "$secs" 1024  0 ;;
    v7_tx_roundtrip)               run_rust_target "$target" "common/fuzz"                        "$secs" 16384 0 ;;
    v7_pq_sighash_diff)            run_rust_target "$target" "common/fuzz"                        "$secs" 16384 0 ;;
    unified_address_pq)            run_rust_target "$target" "common/fuzz"                        "$secs" 4096  1 ;;
    ufvk_uivk_decode)              run_rust_target "$target" "common/fuzz"                        "$secs" 4096  1 ;;
    pczt_pq_roles)                 run_rust_target "$target" "common/fuzz"                        "$secs" 4096  1 ;;
    pq_tx_diff)                    run_rust_target "$target" "zakura"                             "$secs" 16384 0 ;;
    pq_consensus_check)            run_rust_target "$target" "zakura"                             "$secs" 4096  0 ;;
    pq_index_reorg)                run_rust_target "$target" "zakura"                             "$secs" 4096  0 ;;
    pool_and_deriv)                run_rust_target "$target" "wallet"                             "$secs" 4096  1 ;;
    pq_sqlite_state)               run_rust_target "$target" "wallet"                             "$secs" 4096  1 ;;
    signing_budget_owner)          run_rust_target "$target" "wallet"                             "$secs" 4096  1 ;;
    offline_grants_and_traces)     run_rust_target "$target" "wallet"                             "$secs" 4096  0 ;;
    k2_w1_candidate_diff)          run_rust_target "$target" "k2-w1/fuzz"                         "$secs" 4096  1 ;;
    w1_fault_injection)            run_rust_target "$target" "k2-w1/fuzz"                         "$secs" 4096  0 ;;
    canonical_and_common_faults)   run_rust_target "$target" "k2-w1/fuzz"                         "$secs" 4096  1 ;;
    firmware_release_barrier)      run_rust_target "$target" "k2-w1/fuzz"                         "$secs" 4096  1 ;;
    attack_oracle_controls)        run_rust_target "$target" "k2-w1/fuzz"                         "$secs" 4096  0 ;;
    blake2_w1_checked_and_erase)   run_rust_target "$target" "k2-w1/fuzz"                         "$secs" 4096  1 ;;
    bonsai_otk_grafting_and_canon) run_rust_target "$target" "k2-w1/fuzz"                         "$secs" 4096  1 ;;
    pczt_hostile_host_signer)      run_rust_target "$target" "zips45-pczt"                        "$secs" 4096  1 ;;
    pq_adversarial_server)         run_rust_target "$target" "zips45-settle"                      "$secs" 4096  1 ;;
    wallet_budget_real)            run_rust_target "$target" "zips45-budget"                      "$secs" 4096  1 ;;
    uivk_context_and_device_host)  run_rust_target "$target" "zips45-edge"                        "$secs" 4096  1 ;;
    device_host_byte_exposure)     run_rust_target "$target" "zips45-edge"                        "$secs" 4096  1 ;;
    premerge_nu8_consensus_diff)   run_rust_target "$target" "premerge-consensus/s4b"             "$secs" 8192  0 ;;
    premerge_pq_script_pairs_r2)   run_rust_target "$target" "premerge-consensus/script-pairs-r2" "$secs" 8192  1 ;;
    FuzzPqAddressParse)            run_go_target   "$target" "$secs" ;;
    FuzzV7TxParse)                 run_go_target   "$target" "$secs" ;;
    *)
      echo "Unknown target: $target" >&2
      exit 64
      ;;
  esac
}

echo "run_all_smoke.sh: mode=${MODE} replay=${REPLAY} targets=${#SELECTED[@]} toolchain=+${RUST_NIGHTLY} capped=${USE_CAPPED}"

PASSED=()
FAILED=()

for target in "${SELECTED[@]}"; do
  echo "================================================================"
  echo "[run_all_smoke] START ${target} (mode=${MODE}, replay=${REPLAY})"
  echo "================================================================"
  rc=0
  if dispatch_target "$target"; then
    rc=0
  else
    rc=$?
  fi
  if [ "$rc" -eq 0 ]; then
    echo "[run_all_smoke] PASS  ${target} (exit=0)"
    PASSED+=("$target")
  else
    echo "[run_all_smoke] FAIL  ${target} (exit=${rc})" >&2
    FAILED+=("${target}(exit=${rc})")
    if [ "$FAIL_FAST" -eq 1 ]; then
      exit "$rc"
    fi
  fi
done

echo "================================================================"
echo "[run_all_smoke] SUMMARY: passed=${#PASSED[@]} failed=${#FAILED[@]} total=${#SELECTED[@]}"
if [ "${#FAILED[@]}" -gt 0 ]; then
  echo "[run_all_smoke] FAILED TARGETS: ${FAILED[*]}" >&2
  exit 1
fi
exit 0
