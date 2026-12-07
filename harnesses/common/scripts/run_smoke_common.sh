#!/usr/bin/env bash
# Runs specified Common fuzz targets (or all 10 targets 8-17 by default) under
# real `cargo +nightly fuzz`, logging full libFuzzer output to `../logs/<target>.log`.
# Never swallows exit codes (tool-9). Must be invoked via `scripts/run_target.sh`
# (which enforces disk-backed CARGO_TARGET_DIR per tool-6, flock slot, and capped 28G).
set -euo pipefail

run_one() {
  local target="$1"
  local secs="$2"
  local max_len="$3"
  local log_file="${4:-../logs/${target}.log}"
  mkdir -p "../artifacts/${target}" "../logs"
  echo "=== Running ${target} (${secs}s, max_len=${max_len}) -> ${log_file} ==="
  cargo +nightly fuzz run --fuzz-dir fuzz "${target}" "../corpora/${target}" -- \
    "-artifact_prefix=../artifacts/${target}/" \
    "-max_total_time=${secs}" \
    "-max_len=${max_len}" \
    -print_final_stats=1 \
    > "${log_file}" 2>&1
  echo "=== Finished ${target} (exit 0) ==="
}

if [ $# -eq 0 ]; then
  set -- \
    pq_script_eval pq_vs_legacy pq_model pq_spending_input_scan pq_context_framing \
    v7_tx_roundtrip v7_pq_sighash_diff unified_address_pq ufvk_uivk_decode pczt_pq_roles
fi

for t in "$@"; do
  case "$t" in
    pq_script_eval)         run_one "$t" 30 16384 ;;
    pq_vs_legacy)           run_one "$t" 20 4096 ;;
    pq_model)               run_one "$t" 30 16384 ;;
    pq_spending_input_scan) run_one "$t" 10 16384 ;;
    pq_context_framing)     run_one "$t" 10 1024 ;;
    v7_tx_roundtrip)        run_one "$t" 20 16384 ;;
    v7_pq_sighash_diff)     run_one "$t" 20 16384 ;;
    unified_address_pq)     run_one "$t" 20 4096 ;;
    ufvk_uivk_decode)       run_one "$t" 15 4096 ;;
    pczt_pq_roles)          run_one "$t" 20 4096 ;;
    *)
      echo "Unknown target: $t" >&2
      exit 64
      ;;
  esac
done
