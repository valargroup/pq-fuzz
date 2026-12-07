#!/usr/bin/env bash
# Captures and minimizes strict default-mode crash artifacts for targets 15-17 on
# pinned Common 28a1c5ae5 (where known bugs common-2, common-3, common-5, common-7,
# and common-10 are still unfixed). Fails loudly if any expected defect fails to crash!
set -euo pipefail

unset FUZZ_DEFER_KNOWN_BUGS

capture_crash() {
  local target="$1"
  local label="$2"
  local input="$3"
  local expect_substr="$4"
  local art_dir="../artifacts/${target}"
  local out_art="${art_dir}/${label}"
  local out_log="${art_dir}/${label}.crash.log"
  mkdir -p "${art_dir}"
  cp "${input}" "${out_art}"
  set +e
  cargo +nightly fuzz run --fuzz-dir fuzz "${target}" "${out_art}" -- -runs=1 > "${out_log}" 2>&1
  local rc=$?
  set -e
  if [ "$rc" -eq 0 ]; then
    echo "UNEXPECTED: ${target} did NOT fail on ${label} (${input})" >&2
    exit 1
  fi
  if ! grep -Fq "${expect_substr}" "${out_log}"; then
    echo "UNEXPECTED: ${target}/${label} crashed with wrong message (expected '${expect_substr}')" >&2
    grep -A2 "panicked at" "${out_log}" >&2 || true
    exit 1
  fi
  echo "CAPTURED ${target}/${label} (exit=${rc}, bytes=$(wc -c < "${out_art}"), matched='${expect_substr}')"
}

minimize_binary_crash() {
  local target="$1"
  local label="$2"
  local input="$3"
  local expect_substr="$4"
  local art_dir="../artifacts/${target}"
  local tmp_art="${art_dir}/${label}.raw"
  local out_art="${art_dir}/${label}"
  local out_log="${art_dir}/${label}.crash.log"
  mkdir -p "${art_dir}"
  cp "${input}" "${tmp_art}"
  set +e
  cargo +nightly fuzz run --fuzz-dir fuzz "${target}" "${tmp_art}" -- \
    -minimize_crash=1 -max_total_time=3 -exact_artifact_path="${out_art}" \
    > "${out_log}.tmin" 2>&1
  set -e
  if [ ! -s "${out_art}" ]; then
    cp "${tmp_art}" "${out_art}"
  fi
  rm -f "${tmp_art}" "${out_log}.tmin"
  set +e
  cargo +nightly fuzz run --fuzz-dir fuzz "${target}" "${out_art}" -- -runs=1 > "${out_log}" 2>&1
  local rc=$?
  set -e
  if [ "$rc" -eq 0 ]; then
    echo "UNEXPECTED: minimized ${target}/${label} did NOT reproduce crash" >&2
    exit 1
  fi
  if ! grep -Fq "${expect_substr}" "${out_log}"; then
    echo "UNEXPECTED: minimized ${target}/${label} drifted to another crash; using exact unminimized reproducer" >&2
    cp "${input}" "${out_art}"
    set +e
    cargo +nightly fuzz run --fuzz-dir fuzz "${target}" "${out_art}" -- -runs=1 > "${out_log}" 2>&1
    rc=$?
    set -e
    if [ "$rc" -eq 0 ] || ! grep -Fq "${expect_substr}" "${out_log}"; then
      echo "FAILED: ${target}/${label} did not match '${expect_substr}'" >&2
      exit 1
    fi
  fi
  echo "MINIMIZED ${target}/${label} (exit=${rc}, bytes=$(wc -c < "${out_art}"), matched='${expect_substr}')"
}

# Target 15: unified_address_pq
capture_crash unified_address_pq repro_common10_uppercase.txt ../corpora/unified_address_pq/vec_05_main_pq_only_uppercase.txt "DEFECT common-10 (BIP 350 uppercase divergence)"
capture_crash unified_address_pq repro_common10_nonzero_padding.txt ../corpora/unified_address_pq/vec_66_main_nonzero_padding_bits.txt "DEFECT common-10 (BIP 350 non-zero padding divergence)"
minimize_binary_crash unified_address_pq repro_common7_unknown_0x03.bin ../corpora/unified_address_pq/struct_unknown_0x03_common7.bin "DEFECT common-7 (Unknown(0x03) companion spoofing)"

# Target 16: ufvk_uivk_decode
capture_crash ufvk_uivk_decode repro_common5_ufvk_0x04.txt ../corpora/ufvk_uivk_decode/tsv_ufvk_10_forbidden-item.txt "DEFECT common-5 (UFVK 0x04 forbidden)"
capture_crash ufvk_uivk_decode repro_common5_uivk_invalid_len0.txt ../corpora/ufvk_uivk_decode/tsv_uivk_00_orchard-length-0.txt "DEFECT common-5 (UIVK 0x04 33*N rule)"
capture_crash ufvk_uivk_decode repro_common5_uivk_sapling_companion.txt ../corpora/ufvk_uivk_decode/tsv_uivk_09_sapling-companion.txt "DEFECT common-5 (UIVK 0x04 companion rule)"
printf '\x00\x02\x00\x03\x00' > ../artifacts/ufvk_uivk_decode/seed_r0.tmp
capture_crash ufvk_uivk_decode repro_common5_uivk_r0_0x04.bin ../artifacts/ufvk_uivk_decode/seed_r0.tmp "DEFECT common-5 (UIVK 0x04 in R0)"
rm -f ../artifacts/ufvk_uivk_decode/seed_r0.tmp

# Target 17: pczt_pq_roles
capture_crash pczt_pq_roles repro_common2_unchecked_scriptsig.bin ../corpora/pczt_pq_roles/probe_common2_garbage_scriptsig.bin "DEFECT common-2 (unchecked finalized script_sig)"
minimize_binary_crash pczt_pq_roles repro_common3_duplicate_prevout.bin ../corpora/pczt_pq_roles/probe_common3_dup_prevout.bin "DEFECT common-3 (duplicate outpoint in PCZT)"
