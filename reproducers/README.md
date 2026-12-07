# Curated Minimized Crash Reproducers (`reproducers/`)

Every minimized reproducer collected across strict local verification and the 38-target DigitalOcean cloud campaign (`pq-fuzz-20261206-run1`), organized by component and mapped to finding IDs in [docs/findings/README.md](../docs/findings/README.md).

## Replaying Any Reproducer

First ensure pinned repositories are available under `./vendor-pins/` (see [scripts/fetch_pinned_repos.py](../scripts/fetch_pinned_repos.py)) and `CARGO_TARGET_DIR` / `TMPDIR` point to disk-backed directories (never `/tmp` or `tmpfs`):

```bash
export CARGO_TARGET_DIR="$HOME/.tmp/target-pq-fuzz"
export TMPDIR="$HOME/.tmp"
export CXXFLAGS="-include cstdint"

# Example: replay FF-FW-03 (CRITICAL hidden Ironwood drain in Keystone) in strict mode:
(cd harnesses/zips45-edge && \
  env -u FUZZ_DEFER_KNOWN_BUGS RUST_BACKTRACE=1 FUZZ_TRACE=1 \
  cargo +nightly-2026-07-15 fuzz run --fuzz-dir . device_host_byte_exposure \
  ../../reproducers/firmware/repro_01_ff_fw_03_keystone_hidden_ironwood.bin -- -runs=1)
```

For `pq_index_reorg`, add `ASAN_OPTIONS=detect_leaks=0` and `-- -runs=1 -detect_leaks=0` (RocksDB C FFI 1-byte LSan leak).

---

## Severity-Ranked `FF-*` Finding Index

| Finding ID | Sev | Repo / Pinned SHA | Fuzz Target | Reproducer Path |
|---|---|---|---|---|
| `FF-FW-03` | **CRITICAL** | `keystone3-firmware` (`5d275ae3`) | `#38` `device_host_byte_exposure` | [firmware/repro_01_ff_fw_03_keystone_hidden_ironwood.bin](firmware/repro_01_ff_fw_03_keystone_hidden_ironwood.bin) |
| `FF-LEDGER-PR28-01` | **HIGH** | `valargroup/bonsai#28` (`7902870e`) | `#38` `device_host_byte_exposure` | [firmware/repro_02_ff_ledger_pr28_01_session_enum_sk_leak.bin](firmware/repro_02_ff_ledger_pr28_01_session_enum_sk_leak.bin) |
| `FF-COMMON-01` | **HIGH** | `zakura-core/common` (`28a1c5ae5`) | `#13` `v7_tx_roundtrip` *(cloud)* | [common/repro_ff_common_01_v6_orchard_pre_nu63_branch.bin](common/repro_ff_common_01_v6_orchard_pre_nu63_branch.bin) |
| `FF-COMMON-02` | **HIGH** | `zakura-core/common#828` (`675518a5f`) | `#32` `pczt_hostile_host_signer` | [common/repro_defect_pczt2_tx3_unbalanced_fee_negative.bin](common/repro_defect_pczt2_tx3_unbalanced_fee_negative.bin) · [understated](common/repro_defect_pczt2_tx3_unbalanced_fee_understated.bin) |
| `FF-COMMON-05` | **HIGH** | `zakura-core/common#828` (`675518a5f`) | `#32` `pczt_hostile_host_signer` | [common/repro_defect4_partial_batch_inplace_leak.bin](common/repro_defect4_partial_batch_inplace_leak.bin) |
| `FF-COMMON-06` | **HIGH** | `zakura-core/common#828` (`675518a5f`) | `#32` `pczt_hostile_host_signer` | [common/repro_defect5_noncanonical_l0_sig_accepted.bin](common/repro_defect5_noncanonical_l0_sig_accepted.bin) |
| `FF-WL-01` | **HIGH** | `wallet-libraries#469` (`1fc8dcca`) | `#35` `wallet_budget_real` | [wallet/seed_10_bug_delete_account_reimport_wipe_and_hv_schema.bin](wallet/seed_10_bug_delete_account_reimport_wipe_and_hv_schema.bin) |
| `FF-WL-02` | **HIGH** | `wallet-libraries#470` (`9a360d7d`) | `#34` `pq_adversarial_server` | [wallet/bug1_settlement1_disconnected_tip_rewind.min](wallet/bug1_settlement1_disconnected_tip_rewind.min) |
| `FF-WL-03` | **HIGH** | `wallet-libraries#470` (`9a360d7d`) | `#34` `pq_adversarial_server` | [wallet/bug2_settlement2_sticky_settled_reorg.min](wallet/bug2_settlement2_sticky_settled_reorg.min) |
| `FF-WL-05` | **HIGH** | `wallet-libraries#470` (`9a360d7d`) | `#34` `pq_adversarial_server` *(cloud)* | [wallet/bug4_settlement1_stale_checkpoint_never_settles.bin](wallet/bug4_settlement1_stale_checkpoint_never_settles.bin) |
| `FF-FW-01` | **HIGH** | `keystone3-firmware` (`5d275ae3`) | `#36` & `#38` | [firmware/repro_08_ff_fw_01_keystone_bad_existing_sig.bin](firmware/repro_08_ff_fw_01_keystone_bad_existing_sig.bin) · [#36 badsig](firmware/repro_10_dev5_tx7_keystone_badsig.bin) · [#36 badfin](firmware/repro_11_dev5_tx7_keystone_badfin.bin) |
| `FF-BONSAI-01` | **FIXED (`7cc87e8`)** | `valargroup/bonsai` (`#23/#25/#47`) | `#33` & `#37` | [bonsai/repro_release6_missing_is_canonical_dual_search_8b](bonsai/repro_release6_missing_is_canonical_dual_search_8b) · [custody pass](bonsai/pass_bonsai47_custody_l2_dual_search_not_canonical_8b) |
| `FF-BONSAI-02` | **FIXED (`6747f4c`)** | `valargroup/bonsai` (`#23/#25`) | `#33` `blake2_w1_checked_and_erase` | [bonsai/repro_release3_randomizer_false_oob_panic_8b](bonsai/repro_release3_randomizer_false_oob_panic_8b) |
| `FF-BONSAI-03` | **FIXED on `0.3.0`/`0.4.0` / OPEN K2/W1** | K2/W1 candidates (`a4c011e`, `26b5ca4`, `b81cb1a`) | `#27` & `#33` | [bonsai/repro_release8_midsign_mode_flip_oob_panic_8b](bonsai/repro_release8_midsign_mode_flip_oob_panic_8b) · [custody->reg pass](bonsai/pass_custody_to_regular_midsign_flip_9b) |
| `FF-COMMON-03` | **MEDIUM** | `zakura-core/common#828` (`675518a5f`) | `#32` `pczt_hostile_host_signer` | [common/repro_defect_pczt1_tx2_builder_build.bin](common/repro_defect_pczt1_tx2_builder_build.bin) · [pczt](common/repro_defect_pczt1_tx2_builder_pczt.bin) |
| `FF-COMMON-04` | **MEDIUM** | `common#828` + `wl#465` | `#32` `pczt_hostile_host_signer` | [common/repro_defect_pczt3_tx9_inmem_key_origin.bin](common/repro_defect_pczt3_tx9_inmem_key_origin.bin) |
| `FF-COMMON-07` | **MEDIUM** | `zakura-core/common#848` (`f8e84376f`) | `#40` `premerge_pq_script_pairs_r2` | [common/repro_defect_common848_ufvk_opaque_known_typecode.bin](common/repro_defect_common848_ufvk_opaque_known_typecode.bin) |
| `FF-FW-02` | **MEDIUM** | `keystone3-firmware` (`5d275ae3`) | `#36` `uivk_context_and_device_host` | [firmware/repro_09_dev5_keystone_7816_overest.bin](firmware/repro_09_dev5_keystone_7816_overest.bin) |
| `FF-BONSAI-04` | **MEDIUM** | `valargroup/bonsai` (`7cc87e8`) | `#27`, `#33`, `#37` | [bonsai/repro_release9_unauth_top_tree_mutation_8b](bonsai/repro_release9_unauth_top_tree_mutation_8b) · [custody](bonsai/repro_ff_bonsai_04_custody_top_tree_unauth_8b) |
| `FF-WL-04` | **MEDIUM** | `wallet-libraries#463` (`46059325`) | `#36` `uivk_context_and_device_host` | [wallet/repro_03_key3_signer_seed_len.bin](wallet/repro_03_key3_signer_seed_len.bin) |
| `FF-LEDGER-PR28-02` | **MEDIUM** | `valargroup/bonsai#28` (`7902870e`) | `#38` `device_host_byte_exposure` | [firmware/repro_03_ff_ledger_pr28_02_over67_unwiped_piece.bin](firmware/repro_03_ff_ledger_pr28_02_over67_unwiped_piece.bin) |
| `FF-LEDGER-PR28-03` | **LOW-MED** | `valargroup/bonsai#28` (`7902870e`) | `#38` `device_host_byte_exposure` | [firmware/repro_04_ff_ledger_pr28_03_finish_residual_piece.bin](firmware/repro_04_ff_ledger_pr28_03_finish_residual_piece.bin) |
| `FF-LEDGER-PR28-04` | **LOW** | `valargroup/bonsai#28` (`7902870e`) | `#38` `device_host_byte_exposure` | [firmware/repro_06_ff_ledger_pr28_04_signer_drop_piece.bin](firmware/repro_06_ff_ledger_pr28_04_signer_drop_piece.bin) |
| `FF-COMMON-08` | **LOW** | `common` vs `zakura` (`8e37f7d735`) | `#18` `pq_tx_diff` *(cloud)* | [zakura/v7_coinbase_height_gt_i32max_boundary_100b.bin](zakura/v7_coinbase_height_gt_i32max_boundary_100b.bin) |
| `FF-BONSAI-05` | **LOW** | `valargroup/bonsai` (`7cc87e8`) | `#33` & `#37` *(cloud)* | [bonsai/repro_ff_bonsai_05_secret_tap_tail_drop_8b](bonsai/repro_ff_bonsai_05_secret_tap_tail_drop_8b) |

---

## Additional Baseline, Shipping-Gap & Regression Reproducers

- **Bonsai & K2/W1 (`bonsai/`):**
  - Coherent dual-pass shared faults (`release-10`, unaccepted exclusion): [repro_release10_coherent_dual_derived_fault_8b](bonsai/repro_release10_coherent_dual_derived_fault_8b), [repro_release10_coherent_dual_custody_fault_8b](bonsai/repro_release10_coherent_dual_custody_fault_8b)
  - Stage E K2/W1 strict crashes (`#25`, `#27`, `#28`): `crash-39c88fae...`, `crash-646dca25...`, `crash-a6f272d5...`, `crash-d6459ab2...`
- **Common Baseline (`common/`):**
  - `common-2` / `common-3` (`#17` `pczt_pq_roles`): `repro_common2_unchecked_scriptsig.bin` (+ `.crash.log`), `repro_common3_duplicate_prevout.bin` (+ `.crash.log`)
  - `common-5` (`#16` `ufvk_uivk_decode`): `repro_common5_ufvk_0x04.txt`, `repro_common5_uivk_invalid_len0.txt`, `repro_common5_uivk_r0_0x04.bin`, `repro_common5_uivk_sapling_companion.txt` (+ `.crash.log`)
  - `common-7` / `common-10` (`#15` `unified_address_pq`): `repro_common7_unknown_0x03.bin`, `repro_common10_nonzero_padding.txt`, `repro_common10_uppercase.txt` (+ `.crash.log`)
  - `#36` common gaps: `repro_04_uivk04_unimplemented.bin`, `repro_05_addr11_scheme_7f.bin`
- **Firmware / Device (`firmware/`):**
  - `PR28-HE-B2` single-pass `0x29 Fill` lower-cache tree-grafting: [repro_05_pr28_he_b2_lower_cache_tree_graft.bin](firmware/repro_05_pr28_he_b2_lower_cache_tree_graft.bin)
  - `release-12` / `device-3` early streaming before verify: [repro_07_pr28_early_stream_before_verify.bin](firmware/repro_07_pr28_early_stream_before_verify.bin)
  - `device-1` (`36B` fixture limit) & `device-4` (no 61B key import): [repro_07_dev1_ledger_36b_limit.bin](firmware/repro_07_dev1_ledger_36b_limit.bin), [repro_08_dev4_ledger_no_import.bin](firmware/repro_08_dev4_ledger_no_import.bin)
- **Wallet (`wallet/`):**
  - `settlement-5` local receiver issuance without PQ server check: [gap3_settlement5_issue_without_pq_server.min](wallet/gap3_settlement5_issue_without_pq_server.min)
  - Cloud SQLite `CHECK (highest_settled <= highest_used)` violation (`#34`): [repro_pq_adversarial_server_sqlite_highest_settled_check.bin](wallet/repro_pq_adversarial_server_sqlite_highest_settled_check.bin)
  - `key-5`, `key-6`, `address-11` shipping gaps (`#36`): `repro_01_key5_no_dual_pk.bin`, `repro_02_key6_wallet_hardcodes_reg.bin`, `repro_06_addr11_mixed_expiry.bin`
- **Zakura (`zakura/`):**
  - `N-B1` zero-value finalized rollback regression (fixed in `zakura#2927`): [minimized_nb1_zero_value_rollback.bin](zakura/minimized_nb1_zero_value_rollback.bin)
- **Lightwalletd (`lightwalletd/`, deferred Go targets `#23`–`#24`):**
  - Common-vs-lightwalletd 74-vector address drift (`33B` vs `32B` typecode `0x04`) & pre-PR#765 v7 wire layout drift JSON diagnostics.
