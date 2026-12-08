# Campaign Archive Summary: `pq-fuzz-20261206-run1`

> **Status:** `completed-archived`  
> **Provisioned:** `2026-12-06T23:19:07Z` (4 × `c2-16vcpu-32gb` in `nyc3`, 64 dedicated vCPUs, 128 GiB RAM)  
> **Final harvest & guarded teardown:** `2026-12-07T18:31:40Z` (~19.2 wall-clock hours; ~1,229 vCPU-hours; ~$43.00 compute)  
> **Active targets:** `38` Rust libFuzzer targets (`#1`–`#22`, `#25`–`#40`, 60 parallel workers, zero rotation); `#23`–`#24` (`lightwalletd` Go) deferred  
> **WPT-20 boundary:** `fault.physical-and-side-channel` remains `platform-required` / `unaccepted-exclusion` (`software_closed = false`).

## Headline Totals

- **Total libFuzzer executions:** `2,111,904,016` (~2.11 billion)
- **Evolved corpora archived:** `36,862` files (`16.22 MiB`) across all `38/38` active targets
- **Total raw artifacts archived:** `1,538` files (crashes, `.triage.txt` symbolized traces, `slow-unit-*`, and `leak-*` across all 4 droplets)
- **Watcher findings recorded (`findings.jsonl`):** `151` records (`13` unique signatures) — **100% of referenced artifacts verified present on disk**
- **Full audit trail:** `10` lifecycle events recorded in [metadata/audit.jsonl](metadata/audit.jsonl) (`provision_created_droplet` → `teardown_dry_run` → `teardown_deleted_droplet` ×4 → `teardown_complete`)

## Droplet Fleet Breakdown

| Droplet | Size | Region | Targets | Workers | Total Execs | Evolved Corpus | Artifacts | Findings (`findings.jsonl`) |
|---|---|---|---:|---:|---:|---:|---:|---:|
| `pq-fuzz-bonsai` | `c2-16vcpu-32gb` | `nyc3` | 9 | 15 | 332,243,145 | 5,035 (1.19 MiB) | 305 | 2 |
| `pq-fuzz-common` | `c2-16vcpu-32gb` | `nyc3` | 12 | 15 | 1,248,977,477 | 14,237 (12.63 MiB) | 436 | 134 |
| `pq-fuzz-k2w1` | `c2-16vcpu-32gb` | `nyc3` | 8 | 15 | 1,706,500 | 5,610 (0.17 MiB) | 533 | 2 |
| `pq-fuzz-state` | `c2-16vcpu-32gb` | `nyc3` | 9 | 15 | 528,976,894 | 11,980 (2.22 MiB) | 264 | 13 |

## Per-Target Final Metrics (All 38 Active Targets)

| # | Target | Droplet | Mode | Workers | Run Time | Total Execs | Peak `cov` | Peak `ft` | Corpus Files | Corpus Bytes | Artifacts | Findings |
|---:|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | `verify_raw` | `pq-fuzz-bonsai` | `strict` | 1 | 18.6h | 150,715,021 | 1,929 | 3,142 | 227 | 880,545 | 0 | 0 |
| 2 | `verify_structured` | `pq-fuzz-bonsai` | `strict` | 1 | 18.6h | 1,651,325 | 2,545 | 5,888 | 765 | 8,022 | 4 | 2 |
| 3 | `regrind_verify` | `pq-fuzz-bonsai` | `strict` | 2 | 18.7h | 1,781,162 | 1,029 | 3,059 | 352 | 83,302 | 0 | 0 |
| 4 | `sign_roundtrip` | `pq-fuzz-bonsai` | `strict` | 2 | 18.7h | 71,522 | 2,073 | 7,330 | 653 | 90,015 | 1 | 0 |
| 5 | `signer_rules` | `pq-fuzz-bonsai` | `strict` | 2 | 18.7h | 68,926 | 2,288 | 7,468 | 650 | 23,694 | 51 | 0 |
| 6 | `primitives_diff` | `pq-fuzz-bonsai` | `strict` | 1 | 18.6h | 177,773,324 | 1,713 | 2,050 | 203 | 49,828 | 0 | 0 |
| 7 | `apdu_state_machine` | `pq-fuzz-bonsai` | `companion` | 2 | 18.6h | 98,894 | 3,517 | 13,107 | 554 | 16,292 | 13 | 0 |
| 8 | `pq_script_eval` | `pq-fuzz-common` | `strict` | 1 | 18.8h | 8,218,076 | 1,847 | 7,773 | 1,626 | 1,367,429 | 0 | 0 |
| 9 | `pq_vs_legacy` | `pq-fuzz-common` | `strict` | 1 | 18.8h | 299,022,684 | 1,575 | 8,711 | 2,229 | 135,566 | 0 | 0 |
| 10 | `pq_model` | `pq-fuzz-common` | `strict` | 2 | 18.9h | 26,124,665 | 3,206 | 15,903 | 2,393 | 631,509 | 0 | 0 |
| 11 | `pq_spending_input_scan` | `pq-fuzz-common` | `strict` | 1 | 18.8h | 419,613,509 | 271 | 805 | 332 | 543,007 | 0 | 0 |
| 12 | `pq_context_framing` | `pq-fuzz-common` | `strict` | 1 | 18.9h | 230,516 | 520 | 1,625 | 145 | 6,648 | 0 | 0 |
| 13 | `v7_tx_roundtrip` | `pq-fuzz-common` | `strict` | 1 | 18.9h | 69,128,404 | 6,508 | 16,313 | 2,418 | 8,930,514 | 269 | 134 |
| 14 | `v7_pq_sighash_diff` | `pq-fuzz-common` | `strict` | 1 | 18.9h | 103,561,227 | 5,582 | 14,179 | 1,529 | 1,473,780 | 0 | 0 |
| 15 | `unified_address_pq` | `pq-fuzz-common` | `companion` | 1 | 18.9h | 99,408,350 | 1,793 | 4,772 | 551 | 50,162 | 0 | 0 |
| 16 | `ufvk_uivk_decode` | `pq-fuzz-common` | `companion` | 1 | 18.9h | 171,142,747 | 1,397 | 3,027 | 440 | 26,955 | 0 | 0 |
| 17 | `pczt_pq_roles` | `pq-fuzz-common` | `companion` | 1 | 18.9h | 41,631,129 | 2,465 | 5,463 | 360 | 16,440 | 0 | 0 |
| 18 | `pq_tx_diff` | `pq-fuzz-state` | `strict` | 1 | 18.3h | 59,680,829 | 7,669 | 17,612 | 1,708 | 1,531,158 | 3 | 1 |
| 19 | `pq_consensus_check` | `pq-fuzz-state` | `strict` | 1 | 18.3h | 25,905,966 | 7,476 | 16,945 | 1,519 | 51,262 | 0 | 0 |
| 20 | `pq_index_reorg` | `pq-fuzz-state` | `strict` | 3 | 18.4h | 64,150 | 13,789 | 26,651 | 625 | 5,024 | 0 | 0 |
| 21 | `pool_and_deriv` | `pq-fuzz-state` | `companion` | 1 | 18.4h | 238,439,477 | 1,186 | 3,862 | 508 | 37,707 | 0 | 0 |
| 22 | `pq_sqlite_state` | `pq-fuzz-state` | `companion` | 3 | 18.4h | 382,605 | 23,201 | 97,777 | 2,113 | 30,839 | 5 | 1 |
| 25 | `k2_w1_candidate_diff` | `pq-fuzz-k2w1` | `companion` | 2 | 18.6h | 81,639 | 3,637 | 7,785 | 452 | 25,447 | 96 | 0 |
| 26 | `w1_fault_injection` | `pq-fuzz-k2w1` | `strict` | 2 | 18.6h | 115,016 | 2,858 | 7,490 | 713 | 12,929 | 93 | 0 |
| 27 | `canonical_and_common_faults` | `pq-fuzz-k2w1` | `companion` | 2 | 18.6h | 142,701 | 3,380 | 8,153 | 748 | 14,254 | 59 | 0 |
| 28 | `firmware_release_barrier` | `pq-fuzz-k2w1` | `companion` | 2 | 18.6h | 84,143 | 5,886 | 16,165 | 865 | 16,680 | 121 | 0 |
| 29 | `signing_budget_owner` | `pq-fuzz-state` | `companion` | 1 | 18.3h | 67,964,782 | 17,513 | 28,855 | 2,233 | 441,686 | 3 | 0 |
| 30 | `offline_grants_and_traces` | `pq-fuzz-state` | `strict` | 1 | 18.4h | 136,445,664 | 1,552 | 4,574 | 955 | 154,682 | 0 | 0 |
| 31 | `attack_oracle_controls` | `pq-fuzz-k2w1` | `strict` | 1 | 18.6h | 123,804 | 2,677 | 6,262 | 717 | 26,089 | 18 | 0 |
| 32 | `pczt_hostile_host_signer` | `pq-fuzz-common` | `companion` | 2 | 16.8h | 119,553 | 23,165 | 48,955 | 802 | 7,823 | 167 | 0 |
| 33 | `blake2_w1_checked_and_erase` | `pq-fuzz-k2w1` | `companion` | 2 | 17.4h | 140,509 | 4,481 | 11,198 | 834 | 11,088 | 0 | 0 |
| 34 | `pq_adversarial_server` | `pq-fuzz-state` | `companion` | 2 | 16.5h | 64,665 | 45,974 | 161,332 | 1,503 | 45,708 | 26 | 11 |
| 35 | `wallet_budget_real` | `pq-fuzz-state` | `companion` | 2 | 16.7h | 28,756 | 27,794 | 97,599 | 816 | 34,055 | 227 | 0 |
| 36 | `uivk_context_and_device_host` | `pq-fuzz-bonsai` | `companion` | 2 | 16.9h | 57,334 | 47,514 | 92,083 | 1,208 | 84,642 | 198 | 0 |
| 37 | `bonsai_otk_grafting_and_canon` | `pq-fuzz-k2w1` | `companion` | 2 | 12.0h | 18,008 | 3,008 | 7,783 | 548 | 4,379 | 146 | 2 |
| 38 | `device_host_byte_exposure` | `pq-fuzz-bonsai` | `companion` | 2 | 12.0h | 25,637 | 11,828 | 22,744 | 423 | 16,010 | 38 | 0 |
| 39 | `premerge_nu8_consensus_diff` | `pq-fuzz-k2w1` | `strict` | 2 | 12.0h | 1,000,680 | 9,331 | 22,176 | 733 | 72,257 | 0 | 0 |
| 40 | `premerge_pq_script_pairs_r2` | `pq-fuzz-common` | `companion` | 2 | 12.0h | 10,776,617 | 7,652 | 17,002 | 1,412 | 53,160 | 0 | 0 |

## Deduplicated Watcher Findings (`watch/*/findings.jsonl`)

Every unique signature recorded by the 60-second `pq-fuzz-watch.py` daemon across the 4 droplets:

| Droplet | Target | Kind | Size | Repro | Exit | Signature | Artifact | Classification / Summary |
|---|---|---|---:|---|---:|---|---|---|
| `pq-fuzz-bonsai` | `verify_structured` | `crash` | 21B | `True` | `77` | `b24077cffa7b11ae` | `crash-5888201d6c17e49e9fde2af286f9b49122bcf2ca` | panic@fuzz_targets/verify_structured.rs:92:18: custody KAT must verify under refimpl: DigitHash { layer: 0 } |
| `pq-fuzz-bonsai` | `verify_structured` | `crash` | 0B | `False` | `0` | `e6ac2ce3a2fba22f` | `crash-da39a3ee5e6b4b0d3255bfef95601890afd80709` | crash: unclassified |
| `pq-fuzz-common` | `v7_tx_roundtrip` | `crash` | 3553B | `True` | `77` | `bc493a180a0ff3fb` | `crash-774f5533c7776151c20461d6520b616e49651c97` | panic@fuzz_targets/v7_tx_roundtrip.rs:67:24: decoded tx must serialize: Custom { kind: InvalidInput, error: "v6 Orchard bundles... |
| `pq-fuzz-k2w1` | `bonsai_otk_grafting_and_canon` | `crash` | 8B | `True` | `124` | `7cd5187e25754a3a` | `crash-ba62159862974ce3dfe28eab8c6317007cb1bced` | crash: unclassified |
| `pq-fuzz-state` | `pq_adversarial_server` | `crash` | 29B | `True` | `77` | `e85fc3c7aa111759` | `crash-8012f1a475318814d0aafcc419b485fd436e08d7` | panic@fuzz_targets/pq_adversarial_server.rs:2268:33: settlement-1 VIOLATION: live wallet failed to settle complete linked chain... |
| `pq-fuzz-state` | `pq_adversarial_server` | `crash` | 37B | `True` | `77` | `0367ba620fad3c14` | `crash-a5cd0272934c908de79fdff16302208ca3e25aeb` | panic@fuzz_targets/pq_adversarial_server.rs:2268:33: settlement-1 VIOLATION: live wallet failed to settle complete linked chain... |
| `pq-fuzz-state` | `pq_adversarial_server` | `crash` | 30B | `True` | `77` | `9b427011e6cadb27` | `crash-5fe8c304afd4a0b34253cae4dac8de15c0d03aae` | panic@fuzz_targets/pq_adversarial_server.rs:2268:33: settlement-1 VIOLATION: live wallet failed to settle complete linked chain... |
| `pq-fuzz-state` | `pq_adversarial_server` | `crash` | 31B | `True` | `77` | `a918cf32788ecbdc` | `crash-8b2e66099037d3581ebc78323f30576087ec787f` | panic@fuzz_targets/pq_adversarial_server.rs:2268:33: settlement-1 VIOLATION: live wallet failed to settle complete linked chain... |
| `pq-fuzz-state` | `pq_adversarial_server` | `crash` | 36B | `True` | `77` | `cebce8d17f295356` | `crash-96c0f2096c97ae1cd2f449d844f38efa7c0995c9` | panic@fuzz_targets/pq_adversarial_server.rs:2268:33: settlement-1 VIOLATION: live wallet failed to settle complete linked chain... |
| `pq-fuzz-state` | `pq_sqlite_state` | `crash` | 0B | `False` | `0` | `471a0fe22891a0a4` | `crash-da39a3ee5e6b4b0d3255bfef95601890afd80709` | crash: unclassified |
| `pq-fuzz-state` | `pq_adversarial_server` | `crash` | 0B | `False` | `0` | `9f9d10f31e185175` | `crash-da39a3ee5e6b4b0d3255bfef95601890afd80709` | crash: unclassified |
| `pq-fuzz-state` | `pq_adversarial_server` | `crash` | 37B | `True` | `77` | `00a020f60f623ace` | `crash-3f27e966187f34834fa110acdbce46db34ad0c69` | panic@fuzz_targets/pq_adversarial_server.rs:2919:34: called `Result::unwrap()` on an `Err` value: SqliteFailure(Error { code: C... |
| `pq-fuzz-state` | `pq_tx_diff` | `crash` | 100B | `True` | `77` | `ca954d4730375780` | `crash-54452ec99bfe2bd2a361e6832edcfb60ae8b6627` | panic@fuzz_targets/pq_tx_diff.rs:306:17: Differential v7 decode drift: Common accepted canonical 100-byte v7 tx (txid=a08c6fa27... |

### Triage Notes on Watcher Signatures

- **`v7_tx_roundtrip` (`crash-774f5533...`, 134 triggers, 1 unique sig):** Real bug **`FF-COMMON-01`** (`read_v6_bundle` omits `check_v6_bundle_version()`; accepts v6/v7 Orchard bundle under pre-NU6.3 branch ID, then fails `Transaction::write()`). Curated copy at [reproducers/common/repro_ff_common_01_v6_orchard_pre_nu63_branch.bin](../../reproducers/common/repro_ff_common_01_v6_orchard_pre_nu63_branch.bin).
- **`pq_tx_diff` (`crash-54452ec9...`, 100B):** Real parser asymmetry **`FF-COMMON-08`** (v7 coinbase `blockHeight > i32::MAX` accepted by `common`, rejected by `zakura`). Curated copy at [reproducers/zakura/v7_coinbase_height_gt_i32max_boundary_100b.bin](../../reproducers/zakura/v7_coinbase_height_gt_i32max_boundary_100b.bin).
- **`pq_adversarial_server` (`pq_adversarial_server.rs:2268`, 5 height-parameterized signatures):** Real bug **`FF-WL-05`** (`sync_pq_transparent_account` stale checkpoint never settles; later deferred in companion mode to hunt further bugs). Curated copy at [reproducers/wallet/bug4_settlement1_stale_checkpoint_never_settles.bin](../../reproducers/wallet/bug4_settlement1_stale_checkpoint_never_settles.bin).
- **`pq_adversarial_server` (`crash-3f27e966...`, 37B, `pq_adversarial_server.rs:2919`):** **Harness false positive (hot-patched mid-campaign):** the harness's `PoolCorruption::IssuedBelowReceived` fault injection updated `highest_used = 5, issued_end = 4` without clearing `highest_settled` (which was `9`), tripping SQLite's own `CHECK(highest_settled <= highest_used)` constraint. Hot-patched to set `highest_settled = NULL`; archived reproducer kept at [reproducers/wallet/repro_pq_adversarial_server_sqlite_highest_settled_check.bin](../../reproducers/wallet/repro_pq_adversarial_server_sqlite_highest_settled_check.bin).
- **`verify_structured` (`crash-5888201d...`, 21B):** Pre-repin mismatch before aligning `bonsai.tf-pin` to PR #45 BLAKE2b parents (`3b823a81`); subsequent 18+ hour run on `3b823a81` completed with zero crashes.
- **`bonsai_otk_grafting_and_canon` (`crash-ba621598...`, 8B, `rc=124`):** Watcher 20-second replay timeout on an ASan Custody-mode full-tree iteration (not a cryptographic violation).
- **`crash-da39a3ee...` (0B, `repro=False`, `rc=0` across `verify_structured`, `pq_sqlite_state`, `pq_adversarial_server`):** Benign empty-input fork-worker interruption artifacts written during service restart; do not reproduce on replay.

## Archive Directory Layout

```
results/pq-fuzz-20261206-run1/
├── SUMMARY.md                       # This generated report
├── metadata/
│   ├── fleet-state-snapshot.json    # Frozen droplet metadata (IDs, specs, tags, hardware checks)
│   └── audit.jsonl                  # Complete provision -> dry-run -> guarded teardown audit log
├── corpora/<target>/                # All 38 evolved corpora (36,862 files, 16.22 MiB)
├── artifacts/<droplet>/<target>/    # All 1,538 raw artifacts + symbolized .triage.txt traces
├── logs/<target>.log                # All 38 full libFuzzer run logs
├── watch/<droplet>/                 # health.json, findings.jsonl, seen_artifacts.json, archived-fp/
└── env/<droplet>/                   # Exact target .env & watch.env files (verified secret-free)
```
