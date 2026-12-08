# Fuzz Findings: `zakura-core/wallet-libraries` & `valargroup/zips#45`

Pinned checkouts fuzzed:
- `wallet-libraries.tf-fuzz-pin` (`origin/main` @ `1d39fed4`): Targets `#21`, `#22`, `#29`, `#30`.
- `wallet-libraries.tf-zips45-guards` (PR `#463` @ `46059325`): Target `#36`.
- `wallet-libraries.tf-zips45-signer` (PR `#465` @ `bfbb6d5e`): Target `#32`.
- `wallet-libraries.tf-zips45-budget` (PR `#469` @ `1fc8dcca`): Target `#35`.
- `wallet-libraries.tf-zips45-settle` (PR `#470` @ `9a360d7d`): Target `#34`.

---

## New / Undocumented Bugs Found by Fuzzers

### `FF-WL-01` — `delete_account` + Re-Import on the SAME SQLite DB Wipes `signatures_charged` Back to `0`
- **Severity:** High (`zips#45` `budget-2`, `budget-8`)
- **Found by:** Target `#35` (`wallet_budget_real`)
- **Repo / Revision:** `zakura-core/wallet-libraries#469` (`cd9209b6`)
- **Location:** `librustzcash/zcash_client_sqlite/src/wallet/pq_transparent/discovery.rs:550-555` (`delete_account_rows`) and `budget.rs:22-23`
- **Root cause:** `signatures_charged` is stored directly on `pq_transparent_keys`, and `delete_account_rows` executes `DELETE FROM pq_transparent_keys WHERE account_id IN ...`. Calling `WalletDb::delete_account` + `import_account_hd` + `provision_pq_transparent_keys` on the **same SQLite database** resets `signatures_charged` from `1` (or `131,072`) back to `0` indefinitely, contradicting `budget.rs:23` (*"no code path lowers it"*) and `zips#45:714` (*"A wallet restored from its seed MUST NOT lower any count that it still holds"*).
- **Reproducer:** [seed_10_bug_delete_account_reimport_wipe_and_hv_schema.bin](../../../local-fuzz/corpora/wallet_budget_real/seed_10_bug_delete_account_reimport_wipe_and_hv_schema.bin)
- **Suggested fix:** Store monotonic signing counts in a separate durable table keyed by `(public_key, profile)` that `delete_account_rows` never deletes, and join/preserve it when re-provisioning.

### `FF-WL-02` — `settlement()` Never Links `mined + 1000` to `tip.height` (False Settlement via `rewind_to_chain_state`)
- **Severity:** High (`zips#45` `settlement-1`, `settlement-2`)
- **Found by:** Target `#34` (`pq_adversarial_server`)
- **Repo / Revision:** `zakura-core/wallet-libraries#470` (`9a360d7d`)
- **Location:** `librustzcash/zcash_client_sqlite/src/wallet/pq_transparent.rs:42-83` (`settlement()`) + `wallet.rs:5146-5193` (`rewind_to_chain_state`)
- **Root cause:**
  1. `settlement(conn, tip, mined)` checks `blocks[tip.height] == tip.hash` and walks `blocks` + `block_parents` ONLY over `mined..=mined + 1000`, never checking that `mined + 1000` links up to `tip.height`.
  2. On a deep reorg (`> PRUNING_DEPTH = 100`, `< 1000`, e.g., fork at `512` when `tip = 1120`), `rewind_to_chain_state` clamps truncation to `max(511, 1120 - 99) = 1021`, leaving stale pre-reorg `CHAIN_A` rows `512..=1021` intact in SQLite.
  3. Standard tip-first `scan_cached_blocks` of `CHAIN_B` (`1115..=1120`) succeeds, and `sync_pq_transparent_account` at `tip(CHAIN_B, 1120)` calls `settlement()`: `blocks[1120]` matches `CHAIN_B`, and `blocks[12..=1012]` are stale self-linked `CHAIN_A` blocks -> **falsely settles key 0 (`highest_settled = Some(0)`, `discovery_end = 11`) on a disconnected pre-reorg chain using pure public APIs only.**
- **Reproducer (3B `010308`):** [bug1_settlement1_disconnected_tip_rewind.min](../../../local-fuzz/zips45-settle/reproducers/bug1_settlement1_disconnected_tip_rewind.min)
- **Suggested fix:** Walk `block_parents` all the way from `tip.height` down to `mined` (proving `mined` is a true ancestor of `tip` with `>= 1000` linked descendants) AND invalidate `block_parents` above `rescan_floor` on rewind.

### `FF-WL-03` — Monotonic `highest_settled` Never Resets or Re-Checks After Reorg
- **Severity:** High (`zips#45` `settlement-2`)
- **Found by:** Target `#34` (`pq_adversarial_server`)
- **Repo / Revision:** `zakura-core/wallet-libraries#470` (`9a360d7d`)
- **Location:** `librustzcash/zcash_client_sqlite/src/wallet/pq_transparent/discovery.rs:247`, `coverage.rs:7-25`, `zakura/pq-keys/src/pool.rs:297-303`
- **Root cause:** `commit_key_history` guards `settlement()` behind `if pool.highest_settled() < Some(index)` and `coverage::invalidate_above` never resets or re-evaluates `highest_settled` on rewind. Once settled, a reorg replacing descendants with an incomplete branch (or removing the payment entirely) leaves `highest_settled` and `discovery_end` permanently latched. Combined with zero PoW verification on compact blocks, a malicious server feeding 1,001 empty blocks permanently latches `discovery_end = 11`, causing future issuance past the honest restore window (fund loss on restore).
- **Reproducer (3B `74725f`):** [bug2_settlement2_sticky_settled_reorg.min](../../../local-fuzz/zips45-settle/reproducers/bug2_settlement2_sticky_settled_reorg.min)
- **Suggested fix:** Re-evaluate settlement of previously settled indices whenever blocks covering their settlement chain are invalidated/reorged (and pair with PoW/header-bound settlement tracked in `zips#47`).

### `FF-WL-05` — `sync_pq_transparent_account` Skips Settling Stored Receipts Once Compact-Block Scan Catches Up to `tip`
- **Severity:** High (`zips#45` `settlement-1`, `settlement-3`) — **LIVE CLOUD FINDING (`pq_adversarial_server` @ 8,456 execs)**
- **Found by:** Target `#34` (`pq_adversarial_server`) live on `pq-fuzz-state`
- **Repo / Revision:** `zakura-core/wallet-libraries#470` (`9a360d7d`)
- **Location:** `librustzcash/zcash_client_sqlite/src/wallet/pq_transparent/discovery.rs:57-78` (`finish_discovery`), `167-179` (`sync_pq_transparent_account`), and `247-252` (`commit_key_history`)
- **Root cause:**
  1. If `sync_pq_transparent_account` runs at chain tip `T` *before* compact-block scanning (`scan_cached_blocks`) has scanned all blocks up to `T` (e.g., on initial restore, after `update_chain_tip(T)`, or when `issue_pq_transparent_receiver` prompts `SyncRequired` mid-scan), `commit_key_history` evaluates `super::settlement(conn, tip, height)` → `Err(TipNotScanned | MissingBlock)`, leaves `highest_settled = None`, and **still writes** `scanned_height = T, scanned_hash = hash(T)` onto `pq_transparent_keys` (`discovery.rs:252`).
  2. After `scan_cached_blocks` finishes scanning the full linked chain `mined..=T`, calling `sync_pq_transparent_account` again at tip `T` queries `WHERE scanned_hash IS NOT ?2 OR scanned_height IS NOT ?3 OR scanned_start IS NOT ?4` (`discovery.rs:167`) → **0 rows**, jumping straight to `finish_discovery`.
  3. `finish_discovery` never re-evaluates `super::settlement()` on stored unsettled rows in `pq_transparent_receipts`. The wallet returns `Ok(PqTransparentSync::Complete(...))` while permanently leaving `highest_settled = None` and the issuance window frozen (`AwaitingSettlement`) on a 100% scanned, linked chain until a future block arrives.
- **Reproducers:**
  - 29B (`crash-8012f1a4...`, `12..=1012`): [bug4_settlement1_stale_checkpoint_never_settles.bin](../../../local-fuzz/zips45-settle/reproducers/bug4_settlement1_stale_checkpoint_never_settles.bin)
  - 37B (`crash-a5cd0272...`, `12..=1014`): [cloud-results/20261207T033512Z](../../../local-fuzz/cloud-results/pq-fuzz-20261206-run1/20261207T033512Z/pq-fuzz-state/artifacts/pq_adversarial_server/crash-a5cd0272934c908de79fdff16302208ca3e25aeb)
- **Suggested fix:** In `finish_discovery` (or in `sync_pq_transparent_account` right before `finish_discovery`), query unsettled receipts in `pq_transparent_receipts` with `key_index > highest_settled`, evaluate `super::settlement(conn, &tip, mined_height)`, call `pool.record_settled(index)` on `Ok(())`, persist the updated pool, and return `PqTransparentSync::Provision(range)` if `discovery_end` expanded.

### `FF-WL-04` — `SeedPqSigner::new` Does Not Validate Seed Length (`32..=252`)
- **Severity:** Medium (`zips#45` `key-3`)
- **Found by:** Target `#36` (`uivk_context_and_device_host`)
- **Repo / Revision:** `zakura-core/wallet-libraries#463` (`46059325`)
- **Location:** `zakura/pq-keys/src/signer.rs:264-281`
- **Root cause:** `SeedPqSigner::new` accepts 31B and 253B seeds outside `32..=252` (validation only happens lazily inside `derive_pq_key_material`), allowing `sign_spend(&[])` and `keygen_public(0..0)` to return `Ok(vec![])` for an invalid seed.
- **Reproducer (4B):** [repro_03_key3_signer_seed_len.bin](../../../local-fuzz/zips45-edge/artifacts/reproducers/repro_03_key3_signer_seed_len.bin)
- **Suggested fix:** Validate `32..=252` inside `SeedPqSigner::new`.

### `FF-WL-R1` — Legacy Change Search Paid Issued Indices Beyond a Withdrawn Settlement Window — **FIXED in `wallet-libraries#489` (`a77fdf60`)**
- **Severity:** Medium (found during fix PR review after merging `main`; `zips#45` `settlement-3`)
- **Root cause:** `main`'s legacy-change search (`current_receiver`) scanned up to `issued_end`. After an `FF-WL-03` settlement withdrawal lowered `discovery_end` while retaining `issued_end`, legacy change paid an issued index beyond the lowered window (out of a restore's reach until re-settled).
- **Fix (`wallet-libraries#489` `a77fdf60`):** Caps legacy-change index search at `discovery_end`.

---

## Confirmed Pre-Merge Gaps Across `wl#469`, `wl#470`, `wl#463`, and `zips#45`

1. **`wl#469` (`cd9209b6`, `#35` `wallet_budget_real`):**
   - **Exit reserve unimplemented (`budget-9`):** `issue_pq_transparent_receiver` and `propose_pq_transparent_spend` (change) still hand out keys with `signatures_charged == copy_share`, trapping funds in an unspendable key ([seed_08](../../../local-fuzz/corpora/wallet_budget_real/seed_08_gap_exit_reserve_receiver_and_change.bin)).
   - **Non-atomic multi-input batch reservation (`budget-7`):** `Pczt::sign_bonsai` reserves one input at a time, burning input 0's unit and writing a partial sig before failing on an exhausted input 1 ([seed_09](../../../local-fuzz/corpora/wallet_budget_real/seed_09_gap_backup_rollback_and_batch_partial.bin)).
   - **No `(public_key, M)` saved-reply cache in `sign_pq_transparent_input` (`budget-3`/`budget-11`):** retrying an identical request before `store_signed_pq_transparent_payment` burns a second signing unit and signs twice ([seed_09](../../../local-fuzz/corpora/wallet_budget_real/seed_09_gap_backup_rollback_and_batch_partial.bin)).
   - **`HighVolume` blocked by SQLite schema (`budget-12`/`key-6`):** `db.rs:2266` hardcodes `CHECK(profile = 0)` ([seed_10](../../../local-fuzz/corpora/wallet_budget_real/seed_10_bug_delete_account_reimport_wipe_and_hv_schema.bin), [repro_02](../../../local-fuzz/zips45-edge/artifacts/reproducers/repro_02_key6_wallet_hardcodes_reg.bin)).
   - **DB backup rollback (`budget-5`):** non-anchor SQLite backup/restore rolls `signatures_charged` back (`1 -> 0`, expected for non-anchor copies relying on `MaxSignerCopies = 16`).
2. **`wl#470` (`9a360d7d`, `#34` `pq_adversarial_server`):**
   - **Local issuance without PQ server capability check (`settlement-5`):** `issue_pq_transparent_receiver` emits live receivers while server lacks PQ support (2B repro: [gap3...min](../../../local-fuzz/zips45-settle/reproducers/gap3_settlement5_issue_without_pq_server.min)).
   - **`settlement-6` (informative, tracked in `zips#47`):** server lying about mined height (`true_h=1010`, `lied_h=12`) confirmed to settle and advance window over HTTP/2 gRPC.
   - **`budget-10` post-expiry re-sign (pre-`#469`):** after `expiry + 1001`, `wl#470` deletes expired signed proposals and permits re-signing without `#469`'s budget ledger.
3. **`wl#463` (`46059325`, `#36` `uivk_context_and_device_host`):**
   - **No dual-`PK.root` confirmation before export (`key-5`, [repro_01](../../../local-fuzz/zips45-edge/artifacts/reproducers/repro_01_key5_no_dual_pk.bin)).**
   - **No PQ UIVK export/re-export or public `import_account_uivk` on `WalletWrite` (`address-9`/`10`, [repro_04](../../../local-fuzz/zips45-edge/artifacts/reproducers/repro_04_uivk04_unimplemented.bin)).**
   - **`address-11` unknown scheme `0x7f` & mixed-expiry ordering:** `Destination::from_payment_address` rejects valid `0x7f` receivers ([repro_05](../../../local-fuzz/zips45-edge/artifacts/reproducers/repro_05_addr11_scheme_7f.bin)), and `payment.rs:196-201` checks `has_payable_shielded_receiver` before `expiry_height()`/`expiry_time()` ([repro_06](../../../local-fuzz/zips45-edge/artifacts/reproducers/repro_06_addr11_mixed_expiry.bin)).
4. **`FF-SPEC-01`, `FF-SPEC-R1`, `FF-SPEC-R2` — Spec contradictions & missing test cases in `valargroup/zips#45` (fixed in [`zips#52`](https://github.com/valargroup/zips/pull/52)):**
   - **`FF-SPEC-01` (`c2d81714`):** Line 1965 at `93a9d924` (L1921 at `386885a5`, `budget-12` pass condition) said *"The restored wallet makes at most the copy share minus $k$ signatures"*, contradicting line 714, `budget-8` (lines 1837-1846), and commit `386885a5` (*"Start a restored copy at zero, as wallet-libraries#469 does"*).
   - **`FF-SPEC-R1` (`5d48c728`, normative):** Tightened the "Settlement" MUST rule to require parent-hash links all the way from the payment's block up to `tip` (closing the spec gap behind `FF-WL-02`).
   - **`FF-SPEC-R2` (`f9eb9ba0`):** Added the fuzz-found edge cases to `key-3`, `budget-8`, `transaction-7`, `transaction-9`, `settlement-3`, and the fault selector.
