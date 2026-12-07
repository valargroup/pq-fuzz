# wallet-libraries batched fuzz fixes

PR: https://github.com/zakura-core/wallet-libraries/pull/489 (draft, from `evan-forbes:evan/fuzz-fixes` into main `1d39fed4`, head `a77fdf60`). Merges #469 (`8510e2ed`, clean) and #470 (`3887db8f`, conflicts resolved) before the six fix commits. Worktree `/home/evan/src/valar/wallet-libraries.fuzz-fixes`. Eight inline comments posted. No labels: evan-forbes lacks triage rights here, so the body states the scope (signers and wallet only; FF-WL-01 under the #478 release gate).

---

This PR fixes the five wallet findings, the wallet half of `FF-COMMON-04`, and one review finding from the December 6 fuzzing campaign (`pq-fuzz-20261206-run1`, targets #32, #34, #35 and #36). A review pass for further test cases added six tests and widened four others. It found FF-WL-R1 after merging main, and a cost problem that FF-WL-05's single walk fixes. Each finding is one commit with its regression test; open a toggle for the details.

**Scope.** Signers and wallet only; not consensus-critical. FF-WL-01 (signature counts) belongs to the release-blocking signer gate tracked in #478. (evan-forbes cannot add labels here, so the scope is written out.)

**Base.** Four findings sit in code from open PRs, so this branch merges them first: #469 (`1fc8dcca`, signing budget ledger; merge `8510e2ed`, clean) and #470 (`9a360d7d`, linked settlement; merge `3887db8f`). It targets main from the fork, so the diff also shows #469 and #470 until they land. **Review the six commits after `3887db8f`, and `a77fdf60` after the main merge.** #463 and #465 are not merged: `SeedPqSigner::new` and `Pczt::from_parts` already exist on main. Each fix commit is self-contained and can be cherry-picked onto its source PR instead.

Merge `5d810e73` brings in main `3a4f48cc` (derivation tag and context string, change paid back to a spent key, Common 7.0.0-alpha.5), so the PR is mergeable and CI runs; its message records the resolution. Main dropped `PqKeyPolicy::derivation_version`, so #469's budget lookup no longer reads the stored derivation version. FF-WL-R1 sits after this merge because the code it fixes came from main.

The #470 merge resolved conflicts with main's resumable discovery reads. `commit_key_history` stores coins with main's `store_key_history` and settles with #470's `settlement()` (FF-WL-05 later moves settlement out of it). `receipt_is_final` goes, as in #470. The migration graph has two leaves. The docs and the sqlite CHANGELOG are combined.

| Finding | Severity | Commit | Bug | Source |
|---|---|---|---|---|
| `FF-WL-01` | High | c44d015b | Deleting an account and importing its seed again resets every key's signature count to 0 | #469 |
| `FF-WL-02` | High | ded7529d | A reorganization deeper than the pruning depth settles a payment on blocks of the replaced chain | #470 |
| `FF-WL-03` | High | d6add022 | A settlement stays after a reorganization replaces the blocks it relied on | #470 |
| `FF-WL-05` | High | 2ca224d4 | Discovery at an unchanged tip never settles a payment whose blocks were scanned after its key was read | #470 |
| `FF-COMMON-04` (wallet half) | Medium | 101fa5aa | A v3 PCZT accepts a key origin at or beyond 2^31 | main |
| `FF-WL-04` | Medium | 3af1416d | `SeedPqSigner::new` accepts a seed outside 32..=252 bytes | main |
| `FF-WL-R1` | Medium | a77fdf60 | Legacy change paid an issued index beyond a window that a withdrawn settlement moved back | review (main + FF-WL-03) |

<details>
<summary><b>FF-WL-01</b> · High · Deleting an account and importing its seed again into the same database resets every key's signature count to 0</summary>

**Problem.** `delete_account_rows` (`librustzcash/zcash_client_sqlite/src/wallet/pq_transparent/discovery.rs:632`) deleted the account's `pq_transparent_keys` rows, which hold `signatures_charged`. `import_account_hd` then provisioned the same public keys with a count of 0. The wallet could sign past each key's share. This breaks budget-2 and budget-8 ("MUST NOT lower any count that it still holds").

**Fix.** A new migration adds `pq_transparent_retained_counts`, keyed by (public key, profile). Deleting an account moves every nonzero count there (`budget.rs:163`) and keeps the larger count on conflict. Provisioning a key with that public key and profile restores it with `MAX` and deletes the retained row (`budget.rs:180`, called at `pq_transparent.rs:461`).

**Test.**
- `deleting_and_importing_the_account_again_keeps_every_count` (`tests/signing_budget.rs:476`) signs key 0 once and charges key 1 its full share, then deletes and reimports the account. It asserts the same public keys, counts `(1, share, 0)`, and that key 1 returns `ShareExhausted`. It fails before the fix with `left: (0, 0, 0), right: (1, 131072, 0)`.
- `a_retained_count_waits_until_its_key_is_provisioned_again` (`:563`) asserts that a count survives a second delete before provisioning and a reopened database, and comes back only when its key is provisioned again.
- `a_retained_count_stays_with_its_key` (`:591`) asserts that another seed or HD account restores no count, and that the original account restores it.
- The migration's `migrate` test covers the table.

All pass with the fix.

**Reproducer.** `corpora/wallet_budget_real/seed_10_bug_delete_account_reimport_wipe_and_hv_schema.bin`, target #35 `wallet_budget_real`.

**Commit.** c44d015b
</details>

<details>
<summary><b>FF-WL-02</b> · High · A reorganization deeper than the pruning depth settles a payment on blocks of the replaced chain</summary>

**Problem.** `settlement()` (`librustzcash/zcash_client_sqlite/src/wallet/pq_transparent.rs:62`) checked the scanned tip and the 1,000 linked blocks above the payment, but never that those blocks linked to the tip. After a rewind deeper than `PRUNING_DEPTH` (100), the replaced chain's blocks up to the pruning floor stayed. Scanning only the new chain's tip then settled the payment on a chain the tip does not extend. This breaks settlement-1 and settlement-2.

**Fix.** `settlement()` walks from the tip down to the payment's block (`pq_transparent.rs:74-100`). Each block must have the hash that the block above names as its parent. A kept block of the replaced chain breaks the walk, so the payment waits until the wallet has scanned the new chain down to the fork. valargroup/zips#52 (FF-SPEC-R1) changes the ZIP's Settlement rule to match: the rule as written did not require the link to reach the tip.

**Test.**
- `old_blocks_that_a_rewind_keeps_do_not_link_to_the_new_tip` (`tests/settlement.rs:405`) builds a 608-block-deep reorganization with the public `rewind_to_chain_state`. It asserts `Unscanned(top-6)`, then `Unlinked(floor+1)`, then `Ok` once the new chain links to the fork; `highest_settled` stays `None` until then. It fails before the fix with `left: Ok(()), right: Err(Unscanned(BlockHeight(1114)))`.
- `every_link_from_the_tip_down_to_the_payment_counts_and_none_below` (`:313`) breaks one link at a time. A foreign parent above the 1,000th descendant and a missing parent hash at the tip both refuse settlement, and a different tip hash gives `TipNotScanned`. A foreign parent and a missing block below the payment's block do not.
- `a_reorganization_that_replaces_descendants_reruns_the_check` now expects `Unscanned(top-6)`.

All pass with the fix.

**Reproducer.** `zips45-settle/reproducers/bug1_settlement1_disconnected_tip_rewind.min`, target #34 `pq_adversarial_server`.

**Commit.** ded7529d
</details>

<details>
<summary><b>FF-WL-03</b> · High · A settlement stays after a reorganization replaces the blocks it relied on</summary>

**Problem.** Nothing lowered `highest_settled`. Discovery checked only indices above it. `invalidate_above` (`librustzcash/zcash_client_sqlite/src/wallet/pq_transparent/coverage.rs:7`) cleared checkpoints but not settlement. A reorganization that replaced part of a settled payment's 1,000 descendants left the payment settled and the window open. This breaks settlement-2. (Server trust for settlement is out of scope, so this fixes honest reorganizations; no proof-of-work check is added.)

**Fix.** `invalidate_above` sets `highest_settled` to NULL when a payment of the highest settled index has its block or one of its next 1,000 blocks above the rewind floor (`coverage.rs:30`). The window moves back, and discovery settles the payment again on the rescanned chain. In `zakura-pq-keys`, `PqPoolState::from_parts` accepts provisioned keys up to the window the highest payment allows (`pool.rs:182`). `issue` reuses only indices below the window's end (`pool.rs:279`).

**Test.**
- `a_reorganization_within_the_settlement_depth_withdraws_the_settlement` (`tests/settlement.rs:448`) asserts that the settlement and window are withdrawn, the extra key stays, and the payment settles again after the rescan. It fails before the fix with `left: Some(PqKeyIndex(0)), right: None`.
- `a_withdrawn_settlement_issues_nothing_beyond_the_window_it_leaves` (`:478`) issues every index up to 10 and withdraws the settlement. It asserts that the wallet reuses index 9 and never hands out index 10 until the payment settles again.
- `a_reorganization_above_the_settlement_depth_keeps_the_settlement` (`:512`) asserts that a rewind to the 1,000th descendant keeps the settlement and one block lower withdraws it.
- `pool::tests::a_withdrawn_settlement_moves_the_window_back` asserts the reload, reuse below the window end, and that a too-large window is still refused. It fails before the fix with `called Result::unwrap() on an Err value: InvalidState`. The `invariants_hold` proptest adds a withdrawal step and checks `provisioned_end <= received_end + W`.

All pass with the fix. FF-WL-R1 closes the same gap in legacy change.

**Reproducer.** `zips45-settle/reproducers/bug2_settlement2_sticky_settled_reorg.min`, target #34 `pq_adversarial_server`.

**Commit.** d6add022
</details>

<details>
<summary><b>FF-WL-05</b> · High · Discovery at an unchanged tip never settles a payment whose blocks were scanned after its key was read</summary>

**Problem.** Settlement ran only in `commit_key_history`, on receipts that a key read returned. `sync_pq_transparent_account` skips keys whose checkpoint is already at the tip. Once scanning caught up below a tip that discovery had already read, `finish_discovery` (`librustzcash/zcash_client_sqlite/src/wallet/pq_transparent/discovery.rs:133`) completed without checking settlement. `highest_settled` stayed `None` and the window froze. This breaks settlement-1 and settlement-3.

**Fix.** `finish_discovery` first calls `settle_receipts` (`discovery.rs:140`, defined at `:402`). It walks the scanned chain once, from the tip down to the deepest stored receipt above the highest settled index, and finds the lowest block that links to the tip (`Unsettled::linked_from`, `pq_transparent.rs:41`). The highest index with a receipt at or above that block, and at least 1,000 blocks below the tip, settles. A walk for each receipt would read the blocks between it and the tip again: in a test build, 100 receipts below a gap 50,000 blocks under the tip took 1.3 s that way and take 18 ms now. `commit_key_history` now only records receipts and the checkpoint (`discovery.rs:372`), so settlement has one call site.

**Test.**
- `completing_discovery_at_the_same_tip_settles_a_payment_scanned_since` (`tests/settlement.rs:535`) reads every key at a tip whose lower blocks are unscanned, scans them, and calls `finish_discovery` at the same tip. It asserts `highest_settled == Some(0)`, the same `Provision(W..W+1)` request on a repeat call, and `Complete` once the key is provisioned and read. It fails before the fix with `left: None, right: Some(PqKeyIndex(0))`.
- `completion_settles_the_highest_index_whose_payment_links_to_the_tip` (`:585`) stores payments to indices 1, 2 and 5. Nothing settles while the block above index 2's payment names a foreign parent or index 2's block is missing. Index 2 settles when only the block below it is missing.

All pass with the fix.

**Reproducer.** `zips45-settle/reproducers/bug4_settlement1_stale_checkpoint_never_settles.bin` (29 B), target #34 `pq_adversarial_server`. Found live on the cloud as `crash-a5cd0272`.

**Commit.** 2ca224d4
</details>

<details>
<summary><b>FF-COMMON-04 (wallet half)</b> · Medium · A v3 PCZT accepts a key origin at or beyond 2^31</summary>

**Problem.** `Pczt::validate` (`librustzcash/pczt/src/v3/mod.rs:232`), which `from_parts` and `parse` both run, never checked the account or key index of a PQ transparent key origin. Common at the pinned rev `3ac4908` has no range check in its section parser either. A wallet could build a request with `set_key_origin(account = 2^31)` in memory and pass it to a signer. This breaks transaction-9.

**Fix.** `validate` refuses any PQ input or output origin whose account or key index is at least 2^31, with the new `v3::Error::InvalidKeyOrigin` (`mod.rs:284-290`). The Common half is zakura-core/common#852.

**Test.** `a_key_origin_beyond_the_hardened_range_is_refused` (`pczt/src/v3/tests.rs`) covers inputs and outputs. `(2^31-1, 2^31-1)` builds and parses. `(2^31, 0)`, `(0, 2^31)` and `(MAX, MAX)` are refused by `from_parts`, and by `parse` after an in-memory change. It fails before the fix because `from_parts` returned `Ok`, and passes with it.

**Reproducer.** `zips45-pczt/artifacts/repro_defect_pczt3_tx9_inmem_key_origin.bin`, target #32 `pczt_hostile_host_signer`.

**Commit.** 101fa5aa
</details>

<details>
<summary><b>FF-WL-04</b> · Medium · <code>SeedPqSigner::new</code> accepts a seed outside 32..=252 bytes</summary>

**Problem.** `SeedPqSigner::new` (`zakura/pq-keys/src/signer.rs:228`) checked only NU8 activation. A 31-byte or 253-byte seed failed only when a key was derived, so empty requests (`keygen_public(0..0)`, `sign_spend(&[])`) succeeded with an invalid seed. This breaks key-3.

**Fix.** `new` computes the ZIP 32 seed fingerprint and returns `PqSignerError::InvalidSeedLength` when that fails (`signer.rs:236`). The signer keeps the fingerprint, so `provision_keys` no longer repeats the check.

**Test.** `signer_refuses_a_seed_outside_the_zip_32_lengths` asserts `InvalidSeedLength` for lengths 0, 31 and 253, and that `derive_pq_key_material` refuses the same seeds with `DerivationError::Zip32(SeedInvalid)`. For 32 and 252 it asserts that provisioning returns the seed's fingerprint and one key. It fails before the fix and passes with it.

**Reproducer.** `zips45-edge/artifacts/reproducers/repro_03_key3_signer_seed_len.bin`, target #36 `uivk_context_and_device_host`.

**Commit.** 3af1416d
</details>

<details>
<summary><b>FF-WL-R1</b> · Medium · Found in review · Legacy change paid an issued index beyond a window that a withdrawn settlement moved back</summary>

**Problem.** `current_receiver` (`librustzcash/zcash_client_sqlite/src/wallet/pq_transparent/change.rs:118` at `5d810e73`) picked legacy change from the lowest issued index that is unpaid and not held, up to the pool's issued end. Main's change policy (`cc5ecfda`) brought this function in. After FF-WL-03 withdraws a settlement, the window's end moves back but the issued end stays, so issued indices can lie at or beyond the window's end. Legacy change then paid one of them. A restore does not watch that index until the payment settles again, so the change was out of a restore's reach meanwhile. The wallet docs (rule 7) say the change key is the lowest issued index *in the window*. This breaks settlement-3.

**Fix.** The search stops at `min(issued_end, discovery_end)` (`change.rs:120`). With every index below the window's end paid, the payment adds a PQ transparent coin and pays change back to its key, as with a full window. The other `issued_end` readers already stay inside the window or only refuse: `skip_held` caps at the window, `require_unshared_fresh_keys` refuses, and `record_signed` goes through `from_parts`, which refuses a window that is too large.

**Test.** `legacy_change_takes_no_index_beyond_a_window_that_moved_back` issues index 10 under a settlement, withdraws the settlement as `invalidate_above` does, and drafts a legacy payment. It asserts that the payment spends one PQ coin and pays change back to that coin's key. It fails before the fix with `left: 0, right: 1` (no PQ coin added; change went to index 10) and passes with it.

**Reproducer.** None; found in review after merging main. The test is the reproducer.

**Commit.** a77fdf60
</details>

## Decisions for review

- **FF-WL-01 keeps deleted keys.** The database keeps the public key and count of every key of a deleted account that has signed. Those keys are already on chain. Counts come back only on reimport into the same database.
- **FF-WL-02/05 cost.** Discovery completion walks the scanned chain once, from the tip down to the deepest unsettled receipt, so each check reads every block in that range once however many receipts there are. The FF-WL-02 commit alone, cherry-picked onto #470, still walks once per receipt in `commit_key_history`.
- **FF-WL-03 withdrawal.** It resets `highest_settled` to NULL, not to the next settled index; discovery restores it at the next completion. The wallet does not record which payment settled an index, so it can withdraw more than needed. `PqPoolState::from_parts` now accepts more states, and `issue` reuse is bounded by the window's end; both are public pq-keys behaviour changes. A server that drops a receipt without a rewind does not withdraw a settlement.
- **FF-WL-05 settlement point.** Settlement moved from `commit_key_history` to `finish_discovery`, which now takes a `tip` argument (`pub(super)`). A sync that aborts settles nothing.
- **FF-COMMON-04 public API.** `v3::Error::InvalidKeyOrigin` is a new variant on an enum that is not `non_exhaustive`. v3 is still Unreleased in the pczt CHANGELOG.
- **FF-WL-04 behaviour.** `SeedPqSigner::new` now refuses a bad seed when it opens instead of on the first derivation.
- **Next Common bump.** zakura-core/common#852 makes `set_key_origin` return a `Result`. The wallet calls it at `zcash_client_backend/src/pq_transparent/payment.rs:401,413` and in `pczt/src/v3/tests.rs`, so those calls need updating when the wallet moves to that Common.

## Verification

All runs used `CXXFLAGS="-include cstdint"`, on `5d810e73` unless noted.

- `cargo fmt --all -- --check` passes.
- Clippy `--no-deps --all-targets` on `zakura-client-sqlite` and `zakura-client-backend` (features `orchard,transparent-inputs,test-dependencies,unstable`) exits 0; every remaining warning comes from commits already on main. Clippy on `zakura-pq-keys` and `zakura-pczt` is clean. Clippy on sqlite is clean for `a77fdf60`.
- `zakura-pq-keys` 43 (main added 3, and all key-deriving tests pass with main's derivation) and `zakura-pczt` 28 + 4 pass.
- `zakura-client-backend`: 188 + 9 + 2 + 2 (2 ignored) + 2 pass.
- `zakura-client-sqlite`: 1368 pass with 6 ignored, plus 4 with 1 ignored. Before the merge, on `3af1416d`: 1362 and 4.
- On `a77fdf60`: the 95 PQ transparent lib tests pass, the new one included. The full sqlite suite runs in CI.
- Each new regression test was seen to fail for the reported reason before its fix.

## CI

`check-published-wallet-upgrades` fails because the published `zakura-pczt` 0.2.0-alpha.1 does not compile in the check's probe (`ok_or` on a `Result` in `apply_binding_signature`). Main fails the same way (run 47780880155), so this PR does not cause it. The probe builds that writer against Common 7.0.0-alpha.5 crates from main's lockfile; #499 pins the writer's whole Common family and fixes the check.

## Runs after posting

- Replay each reproducer and its corpus against this branch: #34 `pq_adversarial_server` (bug1, bug2, bug4 and crash-a5cd0272), #35 `wallet_budget_real`, #32 `pczt_hostile_host_signer`, #36 `uivk_context_and_device_host`.
- Mutation testing on `settlement()`, `invalidate_above` and `settle_receipts`.


## Related fuzz-fix PRs

One batched PR per repository, from the same campaign:

- zakura-core/common#852 (FF-COMMON-01..07; 06 blocked on a Bonsai release)
- zakura-core/wallet-libraries#489 (FF-WL-01..05, wallet half of FF-COMMON-04)
- valargroup/bonsai#57 (FF-BONSAI-04/05, FF-LEDGER-PR28-01..04)
- valargroup/keystone3-firmware#47 (FF-FW-01..03)
- valargroup/zips#52 (FF-SPEC-01, Ironwood refusal text)
