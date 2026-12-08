# TODOs: test failures and fuzz bugs from the December 6–7 run

Status re-checked against GitHub on 2026-12-08 at 01:46 UTC (2026-12-07 19:46 CST). `bonsai#57` was restacked onto `#28` at 21:08 UTC (Ledger fixes only; checked-signer fixes moved to `evan/fuzz-fixes-checked`), `bonsai#68` merged (`20:09Z`), `bonsai#70` merged (`01:42Z`, replacing `#25`), and `wallet-libraries#489` became `CONFLICTING` after new `main` merges (`#482`, `#496`, `#497`, `#504`, `#505`, `#507`).

This file holds one checkbox per failing test and one per fuzz finding from the overnight run. The detail stays in the sources: the failure ledger (`../test-batches/failures.md` in the planning workspace), the [fuzz findings index](README.md), the [fix-PR notes](fixes.md) and the [replay queue](pipeline-queue.md). The original 18 failures from Common #832 and Zakura #2934 stay in [prio-README.md](prio-README.md); section 6 lists only their open items.

A checkbox closes when the fix merges and the test or reproducer passes on a head that contains the fix. For a ledger row, also fill in the ledger's "Closed by" column.

## 1. Pull requests from the run

Fuzz-fix PRs, one per repository:

| PR | State | Base | CI | Fixes |
|---|---|---|---|---|
| [common#852] | draft | `agent/fuzz-fixes-base` (main + #828 + #848) | green on `47779411168`; rerun `47936691793` hit a 60m timeout on `thumbv7em-none-eabihf` | FF-COMMON-01..05, 07 |
| [wallet-libraries#489] | draft (**`CONFLICTING`**) | main, from the fork | 43 Verify checks passed on `a77fdf60`; `check-published-wallet-upgrades` fails (fix in `#499`); needs fresh merge of `main` | FF-WL-01..05, FF-WL-R1, wallet half of FF-COMMON-04 |
| [bonsai#57] | open, not draft | `evan/bf-s12-ledger-real-messages` (`#28`) | green (`726b7fc`, all 10 jobs pass) | FF-LEDGER-PR28-01..04 *(FF-BONSAI-04, 05, R1 split to `evan/fuzz-fixes-checked` `38fbf14` for post-launch `#23`)* |
| [keystone3-firmware#47] | **merged** 17:54 UTC into #45's branch | `adam/bonsai-keystone-qr-signing` | green | FF-FW-01..03, FF-FW-R1 |
| [zips#52] | draft | #45's branch | `render` fails on an apt timeout; [zips#50] fixes it | FF-SPEC-01, R1, R2; FF-FW-03 text |

Test-only PRs:

| PR | State | Base now | CI | Failing tests |
|---|---|---|---|---|
| [bonsai#61] scheme | draft | `evan/fix-trace-clock` ([bonsai#68]) | only the Socket checks ran after the restack | 2, fixed by #68 |
| [bonsai#63] checked release | draft | `evan/fuzz-fixes` ([bonsai#57]) | green | 2 in the PR body; see 5.2 |
| [bonsai#65] vector files | draft | `evan/tests-scheme` (#61) | the ZIP-citation job fails | 1 left |
| [bonsai#55] Ledger app | draft | `evan/bf-s12-ledger-real-messages` ([bonsai#28]) | "App built for the host" does not compile | 10 rows |
| [wallet-libraries#490] | draft | main | 13 jobs fail, all on known findings | 23, plus 7 on stacked branches |
| [keystone3-firmware#48] | draft | #43 | 2 jobs fail, both on known findings | 6 |
| [lightwalletd#12] (replaces closed #4) | draft | zcashlabs `main` | no working CI | 0 |
| [common#832] | draft | main at `1db3cfaa3` (Dec 6) | stale | 10 historical |

Follow-up PRs from Dec 7–8: [bonsai#68] (**merged** `20:09Z`) fixes bonsai#58; [bonsai#70] (**merged** `01:42Z`) ports single-pass secret erasure onto `main`, replacing closed `#25`; [wallet-libraries#499] fixes the published-upgrades check (draft, green).

## 2. Land the fuzz-fix PRs

- [ ] **common#852.** Review the six fix commits. Retarget it to main after #828 merges; #833 and #848 have already merged.
- [ ] **wallet-libraries#489.** Merge #499, then merge current `main` (which now includes `#482`, `#496`, `#497`, `#504`, `#505`, `#507`) into `#489` to resolve conflicts and clear `check-published-wallet-upgrades`. Add "Fixes #484" to the body, because FF-WL-04 is wallet#484. Review the commits after `3887db8f`, and `a77fdf60`.
- [ ] **bonsai#57.** Review the four Ledger commits (`69244c2..726b7fc`, stacked on `#28`, CI green). Link bonsai#51, because FF-LEDGER-PR28-01, -03 and -04 are its wipe rows. Retarget to `main` after `#28` merges. (`FF-BONSAI-04`, `05`, `R1` now wait with deferred `#23` on `evan/fuzz-fixes-checked` `38fbf14`.)
- [ ] **keystone3-firmware#47.** It merged into #45's branch, not #43. Confirm that the four fixes ship when #45 lands. #43 still has all three bugs.
- [ ] **zips#52.** Review the four commits. Merge zips#50 so `render` passes.
- [ ] **Wallet's next Common bump.** #852 makes `set_key_origin` return a `Result`. Update the wallet calls at `payment.rs:401,413` and in `pczt/src/v3/tests.rs`.

## 3. Fuzz findings

### 3.1 Findings with a fix commit

- [ ] **FF-FW-03** (critical): the Keystone review hid an Ironwood value balance. keystone#47 `6b0b29c` refuses every Ironwood bundle. Decide: refuse every bundle (current) or display shielded outputs later.
- [ ] **FF-LEDGER-PR28-01** (high): SK.seed and SK.prf copies survive in enum padding. bonsai#57.
- [ ] **FF-COMMON-01** (high): v6 bundle decode accepts what encode refuses. common#852 `3a0c7b3eb`.
- [ ] **FF-COMMON-02** (high): the checked signer shows a spoofed or negative fee. common#852 `bc1c78221`.
- [ ] **FF-COMMON-05** (high): a refused batch keeps earlier signatures. common#852 `12b701d2c`.
- [ ] **FF-WL-01** (high): delete and reimport resets every signature count. wallet#489 `c44d015b`.
- [ ] **FF-WL-02** (high): a deep reorganization settles on replaced blocks. wallet#489 `ded7529d`. zips#52's FF-SPEC-R1 tightens the ZIP rule to match. Decide whether that normative change stays.
- [ ] **FF-WL-03** (high): a settlement survives a reorganization. wallet#489 `d6add022`. Decide: withdraw to NULL (current) or to the next settled index. Decide whether issued receivers may lie beyond a withdrawn window ([fixes.md](fixes.md) decision 8).
- [ ] **FF-WL-05** (high): a re-sync at an unchanged tip never settles. wallet#489 `2ca224d4`.
- [ ] **FF-FW-01** (high): the device skips existing signatures. keystone#47 `08841ef`. Decide the legacy final-`script_sig` sibling: ECDSA on the device, or refuse finalized legacy retries.
- [ ] **FF-COMMON-03** (medium): a PQ-then-legacy duplicate outpoint builds and signs. common#852 `87e9a370f`.
- [ ] **FF-COMMON-04** (medium): an in-memory key origin of 2^31 or more reaches the signer. common#852 `970b8b747`; wallet half in wallet#489 `101fa5aa`.
- [ ] **FF-COMMON-07** (medium): UFVK and UIVK accept opaque known typecodes. common#852 `7fb3fb790`.
- [ ] **FF-FW-02** (medium): the reply bound reserves 7,816 bytes, not 7,814. keystone#47 `68cf60c`.
- [ ] **FF-BONSAI-04** (medium, low in fix review): the prepared hash state sits outside the key-material digest. `evan/fuzz-fixes-checked` (`f0d731a`, deferred with `#23`). Decide: keep the top tree out of the digest (current) or add a full-tree digest (about 33 ms per custody check).
- [ ] **FF-WL-04** (medium): the signer accepts a seed outside 32 to 252 bytes. wallet#489 `3af1416d`; issue wallet#484.
- [ ] **FF-LEDGER-PR28-02** (medium): an oversized Start skips the wipe. bonsai#57 `d7aa980`; issue bonsai#52. Decide: a Start with nonzero P1/P2, or a Setup of the wrong length, still leaves the signature in progress.
- [ ] **FF-LEDGER-PR28-03** (low–medium): the piece buffer keeps a residual tail at EOF. bonsai#57 `9bd8bb0`.
- [ ] **FF-LEDGER-PR28-04** (low): `Signer` has no `Drop`. bonsai#57 `726b7fc`.
- [ ] **FF-BONSAI-05** (low): the `Secret` fault hook taps discarded bytes (drops 96/256 = 37.5%). `evan/fuzz-fixes-checked` (`613d11d`, deferred with `#23`). #23 still has the defect; decide whether to cherry-pick the fix into #23.
- [ ] **FF-SPEC-01** (low): budget-12's pass condition charges a restored copy. zips#52 `c2d81714`.
- [ ] **Review-round findings:** FF-WL-R1 (wallet#489 `a77fdf60`), FF-BONSAI-R1 (`evan/fuzz-fixes-checked` `31c06bb`, deferred with `#23`), FF-FW-R1 (keystone#47 `4da6307`, merged into `#45`), FF-SPEC-R1 (`zips#52` `5d48c728`), FF-SPEC-R2 (`zips#52` `f9eb9ba0`).

### 3.2 Findings with no fix commit

- [ ] **FF-COMMON-06** (high): Common's checked signer accepts non-canonical Bonsai signatures. Blocked: Common needs a `zpq-blake2-160` release that exports `is_canonical`, which bonsai#23 adds. Decide whether `checked_signer` refuses consensus-valid non-canonical existing signatures.
- [ ] **FF-COMMON-08** (low): Common accepts a v7 coinbase `blockHeight` above 2^31 − 1, and Zakura rejects it at parse time. No issue exists. Decide the boundary, then file a Common issue or a ZIP 248 note.
- [ ] **FF-BONSAI-03 on the K2/W1 candidates**: fixed on 0.4.0, but the bonsai#27 review candidates still panic. Fix it in whichever candidate is chosen.

### 3.3 Known gaps the fuzzers confirmed

These predate the run. Each needs an issue or a fix PR before it counts as tracked.

Common:

- [ ] common-2 and common-3 (unchecked `script_sig`, duplicate prevouts in a PCZT): common#828.
- [ ] common-5 (UFVK and UIVK `0x04`, `subsumes`): common#816 and #834, both drafts.
- [ ] common-7's 43-byte `Unknown(0x03)` to Orchard normalization on round trip: check it against merged #848.
- [ ] address-11 and transaction-10: `PqTxOut` represents only scheme `0x01`, and `PqOutput::committing_to` checks size only. No issue.
- [ ] The builder accepts two legacy inputs at one outpoint (noted in #852). No issue.

Wallet (budget-3, -7 and -9 are also failing stacked tests in 5.6):

- [ ] budget-9, exit reserve: an exhausted key is still issued as a receiver and as change. No fix.
- [ ] budget-7, batch reservation: input 0 signs before input 1 is found exhausted. No fix.
- [ ] budget-3 and budget-11, saved replies: an unchanged retry charges and signs twice. No fix.
- [ ] budget-12 and key-6: `CHECK(profile = 0)` blocks `HighVolume`. No issue.
- [ ] budget-5: a SQLite backup and restore rolls the count back. The key-wide budget is wallet#487.
- [ ] budget-10: after expiry + 1,001, #470 deletes signed proposals and allows a re-sign. Recheck once #469 lands.
- [ ] settlement-5: issuance ignores the server's PQ capability. wallet#486.
- [ ] settlement-6: the server lies about the mined height. zips#47 (wallet-only, not release-blocking).
- [ ] key-5: no dual-`PK.root` check before export. No issue.
- [ ] address-9 and address-10: no PQ UIVK export and no `import_account_uivk`. No issue.
- [ ] address-11: `Destination::from_payment_address` rejects scheme `0x7f`, and `payment.rs:196-201` checks shielded receivers before expiry. No issue.

Bonsai and devices:

- [ ] release-10, coherent dual-pass fault: bonsai#59. Answer scheme-testing-44: record the exclusion or close the class.
- [ ] Stack residue from RustCrypto `blake2` and the keyed-state wipes (#28 evaluation Finding 2, device-testing-9). Not ported.
- [ ] Ledger PR28-HE-B2, single-pass `0x29 Fill` tree grafting (49 of 53 chains differ). Check whether bonsai#56 or #60 covers it; file an issue if neither does.
- [ ] Ledger releases pieces before verification (release-12, device-3): bonsai#53. No fix.
- [ ] Ledger `0x24` refuses the 61-byte `(K1, K2, S, mode)` import and hardcodes Regular (device-4). No issue.
- [ ] Keystone pin: #45's lockfile has `zpq-blake2-160` 0.4.0-rc.1 and still `zpq-sha2-160` 0.2.0. Confirm the signer path uses BLAKE2.

lightwalletd, from the local strict run ([additional-failures.md](additional-failures.md)):

- [ ] v7 lock-time framing and the 32- vs 33-byte receiver width on the archived Go pin. Check both against zcashlabs `main`.

## 4. Replays, campaign resume and mutation runs

Evan runs these on a remote host ([pipeline-queue.md](pipeline-queue.md)). Nothing here gates the PRs.

- [ ] Step 1: pick a host, and point a copy of `pins.toml` at the fix heads.
- [ ] Step 2: update the harnesses. #32 handles the `set_key_origin` `Result`. The wallet harnesses rederive keys for main's derivation. Re-vendor `cand-blake2-040` from bonsai#57 and relax the top-tree assertion. Update the `Site::Digits` oracle. The Ledger wrap calls `signer.start` first and moves to BLAKE2. The Keystone wrap moves to `review` and `sign`.
- [ ] Step 3: replay every reproducer. Expected results are in the queue; FF-COMMON-06 still fails.
- [ ] Step 4: resume targets #13 and #32–#38 on the fix heads.
- [ ] Step 5: build the Ledger app, run Speculos and a device; build the Keystone firmware.
- [ ] Step 6: run the mutation passes, capped with `systemd-run` MemoryMax.
- [ ] Fold each failure into its finding's commit. A new bug gets an `FF-<REPO>-R<n>` commit.

## 5. Test failures from the batch PRs

One checkbox per row of the [failure ledger](../test-batches/failures.md).

### 5.1 bonsai#61 (scheme)

- [ ] `time_f_survives_a_clock_that_steps_backwards` and `time_t_survives_a_clock_that_steps_backwards` (bonsai#58). bonsai#68 fixes both. #65 merges #68 and passes "Library tests with tracing". Merge #68, retarget #61 to main, and remove the two rows from #61's "Expected failures".

### 5.2 bonsai#63 (checked release)

- [ ] `every_secret_fault_changes_the_derived_secret` (#23's `Secret` hook, the same defect as FF-BONSAI-05). #63 now sits on bonsai#57, which fixes the hook, and its CI passes. Confirm, then update #63's body.
- [ ] `key_generation_frees_no_secret_and_takes_the_secret_without_a_copy` (bonsai#62). #63 now carries product commit `06d3a7caa`, which changes `src/sign.rs` and `src/api_surface.rs`. The batch rules keep product code out of test-only PRs. Move the commit to a fix PR, or accept it in #63. Answer whether #62 is release-blocking.

### 5.3 bonsai#65 (vector files)

- [ ] vector-testing-9, the `kat.json` header (bonsai#66). `cdedabe7d` writes the header, and the check passes. Close #66 when #65 merges.
- [ ] vector-testing-14: the ZIP cites no release tag and no file hash. It needs a Bonsai tag (0.4.0-rc.1 has none) and a ZIP edit.

### 5.4 bonsai#55 (Ledger app)

- [ ] Fix the compile break. After the restack onto #28, "App built for the host" fails with `cannot find function message in module fixture`.
- [ ] device-testing-1 and -2 (36-byte message limit). #28 fixes them. Confirm once the build compiles.
- [ ] device-testing-3: a rejected `0x25` leaves the stream live (bonsai#52). bonsai#57 fixes the oversized Start. Malformed P1/P2 stays open (3.1).
- [ ] device-testing-5 to -8, wipes (bonsai#51). bonsai#57 fixes them (FF-LEDGER-PR28-01, -03, -04). Confirm on a head with #57.
- [ ] device-testing-9: keyed BLAKE2b state stays on the stack (bonsai#51). Not fixed; #28 evaluation Finding 2.
- [ ] device-testing-11: pieces leave before the last counter search (bonsai#53). No fix PR.
- [ ] device-testing-19: the bench counters wrap (bonsai#54). No fix PR; it needs a saturating add.

### 5.5 wallet-libraries#490 (on main)

- [ ] `the_bonsai_call_site_is_checked`: needs a Bonsai release with checked calls (bonsai#23, #42) and the wallet's move to it (wallet#478).
- [ ] `a_signer_signs_only_its_own_spend_context`: wallet#463.
- [ ] `the_signer_refuses_a_seed_outside_32_to_252_bytes` (wallet#484): wallet#489 `3af1416d`.
- [ ] `secret_holders_zeroize_on_drop`: wallet#463 and bonsai#25.
- [ ] `a_host_that_lowers_a_payment_gets_no_signature`, `an_input_labelled_with_another_keys_origin_gets_no_signature`, `a_bad_input_at_any_index_stops_every_signature` and `a_key_origin_at_2_31_is_refused`: wallet#465 with common#828. wallet#489 also fixes the key-origin case.
- [ ] `recipient_outputs_below_the_relay_dust_floor_are_refused` and `change_below_the_relay_dust_floor_is_never_created` (wallet#485): no fix PR. Decide whether change below the floor folds into the fee or refuses the payment.
- [ ] `no_receiver_is_issued_while_the_index_cannot_report_payments` (wallet#486): no fix PR.
- [ ] `a_coinbase_coin_is_spent_only_into_a_shielded_pool` (wallet#493): no fix PR.
- [ ] `a_payment_never_has_more_pq_inputs_than_a_block_holds` (wallet#494): no fix PR.
- [ ] Seven derivation tests (wallet#500): wallet#482 adds the scope level.
- [ ] `a_signer_refuses_mainnet_while_the_constants_are_provisional` (wallet#503): wallet#463.
- [ ] `pq_change_pays_an_internal_key_receiver` (wallet#501): waits on zcash/zips#1521's consolidated proposal (wallet#483).
- [ ] `a_payment_settles_at_one_hundred_confirmations` (wallet#502): wallet#483.

### 5.6 Wallet branches stacked on fix PRs

- [ ] `evan/tests-on-469`, `deleting_and_reimporting_an_account_keeps_its_counts`: FF-WL-01, fixed by wallet#489.
- [ ] `evan/tests-on-469`, `an_unchanged_retry_returns_the_saved_signature`: the budget-3/11 gap. No fix.
- [ ] `evan/tests-on-469`, `a_batch_with_an_exhausted_key_signs_no_input`: the budget-7 gap. No fix.
- [ ] `evan/tests-on-469`, `an_exhausted_key_is_not_issued_and_gets_no_change`: the budget-9 gap. No fix.
- [ ] `evan/tests-on-465`, the `tests/legacy_reservations.rs` build break: commit `7485102b`. Fold it into #465.
- [ ] `evan/tests-on-470`, `a_reorganization_after_settlement_unsettles_until_the_branch_is_scanned`: FF-WL-03, fixed by wallet#489.
- [ ] `evan/tests-on-470`, `a_sync_after_the_chain_is_scanned_settles_a_payment_read_before`: FF-WL-05, fixed by wallet#489.
- [ ] Run the three stacked branches against #489's head, and decide where they land.

### 5.7 keystone3-firmware#48 (on #43)

- [ ] Retarget #48 to #45's branch, which now holds keystone#47's fixes, and rerun it.
- [ ] device-testing-34 and -41 (7,816-byte reserve): FF-FW-02, fixed by #47.
- [ ] device-testing-36 (bad existing signature or final script): FF-FW-01, fixed by #47 for PQ inputs. The legacy sibling stays open.
- [ ] device-testing-38 (keys differ from the wallet's) and release-testing-3 (two tests, vector 130): revision skew. #43 derives with the old context and resolves SHA-2 0.2.0. Recheck on #45.

### 5.8 lightwalletd

- [ ] indexer-testing-4: `pqaddress.Encode` panics on an undefined format. No input reaches it on zcashlabs `main`. Decide whether to fix it or accept it.
- [x] indexer-testing-16, -20, -25 and -26: fixed on zcashlabs `main` (#5, #7).
- [ ] Review lightwalletd#12 (row 18). Decide whether to close lightwalletd#2, whose fix is on `main` as `42d430e`.

### 5.9 Release auditor

- [ ] release-testing-1: 20 of 38 comparisons fail (Keystone on SHA-2 0.2.0, two Common revisions, group ID `0xFFFFFFF7` against `0x8787A320`). Rerun after the Keystone repin and [common#844].

## 6. Original failures (Common #832, Zakura #2934)

All 8 Zakura fixes have merged. Seven Common fix PRs have merged (#824, #825, #827, #829, #833, #835, #848). [prio-README.md](prio-README.md) has the detail.

- [ ] Refresh common#832 against main. Its CI dates from Dec 6 at `1db3cfaa3`.
- [ ] Land the open Common fix PRs: #828 (common-14, repeated PQ outpoint in the builder) and #816 and #834 (viewing keys).
- [ ] Check whether to close the issues whose fixes merged: common#839, #841 and #842 (fixed by #827, #825 and #824), and #849 (fixed by #833). [zakura#2945] tracks the node's Common pin for #824, #825 and #827. common#843 and #845 still wait on #834.
- [ ] Honest-peer penalty at NU8 (N-B5, D-16): decide whether a valid relay may incur a penalty.

## 7. Findings from the negative-control tests

Evan's Codex tests in bonsai#55 and #61 assert that these attacks work. [crypt-analysis](crypt-analysis/README.md) tracks them.

- [ ] bonsai#56 (a faulted WOTS pool and partial Ledger output complete a signature), bonsai#59 (repeatable coherent faults), bonsai#60 (Ledger cross-operation splicing), wallet#487 (key-wide budget across copies), wallet#488 (bind the Bonsai parameter revision into derivation).
- [ ] Decide whether these tests stay negative controls or invert to assert the rule ([batch README](../test-batches/README.md), devices question 13a).

[common#832]: https://github.com/zakura-core/common/pull/832
[common#844]: https://github.com/zakura-core/common/issues/844
[common#852]: https://github.com/zakura-core/common/pull/852
[wallet-libraries#489]: https://github.com/zakura-core/wallet-libraries/pull/489
[wallet-libraries#490]: https://github.com/zakura-core/wallet-libraries/pull/490
[wallet-libraries#499]: https://github.com/zakura-core/wallet-libraries/pull/499
[bonsai#28]: https://github.com/valargroup/bonsai/pull/28
[bonsai#55]: https://github.com/valargroup/bonsai/pull/55
[bonsai#57]: https://github.com/valargroup/bonsai/pull/57
[bonsai#61]: https://github.com/valargroup/bonsai/pull/61
[bonsai#63]: https://github.com/valargroup/bonsai/pull/63
[bonsai#65]: https://github.com/valargroup/bonsai/pull/65
[bonsai#68]: https://github.com/valargroup/bonsai/pull/68
[bonsai#70]: https://github.com/valargroup/bonsai/pull/70
[keystone3-firmware#47]: https://github.com/valargroup/keystone3-firmware/pull/47
[keystone3-firmware#48]: https://github.com/valargroup/keystone3-firmware/pull/48
[zips#50]: https://github.com/valargroup/zips/pull/50
[zips#52]: https://github.com/valargroup/zips/pull/52
[lightwalletd#12]: https://github.com/zcashlabs/lightwalletd/pull/12
[zakura#2945]: https://github.com/zakura-core/zakura/issues/2945
