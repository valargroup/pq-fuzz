# Batched fuzz-fix PRs (2026-12-07)

Goal: one draft PR per repository with every open fuzz finding fixed, one commit per fix. Each PR body has a toggle per fix. Inline review comments point at the important lines.

Findings come from [README.md](README.md) and the per-repository files. Fixed findings (`FF-BONSAI-01`, `FF-BONSAI-02`, and `FF-BONSAI-03` on 0.4.0) get no commit.

## Base strategy

The buggy code sits on open PR branches, not on main, so each batched PR needs a base that contains those branches.

| Repository | Findings | Base | PR target |
|---|---|---|---|
| `zakura-core/common` | `FF-COMMON-01`..`07` | `agent/fuzz-fixes-base` (renamed from `evan/fuzz-fixes-base` so CI runs) = main `28a1c5ae5` + #828 `675518a5f` + #848 `f8e84376f` (#833 below it). Both merge cleanly. | `agent/fuzz-fixes-base`, so the diff shows the fixes only. Retarget to main after #828, #833 and #848 merge. |
| `zakura-core/wallet-libraries` | `FF-WL-01`..`05`, wallet half of `FF-COMMON-04` | main `1d39fed4` + #469 + #470. #463 and #465 were not needed: `SeedPqSigner::new` and `Pczt::from_parts` exist on main. | main, from the `evan-forbes` fork. evan-forbes cannot push a base branch upstream. The diff includes the merged PRs until they land. |
| `valargroup/bonsai` | `FF-LEDGER-PR28-01`..`04` (in `#57`); `FF-BONSAI-04`, `FF-BONSAI-05`, `FF-BONSAI-R1` (split to `evan/fuzz-fixes-checked`) | `#28` `ca56c40` (`evan/bf-s12-ledger-real-messages`). Previously `evan/fuzz-fixes-base` (#25 + #28); restacked at 21:08 UTC after `#23` was deferred post-launch and `#25` was closed/replaced by `#70` (**merged** `2026-12-08T01:42Z`). | `evan/bf-s12-ledger-real-messages` (`#28`); retarget to `main` after `#28` merges. |
| `valargroup/keystone3-firmware` | `FF-FW-01`..`03` | #45 `adam/bonsai-keystone-qr-signing` `0936a55`: #45 rewrote `Request::authorize` into `review`/`sign`, so fixes against #43 would not apply. All three bugs also exist on #43. | #45's branch. |
| `valargroup/zips` | `FF-SPEC-01` | #45 `evan/pq-wallet-zip`. | `evan/pq-wallet-zip`. |

Each fix commit is self-contained, so it can also be cherry-picked onto its source PR if Evan prefers to fold the fixes in.

## Status (re-checked live 2026-12-08 01:46 UTC)

Open work for every finding is in [failures-and-fuzz-todos.md](failures-and-fuzz-todos.md).

| Repository | Branch | PR | State |
|---|---|---|---|
| common | `evan/fuzz-fixes` (`7fb3fb790`, on `agent/fuzz-fixes-base` `cab2186ff`) | [zakura-core/common#852](https://github.com/zakura-core/common/pull/852) | draft open, `MERGEABLE`, inline comments posted; FF-COMMON-06 blocked; rerun `47936691793` (`22:41Z`) failed `test success` due to a 60m timeout on `thumbv7em-none-eabihf` (previous run on identical SHA was green) |
| wallet-libraries | `evan-forbes:evan/fuzz-fixes` (`a77fdf60`: fixes on main + #469 + #470, then merge of main `3a4f48cc`, then FF-WL-R1) | [zakura-core/wallet-libraries#489](https://github.com/zakura-core/wallet-libraries/pull/489) | draft open, **`CONFLICTING` (`DIRTY`)** again after `main` merged `#482`, `#496`, `#497`, `#504`, `#505`, `#507`; Verify CI was green on `a77fdf60` |
| bonsai | `evan/fuzz-fixes` (`726b7fc`, restacked onto `#28` `ca56c40`); checked-signer fixes preserved on `evan/fuzz-fixes-checked` (`38fbf14`) | [valargroup/bonsai#57](https://github.com/valargroup/bonsai/pull/57) | open (marked ready), `MERGEABLE`, CI all green; now contains **only** Ledger `FF-LEDGER-PR28-01..04` (`#23` deferred post-launch; `#25` closed & replaced by `#70`, **merged** `2026-12-08T01:42Z`) |
| keystone3-firmware | `evan/fuzz-fixes` (`4da6307`, on #45 `0936a55`) | [valargroup/keystone3-firmware#47](https://github.com/valargroup/keystone3-firmware/pull/47) | **merged** into `#45`'s branch on 2026-12-07 (`17:54 UTC`); `#45` remains draft/open (`CLEAN`/`MERGEABLE`) |
| zips | `evan/fuzz-fixes-spec` (`f9eb9ba0`) | [valargroup/zips#52](https://github.com/valargroup/zips/pull/52) | draft open, `MERGEABLE`, inline comments posted; review round added R1/R2; `render` still fails on `#45` apt timeout (`#50` open) |

## CI on the posted heads (re-checked 2026-12-08 01:46 UTC)

- common#852: run `47779411168` (`08:21Z`) passed all CI and changelog checks; later rerun `47936691793` (`22:41Z`) on the identical commit `7fb3fb790` failed `test success` only because `librustzcash subset / Build thumbv7em-none-eabihf` hit a 60m runner timeout (`CANCELLED` at `23:41Z`).
- bonsai#57 (`726b7fc`, restacked onto `#28` at `21:08Z`): all 10 CI jobs and Socket checks pass (`MERGEABLE`/`CLEAN`), including "Firmware matches the reference signer" and "Thumb-2 matches Rust BLAKE2s before truncation".
- keystone#47: fmt and Socket checks pass; the repository runs no Rust test job on this PR.
- zips#52: `render` fails in "Export Nix store for caching" (apt solver timeout); #45 fails the same way, and #50 restores the cache guard.
- wallet#489 at `a77fdf60`: "Verify wallet libraries" passes (43 checks, including test-sqlite and test-pq-keys). `check-published-wallet-upgrades` fails because the probe builds the published `zakura-pczt` 0.2.0-alpha.1 against Common alpha.5 crates from main's lockfile; main fails the same way (run 47780880155; fix in draft #499, where the check passes in run 47864958041; see pipeline-queue.md).
- wallet#489 final-head evidence (run 47786838201 at `a77fdf60`): the full sqlite suite passed under every feature set. test-transparent ran 1369 (the 1368 local + FF-WL-R1), test-transparent-import 1390, test-pczt-wallet 1407, test-orchard and test-pq-transparent-regtest 945 each, and test-sqlite/test-default 483. `legacy_change_takes_no_index_beyond_a_window_that_moved_back ... ok` appears in the test-sqlite log. The published-upgrades failure is the same `could not compile zakura-pczt` as main's run 47780880155.
- zips#52 final-head evidence: render run 47774565361 at `f9eb9ba0` fails with apt `Solver timed out`. #45's latest render (47738632779) also fails. A rerun (attempt 2, 2026-12-07) failed the same way, so the timeout repeats on every run; Evan chose to leave it to #50.
- keystone#47 final-head evidence: the repo has no Rust test job. Locally at `4da6307`, approval 11 + keys 2 pass, plus fmt.
- After the review round: common#852 `7fb3fb790` CI green; bonsai#57 `38fbf14` CI green; keystone#47 `4da6307` fmt/Socket green (no Rust job); zips#52 `render` still has the #45 apt timeout.

## Pipelined runs (after posting)

Nothing here gates the PRs. The runnable queue, with fix heads, pin changes, harness edits, every reproducer and its expected result, is in [pipeline-queue.md](pipeline-queue.md). Status: queued; needs a remote host (ask Evan). The summary below predates the review round; pipeline-queue.md is current.

- Replay each minimized reproducer through its fuzz harness against the new heads (pins in `local-fuzz/pins.toml` must point at the fix branches).
- Resume the cloud campaign targets `#13`, `#32`, `#34`, `#35`, `#36`, `#38`, `#33`, `#37` on the fix heads.
- Harness updates needed first: #32 (`set_key_origin` now returns `Result`); #33/#37 re-vendor `cand-blake2-040` from bonsai#57 and relax the `TopTreeNode` and prepared-state assertions; #38's `ledger-pr28-wrap` must call `signer.start` before the length check; `keystone-signer-wrap` must move to `review`/`sign`.
- Ledger: Speculos `check_emulator.py`, a full `./ledger/build.sh nanosplus` image, and a device run.
- Mutation passes: bonsai `material_digest`/`derive_secrets`; wallet `settlement()`, `invalidate_above`, `settle_receipts`.

## Notes and decisions

- `FF-SPEC-01`: the cited line 1921 is line 1965 at `93a9d924`. budget-12's pass condition now says the restored copy signs up to its own copy share and is not charged for the other copy's spends. One commit, `c2d81714`.
- Keystone: details in [fixes/keystone.md](fixes/keystone.md). FF-FW-03 refuses every Ironwood bundle rather than displaying it. The legacy final-`script_sig` sibling of FF-FW-01 stays open (needs ECDSA on the device or refusing finalized legacy retries; Evan's call).
- zips#52 gained `76093bc7`: the wallet ZIP's two "moves Ironwood value" sentences now say the reference device refuses every Ironwood bundle, citing keystone3-firmware#47.
- Bonsai core: details in [fixes/bonsai.md](fixes/bonsai.md). FF-BONSAI-04 covers the prepared hash states; the top tree stays out of the digest on purpose (verification catches on-path changes, off-path changes never reach a signature).
- Common: details in [fixes/common.md](fixes/common.md). **FF-COMMON-06 has no commit.** `zpq-blake2-160` 0.3.0 exports no `is_canonical`, and a Common-side check would reimplement about 400 lines of Bonsai. Unblock: publish a 0.3.x with `is_canonical` (BLAKE2b parents, e.g. from `7cc87e8`) or move Common to 0.4.x. Open policy question: should `checked_signer` refuse non-canonical existing signatures, which are consensus-valid?
- Common API changes the wallet must absorb on its next Common bump: `set_key_origin` returns `Result` (wallet calls at `payment.rs:401,413`, `pczt/src/v3/tests.rs`).
- Wallet: details in [fixes/wallet-libraries.md](fixes/wallet-libraries.md). FF-WL-03 withdraws a settlement to NULL when a reorganization reaches the highest settled payment's 1,000-block span; it can over-withdraw and discovery re-settles. No proof-of-work checks (server trust out of scope, per 2026-12-06).

## Review round (2026-12-07): further test cases

Evan asked to review each PR for further test cases, debug any failure to its root cause, and repeat. Four agents run the loop on common#852, wallet#489, bonsai#57 and keystone#47. Tests fold into each finding's commit; new bugs get `FF-<REPO>-R<n>` commits. The branches get force-pushed with lease when each agent reports.

- zips#52 (reviewed directly): `5d48c728` FF-SPEC-R1 makes "Settlement" require parent-hash links from the payment up to the tip. The rule as written allowed FF-WL-02. `f9eb9ba0` FF-SPEC-R2 adds the fuzz-found cases to key-3, budget-8, transaction-7, transaction-9, settlement-3 and the fault selector.
- keystone#47 (done, force-pushed `a82349b`→`4da6307`): 26 new cases over three rounds; finding commits changed only `tests/approval.rs`. One failure: **FF-FW-R1**, the device signed input 0 (and every legacy input) before checking PQ input 1's key or single-key coin, so a bad later input cost a Bonsai signature. Fix: review refuses unsigned non-single-key coins; `sign` derives and checks every PQ key first. Left open: legacy keys still checked per input (needs HASH160); about 20 KB of derived key held per distinct index. Verified locally: approval 11, keys 2, fmt clean.
- bonsai#57 (done, force-pushed `2336d44`→`38fbf14`): four new tests, five widened. Two failures: (1) FF-BONSAI-04's second key-material check ran after verification, so a covered value changed between the checks gave `DoesNotVerify`, not `KeyMaterialChanged`. That is release-9's "between the two authentication points" case. Fixed in the FF-04 commit by moving the check before verification. (2) **FF-BONSAI-R1**: `Site::Digits` tapped the hash words, and selectors 31/191 flipped the leading bit that no digit reads. It now taps the digits. The FF-L03 toggle wording was corrected: mid-piece, the buffer still holds sent chunks. Verified locally: root 32+1+4+1+1, host-test 10, fmt clean. Open: malformed 0x24/0x25 commands (bad P1/P2, wrong Setup length) still leave the signature in progress.
- common#852 (done, force-pushed `b77110b39`→`7fb3fb790`): three new tests and four widened, covering FF-01 across all 13 branches, FF-02 `NullPrevout` with a zero-key-derivation assert plus a shielding positive control, FF-05 through `CheckedSigner::sign`, FF-03 whole-outpoint controls, and FF-07 at R0/R2 on Ufvk and Uivk. Every case passed first time, and each fails with its fix reverted. Product code is unchanged, except one FF-02 doc fix: "fee is not negative" now excepts coinbase. Observations left alone: v6 write→read for pre-NU6.3 bundles, opaque 0xE0+ errors as `NotUnderstood`, the UIVK PQ companion (#834 scope), and legacy-legacy duplicate prevouts.
- wallet#489 (done, force-pushed `ac3a325b`→`a77fdf60`): six new tests and four widened; all passed first time against the fixes. Findings:
  - **Cost.** A settlement walk per receipt was O(receipts × blocks): 1.3 s for 100 receipts under a 50k-block gap. FF-WL-05 now walks once (18 ms), folded into its commit. FF-WL-02 cherry-picked alone onto #470 keeps the per-receipt walk.
  - **Merge.** #489 was CONFLICTING (no CI) because main moved. Merge `5d810e73` brings in main `3a4f48cc` (derivation tag and context, change paid back to the spent key, Common alpha.5). Main dropped `PqKeyPolicy::derivation_version`, so #469's budget lookup stops reading it.
  - **FF-WL-R1** (`a77fdf60`, found after the merge): main's legacy-change search `current_receiver` ran to `issued_end`. After an FF-WL-03 withdrawal, that picked an issued index beyond the lowered window, which a restore doesn't watch yet. It is now capped at `discovery_end`. The probe test failed `left: 0, right: 1` and passes with the fix. The other `issued_end` readers were checked and are safe.
  - Verified: sqlite 1368 + 4 on the merge; 95 PQ lib tests on `a77fdf60`. The full suite runs in CI.

## Open decisions for Evan

1. FF-COMMON-06 (no commit): publish a `zpq-blake2-160` 0.3.x with `is_canonical`, or move Common to 0.4.x. Also: should `checked_signer` refuse consensus-valid non-canonical existing signatures?
2. FF-BONSAI-04: keep the top tree out of the key-material digest (current), or add a full-tree digest (about 33 ms per check for a custody key).
3. FF-FW-03: refuse every Ironwood bundle on Keystone (current) vs. display shielded outputs later; memo-only Ironwood outputs are now refused too.
4. FF-FW-01: the legacy final-`script_sig` sibling stays open (needs ECDSA on the device or refusing finalized legacy retries).
5. FF-WL-03: withdrawal resets `highest_settled` to NULL rather than the next settled index.
6. Bonsai base: #28 is ported to BLAKE2 inside `evan/fuzz-fixes-base` (from the 67122a7 candidate); the BLAKE2 keyed-state wipes (evaluation Finding 2) are still not ported.
7. FF-SPEC-R1 is normative: it tightens the Settlement MUST to what the FF-WL-02 fix implements.
8. Window after a withdrawn settlement (FF-WL-03 vs. settlement-3): receivers issued under the larger window can lie at or beyond the lowered end until discovery settles again. Either the ZIP allows that, or the wallet must not lower the window. FF-WL-R1 already stops the wallet from paying change to such an index; the question is only whether they may exist while the settlement is withdrawn.

## Finding-text corrections found while fixing (back-ported into finding files 2026-12-08)

- FF-BONSAI-05 drops 96/256 selectors (37.5%), not 68.75%; its cloud reproducer is 14 bytes, not 10.
- FF-BONSAI-04's 131,071-node tree is custody only; a regular tree has 1,037 nodes. The top-tree half is not a release-9 violation; only the prepared-state half was.
- FF-FW-03's funded-output reproducer no longer reproduces on #43/#45 (Adam's `7cf1c99`); the zero-value bundle with a forged `value_sum` still did.
- FF-COMMON-06 names `zpq_sha2_160`; Common now pins `zpq-blake2-160` 0.3.0.
- FF-SPEC-01's line 1921 is line 1965 at `93a9d924`.
