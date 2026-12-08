# Pipelined runs for the batched fuzz-fix PRs

Status, 2026-12-07: **queued, not run; Evan runs it later (his decision, 2026-12-07).** Nothing here gates the five PRs. Evan's standing rule is that fuzz replays, campaigns and mutation sweeps run on remote machines, never on `clear` or `work`, and that we ask before creating a host (memory: `no-fuzzing-on-workstation`, `no-long-local-fuzz-campaigns`). The goal of 2026-12-07 allows these to run after posting. Fix any fallout on the PR branches afterwards.

Each step lists what to run, the inputs, and the expected result on the fix heads. Paths are relative to `art/inbox/pq-trans/property-testing/local-fuzz/` unless absolute.

## Fix heads

| PR | Branch | Head | Contains |
|---|---|---|---|
| zakura-core/common#852 | `evan/fuzz-fixes` | `7fb3fb790` | main `28a1c5ae5` + #828 + #848 + FF-COMMON-01..05, 07 |
| zakura-core/wallet-libraries#489 | `evan-forbes:evan/fuzz-fixes` | `a77fdf60` | main `3a4f48cc` + #469 + #470 + FF-WL-01..05, FF-COMMON-04 (wallet half), FF-WL-R1 |
| valargroup/bonsai#57 | `evan/fuzz-fixes` (restacked onto `#28`) | `726b7fc` | `#28` (`ca56c40`, BLAKE2 Ledger) + `FF-LEDGER-PR28-01..04` |
| valargroup/bonsai (deferred `#23`) | `evan/fuzz-fixes-checked` | `38fbf14` | `#25` + `#23` + `FF-BONSAI-04`, `05`, `R1` (split off `#57` when `#23` was deferred post-launch) |
| valargroup/keystone3-firmware#47 | `evan/fuzz-fixes` | `4da6307` | #45 + FF-FW-01..03, FF-FW-R1 |
| valargroup/zips#52 | `evan/fuzz-fixes-spec` | `f9eb9ba0` | spec text only; nothing to replay |

## Step 1: host and pins

1. Host: Evan chose on 2026-12-07 to leave this queued for him to run later. The 2026-12-06 fleet `pq-fuzz-20261206-run1` (4 droplets in `nyc3`) completed its final harvest (`FINAL-20261207`) and was cleanly torn down at `2026-12-07T18:31Z` (recorded in `local-fuzz/deploy/state/audit.jsonl`), so a fresh remote host will need to be provisioned (after asking Evan) when running this queue.
2. On the host, add worktrees at the fix heads and point `pins.toml` at them, in a copy of the harness tree, so the running campaign's pins stay intact:

| `pins.toml` entry | Targets | New rev |
|---|---|---|
| `repos.common` | #13 | common `7fb3fb790` |
| `repos.common_checked_signer` | #32 | common `7fb3fb790` |
| `repos.common_premerge_r2` | #40 Lane C1 | common `7fb3fb790` |
| `repos.wallet_checked_signer`, `wallet_guards`, `wallet_budget`, `wallet_settle` | #32, #36, #35, #34 | wallet `a77fdf60` |
| `repos.bonsai_checked_040` | #33, #37 | bonsai `38fbf14` (`evan/fuzz-fixes-checked`) |
| `repos.bonsai_ledger_pr28` | #38 | bonsai `726b7fc` (`bonsai#57`, `ledger/`) |
| `repos.keystone` | #36, #38 | keystone `4da6307` |

## Step 2: harness updates (compile only)

| Harness | Change | Why |
|---|---|---|
| `zips45-pczt` (#32) | Handle `set_key_origin`'s `Result<(), ParseError>`. | FF-COMMON-04 made the setter fallible. |
| `zips45-pczt`, `zips45-settle`, `zips45-budget`, `zips45-edge` (#32, #34, #35, #36) | Build against wallet `a77fdf60`. It carries main's two-byte derivation tag and context string, change paid back to a spent key, and Common 7.0.0-alpha.5. Derived public keys differ from the campaign's, so seeds and expected keys in the oracles must be rederived, not copied. | The main merge in #489. |
| `k2-w1/cand-blake2-040` (#33, #37) | Re-vendor from bonsai `38fbf14`. Mode C `TopTreeNode` (`blake2_w1_checked_and_erase.rs:942-970`, `bonsai_otk_grafting_and_canon.rs:~1188-1219`) must accept `Ok(sig) == honest` or `Err(DoesNotVerify)`. The prepared-state branch (`:972-981`, `:~1369-1384`) and every mid-call change of covered key material now expect `KeyMaterialChanged`. | FF-BONSAI-04 and its check-order fix. |
| `k2-w1` (#33, #37) | `Site::Digits` now flips bit `bit % 3` of digit `bit % 53`. Update any oracle that predicts the flipped value. | FF-BONSAI-R1. |
| `zips45-edge/ledger-pr28-wrap` (#38) | Call `signer.start` first and map `StartError` (`MessageTooLong` → 0x6E03, `NotReady` → 0x6985), instead of main.rs's old early length check. The wrap must move from `zpq-sha2-160 0.2.0` to the BLAKE2 port in bonsai `38fbf14`. `KeySetup::key()` lends the key, and `Key` is no longer `Clone`. | FF-LEDGER-PR28-01, -02 and the base port. |
| `zips45-edge/keystone-signer-wrap` (#36, #38) | Port from `Request::authorize` (with funding) to `Request::review` + `Reviewed::sign`. Expect `Err(Output)` for any Ironwood bundle, `Err(InvalidSignature(i))` for a bad existing signature or final script, and `Err(Key)` for an unsigned non-single-key coin or a key mismatch. Under these, the device makes no signature at all. | FF-FW-01..03, FF-FW-R1. |

Each harness must `cargo +nightly check` (and `cargo fuzz build`) before step 3.

## Step 3: reproducer replays

Run each artifact once: `cargo +nightly fuzz run --fuzz-dir <dir> <target> <artifact> -- -runs=1`, through the harness's `run_target.sh` where it has one. Expected: exit 0 (no oracle panic), except where noted.

| Finding | Target | Artifact | Expected on fix heads |
|---|---|---|---|
| FF-COMMON-01 | #13 `v7_tx_roundtrip` | `cloud-results/pq-fuzz-20261206-run1/20261207T012523Z/pq-fuzz-common/artifacts/v7_tx_roundtrip/crash-774f5533c7776151c20461d6520b616e49651c97` | exit 0: decode refuses with `InvalidData` |
| FF-COMMON-02 | #32 | `zips45-pczt/artifacts/repro_defect_pczt2_tx3_unbalanced_fee_negative.bin`, `..._understated.bin` | exit 0: `TransactionRule` |
| FF-COMMON-03 | #32 | `zips45-pczt/artifacts/repro_defect_pczt1_tx2_builder_build.bin`, `..._builder_pczt.bin` | exit 0: `DuplicatePrevout` |
| FF-COMMON-04 | #32 | `zips45-pczt/artifacts/repro_defect_pczt3_tx9_inmem_key_origin.bin` | exit 0 |
| FF-COMMON-05 | #32 | `zips45-pczt/artifacts/repro_defect4_partial_batch_inplace_leak.bin` | exit 0: section unchanged |
| FF-COMMON-06 | #32 | `zips45-pczt/artifacts/repro_defect5_noncanonical_l0_sig_accepted.bin` | **still fails** (blocked on a `zpq-blake2-160` release) |
| FF-COMMON-07 | #40 Lane C1 | `premerge-consensus/script-pairs-r2/artifacts/repro_defect_common848_ufvk_opaque_known_typecode.bin` | exit 0 |
| FF-WL-01 | #35 `wallet_budget_real` | `corpora/wallet_budget_real/seed_10_bug_delete_account_reimport_wipe_and_hv_schema.bin` | exit 0: counts kept |
| FF-WL-02 | #34 `pq_adversarial_server` | `zips45-settle/reproducers/bug1_settlement1_disconnected_tip_rewind.min` | exit 0 |
| FF-WL-03 | #34 | `zips45-settle/reproducers/bug2_settlement2_sticky_settled_reorg.min` | exit 0 |
| FF-WL-05 | #34 | `zips45-settle/reproducers/bug4_settlement1_stale_checkpoint_never_settles.bin`, `cloud-results/pq-fuzz-20261206-run1/20261207T033512Z/pq-fuzz-state/artifacts/pq_adversarial_server/crash-a5cd0272934c908de79fdff16302208ca3e25aeb` | exit 0 |
| FF-WL-04 | #36 | `zips45-edge/artifacts/reproducers/repro_03_key3_signer_seed_len.bin` | exit 0 |
| FF-BONSAI-04 | #33, #37 | `k2-w1/artifacts/blake2_w1_checked_and_erase/repro_release9_unauth_top_tree_mutation_8b`, `k2-w1/artifacts/bonsai_otk_grafting_and_canon/repro_ff_bonsai_04_custody_top_tree_unauth_8b` | exit 0 after the step 2 assertion change |
| FF-BONSAI-05 | #33, #37 | cloud `crash-b8510fc2…` (#33), `k2-w1/artifacts/bonsai_otk_grafting_and_canon/repro_ff_bonsai_05_secret_tap_tail_drop_8b` | exit 0 |
| FF-BONSAI-01..03 (regression) | #33, #37 | `k2-w1/artifacts/blake2_w1_checked_and_erase/repro_release{6,3,8}_*_8b`, `.../pass_bonsai47_custody_l2_dual_search_not_canonical_8b` | exit 0 (already fixed before this PR) |
| FF-LEDGER-PR28-01 | #38 | `zips45-edge/artifacts/device_host_byte_exposure/repro_02_ff_ledger_pr28_01_session_enum_sk_leak.bin` | exit 0: no secret copy |
| FF-LEDGER-PR28-02 | #38 | `.../repro_03_ff_ledger_pr28_02_over67_unwiped_piece.bin` | exit 0 |
| FF-LEDGER-PR28-03 | #38 | `.../repro_04_ff_ledger_pr28_03_finish_residual_piece.bin` | exit 0 |
| FF-LEDGER-PR28-04 | #38 | `.../repro_06_ff_ledger_pr28_04_signer_drop_piece.bin` | exit 0 |
| PR28-HE-B2 | #38 | `.../repro_05_pr28_he_b2_lower_cache_tree_graft.bin` | record the result; no fix commit targeted it |
| FF-FW-03 | #38 | `.../repro_01_ff_fw_03_keystone_hidden_ironwood.bin` | exit 0: `Err(Output)` |
| FF-FW-01 | #36, #38 | `zips45-edge/artifacts/reproducers/repro_10_dev5_tx7_keystone_badsig.bin`, `repro_11_dev5_tx7_keystone_badfin.bin`, `.../device_host_byte_exposure/repro_08_ff_fw_01_keystone_bad_existing_sig.bin` | exit 0: `InvalidSignature(i)` |
| FF-FW-02 | #36 | `zips45-edge/artifacts/reproducers/repro_09_dev5_keystone_7816_overest.bin` | exit 0 |

Then replay each target's saved corpus once (`./run_all_smoke.sh --replay`) on the host.

## Step 4: campaign resume

Resume targets #13, #32, #33, #34, #35, #36, #37 and #38 on the fix heads, with the campaign's usual time budget. New crashes go into the findings README with the next free ID.

## Step 5: Ledger and Keystone hardware path

- `./ledger/build.sh nanosplus` on bonsai `38fbf14` (Docker and the Ledger SDK, opt-level 3 with LTO). Check that `begin_setup` no longer copies a large stack temporary into the signer.
- Speculos: `host/check_emulator.py`, plus a 68-byte Start mid-signature (expect 0x6E03), then Next (expect 0x6985).
- A device run of both.
- Keystone: a `thumbv7em-none-eabihf` / `rust_c` build of `4da6307`, and `examples/regtest_signer.rs` against a fresh wallet fixture.

## Step 6: mutation passes

- bonsai: `material_digest`, `derive_secrets`, the `check_key_material` order in `checked_signature`.
- wallet: `settlement()`, `invalidate_above`, `settle_receipts`, `current_receiver`.
- keystone: `verify_existing_pq_spends`, `single_key`, the key pre-check in `Reviewed::sign`.

Cap runs with `systemd-run` MemoryMax (memory: `mutation-test-oom-hazard`).

## CI checks that fail outside these PRs

- wallet#489 `check-published-wallet-upgrades`: the probe built the published 0.2.0-alpha.1 writer against Common 7.0.0-alpha.5 crates copied from main's lockfile, so the published `zakura-pczt` failed to compile. Main fails the same way (run 47780880155). Evan asked for a fix on 2026-12-07: zakura-core/wallet-libraries#499 (draft, branch `evan-forbes:evan/published-upgrades-common-family`, `2a3e0815`) pins the writer's whole Common family; the check passes there (run 47864958041, all eight writers). Once #499 merges, merge main into #489 to clear the check.
- zips#52 `render`: apt `Solver timed out` while installing a JDK in "Export Nix store for caching". #45 fails the same way (run 47738632779). zips#50 restores the cache guard.
- keystone#47: the repository runs no Rust test job on this PR. The `bonsai-regtest-signer` suite passes locally at `4da6307` (approval 11, keys 2).

## Fallout

When a replay or mutation run fails: debug the root cause, and fold the fix and a regression test into the finding's own commit (`git commit --fixup`, then autosquash). A new bug gets an `FF-<REPO>-R<n>` commit. Force-push with lease, update the PR's toggle and inline comments, and record the run here.
