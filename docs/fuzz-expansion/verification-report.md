# Pre-Ship Fuzzing Expansion — Independent Verification Report

> **Owner:** `expansion-verifier`
> **Campaign:** `pq-fuzz-20261206-run1` (pre-ship expansion)
> **Toolchain verified:** `nightly-2026-07-15` (`cargo-fuzz 0.13.2`, disk-backed `CARGO_TARGET_DIR=$HOME/.tmp/target-verify-*`, `TMPDIR=$HOME/.tmp/scratch-verify-*`, zero `/tmp` or `tmpfs`)
> **Plan-check gate (`check-wallet-property-test-plan.py`):** `PASS` (`WPT-20` / `fault.physical-and-side-channel` remains `platform-required` / `unaccepted-exclusion`)

---

## Master Verification Matrix

| Track | Author | Targets | Fuzz Dir(s) | Detached Pin SHA(s) | Diff / Oracle / Hygiene (`tool-6/7/9/10`) | Strict Repros / Unit Tests | 20s+ Local Smoke (0 FPs, 0 Timeouts) | Plan-Check Gate | Status |
|---|---|---|---|---|---|---|---|---|---|
| **Track 1: Bonsai `main` (PR #45)** | `@bonsai-main-updater` | `#1`–`#6` (`verify_raw`, `verify_structured`, `regrind_verify`, `sign_roundtrip`, `signer_rules`, `primitives_diff`) | `local-fuzz/bonsai/fuzz` | `bonsai.tf-pin` = `3b823a81493dc99e51cc7584c8a7c01a4938b224` (`zpq-blake2-160 0.3.0`) | **PASS** (0 `zpq_blake2_160`/`bonsai_crate_internals` imports in `refimpl.rs`/`record.rs`/`oracle.rs`/`layout.rs`; portable relative paths; zero `/tmp`/`tmpfs`) | **PASS** (`cargo test` 10 fixtures + 27 `kat.json` cases; 0 bugs) | **PASS** (all 6 targets 20s each, 0 crashes, 0 artifacts) | **PASS** | **APPROVED** (incremental deploy note: sync `bonsai.tf-pin` + selective `--target` build for `#1`–`#6` until `#7`/`#36` align `ledger-wrap`) |
| **Track 2: Bonsai OTK / Tree-Grafting / `#47` Canon** | `@bonsai-otk-fuzzer` | `#28` (ledger-wrap aligned), `#33` (upgrade), `#37` (`bonsai_otk_grafting_and_canon`, new) | `local-fuzz/k2-w1/fuzz` | `bonsai.tf-zips45-checked` = `7cc87e82b3412d3f3360729c8c0f5db99508a199` (`0.3.0`), `bonsai.tf-pin` = `3b823a81493dc99e51cc7584c8a7c01a4938b224` (`0.3.0`) | **PASS** (`k2-w1-clean-oracle` depends only on `blake2`/`hmac`/`sha2`, 0 product imports; `cand-blake2-040` calls real `check_signature_for_release()`; zero `/tmp`/abs paths) | **PASS** (`FF-BONSAI-01/02/03` exit `0` strictly in Reg & Custody; `FF-BONSAI-04/05` & `release-10` fail strictly `RC=77`; `l1_forge=2` negative controls verified) | **PASS** (`#33` 26s, `#37` 31s, `#28` 21s; 0 crashes, 0 timeouts, 0 artifacts, clean `FUZZ_TRACE=1`) | **PASS** | **APPROVED** |
| **Track 3: Device-Host Byte Exposure & `bonsai#28`** | `@device-host-otk-fuzzer` | `#7` (`apdu_state_machine`), `#36` (`uivk_context_and_device_host`), `#38` (`device_host_byte_exposure`, new) | `local-fuzz/ledger/fuzz`, `local-fuzz/zips45-edge` | `bonsai.tf-ledger-pr28` = `7902870e149bb0dd95dd6d8e45e4d61d230ac7ef` (`0.2.0`), `bonsai.tf-pin` = `3b823a81493dc99e51cc7584c8a7c01a4938b224` (`0.3.0`), `keystone3-firmware.bf` = `5d275ae3` | **PASS** (clean-room dual-suite SHA-2 + BLAKE2 `CleanOracle` & `HostTranscriptOracle` `tool-10` clean; verbatim `#[path]` PR #28 & `3b823a81`; portable paths; zero `/tmp`/`tmpfs`) | **PASS** (**5 NEW bugs independently verified in product source & strict `RC=77`**: `FF-FW-03` CRITICAL, `FF-LEDGER-PR28-01` HIGH incl. zero-sanitizer `opt-level=z` probe, `FF-LEDGER-PR28-02..04` + live `PR28-HE-B2`; `#7` unit test PASS; 8/8 `#38` & 5/5 `#36` strict `RC=77`/companion `RC=0`) | **PASS** (`#7` 27s, `#36` 25s, `#38` 30s; 0 crashes, 0 timeouts, 0 FPs, clean `FUZZ_TRACE=1`) | **PASS** | **APPROVED** |
| **Track 4: Wallet Crash/Rollback & Pre-Merge NU8 Consensus** | `@wallet-consensus-fuzzer` | `#32`, `#34`, `#35` (upgrades), `#39` (`premerge_nu8_consensus_diff`), `#40` (`premerge_pq_script_pairs_r2`) | `local-fuzz/zips45-{pczt,settle,budget}`, `local-fuzz/premerge-consensus/{s4b,script-pairs-r2}` | Existing `zips45-*` + 7 new `common.tf-premerge-*` / `zakura.tf-premerge-*` pins | **PASS** (`premerge-ref-oracles` depends only on `blake2b_simd`+`sha2`, `cargo test --offline` PASS; real crates linked; zero `/tmp`/`tmpfs`, portable relative paths) | **PASS** (**3 NEW bugs independently verified in product source & strict `RC=77`**: `FF-COMMON-05` HIGH, `FF-COMMON-06` HIGH, `FF-COMMON-07` MED; 7/7 `#32`, 12/12 `#35`, `#34` `FF-WL-05`, `#39` 5/5 trace, `#40` strict `RC=77`/companion `RC=0`) | **PASS** (`#32` 25s, `#35` 25s, `#34` 26s, `#39` 31s strict, `#40` 31s; 0 crashes, 0 timeouts, 0 FPs, clean `FUZZ_TRACE=1`) | **PASS** | **APPROVED** |

---

## Track 1: Bonsai `main` PR #45 (`#1`–`#6`) — **APPROVED**

- **Handed off by:** `@bonsai-main-updater` (board `#49`)
- **Pinned repo checked:** `/home/evan/src/valar/bonsai.tf-pin`
  - Clean detached `HEAD` at `3b823a81493dc99e51cc7584c8a7c01a4938b224` (`Restore BLAKE2b for FORS and XMSS parents pending security review (#45)`), `zpq-blake2-160 v0.3.0`.
- **Hygiene & Oracle Audit (`tool-6`, `tool-7`, `tool-9`, `tool-10`):**
  - Clean-room oracle (`src/{refimpl,record,oracle,layout}.rs`): verified **0 imports** of `zpq_blake2_160`, `bonsai_crate_internals`, or RustCrypto `blake2` (uses independent `blake2s_simd` / `blake2b_simd`, independent 167-byte `PARAMETER_BLOCK` digest `8c3d4d62...e459`, BLAKE2b-512 2-node `T` parents).
  - Real code fuzzed: `Cargo.toml` and `crate-internals/src/lib.rs` link verbatim `bonsai.tf-pin` via portable relative paths (`tool-7`).
  - Zero `/tmp` or `tmpfs` usage (`run_locked.sh` rejects `/tmp` and `tmpfs` explicitly, `tool-6`); zero swallowed exit codes (`tool-9`).
  - Protected paths untouched: `*.bf-*` worktrees, `reviews/crypto/`, `delivery/`, `pins.toml`, `campaign-manifest-template.toml`, and `corpora/apdu_state_machine` (10 files) unchanged.
- **Independent Build & Unit Tests (`nightly-2026-07-15`):**
  - `cargo test`: `refimpl_matches_parameter_block_and_all_kats` **PASS** (10 numbered fixtures `130..=139` + all 27 `kat.json` cases including `custody` derived secrets & `second-counter-in-layer-0` non-canonical detection).
  - `cargo +nightly-2026-07-15 fuzz build`: **0 warnings, 0 errors** across all 6 binaries.
- **Independent 20s Local LibFuzzer Smoke Runs (`soak_mode = "strict"`, 0 crashes, 0 timeouts, 0 artifacts):**

| # | Target | Duration | Execs | `cov:` / `ft:` | Reachability Highlights | Verdict |
|---:|---|---:|---:|---|---|---|
| 1 | `verify_raw` | 21 s | 44,786 (`2,132/s`) | `cov: 610`, `ft: 1066` | `exact_len=11508`, `rej_root=516`, `accepted_kat=136`, `zero_alloc_checked=44786` | **PASS** |
| 2 | `verify_structured` | 21 s | 419 (`19/s`) | `cov: 947`, `ft: 2307` (`+16` units) | `regular=351`, `custody=61`, `nonminimal_kat=6`, `canonical_accepted=90`, `nonminimal_valid_accepted=17`, `counter_advance_ops=101`, `resign_nonminimal_ops=25`, `regrind_ops=55` | **PASS** |
| 3 | `regrind_verify` | 21 s | 338 (`16/s`) | `cov: 588`, `ft: 1625` (`+4` units) | `reached_root_cmp=328`, `full_work_crate_verified=328`, `accepted=0` | **PASS** |
| 4 | `sign_roundtrip` | 21 s | 18 | `cov: 1129`, `ft: 2055` (`+6` units) | `cached_regular=16`, `seed_varying=2`, `empty_msg=3`, `long_msg_gt_128=1` | **PASS** |
| 5 | `signer_rules` | 20 s | 22 | `cov: 1337`, `ft: 2675` | `cached_regular=20`, `seed_varying=2`, `ledger_entries=63`, `ledger_reconfirmations=3`, `max_wots_counter=26447`, `max_rand_cand=2120` | **PASS** |
| 6 | `primitives_diff` | 21 s | 80,341 (`3,825/s`) | `cov: 1016`, `ft: 1111` (`+17` units) | `keyed_20=54916`, `keyed_40=25425`, `t_2node=80341`, `t_18node=56631`, `t_53node=23710` | **PASS** |

- **New product bugs found:** None (0 bugs; 100% differential parity on `zpq-blake2-160 0.3.0` PR #45).
- **Deployer handoff note:** Targets `#1`–`#6` (`local-fuzz/bonsai/fuzz`, `soak_mode = "strict"`, no companion env flags) are **APPROVED** for `pq-fuzz-bonsai` with `bonsai.tf-pin` @ `3b823a81493dc99e51cc7584c8a7c01a4938b224`. Note that `#7` (`local-fuzz/ledger/fuzz`), `#36` (`local-fuzz/zips45-edge/fuzz`), and `#28` (`local-fuzz/k2-w1/fuzz`) also import `bonsai.tf-pin/ledger/src/`; rebuild ONLY `#1`–`#6` via `--target` until Track 2 (`@bonsai-otk-fuzzer`) and Track 3 (`@device-host-otk-fuzzer`) finish aligning their `ledger-wrap` shims.

---

## Track 2: Bonsai OTK, Tree-Grafting & WOTS+C Counter Canonicality (`#28`, `#33`, `#37`) — **APPROVED**

- **Handed off by:** `@bonsai-otk-fuzzer` (board `#53`; notes in [bonsai-otk-notes.md](bonsai-otk-notes.md))
- **Pinned repos checked:**
  - `/home/evan/src/valar/bonsai.tf-zips45-checked`: clean detached `HEAD` at `7cc87e82b3412d3f3360729c8c0f5db99508a199` (`zpq-blake2-160 v0.3.0`, `evan/bf-s05-erase-key-state` = merged `#23` + `#25` + `#47` canonicality guard + `#45` restored BLAKE2b `T` parents).
  - `/home/evan/src/valar/bonsai.tf-pin`: clean detached `HEAD` at `3b823a81493dc99e51cc7584c8a7c01a4938b224` (`k2-w1/ledger-wrap` aligned for `#28`).
- **Diff, Oracle & Hygiene Audit (`tool-6`, `tool-7`, `tool-9`, `tool-10`):**
  - Clean-room oracle (`k2-w1/clean-oracle/Cargo.toml`, `src/blake2_otk.rs`): depends ONLY on `blake2`, `hmac`, `sha2` (**0 imports** of `zpq_blake2_160`, `cand-*`, or any `bonsai.*` crate). Implements independent `OtkFrontierOracle` (`bonsai#42`), `b2_verify`, `b2_is_canonical`, and zero-secret BLAKE2 forgery builder.
  - Real code fuzzed: `cand-blake2-040/build.rs` includes verbatim `bonsai.tf-zips45-checked/src/{sign,hash,backend}.rs` with only `#[cfg(test)]` -> `#[cfg(feature = "sign")]` gate unlocks for `fault::bound` and `Hashes::take_states`; `fuzz_check_release_pair` & `fuzz_sign_checked_midsign` call real `check_signature_for_release()`; `blake2_040_custody_key()` builds real 65,536-leaf `KeyMode::Custody` keys via verbatim `SigningKey::build`.
  - Zero `/tmp` or `tmpfs` usage (`tool-6`), portable relative paths (`tool-7`, zero `/home/` in source), no swallowed exit codes (`tool-9`), protected paths untouched.
- **Independent Build (`nightly-2026-07-15`):**
  - `cargo +nightly-2026-07-15 fuzz build` in `local-fuzz/k2-w1`: **0 warnings, 0 errors** across all 7 binaries (`19.84s`).
- **Independent Strict Replays (`FUZZ_DEFER_KNOWN_BUGS` unset) + `FUZZ_TRACE=1`:**
  - `#33` `repro_release6_missing_is_canonical_dual_search_8b`: `RC=0` (`[trace] mode=C op=DualFault site=Search(0, true) -> Rejected(NotCanonical)` — **`FF-BONSAI-01` CONFIRMED FIXED!**)
  - `#33` `repro_release3_randomizer_false_oob_panic_8b`: `RC=0` (`OutsideLiveSubtrees` — **`FF-BONSAI-02` STILL FIXED**)
  - `#33` `repro_release8_midsign_mode_flip_oob_panic_8b`: `RC=0` (`OutsideLiveSubtrees` — **`FF-BONSAI-03` STILL FIXED**)
  - `#33` `repro_release9_unauth_top_tree_mutation_8b`: `RC=77` (`FF-BONSAI-04` still open in Regular)
  - `#33` `repro_release10_coherent_dual_derived_fault_8b`: `RC=77` (`release-10` unaccepted exclusion still present in Regular)
  - `#37` `pass_bonsai47_custody_l2_dual_search_not_canonical_8b`: `RC=0` (`[trace-37] lane=2 mode=Custody layer=2 skip_k=2 multi_mask=0x1 ok=true` — **`FF-BONSAI-01` CONFIRMED FIXED in Custody!**)
  - `#37` `pass_custody_to_regular_midsign_flip_9b`: `RC=0` (`[trace-37] lane=3 op=ModeFlip from=Custody timing=2 -> KeyMaterialChanged` — **`FF-BONSAI-03` CONFIRMED FIXED in Custody → Regular!**)
  - `#37` `repro_ff_bonsai_04_custody_top_tree_unauth_8b`: `RC=77` (`FF-BONSAI-04` confirmed open in Custody 131,071-node `self.top`)
  - `#37` `repro_ff_bonsai_05_secret_tap_tail_drop_8b`: `RC=77` (`FF-BONSAI-05` confirmed open on `7cc87e8`)
  - `#37` `repro_release10_coherent_dual_custody_fault_8b`: `RC=77` (`release-10` confirmed present in Custody `F(0, 3)`)
  - `#37` Lane 1 & Lane 3 targeted probe (`FUZZ_TRACE=1`): verified `l1_reg=1 l1_cust=1 l1_forge=2 l3_didx=2` (`OutsideLiveSubtrees` / `DoesNotVerify`, end-to-end zero-secret BLAKE2 chain-advancement forgery negative controls both passed!).
- **Independent Local Companion-Soak Smoke Runs (`FUZZ_DEFER_KNOWN_BUGS=1`, 0 crashes, 0 timeouts, 0 artifacts):**

| # | Target | Duration | Execs | `cov:` / `ft:` | Reachability Highlights | Verdict |
|---:|---|---:|---:|---|---|---|
| 28 | `firmware_release_barrier` | 21 s | 47 | `cov: 3762`, `ft: 6380` (`+8` units, `rss: 157Mb`) | `honest_releases=18`, `branch_skips_blocked=37`, `ledger_apdus=1138`, `ledger_corrupt_blocked=2`, `keystone_probes=5` | **PASS** |
| 33 | `blake2_w1_checked_and_erase` | 26 s | 63 | `cov: 2400`, `ft: 4688` (`+16` units, `rss: 158Mb`) | `a_noncanon_rej=1`, `c_dual_not_canon=1`, `d_fail_sign=1`, `d_partial=5`, `def_top_unauth=1`, `def_shared_fault=1` | **PASS** |
| 37 | `bonsai_otk_grafting_and_canon` | 31 s *(+~25s init)* | 38 | `cov: 2213`, `ft: 4313` (`+13` units, `rss: 157Mb`) | `l0_cust=3`, `l0_obs=11`, `l2_reg=1`, `l2_cust=5`, `l2_cc_site=6`, `l2_nc=6`, `l3_c2r=2`, `l4_leak0=3`, `def_top=1`, `def_sec_tail=3`, `def_shared=1` (+ targeted sweep verified `l1_reg=1`, `l1_cust=1`, `l1_forge=2`, `l3_didx=2`) | **PASS** |

- **Findings catalog updated:** Updated [fuzz-findings/README.md](../prio/fuzz-findings/README.md) and [fuzz-findings/bonsai-and-firmware.md](../prio/fuzz-findings/bonsai-and-firmware.md) (`FF-BONSAI-01` marked **CONFIRMED FIXED** on `7cc87e82`; `FF-BONSAI-04`/`05` & `release-10` Custody evidence added; `bonsai` PR #45 `3b823a81` recorded). **0 new product bugs found on `7cc87e82`.**
- **Minor non-blocking note:** `local-fuzz/corpora/bonsai_otk_grafting_and_canon/` does not exist yet (`#37` starts cleanly from an empty corpus, and `sync_and_build.py` handles missing seed dirs gracefully).
- **Deployer handoff:** `#33`, `#37`, and `#28` (`local-fuzz/k2-w1/fuzz`, `FUZZ_DEFER_KNOWN_BUGS=1`) are **APPROVED** for `pq-fuzz-k2w1` with `bonsai.tf-zips45-checked` = `7cc87e82b3412d3f3360729c8c0f5db99508a199` and `bonsai.tf-pin` = `3b823a81493dc99e51cc7584c8a7c01a4938b224`.

---

## Track 3: Device-to-Host Byte Exposure & Hardware Firmware OTK (`#7`, `#36`, `#38`) — **APPROVED**

- **Handed off by:** `@device-host-otk-fuzzer` (board `#56`; notes in [device-host-otk-notes.md](device-host-otk-notes.md))
- **Pinned repos checked:**
  - `/home/evan/src/valar/bonsai.tf-ledger-pr28` *(NEW read-only detached worktree)*: clean detached `HEAD` at `7902870e149bb0dd95dd6d8e45e4d61d230ac7ef` (`valargroup/bonsai` PR `#28` / `evan/bf-s12-ledger-real-messages`, `zpq-sha2-160 0.2.0`).
  - `/home/evan/src/valar/bonsai.tf-pin`: clean detached `HEAD` at `3b823a81493dc99e51cc7584c8a7c01a4938b224` (`#7`, `#36`, `#38` Lane 1 aligned).
  - `/home/evan/src/valar/keystone3-firmware.bf`: clean read-only `5d275ae3e4c82f3d91b0257ad954ea4a5b381ee6`.
- **Diff, Oracle & Hygiene Audit (`tool-6`, `tool-7`, `tool-9`, `tool-10`):**
  - Clean-room dual-suite SHA-2 + BLAKE2 `CleanOracle` + `HostTranscriptOracle` in `#38` (and `#36` `clean_b2_verify_and_canon` / `clean_sha2_verify_and_canon`): built directly from `sha2`, `blake2`, `hmac` primitives with zero Bonsai crate imports (`tool-10`).
  - Real code fuzzed: `ledger-pr28-wrap` compiles verbatim `bonsai.tf-ledger-pr28/ledger/src/{address,fixture,scheme,scheme/lean,scheme/lower_cache,sign}.rs` via `#[path]` and exact `main.rs` dispatch; `ledger-wrap` compiles verbatim `bonsai.tf-pin/ledger/src/`; Keystone wraps verbatim `keystone3-firmware.bf/bonsai-regtest-signer`.
  - Zero `/tmp`/`tmpfs` (`tool-6`), portable relative paths (`tool-7`), no swallowed exit codes (`tool-9`), protected paths untouched.
- **Independent Builds & Unit Tests (`nightly-2026-07-15`):**
  - `local-fuzz/ledger`: `cargo test` (`ledger_firmware_reproduces_fixture_130_verbatim`) **PASS** (`0.14s`); `cargo +nightly-2026-07-15 fuzz build`: **0 warnings, 0 errors**.
  - `local-fuzz/zips45-edge`: `cargo +nightly-2026-07-15 fuzz build --fuzz-dir .` (`uivk_context_and_device_host` + `device_host_byte_exposure`): **0 warnings, 0 errors** in all local crates (`4m44s`).
- **Independent Verification of 5 NEW Product Bugs + Reproducers (`FUZZ_DEFER_KNOWN_BUGS` unset + `FUZZ_TRACE=1`):**
  1. **`FF-FW-03` (CRITICAL — NEW):** Verified verbatim in `keystone3-firmware.bf/bonsai-regtest-signer/src/lib.rs:167-219` (`Review` omits Ironwood outputs while `pczt.fee()` includes `ironwood_value_balance()`); `repro_01_ff_fw_03_keystone_hidden_ironwood.bin` (`8B`) → `STRICT_RC=77` (hides `1,847,000 zat` Ironwood output, signs PQ input `Ok(12,545B)`), `COMPANION_RC=0`.
  2. **`FF-LEDGER-PR28-01` (HIGH — NEW):** Verified verbatim in `bonsai.tf-ledger-pr28/ledger/src/sign.rs:63,77,81` & `scheme.rs:607`; `repro_02_ff_ledger_pr28_01_session_enum_sk_leak.bin` (`48B`) → `STRICT_RC=77`, `COMPANION_RC=0`. **Additionally independently verified via standalone offline `opt-level=z` probe with ZERO sanitizers** on a 100%-zeroed `Box<Signer>`: `pre_seed=[464, 1056] pre_prf=[484, 1076]` → after `begin_setup(1)`: **`post_seed=[1056] post_prf=[1076]`**!
  3. **`FF-LEDGER-PR28-02` (MEDIUM — NEW):** Verified verbatim in `main.rs:189-192`; `repro_03_ff_ledger_pr28_02_over67_unwiped_piece.bin` → `STRICT_RC=77`, `COMPANION_RC=0`.
  4. **`FF-LEDGER-PR28-03` (LOW-MED — NEW):** Verified verbatim in `sign.rs:40-52`; `repro_04_ff_ledger_pr28_03_finish_residual_piece.bin` → `STRICT_RC=77`, `COMPANION_RC=0`.
  5. **`FF-LEDGER-PR28-04` (LOW — NEW):** Verified verbatim in `sign.rs:12-21`; `repro_06_ff_ledger_pr28_04_signer_drop_piece.bin` → `STRICT_RC=77`, `COMPANION_RC=0`.
  - Also verified strict `RC=77` / companion `RC=0` on `repro_05_pr28_he_b2_lower_cache_tree_graft.bin` (`PR28-HE-B2`, live `49/53` differing Layer-1 WOTS chains), `repro_07_pr28_early_stream_before_verify.bin` (`WPT-12`), `repro_08_ff_fw_01_keystone_bad_existing_sig.bin` (`FF-FW-01`), `#7` `02_full_sign_uncached`, and all 5 `#36` device-host reproducers (`repro_07..11`).
- **Independent Local Companion-Soak Smoke Runs (`FUZZ_DEFER_KNOWN_BUGS=1`, 0 crashes, 0 timeouts, 0 FPs):**

| # | Target | Fuzz Dir | Duration | Execs | `cov:` / `ft:` | Reachability Highlights | Verdict |
|---:|---|---|---:|---:|---|---|---|
| 7 | `apdu_state_machine` | `local-fuzz/ledger/fuzz` | 27 s | 27 | `cov: 1928`, `ft: 4541` (`+15` units, `rss: 152Mb`) | `apdus=5198`, `sigs_verified=7`, `otk_retries_eq=2`, `err_zero_bytes=3725`, `cache_tamper_rej=5`, `cache_stale_rej=2` | **PASS** |
| 36 | `uivk_context_and_device_host` | `local-fuzz/zips45-edge` | 45 s *(25s fuzz)* | 25 | `cov: 17168`, `ft: 30213` (`rss: 580Mb`) | `lanes=(8,7,6,7)`, `dev2_noncanon_rej=6`, `dev5_otk_retry=6`, `addr11=7`, `uivk_reimport=23` | **PASS** |
| 38 | `device_host_byte_exposure` | `local-fuzz/zips45-edge` | 64 s *(30s fuzz)* | 21 | `cov: 11511`, `ft: 16963` (`rss: 155Mb`) | `lanes=(8,4,5,3)`, `pr28_sigs=8`, `pr28_spend52_55=5`, `pr28_erasure_ok=18`, `b2_sigs=5`, `ks_multi_ok=10`, `ks_err_zero=38`, `otk_retry_eq=21`, `ctrl_graft=3`, `ctrl_noncanon=2`, `cross_fw=1` | **PASS** |

- **Findings catalog updated:** Logged all 5 new verified bugs (`FF-FW-03` CRITICAL, `FF-LEDGER-PR28-01` HIGH, `FF-LEDGER-PR28-02..04`) + live `PR28-HE-B2` in [fuzz-findings/README.md](../prio/fuzz-findings/README.md) and [fuzz-findings/bonsai-and-firmware.md](../prio/fuzz-findings/bonsai-and-firmware.md).
- **Deployer handoff:** `#7` (`local-fuzz/ledger/fuzz`), `#36` (`local-fuzz/zips45-edge`), and `#38` (`local-fuzz/zips45-edge`, 15 seeds in `local-fuzz/corpora/device_host_byte_exposure/`) are **APPROVED** for `pq-fuzz-bonsai` (`soak_mode = "companion"`, `FUZZ_DEFER_KNOWN_BUGS=1`; add `bonsai.tf-ledger-pr28` = `7902870e149bb0dd95dd6d8e45e4d61d230ac7ef` to `sync_repos` & `pins.toml`). Note: now that `#7`, `#36`, `#38` (and `#28` in Track 2) are all aligned to `bonsai.tf-pin @ 3b823a81`, the Track 1 selective-build caution on `bonsai.tf-pin` is **fully cleared**!

---

## Track 4: Wallet Crash/Rollback & Pre-Merge NU8 Consensus (`#32`, `#34`, `#35`, `#39`, `#40`) — **APPROVED**

- **Handed off by:** `@wallet-consensus-fuzzer` (board `#57`; notes in [wallet-consensus-notes.md](wallet-consensus-notes.md))
- **Pinned repos checked (all clean detached `HEAD`s):**
  - *Existing `zips#45` worktrees:*
    - `common.tf-zips45-signer` = `675518a5ff943505165278c2e875158bb65b34ac` (`common#828`)
    - `wallet-libraries.tf-zips45-signer` = `bfbb6d5e354ece073a9556a65d6cc51c3a881ff6` (`wl#465`)
    - `wallet-libraries.tf-zips45-settle` = `9a360d7dd22df3844795364536e0d76790cd77940` (`wl#470`)
    - `wallet-libraries.tf-zips45-budget` = `1fc8dcca9de18490d723bf05f5e9a9a69e8f4a87` (`wl#469`)
  - *7 NEW read-only detached pre-merge consensus worktrees:*
    - `common.tf-premerge-s4b` = `41b3c7cbc3a6dc0007469a1e6ada05a1e9db2a0a` (`common#829`)
    - `zakura.tf-premerge-s4b` = `51f36925d296876d0ba61ffe31dcd90e293082d5` (`zakura#2935`)
    - `common.tf-premerge-script` = `aff3fcb0a2a6351f7e6acf2d350f1232b50598a3` (`common#830`)
    - `common.tf-premerge-pairs` = `9241a4c2ce09472ab69729695f4a5e0cd1b145dd` (`common#831`)
    - `zakura.tf-premerge-pairs` = `507d69a07deb6945a6343f4f12fa2520ae1f9597` (`zakura#2938`)
    - `common.tf-premerge-r2` = `f8e84376f404f2d763bbbd72a067bf5f56f35fbb` (`common#848` on `#833`)
    - `common.tf-premerge-uivk` = `69d648d301992e38e3c35497d01d740a2637bd45` (`common#834` on `#816`)
- **Diff, Oracle & Hygiene Audit (`tool-6`, `tool-7`, `tool-9`, `tool-10`):**
  - Clean-room oracle (`premerge-consensus/ref-oracles`): depends ONLY on `blake2b_simd` + `sha2` (**0 imports** of `zcash_*`, `zakura_*`, or `zpq_*` crates); `cargo test --offline` **PASS** (100% clean).
  - Real code fuzzed: `#39` links real `common.tf-premerge-s4b` + `zakura.tf-premerge-s4b` for 3-way differential verification (`common` == `zakura` == clean-room); `#40` links real `common.tf-premerge-{script,pairs,r2,uivk}` + `zakura.tf-premerge-pairs`; `#32`/`#34`/`#35` link verbatim `zips45-*` crates (`#34` surgical `FF-WL-05` deferral clones SQLite DB, clears `scanned_*` for `kidx`, and proves re-sync settles before deferring).
  - Zero `/tmp` or `tmpfs` usage (`tool-6`), portable relative paths (`tool-7`), no swallowed exit codes (`tool-9`), protected `*.bf-*` worktrees untouched.
  - *Catalog SHA precision note:* `wallet-consensus-notes.md` §4.1/4.2 mentions `common.tf-zips45-pczt @ 72d317415`, whereas `local-fuzz/zips45-pczt/Cargo.toml` links `common.tf-zips45-signer @ 675518a5f`; `FF-COMMON-05`/`06` are cataloged against exact verified SHA `675518a5f`.
- **Independent Build (`nightly-2026-07-15`, `CARGO_NET_OFFLINE=true`, `CXXFLAGS="-include cstdint"`):**
  - All 5 Track 4 binaries (`pczt_hostile_host_signer`, `wallet_budget_real`, `pq_adversarial_server`, `premerge_nu8_consensus_diff`, `premerge_pq_script_pairs_r2`) compiled cleanly with 0 errors (`ALL_TRACK4_BUILDS_OK`).
- **Independent Verification of 3 NEW Product Bugs + Reproducers (`FUZZ_DEFER_KNOWN_BUGS` unset + `FUZZ_TRACE=1`):**
  1. **`FF-COMMON-05` (`DEFECT-PCZT-4`, HIGH — NEW):** Verified verbatim in `common.tf-zips45-signer/crates/zcash_primitives/src/transaction/pq/pczt/signer.rs:195-200` (`apply_signatures` writes `self.inputs[i].signature = Some(sig)` in place before verifying later inputs); `repro_defect4_partial_batch_inplace_leak.bin` (`4B`) → `STRICT_RC=77`, `COMPANION_RC=0`.
  2. **`FF-COMMON-06` (`DEFECT-PCZT-5`, HIGH — NEW):** Verified verbatim in `common.tf-zips45-signer/crates/zcash_primitives/src/transaction/pq/pczt/signer.rs:197,263` (`SigningRequest::check` omits `is_canonical()`); `repro_defect5_noncanonical_l0_sig_accepted.bin` (`4B`) → `STRICT_RC=77`, `COMPANION_RC=0`.
  3. **`FF-COMMON-07` (`DEFECT-COMMON-848-VK`, MEDIUM — NEW):** Verified verbatim in `common.tf-premerge-r2/crates/zcash_address/src/kind/unified.rs:1297` (`Uitem::Data(d) if Self::IS_ADDRESS` skips opaque known/metadata typecode check for `Ufvk`/`Uivk`); `repro_defect_common848_ufvk_opaque_known_typecode.bin` (`48B`) → `STRICT_RC=77` (`Err(InvalidEncoding("Invalid fvk for typecode 0: [34, 34, 34, 34, 34]"))`), `COMPANION_RC=0`.
  - Also verified strict `RC=77` / companion `RC=0` on all 5 existing `#32` reproducers (`repro_defect_pczt1..3`), `#34` `bug4_settlement1_stale_checkpoint_never_settles.bin` (`FF-WL-05`), `#35` `seed_08..10` (`STRICT_RC=77`) + `seed_01..07,11,12` (9/9 `PASS_SEEDS_RC=0` with `sqlite_flt=4 wal_crash=2 multicopy=1 ledger_exp=58 idemp_retry=5`), and `#39` 5/5 seeds strict trace (`TRACE_RC=0`).
- **Independent Local Smoke Runs (`#39` strict; `#32`/`#34`/`#35`/`#40` `FUZZ_DEFER_KNOWN_BUGS=1`; 0 crashes, 0 timeouts, 0 FPs):**

| # | Target | Fuzz Dir | Mode | Duration | Execs | `cov:` / `ft:` | Reachability Highlights | Verdict |
|---:|---|---|---|---:|---:|---|---|---|
| 32 | `pczt_hostile_host_signer` | `local-fuzz/zips45-pczt` | `companion` | 25 s | 80 | `cov: 21851`, `ft: 41526` (`rss: 373Mb`) | All 12 selectors + all 5 defect counters > 0 (19s one-time fixture init `slow-unit` only, 0 crashes) | **PASS** |
| 34 | `pq_adversarial_server` | `local-fuzz/zips45-settle` | `companion` | 26 s | 79 (`3/s`) | `cov: 25602`, `ft: 85857` (`+35` units, `rss: 650Mb`) | `shallow_tip=22 b999=18 b1000=50 corrupt=59 reorg=17 issue_rest=63 dis_pq=19 s5_def=16 wl05_def=4 s6_exp=6 bcast=29 b10_resign=1 stream=10` | **PASS** |
| 35 | `wallet_budget_real` | `local-fuzz/zips45-budget` | `companion` | 25 s | 21 | `cov: 14750`, `ft: 34709` (`+4` units, `rss: 596Mb`) | WAL crash/recovery, SQLite fault injection, `COPY_SHARE` multi-copy, idempotent retry, ledger exponent all exercised | **PASS** |
| 39 | `premerge_nu8_consensus_diff` | `local-fuzz/premerge-consensus/s4b` | **`strict`** | 31 s | 1,062 (`34/s`) | `cov: 7817`, `ft: 16247` (`+208` units, `rss: 405Mb`) | `structured=773 empty_pq=445 shielded=731 mut_sens=656 val_swap=295 ht_refuse=4680 cnt_refuse=1101 real_sig=265 raw_wire=23 raw_both_ok=14` | **PASS** |
| 40 | `premerge_pq_script_pairs_r2` | `local-fuzz/premerge-consensus/script-pairs-r2` | `companion` | 31 s | 22,301 (`719/s`) | `cov: 7430`, `ft: 14163` (`+1,167` units, `rss: 441Mb`) | `A(raw=1878 struct=3757 dup520=630 pqchk=1880 undef=254) B(cases=3367 def=201 undef0=4439) C1(ua=7745 bip350=2254 ufvk_ban=7745 vk_opaque_def=5784) C2(uivk=3043 max65536=117)` | **PASS** |

- **Findings catalog updated:** Logged `FF-COMMON-05` (`DEFECT-PCZT-4`, HIGH), `FF-COMMON-06` (`DEFECT-PCZT-5`, HIGH), and `FF-COMMON-07` (`DEFECT-COMMON-848-VK`, MEDIUM) + clean pre-merge consensus parity notes in [fuzz-findings/README.md](../prio/fuzz-findings/README.md) and [fuzz-findings/common.md](../prio/fuzz-findings/common.md).
- **Deployer handoff:** `#32` (`local-fuzz/zips45-pczt`, 69 seeds), `#34` (`local-fuzz/zips45-settle`, 12 seeds), `#35` (`local-fuzz/zips45-budget`, 12 seeds), `#39` (`local-fuzz/premerge-consensus/s4b`, 5 seeds, **`strict`**), and `#40` (`local-fuzz/premerge-consensus/script-pairs-r2`, 12 seeds, `companion`) are **APPROVED**! Build `#39` & `#40` with `CXXFLAGS="-include cstdint"` (for RocksDB/zakura GCC-15/C++ headers) and sync all 7 new `*.tf-premerge-*` detached pins.

---

## Final Expansion Sign-Off Summary (All 4 Tracks Verified)

- **All 4 tracks (`#1`–`#6`, `#7`, `#28`, `#32`–`#40`):** **APPROVED** (0 harness false positives, 0 timeouts, 0 protected-path edits).
- **Plan-check gate (`check-wallet-property-test-plan.py`):** **PASS** (`WPT-20` = `platform-required`).
- **8 NEW product bugs independently verified & cataloged:**
  1. `FF-FW-03` (**CRITICAL**) — Keystone hidden Ironwood shielding drain (`5d275ae3`, `lib.rs:167-219`)
  2. `FF-LEDGER-PR28-01` (**HIGH**) — `bonsai#28` `Option` enum stack-secret retention surviving `Key::drop` even at `opt-level=z` with zero sanitizers (`7902870e`, `sign.rs:63,77,81` & `scheme.rs:607`)
  3. `FF-COMMON-05` (**HIGH**) — `common#828` `apply_signatures` partial-batch in-place leak (`675518a5f`, `signer.rs:195-200`)
  4. `FF-COMMON-06` (**HIGH**) — `common#828` `SigningRequest::check` missing `is_canonical()` (`675518a5f`, `signer.rs:197,263`)
  5. `FF-COMMON-07` (**MEDIUM**) — `common#848` `Ufvk`/`Uivk::try_from_items` opaque known/metadata typecode bypass (`f8e84376f`, `unified.rs:1297`)
  6. `FF-LEDGER-PR28-02` (**MEDIUM**) — `bonsai#28` oversized `0x25 Start` (>67B) skips `Signer.piece` wipe (`7902870e`, `main.rs:189-192`)
  7. `FF-LEDGER-PR28-03` (**LOW-MED**) — `bonsai#28` `next_chunk()` leaves residual Layer-2 WOTS tail at EOF (`7902870e`, `sign.rs:40-52`)
  8. `FF-LEDGER-PR28-04` (**LOW**) — `bonsai#28` `Signer` has no `Drop` (`7902870e`, `sign.rs:12-21`)
- **1 Fix confirmed & live gap verified:** `FF-BONSAI-01` (`bonsai#47`) **CONFIRMED FIXED** on `7cc87e82` across L0/L1/L2 in both `Regular` & `Custody`; `PR28-HE-B2` live 49/53 Layer-1 WOTS tree-grafting repro confirmed on `7902870e`.



