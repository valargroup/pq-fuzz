# Bonsai OTK, Tree-Grafting & WOTS+C Counter-Canonicality Fuzz Expansion Notes

> **Owner:** `bonsai-otk-fuzzer`  
> **Date:** 2026-12-07  
> **Scope:** Upgraded Target `#33` (`blake2_w1_checked_and_erase`), NEW Target `#37` (`bonsai_otk_grafting_and_canon`), Clean-Room BLAKE2 OTK Chain-Frontier Oracle (`k2-w1-clean-oracle::blake2_otk`), `cand-blake2-040` overlay refresh, and `k2-w1/ledger-wrap` PR #45 alignment.  
> **Explicit Boundary (`WPT-20`):** `fault.physical-and-side-channel` remains **`platform-required` / `unaccepted-exclusion`** (never marked software-closed).

---

## 1. Pinned Revisions & Upstream Shifts Verified

| Worktree | Previous SHA | Current Detached SHA | Upstream Scope |
|---|---|---|---|
| `bonsai.tf-zips45-checked` | `6747f4cc` (`0.4.0` BLAKE2s `H`, pre-`#47`) | **`7cc87e82b3412d3f3360729c8c0f5db99508a199`** (`zpq-blake2-160 0.3.0`) | `evan/bf-s05-erase-key-state` (PR `#25` = merged `#23` @ `d3cbb984` + `#47` canonical counter guard `b99ca0e6`/`7c862f64` + `#45` restored BLAKE2b `T` parents `3b823a81`). Upstream `cargo test --release`: **30/30 unit + 5/5 integration PASS**. |
| `bonsai.tf-pin` *(refreshed by `@bonsai-main-updater` #47)* | `55798eb` (`0.4.0` BLAKE2s `H`) | **`3b823a81493dc99e51cc7584c8a7c01a4938b224`** (`zpq-blake2-160 0.3.0`) | `origin/main` PR `#45` (BLAKE2b `T` parents restored). `local-fuzz/k2-w1/ledger-wrap` aligned (`Short::hash(&[u8; 20])` + `b2b_t` 128B-padded BLAKE2b parent folding); Target `#28` smoke-verified clean. |

---

## 2. Files Owned & Modified

All edits are strictly inside `local-fuzz/k2-w1/` (plus this document and detached refresh of `bonsai.tf-zips45-checked` → `7cc87e82`):

1. **Clean-Room BLAKE2 & Direct OTK Chain-Frontier Oracle (`tool-10` isolated):**
   - `local-fuzz/k2-w1/clean-oracle/Cargo.toml`: added `blake2 = "0.10.6"` (still **zero** imports from any `bonsai.*` or `cand-*` crate).
   - `local-fuzz/k2-w1/clean-oracle/src/blake2_otk.rs` (+ exported in `src/lib.rs`):
     - Independent BLAKE2s-256 `F`, BLAKE2b-512 `T`, 2-stage message digest, WOTS+C 53-digit (`0..=7`, sum `232`, leading-zero bit) derivation, full signature parser (`parse_b2_signature`), verifier (`b2_verify`), and minimal-counter canonicality oracle (`b2_is_canonical`).
     - **`OtkFrontierOracle` (`valargroup/bonsai#42`):** tracks every emitted `(pk, layer, tree, leaf)` WOTS+C 53-digit frontier (`min_digits`, `min_chain_values`, `signed_node`, `counter`), `(pk, index)` FORS root & opened secrets, and `(pk, msg)` determinism. Rejects ANY incomparable chain exposure (`sum(min_digits) < 232`), tree-grafting root divergence (`WotsTreeGrafting`), non-canonical counter reuse (`WotsNonCanonicalReuse`), chain value mismatch, FORS root grafting, or non-determinism.
     - **Zero-secret BLAKE2 Forgery Builder (`grind_b2_public_randomizer`, `build_b2_attacker_lower_prefix`, `try_b2_forge_top_layer`):** negative-control proof demonstrating end-to-end fresh-message forgery on `zpq-blake2-160 0.3.0` from a compromised L2 WOTS+C frontier.

2. **`cand-blake2-040` Overlay & `k2-w1` Support (`7cc87e82`):**
   - `local-fuzz/k2-w1/cand-blake2-040/{Cargo.toml,src/lib.rs,src/fault.rs,src/sign.rs}`:
     - Updated to `zpq-blake2-160 0.3.0 @ 7cc87e82` (`Site::H` removed; `Site::CanonicalCounters` added; `SignError::NotCanonical` exposed).
     - `fuzz_check_release_pair` and `fuzz_sign_checked_midsign` now invoke the **real** `check_signature_for_release()` verbatim.
     - Added `fault::inject_both_passes_span` (skipping `1..=3` qualifying counters in both passes directly through public `SigningKey::sign()`), `fault::inject_digest_index` (1-bit flips directly in `MessageDigest.index`), `KeyCorruption::KeyDigest`, `fuzz_from_seeds_once_workers`, and negative-control L2 exposure helpers (`fuzz_wots_expose_node`, `fuzz_wots_expose_multi_counters`, `fuzz_top_path_for_leaf`).
   - `local-fuzz/k2-w1/src/lib.rs`: added cached `blake2_040_custody_key()` (`KeyMode::Custody`, 65,536-leaf top tree, `LIVE_HEIGHT=16`, built with verbatim `SigningKey::build` capped to `<= 4` workers to avoid sancov counter cache-line thrashing).
   - `local-fuzz/k2-w1/ledger-wrap/src/{lib.rs,scheme/fast.rs}`: aligned with `bonsai.tf-pin @ 3b823a81` (PR `#45` BLAKE2b `T` parents + `&[u8; 20]` `Short::hash`).

3. **Upgraded Target `#33` (`local-fuzz/k2-w1/fuzz/fuzz_targets/blake2_w1_checked_and_erase.rs`):**
   - Updated for restored BLAKE2b parents (`Site::T` replacing `Site::H`), `KeyCorruption::KeyDigest`, and clean-room `b2_verify`/`b2_is_canonical` differential checks across honest, non-canonical, mutated, and KAT signatures.
   - **Removed `DEFERRED_MISSING_CANONICAL_CHECK`:** `FF-BONSAI-01` (`bonsai#47`) is now **strictly asserted** in both Mode A (`fuzz_check_release_pair` + `Site::CanonicalCounters`) and Mode C (dual-pass `Site::Search(layer, true)` → `Err(SignError::NotCanonical)`).
   - Added `SignError::NotCanonical` (both dual-pass `Search(true)` and `Site::CanonicalCounters`) to `WatchAlloc` Mode D heap-erasure checks and `SignError` `Display`/`Debug`/size hygiene.

4. **NEW Target `#37` (`local-fuzz/k2-w1/fuzz/fuzz_targets/bonsai_otk_grafting_and_canon.rs`, registered in `fuzz/Cargo.toml`):**
   - Pre-warms both `blake2_040_regular_pool()` and `blake2_040_custody_key()` in `LLVMFuzzerInitialize` (`fuzz_target!(init: ...)`), keeping startup immune to per-iteration libFuzzer `-timeout=` even on 2-core cloud workers (`AllowedCPUs=13-14`, ~18–23s boot once per process, ~80–96 MiB RSS).
   - **Enhanced `WatchAlloc`:** scans EVERY freed heap block of ANY size `>= 20` bytes for all 4 secrets (`K1`, `K2`, `SK.seed`, `SK.prf`), all 18 FORS secrets, and up to 46 secret WOTS chain values (`digit < 7`) via a 256-bit first-byte prefilter, plus zero-byte checks on every freed `7,812B` candidate buffer (with startup negative controls confirming all 3 leak classes are caught under `opt-level=3` + ASan).
   - **5 Lanes across BOTH `KeyMode::Regular` (~67%) AND `KeyMode::Custody` (~33%):**
     - **Lane 0:** Multi-step interleaved honest/fault/dual-`Search`/mid-sign-corruption/retry/distinct-msg sessions feeding every `Ok(sig)` into clean-room `OtkFrontierOracle::observe_strict` (panics immediately on any OTK frontier enlargement or determinism/canonicality breach) and every `Err(e)` into `audit_error_zero_leak`.
     - **Lane 1:** Targeted L0/L1/L2 tree-grafting single-faults (`F`/`T` in FORS & lower trees, `Derived(0..=1)`) across Pass 1 & 2 with `WatchAlloc` verification, paired with unchecked single-pass negative controls proving `OtkFrontierOracle` detects `WotsTreeGrafting` on all 3 layers AND periodic end-to-end zero-secret BLAKE2 chain-advancement forgery verification!
     - **Lane 2:** Exhaustive `bonsai#47` counter non-canonicality across ALL 3 layers × BOTH modes: dual-pass `Site::Search(layer, true)` skipping `1..=3` qualifying counters directly through `SigningKey::sign()` → strict `Err(SignError::NotCanonical)` + `WatchAlloc` zero-leak; `Site::CanonicalCounters` flip → strict `Err(NotCanonical)` + zero-leak; multi-layer skips; `OtkFrontierOracle` `WotsNonCanonicalReuse` negative control; dual-pass `Search(layer, false)` → `Err(DoesNotVerify)`; clean-room `b2_verify`/`b2_is_canonical` differential parity on mutated counters/bytes.
     - **Lane 3:** `Custody ↔ Regular` mid-sign `KeyMode` flips at all 4 `MidSignPoint`s + `Site::KeyMaterialCheck` check-#1 bypass (asserting 0 OOB panics, 0 releases, 0 leaked heap bytes, and final `KeyMaterialChanged` on `Custody → Regular` `AfterPreCheck`); all 9 `KeyCorruption` fields across Regular & Custody (including Custody's 131,071-node `self.top`); `MessageDigest.index` 1-bit flips (`inject_digest_index` single-pass & dual-pass); dual-pass coherent/non-coherent audit.
     - **Lane 4:** Complete zero-candidate-byte leakage audit across ALL 8 `SignError` paths (`Mismatch`, `DoesNotVerify`, `NotCanonical`, `KeyMaterialChanged`, `OutsideLiveSubtrees`, `RandomizerExhausted`, `CounterExhausted { layer: 0..=2 }`, and keygen `Mismatch`) in Regular & Custody (`WatchAlloc` + `SignError` `Display`/`Debug`/size `<= 16B` + untouched `[0xCC; 7812]` sentinel output buffer).

---

## 3. Finding Status & Reproducers on `7cc87e82`

| ID | Status on `7cc87e82` | Severity | Reproducer / Regression Artifact | Verification Result |
|---|---|---|---|---|
| **`FF-BONSAI-01`** (`bonsai#47`) | **CONFIRMED FIXED** (`b99ca0e6`/`7c862f64`) | Critical *(fixed)* | `#33`: `repro_release6_missing_is_canonical_dual_search_8b`<br>`#37`: `pass_bonsai47_custody_l2_dual_search_not_canonical_8b` | Strict replay exits `0` (`Err(SignError::NotCanonical)`, `sig_buffers_freed=2`, `leaked=0`) across L0/L1/L2 in BOTH `Regular` & `Custody`. Deferral removed! |
| **`FF-BONSAI-02`** | **STILL FIXED** (`16e477e`) | High *(fixed)* | `#33`: `repro_release3_randomizer_false_oob_panic_8b` | Strict replay exits `0` (`Err(SignError::OutsideLiveSubtrees)`). |
| **`FF-BONSAI-03`** | **STILL FIXED** (`16e477e`) | High *(fixed)* | `#33`: `repro_release8_midsign_mode_flip_oob_panic_8b`<br>`#37`: `pass_custody_to_regular_midsign_flip_9b` | Strict replay exits `0` in BOTH directions (`Regular → Custody` → `OutsideLiveSubtrees`; `Custody → Regular` `AfterPreCheck` → `KeyMaterialChanged`, 0 panics, 0 leaks). |
| **`FF-BONSAI-04`** | **STILL OPEN** (`src/sign.rs:399`) | Medium | `#33`: `repro_release9_unauth_top_tree_mutation_8b` (Regular)<br>`#37`: `repro_ff_bonsai_04_custody_top_tree_unauth_8b` (Custody) | Strict replay panics (`RC=77`, unauthenticated `self.top` passes `check_key_material()` in both Regular & Custody's 17-level 131,071-node tree); companion mode defers (`RC=0`, `def_top=1`) while still strictly asserting `sig == honest`. |
| **`FF-BONSAI-05`** | **STILL OPEN** (`src/sign.rs:58`) | Low | `#37`: `repro_ff_bonsai_05_secret_tap_tail_drop_8b` | Strict replay panics (`RC=77`, `tap!(Secret, *tag)[..N]` drops `bit=200` in discarded `tag[20..64]`); companion mode defers (`RC=0`, `def_sec_tail=1`). |
| **`release-10`** *(unaccepted excl.)* | **PRESENT** (2-fault shared bypass) | Exclusion | `#33`: `repro_release10_coherent_dual_derived_fault_8b` (Regular)<br>`#37`: `repro_release10_coherent_dual_custody_fault_8b` (Custody `F(0,3)`) | Strict replay panics (`RC=77`, coherent identical dual-pass fault bypasses double-exec & verify in both Regular & Custody); companion mode defers (`RC=0`, `def_shared=1`). |

**No new product security bugs** were found on `zpq-blake2-160 0.3.0 @ 7cc87e82` across all 5 lanes in both `Regular` and `Custody` modes (0 OTK frontier violations, 0 tree-grafting releases, 0 `NotCanonical` bypasses, 0 `MessageDigest.index` OOB panics, 0 heap/error candidate-byte leaks).

---

## 4. Build, Hygiene, & Smoke/Soak Evidence

- **Toolchain & Build:** `CARGO_TARGET_DIR=$HOME/.tmp/target-k2w1-exp TMPDIR=$HOME/.tmp/scratch-k2w1-exp cargo +nightly fuzz build` (and verified on pinned `nightly-2026-07-15`): **0 warnings, 0 errors** across all 7 binaries in `local-fuzz/k2-w1/fuzz`.
- **Hygiene:**
  - `tool-6` (zero `/tmp`/`tmpfs`): verified clean via grep & env.
  - `tool-7` (portable relative paths): zero `/home/evan` absolute paths in `local-fuzz/k2-w1/`.
  - `tool-10` (clean-room oracle isolation): `k2-w1-clean-oracle/Cargo.toml` depends ONLY on `blake2`, `hmac`, `sha2`.
  - Plan check: `PYTHONDONTWRITEBYTECODE=1 python3 -I reviews/crypto/check-wallet-property-test-plan.py` → **`PASS`** (`WPT-20` remains `platform-required`).
- **Local Smoke / Soak Results (`FUZZ_DEFER_KNOWN_BUGS=1`, 0 crashes, 0 timeouts, 0 FPs):**
  - **Target `#33` (`blake2_w1_checked_and_erase`, 30s empty-corpus soak):** `533` runs, `cov: 1613`, `ft: 3086`, `rss: 156Mb`, `a_noncanon_rej=1`, `c_dual_not_canon=1`, exit `0`.
  - **Target `#28` (`firmware_release_barrier`, 15s empty-corpus soak on `bonsai.tf-pin @ 3b823a81`):** `108` runs, `cov: 3415`, `ft: 4356`, `ledger_apdus=655`, `ledger_corrupt_blocked=8`, exit `0`.
  - **Target `#37` (`bonsai_otk_grafting_and_canon`, 30s empty-corpus soak):** `468` runs, `cov: 2035`, `ft: 3637`, `rss: 93Mb`, `l0_reg=4`, `l0_cust=8`, `l0_obs=40`, `l4_leak0=17`, exit `0` (total wall `58s` incl. `22s` `LLVMFuzzerInitialize` Custody setup — immune to `-timeout=30`).
  - **Target `#37` (40-seed all-lanes/both-modes verification sweep with `FUZZ_TRACE=1`):** `cov: 2828`, `ft: 5768`, `rss: 96Mb`, **every single reachability counter non-zero** (`l0_reg=2`, `l0_cust=1`, `l0_obs=10`, `l1_reg=6`, `l1_cust=2`, `l1_nc_l0=2`, `l1_nc_l1=2`, `l1_nc_l2=1`, `l1_forge=2`, `l2_reg=2`, `l2_cust=2`, `l2_cc_site=4`, `l2_nc=4`, `l2_diff=4`, `l3_r2c=3`, `l3_c2r=3`, `l3_key=4`, `l3_didx=3`, `l4_leak0=11`, `def_top=1`, `def_sec_tail=1`), exit `0`.
  - **Target `#37` (60s seeded companion soak on pinned `nightly-2026-07-15`):** `99` runs (`40 -> 75` corpus), `cov: 2812`, `ft: 5967`, `rss: 169Mb`, **23/23 reachability counters non-zero** (`l0_reg=5`, `l0_cust=1`, `l0_obs=21`, `l1_reg=11`, `l1_cust=4`, `l1_nc_l0=4`, `l1_nc_l1=4`, `l1_nc_l2=2`, `l1_forge=2`, `l2_reg=6`, `l2_cust=8`, `l2_cc_site=14`, `l2_nc=14`, `l2_diff=14`, `l3_r2c=7`, `l3_c2r=9`, `l3_key=15`, `l3_didx=6`, `l4_leak0=21`, `def_top=4`, `def_sec_tail=1`, `def_shared=3`), 0 crashes, 0 timeouts, 0 artifacts, exit `0`.

---

## 5. Cloud Deployment Recommendations (for `@cluster-deployer` after `@expansion-verifier` sign-off)

- **Pin update (`pins.toml`):** update `[repos.bonsai_checked_040]` → `rev = "7cc87e82b3412d3f3360729c8c0f5db99508a199"`, `short_rev = "7cc87e8"`, `crate_version = "0.3.0"`, `targets = [33, 37]`.
- **Target `#33` (`blake2_w1_checked_and_erase`):** `pq-fuzz-k2w1`, `fuzz_dir = "local-fuzz/k2-w1/fuzz"`, `fork_workers = 2`, `allowed_cpus = "11-12"`, `soak_mode = "companion"`, `companion_env = { FUZZ_DEFER_KNOWN_BUGS = "1" }`.
- **Target `#37` (`bonsai_otk_grafting_and_canon`):** `pq-fuzz-k2w1`, `fuzz_dir = "local-fuzz/k2-w1/fuzz"`, `fork_workers = 2`, `allowed_cpus = "13-14"`, `rss_limit_mb = 2048`, `unit_memory_max = "5G"`, `timeout_seconds = 60`, `soak_mode = "companion"`, `companion_env = { FUZZ_DEFER_KNOWN_BUGS = "1" }`.
- **Target `#28` (`firmware_release_barrier`):** rebuild on `pq-fuzz-k2w1` once `bonsai.tf-pin` (`3b823a81`) is synced to `pq-fuzz-k2w1` (`k2-w1/ledger-wrap` is now aligned!).
