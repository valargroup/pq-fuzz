# Bonsai & Ledger Local Fuzz Manifest (Targets 1–7)

- **Pinned subject checkout**: `valargroup/bonsai` @ `3b823a81493dc99e51cc7584c8a7c01a4938b224` (`zpq-blake2-160 0.3.0`, PR #45 reverting PR #40: BLAKE2b-512 FORS/XMSS parents + 167-byte parameter block + WOTS+C, read-only detached worktree `../../../../../../bonsai.tf-pin`)
- **Toolchain**: `nightly` (`rustc 1.99.0-nightly (af3d95584 2026-07-09)`, `cargo +nightly fuzz`, AddressSanitizer + `sanitizer-coverage-inline-8bit-counters` + `trace-compares` + `opt-level = 3` + debug assertions + overflow checks)
- **Resource & hygiene controls**:
  - `CARGO_TARGET_DIR="$HOME/.tmp/target-bonsai-main"` and `TMPDIR="$HOME/.tmp/scratch-bonsai-main"` (on-disk filesystem; zero `/tmp` or `tmpfs`, `tool-6`).
  - Every build and test run acquires `$HOME/.tmp/resource-cargo.{0,1,2}.lock` via `flock` with `CARGO_BUILD_JOBS=6` and `timeout 1800` (never `ulimit -v` under ASan).
  - Zero hardcoded machine paths (`tool-7`); strict `set -euo pipefail` with zero swallowed exit codes (`tool-9`).
  - **Oracle independence (`tool-10`)**: `bonsai/src/{refimpl,oracle,layout,record}.rs` are written strictly from `docs/spec.md` (ZPQ-B2SB-160) using independent `blake2s_simd` / `blake2b_simd` crates and contain zero imports of `zpq_blake2_160`, `bonsai_crate_internals`, or RustCrypto `blake2`.
  - **Real libFuzzer (`tool-5`)**: All 6 Bonsai targets built and smoke-tested under `cargo +nightly fuzz`. Target 7 (`local-fuzz/ledger/`) is maintained separately.

## Summary Table (10 s Local Smoke Runs @ `3b823a81` for Targets 1–6)

| # | Target | Revision | Features / Mode | Smoke | Execs (`#DONE`) | Coverage (`cov:` / `ft:`) | Corpus Files | Verdict |
|---|---|---|---|---:|---:|---|---:|---|
| 1 | `verify_raw` | `3b823a81` | `sign,std,trace` (+ untraced internal) | 10 s | 54,816 | `cov: 610`, `ft: 1066` | 116 | **PASS (exit 0)** |
| 2 | `verify_structured` | `3b823a81` | `sign,std,trace` (**+ WPT-08** non-minimal counter & `is_canonical`) | 10 s | 674 | `cov: 944`, `ft: 2270` | 119 | **PASS (exit 0)** |
| 3 | `regrind_verify` | `3b823a81` | `sign,std,trace` | 10 s | 348 | `cov: 587`, `ft: 1619` | 71 | **PASS (exit 0)** |
| 4 | `sign_roundtrip` | `3b823a81` | `sign,std,trace` | 10 s | 12 | `cov: 1142`, `ft: 2010` | 11 | **PASS (exit 0)** |
| 5 | `signer_rules` | `3b823a81` | `sign,std,trace` | 10 s | 15 | `cov: 1335`, `ft: 2453` | 14 | **PASS (exit 0)** |
| 6 | `primitives_diff` | `3b823a81` | `bonsai-crate-internals` vs `blake2{s,b}_simd` & `blake2` | 10 s | 69,405 | `cov: 1016`, `ft: 1111` | 52 | **PASS (exit 0)** |
| 7 | `apdu_state_machine` (strict) | `55798eb` (see `local-fuzz/ledger/`) | verbatim `ledger/src/*` (**+ WPT-09/12/13**) | strict | crash on seed 02 | exposes WPT-12 barrier gap | 10 | **EXPECTED FAIL (exit 1)** |
| 7 | `apdu_state_machine` (companion) | `55798eb` (see `local-fuzz/ledger/`) | `FUZZ_DEFER_KNOWN_BUGS=1` (**+ WPT-09/12/13**) | 10 s | 11 (2,606 APDUs) | `cov: 1815`, `ft: 3762` | 10 | **PASS (exit 0)** |

> **Cloud soak note for Target #7**: `apdu_state_machine` **MUST** run with `FUZZ_DEFER_KNOWN_BUGS=1` in cloud soak mode because the current Ledger research firmware (`bonsai.tf-pin@55798eb/ledger/src/`) intentionally streams 20-byte randomizer / FORS / WOTS chunks incrementally over `0x21 Next` before full signature completion and verification (violating WPT-12 `release.single-output-barrier`) and does not zeroize `Signer.piece` on mid-sign `0x24 Setup` / `0x25 Start` aborts (violating WPT-13 `release.erase-failure-buffers`). Pass `FUZZ_TRACE=1` during replay to print every decoded APDU command and response status word to `stderr`.

---

## Per-Target Details

### 1. `verify_raw` (`FUZZ-001`)
- **Source**: `bonsai/fuzz/fuzz_targets/verify_raw.rs`
- **Reachability**: `total=54816 exact_len=14660 rej_pk_len=5438 rej_sig_len=34718 rej_l0=11144 rej_l1=1953 rej_l2=822 rej_root=614 accepted_kat=127 zero_alloc_checked=54816`
- **Oracle**: `zpq_blake2_160::verify` == `internals::verify_untraced` == independent `refimpl::verify` (`blake2s_simd`/`blake2b_simd`), zero-allocation guard (`0` calls / `0` bytes), exact `trace::counts()` bounds `(f <= 435, t <= 216, t_blocks <= 242, digits <= 3, md <= 1)` (exact `(435, 216, 242, 3, 1)` on accept, `0` on bad length), and known-KAT-only accept check.

### 2. `verify_structured` (`FUZZ-002` + `WPT-08`)
- **Source**: `bonsai/fuzz/fuzz_targets/verify_structured.rs`
- **Reachability**: `total=673 regular=572 custody=83 nonminimal_kat=18 canonical_accepted=148 nonminimal_valid_accepted=31 rej_len=48 rej_l0=274 rej_l1=77 rej_l2=51 rej_root=44 counter_advance_ops=114 resign_nonminimal_ops=41 regrind_ops=38`
- **Oracle**: Strict non-malleability across 11 field-aware mutation operators (including attacker-side `MutateCounterAndAdvance` and signer-side `ResignNonMinimalCounter` on layers 0/1/2), plus WPT-08 canonicality separation (`oracle::is_canonical == Ok(true)` on honest Regular & Custody signatures, `Ok(false)` on `second-counter-in-layer-0` KAT and dynamically resigned non-minimal signatures, while ordinary `zpq_blake2_160::verify` accepts permissively and rejects any further field tamper).

### 3. `regrind_verify`
- **Source**: `bonsai/fuzz/fuzz_targets/regrind_verify.rs`
- **Reachability**: `total=348 skipped_short=16 reached_root_cmp=332 full_work_crate_verified=332 accepted=0`
- **Oracle**: 100% of non-short inputs reach `Err(Reject::Root)` in `refimpl::verify`, execute exact full work `(f=435, t=216, t_blocks=242, digits=3, md=1)` in `zpq_blake2_160::verify`, and reject across traced & untraced verifiers.

### 4. `sign_roundtrip`
- **Source**: `bonsai/fuzz/fuzz_targets/sign_roundtrip.rs`
- **Reachability**: `total=12 cached_regular=10 seed_varying=2 empty_msg=3 long_msg_gt_128=1`
- **Oracle**: PK equality, determinism, byte-for-byte equality with `refimpl::Key::sign`, verification acceptance, regular-slice check (`position & 0xFE00_8080 == 0`), and NUL-append rejection.

### 5. `signer_rules` (`FUZZ-004`)
- **Source**: `bonsai/fuzz/fuzz_targets/signer_rules.rs`
- **Reachability**: `total=15 cached_regular=14 seed_varying=1 ledger_entries=42 ledger_reconfirmations=3 max_wots_counter=16142 max_rand_cand=2120`
- **Oracle**: Independent `oracle::check_honest` + `oracle::is_canonical == Ok(true)`, cross-run `(pk_root, layer, tree, leaf)` OTS ledger consistency, determinism, serial vs 4-worker keygen parity, and `refimpl::Key::sign` byte equality.

### 6. `primitives_diff` (`FUZZ-003`)
- **Source**: `bonsai/fuzz/fuzz_targets/primitives_diff.rs`
- **Reachability**: `total=69405 keyed_20=44933 keyed_40=24472 keyed_clone_checks=69405 t_2node=69405 t_18node=45728 t_53node=23677 j_in_slice=62265 j_out_slice=45945 digit_topbit_clear=29343`
- **Oracle**: Exact byte agreement of `backend::KeyedBlake2b` (20B & 40B keys, arbitrary prefixes/chunks, mid-stream `.clone()`), `sign::derive_secrets` + 167-byte `PARAMETER_BLOCK` (BLAKE2b-512 parents, role/mode separation, plus separation from reverted PR #40 182-byte block), cached-midstate `Hashes::f` (BLAKE2s-256, 1 node) / `Hashes::t` (BLAKE2b-512 over 2-node FORS & XMSS parents + non-commutativity, 18 FORS roots, and 53 WOTS chain ends), `DigitSearch` / `wots::digits` / `digits_from_words`, `inner_hash` / `message_hash` / `message_digest` + `[212..512)` bit invariance, `Position`/`Address`, and regular-slice mask equivalence vs independent `blake2s_simd` / `blake2b_simd` and naive one-shot `blake2`.

### 7. `apdu_state_machine` (`FUZZ-017` + `WPT-09/12/13`)
- **Source**: `ledger/fuzz/fuzz_targets/apdu_state_machine.rs` (support: `ledger/src/lib.rs`, RNG shim: `ledger/shim-sdk/src/lib.rs`)
- **Verbatim pinned files**: `bonsai.tf-pin/ledger/src/{address,fixture,scheme,scheme/fast,scheme/cache_tag,scheme/lower_cache,sign}.rs` + verbatim `main.rs` dispatch (`AppSW`, `Instruction`, `handle_apdu`). On non-ARM host builds, `ledger/src/scheme/rounds.S` is a stub so `fast.rs` compiles verbatim and links to a pure-Rust `b2s_rounds` in `ledger/src/lib.rs`. Host Merkle tree reconstruction (`build_tree_levels`) uses independent `refimpl::Hashes::h` (BLAKE2s-256).
- **Unit parity test**: `ledger_firmware_reproduces_fixture_130_verbatim` verified exact byte-for-byte match against `bonsai.tf-pin/vectors/pk.bin` and `vectors/130.sig` (plus `refimpl::verify` & `oracle::is_canonical == Ok(true)`).
- **Strict mode**: Exits `1` immediately on seed `02_full_sign_uncached`, reproducing the WPT-12 early-stream release barrier violation (`20/7812` bytes emitted over `0x21 Next` before FORS/XMSS layers are computed or verified).
- **Companion mode (`FUZZ_DEFER_KNOWN_BUGS=1`)**: Exits `0` cleanly (`runs=11 apdus=2606 setups_completed=10 pre_setup_gates=427 corrupt_top_paths_blocked=3 corrupt_0x27_blocked=1 corrupt_0x2c_blocked=1 valid_top_paths=11 sigs_verified=6 cache_fills=6 cache_reuses=2 cache_tamper_rej=5 cache_stale_rej=2 mid_sign_aborts=3 known_bug_early_stream_barrier=9 known_bug_post_abort_unzeroized=3 raw_apdus=3`).
- **`FUZZ_TRACE=1` replay**: Verified 229 decoded `[apdu-trace]` lines on `corpora/apdu_state_machine/06_corrupt_0x27_and_0x2c_top_tree`.
