# Plan: tooling-ci

Scope: the cross-cutting test infrastructure that the lanes `scheme-crate`, `signature-zip`, `protocol-zip`, `common`, `node`, `wallet` and `hardware-ecosystem` depend on. Repos and pins: `valargroup/bonsai` `289d172` (`zpq-sha2-160` 0.2.0); `zakura-core/common` `70148e5a`; `zakura-core/zakura` PQ stack (`a785b05800` in claude, `84bf4533e2` in gemini, `e9ef679825` in codex); `zakura-core/wallet-libraries` `pq-keys` (`d6e2f404` in claude and gemini, `58c800ca` in codex); signature ZIP `d7112ed7`; protocol ZIP `e3a35a32`. "Bug" in this plan means a defect in a test tool or a false claim in an effort's results. Product bugs belong to the other lane plans.

State today: no upstream repository has a fuzz target for PQ code, a second implementation in CI, a MUST-to-test matrix, a benchmark suite, or a written release gate. The three efforts each built most of these tools in the audit folder. They overlap heavily, use three ID schemes, three status vocabularies and three sets of pins. This lane ran the cheap Python tools on 2026-12-05 (table in "Not verified"). This lane ran no cargo build, as the brief requires.

## Kept tool per category

One artifact per category survives. Every other artifact donates its named idea and is then dropped.

| Category | Kept tool | Lives upstream at | Merged in from the other efforts | Dropped |
|---|---|---|---|---|
| Scheme reference implementation (Python) | claude `harness/sig-cleanroom/bonsai_ref.py` (408 lines, ZIP line cited at each step, signs both modes) | `bonsai/reference/bonsai_ref.py` | gemini `bonsai_inspect.py` subcommands (`sig --check-minimal`, `audit-kat`) as a CLI on top of it (`gemini:TOOL-005`) | gemini `bonsai_oracle.py` scheme half: it names the crate as a normative source and re-signs regular keys only (tool-10, tool-11) |
| Scheme reference implementation (Rust, test-only) | claude `harness/matrix-scheme/src/refimpl.rs` (own layout constants, streaming SHA-2 and HMAC only) | `bonsai/tests/common/refimpl.rs` | — | gemini `06/harness/src/ref_oracle.rs`: it imports its parameters from the crate under test (tool-10) |
| Protocol oracle: script | claude `harness/matrix-proto/src/refinterp.rs` + `gen.rs` (`claude:matrix-proto` C-3) | new dev-only crate `common/crates/zcash_script_reference` | gemini 256-opcode executed and skipped sweep (`06/harness/tests/common_script_and_tx.rs`) as a table test against the reference | — |
| Protocol oracle: digests, v7 codec | claude `harness/verify-proto/check_vectors.py` (from ZIP 248 and ZIP text, imports nothing from Common) and `harness/proto-impl` `ref_digest` | `common/scripts/zip248/` beside the existing oracle; `ref_digest` in the C-4 test module | gemini `bonsai_oracle.py` sections 5 and 6 (ZIP 32 derivation, F4Jumble, Bech32m, UA and UIVK rules) as a separate `pq_address_ref.py`; codex `wire_matrix.py` (69 wire cases), `wallet_oracle.py` (ZIP 32) | codex `inspect_spends.py` as a tool (it calls Common's own oracle); its fixtures stay |
| Known-answer vectors: scheme | claude `harness/sig-cleanroom/vectors/{positive,negative}.json` + `gen_kats.py` + `SHA256SUMS` | `bonsai/vectors/` beside `kat.json` | gemini `vec-004` nine root-matching illegal-counter cases and three non-minimal valid cases; gemini `vec-005` SHA-2 and HMAC boundary cases; codex 128-length padding sweep (`check_signers.py --padding-sweep`) | gemini `MANIFEST.json` (upstream already uses `SHA256SUMS`) |
| Known-answer vectors: protocol | claude `harness/verify-proto/vectors/pq_vectors.json` (5 transaction shapes, every intermediate digest) | `common/crates/zcash_transparent/src/pq/test_vectors/`, cited by the ZIP | codex `single-key-v7{,-testnet,-regtest}.bin` + `spend-digests.json` (three-network signed spend); codex `viewing-keys.tsv`, `viewing-keys-shared-width.tsv`; gemini `vec-008`, `vec-009` (real curve points), `vec-010` | — |
| Differential corpus | codex `verify_corpus.py` (expected verdicts, region table in wire order) | `bonsai/host/verify_corpus.py` | claude `interop.py` re-grind mutator (`testutil.regrind`) so mutants reach checks after the first digit hash; third verifier = `bonsai_ref.py` | claude `interop.py` as a separate script; gemini `bonsai_bench --verdicts-out` (500 cases, two backends of one code base) |
| Signer-rule checker | claude `harness/matrix-scheme/src/oracle.rs` (`check_honest`, `regrind`, `walk`, one-time-key ledger) for Rust signers | `bonsai/tests/common/oracle.rs` | codex `check_signers.py` + `signing_samples.rs` as the black-box form for firmware and third-party signers, after tool-12 is fixed; gemini `TOOL-007` items 3–5 (ledger across a batch, latency histogram) | — |
| Mutation testing | none exists for production code. Start from gemini `TOOL-003` (cargo-mutants plus 15 hand-written security mutants) and claude `matrix-proto/scripts/mutate_reference.py` (31 reference mutants, 30 killed) | `bonsai/mutants.toml`, `common/mutants.toml`; Zakura keeps its `scripts/mutation_joint_run.py` | claude `sig-impl/tests/mutation.rs` and `canonical.rs` stay as input-mutation tests | gemini's ">95% kill rate" target: no run backs it |
| Fuzz targets | claude targets where one exists (they ran under libFuzzer); gemini targets for surfaces only gemini wrote | Local audit harnesses | list in "Tests to land" | gemini deterministic `fuzz_smoke.rs` runners as evidence of fuzzing (tool-5) |
| Benchmarks | one suite, four parts: codex `verify_timing.rs` (backends); upstream `examples/custody_timing.rs` + gemini `bonsai_bench.rs` rows `BENCH-001`, `BENCH-002` (sign, keygen); claude `harness/verify-proto/src/bin/worstcase.rs` (hash-heavy scripts with a legacy baseline); gemini `07/zakura-harness` `bench_zakura_pq` `BENCH-010` (block level, thread counts) | `bonsai/benches/`, `common/crates/zcash_transparent/benches/pq_spend.rs`, `zakura/crates/zakura-consensus/benches/` | codex `signer_heap.rs` (heap); codex `count_work.py` and claude `sig-impl/tests/cost.rs` (deterministic hash counts) | claude `harness/proto-impl/src/bin/bench.rs` step 5 (tool-1); claude `crosscheck/hashbench` (duplicate of `worstcase`) |
| Traceability | claude `PROPERTIES-{scheme,protocol}.md` generated from `properties_data.py` (243 properties; the generator resolves each test name to `file:line` and fails on an unresolved name) | data file + checker in each code repo (decision 1) | codex `audit_clauses.py` ZIP SHA-256 pin and "every keyword line maps to exactly one row" check; gemini `traceability_check.py` cross-reference integrity and `query_catalog.py` filters | gemini `catalog.json` as the matrix (tool-3, tool-16); codex `clause-map.tsv` rows fold into the claude data |
| Release gates | one checklist, below | data file read by a CI script in Zakura (decision 8) | gemini Gates 1–7, codex `release_matrix.py` and four decisions, claude README items 1–23 | — |
| Finding catalogue | claude `tools/build_catalog.py` output + `lanes/crosscheck/dedup-map.md` (104 clusters) | stays in the audit folder | gemini `catalog.json` items and codex files as extra members of each cluster, with the evidence grade of this brief | gemini P0–P3 priorities (tool-16) |

## Bugs

| ID | Bug | Evidence grade | Sources | Fix | Test that proves the fix |
|---|---|---|---|---|---|
| tool-1 | claude `proto-impl` hash-heavy bench reports 13 ms per 2 MB block. Its body hashes the 7,813-byte item once. The correct body costs 453 ms. | reproduced (claude `verify-proto` `bench.out`, claude `crosscheck/hashbench`, gemini `BENCH-008` 468 ms; this lane read `proto-impl/bench.out:13`) | `claude:verify-proto-12`, `claude:crosscheck-1`, `gemini:ADV-005`, `gemini:IMPL-031` | Delete step 5 of `proto-impl/src/bin/bench.rs`. Keep `worstcase.rs`. | The kept bench asserts, through a counting hasher, 85 x 7,813 hashed bytes per input before it reports a time. |
| tool-2 | Wall-clock figures for one workload on one CPU model disagree. Hash-only 2 MB block: 453 ms (`verify-proto`), 455–468 ms (gemini), 791 ms (`crosscheck/hashbench`, core 4). One verification: 56 µs (gemini), 81 µs (crosscheck), 95 µs (`verify-proto`), 116 µs (codex), all portable backend. claude `README.md` item 11 prints "453–791 ms" as if the workload varied. | read only (this lane compared the recorded outputs; no rerun) | `claude:crosscheck-1`, `claude:verify-proto-12`, `gemini:06/RESULTS.md` §4.2, `codex:benchmarks.md` | The bench suite records core id, core class (the HX 370 mixes Zen 5 and Zen 5c cores), governor and load. It reports hash-block counts first and time second. | Two runs of the suite on an idle pinned performance core agree within 5%. The count column is identical on every host. |
| tool-3 | gemini `README.md` says "368 Verified Items" and "VERIFIED PASS". The checker proves that IDs are contiguous and cross-references resolve. A `PROP` counts as covered when it links to a `TEST` card. The phase 2 scan counts an ID as covered when the string appears in any file, `.md` included. | reproduced (this lane ran `tools/traceability_check.py --check-phase2`: all pass; then read lines 200–300) | `claude:crosscheck-22`, `claude:parallel-diff.md` C7 | Rename the status to "cross-references resolve". Take coverage from the kept matrix only. | The kept checker fails when a property names a test that does not exist or did not run. |
| tool-4 | gemini fuzz IDs drift between catalogue and harness. Catalogue `FUZZ-003` is a primitives differential. Catalogue `FUZZ-004` is the smallest-counter, parallel-signer and cache-fault target. Harness `fuzz_003` is a sign round trip and `fuzz_004` is context framing. `06/RESULTS.md` reports "11 / 11 fuzz targets", so two catalogue targets look done and are not written. | PoC exists, read (catalogue cards and `06/harness/src/fuzz.rs:172,195,249`) | `gemini:FUZZ-003`, `gemini:FUZZ-004`, `gemini:06/RESULTS.md` §5 | Name targets by content, not number. Write `primitives_diff`. `signer_rules` (claude) covers the counter half of `FUZZ-004`. | The fuzz table in "Tests to land" has one row per target and each row names a file that exists. |
| tool-5 | gemini fuzz targets never ran under libFuzzer. "Smoke-tested" means a `cargo test` loop with a seeded PRNG. `FUZZ-017` fuzzes a hand-written model of the Ledger APDU protocol, not the firmware handler. | read only (`06/RESULTS.md` §5, `07/RESULTS.md` §5, `apdu_state_machine.rs:1–40`) | `gemini:FUZZ-001`–`FUZZ-017` | Run each kept target once under cargo-fuzz for at most 60 s and record runs and coverage. Rebuild `apdu_state_machine` on the real handler in `bonsai/ledger/src` (hardware-ecosystem lane). | A log line per target with exec count and edge coverage, as `claude/lanes/sig-impl/logs/fuzz-*.log` has. |
| tool-6 | Build output points at `/tmp`, which is RAM-backed on this host. gemini `README.md:106–107`, `06/RESULTS.md` and `07/RESULTS.md` give `CARGO_TARGET_DIR=/tmp/bonsai-pt-0x` and `/tmp/verdicts_*.json`. `07/run_all.sh` falls back to `/tmp` when `TMPDIR` is unset. codex `ledger_emulator.sh` writes `/var/tmp/speculos.log`. | read only (grep of the three trees) | `claude:crosscheck-22` | Default to `${TMPDIR:-$HOME/.tmp}`. The runner refuses a target directory on `tmpfs`. | `CARGO_TARGET_DIR=/tmp/x ./run_all.sh` exits non-zero before any build. |
| tool-7 | Harnesses hardcode one machine. gemini `Cargo.toml` files use `/home/evan/.cargo/git/checkouts/common-d6b2…/70148e5` and `/home/evan/src/valar/…`. gemini `bonsai_oracle.py:1159` reads vectors from `~/.cargo/registry`. claude `rustcli.py`, `build_properties.py` and `mutate_reference.py` default to `/home/evan/…` paths. gemini `tools/__pycache__` is world-writable and committed. | read only | — | Upstream copies take paths from arguments or the workspace. Delete `__pycache__`; run Python with `-I` and `PYTHONDONTWRITEBYTECODE=1`. | Each tool runs from a fresh clone in CI. |
| tool-8 | claude `check_kat.py` prints `BAD` and exits 0 on a mismatch. `claude:matrix-scheme` PR 4 names it as the CI job "From-ZIP reference". | read only (source; this lane ran it: 27 good, 35 s, so the failing path did not run) | `claude:sig-cleanroom-1`, `claude:lanes/matrix-scheme/upstream-plan.md` PR 4 | `sys.exit(1 if res["bad"] else 0)`. | Flip one byte of one KAT signature in a copy; the script exits 1. |
| tool-9 | claude `sig-impl/scripts/run_all.sh` and `matrix-scheme/scripts/run_all.sh` pipe `cargo test` into `grep … \|\| true`. A failing suite exits 0. `STATUS.md` cites both scripts as the run record. | read only | `claude:STATUS.md` | Drop the filter or test `${PIPESTATUS[0]}`. | A deliberately failing test makes the script exit non-zero. |
| tool-10 | Two gemini "independent" oracles are not independent on parameters. `ref_oracle.rs` imports `FORS_HEIGHT`, `HEIGHTS`, `LIVE_HEIGHTS`, `WOTS_DIGIT_SUM` and others from `zpq_sha2_160::params`. `bonsai_oracle.py` lists the crate as a normative source. A wrong constant in the crate passes both. | read only (`ref_oracle.rs:6–13`, `bonsai_oracle.py:9–12`) | `gemini:TOOL-001`, `gemini:05/RESULTS.md` | Keep the claude references. A review rule rejects any import from the crate into a reference (`claude:matrix-proto` C-3 review point). | CI greps the reference files for `zpq_sha2_160::params` and `use zcash_script` and fails on a hit. |
| tool-11 | gemini `bonsai_oracle.py --self-test` uses bare `assert` (off under `python -O`), prints a fixed "27/27", and re-signs the 4 regular cases only. No gemini tool re-signs a high-volume key. | reproduced (this lane ran it: pass, 3.4 s; read lines 1162–1210) | `gemini:05/RESULTS.md` §2.1 | Moot once `bonsai_ref.py` is the kept signer; it reproduces `custody-high-position` byte for byte. | `check_kat.py` output line `custody-high-position … sig=ok`. |
| tool-12 | codex `check_signers.py` fits one sample file only. It asserts 34 samples per profile and takes `derive_secret` from upstream `host/test_vectors.py`. It cannot check firmware output or PR #13 output unchanged, and its key derivation is upstream's. | read only (source; `claude:crosscheck` ran it: 68 signatures, 204 counters, 4.7 s) | `codex:check_signers.py`, `claude:parallel-diff.md` §3 | Take sample counts from the file. Derive with `bonsai_ref.py`. Accept `high-volume` and `custody` until the name is frozen. | The tool passes on a 3-line sample file and fails on a sample that uses the second qualifying counter (gemini `vec-004` `non_minimal_valid_cases`). |
| tool-13 | codex `audit_clauses.py` covers keyword lines only: 16 scheme lines and 48 protocol lines in 29 rows. claude lists 96 and 147 properties. The key-derivation ZIP has no rows. "Evidence" means the named file exists. | reproduced (this lane ran it at the claude pins: `scheme: mapped 16`, `protocol: mapped 48`) | `codex:audit_clauses.py`, `codex:clause-map.tsv` | Keep its two mechanisms (hash pin, one row per keyword line). Take rows from the claude data. | The merged checker fails on an unmapped keyword line and on a row whose test is missing. |
| tool-14 | The three efforts tested different node and wallet commits and four toolchains (1.94.0, 1.97.1, 1.98.0, 1.99.1). No file states which result belongs to which pin. | read only (`codex/replay.sh`, `07/RESULTS.md` §1, `claude/BRIEF.md`) | `gemini:TOOL-006` | One `pins.toml` read by every runner; a pin auditor in Zakura CI. | The auditor fails when Zakura's Common pin differs from the pin the vectors were generated at. |
| tool-15 | gemini marks 195 of 368 items `P0-critical`. Its Tier 3 gate "zero unwaived P0/P1" cannot be met or used. | reproduced (this lane ran `tools/query_catalog.py --stats`) | `claude:crosscheck-22` item 4, `gemini:TOOL-014` | The merged catalogue uses severity from the lane plans plus the evidence grade. | — |
| tool-16 | gemini reproducers assert the buggy behaviour. They pass today and fail when the fix lands. Nobody can upstream them as written. | read only (`06/RESULTS.md` §3, `07/RESULTS.md` §4) | `gemini:06/harness/tests/bug_reproducers.rs`, `gemini:07/*/tests/bug_reproducers.rs` | Each lane inverts its reproducers into correct-behaviour tests that land in the fix PR. | The test fails before the fix commit and passes after it. |
| tool-17 | claude `README.md` "Not covered anywhere" lists ARM and big-endian. codex ran an emulated ARMv7 heap probe and a 32-bit big-endian PowerPC verifier (571 verdicts). | claimed (codex run record in `property-evidence.md` PROP-003 and `benchmarks.md`; this lane read only the head of `big_endian_verify.rs`) | `codex:hardware-review.md`, `codex:big_endian_verify.rs`, `codex:signer_heap.rs` | Add both to the CI matrix so the claim has a run record (`claude:matrix-scheme` PR 1 rows `arm`, `arm-asm`; add a `powerpc-unknown-linux-gnu` row under `cross`). | CI rows green. |
| tool-18 | claude `verify-proto/check_vectors.py` checks `common_output.json` and writes `pq_vectors.json` in the same run. A CI check would regenerate the file it guards. | read only (docstring and source) | `claude:verify-proto-17` | Split into `--check` (default, read-only) and `--write`. | `--check` leaves `git status` clean. |
| tool-19 | gemini `vec-004` `tamper_and_length_negatives` store `signature_sha256`, not the signature. A consumer cannot run those 11 cases without the generator. | reproduced (this lane listed the JSON keys) | `gemini:VEC-004` | Use claude `negative.json`, which stores every signature and a `reason`. | `tests/vectors.rs` runs every negative from the file alone. |
| tool-20 | No effort ran code-mutation testing on production code. claude `mutation.rs` mutates inputs. claude `mutate_reference.py` mutates the reference to grade the tests. gemini `TOOL-003` is a design. | read only | `claude:matrix-proto` README, `gemini:TOOL-003` | Step 12. | A first mutation report with the surviving mutants listed. |
| tool-21 | codex "second implementation reproduced 12 signatures" uses claude `bonsai_ref.py`. It is not a third implementation. | reproduced (`claude:crosscheck` ran `compare_reference.py`: 68 verified, 12 reproduced, 63 s) | `claude:crosscheck-22` item 3, `codex:compare_reference.py` | State the count of independent code bases as three: crate, upstream `host/verify.py` (same authors as the crate, verify only), `bonsai_ref.py`. | — |

## Improvements

| ID | Improvement | Evidence grade | Sources | Change | Test that proves it |
|---|---|---|---|---|---|
| tool-30 | One status vocabulary. | — | `claude:PROPERTIES-scheme.md`, brief | Coverage: `covered-upstream`, `covered-harness-only`, `partial`, `uncovered`, `signer-only`. Evidence: `reproduced`, `PoC exists, read`, `read only`, `claimed`, `refuted`, `stale branch`. No tool prints "verified". | The checker rejects any other status word. |
| tool-31 | Tests carry their property IDs. | — | `claude:build_properties.py --tag-tests`, `gemini:TOOL-002` (`// verifies:`) | A `Properties: SP-n, PP-n` comment line above each test. The checker reads the tags and the data file and fails when they disagree. | Remove a tag; CI fails. |
| tool-32 | Negative vectors name the failing check of the ZIP, not an error variant of any implementation. | PoC exists, read (`negative.json` has 9 reason strings; 44 of 96 cases reach the root comparison) | `claude:sig-cleanroom-12`, `claude:matrix-proto-11` | Scheme reasons stay (`sig-length`, `layerN-digit-hash-top-bit`, `root-mismatch`, …). Protocol vectors give a verdict and the ZIP rule number only. | `host/test_vectors.py` compares the Python verifier's reason with `reason`. |
| tool-33 | Vectors may not change without a label change. | — | `claude:matrix-scheme` PR 8, `gemini:TOOL-001` item 2, `codex:release-compatibility.md` | CI script on `vectors/SHA256SUMS`; each consuming repo checks the same hashes. | Change one vector without a label change; CI fails. |
| tool-34 | Release matrix as a pre-release job. | claimed (codex run record `release-matrix.csv`; needs 8 builds, not rerun) | `codex:release_matrix.py`, `claude:crosscheck-13` | Run on a release tag only. It separates "verifies" from "restores the same key". | Matrix row for the tagged commit agrees with the previous release or the label changed. |
| tool-35 | Cross-repo pin and drift auditor. | — | `gemini:TOOL-006`, `claude:node-6`, `claude:crosscheck-8` | Script in Zakura CI: Common pin, `zpq-sha2-160` version, vector hashes, verifier backend from `cargo tree -e features`. | Bump one pin alone; CI fails. |
| tool-36 | Compile-time constant cross-checks. | — | `gemini:TOOL-004` item 2 | `const _: () = assert!(…)` for `MAX_ARGUMENT_BYTES == SIGNATURE_BYTES + 1`, 7,812 and 40. | Build fails on a changed constant. |
| tool-37 | Supply-chain checks run. | read only (`claude:STATUS.md`: the installed `cargo deny` cannot parse the advisory database) | `claude:crosscheck-16` | Pin a working `cargo-deny` in CI for Bonsai and Common. | Job green on the pins. |
| tool-38 | Reference mutation as a standing check of the model tests. | reproduced by claude (30 of 31 killed; the survivor is an equivalent mutant) | `claude:harness/matrix-proto/scripts/mutate_reference.py` | Run it on the scheduled job after C-3 lands. It restores the file in `finally`; run it on a scratch copy anyway. | A new unkilled mutant fails the scheduled job. |
| tool-39 | Body linter as a tool for wallets. | — | `gemini:TOOL-009`, `claude:matrix-proto` C-9 | One function, `PqOutput::committing_to_checked`; no separate CLI. | Tests from the reference's `run_prefix`. |

## Optimizations

| What | Measured or estimated gain | Risk | Sources |
|---|---|---|---|
| Re-grind mutator in every differential and fuzz target | A plain mutant passes the first digit hash with probability 1/4141. A reground mutant always reaches the next check. Measured: 44 of 96 negatives reach the root comparison. | None; test-only. | `claude:matrix-scheme-6`, `claude:sig-cleanroom-11` |
| Deterministic hash-block counts as the regression signal | Removes the 2x wall-clock spread of tool-2 from CI. Counts are exact (435 `F`, 216 `T`, 243 blocks). | Counts miss cache and SIMD regressions; the bench suite still measures time off CI. | `claude:sig-impl` `cost.rs`, `codex:count_work.py`, `gemini:BENCH` §3 intro |
| Cached key pool in `sign_roundtrip` and `signer_rules` | `sign_roundtrip` reached 46 runs in 10 s and `signer_rules` 58 in 25 s because each run generates a key. Estimated 50–100x more runs with 8 fixed regular keys. | The fuzzer no longer varies key seeds; keep one seed-varying mode. | `claude:lanes/sig-impl/README.md:92`, `gemini:FUZZ-004` |
| `FakePqSigner` for wallet state-machine properties | gemini measured 0.50 µs per key against about 11 ms: 22,000x. | The fake hides signer bugs; pair with one real-signer test per property. | `gemini:IMPL-059`, `gemini:BENCH-013e` (claimed; not rerun) |
| Python reference in the blocking job: regular cases only | High-volume key generation costs 31 s of the 35 s run (measured here). Regular-only is about 4 s. | The high-volume signer check moves to the scheduled job. | this lane's run of `check_kat.py` |
| Smaller signer-gate counts on 4-thread runners | 512 and 256 signatures instead of 2,048 and 1,024; about 6 s here at full size. | Fewer one-time-key ledger collisions observed. | `claude:lanes/matrix-scheme/upstream-plan.md` PR 4 |
| One shared `CARGO_TARGET_DIR` for harnesses that compile Common | Avoids about 20 GB per harness. | Feature unification can mask a feature bug; CI builds each repo alone. | `claude:BRIEF.md` |

No optimization of a production code path belongs to this lane.

## Tests to land

### Codex review follow-up, December 6

- Run the clause audit against the pinned ZIP bytes. It maps 16 scheme lines and 48 protocol lines containing uppercase requirements. Review changes by actor and retain the executable evidence and scope for all 46 catalog properties, including algorithm steps written in ordinary prose. [Clause audit](../codex/audit_clauses.py) · [Clause map](../codex/clause-map.tsv) · [Property evidence](../codex/property-evidence.md)
- Replay the host fixtures and differential corpus when changing signing domains or transaction encoding. Track the single-core Bonsai/ECDSA fee comparison, end-to-end v7 verification at 1, 4 and 16 inputs, and wallet provisioning and recovery timings separately. [Replay and corpus](../codex/README.md#executable-evidence) · [CPU benchmarks](../codex/benchmarks.md) · [Wallet timings](../codex/wallet-timing.md)

### Earlier test plan

### Fuzz targets (each listed once)

Keep all targets and corpora in the local audit workspace. Build and smoke-test locally against pinned checkouts. The paths below identify the component under test. Defer publication to the separate fuzzing repository. Follow the [test batching plan](tests-and-fuzzers-entry.md#delivery-and-pr-scope) for deterministic regressions.

| # | Target | Component under test | Start from | Asserts | Smoke |
|---|---|---|---|---|---|
| 1 | `verify_raw` | `bonsai/fuzz` | claude `sig-impl/fuzz` (80,758 runs in 20 s); gemini `fuzz_001` adds zero-allocation check | no panic; crate, reference and all backends agree | 20 s |
| 2 | `verify_structured` | `bonsai/fuzz` | claude `sig-impl/fuzz`; gemini `FUZZ-002` mutation enum | field-aware edits of valid signatures; verdicts agree | 25 s |
| 3 | `regrind_verify` | `bonsai/fuzz` | claude `matrix-scheme/fuzz` | every input reaches the root comparison; all reject | 20 s |
| 4 | `sign_roundtrip` | `bonsai/fuzz` | claude `sig-impl/fuzz`; gemini `fuzz_003` | sign, verify, determinism, equality with the reference | 15 s |
| 5 | `signer_rules` | `bonsai/fuzz` | claude `matrix-scheme/fuzz`; gemini `FUZZ-004` adds worker count after PR #13 | every signer rule; one-time-key ledger | 30 s |
| 6 | `primitives_diff` | `bonsai/fuzz` | gemini `FUZZ-003` card; not written | HMAC, `F`, `T`, digit search and digest unpacking against naive forms | 20 s |
| 7 | `apdu_state_machine` | `bonsai/ledger/fuzz` | gemini `07/fuzz/ledger-apdu-fuzz` rebuilt on the real handler | no signature bytes after a corrupt top path; setup gate holds | 20 s |
| 8 | `pq_script_eval` | `common/fuzz` | claude `proto-impl/fuzz`; gemini `fuzz_006` commitment-matched mode and budget, stack-cap invariants | no panic; checks <= budget; stack caps | 30 s |
| 9 | `pq_vs_legacy` | `common/fuzz` | claude `proto-impl/fuzz` | PQ accept implies legacy accept with the same result | 20 s |
| 10 | `pq_model` | `common/fuzz` | claude C-6; not written | Common equals the reference interpreter | 30 s |
| 11 | `pq_spending_input_scan` | `common/fuzz` | gemini `fuzz_005` | scan round trip; argument cap | 10 s |
| 12 | `pq_context_framing` | `common/fuzz` | gemini `fuzz_004` | context over 255 bytes rejects; framing equals raw Bonsai | 10 s |
| 13 | `v7_tx_roundtrip` | `common/fuzz` | claude `proto-impl/fuzz`; gemini `fuzz_007` | read then write is the identity; auth edits keep the txid | 20 s |
| 14 | `v7_pq_sighash_diff` | `common/fuzz` | gemini `fuzz_008` with claude `ref_digest` as oracle | digest equals the from-text digest | 20 s |
| 15 | `unified_address_pq` | `common/fuzz` | gemini `fuzz_009`; claude `wallet` `fuzz_one` and the 74 lookup vectors as in-code seeds | accepted addresses satisfy the ZIP; `pq_lookup` and `decode` agree | 20 s |
| 16 | `ufvk_uivk_decode` | `common/fuzz` | gemini `fuzz_010`; codex `viewing-keys.tsv` as in-code seeds | `33*N` rule; no `0x04` in a UFVK | 15 s |
| 17 | `pczt_pq_roles` | `common/fuzz` | gemini `fuzz_011` | combine is commutative and idempotent; extract round-trips | 20 s |
| 18 | `pq_tx_diff` | `zakura/qa/fuzz/pq` | gemini `FUZZ-012` | Zakura and Common agree on decode, txid, auth digest | 20 s |
| 19 | `pq_consensus_check` | `zakura/qa/fuzz/pq` | gemini `FUZZ-013` | activation gate, coin kind, value conservation | 30 s |
| 20 | `pq_index_reorg` | `zakura/qa/fuzz/pq` | gemini `FUZZ-014` | index equals an in-memory oracle after every step | 45 s |
| 21 | `pool_and_deriv` | `wallet-libraries/zakura/pq-keys/fuzz` | gemini `FUZZ-015` | restore finds every issued address | 20 s |
| 22 | `pq_sqlite_state` | `wallet-libraries/…/zcash_client_sqlite/fuzz` | gemini `FUZZ-016`; blocked: `pq-backend` is a stale branch (32-byte receiver, Bonsai 0.1.0) | balances equal an in-memory oracle | 45 s |
| 23 | `FuzzPqAddressParse` | `lightwalletd/pqaddress` (Go) | gemini `FUZZ-018` card; implemented in `local-fuzz/lightwalletd` (**deferred from active campaigns for now**) | parse round trip; agreement with Rust on an exported corpus | 20 s |
| 24 | `FuzzV7TxParse` | `lightwalletd/parser` (Go) | gemini `FUZZ-018` card; implemented in `local-fuzz/lightwalletd` (**deferred from active campaigns for now**) | no panic; no PQ fields unless requested | 20 s |
| 25 | `k2_w1_candidate_diff` | `local-fuzz/k2-w1` (`C-FS`, `C-CS`, `C-TOP` + wallet/Keystone probe) | Stage E `WPT-01`, `WPT-02`, `WPT-07` (`wpt-fuzz-expansion.md`) | 40B K2 HMAC transcript & checked sign/verify match clean-room oracle across all 3 candidates; strict probe flags 60B `from_seeds` / unchecked APIs | 30 s |
| 26 | `w1_fault_injection` | `local-fuzz/k2-w1` (`C-FS`, `C-CS`, `C-TOP` fault wrapper) | Stage E `WPT-03`..`WPT-06` (`fault-map.json`) | all 11 single transient fault classes in keygen & either signing pass plus any byte diff withhold output (0 bytes released); pass-2 independence | 30 s |
| 27 | `canonical_and_common_faults` | `local-fuzz/k2-w1` (`C-FS`, `C-CS`, `C-TOP` fault wrapper) | Stage E `WPT-08`..`WPT-10` (`counter-canonicality.md`) | `is_canonical` oracle parity; common `Search(layer, true)` rejects `NotCanonical`; pre-/mid-sign `SigningKey`/top-tree mutation fails; classifies coherent shared-fault bypasses | 30 s |
| 28 | `firmware_release_barrier` | `local-fuzz/ledger` + Keystone `app_zcash_bonsai` | Stage E `WPT-02`, `WPT-11`..`WPT-13` (`signer-contract.md`) | single late output barrier (0 leaked prefix bytes across TX/logs/retries before commit); branch-skip detection; volatile failure-buffer erasure | 25 s |
| 29 | `signing_budget_owner` | `local-fuzz/wallet` (monotonic-anchor model + `WalletDb` probe) | Stage E `WPT-14`..`WPT-16` (`budget-state-model.py`, `signing-budget-contract.md`) | durable key-wide reserve before secret work; 7 crash points & W1 failure burn; cached reply replay vs. unknown retry; backup restore & clone races never reuse slots | 30 s |
| 30 | `offline_grants_and_traces` | `local-fuzz/wallet` (grants, trace grammar & manifest) | Stage E `WPT-17`, `WPT-18` (`signing-budget-contract.md`, `wallet-property-test-plan.json`) | disjoint authenticated offline `[start, end)` grants; anchor-loss retirement; strict reserve-to-release trace grammar; release-manifest digest binding & `WPT-20` guard | 20 s |
| 31 | `attack_oracle_controls` | `local-fuzz/k2-w1` (`C-FS`, `C-CS`, `C-TOP` attack oracles) | Stage E `WPT-19` (`attacker-chosen-fault-boundary.md`, `fixed-sum-wrong-node-forgery-results.md`, `checksum-layer0-reuse-forgery-results.md`) | two-chosen-node 57-chain zero-minima dominance = 100%; exact verifiers accept recorded multi-exposure/forged transcripts while `sign_checked` withholds precursors | 20 s |

Run Zakura targets from the local harness against the pinned node checkout. Targets 1–24 are implemented and smoke-verified in `../local-fuzz/` (**23–24 `lightwalletd` Go deferred from active campaigns for now**); Targets 25–31 and upgrades to Targets 2, 7, 21 and 22 are specified in [Stage E WPT fuzz expansion](wpt-fuzz-expansion.md) (with `WPT-20` kept explicitly `platform-required`). DigitalOcean multi-droplet campaign sizing, provisioning, and teardown plans live in [DigitalOcean fuzzing deployment](deployment/README.md).

### Vectors

- Scheme: `positive.json` (34 cases with `R`, `I`, `D`, randomizer candidates, FORS secrets, leaves, roots, and per layer the signed value, counter, digits and root) and `negative.json` (96 cases with `reason`). Add gemini's 9 illegal-counter and 3 non-minimal cases where absent, and four-byte-counter cases (`claude:matrix-scheme-7`). Megabyte messages store a pattern, not bytes.
- Protocol: `pq_vectors.json`; codex three-network spend; codex wire matrix as generated cases, not files; UA and UIVK cases from gemini `vec-008`, `vec-009` and codex `viewing-keys*.tsv`; ZIP 32 cases from gemini `vec-010` and codex `wallet-derivation-vectors.txt`.
- Format: JSON; one file per suite; hex strings; a `source` field with the ZIP pin; `SHA256SUMS` beside the files; a committed generator.

### Differential and signer rules

- `verify_corpus.py` with re-grind, three verifiers, both feature sets (279 cases in 0.6 s today).
- `tests/signer_rules.rs` and `tests/model.rs` under every feature row; `check_signers.py` on emulator output.
- codex `public_contract.rs` (exhaustive bit flips and prefixes, FORS position reuse; 6.9 s release) as an upstream integration test.

### Mutation

- Bonsai and Common: `cargo mutants` scoped to `verify.rs`, `wots.rs`, `fors.rs`, `hash.rs`, `zcash_script/src/pq.rs`, plus gemini's hand-written mutants M01–M13 as a patch list.
- Memory cap: `systemd-run --user --scope -p MemoryMax=8G -p MemorySwapMax=0 cargo mutants --jobs 2`, with `CARGO_TARGET_DIR` on disk. Scheduled or manual on the approved host; never blocking.

### Benchmarks (one suite, outside CI)

| Part | Workloads | Start from |
|---|---|---|
| Verify by backend | portable, ring, software SHA-2, PR #12 AVX2; valid, fail at layer 0, fail at root | `codex:verify_timing.rs` (alternating builds, raw CSV), `gemini:BENCH-003`, `gemini:BENCH-004` |
| Sign and keygen | both modes; p50, p90, p99; 1, 4, 8 threads; PR #13 | upstream `custody_timing.rs`, `gemini:bonsai_bench.rs`, `claude:harness/sig-signer/bench-*.txt` |
| Worst-case block | 256 and 384 single-key checks; 20-of-20; fail at check 20; node level at 1, 4, 24 threads | `claude:worstcase.rs`, `gemini:bench_zakura_pq` `BENCH-010` |
| Hash-heavy scripts | 85 hashes of 7,813 bytes for the five hash opcodes; legacy P2SH and bare-script baselines | `claude:worstcase.rs` (`bench.out`) |
| Memory | signer heap per profile and ABI | `codex:signer_heap.rs`, `gemini:BENCH-014` |

Each run writes CSV with the pin, toolchain, CPU model, core id and class, governor, and SHA extension flags. Hosts still missing: x86 without SHA-NI, ARM64, the slowest supported validator.

### Traceability checker

Inputs: properties data file, ZIP SHA-256 pins, test tags. Fails on: a changed ZIP hash; a keyword line with zero or two rows; a property that names a missing test; a tag that names a missing property; a status word outside tool-30.

### Merged release checklist

Apply compatibility checks to deployed behavior and the agreed Bonsai candidate. Use comparisons with earlier Bonsai prototypes to identify changes. An intentional pre-deployment change can replace provisional vectors and formats without a migration path. [Scope and discovery priorities](entry-point.md#start-here-for-independent-bug-discovery)

Each gate names its evidence artifact. Gate status comes from CI or a recorded run, not from prose.

| # | Gate | Evidence artifact | Sources |
|---|---|---|---|
| 1 | Construction decision recorded: fixed digit sum against checksum WOTS+ | decision record; forgery demo and `is_canonical` guard test | `gemini:Gate 1`, `claude:README` item 4 (ruling: keep), `claude:crosscheck-23` |
| 2 | Signer release rule and fault protection | fault-table test; checked-signing test | `claude:README` items 1–3, `gemini:Gate 7` (ruling C1: a root self-check is not enough) |
| 3 | Signing budget owner and unit | stateful budget test; codex budget trace checks | `codex:README` decision 2, `claude:README` item 5 |
| 4 | ZIP 248 count rules, sighash amendments, limits | protocol vectors pass in Common and Zakura | `gemini:Gate 2`, `claude:README` items 9, 12, 13 |
| 5 | Body language closed; hashing bound decided | reference-interpreter model test; hash-heavy bench record | `gemini:Gate 3` (ruling C4: high for the ZIP, no live split), `claude:README` items 10, 11 |
| 6 | One interoperable version | `SHA256SUMS` equal in every repo; pin auditor green; release matrix | `gemini:Gate 4`, `codex:README` decision 3, `codex:release_matrix.py` |
| 7 | Address and viewing-key rules | UA and UIVK vectors; fuzz targets 15, 16 built | `gemini:Gate 5`, `claude:README` item 19 |
| 8 | Key derivation frozen | ZIP 32 vectors pass in `pq-keys` | `codex:README` decision 1, `claude:README` item 18 |
| 9 | Node state and activation | node scenarios NS-1 to NS-4; rollback test | `gemini:Gate 6`, `claude:README` items 20–23 |
| 10 | Verifier backend chosen with numbers | bench CSV on three CPU classes; feature assertion in Zakura CI | `gemini:Gate 7` (ruling C3: the defect is the missing record), `claude:crosscheck-8` |
| 11 | Every MUST has a test or a stated reason | traceability checker green; zero `uncovered` without a note | `gemini:TOOL-002`, `codex:audit_clauses.py`, `claude:PROPERTIES-*.md` |
| 12 | Fuzz and mutation reports exist | campaign report per target; mutation report with survivors explained | `gemini:TOOL-014` tier 3 (no fixed duration), `claude:STATUS.md` step 5 |
| 13 | Hardware measured on the release image | image hash, device, setup and signing p90 | `codex:hardware-review.md`, `gemini:BENCH-015` |
| 14 | Outside review, testnet soak, incident and retirement path | named reports | `claude:crosscheck-18`, `claude:crosscheck-14`, `gemini:MISC-002`, `MISC-003` |

### Merged finding catalogue

Extend claude `tools/build_catalog.py`. Seed clusters from `dedup-map.md` (104 clusters, 385 items). Add gemini items through `catalog.json` and the 34 rows of `parallel-diff.md` §1. Add codex files through `property-evidence.md` (it indexes gemini `PROP-001`–`PROP-046`) and `clause-map.tsv`. Each cluster gets one evidence grade, the best member, and the lane plan that owns the fix. Apply rulings C1–C10 as written.

## Work order

All fuzz tasks below run locally. Batch their deterministic companion tests by repository under the [delivery plan](tests-and-fuzzers-entry.md#delivery-and-pr-scope).

### Can do now

| # | Work item | Content | Depends on | Size | Team decision? |
|---|---|---|---|---|---|
| 0 | (audit folder, no PR) Fix the harness scripts | tool-6, tool-7, tool-8, tool-9, tool-18; write `pins.toml` | — | S | no |
| 1 | bonsai: CI tests every crate configuration | `claude:matrix-scheme` PR 1 matrix; add ARM and big-endian rows (tool-17) | — | S | no |
| 2 | bonsai: from-ZIP reference and its CI job | `reference/bonsai_ref.py`, `check_kat.py` with exit code, regular cases blocking, high-volume scheduled | — | M | no |
| 3 | bonsai: Rust reference, signer-rule oracle, signer gate | `refimpl.rs`, `oracle.rs`, `tests/model.rs`, `tests/signer_rules.rs`; `check_signers.py` fixed (tool-12) with `signing_samples.rs` | 2 | M | no |
| 4 | bonsai: differential corpus | `host/verify_corpus.py` with re-grind and three verifiers; `public_contract.rs` | 2 | S | no |
| 5 | bonsai: fuzz directory | targets 1–5; local build and smoke | 3 | M | no |
| 6 | bonsai: `primitives_diff` target | target 6 | 5 | S | no |
| 7 | common: reference interpreter crate and model test | C-3; import guard of tool-10 | — | L | no |
| 8 | common: fuzz directory, script and transaction targets | targets 8–14 | 7 | M | no |
| 9 | common: fuzz targets for addresses, viewing keys, PCZT | targets 15–17 | 8 | M | no |
| 10 | common: benchmark suite | `pq_spend.rs` from `worstcase.rs` with the byte-count self-check (tool-1) and host metadata (tool-2) | — | M | no |
| 11 | zakura: `qa/fuzz/pq` | targets 18–20, run from the local harness | — | M | no |
| 12 | bonsai, common: mutation configuration and capped runner | `mutants.toml`, hand-written mutant patches, `systemd-run` wrapper | 3, 7 | M | yes (decision 3: host) |
| 13 | zakura: pin and backend auditor | tool-35, tool-36 | — | S | no |
| 14 | bonsai, common: `cargo-deny` job | tool-37 | — | S | no |

### Blocked on a decision

Consensus-affecting and wire-affecting items come first.

| # | Work item | Content | Blocked on | Size |
|---|---|---|---|---|
| 15 | common: protocol conformance vectors | `pq_vectors.json`, three-network spend, UA, UIVK and ZIP 32 cases; Zakura reads the same files | protocol-zip decisions (count rules, body language, limits, final group ID and context); decision 2 | M |
| 16 | bonsai: scheme vectors with intermediates and reasons | `positive.json`, `negative.json`, generator, `tests/vectors.rs`, reason check in `host/test_vectors.py`; vector-change guard (tool-33) | decision 4 (field and profile names); decision 2 | M |
| 17 | wallet-libraries: `pq-keys` fuzz target and key-derivation vector | target 21; K-1 | key-derivation ZIP context string | S |
| 18 | bonsai, common: traceability data and checker | properties data, tags, checker with ZIP pins | decision 1 | M |
| 19 | zakura: release-gate data and script | the 14 gates with artifact paths | decision 8; gates 1–5 need the lane decisions | S |
| 20 | bench runs on missing hosts | x86 without SHA-NI, ARM64, slowest validator | decision 3, decision 6 | S |
| 21 | wallet-libraries, lightwalletd: remaining fuzz targets | targets 22–24 | rebase of the stale branches | M |
| 22 | bonsai: firmware fuzz target and emulator signer check | target 7; `check_signers.py` on Speculos output | hardware-ecosystem lane: firmware signs the 52-byte message | M |

## Decisions needed

1. **Where the MUST-to-test matrix lives.** Options: (a) a data file and checker in each code repo, pinned to the ZIP hash; (b) one file beside the ZIP; (c) the audit folder. Recommendation: (a). Evidence: tests and their names change in the code repos; codex's hash pin makes a ZIP change fail CI until someone reviews the map; a docs-only location drifts.
2. **Whether committed vector files are allowed.** The house rule bans committed fixtures and seeds. Options: (a) allow consensus conformance vectors only, with a committed generator and `SHA256SUMS`; (b) generate everything in tests. Recommendation: (a). Evidence: the ZIP must cite vectors by hash; a second implementation needs files; upstream already commits `kat.json`. Fuzz seeds and boundary cases stay in code.
3. **The approved host for long mutation runs and benchmarks.** Options: a dedicated droplet; scheduled hosted runners for smoke only. Recommendation: one dedicated droplet with the memory cap; hosted runners for the 60 s smoke. Evidence: mutation runs have exhausted memory before; campaigns are banned on the workstation and on `work`.
4. **Vector field names and the profile name.** `K1`, `K2`, `S`, `SK_seed`, `SK_prf` against the crate's names; "high-volume" against "custody". Recommendation: the ZIP's names, "high-volume". Evidence: `claude:sig-spec-88`, `claude:sig-cleanroom-2`, `claude:sig-spec-83`. The signature-zip lane owns the decision; the vectors freeze after it.
5. **Whether the clean-room Python sits beside or replaces upstream `host/verify.py`.** Recommendation: beside. Evidence: three verifiers found zero disagreements on 6,000 mutants; removing one lowers the count of code bases to two.
6. **Verifier backend.** Options: portable (shipped by Common today), ring, per-CPU choice. Recommendation: decide after step 20. Evidence: portable is faster on SHA-NI x86 in all three efforts (56 against 84 µs, 81 against 113, 116 against 145); no number exists for other CPU classes (ruling C3).
7. **Mutation score as a gate.** Options: a threshold; a report with every survivor explained. Recommendation: the report. Evidence: no run exists to set a threshold; one of 31 reference mutants is equivalent and must survive.
8. **Where the release checklist lives.** Options: a data file and script in Zakura CI; a document in the ZIP repository. Recommendation: Zakura, because it is the shipping artifact and already pins the other repos.

## Not verified / open leads

What this lane ran (Python only, `-I`, no writes into the trees):

| Tool | Result |
|---|---|
| codex `audit_clauses.py` at the claude ZIP copies | pins match; 16 scheme and 48 protocol lines mapped |
| codex `model_checks.py` | 163.522815 bits at 2^28; 4,140.622840 trials |
| gemini `bonsai_oracle.py --self-test` | all pass, 3.4 s |
| gemini `tools/traceability_check.py --check-phase2`, `query_catalog.py --stats` | all pass; 195 of 368 items P0 |
| claude `check_kat.py` | 27 good, 35 s (31 s is one high-volume key generation) |
| claude `vectors/SHA256SUMS` | both files match |

Not verified:

- No Rust harness ran in this lane. gemini's 43 + 49 tests and its benchmark tables are `claimed` (its own `RESULTS.md`); claude crosscheck did not run folders 06 and 07 either. claude's suites carry the orchestrator's rerun record in `STATUS.md`.
- The cause of the 453 ms against 791 ms gap (tool-2) is a guess (core class or load). Nobody reran both benches on one pinned core.
- codex's big-endian and ARM runs, `release_matrix.py` and `replay.sh` were not rerun. `replay.sh` appends tests to upstream files with `cat >>`; port those tests by hand.
- gemini `gen_vectors.py` was not rerun, because it writes into its folder. Nobody compared gemini's vectors with claude's byte for byte.
- gemini `fuzz.rs` bodies were read at the function headers only. The Zakura scripts `mutation_joint_run.py` and `suite_fuzz_run.py` were found, not read.
- gemini's claim that Zakura builds `zpq-sha2-160` without optimization in the dev profile (`gemini:IMPL-016`) is `claimed`; it changes test time, so the node lane should check it.
- The lightwalletd fuzz targets and the `pq_sqlite_state` target rest on stale branches.
- No effort measured side channels; `claude:matrix-scheme` PR 11 (ctgrind) is a design.
