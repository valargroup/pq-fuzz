# Wallet Crash/Rollback OTK & Pre-Merge NU8 Consensus Fuzzer Notes

**Owner:** `wallet-consensus-fuzzer` (Track 4)  
**Date:** 2026-12-06  
**Scope:**
1. Upgraded wallet crash/restore/rollback & host-byte-exposure fuzzers (`#35 wallet_budget_real`, `#32 pczt_hostile_host_signer`, `#34 pq_adversarial_server`).
2. NEW pre-merge NU8 consensus differential fuzzers (`#39 premerge_nu8_consensus_diff`, `#40 premerge_pq_script_pairs_r2`) with a compile-time isolated clean-room oracle crate (`premerge-ref-oracles`, `tool-10`).

---

## 1. New Read-Only Detached Worktree Pins (for `@cluster-deployer`)

All 7 pre-merge worktrees were created as read-only detached checkouts under `/home/evan/src/valar/` (zero modifications to `*.bf-*` or existing `*.tf-fuzz-pin` worktrees; all verified `git status --porcelain` clean):

| Worktree | Repo / PR | Branch | Exact 40-char Detached SHA | Used By |
|---|---|---|---|---|
| `common.tf-premerge-s4b` | `zakura-core/common#829` | `evan/bf-c12-s4b-spent-pq-digest` | `41b3c7cbc3a6dc0007469a1e6ada05a1e9db2a0a` | `#39` |
| `zakura.tf-premerge-s4b` | `zakura-core/zakura#2935` | `evan/bf-c12-s4b-node` | `51f36925d296876d0ba61ffe31dcd90e293082d5` | `#39` |
| `common.tf-premerge-script` | `zakura-core/common#830` | `evan/bf-c08-closed-pq-body-language` | `aff3fcb0a2a6351f7e6acf2d350f1232b50598a3` | `#40` (Lane A) |
| `common.tf-premerge-pairs` | `zakura-core/common#831` | `evan/bf-c13-raw-pq-pairs-by-height` | `9241a4c2ce09472ab69729695f4a5e0cd1b145dd` | `#40` (Lane B) |
| `zakura.tf-premerge-pairs` | `zakura-core/zakura#2938` | `evan/bf-c13-raw-pq-pairs-node` | `507d69a07deb6945a6343f4f12fa2520ae1f9597` | `#40` (Lane B) |
| `common.tf-premerge-r2` | `zakura-core/common#848` (on `#833`) | `evan/fix-846-known-receivers` | `f8e84376f404f2d763bbbd72a067bf5f56f35fbb` | `#40` (Lane C1) |
| `common.tf-premerge-uivk` | `zakura-core/common#834` (on `#816`) | `evan/bf-c17-uivk-rules-on-816` | `69d648d301992e38e3c35497d01d740a2637bd45` | `#40` (Lane C2) |

---

## 2. Upgraded Wallet Fuzzers (`#35`, `#32`, `#34`)

### 2.1 `#35 wallet_budget_real` (`local-fuzz/zips45-budget/`)
- **Files modified / added:**
  - `local-fuzz/zips45-budget/fuzz_targets/wallet_budget_real.rs`
  - `local-fuzz/corpora/wallet_budget_real/seed_11_sqlite_faults_wal_full_busy.bin`
  - `local-fuzz/corpora/wallet_budget_real/seed_12_multicopy_fleet_budget_conservation.bin`
- **Key upgrades (100% backward compatible with `seed_01..10` via unused high bits):**
  1. **Exact Host-Exposed Signature Ledger (`HostExposureLedger` + `ObservedRealSigner`):** records every `(copy_id, key_index, pk, framed_msg, sig_bytes, committed_charged)` leaving the signer to the host—including aborted multi-input batches, failed `store_signed_pq_transparent_payment`, extra-reply faults, DB rollbacks, and multi-copy fleets. Enforces byte-identical retries for identical `(pk, M)`, distinct outputs for distinct `(pk, M')`, `committed_charged >= exports >= distinct`, and full-record verification (`verify_all_records`).
  2. **Real SQLite Crash / WAL / Fault Durability Matrix** (`ReserveSingle` high bits `(key_idx >> 2) % 7` = `1..=6`):
     - Mode 1: `BEFORE UPDATE` trigger abort on `pq_transparent_keys` → verifies `0` signer exports, `0` charge.
     - Mode 2: `AFTER UPDATE` trigger abort on `pq_transparent_keys` → verifies transaction rollback, `0` signer exports, `0` charge.
     - Mode 3: `PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL` uncheckpointed WAL crash recovery (reopen without checkpointing; verifies committed charge survived + retry is byte-identical with 0 new chain exposure).
     - Mode 4: WAL-lost file-only copy rollback (simulating copying `.sqlite` without `-wal`/`-shm` → verifies rollback + byte-identical retry for same `(pk, M)` and mandatory charge for mutated `(pk, M')`).
     - Mode 5: Genuine `SQLITE_FULL` (`PRAGMA max_page_count` + `AFTER UPDATE` `zeroblob(65536)` + `CHECK(signatures_charged >= 0)` guard) → verifies `0` signer exports when charge cannot persist.
     - Mode 6: Genuine `SQLITE_BUSY` (`BEGIN EXCLUSIVE` on second handle + `busy_timeout(0)`) → verifies `0` signer exports when DB is locked.
  3. **Aborted-batch exposure & post-abort resume** in `TwoKeysSecondSignerFails`, **post-backup-rollback byte-identical retry** in `SaveAndRestoreDbBackup`, **race export conservation (`exports_delta <= 1`)** in `HitCopyShareLimit`.
  4. **Multi-Copy Fleet Budget Conservation** (`RestoreSeedFreshDb` high bits `prior_spends >> 2` → `2..=4` independent real SQLite copies): verifies every independent copy caps at `copy_share = budget / 16` (`16 * copy_share <= budget`) and tracks fleet-wide unique `(pk, M)` exposure across all copies.
- **Verification:**
  - Strict `seed_01..07`, `seed_11`, `seed_12`: **9/9 PASS** (`seed_11` + `seed_12` hit `sqlite_flt=8 wal_crash=4 multicopy=1 ledger_exp=22 idemp_retry=7` strictly with `FUZZ_TRACE=1`).
  - Strict `seed_08..10`: **3/3 PANIC** as expected (`FF-WL-01` & documented gaps preserved).
  - Companion soak (`FUZZ_DEFER_KNOWN_BUGS=1`, 30s): **40 runs, `cov: 14442`, `ft: 37943`, `corp: 29/954b`, `rss: 604Mb`, 0 crashes/timeouts/FPs.**

### 2.2 `#32 pczt_hostile_host_signer` (`local-fuzz/zips45-pczt/`)
- **Files modified / added:**
  - `local-fuzz/zips45-pczt/src/oracle.rs` (clean-room ZPQ-SHA2-160 0.2.0 `extract_sha2_wots_layers` & `forge_noncanonical_l0_sha2`, pure `sha2`, zero Bonsai imports)
  - `local-fuzz/zips45-pczt/src/lib.rs` (`HostExposureLedger` with 3-layer L0/L1/L2 WOTS+C OTK chain-frontier oracle `(pk, layer, tree, leaf) -> (signed_node, counter, digits)`, wired into `CountingSigner`)
  - `local-fuzz/zips45-pczt/fuzz_targets/pczt_hostile_host_signer.rs` (12th selector `run_host_exposure_ledger_stress`, 5 modes; preserves `data[0] ∈ {1, 2, 8}` for all 5 existing reproducers)
  - `local-fuzz/zips45-pczt/artifacts/repro_defect4_partial_batch_inplace_leak.bin` (NEW 4B strict reproducer)
  - `local-fuzz/zips45-pczt/artifacts/repro_defect5_noncanonical_l0_sig_accepted.bin` (NEW 4B strict reproducer)
- **Key upgrades:**
  - Surfaces **two NEW `common#828` defects** (`DEFECT-PCZT-4` and `DEFECT-PCZT-5`, documented in Section 4 below) with strict panic / `FUZZ_DEFER_KNOWN_BUGS=1` companion counters (`known_defect_partial_batch_leak`, `known_defect_noncanonical_accept`).
  - Tests aborted multi-input batches (`SignerError::Signer` & `SignerError::Signature`), post-abort resume, stripped retry, hostile post-abort `M' != M` mutation keeping stale partial sig (`InvalidExistingSignature(0)` with 0 signer calls), real SQLite `WalletDb` failed `store_signed` vs ledger, and real forged non-canonical L0 signatures (`verify()==true && is_canonical()==false`).
- **Verification:**
  - Strict replays: ALL 5 existing `repro_defect_pczt1..3` + BOTH NEW `repro_defect4` & `repro_defect5` panic strictly (**7/7 `RC=77`**).
  - Companion soak (`FUZZ_DEFER_KNOWN_BUGS=1`): all 7 repros exit `0`; 30s local smoke ran **226 runs, `cov: 22049+`, `ft: 42162+`, 0 crashes/timeouts/FPs**, hitting all 12 selectors (`tx1..tx11` + `host_exposure=3`, `refusals_zero_calls=208`, `positive_verified=73`, all 5 defect counters > 0).

### 2.3 `#34 pq_adversarial_server` (`local-fuzz/zips45-settle/`)
- **Files modified:**
  - `local-fuzz/zips45-settle/fuzz_targets/pq_adversarial_server.rs`
- **Key upgrades:**
  - Added surgical `FF-WL-05` companion-soak deferral (`FF_WL_05_DEFERRED` / `wl05_def`) in `ScanLinkedRange::ExactBoundary1000`, ONLY when `FUZZ_DEFER_KNOWN_BUGS=1`, `key_already_at_tip == true`, AND clearing `scanned_*` on a cloned DB confirms re-sync settles `kidx` (so no other settlement failure can be masked). Strict mode is completely unchanged.
  - Added `broadcast_ledger` consistency check inside `DropOrLieBroadcast` verifying every broadcast txid stays bound to its signed payload/reservation and never leaks distinct signatures across retries.
- **Verification:**
  - Strict `reproducers/bug4_settlement1_stale_checkpoint_never_settles.bin`: **PANIC (`RC=77`)**.
  - Companion soak (`FUZZ_DEFER_KNOWN_BUGS=1`) on `bug4`: **PASS (`RC=0`)** in 3.2s.
  - Companion soak 30s local smoke: **94 runs, `cov: 25589`, `ft: 91086`, `corp: 60/1315b`, `rss: 647Mb`, 0 crashes/timeouts/FPs**, reachability counters `shallow_tip=19 b999=17 b1000=33 corrupt=46 reorg=11 issue_rest=54 dis_pq=10 s5_def=6 wl05_def=1 s6_exp=5 bcast=81 b10_resign=5 stream=38`.

---

## 3. NEW Pre-Merge NU8 Consensus Differential Fuzzers (`#39` & `#40`)

Directory: `local-fuzz/premerge-consensus/`

### 3.1 Clean-Room Oracle Crate (`local-fuzz/premerge-consensus/ref-oracles/`)
- Strictly `tool-10` compile-time isolated: `Cargo.toml` depends ONLY on `blake2b_simd = "1.0"` and `sha2 = "0.10"` (zero `zcash_*` / `zakura_*` / `zpq_*` dependencies or imports).
- `src/s4b.rs`: Independent ZIP 248 S.1..S.4b..S.7 sighash calculator (`ZTxPqSpentOutHsh`, empty PQ digest `a75ca9c4...`, P.2 removed with exact 100B PQ context, legacy `SIGHASH_ALL`, Sapling/Orchard/Ironwood spend-auth + binding). Unit test `empty_pq_digest_matches_spec_constant` PASS.
- `src/closed_script.rs`: Independent closed PQ script language parser, 256-byte allowlist (from `common#830` `opcode_table.json`), `SpendingInput::scan`, static `check_language` (skipped minimal pushes, single `ELSE` per `IF`/`NOTIF`), and full stack-machine evaluator (`MAX_OPERATIONS = 201`, `OP_DUP <= 520B`, `MINIMALIF`, `CLTV` 5B non-negative, `CheckBudget`, `SIGHASH_ALL`, `PqNullFail`, `CleanStack`, exact `[0x01]` final stack).
- `src/r2_ua_uivk.rs`: Independent ZIP 316 R0/R2 UA + F4Jumble (`38..=4_194_368`) + opaque known/metadata typecode (`0xc0..=0xfc`) oracle, `PqReceivers` (`1..=65,536` distinct 33B entries) validator, `import_update` (`Unchanged` / `Extended` / `Conflict`) classifier, and `(format, scheme)` height-gate oracle.

### 3.2 `#39 premerge_nu8_consensus_diff` (`local-fuzz/premerge-consensus/s4b/`)
- **Target PRs:** `common#829` (`41b3c7cbc`) + `zakura#2935` (`51f36925d2`) — **S.4b `pq_spent_outputs_digest`**.
- **Architecture:** Own `[workspace]`, patches all 29 Common crates to `../../../../../../../common.tf-premerge-s4b/crates/...` (100% offline & portable), enables `zakura-chain/nu8-private`, embeds real 21,392B all-pools v7 vector (`src/all_pools_v7.bin`, `txid = 6f1362eb...`) carrying real Sapling, Orchard, and Ironwood bundles.
- **Properties fuzzed:**
  1. **3-way bit-for-bit parity** (`Common V7SignatureHashes` ≡ `Zakura SigHasher` ≡ `premerge-ref-oracles::s4b`) across legacy transparent, Sapling, Orchard, Ironwood (spend-auth + binding), AND PQ sighashes (incl. empty PQ input list = `EMPTY_PQ_SPENT_OUTPUTS_DIGEST`), plus wire roundtrip / `txid` / `auth_digest` parity.
  2. **Non-`SIGHASH_ALL` refusal parity** (`NONE`, `SINGLE`, `*ANYONECANPAY`) in both Common and Zakura.
  3. **Mismatched spent-PQ-coin count refusal parity** (`len - 1` & `len + 1`) across legacy and all shielded pools in both Common and Zakura.
  4. **S.4b mutation sensitivity:** mutating ANY spent PQ coin's `value`, flipping 1 bit in `commitment`, OR performing a **sum-preserving cross-coin value swap** (`v0+1, v1-1`) MUST change EVERY legacy, Sapling, Orchard, Ironwood, AND PQ digest identically in all 3 implementations!
  5. **Real end-to-end signature verification sensitivity (`zakura-script::CachedFfiTransaction`):** signs a real legacy ECDSA P2PKH input + real Bonsai PQ input over the v7 S.4b sighashes, asserts BOTH verify honestly, then mutates the spent PQ coin by `+1` and asserts BOTH the **legacy ECDSA** verification AND the PQ verification FAIL!
  6. **Raw wire v7 decode parity lane:** mutates `all_pools_v7.bin` / arbitrary bytes and asserts zero panics and `txid`/`auth_digest` agreement whenever both decoders accept.
- **Result (`strict` mode, 0 bugs found in `#829`/`#2935`):**
  - Seed corpus: `local-fuzz/corpora/premerge_nu8_consensus_diff/` (5 seeds).
  - 30s STRICT smoke: **1,011 runs (32 exec/s), `cov: 7840`, `ft: 16442`, `corp: 187/21Kb`, `rss: 404Mb`, 0 crashes/timeouts/FPs.**
  - Reachability: `structured=684 empty_pq=42 shielded=581 mut_sens=1284 val_swap=616 ht_refuse=6005 cnt_refuse=1326 real_sig=255 raw_wire=71 raw_both_ok=44`.

### 3.3 `#40 premerge_pq_script_pairs_r2` (`local-fuzz/premerge-consensus/script-pairs-r2/`)
- **Target PRs (all 3 consensus PR stacks linked in 1 binary with zero worktree modifications):**
  - **Lane A (`common#830` `aff3fcb0a`):** Verbatim source compiled via zero-collision `premerge-consensus/closed-script-crate/` (`[lib] path = "../../../../../../../common.tf-premerge-script/crates/zcash_script/src/lib.rs"`). Differentially fuzzes `SpendingInput::scan`, `eval_script`, and `signature_check_count` against `premerge-ref-oracles::closed_script` across all 256 opcodes in executed & skipped branches, non-minimal skipped pushes, double `OP_ELSE`, `OP_DUP` 520B/521B boundary (`PqCopySize`), `MINIMALIF`, exact `[0x01]` final stack, `MAX_OPERATIONS = 201`, `CLTV` 5B boundary, and `OP_CHECKPQSIG`/`VERIFY`/`ADD` + `CheckBudget`.
  - **Lane B (`common#831` `9241a4c2c` + `zakura#2938` `507d69a07d`):** Differentially fuzzes all 65,536 raw `(format, scheme)` pairs across `{Mainnet, Testnet, Regtest(NU8=100)}` × `{0, NU8-1, NU8, NU8+1, u32::MAX/2, MAX}`: Common ≡ Zakura wire decode/re-encode/`txid`/`auth_digest` parity for all 65,536 pairs, `pq_parameters_at` ≡ `check_pq_pairs` ≡ `zakura_consensus::transaction::check::{pq_output_pairs_are_defined, spent_pq_coin_pairs_are_defined}` ≡ clean-room oracle, **`mempool_misbehavior_score() == 0`** on every undefined-pair rejection, PCZT `Input::parse` / `Output::parse` refusal (`UnknownFormat`), and `PqLock::from_lookup_key` roundtrip.
  - **Lane C1 (`common#848` stacked on `#833` `f8e84376f`, `7.0.0-alpha.3`):** Differentially fuzzes R0 `0x04` ban, UFVK `0x04` ban (R0 & R2), R2 unknown companions (`0x05..=0xbf`, `0xfd..`) vs forbidden (`0x00`/`0x01`/`0x02`), BIP 350 R2 uppercase acceptance + mixed-case rejection + non-zero/extra-group padding rejection, `pq_lookup::parse` single-PQ parity, opaque known/metadata receiver validation (`#848`), AND `Ufvk` opaque known-typecode roundtrip (which caught **NEW `DEFECT-COMMON-848-VK`**!).
  - **Lane C2 (`common#834` stacked on `#816` `69d648d30`, `7.0.0-alpha.1`):** Differentially fuzzes `PqReceivers::{new, from_bytes, import_update, is_extended_by}` (`0`, non-33B, duplicates, `1..=64`, exact `65,536`, `65,537` cap) + `Uivk` R0/R2 container rules & encode/decode roundtrip vs `premerge-ref-oracles::r2_ua_uivk`.
- **Result:**
  - Seed corpus: `local-fuzz/corpora/premerge_pq_script_pairs_r2/` (12 seeds).
  - Strict mode immediately caught **`DEFECT-COMMON-848-VK`** at exec #53!
  - Companion soak (`FUZZ_DEFER_KNOWN_BUGS=1`, 30s): **33,214 runs (1,071 exec/s), `cov: 7460`, `ft: 14963`, `corp: 918/39Kb`, `rss: 440Mb`, 0 crashes/timeouts/FPs.**
  - Reachability: `A(raw=3068 struct=5603 dup520=1544 pqchk=3026 undef=310) B(cases=4772 def=408 undef0=5990) C1(ua=11161 bip350=5747 ufvk_ban=11161 vk_opaque_def=7532) C2(uivk=4039 max65536=110)`.
  - Zero bugs found in `#830` (closed script), `#831`/`#2938` (height-gated raw PQ pairs), or `#834` (UIVK `PqReceivers`).

---

## 4. Three NEW Product Defects Discovered & Minimized Reproducers

### 4.1 `DEFECT-PCZT-4` (HIGH — `common#828` `R1.3` Partial-Batch In-Place Signature Leak)
- **Target:** `#32 pczt_hostile_host_signer` (`common.tf-zips45-pczt` @ `72d317415`)
- **Location:** `crates/zcash_primitives/src/transaction/pq/pczt/signer.rs:195-200` (`Bundle::apply_signatures` / `CheckedSigner::sign`)
- **Root Cause:** `apply_signatures` mutates `self.inputs[i].signature = Some(signature)` in-place inside the caller's `&mut Pczt` as it loops over inputs. When input `k > 0` returns `Err(SignerError::Signer(_))` or `Err(SignerError::Signature(_))`, inputs `0..k` already have raw 7,812B Bonsai signatures written into the caller's PCZT despite `sign()` returning `Err`—violating atomic failure semantics and exposing partial signatures to host-side retry/re-mutation flows.
- **Reproducer (4 bytes):** `local-fuzz/zips45-pczt/artifacts/repro_defect4_partial_batch_inplace_leak.bin` (`0b 00 00 00`)
  - Strict: `RC=77` (`DEFECT-PCZT-4 ... CheckedSigner::sign returned Err at input 1/2 yet left 1 raw 7,812B signature(s) mutated in-place inside PCZT!`)
  - Companion (`FUZZ_DEFER_KNOWN_BUGS=1`): `RC=0` (`known_defect_partial_batch_leak=2`)
- **Recommended Fix:** Stage verified signatures in a temporary `Vec<(usize, Vec<u8>)>` and commit them into `self.inputs` only after the entire batch succeeds (or explicitly document & clear partial signatures on error).

### 4.2 `DEFECT-PCZT-5` (HIGH — `common#828` `R3.2` / `release-6` Missing `is_canonical()` Check)
- **Target:** `#32 pczt_hostile_host_signer` (`common.tf-zips45-pczt` @ `72d317415`)
- **Location:** `crates/zcash_primitives/src/transaction/pq/pczt/signer.rs:197,263` (`SigningRequest::check`)
- **Root Cause:** `request.check(&signature)` calls `parameters.verify(...)` without checking canonicality (`is_canonical()`). Using our clean-room ZPQ-SHA2-160 0.2.0 `forge_noncanonical_l0_sha2`, a signer returning a valid non-canonical signature (second qualifying Layer-0 counter `c2 = 8851 > c_min = 7948`) is accepted by `CheckedSigner::sign`. Releasing a non-canonical signature alongside an honest signature on the same OTK shrinks the WOTS+C chain frontier (`bonsai#47`).
- **Reproducer (4 bytes):** `local-fuzz/zips45-pczt/artifacts/repro_defect5_noncanonical_l0_sig_accepted.bin` (`0b 04 00 00`)
  - Strict: `RC=77` (`DEFECT-PCZT-5 ... CheckedSigner::sign ACCEPTED a valid NON-CANONICAL Bonsai signature (L0 counter c2=8851 > smallest c_min=7948)`)
  - Companion (`FUZZ_DEFER_KNOWN_BUGS=1`): `RC=0` (`known_defect_noncanonical_accept=2`)
- **Recommended Fix:** Enforce `is_canonical` inside `SigningRequest::check` (and `WalletDb::sign_pq_transparent_input`) before accepting any signature returned by a signer callback.

### 4.3 `DEFECT-COMMON-848-VK` (MEDIUM — `common#848` Incomplete `#846` Opaque Typecode Fix on `Ufvk` / `Uivk`)
- **Target:** `#40 premerge_pq_script_pairs_r2` (`common.tf-premerge-r2` @ `f8e84376f404f2d763bbbd72a067bf5f56f35fbb`)
- **Location:** `crates/zcash_address/src/kind/unified.rs:1297` (`Encoding::try_from_items`)
- **Root Cause:** PR `common#848` (`d48c8d239`, fixing issue `#846`) added opaque known/metadata typecode parsing ONLY inside `Uitem::Data(d) if Self::IS_ADDRESS`. For `Ufvk` and `Uivk` (`Self::IS_ADDRESS == false`), only `PQ_FORMAT_0_TYPECODE (0x04)` is normalized on line 1310. Consequently:
  1. `Ufvk::try_from_items(Revision::R2, [Fvk::Unknown { typecode: 0x00, data: [0x22; 5] }, ...])` returns `Ok(ufvk)` and `.encode()` emits a corrupt Bech32m string that `Ufvk::decode()` immediately rejects with `Err(InvalidEncoding("Invalid fvk for typecode 0: [34, 34, 34, 34, 34]"))`.
  2. Opaque metadata typecodes (`0xc0..=0xfc`, e.g., `0xe0` `ExpiryHeight`) and `0x01` (`P2sh` in R0) can be smuggled into `Ufvk`/`Uivk` via `Unknown { typecode, data }`, bypassing `NotDefinedInRevision`, `NotUnderstood`, and `BothP2phkAndP2sh` checks.
- **Reproducer (48 bytes):** `local-fuzz/premerge-consensus/script-pairs-r2/artifacts/repro_defect_common848_ufvk_opaque_known_typecode.bin`
  - Strict: `RC=77` (`DEFECT-COMMON-848-VK: Ufvk::try_from_items accepted opaque known/metadata typecode 0x0 with malformed payload (5B), produced un-decodable bech32m string`)
  - Companion (`FUZZ_DEFER_KNOWN_BUGS=1`): `RC=0` (`vk_opaque_def=1`)
- **Recommended Fix:** Remove the `if Self::IS_ADDRESS` guard at `crates/zcash_address/src/kind/unified.rs:1297` so ALL unified containers (`Address`, `Ufvk`, `Uivk`) validate opaque `DataTypecode::Unknown(raw)` against `Typecode::try_from(raw)` and reject metadata typecodes in data-item position (and remove the then-redundant `PQ_FORMAT_0_TYPECODE` arm at line 1310).

---

## 5. Build, Hygiene & Local Smoke Summary

- **Toolchain:** `cargo +nightly-2026-07-15 fuzz build --fuzz-dir .` (`CARGO_TARGET_DIR=$HOME/.tmp/target-wc-exp`, `TMPDIR=$HOME/.tmp/scratch-wc-exp`, `CXXFLAGS="-include cstdint"` for `#39`/`#40`).
- **Compiler diagnostics:** **0 errors, 0 warnings** across all 5 targets (`#32`, `#34`, `#35`, `#39`, `#40`) and `premerge-ref-oracles`.
- **Hygiene:** `tool-6` PASS (zero `/tmp`/`/dev/shm`/`/run`), `tool-7` PASS (100% portable relative paths), `tool-10` PASS (`premerge-ref-oracles` zero `zcash_*`/`zakura_*` imports; `zips45-pczt/src/oracle.rs` zero Bonsai imports), `check-wallet-property-test-plan.py` PASS.

| Target | Fuzz Dir | Mode | Build | 30s Smoke Runs | `cov:` | `ft:` | Crashes / FPs |
|---|---|---|---|---|---|---|---|
| `#35 wallet_budget_real` | `local-fuzz/zips45-budget` | `companion` (`FUZZ_DEFER_KNOWN_BUGS=1`) | 0 err / 0 warn | 40 | 14,442 | 37,943 | 0 |
| `#32 pczt_hostile_host_signer` | `local-fuzz/zips45-pczt` | `companion` (`FUZZ_DEFER_KNOWN_BUGS=1`) | 0 err / 0 warn | 226 | 22,049+ | 42,162+ | 0 |
| `#34 pq_adversarial_server` | `local-fuzz/zips45-settle` | `companion` (`FUZZ_DEFER_KNOWN_BUGS=1`) | 0 err / 0 warn | 94 | 25,589 | 91,086 | 0 |
| `#39 premerge_nu8_consensus_diff` | `local-fuzz/premerge-consensus/s4b` | `strict` (0 bugs) | 0 err / 0 warn | 1,011 | 7,840 | 16,442 | 0 |
| `#40 premerge_pq_script_pairs_r2` | `local-fuzz/premerge-consensus/script-pairs-r2` | `companion` (`FUZZ_DEFER_KNOWN_BUGS=1`, defers `DEFECT-COMMON-848-VK`) | 0 err / 0 warn | 33,214 | 7,460 | 14,963 | 0 |

---

## 6. Deployment Recommendations for `@cluster-deployer`

1. **`#35 wallet_budget_real`** (in-place on `pq-fuzz-state`): `soak_mode = "companion"`, `FUZZ_DEFER_KNOWN_BUGS=1`, refresh seeds (`seed_11`, `seed_12` added).
2. **`#34 pq_adversarial_server`** (in-place on `pq-fuzz-state`): `soak_mode = "companion"`, `FUZZ_DEFER_KNOWN_BUGS=1` (now defers `FF-WL-05` cleanly so `#34` hunts Bug #5+).
3. **`#32 pczt_hostile_host_signer`** (in-place on `pq-fuzz-common`): `soak_mode = "companion"`, `FUZZ_DEFER_KNOWN_BUGS=1` (now defers `DEFECT-PCZT-4` & `DEFECT-PCZT-5` in addition to `FF-COMMON-02..04`).
4. **`#39 premerge_nu8_consensus_diff`** (NEW, planned for `pq-fuzz-k2w1`, 2w): fuzz dir `local-fuzz/premerge-consensus/s4b`, seed dir `local-fuzz/corpora/premerge_nu8_consensus_diff`, `soak_mode = "strict"` (0 bugs!), `CXXFLAGS="-include cstdint"`, sync detached pins `common.tf-premerge-s4b` & `zakura.tf-premerge-s4b`.
5. **`#40 premerge_pq_script_pairs_r2`** (NEW, planned for `pq-fuzz-common`, 2w): fuzz dir `local-fuzz/premerge-consensus/script-pairs-r2`, seed dir `local-fuzz/corpora/premerge_pq_script_pairs_r2`, `soak_mode = "companion"` (`FUZZ_DEFER_KNOWN_BUGS=1`, defers `DEFECT-COMMON-848-VK`), `CXXFLAGS="-include cstdint"` (for `zakura-rocksdb` via `zakura-consensus`), sync detached pins `common.tf-premerge-script`, `common.tf-premerge-pairs`, `zakura.tf-premerge-pairs`, `common.tf-premerge-r2`, `common.tf-premerge-uivk`.
