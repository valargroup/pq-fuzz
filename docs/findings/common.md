# Fuzz Findings: `zakura-core/common`

Pinned checkouts fuzzed:
- `common.tf-fuzz-pin` (`origin/main` `v7.0.0-alpha.4` @ `28a1c5ae5da427c5a674859481df64b29e44b42b`): Targets `#8`–`#17`, `#36`.
- `common.tf-zips45-signer` (PR `#828` `evan/bf-s02-checked-pq-signer` @ `675518a5ff943505165278c2e875158bb65b34ac`): Target `#32`.
- `common.tf-premerge-s4b` (PR `#829` `codex/bf-c09-nu8-s4b` @ `41b3c7cbc3a6dc0007469a1e6ada05a1e9db2a0a`): Target `#39` (with `zakura.tf-premerge-s4b` PR `#2935` @ `51f36925d296876d0ba61ffe31dcd90e293082d5`).
- `common.tf-premerge-script` (PR `#830` `codex/bf-c08-pq-script` @ `aff3fcb0a2a6351f7e6acf2d350f1232b50598a3`): Target `#40` Lane A.
- `common.tf-premerge-pairs` (PR `#831` `codex/bf-c10-pq-pairs` @ `9241a4c2ce09472ab69729695f4a5e0cd1b145dd`): Target `#40` Lane B (with `zakura.tf-premerge-pairs` PR `#2938` @ `507d69a07deb6945a6343f4f12fa2520ae1f9597`).
- `common.tf-premerge-r2` (PR `#848` `evan/bf-c11-r2-bech32m-padding` on `#833` @ `f8e84376f404f2d763bbbd72a067bf5f56f35fbb`): Target `#40` Lane C1.
- `common.tf-premerge-uivk` (PR `#834` `evan/bf-w03-uivk-pq-receivers` on `#816` @ `69d648d301992e38e3c35497d01d740a2637bd45`): Target `#40` Lane C2.

---

## New / Undocumented Bugs Found by Fuzzers

### `FF-COMMON-01` — `read_v6_bundle` Omits `check_v6_bundle_version()` (Round-Trip & Pre-NU6.3 Flag-Byte Asymmetry)
- **Severity:** High (consensus/codec round-trip asymmetry)
- **Found by:** Target `#13` (`v7_tx_roundtrip`) live on `pq-fuzz-common` after **26,609,257 executions**
- **Repo / Revision:** `zakura-core/common` `origin/main` (`v7.0.0-alpha.4`, `28a1c5ae5`)
- **Location:** `crates/zcash_primitives/src/transaction/components/orchard.rs:365-391`
- **Root cause:** `write_v6_bundle` enforces `check_v6_bundle_version(bundle.version())?` (requiring `BundleVersion::orchard_v3()` or `ironwood_v3()`), but `read_v6_bundle` directly calls `read_bundle(reader, bundle_version_for_branch(consensus_branch_id, pool))` without checking `check_v6_bundle_version`. When a v6 (or v7) transaction carries a pre-NU6.3 `consensus_branch_id` (e.g., `BranchId::Nu6_1` = `0x4dec4df0`) with a non-empty Orchard bundle:
  1. `Transaction::read()` **succeeds**, deserializing the v6 flag byte with pre-NU6.3 (`orchard_insecure_v1` / `orchard_v2`) cross-address semantics.
  2. `Transaction::write()` then **fails** with `io::Error(InvalidInput, "v6 Orchard bundles require orchard_v3 or ironwood_v3")`.
- **Reproducer:** [crash-774f5533...](../../../local-fuzz/cloud-results/pq-fuzz-20261206-run1/20261207T012523Z/pq-fuzz-common/artifacts/v7_tx_roundtrip/crash-774f5533c7776151c20461d6520b616e49651c97) (minimized to 1,480B on droplet; header starts `06 00 00 80 | 98 b6 84 d8 | f0 4d ec 4d`).
- **Suggested fix:** Inside `read_v6_bundle`, validate `bundle_version_for_branch(consensus_branch_id, pool)` through `check_v6_bundle_version` (passing `None` when the branch yields a pre-v3 bundle version so any non-empty Orchard bundle is rejected at decode time).

### `FF-COMMON-02` — `Bundle::checked_signer` Reports Spoofed / Negative Fees Without Calling `tx.check_v7_transaction_rules()`
- **Severity:** High (`zips#45` `transaction-3`)
- **Found by:** Target `#32` (`pczt_hostile_host_signer`)
- **Repo / Revision:** `zakura-core/common#828` (`675518a5f`)
- **Location:** `crates/zcash_primitives/src/transaction/pq/pczt/signer.rs:133-172`
- **Root cause:** `Bundle::checked_signer` checks `tx.check_transparent_delta(&legacy_coins, &self.coins())` and then blindly puts `fee = -fields.value_deltas.fee` into `SignerReview` without calling `tx.check_v7_transaction_rules()` (`sum(mValuePoolDeltas) == 0`, `fee <= 0`, legacy null prevout, pool deposit rules). A hostile host passing a `TransactionData` with balanced `value_deltas.transparent = +265,000` and a spoofed `value_deltas.fee` causes `Bundle::checked_signer` to display `review.fee() = 1 zat` (for `fee_delta = -1`) or **negative `-10,000 zat`** (for `fee_delta = +10,000`) and **sign (`signer_calls == 1`)**. (`wallet-libraries` `Pczt` v3 recomputes `fee` internally, so it is shielded, but hardware signers and direct Common callers are exposed.)
- **Reproducers:**
  - Understated fee (14B): [repro_defect_pczt2_tx3_unbalanced_fee_understated.bin](../../../local-fuzz/zips45-pczt/artifacts/repro_defect_pczt2_tx3_unbalanced_fee_understated.bin)
  - Negative fee (14B): [repro_defect_pczt2_tx3_unbalanced_fee_negative.bin](../../../local-fuzz/zips45-pczt/artifacts/repro_defect_pczt2_tx3_unbalanced_fee_negative.bin)
- **Suggested fix:** Call `tx.check_v7_transaction_rules()` inside `Bundle::checked_signer` before computing `SignerReview` or signing.

### `FF-COMMON-05` — `Bundle::apply_signatures` Mutates `self.inputs` In-Place Before Later Batch Inputs Succeed (`DEFECT-PCZT-4`)
- **Severity:** High (`zips#45` `transaction-7`, `budget-7`)
- **Found by:** Target `#32` (`pczt_hostile_host_signer`, Selector 10)
- **Repo / Revision:** `zakura-core/common#828` (`675518a5ff943505165278c2e875158bb65b34ac`)
- **Location:** `crates/zcash_primitives/src/transaction/pq/pczt/signer.rs:195-200` (`Bundle::apply_signatures`)
- **Root cause:** `apply_signatures` iterates over `(request, signature)` pairs and immediately writes `self.inputs[request.input_index()].signature = Some(signature)` on each iteration *before* verifying that all subsequent inputs in the batch are valid. When input 0 has a valid signature and input 1 fails verification (corrupt bytes, length mismatch, or count mismatch), `apply_signatures` returns `Err(InvalidSignature(1))` while **leaving input 0's newly applied signature permanently persisted inside `self.inputs[0]`** — leaking a fresh signed input out of a rejected batch and breaking atomic all-or-nothing batch semantics.
- **Reproducer (4B):** [repro_defect4_partial_batch_inplace_leak.bin](../../../local-fuzz/zips45-pczt/artifacts/repro_defect4_partial_batch_inplace_leak.bin)
- **Suggested fix:** Validate every `(request, signature)` pair (including length, signature verification, and canonicality) in a first read-only pass, and only commit `self.inputs[i].signature = Some(sig)` after every signature in the batch passes.

### `FF-COMMON-06` — `PqSigningRequest::check` / `apply_signatures` Accepts Non-Canonical Bonsai Signatures (`DEFECT-PCZT-5`) — **UNFIXED / BLOCKED in `common#852`**
- **Severity:** High (`zips#45` `release-6`, `transaction-7`)
- **Found by:** Target `#32` (`pczt_hostile_host_signer`, Selector 11)
- **Repo / Revision:** `zakura-core/common#828` (`675518a5ff943505165278c2e875158bb65b34ac`)
- **Location:** `crates/zcash_primitives/src/transaction/builder/pq_signing.rs:148` (`PqSigningRequest::check`) and `crates/zcash_primitives/src/transaction/pq/pczt/signer.rs:197, 263`
- **Root cause:** `PqSigningRequest::check` (and the existing-signature path in `signing_requests`) verifies signatures via `bonsai::verify(...)` without checking `is_canonical()` (smallest valid WOTS+C counter). *(Note: the original harness targeted `zpq_sha2_160`; Common now pins `zpq-blake2-160 0.3.0`, which exports only `verify`, `params`, `SigningKey`, and `KeyMode`.)* A malicious or faulted signer returning a valid non-canonical Bonsai signature (e.g., Layer-0 counter advanced to the second valid counter) is accepted by `apply_signatures` (`Ok(())`), attaching a non-canonical signature that leaks faulted counter search state.
- **Reproducer (4B):** [repro_defect5_noncanonical_l0_sig_accepted.bin](../../../local-fuzz/zips45-pczt/artifacts/repro_defect5_noncanonical_l0_sig_accepted.bin)
- **Status / Suggested fix:** **No commit in [common#852](https://github.com/zakura-core/common/pull/852).** Blocked on a published `zpq-blake2-160` release exporting `is_canonical` (currently only on deferred `valargroup/bonsai#23`) plus a policy call on whether `checked_signer` should also refuse consensus-valid non-canonical pre-existing signatures. Once unblocked, enforce `is_canonical()` alongside `verify` in `PqSigningRequest::check` (not in consensus verification).

### `FF-COMMON-03` — `Builder::check_pq_prevout` Misses PQ-Then-Legacy Duplicate `OutPoint`
- **Severity:** Medium (`zips#45` `transaction-2`)
- **Found by:** Target `#32` (`pczt_hostile_host_signer`)
- **Repo / Revision:** `zakura-core/common#828` (`675518a5f`)
- **Location:** `crates/zcash_primitives/src/transaction/builder.rs` (`add_transparent_p2pkh_input`, `check_pq_prevout`, `build_internal`, `build_for_pczt`)
- **Root cause:** `check_pq_prevout` only checks inputs added *before* `add_transparent_pq_input[_external]`. Adding a PQ input first and then a legacy P2PKH/P2SH input with the exact same `OutPoint` is not rejected: `Builder::build_for_pczt` emits a duplicate-prevout PCZT and `Builder::build` spends a real Bonsai signing unit signing it.
- **Reproducers:**
  - PCZT build (2B `01 02`): [repro_defect_pczt1_tx2_builder_pczt.bin](../../../local-fuzz/zips45-pczt/artifacts/repro_defect_pczt1_tx2_builder_pczt.bin)
  - Direct build spending signing unit (2B `01 06`): [repro_defect_pczt1_tx2_builder_build.bin](../../../local-fuzz/zips45-pczt/artifacts/repro_defect_pczt1_tx2_builder_build.bin)
- **Suggested fix:** Check cross-list duplicate prevouts inside `add_transparent_*` AND before signing in `build_internal` / `build_for_pczt`.

### `FF-COMMON-04` — In-Memory `KeyOrigin` Accepts Non-Hardened `>= 2^31` Values
- **Severity:** Medium (`zips#45` `transaction-9`)
- **Found by:** Target `#32` (`pczt_hostile_host_signer`)
- **Repo / Revision:** `zakura-core/common#828` (`675518a5f`) + `wallet-libraries#465` (`bfbb6d5e`)
- **Location:** `crates/zcash_primitives/src/transaction/pq/pczt.rs` (`KeyOrigin::new`, `set_key_origin`), `signer.rs` (`Bundle::checked_signer`), and `wallet-libraries/librustzcash/pczt/src/v3/mod.rs` (`Pczt::from_parts`)
- **Root cause:** `< 2^31` validation runs only in wire `Input::parse`, `Output::parse`, and `Pczt::parse`. Calling `set_key_origin(KeyOrigin::new(fp, 1 << 31, ...))` succeeds in `Pczt::from_parts` (producing bytes that fail `Pczt::parse`) and is forwarded directly to the caller's `public_key` callback in `Bundle::checked_signer`.
- **Reproducer (12B):** [repro_defect_pczt3_tx9_inmem_key_origin.bin](../../../local-fuzz/zips45-pczt/artifacts/repro_defect_pczt3_tx9_inmem_key_origin.bin)
- **Suggested fix:** Validate `account < 2^31 && key_index < 2^31` in `KeyOrigin` construction, `Bundle::checked_signer`, and `Pczt::validate`.

### `FF-COMMON-07` — `Ufvk`/`Uivk::try_from_items` Accepts Opaque Known/Metadata Typecodes with Malformed Payloads (`DEFECT-COMMON-848-VK`)
- **Severity:** Medium (ZIP 316 viewing-key encode/decode round-trip asymmetry in PR `#848`)
- **Found by:** Target `#40` (`premerge_pq_script_pairs_r2`, Lane C1)
- **Repo / Revision:** `zakura-core/common#848` (branch `evan/bf-c11-r2-bech32m-padding` on `#833`, `f8e84376f404f2d763bbbd72a067bf5f56f35fbb`)
- **Location:** `crates/zcash_address/src/kind/unified.rs:1297` (`Encoding::try_from_items_internal`)
- **Root cause:** PR `#848` fixed `common-7` for Unified Addresses by rejecting `Uitem::Data(d)` with known or metadata typecodes via `Uitem::Data(d) if Self::IS_ADDRESS => ...`, leaving the check gated on `Self::IS_ADDRESS`. For `Ufvk` and `Uivk` (`Self::IS_ADDRESS == false`), `try_from_items` still accepts an opaque `Unknown { typecode: 0x00, data: [34; 5] }` (or any known/metadata typecode `0x00..=0x04`, `0xFC..=0xFF` with invalid length), encodes it into a Bech32m `uview*`/`uivk*` string, and then **`Ufvk::decode` / `Uivk::decode` immediately rejects the encoded string** with `Err(InvalidEncoding("Invalid fvk for typecode 0: [34, 34, 34, 34, 34]"))`.
- **Reproducer (48B):** [repro_defect_common848_ufvk_opaque_known_typecode.bin](../../../local-fuzz/premerge-consensus/script-pairs-r2/artifacts/repro_defect_common848_ufvk_opaque_known_typecode.bin)
- **Suggested fix:** Remove the `if Self::IS_ADDRESS` guard at `unified.rs:1297` (or validate against `Ufvk`/`Uivk` known & metadata typecodes in `try_from_items_internal`) so opaque `Unknown` items cannot carry known/metadata typecodes in viewing keys either.

### `FF-COMMON-08` — Standalone v7 Coinbase `blockHeight > 2^31 - 1` Wire-Decoder Asymmetry (`common` vs `zakura`)
- **Severity:** Low (standalone parser-boundary divergence — **not a consensus block split**)
- **Found by:** Target `#18` (`pq_tx_diff`) live on `pq-fuzz-state` after **26,481,442 executions**
- **Repos / Locations:**
  - `zakura-core/common` (`ae5f68ebe` & `41b3c7cbc`): `crates/zcash_primitives/src/transaction/v7/coinbase.rs:386` (`validate_fields`) checks only `u32::from(block_height) == 0`, accepting any nonzero `u32` (`1..=u32::MAX`) per ZIP 248's raw field type.
  - `zakura-core/zakura` (`8e37f7d735` & `51f36925d2`): `crates/zakura-chain/src/transaction/v7/fields.rs:253` (`CoinbaseBundle::new`) rejects `height.0 == 0 || height > block::Height::MAX` (`u32::MAX / 2 = 2,147,483,647`) at parse time with `Parse("coinbase blockHeight is out of range")`.
- **Impact:** Cannot cause a consensus split on valid blocks (consensus requires `coinbase.blockHeight == block.height <= Height::MAX`), but standalone v7 transaction decoders in `common` and `zakura` disagree on canonical raw coinbase transactions carrying `blockHeight in (Height::MAX + 1)..=u32::MAX` (e.g., `0xa4a4a4a4 = 2,762,253,476` in the 100B live artifact).
- **Reproducer (100B):** [v7_coinbase_height_gt_i32max_boundary_100b.bin](../../../local-fuzz/zakura/reproducers/v7_coinbase_height_gt_i32max_boundary_100b.bin)
- **Status:** No issue or fix commit yet (not in [common#852](https://github.com/zakura-core/common/pull/852)).
- **Suggested fix:** Align `common::v7::coinbase::validate_fields` and `zakura-chain::v7::CoinbaseBundle::new` (either both enforce `<= u32::MAX / 2` matching legacy BIP34/Zebra `Height::MAX`, or document the parser-vs-consensus boundary explicitly in ZIP 248).

---

## Pre-Merge Consensus PRs Verified Clean (0 Divergences in Local Verification)

- **`common#829` (`41b3c7cbc`) + `zakura#2935` (`51f36925d2`) — NU8 `S.4b` transparent-PQ txid/auth/sighash (`#39` `premerge_nu8_consensus_diff`):** 3-way differential parity (`common` == `zakura` == clean-room `premerge-ref-oracles`) verified across all 5 pools, empty-PQ, shielded-only, value/order swaps, height & count refusals, real Bonsai signing/verifying, and raw wire fuzzing (0 divergences in strict mode).
- **`common#830` (`aff3fcb0a`) — Closed PQ transparent script parser/evaluator (`#40` Lane A):** 0 divergences vs clean-room ZIP-317/BIP-16-independent script oracle (`<=520B` push, `OP_DUP`, `OP_CHECKPQSIG`, undefined opcodes).
- **`common#831` (`9241a4c2c`) + `zakura#2938` (`507d69a07d`) — Exact raw PQ transparent `(scheme, hash)` pairs (`#40` Lane B):** 3-way parity (`common` == `zakura` == clean-room oracle) across all 65,536 raw `(u8, u8)` scheme/length shapes and 2-byte prefix cases (0 divergences).
- **`common#834` (`69d648d30`) — UIVK `PqReceivers` (`0x04`) + `subsumes` (`#40` Lane C2):** 0 divergences vs clean-room ZIP-316/zips#45 oracle including `MAX_PQ_RECEIVERS = 65,536` cap and prefix-preserving subsumption.

---

## Pre-Existing Defects Confirmed Still Present on `common@28a1c5ae5` (`v7.0.0-alpha.4`)

All 5 known Common defects still reproduce in strict mode on `28a1c5ae5`:
1. **`common-2` & `common-3`** (`#17` `pczt_pq_roles`): unchecked `script_sig` and duplicate prevouts in PCZT (`#828` addresses these).
2. **`common-5`** (`#16` `ufvk_uivk_decode`, `#36`): `0x04` treated as `Unknown` in UFVK/UIVK (accepts 32B/0B `0x04`, duplicates `[A, A]`, forbidden companions, R0 UIVK/UFVK) and `UnifiedIncomingViewingKey::subsumes` returns `false` on prefix-preserving extensions (`#816`/`#833`/`#834` address these).
3. **`common-7`** (`#15` `unified_address_pq`): `try_from_items` accepts malformed `Unknown { typecode: 0x03 }`; additionally caught 43B `Unknown(0x03)` → `Orchard` decode normalization mismatch on round-trip.
4. **`common-10`** (`#15` `unified_address_pq`): rejects valid uppercase R2 Bech32m strings and accepts non-zero padding (`#833` addresses this).
5. **`address-11` / `transaction-10` gaps** (`#32`, `#36`): `PqTxOut` only represents `ParameterSet::Bonsai (0x01)` (cannot pay unknown valid scheme `0x7f` verbatim as `address-11` specifies); `PqOutput::committing_to` checks size only (no general custom-body spendability checker).
