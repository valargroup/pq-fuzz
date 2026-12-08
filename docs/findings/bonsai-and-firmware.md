# Fuzz Findings: `valargroup/bonsai`, Ledger Firmware, & Keystone Firmware

Pinned checkouts fuzzed:
- `bonsai.tf-pin` (`origin/main` `zpq-blake2-160 0.3.0` @ `3b823a81493dc99e51cc7584c8a7c01a4938b224`, PR #45 reverting #40 back to BLAKE2b `T` FORS/XMSS parents + 167B parameter block) + verbatim `ledger/src/`: Targets `#1`–`#7`, `#28`, `#36`, `#38`.
- `bonsai.tf-zips45-checked` (`evan/bf-s05-erase-key-state` = `#23` + `#25` + `#47` on `zpq-blake2-160 0.3.0` @ `7cc87e82b3412d3f3360729c8c0f5db99508a199`, re-verified from `6747f4c` & `a801383`): Targets `#33`, `#37`.
- `bonsai.tf-ledger-pr28` (`evan/bf-s12-ledger-real-messages` PR `#28` @ `7902870e149bb0dd95dd6d8e45e4d61d230ac7ef`, `zpq-sha2-160 0.2.0` verbatim `ledger/src/`): Target `#38`.
- K2/W1 review candidates (`bonsai.crypto-w1@a4c011e`, `bonsai.crypto-cs-k2-w1@26b5ca4`, `bonsai.crypto-top-k2-w1@b81cb1a`): Targets `#25`–`#28`, `#31`.
- `keystone3-firmware.bf` (`5d275ae3`, verbatim `rust/apps/zcash_bonsai` + `bonsai-regtest-signer`): Targets `#25`, `#28`, `#36`, `#38`.

---

## `valargroup/bonsai` (`#23`/`#25`/`#47` on `zpq-blake2-160 0.3.0 @ 7cc87e82` & K2/W1 Candidates)

> **Live PR status (2026-12-08 01:46 UTC):** `bonsai#23` (checked dual-pass signing) was deferred post-launch; `bonsai#25` was closed and replaced by [`bonsai#70`](https://github.com/valargroup/bonsai/pull/70) (**merged** `2026-12-08T01:42Z`, single-pass secret erasure). [`bonsai#57`](https://github.com/valargroup/bonsai/pull/57) was restacked onto `#28` (`726b7fc`) with **only** the 4 Ledger fixes (`FF-LEDGER-PR28-01..04`); `FF-BONSAI-04`, `FF-BONSAI-05`, and `FF-BONSAI-R1` sit on `evan/fuzz-fixes-checked` (`38fbf14`, base of draft `#63`) and return with `#23`.
>
> **Re-verified on `7cc87e82` (`evan/bf-s05-erase-key-state` = merged `#23` + `#25` + `#47` on `#45` BLAKE2b parents):** Commits `b99ca0e` and `7c862f6` **FIXED `FF-BONSAI-01` (CRITICAL, `bonsai#47`)** by adding `SignError::NotCanonical`, `Site::CanonicalCounters`, and `check_signature_for_release()` (enforcing `smallest_counters()` across L0/L1/L2 in both `Regular` & `Custody` with 0 leaked candidate bytes). `release-1`, `FF-BONSAI-02`, and `FF-BONSAI-03` (both `Regular → Custody` and `Custody → Regular`) remain **CONFIRMED FIXED** on `#23`. **`FF-BONSAI-04` and `FF-BONSAI-05` reproduced on `7cc87e82` and are fixed on `evan/fuzz-fixes-checked` (`38fbf14`).**

### `FF-BONSAI-01` — `SigningKey::sign()` Omits `is_canonical()` (Releases Non-Canonical Signatures) — **CONFIRMED FIXED in `7cc87e82` (`b99ca0e`)**
- **Severity:** **CRITICAL** (`zips#45` `release-6`, `bonsai#47`) — **FIXED on `7cc87e82`**
- **Found by:** Target `#33` (`blake2_w1_checked_and_erase`) on `6747f4c`
- **Fix verified:** Commits `b99ca0e` & `7c862f6` added `SignError::NotCanonical`, `Site::CanonicalCounters`, and `check_signature_for_release()` calling `smallest_counters()` before signature release. Strict replay on `7cc87e82` passes cleanly (`exit 0`, returning `Err(SignError::NotCanonical)` with `sig_buffers_freed=2`, `leaked=0` under `WatchAlloc`) across L0/L1/L2 in BOTH `Regular` & `Custody` modes (including dual-pass `Site::Search(layer, true)` skipping `1..=3` counters and `Site::CanonicalCounters` fault injection). Deferral removed from `#33` and strictly asserted in `#33` & `#37`.
- **Regression tests (8B each):**
  - Regular L0 dual-pass (`#33`): [repro_release6_missing_is_canonical_dual_search_8b](../../../local-fuzz/k2-w1/artifacts/blake2_w1_checked_and_erase/repro_release6_missing_is_canonical_dual_search_8b)
  - Custody L2 dual-pass (`#37`): [pass_bonsai47_custody_l2_dual_search_not_canonical_8b](../../../local-fuzz/k2-w1/artifacts/bonsai_otk_grafting_and_canon/pass_bonsai47_custody_l2_dual_search_not_canonical_8b)

### `FF-BONSAI-02` — Single Transient Fault `Site::RandomizerSearch(false)` Panics OOB in `sibling_path()` — **CONFIRMED FIXED in `6747f4c` / `7cc87e82` (`16e477e`)**
- **Severity:** High (`zips#45` `release-3`, `release-13`, `release-15`) — **FIXED on `7cc87e82`**
- **Found by:** Target `#33` (`blake2_w1_checked_and_erase`) on `a801383`
- **Fix verified:** Commit `16e477e` added `SignError::OutsideLiveSubtrees` and bounds-checked `sibling_path(levels, leaf)`. Strict replay on `7cc87e82` passes cleanly (`exit 0`, returns `Err(SignError::OutsideLiveSubtrees)` with `leaked=0` under `WatchAlloc`). Deferral removed from `#33`.
- **Regression test (8B):** [repro_release3_randomizer_false_oob_panic_8b](../../../local-fuzz/k2-w1/artifacts/blake2_w1_checked_and_erase/repro_release3_randomizer_false_oob_panic_8b)

### `FF-BONSAI-03` — Mid-Sign `KeyMode` Flip (`Regular` ↔ `Custody`) Panics OOB in `sibling_path()` — **FIXED on `0.3.0 @ 7cc87e82`, STILL OPEN on K2/W1 Candidates**
- **Severity:** High (`zips#45` `release-8`, `release-13`)
- **Found by:** Target `#27` (`canonical_and_common_faults` on all 3 K2/W1 candidates) AND Target `#33` (`blake2_w1_checked_and_erase` on `a801383`)
- **Status on `7cc87e82`:** **FIXED** by `16e477e` in BOTH directions (`Regular → Custody` → `Err(SignError::OutsideLiveSubtrees)` / `Err(SignError::KeyMaterialChanged)`; `Custody → Regular` `AfterPreCheck` → `Err(SignError::KeyMaterialChanged)`, 0 OOB panics, 0 leaked candidate bytes). Deferral removed from `#33` and strictly asserted in `#37`; still open on older K2/W1 candidates (`#27`).
- **Reproducers:**
  - Regular → Custody regression (`#33`, 8B): [repro_release8_midsign_mode_flip_oob_panic_8b](../../../local-fuzz/k2-w1/artifacts/blake2_w1_checked_and_erase/repro_release8_midsign_mode_flip_oob_panic_8b)
  - Custody → Regular regression (`#37`, 9B): [pass_custody_to_regular_midsign_flip_9b](../../../local-fuzz/k2-w1/artifacts/bonsai_otk_grafting_and_canon/pass_custody_to_regular_midsign_flip_9b)
  - K2/W1 review candidates: [crash-646dca...](../../../local-fuzz/k2-w1/artifacts/canonical_and_common_faults/crash-646dca250e2a2331e38b69e1db009efac8d36e8b)

### `FF-BONSAI-04` — Unauthenticated Prepared `self.hashes` States (and `self.top` Tree Cache Analysis) — **FIXED on `evan/fuzz-fixes-checked` (`f0d731a`, deferred with `#23`)**
- **Severity:** Medium as filed; Low for the prepared-state defect (`zips#45` `release-9`)
- **Found by:** Targets `#27`, `#33`, & `#37`
- **Location:** `bonsai.tf-zips45-checked/src/sign.rs:399` (`material_digest`)
- **Root cause (refined during fixing):** `material_digest()` omitted prepared `self.hashes.{short,long}` states and `self.top`. A corrupted prepared state passed `check_key_material()` and was caught only by verification (`DoesNotVerify` instead of `KeyMaterialChanged`), violating `release-9`'s pass condition (which accepts verification only for top-tree nodes). The `self.top` half (1,037 nodes Regular / 131,071 nodes Custody) is **not** a `release-9` violation: on-path sibling changes fail verification (`DoesNotVerify`), and off-path node changes never reach the signature.
- **Reproducers (8B each):**
  - Regular (`#33`): [repro_release9_unauth_top_tree_mutation_8b](../../../local-fuzz/k2-w1/artifacts/blake2_w1_checked_and_erase/repro_release9_unauth_top_tree_mutation_8b)
  - Custody (`#37`): [repro_ff_bonsai_04_custody_top_tree_unauth_8b](../../../local-fuzz/k2-w1/artifacts/bonsai_otk_grafting_and_canon/repro_ff_bonsai_04_custody_top_tree_unauth_8b)
- **Fix (`evan/fuzz-fixes-checked` `f0d731a`, deferred with `#23`):** Includes `Hashes::prepared_outputs()` in `material_digest()` (~0.7 µs/check) and moves the second `check_key_material()` before `check_signature_for_release()`. Leaves `self.top` out of the digest on purpose (full custody-tree digest would cost ~33 ms/check; open decision for Evan).

### `FF-BONSAI-05` — `tap!(Secret, *tag)[..N]` Drops 37.5% of `Site::Secret` Fault Injections — **FIXED on `evan/fuzz-fixes-checked` (`613d11d`, deferred with `#23`)**
- **Severity:** Low (fault-injection test coverage bug)
- **Found by:** Targets `#33` (`blake2_w1_checked_and_erase`, live on `pq-fuzz-k2w1`) & `#37` (`bonsai_otk_grafting_and_canon`)
- **Location:** `bonsai.tf-zips45-checked/src/sign.rs:58`
- **Root cause:** `tap!(Secret, *tag)[..N]` invoked the fault hook on the full 64-byte BLAKE2b-512 output `*tag` *before* slicing `[..20]`. Because `Flip for [u8; 64]` flips byte `bit / 8` (bytes `0..32`), selectors `160..=255` (96/256 = **37.5%**, not 68.75%) flipped discarded tail bytes `tag[20..32]` and left the derived 20B secret completely unchanged.
- **Reproducers:**
  - Live cloud `#33` (14B raw, 10B `.min`): [crash-b8510f...](../../../local-fuzz/cloud-results/pq-fuzz-20261206-run1/20261207T011038Z/pq-fuzz-k2w1/artifacts/blake2_w1_checked_and_erase/crash-b8510fc2252a890719d2e9a796202621eb27f4f0)
  - Target `#37` (8B): [repro_ff_bonsai_05_secret_tap_tail_drop_8b](../../../local-fuzz/k2-w1/artifacts/bonsai_otk_grafting_and_canon/repro_ff_bonsai_05_secret_tap_tail_drop_8b)
- **Fix (`evan/fuzz-fixes-checked` `613d11d`, deferred with `#23`):** Slice first (`*secret = tap!(Secret, *kept)` from `tag.first_chunk()`), avoiding any unzeroized stack copy in production builds.

### `FF-BONSAI-R1` — `Site::Digits` Tapped Raw Hash Words (`[u32; 5]`), Dropping Unused Leading Bit — **FIXED on `evan/fuzz-fixes-checked` (`31c06bb`, deferred with `#23`)**
- **Severity:** Low (fault-injection test coverage bug, found during fix PR review)
- **Root cause:** `Site::Digits` tapped raw hash words `[u32; 5]`, so selectors `31` and `191` flipped the leading bit that no WOTS+C digit reads.
- **Fix (`evan/fuzz-fixes-checked` `31c06bb`, deferred with `#23`):** `Flip for Digits` now flips bit `bit % 3` of digit `bit % 53` directly (`159` distinct `(digit, bit)` pairs).

### Additional `bonsai` Notes (`7cc87e82` & `3b823a81`)
- **`release-1` (public unchecked API):** **FIXED** in `38fbc32` (`SigningKey::from_seeds` and `SigningKey::sign` are checked by default; `build` and `sign_once` are non-public).
- **`Site::KeyMaterialCheck` (`cbb5ccd`) & `Site::CanonicalCounters` (`b99ca0e`):** Both fault sites verified cleanly on `7cc87e82` across `Regular` & `Custody`.
- **`release-10` (coherent dual-pass shared fault):** identical faults in both passes at lower-tree `F`/`T`/`Derived`/`RandomizerSearch(true)` pass `first == second && verify` (unaccepted exclusion; 8B repros: [Regular `Derived(0)`](../../../local-fuzz/k2-w1/artifacts/blake2_w1_checked_and_erase/repro_release10_coherent_dual_derived_fault_8b) · [Custody `F(0, 3)`](../../../local-fuzz/k2-w1/artifacts/bonsai_otk_grafting_and_canon/repro_release10_coherent_dual_custody_fault_8b)).
- **Heap & candidate erasure (`key-7`/`release-13`/`bonsai#42`) PASSES 100%** under enhanced `WatchAlloc` (secrets + 18 FORS secrets + WOTS chain needles + 7,812B buffers) + ASan + `opt-level=3` across all 8 `SignError` variants in both `Regular` & `Custody`; stack-resident RustCrypto `blake2 0.10.6` `BlockBuffer`s remain unzeroized (documented in `docs/security.md`).

---

## Keystone Firmware (`keystone3-firmware.bf @ 5d275ae3` / `#43`–`#45`)

### `FF-FW-03` — `Request::authorize` / `review` Hides Ironwood Shielded Value Balance from Trusted Screen — **FIXED in `keystone#47` (`6b0b29c`, merged into `#45`)**
- **Severity:** **CRITICAL** as fuzzed on `5d275ae3`; **HIGH** for the forged-`value_sum` variant left on `#43`/`#45` (`zips#45` `transaction-6`, `transaction-3`)
- **Found by:** Target `#38` (`device_host_byte_exposure`)
- **Location:** `keystone3-firmware.bf/bonsai-regtest-signer/src/lib.rs:167-219` (`Request::authorize` on `5d275ae3`; `Request::review` on `#45`)
- **Root cause (refined during fixing):** On `5d275ae3`, `Request::authorize` populated `Review.outputs` strictly from `legacy.outputs()` and `pq.outputs()` while `fee_zat = pczt.fee()` incorporated `ironwood_value_balance()`, hiding `1,847,000 zat` shielded to an attacker's Ironwood output. On `#43`/`#45`, Adam's `7cf1c99` already refused funded Ironwood spends/outputs, **but** a zero-value Ironwood bundle carrying a forged `value_sum` (`1,000,000 zat`) still misstated the shown fee and signed (`Ok(12,551B)`).
- **Reproducer (8B):** [repro_01_ff_fw_03_keystone_hidden_ironwood.bin](../../../local-fuzz/zips45-edge/artifacts/device_host_byte_exposure/repro_01_ff_fw_03_keystone_hidden_ironwood.bin)
- **Fix (`keystone#47` `6b0b29c`, merged into `#45`):** Refuses every PCZT carrying an Ironwood bundle before review (`Err(Error::Output)`). *(Note: `#43` still has both bugs; `#45` is still open.)*

### `FF-FW-01` — `Request::authorize` Skips Verifying Pre-Existing PQ Signatures & Finalized `script_sig`
- **Severity:** High (`zips#45` `device-5`, `transaction-7`)
- **Found by:** Targets `#36` (`uivk_context_and_device_host`) & `#38` (`device_host_byte_exposure`)
- **Location:** `keystone3-firmware.bf/bonsai-regtest-signer/src/lib.rs`
- **Root cause:** Flipping 1 bit inside an already-present PQ signature (`state=1/2/3`) OR inside a finalized `script_sig` (`state=4`) causes `Request::authorize` to return **`Ok(...)`** without verifying the pre-existing signature/script. In partially-signed states (`state=1/2`), it signs the other input (permanently burning a signing unit) for an invalid transaction.
- **Reproducers:**
  - Corrupt existing sig (4B `#36`): [repro_10_dev5_tx7_keystone_badsig.bin](../../../local-fuzz/zips45-edge/artifacts/reproducers/repro_10_dev5_tx7_keystone_badsig.bin) · (8B `#38`): [repro_08_ff_fw_01_keystone_bad_existing_sig.bin](../../../local-fuzz/zips45-edge/artifacts/device_host_byte_exposure/repro_08_ff_fw_01_keystone_bad_existing_sig.bin)
  - Corrupt finalized `script_sig` (4B `#36`): [repro_11_dev5_tx7_keystone_badfin.bin](../../../local-fuzz/zips45-edge/artifacts/reproducers/repro_11_dev5_tx7_keystone_badfin.bin)
- **Suggested fix:** Verify every existing PQ signature and finalized `script_sig` against the transaction sighash & coin commitment *before* signing any input (`transaction-7`/`transaction-8`).

### `FF-FW-02` — `reply_bound` Over-Reserves by +2 Bytes per Unsigned PQ Input (`7816` vs `7814`) — **FIXED in `keystone#47` (`68cf60c`, merged into `#45`)**
- **Severity:** Medium (`zips#45` `device-5`)
- **Found by:** Targets `#36` & `#38`
- **Location:** `keystone3-firmware.bf/bonsai-regtest-signer/src/lib.rs:112`
- **Root cause:** `reply_bound` computes `unsigned_pq_inputs * 7816`, whereas postcard encoding of `Option::None` (1B `0x00`) → `Option::Some(7812B)` (`1B 0x01 + 2B LEB128(7812) + 7812B = 7815B`) adds **7,814 bytes** (`7815 - 1`), not `7,816`. At exact reply capacity (`15,969B`), Keystone erroneously rejects with `Err(Error::Capacity)` (`+4B` over on 2 unsigned inputs, `+2B` on 1). (`approval.rs:271` on local `5d275ae3` masked this by computing `smallest_capacity` from its own `7816` constant instead of `reply.len()`.)
- **Reproducer (4B):** [repro_09_dev5_keystone_7816_overest.bin](../../../local-fuzz/zips45-edge/artifacts/reproducers/repro_09_dev5_keystone_7816_overest.bin)
- **Fix (`keystone#47` `68cf60c`, merged into `#45`):** Computes exact delta with postcard's `Size` flavor and tests exact reply capacity across all states.

### `FF-FW-R1` — `Reviewed::sign` Signed Earlier Inputs Before Checking Later PQ Input Keys/Coins — **FIXED in `keystone#47` (`4da6307`, merged into `#45`)**
- **Severity:** Low (found during fix PR review; `zips#45` `transaction-8`)
- **Root cause:** `Reviewed::sign` signed every legacy input and earlier PQ inputs before checking whether a later PQ input's coin was single-key or matched a derivable key, wasting a Bonsai signature on a transaction it then refused.
- **Fix (`keystone#47` `4da6307`, merged into `#45`):** `Request::review` refuses unsigned non-single-key PQ coins; `Reviewed::sign` derives and verifies all unsigned PQ keys before signing any input. *(Legacy keys are still checked per input.)*

---

## Ledger Firmware (`bonsai#28 @ 7902870e` & `bonsai@3b823a81`)

### `FF-LEDGER-PR28-01` — `SK.seed`/`SK.prf` Retained in Dead `Option` Enum Padding Surviving `Key::drop` (`30c337f` Bypass) — **NEW HIGH**
- **Severity:** **HIGH** (`zips#45` `release-13`, `key-7`)
- **Found by:** Target `#38` (`device_host_byte_exposure`)
- **Repo / Revision:** `valargroup/bonsai` PR `#28` (`evan/bf-s12-ledger-real-messages`, `7902870e149bb0dd95dd6d8e45e4d61d230ac7ef`, `zpq-sha2-160 0.2.0`)
- **Location:** `ledger/src/sign.rs:63, 77, 81` & `ledger/src/scheme.rs:607` (`KeySetup::finish`, `Signer::top_leaf_page`, `Signer::begin_setup`)
- **Root cause:** `KeySetup::finish(&self) -> Option<Key>` returns `self.key.clone()` by value on the stack, and `sign.rs:77` (`self.session = setup.finish().map(|key| (key, None));`) copies a 952B `Option<(Key, Option<Stream>)>` — whose 776B `Option<Stream>::None` payload contains stack bytes holding `SK.seed`/`SK.prf` — into `self.session`. When `begin_setup(other_iter)` (`self.session = None`, line 63) or `drop(Signer)` drops Key 0, `Key::drop` wipes ONLY the active `Key` bytes (`464..504`), leaving full 20B copies of old `SK.seed` and `SK.prf` alive in `Signer` RAM! **Independently reproduced on a 100%-zeroed `Box<Signer>` with ZERO sanitizers at `opt-level=z` (`pre_seed=[464, 1056]`, `pre_prf=[484, 1076]` → post-`begin_setup(1)`: `post_seed=[1056]`, `post_prf=[1076]`)** as well as under ASan+sancov (`post_seed=[680]`, `post_prf=[700]`). PR `#28`'s test (`sign/tests.rs:130`) missed this because `host-test/Cargo.toml` forces `opt-level = 3` and only scans `signer.setup`, never `signer.session` or post-`begin_setup(1)`.
- **Reproducer (48B):** [repro_02_ff_ledger_pr28_01_session_enum_sk_leak.bin](../../../local-fuzz/zips45-edge/artifacts/device_host_byte_exposure/repro_02_ff_ledger_pr28_01_session_enum_sk_leak.bin)
- **Suggested fix:** Decouple `Key` from `Option<(Key, Option<Stream>)>` and eliminate stack `Key::clone()` in `KeySetup::finish()`; construct/store `Key` in place inside `Signer` and wipe backing storage when clearing `Key` or `Signer`.

### `FF-LEDGER-PR28-02` — Oversized `0x25 Start` (`len > 67`) Bypasses `Signer.piece` Wipe — **NEW MEDIUM**
- **Severity:** Medium (`zips#45` `release-13`)
- **Found by:** Target `#38` (`device_host_byte_exposure`)
- **Repo / Revision:** `valargroup/bonsai` PR `#28` (`7902870e`)
- **Location:** `ledger/src/main.rs:189-192` (`Instruction::Start`)
- **Root cause:** `handle_apdu` checks `if message.len() > MAX_MESSAGE_BYTES { return Err(AppSW::WrongApduLength); }` *before* calling `signer.start(message)`. Sending a `68..=255B` `0x25 Start` while paused mid-piece leaves 809 unsent Layer-0 WOTS bytes in `Signer.piece` unwiped AND leaves the interrupted stream active.
- **Reproducer (48B):** [repro_03_ff_ledger_pr28_02_over67_unwiped_piece.bin](../../../local-fuzz/zips45-edge/artifacts/device_host_byte_exposure/repro_03_ff_ledger_pr28_02_over67_unwiped_piece.bin)
- **Suggested fix:** Remove the early length check in `main.rs:190` (or explicitly abort & wipe `self.piece` before returning `0x6E03`) so `signer.start()` always clears the stream and wipes `self.piece` first.

### `FF-LEDGER-PR28-03` — `Signer::next_chunk` Leaves Residual Layer-2 WOTS Tail in `Signer.piece` at EOF — **NEW LOW-MED**
- **Severity:** Low-Medium (`zips#45` `release-13`)
- **Found by:** Target `#38` (`device_host_byte_exposure`)
- **Repo / Revision:** `valargroup/bonsai` PR `#28` (`7902870e`)
- **Location:** `ledger/src/sign.rs:40-52` (`Signer::next_chunk`)
- **Root cause:** `next_chunk()` never calls `wipe(&mut self.piece)` when a piece finishes (`self.sent == self.piece_len`) or on `0B` EOF, leaving `piece[320..1064]` (Layer-2 WOTS tail) in RAM until the next `start`/`begin_setup`.
- **Reproducer (48B):** [repro_04_ff_ledger_pr28_03_finish_residual_piece.bin](../../../local-fuzz/zips45-edge/artifacts/device_host_byte_exposure/repro_04_ff_ledger_pr28_03_finish_residual_piece.bin)
- **Suggested fix:** Call `wipe(&mut self.piece)` once `self.sent == self.piece_len` (when advancing to the next piece and on `0B` EOF).

### `FF-LEDGER-PR28-04` — `struct Signer` Implements No `Drop` Trait — **NEW LOW**
- **Severity:** Low (`zips#45` `release-13`)
- **Found by:** Target `#38` (`device_host_byte_exposure`)
- **Repo / Revision:** `valargroup/bonsai` PR `#28` (`7902870e`)
- **Location:** `ledger/src/sign.rs:12-21` (`struct Signer`)
- **Root cause:** Dropping `Signer` mid-piece wipes the active `Key` via `Key::drop`, but leaves unsent `Signer.piece` WOTS/FORS bytes and 32B `cache_secret` unzeroized in RAM.
- **Reproducer (48B):** [repro_06_ff_ledger_pr28_04_signer_drop_piece.bin](../../../local-fuzz/zips45-edge/artifacts/device_host_byte_exposure/repro_06_ff_ledger_pr28_04_signer_drop_piece.bin)
- **Suggested fix:** Add `impl Drop for Signer { fn drop(&mut self) { wipe(&mut self.piece); wipe(&mut self.cache_secret); } }`.

### Additional Firmware Shipping Gaps Confirmed
- **Ledger `bonsai#28` (`7902870e`, `#38`) & `bonsai@3b823a81` (`#7`, `#28`, `#36`, `#38`):**
  - **Live `PR28-HE-B2` single-pass `0x29 Fill` tree-grafting (`lower_cache.rs:79-87`, documented open):** confirmed end-to-end on real PR `#28` `0x2A` + `0x21 Next` revealing **`49/53` differing WOTS chains on the exact same Layer-1 OTK** ([48B repro](../../../local-fuzz/zips45-edge/artifacts/device_host_byte_exposure/repro_05_pr28_he_b2_lower_cache_tree_graft.bin)).
  - Streams 20B signature prefix over `0x21 Next` before full computation/verification (`release-12`/`device-3`; PR `#28` [48B repro](../../../local-fuzz/zips45-edge/artifacts/device_host_byte_exposure/repro_07_pr28_early_stream_before_verify.bin)).
  - Retains unzeroized FORS secrets / layer-0 WOTS chains in `Signer.piece` across mid-sign `0x24`/`0x25` aborts on `3b823a81` (`release-13`; fixed for valid `0x24`/`0x25` in `#28`, bypassed by `FF-LEDGER-PR28-02..04`).
  - `scheme.rs:42` `MESSAGE_BYTES = 36` on `3b823a81` rejects 52B Mainnet/Testnet and 55B Regtest framed Zcash messages with `0x6E03` (`device-1`, [repro_07](../../../local-fuzz/zips45-edge/artifacts/reproducers/repro_07_dev1_ledger_36b_limit.bin); fixed to `0..=67B` in `bonsai#28`, though `#28` still pins SHA-2 `0.2.0` vs BLAKE2 `3b823a81`).
  - `INS 0x24` rejects 61B `(K_1, K_2, S, mode)` transfer payloads and hardcodes `Regular` mode on BOTH `3b823a81` and `#28` (`device-4`, [repro_08](../../../local-fuzz/zips45-edge/artifacts/reproducers/repro_08_dev4_ledger_no_import.bin)).
- **Keystone `zcash_bonsai` (`#25`, `#28`, `#36`, `#38`):** still pins `zpq-sha2-160 0.2.0` (unchecked `from_seeds`/`sign`, no dual-`PK.root` check, SHA-2 vs BLAKE2 divergence).
