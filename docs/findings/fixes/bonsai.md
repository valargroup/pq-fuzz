# Bonsai batched fuzz fixes

PR: https://github.com/valargroup/bonsai/pull/57 (draft, base `evan/fuzz-fixes-base` `3d308fe`, head `2336d44`). Ten inline comments posted. The full PR body is in `~/.tmp/claude-1000/fuzzfix/bonsai-body.md` and on the PR; the Ledger lane's details are below.

Worktree `/home/evan/src/valar/bonsai.fuzz-fixes` (git dir `bonsai.bf`).

- Base `evan/fuzz-fixes-base` = `3d308fe`: merge of #25 `78ead4e` (includes #23) and #28 `7902870`. The tree equals 67122a7 merged into 78ead4e, plus the #46/#23 repairs below. The unpushed 67122a7 commit stays out of history.
- Fix branch `evan/fuzz-fixes`: `81365dd` FF-BONSAI-04, `8f11c97` FF-BONSAI-05, then the Ledger commits (separate lane).
- Main `54bf462` (#49) is not in the base; it conflicts with #23 and awaits a decision.

## Port decisions in the base merge

- The firmware hash code uses this branch's BLAKE2 suite, including #46's BLAKE2s parents. `Hmac512`, the SHA-512 first stage and the `lean.rs` wipes are gone.
- Carried over from 67122a7: Start (0x25) carries the message up to `MAX_MESSAGE_BYTES = 67`; `Key::start(&[u8])`; `Key` drop wipes SK.seed/SK.prf; `KeySetup::new` wipes its inputs; `finish(&self)` and in-place drop of the setup slot; Start and setup wipe the piece buffer; `rounds.S`, `OFFSETS`, `thumb_rounds` only on `target_arch = "arm"`; `check_emulator.py`/`measure_ledger.py` pass `fixture_message(n)`; host-test CI steps once (`if: matrix.options == ''`); two clippy fixes in main's code.
- Not ported: the BLAKE2 keyed-state wipes (evaluation Finding 2). `docs/ledger.md:125` and `docs/security.md:96` say so.
- Added for #46/#23/#25: `docs/security.md` keeps #25's key-material bullet with a new last sentence on the Ledger wipes; `.unwrap()` for #23's `Result` API in `src/tests.rs`, `ledger/src/scheme/tests.rs` (2), `ledger/src/sign/tests.rs` (4); `ledger/host-test/Cargo.lock` bumped to zpq-blake2-160 0.4.0 (67122a7 predates #46, so `--locked` would fail); spend vectors regenerated with `ZPQ_BLESS=1` (spend-main `9ba3ee1d…`, spend-regtest `59cb571f…`; vectors 130–139, `pk.bin`, `kat.json` unchanged).
- Base verification: root fmt, clippy (1.97.0, 1.99.1, 1.94.0, `--all-targets` and `--no-default-features --lib`), tests (30 lib, 1 cache_tag, 4 vectors, 1 zeroize, verification_cost), `cargo +1.87 check`; Python unittest 15 OK; host-test 1.97 fmt/clippy/5 tests; `nightly-2025-12-05` release build of host-test lib for `thumbv8m.main-none-eabi`.

## PR sections

<details>
<summary><b>FF-BONSAI-04</b> · Low (filed Medium) · The key-material check did not cover the prepared hash states, so only verification withheld a signature made with a changed state</summary>

**Problem.** `material_digest()` (`src/sign.rs:413`) covered the mode, SK.seed, SK.prf, the public seed and the public key, but not the prepared F/H and T states (`src/hash.rs:78-79`). A changed prepared state passed `check_key_material()`, and both computations agreed on the wrong signature. Only verification withheld it, with `DoesNotVerify`. release-9's pass condition accepts verification as the catch only for top-tree nodes. The top-tree half of the finding is not a release-9 violation: in both modes each of the 16 on-path siblings returns `DoesNotVerify`, and the selected leaf, its ancestors, the root and the sampled off-path nodes all give the honest signature byte for byte.

**Fix.** `material_digest` now also takes in `Hashes::prepared_outputs()`, the output of each prepared state finalized with nothing appended. A changed state fails the first key-material check with `KeyMaterialChanged`. This adds about 0.7 µs per check, two checks per signature, against about 75 ms for a regular signature.

**Test.** `a_changed_hash_state_withholds_every_signature` runs in Regular and Custody with the F/H state and the T state changed, expects `Err(KeyMaterialChanged)`, and checks that one computation under the wrong state does not verify. It fails on the base with `left: Some(DoesNotVerify) right: Some(KeyMaterialChanged)` and passes with the fix. `a_changed_top_tree_node_withholds_the_signature_or_stays_out_of_it` pins the top-tree analysis in both modes: every off-path node changed still gives the honest signature, and the lowest or highest path sibling gives `DoesNotVerify`.

**Reproducer.** `k2-w1/artifacts/blake2_w1_checked_and_erase/repro_release9_unauth_top_tree_mutation_8b` (#33) and `k2-w1/artifacts/bonsai_otk_grafting_and_canon/repro_ff_bonsai_04_custody_top_tree_unauth_8b` (#37).

**Commit.** 81365dd
</details>

<details>
<summary><b>FF-BONSAI-05</b> · Low (test hook only) · The Secret fault site tapped the 64-byte tag before truncation, so 96 of 256 bit selectors changed nothing</summary>

**Problem.** `derive_secrets` (`src/sign.rs:56-60`) passed the whole 64-byte BLAKE2b tag through the fault hook and then kept 20 bytes. `Flip for [u8; 64]` flips byte `bit / 8`, which reaches bytes 0–31 only. Selectors 160–255 flipped discarded bytes, so SK.seed and SK.prf stayed honest and key generation returned `Ok` although a fault fired. The measured drop is 96 of 256 selectors (37.5%), not the 68.75% the finding states.

**Fix.** The hook now taps the 20 bytes the secret keeps (`*secret = tap!(Secret, *kept)`, with `kept` from `tag.first_chunk()`). The hook exists only in `cfg(all(test, feature = "sign"))` builds. The release assembly differs only in panic line numbers and cleanup-block labels.

**Test.** `a_secret_fault_at_any_bit_changes_the_derived_seed` tries all 256 selectors at occurrence 0 (SK.seed) and 1 (SK.prf) and requires the secret to change. It fails on the base with `SK.seed, bit 160` and passes with the fix.

**Reproducer.** `cloud-results/pq-fuzz-20261206-run1/20261207T011038Z/pq-fuzz-k2w1/artifacts/blake2_w1_checked_and_erase/crash-b8510fc2252a890719d2e9a796202621eb27f4f0` (#33) and `k2-w1/artifacts/bonsai_otk_grafting_and_canon/repro_ff_bonsai_05_secret_tap_tail_drop_8b` (#37).

**Commit.** 8f11c97
</details>

## Inline comments (head line numbers)

- `src/sign.rs:414` — prepared_outputs() finalizes a copy of each prepared state with nothing appended; both key-material checks now cover the shared F/H and T states; about 0.7 µs per check.
- `src/sign.rs:412` — the top tree stays out of the digest on purpose; on-path changes fail verification, off-path changes never reach the signature; a custody-tree digest would cost about 33 ms per check.
- `src/sign.rs:60` — the tap sees only the 20 kept bytes; outside test builds it is `*secret = *kept`; the finding's stack array would leave an unwiped SK copy in production.
- `src/sign/checked_tests.rs:330` — covers all 256 selectors for SK.seed and SK.prf.

## Decisions and follow-ups

1. FF-BONSAI-04: the top tree is not in the integrity check. The ZIP's Release rule says verification covers top-tree siblings. A full-tree digest is the cheapest way to catch off-path changes, at about 2.6 MB of hashing per check for a custody key (a regular tree is 1,037 nodes, 0.08 ms).
2. ZIP wording (zips#45/#35): release-9's pass condition accepts verification only for a top-tree node, while the Release rule rationale and release-5 accept it for prepared states too. "A wrong cached top-tree node releases no byte" could say "no byte that depends on it".
3. Fuzz harnesses need updates before they can confirm these fixes. #33 Mode C `TopTreeNode` (`blake2_w1_checked_and_erase.rs:942-970`) panics whenever `check_key_material()` passes; it should accept `Ok(sig) == honest` or `Err(DoesNotVerify)`. The prepared-state branch (`:972-981`) now sees `KeyMaterialChanged`. #37 has the same at about `:1188-1219` and `:1369-1384`. Both fuzz a vendored `cand-blake2-040` at 6747f4c/7cc87e8 that needs re-vendoring from the fix head.
4. Finding text corrections: FF-BONSAI-05 drops 37.5% (96/256), not 68.75%; FF-BONSAI-04's 131,071 nodes is custody only (regular is 1,037); the FF-BONSAI-05 cloud reproducer is 14 bytes, not 10.
5. CHANGELOG untouched: #23/#25 added no entries and main's #49 opens `## Unreleased`. FF-04 changes the error for a corrupted prepared state from `DoesNotVerify` to `KeyMaterialChanged`.
6. Still open from the #28 evaluation: Finding 2 (BLAKE2 keyed-state wipes), Finding 6 (the 67-byte bound), Finding 9. Not run: the ledger app crate (Docker/SDK), Speculos checks, a device.
7. Later runs: #33 and #37 on the cloud after re-vendoring; a mutation pass on `material_digest` and `derive_secrets`.

## Ledger lane (FF-LEDGER-PR28-01..04)

Commits on top of 8f11c97: `2554a16` (01: `Slot<T>` replaces `Option` for key and stream; `KeySetup::key()` lends instead of cloning; `Key` no longer `Clone`), `8e6cb6d` (02: `Signer::start` clears the stream and wipes the piece before the length check; returns `Result<u16, StartError>`), `85e5526` (03: `next_chunk` wipes the piece once the host read its last byte), `2336d44` (04: `impl Drop for Signer` wipes `piece` and `cache_secret`).

- FF-01's test paints the signer's heap memory with secret copies first, because x86-64 opt-3 does not reproduce the stale-stack copy; without painting it fails on the base at opt-level z, s, 1 and 0. The thumbv8m opt-3 disassembly shows the device build does copy 947 bytes.
- Verified: host-test 7 tests at opt 3, 1, s, z; root crate unchanged and green; thumbv8m release build and clippy; lib `.text` 25,082 → 25,057 bytes.
- Cherry-pick onto #28 `7902870`: code applies; `docs/ledger.md` conflicts (HMAC vs BLAKE2 wording); FF-01 also conflicts on two doc comments and #23's `.unwrap()`; FF-03/FF-04 tests need #23's `Result` API removed on #28.
- Not built: the Ledger app crate (`main.rs` rustfmt only), Speculos, device.
- Pipelined: #38's `ledger-pr28-wrap` copies main.rs's old length check and must call `signer.start` first; Speculos `check_emulator.py` plus a 68-byte-Start-mid-signature check; full `./ledger/build.sh nanosplus` to confirm no large stack copy into the signer.
- Out of scope: stack copies from `KeySetup::new`'s return and `regular_seeds`; bench signer's `Option<Key>` (`scheme/bench.rs:247`).

## Review round (2026-12-07)

Head `38fbf14` (force-pushed over `2336d44`). Map: 04 `81365dd`→`f0d731a`, 05 `8f11c97`→`613d11d`, R1 new `31c06bb`, L01 `2554a16`→`713e282`, L02 `8e6cb6d`→`9333447`, L03 `85e5526`→`71a0ffd`, L04 `2336d44`→`38fbf14`. The full revised body is on the PR (`~/.tmp/claude-1000/fuzzfix/bonsai-body.md`).

- FF-04 check order: the second `check_key_material()` now runs before `check_signature_for_release` (`src/sign.rs:395`). The test changes SK.seed, SK.prf, both copies of the public seed, the root, F/H and T after a fault-passed first check. It failed on the old order with `SK.seed, DoesNotVerify`.
- FF-BONSAI-R1: `Flip for Digits` flips bit `bit%3` of digit `bit%53`. Since 53 and 3 are coprime, the first 159 selectors reach 159 distinct (digit, bit) pairs. `Flip for [u32; 5]` is removed.
- Ledger tests: the drop test covers 4 states × 2 drops. The `Slot` drop-counter test, two refused-Start tests, and `drain`/`read_the_end` require an all-zero buffer at the end of every piece. No Ledger product code changed.
- Open: a Start with nonzero P1/P2 (0x6A86 at decode, `main.rs:81`) and a Setup with non-4-byte data never reach `Signer::start`/`begin_setup`, so the signature in progress stays. This is a decision for Evan.
