# Common batched fuzz fixes

PR: https://github.com/zakura-core/common/pull/852 (draft). Base `agent/fuzz-fixes-base` = `cab2186ff` (main `28a1c5ae5` + #828 merge `dd8b67f4b` + #848 merge `cab2186ff`); the base lives under `agent/**` because Common's CI runs only on PRs into main, feat/**, perf/**, release/** and agent/**. Head `b77110b39`. Worktree `/home/evan/src/valar/common.fuzz-fixes`. Ten inline comments posted.

The agent wrote the changelog fragment as `0000.md`; the six commits were rewritten before the first push (filter-branch) to `852.md` with `#852` links, so the original SHAs (90638b2c2, f98dd9781, 1bc7fce41, a9540e52c, 6601f311a, 86f3b688a) are gone.

Feature list used for tests: CI's `.github/scripts/supported_features.py` minus `expensive-tests` (saved at `~/.tmp/fuzzfix-common-features.txt`); `--all-features` fails because zakura-orchard's `backend-halo2` and `backend-sensei` exclude each other.

---

This PR fixes six of the seven Common findings from the December 6 fuzzing campaign (`pq-fuzz-20261206-run1`, targets #13, #32 and #40). A review pass for further test cases added three tests and widened four others. Every new case passed with the fixes and fails with its fix reverted, so it found no new bug. Each finding is one commit with its regression test; open a toggle for the details. `FF-COMMON-06` has no commit, because it needs a Bonsai release that exports `is_canonical` (see its toggle).

**Base.** Five findings sit in #828's checked Signer and one sits in #848. The base `agent/fuzz-fixes-base` is main `28a1c5ae5` with #828 (`675518a5f`) and #848 (`f8e84376f`, on #833) merged; both merged cleanly. The diff therefore shows only the fixes, and CI runs because the base sits under `agent/**`. Once #828, #833 and #848 merge, merge main into this branch and retarget it to main. Each commit is self-contained, so it can also be cherry-picked onto its source PR.

| Finding | Severity | Commit | Bug | Source |
|---|---|---|---|---|
| `FF-COMMON-01` | High | 3a0c7b3eb | `read_v6_bundle` decoded v6 Orchard bundles that `write_v6_bundle` refuses | main |
| `FF-COMMON-02` | High | bc1c78221 | `checked_signer` showed a spoofed or negative fee and signed | #828 |
| `FF-COMMON-05` | High | 12b701d2c | A refused batch left earlier signatures in the section | #828 |
| `FF-COMMON-06` | High | — | Non-canonical Bonsai signatures are accepted (blocked) | #828 |
| `FF-COMMON-03` | Medium | 87e9a370f | A legacy input after a PQ input at the same outpoint was built and signed | #828 |
| `FF-COMMON-04` | Medium | 970b8b747 | In-memory key origins of 2^31 or more reached the signer's `public_key` callback | #828 |
| `FF-COMMON-07` | Medium | 7fb3fb790 | `Ufvk`/`Uivk::try_from_items` accepted opaque known or metadata typecodes | #848 |

<details>
<summary><b>FF-COMMON-01</b> · High · <code>read_v6_bundle</code> decoded v6 Orchard bundles that <code>write_v6_bundle</code> refuses</summary>

**Problem.** `read_v6_bundle` (`crates/zcash_primitives/src/transaction/components/orchard.rs:386`) read the bundle under the version that the consensus branch gives. Before NU6.3 that version is `orchard_insecure_v1` or `orchard_v2`. `write_v6_bundle` (`:557`) refuses both through `check_v6_bundle_version` (`:365`). So `Transaction::read` accepted a v6 transaction that `Transaction::write` refused.

**Fix.** The reader filters the derived version through `check_v6_bundle_version` (`:394`), so a pre-NU6.3 bundle fails with `InvalidData`. No consensus outcome changes. v6 is valid only from NU6.3 (`TxVersion::valid_in_branch`), and a transaction's branch is its block's branch, so every refused transaction was already invalid. The rejection only moves to decode time. NU6.3+ and v7 decoding are unchanged.

**Test.** `transaction::tests::v6_shielded_bundle_under_a_branch_before_nu6_3_is_refused_at_decode` patches the consensus branch of six transactions to each of the 13 branches from Sprout to NU8. A v6 transaction with Orchard, Ironwood or both must decode from NU6.3 only. A v6 transaction without either must decode under every branch, a v5 Orchard transaction under every branch from NU5, and a v7 transaction with both bundles under NU8 only. Each refusal must be `InvalidData`, and each decoded transaction must encode to the bytes it was decoded from. It fails on the base with `decoded a v6 Orchard transaction under Nu5, and encoding it gives Err(Custom { kind: InvalidInput, error: "v6 Orchard bundles require orchard_v3 or ironwood_v3" })` and passes with the fix.

**Reproducer.** `cloud-results/pq-fuzz-20261206-run1/20261207T012523Z/pq-fuzz-common/artifacts/v7_tx_roundtrip/crash-774f5533c7776151c20461d6520b616e49651c97`, target #13 `v7_tx_roundtrip` (found live after 26.6M executions).

**Commit.** 3a0c7b3eb
</details>

<details>
<summary><b>FF-COMMON-02</b> · High · <code>checked_signer</code> showed a spoofed or negative fee and signed</summary>

**Problem.** `Bundle::checked_signer` (`crates/zcash_primitives/src/transaction/pq/pczt/signer.rs:101`) checked only the transparent delta. It then reported the negated fee delta as the fee without running the v7 rules. A fee delta of -1 showed a fee of 1 zatoshi, and a fee delta of +10,000 showed a fee of -10,000. The signer signed in both cases.

**Fix.** `checked_signer` calls `tx.check_v7_transaction_rules()` after the delta check and before any signing request, `public_key` call or signer callback (`:140`). A failure returns the new `SignerError::TransactionRule(TransactionRuleError)`. `Bundle::sign` stays the unchecked primitive. The doc notes that a coinbase transaction may still show a negative fee; it has no input to sign.

**Test.** `checked_signer::the_checked_signer_refuses_a_transaction_that_breaks_a_v7_rule` covers three rules on one PCZT: a fee delta of -1 (`Unbalanced`), a fee delta of +10,000 (`FeePositive`), and a legacy input with a null outpoint (`NullPrevout`). For each rule it asserts the error, that the signer never derived a key, and that no input is signed. `shielded_pczt::the_checked_signer_accepts_a_pczt_that_shields_pq_coins` is the positive control: a PCZT that shields PQ coins into Ironwood passes the rules, and the review shows the fee that the transaction commits to. With only the variant added, each rule fails on the base with ``assertion failed: `Ok(CheckedSigner { .. })` does not match `Err(SignerError::TransactionRule(e)) if e == rule` ``. Both tests pass with the fix.

**Reproducer.** `zips45-pczt/artifacts/repro_defect_pczt2_tx3_unbalanced_fee_understated.bin` and `repro_defect_pczt2_tx3_unbalanced_fee_negative.bin`, target #32 `pczt_hostile_host_signer`.

**Commit.** bc1c78221
</details>

<details>
<summary><b>FF-COMMON-05</b> · High · A refused batch left earlier signatures in the section</summary>

**Problem.** `apply_signatures` (`signer.rs:198`, shared by `Bundle::sign` and `CheckedSigner::sign`) wrote each signature into its input as soon as it checked it. If input 1 then failed, the call returned an error with input 0 already signed.

**Fix.** It checks every signature into a list and writes the list only after all requests pass (`:211`). `PqUnsignedTransaction::apply_pq_signatures` (`builder/pq_signing.rs:305`) already used this pattern. The `Bundle::sign` doc said that accepted signatures stay; it now says that an error leaves the section unchanged.

**Test.** `a_refused_batch_leaves_every_input_unchanged` drives `Bundle::sign` and fails input 1 three ways: a flipped signature byte (`Signature(Invalid)`), a trailing byte (`Signature(Length)`), and a callback `Err` (`Signer`). Each time it asserts that input 0 is unsigned and the bundle equals its clone. `checked_signer::the_checked_signer_stores_no_signature_from_a_refused_batch` drives `CheckedSigner::sign`, whose callback returns a valid signature for input 0 and an invalid one for input 1. It asserts `Signature(Invalid)`, that the callback was asked for inputs 0 and 1, and that the section equals its clone. On the base they fail with `failure 0 left input 0 signed` and `the refused batch left input 0 signed`. Both pass with the fix.

**Reproducer.** `zips45-pczt/artifacts/repro_defect4_partial_batch_inplace_leak.bin`, target #32.

**Commit.** 12b701d2c
</details>

<details>
<summary><b>FF-COMMON-06</b> · High · Non-canonical Bonsai signatures are accepted · <b>not fixed here, blocked on a Bonsai release</b></summary>

**Problem.** `PqSigningRequest::check` (`crates/zcash_primitives/src/transaction/builder/pq_signing.rs:148`) calls `bonsai::verify` only, and so does the existing-signature path in `signing_requests`. A valid signature with a non-smallest WOTS+C counter passes. (The finding names `zpq_sha2_160`; Common now pins `zpq-blake2-160` 0.3.0.)

**Why there is no commit.** `zpq-blake2-160` 0.3.0 exports only `verify`, `params`, `SigningKey` and `KeyMode`. `is_canonical` exists only in unreleased Bonsai code: valargroup/bonsai#23 (0.4.0, BLAKE2s parents) and `7cc87e8` (the 0.3.0 line, BLAKE2b parents). A check in Common would reimplement about 400 lines of Bonsai internals (tweakable hashes, address layout, `message_digest`, FORS root, `fold_path`, WOTS+C digits), tied to the 0.3.0 construction that Bonsai main is leaving.

**Unblock.** Either publish a 0.3.x that backports `is_canonical` with BLAKE2b parents, or move Common to 0.4.x, which changes every key, signature and vector. Then add the check in `PqSigningRequest::check` and in the existing-signature branch of `signing_requests`, not in consensus verification. This belongs with the checked-signing release tracked in valargroup/bonsai#42 and #847.

**Decision for review.** Should `checked_signer` also refuse non-canonical existing signatures as `InvalidExistingSignature`? The ZIP's "Smallest counter" rule applies before release, but such signatures are consensus-valid, so this is a policy choice.

**Reproducer.** `zips45-pczt/artifacts/repro_defect5_noncanonical_l0_sig_accepted.bin`, target #32. It still fails on this head.
</details>

<details>
<summary><b>FF-COMMON-03</b> · Medium · A legacy input added after a PQ input at the same outpoint was built and signed</summary>

**Problem.** `add_transparent_p2pkh_input` (`crates/zcash_primitives/src/transaction/builder.rs:1661`) and `add_transparent_p2sh_input` (`:1676`) did not compare against the PQ inputs. `add_transparent_input` (`:1652`) returns `()` and cannot refuse at all. A PQ input followed by a legacy input at the same outpoint built and signed a transaction that no block can include.

**Fix.** `check_legacy_prevout` (`:1690`) makes both fallible adders return the new `transparent::builder::Error::DuplicatePrevout(OutPoint)`. `check_pq_prevouts` (`:1812`) runs at the start of `build_internal` and `build_for_pczt`, before any signing, and returns `Error::PqInputDuplicatePrevout`. That covers `add_transparent_input`. It returns at once when there are no PQ inputs, so the legacy-only path costs nothing.

**Test.** `pq_external_signing::a_legacy_input_must_spend_a_new_outpoint` covers P2PKH and P2SH at the outpoint of a PQ input with a signing key and of one added by public key. After the refusals the builder still builds its PCZT with its one legacy input, so a refused add leaves the builder unchanged. It covers `add_transparent_input` at build time through `mock_build`, `build_for_pq_signing` and `build_for_pczt`. Two positive controls show that the check compares whole outpoints: both adders and `build_for_pczt` accept a legacy input at another index of the PQ input's transaction, and one at the PQ input's index of another transaction. The other order (legacy, then PQ) is #828's existing `a_pq_input_must_spend_a_new_outpoint`. With only the variant added, it fails on the base with ``assertion failed: `Ok(())` does not match `Err(TransparentError::DuplicatePrevout(p)) if p == prevout` ``. With the insertion checks but no build check, it fails with `the builder built Ok(TxId("7fb4cbe0…"))`. It passes with the fix.

**Reproducer.** `zips45-pczt/artifacts/repro_defect_pczt1_tx2_builder_pczt.bin` and `repro_defect_pczt1_tx2_builder_build.bin`, target #32.

**Commit.** 87e9a370f
</details>

<details>
<summary><b>FF-COMMON-04</b> · Medium · In-memory key origins of 2^31 or more reached the signer's <code>public_key</code> callback (Common half)</summary>

**Problem.** `Input::set_key_origin` (`crates/zcash_primitives/src/transaction/pq/pczt.rs:237`) and `Output::set_key_origin` (`:323`) stored any origin. Only the parsers check the range (`pczt/parse.rs:150`). `checked_signer` forwarded the stored origin to `public_key` (`signer.rs:152`).

**Fix.** Both setters run the parsers' `check_key_origin`. On failure they return `Err(ParseError::InvalidKeyOrigin)` and keep the current origin. Parsing, the setters and merging two sections are the only ways an origin enters a section, so the checked Signer can no longer see one out of range. `KeyOrigin::new` stays infallible: the wallet's PCZT parser builds a `KeyOrigin` from the wire before `Input::parse` checks it, so a check in `new` would have to panic on hostile input.

**Test.** `checked_signer::the_updater_refuses_a_key_origin_outside_the_hardened_range` tries (2^31, 0), (0, 2^31) and (u32::MAX, u32::MAX) on an input and an output. It runs the checked Signer and records every origin passed to `public_key`, and checks that (2^31−1, 2^31−1) is accepted. It fails on the base with `left: [(4294967295, 4294967295), (4294967295, 4294967295)] right: [(0, 3), (0, 5)]` and passes with the fix.

**Reproducer.** `zips45-pczt/artifacts/repro_defect_pczt3_tx9_inmem_key_origin.bin`, target #32. The wallet half (`Pczt::from_parts`) is in the wallet-libraries batch.

**Commit.** 970b8b747
</details>

<details>
<summary><b>FF-COMMON-07</b> · Medium · <code>Ufvk</code>/<code>Uivk::try_from_items</code> accepted opaque known or metadata typecodes</summary>

**Problem.** `try_from_items` (`crates/zcash_address/src/kind/unified.rs:1299`) normalized opaque items only `if Self::IS_ADDRESS`. A UFVK with `Unknown { typecode: 0x00, 50 bytes }` encoded to a string that `Ufvk::decode` refused. A well-formed opaque known item stayed opaque, but its encoding decoded to the parsed item, which is a different value.

**Fix.** The guard is gone, so every container kind follows one rule. An opaque item with a known data typecode becomes the parsed item, or the call fails as decoding would. An item with a metadata typecode is refused. A Revision 0 viewing key keeps 0x01 opaque (`:1305`), mirroring `parse_items`, because ZIP 316 gives 0x01 no meaning in R0 viewing keys. The separate 0x04 arm folds into this one with unchanged behaviour.

**Test.** `opaque_viewing_key_items_follow_item_rules` is generic over `Ufvk` and `Uivk` and runs at Revisions 0 and 2. It refuses 50-byte opaque items at 0x00, 0x02, 0x03, 0xc0, 0xe0 and 0xfc. At Revision 2 it also refuses a 50-byte 0x01 item and a P2SH policy whose placeholders end in the other container's suffix (`/*` in a UFVK, `/**` in a UIVK). It normalizes and round-trips well-formed 0x00, 0x02 and 0x03 items, and at Revision 2 a well-formed P2SH policy. An item at 0xfd stays opaque and round-trips. A Revision 0 container whose only item is an opaque P2PKH item fails with `OnlyTransparent`, as decoding does. It fails on the base with `built a R0 container with opaque typecode 0x0, and decoding its encoding gives Err(InvalidEncoding("Invalid fvk for typecode 0: [34, 34, …]"))` and passes with the fix.

**Reproducer.** `premerge-consensus/script-pairs-r2/artifacts/repro_defect_common848_ufvk_opaque_known_typecode.bin`, target #40 Lane C1.

**Commit.** 7fb3fb790
</details>

## Public API changes

- `pq::pczt::SignerError::TransactionRule` (new variant).
- `transparent::builder::Error::DuplicatePrevout` (new variant). The enum is not `#[non_exhaustive]`, so exhaustive matches break; none exist in Common or wallet-libraries.
- `pq::pczt::Input::set_key_origin` and `Output::set_key_origin` return `Result<(), ParseError>`. wallet-libraries calls them at `zcash_client_backend/src/pq_transparent/payment.rs:401,413` and in `pczt/src/v3/tests.rs`, so it must handle the `Result` when it next bumps Common.
- `try_from_items`'s error text changed from "cannot identify a receiver" to "cannot identify a data item".

The changelog entries are in `docs/changelog/unreleased/852.md`.

## Verification

Run on the head with the CI feature list from `.github/scripts/supported_features.py`, minus `expensive-tests`.

- `cargo test --locked -p zakura-address -p zakura-primitives -p zakura-transparent`: 0 failed (address 99; primitives 227, 2 ignored; transparent 53 + 9 + 2).
- Each commit builds alone, and its finding's tests pass at that commit.
- With each fix reverted in place, its tests fail with the messages in the toggles.
- zakura-keys: `test` with its supported features (54 + 7), and CI's `--no-default-features … --lib` set (39).
- `clippy --all-targets --no-deps -- -D warnings`: clean on address, primitives, transparent and keys.
- CI's no-default-features, node-construction and address `--no-default-features` checks pass. `fmt --check` passes, and `scripts/changelog.py check` validates 4 fragments.
- CI's "Check transparent-inputs-only" fails on main `28a1c5ae5` too (unresolved `TEST_NETWORK` in `builder.rs` tests and an unused `Infallible` import). This PR does not cause it.

## Follow-ups and runs after posting

- Replay on this head: #13 `v7_tx_roundtrip` crash-774f5533 (FF-01); #32 `pczt_hostile_host_signer` with the FF-02, -03, -04 and -05 artifacts (the FF-06 artifact should still fail); #40 Lane C1 (FF-07). #32's harness needs a small compile fix for the `set_key_origin` `Result`.
- Two legacy inputs at one outpoint, with no PQ input, are still not refused by the builder. That is outside this finding.


## Related fuzz-fix PRs

One batched PR per repository, from the same campaign:

- zakura-core/common#852 (FF-COMMON-01..07; 06 blocked on a Bonsai release)
- zakura-core/wallet-libraries#489 (FF-WL-01..05, wallet half of FF-COMMON-04)
- valargroup/bonsai#57 (FF-BONSAI-04/05, FF-LEDGER-PR28-01..04)
- valargroup/keystone3-firmware#47 (FF-FW-01..03)
- valargroup/zips#52 (FF-SPEC-01, Ironwood refusal text)
