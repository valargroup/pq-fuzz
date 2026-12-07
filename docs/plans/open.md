# PRs opened for entry-point.md (as of 2026-12-06)

This delivery snapshot preserves the original priorities and status counts. Use the [current draft queue](prio/draft-pr-queue.md) for review status and order.

We opened 46 PRs in 7 repositories. Adam merged 3 of them. He also closed 1 and moved its commits into another PR. The other 42 are open drafts, and none is marked ready. The 46th is the new wallet ZIP, valargroup/zips#45, opened after the delivery. The full manifest, with review notes for each PR, is [`../delivery/README.md`](../delivery/README.md).

| Repository | Opened | Open drafts | Merged | Closed |
|---|---|---|---|---|
| zakura-core/zakura | 7 | 4 | 3 | 0 |
| zakura-core/common | 10 | 10 | 0 | 0 |
| valargroup/bonsai | 6 | 6 | 0 | 0 |
| zakura-core/wallet-libraries | 4 | 4 | 0 | 0 |
| valargroup/zips | 17 | 17 | 0 | 0 |
| zcashlabs/lightwalletd | 1 | 1 | 0 | 0 |
| valargroup/keystone3-firmware | 1 | 0 | 0 | 1 |
| **Total** | **46** | **42** | **3** | **1** |

By kind:

- 27 PRs are consensus-critical, one rule per PR.
- 11 PRs are security fixes.
- 7 PRs are other fixes.

29 PRs change code, and 16 change ZIP text.

## Review priority

How the priorities are assigned:

- **P0** fixes a way to steal funds, forge a signature, leak a key or slow down every node. It covers every open BF-S fix with a real security impact, plus the consensus fixes that close an attack (BF-C08, C09, C12, C15).
- **P1** settles a consensus or wire-permanent rule that has no live attack, or fixes a lower-severity denial of service.
- **P2** corrects text, documentation, CI or Regtest behaviour.

Review the PRs in the order listed. Where two PRs are joined by an arrow, review the first one first, because the second depends on it. Adam already merged zakura#2927, the BF-S01 node crash fix, so it needs no review.

### P0

1. **common#828 → wallet#465** (BF-S02, S07): a hostile host can swap the change output for its own address and keep the "change" label. The device then hides the output and signs away the whole coin. #828 adds a Signer that checks the change, and #465 makes the wallet use it.
2. **wallet#463** (BF-S03, S09): the seed signer signs any message under any context, including a Mainnet spend on a Regtest signer. Once NU8 gets a Mainnet height, wallets would also issue keys from the provisional derivation.
3. **wallet#469** (BF-S06): nothing enforces the signing budget. A server key passes 2^21 signatures in hours and drops to 94.3 bits of security at 2^28.
4. **bonsai#23 + zips#35** (BF-S04, C09): one computation fault yields a valid signature that reuses a one-time key. A signer that breaks the smallest-counter rule also weakens its key: with eight distinct counters, the audit forged any message in about 2 s against Bonsai 0.2.0. #23 adds checked signing, and #35 adds the release rule. #35 leaves the D-02 latency decision open.
5. **common#830 + zips#39** (BF-C08): a 2 MB block of hash-opcode spends took 805 ms to verify on one core, against 15 ms for honest spends. Such a block also churns 163–290 MB of heap.
6. **common#829 → zakura#2935, zips#40** (BF-C12): a host can show legacy and shielded signers different PQ input values and owners under the same txid.
7. **bonsai#28** (BF-S12, S05 Ledger part): the Ledger app cannot sign a real Zcash transaction today. One fault there breaks the key, and the firmware leaves key material in memory. Nobody has run the PR on a device.
8. **bonsai#25** (BF-S05): the crate leaves key-equivalent state in memory. Review it after #23, which it is stacked on.
9. **bonsai#27 + zips#38** (BF-C15, proposal): the caller supplies the public seed, so one seed can serve two keys. The fix changes every key and every test vector, so it must be decided before any key ships. It needs a cryptographer's review.
10. **wallet#470** (BF-S10): a hostile index server can still claim that a fresh payment is settled. The PR is on hold, so what needs review is the WD-8(b) decision, not the diff.

### P1

1. **common#833, #834 → zakura#2940, zips#42** (BF-C17): address and UIVK strings are permanent once they circulate. Today a UFVK that holds `0x04` gives out an Orchard-only address.
2. **common#831 → zakura#2938, zips#41** (BF-C13): new schemes need a height to activate at. The "well-framed" question is settled from D-09: the bundle variant fixes the length, as coded.
3. **common#827 + zips#32** (BF-C10): Common accepts a repeated outpoint and Zakura rejects it, so the two already disagree.
4. **common#824, #825 + zips#30, #31** (BF-C10): the input-count and output-value caps cannot bind today, but they must be in the rules before the freeze.
5. **zips#33, #34** (BF-C06): pin scheme 1 and the 0.2.0 vectors, and make verification normative.
6. **zips#28, #29** (BF-C01, C02): bring the text in line with code that is already correct. Each changes about 14 lines.
7. **zakura#2939** (BF-I01, I02, I03): a transaction with 3,995 legacy sigops plus PQ checks runs full Bonsai verification before the mempool rejects it. The PR also refuses `nu8-private` builds on public networks.
8. **bonsai#26** (BF-I13, I15): CI coverage, plus a guard against the M4 assembly's timing leak on a Cortex-M3. No shipping target has a Cortex-M3.

### P2

- **common#835** (BF-I04): encoding panics only on addresses of 2.6 MB or more.
- **zips#37** (BF-I12): corrects false claims in the protocol ZIP, including "only a Bonsai signature can spend these funds". Its conflict with Roman's #44 is fixed: #44 already corrected the relay rule, so #37 keeps the base text there (`91cc6ad6`).
- **zips#36** (BF-I11, I22): corrects verifier-work and security claims. The cryptographer reviewing #27 should read it.
- **zips#43, bonsai#29** (BF-I18, I19): timing provenance and `mode()`.
- **lightwalletd#2** (BF-S11): the tracker files BF-S11 as security-critical, but this PR only fixes the network name lightwalletd reports for Regtest.

## Merged or closed

- **zakura#2927** (BF-S01) keeps the balance rows of zero-value coins across a finalized rollback. Adam merged it.
- **zakura#2932** (BF-C04) tests the PQ input-script limit at its boundary. Adam took it over and merged it at 174,080 bytes. D-05 now records 174,080 bytes too (amended 2026-12-06).
- **zakura#2933** (BF-C05) activates PQ inputs and outputs at each network's NU8 height. Adam merged it.
- **keystone3-firmware#44** (BF-S11 Keystone, BF-I17) pins Bonsai 0.2.0 and reserves reply space only for unsigned inputs. Adam closed it and moved both commits onto Roman's #43 with authorship kept.

## Open drafts

### zakura-core/common (10)

Consensus-critical:

- **#824** (BF-C10) caps `tx_in` and `pq_in` at 65,536 entries each.
- **#825** (BF-C10) caps the combined legacy and PQ output total at `MAX_MONEY`.
- **#827** (BF-C10) rejects a repeated outpoint within or across `tx_in` and `pq_in`.
- **#829** (BF-C12) commits every v7 signature to the spent PQ coins (S.4b) and removes P.2.
- **#830** (BF-C08, BF-C03) closes the PQ body opcode table and bounds `DUP` to 520 bytes.
- **#831** (BF-C13) decodes every (format, scheme) pair and checks each pair by network and height.
- **#833** (BF-C17) applies the Revision 2 rules to the `0x04` receiver and the BIP 350 case and padding rules to Bech32m strings.
- **#834** (BF-C17) bounds the UIVK PQ receiver list and rejects duplicates. Its base is Roman's #816 branch.

Other:

- **#828** (BF-S02, S07, I07, L03) adds a checked PCZT Signer that validates every input before the first signature.
- **#835** (BF-I04) counts the Bech32m code length in characters. #820 had already fixed BF-I06.

### zakura-core/zakura (4 open)

- **#2935** (BF-C12, node side) makes Zakura compute the v7 legacy and shielded digests itself. It depends on common#829.
- **#2938** (BF-C13, node side) passes the height and network to the pair rule. It depends on common#831.
- **#2940** (BF-C17, node side) applies the Revision 2 UA rules in `address.rs`. It depends on common#833. Three of its CI jobs wait for Common 7.0.0-alpha.3 on crates.io.
- **#2939** (BF-I01, I02, I03, I20) counts PQ checks in the mempool sigop gate, saturates `received` totals and refuses private NU8 builds on public networks.

### valargroup/bonsai (6)

- **#23** (BF-S04, BF-I19) adds `sign_checked`, `from_seeds_checked`, `is_canonical` and `mode()`. It also implements the W1 release rule for BF-C09.
- **#25** (BF-S05) erases the signer's key-equivalent state on every exit. It is stacked on #23.
- **#26** (BF-I13, BF-I15) tests every shipped feature set and 32-bit ARM in CI, and refuses the M4 assembly on a Cortex-M3.
- **#27** (BF-C15, proposal) derives the public seed inside KeyGen and gives the digit hash ADRS type 7. zips#38 carries the matching text.
- **#28** (BF-S12, BF-S05 Ledger part) makes the Ledger app sign 52- and 55-byte messages, has the host verify before release, and erases firmware secrets. Nobody has run it on a device.
- **#29** (BF-I18, BF-I19) labels archived timings with their provenance and adds `SigningKey::mode`. zips#43 carries the matching text.

### zakura-core/wallet-libraries (4)

All four come from the fork `evan-forbes/wallet-libraries`, so we cannot set labels on them.

- **#463** (BF-S03, S09, S05 wallet part) signs own-network spend contexts only and refuses Mainnet while the derivation is provisional. Its CI stays red until #462 merges.
- **#465** (BF-S02 caller) routes every PQ signature through Common's checked Signer. It depends on common#828.
- **#469** (BF-S06, BF-I08) charges every PQ signature to its key's budget before the signer runs. #446 had already fixed BF-I08, so #469 adds only a regression test for it.
- **#470** (BF-S10) settles PQ receipts only on a linked chain of scanned hashes. It is on hold for WD-8(b), because the index server still supplies each payment's mined height.

### valargroup/zips (17)

zips#35 and #42 carry the `wallet-zip` label (2026-12-06). Their rules bind only wallets and signers, so they could move to a wallet ZIP.

**zips#45** (new, base `valar-bonsai-draft`, label `wallet-zip`) adds a draft wallet ZIP: normative wallet, signer and device rules plus 69 conformance properties. Each property gives a requirement, method, pass condition, negative control and tier. It restates #35 and #42 until they merge. Body: `../delivery/bodies/zips-wallet-zip.md`.

**ZIP triage (2026-12-06, late).** Evan reviewed every open ZIP PR. Ready for review: #30, #31, #32, #34, #35, #36, #37, #38, #41, #42, #43. Draft: #33 (re-pin after Bonsai 0.5.0), #39 (opcode table: Evan reads it as a Zakura cost issue; the reply argues it is a pre-activation rule, decision open), #45, #50. Closed: #28 and #29, because Roman's `93c9b386` amends ZIP 248 to count PQ inputs and outputs and the coinbase PQ outputs. #36 and #43 carry `documentation`. #38 changes key generation and every verifier's digit hash, so it has no `wallet-zip` label. Roman's base moved to `04b9a6c1`; #30, #31, #32, #37, #39 and #42 merged it. #30 and #31 now put their rules in ZIP 248. The protocol base lacks the Nix-cache guard that #50 restores on the signature base, so its render jobs can fail in "Export Nix store for caching".

**#35, #51, #47, #833 (2026-12-06, later).**
- #35: double computation is a MUST (Evan). `2cc124b1` adds why, and Roman is requested as reviewer. Still open on #35: 2^61 vs 2^62, and the cache narrowing.
- The device latency target is now zips#51 (`release-blocking`): measure a checked signer on a Nano S Plus first.
- zips#47 is narrowed to restores that miss payments (see below).
- common#833 is getting the base's stricter Producer rule: building an address rejects any receiver beside `0x04` except Orchard, while decoding still ignores unknown receivers.

The three input/output rules (#30, #31, #32) cannot split Common and Zakura today: Zakura rejects a repeated outpoint before Common's rules run, a 2 MB transaction holds at most about 46,000 inputs, and no valid chain funds an output total above `MAX_MONEY`. They stay because a second implementation follows the text. Code side: common#839, #841, #842 (fixes #827, #825, #824) and zakura#2945 (one pin bump for all three).

Protocol ZIP (base: Roman's branch for zcash/zips#1518), 11 PRs:

| PR | ID | Change |
|---|---|---|
| #28 | BF-C01 | Count PQ inputs and outputs in the input-side and output-side rules |
| #29 | BF-C02 | Count coinbase PQ outputs in the coinbase total |
| #30 | BF-C10 | Limit `tx_in_count` and `pq_in_count` to 65,536 each |
| #31 | BF-C10 | Cap legacy plus PQ output value at `MAX_MONEY` |
| #32 | BF-C10 | Forbid a repeated outpoint |
| #33 | BF-C06 | Pin scheme 1 to the Bonsai draft and its 0.2.0 vectors |
| #37 | BF-I12 | Correct false claims and contradictions |
| #39 | BF-C03, C08 | Close the PQ body opcode table |
| #40 | BF-C12 | Commit every v7 signature to the spent PQ coins (S.4b) |
| #41 | BF-C13 | Define PQ pairs by height and decode every pair |
| #42 | BF-C17 | Revision 2 rules for the PQ receiver; bound the UIVK list |

Signature ZIP (base: `valar-bonsai-draft`, valargroup/zips#25), 5 PRs:

| PR | ID | Change |
|---|---|---|
| #34 | BF-C06 | Make Bonsai verification normative, reject unknown modes, pin 0.2.0 vectors |
| #35 | BF-C09 | Add the signer release rule |
| #36 | BF-I11, I22 | Correct verifier-work, hash-input and security claims |
| #38 | BF-C15 | Derive the public seed in KeyGen (proposal, with bonsai#27) |
| #43 | BF-I18 | Label timing figures with their builds; fix the SHA2-128s/128f ratios |

### zcashlabs/lightwalletd (1)

- **#2** (BF-S11 lightwalletd) reports a Regtest node as `regtest`, detected by genesis hash. Ryan's `9b1389d` had already fixed the 33-byte receiver.

## Test-only drafts (2026-12-07)

These draft PRs carry tests only. Failing tests are spec-correct and stay; each failure has a root cause in [the failure ledger](test-batches/failures.md). Status per row is in [the test batches](test-batches/README.md#status).

- **[bonsai#61](https://github.com/valargroup/bonsai/pull/61)**: scheme tests and a clean-room BLAKE2 reference on main `ee1a5e4`. One rule fails: the trace timers panic when the clock steps backwards (bonsai#58).
- **[bonsai#65](https://github.com/valargroup/bonsai/pull/65)**: ZIP vector files and checks, stacked on #61. Two rules fail: `kat.json` has no format header (bonsai#66), and the signature ZIP cites no release tag or file hash.
- **[bonsai#63](https://github.com/valargroup/bonsai/pull/63)**: checked-release tests, stacked on #25. Two rules fail: #23's `Secret` fault hook, and the key constructors taking the secret by value (bonsai#62).
- **[bonsai#55](https://github.com/valargroup/bonsai/pull/55)**: Ledger app tests, including a nightly cross-architecture job. Eleven rules fail (bonsai#51–#54; the 52- and 55-byte fix is #28).
- **[wallet-libraries#490](https://github.com/zakura-core/wallet-libraries/pull/490)**: wallet tests, from the fork, plus stacked branches `evan/tests-on-465`, `-469` and `-470` without PRs. Issues #484–#486, #493 and #494.
- **[keystone3-firmware#48](https://github.com/valargroup/keystone3-firmware/pull/48)**: Keystone signer and QR tests, stacked on #43. Five rules fail; issues are disabled, so the PR body records them.
- **[lightwalletd#4](https://github.com/zcashlabs/lightwalletd/pull/4)**: indexer tests, from the valargroup fork, plus the stacked branch `evan/tests-indexer-network-name` on #2. Three rules fail; issues are disabled. distractedm1nd closed it unmerged on 2026-12-07 at 15:39 UTC, with no comment; the branch `valargroup:evan/tests-indexer` keeps head `26e6201`.
- **No PR:** the release-pin auditor is a local tool in `../tools/release-pins/`.

## Items with no PR

- **BF-S11 Vizor**: the fix is the local commit `d8ff9743c` only. Evan decided to keep it local.
- **BF-S08**: the wallet has no watch-only path to fix. The context for that decision is in `../delivery/notes/s08-watch-only-path.md`.
- **BF-C11**: Evan posts `../delivery/notes/c11-zip248-editors.md` to the ZIP 248 editors himself.
- **BF-C18**: blocked until the official assignment arrives (D-12).
- **BF-I14**: deferred until someone wants bonsai#13.
- **BF-C07**: no PR is needed, because no release ships Bonsai PR #12.
- **BF-C16**: Ryan's common#823 covers it.

## Bonsai moved to BLAKE2 (2026-12-06)

Bonsai main now ships `zpq-blake2-160` 0.3.0 (BLAKE2s-256 and BLAKE2b-512). Common #838 merged it at 21:14 UTC, and wallet-libraries main pins it. As a result:

- bonsai#23, #26, #27, #28 and #29 conflict with Bonsai main, because they were written against `zpq-sha2-160` 0.2.0. #25 is stacked on #23.
- The 0.3.0 `sign()` has no checked signing. Its doc says that it "is not hardened against side channels or fault injection", and the wallet calls it directly with no check before release.
- zips#33 and #34 pin the 0.2.0 vectors.
- Bonsai main then moved again, to 0.4.0 (`55798eb`, new BLAKE2s parent hash H). #23 (`27b0898`) and #25 (`a801383`) are ported to 0.4.0 and green; their 0.3.0 heads stay in history. #23 then made checked signing and key generation the only public calls (`cbb5ccd`; #25 `6747f4c`), so the release must be 0.5.0. Wallets still need that release. Common's public signing key calls the unchecked functions too: [common#847](https://github.com/zakura-core/common/issues/847) (`pq-transparent`, `release-blocking`). Issue: [bonsai#42](https://github.com/valargroup/bonsai/issues/42).
- The tree-parent hash then flip-flopped. #45 (`3b823a8`, 2026-12-07 03:14 UTC) reverted #40 to BLAKE2b parents and 0.3.0 "pending security review". #46 (`6e6450d`, 05:22 UTC) re-applied BLAKE2s parents and 0.4.0 for that review; its body keeps BLAKE2b parents for release until the review ends. Bonsai never returned to SHA-2. Zakura main still verifies with `zpq-sha2-160` 0.2.0 through Common `ae5f68ebe`, so it rejects spends signed by wallet-libraries main (BLAKE2 0.3.0); Adam's draft zakura#2943 bumps it. [Test batches plan](test-batches/README.md#the-bonsai-hash-functions-did-not-go-back-to-sha-2)
- The signature ZIP base (`valar-bonsai-draft`) moved to BLAKE2, adopted the single 40-byte K, and took an independent read (`381178f9`..`54118468`). Roman then squashed the base to one commit, `ccab55b9`, on upstream `7ce1d65b`; only an Abstract paragraph changed. zips#34 (`3d315925`), #35 (`99e26991`), #36 (`29cedaf8`), #38 (`a86aa9e9`), #43 (`0d08c90d`) and #45 (`93a9d924`) are merged up to it and mergeable. The squash dropped the base's Nix-cache cleanup guard in `.github/workflows/render.yml` (`d7112ed7`), so render CI fails on #35, #36, #38, #43 and #45 in "Export Nix store for caching" (`apt-get` solver timeout). The ZIPs themselves compile. The fix belongs on the base branch. Open for Evan: #35 computing twice as a MUST against the base's "can add", the latency target for a signer that computes twice (about 19 s setup, 24 s signing), 2^61 against 2^62, and the narrower cache rule; #38 versioning against #46 and MUST or SHOULD for erasing K; #43's denominator.

## Merge order

1. Merge Common first. zakura#2935, #2938 and #2940 and wallet#465 depend on common#829, #831, #833 and #828.
2. Publish Common 7.0.0-alpha.3. Zakura and the wallet then need a Common pin bump; crates.io has only alpha.2.
3. Merge bonsai#23 before bonsai#25.

## Next ZIP batch: freeze blockers

These eight protocol ZIP PRs can merge now. Each one's decision is recorded, and each pairs with a Common PR that must merge with it.

| Order | ZIP PR | Code PR | State |
|---|---|---|---|
| 1 | #28, #29 | none (code already correct) | text only |
| 2 | #30, #31, #32 | common#824, #825, #827 | V12 found nothing on the three Common PRs |
| 3 | #40 | common#829 → zakura#2935 | V12 found nothing on #829 |
| 4 | #39 | common#830 | no review yet |
| 5 | #41 | common#831 → zakura#2938 | no review yet; #2938's one CI failure is a `zakura-quic` load test it does not touch |

Merged onto the base at `c9e575a3` in this order, the batch has three text conflicts, and each one keeps both sides: #29 and #39 both delete an "Open questions" entry; #30 and #41 both add a rule 7 (the second becomes rule 8); #32 and #41 rewrite rules 3 and 2. #37 conflicts only with #39, which deletes the question #37 rewrites.

## Decisions settled by inference (2026-12-06)

Each of these follows from a recorded decision.

- common#830 / zips#39: skipped pushes need minimal encoding too. D-04's closed table makes every byte-level rule hold in every branch. A bad push in a recovery branch then fails on the first spend instead of when the recovery is needed.
- common#831 / zips#41 / zakura#2938: "well-framed" is option (a): the bundle variant fixes the 42-byte length. D-09's write-up says "preserve an otherwise well-framed pair" and names "Format 1" as an upgrade that needs a height. Only (a) gives a new format that height.
- common#831 / zips#41: keep one spent-coin rule (rule 7). A later ZIP that retires a pair can amend rule 7 at the same time.
- zakura#2938: an undefined pair scores 0 for the peer. D-16 reserves bans for invalidity that does not depend on the height.
- D-05: 174,080 bytes, the value Roman and Adam merged. It leaves 7,757 bytes above twenty signatures and the largest body.

## Later decisions that can also be inferred

These sit outside the next batch. Each follows from a recorded decision and applies when its PR moves.

- zips#38: erasing K is a MUST once the signer no longer needs K. The wallet ZIP (#45) already makes erasing every key-generation input a MUST, and its own SHOULD for K contradicts that.
- zakura#2939 (F2): fix the root cause, the branch-ID check that is skipped below NU5, so an honest relayer is never banned (N-D7, D-16).
- common#835: accept every string ZIP 316 allows, following the spec.
- zips#42: UIVK derivation selects entry j whatever its scheme, as D-11's "dense list indices" says.
- zips#45: the smallest-counter check follows D-02's W1 rule, and the durable count follows wallet#469. The device shows the net value going to shielded pools, which common#828 also asks. #35 and #42 keep their text, and #45 cites them.

## Decisions waiting on Evan

The "Questions for Evan" section of the manifest has the details.

- WD-8(b), [zips#47](https://github.com/valargroup/zips/issues/47). Narrowed late 2026-12-06: the proof-of-work header check and payment binding are out of scope, and no longer a ship gate. Every light wallet trusts its server for settlement. #47 now covers only payments that a restore misses after a server fakes settlement. The fix is a watch margin past the issue window, plus a deeper rescan (wallet-only, not release-blocking). Body: `../delivery/issues/zips-restore-misses-pq-payments.md`; the old body is in `zips-settlement-trust-before-narrowing.md`. wallet-libraries#470 stays open, because the wallet ZIP's settlement rule requires it.
- WD-4 decided 2026-12-06: a fixed share of the budget per copy, implemented on wallet#469 and tracked in [wallet-libraries#478](https://github.com/zakura-core/wallet-libraries/issues/478). Re-derived the same day in [budget-first-principles.md](budget-first-principles.md): 2^17 holds as a bound on malfunctioning copies, the user-facing 16-copy limit is gone, and wallets need no rollback detection. Open: the shared counter for online signers that need more than a share.
- lightwalletd: handed off as a package in `lightwalletd/` (12 items). The `pqReceiverHistorySupport` gap is closed: wallet-libraries#471 and #473 (merged 2026-12-06) read PQ history with `GetTaddressTransactions`. The main lightwalletd blocker is now the v7 version group ID: lightwalletd uses `0x8787A320`, and Common uses `0xFFFF_FFF7`.
- Posting approvals: the encode-panic issue for upstream librustzcash (common#835), and the legacy reply-space question on Keystone #43 for Roman.
