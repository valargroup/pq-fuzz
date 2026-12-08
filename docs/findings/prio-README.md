# Bonsai v7 test and fix index

Start with the [ranked campaign draft PRs](draft-pr-queue.md) to choose the next review.

The [consensus-breaking tracker](consensus_breaking.md) lists every finding that changes block or transaction validity, with its merge state in Common, Zakura and the ZIPs.

Work through every failing test and fuzz finding from the December 6–7 run with the [failure and fuzz TODOs](failures-and-fuzz-todos.md). That list has one checkbox per item, with its fix PR or issue.

Use the manual coverage tracker (`../manually-covered/README.md` in the planning workspace) for findings Evan and a reviewer have discussed and filed. The test index below retains the evidence for each finding. For cloud fuzzing, Stage E `WPT-01`..`WPT-20` expansion, and remaining cross-audit release-gate TODOs, see [fuzz-and-predeployment-todos.md](fuzz-and-predeployment-todos.md). For all concrete bugs, minimized reproducers, and gaps surfaced by the 38-target local & cloud fuzzing campaign, see [README.md](README.md).

The [implementation-focused cryptanalysis](crypt-analysis/README.md) found that the
Ledger fixture's `Start` and partial-stream protocol would create an uncharged position-selection
and FORS exposure oracle if production reused it with real keys. It also records why the current
copy-share ledger does not enforce the key-wide lifetime budget across unlimited restore and clone.

## Manual review queue

Common has no original test failures left for Evan to review. Nine of ten received manual review. Evan delegated the remaining builder diagnostic to [Common #828](https://github.com/zakura-core/common/pull/828). Zakura merged fixes for all eight original failures. The [activation-boundary peer penalty](#additional-node-cases-from-review) concerns general v7 relay policy on custom upgrade schedules and sits outside the Bonsai queue.

### Release blockers filed on December 6

The [manual coverage tracker](../manually-covered/README.md) records the outcomes of the first three. Each issue tracks the remaining work.

| Order | Blocker | Issue | Work in flight |
|---|---|---|---|
| 1 | The signer must withhold every faulty or non-canonical signature, and nothing may sign through an unchecked path. Bonsai 0.3.0 has no checked signing. | [Bonsai #42](https://github.com/valargroup/bonsai/issues/42) · [Common #847](https://github.com/zakura-core/common/issues/847) · [Wallet #478](https://github.com/zakura-core/wallet-libraries/issues/478) | [#23](https://github.com/valargroup/bonsai/pull/23) and [#25](https://github.com/valargroup/bonsai/pull/25) carry the checked signer. Checked signing and checked key generation are now the only public calls, and the randomizer-search fault returns an error. They need review, a 0.5.0 release, and the wallet's move to it. The [public signer regression](https://github.com/valargroup/bonsai/blob/7c862f642181250e033e80fc0cc2369fa2f2fd69/src/sign/checked_tests.rs#L47) and [non-canonical vector check](https://github.com/valargroup/bonsai/blob/7c862f642181250e033e80fc0cc2369fa2f2fd69/src/tests.rs#L612) pass on #23 and its #25 stack. Both failed when the release guard was bypassed. [Bonsai #47](https://github.com/valargroup/bonsai/issues/47). On-device check for [Ledger #28](https://github.com/valargroup/bonsai/pull/28). |
| 2 | Every signature is counted durably, never refunded, and capped by a fixed share per copy. | [Wallet #478](https://github.com/zakura-core/wallet-libraries/issues/478) | Fixed share of 1/16 per copy on [#469](https://github.com/zakura-core/wallet-libraries/pull/469) (`cd9209b6`). "Signer correctness" rules and 73 properties in [zips#45](https://github.com/valargroup/zips/pull/45). |
| 3 | ~~Settlement checks proof of work and binds each payment to a block.~~ Removed as a gate on 2026-12-06: server trust for settlement is out of scope. | [Zips #47](https://github.com/valargroup/zips/issues/47), narrowed to restores that miss payments: a watch margin past the issue window (wallet-only, not release-blocking) | [#470](https://github.com/zakura-core/wallet-libraries/pull/470) stays open; the lightwalletd settlement-proof work is out of scope. |
| 4 | lightwalletd and Common disagree on the v7 version group ID, so no light wallet on lightwalletd sees an NU8 block. | [Common #844](https://github.com/zakura-core/common/issues/844) | [Common #823](https://github.com/zakura-core/common/pull/823) and [zcash/zips#1519](https://github.com/zcash/zips/pull/1519). |

For deployment triage across repositories, also consult the [additional ranked failures](additional-failures.md). Signer authorization and key safety take precedence over wallet encoding and builder diagnostics.

Each test link opens the function at the revision reviewed. PR status was checked on December 6, 2026. Common’s test batch remains open. Zakura merged its batch after the fixes for all eight original node failures landed. The PR reports green suites on the updated base. [Common test PR #832](https://github.com/zakura-core/common/pull/832) · [Zakura test PR #2934](https://github.com/zakura-core/zakura/pull/2934) · [Detailed review](../writeups/test-failure-review.md)

## Consensus rules before freeze

| Finding and test | What to check | Fix PR |
|---|---|---|
| [D-07 · Shared signing digest](https://github.com/zakura-core/common/blob/1db3cfaa31b441fb41b8ed4398195a99e72ab5a0/crates/zcash_primitives/tests/pq_v7_codec_and_vectors.rs#L1940) | Common checks both descriptions for every signer. Zakura verifies a legacy signature with fixed UTXOs and tests updated signed vectors at block admission. Review and merge the linked PRs. [Common digest test](https://github.com/zakura-core/common/blob/41b3c7cbc3a6dc0007469a1e6ada05a1e9db2a0a/crates/zcash_primitives/src/transaction/v7/tests/spent_pq_digest.rs#L288) · [Zakura script test](https://github.com/zakura-core/zakura/blob/51f36925d2/crates/zakura-script/src/tests.rs#L2155) | [Shared digest #829](https://github.com/zakura-core/common/pull/829) · [Node digest #2935](https://github.com/zakura-core/zakura/pull/2935) |
| [D-06 · Repeated PQ outpoint](https://github.com/zakura-core/common/blob/1db3cfaa31b441fb41b8ed4398195a99e72ab5a0/crates/zcash_primitives/tests/pq_v7_rules_fees_and_thresholds.rs#L994) | Reject repeated spends in Common. Separate the validator, builder and PCZT assertions so one failure cannot hide another. | [Validator #827](https://github.com/zakura-core/common/pull/827) · [Builder and signer #828](https://github.com/zakura-core/common/pull/828) |
| [D-06 · Cross-list duplicate](https://github.com/zakura-core/common/blob/1db3cfaa31b441fb41b8ed4398195a99e72ab5a0/crates/zcash_primitives/tests/pq_v7_rules_fees_and_thresholds.rs#L1110) | Reject a legacy input and a PQ input that spend the same coin. Zakura already checks spend conflicts. | [Validator #827](https://github.com/zakura-core/common/pull/827) |
| [D-06 · Input count](https://github.com/zakura-core/common/blob/1db3cfaa31b441fb41b8ed4398195a99e72ab5a0/crates/zcash_primitives/tests/pq_v7_rules_fees_and_thresholds.rs#L1190) | Accept 65,536 inputs per list. Exercise decoding and in-memory validation separately for both lists. | [Input caps #824](https://github.com/zakura-core/common/pull/824) |
| [D-06 · Output value](https://github.com/zakura-core/common/blob/1db3cfaa31b441fb41b8ed4398195a99e72ab5a0/crates/zcash_primitives/tests/pq_v7_rules_fees_and_thresholds.rs#L1238) | Accept exactly MAX_MONEY across both lists and reject one zatoshi above it. | [Combined value cap #825](https://github.com/zakura-core/common/pull/825) |

## Wallet, signer and address tests

| Finding and test | What to check | Fix PR |
|---|---|---|
| [common-14 · Null outpoint](https://github.com/zakura-core/common/blob/1db3cfaa31b441fb41b8ed4398195a99e72ab5a0/crates/zcash_primitives/tests/pq_v7_rules_fees_and_thresholds.rs#L1141) | Reject the null outpoint when the caller adds a PQ input. | [Builder and signer #828](https://github.com/zakura-core/common/pull/828) |
| [common-5 · Viewing keys](https://github.com/zakura-core/common/blob/1db3cfaa31b441fb41b8ed4398195a99e72ab5a0/crates/zcash_address/tests/pq_address_conformance.rs#L667) | Check which revisions and viewing-key types can carry a PQ receiver list. Include optional unknown companions. | [Incoming viewing keys #816](https://github.com/zakura-core/common/pull/816) · [Container rules #833](https://github.com/zakura-core/common/pull/833) · [Receiver lists #834](https://github.com/zakura-core/common/pull/834) |
| [common-6 · Encoder length](https://github.com/zakura-core/common/blob/1db3cfaa31b441fb41b8ed4398195a99e72ab5a0/crates/zcash_address/tests/pq_address_conformance.rs#L793) | Split the fixture. Round-trip a valid large container and test the typed receiver count separately. | [Issue #845](https://github.com/zakura-core/common/issues/845) · [Encoder bound #835](https://github.com/zakura-core/common/pull/835) · [List bound #834](https://github.com/zakura-core/common/pull/834) |
| [common-7 · Known typecode](https://github.com/zakura-core/common/blob/1db3cfaa31b441fb41b8ed4398195a99e72ab5a0/crates/zcash_address/tests/pq_address_conformance.rs#L585) | Reject malformed Orchard bytes represented as an unknown receiver. Keep a genuinely unknown receiver as a positive control. | [Issue #846](https://github.com/zakura-core/common/issues/846) · [Constructor fix #848](https://github.com/zakura-core/common/pull/848) · [Common tracker](../common.md#bugs) |
| [common-10 · Bech32m](https://github.com/zakura-core/common/blob/1db3cfaa31b441fb41b8ed4398195a99e72ab5a0/crates/zcash_address/tests/pq_address_conformance.rs#L624) | The original #832 test passes on #833 at `55838ac5e` with that branch’s address vectors. It checks Revision 2 case and padding handling. | [Issue #849](https://github.com/zakura-core/common/issues/849) · [Decoder #833](https://github.com/zakura-core/common/pull/833) |

## Node tests and merged fixes

| Finding and test | What to check | Fix PR |
|---|---|---|
| [N-B5 · Relay errors](https://github.com/zakura-core/zakura/blob/072d8cf594be85661255a3c481fb0508625d0f2c/crates/zakura-consensus/src/transaction/tests/pq.rs#L3136) | Separate consensus-invalid scripts from relay-only limits. Review the outstanding peer-penalty case below. | [Relay classification #2939](https://github.com/zakura-core/zakura/pull/2939) |
| [N-I1 · NU8 activation](https://github.com/zakura-core/zakura/blob/072d8cf594be85661255a3c481fb0508625d0f2c/crates/zakura-consensus/src/transaction/tests/pq.rs#L1758) | Use the NU8 height for the selected network. The link preserves the original test that #2934 dropped when #2933 supplied coverage. | [Activation #2933](https://github.com/zakura-core/zakura/pull/2933) |
| [N-B1 · PQ rollback](https://github.com/zakura-core/zakura/blob/072d8cf594be85661255a3c481fb0508625d0f2c/crates/zakura-state/src/service/finalized_state/tests/pq_key_index.rs#L1670) | Retain the index row when a zero-value PQ output survives rollback and can still be spent. | [State rollback #2927](https://github.com/zakura-core/zakura/pull/2927) |
| [N-B2 · Legacy rollback](https://github.com/zakura-core/zakura/blob/072d8cf594be85661255a3c481fb0508625d0f2c/crates/zakura-state/src/service/finalized_state/tests/pq_key_index.rs#L1791) | Apply the same survival check to the legacy address index. | [State rollback #2927](https://github.com/zakura-core/zakura/pull/2927) |
| [N-B3 · Early sigop count](https://github.com/zakura-core/zakura/blob/072d8cf594be85661255a3c481fb0508625d0f2c/crates/zakura-consensus/src/transaction/tests/pq.rs#L3050) | Count legacy, P2SH and PQ checks together before signature verification. The relay gate allows 4,000 checks per transaction. | [Relay gate #2939](https://github.com/zakura-core/zakura/pull/2939) |
| [N-B8 · Reported sigops](https://github.com/zakura-core/zakura/blob/072d8cf594be85661255a3c481fb0508625d0f2c/crates/zakura-consensus/src/transaction/tests/pq.rs#L1915) | Compare the block and mempool totals for the same mixed transaction. | [Verifier response #2939](https://github.com/zakura-core/zakura/pull/2939) |
| [N-B4 · Received total](https://github.com/zakura-core/zakura/blob/072d8cf594be85661255a3c481fb0508625d0f2c/crates/zakura-state/src/service/finalized_state/tests/pq_key_index.rs#L1906) | Saturate cumulative receipts consistently across block accumulation, cross-block reads and index upgrades. | [State index #2939](https://github.com/zakura-core/zakura/pull/2939) |
| [N-I5 · Test generator](https://github.com/zakura-core/zakura/blob/072d8cf594be85661255a3c481fb0508625d0f2c/crates/zakura-chain/src/transaction/v7/tests/pq.rs#L1288) | Generate both PQ and legacy coins through their valid constructors. The generator change moved into #2939. | [Original PR, closed #2941](https://github.com/zakura-core/zakura/pull/2941) · [Merged batch #2939](https://github.com/zakura-core/zakura/pull/2939) |

## Additional node cases from review

- **Honest-peer penalty at NU8.** The merged test records a ban when a peer one block ahead relays a valid v7 spend and the local custom network activates NU8 directly after a pre-NU5 tip. The outstanding acceptance criterion is that the relay incurs no penalty. [Peer-action test](https://github.com/zakura-core/zakura/blob/022cdb9bed5feb9954b86696e3de6dfa12725c70/crates/zakurad/src/components/mempool/tests/vector.rs#L4271) · [Peer policy #2939](https://github.com/zakura-core/zakura/pull/2939)
- **Input-script size.** The updated test expects a script error at 174,081 bytes. The consensus limit is 174,080 bytes per input script. This accounted for the extra CI failure during review. [Script-size boundary test](https://github.com/zakura-core/zakura/blob/c6a5dc904133118348d6c45ace6e2cbc30dce17e/crates/zakura-consensus/src/transaction/tests/pq.rs#L3079) · [Limit #822](https://github.com/zakura-core/common/pull/822) · [Dependency pin #2930](https://github.com/zakura-core/zakura/pull/2930) · [Boundary coverage #2932](https://github.com/zakura-core/zakura/pull/2932) · [Error classification #2939](https://github.com/zakura-core/zakura/pull/2939)
