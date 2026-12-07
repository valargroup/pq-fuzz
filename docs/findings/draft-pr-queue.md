# Campaign PRs awaiting review

Checked on 2026-12-06 against GitHub’s open and draft flags. The inventory covers the 46 PRs in the [delivery inventory](../open.md), both test batches (Common #832 and Zakura #2934), the Common #848 follow-up and the ZIP #50 campaign CI repair. Of these 50 PRs, 21 remain drafts, 20 are open for review, six merged and three closed without merging. Local fuzz targets have no PRs.

Start with the four signer and wallet implementation drafts and their wallet ZIP. In parallel, resolve the consensus rules before freezing the verifier or vectors. “Decision hold” ranks the next action on the PR. The settlement finding itself remains a release blocker. See the [security findings](crypt-analysis-findings/README.md) and [PRs already open for review](../manually-covered/review-open-prs.md).

| Priority | Draft PR | Review question or next action |
|---|---|---|
| First | [Wallet #465](https://github.com/zakura-core/wallet-libraries/pull/465) | Validate inputs and change before signing a PCZT. Review the wallet caller alongside review-open Common #828. |
| First | [Wallet #463](https://github.com/zakura-core/wallet-libraries/pull/463) | Restrict the seed signer to spend requests on its own network and gate provisional Mainnet derivation. |
| First | [Wallet #469](https://github.com/zakura-core/wallet-libraries/pull/469) | Commit the charge before signing. Resolve how restores and clones preserve the key-wide limit before treating accounting as complete. |
| First | [bonsai #28](https://github.com/valargroup/bonsai/pull/28) | Review the Ledger device boundary before enabling real keys. Host verification alone cannot retract bytes the device already streamed. Require on-device evidence for the shipping path. |
| First | [ZIP #45](https://github.com/valargroup/zips/pull/45) | Review the wallet and device signing contract alongside #469 and Bonsai #28. It specifies what each implementation must test. The author requests design discussion. |
| Before freeze | [Common #830](https://github.com/zakura-core/common/pull/830) | Set the PQ script opcode and stack-copy rules. Review with ZIP #39 because both change which spends pass consensus. |
| Before freeze | [ZIP #39](https://github.com/valargroup/zips/pull/39) | Specify the opcode rules implemented by Common #830. Check the final rules against measured validation cost. |
| Before freeze | [bonsai #27](https://github.com/valargroup/bonsai/pull/27) | Reconcile the key-generation and hash-domain proposal with the current construction, Bonsai #49 and review-open ZIP #38 before selecting vectors. |
| Before freeze | [ZIP #33](https://github.com/valargroup/zips/pull/33) | Pin the deployed verifier and vectors after the construction decision. The draft still names 0.2.0. |
| Before freeze | [ZIP #32](https://github.com/valargroup/zips/pull/32) | Specify duplicate-outpoint rejection across both input lists. Common #827 already has review open. |
| Before freeze | [Common #831](https://github.com/zakura-core/common/pull/831) | Preserve unknown pairs on decode and apply the network and height rule during validation. Review the predicate before the node caller. |
| Before freeze | [Zakura #2938](https://github.com/zakura-core/zakura/pull/2938) | Apply the Common #831 predicate at the block height. ZIP #41 already has review open. |
| Before freeze | [ZIP #31](https://github.com/valargroup/zips/pull/31) | Specify the combined output value limit. Check against review-open Common #825. |
| Integration | [Common #832](https://github.com/zakura-core/common/pull/832) | Refresh the batched regression tests against the chosen fixes and current vectors. The historical 10 failures describe its original base. |
| Integration | [Zakura #2940](https://github.com/zakura-core/zakura/pull/2940) | Align node address decoding with the reviewed revision of Common #833 and ZIP #42. Check the Common dependency before merge. |
| Integration | [bonsai #61](https://github.com/valargroup/bonsai/pull/61), [bonsai #63](https://github.com/valargroup/bonsai/pull/63), [bonsai #65](https://github.com/valargroup/bonsai/pull/65) | Test-only. Review the clean-room reference before trusting its vectors. #63 needs #23 and #25 to absorb Bonsai #49 first. |
| Integration | [bonsai #55](https://github.com/valargroup/bonsai/pull/55) | Test-only Ledger tests; the failing rules are the device findings bonsai#51–#54 and the #28 message sizes. |
| Integration | [Wallet #490](https://github.com/zakura-core/wallet-libraries/pull/490) | Test-only. Decide the derivation tag conflict before the vector rows can land. |
| Integration | [Keystone #48](https://github.com/valargroup/keystone3-firmware/pull/48), [lightwalletd #4](https://github.com/zcashlabs/lightwalletd/pull/4) | Test-only. Keystone still signs with SHA-2 0.2.0; distractedm1nd closed lightwalletd #4 unmerged on 2026-12-07, with no comment; its branch `valargroup:evan/tests-indexer` stays at `26e6201`. |
| Decision hold | [Wallet #470](https://github.com/zakura-core/wallet-libraries/pull/470) | Security blocker for settlement. Keep the implementation on hold until the wallet can authenticate the payment’s block and proof of work. A linked sequence of server-supplied headers alone leaves the mined height untrusted. |
| Supporting | [ZIP #50](https://github.com/valargroup/zips/pull/50) | Restore the render CI cache guard. It can unblock ZIP checks independently of protocol review. |
| Supporting | [bonsai #26](https://github.com/valargroup/bonsai/pull/26) | Check supported features and ARM targets in CI. Verify the assembly target guard for affected hardware. |
| Supporting | [ZIP #37](https://github.com/valargroup/zips/pull/37) | Correct protocol claims and contradictions against the final rules. |
| Defer | [bonsai #29](https://github.com/valargroup/bonsai/pull/29) | Document benchmark provenance and expose the signing mode. |
| Defer | [lightwalletd #2](https://github.com/zcashlabs/lightwalletd/pull/2) | Correct the network name reported for Regtest. The v7 parser and group-ID work are separate. |

The six merged PRs are [Zakura #2927](https://github.com/zakura-core/zakura/pull/2927), [Zakura #2932](https://github.com/zakura-core/zakura/pull/2932), [Zakura #2933](https://github.com/zakura-core/zakura/pull/2933), [Zakura #2934](https://github.com/zakura-core/zakura/pull/2934), [Zakura #2939](https://github.com/zakura-core/zakura/pull/2939), [ZIP #40](https://github.com/valargroup/zips/pull/40). The three closed PRs are [ZIP #28](https://github.com/valargroup/zips/pull/28), [ZIP #29](https://github.com/valargroup/zips/pull/29), [Keystone #44](https://github.com/valargroup/keystone3-firmware/pull/44).
