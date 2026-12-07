# Failures outside the two test PRs

The [primary index](README.md) covers all 18 original failed tests. Other work produced strict fuzz failures, base-revision regressions, and tests that fail only when a fix is deliberately reverted. The linked reports preserve the test names, revision and result. A failed mutation check or an expected rejection in a passing test does not add a production bug.

## Strict local fuzz runs

The [24-target run report](../../local-fuzz/REPORT.md) identifies eight distinct findings on its pinned revisions. Four Common findings (common-3, common-5, common-7 and common-10) and Zakura N-B1 already appear in the primary index. The three additional findings are ranked below.

1. **Common, common-2.** A partially created transaction can carry a prefilled input script that the signer skips and the node later rejects. Review alongside the signer validation changes. [Common finding](../common.md#bugs) · [Signer PR #828](https://github.com/zakura-core/common/pull/828)
2. **lightwalletd, v7 transaction framing.** The archived Go parser disagrees with the retained single-key spend on the v7 lock-time layout. Verify the intended shipping branch against the same transaction. [Strict Go test](../../local-fuzz/lightwalletd/v7tx_fuzz_test.go#L270)
3. **lightwalletd, PQ receiver width.** The archived Go codec expects 32 bytes where Common encodes 33. The delivery report records the fix on a newer branch. Check the release pin against the Common vectors. [Strict Go test](../../local-fuzz/lightwalletd/pqaddress_fuzz_test.go#L249) · [Delivery review](../../delivery/reports/lightwalletd-lightwalletd-review.md)

The same run reported no strict defects for Bonsai, Ledger or wallet-libraries. Separate delivery tests found issues in those paths.

## Delivery regression evidence by priority

Use the [delivery manifest](../../delivery/README.md) for PR ownership and dependencies. Within each priority, the reports give the individual checks and their dispositions.

### 1. Signing authorization, key safety and recovery

Review before enabling signing. The wallet base accepted five requests that should have failed. The wallet and Common checks cover different parts of the signing path. The wallet signing-budget report distinguishes base failures from tests that failed only after a deliberate mutation.

- [Review of lane `signer`, PR `common-signer`](../../delivery/reports/signer-common-signer-review.md)
- [Review of lane `wallet`, PR `wallet-s02`](../../delivery/reports/wallet-wallet-s02-review.md)
- [wallet / wallet-budget review (zakura-core/wallet-libraries#469)](../../delivery/reports/wallet-wallet-budget-review.md)
- [wallet / wallet-signer review](../../delivery/reports/wallet-wallet-signer-review.md)
- [Review: bonsai / bonsai-checked (valargroup/bonsai#23)](../../delivery/reports/bonsai-bonsai-checked-review.md)
- [Review: bonsai / bonsai-zeroize (#25, BF-S05)](../../delivery/reports/bonsai-bonsai-zeroize-review.md)
- [bonsai / bonsai-ledger review: Ledger 52/55-byte messages, host release rule, firmware wipes](../../delivery/reports/bonsai-bonsai-ledger-review.md)

### 2. Consensus and node behavior

Review before freezing the rules. Match each repository’s rule to its ZIP and shipping validator. The original Zakura tests already have merged fixes. Keep the honest-peer follow-up in the main queue.

- [Review: bonsai / bonsai-c15 (BF-C15, D-03)](../../delivery/reports/bonsai-bonsai-c15-review.md)
- [cons-a / common-c10 review (#824, #825, #827)](../../delivery/reports/cons-a-common-c10-review.md)
- [cons-a / common-c13 review](../../delivery/reports/cons-a-common-c13-review.md)
- [cons-a / common-c12 review](../../delivery/reports/cons-a-common-c12-review.md)
- [cons-b / common-c08 review](../../delivery/reports/cons-b-common-c08-review.md)
- [node-c04 review: zakura#2932](../../delivery/reports/node-node-c04-review.md)
- [node-c05 review: zakura#2933](../../delivery/reports/node-node-c05-review.md)
- [node-s01 review: PR #2927 (BF-S01, N-B2)](../../delivery/reports/node-node-s01-review.md)
- [node2 · node-batch review](../../delivery/reports/node2-node-batch-review.md)
- [node2 / node-c12 review: zakura-core/zakura#2935 (BF-C12, D-07)](../../delivery/reports/node2-node-c12-review.md)
- [node / node-c13 review](../../delivery/reports/node-node-c13-review.md)
- [Review of lane `zips`, batch 1 (valargroup/zips #28–#34)](../../delivery/reports/zips-batch1-review.md)
- [Review of lane zips, batch 2a (valargroup/zips #35, #36, #37)](../../delivery/reports/zips-batch2a-review.md)
- [Review of lane zips, batch 2b: valargroup/zips #39, #40, #41](../../delivery/reports/zips-batch2b-review.md)

### 3. Wallet and indexer interoperability

Review before shipping each affected integration. Two strict lightwalletd tests fail on the archived Go pin. The wallet-settlement review tracks its trust assumption separately. Vizor recorded two failing address tests on the intermediate local branch and 51 passing tests after the fix.

- [cons-b / common-c17 review: #833 and #834 (BF-C17, D-11)](../../delivery/reports/cons-b-common-c17-review.md)
- [node / node-c17 review: zakura#2940 (BF-C17 Zakura half, D-11)](../../delivery/reports/node-node-c17-review.md)
- [Review: lane `signer`, PR key `common-addr` (common#835), plus the #828 follow-up](../../delivery/reports/signer-common-addr-review.md)
- [Review: zcashlabs/lightwalletd#2 (BF-S11 lightwalletd part, Regtest name)](../../delivery/reports/lightwalletd-lightwalletd-review.md)
- [wallet · wallet-settle review (BF-S10)](../../delivery/reports/wallet-wallet-settle-review.md)
- [Review: lane keystone, PR key keystone](../../delivery/reports/keystone-keystone-review.md)
- [Review: lane vizor, PR key vizor (BF-S11, Vizor part)](../../delivery/reports/vizor-vizor-review.md)
- [Review: valargroup/zips#42 (BF-C17, D-11), UA / UIVK / UFVK `0x04` text](../../delivery/reports/zips-c17-review.md)

### 4. Build coverage and documentation

Use these reviews to check which signer backends CI exercises and which claims the measured data supports.

- [Review: bonsai / bonsai-ci (#26, BF-I13 + BF-I15)](../../delivery/reports/bonsai-bonsai-ci-review.md)
- [bonsai2 · bonsai-docs review (BF-I18, BF-I19 now-part)](../../delivery/reports/bonsai2-bonsai-docs-review.md)

The [scheme](../scheme-crate.md), [Common](../common.md), [node](../node.md), [wallet](../wallet.md) and [hardware and indexer](../hardware-ecosystem.md) inventories retain earlier audit probes and their evidence grades. The review order above ranks recorded outcomes by consequence on the affected path. It does not establish their status on a newer branch.
