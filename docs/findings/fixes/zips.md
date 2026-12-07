# ZIP batched fuzz fixes

PR: https://github.com/valargroup/zips/pull/52 (draft, base `evan/pq-wallet-zip`, head `76093bc7`). Two inline comments posted.

---

This PR fixes the wallet ZIP finding from the December 6 fuzzing campaign (`pq-fuzz-20261206-run1`). It also updates the text that a firmware fix from the same campaign made stale. It is stacked on #45. A review of the batched fix PRs then added two commits: one closes a gap in the Settlement rule, and one adds the fuzz-found cases to the property methods. Each change is one commit; open a toggle for the details.

| Finding | Severity | Commit | Bug |
|---|---|---|---|
| `FF-SPEC-01` | Low | c2d81714 | budget-12 charges a restored copy for the other copy's spends |
| `FF-FW-03` (text) | follows the firmware fix | 76093bc7 | The ZIP said the reference device refuses only payments that move Ironwood value |
| `FF-SPEC-R1` | Medium | 5d48c728 | The Settlement rule allowed settling on kept blocks of a replaced chain |
| `FF-SPEC-R2` | Low | f9eb9ba0 | Five properties' methods missed the case that a fuzz finding used to break them |

<details>
<summary><b>FF-SPEC-01</b> · Low · budget-12 contradicts "Restore from the seed" and budget-8</summary>

**Problem.** budget-12's pass condition said "the restored wallet makes at most the copy share minus $k$ signatures". "Restore from the seed" and budget-8 say the opposite. A restore without the database is a new signing copy. Its count starts at zero, and its cap is the copy share. 386885a5 changed budget-8 to match wallet-libraries#469 and missed this line.

**Fix.** The pass condition now says the restored wallet signs until its own count reaches the copy share. It also says the wallet does not charge the $k$ spends on chain to its share.

**Test.** Spec text only. Target #35 (`wallet_budget_real`) checks budget-8 and budget-12 against wallet-libraries#469. After this change, both properties expect the same thing.

**Reproducer.** Not an artifact. #35's budget-8 and budget-12 oracles disagreed on the expected count of a restored copy.

**Commit.** c2d81714
</details>

<details>
<summary><b>FF-FW-03 (text)</b> · follows valargroup/keystone3-firmware#47 · The reference device now refuses every Ironwood bundle</summary>

**Problem.** The ZIP said the reference Keystone signer refuses a payment that moves Ironwood value. Fuzz finding FF-FW-03 showed that this was not enough. A bundle with no funded spend or output can still declare a value balance. The fee counts that balance, and the device cannot check it against the bundle's actions.

**Fix.** The rationale and the open question about shielded outputs in a device review now say the reference device refuses every payment that carries an Ironwood bundle, and cite valargroup/keystone3-firmware#47.

**Test.** Spec text only. keystone3-firmware#47's `refuses_any_ironwood_bundle` tests the rule.

**Reproducer.** `zips45-edge/artifacts/device_host_byte_exposure/repro_01_ff_fw_03_keystone_hidden_ironwood.bin`, target #38.

**Commit.** 76093bc7
</details>

<details>
<summary><b>FF-SPEC-R1</b> · Medium · The Settlement rule did not require the linked blocks to reach the tip</summary>

**Problem.** "Settlement" asked for the payment's block, the next 1,000 blocks linked by parent hash, and the block at the reported tip. It did not ask that the tip extend those blocks. After a reorganization deeper than its pruning depth, a wallet keeps blocks of the replaced chain, and those blocks still name each other as parents. Wallet finding FF-WL-02 settled a payment on them once the wallet scanned only the new chain's tip. The rule as written allowed this, so settlement-1 could not fail the bug.

**Fix.** The rule now requires every block from the payment's height up to the tip, each naming the block below it as its parent, with the tip at least 1,000 blocks above the payment. The rationale says why the link reaches the tip. settlement-1's property, method and pass condition follow. A new negative control covers a wallet that links only the 1,000 blocks. This is the rule that zakura-core/wallet-libraries#489's FF-WL-02 fix implements.

**Test.** Spec text. wallet-libraries#489's `old_blocks_that_a_rewind_keeps_do_not_link_to_the_new_tip` tests the rule.

**Reproducer.** `zips45-settle/reproducers/bug1_settlement1_disconnected_tip_rewind.min`, target #34.

**Commit.** 5d48c728
</details>

<details>
<summary><b>FF-SPEC-R2</b> · Low · Property methods missed the cases that the fuzz findings used</summary>

**Problem.** Five fuzz findings broke a property through a case that the property's method did not list. A test suite could follow the method, pass, and keep the bug. The fault selector also let a mutation of bytes that the computation drops count as injected.

**Fix.** Each method adds the case:

| Property | Added case | Finding |
|---|---|---|
| key-3 | Create every signer with each seed length and send an empty request | FF-WL-04 |
| budget-8 | Delete an account and import its seed again into the same database | FF-WL-01 |
| transaction-7 | A signature valid for another input; every case on the device signer too | FF-FW-01 |
| transaction-9 | Set origins through every setter and constructor and give the request to the signer | FF-COMMON-04 |
| settlement-3 | Complete discovery at a tip it has already read | FF-WL-05 |
| Fault selector | Mutate only kept bytes; a mutation that changes nothing is not injected | FF-BONSAI-05 |

**Test.** Spec text. Each case has a regression test in the batched fix PR of its finding.

**Reproducer.** The finding's reproducer, listed in that fix PR.

**Commit.** f9eb9ba0
</details>

## Decisions for review

- **FF-SPEC-R1 is normative.** It tightens a MUST in "Settlement" to the rule that the wallet fix implements. Drop it if the rule should stay as it was, and then wallet-libraries#489's FF-WL-02 fix goes beyond the ZIP.
- **Window after a withdrawn settlement.** wallet-libraries#489's FF-WL-03 fix withdraws a settlement when a reorganization reaches the payment's 1,000-block span, and the window moves back. Receivers issued under the larger window can then lie at or beyond the window's end until discovery settles the payment again. settlement-3's pass condition says that each issued index lies below the end of the window, so it fails during that gap. Either the ZIP allows issued indices beyond a withdrawn window, or the wallet must not lower the window.

## CI

`render` fails in "Export Nix store for caching" (apt solver timeout installing a JDK) on #45 as well, so this PR does not cause it. #50 restores the cache guard.

The fuzz findings index lives in `art/inbox/pq-trans/property-testing/plans/prio/fuzz-findings/`.


## Related fuzz-fix PRs

One batched PR per repository, from the same campaign:

- zakura-core/common#852 (FF-COMMON-01..07; 06 blocked on a Bonsai release)
- zakura-core/wallet-libraries#489 (FF-WL-01..05, wallet half of FF-COMMON-04)
- valargroup/bonsai#57 (FF-BONSAI-04/05, FF-LEDGER-PR28-01..04)
- valargroup/keystone3-firmware#47 (FF-FW-01..03)
- valargroup/zips#52 (FF-SPEC-01, Ironwood refusal text)
