# Bonsai pre-deployment plans

## Choose an assignment

| What you are working on | Start here |
|---|---|
| Fix a known security or consensus issue | [Security-first fix queue](entry-point.md) and [full fix tracker](bug-fixes.md) |
| Investigate a security assumption or audit consensus coverage | [Expanded investigations](expansion-entry.md) |
| Batch deterministic tests by repository or run fuzzers locally | [Tests and fuzzers](tests-and-fuzzers-entry.md) |
| Write the remaining test-only PRs (Bonsai, Ledger, wallet, Keystone, lightwalletd, ZIP vectors) | [Test batches: plan, inventories and goal](test-batches/README.md) |
| Prepare candidate pins, evidence, operator guidance or release handoff | [Release tooling and other work](misc-entry.md) |

## Repository and specification plans

Date: 2026-12-05. Each plan merges the best items from three independent efforts: gemini (assumed to be the numbered tree `../01-…` to `../07-…`), codex (`../codex`) and claude (`../claude`). Every item cites its source and carries an evidence grade. `BRIEF.md` holds the rules the plan writers followed.

| Plan | Scope | Bugs | First step |
|---|---|---:|---|
| [scheme-crate.md](scheme-crate.md) | `valargroup/bonsai` crate: signer, verifier, backends, CI | 22 | CI matrix over every crate configuration |
| [signature-zip.md](signature-zip.md) | Text of valargroup/zips#25 and `docs/spec.md` | 19 | Fix the 849 figure and the equal-work sentence |
| [protocol-zip.md](protocol-zip.md) | Text of zcash/zips#1518 and its ZIP 248 amendments | 22 | ZIP 248 count and coinbase amendments |
| [common.md](common.md) | `zakura-core/common`: script, encoding, builder, PCZT, addresses | 14 | PCZT validate-before-sign |
| [node.md](node.md) | `zakura-core/zakura`: activation, state, sigops, mempool, RPC | 9 | Zero-value rollback fix, test first |
| [wallet.md](wallet.md) | `wallet-libraries` and the key-derivation ZIP | 16 | `SeedPqSigner` signs spend contexts only |
| [hardware-ecosystem.md](hardware-ecosystem.md) | Ledger, Keystone, lightwalletd, Vizor, release compatibility | 16 | Ledger recovery and cache checks in the emulator |
| [tooling-ci.md](tooling-ci.md) | Shared oracles, vectors, fuzz targets, benchmarks, traceability | 18 | Pin table and CI feature matrix |

For actionable bugs, PR boundaries, dependencies and acceptance checks, use the [bug-fix PR plan](bug-fixes.md). For all open decisions in one place, use the [pre-freeze decision sheet](decisions.md).

## Find work by category

Use the category view to follow a property from the requirement to its evidence and any fix. The catalog lists items under every applicable label. Each repository plan owns its implementation steps. [Full category index](../BY-CATEGORY.md) · [46 properties with evidence and limits](../codex/property-evidence.md)

| Category | Start here | Implementation or acceptance |
|---|---|---|
| Property | [Scheme obligations by actor](../codex/scheme-obligations.md) · [Protocol obligations by component](../codex/protocol-obligations.md) | [Scheme](scheme-crate.md#tests-to-land) · [Common](common.md#tests-to-land) |
| Test case | [Test cases and vectors](../03-property-catalog/02-test-cases-and-vectors.md) | [Cross-implementation checks](tooling-ci.md#differential-and-signer-rules) · [Block admission](node.md#tests-to-land) |
| Fuzz | [Fuzz catalog](../BY-CATEGORY.md#cat-fuzz) | [Targets and campaign scope](tooling-ci.md#fuzz-targets-each-listed-once) |
| Benchmark | [Measurements and scope](../codex/benchmarks.md) | [Benchmark suite](tooling-ci.md#benchmarks-one-suite-outside-ci) |
| Tooling | [Host replay](../codex/replay.sh) · [Clause audit](../codex/audit_clauses.py) | [CI work order](tooling-ci.md#work-order) |
| Footgun | [Key restoration and reservations](../codex/signing-budget-traces.md) | [Wallet WI-1 and WD-4](wallet.md#improvements) |
| Bugs | [Findings that affect deployment](../codex/README.md#findings-that-affect-a-deployment-vote) | [Node N-B9](node.md#bugs) · [Wallet WB-3](wallet.md#bugs) · [Keystone HE-B16](hardware-ecosystem.md#bugs) |
| Improvements | [Improvement catalog](../BY-CATEGORY.md#cat-improvements) | [Common API changes](common.md#improvements) · [Signer changes](scheme-crate.md#improvements) |
| Future ideas | [Design alternatives](../codex/research-options.md) | [Signature ZIP decisions](signature-zip.md#decisions-needed) |
| Miscellaneous | [Revision compatibility](../codex/release-compatibility.md) | [Release checklist](tooling-ci.md#merged-release-checklist) |

For a new finding, record the affected revision, the evidence grade, the owning plan item and the check that closes it. Give candidate results and release-build results separate status. Reuse the same item ID when a fix addresses several categories.

## December 6 review reconciliation

Each lane’s “Codex review follow-up” under “Tests to land” records the acceptance checks and links to their evidence. The node dependency update can proceed against the revised ZIP with the retained 245,760-byte limit per complete PQ input script. Candidate patches, fixture bytes, raw results and replay commands live with the topic reports. [Review findings by category](../codex/README.md) · [Property evidence](../codex/property-evidence.md)

## Cross-lane order

### Wave 1: no team decision needed

1. **Reproduced bugs with small fixes.** Node zero-value rollback crash (node step 1). Common: forged change label, unchecked pre-filled `script_sig`, duplicate outpoints, encode panic, viewing keys via #816 (common steps 1–5). Wallet: `SeedPqSigner` context check, signed-store retry, shielding selection (wallet steps 1, 5). Ledger: message size and counter overflow (hardware steps 2, 5).
2. **Test infrastructure that gates every later change.** CI feature matrix, from-ZIP reference, signer-rule oracle and signer gate, differential corpus (tooling steps 1–4, scheme-crate steps 1–2).
3. **Additive signer guards.** `is_canonical`, `mode()`, `sign_checked` with a fault-hook test (scheme-crate steps 3–4). This step also measures the cost of fault protection, which decision A needs.
4. **Text-only ZIP corrections.** ZIP 248 amendments, false statements, wrong numbers, security-claim wording (protocol-zip steps 1–3, signature-zip steps 1–5).

### Wave 2: decisions that change bytes on the wire or consensus (settle before any freeze)

Use the [reviewed decisions](decisions.md#reviewed-disposition) and [PR-body options](writeups/D-04-to-D-12-pr-bodies.md). The [crypto memo](writeups/D-01-crypto-memo.md), [signer release brief](writeups/D-02-signer-release.md) and [key-generation brief](writeups/D-03-key-generation.md) cover the remaining scheme review.

| # | Decision | Recommendation | Plan |
|---|---|---|---|
| A | Fault protection against the 15 s hardware target | Prepare W1 as the default release rule. Measure the protected signer before settling the device latency target or layout. | [decisions.md D-02](decisions.md#d-02--hardware-15-s-target-vs-fault-protection-wave-2-a--bf-c09-bf-s12) · signature-zip D3, hardware HE-D1 |
| B | Fixed digit sum or checksum WOTS+ | Open for cryptographic review. Compare the three constructions against the exact Bonsai parameters. | [decisions.md D-01](decisions.md#d-01--wotsc-vs-standard-fips-205-wots-wave-2-b--bf-c09) · signature-zip D1, scheme-crate D1 |
| C | Closed opcode allow-list for bodies, and the hash cost bound | Proceed with the closed opcode table and explicit bounds for large stack copies. Specify skipped instructions and benchmark the remaining work. | [decisions.md D-04](decisions.md#d-04--pq-body-script-language--hash-opcode--stack-copy-dos-wave-2-c--bf-c08) · protocol-zip D1, common D1, node N-D3 |
| D | `MaxInputScriptBytes` | Keep 245,760 bytes per complete PQ input script. Close the tightening proposal. Verify the node dependency bump separately. | [decisions.md D-05](decisions.md#d-05--maxinputscriptbytes-wave-2-d--bf-c14) · protocol-zip D3, common D2 |
| E | PQ input count cap, output-sum cap, duplicate-outpoint rule | Apply both 65,536-entry count caps, the combined transparent output-value cap and the duplicate-outpoint rule. Keep zero-value outputs valid. | [decisions.md D-06](decisions.md#d-06--count-output-sum--duplicate-outpoint-consensus-rules-wave-2-e--bf-c10) · protocol-zip D4, common D3 |
| F | Digest changes (bind the spent-outputs digest) | Implement shared S.4b only. Remove redundant P.2. Leave the commitment tag, S.7 tag and hash-type suffix unchanged. | [decisions.md D-07](decisions.md#d-07--sighash--commitment-batch-wave-2-f--bf-c12) · protocol-zip D2, common D4–D5 |
| G | One v7 group ID and the 33-byte receiver in every repo | Follow the assigned ZIP 248 group ID and the ZIP’s 33-byte format-0 receiver. Assignment and end-to-end release verification remain prerequisites. | [decisions.md D-10](decisions.md#d-10--one-v7-version_group_id--33-byte-0x04-receiver-everywhere-wave-2-g--bf-c16-bf-s11) · hardware HE-D2, HE-D3 |
| H · decided by Evan | PQ activation on every network | Use each network’s existing NU8 schedule, including devnets configured to start at NU8. | [Node work order](node.md#work-order) · [decisions.md Part 3](decisions.md#part-3-already-decided-by-evan) |
| I | Derive public seed `S` inside `KeyGen` + ADRS `type = 7` (+ 40 B `K`) | Prepare the key-generation and address-domain changes for review. Evaluate seed control, API simplification and proof alignment separately. | [decisions.md D-03](decisions.md#d-03--derive-public-seed-s-inside-keygen--adrs-type--7--single-40-b-k-wave-2-i--bf-c15) · signature-zip D2, scheme-crate D2 |
| J | ZIP 248 `bundleVariant = 0` NU7-vs-NU8 freeze coordination | Prefer variant 0, lower priority, conditional on ZIP 248 adopting the layout before first use. Obtain editor agreement. | [decisions.md D-08](decisions.md#d-08--zip-248-bundlevariant--0-nu7-vs-nu8-freeze-coordination-wave-2-j--bf-c11) · protocol-zip D5 |
| K | Height-gated `(format, scheme)` decoding | Preserve raw well-framed pairs and validate against block height and network. Common owns the shared rule and Zakura supplies context. | [decisions.md D-09](decisions.md#d-09--height-gated-format-scheme-decoding-wave-2-k--bf-c13) · node N-D2 (+ common) |
| L | UA & UIVK `0x04` wire rules (R0, unknown companions, UIVK max `N`, BIP-350) | Proceed with Revision 2 interoperability rules. Preserve must-understand metadata, dense list indices, full-prefix matching and total container bounds. | [decisions.md D-11](decisions.md#d-11--unified-address--uivk-0x04-wire-rules-wave-2-l--bf-c17) · protocol-zip D7, common D6–D8, node N-D8 |
| M | Final ZIP-32 context/number, gap `G = 10` / depth `1000`, UIVK body templates | Proceed with official derivation constants, the recovery profile, templates and optional coinbase PQ outputs. Await the number and test each contract independently. | [decisions.md D-12](decisions.md#d-12--key-derivation-constants-recovery-gap-body-templates--coinbase-pq-wave-2-m--n--bf-c18-proto-d6) · wallet WD-1/2/5, protocol-zip D8 |
| N | Coinbase PQ outputs (`MAY` vs forbid) | Proceed with official derivation constants, the recovery profile, templates and optional coinbase PQ outputs. Await the number and test each contract independently. | [decisions.md D-12](decisions.md#d-12--key-derivation-constants-recovery-gap-body-templates--coinbase-pq-wave-2-m--n--bf-c18-proto-d6) · protocol-zip D6, node N-D4 |

### Wave 3: after the decisions

Vectors pinned by hash in both ZIPs, the budget ledger, body templates and descriptor backup, recovery rules in the key-derivation ZIP, firmware double computation and device timing, the live node + indexer + wallet smoke, local fuzz campaign reports.

## Caveats

- Plan writers ran no cargo build. Grades of `reproduced` rest on an effort's run record plus a reading of the test source, except where a plan says the writer reran it.
- The node writer reran gemini's prebuilt Zakura test binaries: 20 of 23 pass, including the rollback crash.
- Wallet pins moved: upstream `wallet-libraries` main is ahead of both audited branches, so codex patches need a re-port.
- Nobody ran anything on a physical device.
