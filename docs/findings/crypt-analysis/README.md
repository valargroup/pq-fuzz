# Bonsai cryptanalysis findings

This directory tracks implementation attacks that can expose enough Bonsai material to support a
forgery. It separates a malicious host from the fault, rollback, or transport failure that gives
the host a harmful exposure.

The current result is not a malicious-RPC-only break of the checked software signer. The checked
signer at `78ead4e80e138c38a45c0dac819db38a76ee9c97` keeps rejected candidates private in the
modeled single-transient-fault case. A repeatable same-site fault in both computations defeats the
comparison and releases a different canonical, verifier-valid signature.

Faulting a computation and the comparison at different sites also releases a harmful canonical
candidate. Repeated counter-search faults plus a canonicality-decision fault release a second
counter transcript. The software verifier, key-check, and final-copy controls now cover the other
release gates.

A malicious remote RPC can retain a complete signed transaction and keep it off-chain. The
reviewed wallet charges that signature before signing and retries the stored bytes. The RPC cannot
obtain Bonsai internal nodes or a second candidate unless a separate wallet, device, rollback,
fault, or memory-disclosure bug bridges that boundary.

Five high-priority findings must be resolved before deployment:

1. Current wallet and device consumers still resolve older, single-computation Bonsai releases.
2. The Ledger streaming prototype releases reusable signature prefixes without a signing-budget
   reservation. A real-key port would let the signing host splice an accepted signature from a
   partial stream and an earlier public suffix. Command and counter-search errors also leave a
   partially released candidate resumable.
3. The wallet's copy-share ledger resets or rewinds across restore and clone. It does not enforce
   the key-wide lifetime budget used by the security claim.
4. Bonsai 0.4.0 changes public keys and signatures, but the wallet origin has no Bonsai parameter
   revision. A dependency-only upgrade would break recovery and reuse the public-seed input across
   revisions.
5. The checked signer's two-computation comparison assumes at most one transient fault per call.
   Paired and persistent faults release harmful second one-time-key exposures. Five Regular and
   three Custody persistent-fault classes also pass an honest verifier. The strongest exact Ledger
   control combines two transiently faulted source signatures with one honest streamed target
   prefix. An adaptive later-counter control needs no target fault and no public-path mutation.
   Ordinary verification accepts the assembled signature, while signer-side canonicality rejects
   it. CA-02 remains cheaper for this honest root because an earlier honest suffix needs no fault.

Read these files in order:

- [attack-model.md](attack-model.md) defines what a malicious RPC can and cannot do.
- [findings.md](findings.md) records confirmed findings and exact source revisions.
- [property-test-plan.md](property-test-plan.md) defines the next executable properties.
- [investigation-plan.md](investigation-plan.md) orders the remaining cryptanalysis.
- [work-log.md](work-log.md) records commands and results.
- [batch-signing-analysis.md](batch-signing-analysis.md) checks same-key multi-input charging and
  the low-level batch boundary.
- [paired-fault-analysis.md](paired-fault-analysis.md) records the 13-class Regular and 11-class
  Custody paired-fault release matrix.
- [fault-pool-forgery.md](fault-pool-forgery.md) records the full canonical fault-plus-stream
  forgery.
- [fors-position-oracle.py](fors-position-oracle.py) reproduces CA-02 with reduced parameters.
- [actual-splice](actual-splice) verifies every CA-02 layer-boundary splice, both cached-public-path
  bridges, every WOTS APDU boundary, the original CA-08 target schedule, and public reconstruction
  of a verifier-invalid pool output with the checked BLAKE2 candidate's Ledger stream and verifier.
- [actual-splice-output.json](actual-splice-output.json) records the stable real-scheme result.
- [expanded-midpoint-output.json](expanded-midpoint-output.json) records the 320-schedule midpoint
  search, its exact four-transcript cover, and separate discovery and replay costs.
- [endpoint-sample-output.json](endpoint-sample-output.json) records the productive 20-schedule
  endpoint sample.
- [endpoint-expanded-output.json](endpoint-expanded-output.json) records the 640-schedule endpoint
  search and its exact three-transcript cover.
- [multi-target-output.json](multi-target-output.json) records the exact one- and two-source search
  across all 40,960 H/T target schedules. It separates same-root stream splices from new-root WOTS
  covers.
- [combined-source-target-output.json](combined-source-target-output.json) repeats that exact scan
  with all 640 endpoint and 320 midpoint source schedules.
- [full-source-cover-output.json](full-source-cover-output.json) enumerates the complete 40,960-root
  modeled H/T source universe, proves an exact two-source cover for a different target root, and
  verifies the resulting forgery. A later exact-handler control reclassifies the target schedule
  as an offline public-path mutation, so the attack needs two device faults.
- [context-fixed-target-output.json](context-fixed-target-output.json) tests the same predeclared
  T leaf-127 bit-36 target across the original context, another top-WOTS address, and another key.
- [context-full-target-output.json](context-full-target-output.json) scans every verifier-compatible
  H/T target in the two new contexts. Each context contains exactly one two-source target and no
  one-source target. Both selected two-source plus public-target compositions verify.
- [custody-complete-source-plan.md](custody-complete-source-plan.md) defines the 81,760-schedule
  Custody search and separates the completed software semantic-oracle result from a host-visible
  adapter attack.
- [custody-semantic-output.json](custody-semantic-output.json) records the complete Custody
  semantic universe, its 14 two-source targets, and the selected verifier-valid composition. Its
  target schedule names a public path mutation, not a required target device fault. This artifact
  does not claim that a host can obtain the faulted source transcripts or partial target stream.
- [custody-public-disclosure-output.json](custody-public-disclosure-output.json) shows that
  ordinary complete signatures reconstruct the selected Custody fault roots and the full
  256-leaf middle tree. A dedicated leaf-export command is not required. The artifact does not
  claim that a production adapter releases faulted source transcripts or a target prefix.
- [check-custody-semantic.py](check-custody-semantic.py) checks the frozen Custody result and test
  assertions. `--run-public` repeats the public-disclosure controls. `--run` repeats the
  approximately 47-minute exhaustive search.
- [two-source-public-target-output.json](two-source-public-target-output.json) records the exact
  Regular handler result with two source device faults, an honest target stream, and an offline
  public-path mutation.
- [check-two-source-public-target.py](check-two-source-public-target.py) checks and optionally
  reruns that exact APDU regression.
- [honest-root-noncanonical-output.json](honest-root-noncanonical-output.json) records the
  adaptive-counter result with two source faults, an honest target root, and zero path mutations.
- [honest-root-noncanonical-apdu-output.json](honest-root-noncanonical-apdu-output.json) records
  the same selected trace through the exact prototype APDU handler.
- [check-honest-root-counter.py](check-honest-root-counter.py) checks the frozen result and can
  repeat the exact handler with `--run-apdu` or the complete 40,960-source and counter search with
  `--run`.
- [honest-plus-one-fault-search-output.json](honest-plus-one-fault-search-output.json) records the
  zero-match canonical target grid and bounded fixed-target counter search. It makes no forgery
  claim.
- [check-honest-plus-one-fault.py](check-honest-plus-one-fault.py) checks that bounded search.
- [one-fault-feasibility-model.py](one-fault-feasibility-model.py) and
  [one-fault-feasibility-model.json](one-fault-feasibility-model.json) reproduce the fixed-sum
  proof and estimate the work for a complete multi-root search.
- [honest-fault-concrete-coverage-output.json](honest-fault-concrete-coverage-output.json) records
  rigorous lower and upper coverage bounds for the actual 40,960-source fixture pool.
- [check-honest-fault-concrete-coverage.py](check-honest-fault-concrete-coverage.py) checks those
  bounds and can repeat the capped decision-diagram run with `--run`.
- [multi-root-honest-fault-search-output.json](multi-root-honest-fault-search-output.json) records
  an exact 102,400,000-cell multi-root counter rectangle with no hit. It is a benchmark rectangle,
  not a completed or checkpointed fleet search.
- [check-multi-root-honest-fault.py](check-multi-root-honest-fault.py) checks the frozen rectangle
  and can repeat it with `--run`.
- [ca-pt-25-fleet-gate-output.json](ca-pt-25-fleet-gate-output.json) records the global cell domain,
  manifest-bound dry gate, atomic first-cell checkpoint and resume, and `u32::MAX` last-cell run.
- [check-ca-pt-25-fleet-gate.py](check-ca-pt-25-fleet-gate.py) checks the frozen fleet gate. It can
  repeat the pure self-test, full-table dry gate, and boundary checkpoint runs separately.
- [ca-pt-25-first-cell.checkpoint](ca-pt-25-first-cell.checkpoint) and
  [ca-pt-25-last-cell.checkpoint](ca-pt-25-last-cell.checkpoint) freeze the checksummed V2 boundary
  checkpoints.
- [ca-pt-25-shard-1-of-1657588.checkpoint](ca-pt-25-shard-1-of-1657588.checkpoint) freezes the
  completed 102,400,058-cell higher-counter search shard. The fleet-gate checker can repeat this
  shard and its resume with `--run-search-shard`.
- [target-oracle-output.json](target-oracle-output.json) records six direct-capture checks of the
  public H/T target-root derivation. This regression mode does not contribute signatures to the
  attack pool.
- `../../../../../../../bonsai.tests-ledger/ledger/host-test` runs the four CA-02 layer cuts,
  all 15 WOTS chunk cuts, the earlier Regular CA-08 pool, and the exact two-source complete-root
  forgery through the prototype APDU instruction decoder and command handler.
- [check-findings.py](check-findings.py) checks the reviewed revisions and source evidence.
- [check-findings-output.json](check-findings-output.json) records the stable evidence check.
- [copy-share-risk.py](copy-share-risk.py) quantifies the restore and clone budget blocker.
- [copy-share-risk-output.json](copy-share-risk-output.json) records its stable expected-model
  results.
- [multi-target-screening.py](multi-target-screening.py) compares fixed-base screening with
  birthday-scale screening against many retained off-chain signatures.
- [multi-target-screening-output.json](multi-target-screening-output.json) records the stable
  multi-target figures.

The earlier construction review remains the source for the fixed-sum, checksum, wrong-node, and
multi-exposure attacks:

- `../../../../reviews/crypto/fault-analysis.md`
- `../../../../reviews/crypto/wallet-property-test-plan.md`
- `../../../../reviews/crypto/signing-budget-contract.md`
- `../../../../reviews/crypto/exposure-curves.md`

