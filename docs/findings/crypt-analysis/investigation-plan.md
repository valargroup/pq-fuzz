# Investigation plan

## P0 — Close known exposure paths

1. Pin wallet and firmware consumers to the checked and wiping candidate.
2. Move the durable charge before the Ledger `Start` operation.
3. Add a whole-candidate release barrier to the specialized Ledger signer before its first output.
4. Bind retry to an authenticated operation ID and cached bytes.
5. Remove or isolate every real-key streaming path that lacks whole-signature checked release.
6. Choose a key-wide budget owner or narrow the security claim to an enforced copy bound.
7. Bind Bonsai 0.4.0 to a new wallet derivation version and consensus parameter identifier.
8. Close CA-07 or restrict the fault claim to one transient fault per signing call.
9. Close CA-08 by making the real-key device interface a whole-candidate release interface.

## P1 — Reproduce attacks through real adapters

1. Route a modeled wrong-node candidate through the wallet adapter and prove that the RPC sink sees
   no bytes.
2. Land the four layer-cut and fifteen WOTS-cut controls that now pass through the local BLAKE2
   Ledger APDU host adapter.
3. Run every splice after the reservation fix and prove that the budget stops it.
4. Exercise exact retry, changed-message retry, lost reply, crash, restore, clone, and concurrent
   signer schedules.
5. Port the completed software checker and final-copy fault controls to HighVolume adapters and
   every production transport boundary.
6. Run a malicious `lightwalletd` harness through every pre-sign, post-sign, and broadcast failure.
   Prove that it sees no partial signer output and cannot cause an uncharged signer call.
7. Run the CA-08 Regular control, which now passes through the prototype APDU command handler,
   through the Ledger SDK transport and approval UI. Add the Custody device adapter. Prove that
   each fixed adapter releases no target prefix.
8. Add an error-closure matrix at every stream boundary. After any command, cache, path, counter,
   or transport error, prove that every continuation returns zero candidate bytes until a fresh
   approved and charged operation starts.

## P2 — Search for new cryptanalytic edges

1. Extend CA-PT-21 from the confirmed paired and persistent matrices to the remaining bit and
   shared-helper dimensions. The first, middle, and last occurrence sample and software checker
   decisions now have negative controls.
2. Extend the model to memory disclosure of rejected candidates.
3. Extend the completed Regular context matrix beyond K0/A0, K0/A1, and K1/A0 only after the
   production boundary is fixed. Preserve the target-root exclusion and full target-grid proof.
   The 81,760-schedule Custody semantic-oracle search and ordinary-signature public-tree bridge are
   complete. Do not call the full composition a host attack until a Custody transport exposes the
   two faulted source transcripts and target prefix.
4. Move the exact 310,308-call screening property from the prototype handler into the production
   adapter. Prove a durable charge before every Start and prevent raw-APDU bypass.
5. Explain and property-test every duplicate endpoint root. Prove that deduplication preserves the
   exact minimum and never counts two schedules for one exposed WOTS transcript.
6. Measure whether the modeled one-shot site and occurrence can be targeted on the intended
   hardware. Keep cryptographic exploitability separate from physical fault feasibility.
7. Scan verifier-accepted counters for the honest target root against the complete 40,960-source
   universe. Select the source pair after the counter scan. If a covered later counter exists,
   replay only those two sources and assemble the target from an honest 6,428-byte prefix. Record
   whether ordinary verification accepts the result and whether canonicality rejects it.
8. Add one ordinary honest top-WOTS transcript to the source universe. Search for a different
   public target root and qualifying counter that one faulted source plus that honest transcript
   cover. If the composition exists, replay only the one faulted source and record the exact
   reduction in device faults.

The canonical slice of item 8 is complete and negative: 40,960 roots, 39,520
verifier-compatible targets, and zero honest-plus-one-fault covers. The fixed T leaf-127 bit-36
target also has no cover through counter 1,000,000. A complete later-counter search must interleave
all target roots. The current model estimates about `2^40.830` raw BLAKE2s evaluations to the first
hit, so the next implementation should use SIMD or GPU batching.

The concrete fixture pool now has rigorous exact-two, distinct-root conditional coverage bounds of
about `2^-31.634` through `2^-28.703`. The lower bound subtracts the largest target-alias box and
40,960 endpoint vectors from the represented MDD union. Combined with independent hash outputs,
the interval places the expected first hit between `2^40.718` and `2^43.649` raw evaluations. The
exact union count remains open because the ordered decision diagram reaches its two-million-node
cap after 20 retained minima.

The first scalar multi-root benchmark exhausts 102,400,000 cells over roots `[0, 64)` and counters
`[0, 1,600,000)`. It finds no hit. It sustains 7,089,327 cells per second after source derivation.
At that rate, the modeled first-hit interval is about 2.95 through 22.52 days on one equivalent CPU
core. The benchmark does not provide durable fleet checkpoints.

Before a full search, freeze one canonical manifest. Include the scheme revision, public key,
honest transcript, source and target tables, ordering rule, predicate version, and executable hash.
Assign each cell the identifier `(root_index << 32) | counter`. Partition the complete half-open
cell interval with `u128` arithmetic. Include counter `u32::MAX`. Commit only complete contiguous
tiles. Replay every hit from fresh honest and faulted signatures before reporting a forgery.

Do not treat a bounded two-dimensional rectangle as one contiguous cell-ID interval unless it
spans every counter for each included root. The frozen benchmark covers 64 disjoint cell-ID
intervals of 1,600,000 counters each. Its first and last cell IDs identify endpoints only.

Retain every fault-schedule alias for each distinct source root. Mark a target root compatible when
any alias can be represented by public target-path bytes. Choose a canonical compatible alias for
replay. Test an incompatible first alias followed by a compatible second alias. Test several
compatible aliases and exclusion of every source alias for the target root.

The CA-PT-25 fleet gate now implements the global mapping, q/Q partition, full alias table,
revision-bound manifest, checksummed atomic checkpoint, and durable hit marker. Its first-cell,
resume, and last-cell boundary runs pass. Keep the following items open before a fleet-wide claim:

1. Exercise cryptographic hit-marker resume after the search finds a real hit.
2. Add independent worker reconciliation that proves all shard checkpoints cover the global domain.
3. Measure checkpoint overhead, steady-state thermals, and multi-worker scaling.
4. Run the declared shards and retain every final checkpoint and hit record.

The first declared search shard is complete. Shard 1 of 1,657,588 covers cells
`[102,400,058, 204,800,116)`, sees 24,792 qualifying counters, and finds no match. Its resume path
scans zero new cells. Continue with disjoint shard IDs and preserve their V2 checkpoints.

The verifier-invalid pool question is closed for the tested Fill path. The exact handler uses the
ordinary signature prefix, public Fill paths, and public fault schedule. It requests no leaf pages.
A top-only verifier accepts the exposed WOTS even when ordinary full-signature verification
rejects the complete output.

The midpoint expansion is also complete in the standalone Ledger-stream harness. The exact solver
uses rare-chain branching, cost-aware dominance, and memoization. It proves a four-transcript
minimum within 319 non-degenerate schedules. Discovery releases no top-WOTS values. Fresh replay
of the four selected schedules supplies the actual exposure pool.

The endpoint expansion is complete for the fixed midpoint target. It tests all 640 endpoint bit
schedules and retains 638 distinct internal roots. The exact minimum is three source transcripts.
Fresh replay of those sources produces a four-fault forgery composition. Full discovery and replay
cost 644 fault attempts and 310,312 modeled Start calls.

The first full target-grid search is complete. It checks all 40,960 H/T schedules against the 638
endpoint source roots. It finds 638 equal-root aliases, including 477 verifier-compatible stream
splices. It finds no one- or two-source cover among the other 40,322 roots or among the 39,043
verifier-compatible new-root prefixes. Six direct captures validate the public H/T root oracle.
The next cryptanalytic search should expand the source occurrence set instead of repeating this
target grid.

The combined source search is also complete. Adding all 320 midpoint schedules produces 958
distinct roots. The exact target scan finds no one- or two-source cover among 40,002 new roots or
38,723 verifier-compatible new-root prefixes. This limited-pool result motivated the complete
public-root search below.

The complete public-root source search is now complete. It enumerates all 40,960 modeled H/T roots
and excludes the target's identical root. An exact solver selects H occurrence 54 bit 58 and T leaf
74 bit 24 for a T leaf-127 bit-36 target. Fresh replay verifies a new-root forgery. The
exact prototype APDU handler now reproduces the two source operations and the target prefix. The
public-target regression then removes the target device fault: an honest prefix plus an offline
public-path mutation produces the same bytes. The minimum attack uses two source faults. The next
implementation step is the production adapter.

The adaptive honest-root counter search is also complete. It finds counter 8,320,977 after
8,320,978 raw probes. Two ordinarily valid faulted source signatures cover its digit vector. One
honest target prefix then produces a verifier-valid, noncanonical signature with zero target
faults and zero path mutations. Whole-candidate release remains the primary fix because ordinary
verification intentionally accepts qualifying non-minimal counters.

This trace is dominated by the zero-fault CA-02 splice for an honest target root. Keep it as a
canonicality-boundary regression rather than a new minimum attack.

The exact prototype APDU handler reproduces the selected adaptive trace. The next adapter step is
the Ledger SDK transport and approval state machine.

The controlled Regular context matrix is also complete. The fixed T leaf-127 bit-36 target has an
exact two-source cover only at K0/A0. Full target-grid scans at K0/A1 and K1/A0 each find exactly
one different two-source target and no one-source target. Both selected compositions verify in the
original hook accounting. Their target schedules can be implemented as public path
mutations, so each attack needs two source device faults.

The Custody semantic universe is complete for one fixed key and top-WOTS address. All 81,760
schedules produce distinct roots. The scan finds 80,320 verifier-compatible targets, no one-source
target, and 14 two-source targets. The selected two-source plus one-target composition verifies.
The exhaustive test uses private semantic state.

The ordinary-signature bridge now reconstructs that state from host-visible data. The fixture
collects every adjacent middle-leaf pair after 53,491,150 Starts, 846 position-revealing prefixes,
and 128 completed acquisition signatures. A two-signature shortcut exposes the three H nodes in
the frozen trace. The next Custody step is a transport property for faulted source transcripts and
the partial target. A dedicated public-leaf export is not required.

The prototype handler screening pass is also complete. It issues 310,308 Start APDUs, records the
modeled charge before each call, and releases zero signature bytes. The prototype has no durable
budget owner, so production charging remains open.

The BLAKE2 harness and the cut analysis closed the original internal-cut questions. Every WOTS
APDU cut retains the address condition from the preceding layer boundary. Each unreleased FORS
tree adds a 10-bit leaf equality condition. Neither route beats a completed boundary.

The multi-target model also closes the original adaptive screening estimate. Median birthday
costs are 3,411 sessions for the full position, 302 for the upper position, and 27 for the top
leaf. Add CA-PT-17 so the implementation charges every base and target in those schedules.

The cache replay pass closes the original cache and reorder question for the reviewed state
machine. Valid same-tree replay crosses operation boundaries and enables the public-path bridge.
Seven wrong-scope, mutation, order, consumption, and setup-epoch controls reject. Land those
controls as CA-PT-19 and re-run them after any cache or operation-ID change.

The batch pass found no production batch bypass. The wallet charges and forwards one input at a
time, while the low-level signer can batch same-origin requests without owning a budget. The exact
two-input, one-public-key CA-PT-20 case now passes with two distinct digests and two committed
charges. Keep direct low-level calls out of the production call graph and repeat the property at
each hardware transport.

The paired-fault pass found complete accepted candidates outside the single-transient-fault
contract. The representative matrix releases 13 wrong-node classes in Regular mode and 11 in
Custody mode. Every result differs from the honest signature but remains canonical and
verifier-valid. Keep this matrix as the CA-PT-21 negative control while testing independent or
diverse release barriers. The expanded sample releases 135 of 175 Regular and 125 of 165 Custody
schedules across three occurrences and five bits.

The persistent schedule also faults the internal verifier. It releases 14 changed same-randomizer
candidates in Regular mode and 12 in Custody mode. An honest verifier accepts five and three,
respectively. Every released candidate contains a changed WOTS transcript in an unaffected layer.
Analyze the WOTS digit directions and transcript combinations, then test a verifier in a genuinely
independent fault domain.

The checker pass now proves two additional harmful compositions. A wrong-node fault plus a passed
comparison releases a canonical second WOTS transcript. Repeated counter-search faults plus a
passed canonicality decision release a verifier-valid noncanonical second transcript. The
verifier, paired key-check, and final-copy controls also return changed candidates. Keep all five
controls while moving the release property to the production adapter.

The corrected CA-08 composition closes the immediate-forgery question for a faulted transcript
pool, an honest target stream, and a partial signer. Custody software uses 21 persistent-fault
transcripts and covers
`54.434158%` of qualifying top-WOTS vectors. Regular uses 26 and covers `42.287157%`. The negative
controls reconstruct canonical signatures from 6,428-byte target prefixes. The strongest exact
APDU control now uses two transiently faulted source transcripts and one honest target prefix. The
host mutates public path bytes offline. The next task is the same construction through the actual
device adapter and approval state machine.

The distinct-message CA-08 controls close the retry-cache question. Regular collects its faulted
pool after 11,046 screened starts and forges after 494 more target probes. Custody uses 1,240,822
pool starts and 42,216 target probes. Both fit below the stated lifetime budgets. Retry caching and
precharge do not provide complete mitigations.

## P3 — Prove the final system claim

1. Bind the exact wallet, firmware, signer, and parameter revisions into one manifest.
2. Recompute lifetime bounds with the enforced budget and every charged partial exposure.
3. Include the malicious host state machine in the whole-scheme game.
4. Obtain independent review of the exact release candidate.
5. Require every P0 and P1 property to pass on release builds and devices before deployment.

