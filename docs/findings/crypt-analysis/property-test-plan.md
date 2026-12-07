# Progressive forgery property tests

Each test must observe the final RPC, FFI, APDU, USB, or file sink. An internal `Err` is not enough
if any earlier byte crossed the boundary.

| ID | Property | Harness | Release condition |
|---|---|---|---|
| CA-PT-01 | An exact retry returns byte-identical cached bytes and performs no secret-dependent work. | Wallet and device operation state machine. | Same operation ID and same approved request produce one computation and one reservation. |
| CA-PT-02 | A changed request cannot reuse an operation ID. | Mutate every transaction field, context byte, input order, and public key. | The signer refuses before work or creates a new approved operation and burns a new unit. |
| CA-PT-03 | Reservation precedes every secret-dependent result. | Instrument budget commit, `Start`, selector, randomizer, FORS, WOTS, and output events. | The committed reservation event strictly precedes every later event. |
| CA-PT-04 | Every interruption burns its unit. | Interrupt after every command and every returned byte. | Restart, disconnect, panic, invalid path, cache error, and transport failure never restore the unit. |
| CA-PT-05 | Every rejected software candidate exposes zero bytes. | Inject every supported signer fault through the wallet adapter. | The external sink stays empty for each `SignError`. |
| CA-PT-06 | No production consumer reaches an unchecked signer. | Build-time API and dependency-manifest check. | Every signer resolves to the reviewed checked revision, and no unchecked symbol exists in the production graph. |
| CA-PT-07 | Single transient faults are withheld in both profiles. | Fault both computations for Regular and HighVolume. Sample every site, occurrence range, bit, and boundary message length. | Each run returns no bytes or the one honest canonical signature. |
| CA-PT-08 | Checker and output faults cannot release a candidate. | Keep the software negative controls for comparison, verification result, canonicality result, paired key checks, and final copy. Add serialization, copy-out, and transport-length faults at every production adapter. | A late independent barrier rejects the output or releases the exact honest bytes. |
| CA-PT-09 | Restore and clone cannot lower the key-wide count. | Snapshot, restore, copy, reinstall, and concurrent-device model. | The authoritative count never decreases and all copies share one limit. |
| CA-PT-10 | A partial batch failure exposes no unapproved result. | Fail each request in multi-input batches. | Already approved results follow the operation contract; all rejected and partial buffers are wiped and never sent. |
| CA-PT-11 | Position screening is charged. | Model `Start -> index -> restart` and `Start -> randomizer -> restart`. Reproduce exact-position and upper-layer suffix selection. | Every screening attempt consumes a unit before the selector leaves. |
| CA-PT-12 | Streaming cannot create an uncounted splice. | Abort after the randomizer, each FORS tree, every WOTS APDU chunk, and each path. Attempt to bridge with cached public paths and an earlier secret suffix. | The reservation precedes every cut. Without a reservation, the harness must reproduce the splice as a negative control. |
| CA-PT-13 | Rejected candidate buffers leave no readable copy. | Allocator, stack-watermark, crash-dump, and device-RAM harnesses. | No candidate, seed, keyed hash state, or below-release chain value remains in supported memory regions. |
| CA-PT-14 | The signer signs only the approved transaction. | Host mutates change, fee, inputs, outputs, context, expiry, and labels. | The signer returns zero bytes before approval for every mutation. |
| CA-PT-15 | A malicious network RPC cannot obtain partial signer output or cause an uncharged re-sign. | Make every chain-data and `SendTransaction` RPC fail, lie, disconnect, retain a transaction, or change its reply at each wallet state. Attempt exact and changed-message retries. | The RPC receives either no signing bytes or complete stored transactions. Every signer call has a prior durable charge and exact approval. An exact retry uses byte-identical stored bytes and makes no signer call. No RPC reply can change an approved digest or trigger a new signer call. |
| CA-PT-16 | The firmware completes the whole-candidate fault barrier before streaming. | Inject wrong-node, counter-skip, comparison, verifier, canonicality, key-check, and copy-out faults into the specialized device signer. Observe every APDU byte. | A rejected computation emits zero selector and signature bytes. An accepted computation emits only the exact honest canonical signature after all checks pass. |
| CA-PT-17 | Multi-target screening cannot create an uncharged splice oracle. | Retain many complete suffixes, then screen fresh targets against every retained full, upper, and top position. Include birthday schedules and off-chain transactions. | Every base and every target `Start` has a prior durable charge. After the whole-candidate barrier, a position collision exposes no partial target candidate. |
| CA-PT-18 | A Bonsai parameter revision cannot silently change or alias a wallet key. | Derive fixed origins under every supported revision. Cross-check public seeds, public keys, signatures, verifiers, recovery, budget rows, and device requests. | Each revision has a distinct derivation tag and public seed. Recovery selects the recorded revision. Cross-revision verification fails without fallback. A manifest mismatch fails the build. |
| CA-PT-19 | Cache certificates authenticate only the intended public root and never authorize signing. | Replay across leaves, operations, layers, trees, keys, setup epochs, operation IDs, and every path or tag mutation. | Same-key and same-tree replay may advance only the public path step after reservation and approval. Every wrong-root or wrong-scope replay fails before another secret-dependent output. |
| CA-PT-20 | Several transaction inputs under one public key consume one unit per signer exposure. | Spend two coins from one public key in one transaction. Repeat with equal and distinct digests, partial approval, last-unit races, device failure at each request, and direct low-level batch attempts. | Each distinct signer call has a committed charge. Production uses one-element calls. Equal deterministic bytes reveal nothing new but remain conservatively charged. No direct batch bypass exists. |
| CA-PT-21 | Repeatable and persistent faults cannot make both computations agree on a harmful candidate. | Keep the `F(0,3)` case, the 13/11 paired sets, the 135/175 and 125/165 occurrence-and-bit releases, the 14/12 persistent release sets, and the 5/3 externally accepted persistent sets as negative controls. Assert the changed WOTS slice in an unaffected layer. Extend across remaining bits and shared helpers. | The release design either emits the exact honest canonical signature or emits zero bytes. No result may expose a different WOTS transcript at the same address, even when the complete candidate fails honest verification. |
| CA-PT-22 | A pool of faulted WOTS transcripts cannot complete an honestly streamed target prefix after a public path mutation. | Run the 26-transcript Regular and 21-transcript Custody software pools. Repeat with one distinct message per pool entry at the same top address. Run all 320 occurrence-64 and all 640 endpoint H/T source schedules. Enumerate the complete 40,960-root H/T source universe from the public middle tree. Scan all 40,960 H/T target schedules at K0/A0, K0/A1, and K1/A0. Stop discovery and the target at byte 6,428. Derive coverage from the public prefix, Fill paths, public key, and semantic path schedule. Classify equal-root aliases as CA-02 controls. Exclude the target root. Replay only the exact selected sources before adding their chain values to the exposure pool. Include complete outputs that ordinary verification rejects. | Every vulnerable new-root control creates a canonical verifier-valid signature whose target top-WOTS message differs from every selected source message. The exact solver reports the true one-/two-source cardinality for each complete-root context. Equal-root cases remain separate streaming controls. Public enumeration releases zero source top-WOTS bytes. Every selected source receives a fresh charge and replay before its chain values enter the pool. The target operation uses no device fault. The fixed external signer emits zero target bytes before whole-candidate release. |
| CA-PT-23 | A later verifier-accepted counter cannot turn two faulted source transcripts into a path-unchanged target signature. | Build the complete 40,960-source index for one top-WOTS address. Scan every qualifying counter for the honest target root. Select at most two sources after deriving each counter's digits. Replay only the selected sources. Assemble the target from its honest 6,428-byte prefix and unchanged public path. | The negative control reports raw probes, qualifying counters, selected sources, ordinary verification, and canonicality separately. The fixed external signer releases zero target-prefix bytes before whole-candidate acceptance. Do not treat signer-side canonicality as a network defense because ordinary verification intentionally accepts qualifying non-minimal counters. |
| CA-PT-24 | Every stream error closes the active candidate. | Inject every invalid instruction, parameter, length, Start, TopPath, cached path, Fill result, and WOTS counter-search result after every stream piece. Issue every continuation command after the first error. | The first non-OK result makes the operation terminal. Every continuation returns zero candidate bytes until a fresh approved operation consumes a new durable charge. A transport failure follows the same rule or an authenticated retry returns one cached complete signature without signer work. |
| CA-PT-25 | One ordinary transcript plus one faulted transcript cannot complete a different public target root. | Add the honest top-WOTS vector to the complete 40,960 fault-source universe. Exclude every target's identical source root. Scan all canonical public targets, then tile later counters across all verifier-compatible roots with the exact honest-partner predicate. | Report canonical and later-counter searches separately. A found trace must replay only one faulted source and one ordinary source, mutate only public target-path bytes, and pass independent verification. A bounded or modeled search must make no forgery claim. |

## First implementation slice

Implement CA-PT-03, CA-PT-04, CA-PT-11, and CA-PT-12 in the Ledger host fixture first. The
`actual-splice` already imports the BLAKE2 Ledger state machine and verifies FORS, bottom-layer,
middle-layer, and top-WOTS splices against the checked BLAKE2 verifier. It also verifies every WOTS
APDU boundary and both cached-public-path bridges. The local Ledger host-test adapter now runs the
four layer cuts, all 15 WOTS cuts, and the exact two-source complete-root forgery through
`Instruction` decoding and `handle_apdu`. Land those passing negative controls, then prove that
precharging and whole-candidate release account for every cut.

Implement CA-PT-16 before treating precharge as a complete fix. The current specialized Ledger
signer does not use the checked software signer's release barrier.

Implement CA-PT-05 and CA-PT-06 in the wallet branch next. These tests prevent an integration from
silently returning to `zpq-blake2-160` 0.3.0 or another unchecked API.

Implement CA-PT-07 and CA-PT-08 in the checked signer after the consumer pin lands. These tests
expand the local fault contract without blocking the immediate dependency fix.

The software slice of CA-PT-08 now has five negative controls. Two checker compositions release
harmful WOTS transcripts. Paired key-check faults release changed key state. A verifier-decision
fault and a final-copy fault return network-invalid candidates. Production serialization and
transport-length boundaries remain open.

Implement CA-PT-09 only after the project chooses the budget owner. A database-only test cannot
prove a non-rewindable key-wide count.

Implement CA-PT-15 at the wallet network boundary. Keep the remote RPC harness separate from the
local signer-transport harness so the test exposes any accidental bridge between their
capabilities.

Implement CA-PT-17 with CA-PT-11 and CA-PT-12. A fixed-base test misses the birthday-scale attack
when the host retains many off-chain signatures.

Implement CA-PT-18 before replacing the wallet's 0.3.0 dependency with 0.4.0. The checked signer
fix does not authorize a dependency-only key migration.

Land the seven cache negative controls as CA-PT-19. Keep the valid same-tree replay as a positive
control because the host cache relies on it.

The software-wallet core of CA-PT-20 now passes with a real two-input, one-public-key PCZT. Complete
the property at each hardware transport and keep the low-level batch API outside the production
call graph.

Implement CA-PT-21 before making a fault claim broader than one transient fault per call. The
current `F(0, 3)` negative control and the 13-class Regular and 11-class Custody matrices pass by
releasing different verifier-valid candidates. A whole-candidate verifier does not catch this
class. The remaining matrix dimensions are occurrence, bit, persistent schedule variants, and
production output boundaries. The all-occurrence persistent schedule now releases 14 Regular and
12 Custody candidates. An honest verifier accepts five and three of them, respectively. The
software checker and final-copy controls now pass as vulnerable negative controls. The first,
middle, and last occurrence sample releases 135 of 175 Regular and 125 of 165 Custody schedules
across five bits spanning each node.

Implement CA-PT-22 with the production device transport. The unit negative controls already create
the exact canonical target signatures from the Regular and Custody pools, 6,428-byte target
prefixes, and earlier public paths. The Regular distinct-message pool now passes through the
prototype APDU command handler with 21 transcripts. Repeat it through the Ledger SDK transport,
approval UI, fixed adapter, Custody adapter, and RPC sink after every release change. Keep the
distinct-message pool so exact retry caching cannot satisfy the property by itself.

The extended CA-PT-22 Custody semantic control now enumerates all 81,760 H/T schedules. It asserts
81,760 distinct roots, 80,320 verifier-compatible targets, zero one-source targets, 14 two-source
targets, and one selected verifier-valid two-source composition with a public target-path change.
Keep this test private to the
test module.

The public-disclosure control reconstructs all 5,120 middle-leaf bytes from 128 ordinary complete
signatures at one top address. It asserts that all acquisition signatures repeat one honest
top-WOTS suffix. It also derives the three semantic roots in the frozen trace from two ordinary
signatures. Keep
the selector Starts, position-revealing prefixes, completed acquisition signatures, faulted source
replays, and target prefix as separate exposure counters. The current test models screening with a
private position oracle. Repeat the screening through the real transport before using its runtime
or approval cost in a deployment claim.

Add a transport test when a Custody adapter exists. It must release zero faulted source transcript
and zero honest target byte before the whole-candidate barrier. It must charge every Start before the
top selector or randomizer leaves the device. It must not assume that hiding a leaf-export command
hides the public tree.

The CA-PT-23 negative control now finds a covered later counter. It scans the complete 40,960-root
Regular source universe and reaches counter 8,320,977 after 8,320,978 raw probes. Two selected
source signatures pass ordinary verification. Their chain values complete an honest 6,428-byte
target prefix with zero target faults and zero path mutations. Ordinary verification accepts the
assembled signature, and `is_canonical` rejects it. Repeat this control through the production
transport after whole-candidate release lands. The exact prototype APDU handler now reproduces the
selected trace. The fixed production transport must expose zero target-prefix bytes, so the host
cannot assemble either the canonical or noncanonical variant.

Treat CA-PT-23 as a canonicality-boundary control, not a lower-cost replacement for CA-02. Because
the target root is honest, an earlier honest signature at the same top-WOTS address already
supplies the canonical suffix with zero source faults.

The first CA-PT-25 slice is complete. It finds zero honest-plus-one-fault covers across all 40,960
canonical public target roots and zero covers through counter 1,000,000 for the fixed T leaf-127
bit-36 target. The full multi-root later-counter search remains open. The model places its expected
first hit near `2^40.830` raw BLAKE2s evaluations, so use a tiled SIMD or GPU implementation rather
than a scalar fixed-root scan.

The concrete-pool coverage pass gives a rigorous exact-two, distinct-root conditional interval from
about `2^-31.634` to `2^-28.703`. The lower bound conservatively removes the target-alias box and
honest/source endpoint vectors. Under independent hash outputs, the expected first-hit work is
`2^40.718` through `2^43.649` raw evaluations. Preserve the two-million-node capped decision
diagram, brute-force small-model check, alias subtraction, and Hunter upper bound before optimizing
the hash search.

The scalar CA-PT-25 benchmark now exhausts 102,400,000 cells over 64 sorted target roots and
1,600,000 counters per root. It finds no hit among 24,699 qualifying counters. The benchmark
cross-checks the first 16 qualifying cells with a direct source scan. Keep this frozen rectangle as
a deterministic regression. Do not treat it as a completed fleet search or a no-forgery proof.

Add a separate fleet-search property before distributing work. The property must prove that shard
ranges cover each `(root_index, counter)` cell exactly once, including counter `u32::MAX`. It must
reject checkpoints whose manifest or executable hash differs. It must replay every reported hit
with one ordinary signature, one fresh faulted signature, and an honest target prefix.

Add a rectangle-accounting negative control. It must reject any claim that a partial-counter
rectangle covers the full contiguous interval between its first and last cell IDs.

Add a duplicate-root alias control. Construct one root with an incompatible first schedule and a
compatible later schedule. The target table must include the root and select the canonical
compatible schedule. Partner selection must exclude every source index for that root.

The CA-PT-25 fleet gate now supplies the global shard and checkpoint properties. Its pure tests
cover q/Q partitions, empty shards, large `u128` shard counts, boundary decoding, `u32::MAX`,
checkpoint checksum rejection, metadata rejection, and durable hit-marker validation. On-disk tests
cover atomic first-cell replacement, exact resume, and the last global cell.

Keep one coverage distinction explicit. The current boundary tests do not exercise cryptographic
hit replay because neither boundary cell is a hit. When a search finds the first hit, stop the worker
after it writes the hit checkpoint. Restart it from that checkpoint. Require the restarted process
to reconstruct and independently verify the same forged signature before accepting the hit record.

The first nontrivial on-disk shard property is frozen. It scans 102,400,058 higher-counter cells,
checkpoints every 10,000,000 cells, completes with 24,792 qualifying counters, and resumes without
new work. `check-ca-pt-25-fleet-gate.py --run-search-shard` repeats the shard and resume.

Implement CA-PT-24 at the prototype handler and the Ledger SDK transport. The current state machine
keeps an active stream after command decode, length, path, cache, and counter-search errors. A
one-shot counter-search failure also leaves the failed piece selected, so a later `Next` can
recompute and release it. Preserve these cases as vulnerable negative controls before making every
error terminal.

