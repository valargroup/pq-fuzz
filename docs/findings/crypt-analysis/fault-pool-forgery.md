# Fault-pool WOTS forgery

Tracker: https://github.com/valargroup/bonsai/issues/56

## Scope

This finding applies only to the new Bonsai implementation and Ledger prototype before deployment.
No deployed key, signature, wallet, user asset, or fund is affected.

## Result

The corrected negative control constructs a complete canonical signature for a new message from
three capabilities:

1. several same-position signatures, each under one transient fault;
2. one transient fault during the target operation; and
3. a signing stream that releases the target's prefix before it releases the top WOTS.

The independent verifier accepts the assembled 7,812-byte signature. The canonicality checker
also accepts it. The construction never uses the target operation's top-WOTS bytes. The target's
reconstructed top-WOTS message differs from the honest top-WOTS message and every pool message.

This is a system-level forgery across a faulted signer and a partial-release interface. A normal
signature API does not give an attacker all three capabilities.

## Build the chain-value pool

The tests cover Regular and Custody keys. The wallet calls Custody the HighVolume profile.

The Custody test collects 21 transcripts at one position:

- one honest signature; and
- 20 persistent-fault outputs from four middle-layer fault classes and five bit selectors.

The fault classes are `F(1,0)`, `F(1,5)`, `H(1,2)`, and `T(1,1)`. The bit selectors are 0, 40,
80, 120, and 159.

Each fault changes the middle root that the top WOTS signs. The fault does not affect the top-WOTS
chain computation. Every transcript therefore exposes standard chain values from the same
top-WOTS key for a different 53-digit vector.

For each chain, the attacker keeps the value with the smallest revealed digit. The 21 transcripts
reduce the sum of these 53 minimum digits to 9. Among digit vectors with the required sum 232,
`54.434158%` lie at or above every minimum. The exact conditional probability is
`2^-0.877415846` under the random-oracle digit model.

The Regular test adds `Derived(1)` to the four fault classes. Its one honest and 25 faulted
transcripts reduce the minimum digit sum to 13. They cover `42.287157%`, or `2^-1.241708509`, of
qualifying digit vectors.

## Complete a new streamed prefix

The Custody test screens new messages for the same 16-bit top-WOTS position. It finds a match after
70,385 message probes. A transient `T(1,1)` bit-1 fault at occurrence 128 of 256 makes the target
expose a new prefix. The target's smallest qualifying WOTS counter takes 1,195 counter probes. An
exact minimizer selects seven pool transcripts.

The Regular test screens its 9-bit live top position. It finds a covered match after 258 message
probes. A transient `H(1,2)` bit-1 fault at occurrence 64 of 128 changes the target prefix. Its
smallest qualifying counter takes 525 counter probes. An exact minimizer selects five pool
transcripts.

The target operation supplies only bytes 0 through 6,427. This prefix contains the randomizer,
FORS proofs, bottom WOTS and path, and middle WOTS and path. The attacker reconstructs the middle
root from those public bytes.

For each top-WOTS chain, the attacker hashes the stored minimum value forward to the target digit.
The attacker appends the top authentication path from the earlier signature. The path is identical
because the target uses the same top position.

The assembled signature equals the faulted full-signature oracle byte for byte. The oracle exists
only to validate the test. The construction reads the faulted target prefix, its public top-WOTS
message, and the earlier public path. It does not read the target top-WOTS values.

## Prototype APDU handler result

The Ledger host-test adapter copies the prototype firmware modules and runs commands through its
`Instruction` decoder and `handle_apdu`. The first all-valid CA-08 discovery pool attempts ten
distinct-message transient faults and retains nine verifier-valid faulted transcripts plus one
honest transcript. Host-only build instrumentation changes F, H, and T outputs in the copy. It
does not change the device source.

The APDU discovery pool has minimum top-WOTS digit sum 45. It takes 3,254 position probes. It finds
a target position after 28 more probes. The 21st target-fault probe, a transient `H(1,2)` fault at
occurrence 64 of 128 and bit 20, exposes a new top-WOTS message. An exact minimizer selects five
transcripts: the honest base, `H(1,2)` occurrence 64 at bits 0 and 40, and `T(1,1)` occurrence 64
at bits 80 and 159. The control reads the target through byte 6,428, constructs the missing top
WOTS, appends an earlier public path, and obtains the exact faulted target signature. The
independent verifier accepts it. All three WOTS counters are the smallest qualifying counters.

An earlier version of this control used an honest target. Exact subset minimization showed that
the honest base transcript alone supplied that target's top WOTS. That construction added no
forgery power beyond CA-02. The strongest corrected control needs one honest transcript, four
transiently faulted pool transcripts, and one transiently faulted target prefix.

### Verifier-invalid pool output

The 6,428-byte prefix and Fill paths let the host reconstruct the middle root without `0x2b` leaf
pages. A returned sibling already contains an H fault outside the selected branch. For an H fault
on the branch, the host injects the declared bit at the public height and index. The prefix or path
already contains a T fault. The resulting root equals the message that the signer used for the top
WOTS.

The current negative control applies this public replay to all ten faulted pool operations. A
top-only verifier accepts each top WOTS against the public root. The ordinary full-signature
verifier rejects one `H(1,2)` bit-159 output because its serialized lower prefix reconstructs a
different middle root. That rejection does not erase the top-WOTS chain values that the device
already returned.

Including this output lowers the aggregate minimum digit sum from 45 to 37. The first covered
target moves from bit 20 to bit 2. Its exact five-transcript cover contains only faulted pool
outputs and includes the verifier-invalid output. The schedule needs five pool faults and one
target fault. The earlier all-valid schedule needs four pool faults and one target fault, so it
remains the lower-fault construction.

Negative controls mutate the returned path. When the H fault lies on the selected branch, they
also omit the H replay, change its occurrence, or change its bit. Each applicable change fails to
reproduce the internal top-WOTS message. The exact handler test requests no leaf pages and reads
no private firmware state.

### Expanded midpoint search

The expanded search fixes the bit-20 H target and enumerates all 320 midpoint H/T bit schedules.
Each schedule uses a distinct external message at the same top address. Discovery stops at byte
6,428, releases no source top-WOTS values, and reads no leaf pages. The host reconstructs the
middle root from the ordinary prefix and Fill paths, then searches the canonical counter locally.

One H bit-20 schedule reproduces the target's exact internal WOTS message. The search excludes it
as the existing suffix-splice case. An exact solver proves a minimum of four transcripts among the
remaining 319 messages. It selects H bits 0, 8, and 52 and T bit 97. The harness replays only those
four schedules to release their chain values. The resulting pool completes the fixed target and
produces its exact verifier-valid signature.

The minimum applies only to this enumerated occurrence-64 pool and fixed target. The composition
needs four source faults and one target fault. Finding it needs 320 discovery fault attempts plus
four replay faults and the target fault. Position screening accounts for 146,220 computations,
but the standalone harness does not issue those computations through the APDU handler.

### Expanded endpoint search

The endpoint search enumerates every output bit for H and T occurrences 0 and 127. All 640
schedules change the internal top-WOTS message. Two pairs map to duplicate internal roots, leaving
638 distinct candidates.

The exact minimum for the fixed midpoint target is three source transcripts: H occurrence 0 bit
46, H occurrence 127 bit 83, and T occurrence 127 bit 141. One selected full source signature is
invalid under ordinary verification. Its top WOTS remains valid for the publicly reconstructed
internal root. Replaying the three sources and releasing the target prefix creates the exact
verifier-valid target signature.

The four-fault composition is the exact minimum for this endpoint pool and fixed target. The search
itself costs 640 discovery
faults, three replay faults, and one target fault. It screens 310,308 positions and models 310,312
Start calls. These counts include discovery and replay instead of reporting only the final
composition.

### Full target-grid search

The target-grid harness derives all 40,960 H/T occurrence-and-bit roots from one public middle
tree. The base operation uses a different message in the same tree and stops before the top WOTS.
A separate oracle mode matches six direct signer captures across both fault kinds and occurrences
0, 64, and 127.

The scan separates equal-root stream splices from WOTS chain covers. It finds 638 equal-root
aliases. Of those aliases, 477 have a verifier-compatible returned prefix. A two-fault control
combines one source suffix with one target prefix and verifies. This result exercises CA-02 because
both operations use the same internal root.

The other 40,322 target roots differ from every source root. The exact bitset solver finds no
one-source or two-source cover. The same negative result holds for all 39,043 verifier-compatible
prefixes in that set. The result does not prove that two sources never suffice outside this fixed
key, address, source pool, target grid, or fault model. It does show that expanding the tested
target grid does not lower the minimum within the tested 638-root pool below three source
transcripts.

Combining the 640 endpoint schedules with all 320 occurrence-64 midpoint schedules gives 958
distinct source roots after two duplicates. The same 40,960-target scan finds 958 equal-root
aliases. It finds no one- or two-source cover among the other 40,002 roots or among their 38,723
verifier-compatible prefixes.

### Complete public-root source universe

The current Ledger interface exposes enough public middle-tree data to enumerate every modeled H
and T fault root without releasing a source top WOTS. The complete set contains 40,960 distinct
roots. The host searches canonical counters locally.

After excluding the target's identical root, an exact solver proves that two source transcripts
cover a T leaf-127 bit-36 target. The selected sources are H occurrence 54 bit 58 and T leaf 74 bit
24. Fresh signer replays expose those two top-WOTS transcripts. An honest streamed target prefix
plus an offline public-path mutation then produces a verifier-valid signature.

The original experiment uses three fault hooks: two source replays and one target prefix. Root
enumeration uses no exploratory signer faults. The fixture needs 3,282 position computations and
168,989,329 public counter probes. Both selected complete source signatures pass ordinary
verification.

The exact prototype APDU regression replays those same operations through `Instruction` decoding
and `handle_apdu`. It observes 128 matching H outputs for the first source and 128 matching T
outputs for both the second source and target. It releases two complete source signatures and only
the target's 6,428-byte prefix. It derives the target's smallest qualifying counter from public
inputs in 225 probes, advances the two source pools to the target digits, appends the public top
path, and verifies the forged signature. Each source alone misses at least one required chain.
The target root differs from both source roots.

The exact-handler public-target regression removes the target device fault. It obtains an honest
6,428-byte target prefix and 2,560 public middle-leaf bytes. The host flips the declared T-leaf bit
in its public copy, rebuilds the middle authentication path, and replaces only those public path
bytes. The resulting prefix equals the faulted target prefix byte-for-byte. The final forged
signature also remains byte-identical and verifies.

The minimum demonstrated attack therefore uses two device faults across three signing operations:
two complete faulted source signatures and one honest partial target stream. The host performs one
offline public-path mutation. The target device needs no fault.

An adaptive counter search removes the offline path mutation. It indexes the same 40,960 source
roots, keeps the target root and path honest, and selects the source pair after deriving each
qualifying counter's digit vector. Counter 8,320,977 is the first two-source hit after 8,320,978
raw probes and 1,952 qualifying counters. The honest signer uses counter 3,559.

The selected T sources are leaf 5 bit 25 and leaf 55 bit 134. Both complete faulted source
signatures pass ordinary verification. Their chain values complete the honest 6,428-byte target
prefix. Ordinary verification accepts the assembled signature, while `is_canonical` rejects its
later counter. The attack still needs two source faults, but it needs zero target faults and zero
path mutations.

The exact prototype APDU handler reproduces the frozen trace. It releases both complete source
signatures and only the honest target prefix. The host preserves the target path byte-for-byte,
assembles counter 8,320,977, and passes ordinary verification. This closes the copied-stream versus
command-handler gap. The Ledger SDK transport and approval UI remain untested.

CA-02 dominates this honest-root trace as an attack. An earlier honest signature at the same
top-WOTS address carries the byte-identical canonical suffix, so the host can complete the partial
target without either source fault. The adaptive trace remains a useful negative control for the
claim that signer-side canonicality can repair streaming.

### Context sensitivity

The exact T leaf-127 bit-36 target does not retain its two-source cover after changing the top-WOTS
address or fixture key. Full 40,960-root searches at K0/A1 and K1/A0 find no one- or two-source
cover for that predeclared target.

Full target-grid scans give a different result. Each new context has 39,520 verifier-compatible
targets. Each contains exactly one two-source target and no one-source target. K0/A1 selects H
occurrence 110 bit 80. K1/A0 selects T leaf 7 bit 23. Fresh signer replays and one public target-
path mutation verify both forgeries.

The correct conclusion is context-sensitive target selection, not failure of the broader attack.
The complete source universe supplies a two-source cover in all three sampled contexts, but the
target and source fault labels change.

### Custody semantic-oracle result

The Custody semantic harness expands the complete middle-tree universe to 81,760 schedules. It
enumerates 255 H nodes and 256 T leaves across all 160 output bits. The fixed fixture produces
81,760 distinct roots and 80,320 verifier-compatible targets.

The exact solver finds no one-source target and 14 two-source targets. It selects H height 1,
node 83, bit 102 as the target. H height 5, node 6, bit 5 and H height 7, node 0, bit 92 provide the
two source transcripts. The assembled signature verifies after two source faults and a semantic
target path change. The host can perform that target change on public bytes.

The exhaustive harness uses a private test oracle to read all 256 middle leaves and obtain both
selected top-WOTS transcripts. Separate controls show that the public tree does not require this
oracle. Each ordinary complete signature reveals the reconstructed selected leaf and its sibling
leaf. The fixed fixture models all 128 adjacent-leaf pair classes after 53,491,150 Starts. It uses
the private fixture oracle for position screening and rebuilds the private tree exactly from 128
ordinary signatures. All acquisition signatures have an identical honest
top-WOTS suffix.

Two ordinary signatures are enough for the frozen trace. Middle leaves 165 and 229 disclose its
three selected H nodes. Public path derivation reproduces all three private fault roots and the
same two-source digit cover.

This result proves that a signing host can obtain the required public tree without a dedicated
leaf export. It does not prove that a Custody adapter releases either faulted source top-WOTS
transcript or an honest partial target stream.

The Regular control covers command decoding, status words, response data, cache commands, and stream state
in the host SDK stub. It does not demonstrate physical Ledger fault injection, execute the device
BLAKE2 assembly, exercise the Ledger SDK USB loop or approval UI, or provide a Custody device
adapter.

## Security meaning

One transient fault does not give this result. The strongest exact APDU control combines two
transiently faulted source operations at one WOTS address. The target operation is honest but
partial. WOTS permits forward hashing from every revealed chain value. Once the pool
reaches far enough back in all 53 chains, it signs another fixed-sum digit vector.

The first fixture recomputes one message to keep the negative control small. A second fixture uses
a different external message for every faulted pool entry. Both create the same chain minima and
complete a canonical target signature. Exact retry caching blocks only the first schedule.

The distinct-message Regular fixture collects its 25 faulted entries after 11,046 screened starts.
It finds a covered target after 494 more probes. The Custody fixture collects 20 faulted entries
after 1,240,822 starts and finds a covered target after 42,216 more probes. Both totals fit below
the stated profile lifetime budgets. Durable precharge counts the work but does not by itself make
the pool unreachable.

The canonical construction does not depend on a noncanonical counter. It screens for a target
whose smallest qualifying counter is covered. Requiring canonical counters during verification
would not stop that construction.

The adaptive construction deliberately uses a later qualifying counter. It shows why a
signer-side canonicality check cannot repair a partial-release interface: the host chooses the
counter after it retains the prefix. Ordinary Bonsai verification intentionally accepts the
result. A whole-candidate release barrier stops both constructions.

The result needs an honest partial target signature prefix. The host can change its public path
offline. A whole-candidate software signer never releases that prefix by itself. The current
Ledger fixture does release it. A real-key port of that stream would provide the release
capability.

User approval remains a separate boundary. If the device approves the exact target transaction
before it releases any prefix, the host can complete only that approved transaction. A stream that
starts before exact approval, or that lets the host change the request after approval, turns the
cryptographic construction into an unauthorized transaction signature.

## RPC boundary

A remote `lightwalletd` RPC receives a complete raw transaction. It does not receive the
6,428-byte device prefix or control the device fault schedule. It cannot run this attack alone.

The attack becomes remotely useful only when a wallet bridge forwards partial device output or
lets RPC-controlled failures restart faulted signing operations. The RPC can retain every complete
or partial exposure that such a bridge sends.

## Required fixes

- Buffer the complete candidate on the device. Release no selector, randomizer, FORS value, WOTS
  value, or path before every release check finishes.
- Approve the exact transaction before the signer performs secret-dependent work.
- Cache the one accepted result. An exact retry must return the cached bytes without recomputing.
  Treat this as defense in depth because distinct messages can share the WOTS address.
- Burn a durable signing unit before any exposure. Count every fault, abort, disconnect, and
  off-chain result.
- Close CA-07 with a fault-independent barrier or restrict and enforce the one-transient-fault
  assumption.
- Test the construction through the actual wallet, APDU transport, and final RPC sink.

Canonical verification alone is not a fix. A signing budget limits pool growth but does not make
each faulted exposure safe. The current lifetime limits exceed the simple distinct-message pool
screening estimates.

## Property test

Keep the Regular and Custody `persistent_fault_pool_forges` tests as negative controls. They must
continue to prove the attack until the release design changes. After the fix, run the same fault
pool and target schedule against the external device sink. The sink must receive zero target
prefix bytes before the complete candidate passes every check. Keep both distinct-message
negative controls so exact retry caching cannot mask the exposure.
