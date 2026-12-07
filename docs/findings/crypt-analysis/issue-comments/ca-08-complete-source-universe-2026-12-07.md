Follow-up: enumerating the complete modeled H/T source-root universe lowers the new-root forgery
composition from four faulted operations to three.

The harness acquires one public middle tree from a distinct same-tree operation and stops before
its top WOTS. From those public values it derives:

- all 128 H occurrences across all 160 output bits; and
- all 128 T leaves across all 160 output bits, with each replay occurrence derived from the
  operation's selected leaf.

The 40,960 schedules produce 40,960 distinct internal roots. The host searches canonical WOTS+C
counters locally. This enumeration releases zero source top-WOTS bytes and uses no exploratory
signer faults.

For a T leaf-127 bit-36 target, the exact solver excludes the target's identical root and proves a
two-source minimum. It selects:

- H occurrence 54 bit 58 at fixture iteration 0; and
- T leaf 74 bit 24 at fixture iteration 551, which maps to T occurrence 74 for that operation.

The target uses T occurrence 127 bit 36 at fixture iteration 3,281. Freshly replaying the two
sources and releasing only the target's 6,428-byte prefix produces a canonical verifier-valid
signature. Both selected complete source signatures also pass ordinary verification.

The regression copies the public top path from its software target oracle and immediately zeros
the complete oracle signature. It asserts that both selected source roots differ from the target
root. The position count remains modeled with `fixture_positions`; this control does not exercise
or durably charge 3,282 APDU Start calls.

The prototype APDU regression now reproduces the same two source operations and target prefix
through `Instruction` decoding and `handle_apdu`. It uses no complete target signature after it
copies and isolates the public top path. Both source signatures verify. The handler releases only
the target's 6,428-byte prefix. The assembled signature verifies for a root that differs from both
source roots.

Additional context testing changes the scope of the result. The fixed T leaf-127 bit-36 target has
no one- or two-source cover after changing either the top-WOTS address or the fixture key. Full
target-grid scans still find exactly one different two-source target in each new context and no
one-source target. Both selected traces verify. The attack class reproduces across the sampled
contexts, but its target and source schedules are context-specific.

Target-fault correction: the exact handler obtains an honest target prefix with no target fault,
reads the 2,560 public middle-leaf bytes, applies the T leaf-127 bit-36 change offline, and rebuilds
the public authentication path. The changed prefix equals the faulted target prefix byte-for-byte.
The forged signature remains byte-identical and verifies. The target schedule therefore names a
public path mutation, not a required device fault.

Accounting:

- forgery composition: two source device faults plus one honest target stream;
- actual attack device-fault attempts: 2;
- offline public target-path mutations: 1;
- position screening: 3,282 computations;
- conservative separate-call model: 3,286 Start calls;
- public source counter probes: 168,989,329; and
- selected-source counter probes: 6,021.

This remains a modeled local-fault and partial-stream attack. A remote RPC cannot create or aim
the source faults by itself. The implementation has not shipped. The direct fix remains a whole-candidate
release barrier after approval, durable charging, canonical checks, and independent verification.

Custody follow-up: a separate test-only semantic-oracle search enumerates all 81,760 Custody H/T
schedules for one fixed key and top-WOTS address. All roots are distinct. Of 80,320
verifier-compatible targets, none has a one-source cover and 14 have a two-source cover. The
selected two-source plus one-target composition verifies.

Public-disclosure follow-up corrects one blocker in that statement. An ordinary complete Custody
signature reveals the reconstructed selected middle leaf and its sibling leaf. The fixed fixture
models all 128 adjacent-leaf pair classes after 53,491,150 top-selector Starts, 846
position-revealing prefix attempts, and 128 completed acquisition signatures. The rebuilt public
tree matches the private semantic tree byte-for-byte. Position screening uses the private fixture
oracle and does not execute those APDUs or approvals. All acquisition signatures repeat the same
honest top-WOTS suffix.

Two ordinary signatures at middle leaves 165 and 229 expose the three exact H nodes used by the
frozen semantic composition. Their public fault-root derivations match the private oracle and keep
the same two-source digit cover. A dedicated Custody leaf-export command is not required.

This Custody result is still not a demonstrated production-host attack. The semantic test obtains
the selected faulted source transcripts directly, and the current prototype adapter is
Regular-only. A Custody transport test must still prove that whole-candidate release withholds
both source transcripts and the honest 6,428-byte partial target stream. The host can apply the
semantic target path change offline; the target device does not need a fault.
