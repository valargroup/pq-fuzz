# Paired-fault analysis

## Result

The checked signer blocks one modeled transient fault. It does not block the same wrong-node fault
in both signature computations.

The asserted matrix repeats the representative bit fault at the same logical occurrence in both
computations. The signer releases a different same-randomizer signature for 13 site classes in
Regular mode and 11 site classes in Custody mode. The independent verifier and canonicality check
accept every released signature.

The wallet calls Custody mode the HighVolume profile. This document uses the signer code's
`KeyMode::Custody` name when it describes the test.

| Mode | Released wrong-node classes | Count |
|---|---|---:|
| Regular | `F(0,0)`, `F(0,3)`, `F(0,5)`, `F(0,6)`, `F(1,0)`, `F(1,5)`, `H(0,2)`, `H(0,3)`, `H(1,2)`, `T(0,1)`, `T(1,1)`, `Derived(0)`, `Derived(1)` | 13 |
| Custody | The same list without `Derived(0)` and `Derived(1)` | 11 |

The first matrix uses one message, the representative occurrence `count / 2`, and bit selector 5.

A second matrix samples the first, middle, and last occurrence with bit selectors 0, 40, 80, 120,
and 159. It tests 175 schedules in Regular mode and 165 in Custody mode. The signer releases a
harmful canonical candidate in 135 Regular schedules and 125 Custody schedules. Every site class
releases in at least five schedules.

`F(0,3)`, `T(0,1)`, and `T(1,1)` release in all 15 occurrence-and-bit combinations in both modes.
Each other F, H, or T class releases in 10 of 15. Each Regular derived-sibling class has one
distinct sampled occurrence and releases for all five bits. The matrix does not exhaust every
occurrence or all 160 bits.

## Persistent-fault result

A second matrix faults every occurrence of one site during both computations and the internal
verifier. It skips search-decision sites because persistently rejecting every qualifying counter
does not terminate on a practical test horizon.

| Mode | Changed same-randomizer candidates released | Released candidates accepted by an honest verifier |
|---|---:|---:|
| Regular | 14 | 5 |
| Custody | 12 | 3 |

The honest verifier accepts persistent faults at `F(0,5)`, `F(0,6)`, and `F(1,5)` in both modes.
It also accepts `Derived(0)` and `Derived(1)` in Regular mode.

The signer releases additional changed same-randomizer candidates for `F(0,0)`, `F(0,3)`,
`F(1,0)`, `H(0,2)`, `H(0,3)`, `H(1,2)`, `T(0,1)`, `T(0,4)`, and `T(1,1)`. An honest verifier
rejects these complete candidates. Each candidate still contains a different WOTS transcript at
the same WOTS address in a layer that the modeled fault does not touch. The test checks the exact
WOTS byte range against the honest signature.

FORS faults change the layer-0 WOTS transcript. Bottom-tree faults change the layer-1 WOTS
transcript. Middle-tree faults change the layer-2 WOTS transcript. The globally invalid candidates
therefore still prove a second one-time-key exposure. Their contribution to a complete forgery
needs a chain-direction and transcript-combination analysis.

This matrix shows that the internal verifier is not fault-independent when it uses the same hash
implementation and hardware. A shared fault can make it release a candidate that the network
verifier rejects. More importantly, three or five persistent fault classes produce candidates
that the network verifier accepts.

## Checker and return-boundary results

The checker harness now injects faults at the candidate comparison, verifier decision,
canonicality decision, both key-material checks, and final return copy.

| Schedule | Released result | Forgery relevance |
|---|---|---|
| Wrong `F(0,3)` node in the first computation, then pass the failed candidate comparison | Different canonical, verifier-valid signature with the same randomizer and changed layer-0 WOTS transcript | Harmful second one-time-key exposure |
| Skip the first qualifying layer-0 counter in both computations, then pass failed canonicality | Verifier-valid noncanonical signature with a second counter transcript under the same WOTS key | Harmful second one-time-key exposure |
| Change regular-key `SK.prf`, then pass both key-material checks | Different canonical, verifier-valid signature from corrupted key state | Proves both surrounding checks share one repeatable decision site |
| Corrupt the shared top tree, then pass failed verification | Network-invalid complete candidate | Proves the counter check does not replace verification |
| Flip one bit during the final copy after all checks | Network-invalid returned candidate | Disproves exact-honest-or-zero at the return copy |

The first two schedules defeat independent checks with different fault sites. They complement the
same-site paired and persistent matrices. The final-copy control also shows why the device and
transport need an authenticated output barrier after the software signer returns.

## Why verification accepts the result

A lower-layer fault changes a root that the next WOTS layer signs. Both computations repeat the
same fault, so they produce identical candidates. The later WOTS computation then signs the
changed root with the same WOTS address that the honest computation uses. The complete signature
remains internally consistent and reaches the committed public root.

The signature therefore passes an honest independent verifier. The counter remains minimal, so
the canonicality check also passes. The final key-material check sees unchanged long-term key
material.

Top-layer faults such as `F(2,0)` and `F(2,5)` do not have a higher WOTS layer that can absorb the
changed root. The independent verifier rejects those candidates. Output-copy, digest, digit, and
path faults in the representative matrix also fail verification or comparison.

## Forgery significance

The released candidate differs from the honest signature and keeps the same randomizer. It
therefore uses the same internal position. At least one one-time key signs a different value from
the value it signs in the honest computation.

This result proves a harmful second WOTS exposure, including for the persistent candidates that an
honest whole-signature verifier rejects. It does not prove that one honest signature and one
faulted signature always suffice for an immediate complete forgery. The forgery cost depends on
the digit direction of the two WOTS transcripts and on which FORS values they reveal. Repeated
exposures and retained off-chain signatures increase the attacker's options.

## RPC boundary

A remote `lightwalletd` RPC cannot inject this fault through the reviewed protocol. It receives a
complete raw transaction after signing. It does not receive either internal computation.

The RPC can retain a paired-fault signature and refuse to broadcast it. The transaction does not
need to reach the chain for the exposure to count. An attacker still needs a repeatable physical
fault, a shared implementation defect, a compromised signing host, or another path that corrupts
both computations.

## Required property tests

Keep these negative controls in the signer test suite:

1. Repeat `F(0,3)` in both computations and require the current vulnerable implementation to
   release the distinct verifier-valid candidate. A mitigation must invert this expectation.
2. Run the exact 13-class Regular and 11-class Custody matrix. A mitigation must reduce both
   released sets to empty.
3. Keep the first, middle, and last occurrence matrix with the five bits spanning each node.
4. Extend the bit sample across every byte of each affected node when device runtime permits.
5. Keep the 14/12 released and 5/3 externally accepted persistent-fault sets as negative controls.
6. Require every released same-randomizer candidate to show the expected changed WOTS transcript
   in an unaffected layer.
7. Keep the implemented comparison, verification, canonicality, paired key-check, and final-copy
   controls. Add serialization and transport-length faults at each production adapter.
8. Observe the final RPC, FFI, APDU, or USB sink. A returned error does not prove zero exposure.

The release property is strict: the signer emits the exact honest canonical signature or emits
zero signature bytes. Any different same-randomizer candidate is a failure because its
one-time-signature fields cross the signer boundary, even when the complete candidate does not
verify.

## Mitigation boundary

A whole-candidate buffer prevents partial-stream exposure. It does not reject this candidate
because every current release check accepts it.

Another identical computation does not address a persistent defect. An internal verifier that
shares the same fault domain also does not provide an independent barrier. The implementation
needs a fault assumption that it can enforce, or computation diversity that prevents one defect from
changing each pass identically. Possible controls include independently implemented critical
steps, randomized computation order, platform fault sensors, and redundant state protected with
error-detecting codes. Each control needs the paired-fault matrix at the actual device output.

The durable signing budget still counts every released candidate. Budget accounting limits
accumulation but does not make a harmful second exposure safe.
