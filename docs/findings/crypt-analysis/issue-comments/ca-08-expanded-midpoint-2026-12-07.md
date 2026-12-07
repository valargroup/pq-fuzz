Follow-up: the complete occurrence-64 H/T bit search finds an exact four-transcript source pool.

The harness fixes the earlier `H(1,2)` occurrence-64 bit-20 target. It enumerates all 160 H output
bits and all 160 T output bits. Each schedule uses a distinct external message at the same top
address.

Discovery stops after the middle Fill at signature byte 6,428. It releases no source top-WOTS
chain values and requests no leaf pages. The host reconstructs the internal middle root from the
ordinary prefix, the public Fill paths, the public key, and the known fault schedule. It searches
the smallest qualifying top-WOTS counter locally.

One H bit-20 schedule reproduces the target's exact internal top-WOTS message. The search excludes
that schedule as the already-known suffix-splice case. The remaining 319 internal messages are
pairwise distinct and differ from the target.

The exact solver proves that no one-, two-, or three-transcript cover exists within this pool. The
minimum cover contains four schedules:

- `H(1,2)`, occurrence 64, bit 0, fixture iteration 0;
- `H(1,2)`, occurrence 64, bit 8, fixture iteration 2,968;
- `H(1,2)`, occurrence 64, bit 52, fixture iteration 20,010; and
- `T(1,1)`, occurrence 64, bit 97, fixture iteration 117,433.

The harness replays those four schedules before it counts them as exposed source transcripts. It
then completes the bit-20 target prefix. The assembled 7,812-byte signature equals the faulted
target oracle and verifies. All four selected complete source signatures pass ordinary
verification.

Cost accounting:

- minimum forgery composition: four source faults plus one target fault;
- discovery: 320 fault attempts;
- selected replays: four fault attempts;
- target: one fault attempt;
- total attack fault attempts including discovery: 325;
- position screening: 146,220 computations;
- modeled Start calls including replays and target: 146,225; and
- public counter probes: 1,443,361.

The standalone harness computes positions directly instead of issuing all screening calls through
the APDU handler. The next property test must exercise those Start calls and prove that each call
receives a durable charge before the signer computes or returns the selected top leaf.
