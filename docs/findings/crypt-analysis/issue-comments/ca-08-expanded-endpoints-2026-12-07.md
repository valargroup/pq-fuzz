Follow-up: the complete endpoint-bit search lowers the exact source cover from four transcripts to
three.

The harness enumerates all 160 output bits for both `H(1,2)` and `T(1,1)` at occurrences 0 and
127. Each of the 640 schedules uses a distinct external message at the fixed top address. All 640
schedules change the internal top-WOTS message.

Two T schedule pairs produce duplicate internal roots. The harness deduplicates them before exact
cover minimization, leaving 638 distinct candidates. It never counts two schedules that expose the
same WOTS transcript as two sources.

The exact solver proves that no one- or two-transcript cover exists within this pool. The minimum
cover contains:

- `H(1,2)`, occurrence 0, bit 46, fixture iteration 17,575;
- `H(1,2)`, occurrence 127, bit 83, fixture iteration 189,310; and
- `T(1,1)`, occurrence 127, bit 141, fixture iteration 301,839.

The harness replays all three schedules before counting their chain values as exposed. One
selected complete source fails ordinary verification, but its top WOTS verifies against the
publicly reconstructed internal root. The three source transcripts complete the fixed
`H(1,2)` occurrence-64 bit-20 target prefix. The assembled signature equals the target oracle and
verifies.

Cost accounting:

- minimum forgery composition: three source faults plus one target fault;
- discovery: 640 fault attempts;
- selected replays: three fault attempts;
- target: one fault attempt;
- total fault attempts including discovery: 644;
- position screening: 310,308 computations;
- modeled Start calls including replay and target: 310,312; and
- public counter probes: 2,622,646.

The standalone harness computes screening positions directly. The next exact-handler property
must issue the screening Start APDUs and record modeled charges. The prototype has no durable
budget owner, so that test cannot by itself prove the production charging policy.
