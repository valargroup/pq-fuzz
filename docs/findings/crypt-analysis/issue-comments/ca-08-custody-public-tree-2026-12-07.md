Custody public-tree follow-up for CA-08

Severity: high

This implementation and scheme have not shipped. This test covers our own predeployment code.

The earlier Custody semantic-oracle result used private test state to enumerate 81,760 faulted
middle-tree roots. Ordinary complete Custody signatures can replace that private public-tree
oracle. A dedicated 256-leaf export command is not required.

Verification of one complete signature reconstructs the selected middle WOTS public key. The
first middle authentication-path node is its adjacent sibling leaf. One signature therefore
reveals one of 128 adjacent-leaf pair classes at its layer-1 tree.

The deterministic fixture models acquisition at top leaf 18,475:

- 53,491,150 top-selector Starts;
- 846 position-revealing prefix attempts;
- 128 completed acquisition signatures;
- 128 adjacent-leaf pair classes; and
- 5,120 reconstructed leaf bytes.

The test computes screened positions through a private fixture oracle. It does not execute
53,491,150 APDUs, approvals, or device computations. It signs the 128 retained acquisition
messages and reconstructs their public data through the ordinary verifier path.

The reconstructed 256 leaves and 255 internal nodes match the private middle tree byte-for-byte.
Every acquisition signature has the same top-WOTS suffix. The acquisition signatures therefore
do not add distinct honest top-WOTS exposures.

Full tree recovery is not necessary for the frozen trace. Two ordinary signatures suffice:

- fixture iteration 471,449 selects middle leaf 165 and discloses the selected target H node;
- fixture iteration 1,270,670 selects middle leaf 229 and discloses both selected source H nodes;
- 1,270,671 modeled position probes find both messages;
- all three public fault-root derivations equal the private semantic roots; and
- the two selected source digit vectors still cover the target.

The uniform coupon model expects 695.442828 matching-top signatures and 45,576,541.166 Starts to
collect all 128 pair classes. That expected Start count is 16.9785847% of the `2^28` Custody
lifetime budget. The deterministic fixture count is 19.9270062% of that budget. Every Start must
receive a durable charge before it returns the top selector or randomizer.

This result does not demonstrate a production-host forgery. The current Custody exhaustive test
still obtains the two faulted source top-WOTS transcripts directly. The current Ledger prototype
is Regular-only. No tested Custody transport releases the two faulted source transcripts or the
honest 6,428-byte partial target stream. The host can apply the semantic target path change
offline; the target device does not need a fault.

Required production properties:

- reserve the key-wide budget before every Start;
- require approval before secret-dependent screening output;
- prevent raw transport calls from bypassing the charged facade;
- buffer the complete candidate behind the final fault checks;
- release zero source or target bytes when any computation or check fails; and
- test the two source replays and honest partial target through the real Custody transport.

Evidence:

- `src/sign/custody_analysis_tests.rs`
- `custody-public-disclosure-output.json`
- `custody-semantic-output.json`
- `check-custody-semantic.py --run-public`
