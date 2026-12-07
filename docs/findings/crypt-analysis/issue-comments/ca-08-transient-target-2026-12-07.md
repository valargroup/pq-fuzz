Follow-up: the target operation does not need the persistent fault used in the corrected control
above. A one-shot target fault suffices.

The exact APDU-handler control now uses one transient `H(1,2)` fault at occurrence 64 of 128 and
bit 5. It obtains these results:

- The target position remains fixture 6,118, found after 322 position probes beyond the pool.
- The target search finds the covered case after six fault probes.
- The target's public top-WOTS message differs from every pool message.
- An exact minimizer needs five earlier faulted transcripts and no honest transcript.
- The five transcripts are `F(1,0)` bits 120 and 159, `H(1,2)` bits 40 and 80, and `T(1,1)` bit
  40.
- The handler releases only the transiently faulted target's first 6,428 bytes.
- The completed signature equals the 7,812-byte faulted target oracle, passes the honest verifier,
  and uses the smallest qualifying counter in all three WOTS layers.

The software controls show the same one-shot target property in both profiles:

- Regular uses transient `H(1,2)` occurrence 64 of 128 at bit 1. Its minimum cover has five
  transcripts.
- Custody uses transient `T(1,1)` occurrence 128 of 256 at bit 1. Its minimum cover has seven
  transcripts.
- The same results hold when every pool entry signs a distinct external message.

This result lowers the target requirement from a persistent target fault to one transient target
fault. The earlier pool still requires repeatable or persistent fault exposures. A remote RPC
still cannot inject these faults or read the device prefix by itself.

The implementation and scheme remain unshipped. No deployed key, signature, wallet, user asset, or
fund is affected.
