Correction to the earlier APDU update: exact subset minimization showed that its honest target did
not establish an independent fault-pool forgery. The honest base transcript alone supplied that
target's top WOTS. That construction therefore reduced to CA-02.

I replaced the target and reran the software, standalone Ledger-stream, and exact APDU-handler
controls. The corrected APDU control has these properties:

- The pool contains one honest and 20 faulted signatures of distinct fixture messages.
- The target operation uses a persistent `F(1,5)` bit-4 fault.
- The target's public top-WOTS message differs from the honest message and every pool message.
- The pool takes 5,797 position probes. The target position appears after 322 more probes.
- The target search needs four fault probes.
- An exact minimizer needs six earlier transcripts: the honest base, `F(1,0)` bits 0 and 80,
  `H(1,2)` bit 0, and `T(1,1)` bits 80 and 159.
- The APDU handler releases only the faulted target's first 6,428 bytes.
- The construction completes the 7,812-byte signature without reading the target's top-WOTS
  bytes.
- The assembled signature equals the faulted target oracle byte for byte.
- The honest network verifier accepts it.
- Public reconstruction confirms that all three WOTS counters are the smallest qualifying
  counters.

This correction makes the attacker requirements stricter. The demonstrated construction needs
repeatable pool faults, a fault during the target operation, and local access to the target prefix.
A remote RPC cannot provide these capabilities by itself.

The host-only taps still do not demonstrate physical Ledger fault injection, device BLAKE2
assembly behavior, the Ledger SDK USB loop, the approval UI, or a Custody device adapter.

This remains a defensive pre-deployment finding in our unshipped implementation. No deployed key,
signature, wallet, user asset, or fund is affected.
