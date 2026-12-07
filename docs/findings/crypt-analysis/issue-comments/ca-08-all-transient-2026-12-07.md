Stronger follow-up: the exact APDU-handler construction needs no persistent fault.

I replaced the discovery pool with one-shot midpoint faults. The control attempts ten
distinct-message pool faults. Nine produce verifier-valid faulted signatures. Those nine
signatures and one honest signature have minimum top-WOTS digit sum 45.

The exact minimum cover contains five transcripts:

- one honest signature;
- transient `H(1,2)` occurrence 64 at bit 0;
- transient `H(1,2)` occurrence 64 at bit 40;
- transient `T(1,1)` occurrence 64 at bit 80; and
- transient `T(1,1)` occurrence 64 at bit 159.

The pool takes 3,254 position probes. A target position appears after 28 more probes. The 21st
target-fault probe uses transient `H(1,2)` occurrence 64 at bit 20.

The handler releases only the target's first 6,428 bytes. The construction completes the missing
top WOTS and obtains the exact 7,812-byte faulted target signature. The honest verifier accepts the
signature. Public reconstruction confirms that all three WOTS counters are the smallest
qualifying counters. The target top-WOTS message differs from every pool message.

The strongest exact-handler schedule therefore uses one honest signature and five transiently
faulted operations: four pool operations and one target operation. It needs no persistent fault.

This result changes the fault model, not the deployment scope. The host-only hooks do not measure
physical fault feasibility on Ledger hardware. The attacker still needs local signing-transport
control, same-address screening, and the 6,428-byte target prefix. A remote RPC cannot provide
those capabilities by itself.

The implementation and scheme remain unshipped. No deployed key, signature, wallet, user asset, or
fund is affected.
