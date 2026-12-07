Follow-up: a complete output that ordinary verification rejects can still expose usable top-WOTS
chain values.

The host test now rebuilds the layer-1 root from the ordinary 6,428-byte prefix, public Fill paths,
the public key, and the declared fault schedule. It requests no `0x2b` leaf pages and uses no
signer state or secret key material.

One sampled `H(1,2)` occurrence-64, bit-159 output fails ordinary full-signature verification.
Its top WOTS and 16-node path still verify against the public root when the host uses the rebuilt
middle root. The device has already returned its counter and 53 chain values, so the host can keep
them even though it rejects the complete signature.

Including that output changes the sampled exact cover:

- pool: one honest output plus ten transiently faulted outputs;
- verifier-invalid pool outputs: one;
- aggregate minimum digit sum: 37, down from 45;
- selected pool outputs: five faulted outputs and no honest output;
- selected verifier-invalid outputs: one;
- target: `H(1,2)`, occurrence 64, bit 2;
- target prefix: 6,428 bytes;
- result: the assembled 7,812-byte signature equals the faulted target and verifies.

This schedule needs five pool faults plus one target fault. The earlier all-valid schedule needs
four pool faults plus one target fault. The new result does not lower the demonstrated physical
fault count. It proves that the implementation must count every released top-WOTS transcript,
including transcripts inside a complete signature that ordinary verification rejects.

The exact-handler property test rejects a mutated public path. For an H fault on the selected
branch, it also rejects a missing replay, a wrong occurrence, and a wrong bit.
