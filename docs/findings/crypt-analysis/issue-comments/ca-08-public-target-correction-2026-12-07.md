CA-08 correction: the target operation needs no device fault

Severity: high

This implementation and scheme have not shipped. This test covers our own predeployment code.

The earlier CA-08 accounting described the complete-root trace as two source faults plus one target
fault. The exact APDU handler now proves a stronger result. The target device can run honestly.

The regression performs these steps:

1. Obtain the two complete faulted source signatures from the existing H occurrence-54 bit-58 and
   T leaf-74 bit-24 schedules.
2. Confirm that both complete source signatures pass ordinary verification.
3. Start target iteration 3,281 with no target fault.
4. Retain its honest 6,428-byte prefix.
5. Read the 2,560 public Regular middle-leaf bytes through LeafPage.
6. Flip T leaf 127 bit 36 in the host's public copy.
7. Rebuild the middle authentication path and replace only those public path bytes.
8. Complete the top WOTS from the two source transcript pools.
9. Append the public top authentication path and verify the signature.

The publicly changed target prefix equals the earlier faulted target prefix byte-for-byte. The
completed signature also remains byte-identical. Its target root differs from both source roots.
Each source alone misses at least one required WOTS chain.

Normalized attack accounting:

- source device faults: 2;
- target device faults: 0;
- complete faulted source signatures: 2;
- honest partial target streams: 1;
- offline public path mutations: 1;
- signing operations in the final trace: 3;
- target prefix bytes: 6,428; and
- target counter probes: 225.

The original `target_fault_attempts = 1` fields in older experiment artifacts record how those
tests generated the target path. They do not state the minimum physical-fault requirement.

This correction makes a whole-candidate release barrier more important. Canonicality and ordinary
verification do not reject either source signature. The adapter must withhold the honest target
prefix until the complete checked candidate passes the release barrier. A remote RPC still cannot
perform this attack alone because it does not receive device prefixes or create the two source
faults.

Evidence:

- `ledger/host-test/src/app_tests.rs`
- `ledger/host-test/src/scheme_tests.rs`
- `two-source-public-target-output.json`
- `check-two-source-public-target.py --run`
