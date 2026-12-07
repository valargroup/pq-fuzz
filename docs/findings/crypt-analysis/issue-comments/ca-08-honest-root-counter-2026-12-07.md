CA-08 follow-up: a later counter removes the target path mutation

Severity: high

This implementation and scheme have not shipped. This test covers our own predeployment code.

The complete 40,960-source search found an adaptive-counter form of the two-source forgery. The
host no longer needs a target-device fault or an offline target-path mutation.

The adaptive search performs these steps:

1. Enumerate the 40,960 modeled H/T source roots at one top-WOTS address.
2. Build the exact one- and two-source coverage index.
3. Keep target iteration 3,281's middle root and authentication path honest.
4. Scan every qualifying counter for that honest root.
5. Select the source pair after deriving each counter's WOTS digits.
6. Replay only the two selected source faults.
7. Retain only the honest target's first 6,428 bytes.
8. Assemble the top WOTS with the selected later counter and unchanged public top path.

The first two-source hit is counter 8,320,977. The scan reaches it after 8,320,978 logical probes
and 1,952 qualifying counters. The honest signer uses counter 3,559. No one-source hit appears
before the selected pair.

The selected source operations are:

- iteration 0, T leaf 5, signer occurrence 6, bit 25; and
- iteration 551, T leaf 55, signer occurrence 55, bit 134.

Both complete source signatures pass ordinary verification. The assembled target signature also
passes ordinary verification. `is_canonical` rejects it because counter 8,320,977 is not the
smallest qualifying counter.

The exact prototype APDU handler reproduces the selected trace. It releases both complete faulted
source signatures and only the honest target prefix. The host changes no target path byte.

Normalized attack accounting:

- source device faults: 2;
- target device faults: 0;
- target path mutations: 0;
- complete source signatures: 2;
- honest partial target streams: 1;
- signing operations in the final trace: 3; and
- target prefix bytes: 6,428.

Signer-side canonicality does not close this attack. The hostile host selects the later counter
after it retains the target prefix. Ordinary verification intentionally accepts every qualifying
counter, and the current source documents canonicality as a signer check rather than a consensus
rule.

The primary fix remains a whole-candidate release barrier. The external interface must release
zero target bytes until the complete checked candidate passes. A remote RPC still cannot perform
this attack alone because it does not receive device prefixes or create the two source faults.

This result does not lower the system-level minimum below CA-02. Because the target root is
honest, an earlier honest signature at the same top-WOTS address already supplies the exact
canonical suffix. That splice needs no source fault. This follow-up instead shows that
signer-side canonicality cannot repair the streaming boundary.

The tests use modeled transient faults. They do not demonstrate physical fault injection. The
Ledger SDK transport and approval UI remain untested.

Evidence:

- `actual-splice/src/main.rs`
- `ledger/host-test/src/app_tests.rs`
- `ledger/host-test/src/scheme_tests.rs`
- `honest-root-noncanonical-output.json`
- `honest-root-noncanonical-apdu-output.json`
- `check-honest-root-counter.py --run-apdu`
