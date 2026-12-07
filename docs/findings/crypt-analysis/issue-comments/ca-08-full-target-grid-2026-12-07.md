Follow-up: the full target-grid search did not find a one- or two-source cover for a new internal
root.

The harness reuses the 638 distinct roots from the endpoint source pool. It scans every H and T
fault occurrence from 0 through 127 and every output bit from 0 through 159 at one fixed target
operation. This gives 40,960 target schedules.

The public target-root oracle uses a distinct operation in the same tree. That operation returns
the public middle tree and stops before its top WOTS. A separate oracle-only mode matches six
direct signer captures across both fault kinds and occurrences 0, 64, and 127.

The scan separates two cases:

- 638 schedules reproduce a source root. Of those, 477 return a prefix that ordinary verification
  maps to that root. One source suffix plus one target prefix produces a verifier-valid two-fault
  splice. This is the existing CA-02 stream-boundary problem because the upper WOTS key signs the
  same root in both operations.
- 40,322 schedules produce a root that differs from every source root. The exact solver finds no
  one- or two-source cover. The verifier can use 39,043 of those prefixes, and none has a one- or
  two-source cover.

This negative result is scoped to the fixed key, top address, 638-source endpoint pool, declared
40,960 target schedules, and modeled one-shot fault semantics. It does not prove that two source
transcripts never suffice outside that scope. The existing three-source endpoint cover remains the
lowest demonstrated new-root cover, so its composition remains three source faults plus one target
fault.

The combined run adds all 320 occurrence-64 H/T source schedules. The 960 schedules deduplicate to
958 roots. The scan finds no one- or two-source cover among the other 40,002 target roots or among
their 38,723 verifier-compatible prefixes.

Later complete-source enumeration supersedes the limited-pool minimum. The full 40,960-root source
universe contains an exact two-source cover for a different target root. See the separate
complete-source-universe follow-up.

The implementation has not shipped. The whole-candidate release barrier remains the direct fix:
the device must return zero signature bytes until approval, durable charging, complete signing,
canonical checks, and independent verification all succeed.
