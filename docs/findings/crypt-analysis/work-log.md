# Work log

## 2026-12-06 — Initial implementation-focused pass

Reviewed these exact revisions:

- `bonsai.port-erase` at `7cc87e82b3412d3f3360729c8c0f5db99508a199`;
- `bonsai.bf` at `7902870e149bb0dd95dd6d8e45e4d61d230ac7ef`;
- `wallet-libraries.budget-share` at `1fc8dcca9de18490d723bf05f5e9a9a69e8f4a87`;
- `wallet-libraries.tf-zips45-signer` at `bfbb6d5e354ece073a9556a65d6cc51c3a881ff6`;
- `keystone3-firmware.bf` at `5d275ae3e4c82f3d91b0257ad954ea4a5b381ee6`.

Inspected Bonsai PR #25 and PR #23. PR #25 confirms that rejected faulted candidates can retain
below-release chain values in memory. PR #23 confirms that verification alone accepts harmful
single-fault candidates.

Ran these tests on `bonsai.port-erase`:

```text
cargo test --locked public_sign_withholds_the_signature_if_the_counter_check_fails
cargo test --locked a_fault_in_either_computation_withholds_the_signature
cargo test --locked verification_alone_releases_signatures_that_reuse_a_one_time_key
```

All three tests passed. The result validates the checked candidate's local single-fault release
boundary. It also validates the negative control that one computation plus verification is not
enough.

Reproduced the Ledger abandonment test:

```text
cargo test --manifest-path ledger/host-test/Cargo.toml \
  abandoning_a_signature_wipes_its_unsent_piece
```

The test passed. It proves that a restart wipes unsent bytes. It also confirms that the host keeps
the FORS and WOTS bytes already sent before the restart.

Computed the fixed-position FORS coverage value:

```text
r = 4096
(1 - (1 - 1/1024)^r)^18 = 0.7174282433597033
r * 2^23 = 2^35
```

Recorded CA-01 through CA-05. CA-02 is the first new direct attack found in this implementation
pass. It applies if the public Ledger fixture's protocol reaches real keys without a reservation
before `Start`.

Added `fors-position-oracle.py`, a deterministic reduced model with 256 positions, four FORS trees,
and 16 leaves per tree. The uncharged stream produced a verified fresh-message forgery after 64
matching partial exposures and one completed signature. It needed 11,189 `Start` probes. A signer
that burned its 64-unit test budget before `Start` reached zero matching partial exposures and
stopped before the forgery. `fors-position-oracle-output.json` records the stable output.

Added `check-findings.py`. The script verifies the four reviewed revisions, checks the source
evidence for CA-01 through CA-03, and reruns the reduced oracle. Its `--self-test` run passed.
`check-findings-output.json` records the stable result.

Separated the remote network RPC from the local signer transport. The wallet's `lightwalletd`
interface sends only a complete raw transaction through `SendTransaction`. The Ledger oracle needs
the local host's `Start`, piece-read, abort, and restart capabilities. Added CA-PT-15 to test that a
malicious network RPC cannot bridge this boundary or trigger an uncharged re-sign.

Ran the wallet regression that covers a lost signer reply, failed broadcast, repeated hand-out,
and unmined payment:

```text
cargo test --locked -p zakura-client-sqlite \
  a_lost_reply_a_failed_broadcast_and_an_unmined_payment_keep_every_charge
```

The test passed. The wallet preserved every charge and returned the same stored bytes on repeated
broadcast. This result rules out a remote `lightwalletd`-only exposure loop in the tested flow. It
does not close the copy and rollback budget blocker or the local signer-transport oracle.

## 2026-12-06 — Layer-boundary splice correction

The first CA-02 estimate treated FORS transcript accumulation as the main attack. Reviewing the
actual stream order found a stronger family. A completed layer leaves a fixed subtree root for the
next WOTS key. An attacker can append an earlier deterministic suffix after matching only the
remaining upper position:

- 23 live bits after FORS;
- 16 live bits after the bottom layer;
- 9 live bits after the middle layer;
- zero bits after the top WOTS value, because the host already knows the final public path.

Added `actual-splice`, which initially reproduced every layer-boundary splice against the SHA-2
research stream. Ported it to the intended BLAKE2 candidate at
`7cc87e82b3412d3f3360729c8c0f5db99508a199`. The harness now imports that Ledger state machine and
checks each result with the checked `zpq-blake2-160` verifier. It found an exact-position collision
after 6,787 deterministic fixture messages, a shared upper position after 271, and a shared top
leaf after 13. The FORS, bottom-layer, middle-layer, and top-WOTS splices all passed verification.
The harness never requested a target suffix.

Ran:

```text
CARGO_NET_OFFLINE=true \
CARGO_TARGET_DIR=$TMPDIR/bonsai-actual-splice-blake2-target \
cargo run --release --locked
```

`actual-splice-output.json` records the stable result. `check-findings.py` now reruns this
real-scheme negative control in addition to the reduced FORS model.

Quantified the wallet's 16-share copy policy with `copy-share-risk.py`. The seventeenth exhausted
copy exceeds the stated budget. Under Bonsai's expected FORS coverage model, Regular first falls
below 160 bits at 23 exhausted copies and HighVolume first falls below 160 bits at 28 exhausted
copies. This composition still requires an automated or compromised signer. A remote broadcast RPC
alone cannot authorize the required distinct messages.

Ran the wallet regression for two-input partial approval and expiry:

```text
cargo test --locked -p zakura-client-sqlite \
  partial_approval_and_expiry_keep_every_charge
```

The test passed. The wallet calls the production signer once per input, charges each released
signature, and keeps both charges after the later partial flow fails. No production batch call that
bypasses per-input charging appeared in the reviewed paths.

## 2026-12-06 — Internal stream-cut analysis

Extended `actual-splice` across all five APDU boundaries in each 1,064-byte WOTS output. The device
uses chunk lengths 255, 255, 255, 255, and 44 bytes. All five cuts splice for each layer once the
preceding address condition holds.

Verified two earlier secret-release cuts. After byte 5,044, the cache operation supplies the
target's 160-byte public bottom path and an earlier signature supplies the upper suffix. After byte
6,268, the same construction uses the target's public middle path and an earlier top-layer suffix.
Both assembled signatures passed the independent checked verifier. These cuts reduce the amount
of secret-dependent target output, but they keep the `2^16` and `2^9` screening costs.

Analyzed cuts inside FORS and WOTS. Each unreleased FORS proof needs the same 10-bit leaf in
addition to the same 23-bit FORS address. A WOTS suffix needs the same WOTS address and equal
unreleased digits. Internal cuts therefore add conditions or retain the preceding boundary's
condition. They do not produce a cheaper screening attack than the four confirmed cuts.

Added `multi-target-screening.py`. One fixed base needs `2^23`, `2^16`, or `2^9` expected target
probes. A host that retains many complete bases reaches median birthday collisions after 3,411,
302, or 27 total sessions. The corresponding expected session counts are 3,630.65, 321.52, and
29.03. Every base and target must therefore consume a durable unit. Added CA-PT-17 for this
schedule.

## 2026-12-06 — Bonsai 0.4.0 revision and cache replay

The checked candidate advanced to `78ead4e80e138c38a45c0dac819db38a76ee9c97`. This is Bonsai
0.4.0. It uses BLAKE2s for FORS and XMSS parents and commits the parent hash to key derivation. The
stream layout remains 7,812 bytes.

Reran the checked-signing tests at the new revision:

```text
cargo test --locked public_sign_withholds_the_signature_if_the_counter_check_fails
cargo test --locked a_fault_in_either_computation_withholds_the_signature
cargo test --locked verification_alone_releases_signatures_that_reuse_a_one_time_key
```

All three passed. Reran `actual-splice` against the new Ledger stream and verifier. All four splice
families, all fifteen WOTS APDU cuts, and both public-path bridges still verify. The deterministic
fixture now finds the first exact-position, upper-position, and top-leaf collisions after 4,974,
219, and 18 sessions.

Changed the path-bridge harness to use a cache certificate from the earlier signing operation. The
same-tree certificate advances the target operation after the host substitutes the target's public
path. Added seven negative controls. The signer rejects a wrong layer, changed path, changed tag,
replay after consumption, replay before WOTS, wrong tree, and replay after cache-secret rotation.

Compared 0.3.0 and 0.4.0 with the same three raw key-generation inputs. The versions produce
different public keys, and each verifier rejects the other revision's signature. The wallet still
maps one derivation version and one scheme code to Bonsai 0.3.0 inputs. Recorded CA-06 and
CA-PT-18. A 0.4.0 integration must change the wallet derivation tag and consensus parameter
identifier instead of replacing the dependency in place.

## 2026-12-06 — Same-key batch boundary

Reviewed the public `PqSigner` batch, the software signer, the PCZT callback, and the wallet budget
facade. The low-level software signer can sign several messages under one origin and owns no
budget. The production wallet commits one charge and forwards one request per input. No production
call bypasses that facade in the reviewed branch.

Ran the same-origin signer batch, concurrent last-unit charge, and partial approval tests. All
three passed. The evidence proves the component behavior, but no current test composes two inputs
from the same public key into one PCZT. Added CA-PT-20 for that exact case and recorded the analysis
in `batch-signing-analysis.md`.

Added and ran `two_inputs_for_one_key_charge_each_signature` in the wallet branch. The test creates
two funding transactions for key 0, spends both in one PCZT, and observes two distinct digests. The
signer sees committed charges 1 and 2, and the database keeps a final charge of 2. The test passed.

## 2026-12-06 — Paired-fault release

Added a paired-fault injector and the
`the_same_wrong_node_fault_in_both_computations_is_released` negative control. The test injects the
same `F(0, 3)` bit fault at the corresponding logical occurrence in both signature computations.
The two candidates match. The signer releases a signature that differs from the honest signature,
uses the same randomizer, and passes verification and canonicality.

Ran:

```text
cargo test --locked the_same_wrong_node_fault_in_both_computations_is_released
```

The test passed. Recorded CA-07 and CA-PT-21. The result limits the current checked-signer claim to
one transient fault per call. A remote RPC can retain the complete result, but it cannot inject the
paired device fault through the reviewed network interface.

Extended the negative control across every reached fault-site class in both modes. At the
representative occurrence and bit selector, the signer releases 13 distinct same-randomizer
classes in Regular mode and 11 in Custody mode. The independent verifier and canonicality check
accept every released candidate. The Regular-only `Derived(0)` and `Derived(1)` classes account
for the difference.

Ran:

```text
cargo test --locked paired_fault
```

The `paired_faults_release_every_verifier_valid_wrong_node_class_in_both_modes` matrix passed in
5.39 seconds. Recorded the exact classes and remaining occurrence, bit, persistent, checker, and
output-boundary work in `paired-fault-analysis.md`.

## 2026-12-07 — Persistent-fault release

Added a persistent injector that faults every occurrence of one site. The matrix covers both
signature computations and the internal verifier. It skips randomizer and counter decision sites
because persistently rejecting every qualifying counter prevents practical termination.

The signer releases 14 changed same-randomizer candidates in Regular mode and 12 in Custody mode.
An honest verifier outside the fault schedule accepts five Regular candidates and three Custody
candidates. The accepted classes are `F(0,5)`, `F(0,6)`, and `F(1,5)` in both modes, plus
`Derived(0)` and `Derived(1)` in Regular mode.

Ran:

```text
cargo test --locked persistent_faults_release_same_randomizer_candidates_in_both_modes
```

The asserted matrix passed in 4.67 seconds. The result proves that a verifier in the same fault
domain is not an independent release barrier.

Added WOTS-range assertions for every paired and persistent release. Each candidate differs from
the honest signature in a WOTS layer whose computation does not use the faulted site. FORS faults
change layer 0, bottom-tree faults change layer 1, and middle-tree faults change layer 2. Both
matrices passed. The globally invalid persistent candidates therefore still expose a second WOTS
transcript at the same address.

## 2026-12-07 — Canonical fault-pool forgery

Added an exact WOTS+C coverage model. One honest transcript plus one persistent-fault transcript
covers between `2^-43.554006` and `2^-56.571816` of qualifying digit vectors in the tested
fixture. Aggregating one representative transcript from each confirmed class reduces the
conditional costs to between `2^-9.812413` and `2^-16.649628`, depending on profile and layer.

Added `persistent_fault_pool_forges_a_new_message_from_a_streamed_prefix`. The Custody test pools
one honest and 20 persistent-fault transcripts from four middle-layer site classes and five bit
selectors. The pool has minimum digit sum 9 and covers `54.434158%` of qualifying top-WOTS digit
vectors.

The test finds a new message at the same top position after 70,385 probes. Its smallest qualifying
counter takes 923 probes and is covered by the pool. The construction copies only the target's
first 6,428 bytes, builds its top WOTS by forward hashing pooled chain values, and appends the
earlier public top path. The result equals the honest full-signature oracle and passes verification
and canonicality.

Ran:

```text
cargo test --locked persistent_fault_wots_coverage_is_quantified
cargo test --locked persistent_fault_pool_forges_a_new_message_from_a_streamed_prefix
```

Both tests passed. Recorded CA-08 and CA-PT-22.

Extended the full forgery to Regular mode. The 26-transcript pool has minimum digit sum 13 and
covers `42.287157%` of qualifying top-WOTS vectors. The test finds a covered target after 258
message probes and its canonical counter after 2,366 probes. The assembled signature equals the
honest oracle and passes verification and canonicality.

Checked whether exact retry caching closes the pool. It closes the same-message fixture but not a
pool of different messages at one top address. A fixed-base estimate gives 13,312 screened starts
for 26 Regular entries and 1,376,256 for 21 Custody entries. Both fit below the stated lifetime
budgets. Added the distinct-message pool to CA-PT-22 and the investigation plan.

Implemented the distinct-message controls. Regular collects 25 faulted entries after 11,046
screened starts and finds a covered target after 494 more probes. Custody collects 20 faulted
entries after 1,240,822 starts and finds a covered target after 42,216 more probes. Both produce
the same chain minima as their same-message controls. Both forged signatures equal the honest
oracles and pass verification and canonicality.

Ran the full Bonsai test suite after adding both forgery controls. All 38 unit tests, the cache-tag
test, three vector tests, the zeroization test, and doc tests passed. Reran the wallet's
`two_inputs_for_one_key_charge_each_signature` regression; it also passed.

## 2026-12-07 — Malicious RPC boundary

Rechecked the wallet's broadcast boundary against the off-chain one-time-key question. A remote
RPC receives the complete stored transaction only after signing. A failed or dishonest broadcast
reply cannot make the wallet recompute that signature. The RPC can retain the complete Bonsai
signature, including its public WOTS chain values, but one exposure remains inside Bonsai's normal
lifetime model.

Expanded CA-PT-15 to cover changed RPC replies and changed-message retries. The property now
requires that no RPC reply can change an approved digest or trigger a signer call. A new digest
must have exact approval and a prior durable charge.

## 2026-12-07 — Checker and final-copy fault controls

Added fault sites for candidate agreement, the verifier decision, and the final returned copy.
Added ordered two-fault and three-fault schedules to the test harness.

The first new harmful schedule faults `F(0,3)` in the first computation and then passes the failed
candidate comparison. It releases a different canonical, verifier-valid signature with the same
randomizer and a changed layer-0 WOTS transcript.

The second harmful schedule skips the first qualifying layer-0 counter in both computations and
then passes failed canonicality. It releases a verifier-valid noncanonical signature with a
second counter transcript under the same WOTS key. Paired key-material-check faults also release a
canonical, verifier-valid signature after `SK.prf` changes.

A shared top-tree corruption plus a verifier-decision fault returns a network-invalid candidate.
A single fault in the final copy changes the bytes after every check. These two controls do not
prove a forgery, but they disprove an exact-honest-or-zero return property.

Ran the full Bonsai suite after the first four controls. All 42 unit tests, the cache-tag test,
three vector tests, the zeroization test, and doc tests passed. The focused paired key-check test
then passed, bringing the unit-test count to 43.

## 2026-12-07 — Paired occurrence-and-bit sample

Expanded the 13-class Regular and 11-class Custody paired-fault matrix. The new test samples the
first, middle, and last occurrence of each F, H, and T class. It uses bit selectors 0, 40, 80, 120,
and 159. Each Regular derived-sibling class has one distinct sampled occurrence.

The signer released harmful canonical candidates in 135 of 175 Regular schedules and 125 of 165
Custody schedules. `F(0,3)`, `T(0,1)`, and `T(1,1)` released in all 15 combinations. Every other
F, H, or T class released in 10 of 15. Both Regular derived-sibling classes released for all five
bits. Every released candidate passed an honest verifier and changed the expected WOTS transcript.

The focused matrix passed in 52.27 seconds. The full suite then passed with 44 unit tests, the
cache-tag test, three vector tests, the zeroization test, and doc tests. The result rules out a
vulnerability caused only by the original middle occurrence or bit 5.

## 2026-12-07 — CA-02 and CA-08 through the APDU command handler

Added two CA-02 controls to the existing Ledger host-test adapter at
`481cf92ab3647d133a0dc57f43d61142cc2440fb`. The adapter copies the prototype firmware source and
runs commands through `Instruction` decoding and `handle_apdu`.

The first control reproduces the FORS, bottom-layer, middle-layer, and top-WOTS cuts. Each assembled
signature equals the honest target signature and passes the independent verifier. The second
control checks the five APDU chunk cuts in each of the three WOTS layers. All 15 cuts produce the
exact target signature.

Extended the host-only generated copy with persistent F, H, and T fault hooks. The device source
remains unchanged. Added the CA-08 Regular distinct-message pool to the command-handler adapter.
One honest and 20 faulted transcripts reduce the minimum digit sum to 19. The pool takes 5,797
position probes. A covered target appears after 322 more probes. The handler releases 6,428 target
bytes. The constructed signature equals the honest target and passes the independent verifier.

Ran:

```text
CARGO_TARGET_DIR=$TMPDIR/bonsai-tests-ledger-target \
  cargo test --manifest-path ledger/host-test/Cargo.toml --locked ca_0 -- --nocapture
CARGO_TARGET_DIR=$TMPDIR/bonsai-tests-ledger-target \
  cargo test --manifest-path ledger/host-test/Cargo.toml --locked \
  device_testing_4_the_host_build_reproduces_vector_130
```

All three CA controls and the uninstrumented reference-vector control passed. `cargo fmt --check`
and `git diff --check` passed. The remaining adapter gaps are the Ledger SDK USB loop, Speculos,
approval UI, a fixed whole-candidate interface, and a Custody device implementation.

## 2026-12-07 — CA-08 target correction and minimization

Minimized the original APDU CA-08 pool against its honest target. One honest base transcript
covered the entire target top WOTS. The original APDU construction therefore reduced to CA-02 and
did not prove an independent fault-pool forgery.

Replaced the honest target with a faulted target whose public top-WOTS message differs from every
pool message. The corrected APDU control uses a persistent `F(1,5)` bit-4 target fault. It finds
fixture 6,118 after 322 more position probes and four target-fault probes. An exact minimizer needs
six earlier transcripts: the honest base, `F(1,0)` bits 0 and 80, `H(1,2)` bit 0, and `T(1,1)`
bits 80 and 159.

The handler releases the faulted target's first 6,428 bytes. The test reconstructs its top WOTS,
appends the earlier public path, and obtains the exact 7,812-byte faulted target signature. The
honest verifier accepts it. Public reconstruction confirms that all three WOTS counters are the
smallest qualifying counters.

Corrected the software controls in the same way. The Regular target uses `F(1,5)` bit 1 and needs
a minimum five-transcript cover. The Custody target uses `F(1,5)` bit 3 and needs a minimum
six-transcript cover. All four same-message and distinct-message controls pass.

## 2026-12-07 — One transient target fault suffices

Replaced the persistent target fault with a one-shot occurrence fault. The Regular software
control now uses `H(1,2)` occurrence 64 of 128 at bit 1. Its canonical top-WOTS counter takes 525
probes. An exact minimizer needs five earlier transcripts. The Custody control uses `T(1,1)`
occurrence 128 of 256 at bit 1. Its counter takes 1,195 probes, and its exact cover needs seven
earlier transcripts. The same results hold for the distinct-message pools.

Added a one-shot fault hook to the copied firmware host adapter. The exact APDU control finds a
covered target with `H(1,2)` occurrence 64 at bit 5. It needs six target-fault probes. Its exact
minimum cover contains five faulted transcripts and excludes the honest transcript: `F(1,0)` bits
120 and 159, `H(1,2)` bits 40 and 80, and `T(1,1)` bit 40.

The target's first 6,428 bytes still suffice to reconstruct the exact 7,812-byte faulted target
signature. The honest verifier accepts it. All three WOTS counters remain the smallest qualifying
counters. This result lowers the target requirement from a persistent fault to one transient
fault. The earlier pool still requires repeatable or persistent fault exposures.

## 2026-12-07 — All-transient APDU forgery

Replaced the APDU discovery pool's persistent faults with one-shot midpoint faults. The control
attempts ten distinct-message pool faults. Nine produce verifier-valid signatures. Together with
one honest signature, those transcripts have minimum top-WOTS digit sum 45.

An exact minimizer selects five transcripts: the honest signature, `H(1,2)` occurrence 64 at bits
0 and 40, and `T(1,1)` occurrence 64 at bits 80 and 159. The pool takes 3,254 position probes. A
target position appears after 28 more probes. The 21st target-fault probe uses `H(1,2)` occurrence
64 at bit 20.

The 6,428-byte target prefix again completes the exact faulted target signature. The honest
verifier accepts it, and all three WOTS counters are minimal. The complete exact-handler schedule
now needs one honest signature and five transiently faulted operations. It needs no persistent
fault.

Expanded the transient discovery pool from ten to twenty attempted faults across more H and T bit
positions. Nineteen candidates verified, and the aggregate minimum digit sum fell from 45 to 13.
Exact minimization still needed five pool transcripts. That schedule needed five faulted pool
operations before the target, while the smaller retained schedule needs only four. Restored the
smaller ten-attempt schedule because it demonstrates the lower fault count.

Updated Bonsai issue #56 and kept its `high` label. Posted the correction history at
https://github.com/valargroup/bonsai/issues/56#issuecomment-7476450480, the one-shot target result
at https://github.com/valargroup/bonsai/issues/56#issuecomment-7476735329, and the all-transient
result at https://github.com/valargroup/bonsai/issues/56#issuecomment-7476980687.

Final verification passed:

- all 44 Bonsai unit tests;
- the cache-tag test, three vector tests, zeroization test, and doc tests;
- the corrected CA-02 and CA-08 exact-handler controls;
- the uninstrumented Ledger reference-vector control;
- the release-mode standalone Ledger-stream harness; and
- `python3 check-findings.py | diff -u check-findings-output.json -` with no diff.

## 2026-12-07 — Public recovery of a verifier-invalid WOTS exposure

Stopped discarding the one pool output that ordinary full-signature verification rejects. The
exact APDU test rebuilds the middle root from the ordinary 6,428-byte prefix, public Fill paths,
public key, and declared fault schedule. It requests no `0x2b` leaf pages.

A top-only verifier accepts the rejected output's top WOTS and 16-node path against the public
root. The replay uses no signer state or secret key material. Negative controls mutate the path.
For on-branch H faults, they omit the fault, change the occurrence, or change the bit. Each
applicable negative control produces a different root.

The sampled pool now contains one honest transcript and ten faulted transcripts. One faulted
transcript is invalid as a complete signature. Its top WOTS remains usable. The aggregate minimum
digit sum falls from 45 to 37. The first covered target moves from H bit 20 to H bit 2. An exact
five-transcript cover uses five faulted pool outputs, including the invalid output, and no honest
output. The final forged signature equals the faulted target and verifies.

This schedule needs five pool faults and one target fault. The earlier all-valid schedule needs
four pool faults and one target fault. The new result changes exposure accounting, but it does not
reduce the lowest demonstrated physical fault count.

Verification passed for all three CA-02/CA-08 exact-handler controls, the uninstrumented reference
vector, the release-mode standalone harness, the evidence checker snapshot, formatting, and
whitespace checks. The full prototype host suite still reports its ten known failures for the
unfinished production fixes, including whole-candidate release, arbitrary message lengths, and
secret and piece-buffer wiping. Seven compatible tests pass.

## 2026-12-07 — Expanded midpoint pool

Replaced the chronological subset search in the standalone harness with an exact target-specific
set-cover solver. The solver removes only cost-dominated masks. It branches on the rarest uncovered
chain and memoizes the uncovered mask with the remaining slot count. The first satisfiable
cardinality proves the minimum. Within that cardinality, it minimizes the number of faulted source
transcripts. The solver reproduces the existing five-transcript result before the expansion.

Fixed the earlier `H(1,2)` occurrence-64 bit-20 target. Enumerated all 160 H bits and all 160 T
bits at occurrence 64. Each discovery uses a distinct external message at the same top address.
Discovery stops after the middle Fill. It releases 6,428 signature bytes, 64 tag bytes, and the
two-byte selector. It releases no top-WOTS chain values and requests no leaf pages.

One H bit-20 discovery reproduces the target's exact internal WOTS message. Excluded that schedule
as the existing splice case. The remaining 319 internal messages are pairwise distinct and differ
from the target.

The exact minimum is four transcripts: H bits 0, 8, and 52, and T bit 97. Fresh full replays of
those schedules release the four top-WOTS transcripts. They complete the target prefix. The
assembled signature equals the target oracle and verifies. All four selected complete signatures
also pass ordinary verification.

The forgery composition uses four source faults and one target fault. The complete search uses 320
discovery fault attempts, four replay faults, and one target fault. Position screening reaches the
last selected source after 146,220 computations. Including replay and target operations gives
146,225 modeled Start calls. The harness computes the screening positions directly, so the next
exact-handler pass must exercise and charge those Start calls.

Reran the three exact-handler CA-02/CA-08 controls, the uninstrumented reference vector, the
standard release harness, the expanded release harness, formatting, whitespace checks, and the
complete evidence snapshot comparison. All applicable checks passed.

## 2026-12-07 — Endpoint occurrence expansion

Sampled H and T occurrences 0 and 127 at bits 0, 40, 80, 120, and 159. All 20 schedules changed
the internal top-WOTS message. An exact four-source cover completed the fixed midpoint target. The
sample required 20 discovery faults, four selected replays, and one target fault.

Expanded both endpoint occurrences across all 160 H and T output bits. All 640 schedules changed
the internal top-WOTS message. Two T schedule pairs produced duplicate internal roots. The harness
deduplicated those roots before optimization and retained 638 candidates.

The exact solver proved a three-source minimum. It selected H occurrence 0 bit 46 at iteration
17,575, H occurrence 127 bit 83 at iteration 189,310, and T occurrence 127 bit 141 at iteration
301,839. One selected complete source is verifier-invalid. Its top WOTS verifies against the
publicly reconstructed internal root.

Fresh replay of all three sources completed the fixed H occurrence-64 bit-20 target prefix. The
assembled signature equals the faulted target oracle and verifies. The final composition uses four
faults. Full search accounting is 640 discovery faults, three replay faults, one target fault,
310,308 position computations, 310,312 modeled Start calls, and 2,622,646 public counter probes.

## 2026-12-07 — Full target-grid search

Built an exact one- and two-source solver for the 638 distinct endpoint roots. The solver indexes
each source by chain and target digit. It classifies a one-source cover by intersecting all 53
chain bitsets. It classifies a two-source cover by choosing the rarest chain and intersecting every
possible partner for each source that covers that chain.

Corrected the public T-fault oracle before using it. T occurrence 0 is the selected WOTS leaf.
Later T occurrences enumerate the other leaves in ascending order and skip the selected leaf. A
separate oracle mode matches direct signer captures for H and T occurrences 0, 64, and 127.

Kept oracle signatures out of the attack trace. A distinct same-tree base operation supplies all
128 public leaves and the public path, then stops before the top WOTS. The target-grid scan derives
all 40,960 H/T roots from those public values. It releases one target prefix only after choosing a
control.

The scan finds 638 equal-root aliases. Of those aliases, 477 have verifier-compatible returned
prefixes. One source suffix plus one target prefix verifies with two faulted operations. This is a
CA-02 stream splice because both operations use the same internal root.

The other 40,322 targets differ from every source root. The exact solver finds no one- or
two-source cover. It also finds no one- or two-source cover among the 39,043 verifier-compatible
new-root prefixes. This scoped negative result leaves the three-source endpoint cover as the
lowest demonstrated new-root cover at this stage.

Added every occurrence-64 H/T source schedule to the endpoint pool. The combined 960 schedules
produce 958 distinct roots. The exact scan finds no one- or two-source cover among 40,002 new
target roots or their 38,723 verifier-compatible prefixes. Position screening reaches the last
source after 495,831 computations.

The complete evidence checker and the byte-for-byte snapshot comparison passed. They reran the
standard splice, midpoint expansion, endpoint expansion, six-schedule public oracle, full target
grid, combined-source target grid, exact command-handler controls, and 310,308-call APDU screening
property.

## 2026-12-07 — Complete public-root source universe

Enumerated every H occurrence and bit and every T leaf and bit at one public middle tree. The
40,960 modeled schedules produce 40,960 distinct roots. The host derives them from public leaf
pages and performs 168,989,329 canonical-counter probes. It releases no source top-WOTS bytes
during enumeration.

The discovery run excluded each target's identical root. A parallel exact scan found a
verifier-compatible T leaf-127 bit-36 target with a two-source cover. Converted that result into a
deterministic regression. The exact solver proves that one source does not suffice and selects H
occurrence 54 bit 58 plus T leaf 74 bit 24.

Fresh replays at iterations 0 and 551 release the two selected top-WOTS transcripts. Both complete
source signatures pass ordinary verification. One T occurrence-127 bit-36 target prefix at
iteration 3,281 completes a canonical verifier-valid signature. The new composition uses three
faulted operations. Position screening uses 3,282 computations. A conservative separate-call
model uses 3,286 Start calls.

Hardened the regression against oracle contamination. It copies the public top path, zeros the
complete software target signature, and asserts that both selected source roots differ from the
target root before replay.

## 2026-12-07 — Exact handler reproduction of the complete-root result

Added the fixed three-operation construction to the prototype APDU host adapter. The handler
releases complete faulted source signatures for H occurrence 54 bit 58 at iteration 0 and T
occurrence 74 bit 24 at iteration 551. Both signatures pass ordinary verification.

The target uses T occurrence 127 bit 36 at iteration 3,281. The handler releases only its first
6,428 bytes. Public reconstruction produces a root that differs from both source roots. A local
search finds the smallest qualifying target counter after 225 probes. The two sources cover every
target chain, while each source alone misses at least one chain.

The regression copies only the target's public top authentication path from the software oracle.
It zeros every other oracle-signature byte before the handler operations. The assembled signature
passes the independent verifier after two source faults and one target fault. The focused test
passes. Durable production charging, the Ledger SDK transport, approval UI, physical fault
feasibility, and the Custody adapter remain open.

The complete evidence checker passed after the handler regression landed. It reproduced every
saved splice, midpoint, endpoint, target-grid, complete-source, model, and command-handler result.
The APDU-only snapshot comparison also passed after replaying the 310,308-call screening control.

## 2026-12-07 — Regular key and top-address context matrix

Added a controlled three-cell matrix. K0/A0 preserves the original top-WOTS address 357. K0/A1
changes only the address to 83. K1/A0 changes only the fixture key while retaining numeric address
357. Public-tree acquisition uses a message distinct from both source replays and the target.

The predeclared T leaf-127 bit-36 target keeps its exact two-source cover only in K0/A0. K0/A1 and
K1/A0 return no one- or two-source cover after excluding the target root. This closes the stronger
but unsupported hypothesis that the original fault labels transfer unchanged.

Ran a separate complete target-grid search in both new contexts. Each scan checks all 40,960 roots
and 39,520 verifier-compatible prefixes. Each context has zero one-source targets and exactly one
two-source target. K0/A1 selects H occurrence 110 bit 80, covered by T leaf 8 bit 10 and T leaf 32
bit 86. K1/A0 selects T leaf 7 bit 23, covered by H occurrence 20 bit 33 and H occurrence 31 bit 7.

Fresh replays verify both selected constructions. Both source signatures pass ordinary
verification. Each assembled signature uses two source faults and one target-prefix fault. The
software target oracle is zeroed after copying the public top path in every cell.

The context evidence check then reproduced both JSON artifacts byte for byte. It reran the
three-cell fixed-target matrix, both complete 40,960-target scans, and both fresh selected-source
replays. The original K0/A0 full-source artifact also remained byte-identical after the shared
source-enumeration refactor.

## 2026-12-07 — Custody complete semantic universe

Added a test-only Custody semantic-oracle harness. The harness screens deterministic fixture
messages until four messages share one 16-bit top-WOTS address. It found the fourth message after
11,371 Start-equivalent computations at top leaf 18,475.

Ran `cargo test --release --locked --offline custody_complete_semantic_source_universe --
--ignored --nocapture`. The exhaustive run finished in 2,806.08 seconds. It enumerated 81,760 H/T
schedules and produced 81,760 distinct roots with no duplicates. It scanned 80,320
verifier-compatible targets. It found no one-source target and 14 two-source targets.

The deterministic selected target is H height 1, node 83, bit 102. The two selected sources are H
height 5, node 6, bit 5 and H height 7, node 0, bit 92. Their fixture iterations are 4,585 and
5,255. The target iteration is 11,370. The semantic composition uses two source transcripts and
one faulted target prefix. The assembled signature passes independent verification.

This result uses private test state. It does not use a Custody adapter or prove that a host can
obtain all 256 middle leaves or partial target bytes. Added exact source assertions, the stable
`custody-semantic-output.json` artifact, and `check-custody-semantic.py`. The default checker
passed. The release test compiled after the assertions were frozen. A second exhaustive run
remains optional evidence; the completed run is the current runtime evidence.

## 2026-12-07 — Custody ordinary-signature public-tree bridge

Corrected the earlier assumption that a dedicated Custody adapter must export all 256 middle
leaves. Verification of one ordinary complete signature reconstructs its selected middle WOTS
public key. The first middle authentication-path node supplies the adjacent sibling leaf. One
signature therefore exposes one of 128 adjacent-leaf pair classes.

Added `custody_complete_signatures_expose_selected_semantic_nodes`. The focused control finds a
target path at fixture iteration 471,449 and middle leaf 165. It finds a source path at iteration
1,270,670 and middle leaf 229. The scan uses 1,270,671 position probes. Those two complete
signatures expose all three H nodes in the frozen semantic composition. Their public fault-root
derivations match the private oracle. The two source digit vectors still cover the target. The
test passed in 1.15 seconds.

Added `custody_complete_signatures_reconstruct_middle_tree`. The deterministic scan collects all
128 pair classes after 53,491,150 modeled top-selector Starts and 846 position-revealing prefix
attempts. The test computes positions through the private fixture oracle; it does not execute those
APDUs or approvals.
It completes 128 acquisition signatures. The reconstructed 256 leaves and 255 internal nodes match
the private tree byte-for-byte. Every acquisition signature carries the same honest top-WOTS
suffix. The test passed in 36.29 seconds.

The uniform coupon model expects 695.442828 matching-top signatures and 45,576,541.166 Starts.
That expected count consumes 16.9785847% of the `2^28` Custody lifetime budget. The deterministic
fixture consumes 19.9270062%. Every Start must receive a durable charge.

This bridge removes the leaf-export requirement. It does not expose a faulted source transcript or
the faulted target prefix. The remaining Custody transport test must prove that whole-candidate
release withholds both classes of bytes.

## 2026-12-07 — Public target path removes the target device fault

Reclassified the complete-root CA-08 trace after inspecting how the target prefix is built. The
target hook changes only public middle authentication-path data. The target top WOTS never leaves
the device in the partial operation.

Added `regular_middle_path_with_public_t_fault` to the exact handler tests. The host starts target
iteration 3,281 without a fault, retains its honest 6,428-byte prefix, and reads all 2,560 Regular
middle-leaf bytes through LeafPage. It flips T leaf 127 bit 36 in its public copy and rebuilds the
middle path.

The publicly changed prefix equals the earlier faulted target prefix byte-for-byte. Replacing the
target prefix in the assembled signature leaves the forged signature byte-identical. The honest
verifier accepts it. The focused exact-handler test passed in 0.97 seconds, and
`check-two-source-public-target.py --run` reproduced the stable artifact.

The normalized final trace uses two device faults across three signing operations. Both faults
produce complete source signatures that ordinary verification accepts. The target operation is an
honest partial stream. The host performs one offline public-path mutation. Older artifact fields
that report one target fault describe the experiment hook, not the minimum attack requirement.

## 2026-12-07 — Ledger errors preserve the active candidate

Audited the prototype command handler after the CA-08 correction. Decode, length, path, cache, and
counter-search errors can return without closing the active stream. A send failure also advances
the stream before the transport reports whether the frame left.

Added two exact-handler negative controls. The first streams 6,428 bytes, makes the top-layer
counter search fail with `0x6985`, and then calls `Next` again. The retry releases the first 255
bytes of the previously failed WOTS piece and completes the exact 7,812-byte reference signature.
The second releases the randomizer, sends a repeated top-path command that fails with `0x6a80`,
and then receives the exact next FORS piece from the same candidate. Both focused release tests
pass. These errors do not create a different transcript by themselves, but they preserve a
candidate after policy code reports failure.

Added an eleven-case rejected-command matrix. It covers instruction decoding, parameters, length,
malformed `Start` and `Setup`, repeated paths, bad cache data, wrong-state public-data requests,
and unexpected request data. Every error preserves the stream, and the following `Next` releases
the exact next FORS piece. The focused matrix passes in 0.60 seconds.

Added CA-PT-24. The fixed state machine must make every non-OK command or transport result terminal
for the active candidate. An authenticated retry may return one cached complete signature, but it
must not resume signer computation or release a later chunk.

## 2026-12-07 — Adaptive counter removes the target path mutation

Extended `actual-splice` with a complete honest-root counter search. The harness derives all
40,960 public H/T source roots and builds the exact two-source index. It keeps the target's middle
root and authentication path honest. It then scans qualifying counters and selects the source pair
after deriving each digit vector.

The first two-source hit is counter 8,320,977. The honest signer uses counter 3,559. The search
checks 8,320,978 logical counters, evaluates 8,388,608 counters in parallel batches, and sees
1,952 qualifying counters before the hit. No one-source hit appears first.

The selected sources are T leaf 5 bit 25 at fixture iteration 0 and T leaf 55 bit 134 at iteration
551. Both complete faulted source signatures pass ordinary verification. Their top-WOTS chain
values complete the honest 6,428-byte target prefix at iteration 3,281. Ordinary verification
accepts the assembled signature. `is_canonical` rejects it because the counter is non-minimal.

The normalized trace uses two source device faults, zero target device faults, and zero path
mutations. The harness uses modeled faults and the copied Ledger stream implementation. It does
not exercise physical fault injection, the Ledger SDK transport, or an approval UI. Saved
`honest-root-noncanonical-output.json` and added
`check-honest-root-counter.py`.

Ported the selected trace through the exact prototype APDU handler. The handler releases both
complete faulted source signatures and only the target's honest 6,428-byte prefix. The host keeps
the target path unchanged, assembles counter 8,320,977, passes ordinary verification, and fails
canonicality. The focused release test passes in 0.96 seconds. Saved
`honest-root-noncanonical-apdu-output.json`.

Classified the result against the existing attack set. CA-02 is cheaper for an honest target root:
an earlier honest signature at the same top-WOTS address already supplies the identical canonical
suffix and needs no source fault. The adaptive result remains evidence that signer-side
canonicality cannot repair a partial-release interface.

The frozen artifact SHA-256 is
`ab865c2584b6c654f9d7ded3df921f0c03da69a115c2435d76eea2f791b6119b`. The APDU artifact SHA-256
is `20ea059d481510e1a7f122f64c333106a95919ba9cca282b2239162c6f0d6c60`. The focused checker,
its APDU rerun, JSON validation, Python compilation, Rust formatting, and release `cargo check`
pass. The two new
APDU error-state controls also pass in 0.15 seconds. The complete `check-findings.py` suite was not
rerun after these focused additions.

## 2026-12-07 — Honest-plus-one-fault search

Added the exact honest-partner predicate. For each target vector, it intersects fault-source
bitsets only on chains that the honest transcript does not cover. It excludes the target's
identical source root and removes strict one-source covers.

Scanned all 40,960 canonical public roots. Of these, 39,520 can supply a verifier-compatible public
target path. The scan finds zero honest-plus-one-fault covers. A separate bounded run checks
counters 0 through 1,000,000 for the fixed T leaf-127 bit-36 target. It sees 250 qualifying
counters and no later match. Saved `honest-plus-one-fault-search-output.json`. This artifact makes
no forgery claim.

Added a reproducible fixed-sum model. Coordinatewise cover with equal digit sums forces an exact
53-digit match, so a strict one-source cover cannot occur. The model counts about `2^147.984`
valid vectors and estimates a shared-honest 40,960-source union probability of `2^-28.814` per
qualifying vector. Including counter qualification puts the expected first multi-root one-fault
hit near `2^40.830` raw evaluations. The full grid has about 90 expected hits under the model.
No implementation search has confirmed one. Saved `one-fault-feasibility-model.json`.

The bounded search artifact SHA-256 is
`e1f5dc7dc32b159dfa810d1f4865fd3a325c186d02c4744d44fb2a1bc9c69c75`. The model artifact
SHA-256 is `267f3e54fdddc5489bfdb2b20f236f33dce68cbb00087e295876a5487cb592c7`.
The deterministic model rerun matches byte-for-byte in about 11.2 seconds. The focused bounded
search checker and the consolidated evidence function pass.

Added a concrete-pool coverage counter. It computes every source box exactly, inserts boxes by
descending coverage into an ordered multi-valued decision diagram, and checks a three-free-digit
model exhaustively. The real diagram reaches its two-million-node cap after 20 Pareto minima, so
the result is an interval rather than an exact union count.

The represented all-box union is `3.859815141661228e-10`. The exact fleet predicate removes one
target-alias box and honest/source endpoint vectors. Conservatively subtracting the largest box and
40,960 endpoints proves a fleet lower bound of `3.0013416839425667e-10`. A Hunter star
spanning-tree calculation proves an upper bound of `2.2891265397873966e-9`. Under independent hash
outputs, those bounds put the expected first multi-root hit between `2^40.718` and `2^43.649` raw
evaluations. Saved
`honest-fault-concrete-coverage-output.json`. The focused checker passes. The deterministic
ten-vector control includes the honest canonical vector at counter 3,559 and is explicitly not an
estimator.

`check-honest-fault-concrete-coverage.py --run` reproduced the frozen artifact and its SHA-256
`546e225773c0cfee40e2774d1ce313c9cb1226df5ca4794de711b54a52edd9be`.

## 2026-12-07 — Multi-root honest-plus-one-fault benchmark

Added a deterministic multi-root search mode for CA-PT-25. The mode deduplicates and sorts 39,520
verifier-compatible target roots by root bytes. It excludes every source alias whose root matches
the target. The optimized partner lookup cross-checks its first 16 qualifying cells against a
direct scan of all 40,960 source vectors.

The frozen rectangle covers roots `[0, 64)` and counters `[0, 1,600,000)`. It exhausts 102,400,000
cells, sees 24,699 qualifying counters, and finds no hit. The search takes 14.444248 seconds after
41.813089 seconds of deterministic source derivation. It sustains 7,089,327.124 cells per second.
At that rate, the corrected `2^40.718` through `2^43.649` first-hit interval takes about 2.95
through 22.52 days on one equivalent CPU core.

Saved `multi-root-honest-fault-search-output.json` and added
`check-multi-root-honest-fault.py`. The artifact makes no forgery claim. The mode does not write
durable fleet checkpoints. A complete distributed search still needs a revision-bound manifest,
executable hash, complete-cell shard proof, atomic checkpoints, and fresh replay for every hit.

The coverage interval predicts only about `9.55e-6` through `5.66e-5` hits in the frozen rectangle.
The zero-hit result is expected and does not lower the modeled full-grid risk.

The focused multi-root, bounded one-fault, concrete-coverage, formatting, and release-compilation
checks pass. The consolidated `check-findings.py` replay made progress through several exhaustive
context derivations without an assertion failure. I stopped it after the long historical replay
exceeded 15 minutes. The frozen consolidated output was not refreshed.

## 2026-12-07 — CA-PT-25 durable fleet gate

Added a global fleet-search mode over 39,520 sorted target roots and every `u32` counter. The domain
contains 169,737,107,537,920 cells. Overflow-safe `u128` q/Q arithmetic partitions the domain into
contiguous half-open shards without gaps or overlaps.

Added a V2 manifest that binds the exact executable, generated scheme sources, public key,
operation identities, honest transcript, complete source table, all schedule aliases, sorted target
table, and predicate version. Added checksummed V2 checkpoints with atomic file replacement and
directory synchronization. A checkpoint stores a durable hit marker so a crash cannot advance past
an unreported hit. Resume replays a stored hit before reporting it.

The pure self-test passes checksum and metadata rejection, hit-marker validation, partition
coverage, global boundaries, `u128` arithmetic, and `u32::MAX`. The full-table dry gate constructs
the complete manifest without scanning a counter. An on-disk first-cell shard scans one cell and
atomically checkpoints it. A second process loads that checkpoint and scans zero new cells. The
last-cell shard scans root 39,519 at counter `u32::MAX`. Neither boundary cell qualifies.

Saved `ca-pt-25-fleet-gate-output.json`, two boundary checkpoints, and
`check-ca-pt-25-fleet-gate.py`. The full counter search did not run. No real hit exists yet to
exercise the cryptographic hit-resume branch.

Ran shard 1 of 1,657,588 over global cells `[102,400,058, 204,800,116)`. The shard scans
102,400,058 cells for target root 0 at higher counters, sees 24,792 qualifying counters, and finds
no match. It writes a checksummed final checkpoint. A second process loads that checkpoint and scans
zero new cells. The shard does not overlap the earlier root-0 benchmark interval.

