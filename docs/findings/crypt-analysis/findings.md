# Confirmed findings

## Candidate inventory

| Component | Reviewed revision | Observed behavior |
|---|---:|---|
| Checked and wiping software signer | `bonsai.port-erase` at `78ead4e80e138c38a45c0dac819db38a76ee9c97` | Version 0.4.0. Two computations, byte comparison, verification, minimal-counter check, final key-material check, and wiping candidate buffers. |
| Current BLAKE2 Ledger fixture | `bonsai.port-erase` at `78ead4e80e138c38a45c0dac819db38a76ee9c97` | Streams one signature piece at a time and lets `Start` replace an unfinished stream. It uses public fixture seeds. |
| Current wallet budget branch | `wallet-libraries.budget-share` at `1fc8dcca9de18490d723bf05f5e9a9a69e8f4a87` | Charges a database-local copy share before signing. It uses `zpq-blake2-160` 0.3.0. |
| Current Keystone prototype | `keystone3-firmware.bf` at `5d275ae3e4c82f3d91b0257ad954ea4a5b381ee6` | Uses `zpq-sha2-160` 0.2.0 and has no durable device budget. |

## CA-01 — Consumers still call an unchecked Bonsai release

Status: high priority before deployment  
Confidence: high

The wallet budget branch pins `zpq-blake2-160` 0.3.0 in
`wallet-libraries.budget-share/zakura/pq-keys/Cargo.toml:24`. Tag
`0586ab1e776a26ae64183954785c61117c2a7c9e` implements `SigningKey::sign` as one call to
`sign_choosing`. It performs no second computation, comparison, verification, or canonicality
check. The wallet wrapper calls that API in
`wallet-libraries.budget-share/zakura/pq-keys/src/bonsai.rs:48-54`.

The Keystone Bonsai app also pins `zpq-sha2-160` 0.2.0 in
`keystone3-firmware.bf/rust/apps/zcash_bonsai/Cargo.toml:8`.

A malicious RPC cannot cause a computation fault under normal computational integrity. If a fault
or implementation error creates a verifier-valid wrong-node or later-counter candidate, these
consumers release it. The RPC can retain the candidate even when it never broadcasts the
transaction.

The negative control at the checked candidate confirms the impact. Sixteen modeled fault-site
classes produce a distinct verifier-valid signature under a single unchecked computation. The
checked signer withholds each modeled single-pass fault.

Required fix:

- Pin every consumer to the reviewed checked and wiping signer.
- Make the checked API the only production signing symbol.
- Bind the dependency commit or release checksum into the release manifest.
- Run fault injection through each consumer adapter and assert that the external sink receives
  zero bytes on every error.

## CA-02 — The Ledger signing stream lets the host complete abandoned signatures

Status: high priority if ported to real keys; not an asset exploit in the public fixture  
Confidence: high

Tracker: https://github.com/valargroup/bonsai/issues/60

The current BLAKE2 Ledger fixture accepts a host-selected 32-bit iteration, maps it to one of
`2^32` fixture messages, and returns its selected top leaf from `Start` at
`bonsai.port-erase/ledger/src/main.rs:187-192`. After path validation, it returns the 20-byte
randomizer as the first signature piece at `bonsai.port-erase/ledger/src/scheme.rs:614-633`. The
host can derive the full 23-bit Regular position from the public key, message, and randomizer.

`Signer::start` replaces an unfinished stream at `bonsai.port-erase/ledger/src/sign.rs:85-94`. The
signer has no budget or operation state in `bonsai.port-erase/ledger/src/sign.rs:9-18`. The host can
therefore restart after learning the top leaf, after learning the randomizer, or after any later
piece.

The fixture host appends every returned chunk immediately at
`bonsai.port-erase/host/sign_fixture.py:65-75`. A later error or restart cannot retract those bytes.

Each completed XMSS WOTS reduces how much of the position must match an earlier signature. The
host can obtain the following authentication path as public cache data. The remaining secret
suffix signs a fixed subtree root. Bonsai's deterministic counter rule makes that suffix
byte-identical whenever its WOTS address and signed root match.

| Last secret-dependent piece | Stream offset | Public bridge | Earlier secret suffix must match | Live bits to screen | Expected `Start` probes |
|---|---:|---|---|---:|---:|
| All FORS proofs | 3,980 | None | Full position `J` | 23 | `2^23` |
| Bottom WOTS | 5,044 | Target bottom path, 160 bytes | Upper position `J >> 8` | 16 | `2^16` |
| Middle WOTS | 6,268 | Target middle path, 160 bytes | Top leaf `J >> 16` | 9 | `2^9` |
| Top WOTS | 7,492 | Target top path, 320 bytes | None | 0 | 1 |

The expected `Start` probes in this table assume one fixed earlier signature. They are not
multi-target costs. With `b` retained signatures and `n` live position bits, a fresh target matches
at least one retained suffix with probability `1 - (1 - 2^-n)^b`.

| Position match | Fixed-base probes | Median birthday sessions | Expected birthday sessions |
|---|---:|---:|---:|
| Full `J`, 23 bits | 8,388,608 | 3,411 | 3,630.65 |
| `J >> 8`, 16 bits | 65,536 | 302 | 321.52 |
| `J >> 16`, 9 bits | 512 | 27 | 29.03 |

The birthday interpretation requires every earlier session to yield a usable complete suffix. A
correct precharge burns one unit for every base and every fresh target `Start`. A whole-candidate
release barrier removes the partial-target splice even when the positions collide. The signing
budget must still count every off-chain complete signature.

For the middle-layer splice, the host keeps a public signature with top leaf `L`. It calls `Start`
on new messages until the returned top leaf is `L`, which takes 512 calls on average. It then
drains through byte 6,268. The cache protocol supplies the target's 160-byte public middle path.
The host then appends the earlier signature's 1,384-byte top WOTS and path suffix. The resulting
signature verifies for the new message even though the device never released that message's
complete signature.

The last cut needs no earlier signature. The device has already released every secret-dependent
field at byte 7,492. The remaining 320 bytes are the public top authentication path that the host
computed and supplied before reading the stream. The host can append that path after aborting.

This is a system-level forgery across a partial-signing interface. The standard scheme game gives
the attacker complete signatures, not arbitrary prefixes. The wallet and device must therefore
include the streaming state machine in their security claim.

`actual-splice` imports the BLAKE2 Ledger stream from the checked candidate and verifies every
assembled signature with `zpq-blake2-160`. It verifies all four cuts in the table. For the two
lower paths, it replays a cache certificate from the earlier operation with the target's public
path. It found an exact-position collision after 4,974 deterministic fixture messages, a shared
upper position after 219, and a shared top leaf after 18. For each cut, the harness requested only
the target prefix, appended the earlier suffix, and passed verification. At the final cut it
appended the host-supplied public path. It never requested any target suffix.

The Ledger host-test adapter at `481cf92ab3647d133a0dc57f43d61142cc2440fb` now runs the same
four cuts through the prototype's copied `Instruction` decoder and `handle_apdu`. All four create
the exact target signature. A second control runs all five WOTS chunk cuts in all three layers.
All 15 create the exact target signature. Each command returns the expected success status and
reply bytes before the host assembles the retained prefix and earlier suffix.

This adapter covers instruction decoding, P1/P2 and data-length handling, status words, response
framing, cache commands, and stream replacement in the host SDK stub. It does not cover the real
USB transport, the Ledger SDK communication loop, Speculos, or a user-approval UI. The fixture has
no approval UI.

The cache certificate binds the public key, layer, tree number, and computed tree root. It does
not bind a leaf or signing operation. A certificate from one operation therefore authenticates a
different leaf's public path in a later operation within the same tree. The harness verifies this
cross-session replay in both lower layers. This behavior is valid for public cache data, but it
means the cache cannot provide operation isolation or authorization.

Seven negative controls reject a wrong layer, changed path, changed tag, replay after consumption,
replay before WOTS, wrong tree, and replay after cache-secret rotation. No cache-only wrong-root
acceptance appeared under the MAC and parent-hash assumptions. The confirmed attack still uses
the valid same-tree replay to bridge from a target WOTS value to an earlier secret suffix.

The device emits each 1,064-byte WOTS value in APDU chunks of 255, 255, 255, 255, and 44 bytes.
The harness now checks every chunk boundary in all three WOTS layers. Every boundary splices under
the address condition that already applies at the preceding layer boundary. An internal WOTS cut
does not remove any required address bits. It can only require more equal WOTS digits when the
signed WOTS message differs.

A cut inside FORS is also dominated. A prior FORS piece needs the same full FORS address and the
same selected 10-bit leaf for that tree. Before the last of 18 trees, replacing each remaining
piece adds another 10-bit equality condition beyond the 23-bit position match. The cheapest FORS
cut is therefore the existing cut after all proofs, under the usual hash and digest independence
assumptions.

`multi-target-screening.py` reproduces the fixed-base and multi-target figures. The current 0.4.0
fixture found its first exact-position, upper-position, and top-leaf collisions after 4,974, 219,
and 18 sessions. Their cumulative birthday probabilities are 0.7711, 0.3056, and 0.2609. These observed
points are consistent with the uniform-bucket model and do not replace its expected costs.

The checked candidate uses ARM assembly for its device BLAKE2 compression. The host harness copies
the Ledger source and substitutes its portable Rust implementation of the same BLAKE2 rounds. It
does not replace the stream or signing state machines. The independent checked verifier accepts
each assembled signature.

The earlier reduced FORS model remains valid but is dominated. At one fixed position, 4,096 FORS
transcripts cover a fresh digest with probability `0.7174282433597033`. That route needs about
`2^35` screened starts. Layer-boundary splicing reduces the attack to `2^9` starts, or one stream
when the host drains through the top WOTS value.

The current code uses public deterministic fixture seeds. The finding applies to the production
protocol design, not current assets.

The checked software signer does not protect this stream. The Ledger crate compiles its own
specialized signer and does not call the two-computation comparison, whole-signature verification,
canonical-counter check, or final key-material check in `bonsai.port-erase/src/sign.rs`. It releases
the first computation piece by piece.

A durable precharge makes each abandoned stream count against the lifetime budget. It does not
make a faulted stream safe. The device must finish the whole candidate release barrier before it
returns any secret-dependent piece. Otherwise a malicious host can retain a faulted prefix even if
a later comparison or error rejects the operation.

This attack requires control of the wallet-to-device signing transport. A remote `lightwalletd`
RPC does not receive the streamed pieces. It only receives a complete raw transaction when the
wallet calls `SendTransaction`. The remote RPC can retain that complete signature and refuse to
broadcast it, but the wallet already charges the signature before signing and keeps the charge
after failed broadcast. An exact broadcast retry returns the stored bytes without signing again.

A remote RPC reaches this attack only if another wallet interface forwards partial signer output,
or if RPC-controlled failure handling causes uncharged device restarts. That composition requires
its own end-to-end property test.

Required fix:

- Authenticate and approve the exact transaction before `Start` or any selector leaves the device.
- Reserve and burn one durable signing unit before `Start` computes or returns the selected leaf.
- Count every abort, disconnect, invalid path, cache error, and transport error.
- Bind the reservation to the exact approved message and public key.
- Permit retry only through an authenticated operation ID that returns byte-identical cached data.
- Buffer the candidate on-device and complete both computations, comparison, verification,
  canonical-counter checks, and final key checks before releasing any signature piece.
- Treat the first returned selector or signature byte as an irrevocable exposure for budget
  accounting even after the complete release barrier lands.

## CA-03 — Copy shares do not enforce the key-wide budget

Status: high priority for the current lifetime claim  
Confidence: high

Tracker: https://github.com/zakura-core/wallet-libraries/issues/487

The wallet branch commits each local charge before it calls the signer. It correctly keeps charges
after signer failure, lost replies, cancellation, expiry, and failed broadcast.

The same design explicitly gives a restored seed, imported wallet, reinstalled wallet, copied
database, or restored backup a new share. See
`wallet-libraries.budget-share/zakura/pq-keys/src/policy.rs:30-50` and
`wallet-libraries.budget-share/librustzcash/zcash_client_sqlite/src/wallet/pq_transparent/budget.rs:16-23`.
The test `a_restored_copy_gets_a_fresh_share` makes this behavior normative.

A malicious RPC alone cannot clone or restore a wallet. Malware, a compromised host, a backup
rollback, or repeated seed import can create more than the assumed number of shares. The design
therefore does not prove the stated `2^21` Regular or `2^28` HighVolume key-wide limit.

The policy divides each key-wide budget into 16 shares. A Regular copy may make `2^17`
signatures. A HighVolume copy may make `2^24`. The seventeenth fresh copy exceeds the stated
key-wide budget if every copy exhausts its share.

`copy-share-risk.py` applies Bonsai's expected FORS coverage model to these shares. Regular crosses
below 160 expected security bits at 23 exhausted copies. HighVolume crosses below 160 bits at 28
exhausted copies. At 128 exhausted copies, the model gives 141.63 bits for Regular and 147.76 bits
for HighVolume. These figures describe the model, not a complete unforgeability proof or the cost
of making users approve that many signatures.

A malicious broadcast RPC can retain every complete transaction that reaches `SendTransaction`
and omit it from the chain. It still cannot exhaust fresh copy shares without another component
authorizing distinct signatures. The dangerous composition is an automated or compromised signer
plus restore, rollback, or clone. On-chain signature counts cannot detect that composition.

Required decision:

- Implement one non-rewindable owner per public key; or
- state and quantify a bounded-copy assumption in the security claim, then enforce that bound.

The current statement says that copy count has no limit. That statement cannot support a finite
key-wide budget.

## CA-04 — PR #25 closes heap remanence, not remote RPC access

Status: fixed for named heap buffers; platform residual remains  
Confidence: high

The checked and wiping candidate keeps both computed signatures in wiping buffers and copies one
result only after every release check. Its error variants carry no candidate bytes. The allocator
test verifies that freed signature buffers and seed boxes read as zeros.

PR #25 also documents stack values that Rust moves or that hash compression functions retain. A
remote RPC cannot normally read those values. A memory-disclosure bug, DMA access, crash dump, or
local process compromise can.

Required follow-up:

- Run platform-specific remanence tests on each shipped device and software target.
- Keep crash dumps, logs, tracing, allocator diagnostics, and swap outside the signer boundary.
- Treat a memory-read adversary as a separate threat model.

Reference: https://github.com/valargroup/bonsai/pull/25

## CA-05 — The fault tests cover classes, not the full production fault surface

Status: superseded in part by CA-07  
Confidence: high

The checked candidate's main fault test uses one Regular key, one message, one bit selector, and
representative occurrences in each site class. It does not exhaust every occurrence, every bit,
HighVolume behavior, persistent faults, shared-code faults, checker skips, or final-copy and
transport faults.

The local result supports the single transient fault contract. It does not prove the broader
system claim.

## CA-06 — A dependency-only 0.4.0 upgrade changes wallet keys without changing their origin

Status: high priority for dependency upgrade and recovery  
Confidence: high

Tracker: https://github.com/zakura-core/wallet-libraries/issues/488

The current Bonsai candidate is version 0.4.0. It replaces BLAKE2b Merkle parents with BLAKE2s
parents and commits that choice to its secret-derivation parameter block. The change produces new
secret seeds, public roots, and signatures. Its wire format does not carry the revision.

The wallet still pins version 0.3.0. Its provisional ZIP 32 tag contains the wallet derivation
version, scheme code, profile, and network. It does not contain the Bonsai parameter revision. The
only implemented wallet derivation version is 1, and `PqScheme::Bonsai` has one code.

The harness supplies the same three raw key-generation inputs to 0.3.0 and 0.4.0. The two versions
produce different public keys. Each verifier rejects the other version's signature. A dependency-only
upgrade would therefore make seed restoration derive a 0.4.0 public key where the wallet previously
derived a 0.3.0 key. It would not discover or spend the earlier output.

The parameter commitment prevents literal one-time-key reuse across these two revisions. It does
not change the third raw input, the public seed. Instantiating both revisions at the same wallet
origin therefore reuses a public seed across two keys. Bonsai 0.4.0 explicitly requires a fresh
public seed or a derivation path unique to the revision. Shared public seeds also give an attacker
targets from both keys under the same addressed hash functions.

Required fix:

- Assign one immutable Bonsai parameter revision to each wallet derivation version and consensus
  parameter identifier.
- Give 0.4.0 a new wallet derivation tag so all three raw inputs change.
- Store the parameter revision with every provisioned key, signing-budget record, device request,
  and recovery record.
- Keep the 0.3.0 verifier and derivation only if any 0.3.0 output can exist. Never retry another
  revision's verifier after failure.
- Test recovery and signing against fixed vectors for every supported revision.
- Block dependency upgrades when the dependency version, derivation version, consensus parameter,
  and vectors do not change together.

## CA-07 — A repeatable same-site fault defeats the two-computation check

Status: high priority for any fault claim broader than one transient fault per call  
Confidence: high for the modeled paired fault

Tracker: https://github.com/valargroup/bonsai/issues/59

The checked signer computes the signature twice and compares the two byte strings. Its documented
fault contract assumes at most one fault per call. A persistent defect or repeatable physical
fault can affect the corresponding computation site in both passes.

The minimal negative control injects the same bit fault at `Site::F(0, 3)` in both computations.
Both faults fire at the same logical occurrence. The two faulty candidates match, so the byte
comparison passes. Independent verification, the minimal-counter check, and the final key check
also pass. The signer releases a signature that differs from the honest signature, uses the same
randomizer, and verifies for the same message and public key.

The asserted matrix repeats the representative fault across every reached site class in both
profiles. It releases harmful candidates for 13 classes in Regular mode and 11 classes in Custody
mode. The two extra Regular classes are its derived siblings. Top-layer, output-copy, digest,
digit, and path faults at the representative occurrence fail verification or comparison. See
`paired-fault-analysis.md` for the exact matrix and test boundary.

The occurrence-and-bit sample covers the first, middle, and last occurrence and five bits spanning
each 160-bit node. It releases harmful canonical candidates in 135 of 175 Regular schedules and
125 of 165 Custody schedules. Every one of the 24 mode-and-site classes releases in at least five
sampled schedules. The result is not an exhaustive occurrence search, but it rules out an artifact
of the original middle occurrence or bit 5.

The persistent matrix faults every occurrence of one site in both computations and the internal
verifier. The signer releases 14 changed same-randomizer candidates in Regular mode and 12 in
Custody mode. An honest verifier accepts five of the Regular candidates and three of the Custody
candidates. This result shows that the internal verifier does not provide an independent barrier
when it shares the faulted hash implementation and hardware.

An honest verifier rejects the other released persistent-fault candidates. Those bytes still
cross the signer boundary. Each contains a different WOTS transcript at the same address in a
layer that the modeled fault does not touch. The globally invalid candidates therefore still
prove harmful second one-time-key exposures. The review has not yet quantified their contribution
to a complete forgery.

The result proves a harmful second exposure under the same internal one-time-key position. It
reopens the multiple-exposure attack surface. This test does not by itself prove that one paired
fault plus one honest signature gives an immediate full forgery.

The checker-fault controls now cover each software release decision. One wrong-node fault in the
first computation plus a fault that passes the candidate comparison releases a different
canonical, verifier-valid WOTS transcript. Repeating a skipped qualifying counter in both
computations plus a fault that passes canonicality releases a verifier-valid noncanonical second
counter transcript. Paired faults that pass both key-material checks release a stable signature
from changed key state.

The verifier and final copy controls expose two narrower failures. A shared top-tree corruption
plus a verifier-decision fault returns a candidate that the network rejects. A single fault in the
copy after all checks changes the returned bytes. Neither result proves a forgery, but both
disprove an exact-honest-or-zero claim at the software return boundary.

A malicious remote RPC cannot inject this fault through the reviewed interface. The RPC can retain
the released complete signature off-chain. An attacker needs a repeatable device fault, a shared
implementation defect, or another way to corrupt both computations at the same site.

Required fix:

- State the one-transient-fault limit if the design intentionally accepts it.
- Add temporal or implementation diversity so one persistent defect does not affect both passes
  identically.
- Test paired faults, persistent fault schedules, checker faults, and output faults in both
  profiles. Keep the current paired, persistent, checker, and final-copy releases as negative
  controls.
- Keep the whole-candidate release barrier. It blocks partial output but cannot block this complete
  accepted candidate by itself.
- Treat every released paired-fault candidate as a charged exposure even when the transaction
  never reaches the chain.

## CA-08 — A faulted transcript pool completes a streamed signature

Status: high priority for any real-key signing stream  
Confidence: high for the tested Regular and Custody constructions

Tracker: https://github.com/valargroup/bonsai/issues/56

The full negative controls combine the CA-07 persistent exposures with the CA-02 partial-release
interface. Custody collects one honest and 20 faulted transcripts at one top-WOTS address. Regular
adds the `Derived(1)` class and collects one honest and 25 faulted transcripts.

Each pool keeps the earliest revealed value in each of the 53 WOTS chains. The Custody minimum
digit sum is 9 and covers `54.434158%` of qualifying fixed-sum digit vectors. The Regular minimum
sum is 13 and covers `42.287157%` under the same random-oracle digit model.

The test finds a different message at the same 16-bit Custody top position after 70,385 probes.
A transient `T(1,1)` bit-1 target fault at occurrence 128 of 256 produces a new top-WOTS message.
Its smallest qualifying counter takes 1,195 counter probes. The target exposes only its first
6,428 signature bytes. The construction hashes the pooled chain values forward, appends the
earlier public top path, and creates the missing top WOTS.

The Regular test finds a covered 9-bit live top position after 258 message probes. A transient
`H(1,2)` bit-1 target fault at occurrence 64 of 128 changes the top-WOTS message. Its canonical
counter takes 525 probes. It uses the same 6,428-byte release cut.

Each assembled signature equals its faulted oracle signature byte for byte. Both pass `verify` and
`is_canonical`. The target top-WOTS message differs from every pool message. The construction does
not rely on verifier acceptance of a later counter.

### An adaptive later counter removes the target path mutation but CA-02 is cheaper

An adaptive Regular control keeps the target root and every authentication-path byte honest. It
enumerates the complete 40,960-source H/T universe at one top-WOTS address, then scans qualifying
counters for the honest target root. The solver selects the source pair after it sees each
counter's digit vector.

The first two-source hit uses counter 8,320,977. The scan reaches it after 8,320,978 raw counter
probes and 1,952 qualifying counters. The honest signer uses counter 3,559. No one-source counter
appears before the selected hit.

The selected sources are T leaf 5 bit 25 and T leaf 55 bit 134. The signer replays them at fixture
iterations 0 and 551. Both complete source signatures pass ordinary verification. Their exposed
top-WOTS chain values complete the honest 6,428-byte target prefix at iteration 3,281. The target
operation uses no device fault, and the host changes no path byte.

Ordinary verification accepts the assembled signature. `is_canonical` rejects it because the
selected counter is later than 3,559. This difference does not protect a streaming signer.
Canonicality runs inside the signer, while the hostile host chooses the later counter after it has
retained the honest prefix. The current scheme also states that ordinary verification accepts any
qualifying counter and that canonicality is not a consensus rule.

The demonstrated minimum remains two faulted source operations. The adaptive counter removes the
offline public-path mutation from the target. A second regression reproduces the same two source
signatures and honest target prefix through the exact prototype APDU handler. It verifies the same
counter and acceptance results. The tests do not exercise physical fault injection, the Ledger
SDK transport, or an approval UI.

This adaptive trace does not lower the system-level attack minimum. An honest target root is fixed
for its top-WOTS address. An earlier honest complete signature at that address already carries the
same canonical top-WOTS suffix. CA-02 appends that suffix to the partial target with zero source
faults. The adaptive trace instead proves that signer-side canonicality cannot protect a streaming
boundary when the host assembles a later-counter signature outside the signer.

### A one-fault reduction remains an open search, not a finding

A separate exact scan adds one ordinary honest top-WOTS transcript to the 40,960 fault-source
universe. It checks all 40,960 canonical public target roots, including 39,520
verifier-compatible targets. After it excludes each target's identical source root, it finds zero
honest-plus-one-fault canonical covers.

The bounded later-counter control checks counters 0 through 1,000,000 for the fixed T leaf-127
bit-36 target. It sees 250 qualifying counters and no cover. This result makes no forgery claim.
It does not scan later counters across every target root.

Fixed-sum WOTS digits also give an exact one-source limit. Every valid digit vector sums to 232.
If one transcript covers another vector coordinate by coordinate, equal sums force all 53 digits
to match. A strict one-source cover is impossible; only an exact digit-vector collision can work.

The reproducible random-hash model counts
352,966,617,337,546,878,494,264,511,422,461,867,248,257,216 valid vectors, or about
`2^147.984`. It estimates that 40,960 fault sources sharing one honest transcript cover a random
qualifying target vector with probability about `2^-28.814`. Including counter qualification puts
the expected first multi-root hit near `2^40.830` raw BLAKE2s evaluations. The full declared grid
has about 90 expected hits under the model, but no implementation search has confirmed one. Use an
optimized multi-root SIMD or GPU search before claiming that one source fault suffices.

The concrete K0/A0 pool now supplies rigorous bounds. An ordered multi-valued decision diagram
adds the largest coverage boxes first and stops at its two-million-node memory cap after 20 Pareto
minima. A three-free-digit model passes exhaustive brute-force comparison. The represented union
is a rigorous lower bound. A Hunter spanning-tree bound over all 40,960 boxes supplies the upper
bound.

The all-box MDD lower bound is `3.859815141661228e-10`, but the exact fleet predicate removes the
target root's source box and excludes honest-only or source-only exact digit collisions. Subtracting
the largest source box and 40,960 endpoint vectors gives a conservative exact-predicate lower bound
of `3.0013416839425667e-10`. The rigorous interval is therefore about `2^-31.634` through
`2^-28.703`.

Under independent hash outputs, the expected first multi-root hit lies between about `2^40.718`
and `2^43.649` raw counter evaluations. The 39,520-root fleet grid has between about 12.3 and 93.8
expected exact-two, distinct-root hits under that model. These are rigorous coverage bounds combined
with a hash-independence assumption. They are not a completed counter search or a forgery result.

The scalar multi-root implementation now scans deterministic root/counter rectangles. It sorts
39,520 distinct verifier-compatible target roots by root bytes. It excludes every source alias of
the target root. It also checks the optimized partner predicate against a direct 40,960-source scan
for the first 16 qualifying cells.

The first frozen rectangle covers roots `[0, 64)` and counters `[0, 1,600,000)`. It exhausts
102,400,000 cells and sees 24,699 qualifying counters with no hit. The search takes 14.444 seconds
after 41.813 seconds of deterministic source derivation on the review host. Its sustained scalar
rate is 7,089,327 cells per second. At that measured rate, the modeled first-hit interval is about
2.95 through 22.52 days on one equivalent CPU core. A complete 39,520-root by `2^32` scan would
take about 277 days at the same rate.

This rectangle makes no forgery claim. Its manifest identifies the rectangle and target table, but
the mode does not write durable checkpoints. A fleet search must bind checkpoints to the scheme
revision, public key, source table, target table, predicate version, and executable hash before it
can claim complete coverage.

The model predicts only about `9.55e-6` through `5.66e-5` hits in this rectangle. A zero-hit result
is therefore the expected outcome. The rectangle validates the search implementation and its
throughput. It does not materially reduce the modeled probability that the complete grid contains
a one-fault composition.

The generic source-table builder has an alias-accounting edge case. It keeps the first schedule for
each distinct root and drops later schedules with the same root. A later alias may support a public
target path even when the retained alias does not. A durable search must retain all schedule aliases,
mark a root compatible when any alias is compatible, select one canonical compatible replay
schedule, and exclude every source alias of the target root. The frozen K0/A0 pool has zero
duplicate roots, so this edge case does not change the frozen rectangle.

The separate CA-PT-25 fleet gate fixes those accounting limits. It defines the global cell domain
as `(root_index << 32) | counter` over 39,520 sorted target roots and every `u32` counter. The exact
domain has 169,737,107,537,920 cells. Overflow-safe `u128` q/Q bounds partition that domain without
gaps or overlaps. The gate retains all fault-schedule aliases before it selects a canonical public
target schedule.

The V2 manifest binds the executable bytes, generated scheme sources, public key, target and honest
operation identities, honest transcript, complete source table, all schedule aliases, sorted target
table, and predicate version. The V2 checkpoint binds the manifest and shard bounds. It stores a
checksum, the first unprocessed cell, cumulative counts, and a durable hit marker. A resumed hit
must replay before the process reports a forgery.

The boundary tests atomically checkpoint the first global cell, resume it without scanning a new
cell, and checkpoint the last global cell. The last cell decodes to root 39,519 and counter
`u32::MAX`. The full counter search has not run. No hit exists yet to exercise cryptographic
hit-marker replay, so the artifact records that gap explicitly.

The first durable search shard covers global cells `[102,400,058, 204,800,116)`. These cells map to
target root 0 and counters 102,400,058 through 204,800,115. The shard scans 102,400,058 cells, sees
24,792 qualifying counters, and finds no match. A second process loads the completed checkpoint and
scans zero new cells. This shard covers about 0.00006033% of the global domain. It does not overlap
the earlier root-0 benchmark interval.

The earlier benchmark rectangle and the durable shard together cover 204,800,058 non-overlapping
cells, or about 0.00012066% of the global domain. The model predicts far below one hit in this work,
so the combined zero-hit result remains expected and does not materially lower the full-grid risk.

The fleet source pool models the vulnerable streaming boundary. A faulted operation can expose a
valid top-WOTS transcript even when the final complete source signature rejects. The gate therefore
keeps those exposures and reports complete-source verification on a hit instead of requiring it.
This matches the attack question: the host can retain released one-time material even when it drops
the final transaction or signature.

The first all-valid Ledger host-test control reproduces the Regular construction through the
copied APDU instruction decoder and command handler. Host-only instrumentation changes the copied
F, H, and T outputs without changing the device source. The discovery pool attempts ten
distinct-message transient faults and retains nine verifier-valid faulted transcripts plus one
honest transcript.
Its minimum digit sum is 45. The pool takes 3,254 position probes. A target position appears after
28 more probes. The 21st target-fault probe, a transient `H(1,2)` fault at occurrence 64 of 128
and bit 20, yields a covered top-WOTS message. The exact minimum cover uses the honest transcript
and four transiently faulted transcripts. The handler releases only the target's first 6,428
bytes. The constructed signature equals the faulted target signature, passes the independent
verifier, and uses the smallest counter in all three layers.

The first APDU control used an honest target. Subset minimization reduced that construction to one
honest transcript, so it added no evidence beyond CA-02. The strongest corrected control uses one
honest transcript, four transiently faulted pool transcripts, and one transient target fault.

The ordinary 6,428-byte prefix and public Fill paths suffice to rebuild the layer-1 root. A
returned sibling already contains an H fault outside the selected branch. For an H fault on the
branch, the host injects the declared bit at the public height and index. The prefix or path
already contains a T fault. The host needs no leaf-page requests, signer state, or secret key
material. This replay recovers the internal top-WOTS message for the one pool output that the
ordinary full-signature verifier rejects. A top-only verifier accepts that output's counter, 53
chain values, and public path against the public root.

A separate exact minimum cover within the sampled 11-transcript pool uses five faulted pool
outputs and no honest pool output. One selected output is verifier-invalid as a complete
signature. The pool minimum digit sum is 37. The first covered target uses `H(1,2)` occurrence 64
at bit 2 after three target-fault probes. The target prefix still completes the exact 7,812-byte
faulted signature. This schedule needs six transiently faulted operations, so it does not improve
the earlier five-fault schedule. It proves that dropping verifier-invalid output from exposure
accounting is unsafe.

The expanded midpoint search fixes the earlier bit-20 target and enumerates all 160 output bits
for both `H(1,2)` and `T(1,1)` at occurrence 64. It uses one distinct external message per
schedule. One schedule reproduces the target's exact internal top-WOTS message and is excluded as
the already-known splice case. The remaining 319 messages are distinct from the target and from
each other.

An exact set-cover solver proves that four source transcripts are necessary and sufficient within
that enumerated pool. It selects H bits 0, 8, and 52 plus T bit 97. Fresh replays release the four
selected top WOTS values. Those values complete the fixed bit-20 target prefix, and the assembled
signature equals the faulted oracle signature and verifies. No selected source needs an honest
transcript or a verifier-invalid transcript.

The five-operation forgery composition uses four source faults and one target fault. The search
that identifies those sources is much more expensive. It performs 320 discovery fault attempts,
then four selected replays and the target fault, for 325 fault attempts. Position screening finds
the required distinct same-top messages after 146,220 computations. Including replays and the
target gives 146,225 modeled Start calls. The harness computes those positions directly rather
than exercising 146,220 APDU Start calls, so this number remains an accounting result rather than
an exact transport result.

Discovery stops at byte 6,428. It releases no source top-WOTS chain values and reads no leaf pages.
The host reconstructs each internal middle root from the ordinary signature prefix, public Fill
paths, public fault schedule, and public key. It searches the canonical counter locally. Only the
four charged replays enter the exposure pool.

The endpoint expansion enumerates all 160 bits at occurrences 0 and 127 for both H and T. All 640
fault attempts change the internal top-WOTS message. Two schedule pairs produce the same internal
root, leaving 638 distinct roots. The duplicates occur when a T occurrence-0 fault to the selected
leaf and a T occurrence-127 fault to an off-selected leaf hit the same public tree leaf and bit.

An exact solver proves a three-transcript minimum within those 638 roots. It selects H occurrence
0 bit 46, H occurrence 127 bit 83, and T occurrence 127 bit 141. One selected complete source is
verifier-invalid, but its top WOTS verifies against the publicly reconstructed internal root.
Fresh replay of the three sources completes the fixed midpoint target prefix. The resulting
signature equals the target oracle and verifies.

For this fixed target and endpoint pool, the composition is three source faults and one target
fault.
The full search performs 640 discovery faults, three replay faults, and one target fault, for 644
fault attempts. Position screening reaches the source set after 310,308 computations. Replays and
the target raise the modeled Start count to 310,312. The standalone harness still computes the
screening positions directly instead of issuing every Start through the APDU handler.

The multi-target search reuses those 638 source roots against every H and T occurrence and bit at
one fixed target operation. It scans 40,960 target schedules. A distinct same-tree base operation
provides the public middle tree and stops before the top WOTS. Six oracle-only runs confirm the
public root derivation for H and T occurrences 0, 64, and 127.

The scan finds 638 target schedules whose internal root equals a source root. Of those schedules,
477 also return a prefix whose ordinary verification reconstructs that root. One source suffix and
one target prefix produce a verifier-valid two-fault splice. This is CA-02 stream splicing. It is
not a new WOTS chain break because the upper WOTS key signs the same root in both operations.

The remaining 40,322 schedules have roots that differ from every source root. The exact solver
finds no one- or two-source cover among them. The verifier can use 39,043 of those prefixes, and no
one- or two-source cover exists in that subset either. This negative result applies only to the
fixed key, top address, 638-source endpoint pool, 40,960 declared schedules, and modeled one-shot
fault semantics. The three-source endpoint cover remains the minimum within that enumerated pool.

Adding all 320 occurrence-64 midpoint source schedules produces 960 schedules and 958 distinct
roots. The combined pool creates 958 equal-root aliases. The other 40,002 targets are new roots,
including 38,723 verifier-compatible prefixes. The exact solver again finds no one- or two-source
cover. This expands the negative result across all source schedules tested so far without changing
the minimum within that pool.

The complete public-root search then enumerates every modeled H and T fault output at the same
middle tree. H schedules contribute every occurrence and bit. T schedules contribute every public
leaf and bit, with the signer-specific occurrence derived from the selected leaf. The 40,960
schedules produce 40,960 distinct internal roots.

For a verifier-compatible T target at leaf 127 and bit 36, the solver excludes the target's exact
root and proves an exact two-source minimum. It selects H occurrence 54 bit 58 and T leaf 74 bit
24. The signer replays those sources at iterations 0 and 551. Both complete source signatures pass
ordinary verification. Their top-WOTS chain values complete the faulted target prefix at iteration
3,281, and the assembled signature verifies. The later public-target control produces that prefix
from an honest target stream without a target device fault.

This originally counted two source faults plus one target fault. The exact handler now proves that
the target device fault is unnecessary. An honest target stream supplies the lower-layer prefix.
The host changes its public middle authentication path offline, producing the same bytes as the
faulted target prefix. The minimum demonstrated device-fault composition is therefore two source
faults across three signing operations. The host derives the 40,960 candidate roots from one
public middle tree and performs 168,989,329 local counter probes. It does not fault 40,960 signer
operations. The attack trace faults only the two selected source replays. Position screening needs
3,282 computations under the fixed fixture. Counting screening, a separate public-tree
acquisition, the two source replays, and the target gives 3,286 modeled Start calls.

The standalone regression copies only the public top path from its complete software target oracle
and then zeros the entire oracle signature before enumeration or replay. No target WOTS value,
counter, or digit enters the construction. A second regression reproduces the two selected source
operations and the target prefix through the exact prototype APDU handler. It also zeros the
software target oracle after copying the public top path. The 3,282 position computations still
use `fixture_positions`; neither regression exercises those screening calls through the APDU
handler or proves durable charging.

### Key and top-address context matrix

A controlled matrix tests whether the exact trace or the broader two-source phenomenon depends on
fixture key 0 and top-WOTS address 357. The matrix holds the target schedule at T leaf 127 bit 36
for three cells: K0/A0, K0/A1, and K1/A0. Each cell enumerates all 40,960 distinct H/T roots and
excludes the target root before the exact one- and two-source search.

The fixed target has a two-source cover only in K0/A0. K0/A1 and K1/A0 have no one- or two-source
cover for that target. The original source labels therefore do not generalize across a changed
top-WOTS address or key.

A separate complete target-grid search then scans all 39,520 verifier-compatible targets in each
new context. K0/A1 contains exactly one two-source target: H occurrence 110 bit 80. Two T sources,
leaf 8 bit 10 and leaf 32 bit 86, complete it. K1/A0 also contains exactly one two-source target:
T leaf 7 bit 23. Two H sources, occurrence 20 bit 33 and occurrence 31 bit 7, complete it. Neither
context contains a one-source target. Both selected traces replay two complete source signatures,
release one honest target prefix, mutate its public path, and produce a verifier-valid signature
after two faulted source operations.

This sampled result reproduces the two-source completion phenomenon across two Regular keys and two
top-WOTS addresses. It does not establish a per-context probability, universality, or physical
fault feasibility. The vulnerable target changes with the key and address.

### Custody semantic universe

The separate Custody test enumerates every semantic H and T fault in one fixed middle tree. The
255 H nodes and 256 T leaves produce 81,760 schedules across 160 output bits. Every schedule
produces a distinct root in this fixture. Of those schedules, 80,320 can supply a target prefix
whose path does not traverse the changed node.

The exact solver finds no one-source target and 14 two-source targets. The deterministic first
target is H height 1, node 83, bit 102. H height 5, node 6, bit 5 and H height 7, node 0, bit 92
cover its top-WOTS digits. The semantic harness combines those two source transcripts with one
publicly changed target path. The resulting signature verifies. The target schedule does not need
a device fault once the host knows the public tree.

The exhaustive result proves a Custody cryptographic composition under the semantic oracle. Two
separate public-disclosure controls close its public-tree gap. An ordinary complete signature
reconstructs the selected middle WOTS public key and carries its sibling leaf as the first path
node. It therefore reveals one of 128 adjacent leaf pairs.

The fixed fixture models all 128 pair classes after 53,491,150 top-selector Starts and 846
position-revealing prefix attempts. It computes those positions through the private fixture oracle
and completes 128 acquisition signatures. The reconstructed
256 leaves and 255 internal nodes match the private tree byte-for-byte. All acquisition signatures
carry the same honest top-WOTS suffix, so they do not add distinct source transcripts.

Full tree recovery is not necessary for the frozen trace. Two ordinary signatures at middle
leaves 165 and 229 disclose the three selected H nodes after 1,270,671 position probes. The public
fault roots match the private semantic roots, and the two source digit vectors still cover the
target.

This combined result removes the dedicated leaf-export requirement. It still does not prove a
host-visible forgery. The exhaustive test directly obtains the two faulted source top-WOTS
transcripts, and no tested Custody adapter streams an honest target's 6,428-byte prefix. The
current prototype adapter supports only Regular mode.

The command-handler result covers the Regular prototype command handler. It does not demonstrate physical fault
injection, execute the device BLAKE2 assembly, exercise the Ledger SDK USB loop or approval UI, or
adapt the construction to a Custody device implementation.

This is not a remote-RPC-only attack. The lowest demonstrated new-root composition requires two
transiently faulted source operations, several recomputations at one position, and local access to
an honest partial target stream. Exact cached retries
block the tested
same-message pool but not distinct messages at the same top address. The distinct-message controls
need 11,046 Regular and 1,240,822 Custody pool-screening starts. Both remain below the profile
lifetime budgets. Exact user approval, a
whole-candidate release barrier, and a fault-independent computation barrier address separate
required capabilities.

See `fault-pool-forgery.md` for the construction and its approval boundary.

## CA-09 — Ledger errors preserve a partially released stream

Status: high priority before a real-key device release  
Confidence: high for the exact handler controls; real transport cuts remain open

The Ledger command handler returns several errors without closing the active signing stream.
Instruction decode and data-length errors return before they touch `Signer`. A malformed `Start`
also returns before `Signer::start` replaces the old stream. Bad top paths and cache entries leave
the existing stream state available for another command.

A WOTS counter-search error is also retryable. `next_piece` advances the selected piece only after
the WOTS computation succeeds. The current one-shot fault hook disarms after the first failure. A
later `Next` can therefore recompute and release the same piece after earlier pieces already left
the device.

Two exact-handler negative controls freeze this behavior. One streams 6,428 bytes, makes the
top-layer counter search return `0x6985`, calls `Next` again, and completes the exact 7,812-byte
reference signature. The other releases the randomizer, sends a repeated top-path command that
returns `0x6a80`, then receives the exact next FORS piece from the same candidate. Both controls
pass in the current vulnerable implementation.

An eleven-case matrix expands the command control. Unsupported instructions, wrong parameters,
unexpected data, malformed `Start` and `Setup`, a repeated top path, a bad cached path, `Fill` and
leaf-page requests in the wrong state, and data on public-key or upper-sibling requests all return
their documented error. Every following `Next` still returns the exact next FORS piece from the
same candidate. The matrix passes in the current vulnerable implementation.

The transport boundary creates a related cut. `next_chunk` advances its byte offset before the
handler appends and sends the reply. A lost reply does not abort the stream. A later `Next`
continues at the next chunk, so the host and device can disagree about which candidate bytes left.

These behaviors do not create a second WOTS transcript under normal computational integrity. They
do preserve and extend a candidate after policy or transport code reports failure. A malicious
local signing host can combine that state with CA-02 or CA-08. A remote RPC cannot reach this
state unless the wallet exposes or delegates the local signer transport.

Required fix:

- Make every non-OK command and transport result terminal for the active candidate.
- Return zero candidate bytes after the first error until a fresh approved operation starts.
- Burn the durable reservation before returning the error.
- Permit retry only through an authenticated operation ID that returns one cached complete,
  byte-identical signature without signer work.
- Verify the exact serialized bytes at the final external sink.

