# Malicious host and RPC attack model

## Separate the remote RPC from the signing host

A remote `lightwalletd` RPC serves chain data and receives a complete raw transaction through
`SendTransaction`. It does not receive APDU pieces, rejected candidates, or internal nodes. It can
retain a complete signature and refuse to broadcast it. The signature then stays off-chain, but it
still counts as an exposure under the Bonsai signing budget.

The local signing host controls the wallet-to-device transport. It can call `Start`, read streamed
pieces, disconnect, and restart. The Ledger splice attacks require these capabilities. A remote RPC
cannot run them unless another interface forwards partial signer output or lets RPC replies control
the signing transport.

The current wallet stores signed transaction bytes before broadcast. A retry returns the same
stored bytes without calling the signer. A revised transaction consumes another signing unit.
Failed broadcast and an unmined transaction do not restore the unit.

## Answer the malicious-RPC question

A malicious remote RPC cannot forge from an off-chain transaction under the reviewed wallet flow.
It learns the same complete signature that the chain would have learned. Suppressing publication
does not turn that signature into a second candidate under the same one-time key.

The complete signature does contain WOTS chain values. Bonsai expects those values to be public
and accounts for every complete signature in its lifetime bound. The RPC needs another distinct
transcript at a reused internal WOTS address, or enough total signatures to exceed that bound,
before those values support the attacks in this review.

The RPC also cannot make an exact broadcast retry create that second transcript. The wallet stores
the signed transaction before `SendTransaction`. A failed call, false rejection, disconnect, or
missing-chain response can make the wallet send those stored bytes again, but it does not call the
signer. A changed transaction needs a new signing operation, user approval, and durable charge.

The answer changes if the RPC can trigger or observe a second signer exposure. The dangerous
compositions are:

- an RPC failure causes the wallet to sign again without a new durable charge;
- the wallet signs changed transaction bytes under an existing operation ID;
- an RPC-visible interface receives partial device output or a rejected candidate;
- a local signing host uses `Start`, partial reads, aborts, and restarts against a real-key
  streaming signer; or
- a fault, unchecked signer, rollback, clone, or memory disclosure exposes a distinct candidate.

The first two cases are wallet state-machine bugs. The third case is a boundary leak. The fourth
case is the confirmed Ledger protocol attack in CA-02. The last case combines the RPC's ability to
retain bytes with another failure. The RPC does not create that failure by itself.

The same distinction applies to the confirmed paired-fault case in CA-07. A repeatable device
fault can make both checked computations produce the same wrong candidate. The signer then
releases a complete canonical signature. A remote RPC can retain that signature off-chain, but
the reviewed RPC interface cannot create the device fault or observe either computation directly.

CA-08 composes faulted source exposures with the local stream. The strongest exact-handler control
uses two transiently faulted source transcripts and one honest target prefix. The host changes
public middle-path bytes offline. That change produces the same prefix as the earlier target-fault
experiment. The target root differs from both source roots. The target operation needs no device
fault. Every assembled result is canonical and verifier-valid. A remote RPC still needs a bridge
to the partial device stream and the source fault schedules.

The host must also count a complete output that ordinary verification rejects. The Ledger Fill
protocol exposes enough public leaf data to reconstruct the internal top-WOTS message under a
known fault schedule. The rejected complete output can therefore contribute valid top-WOTS chain
values to a later forgery. The RPC still cannot create or aim the modeled physical fault by
itself.

The expanded midpoint control separates discovery from exposure. Discovery performs 320 faulted
computations and stops before every source top WOTS. It derives only public coverage masks. The
host then replays four selected schedules to obtain chain values and faults the target once. The
five-operation composition therefore requires 325 fault attempts when discovery is included.
Position screening adds 146,220 signer computations. A normal RPC cannot perform or aim those
faults, but a production signer must charge every screening and replay operation before returning
any position or signature bytes.

The expanded endpoint control lowers the composition to three source faults plus one target fault.
It does not lower the full search cost. The search performs 640 discovery faults, three selected
replays, and one target fault. It also screens 310,308 positions. A production budget must count
the complete 310,312 Start-call workflow, not only the four operations whose bytes form the final
forgery.

Those experiment counts record the fault hooks that generated target paths. They are not minimum
attack fault counts. The public-target regression shows that a host can make the same target path
change offline. This removes one device fault from every composition whose target change affects
only public authentication-path data. It does not remove source discovery or replay faults.

The full target-grid search finds 638 equal-root source and target pairs. Reusing the upper WOTS
suffix across one of the 477 verifier-compatible pairs creates a two-fault stream splice. This is
CA-02, not a lower-cost CA-08 chain attack, because the upper WOTS key signs the same root in both
operations. After excluding equal-root pairs, the exact search finds no one- or two-source cover
across 40,322 new roots. The three-source endpoint cover remains the minimum within that pool.

Adding all 320 midpoint source schedules increases the pool to 958 distinct roots. The expanded
exact scan still finds no one- or two-source cover among 40,002 new target roots or their 38,723
verifier-compatible prefixes.

The complete public-root search removes the limited-pool assumption. It enumerates all 40,960
modeled H/T roots at one middle tree. After excluding the target root, two source transcripts cover
a different verifier-compatible target root. The signer faults only those two source replays. The
host selects the target root by changing public path bytes in an honest streamed prefix. This
lowers the new-root composition to two faulted operations. A remote RPC still cannot create or aim
the modeled source faults by itself.

An adaptive counter search keeps the target root and path unchanged. It finds a later qualifying
counter whose digits two faulted source transcripts cover. Both source signatures pass ordinary
verification. The assembled target also passes ordinary verification but fails signer-side
canonicality. The host makes this choice outside the signer after retaining the honest target
prefix, so canonicality does not replace whole-candidate release. The composition still needs two
source faults that a remote RPC cannot create by itself. The exact prototype APDU handler now
reproduces this selected trace. The real Ledger SDK transport and approval UI remain open.

CA-02 is the cheaper attack on this honest root. One earlier honest signature at the same
top-WOTS address supplies the exact canonical suffix, so that stream splice needs no source fault.
The adaptive result isolates the canonicality boundary; it does not replace CA-02 as the minimum
system-level attack.

No verified trace reduces the different-root CA-08 composition to one source fault. The complete
canonical target-grid scan finds zero covers from one honest plus one faulted transcript. A
bounded fixed-target scan also finds none through counter 1,000,000. A random-hash model predicts
that a complete multi-root later-counter grid may contain hits, but the expected first hit costs
about `2^40.830` raw digit hashes. Treat this as an open search, not an attack result.

Concrete-pool counting narrows that model. A capped decision diagram, conservative target-alias
subtraction, and a Hunter upper bound put the exact-two, distinct-root conditional coverage between
about `2^-31.634` and `2^-28.703`. Combining those rigorous coverage bounds with independent hash
outputs places the expected first hit between about `2^40.718` and `2^43.649` raw evaluations. The
first multi-root implementation rectangle
checks 102,400,000 cells across 64 target roots and sees 24,699 qualifying counters with no hit. It
makes no forgery claim. Its measured scalar rate converts the modeled first-hit interval to about
2.95 through 22.52 days on one equivalent CPU core.

The durable fleet gate now covers the complete 169,737,107,537,920-cell address space with global
q/Q shards and checksummed manifest-bound checkpoints. Boundary runs cover cell zero, exact resume,
and the final `u32::MAX` counter. The full search has not run. A source exposure remains in scope
when the top-WOTS transcript is valid but the complete faulted source signature rejects, because the
streaming host receives the one-time material before final acceptance.

One durable higher-counter shard now covers 102,400,058 cells for target root 0. It sees 24,792
qualifying counters and no match. Resume scans zero new cells. This bounded result makes no forgery
claim and covers about 0.00006033% of the global domain.

The context matrix shows that a host cannot reuse the original fault labels across keys or
top-WOTS addresses. The fixed T leaf-127 bit-36 target loses its two-source cover in both new
contexts. A complete target scan nevertheless finds exactly one different two-source target in
each context, and both compositions verify. The host therefore needs context-specific public
enumeration and local counter searches before it selects the two source replays and public target
path mutation.

The Custody semantic-oracle search also finds the two-source cryptographic class. It enumerates
81,760 distinct roots and finds 14 verifier-compatible targets with an exact two-source cover.
The selected composition verifies.

Ordinary complete signatures remove the private public-tree assumption. One signature reveals an
adjacent middle-leaf pair. The fixed fixture models all 128 pair classes after 53,491,150
top-selector Starts and 846 position-revealing prefix attempts through a private position oracle.
It completes 128 acquisition
signatures. The resulting public tree matches the private tree exactly. All honest acquisition
signatures repeat one identical top-WOTS suffix.

This result adds public-tree discovery to the local signing host, not the remote RPC. The local
host still needs two faulted source replays and one honest 6,428-byte partial target stream. It can
perform the target path mutation offline. A whole-candidate adapter blocks the partial target
exposure even after the host reconstructs the tree.

The security property must cover bytes released off-chain. It must not use chain inclusion as the
exposure boundary.

## Normal computational integrity

Under normal computational integrity, an untrusted signing client can control proposed transaction
data, timing, disconnects, retries, and whether it publishes a returned signature. It can retain
every byte that the signer sends to it. It cannot directly choose a secret-derived Bonsai position,
an internal WOTS node, or a qualifying WOTS counter.

An honest deterministic retry of the same approved message returns the same signature. The retry
does not reveal another hash-chain value.

Normal signatures may revisit an internal position. That reuse does not by itself create a second
WOTS message. Each WOTS key at a fixed position signs the deterministic root below it. The lifetime
budget covers the remaining FORS, collision, and multi-user probabilities.

## Combined failures

A malicious caller becomes a forgery adversary when another failure exposes a distinct valid
transcript under the same internal key. Relevant failures include:

- a transient or persistent computation fault;
- a skipped comparison, canonicality check, or final output check;
- a rollback, clone, restore, or direct signer call that bypasses the lifetime budget;
- a streaming protocol that reveals the randomizer or FORS values before it charges the request;
- a memory disclosure that recovers a rejected candidate;
- a consumer that calls an older unchecked signing API.

The host does not need the transaction to reach the chain. Exposure occurs when any signature
field crosses the signer boundary.

The checked signer currently handles one modeled transient fault per call. It does not handle the
same wrong-node fault in both computations. That paired fault produces a different complete
signature with the same randomizer as the honest signature. Verification and canonicality accept
it, so those checks do not restore the one-fault assumption.

The stream cut matters. After the middle XMSS layer, a prior signature with the same 9-bit top leaf
supplies the remaining suffix. After the top WOTS value, the host can append the 320-byte public
path that it supplied to the device at the start. The signer must therefore reserve the signing
unit before `Start`, not at the final chunk.

## Required release rule

For one approved operation, the signer may produce one externally visible result:

- one checked canonical signature; or
- the byte-identical cached signature for an exact retry.

Every other result must contain zero signature bytes and zero internal nodes. The signer must burn
one durable signing unit before it computes or returns a secret-dependent selector, randomizer,
FORS value, WOTS value, or signature byte.

The checked reference signer enforces the local candidate rule. The wallet, device transport, and
budget owner must enforce the system rule.

