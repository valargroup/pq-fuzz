# Signer failures from first principles

December 6, 2026. This note replaces the guessed figure of 16 signing copies with a derivation. It also settles whether wallets need rollback detection. The bits come from the signature ZIP's own model (`codex/model_checks.py`), which reproduces the ZIP's 162.8 bits at the regular budget and 163.5 at the high-volume budget. The usage data comes from the ZIP's Zcash scan: 9,306,377 keys, from genesis to height 3,615,768 (valargroup/sphincs-evidence `1ff39bf`, `key-lifetime-usage/results`).

## Two failure classes

A Bonsai key fails in one of two ways, and they differ in kind.

1. **A one-time key signs two different values.** This failure is catastrophic. Two digit sets from one WOTS+C key let an attacker forge after about 2^20 trials. No signature count is involved, and one bad signature is enough.
2. **A key signs too many distinct messages.** This failure is gradual. FORS security falls smoothly as the number of distinct signed messages grows, and no single signature is unsafe.

Bonsai keeps no signing state. Signing is deterministic: the same key and message always give the same bytes. A rollback, a restore or a copy therefore cannot cause the first failure. They can only affect the second.

## Class 1: a one-time key signs two values

| Path | What closes it | Status |
|---|---|---|
| A fault during the computation | Compute twice, compare, and verify before release (`sign_checked`) | bonsai#23, ported to 0.4.0, unreleased |
| A second qualifying counter | The comparison, and the smallest-counter rule | bonsai#23 |
| A caller that uses the unchecked path | Make the checked path the only public signing function | Closed on bonsai#23 (`cbb5ccd`): `sign` and `from_seeds` are the checked calls, and the single computation is private. The wallet's call at `zakura/pq-keys/src/bonsai.rs:53` must handle `SignError` once it moves to 0.5.0. |
| A device implementation that computes a different value | The device runs the checked release itself (`device-8`) | The Ledger app (#28) has no check |
| Another version or profile of the same secret | The secret seeds derive from the mode byte and a hash of every parameter | Closed. 0.4.0 adds its parent hash's name to the parameter block, so 0.3.0 and 0.4.0 keys from one secret share no one-time key. |
| Changed key material in memory | The key-material digest check | bonsai#23 |
| Two faults in one call | Outside the fault model | Documented limit |

Moving the wallet to `sign_checked` would close only one caller. Any other caller of the crate would still reach the unchecked path. The root fix is in the crate: the public `sign` checks, and the unchecked computation stays private or behind a non-default feature. Every caller then gets the check at compile time when it upgrades.

## Class 2: a key signs too many distinct messages

### The curve

| Distinct signatures (regular key) | Bits |
|---|---:|
| 2^13.2 (99.99th percentile of Zcash keys) | 191.0 |
| 2^17 | 180.1 |
| 2^18.8 (busiest unlabelled Zcash key ever) | 173.4 |
| 2^21 (the budget) | 162.8 |
| 2^21.5 | 159.9 |
| 2^24 | 141.6 |
| 2^26 | 121.0 |

The ZIP sets its target at 160 bits. At 2^24 signatures, a key still has only a 1 in 7.2 million chance of forgery a year against the ZIP's assumed attacker. At 2^26 that chance is 1 in 5.

### What drives the count

Each of the following can push a key's count up:

- the user's own payments;
- copies of the wallet on other devices;
- rollbacks and restores of a copy's count;
- a signer that keeps signing on its own, through a bug or automation that an attacker can trigger;
- signing paths that keep no count;
- fake coins that inflate the inputs of an approved transaction.

The wallet ZIP's approval rule is the root bound. A wallet signs only a transaction that its user approved, or the transaction it quoted to the user. With that rule, a key's total signatures equal its user's activity, plus a few revisions.

**Copies do not multiply signing.** A user with a phone and a desktop signs each payment on one of them. Copies split one user's activity between counts; they never add to it. The data puts that activity at:

- 321 signatures or fewer for 99% of Zcash keys over their whole life;
- 9,280 or fewer for 99.99%;
- 467,719 for the busiest unlabelled key in Zcash's history.

That busiest key is still 4.5 times below the regular budget. Honest use stays far below the budget, however many copies exist.

### What a per-copy cap is for

A per-copy cap L protects against a malfunction, not against honest use. A copy that malfunctions, signing far beyond its user's activity, adds at most L before it refuses. Each undetected rollback during such a malfunction adds at most another L. So the parameter that matters is L, not a number of copies.

L must satisfy two conditions. It must be large enough that no key belonging on the regular profile ever reaches it on one copy. It must also be small enough that many malfunctioning copies are needed before the key loses margin.

| L | Zcash keys ever at or above L | Malfunctioning copies to reach the budget (162.8 bits) | Copies to reach 141.6 bits |
|---|---:|---:|---:|
| 2^16 | 33 | 32 | 256 |
| **2^17** | **16** | **16** | **128** |
| 2^18 | 8 | 8 | 64 |
| 2^19 | 3 | 4 | 32 |
| 2^21 (no share) | 2 | 1 | 8 |

The 16 keys at or above 2^17 are:

- the two development fund keys;
- six keys of known mining pools and exchanges;
- eight unlabelled keys, which sign at the volume of those services.

The signature ZIP sends such services to the high-volume profile. L = 2^17 is 14 times the 99.99th percentile.

**Result:** keep 2^17 for regular keys and 2^24 for high-volume keys. Those are the values #469 already implements, but the justification changes. Sixteen is the number of malfunctioning copies that leave a key at its budget. It is not a limit on how many copies a user may make. A user who restores the seed many times loses nothing, because honest copies never reach the cap. The open question about telling users about a 16-copy limit therefore goes away.

### Rollback detection: not needed

The only signing state is the count. A rollback lowers the count by the signatures made since the backup.

- **Honest use:** a rollback adds no signatures. The user signs no more payments because a counter is lower. A payment re-signed after a rollback gives identical bytes if its transaction is unchanged. If the wallet rebuilds it with a new expiry height, it costs one signature per input.
- **Malfunction:** a rollback lets that copy sign up to L more before it refuses again. That is the same cost as one more malfunctioning copy, and the table above already counts it.
- **Attacker:** repeated rollbacks need control of the device's storage. Anyone with that control can read the seed, so rollback adds nothing to that attacker's power.

Rollback detection would therefore save at most one L, and only for an accidental rollback that happens during a malfunction. It would also cost platform-specific code: monotonic counters and hardware keystores, which many phones lack. Wallets do not need it. The wallet ZIP should explain this in its rationale instead of adding a SHOULD.

The same reasoning supports dropping the anchor requirement for per-copy counts. Only a count shared by several copies needs an anchor that a restore cannot rewind.

### Remaining gaps

- **Keystone signs a PCZT on its own and keeps no count.** The device's approval still bounds it: one confirmation per PCZT, and at most a few hundred inputs per transaction. Reaching even 2^21 would take thousands of approvals of maximum-size transactions. Nothing backstops a bug there, though.
- **Fake coins.** A malicious server can make an approved transaction carry inputs that do not exist. Header-checked settlement would close this, but it is out of scope (zips#47 was narrowed on 2026-12-06), so the approval rule is the bound.
- **Wallets outside our code.** The wallet ZIP's rules apply to them, and nothing we ship can enforce them.

## Changes that follow

1. **bonsai#23:** make the checked computation the public `sign`. Keep the unchecked one private, or behind a non-default feature used for timing. Do the same for key generation if checked generation fits the documented time limits.
2. **zips#45:**
   - State the copy share as a per-copy cap, justified by the table above.
   - Drop $\mathsf{MaxSignerCopies}$ as a user-facing limit.
   - Explain why a rollback costs at most one share.
   - Remove the open question about telling users about the copy limit.
   - Replace the rationale's claim that retries and second devices push keys past the budget.
3. **wallet-libraries#469:** state the same in the share's doc comments and in decision 4. The numbers stay the same.
4. **wallet-libraries#478:** record the result and close the copy-limit question.
