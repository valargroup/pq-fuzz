# Bonsai & PQ Transparent Protocol — Pre-Freeze Decision Sheet

Date: 2026-12-06. Single place to record decisions blocking [`bug-fixes.md`](bug-fixes.md) and the 8 lane plans.

- **Part 1 (`D-01`–`D-12`):** **Consensus-, wire-, or key-permanent decisions** — MUST settle before ZIP freeze or NU8 deployment. Once deployed on Mainnet, these cannot change without a hard fork or permanent key/address breakage.
- **Part 2 (`D-13`–`D-20`):** **Important non-consensus / reversible decisions** — settle before Mainnet cutover or crate 1.0, not wire-permanent.
- **Part 3:** Decisions already confirmed by Evan (recorded for completeness).

Write your choice directly on the **`> Evan:`** line under any decision.

---

## Reviewed disposition

Evan’s inline replies record his directions. The following dispositions govern implementation. A direction to prepare a proposal leaves its final parameters open to review.

| Decision | Direction and remaining dependency |
|---|---|
| [D-01](writeups/D-01-crypto-memo.md) | Open for cryptographic review. Compare the three constructions against the exact Bonsai parameters. |
| [D-02](writeups/D-02-signer-release.md) | Prepare W1 as the default release rule. Measure the protected signer before settling the device latency target or layout. |
| [D-03](writeups/D-03-key-generation.md) | Prepare the key-generation and address-domain changes for review. Evaluate seed control, API simplification and proof alignment separately. |
| [D-04](writeups/D-04-to-D-12-pr-bodies.md) | Proceed with the closed opcode table and explicit bounds for large stack copies. Specify skipped instructions and benchmark the remaining work. |
| [D-05](writeups/D-04-to-D-12-pr-bodies.md) | 174,080 bytes per complete PQ input script (amended 2026-12-06; see D-05). Roman and Adam merged this value after Evan chose to keep 245,760. |
| [D-06](writeups/D-04-to-D-12-pr-bodies.md) | Apply both 65,536-entry count caps, the combined transparent output-value cap and the duplicate-outpoint rule. Keep zero-value outputs valid. |
| [D-07](writeups/D-04-to-D-12-pr-bodies.md) | Implement shared S.4b only. Remove redundant P.2. Leave the commitment tag, S.7 tag and hash-type suffix unchanged. |
| [D-08](writeups/D-04-to-D-12-pr-bodies.md) | Prefer variant 0, lower priority, conditional on ZIP 248 adopting the layout before first use. Obtain editor agreement. |
| [D-09](writeups/D-04-to-D-12-pr-bodies.md) | Preserve raw well-framed pairs and validate against block height and network. Common owns the shared rule and Zakura supplies context. |
| [D-10](writeups/D-04-to-D-12-pr-bodies.md) | Follow the assigned ZIP 248 group ID and the ZIP’s 33-byte format-0 receiver. Assignment and end-to-end release verification remain prerequisites. |
| [D-11](writeups/D-04-to-D-12-pr-bodies.md) | Proceed with Revision 2 interoperability rules. Preserve must-understand metadata, dense list indices, full-prefix matching and total container bounds. |
| [D-12](writeups/D-04-to-D-12-pr-bodies.md) | Proceed with official derivation constants, the recovery profile, templates and optional coinbase PQ outputs. Await the number and test each contract independently. |

### Review of Part 2 proposals

These recommendations await an owner decision.

- **D-13.** Use distinct secret and public seed types. Version vector field names and test the reader migration. Revisit names if D-03 changes the inputs.
- **D-14.** Default to checked signing after measuring both profiles. Choose verifier backends from measurements and matching verdicts on supported CPUs. Keep optimization-branch merge decisions separate.
- **D-15.** Reserve signing capacity durably across all copies and offline devices. Express any reduced budget as an integer. A percentile estimate or mean FORS coverage cannot justify a per-key 160-bit whole-scheme guarantee.
- **D-16.** Separate policy and consensus errors. A script failure that depends on the coin, height or branch cannot by itself justify a peer ban. Require evidence that honest relay cannot trigger a penalty. A grace period alone is insufficient.
- **D-17.** An unspent PQ object is reasonable. Exercise clients that assume scriptPubKey exists, and document absent versus spent outputs before promising compatibility.
- **D-18.** Keep dust in relay policy and distinguish a wallet’s economic selection rule from transaction validity. Review recipient payments and input selection separately. Evan requested notice for any consensus proposal.
- **D-19.** Checked signing and linked scanned hashes are sound improvements. Specify the wallet’s chain trust assumption. A server can supply a self-consistent false chain. Preserve recovery of previously issued profiles.
- **D-20.** Use a named release manifest and stock integration fixtures. Choose device scope and campaign resources explicitly. A dedicated host and smoke-test duration are operational proposals.

## Quick Index (Part 1 — Consensus / Wire / Key-Permanent)

| ID | Wave 2 | Bugs | Decision | Permanent Impact | Default Recommendation |
|---|---|---|---|---|---|
| **D-01** | `B` | `BF-C09` | WOTS+C (7,812 B) vs standard FIPS 205 WOTS+ (8,040 B) | Signature bytes, verifier | Plans: keep WOTS+C + guards · Gemini: switch to WOTS+ |
| **D-02** | `A` | `BF-C09`, `BF-S12` | Hardware 15 s target vs fault protection (`W1` double-compute) | Parameter layout (if re-searched) | Measure `W1` cost, rerun layout search with `2×` tree work first |
| **D-03** | `I` | `BF-C15` | Derive `S` inside `KeyGen` + ADRS `type = 7` (+ single 40 B `K`) | Every PK, sig, ZIP #27 | Derive `S` in `KeyGen` (bundle `type = 7` & 40 B `K` under 1 label bump) |
| **D-04** | `C` | `BF-C08` | PQ body script language & hash-opcode / stack-copy DoS | Script consensus | Closed opcode allow-list (`R3`), final `0x01`, cap >520 B stack-dups |
| **D-05** | `D` | `BF-C14` | `MaxInputScriptBytes`: keep `245,760 B` or tighten to `166,323 B` | Script consensus | `174,080 B`, as merged (amended 2026-12-06; Evan first chose `245,760 B`) |
| **D-06** | `E` | `BF-C10` | `pq_in_count <= 65,536`, output sum `<= MAX_MONEY`, no duplicate outpoints | Tx consensus | Add all four consensus rules (incl. `tx_in_count <= 65,536`) |
| **D-07** | `F` | `BF-C12` | Sighash & commitment batch (`S.4b` PQ spent coins + optional `R12` tag) | Sighash & tx digests | Adopt `S.4b` (0 wire bytes); decline 1 B `S.7` tag; `R12` team call |
| **D-08** | `J` | `BF-C11` | ZIP 248 `bundleVariant = 0` NU7-vs-NU8 freeze coordination | v7 wire format & txid | Keep variant 0 with `A2` pre-NU8 zero-count rule (with ZIP 248 editors) |
| **D-09** | `K` | `BF-C13` | Height-gated `(format, scheme)` decoding in Common & Zakura | Future scheme upgrades | Preserve raw bytes in decoder; validate pair by block height |
| **D-10** | `G` | `BF-C16`, `BF-S11` | Final v7 `version_group_id` & 33-byte `0x04` everywhere | Tx & address wire | Take ZIP 248 group ID; enforce 33 B `0x04` across all repos |
| **D-11** | `L` | `BF-C17` | UA & UIVK `0x04` rules (R0, unknown companions, UIVK max `N`, BIP-350) | Address & VK wire | R0 = no; forbid `{0x00..0x02}` & ignore unknown; cap `N <= 2^16`; R2 BIP-350 |
| **D-12** | `M`, `N` | `BF-C18` | Final ZIP-32 context/number, gap `G = 10` / depth `1000`, UIVK templates, coinbase `MAY` | Seeds, wallets, coinbase | Official ZIP # + `"Zcash PQ transparent keys"`; `G=10`; templates now; coinbase `MAY` |

---

## Part 1: Consensus-, Wire-, & Key-Permanent Decisions (Settle Before Freeze)

### D-01 · WOTS+C vs Standard FIPS 205 WOTS+ (`Wave 2 B` · `BF-C09`)
- **Lane refs:** [`signature-zip.md` D1](signature-zip.md#decisions-needed), [`scheme-crate.md` D1](scheme-crate.md#decisions-needed)
- **What's at stake:** WOTS+C requires every signer to find the strictly smallest counter `c`, which ordinary verification does not check; a separate check can rescan smaller counters. Regular Layer 2 has 512 leaves (~28-sig birthday). Two distinct counters for one leaf drop WOTS+C to ~61–62 bits median; 8 counters forge **any** message in ~2 s against unmodified Rust `0.2.0` (`reproduced`). However, standard FIPS 205 WOTS+ removes only the 6 counter-specific fault classes (not the 60 wrong-value fault classes, where `W1` double computation is still required), increases mean verifier chain steps by `+22.6%` (`+86%` worst-case, non-constant; ~3–4 ms/block 1T, <1 ms 24T), and drops a twice-signed wrong-value key to `~2^39` vs WOTS+C's `~2^61` (single-lane model). Conversely, FIPS 205 WOTS+ adds only `+228 B` (`8,040 B < 8,500 B` budget), makes Regular warm signing `2.0%` faster with zero counter-search tail variance (helping D-02's hardware p90 target), uses a standardized checksum construction (WOTS+C has none for Bonsai's leading-zero + type-0 instantiation), and eliminates the digit-counter selection failure mode.
- **Options:**
  - **(a)** Keep WOTS+C (`7,812 B`), add `W5` rationale, `W1` release rule, `is_canonical`, and CI Signer-gate.
  - **(b)** Switch to standard FIPS 205 WOTS+ (`8,040 B`, 57 chains) across all 3 layers.
  - **(c)** Checksum WOTS+ in Layer 2 only (`+76 B`, `+7.5%` verifier work; two code paths).
- **Recommendations:** Plans (`claude`/`codex`) recommend **(a)**; `gemini` recommends **(b)**.
> Evan: I'm not the right person to understand this yet but let's write this up and I'll pass it along. 

---

### D-02 · Hardware 15 s Target vs Fault Protection (`Wave 2 A` · `BF-C09`, `BF-S12`)
- **Lane refs:** [`signature-zip.md` D3](signature-zip.md#decisions-needed), [`hardware-ecosystem.md` HE-D1](hardware-ecosystem.md#decisions-needed)
- **What's at stake:** A single computation fault in FORS or a lower tree (98%+ of signing work) produces a **verifier-valid** signature that reuses a one-time key (96/96 trials `reproduced`; verify-before-release catches <1% by the model’s work weighting). Closing it requires `W1` double computation (`2.02×` signing time). Meanwhile PR #25 states a 15 s hardware target while its own search table prints 24.8 s, and `W1` pushes Nano S Plus to an estimated ~26 s p90 (no physical device measurement exists yet on `0.2.0`).
- **Options:**
  - **(a)** Require `W1` double computation everywhere and raise the hardware target to ~26 s (keeping current layout).
  - **(b)** Rerun the parameter search with the refitted model and the limit applied to `2×` tree work *(may pick a different layout — must happen before freeze)*.
  - **(c)** Require `W1` for software signers only, and explicitly document that hardware relies on the secure element's glitch detector (one undetected fault breaks the key).
- **Recommendation:** Measure `sign_checked` (Wave 1) and run **(b)** first so we know if a layout near 7,812 B fits 15 s with `2×` work; then pick **(a)** or **(c)** by product judgement. Never stay silent.
> Evan: ahh interesting am I understanding this correctly that were breaking the one time signature here or have a change to? this we definitely need to fix afaiu. not sure on the best solution, I'm okay w/ simply describing the problem and opening a PR w/ the default solution along w/ including the other options

---

### D-03 · Derive Public Seed `S` Inside `KeyGen` + ADRS `type = 7` + Single 40 B `K` (`Wave 2 I` · `BF-C15`)
- **Lane refs:** [`signature-zip.md` D2](signature-zip.md#decisions-needed), [`scheme-crate.md` D2](scheme-crate.md#decisions-needed)
- **What's at stake:** Today `KeyGen(K1, K2, S, mode)` accepts caller-supplied `S` (allowing untrusted `S` or cross-mode `S` reuse, which makes repeated public seeds linkable and violates the intended seed-isolation assumption), splits `(K1, K2)` even though only `K1 ‖ K2` is ever used, and reuses ADRS `type = 0` for the digit hash `G`. Changing any of these alters every public key / signature and vectors.
- **Options:**
  - **(a)** Derive `S = first20(HMAC(K, keyLabel ‖ mode ‖ 2 ‖ SHA512(P)))` inside `KeyGen`, collapse `(K1, K2)` into a single 40 B `K`, and give digit hash `G` dedicated ADRS `type = 7` in the `F` layout (`-3` SHA-256 compressions/verify, aligns with SPHINCS+C tweakable hash), all under one label bump.
  - **(b)** Derive `S` inside `KeyGen` only (smallest key-affecting cleanup).
  - **(c)** Change no bytes; rely on normative wording `W3` forbidding cross-mode `(K1, K2, S)` reuse.
- **Recommendation:** **(a)** if any other decision regenerates vectors (D-01(b) or D-02(b)), or cleanly right now pre-freeze; otherwise **(b)**.
> Evan: let's write this up. if this is just an optimization, we still want to keep track of it. if it has more important properties or issues then let's open a pr for the reccomentation and explain the reasoning alongside the other options

---

### D-04 · PQ Body Script Language & Hash-Opcode / Stack-Copy DoS (`Wave 2 C` · `BF-C08`)
- **Lane refs:** [`protocol-zip.md` D1](protocol-zip.md#decisions-needed), [`common.md` D1](common.md#decisions-needed), [`node.md` N-D3](node.md#decisions-needed)
- **What's at stake:** Because PQ inputs lift `MAX_ARGUMENT_BYTES` from 520 B → 7,813 B to carry Bonsai signatures, any non-signature opcode operating on stack items now consumes 7,813 B blobs. A 0-sigop, CleanStack-valid 200-op body runs `85 × OP_RIPEMD160` on 7,813 B (**164.7 MB / 2 MB block**, **453–791 ms 1T** vs 15–35 ms for 252 real Bonsai sigs), and `OP_3DUP`/`OP_2DROP` can churn **~163–290+ MB/block** of heap allocations. Today 72 undefined bytes are valid in skipped branches and 10 NOPs do nothing, locking their behavior forever once deployed.
- **Options:**
  - **(a)** **Closed opcode allow-list (`R3`):** only explicitly listed opcodes (with `OP_SHA256` as the sole hash opcode, final stack item exactly `0x01`, ≤1 `OP_ELSE`, CLTV 5-byte exception, no altstack, no `OP_CODESEPARATOR`/`OP_RIPEMD160`/NOPs), every other byte invalid anywhere; plus cap/exclude stack-duplication opcodes on >520 B items.
  - **(b)** **Legacy set + patches:** keep legacy script rules, explicitly ban `OP_CODESEPARATOR`, NOPs, and reserved bytes anywhere, cap non-PQ-check hash & stack-dup operands at `520 B` (`A6`), and require empty `altstack`.
  - **(c)** Document today's exact Common behavior as-is (relay-only template filtering for DoS; leaves 453–791 ms 1T worst-case block consensus-valid).
- **Recommendation:** **(a)** (with >520 B stack-dup cap). Cleanest long-term upgradeability and eliminates `OP_RIPEMD160` and altstack malleability permanently.
> Evan: let's write this up and open a pr w/ the reccomentation alongside explaining the other options

---

### D-05 · `MaxInputScriptBytes` (`Wave 2 D` · `BF-C14`)
- **Lane refs:** [`protocol-zip.md` D3](protocol-zip.md#decisions-needed), [`common.md` D2](common.md#decisions-needed)
- **What's at stake:** Revised ZIP `bb64ce8` and merged Common `#815` use `245,760 B` (240 KiB, originally sized for 30 sig pushes before `MaxInputChecks` dropped to 20). The exact derived bound `20 × 7,816 + 10,003` is `166,323 B` (and the largest honest 20-of-200 spend fits in `164,906 B`).
- **Options:**
  - **(a)** Tighten to derived `166,323 B` in ZIP + Common + Zakura together (32% smaller max unverified scan).
  - **(b)** Keep `245,760 B` (already in revised ZIP & merged Common `#815`; Zakura bumps its lockfile to match).
- **Decision:** Keep 245,760 bytes under option (b). The smaller cap budgets for twenty signature pushes and one body. Other legal argument combinations can need more space.
> Evan: let's do option b actually, but again let's document the reasoning and other option in the pr body

**Amended 2026-12-06:** 174,080 bytes. Option (b) kept the value that the ZIP and Common already carried. Both now carry 174,080 bytes (170 KiB): Roman pushed it to zcash/zips#1518 (`5e23a411`), and Adam merged it in Common #822 (`ae5f68eb`) and zakura#2932. The limit fits twenty pushed signatures and the largest pushed body (166,323 bytes) and leaves 7,757 bytes for other arguments, which answers the reason above for the larger cap. Going back to 245,760 would mean reopening the limit with Adam and Roman.

---

### D-06 · Count, Output-Sum & Duplicate-Outpoint Consensus Rules (`Wave 2 E` · `BF-C10`)
- **Lane refs:** [`protocol-zip.md` D4](protocol-zip.md#decisions-needed), [`common.md` D3](common.md#decisions-needed)
- **What's at stake:** Minimal PQ inputs (`body = OP_1`) are 45 B, so 66,666 fit in a 3 MB block — exceeding 2-byte `pq_input_index` (`0..65,535`). Today Common passes 65,537 `OP_1` inputs while rejecting checking inputs at index 65,536 (body-dependent validity). Also, no ZIP rule caps the sum of outputs at `MAX_MONEY` or explicitly forbids one outpoint appearing twice across `tx_in` and `pq_in` (Common's library rules allow duplicates; Zakura rejects them).
- **Options:**
  - **(a)** Add all four consensus rules: `pq_in_count <= 65,536`, `tx_in_count <= 65,536` (ZIP 248), output sum `<= MAX_MONEY`, and no repeated outpoint across `tx_in` + `pq_in`.
  - **(b)** Widen `pq_input_index` to `u32` (changes every sighash; departs from ZIP 248 2-byte index) instead of capping count.
  - **(c)** Omit one or more of the rules.
- **Recommendation:** **(a)** (keep zero-value PQ outputs legal; `BF-S01` fixes the Zakura rollback bug directly).
> Evan: go with reccomendation and write up other options to include in the pr body. if this is just an optimization label as such

---

### D-07 · Sighash & Commitment Batch (`Wave 2 F` · `BF-C12`)
- **Lane refs:** [`protocol-zip.md` D2](protocol-zip.md#decisions-needed), [`common.md` D4–D5](common.md#decisions-needed)
- **What's at stake:** In mixed transactions spending PQ + legacy/Orchard inputs, legacy/shielded signers do not commit to individual spent PQ coin values or locks (reproduced by `t08_other_signers.rs`), breaking ZIP 248 L1436–1445's multi-party input-attribution goal (explicit v7 fee prevents pure fee theft, so no demonstrated direct fee siphoning, but breaks multi-party session consistency). Separately, `commitment = SHA-256(body)` has no domain tag binding `(format, scheme)` (`R12`), and PQ signatures carry a redundant 1-byte hash-type suffix.
- **Options:**
  - **(a)** **`S.4b` only:** move `pq_spent_outputs_digest` into ZIP 248's shared Variant 0 prefix and delete `P.2` (0 wire bytes; leaves `S.3`/`S.4` untouched; restores ZIP 248 property).
  - **(b)** **`S.4b` + `R12` commitment domain tag** (`SHA-256(T ‖ T ‖ format ‖ scheme ‖ body)`) [and optionally drop 1 B hash-type byte] in one vector-regeneration batch.
  - **(c)** Leave digests unchanged and weaken ZIP 248's "all signers commit" statement.
- **Recommendation:** **(a)** (and align `common.md` Step 21 from `R9` to `S.4b`). Decline the 1-byte `S.7` tag (`pzip-27`). Take `R12` only if you want defense-in-depth while vectors are already regenerating.
> Evan: go with reccomendation and write up other options to include in the pr body. if this is just an optimization label as such

---

### D-08 · ZIP 248 `bundleVariant = 0` NU7-vs-NU8 Freeze Coordination (`Wave 2 J` · `BF-C11`)
- **Lane refs:** [`protocol-zip.md` D5](protocol-zip.md#decisions-needed)
- **What's at stake:** PR #1518 unconditionally adds `00 00` PQ counts and `pq_effects_digest`/`pq_auth_digest` to `bundleVariant = 0` while allowing v7 to activate *before* NU8. If v7 activates in NU7 without those fields, NU8 cannot retroactively change `(0, 0)` wire bytes or txids.
- **Options:**
  - **(a)** Keep `bundleVariant = 0` with `A2` condition (requires agreement from ZIP 248 editors): v7 carries the two PQ counts and digests from day 1, with consensus forcing `pq_in_count == pq_out_count == 0` until NU8.
  - **(b)** Register `bundleVariant = 1` for PQ-capable transparent bundles (avoids touching NU7 variant 0, adds a second transparent encoding forever).
- **Recommendation:** **(a)** (Common implements only the rewritten variant 0).
> Evan: this can be lower priority but yeah do a then write up reasoning and other options. 

---

### D-09 · Height-Gated `(format, scheme)` Decoding (`Wave 2 K` · `BF-C13`)
- **Lane refs:** [`node.md` N-D2](node.md#decisions-needed) *(applies to BOTH Common & Zakura)*
- **What's at stake:** Today both Common (`PqTxOut::read`) and Zakura (`v7/codec.rs`) reject unknown `(format, scheme)` pairs statelessly at decode time with no height, and Zakura's stored-coin reader panics on unknown headers. That gives future schemes (e.g. scheme 2 / Format 1) no clean activation-height hook and makes old nodes treat blocks as malformed messages instead of consensus-invalid blocks. *(You noted in `node.md`: "not sure maybe zakura-core/common?" — yes, the shared representation belongs in Common and both Common + Zakura validate it against network upgrade height.)*
- **Options:**
  - **(a)** Preserve raw `(format, scheme)` bytes in Common & Zakura decoders; reject undefined pairs in a height-gated contextual rule (`"defined at the height of the block"`) with a named consensus error, and return an error instead of panicking in Zakura's DB reader.
  - **(b)** Keep stateless decode-time rejection (requires a wire-decoder change and hard fork for every future scheme).
- **Recommendation:** **(a)** before deployment.
> Evan: go with reccomendation and write up other options to include in the pr body. if this is just an optimization label as such

---

### D-10 · One v7 `version_group_id` & 33-Byte `0x04` Receiver Everywhere (`Wave 2 G` · `BF-C16`, `BF-S11`)
- **Lane refs:** [`hardware-ecosystem.md` HE-D2, HE-D3](hardware-ecosystem.md#decisions-needed)
- **What's at stake:** Private Zakura (`0xfffffff7`) and stock `lightwalletd` (`0x8787a320`) reject each other's NU8 blocks byte-for-byte, and `lightwalletd` PR 649 / `lightwalletd.pq` / Vizor still use 32-byte `0x04` while ZIP #1518 & Common use 33 bytes (`[scheme, commitment[32]]`).
- **Options:**
  - **Group ID:** (a) Wait for official ZIP 248 assignment (refusing provisional IDs on Mainnet in code until assigned); (b) adopt `0x8787a320` now across all repos.
  - **Receiver `0x04`:** 33 bytes everywhere, drop 32-byte path completely (no compatibility adapter).
- **Recommendation:** ZIP 248 assignment (with Mainnet refusal on provisional IDs until assigned) + 33-byte `0x04` everywhere.
> Evan: doeds this get fixed after we cut a release and the downstream things update? if so then we likely don't need to worry about it I dont think. we do need to stick to the zip

---

### D-11 · Unified Address & UIVK `0x04` Wire Rules (`Wave 2 L` · `BF-C17`)
- **Lane refs:** [`protocol-zip.md` D7](protocol-zip.md#decisions-needed), [`common.md` D6–D8](common.md#decisions-needed), [`node.md` N-D8](node.md#decisions-needed)
- **What's at stake:** Five intertwined wire-format rules in `zcash/zips#1518`, Common, and Zakura:
  1. **`0x04` in Revision 0 UAs:** allow or forbid? *(Common `main` and `#816` currently disagree!)*
  2. **Unknown typecode beside `0x04`:** PR #1518 currently says reject all unknown items (violating ZIP 316 and breaking forward compatibility with future PQ shielded pools like Xiphos), vs forbidding only pre-PQ `{0x00, 0x01, 0x02}` and ignoring unknown items (matching ZIP 316; also resolves Zakura `N-D8` `address.rs:126`).
  3. **UIVK `0x04` list max `N`, duplicates & prefix re-import:** unbounded today (panics `encode()` at 79,439 entries); pick cap (`1,000` vs `2^16`), reject duplicates, make strict-prefix re-import a no-op, state "same account" requires authorized account context and matching overlap, and preserve unknown scheme entries and their positions inside UIVK `0x04`.
  4. **BIP-350 conformance in `Encoding::decode` (`common-10`):** fix uppercase + zero-padding check for Revision 2 only vs all revisions vs leave documented.
- **Recommendation:** (1) Reject `0x04` in R0 and in all UFVKs (`MUST`); (2) forbid `{0x00, 0x01, 0x02}` beside `0x04` and ignore unknown receivers (both Common & Zakura); (3) `N <= 2^16`, reject duplicates, prefix re-import = no-op, entry 0 identifies a candidate; require matching full overlap and authorized account context; (4) enforce BIP-350 for Revision 2 now (audit deployed R0 strings before changing R0).
> Evan: I'm missing what the problem here is tbh go with reccomendation and write up other options to include in the pr body. if this is just an optimization label as such. iirc we only use the 0x04 to select format 0 or something? that might be relevant here

---

### D-12 · Key Derivation Constants, Recovery Gap, Body Templates & Coinbase PQ (`Wave 2 M & N` · `BF-C18`, `proto D6`)
- **Lane refs:** [`wallet.md` WD-1, WD-2, WD-5](wallet.md#decisions-needed), [`protocol-zip.md` D6, D8](protocol-zip.md#decisions-needed), [`node.md` N-D4](node.md#decisions-needed)
- **What's at stake:** Four small freeze gates that lock in wallet recovery & coinbase rules forever:
  1. **ZIP-32 derivation (`WD-1`):** adopt `"Zcash PQ transparent keys"` + official ZIP number (replacing `PROVISIONAL` / `0xFFFF`).
  2. **Recovery constants (`WD-2`):** make `G = 10`, settlement depth `1,000`, and `"used" = ever received` normative in ZIP #27 (mismatched gaps lose funds in 170/200 lives).
  3. **Standard body templates & UIVK descriptor (`WD-5` / `proto D8`):** define `pq1`, `pqmulti`, `pqrecover`, `+salt` and checked text descriptor in ZIP now (even if wallet v1 ships single-key only) so UIVK `0x04` doesn't lock out descriptors later.
  4. **Coinbase PQ outputs (`proto D6` / `node N-D4`):** keep `MAY` (already normative & implemented) and delete the conflicting Open Question, vs forbid.
- **Recommendation:** (1) Official ZIP # + `"Zcash PQ transparent keys"` (keep Mainnet refusal guard until assigned); (2) `G = 10`, depth `1,000`, ever-received `MUST`; (3) define templates + descriptor in ZIP now; (4) keep coinbase `MAY` (noting coinbase PQ coins still require a shielded hop to spend).
> Evan: go with reccomendation and write up other options to include in the pr body. if this is just an optimization label as such

---

## Part 2: Non-Consensus Important Decisions (Reversible / Pre-Mainnet Policy & Crate 1.0)

These do **not** alter consensus or wire bytes, so they can be decided alongside or right after Part 1:

| ID | Bug / Lane Ref | Question & Options | Recommendation |
|---|---|---|---|
| **D-13** | `BF-I19` · [`signature-zip.md` D6](signature-zip.md#decisions-needed), [`scheme-crate.md` D3](scheme-crate.md#decisions-needed) | **API & vector naming before 1.0:** rename `sk_seed`/`sk_prf`/`Custody` → `k1`/`k2`/`public_seed`/`HighVolume` with distinct newtypes vs keep `0.2.0` names. | Rename & retype before 1.0 & vector freeze (swapping `[u8; 20]` today publishes a secret). |
| **D-14** | `BF-S04`, `BF-I14`, `BF-C07` · [`scheme-crate.md` D4, D5, D6, D8](scheme-crate.md#decisions-needed) | **Bonsai crate defaults:** (a) make `sign_checked` default `sign()`? (b) drop `ring-verifier` from default after measuring non-SHA-NI x86 + ARM64? (c) merge PR #13 behind gates with 1-worker default? (d) close PR #12 unless non-SHA-NI needs it? | (a) Yes; (b) portable default after 2 missing CPU measurements; (c) merge PR #13 behind gates; (d) close PR #12. |
| **D-15** | `BF-S06`, `BF-I22` · [`signature-zip.md` D4, D5](signature-zip.md#decisions-needed), [`scheme-crate.md` D7](scheme-crate.md#decisions-needed), [`wallet.md` WD-4](wallet.md#decisions-needed) | **Signing budget:** (a) apply `W2` MUST-count to every externally driven signer in either profile (`BudgetedSigner` in crate + durable SQLite ledger + exit reserve)? (b) lower Regular budget to `2^20.5` (weakest 0.1% ≥ 161.4 b) or qualify `2^21` as "on average"? | (a) Yes (both profiles, durable counter + exit reserve); (b) `2^20.5` if Requirements keeps "at least 160 bits". |
| **D-16** | `BF-I20` · [`node.md` N-D7](node.md#decisions-needed) | **Mempool peer action on consensus-invalid PQ input script:** ignore vs stateless ban with upgrade grace period *(your `node.md` constraint: protect honest peers, ban only demonstrably stateless invalidity + evaluate upgrade grace window)*. | Split `NonStandardInputs` vs `Script(Error::Pq(..))` and set exact stateless-ban grace window around NU8. |
| **D-17** | `BF-I21` · [`node.md` N-D6](node.md#decisions-needed) | **`gettxout` for unspent PQ coins:** today returns `null` (same as spent) because PQ outputs have no `scriptPubKey`; return an object with `pq: {format, scheme, commitment}` and no `scriptPubKey`? | Return unspent object with `pq` field (preserves unspent detection with client compatibility to verify). |
| **D-18** | `BF-I23` · [`protocol-zip.md` D9](protocol-zip.md#decisions-needed), [`node.md` N-D5](node.md#decisions-needed), [`wallet.md` WD-7](wallet.md#decisions-needed) | **PQ dust relay policy (NOT consensus — reversible):** keep `57 zat` (legacy 148 B formula) vs `2,382 zat` (7,904 B formula, `node.md`) vs `21,200 zat` (53 actions × 400, `protocol-zip.md`). Also reconcile 5,000 / 1,000 / 400 marginal fee rates. | Relay policy only (reconcile `node.md` vs `protocol-zip.md`); enforce wallet spend-cost floor (`WI-5`) regardless. |
| **D-19** | `BF-S02`, `BF-S10` · [`wallet.md` WD-3, WD-6, WD-8, WD-9](wallet.md#decisions-needed), [`common.md` D9–D10](common.md#decisions-needed) | **Wallet & PCZT policy:** (a) put Signer rules S1–S7 in a companion ZIP and rename unchecked `Bundle::sign` → `sign_unchecked`? (b) v1 issues Regular only (`WD-6`)? (c) linked scanned block hashes for settlement now (`WD-8`)? (d) keep refusing expiring addresses in v1 (`WD-9`)? | (a) Yes + rename; (b) Regular only in v1; (c) linked scanned hashes now; (d) keep refusing `0xE0`/`0xE1` in v1. |
| **D-20** | `BF-S11` · [`hardware-ecosystem.md` HE-D4, HE-D5, HE-D6](hardware-ecosystem.md#decisions-needed), [`tooling-ci.md` Decisions 1–8](tooling-ci.md#decisions-needed) | **Ecosystem & CI:** (a) canonical `lightwalletd` branch (upstream stack 647–649; retire `lightwalletd.pq`)? (b) which hardware devices gate launch (Ledger + Keystone vs Ledger only vs software first)? (c) dedicated host for fuzz/mutation campaigns? | (a) Upstream stack 647–649; (b) record in candidate manifest; (c) one dedicated droplet for campaigns + 60 s smoke in scheduled CI. |

> Evan (any Part 2 notes):

---

## Part 3: Already Decided by Evan

- **`Wave 2 H` / `N-D1` (Decided):** PQ activates strictly at each network's NU8 height via the existing network-upgrade mechanism, preserving devnet-from-NU8 support. Remove the separate Regtest PQ height (`BF-C05`, [`node.md`](node.md#decisions-needed)).
- **`N-D9` (Decided):** Common pin bumps to Zakura go through normal PR bumps ([`node.md`](node.md#decisions-needed)).
- **Signer correctness (Decided 2026-12-06):** the signer MUST work correctly. Checked release, the smallest-counter rule, no unchecked release path, erasure and a durable count that no retry, restore or copy rewinds must all ship before any PQ wallet does. Port `bonsai#23`/`#25` to `zpq-blake2-160` 0.3.0. Issues: [bonsai#42](https://github.com/valargroup/bonsai/issues/42), [wallet-libraries#478](https://github.com/zakura-core/wallet-libraries/issues/478).
- **`WD-4` / D-15 copies (Decided 2026-12-06):** each copy of a key gets a fixed share of the key's budget, 1/16 (131,072 Regular, 16,777,216 High-volume). Every restore, import or reinstall that lost its database is a new copy and starts at zero. Implemented on `wallet#469` (`1fc8dcca`) and specified in zips#45 (budget-8, budget-12). The share size was re-derived the same day ([budget-first-principles.md](budget-first-principles.md)). Copies split a user's signatures rather than add to them, so the share bounds a malfunctioning copy, not the number of copies. 2^17 holds: only 16 Zcash keys ever reached it, all at service volume, and 16 malfunctioning copies leave a key at its budget. No rollback detection: a rollback costs at most one share, and only during a malfunction.
- **`WD-8(b)` / D-19(c) (Decided 2026-12-06, then narrowed the same day):** the proof-of-work header check and payment binding are out of scope, because every light wallet already trusts its server for settlement. [zips#47](https://github.com/valargroup/zips/issues/47) now covers only the PQ-specific harm: a restore misses payments after a server fakes settlement. Fix: watch `M` indices past the issue window, and offer a deeper rescan. This is wallet-only and not release-blocking.
- **`N-D10` (Noted):** ZIP 317 marginal-rate discrepancy is likely not PQ-specific; track separately unless PQ-specific ([`node.md`](node.md#decisions-needed)).
