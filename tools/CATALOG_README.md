# Bonsai (`ZPQ-SHA2-160`) & Zcash PQ Transparent Protocol — Verification Hub

> **Release Readiness Verdict:** **GO** for Phase 2 executable test/fuzz/benchmark/tooling implementation — **HARD NO-GO** for ZIP freeze or NU8 Mainnet deployment until all **7 P0 Pre-Deployment Gates** below close.

This directory is the unified, read-only verification workspace for the **Bonsai post-quantum transparent signature scheme (`ZPQ-SHA2-160 0.2.0`)** and its Zcash protocol integration (**ZIP PR [`zcash/zips#1518`](https://github.com/zcash/zips/pull/1518)**, **`valargroup/zips#25`**, **`valargroup/zips#27`**). Zero source repositories are modified by anything in this tree; all Phase 2 executable harnesses compile read-only against canonical checkouts using isolated `CARGO_TARGET_DIR=/tmp/bonsai-pt-*` build directories.

---

## 1. Executive Snapshot (368 Verified Items, 0 Broken Cross-Refs)

| Audit Track | Directory | Files | ID Series | Items | Status |
|---|---|---:|---|---:|---|
| **Specification Audit** | [`01-spec-audit/`](01-spec-audit/) | 4 | `SPEC-001`–`035`, `SPEC-101`–`129` | 64 | VERIFIED PASS |
| **Implementation Audit** | [`02-impl-audit/`](02-impl-audit/) | 4 | `IMPL-001`–`062` | 62 | VERIFIED PASS |
| **Property, Test, Fuzz, Bench, Tooling & Roadmap Catalog** | [`03-property-catalog/`](03-property-catalog/) | 5 | `PROP` (46), `TEST` (50), `VEC` (10), `FUZZ` (18), `BENCH` (16), `TOOL` (14), `BUG` (14), `FOOT` (22), `IMP` (18), `FUT` (10), `MISC` (4) | 222 | VERIFIED PASS |
| **Adversarial Red-Team & Cross-Verification** | [`04-adversarial-review/`](04-adversarial-review/) | 3 | `ADV-001`–`020` + 20/20 traceability report | 20 | VERIFIED PASS |
| **Master Index & Catalog Tooling** | [`BY-CATEGORY.md`](BY-CATEGORY.md), [`catalog.json`](catalog.json), [`tools/`](tools/) | 5 | Unified graph over all 15 contiguous series | **368** | **100% traced** |
| **Phase 2: Python Oracle, KATs, WOTS+C Forgery PoC & ZIP Patches** | [`05-tooling-and-oracles/`](05-tooling-and-oracles/) | — | `VEC-001`–`010`, `TOOL-005`, `ADV-001` PoC, ZIP patches | Phase 2 | Executable |
| **Phase 2: Rust Harness (`valargroup/bonsai` + `zakura-core/common`)** | [`06-harness-bonsai-and-common/`](06-harness-bonsai-and-common/) | — | `PROP-001`–`035`, `FUZZ-001`–`011`, `BENCH-001`–`008`, PoCs | Phase 2 | Executable |
| **Phase 2: Rust Harness (`zakura-core/zakura` + `wallet-libraries`)** | [`07-harness-zakura-and-wallet/`](07-harness-zakura-and-wallet/) | — | `PROP-036`–`046`, `FUZZ-012`–`017`, `BENCH-010`–`014`, PoCs | Phase 2 | Executable |

### Counts Across All 10 Requested Categories (Multi-Labeled)

| Category | Items | `P0-critical` | `P1-high` | `P2-medium` | `P3`/`info` | Browse / Query |
|---|---:|---:|---:|---:|---:|---|
| `property` | 184 | 129 | 47 | 7 | 1 | [`BY-CATEGORY.md#cat-property`](BY-CATEGORY.md#cat-property) |
| `test-case` | 189 | 134 | 44 | 11 | 0 | [`BY-CATEGORY.md#cat-test-case`](BY-CATEGORY.md#cat-test-case) |
| `fuzz` | 96 | 73 | 20 | 3 | 0 | [`BY-CATEGORY.md#cat-fuzz`](BY-CATEGORY.md#cat-fuzz) |
| `benchmark` | 56 | 24 | 20 | 10 | 2 | [`BY-CATEGORY.md#cat-benchmark`](BY-CATEGORY.md#cat-benchmark) |
| `tooling` | 57 | 26 | 17 | 11 | 3 | [`BY-CATEGORY.md#cat-tooling`](BY-CATEGORY.md#cat-tooling) |
| `footgun` | 83 | 31 | 34 | 16 | 2 | [`BY-CATEGORY.md#cat-footgun`](BY-CATEGORY.md#cat-footgun) |
| `improvements` | 79 | 27 | 30 | 18 | 4 | [`BY-CATEGORY.md#cat-improvements`](BY-CATEGORY.md#cat-improvements) |
| `future-ideas` | 16 | 0 | 0 | 7 | 9 | [`BY-CATEGORY.md#cat-future-ideas`](BY-CATEGORY.md#cat-future-ideas) |
| `bugs` | 98 | 47 | 37 | 14 | 0 | [`BY-CATEGORY.md#cat-bugs`](BY-CATEGORY.md#cat-bugs) |
| `misc` | 10 | 3 | 2 | 3 | 2 | [`BY-CATEGORY.md#cat-misc`](BY-CATEGORY.md#cat-misc) |

---

## 2. The 7 P0 Pre-Deployment Release Gates

Every gate below is backed by direct spec/source citations and MUST close before ZIP finalization or NU8 deployment (full details in [`04-adversarial-review/03-cross-verification-report.md`](04-adversarial-review/03-cross-verification-report.md#L134-L141) and [`03-property-catalog/04-footguns-improvements-future.md`](03-property-catalog/04-footguns-improvements-future.md)):

| Gate | Blocker Area | Concrete Action Required | Key IDs | Target Repo(s) |
|---|---|---|---|---|
| **Gate 1** | **Crypto Architecture (WOTS+C vs FIPS 205 WOTS+)** | Decide via `BENCH-006`: standard FIPS 205 WOTS+ (`8,040 B < 8,500 B` budget, `~3,796` weighted SHA-256 blks faster Regular warm signing) eliminates the unverifiable smallest-counter Layer-2 512-leaf (~27-sig birthday) silent universal forgery cliff. | `ADV-001`, `SPEC-105`, `IMPL-023`, `PROP-012`, `IMP-001` | `valargroup/bonsai`, `zcash/zips` |
| **Gate 2** | **ZIP 248 & Sighash Amendments** | Amend ZIP 248 §7.1.2 (pure-PQ tx validity) & coinbase output-value accounting; lock NU7-vs-NU8 `bundleVariant = 0` freeze coordination; bind `pq_spent_outputs_digest` into shared Variant 0 prefix (`S.3`/`S.4`) + 1-byte `S.7` domain tag; widen `pq_input_index` to `uint32` for 3 MB blocks (`66,666 > 65,535`). | `ADV-009`, `ADV-012`, `SPEC-101`–`104`, `SPEC-106`, `BUG-003`, `IMP-002`–`004` | `zcash/zips`, `zakura-core/common`, `zakura-core/zakura` |
| **Gate 3** | **PQ Script Consensus Split & DoS Closures** | Explicitly ban `OP_CODESEPARATOR` (`0xab`) in PR #1518 (closing live P0 split vs `zcash_script/src/opcode/mod.rs:1410`); settle 6 script ambiguities + `OP_NOP1`/`OP_NOP3`–`OP_NOP10`; align `MaxInputScriptBytes = 240 KiB`; cap non-PQ-check script hash-op operands at `520 B` (closing 164.7 MB/2 MB block `OP_RIPEMD160` 0-sigop DoS); add PQ sigops to `zakura-consensus/check.rs` pre-verify gate. | `ADV-004`–`006`, `SPEC-128`, `SPEC-129`, `IMPL-030`, `IMPL-031`, `IMPL-036`, `BUG-005`, `BUG-011`, `IMP-009` | `zcash/zips`, `zakura-core/common`, `zakura-core/zakura` |
| **Gate 4** | **Ecosystem Wire, Crypto & ZIP-32 Alignment** | Unify all repos onto `zpq-sha2-160 0.2.0` (`v1` labels, `SHA-512(P)=37098b...`), 33-byte `0x04` UA/UIVK, `NU8`, and normative `valargroup/zips#27` context (`"Zcash PQ transparent keys"` + official ZIP number); fix `lightwalletd.pq` `ProbePQSupport` 32B wire break. | `ADV-010`, `IMPL-024`, `IMPL-042`, `IMPL-047`, `IMPL-049`, `BUG-001`, `BUG-002`, `BUG-007`, `BUG-008`, `IMP-011` | All repos + `zcash/zips` |
| **Gate 5** | **ZIP 316 R2 Address & Viewing Key Compliance** | Land `common#794` (33 B UIVK `0x04`, reject UFVK `0x04`), fix `Encoding::decode` BIP-350 split-brain, fix `Bech32mZip316::CODE_LENGTH` 2.62 MB panic, reject `Receiver::Unknown(0x00..0x04)` spoofing (`unified.rs:1012`), and replace unknown-receiver ban with pre-PQ blocklist `{0x00, 0x01, 0x02}`. | `ADV-011`, `SPEC-110`, `SPEC-111`, `SPEC-118`, `IMPL-025`–`028`, `BUG-010`, `IMP-008` | `zakura-core/common`, `zakura-core/zakura`, `zcash/zips` |
| **Gate 6** | **Node State Integrity & Wallet Safety** | Fix `zakura` `rollback.rs:1079` 0-zatoshi PQ index deletion & unchecked `received` overflow (`chain/index.rs:236`, `chain.rs:2299`); enable `Utxo::pq_lock` in Zakura proptests; encapsulate `PqPoolState` & fix changing-window/out-of-window/`PqKeyIndex::MAX`; gate settlement on verified headers (never untrusted `lightwalletd` `chain_tip()`); enforce `ExpiryTime` (`0xE1`) & `propose_pq_sweep` dust guard. | `ADV-015`, `ADV-017`–`019`, `IMPL-035`, `IMPL-038`, `IMPL-041`, `IMPL-044`–`046`, `BUG-006`, `BUG-013`, `IMP-013` | `zakura-core/zakura`, `zakura-core/wallet-libraries` |
| **Gate 7** | **Signer & Verifier Hardening + Backend Selection** | Add `signed == PK.root` self-check, fallible `Result` sign API, complete stack/HMAC/Ledger secret zeroization, Regular-mode budget enforcement, Cortex-M3 `dsp` guard, and cross-CPU `sha2` (`DIRECT=true`) vs `ring-verifier` vs AVX2 benchmark decision (`BENCH-003`). | `ADV-002`, `ADV-007`, `ADV-008`, `IMPL-017`–`020`, `IMPL-022`, `IMPL-048`, `BUG-004`, `BUG-009`, `IMP-005`–`007`, `IMP-014` | `valargroup/bonsai`, `zakura-core/common`, `zakura-core/zakura`, `zakura-core/wallet-libraries`, `hardware` |

---

## 3. Canonical Revisions Audited (Current vs Stale)

| Component | Canonical Revision Audited | Status |
|---|---|---|
| **Protocol ZIP** (`zcash/zips#1518`) | `origin/roman/mac/claude/pq-transparent-protocol-upstream` @ `e3a35a32` | Canonical |
| **Bonsai Signature ZIP** (`valargroup/zips#25`) | `origin/valar-bonsai-draft` @ `d7112ed7` (`v1` labels, `SHA-512(P) = 37098baa...875b2b`) | Canonical |
| **Key Derivation ZIP** (`valargroup/zips#27`) | `roman/mac/codex/pq-wallet-derivation` @ `b67bd7cd` | Canonical |
| **Core Bonsai Crate** (`valargroup/bonsai`) | `zpq-sha2-160 0.2.0` (`f5b15c5b` / `main` `289d172e`) | Canonical |
| **Common Stack** (`zakura-core/common`) | `main` @ `70148e5a` (`7.0.0-alpha.2` + `#812`, `NU8`, **33-byte `0x04`**) | Canonical |
| **Full Node** (`zakura-core/zakura`) | `zakura.pqt-land-index` @ `a785b05800` | Canonical |
| **Wallet Keys** (`zakura-core/wallet-libraries`) | `wallet-libraries.pq-keys` @ `d6e2f404` (`0.2.0`) | Canonical |
| **Wallet Backend / Lightwalletd / Vizor** | `wallet-libraries.pq-backend@f6632c93`, `lightwalletd.pq@ec48c79`, `vizor-wallet.pq-regtest@32206204e` | **Stale (`0.1.0` / 32-byte `0x04`) — rebase required** |

---

## 4. Quickstart CLI Commands

All catalog scripts use **Python 3 stdlib only** (run from `/home/evan/src/valar/art/inbox/pq-trans/property-testing/`):

```bash
# 1. Inspect master catalog statistics (tracks, series, priorities, 10 categories, 8 repos, layers)
python3 tools/query_catalog.py --stats

# 2. List all 7 P0 pre-deployment release gates
python3 tools/query_catalog.py --gates

# 3. Filter by category, priority, target repo, layer, or search term
python3 tools/query_catalog.py --category fuzz --priority P0
python3 tools/query_catalog.py --repo zakura --category bugs
python3 tools/query_catalog.py --repo bonsai --category benchmark
python3 tools/query_catalog.py --layer script-consensus --priority P0
python3 tools/query_catalog.py --search OP_CODESEPARATOR

# 4. Inspect full card + bidirectional cross-reference graph for specific ID(s)
python3 tools/query_catalog.py --id ADV-001 PROP-012 IMPL-030

# 5. Export a filtered slice as Markdown or JSON
python3 tools/query_catalog.py --repo wallet-libraries --priority P0,P1 --format md
python3 tools/query_catalog.py --category improvements --priority P0 --format json

# 6. Run the automated integrity & traceability verification gate (exits 0 on full pass)
python3 tools/traceability_check.py --verbose --check-phase2

# 7. Verify catalog.json & BY-CATEGORY.md are up-to-date (or regenerate after any Phase 1 edit)
python3 tools/build_catalog.py --check
python3 tools/build_catalog.py
```

### Phase 2 Executable Harnesses & Oracles

- **Python Oracle, KAT Vectors (`VEC-001`–`010`), WOTS+C Forgery PoC & ZIP Patch Plan:** see [`05-tooling-and-oracles/RESULTS.md`](05-tooling-and-oracles/RESULTS.md)
- **Rust Property Suite, Bug Reproducers, Fuzzers & Benchmarks (`bonsai` + `common`):** see [`06-harness-bonsai-and-common/RESULTS.md`](06-harness-bonsai-and-common/RESULTS.md) (`CARGO_TARGET_DIR=/tmp/bonsai-pt-06`)
- **Rust Property Suite, Bug Reproducers, Fuzzers & Benchmarks (`zakura` + `wallet-libraries`):** see [`07-harness-zakura-and-wallet/RESULTS.md`](07-harness-zakura-and-wallet/RESULTS.md) (`CARGO_TARGET_DIR=/tmp/bonsai-pt-07`)

---

## 5. Complete Directory Map

```text
property-testing/
├── README.md                         # This executive overview, 7 P0 gates & quickstart
├── BY-CATEGORY.md                    # Auto-generated master index across all 10 categories & 8 repos
├── catalog.json                      # Machine-readable catalog of all 368 items + cross-ref graph
├── .gitignore                        # Ignores Cargo targets, Python caches & fuzz temp artifacts
├── tools/
│   ├── build_catalog.py              # Deterministic extractor/generator -> catalog.json & BY-CATEGORY.md
│   ├── query_catalog.py              # Interactive CLI (--category, --priority, --repo, --layer, --search, --stats, --gates)
│   └── traceability_check.py         # Automated contiguity, anchor, link & 100% traceability CI gate
├── 01-spec-audit/                    # SPEC-001..035, SPEC-101..129 (ZIPs #1518, #25, #27, 248, 316)
├── 02-impl-audit/                    # IMPL-001..062 (repo map, test inventory, line-by-line audit, entrypoints)
├── 03-property-catalog/              # 222 items: taxonomy, PROP, TEST, VEC, FUZZ, BENCH, TOOL, BUG, FOOT, IMP, FUT, MISC
├── 04-adversarial-review/            # Threat model, ADV-001..020, Phase 1 cross-verification & Phase 2 sign-off
├── 05-tooling-and-oracles/           # Phase 2 Python Bonsai oracle, KAT generator, WOTS+C forgery PoC, inspector CLI
├── 06-harness-bonsai-and-common/     # Phase 2 executable Rust harness for valargroup/bonsai & zakura-core/common
└── 07-harness-zakura-and-wallet/     # Phase 2 executable Rust harness for zakura-core/zakura & wallet-libraries
```
