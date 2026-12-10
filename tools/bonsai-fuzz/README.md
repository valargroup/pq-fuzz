# `bonsai-fuzz` — Funded Live 3-Pool NU8 Testnet Fork & Regtest Fuzzer

Standalone live transaction fuzzer, adversarial mutation prober, expectation/post-check trace oracle, and latency telemetry tool for Zakura NU8 (ZIP 248 v7 / ZIP 273 PQ Transparent Bonsai / Legacy Transparent / Shielded Ironwood `ironwood_v3`).

Pinned to stock `zakura-core/zakura @ b613f680f9` (`origin/main`) and `zakura-core/common @ 38ce631413` (`origin/main`, including fixed-context `ZcashT` PQ signing `#871` and `zpq-blake2-160 0.4.0-rc.2` `#872`).

## Capabilities

1. **Deterministic & Randomized Live Transaction Fuzzing (`fuzz`, `dry-fuzz`, `run`):**
   - Seeded deterministic crazy v7/PQ AST generator (`FuzzRng`, profiles: `chaos`, `script-ast`, `threshold-zoo`, `boundary-slammer`, `topology-zoo`, `ironwood-crosspool`).
   - Exercises nested `OP_IF`/`OP_NOTIF` with decoy `CHECKPQSIG` branches, `SHA256`/`HASH256` up to 520B, altstack stashing of 7,812B signatures and >520B blobs, `0 OP_ROLL` on 7,812B signatures, `DUP`/`IFDUP`/`SWAP`/`ROT`/`2SWAP`/`2ROT`/`ROLL`/`NIP`, arithmetic puzzles, height & UNIX-time `CLTV`, declined empty signatures, arbitrary-base `CHECKPQSIGADD` thresholds (up to 25 slots / 20 checks), 201-op / ~10 KB body / 166,912B input-script / 320,000B mempool-max / 57-zat PQ dust boundary slammers, and multi-hop PQ rollover sweeping across waves.
2. **Full 3-Pool Interactions (Legacy Transparent ↔ PQ Transparent Bonsai ↔ Shielded Ironwood):**
   - Persists an isolated Ironwood spending key at `<state>/private/ironwood-key.json` (`0600`, zeroized on drop, never written to `state.json` or traces).
   - Bootstraps and scans the Ironwood commitment tree via `z_gettreestate` + `getblock(..., 0)`, maintains `IncrementalWitness` paths and nullifier tracking across reorgs, and builds/proves/verifies `BundleVersion::ironwood_v3()` (`PostNu6_3`) transactions in Bonsai-budget-safe order (Halo2 + RedPallas → ECDSA → Bonsai).
   - Exercises all cross-pool topologies (`legacy_to_ironwood`, `pq_to_ironwood`, `ironwood_to_pq`, `ironwood_to_ironwood_cross_addr`, `ironwood_to_ironwood_same_addr_restricted`, `ironwood_to_legacy`, `all_three_pools_mixed`, `all_dummy_zero_net_ironwood`) with exact 3-pool zatoshi reconciliation.
3. **Live Adversarial Mutation Probing (36 Classes):**
   - 28 PQ/v7/wire mutations + 8 Ironwood mutations (Halo2 proof bitflip/non-canonical length, RedPallas spend-auth & binding sig bitflips, unknown anchor, forbidden `0x00` flags, `value_balance` mismatch, non-zero `lock_time` with no transparent inputs).
   - Local safety gate guarantees every mutation fails local consensus/standardness before live `sendrawtransaction` probing.
4. **Expectation, Raw-Bytes Post-Check Oracle & Latency Stats:**
   - Logs every live transaction to `<state>/fuzz-traces.jsonl` (`0600`) with `expectation` (`AcceptAndConfirm` / `Reject`), `verdict` (`Pass`, `UnexpectedAccept`, `UnexpectedReject`, `NodeErrorOrCrash`), `raw_bytes_sha256`, RPC response, and immediate + delayed wave-end mempool/chain post-checks comparing exact serialized bytes SHA-256 (avoiding v7 non-malleable `txid` collisions on authorization mutations).
   - Writes full reproducer raw hex for any `UnexpectedAccept` or anomaly to `<state>/fuzz-findings.jsonl`.
   - Reports min / p50 / p95 / max / avg latencies for `sign_and_prove_ms`, `submit_rpc_ms`, `mempool_accept_ms`, `confirm_ms`, `confirm_blocks`, and `reject_rpc_ms`.

## Build & Test

Requires Rust `1.97+` (e.g. `cargo +1.100.0`):

```bash
cd tools/bonsai-fuzz
cargo +1.100.0 clippy --all-targets -- -D warnings
cargo +1.100.0 test
```

## Usage

```bash
# Offline dry-run generator + local script/Bonsai/mutation verification (no node or funds needed)
cargo +1.100.0 run -- dry-fuzz --profile chaos --count 50 --sign-sample 5 --max-sigs 12

# 1. Generate a treasury key (0600) and bind a state dir to a Testnet fork or Regtest node
cargo +1.100.0 run -- keygen --network testnet --out ./keys/treasury.json
cargo +1.100.0 run -- init --state ./state --manifest-url http://127.0.0.1:8080/v1/network \
  --rpc http://127.0.0.1:18232 --checkpoint <HEIGHT>:<HASH>

# 2. Quote required funding & print a public funding request (never prints secrets)
cargo +1.100.0 run -- plan --state ./state --key-file ./keys/treasury.json
cargo +1.100.0 run -- request --state ./state --key-file ./keys/treasury.json

# 3. Run live 3-pool chaos + Ironwood + adversarial mutation fuzzing
cargo +1.100.0 run -- fuzz --state ./state --key-file ./keys/treasury.json \
  --profile chaos --waves 5 --per-wave 4 --adversarial-probes 8 --workers 2
```

Swap `--profile` among `chaos`, `script-ast`, `threshold-zoo`, `boundary-slammer`, `topology-zoo`, or `ironwood-crosspool`, or set `--waves 0` to fuzz continuously until funds run low.
