# `bonsai-fuzz` — 24h-by-Default Live 3-Pool NU8 Testnet Fork & Regtest Fuzzer

Standalone continuous live transaction fuzzer, 54-class adversarial mutation prober, full transaction lifecycle follow-through oracle (`accepted`, `committed`, `deeply_confirmed`, `rejected`, `evicted`, `expired`, `reorged_out`, `recommitted`, `bytes_tampered`, `unexpected_accept`), and latency telemetry tool for Zakura NU8 (ZIP 248 v7 / ZIP 273 PQ Transparent Bonsai / Legacy Transparent / Shielded Ironwood `ironwood_v3` / ZIP 233 NSM).

Pinned to stock `zakura-core/zakura @ b613f680f9` (`origin/main`) and `zakura-core/common @ 38ce631413` (`origin/main`, including fixed-context `ZcashT` PQ signing `#871` and `zpq-blake2-160 0.4.0-rc.2` `#872`).

## Default 24-Hour Continuous Fuzzing Campaign

Running `bonsai-fuzz fuzz --state <DIR> --key-file <KEY>` with **no extra flags** automatically runs a **24-hour straight campaign (`--duration 24h`)**:

- **Self-healing long-run loop**: recovers from individual tx rejections, evictions, timeouts, and transient RPC errors without aborting (logging anomalies + reproducers to `<state>/fuzz-findings.jsonl`), compacts `state.json` periodically, enforces bounded O(1) memory across tens of thousands of transactions, handles `Ctrl-C` gracefully, and waits cleanly for treasury top-ups if funds dip mid-campaign (pass `--stop-when-empty` to exit instead).
- **Automatic profile rotation (`--profile chaos`)**: cycles across every weird PQ script AST family, threshold zoo, boundary slammer, topology zoo, unmined PQ mempool chains, ZIP 233 NSM burns, `OP_RETURN`, and 3-pool Ironwood cross-pool transactions.
- **Live dashboard + heartbeats**: atomically updates `<state>/campaign-status.json` after every wave and prints concise 1-line progress heartbeats to `stderr`.

## Weird Valid Cases & 3-Pool Coverage

1. **Crazy ZIP 273 PQ Script ASTs (17 guards × 11 exotic auth families)**:
   - Depth-4 nested `OP_IF`/`OP_NOTIF`/`OP_ELSE` labyrinths with dead `CHECKPQSIG*` decoys.
   - `OP_SIZE` directly on 7,812-byte Bonsai signatures and >520B blobs + `OP_DEPTH`.
   - Multi-sig altstack LIFO juggling (stashing 2 × 7,812B sigs onto altstack around hash/arith puzzles) + chained `0 OP_ROLL` on 7,812B sigs + `OP_NIP` on >520B blobs + `OP_2SWAP`/`OP_2ROT`.
   - Inverted declined signature (`OP_0 <pk> OP_CHECKPQSIG OP_NOT`), keyless pure hash+CLTV+arith PQ puzzles (0 `CHECKPQSIG`s), `0-of-N` all-declined `CHECKPQSIGADD` thresholds, duplicate-pubkey same-digest reuse, sparse `1-of-25` declined thresholds, and arbitrary-base thresholds up to `MAX_INPUT_CHECKS = 20`.
   - Exact SHA-256 block-boundary `SHA256(SHA256(x)) == HASH256(x)` equivalence (`0, 1, 55, 56, 63, 64, 65, 520B`), 32-bit `CScriptNum` boundary arithmetic (`±2,147,483,647`, `NEGATE`, `ABS`, `WITHIN`, `MIN`, `MAX`, `BOOLAND/OR`), multi-CLTV ascending chains (height + UNIX epoch `500_000_000`), and weird non-final `nSequence` values (`0`, `1`, `0x7fffffff`, `0x80000000`, `0xfffffffe`).
   - Exact limits: 201 ops (incl. 198 skipped `CHECKPQSIG`s), ~10 KB body, 166,912B standard input script, 320,000B mempool-max tx, exact 57-zat PQ dust + 54-zat legacy P2PKH dust, ZIP 233 NSM burns (`value_deltas.nsm < 0`), and standard `OP_RETURN` outputs (0B..=80B).
2. **Unmined PQ Mempool Dependency Chains (Zakura `#2965`)**:
   - Submits 3-hop unmined PQ parent → unmined PQ child → unmined PQ grandchild chains back-to-back into the mempool before confirmation (with CPFP fee bump on the grandchild and live adversarial probing on the unmined child).
3. **Full 3-Pool Interactions (Legacy ↔ PQ Bonsai ↔ Shielded Ironwood `ironwood_v3`)**:
   - Exercises 11 live scenarios: `legacy_to_ironwood`, `pq_to_ironwood`, `ironwood_to_pq`, `ironwood_to_ironwood_cross_addr`, `ironwood_to_ironwood_same_addr_restricted` (`CROSS_ADDRESS_DISABLED`), `ironwood_to_legacy`, `all_three_pools_mixed`, `all_dummy_zero_net_ironwood`, `ironwood_multi_spend_consolidate` (2-note Halo2 consolidation), `ironwood_multi_output_fanout_with_zero_note` (incl. 0-zat note + binary `0xFF` memo), and `ironwood_historical_anchor_spend` (spending against an older historical block-end anchor).
   - Persists isolated Ironwood key at `<state>/private/ironwood-key.json` (`0600`, zeroized on drop) with exact 3-pool + ZIP 233 NSM zatoshi reconciliation.
4. **54 Live Adversarial Mutation Classes**:
   - Covers Bonsai sig/body/encoding/cleanstack/minimalif/166,913B/174,081B/320,001B/10,001B-body/202-ops/21-checks/521B-DUP/521B-SHA256/`1 ROLL` on sig, refused opcodes in dead branches (`OP_CHECKSIG`, `OP_HASH160`, `OP_2DUP`), coin-kind confusion (`legacy_input_spends_pq_outpoint`, `pq_input_spends_legacy_outpoint`), trailing garbage byte (`#2973`), positive ZIP 233 NSM inflation, dual/84B `OP_RETURN`, 53-zat legacy dust, 56-zat/0-zat PQ dust, duplicate/null prevouts, expired/future-locktime, bad wire headers, and 10 Ironwood Halo2/RedPallas/anchor/flags/duplicate-nullifier mutations.
5. **Expectations, Full Lifecycle Follow-Through & Latency Stats**:
   - `<state>/fuzz-traces.jsonl`: every valid & adversarial tx with expectation (`accept_and_confirm` / `reject`), verdict, exact `raw_bytes_sha256`, feature tags, and min/p50/p95/max/mean latencies (`sign_and_prove_ms`, `submit_rpc_ms`, `mempool_accept_ms`, `confirm_ms`, `confirm_blocks`, `probe_reject_rpc_ms`).
   - `<state>/fuzz-lifecycle.jsonl`: continuous multi-block follow-through transitions (`submitted`, `mempool_accepted`, `committed`, `deeply_confirmed`, `rejected`, `evicted`, `expired`, `reorged_out`, `recommitted`, `bytes_tampered`, `unexpected_accept`) comparing exact raw serialized bytes SHA-256.
   - `<state>/fuzz-findings.jsonl`: immediate full raw-hex reproducers for any `UnexpectedAccept`, `UnexpectedReject`, `Evicted`, `ReorgedOut`, `BytesTampered`, or transport/node error.

## Build & Test

Requires Rust `1.97+` (e.g. `cargo +1.100.0`):

```bash
cd tools/bonsai-fuzz
cargo +1.100.0 clippy --all-targets -- -D warnings
cargo +1.100.0 test
```

## Usage

```bash
# Offline self-test (no node or funds needed)
cargo +1.100.0 run -- dry-fuzz --profile chaos --count 50 --sign-sample 5 --max-sigs 12

# 1. Generate a treasury key (0600) and bind a state dir to a Testnet fork or Regtest node
cargo +1.100.0 run -- keygen --network testnet --out ./keys/treasury.json
cargo +1.100.0 run -- init --state ./state --manifest-url http://127.0.0.1:8080/v1/network \
  --rpc http://127.0.0.1:18232 --checkpoint <HEIGHT>:<HASH>

# 2. Run a full 24-hour straight campaign (default!) with full lifecycle follow-through
cargo +1.100.0 run -- fuzz --state ./state --key-file ./keys/treasury.json

# Or customize duration / waves (e.g. 48h, 7d, forever, or a fixed wave count):
cargo +1.100.0 run -- fuzz --state ./state --key-file ./keys/treasury.json --duration 48h
cargo +1.100.0 run -- fuzz --state ./state --key-file ./keys/treasury.json --waves 5 --stop-when-empty
```
