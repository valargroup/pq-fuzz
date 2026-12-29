# `hinoki-fuzz`: long-running NU9 devnet transaction fuzzer

Sends varied transactions to the shared NU9 devnet the way a wallet does, follows each one until it is buried or refused, and records anything unexpected with the bytes needed to replay it. It is the NU9 successor to [`bonsai-fuzz`](../bonsai-fuzz/README.md) and writes the same trace, lifecycle and findings files.

## What it sends

| Flow | Operation | Can it repeat? |
|---|---|---|
| `sapling_to_pq_transparent` | Sapling withdrawal to one post-quantum transparent coin | No: spends pre-NU9 notes |
| `orchard_to_pq_ironwood` | Key switch with Orchard spends | No: spends pre-NU9 notes |
| `ironwood_to_pq_ironwood` | Key switch of old-key Ironwood notes | No: spends pre-NU9 notes |
| `pq_transparent_to_pq_ironwood` | Payment that shields a coin | Yes |
| `pq_ironwood_to_pq_transparent` | Payment that unshields to a coin, with shielded change | Yes |

After NU9 the node refuses new Sapling, Orchard and ordinary Ironwood bundles, so the first three flows draw on a fixed stock of notes the test wallets were given before activation. The last two can cycle the same value for as long as fees last.

## How it differs from `bonsai-fuzz`

- **Wallet endpoints only.** The devnet exposes a wallet server (Ztreamer, lightwalletd-compatible gRPC) and no node RPC. Submission, lookup by ID, block ranges and tree states all go through it.
- **The wallet library builds the transactions.** `zakura-client-backend`'s `pq_shielded` module chooses notes, proves and signs; this tool supplies receivers, coins, recovery trees and coin signatures, then checks the result.
- **Pinned to the devnet's own commits.** The devnet status feed reports the commits it runs. `Cargo.toml` pins Common and wallet-libraries to them, and the tool refuses to send valid transactions when the feed and the pins disagree: a proof made with other circuit keys would be refused for the wrong reason.
- **One state directory per devnet generation.** The feed's generation changes when the devnet is reset; wallet databases, coin books and traces live under `<state>/<generation>/`.

## Build and test

Requires Rust 1.98 (`rust-toolchain.toml`). Always build in release: proving in a debug build is impractically slow.

```bash
cd tools/hinoki-fuzz
cargo fmt --check
cargo clippy --release --all-targets -- -D warnings
cargo test --release
```

## Use

The devnet's `wallets.json` holds recovery phrases. Pass its path; nothing from it is logged or copied into state. Without `--wallet-id`, wallets whose `app` is `fuzz` are used.

```bash
export NU9_TEST_WALLETS=/path/to/wallets.json

# Connectivity check with a new random seed: no wallets file needed.
cargo run --release -- inventory --throwaway

# What the selected wallets can still spend, by pool.
cargo run --release -- --wallet-id <id> inventory

# One transaction of one kind, followed until it is buried under 3 blocks.
cargo run --release -- --wallet-id <id> run-once --flow sapling_to_pq_transparent
```

Endpoints default to the shared devnet and can be changed with `--ztreamer`, `--status-url` and `--state` (or `HINOKI_ZTREAMER`, `HINOKI_STATUS_URL`, `HINOKI_STATE`).

## Files under `<state>/<generation>/`

| File | Contents |
|---|---|
| `wallet-<id>.sqlite` | The wallet database: a legacy account (pre-NU9 notes) and a payment account (post-quantum Ironwood notes) for one seed |
| `coins-<id>.json` | The wallet's post-quantum transparent coins and the next unused coin key number |
| `fuzz-traces.jsonl` | One record per finished transaction: expectation, verdict, final state, hash, fee, latencies, state changes |
| `fuzz-lifecycle.jsonl` | One record per state change |
| `fuzz-findings.jsonl` | Results that broke an expectation, with raw bytes; also failed builds |

A valid transaction passes when it is mined, buried under `--depth` blocks, and the receiving account finds the notes it promised. It is a finding when the node refuses it, it expires unmined, different bytes appear under its ID, or it passes only after being evicted or reorged out. A failed lookup is never read as "not there".

## Moving the pins

When the devnet moves to new commits, change the two `rev` values in `Cargo.toml` and `COMMON_PIN` / `WALLET_PIN` in `src/chain.rs` together. The devnet runs wallet-libraries with local changes on a public base commit; pin the base. The `[patch]` table moves the wallet library's own Common pin to the node's commit.
