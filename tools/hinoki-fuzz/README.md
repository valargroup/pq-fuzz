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

Build from this directory. Its `.cargo/config.toml` makes an x86-64 build target the processor's carry-less multiply, which the prover needs at build time to use it (together with its `experimental-field` feature, switched on in `Cargo.toml`). Without it a payment costs about three times the processor time. Setting `RUSTFLAGS` yourself replaces that flag, so add `-C target-feature=+pclmulqdq` to whatever you set.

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

# The long run: every selected wallet keeps sending all five kinds for 24 hours.
cargo run --release -- --wallet-id <id> --wallet-id <id> fuzz --duration 24h

# What the current or last run has done so far.
cargo run --release -- status

# No wallet needed: resend a mined transaction, and each broken form of it. All must be refused.
cargo run --release -- probe-mined

# Payments that are proven and signed but wrong in one way each. All must be refused.
cargo run --release -- --wallet-id <id> probe-wallet

# Two valid transactions that spend the same thing. The node must take exactly one:
# both sent at the same moment, or with --late the second once the first is buried.
cargo run --release -- --wallet-id <id> race --flow pq_ironwood_to_pq_transparent
cargo run --release -- --wallet-id <id> race --flow pq_ironwood_to_pq_transparent --late

# Compare the private recovery-path service with the wallet server for each wallet's notes.
cargo run --release -- --wallet-id <id> pir-check

# No wallet needed: how many transactions of each kind have been mined since NU9.
cargo run --release -- census

# New wallets reserved for this tool, written to a new file readable by its owner only.
cargo run --release -- keygen --out /path/to/fuzz-wallets.json --count 2

# Where each selected wallet can be funded: a Sapling address and an Orchard-receiver
# address for notes made before NU9, and the post-quantum Ironwood address.
cargo run --release -- --wallets /path/to/fuzz-wallets.json addresses

# Claim TAZ from the devnet's faucet as one post-quantum transparent coin of the first
# selected wallet. Enough to shield and unshield; the faucet cannot make notes in the
# pools that closed at NU9, so the other three kinds still need a wallet funded before it.
# Not while a long run is using the same wallet: both write its coin book.
cargo run --release -- --wallets /path/to/fuzz-wallets.json faucet --taz 10
```

### The long run

`fuzz` works in waves. Each wave reads the devnet's status, asks where every sent transaction is, writes up the ones whose fate is settled, and lets each wallet whose last transaction has been mined build and send the next one. Ctrl-C or SIGTERM finishes the step in progress and saves state; transactions still on their way are kept in `in-flight.json` and followed by the next run.

- **One key switch for both old addresses.** The wallet moves the notes at an account's old Orchard and old Ironwood addresses with one request, Ironwood's first and as many as fit in a transaction. The two key-switch flows therefore ask for the same thing, and a wallet holding both kinds of old notes may see them leave in one transaction, counted under the flow that was planned.
- **Finite pools.** Notes in Sapling, Orchard and at a wallet's pre-NU9 Ironwood address cannot be refilled after NU9, so what is left is spread evenly over the rest of the run. A transaction from one of them that runs out of time unmined (it expired, or the node refused it as past its expiry) spent nothing, so its wallet tries again ten minutes later instead of waiting its turn again. Shielding and unshielding run in between, for as long as fees can be paid.
- **Reset.** When the devnet's generation changes, transactions on their way are closed as void and the run starts over in a new `<state>/<generation>/` directory.
- **Other commits.** When the devnet runs commits this build was not made from, nothing is sent (the status file says `pin_drift`) until the build matches again.
- **No funds.** With nothing to spend the run waits (`waiting_for_funds`), or ends with `--stop-when-empty`.
- **Bursts of blocks.** When blocks arrive faster than the wallet server prepares its recovery data for them, a build waits up to 40 seconds for that data before it gives up and is recorded as failed.
- **Disk.** The run ends (`state_full`) when the state directory passes `--max-state-bytes` (5 GB by default).
- **Broken transactions.** For 20 in 100 valid transactions (`--probe-percent`), a broken copy is sent first, and a buried one is sent a second time. The same share gets a payment that is signed but wrong, a second transaction spending the same thing, and a check of the private recovery-path service. See below.
- **More than one at a time.** With `--burst N` a wallet keeps up to N valid transactions waiting for a block, each spending notes or coins of its own, in place of one. A wallet that starts with a single coin needs a few rounds of shielding and unshielding before it has that many to spend; a larger `--max-pay` spreads its funds faster.
- **Repeatable choices.** `--seed` fixes the choices the run makes; the status file records the seed used.

### Filling blocks

One wallet builds and sends one transaction after another, so one process puts only a few into each block. `lanes` runs the long run once per selected wallet, each in a process and a state directory (`<state>/lanes/<wallet>`) of its own, with the same options as `fuzz`. The lanes first start 15 seconds apart, so that their first proofs do not all compete for the processor while a transaction is valid for only twenty blocks. It starts a lane again when it ends with an error (after 30 seconds, then twice as long each time it fails again soon, up to 16 minutes), prints the lanes' counts added up every 30 seconds (also in `<state>/lanes-status.json`), and on Ctrl-C or SIGTERM stops every lane the way `fuzz` stops. A state directory serves one run at a time: a second `fuzz` or `lanes` on it is refused. `fill` shows what came of it: for each of the newest blocks, its transactions, its bytes against the two-megabyte limit, and the seconds since the block before. Sizes come from the status feed, which lists the newest twelve blocks; for an older block every transaction is fetched, which is slow.

```sh
# Six more wallets, named fuzz-2 to fuzz-7, in a new file; then 10 TAZ for one of them.
cargo run --release -- keygen --out more-wallets.json --count 6 --first 2
cargo run --release -- --wallets more-wallets.json --wallet-id fuzz-2 --state ./state/lanes/fuzz-2 faucet --taz 10

# One process per wallet, each keeping up to 8 transactions waiting for a block.
cargo run --release -- --wallets more-wallets.json lanes --duration 24h --burst 8 --cooldown-secs 1

# How full the newest 12 blocks are.
cargo run --release -- fill
```

Every lane spends fees (64,000 to 80,000 zatoshis a payment), and full blocks grow the chain by two megabytes each: `fill` prints the megabytes per hour.

Endpoints default to the shared devnet and can be changed with `--ztreamer`, `--status-url` and `--state` (or `HINOKI_ZTREAMER`, `HINOKI_STATUS_URL`, `HINOKI_STATE`).

## Files under `<state>/<generation>/`

| File | Contents |
|---|---|
| `wallet-<id>.sqlite` | The wallet database: one account for one seed, holding its pre-NU9 notes under its own key and its post-quantum Ironwood notes under its switched key |
| `coins-<id>.json` | The wallet's post-quantum transparent coins and the next unused coin key number |
| `fuzz-traces.jsonl` | One record per finished transaction: expectation, verdict, final state, hash, fee, latencies, state changes |
| `fuzz-lifecycle.jsonl` | One record per state change |
| `fuzz-findings.jsonl` | Results that broke an expectation, with raw bytes; also failed builds |
| `in-flight.json` | Transactions sent and not yet settled, so a restarted run keeps following them. A transaction is recorded here before it is sent |
| `last-closed-<id>.json` | When the wallet last spent from each pool that cannot be refilled, so a restart does not spend faster |

`<state>/campaign-status.json` is rewritten after every wave: the run's status, generation, seed, tip, counts per flow (sent, passed, failed, void, unresolved, build_failed), findings, the last error and each wallet's inventory.

A valid transaction passes when it is mined, buried under `--depth` blocks, and the receiving account finds the notes it promised. It is a finding when the node refuses it, it expires unmined, different bytes appear under its ID, or it passes only after being evicted or reorged out. A failed lookup is never read as "not there". A transaction the node never answered about, and that is nowhere to be found, is sent again; if it still never appears before it expires it is void, not a finding.

## Broken transactions

Each one is a valid, signed transaction with a single thing changed. The node must refuse every one; one it takes is a finding, and its bytes are kept.

| Name | What is changed |
|---|---|
| `trailing_byte` | One more byte after the end |
| `expiry_moved` | The last block that may include it, moved by one after signing |
| `wrong_branch` | Marked for a network upgrade that does not exist |
| `authorization_dropped` | Proofs and signatures removed |
| `authorization_bit_flipped` | One bit of a proof or signature flipped |
| `authorization_truncated` | The last byte of a proof or signature payload removed |
| `effect_bit_flipped` | One bit of what the transaction does, flipped after signing |
| `ordinary_bundle_label` | Post-quantum payloads relabelled as the ordinary bundles of the same pools, which closed at NU9 |
| `value_change_moved` | One pool's value change off by one zatoshi |
| `replay_mined` | A buried transaction sent a second time, unchanged |

A broken copy that gets an ID of its own is looked up like any other transaction and must stay away for `--depth` blocks. One that keeps the valid transaction's ID, or has no readable ID, cannot be looked up on its own, so it is judged by the node's answer; the valid transaction's own check that the chain holds its exact bytes covers the rest.

In the long run the broken copy is made from a transaction that has not been sent yet and goes first, so the node meets it fresh. `probe-mined` uses a transaction that is already mined, which needs no funds but is a weaker test: the node may refuse a copy for being old before it looks at what was changed.

### Proven and signed, but wrong

A damaged copy can be refused for its bad proof or signature alone. These payments are built by hand instead, the way the wallet library builds one, so the proof and the signature hold for what the transaction says and the node has to refuse each for the one rule it breaks. None is stored in the wallet, so a refused one leaves the wallet's notes free.

| Name | What is wrong |
|---|---|
| `counterfeit_note` | Spends a note that was never on the chain. Its path leads to the root of a tree holding only that note, and the proof holds for that root |
| `fee_below_minimum` | Spends the wallet's own notes and pays 1,000 zatoshis |
| `already_expired` | Spends the wallet's own notes with an expiry height that has passed |

`probe-wallet` sends each once from the first selected wallet; the counterfeit needs no funds at all. In the long run one goes out now and then before a valid transaction. Two more cannot be made this way, because the code that states what a payment does refuses them before there is anything to prove: a payment under another upgrade's rules, and one that spends the same note in both inputs.

The devnet refuses a fee under the minimum when the transaction is offered to it, as a rule about what it relays. That does not show what a block containing such a transaction would meet.

A refusal counts only when the node's message names the rule that was broken. One refused for something else, for example a counterfeit turned away because the minimum fee has risen, is reported as a finding: the rule under test was never reached.

### Spending the same thing twice

Before a valid transaction is built, the wallet's file is copied, and the copy builds a second valid transaction from the same plan. The two differ in their randomness and spend the same notes or the same coin, so at most one can be mined. The copy is deleted straight away, and the pair is dropped if the two turn out to spend different things.

| Name | What is done |
|---|---|
| `double_spend_race` | Both are sent at the same moment over two connections. The one the node takes is followed as the valid transaction; the other must be refused and stay away |
| `double_spend_late` | The second is held back until the first is buried, then sent. It must be refused for spending what the chain already holds as spent. One that has expired by then is not sent, since it would be refused for its age |

`race` does either once for one kind of transaction. In the long run a pair costs nothing extra from a pool that cannot be refilled, because only one of the two is mined.

### The private recovery-path service

A wallet can learn the path of an Ironwood note from the blocks the wallet server streams, or from the recovery witness service, which answers encrypted queries so it cannot tell which note was asked about. `pir-check` holds the service against the wallet server at one block, in three steps:

1. The service's description of the tree (its block, note count and the hashes that lead to the root) must match the tree the wallet server reports for that block.
2. A row is fetched from the service for every full group of notes that holds a note of the wallet, and must hash to that root. When the wallet has no note in a full group, one row picked at random is fetched instead, so the service's answers are checked every time.
3. For each unspent Ironwood note, the path made from the service's answers must equal the path built from the wallet server's blocks.

The rows are asked for afresh in every check and nothing from the service is stored in the wallet, so a path the wallet already holds cannot stand in for the service's answer. The result says how many rows were fetched (`rows`) and how many notes were compared: a note in the last, unfinished group of the tree needs no row, because the description of the tree already gives its path.

The long run does the same now and then and counts the results under `pir` in the status file. A contradiction is a finding. A service that is down, behind, or on another block at the same height is only counted, as is a check that had nothing to compare.

Not built: tampering inside a Sapling withdrawal or a key switch (a wrong frozen root, a second output, value sent into a closed pool). Those need their own hand-built proofs.

## Moving the pins

When the devnet moves to new commits, change the two `rev` values in `Cargo.toml` and `COMMON_PIN` / `WALLET_PIN` in `src/chain.rs` together. The devnet runs wallet-libraries with local changes on a public base commit: `WALLET_PIN` is that base, and `Cargo.toml` may build a later commit that pins the same Common when the base lacks a wallet fix the tool needs. Today it builds the base merged with the fix for rebuilding the Sapling and Orchard trees on a fork of Testnet. The `[patch]` table moves the wallet library's own Common pin to the node's commit.
