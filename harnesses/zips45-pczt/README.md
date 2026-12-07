# Target #32: `pczt_hostile_host_signer` (`valargroup/zips#45` `transaction-1..11`)

Standalone `cargo-fuzz` harness fuzzing **real** `common#828` (`common.tf-zips45-signer@675518a5f`) and **real** `wallet-libraries#465` (`wallet-libraries.tf-zips45-signer@bfbb6d5e`) against an aggressive hostile host covering all 11 transaction / PCZT conformance properties (`transaction-1..11`) of `valargroup/zips#45`.

All path dependencies are relative (`../../../../../../common.tf-zips45-signer/...` and `../../../../../../wallet-libraries.tf-zips45-signer/...`) with `[patch."https://github.com/zakura-core/common.git"]` unifying `wallet-libraries`'s `1870a217df` pin cleanly onto `common.tf-zips45-signer@675518a5f` offline (`CARGO_NET_OFFLINE=true`).

## Running

```bash
chmod +x run_target.sh

# Strict mode (reproduces DEFECT-PCZT-1..3 with exit 77):
./run_target.sh 30

# Companion soak mode (defers verified defects into counters while hunting new bugs):
FUZZ_DEFER_KNOWN_BUGS=1 ./run_target.sh 45

# Trace mode (logs every decoded transaction/mutation and signer_calls to stderr):
FUZZ_TRACE=1 FUZZ_DEFER_KNOWN_BUGS=1 "$HOME/.tmp/target-resource-tf-fuzz-pczt/x86_64-unknown-linux-gnu/release/pczt_hostile_host_signer" ../corpora/pczt_hostile_host_signer -runs=0
```

## Verified Findings & Minimized Reproducers (`artifacts/`)

| ID | Target Repo | ZIP Property | Minimized Reproducer | Root Cause |
|----|-------------|--------------|----------------------|------------|
| **DEFECT-PCZT-1** | `common#828` (`builder.rs`) | `transaction-2` | `artifacts/repro_defect_pczt1_tx2_builder_pczt.bin` (`01 02`), `artifacts/repro_defect_pczt1_tx2_builder_build.bin` (`01 06`) | Adding a PQ input first (`add_transparent_pq_input[_external]`) and then a legacy input (`add_transparent_p2pkh_input`) at the same `OutPoint` bypasses `check_pq_prevout` (which checks only previously added inputs). `Builder::build_for_pczt` emits a double-spend PCZT, and `Builder::build` spends a real Bonsai signing unit on the consensus-invalid double-spend tx. |
| **DEFECT-PCZT-2** | `common#828` (`pq/pczt/signer.rs`) | `transaction-3` | `artifacts/repro_defect_pczt2_tx3_unbalanced_fee_understated.bin`, `artifacts/repro_defect_pczt2_tx3_unbalanced_fee_negative.bin` | `Bundle::checked_signer` runs `tx.check_transparent_delta(...)` but never runs `tx.check_v7_transaction_rules()` (value-pool delta sum == 0, `fee <= 0`, legacy `NullPrevout`, etc.). A host passing a `TransactionData` with balanced `transparent` delta and a spoofed `value_deltas.fee` (`-1` or `+10_000`) makes `SignerReview::fee()` display a fake/negative fee and spends real Bonsai signing units on a consensus-invalid tx. |
| **DEFECT-PCZT-3** | `common#828` (`pq/pczt.rs`, `signer.rs`) + `wallet-libraries#465` (`pczt/src/v3/mod.rs`) | `transaction-9` | `artifacts/repro_defect_pczt3_tx9_inmem_key_origin.bin` | Hardened `< 2^31` validation exists only in `Input::parse` / `Output::parse` (and wire `Pczt::parse`), not in `KeyOrigin::new`, `set_key_origin`, `Pczt::from_parts`, or `Bundle::checked_signer`. `Pczt::from_parts` accepts `set_key_origin(account = 2^31)` and serializes an envelope that `Pczt::parse` refuses, while `Bundle::checked_signer` forwards `account = 2^31` directly to the caller's `public_key` callback. |
| **GAP-PCZT-4** *(spec note)* | `common#828` (`pq/output.rs`) | `transaction-10` | *(documented behavior)* | Single-key constructors (`single_key::body`, `single_key::commitment`, `PqTransparentReceiver`) enforce `0x28 \|\| pk \|\| 0xba` and reject wrong-length keys (39B), and `PqOutput::verify_spend` rejects legacy opcodes (`0xac..=0xaf`), 39B keys, and 21-check paths. However, `PqOutput::committing_to` explicitly checks only `MAX_BODY_BYTES`, and no general custom-body spendability validator exists yet in `common#828` or `wallet-libraries#465`. |
