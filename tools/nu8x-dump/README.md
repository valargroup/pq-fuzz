# `nu8x_dump`

`nu8x_dump` writes Zakura's side of the NU8 differential dump. zcashd-compat's
`qa/zcash/nu8-diff/SPEC.md` defines its scenarios, quantities and JSONL format, and
zcashd-compat's `qa/zcash/nu8-diff/run.sh` builds this binary, runs it beside the
`NU8Diff.DISABLED_Dump` gtest, and compares the two dumps.

The binary ports Zakura's NU7 dump (`crates/zakura-consensus/tests/nu7_diff_dump.rs`) to
the NU8 activation height. It links stock Zakura `main` and calls only public Zakura
functions, so it needs no Zakura change. It enables `zakura-chain`'s `proptest-impl`
feature only for the test reissuance height of scenario `regtest-S`.

```sh
cargo build --release --locked
target/release/nu8x_dump --window zakura.jsonl            # A ± 10, for CI: under a second
target/release/nu8x_dump zakura.jsonl                     # full scan: campaign node only
target/release/nu8x_dump --only regtest-S zakura.jsonl    # one scenario
```

Timing notes go to `zakura.jsonl.runlog`.

## Pins

`Cargo.toml` pins Zakura `b613f680f9` (#2975) and, in its patch section, the Common rev
that Zakura pins (`38ce631413`). `Cargo.lock` starts from Zakura's lock at that commit.
When Zakura moves, move both revs, copy Zakura's `[patch.crates-io]` section, rebuild
with `cargo update -p zakura-chain`, and update `ZAKURA_REV` and `PQ_FUZZ_REV` in
zcashd-compat's `run.sh`.
