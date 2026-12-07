# Release pin checks

These tools implement the cross-repository release rows of `plans/test-batches/devices-ecosystem.md`: release-testing-1, 2, 4, 5 and 6. They are local tools; no repository runs them yet.

| File | Row | What it checks |
|---|---|---|
| `pins.toml` | 1 | The candidate manifest: the Bonsai scheme, the Common revision, the v7 group ID, the derivation context string and the receiver length. Each value cites its oracle. |
| `audit.py` | 1 | Comparisons 1–6 of release-testing-1 in every repository of the release. |
| `test_audit.py` | 2 | The negative controls, their paired positive controls, and the manifest's values against their oracles. |
| `release_matrix.py`, `release_probe.rs` | 4, 5 | The codex release matrix, ported to `zpq_blake2_160`, with classes D (BLAKE2b) and E (BLAKE2s). |
| `reproducible_ledger.sh` | 6 | Two clean Ledger app builds in the pinned builder image give one app hash. |
| `results/` | | The outputs of the runs on 2026-12-07. |

## Running

```sh
python3 audit.py                 # current heads of each repository's ref
python3 audit.py --pinned        # the revisions the inventory read
python3 audit.py --json out.json # also write every check as JSON
BONSAI_REPO=<valargroup/bonsai clone> python3 test_audit.py
flock ~/.tmp/resource-cargo.0.lock capped 28G python3 release_matrix.py <bonsai clone> --cargo "cargo +1.97.0"
flock ~/.tmp/resource-cargo.0.lock capped 28G python3 release_matrix.py <bonsai clone> --earlier-fixtures --cargo "cargo +1.97.0"
./reproducible_ledger.sh <bonsai clone> <revision> nanosplus
```

The auditor reads repositories through `gh api` and crates through static.crates.io. It checks each downloaded crate against its `Cargo.lock` checksum and each GitHub file against its git blob ID. Both the raw media type and the base64 `content` field of GitHub's contents API return a text re-encoding of some binary files, such as `vectors/pk.bin`; the auditor reads the blob API instead.

`audit.py` exits 1 when any comparison fails. `release_matrix.py` collects every observed value that differs from the expected one, prints it, and exits 1 at the end.

## Manifest choices

- **Scheme**: `zpq-blake2-160` 0.4.0 from crates.io at valargroup/bonsai `54bf462`, as release-testing-1 names it. The parameter-block digest comes from the table in `docs/spec.md` at `54bf462`; `test_audit.py` rebuilds the block from that table and checks the spec's BLAKE2b-512 of it first. crates.io has no 0.4.0: valargroup/bonsai main renamed the version to `0.4.0-rc.1` in #50 and published that.
- **Version-to-revision map** (comparison 3): the source commit that each crates.io package records in `.cargo_vcs_info.json`. SHA-2 0.2.0 is `f5b15c5`, BLAKE2b 0.3.0 is `0586ab1` and 0.4.0-rc.1 is `ee1a5e4`. 0.4.0 maps to `54bf462`.
- **Common revision**: `28a1c5ae5`, Common main as the inventory read it. No Common revision with the 0.4.0 scheme has been chosen.
- **v7 group ID**: `0x8787A320`, which zcash/zips#1519 assigns in ZIP 248 (the first four bytes of SHA-256 of `zip248`).
- **Context string and receiver length**: the draft ZIP "Post-Quantum Transparent Key and Address Derivation" (zcash/zips branch `pq-transparent-address-derivation`, `9f54163e`): `Zcash PQ transparent keys` (25 bytes) and a 33-byte receiver (scheme byte and 32-byte commitment).
- **Ledger app hash**: empty. No reviewed build exists.

## Results on 2026-12-07

### release-testing-1 at the inventory's revisions (`--pinned`)

29 of 40 comparisons fail (`results/audit-pinned.txt`). The result matches the inventory's prediction:

- Three parameter blocks are in use: BLAKE2s 0.4.0 (valargroup/bonsai only), BLAKE2b 0.3.0 (Common `28a1c5ae5`, wallet-libraries `1d39fed4`) and SHA-2 0.2.0 (Zakura `8e37f7d735`, Keystone `cb55636a9`, both lock files).
- Three Common revisions are in use: `28a1c5ae5` (Common), `3ac49081e` (wallet-libraries) and `ae5f68ebe` (Zakura and Keystone).
- Two v7 group IDs are in use: `0xFFFFFFF7` at every Common revision, and `0x8787A320` in lightwalletd.
- Wallet-libraries and Keystone derive with `Zakura PQ transparent keys PROVISIONAL`.
- Only valargroup/bonsai, its Ledger firmware and lightwalletd pass every comparison that applies to them.

### release-testing-1 at the current heads

24 of 40 comparisons fail (`results/audit-heads.txt`). Bonsai main was `ee1a5e4`, Common main `f5805b7c1`, wallet-libraries main `a51afcb6f`, Zakura main `6810370ec`, keystone3-firmware#43 `cb55636a9` and lightwalletd `5230218`.

- Three parameter blocks are still in use. Common and Zakura main moved to the BLAKE2s block through `zpq-blake2-160` 0.4.0-rc.1. Wallet-libraries still resolves BLAKE2b 0.3.0. Keystone still resolves SHA-2 0.2.0.
- Bonsai main, Common and Zakura fail comparison 1 only on the version string: `0.4.0-rc.1` against the manifest's `0.4.0`. Their parameter block and vectors match the manifest.
- Three Common revisions are in use: `f5805b7c1` (Common main and Zakura), `3ac49081e` (wallet-libraries) and `ae5f68ebe` (Keystone). Every one fails against the manifest's `28a1c5ae5`.
- Two v7 group IDs are in use: `0xFFFFFFF7` at all three Common revisions (common#844), and `0x8787A320` in lightwalletd.
- Wallet-libraries main now derives with the draft ZIP's `Zcash PQ transparent keys`. Keystone still derives with `Zakura PQ transparent keys PROVISIONAL`.
- Every receiver length is 33.

### release-testing-2

`test_audit.py`: 13 tests pass, both through a local clone and through GitHub.

- `d5f8ade` ("zpq-blake2-160 0.2.0", BLAKE2b content) passes comparison 1 against a manifest that carries the published SHA-2 0.2.0 content under that name. It fails comparisons 2 and 3. The SHA-2 0.2.0 source `f5b15c5` passes all three against the same content.
- `0586ab1` (0.3.0) passes comparison 1 against a manifest that carries the 0.4.0 content under the name 0.3.0. It fails comparisons 2 and 3, although its four `/v1` labels equal the first four of the 0.4.0 block. `54bf462` passes all three against the real manifest.
- The SHA-2 control block is the CR-01 baseline block: its SHA-512 equals the published digest.

Mutation check: making comparisons 2 and 3 always pass (a version-only auditor) fails three tests, both controls and the unmapped-version test.

### release-testing-4

All 15 revisions of classes A–E, 225 producer-verifier pairs: 0 mismatches (`results/release-testing-4.csv`, about one minute on 24 cores).

- Within each class a verifier accepts all 8 original and 5 bundled honest fixtures. Across classes it accepts none. No verifier accepts a wrong key or a wrong message.
- D against E is 0 of 13 and 0 of 4 keys in both directions, as predicted.
- Within E, `54bf462` (`from_seed` with one 40-byte secret, #49) restores the same 4 keys and 8 signatures as `55798eb` and `6e6450d` (`from_seeds`) when the secret is the two 20-byte inputs concatenated.
- The hand-written classes induce the same partition as the parameter-block digests.

Mutation check: moving `54bf462` into class D gives 36 mismatches (the class check and the matrix).

### release-testing-5

The three earlier fixture sets against all 18 verifiers: each set is accepted 10 of 10 by its own revision and 0 of 10 by every other, including the E verifiers `55798eb`, `6e6450d` and `54bf462` (`results/release-testing-5.csv`). 0 mismatches.

### release-testing-6

Not run. `ledger/build.sh` runs the builder image as root on a mounted directory, so a local run leaves root-owned build output under `$TMPDIR`. The script belongs in a scheduled CI job. The manifest has no app hash to compare yet.
