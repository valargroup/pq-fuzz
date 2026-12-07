# Keystone batched fuzz fixes

PR: https://github.com/valargroup/keystone3-firmware/pull/47 (draft, base `adam/bonsai-keystone-qr-signing` = #45 @ `0936a55`, head `a82349b`). Worktree `/home/evan/src/valar/keystone3-firmware.fuzz-fixes`. Six inline comments posted. The PR body below is the record.

Finding-text corrections: the fuzzer's funded-output FF-FW-03 reproducer no longer reproduces on #43/#45 (Adam's `7cf1c99`); the zero-value-bundle variant with a forged `value_sum` did, and that is what 2e87372 fixes. The `smallest_capacity` masking helper exists only in local `5d275ae`.

---

This PR fixes three Keystone findings and one review finding from the December 6 fuzzing campaign (`pq-fuzz-20261206-run1`, targets #36 and #38). It is stacked on #45, which rewrote `Request::authorize` into `Request::review` and `Reviewed::sign`. All three bugs also exist on #43 (`cb55636`), but these fixes are written against #45's code. #46 merges cleanly on top. A review pass for further test cases added 26 cases and found FF-FW-R1. Each finding is one commit with its regression test; open a toggle for the details.

| Finding | Severity | Commit | Bug |
|---|---|---|---|
| `FF-FW-03` | Critical as fuzzed; High for the variant left on #45 | 6b0b29c | The review hid an Ironwood value balance that the shown fee counted |
| `FF-FW-01` | High | 08841ef | Existing PQ signatures and final scripts were never verified before signing another input |
| `FF-FW-02` | Medium | 68cf60c | The reply bound reserved 7,816 bytes per unsigned PQ input instead of 7,814 |
| `FF-FW-R1` | Low | 4da6307 | The device signed earlier inputs before it checked a later input's key and coin |

<details>
<summary><b>FF-FW-03</b> · Critical as fuzzed; High for the variant left on #45 · The review hid an Ironwood value balance that the shown fee counted</summary>

**Problem.** `Request::review` refused only an Ironwood bundle with a funded spend or a funded output (`bonsai-regtest-signer/src/lib.rs:158-167` at `0936a55`). But `fee_zat` comes from `Pczt::fee()` (`lib.rs:212`), which adds the value balance the bundle declares. Common's `orchard::pczt::Bundle::parse` stores that `value_sum` without checking it against the actions. A bundle of zero-value actions could therefore declare 1,000,000 zat paid into Ironwood. The screen showed 2,947,000 change plus a 53,000 fee for a 4,000,000 coin, and the device signed (`Ok(12551)`). Adam's `7cf1c99` already refuses the fuzzer's funded-output reproducer on #43 and #45. The variant cannot be mined, because no binding signature fits, but the device still spent a signing unit on a payment its screen misstated.

**Fix.** The device refuses every request that carries an Ironwood bundle, before review. The v3 `Pczt` has no public accessor for the bundle, so the check treats `ironwood_sighash(0) == Err(InvalidIndex)` as "no bundle". With a bundle, the call returns a digest or another error, and both refuse. Parsing refuses a bundle without actions, so the check is exact. Sapling and Orchard cannot appear: the v3 wire format has no field for them, and `from_parts` refuses them.

**Test.** `refuses_any_ironwood_bundle` builds a zero-value Ironwood output beside the fixture coin, overpaying the fee by 1,000,000. It pins the wire layout and rewrites `value_sum` to 1,000,000. It asserts that the forged request parses with fee 53,000 and no Ironwood outputs, and that both the forged and the honest request return `Err(Output)`. It also cuts the bundle down to zero actions; parsing refuses that bundle with `InvalidIronwood`, and the device returns `Err(Envelope)`. The test fails on the base with `left: Ok(12551)` (a signed reply) and passes with the fix.

**Reproducer.** `zips45-edge/artifacts/device_host_byte_exposure/repro_01_ff_fw_03_keystone_hidden_ironwood.bin`, target #38 `device_host_byte_exposure`.

**Commit.** 6b0b29c
</details>

<details>
<summary><b>FF-FW-01</b> · High · Existing PQ signatures and final scripts were never verified, so the device signed other inputs of transactions the network rejects</summary>

**Problem.** `Reviewed::sign` passes PQ signing to `Pczt::sign_bonsai_without_funding` (`lib.rs:278-297` at `0936a55`). That calls Common's signer, which skips any input that already has a signature or `script_sig` without verifying it (`common@4ead2aa crates/zcash_primitives/src/transaction/pq/pczt/signer.rs:48-50`). `Request::review` did not check them either. With a corrupt signature on input 0, the device signed input 1 and returned `Ok`, spending a signing unit on a transaction the network rejects. Requests whose inputs were all final, with a corrupt script or `OP_1` in one of them, also came back as success.

**Fix.** `Request::review` now calls `verify_existing_pq_spends` before review. It computes each input's digest from the request's transparent effects with `V7SignatureHashes::pq_signature_hash`. It turns a bare signature into the Spend Finalizer's script. Then it runs Common's consensus check `PqOutput::verify_spend` under the PCZT's network. A failure returns the new `Error::InvalidSignature(index)`. `zcash_script` is added with `default-features = false`, so the firmware gets no second `secp256k1`.

**Test.** `refuses_existing_signatures_and_final_scripts_that_do_not_verify` uses a two-coin payment. These valid requests pass review: one input signed, both signed, both final, and a coin that commits to `OP_1` with the final script that pushes it, at either position. Fourteen invalid cases each return `Err(InvalidSignature(i))` naming the bad input:
- a corrupt signature on either input while the other waits for one, and a corrupt signature beside a valid one;
- the two signatures swapped, and input 0's signature on input 1;
- the signed request moved to Testnet, which shares Regtest's coin type;
- input 1's claimed coin value raised by one zatoshi after input 0 was signed;
- final scripts with a corrupt signature, `OP_1`, hash type `0x81`, a leading `OP_NOP`, a trailing empty push, an extra leading push, and a non-minimal `OP_PUSHDATA1` push of the body.

`verifies_existing_signatures_beside_a_legacy_input` retries a legacy-plus-PQ reply. The retry comes back byte for byte. With a corrupt PQ signature it returns `Err(InvalidSignature(0))`. With the verification call removed, the table fails with `left: [Ok(15938) ×5, Err(Change), Ok(15938), Ok(16032), Ok(8173), Ok(16032), Ok(16033) ×4]`, and the legacy test fails too. Both pass with the fix.

**Reproducer.** `zips45-edge/artifacts/reproducers/repro_10_dev5_tx7_keystone_badsig.bin` and `repro_11_dev5_tx7_keystone_badfin.bin` (target #36 `uivk_context_and_device_host`); `zips45-edge/artifacts/device_host_byte_exposure/repro_08_ff_fw_01_keystone_bad_existing_sig.bin` (target #38).

**Commit.** 08841ef
</details>

<details>
<summary><b>FF-FW-02</b> · Medium · The reply bound reserved 7,816 bytes per unsigned PQ input instead of the 7,814 the encoding adds</summary>

**Problem.** `Request::review` reserved `unsigned_pq_inputs * 7816` bytes (`lib.rs:146` at `0936a55`). The wire input stores the signature as `Option<Vec<u8>>`. A 7,812-byte signature adds a 1-byte tag and a 2-byte length, minus the 1-byte `None` it replaces: 7,814 bytes. The device refused a request whose reply fit the transport exactly, 2 bytes over per unsigned input. #45's tests checked exact capacity only for retries with nothing left to sign.

**Fix.** For each unsigned PQ input, the bound adds `signature_reply_bytes(parameters)`: postcard's `Size` flavor over `Some(signature)` minus `None`, for that input's parameter set. The bound now comes from the encoding, not a constant. The legacy 112-byte bound is unchanged.

**Test.** `reserves_the_exact_reply_size_for_unsigned_inputs` covers device-5's states of a two-coin payment: no input signed, either one signed, both signed, both final, and input 0 final beside an unsigned input 1. Each passes review at its reply's size and returns `Err(Capacity)` one byte below. Signed at that size, the retries that need one signature or none come back as their replies byte for byte. `reserves_an_upper_bound_for_legacy_signatures` checks that the 112-byte legacy reservation bounds a real legacy signature, so the device never signs a reply it then refuses for size. The first test fails on the base with `left: Err(Capacity), right: Ok(())` at 15,938 bytes with two inputs unsigned. Both pass with the fix.

**Reproducer.** `zips45-edge/artifacts/reproducers/repro_09_dev5_keystone_7816_overest.bin`, target #36 `uivk_context_and_device_host`.

**Commit.** 68cf60c
</details>

<details>
<summary><b>FF-FW-R1</b> · Low · Found in review · The device signed earlier inputs before it checked a later input's key and coin</summary>

**Problem.** `Reviewed::sign` derived and checked each PQ input's key inside the signing callback, just before signing that input (`lib.rs:279-286` at `0936a55`). That happened after it had signed every legacy input (`lib.rs:269-276`). Common's PQ signer asks for one input at a time, and checks that a coin is single-key only on reaching its input (`common@4ead2aa crates/zcash_primitives/src/transaction/pq/pczt/signer.rs:48-66`). So the device signed input 0 and then refused when PQ input 1 had a key that did not match (`Err(Key)`), a key the device cannot derive (`Err(Key)`), or a coin that commits to `OP_1` (`Err(Signing)`). No signature left the device. But it computed a Bonsai signature for a transaction it then refused: 1.31 s with `OP_1` at position 1, against 0.42 s at position 0, in a debug build. The wallet ZIP's "Signer checks" require every check before the first computation, and transaction-8's negative control is this case.

**Fix.** `Request::review` returns `Err(Key)` for a PQ input that waits for a signature unless its coin commits to a single key. `single_key` mirrors Common's crate-private `single_key_public_key`. `Reviewed::sign` derives the key of each such input once per distinct index. It checks every key against its coin before it signs any input, legacy or PQ, and the signing callback then uses those keys. A legacy input is still checked only as it is signed: checking it earlier needs a HASH160 the signer does not link, and an ECDSA signature costs no signing unit.

**Test.** `checks_every_input_before_the_first_signature` places an unsigned coin that commits to `OP_1` at each position of a two-coin payment; review returns `Err(Key)` for each. Beside a legacy input, it gives the PQ inputs keys `[1, 3]`, `[3, 1]` and `[1, u32::MAX]`. Each returns `Err(Key)` with zero signatures from the firmware's legacy keys, which sign before any PQ input. On `68cf60c` the test fails with `left: Ok(()), right: Err(Key)`; on that code each key case also made one legacy signature, and `[1, 3]` signed PQ input 0 first.

**Reproducer.** None; found in review. The test is the reproducer.

**Commit.** 4da6307
</details>

## Decisions for review

- **FF-FW-03 refuses; it does not display.** `Review` carries only transparent outputs. Showing Ironwood outputs would also need an Ironwood address encoding, a net shielded balance line, and a device-side check of `value_sum` against the actions, which v3 has no public API for. The wallet ZIP leaves the choice open. This refuses zero-value Ironwood bundles too, such as memo-only outputs. Say so if a wallet flow needs them.
- **FF-FW-01 leaves the legacy sibling open.** A legacy input that already carries a final `script_sig` is still not verified. A corrupt legacy final script beside an unsigned PQ input would still cost a PQ signing unit. Fixing it needs either ECDSA verification on the device (the `secp256k1` dependency #45 avoided) or refusing pre-finalized legacy inputs, which breaks finalized retries with legacy inputs.
- **FF-FW-01 rebuilds digests that wallet-libraries keeps private.** A better long-term fix is for zakura-pczt's `sign_bonsai_without_funding` to verify existing data, as the checked Signer in zakura-core/common#828 does, or to expose the PQ digests. This firmware code could then go.
- **FF-FW-02 keeps the legacy 112-byte reservation.** DER signature length varies, so 112 is an upper bound. device-5 covers PQ inputs only. `reserves_an_upper_bound_for_legacy_signatures` now checks the bound against a real signature.
- **FF-FW-R1 checks legacy keys late.** Each legacy key is still checked as its input is signed. With legacy keys `[ok, wrong]`, the device makes one ECDSA signature and then returns `Err(Key)`. No PQ signing unit is spent, because PQ keys are checked first. An up-front P2PKH check needs HASH160, and `TransparentAddress::from_pubkey_bytes` is crate-private.
- **FF-FW-R1 holds every derived key until signing ends.** That is about 20 KB of cached top tree per distinct key index. The firmware's 32 KiB transport fits at most four unsigned PQ inputs, so the peak is about 80 KB. The alternative is to derive each key twice.

## Verification

Toolchain `nightly-2026-05-22` from the repository's `rust-toolchain`.

- `cargo test --locked` in `bonsai-regtest-signer`: approval.rs 11 passed (about 7–14 s), keys.rs 2 passed. Signed fixtures are built once through `OnceLock`s, because one Bonsai signature takes about 3.5 s in debug.
- `cargo fmt --check` and `cargo clippy --locked --all-targets`: clean.
- Each commit checked out alone passes fmt, clippy and its tests.
- Negative controls: R1's test fails on the `68cf60c` library, and the FF-FW-01 tests fail with the verification call removed.
- `cargo metadata --locked` in `rust/` accepts the new `zakura-zcash-script` edge.

Not run: a device-target build (`thumbv7em-none-eabihf`) or `rust_c`. The new code is `no_std` plus `alloc`.

## Runs to do after posting

- Replay the four reproducers through targets #36 and #38 on this head. The `keystone-signer-wrap/` harness still calls the old `authorize` API with funding, so it needs a port to `review`/`sign` first.
- Rerun the `examples/regtest_signer.rs` live-chain check against a fresh wallet fixture.


## Related fuzz-fix PRs

One batched PR per repository, from the same campaign:

- zakura-core/common#852 (FF-COMMON-01..07; 06 blocked on a Bonsai release)
- zakura-core/wallet-libraries#489 (FF-WL-01..05, wallet half of FF-COMMON-04)
- valargroup/bonsai#57 (FF-BONSAI-04/05, FF-LEDGER-PR28-01..04)
- valargroup/keystone3-firmware#47 (FF-FW-01..03)
- valargroup/zips#52 (FF-SPEC-01, Ironwood refusal text)
