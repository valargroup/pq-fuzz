# Same-key batch signing analysis

## Result

The reviewed production wallet does not expose the low-level signer batch directly. It charges one
key, commits that charge, and sends one request to `PqSigner::sign`. Common invokes that wallet
callback once per PQ input. Two inputs under the same public key therefore create two serialized
charges and two one-element signer calls.

No stronger Bonsai forgery appeared from batching alone. Each distinct signed digest remains one
ordinary signature exposure under the key. Repeating the same digest returns the same deterministic
signature bytes and reveals no additional hash-chain value. Counting the repeat again is
conservative.

## Low-level signer behavior

`PqSigner::sign` accepts a request slice. `SeedPqSigner` performs these actions:

1. It validates every network, policy, context length, and advertised batch limit before signing.
2. It reuses a derived key only for consecutive requests with the same origin.
3. It calls Bonsai separately for every request.
4. It returns the signature vector only after every request succeeds.

Key reuse in step 2 avoids repeated key setup. It does not reuse a randomizer, digest, WOTS
counter, signature candidate, or output buffer between messages.

The low-level signer owns no budget. Its public contract says that the caller enforces the budget.
A new production caller can therefore bypass accounting if it calls this API directly. Keep a
build-time call-graph gate that permits production signing only through the budgeted wallet facade.

## Wallet behavior

`WalletDb::sign_pq_transparent_input` starts an immediate database transaction, reads the key's
current charge, increments it, commits, and then invokes the signer with a one-element slice. Two
database handles racing for the last unit serialize on the immediate transaction. The losing
handle reaches no signer.

The PCZT integration asks for one signature per input. A partial result remains in the PCZT, but
the wallet retains every charge even if a later input is refused, the completed transaction cannot
be stored, or the payment expires.

## Verified evidence

These tests passed at `wallet-libraries.budget-share` revision
`1fc8dcca9de18490d723bf05f5e9a9a69e8f4a87`:

```text
cargo test --locked -p zakura-pq-keys sign_verify_round_trip_regular
cargo test --locked -p zakura-client-sqlite \
  a_second_request_waits_for_the_first_charge_to_commit
cargo test --locked -p zakura-client-sqlite \
  partial_approval_and_expiry_keep_every_charge
cargo test --locked -p zakura-client-sqlite \
  two_inputs_for_one_key_charge_each_signature
```

The first test signs two distinct messages in one low-level batch under the same origin and verifies
both signatures. The second test proves that two same-key charges cannot both consume the last
unit. The third proves that each released input signature keeps its charge through partial approval
and expiry. The fourth spends two coins owned by one public key in one PCZT. It observes distinct
digests, signer calls after committed counts 1 and 2, and a final count of 2.

## Remaining properties

Test hardware adapters at the APDU or USB sink. A Rust `Result` cannot prove that a device did not
stream the first batch result before a later request failed.

When the wallet adopts Bonsai 0.4.0, inject a checked-signing failure into every request position.
Earlier accepted signature vectors and rejected candidate buffers must leave no readable heap,
stack, transport, log, or crash-dump copy.
