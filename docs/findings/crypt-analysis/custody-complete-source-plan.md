# Custody complete-source search plan

## Purpose

Determine whether the Regular two-source WOTS completion phenomenon also exists in the Custody
profile. Keep a software semantic-oracle result separate from a host-visible adapter attack. A
semantic target schedule defines a public path change; it does not require a target device fault.

The implementation has not shipped. This plan tests our new scheme and our own implementation
before deployment.

## Shared construction

Regular and Custody use the same three hypertree heights, 20-byte nodes, 53-chain WOTS+C format,
canonical counter rule, 7,812-byte signature layout, and 6,428-byte cut before the top WOTS. The
existing code can therefore reuse:

- public top-WOTS counter and digit derivation;
- the dynamic exact one- and two-source solver;
- target-root alias exclusion;
- WOTS chain advancement;
- final independent verification; and
- the rule that selected source values enter the pool only after fresh signer replay.

Mode-separated key derivation prevents any Regular chain value, root, counter, or target schedule
from carrying into Custody.

## Custody source universe

Custody builds all 256 leaves of a lower tree. One complete semantic middle-tree universe contains:

```text
255 H nodes × 160 output bits = 40,800 schedules
256 T leaves × 160 output bits = 40,960 schedules
                                      ------
                                      81,760 schedules
```

The harness must count distinct roots. It must not assume that all 81,760 schedules remain
distinct.

Name each modeled fault by semantic address:

```text
H: (layer, tree, height, node_index, output_bit)
T: (layer, tree, leaf_index, output_bit)
```

Do not use a sequential occurrence number as the primary identifier. A Custody tree builder may
visit nodes in a different order or compute the selected T leaf twice.

## Phase 1 — Software semantic oracle

1. Create one fixed Custody key.
2. Screen fixture messages until four distinct messages share one 16-bit top-WOTS address.
3. Assign those messages to public-tree acquisition, source replay 1, source replay 2, and target.
4. Capture the 256 public middle leaves through a test-only semantic oracle.
5. Enumerate all 81,760 H/T schedules.
6. Search the smallest qualifying top-WOTS counter for every distinct root.
7. Validate the public root derivation against direct semantic fault captures at the first,
   middle, and last H and T addresses.
8. Scan every verifier-compatible target root.
9. Exclude every source root equal to the target root.
10. Record all exact one- and two-source targets.
11. Select the lowest-index target at the smallest cardinality.
12. Replay only the selected source schedules.
13. Release only the target's first 6,428 bytes.
14. Require every selected source root to differ from the target root.
15. Require either source alone to miss a target chain when the minimum is two.
16. Assemble the top WOTS and verify the signature independently.

This phase may establish cryptographic exploitability. It does not establish how a host learns the
public tree or obtains faulted transcripts through a production adapter.

### Phase 1 result

The exhaustive release run completed in 2,806.08 seconds. It produced 81,760 distinct roots and
no duplicate roots. It scanned 80,320 verifier-compatible targets. The exact solver found no
one-source target and 14 two-source targets.

The deterministic selected target is H height 1, node 83, bit 102. The selected sources are H
height 5, node 6, bit 5 and H height 7, node 0, bit 92. The source messages use fixture iterations
4,585 and 5,255. The target uses iteration 11,370. The two source transcripts and one semantic
target path change produce a signature that passes independent verification.

The test freezes these values as exact assertions. `custody-semantic-output.json` records the
result. `check-custody-semantic.py` checks the artifact and source assertions by default. Its
optional `--run` mode repeats the exhaustive search.

The exhaustive test did not use an adapter export. It read all 5,120 middle-leaf bytes from private
test state. The next phase tests whether ordinary signatures replace that oracle.

## Phase 2 — Ordinary-signature public-tree bridge

This phase is complete as a local position-screening model. One ordinary complete signature
exposes the reconstructed selected middle leaf and its sibling leaf. The host therefore needs one
selected leaf from each of 128 adjacent pair classes, not a dedicated 256-leaf export.

The deterministic fixture reports:

```text
top selector Start calls                         53,491,150
position-revealing prefix attempts                      846
completed acquisition signatures                        128
middle-leaf pair classes                                128
reconstructed middle-leaf bytes                       5,120
```

The reconstructed 256 leaves and 255 internal nodes match the private tree byte-for-byte. Every
acquisition signature has the same honest top-WOTS suffix. Repeated honest signatures therefore
add no source chain value. The test computes positions through the private fixture oracle. It does
not execute 53,491,150 APDUs, approvals, or device computations.

The uniform model expects 695.442828 matching-top signatures and 45,576,541.166 Starts to collect
128 pair classes. That expected Start count consumes 16.9785847% of the `2^28` Custody lifetime
budget. The deterministic fixture consumes 19.9270062%.

Full recovery is sufficient but not necessary. Two ordinary signatures at middle leaves 165 and
229 expose the three H nodes used by the frozen semantic trace. Their public fault roots match the
private oracle, and the two source digit vectors still cover the target.

`custody-public-disclosure-output.json` records both controls. `check-custody-semantic.py
--run-public` repeats them.

## Phase 3 — Host-visible adapter property

Run the faulted operations only after a concrete Custody adapter exists. The adapter property must
prove:

- each screening, replay, and target operation receives a durable charge before Start;
- raw transport access cannot bypass the charged facade;
- each semantic H/T address maps to the intended physical computation;
- the selected source replays and target prefix pass through the real transport; and
- a fixed adapter releases zero source transcript and zero target byte before whole-candidate
  release.

Do not describe the combined result as a production host attack. Ordinary signatures solve public
tree discovery. They do not supply either faulted source transcript or the honest partial target
stream. Once the stream exists, the host can change public target path bytes offline.

## Current adapter blockers

The prototype Ledger signer is Regular-only:

- it stores 128 public middle leaves;
- Fill builds 128 leaves and joins one derived sibling;
- LeafPage supports only pages 0 through 10;
- setup accepts no mode;
- Start applies Regular position pruning; and
- fault occurrence mapping assumes 128 T outputs and 128 H outputs.

A Custody adapter must compute 256 lower leaves and 255 internal H nodes internally. It also needs
Custody position selection, mode-separated setup, and a full 65,536-leaf top tree or another
authenticated source of the selected top path. The host does not need an adapter command that
exports those 256 lower leaves.

## Required output

The stable result must report:

```text
profile
semantic_oracle_only
public_source_schedules
distinct_source_roots
duplicate_source_roots
public_middle_leaf_bytes
public_source_top_wots_bytes
position_screening_start_calls
verifier_compatible_targets
one_source_targets
two_source_targets
minimum_source_transcripts
selected_source_semantic_addresses
selected_replay_fault_attempts
target_semantic_path_schedules
target_device_faults
forgery_verified
adapter_public_leaf_export_used
public_middle_leaf_pair_classes
top_selector_start_calls
position_revealing_prefix_attempts
complete_acquisition_signatures
public_tree_matches_private_tree
dedicated_leaf_export_required
```

`custody-semantic-output.json` predates the public-target correction. Its
`target_fault_attempts = 1` and `composition_faulted_operations = 3` fields count modeled semantic
schedules. They do not state the minimum device-fault count. The normalized interpretation uses
two source device faults, zero target device faults, and one public target-path mutation.

## Interpretation

A positive Phase 1 result means the Custody parameters admit the same WOTS completion class under
the modeled faults. Phase 2 proves that ordinary complete signatures supply the public tree for
the fixed fixture. A negative one- and two-source result applies only to the tested key, address,
and semantic fault model. Only Phase 3 can show whether a production transport exposes the
faulted source transcripts and partial target required by a host.
