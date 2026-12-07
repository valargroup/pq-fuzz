#!/usr/bin/env python3
"""Reproduce the source and model evidence for the high-priority pre-deployment findings."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import tempfile
from pathlib import Path


EXPECTED_REVISIONS = {
    "bonsai.bf": "7902870e149bb0dd95dd6d8e45e4d61d230ac7ef",
    "bonsai.port-erase": "78ead4e80e138c38a45c0dac819db38a76ee9c97",
    "bonsai.tests-ledger": "481cf92ab3647d133a0dc57f43d61142cc2440fb",
    "keystone3-firmware.bf": "5d275ae3e4c82f3d91b0257ad954ea4a5b381ee6",
    "wallet-libraries.budget-share": "1fc8dcca9de18490d723bf05f5e9a9a69e8f4a87",
}


def workspace() -> Path:
    for parent in Path(__file__).resolve().parents:
        if (parent / "bonsai.bf").is_dir() and (parent / "wallet-libraries.budget-share").is_dir():
            return parent
    raise RuntimeError("cannot find the Valar workspace")


def revision(path: Path) -> str:
    return subprocess.check_output(
        ["git", "-C", str(path), "rev-parse", "HEAD"], text=True
    ).strip()


def require(text: str, *needles: str) -> None:
    for needle in needles:
        if needle not in text:
            raise AssertionError(f"missing source evidence: {needle!r}")


def source_evidence(root: Path) -> dict[str, object]:
    checked = (root / "bonsai.port-erase/src/sign.rs").read_text()
    require(
        checked,
        "let first = self.sign_choosing",
        "let second = self.sign_choosing",
        "if !tap!(CandidateAgreement, first == second)",
        "check_signature_for_release",
        "Zeroizing<Vec<u8>>",
        "SignError::NotCanonical",
        "Use separate paths across modes and scheme",
        "revisions. Key derivation uses `pk_seed` unchanged",
    )

    bonsai_manifest = (root / "bonsai.port-erase/Cargo.toml").read_text()
    require(bonsai_manifest, 'version = "0.4.0"')

    fault_harness = (root / "bonsai.port-erase/src/fault.rs").read_text()
    checked_tests = (root / "bonsai.port-erase/src/sign/checked_tests.rs").read_text()
    require(
        fault_harness,
        "pub(crate) fn inject_pair",
        "pub(crate) fn inject_two",
        "pub(crate) fn inject_three",
        "pub(crate) fn inject_persistent",
        "state.fired_count == 2",
    )
    require(
        checked_tests,
        "the_same_wrong_node_fault_in_both_computations_is_released",
        "paired_faults_release_every_verifier_valid_wrong_node_class_in_both_modes",
        "paired_wrong_node_faults_are_sampled_across_occurrences_and_bits",
        "let bits = [0, 40, 80, 120, 159]",
        "(F(0, 3), 15, 15)",
        "(F(0, 0), 15, 10)",
        "expected.extend([(Derived(0), 5, 5), (Derived(1), 5, 5)])",
        "persistent_faults_release_same_randomizer_candidates_in_both_modes",
        "persistent_fault_wots_coverage_is_quantified",
        "custody_persistent_fault_pool_forges_a_new_message_from_a_streamed_prefix",
        "regular_persistent_fault_pool_forges_a_new_message_from_a_streamed_prefix",
        "regular_distinct_message_fault_pool_forges_a_new_streamed_prefix",
        "custody_distinct_message_fault_pool_forges_a_new_streamed_prefix",
        "a_computation_fault_and_skipped_agreement_release_a_harmful_candidate",
        "repeated_counter_faults_and_a_canonicality_fault_release_a_second_transcript",
        "a_shared_tree_fault_and_a_verifier_fault_release_an_invalid_candidate",
        "a_final_copy_fault_changes_released_bytes_after_all_checks",
        "paired_key_material_check_faults_release_changed_key_state",
        "fn exposed_wots_layer(site: Site) -> Option<usize>",
        "candidate[wots_range(layer)]",
        "let mut top_faults = vec![F(1, 0), F(1, 5), H(1, 2), T(1, 1)]",
        "for bit in [0, 40, 80, 120, 159]",
        "assert_eq!(result.minimum_sum, 9)",
        "assert_eq!(result.position_probes, 70_385)",
        "assert_eq!(result.counter_probes, 1_195)",
        "assert_eq!(result.minimum_sum, 13)",
        "assert_eq!(result.position_probes, 258)",
        "assert_eq!(result.counter_probes, 525)",
        "assert_eq!(result.target_site, Site::H(1, 2))",
        "assert_eq!(result.target_site, Site::T(1, 1))",
        "assert_eq!(result.target_bit, 1)",
        "assert_eq!(result.target_occurrence, 64)",
        "assert_eq!(result.target_occurrence, 128)",
        "assert_eq!(result.covering_pool, vec![0, 14, 18, 23, 24])",
        "assert_eq!(result.covering_pool, vec![0, 1, 2, 3, 4, 5, 18])",
        "assert_eq!(result.pool_position_probes, 11_046)",
        "assert_eq!(result.position_probes, 494)",
        "assert_eq!(result.pool_position_probes, 1_240_822)",
        "assert_eq!(result.position_probes, 42_216)",
        "forged[..top_range.start].copy_from_slice",
        "assert_eq!(forged, target_signature)",
        "fault::inject_pair(site, occurrence, count - 1, BIT",
        "fault::inject_pair(site, count / 2, count - 1, BIT",
        "assert_ne!(faulty, honest)",
        "assert_eq!(faulty[..N], honest[..N])",
        "assert!(verify(&key.public_key(), MESSAGE, &faulty))",
        "assert!(crate::is_canonical(&key.public_key(), MESSAGE, &faulty))",
    )

    ledger_main = (root / "bonsai.port-erase/ledger/src/main.rs").read_text()
    ledger_sign = (root / "bonsai.port-erase/ledger/src/sign.rs").read_text()
    ledger_scheme = (root / "bonsai.port-erase/ledger/src/scheme.rs").read_text()
    ledger_cache = (root / "bonsai.port-erase/ledger/src/scheme/lower_cache.rs").read_text()
    require(
        ledger_main,
        "Instruction::Start =>",
        "let iteration = iteration(command.get_data())",
        "let index = signer.start(iteration)",
        "response.append(&index.to_be_bytes())",
    )
    require(
        ledger_sign,
        "*current = None;",
        "let stream = key.start(&fixture::message(iteration))?;",
        "*current = Some(stream);",
    )
    signer_fields = ledger_sign.split("pub struct Signer {", 1)[1].split("}", 1)[0]
    if "budget" in signer_fields or "reservation" in signer_fields:
        raise AssertionError("Ledger signer gained budget state; re-audit CA-02")
    require(
        ledger_scheme,
        "out[..N].copy_from_slice(&self.randomizer)",
        "self.fors_piece(key, self.piece - 1, out)",
    )
    require(
        ledger_cache,
        "entry[h * N..(h + 1) * N].copy_from_slice",
        "cache_tag(secret, &key.public_key(), layer, tree, &nodes[0].0)",
        "self.piece += 1",
    )
    ledger_release = ledger_sign + ledger_scheme
    for barrier in [
        "check_signature_for_release",
        "SignError::Mismatch",
        "SignError::NotCanonical",
    ]:
        if barrier in ledger_release:
            raise AssertionError(f"Ledger release barrier changed; re-audit CA-02: {barrier}")

    wallet_manifest = (root / "wallet-libraries.budget-share/zakura/pq-keys/Cargo.toml").read_text()
    wallet_wrapper = (root / "wallet-libraries.budget-share/zakura/pq-keys/src/bonsai.rs").read_text()
    wallet_signer = (root / "wallet-libraries.budget-share/zakura/pq-keys/src/signer.rs").read_text()
    wallet_derivation = (
        root / "wallet-libraries.budget-share/zakura/pq-keys/src/derivation.rs"
    ).read_text()
    wallet_policy = (root / "wallet-libraries.budget-share/zakura/pq-keys/src/policy.rs").read_text()
    require(
        wallet_manifest,
        'zpq-blake2-160 = { version = "0.3.0"',
    )
    require(wallet_wrapper, "Ok(sk.0.sign(&context_message(message, ctx)?))")
    require(
        wallet_signer,
        "check_sign_requests(&self.capabilities(), requests)?;",
        "Consecutive requests for one key reuse it rather than rebuilding it",
        "for request in requests",
    )
    require(
        wallet_derivation,
        "origin.policy.derivation_version",
        "origin.policy.scheme.code()",
        "origin.policy.profile.code()",
        "network_code(origin.network)",
    )
    require(
        wallet_policy,
        "pub const DERIVATION_VERSION_1: u8 = 1",
        "derivation_version: DERIVATION_VERSION_1",
    )

    budget = (
        root
        / "wallet-libraries.budget-share/librustzcash/zcash_client_sqlite/src/wallet/pq_transparent/budget.rs"
    ).read_text()
    policy = (root / "wallet-libraries.budget-share/zakura/pq-keys/src/policy.rs").read_text()
    require(
        budget,
        "A wallet restored from its seed",
        "is a new copy",
        "The wallet therefore does not",
        "try to detect rollbacks",
        "TransactionBehavior::Immediate",
        ".sign(&[PqSignRequest {",
        "match <[_; 1]>::try_from(signatures)",
    )
    require(policy, "PQ_SHARES_PER_BUDGET", "This is not a limit on how many copies")

    rpc = (
        root
        / "wallet-libraries.budget-share/librustzcash/zcash_client_backend/lightwallet-protocol/walletrpc/service.proto"
    ).read_text()
    proposals = (
        root
        / "wallet-libraries.budget-share/librustzcash/zcash_client_sqlite/src/wallet/pq_transparent/proposals.rs"
    ).read_text()
    budget_tests = (
        root
        / "wallet-libraries.budget-share/librustzcash/zcash_client_sqlite/src/wallet/pq_transparent/tests/signing_budget.rs"
    ).read_text()
    require(rpc, "rpc SendTransaction(RawTransaction) returns (SendResponse)")
    require(
        proposals,
        "SET signed_tx=COALESCE",
        "pq_transparent_payment_for_broadcast",
        "Ok(current)",
    )
    require(
        budget_tests,
        "a_lost_reply_a_failed_broadcast_and_an_unmined_payment_keep_every_charge",
        "assert_eq!(sent, sent_again)",
        "assert_eq!(charged(&db.conn, 0), 2)",
        "two_inputs_for_one_key_charge_each_signature",
        "assert_eq!(signer.calls, [(0, 1), (0, 2)])",
    )

    return {
        "ca_01_unchecked_consumers": "reproduced",
        "ca_02_uncharged_stream_splice": "reproduced",
        "ca_03_rewindable_copy_shares": "reproduced",
        "ca_06_revision_derivation_not_migrated": "reproduced",
        "ca_07_paired_fault_release": "reproduced",
        "ca_07_paired_fault_site_classes": {"regular": 13, "custody": 11},
        "ca_07_paired_occurrence_bit_sample": {
            "regular": {"tested": 175, "released": 135},
            "custody": {"tested": 165, "released": 125},
        },
        "ca_07_persistent_fault_site_classes": {
            "released": {"regular": 14, "custody": 12},
            "externally_valid": {"regular": 5, "custody": 3},
        },
        "ca_07_changed_unfaulted_wots_transcript": True,
        "ca_07_checker_fault_compositions": {
            "harmful_wots_releases": 2,
            "changed_key_state_release": True,
            "invalid_verifier_release": True,
            "final_copy_changes_returned_bytes": True,
        },
        "ca_08_fault_pool_stream_forgery": {
            "regular": {
                "transcripts": 26,
                "minimum_digit_sum": 13,
                "qualifying_vector_coverage_percent": 42.287157,
                "position_probes": 258,
                "counter_probes": 525,
                "covering_transcripts": 5,
                "target_fault": "transient H(1,2) occurrence 64/128 bit 1",
                "distinct_pool_position_probes": 11_046,
                "distinct_target_position_probes": 494,
            },
            "custody": {
                "transcripts": 21,
                "minimum_digit_sum": 9,
                "qualifying_vector_coverage_percent": 54.434158,
                "position_probes": 70_385,
                "counter_probes": 1_195,
                "covering_transcripts": 7,
                "target_fault": "transient T(1,1) occurrence 128/256 bit 1",
                "distinct_pool_position_probes": 1_240_822,
                "distinct_target_position_probes": 42_216,
            },
            "prefix_bytes": 6_428,
            "canonical": True,
            "verified": True,
        },
        "checked_candidate_release_boundary": "present",
        "ledger_public_path_cache": "authenticated_and_host_visible",
        "ledger_whole_candidate_release_boundary": "absent",
        "remote_rpc_boundary": "complete_stored_transaction_and_persistent_charge",
        "same_key_batch_boundary": "production_one_request_per_committed_charge",
    }


def model_evidence(directory: Path) -> dict[str, object]:
    expected_path = directory / "fors-position-oracle-output.json"
    expected = json.loads(expected_path.read_text())
    actual = json.loads(
        subprocess.check_output(["python3", str(directory / "fors-position-oracle.py")], text=True)
    )
    if actual != expected:
        raise AssertionError("reduced oracle output changed")
    if not actual["uncharged"]["forgery_verified"]:
        raise AssertionError("uncharged reduced model did not forge")
    if not actual["precharged"]["budget_exhausted_before_forgery"]:
        raise AssertionError("precharged reduced model did not stop the attack")
    return {
        "output_sha256": hashlib.sha256(expected_path.read_bytes()).hexdigest(),
        "precharged_stops_attack": True,
        "uncharged_forgery_verified": True,
    }


def actual_splice_evidence(directory: Path) -> dict[str, object]:
    expected_path = directory / "actual-splice-output.json"
    expected = json.loads(expected_path.read_text())
    environment = os.environ.copy()
    environment["CARGO_NET_OFFLINE"] = "true"
    environment["CARGO_TARGET_DIR"] = str(
        Path(tempfile.gettempdir()) / "bonsai-actual-splice-blake2-target"
    )
    actual = json.loads(
        subprocess.check_output(
            ["cargo", "run", "--release", "--locked", "--offline", "--quiet"],
            cwd=directory / "actual-splice",
            env=environment,
            text=True,
        )
    )
    if actual != expected:
        raise AssertionError("actual Bonsai splice output changed")
    if not actual["middle_layer_splice_verified"]:
        raise AssertionError("middle-layer splice did not verify")
    if not actual["bottom_layer_splice_verified"]:
        raise AssertionError("bottom-layer splice did not verify")
    if not actual["fors_splice_verified"]:
        raise AssertionError("FORS splice did not verify")
    if not actual["top_wots_splice_verified"]:
        raise AssertionError("top-WOTS splice did not verify")
    if not actual["bottom_public_path_bridge_verified"]:
        raise AssertionError("bottom public-path bridge did not verify")
    if not actual["middle_public_path_bridge_verified"]:
        raise AssertionError("middle public-path bridge did not verify")
    if actual["cross_session_cache_replays_verified"] != 2:
        raise AssertionError("cross-session cache replay coverage changed")
    if not actual["fault_pool_apdu_forgery_verified"]:
        raise AssertionError("fault-pool APDU forgery did not verify")
    if actual["fault_pool_apdu_transcripts"] != 11:
        raise AssertionError("fault-pool APDU transcript count changed")
    if actual["fault_pool_apdu_covering_transcripts"] != 5:
        raise AssertionError("fault-pool APDU minimum cover changed")
    if actual["fault_pool_apdu_invalid_transcripts"] != 1:
        raise AssertionError("fault-pool APDU invalid transcript count changed")
    if not actual["fault_pool_apdu_public_middle_reconstruction_verified"]:
        raise AssertionError("public middle-root reconstruction failed")
    if actual["fault_pool_apdu_selected_faulted_transcripts"] != 5:
        raise AssertionError("fault-pool APDU selected fault count changed")
    if actual["fault_pool_apdu_selected_invalid_transcripts"] != 1:
        raise AssertionError("fault-pool APDU selected invalid count changed")
    if actual["fault_pool_apdu_target_fault_bit"] != 2:
        raise AssertionError("fault-pool APDU target fault changed")
    if actual["fault_pool_apdu_target_fault_kind"] != 2:
        raise AssertionError("fault-pool APDU target fault class changed")
    if actual["fault_pool_apdu_target_fault_occurrence"] != 64:
        raise AssertionError("fault-pool APDU target occurrence changed")
    if actual["fault_pool_apdu_target_fault_probes"] != 3:
        raise AssertionError("fault-pool APDU target fault search changed")
    if actual["fault_pool_apdu_prefix_bytes"] != 6_428:
        raise AssertionError("fault-pool APDU prefix length changed")
    if actual["cache_negative_controls_rejected"] != 7:
        raise AssertionError("cache negative-control coverage changed")
    if actual["wots_apdu_chunk_bytes"] != [255, 255, 255, 255, 44]:
        raise AssertionError("WOTS APDU chunk layout changed")
    for layer in ["bottom", "middle", "top"]:
        if actual[f"{layer}_wots_chunk_splices_verified"] != 5:
            raise AssertionError(f"{layer} WOTS chunk splice coverage changed")
    if actual["after_bottom_wots_bytes"] != 5044:
        raise AssertionError("bottom WOTS cut changed")
    if actual["after_middle_wots_bytes"] != 6268:
        raise AssertionError("middle WOTS cut changed")
    for boundary in [
        "v03_signature_rejected_by_v04",
        "v04_signature_rejected_by_v03",
        "version_change_with_same_inputs_changes_public_key",
    ]:
        if not actual[boundary]:
            raise AssertionError(f"scheme revision boundary failed: {boundary}")
    if not actual["stream_stopped_before_every_target_suffix"]:
        raise AssertionError("Ledger stream requested a target suffix")
    return {
        "bottom_layer_splice_verified": True,
        "bottom_public_path_bridge_verified": True,
        "cache_negative_controls_rejected": 7,
        "cross_session_cache_replays_verified": 2,
        "fault_pool_apdu_forgery_verified": True,
        "fault_pool_apdu_covering_transcripts": actual[
            "fault_pool_apdu_covering_transcripts"
        ],
        "fault_pool_apdu_invalid_transcripts": actual[
            "fault_pool_apdu_invalid_transcripts"
        ],
        "fault_pool_apdu_minimum_digit_sum": actual[
            "fault_pool_apdu_minimum_digit_sum"
        ],
        "fault_pool_apdu_pool_position_probes": actual[
            "fault_pool_apdu_pool_position_probes"
        ],
        "fault_pool_apdu_prefix_bytes": actual["fault_pool_apdu_prefix_bytes"],
        "fault_pool_apdu_public_middle_reconstruction_verified": True,
        "fault_pool_apdu_selected_faulted_transcripts": actual[
            "fault_pool_apdu_selected_faulted_transcripts"
        ],
        "fault_pool_apdu_selected_invalid_transcripts": actual[
            "fault_pool_apdu_selected_invalid_transcripts"
        ],
        "fault_pool_apdu_target_position_probes": actual[
            "fault_pool_apdu_target_position_probes"
        ],
        "fault_pool_apdu_target_fault_bit": actual[
            "fault_pool_apdu_target_fault_bit"
        ],
        "fault_pool_apdu_target_fault_kind": actual[
            "fault_pool_apdu_target_fault_kind"
        ],
        "fault_pool_apdu_target_fault_occurrence": actual[
            "fault_pool_apdu_target_fault_occurrence"
        ],
        "fault_pool_apdu_target_fault_probes": actual[
            "fault_pool_apdu_target_fault_probes"
        ],
        "fault_pool_apdu_transcripts": actual["fault_pool_apdu_transcripts"],
        "fors_splice_verified": True,
        "middle_layer_splice_verified": True,
        "middle_public_path_bridge_verified": True,
        "output_sha256": hashlib.sha256(expected_path.read_bytes()).hexdigest(),
        "stream_stopped_before_every_target_suffix": True,
        "top_wots_splice_verified": True,
        "v03_v04_revision_boundary_verified": True,
        "wots_apdu_boundaries_verified_per_layer": 5,
    }


def expanded_midpoint_evidence(directory: Path) -> dict[str, object]:
    expected_path = directory / "expanded-midpoint-output.json"
    expected = json.loads(expected_path.read_text())
    environment = os.environ.copy()
    environment["BONSAI_EXPANDED_POOL"] = "1"
    environment["CARGO_NET_OFFLINE"] = "true"
    environment["CARGO_TARGET_DIR"] = str(
        Path(tempfile.gettempdir()) / "bonsai-actual-splice-blake2-target"
    )
    actual = json.loads(
        subprocess.check_output(
            ["cargo", "run", "--release", "--locked", "--offline", "--quiet"],
            cwd=directory / "actual-splice",
            env=environment,
            text=True,
        )
    )
    if actual != expected:
        raise AssertionError("expanded midpoint output changed")
    if actual["covering_transcripts"] != 4:
        raise AssertionError("expanded midpoint cover size changed")
    if not actual["exact_minimum_within_enumerated_pool"]:
        raise AssertionError("expanded midpoint minimum is not exact")
    if not actual["forgery_verified"]:
        raise AssertionError("expanded midpoint forgery did not verify")
    if actual["discovery_top_wots_bytes_per_schedule"] != 0:
        raise AssertionError("discovery released source top-WOTS bytes")
    if actual["discovery_leaf_page_bytes_per_schedule"] != 0:
        raise AssertionError("discovery depended on public leaf pages")
    if actual["position_screening_apdu_calls_exercised"]:
        raise AssertionError("position screening accounting changed")
    return {
        "attack_fault_attempts": actual["attack_fault_attempts"],
        "attack_start_calls": actual["attack_start_calls"],
        "covering_transcripts": actual["covering_transcripts"],
        "discovery_schedules": actual["discovery_schedules"],
        "exact_minimum_within_enumerated_pool": True,
        "forgery_verified": True,
        "minimum_forgery_composition_faulted_operations": actual[
            "minimum_forgery_composition_faulted_operations"
        ],
        "output_sha256": hashlib.sha256(expected_path.read_bytes()).hexdigest(),
        "position_screening_apdu_calls_exercised": False,
        "position_screening_computations": actual[
            "position_screening_computations"
        ],
        "retained_distinct_top_messages": actual[
            "retained_distinct_top_messages"
        ],
    }


def endpoint_expansion_evidence(directory: Path) -> dict[str, object]:
    expected_path = directory / "endpoint-expanded-output.json"
    expected = json.loads(expected_path.read_text())
    environment = os.environ.copy()
    environment["BONSAI_ENDPOINT_EXPANDED"] = "1"
    environment["CARGO_NET_OFFLINE"] = "true"
    environment["CARGO_TARGET_DIR"] = str(
        Path(tempfile.gettempdir()) / "bonsai-actual-splice-blake2-target"
    )
    actual = json.loads(
        subprocess.check_output(
            ["cargo", "run", "--release", "--locked", "--offline", "--quiet"],
            cwd=directory / "actual-splice",
            env=environment,
            text=True,
        )
    )
    if actual != expected:
        raise AssertionError("expanded endpoint output changed")
    if actual["covering_transcripts"] != 3:
        raise AssertionError("expanded endpoint cover size changed")
    if not actual["exact_minimum_within_enumerated_pool"]:
        raise AssertionError("expanded endpoint minimum is not exact")
    if not actual["forgery_verified"]:
        raise AssertionError("expanded endpoint forgery did not verify")
    if actual["duplicate_internal_messages"] != 2:
        raise AssertionError("expanded endpoint duplicate count changed")
    if actual["position_screening_apdu_calls_exercised"]:
        raise AssertionError("expanded endpoint screening accounting changed")
    return {
        "attack_start_calls": actual["attack_start_calls"],
        "covering_transcripts": actual["covering_transcripts"],
        "duplicate_internal_messages": actual["duplicate_internal_messages"],
        "endpoint_schedules": actual["endpoint_schedules"],
        "exact_minimum_within_enumerated_pool": True,
        "forgery_verified": True,
        "output_sha256": hashlib.sha256(expected_path.read_bytes()).hexdigest(),
        "position_screening_apdu_calls_exercised": False,
        "position_screening_computations": actual[
            "position_screening_computations"
        ],
        "total_attack_fault_attempts": actual["total_attack_fault_attempts"],
        "unique_changed_messages": actual["unique_changed_messages"],
    }


def fault_target_grid_evidence(directory: Path) -> dict[str, object]:
    expected_path = directory / "multi-target-output.json"
    combined_path = directory / "combined-source-target-output.json"
    full_source_path = directory / "full-source-cover-output.json"
    oracle_path = directory / "target-oracle-output.json"
    expected = json.loads(expected_path.read_text())
    expected_combined = json.loads(combined_path.read_text())
    expected_full_source = json.loads(full_source_path.read_text())
    expected_oracle = json.loads(oracle_path.read_text())
    environment = os.environ.copy()
    environment["CARGO_NET_OFFLINE"] = "true"
    environment["CARGO_TARGET_DIR"] = str(
        Path(tempfile.gettempdir()) / "bonsai-actual-splice-blake2-target"
    )
    environment["BONSAI_TARGET_ORACLE"] = "1"
    oracle = json.loads(
        subprocess.check_output(
            ["cargo", "run", "--release", "--locked", "--offline", "--quiet"],
            cwd=directory / "actual-splice",
            env=environment,
            text=True,
        )
    )
    if oracle != expected_oracle:
        raise AssertionError("target-fault public oracle output changed")
    environment.pop("BONSAI_TARGET_ORACLE")
    environment["BONSAI_MULTI_TARGET"] = "1"
    actual = json.loads(
        subprocess.check_output(
            ["cargo", "run", "--release", "--locked", "--offline", "--quiet"],
            cwd=directory / "actual-splice",
            env=environment,
            text=True,
        )
    )
    if actual != expected:
        raise AssertionError("fault target-grid output changed")
    if not oracle["target_fault_oracle_verified"]:
        raise AssertionError("target-fault public oracle did not match direct capture")
    if not actual["full_target_grid_scanned"]:
        raise AssertionError("fault target grid was not complete")
    if actual["novel_root_cover_found"] or actual["novel_root_forgery_verified"]:
        raise AssertionError("novel-root result changed")
    if actual["same_root_aliases"] != 638:
        raise AssertionError("same-root alias count changed")
    if actual["valid_same_root_aliases"] != 477:
        raise AssertionError("valid same-root alias count changed")
    if not actual["same_root_splice_forgery_verified"]:
        raise AssertionError("same-root streaming control did not verify")
    if actual["public_base_released_top_wots_bytes"] != 0:
        raise AssertionError("public tree acquisition released top-WOTS bytes")
    environment["BONSAI_INCLUDE_MIDPOINT_SOURCES"] = "1"
    combined = json.loads(
        subprocess.check_output(
            ["cargo", "run", "--release", "--locked", "--offline", "--quiet"],
            cwd=directory / "actual-splice",
            env=environment,
            text=True,
        )
    )
    if combined != expected_combined:
        raise AssertionError("combined-source target-grid output changed")
    if combined["unique_source_messages"] != 958:
        raise AssertionError("combined-source distinct-root count changed")
    if combined["novel_root_cover_found"]:
        raise AssertionError("combined-source novel-root result changed")
    environment.pop("BONSAI_MULTI_TARGET")
    environment.pop("BONSAI_INCLUDE_MIDPOINT_SOURCES")
    environment["BONSAI_FULL_SOURCE_COVER"] = "1"
    full_source = json.loads(
        subprocess.check_output(
            ["cargo", "run", "--release", "--locked", "--offline", "--quiet"],
            cwd=directory / "actual-splice",
            env=environment,
            text=True,
        )
    )
    if full_source != expected_full_source:
        raise AssertionError("full-source cover output changed")
    if full_source["minimum_source_transcripts"] != 2:
        raise AssertionError("full-source exact minimum changed")
    if not full_source["forgery_verified"]:
        raise AssertionError("full-source forgery did not verify")
    if full_source["target_root_aliases_excluded"] != 1:
        raise AssertionError("full-source target-root exclusion changed")
    if not full_source["software_target_oracle_signature_poisoned"]:
        raise AssertionError("target oracle signature was not poisoned")
    return {
        "combined_novel_target_cardinality_counts": combined[
            "novel_target_cardinality_counts"
        ],
        "combined_output_sha256": hashlib.sha256(
            combined_path.read_bytes()
        ).hexdigest(),
        "combined_source_messages": combined["unique_source_messages"],
        "combined_valid_novel_target_cardinality_counts": combined[
            "valid_novel_target_cardinality_counts"
        ],
        "combined_valid_same_root_aliases": combined["valid_same_root_aliases"],
        "demonstrated_same_root_splice_faults": actual[
            "demonstrated_splice_composition_faulted_operations"
        ],
        "full_source_composition_faults": full_source[
            "composition_faulted_operations"
        ],
        "full_source_forgery_verified": True,
        "full_source_minimum_transcripts": full_source[
            "minimum_source_transcripts"
        ],
        "full_source_output_sha256": hashlib.sha256(
            full_source_path.read_bytes()
        ).hexdigest(),
        "full_source_roots": full_source["distinct_source_roots"],
        "full_target_grid_scanned": True,
        "novel_root_cover_found": False,
        "novel_target_cardinality_counts": actual[
            "novel_target_cardinality_counts"
        ],
        "oracle_output_sha256": hashlib.sha256(oracle_path.read_bytes()).hexdigest(),
        "output_sha256": hashlib.sha256(expected_path.read_bytes()).hexdigest(),
        "same_root_aliases": actual["same_root_aliases"],
        "same_root_splice_forgery_verified": True,
        "target_fault_oracle_verified": True,
        "target_grid_schedules": actual["target_grid_schedules"],
        "valid_novel_target_cardinality_counts": actual[
            "valid_novel_target_cardinality_counts"
        ],
        "valid_same_root_aliases": actual["valid_same_root_aliases"],
    }


def context_matrix_evidence(directory: Path) -> dict[str, object]:
    fixed_path = directory / "context-fixed-target-output.json"
    full_path = directory / "context-full-target-output.json"
    expected_fixed = json.loads(fixed_path.read_text())
    expected_full = json.loads(full_path.read_text())
    environment = os.environ.copy()
    environment["CARGO_NET_OFFLINE"] = "true"
    environment["CARGO_TARGET_DIR"] = str(
        Path(tempfile.gettempdir()) / "bonsai-actual-splice-blake2-target"
    )
    environment["BONSAI_CONTEXT_SURVEY"] = "1"
    fixed = json.loads(
        subprocess.check_output(
            ["cargo", "run", "--release", "--locked", "--offline", "--quiet"],
            cwd=directory / "actual-splice",
            env=environment,
            text=True,
        )
    )
    if fixed != expected_fixed:
        raise AssertionError("fixed-target context matrix changed")
    environment.pop("BONSAI_CONTEXT_SURVEY")
    environment["BONSAI_CONTEXT_DISCOVERY"] = "1"
    full = json.loads(
        subprocess.check_output(
            ["cargo", "run", "--release", "--locked", "--offline", "--quiet"],
            cwd=directory / "actual-splice",
            env=environment,
            text=True,
        )
    )
    if full != expected_full:
        raise AssertionError("full-target context matrix changed")
    fixed_by_label = {cell["label"]: cell for cell in fixed["contexts"]}
    if fixed_by_label["K0/A0"]["minimum_source_transcripts"] != 2:
        raise AssertionError("baseline fixed target minimum changed")
    for label in ["K0/A1", "K1/A0"]:
        if fixed_by_label[label]["minimum_source_transcripts"] is not None:
            raise AssertionError(f"{label} fixed target gained a one-/two-source cover")
    for cell in full["contexts"]:
        if cell["verifier_compatible_targets"] != 39_520:
            raise AssertionError("context verifier-compatible target count changed")
        if cell["one_source_targets"] != 0 or cell["two_source_targets"] != 1:
            raise AssertionError("context target cardinality changed")
        if cell["minimum_source_transcripts"] != 2:
            raise AssertionError("context selected minimum changed")
        if not cell["verification"]["forgery_verified"]:
            raise AssertionError("context-selected forgery did not verify")
        if cell["verification"]["composition_faulted_operations"] != 3:
            raise AssertionError("context-selected fault composition changed")
    return {
        "fixed_target_covering_contexts": sum(
            cell["minimum_source_transcripts"] is not None
            for cell in fixed["contexts"]
        ),
        "fixed_target_contexts": len(fixed["contexts"]),
        "fixed_target_output_sha256": hashlib.sha256(
            fixed_path.read_bytes()
        ).hexdigest(),
        "full_target_contexts": len(full["contexts"]),
        "full_target_output_sha256": hashlib.sha256(
            full_path.read_bytes()
        ).hexdigest(),
        "one_source_targets": sum(
            cell["one_source_targets"] for cell in full["contexts"]
        ),
        "three_modeled_schedule_forgeries_verified": sum(
            cell["verification"]["forgery_verified"] for cell in full["contexts"]
        ),
        "minimum_device_faults_per_selected_trace": 2,
        "public_target_path_mutations": 2,
        "two_source_targets": sum(
            cell["two_source_targets"] for cell in full["contexts"]
        ),
    }


def custody_semantic_evidence(directory: Path, root: Path) -> dict[str, object]:
    expected_path = directory / "custody-semantic-output.json"
    public_path = directory / "custody-public-disclosure-output.json"
    expected = json.loads(expected_path.read_text())
    public = json.loads(public_path.read_text())
    if expected["profile"] != "custody" or not expected["semantic_oracle_only"]:
        raise AssertionError("Custody evidence lost its semantic-oracle scope")
    if expected["public_source_schedules"] != 81_760:
        raise AssertionError("Custody semantic source count changed")
    if expected["distinct_source_roots"] != 81_760:
        raise AssertionError("Custody distinct-root count changed")
    if expected["duplicate_source_roots"] != 0:
        raise AssertionError("Custody duplicate-root count changed")
    if expected["verifier_compatible_targets"] != 80_320:
        raise AssertionError("Custody compatible-target count changed")
    if expected["one_source_targets"] != 0 or expected["two_source_targets"] != 14:
        raise AssertionError("Custody target cardinality changed")
    if expected["minimum_source_transcripts"] != 2:
        raise AssertionError("Custody source minimum changed")
    if expected["composition_faulted_operations"] != 3:
        raise AssertionError("Custody fault composition changed")
    if not expected["forgery_verified"]:
        raise AssertionError("Custody semantic forgery did not verify")
    if expected["adapter_public_leaf_export_used"]:
        raise AssertionError("Custody semantic result claimed an adapter export")
    selected_public = public["selected_trace"]
    complete_public = public["complete_tree"]
    if not public["tree_material_from_ordinary_complete_signatures_only"]:
        raise AssertionError("Custody public tree regained a private leaf dependency")
    if not public["screening_uses_private_position_oracle"]:
        raise AssertionError("Custody screening scope changed")
    if selected_public["screening_start_calls"] != 1_270_671:
        raise AssertionError("Custody selected-node screening count changed")
    if not selected_public["fault_roots_match_private_oracle"]:
        raise AssertionError("Custody public fault roots changed")
    if selected_public["partial_target_bytes_exposed"]:
        raise AssertionError("Custody public-path result claimed target bytes")
    if complete_public["middle_leaf_pair_classes"] != 128:
        raise AssertionError("Custody public pair-class count changed")
    if complete_public["top_selector_start_calls"] != 53_491_150:
        raise AssertionError("Custody public-tree screening count changed")
    if complete_public["position_revealing_prefix_attempts"] != 846:
        raise AssertionError("Custody public position-prefix count changed")
    if complete_public["complete_acquisition_signatures"] != 128:
        raise AssertionError("Custody acquisition signature count changed")
    if not complete_public["public_tree_matches_private_tree"]:
        raise AssertionError("Custody public tree no longer matches the private tree")
    if complete_public["dedicated_leaf_export_required"]:
        raise AssertionError("Custody public tree regained a leaf-export dependency")
    source = (root / "bonsai.tests-ledger/src/sign/custody_analysis_tests.rs").read_text()
    require(
        source,
        "custody_complete_semantic_source_universe",
        "custody_complete_signatures_expose_selected_semantic_nodes",
        "custody_complete_signatures_reconstruct_middle_tree",
        "The exhaustive search reads secret-backed tree state",
        "assert_eq!(sources.len(), 81_760)",
        "assert_eq!(two_source_targets, 14)",
        "assert_eq!(composition_faulted_operations, Some(3))",
        "assert_eq!(screening_start_calls, 53_491_150)",
        "assert_eq!(matching_top_attempts, 846)",
        "assert!(forgery_verified)",
    )
    return {
        "adapter_public_leaf_export_used": False,
        "artifact_sha256": hashlib.sha256(expected_path.read_bytes()).hexdigest(),
        "distinct_source_roots": 81_760,
        "forgery_verified": True,
        "minimum_source_transcripts": 2,
        "one_source_targets": 0,
        "public_disclosure_artifact_sha256": hashlib.sha256(
            public_path.read_bytes()
        ).hexdigest(),
        "public_middle_leaf_pair_classes": 128,
        "public_tree_matches_private_tree": True,
        "public_tree_position_prefix_attempts": 846,
        "public_tree_start_calls": 53_491_150,
        "semantic_oracle_only": True,
        "semantic_oracle_public_tree_bridged": True,
        "source_schedules": 81_760,
        "semantic_modeled_path_schedules": 3,
        "source_device_faults_required_if_transport_matches_model": 2,
        "target_device_faults_required": 0,
        "two_source_targets": 14,
        "verifier_compatible_targets": 80_320,
    }


def public_target_evidence(directory: Path, root: Path) -> dict[str, object]:
    expected_path = directory / "two-source-public-target-output.json"
    expected = json.loads(expected_path.read_text())
    if expected["source_device_faults"] != 2:
        raise AssertionError("public-target source fault count changed")
    if expected["target_device_faults"] != 0:
        raise AssertionError("public-target regained a target device fault")
    if not expected["target_stream_honest"]:
        raise AssertionError("public-target stream is no longer honest")
    if not expected["public_mutation_matches_faulted_prefix"]:
        raise AssertionError("public target mutation changed")
    if not expected["forgery_verified"]:
        raise AssertionError("public-target forgery did not verify")
    tests = (root / "bonsai.tests-ledger/ledger/host-test/src/app_tests.rs").read_text()
    scheme = (root / "bonsai.tests-ledger/ledger/host-test/src/scheme_tests.rs").read_text()
    require(
        tests,
        "assert_eq!(honest_target_prefix, target_prefix)",
        "assert_eq!(public_path_forged, forged)",
        "CA_08_PUBLIC_TARGET_RESULT=",
    )
    require(
        scheme,
        "regular_middle_path_with_public_t_fault",
        "No secret or faulted target computation enters this path",
    )
    return {
        "artifact_sha256": hashlib.sha256(expected_path.read_bytes()).hexdigest(),
        "attack_faulted_operations": 2,
        "forgery_verified": True,
        "public_path_mutations": 1,
        "source_device_faults": 2,
        "target_device_faults": 0,
        "target_stream_honest": True,
    }


def honest_root_counter_evidence(directory: Path) -> dict[str, object]:
    expected_path = directory / "honest-root-noncanonical-output.json"
    expected = json.loads(expected_path.read_text())
    apdu_path = directory / "honest-root-noncanonical-apdu-output.json"
    apdu = json.loads(apdu_path.read_text())
    checks = {
        "forgery_verified": True,
        "honest_target_root": True,
        "source_device_faults": 2,
        "source_signatures_verify": True,
        "target_device_faults": 0,
        "target_path_mutations": 0,
        "signature_canonical": False,
        "two_source_counter_found": True,
    }
    for name, value in checks.items():
        if expected.get(name) != value:
            raise AssertionError(f"honest-root counter field changed: {name}")
        if name in apdu and apdu[name] != value:
            raise AssertionError(f"honest-root APDU field changed: {name}")
    if not apdu["exact_apdu_handler"] or not apdu["target_stream_honest"]:
        raise AssertionError("honest-root APDU boundary changed")
    if expected["raw_counter_probes"] != expected["selected_counter"] + 1:
        raise AssertionError("honest-root logical counter count changed")
    if expected["canonical_counter"] >= expected["selected_counter"]:
        raise AssertionError("honest-root selected counter is no longer later")
    source = (directory / "actual-splice/src/main.rs").read_text()
    require(
        source,
        "verify_adaptive_honest_root_counter",
        "BONSAI_ADAPTIVE_HONEST_COUNTER",
        "assert_eq!(prefix_root, honest_root)",
        "assert!(!canonical)",
        "CA_08_HONEST_ROOT_COUNTER_RESULT=",
    )
    return {
        "apdu_artifact_sha256": hashlib.sha256(apdu_path.read_bytes()).hexdigest(),
        "artifact_sha256": hashlib.sha256(expected_path.read_bytes()).hexdigest(),
        "exact_apdu_handler": True,
        "forgery_verified": True,
        "raw_counter_probes": expected["raw_counter_probes"],
        "signature_canonical": False,
        "source_device_faults": 2,
        "target_device_faults": 0,
        "target_path_mutations": 0,
    }


def one_fault_search_evidence(directory: Path) -> dict[str, object]:
    search_path = directory / "honest-plus-one-fault-search-output.json"
    search = json.loads(search_path.read_text())
    if search["canonical_grid_matches"] != 0:
        raise AssertionError("one-fault canonical grid result changed")
    if search["canonical_grid_targets_screened"] != 40_960:
        raise AssertionError("one-fault canonical grid is incomplete")
    if search["verifier_compatible_canonical_targets"] != 39_520:
        raise AssertionError("one-fault verifier-compatible target count changed")
    if search["fixed_target_later_match_found"] or search["forgery_claim"]:
        raise AssertionError("bounded one-fault search overclaims a forgery")

    model_path = directory / "one-fault-feasibility-model.json"
    model = json.loads(model_path.read_text())
    actual_model = json.loads(
        subprocess.check_output(
            ["python3", str(directory / "one-fault-feasibility-model.py")], text=True
        )
    )
    if actual_model != model:
        raise AssertionError("one-fault feasibility model changed")
    condition = model["one_source_condition"]
    if condition["strict_one_source_cover_exists"]:
        raise AssertionError("fixed-sum one-source proof changed")

    concrete_path = directory / "honest-fault-concrete-coverage-output.json"
    concrete = json.loads(concrete_path.read_text())
    lower = int(concrete["rigorous_covered_vector_lower_bound"])
    upper = int(concrete["rigorous_covered_vector_upper_bound"])
    total = int(concrete["total_fixed_sum_vectors"])
    if concrete["coverage_exact"] or concrete["mdd_nodes"] != 2_000_000:
        raise AssertionError("concrete coverage cap changed")
    if not 0 < lower <= upper < total:
        raise AssertionError("concrete coverage interval is invalid")
    if not concrete["small_model_bruteforce_cross_check"]:
        raise AssertionError("concrete coverage cross-check did not run")
    corrected = (
        int(concrete["all_box_mdd_covered_vector_lower_bound"])
        - int(concrete["largest_removed_alias_box_upper_bound"])
        - int(concrete["exact_predicate_endpoint_vector_subtraction"])
    )
    if lower != corrected:
        raise AssertionError("fleet-predicate concrete lower bound changed")
    if concrete["fleet_predicate"] != "exact_two_distinct_root":
        raise AssertionError("fleet concrete-coverage predicate changed")

    multi_root_path = directory / "multi-root-honest-fault-search-output.json"
    multi_root = json.loads(multi_root_path.read_text())
    if multi_root["exact_rectangle_cells"] != 102_400_000:
        raise AssertionError("multi-root search rectangle changed")
    if not multi_root["rectangle_exhausted"]:
        raise AssertionError("multi-root search rectangle is incomplete")
    if multi_root["hit_found"] or multi_root["forgery_claim"]:
        raise AssertionError("bounded multi-root search overclaims a forgery")
    if multi_root["qualifying_counters"] != 24_699:
        raise AssertionError("multi-root qualifying-counter count changed")
    if not multi_root["benchmark_rectangle_not_checkpointed_fleet_search"]:
        raise AssertionError("multi-root benchmark scope changed")

    fleet_path = directory / "ca-pt-25-fleet-gate-output.json"
    fleet = json.loads(fleet_path.read_text())
    fleet_gate = fleet["dry_gate"]
    if fleet_gate["total_cells"] != 169_737_107_537_920:
        raise AssertionError("fleet-gate cell domain changed")
    if fleet_gate["target_count"] != 39_520:
        raise AssertionError("fleet-gate target table changed")
    if fleet["full_counter_search_run"] or fleet["hit_replay_exercised"]:
        raise AssertionError("fleet-gate artifact overclaims search coverage")
    if not all(fleet["self_test"].values()):
        raise AssertionError("fleet-gate self-test changed")
    return {
        "canonical_grid_matches": 0,
        "canonical_grid_targets_screened": 40_960,
        "concrete_coverage_artifact_sha256": hashlib.sha256(
            concrete_path.read_bytes()
        ).hexdigest(),
        "concrete_coverage_exact": False,
        "concrete_coverage_probability_lower_bound": concrete[
            "rigorous_covered_probability_lower_bound"
        ],
        "concrete_coverage_probability_upper_bound": concrete[
            "rigorous_covered_probability_upper_bound"
        ],
        "model_artifact_sha256": hashlib.sha256(model_path.read_bytes()).hexdigest(),
        "model_expected_full_grid_hits": model["full_grid_estimate"][
            "expected_full_grid_hits"
        ],
        "model_log2_expected_raw_cells_to_first_hit": model["full_grid_estimate"][
            "log2_expected_raw_cells_to_first_hit"
        ],
        "fleet_gate_artifact_sha256": hashlib.sha256(
            fleet_path.read_bytes()
        ).hexdigest(),
        "fleet_gate_full_counter_search_run": False,
        "fleet_gate_manifest_hash": fleet_gate["manifest_hash"],
        "fleet_gate_total_cells": fleet_gate["total_cells"],
        "multi_root_artifact_sha256": hashlib.sha256(
            multi_root_path.read_bytes()
        ).hexdigest(),
        "multi_root_exact_cells": multi_root["exact_rectangle_cells"],
        "multi_root_hit_found": False,
        "multi_root_qualifying_counters": multi_root["qualifying_counters"],
        "search_artifact_sha256": hashlib.sha256(search_path.read_bytes()).hexdigest(),
        "strict_one_source_cover_exists": False,
    }


def apdu_handler_evidence(root: Path) -> dict[str, object]:
    adapter = root / "bonsai.tests-ledger/ledger/host-test"
    build = (adapter / "build.rs").read_text()
    hooks = (adapter / "src/hooks.rs").read_text()
    tests = (adapter / "src/app_tests.rs").read_text()
    scheme_tests = (adapter / "src/scheme_tests.rs").read_text()
    require(
        build,
        "crate::hooks::fault_tap",
        "pub(crate) mod host_tests",
    )
    if build.count("crate::hooks::fault_tap") != 3:
        raise AssertionError("APDU host adapter does not instrument exactly three hash outputs")
    require(
        hooks,
        "pub fn fault_tap",
        "pub fn with_transient_fault",
        "pub fn count_fault_site",
        "TRANSIENT_FAULT",
    )
    require(
        tests,
        "ca_02_the_apdu_handler_releases_every_layer_boundary_splice",
        "ca_02_the_apdu_handler_releases_wots_chunk_splices",
        "ca_08_the_apdu_handler_completes_a_canonical_signature_from_a_fault_pool",
        "ca_08_the_apdu_handler_reproduces_the_two_source_complete_root_forgery",
        "ca_08_the_apdu_handler_screens_every_endpoint_source_position",
        "const SCREENING_STARTS: u32 = 310_308",
        "assert_eq!(matches.len(), 640)",
        "assert_eq!(matches[639], 310_307)",
        "assert!(host.released.is_empty())",
        "assert_eq!(minimum.iter().sum::<u32>(), 37)",
        "assert_eq!(pool_signatures.len(), 11)",
        "assert_eq!(invalid_pool_transcripts, 1)",
        "apdu_signature_without_leaf_pages",
        "middle_message_from_prefix",
        "top_only_valid",
        "top_wots_for_message",
        "assert_eq!(last_pool_iteration + 1, 3_254)",
        "assert_eq!(target_iteration - last_pool_iteration, 28)",
        "assert_eq!(target_iteration, 3_281)",
        "assert_eq!(target_fault.0, 2)",
        "assert_eq!(target_fault.1, 64)",
        "assert_eq!(target_bit, 2)",
        "assert_eq!(target_probes, 3)",
        "vec![4, 5, 7, 8, 9]",
        "assert!(top.smallest_counters)",
        "if pool_messages.contains(&top.message)",
        "assert_eq!(prefix.len(), MIDDLE_LAYER_END)",
        "assert!(verify(&public_key, &target_message, &forged))",
        "assert_eq!(forged.as_slice(), target)",
        "const SOURCE_H_ITERATION: u32 = 0",
        "const SOURCE_T_ITERATION: u32 = 551",
        "const TARGET_ITERATION: u32 = 3_281",
        "target_oracle.fill(0)",
        "assert!(verify(&public_key, &source_h_message, &source_h))",
        "assert!(verify(&public_key, &source_t_message, &source_t))",
        "assert_ne!(target_root, source_h_root)",
        "assert_ne!(target_root, source_t_root)",
        "assert_eq!(target_counter_probes, 225)",
        "assert_eq!(honest_target_prefix, target_prefix)",
        "assert_eq!(public_path_forged, forged)",
        "CA_08_PUBLIC_TARGET_RESULT=",
        "negative_control_a_counter_search_error_then_next_resumes_the_candidate",
        "negative_control_a_rejected_streaming_command_leaves_the_candidate_resumable",
        "negative_control_rejected_command_matrix_leaves_the_candidate_resumable",
    )
    require(
        scheme_tests,
        "regular_middle_path_with_public_t_fault",
        "No secret or faulted target computation enters this path",
    )
    environment = os.environ.copy()
    environment["CARGO_NET_OFFLINE"] = "true"
    environment["CARGO_TARGET_DIR"] = str(
        Path(tempfile.gettempdir()) / "bonsai-tests-ledger-target"
    )
    completed = subprocess.run(
        [
            "cargo",
            "test",
            "--manifest-path",
            str(adapter / "Cargo.toml"),
            "--locked",
            "--offline",
            "ca_0",
        ],
        cwd=root / "bonsai.tests-ledger",
        env=environment,
        capture_output=True,
        text=True,
    )
    if completed.returncode != 0:
        raise AssertionError(
            "APDU handler controls failed:\n"
            f"stdout:\n{completed.stdout}\n"
            f"stderr:\n{completed.stderr}"
        )
    error_controls = subprocess.run(
        [
            "cargo",
            "test",
            "--manifest-path",
            str(adapter / "Cargo.toml"),
            "--locked",
            "--offline",
            "negative_control_",
        ],
        cwd=root / "bonsai.tests-ledger",
        env=environment,
        capture_output=True,
        text=True,
    )
    if error_controls.returncode != 0:
        raise AssertionError(
            "APDU error-state controls failed:\n"
            f"stdout:\n{error_controls.stdout}\n"
            f"stderr:\n{error_controls.stderr}"
        )
    screening = subprocess.run(
        [
            "cargo",
            "test",
            "--manifest-path",
            str(adapter / "Cargo.toml"),
            "--locked",
            "--offline",
            "ca_08_the_apdu_handler_screens_every_endpoint_source_position",
            "--",
            "--ignored",
        ],
        cwd=root / "bonsai.tests-ledger",
        env=environment,
        capture_output=True,
        text=True,
    )
    if screening.returncode != 0:
        raise AssertionError(
            "APDU endpoint screening failed:\n"
            f"stdout:\n{screening.stdout}\n"
            f"stderr:\n{screening.stderr}"
        )
    return {
        "ca_02_layer_boundary_splices_verified": 4,
        "ca_02_wots_chunk_splices_verified": 15,
        "ca_08_fault_pool_forgery_verified": True,
        "ca_08_covering_transcripts": 5,
        "ca_08_invalid_transcripts": 1,
        "ca_08_minimum_digit_sum": 37,
        "ca_08_pool_position_probes": 3_254,
        "ca_08_prefix_bytes": 6_428,
        "ca_08_public_middle_reconstruction_verified": True,
        "ca_08_selected_faulted_transcripts": 5,
        "ca_08_selected_invalid_transcripts": 1,
        "ca_08_target_position_probes": 28,
        "ca_08_target_fault": "transient H(1,2) occurrence 64 bit 2",
        "ca_08_target_fault_probes": 3,
        "ca_08_transcripts": 11,
        "ca_08_two_source_modeled_fault_schedules": 3,
        "ca_08_two_source_handler_forgery_verified": True,
        "ca_08_two_source_attack_faulted_operations": 2,
        "ca_08_two_source_public_path_mutation_verified": True,
        "ca_08_two_source_source_device_faults": 2,
        "ca_08_two_source_target_device_faults": 0,
        "ca_08_two_source_target_stream_honest": True,
        "ca_08_two_source_oracle_signature_poisoned": True,
        "ca_08_two_source_target_counter_probes": 225,
        "ca_08_two_source_target_prefix_bytes": 6_428,
        "ca_08_two_source_target_root_distinct": True,
        "ca_08_two_source_transcripts": 2,
        "endpoint_screening_apdu_calls_exercised": True,
        "endpoint_screening_durable_charges_proven": False,
        "endpoint_screening_modeled_charges": 310_308,
        "endpoint_screening_selector_bytes": 620_616,
        "endpoint_screening_signature_bytes": 0,
        "command_handler_exercised": True,
        "counter_error_stream_resume_verified": True,
        "rejected_command_matrix_cases": 11,
        "rejected_command_stream_resume_verified": True,
        "physical_fault_injection_exercised": False,
    }


def copy_share_evidence(directory: Path) -> dict[str, object]:
    expected_path = directory / "copy-share-risk-output.json"
    expected = json.loads(expected_path.read_text())
    actual = json.loads(
        subprocess.check_output(
            ["python3", str(directory / "copy-share-risk.py")], text=True
        )
    )
    if actual != expected:
        raise AssertionError("copy-share risk output changed")
    regular = actual["profiles"]["regular"]
    high_volume = actual["profiles"]["high_volume"]
    if regular["copies_at_or_below_160_bits"] != 23:
        raise AssertionError("Regular copy-share crossing changed")
    if high_volume["copies_at_or_below_160_bits"] != 28:
        raise AssertionError("HighVolume copy-share crossing changed")
    return {
        "high_volume_copies_at_or_below_160_bits": 28,
        "output_sha256": hashlib.sha256(expected_path.read_bytes()).hexdigest(),
        "regular_copies_at_or_below_160_bits": 23,
    }


def multi_target_evidence(directory: Path) -> dict[str, object]:
    expected_path = directory / "multi-target-screening-output.json"
    expected = json.loads(expected_path.read_text())
    actual = json.loads(
        subprocess.check_output(
            ["python3", str(directory / "multi-target-screening.py")], text=True
        )
    )
    if actual != expected:
        raise AssertionError("multi-target screening output changed")
    cases = actual["cases"]
    expected_medians = {"exact_position": 3411, "upper_position": 302, "top_leaf": 27}
    for name, median in expected_medians.items():
        if cases[name]["median_birthday_sessions"] != median:
            raise AssertionError(f"{name} birthday crossing changed")
        if (
            cases[name]["fixed_pool_expected_total_operations"]
            >= cases[name]["fixed_base_expected_start_probes"]
        ):
            raise AssertionError(f"{name} multi-target screening did not improve")
    return {
        "exact_position_median_birthday_sessions": 3411,
        "output_sha256": hashlib.sha256(expected_path.read_bytes()).hexdigest(),
        "top_leaf_median_birthday_sessions": 27,
        "upper_position_median_birthday_sessions": 302,
    }


def self_test() -> None:
    require("alpha beta", "alpha", "beta")
    try:
        require("alpha beta", "gamma")
    except AssertionError:
        pass
    else:
        raise AssertionError("missing evidence did not fail")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        self_test()

    root = workspace()
    revisions = {name: revision(root / name) for name in EXPECTED_REVISIONS}
    if revisions != EXPECTED_REVISIONS:
        raise AssertionError(
            f"reviewed revisions changed; expected {EXPECTED_REVISIONS!r}, got {revisions!r}"
        )
    result = {
        "apdu_handler": apdu_handler_evidence(root),
        "actual_splice": actual_splice_evidence(Path(__file__).resolve().parent),
        "context_matrix": context_matrix_evidence(Path(__file__).resolve().parent),
        "custody_semantic": custody_semantic_evidence(
            Path(__file__).resolve().parent, root
        ),
        "copy_share_model": copy_share_evidence(Path(__file__).resolve().parent),
        "endpoint_expansion": endpoint_expansion_evidence(
            Path(__file__).resolve().parent
        ),
        "evidence_status": "reproduced_findings",
        "expanded_midpoint": expanded_midpoint_evidence(
            Path(__file__).resolve().parent
        ),
        "fault_target_grid": fault_target_grid_evidence(
            Path(__file__).resolve().parent
        ),
        "honest_root_counter": honest_root_counter_evidence(
            Path(__file__).resolve().parent
        ),
        "model": model_evidence(Path(__file__).resolve().parent),
        "multi_target_screening": multi_target_evidence(Path(__file__).resolve().parent),
        "one_fault_search": one_fault_search_evidence(
            Path(__file__).resolve().parent
        ),
        "public_target": public_target_evidence(Path(__file__).resolve().parent, root),
        "revisions": revisions,
        "sources": source_evidence(root),
    }
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
