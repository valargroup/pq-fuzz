#!/usr/bin/env python3
"""Tests of the release pin auditor (release-testing-2) and of the manifest's own values.

The negative controls build manifests by hand. Each names the crate and version that the
revision under test carries, so only the content comparisons (2 and 3) can reject it:

- d5f8ade calls its BLAKE2b content "zpq-blake2-160 0.2.0". The control manifest carries the
  content of the published SHA-2 0.2.0 crate under that name.
- 0586ab1 (zpq-blake2-160 0.3.0) uses the same four /v1 labels as 0.4.0. The control manifest
  carries the 0.4.0 content under the name 0.3.0.

Each negative control has a paired positive control, so a rejection cannot come from a reader
or parser failure. Set BONSAI_REPO to a local valargroup/bonsai clone to avoid GitHub reads.
"""
from __future__ import annotations

import hashlib
import os
import struct
import sys
import tomllib
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import audit  # noqa: E402

MANIFEST = tomllib.loads(Path(__file__).with_name("pins.toml").read_text())
READER = audit.Reader({audit.BONSAI_REPO: Path(os.environ["BONSAI_REPO"])} if "BONSAI_REPO" in os.environ else {})

D5F8ADE = "d5f8adeae1e3f151e9dc4957e2eddc5bf1b53b4d"
X0586AB1 = "0586ab1e776a26ae64183954785c61117c2a7c9e"
SHA2_020 = "f5b15c5b446bb03704fb98623d856ebf9e69dd71"  # source of the crates.io zpq-sha2-160 0.2.0 package
BLAKE2S_040 = MANIFEST["scheme"]["bonsai_revision"]


def parameter_block(labels: list[bytes]) -> bytes:
    """Encodes P as both specifications publish it: 16 be32 integers, then be32-length labels."""
    integers = [
        20,  # node size in bytes
        18, 10,  # FORS trees, FORS tree height
        0,  # grinding bits
        3,  # hypertree layers
        8, 7, 8, 7, 16, 9,  # full and regular live height per layer, bottom first
        3, 53, 232, 1,  # bits per digit, chains, required digit sum, leading zero bits
        4,  # counter bytes
    ]
    block = b"".join(struct.pack(">I", n) for n in integers)
    return block + b"".join(struct.pack(">I", len(label)) + label for label in labels)


def published_sum(rev: str, name: str) -> str:
    """Returns the SHA-256 that vectors/SHA256SUMS at `rev` publishes for `name`."""
    for line in READER.text(audit.BONSAI_REPO, rev, "vectors/SHA256SUMS").splitlines():
        digest, _, file = line.partition("  ")
        if file == name:
            return digest
    raise KeyError(name)


# The SHA-2 0.2.0 parameter block. Oracle: the crypto review's CR-01 baseline manifest, which
# publishes the parameter table, the four labels and SHA-512(P).
SHA2_BLOCK = parameter_block([b"ZPQ-SHA2-160/FORS/v1", b"ZPQ-SHA2-160/DGST/v1", b"ZPQ-SHA2-160/WOTS/v1",
                              b"ZPQ-SHA2-160/pruned-node/v1"])
SHA2_BLOCK_SHA512 = ("37098baae7b6f8107f3a801069d7f031bb9a922adc615360d71fe2eda8d28353"
                     "41992a48f998278f3dd3a5d804cc5c40aafa7497bf506830d8718fa76b875b2b")

# The 0.4.0 parameter block. Oracle: docs/spec.md at 54bf462 ("P is 182 bytes" and its table),
# which also publishes BLAKE2b-512(P).
BLAKE2S_BLOCK = parameter_block([b"ZPQ-B2SB-160/FORS/v1", b"ZPQ-B2SB-160/DGST/v1", b"ZPQ-B2SB-160/WOTS/v1",
                                 b"ZPQ-B2SB-160/pruned-node/v1", b"BLAKE2s-256"])
BLAKE2S_BLOCK_BLAKE2B = ("c8ce70183b045a856d5bcbf135f346e0e3621f78eed239204c5fe17072a119e4"
                         "82ffece19df968d9443ac84164b2f608fa32b04a429de78b5cd286ef93dd63cf")


def sha2_020_manifest(crate: str) -> dict:
    """A hand-built manifest with the content of the published SHA-2 0.2.0 crate."""
    pk = READER.read(audit.BONSAI_REPO, SHA2_020, "vectors/pk.bin")
    return {"crate": crate, "version": "0.2.0", "parameter_block_sha256": hashlib.sha256(SHA2_BLOCK).hexdigest(),
            "vector_130_sig_sha256": published_sum(SHA2_020, "130.sig"),
            "vector_pk_bin_sha256": hashlib.sha256(pk).hexdigest()}


def by_comparison(checks: list[audit.Check]) -> dict[int, bool]:
    result: dict[int, bool] = {}
    for check in checks:
        result[check.comparison] = result.get(check.comparison, True) and check.ok
    return result


class ManifestValues(unittest.TestCase):
    def test_the_manifest_block_is_the_specified_block(self):
        self.assertEqual(len(BLAKE2S_BLOCK), 182)
        self.assertEqual(hashlib.blake2b(BLAKE2S_BLOCK).hexdigest(), BLAKE2S_BLOCK_BLAKE2B)
        self.assertEqual(hashlib.sha256(BLAKE2S_BLOCK).hexdigest(), MANIFEST["scheme"]["parameter_block_sha256"])

    def test_the_sha2_control_block_is_the_reviewed_block(self):
        self.assertEqual(len(SHA2_BLOCK), 167)
        self.assertEqual(hashlib.sha512(SHA2_BLOCK).hexdigest(), SHA2_BLOCK_SHA512)

    def test_the_manifest_signature_vector_is_the_published_one(self):
        self.assertEqual(MANIFEST["scheme"]["vector_130_sig_sha256"], published_sum(BLAKE2S_040, "130.sig"))

    def test_the_v7_group_id_is_the_zip248_assignment(self):
        self.assertEqual(MANIFEST["v7"]["version_group_id"],
                         "0x" + hashlib.sha256(b"zip248").digest()[:4].hex().upper())

    def test_the_context_string_has_25_bytes(self):
        self.assertEqual(len(MANIFEST["derivation"]["context_string"].encode("ascii")), 25)


class NegativeControls(unittest.TestCase):
    def test_d5f8ade_named_0_2_0_is_rejected_by_a_sha2_0_2_0_manifest(self):
        result = by_comparison(audit.check_bonsai_revision(READER, D5F8ADE, sha2_020_manifest("zpq-blake2-160")))
        self.assertEqual(result, {1: True, 2: False, 3: False})

    def test_paired_control_the_sha2_0_2_0_source_matches_its_manifest(self):
        result = by_comparison(audit.check_bonsai_revision(READER, SHA2_020, sha2_020_manifest("zpq-sha2-160")))
        self.assertEqual(result, {1: True, 2: True, 3: True})

    def test_0586ab1_is_rejected_by_a_0_4_0_manifest_named_0_3_0(self):
        scheme = dict(MANIFEST["scheme"], version="0.3.0")
        result = by_comparison(audit.check_bonsai_revision(READER, X0586AB1, scheme))
        self.assertEqual(result, {1: True, 2: False, 3: False})

    def test_0586ab1_and_0_4_0_share_the_four_v1_labels(self):
        source = READER.text(audit.BONSAI_REPO, X0586AB1, "src/params.rs")
        labels = audit.block_labels(audit.rust_byte_string(source, "PUBLISHED_PARAMETER_BLOCK"))
        self.assertEqual(labels, audit.block_labels(BLAKE2S_BLOCK)[:4])

    def test_paired_control_the_0_4_0_source_matches_the_manifest(self):
        result = by_comparison(audit.check_bonsai_revision(READER, BLAKE2S_040, MANIFEST["scheme"]))
        self.assertEqual(result, {1: True, 2: True, 3: True})

    def test_an_unmapped_version_fails_comparison_3(self):
        origin, sig, pk = audit.mapped_vectors(READER, MANIFEST, "zpq-blake2-160", "0.4.1")
        checks = audit.check_scheme_content("r", "0" * 40, "x", None, (origin, sig, pk), MANIFEST["scheme"])
        self.assertEqual(by_comparison(checks), {2: False, 3: False})


class Parsers(unittest.TestCase):
    def test_constants(self):
        self.assertEqual(audit.constant_value("pub const V7_VERSION_GROUP_ID: u32 = 0xFFFF_FFF7;",
                                              "V7_VERSION_GROUP_ID"), 0xFFFFFFF7)
        go = "const (\n\tcommitmentLen  = 32\n\tpqReceiverLen  = 1 + commitmentLen\n)"
        self.assertEqual(audit.constant_value(go, "pqReceiverLen"), 33)

    def test_byte_string(self):
        source = 'const B: &[u8; 6] = b"\\\n    \\x00\\x01\\\n    ab\\\\\\"";'
        self.assertEqual(audit.rust_byte_string(source, "B"), b"\x00\x01ab\\\"")


if __name__ == "__main__":
    unittest.main()
