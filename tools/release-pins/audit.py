#!/usr/bin/env python3
"""Release pin auditor (release-testing-1).

Compares every repository of the PQ transparent release with one candidate manifest
(pins.toml). Comparisons, per repository and revision:

1. The Bonsai package (name, version, source) in each Cargo.lock. For valargroup/bonsai,
   the crate name and version in Cargo.toml.
2. The SHA-256 of PUBLISHED_PARAMETER_BLOCK in the resolved crate's src/params.rs, and in
   ledger/src/scheme.rs for the Ledger firmware.
3. The SHA-256 of vectors/130.sig and vectors/pk.bin at the Bonsai revision that the
   manifest maps to the resolved version.
4. The Common revision in each `source = "git+...common...#<sha>"` line.
5. The v7 version group ID: Common's V7_VERSION_GROUP_ID at every Common revision in use,
   and lightwalletd's ZIP248_VERSION_GROUP_ID.
6. The PQ key derivation context string and the PQ receiver length.

A version string alone does not identify a scheme, so comparisons 2 and 3 check content.
The auditor exits 1 when any comparison fails.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import io
import json
import re
import subprocess
import sys
import tarfile
import tomllib
import urllib.request
from dataclasses import asdict, dataclass
from pathlib import Path

BONSAI_REPO = "valargroup/bonsai"
BONSAI_CRATES = ("zpq-sha2-160", "zpq-blake2-160")
CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"
COMMON_GIT = re.compile(r"^git\+https://github\.com/zakura-core/common(?:\.git)?\?.*#([0-9a-f]{40})$")
BONSAI_GIT = re.compile(r"^git\+https://github\.com/valargroup/bonsai(?:\.git)?\?.*#([0-9a-f]{40})$")


# ----- reading files at a revision -------------------------------------------------------


class Reader:
    """Reads files at a revision from GitHub, or from a local clone for named repositories."""

    def __init__(self, local: dict[str, Path] | None = None):
        self.local = local or {}
        self.cache: dict[tuple[str, str, str], bytes | None] = {}

    def resolve(self, repo: str, ref: str) -> str:
        if repo in self.local:
            out = subprocess.run(["git", "-C", self.local[repo], "rev-parse", "--verify", f"{ref}^{{commit}}"],
                                 capture_output=True, text=True, check=True)
            return out.stdout.strip()
        out = subprocess.run(["gh", "api", f"repos/{repo}/commits/{ref}", "--jq", ".sha"],
                             capture_output=True, text=True, check=True)
        return out.stdout.strip()

    def read(self, repo: str, rev: str, path: str) -> bytes | None:
        key = (repo, rev, path)
        if key not in self.cache:
            if repo in self.local:
                out = subprocess.run(["git", "-C", self.local[repo], "show", f"{rev}:{path}"], capture_output=True)
            else:
                # Both the raw media type and the contents API's base64 field can carry a text
                # re-encoding of a binary file, so read the blob that the contents API names.
                out = subprocess.run(["gh", "api", f"repos/{repo}/contents/{path}?ref={rev}", "--jq", ".sha"],
                                     capture_output=True, text=True)
                if out.returncode == 0:
                    blob = subprocess.run(["gh", "api", f"repos/{repo}/git/blobs/{out.stdout.strip()}"],
                                          capture_output=True, check=True)
                    entry = json.loads(blob.stdout)
                    assert entry["encoding"] == "base64", entry["encoding"]
                    data = base64.b64decode(entry["content"])
                    assert hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest() == entry["sha"], path
                    out.stdout = data
            self.cache[key] = out.stdout if out.returncode == 0 else None
        return self.cache[key]

    def text(self, repo: str, rev: str, path: str) -> str | None:
        data = self.read(repo, rev, path)
        return None if data is None else data.decode()


def crate_file(name: str, version: str, checksum: str | None, path: str) -> bytes:
    """Returns one file of a crates.io package, after checking the package against the lock's checksum."""
    url = f"https://static.crates.io/crates/{name}/{name}-{version}.crate"
    request = urllib.request.Request(url, headers={"User-Agent": "release-pins-audit"})
    data = _CRATES.get(url)
    if data is None:
        with urllib.request.urlopen(request, timeout=60) as response:
            data = response.read()
        _CRATES[url] = data
    if checksum is not None and hashlib.sha256(data).hexdigest() != checksum:
        raise ValueError(f"{name} {version}: the package does not match the Cargo.lock checksum")
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        member = archive.extractfile(f"{name}-{version}/{path}")
        if member is None:
            raise FileNotFoundError(path)
        return member.read()


_CRATES: dict[str, bytes] = {}


# ----- source parsers --------------------------------------------------------------------


def rust_byte_string(source: str, name: str) -> bytes:
    """Decodes the byte-string literal assigned to the constant `name`."""
    match = re.search(rf"const {name}\s*:[^=]*=\s*b\"((?:[^\"\\]|\\.)*)\"\s*;", source, re.S)
    if match is None:
        raise ValueError(f"no byte-string constant {name}")
    body, out, i = match.group(1), bytearray(), 0
    simple = {"n": 10, "r": 13, "t": 9, "0": 0, "\\": 92, "'": 39, '"': 34}
    while i < len(body):
        c = body[i]
        if c != "\\":
            out += c.encode()
            i += 1
            continue
        nxt = body[i + 1]
        if nxt == "x":
            out.append(int(body[i + 2:i + 4], 16))
            i += 4
        elif nxt == "\n":
            i += 2
            while i < len(body) and body[i] in " \t\n\r":
                i += 1
        elif nxt in simple:
            out.append(simple[nxt])
            i += 2
        else:
            raise ValueError(f"unsupported escape \\{nxt}")
    return bytes(out)


def block_labels(block: bytes) -> list[bytes]:
    """Returns the length-prefixed labels after the 16 integers of a parameter block."""
    labels, at = [], 64
    while at < len(block):
        n = int.from_bytes(block[at:at + 4], "big")
        labels.append(block[at + 4:at + 4 + n])
        at += 4 + n
    return labels


def constant_value(source: str, name: str) -> int:
    """Evaluates a Rust `const NAME: T = expr;` or Go `name = expr` sum of literals and constants."""
    match = (re.search(rf"\bconst {name}\s*:[^=]*=\s*([^;]+);", source)
             or re.search(rf"^\s*(?:const\s+)?{name}\s+(?:\w+\s+)?=\s*(.+)$", source, re.M))
    if match is None:
        raise ValueError(f"no constant {name}")
    total = 0
    for term in match.group(1).split("//")[0].split("+"):
        term = term.strip().replace("_", "") if term.strip().startswith("0x") else term.strip()
        total += int(term, 0) if term[0].isdigit() else constant_value(source, term)
    return total


# ----- checks ----------------------------------------------------------------------------


@dataclass
class Check:
    repository: str
    revision: str
    comparison: int
    item: str
    observed: str
    expected: str
    ok: bool


def sha256(data: bytes | None) -> str:
    return "missing" if data is None else hashlib.sha256(data).hexdigest()


def check_scheme_content(repo: str, rev: str, label: str, params_rs: str | None, vectors: tuple, scheme: dict,
                         firmware: bool = False) -> list[Check]:
    """Comparisons 2 and 3 for one resolved crate (or the firmware copy of the block)."""
    checks = []
    if params_rs is None:
        observed = "missing"
    else:
        try:
            observed = sha256(rust_byte_string(params_rs, "PUBLISHED_PARAMETER_BLOCK"))
        except ValueError as error:
            observed = f"unparsed ({error})"
    checks.append(Check(repo, rev, 2, f"{label} parameter block SHA-256", observed,
                        scheme["parameter_block_sha256"], observed == scheme["parameter_block_sha256"]))
    if not firmware:
        origin, sig, pk = vectors
        for name, data, key in (("130.sig", sig, "vector_130_sig_sha256"), ("pk.bin", pk, "vector_pk_bin_sha256")):
            observed = sha256(data)
            checks.append(Check(repo, rev, 3, f"{label} vectors/{name} SHA-256 ({origin})", observed,
                                scheme[key], observed == scheme[key]))
    return checks


def mapped_vectors(reader: Reader, manifest: dict, name: str, version: str) -> tuple:
    for release in manifest["releases"]:
        if (release["crate"], release["version"]) == (name, version):
            rev = release["bonsai_revision"]
            return (f"{BONSAI_REPO}@{rev[:9]}", reader.read(BONSAI_REPO, rev, "vectors/130.sig"),
                    reader.read(BONSAI_REPO, rev, "vectors/pk.bin"))
    return (f"{name} {version} is not mapped in the manifest", None, None)


def check_bonsai_revision(reader: Reader, rev: str, scheme: dict, repo: str = BONSAI_REPO) -> list[Check]:
    """Comparisons 1-3 for a Bonsai source revision: its own crate, block and vectors.

    The negative controls of release-testing-2 call this with hand-built scheme entries."""
    cargo = tomllib.loads(reader.text(repo, rev, "Cargo.toml") or "")
    package = cargo.get("package", {})
    observed = f"{package.get('name')} {package.get('version')}"
    expected = f"{scheme['crate']} {scheme['version']}"
    checks = [Check(repo, rev, 1, "crate in Cargo.toml", observed, expected, observed == expected)]
    vectors = (f"{repo}@{rev[:9]}", reader.read(repo, rev, "vectors/130.sig"), reader.read(repo, rev, "vectors/pk.bin"))
    checks += check_scheme_content(repo, rev, "crate", reader.text(repo, rev, "src/params.rs"), vectors, scheme)
    return checks


def lock_packages(lock_text: str | None) -> list[dict]:
    return [] if lock_text is None else tomllib.loads(lock_text).get("package", [])


def check_lock(reader: Reader, manifest: dict, repo: str, rev: str, lock_path: str,
               common_revisions: dict[str, set[str]]) -> list[Check]:
    """Comparisons 1-4 for one Cargo.lock."""
    scheme, checks = manifest["scheme"], []
    packages = lock_packages(reader.text(repo, rev, lock_path))
    where = lock_path
    if not packages:
        return [Check(repo, rev, 1, f"{where} Bonsai package", "no Cargo.lock", scheme["crate"], False)]
    bonsai = [p for p in packages if p["name"] in BONSAI_CRATES]
    expected = f"{scheme['crate']} {scheme['version']} ({scheme['source']})"
    if not bonsai:
        checks.append(Check(repo, rev, 1, f"{where} Bonsai package", "none", expected, False))
    for package in bonsai:
        source = package.get("source", "path")
        observed = f"{package['name']} {package['version']} ({source})"
        checks.append(Check(repo, rev, 1, f"{where} Bonsai package", observed, expected, observed == expected))
        label = f"{where} {package['name']} {package['version']}"
        if source == CRATES_IO:
            params_rs = crate_file(package["name"], package["version"], package.get("checksum"),
                                   "src/params.rs").decode()
        elif m := BONSAI_GIT.match(source):
            params_rs = reader.text(BONSAI_REPO, m.group(1), "src/params.rs")
        else:
            params_rs = None
        vectors = mapped_vectors(reader, manifest, package["name"], package["version"])
        checks += check_scheme_content(repo, rev, label, params_rs, vectors, scheme)
    commons = sorted({m.group(1) for p in packages if (m := COMMON_GIT.match(p.get("source", "")))})
    for sha in commons:
        common_revisions.setdefault(sha, set()).add(f"{repo}:{lock_path}")
        expected = manifest["common"]["revision"]
        checks.append(Check(repo, rev, 4, f"{where} Common git source", sha, expected, sha == expected))
    if not commons and repo != manifest["repositories"]["common"]["repository"]:
        checks.append(Check(repo, rev, 4, f"{where} Common git source", "none",
                            manifest["common"]["revision"], False))
    return checks


def check_derivation(reader: Reader, manifest: dict, repo: str, rev: str, path: str, pattern: str) -> Check:
    source = reader.text(repo, rev, path)
    match = None if source is None else re.search(pattern, source)
    observed = "missing" if match is None else match.group(1)
    expected = manifest["derivation"]["context_string"]
    return Check(repo, rev, 6, f"{path} derivation context string", observed, expected, observed == expected)


def audit(manifest: dict, reader: Reader, pinned: bool) -> tuple[list[Check], dict]:
    repos = manifest["repositories"]
    revs = {key: (entry["revision"] if pinned else reader.resolve(entry["repository"], entry["ref"]))
            for key, entry in repos.items()}
    name = {key: entry["repository"] for key, entry in repos.items()}
    scheme, checks, common_revisions = manifest["scheme"], [], {}

    # valargroup/bonsai: the crate and the Ledger firmware's copy of the parameter block.
    bonsai = revs["bonsai"]
    checks += check_bonsai_revision(reader, bonsai, scheme, name["bonsai"])
    checks += check_scheme_content(name["bonsai"], bonsai, "Ledger firmware ledger/src/scheme.rs",
                                   reader.text(name["bonsai"], bonsai, "ledger/src/scheme.rs"), (), scheme,
                                   firmware=True)

    # Comparisons 1-4 in every consumer lock file.
    for key in ("common", "wallet", "zakura", "keystone"):
        for lock_path in repos[key]["locks"]:
            checks += check_lock(reader, manifest, name[key], revs[key], lock_path, common_revisions)

    # Comparison 4 for Common itself: its revision is the one the release ships.
    common_head = revs["common"]
    common_revisions.setdefault(common_head, set()).add(f"{name['common']} (audited revision)")
    expected = manifest["common"]["revision"]
    checks.append(Check(name["common"], common_head, 4, "audited Common revision", common_head, expected,
                        common_head == expected))

    # Comparison 5 and the receiver length of comparison 6 at every Common revision in use.
    group_ids, receiver_lengths = {}, {}
    for sha in sorted(common_revisions):
        users = ", ".join(sorted(common_revisions[sha]))
        constants = reader.text(name["common"], sha, "crates/zcash_protocol/src/constants.rs") or ""
        unified = reader.text(name["common"], sha, "crates/zcash_address/src/kind/unified.rs") or ""
        try:
            group = constant_value(constants, "V7_VERSION_GROUP_ID")
            observed = f"0x{group:08X}"
        except ValueError:
            observed = "missing"
        group_ids.setdefault(observed, set()).add(f"{name['common']}@{sha[:9]}")
        expected = manifest["v7"]["version_group_id"]
        checks.append(Check(name["common"], sha, 5, f"V7_VERSION_GROUP_ID (used by {users})", observed,
                            expected, observed == expected))
        try:
            length = str(constant_value(unified, "PQ_RECEIVER_BYTES"))
        except ValueError:
            length = "missing"
        receiver_lengths.setdefault(length, set()).add(f"{name['common']}@{sha[:9]}")
        expected = str(manifest["derivation"]["receiver_bytes"])
        checks.append(Check(name["common"], sha, 6, f"PQ_RECEIVER_BYTES (used by {users})", length, expected,
                            length == expected))

    lwd, lwd_rev = name["lightwalletd"], revs["lightwalletd"]
    parser = reader.text(lwd, lwd_rev, "parser/transaction.go") or ""
    try:
        observed = f"0x{constant_value(parser, 'ZIP248_VERSION_GROUP_ID'):08X}"
    except ValueError:
        observed = "missing"
    group_ids.setdefault(observed, set()).add(f"{lwd}@{lwd_rev[:9]}")
    checks.append(Check(lwd, lwd_rev, 5, "ZIP248_VERSION_GROUP_ID", observed, manifest["v7"]["version_group_id"],
                        observed == manifest["v7"]["version_group_id"]))
    address = reader.text(lwd, lwd_rev, "pqaddress/pqaddress.go") or ""
    try:
        length = str(constant_value(address, "pqReceiverLen"))
    except ValueError:
        length = "missing"
    receiver_lengths.setdefault(length, set()).add(f"{lwd}@{lwd_rev[:9]}")
    expected = str(manifest["derivation"]["receiver_bytes"])
    checks.append(Check(lwd, lwd_rev, 6, "pqReceiverLen", length, expected, length == expected))

    # Comparison 6: the derivation context string.
    checks.append(check_derivation(reader, manifest, name["wallet"], revs["wallet"],
                                   "zakura/pq-keys/src/derivation.rs",
                                   r'PROVISIONAL_CONTEXT_STRING:\s*&\[u8\]\s*=\s*b"([^"]*)"'))
    checks.append(check_derivation(reader, manifest, name["keystone"], revs["keystone"],
                                   "rust/apps/zcash_bonsai/src/lib.rs", r'b"([^"]*PQ transparent keys[^"]*)"'))

    schemes = {}
    for c in checks:
        if c.comparison == 2:
            schemes.setdefault(c.observed, set()).add(f"{c.repository}@{c.revision[:9]}")
    summary = {
        "revisions": {name[k]: v for k, v in revs.items()},
        "parameter_blocks_in_use": {k: sorted(v) for k, v in schemes.items()},
        "common_revisions_in_use": {k: sorted(v) for k, v in common_revisions.items()},
        "v7_group_ids_in_use": {k: sorted(v) for k, v in group_ids.items()},
        "receiver_lengths_in_use": {k: sorted(v) for k, v in receiver_lengths.items()},
    }
    return checks, summary


def report(checks: list[Check], summary: dict, manifest: dict) -> str:
    lines = [f"manifest: {manifest['manifest']['candidate']} ({manifest['manifest']['status']})"]
    for repo, rev in summary["revisions"].items():
        lines.append(f"  {repo} @ {rev}")
    lines.append("")
    for c in checks:
        status = "pass" if c.ok else "FAIL"
        line = f"{status}  [{c.comparison}] {c.repository}@{c.revision[:9]}  {c.item}: {c.observed}"
        lines.append(line if c.ok else f"{line}  (expected {c.expected})")
    lines.append("")
    names = {manifest["scheme"]["parameter_block_sha256"]: "the manifest's block"}
    for title, key in (("parameter blocks", "parameter_blocks_in_use"), ("Common revisions", "common_revisions_in_use"),
                       ("v7 group IDs", "v7_group_ids_in_use"), ("receiver lengths", "receiver_lengths_in_use")):
        lines.append(f"{len(summary[key])} {title} in use:")
        for value, users in summary[key].items():
            lines.append(f"  {names.get(value, value)}: {', '.join(users)}")
    failed = sum(not c.ok for c in checks)
    lines.append("")
    lines.append(f"{failed} of {len(checks)} comparisons fail")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--manifest", type=Path, default=Path(__file__).with_name("pins.toml"))
    parser.add_argument("--pinned", action="store_true",
                        help="audit the manifest's recorded revisions instead of the current heads of each ref")
    parser.add_argument("--local", action="append", default=[], metavar="REPO=PATH",
                        help="read REPO from a local clone instead of GitHub (repeatable)")
    parser.add_argument("--json", type=Path, help="also write the checks and summary as JSON")
    args = parser.parse_args()
    manifest = tomllib.loads(args.manifest.read_text())
    reader = Reader({k: Path(v) for k, v in (item.split("=", 1) for item in args.local)})
    checks, summary = audit(manifest, reader, args.pinned)
    print(report(checks, summary, manifest))
    if args.json:
        args.json.write_text(json.dumps({"checks": [asdict(c) for c in checks], "summary": summary}, indent=2) + "\n")
    return 1 if any(not c.ok for c in checks) else 0


if __name__ == "__main__":
    sys.exit(main())
