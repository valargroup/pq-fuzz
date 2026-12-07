#!/usr/bin/env python3
"""Exercise archived Bonsai signer and verifier revisions on honest public data.

release-testing-4: a verifier accepts all 13 honest fixtures of its own class and none of
another class's, and a restore from the same seeds gives equal keys (4) and signatures (8)
only within one restore class.

release-testing-5 (--earlier-fixtures): every verifier rejects the numbered fixtures of the
earlier formats 40aad2b, 696d3f2 and 81eae72, and each of those accepts only its own.

The class of a revision is its parameter block (PUBLISHED_PARAMETER_BLOCK in src/params.rs),
not its crate version. The script checks that the hand-written classes below induce the same
partition as the parameter-block digests. Classes A-C come from the earlier codex matrix.

Each revision builds in its own checkout and target directory under $TMPDIR. Pass --cargo to
choose the cargo command, for example "cargo +1.97.0". Mismatches are collected; the script
exits 1 when any observed value differs from the expected one.
"""
import argparse
import hashlib
import json
import os
import shlex
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import audit  # noqa: E402

# (revision, verifier class, restore class).
REVISIONS = [
    ("1e06d5a00f6c54c69a2e3e2e53e0ded1909a7973", "A", "A1"),
    ("d7ef0fbfbdea84d053ffc04d8d16efd69da98042", "A", "A2"),
    ("b8e24e25e22a3353007d755ca36e3f3e7f217eb6", "B", "B"),
    ("1523dafd5c3cd167a2dd14e83a61bddb385b1f30", "B", "B"),
    ("7f7baa1bd78594051bc0c7d7155c80d41f05cc05", "B", "B"),
    ("995e708f43a783520e0f7beb462ad314f01eabf3", "C", "C"),
    ("f5b15c5b446bb03704fb98623d856ebf9e69dd71", "C", "C"),
    ("289d172e3041371f714cc1093eb1f9ab877ffcb4", "C", "C"),
    # D: BLAKE2b parents, four-label block. d5f8ade calls itself 0.2.0; the others are 0.3.0.
    ("d5f8adeae1e3f151e9dc4957e2eddc5bf1b53b4d", "D", "D"),
    ("0586ab1e776a26ae64183954785c61117c2a7c9e", "D", "D"),
    ("a0d7ec57a30cb14848a924ff50327aeedf23703f", "D", "D"),
    ("3b823a81493dc99e51cc7584c8a7c01a4938b224", "D", "D"),
    # E: BLAKE2s parents, five-label block. 54bf462 (#49) takes one 40-byte secret; the
    # restore class assumes from_seed(first || second) equals from_seeds(first, second).
    ("55798ebb147b4293c4d7708e15b458645a407941", "E", "E"),
    ("6e6450db7b3cc849c1a98a344de711c021e69924", "E", "E"),
    ("54bf46204dba57f6b770d19ab0916c6980230eb1", "E", "E"),
]

EARLY = [
    "40aad2b7278475eee09a0affd93f47bf17dbae7e",
    "696d3f2460ed9cdc044174fa7fa90e5c4a5c2b15",
    "81eae72e4e5d87b24aa9a31623c21b15b8c20d9e",
]

FROM_SEEDS = """\
use {crate} as zpq;
fn key(mode: zpq::KeyMode, first: [u8; 20], second: [u8; 20], pk_seed: [u8; 20]) -> zpq::SigningKey {{
    zpq::SigningKey::from_seeds(mode, first, second, pk_seed)
}}
"""
FROM_SEED = """\
use {crate} as zpq;
fn key(mode: zpq::KeyMode, first: [u8; 20], second: [u8; 20], pk_seed: [u8; 20]) -> zpq::SigningKey {{
    let mut secret = [0u8; 40];
    secret[..20].copy_from_slice(&first);
    secret[20..].copy_from_slice(&second);
    zpq::SigningKey::from_seed(mode, secret, pk_seed)
}}
"""

MISMATCHES = []


def expect(observed, expected, what):
    if observed != expected:
        MISMATCHES.append((what, observed, expected))
        print(f"MISMATCH {what}: observed {observed}, expected {expected}", file=sys.stderr, flush=True)


def git(repo, *args):
    return subprocess.check_output(["git", "-C", repo, *args], text=True)


def checkout(repo, scratch, rev):
    root = scratch / rev[:7]
    if not root.exists():
        # Each revision gets its own checkout and binary. The input repository stays untouched.
        subprocess.run(["git", "clone", "--quiet", "--no-checkout", "--local", repo, root], check=True)
        subprocess.run(["git", "-C", root, "checkout", "--quiet", "--detach", rev], check=True)
    assert git(root, "rev-parse", "HEAD").strip() == rev
    return root


def cargo(args, root, *cargo_args):
    env = {**os.environ, "CARGO_TARGET_DIR": str(root / "target")}
    subprocess.run([*shlex.split(args.cargo), *cargo_args], cwd=root, env=env, check=True)


def check_classes(repo, revisions):
    """Checks that the hand-written verifier classes match the parameter-block digests."""
    digest = {}
    for rev, cls, _ in revisions:
        source = git(repo, "show", f"{rev}:src/params.rs")
        try:
            digest[rev] = hashlib.sha256(audit.rust_byte_string(source, "PUBLISHED_PARAMETER_BLOCK")).hexdigest()
        except ValueError:
            continue  # 1e06d5a predates the published block.
    for a, ca, _ in revisions:
        for b, cb, _ in revisions:
            if a in digest and b in digest:
                expect(digest[a] == digest[b], ca == cb, f"class of {a[:7]} and {b[:7]} by parameter block")


def check_earlier(args, repo, scratch, revisions):
    print("producer,verifier,fixture_bytes,accepts_of_10")
    targets = EARLY + [r for r, _, _ in revisions]
    for rev in targets:
        cargo(args, checkout(repo, scratch, rev), "build", "--release", "--locked", "--bin", "verify")
    for source in EARLY:
        vectors = scratch / source[:7] / "vectors"
        for target in targets:
            binary = scratch / target[:7] / "target/release/verify"
            accepted = 0
            for number in range(130, 140):
                result = subprocess.run([binary, vectors / "pk.bin", vectors / f"{number}.msg",
                                         vectors / f"{number}.sig"], capture_output=True)
                expect(result.returncode, 0 if source == target else 1, f"{target[:7]} on {source[:7]} #{number}")
                accepted += result.returncode == 0
            print(source[:7], target[:7], (vectors / "130.sig").stat().st_size, accepted, sep=",", flush=True)


def build(args, repo, scratch, rev):
    root = checkout(repo, scratch, rev)
    crate = tomllib.loads((root / "Cargo.toml").read_text())["package"]["name"].replace("-", "_")
    one_secret = any("pub fn from_seed(" in p.read_text() for p in (root / "src").rglob("*.rs"))
    dest = root / "examples/release_probe.rs"
    dest.parent.mkdir(exist_ok=True)
    header = (FROM_SEED if one_secret else FROM_SEEDS).format(crate=crate)
    dest.write_text(header + Path(__file__).with_name("release_probe.rs").read_text())
    cargo(args, root, "build", "--release", "--locked", "--example", "release_probe")
    binary = root / "target/release/examples/release_probe"
    data = root / "compatibility-data"
    data.mkdir(exist_ok=True)
    subprocess.run([binary, data], check=True)
    bundled = []
    for c in json.loads((root / "vectors/kat.json").read_text())["cases"]:
        if c.get("mode") in ("regular", "custody") and c["valid"]:
            trio = []
            for field in ("public_key", "message", "signature"):
                path = data / f"{c['name']}.{field}"
                path.write_bytes(bytes.fromhex(c[field]))
                trio.append(path)
            bundled.append(trio)
    expect(len(bundled), 5, f"{rev[:7]} honest bundled cases")
    return binary, data, bundled


def check_matrix(args, repo, scratch, revisions):
    builds = [build(args, repo, scratch, rev) for rev, _, _ in revisions]
    print("producer,verifier,original_accepts_of_8,bundled_accepts_of_5,wrong_key_accepts_of_8,"
          "wrong_message_accepts_of_8,restored_keys_equal_of_4,signatures_equal_of_8")
    for (source, sc, sk), (_, producer, bundled) in zip(revisions, builds):
        for (target, tc, tk), (binary, receiver, _) in zip(revisions, builds):
            positive = [(producer / f"k{k}.pk", producer / f"m{m}.msg", producer / f"k{k}m{m}.sig")
                        for k in range(4) for m in range(2)]
            cases = positive + bundled
            # The corresponding key of the other family, then the other honest message.
            cases += [(producer / f"k{k ^ 2}.pk", positive[2 * k + m][1], positive[2 * k + m][2])
                      for k in range(4) for m in range(2)]
            cases += [(positive[2 * k + m][0], producer / f"m{1 - m}.msg", positive[2 * k + m][2])
                      for k in range(4) for m in range(2)]
            inputs = "".join("\t".join(map(str, paths)) + "\n" for paths in cases)
            result = subprocess.run([binary], input=inputs, text=True, capture_output=True, check=True)
            values = list(map(int, result.stdout.splitlines()))
            expect(values, [int(sc == tc)] * 13 + [0] * 16, f"{target[:7]} verifying {source[:7]}")
            keys_equal = sum((producer / f"k{k}.pk").read_bytes() == (receiver / f"k{k}.pk").read_bytes()
                             for k in range(4))
            sigs_equal = sum(sig.read_bytes() == (receiver / sig.name).read_bytes() for _, _, sig in positive)
            expect((keys_equal, sigs_equal), (4, 8) if sk == tk else (0, 0), f"restore {source[:7]} at {target[:7]}")
            print(source[:7], target[:7], sum(values[:8]), sum(values[8:13]), sum(values[13:21]),
                  sum(values[21:]), keys_equal, sigs_equal, sep=",", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("repository", type=Path, help="full local valargroup/bonsai clone")
    parser.add_argument("--earlier-fixtures", action="store_true", help="run release-testing-5")
    parser.add_argument("--classes", default="A,B,C,D,E", help="comma-separated verifier classes to include")
    parser.add_argument("--cargo", default="cargo", help="cargo command, split like a shell word list")
    parser.add_argument("--keep", type=Path, help="build in this directory and keep it, instead of a temporary one")
    args = parser.parse_args()
    classes = set(args.classes.split(","))
    revisions = [r for r in REVISIONS if r[1] in classes]
    repo = args.repository.resolve()
    check_classes(repo, REVISIONS)
    with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as tmp:
        scratch = args.keep.resolve() if args.keep else Path(tmp)
        scratch.mkdir(parents=True, exist_ok=True)
        if args.earlier_fixtures:
            check_earlier(args, repo, scratch, revisions)
        else:
            check_matrix(args, repo, scratch, revisions)
    print(f"{len(MISMATCHES)} mismatches", flush=True)
    return 1 if MISMATCHES else 0


if __name__ == "__main__":
    sys.exit(main())
