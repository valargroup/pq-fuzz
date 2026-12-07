#!/usr/bin/env bash
# release-testing-6: two clean builds of the Ledger app in the pinned builder image give the same
# app hash, and that hash equals the manifest's ([ledger] in pins.toml) when the manifest has one.
#
# Usage: reproducible_ledger.sh BONSAI_CLONE REVISION [nanosplus|flex]
#
# Each build starts from `git archive REVISION` in a new directory, so no ledger/target/ carries
# over (docs/ledger.md: the SDK can reuse an app name from an earlier build). ledger/build.sh
# pins the builder image by digest. The builds need Docker and network access to ghcr.io, GitHub
# and crates.io.
set -euo pipefail
repo=$(realpath "${1:?valargroup/bonsai clone}")
rev=$(git -C "$repo" rev-parse --verify "${2:?revision}^{commit}")
device=${3:-nanosplus}
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d "${TMPDIR:-$HOME/.tmp}/ledger-repro.XXXXXX")
trap 'rm -rf -- "$work"' EXIT

for build in first second; do
    mkdir "$work/$build"
    git -C "$repo" archive "$rev" | tar -x -C "$work/$build"
    "$work/$build/ledger/build.sh" "$device" >"$work/$build.log" 2>&1 || {
        tail -40 "$work/$build.log"
        exit 2
    }
done

out=ledger/target/$device/release
app_first=$(cat "$work/first/$out/zpq-fixture.sha256")
app_second=$(cat "$work/second/$out/zpq-fixture.sha256")
elf_first=$(sha256sum <"$work/first/$out/zpq-fixture" | cut -d' ' -f1)
elf_second=$(sha256sum <"$work/second/$out/zpq-fixture" | cut -d' ' -f1)
echo "revision $rev, device $device"
echo "app hash: $app_first / $app_second"
echo "ELF SHA-256: $elf_first / $elf_second"
status=0
if [[ $app_first != "$app_second" || $elf_first != "$elf_second" ]]; then
    echo "FAIL: the two builds differ"
    status=1
fi
expected=$(python3 -c 'import sys, tomllib; print(tomllib.load(open(sys.argv[1], "rb")).get("ledger", {}).get(sys.argv[2] + "_app_hash", ""))' \
    "$here/pins.toml" "$device")
if [[ -z $expected ]]; then
    echo "the manifest has no $device app hash: reproducibility only"
elif [[ $app_first != "$expected" ]]; then
    echo "FAIL: app hash differs from the manifest's $expected"
    status=1
fi
exit $status
