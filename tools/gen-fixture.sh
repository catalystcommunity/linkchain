#!/bin/sh
# Writes testdata/interop/tokens.json again with cmd/fixture: tokens that
# internal/token signs, with the public JWK set, for verifiers in other
# languages. The keys are new on each run, so the file changes only when
# someone runs this script. The test verify/interop_test.go checks the file.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
out=testdata/interop/tokens.json
mkdir -p "$(dirname "$out")"
# Write a temporary file first, so that a failed run keeps the old file.
tmp=$(mktemp "$out.XXXXXX")
trap 'rm -f "$tmp"' EXIT
go run ./cmd/fixture >"$tmp"
chmod 644 "$tmp"
mv "$tmp" "$out"
echo "wrote $out"
