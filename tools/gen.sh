#!/bin/sh
# Generates the Go code of contracts/linkchain.csil in api/: the types, the
# codec, the service interfaces, and the client (csilgen), and then the
# server dispatch tables (tools/dispatchgen). Go only for now.
# CSILGEN names the csilgen binary; the default is csilgen on PATH.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
csilgen=${CSILGEN:-csilgen}
csil="$root/contracts/linkchain.csil"
out="$root/api"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

"$csilgen" generate -q --no-schema -i "$csil" -t go -o "$tmp/go"
"$csilgen" generate -q --no-schema -i "$csil" -t go-client -o "$tmp/goc"
mkdir -p "$out"
rm -f "$out"/*.gen.go
cp "$tmp/go/"*.go "$tmp/goc/client.gen.go" "$out/"
# GOWORK=off: dispatchgen is its own module.
(cd "$root/tools/dispatchgen" && GOWORK=off go run . "$out")
gofmt -w "$out"/*.gen.go
echo "generated"
