#!/bin/sh
# Checks that the generated code in api/ agrees with contracts/linkchain.csil:
# it runs tools/gen.sh in a temporary copy of the contract and the tools, and
# compares the generated files of the copy with the tree. A generated file
# that was changed by hand, or a contract change with no tools/gen.sh after
# it, fails here.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
# The csilgen version that wrote api/. Another version writes other code, so
# it cannot make this check.
want=0.3.0
csilgen=""
for c in "${CSILGEN:-}" "$(command -v csilgen || true)"; do
	if [ -n "$c" ] && [ -x "$c" ] && [ "$("$c" --version 2>/dev/null | head -1)" = "csilgen $want" ]; then
		csilgen=$c
		break
	fi
done
if [ -z "$csilgen" ]; then
	echo "generated code: not checked (no csilgen $want on PATH or in CSILGEN)"
	exit 0
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/tools"
cp -R "$root/contracts" "$tmp/contracts"
cp "$root/tools/gen.sh" "$tmp/tools/"
cp -R "$root/tools/dispatchgen" "$tmp/tools/dispatchgen"
# csilgen reads its generators from ~/.csilgen/generators, and a host can
# have the generators of another version there. The csilgen of the runner
# tools links its own generators into an empty home.
if [ -d "$(dirname "$csilgen")/../generators" ]; then
	GOPATH=$(go env GOPATH) GOCACHE=$(go env GOCACHE) GOMODCACHE=$(go env GOMODCACHE)
	export GOPATH GOCACHE GOMODCACHE
	mkdir -p "$tmp/home"
	HOME="$tmp/home" CSILGEN=$csilgen sh "$tmp/tools/gen.sh" >/dev/null
else
	CSILGEN=$csilgen sh "$tmp/tools/gen.sh" >/dev/null
fi

bad=0
for f in "$tmp"/api/*.gen.go; do
	name=$(basename "$f")
	if ! cmp -s "$f" "$root/api/$name"; then
		echo "generated code differs from the contract: api/$name"
		bad=1
	fi
done
for f in "$root"/api/*.gen.go; do
	[ -e "$f" ] || continue
	name=$(basename "$f")
	if [ ! -e "$tmp/api/$name" ]; then
		echo "generated file with no contract: api/$name"
		bad=1
	fi
done
if [ "$bad" != 0 ]; then
	echo "Do not edit generated files. Change contracts/linkchain.csil and run tools/gen.sh (csilgen $want)."
	exit 1
fi
echo "generated code agrees with the contract"
