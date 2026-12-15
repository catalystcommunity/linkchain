#!/bin/sh
# Repository checks: the generated code (tools/gen-check.sh), gofmt, go vet,
# and go test for the root module and for each module in tools/. Exits 0
# only when all checks pass.
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"

echo "== generated code"
sh tools/gen-check.sh

echo "== gofmt"
unformatted=$(gofmt -l .)
if [ -n "$unformatted" ]; then
	echo "FAIL: gofmt would change these files:"
	echo "$unformatted"
	exit 1
fi

# The root module first, then each module in tools/.
mods=.
for f in $(find tools -name go.mod | sort); do
	mods="$mods $(dirname "$f")"
done

for mod in $mods; do
	echo "== go vet + go test: $mod"
	(
		cd "$mod"
		GOWORK=off go vet ./...
		GOWORK=off go test -count=1 ./...
	)
done

echo "ALL CHECKS PASSED"
