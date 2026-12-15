#!/bin/sh
# Repository checks: the generated code (tools/gen-check.sh), gofmt, no
# go.mod that requires a module of this repository at the placeholder
# version v0.0.0-00010101000000-000000000000, go vet,
# and go test for the root module, the modules verify/ and tokensource/, and
# each module in tools/, with a
# throwaway PostgreSQL for the database tests when it can start one. Exits
# 0 only when all checks pass.
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"

# The database tests skip without LINKCHAIN_TEST_DATABASE_URL, so a change
# to database code could pass with its own tests not run. With TEST_DB=1,
# or with initdb and pg_ctl on PATH, the whole check runs again inside
# tools/test-db.sh, which starts a throwaway PostgreSQL and sets the
# variable. With TEST_DB=1, a database that does not start fails the
# check. Without TEST_DB=1, a sandbox can make PostgreSQL fail to start:
# a probe that only starts and stops the server decides, and a failed probe
# runs the tests without a database, as before.
if [ -n "${LINKCHAIN_TEST_DATABASE_URL:-}" ]; then
	echo "database tests: run (LINKCHAIN_TEST_DATABASE_URL is set)"
elif [ "${TEST_DB:-}" = 1 ]; then
	echo "database tests: run (TEST_DB=1, throwaway PostgreSQL)"
	exec bash tools/test-db.sh -- sh tools/check.sh
elif command -v initdb >/dev/null 2>&1 && command -v pg_ctl >/dev/null 2>&1; then
	if probe=$(bash tools/test-db.sh -- true 2>&1); then
		echo "database tests: run (throwaway PostgreSQL)"
		exec bash tools/test-db.sh -- sh tools/check.sh
	fi
	echo "database tests: skipped (PostgreSQL did not start: $(printf '%s\n' "$probe" | head -1))"
else
	echo "database tests: skipped (no PostgreSQL; set LINKCHAIN_TEST_DATABASE_URL, or put initdb and pg_ctl on PATH)"
fi

echo "== generated code"
sh tools/gen-check.sh

echo "== gofmt"
unformatted=$(gofmt -l .)
if [ -n "$unformatted" ]; then
	echo "FAIL: gofmt would change these files:"
	echo "$unformatted"
	exit 1
fi

# A module outside the repository ignores replace, so a requirement of a
# module of this repository at the placeholder version makes 'go get' of
# the requiring module fail: 'unknown revision 000000000000'.
echo "== module requirements"
placeholder=v0.0.0-00010101000000-000000000000
root_module=$(awk '$1 == "module" { print $2; exit }' go.mod)
bad_requires=$(awk -v root="$root_module" -v placeholder="$placeholder" '
	FNR == 1 { block = 0 }
	{ sub(/\/\/.*/, "") }
	$1 == "require" && $2 == "(" { block = 1; next }
	block && $1 == ")" { block = 0; next }
	{
		if (block) { path = $1; version = $2 }
		else if ($1 == "require") { path = $2; version = $3 }
		else next
		if ((path == root || index(path, root "/") == 1) && version == placeholder)
			print substr(FILENAME, 3) ": requires " path " " version
	}' $(find . -name go.mod | sort))
if [ -n "$bad_requires" ]; then
	echo "FAIL: a go.mod requires a module of this repository at the placeholder version:"
	echo "$bad_requires"
	echo "A module outside this repository ignores replace and cannot get $placeholder."
	echo "Require a published pseudo-version (go get MODULE@COMMIT, or GOPROXY=off go mod tidy"
	echo "with it in the module cache) and keep the replace line for builds inside the repository."
	exit 1
fi

# The root module first, then the client modules verify/ and tokensource/
# (docs/design.md section 7.4), then each module in tools/.
mods=.
for m in verify tokensource; do
	if [ -f "$m/go.mod" ]; then
		mods="$mods $m"
	fi
done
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
