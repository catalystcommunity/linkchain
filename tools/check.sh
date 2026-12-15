#!/bin/sh
# Repository checks: the generated code (tools/gen-check.sh), gofmt, go vet,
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
