#!/usr/bin/env bash
# The CI checks of linkchain in the Reactorcide runnerbase image:
#   bash /job/ci/.reactorcide/jobs/scripts/checks.sh
# This script comes from the CI checkout (/job/ci, the base branch). It
# runs tools/check.sh of the code under test (REACTORCIDE_CODE_DIR, default
# /job/src) with TEST_DB=1, so the database tests run, and a PostgreSQL
# that does not start fails the job.
#
# runnerbase has Go with GOTOOLCHAIN=auto (go.mod selects the Go version)
# and no PostgreSQL. The script installs PostgreSQL with apt-get (with sudo
# when it is not root) when no initdb is in POSTGRESQL_LIB_DIR/*/bin
# (default /usr/lib/postgresql), and puts the bin directory of the highest
# version on PATH. initdb refuses root, so as root the script runs the
# checks as the user runner (it adds the user when it is absent).
# GOPATH, GOMODCACHE and GOCACHE are in the HOME of the user of the checks.
set -euo pipefail

code_dir=${REACTORCIDE_CODE_DIR:-/job/src}
pg_lib=${POSTGRESQL_LIB_DIR:-/usr/lib/postgresql}
ci_user=runner
uid=$(id -u)

# pg_bin writes the bin directory of the highest PostgreSQL version with an
# initdb, or nothing.
pg_bin() {
  local found=() d
  for d in "$pg_lib"/*/bin; do
    if [[ -x $d/initdb && -x $d/pg_ctl ]]; then
      found+=("$d")
    fi
  done
  if ((${#found[@]} > 0)); then
    printf '%s\n' "${found[@]}" | sort -V | tail -n 1
  fi
}

# apt_get runs apt-get, with sudo when the caller is not root. The sudo
# rule of the user runner allows apt-get but no environment variables:
# "sudo DEBIAN_FRONTEND=... apt-get" fails with "sudo: sorry, you are not
# allowed to set the following environment variables". Thus only the root
# case sets DEBIAN_FRONTEND. In both cases stdin is /dev/null, so debconf
# cannot ask questions.
apt_get() {
  if [[ $uid == 0 ]]; then
    DEBIAN_FRONTEND=noninteractive apt-get "$@" </dev/null
  else
    sudo apt-get "$@" </dev/null
  fi
}

bin=$(pg_bin)
if [[ -z $bin ]]; then
  echo "== install PostgreSQL"
  apt_get -q update
  apt_get -q -y install --no-install-recommends postgresql
  bin=$(pg_bin)
fi
if [[ -z $bin ]]; then
  echo "FAIL: no initdb and pg_ctl in $pg_lib/*/bin after the install of postgresql" >&2
  exit 1
fi
echo "PostgreSQL: $bin"

# as_user runs a command as the user of the checks: the caller, or the user
# runner when the caller is root.
if [[ $uid == 0 ]]; then
  if ! getent passwd "$ci_user" >/dev/null; then
    useradd --create-home --shell /bin/bash "$ci_user"
  fi
  home=$(getent passwd "$ci_user" | cut -d: -f6)
  [[ -n $home ]] || { echo "FAIL: the user $ci_user has no home directory" >&2; exit 1; }
  mkdir -p "$home"
  chown "$ci_user:" "$home"
  # The user of the checks owns the checkout, so go and the tests can read
  # and write it as they do for a developer.
  chown -R "$ci_user:" "$code_dir"
  as_user=(runuser -u "$ci_user" --)
else
  : "${HOME:?HOME is not set}"
  home=$HOME
  as_user=()
fi

"${as_user[@]}" env \
  HOME="$home" \
  PATH="$bin:$PATH" \
  GOPATH="$home/go" \
  GOMODCACHE="$home/go/pkg/mod" \
  GOCACHE="$home/.cache/go-build" \
  GOTOOLCHAIN=auto \
  TEST_DB=1 \
  bash -c 'set -euo pipefail
cd "$1"
echo "go version: $(go version)"
exec sh tools/check.sh' checks "$code_dir"
