# linkchain

linkchain changes a verified LinkKeys identity into short-lived tokens for
named systems (audiences). It keeps the roles of each identity and the
scopes that each role gives in each audience.

The design is in [docs/design.md](docs/design.md).

## Checks

You must have Go 1.27 or later.

Run this command from the root of the repository:

```sh
tools/check.sh
```

The script does these checks:

0. It chooses the database of the database tests (packages
   `internal/store`, `internal/server`, and `cmd/linkchain`). They use
   `LINKCHAIN_TEST_DATABASE_URL` and skip
   without it. When the variable is not set and `TEST_DB=1` is set, or
   `initdb` and `pg_ctl` (PostgreSQL 18) are on `PATH`, the script runs
   all checks inside `tools/test-db.sh`. That script starts a throwaway
   PostgreSQL on 127.0.0.1 and sets the variable. With `TEST_DB=1`, a
   PostgreSQL that does not start fails the check; otherwise the tests run
   without a database.
1. It runs `tools/gen-check.sh`: the generated code in `api/` must agree
   with `contracts/linkchain.csil`. Without csilgen 0.3.0 on `PATH` (or in
   `CSILGEN`), this check says "not checked" and continues.
2. It finds Go files that `gofmt` would change.
3. It runs `go vet ./...` and `go test -count=1 ./...` in the root module
   and in each module in `tools/`.

The script stops at the first failure. When all checks pass, it writes
`ALL CHECKS PASSED` and exits with status 0.

## Contract

The API contract is `contracts/linkchain.csil`. After a change of the
contract, run `tools/gen.sh` (it needs csilgen 0.3.0) and commit the
generated files in `api/`. Do not edit them by hand.
