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
   `internal/store`, `internal/server`, `cmd/linkchain`, and the module
   `tokensource`). They use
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
3. It runs `go vet ./...` and `go test -count=1 ./...` in the root module,
   in the client modules `verify/` and `tokensource/`, and in each module
   in `tools/`.

The script stops at the first failure. When all checks pass, it writes
`ALL CHECKS PASSED` and exits with status 0.

## Client modules

Two Go modules in this repository are for the programs that use linkchain
(design section 7.4). Each has its own `go.mod`:

- `github.com/catalystcommunity/linkchain/verify` verifies the tokens of
  one audience with the keys of `GET /jwks/<audience>.json`. It does not
  depend on the server.
- `github.com/catalystcommunity/linkchain/tokensource` holds a credential
  file, renews it, and gives audience tokens. It uses the generated client
  in `api/`.

## Keys

`linkchain keygen --alg ML-DSA-44 --out FILE` writes an ML-DSA-44 key, which
signs for all ML-DSA audiences. An EdDSA key signs for exactly one
audience: `linkchain keygen --alg EdDSA --aud AUDIENCE --out FILE` writes
the audience in the member `linkchain_aud` of the key file. linkchain does
not start with an EdDSA key file that has no `linkchain_aud`. All EdDSA keys
of an audience verify its tokens and are in its JWKS; the key that
`LINKCHAIN_SIGNING_KIDS` names for the audience signs.

## Contract

The API contract is `contracts/linkchain.csil`. After a change of the
contract, run `tools/gen.sh` (it needs csilgen 0.3.0) and commit the
generated files in `api/`. Do not edit them by hand.
