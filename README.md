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

1. It finds Go files that `gofmt` would change.
2. It runs `go vet ./...` and `go test -count=1 ./...` in the root module
   and in each module in `tools/`.

The script stops at the first failure. When all checks pass, it writes
`ALL CHECKS PASSED` and exits with status 0.
