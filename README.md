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
3. It fails when a `go.mod` of the repository requires a module of this
   repository at the placeholder version
   `v0.0.0-00010101000000-000000000000` (see "Client modules").
4. It runs `go vet ./...` and `go test -count=1 ./...` in the root module,
   in the client modules `verify/` and `tokensource/`, and in each module
   in `tools/`.

The script stops at the first failure. When all checks pass, it writes
`ALL CHECKS PASSED` and exits with status 0.

## CI

Reactorcide runs the job `linkchain-checks`
(`.reactorcide/jobs/checks.yaml`) for each push to `main` and for each
pull request to `main`. Reactorcide starts each job through `runnerlib`, so
the job uses the image
`containers.catalystsquad.com/public/reactorcide/runnerbase:latest`.

The job runs `.reactorcide/jobs/scripts/checks.sh`. The script does these
steps:

1. It installs PostgreSQL with `apt-get` when PostgreSQL is not installed.
   It puts the `bin` directory of PostgreSQL on `PATH`.
2. When the job runs as root, the script runs the checks as the user
   `runner`, because `initdb` does not run as root.
3. It writes the Go version. Go uses `GOTOOLCHAIN=auto`, so the job gets
   the Go version of `go.mod`.
4. It runs `tools/check.sh` of the code under test (`/job/src`) with
   `TEST_DB=1`. Thus the database tests run. If PostgreSQL does not start,
   the job fails.

The job file and `checks.sh` come from the CI definition of the base
branch (`/job/ci`). Magi pull requests also get the CI definition of
`main`. Thus a change to the job has an effect only after the change is
on `main`.

## Client modules

Two Go modules in this repository are for the programs that use linkchain
(design section 7.4). Each has its own `go.mod`:

- `github.com/catalystcommunity/linkchain/verify` verifies the tokens of
  one audience with the keys of `GET /jwks/<audience>.json`. It does not
  depend on the server.
- `github.com/catalystcommunity/linkchain/tokensource` holds a credential
  file, renews it, and gives audience tokens. It uses the generated client
  in `api/`.

A module outside this repository ignores `replace`. So a sub-module of
linkchain (for example `tokensource`) requires published pseudo-versions
of the other modules of this repository, such as
`github.com/catalystcommunity/linkchain v0.0.0-20261215225709-0e428d1df678`,
and never the placeholder `v0.0.0-00010101000000-000000000000`: with it,
`go get github.com/catalystcommunity/linkchain/tokensource` fails with
`unknown revision 000000000000`. The `replace` lines stay, so builds
inside the repository use the local paths. After a change to the root
module (for example to `api/`) that a sub-module needs, raise the
requirement of the sub-module to the pseudo-version of that change in a
later commit, when the change is published. `tools/check.sh` fails on a
placeholder requirement.

## Interop fixture

`testdata/interop/tokens.json` has tokens that linkchain's token package
(`internal/token`) signs, for the test suites of verifiers in other
languages. It has the `issuer` (`https://linkchain.example.local`), a
`jwks` with the public keys (one ML-DSA-44 key and one EdDSA key bound to
the audience `release`), and these `tokens`:

| Token | What it is | A verifier must |
| --- | --- | --- |
| `valid` | aud `magi`, ML-DSA-44, scope `release:read release:operate` | accept it for `magi` |
| `no_scope` | aud `magi`, ML-DSA-44, no scope | accept it for `magi`, with no scopes |
| `eddsa_release` | aud `release`, EdDSA, scope `release:read` | accept it for `release` |
| `expired` | aud `magi`, exp 1797303600 (iat + 1 h) | refuse it: expired |
| `wrong_audience` | aud `other` | refuse it for `magi`: wrong audience |
| `wrong_issuer` | iss `https://evil.example.local` | refuse it: wrong issuer |
| `other_key` | aud `magi`, signed with an ML-DSA-44 key that is not in `jwks` | refuse it: unknown kid |
| `eddsa_wrong_audience` | aud `magi`, signed with the `release` EdDSA key | refuse it for `release`: wrong audience |

The tokens other than `expired` have iat 1797300000 and exp 4102444800
(2100-01-01). To use the file in another language, serve `jwks` as the
JWK set of the audience (or load it as the key set), make a verifier for
`issuer` and the audience `magi` (ML-DSA-44) or `release` (EdDSA), set its
clock to 1797400000, and check that it accepts and refuses each token as
the table says. `verify/interop_test.go` does this with the Go module
`verify`.

`tools/gen-fixture.sh` writes the file again with `cmd/fixture`. The keys
are new on each run, so the file changes only when someone runs the script.

## Keys

`linkchain keygen --alg ML-DSA-44 --out FILE` writes an ML-DSA-44 key, which
signs for all ML-DSA audiences. An EdDSA key signs for exactly one
audience: `linkchain keygen --alg EdDSA --aud AUDIENCE --out FILE` writes
the audience in the member `linkchain_aud` of the key file. linkchain does
not start with an EdDSA key file that has no `linkchain_aud`. All EdDSA keys
of an audience verify its tokens and are in its JWKS; the key that
`LINKCHAIN_SIGNING_KIDS` names for the audience signs.

## Run linkchain locally

You need Go 1.27, a PostgreSQL, and the LinkKeys runtime file of an RP
account (design section 17, D1). Keep the secret files outside the
repository; this example uses `~/linkchain-dev`.

The runtime file (design section 13, "The LinkKeys runtime file") is
JSON:

```json
{"rp_domain": "example.local", "tcp_address": "rp.example.local:4987",
 "fingerprints": ["<fp= value>"], "api_key": "<secret>"}
```

`fingerprints` are the `fp=` values of the DNS record
`_linkkeys.<rp_domain>`, not a pin of the TLS key of the RP server: the
RP server proves `rp_domain` with an ML-DSA signature by one of these
keys. linkchain needs a LinkKeys release with post-quantum keys (LinkKeys
PR 95); an older RP server cannot talk to it.

1. Build the binary and make a signing key. `keygen` prints the kid of
   the key.

   ```sh
   go build -o linkchain ./cmd/linkchain
   mkdir -p ~/linkchain-dev/keys
   ./linkchain keygen --alg ML-DSA-44 --out ~/linkchain-dev/keys/mldsa.json
   ```

2. Start a database. For example, PostgreSQL 18 in a container, with
   the password in a passfile (mode 600):

   ```sh
   docker run -d --name linkchain-db -p 127.0.0.1:5432:5432 \
     -e POSTGRES_USER=linkchain -e POSTGRES_PASSWORD=dev-only -e POSTGRES_DB=linkchain postgres:18
   echo '127.0.0.1:5432:linkchain:linkchain:dev-only' > ~/linkchain-dev/pgpass
   chmod 600 ~/linkchain-dev/pgpass
   ```

3. Set the variables (design section 13) and start the server. Secrets
   come from files: `LINKCHAIN_DATABASE_URL` cannot have a password, so it
   names the passfile. `LINKCHAIN_PUBLIC_URL` must be an https origin on
   the RP domain of the runtime file, or a subdomain of it.

   ```sh
   export LINKCHAIN_PUBLIC_URL=https://linkchain.example.local
   export LINKCHAIN_DATABASE_URL="postgres://linkchain@127.0.0.1:5432/linkchain?sslmode=disable&passfile=$HOME/linkchain-dev/pgpass"
   export LINKCHAIN_KEYS_DIR=~/linkchain-dev/keys
   export LINKCHAIN_SIGNING_KIDS=ML-DSA-44=<the kid that keygen printed>
   export LINKCHAIN_LINKKEYS_RUNTIME=~/linkchain-dev/runtime.json
   ./linkchain
   ```

   The server listens on `LINKCHAIN_LISTEN` (default `:8080`), applies the
   database migrations, and writes JSON log lines to standard output.
   `GET /healthz` is 200 while the process runs. `GET /readyz` is 200 only
   when the database answers a ping within 2 seconds and the signing keys
   loaded; otherwise it is 503 with a short reason:

   ```sh
   curl -i http://127.0.0.1:8080/readyz
   ```

4. Make the first admin, in this order: allow the domain, sign in, give
   the role.

   1. Allow the LinkKeys domain of the first admin in the audience
      `linkchain`. Its `allowed_domains` is empty after the first start,
      so nobody can sign in ("People of <domain> cannot sign in to
      linkchain."), and no admin exists that could call `put-audience`.
      `allow-domain` adds the domain directly in the database. It reads
      the database URL from a file, which can have the password. It
      refuses a domain that `put-audience` refuses (lowercase ASCII, no
      trailing dot). A domain that the audience allows already stays as
      it is; the command prints what changed.

      ```sh
      echo "$LINKCHAIN_DATABASE_URL" > ~/linkchain-dev/database-url
      ./linkchain allow-domain --database-url-file ~/linkchain-dev/database-url \
        --audience linkchain --domain <domain>
      ```

      Or set `LINKCHAIN_BOOTSTRAP_DOMAINS` (comma-separated, for example
      `example.local,corp.example`) before you start the server: at start,
      linkchain adds those domains to the audience `linkchain` only while
      its `allowed_domains` is empty, and logs `"msg":"bootstrap domains
      added"`. When the audience allows a domain already, a start changes
      nothing; use `put-audience` or `allow-domain` from then on.

   2. Sign in as the first admin. The log line `"msg":"sign-in"` shows
      the subject in `sub`: `user:<LinkKeys user ID>@<domain>`.

   3. Give the first admin the role `linkchain.admin`. No admin exists
      yet, so `grant-role` writes the role row directly in the database,
      with `granted_by` "bootstrap". It refuses a subject or a role name
      that is not valid.

      ```sh
      ./linkchain grant-role --database-url-file ~/linkchain-dev/database-url \
        --subject user:<LinkKeys user ID>@<domain> --role linkchain.admin
      ```

A browser sign-in needs an https proxy at `LINKCHAIN_PUBLIC_URL` that
forwards to the server. The LinkKeys IDP sends the browser back with a
form POST to `/login/callback` (the field `encrypted_token` in the body),
so the proxy must forward POST on that route. The callback cookies are
`SameSite=None; Secure`: the post comes from the site of the IDP. A CLI sign-in is not part of slice 1: a program
signs in with `begin-login` and `poll-login` (design section 8).

The browser remembers the identity of the last sign-in (the cookie
`linkchain_identity`). The next web sign-in of an app (with a
`return_url`) then goes straight to LinkKeys, with no click. A sign-in
without a `return_url` always shows the start page. To sign in as another
person, select "Use another identity" on the start page, or start the
sign-in with `choose_identity: true`. The browser also remembers the
LinkKeys account of the last sign-in (the cookie `linkchain_account`).
When LinkKeys sends back that account for a request of another identity,
linkchain refuses the sign-in: sign out of LinkKeys, then start again.
"Forget this identity on this device" deletes the two cookies (design
section 8.1).

## Move from Magi (slice 2)

The cutover follows design section 12.3, in this order. For the commands
in a Kubernetes pod, see [deploy/README.md](deploy/README.md#the-cutover-from-magi).

1. linkchain runs (slice 1) with the audience `magi` and its role map
   (`put-audience`, `set-role-scopes`).
2. The verifiers of Magi (design section 12.2) accept linkchain tokens and
   `magi1.` tokens. This is a change in Magi.
3. Import the roles and machines of Magi. Put the URL of Magi's database
   `identity` in a file (a user that can only read is best);
   `import-magi` reads it in one read-only transaction and never changes
   Magi.

   ```sh
   echo 'postgres://magi_ro@magi-db.example.local:5432/identity?sslmode=require' > ~/linkchain-dev/magi-url
   ./linkchain import-magi --from-url-file ~/linkchain-dev/magi-url \
     --database-url-file ~/linkchain-dev/database-url
   ```

   Without `--database-url-file`, it writes to `LINKCHAIN_DATABASE_URL`.
   It copies `identity_roles` into the roles (a `granted_by` that is not a
   subject gets the prefix `magi:`), makes a machine record for each row
   of `identity_machines` (a `not_before_ms` above 0 becomes the stop
   time) and a service record for each `service:` subject with a role. It
   copies no logins, sessions, grants, or credentials. Before it writes, it
   refuses the whole import when a role name or subject is not valid in
   linkchain, and lists each such row. It writes in one transaction and
   prints the rows read and written of each table; when they are not equal
   (a row of linkchain differs from Magi), it rolls back and exits with
   status 1. A second run changes nothing and prints `nothing changed`.
4. Give each current service token a role `svc.<name>`
   (`set-subject-roles`), and map the role in the audience `magi` to the
   scopes of the old token (`set-role-scopes`).
5. Cutover day:
   - `mint` a new credential for each `service:` subject.
   - People sign in again.
   - Magi stops issuing `magi1.` tokens.
   - Turn on the legacy renewal: set `LINKCHAIN_LEGACY_KEYS` to the path
     of Magi's public key file, and `LINKCHAIN_LEGACY_UNTIL` to the cutover
     time plus 31 days (RFC 3339), then restart linkchain. The key file is
     one JSON object or a list of them:

     ```json
     {"issuer": "magi", "kid": "REPLACE-WITH-THE-KID", "public_key": "REPLACE-WITH-THE-BASE64-OF-32-ED25519-BYTES"}
     ```

     ```sh
     export LINKCHAIN_LEGACY_KEYS=~/linkchain-dev/magi-keys.json
     export LINKCHAIN_LEGACY_UNTIL=2027-01-15T12:00:00Z
     ./linkchain
     ```

     Until then, the renewal (`exchange` with the audience `linkchain`)
     also takes the `magi1.` token of a `runner:` or `inference:` machine
     that `import-magi` made, and gives a linkchain machine credential of
     30 days. The token must have a kid of the key file and its issuer, a
     good Ed25519 signature, a future `exp`, and an `iat` not before the
     stop time of the subject. Each such renewal logs
     `"msg":"legacy renewal"` with the subject. A `magi1.` token never
     exchanges for another audience and is never a bearer token. After
     `LINKCHAIN_LEGACY_UNTIL`, linkchain refuses it.
   - Each `runner:` or `inference:` machine moves by itself: its config
     points `credential_file` at a copy of its `magi1.` token file. The
     first start converts it: tokensource treats a `magi1.` token as due
     at once, renews it by this legacy renewal, writes the new linkchain
     credential to the file (mode 600), and then uses it. The credential
     then renews as usual. While the legacy renewal fails, tokensource
     gives its error ("the legacy renewal of the magi1. token failed") and
     never uses the `magi1.` token for another audience; it tries again
     after an hour when linkchain refused it, and after a minute after
     other failures.
6. After 31 days: remove `LINKCHAIN_LEGACY_KEYS` and
   `LINKCHAIN_LEGACY_UNTIL`, remove `magi1.` from all verifiers, and remove
   the identity parts of Magi (design section 12.3, step 6).

Rollback before step 6: send the routes back to the identity pod of Magi;
`import-magi` did not change its database.

## Image and deploy

`docker build -t linkchain .` builds the image: a static binary
(`CGO_ENABLED=0`, built on `golang:1.27-bookworm`) on
`gcr.io/distroless/static-debian12:nonroot`, with the binary as the entry
point and port 8080. [deploy/](deploy/README.md) has the Kubernetes
manifests and the list of the secrets to make.

## Contract

The API contract is `contracts/linkchain.csil`. After a change of the
contract, run `tools/gen.sh` (it needs csilgen 0.3.0) and commit the
generated files in `api/`. Do not edit them by hand.
