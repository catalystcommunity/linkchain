# Deploy linkchain

Plain Kubernetes manifests for the namespace `linkchain`
(docs/design.md section 13):

- `namespace.yaml`: the namespace `linkchain`.
- `deployment.yaml`: one replica with strategy `Recreate`, the
  `LINKCHAIN_*` variables, the secrets as mounted files, readiness
  `GET /readyz` and liveness `GET /healthz`, a non-root user, a read-only
  root file system, and no service account token.
- `service.yaml`: the Service `linkchain`, port 80 to the port `http`
  (8080) of the pod.

All host names, the image, and the kid in these files are examples
(`example.local` and `REPLACE-WITH-...`). Replace them before you apply
the files. The public URL needs an https proxy or ingress in front of the
Service; it is not part of these files. When that proxy sets
`X-Forwarded-For`, put its addresses in `LINKCHAIN_TRUSTED_PROXIES`.

## The proxy in front of linkchain

A `poll-login` request can wait for 10 seconds. The proxy stops a request
after its request timeout. Many proxies have a timeout of 15 seconds.
Then the client gets the status 504, but linkchain has no fault.

1. Set a request timeout of 15 seconds or more on the proxy for the
   routes `/rpc/`. For example, for a Gateway API `HTTPRoute`:

   ```yaml
   rules:
     - matches:
         - path:
             type: PathPrefix
             value: /rpc/
       timeouts:
         request: 60s
         backendRequest: 60s
   ```

2. Put the addresses of the proxy pods in `LINKCHAIN_TRUSTED_PROXIES`.
   For Contour, use the pod network of the Envoy pods (for example
   `10.244.0.0/16`). The rate limit then uses the client address from
   `X-Forwarded-For`. If this variable does not include the proxy pods,
   the rate limit uses the address of the proxy for all clients.

## Secrets to make

linkchain reads its secrets from files, never from the environment. Make
these three Secrets in the namespace `linkchain` before you apply the
Deployment. Keep the files out of the repository.

1. `linkchain-keys`: the keys directory (`LINKCHAIN_KEYS_DIR`, mounted at
   `/var/run/secrets/linkchain/keys`). One signing key file for each key,
   made with `linkchain keygen` (see the README of the repository): one
   ML-DSA-44 key, and an EdDSA key for each EdDSA audience. Put the kid
   that `keygen` printed in `LINKCHAIN_SIGNING_KIDS`.

   ```sh
   kubectl -n linkchain create secret generic linkchain-keys \
     --from-file=mldsa.json=./keys/mldsa.json
   ```

2. `linkchain-database`: the database URL file and the PostgreSQL
   passfile (mounted at `/var/run/secrets/linkchain/database`).
   - `url`: the database URL file, for
     `linkchain allow-domain --database-url-file` and
     `linkchain grant-role --database-url-file`. It can be the value of
     `LINKCHAIN_DATABASE_URL`, or the same URL with the password.
   - `pgpass`: the passfile that `LINKCHAIN_DATABASE_URL` names in
     `passfile=`, one line `host:port:database:user:password`.
     `LINKCHAIN_DATABASE_URL` has no password: linkchain refuses a URL with
     a password in the environment.

   ```sh
   kubectl -n linkchain create secret generic linkchain-database \
     --from-file=url=./database-url \
     --from-file=pgpass=./pgpass
   ```

   For example, `database-url`:
   `postgres://linkchain@postgres.example.local:5432/linkchain?sslmode=require&passfile=/var/run/secrets/linkchain/database/pgpass`,
   and `pgpass`:
   `postgres.example.local:5432:linkchain:linkchain:REPLACE-WITH-THE-PASSWORD`.

3. `linkchain-linkkeys`: the LinkKeys runtime file
   (`LINKCHAIN_LINKKEYS_RUNTIME`, mounted at
   `/var/run/secrets/linkchain/linkkeys/runtime.json`): the private RP
   file of the LinkKeys application account `linkchain`, with its API key.
   `fingerprints` are the `fp=` values of the DNS record
   `_linkkeys.<rp_domain>` (design section 13, "The LinkKeys runtime
   file"), not a TLS pin.

   ```json
   {"rp_domain": "example.local", "tcp_address": "rp.example.local:4987",
    "fingerprints": ["REPLACE-WITH-THE-FP-VALUES-OF-_linkkeys.example.local"], "api_key": "REPLACE-WITH-THE-API-KEY"}
   ```

   ```sh
   kubectl -n linkchain create secret generic linkchain-linkkeys \
     --from-file=runtime.json=./runtime.json
   ```

## Apply

```sh
kubectl apply -f deploy/namespace.yaml
# make the three Secrets
kubectl apply -f deploy/deployment.yaml -f deploy/service.yaml
kubectl -n linkchain rollout status deployment/linkchain
```

linkchain applies its database migrations at start. The pod is ready when
`GET /readyz` is 200: the database answers and the signing keys loaded.

## The first admin

After the first start, the audience `linkchain` has no `allowed_domains`,
so nobody can sign in ("People of <domain> cannot sign in to
linkchain."), and no admin exists, so no one can call `put-audience` or
`set-subject-roles`. Make the first admin in this order. Run the commands
in the pod (the image has the binary and no shell); they write directly in
the database, print what changed, and change nothing on a second run.

1. Allow the LinkKeys domain of the first admin with `allow-domain`. It
   refuses a domain that `put-audience` refuses (lowercase ASCII, no
   trailing dot).

   ```sh
   kubectl -n linkchain exec deploy/linkchain -- /linkchain allow-domain \
     --database-url-file /var/run/secrets/linkchain/database/url \
     --audience linkchain --domain example.local
   ```

   Or set `LINKCHAIN_BOOTSTRAP_DOMAINS` in `deployment.yaml`
   (comma-separated, for example `example.local,corp.example`). At each
   start, linkchain adds those domains to the audience `linkchain` only
   while its `allowed_domains` is empty, and logs `"msg":"bootstrap
   domains added"`. After that, a start changes nothing: change the
   domains with `put-audience` or `allow-domain`. A domain that is not
   valid stops the start.

2. Sign in as the first admin. After a sign-in, the log line
   `"msg":"sign-in"` shows the subject in `sub`:
   `user:<LinkKeys user ID>@<domain>`.

3. Give the first admin the role `linkchain.admin` with `grant-role`:

   ```sh
   kubectl -n linkchain exec deploy/linkchain -- /linkchain grant-role \
     --database-url-file /var/run/secrets/linkchain/database/url \
     --subject user:REPLACE-WITH-THE-USER-ID@example.local \
     --role linkchain.admin
   ```

## The cutover from Magi

The order is that of design section 12.3; the README of the repository
explains each step. These are the commands in the cluster.

1. linkchain runs with the audience `magi` and its role map.
2. The verifiers of Magi accept linkchain tokens and `magi1.` tokens (a
   change in Magi).
3. Import the roles and machines of Magi. Add the URL of Magi's database
   `identity` to the Secret `linkchain-database` as `magi-url` (use a
   database user that can only read; the file can have the password), so
   that it is a file in the pod. `import-magi` reads Magi in one read-only
   transaction, writes linkchain in one transaction, and prints the counts
   read and written of each table. When a role name or subject is not
   valid in linkchain, or the counts are not equal, it writes nothing and
   exits with status 1. A second run prints `nothing changed`.

   ```sh
   kubectl -n linkchain create secret generic linkchain-database \
     --from-file=url=./database-url --from-file=pgpass=./pgpass \
     --from-file=magi-url=./magi-url --dry-run=client -o yaml | kubectl apply -f -
   kubectl -n linkchain rollout restart deployment/linkchain
   kubectl -n linkchain rollout status deployment/linkchain
   kubectl -n linkchain exec deploy/linkchain -- /linkchain import-magi \
     --from-url-file /var/run/secrets/linkchain/database/magi-url \
     --database-url-file /var/run/secrets/linkchain/database/url
   ```

   After the import, remove `magi-url` from the Secret again (the same
   `create secret ... | kubectl apply` without it).
4. Give each service token of Magi a role `svc.<name>`
   (`set-subject-roles`), and map it in the audience `magi` to the scopes
   of the old token (`set-role-scopes`).
5. Cutover day: `mint` a new credential for each `service:` subject;
   people sign in again; Magi stops issuing `magi1.` tokens. Then turn on
   the legacy renewal of `magi1.` machine tokens for 31 days. Put Magi's
   public key file in the ConfigMap `linkchain-legacy-keys` (the
   Deployment mounts it at `/etc/linkchain/legacy`; it is a public key,
   not a secret):

   ```json
   {"issuer": "magi", "kid": "REPLACE-WITH-THE-KID", "public_key": "REPLACE-WITH-THE-BASE64-OF-32-ED25519-BYTES"}
   ```

   ```sh
   kubectl -n linkchain create configmap linkchain-legacy-keys \
     --from-file=magi-keys.json=./magi-keys.json
   ```

   In `deployment.yaml`, set `LINKCHAIN_LEGACY_KEYS` to
   `/etc/linkchain/legacy/magi-keys.json` and `LINKCHAIN_LEGACY_UNTIL` to
   the cutover time plus 31 days, for example `2027-01-15T12:00:00Z`
   (RFC 3339; linkchain does not start with the keys and no end). Apply
   it:

   ```sh
   kubectl apply -f deploy/deployment.yaml
   kubectl -n linkchain rollout status deployment/linkchain
   kubectl -n linkchain logs deploy/linkchain | grep '"msg":"legacy renewal"'
   ```

   The start logs `"msg":"legacy renewal of magi1. tokens on"` with the
   end time. Each renewal of a `magi1.` token logs `"msg":"legacy
   renewal"` with the subject. After `LINKCHAIN_LEGACY_UNTIL`, linkchain
   refuses `magi1.` tokens.
6. After 31 days: set `LINKCHAIN_LEGACY_KEYS` and `LINKCHAIN_LEGACY_UNTIL`
   to `""` again, apply `deployment.yaml`, and delete the ConfigMap:

   ```sh
   kubectl -n linkchain delete configmap linkchain-legacy-keys
   ```

Rollback before step 6: send the routes back to the identity pod of Magi.
`import-magi` did not change the database of Magi.
