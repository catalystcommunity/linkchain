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

   ```json
   {"rp_domain": "example.local", "tcp_address": "rp.example.local:4987",
    "fingerprints": ["REPLACE-WITH-64-HEX-CHARACTERS"], "api_key": "REPLACE-WITH-THE-API-KEY"}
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
