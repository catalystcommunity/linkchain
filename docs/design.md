# linkchain design

Status: accepted (2026-12-14). Draft 2 applied an adversarial review for
security, contract simplicity, and completeness. Section 17 records the
decisions of the owner.

## 1. Purpose

LinkKeys authenticates people and machines, and it carries claims about
them. LinkKeys does not decide what an identity can do in a system.
linkchain does that part:

- It turns a verified LinkKeys identity into short-lived tokens for named
  systems (audiences).
- It keeps the roles of each identity, and the meaning of each role in
  each audience.
- Later, it can answer authorization questions for systems that do not
  keep their own rules (section 11).

linkchain is not part of one product. Magi, NATS, and other systems use
it in the same way.

## 2. Scope

In scope:

1. Sign-in of a person with LinkKeys. linkchain is the LinkKeys relying
   party (RP).
2. Machine and service identities, with credentials that renew.
3. Token exchange: one operation turns a credential into a token for one
   audience.
4. Roles, audiences, and the scopes that each role gives in each
   audience.
5. Adapters for audiences that need their own token format. The first
   adapter is the NATS auth callout (section 10).

Out of scope:

- Passwords and LinkKeys keys. LinkKeys keeps them.
- Claims and attributes of a person. LinkKeys keeps them.
- Encrypted credentials of a system (for example a Longhouse CLI session
  that Magi uses). They are secrets of that system, not identity. Magi
  keeps its credentials in a Magi primitive (section 12.4).

Work comes in slices (section 16): slice 1 is linkchain alone in dev,
slice 2 moves Magi to linkchain, slice 3 is the NATS adapter.

## 3. Identities

### 3.1 Subject grammar

A subject is `<kind>:<rest>`. Split it at the first `:`. A subject is
lowercase ASCII.

| Kind | Form of `<rest>` | Example |
| --- | --- | --- |
| `user` | `<user_id>@<domain>` | `user:0190d2c1-…@example.local` |
| `service` | `<name>` | `service:magi` |
| `runner`, `inference`, `bridge` | `<name>` | `bridge:mail` |

- `<user_id>` is the LinkKeys user ID (a UUID). It does not change.
- `<domain>` is the domain that signed the assertion: lowercase ASCII
  (an IDNA A-label), no trailing dot, and in the allowed list of the
  audience (section 6.2). Split `<rest>` at the last `@`.
- `<name>` matches `[a-z0-9-]{1,64}`.
- A display name can go in a token (`name`). It is never an identifier.
- The kind `app` (a LinkKeys application key) is reserved. Slice 1 does
  not accept it.

Why these forms: Magi uses them now. The data of Magi copies with no
change.

### 3.2 The identity record

linkchain keeps one record for each non-user subject: `subjects(subject,
class, renews, stopped_ms, created_ms, created_by)`.

- `class` is `service` or `machine`. Lifetime caps and renewal come from
  the record, never from the prefix of the subject.
- `renews` is true for a machine. A machine renews its own credential.
- `stopped_ms`: a stop time (section 5.6). A credential issued before
  the stop time does not renew and does not exchange.

## 4. Tokens

### 4.1 Format

A token is a JWS in compact form (a JWT), profile RFC 9068 (JWT access
tokens).

Header: exactly these fields.

| Field | Value |
| --- | --- |
| `alg` | `ML-DSA-44` or `EdDSA` |
| `kid` | the key ID (section 4.3) |
| `typ` | `at+jwt` |

Claims:

| Claim | Type and rule |
| --- | --- |
| `iss` | string. The value of `LINKCHAIN_PUBLIC_URL` |
| `sub` | string. The subject (section 3) |
| `aud` | one string, not an array |
| `scope` | string. The scopes, separated by one space. Empty when the token has no scopes |
| `client_id` | string. The audience that the token is for (RFC 9068 requires it) |
| `name` | optional string. Display only |
| `sid` | string, in user tokens only. The session ID (section 8.3) |
| `act` | reserved for delegation (RFC 8693). Slice 1 never sets it |
| `iat`, `exp` | integers, seconds (NumericDate) |
| `jti` | 16 random bytes, base64url. linkchain does not store it |

- There is no `nbf` and no `kind`. A verifier that needs the kind reads
  it from `sub`. A verifier gives the least privilege to a kind that it
  does not know.
- A verifier ignores claims that it does not know.
- The API of linkchain gives times in milliseconds (`_ms`). Only the JWT
  uses seconds, because RFC 7519 requires it.

### 4.2 Algorithms

The signature is post-quantum by default: ML-DSA-44 (FIPS 204), JWS
`alg` `ML-DSA-44`, as RFC 9964 defines it.

- Go has ML-DSA in the standard library (`crypto/mldsa`) from Go 1.27.
  linkchain needs Go 1.27 or later.
- Use pure ML-DSA with an empty context. Sign with the randomized
  (hedged) `Sign`. Tests verify signatures; they do not compare signature
  bytes.
- Each audience has exactly one algorithm: `ML-DSA-44` (the default) or
  `EdDSA` (Ed25519). Use `EdDSA` only for an audience whose verifier
  cannot verify ML-DSA, for example a third-party program.
- ML-DSA-44, not ML-DSA-65 or ML-DSA-87: an ML-DSA-44 signature is 2,420
  bytes, and a token is about 3.3 KB. That fits in an `Authorization`
  header. Do not put a JWT in a cookie: a cookie has a limit of 4 KB. An
  opaque handle in an `HttpOnly` cookie is permitted.
- Do not use the composite (hybrid) EdDSA and ML-DSA signatures until
  their IETF document is an RFC.
- LinkKeys is post-quantum (LinkKeys PR 95): it signs with ML-DSA-65,
  and it encrypts the sealed tokens and the callback boxes with X-Wing.
  An Ed25519 signature verifies only before 2027-01-21. Old and new
  LinkKeys peers cannot talk to each other, so linkchain uses the
  LinkKeys Go regular-RP SDK (`sdks/regular-rp/go`) at the version of the
  release. linkchain does not check LinkKeys signatures itself: the
  LinkKeys RP server checks them (`Rp/verify-assertion`).
- The RP connection pins no TLS key (section 13, "The LinkKeys runtime
  file"). The RP server proves its domain with an ML-DSA signature by a
  key of the `fp=` set of its DNS record. The NATS user JWT stays
  Ed25519 (section 10).

### 4.3 Keys, key IDs, and the JWKS

- Each signing key is one JWK file in `LINKCHAIN_KEYS_DIR`, mode 600.
  - ML-DSA-44: `{"kty":"AKP","alg":"ML-DSA-44","pub":…,"priv":…,"kid":…}`.
    `priv` is the 32-byte seed.
  - Ed25519: `{"kty":"OKP","crv":"Ed25519","alg":"EdDSA","x":…,"d":…,"kid":…,"linkchain_aud":…}`.
    `linkchain_aud` is the one audience of the key (`linkchain keygen
    --alg EdDSA --aud <audience>`). linkchain does not start with an
    Ed25519 key file that has no `linkchain_aud`. It is not a member of
    the thumbprint, and it is not in the JWKS.
- `kid` is the JWK thumbprint (RFC 7638): base64url SHA-256 over the
  required members. For AKP the members are `alg`, `kty`, `pub`.
- Each Ed25519 key signs for exactly one audience. Each ML-DSA key can
  sign for all ML-DSA audiences.
- `LINKCHAIN_SIGNING_KIDS` names the active key for each algorithm, and
  for each EdDSA audience. All Ed25519 keys of an audience verify its
  tokens and are in its JWKS, so a token of an earlier key still verifies
  after a rotation.
- `GET /jwks/<audience>.json` gives the public keys of that audience: the
  keys of its algorithm only, each with `alg` and `use: sig`.
  `Cache-Control: max-age=300`.
- `GET /.well-known/jwks.json` gives the ML-DSA keys only.

Why one key set for each audience: a verifier that takes `alg` from the
token header would accept an `EdDSA` token at an ML-DSA audience if the
two kinds of key were in one set. That would remove the post-quantum
protection.

Rotation:

1. Add the new key file. Restart. The key is published, but it does not
   sign.
2. Wait 1 hour (more than two cache periods of a verifier).
3. Make the key active. Restart.
4. Remove the old key file after the longest life of a token that it
   signed: 365 days when it signed a service credential, otherwise 30
   days.

A key that leaked: remove it at once. Then mint new service credentials.
Each key signs for many systems, so a leak affects all of them.

### 4.4 Verifier rules

Each verifier (the `verify` packages of section 7.4, and the NATS adapter)
follows these rules:

1. Refuse a token longer than 8,192 bytes, before it parses the token.
2. Refuse a header with a field other than `alg`, `kid`, `typ`. Refuse
   `typ` other than `at+jwt`.
3. The verifier is configured with one algorithm for its audience. It
   refuses any other `alg`, and any key whose JWK `alg` is different.
4. Refuse `none`, `HS*`, `jku`, `x5u`, `jwk`, `x5c`, and `crit`.
5. `iss` must equal the configured issuer. `aud` must be one string and
   equal the audience.
6. Refuse a token when `now >= exp + 60 s`.
7. Use strict base64url decoding.
8. Get the keys from `/jwks/<audience>.json` over TLS. Get them at start
   and each 10 minutes. On an unknown `kid`, get them again, at most once
   in 60 seconds. When a fetch fails, keep the last good key set.

### 4.5 Lifetimes

Two kinds of token exist:

- A **credential** has `aud` `linkchain`. Only exchange (section 5)
  accepts it. It is the only long-lived token.
- An **audience token** has another `aud`. It is short-lived.

| Token | Longest life |
| --- | --- |
| A person's credential (session) | the end of the session: 24 hours with no use (`LINKCHAIN_SESSION_IDLE`), and at most 30 days after sign-in (`LINKCHAIN_SESSION_MAX`) |
| A machine credential (`class` `machine`) | 30 days. The machine renews it at 2/3 of its life. A credential with more than 31 days of life renews at once |
| A service credential (`class` `service`) | 365 days, with any roles (owner decision of 2026-12-13 for Magi; it stays) |
| An audience token | `max_ttl` of the audience: 1 hour by default, at most 24 hours |

An audience token never lives longer than the credential that it came
from. For a person, it never lives longer than the session.

Why audience tokens are short: there is no revocation list. Exchange
checks the stop time, the session, and the current roles at each call.
So a removed role, a stopped machine, or an ended session has an effect
within one audience-token life.

## 5. Credentials and exchange

### 5.1 How a credential comes into existence

There are only three ways:

1. **Sign-in** of a person (section 8) gives a session credential.
2. **Mint** (an admin operation, section 7.2) gives a credential for a
   `service`, `runner`, `inference`, or `bridge` subject. It is the only
   operation that makes a token from no credential.
3. **Renewal** is an exchange of a credential for the audience
   `linkchain` (section 5.4).

### 5.2 Exchange

`exchange` is the only operation that turns a credential into a token.
Its input follows RFC 8693:

| Field | Rule |
| --- | --- |
| `subject_token` | the credential |
| `subject_token_type` | slice 1: only `urn:linkchain:token-type:credential` |
| `audience` | the target audience |
| `scope` | optional list. With no list, the result has all permitted scopes |
| `actor_token`, `actor_token_type` | reserved for delegation. Slice 1 refuses them |

A new kind of credential (for example a LinkKeys application-key
signature) is a new `subject_token_type`. It needs no change of the
contract.

### 5.3 Rules of exchange

1. The `subject_token` must have `aud` `linkchain`. Exchange refuses a
   token for any other audience, and it refuses a `magi1.` token.
2. The subject must not be stopped. The session of a person must be
   active.
3. The audience must exist. The subject must be permitted in it: a person
   from a domain in the allowed list of the audience, and with at least
   one role of the audience (section 6.2).
4. The permitted scopes are the scopes that the current roles of the
   subject map to in that audience. A requested scope that is not
   permitted is an error.
5. `exp` is the earliest of: now + `max_ttl` of the audience, the `exp`
   of the credential, and the session end.
6. An exchange does not move the session end.
7. linkchain writes one log line for each issued token (section 14).

### 5.4 Renewal

Renewal is `exchange(credential, audience: linkchain)`.

- A machine credential gives a new machine credential with a new 30-day
  life. A stopped machine cannot renew.
- A person's credential gives a new credential to the same session. This
  moves the idle end of the session, but never past `LINKCHAIN_SESSION_MAX`.
- A service credential does not renew. An admin mints a new one.
- Renewal does not add roles. Scopes always come from the roles at the
  time of each exchange.

### 5.5 Errors

The contract has one error shape: `{code: text, message: text, ?
missing_scopes: [* text]}`.

| HTTP | `code` | When |
| --- | --- | --- |
| 401 | `credential_invalid` | bad signature, expired, wrong `iss` |
| 400 | `credential_type_unsupported` | unknown `subject_token_type`, or `aud` is not `linkchain` |
| 404 | `unknown_audience` | the audience does not exist |
| 403 | `scope_not_allowed` | a requested scope is not permitted. `missing_scopes` lists them |
| 403 | `subject_not_permitted` | no role of the audience, or a domain outside the allowed list |
| 403 | `subject_stopped` | the machine or person is stopped |
| 403 | `session_ended` | the session of the person has ended |
| 400 | `ttl_exceeds_cap` | a mint asked for more than the cap |

### 5.6 Stop

`stop-subject(subject)` sets `stopped_ms`. After that, no credential of
that subject that was issued before the stop time renews or exchanges.
Audience tokens that are already issued stay valid until their `exp`, at
most `max_ttl`. A credential minted after the stop works again. For a
person, `stop-subject` also ends all sessions.

## 6. Roles, audiences, and scopes

### 6.1 Roles

- A role name is 1 to 64 characters of `a-z 0-9 . _ -`.
- A role that is for one system has its prefix: `magi.admin`,
  `nats.bridge`. A role for many systems has no prefix and is in a short
  list that the linkchain admin keeps (for example `household`).
- Set operations replace a whole list in one transaction. They keep
  `granted_by` and `granted_ms` of the rows that stay.

### 6.2 Audiences

An audience is a record in the database:

`audiences(name, alg, max_ttl_ms, allowed_domains, strong_scopes,
owners, policy_ref, created_ms, created_by)`

- `name`: 1 to 64 characters of `a-z 0-9 . -`.
- `allowed_domains`: the LinkKeys domains whose people can get a token.
- `strong_scopes`: the scopes that the audience calls strong (section
  6.4).
- `owners`: the subjects that can change the role map of the audience.
- `policy_ref`: empty in slice 1. Reserved for section 11.

The role map is `audience_roles(audience, role, granted_by, granted_ms)`
and `audience_role_scopes(audience, role, scope, granted_by, granted_ms)`.
Only an owner of the audience, or a holder of `linkchain:admin`, can
change it. `set-role-scopes` gives the role a row in `audience_roles`,
also with an empty list: a role mapped to no scopes is a role of the
audience, and `exchange` gives its subject a token with an empty `scope`.
`list-role-scopes` shows such a role as one row with an empty `scope`. A
role with no row in `audience_roles` is not a role of the audience.

Why owners: without them, any holder of the role editor could add rights
for any subject in every system.

The database is the source of truth. The admin operations change it, and
each change is a log line with who and what.

### 6.3 Scopes

- A scope is 1 to 256 printable ASCII characters, with no space.
- For linkchain, a scope is an opaque string. Matching is exact. linkchain
  gives no meaning to `*`, `>`, or `:`. Each audience gives its own
  meaning to its scopes (for example Magi treats `x:*` as a prefix, and
  NATS treats `>` as a wildcard).
- Do not put the audience name in a scope: `aud` already says it. The
  NATS scope is `pub:ev.home.garage.>`, not `nats:pub:…`.

### 6.4 Strong scopes

A strong scope is a scope in `strong_scopes` of its audience. A
credential that can get a strong scope has a cap of 7 days, except a
`service` credential (section 4.5). linkchain does not guess strength
from the characters of a scope.

### 6.5 Scope templates

A scope in the role map can have the variable `{owner}`. linkchain
replaces it at exchange time with the owner slug of the subject:
`owners(slug, subject)`, with `slug` matching `[a-z0-9-]{1,32}`. A
subject with no owner slug gets no scope that has `{owner}`. Example:
role `nats.person` maps to `sub:ev.{owner}.>`.

The slug is never a display name.

## 7. API contract

### 7.1 Services

The contract is `contracts/linkchain.csil`. The calls are `POST
/rpc/<Service>/<operation>` with CBOR, as in Magi. There are two services
in slice 1. A client imports only the service that it uses.

### 7.2 Operations

`TokenService`:

| Operation | Input | Output | Caller |
| --- | --- | --- | --- |
| `begin-login` | `client` (an audience name), `? identity_hint`, `? return_url`, `? credential_key`, `? choose_identity` | `login_id`, `url`, `expires_ms` | anyone |
| `poll-login` | `login_id`, `? wait_ms`, `? code` | `status`, `? credential`, `? sealed_credential`, `? subject`, `? expires_ms` | the holder of `login_id` |
| `exchange` | section 5.2 | `token`, `audience`, `subject`, `scope`, `expires_ms` | the holder of a credential |
| `who-am-i` | none | `subject`, `audience`, `scope`, `expires_ms`, `? name` | any token |
| `end-session` | none | none | a person's credential (ends its own session) |

`AdminService`:

| Operation | Caller |
| --- | --- |
| `mint(subject, ttl_ms)` | `linkchain:admin` |
| `stop-subject(subject)`, `start-subject(subject)` | `linkchain:admin` |
| `list-roles`, `set-subject-roles`, `set-role-subjects`, `list-users` | `linkchain:roles` |
| `list-audiences`, `get-audience`, `put-audience` | `linkchain:admin` (create, change) or an owner of the audience (read, role map) |
| `list-role-scopes`, `set-role-scopes(audience, role, scopes)` | an owner of the audience, or `linkchain:admin` |
| `set-owner-slug(subject, slug)` | `linkchain:admin` |

The scopes `linkchain:admin` and `linkchain:roles` are scopes of the
audience `linkchain`. Magi's `identity:*` scopes become these (Magi keeps
no compatibility forms).

`mint` takes no scopes. Scopes come from roles at exchange time. `mint`
refuses `user:` subjects.

HTTP routes outside the contract: `/login/start`, `/login/forget`, `/login/callback` (POST, section 8.1),
`/jwks/<audience>.json`, `/.well-known/jwks.json`, `/healthz`, `/readyz`.

Names: do not name an operation with a keyword of a client language (for
example `assert`, `import`, `exec`). The Python generator breaks on
them.

### 7.3 Compatibility and versioning

linkchain has many consumers. The Magi rule "no backwards compatibility"
does not apply to the linkchain contract. These rules apply:

- A new field is optional.
- An arm of a union is only appended.
- An operation is never renamed or removed. A change that breaks a client
  is a new service name (for example `TokenServiceV2`) beside the old
  one.
- The token profile is versioned by `typ`. A new profile has a new
  `typ`.

### 7.4 Client libraries

- Go module `github.com/catalystcommunity/linkchain/verify`: key fetch
  and cache, the rules of section 4.4, and `Verify(token) (Principal,
  error)`.
- Go module `github.com/catalystcommunity/linkchain/tokensource`: holds a
  credential file, renews it at 2/3 of its life, and gives a cached
  audience token for each audience. It gets a new audience token before
  the old one expires. `OpenSealedCredential` opens the
  `sealed_credential` of `poll-login` (section 8.1).
- Rust: a verifier with the same rules, with RustCrypto `ml-dsa` and
  `ed25519-dalek` (pin the versions). Magi's release and egress services
  need it (section 12.2).
- Python and TypeScript clients come from the contract. They do not
  verify tokens in slice 1.

## 8. Sign-in

### 8.1 The flow

linkchain keeps the Magi flow as it is. The binding rules stay:

- The poller and the browser have different secrets. `login_id` does not
  go to the browser.
- The start link works one time. The Continue click (or a same-origin
  form post) is required, with one exception: see "Remembered identity"
  below. A link alone cannot sign a person in, but a web or app sign-in
  with a known and allowed identity goes straight to LinkKeys.
- A random cookie binds the browser to the callback. linkchain keeps only
  hashes of `login_id`, the start token, `lk_state`, and the cookie.
- The start sends the browser to the LinkKeys authorize entry
  (`<browser base>/auth/authorize`) with the signed request
  (`signed_request`) and the user of the identity (`username`), and no
  other field: the form of the SDK (`AuthorizeForm`). The signed request
  has the callback URL and the nonce. A request
  that fits in a URL of 2,000 bytes is a 303 redirect. A longer request
  (an ML-DSA signed request is several kilobytes) is a page with a form
  that posts the request (`POST /auth/authorize`,
  `application/x-www-form-urlencoded`). A script with the nonce of the
  CSP submits the form; without scripts, the person selects "Continue to
  LinkKeys".
- The IDP sends the result back with a form that posts itself:
  `POST /login/callback?lk_state=…` with the field `encrypted_token` in
  an `application/x-www-form-urlencoded` body. linkchain reads the token
  only from the body, never from the query. `GET /login/callback` is
  405.
- That post is cross-site, and a browser does not send a `SameSite=Lax`
  cookie with a cross-site POST. So each cookie that the callback reads
  is `SameSite=None; Secure; HttpOnly`: the binding cookie
  (`linkchain_login_…`, `Path=/login/callback`), `linkchain_identity`,
  and `linkchain_account` (the identity check below).
- `poll-login` gives the credential one time, with a one-time code. The
  code works until the login expires (`expires_ms` of `begin-login`).
- A client can get the credential sealed to a one-time key (see below).
  Then only that client process can open the credential.

Sealed delivery of the credential:

- Why: the credential has a long life. Without a seal, `poll-login` gives
  it in plain text inside TLS. Each TLS end in front of linkchain (an
  ingress proxy, a CDN, or their logs) can see it.
- The client makes a new ML-KEM-768 key pair in memory for each sign-in.
  It sends the encapsulation key in `credential_key` of `begin-login`
  (base64url without padding).
- `begin-login` decodes the key and checks it with `crypto/mlkem`. A key
  that is not valid is an invalid-argument error (400). linkchain keeps
  the key with the pending login. The key leaves the database when the
  credential is delivered, when the login fails, and when a poll finds
  the login expired.
- When the login has a `credential_key`, `poll-login` never gives
  `credential`. It gives `sealed_credential`: base64url (no padding) of
  the ML-KEM ciphertext (1088 bytes), the AES-256-GCM nonce (12 bytes),
  and the credential sealed with AES-256-GCM. The AES key is the 32-byte
  ML-KEM shared secret. The additional data is the fixed string
  `linkchain sealed credential v1`. All other fields of the reply are the
  same as without a key.
- Go clients open it with `tokensource.OpenSealedCredential` and the
  decapsulation key. A wrong key or changed data gives
  `tokensource.ErrSealedCredential`.
- Without `credential_key`, `poll-login` gives `credential` as before.
  The web and Android clients do not send a key yet.
- The seal is only for the credential of `poll-login`. `exchange` and
  the token formats do not change.

Remembered identity:

- Why: a person wants one click in the app, not the start page each
  time. When LinkKeys has a session already, the sign-in is then almost
  immediate.
- linkchain has no sign-in session of its own. The one session stays at
  LinkKeys. linkchain remembers only the identity to send the browser to.
  That is a hint, not a secret.
- After a successful `/login/callback`, linkchain sets the cookie
  `linkchain_identity` on its origin. The value is the identity that
  signed in (`user@domain`): the identity of the LinkKeys request of the
  start, whose domain the assertion verified. When the person gave only
  the domain, the value is the domain. A new sign-in with another
  identity replaces it.
- linkchain also sets the cookie `linkchain_account`. The value is
  `user_id@domain` of the verified assertion, in lowercase.
- The two cookies are `HttpOnly`, `Secure`, `SameSite=None`, and
  `Path=/login`: the callback reads them on the cross-site POST of the
  IDP. They stay for 400 days. `POST /login/forget` deletes the
  two cookies. The cookies have no authority. `linkchain_identity` only
  fills in the identity. `linkchain_account` only lets linkchain refuse a
  sign-in (see below).
- The `handle` claim is free text that the person sets, as the display
  name is. It is not the user of the sign-in. Thus linkchain does not
  compare the handle with the identity, and does not use the handle for
  a cookie value.
- Why: on a shared computer, LinkKeys can still have a session for
  `alice@example.com`. The person selects "Use another identity" and
  gives `bob@example.com`. LinkKeys can then send back the account of
  Alice with no prompt.
- Before `/login/callback` starts the session, it refuses the sign-in
  when all of these are true:
  - The identity of the request has a user (`user@domain`).
  - The browser sends a valid `linkchain_identity` that is not the
    identity of the request. The comparison ignores case.
  - The browser sends a `linkchain_account` that is the same as
    `user_id@domain` of the assertion now.

  Then the person asked for another identity, but LinkKeys sent back
  the same account as before.
- When linkchain refuses the sign-in:
  - The login fails, and `poll-login` gives `failed`.
  - linkchain does not start a session, and does not change the two
    cookies.
  - The log line is `sign-in refused` with the code `identity_mismatch`.
  - The page (403) has the title "LinkKeys signed you in as the same
    account as before". It shows the identity of the request and the
    remembered identity. It tells the person to sign out of LinkKeys at
    the LinkKeys domain, then start the sign-in again. If the identity of
    the request is a different name for the same account, the person
    selects "Forget this identity on this device" on the start page, then
    starts the sign-in again.
- In all other cases, the sign-in continues as before. This includes a
  request with only a domain, a browser with no cookies, and an account
  that is not the remembered account.
- This check only refuses a sign-in. The subject is always
  `user_id@domain` of the verified assertion.
- `GET /login/start` goes straight to LinkKeys, with no click, only when
  all of these are true:
  - The login has a `return_url` (a web or app sign-in).
  - The identity is known: the `identity_hint` of `begin-login`, or the
    remembered identity.
  - The identity domain is in `allowed_domains` of the audience.
  - `begin-login` did not set `choose_identity`.

  Then the GET does the same work as `POST /login/start`: it marks the
  start link used, sets the binding cookie, signs the LinkKeys request,
  and sends the browser to LinkKeys (a 303 redirect, or the form that
  posts itself, as above). The two routes use one code path.
- This does not open a login CSRF. The binding cookie goes to the
  browser that opened the start link, so only that browser can complete
  the callback. The code goes only to the `return_url`, which is a
  redirect of the audience. Only the client that began the login has
  `login_id`, and `poll-login` needs `login_id` and the code.
- A login without a `return_url` (a CLI or device sign-in) always shows
  the start page and needs the click. The person copies the code from
  the page. A link from another person must not get a code shown to this
  person without a click.
- When the start page shows and the browser remembers an identity, the
  page shows the identity. The form sends it. The page also has the link
  "Use another identity", which shows the empty identity field, and the
  button "Forget this identity on this device".
- `POST /login/forget` deletes the cookie. It has the same-origin check of
  `POST /login/start`. Then it shows the start page again. When the start
  link does not work now, it shows a short page that says that linkchain
  forgot the identity, with a link back to the app when the login has a
  `return_url`.
- `choose_identity: true` in `begin-login`: the start page always shows,
  with an empty identity field. linkchain does not use the cookie. Use it
  to sign in as another person (tests, a shared computer).
  `choose_identity` with an `identity_hint` is an invalid-argument error
  (400).
- When the domain of the remembered identity is not in `allowed_domains`
  of the audience, linkchain does not use the cookie and shows the page.
  It does not delete the cookie: another audience can allow the domain.

### 8.2 Origins

- linkchain has its own public URL (`LINKCHAIN_PUBLIC_URL`). It must be
  a subdomain of the RP domain. `/login/callback` is on it.
- `begin-login.client` names an audience. `return_url` must start with an
  origin in `redirect_uris` of that audience, or use a reverse-DNS
  scheme in that list (for an app).
- linkchain sends CORS headers only for origins in the `redirect_uris`
  of the audiences.
- Clients call linkchain directly. The Magi web client opens `url`; it
  does not post the start form itself.

### 8.3 Sessions

- A session has an ID (`sid`), a start time, and an idle end.
- `end-session` ends a session. `stop-subject` of a person ends all of
  their sessions.
- Each user credential and each user audience token has `sid`.

### 8.4 Limits

- `begin-login`: at most 10 starts each minute for each client IP, and
  100 each hour. Take the client IP from `X-Forwarded-For` only when the
  peer is in `LINKCHAIN_TRUSTED_PROXIES`. Read that header from the
  right.
- All requests: refuse a body larger than 64 KB before decoding.

## 9. Act-as grants

Act-as grants stay in Magi for now (section 17, decision D2). When a
second system needs grants, they move to linkchain with these rules:

- linkchain never sets `act` from a request field. It sets `act` only
  from a verified, unexpired grant that names the person and the calling
  service.
- A grant records the application that it is for. Only that
  application's service subject can present it.
- The audience permits the intersection of the rights of the service and
  of the person.

## 10. The NATS adapter (slice 3)

### 10.1 How it works

NATS has no OIDC. It has the auth callout (NATS 2.10 and later): for
each connection, the NATS server asks a callout service. The service
answers with a NATS user JWT that holds the permissions.

1. A client gets an audience token for `nats` (through `tokensource`).
   It connects to NATS over TLS, with the token in `auth_token`.
2. The NATS server sends the request to the callout subject. The request
   is encrypted with xkey.
3. The adapter (`linkchain-nats`, a separate process) verifies the token
   with the `verify` package (section 4.4). It makes no call to
   linkchain.
4. The adapter answers with a NATS user JWT, signed with the key of the
   account `EVENTS`. Its `sub` is the `user_nkey` of the request. Its
   `aud` is the `server_id` of the request. Its `exp` is the earliest of
   the token `exp` and now + 1 hour.
5. NATS disconnects the client at `exp`. The client gets a new token
   before it reconnects.

NATS accepts only its own Ed25519 user JWTs. So step 4 is not
post-quantum. The token of the client (step 1) is ML-DSA.

### 10.2 Server configuration

- Server-configuration mode, not operator mode.
- Account `AUTH`: only the user of the adapter. The adapter is not in
  the account `EVENTS`, so no client can read callout requests.
- Account `EVENTS`: all clients, and JetStream.
- `auth_callout { issuer: <account public key>, auth_users:
  [linkchain-nats], account: AUTH, xkey: <public curve key> }`.
- TLS for all client connections.
- `max_control_line: 16KB`. A 3.3 KB token in the CONNECT line is near
  the default limit of 4 KB. A test connects with a real ML-DSA-44
  token.

### 10.3 Subjects and permissions

Subjects: `ev.<owner>.<source>.<type>`.

- `<owner>` is an owner slug (section 6.5). `<source>` and `<type>` match
  `[a-z0-9_-]{1,64}`.
- Examples: `ev.home.garage.opened`, `ev.alex.mail.received` (owner
  slugs, not display names).

Permission mapping of the scopes of the audience `nats`:

| Scope | NATS permission |
| --- | --- |
| `pub:<subject>` | publish allow `<subject>` |
| `sub:<subject>` | subscribe allow `<subject>` |
| `consume:<durable>` | exactly `$JS.API.CONSUMER.INFO.EVENTS.<durable>`, `$JS.API.CONSUMER.MSG.NEXT.EVENTS.<durable>`, `$JS.ACK.EVENTS.<durable>.>` |
| (each client) | subscribe `_INBOX_<first 16 hex of sha256(sub)>.>`. The client sets this inbox prefix |
| (each publisher) | publish `$JS.API.STREAM.INFO.EVENTS` |

The adapter refuses these, even when a role maps them:

- any permission that matches `$SYS.>`, `$JS.API.>` (other than the
  list above), `_INBOX.>`, or a bare `>`;
- for a `bridge:` subject, a `pub:` scope that is not exactly
  `ev.<owner>.<source>.>` with the owner and source that are recorded
  for that bridge.

Why: NATS does not record who published a message. The subject is the
proof of the source. A consumer trusts the source in the subject, never
a source field in the message. A wildcard publish permission would break
that proof.

### 10.4 Messages

- The body is a CloudEvents 1.0 JSON object. Required fields:
  `specversion`, `id`, `source` (`ev/<owner>/<source>`), `type` (the last
  token of the subject), `time` (RFC 3339, UTC), `datacontenttype`
  (`application/json`).
- `id` is a UUIDv7. `Nats-Msg-Id` is `<owner>.<source>.<id>`. A consumer
  checks that the prefix matches the subject.
- Why: duplicate detection of JetStream is for the whole stream. A bridge
  that can guess the ID of an event of another source could make
  JetStream drop that event. The prefix prevents it. A bridge does not
  use an upstream ID (for example a mail Message-ID) as the `id`.

### 10.5 Stream

Stream `EVENTS`: subjects `ev.>`, file storage, limits retention,
`max_age` 30 days, `duplicate_window` 2 minutes, `discard: old`, replicas
1, `max_bytes` 10 GiB. No `subject_transform`, no `republish`, no
sources, and no mirrors. A JSON file in the repository defines it;
`nats stream add` applies it. The adapter does not create it. Only the
operator changes the stream.

## 11. Authorization later

Slice 1 to 3: each audience keeps its own rules. linkchain only maps
roles to scopes.

Later, when a system asks for it: `AuthzService.check(subject, audience,
action, resource, ? context) -> {allow, ? reason}`. Its caller is the
audience itself, or a service with `linkchain:check` for that audience.

- `check` decides from the subject, its roles, and its attributes,
  against the policy of the audience (`policy_ref`). It does not read
  scopes.
- Scopes stay coarse capabilities in a token. Policies are fine rules.
- Decide the policy language when the first system needs it.

## 12. Move from Magi (slice 2)

### 12.1 What moves

| Magi operation | In linkchain |
| --- | --- |
| `begin-login`, `poll-login`, `who-am-i` | the same names |
| `refresh` | `exchange` to `linkchain` (renewal) |
| `issue-service-token`, CLI `mint` | `mint` |
| `stop-machine` (CLI) | `stop-subject` (operation) |
| `list-roles`, `set-subject-roles`, `set-role-subjects`, `list-users` | the same names |
| act-as grant operations, `application` | stay in Magi (decision D2) |
| `put-credential`, `get-credential`, `list-credentials`, `forget-credential` | stay in Magi (section 12.4) |

### 12.2 Verifiers to change

- Magi `lib/authn` (Go): accepts linkchain tokens for the audience `magi`
  through the `verify` module.
- Magi `primitives/release/src/auth.rs` and `primitives/egress/src/auth.rs`
  (Rust): the Rust verifier of section 7.4.
- Each Magi service gets its tokens through `tokensource`. Magi's
  service credential is minted once. Its audience tokens renew each
  hour.
- Magi user tokens for the audience `magi` have the scopes of the role
  map. With no map, `scope` is empty. Magi keeps `MAGI_ADMINS` and its
  owner checks. A move of Magi admin checks to scopes is a separate Magi
  change.

### 12.3 Cutover

1. linkchain runs in dev (slice 1). It has the audience `magi` and the
   role map.
2. Magi modules move to Go 1.27. The verifiers of section 12.2 accept
   linkchain tokens and `magi1.` tokens.
3. Run `linkchain import-magi --from-url-file <file with the Magi
   database URL>`. It copies `identity_roles`, `identity_machines` (with
   stop times), and makes a subject record for each service and machine.
   It copies no logins and no sessions. It prints the row counts; they
   must be equal.
4. Each current service token gets a role `svc.<name>`. Its role map in
   the audience `magi` is the scope list of the old token.
5. Cutover day:
   - Mint a new credential for each `service:` subject.
   - People sign in again.
   - From now on, nothing issues `magi1.` tokens.
   - For 31 days, linkchain renews a `magi1.` machine token and gives a
     linkchain credential. It checks the old token with the Magi public
     key in `LINKCHAIN_LEGACY_KEYS`. It never exchanges a `magi1.` token.
   - Magi refuses a `magi1.` token with `iat` after the cutover time.
6. After 31 days: remove `magi1.` from all verifiers. Remove
   `LINKCHAIN_LEGACY_KEYS`. Remove the sign-in, token, role, and machine
   parts of the identity primitive from Magi, and its route `/login/`
   (except the grant callback). The act-as grant operations stay in Magi
   (decision D2).

Check of each step: `tools/check.sh` passes in Magi and in linkchain, one
live sign-in works, and the log of linkchain shows one machine renewal.

Rollback before step 6: send the routes back to the identity pod of
Magi. It still runs, and step 3 did not change its database.

### 12.4 Credentials stay in Magi

Before step 6, a new Magi primitive `credentials` takes the four
credential operations, the table `identity_credentials` (renamed
`credentials`), and `MAGI_CREDENTIAL_KEY`. Copy the rows as they are.
The AAD stays `<owner>\n<system>`.

## 13. Deploy and configuration

- One replica, `strategy: Recreate` (the rate limits are in the
  process). Namespace `linkchain`. PostgreSQL, its own database.
- Image from the org registry. Reactorcide builds it on
  `golang:1.27-bookworm`.
- The catalyst-tools bundle moves to Go 1.27 before slice 1.
- Secrets come from mounted files, never from the environment.

| Variable | Default | Use |
| --- | --- | --- |
| `LINKCHAIN_LISTEN` | `:8080` | listen address |
| `LINKCHAIN_PUBLIC_URL` | required | public URL, also `iss` |
| `LINKCHAIN_DATABASE_URL` | required | PostgreSQL |
| `LINKCHAIN_KEYS_DIR` | required | signing key files (section 4.3) |
| `LINKCHAIN_SIGNING_KIDS` | required | active key IDs |
| `LINKCHAIN_LINKKEYS_RUNTIME` | required | the private RP file (as `MAGI_LINKKEYS_RUNTIME`) |
| `LINKCHAIN_SESSION_IDLE` | `24h` | idle end of a session |
| `LINKCHAIN_SESSION_MAX` | `720h` | longest session |
| `LINKCHAIN_TRUSTED_PROXIES` | empty | proxies whose `X-Forwarded-For` counts |
| `LINKCHAIN_LEGACY_KEYS` | empty | slice 2 only (section 12.3): the path of Magi's public key file |
| `LINKCHAIN_LEGACY_UNTIL` | empty | slice 2 only: the end of the legacy renewal (RFC 3339), required with `LINKCHAIN_LEGACY_KEYS` |
| `LINKCHAIN_BOOTSTRAP_DOMAINS` | empty | comma-separated domains for `allowed_domains` of the audience `linkchain`, set at start only while it is empty |

### The LinkKeys runtime file

`LINKCHAIN_LINKKEYS_RUNTIME` names the private RP file of the LinkKeys
application account `linkchain` (decision D1):

```json
{"rp_domain": "example.local", "tcp_address": "rp.example.local:4987",
 "fingerprints": ["<fp= value>"], "api_key": "<secret>"}
```

- `rp_domain`: the RP domain. linkchain gives it to the SDK transport as
  the domain that the RP server must prove. The assertion audience is
  this domain.
- `tcp_address`: host and port of the CSIL-RPC TCP endpoint of the RP
  server (port 4987 when it has none).
- `fingerprints`: the `fp=` values of the DNS record `_linkkeys.<rp_domain>`
  (`v=lk1 fp=…`). They are not a pin of a TLS key. The transport uses
  TLS 1.3 with a throwaway certificate of the server, no SPKI pin, and no
  client certificate. Its first frame is the Handshake/bind. The server
  answers with an ML-DSA signature over the TLS exporter of the
  connection, by a key whose fingerprint is in this set. When the RP
  domain changes its keys, copy the new `fp=` values of its DNS record.
- `api_key`: the API key of the account. It goes in the envelope of each
  call. An error never contains it.

Migrations: ordered SQL files, embedded, with a table
`schema_migrations`. One change in each file.

## 14. Logs and health

- `slog` JSON to standard output.
- One line for each issued token: `sub`, `aud`, `jti`, `exp`, `alg`,
  `kid`. One line for each refused exchange: `code` and `sub`. One line
  for each sign-in, renewal, stop, and change of a role, an audience, or
  a role map (who and what).
- Never log a token, a request body of the callout, an `Authorization`
  header, or a secret. Never put a token in a URL.
- `GET /healthz`: the process runs. `GET /readyz`: the database answers
  and the signing keys loaded.

## 15. Tests

- Each operation has at least one test through the real HTTP transport,
  with the generated Go client.
- Copy `internal/fakelk` and `internal/testenv` from Magi for the
  sign-in tests.
- Database tests use `LINKCHAIN_TEST_DATABASE_URL`. They skip without
  it. A skip is not a pass.
- Token tests: a good token; a changed byte; an `alg` swap; an unknown
  `kid`; expiry with the 60-second leeway; a token over 8,192 bytes; an
  extra header field; an `aud` array; an `EdDSA` token at an ML-DSA
  audience.
- Exchange tests: one for each error of section 5.5; a token of another
  audience as `subject_token` is refused; the `exp` rules of section 5.3.
- A key rotation test (section 4.3) against an `httptest` server.
- Slice 2: a token made in Go and checked by the Rust verifier.
- Slice 3: tests with an embedded `nats-server` in Go: a bridge cannot
  publish outside its prefix; a client cannot subscribe to `$SYS.>`; a
  connect with a real ML-DSA-44 token works.

## 16. Work plan

Slice 1: linkchain alone in dev, issuing tokens. Each task has a check.

1. **Skeleton.** `go.mod` (`go 1.27.0`); copy `magi/lib/rpc` to
   `internal/rpc` and `magi/tools/dispatchgen` to `tools/dispatchgen`
   (only the module path changes, and the `lib/authn` import goes);
   `tools/check.sh` (gofmt, vet, test); Reactorcide CI. Check: `check.sh`
   exits 0 and CI is green.
2. **Contract.** `contracts/linkchain.csil` with the services of section
   7.2; `tools/gen.sh`, `tools/gen-check.sh`. Check: `gen-check` shows no
   difference, and `go build ./...` passes.
3. **Token package.** Issue and verify for ML-DSA-44 and EdDSA; key
   files; thumbprint `kid`; `linkchain keygen --alg`. Check: the token
   tests of section 15 pass. `keygen` writes mode 600 and does not
   replace a file.
4. **Store.** Migration runner; tables `subjects`, `sessions`, `logins`,
   `roles`, `audiences`, `audience_role_scopes`, `owners`; seed the
   audience `linkchain` and the role `linkchain.admin`. Check: the
   database tests pass, and a second run of the migrations changes
   nothing.
5. **Sign-in.** Port `linkkeys/`, `begin-login`, `poll-login`,
   `who-am-i`, `end-session`, the `/login/*` routes, origins and CORS
   (section 8.2), `internal/fakelk`. Check: the ported sign-in tests of
   Magi pass through HTTP with the generated client.
6. **Roles and audiences.** The admin operations of section 7.2 for roles,
   audiences, role maps, and owner slugs. Check: HTTP tests show
   replace-all, `granted_by` stays, an owner can change only its own
   audience, and a caller without the scope gets 403.
7. **Mint, exchange, renewal, stop.** Sections 5 and 4.5. Check: a table
   test for each lifetime row, each error, and each rule of section 5.3.
8. **Key routes and `verify`.** `/jwks/<audience>.json`, the `verify`
   module, the `tokensource` module. Check: the rotation test passes; an
   unknown `kid` refetches at most once in 60 seconds; a failed fetch
   keeps the last key set.
9. **Operation.** `/healthz`, `/readyz`, logs, Dockerfile, deploy files,
   the CLI `grant-role` for the first admin. Check: in dev, `/readyz` is
   200, and a CLI sign-in gives a credential whose exchange for a test
   audience passes `verify`.

Slice 2 (section 12) and slice 3 (section 10) get their own task lists
after slice 1 runs in dev.

## 17. Decisions

The owner decided these on 2026-12-14.

- **D1. linkchain has its own RP account.** It is a LinkKeys application
  account with the application ID `linkchain`, on the RP domain of each
  installation. The dev account exists. Its API key is a file of the
  operator; it goes into the runtime file (`LINKCHAIN_LINKKEYS_RUNTIME`)
  as a mounted secret. People consent to linkchain one time, at the
  cutover of slice 2.
- **D2. Act-as grants stay in Magi** until a second system needs them.
  Magi keeps its grant operations, its application key, and an RP
  account for them. Section 12.1 moves them to linkchain only when that
  need exists. The rules of section 9 apply then.
- **D3. OIDC discovery comes later.** It is not in slices 1 to 3. `iss`
  as a URL, the key routes, and the audience as client keep it possible.
