# Running the server

`strig-server` is the decision server as a program: one binary, one TOML file, one container image and one Helm
chart. You do not write a `main`. It serves the decision API, the optional AuthZEN and Envoy `ext_authz` endpoints,
an authenticated write API, health and readiness probes and Prometheus metrics, and it reloads the policy without a
restart.

The configuration format and the Helm chart are **experimental** (see [versioning.md](versioning.md)). The decision
API they serve is the one of the `strig-server` crate.

The server does not authenticate your users. It authenticates the callers of its HTTP API (your services, your
operators) with a pre-shared key or an OIDC token, and it takes the subject in each request as established.

## Contents

- [Quick start](#quick-start)
- [Configuration](#configuration)
- [Authentication](#authentication)
- [Stores](#stores)
- [Write API](#write-api)
- [Policy reload](#policy-reload)
- [Health, readiness and metrics](#health-readiness-and-metrics)
- [Container image](#container-image)
- [Docker Compose](#docker-compose)
- [Helm chart](#helm-chart)
- [Troubleshooting](#troubleshooting)

## Quick start

```sh
cargo build --release -p strig-serverd      # the binary is target/release/strig-server; or use the container image below
strig-server --config strig.toml --check    # validates the file and the policy, prints every problem, exits
strig-server --config strig.toml
```

`deploy/strig.example.toml` is a complete file. A policy is a `.strig` file, a JSON spec or a directory of them.

Without a configuration file, flags and environment variables are enough for a first run:

```sh
strig-server --policy-dir ./policy --auth-decide none --allow-unauthenticated --listen 127.0.0.1:8080
```

This logs a warning at start: a server without authentication answers anyone who can reach it.

## Configuration

One TOML file (`--config`, or `STRIG_CONFIG`). Environment variables and flags override it. Unknown keys are
refused, so a typo never turns a protection off, and `--check` (or the start) reports every problem at once, each
with the key it is about. A refused configuration or policy exits non-zero (2 when the file or the policy cannot be read or parsed, 1 for a refusal found later, such as a short key).

| Flag | Environment variable | Overrides |
|---|---|---|
| `--config`, `-c` | `STRIG_CONFIG` | the file to read |
| `--listen` | `STRIG_LISTEN` | `server.listen` |
| `--policy-file` | `STRIG_POLICY_FILE` | `policy.file` |
| `--policy-dir` | `STRIG_POLICY_DIR` | `policy.dir` |
| `--store` | `STRIG_STORE` | `store.kind` |
| `--database-url` | `STRIG_DATABASE_URL` | `store.postgres.url` |
| `--redis-url` | `STRIG_REDIS_URL` | `store.redis.url` |
| `--auth-decide` | `STRIG_AUTH_DECIDE` | `auth.decide` |
| `--allow-unauthenticated` | `STRIG_ALLOW_UNAUTHENTICATED` | `auth.allow_unauthenticated` |
| `--log-level` | `STRIG_LOG_LEVEL` | `log.level` |
| `--log-format` | `STRIG_LOG_FORMAT` | `log.format` |
| `--check` | | validate and exit |

Secrets stay out of the file: connection URLs come from the environment variables above, and a key names an
environment variable or a file.

### Schema

`server`

| Key | Default | Meaning |
|---|---|---|
| `listen` | `0.0.0.0:8080` | address of the HTTP API |
| `admin_listen` | none | a second listener for `/healthz`, `/readyz` and `/metrics`; without it they share `listen` |
| `tls.cert`, `tls.key` | none | PEM certificate chain and private key; HTTP/1.1 and h2 |
| `shutdown_grace_secs` | `30` | seconds to wait for requests in flight after SIGTERM |
| `max_connections` | `4096` | connections open at a time on each HTTP listener; when a new one arrives over it, an idle one is closed, or one that finishes its request. Keep it below the file descriptor limit of the process |

A new connection has 10 seconds to finish the TLS handshake and send its first request, and is closed after them. An
idle HTTP/1.1 connection is closed after 75 seconds. The body of a write has 10
seconds to arrive. The Envoy listener has none of these limits: only Envoy should reach it. There is no limit per client:
on a public address, put a proxy that has one in front. Point the probes at `admin_listen`, which has slots of its own.

`policy` (one of `file`, `dir`, or a remote source under `reload`)

| Key | Meaning |
|---|---|
| `file` | a `.strig` file or a JSON spec; a grant or tuple of the JSON with an unknown field is refused |
| `dir` | a directory of policy files |
| `version` | a label stamped on every decision next to the policy hash |

`store`

| Key | Default | Meaning |
|---|---|---|
| `kind` | `memory` | `memory`, `postgres` or `redis` |
| `use_roles` | `false` | the stored roles count in decisions and governance sees them (see [Stored roles](#stored-roles)) |
| `postgres.url` | none | prefer `STRIG_DATABASE_URL` |
| `postgres.grants_table`, `tuples_table` | `strig_grants`, `strig_tuples` | table names |
| `postgres.migrate` | `true` | run the migrations at start |
| `postgres.poll_ms` | `1000` | how often to look for changes made by other instances |
| `postgres.revision_sequence` | `strig_revision` | sequence that numbers writes |
| `postgres.channel` | `strig_changes` | `LISTEN`/`NOTIFY` channel |
| `postgres.timeout_ms` | `30000` | time one operation may take before the connection is given up and opened again. Reading all the grants and tuples is one operation: raise it for a large base |
| `redis.url` | none | prefer `STRIG_REDIS_URL` |
| `redis.prefix` | `strig` | key prefix; every instance sharing the data uses the same one |
| `redis.poll_ms` | `1000` | how often to check the revision counter |
| `redis.channel` | `strig:changes` | pub/sub channel |

`auth` (see [Authentication](#authentication)): `decide`, `write`, `metrics` (each `api_key`, `jwt`, `any` or
`none`), `allow_unauthenticated`, `keys[]`, `jwt`.

`write.enabled` turns the write API on (default `false`).

`limits`: `max_body_bytes`, `max_batch`, `max_resources`, `default_timeout_ms`, `max_timeout_ms`, `max_work`,
`max_concurrent_work`, `max_revision_waiters`, `max_contextual_tuples`. Each one is the `ServerConfig` limit of the same name; unset keeps the
library default.

`authzen`: `enabled`, `issuer` (an `https` URL that identifies this decision point), `reasons`.

`envoy` (build feature `envoy`, on in the image): `enabled`, `listen` (default `0.0.0.0:9191`, gRPC), `subject_header`,
`roles_header`, `reasons`, and `routes[]` with `methods`, `pattern`, `public`, `permission`, `resource_kind`,
`resource_id`.

`log`: `format` (`json` or `text`, default `json`), `level` (an `EnvFilter` directive, default `info`).

`audit.path`: file that receives the audit records of governed writes, JSON lines with a hash chain (see
[audit-format.md](audit-format.md)), at the `forensic` level. After a restart the chain goes on from the last record of
the file; if that record cannot be read, the server does not start. A last line
cut short by a crash is moved to `<path>.partial`. One file belongs to one instance. Without `path`
the records go to standard output, where each start of the server begins a new chain.

`otel`: `endpoint` (OTLP/HTTP collector) and `service_name`. Traces only; metrics stay on Prometheus. The `otel` build
feature is on in the image and the release binary. A binary built without it that is given an endpoint exits with
code 2 instead of ignoring it.

`reload`: see [Policy reload](#policy-reload).

## Authentication

Every API route needs credentials unless you say otherwise. **The default is closed**: without an `auth` mode for a
route group the server refuses to start.

| Group | Routes | Scope |
|---|---|---|
| `decide` | `/v1/*`, `/access/v1/*` (AuthZEN), `/health/*` of the library | `decide` |
| `write` | `/admin/v1/*` | `write` |
| `metrics` | `/metrics` | `metrics` |

`/healthz` and `/readyz` never need credentials. The optional Envoy gRPC listener (off by default) does not
authenticate: only Envoy should reach it.

**Pre-shared keys** (`api_key`): send `Authorization: Bearer <secret>` or `X-API-Key: <secret>`. Each key has an `id`
(logged, and used as the actor of a governed write), `scopes`, and exactly one of `sha256` (hex of the secret, 64
characters), `secret_env` or `secret_file`. Comparison is constant time.

```toml
[[auth.keys]]
id = "billing"
sha256 = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
scopes = ["decide"]
```

**OIDC / JWT** (`jwt`): the bearer token is verified against the keys at `jwks_url` (cached for `jwks_ttl_secs`, and
refetched once when an unknown `kid` shows up, at most once in a short interval). While the issuer cannot be reached the
last key set counts for `jwks_max_stale_secs` more (default `3600`; `0` for none), and then every token is refused. The
`iss` and `aud` claims must match, `exp` and `nbf` are checked with `leeway_secs`, and the scopes come from the
`scope_claim` (default `scope`; a space separated string or an array). The token needs `strig:decide`, `strig:write`
or `strig:metrics` (configurable). The actor of a governed write is the `sub` claim. Only the algorithms you list are
accepted (default `RS256`); the `alg` of the token header must be in that list, and `none` is not an algorithm the
server knows.

**Both** (`any`) accepts a key or a token.

**No authentication** (`none`) needs `auth.allow_unauthenticated = true` (or `--allow-unauthenticated`) and logs a
warning at start. The write API never accepts `none`. The metrics group, when unset, is open on `admin_listen` (keep
that listener inside the cluster) and follows `decide` otherwise.

Failure is closed: a malformed header, an unknown key, an expired token, a missing scope and a JWKS that
was never fetched, or not for longer than the tolerance above, all answer `401` or `403` and never allow.

## Stores

| Store | Holds | Notes |
|---|---|---|
| `memory` | grants, tuples and roles in the process | writes live until the process ends, and a policy reload keeps them (see [Policy reload](#policy-reload)); one instance only |
| `postgres` | grants, tuples, roles | the tables of `strig-postgres`; several instances share them |
| `redis` | grants, tuples, roles | `RedisStore` of `strig-redis`; the key schema is in its documentation |

Several instances behind one load balancer share a Postgres or Redis store. An instance sees a change made by
another at its next poll (`poll_ms`). Writes also publish a notice on the channel, for other consumers; the server does
not listen to it.
`x-strig-min-revision` on a decision request waits for the instance to reach a revision, so a client can read its own
write.

The server is not ready (`/readyz` answers `503`) until the policy and the store are both loaded.

When the store goes away, or does not answer for 10 seconds past a poll, the server keeps deciding over the last data it read, `/readyz` answers `503`, and it
reconnects by itself. Until then a change made elsewhere, a revocation included, does not reach it, so route by
readiness.

## Write API

Off by default. Turn it on with `write.enabled = true` and an `auth.write` mode. It sits on a separate permission
(`write` scope) from the decision routes, so a service that decides cannot change grants.

| Method and path | Body | Effect |
|---|---|---|
| `POST /admin/v1/grants` | a grant | add a grant; an `id` that already exists is refused with `422` |
| `DELETE /admin/v1/grants/{id}` | | remove a grant; an `id` that does not exist is refused with `422` |
| `POST /admin/v1/tuples` | a tuple | add a relation tuple, or replace the condition and expiry of the one with the same object, relation and subject |
| `DELETE /admin/v1/tuples` | a tuple | remove the tuple with that object, relation and subject, whatever its condition and expiry |
| `POST /admin/v1/roles` | `{ "subject": ..., "role": ... }` | assign a role; `role` is a role assignment (`{ "role": "editor" }`, with optional `scope`, `validFrom` and `validUntil`). It counts in decisions only with [`store.use_roles`](#stored-roles) |
| `DELETE /admin/v1/roles` | `{ "subject": ..., "role": ... }` | revoke a role; governance judges it against the roles listed in the `subject` of the body, or against the stored ones with `store.use_roles` |
| `GET /admin/v1/roles/{kind}/{id}` | | the roles stored for a subject |
| `GET /admin/v1/roles` | | every stored role with its subject: `{ "roles": [{ "subject": { "kind", "id" }, "role": ... }] }` |

Grant and role changes are judged by the governance rules of the loaded policy, over the data as it is when the write lands,
inside the store's own lock, so two writers cannot each pass on stale data. The actor is the key `id` or the token
`sub`. Tuple writes are neither judged nor audited: whoever holds the `write` scope can add or remove any tuple. Answers:

- `200 { "applied": true|false, "revision": "strig@N" }`; `applied: false` means nothing changed (for example, a tuple
  delete that matched no stored tuple).
- `408` with `error.code` `body_timeout` when the body does not arrive in time.
- `400` with `error.code` `unknown_field` when the body has a field that is not part of the grant, tuple or role: a
  misspelled `validUntil` is an error, not an access without an end.
- `422` with `error.violations` (`invariant`, `message`) when governance refuses.
- `503` when the store cannot complete the write, or when the server cannot read the store back after it. In the second
  case, and when the store stopped answering, the change may have been applied: read before you retry.

Audit records go to `audit.path` or standard output.

The policy itself is not written through the API; change it through a [reload source](#policy-reload).

### Stored roles

By default the roles in the store are only kept for the caller: the decision routes and governance do not read them.
Read them with `GET /admin/v1/roles/{kind}/{id}` and send them in `subject.roles`.

With `store.use_roles = true` they take part:

- **Decisions.** A subject holds the stored roles of its `kind` and `id` **besides** the ones in the request, in
  `/v1/check`, `/v1/list`, AuthZEN and Envoy. They add up, so revoking a stored role does not take away one the caller
  still sends. A stored role brings its `deny` grants too. `/v1/who` and `/v1/access` keep answering in roles, and an
  AuthZEN subject search does not name who holds one.
- **Role changes.** Governance judges them over the `kind`, the `id` and the stored roles of the subject. It does not
  read the roles, principals or attributes in the body, as a claim there proves nothing. The store keeps one assignment
  per role and scope, so a revoke takes the stored one, whatever its window. Assigning it again with a window that
  leaves out part of the old one is judged as taking the old one away and then giving the new one, and both have to
  pass: with `no_lockout`, for example, the window of the only administrator cannot be shortened. When the first of the
  two is refused, the audit has it as a `revoke_role`. Assigning it again in the same terms is refused with `422`.
- **Whoever writes.** A stored role never gives the writer a right: a rule that asks the actor for a permission does not
  count it. It does count against them: `no_self_management` refuses a change to a grant of a role they hold.

Three limits remain. A change to a **grant** is not judged against the stored roles of the people it reaches: giving a
permission to `role maker` does not look for who holds `maker` in the store. And `no_lockout` counts the members the
policy lists, not the stored ones. Of the principals, role changes count only `authenticated`, and only for subjects of
kind `user`: a clash that comes from a grant to another principal is not seen.

It is off by default because turning it on gives effect to every role already stored, including those written while
nothing read them. Before turning it on, review them with `GET /admin/v1/roles`; every instance that shares the store
needs the same value. With `redis` the roles are found with a `SCAN` of the whole database each time the data is read
and on each grant or role change, so give Strig a database of its own. A change is judged again when another write lands
in the meantime, and answers `503` after 16 attempts: retry it.

## Contextual tuples

`POST /v1/check` (each check of a batch too), `/v1/list`, `/v1/who` and `/v1/access` take an optional `contextualTuples`
array: relation tuples, in the same JSON as the tuples of the write API, that hold for that one request.

```sh
curl -s localhost:8080/v1/check -H 'content-type: application/json' -d '{
  "subject": {"kind": "user", "id": "ana"}, "permission": "doc.read",
  "resource": {"path": [{"kind": "doc", "id": "d1"}]},
  "contextualTuples": [{"object": {"kind": "doc", "id": "d1"}, "relation": "viewer",
                        "subject": {"object": {"kind": "user", "id": "ana"}}}]}'
```

- A contextual tuple with the identity of a stored one (object, relation, subject) replaces it, condition and expiry
  included. Among contextual tuples with one identity the last wins.
- They are never written to the store (memory, Postgres or Redis) and no other request sees them.
- **Send them only from your own application code, never from an end user's input.** One that replaces a stored tuple
  can lift a ban, and the server does not authenticate who sits behind its callers.
- `limits.max_contextual_tuples` (default 100) caps them per request, per check in a batch. Past it, or with a tuple that
  does not parse, the answer is `400 invalid_request`.
- The AuthZEN routes do not take them. The `context` of an AuthZEN request becomes `env` attributes whole, so reserving
  a key for tuples would change the meaning of requests that already use it.

## Policy reload

The loaded policy is replaced atomically. A new policy is parsed and built **before** the swap; if it is invalid, the
previous one stays, the error is logged, and `strig_policy_last_reload_ok` goes to `0` until a valid one loads.
Decisions in flight finish on the policy they started with.

Grants and tuples written in the policy files are the initial data of the store. With `postgres` and `redis` they are
written only when the store is empty, so a later edit to them in the files does not take effect: change them through the
store or the write API.

With `memory` each reload takes the grants and tuples of the files again and keeps what the write API did:

- A grant or a tuple written through the API stays. Once the files carry the very same entry, the files own it, and
  taking it out of them removes it.
- An entry of the files that was removed or replaced through the API stays that way while the files carry it unchanged.
  Once the files drop a removed entry, the removal is forgotten: if the entry returns to the files later, it applies.
- If the files bring another version of an entry the API wrote or removed (the same grant `id`, or the same object,
  relation and subject), the whole reload is refused as an invalid policy is, and the log names the entry: neither side
  is dropped in silence, since one can be a `deny` and the other the removal of an `allow`. Leave the entry out of the
  files, or make the API agree with them: remove what it wrote, or write what it removed.

The log has a warning for each write the files take over and each removal that is forgotten.

| Source | Config | How it notices |
|---|---|---|
| directory or file | `policy.dir` / `policy.file`, `reload.watch_secs` (default 5, `0` turns it off) | the contents of the files |
| git | `reload.git`: `url`, `reference` (default `main`), `path`, `workdir`, `poll_secs` (default 30) | the contents of the files at the reference |
| S3 | `reload.s3`: `bucket`, `key`, `region`, `endpoint`, `workdir`, `poll_secs` (default 30) | the ETag (`If-None-Match`) |

`policy.file`/`policy.dir` and a remote source are exclusive.

- **git** runs the `git` program (`init`, `fetch --depth 1`, `checkout`), which the default image does not contain.
  Use the `-git` image variant. Credentials go in the URL or in the git configuration of the container.
- **S3** speaks the path-style API with Signature V4. Credentials come from `AWS_ACCESS_KEY_ID`,
  `AWS_SECRET_ACCESS_KEY` and optionally `AWS_SESSION_TOKEN`. There is no instance-metadata or IRSA lookup. The object
  is one policy file, stored under `workdir`.
- Remote sources need a writable `workdir`; the container root is read-only (the chart mounts one at `/var/lib/strig`).

## Health, readiness and metrics

| Path | Answer |
|---|---|
| `/healthz` | `200` while the process runs |
| `/readyz` | `200` once the policy and the store are loaded and the last store read worked, `503` otherwise |
| `/metrics` | Prometheus text |

| Metric | Type | Labels |
|---|---|---|
| `strig_http_requests_total` | counter | `method`, `route`, `status` |
| `strig_http_request_seconds` | histogram | |
| `strig_policy_reload_total` | counter | `outcome` (`ok`, `error`) |
| `strig_policy_last_reload_ok` | gauge | `1` when the files, as last read, are the policy in force; `0` when they could not be read or used |
| `strig_store_refresh_total` | counter | `outcome` |
| `strig_store_revision` | gauge | |
| `strig_write_total` | counter | `outcome` (`applied`, `unchanged`, `refused`, `error`) |

Alert on `strig_policy_last_reload_ok == 0` for longer than a few poll intervals, and on a rising
`strig_store_refresh_total{outcome="error"}`.

Shutdown: on SIGTERM or SIGINT the server stops accepting and answers requests in flight for up to
`shutdown_grace_secs`, then exits. Keep the pod's termination grace period above it.

## Container image

`ghcr.io/the-hades-organization/strig-server`, built for `linux/amd64` and `linux/arm64`, signed and attested like the
other release artifacts.

| Tag | Content |
|---|---|
| `X.Y.Z`, `latest` | distroless static, non-root (uid 65532), the binary only; a pre-release never moves `latest` |
| `X.Y.Z-git`, `latest-git` | the same plus the `git` program, for `reload.git` |

```sh
docker run --rm -p 8080:8080 \
  -v "$PWD/strig.toml:/etc/strig/strig.toml:ro" -v "$PWD/policy:/etc/strig/policy:ro" \
  -e STRIG_DECIDE_KEY=... ghcr.io/the-hades-organization/strig-server:X.Y.Z --config /etc/strig/strig.toml
```

Verify before you deploy: `gh attestation verify oci://ghcr.io/the-hades-organization/strig-server:X.Y.Z --owner The-Hades-Organization`.

## Docker Compose

`deploy/compose/docker-compose.yml` starts the server with Postgres, the example policy and a development key. Read the
comments at the top before using it anywhere but a laptop.

## Helm chart

`deploy/helm/strig-server` (experimental). `helm lint` and `helm template` run in CI.

```sh
helm install strig deploy/helm/strig-server \
  --set secret.values.STRIG_DECIDE_KEY=... \
  --set-file config=strig.toml
```

| Value | Default | Meaning |
|---|---|---|
| `replicaCount` | `2` | replicas (ignored when `autoscaling.enabled`) |
| `image.repository`, `image.tag`, `image.pullPolicy` | GHCR, chart `appVersion`, `IfNotPresent` | use `<version>-git` for `reload.git` |
| `config` | memory store, `api_key` | the TOML file |
| `policy` | one permission, no grants (denies everything) | policy files, name to content |
| `policyConfigMap` | `""` | an existing ConfigMap with the policy files |
| `secret.existingSecret`, `secret.values` | | environment variables from a Secret (`STRIG_DECIDE_KEY`, `STRIG_DATABASE_URL`, `AWS_*`) |
| `env` | `[]` | extra environment variables |
| `service.type`, `service.port`, `service.envoyPort` | `ClusterIP`, `80`, `0` | Service; `envoyPort` exposes the gRPC port |
| `resources` | 100m / 64Mi, limit 256Mi | |
| `terminationGracePeriodSeconds` | `30` | keep it above `shutdown_grace_secs` |
| `autoscaling.*` | off | HPA on CPU |
| `podDisruptionBudget.*` | on, `minAvailable: 1` | |
| `workdir.enabled`, `workdir.mountPath` | on, `/var/lib/strig` | writable directory for git and S3 sources |

The probes use `/healthz` (liveness) and `/readyz` (readiness), on the port of `admin_listen` when the config has it, as
the default one does (`8081`); `/metrics` is there too. `service.exposeAdmin=true` adds that port to the service, for a scraper that goes through it. The pod runs non-root with a read-only root
filesystem and no added capabilities. With `memory` and more than one replica each pod has its own writes: use
Postgres or Redis when `write.enabled` is on.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| Non-zero exit at start | the configuration or the policy was refused (run `--check`), or the store could not be reached (`--check` does not contact it) |
| `auth.decide: set a mode` | no authentication was chosen; set a mode, or `--auth-decide none --allow-unauthenticated` on purpose |
| `/readyz` turns `503` | the last read of the store failed; decisions continue on the last data read |
| `401` on every call | wrong secret, or the key lacks the scope of the route group |
| `403` with a valid token | the token has no `strig:decide` / `strig:write` scope, or the scope claim is named differently: set `jwt.scope_claim` |
| tokens refused after an IdP key rotation | the JWKS cache holds the old set for up to `jwks_ttl_secs`; an unknown `kid` forces one refetch |
| policy change does not apply | `strig_policy_last_reload_ok` is `0`: the new policy is invalid and the old one is kept; the log says why |
| `git: not found` | the default image has no git: use the `-git` tag |
| write answers `422` | a governance invariant refused the change; `error.violations` names it |
| a write is not visible on another instance | wait for the poll interval, or send `x-strig-min-revision: strig@N` with the revision the write returned |
| `otel` endpoint set and exit code 2 | the binary was built without the `otel` feature |
