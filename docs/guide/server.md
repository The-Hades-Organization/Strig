# Decision server and observability

**English** · [Português (Brasil)](server.pt-BR.md) · [README](../../README.md)

## Decision server and remote client

`strig-server` answers decisions over HTTP, for services that do not embed the engine.

```rust
let source = Arc::new(MemorySource::new(Snapshot::new(Arc::new(engine), grants)));
let router = DecisionServer::new(source).router();
let listener = tokio::net::TcpListener::bind("127.0.0.1:8080").await?;
axum::serve(listener, router).await?;
```

The router serves `POST /v1/check`, `/v1/check/batch`, `/v1/list`, `/v1/who` and `/v1/access`, plus `GET /health/live` and `/health/ready`. Grants come from a `DecisionSource`; `MemorySource` holds a `Snapshot` you can `replace`. Decisions use the server's clock. The full contract is in [`crates/strig-server/API.md`](../../crates/strig-server/API.md).

> **The server does not authenticate and has no rate limit.** `/v1/list`, `/v1/who` and `/v1/access` tell whoever reaches the port who can do what. Bind it to a private interface (the example uses `127.0.0.1`) and put it behind a gateway or a service mesh that authenticates the caller and limits the rate, as [`API.md`](../../crates/strig-server/API.md) describes.

**Contextual tuples on the server.** `check` (each check of a batch too), `list`, `who` and `access` take an optional `contextualTuples` array: relation tuples, with their condition and expiry, that hold for that request only. A contextual tuple with the identity of a stored one replaces it, and among contextual tuples with one identity the last wins; none is ever written to the store or seen by another request. They must come from your application's code, never from an end user's input, because one that replaces a stored tuple can lift a ban. `ServerConfig::with_max_contextual_tuples` (`limits.max_contextual_tuples` in the binary, default 100) caps them per request; past it the answer is `400 invalid_request`. The AuthZEN routes do not take them. See [`docs/server.md`](../server.md).

The client fails closed. Only a `200` counts as an answer: a timeout, a refused connection, a `503` or an unreadable body becomes `ClientDecision::Denied` with the reason, and a circuit breaker stops calling a server that keeps failing.

```rust
let config = ClientConfig::default()
    .with_timeout(Duration::from_millis(250))
    .with_breaker(BreakerConfig::default().with_failure_threshold(5).with_open_for(Duration::from_secs(10)));
let client = Client::http("http://127.0.0.1:8080", config);

let request = CheckRequest::new(Subject::user("alice"), "document.view", Resource::new("document", "d1"));
if client.check(&request).await.is_allowed() {
    // serve the document
}
```

### AuthZEN

`DecisionServer::new(source).with_authzen(AuthzenConfig::default())` also serves the [OpenID AuthZEN Authorization API 1.0](https://openid.net/specs/authorization-api-1_0.html) (Final, January 2026) next to `/v1`, so gateways and platforms that speak the standard query Strig with no adapter: `POST /access/v1/evaluation`, `/access/v1/evaluations` (with the three `evaluations_semantic`s), `/access/v1/search/subject`, `/access/v1/search/action`, `/access/v1/search/resource` (with a `ResourceCatalog`) and `GET /.well-known/authzen-configuration` (with an issuer). `subject.properties` become attributes, with `roles` and `principals` properties for roles and principals; the broader steps of the resource path come from a `path` property or from a `PathResolver` the server owns; `context` is `env`. It fails closed like `/v1`: a malformed request is a `400` (so is one whose attribute names, attribute count or nesting go past `with_max_attribute_key_bytes`, `with_max_attributes` and `with_max_attribute_depth`; 256 bytes, 1024 and 16 by default), a permission that is not in the catalog is `{"decision": false}`, and a server that cannot decide answers `500`. The mapping and what is left out are in [`crates/strig-server/API.md`](../../crates/strig-server/API.md#authzen-authorization-api).

```rust
let config = AuthzenConfig::default()
    .with_issuer("https://pdp.example.com")?
    .with_path_resolver(Arc::new(MyOrgTree));
let router = DecisionServer::new(source).with_authzen(config).router();
```

### Envoy

With the `envoy` feature (off by default, no `tonic` or `prost` without it), `DecisionServer::envoy_service(EnvoyConfig)` serves Envoy's External Authorization (`envoy.service.auth.v3.Authorization/Check`, gRPC) over the same source as the HTTP routes, so a service mesh or a gateway built on Envoy asks Strig before it forwards a request. A declarative `EnvoyConfig` maps the request: the subject comes from a header or from the filter metadata (for example the claims `jwt_authn` validated), each method and path pattern asks one permission, and the resource is a template over the path parameters. `OK` on an allow; `PERMISSION_DENIED` with HTTP 403 on a deny, a path no rule covers, a missing subject, a source that is down or a deadline that passed, with an optional fixed `x-strig-reason`. A path with dot segments or encoded separators matches nothing. See [`crates/strig-server/API.md`](../../crates/strig-server/API.md#envoy-external-authorization-grpc-feature-envoy) and [`examples/envoy.yaml`](../../crates/strig-server/examples/envoy.yaml).

```rust
let envoy = EnvoyConfig::default()
    .with_subject_header("x-user")?
    .with_route("GET", "/healthz", RouteRule::public())?
    .with_route(
        "GET,HEAD",
        "/documents/{id}",
        RouteRule::require("document.view", ResourceTemplate::new("document", "{id}")),
    )?;
let service = DecisionServer::new(source).envoy_service(envoy);
service.serve(TcpListener::bind("127.0.0.1:9191").await?, shutdown).await?;
```

Hardening of the mapping: a path segment with a `;` (a path parameter, raw or encoded, `..;` included) matches no route by default, because some upstreams (Tomcat, Spring) drop it and would serve another path; `with_path_params(PathParams::Strip)` strips it as they do, and `..;x` stays a dot segment. Literals match exactly; `with_case_insensitive_paths(true)` is for an upstream that ignores case. Roles can come from the filter metadata with `with_roles_metadata("envoy.filters.http.jwt_authn", ["payload", "roles"])` (a list of strings or one string): then the roles header is never read and a missing claim means no roles. If you use the roles header, remove `x-user` and `x-roles` from the request before the JWT filter (some Envoy versions append to a header instead of replacing it). The decision server also caps the requests that wait for a `min_revision` (`ServerConfig::with_max_revision_waiters`, default 64): past it, with the data still behind, the answer is `503 overloaded` at once. `Client::check_at_least` and `check_batch_at_least` deny an answer whose `revision` does not prove the one required.

## Running the server

You do not have to write a `main` to run the decision server. `strig-server` is a binary with a TOML configuration, an authenticated write API, `/healthz`, `/readyz` and `/metrics`, policy reload and graceful shutdown, shipped as a container image and a Helm chart (both **experimental**, see [docs/versioning.md](../versioning.md)).

```sh
cargo build --release -p strig-serverd   # target/release/strig-server
strig-server --config strig.toml --check # validates the file and the policy, reports every problem
strig-server --config strig.toml
```

```toml
[policy]
dir = "/etc/strig/policy"          # a .strig file, a JSON spec, or a directory; watched for changes

[store]
kind = "postgres"                  # "memory" | "postgres" | "redis"; the URL is STRIG_DATABASE_URL

[auth]
decide = "api_key"                 # no mode, no start; "none" needs allow_unauthenticated = true

[[auth.keys]]
id = "app"
secret_env = "STRIG_DECIDE_KEY"
scopes = ["decide"]
```

Authentication is closed by default and per route group (decision, write, metrics): pre-shared keys or OIDC/JWT with a cached JWKS. The optional Envoy gRPC listener (off by default) does not authenticate: only Envoy should reach it. The write API (`/admin/v1`) is separate and off by default; grant and role changes are judged by the governance rules and audited, and tuple writes are not. A new policy from a directory, a git repository or an S3 object is validated before it replaces the old one; an invalid one keeps the previous policy and shows in `strig_policy_last_reload_ok`. The image is `ghcr.io/the-hades-organization/strig-server` (`linux/amd64` and `linux/arm64`, distroless, non-root; a `-git` tag adds `git` for the git source), and the chart is `deploy/helm/strig-server`. The runbook, with the full configuration schema, is [docs/server.md](../server.md).

## Observability

Every crate has an optional `tracing` feature, off by default. It adds spans through [`tracing`](https://docs.rs/tracing) and metrics through the [`metrics`](https://docs.rs/metrics) facade, so you pick the backend: Prometheus, OpenTelemetry or your own recorder. The features chain (`strig-sync/tracing` turns on `strig/tracing`, `strig-postgres/tracing` and `strig-redis/tracing` turn on `strig-sync/tracing`, `strig-server/tracing` turns on `strig/tracing`).

```toml
strig = { version = "1.2", features = ["tracing"] }
strig-server = { version = "1.2", features = ["tracing"] }
```

With the feature off nothing is compiled in: the instrumented entry points are the plain calls. With it on and no subscriber or recorder installed, a decision costs about 110 ns more (`decide/simple`: 518 ns off, 630 ns on, against 517 ns before the feature existed; the bigger operations are within noise). The core still does no IO and still compiles to WebAssembly with and without the feature; there the decision latency histogram is not recorded, because `std::time::Instant` is not available on `wasm32-unknown-unknown`. The JavaScript binding is not instrumented yet.

**No personal data.** A metric label is one of: operation, permission (only a permission the catalog knows; anything else is `unknown`), effect, reason kind, invariant name, step, outcome, status, change kind, transport name, route, error code, breaker phase. Never a subject id, a resource id, an attribute or a request body, and spans carry the same fields. Tests in each crate run a scenario with recognizable ids and fail if one shows up in a label or a span. An invariant you write labels the metric with the name you gave it, so keep it a constant.

A decision a custom invariant or override makes while governance judges a change belongs to that change: only the outermost operation on a thread feeds the metrics, so `strig_decisions_total` counts what your application asked for. Spans nest either way.

| Metric | Type | Labels |
|---|---|---|
| `strig_decisions_total` | counter | `operation` (`decide`, `explain`), `effect`, `reason`, `permission` |
| `strig_decision_duration_seconds` | histogram | `operation` |
| `strig_query_duration_seconds` | histogram | `operation` (`list`, `who_can`, `who_can_on`) |
| `strig_mutations_total` | counter | `outcome` (`applied`, `refused`) |
| `strig_mutation_violations_total` | counter | `invariant` |
| `strig_approvals_total` | counter | `step` (`propose`, `approve`, `reject`, `expire`), `outcome` |
| `strig_audit_writes_total` | counter | `status` (`written`, `pending`, `dropped`, `refused`) |
| `strig_audit_pending` | gauge | none (depth of the retry queue) |
| `strig_audit_write_failures_total` | counter | none |
| `strig_audit_dropped_total` | counter | none |
| `strig_sync_changes_total` | counter | `kind`, `direction` (`published`, `received`) |
| `strig_sync_publish_errors_total` | counter | `transport` |
| `strig_sync_sessions_open` / `strig_sync_sessions_opened_total` | gauge / counter | none |
| `strig_sync_resyncs_total` | counter | `reason` (`reconnect`, `lagged`, `notice`) |
| `strig_sync_transport_reconnects_total` | counter | `transport` |
| `strig_sync_transport_failures_total` | counter | `transport`, `stage` (`subscribe`, `stream`) |
| `strig_server_requests_total` | counter | `route`, `status` |
| `strig_server_request_duration_seconds` | histogram | `route` |
| `strig_server_errors_total` | counter | `code` |
| `strig_client_calls_total` | counter | `route`, `outcome` |
| `strig_client_call_duration_seconds` | histogram | `route` |
| `strig_client_breaker_transitions_total` | counter | `to` (`closed`, `half_open`, `open`) |
| `strig_client_breaker_state` | gauge | none (`0` closed, `1` half open, `2` open) |

| Span | Where | Fields |
|---|---|---|
| `strig.decision` | `decide`, `check`, `explain` | `operation`, `permission`, `effect`, `reason` |
| `strig.query` | `list`, `who_can`, `who_can_on` | `operation`, `permission`, `kind` |
| `strig.governance.apply` | `Governance::apply` and `GovernanceAt` | `outcome` |
| `strig.approval` | `propose`, `approve`, `reject`, `expire_due` | `step`, `outcome` |
| `strig.audit.write` | each audit record sent to the sink | `mode` |
| `strig.sync.publish`, `strig.sync.relay`, `strig.sync.session` | hub publish, transport relay, one client session | `transport` on publish |
| `strig.postgres.publish`, `strig.postgres.subscribe`, `strig.postgres.store.load`, `strig.postgres.store.reload`, `strig.postgres.store.commit_mutation`, `strig.redis.publish`, `strig.redis.subscribe` | the transports | none |
| `strig.server.request`, `strig.client.call` | the decision server and its client | `route`, `status` or `outcome` |

Events (a dropped audit record, a lost `LISTEN` connection, a breaker changing phase) go out at `warn` or `info`. Decision and query spans are `debug`, the rest `info`.

[`crates/strig-server/examples/otlp.rs`](../../crates/strig-server/examples/otlp.rs) exports both over OTLP/HTTP with `tracing-opentelemetry` and `metrics-exporter-opentelemetry`:

```bash
OTEL_EXPORTER_OTLP_ENDPOINT=http://localhost:4318 cargo run -p strig-server --features tracing --example otlp
```
