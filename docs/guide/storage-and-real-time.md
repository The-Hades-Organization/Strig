# Exclusive resources, real time and Postgres

**English** · [Português (Brasil)](storage-and-real-time.pt-BR.md) · [README](../../README.md)

## Exclusive resources

With the `exclusive` feature, a resource can have one holder at a time. `Terms::new(priority, ttl_ms)` sets how strong the claim is and how long it lasts. A higher priority takes the resource over only when the claimant also holds `exclusive.preempt`. Permissions and time are checked by the same engine as any other decision.

```rust
let mut registry = ExclusiveRegistry::default();
let now = 0; // milliseconds since the Unix epoch, passed by the caller
let first = registry.acquire_checked(&engine, &ctx, &ana, &document, Terms::new(1, 60_000), now)?;
assert_eq!(first, Acquisition::Granted);

let second = registry.acquire_checked(&engine, &ctx, &bob, &document, Terms::new(9, 60_000), now + 10)?;
assert!(matches!(second, Acquisition::Preempted { .. }));
```

### Across processes

`ExclusiveRegistry::default()` keeps the leases in memory, so a resource is exclusive inside one process. To share it between instances, give the registry a store that decides atomically in the database:

```rust
// Postgres: run `migrate_with` first (schema version 4 adds `<prefix>_exclusive`).
let store = PgExclusiveStore::connect(&url, PgTables::default()).await?;
let mut registry = ExclusiveRegistry::new(store);

// Redis: every instance that shares the resource uses the same prefix.
let mut registry = ExclusiveRegistry::new(RedisExclusiveStore::new("redis://127.0.0.1/", "strig:exclusive")?);
```

Acquire, renew, release and the sweep (`expire`) are one atomic step in each store: a row lock in a transaction for Postgres, `WATCH`/`MULTI`/`EXEC` for Redis. Two instances racing for the same resource have exactly one winner. Both give the same answers as the in-memory store (`strig::exclusive_conformance::run` (feature `conformance`) is the battery every store passes), and whether a lease is active is always decided with the `now` you pass, never the clock of the database. In Redis the native expiry only reclaims memory, after the lease's lifetime plus a retention (one hour by default). The trait is synchronous: both stores block the caller for the round trip (use `spawn_blocking` inside an async task) and fail closed with a `StoreError` on a timeout or a lost connection. Postgres keeps its connection on a thread of its own, like `PgPendingStore`; Redis uses the synchronous connection of the `redis` crate with timeouts. Both crates have the `exclusive` feature, on by default. The JavaScript binding does not expose them yet.

## Real time

```text
grant change ──► Hub::publish ──► local sessions (SSE/WebSocket) and CapabilityCache
                      │
                      └─► Transport (Redis, Postgres, your own) ──► Hub on the other instances
```

```rust
let hub = Hub::builder()
    .transport(RedisTransport::new("redis://127.0.0.1/", "strig:changes")?)
    .build();
let _relay = hub.spawn_relay();

let cache = Arc::new(CapabilityCache::new(Duration::from_secs(30), 10_000));
hub.on_change(cache.clone());
let provider = EngineProvider::new(engine, my_grant_loader).with_cache(cache);
let realtime = strig_axum::Realtime::new(hub).with_provider(Arc::new(provider));
// in the routes: realtime.sse(subject, scopes) or realtime.websocket(upgrade, subject, scopes)
```

A change notice (`Change`) says what kind of change happened and on which step, without the grants. Receivers reload from their own source, so any transport can carry it.

A session watches scopes, that is, anchors such as `org:acme`. With a `CapabilityProvider`, it sends its client the capabilities (the permissions the subject holds) of each affected scope, and changes that arrive together are recomputed once. When the transport drops and comes back, or a client falls behind, the hub emits `Resync` and everything is reloaded.

| Transport | Crate | Notes |
|---|---|---|
| Redis | `strig-redis` | Pub/sub; publishing reconnects on its own. |
| Postgres | `strig-postgres` | `LISTEN/NOTIFY`. Call `strig_postgres::notify(&tx, channel, &change)` inside the transaction that writes the grant, and the notice goes out only on commit. TLS through `PgTransport::with_tls`. |
| Your own | | NATS, Kafka or any broker: implement `Transport` (`publish` and `subscribe`). |

The client protocol is JSON and identical over SSE and WebSocket. The server sends `hello`, `capabilities`, `change`, `resync`, `error` and `ping`; the client sends `watch`, `unwatch`, `refresh` and `refresh_at_least` (WebSocket only). For a web framework other than axum, forward the stream from `Session::open` and write each message with `ServerMessage::to_sse` or `to_json`.

### Reading your own writes

After a change, no instance and no client should decide from state older than it. Each accepted change gets a **revision**: an opaque, serializable text `scope@value` that only grows within a data scope (the scope names the data a counter orders, for example a tenant). The store hands it out: `Governance::with_revisions(Arc<dyn RevisionSource>)` for the memory and file stores (`MemoryRevisions`), or `strig_postgres::next_revision(&tx, "my_sequence", "tenant")` inside the transaction that writes the change, so the revision commits with it. `apply_revised` and `apply_with_impact` return it (`Revised`, `AppliedWithImpact::revision`), and `Change::with_revision` carries it on the notice.

```rust
let applied = governance.apply_revised(&engine, &actor, &grants, &mutation, None, &Attributes::new())?;
let revision = applied.revision.expect("a source was configured");   // "tenant@42"
// hand it to whoever reads next: a header, a cookie, the response of the write

let provider = EngineProvider::new(engine, loader)
    .with_cache(cache)
    .with_consistency(ConsistencyOptions::default().timeout(Duration::from_secs(1)));
// provider.evaluate_revised(&subject, &scope, Some(&revision)) reloads, or waits for the Change, up to the timeout
```

An instance that is behind reloads (or waits for the `Change`) until the timeout and, without getting there, **denies with its own reason**: `revision_not_reached`, `revision_scope_mismatch` (a token of another scope), `revision_untracked` (the source cannot tell its revision) or `source_unavailable`. It never decides from older state. The `CapabilityCache` remembers the revision of each entry (`get_at_least`, `insert_revised`).

- **Client protocol (version 2, additive).** `hello` carries `version`, `capabilities` carries the `revision` of the data the set was computed from, `change` carries the write's `revision`, and the client may send `refresh_at_least` with a revision; a scope that cannot be brought that far gets an `error` (`revision_not_reached`, ...), never an older set. Over SSE, which has no upstream channel, the client reconnects with `?min_revision=` and the endpoint passes it to the session.
- **Decision server.** `/v1` accepts the token in the `x-strig-min-revision` header on every route, and in the `min_revision` field of `check` and `check/batch`. A source behind it answers `503` with `revision_not_reached` (or `revision_mismatch` for another scope); the answers carry the `revision` they were made from. These refusals do not count against the client's circuit breaker. In Rust: `Client::check_at_least` and `check_batch_at_least`; `Snapshot::with_revision` on the source.
- **JavaScript.** `new PermissionClient({ ..., minRevision: 'tenant@42' })` or `client.requireRevision(rev)` after a write: until the capabilities reach it every decision denies (`client.behind()`, `client.revision(scope)`). The React and Angular bindings expose it: `useStrigStatus().behind` and `useRequireRevision()`, `StrigService.status().behind` and `requireRevision()`. `RemoteClient` takes `minRevision` in its options, per `check` or per `checkBatch(requests, { minRevision })`, sends the header, and denies an answer that does not prove the revision, so a server that ignores it cannot talk the client past it. `openSession` takes `revision` (what this instance has loaded) and `minRevision`.

### Limits on a session

A client that can open the real-time endpoint can send `watch`. A session keeps at most `SessionOptions::with_max_scopes` scopes (default 256, counting the ones it opened with); a `watch` past it gets an `error` with `too_many_scopes` and the rest of that batch is ignored. `with_scope_filter(|subject, scope| ...)` is the hook where the application authorizes the scopes a client asks to watch (the ones refused when the session opens are dropped, a refused `watch` gets `scope_not_allowed`): without it every scope is accepted, so check the tenant of the scope there. `with_min_revision` (and `Realtime::sse_at_least`) makes the SSE endpoint honor `?min_revision=`. An `error` never carries the text of the loader: it is the fixed code `source_unavailable`, and the detail goes to the log. Lower `WebSocketUpgrade::max_message_size` too, since a `watch` is small. `CapabilityCache` counts the changes it sees, and `EngineProvider` stores a set only if none arrived while it was loading, so a revoked grant is not put back by a slow load.

In JavaScript, `openSession` takes `maxScopes` (default 256), `scopeFilter` and `onError`, answers a message of the wrong shape with `invalid_message`, and handles one message at a time per session, so the newest data is the last the client receives. `PermissionClient` takes `idleTimeoutMs` (default 60000, `0` off): a connection silent for that long is dropped and reopened, the capabilities it held are forgotten, and `can()` denies until the new connection sends fresh ones. Set it above your server's heartbeat. On `source_unavailable` it also forgets the capabilities of every scope, denies, and asks again with a growing wait until the source answers. The session sends again the sets of the scopes that answered in the same pass, so one that keeps failing does not deny the others for good.

## Postgres storage

`strig-postgres` also keeps the data in Postgres: grants, ReBAC tuples, role assignments and pending requests, behind the same traits the engine already reads (`GrantSource`, `GrantIndex`, `TupleStore`, `TupleIndex`, `PendingStore`).

```rust
use strig_postgres::{PgPendingStore, PgStore, PgTables, connect, migrate_with};

let tables = PgTables::default().in_schema("authz")?.with_prefix("strig")?; // schema and names are yours
let client = connect(&url).await?;
migrate_with(&client, &tables).await?; // idempotent, versioned, safe on every boot

let store = PgStore::load(&client, tables.clone()).await?;
let grants = store.grants(); // GrantSource + GrantIndex, served from memory
let tuples = store.tuples(); // TupleStore + TupleIndex
let _follower = store.follow(hub.subscribe(), move || connect(&url), Duration::from_secs(1));
```

- **Why a snapshot.** The core does no IO and `GrantSource` is synchronous, so `PgStore::load` reads the tables and the engine is served from memory. A `Change` that names what changed (a grant by `id`, as `commit_mutation` does, or a tuple with `Change::for_tuple`) updates the snapshot with that one row, in well under a millisecond, whatever the size of the table; a `Resync`, a lagging receiver and a notice that names nothing reload the part they concern in full, as the recovery path. A notice carries no data, so one that arrives late or twice applies what the table holds now, and `PgStore::revision()` only moves forward; an apply that fails leaves the snapshot as it was. `PgStore::follow` does this for you. A store only exists loaded, so the engine never decides over an empty set that is missing a deny. If a reload fails the previous snapshot stays and `is_stale()` turns true: put it in your readiness probe. The snapshot holds every grant and tuple, so size it for that; about 600 bytes per grant and per tuple, 3 s of load per million of each, and 2.5 times that while a full reload runs (see `docs/benchmarks.md`). A `TupleStore` that cannot answer (a backend that loads on demand and whose query failed) returns the error from `try_visit`, and the check is denied instead of reading the gap as "no tuples".
- **Writing.** `put_grant`, `delete_grant`, `put_tuple`, `delete_tuple`, `assign_role` and `revoke_role` take a client or a transaction. `commit_mutation(&tx, channel, &mutation)` writes what a `Mutation` changes and sends its `NOTIFY` in the same transaction, so the notice goes out if, and only if, the change commits. Call `lock_governance(&tx)` first and read `all_grants(&tx)` inside the transaction, so two instances never judge a change against the same stale set.
- **Governance end to end.** Read the grants and the actor (`tables.subject(&tx, "user", id)` builds the `Subject` with its stored roles), run `Governance::apply`, then `commit_mutation` and commit. Other instances reload on the notice.
- **Roles.** `strig_roles` keeps the assignments per subject (role, optional scope, optional window). A subject read from it carries the `authenticated` principal when its kind is `user`.
- **Pending requests.** `PgPendingStore` is a `PendingStore` over a table, with the expiry in an indexed column (`due(now)` lists what `expire_due` closes). The trait is synchronous, so the store owns a connection on its own thread and each call blocks for one round trip: call it from `spawn_blocking` inside async code. A call that does not answer in time (10 s by default) is a `PendingError::Store`, which refuses, and `update` is one `UPDATE ... WHERE state = 'pending'`, so a request decided meanwhile by another process is never decided twice.
- **Migrations.** `migrate`/`migrate_with` embed the SQL, record each version in `<prefix>_migrations` and run in one transaction under an advisory lock. They are additive (`CREATE ... IF NOT EXISTS`); nothing drops or rewrites data. Schema and table names are validated as plain identifiers.

The tests run against a real Postgres when `STRIG_PG_URL` is set (see Development) and skip without it.
