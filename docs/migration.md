# Migration guide

What to change in your code when you upgrade, release by release. The newest release comes first. The
[changelog](../CHANGELOG.md) lists every change; this page shows the before, the after and the step for the ones that
need action. The rules for what counts as breaking are in [versioning.md](versioning.md).

## 1.1.0 → 1.2.0

Nothing in the Rust, JavaScript, Python, Go or Java API needs a change. Two things to know if you run `strig-server`:

- **Memory store and policy reloads.** Grants and tuples written or removed through the write API now stay after a reload.
  If the files bring another version of an entry the API wrote or removed, the reload is refused, the policy in force
  stays, and `strig_policy_last_reload_ok` goes to `0`. The log names the entry. The files take over in two cases, both
  with a warning in the log: once they carry the very entry the API wrote, taking it out of them removes it, a `deny`
  included; and once they drop an entry the API removed, bringing it back makes it apply again. See
  [Policy reload](server.md#policy-reload).
- **Stored roles.** They keep having no effect on decisions. To use them, review what is stored with
  `GET /admin/v1/roles` and set `store.use_roles = true`. See [Stored roles](server.md#stored-roles).

The VS Code extension needs VS Code 1.91 or newer.

## 1.0.2 → 1.1.0

### An access with an end is handed out with an end

`NoEscalation` refuses a grant or a role assignment that would outlast the actor's own hold on the permission. What to
do: give it a `valid_until` (`validUntil`) no later than the actor's, or have it granted by someone who holds the
permission without an end. Lifting a `deny` follows the same rule, for its window and its condition: whoever holds the
blocked permission for a time, or under a condition, cannot lift one that would outlast it or that lacks the condition.
A `deny` on the actor that starts later counts as the end of what they hold.

### A `deny` through a relation applies when its tuple cannot be told

A tuple whose condition misses an attribute, or that has an expiry in a context without an instant, now counts for a
`deny` grant. What to do: send the attributes the conditions read, and the instant (`Context::at`).

### Roles in the JSON store belong to a kind

Roles stored by id alone now hold for subjects of kind `user` only. No data is moved or lost. If an id belonged to
another kind:

```js
await store.setRoles({ kind: 'service', id: 'ci' }, store.rolesOf('ci'));
await store.setRoles('ci', []); // unless a user has that id too
```

The file becomes version 2, which earlier releases refuse (`STORE_VERSION`): update every process that opens it first.
Code that persists `roleDelta` itself should pass `{ kind: delta.subjectKind, id: delta.subjectId }`.

### A pending store of your own undoes a failed `persist`

`Approvals`, `Elevations.approve` and a break-glass `Elevations.request` (JavaScript) now record the step before
`persist` runs. If your application has its own `PendingStore`, implement the two new optional methods, `reopen` and
`retract`, which take the record back when `persist` throws. Without them the request stays decided with nothing
applied, and trying again answers `NOT_PENDING`. The stores of the package have both.

### The Go module needs Go 1.25

Update Go before the module. The API and the decisions do not change.

### `strig-server`

- A write with an unknown field answers `400 unknown_field`. Correct the name.
- A policy in JSON with an unknown field in a grant or a tuple is refused at load.
- The default config of the Helm chart sets `admin_listen`, so `/healthz`, `/readyz` and `/metrics` move from the `http`
  port to the `admin` one (`8081`). Point your scraper there (`service.exposeAdmin=true` if it goes
  through the service), or remove the key. A `config` of your own does not change.
- A token is refused before its `nbf`, and every token once the key set could not be read for `jwks_max_stale_secs`
  past `jwks_ttl_secs`.
- Audit records have the `forensic` level, with a hash chain, in `audit.path` and on standard output: they now carry
  the whole actor, attributes included. Start a new file to have it verify from the first line: the records of earlier
  versions have no hash.
- `audit.path` is read at start to continue the chain. The process needs read permission on it, a last record that is
  not JSON stops the start, and each instance needs a file of its own.
- An idle HTTP/1.1 connection is closed after 75 seconds. Give a proxy in front a shorter idle time for its upstream
  connections, so that it does not reuse one being closed.
- One Postgres operation has `store.postgres.timeout_ms` (30 seconds) to end, and reading every grant and tuple is one.
  Raise it if the first load of a large base takes longer.

## 0.10 → 1.0

The public API is frozen from `1.0.0` (see the promise in [versioning.md](versioning.md)). This is the last
release that breaks the API before a new major. Rust code that names the types below needs an edit. The JavaScript package, the
Python, Go and JVM bindings, the JSON formats, the policy language, the stored data and the audit hash need no code edit, but
the stricter checks in [Behavior that is stricter](#behavior-that-is-stricter) can turn an input that passed before into a deny or an error.

### Default strategy is deny-overrides

Until now, an engine with no strategy chose `MostSpecific`: the grant closest to the resource decided, so an `allow` on
a project could reopen what a `deny` on the organization closed. The default is now `DenyOverrides`: any applicable
`deny` wins, at any step, as in IAM and Cedar. It applies to the Rust builder, to a DSL or JSON spec with no
`strategy`, to `strig-server` and to the Node, wasm, Python, Go and JVM bindings, and to `explain`, `why_not`,
`capabilities` and `list`, which follow the engine's strategy.

To keep the old behavior, name it in one line:

```rust
let engine = Engine::builder(catalog).strategy(MostSpecific).build()?;
```

```text
strategy = most_specific                    # DSL, Blocks
strategy most_specific                      # DSL, Rules
{ "strategy": "most_specific" }             # JSON spec
```

`strig lint` reports `L010` (`shadowed-deny`) for a policy that keeps `most_specific` and has a `deny` a narrower `allow`
overrides: those are the decisions that differ between the two strategies. An audit record or a stored decision made
before the change keeps `strategy: "most_specific"` in its reason; the policy hash does not change for a spec that
already declared its strategy.

### Rust: growing enums and result structs are `#[non_exhaustive]`

Every public enum that can gain a variant (the error enums such as `EngineError`, `GrantError`, `SpecError`,
`PendingError`, `AuditError` and `QueryError`, and `Condition`, `Operand`, `Reason`, `Rewrite`, `Value` and
`MutationKind` among others) and the structs the library returns (`Decision`, `Explanation`, `WhoCan`, `CheckAnswer`,
`AuditStats`, `Violation`, `Materialized` and similar) can now grow without a major version.

**Before.**

```rust
match builder.build() {
    Ok(engine) => use_it(engine),
    Err(EngineError::UnknownPermission(p)) => reject(p),
}
```

**After.** Add a catch-all arm that fails closed, and `..` when you destructure a result struct.

```rust
match builder.build() {
    Ok(engine) => use_it(engine),
    Err(EngineError::UnknownPermission(p)) => reject(p),
    Err(_) => reject_unknown(),
}
let Decision { effect, .. } = decision;
```

A result struct can no longer be built with a literal outside the crate that defines it: get one from the API that
produces it. Structs you build to feed the library are `#[non_exhaustive]` too; see the next section.

`Effect`, `PendingStatus`, `TupleSubject`, `Mutation` and `SubjectMatcher` stay exhaustive on purpose: a store or
caller must handle every variant, so a new one is a major change.

### Rust: input structs are `#[non_exhaustive]` and built with a constructor

The structs you build to configure or feed the library can no longer be built with a literal, nor with
`..Default::default()`, outside their crate. Required fields go in `new(...)`, optional ones in `with_*`, and
configuration structs keep `Default`. Reading a field is unchanged, and so is assigning one on a value you own. A
pattern that destructures one needs `..`. `Review` is now `Copy`, so `review.with_now(t)` and
`review.with_current(&grants)` replace `Review { now: t, ..review }`. A store implemented outside this repository builds
what it returns the same way (`Lease::new`, `Review::new`).

| Struct | Before | After |
| --- | --- | --- |
| `Review` | `Review { engine, current, tuples: None, now, meta }` | `Review::new(engine, current, now, meta)`, `.with_tuples(store)` |
| `Proposal` | `Proposal { actor, mutation, before, after, tuples: None, now: None }` | `Proposal::new(actor, mutation, before, after)`, `.with_tuples(store)`, `.with_now(now)` |
| `EvalContext` | `EvalContext { subject, resource, env }` | `EvalContext::new(subject, resource, env)` |
| `CapabilitySet` | `CapabilitySet { subject, grants }` | `CapabilitySet::new(subject, grants)` |
| `Lease` | `Lease { resource, holder, priority, acquired_at, expires_at }` | `Lease::new(resource, holder, priority, acquired_at, expires_at)` |
| `ExclusivePermissions` | `ExclusivePermissions { hold, preempt }` | `ExclusivePermissions::new(hold, preempt)` |
| `Resource` | `Resource { path, attrs: Default::default() }` | `Resource::from_path(path)`, or `Resource::new(kind, id).within(..)` |
| `Anchor` | `Anchor { kind, id }` | `Anchor::new(kind, id)` or `Anchor::kind_only(kind)` |
| `RoleAssignment` | `RoleAssignment { role, scope, valid_from, valid_until }` | `RoleAssignment::new(role)` or `::in_scope(role, scope)`, `.valid_from(t)`, `.valid_until(t)` |
| `OverrideSpec` | `OverrideSpec { rule, except }` | `OverrideSpec::new(rule).with_except(except)` |
| `RetryPolicy` | `RetryPolicy { capacity: 500, ..RetryPolicy::default() }` | `RetryPolicy::default().with_capacity(500)`; also `with_base_delay_ms`, `with_max_delay_ms`, `with_on_drop` |
| `Note` | `Note { text, anchor, origin }` | `Note::new(text, anchor, origin)` |
| `NoteAnchor` | `NoteAnchor { element, placement }` | `NoteAnchor::new(element, placement)` |
| `NoteOrigin` | `NoteOrigin { file, language, line, column, field }` | `NoteOrigin::new(file, language, line, column)`, `.with_field(field)` |
| `import::openfga::Options` | `Options { model_file, ..Options::default() }` | `Options::default().with_model_file(..)`, `.with_tuples_file(..)` |
| `import::casbin::Options` | `Options { actions, ..Options::default() }` | `Options::default().with_actions(..)`, `.with_model_file(..)`, `.with_policy_file(..)` |
| `SessionOptions` (`strig-sync`) | `SessionOptions { heartbeat: None, ..Default::default() }` | `SessionOptions::default().with_heartbeat(None)`, `.with_buffer(n)` |
| `WindowColumns` (`strig-postgres`) | `WindowColumns { effect, ..Default::default() }` | `WindowColumns::default().with_effect(..)`; also `with_valid_from`, `with_valid_until`, `with_allow_effect` |
| `ListRequest` (`strig-server`) | `ListRequest { subject, permission, kind, layout, resources, env, at }` | `ListRequest::new(subject, permission, kind)`, `.with_layout(..)`, `.with_resources(..)`, `.with_env(..)`, `.with_at(..)` |
| `RawResponse` (`strig-server`) | `RawResponse { status, body }` | `RawResponse::new(status, body)` |

### Behavior that is stricter

These checks fail closed. No API changes; an input that used to pass can now be refused.

| Area | What changed | What to do |
|---|---|---|
| Default strategy | An engine, DSL or JSON spec with no `strategy` is now `deny_overrides`: an applicable `deny` wins at any step | Name `MostSpecific` (`strategy most_specific`, `"strategy": "most_specific"`) wherever the old default was relied on; see [Default strategy](#default-strategy-is-deny-overrides) |
| Audit | `verify_chain` and the conformance report require the first record to open the chain (`ChainError::NotGenesis`); `verify_json_lines` requires each line to be the canonical form of its record (`ChainError::NonCanonical`) | Check a stretch of a trail with `verify_chain_anchored` or `strig audit report --anchor-start`; re-export a non-canonical line with the library |
| AuthZEN (`strig-server`) | Attribute names, their number and their nesting depth are bounded (256 bytes, 1024, 16) | A request over a bound is refused; raise it with `AuthzenConfig::with_max_attribute_key_bytes`, `with_max_attributes`, `with_max_attribute_depth` |
| ReBAC | Relation checks stop at a node budget (default 10000, `RebacError::BudgetExceeded`); the grant through the relation does not apply past it | Raise it with `EngineBuilder::max_relation_nodes` if a legitimate graph is cut |
| RFC 3161 | Timestamp tokens are verified strictly (strict DER, signer certificate, key usage, `pathLenConstraint`; `nameConstraints` is refused) | Re-issue a token that fails from an authority that satisfies the checks |
| Real-time sessions | A `watch` past the scope cap, a refused scope or a malformed message gets an `error` (`too_many_scopes`, `scope_not_allowed`, `invalid_message`); a failing loader answers `source_unavailable` | Handle these `errorCode` values as a deny (`PermissionClient` does this for `source_unavailable`); raise the cap with `SessionOptions::with_max_scopes` |
| Envoy | A path with a `;` segment matches no route | Set `PathParams::Strip` to match as before |
| Revisions | A request waiting for a `min_revision` past the waiter cap gets `503 overloaded`; `check_at_least` and `check_batch_at_least` deny an answer that does not prove the revision | Retry with backoff; no code change |
| `PermissionClient` | Drops a connection silent for 60 s and forgets its capabilities when a connection ends | None; it reconnects and reloads |

### Added, no action

- `strig::audit::AUDIT_FORMAT` (1) and `strig::dsl::DSL_SCHEMA` (5) are public constants.
- `dsl.run_tests` is in the `__all__` of the Python package.
- CI gates for the public Rust API (`cargo semver-checks`), the `.d.ts` and `.pyi` snapshots and the frozen fixtures.

## 0.10.0

Four changes break, all of them only for Rust code that names these types. The JavaScript package, the Python, Go and
JVM bindings, the JSON protocol, stored requests and records, and the audit hash need no edit. The types below are now
`#[non_exhaustive]` so that a field or variant added later is no longer a breaking change.

### Rust: `AuditAction` is `#[non_exhaustive]` and has `ElevationReview`

**Before.**

```rust
match record.action { AuditAction::Apply => .., AuditAction::Check => .. /* every variant */ }
```

**After.** An exhaustive `match` no longer compiles outside `strig`:

```rust
match record.action { AuditAction::Apply => .., AuditAction::Check => .., _ => .. }
```

**Step.** Add a `_ =>` arm to every `match` on `AuditAction`. `ElevationReview` is only written by
`Elevations::close_review`; in the JSON it is `elevation_review`, so add it to a closed list of `action` values in a
log consumer. Reading, serialising and comparing the values is unchanged. `PendingStore` has a new method, `annotate`,
with a default that refuses, so existing implementations still compile.

### Rust: `PendingRequest`, `Approved` and `AuditRecord` gain `impact` and are `#[non_exhaustive]`

**Before.**

```rust
let req = PendingRequest { id, author, change, status, expires_at, .. };
let AuditRecord { id, action, .. } = record;
```

**After.**

```rust
let req = PendingRequest::new(id, author, change).expiring_at(at).with_impact(impact);
let AuditRecord { id, action, .. } = record;
```

**Step.** Build a `PendingRequest` with `PendingRequest::new(..)` and its builders (`expiring_at`, `with_status`,
`with_impact`, `with_elevation`) instead of a struct literal. `Approved` (field `proposed_impact`) and `AuditRecord`
come from `Approvals` and the auditor, so only code that built them by hand changes. Add `..` to every pattern that
destructures any of the three. Stored requests and records without `impact` still load.

### Rust: `CatalogExport` gains `mutually_exclusive` and `conflicting_actions`; `Impact` gains `separation`

**Before.**

```rust
let export = CatalogExport { permissions, roles, .. /* every field */ };
let CatalogExport { permissions, roles } = export;
```

**After.**

```rust
let export = CatalogExport { permissions, roles, ..CatalogExport::default() };
let CatalogExport { permissions, roles, .. } = export;
```

**Step.** Build it with `CatalogExport { .., ..CatalogExport::default() }` or through `Catalog::export`, and put a `..`
in every pattern that destructures it. JSON and the bindings are unaffected: both fields are optional on read and
omitted when empty.

### Rust: revisions in `strig-sync` and `strig-server` types

`Change` (`strig-sync`), `Snapshot`, `CheckRequest`, `CheckResponse`, `BatchRequest` and `BatchResponse`
(`strig-server`) gain a `revision` (`min_revision` on the two requests). `ServerMessage` and `ClientMessage` gain
variants and fields (`ClientMessage::RefreshAtLeast`, `ServerMessage::Hello.version`,
`ServerMessage::Capabilities.revision`). All of them are now `#[non_exhaustive]`.

**Before.**

```rust
let change = Change { scope, kind, .. };
let req = CheckRequest { subject, permission, resource, env, at };
match message { ServerMessage::Hello { .. } => .., ServerMessage::Change(c) => .. /* every variant */ }
```

**After.**

```rust
let change = Change::new(kind, scope).with_revision(rev);
let req = CheckRequest::new(subject, permission, resource).with_env(env).at(at).with_min_revision(rev);
match message { ServerMessage::Hello { .. } => .., ServerMessage::Change(c) => .., _ => .. }
```

**Step.** Build values with the constructors and builders (`Change::new` and `with_revision`, `Snapshot::new` with
`with_revision` and `with_tuples`, `CheckRequest::new` with `with_env`, `at` and `with_min_revision`,
`BatchRequest::new`, `ServerMessage::hello` and `ServerMessage::capabilities` with `with_revision`) instead of struct
literals, add `..` to every pattern that destructures these structs and the two `ServerMessage` variants, and add a
`_` arm to every `match` on the two enums. Responses are built by the server, so only code that built them by hand
changes. The JSON protocol stays additive: every new field is optional and omitted when empty, and a peer that sends
none keeps working.

### Policies with separation of duties export `"schema": 5`

`DSL_SCHEMA` is now 5. A policy that uses `mutually_exclusive`, `conflicting_actions` or the `separation_of_duties`
invariant exports its canonical JSON with `"schema": 5`; a reader of an older schema refuses it instead of ignoring
a rule that denies. A policy without them still exports the schema it did before. Upgrade every reader of the exported
JSON (the JS package, `strig-cli`, other services) before you ship a policy that uses them.

### New, no action

Everything else in 0.10.0 is additive: the language server and VS Code extension, audit proofs (Merkle, RFC 3161),
`why_not`, change impact, `strig diff` and `strig lint`, the Casbin and OpenFGA importers, temporary elevation and
break-glass, separation of duties, recertification campaigns and revisions for reading your own writes.

## 0.9.0

One change breaks, and only for Rust code. The JavaScript package, the JSON spec and stored data need no edit.

### Rust: `Grant`, `PermissionDef`, `Request`, `CatalogError`, `GrantError` and `Verdict` are `#[non_exhaustive]`

Field permissions add `Grant::fields`, `PermissionDef::fields`, `Request::field` and new variants of `CatalogError`,
`GrantError` and `Verdict`. The types are now `#[non_exhaustive]` so that a field or variant added later is no longer
a breaking change.

**Before.**

```rust
let g = Grant { id, effect, subject, permission, target, condition, .. };
match verdict { Verdict::Candidate => .., Verdict::OutOfScope => .. /* every variant */ }
```

**After.** A struct literal and an exhaustive `match` on these types no longer compile outside `strig`:

```rust
let g = Grant::allow(id, subject, permission, target).when(condition);
let r = Request::new(subject, permission, resource).field("email");
match verdict { Verdict::Candidate => .., Verdict::OutOfScope => .., _ => .. }
```

**Step.** Build values with the constructors and builders (`Grant::allow`, `Grant::deny`, `Grant::new` and its chained
methods, `PermissionDef::new` and its builders, `Request::new` with `.field(..)`), and add a `_` arm to every `match`
on `CatalogError`, `GrantError` and `Verdict`. Nothing changes for a policy that does not use fields.

### Policies with fields export `"schema": 4`

`DSL_SCHEMA` is now 4. A policy that uses `fields` exports its canonical JSON with `"schema": 4`; a reader of an older
schema refuses it instead of reading a field-restricted grant as covering the whole resource. A policy without fields
still exports the schema it did before. Upgrade every reader of the exported JSON (the JS package, `strig-cli`, other
services) before you ship a policy with fields.

### New, no action

Everything else in 0.9.0 is additive: ORM adapters (`/prisma`, `/drizzle`, `/kysely`), Envoy External Authorization in
`strig-server` (`envoy` feature, off by default), policy tests and `strig-cli`, the Python package `strig-auth`, the
Go and JVM bindings over `strig-wasi`, and `allowedFields`/`explainFields`/`pickAllowed` in the JS binding.

## 0.8.0

Nothing breaks. Every change in 0.8.0 is additive and the defaults behave as in 0.7.0, so upgrading the crates and the
npm package needs no edit to your code, your policies or your stored data.

### New, no action: opt-in features

- **`tracing`** (feature of `strig`, `strig-sync`, `strig-postgres`, `strig-redis` and `strig-server`, off by default):
  spans through `tracing` and metrics through the `metrics` facade. With the feature off nothing is compiled in.
- **`conformance`** (feature of `strig`, off by default, not stable API): `strig::exclusive_conformance::run`, the
  battery to run against your own `ExclusiveStore`.
- **React and Angular** (`@the-hades-organization/strig/react` and `/angular`): `react` (18 or 19) and
  `@angular/core` (17+) are optional peers. Install them only if you import those subpaths.

### New, no action: Postgres and Redis storage

`PgStore`, `PgExclusiveStore` and `RedisExclusiveStore` are additions. `strig-postgres` migration v4 adds the
`<prefix>_exclusive` table; `migrate` is idempotent and additive, so run it as you already do. The `ExclusiveStore`
trait gained `acquire_lease`, `renew_lease`, `release_lease` and `remove_expired` with default bodies, so a store you
implemented keeps compiling and working. `PgQueryError` is `#[non_exhaustive]`; an exhaustive `match` already needs a
`_` arm.

### New, no action: AuthZEN in `strig-server`

`DecisionServer::with_authzen(AuthzenConfig)` is an addition. Without that call the server has no `/access/v1/*` or
`/.well-known/authzen-configuration` route, and `/v1` is unchanged. Call it only if you want to serve the OpenID
AuthZEN Authorization API next to `/v1`.

### New, no action: `checkMany` and `explainMany`

`engine.checkMany(ctx, requests)` and `engine.explainMany(ctx, requests)` decide a batch in one call. `check`,
`decide` and `explain` return the same results and throw the same errors as before; they only run faster for
plain-JSON requests.

## 0.7.0

### Rust: `ChainError` has two new variants

**Before.** `match error { Tampered { .. } => .., Broken { .. } => .., Unchained { .. } => .. }` was exhaustive.

**After.** `verify_chain_anchored` can also return `ChainError::AnchorMismatch` (the chain does not start at the known
anchor) and `ChainError::HeadMismatch` (it does not end at the published head). `verify_chain` itself returns the
same three variants as before.

**Step.** Add the two arms, or a `_ =>` arm that refuses the chain. `AuditError` and `AuditRecord` are unchanged, and
so are existing stored records and hashes.

### Rust: `Condition::TimeBetween` and `Condition::WeekdayIn` have a `tz` field

**Before.**

```rust
let c = Condition::TimeBetween { from: "09:00".into(), until: "18:00".into() };
if let Condition::WeekdayIn { days } = &cond { .. }
```

**After.** Both variants carry `tz: Option<String>`:

```rust
let c = Condition::TimeBetween { from: "09:00".into(), until: "18:00".into(), tz: None };
if let Condition::WeekdayIn { days, .. } = &cond { .. }
```

**Step.** Add `tz: None` where you build the variants and `..` where you match them. The constructors
`Condition::time_between` and `Condition::weekday_in` are unchanged, so prefer them; `.in_tz("America/Sao_Paulo")`
sets a zone. The JSON is unchanged: a condition without `tz` serializes exactly as before.

### Rust: new variants in `AuditAction` and `AuditOutcome`

**Before.** `AuditAction` ended at `ExclusiveExpire` and `AuditOutcome` at `Denied`, and an exhaustive `match` on them compiled.

**After.** The approval flow (pending requests, see the [guide](guide/governance.md#approving-a-change-before-it-applies)) adds `AuditAction::MutationPropose`, `MutationApprove`,
`MutationReject` and `MutationExpire`, and `AuditOutcome::Pending` (used by `mutation_propose` when a request is kept).

```rust
match record.action {
    // ... the arms you had
    AuditAction::MutationPropose => "change proposed",
    AuditAction::MutationApprove => "change approved",
    AuditAction::MutationReject => "change refused by an approver",
    AuditAction::MutationExpire => "pending change expired",
}
```

**Step.** Add the four action arms and the `Pending` outcome arm, or a `_ =>` arm. Nothing changes for code that never
calls the approval flow: only `Approvals` writes these values. In the JSON they are `mutation_propose`,
`mutation_approve`, `mutation_reject`, `mutation_expire` and `pending`; if a log consumer (a SIEM mapping, a schema)
accepts a closed list of `action` and `outcome` values, add them before you turn the flow on. See
[audit-format.md](audit-format.md#approval-flow-records).

### Rust: `AuditAction::ElevationReview`

**Before.** The last action of the approval flow was `AuditAction::MutationExpire`.

**After.** Temporary elevation (see the [guide](guide/governance.md#temporary-elevation-and-break-glass)) adds `AuditAction::ElevationReview`, written when someone closes the review of a break-glass elevation. In the JSON it is `elevation_review`. The other steps of an elevation reuse the actions you already have (`mutation_propose`, `mutation_approve`, `mutation_reject`, `grant_remove`, `role_revoke`, ...), with `elevation`, `break_glass`, `justification`, `request_id` and `revoked_by` in the record's metadata.

**Step.** `AuditAction` is now `#[non_exhaustive]`: add a `_ =>` arm where you match it exhaustively outside the crate (an arm for `AuditAction::ElevationReview` is optional), and add `elevation_review` to a closed list of `action` values in a log consumer. Nothing changes for code that never calls `Elevations`. `PendingStore` has a new method, `annotate`, with a default that refuses: implement it in a store of your own before using `Elevations`.

### Rust: `AuditRecord` has a `pending` field

**Before.** `AuditRecord { at, level, actor, .., decision, full_grant, .. }` listed every field.

**After.** There is one more field, `pending: Option<PendingRef>` (the request of an approval-flow record, from the
`standard` level up).

**Step.** Add `pending: None` where you build the struct with a literal, and `..` where you destructure it. Records
you already stored deserialize and hash as before: the field is omitted from the canonical form when unset, so the
hash chain and the test vector do not change.

### New, no action: `MutationKind`, `Approvals` and the JS `/approvals` subpath

`Mutation::kind()` and `MutationKind` (`add`, `remove`, `assign_role`, `revoke_role`), `strig::pending` (`Approvals`,
`ApprovalPolicy`, `PendingStore`, `MemoryPendingStore`) and `@the-hades-organization/strig/approvals` are additions. A
`Governance` that nobody wraps in `Approvals` behaves as before, and a kind with no approval rule applies at once. The
JSON store gains an optional `pending` list; a file without it reads as before and the store version stays 1. If
several processes or versions share one store file, upgrade all of them before the first request is proposed.

### Policies that use `tz` export `"schema": 3`

**Before.** `DSL_SCHEMA` was 2.

**After.** `DSL_SCHEMA` is 3. A policy with no `tz` still exports the JSON it did before; one that uses `tz` exports its
canonical JSON with `"schema": 3`. `Policy::from_json` accepts documents with or without `schema` and refuses one
above 3.

**Step.** Only if you read policy JSON with another reader (a service or tool on an older version): upgrade it before
you start writing `tz`, since a reader of schema 2 refuses the document on purpose rather than reading the window in
UTC. An unknown zone name is now a validation error when the policy loads; fix the name.

### The `tz` default feature adds the time zone database

**Before.** `strig` had `audit` as its only default feature.

**After.** `default = ["audit", "tz"]`. The `tz` feature brings `chrono-tz`: about 0.9 MB more in the `.wasm`
(2.70 MB to 3.58 MB, 657 KB to 785 KB gzipped).

**Step.** If the size matters and you never use `tz`, set `default-features = false, features = ["audit"]`; a `tz`
in a policy is then refused at load.

### npm: one package per platform

**Before.** `@the-hades-organization/strig` bundled the five native modules (about 24 MB unpacked).

**After.** Each platform has its own package, `@the-hades-organization/strig-<platform>`, installed as an optional
dependency (about 8 MB for a typical install). The loader resolves the platform package, then a local build, then the
wasm backend. Linux with musl is served by the wasm backend; `STRIG_BACKEND=native` throws a clear error when there
is no native module.

**Step.** Nothing for most installs. Do not install with `--omit=optional` or `--no-optional` if you want the native
backend, or set `STRIG_BACKEND=wasm` on purpose. A Docker image on Alpine runs on wasm, with the numbers in
[benchmarks.md](benchmarks.md). If you vendored `node_modules` by platform or copied files out of the package, point
them at the platform package.

### `strig-inspect --tab` and terminal text are in English

**Before.** `strig-inspect --tab avaliacao|matriz|auditoria`, with terminal output such as `NEGADO`.

**After.** `strig-inspect --tab evaluation|matrix|audit`, and the output is in English (`DENIED`). The scenario file
in `examples/scenario.json` uses `ben`, `cara`, `visitor` and `invoice-7`. There is no locale selection yet.

**Step.** Change `--tab` in scripts and shortcuts, and any script that matches the old text (`NEGADO` becomes
`DENIED`).

## 0.6.0: Themis becomes Strig

| Before | After |
|---|---|
| `themis-auth` (library `themis`) | `strig` (library `strig`) |
| `themis-sync`, `-redis`, `-postgres`, `-axum`, `-macros`, `-server`, `-inspect` | `strig-sync`, `-redis`, `-postgres`, `-axum`, `-macros`, `-server`, `-inspect` |
| npm `themis-auth` | npm `@the-hades-organization/strig` (since 0.6.1) |
| `use themis::...` | `use strig::...` |
| `*.themis` policy files | `*.strig` |
| `THEMIS_*` environment variables | `STRIG_*` |

**Step.** Rename the dependencies in `Cargo.toml` and `package.json`, the `use` paths, the policy file extension and the
environment variables. Behaviour is the same.

## 0.5.0: `needs` becomes `depends_on`

The Rules and Actors syntaxes write `depends_on <ids>` on a `permission` line where they wrote `needs <ids>`. `needs`
is now an error with the hint `write: depends_on <ids>`. Replace it in existing policy files, in the same position on
the line. The JSON is unchanged. Blocks was already `depends_on`.
