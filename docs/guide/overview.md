# Packages and concepts

**English** · [Português (Brasil)](overview.pt-BR.md) · [README](../../README.md)

## Crates

All crates except `strig-inspect`, `strig-node`, `strig-python`, `strig-wasi` and `strig-lsp` are on crates.io at the same version.

| Crate | Use it for | Main dependencies |
|---|---|---|
| `strig` | Catalog, decision engine, governance, auditing, JSON spec, policy language | `serde`, `thiserror`; `sha2` with `audit` |
| `strig-sync` | Change hub, `Transport` trait, SSE/WebSocket sessions independent of any web framework, capability cache | `tokio` |
| `strig-redis` | `Transport` over Redis pub/sub | `redis` |
| `strig-postgres` | `Transport` over Postgres `LISTEN/NOTIFY`, sent inside your transaction; grants, tuples, roles and pending requests stored in Postgres | `tokio-postgres` |
| `strig-axum` | axum SSE and WebSocket routes over `strig-sync` sessions | `axum` |
| `strig-server` | HTTP decision server, and a Rust client that denies when it gets no answer | `axum`, `hyper-util` (client) |
| `strig-macros` | `policy!` and `include_policy!`: the policy is validated at compile time | `strig` |
| `strig-node` | The npm package: native module (N-API) for Node and Bun, WebAssembly for the browser | `napi` or `wasm-bindgen` |
| `strig-python` | The PyPI package `strig-auth` (`import strig`): native extension (PyO3, abi3) over the same core as `strig-node` | `pyo3` |
| `strig-wasi` | The C-ABI WebAssembly module the Go and JVM bindings run: JSON in, JSON out, no `wasm-bindgen` | `strig-node` |
| `strig-cli` | The `strig` command: `strig test` runs the tests of a policy, for people and for CI (JUnit) | `strig` |
| `strig-lsp` | Language server for `.strig` files over stdio: diagnostics, formatting, completion, hover, go to definition, convert (built from source; the VS Code extension is in `editors/vscode`) | `strig`, `lsp-server` |
| `strig-inspect` | Inspector: decision traces, grant simulation, access matrix, audit trail. Desktop window and terminal commands | `gpui-pre`, `gpui-component` |

```toml
[dependencies]
strig = "1.2"
strig-sync = "1.2"
```

## Concepts

| Concept | Type | What it holds |
|---|---|---|
| Catalog | `Catalog`, `PermissionDef` | Dotted permission keys (`document.invoice.export`), the targets each accepts, `implied_by`, free-form `meta`. Exports and imports JSON. |
| Resource | `Resource`, `Anchor` | A path of steps (anchors) from the most specific to the broadest (`document:7 → doc_type:invoice → project:42 → org:9`), with an implicit `global` at the end, plus attributes. |
| Subject | `Subject` | Id, roles (optionally scoped), principals (`authenticated`, `anonymous` or your own), attributes. |
| Grant | `Grant` | Who (`User`, `Role`, `Principal`, `Relation`, `Any`), which permission, on which target (a kind or an exact step), allow or deny, with an optional scope (an anchor the resource path must pass through) and condition. |
| Engine | `Engine` | Decides. Returns a `Decision` with the effect, the reason, the matched grants and warnings. |
| Governance | `Governance`, `Invariant` | Applies a grant change only if every invariant passes, and audits the outcome. |

The catalog is validated when it is built. It refuses a malformed key, a duplicate, an unregistered target, a missing parent, a cycle, and anything your own `CatalogRule` rejects.

## How a decision is made

1. **Unknown permission.** Deny with `Reason::UnknownPermission`.
2. **Overrides.** They run in order, and the first one that answers decides. `override_except` takes permissions, and the ones they imply, out of an override's reach.
3. **Collection.** A grant is a candidate when all of these hold:
   - its permission is the requested one, or one that implies it;
   - its scope is on the resource path;
   - its target matches a step of the path;
   - its subject matches;
   - its condition is true.
4. **Strategy.** The strategy picks the deciding grant. With no candidate, deny.

A condition or relation that cannot be evaluated (missing attribute, engine without a `TupleStore`) never opens access: the `allow` is dropped, the `deny` still applies, and the reason goes into `Decision::warnings`.

| Strategy | Rule |
|---|---|
| `DenyOverrides` (default) | Any applicable `deny` wins, at any step. A `deny` on the organization cannot be reopened by an `allow` on a project. |
| `MostSpecific` | The most specific step with any grant decides; on that step, `deny` wins. A narrower `allow` overrides a broader `deny`. Opt in with `EngineBuilder::strategy(MostSpecific)`, `strategy most_specific` in the DSL, `"strategy": "most_specific"` in a JSON spec. `strig lint` warns when a `deny` is overridden this way (`L010`). |
| `PermitOverrides` | Any `allow` wins. |
| `FirstApplicable` | The first grant in source order decides. |

## The three models

### RBAC

`RoleGraph::builder().inherit("maintainer", "member")` gives `maintainer` the grants of `member`. `Subject::with_role_in(role, anchor)` limits a role to the resources under that step.

### ABAC

`Grant::when(condition)` attaches a serializable `Condition`. Operands read `subject.*`, `resource.*` and `env.*`.

| Operators | On |
|---|---|
| `eq`, `ne`, `lt`, `le`, `gt`, `ge`, `is_in`, `exists` | Any value |
| `starts_with`, `ends_with`, `contains` | Text (`contains` also tests list membership) |
| `any_in`, `all_in` | Lists |
| `ip_in` | An address in a CIDR or a list of CIDRs |
| `time_between`, `weekday_in` | The decision instant, in UTC or in the IANA zone `tz` |
| `all`, `any`, `not` | Other conditions |
| `call` | Your own function, registered with `ConditionRegistry::register` |

The time conditions read the instant given by `Context::at`; without it they cannot be resolved, so the `allow` does not apply. There is no regular-expression condition. `Engine::validate_grant` checks that every `call` names a registered function.

#### Time zones

Office hours are local, so `time_between` and `weekday_in` take an optional IANA zone: `Condition::time_between("09:00", "18:00").in_tz("America/Sao_Paulo")` in Rust, `{"op": "time_between", "from": "09:00", "until": "18:00", "tz": "America/Sao_Paulo"}` in JSON or JavaScript, and `time_between "09:00" "18:00" tz "America/Sao_Paulo"` or `weekday_in ["mon", "tue"] tz "Europe/Lisbon"` in the policy language. Without `tz` the clock is UTC, as before.

- **Daylight saving time.** The instant decides the local time. A window inside the hour that a spring-forward jump skips never holds that day; the hour that a fall-back repeats holds on both passes. A window that crosses midnight (`"22:00"` to `"06:00"`) and the weekday follow the local date.
- **Unknown names.** The validator refuses a zone it does not know when the policy loads, with position and hint. A condition built without validation fails when evaluated, and an `allow` with an error never applies.
- **Trace.** `explain` shows the local time it used, for example `12:30 America/Sao_Paulo (UTC-03:00)`.
- **Cost.** The zone database is the default feature `tz` of the `strig` crate (`chrono-tz`) and adds about 0.9 MB (0.13 MB gzipped) to the `.wasm`. Without the feature a `tz` is refused at load.

### ReBAC

Store `object#relation@subject` tuples in a `TupleStore` and describe each type in a `RelationSchema` with `This`, `Computed`, `TupleToUserset`, `Union`, `Intersection` and `Exclusion`. `user:*` stands for every user.

A grant with `SubjectMatcher::relation("editor")` applies to whoever holds `editor` on the step its target matched. The search stops at `max_relation_depth` (32 by default) and cuts cycles. Each `(object, relation)` is evaluated once per check, and a check that needs more than `max_relation_nodes` nodes (10000 by default, `EngineBuilder::max_relation_nodes`) is not decided: the grant does not apply, as when the depth is exceeded.

**Conditions and expiry on tuples.** A tuple can carry a condition and an expiry, as a SpiceDB caveat or an OpenFGA condition does: `Tuple::new(...).when(condition).with_param("min", 2).expires_at(ms)`. The condition is the same language as a grant's, and reads the values stored with the tuple as `tuple.<name>` next to `subject.`, `resource.` and `env.` of the request. A tuple whose condition is false, whose condition cannot be evaluated (a missing attribute, no `env`) or whose expiry has passed (`expires_at` is exclusive, in milliseconds; no decision instant is not "never expires") is not in force: it opens nothing. Under an `Exclusion`, a tuple whose condition is false or whose expiry has passed subtracts nothing, so a ban that expired stops banning; one that cannot be evaluated (a missing attribute, or an expiry with no decision instant) leaves the question undecided, so access is denied. A tuple is its `(object, relation, subject)`: writing it again replaces its condition and expiry. A tuple without either behaves as before, and nothing in the JSON of an existing tuple changes (`condition`, `params` and `expiresAt` are optional fields, omitted when empty). `explain` lists the tuple that was not in force and why in the decision's warnings. The policy language reads `doc:d2#viewer@user:ana with min = 2 when subject.clearance >= tuple.min until 2026-12-31`, and Postgres keeps them in the `caveat` and `expires_at` columns of the tuples table (migration 6).

**Contextual tuples.** Tuples that hold for one request only, as OpenFGA's [contextual tuples](https://openfga.dev/docs/interacting/contextual-tuples) do: a fact the caller knows now (the document is in the folder the user is looking at, the user is on a team through a session) and that is not worth writing to the store. `Context::with_contextual_tuples(&tuples)` makes `decide`, `check_for`, `explain` and `why_not` see them, and `QueryContext::with_contextual_tuples(&tuples)` does the same for `list`, `who_can`, `who_can_on` and `access_of`. They are never written to a `TupleStore`, never audited as stored data and never seen by another call: the value lives in the context you build for the request. A contextual tuple with the identity of a stored one (`(object, relation, subject)`) replaces it, condition and expiry included; among contextual tuples with one identity the last wins. Their conditions and expiry are evaluated like any tuple's. Because a contextual tuple replaces the stored one, a ban included, contextual tuples must come from your application's code and never from an end user's input.

In the other languages the request carries them: a `contextualTuples` array on `check`, `decide`, `explain`, `whyNot`, `checkMany` and the other request calls, and a `contextualTuples` key in the `options` of `list`. `whoCan`, `whoCanOn`, `accessOf` and `checkFor` take an optional last argument `options`, `{ contextualTuples?: Tuple[] }`. Go has `WithContextualTuples`.

```js
engine.check(ctx, {
  subject: ana,
  permission: 'project.view',
  resource: scopeFromString('project:p1'),
  contextualTuples: [{ object: { kind: 'project', id: 'p1' }, relation: 'viewer', subject: { object: { kind: 'user', id: 'ana' } } }],
}); // true here, and false on the next call that leaves the field out
engine.whoCan(ctx, 'project.view', undefined, { contextualTuples });
```

## Validity windows

`Grant::valid_between(from, until)` limits a grant in time; `valid_from` and `valid_until` set one end.

- Times are milliseconds since the Unix epoch. The window includes `from` and excludes `until`.
- The caller supplies the instant: `Context::at(now)` for decisions, `Governance::at(now)` for changes.
- Without an instant, a grant with a window does not apply, so a missing clock denies.

```rust
let grant = Grant::allow("w", SubjectMatcher::user("ana"), "project.view", TargetSelector::kind("project"))
    .valid_between(1_000, 2_000);
let grants = vec![grant];
let ana = Subject::user("ana");
let project = Resource::new("project", "p1");
let request = Request::new(&ana, "project.view", &project);

assert!(engine.check(&Context::new(&grants).at(1_500), &request));
assert!(!engine.check(&Context::new(&grants).at(2_000), &request));
assert!(!engine.check(&Context::new(&grants), &request));
```

`CapabilityCache` expires its entries at the next window boundary. Removing expired grants from storage is left to a job of yours.

## Field permissions

A grant can name the fields of the resource it covers, as CASL does: "`document.edit` only on `title` and `body`". A grant without fields covers the whole resource, exactly as before.

```rust
let catalog = Catalog::builder()
    .target_kinds(["document"])
    .permission(PermissionDef::new("document.edit").targets(["document"]).fields(["title", "body", "status"]))
    .build()?;
let engine = Engine::builder(catalog).build()?;

let grants = vec![
    Grant::allow("edit", SubjectMatcher::role("editor"), "document.edit", TargetSelector::kind("document")),
    Grant::deny("freeze", SubjectMatcher::role("editor"), "document.edit", TargetSelector::kind("document"))
        .fields(["status"]),
];
let ana = Subject::user("ana").with_role("editor");
let doc = Resource::new("document", "d1");
let ctx = Context::new(&grants);

engine.allowed_fields(&ctx, &ana, "document.edit", &doc); // FieldSet::Only { title, body }
engine.check(&ctx, &Request::new(&ana, "document.edit", &doc).field("title")); // true
engine.check(&ctx, &Request::new(&ana, "document.edit", &doc).field("status")); // false
```

How the pieces combine:

- **One field is one decision.** A question about a field (`Request::field`) is decided by the same strategy (`MostSpecific`, `DenyOverrides`, `PermitOverrides`, `FirstApplicable`) over the grants that cover that field. A `deny` with fields takes away only those fields; an `allow` with fields gives only those. There is no new rule to learn: each field is judged as if the grants that do not name it did not exist.
- **The whole resource needs every field.** A question without a field is allowed only by a grant without fields, and a `deny` with fields blocks it as soon as the strategy would deny any of its fields. So `check` stays safe to use as a gate: a field-restricted `allow` never opens the resource, and it is `allowed_fields` that answers "which fields".
- **`implied_by` carries the fields.** A grant of `document.manage` restricted to `title` gives `document.edit` on `title` only.
- **`depends_on` is judged on the same field.** `document.edit` on `body` needs `document.view` on `body` (or on the whole resource).
- **The catalog can declare the fields** of a permission. Then a grant that names another field is refused by `validate_grant` (and by the policy validator, with the line and a hint), and a request for an undeclared field is denied. Without a declaration the engine trusts the names the grants use, and `allowed_fields` can answer `AllExcept` ("everything but `status`"), since it cannot list the rest.
- **It fails closed.** A condition that cannot be evaluated drops an `allow` and keeps a `deny`, field by field. An override that allows gives every field.
- **A policy without fields decides as it always did.** The tests pin this.

`Engine::explain_fields` returns, for each field, the grants that gave it and the ones that took it away; `Engine::explain` of a request with a field marks the grants that do not cover it (`FieldNotCovered`). Listings (`list`) and `who_can` answer for the whole resource: a field-restricted `allow` is left out and a field-restricted `deny` counts as a plain one.

Governance follows: `NoEscalation` refuses to hand out a field the actor does not hold (and a whole-resource grant to someone who holds only some fields), and `CatalogConformance` validates the fields against the catalog.

In the policy language, `fields` is a field of `permission` and of `grant` in the three syntaxes (`fields = [title, body]` in Blocks, `fields title, body` in Rules and Actors). A policy that uses fields exports `"schema": 4`, so a reader of an older schema refuses it instead of reading a field-restricted grant as a whole-resource one. See [docs/dsl.md](../dsl.md).

In JavaScript, `engine.allowedFields(ctx, request)` returns `{ kind: 'all' | 'all_except' | 'only' | 'none', fields? }`, `request.field` asks about one field, and `pickAllowed(object, fields)` masks a response:

```ts
const fields = engine.allowedFields(ctx, { subject, permission: 'document.edit', resource });
res.json(pickAllowed(document, fields)); // only title and body leave
```

`PermissionClient.allowedFields(permission, resource)` and `can(permission, resource, field)` decide locally. Capabilities that carry field-restricted grants are sent in two forms (`grants` for older readers, which never see a restricted `allow` and read a restricted `deny` as whole, and `withFields` with the real ones), so an older client fails closed.

## Why not? What would allow it

`Engine::explain` says why a decision came out as it did. When it is a denial, `Engine::why_not(ctx, request, options)` adds what would turn it into an `allow`: the smallest changes, smallest and most specific first. It returns `None` when the request is already allowed.

```rust
let answer = engine.why_not(&ctx, &request, &WhyNotOptions::default()).expect("denied");
println!("{:?}", answer.cause); // what denied it: Cause::NoApplicableGrant, Cause::Deny { .. }, Cause::Override { .. }, ...
for remedy in &answer.remedies {
    println!("{:?} {:?}", remedy.change, remedy.caveats);
}
```

| Change | Meaning |
|---|---|
| `SatisfyCondition` | an otherwise applicable `allow` has a condition that failed (`failed`, with the values the engine saw) or could not be evaluated (`unresolved`, a missing attribute for example). No value is invented: it names what has to hold. |
| `AddGrant` | an `allow` for the subject on the most specific step of the path (the exact target, then the kind), checked with `validate_grant`, so it respects the catalog's `targets` and `fields`; a field question asks for that field only |
| `NarrowDeny` | take the asked field out of the `fields` of the `deny` that decided |
| `AssignRole` | a role that has an applicable `allow`, scoped to the narrowest step of the path |
| `RemoveDeny` | remove the `deny` that decided |

Every remedy is **verified**: the engine applies it alone to a copy of the subject or of the grants and decides the request again. Only a change that comes out as `allow` is returned, so a suggestion that would not work (a role blocked by a deny, a grant a `DenyOverrides` strategy still beats) does not appear. Nothing is written.

- A denial by an **override** (a suspended account, for example) comes back as `Cause::Override { name }` with no remedy: no change of grants or roles undoes it. The same goes for `UnknownPermission` and for an `override_only` permission (`Cause::OverrideOnlyPermission`). When a prerequisite (`depends_on`) is what is missing, the cause says which, with the cause of the prerequisite, and the remedies are for the prerequisite.
- Each remedy carries `caveats` for the governance the catalog knows (`ManagementOnly`, `NonDelegable`, `OverrideOnly`) and `AffectsOthers` when the change edits a grant that is not the subject's own. The invariants of a `Governance` are not consulted: the change may still be refused when applied.
- Grants of other subjects are never listed: only the `deny` that decided is named, and only a role's `allow` is used to suggest that role.
- `WhyNotOptions` bounds the work: `limits.max_decisions` caps the verifications (the engine has no clock, so the bound is a count, as in the reverse queries) and `max_remedies` the list (16 by default). When either cuts the answer, `partial` is true.
- Changes are single: a denial that needs two changes at once (an allow that is also beaten by a deny) shows the deny's removal only if that alone is enough.

In JavaScript and Python: `engine.whyNot(ctx, request, now?, options?)` and `engine.why_not(ctx, request, now=None, options=None)`, with `options = { maxDecisions, maxRemedies }` (the limits of the `Context` apply by default); `null`/`None` when allowed. Values are JSON with the same camelCase names; `Remedies`, `Remedy` and the cause are typed in `index.d.ts`. The Wasm ABI has the `whyNot` operation. `strig-inspect explain` prints the remedies after a denial.

## Reverse queries and filtered listing

Ask who can do something, or what a subject can reach, instead of checking one request. `QueryContext` carries the grants (and `.at(now)`), `QueryLimits` bounds the work, and `PgTables` turns the answers into SQL.

```rust
let qctx = QueryContext::new(&grants).at(1_500);
let filter = engine.list(&qctx, &ana, "project.view", "project");
let who = engine.who_can(&qctx, "project.view");
assert_eq!(who, vec![SubjectRef::User { id: "ana".into() }]);
```

| Call | Returns |
|---|---|
| `engine.list(&qctx, &subject, permission, kind)` | An `AccessFilter` over the resources of that kind the subject can reach, ready to become a `WHERE` clause. |
| `engine.who_can(&qctx, permission)` | Everyone named by an allow grant of the permission, anywhere. Denies, overrides and conditions are not evaluated. |
| `engine.who_can_on(..)` | The same on one resource, with denies, overrides and conditions evaluated. |
| `engine.access_of(..)` | Everyone with access to a resource, and their permissions. |
| `engine.check_for(..)` | A check by subject reference: a `SubjectResolver` loads the subject, and the answer names the path that decided. |
