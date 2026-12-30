# AGENTS.md

Two parts: [working in this repository](#working-in-this-repository) and [using Strig in an application](#using-strig-in-an-application).

## Working in this repository

### Layout

| Path | What is there |
|---|---|
| `crates/strig` | The engine: catalog, decisions, governance, audit, JSON spec, policy language (`dsl` feature). No IO, no async runtime, compiles to WebAssembly |
| `crates/strig-sync`, `strig-redis`, `strig-postgres`, `strig-axum`, `strig-server` | Change hub and transports, storage, axum routes, the HTTP decision server |
| `crates/strig-macros` | `policy!` and `include_policy!` |
| `crates/strig-node` | The npm package (`js/` holds the TypeScript; native module through N-API, WebAssembly for the browser) |
| `crates/strig-python`, `crates/strig-wasi`, `bindings/go`, `bindings/jvm` | Python package, the C-ABI WebAssembly module, and the Go and JVM bindings that run it |
| `crates/strig-serverd`, `deploy/` | The deployable `strig-server` binary (TOML config, authn, write API, reload), its Dockerfile, compose example and Helm chart |
| `crates/strig-cli`, `strig-lsp`, `strig-inspect` | `strig test`, the language server, the inspector |
| `packages/strig-mcp` | The MCP server (`@the-hades-organization/strig-mcp`), built on the Node binding |
| `docs/` | Versioning and deprecation policy, migration, audit format, benchmarks |
| `fuzz/`, `playground/`, `editors/`, `examples/` | Fuzz targets, the browser playground, the VS Code extension, runnable examples |

### Build and test

You need Rust 1.88 or newer. These are the commands CI runs (the full list is in [CONTRIBUTING.md](CONTRIBUTING.md)):

```sh
cargo fmt --all --check
cargo clippy --workspace --exclude strig-inspect --exclude strig-python --all-targets -- -D warnings
cargo test --workspace --exclude strig-inspect --exclude strig-python
cargo test -p strig-inspect --no-default-features
```

The JavaScript binding: in `crates/strig-node`, `sh scripts/build.sh all`; then in `crates/strig-node/js`, `npm ci` and `npm test`. Python: `pip install maturin pytest` and, in `crates/strig-python`, `maturin develop` and `pytest`. Go: `go test ./...` in `bindings/go`. Java: `sh bindings/scripts/build-wasi.sh jvm`, then `mvn verify` in `bindings/jvm`. Tests against real Postgres and Redis read `STRIG_PG_URL` and `STRIG_REDIS_URL`.

### Conventions

- Commits follow `<type>: <description>` (`feat`, `fix`, `refactor`, `test`, `docs`, `chore`). One change per pull request, with tests.
- A change that can open access where it was closed before needs a test showing the deny case still denies. Anything that decides access denies when it cannot decide.
- The public API follows [docs/versioning.md](docs/versioning.md). CI checks the Rust API, the `.d.ts` and `.pyi` snapshots, the policy JSON, the audit format and the wire protocol against frozen fixtures.
- The README is short on purpose: what is documented in depth goes in `docs/guide`. Update a guide and its `.pt-BR.md`, and `README.md` and `README.pt-BR.md`, together, and add a line to `CHANGELOG.md` under `Unreleased`.
- The Go module embeds `bindings/go/strig.wasm.gz`; CI fails unless it is byte-identical to what the sources build (`sh bindings/scripts/build-wasi.sh`).
- Source documentation is in English.

## Using Strig in an application

### What it is

Strig is an authorization library with one decision engine for RBAC, ABAC and ReBAC, for Rust, Node, Bun, the browser, Python, Go and the JVM. You declare a catalog of permissions, hand the engine grants, and ask whether a subject may do something to a resource. The answer comes with the reason, and the engine can also say what would turn a denial into an allow. Changes to grants can go through governance rules, be audited with a hash chain, and be pushed in real time to other instances and the browser.

Use it when the question is "who can do what to which resource", the rules mix roles, attributes and relations, and you want decisions you can explain and audit.

It does not authenticate anyone: it takes the subject you give it as already established. It is not an identity provider, a session store or a login flow. The router of the `strig-server` crate does not authenticate its callers either; put it behind your own authentication. The `strig-server` binary (`crates/strig-serverd`) authenticates the callers of its HTTP decision and write routes, with an API key or a JWT: it does not start without a mode for the decision routes, and opens them only with `none` plus `allow_unauthenticated = true`. `/healthz` and `/readyz` are always open, and so is `/metrics` on `admin_listen` unless you set its mode. The optional Envoy gRPC listener (off by default) does not authenticate: only Envoy should reach it.

### Install

| Language | Command | Stability |
|---|---|---|
| Rust | `cargo add strig` (`--features dsl` for the policy language) | stable core |
| Node, Bun, browser | `npm install @the-hades-organization/strig` | stable |
| Python | `pip install strig-auth` (`import strig`) | experimental |
| Go | `go get github.com/The-Hades-Organization/Strig/bindings/go@latest` | experimental |
| Java, Kotlin | `io.github.the-hades-organization:strig`, built from `bindings/jvm` until it reaches Maven Central | experimental |

### The model in one paragraph

A **catalog** lists dotted permission keys (`project.edit`) and the kinds of target each accepts. A **resource** is a path of steps from the most specific to the broadest (`project:p1/org:acme`). A **subject** has an id, roles (optionally scoped to a step), principals and attributes. A **grant** says who (a user, a role, a principal, a relation or anyone), which permission, on which target, allow or deny, with an optional scope and condition. The engine collects the grants that apply to the request and a strategy picks the deciding one; the default strategy lets any applicable deny win, at any step (`MostSpecific`, where the grant closest to the resource decides, is opt-in). With no applicable grant the answer is deny. A condition or relation that cannot be evaluated never opens access.

### Minimal example

One catalog, one role grant, three questions: may she (`check`), why (`explain`), what would allow it (`why_not`), and who can (`who_can`). Each example below is a file that CI runs: [Rust](crates/strig/examples/agents_minimal.rs), [JavaScript](crates/strig-node/js/test/agents-guide.ts), [Python](crates/strig-python/examples/agents_minimal.py), [Go](bindings/go/example_test.go), [Java](bindings/jvm/src/test/java/io/github/thehadesorganization/strig/AgentsGuideTest.java).

Rust:

```rust
use strig::*;

let catalog = Catalog::builder()
    .target_kinds(["project"])
    .broad_target("org")
    .permission(PermissionDef::new("project.view").targets(["project"]))
    .permission(PermissionDef::new("project.edit").targets(["project"]))
    .build()?;
let engine = Engine::builder(catalog).build()?;

let grants = vec![Grant::allow("g1", SubjectMatcher::role("member"), "project.view", TargetSelector::kind("project"))];
let ana = Subject::user("ana").with_role("member");
let project = Resource::new("project", "p1").within("org", "acme");
let ctx = Context::new(&grants);

let view = engine.decide(&ctx, &Request::new(&ana, "project.view", &project)); // Effect::Allow
let edit = engine.decide(&ctx, &Request::new(&ana, "project.edit", &project)); // Effect::Deny
let remedies = engine.why_not(&ctx, &Request::new(&ana, "project.edit", &project), &WhyNotOptions::default());
let who = engine.who_can(&QueryContext::new(&grants), "project.view");
```

JavaScript (TypeScript types ship with the package):

```js
import { load, scopeFromString } from '@the-hades-organization/strig';
const { Engine, Context } = await load(); // native on Node and Bun, wasm in the browser

const engine = new Engine({
  catalog: {
    targetKinds: ['project'],
    broadTargets: ['org'],
    permissions: [
      { key: 'project.view', targets: ['project'] },
      { key: 'project.edit', targets: ['project'] },
    ],
  },
});
const ctx = new Context({
  grants: [{ id: 'g1', subject: { kind: 'role', id: 'member' }, permission: 'project.view', target: { kind: 'project' }, effect: 'allow' }],
});
const ana = { kind: 'user', id: 'ana', roles: [{ role: 'member' }] };
const ask = (permission) => ({ subject: ana, permission, resource: scopeFromString('project:p1/org:acme') });

engine.check(ctx, ask('project.view'));  // true
engine.check(ctx, ask('project.edit'));  // false
engine.whyNot(ctx, ask('project.edit')); // { remedies: [...] }; null when already allowed
engine.whoCan(ctx, 'project.view');      // [{ type: 'role', id: 'member' }]
```

Python (the same JSON, with method names in snake_case; some JavaScript methods have no Python counterpart yet, see the note below the example):

```python
import strig

engine = strig.Engine({"catalog": {
    "targetKinds": ["project"], "broadTargets": ["org"],
    "permissions": [{"key": "project.view", "targets": ["project"]},
                    {"key": "project.edit", "targets": ["project"]}]}})
ctx = strig.Context([{"id": "g1", "subject": {"kind": "role", "id": "member"},
                      "permission": "project.view", "target": {"kind": "project"}, "effect": "allow"}])
ana = {"kind": "user", "id": "ana", "roles": [{"role": "member"}]}

def ask(permission):
    return {"subject": ana, "permission": permission, "resource": strig.scope_from_string("project:p1/org:acme")}

engine.check(ctx, ask("project.view"))   # True
engine.check(ctx, ask("project.edit"))   # False
engine.why_not(ctx, ask("project.edit")) # {"remedies": [...]}; None when already allowed
engine.who_can(ctx, "project.view")      # [{"type": "role", "id": "member"}]
```

Go (the request and the grants are JSON-shaped maps; a resource is its `path`):

```go
engine, _ := strig.NewEngine(spec) // spec: the same catalog JSON as above
defer engine.Close()
ctx, _ := engine.NewContext(map[string]any{"grants": grants})

request := map[string]any{
	"subject":    map[string]any{"kind": "user", "id": "ana", "roles": []map[string]any{{"role": "member"}}},
	"permission": "project.view",
	"resource": map[string]any{"path": []map[string]any{{"kind": "project", "id": "p1"}, {"kind": "org", "id": "acme"}}},
}
allowed, err := engine.Check(ctx, request) // an error is never an allow
parties, _ := engine.WhoCan(ctx, "project.view")
```

Java (Kotlin uses the same classes):

```java
try (Engine engine = new Engine(spec); Context ctx = engine.newContext(Map.of("grants", List.of(grant)))) {
  boolean allowed = engine.check(ctx, request); // an exception is never an allow
  List<Map<String, Object>> parties = engine.whoCan(ctx, "project.view");
}
```

Python does not have `allowed_fields`, `explain_fields`, `dsl.diff`, `dsl.lint`, `verify_merkle_inclusion`, `verify_merkle_consistency` or `verify_timestamp` yet.

`why_not` and `explain` exist in Rust, JavaScript and Python; Go and Java have `Explain` and `explain`, and no `why_not` yet.

### Questions the engine answers

| Question | Rust | JavaScript | Python |
|---|---|---|---|
| May this subject do this to this resource? | `decide`, `check_for` | `check`, `decide` | `check`, `decide` |
| Why did it come out that way? | `explain` | `explain` | `explain` |
| What would turn a denial into an allow? | `why_not` | `whyNot` | `why_not` |
| Which resources of a kind can the subject reach? | `list` | `list` | `list` |
| Who holds this permission? | `who_can`, `who_can_on`, `access_of` | `whoCan`, `whoCanOn`, `accessOf` | `who_can`, `who_can_on`, `access_of` |

### Common mistakes

- Treating a denial as an error. Deny is the default answer; read `Decision.reason` or `explain` to see which grant, override or missing grant decided.
- Treating the library as authentication. The subject you pass is trusted as given.
- Checking only in the interface. `PermissionClient` in the browser decides from capabilities the server sent, to shape the UI; the server still decides on every operation.
- Forgetting the time. A grant with a validity window fails closed when the engine has no instant: pass `now` (milliseconds, UTC) or set it on the context.
- Wrong names in the JSON spec. Spec, grants, subjects and results use camelCase fields in every language (`targetKinds`, `validFrom`, `grantId`); Python and Java keep snake_case or camelCase for method names only.
- Expecting callbacks outside Rust, JavaScript and Python. Custom conditions, overrides and invariants written in Go or Java are not supported yet, and a spec that needs one fails closed.
- Matching on error messages. Every binding reports the same `errorCode` (`INVALID_INPUT`, `UNKNOWN_SUBJECT`, ...); match on the code.
- Mutating grants by hand. To change grants under rules, use `Governance` (Rust) or `engine.apply` (other languages): it applies the change only if every invariant passes and audits the outcome.

### Where to read more

- [docs/agents](docs/agents/README.md): five recipes from question to code (multi-tenant, document sharing, admin per organization, temporary access, deny overrides), each tested.
- [packages/strig-mcp](packages/strig-mcp/README.md): an MCP server that answers `check`, `explain`, `why_not` and `lint` from a policy file.
- Documentation: <https://strig.vercel.app/docs>, and the page for AI agents, <https://strig.vercel.app/docs/for-ai-agents>.
- Every docs page as markdown at `/docs/<page>.md`; the index at <https://strig.vercel.app/llms.txt> and the full text at <https://strig.vercel.app/llms-full.txt>.
- Rust API: <https://docs.rs/strig>.
- [README.md](README.md), [docs/versioning.md](docs/versioning.md) (what is stable), [docs/migration.md](docs/migration.md), [SECURITY.md](SECURITY.md).
