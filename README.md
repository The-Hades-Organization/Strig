<p align="center">
  <img src="assets/banner.svg" alt="Strig: who can do what, and why. RBAC, ABAC and ReBAC, one decision engine for Rust." width="100%">
</p>

# Strig

[![CI](https://github.com/The-Hades-Organization/Strig/actions/workflows/ci.yml/badge.svg)](https://github.com/The-Hades-Organization/Strig/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Rust 1.88+](https://img.shields.io/badge/rust-1.88%2B-orange.svg)
[![crates.io](https://img.shields.io/crates/v/strig.svg)](https://crates.io/crates/strig)
[![docs.rs](https://img.shields.io/docsrs/strig)](https://docs.rs/strig)
[![npm](https://img.shields.io/npm/v/@the-hades-organization/strig.svg)](https://www.npmjs.com/package/@the-hades-organization/strig)

**English** · [Português (Brasil)](README.pt-BR.md)

Strig was named Themis up to 0.5.0.

Strig is an authorization library and policy engine for Rust, Node, Bun, the browser, Python, Go and the JVM, with one decision engine for RBAC, ABAC and ReBAC. You declare a permission catalog, hand the engine your grants, and ask whether a subject may do something to a resource. RBAC, ABAC and ReBAC are evaluated over the same grants. Changes to grants go through governance rules, are audited, and can be pushed in real time to other instances and to the browser.

The core does no IO, needs no async runtime and compiles to WebAssembly. Real time, transports and the JavaScript bindings are separate, optional crates.

[Documentation](https://strig.vercel.app/docs) · [Playground](https://strig-playground.vercel.app) · [API on docs.rs](https://docs.rs/strig) · [Changelog](CHANGELOG.md) · [For AI agents](https://strig.vercel.app/docs/for-ai-agents) · [AGENTS.md](AGENTS.md) · [Security](SECURITY.md)

> [!NOTE]
> The public API is frozen since 1.0: only a major version breaks it, and CI checks the Rust API (`cargo semver-checks`), the `.d.ts` and `.pyi` snapshots, the policy JSON, the audit format and the wire protocol against frozen fixtures. The [versioning and deprecation policy](docs/versioning.md) says what counts as public API and what breaks it, [migration.md](docs/migration.md) shows what to change when you upgrade, and [benchmarks](docs/benchmarks.md) has the numbers.

> [!IMPORTANT]
> **What 1.0 guarantees.** The stable core is the Rust engine (`strig` and its integration crates), the JSON spec, the policy language, the audit format and the npm package. The Python package, the Go module, the Java and Kotlin package, the Wasm ABI, the `strig-cli`, `strig-lsp` and `strig-inspect` applications, and the `strig-server` binary with its container image and Helm chart are **experimental**: they can change in a minor version until [versioning.md](docs/versioning.md#what-10-guarantees-and-what-is-experimental) says otherwise.

If this tool is useful to you, consider leaving a ⭐: it helps other people find it.

## Why Strig

Authorization rules tend to spread over `if` statements, and then nobody can say who has access or why a request was refused. Strig keeps the rules as data, in one place, and answers four questions about them:

| Question | Call |
|---|---|
| May this subject do this to this resource? | `decide` |
| Which grant, or missing grant, decided? | `explain` |
| What is the smallest change that would allow it? | `why_not` |
| Who can do it, and which resources can someone reach? | `who_can`, `list` |

When it cannot decide (a missing attribute, a store that does not answer, no grant), the answer is deny.

## Install

```sh
cargo add strig                             # Rust
cargo add strig --features dsl              # Rust, with the policy language
npm install @the-hades-organization/strig   # Node, Bun and the browser
pip install strig-auth                      # Python (import strig), experimental
go get github.com/The-Hades-Organization/Strig/bindings/go@latest   # Go 1.25+, experimental
```

On PyPI the package is `strig-auth`; the one named `strig` belongs to someone else. The Java and Kotlin package is not on Maven Central yet: [build it from this repository](docs/guide/bindings.md#java-and-kotlin).

| Tool | Get it | For |
|---|---|---|
| `strig` (CLI) | `cargo install strig-cli --locked` | [Test](docs/guide/policy-language.md#testing-a-policy), [diff and lint](docs/guide/policy-language.md#diff-and-lint-of-a-policy) a policy, read an audit trail, import from Casbin and OpenFGA |
| [`strig-server`](docs/server.md) | `ghcr.io/the-hades-organization/strig-server` (tags such as `1.2.0` and `latest`) | Decisions over HTTP, AuthZEN and Envoy, with a write API |
| [`strig-mcp`](packages/strig-mcp/README.md) | `npx -y @the-hades-organization/strig-mcp --policy <path>` | An AI assistant that asks questions about a policy |

Features of the `strig` crate:

| Feature | Default | Adds |
|---|---|---|
| `audit` | yes | Audit trail for grant changes and decisions, with a hash chain |
| `exclusive` | no | One holder per resource, with priority and preemption |
| `conformance` | no | Turns on `exclusive` and adds `strig::exclusive_conformance`, the battery an `ExclusiveStore` adapter runs in its tests (not stable API) |
| `dsl` | no | The policy language: parse, validate, convert, format. No IO, works in wasm |
| `dsl-fs` | no | `dsl` plus reading and writing `.strig` files and directories |

## Quick start

```rust
use strig::*;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let catalog = Catalog::builder()
        .target_kinds(["project", "doc_type", "document"])
        .broad_target("org")
        .permission(PermissionDef::new("document.export").targets(["project", "document"]))
        .permission(
            PermissionDef::new("document.invoice.export")
                .targets(["doc_type", "document"])
                .implied_by(["document.export"]),
        )
        .build()?;

    let engine = Engine::builder(catalog).build()?;

    let grants = vec![
        Grant::allow("g1", SubjectMatcher::role("member"), "document.export", TargetSelector::kind("org"))
            .scoped(Anchor::new("org", "acme")),
        Grant::deny("g2", SubjectMatcher::Any, "document.invoice.export", TargetSelector::exact("doc_type", "invoice")),
    ];

    let dave = Subject::user("dave").with_role_in("member", Anchor::new("org", "acme"));
    let invoice = Resource::new("document", "d1")
        .within("doc_type", "invoice")
        .within("project", "p1")
        .within("org", "acme");

    let ctx = Context::new(&grants);
    let export_invoice = engine.decide(&ctx, &Request::new(&dave, "document.invoice.export", &invoice));
    let export = engine.decide(&ctx, &Request::new(&dave, "document.export", &invoice));
    println!("{:?} {:?}", export_invoice.effect, export_invoice.reason);
    println!("{:?} {:?}", export.effect, export.reason);
    Ok(())
}
```

```text
Deny Grant { grant_id: "g2", permission: "document.invoice.export", rank: 1, strategy: "deny_overrides" }
Allow Grant { grant_id: "g1", permission: "document.export", rank: 3, strategy: "deny_overrides" }
```

Dave may export documents anywhere in `acme` (`g1`), but not invoices: `g2` sits on `doc_type:invoice`, one step from the document (`rank: 1`), while `g1` sits on `org:acme`, three steps away (`rank: 3`). The rank counts steps from the resource itself (rank 0), and `MostSpecific` lets the lowest rank decide (the default, `DenyOverrides`, lets any applicable `deny` win whatever its rank).

### In JavaScript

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
engine.whyNot(ctx, ask('project.edit')); // what would allow it
engine.whoCan(ctx, 'project.view');      // [{ type: 'role', id: 'member' }]
```

The same engine can be configured from JSON, TOML or YAML through `EngineSpec`, or from a `.strig` file in the [policy language](docs/dsl.md). `EngineSpec::builder()` returns the `EngineBuilder`, so you can add in code what does not serialize, such as condition functions.

[AGENTS.md](AGENTS.md#minimal-example) has the example above in Python too, and the start of it in Go and Java, and `cargo run -p strig --example documents` runs the three models in one domain; `cargo run -p strig-axum --example server` is a real-time server over SSE and WebSocket.

## Is it for you?

| If you want | Then |
|---|---|
| RBAC, ABAC and ReBAC decided inside your application, with the reason for each answer | Strig, as a library |
| The same decisions for services in other languages | [`strig-server`](docs/server.md), over HTTP, AuthZEN or Envoy, or one of the bindings |
| Rules on who may change access, approvals, temporary access and an audit trail that shows tampering | Strig: [governance and auditing](docs/guide/governance.md) are part of it |
| To come from Casbin or OpenFGA | [`strig import`](docs/guide/policy-language.md#migrating-from-casbin--openfga) reads their models and says what has no faithful translation |
| Relations shared by many services in a managed, distributed store | A Zanzibar-style service such as OpenFGA. Strig keeps tuples in memory, Postgres or Redis and evaluates them in the process |
| Login, sessions or users | An identity provider. Strig takes the subject you give it as already established |

Before you start, know that:

- The engine has no clock. Pass the instant of the decision, or an `allow` with a validity window does not apply (a `deny` with one still does).
- The router of the `strig-server` crate does not authenticate its callers. The `strig-server` binary authenticates the callers of its HTTP decision and write routes, with keys or tokens, and has no rate limit. Its optional Envoy gRPC listener (off by default) does not authenticate: only Envoy should reach it.
- Conditions, overrides and invariants of your own can be written in Rust, JavaScript and Python, not in Go or Java yet.
- In the browser, `PermissionClient` decides what the interface shows. The server still has to decide on every operation.

## Guides

The [documentation site](https://strig.vercel.app/docs) has a page for each task. The guides below are in this repository, in English and Portuguese.

**[Packages and concepts](docs/guide/overview.md)**

- <a id="crates"></a>[Crates](docs/guide/overview.md#crates)
- <a id="concepts"></a>[Concepts](docs/guide/overview.md#concepts)
- <a id="how-a-decision-is-made"></a>[How a decision is made](docs/guide/overview.md#how-a-decision-is-made)
- <a id="the-three-models"></a>[The three models](docs/guide/overview.md#the-three-models)<a id="rbac"></a><a id="abac"></a><a id="time-zones"></a><a id="rebac"></a>
- <a id="validity-windows"></a>[Validity windows](docs/guide/overview.md#validity-windows)
- <a id="field-permissions"></a>[Field permissions](docs/guide/overview.md#field-permissions)
- <a id="why-not-what-would-allow-it"></a>[Why not? What would allow it](docs/guide/overview.md#why-not-what-would-allow-it)
- <a id="reverse-queries-and-filtered-listing"></a>[Reverse queries and filtered listing](docs/guide/overview.md#reverse-queries-and-filtered-listing)

**[Governance and auditing](docs/guide/governance.md)**

- <a id="governance"></a>[Governance](docs/guide/governance.md#governance)<a id="approving-a-change-before-it-applies"></a><a id="seeing-the-impact-of-a-change-before-it-applies"></a><a id="temporary-elevation-and-break-glass"></a><a id="separation-of-duties"></a><a id="rules-declared-in-the-catalog"></a><a id="access-recertification"></a>
- <a id="auditing"></a>[Auditing](docs/guide/governance.md#auditing)<a id="what-each-level-keeps"></a><a id="hash-chain"></a><a id="policy-version-and-hash-in-decisions"></a><a id="verifiable-by-third-parties"></a><a id="when-the-sink-fails"></a>

**[Exclusive resources, real time and Postgres](docs/guide/storage-and-real-time.md)**

- <a id="exclusive-resources"></a>[Exclusive resources](docs/guide/storage-and-real-time.md#exclusive-resources)<a id="across-processes"></a>
- <a id="real-time"></a>[Real time](docs/guide/storage-and-real-time.md#real-time)<a id="reading-your-own-writes"></a><a id="limits-on-a-session"></a>
- <a id="postgres-storage"></a>[Postgres storage](docs/guide/storage-and-real-time.md#postgres-storage)

**[Decision server and observability](docs/guide/server.md)**

- <a id="decision-server-and-remote-client"></a>[Decision server and remote client](docs/guide/server.md#decision-server-and-remote-client)<a id="authzen"></a><a id="envoy"></a>
- <a id="running-the-server"></a>[Running the server](docs/guide/server.md#running-the-server)
- <a id="observability"></a>[Observability](docs/guide/server.md#observability)

**[JavaScript](docs/guide/javascript.md)**

- <a id="javascript-node-bun-and-the-browser"></a>[JavaScript: Node, Bun and the browser](docs/guide/javascript.md#javascript-node-bun-and-the-browser)<a id="in-the-browser"></a><a id="cost-of-a-call-and-batches"></a><a id="rules-written-in-javascript"></a><a id="resolving-the-resource-path-and-the-subject-roles-in-the-engine"></a><a id="real-time-on-a-js-backend"></a><a id="grants-and-roles-in-a-json-file"></a><a id="express-fastify-and-nestjs"></a><a id="one-route-table-deny-by-default"></a><a id="catalog-types-for-the-frontend"></a><a id="react-and-angular"></a><a id="nextjs-and-tauri"></a><a id="filtering-a-listing-in-prisma-drizzle-and-kysely"></a>

**[Python, Go, Java and Kotlin](docs/guide/bindings.md)**

- <a id="python"></a>[Python](docs/guide/bindings.md#python)
- <a id="go"></a>[Go](docs/guide/bindings.md#go)
- <a id="java-and-kotlin"></a>[Java and Kotlin](docs/guide/bindings.md#java-and-kotlin)

**[Policy language and tools](docs/guide/policy-language.md)**

- <a id="policy-language"></a>[Policy language](docs/guide/policy-language.md#policy-language)<a id="in-node"></a><a id="diff-and-lint-of-a-policy"></a><a id="testing-a-policy"></a><a id="editor"></a><a id="macros"></a>
- <a id="for-ai-agents-recipes-and-an-mcp-server"></a>[For AI agents: recipes and an MCP server](docs/guide/policy-language.md#for-ai-agents-recipes-and-an-mcp-server)
- <a id="migrating-from-casbin--openfga"></a>[Migrating from Casbin / OpenFGA](docs/guide/policy-language.md#migrating-from-casbin--openfga)
- <a id="inspector-strig-inspect"></a>[Inspector (`strig-inspect`)](docs/guide/policy-language.md#inspector-strig-inspect)<a id="in-the-browser-1"></a>

**[Extending and developing](docs/guide/extending.md)**

- <a id="extension-points"></a>[Extension points](docs/guide/extending.md#extension-points)
- <a id="development"></a>[Development](docs/guide/extending.md#development)

**Reference**

- [Policy language](docs/dsl.md), [server configuration](docs/server.md), [HTTP API](crates/strig-server/API.md), [audit format](docs/audit-format.md)
- [Versioning and deprecation](docs/versioning.md), [migration between versions](docs/migration.md), [changelog](CHANGELOG.md), [benchmarks](docs/benchmarks.md)
- [Security policy](SECURITY.md), [contributing](CONTRIBUTING.md), [recipes for AI agents](docs/agents/README.md), [MCP server](packages/strig-mcp/README.md)

## License

[MIT](LICENSE). The fonts embedded in `strig-inspect` are under the SIL Open Font License 1.1 (see `crates/strig-inspect/assets/fonts`).
