# JavaScript

**English** · [Português (Brasil)](javascript.pt-BR.md) · [README](../../README.md)

## JavaScript: Node, Bun and the browser

```sh
npm install @the-hades-organization/strig
```

```js
import { load } from '@the-hades-organization/strig';
const { Engine, Context } = await load(); // native on Node/Bun, wasm in the browser

const engine = new Engine(spec); // the same EngineSpec JSON as in Rust
const ctx = new Context({ grants });
engine.check(ctx, { subject, permission: 'document.view', resource });
engine.apply({ actor, current, mutation: { add: grant }, invariants, audit: { level: 'standard' } });
```

On Node and Bun, `load()` tries the native module and falls back to wasm. Set `STRIG_BACKEND=native` or `STRIG_BACKEND=wasm` to force one.

The native module ships as one small package per platform, installed by npm as an optional dependency of `@the-hades-organization/strig` (a typical install is about 2 MB to download and 8 MB on disk):

| Platform | Package |
| --- | --- |
| Linux x64 and arm64 (glibc) | `strig-linux-x64-gnu`, `strig-linux-arm64-gnu` |
| macOS Intel and Apple silicon | `strig-darwin-x64`, `strig-darwin-arm64` |
| Windows x64 | `strig-win32-x64-msvc` |

Any other platform (Alpine/musl, for example) runs on the wasm backend, which is bundled in the main package. If you install with `--omit=optional` (or `--no-optional`), `load()` falls back to wasm too, and `STRIG_BACKEND=native` throws an error naming the package to install.

The JSON spec covers the built-in overrides, `resource_owner` and `permission_holder`. Custom condition functions (`call`), custom overrides and custom invariants are not part of the spec: in JS they are synchronous callbacks passed to the `Engine` constructor (see "Rules written in JavaScript").

### In the browser

`PermissionClient` (`/client`) connects over SSE or WebSocket, keeps the capabilities of each scope and decides locally with the same engine. Use it to shape the interface; the server still decides on every operation.

```js
import { PermissionClient } from '@the-hades-organization/strig/client';
const client = new PermissionClient({ url: '/permissions/events', scopes, strig, engine }).connect();
client.on('capabilities', () => render());
client.can('document.edit', resource);
```

### Cost of a call and batches

A `Context` keeps its grants, tuples, `env` and instant on the Rust side, so a decision never sends them again; change them with `addGrant` (the same `id` replaces), `removeGrant`, `addTuple`, `removeTuple`, `setNow` and `setEnv`. What still crosses the boundary on each call is the request, and the binding sends it as one `JSON.stringify` string (the decision comes back the same way) when it is plain JSON; a request with `undefined`, `NaN`, functions, bigints or class instances takes the original path and its errors. `check` answers a boolean without building the `Decision`.

To decide many requests against one `Context` and one instant, cross the boundary once:

```js
const allowed = engine.checkMany(ctx, requests);   // boolean[], in order
const traces = engine.explainMany(ctx, requests);  // Explanation[], in order
```

A request that cannot be read throws and decides none; it never becomes a silent `false`. Numbers per case are in [`docs/benchmarks.md`](../benchmarks.md).

### Rules written in JavaScript

The `call` condition function, your own override and your own `Invariant` exist in JS too, as synchronous callbacks passed to the `Engine` constructor. The engine calls them in the middle of a decision or of `apply`; they show up like the native ones: the `explain` trace names the override, a refusal carries your violation, and the audit records it as it records the built-in invariants.

```js
const engine = new Engine(spec, {
  // `call` conditions: { op: 'call', func: 'same_dept', args: [{ attr: 'subject.dept' }, { attr: 'resource.dept' }] }
  conditions: { same_dept: ([a, b]) => a === b },
  // Decides before the grants: 'allowed', 'denied' or 'abstained' (nothing). `except` skips permissions.
  overrides: [{ name: 'frozen', except: ['project.view'], evaluate: ({ permission }) => (frozen ? 'denied' : undefined) }],
  invariants: {
    // The role of an environment never exceeds the global one.
    env_role_within_global({ mutation }) {
      if (!('assign_role' in mutation)) return;
      const { subject, role } = mutation.assign_role;
      if (role.scope?.kind !== 'environment' || rank(role.role) <= globalRank(subject)) return;
      return { message: `${role.role} in the environment exceeds the global role`, suggestion: downgrade(subject, role) };
    },
    // A role in use is not deleted.
    role_in_use({ mutation, before }) {
      if (!('remove' in mutation)) return;
      const grant = before.find((g) => g.id === mutation.remove.id);
      if (grant?.subject.kind === 'role' && inUse(grant.subject.id)) return `role ${grant.subject.id} is in use`;
    },
  },
});

engine.apply({ actor, current, mutation, invariants: [{ kind: 'custom', name: 'env_role_within_global' }, { kind: 'custom', name: 'role_in_use' }] });
```

- A condition function gets the resolved operands and returns a boolean. An invariant gets `{ actor, mutation, before, after, now }` (the `mutation` has the shape `apply` takes) and returns nothing to accept, or a text, or `{ message, suggestion? }` to refuse. The `suggestion` is a change; the governance re-checks it against every invariant before it surfaces.
- **A throw denies, never crashes.** A condition that throws (or does not return a boolean) is a condition error: an allow grant does not apply, a deny grant still does, and the trace carries the message. An override that throws answers `denied`. An invariant that throws refuses with the message of the error.
- **Callbacks are synchronous.** A promise is not awaited; it is a wrong answer and denies like a throw.
- **No re-entry.** A callback that calls the engine, or changes another `Context`, gets `REENTRANT_CALL`; changing the `Context` under decision is refused by the runtime. Read what you need before the call and keep it in the closure.
- A custom override is opaque to listings (`list`), like any override that does not describe its reach: the resources it might decide on stay as residue, never as allowed.

### Resolving the resource path and the subject roles in the engine

A request has to say where the resource sits (`resource.path`) and which roles the subject holds (`subject.roles`). Instead of building both on every call, register how to get them once, in `hooks.resolver`; `check`, `checkMany`, `decide`, `explain` and `list` (and their `*Async` twins) fill in what the request leaves out. It works the same on the native and the Wasm backend, and it is optional.

```ts
const engine = new Engine(spec, {
  resolver: {
    // `{ kind: 'document', id: 'd1' }` -> the whole path, most specific first, starting at that same step.
    resourcePath: (resource) => paths.get(resource), // sync, or async with the *Async methods
    // `{ kind: 'user', id: 'ana' }` -> role names or full assignments.
    subjectRoles: (subject) => roles.get(subject.id),
    timeoutMs: 2000, // longest wait of an async resolver (5000 by default)
    unknown: 'warn', // 'warn' (default), 'error' or 'ignore': see below
    onWarning: ({ kind, name }) => log.warn(`not in the catalog: ${kind} ${name}`),
  },
});

await engine.checkAsync(context, {
  subject: { kind: 'user', id: 'ana' },            // no `roles`: asked of subjectRoles
  permission: 'document.view',
  resource: { path: [{ kind: 'document', id: 'd1' }] }, // one step: asked of resourcePath
});
```

- A request that carries the data is judged as before: a `resource.path` of more than one step, or a `subject.roles` array (even an empty one), is never replaced.
- A resolver that throws, answers with the wrong shape, returns a path that does not start at the resource or, in an `*Async` call, does not answer within `timeoutMs`, denies. `check` and `checkMany` give `false`, `decide` gives a `deny` with the warning `resolver_failed`, and the calls that cannot say no (`explain`, `list`, `whyNot`, ...) throw `RESOLVER_FAILED`. A synchronous call does not wait for a Promise: use the `*Async` methods with async resolvers.
- Each resolver runs once per distinct input in a `checkMany`: subjects share a call only when `kind`, `id` and `attrs` are equal. Data that cannot be compared (a class instance, a function) is not shared.
- A resource kind, a role or a permission that the catalog does not declare is reported once to `onWarning` (or `console.warn`); with `unknown: 'error'` the call throws `UNKNOWN_CATALOG_ENTRY`. Roles are compared only when the spec declares some.
- `Exclusive` and `apply` call the engine directly and do not use the resolver.

### Real time on a JS backend

`/server` has `Hub`, `openSession`, `sseResponse` (Fetch API: Bun.serve, Hono, Deno), `pipeSse` (Node's `http`) and three transports: `redisTransport` (node-redis and Bun's `RedisClient`), `ioredisTransport` and `pgTransport` (the `pg` package). Notices use the `strig-sync` format, so Rust and JS instances can share a channel.

### Grants and roles in a JSON file

For a system with neither Postgres nor Redis, `/store` keeps the grants and the role assignments in one JSON file (Node and Bun):

```ts
import { openJsonStore } from '@the-hades-organization/strig/store';

const store = await openJsonStore({ path: './strig.json', createIfMissing: true });
const provider = engineProvider({ engine, Context, loadGrants: store.loadGrants }); // the grant source
const subject = store.subject({ kind: 'user', id: 'ana' });                          // + the roles in the file

const result = await store.apply(engine, { actor, mutation: { assign_role: { subject, role: { role: 'admin' } } }, invariants });
// accepted: the new grants and roles are written; refused: nothing is written
```

- **File:** `{ "version": 1, "grants": [...], "roles": { "<subject id>": [<assignment>, ...] } }`. Roles themselves (the hierarchy) stay in the engine spec; the file holds who has which. `roles` holds subjects of kind `user`; other kinds go in `"rolesByKind": { "<kind>": { "<id>": [...] } }`, and the file is then `version` 2. `assignRole('ana', ...)` is the user; pass `{ kind: 'service', id: 'ci' }` for any other subject.
- **Fails closed.** A missing file, invalid JSON, a repeated grant id or a `version` other than 1 or 2 throws `JsonStoreError` (`STORE_NOT_FOUND`, `STORE_CORRUPT`, `STORE_VERSION`) on load. The store never starts empty on its own; `createIfMissing` is the explicit way to start one.
- **Writes are atomic and serialised.** Temp file in the same directory, `fsync`, `rename`, then `fsync` of the directory. Calls in one process queue up; between processes a `<file>.lock` (created with `O_EXCL`) is held, and a lock whose owner died on this host, or that is older than `lockStaleMs` (30 s), is taken over. Each change re-reads the file under the lock, so processes do not overwrite each other. `STORE_LOCK_TIMEOUT` after `lockTimeoutMs` (5 s).
- **Changes:** `addGrant`, `updateGrant`, `removeGrant`, `assignRole`, `revokeRole`, `setRoles`, or `apply(engine, input)`, which runs the governance over the grants the file holds right now and persists what it accepts.
- **Reload:** `reload()` after an outside edit, or `watch()` to reload on its own (it watches the directory, since the rename replaces the file). A bad file on reload keeps the last good snapshot, throws from `reload()` and goes to `onError` from `watch()`. `onChange` fires after every reload and write.
- Not here: audit records and a Rust-only store.

### Express, Fastify and NestJS

The three integrations take the same options and decide on each route:

```js
import { load, scopeFromString } from '@the-hades-organization/strig';
import { authorize } from '@the-hades-organization/strig/express';

const { Engine, Context } = await load();
const options = {
  subject: (req) => (req.headers['x-user'] ? { kind: 'user', id: req.headers['x-user'] } : undefined),
  resource: (req) => scopeFromString(`document:${req.params.id}/org:o1`),
  local: { engine: new Engine(spec), context: new Context({ grants }), now: () => Date.now() },
};

app.get('/doc/:id', authorize({ ...options, permission: 'document.view' }), handler);
```

| Option | Meaning |
|---|---|
| `subject(req)` | The subject; returning nothing answers `401`. |
| `resource(req)` | The resource. |
| `local: { engine, context, now }` or `remote: RemoteClient` | Where the decision comes from. Pass exactly one. |

The request never passes unless the decision allows it:

| Outcome | Status | Change it with |
|---|---|---|
| No subject | `401` | `unauthenticatedStatus` |
| Denied | `403` | `denyStatus` |
| The decision could not be made | `503` | `failureStatus` |
| Your `subject` or `resource` function threw | `500`, with no detail | `errorStatus`, `onError` |

- **Fastify** (`/fastify`): the same `authorize`, plus a `plugin` that adds `fastify.strigCan`.
- **NestJS** (`/nestjs`): `@Can('document.view')` on a handler or controller, with `new StrigGuard(options)` as the guard.

#### One route table, deny by default

To keep every rule in one place, give the integration a table instead of a permission per handler. A request no rule covers is refused (`denyStatus`, 403); a route is public only when its rule says `public: true`.

```js
import { authorizeRoutes } from '@the-hades-organization/strig/express';

const routes = [
  { method: 'GET', path: '/health', public: true },
  { method: 'GET', path: '/doc/:id', permission: 'document.view', resource: (req, params) => docScope(params.id) },
  { method: ['PUT', 'DELETE'], path: '/doc/:id', permission: 'document.edit', resource: (req, params) => docScope(params.id) },
];
app.use(authorizeRoutes({ subject, local: { engine, context }, routes })); // before the routers
```

Paths use the framework syntax: literal segments, `:name` for one segment, a trailing `*` for one or more. The first matching rule decides, so write the specific ones first; `HEAD` falls under `GET` rules, and `*` as the method means any. The table matches the way the framework routes, so no request can slip past a protected rule into a broader public one: every segment is percent-decoded before the comparison (`/%61dmin/1` is `/admin/1`; `%2F` stays inside its segment; a malformed escape matches nothing), and literals ignore case with `caseSensitive: false`. The default is the framework's own: Express ignores case, Fastify is case sensitive (set `caseSensitive` on the table if you changed the Fastify option), Nest follows its platform. Pass `{ caseSensitive: false }` to `assertRoutesCovered` for an Express app. Each rule has `permission` or `public: true` (a bad table throws at startup). `resource` receives the request and the matched `params`: at app level Express has not filled `req.params` yet.

- **Express** (`/express`) and **Fastify** (`/fastify`): `authorizeRoutes(options)` is a global middleware or `onRequest` hook (`fastify.addHook('onRequest', ...)`). It also answers 403 for URLs with no route, and a CORS preflight needs a rule or has to be answered before it.
  Fastify (and Nest on Fastify) decides on the route the router resolved (its pattern with the params filled in), so router options such as `useSemicolonDelimiter` or `caseSensitive` cannot send a request to a handler through a looser rule; a request with no resolved route is denied. Express (and Nest on Express) matches `originalUrl` and also what the router will see (`baseUrl` + `url`) and refuses the request when the two land on different rules, so mount the table before any rewrite or `method-override` middleware.
- **NestJS** (`/nestjs`): `{ provide: APP_GUARD, useValue: new StrigRouteGuard(options) }`. The table decides first. If it allows, a `@Can` on the handler adds a second check that must also pass: `@Can` narrows, it never opens what the table denies (and it applies on a `public` rule too). A handler without `@Can` needs nothing else.

Put the table under test so it cannot drift from the app (`/testing`):

```js
import { expressRoutes, assertRoutesCovered } from '@the-hades-organization/strig/testing';

assertRoutesCovered(expressRoutes(app), routes); // throws listing routes with no rule and rules with no route
```

`expressRoutes(app)` reads an Express 4 or 5 app or router (nested routers included, not mounted sub-apps); `nestRoutes(app)` does it for a Nest app on the Express adapter after `app.init()`; on Fastify call `collectFastifyRoutes(fastify)` before registering routes and pass the array it returns once the app is ready. `auditRoutes(routes, table)` returns `{ uncovered, unusedRules, ok }` if you prefer to assert yourself.

Express, Fastify and NestJS are optional peer dependencies. An integration you do not import costs nothing, and importing one whose peer is missing throws `MissingPeerError`.

To get decisions from a [decision server](server.md#decision-server-and-remote-client) instead, pass a `RemoteClient` (`/remote`) as `remote`. It has a timeout and a breaker, and denies when there is no answer:

```js
import { RemoteClient } from '@the-hades-organization/strig/remote';
const remote = new RemoteClient({ url: 'http://127.0.0.1:8080', timeoutMs: 250 });
const { allowed } = await remote.check({ subject, permission: 'document.view', resource });
```

### Catalog types for the frontend

A permission can carry its display name and description per locale (`labels` / `descriptions`, next to `label` / `description`; in Rust `PermissionDef::localized_label("pt-BR", "Editar")`). They are optional and are not declared in the policy language, only in the catalog export (JSON) or the builder. `strig-types` turns an exported catalog into one `.ts` file with the `PermissionId` union, a `PERMISSIONS` constant with the metadata and the helpers `isPermissionId`, `permissionLabel` and `permissionDescription` (locale with fallback to the default text). The output is sorted, so it only changes when the catalog does.

```sh
npx strig-types catalog.json -o src/permissions.generated.ts
```

```ts
import { generateTypes } from '@the-hades-organization/strig/types'; // same thing, as a function
import { PermissionClient } from '@the-hades-organization/strig/client';
import type { PermissionId } from './permissions.generated';

const engine = new strig.Engine<PermissionId>(spec); // strict: check, explain, list, whoCan... take only the ids; without the parameter, any string
const client = new PermissionClient<PermissionId>(/* ... */);
client.can('users:read', resource); // only ids of the union compile; narrow a plain string with isPermissionId first
```

### React and Angular

`/react` and `/angular` put the real-time [`PermissionClient`](storage-and-real-time.md#real-time) (`/client`) behind the usual UI primitives. The decision is local, on the capabilities the stream delivers, and the answer is **deny** whenever there is none: before the first capabilities, after a disconnect, during a resync, on the server (SSR) and for a scope the grants do not cover. React 18 and 19, Angular 17+ (standalone, signals). Both take the `PermissionId` generated by `strig-types` as the type parameter.

```tsx
import { PermissionClient } from '@the-hades-organization/strig/client';
import { StrigProvider, useCan, Can, useStrigStatus } from '@the-hades-organization/strig/react';
import type { PermissionId } from './permissions.generated';

const client = new PermissionClient<PermissionId>({ url: '/strig/stream', scopes: [project], strig, engine });

<StrigProvider client={client}>
  <Can<PermissionId> permission="document.edit" resource={doc} fallback={<ReadOnly />}>
    <Editor />
  </Can>
</StrigProvider>;

const canEdit = useCan<PermissionId>('document.edit', doc); // re-renders when capabilities arrive
const { connected, resyncing, error } = useStrigStatus();
```

`StrigProvider` opens the stream on mount and closes it on unmount (`connect={false}` leaves that to you), and never connects on the server. Without a provider every hook denies.

```ts
// app.config.ts
import { provideStrig } from '@the-hades-organization/strig/angular';
providers: [provideStrig(client)]; // { connect: false } to open the stream yourself

// component
import { StrigCanDirective, StrigService, strigCanActivate } from '@the-hades-organization/strig/angular';
// template: <button *strigCan="'document.edit'; resource: doc; else readOnly">Edit</button>
canEdit = inject(StrigService<PermissionId>).can('document.edit', this.doc); // Signal<boolean>; arguments may be signals

// routes
{ path: 'doc/:id', canActivate: [strigCanActivate<PermissionId>('document.view', (route) => resourceOf(route))] }
```

The route guard waits for the first capabilities (`waitMs`, default 5000 ms) so a deep link is not refused while the stream opens, then decides locally; a timeout or a deny returns `false`, or whatever `onDeny` returns (run in the injection context, so it can return a `UrlTree`).

React and Angular are optional peer dependencies and are imported statically, so your bundler resolves its own copy (a copy loaded behind its back could be a second React and break the hooks). A missing peer therefore fails at module resolution with the loader's own error naming the package, not with `MissingPeerError` as the Express, Fastify and NestJS integrations do. The package ships Angular as partial Ivy output for the Angular linker. Vue and Svelte can follow the same way: the bridge in `client-bridge.ts` is framework-neutral and each binding is about a hundred lines.

### Next.js and Tauri

Nothing here is required: `load()`, `useCan` and `PermissionClient` work as before. This section is for the two places where the browser engine needs a little care. The runnable versions are in `examples/nextjs` (App Router, a Server Component and a Client Component) and `examples/tauri` (Vite frontend with `await load()` at boot).

**The engine loads on the client only.** `StrigEngineProvider` calls `load()` in an effect, so the server never touches the `.wasm`. It renders the same thing on the server and on the first client render (engine `loading`, every check denies), so hydration cannot diverge. Once the engine is ready it builds your client with `create(strig)` and provides it to the same `useCan`, `<Can>` and `useStrigStatus`:

```tsx
'use client';
import { PermissionClient } from '@the-hades-organization/strig/client';
import { StrigEngineProvider, useCanState, useStrigEngine } from '@the-hades-organization/strig/react';

const create = (strig) =>
  new PermissionClient({ url: '/strig/stream', scopes: [project], strig, engine: new strig.Engine(spec) });

<StrigEngineProvider create={create}>
  <Edit />
</StrigEngineProvider>;

function Edit() {
  const { allowed, ready } = useCanState('document.edit', doc); // useCan keeps its signature and stays synchronous
  const engine = useStrigEngine(); // { status: 'loading' | 'ready' | 'error', strig, error }
  if (!ready) return <Spinner />; // not "denied": no final answer yet
  return allowed ? <Editor /> : <ReadOnly />;
}
```

`useCan` denies while the engine loads, on the server and when the load fails; `useCanState` adds `ready`, which is `false` until capabilities are in. A failed load is `ready: true, allowed: false` for good, with the error in `useStrigEngine()`, so the screen does not wait forever. Decisions computed on the server and passed as an initial value are not offered: a value the client has not confirmed is a value to distrust, and the deny-first render costs one frame.

**Outside React.** After `await load()` resolves, `loaded()` returns the engine (or `undefined` before that) for synchronous code. Nothing is allowed before the load:

```ts
import { load, loaded } from '@the-hades-organization/strig';
await load({ wasm }); // once, at boot
const strig = loaded(); // Strig | undefined
```

**Synchronous load, optional.** If you already hold the module, `loadSync({ wasm })` takes a `WebAssembly.Module` or the bytes, fetches nothing and returns the engine. Invalid input throws and leaves nothing loaded, and so does calling it while a `load()` is still in flight (await that `load()` instead; a second `load()` joins the one in flight). The `.wasm` is not embedded in the bundle by default, and `loadSync` is not the default path:

| Path | Use it when | Cost |
| --- | --- | --- |
| `load()` (async) | Most apps: the browser, Next.js, Tauri with the `.wasm` as an asset | One extra request for the `.wasm` (6.6 MB, about 1.5 MB gzip) |
| `loadSync({ wasm: bytes })` | The bytes are already in memory: Tauri with the file embedded or read from disk, tests | Compiles on the calling thread (about 5 ms warm in Chromium 159 on the author's machine; a cold compile is slower), and browsers limit synchronous compilation of large modules on the main thread, so check the limit of the browsers you support |
| `loadSync({ wasm: module })` | A `WebAssembly.Module` compiled elsewhere (a worker with `WebAssembly.compile`, a previous `load`) | Instantiation only |

In Node, `loadSync()` loads the native module and `loadSync({ wasm })` throws; use `load({ backend: 'wasm' })` there.

**The `.wasm` asset.** `@the-hades-organization/strig/wasm` points at the file. Let the bundler resolve the URL, or copy it to `public/`, and pass it to `load({ wasm })` (a URL, `Response`, bytes or `WebAssembly.Module`). Next.js (webpack) and Vite emit the asset on their own when the browser entry is imported; the `wasm` option is for when you want to choose the URL. If the server answers with the wrong MIME type, `instantiateStreaming` fails and the load falls back to reading the bytes: it resolves, it never hangs, and a `.wasm` that is missing rejects without allowing anything. A rejected `load()` is not cached, so calling it again retries.

**Next.js.** `dist/react.js` starts with `'use client'`, so a Server Component can import `Can` and the provider without a wrapper file. The `node` condition of `exports` resolves the native addon for the server bundle, and `next build` of `examples/nextjs` passes without `serverExternalPackages`, because the engine is only imported by code that runs in the browser. If you import `@the-hades-organization/strig` itself from server code, that is the native addon: keep it out of Client Components.

**Tauri.** The webview serves your files from its own protocol (`tauri://localhost`, `http://tauri.localhost`, WebKitGTK on Linux). Import the `.wasm` as a URL (`?url` in Vite), `await load({ wasm })` before the first render and call `loaded()` after. Add `'wasm-unsafe-eval'` to `script-src` in the CSP. The example ran in headless Chromium; `tauri build` itself was not run in the repository's checks.

### Filtering a listing in Prisma, Drizzle and Kysely

`engine.list(...)` says what a subject can reach in a kind; `/prisma`, `/drizzle` and `/kysely` turn that answer into the `where` of your ORM, with the same meaning as `PgTables` has in Rust. Each takes the `list` result and a mapping of where the resource keeps what the filter reads, and returns `{ permission, where, settled?, residual }`. Drizzle and Kysely are optional peers (Kysely is never imported: its builder arrives as the callback argument); Prisma needs none, since the `where` is a plain object.

```ts
import { toWhere } from '@the-hades-organization/strig/prisma';

const result = engine.list(ctx, subject, 'document.view', 'document', { layout: ['document', 'project', 'org'] });
const { where, settled, residual } = toWhere(result, {
  kind: 'document',
  id: 'id',
  paths: { project: 'projectId', org: 'project.orgId' }, // a dotted path crosses a to-one relation
  attrs: { owner: 'ownerId' },
  optionalRelations: ['project'], // Prisma only: relations that may be absent
});
const documents = await prisma.document.findMany({ where });
```

```ts
import { toWhere } from '@the-hades-organization/strig/drizzle'; // paths: { project: documents.projectId, ... }
const { where } = toWhere(result, { kind: 'document', id: documents.id, paths: { project: documents.projectId, org: documents.orgId } });
const rows = await db.select().from(documents).where(where);

import { toWhere as toKyselyWhere } from '@the-hades-organization/strig/kysely'; // columns as strings
const { where: kyselyWhere } = toKyselyWhere(result, { kind: 'document', id: 'id', paths: { project: 'project_id', org: 'org_id' } });
const rows2 = await db.selectFrom('document').selectAll().where(kyselyWhere).execute();
```

- **Fails closed.** A kind or attribute the filter reads and the mapping lacks, an expression node with no query form, a filter for another kind than the mapping's: all throw `OrmFilterError` (`code`: `UNMAPPED_KIND`, `UNMAPPED_ATTRIBUTE`, `UNSUPPORTED_EXPR`, `UNSUPPORTED_VALUE`, `KIND_MISMATCH`). Nothing becomes "all rows"; what is certainly empty becomes an impossible condition.
- **A deny reaches only what it names.** Every test is true or false, never `NULL`, so `NOT (project_id = 'p2')` keeps the rows with no project, as `engine.check` does. In Prisma the negation is pushed to the fields (`{ OR: [{ projectId: null }, { projectId: { not: 'p2' } }] }`), and a relation that can be absent is listed in `optionalRelations`; one left out only costs rows a deny would drop, never opens access.
- **A residue is not permission.** A condition over the resource, an override or a strategy the database cannot settle stays in `residual`. `where` is the upper bound (every row that may be allowed) and `settled` the lower bound (rows allowed whatever the residue says), present only with a residue: check the rows of `where` outside `settled` with `engine.check`. Without a residue `where` is exact.
- **One contract.** Each module also exports an object (`prisma`, `drizzle`, `kysely`) with `toWhere(filter, mapping)`, typed over the `PermissionId` from `strig-types`.

The unit tests check the object each adapter builds, and an oracle runs every scenario (allow by kind, by anchor, by exact id, denies that cut, a condition that stays a residue) against SQLite (Drizzle and Kysely) and an evaluator of the Prisma shape, comparing the rows with the ids `engine.list` resolves. TypeORM, Sequelize and MikroORM have no adapter yet; the mapping and the compiler (`bounds`, `Emitter`) are what a new one would reuse.
