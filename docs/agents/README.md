# Agent recipes: from question to code

Five questions that come up in most applications, each with the policy in the policy language, the check in TypeScript and the check in Rust. CI runs every example: the policies are the files in [`policies/`](policies), the Rust code is in `crates/strig/tests/agents_recipes.rs` and the TypeScript in `crates/strig-node/js/test/agents-recipes.ts`, and both tests fail when this page and the code differ.

The subject you pass is trusted as given; Strig does not authenticate anyone. A question with no applicable grant is denied.

In every snippet `policy` is the policy read from its file and `engine` is built from it: in Rust `policy.engine_spec().build()`, in TypeScript `new Engine(...)` over the catalog, roles, relations, strategy and overrides of `strig.compile(text)`. The grants, tuples and subjects of the policy are the data of each `Context`. See the two test files for the helpers (`declared`, `subjectOf`).

## Multi-tenant: organization, then project

Question: "Can Ana edit project p1 of Acme, and can Bruno, who belongs to another organization, see it?"

A project belongs to an organization, and a role is assigned in one organization (`scope = org:acme`). The resource path `project:p1/org:acme` carries the tenant, so a role held in another tenant never applies.

Policy (`policies/multi-tenant.strig`):

```strig
// Tenants: every project belongs to an organization, and a role held in one organization means nothing in another.
language blocks

target_kinds = [project]
broad_targets = [org]

permission project.view {
  targets = [project]
}

permission project.edit {
  targets = [project]
}

role member {
}

role maintainer {
  inherits = [member]
}

subject user:ana {
  assign maintainer {
    scope = org:acme
  }
}

subject user:bruno {
  assign member {
    scope = org:globex
  }
}

grant member-views {
  effect = allow
  subject = role member
  permission = project.view
  target = project
}

grant maintainer-edits {
  effect = allow
  subject = role maintainer
  permission = project.edit
  target = project
}
```

TypeScript:

```ts
const ctx = new Context({ grants: policy.grants as never });
const ask = (who: string, permission: string, project: string) =>
  engine.check(ctx, { subject: subjectOf(policy, who), permission, resource: scopeFromString(project) });

assert.equal(ask('ana', 'project.edit', 'project:p1/org:acme'), true); // maintainer of acme
assert.equal(ask('ana', 'project.view', 'project:p2/org:globex'), false); // her role means nothing in another tenant
assert.equal(ask('bruno', 'project.view', 'project:p1/org:acme'), false); // member of globex, not of acme
assert.equal(ask('bruno', 'project.view', 'project:p2/org:globex'), true);
assert.equal(ask('bruno', 'project.edit', 'project:p2/org:globex'), false); // members only view
```

Rust:

```rust
let ctx = Context::new(&policy.grants);
let ask = |who: &str, permission: &str, project: &Resource| {
    let subject = declared(&policy.subjects, who);
    engine
        .decide(&ctx, &Request::new(subject, permission, project))
        .is_allowed()
};
let acme = Resource::new("project", "p1").within("org", "acme");
let globex = Resource::new("project", "p2").within("org", "globex");

assert!(ask("ana", "project.edit", &acme)); // maintainer of acme
assert!(!ask("ana", "project.view", &globex)); // her role means nothing in another tenant
assert!(!ask("bruno", "project.view", &acme)); // member of globex, not of acme
assert!(ask("bruno", "project.view", &globex));
assert!(!ask("bruno", "project.edit", &globex)); // members only view
```

## Document sharing: viewers, editors and groups

Question: "Can Ana open document d1 because she is in the engineering group?"

This is ReBAC. A relation says who stands in which relation to a document, and `rewrite = this | editor` makes every editor a viewer. A group member counts through `group:eng#member`.

Policy (`policies/document-sharing.strig`):

```strig
// Sharing: a document has editors and viewers, and a viewer may be a whole group. Editors are viewers too.
language blocks

target_kinds = [doc, group]

permission doc.view {
  targets = [doc]
}

permission doc.edit {
  targets = [doc]
}

relation doc#editor {
  rewrite = this
}

relation doc#viewer {
  rewrite = this | editor
}

relation group#member {
  rewrite = this
}

tuples {
  doc:d1#editor@user:bob
  doc:d1#viewer@group:eng#member
  group:eng#member@user:ana
}

grant viewers-view {
  effect = allow
  subject = relation viewer
  permission = doc.view
  target = doc
}

grant editors-edit {
  effect = allow
  subject = relation editor
  permission = doc.edit
  target = doc
}
```

TypeScript:

```ts
const ctx = new Context({ grants: policy.grants as never, tuples: policy.tuples });
const ask = (who: string, permission: string) =>
  engine.check(ctx, { subject: { kind: 'user', id: who }, permission, resource: scopeFromString('doc:d1') });

assert.equal(ask('bob', 'doc.edit'), true); // an editor
assert.equal(ask('bob', 'doc.view'), true); // editors are viewers
assert.equal(ask('ana', 'doc.view'), true); // through the group eng
assert.equal(ask('ana', 'doc.edit'), false); // viewers do not edit
assert.equal(ask('carol', 'doc.view'), false); // unrelated, so deny
```

Rust:

```rust
let tuples: InMemoryTuples = policy.tuples.iter().cloned().collect();
let ctx = Context::new(&policy.grants).with_tuples(&tuples);
let doc = Resource::new("doc", "d1");
let ask = |who: &str, permission: &str| {
    let subject = Subject::user(who);
    engine
        .decide(&ctx, &Request::new(&subject, permission, &doc))
        .is_allowed()
};

assert!(ask("bob", "doc.edit")); // an editor
assert!(ask("bob", "doc.view")); // editors are viewers
assert!(ask("ana", "doc.view")); // through the group eng
assert!(!ask("ana", "doc.edit")); // viewers do not edit
assert!(!ask("carol", "doc.view")); // unrelated, so deny
```

## Admin per organization

Question: "Can the admin of Acme change the settings of Globex?"

The admin role is assigned with a scope. The same grant serves every organization, and the scope is what keeps each admin in their own.

Policy (`policies/org-admin.strig`):

```strig
// Organization admins: an admin of one organization manages its settings and edits its projects, and nothing elsewhere.
language blocks

target_kinds = [org, project]

permission org.settings {
  targets = [org]
}

permission project.edit {
  targets = [project]
}

role admin {
}

subject user:ana {
  assign admin {
    scope = org:acme
  }
}

subject user:bruno {
  assign admin {
    scope = org:globex
  }
}

grant admin-settings {
  effect = allow
  subject = role admin
  permission = org.settings
  target = org
}

grant admin-edits-projects {
  effect = allow
  subject = role admin
  permission = project.edit
  target = project
}
```

TypeScript:

```ts
const ctx = new Context({ grants: policy.grants as never });
const ask = (who: string, permission: string, resource: string) =>
  engine.check(ctx, { subject: subjectOf(policy, who), permission, resource: scopeFromString(resource) });

assert.equal(ask('ana', 'org.settings', 'org:acme'), true);
assert.equal(ask('ana', 'project.edit', 'project:p1/org:acme'), true);
assert.equal(ask('ana', 'org.settings', 'org:globex'), false); // admin of acme only
assert.equal(ask('bruno', 'project.edit', 'project:p1/org:acme'), false);
```

Rust:

```rust
let ctx = Context::new(&policy.grants);
let ask = |who: &str, permission: &str, resource: &Resource| {
    let subject = declared(&policy.subjects, who);
    engine
        .decide(&ctx, &Request::new(subject, permission, resource))
        .is_allowed()
};
let acme = Resource::new("org", "acme");
let acme_project = Resource::new("project", "p1").within("org", "acme");
let globex = Resource::new("org", "globex");

assert!(ask("ana", "org.settings", &acme));
assert!(ask("ana", "project.edit", &acme_project));
assert!(!ask("ana", "org.settings", &globex)); // admin of acme only
assert!(!ask("bruno", "project.edit", &acme_project));
```

## Temporary access: a tuple that expires

Question: "Can Carol still view the document after her access ended?"

`until` ends the tuple by itself. The engine never reads the clock: pass the instant as `now` (milliseconds, UTC). With no instant the tuple does not hold, so the answer is deny.

Policy (`policies/temporary-access.strig`):

```strig
// Temporary access: Carol may view the document until the end of June 2026. The tuple expires by itself.
language blocks

target_kinds = [doc]

permission doc.view {
  targets = [doc]
}

relation doc#viewer {
  rewrite = this
}

tuples {
  doc:d1#viewer@user:carol until 2026-06-30
}

grant viewers-view {
  effect = allow
  subject = relation viewer
  permission = doc.view
  target = doc
}
```

TypeScript:

```ts
const request = { subject: { kind: 'user', id: 'carol' }, permission: 'doc.view', resource: scopeFromString('doc:d1') };
const base = { grants: policy.grants as never, tuples: policy.tuples };
const june1 = Date.UTC(2026, 5, 1); // the tuple lasts until 2026-06-30
const july15 = Date.UTC(2026, 6, 15);

assert.equal(engine.check(new Context({ ...base, now: june1 }), request), true);
assert.equal(engine.check(new Context({ ...base, now: july15 }), request), false); // expired
assert.equal(engine.check(new Context(base), request), false); // no instant: fails closed
```

Rust:

```rust
let tuples: InMemoryTuples = policy.tuples.iter().cloned().collect();
let carol = Subject::user("carol");
let doc = Resource::new("doc", "d1");
let request = Request::new(&carol, "doc.view", &doc);
let june_1 = 1_780_272_000_000; // 2026-06-01T00:00:00Z, in milliseconds
let july_15 = 1_784_073_600_000; // 2026-07-15T00:00:00Z

let before = Context::new(&policy.grants).with_tuples(&tuples).at(june_1);
let after = Context::new(&policy.grants).with_tuples(&tuples).at(july_15);
let undated = Context::new(&policy.grants).with_tuples(&tuples);
assert!(engine.decide(&before, &request).is_allowed());
assert!(!engine.decide(&after, &request).is_allowed()); // expired
assert!(!engine.decide(&undated, &request).is_allowed()); // no instant: fails closed
```

## Deny overrides allow

Question: "Bruno is an editor, but he is suspended. May he edit?"

With `strategy = deny_overrides`, which is also the default, any applicable deny decides, whatever allows exist and wherever they sit. The decision names the grant that denied.

Policy (`policies/deny-overrides.strig`):

```strig
// A deny wins over every allow, at any level. Editors edit, unless they are suspended.
language blocks

target_kinds = [doc]
strategy = deny_overrides

permission doc.edit {
  targets = [doc]
}

role editor {
}

role suspended {
}

subject user:ana {
  assign editor {
  }
}

subject user:bruno {
  assign editor {
  }
  assign suspended {
  }
}

grant editors-edit {
  effect = allow
  subject = role editor
  permission = doc.edit
  target = doc
}

grant suspended-cannot-edit {
  effect = deny
  subject = role suspended
  permission = doc.edit
  target = doc
}
```

TypeScript:

```ts
const ctx = new Context({ grants: policy.grants as never });
const decide = (who: string) =>
  engine.decide(ctx, { subject: subjectOf(policy, who), permission: 'doc.edit', resource: scopeFromString('doc:d1') });

assert.equal(decide('ana').effect, 'allow');
const bruno = decide('bruno'); // an editor, and suspended
assert.equal(bruno.effect, 'deny');
assert.deepEqual(bruno.reason.kind === 'grant' && bruno.reason.grantId, 'suspended-cannot-edit');
```

Rust:

```rust
let ctx = Context::new(&policy.grants);
let doc = Resource::new("doc", "d1");
let decide = |who: &str| {
    let subject = declared(&policy.subjects, who);
    engine.decide(&ctx, &Request::new(subject, "doc.edit", &doc))
};

assert_eq!(decide("ana").effect, Effect::Allow);
let bruno = decide("bruno"); // an editor, and suspended
assert_eq!(bruno.effect, Effect::Deny);
assert!(matches!(&bruno.reason, Reason::Grant { grant_id, .. } if grant_id == "suspended-cannot-edit"));
```
