# Governance and auditing

**English** · [Português (Brasil)](governance.pt-BR.md) · [README](../../README.md)

## Governance

`Governance` runs a grant change through a list of invariants and returns the new grant set only if all of them pass. Persist the result on `Ok`; on `Err` you get the violations.

From here on, snippets reuse the `engine`, `grants` and subjects of earlier examples; names such as `actor`, `current` (the grants you hold today) and `request_meta` stand for your own values. The `None` argument is an optional `TupleStore` for ReBAC, and `apply_with` is `apply` plus request metadata for the audit trail.

```rust
let governance = Governance::new()
    .with(CatalogConformance)
    .with(RequirePermission::new("org.roles.edit", org_resource.clone()))
    .with(NoSelfManagement)
    .with(NoLockout::new(["org.invite"], members, org_resource))
    .with(Forbid::new(SubjectMatcher::principal(AUTHENTICATED), ["project.delete"]))
    .audited(auditor);

let next = governance.apply_with(&engine, &actor, &current, &Mutation::Add(grant), None, &request_meta)?;
// persist `next`
```

Assigning or revoking a role goes through the same invariants and is audited as `role_assign` or `role_revoke`. The grant set comes back unchanged; the subject to persist comes from `Mutation::subject_after`, for a change applied on the spot over a subject you just read. A change that waited for approval does not use it (the subject it holds may be old): see `Approved::role_delta` below.

```rust
let change = Mutation::AssignRole { subject: bob, role: RoleAssignment::in_scope("editor", org) };
governance.apply_with(&engine, &actor, &current, &change, None, &request_meta)?;
let bob = change.subject_after().expect("role change"); // persist bob's roles
```

`Forbid` applies to a role assignment only when the assignment targets a user, and it ignores scope. On a grant it refuses the same matcher and also a grant to `any`, or to a role when the forbidden subject is a principal (or a role that is or inherits it); a grant to a relation is not covered. Write your own rule by implementing `Invariant`. The invariant list can also come from JSON (`InvariantSpec`).

### Approving a change before it applies

A change the policy marks as needing approval does not apply on the spot: it waits as a pending request that another actor approves or refuses. The policy is per kind of change and names who approves.

```rust
let policy = ApprovalPolicy::new()
    .require(MutationKind::Add, "org.approve", org_resource.clone())
    .require(MutationKind::AssignRole, "org.approve", org_resource);
let store = MemoryPendingStore::new();
let flow = Approvals::new(&governance, &policy, &store);
let review = Review::new(&engine, &current, now, &request_meta);

// Ana proposes; the invariants judge it and, if they accept, it is kept (expires in an hour).
let Proposed::Pending(request) = flow.propose(&review, &ana, &Mutation::Add(grant), "req-1", Some(now + 3_600_000))? else {
    unreachable!("the policy covers Add");
};

// Caio approves: he needs `org.approve`, he is not Ana, and the invariants run again over `current`.
let approved = flow.approve(&review, &caio, &request.id)?;
// persist `approved.grants`
```

A role change is judged against who the actor and the subject are *now*, not as the request froze them. Give the flow a source of subjects with `with_subjects(&source)` (a closure `Fn(&Subject) -> Result<Subject, String>` over wherever you keep the roles works): on approval it rereads the actor and the target, runs the invariants over those, and returns `Approved::role_delta`, the one role given or taken, to apply over the roles you store (`RoleDelta::apply_to`) instead of writing a stored subject back. Without a source, or when the source cannot read the subject, approving a role change is refused with the violation `current_subject` and the request stays pending; a change to grants needs no source. `Elevations` and `Recertifications` take the same `with_subjects`.

An approver who is the author, lacks the permission, or meets invariants that now refuse gets `ApprovalError::Refused` and the request stays pending; `reject(&review, &caio, id, "reason")` closes it with a reason, and `expire_due(now, &meta)` closes the ones whose expiry came (approving a due request closes it too). With an auditor on the governance, every step is a record (`mutation_propose`, `mutation_approve`, `mutation_reject`, `mutation_expire`; see [`docs/audit-format.md`](../audit-format.md)), and the approval record is written before the change is applied. The crate keeps no clock and no database: pass the instant, and serialise approvals of one request when several processes share a store. Not covered: several approvers (quorum) and the author withdrawing their own request.

In JavaScript the engine judges and audits each step and `Approvals` keeps the requests:

```js
import { Approvals, MemoryPendingStore } from '@the-hades-organization/strig/approvals';

const flow = new Approvals(engine, new MemoryPendingStore(), {
  approval: [{ kind: 'add', permission: 'org.approve', resource: orgResource }],
  invariants,
});
const proposed = await flow.propose(ana, { add: grant }, grants, { id: 'req-1', expiresAt: Date.now() + 3_600_000 });
const done = await flow.approve('req-1', caio, grants, { persist: (r) => saveGrants(r.grants) }); // the decision is recorded, then `persist` runs; if it throws, the request is pending again
await flow.reject('req-2', caio, 'outside the change window', grants);
await flow.expire();
```

`JsonFileStore` keeps the requests in the same file (`new Approvals(engine, store.pendingStore, options)`, and `store.approvePending(flow, id, approver)` writes the grants and the decision in one write). Without a rule for its kind, `propose` applies the change at once (`applied: true`). In a store of your own, implement `reopen(decided, pending)` and, for break-glass, `retract(request)`: without them, a request whose `persist` failed stays recorded with nothing applied and has to be made again.

### Seeing the impact of a change before it applies

`Governance::apply` says whether a change passes the invariants, not what it does to access. `Governance::impact` answers that without applying anything: it judges the change as `apply` does (a refused change returns its violations), then asks the same questions over the grants before and after, and returns an `Impact`: who gains, who loses, which permission, on which resource (and field).

```rust
let options = ImpactOptions::new(ImpactSource::sample(
    SampleSpec::new().subject(bob).resource(project),
)); // or ImpactSource::derived()
let impact = governance.impact(&engine, &ana, &current, &Mutation::Add(grant), &options)?;
for change in &impact.gained { /* change.subject, change.permission, change.resource */ }
```

The questions come from one of two sources. A **sample** is yours: subjects × resources × permissions (and fields); leave resources or permissions empty and they are the ones the change reaches and touches. **Derived** uses the reverse queries (`who_can_on`, `list`, `access_of`), restricted to the permissions the change touches, with the ones that imply them (`implied_by`) and the ones that depend on them (`depends_on`). A deny that cuts, an override and a field count as in `check`. `ImpactOptions` takes the tuples, the `env`, the `QueryLimits` and an instant; when a limit cuts, `partial` is `true` and `notes` says which, so absence from the list is not proof. What cannot be settled (a condition or an override that cannot be evaluated) is in `indeterminate`, never in `gained`: a change is a gain only when the answer was a certain deny and is now an allow.

`Governance::apply_with_impact` applies and returns the grants with the impact; with an auditor at `detailed` or `forensic`, the record carries `impact` (counts and up to 10 examples, see [`docs/audit-format.md`](../audit-format.md)). `Approvals::with_impact(&options)` stores the impact in the pending request when it is proposed; `approve` recomputes it over the grants of that moment (`Approved::proposed_impact` keeps the first one) and `review_impact` shows the approver both and whether they differ, before deciding. The JSON store keeps the request whole, so older stores open unchanged.

In JavaScript, `engine.impact(input)` takes the input of `apply` plus `impact: { source, env, limits }`, `apply` with `impact` returns it in `result.impact`, and `Approvals` takes `impact` in its options and has `reviewImpact(id, current)`; the Python binding has `engine.impact` and `engine.review_impact` and the Go and JVM ones `Impact`/`ReviewImpact`.

```js
const preview = engine.impact({
  actor: ana, current: grants, mutation: { add: grant },
  impact: { source: { kind: 'sample', subjects: [bob], resources: [project] } },
});
if (preview.ok) console.log(preview.impact.gained, preview.impact.lost, preview.impact.partial);
```

### Temporary elevation and break-glass

An elevation is a role or a permission held for a while. It rides on the approval flow: the policy says, per role or permission, how long it can last, who approves it, whether a justification is required and whether the actor may take it in an emergency (break-glass).

```rust
let target = ElevationTarget::permission("project.edit", TargetSelector::exact("project", "p1")).scoped(org());
let policy = ElevationPolicy::new().with(
    ElevationRule::new(target.key(), 4 * HOUR, "org.approve", org_resource)
        .requiring_justification()
        .limited_to(TargetSelector::exact("project", "p1"), Some(org())) // the widest target and scope it covers
        .allowing_break_glass(HOUR), // never longer than the rule's own maximum
);
let flow = Elevations::new(&governance, &policy, &store); // + .with_impact(&options)

// Ana asks; it waits for an approver.
let Elevated::Pending(request) = flow.request(&review, &ElevationRequest::new("e1", ana, target, 2 * HOUR).justified("incident 42"), None)? else { unreachable!() };
// Caio approves: the window is [approval, approval + 2h), never past the maximum.
let approved = flow.approve(&review, &caio, "e1")?; // persist approved.grants
flow.revoke(&review, &ana, "e1", Some("done"))?;    // early, by the actor or by an approver
```

- **Approval.** `approve` is `Approvals::approve` with the window opening at the instant of the approval: the elevation becomes an allow grant `elevation:<id>` or a role assignment with `valid_from` and `valid_until`, so the engine drops it at the instant, with no job. The author never approves their own request, the invariants run again over `current` and the impact (`with_impact`) is in the request, as for any change. A policy tightened after the request refuses an approval that would go past the new maximum. A duration over the maximum, a missing justification and a role or permission the policy does not list are refused when asked.
- **Limit.** `limited_to(target, scope)` is the widest target and scope the rule covers: a request, and its approval, for a wider one is refused with the violation `elevation_limit`. A target is equal or narrower when it has the same kind and, if the limit names an id, the same id; a request with no scope is wider than a limit that has one. A rule with break-glass needs the limit and refuses break-glass requests without it; a rule without break-glass keeps working with no limit.
- **Break-glass.** `ElevationRequest::break_glass()` is allowed only where the rule has `allowing_break_glass` and `limited_to`, with its own, shorter maximum and a justification. The actor approves it themselves: it is in force at once, marked `break_glass` and with a review `pending`. It needs an auditor at `forensic`, and its records are written with `FailMode::Closed` whatever the call, the permission or the auditor say: if the sink fails, the elevation is denied. Another actor who holds the approver permission closes the review with `close_review` (`elevation_review` record, also forensic and closed); `pending_reviews()` lists what is open. The actor cannot close their own.
- **Revocation and renewal.** `revoke` takes the grant or the role back through the governance and keeps the `Revocation` in the request. Renewing is a new request; a break-glass is not renewed by its own actor while the previous one for the same target is in force or waits for its review. A role elevation is taken back from the subject as it is after the assignment. `Approvals` refuses a request that carries an elevation (`elevation_policy`): decide it with `Elevations`.
- **Where it is kept.** The elevation is the `elevation` field of the `PendingRequest`, so the stores need no schema change. A decided request is annotated with the revocation or the review through `PendingStore::annotate` (the decision is not touched); implement it in your own store, the default refuses. `Elevations::active(now)` lists what is in force.
- **Real time.** In `strig-sync`, `hub.elevation_approved(&request, now)` publishes the `Change` of the elevation and schedules the expiry notice at `valid_until` (the same mechanism as the windows the `CapabilityCache` follows); `hub.elevation_revoked(&request)` publishes the revocation.
- **Choices to know.** Revocation is judged by the invariants as the one who revokes, so an invariant such as `NoSelfManagement` can refuse a self-revocation. A request for a role or permission the policy does not list is an attempt to escalate: it is refused with the violation `not_in_policy` and audited (`mutation_propose`, outcome `rejected`, `refusal: not_in_policy` in the metadata) at the auditor's level, with no rule needed; a failing sink in `closed` mode turns it into an `audit` refusal. A refused `revoke` on a request that is not an elevation, not approved, already revoked or already over leaves no record. `annotate` runs after the grant was applied: if it fails the grant is already gone and the request lacks the mark, so the caller keeps the grants it was given.

In JavaScript, `Elevations` (`@the-hades-organization/strig/approvals`) keeps the requests over a `PendingStore` that has `annotate` (`MemoryPendingStore` and `JsonFileStore.pendingStore` do) and calls `engine.elevate(input)`, which is also in Python (`engine.elevate`) and the Wasm ABI (`elevate`):

```js
const flow = new Elevations(engine, store.pendingStore, {
  elevation: [{ key: { permission: 'project.edit' }, maxDurationMs: 4 * HOUR, approverPermission: 'org.approve', approverResource: orgResource, requireJustification: true, breakGlass: { maxDurationMs: HOUR }, limit: { target: { kind: 'project', id: 'p1' }, scope: org } }],
  invariants,
  audit: { level: 'forensic' },
});
await flow.request({ id: 'e1', actor: ana, target, durationMs: 2 * HOUR, justification: 'incident 42' }, grants);
await flow.approve('e1', caio, grants, { persist: (r) => saveGrants(r.grants) });
await flow.revoke('e1', ana, grants, { reason: 'done', persist: (r) => saveGrants(r.grants) });
await flow.closeReview('e2', caio, 'legitimate use', grants); // after a break-glass
```

### Separation of duties

The catalog declares what nobody may accumulate and what nobody may do twice on the same resource.

```rust
let catalog = Catalog::builder()
    .target_kinds(["org", "payment"])
    .permission(PermissionDef::new("payment.create").targets(["payment"]))
    .permission(PermissionDef::new("payment.approve").targets(["payment"]))
    // static: nobody holds both roles inside the same org
    .mutually_exclusive(MutualExclusion::new("payment_duties", ExclusiveKind::Roles, ["maker", "checker"]).per_anchor("org"))
    // dynamic: whoever created a payment does not approve it
    .conflicting_actions(ActionConflict::new("four_eyes", ["payment.create"], ["payment.approve"]))
    .build()?;
let governance = Governance::new().with(SeparationOfDuties::new());
```

**Static.** A `mutually_exclusive` set lists roles or permissions, with a name and a scope: global, or `per_anchor("org")`
to clash only inside the same anchor. The `SeparationOfDuties` invariant refuses the change that would create an
accumulation that did not exist, whichever way the member is reached: a direct role, an inherited one (`RoleGraph`), a
grant or a temporary elevation. The `Violation` names the set and both sides. Removing and revoking never create a clash,
so a set that is already violated can always be repaired; a `deny` is never read as taking a member away. `with_subjects`
adds subjects whose holdings an added grant is also judged against, and `with_source` reads the user a grant names (with the roles they hold now) from a `SubjectSource`, refusing the grant if it cannot; `strict()` refuses a permission-set member for a user it cannot read. `Impact` lists the clashes a change would create in
`separation` whether or not the invariant is on, and `strig lint` reports the sets already violated (`L009`).

**Dynamic.** A `conflicting_actions` rule says that whoever did a `first` action on a resource does not do a `then`
action on it. The engine evaluates it in every decision, before the overrides, with no IO: the history is an attribute
of the resource (`history` by default, or the one the rule names) or of `env`, a list of `"<permission>:<actor>"`
entries (`"payment.create:ana"`). The denial reads `Reason::Override` named `separation:<rule>`. With `distinct_roles`,
an entry also carries the roles the author acted with (`"payment.create:ana|maker"`) and a subject who holds one of
them is refused too; an entry with no roles refuses, and so does a history that cannot be read: the rule fails closed.
A listing or a reverse query never lets the rule open anything: for a permission in `then` the answer stays a residue.

In an approval flow, `Approvals::with_distinct_roles()` also refuses an approver who shares a role with the author, on
top of the author never approving their own request.

In the policy language it is `mutually_exclusive` and `conflicting_actions` in the catalog and the `separation_of_duties`
invariant; see [docs/dsl.md](../dsl.md). A policy that uses them exports `"schema": 5`.

### Rules declared in the catalog

Some rules belong to a permission, so they are declared on its `PermissionDef`:

| Flag | Effect |
|---|---|
| `depends_on` | Holding the permission requires holding each listed one on the same resource (checked by `Prerequisites`). |
| `non_delegable` | Only a manager hands it out, not whoever merely holds it. |
| `management_only` | Grantable only to management roles. |
| `override_only` | Valid only through an override; a plain grant of it does not count. |

`NoEscalation` keeps an actor from handing out what they do not hold: an `allow` grant or a role assignment is refused unless the actor holds every permission it confers, and every permission those imply, wherever it would apply. Holding `org.roles.edit` is therefore not a way to give someone a stronger role than your own. Nor does it last longer: someone who holds a permission only until some date (the window of the grant or of the role, or the expiry of a tuple) can hand it out only with an end no later than that.

```rust
let catalog = Catalog::builder()
    .target_kind("project")
    .permission(PermissionDef::new("project.view").targets(["project"]))
    .permission(PermissionDef::new("project.edit").targets(["project"]).depends_on(["project.view"]))
    .permission(PermissionDef::new("project.share").targets(["project"]).non_delegable())
    .permission(PermissionDef::new("project.purge").targets(["project"]).override_only())
    .build()?;
let engine = Engine::builder(catalog).build()?;

let governance = Governance::new()
    .with(CatalogConformance)
    .with(Prerequisites)
    .with(NoEscalation::new());

// `lead` holds `project.edit` only, so handing out `project.view` is an escalation.
let current = vec![Grant::allow("l", SubjectMatcher::user("lead"), "project.edit", TargetSelector::kind("project"))];
let handout = Mutation::Add(Grant::allow("a", SubjectMatcher::user("ana"), "project.view", TargetSelector::kind("project")));
let refused = governance.apply(&engine, &Subject::user("lead"), &current, &handout, None).unwrap_err();
assert_eq!(refused[0].invariant, "no_escalation");
```

Two more tools:

- **Lockout reserve.** `NoLockout::with_reserve` names who should take over a critical permission. When a change would leave that permission with no holder, the `Violation` carries a `Suggestion` with the role assignment that fixes it. Nothing is applied; the suggestion is also written to the audit record.
- **Role templates.** `RoleTemplate::materialize` turns a template into ordinary grants. The template id and version go into the change metadata; the grants keep no link to the template.

### Access recertification

A recertification campaign (ISO 27001, SOX) has someone review, before a deadline, every grant and role assignment inside a scope, and expires what nobody renewed. It sits on the approvals, the validity windows, the impact, the elevation and the separation of duties: nothing here has IO, the caller supplies the instant and persists.

```rust
let spec = CampaignSpec::new("2026-q4", ReviewerRule::permission("org.manage", org_resource), "org.manage", org_resource, due_at, 90 * DAY)
    .scoped(RecertScope::new().anchored(org_anchor).permissions(["project.edit"]))
    .routed(ReviewerRoute::for_role("admin", ReviewerRule::role("ciso")))
    .defaulting_to(DefaultAction::Expire); // or Flag, or Escalate (with .escalating_to(rule))
let flow = Recertifications::new(&governance, &store); // + .with_impact(&options)

let campaign = flow.open(&review, &opener, spec, &people)?;       // one item per allow grant and role assignment in scope
flow.decide(&review, &bia, "2026-q4", "grant:ana-edit", RecertDecision::Keep, None)?;
let revoked = flow.decide(&review, &bia, "2026-q4", "grant:caio-edit", RecertDecision::Revoke, Some("left the team"))?; // persist revoked.grants
flow.decide(&review, &bia, "2026-q4", "grant:dan-edit", RecertDecision::Delegate { to: carl }, Some("carl owns it"))?;
let closed = flow.close(&review, &bia, "2026-q4")?; // from the deadline on: the default action over what nobody reviewed
```

- **Campaign.** The scope (an anchor, permissions, roles, subject kinds), the reviewer (whoever holds a permission on a resource, a role, or one declared subject, with `ReviewerRoute`s that send a permission or role to another rule), the deadline, the period a kept item stays certified and the default action. Opening is refused when the opener is anonymous, the deadline is not in the future, the period is zero, an escalation default has no reviewer or nothing falls in the scope. With `with_impact` each item carries what revoking it would take from others.
- **Decision.** `Keep` certifies the access for the period (the grant is not changed: the certification is the item). `Revoke` becomes a `Mutation` (`Remove` or `RevokeRole`) through the governance with the reviewer as the actor, so the invariants and the audit apply; persist the `grants` it returns and the `role_delta` (or the `role_deltas` of `close`), applied over the roles you store; with `with_subjects` they land on the roles held now, never on the roles at the opening. `Delegate` hands the item to someone who holds the reviewer permission, with a reason. The reviewer needs the campaign's permission, never reviews their own access, and separation of duties applies to them: a reviewer who has a clash is refused. Nobody decides from the deadline on.
- **Closing.** From `due_at`, `close` runs the default action over the items nobody reviewed: `Expire` revokes them through the governance (an item the governance refuses to expire is `Flagged` with the reason), `Flag` leaves them marked and `Escalate` hands them to another reviewer rule. Flagged and escalated items stay in the report as `unresolved`. `Campaign::report()` counts the campaign by outcome and by reviewer.
- **Audit.** Opening, each decision and the closing are `recert_open`, `recert_decide` and `recert_close` records with the campaign, item, decision and target in the `recert` field (see `docs/audit-format.md`).
- **Where it is kept.** `RecertStore` is `MemoryRecertStore`, `PgRecertStore` (`strig-postgres`, migration 5 adds `strig_recert`) or `JsonFileStore.recertStore` in JavaScript. A write carries the campaign's `revision`: a stale write is refused, so two reviewers of the same campaign do not overwrite each other; a host with several processes also serialises per campaign before it applies the grants.

In JavaScript, `Recertifications` (`@the-hades-organization/strig/approvals`) keeps the campaigns over a `RecertStore` and calls `engine.recertify(input)`, which is also in Python (`engine.recertify`) and the Wasm ABI (`recertify`):

```js
const flow = new Recertifications(engine, store.recertStore, { invariants, audit: { level: 'forensic' } });
await flow.open({ id: '2026-q4', reviewer: { kind: 'permission', permission: 'org.manage', resource: orgResource }, reviewerPermission: 'org.manage', reviewerResource: orgResource, dueAt, keepPeriodMs: 90 * DAY, scope: { permissions: ['project.edit'] } }, opener, people, grants);
await flow.decide('2026-q4', 'grant:ana-edit', { action: 'keep' }, bia, grants);
await flow.decide('2026-q4', 'grant:caio-edit', { action: 'revoke' }, bia, grants, { reason: 'left the team', persist: (r) => saveGrants(r.grants) });
await flow.close('2026-q4', bia, grants, { persist: (r) => saveGrants(r.grants) }); // from the deadline on
```

## Auditing

With the `audit` feature, every change that goes through governance becomes an `AuditRecord`, applied or refused. Record ReBAC tuples and role assignments with `Auditor::tuple_change` and `Auditor::role_change`. If the sink fails to write, governance refuses the change with the `audit` violation: no record, no change (unless you choose `FailMode::Open`, below).

```rust
let auditor = Arc::new(Auditor::new(AuditLevel::Standard, Arc::new(JsonLinesAudit::new(file))));
```

Built-in sinks are `MemoryAuditLog` and `JsonLinesAudit`, which writes to any `io::Write`. To send records to a database, a queue or a SIEM, implement `AuditSink`.

### What each level keeps

Each level keeps everything from the one above it. Sizes are compact JSON bytes per line of JSON Lines, without compression or indexes, measured on a reference record (`audit::reference_record`): a grant with a scope and a two-clause condition, UUID ids, an actor with two roles and three request metadata entries.

| Level | Change records keep | Bytes | Per 1M records |
|---|---|---:|---:|
| `minimal` | When, who, action, object id, outcome | 175 | 175 MB |
| `standard` | + grant summary (permission, subject, target, effect, scope, has a condition) and the names of the invariants that refused | 388 | 388 MB |
| `detailed` | + the whole grant with its condition, the full actor, the violation messages, the request metadata | 1,097 | 1.10 GB |
| `forensic` | + SHA-256 digest of the grant set before and after, and the hash chain | 1,415 | 1.42 GB |

Decisions can be audited too: `Auditor::decide(&engine, &ctx, &request, &meta)` decides and records. The reference decision (`audit::reference_decision_record`) has three grants in the source, one with a condition, a resource with three steps, UUID ids and three metadata entries.

| Level | Decision records keep | Bytes | Per 1M records |
|---|---|---:|---:|
| `minimal` | When, subject, `permission@resource`, allowed or denied | 285 | 285 MB |
| `standard` | + the reason (override, deciding grant and step, or no grant) and the matched grants | 669 | 669 MB |
| `detailed` | + the full subject and resource, the warnings, the request metadata. Enough to re-evaluate the decision later | 1,239 | 1.24 GB |
| `forensic` | + the full trace from `Engine::explain`, and the hash chain | 3,582 | 3.58 GB |

To project your own volume, call `AuditLevel::estimate_bytes(n)` for changes and `AuditLevel::estimate_decision_bytes(n)` for decisions; the forensic decision size grows with the number of grants the source returns. In a database, add the row overhead (about 28 bytes per row in Postgres) and your indexes.

The numbers are checked: the `estimates_match_reference_records` and `decision_estimates_match_reference_records` tests fail if a measured size drifts more than 10% from the table, and `cargo run -p strig --example audit_storage` measures again.

### Hash chain

At the `forensic` level each record carries the hash of the previous one. `audit::verify_chain` detects an edited or removed record (including the ones at the start: the first record must open the chain unless you check against a start anchor, see below), and `Auditor::resume_chain` continues the chain after a restart.

The exact bytes of a record and the hash computation, with a test vector another language can reproduce, are in [docs/audit-format.md](../audit-format.md). The same page explains how to take only the records and chain them in your own log, and how to anchor the head of the chain outside (`Auditor::chain_head`, then `verify_chain_anchored(&records, start, head)`), which is what catches records cut off the end. A trail that does not begin at the start of the chain is checked with its start anchor (`verify_chain_anchored(&records, Some(start), head)`, `--anchor-start` in the report).

### Policy version and hash in decisions

To re-evaluate a stored decision against the policy that was in force, the decision says which policy decided. Build the engine to stamp it:

```rust
let engine = spec.stamped_builder(Some("2026.11.1"))?.build()?; // hash of the spec + your version
let decision = engine.decide(&ctx, &request);
decision.policy_hash;    // Some("4815476502ac…"), SHA-256 of the canonical JSON of the spec
decision.policy_version; // Some("2026.11.1"), the label you gave, not interpreted
```

Or set them one by one with `EngineBuilder::policy_version` and `EngineBuilder::policy_hash`; `EngineSpec::policy_hash()` computes the hash without building an engine, so you can store it next to each release of the policy. The hash covers the catalog, roles, relations, strategy, overrides and the relation depth, and changes when any of them does; the same spec gives the same hash on every platform. It does not cover grants, tuples, invariants or your functions. In JavaScript pass `new Engine(spec, { policyVersion: '2026.11.1', policyHash: true })` (`decision.policyHash`, `decision.policyVersion`); in Python `Engine(spec, policy_version='2026.11.1', policy_hash=True)`; in Go `NewEngine(spec, WithPolicyVersion("2026.11.1"), WithPolicyHash())`; in Java `new Engine(spec, "2026.11.1", true)`. Without these, decisions carry no stamp and nothing changes.

From `standard` upward the audit record of a decision carries `policy: { hash, version }` (each only when set), under the hash of the chain, and a record without it keeps its canonical form: trails written before still verify. `strig audit report` lists the policies found in the trail, with the records and the period of each. The definition of the hash is in [docs/audit-format.md](../audit-format.md).

### Verifiable by third parties

A hash chain proves the log is intact to whoever holds all of it. Three additions let an auditor check the trail without trusting the host, and none changes the record or its hash:

- **Merkle proofs** (`strig::merkle`, feature `audit`): the records are the leaves of an RFC 6962 / RFC 9162 tree. `MerkleTree::from_records(&records)` gives the root, an inclusion proof for one record and a consistency proof between two heads, so you can hand one record or one stretch to an auditor without the rest. `verify_inclusion` and `verify_consistency` are pure; in JS, `verifyMerkleInclusion({ record, index, size, proof, root })` and `verifyMerkleConsistency({ first, second, firstRoot, secondRoot, proof })`.
- **RFC 3161 time stamps** (feature `timestamp`, off by default; the core without it gains no dependency): `TimestampRequest::for_chain_head(head, nonce)` builds the request for the head, you send it to a TSA, and `timestamp::verify_response` (JS: `verifyTimestamp({ response, head, roots, nonce? })`, no network) checks the imprint, nonce, policy, signature and the certificate chain against the roots **you** supply. Without a root it refuses everything. It also requires strict DER, the ESS `signingCertificate` to name the signer, `keyCertSign` and `pathLenConstraint` on issuers (`nameConstraints` are refused as unsupported), and a signer with a critical `id-kp-timeStamping`-only extended key usage; the conformance report fails a stamp dated before the latest record. `examples/timestamp_http.rs` sends the request with `curl`.
- **Conformance report**: `strig audit report trail.jsonl --anchor-head <hash> --timestamp head.tsr --root ca.pem [--json]` summarizes the period, records per action and outcome, changes per actor, refusals per invariant, chain breaks, anchors and stamps, and exits `1` when the trail does not conform. The same data is `strig::audit_report::ConformanceReport`.

The tree, the stamp and their test vectors, reproducible in another language, are in [docs/audit-format.md](../audit-format.md).

### When the sink fails

By default a sink that fails refuses the change (`FailMode::Closed`). With `FailMode::Open` the change goes ahead and the record waits in an in-memory retry queue, in order, with a capacity and a backoff you set (`RetryPolicy`); `AuditStatus::Pending` says it is waiting and `Auditor::stats()` counts what is waiting or was dropped. The mode is chosen per call (`governance.at(now).fail_mode(..)`, `Auditor::grant_mutation_with`), per permission (`with_permission_fail_mode`) or as the auditor's default (`with_fail_mode`), in that order of precedence.

```rust
let auditor = Auditor::new(AuditLevel::Forensic, sink)
    .with_fail_mode(FailMode::Closed)
    .with_permission_fail_mode("report.view", FailMode::Open)
    .with_retry(RetryPolicy::default().with_capacity(500))
    .with_redactor(mask_attributes(["ip", "email"], "[redacted]"));
```

`with_redactor` masks attributes before the record is hashed and written, so the hash covers the masked version.

In JS the sink is a synchronous function; a throw is a failure of the sink, and so is returning a Promise (an `async` function): a write still pending cannot count as done, so `closed` mode refuses the change. Write synchronously, or queue the record yourself and fail the sink when the queue is full:

```js
const engine = new Engine(spec, {
  auditSink: (record) => log.append(record),
  auditPolicy: { failMode: 'closed', permissions: { 'report.view': 'open' }, capacity: 500 },
  onAuditDrop: (record) => spill.write(record),
});
const out = engine.apply({ actor, current, mutation, audit: { level: 'forensic', prevHash, failMode: 'open' } });
out.auditStatus;                 // 'written' | 'pending' | 'dropped'
engine.flushAudit();             // retries the queue, answers { pending, writtenLate, dropped, failures, nextRetryAt }
verifyAuditChain(records, { start, head }); // { ok: true, head } or { ok: false, code }
```
