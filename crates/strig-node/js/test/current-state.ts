// Approval, recertification and elevation judge the subjects as they are now; elevation rules limit what they cover;
// the JSON store decides over what the file holds under its lock. Runs on both backends; `run.js` imports this file.
import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Approvals, Elevations, MemoryPendingStore, MemoryRecertStore, Recertifications } from '../dist/approvals.js';
import type { ApprovalRule, CampaignSpec, ElevationRequest, ElevationRule, Grant, InvariantSpec, PendingRequest, Subject } from '../dist/index.js';
import { load } from '../dist/node.js';
import { openJsonStore } from '../dist/store.js';

let failures = 0;
async function test(name: string, fn: (dir: string) => unknown) {
  const dir = await mkdtemp(join(tmpdir(), 'strig-current-'));
  try {
    await fn(dir);
    console.log(`ok - ${name}`);
  } catch (error) {
    failures += 1;
    process.exitCode = 1;
    console.log(`not ok - ${name}\n  ${error instanceof Error ? error.stack : error}`);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

const SPEC = {
  catalog: {
    targetKinds: ['org', 'project'],
    broadTargets: ['org'],
    permissions: [
      { key: 'project.view', targets: ['project'] },
      { key: 'project.edit', targets: ['project'] },
      { key: 'grants.manage', targets: ['project'] },
    ],
    mutuallyExclusive: [{ name: 'duties', of: 'roles', members: ['maker', 'checker'], anchor: 'org' }],
  },
};
const HOUR = 3_600_000;
const DAY = 86_400_000;
const T0 = 1_700_000_000_000;
const project = { path: [{ kind: 'project', id: 'p1' }] };
const org = { kind: 'org', id: 'o1' };
const user = (id: string, roles: Subject['roles'] = []): Subject => ({ kind: 'user', id, roles });
const bia = user('bia', [{ role: 'admin' }]);
const adminGrant: Grant = { id: 'adm', subject: { kind: 'role', id: 'admin' }, permission: 'grants.manage', target: { kind: 'project' }, effect: 'allow' };
const approval: ApprovalRule[] = [{ kind: 'assign_role', permission: 'grants.manage', resource: project }];
const assign = (subject: Subject, role: string, scope?: { kind: string; id?: string }) =>
  ({ assign_role: { subject, role: scope ? { role, scope } : { role } } }) as const;
const roleNames = (subject: Subject | undefined) => (subject?.roles ?? []).map((r) => r.role);

for (const backend of ['native', 'wasm'] as const) {
  const tag = (name: string) => `${backend}: ${name}`;
  const approvals = async (invariants: InvariantSpec[] = []) => {
    const { Engine } = await load({ backend });
    return new Approvals(new Engine(SPEC), new MemoryPendingStore(), { approval, invariants });
  };

  await test(tag('approving a role change applies the delta over the current roles'), async () => {
    const flow = await approvals();
    const stale = user('bob', [{ role: 'admin' }]);
    const proposed = await flow.propose(user('ana'), assign(stale, 'viewer'), [adminGrant], { id: 'q1', now: T0 });
    assert.ok(proposed.ok && !proposed.applied);
    // The host took `admin` away before the decision: the roles held now are the ones the change lands on.
    const done = await flow.approve('q1', bia, [adminGrant], { now: T0 + 1, subjects: [user('ana'), user('bob'), bia] });
    assert.ok(done.ok, JSON.stringify(done));
    assert.deepEqual(done.roleDelta, { subjectKind: 'user', subjectId: 'bob', role: { role: 'viewer' }, assigned: true });
    assert.deepEqual(roleNames(done.subject), ['viewer']);
  });

  await test(tag('without the subject source, role approval is refused and the request stays pending'), async () => {
    const flow = await approvals();
    await flow.propose(user('ana'), assign(user('bob'), 'viewer'), [adminGrant], { id: 'q1', now: T0 });
    const refused = await flow.approve('q1', bia, [adminGrant], { now: T0 + 1 });
    assert.ok(!refused.ok && refused.code === 'REFUSED');
    assert.equal(refused.violations[0]?.invariant, 'current_subject');
    assert.equal((await flow.pending(T0 + 1)).length, 1);
  });

  await test(tag('a subject the source does not know refuses the approval'), async () => {
    const flow = await approvals();
    await flow.propose(user('ana'), assign(user('bob'), 'viewer'), [adminGrant], { id: 'q1', now: T0 });
    const refused = await flow.approve('q1', bia, [adminGrant], { now: T0 + 1, subjects: [user('ana'), bia] });
    assert.ok(!refused.ok && refused.code === 'REFUSED');
    assert.equal(refused.violations[0]?.invariant, 'current_subject');
  });

  await test(tag('a grant-only change does not ask the source'), async () => {
    const { Engine } = await load({ backend });
    const flow = new Approvals(new Engine(SPEC), new MemoryPendingStore(), { approval: [{ kind: 'add', permission: 'grants.manage', resource: project }] });
    const extra: Grant = { id: 'g1', subject: { kind: 'any' }, permission: 'project.view', target: { kind: 'project' }, effect: 'allow' };
    await flow.propose(user('ana'), { add: extra }, [adminGrant], { id: 'h1', now: T0 });
    const done = await flow.approve('h1', bia, [adminGrant], { now: T0 + 1 });
    assert.ok(done.ok && done.roleDelta === undefined && done.grants?.length === 2);
  });

  await test(tag('recertification removes all of the subject\'s expired roles, over the current roles'), async () => {
    const { Engine } = await load({ backend });
    const flow = new Recertifications(new Engine(SPEC), new MemoryRecertStore(), {});
    const dan = user('dan', [{ role: 'auditor', scope: org }, { role: 'treasurer', scope: org }]);
    const due = T0 + 7 * DAY;
    const spec: CampaignSpec = {
      id: 'c1',
      reviewer: { kind: 'permission', permission: 'grants.manage', resource: project },
      reviewerPermission: 'grants.manage',
      reviewerResource: project,
      dueAt: due,
      keepPeriodMs: 30 * DAY,
      scope: { roles: ['auditor', 'treasurer'] },
      defaultAction: 'expire',
    };
    const opened = await flow.open(spec, bia, [dan], [adminGrant], { now: T0 });
    assert.ok(opened.ok);
    // A role the host gave after the opening must survive the expiry of the two that were certified.
    const nowHeld = user('dan', [...(dan.roles ?? []), { role: 'viewer' }]);
    const closed = await flow.close('c1', bia, [adminGrant], { now: due, subjects: [nowHeld, bia] });
    assert.ok(closed.ok, JSON.stringify(closed));
    assert.equal(closed.report?.expired, 2);
    assert.equal(closed.roleDeltas?.length, 2);
    assert.ok(closed.roleDeltas?.every((d) => d.subjectId === 'dan' && !d.assigned));
    const left = (closed.roleDeltas ?? []).reduce(
      (roles, d) => roles.filter((r) => r.role !== d.role.role),
      [...(nowHeld.roles ?? [])],
    );
    assert.deepEqual(left.map((r) => r.role), ['viewer']);
  });

  await test(tag('revoking a role in the decision returns the delta, not the snapshot subject'), async () => {
    const { Engine } = await load({ backend });
    const flow = new Recertifications(new Engine(SPEC), new MemoryRecertStore(), {});
    const dan = user('dan', [{ role: 'auditor', scope: org }]);
    const spec: CampaignSpec = {
      id: 'c1',
      reviewer: { kind: 'permission', permission: 'grants.manage', resource: project },
      reviewerPermission: 'grants.manage',
      reviewerResource: project,
      dueAt: T0 + 7 * DAY,
      keepPeriodMs: 30 * DAY,
      scope: { roles: ['auditor'] },
    };
    const opened = await flow.open(spec, bia, [dan], [adminGrant], { now: T0 });
    assert.ok(opened.ok && opened.campaign);
    const item = opened.campaign.items[0]?.id as string;
    const nowHeld = user('dan', [...(dan.roles ?? []), { role: 'viewer' }]);
    const decided = await flow.decide('c1', item, { action: 'revoke' }, bia, [adminGrant], { now: T0 + 1, reason: 'left the team', subjects: [nowHeld, bia] });
    assert.ok(decided.ok, JSON.stringify(decided));
    assert.deepEqual(decided.roleDelta, { subjectKind: 'user', subjectId: 'dan', role: { role: 'auditor', scope: org }, assigned: false });
  });

  const editOne = { kind: 'permission', permission: 'project.edit', target: { kind: 'project', id: 'p1' }, scope: org } as const;
  const ask = (id: string, target: ElevationRequest['target'], extra: Partial<ElevationRequest> = {}): ElevationRequest => ({
    id,
    actor: user('ana'),
    target,
    durationMs: HOUR,
    justification: 'incident 42',
    ...extra,
  });
  const rule = (extra: Partial<ElevationRule> = {}): ElevationRule => ({
    key: { permission: 'project.edit' },
    maxDurationMs: 4 * HOUR,
    approverPermission: 'grants.manage',
    approverResource: project,
    requireJustification: true,
    ...extra,
  });
  const elevations = async (rules: ElevationRule[]) => {
    const { Engine } = await load({ backend });
    return new Elevations(new Engine(SPEC), new MemoryPendingStore(), {
      elevation: rules,
      invariants: [{ kind: 'catalog_conformance' }],
      audit: { level: 'forensic' },
    });
  };
  const invariantsOf = (result: { ok: boolean; violations?: Array<{ invariant: string }> }) => (result.violations ?? []).map((v) => v.invariant);

  await test(tag('break-glass stays within the target and scope the rule limits'), async () => {
    const flow = await elevations([rule({ breakGlass: { maxDurationMs: HOUR }, limit: { target: { kind: 'project', id: 'p1' }, scope: org } })]);
    const wider = [
      { ...editOne, target: { kind: 'project' } },
      { ...editOne, target: { kind: 'project', id: 'p2' } },
      { ...editOne, scope: { kind: 'org', id: 'o2' } },
      { kind: 'permission', permission: 'project.edit', target: { kind: 'project', id: 'p1' } },
    ] as const;
    for (const [i, target] of wider.entries()) {
      const refused = await flow.request(ask(`w${i}`, target, { breakGlass: true }), [adminGrant], { now: T0 });
      assert.ok(!refused.ok && refused.code === 'REFUSED', `wider ${i}`);
      assert.equal(invariantsOf(refused)[0], 'elevation_limit', `wider ${i}`);
    }
    const inside = await flow.request(ask('ok', editOne, { breakGlass: true }), [adminGrant], { now: T0 });
    assert.ok(inside.ok && inside.applied, JSON.stringify(inside));
  });

  await test(tag('a rule with break-glass and no limit refuses break-glass'), async () => {
    const flow = await elevations([rule({ breakGlass: { maxDurationMs: HOUR } })]);
    const refused = await flow.request(ask('b1', editOne, { breakGlass: true }), [adminGrant], { now: T0 });
    assert.ok(!refused.ok && refused.code === 'REFUSED');
    assert.equal(invariantsOf(refused)[0], 'elevation_limit');
    // A rule without break-glass keeps its behavior with no limit.
    const plain = await elevations([rule()]);
    const waiting = await plain.request(ask('p1', editOne), [adminGrant], { now: T0 });
    assert.ok(waiting.ok && !waiting.applied);
  });

  await test(tag('an ordinary request beyond the limit is refused, and so is the approval'), async () => {
    const flow = await elevations([rule({ limit: { target: { kind: 'project', id: 'p1' }, scope: org } })]);
    const beyond = await flow.request(ask('e1', { ...editOne, target: { kind: 'project', id: 'p2' } }), [adminGrant], { now: T0 });
    assert.ok(!beyond.ok && beyond.code === 'REFUSED');
    assert.equal(invariantsOf(beyond)[0], 'elevation_limit');
    const inside = await flow.request(ask('e2', editOne), [adminGrant], { now: T0 });
    assert.ok(inside.ok && !inside.applied);

    // A request stored under a wider rule is judged again by the narrower one at the approval.
    const store = new MemoryPendingStore();
    const { Engine } = await load({ backend });
    const wide = new Elevations(new Engine(SPEC), store, { elevation: [rule()], invariants: [{ kind: 'catalog_conformance' }] });
    const stored = await wide.request(ask('e3', { ...editOne, target: { kind: 'project', id: 'p2' } }), [adminGrant], { now: T0 });
    assert.ok(stored.ok && !stored.applied);
    const narrow = new Elevations(new Engine(SPEC), store, {
      elevation: [rule({ limit: { target: { kind: 'project', id: 'p1' }, scope: org } })],
      invariants: [{ kind: 'catalog_conformance' }],
    });
    const approved = await narrow.approve('e3', bia, [adminGrant], { now: T0 + 1 });
    assert.ok(!approved.ok && approved.code === 'REFUSED');
    assert.equal(invariantsOf(approved)[0], 'elevation_limit');
  });

  // The JSON store: what the file holds decides, under its lock.
  const seeded = async (dir: string, roles: Record<string, unknown[]>, grants: Grant[] = [adminGrant]) => {
    const path = join(dir, 'strig.json');
    await writeFile(path, JSON.stringify({ version: 1, grants, roles }));
    return { path, store: await openJsonStore({ path }) };
  };

  await test(tag('store: approving does not return the role revoked after the request'), async (dir) => {
    const { Engine } = await load({ backend });
    const { store } = await seeded(dir, { bob: [{ role: 'admin' }], bia: [{ role: 'admin' }] });
    const flow = new Approvals(new Engine(SPEC), store.pendingStore, { approval, invariants: [] });
    const stale = user('bob', [{ role: 'admin' }]);
    await flow.propose(user('ana'), assign(stale, 'viewer'), store.grants(), { id: 'q1', now: T0 });
    await store.revokeRole('bob', { role: 'admin' });
    const done = await store.approvePending(flow, 'q1', bia, { now: T0 + 1 });
    assert.ok(done.ok, JSON.stringify(done));
    assert.deepEqual(store.rolesOf('bob'), [{ role: 'viewer' }]);
  });

  await test(tag('store: a grant written during the approval does not vanish'), async (dir) => {
    const { Engine } = await load({ backend });
    const { store } = await seeded(dir, { bia: [{ role: 'admin' }] });
    const inner = store.pendingStore;
    const slow = { ...inner, get: async (id: string): Promise<PendingRequest | undefined> => { await new Promise((r) => setTimeout(r, 60)); return inner.get(id); } };
    const flow = new Approvals(new Engine(SPEC), slow as typeof inner, { approval, invariants: [] });
    await flow.propose(user('ana'), assign(user('bob'), 'viewer'), store.grants(), { id: 'q1', now: T0 });
    const deny: Grant = { id: 'deny1', subject: { kind: 'user', id: 'bob' }, permission: 'project.edit', target: { kind: 'project' }, effect: 'deny' };
    const [approved] = await Promise.all([
      store.approvePending(flow, 'q1', bia, { now: T0 + 1 }),
      new Promise((r) => setTimeout(r, 20)).then(() => store.addGrant(deny)),
    ]);
    assert.ok(approved.ok, JSON.stringify(approved));
    assert.ok(store.snapshot().grants.some((g) => g.id === 'deny1'), 'the deny written meanwhile is still there');
    assert.deepEqual(store.rolesOf('bob'), [{ role: 'viewer' }]);
  });

  await test(tag('store: apply with the subject of an old snapshot does not restore a revoked role'), async (dir) => {
    const { Engine } = await load({ backend });
    const { store } = await seeded(dir, { bob: [{ role: 'admin' }] });
    const snapshot = user('bob', [{ role: 'admin' }]);
    await store.revokeRole('bob', { role: 'admin' });
    const out = await store.apply(new Engine(SPEC), { actor: bia, mutation: assign(snapshot, 'viewer') });
    assert.ok(out.ok, JSON.stringify(out));
    assert.deepEqual(store.rolesOf('bob'), [{ role: 'viewer' }]);
  });

  await test(tag('store: roles passed in subject.roles do not get around the invariants'), async (dir) => {
    const { Engine } = await load({ backend });
    const { store } = await seeded(dir, { dan: [{ role: 'maker', scope: org }] });
    const claimsNothing = user('dan', []);
    const out = await store.apply(new Engine(SPEC), {
      actor: bia,
      mutation: assign(claimsNothing, 'checker', org),
      invariants: [{ kind: 'separation_of_duties' }],
    });
    assert.ok(!out.ok && out.violations?.[0]?.invariant === 'separation_of_duties', JSON.stringify(out));
    assert.deepEqual(store.rolesOf('dan'), [{ role: 'maker', scope: org }]);
  });
}

if (failures > 0) throw new Error(`${failures} current-state test(s) failed`);
