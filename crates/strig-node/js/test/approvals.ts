// Approval flow: propose, approve or refuse by another actor, expiry, audit trail and the JSON store.
// Runs on both backends (N-API and wasm); `run.js` imports this file.
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Approvals, MemoryPendingStore, PendingStoreError } from '../dist/approvals.js';
import type { ApplyInput, ApprovalRule, EngineHooks, Grant, InvariantSpec, Subject } from '../dist/index.js';
import { load } from '../dist/node.js';
import { openJsonStore } from '../dist/store.js';

let failures = 0;
async function test(name: string, fn: (dir: string) => unknown) {
  const dir = await mkdtemp(join(tmpdir(), 'strig-approvals-'));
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
    targetKinds: ['project'],
    broadTargets: ['org'],
    permissions: [
      { key: 'project.view', targets: ['project'] },
      { key: 'project.edit', targets: ['project'] },
      { key: 'grants.manage', targets: ['project'] },
    ],
  },
};
const T0 = 1_700_000_000_000;
const project = { path: [{ kind: 'project', id: 'p1' }] };
const admin = (id: string): Subject => ({ kind: 'user', id, roles: [{ role: 'admin' }] });
const adminGrant: Grant = { id: 'adm', subject: { kind: 'role', id: 'admin' }, permission: 'grants.manage', target: { kind: 'project' }, effect: 'allow' };
const grant = (id: string): Grant => ({ id, subject: { kind: 'any' }, permission: 'project.view', target: { kind: 'project' }, effect: 'allow' });
const add = (id: string): ApplyInput['mutation'] => ({ add: grant(id) });
const approval: ApprovalRule[] = [{ kind: 'add', permission: 'grants.manage', resource: project }];
const invariants: InvariantSpec[] = [
  { kind: 'catalog_conformance' },
  { kind: 'require_permission', permission: 'grants.manage', resource: project },
  { kind: 'no_self_management' },
];

for (const backend of ['native', 'wasm'] as const) {
  const setup = async (extra: { audit?: ApplyInput['audit']; hooks?: EngineHooks } = {}) => {
    const { Engine } = await load({ backend });
    const store = new MemoryPendingStore();
    const flow = new Approvals(new Engine(SPEC, extra.hooks), store, { approval, invariants, ...(extra.audit ? { audit: extra.audit } : {}) });
    return { flow, store };
  };

  await test(`${backend}: a change covered by the policy waits; one that is not applies at once`, async () => {
    const { flow, store } = await setup();
    const waiting = await flow.propose(admin('ana'), add('g1'), [adminGrant], { id: 'r1', now: T0, expiresAt: T0 + 500 });
    assert.ok(waiting.ok && !waiting.applied);
    assert.equal(waiting.request.status.state, 'pending');
    assert.equal(waiting.request.expiresAt, T0 + 500);
    assert.deepEqual((await flow.pending(T0)).map((r) => r.id), ['r1']);

    const direct = await flow.propose(admin('ana'), { remove: { id: 'g2' } }, [adminGrant, grant('g2')], { id: 'r2', now: T0 });
    assert.ok(direct.ok && direct.applied);
    assert.equal(await store.get('r2'), undefined);
    await assert.rejects(flow.propose(admin('ana'), add('g3'), [adminGrant], { id: 'r1', now: T0 }), (e: unknown) => e instanceof PendingStoreError && e.code === 'PENDING_DUPLICATE');
  });

  await test(`${backend}: the author never approves their own request, nor does anyone without the permission`, async () => {
    const { flow, store } = await setup();
    await flow.propose(admin('ana'), add('g1'), [adminGrant], { id: 'r1', now: T0 });

    const own = await flow.approve('r1', admin('ana'), [adminGrant], { now: T0 + 1 });
    assert.ok(!own.ok && own.code === 'REFUSED');
    assert.equal(own.violations[0]?.invariant, 'no_self_approval');
    const sameIdOtherKind = await flow.approve('r1', { kind: 'service', id: 'ana', roles: [{ role: 'admin' }] }, [adminGrant], { now: T0 + 1 });
    assert.ok(!sameIdOtherKind.ok && sameIdOtherKind.code === 'REFUSED');
    const member = await flow.approve('r1', { kind: 'user', id: 'bia' }, [adminGrant], { now: T0 + 1 });
    assert.ok(!member.ok && member.code === 'REFUSED');
    assert.equal(member.violations[0]?.invariant, 'require_approval_permission');
    assert.equal((await store.get('r1'))?.status.state, 'pending');
  });

  await test(`${backend}: another actor approves; governance runs again over the current state`, async () => {
    const { flow, store } = await setup();
    await flow.propose(admin('ana'), add('g1'), [adminGrant], { id: 'r1', now: T0 });

    const changed = await flow.approve('r1', admin('caio'), [adminGrant, grant('g1')], { now: T0 + 1 });
    assert.ok(!changed.ok && changed.code === 'REFUSED');
    assert.equal(changed.violations[0]?.invariant, 'mutation');
    assert.equal((await store.get('r1'))?.status.state, 'pending');

    let persisted: Grant[] | undefined;
    const done = await flow.approve('r1', admin('caio'), [adminGrant], { now: T0 + 2, persist: (r) => void (persisted = r.grants) });
    assert.ok(done.ok);
    assert.equal(persisted?.length, 2);
    assert.deepEqual((await store.get('r1'))?.status, { state: 'approved', by: 'caio', at: T0 + 2 });
    const again = await flow.approve('r1', admin('caio'), [adminGrant], { now: T0 + 3 });
    assert.ok(!again.ok && again.code === 'NOT_PENDING');
  });

  await test(`${backend}: refusal requires a reason and closes the request`, async () => {
    const { flow, store } = await setup();
    await flow.propose(admin('ana'), add('g1'), [adminGrant], { id: 'r1', now: T0 });
    const empty = await flow.reject('r1', admin('caio'), ' ', [adminGrant], { now: T0 + 1 });
    assert.ok(!empty.ok && empty.code === 'REFUSED');
    const done = await flow.reject('r1', admin('caio'), 'outside the window', [adminGrant], { now: T0 + 2 });
    assert.ok(done.ok);
    assert.deepEqual((await store.get('r1'))?.status, { state: 'rejected', by: 'caio', at: T0 + 2, reason: 'outside the window' });
  });

  await test(`${backend}: the request expires and cannot be decided afterwards`, async () => {
    const { flow, store } = await setup();
    await flow.propose(admin('ana'), add('a'), [adminGrant], { id: 'due', now: T0, expiresAt: T0 + 100 });
    await flow.propose(admin('ana'), add('b'), [adminGrant], { id: 'late', now: T0, expiresAt: T0 + 900 });
    await flow.propose(admin('ana'), add('c'), [adminGrant], { id: 'never', now: T0 });

    assert.equal((await flow.pending(T0 + 100)).length, 2);
    const swept = await flow.expire({ now: T0 + 100 });
    assert.deepEqual(swept.expired.map((r) => r.id), ['due']);
    assert.deepEqual((await store.get('due'))?.status, { state: 'expired', at: T0 + 100 });
    assert.equal((await flow.expire({ now: T0 + 100 })).expired.length, 0);

    const late = await flow.approve('late', admin('caio'), [adminGrant], { now: T0 + 900 });
    assert.ok(!late.ok && late.code === 'EXPIRED');
    assert.deepEqual((await store.get('late'))?.status, { state: 'expired', at: T0 + 900 });
    assert.ok((await flow.approve('never', admin('caio'), [adminGrant], { now: T0 + 5_000 })).ok);
  });

  await test(`${backend}: a role change is also a request and returns the subject to write`, async () => {
    const { Engine } = await load({ backend });
    const flow = new Approvals(new Engine(SPEC), new MemoryPendingStore(), { approval: [{ kind: 'assign_role', permission: 'grants.manage', resource: project }] });
    const change: ApplyInput['mutation'] = { assign_role: { subject: { kind: 'user', id: 'dani' }, role: { role: 'admin' } } };
    const waiting = await flow.propose(admin('ana'), change, [adminGrant], { id: 'r1', now: T0 });
    assert.ok(waiting.ok && !waiting.applied);
    assert.deepEqual(waiting.request.mutation, change);
    const subjects = [admin('ana'), admin('caio'), { kind: 'user', id: 'dani' }];
    const done = await flow.approve('r1', admin('caio'), [adminGrant], { now: T0 + 1, subjects });
    assert.ok(done.ok);
    assert.deepEqual(done.roleDelta, { subjectKind: 'user', subjectId: 'dani', role: { role: 'admin' }, assigned: true });
    assert.deepEqual(done.subject?.roles, [{ role: 'admin' }]);
  });

  await test(`${backend}: each step leaves a record and the chain continues across calls`, async () => {
    const records: Array<Record<string, unknown>> = [];
    const { flow } = await setup({ audit: { level: 'forensic' }, hooks: { auditSink: (record) => void records.push(record) } });
    const { verifyAuditChain } = await load({ backend });
    const keep = <T>(result: T) => result;

    keep(await flow.propose(admin('ana'), add('g1'), [adminGrant], { id: 'r1', now: T0, expiresAt: T0 + 50 }));
    keep(await flow.approve('r1', admin('ana'), [adminGrant], { now: T0 + 1 }));
    keep(await flow.approve('r1', admin('caio'), [adminGrant], { now: T0 + 2 }));
    keep(await flow.propose(admin('ana'), add('g2'), [adminGrant], { id: 'r2', now: T0 + 3 }));
    keep(await flow.reject('r2', admin('caio'), 'duplicado', [adminGrant], { now: T0 + 4 }));
    keep(await flow.propose(admin('ana'), add('g3'), [adminGrant], { id: 'r3', now: T0 + 5, expiresAt: T0 + 6 }));
    keep(await flow.expire({ now: T0 + 6 }));

    assert.deepEqual(
      records.map((r) => [r.action, r.outcome]),
      [
        ['mutation_propose', 'pending'],
        ['mutation_approve', 'rejected'],
        ['mutation_approve', 'applied'],
        ['grant_add', 'applied'],
        ['mutation_propose', 'pending'],
        ['mutation_reject', 'applied'],
        ['mutation_propose', 'pending'],
        ['mutation_expire', 'applied'],
      ],
    );
    assert.deepEqual(verifyAuditChain(records), { ok: true, head: records.at(-1)?.hash });
    assert.equal(records[0]?.pending && (records[0].pending as { expires_at: number }).expires_at, T0 + 50);
    const refused = records[1] as { actor: string; pending: { id: string; author: string }; violations: string[] };
    assert.deepEqual([refused.actor, refused.pending.id, refused.pending.author], ['ana', 'r1', 'ana']);
    assert.equal(refused.violations.length, 1);
    assert.equal((records[5] as { pending: { reason: string } }).pending.reason, 'duplicado');
    assert.equal(records[7]?.actor, 'strig-expiry');
  });

  await test(`${backend}: the JSON store keeps the requests and persists the grants before marking approved`, async (dir) => {
    const { Engine } = await load({ backend });
    const path = join(dir, 'grants.json');
    await writeFile(path, JSON.stringify({ version: 1, grants: [adminGrant], roles: {} }));
    const store = await openJsonStore({ path });
    const flow = new Approvals(new Engine(SPEC), store.pendingStore, { approval, invariants });
    await flow.propose(admin('ana'), add('g1'), store.grants(), { id: 'r1', now: T0 });
    assert.equal(JSON.parse(await readFile(path, 'utf8')).pending[0].id, 'r1');

    const reopened = await openJsonStore({ path });
    const again = new Approvals(new Engine(SPEC), reopened.pendingStore, { approval, invariants });
    assert.deepEqual((await again.pending(T0)).map((r) => r.id), ['r1']);
    const own = await reopened.approvePending(again, 'r1', admin('ana'), { now: T0 + 1 });
    assert.ok(!own.ok);
    assert.equal(reopened.grants().length, 1);

    const done = await reopened.approvePending(again, 'r1', admin('caio'), { now: T0 + 2 });
    assert.ok(done.ok);
    const saved = JSON.parse(await readFile(path, 'utf8'));
    assert.equal(saved.grants.length, 2);
    assert.equal(saved.pending[0].status.state, 'approved');
    await assert.rejects(async () => reopened.pendingStore.update(saved.pending[0]), (e: unknown) => e instanceof PendingStoreError && e.code === 'PENDING_NOT_PENDING');
  });

  await test(`${backend}: the impact stays on the request and is recalculated over the current state`, async () => {
    const { Engine } = await load({ backend });
    const store = new MemoryPendingStore();
    const impact = { source: { kind: 'sample' as const, subjects: [{ kind: 'user', id: 'bia' }], resources: [project] } };
    const flow = new Approvals(new Engine(SPEC), store, { approval, invariants, impact });
    const waiting = await flow.propose(admin('ana'), add('g1'), [adminGrant], { id: 'r1', now: T0 });
    assert.ok(waiting.ok && !waiting.applied);
    assert.equal(waiting.request.impact?.gained[0]?.subject, 'user:bia');
    assert.equal((await store.get('r1'))?.impact?.gained.length, 1);

    const same = await flow.reviewImpact('r1', [adminGrant], { now: T0 + 1 });
    assert.equal(same.changed, false);
    const moved = [adminGrant, { ...grant('other') }];
    const review = await flow.reviewImpact('r1', moved, { now: T0 + 1 });
    assert.equal(review.changed, true);
    assert.equal(review.current?.gained.length, 0, 'bia already had it');
    assert.equal(review.proposed?.gained.length, 1);

    const done = await flow.approve('r1', admin('caio'), moved, { now: T0 + 2 });
    assert.ok(done.ok);
    assert.equal(done.proposedImpact?.gained.length, 1);
    assert.equal(done.request.impact?.gained.length, 0, 'the approval recomputed it');
  });

  await test(`${backend}: a file from an earlier version, without requests, opens and carries on as it was`, async (dir) => {
    const path = join(dir, 'old.json');
    await writeFile(path, JSON.stringify({ version: 1, grants: [adminGrant], roles: {} }));
    const store = await openJsonStore({ path });
    assert.deepEqual(await store.pendingStore.list(), []);
    await store.addGrant(grant('g9'));
    assert.equal('pending' in JSON.parse(await readFile(path, 'utf8')), false);
  });

  const slowly = <T>(work: () => T): Promise<T> => new Promise((done, fail) => setTimeout(() => { try { done(work()); } catch (e) { fail(e as Error); } }, 15));
  const notPending = (e: unknown) => e instanceof PendingStoreError && e.code === 'PENDING_NOT_PENDING';
  const settled = async (work: Promise<{ ok: boolean }>) => work.then((r) => (r.ok ? 'ok' : 'refused'), (e: { code?: string }) => e.code ?? String(e));

  await test(`${backend}: of two decisions at the same time one holds, and only it is applied`, async () => {
    for (const order of ['approve first', 'reject first'] as const) {
      const { flow, store } = await setup();
      let grants = [adminGrant];
      await flow.propose(admin('ana'), add('g1'), grants, { id: 'r1', now: T0 });
      const approve = () => settled(flow.approve('r1', admin('bia'), grants, { now: T0 + 1, persist: (r) => slowly(() => void (grants = r.grants ?? grants)) }));
      const reject = () => settled(flow.reject('r1', admin('caio'), 'no', grants, { now: T0 + 1 }));
      const out = await Promise.all(order === 'approve first' ? [approve(), reject()] : [reject(), approve()]);
      assert.deepEqual(out, ['ok', 'PENDING_NOT_PENDING'], order);
      const live = grants.some((g) => g.id === 'g1');
      assert.equal(store.get('r1')?.status.state, order === 'approve first' ? 'approved' : 'rejected');
      assert.equal(live, order === 'approve first', order);
    }
  });

  await test(`${backend}: two approvals at the same time persist once`, async () => {
    const { flow } = await setup();
    await flow.propose(admin('ana'), add('g1'), [adminGrant], { id: 'r1', now: T0 });
    let persisted = 0;
    const persist = () => slowly(() => void (persisted += 1));
    const out = await Promise.all(['bia', 'caio'].map((id) => settled(flow.approve('r1', admin(id), [adminGrant], { now: T0 + 1, persist }))));
    assert.deepEqual(out.sort(), ['PENDING_NOT_PENDING', 'ok']);
    assert.equal(persisted, 1);
  });

  await test(`${backend}: a persist that fails leaves the request pending and it can be decided again`, async () => {
    const { flow, store } = await setup();
    await flow.propose(admin('ana'), add('g1'), [adminGrant], { id: 'r1', now: T0 });
    const before = store.get('r1');
    await assert.rejects(flow.approve('r1', admin('bia'), [adminGrant], { now: T0 + 1, persist: () => slowly(() => { throw new Error('disk full'); }) }), /disk full/);
    assert.deepEqual(store.get('r1'), before);
    assert.ok((await flow.approve('r1', admin('bia'), [adminGrant], { now: T0 + 2 })).ok);
  });

  await test(`${backend}: a store without reopen never applies a change whose decision was lost`, async () => {
    const { Engine } = await load({ backend });
    const inner = new MemoryPendingStore();
    const store = { get: (id: string) => inner.get(id), put: inner.put.bind(inner), update: inner.update.bind(inner), list: () => inner.list() };
    const flow = new Approvals(new Engine(SPEC), store, { approval, invariants });
    let grants = [adminGrant];
    await flow.propose(admin('ana'), add('g1'), grants, { id: 'r1', now: T0 });
    const persist = (r: { grants?: Grant[] }) => slowly(() => void (grants = r.grants ?? grants));
    const out = await Promise.all([
      settled(flow.reject('r1', admin('caio'), 'no', grants, { now: T0 + 1 })),
      settled(flow.approve('r1', admin('bia'), grants, { now: T0 + 1, persist })),
    ]);
    assert.deepEqual(out, ['ok', 'PENDING_NOT_PENDING']);
    assert.equal(grants.length, 1);
    // Without a way to undo, a failed persist keeps the decision and gives nothing.
    await flow.propose(admin('ana'), add('g2'), grants, { id: 'r2', now: T0 });
    await assert.rejects(flow.approve('r2', admin('bia'), grants, { now: T0 + 1, persist: () => { throw new Error('disk full'); } }), /disk full/);
    assert.equal(inner.get('r2')?.status.state, 'approved');
    assert.equal(grants.length, 1);
  });

  await test(`${backend}: reopen only undoes the very decision it is given`, async () => {
    const { flow, store } = await setup();
    await flow.propose(admin('ana'), add('g1'), [adminGrant], { id: 'r1', now: T0 });
    const pending = store.get('r1')!;
    const done = await flow.approve('r1', admin('bia'), [adminGrant], { now: T0 + 1 });
    assert.ok(done.ok);
    assert.throws(() => store.reopen({ ...done.request, status: { state: 'approved', by: 'user:caio', at: T0 + 1 } }, pending), notPending);
    assert.equal(store.get('r1')?.status.state, 'approved');
    store.reopen(done.request, pending);
    assert.equal(store.get('r1')?.status.state, 'pending');
    assert.throws(() => store.reopen(done.request, pending), notPending);
  });

  await test(`${backend}: approvePending writes the decision and the grants together, or neither`, async (dir) => {
    const { Engine } = await load({ backend });
    const path = join(dir, 'grants.json');
    await writeFile(path, JSON.stringify({ version: 1, grants: [adminGrant], roles: {} }));
    const seen: string[] = [];
    let fail = false;
    const store = await openJsonStore({ path, beforeRename: () => { if (fail) throw new Error('disk full'); } });
    const flow = new Approvals(new Engine(SPEC), store.pendingStore, { approval, invariants });
    await flow.propose(admin('ana'), add('g1'), store.grants(), { id: 'r1', now: T0 });
    const before = await readFile(path, 'utf8');
    fail = true;
    await assert.rejects(store.approvePending(flow, 'r1', admin('caio'), { now: T0 + 1 }), /disk full/);
    assert.equal(await readFile(path, 'utf8'), before);
    assert.equal(store.grants().length, 1);
    assert.equal((await store.pendingStore.get('r1'))?.status.state, 'pending');
    fail = false;
    store.onChange((data) => seen.push(`${data.grants.length}/${data.pending?.[0]?.status.state}`));
    const out = await Promise.all([
      settled(store.approvePending(flow, 'r1', admin('caio'), { now: T0 + 2 })),
      settled(flow.reject('r1', admin('bia'), 'no', store.grants(), { now: T0 + 2 })),
    ]);
    assert.equal(out.filter((r) => r === 'ok').length, 1, out.join());
    const saved = JSON.parse(await readFile(path, 'utf8'));
    assert.equal(saved.grants.length === 2, saved.pending[0].status.state === 'approved');
    assert.ok(seen.every((s) => s === '2/approved' || s === '1/rejected'), seen.join());
  });

  await test(`${backend}: approvePending with the requests in another store undoes the decision when the file fails`, async (dir) => {
    const { Engine } = await load({ backend });
    let fail = false;
    const file = await openJsonStore({ path: join(dir, 'grants.json'), createIfMissing: true, beforeRename: () => { if (fail) throw new Error('disk full'); } });
    await file.addGrant(adminGrant);
    const requests = new MemoryPendingStore();
    const flow = new Approvals(new Engine(SPEC), requests, { approval, invariants });
    await flow.propose(admin('ana'), add('g1'), file.grants(), { id: 'r1', now: T0 });
    fail = true;
    await assert.rejects(file.approvePending(flow, 'r1', admin('caio'), { now: T0 + 1 }), /disk full/);
    assert.equal(requests.get('r1')?.status.state, 'pending');
    fail = false;
    assert.ok((await file.approvePending(flow, 'r1', admin('caio'), { now: T0 + 2 })).ok);
    assert.equal((await openJsonStore({ path: file.path })).grants().length, 2);
  });

  await test(`${backend}: a write started by a listener of the approval is kept`, async (dir) => {
    const { Engine } = await load({ backend });
    const store = await openJsonStore({ path: join(dir, 'grants.json'), createIfMissing: true });
    await store.addGrant(adminGrant);
    const flow = new Approvals(new Engine(SPEC), store.pendingStore, { approval, invariants });
    await flow.propose(admin('ana'), add('g1'), store.grants(), { id: 'r1', now: T0 });
    const extra: Array<Promise<void>> = [];
    const stop = store.onChange(() => {
      stop();
      extra.push(store.addGrant(grant('now')), slowly(() => undefined).then(() => store.addGrant(grant('later'))));
    });
    assert.ok((await store.approvePending(flow, 'r1', admin('caio'), { now: T0 + 1 })).ok);
    await Promise.all(extra);
    assert.deepEqual((await openJsonStore({ path: store.path })).grants().map((g) => g.id).sort(), ['adm', 'g1', 'later', 'now']);
  });

  await test(`${backend}: after one failed write the file holds the request pending and nothing of the change`, async (dir) => {
    const { Engine } = await load({ backend });
    for (const kind of ['grant', 'role'] as const) {
      const path = join(dir, `${kind}.json`);
      const service = { kind: 'service', id: 'ci' };
      await writeFile(path, JSON.stringify({ version: 1, grants: [adminGrant], roles: { bob: [{ role: 'viewer' }] } }));
      let failures = 0;
      const store = await openJsonStore({ path, beforeRename: () => { if (failures > 0) { failures -= 1; throw new Error('disk full'); } } });
      const rules: ApprovalRule[] = (['add', 'assign_role'] as const).map((k) => ({ kind: k, permission: 'grants.manage', resource: project }));
      const flow = new Approvals(new Engine(SPEC), store.pendingStore, { approval: rules });
      const change: ApplyInput['mutation'] = kind === 'grant' ? add('g1') : { assign_role: { subject: service, role: { role: 'admin' } } };
      await flow.propose(admin('ana'), change, store.grants(), { id: 'r1', now: T0 });
      const before = await readFile(path, 'utf8');
      failures = 1;
      await assert.rejects(store.approvePending(flow, 'r1', admin('caio'), { now: T0 + 1 }), /disk full/);
      assert.equal(await readFile(path, 'utf8'), before, kind);
      assert.ok((await flow.reject('r1', admin('bia'), 'no', store.grants(), { now: T0 + 2 })).ok);
      const saved = JSON.parse(await readFile(path, 'utf8'));
      const { pending, ...rest } = saved;
      assert.equal(pending[0].status.state, 'rejected');
      assert.deepEqual(rest, { version: 1, grants: [adminGrant], roles: { bob: [{ role: 'viewer' }] } });
      assert.deepEqual([store.grants(), store.rolesOf(service)], [[adminGrant], []]);
    }
  });

  await test(`${backend}: writes made together inside an approval are all kept`, async (dir) => {
    const { Engine } = await load({ backend });
    const store = await openJsonStore({ path: join(dir, 'grants.json'), createIfMissing: true });
    await store.addGrant(adminGrant);
    const inner = store.pendingStore;
    const wrapped = { ...inner, update: async (r: Parameters<typeof inner.update>[0]) => {
      await Promise.all([inner.update(r), store.assignRole('x', { role: 'viewer' }), store.assignRole('y', { role: 'viewer' })]);
    } };
    const flow = new Approvals(new Engine(SPEC), wrapped, { approval, invariants });
    await flow.propose(admin('ana'), add('g1'), store.grants(), { id: 'r1', now: T0 });
    assert.ok((await store.approvePending(flow, 'r1', admin('caio'), { now: T0 + 1 })).ok);
    const saved = (await openJsonStore({ path: store.path })).snapshot();
    assert.deepEqual([saved.grants.length, Object.keys(saved.roles), saved.pending?.[0]?.status.state], [2, ['x', 'y'], 'approved']);
  });

  await test(`${backend}: what a listener writes during an approval resolves once written and fails by itself`, async (dir) => {
    const { Engine } = await load({ backend });
    for (const failing of [false, true]) {
      let writes = -10;
      const path = join(dir, `${failing}.json`);
      const store = await openJsonStore({ path, createIfMissing: true, beforeRename: () => { writes += 1; if (failing && writes === 2) throw new Error('disk full'); } });
      await store.addGrant(adminGrant);
      const flow = new Approvals(new Engine(SPEC), store.pendingStore, { approval, invariants });
      await flow.propose(admin('ana'), add('g1'), store.grants(), { id: 'r1', now: T0 });
      const onDisk = async () => (JSON.parse(await readFile(path, 'utf8')) as { grants: Grant[] }).grants.map((g) => g.id);
      let removal: Promise<unknown> | undefined;
      const stop = store.onChange(() => {
        stop();
        removal = store.removeGrant('adm').then(async (removed) => [removed, await onDisk()], (error: Error) => error.message);
      });
      writes = 0;
      const done = await store.approvePending(flow, 'r1', admin('caio'), { now: T0 + 1 });
      assert.ok(done.ok, 'the decision was written: the other write does not change that');
      assert.deepEqual(await removal, failing ? 'disk full' : [true, ['g1']]);
      assert.deepEqual(await onDisk(), failing ? ['adm', 'g1'] : ['g1']);
      assert.deepEqual(store.grants().map((g) => g.id), await onDisk());
      assert.equal((await store.pendingStore.get('r1'))?.status.state, 'approved');
    }
  });

  await test(`${backend}: a store wrapper can wait for its own writes inside an approval, and they never carry the decision`, async (dir) => {
    const { Engine } = await load({ backend });
    const path = join(dir, 'grants.json');
    let fail = false;
    const store = await openJsonStore({ path, createIfMissing: true, beforeRename: () => { if (fail) throw new Error('disk full'); } });
    await store.addGrant(adminGrant);
    const inner = store.pendingStore;
    const wrapped = { ...inner, update: async (r: Parameters<typeof inner.update>[0]) => {
      await inner.update(r);
      await store.addGrant(grant('note'));
      assert.ok((await store.apply(new Engine(SPEC), { actor: admin('bia'), mutation: add('applied') })).ok);
      const saved = JSON.parse(await readFile(path, 'utf8'));
      assert.deepEqual([saved.grants.map((g: Grant) => g.id), saved.pending[0].status.state], [['adm', 'note', 'applied'], 'pending']);
      fail = true;
    } };
    const flow = new Approvals(new Engine(SPEC), wrapped, { approval, invariants });
    await flow.propose(admin('ana'), add('g1'), store.grants(), { id: 'r1', now: T0 });
    await assert.rejects(store.approvePending(flow, 'r1', admin('caio'), { now: T0 + 1 }), /disk full/);
    fail = false;
    const saved = (await openJsonStore({ path })).snapshot();
    assert.deepEqual([saved.grants.map((g) => g.id), saved.pending?.[0]?.status.state], [['adm', 'note', 'applied'], 'pending']);
    const plain = new Approvals(new Engine(SPEC), inner, { approval, invariants });
    assert.ok((await store.approvePending(plain, 'r1', admin('caio'), { now: T0 + 2 })).ok);
    assert.deepEqual((await openJsonStore({ path })).grants().map((g) => g.id), ['adm', 'note', 'applied', 'g1']);
  });

  await test(`${backend}: a decision keeps what was written while it waited`, async (dir) => {
    const { Engine } = await load({ backend });
    const store = await openJsonStore({ path: join(dir, 'grants.json'), createIfMissing: true });
    await store.addGrant(adminGrant);
    await store.addGrant(grant('old'));
    const inner = store.pendingStore;
    const wrapped = { ...inner, update: async (r: Parameters<typeof inner.update>[0]) => {
      await inner.update(r);
      await store.addGrant(grant('note'));
      assert.equal(await store.removeGrant('old'), true);
      await store.updateGrant({ ...adminGrant, validUntil: T0 + 5 });
    } };
    const flow = new Approvals(new Engine(SPEC), wrapped, { approval, invariants });
    await flow.propose(admin('ana'), add('g1'), store.grants(), { id: 'r1', now: T0 });
    assert.ok((await store.approvePending(flow, 'r1', admin('caio'), { now: T0 + 1 })).ok);
    const saved = (await openJsonStore({ path: store.path })).snapshot();
    assert.deepEqual([saved.grants.map((g) => g.id), saved.pending?.[0]?.status.state], [['adm', 'note', 'g1'], 'approved']);
    assert.equal(saved.grants[0]?.validUntil, T0 + 5);
  });

  await test(`${backend}: an approval whose grant id was taken meanwhile fails and stays pending`, async (dir) => {
    const { Engine } = await load({ backend });
    const store = await openJsonStore({ path: join(dir, 'grants.json'), createIfMissing: true });
    await store.addGrant(adminGrant);
    const inner = store.pendingStore;
    const taken = { ...grant('g1'), effect: 'deny' as const };
    const wrapped = { ...inner, get: async (id: string) => {
      const request = await inner.get(id);
      if (request && !store.grants().some((g) => g.id === 'g1')) await store.addGrant(taken);
      return request;
    } };
    await new Approvals(new Engine(SPEC), inner, { approval, invariants }).propose(admin('ana'), add('g1'), store.grants(), { id: 'r1', now: T0 });
    const flow = new Approvals(new Engine(SPEC), wrapped, { approval, invariants });
    await assert.rejects(store.approvePending(flow, 'r1', admin('caio'), { now: T0 + 1 }), /written meanwhile/);
    const saved = (await openJsonStore({ path: store.path })).snapshot();
    assert.deepEqual([saved.grants[1], saved.pending?.[0]?.status.state], [taken, 'pending']);
  });

  await test(`${backend}: a listener that throws does not undo an approval already written`, async (dir) => {
    const { Engine } = await load({ backend });
    const store = await openJsonStore({ path: join(dir, 'grants.json'), createIfMissing: true });
    await store.addGrant(adminGrant);
    const requests = new MemoryPendingStore();
    const flow = new Approvals(new Engine(SPEC), requests, { approval, invariants });
    await flow.propose(admin('ana'), add('g1'), store.grants(), { id: 'r1', now: T0 });
    const errors: unknown[] = [];
    store.onError((e) => errors.push(e));
    store.onChange(() => { throw new Error('listener'); });
    assert.ok((await store.approvePending(flow, 'r1', admin('caio'), { now: T0 + 1 })).ok);
    assert.equal(requests.get('r1')?.status.state, 'approved');
    assert.equal(errors.length, 1);
  });
}

if (failures > 0) process.exitCode = 1;
