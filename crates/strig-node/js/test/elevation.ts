// Temporary elevation and break-glass: request, approval, maximum duration, expiry, revocation, review and the JSON store.
// Runs on both backends (N-API and wasm); `run.js` imports this file.
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Elevations, MemoryPendingStore } from '../dist/approvals.js';
import type { ApplyInput, ElevationRequest, ElevationRule, EngineHooks, Grant, InvariantSpec, Subject } from '../dist/index.js';
import { load } from '../dist/node.js';
import { openJsonStore } from '../dist/store.js';

let failures = 0;
async function test(name: string, fn: (dir: string) => unknown) {
  const dir = await mkdtemp(join(tmpdir(), 'strig-elevation-'));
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
const HOUR = 3_600_000;
const T0 = 1_700_000_000_000;
const project = { path: [{ kind: 'project', id: 'p1' }] };
const admin = (id: string): Subject => ({ kind: 'user', id, roles: [{ role: 'admin' }] });
const ana: Subject = { kind: 'user', id: 'ana' };
const adminGrant: Grant = { id: 'adm', subject: { kind: 'role', id: 'admin' }, permission: 'grants.manage', target: { kind: 'project' }, effect: 'allow' };
const invariants: InvariantSpec[] = [{ kind: 'catalog_conformance' }];
const edit = { kind: 'permission', permission: 'project.edit', target: { kind: 'project', id: 'p1' } } as const;
const rule = (extra: Partial<ElevationRule> = {}): ElevationRule => ({
  key: { permission: 'project.edit' },
  maxDurationMs: 4 * HOUR,
  approverPermission: 'grants.manage',
  approverResource: project,
  requireJustification: true,
  ...extra,
});
const ask = (id: string, durationMs: number, extra: Partial<ElevationRequest> = {}): ElevationRequest => ({
  id,
  actor: ana,
  target: edit,
  durationMs,
  justification: 'incident 42',
  ...extra,
});

for (const backend of ['native', 'wasm'] as const) {
  const setup = async (options: { rule?: ElevationRule; level?: 'standard' | 'forensic'; hooks?: EngineHooks } = {}) => {
    const { Engine } = await load({ backend });
    const store = new MemoryPendingStore();
    const audit: ApplyInput['audit'] = { level: options.level ?? 'forensic' };
    const flow = new Elevations(new Engine(SPEC, options.hooks), store, { elevation: [options.rule ?? rule()], invariants, audit });
    return { flow, store };
  };
  const current = [adminGrant];

  await test(`${backend}: the request waits, approval opens the window from then on and the deadline closes it`, async () => {
    const { flow } = await setup();
    const asked = await flow.request(ask('e1', 2 * HOUR), current, { now: T0 });
    assert.ok(asked.ok && asked.applied === false);
    assert.deepEqual(await flow.active(T0), []);

    const done = await flow.approve('e1', admin('bia'), current, { now: T0 + 500 });
    assert.ok(done.ok);
    const grant = done.grants?.find((g) => g.id === 'elevation:e1');
    assert.equal(grant?.validFrom, T0 + 500);
    assert.equal(grant?.validUntil, T0 + 500 + 2 * HOUR);
    assert.equal((await flow.active(T0 + 500)).length, 1);
    assert.equal((await flow.active(T0 + 500 + 2 * HOUR - 1)).length, 1);
    assert.equal((await flow.active(T0 + 500 + 2 * HOUR)).length, 0);
  });

  await test(`${backend}: a deadline beyond the maximum, a missing justification and a target outside the policy are refused`, async () => {
    const { flow, store } = await setup();
    const over = await flow.request(ask('e1', 4 * HOUR + 1), current, { now: T0 });
    assert.ok(!over.ok && over.code === 'REFUSED');
    assert.deepEqual(over.violations.map((v) => v.invariant), ['elevation_duration']);
    const bare = await flow.request(ask('e2', HOUR, { justification: undefined }), current, { now: T0 });
    assert.ok(!bare.ok && bare.code === 'REFUSED');
    assert.deepEqual(bare.violations.map((v) => v.invariant), ['elevation_justification']);
    const other = await flow.request(ask('e3', HOUR, { target: { kind: 'role', role: 'admin' } }), current, { now: T0 });
    assert.ok(!other.ok && other.code === 'REFUSED');
    assert.deepEqual(await store.list(), []);
  });

  await test(`${backend}: the author does not approve their own request and neither does anyone without the permission`, async () => {
    const { flow, store } = await setup();
    const author = admin('ana');
    await flow.request(ask('e1', HOUR, { actor: author }), current, { now: T0 });
    const self = await flow.approve('e1', author, current, { now: T0 + 1 });
    assert.ok(!self.ok && self.code === 'REFUSED');
    const stranger = await flow.approve('e1', { kind: 'user', id: 'caio' }, current, { now: T0 + 1 });
    assert.ok(!stranger.ok && stranger.code === 'REFUSED');
    assert.equal((await store.get('e1'))?.status.state, 'pending');
  });

  await test(`${backend}: revocation by the actor or by an approver, and only once`, async () => {
    const { flow } = await setup();
    let grants = current;
    await flow.request(ask('e1', 2 * HOUR), grants, { now: T0 });
    const approved = await flow.approve('e1', admin('bia'), grants, { now: T0 + 1 });
    assert.ok(approved.ok && approved.grants);
    grants = approved.grants;

    const stranger = await flow.revoke('e1', { kind: 'user', id: 'caio' }, grants, { now: T0 + 5 });
    assert.ok(!stranger.ok && stranger.code === 'REFUSED');
    assert.equal((await flow.active(T0 + 6)).length, 1);

    const revoked = await flow.revoke('e1', ana, grants, { now: T0 + 10, reason: 'done' });
    assert.ok(revoked.ok);
    assert.equal(revoked.grants?.some((g) => g.id === 'elevation:e1'), false);
    assert.equal(revoked.request.elevation?.revoked?.at, T0 + 10);
    assert.equal((await flow.active(T0 + 11)).length, 0);
    const again = await flow.revoke('e1', admin('bia'), revoked.grants ?? [], { now: T0 + 20 });
    assert.ok(!again.ok && again.code === 'REFUSED');
  });

  await test(`${backend}: break-glass takes effect at once, is marked, writes forensic and another actor closes the review`, async () => {
    const records: Array<Record<string, unknown>> = [];
    const { flow } = await setup({ rule: rule({ breakGlass: { maxDurationMs: HOUR }, limit: { target: { kind: 'project', id: 'p1' } } }), hooks: { auditSink: (record) => void records.push(record) } });
    const result = await flow.request(ask('e1', HOUR, { breakGlass: true }), current, { now: T0 });
    assert.ok(result.ok && result.applied === true);
    assert.equal(result.grants?.find((g) => g.id === 'elevation:e1')?.validUntil, T0 + HOUR);
    assert.equal(result.request.elevation?.breakGlass, true);
    assert.equal(result.request.elevation?.review?.state, 'pending');
    assert.ok(records.length > 0);
    assert.equal(records.every((r) => r.level === 'forensic'), true);
    assert.equal((await flow.pendingReviews()).length, 1);

    const own = await flow.closeReview('e1', ana, 'ok', current, { now: T0 + 5 });
    assert.ok(!own.ok && own.code === 'REFUSED');
    const closed = await flow.closeReview('e1', admin('bia'), 'legitimate use', current, { now: T0 + 60 });
    assert.ok(closed.ok);
    assert.equal(closed.request.elevation?.review?.state, 'closed');
    assert.equal((await flow.pendingReviews()).length, 0);
  });

  await test(`${backend}: break-glass forbidden by the policy, too long or without justification is refused`, async () => {
    const forbidden = await setup();
    const no = await forbidden.flow.request(ask('e1', HOUR, { breakGlass: true }), current, { now: T0 });
    assert.ok(!no.ok && no.code === 'REFUSED');
    assert.deepEqual(no.violations.map((v) => v.invariant), ['break_glass']);

    const allowed = await setup({ rule: rule({ breakGlass: { maxDurationMs: HOUR }, limit: { target: { kind: 'project', id: 'p1' } } }) });
    const long = await allowed.flow.request(ask('e2', HOUR + 1, { breakGlass: true }), current, { now: T0 });
    assert.ok(!long.ok && long.code === 'REFUSED');
    const mute = await allowed.flow.request(ask('e3', HOUR, { breakGlass: true, justification: undefined }), current, { now: T0 });
    assert.ok(!mute.ok && mute.code === 'REFUSED');
    assert.deepEqual(await allowed.store.list(), []);
  });

  await test(`${backend}: break-glass needs a forensic auditor, and a failing sink denies it`, async () => {
    const standard = await setup({ rule: rule({ breakGlass: { maxDurationMs: HOUR }, limit: { target: { kind: 'project', id: 'p1' } } }), level: 'standard' });
    const low = await standard.flow.request(ask('e1', HOUR, { breakGlass: true }), current, { now: T0 });
    assert.ok(!low.ok && low.code === 'REFUSED');
    assert.deepEqual(low.violations.map((v) => v.invariant), ['break_glass_audit']);

    const broken = await setup({
      rule: rule({ breakGlass: { maxDurationMs: HOUR }, limit: { target: { kind: 'project', id: 'p1' } } }),
      hooks: {
        auditSink: () => {
          throw new Error('sink down');
        },
      },
    });
    const denied = await broken.flow.request(ask('e2', HOUR, { breakGlass: true }), current, { now: T0 });
    assert.ok(!denied.ok);
    assert.deepEqual(await broken.store.list(), []);
    assert.deepEqual(await broken.flow.active(T0 + 1), []);
  });

  await test(`${backend}: a role elevation becomes a role assignment with a window`, async () => {
    const { Engine } = await load({ backend });
    const flow = new Elevations(new Engine(SPEC), new MemoryPendingStore(), {
      elevation: [{ key: { role: 'admin' }, maxDurationMs: HOUR, approverPermission: 'grants.manage', approverResource: project }],
      invariants,
    });
    await flow.request(ask('r1', HOUR, { target: { kind: 'role', role: 'admin' } }), current, { now: T0 });
    const done = await flow.approve('r1', admin('bia'), current, { now: T0 + 10, subjects: [ana, admin('bia')] });
    assert.ok(done.ok);
    const mutation = done.request.mutation as { assign_role?: { role: { validFrom?: number; validUntil?: number } } };
    assert.equal(mutation.assign_role?.role.validFrom, T0 + 10);
    assert.equal(mutation.assign_role?.role.validUntil, T0 + 10 + HOUR);
    // The reply carries the subject as it stands once the role is applied, like `resolve` does.
    const subject = (done as { subject?: Subject }).subject;
    assert.equal(subject?.id, 'ana');
    assert.ok(subject?.roles?.some((r) => r.role === 'admin' && r.validUntil === T0 + 10 + HOUR), 'the approved role is in the returned subject');
  });

  await test(`${backend}: the JSON store keeps the elevation, the revocation and the review`, async (dir) => {
    const { Engine } = await load({ backend });
    const store = await openJsonStore({ path: join(dir, 'strig.json'), createIfMissing: true });
    await store.addGrant(adminGrant);
    const flow = new Elevations(new Engine(SPEC), store.pendingStore, {
      elevation: [rule({ breakGlass: { maxDurationMs: HOUR }, limit: { target: { kind: 'project', id: 'p1' } } })],
      invariants,
      audit: { level: 'forensic' },
    });
    const persist = async (result: { grants?: Grant[] }) => {
      for (const g of result.grants ?? []) if (g.id.startsWith('elevation:')) await store.addGrant(g);
    };
    const grants = async () => (await openJsonStore({ path: join(dir, 'strig.json') })).grants();

    const live = await flow.request(ask('e1', HOUR, { breakGlass: true }), await grants(), { now: T0, persist });
    assert.ok(live.ok);
    const reopened = await openJsonStore({ path: join(dir, 'strig.json') });
    assert.equal((await reopened.pendingStore.get('e1'))?.elevation?.review?.state, 'pending');
    assert.ok((await grants()).some((g) => g.id === 'elevation:e1'));

    await flow.closeReview('e1', admin('bia'), 'fine', await grants(), { now: T0 + 1 });
    const revoked = await flow.revoke('e1', ana, await grants(), {
      now: T0 + 2,
      persist: async (r) => void (await store.removeGrant('elevation:e1')),
    });
    assert.ok(revoked.ok);
    const after = await (await openJsonStore({ path: join(dir, 'strig.json') })).pendingStore.get('e1');
    assert.equal(after?.elevation?.review?.state, 'closed');
    assert.equal(after?.elevation?.revoked?.at, T0 + 2);
    assert.equal((await grants()).some((g) => g.id === 'elevation:e1'), false);
  });

  await test(`${backend}: of an approval and a refusal at the same time one holds, and only it is applied`, async () => {
    for (const first of ['approve', 'reject'] as const) {
      const { flow, store } = await setup();
      let live = false;
      await flow.request(ask('e1', HOUR), current, { now: T0 });
      const approve = () => flow.approve('e1', admin('bia'), current, { now: T0 + 1, persist: async () => { await new Promise((r) => setTimeout(r, 15)); live = true; } });
      const reject = () => flow.reject('e1', admin('caio'), 'no', current, { now: T0 + 1 });
      const out = await Promise.allSettled(first === 'approve' ? [approve(), reject()] : [reject(), approve()]);
      assert.deepEqual(out.map((o) => o.status), ['fulfilled', 'rejected'], first);
      assert.equal(store.get('e1')?.status.state, first === 'approve' ? 'approved' : 'rejected');
      assert.equal(live, first === 'approve');
    }
  });

  await test(`${backend}: an approval whose persist fails leaves the elevation pending`, async () => {
    const { flow, store } = await setup();
    await flow.request(ask('e1', HOUR), current, { now: T0 });
    const before = store.get('e1');
    await assert.rejects(flow.approve('e1', admin('bia'), current, { now: T0 + 1, persist: async () => { throw new Error('disk full'); } }), /disk full/);
    assert.deepEqual(store.get('e1'), before);
    assert.deepEqual(await flow.active(T0 + 1), []);
    assert.ok((await flow.approve('e1', admin('bia'), current, { now: T0 + 2 })).ok);
  });

  await test(`${backend}: a revocation waits for the approval that is still being written`, async () => {
    const { flow } = await setup({ rule: rule({ key: { role: 'admin' } }) });
    const held = new Set<string>();
    await flow.request(ask('e1', HOUR, { target: { kind: 'role', role: 'admin' } }), current, { now: T0 });
    let started!: () => void;
    const writing = new Promise<void>((done) => (started = done));
    const approved = flow.approve('e1', admin('bia'), current, {
      now: T0 + 1,
      subjects: [ana, admin('bia')],
      persist: async () => { started(); await new Promise((done) => setTimeout(done, 15)); held.add('ana'); },
    });
    await writing;
    const revoked = await flow.revoke('e1', ana, current, { now: T0 + 2, persist: () => void held.delete('ana') });
    assert.ok((await approved).ok);
    assert.ok(revoked.ok, JSON.stringify(revoked));
    assert.deepEqual([...held], []);
    assert.deepEqual(await flow.active(T0 + 2), []);
  });

  const glass = rule({ breakGlass: { maxDurationMs: HOUR }, limit: { target: { kind: 'project', id: 'p1' } } });
  const pause = () => new Promise((done) => setTimeout(done, 15));

  await test(`${backend}: of two break-glass requests with one id only the recorded one is applied`, async () => {
    const { flow, store } = await setup({ rule: glass });
    const applied: string[] = [];
    const open = (id: string) =>
      flow.request(ask('e1', HOUR, { breakGlass: true, actor: { kind: 'user', id } }), current, { now: T0, persist: async () => { await pause(); applied.push(id); } });
    const out = await Promise.allSettled([open('ana'), open('caio')]);
    assert.deepEqual(out.map((o) => o.status), ['fulfilled', 'rejected']);
    assert.deepEqual(applied, ['ana']);
    assert.equal(store.get('e1')?.actor.id, 'ana');
  });

  await test(`${backend}: a break-glass whose persist fails is taken back, and the id can be used again`, async (dir) => {
    const { Engine } = await load({ backend });
    const file = await openJsonStore({ path: join(dir, 'strig.json'), createIfMissing: true });
    for (const store of [new MemoryPendingStore(), file.pendingStore]) {
      const flow = new Elevations(new Engine(SPEC), store, { elevation: [glass], invariants, audit: { level: 'forensic' } });
      const request = ask('e1', HOUR, { breakGlass: true });
      await assert.rejects(flow.request(request, current, { now: T0, persist: async () => { throw new Error('disk full'); } }), /disk full/);
      assert.deepEqual(await store.list(), []);
      const done = await flow.request(request, current, { now: T0 + 1, persist: () => undefined });
      assert.ok(done.ok);
      await assert.rejects(async () => store.retract?.({ ...done.request, requestedAt: 0 }), /changed/, 'only the very request it is given');
      assert.equal((await store.list()).length, 1);
    }
  });

  await test(`${backend}: without retract a break-glass whose persist fails stays recorded and gives nothing`, async () => {
    const { Engine } = await load({ backend });
    const inner = new MemoryPendingStore();
    const store = { get: (id: string) => inner.get(id), put: inner.put.bind(inner), update: inner.update.bind(inner), list: () => inner.list() };
    const flow = new Elevations(new Engine(SPEC), store, { elevation: [glass], invariants, audit: { level: 'forensic' } });
    let live = false;
    await assert.rejects(flow.request(ask('e1', HOUR, { breakGlass: true }), current, { now: T0, persist: async () => { await pause(); throw new Error('disk full'); } }), /disk full/);
    await assert.rejects(flow.request(ask('e1', HOUR, { breakGlass: true }), current, { now: T0, persist: () => void (live = true) }), /already exists/);
    assert.equal((await flow.pendingReviews()).length, 1);
    assert.equal(live, false);
  });
}

if (failures > 0) process.exitCode = 1;
