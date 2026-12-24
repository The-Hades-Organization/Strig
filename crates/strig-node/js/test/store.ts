// Tests of the JSON file store: atomic and concurrent writes, a crash between temp and rename, a corrupt or
// unknown-version file, reload, stale locks and the integration with `apply`. `run.js` imports this file.
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Approvals } from '../dist/approvals.js';
import { load } from '../dist/node.js';
import type { Grant } from '../dist/index.js';
import { JsonFileStore, JsonStoreError, openJsonStore } from '../dist/store.js';

let failures = 0;
async function test(name: string, fn: (dir: string) => Promise<void>) {
  const dir = await mkdtemp(join(tmpdir(), 'strig-store-'));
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
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const code = (expected: string) => (error: unknown) => {
  assert.ok(error instanceof JsonStoreError, `esperava JsonStoreError, veio ${String(error)}`);
  assert.equal(error.code, expected, error.message);
  return true;
};
const grant = (id: string, extra: Partial<Grant> = {}): Grant => ({
  id,
  subject: { kind: 'role', id: 'member' },
  permission: 'project.view',
  target: { kind: 'project' },
  effect: 'allow',
  ...extra,
});
const SPEC = {
  catalog: { targetKinds: ['project'], broadTargets: ['org'], permissions: [{ key: 'project.view', targets: ['project'] }] },
  roles: [{ role: 'member', inherits: [] }, { role: 'admin', inherits: ['member'] }],
};
const file = (dir: string) => join(dir, 'strig.json');
const seed = (dir: string, body: unknown = { version: 1, grants: [], roles: {} }) => writeFile(file(dir), JSON.stringify(body));

await test('load: a missing file fails, createIfMissing creates an empty one', async (dir) => {
  await assert.rejects(openJsonStore({ path: file(dir) }), code('STORE_NOT_FOUND'));
  const store = await openJsonStore({ path: file(dir), createIfMissing: true });
  assert.deepEqual(store.snapshot(), { version: 1, grants: [], roles: {} });
  assert.equal(JSON.parse(await readFile(file(dir), 'utf8')).version, 1);
});

await test('load: corrupt JSON and an unknown version fail closed', async (dir) => {
  await writeFile(file(dir), '{"version":1,"grants":[');
  await assert.rejects(openJsonStore({ path: file(dir) }), code('STORE_CORRUPT'));
  await writeFile(file(dir), '');
  await assert.rejects(openJsonStore({ path: file(dir), createIfMissing: true }), code('STORE_CORRUPT'));
  await seed(dir, { version: 3, grants: [], roles: {} });
  await assert.rejects(openJsonStore({ path: file(dir) }), code('STORE_VERSION'));
  await seed(dir, { grants: [], roles: {} });
  await assert.rejects(openJsonStore({ path: file(dir) }), code('STORE_VERSION'));
  await seed(dir, { version: 1, grants: [{ id: 'a' }, { id: 'a' }], roles: {} });
  await assert.rejects(openJsonStore({ path: file(dir) }), code('STORE_CORRUPT'));
  await seed(dir, { version: 1, grants: {}, roles: {} });
  await assert.rejects(openJsonStore({ path: file(dir) }), code('STORE_CORRUPT'));
  assert.equal(await readFile(file(dir), 'utf8'), JSON.stringify({ version: 1, grants: {}, roles: {} }), 'the bad file is not touched');
});

await test('grants and roles: create, change, delete and read back from another instance', async (dir) => {
  await seed(dir);
  const store = await openJsonStore({ path: file(dir) });
  await store.addGrant(grant('g1'));
  await assert.rejects(store.addGrant(grant('g1')), code('STORE_INVALID'));
  await store.updateGrant(grant('g1', { effect: 'deny' }));
  await assert.rejects(store.updateGrant(grant('nope')), code('STORE_INVALID'));
  await store.assignRole('ana', { role: 'admin' });
  await store.assignRole('ana', { role: 'admin' });
  await store.assignRole('ana', { role: 'member', scope: { kind: 'project', id: 'p1' } });
  const other = await openJsonStore({ path: file(dir) });
  assert.equal(other.grants()[0]?.effect, 'deny');
  assert.equal(other.rolesOf('ana').length, 2);
  assert.deepEqual(other.subject({ kind: 'user', id: 'ana' }).roles?.map((r) => r.role), ['admin', 'member']);
  assert.equal(await store.revokeRole('ana', { role: 'admin' }), true);
  assert.equal(await store.revokeRole('ana', { role: 'admin' }), false);
  await store.setRoles('ana', []);
  assert.equal(await store.removeGrant('g1'), true);
  assert.equal(await store.removeGrant('g1'), false);
  assert.deepEqual((await openJsonStore({ path: file(dir) })).snapshot(), { version: 1, grants: [], roles: {} });
});

await test('concurrent write in the same process does not lose a change', async (dir) => {
  await seed(dir);
  const store = await openJsonStore({ path: file(dir) });
  await Promise.all(Array.from({ length: 40 }, (_, i) => store.addGrant(grant(`g${i}`))));
  assert.equal((await openJsonStore({ path: file(dir) })).grants().length, 40);
  assert.deepEqual((await readdir(dir)).sort(), ['strig.json']);
});

await test('concurrent write across processes does not lose a change', async (dir) => {
  await seed(dir);
  const script = `
    import { openJsonStore } from ${JSON.stringify(new URL('../dist/store.js', import.meta.url).href)};
    const store = await openJsonStore({ path: process.argv[1] });
    for (let i = 0; i < 15; i++) await store.addGrant({ id: process.argv[2] + i, subject: { kind: 'any' }, permission: 'project.view', target: { kind: 'project' }, effect: 'allow' });
  `;
  const bin = process.execPath;
  const run = (tag: string) =>
    new Promise<void>((done, fail) =>
      execFile(bin, ['--input-type=module', '-e', script, file(dir), tag], (error, _out, err) => (error ? fail(new Error(err)) : done())),
    );
  await Promise.all(['a', 'b', 'c'].map(run));
  const ids = new Set((await openJsonStore({ path: file(dir) })).grants().map((g) => g.id));
  assert.equal(ids.size, 45);
  assert.deepEqual((await readdir(dir)).sort(), ['strig.json']);
});

await test('a crash between the temp and the rename leaves the file as it was', async (dir) => {
  await seed(dir);
  let crash = false;
  const store = await openJsonStore({
    path: file(dir),
    beforeRename: () => {
      if (crash) throw new Error('crash simulado');
    },
  });
  await store.addGrant(grant('g1'));
  const before = await readFile(file(dir), 'utf8');
  crash = true;
  await assert.rejects(store.addGrant(grant('g2')), /crash simulado/);
  assert.equal(await readFile(file(dir), 'utf8'), before, 'the file does not change');
  assert.deepEqual((await readdir(dir)).sort(), ['strig.json'], 'neither a temp nor a lock is left');
  assert.equal(store.grants().length, 1, 'the in-memory snapshot does not change either');
  crash = false;
  await store.addGrant(grant('g2'));
  assert.equal((await openJsonStore({ path: file(dir) })).grants().length, 2);
});

await test('a temp left by a dead process does not get in the way of the load', async (dir) => {
  await seed(dir, { version: 1, grants: [grant('g1')], roles: {} });
  await writeFile(`${file(dir)}.99999.deadbeef.tmp`, '{"version":1,"gra');
  const store = await openJsonStore({ path: file(dir) });
  assert.equal(store.grants().length, 1);
  await store.addGrant(grant('g2'));
  assert.equal((await openJsonStore({ path: file(dir) })).grants().length, 2);
});

await test('an old lock is taken; a recent live lock makes the write wait and time out', async (dir) => {
  await seed(dir);
  const lock = `${file(dir)}.lock`;
  await writeFile(lock, '999999999:other-host:token');
  const stale = await openJsonStore({ path: file(dir), lockStaleMs: 0 });
  await stale.addGrant(grant('g1'));
  assert.equal(stale.grants().length, 1);

  await writeFile(lock, `${process.pid}:${(await import('node:os')).hostname()}:alive`);
  const waiting = await openJsonStore({ path: file(dir), lockTimeoutMs: 150 });
  await assert.rejects(waiting.addGrant(grant('g2')), code('STORE_LOCK_TIMEOUT'));
  assert.equal(await readFile(lock, 'utf8').then((t) => t.endsWith(':alive')), true, 'the foreign lock stays');
  await rm(lock);

  await writeFile(lock, '999999999:' + (await import('node:os')).hostname() + ':dead');
  await waiting.addGrant(grant('g3'));
  assert.equal(waiting.grants().length, 2, 'dead owner on this host: taken without waiting for the deadline');
});

await test('reload() reads the external edit; a bad file keeps the snapshot and warns', async (dir) => {
  await seed(dir, { version: 1, grants: [grant('g1')], roles: {} });
  const store = await openJsonStore({ path: file(dir) });
  let changes = 0;
  store.onChange(() => (changes += 1));
  await seed(dir, { version: 1, grants: [grant('g1'), grant('g2')], roles: {} });
  assert.equal(store.grants().length, 1, 'without reload the snapshot is the one from the load');
  await store.reload();
  assert.equal(store.grants().length, 2);
  assert.equal(changes, 1);
  await writeFile(file(dir), 'lixo');
  await assert.rejects(store.reload(), code('STORE_CORRUPT'));
  assert.equal(store.grants().length, 2, 'the good snapshot carries on');
});

await test('watch() reloads by itself and reports an error without emptying', async (dir) => {
  await seed(dir);
  const store = await openJsonStore({ path: file(dir) });
  const errors: unknown[] = [];
  store.onError((e) => errors.push(e));
  const stop = store.watch(10);
  try {
    const other = await openJsonStore({ path: file(dir) });
    await other.addGrant(grant('g1'));
    for (let i = 0; i < 100 && store.grants().length === 0; i++) await sleep(20);
    assert.equal(store.grants().length, 1);
    await writeFile(file(dir), '{"version":');
    for (let i = 0; i < 100 && errors.length === 0; i++) await sleep(20);
    assert.ok(errors[0] instanceof JsonStoreError);
    assert.equal(store.grants().length, 1);
  } finally {
    stop();
  }
});

const ANA = { kind: 'user', id: 'ana' };
const SERVICE = { kind: 'service', id: 'ana' };

await test('roles belong to a kind and an id: the same id in another kind has its own', async (dir) => {
  await seed(dir);
  const store = await openJsonStore({ path: file(dir) });
  await store.assignRole(SERVICE, { role: 'admin' });
  assert.deepEqual(store.rolesOf(SERVICE), [{ role: 'admin' }]);
  assert.deepEqual([store.rolesOf('ana'), store.rolesOf(ANA)], [[], []]);
  assert.equal(store.subject(ANA).roles, undefined);
  assert.deepEqual(store.subject(SERVICE).roles, [{ role: 'admin' }]);
  await store.assignRole('ana', { role: 'member' });
  assert.deepEqual([store.rolesOf(ANA), store.rolesOf(SERVICE)], [[{ role: 'member' }], [{ role: 'admin' }]]);
  assert.equal(await store.revokeRole('ana', { role: 'admin' }), false, 'the role of the service is not the one of the user');
  assert.equal(await store.revokeRole(ANA, { role: 'member' }), true);
  assert.deepEqual((await openJsonStore({ path: file(dir) })).snapshot(), { version: 2, grants: [], roles: {}, rolesByKind: { service: { ana: [{ role: 'admin' }] } } });
  await store.setRoles(SERVICE, []);
  assert.deepEqual((await openJsonStore({ path: file(dir) })).snapshot(), { version: 1, grants: [], roles: {} }, 'back to the first version');
});

await test('a file with roles by id only holds for users and for no other kind', async (dir) => {
  const roles = { ana: [{ role: 'admin' }], 'service:ana': [{ role: 'member' }] };
  await seed(dir, { version: 1, grants: [], roles });
  const store = await openJsonStore({ path: file(dir) });
  assert.deepEqual(store.subject(ANA).roles, [{ role: 'admin' }]);
  assert.equal(store.subject(SERVICE).roles, undefined);
  assert.deepEqual(store.rolesOf(SERVICE), []);
  await store.addGrant(grant('g1'));
  assert.deepEqual(JSON.parse(await readFile(file(dir), 'utf8')), { version: 1, grants: [grant('g1')], roles }, 'nothing is lost or moved by a write');
  // The migration of an id that belonged to a service.
  await store.setRoles(SERVICE, store.rolesOf('ana'));
  await store.setRoles('ana', []);
  const after = await openJsonStore({ path: file(dir) });
  assert.deepEqual([after.rolesOf(SERVICE), after.rolesOf(ANA)], [[{ role: 'admin' }], []]);
});

await test('roles by kind of the wrong shape fail closed', async (dir) => {
  for (const rolesByKind of [[], { service: [] }, { service: { ana: 'admin' } }, { service: { ana: [{}] } }, { user: { ana: [{ role: 'admin' }] } }]) {
    await seed(dir, { version: 2, grants: [], roles: {}, rolesByKind });
    await assert.rejects(openJsonStore({ path: file(dir) }), code('STORE_CORRUPT'), JSON.stringify(rolesByKind));
  }
});

await test('any text is a valid id or kind, and a subject without an id holds nothing', async (dir) => {
  await seed(dir);
  const store = await openJsonStore({ path: file(dir) });
  for (const name of ['constructor', '__proto__', 'toString']) {
    for (const who of [name, { kind: name, id: name }]) {
      assert.deepEqual(store.rolesOf(who), []);
      await store.assignRole(who, { role: 'member' });
      assert.deepEqual((await openJsonStore({ path: file(dir) })).rolesOf(who), [{ role: 'member' }]);
    }
  }
  assert.deepEqual(store.rolesOf({ kind: 'service' }), []);
  await assert.rejects(store.assignRole({ kind: 'service' }, { role: 'admin' }), code('STORE_INVALID'));
});

for (const backend of ['native', 'wasm'] as const) {
  await test(`${backend}: apply approved persists, refused does not write; the store feeds the provider`, async (dir) => {
    const { Engine, Context } = await load({ backend });
    const engine = new Engine(SPEC);
    await seed(dir);
    const store = await openJsonStore({ path: file(dir) });
    const actor = { kind: 'user', id: 'root' };

    const added = await store.apply(engine, { actor, mutation: { add: grant('g1') } });
    assert.equal(added.ok, true);
    assert.equal((await openJsonStore({ path: file(dir) })).grants().length, 1);

    const bad = await store.apply(engine, {
      actor,
      mutation: { add: grant('g2', { permission: 'project.nope' }) },
      invariants: [{ kind: 'catalog_conformance' }],
    });
    assert.equal(bad.ok, false);
    assert.equal((await openJsonStore({ path: file(dir) })).grants().length, 1, 'a refusal does not write');

    const assigned = await store.apply(engine, { actor, mutation: { assign_role: { subject: { kind: 'user', id: 'ana' }, role: { role: 'admin' } } } });
    assert.equal(assigned.ok, true);
    assert.deepEqual((await openJsonStore({ path: file(dir) })).rolesOf('ana'), [{ role: 'admin' }]);

    const removed = await store.apply(engine, { actor, mutation: { remove: { id: 'g1' } } });
    assert.equal(removed.ok, true);
    const revoked = await store.apply(engine, { actor, mutation: { revoke_role: { subject: { kind: 'user', id: 'ana' }, role: { role: 'admin' } } } });
    assert.equal(revoked.ok, true);
    assert.deepEqual((await openJsonStore({ path: file(dir) })).snapshot(), { version: 1, grants: [], roles: {} });

    await store.addGrant(grant('g3'));
    const context = new Context({ grants: store.loadGrants() });
    await store.assignRole('ana', { role: 'member' });
    await sleep(0);
    const subject = store.subject({ kind: 'user', id: 'ana' });
    assert.equal(engine.check(context, { subject, permission: 'project.view', resource: { path: [{ kind: 'project', id: 'p1' }] } }), true);
  });

  await test(`${backend}: a role change of one kind of subject neither reads nor writes the roles of another`, async (dir) => {
    const { Engine } = await load({ backend });
    const engine = new Engine({ ...SPEC, catalog: { ...SPEC.catalog, mutuallyExclusive: [{ name: 'duties', of: 'roles', members: ['member', 'auditor'], anchor: 'org' }] } });
    await seed(dir, { version: 1, grants: [], roles: { ana: [{ role: 'admin' }] } });
    const store = await openJsonStore({ path: file(dir) });
    const actor = { kind: 'user', id: 'root' };
    const given = await store.apply(engine, { actor, mutation: { assign_role: { subject: SERVICE, role: { role: 'auditor' } } }, invariants: [{ kind: 'separation_of_duties' }] });
    assert.ok(given.ok, JSON.stringify(given));
    assert.deepEqual([store.rolesOf(ANA), store.rolesOf(SERVICE)], [[{ role: 'admin' }], [{ role: 'auditor' }]]);
    const taken = await store.apply(engine, { actor, mutation: { revoke_role: { subject: SERVICE, role: { role: 'auditor' } } } });
    assert.ok(taken.ok, JSON.stringify(taken));
    assert.deepEqual([store.rolesOf(ANA), store.rolesOf(SERVICE)], [[{ role: 'admin' }], []]);
  });

  await test(`${backend}: approvePending judges and changes the roles of the kind the request names`, async (dir) => {
    const { Engine } = await load({ backend });
    const resource = { path: [{ kind: 'project', id: 'p1' }] };
    const manage = grant('m', { subject: { kind: 'role', id: 'admin' } });
    await seed(dir, { version: 1, grants: [manage], roles: { ana: [{ role: 'admin' }] } });
    const store = await openJsonStore({ path: file(dir) });
    const flow = new Approvals(new Engine(SPEC), store.pendingStore, { approval: [{ kind: 'assign_role', permission: 'project.view', resource }] });
    await flow.propose({ kind: 'user', id: 'bob' }, { assign_role: { subject: SERVICE, role: { role: 'member' } } }, store.grants(), { id: 'r1' });
    const other = await store.approvePending(flow, 'r1', store.subject(SERVICE));
    assert.equal(other.ok, false, 'the service does not hold what the user holds');
    const done = await store.approvePending(flow, 'r1', store.subject(ANA));
    assert.ok(done.ok, JSON.stringify(done));
    assert.deepEqual([store.rolesOf(ANA), store.rolesOf(SERVICE)], [[{ role: 'admin' }], [{ role: 'member' }]]);
  });
}

if (failures) console.log(`# store: ${failures} failure(s)`);
