// Per-field permission: `allowedFields`, `field` in the request (both ways, object and text), the
// per-field trace, the `pickAllowed` mask and the capabilities format for old readers. Runs in
// both targets (N-API and wasm); `run.js` imports this file.
import assert from 'node:assert/strict';
import { load, scopeFromString, pickAllowed } from '../dist/node.js';
import type { BindingError, DecisionRequest, FieldSet, Grant, Subject } from '../dist/index.js';

let failures = 0;
async function test(name: string, fn: () => unknown) {
  try {
    await fn();
    console.log(`ok - ${name}`);
  } catch (error) {
    failures += 1;
    process.exitCode = 1;
    console.log(`not ok - ${name}\n  ${error instanceof Error ? error.stack : error}`);
  }
}

const spec = (declare: boolean) => ({
  catalog: {
    targetKinds: ['project'],
    permissions: [
      { key: 'doc.view', targets: ['project'] },
      { key: 'doc.edit', targets: ['project'], dependsOn: ['doc.view'], ...(declare ? { fields: ['title', 'body', 'status'] } : {}) },
    ],
  },
});
const NOW = 1_704_110_400_000;
const p1 = scopeFromString('project:p1');
const ana: Subject = { kind: 'user', id: 'ana', roles: [{ role: 'editor' }] };
const grant = (id: string, permission: string, effect: 'allow' | 'deny', fields?: string[]): Grant => ({
  id,
  subject: { kind: 'role', id: 'editor' },
  permission,
  target: { kind: 'project' },
  effect,
  ...(fields ? { fields } : {}),
});
const ask = (permission: string, field?: string): DecisionRequest => ({ subject: ana, permission, resource: p1, ...(field ? { field } : {}) });
const grants = [grant('view', 'doc.view', 'allow'), grant('edit', 'doc.edit', 'allow'), grant('lock', 'doc.edit', 'deny', ['status'])];

for (const backend of ['native', 'wasm'] as const) {
  await test(`${backend}: allowedFields lists what the editor can touch`, async () => {
    const { Engine, Context } = await load({ backend });
    const engine = new Engine(spec(true));
    const ctx = new Context({ grants, now: NOW });
    assert.deepEqual(engine.allowedFields(ctx, ask('doc.edit')), { kind: 'only', fields: ['body', 'title'] });
    assert.deepEqual(engine.allowedFields(ctx, ask('doc.view')), { kind: 'all' });
    assert.deepEqual(engine.allowedFields(ctx, ask('doc.nope')), { kind: 'none' });
  });

  await test(`${backend}: without declared fields, the rest comes as all_except`, async () => {
    const { Engine, Context } = await load({ backend });
    const engine = new Engine(spec(false));
    const ctx = new Context({ grants, now: NOW });
    assert.deepEqual(engine.allowedFields(ctx, ask('doc.edit')), { kind: 'all_except', fields: ['status'] });
  });

  await test(`${backend}: the request field applies in check, decide and explain, by object and by text`, async () => {
    const { Engine, Context } = await load({ backend });
    const engine = new Engine(spec(true));
    const ctx = new Context({ grants, now: NOW });
    assert.equal(engine.check(ctx, ask('doc.edit', 'title')), true);
    assert.equal(engine.check(ctx, ask('doc.edit', 'status')), false);
    assert.equal(engine.check(ctx, ask('doc.edit', 'bogus')), false, 'a field outside the catalog denies');
    assert.equal(engine.check(ctx, ask('doc.edit')), false, 'the whole resource includes the denied field');
    const slow = Object.assign(Object.create({}), { ...ask('doc.edit', 'status'), subject: Object.assign(new (class Boxed {})(), ana) });
    assert.equal(engine.check(ctx, slow), false);
    assert.deepEqual(engine.checkMany(ctx, [ask('doc.edit', 'title'), ask('doc.edit', 'status')]), [true, false]);
    const explanation = engine.explain(ctx, ask('doc.edit', 'status'));
    assert.equal(explanation.field, 'status');
    assert.equal(explanation.decision.effect, 'deny');
  });

  await test(`${backend}: explainFields says who gave and who took away each field`, async () => {
    const { Engine, Context } = await load({ backend });
    const engine = new Engine(spec(true));
    const ctx = new Context({ grants, now: NOW });
    const explanation = engine.explainFields(ctx, ask('doc.edit'));
    const status = explanation.fields.find((f) => f.field === 'status')!;
    assert.equal(status.allowed, false);
    assert.deepEqual(status.grantedBy, ['edit']);
    assert.deepEqual(status.deniedBy, ['lock']);
    assert.deepEqual(explanation.fields.find((f) => f.field === 'title')!.deniedBy ?? [], []);
  });

  await test(`${backend}: a grant with a field the catalog does not declare is refused`, async () => {
    const { Engine } = await load({ backend });
    const engine = new Engine(spec(true));
    engine.validateGrant(grant('g', 'doc.edit', 'allow', ['title']));
    assert.throws(() => engine.validateGrant(grant('g', 'doc.edit', 'allow', ['titel'])), (e: BindingError) => /titel/.test(e.message));
  });

  await test(`${backend}: capabilities with fields carry the safe and the real form, and decide the same once reloaded`, async () => {
    const { Engine, Context } = await load({ backend });
    const engine = new Engine(spec(true));
    const ctx = new Context({ grants: [grant('view', 'doc.view', 'allow'), grant('edit', 'doc.edit', 'allow', ['title'])], now: NOW });
    const set = engine.capabilities(ctx, ana, p1);
    assert.deepEqual(set.grants.map((g) => g.id), ['view'], 'the old reader does not see an allow with a field');
    assert.equal(set.withFields?.length, 2);
    const loaded = new Context({ now: NOW });
    loaded.loadCapabilities(JSON.parse(JSON.stringify(set)));
    assert.deepEqual(engine.allowedFields(loaded, ask('doc.edit')), { kind: 'only', fields: ['title'] });
    const plain = engine.capabilities(new Context({ grants: [grant('view', 'doc.view', 'allow')], now: NOW }), ana, p1);
    assert.equal('withFields' in plain, false, 'without fields the format is the usual one');
  });
}

await test('pickAllowed mascara a resposta pelos campos permitidos', () => {
  const doc = { title: 'a', body: 'b', status: 'draft', address: { street: 's', city: 'c' } };
  const only = (...fields: string[]): FieldSet => ({ kind: 'only', fields });
  assert.deepEqual(pickAllowed(doc, only('title', 'body')), { title: 'a', body: 'b' });
  assert.deepEqual(pickAllowed(doc, only('address.street')), { address: { street: 's' } });
  assert.deepEqual(pickAllowed(doc, only('address')), { address: { street: 's', city: 'c' } });
  assert.deepEqual(pickAllowed(doc, { kind: 'all' }), doc);
  assert.deepEqual(pickAllowed(doc, { kind: 'none' }), {});
  assert.deepEqual(pickAllowed(doc, { kind: 'all_except', fields: ['status', 'address.city'] }), {
    title: 'a',
    body: 'b',
    address: { street: 's' },
  });
  assert.equal(doc.address.city, 'c', 'the input does not change');
  assert.deepEqual(pickAllowed(doc, only('missing', '__proto__.x', 'constructor')), {});
  assert.equal(({} as Record<string, unknown>).x, undefined);
});

if (failures) console.log(`# fields: ${failures} failure(s)`);
