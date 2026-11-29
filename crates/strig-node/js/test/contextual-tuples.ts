// Contextual tuples: relation tuples that hold for one request, on both backends (N-API and wasm).
import assert from 'node:assert/strict';
import { load, scopeFromString } from '../dist/node.js';
import type { Grant, Subject } from '../dist/index.js';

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

const spec = {
  catalog: { targetKinds: ['project'], permissions: [{ key: 'project.view', targets: ['project'] }] },
  relations: [],
};
const NOW = 1_704_110_400_000;
const viewer: Grant = {
  id: 'g',
  subject: { kind: 'relation', relation: 'viewer' },
  permission: 'project.view',
  target: { kind: 'project', id: 'p1' },
  effect: 'allow',
} as Grant;
const tupleOf = (extra: Record<string, unknown>) => ({
  object: { kind: 'project', id: 'p1' },
  relation: 'viewer',
  subject: { object: { kind: 'user', id: 'ana' } },
  ...extra,
});
const ask = (subject: Subject) => ({ subject, permission: 'project.view', resource: scopeFromString('project:p1') });
const ana: Subject = { kind: 'user', id: 'ana' };

for (const backend of ['native', 'wasm'] as const) {
  await test(`${backend}: a contextual tuple holds for the request that carries it, and for no other`, async () => {
    const { Engine, Context } = await load({ backend });
    const engine = new Engine(spec);
    const ctx = new Context({ grants: [viewer] });
    assert.equal(engine.check(ctx, ask(ana)), false);
    assert.equal(engine.check(ctx, { ...ask(ana), contextualTuples: [tupleOf({})] }), true);
    assert.equal(engine.check(ctx, ask(ana)), false);
    const explained = engine.explain(ctx, { ...ask(ana), contextualTuples: [tupleOf({})] });
    assert.equal(explained.decision.effect, 'allow');
  });

  await test(`${backend}: expiry and condition of a contextual tuple apply, and doubt denies`, async () => {
    const { Engine, Context } = await load({ backend });
    const engine = new Engine(spec);
    const tuples = [tupleOf({ expiresAt: NOW + 1000 })];
    const at = (now?: number) => new Context({ grants: [viewer], now });
    assert.equal(engine.check(at(NOW), { ...ask(ana), contextualTuples: tuples }), true);
    assert.equal(engine.check(at(), { ...ask(ana), contextualTuples: tuples }), false);
    assert.equal(engine.check(at(NOW + 1000), { ...ask(ana), contextualTuples: tuples }), false);
    const condition = { op: 'eq', left: { attr: 'env.region' }, right: 'br' };
    assert.equal(engine.check(at(NOW), { ...ask(ana), contextualTuples: [tupleOf({ condition })] }), false);
  });

  await test(`${backend}: a contextual tuple replaces a stored one with the same identity`, async () => {
    const { Engine, Context } = await load({ backend });
    const engine = new Engine(spec);
    const ctx = new Context({ grants: [viewer], tuples: [tupleOf({})], now: NOW });
    assert.equal(engine.check(ctx, ask(ana)), true);
    assert.equal(engine.check(ctx, { ...ask(ana), contextualTuples: [tupleOf({ expiresAt: NOW - 1 })] }), false);
    assert.equal(engine.check(ctx, ask(ana)), true);
  });

  await test(`${backend}: list, whoCan, whoCanOn and accessOf take contextual tuples in their options`, async () => {
    const { Engine, Context } = await load({ backend });
    const engine = new Engine(spec);
    const ctx = new Context({ grants: [viewer] });
    const options = { contextualTuples: [tupleOf({})] };
    assert.deepEqual(engine.whoCan(ctx, 'project.view'), []);
    assert.deepEqual(engine.whoCan(ctx, 'project.view', undefined, options), [{ type: 'user', id: 'ana' }]);
    assert.deepEqual(engine.whoCan(ctx, 'project.view'), []);
    const p1 = scopeFromString('project:p1');
    assert.equal(engine.whoCanOn(ctx, 'project.view', p1).entries.length, 0);
    assert.equal(engine.whoCanOn(ctx, 'project.view', p1, undefined, options).entries.length, 1);
    assert.ok(engine.accessOf(ctx, p1, undefined, options).some((p) => p.permissions.includes('project.view')));
    const none = engine.list(ctx, ana, 'project.view', 'project', { resources: [p1] });
    const some = engine.list(ctx, ana, 'project.view', 'project', { resources: [p1], ...options });
    assert.deepEqual(none.ids, []);
    assert.equal(some.ids?.length, 1);
    assert.throws(() => engine.whoCan(ctx, 'project.view', undefined, { contextualTuple: [] } as never));
  });
}

if (failures > 0) process.exitCode = 1;
