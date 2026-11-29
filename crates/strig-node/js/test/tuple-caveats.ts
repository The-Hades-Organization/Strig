// Condition and expiry on ReBAC tuples, in both targets (N-API and wasm). `run.js` imports this file.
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
  await test(`${backend}: expiry ends the tuple and without an instant it does not hold`, async () => {
    const { Engine, Context } = await load({ backend });
    const engine = new Engine(spec);
    const tuples = [tupleOf({ expiresAt: NOW + 1000 })];
    assert.equal(engine.check(new Context({ grants: [viewer], tuples, now: NOW }), ask(ana)), true);
    assert.equal(engine.check(new Context({ grants: [viewer], tuples }), ask(ana)), false);
    assert.equal(engine.check(new Context({ grants: [viewer], tuples, now: NOW + 1000 }), ask(ana)), false);
  });

  await test(`${backend}: the condition reads the stored parameters and the request; without data, it does not hold`, async () => {
    const { Engine, Context } = await load({ backend });
    const engine = new Engine(spec);
    const condition = { op: 'ge', left: { attr: 'subject.clearance' }, right: { attr: 'tuple.min' } };
    const ctx = new Context({ grants: [viewer], tuples: [tupleOf({ condition, params: { min: 3 } })] });
    assert.equal(engine.check(ctx, ask({ ...ana, attrs: { clearance: 3 } })), true);
    assert.equal(engine.check(ctx, ask({ ...ana, attrs: { clearance: 2 } })), false);
    assert.equal(engine.check(ctx, ask(ana)), false);
  });

  await test(`${backend}: writing the tuple again changes the expiry`, async () => {
    const { Engine, Context } = await load({ backend });
    const engine = new Engine(spec);
    const ctx = new Context({ grants: [viewer], tuples: [tupleOf({ expiresAt: NOW + 1000 })], now: NOW + 2000 });
    assert.equal(engine.check(ctx, ask(ana)), false);
    assert.equal(ctx.addTuple(tupleOf({ expiresAt: NOW + 5000 })), false);
    assert.equal(engine.check(ctx, ask(ana)), true);
  });
}

if (failures > 0) process.exitCode = 1;
