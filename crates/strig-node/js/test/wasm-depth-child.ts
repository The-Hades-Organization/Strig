import assert from 'node:assert/strict';
import { load } from '../dist/node.js';

const SPEC = { catalog: { targetKinds: ['document'], permissions: [{ key: 'document.view', targets: ['document'] }] } };
const grant = { id: 'g1', subject: { kind: 'user', id: 'u' }, permission: 'document.view', target: { kind: 'document' }, effect: 'allow' };
const nested = (depth: number): unknown => {
  let value: unknown = 'leaf';
  for (let i = 0; i < depth; i += 1) value = [value];
  return value;
};

const strig = await load();
const engine = new strig.Engine(SPEC as never);
const ctx = new strig.Context();
ctx.setGrants([grant] as never);
const request = (attrs: unknown) => ({ subject: { kind: 'user', id: 'u' }, permission: 'document.view', resource: { path: [{ kind: 'document', id: 'd', attrs: { tags: attrs } }] } });

for (let round = 0; round < 30; round += 1) {
  assert.throws(() => engine.check(ctx, request(nested(5000)) as never), (e: { code?: string }) => e.code === 'INVALID_ARGUMENT', 'deep nesting is refused');
  assert.throws(() => ctx.setGrants(nested(5000) as never), (e: { code?: string }) => e.code === 'INVALID_ARGUMENT');
}
// the instance is intact: the same context still answers and still mutates
assert.equal(engine.check(ctx, request(nested(10)) as never), true);
ctx.setGrants([] as never);
assert.equal(engine.check(ctx, request(nested(10)) as never), false, 'a revocation after refused inputs takes effect');
assert.equal(ctx.removeGrant('g1'), false);
const fresh = new strig.Context();
fresh.setGrants([grant] as never);
assert.equal(engine.check(fresh, request(null) as never), true);
