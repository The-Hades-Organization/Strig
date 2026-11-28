// The minimal example of AGENTS.md, run on both backends so the guide cannot drift from the API.
// `run.js` imports this file.
import assert from 'node:assert/strict';
import { load, scopeFromString } from '../dist/node.js';
import type { Grant, Subject } from '../dist/index.js';

const spec = {
  catalog: {
    targetKinds: ['project'],
    broadTargets: ['org'],
    permissions: [
      { key: 'project.view', targets: ['project'] },
      { key: 'project.edit', targets: ['project'] },
    ],
  },
};

for (const backend of ['native', 'wasm'] as const) {
  const { Engine, Context } = await load({ backend });
  const engine = new Engine(spec);

  // Members may view any project.
  const grants: Grant[] = [
    { id: 'g1', subject: { kind: 'role', id: 'member' }, permission: 'project.view', target: { kind: 'project' }, effect: 'allow' },
  ];
  const ctx = new Context({ grants });

  const ana: Subject = { kind: 'user', id: 'ana', roles: [{ role: 'member' }] };
  const project = scopeFromString('project:p1/org:acme');
  const ask = (permission: string) => ({ subject: ana, permission, resource: project });

  // check: may she? A failed call throws; it never answers true.
  assert.equal(engine.check(ctx, ask('project.view')), true);
  assert.equal(engine.check(ctx, ask('project.edit')), false); // nothing grants it: deny is the default

  // explain: why did it come out that way?
  assert.equal(engine.explain(ctx, ask('project.view')).decision.effect, 'allow');

  // whyNot: what would turn the denial into an allow? null when it is already allowed.
  assert.ok(engine.whyNot(ctx, ask('project.edit'))!.remedies.length > 0);
  assert.equal(engine.whyNot(ctx, ask('project.view')), null);

  // whoCan: everyone an allow grant of the permission names.
  assert.deepEqual(engine.whoCan(ctx, 'project.view'), [{ type: 'role', id: 'member' }]);
  console.log(`ok - AGENTS.md example (${backend})`);
}
