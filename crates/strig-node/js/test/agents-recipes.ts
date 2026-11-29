// The recipes of docs/agents: each policy is read from its file and each question is asked as the guide shows it.
// The code between the `docs:start` and `docs:end` markers must appear verbatim in docs/agents/README.md.
// `run.js` imports this file.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { load, scopeFromString } from '../dist/node.js';
import type { Subject } from '../dist/index.js';

const DOCS = new URL('../../../../docs/agents/', import.meta.url);
const guide = readFileSync(new URL('README.md', DOCS), 'utf8');
const thisFile = readFileSync(new URL(import.meta.url.replace('/dist-test/', '/test/').replace(/\.js$/, '.ts')), 'utf8');
const NAMES = ['multi-tenant', 'document-sharing', 'org-admin', 'temporary-access', 'deny-overrides'];

/** The lines between the markers of `name`, without the indentation of the block (four spaces). */
function snippet(name: string): string {
  const lines = thisFile.split('\n');
  const start = lines.findIndex((line) => line.trim() === `// docs:start ${name}`);
  const end = lines.findIndex((line) => line.trim() === `// docs:end ${name}`);
  assert.ok(start >= 0 && end > start, `no markers for ${name}`);
  return lines
    .slice(start + 1, end)
    .map((line) => (line.startsWith('    ') ? line.slice(4) : line))
    .join('\n');
}

for (const backend of ['native', 'wasm'] as const) {
  const strig = await load({ backend });
  const policyOf = (name: string) => strig.compile(readFileSync(new URL(`policies/${name}.strig`, DOCS), 'utf8'), { file: `${name}.strig` });
  // The engine part of a policy: its grants, tuples and subjects are data for the context.
  const engineOf = (policy: ReturnType<typeof policyOf>) => {
    const { catalog, roles, relations, strategy, overrides, maxRelationDepth } = policy;
    const spec = { catalog, roles, relations, strategy, overrides, maxRelationDepth };
    return new strig.Engine(JSON.parse(JSON.stringify(spec)));
  };
  const subjectOf = (policy: ReturnType<typeof policyOf>, id: string) => {
    const found = (policy.subjects as Subject[] | undefined)?.find((subject) => subject.id === id);
    assert.ok(found, `the policy declares no ${id}`);
    return found;
  };
  const { Context } = strig;

  {
    const policy = policyOf('multi-tenant');
    const engine = engineOf(policy);
    // docs:start multi-tenant
    const ctx = new Context({ grants: policy.grants as never });
    const ask = (who: string, permission: string, project: string) =>
      engine.check(ctx, { subject: subjectOf(policy, who), permission, resource: scopeFromString(project) });

    assert.equal(ask('ana', 'project.edit', 'project:p1/org:acme'), true); // maintainer of acme
    assert.equal(ask('ana', 'project.view', 'project:p2/org:globex'), false); // her role means nothing in another tenant
    assert.equal(ask('bruno', 'project.view', 'project:p1/org:acme'), false); // member of globex, not of acme
    assert.equal(ask('bruno', 'project.view', 'project:p2/org:globex'), true);
    assert.equal(ask('bruno', 'project.edit', 'project:p2/org:globex'), false); // members only view
    // docs:end multi-tenant
  }

  {
    const policy = policyOf('document-sharing');
    const engine = engineOf(policy);
    // docs:start document-sharing
    const ctx = new Context({ grants: policy.grants as never, tuples: policy.tuples });
    const ask = (who: string, permission: string) =>
      engine.check(ctx, { subject: { kind: 'user', id: who }, permission, resource: scopeFromString('doc:d1') });

    assert.equal(ask('bob', 'doc.edit'), true); // an editor
    assert.equal(ask('bob', 'doc.view'), true); // editors are viewers
    assert.equal(ask('ana', 'doc.view'), true); // through the group eng
    assert.equal(ask('ana', 'doc.edit'), false); // viewers do not edit
    assert.equal(ask('carol', 'doc.view'), false); // unrelated, so deny
    // docs:end document-sharing
  }

  {
    const policy = policyOf('org-admin');
    const engine = engineOf(policy);
    // docs:start org-admin
    const ctx = new Context({ grants: policy.grants as never });
    const ask = (who: string, permission: string, resource: string) =>
      engine.check(ctx, { subject: subjectOf(policy, who), permission, resource: scopeFromString(resource) });

    assert.equal(ask('ana', 'org.settings', 'org:acme'), true);
    assert.equal(ask('ana', 'project.edit', 'project:p1/org:acme'), true);
    assert.equal(ask('ana', 'org.settings', 'org:globex'), false); // admin of acme only
    assert.equal(ask('bruno', 'project.edit', 'project:p1/org:acme'), false);
    // docs:end org-admin
  }

  {
    const policy = policyOf('temporary-access');
    const engine = engineOf(policy);
    // docs:start temporary-access
    const request = { subject: { kind: 'user', id: 'carol' }, permission: 'doc.view', resource: scopeFromString('doc:d1') };
    const base = { grants: policy.grants as never, tuples: policy.tuples };
    const june1 = Date.UTC(2026, 5, 1); // the tuple lasts until 2026-06-30
    const july15 = Date.UTC(2026, 6, 15);

    assert.equal(engine.check(new Context({ ...base, now: june1 }), request), true);
    assert.equal(engine.check(new Context({ ...base, now: july15 }), request), false); // expired
    assert.equal(engine.check(new Context(base), request), false); // no instant: fails closed
    // docs:end temporary-access
  }

  {
    const policy = policyOf('deny-overrides');
    const engine = engineOf(policy);
    // docs:start deny-overrides
    const ctx = new Context({ grants: policy.grants as never });
    const decide = (who: string) =>
      engine.decide(ctx, { subject: subjectOf(policy, who), permission: 'doc.edit', resource: scopeFromString('doc:d1') });

    assert.equal(decide('ana').effect, 'allow');
    const bruno = decide('bruno'); // an editor, and suspended
    assert.equal(bruno.effect, 'deny');
    assert.deepEqual(bruno.reason.kind === 'grant' && bruno.reason.grantId, 'suspended-cannot-edit');
    // docs:end deny-overrides
  }

  console.log(`ok - agent recipes (${backend})`);
}

for (const name of NAMES) {
  assert.ok(guide.includes(snippet(name)), `docs/agents/README.md does not show the TypeScript code of ${name}`);
  const policy = readFileSync(new URL(`policies/${name}.strig`, DOCS), 'utf8').trimEnd();
  assert.ok(guide.includes(policy), `docs/agents/README.md does not show the policy of ${name}`);
}
console.log('ok - docs/agents/README.md shows the code that runs');
