// Resolver of the engine (`hooks.resolver`): path of a resource and roles of a subject when the request leaves them
// out. Runs on both backends (N-API and wasm); `run.js` imports this file.
import assert from 'node:assert/strict';
import { load } from '../dist/node.js';
import type { BindingError, DecisionRequest, Grant, ResolverHooks, ResolverWarning } from '../dist/index.js';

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
const code = (expected: string) => (error: BindingError) => {
  assert.equal(error.code, expected, `expected ${expected}, got ${error.code}: ${error.message}`);
  return true;
};

const SPEC = {
  catalog: {
    targetKinds: ['project', 'document'],
    broadTargets: ['org'],
    permissions: [
      { key: 'project.view', targets: ['project'] },
      { key: 'document.view', targets: ['project', 'document'] },
    ],
  },
  roles: [{ role: 'admin', inherits: ['member'] }],
};
const grant: Grant = { id: 'g', subject: { kind: 'role', id: 'member' }, permission: 'document.view', target: { kind: 'project' }, effect: 'allow' };
const ana = { kind: 'user', id: 'ana' };
const bare = (id = 'd1') => ({ path: [{ kind: 'document', id }] });
const full = { path: [{ kind: 'document', id: 'd1' }, { kind: 'project', id: 'p1' }, { kind: 'org', id: 'o1' }] };
const ask = (subject: object, resource: object, permission = 'document.view') => ({ subject, resource, permission }) as DecisionRequest;
const PATHS: Record<string, Array<{ kind: string; id: string }>> = {
  d1: [{ kind: 'document', id: 'd1' }, { kind: 'project', id: 'p1' }, { kind: 'org', id: 'o1' }],
};
const ROLES: Record<string, string[]> = { ana: ['member'], bob: [] };

function hooks(extra: ResolverHooks = {}): { resolver: ResolverHooks; warnings: ResolverWarning[]; calls: string[] } {
  const warnings: ResolverWarning[] = [];
  const calls: string[] = [];
  return {
    warnings,
    calls,
    resolver: {
      resourcePath: (r) => {
        calls.push(`path:${r.id}`);
        return PATHS[r.id ?? ''] ?? [r];
      },
      subjectRoles: (s) => {
        calls.push(`roles:${s.id}`);
        return ROLES[s.id ?? ''] ?? [];
      },
      onWarning: (w) => warnings.push(w),
      ...extra,
    },
  };
}

for (const backend of ['native', 'wasm'] as const) {
  const tag = (name: string) => `${backend}: resolver: ${name}`;
  const { Engine, Context } = await load({ backend });
  const ctx = () => new Context({ grants: [grant] });

  await test(tag('fills the path and the roles a request leaves out'), () => {
    const h = hooks();
    const engine = new Engine(SPEC, { resolver: h.resolver });
    assert.equal(engine.check(ctx(), ask(ana, bare())), true);
    assert.equal(engine.check(ctx(), ask({ kind: 'user', id: 'bob' }, bare())), false);
    assert.equal(engine.decide(ctx(), ask(ana, bare())).effect, 'allow');
    assert.equal(engine.explain(ctx(), ask(ana, bare())).roles.includes('member'), true);
  });

  await test(tag('a request that carries the data is judged as it is'), () => {
    const h = hooks();
    const engine = new Engine(SPEC, { resolver: h.resolver });
    const own = { ...ana, roles: [] };
    assert.equal(engine.check(ctx(), ask(own, full)), false, 'roles: [] is data, not a gap');
    assert.equal(engine.check(ctx(), ask({ ...ana, roles: [{ role: 'member' }] }, full)), true);
    assert.deepEqual(h.calls, [], 'nothing was asked');
  });

  await test(tag('an engine without a resolver is unchanged'), () => {
    const engine = new Engine(SPEC);
    assert.equal(engine.check(ctx(), ask(ana, bare())), false);
    assert.equal(engine.check(ctx(), ask({ ...ana, roles: [{ role: 'member' }] }, full)), true);
  });

  await test(tag('checkMany asks once per subject and resource, and a failure denies only its request'), () => {
    const h = hooks({
      resourcePath: (r) => {
        h.calls.push(`path:${r.id}`);
        if (r.id === 'bad') throw new Error('down');
        return PATHS[r.id ?? ''] ?? [r];
      },
    });
    const engine = new Engine(SPEC, { resolver: h.resolver });
    const out = engine.checkMany(ctx(), [ask(ana, bare()), ask(ana, bare()), ask(ana, bare('bad')), ask(ana, full)]);
    assert.deepEqual(out, [true, true, false, true]);
    assert.equal(h.calls.filter((c) => c === 'path:d1').length, 1);
    assert.equal(h.calls.filter((c) => c === 'roles:ana').length, 1);
  });

  await test(tag('a resolver that throws, lies or returns a promise denies'), async () => {
    const throwing = new Engine(SPEC, { resolver: { subjectRoles: () => { throw new Error('boom'); }, onWarning: () => {} } });
    assert.equal(throwing.check(ctx(), ask(ana, full)), false);
    const d = throwing.decide(ctx(), ask(ana, full));
    assert.equal(d.effect, 'deny');
    assert.deepEqual(d.warnings, ['resolver_failed']);
    assert.throws(() => throwing.explain(ctx(), ask(ana, full)), code('RESOLVER_FAILED'));
    assert.throws(() => throwing.list(ctx(), ana, 'document.view', 'document'), code('RESOLVER_FAILED'));

    const otherPath = new Engine(SPEC, { resolver: { resourcePath: () => [{ kind: 'document', id: 'd2' }, { kind: 'project', id: 'p1' }] } });
    assert.equal(otherPath.check(ctx(), ask({ ...ana, roles: [{ role: 'member' }] }, bare())), false, 'a path of another resource');
    const garbage = new Engine(SPEC, { resolver: { subjectRoles: () => 'member' as never } });
    assert.equal(garbage.check(ctx(), ask(ana, full)), false);

    const asyncOnSync = new Engine(SPEC, { resolver: { subjectRoles: async () => ['member'] } });
    assert.equal(asyncOnSync.check(ctx(), ask(ana, full)), false, 'a sync call does not wait for a promise');
    assert.equal(await asyncOnSync.checkAsync(ctx(), ask(ana, full)), true);
  });

  await test(tag('async resolvers: check, decide, checkMany and list, and a timeout denies'), async () => {
    const h = hooks({
      resourcePath: async (r) => PATHS[r.id ?? ''] ?? [r],
      subjectRoles: async (s) => ROLES[s.id ?? ''] ?? [],
    });
    const engine = new Engine(SPEC, { resolver: h.resolver });
    assert.equal(await engine.checkAsync(ctx(), ask(ana, bare())), true);
    assert.equal((await engine.decideAsync(ctx(), ask(ana, bare()))).effect, 'allow');
    assert.deepEqual(await engine.checkManyAsync(ctx(), [ask(ana, bare()), ask({ kind: 'user', id: 'bob' }, bare())]), [true, false]);
    const listed = await engine.listAsync(ctx(), ana, 'document.view', 'document', { layout: ['document', 'project', 'org'], resources: [bare()] });
    assert.deepEqual(listed.ids, ['d1']);

    const slow = new Engine(SPEC, { resolver: { subjectRoles: () => new Promise(() => {}), timeoutMs: 20 } });
    assert.equal(await slow.checkAsync(ctx(), ask(ana, full)), false);
    assert.equal((await slow.decideAsync(ctx(), ask(ana, full))).effect, 'deny');
    await assert.rejects(slow.listAsync(ctx(), ana, 'document.view', 'document'), code('RESOLVER_FAILED'));
  });

  await test(tag('list resolves the subject roles'), () => {
    const h = hooks();
    const engine = new Engine(SPEC, { resolver: h.resolver });
    const viaResolver = engine.list(ctx(), ana, 'document.view', 'document', { layout: ['document', 'project', 'org'], resources: [bare()] });
    const viaRequest = engine.list(ctx(), { ...ana, roles: [{ role: 'member' }] }, 'document.view', 'document', { layout: ['document', 'project', 'org'], resources: [full] });
    assert.deepEqual(viaResolver.ids, viaRequest.ids);
  });

  await test(tag('unknown kind, role and permission: warn once, error or ignore'), () => {
    const h = hooks();
    const engine = new Engine(SPEC, { resolver: h.resolver });
    const odd = { ...ana, roles: [{ role: 'ghost' }] };
    const resource = { path: [{ kind: 'folder', id: 'f1' }, { kind: 'org', id: 'o1' }] };
    engine.check(ctx(), ask(odd, resource, 'doc.nope'));
    engine.check(ctx(), ask(odd, resource, 'doc.nope'));
    assert.deepEqual(
      h.warnings.map((w) => `${w.kind}:${w.name}`).sort(),
      ['kind:folder', 'permission:doc.nope', 'role:ghost'],
    );

    const strict = new Engine(SPEC, { resolver: { ...hooks().resolver, unknown: 'error' } });
    assert.throws(() => strict.check(ctx(), ask(ana, full, 'doc.nope')), code('UNKNOWN_CATALOG_ENTRY'));
    assert.equal(strict.check(ctx(), ask(ana, full)), true, 'known names pass in strict mode');

    const quiet = hooks({ unknown: 'ignore' });
    new Engine(SPEC, { resolver: quiet.resolver }).check(ctx(), ask(odd, resource, 'doc.nope'));
    assert.deepEqual(quiet.warnings, []);
  });

  await test(tag('a bad hooks.resolver is refused'), () => {
    assert.throws(() => new Engine(SPEC, { resolver: { resourcePath: 'x' as never } }), code('INVALID_INPUT'));
    assert.throws(() => new Engine(SPEC, { resolver: 1 as never }), code('INVALID_INPUT'));
  });

  await test(tag('a batch gives the same answers as one call per request when the roles depend on attrs'), async () => {
    const byTenant = (s: { attrs?: Record<string, unknown> }) => (s.attrs?.tenant === 't1' ? ['member'] : []);
    const engine = new Engine(SPEC, { resolver: { subjectRoles: byTenant } });
    const one = ask({ ...ana, attrs: { tenant: 't1' } }, full);
    const two = ask({ ...ana, attrs: { tenant: 't2' } }, full);
    const none = ask(ana, full);
    for (const batch of [[one, two, none], [none, two, one], [two, one]]) {
      const alone = batch.map((r) => engine.check(ctx(), r));
      assert.deepEqual(engine.checkMany(ctx(), batch), alone);
      assert.deepEqual(await engine.checkManyAsync(ctx(), batch), alone);
      assert.deepEqual(engine.explainMany(ctx(), batch).map((e) => e.decision.effect === 'allow'), alone);
    }
  });

  await test(tag('a batch shares a lookup only between subjects with equal data'), () => {
    const seen: unknown[] = [];
    const engine = new Engine(SPEC, { resolver: { subjectRoles: (s) => { seen.push(s.attrs); return ['member']; } } });
    const lookups = (...attrs: unknown[]) => {
      seen.length = 0;
      try {
        engine.checkMany(ctx(), attrs.map((a) => ask({ ...ana, attrs: a as object }, full)));
      } catch {
        // The engine refuses attrs that are not plain data; what was asked of the resolver is what matters here.
      }
      return seen.length;
    };
    assert.equal(lookups({ a: 1, b: { c: [1, 2] } }, { b: { c: [1, 2] }, a: 1 }), 1, 'the order of the keys does not matter');
    assert.equal(lookups({ a: 1 }, { a: '1' }, { a: true }, { a: 'true' }, { a: null }, { a: 'null' }, {}), 7, 'types are told apart');
    assert.equal(lookups({ a: ['x', 'y'] }, { a: ['x,y'] }, { a: '["x","y"]' }, { a: { 0: 'x', 1: 'y' } }), 4, 'shapes are told apart');
    assert.equal(lookups({ a: undefined }, {}, { a: Number.NaN }, { a: null }, { a: 1n }, { a: 1 }), 6);
    assert.equal(lookups({ a: 'x","b":"y' }, { a: 'x', b: 'y' }), 2, 'text cannot imitate a key');
    assert.equal(lookups({ a: new Date(1) }, { a: new Date(2) }), 2, 'data that cannot be compared is not shared');
    assert.equal(lookups({ a: new Map([[1, 1]]) }, { a: new Map([[1, 2]]) }), 2);
    const cycle = (n: number) => { const o: Record<string, unknown> = { n }; o.self = o; return o; };
    assert.equal(lookups(cycle(1), cycle(2)), 2);
  });

  await test(tag('a batch gives resourcePath each distinct step it asks about'), () => {
    const engine = new Engine(SPEC, {
      resolver: {
        subjectRoles: () => ['member'],
        resourcePath: (r) => [{ kind: r.kind, id: r.id }, { kind: 'project', id: 'p1' }].slice(0, (r as { region?: string }).region === 'eu' ? 2 : 1),
      },
    });
    const at = (region: string) => ask(ana, { path: [{ kind: 'document', id: 'd1', region }] });
    const batch = [at('us'), at('eu'), at('us')];
    assert.deepEqual(engine.checkMany(ctx(), batch), [false, true, false]);
  });
}

if (failures > 0) console.log(`${failures} resolver test(s) failed`);
