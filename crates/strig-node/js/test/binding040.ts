// Tests of the binding's 0.4.0 API: validity, queries, governance with `now`, templates and exclusive
// lease. Runs in both targets (N-API and wasm); `run.js` imports this file.
import assert from 'node:assert/strict';
import { load, scopeFromString } from '../dist/node.js';
import type {
  Acquisition,
  AccessVia,
  ApplyInput,
  ApplyTemplateInput,
  BindingError,
  Condition,
  DecisionRequest,
  Grant,
  InvariantSpec,
  Resource,
  RoleTemplate,
  Subject,
  SubjectMatcher,
} from '../dist/index.js';

const NOW = 1_700_000_000_000;
const HOUR = 3_600_000;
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
const invalid = <T>(value: unknown): T => value as unknown as T;
const code = (expected: string) => (error: BindingError) => {
  assert.equal(error.code, expected, `expected code ${expected}, got ${error.code}: ${error.message}`);
  return true;
};

const SPEC = {
  catalog: {
    targetKinds: ['project', 'document'],
    broadTargets: ['org'],
    permissions: [
      { key: 'project.view', targets: ['project'] },
      { key: 'project.edit', targets: ['project'] },
      { key: 'project.export', targets: ['project'], dependsOn: ['project.view'] },
      { key: 'project.admin', targets: ['project'], nonDelegable: true },
      { key: 'project.root', targets: ['project'], managementOnly: true },
      { key: 'project.system', targets: ['project'], overrideOnly: true },
      { key: 'document.view', targets: ['project', 'document'], impliedBy: ['project.view'] },
      { key: 'exclusive.hold', targets: ['document'] },
      { key: 'exclusive.preempt', targets: ['document'] },
    ],
  },
  roles: [{ role: 'admin', inherits: ['member'] }],
};
const allow = (id: string, subject: SubjectMatcher, permission: string, target: Grant['target'] = { kind: 'project' }, extra: Partial<Grant> = {}): Grant => ({
  id,
  subject,
  permission,
  target,
  effect: 'allow',
  ...extra,
});
const role = (id: string): SubjectMatcher => ({ kind: 'role', id });
type Outcome<K extends Acquisition['outcome']> = Extract<Acquisition, { outcome: K }>;
const p1: Resource = scopeFromString('project:p1/org:o1');
const p2 = scopeFromString('project:p2/org:o1');
const doc = scopeFromString('document:d1/project:p1/org:o1');
const user = (id: string, roles: string[] = []): Subject => ({ kind: 'user', id, roles: roles.map((r) => ({ role: r })) });
const ask = (subject: Subject, permission: string, resource: Resource): DecisionRequest => ({ subject, permission, resource });

for (const backend of ['native', 'wasm'] as const) {
  const { Engine, Context, Exclusive } = await load({ backend });
  const tag = (name: string) => `${backend}: ${name}`;

  await test(tag('validity: future grant, expired grant and expired deny'), () => {
    const engine = new Engine(SPEC);
    const ana = user('ana');
    const view = ask(ana, 'project.view', p1);
    const future = new Context({ grants: [allow('f', { kind: 'user', id: 'ana' }, 'project.view', undefined, { validFrom: NOW + HOUR })] });
    future.setNow(NOW);
    assert.equal(engine.check(future, view), false, 'a future grant is not valid yet');
    future.setNow(NOW + HOUR);
    assert.equal(engine.check(future, view), true, 'validFrom is inclusive');

    const expired = new Context({ grants: [allow('e', { kind: 'user', id: 'ana' }, 'project.view', undefined, { validUntil: NOW })] });
    expired.setNow(NOW - 1);
    assert.equal(engine.check(expired, view), true);
    expired.setNow(NOW);
    assert.equal(engine.check(expired, view), false, 'validUntil is exclusive');
    assert.equal(engine.explain(expired, view).grants[0]?.verdict.kind, 'outside_window');

    const deny: Grant = { ...allow('d', { kind: 'user', id: 'ana' }, 'project.view', undefined, { validUntil: NOW }), effect: 'deny' };
    const open = allow('a', { kind: 'any' }, 'project.view');
    const denied = new Context({ grants: [open, deny] });
    denied.setNow(NOW - 1);
    assert.equal(engine.check(denied, view), false, 'a deny inside the window holds');
    denied.setNow(NOW);
    assert.equal(engine.check(denied, view), true, 'an expired deny stops denying');
  });

  await test(tag('validity: a role window in camelCase (the .d.ts names) and in snake_case is honored'), () => {
    const engine = new Engine(SPEC);
    const view = (roles: unknown[]) => ask({ kind: 'user', id: 'ana', roles } as Subject, 'project.view', p1);
    const ctx = new Context({ grants: [allow('r', role('member'), 'project.view')] });
    const windows: Array<[string, Record<string, number>, Record<string, number>]> = [
      ['camelCase', { validFrom: NOW - HOUR, validUntil: NOW }, { validFrom: NOW + HOUR }],
      ['snake_case', { valid_from: NOW - HOUR, valid_until: NOW }, { valid_from: NOW + HOUR }],
    ];
    for (const [name, spent, future] of windows) {
      ctx.setNow(NOW - 1);
      assert.equal(engine.check(ctx, view([{ role: 'member', ...spent }])), true, `${name}: inside the window it allows`);
      ctx.setNow(NOW);
      assert.equal(engine.check(ctx, view([{ role: 'member', ...spent }])), false, `${name}: validUntil is exclusive, an expired role denies`);
      assert.equal(engine.check(ctx, view([{ role: 'member', ...future }])), false, `${name}: a role that has not started denies`);
      ctx.setNow(NOW + HOUR);
      assert.equal(engine.check(ctx, view([{ role: 'member', ...future }])), true, `${name}: validFrom is inclusive`);
    }
    // Without now a windowed role never opens access.
    const noNow = new Context({ grants: [allow('r', role('member'), 'project.view')] });
    assert.equal(engine.check(noNow, view([{ role: 'member', validUntil: NOW + HOUR }])), false, 'a role window with no now denies');
  });

  await test(tag('validity: without now it fails closed, and an invalid now is refused'), () => {
    const engine = new Engine(SPEC);
    const view = ask(user('ana'), 'project.view', p1);
    const windowedAllow = new Context({ grants: [allow('e', { kind: 'any' }, 'project.view', undefined, { validUntil: NOW + HOUR })] });
    assert.equal(engine.check(windowedAllow, view), false, 'an allow with a window and no now is ignored');
    const windowedDeny = new Context({ grants: [allow('a', { kind: 'any' }, 'project.view'), { ...allow('d', { kind: 'any' }, 'project.view', undefined, { validUntil: NOW }), effect: 'deny' }] });
    assert.equal(engine.check(windowedDeny, view), false, 'a deny with a window and no now holds');
    windowedAllow.setNow(NOW);
    windowedAllow.setNow(null);
    assert.equal(engine.check(windowedAllow, view), false, 'setNow(null) removes the instant');
    assert.throws(() => windowedAllow.setNow(-1), code('INVALID_ARGUMENT'));
    assert.throws(() => windowedAllow.setNow(1.5), code('INVALID_ARGUMENT'));
    assert.throws(() => new Context({ now: invalid('agora') }), code('INVALID_ARGUMENT'));
    assert.throws(() => engine.validateGrant(allow('w', { kind: 'any' }, 'project.view', undefined, { validFrom: NOW, validUntil: NOW })), code('INVALID_GRANT'));
    assert.equal(new Context({ now: NOW }).size, 0);
  });

  await test(tag('governance with now: the actor window counts at the instant'), () => {
    const engine = new Engine(SPEC);
    const ana = user('ana');
    const mine = allow('a', { kind: 'user', id: 'ana' }, 'project.edit', undefined, { validUntil: NOW });
    const input = (now: number, validUntil?: number): ApplyInput => ({
      actor: ana,
      current: [mine],
      mutation: { add: allow('b', { kind: 'user', id: 'bob' }, 'project.edit', undefined, { validUntil }) },
      invariants: [{ kind: 'no_escalation' }],
      audit: { level: 'standard' },
      now,
    });
    const before = engine.apply(input(NOW - 1, NOW));
    assert.equal(before.ok, true, 'the actor grant still holds');
    assert.equal(before.audit?.at, NOW - 1, 'the audit uses the same instant');
    const longer = engine.apply(input(NOW - 1));
    assert.equal(longer.ok, false, 'what is passed on ends no later than the actor grant');
    const after = engine.apply(input(NOW));
    assert.equal(after.ok, false, 'the actor grant expired: cannot pass it on');
    assert.equal(after.violations?.[0]?.invariant, 'no_escalation');
    assert.throws(() => engine.apply(input(-5)), code('INVALID_ARGUMENT'));
    assert.throws(() => engine.apply({ ...input(NOW), mutation: invalid({ nope: 1 }) }), code('INVALID_INPUT'));
  });

  await test(tag('catalog invariants: depends_on, non_delegable, management_only, override_only'), () => {
    const engine = new Engine(SPEC);
    const ctx = new Context({ grants: [allow('v', role('member'), 'project.view')] });
    const member = user('ana', ['member']);
    assert.equal(engine.decide(ctx, ask(member, 'project.export', p1)).effect, 'deny');
    const withExport = new Context({ grants: [allow('x', role('member'), 'project.export')] });
    assert.equal(engine.decide(withExport, ask(member, 'project.export', p1)).reason.kind, 'missing_prerequisite');

    const root: Subject = { kind: 'user', id: 'root' };
    const run = (grant: Grant, invariants: InvariantSpec[], extra: Partial<ApplyInput> = {}) => engine.apply({ actor: root, current: [], mutation: { add: grant }, invariants, ...extra });
    const prerequisites = run(allow('x', role('member'), 'project.export'), [{ kind: 'prerequisites' }]);
    assert.equal(prerequisites.ok, false);
    assert.equal(prerequisites.violations?.[0]?.invariant, 'prerequisites');

    const nonDelegable = run(allow('n', role('member'), 'project.admin'), [{ kind: 'non_delegable', manager: 'project.edit' }]);
    assert.equal(nonDelegable.ok, false);
    assert.equal(nonDelegable.violations?.[0]?.invariant, 'non_delegable');

    const management = run(allow('m', role('member'), 'project.root'), [{ kind: 'management_only', roles: ['owner'] }]);
    assert.equal(management.ok, false);
    assert.equal(management.violations?.[0]?.invariant, 'management_only');
    assert.equal(run(allow('m', role('owner'), 'project.root'), [{ kind: 'management_only', roles: ['owner'] }]).ok, true);

    assert.throws(() => engine.validateGrant(allow('o', role('member'), 'project.system')), code('INVALID_GRANT'));
    const overrideOnly = new Context({ grants: [allow('o', role('member'), 'project.system')] });
    assert.equal(engine.check(overrideOnly, ask(member, 'project.system', p1)), false, 'override_only ignora grants');
  });

  await test(tag('lockout fix proposal'), () => {
    const engine = new Engine(SPEC);
    const ana = user('ana', ['owner']);
    const zed = user('zed');
    const out = engine.apply({
      actor: { kind: 'user', id: 'root' },
      current: [allow('o', role('owner'), 'project.edit')],
      mutation: { revoke_role: { subject: ana, role: { role: 'owner' } } },
      invariants: [
        {
          kind: 'no_lockout',
          permissions: ['project.edit'],
          members: [ana, zed],
          resource: p1,
          reserve: { adminRole: { role: 'owner' }, subjects: [zed] },
        },
      ],
    });
    assert.equal(out.ok, false);
    assert.equal(out.violations?.[0]?.invariant, 'no_lockout');
    assert.deepEqual(out.violations?.[0]?.suggestion, { kind: 'assign_role', subjectId: 'zed', role: { role: 'owner' } });
  });

  await test(tag('templates: disconnected copy, batch applied and refusal'), () => {
    const engine = new Engine(SPEC);
    const template: RoleTemplate = {
      id: 'viewer',
      version: 3,
      grants: [
        { id: 'export', permission: 'project.export', target: { kind: 'project' } },
        { id: 'view', permission: 'project.view', target: { kind: 'project' } },
      ],
    };
    const copy = engine.materialize({ template, subject: { kind: 'user', id: 'bob' }, scope: { kind: 'org', id: 'o1' }, idPrefix: 'bob' });
    assert.equal(copy.templateVersion, 3);
    assert.equal(copy.mutations.length, 2);
    const added = (copy.mutations[0] as { add: Grant }).add;
    assert.equal(added.id, 'bob:export');
    assert.deepEqual(added.scope, { kind: 'org', id: 'o1' });
    const snapshot = JSON.stringify(copy);
    template.grants.pop();
    assert.equal(JSON.stringify(engine.materialize({ template: { ...template, grants: [...template.grants] }, subject: { kind: 'user', id: 'bob' }, scope: { kind: 'org', id: 'o1' }, idPrefix: 'bob' })).includes('bob:view'), false);
    assert.equal(JSON.stringify(copy), snapshot, 'changing the template does not change the copy already made');
    added.id = 'x';
    assert.equal(template.grants[0]?.id, 'export', 'changing the copy does not change the template');

    const actor: Subject = { kind: 'user', id: 'root' };
    const base: Omit<ApplyTemplateInput, 'template'> = { actor, current: [], subject: { kind: 'user', id: 'bob' }, idPrefix: 'bob', invariants: [{ kind: 'prerequisites' }, { kind: 'catalog_conformance' }], audit: { level: 'standard' } };
    const full = { ...template, grants: [...template.grants, { id: 'view', permission: 'project.view', target: { kind: 'project' } }] };
    const applied = engine.applyTemplate({ ...base, template: full });
    assert.equal(applied.ok, true, 'the dependency goes before the one that depends on it');
    assert.deepEqual(applied.grants?.map((g) => g.id), ['bob:view', 'bob:export']);
    assert.equal(applied.audits.length, 2);

    const refused = engine.applyTemplate({ ...base, template: { id: 'bad', version: 1, grants: [{ id: 'x', permission: 'nope', target: { kind: 'project' } }] } });
    assert.equal(refused.ok, false);
    assert.equal(refused.grants, undefined);
    assert.equal(refused.audits.length, 1, 'only the refusal goes to the trail');
    assert.equal(refused.audits[0]?.outcome, 'rejected');

    assert.throws(() => engine.materialize(invalid({ template: 5 })), code('INVALID_INPUT'));
    assert.throws(() => engine.applyTemplate({ ...base, template: full, now: invalid('x') }), code('INVALID_ARGUMENT'));
  });

  await test(tag('list: shape, expression, ids and error'), () => {
    const engine = new Engine(SPEC);
    const ctx = new Context({
      grants: [
        allow('g1', role('member'), 'project.view'),
        allow('g2', { kind: 'user', id: 'ana' }, 'project.edit', { kind: 'project', id: 'p1' }),
      ],
    });
    const ana = user('ana', ['member']);
    const all = engine.list(ctx, ana, 'project.view', 'project', { layout: ['project', 'org'] });
    assert.equal(all.kind, 'project');
    assert.equal(all.permission, 'project.view');
    assert.equal(all.shape.type, 'compound');
    assert.deepEqual(all.expr, { op: 'on_path', selector: { kind: 'project' } });
    assert.equal(all.exact, true);
    assert.equal(all.ids, null, 'without resources there are no ids');

    const some = engine.list(ctx, ana, 'project.edit', 'project', { layout: ['project', 'org'], resources: [p1, p2] });
    assert.deepEqual(some.shape, { type: 'ids', ids: ['p1'] });
    assert.deepEqual(some.ids, ['p1']);
    assert.equal(some.expr.op, 'anchor_in');

    const nothing = engine.list(ctx, user('zed'), 'project.edit', 'project');
    assert.deepEqual(nothing.shape, { type: 'nothing' });
    assert.deepEqual(nothing.expr, { op: 'false' });

    assert.throws(() => engine.list(ctx, invalid(5), 'project.view', 'project'), code('INVALID_INPUT'));
    assert.throws(() => engine.list(ctx, ana, 'project.view', 'project', { resources: invalid('p1') }), code('INVALID_INPUT'));
  });

  await test(tag('list: the context instant applies to the listing'), () => {
    const engine = new Engine(SPEC);
    const ctx = new Context({ grants: [allow('t', { kind: 'user', id: 'ana' }, 'project.view', undefined, { validUntil: NOW })] });
    const ana = user('ana');
    ctx.setNow(NOW - 1);
    assert.equal(engine.list(ctx, ana, 'project.view', 'project').shape.type, 'compound');
    ctx.setNow(NOW);
    assert.deepEqual(engine.list(ctx, ana, 'project.view', 'project').shape, { type: 'nothing' });
  });

  await test(tag('consultas reversas: whoCan, whoCanOn, accessOf, checkFor'), () => {
    const engine = new Engine(SPEC);
    const ctx = new Context({
      grants: [allow('g1', role('member'), 'project.view'), allow('g2', { kind: 'user', id: 'ana' }, 'project.edit')],
    });
    const who = engine.whoCan(ctx, 'project.view');
    assert.deepEqual(who, [{ type: 'role', id: 'member' }]);
    assert.deepEqual(engine.whoCan(ctx, 'project.nope'), []);

    const on = engine.whoCanOn(ctx, 'project.edit', p1);
    assert.equal(on.permission, 'project.edit');
    assert.deepEqual(on.entries, [{ subject: { type: 'user', id: 'ana' }, via: { type: 'grant', grantId: 'g2' } }]);

    const access = engine.accessOf(ctx, p1);
    const ana = access.find((p) => p.subject.type === 'user' && p.subject.id === 'ana');
    assert.ok(ana);
    assert.ok(ana.permissions.includes('project.edit'));

    const checked = engine.checkFor(ctx, { type: 'user', id: 'ana' }, 'project.edit', p1, [user('ana')]);
    assert.equal(checked.allowed, true);
    assert.equal((checked.via as Extract<AccessVia, { type: 'grant' }>).grantId, 'g2');
    assert.equal(checked.explanation.decision.effect, 'allow');
    const denied = engine.checkFor(ctx, { type: 'user', id: 'ana' }, 'project.view', p1, [user('ana')]);
    assert.equal(denied.allowed, false);
    assert.equal(denied.via.type, 'nothing');

    assert.throws(() => engine.checkFor(ctx, { type: 'user', id: 'ghost' }, 'project.edit', p1, []), code('UNKNOWN_SUBJECT'));
    assert.throws(() => engine.checkFor(ctx, invalid({ type: 'planet' }), 'project.edit', p1, []), code('INVALID_INPUT'));
    assert.throws(() => engine.whoCanOn(ctx, 'project.edit', invalid('p1')), code('INVALID_INPUT'));
    assert.throws(() => engine.accessOf(ctx, invalid(7)), code('INVALID_INPUT'));
  });

  await test(tag('reverse queries: QueryLimits close instead of answering partially'), () => {
    const engine = new Engine(SPEC);
    const grants = ['a', 'b', 'c'].map((id): Grant => allow(`g${id}`, { kind: 'user', id }, 'project.view'));
    const ctx = new Context({ grants, limits: { maxParties: 2 } });
    assert.throws(() => engine.whoCanOn(ctx, 'project.view', p1), code('QUERY_LIMIT_EXCEEDED'));
    assert.throws(() => engine.accessOf(ctx, p1), code('QUERY_LIMIT_EXCEEDED'));
    ctx.setLimits({ maxParties: 10, maxDecisions: 1 });
    assert.throws(() => engine.accessOf(ctx, p1), code('QUERY_LIMIT_EXCEEDED'));
    ctx.setLimits(null);
    assert.equal(engine.whoCanOn(ctx, 'project.view', p1).entries.length, 3);
    assert.throws(() => ctx.setLimits({ maxParties: -1 }), code('INVALID_ARGUMENT'));
    assert.throws(() => ctx.setLimits(invalid('muitos')), code('INVALID_INPUT'));
  });

  await test(tag('reverse queries respect the context now'), () => {
    const engine = new Engine(SPEC);
    const ctx = new Context({ grants: [allow('t', { kind: 'user', id: 'ana' }, 'project.view', undefined, { validFrom: NOW + HOUR })], now: NOW });
    assert.deepEqual(engine.whoCan(ctx, 'project.view'), []);
    assert.deepEqual(engine.whoCanOn(ctx, 'project.view', p1).entries, []);
    ctx.setNow(NOW + HOUR);
    assert.equal(engine.whoCan(ctx, 'project.view').length, 1);
  });

  await test(tag('exclusive lease: priority, preemption, deadline and errors'), () => {
    const engine = new Engine(SPEC);
    const ctx = new Context({
      grants: [
        allow('h', role('op'), 'exclusive.hold', { kind: 'document' }),
        allow('hc', role('chief'), 'exclusive.hold', { kind: 'document' }),
        allow('pc', role('chief'), 'exclusive.preempt', { kind: 'document' }),
      ],
    });
    const lock = new Exclusive({ maxTtlMs: 10 * HOUR });
    lock.validate(engine);
    const low = user('low', ['op']);
    const chief = user('chief', ['chief']);
    const outsider = user('out');
    const d1 = { kind: 'document', id: 'd1' };

    const first = lock.acquire(engine, ctx, low, doc, { priority: 1, ttlMs: HOUR }, NOW);
    assert.equal(first.outcome, 'granted');
    assert.equal((first as Outcome<'granted'>).lease.holder.id, 'low');
    assert.equal((first as Outcome<'granted'>).lease.expiresAt, NOW + HOUR);

    const same = lock.acquire(engine, ctx, user('low2', ['op']), doc, { priority: 1, ttlMs: HOUR }, NOW + 1);
    assert.equal(same.outcome, 'busy', 'equal priority never takes');
    assert.equal((same as Outcome<'busy'>).holder.holder.id, 'low');

    const taken = lock.acquire(engine, ctx, chief, doc, { priority: 9, ttlMs: HOUR }, NOW + 2);
    assert.equal(taken.outcome, 'preempted');
    assert.equal((taken as Outcome<'preempted'>).previous.holder.id, 'low', 'who lost the lease, to be told');
    assert.equal(lock.holder(d1, NOW + 3)?.holder.id, 'chief');

    assert.throws(() => lock.acquire(engine, ctx, low, doc, { priority: 99, ttlMs: HOUR }, NOW + 4), code('EXCLUSIVE_DENIED'));
    assert.throws(() => lock.acquire(engine, ctx, outsider, doc, { priority: 1, ttlMs: HOUR }, NOW + 4), code('EXCLUSIVE_DENIED'));
    assert.throws(() => lock.acquire(engine, ctx, chief, doc, { priority: 9, ttlMs: 0 }, NOW + 4), code('EXCLUSIVE_ZERO_TTL'));
    assert.throws(() => lock.acquire(engine, ctx, chief, doc, { priority: 9, ttlMs: 11 * HOUR }, NOW + 4), code('EXCLUSIVE_TTL_TOO_LONG'));
    assert.throws(() => lock.acquire(engine, ctx, { kind: 'user' }, doc, { priority: 9, ttlMs: HOUR }, NOW + 4), code('EXCLUSIVE_ANONYMOUS_SUBJECT'));
    assert.throws(() => lock.acquire(engine, ctx, chief, doc, invalid({ priority: 'alta', ttlMs: HOUR }), NOW + 4), code('INVALID_INPUT'));

    assert.throws(() => lock.release(d1, { kind: 'user', id: 'low' }, NOW + 5), code('EXCLUSIVE_NOT_HOLDER'));
    const renewed = lock.renew(engine, ctx, chief, doc, 2 * HOUR, NOW + 6);
    assert.equal(renewed.expiresAt, NOW + 6 + 2 * HOUR);
    assert.throws(() => lock.renew(engine, ctx, chief, doc, 0, NOW + 7), code('EXCLUSIVE_ZERO_TTL'));

    assert.deepEqual(lock.expire(NOW + 7), []);
    const expired = lock.expire(NOW + 7 + 2 * HOUR);
    assert.equal(expired.length, 1);
    assert.equal(lock.holder(d1, NOW + 7 + 2 * HOUR), null);
    assert.throws(() => lock.release(d1, { kind: 'user', id: 'chief' }, NOW + 8 + 2 * HOUR), code('EXCLUSIVE_NOT_HELD'));

    const again = lock.acquire(engine, ctx, low, doc, { priority: 1, ttlMs: HOUR }, NOW + 10 * HOUR);
    assert.equal(again.outcome, 'granted');
    assert.equal(lock.release(d1, { kind: 'user', id: 'low' }, NOW + 10 * HOUR + 1).holder.id, 'low');
  });

  await test(tag('exclusive lease: catalog without the permissions and configurable names'), () => {
    const bare = new Engine({ catalog: { targetKinds: ['document'], permissions: [{ key: 'doc.edit', targets: ['document'] }] } });
    assert.throws(() => new Exclusive().validate(bare), code('EXCLUSIVE_UNKNOWN_PERMISSION'));
    new Exclusive({ permissions: { hold: 'doc.edit', preempt: 'doc.edit' } }).validate(bare);
    assert.throws(() => new Exclusive(invalid({ ttl: 5 })), code('INVALID_INPUT'));
  });

  await test(tag('invalid now: refused with INVALID_ARGUMENT in every entry point'), () => {
    const engine = new Engine(SPEC);
    const base: ApplyInput = { actor: user('root'), current: [], mutation: { add: allow('b', { kind: 'any' }, 'project.view') }, invariants: [], audit: { level: 'standard' } };
    const tpl: ApplyTemplateInput = { template: { id: 't', version: 1, grants: [{ id: 'v', permission: 'project.view', target: { kind: 'project' } }] }, subject: { kind: 'user', id: 'bob' }, idPrefix: 'bob', actor: user('root'), current: [], invariants: [], audit: { level: 'standard' } };
    const lock = new Exclusive();
    const ctx = new Context();
    const bad: unknown[] = [Number.NaN, Infinity, -Infinity, '', '0', [], false, 0.5, -1];
    for (const value of bad) {
      const now = invalid<number>(value);
      const label = `now=${String(value)}`;
      assert.throws(() => ctx.setNow(now), code('INVALID_ARGUMENT'), `setNow ${label}`);
      assert.throws(() => new Context({ now }), code('INVALID_ARGUMENT'), `Context ${label}`);
      assert.throws(() => engine.apply({ ...base, now }), code('INVALID_ARGUMENT'), `apply ${label}`);
      assert.throws(() => engine.applyTemplate({ ...tpl, now }), code('INVALID_ARGUMENT'), `applyTemplate ${label}`);
      assert.throws(() => lock.holder({ kind: 'document', id: 'd1' }, now), code('INVALID_ARGUMENT'), `holder ${label}`);
      assert.throws(() => lock.expire(now), code('INVALID_ARGUMENT'), `expire ${label}`);
    }
    assert.equal(ctx.setNow(0), undefined, 'zero is a valid instant');
  });

  await test(tag('an invalid now in setNow does not clear the stored instant'), () => {
    const engine = new Engine(SPEC);
    const ctx = new Context({ grants: [allow('e', { kind: 'any' }, 'project.view', undefined, { validUntil: NOW + HOUR })] });
    ctx.setNow(NOW);
    assert.throws(() => ctx.setNow(Number.NaN), code('INVALID_ARGUMENT'));
    assert.equal(engine.check(ctx, ask(user('ana'), 'project.view', p1)), true, 'the previous instant still applies');
  });

  await test(tag('wrong type in a typed parameter: INVALID_ARGUMENT'), () => {
    const engine = new Engine(SPEC);
    const ctx = new Context();
    assert.throws(() => ctx.removeGrant(invalid(5)), code('INVALID_ARGUMENT'));
    assert.throws(() => engine.whoCan(ctx, invalid(5)), code('INVALID_ARGUMENT'));
    assert.throws(() => new Exclusive().acquire(engine, ctx, user('a'), doc, invalid({ priority: 1, ttlMs: '5' }), NOW), code('INVALID_INPUT'), 'shape of the terms object');
    assert.throws(() => new Exclusive().renew(engine, ctx, user('a'), doc, invalid('5'), NOW), code('INVALID_ARGUMENT'));
  });

  await test(tag('per-call now beats the context one'), () => {
    const engine = new Engine(SPEC);
    const view = ask(user('ana'), 'project.view', p1);
    const ctx = new Context({ grants: [allow('e', { kind: 'any' }, 'project.view', undefined, { validUntil: NOW })] });
    ctx.setNow(NOW - 1);
    assert.equal(engine.check(ctx, view), true);
    assert.equal(engine.check(ctx, view, NOW), false, 'the call now decides');
    assert.equal(engine.decide(ctx, view, NOW).effect, 'deny');
    assert.equal(engine.whoCan(ctx, 'project.view', NOW).length, 0);
    assert.throws(() => engine.check(ctx, view, Number.NaN), code('INVALID_ARGUMENT'));
  });

  await test(tag('exclusive lease: renew by someone who lost the permission'), () => {
    const engine = new Engine(SPEC);
    const ctx = new Context({ grants: [allow('h', role('op'), 'exclusive.hold', { kind: 'document' }, { validUntil: NOW + 100 })] });
    const lock = new Exclusive();
    const low = user('low', ['op']);
    lock.acquire(engine, ctx, low, doc, { priority: 1, ttlMs: HOUR }, NOW);
    assert.equal(lock.renew(engine, ctx, low, doc, HOUR, NOW + 50).expiresAt, NOW + 50 + HOUR);
    assert.throws(() => lock.renew(engine, ctx, low, doc, HOUR, NOW + 100), code('EXCLUSIVE_DENIED'));
    assert.equal(lock.holder({ kind: 'document', id: 'd1' }, NOW + 60)?.expiresAt, NOW + 50 + HOUR, 'the lease did not change');
  });
  await test(tag('text, set, network and time conditions decide'), () => {
    const engine = new Engine(SPEC);
    const view = (attrs: Record<string, unknown>) => ask({ ...user('ana'), attrs }, 'project.view', p1);
    const attr = (name: string) => ({ attr: `subject.${name}` });
    // NOW is a Tuesday, 22:13:20 UTC.
    const decide = (condition: Condition, attrs: Record<string, unknown> = {}, now = NOW) => {
      const ctx = new Context({ grants: [allow('c', { kind: 'any' }, 'project.view', undefined, { condition })] });
      ctx.setNow(now);
      return engine.check(ctx, view(attrs));
    };
    const cases: [Condition, Record<string, unknown>, boolean][] = [
      [{ op: 'starts_with', left: attr('email'), right: 'ana@' }, { email: 'ana@x.org' }, true],
      [{ op: 'starts_with', left: attr('email'), right: 'bob' }, { email: 'ana@x.org' }, false],
      [{ op: 'ends_with', left: attr('email'), right: '@x.org' }, { email: 'ana@x.org' }, true],
      [{ op: 'ends_with', left: attr('email'), right: '' }, { email: 'ana@x.org' }, true],
      [{ op: 'contains', left: attr('email'), right: 'a@x' }, { email: 'ana@x.org' }, true],
      [{ op: 'contains', left: attr('tags'), right: 'ops' }, { tags: ['dev', 'ops'] }, true],
      [{ op: 'contains', left: attr('tags'), right: 'ops' }, { tags: [] }, false],
      [{ op: 'any_in', left: attr('tags'), right: ['ops', 'sre'] }, { tags: ['dev', 'sre'] }, true],
      [{ op: 'any_in', left: attr('tags'), right: ['ops'] }, { tags: [] }, false],
      [{ op: 'all_in', left: attr('tags'), right: ['dev', 'ops'] }, { tags: ['dev'] }, true],
      [{ op: 'all_in', left: attr('tags'), right: ['dev'] }, { tags: ['dev', 'ops'] }, false],
      [{ op: 'all_in', left: attr('tags'), right: ['dev'] }, { tags: [] }, true],
      [{ op: 'ip_in', item: attr('ip'), set: '10.0.0.0/8' }, { ip: '10.1.2.3' }, true],
      [{ op: 'ip_in', item: attr('ip'), set: '10.0.0.0/8' }, { ip: '11.1.2.3' }, false],
      [{ op: 'ip_in', item: attr('ip'), set: ['192.168.0.0/16', '2001:db8::/32'] }, { ip: '2001:db8::1' }, true],
      [{ op: 'ip_in', item: attr('ip'), set: '10.0.0.0/8' }, { ip: '::ffff:10.1.2.3' }, true],
      [{ op: 'time_between', from: '22:00', until: '23:00' }, {}, true],
      [{ op: 'time_between', from: '09:00', until: '17:30' }, {}, false],
      [{ op: 'time_between', from: '22:00', until: '06:00' }, {}, true],
      [{ op: 'time_between', from: '22:13', until: '22:14' }, {}, true],
      [{ op: 'weekday_in', days: ['tue'] }, {}, true],
      [{ op: 'weekday_in', days: ['mon', 'wed'] }, {}, false],
      [{ op: 'time_between', from: '19:00', until: '20:00', tz: 'America/Sao_Paulo' }, {}, true],
      [{ op: 'time_between', from: '22:00', until: '23:00', tz: 'America/Sao_Paulo' }, {}, false],
      [{ op: 'time_between', from: '18:00', until: '07:00', tz: 'America/Sao_Paulo' }, {}, true],
      [{ op: 'weekday_in', days: ['wed'], tz: 'Pacific/Auckland' }, {}, true],
      [{ op: 'weekday_in', days: ['tue'], tz: 'Pacific/Auckland' }, {}, false],
    ];
    for (const [condition, attrs, expected] of cases) {
      assert.equal(decide(condition, attrs), expected, JSON.stringify([condition, attrs]));
    }
    // An operand of the wrong type or an invalid CIDR never allows.
    assert.equal(decide({ op: 'starts_with', left: attr('n'), right: 'a' }, { n: 5 }), false);
    assert.equal(decide({ op: 'ip_in', item: attr('ip'), set: 'not-a-cidr' }, { ip: '10.1.2.3' }), false);
    // An unknown time zone never allows.
    assert.equal(decide({ op: 'time_between', from: '00:00', until: '23:59', tz: 'Mars/Olympus' }), false);
    // Without now, time conditions do not resolve and the allow does not hold.
    const noNow = new Context({ grants: [allow('t', { kind: 'any' }, 'project.view', undefined, { condition: { op: 'weekday_in', days: ['tue'] } })] });
    assert.equal(engine.check(noNow, view({})), false, 'without now the allow does not hold');
  });
}

if (failures) console.log(`# binding040: ${failures} failure(s)`);
