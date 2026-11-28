// Native and wasm answer the same for the same input: an `undefined` attribute, text that is not well-formed, an
// audit sink that returns a Promise. Also the field mask of `pickAllowed` and the generated types. `run.js` imports it.
import assert from 'node:assert/strict';
import { load, pickAllowed, scopeFromString } from '../dist/node.js';
import { generateTypes } from '../dist/types-gen.js';
import type { ApplyInput, BindingError, DecisionRequest, EngineHooks, Grant, Subject } from '../dist/index.js';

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
    targetKinds: ['project'],
    broadTargets: ['org'],
    permissions: [
      { key: 'project.view', targets: ['project'] },
      { key: 'project.edit', targets: ['project'] },
    ],
  },
};
const p1 = scopeFromString('project:p1/org:o1');
const T0 = 1_700_000_000_000;
const grant = (id: string, extra: Partial<Grant> = {}): Grant => ({
  id,
  subject: { kind: 'any' },
  permission: 'project.view',
  target: { kind: 'project' },
  effect: 'allow',
  ...extra,
});
const ana: Subject = { kind: 'user', id: 'ana' };

for (const backend of ['native', 'wasm'] as const) {
  await test(`${backend}: an undefined attribute is absent, so a deny on it still applies`, async () => {
    const { Engine, Context } = await load({ backend });
    const engine = new Engine(SPEC);
    const ctx = new Context({
      grants: [
        grant('open'),
        grant('locked', { effect: 'deny', condition: { op: 'eq', left: { attr: 'resource.locked' }, right: true } }),
      ],
      now: T0,
    });
    const ask = (attrs: Record<string, unknown>): DecisionRequest => ({ subject: ana, permission: 'project.view', resource: { ...p1, attrs } });
    assert.equal(engine.check(ctx, ask({ locked: undefined })), false, 'undefined must not read as null');
    assert.equal(engine.check(ctx, ask({})), false);
    assert.equal(engine.check(ctx, ask({ locked: false })), true);
    assert.equal(engine.check(ctx, ask({ locked: true })), false);
    const decision = engine.decide(ctx, ask({ locked: undefined }));
    assert.equal(decision.effect, 'deny');
    // The same for the subject, and for a nested object.
    assert.equal(engine.check(ctx, { subject: { ...ana, attrs: { a: undefined } }, permission: 'project.view', resource: { ...p1, attrs: { locked: undefined } } }), false);
  });

  await test(`${backend}: an undefined array element or a bare undefined is refused`, async () => {
    const { Engine, Context } = await load({ backend });
    const engine = new Engine(SPEC);
    const ctx = new Context({ grants: [grant('open')], now: T0 });
    const bad: DecisionRequest = { subject: { ...ana, attrs: { list: [1, undefined] } }, permission: 'project.view', resource: p1 };
    assert.throws(() => engine.check(ctx, bad), code('INVALID_ARGUMENT'));
    assert.throws(() => ctx.addGrant(undefined as never), code('INVALID_ARGUMENT'));
  });

  await test(`${backend}: text that is not well-formed is refused, never replaced by U+FFFD`, async () => {
    const { Engine, Context } = await load({ backend });
    const engine = new Engine(SPEC);
    const ctx = new Context({
      grants: [grant('ann', { subject: { kind: 'user', id: 'ann�' } })],
      now: T0,
    });
    const ask = (id: string, extra: Record<string, unknown> = {}): DecisionRequest => ({
      subject: { kind: 'user', id, attrs: extra },
      permission: 'project.view',
      resource: p1,
    });
    assert.equal(engine.check(ctx, ask('ann�')), true, 'the real replacement character is ordinary text');
    for (const id of ['ann\uD800', 'ann\uDFFF', 'a\uDC00\uD800']) {
      assert.throws(() => engine.check(ctx, ask(id)), code('INVALID_INPUT'), 'JSON fast path');
      assert.throws(() => engine.check(ctx, ask(id, { gone: undefined })), code('INVALID_ARGUMENT'), 'object path');
      assert.throws(() => engine.decide(ctx, ask(id, { gone: undefined })), code('INVALID_ARGUMENT'));
    }
    assert.throws(() => engine.check(ctx, ask('ann', { 'k\uD800': 1, gone: undefined })), code('INVALID_ARGUMENT'), 'object keys too');
    assert.throws(() => ctx.addGrant(grant('g\uD800')), code('INVALID_ARGUMENT'));
    assert.throws(() => new Context({ grants: [grant('x', { subject: { kind: 'user', id: 'z\uD800' } })] }), code('INVALID_ARGUMENT'));
    // A valid surrogate pair is fine.
    assert.equal(engine.check(ctx, ask('\u{1F600}')), false);
  });

  await test(`${backend}: an audit sink that returns a Promise is a failed write: closed refuses the change`, async () => {
    const { Engine } = await load({ backend });
    const written: unknown[] = [];
    const hooks: EngineHooks = {
      auditSink: (async (record: Record<string, unknown>) => {
        written.push(record);
      }) as never,
    };
    const engine = new Engine(SPEC, hooks);
    const input = (failMode: 'open' | 'closed'): ApplyInput =>
      ({ actor: { kind: 'user', id: 'root' }, current: [], mutation: { add: grant('g1') }, audit: { level: 'forensic', failMode }, now: T0 }) as ApplyInput;
    const refused = engine.apply(input('closed'));
    assert.equal(refused.ok, false);
    assert.equal(refused.violations?.[0]?.invariant, 'audit');
    assert.match(refused.violations?.[0]?.message ?? '', /synchronous/);
    // A thenable that is not a Promise counts the same.
    const thenable = new Engine(SPEC, { auditSink: (() => ({ then() {} })) as never });
    assert.equal(thenable.apply(input('closed')).ok, false);
    // A synchronous sink that returns anything else keeps working.
    const sync = new Engine(SPEC, { auditSink: () => undefined });
    assert.equal(sync.apply(input('closed')).auditStatus, 'written');
  });
}

await test('pickAllowed: all_except removes the field inside arrays, and never leaves a denied key', () => {
  const value = {
    name: 'Ana',
    contacts: [{ kind: 'mobile', phone: '1' }, { kind: 'home', phone: '2' }, 'text', null, [{ phone: '3', kind: 'x' }]],
    constructor: 'internal',
    nested: { deeper: { secret: 's', keep: 'k' } },
  };
  const out = pickAllowed(value, { kind: 'all_except', fields: ['contacts.phone', 'constructor', 'nested.deeper.secret'] }) as Record<string, unknown>;
  assert.deepEqual(out.contacts, [{ kind: 'mobile' }, { kind: 'home' }, 'text', null, [{ kind: 'x' }]]);
  assert.equal(Object.hasOwn(out, 'constructor'), false);
  assert.deepEqual(out.nested, { deeper: { keep: 'k' } });
  assert.equal((value.contacts[0] as { phone: string }).phone, '1', 'the input is not changed');
  assert.equal(Object.hasOwn(value, 'constructor'), true);
});

await test('pickAllowed: all_except drops the whole field when the path cannot be followed', () => {
  class Card {
    pin = '1234';
    label = 'x';
  }
  const value = { id: 1, card: new Card(), map: new Map([['pin', '1']]), when: new Date(0), ok: { pin: 'p', a: 1 } };
  const out = pickAllowed(value, { kind: 'all_except', fields: ['card.pin', 'map.pin', 'when.x', 'ok.pin'] }) as Record<string, unknown>;
  assert.equal('card' in out, false);
  assert.equal('map' in out, false);
  assert.equal('when' in out, false);
  assert.deepEqual(out.ok, { a: 1 });
  assert.equal(out.id, 1);
});

await test('pickAllowed: all_except handles __proto__ and prototype keys from JSON.parse', () => {
  const value = JSON.parse('{"__proto__":{"x":1},"prototype":"p","constructor":{"a":1},"name":"n"}') as object;
  const out = pickAllowed(value, { kind: 'all_except', fields: ['__proto__', 'prototype', 'constructor.a'] }) as Record<string, unknown>;
  assert.equal(Object.hasOwn(out, '__proto__'), false);
  assert.equal(Object.hasOwn(out, 'prototype'), false);
  assert.deepEqual(out.constructor, {});
  assert.equal(out.name, 'n');
  assert.equal(({} as Record<string, unknown>).x, undefined, 'no pollution');
});

await test('pickAllowed: only still ignores unsafe names', () => {
  const value = JSON.parse('{"__proto__":{"x":1},"constructor":"c","name":"n"}') as object;
  const out = pickAllowed(value, { kind: 'only', fields: ['__proto__', 'constructor', 'name'] }) as Record<string, unknown>;
  assert.deepEqual(Object.keys(out), ['name']);
});

await test('types-gen: a carriage return in a label stays inside the literal', () => {
  const source = generateTypes({ permissions: [{ key: 'a:b', label: 'one\rtwo\r\nthree', description: 'x\ry' }] } as never);
  assert.ok(!source.includes('\r'), 'no raw carriage return in the output');
  assert.ok(source.includes("'one\\rtwo\\r\\nthree'"));
});

if (failures > 0) process.exitCode = 1;
