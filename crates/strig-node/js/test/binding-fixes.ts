// Fixes to behaviour that did not match the types or the docs: a closed client, a rejected tuple, the audit
// record `apply` returns, and the policy `strategy` default.
import assert from 'node:assert/strict';
import { PermissionClient } from '../dist/client.js';
import type { Grant, PolicyDocument, Subject } from '../dist/index.js';
import { load, scopeFromString } from '../dist/node.js';
import { encodeSse } from '../dist/protocol.js';
import type { Resource, ServerMessage } from '../dist/protocol.js';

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

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
async function until(condition: () => boolean, ms = 2000) {
  const end = Date.now() + ms;
  while (!condition()) {
    if (Date.now() > end) throw new Error('timeout');
    await sleep(5);
  }
}

// 1. A closed client denies.
{
  const project = scopeFromString('project:p1') as Resource;
  class StubContext {
    permissions: string[] = [];
    loadCapabilities(set: { grants: Array<{ permission: string }> }): void {
      this.permissions = set.grants.map((g) => g.permission);
    }
  }
  const stubEngine = {
    decide: (context: StubContext, request: { permission: string }) => ({
      effect: context.permissions.includes(request.permission) ? 'allow' : 'deny',
      reason: { kind: 'no_applicable_grant' },
      warnings: [],
    }),
  };
  const encoder = new TextEncoder();
  const connect = () => {
    let controller!: ReadableStreamDefaultController<Uint8Array>;
    const fakeFetch = (async (_url: unknown, init?: RequestInit) => {
      const body = new ReadableStream<Uint8Array>({
        start: (c) => {
          controller = c;
          init?.signal?.addEventListener('abort', () => c.error(Object.assign(new Error('aborted'), { name: 'AbortError' })));
        },
      });
      return new Response(body, { status: 200, headers: { 'content-type': 'text/event-stream' } });
    }) as unknown as typeof fetch;
    const client = new PermissionClient<'project.view'>({
      url: 'http://localhost/stream',
      scopes: [project],
      strig: { Context: StubContext } as never,
      engine: stubEngine as never,
      fetch: fakeFetch,
      reconnectMinMs: 5,
      reconnectMaxMs: 20,
    });
    const push = (message: ServerMessage) => {
      try {
        controller.enqueue(encoder.encode(encodeSse(message)));
      } catch {
        // the stream is already closed: nothing can arrive any more
      }
    };
    const capabilities = () =>
      push({ type: 'capabilities', scope: project, set: { subject: { kind: 'user', id: 'ana' }, grants: [{ permission: 'project.view' }] } } as never);
    return { client, capabilities };
  };

  await test('client: after close() can() denies and the capabilities are gone', async () => {
    const { client, capabilities } = connect();
    let received = 0;
    client.on('capabilities', () => (received += 1));
    client.connect();
    await until(() => (client as unknown as { closed: boolean }).closed === false);
    await sleep(10);
    capabilities();
    await until(() => received === 1);
    assert.equal(client.can('project.view', project), true, 'before close');
    client.close();
    assert.equal(client.can('project.view', project), false, 'after close');
    assert.equal(client.decide('project.view', project).effect, 'deny');
    assert.equal(client.capabilities(project), undefined);
    assert.deepEqual(client.allowedFields('project.view', project), { kind: 'none' });
  });

  await test('client: a capabilities message that arrives after close() is not kept', async () => {
    const { client, capabilities } = connect();
    let received = 0;
    client.on('capabilities', () => (received += 1));
    client.connect();
    await sleep(20);
    capabilities();
    await until(() => received === 1);
    client.close();
    capabilities();
    await sleep(30);
    assert.equal(client.can('project.view', project), false);
    assert.equal(received, 1, 'no event after close');
  });

  await test('client: an SSE error is reported in English', async () => {
    const errors: Error[] = [];
    const client = new PermissionClient({
      url: 'http://localhost/stream',
      scopes: [project],
      strig: { Context: StubContext } as never,
      engine: stubEngine as never,
      fetch: (async () => new Response('no', { status: 503 })) as unknown as typeof fetch,
      reconnectMinMs: 5,
      reconnectMaxMs: 20,
    });
    client.on('error', (error) => errors.push(error));
    client.connect();
    await until(() => errors.length > 0);
    client.close();
    assert.equal(errors[0]?.message, 'SSE responded 503');
  });
}

const SPEC = {
  catalog: {
    targetKinds: ['project'],
    broadTargets: ['org'],
    permissions: [
      { key: 'project.view', targets: ['project'] },
      { key: 'project.edit', targets: ['project'] },
    ],
  },
  relations: [],
};
const ana: Subject = { kind: 'user', id: 'ana', roles: [{ role: 'member' }] };
const ask = { subject: ana, permission: 'project.view', resource: scopeFromString('project:p1/org:acme') };

for (const backend of ['native', 'wasm'] as const) {
  // 2. A rejected tuple leaves the context as it was.
  await test(`${backend}: addTuple with an invalid tuple throws and leaves the context unchanged`, async () => {
    const { Engine, Context } = await load({ backend });
    const engine = new Engine(SPEC);
    const grants: Grant[] = [
      { id: 'allow', subject: { kind: 'role', id: 'member' }, permission: 'project.view', target: { kind: 'project' }, effect: 'allow' },
      { id: 'deny', subject: { kind: 'relation', relation: 'blocked' }, permission: 'project.view', target: { kind: 'project', id: 'p1' }, effect: 'deny' },
    ] as Grant[];
    const ctx = new Context({ grants });
    const before = engine.decide(ctx, ask);
    for (const bad of [{ nope: 1 }, null, 'x', { object: { kind: 'project', id: 'p1' } }]) {
      assert.throws(() => ctx.addTuple(bad as never), { code: 'INVALID_INPUT' });
      assert.deepEqual(engine.decide(ctx, ask), before, 'the decision does not change after the error');
    }
    // A tuple that is valid still turns relations on.
    ctx.addTuple({ object: { kind: 'project', id: 'p1' }, relation: 'blocked', subject: { object: { kind: 'user', id: 'ana' } } } as never);
    assert.equal(engine.check(ctx, ask), false, 'the deny still holds once the tuple is there');
  });

  // 3. verifyAuditChain takes what apply returns and what the sink receives.
  await test(`${backend}: verifyAuditChain accepts the audit apply returns, and still catches an edit`, async () => {
    const { Engine, verifyAuditChain } = await load({ backend });
    const sink: Array<Record<string, unknown>> = [];
    const engine = new Engine(SPEC, { auditSink: (record) => sink.push(record) });
    const actor: Subject = { kind: 'user', id: 'root', attrs: { email_address: 'root@example.com' } };
    const returned: Array<Record<string, unknown>> = [];
    let prev: string | undefined;
    for (const id of ['g1', 'g2', 'g3']) {
      const out = engine.apply({
        actor,
        current: [],
        mutation: { add: { id, subject: { kind: 'any' }, permission: 'project.view', target: { kind: 'project' }, effect: 'allow', validFrom: 5 } },
        audit: { level: 'forensic', prevHash: prev, meta: { request_id: id } },
        now: 1_700_000_000_000,
      } as never);
      assert.equal(out.ok, true);
      prev = out.audit?.hash as string;
      returned.push(out.audit as Record<string, unknown>);
    }
    const head = returned.at(-1)?.hash;
    assert.ok(Object.keys(returned[0]!).includes('fullGrant'), 'apply returns camelCase');
    assert.ok(Object.keys(sink[0]!).includes('full_grant'), 'the sink gets the canonical form');
    assert.deepEqual(verifyAuditChain(returned), { ok: true, head });
    assert.deepEqual(verifyAuditChain(sink), { ok: true, head });
    assert.deepEqual(verifyAuditChain(returned, { head: head as string }), { ok: true, head });

    for (const [name, records] of [['apply', returned], ['sink', sink]] as const) {
      const edited = structuredClone(records);
      (edited[1] as { actor: string }).actor = 'mallory';
      const result = verifyAuditChain(edited);
      assert.equal(result.ok, false, `${name}: an edited actor`);
      assert.equal(!result.ok && result.code, 'TAMPERED');
      assert.equal(!result.ok && result.index, 1);

      const grantEdited = structuredClone(records);
      const key = 'fullGrant' in grantEdited[0]! ? 'fullGrant' : 'full_grant';
      ((grantEdited[0] as Record<string, Record<string, unknown>>)[key] as Record<string, unknown>).effect = 'deny';
      const grantResult = verifyAuditChain(grantEdited);
      assert.equal(!grantResult.ok && grantResult.code, 'TAMPERED', `${name}: an edited grant`);

      const cut = verifyAuditChain(records.slice(0, 2), { head: head as string });
      assert.equal(!cut.ok && cut.code, 'HEAD_MISMATCH', `${name}: a cut chain`);
      const reordered = verifyAuditChain([records[1]!, records[0]!, records[2]!]);
      assert.equal(reordered.ok, false, `${name}: reordered`);
    }
  });

  // 6. strategy may be missing from the JSON and defaults to deny_overrides.
  await test(`${backend}: a policy without strategy decides as deny_overrides`, async () => {
    const { Engine, Context } = await load({ backend });
    const policy: Omit<PolicyDocument, 'strategy'> = {
      catalog: SPEC.catalog,
      grants: [
        { id: 'a', subject: { kind: 'any' }, permission: 'project.view', target: { kind: 'project' }, effect: 'allow' },
        { id: 'd', subject: { kind: 'any' }, permission: 'project.view', target: { kind: 'project', id: 'p1' }, effect: 'deny' },
      ],
    };
    const { grants: _grants, ...spec } = policy;
    const engine = new Engine(spec as never);
    const ctx = new Context({ grants: policy.grants as Grant[] });
    assert.equal(engine.check(ctx, ask), false, 'the deny wins at any step');
  });
}

if (failures > 0) process.exitCode = 1;
