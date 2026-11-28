// Bounds on a realtime session, ordered pushes and the client's idle watchdog. `run.js` imports this file.
import assert from 'node:assert/strict';
import { PermissionClient } from '../dist/client.js';
import { encodeSse } from '../dist/protocol.js';
import type { Resource, ServerMessage } from '../dist/protocol.js';
import { Hub, openSession } from '../dist/server.js';
import { harness } from './web-suite.js';

const { test } = harness('session-hardening');
const scope = (id: string): Resource => ({ path: [{ kind: 'project', id }] });
const subject = { kind: 'user', id: 'alice' } as never;
const emptySet = (tag = ''): never => ({ subject: { kind: 'user', id: 'alice' }, grants: [], tag }) as never;
const types = (messages: ServerMessage[]) => messages.map((m) => (m.type === 'error' ? `error:${m.message}` : m.type));

await test('watch past the cap is refused and the rest of the batch ignored', async () => {
  const messages: ServerMessage[] = [];
  const session = openSession({ hub: new Hub(), subject, provider: async () => emptySet(), heartbeatMs: 0, maxScopes: 2, send: (m) => messages.push(m) });
  await session.ready;
  await session.handle({ type: 'watch', scopes: [0, 1, 2, 3, 4].map((i) => scope(`p${i}`)) });
  assert.deepEqual(types(messages), ['hello', 'capabilities', 'capabilities', 'error:too_many_scopes']);
  session.close();
});

await test('the default cap is 256 scopes', async () => {
  const messages: ServerMessage[] = [];
  const session = openSession({ hub: new Hub(), subject, provider: async () => emptySet(), heartbeatMs: 0, send: (m) => messages.push(m) });
  await session.handle({ type: 'watch', scopes: Array.from({ length: 300 }, (_, i) => scope(`p${i}`)) });
  assert.equal(messages.filter((m) => m.type === 'capabilities').length, 256);
  assert.equal(messages.at(-1)?.type, 'error');
  session.close();
});

await test('a malformed message is answered with an error, not a crash', async () => {
  const messages: ServerMessage[] = [];
  const session = openSession({ hub: new Hub(), subject, provider: async () => emptySet(), heartbeatMs: 0, send: (m) => messages.push(m) });
  await session.handle('{"type":"watch","scopes":"nope"}');
  await session.handle('{"type":"watch","scopes":[{"path":"x"}]}');
  await session.handle('{"type":"unwatch"}');
  await session.handle('null');
  assert.deepEqual(types(messages), ['hello', 'error:invalid_message', 'error:invalid_message', 'error:invalid_message', 'error:invalid_message']);
  session.close();
});

await test('the scope filter gates the opening scopes and every watch', async () => {
  const messages: ServerMessage[] = [];
  const session = openSession({
    hub: new Hub(),
    subject,
    scopes: [scope('other'), scope('mine')],
    provider: async () => emptySet(),
    heartbeatMs: 0,
    scopeFilter: (_s, sc) => sc.path[0]?.id !== 'other',
    send: (m) => messages.push(m),
  });
  await session.ready;
  await session.handle({ type: 'watch', scopes: [scope('other'), scope('also-mine')] });
  assert.deepEqual(types(messages), ['hello', 'capabilities', 'error:scope_not_allowed', 'capabilities']);
  session.close();
});

await test('a provider failure reaches the client as a fixed code and the detail goes to onError', async () => {
  const messages: ServerMessage[] = [];
  const seen: unknown[] = [];
  const session = openSession({
    hub: new Hub(),
    subject,
    scopes: [scope('p')],
    provider: async () => {
      throw new Error('connection to db.internal:5432 refused');
    },
    heartbeatMs: 0,
    onError: (e) => seen.push(e),
    send: (m) => messages.push(m),
  });
  await session.ready;
  assert.deepEqual(messages.at(-1), { type: 'error', message: 'source_unavailable' });
  assert.equal(seen.length, 1);
  session.close();
});

await test('overlapping pushes of one scope reach the client in order, so the newest data is last', async () => {
  const messages: ServerMessage[] = [];
  let calls = 0;
  const provider = async () => {
    const mine = ++calls;
    // The first load is the slow one and still holds the data from before the revocation.
    await new Promise((resolve) => setTimeout(resolve, mine === 1 ? 60 : 1));
    return emptySet(`load-${mine}`);
  };
  const session = openSession({ hub: new Hub(), subject, scopes: [scope('p')], provider, heartbeatMs: 0, send: (m) => messages.push(m) });
  const first = session.handle({ type: 'refresh' });
  const second = session.handle({ type: 'refresh' });
  await Promise.all([session.ready, first, second]);
  const tags = messages.filter((m) => m.type === 'capabilities').map((m) => (m as unknown as { set: { tag: string } }).set.tag);
  assert.deepEqual(tags, ['load-1', 'load-2', 'load-3']);
  session.close();
});

await test('the client drops a silent connection, forgets its capabilities and reconnects', async () => {
  let opened = 0;
  const encoder = new TextEncoder();
  const fakeFetch = (async (_url: unknown, init?: RequestInit) => {
    opened += 1;
    const body = new ReadableStream({
      start(controller) {
        controller.enqueue(encoder.encode(encodeSse({ type: 'hello', origin: 'o', subject: 'alice', version: 2 })));
        controller.enqueue(encoder.encode(encodeSse({ type: 'capabilities', scope: scope('p'), set: emptySet() as never })));
        init?.signal?.addEventListener('abort', () => controller.error(new DOMException('aborted', 'AbortError')));
      },
    });
    return new Response(body, { status: 200 });
  }) as typeof fetch;
  class FakeContext {
    loadCapabilities(): void {}
  }
  const client = new PermissionClient({
    url: 'http://x/events',
    scopes: [scope('p')],
    strig: { Context: FakeContext } as never,
    engine: {} as never,
    fetch: fakeFetch,
    idleTimeoutMs: 80,
    reconnectMinMs: 10,
  });
  const disconnected = new Promise<void>((resolve) => client.on('disconnect', () => resolve()));
  client.connect();
  await Promise.race([disconnected, new Promise((_, reject) => setTimeout(() => reject(new Error('no disconnect')), 2000))]);
  assert.equal(client.capabilities(scope('p')), undefined, 'a connection that went silent leaves nothing to decide with');
  await new Promise((resolve) => setTimeout(resolve, 100));
  assert.ok(opened >= 2, 'it reconnected');
  client.close();
});
