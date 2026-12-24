// Bounds on a realtime session, ordered pushes and the client's idle watchdog. `run.js` imports this file.
import assert from 'node:assert/strict';
import { bridgeFor } from '../dist/client-bridge.js';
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

/** A client over a stream or a socket the test controls. `answer` runs for each connection and each `refresh`. */
function controlled(transport: 'sse' | 'websocket', answer: (send: (message: ServerMessage) => void, nth: number) => void, scopes = [scope('p')]) {
  const encoder = new TextEncoder();
  let asked = 0;
  let send: (message: ServerMessage) => void = () => {};
  const respond = () => answer(send, ++asked);
  const fakeFetch = (async (_url: unknown, init?: RequestInit) => {
    const body = new ReadableStream({
      start(controller) {
        send = (message) => controller.enqueue(encoder.encode(encodeSse(message)));
        init?.signal?.addEventListener('abort', () => controller.error(new DOMException('aborted', 'AbortError')));
        respond();
      },
    });
    return new Response(body, { status: 200 });
  }) as typeof fetch;
  class FakeSocket {
    readyState = 1;
    onopen?: () => void;
    onmessage?: (event: { data: string }) => void;
    onclose?: () => void;
    constructor() {
      send = (message) => this.onmessage?.({ data: JSON.stringify(message) });
      setTimeout(() => this.onopen?.(), 0);
    }
    send(text: string): void {
      if (['watch', 'refresh'].includes(JSON.parse(text).type)) respond();
    }
    close(): void {
      this.onclose?.();
    }
  }
  class FakeContext {
    loadCapabilities(): void {}
  }
  const client = new PermissionClient({
    url: 'http://x/events',
    transport,
    scopes,
    strig: { Context: FakeContext } as never,
    engine: { decide: () => ({ effect: 'allow', reason: { kind: 'no_applicable_grant' }, warnings: [] }) } as never,
    fetch: fakeFetch,
    WebSocket: FakeSocket as never,
    reconnectMinMs: 20,
    reconnectMaxMs: 60,
  });
  return { client, send: (message: ServerMessage) => send(message), asked: () => asked };
}
const caps = (id = 'p'): ServerMessage => ({ type: 'capabilities', scope: scope(id), set: emptySet() as never });
const unavailable: ServerMessage = { type: 'error', message: 'source_unavailable' };
const pause = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
async function until(check: () => boolean): Promise<void> {
  for (let i = 0; i < 400; i++) {
    if (check()) return;
    await pause(5);
  }
  throw new Error('condition not reached in time');
}

for (const transport of ['sse', 'websocket'] as const) {
  await test(`${transport}: source_unavailable denies at once and access comes back with the source`, async () => {
    let down = false;
    const { client, send, asked } = controlled(transport, (reply) => reply(down ? unavailable : caps()));
    const heldAtError: boolean[] = [];
    client.on('error', () => heldAtError.push(client.can('x', scope('p'))));
    client.connect();
    await until(() => client.can('x', scope('p')));
    down = true;
    send(unavailable);
    await until(() => heldAtError.length > 0);
    assert.equal(heldAtError[0], false, 'already denied when the listeners hear of it');
    await until(() => asked() >= 3);
    assert.equal(client.can('x', scope('p')), false, 'still denied while the source is down');
    down = false;
    await until(() => client.can('x', scope('p')));
    const settled = asked();
    await pause(150);
    assert.equal(asked(), settled, 'it stops asking once the capabilities are back');
    client.close();
  });
}

await test('source_unavailable for one of several scopes keeps the sets that arrive after it', async () => {
  const { client, send } = controlled('websocket', (reply, nth) => {
    if (nth > 1) return;
    reply(caps('a'));
    reply(caps('b'));
  }, [scope('a'), scope('b')]);
  client.connect();
  await until(() => client.can('x', scope('a')) && client.can('x', scope('b')));
  send(unavailable);
  send(caps('b'));
  assert.deepEqual([client.can('x', scope('a')), client.can('x', scope('b'))], [false, true]);
  client.close();
});

await test('other errors keep the capabilities, and close() ends the retries', async () => {
  const { client, send, asked } = controlled('websocket', (reply) => reply(caps()));
  client.connect();
  await until(() => client.can('x', scope('p')));
  send({ type: 'error', message: 'scope_not_allowed' });
  assert.equal(client.can('x', scope('p')), true);
  send(unavailable);
  client.close();
  const before = asked();
  await pause(80);
  assert.equal(asked(), before);
  assert.equal(client.can('x', scope('p')), false);
});

await test('the bridge is not connected between source_unavailable and the next capabilities', async () => {
  const { client, send } = controlled('websocket', (reply, nth) => { if (nth === 1) reply(caps()); });
  const bridge = bridgeFor(client);
  client.connect();
  await until(() => bridge.getStatus().connected);
  send(unavailable);
  assert.equal(bridge.getStatus().connected, false);
  assert.equal(bridge.getStatus().error?.message, 'source_unavailable');
  assert.equal(bridge.can('x', scope('p')), false);
  send(caps());
  assert.equal(bridge.getStatus().connected, true);
  assert.equal(bridge.can('x', scope('p')), true);
  client.close();
});
