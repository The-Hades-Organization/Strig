// Server side in Node and Bun: change hub, SSE/WebSocket sessions and Redis/Postgres transports.
// Speaks the same protocol as the strig-sync crate, so Rust and JS instances exchange changes
// over the same channel.
import type { ServerResponse } from 'node:http';
import type { CapabilitySet, Context as ContextClass, Engine, Grant, Subject } from './index.js';
import { changeAffects, encodeSse, PROTOCOL_VERSION, revisionReached, sameAnchor } from './protocol.js';
import type { Anchor, Change, ChangeKind, ClientMessage, Resource, ServerMessage } from './protocol.js';

/** A channel that carries changes between hub instances (memory, Redis, Postgres). */
export interface Transport {
  /** Sends a change to the other instances. */
  publish(change: Change): Promise<void>;
  /** Returns the function that cancels the subscription. `onReset` warns that changes may have been lost. */
  subscribe(onChange: (change: Change) => void, onReset?: () => void): Promise<() => Promise<unknown> | unknown>;
}

/** Computes the capability set of `subject` under `scope`. A rejection is reported as `source_unavailable` and never as an allow. */
export type Provider = (subject: Subject, scope: Resource) => Promise<CapabilitySet>;

/** Options for one client session. */
export interface SessionOptions {
  /** Hub whose changes the session follows. */
  hub: Hub;
  /** The caller, already authenticated by you. A change addressed to another subject id does not reach this session. */
  subject: Subject;
  /** Scopes watched from the start (after `scopeFilter` and `maxScopes`). */
  scopes?: Resource[];
  /** Source of capabilities. Without it the session sends no capabilities. */
  provider?: Provider;
  /** Interval between `ping` messages in milliseconds. Default 25000; `0` turns them off. */
  heartbeatMs?: number;
  /**
   * The revision (`scope@value`) of the data this instance has loaded, for read-your-writes. Without
   * it the session cannot prove a revision, so a `refresh_at_least` is answered with `revision_untracked`.
   */
  revision?: (scope: Resource) => Promise<string | undefined> | string | undefined;
  /**
   * A revision the session must reach before it sends any capabilities. `PermissionClient` sends it as the
   * `min_revision` query parameter of the request, but `sseResponse`, `pipeSse` and `openSession` do not read the
   * request: read `min_revision` from the query in your handler and pass it here.
   */
  minRevision?: string;
  /** Most scopes the session watches, counting the ones it opened with. A `watch` past it gets `too_many_scopes`. Default 256. */
  maxScopes?: number;
  /** Authorizes the scopes of the session: refused ones are dropped on open and answered `scope_not_allowed` on `watch`. Without it every scope is accepted. */
  scopeFilter?: (subject: Subject, scope: Resource) => boolean;
  /** Receives the detail of a provider failure; the client only gets `source_unavailable`. */
  onError?: (error: unknown) => void;
}

/** Default of `SessionOptions.maxScopes`. */
export const DEFAULT_MAX_SCOPES = 256;

const UNAVAILABLE = 'source_unavailable';

const isAnchor = (value: unknown): boolean =>
  typeof value === 'object' && value !== null && typeof (value as { kind?: unknown }).kind === 'string';

const isScope = (value: unknown): value is Resource =>
  typeof value === 'object' &&
  value !== null &&
  Array.isArray((value as { path?: unknown }).path) &&
  (value as { path: unknown[] }).path.every(isAnchor);

const isScopeList = (value: unknown): value is Resource[] => Array.isArray(value) && value.every(isScope);

/** A running client session. */
export interface Session {
  /** Resolves once the capabilities of the starting scopes have been sent. */
  ready: Promise<void>;
  /**
   * Handles one client message, as an object or as the JSON text received over WebSocket. Answers go through
   * `send`; a malformed message gets `invalid_message`. Text that is not JSON throws.
   */
  handle(message: string | ClientMessage): Promise<void>;
  /** Stops following the hub and the heartbeat. Call it when the connection ends. */
  close(): void;
}

const GLOBAL_ANCHOR: Anchor = { kind: 'global' };

/** Builds a `Change` with the fields `Hub.publish` fills (`origin`, `seq`, `at`) left empty. `extra` overrides any field. */
export function change(kind: ChangeKind, scope: Anchor, extra: Partial<Change> = {}): Change {
  return { kind, scope, origin: '', seq: 0, at: 0, ...extra };
}

/**
 * Fan-out point for changes inside one process, optionally relayed to other instances through a `Transport`.
 * A session follows the hub, and calling `publish` after a write tells every affected session to resend capabilities.
 */
export class Hub {
  /** Id of this hub, stamped on what it publishes so a relay does not deliver it back. */
  readonly origin: string;
  private readonly transport: Transport | undefined;
  private seq = 0;
  private readonly listeners = new Set<(change: Change) => void>();
  private stopRelay: (() => Promise<unknown> | unknown) | undefined;

  /** `origin` defaults to 16 random hex digits. Without a `transport` the hub is local to the process. */
  constructor(options: { origin?: string; transport?: Transport } = {}) {
    this.origin = options.origin ?? Math.random().toString(16).slice(2).padEnd(16, '0').slice(0, 16);
    this.transport = options.transport;
  }

  /** Calls `listener` for every change the hub delivers and returns the function that stops it. */
  subscribe(listener: (change: Change) => void): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  /** Hands a change to the local listeners as it is, without stamping or sending it on. A listener that throws does not stop the others. */
  deliver(item: Change): void {
    for (const listener of [...this.listeners]) {
      try {
        listener(item);
      } catch {
        // a faulty subscriber does not bring down the others
      }
    }
  }

  /**
   * Stamps the change (`origin`, a new `seq`, and `at` when it is `0`), delivers it locally and then sends it through
   * the transport. Returns the stamped change. It rejects if the transport fails, after local delivery.
   */
  async publish(item: Change): Promise<Change> {
    const stamped = { ...item, origin: this.origin, seq: ++this.seq, at: item.at || Date.now() };
    this.deliver(stamped);
    if (this.transport) await this.transport.publish(stamped);
    return stamped;
  }

  /** Brings in the changes from the other instances. A transport reconnection becomes `resync`. */
  async startRelay(): Promise<void> {
    if (!this.transport || this.stopRelay) return;
    this.stopRelay = await this.transport.subscribe(
      (item) => {
        if (item.origin !== this.origin) this.deliver(item);
      },
      () => this.deliver(change('resync', GLOBAL_ANCHOR, { at: Date.now() })),
    );
  }

  /** Stops the relay started by `startRelay`. */
  async close(): Promise<void> {
    await this.stopRelay?.();
    this.stopRelay = undefined;
  }
}

const sameScope = (a: Resource, b: Resource): boolean =>
  a.path.length === b.path.length && a.path.every((x, i) => sameAnchor(x, b.path[i]!));

/**
 * A client session. `send` receives each server message (object). For WebSocket, pass
 * the received text to `handle`.
 */
export function openSession({
  hub,
  subject,
  scopes = [],
  provider,
  heartbeatMs = 25_000,
  revision,
  minRevision,
  maxScopes = DEFAULT_MAX_SCOPES,
  scopeFilter,
  onError,
  send,
}: SessionOptions & { send: (message: ServerMessage) => void }): Session {
  const watched = (scopeFilter ? scopes.filter((scope) => scopeFilter(subject, scope)) : [...scopes]).slice(0, Math.max(0, maxScopes));
  let closed = false;
  let pending: Change[] = [];
  let scheduled = false;

  let required = minRevision;

  // One operation at a time per session. Two pushes of the same scope that overlapped could finish
  // out of order, and the slower one, computed from data from before a revocation, would be the last
  // the client got.
  let queue: Promise<unknown> = Promise.resolve();
  const serial = <T>(task: () => Promise<T>): Promise<T> => {
    const run = queue.then(task, task);
    queue = run.catch(() => undefined);
    return run;
  };

  const compute = async (scope: Resource, load: Provider): Promise<ServerMessage> => {
    try {
      const have = await revision?.(scope);
      if (required !== undefined) {
        const reached = revisionReached(required, have);
        if (reached !== 'yes') {
          return { type: 'error', message: reached === 'behind' ? 'revision_not_reached' : reached === 'other_scope' ? 'revision_scope_mismatch' : 'revision_untracked' };
        }
      }
      const set = await load(subject, scope);
      return have === undefined ? { type: 'capabilities', scope, set } : { type: 'capabilities', scope, set, revision: have };
    } catch (error) {
      try {
        onError?.(error);
      } catch {
        // the hook must not break the session
      }
      return { type: 'error', message: UNAVAILABLE };
    }
  };

  /**
   * One pass over `scopes`. Each answer goes out as soon as it is ready, so a revocation never waits for the scopes after
   * it. `source_unavailable` names no scope and makes the client drop every set, so the sets this pass had sent before the
   * last one go out again, once, at the end. Sets of earlier passes never do.
   */
  const push = async (scopes: Resource[]): Promise<void> => {
    if (!provider) return;
    const sent: ServerMessage[] = [];
    let dropped = 0;
    for (const scope of scopes) {
      if (closed) return;
      const message = await compute(scope, provider);
      send(message);
      if (message.type === 'capabilities') sent.push(message);
      else if (message.type === 'error' && message.message === UNAVAILABLE) dropped = sent.length;
    }
    if (closed) return;
    for (const message of sent.slice(0, dropped)) send(message);
  };
  const pushAll = (): Promise<void> => push([...watched]);

  const flushNow = async (): Promise<void> => {
    const batch = pending;
    pending = [];
    if (batch.some((c) => c.kind === 'resync')) {
      send({ type: 'resync' });
      return pushAll();
    }
    const affected = new Set<Resource>();
    for (const item of batch) {
      const hits = watched.filter((scope) => changeAffects(item, subject.id ?? null, scope));
      if (!hits.length) continue;
      hits.forEach((scope) => affected.add(scope));
      send({ type: 'change', change: item });
    }
    await push([...affected]);
  };
  const flush = (): Promise<void> => {
    scheduled = false;
    return serial(flushNow);
  };

  const unsubscribe = hub.subscribe((item) => {
    pending.push(item);
    if (!scheduled) {
      scheduled = true;
      queueMicrotask(flush);
    }
  });
  const timer = heartbeatMs ? setInterval(() => send({ type: 'ping' }), heartbeatMs) : undefined;
  (timer as { unref?: () => void } | undefined)?.unref?.();

  send({ type: 'hello', origin: hub.origin, subject: subject.id, version: PROTOCOL_VERSION });
  const ready = serial(pushAll);

  return {
    ready,
    handle(input) {
      const message = (typeof input === 'string' ? JSON.parse(input) : input) as ClientMessage;
      return serial(async () => {
        if (typeof message !== 'object' || message === null) {
          send({ type: 'error', message: 'invalid_message' });
        } else if (message.type === 'watch') {
          if (!isScopeList(message.scopes)) return send({ type: 'error', message: 'invalid_message' });
          const fresh: Resource[] = [];
          let full = false;
          for (const scope of message.scopes) {
            if (watched.some((s) => sameScope(s, scope))) continue;
            full = watched.length >= maxScopes;
            if (full) break;
            if (scopeFilter && !scopeFilter(subject, scope)) {
              send({ type: 'error', message: 'scope_not_allowed' });
              continue;
            }
            watched.push(scope);
            fresh.push(scope);
          }
          await push(fresh);
          if (full) send({ type: 'error', message: 'too_many_scopes' });
        } else if (message.type === 'unwatch') {
          if (!isScopeList(message.scopes)) return send({ type: 'error', message: 'invalid_message' });
          for (const scope of message.scopes) {
            const at = watched.findIndex((s) => sameScope(s, scope));
            if (at >= 0) watched.splice(at, 1);
          }
        } else if (message.type === 'refresh') {
          await pushAll();
        } else if (message.type === 'refresh_at_least') {
          required = message.revision;
          await pushAll();
        }
      });
    },
    close() {
      closed = true;
      unsubscribe();
      if (timer) clearInterval(timer);
    },
  };
}

const SSE_HEADERS = {
  'content-type': 'text/event-stream',
  'cache-control': 'no-cache',
  connection: 'keep-alive',
};

/**
 * Opens a session and returns it as an SSE `Response` (Bun.serve, Deno, Hono, any runtime with the Fetch API).
 * The session ends when the client disconnects. Authenticate the caller before building `subject`; the server
 * takes it as given. The function takes no request, so it reads nothing from the query: pass the client's
 * `min_revision` as `options.minRevision`.
 *
 * @example
 * ```ts
 * import { load, scopeFromString } from '@the-hades-organization/strig';
 * import { Hub, change, engineProvider, sseResponse } from '@the-hades-organization/strig/server';
 *
 * const { Engine, Context } = await load();
 * const engine = new Engine(spec);
 * const hub = new Hub();
 * const provider = engineProvider({ engine, Context, loadGrants: (subject, scope) => db.grantsFor(subject, scope) });
 *
 * Bun.serve({
 *   fetch: (request) =>
 *     sseResponse({ hub, provider, subject: authenticate(request), scopes: [scopeFromString('org:acme')] }),
 * });
 *
 * // After writing a grant, tell the sessions that watch the scope.
 * await hub.publish(change('grants', { kind: 'org', id: 'acme' }));
 * ```
 */
export function sseResponse(options: SessionOptions): Response {
  const encoder = new TextEncoder();
  let session: Session | undefined;
  const body = new ReadableStream({
    start(controller) {
      session = openSession({
        ...options,
        send: (message) => {
          try {
            controller.enqueue(encoder.encode(encodeSse(message)));
          } catch {
            session?.close();
          }
        },
      });
    },
    cancel() {
      session?.close();
    },
  });
  return new Response(body, { headers: SSE_HEADERS });
}

/** SSE over Node's `http.ServerResponse`. It reads nothing from the query: pass the client's `min_revision` as `options.minRevision`. */
export function pipeSse(res: ServerResponse, options: SessionOptions): Session {
  res.writeHead(200, SSE_HEADERS);
  const session = openSession({ ...options, send: (message) => res.write(encodeSse(message)) });
  res.on('close', () => session.close());
  return session;
}

/** Default provider: loads the grants and filters with `engine.capabilities`, like Rust's `EngineProvider`. */
export function engineProvider({
  engine,
  Context,
  loadGrants,
}: {
  engine: Engine;
  Context: typeof ContextClass;
  loadGrants: (subject: Subject, scope: Resource) => Promise<Grant[]> | Grant[];
}): Provider {
  return async (subject, scope) => {
    const context = new Context({ grants: await loadGrants(subject, scope) });
    return engine.capabilities(context, subject, scope);
  };
}

/** In-memory transport: hubs that receive the same object exchange changes. */
export function memoryTransport(): Transport {
  const subscribers = new Set<(change: Change) => void>();
  return {
    async publish(item) {
      for (const fn of subscribers) queueMicrotask(() => fn(item));
    },
    async subscribe(onChange) {
      subscribers.add(onChange);
      return async () => subscribers.delete(onChange);
    },
  };
}

const parse = (text: string): Change | undefined => {
  try {
    return JSON.parse(text) as Change;
  } catch {
    return undefined;
  }
};

/** `redis` (node-redis v4+) and Bun's `RedisClient`: `publish(channel, text)` and `subscribe(channel, (text) => ...)`. */
export interface RedisPublisher {
  /** Publishes `message` on `channel`. */
  publish(channel: string, message: string): unknown;
}

/** What `redisTransport` needs from the subscribing connection. */
export interface RedisSubscriber {
  /** Calls `listener` with each message published on `channel`. */
  subscribe(channel: string, listener: (message: string) => void): unknown;
  /** Stops listening to `channel`. */
  unsubscribe(channel: string): unknown;
  /** Optional. Lets the transport notice a reconnection, which becomes `resync` because messages may have been lost. */
  on?(event: 'reconnecting' | 'ready', listener: () => void): unknown;
  /** Optional. Removes a listener added with `on`. */
  off?(event: 'reconnecting' | 'ready', listener: () => void): unknown;
}

/**
 * Redis pub/sub. Works with `redis` (node-redis v4+) and with Bun's native `RedisClient`, which
 * have the same signature: `publish(channel, text)` and `subscribe(channel, (text) => ...)`. The subscriber
 * needs a connection of its own.
 */
export function redisTransport({
  publisher,
  subscriber,
  channel = 'strig:changes',
}: {
  publisher: RedisPublisher;
  subscriber: RedisSubscriber;
  channel?: string;
}): Transport {
  return {
    async publish(item) {
      await publisher.publish(channel, JSON.stringify(item));
    },
    async subscribe(onChange, onReset) {
      let dropped = false;
      const onDrop = (): void => {
        dropped = true;
      };
      const onReady = (): void => {
        if (dropped) onReset?.();
        dropped = false;
      };
      subscriber.on?.('reconnecting', onDrop);
      subscriber.on?.('ready', onReady);
      await subscriber.subscribe(channel, (text) => {
        const item = parse(text);
        if (item) onChange(item);
      });
      return async () => {
        subscriber.off?.('reconnecting', onDrop);
        subscriber.off?.('ready', onReady);
        await subscriber.unsubscribe(channel);
      };
    },
  };
}

/** What `ioredisTransport` needs from the subscribing connection. */
export interface IoredisSubscriber {
  /** Subscribes to `channel`; messages arrive through the `message` event. */
  subscribe(channel: string): unknown;
  /** Stops listening to `channel`. */
  unsubscribe(channel: string): unknown;
  /** Listens for messages on subscribed channels. */
  on(event: 'message', listener: (channel: string, message: string) => void): unknown;
  /** Listens for reconnections, which become `resync`. */
  on(event: 'reconnecting', listener: () => void): unknown;
  /** Removes a `message` listener. */
  off(event: 'message', listener: (channel: string, message: string) => void): unknown;
  /** Removes a `reconnecting` listener. */
  off(event: 'reconnecting', listener: () => void): unknown;
}

/** ioredis: `subscribe(channel)` and the `message` event. */
export function ioredisTransport({
  publisher,
  subscriber,
  channel = 'strig:changes',
}: {
  publisher: RedisPublisher;
  subscriber: IoredisSubscriber;
  channel?: string;
}): Transport {
  return {
    async publish(item) {
      await publisher.publish(channel, JSON.stringify(item));
    },
    async subscribe(onChange, onReset) {
      const onMessage = (from: string, text: string): void => {
        if (from !== channel) return;
        const item = parse(text);
        if (item) onChange(item);
      };
      const onReconnect = (): void => onReset?.();
      subscriber.on('message', onMessage);
      subscriber.on('reconnecting', onReconnect);
      await subscriber.subscribe(channel);
      return async () => {
        subscriber.off('message', onMessage);
        subscriber.off('reconnecting', onReconnect);
        await subscriber.unsubscribe(channel);
      };
    },
  };
}

/** What `notify` needs: a `Pool`, `Client` or the `pg` transaction. */
export interface Queryable {
  /** Runs `sql` with positional parameters (`$1`, `$2`...). */
  query(sql: string, params?: unknown[]): Promise<unknown>;
}

/** The dedicated, connected `pg` `Client` that `pgTransport` listens on. */
export interface PgListener extends Queryable {
  /** Listens for `NOTIFY` messages. */
  on(event: 'notification', listener: (message: { channel: string; payload?: string | undefined }) => void): unknown;
  /** Listens for the end of the connection, which becomes `resync` because notices may have been lost. */
  on(event: 'end', listener: () => void): unknown;
  /** Removes a `notification` listener. */
  off(event: 'notification', listener: (message: { channel: string; payload?: string | undefined }) => void): unknown;
  /** Removes an `end` listener. */
  off(event: 'end', listener: () => void): unknown;
}

/**
 * Postgres LISTEN/NOTIFY with the `pg` package. `client` publishes (Pool or Client); `listener` is a
 * connected, dedicated `Client`. To notify inside the transaction that writes the grant, call
 * `notify(tx, channel, change)` before COMMIT: the notice only goes out if the transaction commits.
 */
export function pgTransport({
  client,
  listener,
  channel = 'strig_changes',
}: {
  client: Queryable;
  listener: PgListener;
  channel?: string;
}): Transport {
  const quoted = `"${channel.replaceAll('"', '""')}"`;
  return {
    async publish(item) {
      await notify(client, channel, item);
    },
    async subscribe(onChange, onReset) {
      const onNotification = (message: { channel: string; payload?: string | undefined }): void => {
        if (message.channel !== channel) return;
        const item = parse(message.payload ?? '');
        if (item) onChange(item);
      };
      const onEnd = (): void => onReset?.();
      listener.on('notification', onNotification);
      listener.on('end', onEnd);
      await listener.query(`LISTEN ${quoted}`);
      return async () => {
        listener.off('notification', onNotification);
        listener.off('end', onEnd);
        await listener.query(`UNLISTEN ${quoted}`).catch(() => {});
      };
    },
  };
}

/**
 * Sends `item` as JSON with `pg_notify` on `channel`. Postgres limits a payload to under 8000 bytes. Inside a
 * transaction the notice goes out only if the transaction commits.
 */
export async function notify(queryable: Queryable, channel: string, item: Change): Promise<void> {
  await queryable.query('SELECT pg_notify($1, $2)', [channel, JSON.stringify(item)]);
}
