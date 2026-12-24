// Real-time client: receives the server's capabilities over SSE or WebSocket and decides locally
// with the same engine as the server. Runs in the browser, in Node (>= 22 for global WebSocket) and in Bun.
import type { CapabilitySet, Context, Decision, Engine, FieldSet, PermissionArg, Strig } from './index.js';
import { parseRevision, readSse, resourceWithin, revisionReached, scopeToString, sameAnchor } from './protocol.js';
import type { Change, Resource, ServerMessage } from './protocol.js';

/** Longest wait for a new SSE stream to speak before the current one is kept. */
const REPLACE_TIMEOUT_MS = 5000;

const sameScope = (a: Resource, b: Resource): boolean =>
  a.path.length === b.path.length && a.path.every((x, i) => sameAnchor(x, b.path[i]!));

/** Options of `PermissionClient`. */
export interface PermissionClientOptions {
  /** SSE or WebSocket endpoint. A relative URL is resolved against `location` in the browser. */
  url: string | URL;
  /** Default `'sse'`. */
  transport?: 'sse' | 'websocket';
  /** Scopes to watch from the first connection. More can be added with `watch`. */
  scopes?: Resource[];
  /** The result of `load()`; only its `Context` class is used. */
  strig: Pick<Strig, 'Context'>;
  /** Engine built with the same spec as the server. */
  engine: Engine<string>;
  /** Extra headers for the SSE request. WebSocket connections cannot send headers. */
  headers?: Record<string, string>;
  /** `fetch` for SSE. Default `globalThis.fetch`. */
  fetch?: typeof fetch;
  /** WebSocket class. Default `globalThis.WebSocket`. */
  WebSocket?: typeof WebSocket;
  /** First wait before reconnecting, in milliseconds. It doubles after each failure. Default 500. */
  reconnectMinMs?: number;
  /** Longest wait before reconnecting, in milliseconds. Default 10000. */
  reconnectMaxMs?: number;
  /**
   * Read-your-writes: decide only from capabilities computed at this revision (`scope@value`) or
   * later. Until they are, every decision is a deny (fail closed). Raise it with `requireRevision`.
   */
  minRevision?: string;
  /**
   * Drops a connection that has been silent this long (the server's `ping` counts) and reconnects,
   * so a half-open socket cannot hold revocations back for ever. Default 60000 (about 2.4 times the
   * server's default 25 s heartbeat); `0` turns it off. Set it above your server's heartbeat.
   */
  idleTimeoutMs?: number;
}

type HelloMessage = Extract<ServerMessage, { type: 'hello' }>;
type CapabilitiesMessage = Extract<ServerMessage, { type: 'capabilities' }>;

interface EventPayloads {
  open: HelloMessage;
  capabilities: CapabilitiesMessage;
  change: Change;
  resync: unknown;
  revision: undefined;
  error: Error;
  disconnect: undefined;
  close: undefined;
}

type EventType = keyof EventPayloads;
type Listener = (payload: never) => void;

interface Entry {
  scope: Resource;
  set: CapabilitySet;
  context: Context;
  /** The connection that brought the set. */
  stream: number;
  revision?: string;
}

/**
 * Receives capabilities from the server and decides locally with the same engine.
 *
 * Every decision fails closed: with no capabilities for a scope that contains the resource, while a required
 * revision is not reached, after a dropped connection and after the server reports `source_unavailable`, the answer is
 * deny. The client reconnects, and asks again for what the server could not compute, on its own with a doubling delay.
 *
 * @example
 * ```ts
 * import { load, scopeFromString } from '@the-hades-organization/strig';
 * import { PermissionClient } from '@the-hades-organization/strig/client';
 *
 * const strig = await load();
 * const client = new PermissionClient({
 *   url: '/strig/events',
 *   strig,
 *   engine: new strig.Engine(spec), // the same spec the server uses
 *   scopes: [scopeFromString('org:acme')],
 * }).connect();
 *
 * client.on('capabilities', () => {
 *   client.can('project.edit', scopeFromString('project:p1/org:acme')); // true or false, decided locally
 * });
 * ```
 */
export class PermissionClient<P extends string = string> {
  /** Endpoint given in the options. */
  readonly url: string | URL;
  /** Transport in use. */
  readonly transport: 'sse' | 'websocket';
  /** Scopes being watched. Use `watch` and `unwatch` to change them. */
  scopes: Resource[];
  /** The `load()` result given in the options. */
  readonly strig: Pick<Strig, 'Context'>;
  /** Engine that makes the local decisions. */
  readonly engine: Engine<string>;
  /** Extra headers sent with the SSE request. */
  readonly headers: Record<string, string>;
  /** `fetch` used for SSE. */
  readonly fetch: typeof fetch;
  /** WebSocket class used for the websocket transport. */
  readonly WebSocket: typeof WebSocket;
  /** First reconnect delay, in milliseconds. */
  readonly minDelay: number;
  /** Longest reconnect delay, in milliseconds. */
  readonly maxDelay: number;
  private entries = new Map<string, Entry>();
  private listeners = new Map<EventType, Set<Listener>>();
  private required?: string;
  private closed = true;
  private abort?: AbortController;
  private socket?: WebSocket;
  private readonly idleMs: number;
  private idleTimer?: ReturnType<typeof setTimeout>;
  private dropSocket?: () => void;
  /** Pending request for fresh capabilities after the server could not compute them. */
  private retryTimer?: ReturnType<typeof setTimeout>;
  private retryDelay: number;
  /** The SSE stream being opened to take the place of the current one, and the one ready to. */
  private opening?: AbortController;
  private replacement?: { abort: AbortController; read: () => Promise<void> };
  private stream = 0;
  private renewTimer?: ReturnType<typeof setTimeout>;
  /** Set when this client ends the connection itself (to watch another scope), so the entries stay. */
  private restarting = false;

  /** Builds the client without opening a connection; call `connect` for that. */
  constructor(options: PermissionClientOptions) {
    this.url = options.url;
    this.transport = options.transport ?? 'sse';
    this.scopes = [...(options.scopes ?? [])];
    this.strig = options.strig;
    this.engine = options.engine;
    this.headers = options.headers ?? {};
    this.fetch = options.fetch ?? globalThis.fetch.bind(globalThis);
    this.WebSocket = options.WebSocket ?? globalThis.WebSocket;
    this.minDelay = options.reconnectMinMs ?? 500;
    this.maxDelay = options.reconnectMaxMs ?? 10_000;
    this.retryDelay = this.minDelay;
    this.required = options.minRevision;
    this.idleMs = options.idleTimeoutMs ?? 60_000;
  }

  private touch(): void {
    if (this.idleTimer !== undefined) clearTimeout(this.idleTimer);
    this.idleTimer = undefined;
    if (this.closed || this.idleMs <= 0) return;
    this.idleTimer = setTimeout(() => {
      this.idleTimer = undefined;
      this.abort?.abort();
      this.dropSocket?.();
    }, this.idleMs);
    (this.idleTimer as { unref?: () => void }).unref?.();
  }

  /**
   * Asks again for the capabilities the server could not compute: the source may come back without any change to
   * announce. A `refresh` over WebSocket, a new stream over SSE, with a wait that doubles up to `reconnectMaxMs`. The
   * scopes that do have capabilities keep them, and keep hearing of revocations, all the way.
   */
  private retryLater(): void {
    if (this.retryTimer !== undefined) return;
    this.retryTimer = setTimeout(() => {
      this.retryTimer = undefined;
      if (this.closed) return;
      if (this.transport === 'sse') void this.replaceSse();
      else if (this.socket?.readyState === 1) this.socket.send(JSON.stringify({ type: 'refresh' }));
    }, this.retryDelay);
    (this.retryTimer as { unref?: () => void }).unref?.();
    this.retryDelay = Math.min(this.retryDelay * 2, this.maxDelay);
  }

  private cancelRetry(): void {
    if (this.retryTimer !== undefined) clearTimeout(this.retryTimer);
    this.retryTimer = undefined;
    this.opening?.abort();
    this.opening = undefined;
  }

  /** Opens another SSE stream and lets go of the current one only when the new one has spoken, so nothing is missed in between. */
  private async replaceSse(): Promise<void> {
    const abort = new AbortController();
    this.opening = abort;
    const timer = setTimeout(() => abort.abort(), Math.min(Math.max(this.maxDelay, 1000), REPLACE_TIMEOUT_MS));
    (timer as { unref?: () => void }).unref?.();
    const given = new Promise<never>((_, reject) => abort.signal.addEventListener('abort', () => reject(new Error('no answer')), { once: true }));
    given.catch(() => undefined);
    try {
      const response = await Promise.race([this.openSse(abort), given]);
      // What arrives before the exchange is kept, in order, for after it.
      const early: ServerMessage[] = [];
      let deliver = (message: ServerMessage): void => void early.push(message);
      let ended!: Promise<void>;
      const greeted = new Promise<void>((resolve) => {
        ended = readSse(response.body!, (message) => {
          deliver(message);
          resolve();
        });
      });
      ended.catch(() => undefined);
      await Promise.race([
        greeted,
        given,
        ended.then(() => {
          throw new Error('the stream ended');
        }),
      ]);
      if (this.opening !== abort) return abort.abort();
      this.opening = undefined;
      this.replacement = {
        abort,
        read: () => {
          deliver = (message) => this.handle(message);
          for (const message of early) this.handle(message);
          return ended;
        },
      };
      this.abort?.abort();
    } catch {
      // The current stream goes on; ask again later.
      abort.abort();
      if (this.opening !== abort) return;
      this.opening = undefined;
      this.retryLater();
    } finally {
      clearTimeout(timer);
    }
  }

  /** After a change of stream, a set the new one does not renew gets no more revocations: it is dropped after a while. */
  private expectRenewal(): void {
    this.stream += 1;
    if (this.renewTimer !== undefined) clearTimeout(this.renewTimer);
    this.renewTimer = undefined;
    if (this.entries.size === 0) return;
    this.renewTimer = setTimeout(() => {
      this.renewTimer = undefined;
      const old = [...this.entries].filter(([, entry]) => entry.stream !== this.stream);
      for (const [key] of old) this.entries.delete(key);
      if (old.length > 0) this.emit('error', new Error('capabilities not renewed after a reconnection'));
    }, this.maxDelay);
    (this.renewTimer as { unref?: () => void }).unref?.();
  }

  private restartSse(): void {
    this.cancelRetry();
    // It was opened for the scopes and the revision of before.
    this.replacement?.abort.abort();
    this.replacement = undefined;
    this.restarting = true;
    this.abort?.abort();
  }

  /**
   * Listens for an event and returns the function that removes the listener.
   *
   * `open` carries the server's `hello`; `capabilities` each set received; `change` each change that affects a
   * watched scope; `resync` the server asking to drop everything; `revision` a new required revision;
   * `error` a transport or server error; `disconnect` the end of one connection (the client then reconnects);
   * `close` the end of the client after `close()`.
   */
  on(type: 'open', listener: (message: HelloMessage) => void): () => void;
  /** Listens for each capability set the server sends. */
  on(type: 'capabilities', listener: (message: CapabilitiesMessage) => void): () => void;
  /** Listens for each change the server reports for a watched scope. */
  on(type: 'change', listener: (change: Change) => void): () => void;
  /** Listens for a resync request, a new required revision, the end of a connection or the end of the client. */
  on(type: 'resync' | 'revision' | 'disconnect' | 'close', listener: () => void): () => void;
  /** Listens for transport and server errors. They never throw out of the client. */
  on(type: 'error', listener: (error: Error) => void): () => void;
  /** Implementation signature of `on`. */
  on(type: EventType, listener: Listener): () => void {
    let set = this.listeners.get(type);
    if (!set) this.listeners.set(type, (set = new Set()));
    set.add(listener);
    return () => this.listeners.get(type)?.delete(listener);
  }

  private emit<T extends EventType>(type: T, payload: EventPayloads[T]): void {
    for (const listener of this.listeners.get(type) ?? []) (listener as (payload: EventPayloads[T]) => void)(payload);
  }

  /** Opens the connection and keeps it open, reconnecting after failures. Does nothing when already connected. */
  connect(): this {
    if (!this.closed) return this;
    this.closed = false;
    void this.loop();
    return this;
  }

  /**
   * Ends the connection and forgets the capabilities received: afterwards `can()` and `decide()`
   * deny until `connect()` is called again and the server has sent fresh ones. A closed client
   * cannot see revocations, so it must not answer from what it saw before.
   */
  close(): void {
    this.closed = true;
    this.entries.clear();
    this.cancelRetry();
    this.retryDelay = this.minDelay;
    if (this.renewTimer !== undefined) clearTimeout(this.renewTimer);
    this.renewTimer = undefined;
    this.replacement?.abort.abort();
    this.replacement = undefined;
    this.touch();
    this.abort?.abort();
    this.socket?.close();
  }

  /** Starts watching more scopes. Scopes already watched are ignored. Takes effect on the open connection. */
  watch(scopes: Resource[]): void {
    const fresh = scopes.filter((s) => !this.scopes.some((t) => sameScope(s, t)));
    if (!fresh.length) return;
    this.scopes.push(...fresh);
    this.resubscribe({ type: 'watch', scopes: fresh });
  }

  /** Stops watching scopes and drops their capabilities, so decisions under them deny. */
  unwatch(scopes: Resource[]): void {
    this.scopes = this.scopes.filter((s) => !scopes.some((t) => sameScope(s, t)));
    for (const scope of scopes) this.entries.delete(scopeToString(scope));
    this.resubscribe({ type: 'unwatch', scopes });
  }

  private resubscribe(message: { type: 'watch' | 'unwatch'; scopes: Resource[] }): void {
    if (this.closed) return;
    if (this.transport === 'websocket' && this.socket?.readyState === 1) this.socket.send(JSON.stringify(message));
    else if (this.transport === 'sse') this.restartSse();
  }

  /** The revision decisions must reach, when one is required. */
  get minRevision(): string | undefined {
    return this.required;
  }

  /**
   * Requires capabilities at `revision` or later (a write's revision, `scope@value`) and asks the
   * server for them. Decisions deny until they arrive; a lower revision than the current one is kept out.
   */
  requireRevision(revision: string): void {
    const current = this.required === undefined ? undefined : parseRevision(this.required);
    const next = parseRevision(revision);
    if (!next) throw new Error('revision must look like scope@value');
    if (current && current.scope === next.scope && current.value >= next.value) return;
    this.required = revision;
    this.emit('revision', undefined);
    const message = JSON.stringify({ type: 'refresh_at_least', revision });
    if (this.closed) return;
    if (this.transport === 'websocket' && this.socket?.readyState === 1) this.socket.send(message);
    else if (this.transport === 'sse') this.restartSse();
  }

  /** The revision the capabilities of `scope` were computed from, when the server sent one. */
  revision(scope: Resource): string | undefined {
    return this.entries.get(scopeToString(scope))?.revision;
  }

  /** `true` while a required revision is set and the capabilities that cover `resource` have not reached it. */
  behind(resource?: Resource): boolean {
    if (this.required === undefined) return false;
    const entries = [...this.entries.values()].filter((e) => resource === undefined || resourceWithin(resource, e.scope));
    return entries.length === 0 || entries.some((e) => revisionReached(this.required!, e.revision) !== 'yes');
  }

  /** The capability set received for exactly this scope, or `undefined` when none has arrived. */
  capabilities(scope: Resource): CapabilitySet | undefined {
    return this.entries.get(scopeToString(scope))?.set;
  }

  /** Local decision. Without capabilities of a scope that contains the resource, it denies. With `field`, it decides only that field. */
  decide(permission: PermissionArg<P>, resource: Resource, field?: string): Decision {
    const entry = [...this.entries.values()].find((e) => resourceWithin(resource, e.scope));
    if (!entry) return { effect: 'deny', reason: { kind: 'no_applicable_grant' }, warnings: ['no capabilities for the scope'] };
    if (this.required !== undefined) {
      const reached = revisionReached(this.required, entry.revision);
      if (reached !== 'yes') {
        return { effect: 'deny', reason: { kind: 'no_applicable_grant' }, warnings: [`revision_${reached === 'behind' ? 'not_reached' : reached === 'other_scope' ? 'scope_mismatch' : 'untracked'}`] };
      }
    }
    const request = { subject: entry.set.subject, permission, resource };
    return this.engine.decide(entry.context, field === undefined ? request : { ...request, field });
  }

  /** `true` only when `decide` allows. A missing capability set, a revision not reached or a deny all give `false`. */
  can(permission: PermissionArg<P>, resource: Resource, field?: string): boolean {
    return this.decide(permission, resource, field).effect === 'allow';
  }

  /**
   * The fields the subject can use, decided locally with the capabilities received (which
   * carry the grants' fields). Without capabilities of a scope that contains the resource, none.
   */
  allowedFields(permission: PermissionArg<P>, resource: Resource): FieldSet {
    const entry = [...this.entries.values()].find((e) => resourceWithin(resource, e.scope));
    if (!entry) return { kind: 'none' };
    if (this.required !== undefined && revisionReached(this.required, entry.revision) !== 'yes') return { kind: 'none' };
    return this.engine.allowedFields(entry.context, { subject: entry.set.subject, permission, resource });
  }

  private handle(message: ServerMessage): void {
    // A message that was already in flight when `close()` ran must not bring capabilities back.
    if (this.closed) return;
    this.touch();
    switch (message.type) {
      case 'hello':
        this.expectRenewal();
        return this.emit('open', message);
      case 'capabilities': {
        const context = new this.strig.Context();
        const set = message.set as CapabilitySet;
        context.loadCapabilities(set);
        this.entries.set(scopeToString(message.scope), { scope: message.scope, set, context, stream: this.stream, revision: message.revision });
        if (this.scopes.every((scope) => this.entries.has(scopeToString(scope)))) {
          this.cancelRetry();
          this.retryDelay = this.minDelay;
        }
        return this.emit('capabilities', message);
      }
      case 'change':
        return this.emit('change', message.change);
      case 'resync':
        this.entries.clear();
        return this.emit('resync', message);
      case 'error':
        // The message names no scope, so nothing held is known to be current any more: deny until fresh sets arrive.
        if (message.message === 'source_unavailable') {
          this.entries.clear();
          this.retryLater();
        }
        return this.emit('error', new Error(message.message));
      default:
        return undefined;
    }
  }

  private async loop(): Promise<void> {
    let delay = this.minDelay;
    while (!this.closed) {
      const started = Date.now();
      try {
        if (this.transport === 'websocket') await this.runWebSocket();
        else await this.runSse();
      } catch (error) {
        if (!this.closed && !this.replacement && (error as Error | undefined)?.name !== 'AbortError') this.emit('error', error as Error);
      }
      if (this.idleTimer !== undefined) clearTimeout(this.idleTimer);
      this.idleTimer = undefined;
      if (this.replacement && !this.closed) continue;
      this.cancelRetry();
      if (this.closed) break;
      // A connection that ended on its own (or went silent) leaves capabilities the server can no
      // longer revoke: drop them, so `can()` denies until the new connection has sent fresh ones.
      if (!this.restarting) this.entries.clear();
      this.restarting = false;
      this.emit('disconnect', undefined);
      if (Date.now() - started > this.maxDelay) delay = this.minDelay;
      await new Promise((resolve) => setTimeout(resolve, delay));
      delay = Math.min(delay * 2, this.maxDelay);
    }
    this.emit('close', undefined);
  }

  private async runSse(): Promise<void> {
    const ready = this.replacement;
    this.replacement = undefined;
    this.abort = ready?.abort ?? new AbortController();
    this.touch();
    if (ready) return ready.read();
    const response = await this.openSse(this.abort);
    await readSse(response.body!, (message) => this.handle(message));
  }

  private async openSse(abort: AbortController): Promise<Response> {
    const url = new URL(this.url, globalThis.location?.href);
    for (const scope of this.scopes) url.searchParams.append('scope', scopeToString(scope));
    if (this.required !== undefined) url.searchParams.set('min_revision', this.required);
    const response = await this.fetch(url, {
      headers: { accept: 'text/event-stream', ...this.headers },
      signal: abort.signal,
    });
    if (!response.ok || !response.body) throw new Error(`SSE responded ${response.status}`);
    return response;
  }

  private runWebSocket(): Promise<void> {
    return new Promise((resolve, reject) => {
      const socket = new this.WebSocket(String(this.url));
      this.socket = socket;
      this.dropSocket = () => {
        try {
          socket.close();
        } catch {
          // already closed
        }
        resolve();
      };
      this.touch();
      socket.onopen = () => {
        if (this.scopes.length) socket.send(JSON.stringify({ type: 'watch', scopes: this.scopes }));
        if (this.required !== undefined) socket.send(JSON.stringify({ type: 'refresh_at_least', revision: this.required }));
      };
      socket.onmessage = (event) => this.handle(JSON.parse(typeof event.data === 'string' ? event.data : String(event.data)) as ServerMessage);
      socket.onerror = (event) => reject((event as ErrorEvent | undefined)?.error ?? new Error('WebSocket error'));
      socket.onclose = () => resolve();
    });
  }
}
