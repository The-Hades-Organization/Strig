// Formats shared with the strig-sync crate: scope as text, change filter and SSE frame.

/** One step of a resource path: a kind and, when it names a single instance, its id. */
export interface Anchor {
  /** Kind of the step, for example `project`. */
  kind: string;
  /** Id of the instance. Absent when the step names the kind as a whole. */
  id?: string;
}

/** The thing a permission is checked on, also used as the scope of a watch. */
export interface Resource {
  /** Steps from the most specific to the broadest, as in `project:p1/org:acme`. */
  path: Anchor[];
  /** Attributes of the resource, read by grant conditions. */
  attrs?: Record<string, unknown>;
}

/** What a change touched. `resync` means readers may have missed changes and must reload everything. */
export type ChangeKind = 'grants' | 'tuples' | 'roles' | 'catalog' | 'custom' | 'resync';

/** A notice that stored data changed. Same JSON as `strig_sync::Change`. */
export interface Change {
  /** What the change touched. */
  kind: ChangeKind;
  /** Where the change applies; the `global` anchor applies everywhere. */
  scope: Anchor;
  /** When set, only the subject with this id is affected; absent means every subject. */
  subject?: string;
  /** Id of the changed record, when the publisher gives one. */
  id?: string;
  /** Id of the hub that published the change. `Hub.publish` fills it. */
  origin: string;
  /** Sequence number the originating hub gave the change, increasing per hub. `Hub.publish` fills it. */
  seq: number;
  /** Instant of the change in milliseconds UTC. `Hub.publish` fills it when it is `0`. */
  at: number;
  /** Revision the store gave the write, `scope@value`; absent from older nodes. */
  revision?: string;
}

/**
 * What the server sends: `hello` when the stream opens, `capabilities` for each watched scope, `change` for each
 * change that affects the session, `resync` when the client must drop what it has, `error` with a stable code
 * (`source_unavailable`, `scope_not_allowed`, `too_many_scopes`, `invalid_message`, `revision_not_reached`,
 * `revision_scope_mismatch`, `revision_untracked`) and `ping` as a heartbeat.
 */
export type ServerMessage =
  | { type: 'hello'; origin: string; subject?: string; version?: number }
  | {
      type: 'capabilities';
      scope: Resource;
      set: { subject: unknown; grants: unknown[]; withFields?: unknown[] };
      /** Revision of the data the set was computed from, `scope@value`. */
      revision?: string;
    }
  | { type: 'change'; change: Change }
  | { type: 'resync' }
  | { type: 'error'; message: string }
  | { type: 'ping' };

/** What a client sends over WebSocket: scopes to watch or stop watching, a refresh, or a refresh that waits for a revision. */
export type ClientMessage =
  | { type: 'watch'; scopes: Resource[] }
  | { type: 'unwatch'; scopes: Resource[] }
  | { type: 'refresh' }
  | { type: 'refresh_at_least'; revision: string };

/** Kind of the anchor that matches every scope. */
export const GLOBAL = 'global';

/** The protocol version this client and session speak; revisions arrived in 2. */
export const PROTOCOL_VERSION = 2;

/** How a revision compares with the one a decision requires. */
export type Reached = 'yes' | 'behind' | 'other_scope' | 'untracked';

/** Splits `scope@value` at the last `@`; `undefined` when it is not a revision. */
export function parseRevision(text: string): { scope: string; value: bigint } | undefined {
  const at = text.lastIndexOf('@');
  if (at <= 0) return undefined;
  const digits = text.slice(at + 1);
  if (!/^\d+$/.test(digits)) return undefined;
  return { scope: text.slice(0, at), value: BigInt(digits) };
}

/** Whether `have` reaches `required`. A missing or malformed `have` is `untracked`, never `yes`. */
export function revisionReached(required: string, have: string | undefined): Reached {
  const want = parseRevision(required);
  const got = have === undefined ? undefined : parseRevision(have);
  if (!want || !got) return 'untracked';
  if (want.scope !== got.scope) return 'other_scope';
  return got.value >= want.value ? 'yes' : 'behind';
}

/** `kind:id`, or just `kind` when the anchor has no id. */
export function anchorToString(anchor: Anchor): string {
  return anchor.id == null ? anchor.kind : `${anchor.kind}:${anchor.id}`;
}

/** `document:d1/project:p1/org:o1`, same as `strig_sync::scope_to_string`. */
export function scopeToString(scope: Resource): string {
  return scope.path.map(anchorToString).join('/');
}

/**
 * Parses `kind:id/kind:id` into a resource, the inverse of `scopeToString`. A segment without `:` is a kind with no
 * id, the id is everything after the first `:`, and empty segments are skipped.
 */
export function scopeFromString(text: string): Resource {
  const path = text
    .split('/')
    .filter(Boolean)
    .map((segment): Anchor => {
      const at = segment.indexOf(':');
      return at < 0 ? { kind: segment } : { kind: segment.slice(0, at), id: segment.slice(at + 1) };
    });
  return { path };
}

/** `true` when both anchors have the same kind and the same id (a missing id equals a missing id). */
export function sameAnchor(a: Anchor, b: Anchor): boolean {
  return a.kind === b.kind && (a.id ?? null) === (b.id ?? null);
}

/** `true` when `anchor` is the `global` anchor or one of the steps of the resource path. */
export function resourceContains(resource: Resource, anchor: Anchor): boolean {
  return anchor.kind === GLOBAL || resource.path.some((a) => sameAnchor(a, anchor));
}

/** Same rule as `Change::affects` in Rust. */
export function changeAffects(change: Change, subjectId: string | null, scope: Resource): boolean {
  if (change.kind === 'resync') return true;
  if (change.subject != null && change.subject !== subjectId) return false;
  return resourceContains(scope, change.scope);
}

/** The resource is under the scope: the scope's main step appears in the resource's path. */
export function resourceWithin(resource: Resource, scope: Resource): boolean {
  const primary = scope.path[0];
  return primary === undefined || resourceContains(resource, primary);
}

/** Formats a message as one SSE frame: `event: <type>`, a `data:` line with the JSON, and a blank line. */
export function encodeSse(message: ServerMessage): string {
  return `event: ${message.type}\ndata: ${JSON.stringify(message)}\n\n`;
}

/** Reads an SSE byte stream and calls `onMessage` with each JSON message. */
export async function readSse(body: ReadableStream<Uint8Array>, onMessage: (message: ServerMessage) => void): Promise<void> {
  const reader = body.getReader();
  const decoder = new TextDecoder();
  let buffer = '';
  for (;;) {
    const { value, done } = await reader.read();
    if (done) return;
    buffer += decoder.decode(value, { stream: true }).replace(/\r\n?/g, '\n');
    let end: number;
    while ((end = buffer.indexOf('\n\n')) >= 0) {
      const block = buffer.slice(0, end);
      buffer = buffer.slice(end + 2);
      const data = block
        .split('\n')
        .filter((line) => line.startsWith('data:'))
        .map((line) => line.slice(5).replace(/^ /, ''))
        .join('\n');
      if (data) onMessage(JSON.parse(data) as ServerMessage);
    }
  }
}
export * from './fields.js';
