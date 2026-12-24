// Persistence in a single JSON file, for systems with neither Postgres nor Redis: the grants and the role
// assignments live in `{ version, grants, roles }`, plus `rolesByKind` for subjects that are not users. Node and Bun only (it uses `node:fs`); import it from
// `@the-hades-organization/strig/store`.
//
// Writes are atomic (temp file in the same directory, fsync, rename) and serialised: by a promise queue between
// calls of one process and by a lock file (`<file>.lock`, created with `O_EXCL`) between processes. Every
// mutation re-reads the file under the lock, so two processes never overwrite each other. A file that is missing,
// corrupt or of an unknown version is an error on load; the store never starts empty on its own.
import { AsyncLocalStorage } from 'node:async_hooks';
import { randomBytes } from 'node:crypto';
import { closeSync, existsSync, fsyncSync, openSync, watch as fsWatch } from 'node:fs';
import type { FSWatcher } from 'node:fs';
import { open, readFile, rename, stat, unlink, writeFile } from 'node:fs/promises';
import { hostname } from 'node:os';
import { basename, dirname, resolve } from 'node:path';
import { PendingStoreError, RecertStoreError, checkRecertUpdate, checkReopen } from './approvals.js';
import type { Approvals, DecideOptions, PendingStore, RecertStore } from './approvals.js';
import type { ApplyInput, ApplyResult, Campaign, Grant, PendingRequest, ResolveResult, RoleAssignment, RoleDelta, Subject } from './index.js';

/**
 * The version of a file whose roles all belong to users. A file that holds roles of another kind of subject
 * (`StoreData.rolesByKind`) is written as version 2, so that a release that does not know the field refuses the file
 * instead of dropping those roles. The store reads both.
 */
export const STORE_VERSION = 1;

const STORE_VERSION_KINDS = 2;
const USER = 'user';

/** Why `JsonFileStore` refused or failed a call. */
export type StoreErrorCode =
  /** The file does not exist and `createIfMissing` is off. */
  | 'STORE_NOT_FOUND'
  /** The file is not valid JSON or does not have the expected shape. */
  | 'STORE_CORRUPT'
  /** The file declares a version this release does not know. */
  | 'STORE_VERSION'
  /** The lock file could not be taken within `lockTimeoutMs`. */
  | 'STORE_LOCK_TIMEOUT'
  /** The change was refused before touching the file (an unknown grant id, a duplicate id). */
  | 'STORE_INVALID';

/** Thrown by `JsonFileStore` when the file or a change cannot be accepted. */
export class JsonStoreError extends Error {
  /** The reason; match on it, not on the message. */
  readonly code: StoreErrorCode;

  /** Builds the error with `code`; `options.cause` keeps the underlying error. */
  constructor(code: StoreErrorCode, message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = 'JsonStoreError';
    this.code = code;
  }
}

/** What the file holds. */
export interface StoreData {
  /** The file format version: {@link STORE_VERSION}, or 2 when `rolesByKind` is present. */
  version: number;
  /** Every grant, with unique ids. */
  grants: Grant[];
  /** The role assignments of the subjects of kind `user`, by id; one with none has no entry. */
  roles: Record<string, RoleAssignment[]>;
  /** The role assignments of the subjects of any other kind, by kind and then by id. Absent when there is none. */
  rolesByKind?: Record<string, Record<string, RoleAssignment[]>>;
  /** Requests of the approval flow (`@the-hades-organization/strig/approvals`). Absent in a file that never held one; the version stays 1. */
  pending?: PendingRequest[];
  /** Campaigns of the recertification flow. Absent in a file that never held one; the version stays 1. */
  recert?: Campaign[];
}

/** Options of {@link JsonFileStore}. */
export interface JsonFileStoreOptions {
  /** The file. It is resolved to an absolute path; the lock file is `<path>.lock`. */
  path: string;
  /** Create the file with no grants and no roles when it does not exist. Off by default: a missing file is `STORE_NOT_FOUND`. */
  createIfMissing?: boolean;
  /** A lock older than this is taken over. Default 30000. */
  lockStaleMs?: number;
  /** How long a write waits for the lock. Default 5000. */
  lockTimeoutMs?: number;
  /** Test hook: runs after the temp file is written and synced, before the rename. A throw leaves the file as it was. */
  beforeRename?: () => void | Promise<void>;
}

/** What `apply` takes: an `ApplyInput` without `current`, because the store supplies the grants it holds. */
export type ApplyMutation = Omit<ApplyInput, 'current'>;

/** The `apply` of the engine; the store only needs this one method. */
export interface Governance {
  /** Judges a change over `input.current` and returns the grants to keep; a refusal changes nothing. */
  apply(input: ApplyInput): ApplyResult;
}

const wait = (ms: number) => new Promise<void>((done) => setTimeout(done, ms));
const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

/** Who holds roles: a user by id, or any subject by kind and id. */
type Holder = string | Pick<Subject, 'kind' | 'id'>;

// Ids and kinds are free text, `constructor` and `__proto__` included: only own keys count, and a write makes one.
const own = <T>(record: Record<string, T> | undefined, key: string): T | undefined =>
  record && Object.hasOwn(record, key) ? record[key] : undefined;
const setOwn = <T>(record: Record<string, T>, key: string, value: T): void => {
  Object.defineProperty(record, key, { value, writable: true, enumerable: true, configurable: true });
};

const holderOf = (who: Holder): Pick<Subject, 'kind' | 'id'> => (typeof who === 'string' ? { kind: USER, id: who } : who);

/** The assignments held for `who`, by kind and id; `undefined` when the file has no entry. */
function assignmentsOf(data: StoreData, who: Holder): RoleAssignment[] | undefined {
  const { kind, id } = holderOf(who);
  if (id === undefined) return undefined;
  return own(kind === USER ? data.roles : own(data.rolesByKind, kind), id);
}

/** Replaces the assignments of `who`; an empty list drops the entry. */
function putAssignments(data: StoreData, who: Holder, list: RoleAssignment[]): void {
  const { kind, id } = holderOf(who);
  if (typeof kind !== 'string' || typeof id !== 'string') {
    throw new JsonStoreError('STORE_INVALID', 'roles are kept for a user id or for a subject with a kind and an id');
  }
  const byKind = data.rolesByKind ?? {};
  const byId = kind === USER ? data.roles : (own(byKind, kind) ?? {});
  if (list.length === 0) delete byId[id];
  else setOwn(byId, id, list);
  if (kind === USER) return;
  if (Object.keys(byId).length === 0) delete byKind[kind];
  else setOwn(byKind, kind, byId);
  if (Object.keys(byKind).length === 0) {
    delete data.rolesByKind;
    data.version = STORE_VERSION;
  } else {
    data.rolesByKind = byKind;
    data.version = STORE_VERSION_KINDS;
  }
}

function parse(path: string, text: string): StoreData {
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch (cause) {
    throw new JsonStoreError('STORE_CORRUPT', `${path} is not valid JSON; fix or restore it, the store will not start empty`, { cause });
  }
  const corrupt = (why: string) => new JsonStoreError('STORE_CORRUPT', `${path}: ${why}`);
  if (!isObject(raw)) throw corrupt('the top level must be an object');
  if (raw.version !== STORE_VERSION && raw.version !== STORE_VERSION_KINDS) {
    throw new JsonStoreError(
      'STORE_VERSION',
      `${path} has version ${JSON.stringify(raw.version)}; this release reads versions ${STORE_VERSION} and ${STORE_VERSION_KINDS}`,
    );
  }
  if (!Array.isArray(raw.grants)) throw corrupt('`grants` must be an array');
  const ids = new Set<string>();
  for (const grant of raw.grants) {
    if (!isObject(grant) || typeof grant.id !== 'string' || grant.id === '') throw corrupt('every grant needs a string `id`');
    if (ids.has(grant.id)) throw corrupt(`grant id "${grant.id}" appears twice`);
    ids.add(grant.id);
  }
  const checkRoles = (field: string, roles: unknown): void => {
    if (!isObject(roles)) throw corrupt(`\`${field}\` must be an object`);
    for (const [subject, list] of Object.entries(roles)) {
      if (!Array.isArray(list) || list.some((a) => !isObject(a) || typeof a.role !== 'string')) {
        throw corrupt(`${field} of "${subject}" must be an array of assignments with a string \`role\``);
      }
    }
  };
  checkRoles('roles', raw.roles);
  const data: StoreData = { version: STORE_VERSION, grants: raw.grants as Grant[], roles: raw.roles as Record<string, RoleAssignment[]> };
  if (raw.rolesByKind !== undefined) {
    if (!isObject(raw.rolesByKind)) throw corrupt('`rolesByKind` must be an object');
    if (Object.hasOwn(raw.rolesByKind, USER)) throw corrupt('the roles of users go in `roles`, not in `rolesByKind`');
    for (const [kind, roles] of Object.entries(raw.rolesByKind)) checkRoles(`rolesByKind.${kind}`, roles);
    data.rolesByKind = raw.rolesByKind as Record<string, Record<string, RoleAssignment[]>>;
    data.version = STORE_VERSION_KINDS;
  }
  if (raw.pending !== undefined) {
    if (!Array.isArray(raw.pending)) throw corrupt('`pending` must be an array');
    const taken = new Set<string>();
    for (const request of raw.pending) {
      if (!isObject(request) || typeof request.id !== 'string' || request.id === '' || !isObject(request.status)) {
        throw corrupt('every pending request needs a string `id` and a `status`');
      }
      if (taken.has(request.id)) throw corrupt(`pending request "${request.id}" appears twice`);
      taken.add(request.id);
    }
    data.pending = raw.pending as PendingRequest[];
  }
  if (raw.recert !== undefined) {
    if (!Array.isArray(raw.recert)) throw corrupt('`recert` must be an array');
    const taken = new Set<string>();
    for (const campaign of raw.recert) {
      if (!isObject(campaign) || typeof campaign.id !== 'string' || campaign.id === '' || !isObject(campaign.status) || !Array.isArray(campaign.items)) {
        throw corrupt('every campaign needs a string `id`, a `status` and `items`');
      }
      if (taken.has(campaign.id)) throw corrupt(`campaign "${campaign.id}" appears twice`);
      taken.add(campaign.id);
    }
    data.recert = raw.recert as Campaign[];
  }
  return data;
}

const sameAssignment = (a: RoleAssignment, b: RoleAssignment): boolean =>
  a.role === b.role &&
  (a.scope?.kind ?? null) === (b.scope?.kind ?? null) &&
  (a.scope?.id ?? null) === (b.scope?.id ?? null) &&
  (a.validFrom ?? null) === (b.validFrom ?? null) &&
  (a.validUntil ?? null) === (b.validUntil ?? null);

/**
 * One approval under the lock. The decision and its grants wait in `data` and reach the file together. Any other change
 * made meanwhile (a listener, the application's own store wrapper) is written at once, without the undecided part.
 */
interface Step {
  /** The request being decided. */
  id: string;
  /** What the file holds. */
  file: StoreData;
  /** The file plus the decision that waits. */
  data: StoreData;
  /** `data` holds a decision that has not reached the file. */
  dirty: boolean;
  /** The decision was written, or given up: nothing waits any more. */
  decided: boolean;
  /** The writes of the step, one after the other. */
  writes: Promise<unknown>;
  /** Off once the lock is released: work that outlives the step takes the lock like any other. */
  open: boolean;
}

/** A text equal for equal data: the engine gives grants back with their keys in another order and without the empty ones. */
const sameText = (value: unknown): string =>
  JSON.stringify(value, (_key, v: unknown) =>
    isObject(v) ? Object.fromEntries(Object.entries(v).filter(([, x]) => x !== null).sort(([a], [b]) => (a < b ? -1 : 1))) : v,
  );

/** Applies to `data` what changed from `before` to `after`, leaving alone what was written to the other grants meanwhile. */
function applyGrantChange(data: StoreData, before: Grant[], after: Grant[]): void {
  const old = new Map(before.map((g) => [g.id, sameText(g)]));
  const next = new Map(after.map((g) => [g.id, g]));
  const held = new Set(data.grants.map((g) => g.id));
  data.grants = data.grants
    .filter((g) => !old.has(g.id) || next.has(g.id))
    .map((g) => {
      const given = next.get(g.id);
      return given && old.get(g.id) !== sameText(given) ? structuredClone(given) : g;
    });
  for (const g of after) {
    if (old.has(g.id)) continue;
    if (held.has(g.id)) throw new JsonStoreError('STORE_INVALID', `grant "${g.id}" was written meanwhile`);
    data.grants.push(structuredClone(g));
  }
}

function mutationSubjects(mutation: ApplyInput['mutation']): Subject[] {
  if ('assign_role' in mutation) return [mutation.assign_role.subject];
  if ('revoke_role' in mutation) return [mutation.revoke_role.subject];
  return [];
}

function roleDeltaOf(mutation: ApplyInput['mutation']): RoleDelta | undefined {
  const assigned = 'assign_role' in mutation;
  const change = assigned ? mutation.assign_role : 'revoke_role' in mutation ? mutation.revoke_role : undefined;
  if (!change || change.subject.id === undefined) return undefined;
  return { subjectKind: change.subject.kind, subjectId: change.subject.id, role: change.role, assigned };
}

/** Gives or takes the one assignment over what `data` holds, leaving the other assignments of the subject as they are. */
function applyRoleDelta(data: StoreData, delta: RoleDelta): void {
  if (delta.subjectId === undefined) return;
  const who = { kind: delta.subjectKind, id: delta.subjectId };
  const list = assignmentsOf(data, who) ?? [];
  const next = delta.assigned
    ? list.some((r) => sameAssignment(r, delta.role)) ? list : [...list, structuredClone(delta.role)]
    : list.filter((r) => !sameAssignment(r, delta.role));
  putAssignments(data, who, next);
}

/**
 * Grants, role assignments and approval state in one JSON file, for systems with neither Postgres nor Redis.
 *
 * Reads come from a snapshot taken by `load()` and refreshed after every write of this store, every `reload()` and,
 * with `watch()`, every outside change. Writes re-read the file under the lock, so two processes never overwrite each
 * other. A missing, corrupt or unknown-version file throws `JsonStoreError`; the store never starts empty on its own.
 * Reading before `load()` throws.
 *
 * @example
 * ```ts
 * import { openJsonStore } from '@the-hades-organization/strig/store';
 *
 * const store = await openJsonStore({ path: './grants.json', createIfMissing: true });
 * await store.addGrant({ id: 'g1', subject: { kind: 'role', id: 'member' }, permission: 'project.view', target: { kind: 'project' }, effect: 'allow' });
 * await store.assignRole('ana', { role: 'member' });
 * const ctx = new Context({ grants: store.grants() });
 * ```
 */
export class JsonFileStore {
  /** The absolute path of the file. */
  readonly path: string;
  private readonly lockPath: string;
  private readonly options: Required<Pick<JsonFileStoreOptions, 'lockStaleMs' | 'lockTimeoutMs'>> & JsonFileStoreOptions;
  private data: StoreData | undefined;
  private queue: Promise<unknown> = Promise.resolve();
  // Set while a call holds the lock for a whole read-decide-write step (`approvePending`): what it runs
  // re-enters `serial`, `lock` and `mutate` without waiting on itself (see `Step`).
  private readonly steps = new AsyncLocalStorage<Step>();
  private readonly listeners = new Set<(data: StoreData) => void>();
  private readonly errorListeners = new Set<(error: unknown) => void>();
  private watcher: FSWatcher | undefined;
  private debounce: ReturnType<typeof setTimeout> | undefined;

  /** Prepares the store; it reads nothing until `load()`. */
  constructor(options: JsonFileStoreOptions) {
    this.path = resolve(options.path);
    this.lockPath = `${this.path}.lock`;
    this.options = { lockStaleMs: 30_000, lockTimeoutMs: 5_000, ...options };
  }

  /** Reads the file. Throws `JsonStoreError` when it is missing (without `createIfMissing`), corrupt or of another version. */
  async load(): Promise<this> {
    await this.serial(async () => {
      this.remember(await this.readFresh());
    });
    return this;
  }

  /**
   * Reads the file again and replaces the snapshot, after an edit made outside this store. A failure throws and
   * keeps the snapshot that was loaded: a bad file never empties the store.
   */
  async reload(): Promise<StoreData> {
    const next = await this.serial(() => this.readFresh());
    this.remember(next);
    for (const listener of [...this.listeners]) listener(this.snapshot());
    return this.snapshot();
  }

  /**
   * Reloads when the file changes (another process, an editor). The directory is watched, not the file, because
   * the atomic rename replaces the inode. A failed reload keeps the last good snapshot and goes to `onError`.
   */
  watch(debounceMs = 50): () => void {
    if (this.watcher) return () => this.unwatch();
    const name = basename(this.path);
    this.watcher = fsWatch(dirname(this.path), (_event, file) => {
      if (file !== null && file !== name) return;
      clearTimeout(this.debounce);
      this.debounce = setTimeout(() => {
        this.reload().catch((error: unknown) => {
          for (const listener of [...this.errorListeners]) listener(error);
        });
      }, debounceMs);
    });
    this.watcher.unref?.();
    return () => this.unwatch();
  }

  /** Stops watching the file. Does nothing when `watch()` is not active. */
  unwatch(): void {
    clearTimeout(this.debounce);
    this.watcher?.close();
    this.watcher = undefined;
  }

  /** Called after every reload and every write made by this store. */
  onChange(listener: (data: StoreData) => void): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  /** Called when the watcher could not reload. */
  onError(listener: (error: unknown) => void): () => void {
    this.errorListeners.add(listener);
    return () => this.errorListeners.delete(listener);
  }

  /** A copy of the grants in the snapshot. Throws before `load()`. */
  grants(): Grant[] {
    return structuredClone(this.loaded().grants);
  }

  /** The `loadGrants` of `engineProvider`: `engineProvider({ engine, Context, loadGrants: store.loadGrants })`. Every grant; filtering is the engine's job. */
  loadGrants = (): Grant[] => this.grants();

  /** A copy of the assignments held by a user (a string is a user id) or by any subject (kind and id); an empty list when it has none. */
  rolesOf(subject: string | Pick<Subject, 'kind' | 'id'>): RoleAssignment[] {
    return structuredClone(assignmentsOf(this.loaded(), subject) ?? []);
  }

  /** `base` with the assignments the file holds for its kind and id; the ones `base` already carries are kept. */
  subject(base: Subject): Subject {
    const stored = this.rolesOf(base);
    const roles = [...(base.roles ?? [])];
    for (const assignment of stored) if (!roles.some((r) => sameAssignment(r, assignment))) roles.push(assignment);
    return roles.length === 0 ? base : { ...base, roles };
  }

  /** A copy of everything in the snapshot. */
  snapshot(): StoreData {
    return structuredClone(this.loaded());
  }

  /** Adds the grant. Throws `STORE_INVALID` when its id exists. */
  async addGrant(grant: Grant): Promise<void> {
    await this.mutate((data) => {
      if (data.grants.some((g) => g.id === grant.id)) throw new JsonStoreError('STORE_INVALID', `grant "${grant.id}" already exists`);
      data.grants.push(structuredClone(grant));
    });
  }

  /** Replaces the grant with the same id. Throws `STORE_INVALID` when there is none. */
  async updateGrant(grant: Grant): Promise<void> {
    await this.mutate((data) => {
      const at = data.grants.findIndex((g) => g.id === grant.id);
      if (at < 0) throw new JsonStoreError('STORE_INVALID', `grant "${grant.id}" does not exist`);
      data.grants[at] = structuredClone(grant);
    });
  }

  /** The requests of the approval flow, kept in the same file: `new Approvals(engine, store.pendingStore, options)`. */
  readonly pendingStore: PendingStore = {
    get: async (id) => structuredClone((await this.fresh()).pending?.find((r) => r.id === id)),
    put: (request) =>
      this.mutate((data) => {
        const all = (data.pending ??= []);
        if (all.some((r) => r.id === request.id)) throw new PendingStoreError('PENDING_DUPLICATE', `request "${request.id}" already exists`);
        all.push(structuredClone(request));
      }),
    update: (request) =>
      this.mutate((data) => {
        const at = (data.pending ?? []).findIndex((r) => r.id === request.id);
        const stored = data.pending?.[at];
        if (!stored) throw new PendingStoreError('PENDING_UNKNOWN', `request "${request.id}" does not exist`);
        if (stored.status.state !== 'pending') throw new PendingStoreError('PENDING_NOT_PENDING', `request "${request.id}" is no longer pending`);
        (data.pending as PendingRequest[])[at] = structuredClone(request);
      }, request.id),
    annotate: (request) =>
      this.mutate((data) => {
        const at = (data.pending ?? []).findIndex((r) => r.id === request.id);
        const stored = data.pending?.[at];
        if (!stored) throw new PendingStoreError('PENDING_UNKNOWN', `request "${request.id}" does not exist`);
        if (stored.status.state !== request.status.state) throw new PendingStoreError('PENDING_NOT_PENDING', `request "${request.id}" was decided differently`);
        (data.pending as PendingRequest[])[at] = structuredClone(request);
      }, request.id),
    reopen: (decided, pending) =>
      this.mutate((data) => {
        const at = (data.pending ?? []).findIndex((r) => r.id === decided.id);
        checkReopen(data.pending?.[at], decided);
        (data.pending as PendingRequest[])[at] = structuredClone(pending);
      }, decided.id),
    retract: (request) =>
      this.mutate((data) => {
        checkReopen(data.pending?.find((r) => r.id === request.id), request);
        data.pending = (data.pending ?? []).filter((r) => r.id !== request.id);
      }),
    list: async () =>
      structuredClone([...((await this.fresh()).pending ?? [])].sort((a, b) => a.requestedAt - b.requestedAt || (a.id < b.id ? -1 : 1))),
  };

  /** The campaigns of the recertification flow, kept in the same file: `new Recertifications(engine, store.recertStore, options)`. */
  readonly recertStore: RecertStore = {
    get: async (id) => structuredClone((await this.fresh()).recert?.find((c) => c.id === id)),
    put: (campaign) =>
      this.mutate((data) => {
        const all = (data.recert ??= []);
        if (all.some((c) => c.id === campaign.id)) throw new RecertStoreError('RECERT_DUPLICATE', `campaign "${campaign.id}" already exists`);
        all.push(structuredClone(campaign));
      }),
    update: (campaign) =>
      this.mutate((data) => {
        const at = (data.recert ?? []).findIndex((c) => c.id === campaign.id);
        checkRecertUpdate(data.recert?.[at], campaign);
        (data.recert as Campaign[])[at] = structuredClone(campaign);
      }),
    list: async () =>
      structuredClone([...((await this.fresh()).recert ?? [])].sort((a, b) => a.openedAt - b.openedAt || (a.id < b.id ? -1 : 1))),
  };

  /**
   * Approves a pending request over the grants the file holds right now. The grants (and, in a role change, the
   * assignments) and the decision reach the file in one write, so a failed write leaves the request pending. What an
   * `onChange` listener writes meanwhile is a write of its own: it succeeds or fails by itself.
   */
  async approvePending(approvals: Approvals, id: string, approver: Subject, options: Omit<DecideOptions, 'persist'> = {}): Promise<ResolveResult> {
    // The whole step runs under the lock: the grants and the roles the decision judges are the ones the write changes.
    return this.serial(async () => {
      const release = await this.lock();
      try {
        const data = await this.readFresh(true);
        this.data = data;
        const step: Step = { id, file: data, data, dirty: false, decided: false, writes: Promise.resolve(), open: true };
        try {
          return await this.steps.run(step, async () => {
            const request = await approvals.store.get(id);
            // Whoever the change lands on has exactly the roles the file holds. The actor and the approver keep the roles
            // they come with when the file holds none for them (they may be identified elsewhere).
            const targets = request ? mutationSubjects(request.mutation).map((s) => this.storedSubject(data, s)) : [];
            const others = [approver, ...(request ? [request.actor] : [])].map((s) => (assignmentsOf(data, s) ? this.storedSubject(data, s) : s));
            const result = await approvals.approve(id, approver, structuredClone(data.grants), {
              ...options,
              subjects: [...targets, ...others],
              persist: async (accepted) => {
                const draft = structuredClone(step.data);
                if (accepted.grants) applyGrantChange(draft, data.grants, accepted.grants);
                if (accepted.roleDelta) applyRoleDelta(draft, accepted.roleDelta);
                step.data = draft;
                step.dirty = true;
                // Here and not at the end: `approvals` puts the request back to pending when this write fails.
                await this.flush(step);
              },
            });
            await this.flush(step);
            return result;
          });
        } finally {
          // After a failure the decision that waited is dropped. Writes already under way finish under the lock.
          step.decided = true;
          for (let last; last !== step.writes; ) {
            last = step.writes;
            await last;
          }
          step.open = false;
        }
      } finally {
        await release();
      }
    });
  }

  /** `subject` with the assignments the file holds for it, and no others. */
  private storedSubject(data: StoreData, subject: Subject): Subject {
    return { ...subject, roles: structuredClone(assignmentsOf(data, subject) ?? []) };
  }

  private async fresh(): Promise<StoreData> {
    const data = await this.serial(() => this.readFresh());
    this.remember(data);
    return data;
  }

  private step(): Step | undefined {
    const step = this.steps.getStore();
    return step?.open ? step : undefined;
  }

  /** Keeps what was read as the snapshot, unless it is a draft that has not reached the file. */
  private remember(data: StoreData): void {
    if (!this.step()) this.data = data;
  }

  private queued<T>(step: Step, task: () => Promise<T>): Promise<T> {
    const run = step.writes.then(task);
    step.writes = run.catch(() => undefined);
    return run;
  }

  /** Writes the decision that waits, if there is one. */
  private flush(step: Step): Promise<void> {
    return this.queued(step, async () => {
      if (!step.dirty) return;
      const next = step.data;
      await this.write(next);
      step.file = next;
      step.dirty = false;
      step.decided = true;
      this.announce(next);
    });
  }

  /** Writes a change that is not part of the decision, and repeats it over the decision that waits. */
  private async writeThrough(step: Step, next: StoreData, repeat: (draft: StoreData) => unknown): Promise<void> {
    await this.write(next);
    step.file = next;
    const draft = structuredClone(step.dirty ? step.data : next);
    if (step.dirty) {
      try {
        repeat(draft);
      } catch {
        // The decision already did it, or undid what it needs.
      }
    }
    step.data = draft;
    this.announce(next);
  }

  /** `commit` inside a step: the write is done, so a listener that throws does not turn it into a failure. */
  private announce(data: StoreData): void {
    try {
      this.commit(data);
    } catch (error) {
      for (const listener of [...this.errorListeners]) listener(error);
    }
  }

  /** Whether the grant existed. */
  async removeGrant(id: string): Promise<boolean> {
    return this.edit((data) => {
      const before = data.grants.length;
      data.grants = data.grants.filter((g) => g.id !== id);
      return data.grants.length < before;
    });
  }

  /** Adds the assignment to a user (a string is a user id) or to any subject (kind and id); the same one twice changes nothing. */
  async assignRole(subject: string | Pick<Subject, 'kind' | 'id'>, assignment: RoleAssignment): Promise<void> {
    await this.mutate((data) => {
      const list = assignmentsOf(data, subject) ?? [];
      if (list.some((a) => sameAssignment(a, assignment))) return false;
      putAssignments(data, subject, [...list, structuredClone(assignment)]);
    });
  }

  /** Whether the assignment existed; a string is a user id. A subject left with no assignment is dropped from the file. */
  async revokeRole(subject: string | Pick<Subject, 'kind' | 'id'>, assignment: RoleAssignment): Promise<boolean> {
    return this.edit((data) => {
      const list = assignmentsOf(data, subject) ?? [];
      const kept = list.filter((a) => !sameAssignment(a, assignment));
      if (kept.length === list.length) return false;
      putAssignments(data, subject, kept);
      return true;
    });
  }

  /** Replaces every assignment of the subject (a string is a user id); an empty list drops it. */
  async setRoles(subject: string | Pick<Subject, 'kind' | 'id'>, assignments: RoleAssignment[]): Promise<void> {
    await this.mutate((data) => putAssignments(data, subject, structuredClone(assignments)));
  }

  /**
   * Runs the engine's `apply` over the grants the file holds right now and, when the change is accepted, persists
   * the result in the same locked write. A refusal writes nothing and comes back as the engine returned it.
   * A role change is judged against the assignments the file holds, not the ones `mutation.subject` carries.
   */
  async apply(governance: Governance, input: ApplyMutation): Promise<ApplyResult> {
    const judge = (data: StoreData): ApplyResult => {
      const mutation = this.withStoredRoles(data, input.mutation);
      const result = governance.apply({ ...input, mutation, current: structuredClone(data.grants) });
      if (!result.ok) return result;
      if (result.grants) data.grants = result.grants;
      const delta = roleDeltaOf(mutation);
      if (delta) applyRoleDelta(data, delta);
      return result;
    };
    const step = this.step();
    if (step) {
      return this.queued(step, async () => {
        const next = structuredClone(step.file);
        const result = judge(next);
        if (!result.ok) return result;
        const before = step.file.grants;
        await this.writeThrough(step, next, (draft) => {
          applyGrantChange(draft, before, next.grants);
          const delta = roleDeltaOf(input.mutation);
          if (delta) applyRoleDelta(draft, delta);
        });
        return result;
      });
    }
    return this.serial(async () => {
      const release = await this.lock();
      try {
        const data = await this.readFresh(true);
        const result = judge(data);
        if (!result.ok) {
          this.data = data;
          return result;
        }
        await this.write(data);
        this.commit(data);
        return result;
      } finally {
        await release();
      }
    });
  }

  private withStoredRoles(data: StoreData, mutation: ApplyInput['mutation']): ApplyInput['mutation'] {
    const change = 'assign_role' in mutation ? mutation.assign_role : 'revoke_role' in mutation ? mutation.revoke_role : undefined;
    if (!change || change.subject.id === undefined) return mutation;
    const subject = this.storedSubject(data, change.subject);
    return 'assign_role' in mutation
      ? { assign_role: { ...mutation.assign_role, subject } }
      : { revoke_role: { ...(mutation as { revoke_role: { subject: Subject; role: RoleAssignment } }).revoke_role, subject } };
  }

  private loaded(): StoreData {
    if (!this.data) throw new Error('JsonFileStore: call load() before reading');
    return this.data;
  }

  private serial<T>(task: () => Promise<T>): Promise<T> {
    if (this.step()) return task();
    const run = this.queue.then(task, task);
    this.queue = run.catch(() => undefined);
    return run;
  }

  /**
   * One change over what the file holds, and whether there was anything to write. It resolves once the file has it. Only a
   * change to the request under decision (`requestId`) waits, inside `approvePending`, to be written with the grants.
   */
  private async edit(change: (data: StoreData) => boolean | void, requestId?: string): Promise<boolean> {
    const step = this.step();
    if (step && requestId === step.id && !step.decided) {
      const draft = structuredClone(step.data);
      if (change(draft) === false) return false;
      step.data = draft;
      step.dirty = true;
      return true;
    }
    if (step) {
      return this.queued(step, async () => {
        const next = structuredClone(step.file);
        if (change(next) === false) return false;
        await this.writeThrough(step, next, change);
        return true;
      });
    }
    return this.serial(async () => {
      const release = await this.lock();
      try {
        const data = await this.readFresh(true);
        if (change(data) === false) {
          this.data = data;
          return false;
        }
        await this.write(data);
        this.commit(data);
        return true;
      } finally {
        await release();
      }
    });
  }

  private async mutate(change: (data: StoreData) => boolean | void, requestId?: string): Promise<void> {
    await this.edit(change, requestId);
  }

  private commit(data: StoreData): void {
    this.data = data;
    for (const listener of [...this.listeners]) listener(this.snapshot());
  }

  private async readFresh(lockHeld = false): Promise<StoreData> {
    const step = this.step();
    if (step) return structuredClone(step.data);
    let text: string;
    try {
      text = await readFile(this.path, 'utf8');
    } catch (cause) {
      if ((cause as NodeJS.ErrnoException).code !== 'ENOENT') throw cause;
      if (!this.options.createIfMissing) {
        throw new JsonStoreError('STORE_NOT_FOUND', `${this.path} does not exist; pass createIfMissing to start a new store`, { cause });
      }
      const created: StoreData = { version: STORE_VERSION, grants: [], roles: {} };
      const release = lockHeld ? undefined : await this.lock();
      try {
        if (existsSync(this.path)) return parse(this.path, await readFile(this.path, 'utf8'));
        await this.write(created);
      } finally {
        await release?.();
      }
      return created;
    }
    return parse(this.path, text);
  }

  private async write(data: StoreData): Promise<void> {
    const temp = `${this.path}.${process.pid}.${randomBytes(4).toString('hex')}.tmp`;
    const mode = await stat(this.path).then((s) => s.mode & 0o777, () => 0o600);
    try {
      const handle = await open(temp, 'wx', mode);
      try {
        await handle.writeFile(`${JSON.stringify(data, null, 2)}\n`);
        await handle.sync();
      } finally {
        await handle.close();
      }
      await this.options.beforeRename?.();
      await rename(temp, this.path);
    } catch (error) {
      await unlink(temp).catch(() => undefined);
      throw error;
    }
    this.syncDirectory();
  }

  private syncDirectory(): void {
    try {
      const fd = openSync(dirname(this.path), 'r');
      try {
        fsyncSync(fd);
      } finally {
        closeSync(fd);
      }
    } catch {
      // Windows cannot open a directory; the rename is still atomic there.
    }
  }

  private async lock(): Promise<() => Promise<void>> {
    if (this.step()) return async () => undefined;
    const token = `${process.pid}:${hostname()}:${randomBytes(8).toString('hex')}`;
    const deadline = Date.now() + this.options.lockTimeoutMs;
    for (;;) {
      try {
        await writeFile(this.lockPath, token, { flag: 'wx' });
        return async () => {
          const held = await readFile(this.lockPath, 'utf8').catch(() => undefined);
          if (held === token) await unlink(this.lockPath).catch(() => undefined);
        };
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error;
      }
      if (await this.takeOverStale()) continue;
      if (Date.now() >= deadline) {
        throw new JsonStoreError('STORE_LOCK_TIMEOUT', `${this.lockPath} stayed locked for ${this.options.lockTimeoutMs} ms`);
      }
      await wait(15 + Math.floor(Math.random() * 20));
    }
  }

  // A lock is stale when its owner is a dead process on this host, or when it is older than `lockStaleMs`.
  // The content is re-read right before the unlink so a lock another process just took is not removed.
  private async takeOverStale(): Promise<boolean> {
    let content: string;
    let mtimeMs: number;
    try {
      content = await readFile(this.lockPath, 'utf8');
      mtimeMs = (await stat(this.lockPath)).mtimeMs;
    } catch {
      return true;
    }
    const [pid, host] = content.split(':');
    const ownerDead = host === hostname() && Number(pid) > 0 && !processAlive(Number(pid));
    if (!ownerDead && Date.now() - mtimeMs < this.options.lockStaleMs) return false;
    if ((await readFile(this.lockPath, 'utf8').catch(() => undefined)) !== content) return true;
    await unlink(this.lockPath).catch(() => undefined);
    return true;
  }
}

function processAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === 'EPERM';
  }
}

/** Opens the store: `new JsonFileStore(options).load()`. */
export function openJsonStore(options: JsonFileStoreOptions): Promise<JsonFileStore> {
  return new JsonFileStore(options).load();
}
