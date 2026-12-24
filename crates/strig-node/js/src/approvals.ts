// Approval flow for a change to the grants: a change the policy marks as needing approval waits as a pending
// request that another actor approves or refuses. The engine (`propose`, `resolve`, `expire`) judges and audits
// each step; this file keeps the requests and chains the audit records. Browser-safe: it uses no `node:*`.
// Import it from `@the-hades-organization/strig/approvals`.
import type {
  ApplyInput,
  ApprovalRule,
  ElevateInput,
  ElevateResult,
  ElevationRequest,
  ElevationRule,
  ExpireInput,
  ExpireResult,
  Campaign,
  CampaignReport,
  CampaignSpec,
  Grant,
  ImpactOptions,
  InvariantSpec,
  PendingRequest,
  ProposeInput,
  RecertDecision,
  RecertifyInput,
  RecertifyResult,
  ProposeResult,
  ResolveInput,
  ResolveResult,
  ReviewImpactInput,
  ReviewImpactResult,
  Subject,
} from './index.js';

/**
 * Why a `PendingStore` refused a call.
 *
 * - `PENDING_DUPLICATE`: `put` with an id that is already taken.
 * - `PENDING_UNKNOWN`: no request has that id.
 * - `PENDING_NOT_PENDING`: `update` on a request that was already decided or has expired.
 */
export type PendingStoreErrorCode = 'PENDING_DUPLICATE' | 'PENDING_UNKNOWN' | 'PENDING_NOT_PENDING';

/** Thrown by a `PendingStore`, and by the flows that read one, when a request is missing, duplicated or already decided. */
export class PendingStoreError extends Error {
  /** The reason; match on it, not on the message. */
  readonly code: PendingStoreErrorCode;

  /** Builds the error with `code` and a message that names the request. */
  constructor(code: PendingStoreErrorCode, message: string) {
    super(message);
    this.name = 'PendingStoreError';
    this.code = code;
  }
}

/** Where the requests are kept. `put` refuses a taken id; `update` refuses a request that is no longer pending. */
export interface PendingStore {
  /** The request with this id, or `undefined`. */
  get(id: string): Promise<PendingRequest | undefined> | PendingRequest | undefined;
  /** Stores a new request. Throws `PENDING_DUPLICATE` when the id is taken. */
  put(request: PendingRequest): Promise<void> | void;
  /** Replaces a request that is still pending with its decided form. Throws `PENDING_UNKNOWN` or `PENDING_NOT_PENDING`. */
  update(request: PendingRequest): Promise<void> | void;
  /** Every request, whatever its status, oldest first. */
  list(): Promise<PendingRequest[]> | PendingRequest[];
  /**
   * Rewrites a request whatever its status, keeping the decision: an elevation keeps its revocation and the closing of its
   * review this way. Needed by `Elevations`, not by `Approvals`.
   */
  annotate?(request: PendingRequest): Promise<void> | void;
  /**
   * Undoes a decision whose `persist` failed: puts `pending` back only while the stored request is still exactly `decided`,
   * in one atomic step, and throws `PENDING_NOT_PENDING` otherwise. Optional. Without it a failed `persist` cannot be
   * undone: the request stays decided with nothing applied, so no access is given and the change has to be proposed again.
   */
  reopen?(decided: PendingRequest, pending: PendingRequest): Promise<void> | void;
  /**
   * Takes back a break-glass elevation whose `persist` failed: removes the stored request only while it is still exactly
   * `request`, in one atomic step, and throws `PENDING_NOT_PENDING` otherwise. Optional. Without it the request stays
   * recorded with nothing applied, so no access is given, and another try needs a new id.
   */
  retract?(request: PendingRequest): Promise<void> | void;
}

/** Checks the rules of `PendingStore.reopen` and `PendingStore.retract` against the stored request; the stores share it. */
export function checkReopen(stored: PendingRequest | undefined, decided: PendingRequest): void {
  if (!stored) throw new PendingStoreError('PENDING_UNKNOWN', `request "${decided.id}" does not exist`);
  if (JSON.stringify(stored) !== JSON.stringify(decided)) throw new PendingStoreError('PENDING_NOT_PENDING', `request "${decided.id}" changed after the decision`);
}

/**
 * Records a step and then applies it. The store accepts one of the steps that compete, so only the one that got there
 * first runs its `persist`. When `persist` throws, `undo` takes the record back.
 */
async function recordThenPersist(record: () => Promise<void> | void, persist: (() => Promise<void> | void) | undefined, undo: () => Promise<void> | void): Promise<void> {
  await record();
  if (!persist) return;
  try {
    await persist();
  } catch (error) {
    try {
      await undo();
    } catch {
      // The record stays. The failure of `persist` is the one to report.
    }
    throw error;
  }
}

/** A decision over a pending request: `update` accepts one per request, and a `persist` that throws puts it back to pending. */
function decideThenPersist(store: PendingStore, pending: PendingRequest, decided: PendingRequest, persist?: () => Promise<void> | void): Promise<void> {
  const kept = structuredClone(decided);
  return recordThenPersist(() => store.update(decided), persist, () => store.reopen?.(kept, pending));
}

/** The three calls of the engine the flow needs. `Engine` has them. */
export interface ApprovalEngine {
  /** Applies a change at once, or turns it into a pending request, according to the approval rules. */
  propose(input: ProposeInput): ProposeResult;
  /** Approves or rejects a pending request. */
  resolve(input: ResolveInput): ResolveResult;
  /** Marks the pending requests whose expiry has come as expired. */
  expire(input: ExpireInput): ExpireResult;
  /** Needed by `Approvals.reviewImpact`. `Engine` has it. */
  reviewImpact?(input: ReviewImpactInput): ReviewImpactResult;
}

/** A `PendingStore` that keeps the requests in memory, for tests and single-process use. It copies what it stores and returns. */
export class MemoryPendingStore implements PendingStore {
  private readonly requests = new Map<string, PendingRequest>();

  /** A copy of the request with this id, or `undefined`. */
  get(id: string): PendingRequest | undefined {
    const found = this.requests.get(id);
    return found && structuredClone(found);
  }

  /** Stores a copy of the request. Throws `PENDING_DUPLICATE` when the id is taken. */
  put(request: PendingRequest): void {
    if (this.requests.has(request.id)) throw new PendingStoreError('PENDING_DUPLICATE', `request "${request.id}" already exists`);
    this.requests.set(request.id, structuredClone(request));
  }

  /** Replaces a pending request. Throws `PENDING_UNKNOWN`, or `PENDING_NOT_PENDING` when the stored one is already decided. */
  update(request: PendingRequest): void {
    const stored = this.requests.get(request.id);
    if (!stored) throw new PendingStoreError('PENDING_UNKNOWN', `request "${request.id}" does not exist`);
    if (stored.status.state !== 'pending') throw new PendingStoreError('PENDING_NOT_PENDING', `request "${request.id}" is no longer pending`);
    this.requests.set(request.id, structuredClone(request));
  }

  /** Replaces a request whatever its status, provided the state is the same as the stored one; otherwise `PENDING_NOT_PENDING`. */
  annotate(request: PendingRequest): void {
    const stored = this.requests.get(request.id);
    if (!stored) throw new PendingStoreError('PENDING_UNKNOWN', `request "${request.id}" does not exist`);
    if (stored.status.state !== request.status.state) throw new PendingStoreError('PENDING_NOT_PENDING', `request "${request.id}" was decided differently`);
    this.requests.set(request.id, structuredClone(request));
  }

  /** Puts `pending` back while the stored request is still exactly `decided`; otherwise `PENDING_NOT_PENDING`. */
  reopen(decided: PendingRequest, pending: PendingRequest): void {
    checkReopen(this.requests.get(decided.id), decided);
    this.requests.set(decided.id, structuredClone(pending));
  }

  /** Removes the request while the stored one is still exactly `request`; otherwise `PENDING_NOT_PENDING`. */
  retract(request: PendingRequest): void {
    checkReopen(this.requests.get(request.id), request);
    this.requests.delete(request.id);
  }

  /** Copies of every request, oldest `requestedAt` first and by id on a tie. */
  list(): PendingRequest[] {
    return [...this.requests.values()].map((r) => structuredClone(r)).sort((a, b) => a.requestedAt - b.requestedAt || (a.id < b.id ? -1 : 1));
  }
}

/** Configuration of {@link Approvals}. */
export interface ApprovalsOptions {
  /** Which kinds of change wait for approval, and who approves them. Without a rule for a kind, it applies at once. */
  approval: ApprovalRule[];
  /** Rules checked when a change is proposed and again when it is approved; a violation refuses the step. */
  invariants?: InvariantSpec[];
  /** The audit of every step. `prevHash` starts the chain; the flow carries the head from one call to the next. */
  audit?: ApplyInput['audit'];
  /** Computes the impact of every change: `propose` keeps it in the request and the approval recomputes it over the grants then. */
  impact?: ImpactOptions;
  /** Makes the id of a request when `propose` is not given one. Default: `crypto.randomUUID()`. */
  newId?: () => string;
  /** The instant of a step, in ms UTC, when the call gives none. Default: the engine's clock. */
  now?: () => number;
}

/** Options every call of the flows accepts. */
export interface CallOptions {
  /** The instant of the step, in milliseconds UTC. Without it the flow's `now` option applies, then the engine's clock. */
  now?: number;
  /** Extra fields recorded in the audit of the step. */
  meta?: Record<string, unknown>;
  /** Relation tuples that hold for this call only, for invariants that read relations. */
  tuples?: unknown[];
  /**
   * The subjects as the host stores them now, with their current roles. An approval of a role change reads the
   * actor and the target here and judges the change against what they hold today; without the subject it is refused.
   */
  subjects?: Subject[];
}

/** Options of {@link Approvals.propose}. */
export interface ProposeOptions extends CallOptions {
  /** The id of the request. Default: `newId()` of the options, then `crypto.randomUUID()`. A taken id throws `PENDING_DUPLICATE`. */
  id?: string;
  /** From this instant (ms UTC) on nobody can decide the request. */
  expiresAt?: number;
}

/** Options of {@link Approvals.approve} and {@link Approvals.reject}. */
export interface DecideOptions extends CallOptions {
  /**
   * Runs after the engine accepts the decision and the store takes it: persist the grants (and the roles) here. Only the
   * decision that won runs it. A throw puts the request back to pending, when the store has `reopen`.
   */
  persist?: (result: Extract<ResolveResult, { ok: true }>) => Promise<void> | void;
}

/**
 * Approval flow for changes to the grants. A change the policy covers waits as a pending request; another actor
 * approves or rejects it, and the author never approves their own.
 *
 * The engine judges every step and the invariants run again at approval over the grants passed then. A request
 * left undecided past its `expiresAt` cannot be decided. When `options.audit` is set, each step is audited and the
 * hash chain carries from one call to the next.
 *
 * @example
 * ```ts
 * import { Approvals, MemoryPendingStore } from '@the-hades-organization/strig/approvals';
 *
 * const flow = new Approvals(engine, new MemoryPendingStore(), {
 *   approval: [{ kind: 'add', permission: 'grants.manage', resource: project }],
 *   invariants: [{ kind: 'no_self_management' }],
 * });
 * const proposed = await flow.propose(ana, { add: grant }, currentGrants, { id: 'r1' });
 * if (proposed.ok && !proposed.applied) {
 *   // waits for someone else
 *   const done = await flow.approve('r1', caio, currentGrants, { persist: (r) => saveGrants(r.grants) });
 *   if (!done.ok) console.log(done.code); // 'REFUSED', 'EXPIRED' or 'NOT_PENDING'
 * }
 * ```
 */
export class Approvals {
  private head: string | undefined;

  /**
   * Builds the flow over an engine, a store for the requests and the rules. The audit chain starts at
   * `options.audit.prevHash`; the flow keeps the head of the chain in memory, so use one instance per chain.
   */
  constructor(
    private readonly engine: ApprovalEngine,
    readonly store: PendingStore,
    private readonly options: ApprovalsOptions,
  ) {
    this.head = options.audit?.prevHash;
  }

  /** Applies the change at once when its kind needs no approval; otherwise stores a pending request. */
  async propose(actor: Subject, mutation: ApplyInput['mutation'], current: Grant[], options: ProposeOptions = {}): Promise<ProposeResult> {
    const id = options.id ?? this.options.newId?.() ?? globalThis.crypto.randomUUID();
    if (await this.store.get(id)) throw new PendingStoreError('PENDING_DUPLICATE', `request "${id}" already exists`);
    const result = this.engine.propose({
      ...this.common(current, options),
      actor,
      mutation,
      id,
      ...(options.expiresAt === undefined ? {} : { expiresAt: options.expiresAt }),
    });
    this.follow(result.audits);
    if (result.ok && !result.applied) await this.store.put(result.request);
    return result;
  }

  /** The requests still waiting at `now`: pending and not due. */
  async pending(now: number = this.clock()): Promise<PendingRequest[]> {
    return (await this.store.list()).filter((r) => r.status.state === 'pending' && !(r.expiresAt !== undefined && now >= r.expiresAt));
  }

  /** Approves `id`: the invariants judge the change again over `current` and only then it applies. The author never approves. */
  async approve(id: string, approver: Subject, current: Grant[], options: DecideOptions = {}): Promise<ResolveResult> {
    return this.decide(id, approver, 'approve', undefined, current, options);
  }

  /** Refuses `id` with a reason. */
  async reject(id: string, approver: Subject, reason: string, current: Grant[] = [], options: DecideOptions = {}): Promise<ResolveResult> {
    return this.decide(id, approver, 'reject', reason, current, options);
  }

  /** The impact of pending request `id` as it was proposed and as it would be over `current` now, for the approver. Nothing is recorded. */
  async reviewImpact(id: string, current: Grant[], options: CallOptions = {}): Promise<ReviewImpactResult> {
    const request = await this.store.get(id);
    if (!request) throw new PendingStoreError('PENDING_UNKNOWN', `request "${id}" does not exist`);
    if (!this.engine.reviewImpact) throw new TypeError('the engine has no reviewImpact');
    return this.engine.reviewImpact({ ...this.common(current, options), request });
  }

  /** Closes the pending requests whose expiry has come and returns them. */
  async expire(options: CallOptions = {}): Promise<ExpireResult> {
    const requests = (await this.store.list()).filter((r) => r.status.state === 'pending');
    const result = this.engine.expire({ ...this.common([], options), requests });
    this.follow(result.audits);
    for (const request of result.expired) await this.close(request);
    return result;
  }

  private async decide(
    id: string,
    approver: Subject,
    decision: 'approve' | 'reject',
    reason: string | undefined,
    current: Grant[],
    options: DecideOptions,
  ): Promise<ResolveResult> {
    const request = await this.store.get(id);
    if (!request) throw new PendingStoreError('PENDING_UNKNOWN', `request "${id}" does not exist`);
    const result = this.engine.resolve({
      ...this.common(current, options),
      request,
      approver,
      decision,
      ...(reason === undefined ? {} : { reason }),
    });
    this.follow(result.audits);
    if (result.ok) {
      const { persist } = options;
      await decideThenPersist(this.store, request, result.request, persist && (() => persist(result)));
    } else if (result.code === 'EXPIRED') {
      await this.close(result.request);
    }
    return result;
  }

  // The store refuses a request that is no longer pending, so the new status goes in over the pending one.
  private async close(request: PendingRequest): Promise<void> {
    await this.store.update(request);
  }

  private common(current: Grant[], options: CallOptions) {
    const now = options.now ?? this.options.now?.();
    return {
      current,
      approval: this.options.approval,
      ...(this.options.invariants ? { invariants: this.options.invariants } : {}),
      ...(this.options.impact ? { impact: this.options.impact } : {}),
      ...(this.options.audit ? { audit: { ...this.options.audit, ...(this.head === undefined ? {} : { prevHash: this.head }) } } : {}),
      ...(options.meta ? { meta: options.meta } : {}),
      ...(options.tuples ? { tuples: options.tuples } : {}),
      ...(options.subjects ? { currentSubjects: options.subjects } : {}),
      ...(now === undefined ? {} : { now }),
    };
  }

  private follow(audits: Array<Record<string, unknown>>): void {
    const hash = audits.at(-1)?.hash;
    if (typeof hash === 'string') this.head = hash;
  }

  private clock(): number {
    return this.options.now?.() ?? Date.now();
  }
}

/** The elevations whose `persist` is running in this process, by store and request id. */
const applying = new WeakMap<PendingStore, Map<string, Promise<void>>>();

async function whileApplying(store: PendingStore, id: string, work: Promise<void>): Promise<void> {
  const running = applying.get(store) ?? new Map<string, Promise<void>>();
  applying.set(store, running);
  // Two steps can overlap; only one gets past the store, and the entry stands until both are done.
  const mine = Promise.allSettled([running.get(id), work]).then(() => undefined);
  running.set(id, mine);
  try {
    await work;
  } finally {
    void mine.then(() => {
      if (running.get(id) === mine) running.delete(id);
    });
  }
}

/** The one call of the engine the elevation flow needs. `Engine` has it. */
export interface ElevationEngine {
  /** Runs one step of the elevation flow (`request`, `approve`, `reject`, `revoke`, `close_review`). */
  elevate(input: ElevateInput): ElevateResult;
}

/** Configuration of {@link Elevations}. */
export interface ElevationsOptions {
  /** What can be elevated and how: maximum duration, approver permission, justification and break-glass. Without a rule, the request is refused. */
  elevation: ElevationRule[];
  /** Rules checked on every step that changes grants or roles; a violation refuses the step. */
  invariants?: InvariantSpec[];
  /** The audit of every step. Break-glass needs `level: 'forensic'`; its record is written in `closed` mode whatever `failMode` says. */
  audit?: ApplyInput['audit'];
  /** Computes the impact of every change, as in `ApprovalsOptions.impact`. */
  impact?: ImpactOptions;
  /** The instant of a step, in ms UTC, when the call gives none. Default: the engine's clock. */
  now?: () => number;
}

/** Options of the {@link Elevations} calls that can change grants or roles. */
export interface ElevationPersistOptions extends CallOptions {
  /**
   * Persist the grants (and the roles) here, after the engine accepts the step. In `approve` and in a break-glass `request` it
   * runs once the store took the step, so only the one that won is applied; a throw undoes the record when the store has
   * `reopen` and `retract`. In `revoke` it runs before the store keeps the revocation, and a throw leaves the store as it was.
   */
  persist?: (result: Extract<ElevateResult, { ok: true }>) => Promise<void> | void;
}

/**
 * Temporary elevation and break-glass over a `PendingStore` that has `annotate`. The window opens at the approval and
 * lasts the requested duration, never past the policy's maximum; the author never approves their own request; a
 * break-glass is in force at once, audited as `forensic`, and leaves a review that someone else closes.
 */
export class Elevations {
  private head: string | undefined;

  /** Builds the flow over an engine, a store that has `annotate` and the rules. One instance keeps one audit chain. */
  constructor(
    private readonly engine: ElevationEngine,
    readonly store: PendingStore,
    private readonly options: ElevationsOptions,
  ) {
    this.head = options.audit?.prevHash;
  }

  /** Asks for an elevation. A break-glass request that is accepted is already in force: `result.applied` is `true` and `persist` runs. */
  async request(request: ElevationRequest, current: Grant[], options: ElevationPersistOptions & { expiresAt?: number } = {}): Promise<ElevateResult> {
    if (await this.store.get(request.id)) throw new PendingStoreError('PENDING_DUPLICATE', `request "${request.id}" already exists`);
    const result = this.step({ op: 'request', elevationRequest: request, ...(options.expiresAt === undefined ? {} : { expiresAt: options.expiresAt }) }, current, options);
    if (result.ok) {
      const { persist } = options;
      const stored = structuredClone(result.request);
      const apply = result.applied === true && persist ? () => persist(result) : undefined;
      await whileApplying(this.store, request.id, recordThenPersist(() => this.store.put(result.request), apply, () => this.store.retract?.(stored)));
    }
    return result;
  }

  /** Approves `id`: the window opens now. The invariants judge the change again over `current`. */
  async approve(id: string, approver: Subject, current: Grant[], options: ElevationPersistOptions = {}): Promise<ElevateResult> {
    const request = await this.load(id);
    const result = this.step({ op: 'approve', request, by: approver }, current, options);
    if (result.ok) {
      const { persist } = options;
      await whileApplying(this.store, id, decideThenPersist(this.store, request, result.request, persist && (() => persist(result))));
    } else if (result.code === 'EXPIRED') {
      await this.store.update(result.request);
    }
    return result;
  }

  /** Refuses the pending elevation `id` with a reason. Nothing is persisted besides the new status. */
  async reject(id: string, approver: Subject, reason: string, current: Grant[], options: CallOptions = {}): Promise<ElevateResult> {
    const request = await this.load(id);
    const result = this.step({ op: 'reject', request, by: approver, reason }, current, options);
    if (result.ok) await this.store.update(result.request);
    return result;
  }

  /** Takes an approved elevation back before its time: by the actor or by someone who holds the approver permission. `persist` removes the grant or the role. */
  async revoke(id: string, by: Subject, current: Grant[], options: ElevationPersistOptions & { reason?: string } = {}): Promise<ElevateResult> {
    let request = await this.load(id);
    // A grant still being written cannot be taken back: wait for the step that gives it to finish applying.
    const busy = applying.get(this.store)?.get(id);
    if (busy) {
      await busy;
      request = await this.load(id);
    }
    const result = this.step({ op: 'revoke', request, by, ...(options.reason === undefined ? {} : { reason: options.reason }) }, current, options);
    if (result.ok) {
      if (options.persist) await options.persist(result);
      await this.annotate(result.request);
    }
    return result;
  }

  /** Closes the review of a break-glass with a note; the reviewer is someone other than the actor. */
  async closeReview(id: string, reviewer: Subject, note: string, current: Grant[], options: CallOptions = {}): Promise<ElevateResult> {
    const request = await this.load(id);
    const result = this.step({ op: 'close_review', request, by: reviewer, reason: note }, current, options);
    if (result.ok) await this.annotate(result.request);
    return result;
  }

  /** The elevations approved, not revoked and inside their window at `now`. */
  async active(now: number = this.clock()): Promise<PendingRequest[]> {
    return (await this.store.list()).filter((r) => {
      const info = r.elevation;
      return (
        info !== undefined &&
        r.status.state === 'approved' &&
        now >= r.status.at &&
        info.revoked === undefined &&
        info.validUntil !== undefined &&
        now < info.validUntil
      );
    });
  }

  /** The break-glass elevations nobody reviewed yet. */
  async pendingReviews(): Promise<PendingRequest[]> {
    return (await this.store.list()).filter((r) => r.elevation?.breakGlass === true && r.elevation.review?.state === 'pending');
  }

  private step(input: Pick<ElevateInput, 'op'> & Partial<ElevateInput>, current: Grant[], options: CallOptions): ElevateResult {
    const now = options.now ?? this.options.now?.();
    const result = this.engine.elevate({
      current,
      elevation: this.options.elevation,
      ...(this.options.invariants ? { invariants: this.options.invariants } : {}),
      ...(this.options.impact ? { impact: this.options.impact } : {}),
      ...(this.options.audit ? { audit: { ...this.options.audit, ...(this.head === undefined ? {} : { prevHash: this.head }) } } : {}),
      ...(options.meta ? { meta: options.meta } : {}),
      ...(options.tuples ? { tuples: options.tuples } : {}),
      ...(options.subjects ? { currentSubjects: options.subjects } : {}),
      ...(now === undefined ? {} : { now }),
      ...input,
    });
    const hash = result.audits.at(-1)?.hash;
    if (typeof hash === 'string') this.head = hash;
    return result;
  }

  private async load(id: string): Promise<PendingRequest> {
    const request = await this.store.get(id);
    if (!request) throw new PendingStoreError('PENDING_UNKNOWN', `request "${id}" does not exist`);
    return request;
  }

  private async annotate(request: PendingRequest): Promise<void> {
    if (!this.store.annotate) throw new TypeError('the pending store has no annotate: an elevation needs it to keep a revocation or a review');
    await this.store.annotate(request);
  }

  private clock(): number {
    return this.options.now?.() ?? Date.now();
  }
}

/**
 * Why a `RecertStore` refused a call.
 *
 * - `RECERT_DUPLICATE`: `put` with an id that is already taken.
 * - `RECERT_UNKNOWN`: no campaign has that id.
 * - `RECERT_CLOSED`: `update` on a campaign that is closed.
 * - `RECERT_STALE`: `update` with a `revision` that is not the stored one plus one.
 */
export type RecertStoreErrorCode = 'RECERT_DUPLICATE' | 'RECERT_UNKNOWN' | 'RECERT_CLOSED' | 'RECERT_STALE';

/** Thrown by a `RecertStore`, and by `Recertifications`, when a campaign is missing, duplicated, closed or stale. */
export class RecertStoreError extends Error {
  /** The reason; match on it, not on the message. */
  readonly code: RecertStoreErrorCode;

  /** Builds the error with `code` and a message that names the campaign. */
  constructor(code: RecertStoreErrorCode, message: string) {
    super(message);
    this.name = 'RecertStoreError';
    this.code = code;
  }
}

/**
 * Where the campaigns are kept. `update` replaces an open campaign whose stored `revision` is one behind the new
 * one: a stale write is `RECERT_STALE` and a write to a closed campaign is `RECERT_CLOSED`.
 */
export interface RecertStore {
  /** The campaign with this id, or `undefined`. */
  get(id: string): Promise<Campaign | undefined> | Campaign | undefined;
  /** Stores a new campaign. Throws `RECERT_DUPLICATE` when the id is taken. */
  put(campaign: Campaign): Promise<void> | void;
  /** Replaces an open campaign with its next revision. Throws `RECERT_UNKNOWN`, `RECERT_CLOSED` or `RECERT_STALE`. */
  update(campaign: Campaign): Promise<void> | void;
  /** Every campaign, whatever its status. */
  list(): Promise<Campaign[]> | Campaign[];
}

/** Checks the rules of `RecertStore.update` against the stored campaign; the stores share it. */
export function checkRecertUpdate(stored: Campaign | undefined, next: Campaign): void {
  if (!stored) throw new RecertStoreError('RECERT_UNKNOWN', `campaign "${next.id}" does not exist`);
  if (stored.status.state !== 'open') throw new RecertStoreError('RECERT_CLOSED', `campaign "${next.id}" is closed`);
  if (stored.revision + 1 !== next.revision) throw new RecertStoreError('RECERT_STALE', `campaign "${next.id}" changed since it was read`);
}

/** A `RecertStore` that keeps the campaigns in memory, for tests and single-process use. It copies what it stores and returns. */
export class MemoryRecertStore implements RecertStore {
  private readonly campaigns = new Map<string, Campaign>();

  /** A copy of the campaign with this id, or `undefined`. */
  get(id: string): Campaign | undefined {
    const found = this.campaigns.get(id);
    return found && structuredClone(found);
  }

  /** Stores a copy of the campaign. Throws `RECERT_DUPLICATE` when the id is taken. */
  put(campaign: Campaign): void {
    if (this.campaigns.has(campaign.id)) throw new RecertStoreError('RECERT_DUPLICATE', `campaign "${campaign.id}" already exists`);
    this.campaigns.set(campaign.id, structuredClone(campaign));
  }

  /** Replaces an open campaign with its next revision; the refusals are those of {@link checkRecertUpdate}. */
  update(campaign: Campaign): void {
    checkRecertUpdate(this.campaigns.get(campaign.id), campaign);
    this.campaigns.set(campaign.id, structuredClone(campaign));
  }

  /** Copies of every campaign, oldest `openedAt` first and by id on a tie. */
  list(): Campaign[] {
    return [...this.campaigns.values()].map((c) => structuredClone(c)).sort((a, b) => a.openedAt - b.openedAt || (a.id < b.id ? -1 : 1));
  }
}

/** The one call of the engine the recertification flow needs. `Engine` has it. */
export interface RecertEngine {
  /** Runs one step of the recertification flow (`open`, `decide`, `close`, `report`). */
  recertify(input: RecertifyInput): RecertifyResult;
}

/** Configuration of {@link Recertifications}. */
export interface RecertificationsOptions {
  /** Rules checked when a revocation goes through the governance; a violation refuses the decision. */
  invariants?: InvariantSpec[];
  /** The audit of every step: opening, each decision and the closing. */
  audit?: ApplyInput['audit'];
  /** Computes the impact of revoking every item when the campaign opens. */
  impact?: ImpactOptions;
  /** The instant of a step, in ms UTC, when the call gives none. Default: the engine's clock. */
  now?: () => number;
}

/** Options of the {@link Recertifications} calls that can revoke grants or roles. */
export interface RecertPersistOptions extends CallOptions {
  /** Runs after the engine accepts the step and before the store keeps it: persist the grants (and the roles) here. A throw leaves the store as it was. */
  persist?: (result: Extract<RecertifyResult, { ok: true }>) => Promise<void> | void;
}

/**
 * Access recertification over a `RecertStore`: a reviewer keeps, revokes or delegates each grant and role
 * assignment of a campaign before its deadline, and at the deadline the default action runs over what nobody
 * reviewed. A revocation goes through the governance as the reviewer, so the invariants and the audit apply; the
 * reviewer never reviews their own access.
 */
export class Recertifications {
  private head: string | undefined;

  /** Builds the flow over an engine and a store. One instance keeps one audit chain. */
  constructor(
    private readonly engine: RecertEngine,
    readonly store: RecertStore,
    private readonly options: RecertificationsOptions = {},
  ) {
    this.head = options.audit?.prevHash;
  }

  /** Opens the campaign: an item per grant of `current` and per role of `subjects` inside the scope. */
  async open(spec: CampaignSpec, opener: Subject, subjects: Subject[], current: Grant[], options: CallOptions = {}): Promise<RecertifyResult> {
    if (await this.store.get(spec.id)) throw new RecertStoreError('RECERT_DUPLICATE', `campaign "${spec.id}" already exists`);
    const result = this.step({ op: 'open', campaignSpec: spec, subjects, by: opener }, current, options);
    if (result.ok && result.campaign) await this.store.put(result.campaign);
    return result;
  }

  /** `reviewer` keeps, revokes or delegates `item` of campaign `id`. */
  async decide(
    id: string,
    item: string,
    decision: RecertDecision,
    reviewer: Subject,
    current: Grant[],
    options: RecertPersistOptions & { reason?: string } = {},
  ): Promise<RecertifyResult> {
    const campaign = await this.load(id);
    const result = this.step(
      { op: 'decide', campaign, item, decision, by: reviewer, ...(options.reason === undefined ? {} : { reason: options.reason }) },
      current,
      options,
    );
    if (result.ok && result.campaign) {
      // The inverse of `Approvals`: here `persist` takes access away. If the process stops in between, the access is gone
      // and the item still open, never recorded as revoked with the access in force.
      if (options.persist) await options.persist(result);
      await this.store.update(result.campaign);
    }
    return result;
  }

  /** Closes the campaign from its deadline on: the default action runs over the items nobody reviewed. */
  async close(id: string, closer: Subject, current: Grant[], options: RecertPersistOptions = {}): Promise<RecertifyResult> {
    const campaign = await this.load(id);
    const result = this.step({ op: 'close', campaign, by: closer }, current, options);
    if (result.ok && result.campaign) {
      // `persist` first, as in `decide`.
      if (options.persist) await options.persist(result);
      await this.store.update(result.campaign);
    }
    return result;
  }

  /** The campaign counted by outcome and by reviewer. */
  async report(id: string): Promise<CampaignReport> {
    const result = this.step({ op: 'report', campaign: await this.load(id) }, [], {});
    if (!result.ok || !result.report) throw new RecertStoreError('RECERT_UNKNOWN', `campaign "${id}" has no report`);
    return result.report;
  }

  /** The campaigns still open. */
  async openCampaigns(): Promise<Campaign[]> {
    return (await this.store.list()).filter((c) => c.status.state === 'open');
  }

  private step(input: Pick<RecertifyInput, 'op'> & Partial<RecertifyInput>, current: Grant[], options: CallOptions): RecertifyResult {
    const now = options.now ?? this.options.now?.();
    const result = this.engine.recertify({
      current,
      ...(this.options.invariants ? { invariants: this.options.invariants } : {}),
      ...(this.options.impact ? { impact: this.options.impact } : {}),
      ...(this.options.audit ? { audit: { ...this.options.audit, ...(this.head === undefined ? {} : { prevHash: this.head }) } } : {}),
      ...(options.meta ? { meta: options.meta } : {}),
      ...(options.tuples ? { tuples: options.tuples } : {}),
      ...(options.subjects ? { currentSubjects: options.subjects } : {}),
      ...(now === undefined ? {} : { now }),
      ...input,
    });
    const hash = result.audits.at(-1)?.hash;
    if (typeof hash === 'string') this.head = hash;
    return result;
  }

  private async load(id: string): Promise<Campaign> {
    const campaign = await this.store.get(id);
    if (!campaign) throw new RecertStoreError('RECERT_UNKNOWN', `campaign "${id}" does not exist`);
    return campaign;
  }
}
