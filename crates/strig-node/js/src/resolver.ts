// Resolver of the JS engine: the application registers how to get the path of a resource and the roles of a
// subject (`hooks.resolver`), and the decision calls use it when the request does not carry the data. It runs
// above both backends, so native and wasm behave the same. A request that carries the data is judged as before.
//
// Everything that decides access denies when it cannot decide: a resolver that throws, answers with something
// of the wrong shape or does not finish in time never lets the request through.
import type { Anchor } from './protocol.js';

type AnyFn = (this: unknown, ...args: unknown[]) => unknown;

interface RoleLike {
  role: string;
  [key: string]: unknown;
}

interface SubjectLike {
  kind: string;
  id?: string;
  roles?: RoleLike[];
  [key: string]: unknown;
}

interface ResourceLike {
  path: Anchor[];
  [key: string]: unknown;
}

interface RequestLike {
  subject: SubjectLike;
  permission: string;
  resource: ResourceLike;
  [key: string]: unknown;
}

interface Hooks {
  resourcePath?: (resource: Anchor) => unknown;
  subjectRoles?: (subject: { kind: string; id?: string; attrs?: unknown }) => unknown;
  timeoutMs?: number;
  unknown?: 'warn' | 'error' | 'ignore';
  onWarning?: (warning: { kind: 'kind' | 'role' | 'permission'; name: string }) => void;
}

interface State {
  hooks: Hooks;
  mode: 'warn' | 'error' | 'ignore';
  timeoutMs: number;
  kinds: Set<string>;
  permissions: Set<string>;
  roles: Set<string> | undefined;
  warned: Set<string>;
}

type Outcome = { ok: true; value: unknown } | { ok: false };
type Lookup = () => unknown;

const DEFAULT_TIMEOUT_MS = 5000;
const MAX_PATH = 32;
const MAX_WARNED = 1000;
const states = new WeakMap<object, State>();
const patched = new WeakSet<object>();

function fail(code: string, message: string): never {
  const error = new Error(message);
  (error as Error & { code: string }).code = code;
  throw error;
}

function isThenable(value: unknown): value is PromiseLike<unknown> {
  return (typeof value === 'object' || typeof value === 'function') && value !== null && typeof (value as { then?: unknown }).then === 'function';
}

const MAX_KEY_DEPTH = 32;

/**
 * A text two values share only when a resolver cannot tell them apart: the type of every value is kept and object keys
 * are sorted. `undefined` when the value is not plain data (a class instance, a function, an accessor, a cycle...).
 */
function stableKey(value: unknown, depth = 0): string | undefined {
  switch (typeof value) {
    case 'string':
      return JSON.stringify(value);
    case 'number':
      return Object.is(value, -0) ? '-0' : String(value);
    case 'bigint':
      return `${value}n`;
    case 'boolean':
    case 'undefined':
      return String(value);
    case 'object':
      break;
    default:
      return undefined;
  }
  if (value === null) return 'null';
  if (depth >= MAX_KEY_DEPTH) return undefined;
  const list = Array.isArray(value);
  const proto: unknown = Object.getPrototypeOf(value);
  if (list ? proto !== Array.prototype : proto !== Object.prototype && proto !== null) return undefined;
  const parts: string[] = [];
  for (const name of Reflect.ownKeys(value).filter((k) => !(list && k === 'length')).sort((a, b) => (String(a) < String(b) ? -1 : 1))) {
    const field = Object.getOwnPropertyDescriptor(value, name);
    if (typeof name !== 'string' || !field?.enumerable || !('value' in field)) return undefined;
    const inner = stableKey(field.value, depth + 1);
    if (inner === undefined) return undefined;
    parts.push(`${JSON.stringify(name)}:${inner}`);
  }
  // The length tells apart lists that differ only in holes at the end.
  return list ? `[${value.length}|${parts.join()}]` : `${proto === null ? '~' : ''}{${parts.join()}}`;
}

function wellAnchor(value: unknown): value is Anchor {
  if (typeof value !== 'object' || value === null) return false;
  const { kind, id } = value as { kind?: unknown; id?: unknown };
  return typeof kind === 'string' && (id === undefined || typeof id === 'string');
}

function lookupPath(anchor: Anchor, raw: unknown): Anchor[] | undefined {
  if (!Array.isArray(raw) || raw.length === 0 || raw.length > MAX_PATH || !raw.every(wellAnchor)) return undefined;
  const first = raw[0] as Anchor;
  // The path must start at the resource that was asked about: another resource's path is somebody else's access.
  if (first.kind !== anchor.kind || (first.id ?? null) !== (anchor.id ?? null)) return undefined;
  return raw.map((a) => (a.id === undefined ? { kind: a.kind } : { kind: a.kind, id: a.id }));
}

function lookupRoles(raw: unknown): RoleLike[] | undefined {
  if (!Array.isArray(raw)) return undefined;
  const out: RoleLike[] = [];
  for (const item of raw) {
    if (typeof item === 'string') out.push({ role: item });
    else if (typeof item === 'object' && item !== null && typeof (item as { role?: unknown }).role === 'string') out.push(item as RoleLike);
    else return undefined;
  }
  return out;
}

function needsPath(state: State, resource: ResourceLike): Anchor | undefined {
  if (!state.hooks.resourcePath || !resource || !Array.isArray(resource.path) || resource.path.length !== 1) return undefined;
  return wellAnchor(resource.path[0]) ? resource.path[0] : undefined;
}

function needsRoles(state: State, subject: SubjectLike): boolean {
  return Boolean(state.hooks.subjectRoles) && typeof subject === 'object' && subject !== null && subject.roles === undefined;
}

interface Item {
  subject?: SubjectLike;
  resource?: ResourceLike;
}

/** The lookups that answer one item: keys into the outcomes. */
interface ItemKeys {
  subject?: string;
  resource?: string;
}

interface Collected {
  lookups: Map<string, Lookup>;
  /** One entry per item, in the order of the items. */
  keys: ItemKeys[];
}

/**
 * What the batch of items needs from the application. Items share a lookup only when the resolver would receive the
 * same data for them; data that cannot be compared gets a lookup of its own.
 */
function collect(state: State, items: Item[]): Collected {
  const lookups = new Map<string, Lookup>();
  const ask = (group: 's' | 'r', at: number, input: object, run: Lookup): string => {
    const same = stableKey(input);
    const key = same === undefined ? `${group}#${at}` : `${group}=${same}`;
    if (!lookups.has(key)) lookups.set(key, run);
    return key;
  };
  const keys = items.map(({ subject, resource }, at) => {
    const out: ItemKeys = {};
    if (subject && needsRoles(state, subject)) {
      const who = { kind: subject.kind, ...(subject.id === undefined ? {} : { id: subject.id }), ...(subject.attrs === undefined ? {} : { attrs: subject.attrs }) };
      out.subject = ask('s', at, who, () => state.hooks.subjectRoles!(who));
    }
    const anchor = resource && needsPath(state, resource);
    if (anchor) {
      const what = { ...anchor };
      out.resource = ask('r', at, what, () => state.hooks.resourcePath!(what));
    }
    return out;
  });
  return { lookups, keys };
}

function runSync(lookups: Map<string, Lookup>): Map<string, Outcome> {
  const out = new Map<string, Outcome>();
  for (const [key, run] of lookups) {
    try {
      const value = run();
      // A sync call cannot wait for a promise, and what is pending is not an answer.
      if (isThenable(value)) {
        Promise.resolve(value).catch(() => undefined);
        out.set(key, { ok: false });
      } else out.set(key, { ok: true, value });
    } catch {
      out.set(key, { ok: false });
    }
  }
  return out;
}

async function runAsync(state: State, lookups: Map<string, Lookup>): Promise<Map<string, Outcome>> {
  const out = new Map<string, Outcome>();
  await Promise.all(
    [...lookups].map(async ([key, run]) => {
      let timer: ReturnType<typeof setTimeout> | undefined;
      try {
        const value = await Promise.race([
          Promise.resolve().then(run),
          new Promise<never>((_, reject) => {
            timer = setTimeout(() => reject(new Error('resolver timed out')), state.timeoutMs);
          }),
        ]);
        out.set(key, { ok: true, value });
      } catch {
        out.set(key, { ok: false });
      } finally {
        if (timer !== undefined) clearTimeout(timer);
      }
    }),
  );
  return out;
}

/** The request with the data filled in, or `undefined` when something it needs could not be resolved. */
function fill<T extends Item>(state: State, item: T, keys: ItemKeys | undefined, outcomes: Map<string, Outcome>): T | undefined {
  const out: T = { ...item };
  const { subject, resource } = item;
  if (subject && needsRoles(state, subject)) {
    const got = outcomes.get(keys?.subject ?? '');
    const roles = got?.ok ? lookupRoles(got.value) : undefined;
    if (!roles) return undefined;
    out.subject = { ...subject, roles };
  }
  const anchor = resource && needsPath(state, resource);
  if (resource && anchor) {
    const got = outcomes.get(keys?.resource ?? '');
    const path = got?.ok ? lookupPath(anchor, got.value) : undefined;
    if (!path) return undefined;
    out.resource = { ...resource, path };
  }
  return out;
}

function warn(state: State, kind: 'kind' | 'role' | 'permission', name: string): void {
  if (state.mode === 'error') fail('UNKNOWN_CATALOG_ENTRY', `resolver: ${kind} ${JSON.stringify(name)} is not in the catalog`);
  const key = `${kind}:${name}`;
  if (state.warned.has(key)) return;
  if (state.warned.size < MAX_WARNED) state.warned.add(key);
  try {
    if (state.hooks.onWarning) state.hooks.onWarning({ kind, name });
    else console.warn(`strig: ${kind} ${JSON.stringify(name)} is not in the catalog`);
  } catch {
    // A failing warning handler must not change a decision.
  }
}

function validate(state: State, permission: unknown, subject: SubjectLike | undefined, resource: ResourceLike | undefined): void {
  if (state.mode === 'ignore') return;
  if (typeof permission === 'string' && !state.permissions.has(permission)) warn(state, 'permission', permission);
  if (resource && Array.isArray(resource.path)) {
    for (const anchor of resource.path) {
      if (wellAnchor(anchor) && !state.kinds.has(anchor.kind)) warn(state, 'kind', anchor.kind);
    }
  }
  if (state.roles && subject && Array.isArray(subject.roles)) {
    for (const assignment of subject.roles) {
      const name = typeof assignment === 'object' && assignment !== null ? assignment.role : undefined;
      if (typeof name === 'string' && !state.roles.has(name)) warn(state, 'role', name);
    }
  }
}

function failed(): never {
  return fail('RESOLVER_FAILED', 'resolver: the resource path or the subject roles could not be resolved; nothing is allowed');
}

const DENIED = (): unknown => ({ effect: 'deny', reason: { kind: 'no_applicable_grant' }, warnings: ['resolver_failed'] });

type Shape = 'single' | 'many' | 'list';
type Deny = () => unknown;

const METHODS: Array<{ name: string; shape: Shape; deny: Deny | undefined; twin?: string }> = [
  { name: 'check', shape: 'single', deny: () => false, twin: 'checkAsync' },
  { name: 'decide', shape: 'single', deny: DENIED, twin: 'decideAsync' },
  { name: 'explain', shape: 'single', deny: undefined, twin: 'explainAsync' },
  { name: 'allowedFields', shape: 'single', deny: undefined },
  { name: 'whyNot', shape: 'single', deny: undefined },
  { name: 'explainFields', shape: 'single', deny: undefined },
  { name: 'checkMany', shape: 'many', deny: () => false, twin: 'checkManyAsync' },
  { name: 'explainMany', shape: 'many', deny: undefined },
  { name: 'list', shape: 'list', deny: undefined, twin: 'listAsync' },
];

function define(proto: object, name: string, value: AnyFn): void {
  Object.defineProperty(proto, name, { value, writable: true, configurable: true, enumerable: false });
}

/** Rewrites the arguments of one call; `null` when the call must be refused as a whole. */
type Prepared = { call: unknown[]; done: (result: unknown) => unknown } | { refuse: true };

function prepare(state: State, shape: Shape, deny: Deny | undefined, args: unknown[]): { items: Item[]; finish: (outcomes: Map<string, Outcome>, keys: ItemKeys[]) => Prepared } {
  if (shape === 'single') {
    const request = args[1] as RequestLike;
    // Not a request: the engine refuses it with its own error.
    if (!request || typeof request !== 'object') return { items: [], finish: () => ({ call: args, done: (r) => r }) };
    return {
      items: [request],
      finish(got, keys) {
        const filled = fill(state, request, keys[0], got);
        if (!filled) {
          if (deny) return { call: [], done: () => deny() };
          return { refuse: true };
        }
        validate(state, filled.permission, filled.subject, filled.resource);
        return { call: [args[0], filled, ...args.slice(2)], done: (r) => r };
      },
    };
  }
  if (shape === 'many') {
    const requests = args[1] as RequestLike[];
    const items = Array.isArray(requests) ? requests.map((r): Item => (r && typeof r === 'object' ? r : {})) : [];
    return {
      items,
      finish(got, keys) {
        if (!Array.isArray(requests)) return { call: args, done: (r) => r };
        const filled: Array<RequestLike | undefined> = requests.map((r, at) => (r && typeof r === 'object' ? fill(state, r, keys[at], got) : r));
        if (!deny && filled.some((r) => r === undefined)) return { refuse: true };
        for (const r of filled) if (r) validate(state, r.permission, r.subject, r.resource);
        const keep = filled.filter((r): r is RequestLike => r !== undefined);
        return {
          call: [args[0], keep, ...args.slice(2)],
          done(result) {
            if (!Array.isArray(result)) return result;
            let at = 0;
            return filled.map((r) => (r === undefined ? deny!() : result[at++]));
          },
        };
      },
    };
  }
  // list(context, subject, permission, kind, options?, now?)
  const subject = args[1] as SubjectLike;
  const options = args[4] as { resources?: ResourceLike[] } | undefined;
  const resources = options && typeof options === 'object' && Array.isArray(options.resources) ? options.resources : [];
  return {
    items: [{ subject }, ...resources.map((resource) => ({ resource }))],
    finish(got, keys) {
      const filled = subject && typeof subject === 'object' ? fill(state, { subject }, keys[0], got) : { subject };
      const rest = resources.map((resource, at) => (resource && typeof resource === 'object' ? fill(state, { resource }, keys[at + 1], got) : { resource }));
      if (!filled || rest.some((r) => r === undefined)) return { refuse: true };
      validate(state, args[2], filled.subject, undefined);
      for (const r of rest) validate(state, undefined, undefined, r!.resource);
      const call = args.slice();
      call[1] = filled.subject;
      if (options && resources.length > 0) call[4] = { ...options, resources: rest.map((r) => r!.resource) };
      return { call, done: (r) => r };
    },
  };
}

function install(proto: Record<string, unknown>): void {
  if (patched.has(proto)) return;
  patched.add(proto);
  for (const { name, shape, deny, twin } of METHODS) {
    const original = proto[name] as AnyFn | undefined;
    if (typeof original !== 'function') continue;

    define(proto, name, function (this: unknown, ...args: unknown[]) {
      const state = states.get(this as object);
      if (!state) return original.apply(this, args);
      const plan = prepare(state, shape, deny, args);
      const { lookups, keys } = collect(state, plan.items);
      const prepared = plan.finish(runSync(lookups), keys);
      if ('refuse' in prepared) return failed();
      return prepared.done(callOrSkip(original, this, prepared, shape));
    });

    if (twin) {
      define(proto, twin, async function (this: unknown, ...args: unknown[]) {
        const state = states.get(this as object);
        if (!state) return (this as Record<string, AnyFn>)[name]!.apply(this, args);
        const plan = prepare(state, shape, deny, args);
        const { lookups, keys } = collect(state, plan.items);
        const prepared = plan.finish(await runAsync(state, lookups), keys);
        if ('refuse' in prepared) return failed();
        return prepared.done(callOrSkip(original, this, prepared, shape));
      });
    }
  }
}

// Nothing to ask the engine when every request of a batch was refused, or when a single one was.
function callOrSkip(original: AnyFn, self: unknown, prepared: { call: unknown[]; done: (r: unknown) => unknown }, shape: Shape): unknown {
  if (prepared.call.length === 0) return undefined;
  if (shape === 'many' && Array.isArray(prepared.call[1]) && prepared.call[1].length === 0) return [];
  return original.apply(self, prepared.call);
}

function stateFor(instance: { catalog?: () => unknown }, spec: unknown, hooks: Hooks): State {
  const catalog = (typeof instance.catalog === 'function' ? instance.catalog() : {}) as {
    targetKinds?: string[];
    broadTargets?: string[];
    permissions?: Array<{ key: string }>;
  };
  const names = new Set<string>();
  const declared = (spec as { roles?: Array<{ role?: string; inherits?: string[] }> } | null)?.roles;
  if (Array.isArray(declared)) {
    for (const r of declared) {
      if (typeof r?.role === 'string') names.add(r.role);
      if (Array.isArray(r?.inherits)) for (const p of r.inherits) names.add(p);
    }
  }
  const timeout = hooks.timeoutMs;
  return {
    hooks,
    mode: hooks.unknown === 'error' || hooks.unknown === 'ignore' ? hooks.unknown : 'warn',
    timeoutMs: typeof timeout === 'number' && Number.isFinite(timeout) && timeout > 0 ? timeout : DEFAULT_TIMEOUT_MS,
    kinds: new Set([...(catalog.targetKinds ?? []), ...(catalog.broadTargets ?? [])]),
    permissions: new Set((catalog.permissions ?? []).map((p) => p.key)),
    // A policy that declares no roles gives nothing to compare a role against.
    roles: names.size > 0 ? names : undefined,
    warned: new Set(),
  };
}

/**
 * The `Engine` class with `hooks.resolver` understood. Engines built without it are untouched: the patched methods
 * hand them straight to the original. Apply it last, after the text guard and the fast paths.
 */
export function withResolver<T>(engine: T): T {
  const target = engine as unknown as { prototype: Record<string, unknown> };
  install(target.prototype);
  const proxy: unknown = new Proxy(engine as unknown as new (...args: unknown[]) => object, {
    construct(klass, args, newTarget) {
      const hooks = args[1] as (Record<string, unknown> & { resolver?: Hooks }) | undefined;
      const resolver = hooks && typeof hooks === 'object' ? hooks.resolver : undefined;
      let rest = args;
      if (hooks && typeof hooks === 'object' && 'resolver' in hooks) {
        const { resolver: _drop, ...others } = hooks;
        rest = [args[0], others, ...args.slice(2)];
      }
      const instance = Reflect.construct(klass, rest, newTarget === proxy ? klass : newTarget);
      if (resolver !== undefined) {
        if (typeof resolver !== 'object' || resolver === null) fail('INVALID_INPUT', 'hooks.resolver must be an object');
        for (const name of ['resourcePath', 'subjectRoles'] as const) {
          if (resolver[name] !== undefined && typeof resolver[name] !== 'function') fail('INVALID_INPUT', `hooks.resolver.${name} must be a function`);
        }
        states.set(instance, stateFor(instance as { catalog?: () => unknown }, args[0], resolver));
      }
      return instance;
    },
  });
  return proxy as T;
}
