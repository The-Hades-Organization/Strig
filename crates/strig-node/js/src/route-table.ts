// One table that says which permission every route needs, shared by the express, fastify and nestjs integrations.
// Deny by default: a request no rule covers is refused (403). A route is public only when its rule says `public: true`.
import type { Resource } from './protocol.js';
import { createAuthorizer } from './web-core.js';
import type { AuthorizerOptions, Outcome } from './web-core.js';

/** Values captured by `:name` segments, and by a trailing wildcard under the key `*`. */
export type RouteParams = Record<string, string>;

/**
 * One line of the table. `path` uses the frameworks' own syntax: literal segments, `:name` for one segment and a
 * trailing `*` for one or more segments (Express 5 `*name` and Fastify `*` are the same thing). Exactly one of
 * `permission` and `public: true` is given. `resource` has the shape of the `@Can` resolver plus the matched params:
 * at app level Express has not filled `req.params` yet, so read the id from `params`.
 */
export interface RouteRule<Req = any> {
  /** `'GET'`, `['GET', 'HEAD']` or `'*'` for any method. A HEAD request is covered by a GET rule. */
  method: string | readonly string[];
  /** Path pattern starting with `/`. */
  path: string;
  /** Permission the route needs. Not allowed together with `public`. */
  permission?: string;
  /** `true` lets the route through without reading the subject. Not allowed together with `permission` or `resource`. */
  public?: boolean;
  /** Resource to check on. Without it, the integration's own `resource` option is used. */
  resource?: Resource | ((request: Req, params: RouteParams) => Resource);
}

/** The authorizer options without `permission` (each rule has its own), plus the table. */
export type RouteTableOptions<Req = any> = Omit<AuthorizerOptions<Req>, 'permission'> & {
  /**
   * Compare literal segments ignoring case. The default follows the framework's own router, because a table that
   * disagrees with it can send a request to a protected handler through a looser rule: Express false (its default),
   * Fastify true (its default; set this to false if you turned its `caseSensitive` off), Nest by platform.
   */
  caseSensitive?: boolean;
  /** The table. The first rule that matches a request decides it, so write the specific ones first. */
  routes: readonly RouteRule<Req>[];
};

/** The rule a request matched and the params it captured. */
export interface RouteMatch<Req = any> {
  /** The matching rule. */
  rule: RouteRule<Req>;
  /** Params captured from the URL. */
  params: RouteParams;
}

/** A validated route table with its matcher. */
export interface CompiledRoutes<Req = any> {
  /** The rules as given. */
  rules: readonly RouteRule<Req>[];
  /**
   * The first rule that covers `method` and `url` (path with an optional query), or `undefined`. Every segment is
   * percent-decoded before it is compared, as the frameworks do before routing; `caseSensitive` is true unless given.
   */
  match(method: string, url: string, caseSensitive?: boolean): RouteMatch<Req> | undefined;
}

interface Compiled<Req> {
  rule: RouteRule<Req>;
  methods: readonly string[];
  segments: readonly string[];
  wildcard: boolean;
}

const ANY = '*';

function compile<Req>(rule: RouteRule<Req>, index: number): Compiled<Req> {
  const where = `routes[${index}]`;
  if (rule === null || typeof rule !== 'object') throw new TypeError(`${where} must be an object`);
  const methods = (Array.isArray(rule.method) ? rule.method : [rule.method]).map((m: unknown) => {
    if (typeof m !== 'string' || m === '') throw new TypeError(`${where}.method must be a non-empty text or a list of them`);
    return m.toUpperCase();
  });
  if (methods.length === 0) throw new TypeError(`${where}.method must not be empty`);
  const isPublic = rule.public === true;
  if (isPublic === (rule.permission !== undefined)) throw new TypeError(`${where} needs exactly one of \`permission\` and \`public: true\``);
  if (!isPublic && (typeof rule.permission !== 'string' || rule.permission === '')) throw new TypeError(`${where}.permission must be a non-empty text`);
  if (isPublic && rule.resource !== undefined) throw new TypeError(`${where} is public: it takes no \`resource\``);
  if (typeof rule.path !== 'string' || !rule.path.startsWith('/')) throw new TypeError(`${where}.path must start with "/"`);
  const segments = rule.path === '/' ? [] : rule.path.split('/').slice(1);
  if (segments.length > 0 && segments[segments.length - 1] === '') segments.pop();
  segments.forEach((segment, i) => {
    const last = i === segments.length - 1;
    if (segment === '') throw new TypeError(`${where}.path has an empty segment`);
    if (segment.startsWith('*') && !last) throw new TypeError(`${where}.path: a wildcard is only valid as the last segment`);
    if (segment.startsWith(':') && (segment.length === 1 || /[?+*()]/.test(segment))) throw new TypeError(`${where}.path: "${segment}" is not a plain :name (write one rule per optional shape)`);
    if (!segment.startsWith(':') && !segment.startsWith('*') && /[:*()?]/.test(segment)) throw new TypeError(`${where}.path: "${segment}" mixes a pattern into a literal segment`);
  });
  const wildcard = segments.length > 0 && segments[segments.length - 1]!.startsWith('*');
  return { rule, methods, segments: wildcard ? segments.slice(0, -1) : segments, wildcard };
}

function requestSegments(url: string): string[] | undefined {
  const end = url.search(/[?#]/);
  const path = end < 0 ? url : url.slice(0, end);
  if (!path.startsWith('/')) return undefined;
  if (path === '/') return [];
  const parts = path.split('/').slice(1);
  if (parts[parts.length - 1] === '') parts.pop();
  return parts.includes('') ? undefined : parts;
}

// Decoded one segment at a time, so an escaped slash (`%2F`) stays inside its segment. A malformed escape gives
// `undefined`: no rule matches and the request is refused.
function decodeSegments(parts: readonly string[]): string[] | undefined {
  try {
    return parts.map((part) => decodeURIComponent(part));
  } catch {
    return undefined;
  }
}

function matchPath(entry: Compiled<any>, parts: readonly string[], caseSensitive: boolean): RouteParams | undefined {
  const { segments, wildcard } = entry;
  if (wildcard ? parts.length <= segments.length : parts.length !== segments.length) return undefined;
  const params: RouteParams = {};
  for (let i = 0; i < segments.length; i += 1) {
    const segment = segments[i]!;
    if (segment.startsWith(':')) params[segment.slice(1)] = parts[i]!;
    else if (caseSensitive ? segment !== parts[i] : segment.toLowerCase() !== parts[i]!.toLowerCase()) return undefined;
  }
  if (wildcard) params[ANY] = parts.slice(segments.length).join('/');
  return params;
}

/** Validates the table (a bad rule throws `TypeError` at startup, never at request time) and builds the matcher. */
export function compileRoutes<Req = any>(rules: readonly RouteRule<Req>[]): CompiledRoutes<Req> {
  if (!Array.isArray(rules)) throw new TypeError('routes must be an array of rules');
  const entries = rules.map(compile<Req>);
  return {
    rules,
    match(method, url, caseSensitive = true) {
      const raw = requestSegments(url);
      const parts = raw && decodeSegments(raw);
      if (!parts) return undefined;
      const verb = method.toUpperCase();
      for (const entry of entries) {
        const verbOk = entry.methods.some((m) => m === ANY || m === verb || (verb === 'HEAD' && m === 'GET'));
        const params = verbOk ? matchPath(entry, parts, caseSensitive) : undefined;
        if (params) return { rule: entry.rule, params };
      }
      return undefined;
    },
  };
}

/**
 * The path of the route a Fastify request was routed to, with its params filled back in: the table then decides on
 * what the router chose and not on a second reading of the raw URL (which can differ with `;` delimiters, case
 * options or rewrites). No resolved route (a 404) or a param that cannot be filled gives `''`, which no rule matches.
 */
export function fastifyRoutedPath(request: any): string {
  const pattern: unknown = request?.routeOptions?.url ?? request?.routerPath;
  if (typeof pattern !== 'string' || !pattern.startsWith('/')) return '';
  const params: Record<string, unknown> = request.params ?? {};
  const encode = (value: unknown): string | undefined => (typeof value === 'string' ? encodeURIComponent(value) : undefined);
  let missing = false;
  const path = pattern
    .split('/')
    .map((segment) => {
      if (segment === '*') {
        const rest = typeof params['*'] === 'string' ? params['*'].split('/').map(encodeURIComponent).join('/') : undefined;
        if (rest === undefined) missing = true;
        return rest ?? '';
      }
      return segment.replace(/:([A-Za-z0-9_$]+)(\((?:[^()]|\([^()]*\))*\))?/g, (_all, name: string) => {
        const value = encode(params[name]);
        if (value === undefined) missing = true;
        return value ?? '';
      });
    })
    .join('/');
  return missing ? '' : path;
}

const refusal = (status: number, code: string, message: string): Outcome => ({ kind: code === 'forbidden' ? 'deny' : 'error', status, body: { error: { code, message } } });

/**
 * Builds the function the adapters call: it finds the rule for `locate(request)` and runs the usual decision with the
 * rule's permission and resource. No rule: deny. `public` rule: allow without reading the subject. A request whose
 * method or URL cannot be read is refused with `errorStatus`. `alsoUrls` are further readings of the request that must
 * match the very same rule as `url`.
 */
export function createRouteDecider<Req = any>(
  options: RouteTableOptions<Req>,
  locate: (request: Req) => { method: string; url: string; caseSensitive?: boolean; alsoUrls?: readonly string[] },
): (request: Req) => Promise<Outcome> {
  const { routes, caseSensitive: _caseSensitive, ...rest } = options ?? ({} as RouteTableOptions<Req>);
  const table = compileRoutes(routes);
  const decide = createAuthorizer<Req>(rest);
  const denied = refusal(rest.denyStatus ?? 403, 'forbidden', 'access is denied');
  return async (request) => {
    let match: RouteMatch<Req> | undefined;
    try {
      const { method, url, caseSensitive, alsoUrls } = locate(request);
      const cs = options.caseSensitive ?? caseSensitive;
      match = table.match(method, url, cs);
      // Other readings of the same request (a rewritten URL) must land on the same rule, or the request is refused.
      for (const other of alsoUrls ?? []) {
        if (match && table.match(method, other, cs)?.rule !== match.rule) match = undefined;
      }
    } catch (error) {
      try {
        rest.onError?.(error, request);
      } catch {
        // the refusal stands whatever the logger does
      }
      return refusal(rest.errorStatus ?? 500, 'internal', 'the decision could not be computed; access is denied');
    }
    if (!match) return denied;
    const { rule, params } = match;
    if (rule.public) return { kind: 'allow' };
    const resource = typeof rule.resource === 'function' ? (req: Req) => (rule.resource as (r: Req, p: RouteParams) => Resource)(req, params) : rule.resource;
    return decide(request, { permission: rule.permission, resource });
  };
}
