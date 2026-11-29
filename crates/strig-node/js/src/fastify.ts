// Fastify `preHandler` for Strig. The caller supplies how to read the subject, the permission and the resource.
import type { Resource } from './protocol.js';
import { createAuthorizer } from './web-core.js';
import type { AuthorizerOptions } from './web-core.js';
import { createRouteDecider, fastifyRoutedPath } from './route-table.js';
import type { RouteTableOptions } from './route-table.js';

export type { AuthorizerOptions, LocalMode, Outcome, ErrorBody } from './web-core.js';
export type { RouteRule, RouteTableOptions, RouteParams } from './route-table.js';

// The request, reply and instance types are the caller's Fastify ones; only the members used here are named.
interface FastifyReply {
  code(status: number): { send(body: unknown): unknown };
}

type PreHandler<Req> = (request: Req, reply: FastifyReply) => Promise<unknown>;

interface FastifyInstanceLike {
  decorate(name: string, value: unknown): unknown;
}

/**
 * `preHandler` that lets the request continue only on an allow. A deny answers 403 (configurable), an unreachable or
 * failing decision service answers 503, an unidentified caller 401 and an extractor error 500.
 *
 * @example
 * ```ts
 * import Fastify from 'fastify';
 * import { scopeFromString } from '@the-hades-organization/strig';
 * import { authorize } from '@the-hades-organization/strig/fastify';
 *
 * const app = Fastify();
 * app.put(
 *   '/projects/:id',
 *   {
 *     preHandler: authorize({
 *       subject: (req) => req.user, // set by your authentication hook
 *       permission: 'project.edit',
 *       resource: (req) => scopeFromString(`project:${(req.params as { id: string }).id}/org:acme`),
 *       local: { engine, context },
 *     }),
 *   },
 *   async () => ({ ok: true }),
 * );
 * ```
 */
export function authorize<Req = any>(options: AuthorizerOptions<Req>): PreHandler<Req> {
  const decide = createAuthorizer(options);
  return async function strigPreHandler(request, reply) {
    const outcome = await decide(request);
    if (outcome.kind === 'allow') return;
    return reply.code(outcome.status).send(outcome.body);
  };
}

/** `can(permission, resource?)` builds one `preHandler` per route from shared options. */
export function createCan<Req = any>(
  options: AuthorizerOptions<Req>,
): (permission: string, resource?: Resource | ((request: Req) => Resource)) => PreHandler<Req> {
  const decide = createAuthorizer(options);
  return (permission, resource) => {
    if (typeof permission !== 'string' || permission === '') throw new TypeError('permission must be a non-empty text');
    return async (request, reply) => {
      const outcome = await decide(request, { permission, resource });
      if (outcome.kind === 'allow') return;
      return reply.code(outcome.status).send(outcome.body);
    };
  };
}

/**
 * Global hook for a central route table, deny by default: `fastify.addHook('onRequest', authorizeRoutes(options))`
 * before the routes. The table decides on the route Fastify resolved (its pattern with the params filled in), not on the raw URL, so router options such as `useSemicolonDelimiter` cannot send a request to a handler through a looser rule. A request no rule covers answers 403 (unknown URLs and requests with no resolved route included), a `public: true` rule passes
 * without reading the subject. Per-route `can()` still runs after it, so it only narrows.
 */
export function authorizeRoutes<Req = any>(options: RouteTableOptions<Req>): PreHandler<Req> {
  const decide = createRouteDecider<Req>(options, (request: any) => ({ method: request.method, url: fastifyRoutedPath(request), caseSensitive: true }));
  return async function strigRouteHook(request, reply) {
    const outcome = await decide(request);
    if (outcome.kind === 'allow') return;
    return reply.code(outcome.status).send(outcome.body);
  };
}

/** Fastify plugin: `fastify.register(plugin, options)` adds `fastify.strigCan(permission, resource?)`. */
export async function plugin(fastify: FastifyInstanceLike, options: AuthorizerOptions): Promise<void> {
  fastify.decorate('strigCan', createCan(options));
}
(plugin as unknown as Record<symbol, boolean>)[Symbol.for('skip-override')] = true;

export { MissingPeerError } from './web-core.js';
export { RemoteClient, CircuitBreaker } from './remote.js';
