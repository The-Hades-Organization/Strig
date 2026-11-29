// NestJS integration for Strig: the `@Can(permission, resolver?)` decorator and `StrigGuard`.
import type { Resource } from './protocol.js';
import { createAuthorizer, requirePeer } from './web-core.js';
import type { AuthorizerOptions, Outcome } from './web-core.js';
import { createRouteDecider, fastifyRoutedPath } from './route-table.js';
import type { RouteTableOptions } from './route-table.js';

export type { AuthorizerOptions, LocalMode, Outcome, ErrorBody } from './web-core.js';
export type { RouteRule, RouteTableOptions, RouteParams } from './route-table.js';

interface ExecutionContextLike {
  getHandler(): Function;
  getClass(): Function;
  getType?(): string;
  switchToHttp(): { getRequest(): any };
}

interface CanMetadata {
  permission: string;
  resolver?: (request: any) => Resource;
}

interface NestCommon {
  SetMetadata(key: string, value: unknown): MethodDecorator & ClassDecorator;
  HttpException: new (response: unknown, status: number) => Error;
}

// `reflect-metadata` is the Nest project's own: it installs these on `Reflect` before any guard runs.
const reflect = Reflect as unknown as { getMetadata(key: string, target: object): CanMetadata | undefined };

// Loaded on first use, not at import, so `require('@the-hades-organization/strig/nestjs')` works from a CommonJS Nest project.
let nest: NestCommon | undefined;
const peer = (): NestCommon => (nest ??= requirePeer('@nestjs/common', 'nestjs'));

/** Metadata key under which `@Can` stores its declaration. */
export const STRIG_CAN: string = 'strig:can';

/**
 * Declares the permission a handler (or a controller) needs. `resolver(request)` returns the resource and wins over the
 * guard's default `resource`. Without the guard nothing is checked, and a guarded handler without `@Can` is refused.
 */
export function Can(permission: string, resolver?: (request: any) => Resource): MethodDecorator & ClassDecorator {
  if (typeof permission !== 'string' || permission === '') throw new TypeError('permission must be a non-empty text');
  return peer().SetMetadata(STRIG_CAN, { permission, resolver });
}

/**
 * Guard that checks the permission declared with `@Can` on the handler or the controller. The options are those of the Express integration without `permission`.
 * A guarded route with no `@Can` answers 500 (`errorStatus`, and `onError` is called): a missing declaration closes,
 * it never opens, so as a global guard (`APP_GUARD`) there is no way to leave one route public. Only HTTP contexts
 * are supported: GraphQL, WebSocket and RPC contexts answer 500.
 *
 * @example
 * ```ts
 * import { Controller, Put, UseGuards } from '@nestjs/common';
 * import { scopeFromString } from '@the-hades-organization/strig';
 * import { Can, StrigGuard } from '@the-hades-organization/strig/nestjs';
 *
 * @Controller('projects')
 * @UseGuards(new StrigGuard({ subject: (req) => req.user, local: { engine, context } }))
 * export class ProjectsController {
 *   @Put(':id')
 *   @Can('project.edit', (req) => scopeFromString(`project:${req.params.id}/org:acme`))
 *   update() {}
 * }
 * ```
 */
export class StrigGuard {
  private readonly options: AuthorizerOptions;
  private readonly decide: ReturnType<typeof createAuthorizer>;

  /** Throws `MissingPeerError` when `@nestjs/common` is not installed. */
  constructor(options: AuthorizerOptions) {
    peer(); // fail at construction, not on the first request, when @nestjs/common is missing
    this.options = options;
    this.decide = createAuthorizer(options);
  }

  /** `true` on an allow; otherwise throws an `HttpException` with the refusal's status and body. */
  async canActivate(context: ExecutionContextLike): Promise<boolean> {
    const { HttpException } = peer();
    const http = (context.getType?.() ?? 'http') === 'http';
    const meta: CanMetadata | undefined = http
      ? (reflect.getMetadata(STRIG_CAN, context.getHandler()) ?? reflect.getMetadata(STRIG_CAN, context.getClass()))
      : undefined;
    const outcome = meta ? await this.decide(context.switchToHttp().getRequest(), { permission: meta.permission, resource: meta.resolver }) : this.#refuse(http, context);
    if (outcome.kind === 'allow') return true;
    throw new HttpException(outcome.body, outcome.status);
  }

  #refuse(http: boolean, context: ExecutionContextLike): Outcome {
    try {
      this.options.onError?.(new Error(http ? 'a guarded handler has no @Can' : `unsupported execution context: ${context.getType?.()}`), context);
    } catch {
      // the refusal stands whatever the logger does
    }
    const status = this.options.errorStatus ?? 500;
    return { kind: 'error', status, body: { error: { code: 'internal', message: 'the decision could not be computed; access is denied' } } };
  }
}

/**
 * Global guard (`{ provide: APP_GUARD, useValue: new StrigRouteGuard(options) }`) driven by a central route table,
 * deny by default. Precedence: the table decides first, and a route it does not cover or denies is refused whatever
 * `@Can` says. When the table allows, a `@Can` on the handler or controller adds a second check that must also pass
 * (so `@Can` narrows, never opens), even on a `public` rule. A handler with no `@Can` is fine: the table is enough.
 * Case follows the platform: Fastify (a request with `raw`) compares literals case sensitive, Express ignores case; set
 * `caseSensitive` to override. Same HTTP-only limit as `StrigGuard`.
 */
export class StrigRouteGuard {
  private readonly options: RouteTableOptions;
  private readonly byTable: ReturnType<typeof createRouteDecider>;
  private readonly byCan: ReturnType<typeof createAuthorizer>;

  /** Throws `MissingPeerError` when `@nestjs/common` is not installed, and `TypeError` on an invalid table. */
  constructor(options: RouteTableOptions) {
    peer();
    this.options = options;
    this.byTable = createRouteDecider(options, (request: any) =>
      request.raw
        ? { method: request.method, url: fastifyRoutedPath(request), caseSensitive: true }
        : {
            method: request.method,
            url: request.originalUrl ?? request.url,
            caseSensitive: false,
            alsoUrls: typeof request.url === 'string' ? [`${request.baseUrl ?? ''}${request.url}`] : [],
          },
    );
    const { routes: _routes, caseSensitive: _caseSensitive, ...rest } = options;
    this.byCan = createAuthorizer(rest);
  }

  /** `true` when the table allows and any `@Can` also allows; otherwise throws an `HttpException`. */
  async canActivate(context: ExecutionContextLike): Promise<boolean> {
    const { HttpException } = peer();
    if ((context.getType?.() ?? 'http') !== 'http') throw new HttpException(this.#refuse(context), this.options.errorStatus ?? 500);
    const request = context.switchToHttp().getRequest();
    let outcome = await this.byTable(request);
    if (outcome.kind === 'allow') {
      const meta = reflect.getMetadata(STRIG_CAN, context.getHandler()) ?? reflect.getMetadata(STRIG_CAN, context.getClass());
      if (meta) outcome = await this.byCan(request, { permission: meta.permission, resource: meta.resolver });
    }
    if (outcome.kind === 'allow') return true;
    throw new HttpException(outcome.body, outcome.status);
  }

  #refuse(context: ExecutionContextLike): unknown {
    try {
      this.options.onError?.(new Error(`unsupported execution context: ${context.getType?.()}`), context);
    } catch {
      // the refusal stands whatever the logger does
    }
    return { error: { code: 'internal', message: 'the decision could not be computed; access is denied' } };
  }
}

export { MissingPeerError } from './web-core.js';
export { RemoteClient, CircuitBreaker } from './remote.js';
