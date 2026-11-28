import { PermissionClient } from '@the-hades-organization/strig/client';
import type { Resource } from '@the-hades-organization/strig/protocol';
import { encodeSse } from '@the-hades-organization/strig/protocol';
import type { Strig } from '@the-hades-organization/strig';

export const project: Resource = { path: [{ kind: 'project', id: 'p1' }] };

const SPEC = {
  catalog: {
    targetKinds: ['project'],
    permissions: [
      { key: 'project.view', targets: ['project'] },
      { key: 'project.edit', targets: ['project'] },
    ],
  },
};
const ana = { kind: 'user' as const, id: 'ana', roles: [{ role: 'member' }] };
const grants = [{ id: 'g1', subject: { kind: 'role', id: 'member' }, permission: 'project.view', target: { kind: 'project' }, effect: 'allow' }];

/**
 * Stands in for the decision server so the example runs alone: it answers the stream with the capabilities the same
 * engine computes. In an app, `url` points at your server (see "Real-time permissions" in the README).
 */
function demoStream(strig: Strig, engine: InstanceType<Strig['Engine']>): typeof fetch {
  return (async (_url: unknown, init?: RequestInit) => {
    const context = new strig.Context({ grants: grants as never });
    const set = engine.capabilities(context, ana, project);
    const bytes = new TextEncoder().encode(encodeSse({ type: 'hello', origin: 'demo' }) + encodeSse({ type: 'capabilities', scope: project, set }));
    // The stream stays open, like a real one: a stream that ends reads as a lost connection and denies.
    const body = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(bytes);
        init?.signal?.addEventListener('abort', () => controller.error(Object.assign(new Error('aborted'), { name: 'AbortError' })));
      },
    });
    return new Response(body, { status: 200, headers: { 'content-type': 'text/event-stream' } });
  }) as typeof fetch;
}

export function createClient(strig: Strig): PermissionClient<'project.view' | 'project.edit'> {
  const engine = new strig.Engine(SPEC as never);
  return new PermissionClient({ url: 'http://localhost/stream', scopes: [project], strig, engine: engine as never, fetch: demoStream(strig, engine) });
}
