import { load, loaded } from '@the-hades-organization/strig';
import wasm from '@the-hades-organization/strig/wasm?url';

const out = document.getElementById('out')!;

const spec = { catalog: { targetKinds: ['project'], permissions: [{ key: 'project.view', targets: ['project'] }] } };
const grant = { id: 'g1', subject: { kind: 'user', id: 'ana' }, permission: 'project.view', target: { kind: 'project', id: 'p1' }, effect: 'allow' };

// Anything before the load denies: `loaded()` is undefined, so there is no engine to ask.
function canView(userId: string): boolean {
  const strig = loaded();
  if (!strig) return false;
  const engine = new strig.Engine(spec as never);
  const context = new strig.Context({ grants: [grant] as never });
  return engine.check(context, { subject: { kind: 'user', id: userId }, permission: 'project.view', resource: { path: [{ kind: 'project', id: 'p1' }] } } as never);
}

const before = canView('ana');
try {
  // The wasm URL goes through the bundler. If the webview serves it with the wrong MIME type, the load falls back
  // to reading the bytes, so it still resolves. An error here leaves `loaded()` empty and every check denies.
  await load({ wasm });
  out.textContent = `before=${before} ana=${canView('ana')} bob=${canView('bob')}`;
} catch (error) {
  out.textContent = `load failed (denying): ${String(error)}`;
}
