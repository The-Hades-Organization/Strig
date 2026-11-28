import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { load, loadSync, loaded } from '../dist/browser.js';

const bytes = readFileSync(new URL('../wasm/strig_bg.wasm', import.meta.url));
const SPEC = { catalog: { targetKinds: ['document'], permissions: [{ key: 'document.view', targets: ['document'] }] } };

function engineWorks(strig: Awaited<ReturnType<typeof load>>): void {
  assert.equal(strig.backend, 'wasm');
  const engine = new strig.Engine(SPEC as never);
  const ctx = new strig.Context();
  const request = { subject: { kind: 'user', id: 'u' }, permission: 'document.view', resource: { path: [{ kind: 'document', id: 'd' }] } };
  assert.equal(engine.check(ctx, request as never), false, 'no grant: deny');
}

const scenario = process.argv[2];
switch (scenario) {
  case 'sync-invalid-fails-closed': {
    assert.equal(loaded(), undefined);
    for (const wasm of [new Uint8Array([1, 2, 3]), new Uint8Array(0), 'strig.wasm', undefined, null, 42, {}]) {
      assert.throws(() => loadSync({ wasm } as never), `${String(wasm)} must throw`);
      assert.equal(loaded(), undefined, 'nothing half-loaded');
    }
    assert.throws(() => loadSync(undefined as never));
    assert.equal(loaded(), undefined);
    engineWorks(loadSync({ wasm: bytes }));
    break;
  }
  case 'sync-bytes': {
    const strig = loadSync({ wasm: bytes });
    assert.equal(loaded(), strig);
    engineWorks(strig);
    assert.equal(loadSync({ wasm: bytes }), strig, 'idempotent');
    break;
  }
  case 'sync-module': {
    const strig = loadSync({ wasm: new WebAssembly.Module(bytes) });
    assert.equal(loaded(), strig);
    engineWorks(strig);
    break;
  }
  case 'load-missing-then-retry': {
    assert.equal(loaded(), undefined);
    await assert.rejects(load({ wasm: new URL('file:///nonexistent/strig_bg.wasm') }));
    assert.equal(loaded(), undefined, 'a failed load allows nothing');
    const strig = await load({ wasm: bytes });
    assert.equal(loaded(), strig, 'the failure was not cached');
    engineWorks(strig);
    break;
  }
  case 'load-http-error': {
    await assert.rejects(load({ wasm: new Response('nope', { status: 404, statusText: 'Not Found' }) }), /404/);
    assert.equal(loaded(), undefined);
    break;
  }
  case 'load-wrong-mime': {
    const strig = await load({ wasm: new Response(bytes, { headers: { 'content-type': 'text/plain' } }) });
    assert.equal(loaded(), strig);
    engineWorks(strig);
    break;
  }
  case 'load-bytes': {
    const strig = await load({ wasm: bytes });
    assert.equal(loaded(), strig);
    engineWorks(strig);
    break;
  }
  case 'load-after-sync-returns-same': {
    const sync = loadSync({ wasm: bytes });
    assert.equal(await load(), sync);
    break;
  }
  case 'node-entry': {
    const node = await import('../dist/node.js');
    assert.equal(node.loaded(), undefined);
    assert.throws(() => node.loadSync({ wasm: bytes } as never), TypeError);
    assert.equal(node.loaded(), undefined);
    const strig = await node.load({ backend: 'wasm' });
    assert.equal(node.loaded(), strig);
    break;
  }
  default:
    throw new Error(`unknown scenario ${scenario}`);
}
