// Bounded nesting at the binding boundary (both backends, one process each) and a poisoned wasm instance.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { guardWasm } from '../dist/wasm-guard.js';
import { harness } from './web-suite.js';

const { test } = harness('wasm-depth');
const child = new URL('./wasm-depth-child.js', import.meta.url).pathname;

for (const backend of ['native', 'wasm']) {
  await test(`deep nesting is refused with INVALID_ARGUMENT and leaves the instance intact (${backend})`, () => {
    execFileSync(process.execPath, [child], { stdio: 'pipe', env: { ...process.env, STRIG_BACKEND: backend } });
  });
}

await test('a trap poisons the wasm instance: every later call fails closed', () => {
  let calls = 0;
  class Context {
    size = 0;
    setGrants(): void {
      calls += 1;
      throw new RangeError('Maximum call stack size exceeded');
    }
    grants(): string {
      calls += 1;
      return 'old grants';
    }
  }
  const glue = guardWasm({ Context, helper: () => 'ok' }) as unknown as { Context: new () => Context; helper(): string };
  const ctx = new glue.Context();
  assert.equal(ctx.grants(), 'old grants');
  assert.throws(() => ctx.setGrants(), RangeError);
  const after = calls;
  assert.throws(() => ctx.grants(), (e: { code?: string }) => e.code === 'INTERNAL', 'no answer from the old state');
  assert.throws(() => new glue.Context(), (e: { code?: string }) => e.code === 'INTERNAL', 'not even a new object');
  assert.throws(() => glue.helper(), (e: { code?: string }) => e.code === 'INTERNAL');
  assert.equal(calls, after, 'nothing reached the instance');
});

await test('an error with a code or a TypeError does not poison the instance', () => {
  class Engine {
    fail(kind: string): never {
      if (kind === 'coded') throw Object.assign(new Error('bad'), { code: 'INVALID_ARGUMENT' });
      throw new TypeError('wrong class');
    }
    ok(): string {
      return 'ok';
    }
  }
  const glue = guardWasm({ Engine }) as unknown as { Engine: new () => Engine };
  const engine = new glue.Engine();
  assert.throws(() => engine.fail('coded'));
  assert.throws(() => engine.fail('type'), TypeError);
  assert.equal(engine.ok(), 'ok');
});
