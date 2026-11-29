// Browser and Deno: WebAssembly.
import init, { initSync } from '../wasm/strig.js';
import * as glue from '../wasm/strig.js';
import { makeDsl, type DslBinding } from './dsl.js';
import { installFastPaths } from './fast.js';
import { withResolver } from './resolver.js';
import { guardWasm } from './wasm-guard.js';
import { guardText } from './well-formed.js';
import type { Strig } from './index.js';

type Binding = Pick<Strig, 'Engine' | 'Context' | 'Exclusive' | 'auditEstimate' | 'verifyAuditChain' | 'verifyMerkleInclusion' | 'verifyMerkleConsistency' | 'verifyTimestamp'> & DslBinding;

let ready: Promise<Strig> | undefined;
let pending = false;
let current: Strig | undefined;

function build(): Strig {
  const binding = guardText(guardWasm(glue) as unknown as Binding);
  installFastPaths(binding);
  current = {
    Engine: withResolver(binding.Engine),
    Context: binding.Context,
    auditEstimate: binding.auditEstimate,
    verifyAuditChain: binding.verifyAuditChain,
    verifyMerkleInclusion: binding.verifyMerkleInclusion,
    verifyMerkleConsistency: binding.verifyMerkleConsistency,
    verifyTimestamp: binding.verifyTimestamp,
    Exclusive: binding.Exclusive,
    ...makeDsl(binding),
    backend: 'wasm',
  } satisfies Strig;
  return current;
}

/**
 * This entry only has the WebAssembly backend. Asking for another one (`backend: 'native'`) is an error, so code written
 * for Node does not get a different engine than the one it asked for.
 */
function refuseNative(options: { backend?: string } | undefined): void {
  const backend = options?.backend;
  if (backend !== undefined && backend !== 'auto' && backend !== 'wasm') {
    throw new TypeError(`Strig: the browser entry only has the WebAssembly backend; backend: ${JSON.stringify(backend)} is not available here`);
  }
}

/**
 * Fetches and instantiates the `.wasm`. A failed load is not cached: the next call tries again.
 * When the server answers with the wrong MIME type, the glue falls back from `instantiateStreaming` to `arrayBuffer`.
 */
export function load(options: { backend?: 'auto' | 'wasm'; wasm?: string | URL | Response | BufferSource | WebAssembly.Module } = {}): Promise<Strig> {
  try {
    refuseNative(options);
  } catch (error) {
    return Promise.reject(error);
  }
  if (current) return Promise.resolve(current);
  // A load already in flight is the only one: a second `init` would instantiate the module again after the first
  // finished, and objects made in between would be served by the other instance's memory.
  if (ready) return ready;
  pending = true;
  const attempt = init(options.wasm ? { module_or_path: options.wasm } : undefined).then(build);
  ready = attempt;
  const settle = (): void => {
    if (ready === attempt) pending = false;
  };
  attempt.then(settle, () => {
    settle();
    if (ready === attempt) ready = undefined;
  });
  return attempt;
}

/**
 * Synchronous load for callers that already hold the module: `WebAssembly.Module` or the bytes. It never fetches.
 * Invalid input throws and leaves nothing loaded, and so does calling it while `load()` is still in flight (await it
 * instead: two instances would serve each other's objects). Compiling bytes blocks the thread, and browsers limit synchronous
 * compilation on the main thread; pass a `WebAssembly.Module` compiled elsewhere when the `.wasm` is large.
 */
export function loadSync(options: { backend?: 'auto' | 'wasm'; wasm: BufferSource | WebAssembly.Module }): Strig {
  refuseNative(options);
  if (current) return current;
  if (pending) throw new TypeError('Strig: loadSync cannot run while load() is still in flight; await load() instead');
  const source = options?.wasm;
  if (!(source instanceof WebAssembly.Module) && !ArrayBuffer.isView(source) && !(source instanceof ArrayBuffer)) {
    throw new TypeError('Strig: loadSync needs { wasm } as a WebAssembly.Module or the .wasm bytes');
  }
  initSync({ module: source });
  return build();
}

/** The engine once `load()` resolved or `loadSync()` returned; `undefined` before that, so nothing is ever allowed early. */
export function loaded(): Strig | undefined {
  return current;
}

export * from './protocol.js';
