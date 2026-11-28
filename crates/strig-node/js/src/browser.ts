// Navegador e Deno: WebAssembly.
import init, { initSync } from '../wasm/strig.js';
import * as glue from '../wasm/strig.js';
import { makeDsl, type DslBinding } from './dsl.js';
import { installFastPaths } from './fast.js';
import { guardWasm } from './wasm-guard.js';
import type { Strig } from './index.js';

type Binding = Pick<Strig, 'Engine' | 'Context' | 'Exclusive' | 'auditEstimate' | 'verifyAuditChain' | 'verifyMerkleInclusion' | 'verifyMerkleConsistency' | 'verifyTimestamp'> & DslBinding;

let ready: Promise<Strig> | undefined;
let current: Strig | undefined;

function build(): Strig {
  const binding = guardWasm(glue) as unknown as Binding;
  installFastPaths(binding);
  current = {
    Engine: binding.Engine,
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
 * Fetches and instantiates the `.wasm`. A failed load is not cached: the next call tries again.
 * When the server answers with the wrong MIME type, the glue falls back from `instantiateStreaming` to `arrayBuffer`.
 */
export function load(options: { wasm?: string | URL | Response | BufferSource | WebAssembly.Module } = {}): Promise<Strig> {
  if (current) return Promise.resolve(current);
  const attempt = init(options.wasm ? { module_or_path: options.wasm } : undefined).then(build);
  ready ??= attempt;
  attempt.catch(() => {
    if (ready === attempt) ready = undefined;
  });
  return ready;
}

/**
 * Synchronous load for callers that already hold the module: `WebAssembly.Module` or the bytes. It never fetches.
 * Invalid input throws and leaves nothing loaded. Compiling bytes blocks the thread, and browsers limit synchronous
 * compilation on the main thread; pass a `WebAssembly.Module` compiled elsewhere when the `.wasm` is large.
 */
export function loadSync(options: { wasm: BufferSource | WebAssembly.Module }): Strig {
  if (current) return current;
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
