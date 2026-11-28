// A wasm instance that trapped, or that a JavaScript exception unwound through, is not usable: borrows the glue
// took are never given back and the shadow stack pointer may be off. Every call through `guardWasm` fails closed
// after such a failure, instead of answering from state nobody can vouch for. Recreate the module to recover.
type AnyFn = (this: unknown, ...args: unknown[]) => unknown;

const guarded = new WeakSet<object>();

function brokenError(): Error {
  const error = new Error('the WebAssembly instance is unusable after an internal failure; reload it');
  (error as Error & { code: string }).code = 'INTERNAL';
  return error;
}

// A trap (`WebAssembly.RuntimeError`) or a stack overflow (`RangeError`, including a failed memory grow) unwound through
// wasm frames. Everything else is raised before or after them: an error with a stable `code` from the binding, a
// `TypeError` for an argument of the wrong class, the glue's refusal of a re-entrant borrow.
function breaksInstance(error: unknown): boolean {
  return error instanceof WebAssembly.RuntimeError || error instanceof RangeError;
}

/** Wraps the exports of the wasm glue so that a trap poisons the whole instance. Idempotent per module object. */
export function guardWasm<T extends object>(glue: T): T {
  let broken = false;
  const run = <R>(call: () => R): R => {
    if (broken) throw brokenError();
    try {
      return call();
    } catch (error) {
      if (breaksInstance(error)) broken = true;
      throw error;
    }
  };
  const wrapFn = (fn: AnyFn): AnyFn =>
    function (this: unknown, ...args: unknown[]) {
      return run(() => fn.apply(this, args));
    };
  const patchPrototype = (proto: Record<string, unknown>): void => {
    if (guarded.has(proto)) return;
    guarded.add(proto);
    for (const name of Object.getOwnPropertyNames(proto)) {
      if (name === 'constructor') continue;
      const descriptor = Object.getOwnPropertyDescriptor(proto, name)!;
      if (typeof descriptor.value === 'function') descriptor.value = wrapFn(descriptor.value as AnyFn);
      if (descriptor.get) descriptor.get = wrapFn(descriptor.get as AnyFn) as () => unknown;
      if (descriptor.set) descriptor.set = wrapFn(descriptor.set as AnyFn) as (v: unknown) => void;
      Object.defineProperty(proto, name, descriptor);
    }
  };

  const out: Record<string, unknown> = {};
  for (const name of Object.keys(glue)) {
    const value = (glue as Record<string, unknown>)[name];
    if (typeof value !== 'function') {
      out[name] = value;
    } else if ((value as { prototype?: object }).prototype && /^[A-Z]/.test(name)) {
      patchPrototype((value as { prototype: Record<string, unknown> }).prototype);
      out[name] = new Proxy(value, {
        construct: (target, args, newTarget) => run(() => Reflect.construct(target, args, newTarget === out[name] ? target : newTarget)),
        get: (target, key, receiver) => {
          const member = Reflect.get(target, key, receiver);
          return typeof member === 'function' && key !== 'prototype' && key !== 'constructor' ? wrapFn(member as AnyFn) : member;
        },
      });
    } else if (name === 'initSync' || name === 'default') {
      out[name] = value;
    } else {
      out[name] = wrapFn(value as AnyFn);
    }
  }
  return out as T;
}
