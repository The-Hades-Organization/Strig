// Text that is not well-formed UTF-16 (a lone surrogate, which `JSON.parse` of client input can produce) cannot cross
// into the engine intact: both backends would replace it with U+FFFD, so `ann\uD800` would be the same subject as
// `ann�`. The values are refused here, with the stable `INVALID_ARGUMENT` code, before they cross.
type AnyFn = (this: unknown, ...args: unknown[]) => unknown;

const LONE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;
const MAX_DEPTH = 128;
const guarded = new WeakSet<object>();

function wellFormed(text: string): boolean {
  const native = (text as { isWellFormed?: () => boolean }).isWellFormed;
  return typeof native === 'function' ? native.call(text) : !LONE.test(text);
}

function refuse(): never {
  const error = new Error('argument: text is not well-formed UTF-16 (lone surrogate)');
  (error as Error & { code: string }).code = 'INVALID_ARGUMENT';
  throw error;
}

function walk(value: unknown, depth: number): void {
  if (typeof value === 'string') {
    if (!wellFormed(value)) refuse();
    return;
  }
  if (typeof value !== 'object' || value === null || depth > MAX_DEPTH) return;
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i += 1) walk(value[i], depth + 1);
    return;
  }
  for (const key of Object.keys(value)) {
    if (!wellFormed(key)) refuse();
    walk((value as Record<string, unknown>)[key], depth + 1);
  }
}

function check(args: unknown[]): void {
  for (const arg of args) walk(arg, 0);
}

const guard = (fn: AnyFn): AnyFn =>
  function (this: unknown, ...args: unknown[]) {
    check(args);
    return fn.apply(this, args);
  };

function patchPrototype(proto: Record<string, unknown>): void {
  if (guarded.has(proto)) return;
  guarded.add(proto);
  for (const name of Object.getOwnPropertyNames(proto)) {
    if (name === 'constructor') continue;
    const descriptor = Object.getOwnPropertyDescriptor(proto, name)!;
    if (typeof descriptor.value === 'function') {
      descriptor.value = guard(descriptor.value as AnyFn);
      Object.defineProperty(proto, name, descriptor);
    } else if (descriptor.set) {
      descriptor.set = guard(descriptor.set as AnyFn) as (v: unknown) => void;
      Object.defineProperty(proto, name, descriptor);
    }
  }
}

/**
 * The binding with every function and class that takes values refusing text that is not well-formed. Prototypes are
 * patched in place (idempotent); the result is a new object. Apply it before `installFastPaths`, so the string fast
 * path (whose JSON escapes a lone surrogate and is refused by the engine) is not walked a second time.
 */
export function guardText<T extends object>(binding: T): T {
  const out: Record<string, unknown> = {};
  for (const name of Object.keys(binding)) {
    const value = (binding as Record<string, unknown>)[name];
    if (typeof value !== 'function') {
      out[name] = value;
    } else if ((value as { prototype?: object }).prototype && /^[A-Z]/.test(name)) {
      patchPrototype((value as { prototype: Record<string, unknown> }).prototype);
      const proxy: unknown = new Proxy(value, {
        construct(target, args, newTarget) {
          check(args);
          return Reflect.construct(target, args, newTarget === proxy ? target : newTarget);
        },
      });
      out[name] = proxy;
    } else {
      out[name] = guard(value as AnyFn);
    }
  }
  return out as T;
}
