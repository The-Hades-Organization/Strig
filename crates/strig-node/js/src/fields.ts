// Máscara de resposta por campo: `pickAllowed(objeto, allowedFields(...))`.
import type { FieldSet } from './index.js';

const UNSAFE = new Set(['__proto__', 'constructor', 'prototype']);

type Bag = Record<string, unknown>;

const isBag = (value: unknown): value is Bag =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

const safe = (path: string[]): boolean => path.every((key) => !UNSAFE.has(key));

function copyPath(from: Bag, into: Bag, path: string[]): void {
  const [head, ...rest] = path as [string, ...string[]];
  if (!Object.hasOwn(from, head)) return;
  if (rest.length === 0) {
    into[head] = from[head];
    return;
  }
  const source = from[head];
  if (!isBag(source)) return;
  const target = isBag(into[head]) ? (into[head] as Bag) : {};
  into[head] = target;
  copyPath(source, target, rest);
}

/** Raised when a denied path cannot be followed through a value; the whole top-level field is then dropped. */
const UNREACHABLE = Symbol('unreachable');

const isPlain = (value: unknown): value is Bag => {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
};

/** A shallow copy by own enumerable keys that keeps `__proto__` and `constructor` as plain data keys. */
function copyOwn(bag: Bag): Bag {
  const copy: Bag = {};
  for (const key of Object.keys(bag)) {
    Object.defineProperty(copy, key, { value: bag[key], writable: true, enumerable: true, configurable: true });
  }
  return copy;
}

/** `node` without `path`, as a copy: arrays are walked element by element, plain objects key by key. */
function omitIn(node: unknown, path: string[]): unknown {
  if (Array.isArray(node)) return node.map((item) => omitIn(item, path));
  // Nothing below a primitive or `null`, so there is nothing to hide.
  if (typeof node !== 'object' || node === null) return node;
  // A class instance, `Map`, `Date`...: the path cannot be followed, and keeping the value could leak the field.
  if (!isPlain(node)) throw UNREACHABLE;
  const [head, ...rest] = path as [string, ...string[]];
  const copy = copyOwn(node);
  if (!Object.hasOwn(copy, head)) return copy;
  if (rest.length === 0) {
    delete copy[head];
  } else {
    Object.defineProperty(copy, head, { value: omitIn(copy[head], rest), writable: true, enumerable: true, configurable: true });
  }
  return copy;
}

/**
 * A copy of `value` with only the fields of `fields` (what `Engine.allowedFields` answers).
 * Dotted fields (`address.street`) reach into nested objects; a field that names an object takes it
 * whole. `none` gives `{}`; `all` gives a shallow copy; `all_except` gives a copy without those fields.
 * The input is never changed.
 */
export function pickAllowed<T extends object>(value: T, fields: FieldSet): Partial<T> {
  const source = value as unknown as Bag;
  switch (fields.kind) {
    case 'all':
      return { ...source } as Partial<T>;
    case 'none':
      return {};
    case 'only': {
      const out: Bag = {};
      for (const field of fields.fields) {
        const path = field.split('.');
        if (safe(path)) copyPath(source, out, path);
      }
      return out as Partial<T>;
    }
    case 'all_except': {
      // Every field is omitted, `constructor` and `__proto__` included: deleting an own key is harmless, and a
      // denied field that stays is a leak.
      let out = copyOwn(source);
      for (const field of fields.fields) {
        const path = field.split('.');
        try {
          out = omitIn(out, path) as Bag;
        } catch (error) {
          if (error !== UNREACHABLE) throw error;
          delete out[path[0] as string];
        }
      }
      return out as Partial<T>;
    }
    default:
      return {};
  }
}
