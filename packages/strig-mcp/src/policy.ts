// Loads the policy named in the configuration and answers questions about it. No network, and no tool takes a path.
import { readFileSync, statSync } from 'node:fs';
import { load } from '@the-hades-organization/strig';
import type { Context, Engine, NativeStrig, PolicyDocument, Subject } from '@the-hades-organization/strig';

export interface Loaded {
  strig: NativeStrig;
  policy: PolicyDocument;
  engine: Engine;
  context(now?: number): Context;
  subject(reference: string | Subject): Subject;
}

/** Reads a `.strig` file, a directory of `.strig` files or the canonical JSON of a policy. Throws when it cannot. */
export async function loadPolicy(path: string): Promise<Loaded> {
  const strig = await load({ backend: 'native' });
  const policy = statSync(path).isDirectory()
    ? strig.loadProjectDir(path)
    : path.endsWith('.json')
      ? (JSON.parse(readFileSync(path, 'utf8')) as PolicyDocument)
      : strig.compile(readFileSync(path, 'utf8'), { file: path });

  // The engine part of the policy; its grants, tuples and subjects are data for the context.
  const { catalog, roles, relations, strategy, overrides, maxRelationDepth } = policy;
  const spec = JSON.parse(JSON.stringify({ catalog, roles, relations, strategy, overrides, maxRelationDepth }));
  const engine = new strig.Engine(spec);
  const subjects = (policy.subjects ?? []) as Subject[];

  return {
    strig,
    policy,
    engine,
    context: (now) =>
      new strig.Context({ grants: (policy.grants ?? []) as never, tuples: policy.tuples ?? [], ...(now === undefined ? {} : { now }) }),
    subject(reference) {
      if (typeof reference !== 'string') return reference;
      // `user:ana` or just `ana`; a name that more than one subject carries is refused, never guessed.
      const at = reference.indexOf(':');
      const kind = at >= 0 ? reference.slice(0, at) : undefined;
      const id = at >= 0 ? reference.slice(at + 1) : reference;
      const found = subjects.filter((s) => s.id === id && (kind === undefined || s.kind === kind));
      if (found.length !== 1) {
        throw new Error(found.length === 0 ? `the policy declares no subject ${reference}` : `${reference} is ambiguous: write kind:id`);
      }
      return found[0] as Subject;
    },
  };
}
