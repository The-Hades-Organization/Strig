import { createRequire } from 'node:module';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { scopeFromString } from '@the-hades-organization/strig';
import type { PolicyLanguage } from '@the-hades-organization/strig';
import { z } from 'zod';
import type { Loaded } from './policy.js';

// Resolved from dist/src, in the repository and in the published package alike.
const { version } = createRequire(import.meta.url)('../../package.json') as { version: string };

const subjectArg = z
  .union([z.string(), z.object({ kind: z.string(), id: z.string().optional() }).passthrough()])
  .describe('A subject the policy declares (`user:ana` or `ana`), or a subject object: { kind, id, roles, principals, attrs }.');
const resourceArg = z.string().describe('A resource path from the most specific step to the broadest: `project:p1/org:acme`.');
const nowArg = z
  .number()
  .int()
  .nonnegative()
  .optional()
  .describe('The instant of the decision in milliseconds (UTC). Without it, grants and tuples with a validity window do not open access.');
const languageArg = z.enum(['blocks', 'rules', 'actors']);

interface Reply {
  [key: string]: unknown;
  content: { type: 'text'; text: string }[];
  isError?: boolean;
}

const ok = (value: unknown): Reply => ({
  content: [{ type: 'text', text: JSON.stringify(value, (_key, v) => (typeof v === 'bigint' ? v.toString() : v), 2) }],
});

/** A failure is reported as one, never as an answer: a `check` that fails says `allowed: false`. */
const failed = (error: unknown, extra: Record<string, unknown>): Reply => {
  const e = error as { code?: string; message?: string; diagnostics?: unknown };
  return { ...ok({ ...extra, error: e?.message ?? String(error), errorCode: e?.code, diagnostics: e?.diagnostics }), isError: true };
};

const guard = (extra: Record<string, unknown>, fn: () => unknown): Reply => {
  try {
    return ok(fn());
  } catch (error) {
    return failed(error, extra);
  }
};

/** The server, with the policy already loaded. Connect it to a transport. */
export function createServer(loaded: Loaded): McpServer {
  const server = new McpServer({ name: 'strig', version });
  const question = (args: { subject: string | object; permission: string; resource: string }) => ({
    subject: loaded.subject(args.subject as never),
    permission: args.permission,
    resource: scopeFromString(args.resource),
  });
  const asked = { subject: subjectArg, permission: z.string(), resource: resourceArg, now: nowArg };

  server.registerTool(
    'check',
    {
      description: 'May the subject do this to the resource under the loaded policy? Deny is the default. An error comes back as an error with allowed: false, never as an allow.',
      inputSchema: asked,
    },
    (args) =>
      guard({ allowed: false }, () => {
        const decision = loaded.engine.decide(loaded.context(args.now), question(args));
        return { allowed: decision.effect === 'allow', effect: decision.effect, reason: decision.reason };
      }),
  );

  server.registerTool(
    'explain',
    { description: 'Why a request came out as it did: the grants that applied, the overrides and the conditions, as a trace.', inputSchema: asked },
    (args) => guard({}, () => loaded.engine.explain(loaded.context(args.now), question(args))),
  );

  server.registerTool(
    'why_not',
    { description: 'For a denied request, the changes that would allow it, smallest first. `remedies` is null when it is already allowed.', inputSchema: asked },
    (args) => guard({}, () => ({ remedies: loaded.engine.whyNot(loaded.context(args.now), question(args)) })),
  );

  server.registerTool(
    'lint',
    {
      description: 'Static findings about the loaded policy: shadowed grants, unreachable denies, unused roles and more.',
      inputSchema: { ignore: z.array(z.string()).optional().describe('Codes (`L004`) or names (`unused-role`) to leave out.') },
    },
    (args) => guard({}, () => ({ findings: loaded.strig.lint(loaded.policy, args.ignore ? { ignore: args.ignore } : undefined) })),
  );

  server.registerTool(
    'convert',
    {
      description: 'Writes a policy given as text in another syntax of the policy language (`blocks`, `rules` or `actors`). Text to text: the loaded policy is not touched.',
      inputSchema: { text: z.string().max(1_000_000), language: languageArg },
    },
    (args) => guard({}, () => ({ text: loaded.strig.convert(args.text, args.language as PolicyLanguage) })),
  );

  server.registerTool(
    'list',
    {
      description: 'The filter of the resources of a kind on which the subject holds the permission.',
      inputSchema: { subject: subjectArg, permission: z.string(), kind: z.string(), now: nowArg },
    },
    (args) => guard({}, () => loaded.engine.list(loaded.context(args.now), loaded.subject(args.subject as never), args.permission, args.kind)),
  );

  server.registerTool(
    'who_can',
    {
      description: 'Who holds the permission: anywhere, or on one resource when `resource` is given.',
      inputSchema: { permission: z.string(), resource: resourceArg.optional(), now: nowArg },
    },
    (args) =>
      guard({}, () =>
        args.resource === undefined
          ? { parties: loaded.engine.whoCan(loaded.context(args.now), args.permission) }
          : loaded.engine.whoCanOn(loaded.context(args.now), args.permission, scopeFromString(args.resource)),
      ),
  );

  return server;
}
