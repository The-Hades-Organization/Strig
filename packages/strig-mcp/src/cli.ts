#!/usr/bin/env node
// strig-mcp --policy <path>   (or STRIG_POLICY=<path>)
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { loadPolicy } from './policy.js';
import { createServer } from './server.js';

const flag = process.argv.indexOf('--policy');
const path = (flag >= 0 ? process.argv[flag + 1] : undefined) ?? process.env.STRIG_POLICY;
if (!path) {
  console.error('strig-mcp: pass the policy with --policy <path> or STRIG_POLICY (a .strig file, a directory of them, or policy JSON).');
  process.exit(2);
}

try {
  const loaded = await loadPolicy(path);
  await createServer(loaded).connect(new StdioServerTransport());
} catch (error) {
  // stdout belongs to the protocol: say it on stderr, and never start with a policy that did not load.
  console.error(`strig-mcp: ${(error as Error).message}`);
  process.exit(1);
}
