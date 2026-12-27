// Calls every tool of the server through the protocol, against the example policy.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { loadPolicy } from '../src/policy.js';
import { createServer } from '../src/server.js';

const EXAMPLE = fileURLToPath(new URL('../../test/example.strig', import.meta.url));

async function connect() {
  const server = createServer(await loadPolicy(EXAMPLE));
  const [clientSide, serverSide] = InMemoryTransport.createLinkedPair();
  await server.connect(serverSide);
  const client = new Client({ name: 'test', version: '0.0.0' });
  await client.connect(clientSide);
  return client;
}

/** Calls a tool and reads the JSON it answers. */
async function call(client: Client, name: string, args: Record<string, unknown>) {
  const reply = (await client.callTool({ name, arguments: args })) as { content: { text: string }[]; isError?: boolean };
  return { body: JSON.parse(reply.content[0]?.text ?? 'null'), isError: reply.isError === true };
}

const ASK = { permission: 'project.edit', resource: 'project:p1/org:acme' };

test('the server lists its tools', async () => {
  const client = await connect();
  const names = (await client.listTools()).tools.map((tool) => tool.name).sort();
  assert.deepEqual(names, ['check', 'convert', 'explain', 'lint', 'list', 'who_can', 'why_not']);
});

test('the server reports the version of its package', async () => {
  const client = await connect();
  const { version } = JSON.parse(readFileSync(new URL('../../package.json', import.meta.url), 'utf8'));
  assert.deepEqual(client.getServerVersion(), { name: 'strig', version });
});

test('check answers from the policy file', async () => {
  const client = await connect();
  assert.equal((await call(client, 'check', { subject: 'user:ana', ...ASK })).body.allowed, true);
  assert.equal((await call(client, 'check', { subject: 'bruno', ...ASK })).body.allowed, false); // member of another tenant
  assert.equal((await call(client, 'check', { subject: 'ana', permission: 'project.view', resource: 'project:p2/org:globex' })).body.allowed, false);
});

test('check never allows when it cannot decide', async () => {
  const client = await connect();
  const unknownSubject = await call(client, 'check', { subject: 'nobody', ...ASK });
  assert.equal(unknownSubject.isError, true);
  assert.equal(unknownSubject.body.allowed, false);
  const unknownPermission = await call(client, 'check', { subject: 'ana', permission: 'project.nope', resource: 'project:p1/org:acme' });
  assert.equal(unknownPermission.body.allowed, false);
  const badResource = await call(client, 'check', { subject: 'ana', permission: 'project.edit', resource: '' });
  assert.equal(badResource.body.allowed, false);
});

test('explain names the grant that decided', async () => {
  const client = await connect();
  const { body, isError } = await call(client, 'explain', { subject: 'ana', ...ASK });
  assert.equal(isError, false);
  assert.equal(body.decision.effect, 'allow');
  assert.equal(body.decision.reason.grantId, 'maintainer-edits');
});

test('why_not offers remedies for a denial and none for an allow', async () => {
  const client = await connect();
  const denied = await call(client, 'why_not', { subject: 'bruno', ...ASK });
  assert.ok(denied.body.remedies.remedies.length > 0);
  const allowed = await call(client, 'why_not', { subject: 'ana', ...ASK });
  assert.equal(allowed.body.remedies, null);
});

test('who_can lists the parties, anywhere and on a resource', async () => {
  const client = await connect();
  const anywhere = await call(client, 'who_can', { permission: 'project.edit' });
  assert.deepEqual(anywhere.body.parties, [{ type: 'role', id: 'maintainer' }]);
  const onResource = await call(client, 'who_can', { permission: 'project.edit', resource: 'project:p1/org:acme' });
  assert.equal(onResource.isError, false);
});

test('list answers for a subject and a kind', async () => {
  const client = await connect();
  const { body, isError } = await call(client, 'list', { subject: 'ana', permission: 'project.edit', kind: 'project' });
  assert.equal(isError, false);
  assert.equal(body.kind, 'project');
});

test('lint reports findings as a list', async () => {
  const client = await connect();
  const { body, isError } = await call(client, 'lint', {});
  assert.equal(isError, false);
  assert.ok(Array.isArray(body.findings));
});

test('convert writes the policy in another syntax and reports a bad source as an error', async () => {
  const client = await connect();
  const source = 'language blocks\n\ntarget_kinds = [org]\n\npermission org.read {\n  targets = [org]\n}\n';
  const converted = await call(client, 'convert', { text: source, language: 'rules' });
  assert.equal(converted.isError, false);
  assert.ok(converted.body.text.startsWith('language rules'));
  const bad = await call(client, 'convert', { text: 'language blocks\n\npermission {', language: 'rules' });
  assert.equal(bad.isError, true);
  assert.equal(bad.body.errorCode, 'DSL_PARSE');
});

test('a policy that does not load stops the server instead of starting open', async () => {
  await assert.rejects(loadPolicy(fileURLToPath(new URL('../../test/missing.strig', import.meta.url))));
});
