// The policy language in the binding, in both targets (N-API and wasm). `run.js` imports this file.
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { load } from '../dist/node.js';
import type { DslError, NativeStrig, PolicyDocument, PolicyLanguage, PolicyNote } from '../dist/index.js';

const CORPUS = new URL('../../../strig/tests/dsl/corpus/', import.meta.url);
const LANGUAGES: PolicyLanguage[] = ['blocks', 'rules', 'actors'];
const SCENARIOS = ['roles', 'relations', 'late', 'conditions'];
const source = (scenario: string, language: string) => readFileSync(new URL(`${scenario}.${language}.strig`, CORPUS), 'utf8');
// The origin of the comments says where they came from, and that changes with the syntax.
const content = (policy: PolicyDocument) => {
  const copy = structuredClone(policy) as Omit<PolicyDocument, 'notes'> & { notes?: Partial<PolicyNote>[] };
  for (const note of copy.notes ?? []) delete note.origin;
  return copy;
};
const failure = (fn: () => unknown): DslError => {
  try {
    fn();
  } catch (error) {
    return error as DslError;
  }
  assert.fail('should have thrown');
};

let failures = 0;
async function test(name: string, fn: () => unknown) {
  try {
    await fn();
    console.log(`ok - ${name}`);
  } catch (error) {
    failures += 1;
    process.exitCode = 1;
    console.log(`not ok - ${name}\n  ${error instanceof Error ? error.stack : error}`);
  }
}

const KINDS = 'language blocks\n\ntarget_kinds = [org]\n';
const READ = 'language blocks\n\npermission org.read {\n  targets = [org]\n}\n'; // without the kind: not valid
const kindWith = (kind: string) => `${'language blocks'}\n\ntarget_kinds = [${kind}]\n\npermission ${kind}.read {\n  targets = [${kind}]\n}\n`;
const ORG = kindWith('org');
const DOC = kindWith('doc');
const TEAM = kindWith('team');
const codes: Record<string, string[]> = {};
const messages: string[] = [];
const invalid = <T>(value: unknown): T => value as unknown as T;

for (const backend of ['native', 'wasm'] as const) {
  const strig = await load({ backend });

  await test(`${backend}: the three kinds give the same JSON`, () => {
    for (const scenario of SCENARIOS) {
      const [blocks, rules, actors] = LANGUAGES.map((l) => content(strig.compile(source(scenario, l))));
      assert.deepEqual(rules, blocks, scenario);
      assert.deepEqual(actors, blocks, scenario);
    }
  });

  await test(`${backend}: round trip through JSON in each kind`, () => {
    for (const scenario of SCENARIOS) {
      for (const language of LANGUAGES) {
        const policy = strig.compile(source(scenario, language));
        const text = strig.print(policy, language);
        assert.deepEqual(content(strig.compile(text)), content(policy), `${scenario}.${language}`);
      }
    }
  });

  await test(`${backend}: convert between all pairs`, () => {
    for (const from of LANGUAGES) {
      for (const to of LANGUAGES) {
        const converted = strig.convert(source('roles', from), to);
        assert.ok(converted.includes(`language ${to}`), `${from} -> ${to}`);
        assert.deepEqual(content(strig.compile(converted)), content(strig.compile(source('roles', from))));
      }
    }
  });

  await test(`${backend}: a read error carries position and hint`, () => {
    const error = failure(() => strig.compile('language blocks\n\npermission {', { file: 'a.strig' }));
    assert.equal(error.code, 'DSL_PARSE');
    assert.ok(error instanceof Error);
    const first = error.diagnostics[0];
    assert.ok(first);
    assert.equal(first.file, 'a.strig');
    assert.equal(first.line, 3);
    assert.equal(typeof first.column, 'number');
    assert.equal(typeof first.message, 'string');
    assert.ok('hint' in first);
    codes.parse = [...(codes.parse ?? []), error.code];
  });

  await test(`${backend}: a policy that is not valid is DSL_VALIDATE`, () => {
    const error = failure(() => strig.compile(READ));
    assert.equal(error.code, 'DSL_VALIDATE');
    assert.equal(error.diagnostics[0]?.file, '<input>');
    codes.validate = [...(codes.validate ?? []), error.code];
  });

  await test(`${backend}: a mixed project joins sources of different kinds`, () => {
    const policy = strig.loadProject([
      { path: 'org.strig', text: ORG },
      { path: 'doc.strig', text: strig.convert(DOC, 'rules') },
      { path: 'team.strig', text: strig.convert(TEAM, 'actors') },
    ]);
    assert.equal(policy.catalog.permissions[0]?.key, 'org.read');
    assert.deepEqual(policy.catalog.targetKinds, ['doc', 'org', 'team']);
    const reversed = strig.loadProject([
      { path: 'team.strig', text: strig.convert(TEAM, 'actors') },
      { path: 'doc.strig', text: strig.convert(DOC, 'rules') },
      { path: 'org.strig', text: ORG },
    ]);
    // The kinds come out sorted; the order of the permissions is that of the sources, and does not count here.
    const byKey = (p: PolicyDocument) => ({ ...content(p), catalog: { ...p.catalog, permissions: [...p.catalog.permissions].sort((a, b) => a.key.localeCompare(b.key)) } });
    assert.deepEqual(byKey(reversed), byKey(policy));
    assert.deepEqual(policy.catalog.permissions.map((p) => p.key).sort(), ['doc.read', 'org.read', 'team.read']);
  });

  await test(`${backend}: runTests returns one result per case`, () => {
    const policy = strig.compile(ORG);
    const ana = { kind: 'user', id: 'ana' };
    const check = (name: string, expect: 'allow' | 'deny', permission = 'org.read') => ({
      kind: 'check' as const, name, subject: ana, permission, resource: 'org:1', expect,
    });
    const report = strig.runTests(policy, [
      { cases: [check('denies', 'deny'), check('wrong', 'allow'), check('typo', 'deny', 'org.raed')] },
      JSON.stringify({ cases: [check('from text', 'deny')] }),
    ]);
    assert.deepEqual(
      report.results.map((r) => [r.file, r.name, r.outcome]),
      [['tests[0]', 'denies', 'passed'], ['tests[0]', 'wrong', 'failed'], ['tests[0]', 'typo', 'errored'], ['tests[1]', 'from text', 'passed']],
    );
    const wrong = report.results[1]!;
    assert.equal(wrong.expected, 'allow');
    assert.match(wrong.actual, /^deny, reason no_applicable_grant/);
    assert.ok(wrong.explanation);
    assert.match(report.results[2]!.actual, /org\.raed/);
  });

  await test(`${backend}: runTests refuses input that is not a test file`, () => {
    const policy = strig.compile(ORG);
    assert.equal(failure(() => strig.runTests(policy, [{ cases: [], extra: 1 } as never])).code, 'INVALID_INPUT');
    assert.equal(failure(() => strig.runTests(policy, { cases: [] } as never)).code, 'INVALID_ARGUMENT');
    assert.equal(failure(() => strig.runTests({ nope: 1 } as never, [])).code, 'INVALID_INPUT');
  });

  const WITH_ROLE = `${ORG}\nrole r {\n}\n\nsubject user:ana {\n  assign r {\n  }\n}\n`;
  const GRANT_READ = '\ngrant g {\n  effect = allow\n  subject = role r\n  permission = org.read\n  target = org\n}\n';

  await test(`${backend}: diff lists the decision that changes and the responsible grant`, () => {
    const before = strig.compile(WITH_ROLE);
    const after = strig.compile(WITH_ROLE + GRANT_READ);
    const fixture = { resources: ['org:1'] };
    const found = strig.diff(before, after, { fixture });
    const ana = found.changes.find((c) => c.subject === 'user:ana');
    assert.ok(ana, 'the change of user:ana');
    assert.deepEqual([ana.permission, ana.resource, ana.change], ['org.read', 'org:1', 'widened']);
    assert.equal(ana.after.grant, 'g');
    assert.equal(found.universe.partial, false);
    assert.equal(strig.diff(after, before, { fixture: JSON.stringify(fixture) }).changes.find((c) => c.subject === 'user:ana')?.change, 'narrowed');
    assert.deepEqual(strig.diff(before, before, { fixture }).changes, []);
  });

  await test(`${backend}: diff refuses an invalid option and fixture`, () => {
    const policy = strig.compile(WITH_ROLE);
    assert.equal(failure(() => strig.diff(policy, policy, { nope: 1 } as never)).code, 'INVALID_ARGUMENT');
    assert.equal(failure(() => strig.diff(policy, policy, { fixture: '{' })).code, 'INVALID_INPUT');
    assert.equal(failure(() => strig.diff({ nope: 1 } as never, policy)).code, 'INVALID_INPUT');
  });

  await test(`${backend}: lint finds, ignores by code or name and refuses an unknown code`, () => {
    const policy = strig.compile(WITH_ROLE);
    const found = strig.lint(policy);
    assert.ok(found.some((f) => f.name === 'unheld-permission' && f.code === 'L003'));
    const ignored = strig.lint(policy, { ignore: ['L003', 'unused-role'] });
    assert.ok(ignored.every((f) => f.code !== 'L003' && f.name !== 'unused-role'));
    assert.equal(failure(() => strig.lint(policy, { ignore: ['L999'] })).code, 'INVALID_ARGUMENT');
  });

  await test(`${backend}: a conflict between sources points at both sides`, () => {
    const full = ORG;
    const error = failure(() =>
      strig.loadProject([
        { path: 'a.strig', text: full },
        { path: 'b.strig', text: strig.convert(full, 'rules') },
      ]),
    );
    assert.equal(error.code, 'DSL_CONFLICT');
    const clash = error.diagnostics.find((d) => d.related);
    assert.ok(clash, 'a diagnostic with both sides');
    assert.equal(clash.file, 'b.strig');
    assert.equal(clash.related?.file, 'a.strig');
    assert.equal(typeof clash.related?.line, 'number');
    codes.conflict = [...(codes.conflict ?? []), error.code];
  });

  await test(`${backend}: what the syntax cannot say is DSL_UNREPRESENTABLE`, () => {
    const policy = strig.compile(source('roles', 'blocks'));
    policy.notes = [
      { text: 'duas\nlinhas', anchor: { element: 'language', placement: 'before' }, origin: { file: 'f', language: 'blocks', line: 1, column: 1 } },
    ];
    for (const language of LANGUAGES) {
      const error = failure(() => strig.print(policy, language));
      assert.equal(error.code, 'DSL_UNREPRESENTABLE', language);
      codes.unrepresentable = [...(codes.unrepresentable ?? []), error.code];
    }
  });

  await test(`${backend}: format is canonical, idempotent and keeps the comments`, () => {
    for (const scenario of SCENARIOS) {
      for (const language of LANGUAGES) {
        const text = source(scenario, language);
        const once = strig.format(text);
        assert.equal(strig.format(once), once, `${scenario} ${language}`);
        assert.equal(strig.isFormatted(once), true, `${scenario} ${language}`);
        assert.deepEqual(strig.compile(once).notes?.map((n) => n.text), strig.compile(text).notes?.map((n) => n.text));
      }
    }
    const messy = 'language blocks\n\n\n\ntarget_kinds = [org]   // kinds\n\npermission org.read {\n    targets = [org]\n}\n';
    const canonical = strig.format(messy);
    assert.equal(canonical, 'language blocks\n\ntarget_kinds = [org]  // kinds\n\npermission org.read {\n  targets = [org]\n}\n');
    assert.equal(strig.isFormatted(messy), false);
    assert.equal(strig.isFormatted(canonical), true);
  });

  await test(`${backend}: format of an invalid source says the position`, () => {
    const error = failure(() => strig.format(READ, { file: 'x.strig' }));
    assert.equal(error.code, 'DSL_VALIDATE');
    assert.equal(error.diagnostics[0]?.file, 'x.strig');
    assert.equal(failure(() => strig.isFormatted('nada')).code, 'DSL_PARSE');
    assert.equal(failure(() => strig.format(invalid(1))).code, 'INVALID_ARGUMENT');
  });

  await test(`${backend}: a wrong argument is INVALID_ARGUMENT`, () => {
    assert.equal(failure(() => strig.compile(invalid(1))).code, 'INVALID_ARGUMENT');
    assert.equal(failure(() => strig.convert(READ, invalid('yaml'))).code, 'INVALID_ARGUMENT');
    assert.equal(failure(() => strig.loadProject(invalid('x'))).code, 'INVALID_ARGUMENT');
    // The wrong-argument message is also the same in both targets.
    messages.push(failure(() => strig.compile(invalid(1))).message);
    assert.equal(failure(() => strig.print(invalid({ nada: 1 }), 'blocks')).code, 'INVALID_INPUT');
  });

  await test(`${backend}: repeated source and empty source`, () => {
    const dup = failure(() =>
      strig.loadProject([
        { path: 'a.strig', text: KINDS },
        { path: 'a.strig', text: KINDS },
      ]),
    );
    assert.equal(dup.code, 'DSL_DUPLICATE_SOURCE');
    codes.duplicate = [...(codes.duplicate ?? []), dup.code];
    assert.equal(failure(() => strig.compile('')).code, 'DSL_PARSE');
  });
}

await test('N-API: loadProjectDir reads a directory and wasm does not have it', async () => {
  const native = (await load({ backend: 'native' })) as NativeStrig;
  const wasm = await load({ backend: 'wasm' });
  assert.equal((wasm as Partial<NativeStrig>).loadProjectDir, undefined);
  const dir = mkdtempSync(join(tmpdir(), 'strig-dsl-'));
  try {
    writeFileSync(join(dir, 'org.strig'), ORG);
    writeFileSync(join(dir, 'doc.strig'), native.convert(DOC, 'rules'));
    assert.equal(native.loadProjectDir(dir).catalog.permissions.length, 2);
    writeFileSync(join(dir, 'dup.strig'), DOC);
    assert.equal(failure(() => native.loadProjectDir(dir)).code, 'DSL_CONFLICT');
    assert.equal(failure(() => native.loadProjectDir(join(dir, 'nao-existe'))).code, 'DSL_IO');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

await test(`both targets refuse what exceeds the limits`, async () => {
  for (const backend of ['native', 'wasm'] as const) {
    const strig = await load({ backend });
    const big = `${KINDS}// ${'x'.repeat(4 * 1024 * 1024)}\n`;
    assert.equal(failure(() => strig.loadProject([{ path: 'big.strig', text: big }])).code, 'DSL_LIMIT', backend);
    // More than 100 diagnostics: the cut is at 100 and the 101st says how many were left out.
    const many = Array.from({ length: 150 }, (_, i) => `permission org.p${i} {\n  targets = [org]\n}\n`).join('\n');
    const error = failure(() => strig.compile(`language blocks\n\n${many}`));
    assert.equal(error.diagnostics.length, 101, backend);
    assert.match(error.diagnostics.at(-1)?.message ?? '', /and \d+ more/, backend);
  }
});

await test('N-API: limits, links and empty directory in loadProjectDir', async () => {
  const native = (await load({ backend: 'native' })) as NativeStrig;
  const dir = mkdtempSync(join(tmpdir(), 'strig-dsl-lim-'));
  const outside = mkdtempSync(join(tmpdir(), 'strig-dsl-out-'));
  try {
    // empty directory: what the core already does, a policy with nothing declared
    const empty = join(dir, 'empty');
    mkdirSync(empty);
    assert.deepEqual(native.loadProjectDir(empty).catalog.permissions, []);

    // symlink outside and inside: refused, and the message names the file
    const real = join(dir, 'real');
    mkdirSync(real);
    writeFileSync(join(outside, 'secret.strig'), ORG);
    symlinkSync(join(outside, 'secret.strig'), join(real, 'out.strig'));
    let error = failure(() => native.loadProjectDir(real));
    assert.equal(error.code, 'DSL_IO');
    assert.ok(error.message.includes('out.strig'), error.message);
    rmSync(join(real, 'out.strig'));
    writeFileSync(join(real, 'a.strig'), ORG);
    symlinkSync(join(real, 'a.strig'), join(real, 'b.strig'));
    error = failure(() => native.loadProjectDir(real));
    assert.equal(error.code, 'DSL_IO');
    assert.ok(error.message.includes('b.strig'), error.message);

    // file above 4 MiB
    const large = join(dir, 'large');
    mkdirSync(large);
    writeFileSync(join(large, 'big.strig'), `${KINDS}// ${'x'.repeat(4 * 1024 * 1024)}\n`);
    assert.equal(failure(() => native.loadProjectDir(large)).code, 'DSL_LIMIT');

    // more than 1024 files
    const many = join(dir, 'many');
    mkdirSync(many);
    for (let i = 0; i < 1025; i += 1) writeFileSync(join(many, `f${i}.strig`), KINDS);
    assert.equal(failure(() => native.loadProjectDir(many)).code, 'DSL_LIMIT');
  } finally {
    rmSync(dir, { recursive: true, force: true });
    rmSync(outside, { recursive: true, force: true });
  }
});

await test('parity: both targets give the same code and diagnostics', async () => {
  for (const [name, list] of Object.entries(codes)) {
    assert.equal(list.length >= 2, true, name);
    assert.equal(new Set(list).size, 1, name);
  }
  const [native, wasm] = await Promise.all([load({ backend: 'native' }), load({ backend: 'wasm' })]);
  const bad = 'language blocks\n\npermission {';
  assert.equal(new Set(messages).size, 1, 'INVALID_ARGUMENT message');
  assert.deepEqual(failure(() => native.compile(bad)).diagnostics, failure(() => wasm.compile(bad)).diagnostics);
  assert.deepEqual(native.compile(source('roles', 'rules')), wasm.compile(source('roles', 'rules')));
});

if (failures > 0) process.exitCode = 1;
