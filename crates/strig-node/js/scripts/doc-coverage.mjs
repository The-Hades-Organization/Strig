// Documentation coverage of the public TypeScript surface.
//
// Starts from `src/index.d.ts` and from every subpath in `package.json` `exports`, follows the
// re-exports, and counts each exported declaration (function, class, interface, type, enum,
// variable) and each member that is part of the surface (public class members, interface
// properties and methods) that carries a TSDoc comment.
//
//   node scripts/doc-coverage.mjs [--min 90] [--list]
//
// Exits 1 when the covered share is below `--min` (default 90). `--list` prints what is missing.
import { readFileSync, existsSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const args = process.argv.slice(2);
const at = args.indexOf('--min');
const min = at >= 0 ? Number(args[at + 1]) : 90;
const list = args.includes('--list');

const pkg = JSON.parse(readFileSync(resolve(root, 'package.json'), 'utf8'));
// The root entry has hand-written types; every other subpath is compiled from src/<name>.ts.
const entries = ['src/index.d.ts'];
for (const [sub, target] of Object.entries(pkg.exports)) {
  const types = typeof target === 'object' ? target.types : undefined;
  if (sub === '.' || !types) continue;
  const name = types.replace('./dist/', '').replace('.d.ts', '');
  entries.push(`src/${name}.ts`);
}

const seen = new Set();
const rows = [];

function hasDoc(node) {
  const docs = node.jsDoc;
  return Array.isArray(docs) && docs.some((d) => (d.comment ? typeof d.comment === 'string' ? d.comment.trim() : d.comment.length : 0));
}

function isExported(node) {
  return (ts.getCombinedModifierFlags(node) & ts.ModifierFlags.Export) !== 0 || /\.d\.ts$/.test(node.getSourceFile().fileName);
}

function isPrivateMember(member) {
  const flags = ts.getCombinedModifierFlags(member);
  return (flags & (ts.ModifierFlags.Private | ts.ModifierFlags.Protected)) !== 0 || (member.name && ts.isPrivateIdentifier(member.name));
}

function nameOf(node) {
  return node.name && node.name.getText ? node.name.getText() : '(anonymous)';
}

function record(file, owner, node, label) {
  const line = node.getSourceFile().getLineAndCharacterOfPosition(node.getStart()).line + 1;
  rows.push({ file, line, label: owner ? `${owner}.${label}` : label, documented: hasDoc(node) });
}

function visit(path) {
  const abs = resolve(root, path);
  if (seen.has(abs) || !existsSync(abs)) return;
  seen.add(abs);
  const text = readFileSync(abs, 'utf8');
  const sf = ts.createSourceFile(abs, text, ts.ScriptTarget.ES2022, true);
  const file = path;
  for (const stmt of sf.statements) {
    if (ts.isExportDeclaration(stmt)) {
      // Re-exports: the declaration is counted where it is written.
      if (stmt.moduleSpecifier && ts.isStringLiteral(stmt.moduleSpecifier) && stmt.moduleSpecifier.text.startsWith('.')) {
        const rel = stmt.moduleSpecifier.text.replace(/\.js$/, '');
        const base = resolve(dirname(abs), rel);
        for (const cand of [`${base}.ts`, `${base}.d.ts`]) {
          if (existsSync(cand)) visit(cand.slice(root.length + 1));
        }
      }
      continue;
    }
    if (!isExported(stmt)) continue;
    if (ts.isFunctionDeclaration(stmt)) {
      // Overloads share one comment: only the first signature is counted.
      if (stmt.name && rows.some((r) => r.file === file && r.label === stmt.name.text && r.kind === 'fn')) continue;
      record(file, '', stmt, nameOf(stmt));
      rows.at(-1).kind = 'fn';
    } else if (ts.isClassDeclaration(stmt)) {
      const cls = nameOf(stmt);
      record(file, '', stmt, cls);
      for (const m of stmt.members) {
        if (isPrivateMember(m) || ts.isIndexSignatureDeclaration(m) || ts.isSemicolonClassElement(m)) continue;
        if (ts.isConstructorDeclaration(m)) record(file, cls, m, 'constructor');
        else if ((ts.isMethodDeclaration(m) || ts.isPropertyDeclaration(m) || ts.isGetAccessor(m) || ts.isSetAccessor(m)) && m.name) {
          if (ts.isSetAccessor(m)) continue;
          record(file, cls, m, nameOf(m));
        }
      }
    } else if (ts.isInterfaceDeclaration(stmt)) {
      const itf = nameOf(stmt);
      record(file, '', stmt, itf);
      for (const m of stmt.members) {
        if (ts.isPropertySignature(m) || ts.isMethodSignature(m)) record(file, itf, m, nameOf(m));
        else if (ts.isCallSignatureDeclaration(m) || ts.isConstructSignatureDeclaration(m)) record(file, itf, m, ts.isCallSignatureDeclaration(m) ? '(call)' : '(new)');
      }
    } else if (ts.isTypeAliasDeclaration(stmt) || ts.isEnumDeclaration(stmt)) {
      record(file, '', stmt, nameOf(stmt));
      if (ts.isEnumDeclaration(stmt)) for (const m of stmt.members) record(file, nameOf(stmt), m, nameOf(m));
    } else if (ts.isVariableStatement(stmt)) {
      for (const d of stmt.declarationList.declarations) {
        rows.push({ file, line: sf.getLineAndCharacterOfPosition(d.getStart()).line + 1, label: nameOf(d), documented: hasDoc(stmt) });
      }
    }
  }
}

for (const e of entries) visit(e);

const total = rows.length;
const done = rows.filter((r) => r.documented).length;
const pct = total === 0 ? 100 : (done / total) * 100;
if (list) for (const r of rows.filter((r) => !r.documented)) console.log(`${r.file}:${r.line}  ${r.label}`);
const perFile = new Map();
for (const r of rows) {
  const s = perFile.get(r.file) ?? [0, 0];
  s[0] += r.documented ? 1 : 0;
  s[1] += 1;
  perFile.set(r.file, s);
}
if (args.includes('--files')) for (const [f, [d, t]] of perFile) console.log(`${f.padEnd(24)} ${d}/${t}`);
console.log(`typescript doc coverage: ${done}/${total} = ${pct.toFixed(1)}% (minimum ${min}%)`);
process.exit(pct + 1e-9 >= min ? 0 : 1);
