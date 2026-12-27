# Policy language and tools

**English** · [Português (Brasil)](policy-language.pt-BR.md) · [README](../../README.md)

## Policy language

With the `dsl` feature, a policy can be written as text instead of JSON. The same policy has three syntaxes, Blocks, Rules and Actors, and `convert` moves between them. Every error carries a position and a hint. The validated JSON stays the source of truth.

Try it in the [playground](https://strig-playground.vercel.app), which runs the real engine compiled to WebAssembly. The [guide](../dsl.md) has the three syntaxes side by side and the grammar.

```rust
use strig::dsl::{self, Language};

const SOURCE: &str = "language blocks

target_kinds = [org]

permission org.read {
  targets = [org]
}
";

let parsed = dsl::parse("policy.strig", SOURCE)?;
let json = parsed.policy.to_json()?;
let as_rules = dsl::convert(SOURCE, Language::Rules)?;
```

`as_rules` holds:

```text
language rules

kinds org

permission org.read on org
```

Conditions in `when` read the same in the three syntaxes, for example `a starts_with b`, `env.ip ip_in "10.0.0.0/8"`, `time_between "09:00" "17:30"` and `weekday_in ["mon", "tue"]`. The validator refuses a CIDR, a time of day, a weekday or a time zone it cannot read. When a name is one typo away from a declared permission, role or parent, the hint adds ``did you mean `x`?``.

- **Formatting.** `strig::dsl::format` and `is_formatted` rewrite a source in the canonical layout of its syntax and keep the comments. `strig-inspect fmt [--check] <file|dir>` does the same for `.strig` files; `--check` lists the files that would change and exits with 1.
- **Files.** With `dsl-fs`, `strig::dsl::fs::read_dir` reads every `*.strig` file of a directory into a `Project`, and `write_file` writes a policy back.

### In Node

The binding exposes the same language, native and WebAssembly, behind `load()`. A compiled policy is the canonical JSON, the same for the three syntaxes, with the comments in `notes`.

```js
import { load } from '@the-hades-organization/strig';
const strig = await load();

const source = `language blocks

target_kinds = [org]

permission org.read {
  targets = [org]
}
`;

const policy = strig.compile(source, { file: 'policy.strig' }); // canonical JSON
const rules = strig.print(policy, 'rules'); // 'blocks' | 'rules' | 'actors'
const actors = strig.convert(source, 'actors'); // text to text
const merged = strig.loadProject([
  { path: 'org.strig', text: source },
  { path: 'team.strig', text: strig.convert(source.replaceAll('org', 'team'), 'actors') },
]);
const fromDisk = strig.loadProjectDir?.('./policy'); // native module only
```

- `format(source)` returns the source in the canonical layout of its syntax; `isFormatted(source)` says whether it already is.
- `loadProjectDir(dir)` exists only on the native module, since WebAssembly has no file access. It reads the `*.strig` files of the directory and refuses a policy file that is a symbolic link. Pass only a `dir` from a trusted source.

Every failure is an `Error` whose `code` is the same on both targets:

| `code` | Cause |
|---|---|
| `DSL_PARSE` | The text does not parse. |
| `DSL_VALIDATE` | The policy parses but is invalid. |
| `DSL_CONFLICT` | Two sources declare the same thing; both positions are reported. |
| `DSL_UNREPRESENTABLE` | The target syntax cannot express the policy. |
| `DSL_UNSUPPORTED` | The syntax is not available in this build. |
| `DSL_LIMIT` | A size or count limit was exceeded. |
| `DSL_DUPLICATE_SOURCE` | The same `path` appears twice in `loadProject`. |
| `DSL_IO` | A file or a link in `loadProjectDir`. The message carries the path, so do not forward it to a remote client. |

`error.diagnostics` lists up to 100 `{ file, line, column, message, hint, related? }` entries; when more were found, the last entry says "and N more". `file`, `line` and `column` are `null` for a policy that did not come from text. `related` (`{ file, line, column }`) appears on a `DSL_CONFLICT`.

```js
try {
  strig.compile('language blocks\n\npermission {', { file: 'a.strig' });
} catch (error) {
  error.code; // 'DSL_PARSE'
  const [first] = error.diagnostics; // first.file === 'a.strig', first.line === 3
}
```

### Diff and lint of a policy

`strig diff <before> <after>` lists the decisions that change between two versions of a policy (directories or `.strig`
files): who, which permission, on what, whether access `widened` or `narrowed`, and the grant or override responsible on
each side. `strig lint <dir>` finds policy that never acts: a shadowed grant, an unreachable deny, a permission nobody
holds, an unused role, a redundant `implied_by`, a condition that is always false or true, a field never granted.

```sh
strig diff main/policies policies --fail-on allow     # exit 1 if any access widened
strig lint policies/ --json                           # codes L001..L010, severity, position, hint
```

```js
const found = strig.diff(before, after, { fixture: { resources: ['org:1'] } });
const findings = strig.lint(policy, { ignore: ['unused-role'] });
```

Without a fixture the questions are derived from the catalogs and the grants and bounded by `QueryLimits`; a diff cut by
a limit is marked `partial`, and finding no change then is not proof there is none. In Rust it is `strig::dsl::analysis`.
The `strig-test` action takes `diff-base` to diff against the base of the pull request. See
[the guide](../dsl.md#analyzing-a-policy).

### Testing a policy

Tests sit beside the policy: `*.strig-test.json` files of `check` cases (subject, permission, resource, optional instant
and environment, expected `allow` or `deny`, optionally the reason and the deciding grant) and `mutation` cases (an actor
and a change, accepted or refused, optionally by which invariant). `strig test` runs them, and an error in the test itself
is never a pass:

```sh
cargo install strig-cli --locked
strig test policies/ --junit test-results/strig.xml   # exit 1 on a failure, 2 on a bad input
```

```yaml
- uses: The-Hades-Organization/Strig/.github/actions/strig-test@v1.2.0
  with: { path: policies, version: 1.2.0 }
```

The same runner is `strig::dsl::testing` in Rust and `strig.runTests(policy, tests)` in JavaScript and `strig.dsl.run_tests(policy, tests)` in Python. The format, the
report and the exit codes are in [the guide](../dsl.md#testing-a-policy); `examples/policy-tests/` has a project that
passes.

### Editor

`strig-lsp` is a language server for `.strig` files, and `editors/vscode` is the VS Code extension that uses it. Both read the project the way `strig test` does: every `*.strig` file of the directory of the open file is one policy, in any mix of the three syntaxes, and every `*.strig-test.json` beside it is a test file. Unsaved buffers count.

- **Diagnostics while you type**, with the position and the hint of the validator, including clashes between files (the other side is a related location) and the errors of a `*.strig-test.json`.
- **Format document**, the same layout as `strig::dsl::format`; a source that does not compile is left alone.
- **Completion** of permission ids, kinds, roles, subjects and condition operators from the project, narrowed by the line (`depends_on = [`, `inherits `, `when = ...`).
- **Hover** on a permission with its targets, `implied_by`, `depends_on`, fields and labels per locale, and on a role or a kind.
- **Go to definition** of a permission, role, grant or subject across files.
- **Code action** "Convert to rules/actors/blocks syntax" for the whole file.

```sh
cargo install --git https://github.com/The-Hades-Organization/Strig strig-lsp --locked   # the server
cargo install strig-cli --locked                                                            # `strig test`, for the command below
```

The extension finds `strig-lsp` and `strig` on `PATH`, or at `strig.server.path` and `strig.cli.path`, and says how to install them when they are missing. The command "Strig: Run policy tests" runs `strig test .` in the folder of the open file. To build the extension: `cd editors/vscode && npm ci && npm test && npx vsce package`. Publishing it to the Marketplace and Open VSX is not set up yet. Other editors that speak LSP can run `strig-lsp` directly: it talks over stdio and takes no arguments.

### Macros

`policy!` and `include_policy!`, from the `strig-macros` crate, validate the policy at compile time: a policy that does not validate does not build. They live in their own crate rather than behind a `strig` feature; the guide explains [why](../dsl.md#macros).

```rust
use strig_macros::{include_policy, policy};

let inline: strig::dsl::Policy = policy!(r#"
language blocks

target_kinds = [org]

permission org.read {
  targets = [org]
}
"#);
let from_file: strig::dsl::Policy = include_policy!("policies/main.strig");
```

## For AI agents: recipes and an MCP server

[`docs/agents/`](../agents/README.md) answers five common questions with the policy and the check in TypeScript and Rust: multi-tenant (organization, then project), document sharing with viewers, editors and groups, an admin per organization, temporary access with an expiring tuple, and deny overrides allow. CI runs every example.

[`@the-hades-organization/strig-mcp`](../../packages/strig-mcp/README.md) is an MCP server over stdio that loads a policy file you name and offers `check`, `explain`, `why_not`, `lint`, `convert`, `list` and `who_can` to an agent, with no network. It is on npm; the README of the package has the configuration for Claude Code, Claude Desktop and Cursor.

## Migrating from Casbin / OpenFGA

`strig import` reads the model and the policy of another library and writes a `.strig` file. Nothing runs Casbin or OpenFGA: the converter is a module of the library (feature `import`, on in `strig-cli`, no IO) that takes text and returns a policy and a report.

```sh
strig import casbin model.conf policy.csv -o ./policy [--language blocks|rules|actors] [--action read]...
strig import openfga model.fga tuples.csv -o ./policy [--language blocks|rules|actors]
```

It writes `<dir>/policy.strig` and prints what was converted, what was converted with a narrower reach and what was not. Exit `0` when everything converted, `1` when something has no faithful translation (nothing is written), `2` for usage errors. The result is checked like any policy: run it with `strig test`.

**Casbin.** ACL, RBAC (`g = _, _`, and domains with `g = _, _, _`), RBAC with `keyMatch` on the resource, and ABAC over attributes are read. A `p` line becomes grants, a `g` line a role assignment or an edge of the role graph, and the policy effect picks the strategy (`some(where (p.eft == allow))` is `most_specific`, with a `deny` line dropped and reported; `!some(where (p.eft == deny))`, allow-and-deny and `priority(p.eft)` become `deny_overrides` or `first_applicable`). A model that does not constrain the action (ABAC) needs `--action <name>`. `keyMatch` becomes a `starts_with` condition and `regexMatch` is read only over alternations of literals, expanded over the actions the policy names. A matcher with no faithful translation (`keyMatch2`, `globMatch`, arithmetic, `!=` between request and policy) is an error with the file, line and column and the reason, never an approximation that allows more.

**OpenFGA.** The DSL and the JSON of the model are read, and the tuples as JSON, CSV, YAML or one per line. Types and relations become a `RelationSchema` (`This`, `Computed`, `TupleToUserset`, `Union`, `Intersection`, `Exclusion`), tuples go to the `TupleStore`, and each relation gets a permission and a grant. Conditions are translated from a subset of CEL (comparisons, `in` over a list, `&&`, `||`, `!`, parentheses and literals) into a tuple condition: a parameter the tuple's `context` sets is stored with the tuple (`tuple.<name>`), any other is read from the request (`env.<name>`). A tuple written again with the same user, relation and object keeps the last one. Anything else in CEL (method calls, arithmetic, timestamps, maps) is an error that points at it.

Each fixture under `crates/strig/tests/fixtures/import/` holds a model, a policy and a table of requests with the answers the source library gives (from its documentation); the tests decide the same requests with the imported policy, in the three syntaxes, and compare.

## Inspector (`strig-inspect`)

`strig-inspect` shows why a decision came out the way it did. It is built on `Engine::explain`, which Rust and JS can also call directly. From the example scenario:

```sh
strig-inspect explain --scenario crates/strig-inspect/examples/scenario.json \
    --subject ben --permission document.view --resource secret
```

```text
DENIED — ben asks document.view on document:secret → project:roadmap → org:acme → global
reason: grant no-secret (document.view, step 0) chosen by strategy deny_overrides
permissions that grant: document.view, project.view
effective roles: member
override resource_owner: abstained
grants (5):
  + members-view allow project.view → role member on org [step 2]
      candidate
  - editors-edit allow project.edit → relation editor on project
      permission not related
  ★ no-secret deny document.view → any subject on document:secret [step 0]
      candidate
  - pro-export allow document.export → role member on org
      permission not related
  - no-invoice-export deny document.invoice.export → role member on doc_type:invoice
      permission not related
```

The crate is not on crates.io and is outside the workspace `default-members`. Install it from a clone:

```sh
cargo install --path crates/strig-inspect                          # window and terminal commands
cargo install --path crates/strig-inspect --no-default-features    # terminal commands only, no gpui
```

On Linux and FreeBSD, the window uses `zbus` 5, which has a known denial of service: a program on the same D-Bus can cut the window off from it ([RUSTSEC-2026-0724](https://rustsec.org/advisories/RUSTSEC-2026-0724.html), followed in [#176](https://github.com/The-Hades-Organization/Strig/issues/176)). A build with `--no-default-features` does not include it.

```sh
strig-inspect --scenario scenario.json --audit trail.jsonl          # window
strig-inspect --scenario scenario.json --subject ben --permission document.export --resource invoice-7 \
               --disable pro-export --tab matrix                    # window opened on a selection and tab
strig-inspect matrix --scenario scenario.json --resource secret --disable no-secret --add grant.json
strig-inspect audit  --audit trail.jsonl --scenario scenario.json
strig-inspect fmt [--check] <file|dir>
```

A scenario is a JSON file with the policy (`spec`, an `EngineSpec`), the data (`grants`, `tuples`, `env`) and the named subjects and resources to examine. The example in `crates/strig-inspect/examples/` comes with a forensic trail of six decisions, `audit.jsonl`, generated by:

```sh
cargo run -p strig-inspect --no-default-features --example trail -- \
    crates/strig-inspect/examples/scenario.json > crates/strig-inspect/examples/audit.jsonl
```

The window has three tabs:

- **Evaluation:** pick a subject, permission and resource and see the decision, the reason, the resource path with the deciding step, the effective roles, each override, and why each grant did or did not apply, with its condition tree and the resolved values.
- **Matrix:** every catalog permission for every subject on one resource. Click a cell to open its trace.
- **Audit:** reads a JSON Lines trail, checks the hash chain of the `forensic` records, shows the recorded trace and re-evaluates `detailed` and `forensic` decisions against the current policy, flagging the ones that would change.

**Simulation** works across the tabs: turn grants off or on, or add some with `--add`, and see whether the set would allow the access. When a decision changes, the original decision is shown next to it, and changed matrix cells are marked.

Files reload when they change on disk. The window follows the system light or dark appearance, uses the playground's palette, and embeds its fonts (Noto Sans and JetBrains Mono, OFL) and icons, so it looks the same on any machine. The interface is in English.

### In the browser

The playground also hosts the inspector: [strig-playground.vercel.app/inspector.html](https://strig-playground.vercel.app/inspector.html). It has the same three tabs and the same simulation, over the engine compiled to WebAssembly, so there is nothing to install. It reads the same scenario JSON as `strig-inspect`, from a file, a paste or the built-in example (`crates/strig-inspect/examples/scenario.json`).

- **Evaluation:** the decision, the reason, the path, the effective roles, each override and why each grant did or did not apply, over `explain`.
- **Matrix:** every catalog permission for every subject on one resource. Click a cell to open its evaluation.
- **Audit:** load a JSON Lines trail, verify the `forensic` chain with `verifyAuditChain` and re-evaluate `detailed` and `forensic` decisions against the current policy, flagging the ones that would change.
- **Simulation:** turn grants off or add some from a form; a changed decision shows the original beside it, and changed matrix cells are marked.

The page uses the playground's identity, follows the light or dark scheme and works from 360 px wide. The scenario and the trail are read in the page and never leave the browser. To run it locally, see [`playground/README.md`](../../playground/README.md).
