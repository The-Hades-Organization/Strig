# @the-hades-organization/strig-mcp

An [MCP](https://modelcontextprotocol.io) server that lets an AI agent ask questions about an authorization policy written for [Strig](https://strig.vercel.app): may this subject do that, why, what would change the answer, and what is wrong with the policy.

It runs over stdio, reads one policy from a path you give it, and uses no network. It uses the published Node binding (`@the-hades-organization/strig`), so the answers are the ones your application gets.

## Configuration

The policy comes from the configuration, never from a tool call:

| Option | Meaning |
|---|---|
| `--policy <path>` | A `.strig` file, a directory of `.strig` files, or the canonical JSON of a policy (`.json`) |
| `STRIG_POLICY` | The same, as an environment variable, used when `--policy` is absent |

The grants, tuples and subjects the policy declares are the data the questions run against. The server does not start when the policy does not load, so it never runs with an open or empty one.

### Claude Code

```sh
claude mcp add strig -- npx -y @the-hades-organization/strig-mcp --policy /path/to/policy.strig
```

### Claude Desktop

In `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "strig": {
      "command": "npx",
      "args": ["-y", "@the-hades-organization/strig-mcp", "--policy", "/path/to/policy.strig"]
    }
  }
}
```

### Cursor

In `.cursor/mcp.json` (or `~/.cursor/mcp.json`):

```json
{
  "mcpServers": {
    "strig": {
      "command": "npx",
      "args": ["-y", "@the-hades-organization/strig-mcp", "--policy", "/path/to/policy.strig"]
    }
  }
}
```

## Tools

| Tool | What it answers |
|---|---|
| `check` | May the subject do this to the resource? `{ allowed, effect, reason }`. |
| `explain` | Why: the grants that applied, the overrides and the conditions. |
| `why_not` | What would turn a denial into an allow; `remedies: null` when it is already allowed. |
| `lint` | Static findings about the policy: shadowed grants, unreachable denies, unused roles. |
| `convert` | A policy text written in another syntax (`blocks`, `rules`, `actors`). Text to text. |
| `list` | The filter of the resources of a kind the subject holds a permission on. |
| `who_can` | Who holds a permission, anywhere or on one resource. |

A subject is one the policy declares (`user:ana`, or `ana` when the name is unique) or a subject object. A resource is a path from the most specific step to the broadest: `project:p1/org:acme`. Pass `now` (milliseconds, UTC) to questions about grants and tuples with a validity window: without an instant they do not open access.

Deny is the default answer. When the server cannot decide (an unknown subject, a malformed resource), `check` replies with an error and `allowed: false`; it never answers true on a failure.

The server does not authenticate anyone: the subject you give it is taken as established.

## Development

```sh
npm install
npm test
```

`npm test` compiles the package and runs `test/server.test.ts`, which calls every tool through the protocol against `test/example.strig`.

## Releasing

The package is published by `.github/workflows/release-mcp.yml`, separately from the library release. Raise `version` in `package.json`, merge to `main`, wait for CI, then push a tag with the same version:

```sh
git tag mcp-v0.1.0
git push origin mcp-v0.1.0
```

The workflow checks that the commit is on `main`, that CI passed on it and that the tag matches `package.json`, then runs the tests and publishes with provenance. A version with a hyphen (`0.2.0-rc.1`) goes out under the `next` tag.
