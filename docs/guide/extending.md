# Extending and developing

**English** · [Português (Brasil)](extending.pt-BR.md) · [README](../../README.md)

## Extension points

| Trait | Implement it to |
|---|---|
| `GrantSource` | Read grants from a database, a cache, or several sources (`(A, B)` tuples chain). |
| `TupleStore` | Keep ReBAC tuples outside memory. |
| `Override` | Decide before the grants: owner, superadmin, suspended account, maintenance window. `FnOverride` takes a closure. |
| `Strategy` | Combine grants with another rule. |
| `Invariant` | Add a rule for grant changes. |
| `CatalogRule` | Validate the catalog your way (`RequireMeta`, `FnRule`). |
| `AuditSink` | Send the audit trail somewhere else. |
| `Transport` | Carry change notices between instances. |
| `CapabilityProvider`, `GrantLoader` | Control how a session computes the capabilities it sends. |
| `ChangeSink` | React synchronously to each change (cache, metric). |

## Development

```sh
cargo fmt --all --check
cargo clippy --workspace --exclude strig-inspect --exclude strig-python --all-targets -- -D warnings
cargo test --workspace --exclude strig-inspect --exclude strig-python
cargo test -p strig-inspect --no-default-features

# transports against real servers (skipped without the variables)
STRIG_REDIS_URL=redis://127.0.0.1:6379/ STRIG_PG_URL=postgres://postgres:pw@127.0.0.1/postgres \
    cargo test --workspace --exclude strig-inspect
```

The npm package lives in `crates/strig-node/js`. `crates/strig-node/scripts/build.sh` builds the native module (`js/native/strig.<platform>-<arch>.node`, the local-build fallback of the loader) and the WebAssembly (`js/wasm/`); the release splits the native modules into per-platform packages with `scripts/package-platforms.mjs`; the wasm part needs the `wasm32-unknown-unknown` target and `wasm-bindgen-cli` 0.2.130.

```sh
sh crates/strig-node/scripts/build.sh
cd crates/strig-node/js
npm ci
npm test              # Node
npm run test:bun      # Bun
```

Set `STRIG_RUST_SERVER` to the URL of the `strig-axum` `server` example to also test the JS client against the Rust server.

To run the playground locally, see [`playground/README.md`](../../playground/README.md).

Building the `strig-inspect` window on Linux needs the Wayland and X11 development libraries, for example `libxkbcommon-dev`, `libwayland-dev`, `libxcb1-dev` and `libvulkan-dev`.

Benchmarks: `cargo bench -p strig --bench engine`, and `node bench/bench.mjs` in `crates/strig-node/js` (or `bun`); see [docs/benchmarks.md](../benchmarks.md).

Fuzzing: `./fuzz/run.sh <target> [seconds]` (nightly and `cargo install cargo-fuzz`) runs the targets in `fuzz/` for the policy language, `EngineSpec`, conditions, decisions, the sync and server messages and the audit chain; see [CONTRIBUTING.md](../../CONTRIBUTING.md#fuzzing).

Code and comments are in English. Issues and pull requests are welcome in English or Portuguese; see [CONTRIBUTING.md](../../CONTRIBUTING.md).
