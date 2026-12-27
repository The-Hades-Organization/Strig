# Python, Go, Java and Kotlin

**English** · [Português (Brasil)](bindings.pt-BR.md) · [README](../../README.md)

## Python

`strig-auth` is the Python binding over the same engine and the same JSON `EngineSpec` as the Rust and JavaScript APIs: a native extension (PyO3), one `abi3` wheel per platform for Python 3.9 and later, with type stubs (`py.typed`).

```sh
pip install strig-auth
```

```python
import strig
from strig import dsl

spec = dsl.load_project_dir("policies")          # or a plain dict: the EngineSpec JSON
engine = strig.Engine(spec)

ctx = strig.Context(grants, tuples=[...], env={"dept": "eng"}, now=1_700_000_000_000)
ctx.add_grant(grant); ctx.remove_grant("g1"); ctx.set_now(None)

request = {"subject": {"kind": "user", "id": "ana"}, "permission": "project.edit",
           "resource": strig.scope_from_string("project:p1/org:o1")}
engine.check(ctx, request)                        # bool
engine.decide(ctx, request)                       # {"effect": "allow", "matched": [...], "reason": {...}}
engine.explain(ctx, request)                      # the trace
engine.check_many(ctx, [request, other], now=1_700_000_000_000)
engine.list(ctx, subject, "project.view", "project")
engine.who_can(ctx, "project.view")

result = engine.apply({"actor": actor, "current": grants, "mutation": {"add": grant},
                       "invariants": [{"kind": "custom", "name": "role_in_use"}],
                       "audit": {"level": "forensic", "failMode": "open"}})
```

- **Same JSON, same names.** Arguments and results are the dicts and lists the JavaScript API takes and returns, with the same camelCase fields (`validFrom`, `grantId`, `auditStatus`); methods and keyword arguments are snake_case (`check_many`, `who_can_on`, `audit_sink`). Anything that is not JSON (`nan`, a `set`, a non-text key, an int over 64 bits) is refused with `INVALID_ARGUMENT`; nothing is coerced.
- **Errors are exceptions with a `code`.** A failed call raises `strig.StrigError` with `.code` equal to the `errorCode` of the JavaScript binding (`INVALID_INPUT`, `INVALID_ARGUMENT`, `UNKNOWN_SUBJECT`, `REENTRANT_CALL`, ...); match on the code, not on the message. The policy language raises `strig.DslError` (a `StrigError`) with `.diagnostics`.
- **Rules written in Python.** `Engine(spec, conditions={...}, overrides=[{"name": ..., "except": [...], "evaluate": fn}], invariants={...}, audit_sink=fn, audit_redact=fn, on_audit_drop=fn, audit_policy={...})` take synchronous callables with the same contract as the JavaScript hooks: an exception denies (a condition that raises does not grant, an override that raises answers `denied`, an invariant that raises refuses with its message), a coroutine is a wrong answer, and a callback that calls the engine or changes a `Context` gets `REENTRANT_CALL`. The GIL stays held during a call, so a callback runs on the thread that is deciding.
- **Time is explicit.** Every method that decides takes an optional `now` (ms UTC) that wins over `ctx.set_now`; without one the engine fails closed on validity windows. The system clock is used only by `apply`/`propose` for the audit record and by `Exclusive` when `now` is omitted.
- `strig.Exclusive(...)`, `strig.verify_audit_chain(records, anchors)` and `strig.audit_estimate(level, records)` mirror the JavaScript ones. `strig.dsl` has `compile`, `print`, `convert`, `format`, `is_formatted`, `load_project` and `load_project_dir`.

To build it from the repository: `pip install maturin && cd crates/strig-python && maturin develop && pytest`.

## Go

`github.com/The-Hades-Organization/Strig/bindings/go` is the Go binding over the same engine and the same JSON `EngineSpec` as the other APIs. It runs the engine compiled to WebAssembly (`crates/strig-wasi`, a plain C ABI with JSON in and out) on [wazero](https://wazero.io), pure Go with no cgo, and the module is embedded with `go:embed`. Go 1.25 or later.

```sh
go get github.com/The-Hades-Organization/Strig/bindings/go@v1.1.0
```

The module lives in a subdirectory, so Go resolves its versions from tags prefixed with that directory: each release creates `bindings/go/vX.Y.Z` next to `vX.Y.Z` (the module proxy cannot see the plain `vX.Y.Z` for it). Ask for the same `X.Y.Z` as the other packages; `go get ...@latest` finds the newest one.

```go
import strig "github.com/The-Hades-Organization/Strig/bindings/go"

engine, err := strig.NewEngine(spec)               // spec: a map, a struct or a json.RawMessage
defer engine.Close()

ctx, _ := engine.NewContext(map[string]any{"grants": grants, "env": map[string]any{"dept": "eng"}})
ctx.AddGrant(grant); ctx.RemoveGrant("g1")

request := map[string]any{"subject": subject, "permission": "project.edit", "resource": resource}
allowed, err := engine.Check(ctx, request)         // (bool, error): an error is never an allow
decision, err := engine.Decide(ctx, request)       // *Decision{Effect, Reason, Matched, Warnings}
explanation, err := engine.Explain(ctx, request, strig.WithNow(time.Now()))
many, err := engine.CheckMany(ctx, []any{request, other})
policy, err := strig.Compile(text)                 // the policy language, no engine needed
```

- **Same JSON, same codes.** Requests and results are the JSON of the JavaScript API with the same camelCase fields. A failure is a `*strig.Error` whose `Code` is the `errorCode` of the JavaScript binding (`INVALID_INPUT`, `UNKNOWN_SUBJECT`, `DSL_PARSE`, ...), with `Diagnostics` for the policy language; use `strig.CodeOf(err)` or `errors.As`.
- **Fails closed.** `Check` returns `false` with the error, never `true`. If the module traps, the instance is discarded and every later call returns `strig.ErrBroken`. A closed engine or context, or a context of another engine, is an error.
- **Concurrency.** An `Engine` is safe for concurrent use, but one WebAssembly instance is single-threaded, so calls are serialized. For parallel throughput give each worker its own `engine.Fork()` (its own instance, same spec, no shared state). A `Context` belongs to the engine that made it.
- **Time is explicit.** `WithNow(t)` or `ctx.SetNow(t)` set the instant; without one the engine fails closed on validity windows. `Apply`, `Propose`, `Resolve` and `Expire` take the host clock when the input has no `now`.
- **Not in this binding yet:** callbacks (the `call` condition, overrides, invariants written in Go), the audit sink and exclusive resources. A spec that needs a callback fails closed.

The `.wasm` is also a release asset (`strig-<version>.wasm`) for any other host that speaks WebAssembly. To rebuild the embedded module: `sh bindings/scripts/build-wasi.sh`, then `cd bindings/go && go test ./...`.

## Java and Kotlin

`io.github.the-hades-organization:strig` is the JVM binding: the same WebAssembly module, run on [Chicory](https://github.com/dylibso/chicory) (pure JVM, no native code), with the same JSON `EngineSpec`. Java 17 or later; Kotlin uses the same classes.

```xml
<dependency>
  <groupId>io.github.the-hades-organization</groupId>
  <artifactId>strig</artifactId>
  <version>${strig.version}</version>
</dependency>
```

```java
import io.github.thehadesorganization.strig.*;

try (Engine engine = new Engine(spec);                 // spec: a Map, a record or a JsonNode
     Context ctx = engine.newContext(Map.of("grants", grants))) {
  ctx.addGrant(grant);
  boolean allowed = engine.check(ctx, request);        // an exception is never an allow
  Decision decision = engine.decide(ctx, request, Instant.now());
  Map<String, Object> explanation = engine.explain(ctx, request);
  List<Boolean> many = engine.checkMany(ctx, List.of(request, other));
} catch (StrigException e) {
  e.code();                                            // INVALID_INPUT, UNKNOWN_SUBJECT, DSL_PARSE, ...
}
Map<String, Object> policy = Strig.compile(text);      // the policy language, no engine needed
```

```kotlin
Engine(spec).use { engine ->
    engine.newContext(mapOf("grants" to grants)).use { ctx -> engine.check(ctx, request) }
}
```

- **Same JSON, same codes.** `StrigException.code()` is the `errorCode` of the JavaScript binding; `diagnostics()` carries the policy-language positions.
- **Fails closed.** `check` throws instead of returning `true` when it cannot decide; a trapped instance is discarded and every later call throws `INTERNAL`.
- **Concurrency.** An `Engine` is safe for concurrent use with serialized calls; give each worker `engine.fork()` for parallel throughput. A `Context` belongs to its engine. Close both.
- **Time is explicit.** Every deciding method has an overload taking an `Instant`; without one the engine fails closed on validity windows.
- **Not in this binding yet:** callbacks (the `call` condition, overrides, invariants written in Java), the audit sink and exclusive resources.

Publishing to Maven Central is not enabled yet (it needs the project's account and signing key). Until then, build the jar from the repository: `sh bindings/scripts/build-wasi.sh jvm && cd bindings/jvm && mvn verify`.
