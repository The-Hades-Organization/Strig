# Python, Go, Java e Kotlin

[English](bindings.md) · **Português (Brasil)** · [README](../../README.pt-BR.md)

## Python

`strig-auth` é o binding Python sobre o mesmo motor e o mesmo JSON `EngineSpec` das APIs Rust e JavaScript: uma extensão nativa (PyO3), com um wheel `abi3` por plataforma para Python 3.9 em diante e type stubs (`py.typed`).

```sh
pip install strig-auth
```

```python
import strig
from strig import dsl

spec = dsl.load_project_dir("policies")          # ou um dict: o JSON do EngineSpec
engine = strig.Engine(spec)

ctx = strig.Context(grants, tuples=[...], env={"dept": "eng"}, now=1_700_000_000_000)
ctx.add_grant(grant); ctx.remove_grant("g1"); ctx.set_now(None)

request = {"subject": {"kind": "user", "id": "ana"}, "permission": "project.edit",
           "resource": strig.scope_from_string("project:p1/org:o1")}
engine.check(ctx, request)                        # bool
engine.decide(ctx, request)                       # {"effect": "allow", "matched": [...], "reason": {...}}
engine.explain(ctx, request)                      # o rastro
engine.check_many(ctx, [request, other], now=1_700_000_000_000)
engine.list(ctx, subject, "project.view", "project")
engine.who_can(ctx, "project.view")

result = engine.apply({"actor": actor, "current": grants, "mutation": {"add": grant},
                       "invariants": [{"kind": "custom", "name": "role_in_use"}],
                       "audit": {"level": "forensic", "failMode": "open"}})
```

- **Mesmo JSON, mesmos nomes.** Argumentos e resultados são os dicts e listas que a API JavaScript recebe e devolve, com os mesmos campos em camelCase (`validFrom`, `grantId`, `auditStatus`); métodos e argumentos nomeados são snake_case (`check_many`, `who_can_on`, `audit_sink`). O que não é JSON (`nan`, um `set`, chave que não é texto, int acima de 64 bits) é recusado com `INVALID_ARGUMENT`; nada é convertido à força.
- **Erro é exceção com `code`.** Uma chamada que falha levanta `strig.StrigError` com `.code` igual ao `errorCode` do binding JavaScript (`INVALID_INPUT`, `INVALID_ARGUMENT`, `UNKNOWN_SUBJECT`, `REENTRANT_CALL`, ...); compare o código, não a mensagem. A linguagem de políticas levanta `strig.DslError` (um `StrigError`) com `.diagnostics`.
- **Regras escritas em Python.** `Engine(spec, conditions={...}, overrides=[{"name": ..., "except": [...], "evaluate": fn}], invariants={...}, audit_sink=fn, audit_redact=fn, on_audit_drop=fn, audit_policy={...})` recebem callables síncronos com o mesmo contrato dos hooks JavaScript: uma exceção nega (condição que levanta não concede, override que levanta responde `denied`, invariante que levanta recusa com a mensagem), uma corrotina é resposta errada, e um callback que chama o motor ou muda um `Context` recebe `REENTRANT_CALL`. A GIL fica presa durante a chamada, então o callback roda na thread que está decidindo.
- **O tempo é explícito.** Todo método que decide aceita um `now` (ms UTC) que vale mais que `ctx.set_now`; sem nenhum, o motor falha fechado nas janelas de validade. O relógio do sistema só é usado por `apply`/`propose` no registro de auditoria e por `Exclusive` quando falta `now`.
- `strig.Exclusive(...)`, `strig.verify_audit_chain(records, anchors)` e `strig.audit_estimate(level, records)` espelham os do JavaScript. `strig.dsl` tem `compile`, `print`, `convert`, `format`, `is_formatted`, `load_project` e `load_project_dir`.

Para compilar a partir do repositório: `pip install maturin && cd crates/strig-python && maturin develop && pytest`.

## Go

`github.com/The-Hades-Organization/Strig/bindings/go` é o binding de Go sobre o mesmo motor e o mesmo `EngineSpec` JSON das outras APIs. Roda o motor compilado para WebAssembly (`crates/strig-wasi`, uma ABI C simples com JSON na entrada e na saída) no [wazero](https://wazero.io), Go puro e sem cgo, e o módulo vai embutido com `go:embed`. Go 1.25 ou superior.

```sh
go get github.com/The-Hades-Organization/Strig/bindings/go@v1.1.0
```

O módulo fica num subdiretório, então o Go resolve as versões por tags com o prefixo desse diretório: cada release cria `bindings/go/vX.Y.Z` ao lado de `vX.Y.Z` (o proxy de módulos não enxerga o `vX.Y.Z` simples para ele). Peça o mesmo `X.Y.Z` dos outros pacotes; `go get ...@latest` acha o mais novo.

```go
import strig "github.com/The-Hades-Organization/Strig/bindings/go"

engine, err := strig.NewEngine(spec)               // spec: um map, uma struct ou um json.RawMessage
defer engine.Close()

ctx, _ := engine.NewContext(map[string]any{"grants": grants, "env": map[string]any{"dept": "eng"}})
ctx.AddGrant(grant); ctx.RemoveGrant("g1")

request := map[string]any{"subject": subject, "permission": "project.edit", "resource": resource}
allowed, err := engine.Check(ctx, request)         // (bool, error): um erro nunca é um allow
decision, err := engine.Decide(ctx, request)       // *Decision{Effect, Reason, Matched, Warnings}
explanation, err := engine.Explain(ctx, request, strig.WithNow(time.Now()))
many, err := engine.CheckMany(ctx, []any{request, other})
policy, err := strig.Compile(text)                 // a linguagem de políticas, sem motor
```

- **Mesmo JSON, mesmos códigos.** Pedidos e resultados são o JSON da API JavaScript, com os mesmos campos em camelCase. Uma falha é um `*strig.Error` cujo `Code` é o `errorCode` do binding JavaScript (`INVALID_INPUT`, `UNKNOWN_SUBJECT`, `DSL_PARSE`, ...), com `Diagnostics` na linguagem de políticas; use `strig.CodeOf(err)` ou `errors.As`.
- **Falha fechada.** `Check` devolve `false` com o erro, nunca `true`. Se o módulo der trap, a instância é descartada e toda chamada seguinte devolve `strig.ErrBroken`. Engine ou contexto fechado, ou contexto de outro engine, é erro.
- **Concorrência.** Um `Engine` é seguro para uso concorrente, mas uma instância WebAssembly tem uma thread só, então as chamadas são serializadas. Para throughput paralelo dê a cada worker o seu `engine.Fork()` (instância própria, mesma spec, sem estado compartilhado). Um `Context` pertence ao engine que o criou.
- **O tempo é explícito.** `WithNow(t)` ou `ctx.SetNow(t)` definem o instante; sem um, o motor falha fechado nas janelas de validade. `Apply`, `Propose`, `Resolve` e `Expire` usam o relógio do host quando a entrada não traz `now`.
- **Ainda fora deste binding:** callbacks (condição `call`, overrides, invariantes escritos em Go), o sink de auditoria e os recursos exclusivos. Uma spec que precisa de callback falha fechada.

O `.wasm` também é asset da release (`strig-<versão>.wasm`), para qualquer outro host que fale WebAssembly. Para refazer o módulo embutido: `sh bindings/scripts/build-wasi.sh`, depois `cd bindings/go && go test ./...`.

## Java e Kotlin

`io.github.the-hades-organization:strig` é o binding da JVM: o mesmo módulo WebAssembly, rodando no [Chicory](https://github.com/dylibso/chicory) (JVM pura, sem código nativo), com o mesmo `EngineSpec` JSON. Java 17 ou superior; o Kotlin usa as mesmas classes.

```xml
<dependency>
  <groupId>io.github.the-hades-organization</groupId>
  <artifactId>strig</artifactId>
  <version>${strig.version}</version>
</dependency>
```

```java
import io.github.thehadesorganization.strig.*;

try (Engine engine = new Engine(spec);                 // spec: um Map, um record ou um JsonNode
     Context ctx = engine.newContext(Map.of("grants", grants))) {
  ctx.addGrant(grant);
  boolean allowed = engine.check(ctx, request);        // uma exceção nunca é um allow
  Decision decision = engine.decide(ctx, request, Instant.now());
  Map<String, Object> explanation = engine.explain(ctx, request);
  List<Boolean> many = engine.checkMany(ctx, List.of(request, other));
} catch (StrigException e) {
  e.code();                                            // INVALID_INPUT, UNKNOWN_SUBJECT, DSL_PARSE, ...
}
Map<String, Object> policy = Strig.compile(text);      // a linguagem de políticas, sem motor
```

```kotlin
Engine(spec).use { engine ->
    engine.newContext(mapOf("grants" to grants)).use { ctx -> engine.check(ctx, request) }
}
```

- **Mesmo JSON, mesmos códigos.** `StrigException.code()` é o `errorCode` do binding JavaScript; `diagnostics()` traz as posições da linguagem de políticas.
- **Falha fechada.** `check` lança exceção em vez de devolver `true` quando não consegue decidir; uma instância que deu trap é descartada e toda chamada seguinte lança `INTERNAL`.
- **Concorrência.** Um `Engine` é seguro para uso concorrente, com chamadas serializadas; dê a cada worker um `engine.fork()` para throughput paralelo. Um `Context` pertence ao seu engine. Feche os dois.
- **O tempo é explícito.** Todo método que decide tem uma sobrecarga com `Instant`; sem um, o motor falha fechado nas janelas de validade.
- **Ainda fora deste binding:** callbacks (condição `call`, overrides, invariantes escritos em Java), o sink de auditoria e os recursos exclusivos.

A publicação no Maven Central ainda não está ligada (precisa da conta e da chave de assinatura do projeto). Até lá, gere o jar pelo repositório: `sh bindings/scripts/build-wasi.sh jvm && cd bindings/jvm && mvn verify`.
