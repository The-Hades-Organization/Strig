# Estender e desenvolver

[English](extending.md) · **Português (Brasil)** · [README](../../README.pt-BR.md)

## Pontos de extensão

| Trait | Implemente para |
|---|---|
| `GrantSource` | Ler grants de um banco, de um cache ou de várias fontes (tuplas `(A, B)` encadeiam). |
| `TupleStore` | Guardar tuplas ReBAC fora da memória. |
| `Override` | Decidir antes dos grants: dono, superadmin, conta suspensa, janela de manutenção. `FnOverride` recebe uma closure. |
| `Strategy` | Combinar grants com outra regra. |
| `Invariant` | Acrescentar uma regra para mudanças de grant. |
| `CatalogRule` | Validar o catálogo do seu jeito (`RequireMeta`, `FnRule`). |
| `AuditSink` | Mandar a trilha de auditoria para outro lugar. |
| `Transport` | Levar os avisos de mudança entre instâncias. |
| `CapabilityProvider`, `GrantLoader` | Controlar como uma sessão calcula as capacidades que envia. |
| `ChangeSink` | Reagir de forma síncrona a cada mudança (cache, métrica). |

## Desenvolvimento

```sh
cargo fmt --all --check
cargo clippy --workspace --exclude strig-inspect --exclude strig-python --all-targets -- -D warnings
cargo test --workspace --exclude strig-inspect --exclude strig-python
cargo test -p strig-inspect --no-default-features

# transportes contra servidores reais (pulados sem as variáveis)
STRIG_REDIS_URL=redis://127.0.0.1:6379/ STRIG_PG_URL=postgres://postgres:pw@127.0.0.1/postgres \
    cargo test --workspace --exclude strig-inspect
```

O pacote npm fica em `crates/strig-node/js`. `crates/strig-node/scripts/build.sh` gera o módulo nativo (`js/native/strig.<plataforma>-<arch>.node`, o fallback de build local do loader) e o WebAssembly (`js/wasm/`); a release separa os módulos nativos em pacotes por plataforma com `scripts/package-platforms.mjs`; a parte wasm precisa do target `wasm32-unknown-unknown` e do `wasm-bindgen-cli` 0.2.130.

```sh
sh crates/strig-node/scripts/build.sh
cd crates/strig-node/js
npm ci
npm test              # Node
npm run test:bun      # Bun
```

Defina `STRIG_RUST_SERVER` com a URL do exemplo `server` do `strig-axum` para testar também o cliente JS contra o servidor Rust.

Para rodar o playground localmente, veja [`playground/README.md`](../../playground/README.md).

Compilar a janela do `strig-inspect` no Linux exige as bibliotecas de desenvolvimento de Wayland e X11, por exemplo `libxkbcommon-dev`, `libwayland-dev`, `libxcb1-dev` e `libvulkan-dev`.

Medições: `cargo bench -p strig --bench engine` e `node bench/bench.mjs` em `crates/strig-node/js` (ou `bun`); veja [docs/benchmarks.md](../benchmarks.md).

Fuzzing: `./fuzz/run.sh <alvo> [segundos]` (nightly e `cargo install cargo-fuzz`) roda os alvos de `fuzz/` para a linguagem de políticas, `EngineSpec`, condições, decisões, as mensagens do sync e do server e a cadeia de auditoria; veja o [CONTRIBUTING.md](../../CONTRIBUTING.md#contribuindo-com-a-strig).

Código e comentários em inglês. Issues e pull requests são bem-vindos em inglês ou português; veja o [CONTRIBUTING.md](../../CONTRIBUTING.md).
