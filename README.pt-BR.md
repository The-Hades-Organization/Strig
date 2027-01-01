<p align="center">
  <img src="assets/banner.svg" alt="Strig: quem pode fazer o quê, e por quê. RBAC, ABAC e ReBAC num motor de decisão para Rust." width="100%">
</p>

# Strig

[![CI](https://github.com/The-Hades-Organization/Strig/actions/workflows/ci.yml/badge.svg)](https://github.com/The-Hades-Organization/Strig/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Rust 1.88+](https://img.shields.io/badge/rust-1.88%2B-orange.svg)
[![crates.io](https://img.shields.io/crates/v/strig.svg)](https://crates.io/crates/strig)
[![docs.rs](https://img.shields.io/docsrs/strig)](https://docs.rs/strig)
[![npm](https://img.shields.io/npm/v/@the-hades-organization/strig.svg)](https://www.npmjs.com/package/@the-hades-organization/strig)

[English](README.md) · **Português (Brasil)**

O Strig se chamou Themis até a 0.5.0.

Strig é uma biblioteca de autorização e motor de políticas para Rust, Node, Bun, navegador, Python, Go e JVM, com um só motor de decisão para RBAC, ABAC e ReBAC. Você declara um catálogo de permissões, entrega seus grants ao motor e pergunta se um sujeito pode fazer algo num recurso. RBAC, ABAC e ReBAC são avaliados sobre os mesmos grants. As mudanças nos grants passam por regras de governança, ficam na auditoria e podem chegar em tempo real às outras instâncias e ao navegador.

O núcleo não faz IO, não precisa de runtime assíncrono e compila para WebAssembly. Tempo real, transportes e os bindings JavaScript ficam em crates separados e opcionais.

[Documentação](https://strig.vercel.app/docs) · [Playground](https://strig-playground.vercel.app) · [API no docs.rs](https://docs.rs/strig) · [Changelog](CHANGELOG.md) · [Para agentes de IA](https://strig.vercel.app/docs/for-ai-agents) · [AGENTS.md](AGENTS.md) · [Segurança](SECURITY.md)

> [!NOTE]
> A API pública está congelada desde a 1.0: só uma versão maior a quebra, e o CI confere a API Rust (`cargo semver-checks`), os snapshots de `.d.ts` e `.pyi`, o JSON da política, o formato de auditoria e o protocolo contra fixtures congeladas. A [política de versão e depreciação](docs/versioning.md) diz o que é API pública e o que a quebra, o [migration.md](docs/migration.md) mostra o que mudar ao atualizar e os [benchmarks](docs/benchmarks.md) trazem os números (os três guias estão em inglês).

> [!IMPORTANT]
> **O que a 1.0 garante.** O núcleo estável é o motor Rust (`strig` e os crates de integração), o JSON da spec, a linguagem de políticas, o formato de auditoria e o pacote npm. O pacote Python, o módulo Go, o pacote Java e Kotlin, a ABI Wasm, as aplicações `strig-cli`, `strig-lsp` e `strig-inspect`, e o binário `strig-server` com a imagem de contêiner e o chart Helm são **experimentais**: podem mudar numa versão menor até o [versioning.md](docs/versioning.md#what-10-guarantees-and-what-is-experimental) (em inglês) dizer o contrário.

Se esta ferramenta foi útil para você, considere deixar uma ⭐: ajuda outras pessoas a encontrá-la.

## Por que o Strig

Regras de autorização costumam se espalhar em `if`s pelo código, e aí ninguém sabe dizer quem tem acesso nem por que um pedido foi negado. O Strig guarda as regras como dados, num lugar só, e responde a quatro perguntas sobre elas:

| Pergunta | Chamada |
|---|---|
| Este sujeito pode fazer isto neste recurso? | `decide` |
| Qual grant, ou a falta de qual, decidiu? | `explain` |
| Qual é a menor mudança que permitiria? | `why_not` |
| Quem pode, e que recursos alguém alcança? | `who_can`, `list` |

Quando ele não consegue decidir (falta um atributo, o armazenamento não responde, não há grant), a resposta é negar.

## Instalação

```sh
cargo add strig                             # Rust
cargo add strig --features dsl              # Rust, com a linguagem de políticas
npm install @the-hades-organization/strig   # Node, Bun e navegador
pip install strig-auth                      # Python (import strig), experimental
go get github.com/The-Hades-Organization/Strig/bindings/go@latest   # Go 1.25+, experimental
```

No PyPI o pacote é `strig-auth`; o que se chama `strig` é de outra pessoa. O pacote Java e Kotlin ainda não está no Maven Central: [compile a partir deste repositório](docs/guide/bindings.pt-BR.md#java-e-kotlin).

| Ferramenta | Como obter | Para quê |
|---|---|---|
| `strig` (CLI) | `cargo install strig-cli --locked` | [Testar](docs/guide/policy-language.pt-BR.md#testando-uma-política), [comparar e checar](docs/guide/policy-language.pt-BR.md#diff-e-lint-de-uma-política) uma política, ler uma trilha de auditoria, importar do Casbin e do OpenFGA |
| [`strig-server`](docs/server.md) (em inglês) | `ghcr.io/the-hades-organization/strig-server` (tags como `1.2.0` e `latest`) | Decisões por HTTP, AuthZEN e Envoy, com uma API de escrita |
| [`strig-mcp`](packages/strig-mcp/README.md) (em inglês) | `npx -y @the-hades-organization/strig-mcp --policy <caminho>` | Um assistente de IA que faz perguntas sobre uma política |

Features do crate `strig`:

| Feature | Padrão | Acrescenta |
|---|---|---|
| `audit` | sim | Trilha de auditoria das mudanças de grant e das decisões, com cadeia de hash |
| `exclusive` | não | Um detentor por recurso, com prioridade e preempção |
| `conformance` | não | Liga `exclusive` e traz `strig::exclusive_conformance`, a bateria que um adaptador de `ExclusiveStore` roda nos testes (fora da API estável) |
| `dsl` | não | A linguagem de políticas: parse, validação, conversão, formatação. Sem IO, funciona em wasm |
| `dsl-fs` | não | `dsl` mais leitura e escrita de arquivos e diretórios `.strig` |

## Primeiros passos

```rust
use strig::*;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let catalog = Catalog::builder()
        .target_kinds(["project", "doc_type", "document"])
        .broad_target("org")
        .permission(PermissionDef::new("document.export").targets(["project", "document"]))
        .permission(
            PermissionDef::new("document.invoice.export")
                .targets(["doc_type", "document"])
                .implied_by(["document.export"]),
        )
        .build()?;

    let engine = Engine::builder(catalog).build()?;

    let grants = vec![
        Grant::allow("g1", SubjectMatcher::role("member"), "document.export", TargetSelector::kind("org"))
            .scoped(Anchor::new("org", "acme")),
        Grant::deny("g2", SubjectMatcher::Any, "document.invoice.export", TargetSelector::exact("doc_type", "invoice")),
    ];

    let dave = Subject::user("dave").with_role_in("member", Anchor::new("org", "acme"));
    let invoice = Resource::new("document", "d1")
        .within("doc_type", "invoice")
        .within("project", "p1")
        .within("org", "acme");

    let ctx = Context::new(&grants);
    let export_invoice = engine.decide(&ctx, &Request::new(&dave, "document.invoice.export", &invoice));
    let export = engine.decide(&ctx, &Request::new(&dave, "document.export", &invoice));
    println!("{:?} {:?}", export_invoice.effect, export_invoice.reason);
    println!("{:?} {:?}", export.effect, export.reason);
    Ok(())
}
```

```text
Deny Grant { grant_id: "g2", permission: "document.invoice.export", rank: 1, strategy: "deny_overrides" }
Allow Grant { grant_id: "g1", permission: "document.export", rank: 3, strategy: "deny_overrides" }
```

O Dave exporta documentos em qualquer lugar de `acme` (`g1`), mas não faturas: `g2` está em `doc_type:invoice`, a um degrau do documento (`rank: 1`), e `g1` está em `org:acme`, a três degraus (`rank: 3`). O rank conta os degraus a partir do próprio recurso (rank 0), e o `MostSpecific` deixa o menor rank decidir (o padrão, `DenyOverrides`, deixa qualquer `deny` aplicável vencer, qualquer que seja o rank).

### Em JavaScript

```js
import { load, scopeFromString } from '@the-hades-organization/strig';
const { Engine, Context } = await load(); // nativo no Node e no Bun, wasm no navegador

const engine = new Engine({
  catalog: {
    targetKinds: ['project'],
    broadTargets: ['org'],
    permissions: [
      { key: 'project.view', targets: ['project'] },
      { key: 'project.edit', targets: ['project'] },
    ],
  },
});
const ctx = new Context({
  grants: [{ id: 'g1', subject: { kind: 'role', id: 'member' }, permission: 'project.view', target: { kind: 'project' }, effect: 'allow' }],
});
const ana = { kind: 'user', id: 'ana', roles: [{ role: 'member' }] };
const ask = (permission) => ({ subject: ana, permission, resource: scopeFromString('project:p1/org:acme') });

engine.check(ctx, ask('project.view'));  // true
engine.check(ctx, ask('project.edit'));  // false
engine.whyNot(ctx, ask('project.edit')); // o que permitiria
engine.whoCan(ctx, 'project.view');      // [{ type: 'role', id: 'member' }]
```

O mesmo motor pode ser configurado em JSON, TOML ou YAML via `EngineSpec`, ou a partir de um arquivo `.strig` na [linguagem de políticas](docs/dsl.pt-BR.md). `EngineSpec::builder()` devolve o `EngineBuilder`, para você acrescentar em código o que não serializa, como funções de condição.

O [AGENTS.md](AGENTS.md#minimal-example) (em inglês) traz o exemplo acima também em Python, e o começo dele em Go e Java, e `cargo run -p strig --example documents` roda os três modelos num mesmo domínio; `cargo run -p strig-axum --example server` é um servidor de tempo real sobre SSE e WebSocket.

## Ele serve para você?

| Se você quer | Então |
|---|---|
| RBAC, ABAC e ReBAC decididos dentro da sua aplicação, com o motivo de cada resposta | Strig, como biblioteca |
| As mesmas decisões para serviços em outras linguagens | [`strig-server`](docs/server.md), por HTTP, AuthZEN ou Envoy, ou um dos bindings |
| Regras sobre quem muda acessos, aprovações, acesso temporário e uma auditoria que mostra adulteração | Strig: [governança e auditoria](docs/guide/governance.pt-BR.md) fazem parte dele |
| Vir do Casbin ou do OpenFGA | O [`strig import`](docs/guide/policy-language.pt-BR.md#migrando-do-casbin--openfga) lê os modelos deles e diz o que não tem tradução fiel |
| Relações compartilhadas por muitos serviços num armazenamento distribuído e gerenciado | Um serviço no estilo do Zanzibar, como o OpenFGA. O Strig guarda as tuplas em memória, no Postgres ou no Redis e as avalia dentro do processo |
| Login, sessões ou usuários | Um provedor de identidade. O Strig recebe o sujeito já autenticado |

Antes de começar, saiba que:

- O motor não tem relógio. Passe o instante da decisão, ou um `allow` com janela de validade não se aplica (um `deny` com janela continua valendo).
- O router do crate `strig-server` não autentica quem o chama. O binário `strig-server` autentica quem chama as rotas HTTP de decisão e de escrita, com chaves ou tokens, e não limita a taxa de pedidos. O listener gRPC opcional do Envoy (desligado por padrão) não autentica: só o Envoy deve alcançá-lo.
- Condições, overrides e invariantes seus podem ser escritos em Rust, JavaScript e Python, ainda não em Go nem em Java.
- No navegador, o `PermissionClient` decide o que a interface mostra. O servidor ainda precisa decidir em cada operação.

## Guias

O [site de documentação](https://strig.vercel.app/docs) (em inglês) tem uma página para cada tarefa. Os guias abaixo ficam neste repositório, em inglês e português.

**[Pacotes e conceitos](docs/guide/overview.pt-BR.md)**

- <a id="crates"></a>[Crates](docs/guide/overview.pt-BR.md#crates)
- <a id="conceitos"></a>[Conceitos](docs/guide/overview.pt-BR.md#conceitos)
- <a id="como-a-decisão-é-tomada"></a>[Como a decisão é tomada](docs/guide/overview.pt-BR.md#como-a-decisão-é-tomada)
- <a id="os-três-modelos"></a>[Os três modelos](docs/guide/overview.pt-BR.md#os-três-modelos)<a id="rbac"></a><a id="abac"></a><a id="fusos-horários"></a><a id="rebac"></a>
- <a id="janelas-de-validade"></a>[Janelas de validade](docs/guide/overview.pt-BR.md#janelas-de-validade)
- <a id="permissão-por-campo"></a>[Permissão por campo](docs/guide/overview.pt-BR.md#permissão-por-campo)
- <a id="por-que-não-o-que-permitiria"></a>[Por que não? O que permitiria](docs/guide/overview.pt-BR.md#por-que-não-o-que-permitiria)
- <a id="consultas-reversas-e-listagem-filtrada"></a>[Consultas reversas e listagem filtrada](docs/guide/overview.pt-BR.md#consultas-reversas-e-listagem-filtrada)

**[Governança e auditoria](docs/guide/governance.pt-BR.md)**

- <a id="governança"></a>[Governança](docs/guide/governance.pt-BR.md#governança)<a id="aprovar-uma-mudança-antes-de-aplicar"></a><a id="ver-o-impacto-de-uma-mudança-antes-de-aplicar"></a><a id="elevação-temporária-e-break-glass"></a><a id="separação-de-funções"></a><a id="regras-declaradas-no-catálogo"></a><a id="recertificação-de-acesso"></a>
- <a id="auditoria"></a>[Auditoria](docs/guide/governance.pt-BR.md#auditoria)<a id="o-que-cada-nível-guarda"></a><a id="cadeia-de-hash"></a><a id="versão-e-hash-da-política-nas-decisões"></a><a id="verificável-por-terceiros"></a><a id="quando-o-destino-falha"></a>

**[Recurso exclusivo, tempo real e Postgres](docs/guide/storage-and-real-time.pt-BR.md)**

- <a id="recurso-exclusivo"></a>[Recurso exclusivo](docs/guide/storage-and-real-time.pt-BR.md#recurso-exclusivo)<a id="entre-processos"></a>
- <a id="tempo-real"></a>[Tempo real](docs/guide/storage-and-real-time.pt-BR.md#tempo-real)<a id="ler-a-própria-escrita"></a><a id="limites-de-uma-sessão"></a>
- <a id="armazenamento-em-postgres"></a>[Armazenamento em Postgres](docs/guide/storage-and-real-time.pt-BR.md#armazenamento-em-postgres)

**[Servidor de decisão e observabilidade](docs/guide/server.pt-BR.md)**

- <a id="servidor-de-decisão-e-cliente-remoto"></a>[Servidor de decisão e cliente remoto](docs/guide/server.pt-BR.md#servidor-de-decisão-e-cliente-remoto)<a id="authzen"></a><a id="envoy"></a>
- <a id="executando-o-servidor"></a>[Executando o servidor](docs/guide/server.pt-BR.md#executando-o-servidor)
- <a id="observabilidade"></a>[Observabilidade](docs/guide/server.pt-BR.md#observabilidade)

**[JavaScript](docs/guide/javascript.pt-BR.md)**

- <a id="javascript-node-bun-e-navegador"></a>[JavaScript: Node, Bun e navegador](docs/guide/javascript.pt-BR.md#javascript-node-bun-e-navegador)<a id="no-navegador"></a><a id="custo-de-uma-chamada-e-lotes"></a><a id="regras-escritas-em-javascript"></a><a id="resolvendo-o-caminho-do-recurso-e-os-papéis-do-sujeito-no-motor"></a><a id="tempo-real-num-backend-js"></a><a id="grants-e-papéis-em-arquivo-json"></a><a id="express-fastify-e-nestjs"></a><a id="uma-tabela-de-rotas-nega-por-padrão"></a><a id="tipos-do-catálogo-para-o-frontend"></a><a id="react-e-angular"></a><a id="nextjs-e-tauri"></a><a id="filtrando-uma-listagem-no-prisma-drizzle-e-kysely"></a>

**[Python, Go, Java e Kotlin](docs/guide/bindings.pt-BR.md)**

- <a id="python"></a>[Python](docs/guide/bindings.pt-BR.md#python)
- <a id="go"></a>[Go](docs/guide/bindings.pt-BR.md#go)
- <a id="java-e-kotlin"></a>[Java e Kotlin](docs/guide/bindings.pt-BR.md#java-e-kotlin)

**[Linguagem de políticas e ferramentas](docs/guide/policy-language.pt-BR.md)**

- <a id="linguagem-de-políticas"></a>[Linguagem de políticas](docs/guide/policy-language.pt-BR.md#linguagem-de-políticas)<a id="no-node"></a><a id="diff-e-lint-de-uma-política"></a><a id="testando-uma-política"></a><a id="editor"></a><a id="macros"></a>
- <a id="para-agentes-de-ia-receitas-e-um-servidor-mcp"></a>[Para agentes de IA: receitas e um servidor MCP](docs/guide/policy-language.pt-BR.md#para-agentes-de-ia-receitas-e-um-servidor-mcp)
- <a id="migrando-do-casbin--openfga"></a>[Migrando do Casbin / OpenFGA](docs/guide/policy-language.pt-BR.md#migrando-do-casbin--openfga)
- <a id="visualizador-strig-inspect"></a>[Visualizador (`strig-inspect`)](docs/guide/policy-language.pt-BR.md#visualizador-strig-inspect)<a id="no-navegador-1"></a>

**[Estender e desenvolver](docs/guide/extending.pt-BR.md)**

- <a id="pontos-de-extensão"></a>[Pontos de extensão](docs/guide/extending.pt-BR.md#pontos-de-extensão)
- <a id="desenvolvimento"></a>[Desenvolvimento](docs/guide/extending.pt-BR.md#desenvolvimento)

**Referência** (em inglês, menos a linguagem de políticas)

- [Linguagem de políticas](docs/dsl.pt-BR.md), [configuração do servidor](docs/server.md), [API HTTP](crates/strig-server/API.md), [formato da auditoria](docs/audit-format.md)
- [Versões e depreciação](docs/versioning.md), [migração entre versões](docs/migration.md), [changelog](CHANGELOG.md), [benchmarks](docs/benchmarks.md)
- [Política de segurança](SECURITY.md), [como contribuir](CONTRIBUTING.md), [receitas para agentes de IA](docs/agents/README.md), [servidor MCP](packages/strig-mcp/README.md)

## Licença

[MIT](LICENSE). As fontes embutidas no `strig-inspect` estão sob a SIL Open Font License 1.1 (veja `crates/strig-inspect/assets/fonts`).
