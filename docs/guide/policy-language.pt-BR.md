# Linguagem de políticas e ferramentas

[English](policy-language.md) · **Português (Brasil)** · [README](../../README.pt-BR.md)

## Linguagem de políticas

Com a feature `dsl`, uma política pode ser escrita em texto em vez de JSON. A mesma política tem três sintaxes, Blocks, Rules e Actors, e `convert` passa de uma para outra. Todo erro traz posição e dica. O JSON validado continua sendo a fonte da verdade.

Experimente no [playground](https://strig-playground.vercel.app), que roda o motor de verdade compilado para WebAssembly. O [guia](../dsl.md) mostra as três sintaxes lado a lado e a gramática.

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

`as_rules` fica com:

```text
language rules

kinds org

permission org.read on org
```

As condições de `when` se escrevem igual nas três sintaxes, por exemplo `a starts_with b`, `env.ip ip_in "10.0.0.0/8"`, `time_between "09:00" "17:30"` e `weekday_in ["mon", "tue"]`. O validador recusa CIDR, horário, dia da semana ou fuso horário que não consegue ler. Quando um nome está a um erro de digitação de uma permissão, papel ou pai declarado, a dica acrescenta ``did you mean `x`?``.

- **Formatação.** `strig::dsl::format` e `is_formatted` reescrevem uma fonte no layout canônico da sintaxe dela e mantêm os comentários. `strig-inspect fmt [--check] <arquivo|dir>` faz o mesmo com arquivos `.strig`; `--check` lista os que mudariam e sai com 1.
- **Arquivos.** Com `dsl-fs`, `strig::dsl::fs::read_dir` lê todos os `*.strig` de um diretório num `Project`, e `write_file` grava uma política de volta.

### No Node

O binding expõe a mesma linguagem, nativo e WebAssembly, atrás de `load()`. Uma política compilada é o JSON canônico, o mesmo para as três sintaxes, com os comentários em `notes`.

```js
import { load } from '@the-hades-organization/strig';
const strig = await load();

const source = `language blocks

target_kinds = [org]

permission org.read {
  targets = [org]
}
`;

const policy = strig.compile(source, { file: 'policy.strig' }); // JSON canônico
const rules = strig.print(policy, 'rules'); // 'blocks' | 'rules' | 'actors'
const actors = strig.convert(source, 'actors'); // texto para texto
const merged = strig.loadProject([
  { path: 'org.strig', text: source },
  { path: 'team.strig', text: strig.convert(source.replaceAll('org', 'team'), 'actors') },
]);
const fromDisk = strig.loadProjectDir?.('./policy'); // só no módulo nativo
```

- `format(source)` devolve a fonte no layout canônico da sintaxe dela; `isFormatted(source)` diz se ela já está assim.
- `loadProjectDir(dir)` só existe no módulo nativo, porque o WebAssembly não acessa arquivos. Ele lê os `*.strig` do diretório e recusa um arquivo de política que seja link simbólico. Passe só um `dir` de origem confiável.

Toda falha é um `Error` cujo `code` é o mesmo nos dois alvos:

| `code` | Causa |
|---|---|
| `DSL_PARSE` | O texto tem erro de sintaxe. |
| `DSL_VALIDATE` | A sintaxe está certa, mas a política é inválida. |
| `DSL_CONFLICT` | Duas fontes declaram a mesma coisa; as duas posições vêm no erro. |
| `DSL_UNREPRESENTABLE` | A sintaxe de destino não consegue expressar a política. |
| `DSL_UNSUPPORTED` | A sintaxe não existe neste build. |
| `DSL_LIMIT` | Um limite de tamanho ou de quantidade foi excedido. |
| `DSL_DUPLICATE_SOURCE` | O mesmo `path` aparece duas vezes em `loadProject`. |
| `DSL_IO` | Um arquivo ou link em `loadProjectDir`. A mensagem leva o caminho, então não a repasse a um cliente remoto. |

`error.diagnostics` lista até 100 entradas `{ file, line, column, message, hint, related? }`; quando houve mais, a última diz "and N more". `file`, `line` e `column` são `null` numa política que não veio de texto. `related` (`{ file, line, column }`) aparece num `DSL_CONFLICT`.

```js
try {
  strig.compile('language blocks\n\npermission {', { file: 'a.strig' });
} catch (error) {
  error.code; // 'DSL_PARSE'
  const [first] = error.diagnostics; // first.file === 'a.strig', first.line === 3
}
```

### Diff e lint de uma política

`strig diff <antes> <depois>` lista as decisões que mudam entre duas versões de uma política (diretórios ou arquivos
`.strig`): quem, qual permissão, sobre o quê, se o acesso `widened` (ampliou) ou `narrowed` (restringiu), e o grant ou
override responsável em cada lado. `strig lint <dir>` acha política que nunca age: grant sombreado, deny inalcançável,
permissão sem titular, papel sem uso, `implied_by` redundante, condição sempre falsa ou verdadeira, campo nunca concedido.

```sh
strig diff main/policies policies --fail-on allow     # exit 1 se algum acesso ampliou
strig lint policies/ --json                           # códigos L001..L010, severidade, posição, dica
```

```js
const found = strig.diff(before, after, { fixture: { resources: ['org:1'] } });
const findings = strig.lint(policy, { ignore: ['unused-role'] });
```

Sem fixture as perguntas saem dos catálogos e dos grants e são limitadas por `QueryLimits`; um diff cortado por limite
vem marcado `partial`, e não achar mudança então não prova que não há. Em Rust é `strig::dsl::analysis`. A action
`strig-test` aceita `diff-base` para comparar com a base da PR. Veja [o guia](../dsl.pt-BR.md#analisando-uma-política).

### Testando uma política

Os testes ficam ao lado da política: arquivos `*.strig-test.json` com casos `check` (sujeito, permissão, recurso, instante
e ambiente opcionais, `allow` ou `deny` esperado, e opcionalmente o motivo e o grant que decide) e casos `mutation` (um
ator e uma mudança, aceita ou recusada, e opcionalmente por qual invariante). `strig test` os roda, e erro no próprio teste
nunca é aprovação:

```sh
cargo install strig-cli --locked
strig test policies/ --junit test-results/strig.xml   # exit 1 em falha, 2 em entrada inválida
```

```yaml
- uses: The-Hades-Organization/Strig/.github/actions/strig-test@v1.2.0
  with: { path: policies, version: 1.2.0 }
```

O mesmo runner é `strig::dsl::testing` em Rust e `strig.runTests(policy, tests)` em JavaScript e `strig.dsl.run_tests(policy, tests)` em Python. O formato, o relatório e
os códigos de saída estão [no guia](../dsl.pt-BR.md#testando-uma-política); `examples/policy-tests/` tem um projeto que passa.

### Editor

`strig-lsp` é um language server para arquivos `.strig`, e `editors/vscode` é a extensão do VS Code que o usa. Os dois leem o projeto como o `strig test` lê: todo `*.strig` do diretório do arquivo aberto é uma política só, em qualquer mistura das três sintaxes, e todo `*.strig-test.json` ao lado é um arquivo de testes. Buffers não salvos contam.

- **Diagnósticos enquanto você digita**, com a posição e a dica do validador, inclusive conflitos entre arquivos (o outro lado vai como local relacionado) e os erros de um `*.strig-test.json`.
- **Formatar documento**, com o mesmo layout de `strig::dsl::format`; fonte que não compila fica como está.
- **Completar** ids de permissão, kinds, papéis, sujeitos e operadores de condição a partir do projeto, filtrados pela linha (`depends_on = [`, `inherits `, `when = ...`).
- **Hover** numa permissão com targets, `implied_by`, `depends_on`, campos e labels por locale, e num papel ou kind.
- **Ir para definição** de permissão, papel, grant ou sujeito entre arquivos.
- **Code action** "Convert to rules/actors/blocks syntax" para o arquivo inteiro.

```sh
cargo install --git https://github.com/The-Hades-Organization/Strig strig-lsp --locked   # o servidor
cargo install strig-cli --locked                                                            # `strig test`, para o comando abaixo
```

A extensão procura `strig-lsp` e `strig` no `PATH`, ou em `strig.server.path` e `strig.cli.path`, e explica como instalar quando faltam. O comando "Strig: Run policy tests" roda `strig test .` na pasta do arquivo aberto. Para montar a extensão: `cd editors/vscode && npm ci && npm test && npx vsce package`. A publicação no Marketplace e no Open VSX ainda não está configurada. Outros editores com LSP podem rodar `strig-lsp` direto: ele fala por stdio e não recebe argumentos.

### Macros

`policy!` e `include_policy!`, do crate `strig-macros`, validam a política em tempo de compilação: política que não valida não compila. Elas ficam num crate próprio, e não atrás de uma feature do `strig`; o guia explica [por quê](../dsl.md#macros).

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

## Para agentes de IA: receitas e um servidor MCP

[`docs/agents/`](../agents/README.md) responde cinco perguntas comuns com a política e a verificação em TypeScript e Rust: multi-tenant (organização, depois projeto), compartilhamento de documento com leitores, editores e grupos, um administrador por organização, acesso temporário com uma tupla que expira e negar sobrepõe permitir. O CI roda cada exemplo.

[`@the-hades-organization/strig-mcp`](../../packages/strig-mcp/README.md) é um servidor MCP por stdio que carrega o arquivo de política que você indicar e oferece `check`, `explain`, `why_not`, `lint`, `convert`, `list` e `who_can` a um agente, sem rede. Está no npm; o README do pacote traz a configuração para Claude Code, Claude Desktop e Cursor.

## Migrando do Casbin / OpenFGA

`strig import` lê o modelo e a política de outra biblioteca e escreve um arquivo `.strig`. Nada roda o Casbin nem o OpenFGA: o conversor é um módulo da biblioteca (feature `import`, ligada no `strig-cli`, sem IO) que recebe texto e devolve uma política e um relatório.

```sh
strig import casbin model.conf policy.csv -o ./policy [--language blocks|rules|actors] [--action read]...
strig import openfga model.fga tuples.csv -o ./policy [--language blocks|rules|actors]
```

Escreve `<dir>/policy.strig` e imprime o que foi convertido, o que foi convertido com alcance menor e o que não foi. Sai com `0` quando tudo converteu, `1` quando algo não tem tradução fiel (nada é escrito) e `2` para erro de uso. O resultado se confere como qualquer política: rode `strig test`.

**Casbin.** ACL, RBAC (`g = _, _`, e domínios com `g = _, _, _`), RBAC com `keyMatch` no recurso e ABAC sobre atributos são lidos. Uma linha `p` vira grants, uma linha `g` vira atribuição de papel ou aresta do grafo de papéis, e o efeito da política escolhe a estratégia (`some(where (p.eft == allow))` é `most_specific`, com a linha `deny` descartada e relatada; `!some(where (p.eft == deny))`, allow-and-deny e `priority(p.eft)` viram `deny_overrides` ou `first_applicable`). Um modelo que não restringe a ação (ABAC) pede `--action <nome>`. `keyMatch` vira condição `starts_with` e `regexMatch` só é lido sobre alternâncias de literais, expandidas pelas ações que a política cita. Um matcher sem tradução fiel (`keyMatch2`, `globMatch`, aritmética, `!=` entre pedido e política) é um erro com arquivo, linha e coluna e o motivo, nunca uma aproximação que permita mais.

**OpenFGA.** O DSL e o JSON do modelo são lidos, e as tuplas em JSON, CSV, YAML ou uma por linha. Tipos e relações viram um `RelationSchema` (`This`, `Computed`, `TupleToUserset`, `Union`, `Intersection`, `Exclusion`), as tuplas vão para o `TupleStore` e cada relação ganha uma permissão e um grant. As condições são traduzidas de um subconjunto de CEL (comparações, `in` sobre uma lista, `&&`, `||`, `!`, parênteses e literais) para uma condição de tupla: o parâmetro que o `context` da tupla define fica guardado na tupla (`tuple.<nome>`), qualquer outro é lido do pedido (`env.<nome>`). Uma tupla gravada de novo com o mesmo usuário, relação e objeto fica com a última. Qualquer outra coisa em CEL (chamadas de método, aritmética, timestamps, mapas) é um erro que aponta para ela.

Cada fixture em `crates/strig/tests/fixtures/import/` traz um modelo, uma política e uma tabela de pedidos com as respostas da biblioteca de origem (da documentação dela); os testes decidem os mesmos pedidos com a política importada, nas três sintaxes, e comparam.

## Visualizador (`strig-inspect`)

O `strig-inspect` mostra por que uma decisão saiu como saiu. Ele usa `Engine::explain`, que Rust e JS também chamam direto. Com o cenário de exemplo:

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

O crate não está no crates.io e fica fora dos `default-members` do workspace. Instale a partir de um clone:

```sh
cargo install --path crates/strig-inspect                          # janela e comandos de terminal
cargo install --path crates/strig-inspect --no-default-features    # só comandos de terminal, sem gpui
```

No Linux e no FreeBSD, a janela usa o `zbus` 5, que tem uma negação de serviço conhecida: um programa no mesmo D-Bus pode cortar a conexão da janela com ele ([RUSTSEC-2026-0724](https://rustsec.org/advisories/RUSTSEC-2026-0724.html), acompanhado em [#176](https://github.com/The-Hades-Organization/Strig/issues/176)). A compilação com `--no-default-features` não o inclui.

```sh
strig-inspect --scenario scenario.json --audit trail.jsonl          # janela
strig-inspect --scenario scenario.json --subject ben --permission document.export --resource invoice-7 \
               --disable pro-export --tab matrix                    # janela aberta numa seleção e aba
strig-inspect matrix --scenario scenario.json --resource secret --disable no-secret --add grant.json
strig-inspect audit  --audit trail.jsonl --scenario scenario.json
strig-inspect fmt [--check] <arquivo|dir>
```

Um cenário é um arquivo JSON com a política (`spec`, um `EngineSpec`), os dados (`grants`, `tuples`, `env`) e os sujeitos e recursos a examinar, por nome. O exemplo em `crates/strig-inspect/examples/` vem com uma trilha forense de seis decisões, `audit.jsonl`, gerada por:

```sh
cargo run -p strig-inspect --no-default-features --example trail -- \
    crates/strig-inspect/examples/scenario.json > crates/strig-inspect/examples/audit.jsonl
```

A janela tem três abas:

- **Evaluation:** escolha sujeito, permissão e recurso e veja a decisão, o motivo, o caminho do recurso com o degrau que decidiu, os papéis efetivos, cada override e por que cada grant valeu ou não, com a árvore da condição e os valores resolvidos.
- **Matrix:** toda permissão do catálogo para todo sujeito num recurso. Clique numa célula para abrir o rastro dela.
- **Audit:** lê uma trilha JSON Lines, confere a cadeia de hash dos registros `forensic`, mostra o rastro gravado e reavalia as decisões `detailed` e `forensic` contra a política atual, apontando as que mudariam.

A **simulação** vale para todas as abas: desligue ou ligue grants, ou acrescente com `--add`, e veja se o conjunto daria o acesso. Quando uma decisão muda, a decisão original aparece ao lado, e as células alteradas da matriz ficam marcadas.

Os arquivos recarregam quando mudam no disco. A janela segue o tema claro ou escuro do sistema, usa a paleta do playground e embute as fontes (Noto Sans e JetBrains Mono, OFL) e os ícones, então fica igual em qualquer máquina. A interface é em inglês.

### No navegador

O playground também hospeda o visualizador: [strig-playground.vercel.app/inspector.html](https://strig-playground.vercel.app/inspector.html). Ele tem as mesmas três abas e a mesma simulação, sobre o motor compilado para WebAssembly, então não há nada para instalar. Lê o mesmo JSON de cenário do `strig-inspect`, de um arquivo, de um texto colado ou do exemplo embutido (`crates/strig-inspect/examples/scenario.json`).

- **Evaluation:** a decisão, o motivo, o caminho, os papéis efetivos, cada override e por que cada grant se aplicou ou não, sobre o `explain`.
- **Matrix:** cada permissão do catálogo para cada sujeito sobre um recurso. Clique numa célula para abrir a avaliação.
- **Audit:** carrega uma trilha JSON Lines, verifica a cadeia `forensic` com `verifyAuditChain` e reavalia as decisões `detailed` e `forensic` contra a política atual, marcando as que mudariam.
- **Simulação:** desligue grants ou adicione outros por um formulário; quando uma decisão muda, a original aparece ao lado, e as células alteradas da matriz ficam marcadas.

A página usa a identidade do playground, segue o tema claro ou escuro e funciona a partir de 360 px de largura. O cenário e a trilha são lidos na própria página e nunca saem do navegador. Para rodar localmente, veja [`playground/README.md`](../../playground/README.md).
