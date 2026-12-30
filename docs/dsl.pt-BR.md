# A linguagem de políticas

As políticas da Strig são dados: um catálogo de permissões, papéis, atribuições, concessões e regras. Você pode
montar uma em Rust ou carregá-la de JSON, e também pode escrevê-la como texto. Este guia trata da forma em texto,
chamada de linguagem de políticas ou DSL. Ela exige a feature `dsl` do `strig`; ler e gravar arquivos exige
também `dsl-fs`.

```toml
strig = { version = "1.2", features = ["dsl", "dsl-fs"] }
```

Ler o texto produz uma `Policy`, o mesmo valor que você montaria em código.

A menor política declara um tipo e uma permissão:

```strig
language blocks

target_kinds = [org]

permission org.read {
  targets = [org]
}
```

## Três sintaxes, uma política

A linguagem tem três sintaxes, chamadas de tipos. Elas descrevem a mesma política. Escolha a que fica mais legível
para quem mantém o arquivo:

- **blocks** é explícita e regular, com um bloco por declaração e campos `chave = valor`. Serve para arquivos
  gerados e políticas grandes.
- **rules** é uma instrução por linha, escrita para ser lida em voz alta. Serve para políticas curtas e para revisão.
- **actors** agrupa a política por quem age: um título nomeia um papel, usuário ou principal, e as linhas abaixo dizem
  o que esse ator pode fazer. Serve para responder "o que um editor pode fazer?".

Aqui está um cenário nos três tipos. Um projeto tem pastas e documentos; leitores leem, editores editam, gerentes
herdam de editores, e duas pessoas têm papéis em um projeto.

Blocks:

```strig
// Documents of an organization: who may read, edit and manage them.
language blocks

target_kinds = [project, folder, document]
broad_targets = [org]

permission project.view {
  label = "View project"
  targets = [project]
}

// Reading a document follows from viewing its project.
permission document.view {
  targets = [project, folder, document]
  implied_by = [project.view]
}

permission document.edit {
  targets = [project, folder, document]
  depends_on = [document.view]  // never alone
}

role viewer {
}

role editor {
  inherits = [viewer]
}

role manager {
  inherits = [editor]
}

// Ana runs the project.
subject user:ana {
  assign manager {
    scope = project:apollo
  }
}

subject user:bruno {
  assign editor {
    scope = project:apollo
  }
}

grant g-view {
  effect = allow
  subject = role viewer
  permission = project.view
  target = project
  scope = org:acme
}

grant g-edit {
  effect = allow
  subject = role editor
  permission = document.edit
  target = project
  scope = org:acme
}
```

Rules:

```strig
// Documents of an organization: who may read, edit and manage them.
language rules

kinds document, folder, project
broad org

permission project.view on project label "View project"
// Reading a document follows from viewing its project.
permission document.view on project, folder, document implied by project.view
permission document.edit on project, folder, document depends_on document.view
  // never alone

role editor inherits viewer
role manager inherits editor
role viewer

// Ana runs the project.
user:ana has role manager in project:apollo
user:bruno has role editor in project:apollo

g-view: allow role viewer to project.view on project in org:acme
g-edit: allow role editor to document.edit on project in org:acme
```

Actors:

```strig
// Documents of an organization: who may read, edit and manage them.
language actors

role editor inherits viewer

role manager inherits editor

role viewer
  in org:acme
    allow project.view on project as g-view

role editor
  in org:acme
    allow document.edit on project as g-edit

// Ana runs the project.
subject user:ana
  role manager in project:apollo

subject user:bruno
  role editor in project:apollo

catalog
  kinds document, folder, project
  broad org
  project.view on project label "View project"
  // Reading a document follows from viewing its project.
  document.view on project, folder, document implied by project.view
  document.edit on project, folder, document depends_on document.view
    // never alone
```

Os três geram políticas equivalentes. `Policy::equivalent` as compara, e `convert` (abaixo) reescreve um tipo em
outro.

## A declaração language

A primeira linha que não seja vazia nem comentário de todo texto nomeia o seu tipo:

```text
language blocks
language rules
language actors
```

Sem ela, o parser para na linha 1 e diz como corrigir. Um nome desconhecido lista os três válidos:

```text
c.strig:1:1: a source starts by declaring its language
  hint: write on the first line: language blocks
d.strig:1:10: unknown language `prose`
  hint: expected one of: blocks, rules, actors
```

## Um arquivo, um tipo

Um arquivo tem uma linha `language` e usa essa sintaxe até o fim. Uma segunda linha `language` é erro, mesmo com o
mesmo tipo, então um arquivo não troca de sintaxe no meio.

Uma política ainda pode ocupar vários arquivos e vários tipos. Adicione cada texto a um `Project` e monte:

```rust
use strig::dsl::Project;

let mut project = Project::new();
project.add_source("catalog.strig", "language rules\n\nkinds doc\npermission doc.read on doc\n")?;
project.add_source("people.strig", "language blocks\n\ntarget_kinds = [org]\nrole viewer {\n}\n")?;
let built = project.build()?;
let policy = built.policy;
```

`add_source` devolve o tipo que detectou. `build` junta os textos numa política só, e `origins` no resultado diz de
que arquivo veio cada elemento.

A junção recusa uma declaração repetida. O erro mostra os dois lugares, para você remover um:

```text
two.strig:3:1: the kind `doc` is listed in target_kinds twice (also at one.strig:3:1)
  hint: list each kind in one source only
two.strig:4:6: the role `viewer` is declared twice (also at one.strig:4:6)
  hint: declare each role in one source only
```

## Leitura e escrita de arquivos

Com `dsl-fs`, `strig::dsl::fs` lê e grava arquivos de política:

```rust
use strig::dsl::{Language, fs};

let policy = fs::read_file("policies/main.strig")?.policy;
let project = fs::read_dir("policies")?;      // every *.strig in the directory
fs::write_file("policies/out.strig", &policy, Language::Rules)?;
```

- `read_file` lê um arquivo.
- `read_dir` monta um `Project` com os arquivos `*.strig` diretamente dentro de um diretório. Não desce em
  subdiretórios e recusa um arquivo de política que seja link simbólico. Um diretório com mais de 1024 arquivos de
  política, ou com mais de 64 MiB no total, é um erro.
- `write_file` grava num arquivo ao lado do destino e o renomeia por cima dele, então um leitor nunca vê uma política
  pela metade.

Essas funções não existem em `wasm`.

## Conversão entre tipos

`convert` recebe o texto e devolve a mesma política escrita em outro tipo:

```rust
use strig::dsl::{Language, convert};

let actors = convert("language rules\n\nkinds doc\n// hi\nrole viewer\n", Language::Actors)?;
assert_eq!(actors, "language actors\n\n// hi\nrole viewer\n\ncatalog\n  kinds doc\n");
```

`print(&policy, language)` faz o mesmo a partir de uma `Policy` que você já tem. A conversão falha com um
`ConvertError` quando o texto não é lido, ou quando a política não cabe no tipo de destino.

## Formatação

`format` reescreve o texto no layout canônico do tipo que a linha `language` declara: o espaçamento, as linhas em
branco e a ordem que o `print` escreve, com os comentários preservados. Formatar o resultado de novo não muda nada.
`is_formatted` diz se o texto já está canônico sem guardar o texto novo. `file` só dá nome à fonte nas posições dos
erros.

```rust
use strig::dsl::{format, is_formatted};

let messy = "language rules\n\n\n\nkinds doc   // kinds\n";
assert!(!is_formatted("a.strig", messy)?);
assert_eq!(format("a.strig", messy)?, "language rules\n\nkinds doc  // kinds\n");
```

Um texto que não compila vira um `FormatError::Parse` com `arquivo:linha:coluna`. No terminal,
`strig-inspect fmt <arquivo|dir>` reescreve os arquivos `.strig` no lugar, e `strig-inspect fmt --check
<arquivo|dir>` não escreve nada, lista os arquivos que mudariam e sai com 1 (para CI). No Node,
`strig.format(text)` e `strig.isFormatted(text)` fazem o mesmo sobre texto.

## Notas e reconstrução

Os comentários não se perdem. Cada comentário `//` vira uma nota com o texto, o elemento a que está ligado e o lugar:
antes do elemento, depois dele, na mesma linha ou dentro dele. `parse` devolve as notas junto da política, e `print` e
`convert` as escrevem de volta ao lado do mesmo elemento na nova sintaxe, como mostra o `// hi` acima.

As notas pertencem ao texto, não à política. Não entram no JSON, então uma política carregada de JSON é impressa sem
comentários.

## O JSON validado é a fonte da verdade

O texto é validado ao ser lido, com as mesmas checagens de `Policy::validate`. O que você guarda, compara e entrega é o
JSON da política validada:

```rust
use strig::dsl::parse;

let parsed = parse("main.strig", source)?;
let json = parsed.policy.to_json()?;
let again = strig::dsl::Policy::from_json(&json)?;
assert!(parsed.policy.equivalent(&again));
```

Dois arquivos de tipos diferentes que significam o mesmo dão o mesmo JSON. Trate o texto como o jeito de as pessoas
editarem a política e o JSON como o artefato que os serviços carregam. `Policy::engine_spec` transforma a política na
especificação com que se monta um motor.

## Testando uma política

Política é código, então ganha testes ao lado dela. O arquivo de teste é JSON, chamado `*.strig-test.json`, no mesmo
diretório dos `*.strig`. É JSON, e não um bloco da linguagem, porque o motor já lê JSON para grants, tuplas e sujeitos e o
binding JavaScript passa os mesmos documentos; o texto da política fica livre de fixtures. `examples/policy-tests/` tem
um projeto que passa.

```json
{
  "name": "política do workspace",
  "fixture": "workspace.fixture.json",
  "cases": [
    { "kind": "check", "name": "admin chega nas configurações da org",
      "subject": "user:ana", "permission": "org.settings", "resource": "org:acme",
      "expect": "allow", "grant": "admin-settings" },
    { "kind": "mutation", "name": "ninguém se promove",
      "actor": "user:ana",
      "mutation": { "assign_role": { "subject": { "kind": "user", "id": "ana" }, "role": { "role": "member" } } },
      "expect": "refused", "invariant": "no_self_management" }
  ]
}
```

- **Dados.** O caso lê a própria política: grants, tuplas e sujeitos declarados. O `fixture` acrescenta: um objeto
  inline, ou o caminho de um JSON com o mesmo formato (`subjects`, `grants`, `tuples`, `env`). Grant de fixture é validado
  como qualquer grant, e id que a política já usa é erro. O `env` do fixture é o ambiente-base de todo caso.
- **`check`** pergunta ao motor: `subject`, `permission`, `resource`, `env` e `now` opcionais (milissegundos desde a época
  Unix; sem ele, grant com janela de validade ou condição de horário é julgado como o motor julga sem relógio). `expect` é
  `allow` ou `deny`; `reason` (`override`, `grant`, `no_applicable_grant`, `unknown_permission`, `missing_prerequisite`) e
  `grant` (id do grant que decide) estreitam o esperado.
- **`mutation`** propõe uma mudança pela governança da política: `actor` e uma `mutation` como no JSON de `Mutation`
  (`add`, `remove`, `assign_role`, `revoke_role`). `expect` é `accepted` ou `refused`; `invariant` nomeia uma que deve
  estar entre as que recusam (`no_escalation`, `no_lockout`, ...).
- **Nomes.** Sujeito é `"kind:id"` (procurado na política e no fixture), `"anonymous"` ou o objeto. Recurso é `"global"`,
  `"kind:id"` ou o objeto, quando precisa de caminho.
- **Estrito.** Campo desconhecido é erro, para que um erro de digitação não vire teste que não checa nada.

O caso termina `passed`, `failed` (a resposta difere; o relatório traz esperado e obtido, os grants considerados e a
explicação completa) ou `errored` (o caso não pode ser julgado: sujeito desconhecido, permissão fora do catálogo, a menos
que o caso espere `unknown_permission`, fixture inválido). Erro nunca é aprovação, e execução sem nenhum caso não é sucesso.

O runner é `strig::dsl::testing` (`TestFile::parse`, `run`, `Report`), puro como o resto do `dsl`; `dsl::fs::read_tests`
lê os arquivos de um diretório e carrega os fixtures, recusando caminho que saia do diretório.

```rust
use strig::dsl::{fs, testing};

let project = fs::read_dir("policies")?.build()?;
let report = testing::run(&project.policy, &fs::read_tests("policies")?);
assert!(report.is_success());
```

No terminal ou no CI, o comando `strig` do crate `strig-cli`:

```sh
cargo install strig-cli --locked
strig test policies/                    # relatório humano; exit 1 se um caso falha ou dá erro
strig test policies/ --junit test.xml   # e um relatório JUnit
```

Códigos de saída: `0` tudo passou, `1` caso falhou ou deu erro, `2` política, arquivo de teste ou argumentos errados, ou o
diretório não tem arquivo de teste. No GitHub Actions:

```yaml
- uses: The-Hades-Organization/Strig/.github/actions/strig-test@v1.2.0
  with:
    path: policies
    junit: test-results/strig.xml
    version: 1.2.0   # fixe a versão do strig-cli
```

Em JavaScript, `strig.runTests(policy, tests)` roda o mesmo runner sobre um documento de política e arquivos de teste
(objetos ou texto JSON), no nativo e no wasm, e devolve `{ results }`; não há IO, então fixture dado como caminho faz seus
casos darem erro.

## Macros

O crate `strig-macros` confere a política durante a compilação do seu programa, então uma política que não valida
não compila.

```toml
[dependencies]
strig = { version = "1.2", features = ["dsl"] }
strig-macros = "1.2"
```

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

- `policy!` recebe um literal de texto. Prefira uma string crua para várias linhas; o erro aponta para o literal, com
  `policy:linha:coluna` contado dentro do texto.
- `include_policy!` recebe um caminho relativo ao `CARGO_MANIFEST_DIR` de quem chama e acompanha o arquivo, então
  editá-lo recompila o crate. O arquivo precisa estar dentro do crate, fora de `target/` e de componentes de caminho
  ocultos, ser UTF-8 válido e ter no máximo 4 MiB.
- A expansão embute o JSON canônico da política validada. O texto nunca é lido em tempo de execução, mas o JSON é lido
  de volta a cada vez que a expansão roda, então guarde a política muito usada num `static` com `LazyLock`.

Não existe a feature `macros` no `strig`. As macros rodam o parser durante a compilação, então o
`strig-macros` depende do `strig`; reexportá-las atrás de uma feature criaria um ciclo de pacotes, que o Cargo
recusa. Dependa do `strig-macros` diretamente, como acima. Os dois crates têm a mesma versão fixada.

## Analisando uma política

`strig::dsl::analysis` responde duas perguntas sobre a política sem rodar requisição: o que muda entre duas versões e o
que nunca age. É puro (sem IO); `strig diff` e `strig lint` só leem arquivos e imprimem.

### Diff

`diff(before, after, &fixture, &options)` faz as mesmas perguntas às duas versões e devolve as que mudaram de resposta,
ordenadas por sujeito, permissão e recurso. Cada mudança diz `widened` (deny virou allow) ou `narrowed`, e o que decidiu
em cada lado: `effect`, `reason`, o `grant` ou `override` e onde o grant está escrito (`at`).

As perguntas vêm de uma fixture, um objeto JSON como o de um arquivo de teste com mais duas listas: `resources`
(`global`, `kind:id` ou o caminho completo) e `permissions`. Lista omitida é derivada: sujeitos dos sujeitos, papéis e
grants das duas versões, recursos dos escopos e dos tipos-alvo do catálogo, permissões dos dois catálogos. O universo é
limitado por `QueryLimits` (`maxSubjects`, `maxDecisions` no binding); quando um limite corta, o diff é `partial` e não
achar mudança não prova que não há. Um grant da fixture com id que uma versão já usa é erro.

```sh
strig diff before/ after/                        # relatório humano; exit 1 em qualquer mudança
strig diff before/ after/ --fixture who.json     # só as perguntas da fixture
strig diff before/ after/ --json --fail-on allow # exit 1 só quando o acesso ampliou
```

Códigos de saída: `0` nenhuma mudança casa com `--fail-on`, `1` alguma casa, `2` uso ou entrada que não carrega.

### Lint

| Código | Nome | Achado |
| --- | --- | --- |
| `L001` | `shadowed-grant` | grant que nunca decide porque outro sempre ganha antes |
| `L002` | `unreachable-deny` | `deny` que não tira nada que algum dia seja permitido |
| `L003` | `unheld-permission` | permissão do catálogo que nenhum `allow` dá a ninguém |
| `L004` | `unused-role` | papel que nenhum grant, sujeito ou herança usa |
| `L005` | `redundant-implied-by` | entrada de `implied_by` já implicada, repetida ou a própria permissão |
| `L006` | `condition-always-false` | condição falsa seja qual for o sujeito, o recurso e o ambiente |
| `L007` | `condition-always-true` | condição verdadeira seja qual for o sujeito, o recurso e o ambiente |
| `L008` | `field-never-granted` | campo que nenhum grant `allow` alcança |
| `L009` | `separation-violated` | um sujeito (ou quem um grant seleciona) já acumula dois membros de um conjunto `mutually_exclusive` no mesmo escopo |
| `L010` | `shadowed-deny` | com `strategy most_specific`, um `deny` num alvo mais amplo que um `allow` mais estreito sobrepõe |

Cada achado tem código, nome, severidade (`info`, `warning`, `error`), mensagem, dica, o elemento a que se refere e, na
CLI, `file:line:column`. Os códigos são estáveis: acrescenta-se um, nunca se muda. Condição só é julgada quando dá para
decidir estaticamente; a que depende de dado fica de fora.

```sh
strig lint policies/                         # exit 1 em warning ou pior
strig lint policies/ --ignore L004 --fail-on error
strig lint policies/ --json                  # os achados em JSON
```

`strig-lint.json` no diretório (ou `--config <arquivo>`) guarda `{"ignore": ["L004", "unused-role"]}`; `--ignore` soma a
ele. Nome ou código que não existe é erro de uso, nunca ignorado em silêncio.

Em JavaScript: `strig.diff(before, after, { fixture?, maxSubjects?, maxDecisions? })` e `strig.lint(policy, { ignore? })`,
nativo e wasm; um documento não carrega posições de fonte, então o achado nomeia o elemento pelo id. Na action
`strig-test`, `diff-base` (um ref git como `origin/main`, com `fetch-depth: 0`) e `diff-fail-on` rodam o diff contra a
base da PR.

## Erros

Todo erro traz `arquivo:linha:coluna`, uma mensagem e, quando há uma correção provável, uma dica:

```text
a.strig:6:26: unknown permission `doc.write`
  hint: declare it as a permission block
b.strig:3:1: unknown statement `frobnicate`
  hint: expected one of: kinds, broad, strategy, depth, permission, role, subject, tuple, relation, relations, override, always
e.strig:5:3: unknown field `target` in permission
  hint: did you mean `targets`?
```

O parser continua depois do primeiro erro e relata até 100, depois "and N more". Um erro que envolve dois lugares
nomeia o segundo com "also at". As mensagens e as dicas ficam em inglês.

## Limites contra entrada hostil

A leitura é limitada, então texto não confiável não esgota a memória nem a pilha:

| Limite | Valor |
| --- | --- |
| Tamanho de um texto | 4 MiB (`MAX_SOURCE_BYTES`) |
| Textos num projeto | 10000 (`MAX_SOURCES`) |
| Tamanho total de um projeto | 64 MiB (`MAX_PROJECT_BYTES`) |
| Arquivos de política num diretório | 1024 |
| Aninhamento de condições e grupos | 64 |
| Diagnósticos relatados | 100 |

Um texto acima do limite de tamanho é recusado com a posição no início, antes de qualquer leitura.

## Referência da gramática

Comum aos três tipos:

- Comentários começam com `//` e vão até o fim da linha.
- Identificadores como permissões (`doc.read`), papéis e tipos são palavras soltas. Textos usam aspas duplas.
- Uma referência a recurso ou sujeito é `tipo:id`, por exemplo `project:apollo` ou `user:ana`.
- Onde um campo recebe um recurso (`resource` e `on` nos invariantes), pode ser um caminho de passos ligados por `>`,
  como `org:acme > doc`. Cada passo é `tipo` ou `tipo:id`, e os passos ficam na ordem escrita, que é a ordem de
  `Resource::path`: o primeiro é o passo mais específico.
- Datas são UTC: `2026-01-01` ou `2026-01-01T09:00:00Z`, com milissegundos opcionais.
- Matchers de sujeito: `anyone`, `role <nome>`, `user <id>`, `principal <id>`, `relation <nome>`.
- Condições usam `==`, `!=`, `<`, `<=`, `>`, `>=`, `in`, `and` (ou `&&`), `or` (ou `||`), `not` (ou `!`),
  `exists <atributo>`, `all(...)`, `any(...)` e `@funcao(argumentos)`. Atributos começam com `subject.`,
  `resource.` ou `env.`. Os operadores de texto, conjunto e rede `starts_with`, `ends_with`, `contains`, `any_in`,
  `all_in` e `ip_in` ficam entre dois operandos (`a starts_with "x"`), e as condições de tempo são
  `time_between "HH:MM" "HH:MM"` e `weekday_in ["mon", ...]`, com os dias como texto; veja
  [Condições de texto, conjunto, rede e tempo](#condições-de-texto-conjunto-rede-e-tempo).
- Reescritas de relação: `this`, união `a | b`, interseção `a & b`, diferença `a - b`, caminhada `parent->relation` e
  as formas de função `union(...)`, `intersection(...)` e `exclusion(a, b)`. Não misture `|`, `&` e `-` sem
  parênteses.

### Blocks

Um texto é uma lista de declarações. As configurações de topo são `target_kinds`, `broad_targets`, `strategy`
(`most_specific`, `deny_overrides`, `permit_overrides` ou `first_applicable`) e `max_depth`. Os campos são
`nome = valor`, e as listas são `[a, b]`.

| Declaração | Campos |
| --- | --- |
| `permission <id> { }` | `label`, `description`, `targets` (obrigatório), `implied_by`, `depends_on`, `fields`, `non_delegable`, `management_only`, `override_only`, `meta { k = "v" }` |
| `role <nome> { }` | `inherits` |
| `subject <tipo:id> { }` | `principals`, `attrs { }`, `assign <papel> { scope, valid_from, valid_until }` |
| `grant <id> { }` | `effect` (`allow` ou `deny`), `subject`, `permission`, `target`, `scope`, `when`, `fields`, `valid_from`, `valid_until` |
| `relation <tipo#nome> { }` | `rewrite` |
| `relations = []` | declara que a política não usa relações |
| `tuples { }` | um `objeto#relação@sujeito [with k = v, ...] [when <condição>] [until <data>]` por linha |
| `override resource_owner { }` | `attr`, `except` |
| `override permission_holder { }` | `permission`, `except` |
| `mutually_exclusive <nome> { }` | `of` (`roles` ou `permissions`, obrigatório), `members` (obrigatório), `anchor` |
| `conflicting_actions <nome> { }` | `first` (obrigatório), `then` (obrigatório), `history`, `distinct_roles` |
| `invariant <tipo> { }` | depende do tipo, abaixo |

Tipos de invariante: `catalog_conformance`, `no_self_management`, `prerequisites`, `require_permission` (`permission`,
`resource`), `no_lockout` (`permissions`, `members`, `resource`, `reserve_role`, `reserve_scope`, `reserve_subjects`,
`reserve_from`, `reserve_until`), `non_delegable` (`manager`), `management_only` (`roles`), `no_escalation` (`bypass`,
`on`), `forbid` (`subject`, `permissions`) e `separation_of_duties` (`subjects`, opcional). Esta última,
com `mutually_exclusive` e `conflicting_actions`, está explicada em [Separação de funções](#separação-de-funções).

### Rules

Uma instrução por linha. Uma linha recuada mais que a de cima a continua.

| Instrução | Forma |
| --- | --- |
| `kinds` | `kinds a, b, c` |
| `broad` | `broad org` |
| `strategy` | `strategy <nome>` |
| `depth` | `depth <n>` |
| `permission` | `permission <id> on <tipos> [implied by <ids>] [depends_on <ids>] [fields <nomes>] [label "..."] [about "..."] [non-delegable] [management-only] [override-only] [meta k = "v"]` |
| `role` | `role <nome> [inherits <nomes>]` |
| `subject` | `subject team:ops` declara um sujeito; `user:ana has role <nome> [in <escopo>] [from <data>] [until <data>]`, `user:ana has principal <id>` e `user:ana has attr <chave> = <valor>` o preenchem |
| `relations` | `relations none` declara que a política não usa relações |
| `relation` | `relation doc#viewer = this \| owner` |
| `tuple` | `tuple doc:d1#owner@user:bob` |
| concessão | `<id>: allow\|deny <matcher> to <permissão> on <alvo> [in <escopo>] [fields <nomes>] [when <condição>] [from <data>] [until <data>]` |
| `override` | `override resource-owner <attr> [except <ids>]`, `override permission-holder <id> [except <ids>]` |
| `mutually-exclusive` | `mutually-exclusive <nome> of roles\|permissions members [a, b] [anchor <tipo>]` |
| `conflicting-actions` | `conflicting-actions <nome> first [a, b] then [c] [history <nome>] [distinct_roles true]` |
| `always` | `always <invariante> [campos]` |

As palavras de invariante são os nomes dos blocos com hífen: `catalog-conformance`, `no-self-management`,
`prerequisites`, `require-permission`, `no-lockout`, `non-delegable`, `management-only`, `no-escalation`,
`forbid` e `separation-of-duties`. Os campos vêm depois da palavra como pares `nome valor`, com listas entre colchetes.

### Actors

Os títulos começam na primeira coluna e as linhas abaixo são recuadas.

| Título | Linhas abaixo |
| --- | --- |
| `role <nome> [inherits <nomes>]` | `in <escopo>` e, sob ele ou direto, `allow\|deny <permissão> on <alvo> [fields <nomes>] [when <condição>] [from <data>] [until <data>] as <id>` |
| `user <id>` ou `subject <tipo:id>` | `role <nome> [in <escopo>] [from <data>] [until <data>]`, `principal <id>`, `attr <chave> = <valor>` e as mesmas linhas `allow` e `deny` |
| `principal <id>`, `relation <nome>`, `anyone` | as linhas `allow` e `deny` |
| `catalog` | `kinds`, `broad`, depois cada permissão como em rules, sem a palavra `permission`, e as linhas `mutually-exclusive` e `conflicting-actions` |
| `relations` | `doc#viewer = this \| owner`, uma por linha |
| `tuples` | `doc:d1#owner@user:bob [with k = v] [when <condição>] [until <data>]`, uma por linha |
| `engine` | `strategy`, `depth` e `override ...` |
| `governance` | as palavras de invariante, como em rules sem `always` |

Quando uma forma aqui não ficar clara, o corpus em `crates/strig/tests/dsl/corpus` tem um arquivo funcionando para
cada assunto nos três tipos: roles, governance, validity, conditions, relations, members, overrides. Use-o como
referência de sintaxe, não como modelo de política: em alguns arquivos, o `implied_by` deixa quem lê um documento
editá-lo.

## Governança do catálogo na linguagem

As marcas de governança e as invariantes fazem parte da linguagem, então um catálogo pode declarar as próprias regras.
Este texto usa `non_delegable`, `management_only`, `override_only`, os dois overrides e cinco dos tipos de invariante:

```strig
language blocks

target_kinds = [org, doc]

// Whoever may edit a document may read it.
permission doc.read {
  targets = [doc]
  implied_by = [doc.edit]
}

permission doc.edit {
  targets = [doc]
  non_delegable = true
}

permission org.settings {
  targets = [org]
  management_only = true
}

permission doc.purge {
  label = "Purge for good"
  targets = [doc]
  override_only = true
  meta {
    risk = "high"
  }
}

role viewer {
}

subject user:bob {
  assign viewer {
  }
}

// The owner of a document may do anything to it.
override resource_owner {
  attr = "owner"
  except = [doc.purge]
}

// Whoever manages the settings of an org may do anything in it.
override permission_holder {
  permission = org.settings
}

invariant no_self_management {
}

invariant catalog_conformance {
}

invariant require_permission {
  permission = doc.read
  resource = org:acme > doc
}

invariant no_lockout {
  permissions = [doc.read]
  members = [user:bob]
  resource = doc:d1
  reserve_role = viewer
  reserve_subjects = [user:bob]
}

invariant forbid {
  subject = anyone
  permissions = [doc.edit]
}
```

## Separação de funções

Duas declarações do catálogo e um invariante, nas três sintaxes.

```
# Blocks
mutually_exclusive payment_duties {
  of = roles                    # roles ou permissions
  members = [maker, checker]
  anchor = org                  # opcional: conflita só dentro da mesma org; ausente é global
}

conflicting_actions four_eyes {
  first = [payment.create]
  then = [payment.approve]
  history = trail               # opcional, padrão history
  distinct_roles = true         # opcional
}

invariant separation_of_duties {
  subjects = [user:ana]         # opcional: também julgados quando um grant é adicionado
}
```

```
# Rules e Actors (Actors escreve as duas primeiras em `catalog` e a terceira em `governance`)
mutually-exclusive payment_duties of roles members [maker, checker] anchor org
conflicting-actions four_eyes first [payment.create] then [payment.approve] history trail distinct_roles true
always separation-of-duties subjects [user:ana]
```

O nome é único entre conjuntos e regras, inclusive num projeto. O validador nomeia o conjunto quando um membro não é
permissão do catálogo (`of = permissions`), o conjunto tem menos de dois membros, o `anchor` não é um tipo de alvo ou uma
permissão de `then` é desconhecida, com posição e dica. Um papel que herda dois membros de um conjunto de papéis é
recusado no próprio papel. A semântica (o que conta como possuído, o histórico da regra dinâmica) está no
[guia de governança](guide/governance.pt-BR.md#separação-de-funções). Uma política que usa essas declarações exporta `"schema": 5`.

## Campos

`fields` limita uma permissão ou um grant a campos do recurso. Em uma `permission`, declara os campos a que um grant
dessa permissão pode ser restrito; em um `grant`, nomeia os campos que o grant cobre. Um grant sem `fields` cobre o
recurso inteiro.

```strig
language blocks

target_kinds = [document]

permission document.edit {
  targets = [document]
  fields = [title, body, status]
}

role editor {
}

grant g-edit {
  effect = allow
  subject = role editor
  permission = document.edit
  target = document
  fields = [title, body]
}
```

Rules e Actors escrevem `fields title, body`, depois do alvo:

```strig
g-edit: allow role editor to document.edit on document fields title, body
```

```strig
role editor
  allow document.edit on document fields title, body as g-edit
```

Um campo é uma palavra de letras, dígitos e `_`, com pontos para aninhar (`address.street`); não pode se repetir. Quando
a permissão declara seus campos, um grant que nomeia outro é erro naquele campo, com os declarados na dica. Como os
campos se combinam com as estratégias, `implied_by` e `depends_on` está no
[guia](guide/overview.pt-BR.md#permissão-por-campo).

`DSL_SCHEMA` sobe de 3 para 4 por causa de `fields`. O JSON canônico da política que nomeia campos em um grant ou em uma
permissão começa com `"schema": 4`, então um leitor do schema 3 a recusa (senão leria um grant restrito a campos como um
do recurso inteiro); a política sem campos mantém o `schema` que tinha. Este leitor aceita todo
`schema` até o seu próprio `DSL_SCHEMA`, que é 5, e recusa um acima dele.

## Janelas de validade

`valid_from` e `valid_until` limitam uma atribuição ou uma concessão a uma janela, em UTC:

```strig
language blocks

target_kinds = [project]

permission project.view {
  targets = [project]
}

role auditor {
}

// A temporary assignment.
subject user:carla {
  assign auditor {
    scope = project:apollo
    valid_from = 2026-01-01
    valid_until = 2026-12-31T23:59:59Z
  }
}

grant g-window {
  effect = allow
  subject = role auditor
  permission = project.view
  target = project
  valid_from = 2026-03-01T08:30:00Z
  valid_until = 2026-06-30
}

grant g-open {
  effect = allow
  subject = user carla
  permission = project.view
  target = project:apollo
  valid_until = 2027-01-01  // renewed yearly
}
```

## Condições e relações

As condições leem atributos do sujeito e do recurso:

```strig
language blocks

target_kinds = [project, document]
strategy = deny_overrides

permission document.view {
  targets = [project, document]
  implied_by = [document.edit]
}

permission document.edit {
  targets = [project, document]
}

role editor {
}

subject user:ana {
  attrs {
    dept = "legal"
    level = 3
    active = true
  }
  principals = [ana]
  assign editor {
  }
}

// Legal may edit what is theirs.
grant g-dept {
  effect = allow
  subject = role editor
  permission = document.edit
  target = document
  when = subject.dept == "legal" and subject.level >= 2
}

grant g-freeze {
  effect = deny
  subject = anyone
  permission = document.edit
  target = project:apollo
  when = subject.active == false
}

grant g-user {
  effect = allow
  subject = user ana
  permission = document.view
  target = document:spec  // one document
}

grant g-principal {
  effect = allow
  subject = principal ana
  permission = document.view
  target = project
}
```

### Condições de texto, conjunto, rede e tempo

Além das comparações, uma condição pode testar texto, listas, endereços de rede e o instante da decisão. As três
sintaxes escrevem do mesmo jeito, e o `op` do JSON é o nome do operador.

| Condição | Vale quando |
| --- | --- |
| `a starts_with b`, `a ends_with b` | o texto `a` começa ou termina com o texto `b` |
| `a contains b` | o texto `a` tem `b` como trecho, ou a lista `a` tem `b` como elemento |
| `a any_in b` | a lista `a` tem ao menos um elemento que está na lista `b` |
| `a all_in b` | todo elemento da lista `a` está na lista `b` (um `a` vazio vale) |
| `a ip_in b` | o endereço IPv4 ou IPv6 `a` está dentro do CIDR `b`, ou de um CIDR da lista `b` |
| `time_between "09:00" "17:30"` | a hora do dia em UTC está em `[from, until)`; uma janela com `from` depois de `until` cruza a meia-noite, e limites iguais dão janela vazia |
| `weekday_in ["mon", "tue"]` | o dia da semana em UTC é um dos dias (`mon`, `tue`, `wed`, `thu`, `fri`, `sat`, `sun`) |

```strig
when = resource.name ends_with ".md" and subject.tags any_in ["docs", "ops"]
when = env.ip ip_in ["10.0.0.0/8", "2001:db8::/32"]
when = time_between "22:00" "06:00" and weekday_in ["mon", "tue", "wed", "thu", "fri"]
```

- Um endereço sem tamanho de prefixo vale como um único host, e um IPv4 escrito como IPv6 mapeado (`::ffff:10.1.2.3`)
  é comparado com os CIDRs IPv4.
- Não há condição com expressão regular.
- O validador recusa CIDR, hora do dia ou dia da semana ilegível, com posição e dica. As mesmas checagens valem para o
  JSON.
- Tipo errado ou operando ilegível é erro, como nas comparações: um `allow` com ele não vale e um `deny` com ele vale.
- As condições de tempo leem o instante da decisão, `Context::at` (`setNow` no binding Node), em UTC, ou no relógio do fuso
  IANA dado como `tz "America/Sao_Paulo"` depois dos argumentos. Sem
  instante não resolvem, então um grant que as usa nunca permite.
- Uma condição que lê atributo `resource.` não vira SQL: a listagem a mantém como resíduo, conferido linha a linha, e o
  `strig-postgres` nunca a transforma em allow.
- `DSL_SCHEMA` sobe de 1 para 2. Um leitor do schema 1 recusa a política que usa uma dessas condições, e a política sem
  elas lê como antes.
- `DSL_SCHEMA` sobe de 2 para 3 por causa do `tz`. O JSON canônico da política que nomeia um fuso em alguma condição
  começa com `"schema": 3`, então um leitor do schema 2 a recusa (campo desconhecido) em vez de ler a janela em UTC; a
  política sem `tz` não leva `schema` e continua legível pelo schema 2. Este leitor aceita todo `schema`
  até o seu próprio `DSL_SCHEMA`, que é 5, e recusa um acima dele.

### Relações

As relações reescrevem uma relação em termos de outras, e as tuplas dão os fatos:

```strig
language blocks

target_kinds = [org, doc]
max_depth = 4

permission doc.read {
  targets = [doc]
}

role viewer {
}

// Owners and viewers of a document.
relation doc#owner {
  rewrite = this
}

relation doc#viewer {
  rewrite = this | owner
}

relation org#member {
  rewrite = this
}

tuples {
  doc:d1#owner@user:bob
  doc:d1#viewer@org:acme#member  // the whole organization
  org:acme#member@user:ana
}

grant g-read {
  effect = allow
  subject = relation viewer
  permission = doc.read
  target = doc
}
```

Uma tupla pode levar `with <nome> = <valor>, ...` (valores guardados na tupla), `when <condição>` e `until <data>`, em qualquer ordem e uma vez cada, depois do sujeito. A condição é a linguagem do `when` de um grant e lê os valores guardados como `tuple.<nome>`:

```strig
tuples {
  doc:d2#viewer@user:ana with min = 2 when subject.clearance >= tuple.min until 2026-12-31
  doc:d3#viewer@user:bob when env.region == "br"
}
```

Uma tupla cuja condição é falsa ou não pode ser avaliada, ou cuja data passou, não vale; um `deny` por relação continua valendo quando não dá para saber se a tupla vale. Uma tupla é o seu `objeto#relação@sujeito`: uma segunda linha para o mesmo trio é um erro.
