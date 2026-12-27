# Pacotes e conceitos

[English](overview.md) · **Português (Brasil)** · [README](../../README.pt-BR.md)

## Crates

Todos os crates, menos `strig-inspect`, `strig-node`, `strig-python`, `strig-wasi` e `strig-lsp`, estão no crates.io na mesma versão.

| Crate | Use para | Dependências principais |
|---|---|---|
| `strig` | Catálogo, motor de decisão, governança, auditoria, spec em JSON, linguagem de políticas | `serde`, `thiserror`; `sha2` com `audit` |
| `strig-sync` | Hub de mudanças, trait `Transport`, sessões SSE/WebSocket independentes de framework web, cache de capacidades | `tokio` |
| `strig-redis` | `Transport` sobre Redis pub/sub | `redis` |
| `strig-postgres` | `Transport` sobre Postgres `LISTEN/NOTIFY`, enviado dentro da sua transação; grants, tuplas, papéis e pedidos pendentes guardados no Postgres | `tokio-postgres` |
| `strig-axum` | Rotas SSE e WebSocket do axum sobre as sessões do `strig-sync` | `axum` |
| `strig-server` | Servidor HTTP de decisão, e um cliente Rust que nega quando não recebe resposta | `axum`, `hyper-util` (cliente) |
| `strig-macros` | `policy!` e `include_policy!`: a política é validada em tempo de compilação | `strig` |
| `strig-node` | O pacote npm: módulo nativo (N-API) para Node e Bun, WebAssembly para navegador | `napi` ou `wasm-bindgen` |
| `strig-python` | O pacote PyPI `strig-auth` (`import strig`): extensão nativa (PyO3, abi3) sobre o mesmo núcleo do `strig-node` | `pyo3` |
| `strig-wasi` | O módulo WebAssembly com ABI C que os bindings de Go e da JVM executam: JSON na entrada, JSON na saída, sem `wasm-bindgen` | `strig-node` |
| `strig-cli` | O comando `strig`: `strig test` roda os testes de uma política, para pessoas e para o CI (JUnit) | `strig` |
| `strig-lsp` | Language server para arquivos `.strig` por stdio: diagnósticos, formatação, completar, hover, ir para definição, converter (compilado do fonte; a extensão do VS Code está em `editors/vscode`) | `strig`, `lsp-server` |
| `strig-inspect` | Visualizador: rastro das decisões, simulação de grants, matriz de acesso, trilha de auditoria. Janela desktop e comandos de terminal | `gpui-pre`, `gpui-component` |

```toml
[dependencies]
strig = "1.1"
strig-sync = "1.1"
```

## Conceitos

| Conceito | Tipo | O que guarda |
|---|---|---|
| Catálogo | `Catalog`, `PermissionDef` | Chaves de permissão pontilhadas (`document.invoice.export`), os alvos que cada uma aceita, `implied_by`, metadados livres (`meta`). Exporta e importa JSON. |
| Recurso | `Resource`, `Anchor` | Caminho de degraus (âncoras) do mais específico ao mais amplo (`document:7 → doc_type:invoice → project:42 → org:9`), com um `global` implícito no fim, mais atributos. |
| Sujeito | `Subject` | Id, papéis (com escopo opcional), principais (`authenticated`, `anonymous` ou próprios), atributos. |
| Grant | `Grant` | Quem (`User`, `Role`, `Principal`, `Relation`, `Any`), qual permissão, em qual alvo (um tipo ou um degrau exato), permite ou nega, com escopo (uma âncora por onde o caminho do recurso tem de passar) e condição opcionais. |
| Motor | `Engine` | Decide. Devolve uma `Decision` com o efeito, o motivo, os grants casados e os avisos. |
| Governança | `Governance`, `Invariant` | Aplica uma mudança de grant só se todos os invariantes passarem, e audita o resultado. |

O catálogo é validado na construção. Ele recusa chave mal formada, duplicata, alvo não registrado, pai inexistente, ciclo e o que a sua `CatalogRule` rejeitar.

## Como a decisão é tomada

1. **Permissão desconhecida.** Nega com `Reason::UnknownPermission`.
2. **Overrides.** Rodam em ordem, e o primeiro que responde decide. `override_except` tira permissões, e as que elas implicam, do alcance de um override.
3. **Coleta.** Um grant é candidato quando tudo isto vale:
   - a permissão dele é a pedida, ou uma que a implica;
   - o escopo dele está no caminho do recurso;
   - o alvo dele casa com um degrau do caminho;
   - o sujeito dele casa;
   - a condição dele é verdadeira.
4. **Estratégia.** A estratégia escolhe o grant que decide. Sem candidato, nega.

Uma condição ou relação que não pode ser avaliada (atributo ausente, motor sem `TupleStore`) nunca abre acesso: o `allow` é descartado, o `deny` continua valendo, e o motivo vai para `Decision::warnings`.

| Estratégia | Regra |
|---|---|
| `DenyOverrides` (padrão) | Qualquer `deny` aplicável vence, em qualquer degrau. Um `deny` na organização não é reaberto por um `allow` no projeto. |
| `MostSpecific` | Decide o degrau mais específico que tem algum grant; nesse degrau, `deny` vence. Um `allow` mais estreito vence um `deny` mais amplo. Ative com `EngineBuilder::strategy(MostSpecific)`, `strategy most_specific` na DSL ou `"strategy": "most_specific"` no JSON spec. O `strig lint` avisa quando um `deny` é sobreposto assim (`L010`). |
| `PermitOverrides` | Qualquer `allow` vence. |
| `FirstApplicable` | Decide o primeiro grant na ordem da fonte. |

## Os três modelos

### RBAC

`RoleGraph::builder().inherit("maintainer", "member")` dá a `maintainer` os grants de `member`. `Subject::with_role_in(role, anchor)` limita um papel aos recursos abaixo daquele degrau.

### ABAC

`Grant::when(condition)` anexa uma `Condition` serializável. Os operandos leem `subject.*`, `resource.*` e `env.*`.

| Operadores | Sobre |
|---|---|
| `eq`, `ne`, `lt`, `le`, `gt`, `ge`, `is_in`, `exists` | Qualquer valor |
| `starts_with`, `ends_with`, `contains` | Texto (`contains` também testa se um item está numa lista) |
| `any_in`, `all_in` | Listas |
| `ip_in` | Um endereço num CIDR ou numa lista de CIDRs |
| `time_between`, `weekday_in` | O instante da decisão, em UTC ou no fuso IANA `tz` |
| `all`, `any`, `not` | Outras condições |
| `call` | Uma função sua, registrada com `ConditionRegistry::register` |

As condições de tempo leem o instante dado por `Context::at`; sem ele não dá para resolvê-las, então o `allow` não vale. Não existe condição de expressão regular. `Engine::validate_grant` confere se cada `call` aponta para uma função registrada.

#### Fusos horários

Horário comercial é local, então `time_between` e `weekday_in` aceitam um fuso IANA opcional: `Condition::time_between("09:00", "18:00").in_tz("America/Sao_Paulo")` em Rust, `{"op": "time_between", "from": "09:00", "until": "18:00", "tz": "America/Sao_Paulo"}` em JSON ou JavaScript, e `time_between "09:00" "18:00" tz "America/Sao_Paulo"` ou `weekday_in ["mon", "tue"] tz "Europe/Lisbon"` na linguagem de política. Sem `tz` o relógio é UTC, como antes.

- **Horário de verão.** O instante decide a hora local. Uma janela dentro da hora que o avanço do relógio pula nunca vale naquele dia; a hora que a volta repete vale nas duas passagens. A janela que cruza a meia-noite (`"22:00"` a `"06:00"`) e o dia da semana seguem a data local.
- **Nomes desconhecidos.** O validador recusa um fuso que não conhece quando a política é carregada, com posição e dica. Uma condição montada sem validação falha na avaliação, e um `allow` com erro nunca se aplica.
- **Rastro.** O `explain` mostra a hora local usada, por exemplo `12:30 America/Sao_Paulo (UTC-03:00)`.
- **Custo.** O banco de fusos é a feature `tz`, ligada por padrão, do crate `strig` (`chrono-tz`) e soma cerca de 0,9 MB (0,13 MB com gzip) ao `.wasm`. Sem a feature, um `tz` é recusado na carga.

### ReBAC

Guarde tuplas `object#relation@subject` num `TupleStore` e descreva cada tipo num `RelationSchema` com `This`, `Computed`, `TupleToUserset`, `Union`, `Intersection` e `Exclusion`. `user:*` vale para todo usuário.

Um grant com `SubjectMatcher::relation("editor")` vale para quem tem `editor` no degrau em que o alvo dele corresponde. A busca para em `max_relation_depth` (32 por padrão) e corta ciclos. Cada `(objeto, relação)` é avaliado uma vez por checagem, e uma checagem que precise de mais de `max_relation_nodes` nós (10000 por padrão, `EngineBuilder::max_relation_nodes`) não é decidida: o grant não vale, como quando a profundidade estoura.

**Condições e expiração em tuplas.** Uma tupla pode levar uma condição e uma expiração, como um caveat do SpiceDB ou uma condition do OpenFGA: `Tuple::new(...).when(condition).with_param("min", 2).expires_at(ms)`. A condição é a mesma linguagem da de um grant e lê os valores guardados na tupla como `tuple.<nome>`, ao lado de `subject.`, `resource.` e `env.` do pedido. Uma tupla cuja condição é falsa, cuja condição não pode ser avaliada (atributo ausente, sem `env`) ou cuja expiração passou (`expires_at` é exclusivo, em milissegundos; sem instante de decisão não vale "nunca expira") não está em vigor: não abre nada. Sob uma `Exclusion`, uma tupla cuja condição é falsa ou cuja expiração passou não subtrai nada, então um banimento vencido deixa de banir; uma que não pode ser avaliada (atributo ausente, ou expiração sem instante de decisão) deixa a pergunta sem decisão, então o acesso é negado. Uma tupla é o seu `(objeto, relação, sujeito)`: gravá-la de novo troca a condição e a expiração. Uma tupla sem nenhuma das duas se comporta como antes, e nada no JSON de uma tupla existente muda (`condition`, `params` e `expiresAt` são campos opcionais, omitidos quando vazios). O `explain` lista a tupla que não estava em vigor e por quê nos avisos da decisão. A linguagem de política lê `doc:d2#viewer@user:ana with min = 2 when subject.clearance >= tuple.min until 2026-12-31`, e o Postgres guarda tudo nas colunas `caveat` e `expires_at` da tabela de tuplas (migração 6).

**Tuplas contextuais.** Tuplas que valem para um único pedido, como as [contextual tuples](https://openfga.dev/docs/interacting/contextual-tuples) do OpenFGA: um fato que quem chama conhece agora (o documento está na pasta que o usuário está vendo, o usuário está num time por causa da sessão) e que não vale gravar no store. `Context::with_contextual_tuples(&tuples)` faz `decide`, `check_for`, `explain` e `why_not` enxergá-las, e `QueryContext::with_contextual_tuples(&tuples)` faz o mesmo em `list`, `who_can`, `who_can_on` e `access_of`. Elas nunca são gravadas num `TupleStore`, nunca são auditadas como dado guardado e nunca aparecem em outra chamada: o valor vive no contexto que você monta para o pedido. Uma tupla contextual com a identidade de uma guardada (`(objeto, relação, sujeito)`) substitui a guardada, condição e expiração inclusas; entre contextuais com a mesma identidade, a última vence. As condições e a expiração são avaliadas como as de qualquer tupla. Como a contextual substitui a gravada, inclusive um ban, as tuplas contextuais têm de vir do código da aplicação e nunca de entrada do usuário final.

Nas outras linguagens o pedido as carrega: um array `contextualTuples` em `check`, `decide`, `explain`, `whyNot`, `checkMany` e nas demais chamadas com pedido, e uma chave `contextualTuples` nas `options` de `list`. `whoCan`, `whoCanOn`, `accessOf` e `checkFor` recebem um último argumento opcional `options`, `{ contextualTuples?: Tuple[] }`. O Go tem `WithContextualTuples`.

```js
engine.check(ctx, {
  subject: ana,
  permission: 'project.view',
  resource: scopeFromString('project:p1'),
  contextualTuples: [{ object: { kind: 'project', id: 'p1' }, relation: 'viewer', subject: { object: { kind: 'user', id: 'ana' } } }],
}); // true aqui, e false na próxima chamada que omitir o campo
engine.whoCan(ctx, 'project.view', undefined, { contextualTuples });
```

## Janelas de validade

`Grant::valid_between(from, until)` limita um grant no tempo; `valid_from` e `valid_until` definem uma ponta só.

- Os tempos são milissegundos desde a época Unix. A janela inclui `from` e exclui `until`.
- Quem chama fornece o instante: `Context::at(now)` nas decisões, `Governance::at(now)` nas mudanças.
- Sem instante, um grant com janela não vale, então relógio ausente nega.

```rust
let grant = Grant::allow("w", SubjectMatcher::user("ana"), "project.view", TargetSelector::kind("project"))
    .valid_between(1_000, 2_000);
let grants = vec![grant];
let ana = Subject::user("ana");
let project = Resource::new("project", "p1");
let request = Request::new(&ana, "project.view", &project);

assert!(engine.check(&Context::new(&grants).at(1_500), &request));
assert!(!engine.check(&Context::new(&grants).at(2_000), &request));
assert!(!engine.check(&Context::new(&grants), &request));
```

`CapabilityCache` expira as entradas no próximo limite de janela. Tirar do armazenamento os grants vencidos fica a cargo de um job seu.

## Permissão por campo

Um grant pode nomear os campos do recurso que cobre, como o CASL faz: "`document.edit` só em `title` e `body`". Um grant sem campos cobre o recurso inteiro, exatamente como antes.

```rust
let catalog = Catalog::builder()
    .target_kinds(["document"])
    .permission(PermissionDef::new("document.edit").targets(["document"]).fields(["title", "body", "status"]))
    .build()?;
let engine = Engine::builder(catalog).build()?;

let grants = vec![
    Grant::allow("edit", SubjectMatcher::role("editor"), "document.edit", TargetSelector::kind("document")),
    Grant::deny("freeze", SubjectMatcher::role("editor"), "document.edit", TargetSelector::kind("document"))
        .fields(["status"]),
];
let ana = Subject::user("ana").with_role("editor");
let doc = Resource::new("document", "d1");
let ctx = Context::new(&grants);

engine.allowed_fields(&ctx, &ana, "document.edit", &doc); // FieldSet::Only { title, body }
engine.check(&ctx, &Request::new(&ana, "document.edit", &doc).field("title")); // true
engine.check(&ctx, &Request::new(&ana, "document.edit", &doc).field("status")); // false
```

Como as peças se combinam:

- **Um campo é uma decisão.** A pergunta sobre um campo (`Request::field`) é decidida pela mesma estratégia (`MostSpecific`, `DenyOverrides`, `PermitOverrides`, `FirstApplicable`) sobre os grants que cobrem aquele campo. Um `deny` com campos tira só esses campos; um `allow` com campos dá só esses. Não há regra nova para aprender: cada campo é julgado como se os grants que não o nomeiam não existissem.
- **O recurso inteiro exige todos os campos.** A pergunta sem campo só é permitida por um grant sem campos, e um `deny` com campos a bloqueia assim que a estratégia negaria algum dos seus campos. Assim `check` continua seguro como portão: um `allow` restrito a campos nunca abre o recurso, e quem responde "quais campos" é o `allowed_fields`.
- **`implied_by` leva os campos.** Um grant de `document.manage` restrito a `title` dá `document.edit` só em `title`.
- **`depends_on` é julgado no mesmo campo.** `document.edit` em `body` exige `document.view` em `body` (ou no recurso inteiro).
- **O catálogo pode declarar os campos** de uma permissão. Aí um grant que nomeia outro campo é recusado por `validate_grant` (e pelo validador de política, com a linha e uma dica), e o pedido de um campo não declarado é negado. Sem declaração, o motor confia nos nomes que os grants usam, e `allowed_fields` pode responder `AllExcept` ("tudo menos `status`"), já que não consegue listar o resto.
- **Falha fechada.** Condição que não pode ser avaliada derruba um `allow` e mantém um `deny`, campo a campo. Um override que permite dá todos os campos.
- **Política sem campos decide como sempre decidiu.** Os testes fixam isso.

`Engine::explain_fields` devolve, por campo, os grants que o deram e os que o tiraram; `Engine::explain` de um pedido com campo marca os grants que não o cobrem (`FieldNotCovered`). As listagens (`list`) e o `who_can` respondem pelo recurso inteiro: um `allow` restrito a campos fica de fora e um `deny` restrito a campos conta como um comum.

A governança acompanha: `NoEscalation` recusa dar um campo que o ator não tem (e um grant do recurso inteiro a quem só tem alguns campos), e `CatalogConformance` valida os campos contra o catálogo.

Na linguagem de políticas, `fields` é um campo de `permission` e de `grant` nas três sintaxes (`fields = [title, body]` em Blocks, `fields title, body` em Rules e Actors). A política que usa campos exporta `"schema": 4`, então um leitor de schema mais antigo a recusa em vez de ler um grant restrito a campos como um do recurso inteiro. Veja [docs/dsl.pt-BR.md](../dsl.pt-BR.md).

Em JavaScript, `engine.allowedFields(ctx, request)` devolve `{ kind: 'all' | 'all_except' | 'only' | 'none', fields? }`, `request.field` pergunta por um campo e `pickAllowed(objeto, fields)` mascara uma resposta:

```ts
const fields = engine.allowedFields(ctx, { subject, permission: 'document.edit', resource });
res.json(pickAllowed(document, fields)); // só title e body saem
```

`PermissionClient.allowedFields(permission, resource)` e `can(permission, resource, field)` decidem localmente. As capacidades que carregam grants restritos a campos vão em duas formas (`grants` para leitores antigos, que nunca veem um `allow` restrito e leem um `deny` restrito como inteiro, e `withFields` com os reais), então um cliente antigo falha fechado.

## Por que não? O que permitiria

`Engine::explain` diz por que uma decisão saiu como saiu. Quando é uma negação, `Engine::why_not(ctx, request, options)` acrescenta o que a transformaria em `allow`: as menores mudanças, a menor e mais específica primeiro. Devolve `None` quando o pedido já é permitido.

```rust
let resposta = engine.why_not(&ctx, &request, &WhyNotOptions::default()).expect("negado");
println!("{:?}", resposta.cause); // o que negou: Cause::NoApplicableGrant, Cause::Deny { .. }, Cause::Override { .. }, ...
for remedio in &resposta.remedies {
    println!("{:?} {:?}", remedio.change, remedio.caveats);
}
```

| Mudança | Significado |
|---|---|
| `SatisfyCondition` | um `allow` que seria aplicável tem uma condição que falhou (`failed`, com os valores que o motor viu) ou que não pôde ser avaliada (`unresolved`, um atributo ausente, por exemplo). Nenhum valor é inventado: ela nomeia o que precisa valer. |
| `AddGrant` | um `allow` para o sujeito no passo mais específico do caminho (o alvo exato e depois o tipo), conferido com `validate_grant`, então respeita os `targets` e `fields` do catálogo; uma pergunta por campo pede só aquele campo |
| `NarrowDeny` | tirar o campo perguntado dos `fields` do `deny` que decidiu |
| `AssignRole` | um papel que tem um `allow` aplicável, com escopo no passo mais estreito do caminho |
| `RemoveDeny` | remover o `deny` que decidiu |

Cada remédio é **verificado**: o motor o aplica sozinho sobre uma cópia do sujeito ou dos grants e decide o pedido de novo. Só volta a mudança que resulta em `allow`, então uma sugestão que não funcionaria (um papel barrado por um deny, um grant que a estratégia `DenyOverrides` ainda vence) não aparece. Nada é gravado.

- Uma negação por **override** (conta suspensa, por exemplo) volta como `Cause::Override { name }` sem remédio: nenhuma mudança de grants ou papéis a desfaz. O mesmo vale para `UnknownPermission` e para uma permissão `override_only` (`Cause::OverrideOnlyPermission`). Quando o que falta é um pré-requisito (`depends_on`), a causa diz qual, com a causa do pré-requisito, e os remédios são para o pré-requisito.
- Cada remédio leva `caveats` para a governança que o catálogo conhece (`ManagementOnly`, `NonDelegable`, `OverrideOnly`) e `AffectsOthers` quando a mudança edita um grant que não é do próprio sujeito. As invariantes de uma `Governance` não são consultadas: a mudança ainda pode ser recusada ao ser aplicada.
- Grants de outros sujeitos nunca são listados: só o `deny` que decidiu é nomeado, e só o `allow` de um papel serve para sugerir esse papel.
- `WhyNotOptions` limita o trabalho: `limits.max_decisions` limita as verificações (o motor não tem relógio, então o limite é uma contagem, como nas consultas reversas) e `max_remedies` a lista (16 por padrão). Quando um deles corta a resposta, `partial` é verdadeiro.
- As mudanças são únicas: uma negação que exige duas mudanças ao mesmo tempo (um allow que também é vencido por um deny) mostra a remoção do deny só se ela bastar sozinha.

Em JavaScript e Python: `engine.whyNot(ctx, request, now?, options?)` e `engine.why_not(ctx, request, now=None, options=None)`, com `options = { maxDecisions, maxRemedies }` (os limites do `Context` valem por padrão); `null`/`None` quando permitido. Os valores são JSON com os mesmos nomes em camelCase; `Remedies`, `Remedy` e a causa têm tipos em `index.d.ts`. A ABI Wasm tem a operação `whyNot`. `strig-inspect explain` imprime os remédios depois de uma negação.

## Consultas reversas e listagem filtrada

Pergunte quem pode fazer algo, ou o que um sujeito alcança, em vez de checar uma requisição. `QueryContext` leva os grants (e `.at(now)`), `QueryLimits` limita o trabalho e `PgTables` transforma as respostas em SQL.

```rust
let qctx = QueryContext::new(&grants).at(1_500);
let filter = engine.list(&qctx, &ana, "project.view", "project");
let who = engine.who_can(&qctx, "project.view");
assert_eq!(who, vec![SubjectRef::User { id: "ana".into() }]);
```

| Chamada | Devolve |
|---|---|
| `engine.list(&qctx, &subject, permission, kind)` | Um `AccessFilter` sobre os recursos daquele tipo que o sujeito alcança, pronto para virar uma cláusula `WHERE`. |
| `engine.who_can(&qctx, permission)` | Todos os nomeados por um grant `allow` da permissão, em qualquer lugar. Denies, overrides e condições não são avaliados. |
| `engine.who_can_on(..)` | O mesmo num recurso, com denies, overrides e condições avaliados. |
| `engine.access_of(..)` | Todos com acesso a um recurso, e as permissões de cada um. |
| `engine.check_for(..)` | Uma checagem por referência de sujeito: um `SubjectResolver` carrega o sujeito, e a resposta diz o caminho que decidiu. |
