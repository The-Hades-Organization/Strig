# Recurso exclusivo, tempo real e Postgres

[English](storage-and-real-time.md) · **Português (Brasil)** · [README](../../README.pt-BR.md)

## Recurso exclusivo

Com a feature `exclusive`, um recurso pode ter um detentor por vez. `Terms::new(priority, ttl_ms)` define a força do pedido e quanto ele dura. Uma prioridade maior só toma o recurso quando quem pede também tem `exclusive.preempt`. Permissões e tempo são conferidos pelo mesmo motor de qualquer outra decisão.

```rust
let mut registry = ExclusiveRegistry::default();
let now = 0; // milissegundos desde a época Unix, passados por quem chama
let first = registry.acquire_checked(&engine, &ctx, &ana, &document, Terms::new(1, 60_000), now)?;
assert_eq!(first, Acquisition::Granted);

let second = registry.acquire_checked(&engine, &ctx, &bob, &document, Terms::new(9, 60_000), now + 10)?;
assert!(matches!(second, Acquisition::Preempted { .. }));
```

### Entre processos

`ExclusiveRegistry::default()` guarda as posses na memória, então o recurso é exclusivo dentro de um processo. Para dividi-lo entre instâncias, dê ao registro um store que decide de forma atômica no banco:

```rust
// Postgres: rode `migrate_with` antes (a versão 4 do esquema cria `<prefixo>_exclusive`).
let store = PgExclusiveStore::connect(&url, PgTables::default()).await?;
let mut registry = ExclusiveRegistry::new(store);

// Redis: toda instância que divide o recurso usa o mesmo prefixo.
let mut registry = ExclusiveRegistry::new(RedisExclusiveStore::new("redis://127.0.0.1/", "strig:exclusive")?);
```

Adquirir, renovar, liberar e a varredura (`expire`) são um passo atômico em cada store: trava de linha numa transação no Postgres, `WATCH`/`MULTI`/`EXEC` no Redis. Duas instâncias disputando o mesmo recurso têm exatamente um vencedor. Os dois dão as mesmas respostas do store em memória (`strig::exclusive_conformance::run` (feature `conformance`) é a bateria que todo store passa), e a posse estar ativa é sempre decidido com o `now` que você passa, nunca com o relógio do banco. No Redis a expiração nativa só devolve memória, depois da vida da posse mais uma retenção (uma hora por padrão). O trait é síncrono: os dois stores bloqueiam quem chama pelo tempo da ida e volta (use `spawn_blocking` dentro de uma task async) e falham fechado com `StoreError` em timeout ou conexão perdida. O Postgres mantém a conexão numa thread própria, como o `PgPendingStore`; o Redis usa a conexão síncrona do crate `redis` com timeouts. Os dois crates têm a feature `exclusive`, ligada por padrão. O binding JavaScript ainda não os expõe.

## Tempo real

```text
mudança de grant ──► Hub::publish ──► sessões locais (SSE/WebSocket) e CapabilityCache
                          │
                          └─► Transport (Redis, Postgres, o seu) ──► Hub nas outras instâncias
```

```rust
let hub = Hub::builder()
    .transport(RedisTransport::new("redis://127.0.0.1/", "strig:changes")?)
    .build();
let _relay = hub.spawn_relay();

let cache = Arc::new(CapabilityCache::new(Duration::from_secs(30), 10_000));
hub.on_change(cache.clone());
let provider = EngineProvider::new(engine, my_grant_loader).with_cache(cache);
let realtime = strig_axum::Realtime::new(hub).with_provider(Arc::new(provider));
// nas rotas: realtime.sse(subject, scopes) ou realtime.websocket(upgrade, subject, scopes)
```

O aviso de mudança (`Change`) diz o tipo de mudança e em qual degrau, sem os grants. Quem recebe recarrega da própria fonte, então qualquer transporte serve.

Uma sessão observa escopos, isto é, âncoras como `org:acme`. Com um `CapabilityProvider`, ela envia ao cliente as capacidades (as permissões que o sujeito tem) de cada escopo afetado, e mudanças que chegam juntas são recalculadas uma vez só. Quando o transporte cai e volta, ou um cliente fica para trás, o hub emite `Resync` e tudo é recarregado.

| Transporte | Crate | Observações |
|---|---|---|
| Redis | `strig-redis` | Pub/sub; a publicação reconecta sozinha. |
| Postgres | `strig-postgres` | `LISTEN/NOTIFY`. Chame `strig_postgres::notify(&tx, channel, &change)` dentro da transação que grava o grant, e o aviso só sai no commit. TLS via `PgTransport::with_tls`. |
| O seu | | NATS, Kafka ou qualquer broker: implemente `Transport` (`publish` e `subscribe`). |

O protocolo do cliente é JSON e igual em SSE e WebSocket. O servidor envia `hello`, `capabilities`, `change`, `resync`, `error` e `ping`; o cliente envia `watch`, `unwatch` e `refresh` (só WebSocket). Para um framework web que não seja o axum, repasse o stream de `Session::open` e escreva cada mensagem com `ServerMessage::to_sse` ou `to_json`.

### Ler a própria escrita

Depois de uma mudança, nenhuma instância nem cliente deve decidir com estado mais velho que ela. Cada mudança aceita ganha uma **revisão**: um texto opaco e serializável `escopo@valor` que só cresce dentro de um escopo de dados (o escopo nomeia os dados que um contador ordena, por exemplo um tenant). Quem atribui é o store: `Governance::with_revisions(Arc<dyn RevisionSource>)` para os stores de memória e arquivo (`MemoryRevisions`), ou `strig_postgres::next_revision(&tx, "minha_sequence", "tenant")` dentro da transação que grava a mudança, de modo que a revisão confirma junto com ela. `apply_revised` e `apply_with_impact` a devolvem (`Revised`, `AppliedWithImpact::revision`), e `Change::with_revision` a leva no aviso.

```rust
let applied = governance.apply_revised(&engine, &actor, &grants, &mutation, None, &Attributes::new())?;
let revision = applied.revision.expect("há uma fonte configurada");   // "tenant@42"
// entregue a quem lê em seguida: um header, um cookie, a resposta da escrita

let provider = EngineProvider::new(engine, loader)
    .with_cache(cache)
    .with_consistency(ConsistencyOptions::default().timeout(Duration::from_secs(1)));
// provider.evaluate_revised(&subject, &scope, Some(&revision)) recarrega, ou espera o Change, até o timeout
```

Uma instância atrás recarrega (ou espera o `Change`) até o timeout e, sem chegar lá, **nega com motivo próprio**: `revision_not_reached`, `revision_scope_mismatch` (token de outro escopo), `revision_untracked` (a fonte não sabe dizer a própria revisão) ou `source_unavailable`. Nunca decide com estado mais velho. O `CapabilityCache` guarda a revisão de cada entrada (`get_at_least`, `insert_revised`).

- **Protocolo do cliente (versão 2, aditivo).** `hello` leva `version`, `capabilities` leva a `revision` dos dados de que o conjunto foi calculado, `change` leva a `revision` da escrita, e o cliente pode enviar `refresh_at_least` com uma revisão; o escopo que não alcança essa revisão recebe um `error` (`revision_not_reached`, ...), nunca um conjunto mais velho. No SSE, que não tem canal de volta, o cliente reconecta com `?min_revision=` e o endpoint repassa à sessão.
- **Servidor de decisão.** O `/v1` aceita o token no header `x-strig-min-revision` em toda rota, e no campo `min_revision` de `check` e `check/batch`. Uma fonte atrás dele responde `503` com `revision_not_reached` (ou `revision_mismatch`, para outro escopo); as respostas trazem a `revision` de que saíram. Essas recusas não contam contra o circuit breaker do cliente. Em Rust: `Client::check_at_least` e `check_batch_at_least`; `Snapshot::with_revision` na fonte.
- **JavaScript.** `new PermissionClient({ ..., minRevision: 'tenant@42' })` ou `client.requireRevision(rev)` depois de uma escrita: até as capabilities alcançarem, toda decisão nega (`client.behind()`, `client.revision(escopo)`). Os bindings de React e Angular expõem o estado: `useStrigStatus().behind` e `useRequireRevision()`, `StrigService.status().behind` e `requireRevision()`. O `RemoteClient` aceita `minRevision` nas opções, por `check` ou por `checkBatch(requests, { minRevision })`, envia o header e nega a resposta que não prova a revisão, então um servidor que ignora o pedido não faz o cliente passar. `openSession` aceita `revision` (o que esta instância carregou) e `minRevision`.

### Limites de uma sessão

Quem consegue abrir o endpoint de tempo real pode mandar `watch`. A sessão guarda no máximo `SessionOptions::with_max_scopes` escopos (padrão 256, contando os da abertura); um `watch` além disso recebe um `error` com `too_many_scopes` e o resto do lote é ignorado. `with_scope_filter(|subject, scope| ...)` é o gancho em que a aplicação autoriza os escopos que o cliente pede para vigiar (os recusados na abertura são descartados, um `watch` recusado recebe `scope_not_allowed`): sem ele todo escopo é aceito, então confira ali o inquilino do escopo. `with_min_revision` (e `Realtime::sse_at_least`) faz o endpoint SSE honrar `?min_revision=`. Um `error` nunca leva o texto do loader: é o código fixo `source_unavailable`, e o detalhe vai para o log. Reduza também `WebSocketUpgrade::max_message_size`, já que um `watch` é pequeno. O `CapabilityCache` conta as mudanças que vê, e o `EngineProvider` só grava um conjunto se nenhuma chegou enquanto ele carregava, então um grant revogado não volta por uma carga lenta.

Em JavaScript, `openSession` aceita `maxScopes` (padrão 256), `scopeFilter` e `onError`, responde mensagem de forma errada com `invalid_message` e trata uma mensagem por vez em cada sessão, então o dado mais novo é o último que o cliente recebe. O `PermissionClient` aceita `idleTimeoutMs` (padrão 60000, `0` desliga): a conexão calada por esse tempo é derrubada e reaberta, as capacidades que ela trazia são esquecidas e `can()` nega até a nova conexão mandar as novas. Ponha acima do heartbeat do seu servidor. Com `source_unavailable` ele também esquece as capacidades de todos os escopos, nega e pede de novo, com espera crescente, até a fonte responder. A sessão reenvia os conjuntos dos escopos que responderam na mesma passada, então um que falha sempre não nega os outros para sempre.

## Armazenamento em Postgres

O `strig-postgres` também guarda os dados no Postgres: grants, tuplas ReBAC, atribuições de papel e pedidos pendentes, atrás dos mesmos traits que o motor já lê (`GrantSource`, `GrantIndex`, `TupleStore`, `TupleIndex`, `PendingStore`).

```rust
use strig_postgres::{PgPendingStore, PgStore, PgTables, connect, migrate_with};

let tables = PgTables::default().in_schema("authz")?.with_prefix("strig")?; // schema e nomes são seus
let client = connect(&url).await?;
migrate_with(&client, &tables).await?; // idempotente, versionada, segura em todo boot

let store = PgStore::load(&client, tables.clone()).await?;
let grants = store.grants(); // GrantSource + GrantIndex, servido da memória
let tuples = store.tuples(); // TupleStore + TupleIndex
let _follower = store.follow(hub.subscribe(), move || connect(&url), Duration::from_secs(1));
```

- **Por que um snapshot.** O core não faz IO e o `GrantSource` é síncrono, então `PgStore::load` lê as tabelas e o motor é servido da memória. Um `Change` que diz o que mudou (um grant pelo `id`, como faz o `commit_mutation`, ou uma tupla com `Change::for_tuple`) atualiza o snapshot só com aquela linha, em bem menos de um milissegundo, seja qual for o tamanho da tabela; um `Resync`, um receptor atrasado e um aviso que não diz o que mudou recarregam por inteiro a parte que lhes cabe, como caminho de recuperação. O aviso não carrega dados: um que chega tarde ou repetido aplica o que a tabela guarda agora, e `PgStore::revision()` só avança; se a aplicação falha, o snapshot fica como estava. `PgStore::follow` faz isso por você. O store só existe carregado, então o motor nunca decide sobre um conjunto vazio que estaria sem um deny. Se uma recarga falha, o snapshot anterior fica e `is_stale()` vira verdadeiro: ligue-o à sonda de readiness. O snapshot guarda todos os grants e tuplas, então dimensione para isso; para conjuntos de tuplas muito grandes, continue respondendo o `TupleStore` com a sua própria consulta indexada.
- **Escrita.** `put_grant`, `delete_grant`, `put_tuple`, `delete_tuple`, `assign_role` e `revoke_role` recebem um cliente ou uma transação. `commit_mutation(&tx, channel, &mutation)` grava o que uma `Mutation` muda e envia o `NOTIFY` na mesma transação, então o aviso sai se, e só se, a mudança der commit. Chame `lock_governance(&tx)` primeiro e leia `all_grants(&tx)` dentro da transação, para que duas instâncias não julguem uma mudança sobre o mesmo conjunto desatualizado.
- **Governança ponta a ponta.** Leia os grants e o ator (`tables.subject(&tx, "user", id)` monta o `Subject` com os papéis gravados), rode `Governance::apply`, depois `commit_mutation` e o commit. As outras instâncias recarregam com o aviso.
- **Papéis.** `strig_roles` guarda as atribuições por sujeito (papel, escopo opcional, janela opcional). Um sujeito lido dela carrega o principal `authenticated` quando o tipo é `user`.
- **Pedidos pendentes.** `PgPendingStore` é um `PendingStore` sobre uma tabela, com a expiração numa coluna indexada (`due(now)` lista o que o `expire_due` fecha). O trait é síncrono, então o store tem uma conexão numa thread própria e cada chamada bloqueia por uma ida e volta: chame de dentro de `spawn_blocking` em código async. Uma chamada que não responde a tempo (10 s por padrão) vira `PendingError::Store`, que recusa, e o `update` é um só `UPDATE ... WHERE state = 'pending'`, então um pedido decidido por outro processo nunca é decidido duas vezes.
- **Migrations.** `migrate`/`migrate_with` embutem o SQL, registram cada versão em `<prefix>_migrations` e rodam numa transação sob um lock consultivo. São aditivas (`CREATE ... IF NOT EXISTS`); nada apaga nem reescreve dado. Schema e nomes de tabela são validados como identificadores simples.

Os testes rodam contra um Postgres real quando `STRIG_PG_URL` está definida (veja Desenvolvimento) e pulam sem ela.
