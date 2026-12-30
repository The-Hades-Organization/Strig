# Servidor de decisão e observabilidade

[English](server.md) · **Português (Brasil)** · [README](../../README.pt-BR.md)

## Servidor de decisão e cliente remoto

O `strig-server` responde decisões por HTTP, para serviços que não embutem o motor.

```rust
let source = Arc::new(MemorySource::new(Snapshot::new(Arc::new(engine), grants)));
let router = DecisionServer::new(source).router();
let listener = tokio::net::TcpListener::bind("127.0.0.1:8080").await?;
axum::serve(listener, router).await?;
```

O router atende `POST /v1/check`, `/v1/check/batch`, `/v1/list`, `/v1/who` e `/v1/access`, mais `GET /health/live` e `/health/ready`. Os grants vêm de uma `DecisionSource`; `MemorySource` guarda um `Snapshot` que você pode trocar com `replace`. As decisões usam o relógio do servidor. O contrato completo está em [`crates/strig-server/API.md`](../../crates/strig-server/API.md).

> **O servidor não autentica e não tem limite de taxa.** `/v1/list`, `/v1/who` e `/v1/access` dizem a quem alcançar a porta quem pode fazer o quê. Faça o bind numa interface privada (o exemplo usa `127.0.0.1`) e ponha-o atrás de um gateway ou de uma malha de serviço que autentique quem chama e limite a taxa, como o [`API.md`](../../crates/strig-server/API.md) descreve.

**Tuplas contextuais no servidor.** `check` (cada check de um batch também), `list`, `who` e `access` aceitam um array opcional `contextualTuples`: tuplas de relação, com condição e expiração, que valem só para aquele pedido. Uma tupla contextual com a identidade de uma guardada a substitui, e entre contextuais com a mesma identidade a última vence; nenhuma é gravada no store nem vista por outro pedido. Elas têm de vir do código da sua aplicação, nunca de entrada do usuário final, porque uma que substitui uma tupla guardada pode levantar um ban. `ServerConfig::with_max_contextual_tuples` (`limits.max_contextual_tuples` no binário, padrão 100) limita a quantidade por pedido; acima disso a resposta é `400 invalid_request`. As rotas AuthZEN não as aceitam. Veja [`docs/server.md`](../server.md).

O cliente falha fechado. Só um `200` conta como resposta: timeout, conexão recusada, `503` ou corpo ilegível vira `ClientDecision::Denied` com o motivo, e um circuit breaker deixa de chamar um servidor que segue falhando.

```rust
let config = ClientConfig::default()
    .with_timeout(Duration::from_millis(250))
    .with_breaker(BreakerConfig::default().with_failure_threshold(5).with_open_for(Duration::from_secs(10)));
let client = Client::http("http://127.0.0.1:8080", config);

let request = CheckRequest::new(Subject::user("alice"), "document.view", Resource::new("document", "d1"));
if client.check(&request).await.is_allowed() {
    // serve o documento
}
```

### AuthZEN

`DecisionServer::new(source).with_authzen(AuthzenConfig::default())` serve também a [Authorization API 1.0 da OpenID AuthZEN](https://openid.net/specs/authorization-api-1_0.html) (Final, janeiro de 2026) ao lado do `/v1`, para que gateways e plataformas que falam o padrão consultem o Strig sem adaptador: `POST /access/v1/evaluation`, `/access/v1/evaluations` (com os três `evaluations_semantic`), `/access/v1/search/subject`, `/access/v1/search/action`, `/access/v1/search/resource` (com um `ResourceCatalog`) e `GET /.well-known/authzen-configuration` (com um issuer). As `subject.properties` viram atributos, com as propriedades `roles` e `principals` para papéis e principals; os passos mais amplos do caminho do recurso vêm de uma propriedade `path` ou de um `PathResolver` do servidor; `context` é o `env`. Falha fechado como o `/v1`: pedido malformado é `400` (também o que passa dos limites de `with_max_attribute_key_bytes`, `with_max_attributes` e `with_max_attribute_depth`: 256 bytes, 1024 e 16 por padrão), permissão fora do catálogo é `{"decision": false}` e servidor que não consegue decidir responde `500`. O mapeamento e o que ficou de fora estão em [`crates/strig-server/API.md`](../../crates/strig-server/API.md#authzen-authorization-api).

```rust
let config = AuthzenConfig::default()
    .with_issuer("https://pdp.example.com")?
    .with_path_resolver(Arc::new(MyOrgTree));
let router = DecisionServer::new(source).with_authzen(config).router();
```

### Envoy

Com a feature `envoy` (desligada por padrão, sem `tonic` nem `prost` sem ela), `DecisionServer::envoy_service(EnvoyConfig)` serve a External Authorization do Envoy (`envoy.service.auth.v3.Authorization/Check`, gRPC) sobre a mesma fonte das rotas HTTP, para que uma malha de serviço ou um gateway feito em Envoy consulte o Strig antes de repassar o pedido. Um `EnvoyConfig` declarativo mapeia o pedido: o sujeito vem de um header ou do metadata do filtro (por exemplo as claims que o `jwt_authn` validou), cada método e padrão de path pede uma permissão, e o recurso é um template sobre os parâmetros do path. `OK` no allow; `PERMISSION_DENIED` com HTTP 403 no deny, num path que nenhuma regra cobre, sem sujeito, com a fonte fora ou com o prazo vencido, com um `x-strig-reason` fixo opcional. Path com segmentos de ponto ou separadores codificados não casa com nada. Veja [`crates/strig-server/API.md`](../../crates/strig-server/API.md#envoy-external-authorization-grpc-feature-envoy) e [`examples/envoy.yaml`](../../crates/strig-server/examples/envoy.yaml).

```rust
let envoy = EnvoyConfig::default()
    .with_subject_header("x-user")?
    .with_route("GET", "/healthz", RouteRule::public())?
    .with_route(
        "GET,HEAD",
        "/documents/{id}",
        RouteRule::require("document.view", ResourceTemplate::new("document", "{id}")),
    )?;
let service = DecisionServer::new(source).envoy_service(envoy);
service.serve(TcpListener::bind("127.0.0.1:9191").await?, shutdown).await?;
```

Endurecimento do mapeamento: um segmento de path com `;` (parâmetro de path, cru ou codificado, `..;` incluído) não casa com nenhuma rota por padrão, porque alguns upstreams (Tomcat, Spring) o descartam e serviriam outro path; `with_path_params(PathParams::Strip)` o remove como eles fazem, e `..;x` continua sendo segmento de ponto. Literais casam exatamente; `with_case_insensitive_paths(true)` é para upstream que ignora caixa. Os papéis podem vir do metadata do filtro com `with_roles_metadata("envoy.filters.http.jwt_authn", ["payload", "roles"])` (lista de strings ou uma string): então o header de papéis nunca é lido e claim ausente é sem papéis. Se usar o header de papéis, remova `x-user` e `x-roles` do pedido antes do filtro de JWT (algumas versões do Envoy acrescentam ao header em vez de substituir). O servidor de decisão também limita os pedidos que esperam um `min_revision` (`ServerConfig::with_max_revision_waiters`, padrão 64): acima disso, com os dados ainda atrás, a resposta é `503 overloaded` na hora. `Client::check_at_least` e `check_batch_at_least` negam a resposta cuja `revision` não prova a exigida.

## Executando o servidor

Não é preciso escrever um `main` para rodar o servidor de decisão. `strig-server` é um binário com configuração em TOML, API de escrita autenticada, `/healthz`, `/readyz` e `/metrics`, recarga da política e desligamento gracioso, entregue como imagem de contêiner e chart Helm (ambos **experimentais**, veja [docs/versioning.md](../versioning.md)).

```sh
cargo build --release -p strig-serverd   # target/release/strig-server
strig-server --config strig.toml --check # valida o arquivo e a política, relata todos os problemas
strig-server --config strig.toml
```

```toml
[policy]
dir = "/etc/strig/policy"          # um .strig, uma spec JSON ou um diretório; observado por mudanças

[store]
kind = "postgres"                  # "memory" | "postgres" | "redis"; a URL é STRIG_DATABASE_URL

[auth]
decide = "api_key"                 # sem modo, não sobe; "none" exige allow_unauthenticated = true

[[auth.keys]]
id = "app"
secret_env = "STRIG_DECIDE_KEY"
scopes = ["decide"]
```

A autenticação é fechada por padrão e por grupo de rotas (decisão, escrita, métricas): chaves pré-compartilhadas ou OIDC/JWT com JWKS em cache. O listener gRPC opcional do Envoy (desligado por padrão) não autentica: só o Envoy deve alcançá-lo. A API de escrita (`/admin/v1`) é separada e vem desligada; mudanças de grants e de papéis são julgadas pelas regras de governança e auditadas, e a escrita de tuplas não é. Uma política nova vinda de um diretório, de um repositório git ou de um objeto S3 é validada antes de substituir a antiga; uma inválida mantém a anterior e aparece em `strig_policy_last_reload_ok`. A imagem é `ghcr.io/the-hades-organization/strig-server` (`linux/amd64` e `linux/arm64`, distroless, sem root; a tag `-git` acrescenta o `git` para a fonte git) e o chart é `deploy/helm/strig-server`. O runbook, com o schema completo da configuração, é [docs/server.md](../server.md).

## Observabilidade

Todo crate tem uma feature `tracing` opcional, desligada por padrão. Ela traz spans pelo [`tracing`](https://docs.rs/tracing) e métricas pela fachada [`metrics`](https://docs.rs/metrics), então o backend é escolha sua: Prometheus, OpenTelemetry ou um recorder próprio. As features se encadeiam (`strig-sync/tracing` liga `strig/tracing`, `strig-postgres/tracing` e `strig-redis/tracing` ligam `strig-sync/tracing`, `strig-server/tracing` liga `strig/tracing`).

```toml
strig = { version = "1.2", features = ["tracing"] }
strig-server = { version = "1.2", features = ["tracing"] }
```

Com a feature desligada nada é compilado: os pontos instrumentados são a chamada direta. Ligada e sem subscriber nem recorder instalado, uma decisão custa cerca de 110 ns a mais (`decide/simple`: 518 ns desligada, 630 ns ligada, contra 517 ns antes de a feature existir; as operações maiores ficam dentro do ruído). O núcleo continua sem IO e continua compilando para WebAssembly com e sem a feature; lá o histograma de latência de decisão não é gravado, porque `std::time::Instant` não existe em `wasm32-unknown-unknown`. O binding JavaScript ainda não é instrumentado.

**Sem dado pessoal.** Um label de métrica é um destes: operação, permissão (só uma que o catálogo conhece; qualquer outra vira `unknown`), efeito, tipo de motivo, nome da invariante, etapa, resultado, status, tipo de mudança, nome do transporte, rota, código de erro, fase do breaker. Nunca id de sujeito, id de recurso, atributo nem corpo de requisição, e os spans levam os mesmos campos. Testes em cada crate rodam um cenário com ids reconhecíveis e falham se algum aparecer num label ou num span. Uma invariante sua rotula a métrica com o nome que você deu, então mantenha-o constante.

Uma decisão que uma invariante ou um override seu toma enquanto a governança julga uma mudança pertence a essa mudança: só a operação mais externa em cada thread alimenta as métricas, então `strig_decisions_total` conta o que a aplicação pediu. Os spans se aninham de qualquer jeito.

| Métrica | Tipo | Labels |
|---|---|---|
| `strig_decisions_total` | contador | `operation` (`decide`, `explain`), `effect`, `reason`, `permission` |
| `strig_decision_duration_seconds` | histograma | `operation` |
| `strig_query_duration_seconds` | histograma | `operation` (`list`, `who_can`, `who_can_on`) |
| `strig_mutations_total` | contador | `outcome` (`applied`, `refused`) |
| `strig_mutation_violations_total` | contador | `invariant` |
| `strig_approvals_total` | contador | `step` (`propose`, `approve`, `reject`, `expire`), `outcome` |
| `strig_audit_writes_total` | contador | `status` (`written`, `pending`, `dropped`, `refused`) |
| `strig_audit_pending` | gauge | nenhum (tamanho da fila de retentativa) |
| `strig_audit_write_failures_total` | contador | nenhum |
| `strig_audit_dropped_total` | contador | nenhum |
| `strig_sync_changes_total` | contador | `kind`, `direction` (`published`, `received`) |
| `strig_sync_publish_errors_total` | contador | `transport` |
| `strig_sync_sessions_open` / `strig_sync_sessions_opened_total` | gauge / contador | nenhum |
| `strig_sync_resyncs_total` | contador | `reason` (`reconnect`, `lagged`, `notice`) |
| `strig_sync_transport_reconnects_total` | contador | `transport` |
| `strig_sync_transport_failures_total` | contador | `transport`, `stage` (`subscribe`, `stream`) |
| `strig_server_requests_total` | contador | `route`, `status` |
| `strig_server_request_duration_seconds` | histograma | `route` |
| `strig_server_errors_total` | contador | `code` |
| `strig_client_calls_total` | contador | `route`, `outcome` |
| `strig_client_call_duration_seconds` | histograma | `route` |
| `strig_client_breaker_transitions_total` | contador | `to` (`closed`, `half_open`, `open`) |
| `strig_client_breaker_state` | gauge | nenhum (`0` fechado, `1` meio aberto, `2` aberto) |

| Span | Onde | Campos |
|---|---|---|
| `strig.decision` | `decide`, `check`, `explain` | `operation`, `permission`, `effect`, `reason` |
| `strig.query` | `list`, `who_can`, `who_can_on` | `operation`, `permission`, `kind` |
| `strig.governance.apply` | `Governance::apply` e `GovernanceAt` | `outcome` |
| `strig.approval` | `propose`, `approve`, `reject`, `expire_due` | `step`, `outcome` |
| `strig.audit.write` | cada registro de auditoria enviado ao sink | `mode` |
| `strig.sync.publish`, `strig.sync.relay`, `strig.sync.session` | publicação no hub, relay do transporte, uma sessão de cliente | `transport` na publicação |
| `strig.postgres.publish`, `strig.postgres.subscribe`, `strig.postgres.store.load`, `strig.postgres.store.reload`, `strig.postgres.store.commit_mutation`, `strig.redis.publish`, `strig.redis.subscribe` | os transportes | nenhum |
| `strig.server.request`, `strig.client.call` | o servidor de decisão e o cliente | `route`, `status` ou `outcome` |

Eventos (registro de auditoria descartado, conexão `LISTEN` perdida, breaker mudando de fase) saem em `warn` ou `info`. Os spans de decisão e de consulta são `debug`, os demais `info`.

[`crates/strig-server/examples/otlp.rs`](../../crates/strig-server/examples/otlp.rs) exporta os dois por OTLP/HTTP com `tracing-opentelemetry` e `metrics-exporter-opentelemetry`:

```bash
OTEL_EXPORTER_OTLP_ENDPOINT=http://localhost:4318 cargo run -p strig-server --features tracing --example otlp
```
