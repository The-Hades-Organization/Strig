# JavaScript

[English](javascript.md) · **Português (Brasil)** · [README](../../README.pt-BR.md)

## JavaScript: Node, Bun e navegador

```sh
npm install @the-hades-organization/strig
```

```js
import { load } from '@the-hades-organization/strig';
const { Engine, Context } = await load(); // nativo no Node/Bun, wasm no navegador

const engine = new Engine(spec); // o mesmo JSON de EngineSpec do Rust
const ctx = new Context({ grants });
engine.check(ctx, { subject, permission: 'document.view', resource });
engine.apply({ actor, current, mutation: { add: grant }, invariants, audit: { level: 'standard' } });
```

No Node e no Bun, `load()` tenta o módulo nativo e recorre ao wasm. Defina `STRIG_BACKEND=native` ou `STRIG_BACKEND=wasm` para forçar um deles.

O módulo nativo sai em um pacote pequeno por plataforma, instalado pelo npm como dependência opcional de `@the-hades-organization/strig` (uma instalação típica baixa cerca de 2 MB e ocupa 8 MB em disco):

| Plataforma | Pacote |
| --- | --- |
| Linux x64 e arm64 (glibc) | `strig-linux-x64-gnu`, `strig-linux-arm64-gnu` |
| macOS Intel e Apple silicon | `strig-darwin-x64`, `strig-darwin-arm64` |
| Windows x64 | `strig-win32-x64-msvc` |

Qualquer outra plataforma (Alpine/musl, por exemplo) roda no backend wasm, que vem no pacote principal. Se você instalar com `--omit=optional` (ou `--no-optional`), `load()` também recorre ao wasm, e `STRIG_BACKEND=native` lança um erro com o nome do pacote a instalar.

A spec JSON cobre os overrides prontos, `resource_owner` e `permission_holder`. Funções de condição próprias (`call`), overrides próprios e invariantes próprias não fazem parte da spec: em JS são callbacks síncronos passados ao construtor de `Engine` (veja "Regras escritas em JavaScript").

### No navegador

`PermissionClient` (`/client`) conecta por SSE ou WebSocket, guarda as capacidades de cada escopo e decide localmente com o mesmo motor. Use para moldar a interface; o servidor continua decidindo em toda operação.

```js
import { PermissionClient } from '@the-hades-organization/strig/client';
const client = new PermissionClient({ url: '/permissions/events', scopes, strig, engine }).connect();
client.on('capabilities', () => render());
client.can('document.edit', resource);
```

### Custo de uma chamada e lotes

O `Context` guarda grants, tuplas, `env` e instante no lado Rust, então uma decisão nunca os reenvia; altere-os com `addGrant` (o mesmo `id` substitui), `removeGrant`, `addTuple`, `removeTuple`, `setNow` e `setEnv`. O que ainda cruza a fronteira a cada chamada é o pedido, e o binding o envia como uma string de `JSON.stringify` (a decisão volta do mesmo jeito) quando ele é JSON simples; um pedido com `undefined`, `NaN`, funções, bigints ou instâncias de classe segue o caminho original e seus erros. `check` responde um booleano sem montar o `Decision`.

Para decidir vários pedidos contra um `Context` e um instante, cruze a fronteira uma vez só:

```js
const allowed = engine.checkMany(ctx, requests);   // boolean[], na ordem
const traces = engine.explainMany(ctx, requests);  // Explanation[], na ordem
```

Um pedido ilegível lança erro e não decide nenhum; nunca vira um `false` silencioso. Os números por caso estão em [`docs/benchmarks.md`](../benchmarks.md).

### Regras escritas em JavaScript

A função da condição `call`, o override próprio e o `Invariant` próprio existem também em JS, como callbacks síncronos passados ao construtor de `Engine`. O motor os chama no meio da decisão ou do `apply`, e eles aparecem como os nativos: o rastro de `explain` nomeia o override, a recusa carrega a sua violação e a auditoria registra como registra as invariantes embutidas.

```js
const engine = new Engine(spec, {
  // condições `call`: { op: 'call', func: 'same_dept', args: [{ attr: 'subject.dept' }, { attr: 'resource.dept' }] }
  conditions: { same_dept: ([a, b]) => a === b },
  // Decide antes dos grants: 'allowed', 'denied' ou 'abstained' (nada). `except` pula permissões.
  overrides: [{ name: 'frozen', except: ['project.view'], evaluate: ({ permission }) => (frozen ? 'denied' : undefined) }],
  invariants: {
    // O papel de um ambiente nunca excede o global.
    env_role_within_global({ mutation }) {
      if (!('assign_role' in mutation)) return;
      const { subject, role } = mutation.assign_role;
      if (role.scope?.kind !== 'environment' || rank(role.role) <= globalRank(subject)) return;
      return { message: `${role.role} no ambiente excede o papel global`, suggestion: downgrade(subject, role) };
    },
    // Um papel em uso não se apaga.
    role_in_use({ mutation, before }) {
      if (!('remove' in mutation)) return;
      const grant = before.find((g) => g.id === mutation.remove.id);
      if (grant?.subject.kind === 'role' && inUse(grant.subject.id)) return `o papel ${grant.subject.id} está em uso`;
    },
  },
});

engine.apply({ actor, current, mutation, invariants: [{ kind: 'custom', name: 'env_role_within_global' }, { kind: 'custom', name: 'role_in_use' }] });
```

- A função de condição recebe os operandos já resolvidos e devolve um boolean. A invariante recebe `{ actor, mutation, before, after, now }` (a `mutation` tem a forma que o `apply` aceita) e devolve nada para aceitar, ou um texto, ou `{ message, suggestion? }` para recusar. A `suggestion` é uma mudança; a governança a confere contra todas as invariantes antes de ela aparecer.
- **Um throw nega, nunca derruba.** Condição que lança (ou não devolve boolean) é erro de condição: o grant de allow não vale, o de deny ainda vale, e o rastro traz a mensagem. Override que lança responde `denied`. Invariante que lança recusa com a mensagem do erro.
- **Os callbacks são síncronos.** Uma promise não é aguardada; é resposta errada e nega como um throw.
- **Sem reentrada.** Callback que chama o motor, ou muda outro `Context`, recebe `REENTRANT_CALL`; mudar o `Context` em decisão é recusado pelo runtime. Leia o que precisa antes da chamada e guarde na closure.
- Override próprio é opaco para listagens (`list`), como todo override que não descreve o seu alcance: os recursos que ele pode decidir ficam como resíduo, nunca como permitidos.

### Resolvendo o caminho do recurso e os papéis do sujeito no motor

Todo pedido precisa dizer onde o recurso está (`resource.path`) e quais papéis o sujeito tem (`subject.roles`). Em vez de montar os dois a cada chamada, registre uma vez, em `hooks.resolver`, como obtê-los; `check`, `checkMany`, `decide`, `explain` e `list` (e as versões `*Async`) preenchem o que o pedido deixar de fora. Funciona igual no backend nativo e no Wasm, e é opcional.

```ts
const engine = new Engine(spec, {
  resolver: {
    // `{ kind: 'document', id: 'd1' }` -> o caminho inteiro, do mais específico ao mais amplo, começando nesse mesmo passo.
    resourcePath: (resource) => paths.get(resource), // sync, ou async com os métodos *Async
    // `{ kind: 'user', id: 'ana' }` -> nomes de papéis ou atribuições completas.
    subjectRoles: (subject) => roles.get(subject.id),
    timeoutMs: 2000, // espera máxima de um resolver async (5000 por padrão)
    unknown: 'warn', // 'warn' (padrão), 'error' ou 'ignore': veja abaixo
    onWarning: ({ kind, name }) => log.warn(`fora do catálogo: ${kind} ${name}`),
  },
});

await engine.checkAsync(context, {
  subject: { kind: 'user', id: 'ana' },            // sem `roles`: pergunta ao subjectRoles
  permission: 'document.view',
  resource: { path: [{ kind: 'document', id: 'd1' }] }, // um passo: pergunta ao resourcePath
});
```

- Pedido que traz o dado vale como antes: um `resource.path` com mais de um passo, ou um array `subject.roles` (mesmo vazio), nunca é substituído.
- Resolver que lança, responde no formato errado, devolve um caminho que não começa no recurso ou, numa chamada `*Async`, não responde em `timeoutMs`, nega. `check` e `checkMany` dão `false`, `decide` dá `deny` com o aviso `resolver_failed`, e as chamadas que não têm como dizer não (`explain`, `list`, `whyNot`, ...) lançam `RESOLVER_FAILED`. Uma chamada síncrona não espera uma Promise: use os métodos `*Async` com resolvers async.
- Cada resolver roda uma vez por entrada distinta num `checkMany`: sujeitos só dividem a chamada quando `kind`, `id` e `attrs` são iguais. Dado que não dá para comparar (instância de classe, função) não é compartilhado.
- Tipo de recurso, papel ou permissão que o catálogo não declara é avisado uma vez em `onWarning` (ou `console.warn`); com `unknown: 'error'` a chamada lança `UNKNOWN_CATALOG_ENTRY`. Os papéis só são comparados quando o spec declara algum.
- `Exclusive` e `apply` chamam o motor direto e não usam o resolver.

### Tempo real num backend JS

`/server` traz `Hub`, `openSession`, `sseResponse` (Fetch API: Bun.serve, Hono, Deno), `pipeSse` (`http` do Node) e três transportes: `redisTransport` (node-redis e o `RedisClient` do Bun), `ioredisTransport` e `pgTransport` (pacote `pg`). Os avisos usam o formato do `strig-sync`, então instâncias Rust e JS podem dividir o mesmo canal.

### Grants e papéis em arquivo JSON

Para um sistema sem Postgres nem Redis, `/store` guarda os grants e as atribuições de papel num arquivo JSON (Node e Bun):

```ts
import { openJsonStore } from '@the-hades-organization/strig/store';

const store = await openJsonStore({ path: './strig.json', createIfMissing: true });
const provider = engineProvider({ engine, Context, loadGrants: store.loadGrants }); // a fonte de grants
const subject = store.subject({ kind: 'user', id: 'ana' });                          // + os papéis do arquivo

const result = await store.apply(engine, { actor, mutation: { assign_role: { subject, role: { role: 'admin' } } }, invariants });
// aceita: os novos grants e papéis são gravados; recusada: nada é gravado
```

- **Arquivo:** `{ "version": 1, "grants": [...], "roles": { "<id do sujeito>": [<atribuição>, ...] } }`. Os papéis em si (a hierarquia) ficam na spec do motor; o arquivo guarda quem tem qual. `roles` guarda os sujeitos de tipo `user`; os outros tipos ficam em `"rolesByKind": { "<tipo>": { "<id>": [...] } }`, e o arquivo passa a `version` 2. `assignRole('ana', ...)` é o usuário; passe `{ kind: 'service', id: 'ci' }` para outro sujeito.
- **Falha fechado.** Arquivo ausente, JSON inválido, id de grant repetido ou `version` diferente de 1 ou 2 lança `JsonStoreError` (`STORE_NOT_FOUND`, `STORE_CORRUPT`, `STORE_VERSION`) na carga. O store nunca começa vazio sozinho; `createIfMissing` é o jeito explícito de começar um.
- **Escrita atômica e serializada.** Arquivo temporário no mesmo diretório, `fsync`, `rename` e `fsync` do diretório. Chamadas no mesmo processo entram numa fila; entre processos vale um `<arquivo>.lock` (criado com `O_EXCL`), e o lock cujo dono morreu neste host, ou mais velho que `lockStaleMs` (30 s), é tomado. Cada mudança relê o arquivo sob o lock, então processos não se sobrescrevem. `STORE_LOCK_TIMEOUT` depois de `lockTimeoutMs` (5 s).
- **Mudanças:** `addGrant`, `updateGrant`, `removeGrant`, `assignRole`, `revokeRole`, `setRoles`, ou `apply(engine, input)`, que roda a governança sobre os grants que o arquivo tem agora e grava o que ela aceita.
- **Recarga:** `reload()` depois de uma edição de fora, ou `watch()` para recarregar sozinho (observa o diretório, porque o rename troca o arquivo). Arquivo ruim na recarga mantém o último snapshot bom, lança em `reload()` e vai para `onError` no `watch()`. `onChange` dispara a cada recarga e gravação.
- Fora daqui: registros de auditoria e uma versão só em Rust.

### Express, Fastify e NestJS

As três integrações recebem as mesmas opções e decidem em cada rota:

```js
import { load, scopeFromString } from '@the-hades-organization/strig';
import { authorize } from '@the-hades-organization/strig/express';

const { Engine, Context } = await load();
const options = {
  subject: (req) => (req.headers['x-user'] ? { kind: 'user', id: req.headers['x-user'] } : undefined),
  resource: (req) => scopeFromString(`document:${req.params.id}/org:o1`),
  local: { engine: new Engine(spec), context: new Context({ grants }), now: () => Date.now() },
};

app.get('/doc/:id', authorize({ ...options, permission: 'document.view' }), handler);
```

| Opção | Significado |
|---|---|
| `subject(req)` | O sujeito; não devolver nada responde `401`. |
| `resource(req)` | O recurso. |
| `local: { engine, context, now }` ou `remote: RemoteClient` | De onde vem a decisão. Passe exatamente um. |

A requisição só passa quando a decisão permite:

| Resultado | Status | Mude com |
|---|---|---|
| Sem sujeito | `401` | `unauthenticatedStatus` |
| Negado | `403` | `denyStatus` |
| Não foi possível decidir | `503` | `failureStatus` |
| Sua função `subject` ou `resource` lançou exceção | `500`, sem detalhe | `errorStatus`, `onError` |

- **Fastify** (`/fastify`): o mesmo `authorize`, mais um `plugin` que acrescenta `fastify.strigCan`.
- **NestJS** (`/nestjs`): `@Can('document.view')` num handler ou controller, com `new StrigGuard(options)` como guard.

#### Uma tabela de rotas, nega por padrão

Para manter todas as regras num só lugar, dê à integração uma tabela em vez de uma permissão por handler. Uma requisição que nenhuma regra cobre é recusada (`denyStatus`, 403); uma rota só é pública quando a regra diz `public: true`.

```js
import { authorizeRoutes } from '@the-hades-organization/strig/express';

const routes = [
  { method: 'GET', path: '/health', public: true },
  { method: 'GET', path: '/doc/:id', permission: 'document.view', resource: (req, params) => docScope(params.id) },
  { method: ['PUT', 'DELETE'], path: '/doc/:id', permission: 'document.edit', resource: (req, params) => docScope(params.id) },
];
app.use(authorizeRoutes({ subject, local: { engine, context }, routes })); // antes dos routers
```

Os caminhos usam a sintaxe do framework: segmentos literais, `:nome` para um segmento e um `*` final para um ou mais. A primeira regra que casa decide, então escreva as específicas primeiro; `HEAD` cai nas regras de `GET` e `*` como método vale para qualquer um. A tabela casa do jeito que o framework roteia, para que nenhuma requisição escape de uma regra protegida para uma pública mais ampla: cada segmento é decodificado (percent-decoding) antes da comparação (`/%61dmin/1` é `/admin/1`; `%2F` fica dentro do segmento; escape malformado não casa com nada), e os literais ignoram maiúsculas com `caseSensitive: false`. O padrão é o do próprio framework: o Express ignora maiúsculas, o Fastify diferencia (defina `caseSensitive` na tabela se mudou a opção do Fastify) e o Nest segue a plataforma. Passe `{ caseSensitive: false }` a `assertRoutesCovered` num app Express. Cada regra tem `permission` ou `public: true` (tabela inválida lança na subida). `resource` recebe a requisição e os `params` casados: no nível do app o Express ainda não preencheu `req.params`.

- **Express** (`/express`) e **Fastify** (`/fastify`): `authorizeRoutes(options)` é um middleware global ou hook `onRequest` (`fastify.addHook('onRequest', ...)`). Também responde 403 para URLs sem rota, e o preflight de CORS precisa de uma regra ou de ser respondido antes dele.
  O Fastify (e o Nest sobre Fastify) decide pela rota que o roteador resolveu (o padrão com os parâmetros preenchidos), então opções do roteador como `useSemicolonDelimiter` ou `caseSensitive` não levam uma requisição a um handler por uma regra mais frouxa; requisição sem rota resolvida é negada. O Express (e o Nest sobre Express) casa `originalUrl` e também o que o roteador vai ver (`baseUrl` + `url`) e recusa a requisição quando as duas caem em regras diferentes, então monte a tabela antes de qualquer middleware de reescrita ou `method-override`.
- **NestJS** (`/nestjs`): `{ provide: APP_GUARD, useValue: new StrigRouteGuard(options) }`. A tabela decide primeiro. Se ela libera, um `@Can` no handler soma uma segunda checagem que também precisa passar: `@Can` restringe, nunca libera o que a tabela nega (e vale também numa regra `public`). Handler sem `@Can` não precisa de mais nada.

Coloque a tabela sob teste para que ela não se afaste do app (`/testing`):

```js
import { expressRoutes, assertRoutesCovered } from '@the-hades-organization/strig/testing';

assertRoutesCovered(expressRoutes(app), routes); // lança listando rotas sem regra e regras sem rota
```

`expressRoutes(app)` lê um app ou router do Express 4 ou 5 (routers aninhados incluídos, sub-apps montados não); `nestRoutes(app)` faz o mesmo para um app Nest no adaptador Express depois de `app.init()`; no Fastify chame `collectFastifyRoutes(fastify)` antes de registrar as rotas e use o array devolvido com o app pronto. `auditRoutes(routes, tabela)` devolve `{ uncovered, unusedRules, ok }` se preferir asserir por conta própria.

Express, Fastify e NestJS são peer dependencies opcionais. Uma integração que você não importa não custa nada, e importar uma cujo peer falta lança `MissingPeerError`.

Para obter as decisões de um [servidor de decisão](server.pt-BR.md#servidor-de-decisão-e-cliente-remoto), passe um `RemoteClient` (`/remote`) como `remote`. Ele tem timeout e breaker, e nega quando não há resposta:

```js
import { RemoteClient } from '@the-hades-organization/strig/remote';
const remote = new RemoteClient({ url: 'http://127.0.0.1:8080', timeoutMs: 250 });
const { allowed } = await remote.check({ subject, permission: 'document.view', resource });
```

### Tipos do catálogo para o frontend

Uma permissão pode levar o nome exibido e a descrição por locale (`labels` / `descriptions`, ao lado de `label` / `description`; em Rust `PermissionDef::localized_label("pt-BR", "Editar")`). São opcionais e não se declaram na linguagem de políticas, só no export do catálogo (JSON) ou no builder. O `strig-types` transforma um catálogo exportado num único `.ts` com a união `PermissionId`, a constante `PERMISSIONS` com os metadados e os helpers `isPermissionId`, `permissionLabel` e `permissionDescription` (locale com volta ao texto padrão). A saída é ordenada, então só muda quando o catálogo muda.

```sh
npx strig-types catalog.json -o src/permissions.generated.ts
```

```ts
import { generateTypes } from '@the-hades-organization/strig/types'; // o mesmo, como função
import { PermissionClient } from '@the-hades-organization/strig/client';
import type { PermissionId } from './permissions.generated';

const engine = new strig.Engine<PermissionId>(spec); // estrito: check, explain, list, whoCan... só aceitam os ids; sem o parâmetro, qualquer string
const client = new PermissionClient<PermissionId>(/* ... */);
client.can('users:read', resource); // só ids da união compilam; estreite uma string com isPermissionId antes
```

### React e Angular

`/react` e `/angular` põem o [`PermissionClient`](storage-and-real-time.pt-BR.md#tempo-real) de tempo real (`/client`) atrás das primitivas de interface de sempre. A decisão é local, sobre as capacidades que o stream entrega, e a resposta é **negar** sempre que não há nenhuma: antes das primeiras capacidades, depois de uma desconexão, durante um resync, no servidor (SSR) e para um escopo que os grants não cobrem. React 18 e 19, Angular 17+ (standalone, signals). Os dois aceitam o `PermissionId` gerado pelo `strig-types` como parâmetro de tipo.

```tsx
import { PermissionClient } from '@the-hades-organization/strig/client';
import { StrigProvider, useCan, Can, useStrigStatus } from '@the-hades-organization/strig/react';
import type { PermissionId } from './permissions.generated';

const client = new PermissionClient<PermissionId>({ url: '/strig/stream', scopes: [project], strig, engine });

<StrigProvider client={client}>
  <Can<PermissionId> permission="document.edit" resource={doc} fallback={<SoLeitura />}>
    <Editor />
  </Can>
</StrigProvider>;

const canEdit = useCan<PermissionId>('document.edit', doc); // re-renderiza quando chegam capacidades
const { connected, resyncing, error } = useStrigStatus();
```

O `StrigProvider` abre o stream ao montar e fecha ao desmontar (`connect={false}` deixa isso com você), e nunca conecta no servidor. Sem provider, todo hook nega.

```ts
// app.config.ts
import { provideStrig } from '@the-hades-organization/strig/angular';
providers: [provideStrig(client)]; // { connect: false } para abrir o stream você mesmo

// componente
import { StrigCanDirective, StrigService, strigCanActivate } from '@the-hades-organization/strig/angular';
// template: <button *strigCan="'document.edit'; resource: doc; else somenteLeitura">Editar</button>
canEdit = inject(StrigService<PermissionId>).can('document.edit', this.doc); // Signal<boolean>; os argumentos podem ser signals

// rotas
{ path: 'doc/:id', canActivate: [strigCanActivate<PermissionId>('document.view', (route) => resourceOf(route))] }
```

O guard de rota espera as primeiras capacidades (`waitMs`, padrão 5000 ms) para que um link direto não seja recusado enquanto o stream abre, e então decide localmente; timeout ou negação devolvem `false`, ou o que `onDeny` devolver (roda no contexto de injeção, então pode devolver uma `UrlTree`).

React e Angular são peer dependencies opcionais e entram por import estático, para que o seu bundler resolva a própria cópia (uma cópia carregada por fora poderia ser um segundo React e quebrar os hooks). Por isso, um peer ausente falha na resolução do módulo, com o erro do próprio loader citando o pacote, e não com `MissingPeerError` como nas integrações Express, Fastify e NestJS. O pacote entrega o Angular como saída Ivy parcial, para o linker do Angular. Vue e Svelte podem seguir o mesmo caminho: a ponte em `client-bridge.ts` é neutra de framework e cada binding tem cerca de cem linhas.

### Next.js e Tauri

Nada aqui é obrigatório: `load()`, `useCan` e `PermissionClient` funcionam como antes. Esta seção é para os dois lugares em que o motor do navegador pede um pouco de cuidado. As versões executáveis estão em `examples/nextjs` (App Router, um Server Component e um Client Component) e `examples/tauri` (frontend Vite com `await load()` no boot).

**O motor carrega só no client.** O `StrigEngineProvider` chama `load()` num efeito, então o servidor nunca toca o `.wasm`. Ele renderiza a mesma coisa no servidor e na primeira renderização do client (motor `loading`, toda checagem nega), então a hidratação não diverge. Com o motor pronto, ele monta o seu client com `create(strig)` e o entrega aos mesmos `useCan`, `<Can>` e `useStrigStatus`:

```tsx
'use client';
import { PermissionClient } from '@the-hades-organization/strig/client';
import { StrigEngineProvider, useCanState, useStrigEngine } from '@the-hades-organization/strig/react';

const create = (strig) =>
  new PermissionClient({ url: '/strig/stream', scopes: [project], strig, engine: new strig.Engine(spec) });

<StrigEngineProvider create={create}>
  <Edit />
</StrigEngineProvider>;

function Edit() {
  const { allowed, ready } = useCanState('document.edit', doc); // useCan mantém a assinatura e continua síncrono
  const engine = useStrigEngine(); // { status: 'loading' | 'ready' | 'error', strig, error }
  if (!ready) return <Spinner />; // não é "negado": ainda não há resposta final
  return allowed ? <Editor /> : <SoLeitura />;
}
```

O `useCan` nega enquanto o motor carrega, no servidor e quando a carga falha; o `useCanState` soma `ready`, que é `false` até as capacidades chegarem. Carga que falhou é `ready: true, allowed: false` para sempre, com o erro em `useStrigEngine()`, para a tela não esperar eternamente. Decisões calculadas no servidor e passadas como valor inicial não são oferecidas: valor que o client ainda não confirmou é valor para desconfiar, e a renderização que nega primeiro custa um quadro.

**Fora do React.** Depois que `await load()` resolve, `loaded()` devolve o motor (ou `undefined` antes disso) para código síncrono. Nada é permitido antes da carga:

```ts
import { load, loaded } from '@the-hades-organization/strig';
await load({ wasm }); // uma vez, no boot
const strig = loaded(); // Strig | undefined
```

**Carga síncrona, opcional.** Se você já tem o módulo, `loadSync({ wasm })` aceita um `WebAssembly.Module` ou os bytes, não busca nada e devolve o motor. Entrada inválida lança erro e não deixa nada carregado, e chamá-lo com um `load()` ainda em andamento também (espere esse `load()`; um segundo `load()` aproveita o que já está em andamento). O `.wasm` não vai embutido no bundle por padrão, e o `loadSync` não é o caminho padrão:

| Caminho | Use quando | Custo |
| --- | --- | --- |
| `load()` (assíncrono) | A maioria dos apps: navegador, Next.js, Tauri com o `.wasm` como asset | Uma requisição a mais pelo `.wasm` (6,6 MB, cerca de 1,5 MB em gzip) |
| `loadSync({ wasm: bytes })` | Os bytes já estão na memória: Tauri com o arquivo embutido ou lido do disco, testes | Compila na thread que chama (cerca de 5 ms com cache quente no Chromium 159, na máquina do autor; a compilação a frio é mais lenta), e os navegadores limitam a compilação síncrona de módulos grandes na thread principal: confira o limite dos navegadores que você suporta |
| `loadSync({ wasm: module })` | Um `WebAssembly.Module` compilado em outro lugar (um worker com `WebAssembly.compile`, um `load` anterior) | Só a instanciação |

No Node, `loadSync()` carrega o módulo nativo e `loadSync({ wasm })` lança erro; use `load({ backend: 'wasm' })` lá.

**O asset `.wasm`.** `@the-hades-organization/strig/wasm` aponta para o arquivo. Deixe o bundler resolver a URL, ou copie para `public/`, e passe a `load({ wasm })` (URL, `Response`, bytes ou `WebAssembly.Module`). Next.js (webpack) e Vite emitem o asset sozinhos quando a entrada do navegador é importada; a opção `wasm` serve para quando você quer escolher a URL. Se o servidor responder com o MIME errado, o `instantiateStreaming` falha e a carga cai para a leitura dos bytes: resolve, nunca trava, e um `.wasm` ausente rejeita sem permitir nada. Um `load()` rejeitado não fica em cache, então chamar de novo tenta outra vez.

**Next.js.** O `dist/react.js` começa com `'use client'`, então um Server Component pode importar `Can` e o provider sem arquivo intermediário. A condição `node` dos `exports` resolve o addon nativo no bundle do servidor, e o `next build` de `examples/nextjs` passa sem `serverExternalPackages`, porque o motor só é importado por código que roda no navegador. Se você importar `@the-hades-organization/strig` em código de servidor, isso é o addon nativo: mantenha-o fora dos Client Components.

**Tauri.** A webview serve seus arquivos por um protocolo próprio (`tauri://localhost`, `http://tauri.localhost`, WebKitGTK no Linux). Importe o `.wasm` como URL (`?url` no Vite), faça `await load({ wasm })` antes da primeira renderização e chame `loaded()` depois. Inclua `'wasm-unsafe-eval'` no `script-src` do CSP. O exemplo rodou no Chromium headless; o `tauri build` em si não foi executado nas checagens do repositório.

### Filtrando uma listagem no Prisma, Drizzle e Kysely

`engine.list(...)` diz o que um sujeito alcança num kind; `/prisma`, `/drizzle` e `/kysely` transformam essa resposta no `where` do seu ORM, com o mesmo significado que o `PgTables` tem em Rust. Cada um recebe o resultado do `list` e um mapa de onde o recurso guarda o que o filtro lê, e devolve `{ permission, where, settled?, residual }`. Drizzle e Kysely são peers opcionais (o Kysely nunca é importado: o builder chega como argumento do callback); o Prisma não precisa de nenhum, pois o `where` é um objeto simples.

```ts
import { toWhere } from '@the-hades-organization/strig/prisma';

const result = engine.list(ctx, subject, 'document.view', 'document', { layout: ['document', 'project', 'org'] });
const { where, settled, residual } = toWhere(result, {
  kind: 'document',
  id: 'id',
  paths: { project: 'projectId', org: 'project.orgId' }, // caminho com ponto atravessa uma relação to-one
  attrs: { owner: 'ownerId' },
  optionalRelations: ['project'], // só no Prisma: relações que podem faltar
});
const documents = await prisma.document.findMany({ where });
```

```ts
import { toWhere } from '@the-hades-organization/strig/drizzle'; // paths: { project: documents.projectId, ... }
const { where } = toWhere(result, { kind: 'document', id: documents.id, paths: { project: documents.projectId, org: documents.orgId } });
const rows = await db.select().from(documents).where(where);

import { toWhere as toKyselyWhere } from '@the-hades-organization/strig/kysely'; // colunas como texto
const { where: kyselyWhere } = toKyselyWhere(result, { kind: 'document', id: 'id', paths: { project: 'project_id', org: 'org_id' } });
const rows2 = await db.selectFrom('document').selectAll().where(kyselyWhere).execute();
```

- **Falha fechada.** Um kind ou atributo que o filtro lê e o mapa não tem, um nó da expressão sem forma de consulta, um filtro de outro kind que o do mapa: tudo lança `OrmFilterError` (`code`: `UNMAPPED_KIND`, `UNMAPPED_ATTRIBUTE`, `UNSUPPORTED_EXPR`, `UNSUPPORTED_VALUE`, `KIND_MISMATCH`). Nada vira "todas as linhas"; o que é certamente vazio vira uma condição impossível.
- **Um deny alcança só o que nomeia.** Todo teste é verdadeiro ou falso, nunca `NULL`, então `NOT (project_id = 'p2')` mantém as linhas sem projeto, como o `engine.check` faz. No Prisma a negação desce até os campos (`{ OR: [{ projectId: null }, { projectId: { not: 'p2' } }] }`), e uma relação que pode faltar entra em `optionalRelations`; esquecer uma só custa linhas que um deny derrubaria, nunca abre acesso.
- **Resíduo não é permissão.** Uma condição sobre o recurso, um override ou uma estratégia que o banco não resolve fica em `residual`. `where` é o limite superior (toda linha que pode estar permitida) e `settled` o inferior (linhas permitidas seja qual for o resíduo), presente só com resíduo: confira com `engine.check` as linhas de `where` fora de `settled`. Sem resíduo, `where` é exato.
- **Um contrato.** Cada módulo também exporta um objeto (`prisma`, `drizzle`, `kysely`) com `toWhere(filter, mapping)`, tipado sobre o `PermissionId` do `strig-types`.

Os testes de unidade conferem o objeto que cada adapter monta, e um oráculo roda cada cenário (allow por kind, por âncora, por id exato, denies que recortam, uma condição que fica como resíduo) contra o SQLite (Drizzle e Kysely) e um avaliador da forma do Prisma, comparando as linhas com os ids que o `engine.list` resolve. TypeORM, Sequelize e MikroORM ainda não têm adapter; o mapa e o compilador (`bounds`, `Emitter`) são o que um novo reaproveitaria.
