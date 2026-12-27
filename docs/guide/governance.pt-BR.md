# Governança e auditoria

[English](governance.md) · **Português (Brasil)** · [README](../../README.pt-BR.md)

## Governança

`Governance` passa uma mudança de grant por uma lista de invariantes e só devolve o novo conjunto de grants se todos passarem. Persista o resultado no `Ok`; no `Err` vêm as violações.

Daqui em diante, os trechos reaproveitam o `engine`, os `grants` e os sujeitos dos exemplos anteriores; nomes como `actor`, `current` (os grants que você tem hoje) e `request_meta` representam valores seus. O argumento `None` é um `TupleStore` opcional para ReBAC, e `apply_with` é o `apply` com metadados da requisição para a auditoria.

```rust
let governance = Governance::new()
    .with(CatalogConformance)
    .with(RequirePermission::new("org.roles.edit", org_resource.clone()))
    .with(NoSelfManagement)
    .with(NoLockout::new(["org.invite"], members, org_resource))
    .with(Forbid::new(SubjectMatcher::principal(AUTHENTICATED), ["project.delete"]))
    .audited(auditor);

let next = governance.apply_with(&engine, &actor, &current, &Mutation::Add(grant), None, &request_meta)?;
// persista `next`
```

Atribuir ou revogar um papel passa pelos mesmos invariantes e vai para a auditoria como `role_assign` ou `role_revoke`. O conjunto de grants volta igual; o sujeito a persistir vem de `Mutation::subject_after`, para uma mudança aplicada na hora sobre um sujeito que você acabou de ler. A mudança que esperou aprovação não o usa (o sujeito que ela guarda pode estar velho): veja `Approved::role_delta` abaixo.

```rust
let change = Mutation::AssignRole { subject: bob, role: RoleAssignment::in_scope("editor", org) };
governance.apply_with(&engine, &actor, &current, &change, None, &request_meta)?;
let bob = change.subject_after().expect("role change"); // persista os papéis do bob
```

`Forbid` só se aplica a uma atribuição de papel quando ela é para um usuário, e ignora o escopo. Num grant ele recusa o mesmo matcher e também um grant a `any`, ou a um papel quando o sujeito proibido é um principal (ou um papel que é ou herda esse); um grant a uma relação não é coberto. Escreva sua própria regra implementando `Invariant`. A lista de invariantes também pode vir de JSON (`InvariantSpec`).

### Aprovar uma mudança antes de aplicar

Uma mudança que a política marca como dependente de aprovação não é aplicada na hora: espera como pedido pendente, que outro ator aprova ou recusa. A política é por tipo de mudança e diz quem aprova.

```rust
let policy = ApprovalPolicy::new()
    .require(MutationKind::Add, "org.approve", org_resource.clone())
    .require(MutationKind::AssignRole, "org.approve", org_resource);
let store = MemoryPendingStore::new();
let flow = Approvals::new(&governance, &policy, &store);
let review = Review::new(&engine, &current, now, &request_meta);

// Ana propõe; as invariantes julgam e, se aceitam, o pedido fica guardado (expira em uma hora).
let Proposed::Pending(request) = flow.propose(&review, &ana, &Mutation::Add(grant), "req-1", Some(now + 3_600_000))? else {
    unreachable!("a política cobre Add");
};

// Caio aprova: precisa de `org.approve`, não pode ser a Ana, e as invariantes rodam de novo sobre `current`.
let approved = flow.approve(&review, &caio, &request.id)?;
// persista `approved.grants`
```

Uma mudança de papel é julgada contra quem o ator e o sujeito são *agora*, não como o pedido os congelou. Dê ao fluxo uma fonte de sujeitos com `with_subjects(&source)` (serve um closure `Fn(&Subject) -> Result<Subject, String>` sobre onde você guarda os papéis): na aprovação ele relê o ator e o alvo, roda os invariantes sobre eles e devolve `Approved::role_delta`, o único papel dado ou tirado, para aplicar sobre os papéis que você guarda (`RoleDelta::apply_to`) em vez de gravar de volta um sujeito guardado. Sem fonte, ou quando a fonte não lê o sujeito, aprovar uma mudança de papel é recusado com a violação `current_subject` e o pedido segue pendente; mudança de grants não precisa da fonte. `Elevations` e `Recertifications` recebem o mesmo `with_subjects`.

Quem aprova sendo o autor, sem a permissão, ou diante de invariantes que agora recusam recebe `ApprovalError::Refused` e o pedido segue pendente; `reject(&review, &caio, id, "motivo")` fecha com um motivo, e `expire_due(now, &meta)` fecha os que venceram (aprovar um pedido vencido também o fecha). Com auditor na governança, cada passo é um registro (`mutation_propose`, `mutation_approve`, `mutation_reject`, `mutation_expire`; veja [`docs/audit-format.md`](../audit-format.md)), e o registro da aprovação é gravado antes de a mudança ser aplicada. A crate não tem relógio nem banco: passe o instante e serialize as aprovações de um mesmo pedido quando vários processos dividem um store. Fora do escopo: vários aprovadores (quórum) e o autor retirar o próprio pedido.

Em JavaScript o engine julga e audita cada passo e o `Approvals` guarda os pedidos:

```js
import { Approvals, MemoryPendingStore } from '@the-hades-organization/strig/approvals';

const flow = new Approvals(engine, new MemoryPendingStore(), {
  approval: [{ kind: 'add', permission: 'org.approve', resource: orgResource }],
  invariants,
});
const proposed = await flow.propose(ana, { add: grant }, grants, { id: 'req-1', expiresAt: Date.now() + 3_600_000 });
const done = await flow.approve('req-1', caio, grants, { persist: (r) => saveGrants(r.grants) }); // a decisão é registrada e então `persist` roda; se falhar, o pedido volta a pendente
await flow.reject('req-2', caio, 'fora da janela de mudança', grants);
await flow.expire();
```

O `JsonFileStore` guarda os pedidos no mesmo arquivo (`new Approvals(engine, store.pendingStore, options)`, e `store.approvePending(flow, id, approver)` grava as grants e a decisão numa única escrita). Sem regra para o tipo, `propose` aplica a mudança na hora (`applied: true`). Num store seu, implemente `reopen(decided, pending)` e, para o break-glass, `retract(request)`: sem eles, um pedido cujo `persist` falhou fica registrado, sem nada aplicado, e precisa ser feito de novo.

### Ver o impacto de uma mudança antes de aplicar

`Governance::apply` diz se a mudança passa nas invariantes, não o que ela faz com o acesso. `Governance::impact` responde isso sem aplicar nada: julga a mudança como o `apply` (uma mudança recusada devolve as violações), pergunta o mesmo sobre os grants antes e depois e devolve um `Impact`: quem ganha, quem perde, qual permissão, em qual recurso (e campo).

```rust
let options = ImpactOptions::new(ImpactSource::sample(
    SampleSpec::new().subject(bob).resource(project),
)); // ou ImpactSource::derived()
let impact = governance.impact(&engine, &ana, &current, &Mutation::Add(grant), &options)?;
for change in &impact.gained { /* change.subject, change.permission, change.resource */ }
```

As perguntas vêm de uma de duas fontes. A **amostra** é sua: sujeitos × recursos × permissões (e campos); sem recursos ou permissões, valem os que a mudança alcança e toca. A **derivada** usa as consultas reversas (`who_can_on`, `list`, `access_of`), restrita às permissões que a mudança toca, com as que as implicam (`implied_by`) e as que dependem delas (`depends_on`). Um deny que recorta, um override e um campo contam como em `check`. `ImpactOptions` recebe as tuplas, o `env`, os `QueryLimits` e um instante; quando um limite corta, `partial` é `true` e `notes` diz qual, então a ausência na lista não prova nada. O que não se decide (condição ou override que não dá para avaliar) fica em `indeterminate`, nunca em `gained`: só é ganho o que era um deny certo e agora é allow.

`Governance::apply_with_impact` aplica e devolve os grants com o impacto; com auditor em `detailed` ou `forensic`, o registro leva `impact` (contagens e até 10 exemplos, veja [`docs/audit-format.md`](../audit-format.md)). `Approvals::with_impact(&options)` guarda o impacto no pedido pendente ao propor; `approve` recalcula sobre os grants do momento (`Approved::proposed_impact` guarda o primeiro) e `review_impact` mostra os dois ao aprovador, e se diferem, antes de decidir. O store JSON guarda o pedido inteiro, então stores antigos abrem sem mudança.

Em JavaScript, `engine.impact(input)` recebe a entrada do `apply` mais `impact: { source, env, limits }`, o `apply` com `impact` devolve o resultado em `result.impact`, e `Approvals` aceita `impact` nas opções e tem `reviewImpact(id, current)`; o binding Python tem `engine.impact` e `engine.review_impact`, e os de Go e JVM, `Impact`/`ReviewImpact`.

```js
const preview = engine.impact({
  actor: ana, current: grants, mutation: { add: grant },
  impact: { source: { kind: 'sample', subjects: [bob], resources: [project] } },
});
if (preview.ok) console.log(preview.impact.gained, preview.impact.lost, preview.impact.partial);
```

### Elevação temporária e break-glass

Uma elevação é um papel ou uma permissão mantidos por um tempo. Ela anda sobre o fluxo de aprovação: a política diz, por papel ou permissão, quanto pode durar, quem aprova, se a justificativa é obrigatória e se o ator pode tomá-la numa emergência (break-glass).

```rust
let target = ElevationTarget::permission("project.edit", TargetSelector::exact("project", "p1")).scoped(org());
let policy = ElevationPolicy::new().with(
    ElevationRule::new(target.key(), 4 * HOUR, "org.approve", org_resource)
        .requiring_justification()
        .limited_to(TargetSelector::exact("project", "p1"), Some(org())) // o alvo e o escopo mais largos que ela cobre
        .allowing_break_glass(HOUR), // nunca além do máximo da própria regra
);
let flow = Elevations::new(&governance, &policy, &store); // + .with_impact(&options)

// Ana pede; fica à espera de um aprovador.
let Elevated::Pending(request) = flow.request(&review, &ElevationRequest::new("e1", ana, target, 2 * HOUR).justified("incidente 42"), None)? else { unreachable!() };
// Caio aprova: a janela é [aprovação, aprovação + 2h), nunca além do máximo.
let approved = flow.approve(&review, &caio, "e1")?; // persista approved.grants
flow.revoke(&review, &ana, "e1", Some("terminei"))?; // antes do prazo, pelo ator ou por um aprovador
```

- **Aprovação.** `approve` é o `Approvals::approve` com a janela abrindo no instante da aprovação: a elevação vira um grant allow `elevation:<id>` ou uma atribuição de papel com `valid_from` e `valid_until`, e o motor a descarta no instante, sem job. O autor nunca aprova o próprio pedido, as invariantes rodam de novo sobre `current` e o impacto (`with_impact`) fica no pedido, como em qualquer mudança. Uma política que apertou depois do pedido recusa a aprovação que passaria do novo máximo. Prazo além do máximo, justificativa ausente e papel ou permissão que a política não lista são recusados no pedido.
- **Limite.** `limited_to(alvo, escopo)` é o alvo e o escopo mais largos que a regra cobre: um pedido, e a aprovação dele, para algo mais largo é recusado com a violação `elevation_limit`. Um alvo é igual ou mais estreito quando tem o mesmo tipo e, se o limite nomeia um id, o mesmo id; um pedido sem escopo é mais largo que um limite que tem escopo. Regra com break-glass exige o limite e recusa break-glass sem ele; regra sem break-glass segue valendo sem limite.
- **Break-glass.** `ElevationRequest::break_glass()` só vale onde a regra tem `allowing_break_glass` e `limited_to`, com máximo próprio e mais curto e uma justificativa. O ator o aprova sozinho: vale na hora, marcado como `break_glass` e com a revisão `pending`. Exige auditor em `forensic`, e seus registros são gravados com `FailMode::Closed` seja qual for a chamada, a permissão ou o auditor: se o sink falha, a elevação é negada. Outro ator que tenha a permissão de aprovador fecha a revisão com `close_review` (registro `elevation_review`, também forensic e fechado); `pending_reviews()` lista o que está aberto. O ator não fecha a própria.
- **Revogação e renovação.** `revoke` tira o grant ou o papel pela governança e guarda a `Revocation` no pedido. Renovar é um novo pedido; um break-glass não é renovado pelo próprio ator enquanto o anterior para o mesmo alvo está em vigor ou espera a revisão. Uma elevação de papel é retirada do sujeito como ele fica depois da atribuição. `Approvals` recusa um pedido que carrega elevação (`elevation_policy`): decida-o com `Elevations`.
- **Onde fica.** A elevação é o campo `elevation` do `PendingRequest`, então os stores não mudam de esquema. Um pedido já decidido recebe a revogação ou a revisão por `PendingStore::annotate` (a decisão não é tocada); implemente-o no seu store, o padrão recusa. `Elevations::active(now)` lista o que está em vigor.
- **Tempo real.** No `strig-sync`, `hub.elevation_approved(&request, now)` publica o `Change` da elevação e agenda o aviso de expiração em `valid_until` (o mesmo mecanismo das janelas que o `CapabilityCache` acompanha); `hub.elevation_revoked(&request)` publica a revogação.
- **Escolhas a conhecer.** A revogação é julgada pelas invariantes como quem revoga, então uma invariante como `NoSelfManagement` pode recusar a auto-revogação. Um pedido para papel ou permissão que a política não lista é tentativa de escalada: é recusado com a violação `not_in_policy` e auditado (`mutation_propose`, resultado `rejected`, `refusal: not_in_policy` nos metadados) no nível do auditor, sem precisar de regra; um sink que falha em modo `closed` vira recusa por `audit`. Um `revoke` recusado sobre um pedido que não é elevação, não está aprovado, já foi revogado ou já terminou não deixa registro. O `annotate` roda depois de o grant ser aplicado: se falhar, o grant já saiu e o pedido fica sem a marca, então o chamador guarda os grants que recebeu.

Em JavaScript, `Elevations` (`@the-hades-organization/strig/approvals`) guarda os pedidos sobre um `PendingStore` que tenha `annotate` (`MemoryPendingStore` e `JsonFileStore.pendingStore` têm) e chama `engine.elevate(input)`, que também existe em Python (`engine.elevate`) e na ABI Wasm (`elevate`):

```js
const flow = new Elevations(engine, store.pendingStore, {
  elevation: [{ key: { permission: 'project.edit' }, maxDurationMs: 4 * HOUR, approverPermission: 'org.approve', approverResource: orgResource, requireJustification: true, breakGlass: { maxDurationMs: HOUR }, limit: { target: { kind: 'project', id: 'p1' }, scope: org } }],
  invariants,
  audit: { level: 'forensic' },
});
await flow.request({ id: 'e1', actor: ana, target, durationMs: 2 * HOUR, justification: 'incidente 42' }, grants);
await flow.approve('e1', caio, grants, { persist: (r) => saveGrants(r.grants) });
await flow.revoke('e1', ana, grants, { reason: 'terminei', persist: (r) => saveGrants(r.grants) });
await flow.closeReview('e2', caio, 'uso legítimo', grants); // depois de um break-glass
```

### Separação de funções

O catálogo declara o que ninguém acumula e o que ninguém faz duas vezes no mesmo recurso.

```rust
let catalog = Catalog::builder()
    .target_kinds(["org", "payment"])
    .permission(PermissionDef::new("payment.create").targets(["payment"]))
    .permission(PermissionDef::new("payment.approve").targets(["payment"]))
    // estática: ninguém tem os dois papéis dentro da mesma org
    .mutually_exclusive(MutualExclusion::new("payment_duties", ExclusiveKind::Roles, ["maker", "checker"]).per_anchor("org"))
    // dinâmica: quem criou o pagamento não o aprova
    .conflicting_actions(ActionConflict::new("four_eyes", ["payment.create"], ["payment.approve"]))
    .build()?;
let governance = Governance::new().with(SeparationOfDuties::new());
```

**Estática.** Um conjunto `mutually_exclusive` lista papéis ou permissões, com nome e escopo: global, ou
`per_anchor("org")` para conflitar só dentro do mesmo anchor. O invariante `SeparationOfDuties` recusa a mudança que
criaria um acúmulo que não existia, seja qual for o caminho até o membro: papel direto, herdado (`RoleGraph`), grant ou
elevação temporária. A `Violation` nomeia o conjunto e os dois lados. Remover e revogar nunca criam conflito, então um
conjunto já violado sempre pode ser consertado; um `deny` nunca é lido como tirar um membro. `with_subjects` acrescenta
sujeitos contra cujas posses um grant adicionado também é julgado, e `with_source` lê de um `SubjectSource` o usuário que o grant nomeia (com os papéis de agora), recusando o grant se não conseguir; `strict()` recusa um membro de conjunto de permissões para um usuário que ele não consegue ler. O `Impact` lista em `separation` os conflitos que a
mudança criaria, com o invariante ligado ou não, e o `strig lint` aponta os conjuntos já violados (`L009`).

**Dinâmica.** Uma regra `conflicting_actions` diz que quem fez uma ação `first` em um recurso não faz uma ação `then`
nele. O motor avalia em toda decisão, antes dos overrides e sem IO: o histórico é um atributo do recurso (`history` por
padrão, ou o que a regra nomear) ou do `env`, uma lista de entradas `"<permissão>:<ator>"` (`"payment.create:ana"`). A
negação vem como `Reason::Override` de nome `separation:<regra>`. Com `distinct_roles`, a entrada também leva os papéis
com que o autor agiu (`"payment.create:ana|maker"`) e quem tem um deles é recusado também; entrada sem papéis recusa, e
histórico ilegível também: a regra falha fechada. Listagem e consulta reversa nunca deixam a regra abrir nada: para uma
permissão de `then` a resposta continua um resíduo.

No fluxo de aprovação, `Approvals::with_distinct_roles()` também recusa o aprovador que divide um papel com o autor,
além de o autor nunca aprovar o próprio pedido.

Na linguagem de políticas são `mutually_exclusive` e `conflicting_actions` no catálogo e o invariante
`separation_of_duties`; veja [docs/dsl.pt-BR.md](../dsl.pt-BR.md). Uma política que os usa exporta `"schema": 5`.

### Regras declaradas no catálogo

Algumas regras pertencem a uma permissão, então são declaradas no `PermissionDef` dela:

| Flag | Efeito |
|---|---|
| `depends_on` | Ter a permissão exige ter cada uma das listadas no mesmo recurso (conferido por `Prerequisites`). |
| `non_delegable` | Só um gestor a concede, não qualquer um que apenas a tenha. |
| `management_only` | Só pode ser concedida a papéis de gestão. |
| `override_only` | Só vale por um override; um grant comum dela não conta. |

`NoEscalation` impede alguém de conceder o que não tem: grants `allow` e atribuições de papel são recusados a menos que o autor tenha cada permissão que eles conferem, e cada permissão que essas implicam, onde quer que eles valham. Ter `org.roles.edit`, portanto, não serve para dar a alguém um papel mais forte que o seu. Nem um acesso mais longo: quem tem uma permissão só até certa data (a janela do grant ou do papel, ou a validade de uma tupla) só pode concedê-la com um fim que não passe dessa data.

```rust
let catalog = Catalog::builder()
    .target_kind("project")
    .permission(PermissionDef::new("project.view").targets(["project"]))
    .permission(PermissionDef::new("project.edit").targets(["project"]).depends_on(["project.view"]))
    .permission(PermissionDef::new("project.share").targets(["project"]).non_delegable())
    .permission(PermissionDef::new("project.purge").targets(["project"]).override_only())
    .build()?;
let engine = Engine::builder(catalog).build()?;

let governance = Governance::new()
    .with(CatalogConformance)
    .with(Prerequisites)
    .with(NoEscalation::new());

// `lead` só tem `project.edit`, então conceder `project.view` é escalada.
let current = vec![Grant::allow("l", SubjectMatcher::user("lead"), "project.edit", TargetSelector::kind("project"))];
let handout = Mutation::Add(Grant::allow("a", SubjectMatcher::user("ana"), "project.view", TargetSelector::kind("project")));
let refused = governance.apply(&engine, &Subject::user("lead"), &current, &handout, None).unwrap_err();
assert_eq!(refused[0].invariant, "no_escalation");
```

Mais duas ferramentas:

- **Reserva contra lockout.** `NoLockout::with_reserve` diz quem deve assumir uma permissão crítica. Quando uma mudança deixaria essa permissão sem ninguém, a `Violation` traz uma `Suggestion` com a atribuição de papel que resolve. Nada é aplicado; a sugestão também vai para o registro de auditoria.
- **Modelos de papel.** `RoleTemplate::materialize` transforma um modelo em grants comuns. O id e a versão do modelo vão nos metadados da mudança; os grants não guardam vínculo com o modelo.

### Recertificação de acesso

Uma campanha de recertificação (ISO 27001, SOX) faz alguém revisar, antes de um prazo, cada grant e cada atribuição de papel dentro de um escopo, e expira o que ninguém renovou. Ela se apoia nas aprovações, nas janelas de validade, no impacto, na elevação e na separação de funções: nada aqui faz IO, quem chama informa o instante e persiste.

```rust
let spec = CampaignSpec::new("2026-q4", ReviewerRule::permission("org.manage", org_resource), "org.manage", org_resource, due_at, 90 * DAY)
    .scoped(RecertScope::new().anchored(org_anchor).permissions(["project.edit"]))
    .routed(ReviewerRoute::for_role("admin", ReviewerRule::role("ciso")))
    .defaulting_to(DefaultAction::Expire); // ou Flag, ou Escalate (com .escalating_to(regra))
let flow = Recertifications::new(&governance, &store); // + .with_impact(&options)

let campaign = flow.open(&review, &opener, spec, &people)?;       // um item por grant allow e por atribuição de papel no escopo
flow.decide(&review, &bia, "2026-q4", "grant:ana-edit", RecertDecision::Keep, None)?;
let revoked = flow.decide(&review, &bia, "2026-q4", "grant:caio-edit", RecertDecision::Revoke, Some("saiu do time"))?; // persista revoked.grants
flow.decide(&review, &bia, "2026-q4", "grant:dan-edit", RecertDecision::Delegate { to: carl }, Some("o carl é o dono"))?;
let closed = flow.close(&review, &bia, "2026-q4")?; // do prazo em diante: a ação padrão sobre o que ninguém revisou
```

- **Campanha.** O escopo (uma âncora, permissões, papéis, tipos de sujeito), o revisor (quem tem uma permissão sobre um recurso, um papel, ou um sujeito declarado, com `ReviewerRoute` que manda uma permissão ou um papel para outra regra), o prazo, o período em que um item mantido fica certificado e a ação padrão. A abertura é recusada quando quem abre é anônimo, o prazo não está no futuro, o período é zero, o padrão de escalar não tem revisor ou nada cai no escopo. Com `with_impact`, cada item carrega o que revogá-lo tiraria de outros.
- **Decisão.** `Keep` certifica o acesso pelo período (o grant não muda: a certificação é o item). `Revoke` vira uma `Mutation` (`Remove` ou `RevokeRole`) pela governança, com o revisor como ator, então os invariantes e a auditoria valem; persista os `grants` que ela devolve e o `role_delta` (ou os `role_deltas` do `close`), aplicados sobre os papéis que você guarda; com `with_subjects` eles caem nos papéis de agora, nunca nos da abertura. `Delegate` passa o item a quem tem a permissão de revisor, com um motivo. O revisor precisa da permissão da campanha, nunca revisa o próprio acesso e a separação de funções vale para ele: revisor com conflito é recusado. Ninguém decide do prazo em diante.
- **Fechamento.** Do `due_at` em diante, `close` roda a ação padrão sobre os itens que ninguém revisou: `Expire` os revoga pela governança (item que a governança recusa expirar vira `Flagged` com o motivo), `Flag` os deixa marcados e `Escalate` os entrega a outra regra de revisor. Itens marcados e escalados ficam no relatório como `unresolved`. `Campaign::report()` conta a campanha por resultado e por revisor.
- **Auditoria.** A abertura, cada decisão e o fechamento são registros `recert_open`, `recert_decide` e `recert_close`, com campanha, item, decisão e alvo no campo `recert` (ver `docs/audit-format.md`).
- **Onde fica.** `RecertStore` é `MemoryRecertStore`, `PgRecertStore` (`strig-postgres`, a migration 5 cria `strig_recert`) ou `JsonFileStore.recertStore` em JavaScript. Toda escrita leva o `revision` da campanha: escrita velha é recusada, então dois revisores da mesma campanha não se sobrescrevem; um host com vários processos também serializa por campanha antes de aplicar os grants.

Em JavaScript, `Recertifications` (`@the-hades-organization/strig/approvals`) guarda as campanhas num `RecertStore` e chama `engine.recertify(input)`, que também existe em Python (`engine.recertify`) e no ABI Wasm (`recertify`):

```js
const flow = new Recertifications(engine, store.recertStore, { invariants, audit: { level: 'forensic' } });
await flow.open({ id: '2026-q4', reviewer: { kind: 'permission', permission: 'org.manage', resource: orgResource }, reviewerPermission: 'org.manage', reviewerResource: orgResource, dueAt, keepPeriodMs: 90 * DAY, scope: { permissions: ['project.edit'] } }, opener, people, grants);
await flow.decide('2026-q4', 'grant:ana-edit', { action: 'keep' }, bia, grants);
await flow.decide('2026-q4', 'grant:caio-edit', { action: 'revoke' }, bia, grants, { reason: 'saiu do time', persist: (r) => saveGrants(r.grants) });
await flow.close('2026-q4', bia, grants, { persist: (r) => saveGrants(r.grants) }); // do prazo em diante
```

## Auditoria

Com a feature `audit`, toda mudança que passa pela governança vira um `AuditRecord`, aplicada ou recusada. Registre tuplas ReBAC e atribuições de papel com `Auditor::tuple_change` e `Auditor::role_change`. Se o destino falha ao gravar, a governança recusa a mudança com a violação `audit`: sem registro, sem mudança (a menos que você escolha `FailMode::Open`, abaixo).

```rust
let auditor = Arc::new(Auditor::new(AuditLevel::Standard, Arc::new(JsonLinesAudit::new(file))));
```

Os destinos prontos são `MemoryAuditLog` e `JsonLinesAudit`, que escreve em qualquer `io::Write`. Para mandar os registros a um banco, uma fila ou um SIEM, implemente `AuditSink`.

### O que cada nível guarda

Cada nível guarda tudo do nível acima. Os tamanhos são bytes de JSON compacto por linha de JSON Lines, sem compressão nem índices, medidos num registro de referência (`audit::reference_record`): um grant com escopo e condição de duas cláusulas, ids UUID, um autor com dois papéis e três metadados da requisição.

| Nível | Registros de mudança guardam | Bytes | Por 1 milhão |
|---|---|---:|---:|
| `minimal` | Quando, quem, ação, id do objeto, resultado | 175 | 175 MB |
| `standard` | + resumo do grant (permissão, sujeito, alvo, efeito, escopo, se tem condição) e os nomes dos invariantes que recusaram | 388 | 388 MB |
| `detailed` | + o grant inteiro com a condição, o autor completo, as mensagens das violações, os metadados da requisição | 1.097 | 1,10 GB |
| `forensic` | + digest SHA-256 do conjunto de grants antes e depois, e a cadeia de hash | 1.415 | 1,42 GB |

Decisões também podem ser auditadas: `Auditor::decide(&engine, &ctx, &request, &meta)` decide e registra. A decisão de referência (`audit::reference_decision_record`) tem três grants na fonte, um deles com condição, um recurso com três degraus, ids UUID e três metadados.

| Nível | Registros de decisão guardam | Bytes | Por 1 milhão |
|---|---|---:|---:|
| `minimal` | Quando, sujeito, `permission@resource`, permitido ou negado | 285 | 285 MB |
| `standard` | + o motivo (override, grant e degrau que decidiram, ou nenhum grant) e os grants casados | 669 | 669 MB |
| `detailed` | + o sujeito e o recurso completos, os avisos, os metadados da requisição. O bastante para reavaliar a decisão depois | 1.239 | 1,24 GB |
| `forensic` | + o rastro completo de `Engine::explain`, e a cadeia de hash | 3.582 | 3,58 GB |

Para projetar o seu volume, chame `AuditLevel::estimate_bytes(n)` para mudanças e `AuditLevel::estimate_decision_bytes(n)` para decisões; o tamanho forense da decisão cresce com o número de grants que a fonte devolve. Num banco, some o overhead por linha (cerca de 28 bytes no Postgres) e os seus índices.

Os números são conferidos: os testes `estimates_match_reference_records` e `decision_estimates_match_reference_records` falham se um tamanho medido se afastar mais de 10% da tabela, e `cargo run -p strig --example audit_storage` mede de novo.

### Cadeia de hash

No nível `forensic`, cada registro leva o hash do anterior. `audit::verify_chain` detecta um registro editado ou removido (inclusive no começo: o primeiro registro precisa abrir a cadeia, a menos que você confira com uma âncora de início, veja abaixo), e `Auditor::resume_chain` continua a cadeia depois de um reinício.

Os bytes exatos de um registro e o cálculo do hash, com um vetor de teste que outra linguagem consegue reproduzir, estão em [docs/audit-format.md](../audit-format.md) (em inglês). A mesma página explica como pegar só os registros e encadear no seu próprio log, e como ancorar a cabeça da cadeia fora (`Auditor::chain_head`, depois `verify_chain_anchored(&records, start, head)`), que é o que pega registros cortados do fim. Uma trilha que não começa no início da cadeia é conferida com a âncora de início (`verify_chain_anchored(&records, Some(start), head)`, `--anchor-start` no relatório).

### Versão e hash da política nas decisões

Para reavaliar uma decisão guardada contra a política que valia na época, a decisão diz qual política decidiu. Construa o motor para carimbá-la:

```rust
let engine = spec.stamped_builder(Some("2026.11.1"))?.build()?; // hash do spec + sua versão
let decision = engine.decide(&ctx, &request);
decision.policy_hash;    // Some("4815476502ac…"), SHA-256 do JSON canônico do spec
decision.policy_version; // Some("2026.11.1"), o rótulo que você deu, não é interpretado
```

Ou defina um por um com `EngineBuilder::policy_version` e `EngineBuilder::policy_hash`; `EngineSpec::policy_hash()` calcula o hash sem montar um motor, para guardá-lo junto de cada versão da política. O hash cobre o catálogo, os papéis, as relações, a estratégia, os overrides e a profundidade de relações, e muda quando qualquer um deles muda; o mesmo spec dá o mesmo hash em toda plataforma. Não cobre grants, tuplas, invariantes nem as suas funções. Em JavaScript use `new Engine(spec, { policyVersion: '2026.11.1', policyHash: true })` (`decision.policyHash`, `decision.policyVersion`); em Python `Engine(spec, policy_version='2026.11.1', policy_hash=True)`; em Go `NewEngine(spec, WithPolicyVersion("2026.11.1"), WithPolicyHash())`; em Java `new Engine(spec, "2026.11.1", true)`. Sem isso, as decisões não levam carimbo e nada muda.

Do nível `standard` em diante o registro de auditoria de uma decisão leva `policy: { hash, version }` (cada um só quando definido), sob o hash da cadeia, e um registro sem ele mantém a forma canônica: trilhas escritas antes continuam verificando. `strig audit report` lista as políticas encontradas na trilha, com os registros e o período de cada uma. A definição do hash está em [docs/audit-format.md](../audit-format.md).

### Verificável por terceiros

Uma cadeia de hash prova que o log está íntegro para quem tem o log inteiro. Três adições deixam um auditor conferir a trilha sem confiar no host, e nenhuma muda o registro nem o hash dele:

- **Provas Merkle** (`strig::merkle`, feature `audit`): os registros são as folhas de uma árvore RFC 6962 / RFC 9162. `MerkleTree::from_records(&records)` dá a raiz, a prova de inclusão de um registro e a de consistência entre duas cabeças, para entregar um registro ou um trecho ao auditor sem o resto. `verify_inclusion` e `verify_consistency` são puras; em JS, `verifyMerkleInclusion({ record, index, size, proof, root })` e `verifyMerkleConsistency({ first, second, firstRoot, secondRoot, proof })`.
- **Carimbo de tempo RFC 3161** (feature `timestamp`, desligada por padrão; o núcleo sem ela não ganha dependência): `TimestampRequest::for_chain_head(head, nonce)` monta a requisição da cabeça, você a envia a uma TSA, e `timestamp::verify_response` (JS: `verifyTimestamp({ response, head, roots, nonce? })`, sem rede) confere o imprint, o nonce, a política, a assinatura e a cadeia de certificados contra as raízes que **você** fornece. Sem raiz, recusa tudo. Exige também DER estrito, o `signingCertificate` (ESS) nomeando o assinante, `keyCertSign` e `pathLenConstraint` nos emissores (`nameConstraints` são recusados como não suportados) e um assinante com uso estendido de chave crítico só `id-kp-timeStamping`; o relatório de conformidade falha um carimbo anterior ao último registro. `examples/timestamp_http.rs` envia a requisição com `curl`.
- **Relatório de conformidade**: `strig audit report trilha.jsonl --anchor-head <hash> --timestamp head.tsr --root ca.pem [--json]` resume o período, os registros por ação e resultado, as mudanças por ator, as recusas por invariante, as quebras de cadeia, as âncoras e os carimbos, e sai com `1` quando a trilha não está conforme. Os mesmos dados são `strig::audit_report::ConformanceReport`.

A árvore, o carimbo e os vetores de teste, reproduzíveis em outra linguagem, estão em [docs/audit-format.md](../audit-format.md).

### Quando o destino falha

Por padrão, um destino que falha recusa a mudança (`FailMode::Closed`). Com `FailMode::Open` a mudança segue e o registro espera numa fila de retentativa em memória, em ordem, com capacidade e backoff configuráveis (`RetryPolicy`); `AuditStatus::Pending` diz que está esperando e `Auditor::stats()` conta o que espera ou foi descartado. O modo vem da chamada (`governance.at(now).fail_mode(..)`, `Auditor::grant_mutation_with`), da permissão (`with_permission_fail_mode`) ou do padrão do auditor (`with_fail_mode`), nessa ordem de precedência.

```rust
let auditor = Auditor::new(AuditLevel::Forensic, sink)
    .with_fail_mode(FailMode::Closed)
    .with_permission_fail_mode("report.view", FailMode::Open)
    .with_retry(RetryPolicy::default().with_capacity(500))
    .with_redactor(mask_attributes(["ip", "email"], "[redacted]"));
```

`with_redactor` mascara atributos antes de o registro ser hasheado e gravado, então o hash cobre a versão mascarada.

Em JS o destino é uma função síncrona; um `throw` é falha do destino, e devolver uma Promise (uma função `async`) também: uma gravação ainda pendente não conta como feita, então o modo `closed` recusa a mudança. Grave de forma síncrona, ou enfileire o registro por conta própria e faça o destino falhar quando a fila encher:

```js
const engine = new Engine(spec, {
  auditSink: (record) => log.append(record),
  auditPolicy: { failMode: 'closed', permissions: { 'report.view': 'open' }, capacity: 500 },
  onAuditDrop: (record) => spill.write(record),
});
const out = engine.apply({ actor, current, mutation, audit: { level: 'forensic', prevHash, failMode: 'open' } });
out.auditStatus;                 // 'written' | 'pending' | 'dropped'
engine.flushAudit();             // tenta a fila de novo e devolve { pending, writtenLate, dropped, failures, nextRetryAt }
verifyAuditChain(records, { start, head }); // { ok: true, head } ou { ok: false, code }
```
