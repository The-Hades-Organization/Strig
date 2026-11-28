//! Approval, recertification and elevation resolve the subjects as they are now, and elevation rules
//! limit what they cover.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use strig::audit::{AuditLevel, Auditor, MemoryAuditLog};
use strig::{
    Anchor, ApprovalError, ApprovalPolicy, Approvals, Attributes, Campaign, CampaignSpec, Catalog, CatalogConformance,
    Context, DefaultAction, Elevated, ElevationPolicy, ElevationRequest, ElevationRule, ElevationTarget, Elevations,
    Engine, ExclusiveKind, Governance, Grant, MemoryPendingStore, MemoryRecertStore, Mutation, MutationKind,
    MutualExclusion, NoEscalation, PermissionDef, Proposed, RecertDecision, RecertScope, Recertifications, Request,
    Resource, Review, ReviewerRule, RoleAssignment, SeparationOfDuties, Subject, SubjectMatcher, TargetSelector,
};

const T0: u64 = 1_000_000;
const HOUR: u64 = 3_600_000;

fn engine() -> Engine {
    let catalog = Catalog::builder()
        .target_kinds(["project"])
        .broad_target("org")
        .permission(PermissionDef::new("project.edit").targets(["project"]))
        .permission(PermissionDef::new("org.manage").targets(["org"]))
        .mutually_exclusive(MutualExclusion::new(
            "duties_roles",
            ExclusiveKind::Roles,
            ["maker", "checker"],
        ))
        .build()
        .expect("catalog");
    Engine::builder(catalog).build().expect("engine")
}

fn org() -> Anchor {
    Anchor::new("org", "o1")
}

fn project(id: &str, org: &str) -> Resource {
    Resource::new("project", id).within("org", org)
}

fn boss_grant() -> Grant {
    Grant::allow(
        "boss-manage",
        SubjectMatcher::role("boss"),
        "org.manage",
        TargetSelector::exact("org", "o1"),
    )
}

fn bia() -> Subject {
    Subject::user("bia").with_role_in("boss", org())
}

fn allowed(engine: &Engine, grants: &[Grant], who: &Subject, key: &str, on: &Resource) -> bool {
    engine.check(&Context::new(&grants).at(T0 + 1), &Request::new(who, key, on))
}

fn invariants(error: &ApprovalError) -> Vec<String> {
    match error {
        ApprovalError::Refused(v) => v.iter().map(|v| v.invariant.clone()).collect(),
        other => panic!("expected a refusal, got {other:?}"),
    }
}

fn role_names(subject: &Subject) -> Vec<String> {
    subject.roles.iter().map(|r| r.role.clone()).collect()
}

/// The roles the host stores, which the flows read through a `SubjectSource`.
#[derive(Default)]
struct Host(Mutex<BTreeMap<String, Subject>>);

impl Host {
    fn with(subjects: impl IntoIterator<Item = Subject>) -> Self {
        Self(Mutex::new(
            subjects
                .into_iter()
                .map(|s| (s.id.clone().expect("identified"), s))
                .collect(),
        ))
    }

    fn read(&self, subject: &Subject) -> Result<Subject, String> {
        let id = subject.id.clone().ok_or("no id")?;
        self.0
            .lock()
            .unwrap()
            .get(&id)
            .cloned()
            .ok_or_else(|| format!("{id} is unknown"))
    }

    fn set(&self, subject: Subject) {
        self.0.lock().unwrap().insert(subject.id.clone().unwrap(), subject);
    }

    fn roles_of(&self, id: &str) -> Vec<String> {
        self.0.lock().unwrap().get(id).map(role_names).unwrap_or_default()
    }
}

fn approve_role_policy() -> ApprovalPolicy {
    ApprovalPolicy::new().require(MutationKind::AssignRole, "org.manage", project("p1", "o1"))
}

#[test]
fn approving_a_role_change_applies_the_delta_over_the_roles_held_now() {
    let (engine, grants, meta) = (engine(), vec![boss_grant()], Attributes::new());
    let gov = Governance::new();
    let (policy, store) = (approve_role_policy(), MemoryPendingStore::new());
    let host = Host::with([Subject::user("ana"), Subject::user("bob").with_role_in("admin", org())]);
    let source = |s: &Subject| host.read(s);
    let flow = Approvals::new(&gov, &policy, &store).with_subjects(&source);

    let ask = Mutation::AssignRole {
        subject: host.read(&Subject::user("bob")).unwrap(),
        role: RoleAssignment::in_scope("viewer", org()),
    };
    let review = |now| Review::new(&engine, &grants, now, &meta);
    assert!(matches!(
        flow.propose(&review(T0), &Subject::user("ana"), &ask, "q1", None),
        Ok(Proposed::Pending(_))
    ));

    // The host takes `admin` away before the request is decided.
    host.set(Subject::user("bob"));
    let approved = flow.approve(&review(T0 + 100), &bia(), "q1").unwrap();

    let delta = approved.role_delta.expect("a role change comes back as a delta");
    let after = delta.applied_to(&host.read(&Subject::user("bob")).unwrap());
    assert_eq!(role_names(&after), ["viewer"], "the revoked role stays revoked");
}

#[test]
fn a_role_change_is_not_approved_without_a_source_of_subjects() {
    let (engine, grants, meta) = (engine(), vec![boss_grant()], Attributes::new());
    let gov = Governance::new();
    let (policy, store) = (approve_role_policy(), MemoryPendingStore::new());
    let flow = Approvals::new(&gov, &policy, &store);
    let ask = Mutation::AssignRole {
        subject: Subject::user("bob"),
        role: RoleAssignment::new("viewer"),
    };
    let review = |now| Review::new(&engine, &grants, now, &meta);
    flow.propose(&review(T0), &Subject::user("ana"), &ask, "q1", None)
        .unwrap();

    let error = flow.approve(&review(T0 + 1), &bia(), "q1").unwrap_err();
    assert_eq!(invariants(&error), ["current_subject"]);
    assert_eq!(flow.pending(T0 + 1).unwrap().len(), 1, "the request stays pending");
}

#[test]
fn an_unreadable_subject_refuses_the_approval() {
    let (engine, grants, meta) = (engine(), vec![boss_grant()], Attributes::new());
    let gov = Governance::new();
    let (policy, store) = (approve_role_policy(), MemoryPendingStore::new());
    let host = Host::with([Subject::user("ana")]);
    let source = |s: &Subject| host.read(s);
    let flow = Approvals::new(&gov, &policy, &store).with_subjects(&source);
    let ask = Mutation::AssignRole {
        subject: Subject::user("bob"),
        role: RoleAssignment::new("viewer"),
    };
    let review = |now| Review::new(&engine, &grants, now, &meta);
    flow.propose(&review(T0), &Subject::user("ana"), &ask, "q1", None)
        .unwrap();

    let error = flow.approve(&review(T0 + 1), &bia(), "q1").unwrap_err();
    assert_eq!(invariants(&error), ["current_subject"]);
}

#[test]
fn two_pending_role_changes_meet_the_separation_rules_when_approved() {
    let (engine, grants, meta) = (engine(), vec![boss_grant()], Attributes::new());
    let gov = Governance::new().with(SeparationOfDuties::new());
    let (policy, store) = (approve_role_policy(), MemoryPendingStore::new());
    let host = Host::with([Subject::user("ana"), Subject::user("dan")]);
    let source = |s: &Subject| host.read(s);
    let flow = Approvals::new(&gov, &policy, &store).with_subjects(&source);
    let assign = |role: &str| Mutation::AssignRole {
        subject: Subject::user("dan"),
        role: RoleAssignment::new(role),
    };
    let review = |now| Review::new(&engine, &grants, now, &meta);
    let ana = Subject::user("ana");
    flow.propose(&review(T0), &ana, &assign("maker"), "m1", None).unwrap();
    flow.propose(&review(T0), &ana, &assign("checker"), "c1", None).unwrap();

    let first = flow.approve(&review(T0 + 1), &bia(), "m1").unwrap();
    let delta = first.role_delta.unwrap();
    host.set(delta.applied_to(&host.read(&Subject::user("dan")).unwrap()));
    assert_eq!(host.roles_of("dan"), ["maker"]);

    let second = flow.approve(&review(T0 + 2), &bia(), "c1").unwrap_err();
    assert!(!invariants(&second).is_empty());
    assert_eq!(host.roles_of("dan"), ["maker"]);
}

#[test]
fn a_demoted_author_is_judged_with_the_roles_held_now() {
    let engine = engine();
    let editor = Grant::allow(
        "editor-edit",
        SubjectMatcher::role("editor"),
        "project.edit",
        TargetSelector::kind("project"),
    )
    .scoped(org());
    let grants = vec![boss_grant(), editor];
    let meta = Attributes::new();
    let gov = Governance::new().with(NoEscalation::new());
    let policy = ApprovalPolicy::new().require(MutationKind::Add, "org.manage", project("p1", "o1"));
    let store = MemoryPendingStore::new();
    let host = Host::with([Subject::user("ana").with_role_in("editor", org())]);
    let source = |s: &Subject| host.read(s);
    let flow = Approvals::new(&gov, &policy, &store).with_subjects(&source);
    let handout = Mutation::Add(
        Grant::allow(
            "carl-edit",
            SubjectMatcher::user("carl"),
            "project.edit",
            TargetSelector::kind("project"),
        )
        .scoped(org()),
    );
    let review = |now| Review::new(&engine, &grants, now, &meta);
    let ana = host.read(&Subject::user("ana")).unwrap();
    flow.propose(&review(T0), &ana, &handout, "h1", None).unwrap();

    host.set(Subject::user("ana"));
    let error = flow.approve(&review(T0 + 1), &bia(), "h1").unwrap_err();
    assert!(!invariants(&error).is_empty());
    assert_eq!(flow.pending(T0 + 1).unwrap().len(), 1);
}

#[test]
fn a_grant_change_needs_no_source() {
    let (engine, grants, meta) = (engine(), vec![boss_grant()], Attributes::new());
    let gov = Governance::new();
    let policy = ApprovalPolicy::new().require(MutationKind::Add, "org.manage", project("p1", "o1"));
    let store = MemoryPendingStore::new();
    let flow = Approvals::new(&gov, &policy, &store);
    let handout = Mutation::Add(Grant::allow(
        "carl-edit",
        SubjectMatcher::user("carl"),
        "project.edit",
        TargetSelector::kind("project"),
    ));
    let review = |now| Review::new(&engine, &grants, now, &meta);
    flow.propose(&review(T0), &Subject::user("ana"), &handout, "h1", None)
        .unwrap();
    let approved = flow.approve(&review(T0 + 1), &bia(), "h1").unwrap();
    assert!(approved.role_delta.is_none());
    assert_eq!(approved.grants.len(), 2);
}

fn expire_spec(due: u64, roles: &[&str], action: DefaultAction) -> CampaignSpec {
    CampaignSpec::new(
        "c1",
        ReviewerRule::permission("org.manage", project("p1", "o1")),
        "org.manage",
        project("p1", "o1"),
        due,
        HOUR,
    )
    .scoped(RecertScope::new().roles(roles.iter().copied()))
    .defaulting_to(action)
}

fn open_with(
    flow: &Recertifications<'_>,
    engine: &Engine,
    grants: &[Grant],
    spec: CampaignSpec,
    subject: &Subject,
) -> Campaign {
    let meta = Attributes::new();
    flow.open(
        &Review::new(engine, grants, T0, &meta),
        &bia(),
        spec,
        std::slice::from_ref(subject),
    )
    .unwrap()
}

#[test]
fn closing_takes_every_expired_role_from_the_subject() {
    let (engine, grants, meta) = (engine(), vec![boss_grant()], Attributes::new());
    let gov = Governance::new();
    let store = MemoryRecertStore::new();
    let dan = Subject::user("dan")
        .with_role_in("auditor", org())
        .with_role_in("treasurer", org());
    let host = Host::with([dan.clone()]);
    let source = |s: &Subject| host.read(s);
    let flow = Recertifications::new(&gov, &store).with_subjects(&source);
    let due = T0 + 10_000;
    open_with(
        &flow,
        &engine,
        &grants,
        expire_spec(due, &["auditor", "treasurer"], DefaultAction::Expire),
        &dan,
    );

    let closed = flow
        .close(&Review::new(&engine, &grants, due, &meta), &bia(), "c1")
        .unwrap();
    assert_eq!(closed.report.expired, 2);
    assert_eq!(closed.revoked_roles.len(), 1, "one subject to write");
    assert!(
        closed.revoked_roles[0].roles.is_empty(),
        "nothing is left to write back"
    );
    assert_eq!(closed.role_deltas.len(), 2);
    let mut stored = host.read(&dan).unwrap();
    for delta in &closed.role_deltas {
        delta.apply_to(&mut stored.roles);
    }
    assert!(stored.roles.is_empty());
}

#[test]
fn closing_without_a_source_still_accumulates_per_subject() {
    let (engine, grants, meta) = (engine(), vec![boss_grant()], Attributes::new());
    let gov = Governance::new();
    let store = MemoryRecertStore::new();
    let dan = Subject::user("dan")
        .with_role_in("auditor", org())
        .with_role_in("treasurer", org());
    let flow = Recertifications::new(&gov, &store);
    let due = T0 + 10_000;
    open_with(
        &flow,
        &engine,
        &grants,
        expire_spec(due, &["auditor", "treasurer"], DefaultAction::Expire),
        &dan,
    );

    let closed = flow
        .close(&Review::new(&engine, &grants, due, &meta), &bia(), "c1")
        .unwrap();
    assert_eq!(closed.report.expired, 2);
    assert_eq!(closed.revoked_roles.len(), 1);
    assert!(closed.revoked_roles[0].roles.is_empty());
}

#[test]
fn revoking_a_role_keeps_the_roles_held_now() {
    let (engine, grants, meta) = (engine(), vec![boss_grant()], Attributes::new());
    let gov = Governance::new();
    let store = MemoryRecertStore::new();
    let bob = Subject::user("bob")
        .with_role_in("admin", org())
        .with_role_in("viewer", org());
    let host = Host::with([bob.clone()]);
    let source = |s: &Subject| host.read(s);
    let flow = Recertifications::new(&gov, &store).with_subjects(&source);
    open_with(
        &flow,
        &engine,
        &grants,
        expire_spec(T0 + 10_000, &["viewer"], DefaultAction::Flag),
        &bob,
    );

    // After the campaign opened, the host took `admin` from bob and gave `editor`.
    host.set(
        Subject::user("bob")
            .with_role_in("viewer", org())
            .with_role_in("editor", org()),
    );
    let decided = flow
        .decide(
            &Review::new(&engine, &grants, T0 + 5, &meta),
            &bia(),
            "c1",
            "role:viewer#org:o1@bob",
            RecertDecision::Revoke,
            Some("left the team"),
        )
        .unwrap();
    assert_eq!(role_names(&decided.revoked_role.unwrap()), ["editor"]);
    assert_eq!(decided.role_delta.unwrap().role.role, "viewer");
}

fn project_edit() -> ElevationTarget {
    ElevationTarget::permission("project.edit", TargetSelector::exact("project", "p1")).scoped(org())
}

fn forensic() -> Governance {
    let auditor = Auditor::new(AuditLevel::Forensic, Arc::new(MemoryAuditLog::new()));
    Governance::new().with(CatalogConformance).audited(Arc::new(auditor))
}

fn limited_rule() -> ElevationRule {
    ElevationRule::new(project_edit().key(), 4 * HOUR, "org.manage", project("p1", "o1"))
        .requiring_justification()
        .allowing_break_glass(HOUR)
        .limited_to(TargetSelector::exact("project", "p1"), Some(org()))
}

fn break_glass(id: &str, target: ElevationTarget) -> ElevationRequest {
    ElevationRequest::new(id, Subject::user("ana"), target, HOUR)
        .justified("incident")
        .break_glass()
}

fn elevation_invariants(result: Result<Elevated, ApprovalError>) -> Vec<String> {
    match result {
        Err(error) => invariants(&error),
        Ok(other) => panic!("expected a refusal, got {other:?}"),
    }
}

#[test]
fn break_glass_stays_inside_the_target_and_scope_the_rule_limits() {
    let (engine, grants, meta) = (engine(), vec![boss_grant()], Attributes::new());
    let gov = forensic();
    let policy = ElevationPolicy::new().with(limited_rule());
    let store = MemoryPendingStore::new();
    let flow = Elevations::new(&gov, &policy, &store);
    let review = |now| Review::new(&engine, &grants, now, &meta);

    let whole_kind = ElevationTarget::permission("project.edit", TargetSelector::kind("project"));
    assert_eq!(
        elevation_invariants(flow.request(&review(T0), &break_glass("w1", whole_kind), None)),
        ["elevation_limit"]
    );
    let other_org = ElevationTarget::permission("project.edit", TargetSelector::exact("project", "p1"))
        .scoped(Anchor::new("org", "o2"));
    assert_eq!(
        elevation_invariants(flow.request(&review(T0), &break_glass("w2", other_org), None)),
        ["elevation_limit"]
    );
    let no_scope = ElevationTarget::permission("project.edit", TargetSelector::exact("project", "p1"));
    assert_eq!(
        elevation_invariants(flow.request(&review(T0), &break_glass("w3", no_scope), None)),
        ["elevation_limit"]
    );
    let other_project =
        ElevationTarget::permission("project.edit", TargetSelector::exact("project", "p2")).scoped(org());
    assert_eq!(
        elevation_invariants(flow.request(&review(T0), &break_glass("w4", other_project), None)),
        ["elevation_limit"]
    );

    let Ok(Elevated::Active(approved)) = flow.request(&review(T0), &break_glass("ok", project_edit()), None) else {
        panic!("the narrow request is applied")
    };
    let ana = Subject::user("ana");
    assert!(allowed(
        &engine,
        &approved.grants,
        &ana,
        "project.edit",
        &project("p1", "o1")
    ));
    assert!(!allowed(
        &engine,
        &approved.grants,
        &ana,
        "project.edit",
        &project("p2", "o2")
    ));
}

#[test]
fn a_rule_with_break_glass_and_no_limit_refuses_break_glass() {
    let (engine, grants, meta) = (engine(), vec![boss_grant()], Attributes::new());
    let gov = forensic();
    let bare = ElevationRule::new(project_edit().key(), 4 * HOUR, "org.manage", project("p1", "o1"))
        .requiring_justification()
        .allowing_break_glass(HOUR);
    let policy = ElevationPolicy::new().with(bare);
    let store = MemoryPendingStore::new();
    let flow = Elevations::new(&gov, &policy, &store);
    let review = |now| Review::new(&engine, &grants, now, &meta);

    assert_eq!(
        elevation_invariants(flow.request(&review(T0), &break_glass("b1", project_edit()), None)),
        ["elevation_limit"]
    );
    // The same rule still serves the ordinary request.
    let ask = ElevationRequest::new("n1", Subject::user("ana"), project_edit(), HOUR).justified("incident");
    assert!(matches!(
        flow.request(&review(T0), &ask, None),
        Ok(Elevated::Pending(_))
    ));
}

#[test]
fn an_ordinary_request_beyond_the_limit_is_refused_and_so_is_its_approval() {
    let (engine, grants, meta) = (engine(), vec![boss_grant()], Attributes::new());
    let gov = forensic();
    let wide = ElevationTarget::permission("project.edit", TargetSelector::kind("project"));
    let loose = ElevationPolicy::new().with(ElevationRule::new(
        wide.key(),
        4 * HOUR,
        "org.manage",
        project("p1", "o1"),
    ));
    let tight = ElevationPolicy::new().with(
        ElevationRule::new(wide.key(), 4 * HOUR, "org.manage", project("p1", "o1"))
            .limited_to(TargetSelector::exact("project", "p1"), Some(org())),
    );
    let store = MemoryPendingStore::new();
    let review = |now| Review::new(&engine, &grants, now, &meta);
    let ask = ElevationRequest::new("e1", Subject::user("ana"), wide.clone(), HOUR);

    // Asked while the rule was loose; the rule is narrowed before an approver decides.
    Elevations::new(&gov, &loose, &store)
        .request(&review(T0), &ask, None)
        .unwrap();
    let error = Elevations::new(&gov, &tight, &store)
        .approve(&review(T0 + 1), &bia(), "e1")
        .unwrap_err();
    assert_eq!(invariants(&error), ["elevation_limit"]);

    let refused = Elevations::new(&gov, &tight, &MemoryPendingStore::new()).request(
        &review(T0),
        &ElevationRequest::new("e2", Subject::user("ana"), wide, HOUR),
        None,
    );
    assert_eq!(elevation_invariants(refused), ["elevation_limit"]);
}
