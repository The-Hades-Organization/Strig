//! A grant is judged for who it reaches: `Forbid` through other matchers, `NoEscalation` on an instance
//! named `*`, and `SeparationOfDuties` for the roles of the user a grant names.

use strig::{
    Anchor, Catalog, Engine, ExclusiveKind, Forbid, Governance, Grant, Mutation, MutualExclusion, NoEscalation,
    PermissionDef, RoleGraph, SeparationOfDuties, Subject, SubjectMatcher, TargetSelector, Violation,
};

fn engine() -> Engine {
    let catalog = Catalog::builder()
        .target_kinds(["org", "project", "payment"])
        .permission(PermissionDef::new("project.manage").targets(["project"]))
        .permission(PermissionDef::new("project.delete").targets(["project"]))
        .permission(PermissionDef::new("payment.create").targets(["payment"]))
        .permission(PermissionDef::new("payment.approve").targets(["payment"]))
        .mutually_exclusive(MutualExclusion::new(
            "create_or_approve",
            ExclusiveKind::Permissions,
            ["payment.create", "payment.approve"],
        ))
        .build()
        .expect("catalog");
    let roles = RoleGraph::builder().inherit("admin", "member").build().expect("roles");
    Engine::builder(catalog).roles(roles).build().expect("engine")
}

fn refused(result: Result<Vec<Grant>, Vec<Violation>>) -> String {
    result.expect_err("refused").remove(0).invariant
}

fn projects() -> TargetSelector {
    TargetSelector::kind("project")
}

fn payments() -> TargetSelector {
    TargetSelector::kind("payment")
}

#[test]
fn a_forbid_also_covers_a_grant_to_any_or_to_a_role() {
    let engine = engine();
    let governance = Governance::new().with(Forbid::new(
        SubjectMatcher::principal("authenticated"),
        ["project.delete"],
    ));
    let actor = Subject::user("ana");
    let add = |matcher: SubjectMatcher| Mutation::Add(Grant::allow("g", matcher, "project.delete", projects()));

    assert_eq!(
        refused(governance.apply(
            &engine,
            &actor,
            &[],
            &add(SubjectMatcher::principal("authenticated")),
            None
        )),
        "forbid"
    );
    assert_eq!(
        refused(governance.apply(&engine, &actor, &[], &add(SubjectMatcher::Any), None)),
        "forbid"
    );
    assert_eq!(
        refused(governance.apply(&engine, &actor, &[], &add(SubjectMatcher::role("member")), None)),
        "forbid"
    );
    governance
        .apply(&engine, &actor, &[], &add(SubjectMatcher::user("bob")), None)
        .expect("a named user is not the forbidden principal");
}

#[test]
fn a_forbid_on_a_role_covers_the_roles_it_inherits() {
    let engine = engine();
    let governance = Governance::new().with(Forbid::new(SubjectMatcher::role("admin"), ["project.delete"]));
    let actor = Subject::user("ana");
    let add = |matcher: SubjectMatcher| Mutation::Add(Grant::allow("g", matcher, "project.delete", projects()));

    assert_eq!(
        refused(governance.apply(&engine, &actor, &[], &add(SubjectMatcher::role("member")), None)),
        "forbid"
    );
    governance
        .apply(&engine, &actor, &[], &add(SubjectMatcher::role("viewer")), None)
        .expect("an unrelated role");
}

#[test]
fn no_escalation_does_not_take_an_instance_named_star_for_every_instance() {
    let engine = engine();
    let governance = Governance::new().with(NoEscalation::new());
    let mallory = Subject::user("mallory");
    let star = vec![Grant::allow(
        "m",
        SubjectMatcher::user("mallory"),
        "project.manage",
        TargetSelector::exact("project", "*"),
    )];
    let everywhere = Mutation::Add(Grant::allow(
        "e",
        SubjectMatcher::user("eve"),
        "project.manage",
        projects(),
    ));
    assert_eq!(
        refused(governance.apply(&engine, &mallory, &star, &everywhere, None)),
        "no_escalation"
    );

    let wide = vec![Grant::allow(
        "m",
        SubjectMatcher::user("mallory"),
        "project.manage",
        projects(),
    )];
    governance
        .apply(&engine, &mallory, &wide, &everywhere, None)
        .expect("holding every instance may hand out every instance");
}

fn bob_with_maker() -> Subject {
    Subject::user("bob").with_role_in("maker", Anchor::new("org", "o1"))
}

fn maker_grants() -> Vec<Grant> {
    vec![Grant::allow(
        "maker-create",
        SubjectMatcher::role("maker"),
        "payment.create",
        payments(),
    )]
}

fn approve_for_bob() -> Mutation {
    Mutation::Add(Grant::allow(
        "a",
        SubjectMatcher::user("bob"),
        "payment.approve",
        payments(),
    ))
}

#[test]
fn a_grant_to_a_user_is_judged_with_the_roles_the_source_reads() {
    let engine = engine();
    let actor = Subject::user("ana");
    let plain = Governance::new().with(SeparationOfDuties::new());
    plain
        .apply(&engine, &actor, &maker_grants(), &approve_for_bob(), None)
        .expect("without roles the user cannot be judged");

    let source = |s: &Subject| -> Result<Subject, String> {
        assert_eq!(s.id.as_deref(), Some("bob"));
        Ok(bob_with_maker())
    };
    let with_source = Governance::new().with(SeparationOfDuties::new().with_source(source));
    assert_eq!(
        refused(with_source.apply(&engine, &actor, &maker_grants(), &approve_for_bob(), None)),
        "separation_of_duties"
    );
}

#[test]
fn a_source_that_fails_refuses_the_grant() {
    let engine = engine();
    let down = |_: &Subject| -> Result<Subject, String> { Err("unavailable".into()) };
    let governance = Governance::new().with(SeparationOfDuties::new().with_source(down));
    assert_eq!(
        refused(governance.apply(
            &engine,
            &Subject::user("ana"),
            &maker_grants(),
            &approve_for_bob(),
            None
        )),
        "separation_of_duties"
    );
}

#[test]
fn strict_refuses_a_set_member_for_a_user_it_cannot_read() {
    let engine = engine();
    let actor = Subject::user("ana");
    let strict = Governance::new().with(SeparationOfDuties::new().strict());
    assert_eq!(
        refused(strict.apply(&engine, &actor, &maker_grants(), &approve_for_bob(), None)),
        "separation_of_duties"
    );
    let known = Governance::new().with(SeparationOfDuties::new().strict().with_subjects([Subject::user("bob")]));
    known
        .apply(&engine, &actor, &maker_grants(), &approve_for_bob(), None)
        .expect("a known user with no roles");
    let unrelated = Mutation::Add(Grant::allow(
        "v",
        SubjectMatcher::user("bob"),
        "project.manage",
        projects(),
    ));
    strict
        .apply(&engine, &actor, &maker_grants(), &unrelated, None)
        .expect("not a member of any set");
}
