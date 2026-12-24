//! `NoEscalation`: conditions, implied permissions and lifting a `deny` count as handing out access.

use strig::{
    Catalog, Condition, Engine, Governance, Grant, Mutation, NoEscalation, Operand, PermissionDef, RoleAssignment,
    Subject, SubjectMatcher, TargetSelector, Violation,
};

fn engine() -> Engine {
    let catalog = Catalog::builder()
        .target_kind("project")
        .permission(PermissionDef::new("project.view").targets(["project"]))
        .permission(PermissionDef::new("project.edit").targets(["project"]))
        .permission(PermissionDef::new("project.manage").targets(["project"]))
        .permission(
            PermissionDef::new("project.delete")
                .targets(["project"])
                .implied_by(["project.manage"]),
        )
        .build()
        .expect("catalog");
    Engine::builder(catalog).build().expect("engine")
}

fn on_projects() -> TargetSelector {
    TargetSelector::kind("project")
}

fn allow(id: &str, user: &str, key: &str) -> Grant {
    Grant::allow(id, SubjectMatcher::user(user), key, on_projects())
}

fn deny(id: &str, user: &str, key: &str) -> Grant {
    Grant::deny(id, SubjectMatcher::user(user), key, on_projects())
}

fn role(name: &str) -> RoleAssignment {
    RoleAssignment::new(name)
}

fn in_finance() -> Condition {
    Condition::eq(Operand::attr("subject.dept"), Operand::lit("fin"))
}

fn refused(result: Result<Vec<Grant>, Vec<Violation>>) -> String {
    result.expect_err("refused").remove(0).invariant
}

fn governance() -> Governance {
    Governance::new().with(NoEscalation::new())
}

fn lead() -> Subject {
    Subject::user("lead").with_attr("dept", "fin")
}

#[test]
fn a_conditional_holder_cannot_hand_out_the_permission_without_the_condition() {
    let engine = engine();
    let grants = vec![allow("l", "lead", "project.edit").when(in_finance())];

    let bare = Mutation::Add(allow("a", "ana", "project.edit"));
    assert_eq!(
        refused(governance().apply(&engine, &lead(), &grants, &bare, None)),
        "no_escalation"
    );

    let other = Condition::eq(Operand::attr("subject.dept"), Operand::lit("hr"));
    let unrelated = Mutation::Add(allow("a", "ana", "project.edit").when(other.clone()));
    assert_eq!(
        refused(governance().apply(&engine, &lead(), &grants, &unrelated, None)),
        "no_escalation"
    );

    let same = Mutation::Add(allow("a", "ana", "project.edit").when(in_finance()));
    governance()
        .apply(&engine, &lead(), &grants, &same, None)
        .expect("same condition");

    let narrower = Mutation::Add(allow("a", "ana", "project.edit").when(Condition::all([other, in_finance()])));
    governance()
        .apply(&engine, &lead(), &grants, &narrower, None)
        .expect("the condition is among the terms of an all");
}

#[test]
fn an_unconditional_holder_hands_out_with_or_without_condition() {
    let engine = engine();
    let grants = vec![
        allow("l", "lead", "project.edit").when(in_finance()),
        allow("u", "lead", "project.edit"),
    ];
    let bare = Mutation::Add(allow("a", "ana", "project.edit"));
    governance()
        .apply(&engine, &lead(), &grants, &bare, None)
        .expect("one unconditional grant is enough");
}

#[test]
fn a_conditional_role_must_keep_its_condition_when_the_actor_is_conditional() {
    let engine = engine();
    let grants = vec![
        allow("l", "lead", "project.edit").when(in_finance()),
        Grant::allow("r", SubjectMatcher::role("editors"), "project.edit", on_projects()),
    ];
    let assign = Mutation::AssignRole {
        subject: Subject::user("ana"),
        role: role("editors"),
    };
    assert_eq!(
        refused(governance().apply(&engine, &lead(), &grants, &assign, None)),
        "no_escalation"
    );
}

#[test]
fn every_implied_permission_must_be_held_not_only_the_one_named() {
    let engine = engine();
    // `delete` is implied by `manage`; the lead holds `manage` but has a `deny` on `delete`.
    let grants = vec![
        allow("m", "lead", "project.manage"),
        deny("d", "lead", "project.delete"),
    ];
    let lead = Subject::user("lead");
    let manage = Mutation::Add(allow("a", "ana", "project.manage"));
    assert_eq!(
        refused(governance().apply(&engine, &lead, &grants, &manage, None)),
        "no_escalation"
    );

    let clean = vec![allow("m", "lead", "project.manage")];
    governance()
        .apply(&engine, &lead, &clean, &manage, None)
        .expect("holds manage and what it implies");
}

#[test]
fn lifting_a_deny_requires_holding_what_it_blocked() {
    let engine = engine();
    let grants = vec![allow("a", "bob", "project.delete"), deny("d", "bob", "project.delete")];
    let lift = Mutation::Remove { id: "d".into() };

    let nobody = Subject::user("nobody");
    assert_eq!(
        refused(governance().apply(&engine, &nobody, &grants, &lift, None)),
        "no_escalation"
    );

    let mut with_delete = grants.clone();
    with_delete.push(allow("x", "boss", "project.delete"));
    governance()
        .apply(&engine, &Subject::user("boss"), &with_delete, &lift, None)
        .expect("the actor holds delete");

    let allow_removed = Mutation::Remove { id: "a".into() };
    governance()
        .apply(&engine, &nobody, &grants, &allow_removed, None)
        .expect("removing an allow narrows access");
}

#[test]
fn lifting_a_deny_covers_the_permissions_it_implied() {
    let engine = engine();
    // The deny on `manage` also blocked `delete` (implied by `manage`).
    let grants = vec![deny("d", "bob", "project.manage"), allow("x", "boss", "project.manage")];
    let lift = Mutation::Remove { id: "d".into() };
    // `boss` holds manage, hence delete: passes. Dropping manage for delete only fails.
    governance()
        .apply(&engine, &Subject::user("boss"), &grants, &lift, None)
        .expect("holds manage");
    let only_delete = vec![deny("d", "bob", "project.manage"), allow("x", "boss", "project.delete")];
    assert_eq!(
        refused(governance().apply(&engine, &Subject::user("boss"), &only_delete, &lift, None)),
        "no_escalation"
    );
}

#[test]
fn revoking_a_role_that_carries_a_deny_requires_holding_what_it_blocked() {
    let engine = engine();
    let grants = vec![
        Grant::deny("d", SubjectMatcher::role("restricted"), "project.delete", on_projects()),
        allow("x", "boss", "project.delete"),
    ];
    let bob = Subject::user("bob").with_role("restricted");
    let revoke = Mutation::RevokeRole {
        subject: bob,
        role: role("restricted"),
    };
    assert_eq!(
        refused(governance().apply(&engine, &Subject::user("nobody"), &grants, &revoke, None)),
        "no_escalation"
    );
    governance()
        .apply(&engine, &Subject::user("boss"), &grants, &revoke, None)
        .expect("the actor holds delete");
}

/// What `lead`, holding `held`, may hand out to `bob` at instant 150.
fn hands_out(lead: &Subject, held: &[Grant], given: Grant) -> Result<Vec<Grant>, Vec<Violation>> {
    governance()
        .at(150)
        .apply(&engine(), lead, held, &Mutation::Add(given), None)
}

#[test]
fn a_temporary_holder_hands_out_only_what_ends_with_it() {
    let held = [allow("l", "lead", "project.edit").valid_between(100, 200)];
    let given = || allow("b", "bob", "project.edit");
    for too_long in [
        given(),
        given().valid_between(100, 201),
        given().valid_between(300, 400),
    ] {
        assert_eq!(refused(hands_out(&lead(), &held, too_long)), "no_escalation");
    }
    assert!(hands_out(&lead(), &held, given().valid_between(100, 200)).is_ok());
    assert!(hands_out(&lead(), &held, given().valid_between(160, 170)).is_ok());
}

#[test]
fn any_lasting_way_of_holding_lifts_the_limit() {
    let given = || allow("b", "bob", "project.edit");
    let temporary = allow("l1", "lead", "project.edit").valid_between(100, 200);
    let lasting = [temporary.clone(), allow("l2", "lead", "project.edit")];
    assert!(hands_out(&lead(), &lasting, given()).is_ok());

    // The one that lasts must also be the one whose condition the grant carries.
    let mixed = [temporary, allow("l2", "lead", "project.edit").when(in_finance())];
    assert_eq!(refused(hands_out(&lead(), &mixed, given())), "no_escalation");
    assert!(hands_out(&lead(), &mixed, given().when(in_finance())).is_ok());
}

#[test]
fn the_window_of_the_actors_role_limits_what_it_hands_out() {
    let held = [Grant::allow(
        "r",
        SubjectMatcher::role("editor"),
        "project.edit",
        on_projects(),
    )];
    let given = || allow("b", "bob", "project.edit");
    let temporary = Subject::user("lead").with_assignment(role("editor").valid_between(100, 200));
    assert_eq!(refused(hands_out(&temporary, &held, given())), "no_escalation");
    assert!(hands_out(&temporary, &held, given().valid_between(100, 200)).is_ok());

    let assign = |role| Mutation::AssignRole {
        subject: Subject::user("bob"),
        role,
    };
    let judge = |actor: &Subject, role| governance().at(150).apply(&engine(), actor, &held, &assign(role), None);
    assert_eq!(refused(judge(&temporary, role("editor"))), "no_escalation");
    assert!(judge(&temporary, role("editor").valid_between(100, 200)).is_ok());
    assert!(judge(&Subject::user("lead").with_role("editor"), role("editor")).is_ok());

    // Two assignments with a gap between them do not add up to one that covers both.
    let gap = Subject::user("lead")
        .with_assignment(role("editor").valid_between(100, 200))
        .with_assignment(role("editor").valid_between(300, 400));
    assert_eq!(
        refused(hands_out(&gap, &held, given().valid_between(100, 400))),
        "no_escalation"
    );
}

#[test]
fn a_deny_that_a_temporary_grant_outranks_counts_once_the_grant_ends() {
    let mut builder = Catalog::builder().target_kinds(["project", "org"]);
    builder = builder.permission(PermissionDef::new("project.edit").targets(["project", "org"]));
    let engine = Engine::builder(builder.build().unwrap())
        .strategy(strig::MostSpecific)
        .build()
        .unwrap();
    let on = |id: &str, target| Grant::allow(id, SubjectMatcher::user("lead"), "project.edit", target);
    let p1 = || TargetSelector::exact("project", "p1");
    let org = || TargetSelector::exact("org", "a");
    let scope = || strig::Anchor::new("org", "a");
    let held = [
        on("temporary", p1()).scoped(scope()).valid_between(100, 200),
        Grant::deny("blocked", SubjectMatcher::user("lead"), "project.edit", org()),
        on("lasting", TargetSelector::kind("org")),
    ];
    let given = |until| {
        let grant = Grant::allow("b", SubjectMatcher::user("bob"), "project.edit", p1()).scoped(scope());
        Mutation::Add(if until { grant.valid_between(100, 200) } else { grant })
    };
    let judge = |until| governance().at(150).apply(&engine, &lead(), &held, &given(until), None);
    assert_eq!(refused(judge(false)), "no_escalation");
    assert!(judge(true).is_ok());
}

#[test]
fn lifting_a_deny_for_longer_than_the_actor_holds_what_it_blocked_is_refused() {
    let engine = engine();
    let temporary = allow("l", "lead", "project.edit").valid_between(100, 200);
    let judge = |held: &Grant, blocked: Grant| {
        let grants = [held.clone(), allow("b", "bob", "project.edit"), blocked];
        governance()
            .at(150)
            .apply(&engine, &lead(), &grants, &Mutation::Remove { id: "d".into() }, None)
    };
    let blocked = || deny("d", "bob", "project.edit");
    assert_eq!(refused(judge(&temporary, blocked())), "no_escalation");
    assert!(judge(&temporary, blocked().valid_until(200)).is_ok());
    assert!(judge(&allow("l", "lead", "project.edit"), blocked()).is_ok());

    // The same for the condition the actor holds it under.
    let conditional = allow("l", "lead", "project.edit").when(in_finance());
    assert_eq!(refused(judge(&conditional, blocked())), "no_escalation");
    assert!(judge(&conditional, blocked().when(in_finance())).is_ok());
}

#[test]
fn a_deny_that_starts_later_limits_the_actor() {
    let given = || allow("b", "bob", "project.edit");
    let held = [
        allow("l", "lead", "project.edit"),
        deny("d", "lead", "project.edit").valid_from(200),
    ];
    assert_eq!(refused(hands_out(&lead(), &held, given())), "no_escalation");
    assert!(hands_out(&lead(), &held, given().valid_until(200)).is_ok());
    // One that is over before the access starts does not.
    let passing = [
        held[0].clone(),
        deny("d", "lead", "project.edit").valid_between(200, 300),
    ];
    assert!(hands_out(&lead(), &passing, given().valid_from(300)).is_ok());
    assert_eq!(
        refused(hands_out(&lead(), &passing, given().valid_from(299))),
        "no_escalation"
    );
    // One about something else does not.
    let other = [held[0].clone(), deny("d", "lead", "project.view").valid_from(200)];
    assert!(hands_out(&lead(), &other, given()).is_ok());
}
