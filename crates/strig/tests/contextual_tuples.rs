//! Contextual tuples: relation tuples that hold for one request only. They are read like stored
//! tuples (condition and expiry included), never written anywhere and never seen by another request.

use strig::{
    Catalog, Condition, Context, Engine, FilterOutcome, Grant, InMemoryTuples, ObjectRef, Operand, PermissionDef,
    QueryContext, RelationSchema, Request, Resource, Rewrite, Subject, SubjectMatcher, SubjectRef, TargetSelector,
    Tuple, TupleStore,
};

fn o(kind: &str, id: &str) -> ObjectRef {
    ObjectRef::new(kind, id)
}

fn engine() -> Engine {
    let catalog = Catalog::builder()
        .target_kinds(["doc"])
        .permission(PermissionDef::new("doc.view").targets(["doc"]))
        .build()
        .unwrap();
    let schema = RelationSchema::new()
        .relation("doc", "viewer", Rewrite::This)
        .relation("doc", "banned", Rewrite::This)
        .relation(
            "doc",
            "reader",
            Rewrite::exclusion(Rewrite::computed("viewer"), Rewrite::computed("banned")),
        );
    Engine::builder(catalog).relations(schema).build().unwrap()
}

fn grants(relation: &str) -> Vec<Grant> {
    vec![Grant::allow(
        "g",
        SubjectMatcher::relation(relation),
        "doc.view",
        TargetSelector::kind("doc"),
    )]
}

fn viewer() -> Tuple {
    Tuple::new(o("doc", "d1"), "viewer", o("user", "ana"))
}

fn banned() -> Tuple {
    Tuple::new(o("doc", "d1"), "banned", o("user", "ana"))
}

fn ana() -> Subject {
    Subject::user("ana").with_attr("clearance", 3)
}

fn doc() -> Resource {
    Resource::new("doc", "d1")
}

fn check(stored: &[Tuple], contextual: &[Tuple], relation: &str, now: Option<u64>) -> bool {
    let store: InMemoryTuples = stored.iter().cloned().collect();
    let grants = grants(relation);
    let engine = engine();
    let mut ctx = Context::new(&grants)
        .with_tuples(&store)
        .with_contextual_tuples(contextual);
    if let Some(now) = now {
        ctx = ctx.at(now);
    }
    {
        let (who, what) = (ana(), doc());
        engine.check(&ctx, &Request::new(&who, "doc.view", &what))
    }
}

#[test]
fn a_contextual_tuple_grants_for_the_request() {
    assert!(!check(&[], &[], "viewer", None));
    assert!(check(&[], &[viewer()], "viewer", None));
}

#[test]
fn contextual_tuples_work_without_a_stored_tuple_source() {
    let grants = grants("viewer");
    let engine = engine();
    let tuples = [viewer()];
    let ctx = Context::new(&grants).with_contextual_tuples(&tuples);
    assert!({
        let (who, what) = (ana(), doc());
        engine.check(&ctx, &Request::new(&who, "doc.view", &what))
    });
    let none = Context::new(&grants);
    assert!(!engine.check(&none, &Request::new(&ana(), "doc.view", &doc())));
}

#[test]
fn a_contextual_tuple_is_never_written_and_does_not_leak_to_the_next_request() {
    let store: InMemoryTuples = [Tuple::new(o("doc", "d1"), "viewer", o("user", "bob"))]
        .into_iter()
        .collect();
    let grants = grants("viewer");
    let engine = engine();
    let (who, what) = (ana(), doc());
    let ask = Request::new(&who, "doc.view", &what);
    let contextual = [viewer()];

    let with = Context::new(&grants)
        .with_tuples(&store)
        .with_contextual_tuples(&contextual);
    assert!(engine.check(&with, &ask));

    // the store is as it was, and the same store without the contextual tuple denies
    assert_eq!(store.len(), 1);
    let mut seen = Vec::new();
    store.visit(&o("doc", "d1"), "viewer", &mut |s| seen.push(s.to_string()));
    assert_eq!(seen, ["user:bob"]);
    let without = Context::new(&grants).with_tuples(&store);
    assert!(!engine.check(&without, &ask));

    // the engine holds nothing between requests either
    assert!(engine.check(&with, &ask));
    assert!(!engine.check(&without, &ask));
}

#[test]
fn an_expired_contextual_tuple_grants_nothing() {
    let tuple = viewer().expires_at(100);
    assert!(check(&[], std::slice::from_ref(&tuple), "viewer", Some(99)));
    assert!(!check(&[], std::slice::from_ref(&tuple), "viewer", Some(100)));
    // without the instant an expiry cannot be told: fails closed
    assert!(!check(&[], &[tuple], "viewer", None));
}

#[test]
fn a_contextual_tuple_condition_is_evaluated_and_fails_closed() {
    let holds = viewer().with_param("min", 3).when(Condition::ge(
        Operand::attr("subject.clearance"),
        Operand::attr("tuple.min"),
    ));
    assert!(check(&[], &[holds], "viewer", None));
    let false_condition = viewer().with_param("min", 4).when(Condition::ge(
        Operand::attr("subject.clearance"),
        Operand::attr("tuple.min"),
    ));
    assert!(!check(&[], &[false_condition], "viewer", None));
    let unresolved = viewer().when(Condition::eq(Operand::attr("env.region"), Operand::lit("br")));
    assert!(!check(&[], &[unresolved], "viewer", None));
}

#[test]
fn a_contextual_ban_denies_and_an_unresolved_one_denies_too() {
    assert!(check(&[viewer()], &[], "reader", None));
    assert!(!check(&[viewer()], &[banned()], "reader", None));
    let unresolved = banned().when(Condition::eq(Operand::attr("env.region"), Operand::lit("br")));
    assert!(!check(&[viewer()], &[unresolved], "reader", None));
    let lapsed = banned().expires_at(100);
    assert!(check(&[viewer()], &[lapsed], "reader", Some(100)));
}

#[test]
fn a_contextual_tuple_with_the_identity_of_a_stored_one_replaces_it_caveat_included() {
    // stored: unconditional; contextual: expired -> the contextual one rules, access is closed
    let expired = viewer().expires_at(100);
    assert!(check(&[viewer()], &[], "viewer", Some(200)));
    assert!(!check(&[viewer()], std::slice::from_ref(&expired), "viewer", Some(200)));
    // stored: expired; contextual: unconditional -> the contextual one rules, access is open
    assert!(!check(std::slice::from_ref(&expired), &[], "viewer", Some(200)));
    assert!(check(&[expired], &[viewer()], "viewer", Some(200)));
}

#[test]
fn among_contextual_tuples_with_one_identity_the_last_wins() {
    let expired = viewer().expires_at(100);
    assert!(!check(&[], &[viewer(), expired.clone()], "viewer", Some(200)));
    assert!(check(&[], &[expired, viewer()], "viewer", Some(200)));
}

#[test]
fn explain_and_why_not_read_the_contextual_tuples() {
    let grants = grants("viewer");
    let engine = engine();
    let tuples = [viewer()];
    let ctx = Context::new(&grants).with_contextual_tuples(&tuples);
    let (who, what) = (ana(), doc());
    let ask = Request::new(&who, "doc.view", &what);
    assert!(engine.explain(&ctx, &ask).decision.is_allowed());
    assert!(engine.why_not(&ctx, &ask, &Default::default()).is_none());
    let none = Context::new(&grants);
    assert!(!engine.explain(&none, &ask).decision.is_allowed());
}

#[test]
fn list_sees_the_contextual_tuples() {
    let grants = grants("viewer");
    let engine = engine();
    let stored: InMemoryTuples = [Tuple::new(o("doc", "d2"), "viewer", o("user", "ana"))]
        .into_iter()
        .collect();
    let contextual = [viewer()];
    let subject = Subject::user("ana");

    let base = QueryContext::new(&grants).with_tuples(&stored);
    let filter = engine.list(&base, &subject, "doc.view", "doc");
    assert_eq!(filter.allows(&Resource::new("doc", "d1")), FilterOutcome::Denied);
    assert_eq!(filter.allows(&Resource::new("doc", "d2")), FilterOutcome::Allowed);

    let layered = base.with_contextual_tuples(&contextual);
    let filter = engine.list(&layered, &subject, "doc.view", "doc");
    assert_eq!(filter.allows(&Resource::new("doc", "d1")), FilterOutcome::Allowed);
    assert_eq!(filter.allows(&Resource::new("doc", "d2")), FilterOutcome::Allowed);

    // a contextual-only query context works too
    let only = QueryContext::new(&grants).with_contextual_tuples(&contextual);
    let filter = engine.list(&only, &subject, "doc.view", "doc");
    assert_eq!(filter.allows(&Resource::new("doc", "d1")), FilterOutcome::Allowed);
    assert_eq!(filter.allows(&Resource::new("doc", "d2")), FilterOutcome::Denied);
}

#[test]
fn who_can_sees_the_contextual_tuples() {
    let grants = grants("viewer");
    let engine = engine();
    let contextual = [viewer()];
    let base = QueryContext::new(&grants);
    assert!(engine.who_can(&base, "doc.view").is_empty());
    let layered = base.with_contextual_tuples(&contextual);
    assert_eq!(
        engine.who_can(&layered, "doc.view"),
        vec![SubjectRef::User { id: "ana".into() }]
    );
    let on = engine.who_can_on(&layered, "doc.view", &doc()).unwrap();
    assert!(
        on.subjects()
            .any(|s| matches!(s, SubjectRef::User { id } if id == "ana"))
    );
    let none = engine.who_can_on(&base, "doc.view", &doc()).unwrap();
    assert!(none.subjects().next().is_none());
}

#[test]
fn without_a_relation_schema_contextual_tuples_do_nothing() {
    let catalog = Catalog::builder()
        .target_kinds(["doc"])
        .permission(PermissionDef::new("doc.view").targets(["doc"]))
        .build()
        .unwrap();
    let engine = Engine::builder(catalog).build().unwrap();
    let grants = vec![Grant::allow(
        "g",
        SubjectMatcher::user("zed"),
        "doc.view",
        TargetSelector::kind("doc"),
    )];
    let tuples = [viewer()];
    let ctx = Context::new(&grants).with_contextual_tuples(&tuples);
    assert!(!{
        let (who, what) = (ana(), doc());
        engine.check(&ctx, &Request::new(&who, "doc.view", &what))
    });
}
