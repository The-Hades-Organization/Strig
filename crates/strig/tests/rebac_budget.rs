//! The node budget of relation checks: past it a grant through a relation does not apply.

use strig::{
    Catalog, Engine, Grant, InMemoryTuples, ObjectRef, PermissionDef, RelationSchema, Request, Resource, Subject,
    SubjectMatcher, TargetSelector, Tuple,
};

fn engine(nodes: Option<usize>) -> Engine {
    let catalog = Catalog::builder()
        .target_kinds(["project"])
        .permission(PermissionDef::new("project.view").targets(["project"]))
        .build()
        .unwrap();
    let mut builder = Engine::builder(catalog).relations(RelationSchema::new());
    if let Some(nodes) = nodes {
        builder = builder.max_relation_nodes(nodes);
    }
    builder.build().unwrap()
}

#[test]
fn a_relation_check_over_budget_does_not_grant() {
    let grants = vec![Grant::allow(
        "viewers",
        SubjectMatcher::relation("viewer"),
        "project.view",
        TargetSelector::exact("project", "p1"),
    )];
    let store: InMemoryTuples = [Tuple::new(
        ObjectRef::new("project", "p1"),
        "viewer",
        ObjectRef::new("user", "erin"),
    )]
    .into_iter()
    .collect();
    let subject = Subject::user("erin");
    let resource = Resource::new("project", "p1");
    let request = Request::new(&subject, "project.view", &resource);

    let allowed = |engine: &Engine| {
        let ctx = strig::Context::new(&grants).with_tuples(&store);
        engine.check(&ctx, &request)
    };
    assert!(allowed(&engine(None)));
    assert!(allowed(&engine(Some(10))));
    assert!(!allowed(&engine(Some(0))));
}
