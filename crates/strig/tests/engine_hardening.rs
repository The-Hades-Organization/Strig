//! Field decisions, importers and DSL validation: the hardened behaviour.

use strig::{
    Catalog, Context, Effect, Engine, FieldSet, Grant, PermissionDef, Request, Resource, Subject, SubjectMatcher,
    TargetSelector,
};

fn doc_catalog() -> Catalog {
    Catalog::builder()
        .target_kind("doc")
        .permission(PermissionDef::new("doc.read").targets(["doc"]))
        .permission(PermissionDef::new("doc.edit").targets(["doc"]).depends_on(["doc.read"]))
        .build()
        .expect("catalog")
}

#[test]
fn override_allow_does_not_widen_fields_past_a_missing_prerequisite() {
    let engine = Engine::builder(doc_catalog())
        .override_except(strig::ResourceOwner::new("owner"), ["doc.read"])
        .build()
        .expect("engine");
    let alice = Subject::user("alice");
    let doc = Resource::new("doc", "d1").with_attr("owner", "alice");
    let grants = vec![Grant::deny(
        "block",
        SubjectMatcher::user("alice"),
        "doc.read",
        TargetSelector::kind("doc"),
    )];
    let ctx = Context::new(&grants);
    assert_eq!(
        engine.decide(&ctx, &Request::new(&alice, "doc.edit", &doc)).effect,
        Effect::Deny
    );
    assert_eq!(engine.allowed_fields(&ctx, &alice, "doc.edit", &doc), FieldSet::None);
    // With the prerequisite open, the override still gives every field.
    let open = vec![Grant::allow(
        "read",
        SubjectMatcher::user("alice"),
        "doc.read",
        TargetSelector::kind("doc"),
    )];
    assert_eq!(
        engine.allowed_fields(&Context::new(&open), &alice, "doc.edit", &doc),
        FieldSet::All
    );
}

mod rebac {
    use strig::{InMemoryTuples, RebacError, RelationSchema, Rewrite, Tuple};
    use strig::ObjectRef;

    fn o(kind: &str, id: &str) -> ObjectRef {
        ObjectRef::new(kind, id)
    }

    #[test]
    fn a_cycle_under_an_exclusion_fails_closed() {
        // viewer = this but not blocked; blocked = this (a userset pointing back at viewer).
        let schema = RelationSchema::new()
            .relation(
                "doc",
                "viewer",
                Rewrite::exclusion(Rewrite::This, Rewrite::computed("blocked")),
            )
            .relation("doc", "blocked", Rewrite::This);
        let store: InMemoryTuples = [
            Tuple::new(o("doc", "d"), "viewer", o("user", "eve")),
            Tuple::userset(o("doc", "d"), "blocked", o("doc", "d"), "viewer"),
        ]
        .into_iter()
        .collect();
        let result = schema.check(&store, &o("doc", "d"), "viewer", &o("user", "eve"), 32);
        assert_eq!(result, Err(RebacError::Cycle));
    }

    #[test]
    fn a_long_chain_is_clamped_not_overflowing() {
        let engine = strig::Engine::builder(
            strig::Catalog::builder()
                .target_kind("doc")
                .permission(strig::PermissionDef::new("doc.read").targets(["doc"]))
                .build()
                .unwrap(),
        )
        .max_relation_depth(usize::MAX)
        .build();
        assert!(engine.is_ok());
    }

    #[test]
    fn inserting_many_tuples_on_one_relation_is_linear() {
        let start = std::time::Instant::now();
        let mut store = InMemoryTuples::new();
        for i in 0..100_000 {
            store.insert(Tuple::new(o("doc", "d"), "viewer", o("user", &i.to_string())));
        }
        assert_eq!(store.len(), 100_000);
        assert!(start.elapsed().as_secs() < 5);
    }
}
