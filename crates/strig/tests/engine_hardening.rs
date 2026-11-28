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
