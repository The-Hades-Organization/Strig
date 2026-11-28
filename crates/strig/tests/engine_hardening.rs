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
    use strig::ObjectRef;
    use strig::{InMemoryTuples, RebacError, RelationSchema, Rewrite, Tuple};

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

#[cfg(feature = "dsl")]
mod dsl {
    use std::time::{Duration, Instant};
    use strig::dsl::parse;

    fn permission(key: &str, implied_by: Option<&str>) -> String {
        let implied = implied_by
            .map(|p| format!("  implied_by = [{p}]\n"))
            .unwrap_or_default();
        format!("\npermission {key} {{\n  targets = [project]\n{implied}}}\n")
    }

    /// A chain deeper than a small thread stack could follow recursively, parsed off the main thread.
    #[test]
    fn a_long_implied_by_chain_is_validated_without_overflowing() {
        let handle = std::thread::Builder::new()
            .stack_size(192 * 1024)
            .spawn(|| {
                let mut text = String::from("language blocks\n\ntarget_kinds = [project]\n");
                for i in 0..2_000 {
                    text.push_str(&permission(&format!("p.k{i}"), Some(&format!("p.k{}", i + 1))));
                }
                text.push_str(&permission("p.k2000", None));
                assert!(parse("chain.strig", &text).is_ok());
            })
            .unwrap();
        handle.join().expect("no overflow");
    }

    #[test]
    fn many_unknown_references_validate_in_bounded_time() {
        let mut text = String::from("language blocks\n\ntarget_kinds = [project]\n");
        for i in 0..8_000 {
            text.push_str(&permission(&format!("p.k{i}"), Some(&format!("p.ghost{i}"))));
        }
        let start = Instant::now();
        let result = parse("ghosts.strig", &text);
        assert!(result.is_err());
        assert!(start.elapsed() < Duration::from_secs(10), "took {:?}", start.elapsed());
    }
}

mod numbers {
    use strig::Value;

    #[test]
    fn large_integers_do_not_compare_equal_to_a_rounded_float() {
        let big = Value::Int(9_007_199_254_740_993); // 2^53 + 1
        let float = Value::Float(9_007_199_254_740_992.0); // 2^53
        assert!(!big.loosely_eq(&float));
        assert_eq!(big.compare(&float), Some(std::cmp::Ordering::Greater));
        assert_eq!(float.compare(&big), Some(std::cmp::Ordering::Less));
        assert!(Value::Int(3).loosely_eq(&Value::Float(3.0)));
        assert_eq!(
            Value::Int(3).compare(&Value::Float(3.5)),
            Some(std::cmp::Ordering::Less)
        );
        assert_eq!(
            Value::Int(-3).compare(&Value::Float(-3.5)),
            Some(std::cmp::Ordering::Greater)
        );
        assert_eq!(
            Value::Int(i64::MAX).compare(&Value::Float(9.3e18)),
            Some(std::cmp::Ordering::Less)
        );
        assert_eq!(Value::Int(1).compare(&Value::Float(f64::NAN)), None);
    }
}

mod path {
    use strig::{
        Catalog, Context, Effect, Engine, Grant, PermissionDef, Request, Resource, Subject, SubjectMatcher,
        TargetSelector,
    };

    #[test]
    fn a_global_step_before_the_end_of_the_path_does_not_change_specificity() {
        let catalog = Catalog::builder()
            .target_kind("doc")
            .broad_target("global")
            .permission(PermissionDef::new("doc.read").targets(["doc", "global"]))
            .build()
            .expect("catalog");
        let engine = Engine::builder(catalog).build().expect("engine");
        let alice = Subject::user("alice");
        let grants = vec![
            Grant::allow(
                "all",
                SubjectMatcher::user("alice"),
                "doc.read",
                TargetSelector::kind("global"),
            ),
            Grant::deny(
                "one",
                SubjectMatcher::user("alice"),
                "doc.read",
                TargetSelector::kind("doc"),
            ),
        ];
        let honest = Resource::new("doc", "1");
        let sneaky = Resource::new("global", "x").within("doc", "1");
        let ctx = Context::new(&grants);
        let a = engine.decide(&ctx, &Request::new(&alice, "doc.read", &honest));
        let b = engine.decide(&ctx, &Request::new(&alice, "doc.read", &sneaky));
        assert_eq!(a.effect, Effect::Deny);
        assert_eq!(b.effect, a.effect);
    }
}

mod who_can {
    use strig::{
        Catalog, Engine, Grant, PermissionDef, QueryContext, RoleAssignment, Subject, SubjectMatcher, TargetSelector,
    };

    #[test]
    fn a_windowed_deny_role_is_counted_without_an_instant() {
        let catalog = Catalog::builder()
            .target_kind("doc")
            .permission(PermissionDef::new("doc.edit").targets(["doc"]))
            .build()
            .expect("catalog");
        let engine = Engine::builder(catalog).build().expect("engine");
        let grants = vec![
            Grant::allow(
                "e",
                SubjectMatcher::role("editor"),
                "doc.edit",
                TargetSelector::kind("doc"),
            ),
            Grant::deny(
                "s",
                SubjectMatcher::role("suspended"),
                "doc.edit",
                TargetSelector::kind("doc"),
            ),
        ];
        let qctx = QueryContext::new(&grants);
        let doc = strig::Resource::new("doc", "d1");
        let who = engine.who_can_on(&qctx, "doc.edit", &doc).expect("who");
        let subject = Subject::user("bob")
            .with_role("editor")
            .with_assignment(RoleAssignment::new("suspended").valid_between(10, 20));
        // No instant: a deny with a window holds, as in `check`.
        assert!(!who.admits(&engine, None, &subject));
        assert!(!who.admits_at(&engine, None, &subject, Some(15)));
        // Outside the window the deny is not in force.
        assert!(who.admits_at(&engine, None, &subject, Some(25)));
    }
}
