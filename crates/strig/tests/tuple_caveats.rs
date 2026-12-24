//! Conditions and expiry on relationship tuples: a tuple holds only while its condition is true and
//! its expiry has not passed, and when that cannot be told it never opens access.

use strig::{
    Catalog, CaveatContext, Condition, ConditionRegistry, Context, Engine, Grant, InMemoryTuples, ObjectRef, Operand,
    PermissionDef, RebacError, RelationSchema, Request, Resource, Rewrite, Subject, SubjectMatcher, TargetSelector,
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
    let schema = RelationSchema::new().relation(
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
        TargetSelector::exact("doc", "d1"),
    )]
}

fn allowed(tuples: &[Tuple], relation: &str, now: Option<u64>) -> bool {
    let store: InMemoryTuples = tuples.iter().cloned().collect();
    let grants = grants(relation);
    let engine = engine();
    let ana = Subject::user("ana").with_attr("clearance", 3);
    let doc = Resource::new("doc", "d1").with_attr("level", 2);
    let mut ctx = Context::new(&grants).with_tuples(&store);
    if let Some(now) = now {
        ctx = ctx.at(now);
    }
    engine.check(&ctx, &Request::new(&ana, "doc.view", &doc))
}

fn viewer() -> Tuple {
    Tuple::new(o("doc", "d1"), "viewer", o("user", "ana"))
}

fn banned() -> Tuple {
    Tuple::new(o("doc", "d1"), "banned", o("user", "ana"))
}

fn clearance_covers_level() -> Condition {
    Condition::ge(Operand::attr("subject.clearance"), Operand::attr("resource.level"))
}

#[test]
fn a_tuple_without_a_caveat_holds_as_before() {
    assert!(allowed(&[viewer()], "viewer", None));
    assert!(allowed(&[viewer()], "viewer", Some(5)));
}

#[test]
fn an_expiry_ends_the_tuple_exactly_at_the_instant() {
    let tuple = viewer().expires_at(100);
    assert!(allowed(std::slice::from_ref(&tuple), "viewer", Some(99)));
    assert!(!allowed(std::slice::from_ref(&tuple), "viewer", Some(100)));
    assert!(!allowed(&[tuple], "viewer", Some(500)));
}

#[test]
fn an_expiry_without_an_instant_does_not_grant() {
    assert!(!allowed(&[viewer().expires_at(100)], "viewer", None));
}

#[test]
fn a_condition_reads_the_request_and_the_stored_parameters() {
    let by_param = viewer().with_param("min", 3).when(Condition::ge(
        Operand::attr("subject.clearance"),
        Operand::attr("tuple.min"),
    ));
    assert!(allowed(&[by_param], "viewer", None));
    let too_high = viewer().with_param("min", 4).when(Condition::ge(
        Operand::attr("subject.clearance"),
        Operand::attr("tuple.min"),
    ));
    assert!(!allowed(&[too_high], "viewer", None));
    assert!(allowed(&[viewer().when(clearance_covers_level())], "viewer", None));
}

#[test]
fn a_condition_that_cannot_be_evaluated_does_not_grant() {
    let missing = viewer().when(Condition::eq(Operand::attr("env.region"), Operand::lit("br")));
    assert!(!allowed(&[missing], "viewer", None));
    let no_param = viewer().when(Condition::ge(
        Operand::attr("subject.clearance"),
        Operand::attr("tuple.min"),
    ));
    assert!(!allowed(&[no_param], "viewer", None));
}

#[test]
fn a_banning_tuple_that_holds_denies() {
    assert!(allowed(&[viewer()], "reader", None));
    assert!(!allowed(&[viewer(), banned()], "reader", None));
}

#[test]
fn a_banning_tuple_that_lapsed_subtracts_nothing() {
    let expired = banned().expires_at(100);
    assert!(!allowed(&[viewer(), expired.clone()], "reader", Some(50)));
    assert!(allowed(&[viewer(), expired], "reader", Some(100)));
    let false_ban = banned().when(Condition::lt(Operand::attr("subject.clearance"), Operand::lit(1)));
    assert!(allowed(&[viewer(), false_ban], "reader", None));
}

#[test]
fn a_banning_tuple_that_cannot_be_told_denies() {
    // No instant: the expiry of the ban is unknown, and "unknown" must not read as "not banned".
    assert!(!allowed(&[viewer(), banned().expires_at(100)], "reader", None));
    // A condition that reads something the request does not carry.
    let unresolved = banned().when(Condition::eq(Operand::attr("env.region"), Operand::lit("br")));
    assert!(!allowed(&[viewer(), unresolved], "reader", Some(1)));
}

#[test]
fn doubt_met_in_a_positive_position_is_not_forgotten_under_a_subtraction() {
    // `flagged` is first met under an intersection, where an unknown tuple reads as false; the
    // answer must not be memoised, or the exclusion below would read "flagged" as plainly false.
    let schema = RelationSchema::new().relation(
        "doc",
        "access",
        Rewrite::union([
            Rewrite::intersection([Rewrite::computed("viewer"), Rewrite::computed("flagged")]),
            Rewrite::exclusion(Rewrite::computed("viewer"), Rewrite::computed("flagged")),
        ]),
    );
    let store: InMemoryTuples = [
        viewer(),
        Tuple::new(o("doc", "d1"), "flagged", o("user", "ana")).expires_at(100),
    ]
    .into_iter()
    .collect();
    let got = schema.check_with(
        &store,
        &o("doc", "d1"),
        "access",
        &o("user", "ana"),
        16,
        100,
        &CaveatContext::none(),
    );
    assert!(matches!(got, Err(RebacError::Undecided(_))), "{got:?}");
}

#[test]
fn the_check_without_a_context_treats_a_caveat_as_unresolved() {
    let schema = RelationSchema::new();
    let store: InMemoryTuples = [viewer().expires_at(100)].into_iter().collect();
    let got = schema.check(&store, &o("doc", "d1"), "viewer", &o("user", "ana"), 8);
    assert_eq!(got, Ok(false));
}

#[test]
fn a_wrapper_around_a_store_keeps_its_caveats() {
    struct Wrapper<'a>(&'a InMemoryTuples);
    impl TupleStore for Wrapper<'_> {
        fn visit(&self, object: &ObjectRef, relation: &str, visitor: &mut dyn FnMut(&strig::TupleSubject)) {
            self.0.visit(object, relation, visitor);
        }
        fn try_visit_guarded(
            &self,
            object: &ObjectRef,
            relation: &str,
            visitor: &mut dyn FnMut(&strig::TupleSubject, Option<&strig::TupleCaveat>),
        ) -> Result<(), strig::TupleStoreError> {
            self.0.try_visit_guarded(object, relation, visitor)
        }
    }
    let store: InMemoryTuples = [viewer().expires_at(100)].into_iter().collect();
    let registry = ConditionRegistry::new();
    let at = |now| CaveatContext::new(&registry).at(Some(now));
    let schema = RelationSchema::new();
    let check = |store: &dyn TupleStore, now| {
        schema.check_with(store, &o("doc", "d1"), "viewer", &o("user", "ana"), 8, 100, &at(now))
    };
    assert_eq!(check(&Wrapper(&store), 50), Ok(true));
    assert_eq!(check(&Wrapper(&store), 150), Ok(false));
    // `&T` forwards the guarded visit as well.
    assert_eq!(check(&&store, 150), Ok(false));
}

#[test]
fn writing_a_tuple_again_replaces_its_caveat() {
    let mut store = InMemoryTuples::new();
    assert!(store.insert(viewer().expires_at(100)));
    assert!(!store.insert(viewer().expires_at(900)));
    assert_eq!(store.len(), 1);
    let registry = ConditionRegistry::new();
    let schema = RelationSchema::new();
    let got = schema.check_with(
        &store,
        &o("doc", "d1"),
        "viewer",
        &o("user", "ana"),
        8,
        100,
        &CaveatContext::new(&registry).at(Some(500)),
    );
    assert_eq!(got, Ok(true));
    assert!(store.remove(&viewer()));
    assert!(store.is_empty());
}

#[test]
fn the_store_keys_on_the_identity_not_on_the_caveat() {
    // Equal by `Hash` (identity) yet different by `==`: a `HashSet` would keep both, the store must not.
    let (a, b) = (viewer().expires_at(100), viewer().when(clearance_covers_level()));
    assert_ne!(a, b);
    let mut store = InMemoryTuples::new();
    assert!(store.insert(a));
    assert!(!store.insert(b.clone()));
    assert_eq!(store.len(), 1);
    // The last write wins: the condition replaced the expiry.
    let registry = ConditionRegistry::new();
    let ctx = CaveatContext::new(&registry).at(Some(500));
    let subject = Subject::user("ana").with_attr("clearance", 3);
    let doc = Resource::new("doc", "d1").with_attr("level", 2);
    let ctx = ctx.with_subject(&subject).with_resource(&doc);
    let got = RelationSchema::new().check_with(&store, &o("doc", "d1"), "viewer", &o("user", "ana"), 8, 100, &ctx);
    assert_eq!(got, Ok(true));
    // Removing names the identity; whatever caveat the argument carries.
    assert!(store.remove(&viewer().expires_at(1)));
    assert!(store.is_empty());
}

#[test]
fn json_of_a_tuple_without_a_caveat_is_what_it_always_was() {
    let plain = serde_json::to_value(viewer()).unwrap();
    assert_eq!(
        plain,
        serde_json::json!({"object": {"kind": "doc", "id": "d1"}, "relation": "viewer",
                           "subject": {"object": {"kind": "user", "id": "ana"}}})
    );
    let back: Tuple = serde_json::from_value(plain).unwrap();
    assert_eq!(back, viewer());
}

#[test]
fn json_of_a_caveated_tuple_round_trips() {
    let tuple = viewer()
        .with_param("min", 3)
        .when(clearance_covers_level())
        .expires_at(1_700_000_000_000);
    let json = serde_json::to_value(&tuple).unwrap();
    assert_eq!(json["expiresAt"], 1_700_000_000_000_u64);
    assert_eq!(json["params"]["min"], 3);
    assert_eq!(json["condition"]["op"], "ge");
    let back: Tuple = serde_json::from_value(json).unwrap();
    assert_eq!(back, tuple);
}

#[test]
fn explain_says_which_tuple_was_not_in_force_and_why() {
    let grants = grants("viewer");
    let engine = engine();
    let ana = Subject::user("ana").with_attr("clearance", 1);
    let doc = Resource::new("doc", "d1").with_attr("level", 2);
    let explain = |tuple: Tuple, now: u64| {
        let store: InMemoryTuples = [tuple].into_iter().collect();
        let ctx = Context::new(&grants).with_tuples(&store).at(now);
        engine.explain(&ctx, &Request::new(&ana, "doc.view", &doc))
    };
    let expired = explain(viewer().expires_at(100), 200);
    assert!(!expired.decision.is_allowed());
    assert!(
        expired
            .decision
            .warnings
            .iter()
            .any(|w| w.contains("doc:d1#viewer@user:ana is not in force: expired at 100")),
        "{:?}",
        expired.decision.warnings
    );
    let false_condition = explain(
        viewer()
            .when(Condition::ge(
                Operand::attr("subject.clearance"),
                Operand::attr("resource.level"),
            ))
            .with_param("x", 1),
        1,
    );
    assert!(!false_condition.decision.is_allowed());
    assert!(
        false_condition
            .decision
            .warnings
            .iter()
            .any(|w| w.contains("its condition is false"))
    );
    // a tuple in force adds no note
    assert!(explain(viewer().expires_at(500), 200).decision.warnings.is_empty());
}

#[cfg(feature = "dsl")]
mod dsl {
    use strig::dsl::{Language, parse, print};

    const LINES: &str = "\
language blocks

target_kinds = [doc]

permission doc.view {
  targets = [doc]
}

tuples {
  doc:d3#viewer@user:bob when env.region == \"br\"
  doc:d2#viewer@user:ana with min = 2 when subject.clearance >= tuple.min until 2026-12-31
  doc:d1#viewer@user:ana
}
";

    #[test]
    fn the_syntax_reads_and_prints_conditions_and_expiry() {
        let policy = parse("p.strig", LINES)
            .unwrap_or_else(|errors| panic!("{errors}"))
            .policy;
        assert_eq!(policy.tuples.len(), 3);
        let tuple = |id: &str| policy.tuples.iter().find(|t| t.object.id == id).unwrap();
        assert!(tuple("d1").caveat.is_empty());
        assert_eq!(tuple("d2").caveat.params["min"], strig::Value::Int(2));
        assert!(tuple("d2").caveat.condition.is_some());
        assert!(tuple("d2").caveat.expires_at.is_some());
        assert!(tuple("d3").caveat.condition.is_some() && tuple("d3").caveat.expires_at.is_none());
        assert_eq!(print(&policy, Language::Blocks).unwrap(), LINES);
        let json = policy.to_json().unwrap();
        let back = strig::dsl::Policy::from_json(&json).unwrap();
        assert!(policy.equivalent(&back));
    }

    #[test]
    fn a_clause_given_twice_is_an_error() {
        let text = LINES.replace("until 2026-12-31", "until 2026-12-31 until 2027-01-01");
        assert!(parse("p.strig", &text).is_err());
    }

    #[test]
    fn a_tuple_condition_that_is_not_a_condition_is_rejected() {
        let text = LINES.replace("env.region == \"br\"", "bogus(env.region)");
        assert!(parse("p.strig", &text).is_err());
    }
}

#[test]
fn the_json_spec_path_reads_a_tuple_with_a_caveat_the_way_the_bindings_send_it() {
    let spec: strig::EngineSpec = serde_json::from_value(serde_json::json!({
        "catalog": {"targetKinds": ["doc"], "permissions": [{"key": "doc.view", "targets": ["doc"]}]},
        "relations": []
    }))
    .unwrap();
    let engine = spec.build().unwrap();
    let grants: Vec<Grant> = serde_json::from_value(serde_json::json!([{
        "id": "g", "subject": {"kind": "relation", "relation": "viewer"},
        "permission": "doc.view", "target": {"kind": "doc", "id": "d1"}, "effect": "allow"
    }]))
    .unwrap();
    let tuple: Tuple = serde_json::from_value(serde_json::json!({
        "object": {"kind": "doc", "id": "d1"}, "relation": "viewer",
        "subject": {"object": {"kind": "user", "id": "ana"}},
        "expiresAt": 1000,
        "params": {"tier": 2},
        "condition": {"op": "ge", "left": {"attr": "tuple.tier"}, "right": {"attr": "resource.level"}}
    }))
    .unwrap();
    println!("{}", serde_json::to_string(&tuple).unwrap());
    let store: InMemoryTuples = [tuple].into_iter().collect();
    let ana = Subject::user("ana");
    let doc = Resource::new("doc", "d1").with_attr("level", 2);
    let check = |now: u64| {
        engine.check(
            &Context::new(&grants).with_tuples(&store).at(now),
            &Request::new(&ana, "doc.view", &doc),
        )
    };
    assert!(check(999));
    assert!(!check(1000));
}

/// Everyone reads `d1` but whoever the relation `relation` selects.
fn open_but_for(tuples: &[Tuple], relation: &str, who: &str, now: Option<u64>) -> strig::Decision {
    let store: InMemoryTuples = tuples.iter().cloned().collect();
    let grants = vec![
        Grant::allow("all", SubjectMatcher::Any, "doc.view", TargetSelector::kind("doc")),
        Grant::deny(
            "but",
            SubjectMatcher::relation(relation),
            "doc.view",
            TargetSelector::kind("doc"),
        ),
    ];
    let (who, doc) = (Subject::user(who), Resource::new("doc", "d1"));
    let mut ctx = Context::new(&grants).with_tuples(&store);
    if let Some(now) = now {
        ctx = ctx.at(now);
    }
    let engine = engine();
    let decision = engine.decide(&ctx, &Request::new(&who, "doc.view", &doc));

    // A listing never offers what the decision denies.
    let mut listing = strig::QueryContext::new(&grants).with_tuples(&store);
    if let Some(now) = now {
        listing = listing.at(now);
    }
    let listed = engine.list(&listing, &who, "doc.view", "doc").allows(&doc);
    assert_eq!(
        listed == strig::FilterOutcome::Allowed,
        decision.is_allowed(),
        "{listed:?}"
    );
    decision
}

#[test]
fn a_deny_by_relation_holds_when_its_tuple_cannot_be_told() {
    let unclear = || banned().when(clearance_covers_level());
    for (tuple, now) in [(unclear(), Some(5)), (banned().expires_at(100), None)] {
        let decision = open_but_for(&[tuple], "banned", "ana", now);
        assert!(!decision.is_allowed());
        assert!(!decision.warnings.is_empty(), "the reason must be reported");
    }
    // Told to be out of force, it does not hold.
    assert!(open_but_for(&[banned().expires_at(100)], "banned", "ana", Some(100)).is_allowed());
}

#[test]
fn an_unclear_tuple_about_someone_else_denies_nobody_else() {
    let tuples = [banned().when(clearance_covers_level())];
    let decision = open_but_for(&tuples, "banned", "bia", Some(5));
    assert!(decision.is_allowed(), "{decision:?}");
}

#[test]
fn an_unclear_tuple_reached_through_a_group_still_denies() {
    let group = o("group", "g");
    let through = Tuple::userset(o("doc", "d1"), "banned", group.clone(), "member");
    let member = Tuple::new(group, "member", o("user", "ana"));
    let link_unclear = [through.clone().when(clearance_covers_level()), member.clone()];
    let member_unclear = [through, member.when(clearance_covers_level())];
    for tuples in [link_unclear, member_unclear] {
        assert!(!open_but_for(&tuples, "banned", "ana", Some(5)).is_allowed());
        assert!(open_but_for(&tuples, "banned", "bia", Some(5)).is_allowed());
    }
}

#[test]
fn a_deny_on_an_exclusion_holds_when_the_exception_cannot_be_told() {
    // `reader` is `viewer but not banned`: with the exception unclear, the reader may still be one.
    let tuples = [viewer(), banned().when(clearance_covers_level())];
    assert!(!open_but_for(&tuples, "reader", "ana", Some(5)).is_allowed());
    assert!(open_but_for(&[viewer(), banned()], "reader", "ana", Some(5)).is_allowed());
}

#[test]
fn an_unclear_tuple_deep_in_a_shared_graph_stays_within_the_budget() {
    // Seven layers of four groups, each a member of the four of the layer below.
    let group = |layer: usize, n: usize| o("group", &format!("g{layer}-{n}"));
    let mut tuples = vec![Tuple::userset(o("doc", "d1"), "banned", group(0, 0), "member")];
    for layer in 0..6 {
        for (from, to) in (0..16).map(|i| (i / 4, i % 4)) {
            tuples.push(Tuple::userset(
                group(layer, from),
                "member",
                group(layer + 1, to),
                "member",
            ));
        }
    }
    tuples.push(Tuple::new(group(6, 0), "member", o("user", "ana")).when(clearance_covers_level()));
    assert!(!open_but_for(&tuples, "banned", "ana", Some(5)).is_allowed());
    let decision = open_but_for(&tuples, "banned", "bia", Some(5));
    assert!(decision.is_allowed(), "{decision:?}");
}
