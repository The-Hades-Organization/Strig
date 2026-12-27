//! Needs a Redis in `STRIG_REDIS_URL`; without it the tests do nothing.

use strig::{
    Catalog, Context, Engine, Grant, InMemoryTuples, Mutation, ObjectRef, PermissionDef, RelationSchema, Request,
    Resource, RoleAssignment, Subject, SubjectMatcher, TargetSelector, Tuple,
};
use strig_redis::{RedisStore, RedisStoreError};

fn store(tag: &str) -> Option<RedisStore> {
    let url = std::env::var("STRIG_REDIS_URL").ok()?;
    RedisStore::new(&url, format!("strig-test-{tag}-{}", std::process::id())).ok()
}

fn grant(id: &str) -> Grant {
    Grant::allow(
        id,
        SubjectMatcher::role("member"),
        "project.view",
        TargetSelector::kind("project"),
    )
}

#[tokio::test]
async fn grants_round_trip_and_bump_the_revision() {
    let Some(store) = store("grants") else { return };
    store.init().await.unwrap();
    let r0 = store.revision().await.unwrap();
    store.put_grant(&grant("g1")).await.unwrap();
    store.put_grant(&grant("g2")).await.unwrap();
    let snapshot = store.snapshot().await.unwrap();
    assert_eq!(snapshot.grants.len(), 2);
    assert!(snapshot.revision > r0);
    assert_eq!(store.delete_grant("g1").await.unwrap().map(|g| g.id), Some("g1".into()));
    assert!(store.delete_grant("g1").await.unwrap().is_none());
    assert_eq!(store.all_grants().await.unwrap().len(), 1);
}

#[tokio::test]
async fn tuples_and_roles() {
    let Some(store) = store("tuples") else { return };
    store.init().await.unwrap();
    let tuple = Tuple::new(ObjectRef::new("doc", "d1"), "viewer", ObjectRef::new("user", "ana"));
    store.put_tuple(&tuple).await.unwrap();
    store.put_tuple(&tuple).await.unwrap();
    assert_eq!(store.all_tuples().await.unwrap(), vec![tuple.clone()]);
    assert!(store.delete_tuple(&tuple).await.unwrap());
    assert!(!store.delete_tuple(&tuple).await.unwrap());

    let ana = Subject::user("ana");
    let role = RoleAssignment::new("member");
    store.assign_role(&ana, &role).await.unwrap();
    assert_eq!(store.roles_of("user", "ana").await.unwrap(), vec![role.clone()]);
    assert!(store.revoke_role(&ana, &role).await.unwrap());
    assert!(!store.revoke_role(&ana, &role).await.unwrap());
}

#[tokio::test]
async fn commit_mutation_reports_what_changed() {
    let Some(store) = store("mutation") else { return };
    store.init().await.unwrap();
    assert!(
        store
            .commit_mutation(&Mutation::Add(grant("g1")))
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        store
            .commit_mutation(&Mutation::Remove { id: "g1".into() })
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        store
            .commit_mutation(&Mutation::Remove { id: "g1".into() })
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn a_value_that_does_not_decode_fails_closed() {
    let Some(store) = store("corrupt") else { return };
    let url = std::env::var("STRIG_REDIS_URL").unwrap();
    store.init().await.unwrap();
    store.put_grant(&grant("g1")).await.unwrap();
    let client = redis::Client::open(url).unwrap();
    let mut con = client.get_multiplexed_async_connection().await.unwrap();
    let key = format!("{{strig-test-corrupt-{}}}:grants", std::process::id());
    redis::cmd("HSET")
        .arg(&key)
        .arg("g2")
        .arg("not json")
        .query_async::<()>(&mut con)
        .await
        .unwrap();
    assert!(matches!(store.snapshot().await, Err(RedisStoreError::Decode(_))));
}

#[tokio::test]
async fn another_schema_version_is_refused() {
    let Some(store) = store("schema") else { return };
    let url = std::env::var("STRIG_REDIS_URL").unwrap();
    let client = redis::Client::open(url).unwrap();
    let mut con = client.get_multiplexed_async_connection().await.unwrap();
    let key = format!("{{strig-test-schema-{}}}:schema", std::process::id());
    redis::cmd("SET")
        .arg(&key)
        .arg("99")
        .query_async::<()>(&mut con)
        .await
        .unwrap();
    assert!(matches!(store.init().await, Err(RedisStoreError::Decode(_))));
    assert!(store.snapshot().await.is_err());
}

#[tokio::test]
async fn an_unreachable_redis_is_an_error() {
    let store = RedisStore::new("redis://127.0.0.1:1/", "x").unwrap();
    assert!(store.snapshot().await.is_err());
}

fn viewer() -> Tuple {
    Tuple::new(ObjectRef::new("doc", "d1"), "viewer", ObjectRef::new("user", "ana"))
}

#[tokio::test]
async fn writing_a_tuple_again_with_another_caveat_replaces_it() {
    let Some(store) = store("tuple-replace") else { return };
    store.init().await.unwrap();
    store.put_tuple(&viewer().expires_at(100)).await.unwrap();
    store
        .put_tuple(&viewer().expires_at(900).with_param("tier", 2))
        .await
        .unwrap();
    let held = store.all_tuples().await.unwrap();
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].caveat.expires_at, Some(900));
    assert_eq!(held[0], viewer().expires_at(900).with_param("tier", 2));
    // a plain write drops the caveat again
    store.put_tuple(&viewer()).await.unwrap();
    let held = store.all_tuples().await.unwrap();
    assert_eq!(held.len(), 1);
    assert!(held[0].caveat.is_empty());
}

#[tokio::test]
async fn a_tuple_is_deleted_by_its_identity() {
    let Some(store) = store("tuple-delete") else { return };
    store.init().await.unwrap();
    store.put_tuple(&viewer().expires_at(100)).await.unwrap();
    let other = Tuple::new(ObjectRef::new("doc", "d1"), "viewer", ObjectRef::new("user", "bob"));
    store.put_tuple(&other).await.unwrap();
    // the caveat of the one passed in does not matter
    assert!(store.delete_tuple(&viewer()).await.unwrap());
    assert!(!store.delete_tuple(&viewer().expires_at(5)).await.unwrap());
    assert_eq!(store.all_tuples().await.unwrap(), vec![other]);
}

#[tokio::test]
async fn an_expired_tuple_read_back_from_redis_does_not_grant() {
    let Some(store) = store("tuple-expiry") else { return };
    store.init().await.unwrap();
    store.put_tuple(&viewer().expires_at(1_000)).await.unwrap();
    let catalog = Catalog::builder()
        .target_kinds(["doc"])
        .permission(PermissionDef::new("doc.view").targets(["doc"]))
        .build()
        .unwrap();
    let engine = Engine::builder(catalog)
        .relations(RelationSchema::new())
        .build()
        .unwrap();
    let grants = vec![Grant::allow(
        "g",
        SubjectMatcher::relation("viewer"),
        "doc.view",
        TargetSelector::exact("doc", "d1"),
    )];
    let snapshot = store.snapshot().await.unwrap();
    let tuples: InMemoryTuples = snapshot.tuples.into_iter().collect();
    let ana = Subject::user("ana");
    let doc = Resource::new("doc", "d1");
    let at = |now: Option<u64>| {
        let mut ctx = Context::new(&grants).with_tuples(&tuples);
        if let Some(now) = now {
            ctx = ctx.at(now);
        }
        engine.check(&ctx, &Request::new(&ana, "doc.view", &doc))
    };
    assert!(at(Some(999)));
    assert!(!at(Some(1_000)));
    assert!(!at(None), "no instant: an expiry is unresolved and denies");
}

#[tokio::test]
async fn all_roles_names_the_holder_of_each_assignment() {
    // `*` in the prefix would match the keys of the second store if it were read as a pattern
    let (Some(store), Some(other)) = (store("roles*"), store("roles-other")) else {
        return;
    };
    for store in [&store, &other] {
        store.init().await.unwrap();
    }
    let colons = Subject::of_kind("a:b", "c:d");
    let ana = Subject::of_kind("user", "ana");
    let scoped = RoleAssignment::in_scope("editor", strig::Anchor::new("org", "acme")).valid_until(10);
    let plain = RoleAssignment::new("viewer");
    store.assign_role(&ana, &plain).await.unwrap();
    store.assign_role(&ana, &scoped).await.unwrap();
    store.assign_role(&colons, &plain).await.unwrap();
    other.assign_role(&Subject::user("mallory"), &plain).await.unwrap();
    let mut all = store.all_roles().await.unwrap();
    all.sort_by_key(|(subject, role)| (subject.id.clone(), role.role.clone()));
    assert_eq!(all, [(ana.clone(), scoped), (ana, plain.clone()), (colons, plain)]);
}
