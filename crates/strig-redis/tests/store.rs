//! Needs a Redis in `STRIG_REDIS_URL`; without it the tests do nothing.

use strig::{Grant, Mutation, ObjectRef, RoleAssignment, Subject, SubjectMatcher, TargetSelector, Tuple};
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
