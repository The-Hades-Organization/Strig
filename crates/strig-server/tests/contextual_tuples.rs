//! Contextual tuples on `/v1`: they hold for the one request that carries them, are read like
//! stored tuples, and are neither kept nor seen by any other request.

mod support;

use std::sync::Arc;

use axum::http::StatusCode;
use serde_json::{Value, json};
use strig::{
    Catalog, Engine, Grant, InMemoryTuples, ObjectRef, PermissionDef, RelationSchema, Resource, Rewrite, Subject,
    SubjectMatcher, TargetSelector, Tuple,
};
use strig_server::{DecisionServer, ManualClock, MemorySource, ServerConfig, Snapshot};
use support::*;

fn o(kind: &str, id: &str) -> ObjectRef {
    ObjectRef::new(kind, id)
}

/// `viewer` reads; `banned` takes it away again.
fn rebac_engine() -> Arc<Engine> {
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
    Arc::new(Engine::builder(catalog).relations(schema).build().unwrap())
}

fn reader_grant() -> Vec<Grant> {
    vec![Grant::allow(
        "readers",
        SubjectMatcher::relation("reader"),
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

fn expired(tuple: Tuple) -> Value {
    let mut value = serde_json::to_value(tuple).unwrap();
    value["expiresAt"] = json!(NOW - 1);
    value
}

fn tuples(list: &[Tuple]) -> Value {
    serde_json::to_value(list).unwrap()
}

fn router(stored: &[Tuple], config: ServerConfig) -> axum::Router {
    let store: InMemoryTuples = stored.iter().cloned().collect();
    let snapshot = Snapshot::new(rebac_engine(), reader_grant()).with_tuples(store);
    DecisionServer::new(Arc::new(MemorySource::new(snapshot)))
        .with_clock(Arc::new(ManualClock::new(NOW)))
        .with_config(config)
        .router()
}

fn ask(contextual: Option<Value>) -> Value {
    let mut body = json!({
        "subject": serde_json::to_value(Subject::user("ana")).unwrap(),
        "permission": "doc.view",
        "resource": serde_json::to_value(Resource::new("doc", "d1")).unwrap(),
    });
    if let Some(tuples) = contextual {
        body["contextualTuples"] = tuples;
    }
    body
}

async fn effect(router: &axum::Router, body: &Value) -> String {
    let (status, answer) = send(router, json_post("/v1/check", body)).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    answer["decision"]["effect"].as_str().unwrap().to_owned()
}

#[tokio::test]
async fn a_contextual_tuple_allows_only_the_request_that_carries_it() {
    let router = router(&[], ServerConfig::default());
    assert_eq!(effect(&router, &ask(None)).await, "deny");
    assert_eq!(effect(&router, &ask(Some(tuples(&[viewer()])))).await, "allow");
    // Nothing stayed behind: the next request without it is denied again.
    assert_eq!(effect(&router, &ask(None)).await, "deny");
    assert_eq!(effect(&router, &ask(Some(json!([])))).await, "deny");
}

#[tokio::test]
async fn the_snake_case_name_is_accepted_too() {
    let router = router(&[], ServerConfig::default());
    let mut body = ask(None);
    body["contextual_tuples"] = tuples(&[viewer()]);
    assert_eq!(effect(&router, &body).await, "allow");
}

#[tokio::test]
async fn a_contextual_tuple_replaces_the_stored_one_with_its_condition() {
    // Stored: allowed. Contextual copy of the same fact that has already expired replaces it: deny.
    let router = router(&[viewer()], ServerConfig::default());
    assert_eq!(effect(&router, &ask(None)).await, "allow");
    assert_eq!(effect(&router, &ask(Some(json!([expired(viewer())])))).await, "deny");
    // Among contextual tuples of one identity the last wins.
    let both = json!([serde_json::to_value(viewer()).unwrap(), expired(viewer())]);
    assert_eq!(effect(&router, &ask(Some(both))).await, "deny");
    let both = json!([expired(viewer()), serde_json::to_value(viewer()).unwrap()]);
    assert_eq!(effect(&router, &ask(Some(both))).await, "allow");
}

#[tokio::test]
async fn a_stored_ban_still_denies_unless_the_request_replaces_it() {
    let router = router(&[viewer(), banned()], ServerConfig::default());
    assert_eq!(effect(&router, &ask(None)).await, "deny");
    // A contextual viewer tuple does not lift a ban that is a different fact.
    assert_eq!(effect(&router, &ask(Some(tuples(&[viewer()])))).await, "deny");
    // The same fact, replaced, is the documented way to change it: this is why the field is for
    // the application's code only.
    assert_eq!(effect(&router, &ask(Some(json!([expired(banned())])))).await, "allow");
    assert_eq!(effect(&router, &ask(None)).await, "deny");
}

#[tokio::test]
async fn a_malformed_tuple_is_a_bad_request_never_an_allow() {
    let router = router(&[], ServerConfig::default());
    let body = ask(Some(json!([{"object": {"kind": "doc"}, "relation": 3}])));
    let (status, answer) = send(&router, json_post("/v1/check", &body)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(error_code(&answer), "invalid_request");
}

#[tokio::test]
async fn too_many_contextual_tuples_are_refused_on_every_route() {
    let router = router(&[], ServerConfig::default().with_max_contextual_tuples(1));
    let two = tuples(&[viewer(), banned()]);
    let one = tuples(&[viewer()]);
    let subject = serde_json::to_value(Subject::user("ana")).unwrap();
    let resource = serde_json::to_value(Resource::new("doc", "d1")).unwrap();
    let with = |tuples: &Value| -> Vec<(&'static str, Value)> {
        vec![
            ("/v1/check", ask(Some(tuples.clone()))),
            (
                "/v1/check/batch",
                json!({"checks": [ask(None), ask(Some(tuples.clone()))]}),
            ),
            (
                "/v1/list",
                json!({"subject": subject, "permission": "doc.view", "kind": "doc", "contextualTuples": tuples}),
            ),
            (
                "/v1/who",
                json!({"permission": "doc.view", "resource": resource, "contextualTuples": tuples}),
            ),
            ("/v1/access", json!({"resource": resource, "contextualTuples": tuples})),
        ]
    };
    for (path, body) in with(&two) {
        let (status, answer) = send(&router, json_post(path, &body)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path}");
        assert_eq!(error_code(&answer), "invalid_request", "{path}");
    }
    for (path, body) in with(&one) {
        let (status, answer) = send(&router, json_post(path, &body)).await;
        assert_eq!(status, StatusCode::OK, "{path}: {answer}");
    }
}

#[tokio::test]
async fn a_batch_gives_each_check_its_own_tuples() {
    let router = router(&[], ServerConfig::default());
    let body = json!({"checks": [ask(Some(tuples(&[viewer()]))), ask(None)]});
    let (status, answer) = send(&router, json_post("/v1/check/batch", &body)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(answer["results"][0]["decision"]["effect"], "allow");
    assert_eq!(answer["results"][1]["decision"]["effect"], "deny");
}

#[tokio::test]
async fn list_who_and_access_see_the_contextual_tuples_and_forget_them() {
    let router = router(&[], ServerConfig::default());
    let subject = serde_json::to_value(Subject::user("ana")).unwrap();
    let candidates = json!([serde_json::to_value(Resource::new("doc", "d1")).unwrap()]);
    let list = |tuples: Option<Value>| {
        let mut body = json!({"subject": subject, "permission": "doc.view", "kind": "doc", "resources": candidates});
        if let Some(tuples) = tuples {
            body["contextualTuples"] = tuples;
        }
        body
    };
    let (_, without) = send(&router, json_post("/v1/list", &list(None))).await;
    assert_eq!(without["ids"], json!([]));
    let (status, with) = send(&router, json_post("/v1/list", &list(Some(tuples(&[viewer()]))))).await;
    assert_eq!(status, StatusCode::OK, "{with}");
    assert_eq!(with["ids"], json!(["d1"]));
    let (_, after) = send(&router, json_post("/v1/list", &list(None))).await;
    assert_eq!(after["ids"], json!([]));

    let resource = serde_json::to_value(Resource::new("doc", "d1")).unwrap();
    let who = |tuples: Value| json!({"permission": "doc.view", "resource": resource, "contextualTuples": tuples});
    let named = |answer: &Value| answer["entries"].to_string().contains("ana");
    let (_, with) = send(&router, json_post("/v1/who", &who(tuples(&[viewer()])))).await;
    assert!(named(&with), "{with}");
    let (_, without) = send(&router, json_post("/v1/who", &who(json!([])))).await;
    assert!(!named(&without), "{without}");

    let access = |tuples: Value| json!({"resource": resource, "contextualTuples": tuples});
    let (_, with) = send(&router, json_post("/v1/access", &access(tuples(&[viewer()])))).await;
    assert!(with["parties"].to_string().contains("ana"), "{with}");
    let (_, without) = send(&router, json_post("/v1/access", &access(json!([])))).await;
    assert!(!without["parties"].to_string().contains("ana"), "{without}");
}
