//! Runs the recipes of `docs/agents`: each policy is read from its file and each question is asked as the guide shows it.
//! The code between the `docs:start` and `docs:end` markers must appear verbatim in `docs/agents/README.md`.

use strig::dsl::parse;
use strig::{Context, Effect, InMemoryTuples, Reason, Request, Resource, Subject};

const GUIDE: &str = include_str!("../../../docs/agents/README.md");
const THIS_FILE: &str = include_str!("agents_recipes.rs");

macro_rules! policy {
    ($name:literal) => {
        parse($name, include_str!(concat!("../../../docs/agents/policies/", $name)))
            .unwrap_or_else(|errors| panic!("{} must parse:\n{errors}", $name))
            .policy
    };
}

fn declared<'a>(subjects: &'a [Subject], id: &str) -> &'a Subject {
    subjects
        .iter()
        .find(|subject| subject.id.as_deref() == Some(id))
        .unwrap_or_else(|| panic!("the policy declares no {id}"))
}

/// The lines between the markers of `name`, without the indentation of the test function.
fn snippet(name: &str) -> String {
    let start = format!("// docs:start {name}");
    let end = format!("// docs:end {name}");
    let mut lines = THIS_FILE.lines().skip_while(|line| line.trim() != start);
    assert!(lines.next().is_some(), "no marker for {name}");
    let body: Vec<&str> = lines.take_while(|line| line.trim() != end).collect();
    assert!(!body.is_empty(), "empty snippet {name}");
    body.iter()
        .map(|line| line.strip_prefix("    ").unwrap_or(line))
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn the_guide_shows_the_code_that_runs() {
    for name in [
        "multi-tenant",
        "document-sharing",
        "org-admin",
        "temporary-access",
        "deny-overrides",
    ] {
        let code = snippet(name);
        assert!(
            GUIDE.contains(&code),
            "docs/agents/README.md does not show the Rust code of {name}"
        );
        let policy = std::fs::read_to_string(format!(
            "{}/../../docs/agents/policies/{name}.strig",
            env!("CARGO_MANIFEST_DIR")
        ))
        .expect("the policy file exists");
        assert!(
            GUIDE.contains(policy.trim_end()),
            "docs/agents/README.md does not show the policy of {name}"
        );
    }
}

#[test]
fn multi_tenant() {
    let policy = policy!("multi-tenant.strig");
    let engine = policy.engine_spec().build().expect("the policy builds");
    // docs:start multi-tenant
    let ctx = Context::new(&policy.grants);
    let ask = |who: &str, permission: &str, project: &Resource| {
        let subject = declared(&policy.subjects, who);
        engine
            .decide(&ctx, &Request::new(subject, permission, project))
            .is_allowed()
    };
    let acme = Resource::new("project", "p1").within("org", "acme");
    let globex = Resource::new("project", "p2").within("org", "globex");

    assert!(ask("ana", "project.edit", &acme)); // maintainer of acme
    assert!(!ask("ana", "project.view", &globex)); // her role means nothing in another tenant
    assert!(!ask("bruno", "project.view", &acme)); // member of globex, not of acme
    assert!(ask("bruno", "project.view", &globex));
    assert!(!ask("bruno", "project.edit", &globex)); // members only view
    // docs:end multi-tenant
}

#[test]
fn document_sharing() {
    let policy = policy!("document-sharing.strig");
    let engine = policy.engine_spec().build().expect("the policy builds");
    // docs:start document-sharing
    let tuples: InMemoryTuples = policy.tuples.iter().cloned().collect();
    let ctx = Context::new(&policy.grants).with_tuples(&tuples);
    let doc = Resource::new("doc", "d1");
    let ask = |who: &str, permission: &str| {
        let subject = Subject::user(who);
        engine
            .decide(&ctx, &Request::new(&subject, permission, &doc))
            .is_allowed()
    };

    assert!(ask("bob", "doc.edit")); // an editor
    assert!(ask("bob", "doc.view")); // editors are viewers
    assert!(ask("ana", "doc.view")); // through the group eng
    assert!(!ask("ana", "doc.edit")); // viewers do not edit
    assert!(!ask("carol", "doc.view")); // unrelated, so deny
    // docs:end document-sharing
}

#[test]
fn org_admin() {
    let policy = policy!("org-admin.strig");
    let engine = policy.engine_spec().build().expect("the policy builds");
    // docs:start org-admin
    let ctx = Context::new(&policy.grants);
    let ask = |who: &str, permission: &str, resource: &Resource| {
        let subject = declared(&policy.subjects, who);
        engine
            .decide(&ctx, &Request::new(subject, permission, resource))
            .is_allowed()
    };
    let acme = Resource::new("org", "acme");
    let acme_project = Resource::new("project", "p1").within("org", "acme");
    let globex = Resource::new("org", "globex");

    assert!(ask("ana", "org.settings", &acme));
    assert!(ask("ana", "project.edit", &acme_project));
    assert!(!ask("ana", "org.settings", &globex)); // admin of acme only
    assert!(!ask("bruno", "project.edit", &acme_project));
    // docs:end org-admin
}

#[test]
fn temporary_access() {
    let policy = policy!("temporary-access.strig");
    let engine = policy.engine_spec().build().expect("the policy builds");
    // docs:start temporary-access
    let tuples: InMemoryTuples = policy.tuples.iter().cloned().collect();
    let carol = Subject::user("carol");
    let doc = Resource::new("doc", "d1");
    let request = Request::new(&carol, "doc.view", &doc);
    let june_1 = 1_780_272_000_000; // 2026-06-01T00:00:00Z, in milliseconds
    let july_15 = 1_784_073_600_000; // 2026-07-15T00:00:00Z

    let before = Context::new(&policy.grants).with_tuples(&tuples).at(june_1);
    let after = Context::new(&policy.grants).with_tuples(&tuples).at(july_15);
    let undated = Context::new(&policy.grants).with_tuples(&tuples);
    assert!(engine.decide(&before, &request).is_allowed());
    assert!(!engine.decide(&after, &request).is_allowed()); // expired
    assert!(!engine.decide(&undated, &request).is_allowed()); // no instant: fails closed
    // docs:end temporary-access
}

#[test]
fn deny_overrides() {
    let policy = policy!("deny-overrides.strig");
    let engine = policy.engine_spec().build().expect("the policy builds");
    // docs:start deny-overrides
    let ctx = Context::new(&policy.grants);
    let doc = Resource::new("doc", "d1");
    let decide = |who: &str| {
        let subject = declared(&policy.subjects, who);
        engine.decide(&ctx, &Request::new(subject, "doc.edit", &doc))
    };

    assert_eq!(decide("ana").effect, Effect::Allow);
    let bruno = decide("bruno"); // an editor, and suspended
    assert_eq!(bruno.effect, Effect::Deny);
    assert!(matches!(&bruno.reason, Reason::Grant { grant_id, .. } if grant_id == "suspended-cannot-edit"));
    // docs:end deny-overrides
}
