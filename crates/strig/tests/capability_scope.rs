//! A preloaded capability set decides like the grants it was built from, whatever the scope
//! it was preloaded for.

mod support;

use strig::{Anchor, Context, Grant, Request, Resource, Subject, TargetSelector};
use support::*;

fn grants() -> Vec<Grant> {
    vec![
        role_grant("allow", "member", "project.view", true, at_org()),
        role_grant(
            "deny",
            "suspended",
            "project.view",
            false,
            TargetSelector::exact("project", PROJECT),
        ),
    ]
}

fn org_scope() -> Resource {
    Resource::new("org", ORG)
}

#[test]
fn org_set_keeps_a_deny_held_in_a_narrower_scope() {
    let grants = grants();
    let subject = Subject::user("alice")
        .with_role_in("member", org())
        .with_role_in("suspended", Anchor::new("project", PROJECT));
    let ctx = Context::new(&grants);
    let target = project();
    let request = Request::new(&subject, "project.view", &target);
    assert!(!engine().check(&ctx, &request));
    let set = engine().capabilities(&ctx, &subject, &org_scope());
    assert!(!engine().check(&Context::new(&set), &request));
}

#[test]
fn set_never_allows_what_the_grants_deny() {
    let grants = grants();
    let role_scopes = [
        None,
        Some(org()),
        Some(Anchor::new("project", PROJECT)),
        Some(Anchor::new("project", "p2")),
    ];
    let resources = [
        project(),
        Resource::new("project", "p2").within("org", ORG),
        org_scope(),
        Resource::global(),
    ];
    let scopes = [org_scope(), project(), Resource::global()];
    let engine = engine();
    for member in &role_scopes {
        for suspended in &role_scopes {
            let mut subject = Subject::user("alice");
            for (role, scope) in [("member", member), ("suspended", suspended)] {
                subject = match scope {
                    Some(scope) => subject.with_role_in(role, scope.clone()),
                    None => subject.with_role(role),
                };
            }
            for scope in &scopes {
                let set = engine.capabilities(&Context::new(&grants), &subject, scope);
                for resource in &resources {
                    let request = Request::new(&subject, "project.view", resource);
                    if !engine.check(&Context::new(&grants), &request) {
                        assert!(
                            !engine.check(&Context::new(&set), &request),
                            "member={member:?} suspended={suspended:?} scope={scope:?} resource={resource:?}"
                        );
                    }
                }
            }
        }
    }
}
