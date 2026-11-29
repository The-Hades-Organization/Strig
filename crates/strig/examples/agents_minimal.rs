//! The minimal example of AGENTS.md: one catalog, one role grant, three questions.
//!
//! `cargo run -p strig --example agents_minimal`

use strig::*;

/// Runs the example.
pub fn main() -> Result<(), Box<dyn std::error::Error>> {
    let catalog = Catalog::builder()
        .target_kinds(["project"])
        .broad_target("org")
        .permission(PermissionDef::new("project.view").targets(["project"]))
        .permission(PermissionDef::new("project.edit").targets(["project"]))
        .build()?;
    let engine = Engine::builder(catalog).build()?;

    // Members may view any project.
    let grants = vec![Grant::allow(
        "g1",
        SubjectMatcher::role("member"),
        "project.view",
        TargetSelector::kind("project"),
    )];
    let ana = Subject::user("ana").with_role("member");
    let project = Resource::new("project", "p1").within("org", "acme");
    let ctx = Context::new(&grants);

    // check: may she?
    let view = engine.decide(&ctx, &Request::new(&ana, "project.view", &project));
    let edit = engine.decide(&ctx, &Request::new(&ana, "project.edit", &project));
    assert_eq!(view.effect, Effect::Allow);
    assert_eq!(edit.effect, Effect::Deny); // nothing grants it: deny is the default

    // explain: why did it come out that way?
    let trace = engine.explain(&ctx, &Request::new(&ana, "project.view", &project));
    assert_eq!(trace.decision.effect, Effect::Allow);

    // why_not: what would turn the denial into an allow? None when it is already allowed.
    let remedies = engine.why_not(
        &ctx,
        &Request::new(&ana, "project.edit", &project),
        &WhyNotOptions::default(),
    );
    assert!(remedies.is_some_and(|r| !r.remedies.is_empty()));

    // who_can: everyone an allow grant of the permission names.
    let qctx = QueryContext::new(&grants);
    assert_eq!(
        engine.who_can(&qctx, "project.view"),
        vec![SubjectRef::Role { id: "member".into() }]
    );

    println!("view: {:?}, edit: {:?}", view.effect, edit.effect);
    Ok(())
}
