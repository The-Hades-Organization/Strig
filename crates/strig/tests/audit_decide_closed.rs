//! `decide_closed` returns a deny when the record of an allow is refused.

use std::sync::Arc;

use strig::audit::{AuditError, AuditLevel, AuditRecord, AuditSink, Auditor, FailMode, MemoryAuditLog};
use strig::{
    Attributes, Catalog, Context, Engine, Grant, PermissionDef, Request, Resource, Subject, SubjectMatcher,
    TargetSelector,
};

struct Down;

impl AuditSink for Down {
    fn write(&self, _: &AuditRecord) -> Result<(), AuditError> {
        Err(AuditError::Sink("down".into()))
    }
}

fn engine() -> Engine {
    let catalog = Catalog::builder()
        .target_kinds(["document"])
        .permission(PermissionDef::new("doc.view").targets(["document"]))
        .build()
        .unwrap();
    Engine::builder(catalog).build().unwrap()
}

#[test]
fn an_allow_whose_record_is_refused_comes_back_denied() {
    let engine = engine();
    let grants = vec![Grant::allow(
        "g",
        SubjectMatcher::Any,
        "doc.view",
        TargetSelector::kind("document"),
    )];
    let subject = Subject::user("alice");
    let resource = Resource::new("document", "d1");
    let ctx = Context::new(&grants);
    let request = Request::new(&subject, "doc.view", &resource);
    let meta = Attributes::new();

    let broken = Auditor::new(AuditLevel::Standard, Arc::new(Down)).with_fail_mode(FailMode::Closed);
    let (plain, record) = broken.decide(&engine, &ctx, &request, &meta);
    assert!(
        record.is_err() && plain.is_allowed(),
        "decide leaves the choice to the caller"
    );
    let (closed, record) = broken.decide_closed(&engine, &ctx, &request, &meta);
    assert!(record.is_err());
    assert!(!closed.is_allowed());
    assert!(closed.warnings.iter().any(|w| w.starts_with("audit:")));

    let healthy = Auditor::new(AuditLevel::Standard, Arc::new(MemoryAuditLog::new()));
    let (decision, record) = healthy.decide_closed(&engine, &ctx, &request, &meta);
    assert!(record.is_ok() && decision.is_allowed());
}
