//! A masked attribute value does not come back through the text of a decision record.

use std::sync::Arc;

use strig::audit::{AuditLevel, Auditor, MemoryAuditLog, mask_attributes};
use strig::{
    Attributes, Catalog, Condition, Context, Engine, Grant, Operand, PermissionDef, Request, Resource, Subject,
    SubjectMatcher, TargetSelector,
};

const SECRET: &str = "123-45-6789";

fn recorded(level: AuditLevel) -> String {
    let catalog = Catalog::builder()
        .target_kinds(["document"])
        .permission(PermissionDef::new("doc.view").targets(["document"]))
        .build()
        .unwrap();
    let engine = Engine::builder(catalog).build().unwrap();
    let grants = vec![
        Grant::allow("g", SubjectMatcher::Any, "doc.view", TargetSelector::kind("document"))
            .when(Condition::lt(Operand::attr("subject.ssn"), Operand::lit(18))),
    ];
    let subject = Subject::user("alice").with_attr("ssn", SECRET);
    let resource = Resource::new("document", "d1");
    let log = Arc::new(MemoryAuditLog::new());
    let auditor = Auditor::new(level, log.clone()).with_redactor(mask_attributes(["ssn"], "[redacted]"));
    let (_, record) = auditor.decide(
        &engine,
        &Context::new(&grants),
        &Request::new(&subject, "doc.view", &resource),
        &Attributes::new(),
    );
    record.unwrap();
    log.records()
        .iter()
        .map(|r| serde_json::to_string(r).unwrap())
        .collect()
}

#[test]
fn masked_values_are_not_quoted_in_traces_or_warnings() {
    for level in [AuditLevel::Detailed, AuditLevel::Forensic] {
        let text = recorded(level);
        assert!(!text.contains(SECRET), "{level:?}: {text}");
        assert!(text.contains("[redacted]"), "{level:?}");
    }
}
