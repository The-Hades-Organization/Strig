//! Strig: authorization decisions you can explain and audit.
//!
//! One engine resolves three access models over the same permission catalog:
//!
//! - **RBAC**: roles with inheritance ([`RoleGraph`]) and assignment scoped to a resource
//!   ([`RoleAssignment`]).
//! - **ABAC**: serializable conditions over attributes of the subject, the resource and the
//!   environment ([`Condition`]), with custom functions you can register ([`ConditionRegistry`]).
//! - **ReBAC**: Zanzibar-style relations ([`RelationSchema`], [`TupleStore`]), used as the
//!   subject of a grant ([`SubjectMatcher::Relation`]).
//!
//! The crate does not authenticate anyone: the [`Subject`] you pass is taken as already
//! established. It does no IO, needs no async runtime, and compiles to WebAssembly.
//!
//! # Quick start
//!
//! Declare a [`Catalog`] of permissions, build an [`Engine`], hand it grants through a
//! [`Context`], and ask. A decision comes with its [`Reason`], and
//! [`Engine::why_not`] says what would turn a denial into an allow.
//!
//! ```
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! use strig::*;
//!
//! let catalog = Catalog::builder()
//!     .target_kinds(["project"])
//!     .broad_target("org")
//!     .permission(PermissionDef::new("project.view").targets(["project"]))
//!     .permission(PermissionDef::new("project.edit").targets(["project"]))
//!     .build()?;
//! let engine = Engine::builder(catalog).build()?;
//!
//! // Members may view any project.
//! let grants = vec![Grant::allow(
//!     "g1",
//!     SubjectMatcher::role("member"),
//!     "project.view",
//!     TargetSelector::kind("project"),
//! )];
//! let ana = Subject::user("ana").with_role("member");
//! let project = Resource::new("project", "p1").within("org", "acme");
//! let ctx = Context::new(&grants);
//!
//! let view = engine.decide(&ctx, &Request::new(&ana, "project.view", &project));
//! assert_eq!(view.effect, Effect::Allow);
//!
//! // Nothing grants editing: deny is the default.
//! let edit = Request::new(&ana, "project.edit", &project);
//! assert_eq!(engine.decide(&ctx, &edit).effect, Effect::Deny);
//!
//! // What would allow it?
//! let remedies = engine.why_not(&ctx, &edit, &WhyNotOptions::default());
//! assert!(remedies.is_some_and(|r| !r.remedies.is_empty()));
//! # Ok(())
//! # }
//! ```
//!
//! # How a decision is made
//!
//! A decision goes through three stages: overrides ([`Override`]), collection of the applicable
//! grants and combination by a [`Strategy`]. The default strategy ([`DenyOverrides`]) lets any
//! applicable `deny` win, at any target. [`MostSpecific`] lets the most specific target decide
//! instead and, within it, `deny` beats `allow`. A condition or relation that cannot be evaluated
//! never opens access.
//!
//! # Where to go
//!
//! - Ask: [`engine`] ([`Engine`], [`Context`]), [`decision`], [`explain`], [`why_not`] and
//!   [`query`] (listings, `who_can`).
//! - Describe the policy: [`catalog`], [`grant`], [`subject`], [`resource`], [`rbac`], [`rebac`],
//!   [`condition`], [`overrides`], [`strategy`], [`field`], [`validity`].
//! - Change it under rules: [`governance`] ([`Governance`] applies invariants before a change is
//!   persisted), [`pending`] (approvals), [`recert`] (periodic review), [`impact`] (what a change
//!   would do), and with the `audit` feature [`audit`], the hash-chained record of each decision.
//! - Load it from a file: [`spec`] (JSON, TOML, YAML) and, with the `dsl` feature, [`dsl`], the
//!   policy language.
//!
//! Real time, caching and transports live in `strig-sync` and the adapter crates. The full guide
//! is at <https://strig.vercel.app/docs> and the
//! [repository README](https://github.com/The-Hades-Organization/Strig).

mod graph;
mod obs;

pub mod attr;
#[cfg(feature = "audit")]
pub mod audit;
#[cfg(feature = "audit")]
pub mod audit_report;
pub mod catalog;
pub mod condition;
pub mod decision;
#[cfg(feature = "dsl")]
pub mod dsl;
pub mod engine;
#[cfg(feature = "exclusive")]
pub mod exclusive;
/// Battery of scenarios every [`ExclusiveStore`] implementation must pass. Test support (feature `conformance`), outside the stable API.
#[cfg(feature = "conformance")]
#[path = "exclusive_conformance.rs"]
pub mod exclusive_conformance;
pub mod explain;
pub mod field;
pub mod governance;
pub mod grant;
pub mod impact;
#[cfg(feature = "import")]
pub mod import;
#[cfg(feature = "audit")]
pub mod merkle;
pub mod overrides;
pub mod pending;
pub mod query;
pub mod rbac;
pub mod rebac;
pub mod recert;
pub mod resource;
pub mod revision;
pub mod separation;
pub mod spec;
pub mod strategy;
pub mod subject;
pub mod template;
#[cfg(feature = "timestamp")]
pub mod timestamp;
pub mod validity;
pub mod why_not;

pub use attr::{Attributes, Value};
#[cfg(feature = "audit")]
pub use audit::{
    AUDIT_FORMAT, AuditAction, AuditError, AuditLevel, AuditOutcome, AuditRecord, AuditSink, AuditStats, AuditStatus,
    Auditor, ChainError, DropHook, DroppedRecord, Emitted, FailMode, JsonLinesAudit, MemoryAuditLog, PendingQueue,
    PendingRef, PolicyRef, RecertRef, Redactor, RetryPolicy, RoleChange, chain_head, mask_attributes, verify_chain,
    verify_chain_anchored, verify_json_lines,
};
pub use catalog::{
    ActionConflict, Catalog, CatalogBuilder, CatalogError, CatalogErrors, CatalogExport, CatalogRule, ExclusiveKind,
    FnRule, MutualExclusion, PermissionDef, RequireMeta,
};
pub use condition::{Condition, ConditionError, ConditionRegistry, EvalContext, Operand};
pub use decision::{Decision, Reason, Request};
pub use engine::{CapabilitySet, Context, Engine, EngineBuilder, EngineError, GrantError};
#[cfg(feature = "exclusive")]
pub use exclusive::{
    Acquisition, Claim, ExclusiveError, ExclusivePermissions, ExclusiveRegistry, ExclusiveStore, Lease,
    MemoryExclusiveStore, OwnedChange, Preemption, StoreError, Terms, priority_from_attr,
};
pub use explain::{
    ConditionTrace, Explanation, GrantTrace, OverrideOutcome, OverrideStep, PrerequisiteStep, TraceResult, Verdict,
    trace_condition, trace_condition_at,
};
pub use field::{FieldExplanation, FieldSet, FieldVerdict};
pub use governance::{
    AppliedWithImpact, Bypass, CatalogConformance, Forbid, Governance, GovernanceAt, Invariant, ManagementOnly,
    Mutation, MutationKind, NoEscalation, NoLockout, NoSelfManagement, NonDelegable, Prerequisites, Proposal,
    RequirePermission, Suggestion, Violation,
};
pub use grant::{Effect, Grant, GrantIndex, GrantSource, SubjectMatcher, TargetSelector};
pub use impact::{
    AUDIT_EXAMPLES, Access, AccessChange, Impact, ImpactOptions, ImpactSource, ImpactSummary, PotentialClash,
    SampleSpec,
};
pub use overrides::{
    FnOverride, Override, OverrideGate, OverrideReach, PermissionHolder, ReachRequest, ResourceOwner, SubjectsRequest,
};
pub use pending::elevation::{
    BreakGlassRule, Elevated, ElevationInfo, ElevationKey, ElevationLimit, ElevationPolicy, ElevationRequest,
    ElevationRule, ElevationTarget, Elevations, ReviewState, Revocation, Revoked,
};
pub use pending::{
    ApprovalError, ApprovalPolicy, ApprovalRule, Approvals, Approved, ImpactReview, MemoryPendingStore, PendingError,
    PendingRequest, PendingStatus, PendingStore, Proposed, Review, RoleDelta, SubjectSource,
};
pub use query::{
    AccessFilter, AccessVia, CheckAnswer, Expr, FilterOutcome, FilterResidual, FilterResolution, FilterShape,
    InMemorySubjects, PartyAccess, PathLayout, QueryContext, QueryError, QueryLimits, SubjectRef, SubjectResolver,
    WhoCan, WhoCanEntry, WhoCanExcept,
};
pub use rbac::{RbacError, RoleGraph};
pub use rebac::{
    CaveatContext, InMemoryTuples, RebacError, RelationSchema, Rewrite, Standing, Tuple, TupleCaveat, TupleIndex,
    TupleStore, TupleStoreError, TupleSubject,
};
pub use recert::{
    Campaign, CampaignReport, CampaignSpec, CampaignStatus, Closed, Decided, DefaultAction, Delegation, ItemState,
    MemoryRecertStore, RecertDecision, RecertError, RecertItem, RecertScope, RecertStore, RecertTarget,
    Recertifications, ReviewerRoute, ReviewerRule, ReviewerTally,
};
pub use resource::{Anchor, GLOBAL, ObjectRef, Resource};
pub use revision::{DEFAULT_SCOPE, MemoryRevisions, Reached, Revised, Revision, RevisionParseError, RevisionSource};
pub use separation::{Clash, SEPARATION_PREFIX, SeparationOfDuties, SeparationRule, clashes_of};
pub use spec::{
    EngineSpec, InvariantSpec, OverrideRule, OverrideSpec, RelationSpec, ReserveSpec, RoleSpec, SpecError, StrategySpec,
};
pub use strategy::{
    Candidate, DenyOverrides, FirstApplicable, MostSpecific, NativeStrategy, PermitOverrides, Strategy,
};
pub use subject::{ANONYMOUS, AUTHENTICATED, RoleAssignment, Subject};
pub use template::{Materialized, RoleTemplate, TemplateGrant};
pub use validity::{Validity, ValidityError, next_boundary};
pub use why_not::{Cause, Caveat, Change, Remedies, Remedy, WhyNotOptions};
