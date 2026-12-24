//! Approval flow for a [`Mutation`]: a change the [`ApprovalPolicy`] marks as needing approval does not
//! apply on the spot. It becomes a [`PendingRequest`] that another actor approves or refuses.
//!
//! - **Where the policy lives.** Per kind of change ([`MutationKind`]): a rule names the permission an
//!   approver must hold, and the resource they must hold it on. A kind with no rule applies at once, as
//!   [`Governance::apply`] always did.
//! - **Propose.** The invariants judge the change first, so a request that could never apply is refused
//!   up front; a change that passes is stored as pending, with an optional expiry.
//! - **Approve or refuse.** The approver needs the rule's permission and is never the author. An approval
//!   runs the invariants again over the grants as they are *now*, with the author as the actor, and only
//!   then applies; if they refuse, the request stays pending and the violations come back. A refusal
//!   carries a reason.
//! - **Current subjects.** A request keeps the author and the target of a role change as they were when
//!   it was proposed. With [`Approvals::with_subjects`], an approval reads both again from a
//!   [`SubjectSource`] and judges and applies the change against what they hold now; a role change comes
//!   back as a [`RoleDelta`] to apply over the roles the host stores, never as a whole subject. Without a
//!   source, an approval of a role change is refused, because the roles it would judge may be stale.
//! - **Impact.** With [`Approvals::with_impact`], a proposal stores what the change does to access
//!   ([`Impact`]) in the request, so the approver sees it. Approving recomputes it over the grants as
//!   they are now (they may have changed since the proposal); [`Approvals::review_impact`] shows both
//!   before deciding, and an approved request keeps the recomputed one.
//! - **Expiry.** A request is expired from the instant `expires_at` on. [`Approvals::expire_due`] closes
//!   the ones due; approving or refusing one that is due closes it too.
//! - **Audit.** With the `audit` feature and an auditor on the [`Governance`], every step is a record:
//!   `mutation_propose`, `mutation_approve`, `mutation_reject` and `mutation_expire`, under the fail mode
//!   of the call. The approval record is written before the change is applied, so a failed write never
//!   leaves an applied change the trail does not know about.
//!
//! The crate reads no clock: every step takes the instant. Requests live in a [`PendingStore`];
//! [`MemoryPendingStore`] is the in-memory one. The caller persists the grants an approval returns, as
//! with [`Governance::apply`]. Two approvers of the same request must not run at once: the store's
//! [`PendingStore::update`] refuses a request that is no longer pending, and a host with several
//! processes serialises approvals per request (a lock, a transaction) before applying the grants.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, MutexGuard};

use serde::{Deserialize, Serialize};

use crate::attr::{Attributes, Value};
#[cfg(feature = "audit")]
use crate::audit::{AuditAction, AuditOutcome, FailMode, PendingRef};
use crate::decision::Request;
use crate::engine::{Context, Engine};
use crate::governance::{Governance, Mutation, MutationKind, Violation, same_subject};
use crate::grant::Grant;
use crate::impact::{Impact, ImpactOptions};
use crate::rebac::TupleStore;
use crate::resource::Resource;
use crate::subject::{RoleAssignment, Subject};

pub mod elevation;

use elevation::ElevationInfo;

/// Where the approval flow reads who a subject is *now*, roles included. The host implements it over
/// wherever it keeps the roles; an `Err` (the subject cannot be read) refuses the approval.
pub trait SubjectSource: Send + Sync {
    /// `subject` as it stands now: same identity, the roles (and attributes) the host holds today.
    ///
    /// # Errors
    ///
    /// Any `Err` means the subject cannot be read. The approval is then refused with the message in a
    /// `current_subject` violation, and the request stays pending. The subject returned must have the
    /// same id as `subject`, or the approval is refused too.
    fn current(&self, subject: &Subject) -> Result<Subject, String>;
}

impl<F> SubjectSource for F
where
    F: Fn(&Subject) -> Result<Subject, String> + Send + Sync,
{
    fn current(&self, subject: &Subject) -> Result<Subject, String> {
        self(subject)
    }
}

/// One role assignment given or taken, to apply over the roles the host stores now.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct RoleDelta {
    /// Kind of the subject whose roles change (`user`).
    pub subject_kind: String,
    /// Id of the subject. `None` only when the subject had no id, which an approved change never has.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_id: Option<String>,
    /// The assignment given or taken, with its scope and validity window.
    pub role: RoleAssignment,
    /// `true` gives the role, `false` takes it.
    pub assigned: bool,
}

impl RoleDelta {
    /// The delta that gives (`assigned`) or takes `role` for `subject`.
    pub fn new(subject: &Subject, role: RoleAssignment, assigned: bool) -> Self {
        Self {
            subject_kind: subject.kind.clone(),
            subject_id: subject.id.clone(),
            role,
            assigned,
        }
    }

    /// The delta of a role change; `None` for a grant change.
    pub fn from_mutation(mutation: &Mutation) -> Option<Self> {
        let (subject, role, assigned) = mutation.role_change()?;
        Some(Self::new(subject, role.clone(), assigned))
    }

    /// The assignments after the change, over `roles` (the ones the host stores now).
    pub fn apply_to(&self, roles: &mut Vec<RoleAssignment>) {
        if !self.assigned {
            roles.retain(|r| r != &self.role);
        } else if !roles.contains(&self.role) {
            roles.push(self.role.clone());
        }
    }

    /// `subject` with the change applied.
    pub fn applied_to(&self, subject: &Subject) -> Subject {
        let mut next = subject.clone();
        self.apply_to(&mut next.roles);
        next
    }
}

/// Who may approve a kind of change: whoever holds `permission` on `resource`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ApprovalRule {
    /// The kind of change the rule covers.
    pub kind: MutationKind,
    /// The permission the approver must hold.
    pub permission: String,
    /// The resource the approver must hold it on.
    pub resource: Resource,
}

/// The kinds of change that wait for approval.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ApprovalPolicy {
    rules: Vec<ApprovalRule>,
}

impl ApprovalPolicy {
    /// No kind needs approval.
    pub fn new() -> Self {
        Self::default()
    }

    /// A policy from `rules`. If two rules cover one kind, [`ApprovalPolicy::rule_for`] returns the
    /// first; [`ApprovalPolicy::require`] replaces instead.
    pub fn from_rules(rules: impl IntoIterator<Item = ApprovalRule>) -> Self {
        Self {
            rules: rules.into_iter().collect(),
        }
    }

    /// `kind` waits for an approver holding `permission` on `resource`. A later rule for the same kind
    /// replaces the earlier one.
    #[must_use]
    pub fn require(mut self, kind: MutationKind, permission: impl Into<String>, resource: Resource) -> Self {
        self.rules.retain(|r| r.kind != kind);
        self.rules.push(ApprovalRule {
            kind,
            permission: permission.into(),
            resource,
        });
        self
    }

    /// Every kind of change waits for an approver holding `permission` on `resource`.
    #[must_use]
    pub fn require_all(self, permission: impl Into<String>, resource: Resource) -> Self {
        let permission = permission.into();
        MutationKind::ALL.into_iter().fold(self, |policy, kind| {
            policy.require(kind, permission.clone(), resource.clone())
        })
    }

    /// The rule for the kind of `mutation`, or `None` when that kind needs no approval.
    pub fn rule_for(&self, mutation: &Mutation) -> Option<&ApprovalRule> {
        let kind = mutation.kind();
        self.rules.iter().find(|r| r.kind == kind)
    }

    /// All the rules.
    pub fn rules(&self) -> &[ApprovalRule] {
        &self.rules
    }
}

/// Where a request stands. Only `Pending` can still change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", rename_all_fields = "camelCase")]
pub enum PendingStatus {
    /// Waiting for an approver.
    Pending,
    /// Approved and applied.
    Approved {
        /// Who approved: the approver's id, or their kind when they have none.
        by: String,
        /// The instant of the approval, in milliseconds since the Unix epoch.
        at: u64,
    },
    /// Refused by an approver.
    Rejected {
        /// Who refused: the approver's id, or their kind when they have none.
        by: String,
        /// The instant of the refusal, in milliseconds since the Unix epoch.
        at: u64,
        /// Why, as the approver gave it. Never empty.
        reason: String,
    },
    /// Closed because `expires_at` passed before anyone decided.
    Expired {
        /// The instant it was closed, in milliseconds since the Unix epoch. Not the expiry itself.
        at: u64,
    },
}

/// A change waiting for another actor.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct PendingRequest {
    /// Identifier the proposer chose. Unique in the [`PendingStore`]; [`Approvals::propose`] refuses an empty one.
    pub id: String,
    /// Whoever proposed the change. The invariants judge the change as this actor, at proposal and at approval.
    pub actor: Subject,
    /// The change to apply on approval.
    pub mutation: Mutation,
    /// Milliseconds since the Unix epoch.
    pub requested_at: u64,
    /// From this instant on nobody can decide the request any more.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    /// Where the request stands.
    pub status: PendingStatus,
    /// What the change does to access: computed when it was proposed, and again when it was approved.
    /// Absent when the flow ran without [`Approvals::with_impact`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub impact: Option<Impact>,
    /// Present when the request is a time-boxed elevation ([`elevation`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub elevation: Option<ElevationInfo>,
}

impl PendingRequest {
    /// A pending request with no expiry and no impact.
    pub fn new(id: impl Into<String>, actor: Subject, mutation: Mutation, requested_at: u64) -> Self {
        Self {
            id: id.into(),
            actor,
            mutation,
            requested_at,
            expires_at: None,
            status: PendingStatus::Pending,
            impact: None,
            elevation: None,
        }
    }

    /// Sets the expiry, in milliseconds since the Unix epoch. `None` clears it.
    #[must_use]
    pub fn expiring_at(mut self, expires_at: Option<u64>) -> Self {
        self.expires_at = expires_at;
        self
    }

    /// Sets the status.
    #[must_use]
    pub fn with_status(mut self, status: PendingStatus) -> Self {
        self.status = status;
        self
    }

    /// Attaches the impact of the change.
    #[must_use]
    pub fn with_impact(mut self, impact: Impact) -> Self {
        self.impact = Some(impact);
        self
    }

    /// Marks the request as a time-boxed elevation.
    #[must_use]
    pub fn with_elevation(mut self, elevation: ElevationInfo) -> Self {
        self.elevation = Some(elevation);
        self
    }

    /// Whether the request is still waiting. A pending request can also be [due](PendingRequest::is_due).
    pub fn is_pending(&self) -> bool {
        self.status == PendingStatus::Pending
    }

    /// Whether the expiry has been reached at `now`: `now >= expires_at`. Never true without an expiry.
    pub fn is_due(&self, now: u64) -> bool {
        self.expires_at.is_some_and(|at| now >= at)
    }

    /// Grant id, or `role@subject` (`role#scope@subject` with a scope) for a role change.
    pub fn target(&self) -> String {
        match &self.mutation {
            Mutation::Add(grant) => grant.id.clone(),
            Mutation::Remove { id } => id.clone(),
            Mutation::AssignRole { subject, role } | Mutation::RevokeRole { subject, role } => {
                let who = subject
                    .id
                    .clone()
                    .unwrap_or_else(|| format!("{}:<anonymous>", subject.kind));
                match &role.scope {
                    Some(scope) => format!("{}#{scope}@{who}", role.role),
                    None => format!("{}@{who}", role.role),
                }
            }
        }
    }

    #[cfg(feature = "audit")]
    fn author(&self) -> String {
        self.actor.id.clone().unwrap_or_else(|| self.actor.kind.clone())
    }
}

/// Error of a [`PendingStore`].
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum PendingError {
    /// A request with this id is already stored.
    #[error("request {0} already exists")]
    Duplicate(String),
    /// No request has this id.
    #[error("request {0} does not exist")]
    Unknown(String),
    /// The request was already decided or expired, so it cannot be decided again.
    #[error("request {0} is no longer pending")]
    NotPending(String),
    /// The store itself failed (connection, serialization). Carries the store's message.
    #[error("request store failure: {0}")]
    Store(String),
}

/// Where the requests are kept. Implementations are shared between threads.
pub trait PendingStore: Send + Sync {
    /// Stores a new request.
    ///
    /// # Errors
    ///
    /// [`PendingError::Duplicate`] if the id is taken, [`PendingError::Store`] if the store fails.
    fn insert(&self, request: PendingRequest) -> Result<(), PendingError>;

    /// The request with this id, or `None` if there is none.
    ///
    /// # Errors
    ///
    /// [`PendingError::Store`] if the store fails.
    fn get(&self, id: &str) -> Result<Option<PendingRequest>, PendingError>;

    /// Replaces the request with the same id. It must fail with [`PendingError::NotPending`] when the stored
    /// request is no longer pending, so a decided request is never decided again.
    ///
    /// # Errors
    ///
    /// [`PendingError::Unknown`] if no request has the id, [`PendingError::NotPending`] as above,
    /// [`PendingError::Store`] if the store fails.
    fn update(&self, request: PendingRequest) -> Result<(), PendingError>;

    /// Every request, whatever its status, oldest first.
    ///
    /// # Errors
    ///
    /// [`PendingError::Store`] if the store fails.
    fn list(&self) -> Result<Vec<PendingRequest>, PendingError>;

    /// Replaces the request with the same id whatever its status, to keep the bookkeeping of a decided
    /// elevation (its revocation, its break-glass review). Only [`elevation`] calls it, and it never
    /// changes `status`. A store that cannot do it keeps the default, which refuses, and the elevation
    /// operations that need it are refused with it.
    ///
    /// # Errors
    ///
    /// [`PendingError::Unknown`] if no request has the id, [`PendingError::NotPending`] if the stored
    /// status differs from the one given, [`PendingError::Store`] if the store fails. The default
    /// returns [`PendingError::Store`] always.
    fn annotate(&self, request: PendingRequest) -> Result<(), PendingError> {
        Err(PendingError::Store(format!(
            "the store does not annotate request {}",
            request.id
        )))
    }
}

/// [`PendingStore`] in memory.
#[derive(Debug, Default)]
pub struct MemoryPendingStore {
    requests: Mutex<BTreeMap<String, PendingRequest>>,
}

impl MemoryPendingStore {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, BTreeMap<String, PendingRequest>> {
        self.requests.lock().unwrap_or_else(|p| p.into_inner())
    }
}

impl PendingStore for MemoryPendingStore {
    fn insert(&self, request: PendingRequest) -> Result<(), PendingError> {
        let mut requests = self.lock();
        if requests.contains_key(&request.id) {
            return Err(PendingError::Duplicate(request.id));
        }
        requests.insert(request.id.clone(), request);
        Ok(())
    }

    fn get(&self, id: &str) -> Result<Option<PendingRequest>, PendingError> {
        Ok(self.lock().get(id).cloned())
    }

    fn update(&self, request: PendingRequest) -> Result<(), PendingError> {
        let mut requests = self.lock();
        match requests.get_mut(&request.id) {
            None => Err(PendingError::Unknown(request.id)),
            Some(stored) if !stored.is_pending() => Err(PendingError::NotPending(request.id)),
            Some(stored) => {
                *stored = request;
                Ok(())
            }
        }
    }

    fn annotate(&self, request: PendingRequest) -> Result<(), PendingError> {
        match self.lock().get_mut(&request.id) {
            None => Err(PendingError::Unknown(request.id)),
            Some(stored) if stored.status != request.status => Err(PendingError::NotPending(request.id)),
            Some(stored) => {
                let mut request = request;
                // A concurrent annotation of the other kind (a revocation, a review) is not lost.
                if let (Some(kept), Some(next)) = (stored.elevation.as_ref(), request.elevation.as_mut()) {
                    if next.revoked.is_none() {
                        next.revoked.clone_from(&kept.revoked);
                    }
                    if matches!(kept.review, Some(elevation::ReviewState::Closed { .. })) {
                        next.review.clone_from(&kept.review);
                    }
                }
                *stored = request;
                Ok(())
            }
        }
    }

    fn list(&self) -> Result<Vec<PendingRequest>, PendingError> {
        let mut all: Vec<PendingRequest> = self.lock().values().cloned().collect();
        all.sort_by(|a, b| a.requested_at.cmp(&b.requested_at).then_with(|| a.id.cmp(&b.id)));
        Ok(all)
    }
}

/// Why a step of the approval flow did not happen.
#[derive(Debug, thiserror::Error, PartialEq)]
#[non_exhaustive]
pub enum ApprovalError {
    /// The invariants, the approval rule or the audit refused. The request, if any, stays as it was.
    #[error("refused: {}", .0.iter().map(ToString::to_string).collect::<Vec<_>>().join("; "))]
    Refused(Vec<Violation>),
    /// The request ran out of time; it is now `expired`.
    #[error("request {0} has expired")]
    Expired(String),
    /// The [`PendingStore`] failed or does not know the request.
    #[error(transparent)]
    Store(#[from] PendingError),
}

impl ApprovalError {
    fn refused(invariant: &str, message: impl Into<String>) -> Self {
        Self::Refused(vec![Violation::new(invariant, message)])
    }
}

/// What a change is judged against: the grants as they are now, the tuples, the instant and the
/// metadata of the call (ip, request id, reason) that the audit keeps from the `detailed` level.
#[derive(Clone, Copy)]
#[non_exhaustive]
pub struct Review<'a> {
    /// The engine whose catalog, roles and rules judge the change.
    pub engine: &'a Engine,
    /// The grants as they are now.
    pub current: &'a [Grant],
    /// The ReBAC tuples that relation grants read. Without them a relation grant matches nobody.
    pub tuples: Option<&'a dyn TupleStore>,
    /// The instant, in milliseconds since the Unix epoch. The crate reads no clock.
    pub now: u64,
    /// Request metadata (ip, request id, reason) for the audit record.
    pub meta: &'a Attributes,
}

impl<'a> Review<'a> {
    /// A review with no tuples.
    pub fn new(engine: &'a Engine, current: &'a [Grant], now: u64, meta: &'a Attributes) -> Self {
        Self {
            engine,
            current,
            tuples: None,
            now,
            meta,
        }
    }

    /// Reads relation tuples from `tuples`.
    #[must_use]
    pub fn with_tuples(mut self, tuples: &'a dyn TupleStore) -> Self {
        self.tuples = Some(tuples);
        self
    }

    /// The same review judged at another instant.
    #[must_use]
    pub fn with_now(mut self, now: u64) -> Self {
        self.now = now;
        self
    }

    /// The same review against another set of grants.
    #[must_use]
    pub fn with_current(mut self, current: &'a [Grant]) -> Self {
        self.current = current;
        self
    }
}

/// The outcome of [`Approvals::propose`].
#[derive(Debug, Clone, PartialEq)]
#[allow(clippy::large_enum_variant)]
#[non_exhaustive]
pub enum Proposed {
    /// The policy asks no approval for this kind of change: it went through the governance and these are
    /// the grants after it.
    Applied(Vec<Grant>),
    /// The change waits for an approver.
    Pending(PendingRequest),
}

/// A request approved and applied: the grants to persist (unchanged for a role change, which comes back
/// as `role_delta`) and the request as it now stands.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct Approved {
    /// The grants after the change, to persist.
    pub grants: Vec<Grant>,
    /// The role change to apply over the roles the host stores now. `request.mutation` keeps the subject
    /// as it was proposed, which may be stale: do not write [`Mutation::subject_after`] of it.
    pub role_delta: Option<RoleDelta>,
    /// The request as it now stands; its `impact` is the one recomputed at the approval.
    pub request: PendingRequest,
    /// The impact the request had when it was proposed, to compare with `request.impact`.
    pub proposed_impact: Option<Impact>,
}

/// The impact of a pending request as proposed and as it would be now, from [`Approvals::review_impact`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct ImpactReview {
    /// The impact stored when the change was proposed. `None` without [`Approvals::with_impact`].
    pub proposed: Option<Impact>,
    /// The impact over the grants as they are now. `None` without [`Approvals::with_impact`], or when
    /// it cannot be computed (the change would be refused now).
    pub current: Option<Impact>,
    /// The grants moved the answer since the proposal.
    pub changed: bool,
}

/// The approval flow over a [`Governance`], an [`ApprovalPolicy`] and a [`PendingStore`].
///
/// It borrows all three and keeps no state of its own, so it is cheap to build per request. Start
/// with [`Approvals::propose`], then [`Approvals::approve`] or [`Approvals::reject`] from another
/// actor. See the [module](self) for the whole flow.
///
/// # Examples
///
/// A change to the grants waits for someone who holds `org.manage`:
///
/// ```
/// use strig::*;
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let catalog = Catalog::builder()
///     .target_kinds(["project"])
///     .broad_target("org")
///     .permission(PermissionDef::new("project.view").targets(["project"]))
///     .permission(PermissionDef::new("org.manage").targets(["org"]))
///     .build()?;
/// let engine = Engine::builder(catalog).build()?;
/// let current = vec![Grant::allow(
///     "admins",
///     SubjectMatcher::role("admin"),
///     "org.manage",
///     TargetSelector::exact("org", "acme"),
/// )];
///
/// let governance = Governance::new().with(CatalogConformance);
/// let policy = ApprovalPolicy::new().require(MutationKind::Add, "org.manage", Resource::new("org", "acme"));
/// let store = MemoryPendingStore::new();
/// let flow = Approvals::new(&governance, &policy, &store);
///
/// let now = 1_000; // the crate reads no clock
/// let meta = Attributes::new();
/// let review = Review::new(&engine, &current, now, &meta);
///
/// // Ana proposes a grant. It is kept, not applied, and expires in an hour.
/// let change = Mutation::Add(Grant::allow(
///     "members-view",
///     SubjectMatcher::role("member"),
///     "project.view",
///     TargetSelector::kind("project"),
/// ));
/// let ana = Subject::user("ana");
/// let Proposed::Pending(request) = flow.propose(&review, &ana, &change, "req-1", Some(now + 3_600_000))? else {
///     unreachable!("the policy covers Add");
/// };
/// assert!(request.is_pending());
///
/// // Ana cannot approve her own request.
/// assert!(flow.approve(&review, &ana, "req-1").is_err());
///
/// // An administrator can. The grants to persist come back in `approved`.
/// let root = Subject::user("root").with_role("admin");
/// let approved = flow.approve(&review, &root, "req-1")?;
/// assert_eq!(approved.grants.len(), 2);
/// # Ok(())
/// # }
/// ```
pub struct Approvals<'a> {
    governance: &'a Governance,
    policy: &'a ApprovalPolicy,
    store: &'a dyn PendingStore,
    impact: Option<&'a ImpactOptions<'a>>,
    subjects: Option<&'a dyn SubjectSource>,
    distinct_roles: bool,
    /// Set by the elevation flow, which decides its own requests through this type.
    elevations: bool,
    #[cfg(feature = "audit")]
    call_mode: Option<FailMode>,
}

const CURRENT_SUBJECT: &str = "current_subject";
const DISTINCT_ROLES: &str = "distinct_approver_roles";
const SELF_APPROVAL: &str = "no_self_approval";
const APPROVAL_PERMISSION: &str = "require_approval_permission";
const SYSTEM_KIND: &str = "system";
const SYSTEM_ID: &str = "strig-expiry";

impl<'a> Approvals<'a> {
    /// A flow with no subject source, no impact and no distinct-role rule.
    pub fn new(governance: &'a Governance, policy: &'a ApprovalPolicy, store: &'a dyn PendingStore) -> Self {
        Self {
            governance,
            policy,
            store,
            impact: None,
            subjects: None,
            distinct_roles: false,
            elevations: false,
            #[cfg(feature = "audit")]
            call_mode: None,
        }
    }

    /// Reads the author and the target of a role change again from `source` when a request is approved,
    /// so the change is judged and applied against what they hold now. Without it an approval of a role
    /// change is refused; see the [module](self).
    #[must_use]
    pub fn with_subjects(mut self, source: &'a dyn SubjectSource) -> Self {
        self.subjects = Some(source);
        self
    }

    /// The author and the change as they stand now. With a source, both are read again; without one, a
    /// grant change keeps the author as proposed and a role change cannot be judged.
    fn current_view(&self, request: &PendingRequest) -> Result<(Subject, Mutation), Vec<Violation>> {
        let refuse = |message: String| vec![Violation::new(CURRENT_SUBJECT, message)];
        let Some(source) = self.subjects else {
            return match request.mutation.role_change() {
                Some(_) => Err(refuse(
                    "without a subject source there is no way to judge the role change against the current state"
                        .into(),
                )),
                None => Ok((request.actor.clone(), request.mutation.clone())),
            };
        };
        let read = |subject: &Subject| -> Result<Subject, Vec<Violation>> {
            if subject.id.is_none() {
                return Ok(subject.clone());
            }
            let now = source
                .current(subject)
                .map_err(|e| refuse(format!("could not read the current subject: {e}")))?;
            if now.id != subject.id {
                return Err(refuse("the source returned another subject".into()));
            }
            Ok(now)
        };
        let actor = read(&request.actor)?;
        let mutation = match &request.mutation {
            Mutation::AssignRole { subject, role } | Mutation::RevokeRole { subject, role } => {
                if subject.id.is_none() {
                    return Err(refuse("the target of the role change must be identified".into()));
                }
                let subject = read(subject)?;
                let role = role.clone();
                match request.mutation {
                    Mutation::AssignRole { .. } => Mutation::AssignRole { subject, role },
                    _ => Mutation::RevokeRole { subject, role },
                }
            }
            other => other.clone(),
        };
        Ok((actor, mutation))
    }

    /// Also refuses an approver who holds a role (or a role that inherits or is inherited by one)
    /// that the author of the request holds: author and approver act with different roles, the
    /// dynamic separation of duties applied to the approval. Without it only the person is
    /// compared, as before.
    #[must_use]
    pub fn with_distinct_roles(mut self) -> Self {
        self.distinct_roles = true;
        self
    }

    /// Computes the [`Impact`] of every change proposed or approved through this flow, over `options`.
    /// The instant is the one of the [`Review`], and `options.tuples` should be the store the review
    /// reads. An impact that cannot be computed (the change is refused) is simply absent.
    #[must_use]
    pub fn with_impact(mut self, options: &'a ImpactOptions<'a>) -> Self {
        self.impact = Some(options);
        self
    }

    fn impact_now(&self, review: &Review<'_>, actor: &Subject, mutation: &Mutation) -> Option<Impact> {
        let options = ImpactOptions {
            now: Some(review.now),
            ..self.impact?.clone()
        };
        self.governance
            .impact(review.engine, actor, review.current, mutation, &options)
            .ok()
    }

    /// The impact of pending request `id` as proposed and as it would be over the grants now, for the
    /// approver to see before deciding. Neither is recorded.
    ///
    /// # Errors
    ///
    /// [`ApprovalError::Store`] when the request does not exist or the store fails.
    pub fn review_impact(&self, review: &Review<'_>, id: &str) -> Result<ImpactReview, ApprovalError> {
        let request = self
            .store
            .get(id)?
            .ok_or_else(|| PendingError::Unknown(id.to_string()))?;
        let (actor, mutation) = self
            .current_view(&request)
            .unwrap_or_else(|_| (request.actor.clone(), request.mutation.clone()));
        let current = self.impact_now(review, &actor, &mutation);
        let changed = request.impact != current;
        Ok(ImpactReview {
            proposed: request.impact,
            current,
            changed,
        })
    }

    /// The [`FailMode`] of every audit record of this flow, over the mode of the permission and the
    /// auditor's default.
    #[cfg(feature = "audit")]
    #[must_use]
    pub fn fail_mode(mut self, mode: FailMode) -> Self {
        self.call_mode = Some(mode);
        self
    }

    /// The requests still waiting at `now`: pending and not due.
    ///
    /// # Errors
    ///
    /// [`PendingError::Store`] when the store cannot be listed.
    pub fn pending(&self, now: u64) -> Result<Vec<PendingRequest>, PendingError> {
        Ok(self
            .store
            .list()?
            .into_iter()
            .filter(|r| r.is_pending() && !r.is_due(now))
            .collect())
    }

    /// `actor` asks for `mutation`. Without a rule for its kind the change goes through the governance
    /// right away. With one, the invariants judge it first and, if they accept, it is stored as a pending
    /// request `id` that expires at `expires_at` (if given). Either way the audit records what happened,
    /// refusals included.
    ///
    /// # Errors
    ///
    /// [`ApprovalError::Refused`] when the change is refused: the id is empty, `expires_at` is not after
    /// `review.now`, or an invariant rejects it (a change the policy does not cover is refused by the
    /// same invariants when it is applied on the spot). [`ApprovalError::Store`] with
    /// [`PendingError::Duplicate`] when the id is taken, or when the store fails. With the `audit`
    /// feature, a record that cannot be written refuses the step.
    pub fn propose(
        &self,
        review: &Review<'_>,
        actor: &Subject,
        mutation: &Mutation,
        id: impl Into<String>,
        expires_at: Option<u64>,
    ) -> Result<Proposed, ApprovalError> {
        crate::obs::approval("propose", || {
            self.propose_inner(review, actor, mutation, id.into(), expires_at, None)
        })
    }

    fn propose_inner(
        &self,
        review: &Review<'_>,
        actor: &Subject,
        mutation: &Mutation,
        id: String,
        expires_at: Option<u64>,
        elevation: Option<ElevationInfo>,
    ) -> Result<Proposed, ApprovalError> {
        let Some(rule) = self.policy.rule_for(mutation) else {
            return self.apply_directly(review, actor, mutation).map(Proposed::Applied);
        };
        let request = PendingRequest {
            id,
            actor: actor.clone(),
            mutation: mutation.clone(),
            requested_at: review.now,
            expires_at,
            status: PendingStatus::Pending,
            impact: None,
            elevation,
        };
        let refuse = |violations: Vec<Violation>| -> ApprovalError {
            match self.record(
                review,
                actor,
                Step::Propose,
                &request,
                Some(violations.as_slice()),
                None,
                rule,
            ) {
                Ok(()) => ApprovalError::Refused(violations),
                Err(audit) => audit,
            }
        };
        if request.id.is_empty() {
            return Err(refuse(vec![Violation::new("mutation", "the request needs an id")]));
        }
        if expires_at.is_some_and(|at| at <= review.now) {
            return Err(refuse(vec![Violation::new(
                "mutation",
                "the request expiry must be after the instant of the request",
            )]));
        }
        if self.store.get(&request.id)?.is_some() {
            return Err(PendingError::Duplicate(request.id.clone()).into());
        }
        if let Err(violations) = self.judge(review, actor, mutation) {
            return Err(refuse(violations));
        }
        self.record(review, actor, Step::Propose, &request, None, None, rule)?;
        let mut request = request;
        request.impact = self.impact_now(review, actor, mutation);
        self.store.insert(request.clone())?;
        Ok(Proposed::Pending(request))
    }

    /// `approver` approves request `id`. Refused, with the request left pending, when the approver is the
    /// author, lacks the rule's permission, or the invariants now refuse the change; the refusal is
    /// audited. On success the change has been applied through the governance and the request is
    /// `approved`.
    ///
    /// # Errors
    ///
    /// [`ApprovalError::Refused`] for the reasons above, or when a role change cannot be judged against
    /// the current subjects (see [`Approvals::with_subjects`]). [`ApprovalError::Expired`] when the
    /// request is due: it is closed as `expired`. [`ApprovalError::Store`] when the request is unknown
    /// ([`PendingError::Unknown`]), already decided ([`PendingError::NotPending`]) or the store fails.
    pub fn approve(&self, review: &Review<'_>, approver: &Subject, id: &str) -> Result<Approved, ApprovalError> {
        crate::obs::approval("approve", || self.approve_inner(review, approver, id))
    }

    fn approve_inner(&self, review: &Review<'_>, approver: &Subject, id: &str) -> Result<Approved, ApprovalError> {
        let (request, rule) = self.open_for_decision(review, id)?;
        self.approve_request(review, approver, request, rule)
    }

    /// Approves `request`, already read from the store and found pending. The store has the last word:
    /// the update fails if someone else decided it meanwhile.
    fn approve_request(
        &self,
        review: &Review<'_>,
        approver: &Subject,
        request: PendingRequest,
        rule: ApprovalRule,
    ) -> Result<Approved, ApprovalError> {
        let refuse = |violations: Vec<Violation>| -> ApprovalError {
            match self.record(
                review,
                approver,
                Step::Approve,
                &request,
                Some(violations.as_slice()),
                None,
                &rule,
            ) {
                Ok(()) => ApprovalError::Refused(violations),
                Err(audit) => audit,
            }
        };
        let (actor, mutation) = match self.current_view(&request) {
            Ok(view) => view,
            Err(violations) => return Err(refuse(violations)),
        };
        let violations = self.approver_violations(review, approver, &actor, &rule);
        if !violations.is_empty() {
            return Err(refuse(violations));
        }
        if let Err(violations) = self.judge(review, &actor, &mutation) {
            return Err(refuse(violations));
        }
        self.record(review, approver, Step::Approve, &request, None, None, &rule)?;
        let current_impact = self.impact_now(review, &actor, &mutation);
        let mut meta = review.meta.clone();
        meta.insert("request_id".into(), Value::Str(request.id.clone()));
        meta.insert("approved_by".into(), Value::Str(subject_label(approver)));
        let grants = self.apply_directly(&Review { meta: &meta, ..*review }, &actor, &mutation)?;
        let mut request = request;
        let proposed_impact = request.impact.take();
        request.impact = current_impact;
        request.status = PendingStatus::Approved {
            by: subject_label(approver),
            at: review.now,
        };
        self.store.update(request.clone())?;
        Ok(Approved {
            grants,
            role_delta: RoleDelta::from_mutation(&mutation),
            request,
            proposed_impact,
        })
    }

    /// `approver` refuses request `id`, with a non-empty `reason`. Same checks on the approver as in
    /// [`Approvals::approve`]; nothing is applied.
    ///
    /// # Errors
    ///
    /// As [`Approvals::approve`], and [`ApprovalError::Refused`] when `reason` is empty or only
    /// whitespace.
    pub fn reject(
        &self,
        review: &Review<'_>,
        approver: &Subject,
        id: &str,
        reason: &str,
    ) -> Result<PendingRequest, ApprovalError> {
        crate::obs::approval("reject", || self.reject_inner(review, approver, id, reason))
    }

    fn reject_inner(
        &self,
        review: &Review<'_>,
        approver: &Subject,
        id: &str,
        reason: &str,
    ) -> Result<PendingRequest, ApprovalError> {
        let (request, rule) = self.open_for_decision(review, id)?;
        let mut violations = self.approver_violations(review, approver, &request.actor, &rule);
        if reason.trim().is_empty() {
            violations.push(Violation::new("mutation", "a rejection needs a reason"));
        }
        if !violations.is_empty() {
            return Err(
                match self.record(
                    review,
                    approver,
                    Step::Reject,
                    &request,
                    Some(violations.as_slice()),
                    Some(reason),
                    &rule,
                ) {
                    Ok(()) => ApprovalError::Refused(violations),
                    Err(audit) => audit,
                },
            );
        }
        self.record(review, approver, Step::Reject, &request, None, Some(reason), &rule)?;
        let mut request = request;
        request.status = PendingStatus::Rejected {
            by: subject_label(approver),
            at: review.now,
            reason: reason.to_string(),
        };
        self.store.update(request.clone())?;
        Ok(request)
    }

    /// Closes every pending request due at `now` and returns them, each with its `mutation_expire` record.
    ///
    /// # Errors
    ///
    /// [`ApprovalError::Store`] when the store fails, and [`ApprovalError::Refused`] when the audit
    /// record of an expiry cannot be written. Requests closed before the failure stay closed.
    pub fn expire_due(&self, now: u64, meta: &Attributes) -> Result<Vec<PendingRequest>, ApprovalError> {
        crate::obs::approval("expire", || self.expire_due_inner(now, meta))
    }

    fn expire_due_inner(&self, now: u64, meta: &Attributes) -> Result<Vec<PendingRequest>, ApprovalError> {
        let mut expired = Vec::new();
        for request in self.store.list()? {
            if request.is_pending() && request.is_due(now) {
                expired.push(self.expire(request, now, meta)?);
            }
        }
        Ok(expired)
    }

    fn expire(
        &self,
        mut request: PendingRequest,
        now: u64,
        meta: &Attributes,
    ) -> Result<PendingRequest, ApprovalError> {
        let rule = self.policy.rule_for(&request.mutation);
        #[cfg(feature = "audit")]
        if let Some(auditor) = self.governance.auditor() {
            let system = Subject::of_kind(SYSTEM_KIND, SYSTEM_ID);
            auditor
                .pending_event(
                    &system,
                    AuditAction::MutationExpire,
                    pending_ref(&request, None),
                    AuditOutcome::Applied,
                    &[],
                    meta,
                    rule.map(|r| r.permission.as_str()),
                    self.call_mode,
                    now,
                )
                .map_err(|e| ApprovalError::refused("audit", e.to_string()))?;
        }
        #[cfg(not(feature = "audit"))]
        let _ = (meta, rule, SYSTEM_KIND, SYSTEM_ID);
        request.status = PendingStatus::Expired { at: now };
        self.store.update(request.clone())?;
        Ok(request)
    }

    /// The pending request `id` and the rule that governs it. A request that is due is closed first.
    fn open_for_decision(
        &self,
        review: &Review<'_>,
        id: &str,
    ) -> Result<(PendingRequest, ApprovalRule), ApprovalError> {
        let request = self
            .store
            .get(id)?
            .ok_or_else(|| PendingError::Unknown(id.to_string()))?;
        if !request.is_pending() {
            return Err(PendingError::NotPending(id.to_string()).into());
        }
        if request.elevation.is_some() && !self.elevations {
            return Err(ApprovalError::refused(
                "elevation_policy",
                "an elevation request is decided by Elevations, not by Approvals",
            ));
        }
        if request.is_due(review.now) {
            self.expire(request, review.now, review.meta)?;
            return Err(ApprovalError::Expired(id.to_string()));
        }
        let rule = self.policy.rule_for(&request.mutation).cloned().ok_or_else(|| {
            ApprovalError::refused(
                "approval_policy",
                "the policy no longer asks for approval of this change",
            )
        })?;
        Ok((request, rule))
    }

    fn approver_violations(
        &self,
        review: &Review<'_>,
        approver: &Subject,
        author: &Subject,
        rule: &ApprovalRule,
    ) -> Vec<Violation> {
        let mut violations = Vec::new();
        if approver.id.is_none() {
            violations.push(Violation::new(
                APPROVAL_PERMISSION,
                "whoever decides the request must be identified",
            ));
        } else if same_subject(approver, author) {
            violations.push(Violation::new(
                SELF_APPROVAL,
                "whoever proposed the change does not decide their own request",
            ));
        }
        if self.distinct_roles {
            let roles = review.engine.roles();
            let held =
                |who: &Subject| -> BTreeSet<String> { roles.expand(who.roles_at(&rule.resource, Some(review.now))) };
            if let Some(shared) = held(approver).intersection(&held(author)).next() {
                violations.push(Violation::new(
                    DISTINCT_ROLES,
                    format!(
                        "whoever proposed the change and whoever approves it cannot act with the same role ({shared})"
                    ),
                ));
            }
        }
        let ctx = Context::new(&review.current).at(review.now);
        let ctx = match review.tuples {
            Some(tuples) => ctx.with_tuples(tuples),
            None => ctx,
        };
        if !review
            .engine
            .check(&ctx, &Request::new(approver, &rule.permission, &rule.resource))
        {
            violations.push(Violation::new(
                APPROVAL_PERMISSION,
                format!("missing permission {}", rule.permission),
            ));
        }
        violations
    }

    /// The invariants over the grants now, with no record and no side effect.
    fn judge(&self, review: &Review<'_>, actor: &Subject, mutation: &Mutation) -> Result<Vec<Grant>, Vec<Violation>> {
        self.governance.evaluate_at(
            review.engine,
            actor,
            review.current,
            mutation,
            review.tuples,
            review.now,
        )
    }

    fn apply_directly(
        &self,
        review: &Review<'_>,
        actor: &Subject,
        mutation: &Mutation,
    ) -> Result<Vec<Grant>, ApprovalError> {
        let at = self.governance.at(review.now);
        #[cfg(feature = "audit")]
        let at = match self.call_mode {
            Some(mode) => at.fail_mode(mode),
            None => at,
        };
        if let Some(options) = self.impact {
            return at
                .apply_with_impact(
                    review.engine,
                    actor,
                    review.current,
                    mutation,
                    review.tuples,
                    review.meta,
                    options,
                )
                .map(|applied| applied.grants)
                .map_err(ApprovalError::Refused);
        }
        at.apply_with(
            review.engine,
            actor,
            review.current,
            mutation,
            review.tuples,
            review.meta,
        )
        .map_err(ApprovalError::Refused)
    }

    /// Writes the record of one step (`violations` present means the step was refused). Does nothing
    /// without an auditor; with one, a record that cannot be written refuses the step.
    #[allow(clippy::too_many_arguments)]
    fn record(
        &self,
        review: &Review<'_>,
        actor: &Subject,
        step: Step,
        request: &PendingRequest,
        violations: Option<&[Violation]>,
        reason: Option<&str>,
        rule: &ApprovalRule,
    ) -> Result<(), ApprovalError> {
        #[cfg(feature = "audit")]
        if let Some(auditor) = self.governance.auditor() {
            let (action, ok) = match step {
                Step::Propose => (AuditAction::MutationPropose, AuditOutcome::Pending),
                Step::Approve => (AuditAction::MutationApprove, AuditOutcome::Applied),
                Step::Reject => (AuditAction::MutationReject, AuditOutcome::Applied),
                Step::ReviewClose => (AuditAction::ElevationReview, AuditOutcome::Applied),
            };
            let outcome = if violations.is_some() {
                AuditOutcome::Rejected
            } else {
                ok
            };
            auditor
                .pending_event(
                    actor,
                    action,
                    pending_ref(request, reason),
                    outcome,
                    violations.unwrap_or(&[]),
                    review.meta,
                    Some(&rule.permission),
                    self.call_mode,
                    review.now,
                )
                .map_err(|e| ApprovalError::refused("audit", e.to_string()))?;
        }
        #[cfg(not(feature = "audit"))]
        let _ = (review, actor, step, request, violations, reason, rule);
        Ok(())
    }
}

#[derive(Clone, Copy)]
#[non_exhaustive]
enum Step {
    Propose,
    Approve,
    Reject,
    ReviewClose,
}

fn subject_label(subject: &Subject) -> String {
    subject.id.clone().unwrap_or_else(|| subject.kind.clone())
}

#[cfg(feature = "audit")]
fn pending_ref(request: &PendingRequest, reason: Option<&str>) -> PendingRef {
    PendingRef {
        id: request.id.clone(),
        author: request.author(),
        kind: request.mutation.kind(),
        target: request.target(),
        expires_at: request.expires_at,
        reason: reason.map(str::to_string),
    }
}
