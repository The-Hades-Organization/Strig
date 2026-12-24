//! JavaScript bindings for Strig.
//!
//! The core ([`EngineHandle`], [`ContextData`]) takes and returns `serde_json::Value` and is the
//! same in both targets. `napi` produces the native module for Node and Bun; `wasm` produces the
//! WebAssembly for the browser. The npm package in `js/` picks the target at run time.

/// `json!` with camelCase field names: every response to JavaScript goes through here.
macro_rules! out {
    ($($json:tt)+) => {
        $crate::camel_keys(::serde_json::json!($($json)+))
    };
}

mod audit_proof;
#[cfg(any(feature = "napi", feature = "wasm", feature = "dsl", test))]
pub mod dsl;
mod error;
pub mod exclusive;
mod host;
mod query_json;

use std::sync::Arc;

use serde::Deserialize;
use serde_json::Value;
use strig::ChainError;
use strig::audit::{
    AuditLevel, AuditRecord, AuditStatus, FailMode, MemoryAuditLog, chain_head, record_hash, verify_chain_anchored,
};
use strig::{
    ApprovalError, ApprovalPolicy, ApprovalRule, Approvals, Attributes, Campaign, CampaignSpec, CapabilitySet, Context,
    Elevated, ElevationPolicy, ElevationRequest, ElevationRule, Elevations, Engine, EngineSpec, Governance, Grant,
    ImpactOptions, ImpactSource, InMemorySubjects, InMemoryTuples, InvariantSpec, MemoryPendingStore,
    MemoryRecertStore, Mutation, PathLayout, PendingError, PendingRequest, PendingStore, Proposed, QueryContext,
    QueryLimits, RecertDecision, RecertError, RecertStore, Recertifications, Request, Resource, Review, RoleTemplate,
    Subject, Tuple,
};

#[cfg(feature = "timestamp")]
pub use audit_proof::verify_timestamp;
pub use audit_proof::{verify_merkle_consistency, verify_merkle_inclusion};
pub use error::{BindingError, BindingResult};
pub use exclusive::ExclusiveHandle;
pub use host::{AuditPolicy, HostCallbacks, HostFn, Redaction};
use query_json::{expr_json, parse_subject_ref, residual_json, shape_json, subject_ref_json, via_json};

#[cfg(feature = "napi")]
mod napi_binding;
#[cfg(feature = "wasm")]
mod wasm_binding;

/// N-API hands every JavaScript number over as a float; integer fields (instants in ms, limits)
/// only accept integers. A whole, safe float becomes an integer; the rest stays as it came and serde refuses it.
fn integral(value: Value) -> Value {
    match value {
        Value::Number(n) if !n.is_u64() && !n.is_i64() => match n.as_f64() {
            Some(f) if f.fract() == 0.0 && f.abs() <= MAX_SAFE_INT => {
                if f >= 0.0 {
                    Value::from(f as u64)
                } else {
                    Value::from(f as i64)
                }
            }
            _ => Value::Number(n),
        },
        Value::Array(items) => Value::Array(items.into_iter().map(integral).collect()),
        Value::Object(map) => Value::Object(map.into_iter().map(|(k, v)| (k, integral(v))).collect()),
        other => other,
    }
}

pub(crate) fn parse<T: for<'de> Deserialize<'de>>(what: &str, value: Value) -> BindingResult<T> {
    serde_json::from_value(integral(value)).map_err(|e| BindingError::invalid_input(what, e))
}

/// Keys that hold the caller's data: what is below them comes out as it went in.
const OPAQUE_KEYS: [&str; 5] = ["attrs", "meta", "env", "condition", "value"];

fn camel_case(key: &str) -> String {
    let mut out = String::with_capacity(key.len());
    let mut upper = false;
    for c in key.chars() {
        if c == '_' && !out.is_empty() {
            upper = true;
        } else if upper {
            out.extend(c.to_uppercase());
            upper = false;
        } else {
            out.push(c);
        }
    }
    out
}

/// The JavaScript API is all camelCase; the core JSON uses snake_case in some fields
/// (`grant_id`, `expires_at`). The conversion only touches field names: values, labels (`kind`,
/// `type`) and the content of `OPAQUE_KEYS` stay as they are.
fn camel_keys(value: Value) -> Value {
    match value {
        Value::Array(items) => Value::Array(items.into_iter().map(camel_keys).collect()),
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(key, value)| {
                    if OPAQUE_KEYS.contains(&key.as_str()) {
                        (key, value)
                    } else {
                        (camel_case(&key), camel_keys(value))
                    }
                })
                .collect(),
        ),
        other => other,
    }
}

fn to_value<T: serde::Serialize>(value: &T) -> Value {
    // Strig types only have text keys and finite numbers: serialization does not fail.
    camel_keys(serde_json::to_value(value).expect("Strig types always serialize"))
}

/// Largest integer a JavaScript number holds exactly.
const MAX_SAFE_INT: f64 = 9_007_199_254_740_991.0;

/// Milliseconds since the Unix epoch, from a JavaScript number: integer, finite and non-negative.
pub fn millis(what: &str, value: f64) -> BindingResult<u64> {
    if !value.is_finite() || value < 0.0 || value.fract() != 0.0 || value > MAX_SAFE_INT {
        return Err(BindingError::invalid_argument(
            what,
            "expected a non-negative integer in milliseconds",
        ));
    }
    // Integer, finite and within 2^53: the conversion loses no value.
    Ok(value as u64)
}

fn millis_value(what: &str, value: &Value) -> BindingResult<u64> {
    let number = value
        .as_f64()
        .ok_or_else(|| BindingError::invalid_argument(what, "expected a number"))?;
    millis(what, number)
}

/// The instant of a `now` argument: `None` when missing (`undefined` or `null`), and an error
/// `INVALID_ARGUMENT` for any value that is not a non-negative integer in milliseconds.
/// Never coerces: text, boolean, list and empty do not become 0.
pub fn now_arg(value: Option<Value>) -> BindingResult<Option<u64>> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(value) => millis_value("now", &value).map(Some),
    }
}

/// The system clock in milliseconds. A clock before 1970 (or out of range) is an
/// error: it never becomes `0`, which would reopen the expired windows.
pub fn clock_ms(time: std::time::SystemTime) -> BindingResult<u64> {
    let elapsed = time
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| BindingError::invalid_argument("now", "the system clock is before 1970"))?;
    let ms = u64::try_from(elapsed.as_millis())
        .map_err(|_| BindingError::invalid_argument("now", "the system clock is out of range"))?;
    millis("now", ms as f64)
}

fn count_value(what: &str, value: &Value) -> BindingResult<usize> {
    usize::try_from(millis_value(what, value)?).map_err(|e| BindingError::invalid_input(what, e))
}

/// Grants, tuples, environment and instant of a decision, kept on the Rust side to avoid converting
/// on every call. Without `now`, the engine fails closed: an allow with a window is ignored and a deny with
/// a window holds.
#[derive(Default)]
pub struct ContextData {
    grants: Vec<Grant>,
    tuples: InMemoryTuples,
    env: Attributes,
    with_tuples: bool,
    now: Option<u64>,
    limits: Option<QueryLimits>,
}

impl ContextData {
    pub fn new(init: Option<Value>) -> BindingResult<Self> {
        let mut data = Self::default();
        let Some(init) = init else {
            return Ok(data);
        };
        let Value::Object(init) = init else {
            if init.is_null() {
                return Ok(data);
            }
            return Err(BindingError::invalid_input("context", "expected an object"));
        };
        if let Some(grants) = init.get("grants") {
            data.set_grants(grants.clone())?;
        }
        if let Some(tuples) = init.get("tuples") {
            for tuple in parse::<Vec<Tuple>>("tuples", tuples.clone())? {
                data.tuples.insert(tuple);
            }
            data.with_tuples = true;
        }
        if let Some(env) = init.get("env") {
            data.set_env(env.clone())?;
        }
        if let Some(now) = init.get("now") {
            data.set_now(now.clone())?;
        }
        if let Some(limits) = init.get("limits") {
            data.set_limits(limits.clone())?;
        }
        Ok(data)
    }

    pub fn set_grants(&mut self, grants: Value) -> BindingResult<()> {
        host::forbid_reentry()?;
        self.grants = parse("grants", grants)?;
        Ok(())
    }

    pub fn add_grant(&mut self, grant: Value) -> BindingResult<()> {
        host::forbid_reentry()?;
        let grant: Grant = parse("grant", grant)?;
        self.grants.retain(|g| g.id != grant.id);
        self.grants.push(grant);
        Ok(())
    }

    pub fn remove_grant(&mut self, id: &str) -> BindingResult<bool> {
        host::forbid_reentry()?;
        let before = self.grants.len();
        self.grants.retain(|g| g.id != id);
        Ok(before != self.grants.len())
    }

    pub fn grants(&self) -> Value {
        to_value(&self.grants)
    }

    pub fn grant_count(&self) -> usize {
        self.grants.len()
    }

    pub fn add_tuple(&mut self, tuple: Value) -> BindingResult<bool> {
        host::forbid_reentry()?;
        // Validate first: a rejected tuple must leave the context as it was.
        let tuple = parse("tuple", tuple)?;
        self.with_tuples = true;
        Ok(self.tuples.insert(tuple))
    }

    pub fn remove_tuple(&mut self, tuple: Value) -> BindingResult<bool> {
        host::forbid_reentry()?;
        Ok(self.tuples.remove(&parse("tuple", tuple)?))
    }

    pub fn set_env(&mut self, env: Value) -> BindingResult<()> {
        host::forbid_reentry()?;
        self.env = parse("env", env)?;
        Ok(())
    }

    /// Instant of decisions and queries, in UTC milliseconds. `null` removes it.
    pub fn set_now(&mut self, now: Value) -> BindingResult<()> {
        host::forbid_reentry()?;
        self.now = if now.is_null() {
            None
        } else {
            Some(millis_value("now", &now)?)
        };
        Ok(())
    }

    pub(crate) fn context(&self) -> Context<'_> {
        self.context_at(None)
    }

    pub fn now(&self) -> Option<u64> {
        self.now
    }

    /// Ceilings for reverse queries: `{ maxParties?, maxDecisions? }`. What is missing stays at the default;
    /// `null` resets everything to the default.
    pub fn set_limits(&mut self, limits: Value) -> BindingResult<()> {
        host::forbid_reentry()?;
        if limits.is_null() {
            self.limits = None;
            return Ok(());
        }
        let Value::Object(map) = limits else {
            return Err(BindingError::invalid_input("limits", "expected an object"));
        };
        if let Some(unknown) = map
            .keys()
            .find(|k| !matches!(k.as_str(), "maxParties" | "maxDecisions"))
        {
            return Err(BindingError::invalid_input(
                "limits",
                format!("unknown field: {unknown}"),
            ));
        }
        let mut out = QueryLimits::default();
        if let Some(parties) = map.get("maxParties") {
            out = out.with_max_parties(count_value("limits.maxParties", parties)?);
        }
        if let Some(decisions) = map.get("maxDecisions") {
            out = out.with_max_decisions(count_value("limits.maxDecisions", decisions)?);
        }
        self.limits = Some(out);
        Ok(())
    }

    /// Replaces the grants with those of a `CapabilitySet` received from the server.
    pub fn load_capabilities(&mut self, set: Value) -> BindingResult<Value> {
        host::forbid_reentry()?;
        let set: CapabilitySet = parse("capabilities", set)?;
        self.grants = set.grants;
        Ok(to_value(&set.subject))
    }

    /// The context of a decision at the call's instant `now`; without it, the `Context`'s applies.
    pub(crate) fn context_at(&self, now: Option<u64>) -> Context<'_> {
        let mut ctx = Context::new(&self.grants).with_env(&self.env);
        if let Some(now) = now.or(self.now) {
            ctx = ctx.at(now);
        }
        if self.with_tuples {
            ctx = ctx.with_tuples(&self.tuples);
        }
        ctx
    }

    fn query_context(&self, now: Option<u64>) -> QueryContext<'_> {
        let mut ctx = QueryContext::new(&self.grants).with_env(&self.env);
        if let Some(now) = now.or(self.now) {
            ctx = ctx.at(now);
        }
        if let Some(limits) = self.limits {
            ctx = ctx.with_limits(limits);
        }
        if self.with_tuples {
            ctx = ctx.with_tuples(&self.tuples);
        }
        ctx
    }
}

#[derive(Deserialize)]
pub(crate) struct RequestInput {
    pub(crate) subject: Subject,
    pub(crate) permission: String,
    pub(crate) resource: Resource,
    /// The field the question is about; absent asks about the resource as a whole.
    #[serde(default)]
    pub(crate) field: Option<String>,
    /// Relation tuples that hold for this request only: read like stored tuples, never written and
    /// never seen by another request.
    #[serde(default, rename = "contextualTuples")]
    pub(crate) contextual_tuples: Vec<Tuple>,
}

impl RequestInput {
    /// The context of the request: the shared `Context` plus the contextual tuples of this request.
    pub(crate) fn context<'a>(&'a self, ctx: &'a ContextData, now: Option<u64>) -> Context<'a> {
        ctx.context_at(now).with_contextual_tuples(&self.contextual_tuples)
    }

    pub(crate) fn request(&self) -> Request<'_> {
        let request = Request::new(&self.subject, &self.permission, &self.resource);
        match &self.field {
            Some(field) => request.field(field),
            None => request,
        }
    }
}

#[cfg_attr(
    not(any(feature = "napi", feature = "wasm")),
    allow(dead_code, reason = "only the JavaScript bindings read requests from text")
)]
impl RequestInput {
    /// A request from the text the JavaScript wrapper made with `JSON.stringify`: every number is
    /// already a JSON integer or float, so no `integral` pass is needed.
    pub(crate) fn from_json(text: &str) -> BindingResult<Self> {
        serde_json::from_str(text).map_err(|e| BindingError::invalid_input("request", e))
    }

    pub(crate) fn many_from_json(text: &str) -> BindingResult<Vec<Self>> {
        serde_json::from_str(text).map_err(|e| BindingError::invalid_input("requests", e))
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AuditInput {
    level: AuditLevel,
    #[serde(default)]
    prev_hash: Option<String>,
    /// Failure mode of this call; it beats the permission's and the engine default.
    #[serde(default)]
    fail_mode: Option<FailMode>,
    #[serde(default)]
    redact: Option<Redaction>,
}

/// The records the auditor accepted in a call, with the outcome of each one.
#[derive(Default)]
struct Capture {
    items: std::sync::Mutex<Vec<(AuditRecord, AuditStatus)>>,
}

impl Capture {
    fn push(&self, record: &AuditRecord, status: AuditStatus) {
        self.items
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push((record.clone(), status));
    }

    fn take(&self) -> Vec<(AuditRecord, AuditStatus)> {
        std::mem::take(&mut *self.items.lock().unwrap_or_else(|p| p.into_inner()))
    }
}

/// The worst outcome among the records: `dropped` over `pending` over `written`; `None` with no records.
fn worst_status(items: &[(AuditRecord, AuditStatus)]) -> Option<AuditStatus> {
    let rank = |s: &AuditStatus| match s {
        AuditStatus::Written => 0,
        AuditStatus::Pending => 1,
        AuditStatus::Dropped => 2,
        _ => 3,
    };
    items.iter().map(|(_, s)| *s).max_by_key(rank)
}

/// Ceilings of an impact query: `{ maxParties?, maxDecisions? }`; what is missing stays at the default.
#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ImpactLimits {
    max_parties: Option<usize>,
    max_decisions: Option<usize>,
}

/// What the impact of a change is computed over: where subjects and resources come from, the environment and the ceilings.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ImpactInput {
    #[serde(default = "ImpactSource::derived")]
    source: ImpactSource,
    #[serde(default)]
    env: Attributes,
    #[serde(default)]
    limits: ImpactLimits,
}

impl ImpactInput {
    fn options<'a>(&'a self, tuples: Option<&'a InMemoryTuples>, now: u64) -> ImpactOptions<'a> {
        let mut limits = QueryLimits::default();
        if let Some(parties) = self.limits.max_parties {
            limits = limits.with_max_parties(parties);
        }
        if let Some(decisions) = self.limits.max_decisions {
            limits = limits.with_max_decisions(decisions);
        }
        let options = ImpactOptions::new(self.source.clone())
            .with_env(&self.env)
            .with_limits(limits)
            .at(now);
        match tuples {
            Some(tuples) => options.with_tuples(tuples),
            None => options,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ApplyInput {
    actor: Subject,
    current: Vec<Grant>,
    mutation: Mutation,
    #[serde(default)]
    invariants: Vec<InvariantSpec>,
    #[serde(default)]
    tuples: Option<Vec<Tuple>>,
    #[serde(default)]
    audit: Option<AuditInput>,
    #[serde(default)]
    meta: Attributes,
    #[serde(default)]
    now: Option<Value>,
    #[serde(default)]
    impact: Option<ImpactInput>,
}

/// Common input of the pending-request flow: the state to judge against, the invariants, the
/// approval policy and the audit, as in `apply`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FlowInput {
    #[serde(default)]
    current: Vec<Grant>,
    #[serde(default)]
    invariants: Vec<InvariantSpec>,
    #[serde(default)]
    tuples: Option<Vec<Tuple>>,
    #[serde(default)]
    audit: Option<AuditInput>,
    #[serde(default)]
    meta: Attributes,
    #[serde(default)]
    now: Option<Value>,
    #[serde(default)]
    approval: Vec<ApprovalRule>,
    #[serde(default)]
    impact: Option<ImpactInput>,
    /// Who the subjects are now, with the roles the host holds today. Without the list, approval of a
    /// role change is refused (fails closed).
    #[serde(default)]
    current_subjects: Option<Vec<Subject>>,
}

/// The subjects as the host holds them now: the in-memory source of the call.
struct MemorySubjects(Vec<Subject>);

impl MemorySubjects {
    fn find(&self, kind: &str, id: &Option<String>) -> Option<&Subject> {
        self.0.iter().find(|s| s.kind == kind && &s.id == id)
    }
}

impl strig::SubjectSource for MemorySubjects {
    fn current(&self, subject: &Subject) -> Result<Subject, String> {
        self.find(&subject.kind, &subject.id)
            .cloned()
            .ok_or_else(|| "subject not found among currentSubjects".to_string())
    }
}

/// Adds to `extra` the role delta and the subject with the delta applied over the current roles.
fn role_delta_extra(extra: &mut Value, delta: Option<&strig::RoleDelta>, subjects: Option<&MemorySubjects>) {
    let Some(delta) = delta else { return };
    extra["roleDelta"] = to_value(delta);
    if let Some(current) = subjects.and_then(|s| s.find(&delta.subject_kind, &delta.subject_id)) {
        extra["subject"] = to_value(&delta.applied_to(current));
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProposeInput {
    actor: Subject,
    mutation: Mutation,
    id: String,
    #[serde(default)]
    expires_at: Option<Value>,
    #[serde(flatten)]
    flow: FlowInput,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ResolveInput {
    request: PendingRequest,
    approver: Subject,
    /// `approve` or `reject`.
    decision: String,
    #[serde(default)]
    reason: Option<String>,
    #[serde(flatten)]
    flow: FlowInput,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ElevateInput {
    /// `request`, `approve`, `reject`, `revoke` or `close_review`.
    op: String,
    /// The policy: what is elevated and how.
    #[serde(default)]
    elevation: Vec<ElevationRule>,
    /// The elevation request (`op: 'request'`).
    #[serde(default)]
    elevation_request: Option<ElevationRequest>,
    /// The stored request (the other operations).
    #[serde(default)]
    request: Option<PendingRequest>,
    /// Who approves, refuses, revokes or reviews.
    #[serde(default)]
    by: Option<Subject>,
    /// The reason for a refusal or a revocation, or the note closing the review.
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    expires_at: Option<Value>,
    #[serde(flatten)]
    flow: FlowInput,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RecertInput {
    /// `open`, `decide`, `close`, `report` or `list`.
    op: String,
    /// The campaign to open (`op: 'open'`).
    #[serde(default)]
    campaign_spec: Option<CampaignSpec>,
    /// The stored campaign (`decide`, `close`, `report`).
    #[serde(default)]
    campaign: Option<Campaign>,
    /// The stored campaigns (`list`).
    #[serde(default)]
    campaigns: Vec<Campaign>,
    /// Who holds roles to certify (`op: 'open'`).
    #[serde(default)]
    subjects: Vec<Subject>,
    /// Who opens, decides or closes.
    #[serde(default)]
    by: Option<Subject>,
    #[serde(default)]
    item: Option<String>,
    #[serde(default)]
    decision: Option<RecertDecision>,
    #[serde(default)]
    reason: Option<String>,
    #[serde(flatten)]
    flow: FlowInput,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ReviewImpactInput {
    request: PendingRequest,
    #[serde(flatten)]
    flow: FlowInput,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ExpireInput {
    requests: Vec<PendingRequest>,
    #[serde(flatten)]
    flow: FlowInput,
}

/// The instant, the governance, the audit capture, the policy and the tuples of a flow step.
type FlowParts = (u64, Governance, Arc<Capture>, ApprovalPolicy, Option<InMemoryTuples>);

/// The request as API JSON: camelCase keys, and the change as it went into `apply`
/// (`{ add: grant }`, `{ assign_role: ... }`), to come back whole in a following call.
fn request_json(request: &PendingRequest) -> Value {
    let mut out = to_value(request);
    let mut mutation = serde_json::to_value(&request.mutation).expect("Strig types always serialize");
    if let Value::Object(variant) = &mut mutation {
        for inner in variant.values_mut() {
            *inner = camel_keys(inner.take());
        }
    }
    out["mutation"] = mutation;
    out
}

/// The result of a flow step: `ok`, what the step brought and the audit records in the
/// order they were accepted.
fn flow_reply(capture: &Capture, ok: bool, extra: Value) -> Value {
    let items = capture.take();
    let audits: Vec<Value> = items.iter().map(|(r, _)| to_value(r)).collect();
    let status = worst_status(&items);
    let mut out = serde_json::json!({"ok": ok, "audits": audits, "auditStatus": status});
    if let (Value::Object(base), Value::Object(more)) = (&mut out, extra) {
        base.extend(more);
    }
    out
}

fn recert_refused(capture: &Capture, error: RecertError) -> BindingResult<Value> {
    Ok(match error {
        RecertError::Refused(violations) => flow_reply(
            capture,
            false,
            serde_json::json!({"code": "REFUSED", "violations": to_value(&violations)}),
        ),
        RecertError::Duplicate(_) => flow_reply(capture, false, serde_json::json!({"code": "DUPLICATE"})),
        RecertError::Unknown(_) | RecertError::UnknownItem { .. } => {
            flow_reply(capture, false, serde_json::json!({"code": "UNKNOWN"}))
        }
        RecertError::Closed(_) => flow_reply(capture, false, serde_json::json!({"code": "CLOSED"})),
        RecertError::Stale(_) => flow_reply(capture, false, serde_json::json!({"code": "STALE"})),
        RecertError::Store(message) => return Err(BindingError::invalid_input("recert", message)),
        _ => {
            return Err(BindingError::invalid_input("recert", "unknown recertification error"));
        }
    })
}

fn refused_reply(capture: &Capture, error: ApprovalError, request: Option<&PendingRequest>) -> BindingResult<Value> {
    Ok(match error {
        ApprovalError::Refused(violations) => flow_reply(
            capture,
            false,
            serde_json::json!({"code": "REFUSED", "violations": to_value(&violations)}),
        ),
        ApprovalError::Expired(_) => flow_reply(
            capture,
            false,
            serde_json::json!({"code": "EXPIRED", "request": request.map(request_json)}),
        ),
        ApprovalError::Store(PendingError::NotPending(_)) => {
            flow_reply(capture, false, serde_json::json!({"code": "NOT_PENDING"}))
        }
        ApprovalError::Store(PendingError::Unknown(_)) => {
            flow_reply(capture, false, serde_json::json!({"code": "UNKNOWN"}))
        }
        ApprovalError::Store(PendingError::Duplicate(_)) => {
            flow_reply(capture, false, serde_json::json!({"code": "DUPLICATE"}))
        }
        ApprovalError::Store(PendingError::Store(message)) => {
            return Err(BindingError::invalid_input("pending", message));
        }
        _ => return Err(BindingError::unsupported("approval")),
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TemplateInput {
    template: RoleTemplate,
    subject: strig::SubjectMatcher,
    #[serde(default)]
    scope: Option<strig::Anchor>,
    id_prefix: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ApplyTemplateInput {
    actor: Subject,
    current: Vec<Grant>,
    #[serde(flatten)]
    template: TemplateInput,
    #[serde(default)]
    invariants: Vec<InvariantSpec>,
    #[serde(default)]
    tuples: Option<Vec<Tuple>>,
    #[serde(default)]
    audit: Option<AuditInput>,
    #[serde(default)]
    meta: Attributes,
    #[serde(default)]
    now: Option<Value>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct ListOptions {
    /// Steps of the path, from the listed `kind` to the broadest (`["document", "project", "org"]`).
    #[serde(default)]
    layout: Vec<String>,
    /// Resources to evaluate against the filter, to return the allowed ids.
    #[serde(default)]
    resources: Option<Vec<Resource>>,
    /// Relation tuples that hold for this listing only.
    #[serde(default)]
    contextual_tuples: Vec<Tuple>,
}

/// The `options` of the reverse queries: `{ contextualTuples?: Tuple[] }`, tuples that hold for the
/// one call. Anything else in it is an error, never ignored.
#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct QueryOptions {
    #[serde(default)]
    contextual_tuples: Vec<Tuple>,
}

fn query_options(options: Option<Value>) -> BindingResult<QueryOptions> {
    match options {
        Some(v) if !v.is_null() => parse("options", v),
        _ => Ok(QueryOptions::default()),
    }
}

pub struct EngineHandle {
    engine: Engine,
    host: HostCallbacks,
}

/// How a change is applied: with the invariants, the audit and the instant.
struct Governed<'a> {
    invariants: &'a [InvariantSpec],
    host: &'a HostCallbacks,
    custom: &'a [String],
    audit: Option<&'a AuditInput>,
    tuples: Option<InMemoryTuples>,
    meta: &'a Attributes,
    now: u64,
}

impl Governed<'_> {
    fn governance(&self, capture: Option<&Arc<Capture>>) -> BindingResult<Governance> {
        let mut governance: Governance = self.invariants.iter().collect();
        for name in self.custom {
            governance = governance.with(self.host.invariant_named(name)?);
        }
        let (Some(audit), Some(capture)) = (self.audit, capture) else {
            return Ok(governance);
        };
        let mut auditor = self.host.auditor(
            audit.level,
            self.now,
            audit.redact.as_ref(),
            Arc::new(MemoryAuditLog::new()),
        );
        if let Some(prev) = &audit.prev_hash {
            auditor = auditor.resume_chain(prev.clone());
        }
        let capture = capture.clone();
        auditor = auditor.observe(move |record, status| capture.push(record, status));
        Ok(governance.audited(Arc::new(auditor)))
    }

    /// The failure mode of the call, when the input carries it.
    fn call_mode(&self) -> Option<FailMode> {
        self.audit.and_then(|a| a.fail_mode)
    }

    fn store(&self) -> Option<&dyn strig::TupleStore> {
        self.tuples.as_ref().map(|s| s as &dyn strig::TupleStore)
    }
}

impl EngineHandle {
    pub fn new(spec: Value) -> BindingResult<Self> {
        Self::with_host(spec, HostCallbacks::default())
    }

    /// The engine of `spec` plus the functions the host registered: condition functions and
    /// overrides enter the engine; invariants wait for an `apply` that names them.
    pub fn with_host(spec: Value, host: HostCallbacks) -> BindingResult<Self> {
        let spec: EngineSpec = parse("spec", spec)?;
        let mut builder = spec
            .builder()
            .map_err(|e| BindingError::new("INVALID_SPEC", e.to_string()))?;
        if host.stamps_policy_hash() {
            builder = builder.policy_hash(spec.policy_hash());
        }
        if let Some(version) = host.policy_version() {
            builder = builder.policy_version(version);
        }
        let engine = host
            .extend(builder)
            .build()
            .map_err(|e| BindingError::new("INVALID_SPEC", e.to_string()))?;
        Ok(Self { engine, host })
    }

    pub fn engine(&self) -> &Engine {
        &self.engine
    }

    pub fn decide(&self, ctx: &ContextData, request: Value, now: Option<u64>) -> BindingResult<Value> {
        let input: RequestInput = parse("request", request)?;
        self.decide_input(ctx, &input, now)
    }

    pub(crate) fn decide_input(
        &self,
        ctx: &ContextData,
        input: &RequestInput,
        now: Option<u64>,
    ) -> BindingResult<Value> {
        host::forbid_reentry()?;
        let request = input.request();
        Ok(to_value(&self.engine.decide(&input.context(ctx, now), &request)))
    }

    pub fn check(&self, ctx: &ContextData, request: Value, now: Option<u64>) -> BindingResult<bool> {
        let input: RequestInput = parse("request", request)?;
        self.check_input(ctx, &input, now)
    }

    /// `check` of a request already read from the host, with no JSON tree in between.
    pub(crate) fn check_input(&self, ctx: &ContextData, input: &RequestInput, now: Option<u64>) -> BindingResult<bool> {
        host::forbid_reentry()?;
        let request = input.request();
        Ok(self.engine.check(&input.context(ctx, now), &request))
    }

    /// `check` of every request, in order, against one `Context` and one instant: one crossing of
    /// the boundary for the whole batch. A request that cannot be read fails the whole call
    /// (`INVALID_INPUT`), never turning into a silent `false` for one slot.
    pub fn check_many(&self, ctx: &ContextData, requests: Value, now: Option<u64>) -> BindingResult<Vec<bool>> {
        let inputs: Vec<RequestInput> = parse("requests", requests)?;
        self.check_inputs(ctx, &inputs, now)
    }

    pub(crate) fn check_inputs(
        &self,
        ctx: &ContextData,
        inputs: &[RequestInput],
        now: Option<u64>,
    ) -> BindingResult<Vec<bool>> {
        host::forbid_reentry()?;
        Ok(inputs
            .iter()
            .map(|input| self.engine.check(&input.context(ctx, now), &input.request()))
            .collect())
    }

    /// The decision with the full trace (`strig::Explanation`).
    pub fn explain(&self, ctx: &ContextData, request: Value, now: Option<u64>) -> BindingResult<Value> {
        let input: RequestInput = parse("request", request)?;
        self.explain_input(ctx, &input, now)
    }

    pub(crate) fn explain_input(
        &self,
        ctx: &ContextData,
        input: &RequestInput,
        now: Option<u64>,
    ) -> BindingResult<Value> {
        host::forbid_reentry()?;
        let request = input.request();
        Ok(to_value(&self.engine.explain(&input.context(ctx, now), &request)))
    }

    /// `explain` of every request, in order, in one crossing.
    pub fn explain_many(&self, ctx: &ContextData, requests: Value, now: Option<u64>) -> BindingResult<Value> {
        let inputs: Vec<RequestInput> = parse("requests", requests)?;
        self.explain_inputs(ctx, &inputs, now)
    }

    pub(crate) fn explain_inputs(
        &self,
        ctx: &ContextData,
        inputs: &[RequestInput],
        now: Option<u64>,
    ) -> BindingResult<Value> {
        host::forbid_reentry()?;
        Ok(Value::Array(
            inputs
                .iter()
                .map(|input| to_value(&self.engine.explain(&input.context(ctx, now), &input.request())))
                .collect(),
        ))
    }

    /// For a denial, the verified changes that would allow it (`strig::Remedies`); `null` when the
    /// request is already allowed. The limits of the context (`maxDecisions`) bound the
    /// verifications; `options.maxRemedies` and `options.maxDecisions` narrow them for the call.
    pub fn why_not(
        &self,
        ctx: &ContextData,
        request: Value,
        now: Option<u64>,
        options: Option<Value>,
    ) -> BindingResult<Value> {
        let input: RequestInput = parse("request", request)?;
        let options = self.why_not_options(ctx, options)?;
        host::forbid_reentry()?;
        Ok(to_value(&self.engine.why_not(
            &input.context(ctx, now),
            &input.request(),
            &options,
        )))
    }

    fn why_not_options(&self, ctx: &ContextData, options: Option<Value>) -> BindingResult<strig::WhyNotOptions> {
        let mut out = strig::WhyNotOptions::default();
        if let Some(limits) = ctx.limits {
            out = out.with_limits(limits);
        }
        let Some(options) = options else {
            return Ok(out);
        };
        let Value::Object(map) = options else {
            return Err(BindingError::invalid_input("options", "expected an object"));
        };
        if let Some(unknown) = map
            .keys()
            .find(|k| !matches!(k.as_str(), "maxDecisions" | "maxRemedies"))
        {
            return Err(BindingError::invalid_input(
                "options",
                format!("unknown field: {unknown}"),
            ));
        }
        if let Some(decisions) = map.get("maxDecisions") {
            let limits = out
                .limits
                .with_max_decisions(count_value("options.maxDecisions", decisions)?);
            out = out.with_limits(limits);
        }
        if let Some(remedies) = map.get("maxRemedies") {
            out = out.with_max_remedies(count_value("options.maxRemedies", remedies)?);
        }
        Ok(out)
    }

    /// The fields the request's subject may use for its permission on its resource
    /// (`strig::FieldSet`). The `field` of the request, if any, is ignored.
    pub fn allowed_fields(&self, ctx: &ContextData, request: Value, now: Option<u64>) -> BindingResult<Value> {
        let input: RequestInput = parse("request", request)?;
        host::forbid_reentry()?;
        Ok(to_value(&self.engine.allowed_fields(
            &input.context(ctx, now),
            &input.subject,
            &input.permission,
            &input.resource,
        )))
    }

    /// `allowed_fields` with, for each field, the grants that gave it and the ones that took it
    /// away (`strig::FieldExplanation`).
    pub fn explain_fields(&self, ctx: &ContextData, request: Value, now: Option<u64>) -> BindingResult<Value> {
        let input: RequestInput = parse("request", request)?;
        host::forbid_reentry()?;
        Ok(to_value(&self.engine.explain_fields(
            &input.context(ctx, now),
            &input.subject,
            &input.permission,
            &input.resource,
        )))
    }

    pub fn capabilities(
        &self,
        ctx: &ContextData,
        subject: Value,
        scope: Value,
        now: Option<u64>,
    ) -> BindingResult<Value> {
        host::forbid_reentry()?;
        let subject: Subject = parse("subject", subject)?;
        let scope: Resource = parse("scope", scope)?;
        Ok(to_value(&self.engine.capabilities(
            &ctx.context_at(now),
            &subject,
            &scope,
        )))
    }

    pub fn validate_grant(&self, grant: Value) -> BindingResult<()> {
        host::forbid_reentry()?;
        let grant: Grant = parse("grant", grant)?;
        self.engine
            .validate_grant(&grant)
            .map_err(|e| BindingError::new("INVALID_GRANT", e.to_string()))
    }

    pub fn catalog(&self) -> Value {
        to_value(&self.engine.catalog().export())
    }

    /// The reach of `subject` with `permission` over resources of `kind`, without enumerating the
    /// table: `{ kind, permission, exact, shape, expr, residual, warnings, ids }`. `expr` is the
    /// structural shape over `options.layout`; `ids` only comes with `options.resources`, and already carries
    /// the resources that only the engine decides, resolved by `check`. What only the resource decides stays in
    /// `residual` and never counts as permission.
    pub fn list(
        &self,
        ctx: &ContextData,
        subject: Value,
        permission: &str,
        kind: &str,
        options: Option<Value>,
        now: Option<u64>,
    ) -> BindingResult<Value> {
        host::forbid_reentry()?;
        let subject: Subject = parse("subject", subject)?;
        let options: ListOptions = match options {
            Some(v) if !v.is_null() => parse("options", v)?,
            _ => ListOptions::default(),
        };
        let mut layout = PathLayout::new(kind);
        for step in options.layout.iter().filter(|step| step.as_str() != kind) {
            layout = layout.within(step.as_str());
        }
        let query = ctx
            .query_context(now)
            .with_contextual_tuples(&options.contextual_tuples);
        let filter = self.engine.list(&query, &subject, permission, kind);
        let ids = options
            .resources
            .as_ref()
            .map(|resources| filter.resolve_with(&self.engine, &query.context(), resources));
        Ok(out!({
            "kind": filter.kind(),
            "permission": filter.permission(),
            "exact": filter.is_exact(&layout),
            "shape": shape_json(&filter.shape(&layout)),
            "expr": expr_json(&filter.expr(&layout)),
            "residual": filter.residual_for(&layout).iter().map(residual_json).collect::<Vec<_>>(),
            "warnings": filter.warnings(),
            "ids": ids,
        }))
    }

    /// Parties named by an allow grant of the permission, anywhere.
    pub fn who_can(
        &self,
        ctx: &ContextData,
        permission: &str,
        now: Option<u64>,
        options: Option<Value>,
    ) -> BindingResult<Value> {
        let options = query_options(options)?;
        let query = ctx
            .query_context(now)
            .with_contextual_tuples(&options.contextual_tuples);
        let parties = self.engine.who_can(&query, permission);
        Ok(Value::Array(parties.iter().map(subject_ref_json).collect()))
    }

    /// Who has the permission on the resource, with the path of each party.
    ///
    /// # Errors
    /// `QUERY_LIMIT_EXCEEDED` and `RELATION_DEPTH_EXCEEDED`.
    pub fn who_can_on(
        &self,
        ctx: &ContextData,
        permission: &str,
        resource: Value,
        now: Option<u64>,
        options: Option<Value>,
    ) -> BindingResult<Value> {
        host::forbid_reentry()?;
        let resource: Resource = parse("resource", resource)?;
        let options = query_options(options)?;
        let query = ctx
            .query_context(now)
            .with_contextual_tuples(&options.contextual_tuples);
        let who = self.engine.who_can_on(&query, permission, &resource)?;
        let entries: Vec<Value> = who
            .entries
            .iter()
            .map(|e| out!({"subject": subject_ref_json(&e.subject), "via": via_json(&e.via)}))
            .collect();
        let except: Vec<Value> = who
            .except
            .iter()
            .map(|e| out!({"allowed": subject_ref_json(&e.allowed), "with": subject_ref_json(&e.with)}))
            .collect();
        Ok(out!({"permission": who.permission, "resource": who.resource, "entries": entries, "except": except}))
    }

    /// What each party can do on the resource.
    ///
    /// # Errors
    /// `QUERY_LIMIT_EXCEEDED` and `RELATION_DEPTH_EXCEEDED`.
    pub fn access_of(
        &self,
        ctx: &ContextData,
        resource: Value,
        now: Option<u64>,
        options: Option<Value>,
    ) -> BindingResult<Value> {
        host::forbid_reentry()?;
        let resource: Resource = parse("resource", resource)?;
        let options = query_options(options)?;
        let query = ctx
            .query_context(now)
            .with_contextual_tuples(&options.contextual_tuples);
        let parties = self.engine.access_of(&query, &resource)?;
        Ok(Value::Array(
            parties
                .iter()
                .map(|p| out!({"subject": subject_ref_json(&p.subject), "permissions": p.permissions}))
                .collect(),
        ))
    }

    /// The decision for a subject named by reference, with the path that decided. `subjects`
    /// are the subjects the resolver knows (`user` and `object` by id); a reference outside
    /// them fails with `UNKNOWN_SUBJECT`, and never answers as an invented subject.
    #[allow(clippy::too_many_arguments)] // mirrors the positional JS signature
    pub fn check_for(
        &self,
        ctx: &ContextData,
        subject_ref: Value,
        permission: &str,
        resource: Value,
        subjects: Value,
        now: Option<u64>,
        options: Option<Value>,
    ) -> BindingResult<Value> {
        host::forbid_reentry()?;
        let reference = parse_subject_ref(subject_ref)?;
        let options = query_options(options)?;
        let resource: Resource = parse("resource", resource)?;
        let subjects: Vec<Subject> = parse("subjects", subjects)?;
        let resolver = subjects
            .into_iter()
            .fold(InMemorySubjects::new(), |known, subject| known.with(subject));
        let answer = self.engine.check_for(
            &ctx.query_context(now)
                .with_contextual_tuples(&options.contextual_tuples),
            &resolver,
            &reference,
            permission,
            &resource,
        )?;
        Ok(out!({
            "subject": subject_ref_json(&answer.subject),
            "allowed": answer.is_allowed(),
            "decision": answer.decision,
            "via": via_json(&answer.via),
            "explanation": answer.explanation,
        }))
    }

    /// Applies a grant or role change through the invariants, at instant `input.now` (or at
    /// `clock`, the target's clock, which only fails if the input carries no `now`). Returns `{ ok, grants?, subject?, violations?, audit? }`;
    /// `subject` is the subject with the role applied, on an accepted role change, and `audit` is the
    /// record to write when the input asks for audit. The actor's validity windows count
    /// at that instant.
    pub fn apply(&self, input: Value, clock: BindingResult<u64>) -> BindingResult<Value> {
        host::forbid_reentry()?;
        let mut input = input;
        let custom = host::take_custom(&mut input)?;
        let input: ApplyInput = parse("apply", input)?;
        let now = match &input.now {
            Some(v) if !v.is_null() => millis_value("now", v)?,
            _ => clock?,
        };
        let governed = Governed {
            invariants: &input.invariants,
            host: &self.host,
            custom: &custom,
            audit: input.audit.as_ref(),
            tuples: input.tuples.map(|t| t.into_iter().collect()),
            meta: &input.meta,
            now,
        };
        let capture = Arc::new(Capture::default());
        let governance = governed.governance(Some(&capture))?;
        let at = governance.at(now);
        let at = match governed.call_mode() {
            Some(mode) => at.fail_mode(mode),
            None => at,
        };
        let impact_options = input.impact.as_ref().map(|i| i.options(governed.tuples.as_ref(), now));
        let result = match &impact_options {
            Some(options) => at
                .apply_with_impact(
                    &self.engine,
                    &input.actor,
                    &input.current,
                    &input.mutation,
                    governed.store(),
                    governed.meta,
                    options,
                )
                .map(|applied| (applied.grants, Some(applied.impact))),
            None => at
                .apply_with(
                    &self.engine,
                    &input.actor,
                    &input.current,
                    &input.mutation,
                    governed.store(),
                    governed.meta,
                )
                .map(|grants| (grants, None)),
        };
        let items = capture.take();
        let status = worst_status(&items);
        let audit = items.last().map(|(r, _)| to_value(r));
        Ok(match result {
            Ok((grants, impact)) => {
                let mut out = out!({ "ok": true, "grants": grants, "audit": audit, "auditStatus": status });
                if let Some(impact) = impact {
                    out["impact"] = to_value(&impact);
                }
                if let Some(subject) = input.mutation.subject_after() {
                    out["subject"] = to_value(&subject);
                }
                out
            }
            Err(violations) => out!({ "ok": false, "violations": violations, "audit": audit, "auditStatus": status }),
        })
    }

    /// The impact of a change on access, without applying it or writing audit: who gains, who
    /// loses and what is undecided. The input is that of `apply` and `impact` says where subjects and
    /// resources come from (default: derived from the reverse queries). Returns `{ ok: true, impact }` or
    /// `{ ok: false, violations }` when the invariants refuse the change.
    pub fn impact(&self, input: Value, clock: BindingResult<u64>) -> BindingResult<Value> {
        host::forbid_reentry()?;
        let mut input = input;
        let custom = host::take_custom(&mut input)?;
        let input: ApplyInput = parse("impact", input)?;
        let now = match &input.now {
            Some(v) if !v.is_null() => millis_value("now", v)?,
            _ => clock?,
        };
        let governed = Governed {
            invariants: &input.invariants,
            host: &self.host,
            custom: &custom,
            audit: None,
            tuples: input.tuples.map(|t| t.into_iter().collect()),
            meta: &input.meta,
            now,
        };
        let governance = governed.governance(None)?;
        let spec = input.impact.unwrap_or_else(|| ImpactInput {
            source: ImpactSource::derived(),
            env: Attributes::new(),
            limits: ImpactLimits::default(),
        });
        let options = spec.options(governed.tuples.as_ref(), now);
        Ok(
            match governance
                .at(now)
                .impact(&self.engine, &input.actor, &input.current, &input.mutation, &options)
            {
                Ok(impact) => out!({ "ok": true, "impact": impact }),
                Err(violations) => out!({ "ok": false, "violations": violations }),
            },
        )
    }

    /// Materializes a template into plain grants, with no link to it: the result is only a copy
    /// (`{ template, templateVersion, mutations, meta }`) and changing the template later does not change what
    /// was already applied.
    pub fn materialize(&self, input: Value) -> BindingResult<Value> {
        let input: TemplateInput = parse("template", input)?;
        let materialized = input.template.materialize(input.subject, input.scope, &input.id_prefix);
        Ok(to_value(&materialized))
    }

    /// Materializes the template and applies the batch through governance, in dependency order
    /// (`depends_on`). The whole batch is simulated before any audit record is written:
    /// on a refusal, `ok` is `false`, only the refusal goes to the trail and nothing should be written. Returns
    /// `{ ok, grants?, violations?, audits }`.
    pub fn apply_template(&self, input: Value, clock: BindingResult<u64>) -> BindingResult<Value> {
        host::forbid_reentry()?;
        let mut input = input;
        let custom = host::take_custom(&mut input)?;
        let input: ApplyTemplateInput = parse("template", input)?;
        let now = match &input.now {
            Some(v) if !v.is_null() => millis_value("now", v)?,
            _ => clock?,
        };
        let materialized = input.template.template.materialize(
            input.template.subject,
            input.template.scope,
            &input.template.id_prefix,
        );
        let mut meta = materialized.meta.clone();
        meta.extend(input.meta.clone());
        let governed = Governed {
            invariants: &input.invariants,
            host: &self.host,
            custom: &custom,
            audit: input.audit.as_ref(),
            tuples: input.tuples.map(|t| t.into_iter().collect()),
            meta: &meta,
            now,
        };
        let ordered = materialized.ordered(&self.engine);
        let capture = Arc::new(Capture::default());
        let audited = governed.governance(Some(&capture))?;
        let call_mode = governed.call_mode();
        let audited_at = |now: u64| {
            let at = audited.at(now);
            match call_mode {
                Some(mode) => at.fail_mode(mode),
                None => at,
            }
        };
        let reply = |ok: bool, extra: Value| {
            let items = capture.take();
            let audits: Vec<Value> = items.iter().map(|(r, _)| to_value(r)).collect();
            let status = worst_status(&items);
            let mut out = out!({"ok": ok, "audits": audits, "auditStatus": status});
            if let (Value::Object(base), Value::Object(more)) = (&mut out, extra) {
                base.extend(more);
            }
            out
        };

        // Simulation without audit: the trail never says `applied` for a batch that will be discarded.
        let silent = governed.governance(None)?;
        let mut grants = input.current.clone();
        for mutation in &ordered {
            match silent.at(now).apply_with(
                &self.engine,
                &input.actor,
                &grants,
                mutation,
                governed.store(),
                governed.meta,
            ) {
                Ok(next) => grants = next,
                Err(violations) => {
                    // Records only the refusal, in the state the batch reached it in.
                    let refused = audited_at(now).apply_with(
                        &self.engine,
                        &input.actor,
                        &grants,
                        mutation,
                        governed.store(),
                        governed.meta,
                    );
                    let violations = refused.err().unwrap_or(violations);
                    return Ok(reply(false, out!({"violations": violations})));
                }
            }
        }
        let mut grants = input.current;
        for mutation in &ordered {
            match audited_at(now).apply_with(
                &self.engine,
                &input.actor,
                &grants,
                mutation,
                governed.store(),
                governed.meta,
            ) {
                Ok(next) => grants = next,
                Err(violations) => return Ok(reply(false, out!({"violations": violations}))),
            }
        }
        Ok(reply(true, out!({"grants": grants})))
    }

    /// Prepares a step of the pending-request flow: the instant, the governance with the captured
    /// audit and the policy.
    fn flow_parts(
        &self,
        flow: &mut FlowInput,
        custom: &[String],
        clock: BindingResult<u64>,
    ) -> BindingResult<FlowParts> {
        let now = match &flow.now {
            Some(v) if !v.is_null() => millis_value("now", v)?,
            _ => clock?,
        };
        let governed = Governed {
            invariants: &flow.invariants,
            host: &self.host,
            custom,
            audit: flow.audit.as_ref(),
            tuples: None,
            meta: &flow.meta,
            now,
        };
        let capture = Arc::new(Capture::default());
        let governance = governed.governance(Some(&capture))?;
        let policy = ApprovalPolicy::from_rules(std::mem::take(&mut flow.approval));
        let tuples = flow.tuples.take().map(|t| t.into_iter().collect());
        Ok((now, governance, capture, policy, tuples))
    }

    /// Proposes a change. Without an approval rule for its kind, it applies at once (`applied: true`,
    /// `grants`); with a rule, it returns the request (`applied: false`, `request`) for the caller to store.
    /// Refusal: `{ ok: false, code: 'REFUSED', violations }`. `ok` is `true` when the change was applied or
    /// was left pending.
    pub fn propose(&self, input: Value, clock: BindingResult<u64>) -> BindingResult<Value> {
        host::forbid_reentry()?;
        let mut input = input;
        let custom = host::take_custom(&mut input)?;
        let mut input: ProposeInput = parse("propose", input)?;
        let (now, governance, capture, policy, tuples) = self.flow_parts(&mut input.flow, &custom, clock)?;
        let subjects = input.flow.current_subjects.take().map(MemorySubjects);
        let expires_at = match &input.expires_at {
            Some(v) if !v.is_null() => Some(millis_value("expiresAt", v)?),
            _ => None,
        };
        let store = MemoryPendingStore::new();
        let impact_options = input.flow.impact.as_ref().map(|i| i.options(tuples.as_ref(), now));
        let approvals = self.approvals(
            &governance,
            &policy,
            &store,
            input.flow.audit.as_ref(),
            impact_options.as_ref(),
            subjects.as_ref(),
        );
        let mut review = Review::new(&self.engine, &input.flow.current, now, &input.flow.meta);
        if let Some(store) = tuples.as_ref() {
            review = review.with_tuples(store as &dyn strig::TupleStore);
        }
        Ok(
            match approvals.propose(&review, &input.actor, &input.mutation, input.id, expires_at) {
                Ok(Proposed::Applied(grants)) => {
                    let mut extra = serde_json::json!({"applied": true, "grants": to_value(&grants)});
                    if let Some(subject) = input.mutation.subject_after() {
                        extra["subject"] = to_value(&subject);
                    }
                    flow_reply(&capture, true, extra)
                }
                Ok(Proposed::Pending(request)) => flow_reply(
                    &capture,
                    true,
                    serde_json::json!({"applied": false, "request": request_json(&request)}),
                ),
                Ok(_) => return Err(BindingError::unsupported("propose")),
                Err(error) => refused_reply(&capture, error, None)?,
            },
        )
    }

    /// Approves (`decision: 'approve'`) or refuses (`'reject'`, with `reason`) the `request`. On approval the
    /// change runs again through the invariants over `current` and only then is applied: `{ ok: true,
    /// grants, subject?, request }`. Flow refusals: `{ ok: false, code, ... }` with `code` in
    /// `REFUSED` (`violations`; the request stays pending), `EXPIRED` (`request` already expired) and
    /// `NOT_PENDING`.
    pub fn resolve(&self, input: Value, clock: BindingResult<u64>) -> BindingResult<Value> {
        host::forbid_reentry()?;
        let mut input = input;
        let custom = host::take_custom(&mut input)?;
        let mut input: ResolveInput = parse("resolve", input)?;
        let (now, governance, capture, policy, tuples) = self.flow_parts(&mut input.flow, &custom, clock)?;
        let subjects = input.flow.current_subjects.take().map(MemorySubjects);
        let id = input.request.id.clone();
        let store = MemoryPendingStore::new();
        seed(&store, std::slice::from_ref(&input.request))?;
        let impact_options = input.flow.impact.as_ref().map(|i| i.options(tuples.as_ref(), now));
        let approvals = self.approvals(
            &governance,
            &policy,
            &store,
            input.flow.audit.as_ref(),
            impact_options.as_ref(),
            subjects.as_ref(),
        );
        let mut review = Review::new(&self.engine, &input.flow.current, now, &input.flow.meta);
        if let Some(store) = tuples.as_ref() {
            review = review.with_tuples(store as &dyn strig::TupleStore);
        }
        let stored = |store: &MemoryPendingStore| store.get(&id).ok().flatten();
        Ok(match input.decision.as_str() {
            "approve" => match approvals.approve(&review, &input.approver, &id) {
                Ok(approved) => {
                    let mut extra = serde_json::json!({"grants": to_value(&approved.grants), "request": request_json(&approved.request)});
                    role_delta_extra(&mut extra, approved.role_delta.as_ref(), subjects.as_ref());
                    if let Some(proposed) = &approved.proposed_impact {
                        extra["proposedImpact"] = to_value(proposed);
                    }
                    flow_reply(&capture, true, extra)
                }
                Err(error) => refused_reply(&capture, error, stored(&store).as_ref())?,
            },
            "reject" => {
                let reason = input.reason.as_deref().unwrap_or_default();
                match approvals.reject(&review, &input.approver, &id, reason) {
                    Ok(request) => flow_reply(&capture, true, serde_json::json!({"request": request_json(&request)})),
                    Err(error) => refused_reply(&capture, error, stored(&store).as_ref())?,
                }
            }
            other => {
                return Err(BindingError::invalid_argument(
                    "decision",
                    format!("expected approve or reject, got {other}"),
                ));
            }
        })
    }

    /// Temporary elevation and break-glass. `op: 'request'` asks (`elevationRequest`, `expiresAt?`):
    /// `{ ok: true, applied: false, request }` waits for an approver and
    /// `{ ok: true, applied: true, grants, request }` is a break-glass already in force. `approve`, `reject`,
    /// `revoke` and `close_review` act on the stored `request`, as `by`: `approve` returns
    /// `{ grants, request }` like `resolve`, `revoke` returns `{ grants, request }` and `reject` and
    /// `close_review` return `{ request }`. Refusals like those of `resolve`; nothing is written here.
    pub fn elevate(&self, input: Value, clock: BindingResult<u64>) -> BindingResult<Value> {
        host::forbid_reentry()?;
        let mut input = input;
        let custom = host::take_custom(&mut input)?;
        let mut input: ElevateInput = parse("elevate", input)?;
        let (now, governance, capture, _policy, tuples) = self.flow_parts(&mut input.flow, &custom, clock)?;
        let subjects = input.flow.current_subjects.take().map(MemorySubjects);
        let policy = ElevationPolicy::from_rules(std::mem::take(&mut input.elevation));
        let store = MemoryPendingStore::new();
        let id = input.request.as_ref().map(|r| r.id.clone());
        if let Some(request) = &input.request {
            seed(&store, std::slice::from_ref(request))?;
        }
        let impact_options = input.flow.impact.as_ref().map(|i| i.options(tuples.as_ref(), now));
        let flow = Elevations::new(&governance, &policy, &store);
        let flow = match subjects.as_ref() {
            Some(source) => flow.with_subjects(source),
            None => flow,
        };
        let flow = match impact_options.as_ref() {
            Some(options) => flow.with_impact(options),
            None => flow,
        };
        let flow = match input.flow.audit.as_ref().and_then(|a| a.fail_mode) {
            Some(mode) => flow.fail_mode(mode),
            None => flow,
        };
        let mut review = Review::new(&self.engine, &input.flow.current, now, &input.flow.meta);
        if let Some(store) = tuples.as_ref() {
            review = review.with_tuples(store as &dyn strig::TupleStore);
        }
        let stored = |store: &MemoryPendingStore| id.as_deref().and_then(|id| store.get(id).ok().flatten());
        let who = |by: Option<&Subject>| {
            by.cloned()
                .ok_or_else(|| BindingError::invalid_argument("by", "the actor is missing"))
        };
        let reason = input.reason.as_deref().unwrap_or_default();
        Ok(match input.op.as_str() {
            "request" => {
                let request = input
                    .elevation_request
                    .ok_or_else(|| BindingError::invalid_argument("elevationRequest", "missing request"))?;
                let expires_at = match &input.expires_at {
                    Some(v) if !v.is_null() => Some(millis_value("expiresAt", v)?),
                    _ => None,
                };
                match flow.request(&review, &request, expires_at) {
                    Ok(Elevated::Pending(pending)) => flow_reply(
                        &capture,
                        true,
                        serde_json::json!({"applied": false, "request": request_json(&pending)}),
                    ),
                    Ok(Elevated::Active(approved)) => {
                        let mut extra = serde_json::json!({"applied": true, "grants": to_value(&approved.grants), "request": request_json(&approved.request)});
                        role_delta_extra(&mut extra, approved.role_delta.as_ref(), subjects.as_ref());
                        flow_reply(&capture, true, extra)
                    }
                    Ok(_) => {
                        return Err(BindingError::invalid_input("elevate", "unknown elevation result"));
                    }
                    Err(error) => refused_reply(&capture, error, None)?,
                }
            }
            "approve" => match flow.approve(&review, &who(input.by.as_ref())?, &id.clone().unwrap_or_default()) {
                Ok(approved) => {
                    let mut extra = serde_json::json!({"grants": to_value(&approved.grants), "request": request_json(&approved.request)});
                    role_delta_extra(&mut extra, approved.role_delta.as_ref(), subjects.as_ref());
                    if let Some(proposed) = &approved.proposed_impact {
                        extra["proposedImpact"] = to_value(proposed);
                    }
                    flow_reply(&capture, true, extra)
                }
                Err(error) => refused_reply(&capture, error, stored(&store).as_ref())?,
            },
            "reject" => match flow.reject(
                &review,
                &who(input.by.as_ref())?,
                &id.clone().unwrap_or_default(),
                reason,
            ) {
                Ok(request) => flow_reply(&capture, true, serde_json::json!({"request": request_json(&request)})),
                Err(error) => refused_reply(&capture, error, stored(&store).as_ref())?,
            },
            "revoke" => {
                let why = input.reason.as_deref();
                match flow.revoke(&review, &who(input.by.as_ref())?, &id.clone().unwrap_or_default(), why) {
                    Ok(revoked) => {
                        let mut extra = serde_json::json!({"grants": to_value(&revoked.grants), "request": request_json(&revoked.request)});
                        role_delta_extra(&mut extra, revoked.role_delta.as_ref(), subjects.as_ref());
                        flow_reply(&capture, true, extra)
                    }
                    Err(error) => refused_reply(&capture, error, stored(&store).as_ref())?,
                }
            }
            "close_review" => match flow.close_review(
                &review,
                &who(input.by.as_ref())?,
                &id.clone().unwrap_or_default(),
                reason,
            ) {
                Ok(request) => flow_reply(&capture, true, serde_json::json!({"request": request_json(&request)})),
                Err(error) => refused_reply(&capture, error, stored(&store).as_ref())?,
            },
            other => {
                return Err(BindingError::invalid_argument(
                    "op",
                    format!("expected request, approve, reject, revoke or close_review, got {other}"),
                ));
            }
        })
    }

    /// Access recertification. `op: 'open'` opens the campaign (`campaignSpec`, `subjects?`, `by`) and returns
    /// `{ ok: true, campaign }`; `decide` (`campaign`, `item`, `decision`, `by`, `reason?`) returns
    /// `{ grants, revokedRole, campaign, item }`; `close` (`campaign`, `by`) returns
    /// `{ grants, revokedRoles, campaign, report }`; `report` (`campaign`) returns `{ report }` and `list`
    /// (`campaigns`) returns `{ campaigns }` only with the open ones. Refusals like those of `resolve`
    /// (`REFUSED`, `UNKNOWN`, `CLOSED`, `STALE`); nothing is written here, the caller persists.
    pub fn recertify(&self, input: Value, clock: BindingResult<u64>) -> BindingResult<Value> {
        host::forbid_reentry()?;
        let mut input = input;
        let custom = host::take_custom(&mut input)?;
        let mut input: RecertInput = parse("recertify", input)?;
        let (now, governance, capture, _policy, tuples) = self.flow_parts(&mut input.flow, &custom, clock)?;
        let subjects = input.flow.current_subjects.take().map(MemorySubjects);
        let store = MemoryRecertStore::new();
        for campaign in input.campaign.iter().chain(input.campaigns.iter()) {
            store
                .insert(campaign.clone())
                .map_err(|e| BindingError::invalid_input("campaign", e))?;
        }
        let id = input.campaign.as_ref().map(|c| c.id.clone()).unwrap_or_default();
        let impact_options = input.flow.impact.as_ref().map(|i| i.options(tuples.as_ref(), now));
        let flow = Recertifications::new(&governance, &store);
        let flow = match subjects.as_ref() {
            Some(source) => flow.with_subjects(source),
            None => flow,
        };
        let flow = match impact_options.as_ref() {
            Some(options) => flow.with_impact(options),
            None => flow,
        };
        let flow = match input.flow.audit.as_ref().and_then(|a| a.fail_mode) {
            Some(mode) => flow.fail_mode(mode),
            None => flow,
        };
        let mut review = Review::new(&self.engine, &input.flow.current, now, &input.flow.meta);
        if let Some(store) = tuples.as_ref() {
            review = review.with_tuples(store as &dyn strig::TupleStore);
        }
        let who = |by: Option<&Subject>| {
            by.cloned()
                .ok_or_else(|| BindingError::invalid_argument("by", "the actor is missing"))
        };
        Ok(match input.op.as_str() {
            "open" => {
                let spec = input
                    .campaign_spec
                    .take()
                    .ok_or_else(|| BindingError::invalid_argument("campaignSpec", "the campaign is missing"))?;
                match flow.open(&review, &who(input.by.as_ref())?, spec, &input.subjects) {
                    Ok(campaign) => flow_reply(&capture, true, serde_json::json!({"campaign": to_value(&campaign)})),
                    Err(error) => recert_refused(&capture, error)?,
                }
            }
            "decide" => {
                let item = input
                    .item
                    .as_deref()
                    .ok_or_else(|| BindingError::invalid_argument("item", "the item is missing"))?;
                let decision = input
                    .decision
                    .take()
                    .ok_or_else(|| BindingError::invalid_argument("decision", "missing decision"))?;
                match flow.decide(
                    &review,
                    &who(input.by.as_ref())?,
                    &id,
                    item,
                    decision,
                    input.reason.as_deref(),
                ) {
                    Ok(decided) => {
                        let mut extra = serde_json::json!({
                            "grants": to_value(&decided.grants),
                            "revokedRole": decided.revoked_role.as_ref().map(to_value),
                            "campaign": to_value(&decided.campaign),
                            "item": to_value(&decided.item),
                        });
                        if let Some(delta) = &decided.role_delta {
                            extra["roleDelta"] = to_value(delta);
                        }
                        flow_reply(&capture, true, extra)
                    }
                    Err(error) => recert_refused(&capture, error)?,
                }
            }
            "close" => match flow.close(&review, &who(input.by.as_ref())?, &id) {
                Ok(closed) => flow_reply(
                    &capture,
                    true,
                    serde_json::json!({
                        "grants": to_value(&closed.grants),
                        "revokedRoles": to_value(&closed.revoked_roles),
                        "roleDeltas": to_value(&closed.role_deltas),
                        "campaign": to_value(&closed.campaign),
                        "report": to_value(&closed.report),
                    }),
                ),
                Err(error) => recert_refused(&capture, error)?,
            },
            "report" => match flow.report(&id) {
                Ok(report) => flow_reply(&capture, true, serde_json::json!({"report": to_value(&report)})),
                Err(error) => recert_refused(&capture, error)?,
            },
            "list" => match flow.open_campaigns() {
                Ok(open) => flow_reply(&capture, true, serde_json::json!({"campaigns": to_value(&open)})),
                Err(error) => recert_refused(&capture, error)?,
            },
            other => {
                return Err(BindingError::invalid_argument(
                    "op",
                    format!("expected open, decide, close, report or list, got {other}"),
                ));
            }
        })
    }

    /// The impact of the pending `request` as proposed and as it would be now over `current`, for the
    /// approver to see before deciding: `{ ok: true, proposed, current, changed }`. Nothing is written.
    pub fn review_impact(&self, input: Value, clock: BindingResult<u64>) -> BindingResult<Value> {
        host::forbid_reentry()?;
        let mut input = input;
        let custom = host::take_custom(&mut input)?;
        let mut input: ReviewImpactInput = parse("reviewImpact", input)?;
        let (now, governance, _capture, policy, tuples) = self.flow_parts(&mut input.flow, &custom, clock)?;
        let id = input.request.id.clone();
        let store = MemoryPendingStore::new();
        seed(&store, std::slice::from_ref(&input.request))?;
        let spec = input.flow.impact.take().unwrap_or_else(|| ImpactInput {
            source: ImpactSource::derived(),
            env: Attributes::new(),
            limits: ImpactLimits::default(),
        });
        let options = spec.options(tuples.as_ref(), now);
        let approvals = self.approvals(&governance, &policy, &store, None, Some(&options), None);
        let mut review = Review::new(&self.engine, &input.flow.current, now, &input.flow.meta);
        if let Some(store) = tuples.as_ref() {
            review = review.with_tuples(store as &dyn strig::TupleStore);
        }
        Ok(match approvals.review_impact(&review, &id) {
            Ok(reviewed) => {
                let mut out = to_value(&reviewed);
                out["ok"] = Value::Bool(true);
                out
            }
            Err(error) => refused_reply(&Capture::default(), error, None)?,
        })
    }

    /// Closes the pending requests whose deadline arrived at `now` and returns `{ ok, expired, audits }`, with the
    /// expired requests for the caller to store.
    pub fn expire(&self, input: Value, clock: BindingResult<u64>) -> BindingResult<Value> {
        host::forbid_reentry()?;
        let mut input = input;
        let custom = host::take_custom(&mut input)?;
        let mut input: ExpireInput = parse("expire", input)?;
        let (now, governance, capture, policy, _) = self.flow_parts(&mut input.flow, &custom, clock)?;
        let store = MemoryPendingStore::new();
        seed(&store, &input.requests)?;
        let approvals = self.approvals(&governance, &policy, &store, input.flow.audit.as_ref(), None, None);
        Ok(match approvals.expire_due(now, &input.flow.meta) {
            Ok(expired) => {
                let expired: Vec<Value> = expired.iter().map(request_json).collect();
                flow_reply(&capture, true, serde_json::json!({"expired": expired}))
            }
            Err(error) => refused_reply(&capture, error, None)?,
        })
    }

    fn approvals<'a>(
        &self,
        governance: &'a Governance,
        policy: &'a ApprovalPolicy,
        store: &'a MemoryPendingStore,
        audit: Option<&AuditInput>,
        impact: Option<&'a ImpactOptions<'a>>,
        subjects: Option<&'a MemorySubjects>,
    ) -> Approvals<'a> {
        let approvals = Approvals::new(governance, policy, store);
        let approvals = match subjects {
            Some(source) => approvals.with_subjects(source),
            None => approvals,
        };
        let approvals = match impact {
            Some(options) => approvals.with_impact(options),
            None => approvals,
        };
        match audit.and_then(|a| a.fail_mode) {
            Some(mode) => approvals.fail_mode(mode),
            None => approvals,
        }
    }

    /// Tries to write now the records waiting in the queue (`failMode: 'open'`) and returns the
    /// counters: `{ pending, writtenLate, dropped, failures, nextRetryAt }`. `now` is the instant of the
    /// target's clock, or the given one.
    pub fn flush_audit(&self, clock: BindingResult<u64>) -> BindingResult<Value> {
        host::forbid_reentry()?;
        Ok(camel_keys(self.host.flush_audit(clock?)))
    }

    /// The counters of the retry queue, without trying to write.
    pub fn audit_stats(&self) -> Value {
        camel_keys(self.host.audit_stats())
    }
}

fn seed(store: &MemoryPendingStore, requests: &[PendingRequest]) -> BindingResult<()> {
    for request in requests {
        store
            .insert(request.clone())
            .map_err(|e| BindingError::invalid_input("requests", e))?;
    }
    Ok(())
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ChainAnchors {
    /// The hash the first record continues from; without it, the list starts the chain.
    #[serde(default)]
    start: Option<String>,
    /// The published head, which the last record must have.
    #[serde(default)]
    head: Option<String>,
}

/// Most distinct camelCase field names of one record that [`canonical_record`] tries both ways.
const MAX_AMBIGUOUS_KEYS: usize = 10;

fn snake_case(key: &str) -> String {
    let mut out = String::with_capacity(key.len() + 4);
    for c in key.chars() {
        if c.is_uppercase() {
            out.push('_');
            out.extend(c.to_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

/// The camelCase names in `value` that [`camel_keys`] could have produced from a snake_case one.
fn camel_names(value: &Value, out: &mut std::collections::BTreeSet<String>) {
    match value {
        Value::Array(items) => items.iter().for_each(|item| camel_names(item, out)),
        Value::Object(map) => {
            for (key, value) in map {
                if OPAQUE_KEYS.contains(&key.as_str()) {
                    continue;
                }
                if key.chars().any(char::is_uppercase) {
                    out.insert(key.clone());
                }
                camel_names(value, out);
            }
        }
        _ => {}
    }
}

/// `value` with the field names in `names` written back in snake_case.
fn snake_keys(value: Value, names: &std::collections::BTreeSet<&String>) -> Value {
    match value {
        Value::Array(items) => Value::Array(items.into_iter().map(|v| snake_keys(v, names)).collect()),
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(key, value)| {
                    if OPAQUE_KEYS.contains(&key.as_str()) {
                        (key, value)
                    } else if names.contains(&key) {
                        (snake_case(&key), snake_keys(value, names))
                    } else {
                        (key, snake_keys(value, names))
                    }
                })
                .collect(),
        ),
        other => other,
    }
}

/// One record in its canonical form. `apply` returns its record with camelCase field names and the
/// audit sink receives it in the canonical snake_case; both come here. The record is read as it is
/// first; if its hash does not match, the camelCase names it holds are written back in snake_case
/// in every combination until the hash matches. The hash is always computed over the canonical
/// form, so nothing is accepted that the canonical record would not be: a record that matches
/// no combination is returned with every name converted, and fails the chain check.
fn canonical_record(value: Value) -> BindingResult<AuditRecord> {
    let record: AuditRecord = parse("records", value.clone())?;
    let Some(hash) = record.hash.as_deref() else {
        return Ok(record);
    };
    if record_hash(&record).ok().as_deref() == Some(hash) {
        return Ok(record);
    }
    let mut names = std::collections::BTreeSet::new();
    camel_names(&value, &mut names);
    let names: Vec<String> = names.into_iter().collect();
    if names.is_empty() || names.len() > MAX_AMBIGUOUS_KEYS {
        return Ok(record);
    }
    // Every name converted comes first: it is what `camel_keys` does to the canonical record, and
    // it is also the reading kept for the error when nothing matches, so an edited record is
    // reported as edited and not as a broken link.
    let mut fallback = None;
    for mask in (0..1_u32 << names.len()).rev() {
        let chosen: std::collections::BTreeSet<&String> = names
            .iter()
            .enumerate()
            .filter(|(i, _)| mask >> i & 1 == 1)
            .map(|(_, name)| name)
            .collect();
        if let Ok(candidate) = parse::<AuditRecord>("records", snake_keys(value.clone(), &chosen)) {
            if record_hash(&candidate).ok().as_deref() == Some(hash) {
                return Ok(candidate);
            }
            fallback.get_or_insert(candidate);
        }
    }
    Ok(fallback.unwrap_or(record))
}

/// Verifies a sequence of `forensic` records in the order they were written, against the
/// anchors known from outside. A record may come in the canonical form the audit sink receives
/// (snake_case field names) or as `apply` returns it (camelCase); the hash is checked over the
/// canonical form either way. Returns `{ ok: true, head }` or `{ ok: false, code, index?, message }`
/// with `code` in `TAMPERED`, `BROKEN`, `UNCHAINED`, `ANCHOR_MISMATCH` and `HEAD_MISMATCH`.
pub fn verify_audit_chain(records: Value, anchors: Option<Value>) -> BindingResult<Value> {
    let Value::Array(items) = records else {
        return Err(BindingError::invalid_input("records", "expected an array"));
    };
    let records = items
        .into_iter()
        .map(canonical_record)
        .collect::<BindingResult<Vec<AuditRecord>>>()?;
    let anchors: ChainAnchors = match anchors {
        Some(v) if !v.is_null() => parse("anchors", v)?,
        _ => ChainAnchors::default(),
    };
    Ok(
        match verify_chain_anchored(&records, anchors.start.as_deref(), anchors.head.as_deref()) {
            Ok(()) => out!({"ok": true, "head": chain_head(&records)}),
            Err(error) => {
                let (code, index) = match &error {
                    ChainError::Tampered { index } => ("TAMPERED", Some(*index)),
                    ChainError::Broken { index } => ("BROKEN", Some(*index)),
                    ChainError::Unchained { index } => ("UNCHAINED", Some(*index)),
                    ChainError::AnchorMismatch => ("ANCHOR_MISMATCH", None),
                    ChainError::HeadMismatch => ("HEAD_MISMATCH", None),
                    // `NotGenesis` and `NonCanonical` come from the JSON Lines check and from the
                    // check without anchors, not from this one; any code added later is reported
                    // as the failure it is closest to: a record that cannot be trusted.
                    _ => ("TAMPERED", None),
                };
                out!({"ok": false, "code": code, "index": index, "message": error.to_string()})
            }
        },
    )
}

/// Estimated bytes for `records` audit records at the given level. `records` is a
/// finite number (a fraction rounds down and a negative counts 0); another type is `INVALID_ARGUMENT`.
pub fn audit_estimate(level: Value, records: Value) -> BindingResult<f64> {
    let level: AuditLevel = parse("level", level)?;
    let records = records
        .as_f64()
        .ok_or_else(|| BindingError::invalid_argument("records", "expected a number"))?;
    let records = millis("records", records.max(0.0).floor())?;
    // The estimate passes 2^53 only with absurd record counts: the precision loss is only rounding.
    Ok(level.estimate_bytes(records) as f64)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn spec() -> Value {
        json!({
            "catalog": {
                "targetKinds": ["project"],
                "broadTargets": ["org"],
                "permissions": [
                    {"key": "project.view", "targets": ["project"]},
                    {"key": "project.edit", "targets": ["project"]}
                ]
            }
        })
    }

    #[test]
    fn a_rejected_tuple_leaves_the_context_unchanged() {
        let mut ctx = ContextData::new(None).unwrap();
        assert!(!ctx.with_tuples);
        assert!(ctx.add_tuple(json!({"nope": 1})).is_err());
        assert!(!ctx.with_tuples, "relations stay unresolved after a rejected tuple");
        let tuple = json!({"object": {"kind": "project", "id": "p1"}, "relation": "viewer",
                           "subject": {"object": {"kind": "user", "id": "ana"}}});
        assert!(ctx.add_tuple(tuple).unwrap());
        assert!(ctx.with_tuples);
    }

    #[test]
    fn verify_audit_chain_reads_both_spellings_and_catches_edits() {
        let engine = EngineHandle::new(spec()).unwrap();
        let apply = |id: &str, prev: Option<String>| {
            engine
                .apply(
                    json!({
                        "actor": {"kind": "user", "id": "root"},
                        "current": [],
                        "mutation": {"add": {"id": id, "subject": {"kind": "any"}, "permission": "project.view",
                                             "target": {"kind": "project"}, "effect": "allow", "validFrom": 5}},
                        "audit": {"level": "forensic", "prevHash": prev}
                    }),
                    Ok(1_700_000_000_000),
                )
                .unwrap()["audit"]
                .clone()
        };
        let first = apply("g1", None);
        let second = apply("g2", first["hash"].as_str().map(str::to_owned));
        assert!(first.get("fullGrant").is_some(), "apply returns camelCase");
        let ok = verify_audit_chain(json!([first, second]), None).unwrap();
        assert_eq!(ok["ok"], true);
        let mut edited = second.clone();
        edited["actor"] = json!("mallory");
        let bad = verify_audit_chain(json!([first, edited]), None).unwrap();
        assert_eq!(bad["ok"], false);
        assert_eq!(bad["code"], "TAMPERED");
    }

    #[test]
    fn decide_and_apply_through_json() {
        let engine = EngineHandle::new(spec()).unwrap();
        let ctx = ContextData::new(Some(json!({
            "grants": [{"id": "g", "subject": {"kind": "role", "id": "member"}, "permission": "project.view",
                        "target": {"kind": "project"}, "effect": "allow"}]
        })))
        .unwrap();
        let request = json!({
            "subject": {"kind": "user", "id": "u", "roles": [{"role": "member"}]},
            "permission": "project.view",
            "resource": {"path": [{"kind": "project", "id": "p1"}]}
        });
        assert!(engine.check(&ctx, request.clone(), None).unwrap());
        assert_eq!(engine.decide(&ctx, request, None).unwrap()["effect"], "allow");

        let out = engine
            .apply(
                json!({
                    "actor": {"kind": "user", "id": "admin"},
                    "current": ctx.grants(),
                    "mutation": {"add": {"id": "g2", "subject": {"kind": "any"}, "permission": "project.edit",
                                         "target": {"kind": "project"}, "effect": "allow"}},
                    "invariants": [{"kind": "catalog_conformance"}],
                    "audit": {"level": "forensic"}
                }),
                Ok(1_700_000_000_000),
            )
            .unwrap();
        assert_eq!(out["ok"], true);
        assert_eq!(out["grants"].as_array().unwrap().len(), 2);
        assert_eq!(out["audit"]["at"], 1_700_000_000_000u64);
        assert!(out["audit"]["hash"].is_string());
    }

    #[test]
    fn role_assignment_returns_the_new_subject() {
        let engine = EngineHandle::new(spec()).unwrap();
        let current = json!([{"id": "g", "subject": {"kind": "role", "id": "member"}, "permission": "project.view",
                              "target": {"kind": "project"}, "effect": "allow"}]);
        let input = |mutation: Value| {
            json!({
                "actor": {"kind": "user", "id": "admin"},
                "current": current,
                "mutation": mutation,
                "invariants": [{"kind": "catalog_conformance"}, {"kind": "no_self_management"}],
                "audit": {"level": "standard"}
            })
        };
        let out = engine
            .apply(
                input(json!({"assign_role": {"subject": {"kind": "user", "id": "bob"}, "role": {"role": "member"}}})),
                Ok(1),
            )
            .unwrap();
        assert_eq!(out["ok"], true);
        assert_eq!(out["subject"]["roles"], json!([{"role": "member"}]));
        assert_eq!(out["grants"].as_array().unwrap().len(), 1);
        assert_eq!(out["audit"]["action"], "role_assign");
        assert_eq!(out["audit"]["role"]["subject"], "bob");

        let out = engine
            .apply(
                input(json!({"revoke_role": {"subject": {"kind": "user", "id": "admin"}, "role": {"role": "member"}}})),
                Ok(1),
            )
            .unwrap();
        assert_eq!(out["ok"], false);
        assert!(out.get("subject").is_none());
        assert_eq!(out["audit"]["action"], "role_revoke");
        assert_eq!(out["audit"]["violations"], json!(["mutation"]));
    }

    #[test]
    fn errors_are_readable() {
        let err =
            EngineHandle::new(json!({"catalog": {"targetKinds": [], "permissions": [{"key": "Bad", "targets": []}]}}))
                .err()
                .unwrap();
        assert_eq!(err.code, "INVALID_SPEC");
        assert!(err.message.contains("invalid key"));
        assert!(audit_estimate(json!("minimal"), json!(1e6)).unwrap() > 1e8);
    }
    const T0: u64 = 1_700_000_000_000;

    fn allow(id: &str, subject: Value, permission: &str, extra: Value) -> Value {
        let mut grant = json!({"id": id, "subject": subject, "permission": permission,
                               "target": {"kind": "project"}, "effect": "allow"});
        if let (Some(map), Some(extra)) = (grant.as_object_mut(), extra.as_object()) {
            map.extend(extra.clone());
        }
        grant
    }

    fn ana() -> Value {
        json!({"kind": "user", "id": "ana"})
    }

    fn project(id: &str) -> Value {
        json!({"path": [{"kind": "project", "id": id}]})
    }

    fn view(subject: &Value, id: &str) -> Value {
        json!({"subject": subject, "permission": "project.view", "resource": project(id)})
    }

    #[test]
    fn batches_and_json_text_answer_like_one_call_per_request() {
        let engine = EngineHandle::new(spec()).unwrap();
        let ctx = ContextData::new(Some(json!({
            "grants": [allow("g", json!({"kind": "user", "id": "ana"}), "project.view", json!({}))]
        })))
        .unwrap();
        let requests = vec![view(&ana(), "p1"), view(&json!({"kind": "user", "id": "bob"}), "p1")];
        let each: Vec<bool> = requests
            .iter()
            .map(|r| engine.check(&ctx, r.clone(), None).unwrap())
            .collect();
        assert_eq!(each, [true, false]);
        assert_eq!(
            engine.check_many(&ctx, Value::Array(requests.clone()), None).unwrap(),
            each
        );
        let text = serde_json::to_string(&requests).unwrap();
        let inputs = RequestInput::many_from_json(&text).unwrap();
        assert_eq!(engine.check_inputs(&ctx, &inputs, None).unwrap(), each);
        assert_eq!(
            engine.explain_many(&ctx, Value::Array(requests.clone()), None).unwrap(),
            Value::Array(
                requests
                    .iter()
                    .map(|r| engine.explain(&ctx, r.clone(), None).unwrap())
                    .collect()
            )
        );
        assert_eq!(
            engine.decide_input(&ctx, &inputs[0], None).unwrap(),
            engine.decide(&ctx, requests[0].clone(), None).unwrap()
        );
    }

    #[test]
    fn an_unreadable_request_in_a_batch_fails_the_whole_call() {
        let engine = EngineHandle::new(spec()).unwrap();
        let ctx = ContextData::default();
        let bad = json!([view(&ana(), "p1"), {"subject": ana()}]);
        assert_eq!(engine.check_many(&ctx, bad, None).unwrap_err().code, "INVALID_INPUT");
        assert_eq!(
            RequestInput::from_json("{").map(|_| ()).unwrap_err().code,
            "INVALID_INPUT"
        );
        assert_eq!(
            engine.check_many(&ctx, json!("nope"), None).unwrap_err().code,
            "INVALID_INPUT"
        );
    }

    #[test]
    fn decide_honors_the_validity_window_at_now() {
        let engine = EngineHandle::new(spec()).unwrap();
        let grants = json!([allow(
            "future",
            ana_matcher(),
            "project.view",
            json!({"validFrom": T0 + 10})
        ),]);
        let mut ctx = ContextData::new(Some(json!({"grants": grants}))).unwrap();
        ctx.set_now(json!(T0)).unwrap();
        assert!(
            !engine.check(&ctx, view(&ana(), "p1"), None).unwrap(),
            "future grant is not valid yet"
        );
        ctx.set_now(json!(T0 + 10)).unwrap();
        assert!(
            engine.check(&ctx, view(&ana(), "p1"), None).unwrap(),
            "valid at the start of the window"
        );

        let expiring = json!([allow("old", ana_matcher(), "project.view", json!({"validUntil": T0}))]);
        let mut ctx = ContextData::new(Some(json!({"grants": expiring}))).unwrap();
        ctx.set_now(json!(T0 - 1)).unwrap();
        assert!(engine.check(&ctx, view(&ana(), "p1"), None).unwrap());
        ctx.set_now(json!(T0)).unwrap();
        assert!(
            !engine.check(&ctx, view(&ana(), "p1"), None).unwrap(),
            "validUntil is exclusive"
        );
    }

    fn ana_matcher() -> Value {
        json!({"kind": "user", "id": "ana"})
    }

    #[test]
    fn invalid_now_is_refused_with_a_code() {
        let mut ctx = ContextData::new(None).unwrap();
        for bad in [json!(-1), json!(1.5), json!("x"), json!(true), json!([]), json!("")] {
            assert_eq!(ctx.set_now(bad).unwrap_err().code, "INVALID_ARGUMENT");
        }
    }

    #[test]
    fn apply_judges_the_actor_window_at_now() {
        let engine = EngineHandle::new(spec()).unwrap();
        let mine = allow("a", ana_matcher(), "project.edit", json!({"validUntil": T0}));
        let input = |now: Value, until: u64| {
            json!({
                "actor": ana(),
                "current": [mine],
                "mutation": {"add": allow("b", json!({"kind": "user", "id": "bob"}), "project.edit", json!({"validUntil": until}))},
                "invariants": [{"kind": "no_escalation"}],
                "audit": {"level": "standard"},
                "now": now
            })
        };
        let before = engine.apply(input(json!(T0 - 1), T0), Ok(T0 + 5_000)).unwrap();
        assert_eq!(before["ok"], true, "the actor's grant still holds");
        assert_eq!(before["audit"]["at"], T0 - 1, "the audit uses the instant of the input");
        let after = engine.apply(input(json!(T0), T0 + 10), Ok(T0 + 5_000)).unwrap();
        assert_eq!(after["ok"], false, "the actor's grant expired: cannot pass it on");
        assert_eq!(after["violations"][0]["invariant"], "no_escalation");

        let longer = engine.apply(input(json!(T0 - 1), T0 + 10), Ok(T0)).unwrap();
        assert_eq!(
            longer["ok"], false,
            "what is passed on ends no later than the actor's grant"
        );

        let fallback = engine.apply(input(Value::Null, T0), Ok(T0 - 1)).unwrap();
        assert_eq!(fallback["ok"], true, "without now the target's clock applies");
        assert_eq!(fallback["audit"]["at"], T0 - 1);

        for bad in [json!(-1), json!("x"), json!(1.5), json!(true), json!([])] {
            assert_eq!(
                engine.apply(input(bad, T0), Ok(T0)).unwrap_err().code,
                "INVALID_ARGUMENT"
            );
        }
        assert_eq!(
            engine.apply(json!({"actor": 5}), Ok(T0)).unwrap_err().code,
            "INVALID_INPUT"
        );
    }

    #[test]
    fn impact_reports_who_gains_before_apply() {
        let engine = EngineHandle::new(spec()).unwrap();
        let mine = allow("a", ana_matcher(), "project.edit", json!({}));
        let bob = json!({"kind": "user", "id": "bob"});
        let input = json!({
            "actor": ana(),
            "current": [mine],
            "mutation": {"add": allow("b", bob.clone(), "project.edit", json!({}))},
            "invariants": [{"kind": "no_escalation"}],
            "impact": {"source": {"kind": "sample", "subjects": [bob.clone()], "resources": [project("p1")]}},
            "now": T0
        });
        let preview = engine.impact(input.clone(), Ok(T0)).unwrap();
        assert_eq!(preview["ok"], true);
        assert_eq!(preview["impact"]["gained"][0]["subject"], "user:bob");
        assert_eq!(preview["impact"]["lost"], json!([]));

        let applied = engine.apply(input, Ok(T0)).unwrap();
        assert_eq!(applied["ok"], true);
        assert_eq!(
            applied["impact"], preview["impact"],
            "apply returns the impact it computed"
        );

        let refused = engine
            .impact(
                json!({
                    "actor": ana(),
                    "current": [],
                    "mutation": {"add": allow("b", bob, "project.edit", json!({}))},
                    "invariants": [{"kind": "no_escalation"}]
                }),
                Ok(T0),
            )
            .unwrap();
        assert_eq!(refused["ok"], false, "a refused change has no impact");
    }

    #[test]
    fn expired_deny_stops_denying_at_its_end() {
        let engine = EngineHandle::new(spec()).unwrap();
        let mut deny = allow("d", ana_matcher(), "project.view", json!({"validUntil": T0}));
        deny["effect"] = json!("deny");
        let grants = json!([allow("a", ana_matcher(), "project.view", json!({})), deny]);
        let mut ctx = ContextData::new(Some(json!({"grants": grants}))).unwrap();
        ctx.set_now(json!(T0 - 1)).unwrap();
        assert!(!engine.check(&ctx, view(&ana(), "p1"), None).unwrap(), "o deny vale");
        ctx.set_now(json!(T0)).unwrap();
        assert!(engine.check(&ctx, view(&ana(), "p1"), None).unwrap(), "o deny venceu");
    }

    #[test]
    fn templates_materialize_and_apply_through_governance() {
        let engine = EngineHandle::new(spec()).unwrap();
        let template = json!({"id": "viewer", "version": 2, "grants": [
            {"id": "view", "permission": "project.view", "target": {"kind": "project"}},
            {"id": "edit", "permission": "project.edit", "target": {"kind": "project"}}
        ]});
        let input = json!({
            "template": template,
            "subject": {"kind": "user", "id": "bob"},
            "idPrefix": "bob"
        });
        let copy = engine.materialize(input.clone()).unwrap();
        assert_eq!(copy["templateVersion"], 2);
        assert_eq!(copy["mutations"][0]["add"]["id"], "bob:view");

        let mut apply = input.clone();
        apply["actor"] = json!({"kind": "user", "id": "root"});
        apply["current"] = json!([]);
        apply["invariants"] = json!([{"kind": "catalog_conformance"}]);
        apply["audit"] = json!({"level": "standard"});
        let out = engine.apply_template(apply.clone(), Ok(T0)).unwrap();
        assert_eq!(out["ok"], true);
        assert_eq!(out["grants"].as_array().unwrap().len(), 2);
        assert_eq!(out["audits"].as_array().unwrap().len(), 2);

        apply["template"]["grants"][0]["permission"] = json!("nope");
        let refused = engine.apply_template(apply.clone(), Ok(T0)).unwrap();
        assert_eq!(refused["ok"], false);
        assert_eq!(
            refused["audits"].as_array().unwrap().len(),
            1,
            "only the refusal goes to the trail"
        );

        apply["now"] = json!("x");
        assert_eq!(
            engine.apply_template(apply, Ok(T0)).unwrap_err().code,
            "INVALID_ARGUMENT"
        );
        assert_eq!(
            engine.materialize(json!({"template": 5})).unwrap_err().code,
            "INVALID_INPUT"
        );
    }

    #[test]
    fn lockout_refusal_carries_the_reserve_suggestion() {
        let engine = EngineHandle::new(spec()).unwrap();
        let owner = json!({"kind": "user", "id": "ana", "roles": [{"role": "owner"}]});
        let zed = json!({"kind": "user", "id": "zed"});
        let input = |reserve: Value| {
            let mut lockout = json!({"kind": "no_lockout", "permissions": ["project.edit"],
                                     "members": [owner, zed], "resource": project("p1")});
            if !reserve.is_null() {
                lockout["reserve"] = reserve;
            }
            json!({
                "actor": {"kind": "user", "id": "root"},
                "current": [allow("o", json!({"kind": "role", "id": "owner"}), "project.edit", json!({}))],
                "mutation": {"revoke_role": {"subject": owner, "role": {"role": "owner"}}},
                "invariants": [lockout]
            })
        };
        let reserve = json!({"adminRole": {"role": "owner"}, "subjects": [zed]});
        let out = engine.apply(input(reserve), Ok(T0)).unwrap();
        assert_eq!(out["ok"], false);
        assert_eq!(out["violations"][0]["invariant"], "no_lockout");
        assert_eq!(out["violations"][0]["suggestion"]["subjectId"], "zed");

        let out = engine.apply(input(Value::Null), Ok(T0)).unwrap();
        assert_eq!(out["ok"], false);
        assert!(
            out["violations"][0].get("suggestion").is_none(),
            "without a reserve there is no suggestion"
        );
    }

    #[test]
    fn invalid_grants_are_refused_with_a_code() {
        let engine = EngineHandle::new(spec()).unwrap();
        let inverted = allow(
            "w",
            ana_matcher(),
            "project.view",
            json!({"validFrom": T0, "validUntil": T0}),
        );
        assert_eq!(engine.validate_grant(inverted).unwrap_err().code, "INVALID_GRANT");
        let unknown = allow("u", ana_matcher(), "project.nope", json!({}));
        assert_eq!(engine.validate_grant(unknown).unwrap_err().code, "INVALID_GRANT");
    }

    #[test]
    fn list_returns_the_filter_and_the_ids() {
        let engine = EngineHandle::new(spec()).unwrap();
        let grants = json!([allow(
            "g",
            ana_matcher(),
            "project.edit",
            json!({"target": {"kind": "project", "id": "p1"}})
        )]);
        let mut ctx = ContextData::new(Some(json!({"grants": grants}))).unwrap();
        ctx.set_now(json!(T0)).unwrap();
        let out = engine
            .list(
                &ctx,
                json!({"kind": "user", "id": "ana"}),
                "project.edit",
                "project",
                Some(json!({"resources": [project("p1"), project("p2")]})),
                None,
            )
            .unwrap();
        assert_eq!(out["ids"], json!(["p1"]));
        assert_eq!(out["kind"], "project");

        let err = engine
            .list(&ctx, json!(5), "project.edit", "project", None, None)
            .unwrap_err();
        assert_eq!(err.code, "INVALID_INPUT");
    }

    #[test]
    fn reverse_queries_answer_and_close_over_limits() {
        let engine = EngineHandle::new(spec()).unwrap();
        let grants = json!([allow("g", ana_matcher(), "project.view", json!({}))]);
        let mut ctx = ContextData::new(Some(json!({"grants": grants}))).unwrap();
        ctx.set_now(json!(T0)).unwrap();
        assert_eq!(
            engine.who_can(&ctx, "project.view", None, None).unwrap(),
            json!([{"type": "user", "id": "ana"}])
        );
        let on = engine
            .who_can_on(&ctx, "project.view", project("p1"), None, None)
            .unwrap();
        assert_eq!(on["entries"][0]["via"]["type"], "grant");
        let access = engine.access_of(&ctx, project("p1"), None, None).unwrap();
        assert_eq!(access[0]["permissions"], json!(["project.view"]));
        let checked = engine
            .check_for(
                &ctx,
                json!({"type": "user", "id": "ana"}),
                "project.view",
                project("p1"),
                json!([{"kind": "user", "id": "ana"}]),
                None,
                None,
            )
            .unwrap();
        assert_eq!(checked["allowed"], true);
        let unknown = engine
            .check_for(
                &ctx,
                json!({"type": "user", "id": "zed"}),
                "project.view",
                project("p1"),
                json!([]),
                None,
                None,
            )
            .unwrap_err();
        assert_eq!(unknown.code, "UNKNOWN_SUBJECT");

        ctx.set_limits(json!({"maxParties": 0})).unwrap();
        assert_eq!(
            engine
                .who_can_on(&ctx, "project.view", project("p1"), None, None)
                .unwrap_err()
                .code,
            "QUERY_LIMIT_EXCEEDED"
        );
        assert_eq!(ctx.set_limits(json!(5)).unwrap_err().code, "INVALID_INPUT");
        assert_eq!(
            ctx.set_limits(json!({"maxParties": "x"})).unwrap_err().code,
            "INVALID_ARGUMENT"
        );
    }

    #[test]
    fn exclusive_ownership_grants_preempts_and_refuses() {
        let spec = json!({
            "catalog": {
                "targetKinds": ["slot"],
                "broadTargets": ["org"],
                "permissions": [
                    {"key": "slot.hold", "targets": ["slot"]},
                    {"key": "slot.preempt", "targets": ["slot"]}
                ]
            }
        });
        let engine = EngineHandle::new(spec).unwrap();
        let mut ctx = ContextData::new(Some(json!({"grants": [
            {"id": "h", "subject": {"kind": "any"}, "permission": "slot.hold", "target": {"kind": "slot"}, "effect": "allow"},
        ]})))
        .unwrap();
        ctx.set_now(json!(T0)).unwrap();
        let mut exclusive = ExclusiveHandle::new(Some(
            json!({"permissions": {"hold": "slot.hold", "preempt": "slot.preempt"}}),
        ))
        .unwrap();
        exclusive.validate(&engine).unwrap();
        let slot = json!({"path": [{"kind": "slot", "id": "s1"}]});
        let low = json!({"kind": "user", "id": "low"});
        let out = exclusive
            .acquire(
                &engine,
                &ctx,
                low,
                slot.clone(),
                json!({"priority": 1, "ttlMs": 1000}),
                T0,
            )
            .unwrap();
        assert_eq!(out["outcome"], "granted");
        let high = json!({"kind": "user", "id": "high"});
        let denied = exclusive
            .acquire(
                &engine,
                &ctx,
                high,
                slot.clone(),
                json!({"priority": 9, "ttlMs": 1000}),
                T0,
            )
            .unwrap_err();
        assert_eq!(
            denied.code, "EXCLUSIVE_DENIED",
            "without the preemption permission it does not take the lease"
        );

        let err = exclusive
            .release(
                json!({"kind": "slot", "id": "s1"}),
                json!({"kind": "user", "id": "high"}),
                T0,
            )
            .unwrap_err();
        assert_eq!(err.code, "EXCLUSIVE_NOT_HOLDER");
        let err = exclusive
            .acquire(
                &engine,
                &ctx,
                json!({"kind": "user", "id": "x"}),
                slot,
                json!({"priority": 1, "ttlMs": 0}),
                T0,
            )
            .unwrap_err();
        assert_eq!(err.code, "EXCLUSIVE_ZERO_TTL");
        assert_eq!(exclusive.expire(T0 + 1000).unwrap().as_array().unwrap().len(), 1);

        let missing = ExclusiveHandle::new(None).unwrap();
        assert_eq!(
            missing.validate(&engine).unwrap_err().code,
            "EXCLUSIVE_UNKNOWN_PERMISSION"
        );
    }

    #[test]
    fn clock_before_1970_is_an_error_never_zero() {
        let before = std::time::UNIX_EPOCH - std::time::Duration::from_secs(1);
        assert_eq!(clock_ms(before).unwrap_err().code, "INVALID_ARGUMENT");
        let after = std::time::UNIX_EPOCH + std::time::Duration::from_millis(T0);
        assert_eq!(clock_ms(after).unwrap(), T0);
    }

    #[test]
    fn now_arg_refuses_what_is_not_an_instant() {
        assert_eq!(now_arg(None).unwrap(), None);
        assert_eq!(now_arg(Some(Value::Null)).unwrap(), None);
        assert_eq!(now_arg(Some(json!(0))).unwrap(), Some(0));
        assert_eq!(now_arg(Some(json!(T0))).unwrap(), Some(T0));
        for bad in [
            json!("0"),
            json!(""),
            json!(true),
            json!(false),
            json!([]),
            json!({}),
            json!(-1),
            json!(1.5),
        ] {
            assert_eq!(now_arg(Some(bad)).unwrap_err().code, "INVALID_ARGUMENT");
        }
    }

    #[test]
    fn per_call_now_wins_over_the_context_now() {
        let engine = EngineHandle::new(spec()).unwrap();
        let grants = json!([allow("g", ana_matcher(), "project.view", json!({"validUntil": T0}))]);
        let mut ctx = ContextData::new(Some(json!({"grants": grants}))).unwrap();
        ctx.set_now(json!(T0 - 1)).unwrap();
        assert!(engine.check(&ctx, view(&ana(), "p1"), None).unwrap());
        assert!(!engine.check(&ctx, view(&ana(), "p1"), Some(T0)).unwrap());
        assert_eq!(
            engine.decide(&ctx, view(&ana(), "p1"), Some(T0)).unwrap()["effect"],
            "deny"
        );
    }

    #[test]
    fn camel_keys_leaves_user_content_alone() {
        let out = camel_keys(json!({
            "grant_id": "g",
            "attrs": {"snake_key": 1},
            "nested": [{"subject_id": "s", "meta": {"keep_me": true}}]
        }));
        assert_eq!(out["grantId"], "g");
        assert_eq!(out["attrs"]["snake_key"], 1);
        assert_eq!(out["nested"][0]["subjectId"], "s");
        assert_eq!(out["nested"][0]["meta"]["keep_me"], true);
    }

    #[test]
    fn renew_confirms_the_permission_at_the_renewal_instant() {
        let spec = json!({"catalog": {"targetKinds": ["slot"], "broadTargets": ["org"],
                          "permissions": [{"key": "slot.hold", "targets": ["slot"]},
                                          {"key": "slot.preempt", "targets": ["slot"]}]}});
        let engine = EngineHandle::new(spec).unwrap();
        let hold = json!({"id": "h", "subject": {"kind": "any"}, "permission": "slot.hold",
                          "target": {"kind": "slot"}, "effect": "allow", "validUntil": T0 + 500});
        let ctx = ContextData::new(Some(json!({"grants": [hold]}))).unwrap();
        let mut exclusive = ExclusiveHandle::new(Some(
            json!({"permissions": {"hold": "slot.hold", "preempt": "slot.preempt"}}),
        ))
        .unwrap();
        let slot = json!({"path": [{"kind": "slot", "id": "s1"}]});
        let who = json!({"kind": "user", "id": "u"});
        exclusive
            .acquire(
                &engine,
                &ctx,
                who.clone(),
                slot.clone(),
                json!({"priority": 1, "ttlMs": 10_000}),
                T0,
            )
            .unwrap();
        let renewed = exclusive.renew(&engine, &ctx, who.clone(), slot.clone(), 10_000, T0 + 100);
        assert!(renewed.is_ok(), "still holds inside the window");
        let err = exclusive.renew(&engine, &ctx, who, slot, 10_000, T0 + 500).unwrap_err();
        assert_eq!(err.code, "EXCLUSIVE_DENIED", "the grant expired: no renewal");
    }

    fn host_fn(f: impl Fn(Value) -> Result<Value, String> + Send + Sync + 'static) -> Arc<dyn HostFn> {
        Arc::new(f)
    }

    fn host_request(permission: &str) -> Value {
        json!({
            "subject": {"kind": "user", "id": "u", "roles": [{"role": "member"}]},
            "permission": permission,
            "resource": {"path": [{"kind": "project", "id": "p1"}]}
        })
    }

    fn host_ctx(condition: Value) -> ContextData {
        ContextData::new(Some(json!({
            "grants": [{"id": "g", "subject": {"kind": "role", "id": "member"}, "permission": "project.view",
                        "target": {"kind": "project"}, "effect": "allow", "condition": condition}]
        })))
        .unwrap()
    }

    #[test]
    fn host_condition_function_decides_and_a_throw_does_not_allow() {
        let mut host = HostCallbacks::default();
        host.condition(
            "owns",
            host_fn(|args| match args[0].as_str() {
                Some("boom") => Err("boom".to_string()),
                Some(v) => Ok(json!(v == "yes")),
                None => Ok(json!("not a boolean")),
            }),
        );
        let engine = EngineHandle::with_host(spec(), host).unwrap();
        let call = |arg: &str| host_ctx(json!({"op": "call", "func": "owns", "args": [arg]}));
        assert!(engine.check(&call("yes"), host_request("project.view"), None).unwrap());
        assert!(!engine.check(&call("no"), host_request("project.view"), None).unwrap());
        assert!(!engine.check(&call("boom"), host_request("project.view"), None).unwrap());
        let explained = engine
            .explain(&call("boom"), host_request("project.view"), None)
            .unwrap();
        assert!(explained.to_string().contains("callback: boom"));
        assert!(!engine.check(&call("-"), host_request("project.view"), None).unwrap());
    }

    #[test]
    fn host_override_shows_in_the_trace_and_a_throw_denies() {
        let mut host = HostCallbacks::default();
        host.override_rule(
            "frozen",
            Vec::new(),
            host_fn(|req| match req["permission"].as_str() {
                Some("project.edit") => Ok(json!("allowed")),
                Some("project.view") => Err("down".to_string()),
                _ => Ok(Value::Null),
            }),
        );
        let engine = EngineHandle::with_host(spec(), host).unwrap();
        let ctx = ContextData::new(None).unwrap();
        let allowed = engine.explain(&ctx, host_request("project.edit"), None).unwrap();
        assert_eq!(allowed["decision"]["effect"], "allow");
        assert_eq!(allowed["overrides"][0]["name"], "frozen");
        assert_eq!(allowed["overrides"][0]["outcome"], "allowed");
        let thrown = engine.decide(&ctx, host_request("project.view"), None).unwrap();
        assert_eq!(thrown["effect"], "deny");
        assert_eq!(thrown["reason"]["name"], "frozen");
    }

    #[test]
    fn host_invariant_refuses_with_message_and_throw() {
        let mut host = HostCallbacks::default();
        host.invariant(
            "no_edit",
            host_fn(|input| match input["mutation"]["add"]["permission"].as_str() {
                Some("project.edit") => Ok(json!({"message": "edit is frozen"})),
                Some("project.view") => Err("db down".to_string()),
                _ => Ok(Value::Null),
            }),
        );
        let engine = EngineHandle::with_host(spec(), host).unwrap();
        let apply = |permission: &str, names: Value| {
            engine
                .apply(
                    json!({
                        "actor": {"kind": "user", "id": "admin"},
                        "current": [],
                        "mutation": {"add": {"id": "g", "subject": {"kind": "any"}, "permission": permission,
                                             "target": {"kind": "project"}, "effect": "allow"}},
                        "invariants": names,
                        "audit": {"level": "forensic"}
                    }),
                    Ok(1_700_000_000_000),
                )
                .unwrap()
        };
        let custom = json!([{"kind": "catalog_conformance"}, {"kind": "custom", "name": "no_edit"}]);
        let refused = apply("project.edit", custom.clone());
        assert_eq!(refused["ok"], false);
        assert_eq!(refused["violations"][0]["invariant"], "no_edit");
        assert_eq!(refused["violations"][0]["message"], "edit is frozen");
        assert!(refused["audit"]["hash"].is_string());
        let thrown = apply("project.view", custom.clone());
        assert_eq!(thrown["ok"], false);
        assert_eq!(thrown["violations"][0]["message"], "db down");
        let clean = json!([{"kind": "custom", "name": "no_edit"}]);
        assert_eq!(apply("project.other", clean)["ok"], true);
        let unknown = engine.apply(
            json!({"actor": {"kind": "user", "id": "a"}, "current": [], "mutation": {"remove": {"id": "g"}},
                   "invariants": [{"kind": "custom", "name": "nope"}]}),
            Ok(1),
        );
        assert_eq!(unknown.unwrap_err().code, "UNKNOWN_INVARIANT");
    }

    #[test]
    fn calls_from_inside_a_callback_are_refused() {
        assert!(host::forbid_reentry().is_ok());
        let probe = host_fn(|_| {
            let mut ctx = ContextData::new(None).map_err(|e| e.message)?;
            let err = ctx.set_env(json!({})).unwrap_err();
            assert_eq!(err.code, "REENTRANT_CALL");
            Ok(json!(host::forbid_reentry().is_err()))
        });
        assert_eq!(host::invoke(probe.as_ref(), Value::Null), Ok(json!(true)));
        assert!(host::forbid_reentry().is_ok());
    }
}
