//! The JSON bodies of the routes, shared by the server and the client.
//!
//! One request and one response type per route: [`CheckRequest`] and [`CheckResponse`] for
//! `POST /v1/check`, [`BatchRequest`] for `/v1/check/batch`, [`ListRequest`] for `/v1/list`,
//! [`WhoRequest`] for `/v1/who` and [`AccessRequest`] for `/v1/access`. Field names are the names on
//! the wire (snake_case); requests reject fields they do not know, responses are read leniently so an
//! old client keeps working against a newer server. The `*Dto` types are the serializable form of
//! the engine's query results. The contract is in `API.md`.

use serde::{Deserialize, Serialize};
use strig::{
    AccessFilter, AccessVia, Anchor, Attributes, Condition, Decision, Expr, FilterResidual, FilterShape, ObjectRef,
    Resource, Revision, Subject, SubjectRef, TargetSelector, Tuple,
};

use crate::error::{ApiError, ErrorCode};

fn is_empty(env: &Attributes) -> bool {
    env.is_empty()
}

/// One question: can `subject` `permission` on `resource`?
///
/// The body of `POST /v1/check`, and one item of a [`BatchRequest`]. Unknown fields are refused with
/// `invalid_request`.
///
/// # Examples
///
/// ```
/// use strig::{Resource, Subject};
/// use strig_server::wire::CheckRequest;
///
/// let request = CheckRequest::new(
///     Subject::user("ana").with_role("member"),
///     "document.view",
///     Resource::new("document", "d1").within("org", "acme"),
/// );
/// assert_eq!(request.permission, "document.view");
/// let json = serde_json::to_value(&request).unwrap();
/// assert_eq!(json["permission"], "document.view");
/// ```
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct CheckRequest {
    /// Who asks (`subject`; required). The server trusts it as given: it does not authenticate.
    pub subject: Subject,
    /// The permission key to check, such as `document.view` (`permission`; required). One the
    /// catalog does not define is a deny, not an error.
    pub permission: String,
    /// The resource the permission is asked on (`resource`; required).
    pub resource: Resource,
    /// Environment attributes for ABAC conditions (`env`; omitted when empty). The server overwrites
    /// `now` with its own clock.
    #[serde(default, skip_serializing_if = "is_empty")]
    pub env: Attributes,
    /// The instant the caller believes it is, in milliseconds since the epoch (`at`; optional). Echoed
    /// back as `requested_at` for the audit trail; the decision ignores it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at: Option<u64>,
    /// Answer only from data at this revision or later; otherwise 503 `revision_not_reached` (or
    /// `revision_mismatch`). The `x-strig-min-revision` header means the same on every route.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_revision: Option<Revision>,
    /// Relation tuples that hold for this request only, read like stored ones (condition and expiry
    /// included). One with the identity of a stored tuple (object, relation, subject) replaces it;
    /// among these the last wins. Never written to the store and never seen by another request.
    ///
    /// They must come from the code of the application that calls the server, never from an end
    /// user: one that replaces a stored tuple can lift a ban. At most
    /// [`ServerConfig::max_contextual_tuples`](crate::config::ServerConfig::max_contextual_tuples).
    #[serde(
        default,
        rename = "contextualTuples",
        alias = "contextual_tuples",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub contextual_tuples: Vec<Tuple>,
}

impl CheckRequest {
    /// A request with no environment, no `at`, no revision and no contextual tuples.
    pub fn new(subject: Subject, permission: impl Into<String>, resource: Resource) -> Self {
        Self {
            subject,
            permission: permission.into(),
            resource,
            env: Attributes::new(),
            at: None,
            min_revision: None,
            contextual_tuples: Vec::new(),
        }
    }

    /// Sets [`CheckRequest::env`].
    #[must_use]
    pub fn with_env(mut self, env: Attributes) -> Self {
        self.env = env;
        self
    }

    /// Sets [`CheckRequest::at`].
    #[must_use]
    pub fn at(mut self, at: u64) -> Self {
        self.at = Some(at);
        self
    }

    /// Sets [`CheckRequest::min_revision`].
    #[must_use]
    pub fn with_min_revision(mut self, revision: Revision) -> Self {
        self.min_revision = Some(revision);
        self
    }

    /// Tuples that hold for this question only; see [`CheckRequest::contextual_tuples`].
    #[must_use]
    pub fn with_contextual_tuples(mut self, tuples: Vec<Tuple>) -> Self {
        self.contextual_tuples = tuples;
        self
    }
}

/// The answer to a [`CheckRequest`].
///
/// A deny is a normal answer with status 200: read [`Decision`] for the effect and the reason. Only
/// a fail-closed error (status 503, [`ErrorBody`](crate::error::ErrorBody)) means the server could not
/// decide.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct CheckResponse {
    /// The effect and the reason, as the engine returned them (`decision`).
    pub decision: Decision,
    /// The instant of the server clock the decision was made at, in milliseconds since the epoch
    /// (`evaluated_at`; always present).
    pub evaluated_at: u64,
    /// Echo of the request's `at` (`requested_at`; absent when the request sent none).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_at: Option<u64>,
    /// The revision of the data the decision was made from (`revision`; absent when the source does
    /// not number its writes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<Revision>,
}

/// Several checks answered together: the body of `POST /v1/check/batch`.
///
/// All checks read the same snapshot at the same instant. The batch is all or nothing: one failing
/// item fails the whole request. Unknown fields are refused with `invalid_request`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct BatchRequest {
    /// The checks (`checks`; required), in the order the answers come back. More than
    /// [`ServerConfig::max_batch`](crate::config::ServerConfig::max_batch) is `batch_too_large`.
    pub checks: Vec<CheckRequest>,
    /// Answer only from data at this revision or later; otherwise 503 `revision_not_reached` (or
    /// `revision_mismatch`). The `x-strig-min-revision` header means the same on every route.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_revision: Option<Revision>,
}

impl BatchRequest {
    /// A batch of `checks` with no required revision.
    pub fn new(checks: Vec<CheckRequest>) -> Self {
        Self {
            checks,
            min_revision: None,
        }
    }

    /// Sets [`BatchRequest::min_revision`].
    #[must_use]
    pub fn with_min_revision(mut self, revision: Revision) -> Self {
        self.min_revision = Some(revision);
        self
    }
}

/// The answer to a [`BatchRequest`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct BatchResponse {
    /// One answer per check, in the order of the request.
    pub results: Vec<CheckResponse>,
    /// The revision of the data the answers were made from (`revision`; absent when the source does
    /// not number its writes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<Revision>,
}

/// Which resources of a kind a subject reaches: the body of `POST /v1/list`.
///
/// The answer is a structural description of the reach ([`ListResponse::shape`]) and, when
/// `resources` is sent, the ids settled among them. Unknown fields are refused with
/// `invalid_request`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct ListRequest {
    /// Whose reach is listed (`subject`; required).
    pub subject: Subject,
    /// The permission key (`permission`; required).
    pub permission: String,
    /// The kind of resource to list (`document`).
    pub kind: String,
    /// Steps of the resource path from the most specific to the broadest, starting with `kind`.
    /// Defaults to `[kind]`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layout: Option<Vec<String>>,
    /// Candidate resources to settle into `ids`. Without them `ids` is absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resources: Option<Vec<Resource>>,
    /// Environment attributes for ABAC conditions (`env`; omitted when empty). The server overwrites
    /// `now` with its own clock.
    #[serde(default, skip_serializing_if = "is_empty")]
    pub env: Attributes,
    /// The instant the caller believes it is, in milliseconds since the epoch (`at`; optional). It is
    /// echoed back as `requested_at` for the audit trail and never changes the decision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at: Option<u64>,
    /// Relation tuples that hold for this request only, read like stored ones (condition and expiry
    /// included). One with the identity of a stored tuple (object, relation, subject) replaces it;
    /// among these the last wins. Never written to the store and never seen by another request.
    ///
    /// They must come from the code of the application that calls the server, never from an end
    /// user: one that replaces a stored tuple can lift a ban. At most
    /// [`ServerConfig::max_contextual_tuples`](crate::config::ServerConfig::max_contextual_tuples).
    #[serde(
        default,
        rename = "contextualTuples",
        alias = "contextual_tuples",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub contextual_tuples: Vec<Tuple>,
}

impl ListRequest {
    /// A listing of `kind` for `subject` and `permission`, with the default layout and no candidates.
    pub fn new(subject: Subject, permission: impl Into<String>, kind: impl Into<String>) -> Self {
        Self {
            subject,
            permission: permission.into(),
            kind: kind.into(),
            layout: None,
            resources: None,
            env: Attributes::new(),
            at: None,
            contextual_tuples: Vec::new(),
        }
    }

    /// Sets [`ListRequest::layout`]. The first step must be the `kind`, or the server answers
    /// `invalid_request`.
    #[must_use]
    pub fn with_layout(mut self, layout: Vec<String>) -> Self {
        self.layout = Some(layout);
        self
    }

    /// Sets [`ListRequest::resources`].
    #[must_use]
    pub fn with_resources(mut self, resources: Vec<Resource>) -> Self {
        self.resources = Some(resources);
        self
    }

    /// Sets [`ListRequest::env`].
    #[must_use]
    pub fn with_env(mut self, env: Attributes) -> Self {
        self.env = env;
        self
    }

    /// Sets [`ListRequest::at`].
    #[must_use]
    pub fn with_at(mut self, at: u64) -> Self {
        self.at = Some(at);
        self
    }

    /// Tuples that hold for this listing only; see [`ListRequest::contextual_tuples`].
    #[must_use]
    pub fn with_contextual_tuples(mut self, tuples: Vec<Tuple>) -> Self {
        self.contextual_tuples = tuples;
        self
    }
}

/// The answer to a [`ListRequest`].
///
/// `shape` and `residual` together describe the reach. Only `ids`, when present, is a settled list.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ListResponse {
    /// The instant of the server clock the listing was made at, in milliseconds since the epoch
    /// (`evaluated_at`).
    pub evaluated_at: u64,
    /// Echo of the request's `at` (`requested_at`; absent when none was sent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_at: Option<u64>,
    /// Echo of the request's `kind`.
    pub kind: String,
    /// Echo of the request's `permission`.
    pub permission: String,
    /// Whether `shape` alone settles the listing, with nothing left in `residual`.
    pub exact: bool,
    /// The reach in its simplest form (`shape`). Read it together with `residual`.
    pub shape: ShapeDto,
    /// What only the resource can settle. Never read it as an allow.
    pub residual: Vec<ResidualDto>,
    /// Notes from the engine about the listing, as free text. Empty when there is nothing to say.
    pub warnings: Vec<String>,
    /// The candidate `resources` the subject reaches, as ids (`ids`; absent when the request sent
    /// no `resources`).
    ///
    /// Sorted and without duplicates. A candidate the shape leaves undecided is settled by a real
    /// check.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ids: Option<Vec<String>>,
}

/// Who holds a permission: the body of `POST /v1/who`.
///
/// Unknown fields are refused with `invalid_request`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct WhoRequest {
    /// The permission key (`permission`; required).
    pub permission: String,
    /// With a resource: who holds the permission on it (`who_can_on`). Without: who is named by
    /// an allow grant anywhere (`who_can`) (`resource`; optional).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<Resource>,
    /// Environment attributes for ABAC conditions (`env`; omitted when empty). The server overwrites
    /// `now` with its own clock.
    #[serde(default, skip_serializing_if = "is_empty")]
    pub env: Attributes,
    /// The instant the caller believes it is, in milliseconds since the epoch (`at`; optional). It is
    /// echoed back as `requested_at` for the audit trail and never changes the decision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at: Option<u64>,
    /// Relation tuples that hold for this request only, read like stored ones (condition and expiry
    /// included). One with the identity of a stored tuple (object, relation, subject) replaces it;
    /// among these the last wins. Never written to the store and never seen by another request.
    ///
    /// They must come from the code of the application that calls the server, never from an end
    /// user: one that replaces a stored tuple can lift a ban. At most
    /// [`ServerConfig::max_contextual_tuples`](crate::config::ServerConfig::max_contextual_tuples).
    #[serde(
        default,
        rename = "contextualTuples",
        alias = "contextual_tuples",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub contextual_tuples: Vec<Tuple>,
}

/// The answer to a [`WhoRequest`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct WhoResponse {
    /// The instant of the server clock the answer was made at, in milliseconds since the epoch
    /// (`evaluated_at`).
    pub evaluated_at: u64,
    /// Echo of the request's `at` (`requested_at`; absent when none was sent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_at: Option<u64>,
    /// Echo of the request's `permission`.
    pub permission: String,
    /// The parties that hold the permission (`entries`).
    pub entries: Vec<WhoEntry>,
    /// Pairs of parties that are each allowed but denied when one subject is both (`except`; empty
    /// for a request without `resource`).
    pub except: Vec<WhoExcept>,
}

/// One party that holds the permission, in a [`WhoResponse`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct WhoEntry {
    /// The party (`subject`).
    pub subject: SubjectDto,
    /// How the party holds it. Absent for `who_can`, which evaluates nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via: Option<ViaDto>,
}

/// A pair of parties that are each allowed but denied when one subject is both, in a
/// [`WhoResponse`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct WhoExcept {
    /// The party that is allowed (`allowed`).
    pub allowed: SubjectDto,
    /// The other party; a subject that is both `allowed` and `with` is denied (`with`).
    pub with: SubjectDto,
}

/// Everyone who has access to a resource, and with which permissions: the body of `POST /v1/access`.
///
/// Unknown fields are refused with `invalid_request`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct AccessRequest {
    /// The resource whose access is listed (`resource`; required).
    pub resource: Resource,
    /// Environment attributes for ABAC conditions (`env`; omitted when empty). The server overwrites
    /// `now` with its own clock.
    #[serde(default, skip_serializing_if = "is_empty")]
    pub env: Attributes,
    /// The instant the caller believes it is, in milliseconds since the epoch (`at`; optional). It is
    /// echoed back as `requested_at` for the audit trail and never changes the decision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at: Option<u64>,
    /// Relation tuples that hold for this request only, read like stored ones (condition and expiry
    /// included). One with the identity of a stored tuple (object, relation, subject) replaces it;
    /// among these the last wins. Never written to the store and never seen by another request.
    ///
    /// They must come from the code of the application that calls the server, never from an end
    /// user: one that replaces a stored tuple can lift a ban. At most
    /// [`ServerConfig::max_contextual_tuples`](crate::config::ServerConfig::max_contextual_tuples).
    #[serde(
        default,
        rename = "contextualTuples",
        alias = "contextual_tuples",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub contextual_tuples: Vec<Tuple>,
}

/// The answer to an [`AccessRequest`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct AccessResponse {
    /// The instant of the server clock the answer was made at, in milliseconds since the epoch
    /// (`evaluated_at`).
    pub evaluated_at: u64,
    /// Echo of the request's `at` (`requested_at`; absent when none was sent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_at: Option<u64>,
    /// The parties with access to the resource (`parties`).
    pub parties: Vec<PartyDto>,
}

/// A party and the permissions it holds on the resource of an [`AccessRequest`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct PartyDto {
    /// The party (`subject`).
    pub subject: SubjectDto,
    /// The permission keys it holds (`permissions`).
    pub permissions: Vec<String>,
}

/// A party named by a grant or a tuple.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
#[non_exhaustive]
pub enum SubjectDto {
    /// A user (`"type": "user"`).
    User {
        /// The user id.
        id: String,
    },
    /// A direct object of a relation tuple, such as `group:9` (`"type": "object"`).
    Object {
        /// The kind of the object.
        kind: String,
        /// The id of the object.
        id: String,
    },
    /// Whoever has the role, directly or inherited (`"type": "role"`).
    Role {
        /// The role id.
        id: String,
    },
    /// Whoever carries the principal (`"type": "principal"`).
    Principal {
        /// The principal name.
        name: String,
    },
    /// Everyone who has `relation` on `object`, as in `group:9#member` (`"type": "userset"`).
    Userset {
        /// The object the relation is on.
        object: ObjectRef,
        /// The relation name.
        relation: String,
    },
    /// Every subject of a kind, as in `user:*` (`"type": "wildcard"`).
    Wildcard {
        /// The kind of object.
        kind: String,
    },
    /// Any subject (`"type": "anyone"`).
    Anyone,
}

/// How a party holds a permission.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[non_exhaustive]
pub enum ViaDto {
    /// An override decided before the grants (`"kind": "override"`).
    Override {
        /// The name of the override.
        name: String,
    },
    /// A grant to the subject itself, to a principal it carries or to everyone (`"kind": "grant"`).
    Grant {
        /// The id of the grant.
        grant_id: String,
    },
    /// A grant to a role the subject holds directly (`"kind": "role"`).
    Role {
        /// The id of the grant.
        grant_id: String,
        /// The role the grant names.
        role: String,
    },
    /// A grant to a role the subject holds through the inheritance of another role
    /// (`"kind": "inherited_role"`).
    InheritedRole {
        /// The id of the grant.
        grant_id: String,
        /// The role the grant names.
        role: String,
        /// The role the subject holds, from which `role` is inherited.
        from: String,
    },
    /// A grant through a relation on an object (`"kind": "relation"`).
    Relation {
        /// The id of the grant.
        grant_id: String,
        /// The relation name.
        relation: String,
        /// The object the relation is on.
        object: ObjectRef,
    },
    /// Nothing applied, so the answer is the default deny (`"kind": "nothing"`).
    Nothing,
}

/// The reach of a listing in its simplest form, in [`ListResponse::shape`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
#[non_exhaustive]
pub enum ShapeDto {
    /// No resource of the kind (`"type": "nothing"`).
    Nothing,
    /// Every resource of the kind except `except` (`"type": "kind"`).
    Kind {
        /// Ids left out.
        except: Vec<String>,
    },
    /// Exactly these resources (`"type": "ids"`).
    Ids {
        /// The ids of the resources.
        ids: Vec<String>,
    },
    /// Everything inside any of these steps of the path (`"type": "within"`).
    Within {
        /// The steps, each a kind with an optional id.
        anchors: Vec<Anchor>,
    },
    /// A combination the cases above cannot express (`"type": "compound"`).
    Compound {
        /// The condition over the resource.
        expr: ExprDto,
    },
}

/// A structural condition over a resource, in [`ShapeDto::Compound`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
#[non_exhaustive]
pub enum ExprDto {
    /// Always holds (`"op": "true"`).
    True,
    /// Never holds (`"op": "false"`).
    False,
    /// The resource path goes through this step (`"op": "within"`).
    Within {
        /// The step.
        anchor: Anchor,
    },
    /// Some step of the path matches the selector (`"op": "on_path"`).
    OnPath {
        /// The selector the step must match.
        selector: TargetSelector,
    },
    /// The step of this kind has one of these ids (`"op": "anchor_in"`).
    AnchorIn {
        /// The kind of the step.
        kind: String,
        /// The ids it may have.
        ids: Vec<String>,
    },
    /// The resource attribute holds this string (`"op": "attr_eq"`).
    AttrEq {
        /// The attribute name.
        attr: String,
        /// The value it must have.
        value: String,
    },
    /// A part that only the resource can settle (`"op": "residual"`).
    Residual {
        /// Index into the response's `residual`.
        index: usize,
    },
    /// Negation (`"op": "not"`).
    Not {
        /// The condition negated.
        expr: Box<ExprDto>,
    },
    /// Every item holds (`"op": "and"`).
    And {
        /// The conditions.
        items: Vec<ExprDto>,
    },
    /// At least one item holds (`"op": "or"`).
    Or {
        /// The conditions.
        items: Vec<ExprDto>,
    },
}

/// A part of the listing that only the resource can settle, in [`ListResponse::residual`].
///
/// Never read one as an allow: it marks what the shape could not decide.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
#[non_exhaustive]
pub enum ResidualDto {
    /// A condition over resource attributes, to evaluate per resource (`"type": "condition"`).
    Condition {
        /// The grant the condition belongs to.
        grant_id: String,
        /// The condition.
        condition: Condition,
    },
    /// An override that cannot describe where it decides (`"type": "override"`).
    Override {
        /// The name of the override.
        name: String,
    },
    /// A strategy the structural form does not reproduce (`"type": "strategy"`).
    Strategy {
        /// The name of the strategy.
        name: String,
    },
    /// Grants whose target kind is not a step of the layout, so where they apply depends on the real
    /// path of the resource (`"type": "outside_layout"`).
    OutsideLayout {
        /// The ids of the grants.
        grant_ids: Vec<String>,
    },
}

/// The shapes below come from `#[non_exhaustive]` enums of the engine. A variant this crate does
/// not know yet becomes an internal error, never a guess that could read as an allow.
fn unsupported() -> ApiError {
    tracing::error!("the engine returned a variant this server does not know how to serialize");
    ApiError::new(ErrorCode::Internal)
}

pub(crate) fn subject_dto(subject: &SubjectRef) -> Result<SubjectDto, ApiError> {
    Ok(match subject {
        SubjectRef::User { id } => SubjectDto::User { id: id.clone() },
        SubjectRef::Object { kind, id } => SubjectDto::Object {
            kind: kind.clone(),
            id: id.clone(),
        },
        SubjectRef::Role { id } => SubjectDto::Role { id: id.clone() },
        SubjectRef::Principal { name } => SubjectDto::Principal { name: name.clone() },
        SubjectRef::Userset { object, relation } => SubjectDto::Userset {
            object: object.clone(),
            relation: relation.clone(),
        },
        SubjectRef::Wildcard { kind } => SubjectDto::Wildcard { kind: kind.clone() },
        SubjectRef::Anyone => SubjectDto::Anyone,
        _ => return Err(unsupported()),
    })
}

pub(crate) fn via_dto(via: &AccessVia) -> Result<ViaDto, ApiError> {
    Ok(match via {
        AccessVia::Override { name } => ViaDto::Override { name: name.clone() },
        AccessVia::Grant { grant_id } => ViaDto::Grant {
            grant_id: grant_id.clone(),
        },
        AccessVia::Role { grant_id, role } => ViaDto::Role {
            grant_id: grant_id.clone(),
            role: role.clone(),
        },
        AccessVia::InheritedRole { grant_id, role, from } => ViaDto::InheritedRole {
            grant_id: grant_id.clone(),
            role: role.clone(),
            from: from.clone(),
        },
        AccessVia::Relation {
            grant_id,
            relation,
            object,
        } => ViaDto::Relation {
            grant_id: grant_id.clone(),
            relation: relation.clone(),
            object: object.clone(),
        },
        AccessVia::Nothing => ViaDto::Nothing,
        _ => return Err(unsupported()),
    })
}

pub(crate) fn expr_dto(expr: &Expr) -> Result<ExprDto, ApiError> {
    let many = |items: &[Expr]| items.iter().map(expr_dto).collect::<Result<Vec<_>, _>>();
    Ok(match expr {
        Expr::True => ExprDto::True,
        Expr::False => ExprDto::False,
        Expr::Within(anchor) => ExprDto::Within { anchor: anchor.clone() },
        Expr::OnPath(selector) => ExprDto::OnPath {
            selector: selector.clone(),
        },
        Expr::AnchorIn { kind, ids } => ExprDto::AnchorIn {
            kind: kind.clone(),
            ids: ids.iter().cloned().collect(),
        },
        Expr::AttrEq { attr, value } => ExprDto::AttrEq {
            attr: attr.clone(),
            value: value.clone(),
        },
        Expr::Residual(index) => ExprDto::Residual { index: *index },
        Expr::Not(inner) => ExprDto::Not {
            expr: Box::new(expr_dto(inner)?),
        },
        Expr::And(items) => ExprDto::And { items: many(items)? },
        Expr::Or(items) => ExprDto::Or { items: many(items)? },
        _ => return Err(unsupported()),
    })
}

pub(crate) fn shape_dto(shape: &FilterShape) -> Result<ShapeDto, ApiError> {
    Ok(match shape {
        FilterShape::Nothing => ShapeDto::Nothing,
        FilterShape::Kind { except } => ShapeDto::Kind {
            except: except.iter().cloned().collect(),
        },
        FilterShape::Ids(ids) => ShapeDto::Ids {
            ids: ids.iter().cloned().collect(),
        },
        FilterShape::Within(anchors) => ShapeDto::Within {
            anchors: anchors.clone(),
        },
        FilterShape::Compound(expr) => ShapeDto::Compound { expr: expr_dto(expr)? },
        _ => return Err(unsupported()),
    })
}

pub(crate) fn residual_dto(residual: &FilterResidual) -> Result<ResidualDto, ApiError> {
    Ok(match residual {
        FilterResidual::Condition { grant_id, condition } => ResidualDto::Condition {
            grant_id: grant_id.clone(),
            condition: condition.clone(),
        },
        FilterResidual::Override { name } => ResidualDto::Override { name: name.clone() },
        FilterResidual::Strategy { name } => ResidualDto::Strategy { name: name.clone() },
        FilterResidual::OutsideLayout { grant_ids } => ResidualDto::OutsideLayout {
            grant_ids: grant_ids.clone(),
        },
        _ => return Err(unsupported()),
    })
}

/// The serializable form of a listing: `(exact, shape, residual, warnings)`.
pub(crate) fn filter_parts(
    filter: &AccessFilter,
    layout: &strig::PathLayout,
) -> Result<(bool, ShapeDto, Vec<ResidualDto>, Vec<String>), ApiError> {
    let residual = filter
        .residual_for(layout)
        .iter()
        .map(residual_dto)
        .collect::<Result<Vec<_>, _>>()?;
    Ok((
        filter.is_exact(layout),
        shape_dto(&filter.shape(layout))?,
        residual,
        filter.warnings().to_vec(),
    ))
}
