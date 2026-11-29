//! The question put to the engine ([`Request`]) and its answer ([`Decision`], with the
//! [`Reason`] behind it).

use serde::{Deserialize, Serialize};

use crate::grant::Effect;
use crate::resource::Resource;
use crate::subject::Subject;

/// A question put to the engine: may `subject` use `permission` on `resource`?
///
/// A request only borrows its parts, so it is cheap to build per call. Pass it to
/// [`Engine::decide`](crate::Engine::decide), [`Engine::check`](crate::Engine::check),
/// [`Engine::explain`](crate::Engine::explain) or [`Engine::why_not`](crate::Engine::why_not).
///
/// # Examples
///
/// ```
/// use strig::{Resource, Request, Subject};
///
/// let ana = Subject::user("ana");
/// let project = Resource::new("project", "p1").within("org", "acme");
///
/// let whole = Request::new(&ana, "project.edit", &project);
/// assert_eq!(whole.field, None);
///
/// // The same question about one field of the resource.
/// let one_field = whole.field("budget");
/// assert_eq!(one_field.field, Some("budget"));
/// ```
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct Request<'a> {
    /// Who asks. The engine takes it as already authenticated.
    pub subject: &'a Subject,
    /// Catalog key of the permission asked for, such as `project.edit`. A key that is not in the
    /// catalog is denied with [`Reason::UnknownPermission`].
    pub permission: &'a str,
    /// What the permission would act on: the path of steps the grants are matched against.
    pub resource: &'a Resource,
    /// The field of the resource the question is about; `None` asks about the resource as a whole.
    pub field: Option<&'a str>,
}

impl<'a> Request<'a> {
    /// Builds a request about the resource as a whole.
    pub fn new(subject: &'a Subject, permission: &'a str, resource: &'a Resource) -> Self {
        Self {
            subject,
            permission,
            resource,
            field: None,
        }
    }

    /// Narrows the question to one field of the resource (see [`crate::field`]).
    #[must_use]
    pub fn field(mut self, field: &'a str) -> Self {
        self.field = Some(field);
        self
    }
}

/// Why the decision came out the way it did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[non_exhaustive]
pub enum Reason {
    /// An override decided before the grants.
    Override {
        /// [`Override::name`](crate::Override::name) of the override that ruled.
        name: String,
    },
    /// A grant decided, chosen by the strategy.
    Grant {
        /// Id of the deciding grant.
        grant_id: String,
        /// Permission the grant names. It is the requested one or one that implies it.
        permission: String,
        /// Position of the path step the grant matched (0 is the most specific).
        rank: usize,
        /// [`Strategy::name`](crate::Strategy::name) of the strategy that picked the grant.
        strategy: String,
    },
    /// No grant applied: default-deny.
    NoApplicableGrant,
    /// The requested permission is not in the catalog.
    UnknownPermission,
    /// The permission would be allowed, but a prerequisite (`depends_on`) is not allowed on the
    /// same resource.
    MissingPrerequisite {
        /// The requested permission.
        permission: String,
        /// The first prerequisite, in catalog order, that is not allowed.
        prerequisite: String,
    },
}

/// The answer to a [`Request`]: an [`Effect`] and the [`Reason`] for it.
///
/// Deny is the default: without an applicable grant the effect is [`Effect::Deny`] with
/// [`Reason::NoApplicableGrant`]. A denial is an ordinary return value; nothing is raised.
///
/// # Examples
///
/// ```
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// use strig::*;
///
/// let catalog = Catalog::builder()
///     .target_kinds(["project"])
///     .permission(PermissionDef::new("project.view").targets(["project"]))
///     .build()?;
/// let engine = Engine::builder(catalog).build()?;
/// let grants = vec![Grant::allow("g1", SubjectMatcher::role("member"), "project.view", TargetSelector::kind("project"))];
/// let ctx = Context::new(&grants);
/// let project = Resource::new("project", "p1");
///
/// let member = Subject::user("ana").with_role("member");
/// let decision = engine.decide(&ctx, &Request::new(&member, "project.view", &project));
/// assert!(decision.is_allowed());
/// assert!(matches!(decision.reason, Reason::Grant { ref grant_id, .. } if grant_id == "g1"));
///
/// let stranger = Subject::user("eve");
/// let decision = engine.decide(&ctx, &Request::new(&stranger, "project.view", &project));
/// assert_eq!(decision.effect, Effect::Deny);
/// assert_eq!(decision.reason, Reason::NoApplicableGrant);
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Decision {
    /// What the engine decided.
    pub effect: Effect,
    /// Which override or grant decided, or why nothing did.
    pub reason: Reason,
    /// Ids of all the grants that applied, in source order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub matched: Vec<String>,
    /// Problems that did not prevent the decision (condition with a missing attribute, ReBAC without a store).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    /// Hash of the policy the engine decided with (see [`EngineSpec::policy_hash`](crate::EngineSpec::policy_hash)),
    /// when the engine was built to stamp it. Lets a stored decision be re-evaluated against the policy in force at the time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_hash: Option<String>,
    /// The version of the policy the application gave the engine, when it gave one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_version: Option<String>,
}

impl Decision {
    /// Whether the effect is [`Effect::Allow`].
    pub fn is_allowed(&self) -> bool {
        self.effect == Effect::Allow
    }

    pub(crate) fn deny(reason: Reason) -> Self {
        Self {
            effect: Effect::Deny,
            reason,
            matched: Vec::new(),
            warnings: Vec::new(),
            policy_hash: None,
            policy_version: None,
        }
    }
}
