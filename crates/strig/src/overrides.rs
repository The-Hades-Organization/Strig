//! Overrides: rules that decide before any grant is read.
//!
//! Implement [`Override`] or use the ready-made [`ResourceOwner`], [`PermissionHolder`] and
//! [`FnOverride`], and register them with
//! [`EngineBuilder::override_with`](crate::EngineBuilder::override_with) or
//! [`EngineBuilder::override_except`](crate::EngineBuilder::override_except). Listings and reverse
//! queries ask an override where it decides through [`ReachRequest`] and [`SubjectsRequest`].

use crate::attr::Value;
use crate::decision::Request;
use crate::engine::{Context, Engine};
use crate::grant::Effect;
use crate::query::{AccessFilter, Expr, QueryContext, QueryError, SubjectRef};
use crate::resource::Resource;
use crate::subject::Subject;

/// What an [`Override`] is asked when a listing is planned: for this subject, permission and
/// resource kind, which resources would the override decide on?
#[non_exhaustive]
pub struct ReachRequest<'a> {
    /// The engine running the listing.
    pub engine: &'a Engine,
    /// The grants, tuples and limits of the listing.
    pub ctx: &'a QueryContext<'a>,
    /// Who the listing is for.
    pub subject: &'a Subject,
    /// The permission the listing asks about.
    pub permission: &'a str,
    /// Kind of the resources being listed.
    pub kind: &'a str,
}

impl ReachRequest<'_> {
    /// Listing of another permission by the grants only, without overrides (what
    /// [`Engine::decide_without_overrides`] answers resource by resource).
    pub fn holds(&self, permission: &str) -> AccessFilter {
        self.engine.plan(self.ctx, self.subject, permission, self.kind, false)
    }
}

/// What an [`Override`] is asked in a reverse query: which subjects does it let through on this
/// resource?
#[non_exhaustive]
pub struct SubjectsRequest<'a> {
    /// The engine running the query.
    pub engine: &'a Engine,
    /// The grants, tuples and limits of the query.
    pub ctx: &'a QueryContext<'a>,
    /// The permission the query asks about.
    pub permission: &'a str,
    /// The resource the query is about.
    pub resource: &'a Resource,
}

impl SubjectsRequest<'_> {
    /// Subjects with `permission` on the resource by the grants only, without overrides.
    ///
    /// # Errors
    ///
    /// The [`QueryError`] of the nested query (a limit, an unreadable deny).
    pub fn holders(&self, permission: &str) -> Result<Vec<SubjectRef>, QueryError> {
        Ok(self
            .engine
            .who_can_on_by_grants(self.ctx, permission, self.resource)?
            .subjects()
            .cloned()
            .collect())
    }
}

/// Where an override applies, as a condition on the resource.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum OverrideGate {
    /// A structural condition on the resource.
    Expr(Expr),
    /// Wherever the nested listing (by the grants only) includes the resource.
    Holds(Box<AccessFilter>),
}

/// How an override answers a listing.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub enum OverrideReach {
    /// The override cannot be inspected without the resource: the listing leaves the resources it
    /// might decide on as undecided residue, never as allowed.
    #[default]
    Opaque,
    /// The override never decides for this subject.
    Never,
    /// Allows wherever the gate holds.
    Allows(OverrideGate),
    /// Denies wherever the gate holds.
    Denies(OverrideGate),
}

/// Decides before the grants. Meant for the resource owner, superadmin, suspended account.
///
/// The engine consults the overrides in order and stops at the first one that returns `Some`.
/// Per-permission exceptions are configured in [`crate::EngineBuilder::override_except`].
///
/// An override that rules ends the decision: grants are not read, so even a `deny` grant does not
/// apply. [`Override::reach`] and [`Override::subjects`] let listings and reverse queries see the
/// override; their defaults leave the override opaque rather than allow anything.
///
/// # Examples
///
/// ```
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// use strig::*;
///
/// struct Suspended;
///
/// impl Override for Suspended {
///     fn name(&self) -> &str {
///         "suspended"
///     }
///
///     fn evaluate(&self, _: &Engine, _: &Context<'_>, request: &Request<'_>) -> Option<Effect> {
///         let flagged = request.subject.attrs.get("suspended") == Some(&Value::Bool(true));
///         flagged.then_some(Effect::Deny)
///     }
/// }
///
/// let catalog = Catalog::builder()
///     .target_kinds(["doc"])
///     .permission(PermissionDef::new("doc.read").targets(["doc"]))
///     .build()?;
/// let engine = Engine::builder(catalog).override_with(Suspended).build()?;
/// let grants = vec![Grant::allow("g1", SubjectMatcher::Any, "doc.read", TargetSelector::kind("doc"))];
/// let ctx = Context::new(&grants);
/// let doc = Resource::new("doc", "d1");
///
/// let active = Subject::user("ana");
/// let suspended = Subject::user("bob").with_attr("suspended", true);
/// assert!(engine.check(&ctx, &Request::new(&active, "doc.read", &doc)));
/// assert!(!engine.check(&ctx, &Request::new(&suspended, "doc.read", &doc)));
/// # Ok(())
/// # }
/// ```
pub trait Override: Send + Sync {
    /// A stable name, shown in [`Reason::Override`](crate::Reason::Override) and in explanations.
    fn name(&self) -> &str;

    /// Rules on the request: `Some(effect)` decides it, `None` abstains and lets the next override
    /// or the grants decide.
    ///
    /// Return `None` when unsure: an override that cannot tell should not open access.
    fn evaluate(&self, engine: &Engine, ctx: &Context<'_>, request: &Request<'_>) -> Option<Effect>;

    /// Describes where this override decides, for listings ([`Engine::list`]). The default is
    /// [`OverrideReach::Opaque`]: a custom override stays residue until it implements this.
    fn reach(&self, _request: &ReachRequest<'_>) -> OverrideReach {
        OverrideReach::Opaque
    }

    /// Subjects this override lets through on the resource, for reverse queries
    /// ([`Engine::who_can_on`]). The default names none.
    ///
    /// # Errors
    ///
    /// Pass on the [`QueryError`] of a nested query ([`SubjectsRequest::holders`]).
    fn subjects(&self, _request: &SubjectsRequest<'_>) -> Result<Vec<SubjectRef>, QueryError> {
        Ok(Vec::new())
    }
}

/// Allows everything for the subject whose id is in the resource's `attr` attribute.
#[derive(Debug, Clone)]
pub struct ResourceOwner {
    attr: String,
}

impl ResourceOwner {
    /// An override that reads the owner's id from the resource attribute `attr`. The attribute must
    /// hold a string; any other type, or no attribute, abstains. A subject without an id never
    /// matches.
    pub fn new(attr: impl Into<String>) -> Self {
        Self { attr: attr.into() }
    }
}

impl Override for ResourceOwner {
    fn name(&self) -> &str {
        "resource_owner"
    }

    fn evaluate(&self, _: &Engine, _: &Context<'_>, request: &Request<'_>) -> Option<Effect> {
        let id = request.subject.id.as_deref()?;
        match request.resource.attrs.get(&self.attr)? {
            Value::Str(owner) if owner == id => Some(Effect::Allow),
            _ => None,
        }
    }

    fn reach(&self, request: &ReachRequest<'_>) -> OverrideReach {
        match request.subject.id.as_deref() {
            None => OverrideReach::Never,
            Some(id) => OverrideReach::Allows(OverrideGate::Expr(Expr::AttrEq {
                attr: self.attr.clone(),
                value: id.to_string(),
            })),
        }
    }

    fn subjects(&self, request: &SubjectsRequest<'_>) -> Result<Vec<SubjectRef>, QueryError> {
        Ok(match request.resource.attrs.get(&self.attr) {
            Some(Value::Str(owner)) => vec![SubjectRef::User { id: owner.clone() }],
            _ => Vec::new(),
        })
    }
}

/// Allows everything for whoever has `key` on the resource (an `org.manage`, for example). The
/// check for `key` runs without overrides, so there is no recursion.
#[derive(Debug, Clone)]
pub struct PermissionHolder {
    key: String,
    name: String,
}

impl PermissionHolder {
    /// An override that allows whoever the grants give `key` on the resource. Its name is
    /// `holder:<key>`.
    pub fn new(key: impl Into<String>) -> Self {
        let key = key.into();
        let name = format!("holder:{key}");
        Self { key, name }
    }

    /// The permission key whose holders the override lets through.
    pub fn key(&self) -> &str {
        &self.key
    }
}

impl Override for PermissionHolder {
    fn name(&self) -> &str {
        &self.name
    }

    fn evaluate(&self, engine: &Engine, ctx: &Context<'_>, request: &Request<'_>) -> Option<Effect> {
        let probe = Request {
            permission: &self.key,
            ..*request
        };
        engine
            .decide_without_overrides(ctx, &probe)
            .is_allowed()
            .then_some(Effect::Allow)
    }

    fn reach(&self, request: &ReachRequest<'_>) -> OverrideReach {
        OverrideReach::Allows(OverrideGate::Holds(Box::new(request.holds(&self.key))))
    }

    fn subjects(&self, request: &SubjectsRequest<'_>) -> Result<Vec<SubjectRef>, QueryError> {
        request.holders(&self.key)
    }
}

/// Override built from a closure.
///
/// The closure sees only the [`Request`], so listings treat it as opaque ([`OverrideReach::Opaque`]):
/// what it might decide stays undecided residue. Implement [`Override`] to describe
/// where it decides.
///
/// # Examples
///
/// ```
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// use strig::*;
///
/// // A superuser may do anything.
/// let root = FnOverride::new("root", |request: &Request<'_>| {
///     (request.subject.id.as_deref() == Some("root")).then_some(Effect::Allow)
/// });
///
/// let catalog = Catalog::builder()
///     .target_kinds(["doc"])
///     .permission(PermissionDef::new("doc.delete").targets(["doc"]))
///     .build()?;
/// let engine = Engine::builder(catalog).override_with(root).build()?;
/// let grants: Vec<Grant> = Vec::new();
/// let doc = Resource::new("doc", "d1");
///
/// let decision = engine.decide(&Context::new(&grants), &Request::new(&Subject::user("root"), "doc.delete", &doc));
/// assert_eq!(decision.reason, Reason::Override { name: "root".into() });
/// assert!(!engine.check(&Context::new(&grants), &Request::new(&Subject::user("ana"), "doc.delete", &doc)));
/// # Ok(())
/// # }
/// ```
pub struct FnOverride<F> {
    name: String,
    f: F,
}

impl<F> FnOverride<F>
where
    F: Fn(&Request<'_>) -> Option<Effect> + Send + Sync,
{
    /// An override named `name` that decides with `f`, which returns `Some(effect)` to rule and
    /// `None` to abstain.
    pub fn new(name: impl Into<String>, f: F) -> Self {
        Self { name: name.into(), f }
    }
}

impl<F> Override for FnOverride<F>
where
    F: Fn(&Request<'_>) -> Option<Effect> + Send + Sync,
{
    fn name(&self) -> &str {
        &self.name
    }

    fn evaluate(&self, _: &Engine, _: &Context<'_>, request: &Request<'_>) -> Option<Effect> {
        (self.f)(request)
    }
}
