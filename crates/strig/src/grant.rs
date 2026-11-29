//! Grants: who ([`SubjectMatcher`]) may or may not ([`Effect`]) use which permission, on what
//! ([`TargetSelector`]).
//!
//! Build a [`Grant`] with [`Grant::allow`] or [`Grant::deny`] and refine it with
//! [`Grant::scoped`], [`Grant::when`] and the validity and field methods. Grants reach the engine
//! through a [`GrantSource`] (a `Vec<Grant>` is one); [`GrantIndex`] adds the reverse lookups that
//! listings and `who_can` use.

use serde::{Deserialize, Serialize};

use crate::condition::Condition;
use crate::resource::{Anchor, GLOBAL, Resource};
use crate::subject::Subject;
use crate::validity::{Validity, ValidityError};

/// What a grant or a decision says: let through, or refuse.
///
/// Serialized as `"allow"` and `"deny"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Effect {
    /// Access is given.
    Allow,
    /// Access is refused. Under the default strategy it beats any `Allow`.
    Deny,
}

/// Whom a grant applies to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SubjectMatcher {
    /// A subject by id.
    User {
        /// Id of the subject ([`Subject::id`](crate::Subject::id)).
        id: String,
    },
    /// Whoever has the role, directly or inherited through the [`crate::RoleGraph`].
    Role {
        /// Name of the role.
        id: String,
    },
    /// Whoever carries the principal (`authenticated`, `anonymous` or a custom one).
    Principal {
        /// Name of the principal.
        name: String,
    },
    /// Whoever has the ReBAC relation on the step matched by the grant's target.
    Relation {
        /// Name of the relation, as declared in the [`RelationSchema`](crate::RelationSchema).
        relation: String,
    },
    /// Any subject.
    Any,
}

impl SubjectMatcher {
    /// Matches the subject whose id is `id`.
    pub fn user(id: impl Into<String>) -> Self {
        Self::User { id: id.into() }
    }

    /// Matches whoever has the role `id`, directly or inherited.
    pub fn role(id: impl Into<String>) -> Self {
        Self::Role { id: id.into() }
    }

    /// Matches whoever carries the principal `name`, such as [`AUTHENTICATED`](crate::AUTHENTICATED).
    pub fn principal(name: impl Into<String>) -> Self {
        Self::Principal { name: name.into() }
    }

    /// Matches whoever has `relation` on the object the grant's target step names. It needs a
    /// [`RelationSchema`](crate::RelationSchema) in the engine and tuples in the
    /// [`Context`](crate::Context).
    pub fn relation(relation: impl Into<String>) -> Self {
        Self::Relation {
            relation: relation.into(),
        }
    }
}

/// Where a grant is anchored in the resource path. Without `id`, it matches any instance of the kind.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub struct TargetSelector {
    /// Kind of the step the grant is anchored at. It must be a target kind of the catalog (or
    /// [`GLOBAL`]).
    pub kind: String,
    /// Instance the grant is limited to. `None` matches every instance of the kind.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
}

impl TargetSelector {
    /// Anchors the grant at the implicit `global` step, which every resource has. The weakest anchor
    /// for [`MostSpecific`](crate::MostSpecific): any more specific grant outranks it.
    pub fn global() -> Self {
        Self::kind(GLOBAL)
    }

    /// Matches any instance of `kind` on the resource's path.
    pub fn kind(kind: impl Into<String>) -> Self {
        Self {
            kind: kind.into(),
            id: None,
        }
    }

    /// Matches only the instance `kind:id`.
    pub fn exact(kind: impl Into<String>, id: impl Into<String>) -> Self {
        Self {
            kind: kind.into(),
            id: Some(id.into()),
        }
    }

    /// Whether `anchor` is a step this selector names: same kind, and the same id when the selector
    /// has one.
    pub fn matches(&self, anchor: &Anchor) -> bool {
        self.kind == anchor.kind && (self.id.is_none() || self.id == anchor.id)
    }
}

impl From<&Anchor> for TargetSelector {
    fn from(anchor: &Anchor) -> Self {
        Self {
            kind: anchor.kind.clone(),
            id: anchor.id.clone(),
        }
    }
}

/// Grant or denial of a catalog permission.
///
/// A grant says who ([`SubjectMatcher`]), which permission, on what ([`TargetSelector`]) and with
/// which [`Effect`]. The engine collects the grants that apply to a request and a
/// [`Strategy`](crate::Strategy) picks the deciding one. Optional refinements narrow where and when
/// it applies: [`scoped`](Grant::scoped), [`when`](Grant::when), a validity window and
/// [`fields`](Grant::fields).
///
/// Check a grant with [`Engine::validate_grant`](crate::Engine::validate_grant) before storing it.
///
/// # Examples
///
/// ```
/// use strig::{Anchor, Condition, Effect, Grant, Operand, SubjectMatcher, TargetSelector};
///
/// // Editors of the acme organization may edit any project, during working hours only.
/// let grant = Grant::allow("acme-editors", SubjectMatcher::role("editor"), "project.edit", TargetSelector::kind("project"))
///     .scoped(Anchor::new("org", "acme"))
///     .when(Condition::eq(Operand::attr("env.shift"), Operand::lit("day")));
///
/// assert_eq!(grant.effect, Effect::Allow);
/// assert!(grant.scope.is_some() && grant.condition.is_some());
///
/// // A grant serializes to JSON for storage or transport.
/// let json = serde_json::to_value(&grant).unwrap();
/// assert_eq!(json["permission"], "project.edit");
/// ```
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Grant {
    /// Identifier, unique among the application's grants and not empty. It appears in
    /// [`Decision::matched`](crate::Decision::matched) and in [`Reason::Grant`](crate::Reason::Grant).
    pub id: String,
    /// Whom the grant applies to.
    pub subject: SubjectMatcher,
    /// Catalog key the grant names, such as `project.edit`. It also applies to the permissions the
    /// catalog declares as implied by this one.
    pub permission: String,
    /// The step of the resource path the grant is anchored at. Its position in the path is the
    /// `rank` used by [`MostSpecific`](crate::MostSpecific).
    pub target: TargetSelector,
    /// Whether the grant allows or denies.
    pub effect: Effect,
    /// Restricts the grant to resources whose path goes through this step (the owning team, for
    /// example).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<Anchor>,
    /// ABAC condition; the grant only applies when it is true.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub condition: Option<Condition>,
    /// Start of the validity window, in milliseconds since the Unix epoch (inclusive).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_from: Option<u64>,
    /// End of the validity window, in milliseconds since the Unix epoch (exclusive).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_until: Option<u64>,
    /// Fields of the resource the grant is restricted to. Empty means the whole resource. A `deny`
    /// with fields takes away only those fields; an `allow` with fields gives only those. See
    /// [`crate::field`] for how they combine with the strategies.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<String>,
}

impl Grant {
    /// Builds a grant with the given effect and no scope, condition, window or fields.
    ///
    /// [`Grant::allow`] and [`Grant::deny`] are shorthands for the two common cases.
    pub fn new(
        id: impl Into<String>,
        effect: Effect,
        subject: SubjectMatcher,
        permission: impl Into<String>,
        target: TargetSelector,
    ) -> Self {
        Self {
            id: id.into(),
            subject,
            permission: permission.into(),
            target,
            effect,
            scope: None,
            condition: None,
            valid_from: None,
            valid_until: None,
            fields: Vec::new(),
        }
    }

    /// Builds an [`Effect::Allow`] grant.
    pub fn allow(
        id: impl Into<String>,
        subject: SubjectMatcher,
        permission: impl Into<String>,
        target: TargetSelector,
    ) -> Self {
        Self::new(id, Effect::Allow, subject, permission, target)
    }

    /// Builds an [`Effect::Deny`] grant. Under the default strategy it wins over any applicable
    /// `allow`.
    pub fn deny(
        id: impl Into<String>,
        subject: SubjectMatcher,
        permission: impl Into<String>,
        target: TargetSelector,
    ) -> Self {
        Self::new(id, Effect::Deny, subject, permission, target)
    }

    /// Restricts the grant to these fields of the resource.
    #[must_use]
    pub fn fields<I, S>(mut self, fields: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.fields.extend(fields.into_iter().map(Into::into));
        self
    }

    /// Does the grant name fields, instead of covering the whole resource?
    pub fn is_field_restricted(&self) -> bool {
        !self.fields.is_empty()
    }

    /// Does the grant reach `field`? A grant without fields reaches every field.
    pub fn covers_field(&self, field: &str) -> bool {
        self.fields.is_empty() || self.fields.iter().any(|f| f == field)
    }

    /// Restricts the grant to resources whose path goes through `scope`. A resource outside it is
    /// out of reach of the grant, whatever its target.
    pub fn scoped(mut self, scope: Anchor) -> Self {
        self.scope = Some(scope);
        self
    }

    /// Makes the grant apply only when `condition` holds. A condition that cannot be evaluated (a
    /// missing attribute, for example) never opens access: an `allow` is dropped and a `deny` still
    /// applies.
    pub fn when(mut self, condition: Condition) -> Self {
        self.condition = Some(condition);
        self
    }

    /// The grant only exists from `from` on (milliseconds since the Unix epoch, inclusive).
    pub fn valid_from(mut self, from: u64) -> Self {
        self.valid_from = Some(from);
        self
    }

    /// The grant stops existing at `until` (milliseconds since the Unix epoch, exclusive).
    pub fn valid_until(mut self, until: u64) -> Self {
        self.valid_until = Some(until);
        self
    }

    /// The grant exists in `[from, until)`. An inverted window is refused by
    /// [`crate::Engine::validate_grant`]; [`Grant::try_valid_between`] refuses it right here.
    pub fn valid_between(self, from: u64, until: u64) -> Self {
        self.valid_from(from).valid_until(until)
    }

    /// Like [`Grant::valid_between`], refusing a window that ends before it starts.
    ///
    /// # Errors
    /// [`ValidityError::Inverted`] when `until` is not after `from`.
    pub fn try_valid_between(self, from: u64, until: u64) -> Result<Self, ValidityError> {
        Validity::between(from, until).map(|_| self.valid_between(from, until))
    }

    /// The validity window of the grant.
    pub fn validity(&self) -> Validity {
        Validity {
            valid_from: self.valid_from,
            valid_until: self.valid_until,
        }
    }

    /// Is the grant in force at `now`? Without an instant, a grant with a window holds only if it
    /// is a `deny` (fail closed).
    pub fn in_force(&self, now: Option<u64>) -> bool {
        self.validity().in_force(now, self.effect == Effect::Deny)
    }
}

/// Source of the grants consulted in a decision.
///
/// The implementation may deliver extra grants (the engine filters by permission, target, scope,
/// subject and condition); delivering fewer changes the decision. A database-backed source uses
/// `subject` and `resource` to build the query.
pub trait GrantSource {
    /// Calls `visitor` with each grant that may apply to `subject` on `resource`, in a stable order
    /// (see [`FirstApplicable`](crate::FirstApplicable)).
    fn visit(&self, subject: &Subject, resource: &Resource, visitor: &mut dyn FnMut(&Grant));
}

impl GrantSource for [Grant] {
    fn visit(&self, _: &Subject, _: &Resource, visitor: &mut dyn FnMut(&Grant)) {
        self.iter().for_each(visitor);
    }
}

impl GrantSource for Vec<Grant> {
    fn visit(&self, subject: &Subject, resource: &Resource, visitor: &mut dyn FnMut(&Grant)) {
        self.as_slice().visit(subject, resource, visitor);
    }
}

impl<T: GrantSource + ?Sized> GrantSource for &T {
    fn visit(&self, subject: &Subject, resource: &Resource, visitor: &mut dyn FnMut(&Grant)) {
        (**self).visit(subject, resource, visitor);
    }
}

/// Chains two sources, such as database grants plus a synthetic baseline row.
impl<A: GrantSource, B: GrantSource> GrantSource for (A, B) {
    fn visit(&self, subject: &Subject, resource: &Resource, visitor: &mut dyn FnMut(&Grant)) {
        self.0.visit(subject, resource, visitor);
        self.1.visit(subject, resource, visitor);
    }
}

/// A [`GrantSource`] that can also be asked from the other side: by permission, by target kind or
/// by subject, without a resource at hand. Listing and the reverse queries (`who can`) use it; a
/// database implementation answers each method with one indexed query.
///
/// Like [`GrantSource`], an implementation may deliver extra grants and must not deliver fewer.
///
/// Order is part of the contract: every `visit_by_*` method hands out grants in the same relative
/// order as [`GrantSource::visit`]. [`crate::FirstApplicable`] decides by the first grant that
/// applies, so a listing that read the grants in another order would disagree with
/// [`crate::Engine::check`].
pub trait GrantIndex: GrantSource {
    /// Grants of any of the given permission keys, in the order of [`GrantSource::visit`].
    fn visit_by_permission(&self, permissions: &[&str], visitor: &mut dyn FnMut(&Grant));

    /// Grants whose target is of the given kind (`global` for the implicit step).
    fn visit_by_target_kind(&self, kind: &str, visitor: &mut dyn FnMut(&Grant));

    /// Grants to exactly this subject matcher.
    fn visit_by_subject(&self, subject: &SubjectMatcher, visitor: &mut dyn FnMut(&Grant));
}

impl GrantIndex for [Grant] {
    fn visit_by_permission(&self, permissions: &[&str], visitor: &mut dyn FnMut(&Grant)) {
        self.iter()
            .filter(|g| permissions.contains(&g.permission.as_str()))
            .for_each(visitor);
    }

    fn visit_by_target_kind(&self, kind: &str, visitor: &mut dyn FnMut(&Grant)) {
        self.iter().filter(|g| g.target.kind == kind).for_each(visitor);
    }

    fn visit_by_subject(&self, subject: &SubjectMatcher, visitor: &mut dyn FnMut(&Grant)) {
        self.iter().filter(|g| &g.subject == subject).for_each(visitor);
    }
}

impl GrantIndex for Vec<Grant> {
    fn visit_by_permission(&self, permissions: &[&str], visitor: &mut dyn FnMut(&Grant)) {
        self.as_slice().visit_by_permission(permissions, visitor);
    }

    fn visit_by_target_kind(&self, kind: &str, visitor: &mut dyn FnMut(&Grant)) {
        self.as_slice().visit_by_target_kind(kind, visitor);
    }

    fn visit_by_subject(&self, subject: &SubjectMatcher, visitor: &mut dyn FnMut(&Grant)) {
        self.as_slice().visit_by_subject(subject, visitor);
    }
}

impl<T: GrantIndex + ?Sized> GrantIndex for &T {
    fn visit_by_permission(&self, permissions: &[&str], visitor: &mut dyn FnMut(&Grant)) {
        (**self).visit_by_permission(permissions, visitor);
    }

    fn visit_by_target_kind(&self, kind: &str, visitor: &mut dyn FnMut(&Grant)) {
        (**self).visit_by_target_kind(kind, visitor);
    }

    fn visit_by_subject(&self, subject: &SubjectMatcher, visitor: &mut dyn FnMut(&Grant)) {
        (**self).visit_by_subject(subject, visitor);
    }
}

impl<A: GrantIndex, B: GrantIndex> GrantIndex for (A, B) {
    fn visit_by_permission(&self, permissions: &[&str], visitor: &mut dyn FnMut(&Grant)) {
        self.0.visit_by_permission(permissions, visitor);
        self.1.visit_by_permission(permissions, visitor);
    }

    fn visit_by_target_kind(&self, kind: &str, visitor: &mut dyn FnMut(&Grant)) {
        self.0.visit_by_target_kind(kind, visitor);
        self.1.visit_by_target_kind(kind, visitor);
    }

    fn visit_by_subject(&self, subject: &SubjectMatcher, visitor: &mut dyn FnMut(&Grant)) {
        self.0.visit_by_subject(subject, visitor);
        self.1.visit_by_subject(subject, visitor);
    }
}
