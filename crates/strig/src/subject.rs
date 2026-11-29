//! The party that asks: [`Subject`], its roles ([`RoleAssignment`]) and principals.
//!
//! The engine takes a subject as already authenticated. Build one with [`Subject::user`],
//! [`Subject::anonymous`] or [`Subject::of_kind`], and add roles, principals and attributes with
//! the `with_*` methods.

use serde::{Deserialize, Serialize};

use crate::attr::{Attributes, Value};
use crate::resource::{Anchor, ObjectRef, Resource};
use crate::validity::{Validity, ValidityError};

/// Principal of every identified user.
pub const AUTHENTICATED: &str = "authenticated";
/// Principal of whoever arrives without an identity.
pub const ANONYMOUS: &str = "anonymous";

/// Role assigned to a subject, optionally restricted to a scope (a role in an organization
/// holds only for resources whose path goes through it).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct RoleAssignment {
    /// Name of the role. Roles it inherits through the engine's
    /// [`RoleGraph`](crate::RoleGraph) hold too.
    pub role: String,
    /// Step the role is restricted to. `None` means the role holds on every resource.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<Anchor>,
    /// Start of the validity window, in milliseconds since the Unix epoch (inclusive). Read from
    /// JSON as `validFrom` (the name the bindings document) or `valid_from`.
    #[serde(default, alias = "validFrom", skip_serializing_if = "Option::is_none")]
    pub valid_from: Option<u64>,
    /// End of the validity window, in milliseconds since the Unix epoch (exclusive). Read from
    /// JSON as `validUntil` (the name the bindings document) or `valid_until`.
    #[serde(default, alias = "validUntil", skip_serializing_if = "Option::is_none")]
    pub valid_until: Option<u64>,
}

impl RoleAssignment {
    /// Unscoped role with no window.
    pub fn new(role: impl Into<String>) -> Self {
        Self {
            role: role.into(),
            scope: None,
            valid_from: None,
            valid_until: None,
        }
    }

    /// Role restricted to the resources whose path goes through `scope`.
    pub fn in_scope(role: impl Into<String>, scope: Anchor) -> Self {
        Self {
            scope: Some(scope),
            ..Self::new(role)
        }
    }

    /// The assignment only exists from `from` on (milliseconds since the Unix epoch, inclusive).
    pub fn valid_from(mut self, from: u64) -> Self {
        self.valid_from = Some(from);
        self
    }

    /// The assignment stops existing at `until` (milliseconds since the Unix epoch, exclusive).
    pub fn valid_until(mut self, until: u64) -> Self {
        self.valid_until = Some(until);
        self
    }

    /// The assignment exists in `[from, until)`. [`RoleAssignment::check_window`] refuses an
    /// inverted window.
    pub fn valid_between(self, from: u64, until: u64) -> Self {
        self.valid_from(from).valid_until(until)
    }

    /// The validity window of the assignment.
    pub fn validity(&self) -> Validity {
        Validity {
            valid_from: self.valid_from,
            valid_until: self.valid_until,
        }
    }

    fn in_scope_of(&self, resource: &Resource) -> bool {
        self.scope.as_ref().is_none_or(|scope| resource.contains(scope))
    }

    /// # Errors
    /// [`ValidityError::Inverted`] when the window ends before it starts.
    pub fn check_window(&self) -> Result<(), ValidityError> {
        self.validity().check()
    }
}

/// Who requests the access.
///
/// The engine trusts the subject it is given: authenticating it is the application's job. A subject
/// has an optional id, [`RoleAssignment`]s, principals (`authenticated`, `anonymous` or custom
/// ones) and attributes that conditions read as `subject.<name>`.
///
/// # Examples
///
/// ```
/// use strig::{Anchor, Resource, Subject};
///
/// let ana = Subject::user("ana")
///     .with_role("member")
///     .with_role_in("editor", Anchor::new("org", "acme"))
///     .with_attr("clearance", 3);
///
/// let acme = Resource::new("project", "p1").within("org", "acme");
/// let other = Resource::new("project", "p2").within("org", "globex");
///
/// // `editor` holds only where the path goes through `org:acme`.
/// assert_eq!(ana.roles_for(&acme).collect::<Vec<_>>(), ["member", "editor"]);
/// assert_eq!(ana.roles_for(&other).collect::<Vec<_>>(), ["member"]);
/// assert!(ana.has_principal("authenticated"));
/// ```
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Subject {
    /// Kind of subject: `"user"` for [`Subject::user`] and [`Subject::anonymous`], or whatever
    /// [`Subject::of_kind`] was given (a service account, a device).
    pub kind: String,
    /// Identifier within the kind. `None` for an anonymous visitor, which no `User` matcher and no
    /// relation tuple can name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Roles the subject holds, each with its own scope and validity window.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<RoleAssignment>,
    /// Principals the subject carries, matched by [`SubjectMatcher::Principal`](crate::SubjectMatcher::Principal).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub principals: Vec<String>,
    /// Attributes that conditions read as `subject.<name>`.
    #[serde(default, skip_serializing_if = "Attributes::is_empty")]
    pub attrs: Attributes,
}

impl Subject {
    /// Identified user, with the principal [`AUTHENTICATED`].
    pub fn user(id: impl Into<String>) -> Self {
        Self::of_kind("user", id).with_principal(AUTHENTICATED)
    }

    /// Visitor without an identity, with the principal [`ANONYMOUS`].
    pub fn anonymous() -> Self {
        Self {
            kind: "user".to_string(),
            id: None,
            roles: Vec::new(),
            principals: vec![ANONYMOUS.to_string()],
            attrs: Attributes::new(),
        }
    }

    /// Subject of another kind (service account, device), with no principal.
    pub fn of_kind(kind: impl Into<String>, id: impl Into<String>) -> Self {
        Self {
            kind: kind.into(),
            id: Some(id.into()),
            roles: Vec::new(),
            principals: Vec::new(),
            attrs: Attributes::new(),
        }
    }

    /// Adds a role with no scope and no window: it holds on every resource.
    pub fn with_role(mut self, role: impl Into<String>) -> Self {
        self.roles.push(RoleAssignment::new(role));
        self
    }

    /// Adds a prepared assignment, such as one with a validity window.
    pub fn with_assignment(mut self, assignment: RoleAssignment) -> Self {
        self.roles.push(assignment);
        self
    }

    /// Adds a role that holds only on resources whose path goes through `scope`.
    pub fn with_role_in(mut self, role: impl Into<String>, scope: Anchor) -> Self {
        self.roles.push(RoleAssignment::in_scope(role, scope));
        self
    }

    /// Adds a principal, such as a custom group name that grants can match with
    /// [`SubjectMatcher::principal`](crate::SubjectMatcher::principal).
    pub fn with_principal(mut self, principal: impl Into<String>) -> Self {
        self.principals.push(principal.into());
        self
    }

    /// Sets an attribute that conditions read as `subject.<key>`, replacing an earlier value.
    pub fn with_attr(mut self, key: impl Into<String>, value: impl Into<Value>) -> Self {
        self.attrs.insert(key.into(), value.into());
        self
    }

    /// The subject as an object for relation tuples (`user:ana`), or `None` when it has no id.
    pub fn object_ref(&self) -> Option<ObjectRef> {
        self.id.as_ref().map(|id| ObjectRef::new(self.kind.clone(), id.clone()))
    }

    /// Direct roles that hold for the resource: unscoped, or with a scope in its path. Assignments
    /// with a validity window are left out, because there is no instant to check them against;
    /// see [`Subject::roles_at`].
    pub fn roles_for<'a>(&'a self, resource: &'a Resource) -> impl Iterator<Item = &'a str> {
        self.roles_at(resource, None)
    }

    /// Direct roles that hold for the resource at `now`: scope in the path and inside the
    /// validity window. Without `now`, assignments with a window do not hold.
    pub fn roles_at<'a>(&'a self, resource: &'a Resource, now: Option<u64>) -> impl Iterator<Item = &'a str> {
        self.roles
            .iter()
            .filter(move |r| r.in_scope_of(resource) && r.validity().in_force(now, false))
            .map(|r| r.role.as_str())
    }

    /// Direct roles for the resource, counting the assignments whose window could not be checked
    /// (no `now`). A `deny` keyed on a role uses this set: an error never opens access.
    pub(crate) fn roles_for_denial<'a>(
        &'a self,
        resource: &'a Resource,
        now: Option<u64>,
    ) -> impl Iterator<Item = &'a str> {
        self.roles
            .iter()
            .filter(move |r| r.in_scope_of(resource) && r.validity().in_force(now, true))
            .map(|r| r.role.as_str())
    }

    /// Direct roles whose `deny` grants may matter anywhere under a preloaded scope: every
    /// assignment counts whatever its scope, because the scope of an assignment may sit below the
    /// preloaded one. Windows that could not be checked count too. The decision on a concrete
    /// resource still filters by the scope of each assignment.
    pub(crate) fn roles_for_preload_denial(&self, now: Option<u64>) -> impl Iterator<Item = &str> {
        self.roles
            .iter()
            .filter(move |r| r.validity().in_force(now, true))
            .map(|r| r.role.as_str())
    }

    /// Whether the subject carries the principal `principal`.
    pub fn has_principal(&self, principal: &str) -> bool {
        self.principals.iter().any(|p| p == principal)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scoped_role_applies_only_inside_scope() {
        let s = Subject::user("u")
            .with_role_in("editor", Anchor::new("org", "o1"))
            .with_role("viewer");
        let inside = Resource::new("project", "p").within("org", "o1");
        let outside = Resource::new("project", "p").within("org", "o2");
        assert_eq!(s.roles_for(&inside).collect::<Vec<_>>(), ["editor", "viewer"]);
        assert_eq!(s.roles_for(&outside).collect::<Vec<_>>(), ["viewer"]);
    }

    #[test]
    fn role_window_reads_camel_and_snake_case() {
        let camel: Subject =
            serde_json::from_str(r#"{"kind":"user","id":"u","roles":[{"role":"r","validFrom":5,"validUntil":9}]}"#)
                .unwrap();
        let snake: Subject =
            serde_json::from_str(r#"{"kind":"user","id":"u","roles":[{"role":"r","valid_from":5,"valid_until":9}]}"#)
                .unwrap();
        assert_eq!(camel, snake);
        assert_eq!(
            (camel.roles[0].valid_from, camel.roles[0].valid_until),
            (Some(5), Some(9))
        );
        // What the engine writes stays as it was.
        assert!(serde_json::to_string(&camel).unwrap().contains("valid_from"));
    }
}
