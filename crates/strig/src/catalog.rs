//! The catalog of permissions, target kinds and broad targets.
//!
//! Build one with [`Catalog::builder`], then pass it to [`Engine::builder`](crate::engine::Engine::builder).
//! The catalog is the vocabulary: a grant naming a permission or target kind it does not list is
//! refused by [`Engine::validate_grant`](crate::engine::Engine::validate_grant).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::attr::{Attributes, Value};
use crate::graph;
use crate::resource::GLOBAL;

/// Definition of an atomic permission: its key, the target kinds it applies to and its relations to
/// other permissions.
///
/// Build one with [`PermissionDef::new`] and the chained setters, then hand it to
/// [`CatalogBuilder::permission`]. The catalog validates it at [`CatalogBuilder::build`].
///
/// # Examples
///
/// ```
/// use strig::PermissionDef;
///
/// let edit = PermissionDef::new("document.edit")
///     .targets(["document"])
///     .implied_by(["document.manage"])
///     .depends_on(["document.view"])
///     .label("Edit documents");
/// assert_eq!(edit.key, "document.edit");
/// assert_eq!(edit.depends_on, ["document.view"]);
/// ```
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct PermissionDef {
    /// Dotted key such as `project.edit`: segments of `a-z`, `0-9` and `_`, separated by dots.
    pub key: String,
    /// Target kinds a grant of this permission can anchor to, besides the broad ones.
    pub targets: Vec<String>,
    /// Default display name for interfaces. The engine does not read it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Default description for interfaces. The engine does not read it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Display name per locale (`"pt-BR"` -> `"Editar"`); `label` stays the default text.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
    /// Description per locale; `description` stays the default text.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub descriptions: BTreeMap<String, String>,
    /// More general permissions that grant this one. A grant on any of them holds here.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub implied_by: Vec<String>,
    /// Prerequisites: holding this permission requires holding each of these on the same resource.
    /// The opposite direction of `implied_by`. Checked by the engine in every decision and by the
    /// [`Prerequisites`](crate::Prerequisites) invariant in governance.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub depends_on: Vec<String>,
    /// Whoever merely holds the permission cannot grant it to others; only an actor with the
    /// management permission configured in [`NonDelegable`](crate::NonDelegable) can.
    #[serde(default, skip_serializing_if = "is_false")]
    pub non_delegable: bool,
    /// Can only be granted to the roles declared as management roles in
    /// [`ManagementOnly`](crate::ManagementOnly), never to a user, principal or common role.
    #[serde(default, skip_serializing_if = "is_false")]
    pub management_only: bool,
    /// Holds only through an override. A grant that cites it is refused by catalog conformance
    /// ([`GrantError::OverrideOnly`](crate::GrantError::OverrideOnly)) and ignored by the decision.
    #[serde(default, skip_serializing_if = "is_false")]
    pub override_only: bool,
    /// Application metadata (UI group, display level, sensitivity). The engine does not read it;
    /// catalog rules ([`CatalogRule`]) can require it.
    #[serde(default, skip_serializing_if = "Attributes::is_empty")]
    pub meta: Attributes,
    /// Fields of the resource this permission can be restricted to (`title`, `address.street`).
    /// Empty means the permission is not field-aware: a grant may still name fields, and the
    /// engine then trusts them. When declared, a grant naming a field outside the list is
    /// refused by [`crate::Engine::validate_grant`] and a request for such a field is denied.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<String>,
}

impl PermissionDef {
    /// A permission with `key` and no targets. Add at least one with [`PermissionDef::targets`], or the
    /// catalog refuses it with [`CatalogError::NoTargets`].
    pub fn new(key: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            targets: Vec::new(),
            label: None,
            description: None,
            labels: BTreeMap::new(),
            descriptions: BTreeMap::new(),
            implied_by: Vec::new(),
            depends_on: Vec::new(),
            non_delegable: false,
            management_only: false,
            override_only: false,
            meta: Attributes::new(),
            fields: Vec::new(),
        }
    }

    /// Adds target kinds a grant of this permission can anchor to, besides the broad ones.
    pub fn targets<I, S>(mut self, targets: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.targets.extend(targets.into_iter().map(Into::into));
        self
    }

    /// Sets the default display name.
    pub fn label(mut self, label: impl Into<String>) -> Self {
        self.label = Some(label.into());
        self
    }

    /// Sets the display name for `locale` (`"pt-BR"`), replacing an earlier one for that locale.
    pub fn localized_label(mut self, locale: impl Into<String>, label: impl Into<String>) -> Self {
        self.labels.insert(locale.into(), label.into());
        self
    }

    /// Sets the description for `locale`, replacing an earlier one for that locale.
    pub fn localized_description(mut self, locale: impl Into<String>, description: impl Into<String>) -> Self {
        self.descriptions.insert(locale.into(), description.into());
        self
    }

    /// Sets the default description.
    pub fn description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }

    /// Adds more general permissions that grant this one. A grant on any of them holds here.
    pub fn implied_by<I, S>(mut self, parents: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.implied_by.extend(parents.into_iter().map(Into::into));
        self
    }

    /// Holding this permission requires holding each of `prerequisites` on the same resource.
    #[must_use]
    pub fn depends_on<I, S>(mut self, prerequisites: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.depends_on.extend(prerequisites.into_iter().map(Into::into));
        self
    }

    /// Marks the permission as not delegable by whoever merely holds it.
    #[must_use]
    pub fn non_delegable(mut self) -> Self {
        self.non_delegable = true;
        self
    }

    /// Marks the permission as grantable only to management roles.
    #[must_use]
    pub fn management_only(mut self) -> Self {
        self.management_only = true;
        self
    }

    /// Marks the permission as valid only through an override.
    #[must_use]
    pub fn override_only(mut self) -> Self {
        self.override_only = true;
        self
    }

    /// Declares the fields a grant of this permission may be restricted to.
    #[must_use]
    pub fn fields<I, S>(mut self, fields: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.fields.extend(fields.into_iter().map(Into::into));
        self
    }

    /// Sets the application metadata `key`, replacing an earlier value. The engine does not read it.
    pub fn meta(mut self, key: impl Into<String>, value: impl Into<Value>) -> Self {
        self.meta.insert(key.into(), value.into());
        self
    }
}

/// Is `field` a valid field path: segments `[A-Za-z_][A-Za-z0-9_]*` separated by dots?
///
/// An empty string is not valid.
pub fn valid_field(field: &str) -> bool {
    !field.is_empty()
        && field.split('.').all(|segment| {
            let mut chars = segment.chars();
            chars.next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
        })
}

fn is_false(flag: &bool) -> bool {
    !*flag
}

/// One problem found while validating a catalog. [`CatalogErrors`] collects all of them.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum CatalogError {
    /// A permission key is empty or has a segment outside `[a-z0-9_]`.
    #[error("invalid key '{0}': use dot-separated segments of [a-z0-9_]")]
    InvalidKey(String),
    /// Two permissions share a key.
    #[error("duplicate key '{0}'")]
    DuplicateKey(String),
    /// `implied_by` of `key` names a permission that is not in the catalog.
    #[error("'{key}' is implied by nonexistent key '{parent}'")]
    UnknownParent {
        /// The permission that declares `implied_by`.
        key: String,
        /// The missing permission.
        parent: String,
    },
    /// `depends_on` of `key` names a permission that is not in the catalog.
    #[error("'{key}' depends on nonexistent key '{prerequisite}'")]
    UnknownPrerequisite {
        /// The permission that declares `depends_on`.
        key: String,
        /// The missing permission.
        prerequisite: String,
    },
    /// `key` accepts a target kind its prerequisite does not, so a grant on that kind could never
    /// take effect.
    #[error(
        "'{key}' targets kind '{target}', which prerequisite '{prerequisite}' does not accept: it could never be allowed"
    )]
    UnreachablePrerequisite {
        /// The dependent permission.
        key: String,
        /// The prerequisite that does not accept `target`.
        prerequisite: String,
        /// The target kind only `key` accepts.
        target: String,
    },
    /// `depends_on` links form a cycle; the keys are the path around it.
    #[error("prerequisite cycle: {}", .0.join(" -> "))]
    PrerequisiteCycle(Vec<String>),
    /// `key` lists a target kind that is neither a target kind nor a broad target of the catalog.
    #[error("'{key}' targets unregistered target kind '{target}'")]
    UnknownTarget {
        /// The permission that lists the target.
        key: String,
        /// The unregistered target kind.
        target: String,
    },
    /// A permission lists no target kind at all.
    #[error("'{0}' declares no target")]
    NoTargets(String),
    /// `implied_by` links form a cycle; the keys are the path around it.
    #[error("implication cycle: {}", .0.join(" -> "))]
    Cycle(Vec<String>),
    /// A declared field of `key` is not a valid field path; see [`valid_field`].
    #[error("'{key}' declares invalid field '{field}': use dot-separated segments of [A-Za-z_][A-Za-z0-9_]*")]
    InvalidField {
        /// The permission that declares the field.
        key: String,
        /// The offending field.
        field: String,
    },
    /// `key` declares the same field twice.
    #[error("'{key}' declares field '{field}' more than once")]
    DuplicateField {
        /// The permission that declares the field.
        key: String,
        /// The repeated field.
        field: String,
    },
    /// A [`CatalogRule`] rejected the permission `key`.
    #[error("'{key}' viola a regra {rule}: {message}")]
    Rule {
        /// [`CatalogRule::name`] of the rule that failed.
        rule: String,
        /// The rejected permission.
        key: String,
        /// The message the rule returned.
        message: String,
    },
    /// The name of a [`MutualExclusion`] or [`ActionConflict`] is empty or has a character outside
    /// `[a-z0-9_.-]`.
    #[error("invalid set name '{0}': use [a-z0-9_.-]")]
    InvalidSetName(String),
    /// Two [`MutualExclusion`] or [`ActionConflict`] declarations share a name.
    #[error("set '{0}' declared more than once")]
    DuplicateSet(String),
    /// A [`MutualExclusion`] has fewer than two distinct members.
    #[error("set '{0}' needs at least two distinct members")]
    SetTooSmall(String),
    /// A [`MutualExclusion`] lists the same member twice.
    #[error("o conjunto '{set}' repete o membro '{member}'")]
    DuplicateSetMember {
        /// Name of the set.
        set: String,
        /// The repeated member.
        member: String,
    },
    /// A [`MutualExclusion`] of permissions names one that is not in the catalog.
    #[error("set '{set}' names nonexistent permission '{member}'")]
    UnknownSetMember {
        /// Name of the set.
        set: String,
        /// The missing permission.
        member: String,
    },
    /// The `anchor` of a [`MutualExclusion`] is not a target kind of the catalog.
    #[error("set '{set}' uses scope '{anchor}', which is not a target kind of the catalog")]
    UnknownSetAnchor {
        /// Name of the set.
        set: String,
        /// The unknown anchor kind.
        anchor: String,
    },
    /// An [`ActionConflict`] has an empty `first` or `then` list.
    #[error("rule '{rule}' declares no permissions in '{side}'")]
    EmptyConflictSide {
        /// Name of the conflict.
        rule: String,
        /// `"first"` or `"then"`.
        side: String,
    },
    /// An [`ActionConflict`] names a permission that is not in the catalog.
    #[error("rule '{rule}' names nonexistent permission '{permission}'")]
    UnknownConflictPermission {
        /// Name of the conflict.
        rule: String,
        /// The missing permission.
        permission: String,
    },
    /// The `history` attribute of an [`ActionConflict`] is not a valid field path.
    #[error("rule '{rule}' uses invalid history attribute '{attr}'")]
    InvalidHistoryAttr {
        /// Name of the conflict.
        rule: String,
        /// The invalid attribute name.
        attr: String,
    },
}

/// All the errors of a catalog, at once.
///
/// [`CatalogBuilder::build`] reports every problem it finds in one pass, except that a cycle in
/// `implied_by` or `depends_on` is only looked for when the rest is valid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogErrors(pub Vec<CatalogError>);

impl fmt::Display for CatalogErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "invalid catalog ({} error(s)):", self.0.len())?;
        for error in &self.0 {
            writeln!(f, "  - {error}")?;
        }
        Ok(())
    }
}

impl std::error::Error for CatalogErrors {}

/// Application-specific validation over each permission, run in
/// [`CatalogBuilder::build`] alongside the structural validations.
pub trait CatalogRule {
    /// Name of the rule, reported as the `rule` of [`CatalogError::Rule`] on a violation.
    fn name(&self) -> &str;
    /// Returns the error message if `def` violates the rule.
    fn check(&self, def: &PermissionDef) -> Option<String>;
}

/// Requires the metadata key `meta` on permissions whose key ends with `suffix` (all of them, with
/// no suffix), optionally restricted to a list of values.
#[derive(Debug, Clone)]
pub struct RequireMeta {
    name: String,
    meta: String,
    suffix: Option<String>,
    allowed: Vec<Value>,
}

impl RequireMeta {
    /// Requires the metadata key `meta` on every permission.
    pub fn new(meta: impl Into<String>) -> Self {
        let meta = meta.into();
        Self {
            name: format!("require_meta:{meta}"),
            meta,
            suffix: None,
            allowed: Vec::new(),
        }
    }

    /// Applies the rule only to permissions whose key ends with `suffix`.
    pub fn for_suffix(mut self, suffix: impl Into<String>) -> Self {
        self.suffix = Some(suffix.into());
        self
    }

    /// Restricts the metadata to these values. With none given, any value passes.
    pub fn one_of<I, V>(mut self, values: I) -> Self
    where
        I: IntoIterator<Item = V>,
        V: Into<Value>,
    {
        self.allowed = values.into_iter().map(Into::into).collect();
        self
    }
}

impl CatalogRule for RequireMeta {
    fn name(&self) -> &str {
        &self.name
    }

    fn check(&self, def: &PermissionDef) -> Option<String> {
        if self.suffix.as_ref().is_some_and(|s| !def.key.ends_with(s.as_str())) {
            return None;
        }
        match def.meta.get(&self.meta) {
            None => Some(format!("missing metadata '{}'", self.meta)),
            Some(value) if !self.allowed.is_empty() && !self.allowed.contains(value) => {
                Some(format!("'{}' is outside the accepted values: {value:?}", self.meta))
            }
            Some(_) => None,
        }
    }
}

/// Rule built from a closure.
pub struct FnRule<F> {
    name: String,
    f: F,
}

impl<F: Fn(&PermissionDef) -> Option<String>> FnRule<F> {
    /// A rule called `name` that runs `f` on each permission; `f` returns the message when the
    /// permission violates the rule.
    pub fn new(name: impl Into<String>, f: F) -> Self {
        Self { name: name.into(), f }
    }
}

impl<F: Fn(&PermissionDef) -> Option<String>> CatalogRule for FnRule<F> {
    fn name(&self) -> &str {
        &self.name
    }

    fn check(&self, def: &PermissionDef) -> Option<String> {
        (self.f)(def)
    }
}

/// What the members of a [`MutualExclusion`] are.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ExclusiveKind {
    /// The members are role names.
    Roles,
    /// The members are permission keys of the catalog.
    Permissions,
}

impl ExclusiveKind {
    /// The name used in the JSON form: `"roles"` or `"permissions"`.
    pub fn as_str(self) -> &'static str {
        match self {
            ExclusiveKind::Roles => "roles",
            ExclusiveKind::Permissions => "permissions",
        }
    }
}

/// Static separation of duties: nobody holds two members of the set in the same scope. Enforced by
/// the [`SeparationOfDuties`](crate::SeparationOfDuties) invariant, whichever way the member is
/// reached: a direct role, an inherited one, a grant or a temporary elevation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct MutualExclusion {
    /// Unique among the exclusions and conflicts of the catalog; characters `[a-z0-9_.-]`.
    pub name: String,
    /// Whether `members` are roles or permissions.
    pub of: ExclusiveKind,
    /// At least two distinct role names or permission keys.
    pub members: Vec<String>,
    /// Scope of the exclusion: the kind of anchor inside which two members clash. `None` is global:
    /// two members clash wherever each is held.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor: Option<String>,
}

impl MutualExclusion {
    /// A global exclusion called `name` over `members`. Use [`MutualExclusion::per_anchor`] to scope it.
    pub fn new<I, S>(name: impl Into<String>, of: ExclusiveKind, members: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            name: name.into(),
            of,
            members: members.into_iter().map(Into::into).collect(),
            anchor: None,
        }
    }

    /// Two members clash only inside the same anchor of this kind.
    #[must_use]
    pub fn per_anchor(mut self, kind: impl Into<String>) -> Self {
        self.anchor = Some(kind.into());
        self
    }
}

/// Attribute of the resource that carries the history a [`ActionConflict`] reads, when the rule
/// does not name another.
pub const DEFAULT_HISTORY_ATTR: &str = "history";

/// Dynamic separation of duties: whoever did something in `first` on a resource does not do
/// anything in `then` on the same resource. The decision reads the history from an attribute of the
/// resource (or from `env`), a list of `"<permission>:<actor>"` or `"<permission>:<actor>|role,role"`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct ActionConflict {
    /// Unique among the exclusions and conflicts of the catalog; characters `[a-z0-9_.-]`.
    pub name: String,
    /// Permission keys whose use by someone closes `then` to them. Not empty.
    pub first: Vec<String>,
    /// Permission keys refused to whoever acted in `first`. Not empty.
    pub then: Vec<String>,
    /// Name of the attribute holding the history; [`DEFAULT_HISTORY_ATTR`] by default.
    #[serde(default = "default_history_attr", skip_serializing_if = "is_default_history_attr")]
    pub history: String,
    /// Also refuses `then` to someone who holds a role the author of `first` acted with.
    #[serde(default, skip_serializing_if = "is_false")]
    pub distinct_roles: bool,
}

fn default_history_attr() -> String {
    DEFAULT_HISTORY_ATTR.to_string()
}

fn is_default_history_attr(attr: &String) -> bool {
    attr == DEFAULT_HISTORY_ATTR
}

impl ActionConflict {
    /// A conflict called `name`: whoever did one of `first` on a resource may not do any of `then`.
    pub fn new<F, T, S>(name: impl Into<String>, first: F, then: T) -> Self
    where
        F: IntoIterator<Item = S>,
        T: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            name: name.into(),
            first: first.into_iter().map(Into::into).collect(),
            then: then.into_iter().map(Into::into).collect(),
            history: default_history_attr(),
            distinct_roles: false,
        }
    }

    /// Reads the history from this attribute instead of `history`.
    #[must_use]
    pub fn history(mut self, attr: impl Into<String>) -> Self {
        self.history = attr.into();
        self
    }

    /// Also requires the two sides to act with distinct roles.
    #[must_use]
    pub fn distinct_roles(mut self) -> Self {
        self.distinct_roles = true;
        self
    }
}

/// Serializable form of the catalog, to generate frontend types or load from configuration.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct CatalogExport {
    /// Every target kind, broad ones included.
    pub target_kinds: Vec<String>,
    /// Target kinds any permission accepts, such as `org`. `global` is always broad and is added when
    /// the catalog is built.
    #[serde(default)]
    pub broad_targets: Vec<String>,
    /// The permission definitions.
    pub permissions: Vec<PermissionDef>,
    /// Sets of roles or permissions nobody accumulates; see [`MutualExclusion`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mutually_exclusive: Vec<MutualExclusion>,
    /// Dynamic rules "who did A on a resource does not do B on it"; see [`ActionConflict`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conflicting_actions: Vec<ActionConflict>,
}

/// Collects permissions and rules and validates them into a [`Catalog`].
///
/// Start from [`Catalog::builder`], or from [`Catalog::builder_from`] with a [`CatalogExport`].
///
/// # Examples
///
/// ```
/// use strig::{Catalog, PermissionDef};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let catalog = Catalog::builder()
///     .target_kinds(["project"])
///     .broad_target("org")
///     .permission(PermissionDef::new("project.view").targets(["project"]))
///     .permission(
///         PermissionDef::new("project.edit")
///             .targets(["project"])
///             .implied_by(["project.manage"]),
///     )
///     .permission(PermissionDef::new("project.manage").targets(["project"]))
///     .build()?;
/// assert!(catalog.implies("project.manage", "project.edit"));
/// # Ok(())
/// # }
/// ```
#[derive(Default)]
pub struct CatalogBuilder {
    target_kinds: Vec<String>,
    broad_targets: Vec<String>,
    rules: Vec<Box<dyn CatalogRule>>,
    defs: Vec<PermissionDef>,
    exclusions: Vec<MutualExclusion>,
    conflicts: Vec<ActionConflict>,
}

impl fmt::Debug for CatalogBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CatalogBuilder")
            .field("target_kinds", &self.target_kinds)
            .field("broad_targets", &self.broad_targets)
            .field("rules", &self.rules.iter().map(|r| r.name()).collect::<Vec<_>>())
            .field("defs", &self.defs.len())
            .field("exclusions", &self.exclusions.len())
            .field("conflicts", &self.conflicts.len())
            .finish()
    }
}

impl CatalogBuilder {
    /// Registers one target kind, such as `project`.
    pub fn target_kind(mut self, kind: impl Into<String>) -> Self {
        self.target_kinds.push(kind.into());
        self
    }

    /// Registers several target kinds.
    pub fn target_kinds<I, S>(mut self, kinds: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.target_kinds.extend(kinds.into_iter().map(Into::into));
        self
    }

    /// Target kind accepted by any permission, such as the organization or the tenant. `global`
    /// is already broad.
    pub fn broad_target(mut self, kind: impl Into<String>) -> Self {
        self.broad_targets.push(kind.into());
        self
    }

    /// Adds a [`CatalogRule`] run on every permission at [`CatalogBuilder::build`].
    pub fn rule(mut self, rule: impl CatalogRule + 'static) -> Self {
        self.rules.push(Box::new(rule));
        self
    }

    /// Adds one permission definition.
    pub fn permission(mut self, def: PermissionDef) -> Self {
        self.defs.push(def);
        self
    }

    /// Adds the permissions of a module at once.
    pub fn permissions(mut self, defs: impl IntoIterator<Item = PermissionDef>) -> Self {
        self.defs.extend(defs);
        self
    }

    /// Declares a set of roles or permissions nobody accumulates.
    pub fn mutually_exclusive(mut self, exclusion: MutualExclusion) -> Self {
        self.exclusions.push(exclusion);
        self
    }

    /// Declares a dynamic rule: whoever did `first` on a resource does not do `then` on it.
    pub fn conflicting_actions(mut self, conflict: ActionConflict) -> Self {
        self.conflicts.push(conflict);
        self
    }

    /// Validates everything and returns the immutable [`Catalog`].
    ///
    /// # Errors
    ///
    /// [`CatalogErrors`] with every [`CatalogError`] found: invalid or duplicate keys, permissions
    /// without targets or with unregistered ones, unknown `implied_by`, `depends_on` or field
    /// declarations, unreachable prerequisites, violated [`CatalogRule`]s and invalid separation
    /// declarations. Cycles in `implied_by` or `depends_on` are reported alone, once the rest is
    /// valid.
    pub fn build(self) -> Result<Catalog, CatalogErrors> {
        let mut broad_targets: BTreeSet<String> = self.broad_targets.into_iter().collect();
        broad_targets.insert(GLOBAL.to_string());
        let mut target_kinds: BTreeSet<String> = self.target_kinds.into_iter().collect();
        target_kinds.extend(broad_targets.iter().cloned());

        let mut errors = Vec::new();
        let mut index = HashMap::new();
        for (i, def) in self.defs.iter().enumerate() {
            if !valid_key(&def.key) {
                errors.push(CatalogError::InvalidKey(def.key.clone()));
            }
            if index.insert(def.key.clone(), i).is_some() {
                errors.push(CatalogError::DuplicateKey(def.key.clone()));
            }
            if def.targets.is_empty() {
                errors.push(CatalogError::NoTargets(def.key.clone()));
            }
            let mut seen_fields = BTreeSet::new();
            for field in &def.fields {
                if !valid_field(field) {
                    errors.push(CatalogError::InvalidField {
                        key: def.key.clone(),
                        field: field.clone(),
                    });
                } else if !seen_fields.insert(field.as_str()) {
                    errors.push(CatalogError::DuplicateField {
                        key: def.key.clone(),
                        field: field.clone(),
                    });
                }
            }
            for target in def.targets.iter().filter(|t| !target_kinds.contains(*t)) {
                errors.push(CatalogError::UnknownTarget {
                    key: def.key.clone(),
                    target: target.clone(),
                });
            }
            for rule in &self.rules {
                if let Some(message) = rule.check(def) {
                    errors.push(CatalogError::Rule {
                        rule: rule.name().to_string(),
                        key: def.key.clone(),
                        message,
                    });
                }
            }
        }
        for def in &self.defs {
            for parent in def.implied_by.iter().filter(|p| !index.contains_key(*p)) {
                errors.push(CatalogError::UnknownParent {
                    key: def.key.clone(),
                    parent: parent.clone(),
                });
            }
        }
        for def in &self.defs {
            for prerequisite in def.depends_on.iter().filter(|p| !index.contains_key(*p)) {
                errors.push(CatalogError::UnknownPrerequisite {
                    key: def.key.clone(),
                    prerequisite: prerequisite.clone(),
                });
            }
        }
        // A prerequisite is judged on the same resource, so it must be grantable wherever the
        // dependent is; otherwise the dependent would be denied everywhere it can be granted.
        for def in &self.defs {
            for prerequisite in def
                .depends_on
                .iter()
                .filter_map(|p| index.get(p).map(|i| &self.defs[*i]))
            {
                for target in def
                    .targets
                    .iter()
                    .filter(|t| !broad_targets.contains(*t) && !prerequisite.targets.contains(*t))
                {
                    errors.push(CatalogError::UnreachablePrerequisite {
                        key: def.key.clone(),
                        prerequisite: prerequisite.key.clone(),
                        target: target.clone(),
                    });
                }
            }
        }
        validate_separation(&self.exclusions, &self.conflicts, &index, &target_kinds, &mut errors);
        if !errors.is_empty() {
            return Err(CatalogErrors(errors));
        }

        let parents: BTreeMap<String, Vec<String>> = self
            .defs
            .iter()
            .map(|d| (d.key.clone(), d.implied_by.clone()))
            .collect();
        if let Some(cycle) = graph::find_cycle(&parents) {
            return Err(CatalogErrors(vec![CatalogError::Cycle(cycle)]));
        }
        let requires: BTreeMap<String, Vec<String>> = self
            .defs
            .iter()
            .map(|d| (d.key.clone(), d.depends_on.clone()))
            .collect();
        if let Some(cycle) = graph::find_cycle(&requires) {
            return Err(CatalogErrors(vec![CatalogError::PrerequisiteCycle(cycle)]));
        }
        let required = requires
            .keys()
            .filter_map(|k| {
                let mut set = graph::reachable(k, &requires);
                set.remove(k);
                (!set.is_empty()).then(|| (k.clone(), set))
            })
            .collect();
        let effective = parents
            .keys()
            .map(|k| (k.clone(), graph::reachable(k, &parents)))
            .collect();

        let mut children: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for def in &self.defs {
            for parent in &def.implied_by {
                children.entry(parent.clone()).or_default().push(def.key.clone());
            }
        }

        Ok(Catalog {
            defs: self.defs,
            index,
            effective,
            required,
            children,
            target_kinds,
            broad_targets,
            exclusions: self.exclusions,
            conflicts: self.conflicts,
        })
    }
}

fn valid_set_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '.' | '-'))
}

fn validate_separation(
    exclusions: &[MutualExclusion],
    conflicts: &[ActionConflict],
    index: &HashMap<String, usize>,
    target_kinds: &BTreeSet<String>,
    errors: &mut Vec<CatalogError>,
) {
    let mut names = BTreeSet::new();
    for set in exclusions {
        if !valid_set_name(&set.name) {
            errors.push(CatalogError::InvalidSetName(set.name.clone()));
        } else if !names.insert(set.name.as_str()) {
            errors.push(CatalogError::DuplicateSet(set.name.clone()));
        }
        let mut seen = BTreeSet::new();
        for member in &set.members {
            if !seen.insert(member.as_str()) {
                errors.push(CatalogError::DuplicateSetMember {
                    set: set.name.clone(),
                    member: member.clone(),
                });
            } else if set.of == ExclusiveKind::Permissions && !index.contains_key(member) {
                errors.push(CatalogError::UnknownSetMember {
                    set: set.name.clone(),
                    member: member.clone(),
                });
            }
        }
        if seen.len() < 2 {
            errors.push(CatalogError::SetTooSmall(set.name.clone()));
        }
        if let Some(anchor) = set.anchor.as_ref().filter(|a| !target_kinds.contains(*a)) {
            errors.push(CatalogError::UnknownSetAnchor {
                set: set.name.clone(),
                anchor: anchor.clone(),
            });
        }
    }
    for rule in conflicts {
        if !valid_set_name(&rule.name) {
            errors.push(CatalogError::InvalidSetName(rule.name.clone()));
        } else if !names.insert(rule.name.as_str()) {
            errors.push(CatalogError::DuplicateSet(rule.name.clone()));
        }
        for (side, permissions) in [("first", &rule.first), ("then", &rule.then)] {
            if permissions.is_empty() {
                errors.push(CatalogError::EmptyConflictSide {
                    rule: rule.name.clone(),
                    side: side.to_string(),
                });
            }
            for permission in permissions.iter().filter(|p| !index.contains_key(*p)) {
                errors.push(CatalogError::UnknownConflictPermission {
                    rule: rule.name.clone(),
                    permission: permission.clone(),
                });
            }
        }
        if !valid_field(&rule.history) {
            errors.push(CatalogError::InvalidHistoryAttr {
                rule: rule.name.clone(),
                attr: rule.history.clone(),
            });
        }
    }
}

fn valid_key(key: &str) -> bool {
    !key.is_empty()
        && key.split('.').all(|segment| {
            !segment.is_empty()
                && segment
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        })
}

/// Validated, immutable catalog of permissions.
///
/// Obtained from [`CatalogBuilder::build`] or [`Catalog::from_export`], then handed to
/// [`Engine::builder`](crate::Engine::builder). Every lookup is by permission key; an unknown key
/// gives `None`, an empty slice or `false`, never a panic.
#[derive(Debug, Clone)]
pub struct Catalog {
    defs: Vec<PermissionDef>,
    index: HashMap<String, usize>,
    effective: HashMap<String, BTreeSet<String>>,
    /// Prerequisites of each permission, transitively; permissions with none are absent.
    required: HashMap<String, BTreeSet<String>>,
    children: BTreeMap<String, Vec<String>>,
    target_kinds: BTreeSet<String>,
    broad_targets: BTreeSet<String>,
    exclusions: Vec<MutualExclusion>,
    conflicts: Vec<ActionConflict>,
}

impl Catalog {
    /// An empty [`CatalogBuilder`].
    pub fn builder() -> CatalogBuilder {
        CatalogBuilder::default()
    }

    /// Builder preloaded with an export, to add rules before validating.
    pub fn builder_from(export: CatalogExport) -> CatalogBuilder {
        let mut builder = Self::builder().target_kinds(export.target_kinds);
        for kind in export.broad_targets {
            builder = builder.broad_target(kind);
        }
        for set in export.mutually_exclusive {
            builder = builder.mutually_exclusive(set);
        }
        for rule in export.conflicting_actions {
            builder = builder.conflicting_actions(rule);
        }
        builder.permissions(export.permissions)
    }

    /// Builds a catalog from its serializable form, with no extra rules.
    ///
    /// # Errors
    ///
    /// [`CatalogErrors`], as [`CatalogBuilder::build`] reports.
    pub fn from_export(export: CatalogExport) -> Result<Self, CatalogErrors> {
        Self::builder_from(export).build()
    }

    /// The serializable form of the catalog, with broad targets and `global` included in
    /// `target_kinds`. Custom [`CatalogRule`]s are not part of it.
    pub fn export(&self) -> CatalogExport {
        CatalogExport {
            target_kinds: self.target_kinds.iter().cloned().collect(),
            broad_targets: self.broad_targets.iter().cloned().collect(),
            permissions: self.defs.clone(),
            mutually_exclusive: self.exclusions.clone(),
            conflicting_actions: self.conflicts.clone(),
        }
    }

    /// The sets nobody accumulates, in declaration order.
    pub fn mutual_exclusions(&self) -> &[MutualExclusion] {
        &self.exclusions
    }

    /// The dynamic separation rules, in declaration order.
    pub fn action_conflicts(&self) -> &[ActionConflict] {
        &self.conflicts
    }

    /// The definition of `key`, if it is in the catalog.
    pub fn get(&self, key: &str) -> Option<&PermissionDef> {
        self.index.get(key).map(|i| &self.defs[*i])
    }

    /// Is `key` in the catalog?
    pub fn contains(&self, key: &str) -> bool {
        self.index.contains_key(key)
    }

    /// Every definition, in declaration order.
    pub fn all(&self) -> &[PermissionDef] {
        &self.defs
    }

    /// Number of permissions.
    pub fn len(&self) -> usize {
        self.defs.len()
    }

    /// Does the catalog hold no permission?
    pub fn is_empty(&self) -> bool {
        self.defs.is_empty()
    }

    /// The key and every permission that grants it, transitively.
    pub fn effective(&self, key: &str) -> Option<&BTreeSet<String>> {
        self.effective.get(key)
    }

    /// Every permission that holding `key` requires, transitively and without `key` itself.
    /// Empty when `key` has no prerequisites or is not in the catalog.
    pub fn prerequisites(&self, key: &str) -> impl Iterator<Item = &str> {
        self.required.get(key).into_iter().flatten().map(String::as_str)
    }

    /// `key` has at least one prerequisite.
    pub fn has_prerequisites(&self, key: &str) -> bool {
        self.required.contains_key(key)
    }

    /// Fields the permission declares; empty when it is not field-aware or not in the catalog.
    pub fn fields(&self, key: &str) -> &[String] {
        self.get(key).map_or(&[], |def| def.fields.as_slice())
    }

    /// `key` is in the catalog and is marked [`PermissionDef::override_only`].
    pub fn is_override_only(&self, key: &str) -> bool {
        self.get(key).is_some_and(|d| d.override_only)
    }

    /// `general` grants `specific` (or is the same key).
    pub fn implies(&self, general: &str, specific: &str) -> bool {
        self.effective(specific).is_some_and(|set| set.contains(general))
    }

    /// Permissions granted directly by `key`.
    pub fn children(&self, key: &str) -> &[String] {
        self.children.get(key).map(Vec::as_slice).unwrap_or(&[])
    }

    /// All permissions granted by `key`, transitively, not including itself.
    pub fn descendants(&self, key: &str) -> BTreeSet<String> {
        let mut set = graph::reachable(key, &self.children);
        set.remove(key);
        set
    }

    /// Is `kind` a registered target kind (broad ones included)?
    pub fn is_target_kind(&self, kind: &str) -> bool {
        self.target_kinds.contains(kind)
    }

    /// Is `kind` a broad target: one any permission accepts?
    pub fn is_broad_target(&self, kind: &str) -> bool {
        self.broad_targets.contains(kind)
    }

    /// A grant of `key` can anchor to `kind`.
    pub fn allows_target(&self, key: &str, kind: &str) -> bool {
        self.is_broad_target(kind) || self.get(key).is_some_and(|d| d.targets.iter().any(|t| t == kind))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> CatalogBuilder {
        Catalog::builder()
            .target_kinds(["project", "document"])
            .broad_target("org")
    }

    #[test]
    fn effective_contains_key_and_ancestors() {
        let cat = base()
            .permission(PermissionDef::new("project.view").targets(["project"]))
            .permission(
                PermissionDef::new("document.view")
                    .targets(["project"])
                    .implied_by(["project.view"]),
            )
            .permission(
                PermissionDef::new("document.report.view")
                    .targets(["document"])
                    .implied_by(["document.view"]),
            )
            .build()
            .unwrap();
        let eff = cat.effective("document.report.view").unwrap();
        assert_eq!(eff.len(), 3);
        assert!(cat.implies("project.view", "document.report.view"));
        assert!(!cat.implies("document.report.view", "project.view"));
        assert_eq!(cat.descendants("project.view").len(), 2);
        assert_eq!(cat.children("project.view"), ["document.view"]);
    }

    #[test]
    fn collects_every_error() {
        let errors = base()
            .rule(
                RequireMeta::new("visibility")
                    .for_suffix(".view")
                    .one_of(["hide", "redact"]),
            )
            .permission(PermissionDef::new("Bad Key").targets(["project"]))
            .permission(
                PermissionDef::new("a.edit")
                    .targets(["nowhere"])
                    .implied_by(["missing"]),
            )
            .permission(PermissionDef::new("a.edit").targets(["project"]))
            .permission(PermissionDef::new("a.view").targets(["project"]))
            .permission(
                PermissionDef::new("b.view")
                    .targets(["project"])
                    .meta("visibility", "blur"),
            )
            .permission(PermissionDef::new("a.run"))
            .build()
            .unwrap_err();
        let has = |pred: fn(&CatalogError) -> bool| errors.0.iter().any(pred);
        assert!(has(|e| matches!(e, CatalogError::InvalidKey(_))));
        assert!(has(|e| matches!(e, CatalogError::DuplicateKey(_))));
        assert!(has(|e| matches!(e, CatalogError::UnknownTarget { .. })));
        assert!(has(|e| matches!(e, CatalogError::UnknownParent { .. })));
        assert!(has(|e| matches!(e, CatalogError::NoTargets(_))));
        let rule_errors: Vec<_> = errors
            .0
            .iter()
            .filter_map(|e| match e {
                CatalogError::Rule { key, .. } => Some(key.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(rule_errors, ["a.view", "b.view"]);
    }

    #[test]
    fn closure_rule() {
        let errors = base()
            .rule(FnRule::new("has_label", |def: &PermissionDef| {
                def.label.is_none().then(|| "no label".to_string())
            }))
            .permission(PermissionDef::new("a.edit").targets(["project"]))
            .build()
            .unwrap_err();
        assert!(matches!(&errors.0[..], [CatalogError::Rule { rule, .. }] if rule == "has_label"));
    }

    #[test]
    fn rejects_implication_cycle() {
        let errors = base()
            .permission(PermissionDef::new("a.x").targets(["project"]).implied_by(["a.y"]))
            .permission(PermissionDef::new("a.y").targets(["project"]).implied_by(["a.x"]))
            .build()
            .unwrap_err();
        assert!(matches!(errors.0.as_slice(), [CatalogError::Cycle(_)]));
    }

    #[test]
    fn broad_targets_accept_any_permission() {
        let cat = base()
            .permission(PermissionDef::new("a.edit").targets(["project"]))
            .build()
            .unwrap();
        assert!(cat.allows_target("a.edit", "org"));
        assert!(cat.allows_target("a.edit", GLOBAL));
        assert!(!cat.allows_target("a.edit", "document"));
    }

    #[test]
    fn export_round_trip() {
        let cat = base()
            .permission(
                PermissionDef::new("a.edit")
                    .targets(["project"])
                    .label("Editar")
                    .meta("group", "a"),
            )
            .build()
            .unwrap();
        let json = serde_json::to_string(&cat.export()).unwrap();
        let back = Catalog::from_export(serde_json::from_str(&json).unwrap()).unwrap();
        assert_eq!(back.export(), cat.export());
    }

    #[test]
    fn locale_texts_survive_export_round_trip() {
        let cat = base()
            .permission(
                PermissionDef::new("a.edit")
                    .targets(["project"])
                    .label("Edit")
                    .localized_label("pt-BR", "Editar")
                    .localized_description("pt-BR", "Edita o projeto"),
            )
            .permission(PermissionDef::new("a.view").targets(["project"]))
            .build()
            .unwrap();
        let json = serde_json::to_string(&cat.export()).unwrap();
        assert!(json.contains("\"labels\":{\"pt-BR\":\"Editar\"}"));
        assert_eq!(json.matches("labels").count(), 1);
        let back = Catalog::from_export(serde_json::from_str(&json).unwrap()).unwrap();
        assert_eq!(back.get("a.edit").unwrap().descriptions["pt-BR"], "Edita o projeto");
    }

    #[test]
    fn prerequisites_are_transitive() {
        let cat = base()
            .permission(PermissionDef::new("a.view").targets(["project"]))
            .permission(PermissionDef::new("a.edit").targets(["project"]).depends_on(["a.view"]))
            .permission(
                PermissionDef::new("a.publish")
                    .targets(["project"])
                    .depends_on(["a.edit"]),
            )
            .build()
            .unwrap();
        assert_eq!(cat.prerequisites("a.publish").collect::<Vec<_>>(), ["a.edit", "a.view"]);
        assert!(cat.has_prerequisites("a.edit") && !cat.has_prerequisites("a.view"));
        assert_eq!(cat.prerequisites("missing").count(), 0);
    }

    #[test]
    fn rejects_unknown_prerequisite() {
        let errors = base()
            .permission(PermissionDef::new("a.edit").targets(["project"]).depends_on(["a.nope"]))
            .build()
            .unwrap_err();
        assert!(matches!(
            errors.0.as_slice(),
            [CatalogError::UnknownPrerequisite { key, prerequisite }] if key == "a.edit" && prerequisite == "a.nope"
        ));
    }

    #[test]
    fn rejects_prerequisite_cycle_and_self_dependency() {
        let cycle = base()
            .permission(PermissionDef::new("a.x").targets(["project"]).depends_on(["a.y"]))
            .permission(PermissionDef::new("a.y").targets(["project"]).depends_on(["a.x"]))
            .build()
            .unwrap_err();
        assert!(matches!(cycle.0.as_slice(), [CatalogError::PrerequisiteCycle(_)]));
        let itself = base()
            .permission(PermissionDef::new("a.x").targets(["project"]).depends_on(["a.x"]))
            .build()
            .unwrap_err();
        assert!(matches!(itself.0.as_slice(), [CatalogError::PrerequisiteCycle(_)]));
    }

    #[test]
    fn attributes_survive_export_round_trip() {
        let cat = base()
            .permission(PermissionDef::new("a.view").targets(["project"]))
            .permission(
                PermissionDef::new("a.admin")
                    .targets(["project"])
                    .depends_on(["a.view"])
                    .non_delegable()
                    .management_only()
                    .override_only(),
            )
            .build()
            .unwrap();
        let json = serde_json::to_string(&cat.export()).unwrap();
        assert!(json.contains("\"nonDelegable\":true") && json.contains("\"dependsOn\":[\"a.view\"]"));
        assert!(!json.contains("\"overrideOnly\":false"));
        let back = Catalog::from_export(serde_json::from_str(&json).unwrap()).unwrap();
        let def = back.get("a.admin").unwrap();
        assert!(def.non_delegable && def.management_only && def.override_only);
        assert!(back.is_override_only("a.admin") && !back.is_override_only("a.view"));
    }
}
