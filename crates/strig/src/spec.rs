//! Declarative configuration of the engine and of governance, in JSON, TOML or YAML.
//!
//! Use it to load the policy from a file and for the bindings (`strig-node`), which cannot
//! pass Rust closures. Everything the spec builds can be extended later in code:
//! [`EngineSpec::builder`] returns the [`EngineBuilder`] to add condition functions,
//! custom overrides or another strategy.
//!
//! Start with [`EngineSpec`]: parse it with `serde`, then call [`EngineSpec::build`]. Governance
//! invariants have the declarative form [`InvariantSpec`], which collects into a
//! [`Governance`].
//!
//! # Examples
//!
//! ```
//! use strig::{Context, EngineSpec, Request, Resource, Subject};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let spec: EngineSpec = serde_json::from_str(
//!     r#"{
//!         "catalog": {
//!             "targetKinds": ["project"],
//!             "permissions": [{"key": "project.view", "targets": ["project"]}]
//!         },
//!         "strategy": "deny_overrides"
//!     }"#,
//! )?;
//! let engine = spec.build()?;
//!
//! let ana = Subject::user("ana");
//! let project = Resource::new("project", "p1");
//! // No grant applies, so the answer is deny.
//! let grants: Vec<strig::Grant> = Vec::new();
//! assert!(!engine.check(&Context::new(&grants), &Request::new(&ana, "project.view", &project)));
//! # Ok(())
//! # }
//! ```

use serde::{Deserialize, Serialize};

use crate::catalog::{Catalog, CatalogErrors, CatalogExport};
use crate::engine::{Engine, EngineBuilder, EngineError};
use crate::governance::{
    Bypass, CatalogConformance, Forbid, Governance, ManagementOnly, NoEscalation, NoLockout, NoSelfManagement,
    NonDelegable, Prerequisites, RequirePermission,
};
use crate::grant::SubjectMatcher;
use crate::overrides::{PermissionHolder, ResourceOwner};
use crate::rbac::{RbacError, RoleGraph};
use crate::rebac::{RelationSchema, Rewrite};
use crate::resource::Resource;
use crate::separation::SeparationOfDuties;
use crate::strategy::{DenyOverrides, FirstApplicable, MostSpecific, PermitOverrides};
use crate::subject::{RoleAssignment, Subject};

/// Why an [`EngineSpec`] could not become an engine.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SpecError {
    /// The catalog is invalid.
    #[error(transparent)]
    Catalog(#[from] CatalogErrors),
    /// The role inheritance has a cycle.
    #[error(transparent)]
    Roles(#[from] RbacError),
    /// The engine refused its configuration, such as an override exception naming a permission
    /// outside the catalog.
    #[error(transparent)]
    Engine(#[from] EngineError),
}

/// The policy of an engine as data: catalog, roles, relations, strategy and overrides.
///
/// Unknown fields are rejected when deserializing, so a misspelled key is an error rather than a
/// silently ignored setting. Grants, tuples and invariants are not part of it.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[non_exhaustive]
pub struct EngineSpec {
    /// The permission catalog.
    pub catalog: CatalogExport,
    /// Role inheritance, one entry per role. Empty when absent.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<RoleSpec>,
    /// `None` turns ReBAC off; `Some(vec![])` turns it on with every relation holding only its own
    /// tuples.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relations: Option<Vec<RelationSpec>>,
    /// How the deciding grant is picked; [`StrategySpec::DenyOverrides`] when absent.
    #[serde(default)]
    pub strategy: StrategySpec,
    /// Built-in overrides to install. See [`EngineBuilder::override_except`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub overrides: Vec<OverrideSpec>,
    /// Deepest relation chain a check follows; the engine's default when `None`. See
    /// [`EngineBuilder::max_relation_depth`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_relation_depth: Option<usize>,
}

/// Inheritance of one role: it also has everything the roles in `inherits` have.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct RoleSpec {
    /// The inheriting role.
    pub role: String,
    /// The roles it inherits from. A cycle across entries is refused as [`SpecError::Roles`].
    pub inherits: Vec<String>,
}

/// How one relation of a resource kind is derived: part of the ReBAC schema.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct RelationSpec {
    /// Resource kind the relation belongs to.
    pub kind: String,
    /// Relation name, such as `viewer`.
    pub relation: String,
    /// What the relation includes besides its own stored tuples.
    pub rewrite: Rewrite,
}

/// The strategy that picks the deciding grant, by name.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum StrategySpec {
    /// [`MostSpecific`]: the most specific step with any grant decides. Opt-in.
    MostSpecific,
    /// [`DenyOverrides`]: any applicable deny wins, at any step. The default.
    #[default]
    DenyOverrides,
    /// [`PermitOverrides`]: any applicable allow wins over a deny.
    PermitOverrides,
    /// [`FirstApplicable`]: the first applicable grant, in source order, decides.
    FirstApplicable,
}

/// Which built-in override an [`OverrideSpec`] installs. In JSON the variant is the `kind` field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[non_exhaustive]
pub enum OverrideRule {
    /// [`ResourceOwner`]: the subject's id is in the resource's `attr` attribute.
    ResourceOwner {
        /// Name of the resource attribute that holds the owner's subject id.
        attr: String,
    },
    /// [`PermissionHolder`]: the subject has `permission` on the resource.
    PermissionHolder {
        /// Key of the permission that confers the override.
        permission: String,
    },
}

/// An override of the engine in declarative form: a rule and the permissions it leaves alone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct OverrideSpec {
    /// The rule; its fields sit beside `except` in JSON.
    #[serde(flatten)]
    pub rule: OverrideRule,
    /// Permissions (and the ones they grant) outside the reach of this override.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub except: Vec<String>,
}

impl OverrideSpec {
    /// An override of `rule` with no exceptions.
    pub fn new(rule: OverrideRule) -> Self {
        Self {
            rule,
            except: Vec::new(),
        }
    }

    /// Sets the permissions outside the reach of the override. An unknown permission is refused when
    /// the engine is built.
    #[must_use]
    pub fn with_except(mut self, except: Vec<String>) -> Self {
        self.except = except;
        self
    }
}

impl EngineSpec {
    /// An [`EngineBuilder`] configured from the spec, to add what JSON cannot carry (condition
    /// functions, custom overrides) before building.
    ///
    /// # Errors
    ///
    /// [`SpecError::Catalog`] for an invalid catalog, [`SpecError::Roles`] for an inheritance cycle,
    /// [`SpecError::Engine`] for an override exception outside the catalog.
    pub fn builder(&self) -> Result<EngineBuilder, SpecError> {
        let catalog = Catalog::from_export(self.catalog.clone())?;
        let mut roles = RoleGraph::builder();
        for spec in &self.roles {
            for parent in &spec.inherits {
                roles = roles.inherit(spec.role.clone(), parent.clone());
            }
        }
        let mut builder = Engine::builder(catalog).roles(roles.build()?);
        if let Some(relations) = &self.relations {
            let schema = relations.iter().fold(RelationSchema::new(), |schema, r| {
                schema.relation(r.kind.clone(), r.relation.clone(), r.rewrite.clone())
            });
            builder = builder.relations(schema);
        }
        builder = match self.strategy {
            StrategySpec::MostSpecific => builder.strategy(MostSpecific),
            StrategySpec::DenyOverrides => builder.strategy(DenyOverrides),
            StrategySpec::PermitOverrides => builder.strategy(PermitOverrides),
            StrategySpec::FirstApplicable => builder.strategy(FirstApplicable),
        };
        for spec in &self.overrides {
            let except = spec.except.clone();
            builder = match &spec.rule {
                OverrideRule::ResourceOwner { attr } => builder.override_except(ResourceOwner::new(attr), except),
                OverrideRule::PermissionHolder { permission } => {
                    builder.override_except(PermissionHolder::new(permission), except)
                }
            };
        }
        if let Some(depth) = self.max_relation_depth {
            builder = builder.max_relation_depth(depth);
        }
        Ok(builder)
    }

    /// Builds the [`Engine`] the spec describes.
    ///
    /// # Errors
    ///
    /// The same as [`EngineSpec::builder`].
    pub fn build(&self) -> Result<Engine, SpecError> {
        Ok(self.builder()?.build()?)
    }

    /// The canonical form the policy hash is taken over: the spec as JSON, compact, every object
    /// with its keys in ascending byte order, arrays in their written order (the order of roles,
    /// relations and overrides is part of the policy). Strings are escaped as `serde_json` does and
    /// numbers are written in their shortest form. Absent optional fields are omitted, as in the
    /// serialization of the spec. The same spec gives the same bytes on every platform.
    ///
    /// # Panics
    ///
    /// Never in practice: the spec holds only strings, numbers, booleans and maps with string keys,
    /// which always serialize.
    pub fn canonical_json(&self) -> String {
        let value = serde_json::to_value(self).expect("EngineSpec always serializes");
        let mut out = String::new();
        write_canonical(&value, &mut out);
        out
    }

    /// The policy hash: lowercase hex of the SHA-256 of [`EngineSpec::canonical_json`]. It covers the
    /// catalog, roles, relations, strategy, overrides and the relation depth limit, and changes when
    /// any of them does. It does not cover grants, tuples, invariants or the application's
    /// functions, which are data or code outside the spec.
    #[cfg(feature = "audit")]
    pub fn policy_hash(&self) -> String {
        use sha2::{Digest, Sha256};
        Sha256::digest(self.canonical_json().as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    /// Like [`EngineSpec::builder`], and the engine stamps each decision with this spec's
    /// [`policy hash`](EngineSpec::policy_hash) and, when given, the application's `version`.
    ///
    /// # Errors
    ///
    /// The same as [`EngineSpec::builder`].
    #[cfg(feature = "audit")]
    pub fn stamped_builder(&self, version: Option<&str>) -> Result<EngineBuilder, SpecError> {
        let mut builder = self.builder()?.policy_hash(self.policy_hash());
        if let Some(version) = version {
            builder = builder.policy_version(version);
        }
        Ok(builder)
    }
}

fn write_canonical(value: &serde_json::Value, out: &mut String) {
    use serde_json::Value;
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_unstable_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
            out.push('{');
            for (i, key) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&Value::String(key.clone()).to_string());
                out.push(':');
                write_canonical(&map[key], out);
            }
            out.push('}');
        }
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        other => out.push_str(&other.to_string()),
    }
}

/// Ready-made governance invariants, in declarative form.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[non_exhaustive]
pub enum InvariantSpec {
    /// [`CatalogConformance`]: every grant must be valid against the catalog.
    CatalogConformance,
    /// [`NoSelfManagement`]: an actor does not change their own access.
    NoSelfManagement,
    /// [`RequirePermission`]: the actor must hold `permission` on `resource` before the change.
    RequirePermission {
        /// Key of the required permission.
        permission: String,
        /// Resource the permission is checked on.
        resource: Resource,
    },
    /// [`NoLockout`]: after a change, `members` can still exercise `permissions` on `resource`.
    NoLockout {
        /// Critical permissions.
        permissions: Vec<String>,
        /// Members that must still be able to exercise them.
        members: Vec<Subject>,
        /// Resource the permissions are checked on.
        resource: Resource,
        /// Reserve whose administrator-role assignment the refusal proposes.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reserve: Option<ReserveSpec>,
    },
    /// [`Prerequisites`]: a permission is only held together with its `depends_on` ones.
    Prerequisites,
    /// [`NonDelegable`]: only whoever holds `manager` grants a non-delegable permission.
    NonDelegable {
        /// Key of the management permission that allows delegating.
        manager: String,
    },
    /// [`ManagementOnly`]: management-only permissions go only to the listed roles.
    ManagementOnly {
        /// The management roles.
        roles: Vec<String>,
    },
    /// [`NoEscalation`]: the actor only grants what they hold, unless they hold the bypass.
    NoEscalation {
        /// Permission that exempts its holder; `None` for no exemption.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bypass: Option<Bypass>,
    },
    /// [`Forbid`]: `permissions` are never granted to `subject`.
    Forbid {
        /// Who is barred.
        subject: SubjectMatcher,
        /// The permissions they may not receive.
        permissions: Vec<String>,
    },
    /// [`SeparationOfDuties`]: nobody accumulates two members of a set the catalog declares
    /// `mutually_exclusive`. `subjects` are the known subjects an added grant is also judged against.
    SeparationOfDuties {
        /// Known subjects an added grant is also judged against.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        subjects: Vec<Subject>,
    },
}

/// Reserve of [`InvariantSpec::NoLockout`]: the administrator role and the subjects that may receive it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct ReserveSpec {
    /// The administrator role assignment a refusal proposes.
    pub admin_role: RoleAssignment,
    /// Subjects that may receive it.
    pub subjects: Vec<Subject>,
}

impl InvariantSpec {
    /// Returns `governance` with the invariant this spec describes added.
    pub fn add_to(&self, governance: Governance) -> Governance {
        match self.clone() {
            InvariantSpec::CatalogConformance => governance.with(CatalogConformance),
            InvariantSpec::NoSelfManagement => governance.with(NoSelfManagement),
            InvariantSpec::RequirePermission { permission, resource } => {
                governance.with(RequirePermission::new(permission, resource))
            }
            InvariantSpec::NoLockout {
                permissions,
                members,
                resource,
                reserve,
            } => {
                let lockout = NoLockout::new(permissions, members, resource);
                governance.with(match reserve {
                    Some(r) => lockout.with_reserve(r.admin_role, r.subjects),
                    None => lockout,
                })
            }
            InvariantSpec::Prerequisites => governance.with(Prerequisites),
            InvariantSpec::NonDelegable { manager } => governance.with(NonDelegable::new(manager)),
            InvariantSpec::ManagementOnly { roles } => governance.with(ManagementOnly::new(roles)),
            InvariantSpec::NoEscalation { bypass } => {
                let invariant = NoEscalation::new();
                governance.with(match bypass {
                    Some(b) => invariant.bypass(b),
                    None => invariant,
                })
            }
            InvariantSpec::Forbid { subject, permissions } => governance.with(Forbid::new(subject, permissions)),
            InvariantSpec::SeparationOfDuties { subjects } => {
                governance.with(SeparationOfDuties::new().with_subjects(subjects))
            }
        }
    }
}

impl<'a> FromIterator<&'a InvariantSpec> for Governance {
    fn from_iter<I: IntoIterator<Item = &'a InvariantSpec>>(iter: I) -> Self {
        iter.into_iter().fold(Governance::new(), |g, spec| spec.add_to(g))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Context, Grant, Request, TargetSelector};

    const SPEC: &str = r#"{
        "catalog": {
            "targetKinds": ["project", "document"],
            "broadTargets": ["org"],
            "permissions": [
                {"key": "project.view", "targets": ["project"]},
                {"key": "project.delete", "targets": ["project"]},
                {"key": "document.view", "targets": ["project", "document"], "impliedBy": ["project.view"]}
            ]
        },
        "roles": [{"role": "admin", "inherits": ["member"]}],
        "relations": [
            {"kind": "project", "relation": "viewer",
             "rewrite": {"rewrite": "union", "of": [{"rewrite": "this"}, {"rewrite": "computed", "relation": "owner"}]}}
        ],
        "strategy": "deny_overrides",
        "overrides": [{"kind": "resource_owner", "attr": "owner", "except": ["project.delete"]}],
        "maxRelationDepth": 8
    }"#;

    #[test]
    fn builds_engine_from_json() {
        let spec: EngineSpec = serde_json::from_str(SPEC).unwrap();
        let engine = spec.build().unwrap();
        let grants = vec![Grant::allow(
            "g",
            SubjectMatcher::role("member"),
            "project.view",
            TargetSelector::kind("project"),
        )];
        let admin = Subject::user("a").with_role("admin");
        let doc = Resource::new("document", "d1").within("project", "p1");
        assert!(engine.check(&Context::new(&grants), &Request::new(&admin, "document.view", &doc)));

        let owned = Resource::new("project", "p1").with_attr("owner", "o");
        let owner = Subject::user("o");
        let none: Vec<Grant> = Vec::new();
        assert!(engine.check(&Context::new(&none), &Request::new(&owner, "project.view", &owned)));
        assert!(!engine.check(&Context::new(&none), &Request::new(&owner, "project.delete", &owned)));

        let back: EngineSpec = serde_json::from_str(&serde_json::to_string(&spec).unwrap()).unwrap();
        assert_eq!(back, spec);
    }

    #[cfg(feature = "audit")]
    #[test]
    fn policy_hash_is_canonical_stable_and_follows_the_policy() {
        let spec: EngineSpec = serde_json::from_str(SPEC).unwrap();
        // Same policy written with the keys in another order and other whitespace: same hash.
        let reordered: EngineSpec = serde_json::from_str(
            r#"{"maxRelationDepth":8,"overrides":[{"except":["project.delete"],"attr":"owner","kind":"resource_owner"}],
            "strategy":"deny_overrides","relations":[{"rewrite":{"of":[{"rewrite":"this"},{"relation":"owner","rewrite":"computed"}],"rewrite":"union"},"relation":"viewer","kind":"project"}],
            "roles":[{"inherits":["member"],"role":"admin"}],
            "catalog":{"permissions":[{"targets":["project"],"key":"project.view"},{"key":"project.delete","targets":["project"]},{"impliedBy":["project.view"],"targets":["project","document"],"key":"document.view"}],
            "broadTargets":["org"],"targetKinds":["project","document"]}}"#,
        )
        .unwrap();
        assert_eq!(spec.policy_hash(), reordered.policy_hash());
        assert_eq!(spec.policy_hash().len(), 64);
        // Pinned: a change here is a change of the documented hash definition.
        assert_eq!(
            spec.policy_hash(),
            "4815476502acd3f4381471414b02f889ad8af4c1e03690f7363d6c58ea520849"
        );
        let mut changed = spec.clone();
        changed.strategy = StrategySpec::PermitOverrides;
        assert_ne!(spec.policy_hash(), changed.policy_hash());
        let mut changed = spec.clone();
        changed.roles[0].inherits.push("viewer".into());
        assert_ne!(spec.policy_hash(), changed.policy_hash());
    }

    #[cfg(feature = "audit")]
    #[test]
    fn stamped_engine_puts_hash_and_version_on_decisions_and_the_default_does_not() {
        let spec: EngineSpec = serde_json::from_str(SPEC).unwrap();
        let grants = vec![Grant::allow(
            "g",
            SubjectMatcher::role("member"),
            "project.view",
            TargetSelector::kind("project"),
        )];
        let member = Subject::user("a").with_role("member");
        let project = Resource::new("project", "p1");
        let ctx = Context::new(&grants);
        let plain = spec
            .build()
            .unwrap()
            .decide(&ctx, &Request::new(&member, "project.view", &project));
        assert_eq!((plain.policy_hash, plain.policy_version), (None, None));

        let engine = spec.stamped_builder(Some("2026.11")).unwrap().build().unwrap();
        for permission in ["project.view", "project.delete", "nope"] {
            let decision = engine.decide(&ctx, &Request::new(&member, permission, &project));
            assert_eq!(decision.policy_hash.as_deref(), Some(spec.policy_hash().as_str()));
            assert_eq!(decision.policy_version.as_deref(), Some("2026.11"));
        }
        let without_version = spec.stamped_builder(None).unwrap().build().unwrap();
        let decision = without_version.decide(&ctx, &Request::new(&member, "project.view", &project));
        assert_eq!(decision.policy_version, None);
        assert!(decision.policy_hash.is_some());
    }

    #[test]
    fn invariants_from_json() {
        let specs: Vec<InvariantSpec> = serde_json::from_str(
            r#"[{"kind": "catalog_conformance"}, {"kind": "forbid", "subject": {"kind": "any"}, "permissions": ["project.delete"]}]"#,
        )
        .unwrap();
        let governance: Governance = specs.iter().collect();
        assert_eq!(governance.len(), 2);
    }
}
