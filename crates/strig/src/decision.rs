use serde::{Deserialize, Serialize};

use crate::grant::Effect;
use crate::resource::Resource;
use crate::subject::Subject;

/// Question put to the engine: can `subject` `permission` on `resource`?
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct Request<'a> {
    pub subject: &'a Subject,
    pub permission: &'a str,
    pub resource: &'a Resource,
    /// The field of the resource the question is about; `None` asks about the resource as a whole.
    pub field: Option<&'a str>,
}

impl<'a> Request<'a> {
    pub fn new(subject: &'a Subject, permission: &'a str, resource: &'a Resource) -> Self {
        Self {
            subject,
            permission,
            resource,
            field: None,
        }
    }

    /// Asks about one field of the resource (see [`crate::field`]).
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
    Override { name: String },
    /// A grant decided, chosen by the strategy.
    Grant {
        grant_id: String,
        permission: String,
        rank: usize,
        strategy: String,
    },
    /// No grant applied: default-deny.
    NoApplicableGrant,
    /// The requested permission is not in the catalog.
    UnknownPermission,
    /// The permission would be allowed, but a prerequisite (`depends_on`) is not allowed on the
    /// same resource.
    MissingPrerequisite { permission: String, prerequisite: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Decision {
    pub effect: Effect,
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
