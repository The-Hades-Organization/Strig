//! The policy as the language sees it: the real types of the crate gathered in one value, the
//! comments of the source (`notes`) and the source positions kept on the side.

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::{
    CatalogExport, Condition, EngineSpec, Grant, InvariantSpec, OverrideSpec, RelationSpec, RoleSpec, StrategySpec,
    Subject, Tuple,
};

use super::error::Location;

/// The syntax a source is written in. Every file declares it on its first line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Language {
    /// Braced blocks of `field = value` lines.
    Blocks,
    /// One rule per line.
    Rules,
    /// Policy grouped by who acts.
    Actors,
}

impl Language {
    /// The word that declares the syntax.
    pub const fn name(self) -> &'static str {
        match self {
            Language::Blocks => "blocks",
            Language::Rules => "rules",
            Language::Actors => "actors",
        }
    }
}

impl fmt::Display for Language {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for Language {
    type Err = ();

    fn from_str(text: &str) -> Result<Self, ()> {
        match text {
            "blocks" => Ok(Language::Blocks),
            "rules" => Ok(Language::Rules),
            "actors" => Ok(Language::Actors),
            _ => Err(()),
        }
    }
}

/// Where a comment sits relative to the element it is anchored to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Placement {
    /// On the lines right above the element.
    Before,
    /// On the lines right below the element.
    After,
    /// On the same line as the element: the one comment on the line that opens it.
    Inline,
    /// Inside the element, past its first line: a second comment on the line that opens it, one on
    /// the line of a field of it, or lines indented under it. Comments of one element keep their
    /// order, and the field they sat on (see [`NoteOrigin::field`]) is only a hint.
    Inside,
}

/// The element a comment is attached to and its side. The element is named by its id (see [`ids`]),
/// never by a field of it, so every syntax gives the same anchor to the same comment.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[non_exhaustive]
pub struct NoteAnchor {
    /// Id of the element, as built by the functions of [`ids`] (`grant:g1`, `permission:org.read`).
    pub element: String,
    /// Which side of the element the comment sits on.
    pub placement: Placement,
}

impl NoteAnchor {
    /// An anchor on `element` (an id from [`ids`]) at `placement`.
    pub fn new(element: impl Into<String>, placement: Placement) -> Self {
        Self {
            element: element.into(),
            placement,
        }
    }
}

/// Where a comment was read: kept for messages, never compared by [`Policy::equivalent`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct NoteOrigin {
    /// The name of the source, as given to [`parse`](crate::dsl::parse).
    pub file: String,
    /// The syntax the source was written in.
    pub language: Language,
    /// Line of the comment, 1-based.
    pub line: u32,
    /// Column of the comment, 1-based, counted in characters.
    pub column: u32,
    /// The field of the element the comment was written next to (`when`, `label`), if it was
    /// next to one: a hint for the printer to put it back in the same place. The anchor does not
    /// carry it, so a syntax with no such field anchors the comment on the same element.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
}

impl NoteOrigin {
    /// The origin of a comment at `line` and `column` of `file`, with no field.
    pub fn new(file: impl Into<String>, language: Language, line: u32, column: u32) -> Self {
        Self {
            file: file.into(),
            language,
            line,
            column,
            field: None,
        }
    }

    /// Records the field of the element the comment was written next to.
    #[must_use]
    pub fn with_field(mut self, field: impl Into<String>) -> Self {
        self.field = Some(field.into());
        self
    }
}

/// A comment of the source, kept so the text can be rebuilt from the JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Note {
    /// The text of the comment, without the comment marker.
    pub text: String,
    /// The element the comment belongs to and its side.
    pub anchor: NoteAnchor,
    /// Where it was read; ignored by [`Policy::equivalent`].
    pub origin: NoteOrigin,
}

impl Note {
    /// A comment with `text`, attached at `anchor` and read at `origin`.
    pub fn new(text: impl Into<String>, anchor: NoteAnchor, origin: NoteOrigin) -> Self {
        Self {
            text: text.into(),
            anchor,
            origin,
        }
    }
}

/// A whole policy: the engine spec, the facts and rules around it, and the notes. It serializes to
/// the canonical JSON, the same for every syntax.
///
/// [`dsl::parse`](crate::dsl::parse) produces one; [`Policy::engine_spec`] gives the part the engine
/// is built from, and the grants, subjects and tuples are the data a decision runs over.
///
/// # Examples
///
/// ```
/// use strig::dsl::parse;
/// use strig::{Context, Request, Resource, Subject};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let source = "language blocks
///
/// target_kinds = [project]
///
/// permission project.view {
///   targets = [project]
/// }
///
/// role member {
/// }
///
/// grant g1 {
///   effect = allow
///   subject = role member
///   permission = project.view
///   target = project
/// }
/// ";
/// let policy = parse("policy.strig", source)?.policy;
/// let engine = policy.engine_spec().build()?;
///
/// let ana = Subject::user("ana").with_role("member");
/// let project = Resource::new("project", "p1");
/// let ctx = Context::new(&policy.grants);
/// assert!(engine.check(&ctx, &Request::new(&ana, "project.view", &project)));
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[non_exhaustive]
pub struct Policy {
    /// Permissions, target kinds and separation-of-duties rules.
    pub catalog: CatalogExport,
    /// Roles and what each inherits.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<RoleSpec>,
    /// `Some` only when the source has a `relation` block, as in [`EngineSpec`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relations: Option<Vec<RelationSpec>>,
    /// How the deciding grant is picked among the applicable ones.
    #[serde(default)]
    pub strategy: StrategySpec,
    /// Overrides that apply before grants (resource owner, permission holder).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub overrides: Vec<OverrideSpec>,
    /// Depth limit of a relation check; `None` keeps the engine default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_relation_depth: Option<usize>,
    /// Subjects declared in the source, with their roles and attributes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub subjects: Vec<Subject>,
    /// The grants. They are data for a [`Context`](crate::Context), not part of the engine.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub grants: Vec<Grant>,
    /// Relation tuples declared in the source.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tuples: Vec<Tuple>,
    /// Rules a change to the grants must keep, as governance enforces them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub invariants: Vec<InvariantSpec>,
    /// The comments of the source, kept so the text can be printed back.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<Note>,
}

/// The `schema` a document gets when a condition names a time zone.
const ZONES_SCHEMA: u32 = 3;

/// The `schema` a document gets when a grant or a permission names fields.
const FIELDS_SCHEMA: u32 = 4;

/// The `schema` a document gets when it declares separation of duties.
const SEPARATION_SCHEMA: u32 = 5;

impl Policy {
    /// The engine part of the policy, ready for [`EngineSpec::builder`].
    pub fn engine_spec(&self) -> EngineSpec {
        EngineSpec {
            catalog: self.catalog.clone(),
            roles: self.roles.clone(),
            relations: self.relations.clone(),
            strategy: self.strategy,
            overrides: self.overrides.clone(),
            max_relation_depth: self.max_relation_depth,
        }
    }

    /// The canonical JSON of the policy.
    ///
    /// A policy that names a time zone in some condition starts with `"schema": 3`, so that a reader
    /// of schema 2 refuses it instead of ignoring the zone. One that names fields in a grant or a
    /// permission starts with `"schema": 4`, so that an older reader refuses it instead of reading a
    /// field-restricted grant as a whole-resource one. One that declares separation of duties starts
    /// with `"schema": 5`. Any other policy carries no `schema`.
    ///
    /// # Errors
    ///
    /// [`serde_json::Error`] when serialization fails.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        let json = serde_json::to_string_pretty(self)?;
        let needs_zones = self
            .grants
            .iter()
            .any(|grant| grant.condition.as_ref().is_some_and(Condition::uses_tz));
        let needs_fields = self.grants.iter().any(|grant| !grant.fields.is_empty())
            || self.catalog.permissions.iter().any(|def| !def.fields.is_empty());
        let needs_separation = !self.catalog.mutually_exclusive.is_empty()
            || !self.catalog.conflicting_actions.is_empty()
            || self
                .invariants
                .iter()
                .any(|spec| matches!(spec, InvariantSpec::SeparationOfDuties { .. }));
        let schema = if needs_separation {
            SEPARATION_SCHEMA
        } else if needs_fields {
            FIELDS_SCHEMA
        } else {
            ZONES_SCHEMA
        };
        Ok(match json.strip_prefix("{\n") {
            Some(rest) if needs_zones || needs_fields || needs_separation => {
                format!("{{\n  \"schema\": {schema},\n{rest}")
            }
            _ => json,
        })
    }

    /// Reads the canonical JSON, with or without `schema`; a `schema` above what this reader knows
    /// is an error. It does not validate: call [`Policy::validate`].
    ///
    /// # Errors
    ///
    /// [`serde_json::Error`] when the text is not JSON, has an unknown field, does not fit the policy
    /// shape, or carries a `schema` newer than [`DSL_SCHEMA`](crate::dsl::DSL_SCHEMA).
    pub fn from_json(json: &str) -> Result<Self, serde_json::Error> {
        use serde::de::Error as _;
        let mut document: serde_json::Value = serde_json::from_str(json)?;
        if let Some(schema) = document.as_object_mut().and_then(|fields| fields.remove("schema")) {
            let known = u64::from(crate::dsl::__macro_support::DSL_SCHEMA);
            match schema.as_u64() {
                Some(found) if found <= known => {}
                _ => {
                    return Err(serde_json::Error::custom(format!(
                        "unsupported policy schema {schema}; this reader knows up to {known}"
                    )));
                }
            }
        }
        serde_json::from_value(document)
    }

    /// True when both describe the same policy and carry the same comments on the same elements.
    /// The order of roles, subjects, tuples, relations and kinds does not count, and neither do
    /// the source positions of the notes.
    ///
    /// Comments on the same element and side keep their order: swapping two is a difference.
    pub fn equivalent(&self, other: &Policy) -> bool {
        self.clone().canonical().canonical_value() == other.clone().canonical().canonical_value()
    }

    /// The policy with every order that carries no meaning put in a fixed one.
    ///
    /// The kinds, the roles (and what each inherits), the relations, the subjects and the tuples are
    /// sorted, and the notes are grouped by anchor with the comments of one anchor in the order they
    /// were written. Every syntax reads into this order, so the same policy has the same JSON in all of them.
    #[must_use]
    pub fn canonical(mut self) -> Policy {
        self.catalog.target_kinds.sort();
        self.catalog.broad_targets.sort();
        self.roles.sort_by(|a, b| a.role.cmp(&b.role));
        for role in &mut self.roles {
            role.inherits.sort();
        }
        if let Some(relations) = &mut self.relations {
            relations.sort_by(|a, b| (&a.kind, &a.relation).cmp(&(&b.kind, &b.relation)));
        }
        self.subjects.sort_by_cached_key(json_key);
        self.tuples.sort_by_cached_key(json_key);
        // Stable: the notes of one anchor stay in the order they were written.
        self.notes.sort_by(|a, b| a.anchor.cmp(&b.anchor));
        self
    }

    /// The JSON value of the policy as it is, with the origin of the notes left out.
    pub(crate) fn canonical_value(&self) -> serde_json::Value {
        let mut value = serde_json::to_value(self).unwrap_or(serde_json::Value::Null);
        if let Some(notes) = value.get_mut("notes").and_then(serde_json::Value::as_array_mut) {
            for note in notes {
                if let Some(map) = note.as_object_mut() {
                    map.remove("origin");
                }
            }
        }
        value
    }
}

fn json_key<T: Serialize>(item: &T) -> String {
    serde_json::to_value(item).map(|v| v.to_string()).unwrap_or_default()
}

/// Element ids: the stable names notes are anchored with, and the keys of [`Origins`].
///
/// An id is a plain string: `permission:org.read`, `grant:g1`, `subject:user:ana/assign:editor`. A
/// field of an element is the element id, a slash and the field name (`grant:g1/when`).
pub mod ids {
    /// The `language` header.
    pub const LANGUAGE: &str = "language";
    /// The `target_kinds` list.
    pub const TARGET_KINDS: &str = "target_kinds";
    /// The `broad_targets` list.
    pub const BROAD_TARGETS: &str = "broad_targets";
    /// The `strategy` setting.
    pub const STRATEGY: &str = "strategy";
    /// The `max_depth` setting.
    pub const MAX_DEPTH: &str = "max_depth";
    /// The section that lists the tuples.
    pub const TUPLES: &str = "tuples";
    /// The section that lists the relations.
    pub const RELATIONS: &str = "relations";

    /// Id of the permission `key`: `permission:<key>`.
    pub fn permission(key: &str) -> String {
        format!("permission:{key}")
    }

    /// Id of the role `name`: `role:<name>`.
    pub fn role(name: &str) -> String {
        format!("role:{name}")
    }

    /// Id of a subject: `subject:<kind>:<id>`.
    pub fn subject(kind: &str, id: &str) -> String {
        format!("subject:{kind}:{id}")
    }

    /// Id of a role assignment under a subject id: `<subject>/assign:<role>`.
    pub fn assign(subject: &str, role: &str) -> String {
        format!("{subject}/assign:{role}")
    }

    /// Id of the grant `id`: `grant:<id>`.
    pub fn grant(id: &str) -> String {
        format!("grant:{id}")
    }

    /// Id of a relation: `relation:<kind>#<relation>`.
    pub fn relation(kind: &str, relation: &str) -> String {
        format!("relation:{kind}#{relation}")
    }

    /// Id of a tuple from its text (`object#relation@subject`): `tuple:<text>`.
    pub fn tuple(text: &str) -> String {
        format!("tuple:{text}")
    }

    /// Id of the resource-owner override on the attribute `attr`.
    pub fn override_owner(attr: &str) -> String {
        format!("override:resource_owner:{attr}")
    }

    /// Id of the permission-holder override for `permission`.
    pub fn override_holder(permission: &str) -> String {
        format!("override:permission_holder:{permission}")
    }

    /// A `mutually_exclusive` set or a `conflicting_actions` rule, by name.
    pub fn separation(name: &str) -> String {
        format!("separation:{name}")
    }

    /// Id of an invariant: `invariant:<kind>:<ordinal>`, where `ordinal` counts the invariants of
    /// that kind in the policy.
    pub fn invariant(kind: &str, ordinal: usize) -> String {
        format!("invariant:{kind}:{ordinal}")
    }

    /// Id of a field of an element: `<element>/<field>`.
    pub fn field(element: &str, field: &str) -> String {
        format!("{element}/{field}")
    }

    /// Splits an id into its element and the field under it, if any.
    ///
    /// `grant:g/when` is the element `grant:g` and the field `when`, while a role assignment
    /// (`subject:user:a/assign:r`) is an element of its own.
    pub fn split(id: &str) -> (&str, Option<&str>) {
        let mut from = 0;
        while let Some(slash) = id[from..].find('/') {
            let at = from + slash;
            let rest = &id[at + 1..];
            if rest.starts_with("assign:") {
                from = at + 1;
            } else {
                return (&id[..at], Some(rest));
            }
        }
        (id, None)
    }
}

/// Source positions by element id. Looking an id up falls back to its parent (the id without
/// the last `/segment`), so every element has a place to point at.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Origins(BTreeMap<String, Location>);

impl Origins {
    pub(crate) fn insert(&mut self, id: String, location: Location) {
        self.0.entry(id).or_insert(location);
    }

    pub(crate) fn rename_prefix(&mut self, from: &str, to: &str) {
        let below = format!("{from}/");
        let moved: Vec<String> = self
            .0
            .range::<str, _>((std::ops::Bound::Included(from), std::ops::Bound::Unbounded))
            .map(|(id, _)| id)
            .take_while(|id| id.starts_with(from))
            .filter(|id| id.as_str() == from || id.starts_with(&below))
            .cloned()
            .collect();
        for id in moved {
            if let Some(at) = self.0.remove(&id) {
                self.0.insert(format!("{to}{}", &id[from.len()..]), at);
            }
        }
    }

    /// The position of an element or, failing that, of the closest parent that has one.
    pub fn get(&self, id: &str) -> Option<&Location> {
        let mut current = id;
        loop {
            if let Some(found) = self.0.get(current) {
                return Some(found);
            }
            current = current.rsplit_once('/')?.0;
        }
    }

    /// The position exactly as recorded, with no fallback.
    pub fn exact(&self, id: &str) -> Option<&Location> {
        self.0.get(id)
    }

    /// Every recorded id and its position, ordered by id.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &Location)> {
        self.0.iter().map(|(id, at)| (id.as_str(), at))
    }
}
