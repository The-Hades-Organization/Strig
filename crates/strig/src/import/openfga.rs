//! OpenFGA: a model (the DSL or the JSON) and its tuples, read into a [`Policy`].
//!
//! Each type with relations becomes a target kind and each relation a [`RelationSpec`] whose
//! [`Rewrite`] is the OpenFGA userset rewrite (`This`, `Computed`, `TupleToUserset`, `Union`,
//! `Intersection`, `Exclusion`). Each relation also becomes a permission `<type>.<relation>` and
//! one grant that allows whoever has the relation, so `check(user, relation, object)` in OpenFGA is
//! `check(user, "<type>.<relation>", object)` here ([`OpenFgaImport::request`]). The tuples go to
//! `Policy::tuples`.
//!
//! OpenFGA conditions are translated from a subset of CEL (`==`, `!=`, `<`, `<=`, `>`, `>=`, `in`
//! over a list, `&&`, `||`, `!`, parentheses, and integer, float, string and boolean literals).
//! A tuple that carries a condition gets a [`TupleCaveat`]: a parameter the
//! tuple's `context` sets is read as `tuple.<name>` (stored with the tuple), any other parameter as
//! `env.<name>` (the request's context). Anything else in CEL (member access, method calls,
//! arithmetic, timestamps, durations, maps) is an error with its position, never a condition read
//! as weaker than the model's.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value as Json;

use super::csv::{self, column, line_number};
use super::{ImportError, Report, finish, key_segment, unique_id};
use crate::dsl::{Location, Policy};
use crate::rebac::WILDCARD;
use crate::{
    CatalogExport, Condition, Grant, ObjectRef, Operand, PermissionDef, RelationSpec, Resource, Rewrite, Subject,
    SubjectMatcher, TargetSelector, Tuple, TupleCaveat, TupleSubject, Value,
};

/// Names used in positions.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Options {
    /// Name of the model, in positions.
    pub model_file: String,
    /// Name of the tuples, in positions.
    pub tuples_file: String,
}

impl Options {
    /// Sets the name of the model shown in positions (`model.fga` by default).
    #[must_use]
    pub fn with_model_file(mut self, model_file: impl Into<String>) -> Self {
        self.model_file = model_file.into();
        self
    }

    /// Sets the name of the tuples shown in positions (`tuples` by default).
    #[must_use]
    pub fn with_tuples_file(mut self, tuples_file: impl Into<String>) -> Self {
        self.tuples_file = tuples_file.into();
        self
    }
}

impl Default for Options {
    fn default() -> Self {
        Self {
            model_file: "model.fga".to_string(),
            tuples_file: "tuples".to_string(),
        }
    }
}

/// An OpenFGA model and tuples, imported.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct OpenFgaImport {
    policy: Policy,
    report: Report,
    keys: BTreeMap<(String, String), String>,
}

impl OpenFgaImport {
    /// The policy: catalog, relations, grants and tuples.
    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    /// Takes the policy.
    pub fn into_policy(self) -> Policy {
        self.policy
    }

    /// What was converted and what was noted.
    pub fn report(&self) -> &Report {
        &self.report
    }

    /// The permission key of `relation` on `object_type`.
    pub fn permission(&self, object_type: &str, relation: &str) -> Option<&str> {
        self.keys
            .get(&(object_type.to_string(), relation.to_string()))
            .map(String::as_str)
    }

    /// The Strig request that answers an OpenFGA check.
    ///
    /// The check is `user`, `relation`, `object` (`user:anne`, `viewer`, `document:roadmap`), and the
    /// request is the subject, the permission key and the resource. `None` when `object` is not `type:id`, `user` is not an object (`type:id`) or the relation
    /// does not exist on the type.
    pub fn request(&self, user: &str, relation: &str, object: &str) -> Option<(Subject, String, Resource)> {
        let (kind, id) = object.split_once(':')?;
        let (user_kind, user_id) = user.split_once(':')?;
        let permission = self.permission(kind, relation)?.to_string();
        Some((
            Subject::of_kind(user_kind, user_id),
            permission,
            Resource::new(kind, id),
        ))
    }
}

/// Reads an OpenFGA model and tuples.
///
/// The model is the JSON when it starts with `{`, otherwise the DSL. The tuples are JSON (an array,
/// or an object with `tuples`, `tuple_keys` or `writes.tuple_keys`), CSV with the header of the
/// OpenFGA CLI (`user_type,user_id,user_relation,relation,object_type,object_id`), a YAML list of
/// `user`/`relation`/`object`, or one `object#relation@user` per line. An empty `tuples` text is accepted.
///
/// # Errors
/// [`ImportError`] when the model or a tuple is malformed or has no faithful translation (a
/// condition outside the supported CEL subset, a module, an operator mix without parentheses),
/// each with its position and reason.
///
/// # Examples
///
/// ```
/// use strig::import::openfga;
/// use strig::rebac::InMemoryTuples;
/// use strig::{Context, Request};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let model = "model\n  schema 1.1\n\ntype user\n\ntype document\n  relations\n    define viewer: [user]\n";
/// let imported = openfga::import(model, "document:roadmap#viewer@user:anne\n", &openfga::Options::default())?;
///
/// let policy = imported.policy();
/// let engine = policy.engine_spec().build()?;
/// let store: InMemoryTuples = policy.tuples.iter().cloned().collect();
/// let grants = policy.grants.clone();
/// let ctx = Context::new(&grants).with_tuples(&store);
///
/// let (subject, permission, resource) = imported
///     .request("user:anne", "viewer", "document:roadmap")
///     .ok_or("the model has no such relation")?;
/// assert!(engine.check(&ctx, &Request::new(&subject, &permission, &resource)));
/// # Ok(())
/// # }
/// ```
pub fn import(model: &str, tuples: &str, options: &Options) -> Result<OpenFgaImport, ImportError> {
    let mut report = Report::default();
    let mut conditions = Conditions::new();
    let parsed = if model.trim_start().starts_with('{') {
        json_model(model, options, &mut report, &mut conditions)
    } else {
        dsl_model(model, options, &mut report, &mut conditions)
    };
    let Some(types) = parsed else {
        return Err(ImportError { report });
    };
    for ty in &types {
        for relation in &ty.relations {
            for direct in relation.direct.iter().flatten() {
                if let Some(condition) = direct.condition.as_deref()
                    && !conditions.contains_key(condition)
                {
                    report.refuse(
                        relation.at.clone(),
                        format!(
                            "`{}#{}` accepts a type `with {condition}`, a condition the model does not declare",
                            ty.name, relation.name
                        ),
                        None,
                    );
                }
            }
        }
    }
    if report.failed() {
        return Err(ImportError { report });
    }
    let mut policy = Policy::default();
    let mut keys: BTreeMap<(String, String), String> = BTreeMap::new();
    let mut taken: BTreeMap<String, (String, String)> = BTreeMap::new();
    let mut ids = BTreeSet::new();
    let mut kinds = Vec::new();
    let mut permissions = Vec::new();
    let mut relations = Vec::new();
    let mut grants = Vec::new();
    for ty in &types {
        if ty.relations.is_empty() {
            continue;
        }
        kinds.push(ty.name.clone());
        for relation in &ty.relations {
            let key = format!("{}.{}", key_segment(&ty.name), key_segment(&relation.name));
            if let Some(other) = taken.get(&key) {
                report.refuse(
                    relation.at.clone(),
                    format!(
                        "`{}#{}` and `{}#{}` both become the permission `{key}`",
                        ty.name, relation.name, other.0, other.1
                    ),
                    Some("rename one of them: permission keys are lowercase letters, digits and `_`"),
                );
                continue;
            }
            taken.insert(key.clone(), (ty.name.clone(), relation.name.clone()));
            keys.insert((ty.name.clone(), relation.name.clone()), key.clone());
            permissions.push(PermissionDef::new(key.clone()).targets([ty.name.as_str()]));
            relations.push(RelationSpec {
                kind: ty.name.clone(),
                relation: relation.name.clone(),
                rewrite: relation.rewrite.clone(),
            });
            grants.push(Grant::allow(
                unique_id(&format!("{}_{}", ty.name, relation.name), &mut ids),
                SubjectMatcher::relation(relation.name.clone()),
                key,
                TargetSelector::kind(ty.name.clone()),
            ));
        }
    }
    report.converted(kinds.len(), "types with relations (target kinds)");
    report.converted(relations.len(), "relations (rewrites)");
    report.converted(permissions.len(), "permissions, one per relation");
    report.converted(grants.len(), "grants, one per relation");
    policy.catalog = CatalogExport {
        target_kinds: kinds,
        broad_targets: Vec::new(),
        permissions,
        ..CatalogExport::default()
    };
    policy.relations = Some(relations);
    policy.grants = grants;
    let defined: BTreeMap<(String, String), Option<Vec<Direct>>> = types
        .iter()
        .flat_map(|ty| {
            ty.relations
                .iter()
                .filter(|r| keys.contains_key(&(ty.name.clone(), r.name.clone())))
                .map(|r| ((ty.name.clone(), r.name.clone()), r.direct.clone()))
        })
        .collect();
    policy.tuples = read_tuples(tuples, options, &defined, &conditions, &mut report);
    report.converted(conditions.len(), "conditions (CEL, one per tuple that carries one)");
    report.converted(policy.tuples.len(), "tuples");
    if report.failed() {
        return Err(ImportError { report });
    }
    let policy = policy.canonical();
    finish(&policy, &mut report);
    if report.failed() {
        return Err(ImportError { report });
    }
    Ok(OpenFgaImport { policy, report, keys })
}

#[derive(Debug, Clone)]
struct TypeDef {
    name: String,
    relations: Vec<RelationDef>,
}

#[derive(Debug, Clone)]
struct RelationDef {
    name: String,
    rewrite: Rewrite,
    at: Option<Location>,
    /// The direct types the relation admits (`[user, group#member, user:*]`); `None` when the model
    /// carries no such list, in which case a tuple is not checked against it.
    direct: Option<Vec<Direct>>,
}

/// One entry of a relation's list of directly related types.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Direct {
    kind: String,
    /// `group#member`: the userset relation, or `None` for a plain object.
    relation: Option<String>,
    /// `user:*`.
    wildcard: bool,
    /// `user with condition`: the condition a tuple for this entry must carry.
    condition: Option<String>,
}

impl Direct {
    fn parse(entry: &str) -> Option<Self> {
        let (entry, condition) = match entry.split_once(" with ") {
            Some((entry, condition)) => (entry.trim(), Some(condition.trim().to_string())),
            None => (entry.trim(), None),
        };
        if let Some(kind) = entry.strip_suffix(":*") {
            return (!kind.is_empty()).then(|| Self {
                kind: kind.to_string(),
                relation: None,
                wildcard: true,
                condition,
            });
        }
        let (kind, relation) = match entry.split_once('#') {
            Some((kind, relation)) => (kind, Some(relation.to_string())),
            None => (entry, None),
        };
        (!kind.is_empty()).then(|| Self {
            kind: kind.to_string(),
            relation,
            wildcard: false,
            condition,
        })
    }

    /// Does the tuple user `user` (`type:id`, `type:*` or `type:id#relation`), carrying the condition
    /// `condition`, fit this entry?
    fn admits(&self, user: &TupleSubject, condition: Option<&str>) -> bool {
        if self.condition.as_deref() != condition {
            return false;
        }
        match user {
            TupleSubject::Object(o) if o.id == WILDCARD => {
                self.wildcard && self.relation.is_none() && o.kind == self.kind
            }
            TupleSubject::Object(o) => !self.wildcard && self.relation.is_none() && o.kind == self.kind,
            TupleSubject::Userset(o, relation) => {
                !self.wildcard && self.relation.as_deref() == Some(relation.as_str()) && o.kind == self.kind
            }
        }
    }
}

#[derive(Debug, Clone)]
enum Expr {
    This,
    Computed(String),
    FromParent { tupleset: String, computed: String },
    Union(Vec<Expr>),
    Intersection(Vec<Expr>),
    Difference(Box<Expr>, Box<Expr>),
}

impl Expr {
    fn lower(&self) -> Rewrite {
        match self {
            Expr::This => Rewrite::This,
            Expr::Computed(relation) => Rewrite::computed(relation.clone()),
            Expr::FromParent { tupleset, computed } => Rewrite::from_parent(tupleset.clone(), computed.clone()),
            Expr::Union(of) => Rewrite::union(of.iter().map(Expr::lower)),
            Expr::Intersection(of) => Rewrite::intersection(of.iter().map(Expr::lower)),
            Expr::Difference(base, subtract) => Rewrite::exclusion(base.lower(), subtract.lower()),
        }
    }
}

struct Parser {
    chars: Vec<char>,
    at: usize,
    base: usize,
    direct: Vec<Direct>,
}

type Failure = (u32, String);

impl Parser {
    fn col(&self) -> u32 {
        column(self.at + self.base)
    }

    fn fail<T>(&self, message: impl Into<String>) -> Result<T, Failure> {
        Err((self.col(), message.into()))
    }

    fn skip(&mut self) {
        while self.chars.get(self.at).is_some_and(|c| c.is_whitespace()) {
            self.at += 1;
        }
    }

    fn peek(&mut self) -> Option<char> {
        self.skip();
        self.chars.get(self.at).copied()
    }

    fn word(&mut self) -> Option<String> {
        self.skip();
        let start = self.at;
        while self
            .chars
            .get(self.at)
            .is_some_and(|c| !c.is_whitespace() && !matches!(c, '(' | ')' | '[' | ']' | ','))
        {
            self.at += 1;
        }
        (self.at > start).then(|| self.chars[start..self.at].iter().collect())
    }

    fn peek_word(&mut self) -> Option<String> {
        let saved = self.at;
        let word = self.word();
        self.at = saved;
        word
    }

    fn expr(&mut self) -> Result<Expr, Failure> {
        let first = self.primary()?;
        match self.peek_word().as_deref() {
            Some("or") => {
                let mut of = vec![first];
                while self.peek_word().as_deref() == Some("or") {
                    self.word();
                    of.push(self.primary()?);
                }
                self.no_mix()?;
                Ok(Expr::Union(of))
            }
            Some("and") => {
                let mut of = vec![first];
                while self.peek_word().as_deref() == Some("and") {
                    self.word();
                    of.push(self.primary()?);
                }
                self.no_mix()?;
                Ok(Expr::Intersection(of))
            }
            Some("but") => {
                self.word();
                if self.word().as_deref() != Some("not") {
                    return self.fail("expected `not` after `but`");
                }
                let subtract = self.primary()?;
                self.no_mix()?;
                Ok(Expr::Difference(Box::new(first), Box::new(subtract)))
            }
            _ => Ok(first),
        }
    }

    fn no_mix(&mut self) -> Result<(), Failure> {
        match self.peek_word().as_deref() {
            Some("or" | "and" | "but") => {
                self.fail("`or`, `and` and `but not` do not mix without parentheses: group them with `( )`")
            }
            _ => Ok(()),
        }
    }

    fn primary(&mut self) -> Result<Expr, Failure> {
        match self.peek() {
            Some('(') => {
                self.at += 1;
                let inner = self.expr()?;
                if self.peek() != Some(')') {
                    return self.fail("expected `)`");
                }
                self.at += 1;
                Ok(inner)
            }
            Some('[') => {
                let open = self.col();
                self.at += 1;
                let start = self.at;
                while self.chars.get(self.at).is_some_and(|c| *c != ']') {
                    self.at += 1;
                }
                if self.chars.get(self.at).is_none() {
                    return Err((open, "the list of types is never closed".to_string()));
                }
                let inside: String = self.chars[start..self.at].iter().collect();
                self.at += 1;
                for entry in inside.split(',') {
                    let entry = entry.trim();
                    self.direct.extend(Direct::parse(entry));
                }
                Ok(Expr::This)
            }
            Some(_) => {
                let Some(name) = self.word() else {
                    return self.fail("expected a relation");
                };
                if self.peek_word().as_deref() == Some("from") {
                    self.word();
                    let Some(parent) = self.word() else {
                        return self.fail("expected the relation that points to the parent after `from`");
                    };
                    return Ok(Expr::FromParent {
                        tupleset: parent,
                        computed: name,
                    });
                }
                Ok(Expr::Computed(name))
            }
            None => self.fail("the definition is empty"),
        }
    }
}

fn strip_comment(line: &str) -> &str {
    let mut previous_space = true;
    for (at, c) in line.char_indices() {
        if c == '#' && previous_space {
            return &line[..at];
        }
        previous_space = c.is_whitespace();
    }
    line
}

type Conditions = BTreeMap<String, ConditionDef>;

/// A `condition` block being read: its text so far, the brace depth and where it started.
struct OpenCondition {
    text: String,
    depth: usize,
    opened: bool,
    at: Location,
}

fn dsl_model(text: &str, options: &Options, report: &mut Report, conditions: &mut Conditions) -> Option<Vec<TypeDef>> {
    let file = options.model_file.as_str();
    let mut types: Vec<TypeDef> = Vec::new();
    let mut seen_types = BTreeSet::new();
    let mut in_relations = false;
    let mut open_condition: Option<OpenCondition> = None;
    let mut found_any = false;
    for (index, raw) in text.lines().enumerate() {
        let line = line_number(index);
        let body = strip_comment(raw);
        let trimmed = body.trim();
        if trimmed.is_empty() {
            continue;
        }
        let lead = body.chars().take_while(|c| c.is_whitespace()).count();
        let here = |col: usize| Location::new(file, line, column(col), 1);
        if let Some(open) = open_condition.as_mut() {
            open.text.push('\n');
            open.text.push_str(trimmed);
            open.opened |= trimmed.contains('{');
            open.depth = (open.depth + trimmed.matches('{').count()).saturating_sub(trimmed.matches('}').count());
            if open.opened && open.depth == 0 {
                let done = open_condition.take().expect("a condition is open");
                add_dsl_condition(&done, conditions, report);
            }
            continue;
        }
        let mut words = trimmed.split_whitespace();
        match words.next() {
            Some("model") => {}
            Some("schema") => {
                if words.next().is_some_and(|v| v != "1.1") {
                    report.refuse(
                        Some(here(lead)),
                        "only the schema 1.1 is read",
                        Some("migrate the model to 1.1 with the OpenFGA CLI"),
                    );
                }
            }
            Some("module" | "extend") => report.refuse(
                Some(here(lead)),
                "modules (`module`, `extend type`) are not read",
                Some("flatten the model into one file first (`fga model transform`)"),
            ),
            Some("condition") => {
                let open = OpenCondition {
                    text: trimmed.to_string(),
                    depth: trimmed
                        .matches('{')
                        .count()
                        .saturating_sub(trimmed.matches('}').count()),
                    opened: trimmed.contains('{'),
                    at: here(lead),
                };
                if open.opened && open.depth == 0 {
                    add_dsl_condition(&open, conditions, report);
                } else {
                    open_condition = Some(open);
                }
            }
            Some("type") => {
                let Some(name) = words.next() else {
                    report.refuse(Some(here(lead)), "a `type` needs a name", None);
                    continue;
                };
                if !seen_types.insert(name.to_string()) {
                    report.refuse(
                        Some(here(lead + 5)),
                        format!("the type `{name}` is declared twice"),
                        None,
                    );
                }
                in_relations = false;
                found_any = true;
                types.push(TypeDef {
                    name: name.to_string(),
                    relations: Vec::new(),
                });
            }
            Some("relations") => in_relations = true,
            Some("define") if in_relations && !types.is_empty() => {
                let Some(colon) = trimmed.find(':') else {
                    report.refuse(Some(here(lead)), "a `define` needs `name: definition`", None);
                    continue;
                };
                let name = trimmed["define".len()..colon].trim().to_string();
                let rest_start = lead + colon + 1;
                let mut parser = Parser {
                    chars: body.chars().skip(rest_start).collect(),
                    at: 0,
                    base: rest_start,
                    direct: Vec::new(),
                };
                let outcome = parser.expr().and_then(|expr| {
                    parser.skip();
                    if parser.at < parser.chars.len() {
                        parser.fail("unexpected text after the definition")
                    } else {
                        Ok(expr)
                    }
                });
                match outcome {
                    Ok(expr) => {
                        let ty = types.last_mut().expect("a type is open");
                        if ty.relations.iter().any(|r| r.name == name) {
                            report.refuse(
                                Some(here(lead)),
                                format!("the relation `{name}` is declared twice in `{}`", ty.name),
                                None,
                            );
                        } else {
                            ty.relations.push(RelationDef {
                                name,
                                rewrite: expr.lower(),
                                at: Some(here(lead)),
                                direct: Some(std::mem::take(&mut parser.direct)),
                            });
                        }
                    }
                    Err((col, message)) => report.refuse(
                        Some(Location::new(file, line, col, 1)),
                        format!("`{name}`: {message}"),
                        None,
                    ),
                }
            }
            Some(other) => report.refuse(
                Some(here(lead)),
                format!("unexpected `{other}`"),
                Some("expected `model`, `schema`, `type`, `relations`, `define` or `condition`"),
            ),
            None => {}
        }
    }
    if let Some(open) = open_condition {
        report.refuse(Some(open.at), "the condition block is never closed", None);
    }
    if !found_any && !report.failed() {
        report.refuse(
            Some(Location::new(file, 1, 1, 1)),
            "the model declares no type",
            Some("an OpenFGA model starts with `model`, `schema 1.1` and then `type` blocks"),
        );
    }
    (!report.failed()).then_some(types)
}

fn pick<'a>(value: &'a Json, names: &[&str]) -> Option<&'a Json> {
    names.iter().find_map(|name| value.get(name))
}

fn json_expr(value: &Json, path: &str, report: &mut Report, file: &str) -> Option<Rewrite> {
    let at = || Some(Location::new(file, 1, 1, 1));
    let object = value.as_object()?;
    let Some((kind, body)) = object.iter().next().filter(|_| object.len() == 1) else {
        report.refuse(at(), format!("{path}: a userset has exactly one operator"), None);
        return None;
    };
    let children = |body: &Json, report: &mut Report| -> Option<Vec<Rewrite>> {
        let list = pick(body, &["child"]).and_then(Json::as_array);
        let Some(list) = list else {
            report.refuse(at(), format!("{path}: `{kind}` has no `child` list"), None);
            return None;
        };
        let parts: Vec<Option<Rewrite>> = list.iter().map(|c| json_expr(c, path, report, file)).collect();
        parts.into_iter().collect()
    };
    match kind.as_str() {
        "this" => Some(Rewrite::This),
        "computedUserset" | "computed_userset" => {
            let relation = pick(body, &["relation"]).and_then(Json::as_str);
            if let Some(relation) = relation {
                Some(Rewrite::computed(relation))
            } else {
                report.refuse(at(), format!("{path}: `computedUserset` has no `relation`"), None);
                None
            }
        }
        "tupleToUserset" | "tuple_to_userset" => {
            let tupleset = pick(body, &["tupleset"])
                .and_then(|t| pick(t, &["relation"]))
                .and_then(Json::as_str);
            let computed = pick(body, &["computedUserset", "computed_userset"])
                .and_then(|t| pick(t, &["relation"]))
                .and_then(Json::as_str);
            if let (Some(tupleset), Some(computed)) = (tupleset, computed) {
                Some(Rewrite::from_parent(tupleset, computed))
            } else {
                report.refuse(
                    at(),
                    format!("{path}: `tupleToUserset` needs a `tupleset` and a `computedUserset` relation"),
                    None,
                );
                None
            }
        }
        "union" => children(body, report).map(Rewrite::union),
        "intersection" => children(body, report).map(Rewrite::intersection),
        "difference" => {
            let base = pick(body, &["base"]).and_then(|b| json_expr(b, path, report, file));
            let subtract = pick(body, &["subtract"]).and_then(|b| json_expr(b, path, report, file));
            match (base, subtract) {
                (Some(base), Some(subtract)) => Some(Rewrite::exclusion(base, subtract)),
                _ => None,
            }
        }
        other => {
            report.refuse(at(), format!("{path}: unknown operator `{other}`"), None);
            None
        }
    }
}

fn json_model(text: &str, options: &Options, report: &mut Report, conditions: &mut Conditions) -> Option<Vec<TypeDef>> {
    let file = options.model_file.as_str();
    let at = |line: u32, col: u32| Some(Location::new(file, line, col, 1));
    let document: Json = match serde_json::from_str(text) {
        Ok(found) => found,
        Err(err) => {
            report.refuse(
                at(
                    u32::try_from(err.line()).unwrap_or(1),
                    u32::try_from(err.column()).unwrap_or(1),
                ),
                format!("the model is not valid JSON: {err}"),
                None,
            );
            return None;
        }
    };
    if let Some(version) = pick(&document, &["schema_version", "schemaVersion"]).and_then(Json::as_str)
        && version != "1.1"
    {
        report.refuse(at(1, 1), "only the schema 1.1 is read", None);
    }
    if let Some(declared) = document.get("conditions").and_then(Json::as_object) {
        for (name, body) in declared {
            let expression = body.get("expression").and_then(Json::as_str);
            let params: Vec<String> = body
                .get("parameters")
                .and_then(Json::as_object)
                .map(|p| p.keys().cloned().collect())
                .unwrap_or_default();
            match expression {
                Some(expression) => match ConditionDef::parse(params, expression) {
                    Ok(def) => {
                        conditions.insert(name.clone(), def);
                    }
                    Err(message) => report.refuse(at(1, 1), format!("the condition `{name}`: {message}"), None),
                },
                None => report.refuse(at(1, 1), format!("the condition `{name}` has no `expression`"), None),
            }
        }
    }
    let Some(definitions) = pick(&document, &["type_definitions", "typeDefinitions"]).and_then(Json::as_array) else {
        report.refuse(at(1, 1), "the model has no `type_definitions`", None);
        return None;
    };
    let mut types = Vec::new();
    for definition in definitions {
        let Some(name) = definition.get("type").and_then(Json::as_str) else {
            report.refuse(at(1, 1), "a type definition has no `type`", None);
            continue;
        };
        let metadata = definition.get("metadata").and_then(|m| m.get("relations"));
        let mut relations = Vec::new();
        if let Some(map) = definition.get("relations").and_then(Json::as_object) {
            for (relation, userset) in map {
                let path = format!("type `{name}`, relation `{relation}`");
                let mut direct = None;
                if let Some(entries) = metadata
                    .and_then(|m| m.get(relation))
                    .and_then(|m| pick(m, &["directly_related_user_types", "directlyRelatedUserTypes"]))
                    .and_then(Json::as_array)
                {
                    let mut listed = Vec::new();
                    for entry in entries {
                        if let Some(kind) = entry.get("type").and_then(Json::as_str) {
                            listed.push(Direct {
                                kind: kind.to_string(),
                                relation: entry.get("relation").and_then(Json::as_str).map(str::to_string),
                                wildcard: entry.get("wildcard").is_some(),
                                condition: entry
                                    .get("condition")
                                    .and_then(Json::as_str)
                                    .filter(|c| !c.is_empty())
                                    .map(str::to_string),
                            });
                        }
                    }
                    direct = Some(listed);
                }
                if let Some(rewrite) = json_expr(userset, &path, report, file) {
                    relations.push(RelationDef {
                        name: relation.clone(),
                        rewrite,
                        at: at(1, 1),
                        direct,
                    });
                }
            }
        }
        types.push(TypeDef {
            name: name.to_string(),
            relations,
        });
    }
    (!report.failed()).then_some(types)
}

#[derive(Debug)]
struct RawTuple {
    user: String,
    relation: String,
    object: String,
    condition: Option<RawCondition>,
    at: Location,
}

/// The condition a tuple carries: its name and the values it stores for the parameters.
#[derive(Debug)]
struct RawCondition {
    name: String,
    context: serde_json::Map<String, Json>,
}

fn read_tuples(
    text: &str,
    options: &Options,
    defined: &BTreeMap<(String, String), Option<Vec<Direct>>>,
    conditions: &Conditions,
    report: &mut Report,
) -> Vec<Tuple> {
    let file = options.tuples_file.as_str();
    let raw = raw_tuples(text, file, report);
    let mut out: Vec<Tuple> = Vec::new();
    // A tuple is its object, relation and subject: the last one written replaces the caveat.
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    for item in raw {
        let Some(object) = object_ref(&item.object) else {
            report.refuse(
                Some(item.at.clone()),
                format!("`{}` is not an object (`type:id`)", item.object),
                None,
            );
            continue;
        };
        let Some(admitted) = defined.get(&(object.kind.clone(), item.relation.clone())) else {
            report.refuse(
                Some(item.at.clone()),
                format!(
                    "the model has no relation `{}` on the type `{}`",
                    item.relation, object.kind
                ),
                None,
            );
            continue;
        };
        let subject = match item.user.split_once('#') {
            Some((set, relation)) => object_ref(set).map(|set| TupleSubject::Userset(set, relation.to_string())),
            None => object_ref(&item.user).map(TupleSubject::Object),
        };
        let Some(subject) = subject else {
            report.refuse(
                Some(item.at.clone()),
                format!(
                    "`{}` is not a user (`type:id`, `type:*` or `type:id#relation`)",
                    item.user
                ),
                None,
            );
            continue;
        };
        let caveat = match &item.condition {
            None => TupleCaveat::default(),
            Some(condition) => {
                let Some(def) = conditions.get(&condition.name) else {
                    report.refuse(
                        Some(item.at.clone()),
                        format!(
                            "the tuple `{}#{}@{}` carries the condition `{}`, which the model does not declare",
                            item.object, item.relation, item.user, condition.name
                        ),
                        None,
                    );
                    continue;
                };
                match def.caveat(&condition.context) {
                    Ok(caveat) => caveat,
                    Err(message) => {
                        report.refuse(
                            Some(item.at.clone()),
                            format!(
                                "the tuple `{}#{}@{}`, condition `{}`: {message}",
                                item.object, item.relation, item.user, condition.name
                            ),
                            None,
                        );
                        continue;
                    }
                }
            }
        };
        let condition_name = item.condition.as_ref().map(|c| c.name.as_str());
        let tuple = Tuple {
            object,
            relation: item.relation,
            subject,
            caveat,
        };
        // OpenFGA ignores a tuple whose user the relation's list of types does not admit.
        if let Some(admitted) = admitted
            && !admitted.iter().any(|d| d.admits(&tuple.subject, condition_name))
        {
            report.note(
                Some(item.at),
                format!("the tuple `{tuple}` is dropped: the model's relation does not admit that kind of user"),
            );
            continue;
        }
        match seen.get(&tuple.to_string()) {
            None => {
                seen.insert(tuple.to_string(), out.len());
                out.push(tuple);
            }
            Some(&at) => {
                report.note(
                    Some(item.at),
                    format!("the tuple `{tuple}` is repeated; the last one written is kept"),
                );
                out[at] = tuple;
            }
        }
    }
    out
}

fn object_ref(text: &str) -> Option<ObjectRef> {
    let (kind, id) = text.split_once(':')?;
    (!kind.is_empty() && !id.is_empty()).then(|| ObjectRef::new(kind, id))
}

fn raw_tuples(text: &str, file: &str, report: &mut Report) -> Vec<RawTuple> {
    let at = |line: u32, col: u32| Location::new(file, line, col, 1);
    let trimmed = text.trim_start();
    if trimmed.is_empty() {
        return Vec::new();
    }
    if trimmed.starts_with('[') || trimmed.starts_with('{') {
        let value: Json = match serde_json::from_str(text) {
            Ok(found) => found,
            Err(err) => {
                report.refuse(
                    Some(at(
                        u32::try_from(err.line()).unwrap_or(1),
                        u32::try_from(err.column()).unwrap_or(1),
                    )),
                    format!("the tuples are not valid JSON: {err}"),
                    None,
                );
                return Vec::new();
            }
        };
        let list = value
            .as_array()
            .or_else(|| pick(&value, &["tuples", "tuple_keys", "tupleKeys"]).and_then(Json::as_array))
            .or_else(|| {
                value
                    .get("writes")
                    .and_then(|w| pick(w, &["tuple_keys", "tupleKeys"]))
                    .and_then(Json::as_array)
            });
        let Some(list) = list else {
            report.refuse(
                Some(at(1, 1)),
                "the tuples JSON is neither an array nor an object with `tuples`, `tuple_keys` or `writes.tuple_keys`",
                None,
            );
            return Vec::new();
        };
        let mut out = Vec::new();
        for (index, entry) in list.iter().enumerate() {
            let position = at(1, 1);
            let field = |name: &str| entry.get(name).and_then(Json::as_str).map(str::to_string);
            match (field("user"), field("relation"), field("object")) {
                (Some(user), Some(relation), Some(object)) => out.push(RawTuple {
                    user,
                    relation,
                    object,
                    condition: match json_condition(entry.get("condition")) {
                        Ok(found) => found,
                        Err(message) => {
                            report.refuse(Some(position), format!("tuple {}: {message}", index + 1), None);
                            continue;
                        }
                    },
                    at: position,
                }),
                _ => report.refuse(
                    Some(position),
                    format!("tuple {} needs `user`, `relation` and `object`", index + 1),
                    None,
                ),
            }
        }
        return out;
    }
    if trimmed.starts_with("- ") || trimmed.starts_with("-\t") {
        return yaml_tuples(text, file, report);
    }
    let first = text
        .lines()
        .find(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
        .unwrap_or("");
    if first.contains('@') && first.contains('#') && !first.contains(',')
        || first.contains('@') && first.contains(':') && !first.contains(',')
    {
        return line_tuples(text, file, report);
    }
    csv_tuples(text, file, report)
}

fn line_tuples(text: &str, file: &str, report: &mut Report) -> Vec<RawTuple> {
    let mut out = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        let line = line_number(index);
        let body = raw.trim();
        if body.is_empty() || body.starts_with('#') {
            continue;
        }
        let at = Location::new(file, line, 1, 1);
        let parsed = body.split_once('#').and_then(|(object, rest)| {
            let (relation, user) = rest.split_once('@')?;
            Some((object.to_string(), relation.to_string(), user.to_string()))
        });
        match parsed {
            Some((object, relation, user)) => out.push(RawTuple {
                user,
                relation,
                object,
                condition: None,
                at,
            }),
            None => report.refuse(Some(at), "expected `object#relation@user`", None),
        }
    }
    out
}

fn yaml_tuples(text: &str, file: &str, report: &mut Report) -> Vec<RawTuple> {
    let mut out: Vec<RawTuple> = Vec::new();
    let mut current: Option<(u32, BTreeMap<String, String>)> = None;
    let mut flush = |current: &mut Option<(u32, BTreeMap<String, String>)>, report: &mut Report| {
        if let Some((line, map)) = current.take() {
            let at = Location::new(file, line, 1, 1);
            match (map.get("user"), map.get("relation"), map.get("object")) {
                (Some(user), Some(relation), Some(object)) => out.push(RawTuple {
                    user: user.clone(),
                    relation: relation.clone(),
                    object: object.clone(),
                    condition: match yaml_condition(&map) {
                        Ok(found) => found,
                        Err(message) => {
                            report.refuse(Some(at), message, None);
                            return;
                        }
                    },
                    at,
                }),
                _ => report.refuse(Some(at), "a tuple needs `user`, `relation` and `object`", None),
            }
        }
    };
    for (index, raw) in text.lines().enumerate() {
        let line = line_number(index);
        let body = raw.trim();
        if body.is_empty() || body.starts_with('#') {
            continue;
        }
        let (starts, body) = match body.strip_prefix('-') {
            Some(rest) => (true, rest.trim()),
            None => (false, body),
        };
        if starts {
            flush(&mut current, report);
            current = Some((line, BTreeMap::new()));
        }
        let Some((key, value)) = body.split_once(':') else {
            report.refuse(Some(Location::new(file, line, 1, 1)), "expected `key: value`", None);
            continue;
        };
        let value = value.trim().trim_matches(['"', '\'']).to_string();
        match current.as_mut() {
            Some((_, map)) => {
                map.insert(key.trim().to_string(), value);
            }
            None => report.refuse(Some(Location::new(file, line, 1, 1)), "a tuple starts with `-`", None),
        }
    }
    flush(&mut current, report);
    out
}

fn csv_tuples(text: &str, file: &str, report: &mut Report) -> Vec<RawTuple> {
    let records = match csv::parse(text) {
        Ok(found) => found,
        Err((line, col, message)) => {
            report.refuse(Some(Location::new(file, line, col, 1)), message, None);
            return Vec::new();
        }
    };
    let mut rows = records.into_iter();
    let Some(header) = rows.next() else {
        return Vec::new();
    };
    let names: Vec<String> = header.fields.iter().map(|f| f.text.to_ascii_lowercase()).collect();
    let index = |name: &str| names.iter().position(|n| n == name);
    let (Some(user_type), Some(user_id), Some(relation), Some(object_type), Some(object_id)) = (
        index("user_type"),
        index("user_id"),
        index("relation"),
        index("object_type"),
        index("object_id"),
    ) else {
        report.refuse(
            Some(Location::new(file, header.line, 1, 1)),
            "the CSV header must have `user_type`, `user_id`, `relation`, `object_type` and `object_id`",
            Some("the other accepted forms are JSON, a YAML list and `object#relation@user` lines"),
        );
        return Vec::new();
    };
    let user_relation = index("user_relation");
    let condition = index("condition_name");
    let context = index("condition_context");
    let mut out = Vec::new();
    for row in rows {
        let at = Location::new(file, row.line, 1, 1);
        let get = |i: usize| row.fields.get(i).map(|f| f.text.clone()).unwrap_or_default();
        let mut user = format!("{}:{}", get(user_type), get(user_id));
        if let Some(i) = user_relation.filter(|i| !get(*i).is_empty()) {
            user = format!("{user}#{}", get(i));
        }
        out.push(RawTuple {
            user,
            relation: get(relation),
            object: format!("{}:{}", get(object_type), get(object_id)),
            condition: {
                let name = condition.map(get).unwrap_or_default();
                let raw = context.map(get).unwrap_or_default();
                match csv_condition(&name, &raw) {
                    Ok(found) => found,
                    Err(message) => {
                        report.refuse(Some(at), message, None);
                        continue;
                    }
                }
            },
            at,
        });
    }
    out
}

/// `condition` of a tuple in JSON: `{"name": "c", "context": {"p": 1}}`, or `null`/absent.
fn json_condition(value: Option<&Json>) -> Result<Option<RawCondition>, String> {
    let Some(value) = value.filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    let name = value
        .get("name")
        .and_then(Json::as_str)
        .filter(|n| !n.is_empty())
        .ok_or("the condition has no `name`")?;
    let context = match value.get("context") {
        None | Some(Json::Null) => serde_json::Map::new(),
        Some(Json::Object(map)) => map.clone(),
        Some(_) => return Err("the condition's `context` is not an object".to_string()),
    };
    Ok(Some(RawCondition {
        name: name.to_string(),
        context,
    }))
}

/// A tuple in a YAML list: `condition`/`condition_name` and `name` carry the name, `context` (or
/// `condition_context`) a one-line JSON object.
fn yaml_condition(map: &BTreeMap<String, String>) -> Result<Option<RawCondition>, String> {
    if !map.contains_key("condition") && !map.contains_key("condition_name") {
        return Ok(None);
    }
    let name = ["condition_name", "name", "condition"]
        .iter()
        .find_map(|k| map.get(*k).filter(|v| !v.is_empty()))
        .cloned()
        .unwrap_or_default();
    let context = ["condition_context", "context"]
        .iter()
        .find_map(|k| map.get(*k))
        .cloned()
        .unwrap_or_default();
    csv_condition(&name, &context)
}

/// A condition named in a column, with its context as a JSON object in another.
fn csv_condition(name: &str, context: &str) -> Result<Option<RawCondition>, String> {
    if name.is_empty() {
        return if context.trim().is_empty() {
            Ok(None)
        } else {
            Err("the tuple has a condition context but no condition name".to_string())
        };
    }
    let context = if context.trim().is_empty() {
        serde_json::Map::new()
    } else {
        match serde_json::from_str::<Json>(context) {
            Ok(Json::Object(map)) => map,
            _ => return Err("the condition context is not a JSON object".to_string()),
        }
    };
    Ok(Some(RawCondition {
        name: name.to_string(),
        context,
    }))
}

/// A declared condition: its parameters and the CEL body, parsed.
#[derive(Debug, Clone)]
struct ConditionDef {
    params: BTreeSet<String>,
    body: Cel,
}

impl ConditionDef {
    fn parse(params: Vec<String>, expression: &str) -> Result<Self, String> {
        let body = Cel::parse(expression)?;
        let params: BTreeSet<String> = params.into_iter().collect();
        let mut used = BTreeSet::new();
        body.variables(&mut used);
        if let Some(unknown) = used.iter().find(|v| !params.contains(*v)) {
            return Err(format!("`{unknown}` is not a parameter of the condition"));
        }
        // Lowering once with every name in the request context checks the shape now, not per tuple.
        body.lower(&|name| format!("env.{name}"))?;
        Ok(Self { params, body })
    }

    /// The caveat of a tuple whose context is `context`: the parameters it sets are stored with the
    /// tuple (`tuple.<name>`), the others come from the request (`env.<name>`).
    fn caveat(&self, context: &serde_json::Map<String, Json>) -> Result<TupleCaveat, String> {
        let mut params = crate::Attributes::new();
        for (name, value) in context {
            if !self.params.contains(name) {
                return Err(format!("`{name}` is not a parameter of the condition"));
            }
            let value: Value = serde_json::from_value(value.clone())
                .map_err(|_| format!("the value of `{name}` is not a string, number, boolean or list"))?;
            params.insert(name.clone(), value);
        }
        let condition = self.body.lower(&|name| {
            if params.contains_key(name) {
                format!("tuple.{name}")
            } else {
                format!("env.{name}")
            }
        })?;
        Ok(TupleCaveat {
            condition: Some(condition),
            params,
            ..TupleCaveat::default()
        })
    }
}

fn add_dsl_condition(open: &OpenCondition, conditions: &mut Conditions, report: &mut Report) {
    let at = Some(open.at.clone());
    let text = open.text.trim();
    let header = text.strip_prefix("condition").unwrap_or(text).trim_start();
    let (Some(paren), Some(close)) = (header.find('('), header.find(')')) else {
        report.refuse(
            at,
            "a condition is `condition name(param: type, ...) { expression }`",
            None,
        );
        return;
    };
    let name = header[..paren].trim().to_string();
    let params: Vec<String> = header[paren + 1..close]
        .split(',')
        .filter_map(|p| p.split(':').next())
        .map(|p| p.trim().to_string())
        .filter(|p| !p.is_empty())
        .collect();
    let (Some(start), Some(end)) = (header[close..].find('{'), header.rfind('}')) else {
        report.refuse(at, format!("the condition `{name}` has no `{{ expression }}`"), None);
        return;
    };
    let expression = &header[close + start + 1..end];
    if name.is_empty() || conditions.contains_key(&name) {
        report.refuse(
            at,
            format!("the condition `{name}` has no name or is declared twice"),
            None,
        );
        return;
    }
    match ConditionDef::parse(params, expression) {
        Ok(def) => {
            conditions.insert(name, def);
        }
        Err(message) => report.refuse(at, format!("the condition `{name}`: {message}"), None),
    }
}

#[derive(Debug, Clone, Copy)]
enum Cmp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

/// The CEL subset that has a faithful translation.
#[derive(Debug, Clone)]
enum Cel {
    Or(Box<Cel>, Box<Cel>),
    And(Box<Cel>, Box<Cel>),
    Not(Box<Cel>),
    Cmp(Cmp, Box<Cel>, Box<Cel>),
    In(Box<Cel>, Box<Cel>),
    Var(String),
    Lit(Value),
}

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Ident(String),
    Int(i64),
    Float(f64),
    Str(String),
    Op(&'static str),
}

const OUTSIDE: &str =
    "is outside the translated subset of CEL (comparisons, `in`, `&&`, `||`, `!`, parentheses, literals)";

fn lex(text: &str) -> Result<Vec<Tok>, String> {
    let chars: Vec<char> = text.chars().collect();
    let mut at = 0;
    let mut out = Vec::new();
    while at < chars.len() {
        let c = chars[at];
        if c.is_whitespace() {
            at += 1;
        } else if c.is_ascii_alphabetic() || c == '_' {
            let start = at;
            while at < chars.len() && (chars[at].is_ascii_alphanumeric() || chars[at] == '_') {
                at += 1;
            }
            out.push(Tok::Ident(chars[start..at].iter().collect()));
        } else if c.is_ascii_digit() {
            let start = at;
            let mut float = false;
            while at < chars.len() && (chars[at].is_ascii_digit() || chars[at] == '.') {
                float |= chars[at] == '.';
                at += 1;
            }
            let number: String = chars[start..at].iter().collect();
            if at < chars.len() && (chars[at].is_ascii_alphabetic() || chars[at] == '_') {
                return Err(format!("`{number}{}` {OUTSIDE}", chars[at]));
            }
            out.push(if float {
                Tok::Float(number.parse().map_err(|_| format!("`{number}` is not a number"))?)
            } else {
                Tok::Int(
                    number
                        .parse()
                        .map_err(|_| format!("`{number}` is not an integer in range"))?,
                )
            });
        } else if c == '"' || c == '\'' {
            let quote = c;
            at += 1;
            let mut value = String::new();
            loop {
                match chars.get(at) {
                    None => return Err("a string is never closed".to_string()),
                    Some(&ch) if ch == quote => {
                        at += 1;
                        break;
                    }
                    Some('\\') => {
                        let escaped = match chars.get(at + 1) {
                            Some('n') => '\n',
                            Some('t') => '\t',
                            Some(&other @ ('\\' | '"' | '\'')) => other,
                            _ => return Err(
                                "a string escape other than `\\n`, `\\t`, `\\\\`, `\\\"` and `\\'` is not translated"
                                    .to_string(),
                            ),
                        };
                        value.push(escaped);
                        at += 2;
                    }
                    Some(&ch) => {
                        value.push(ch);
                        at += 1;
                    }
                }
            }
            out.push(Tok::Str(value));
        } else {
            let two: String = chars[at..chars.len().min(at + 2)].iter().collect();
            let op = ["||", "&&", "==", "!=", "<=", ">="].iter().find(|o| **o == two);
            if let Some(op) = op {
                out.push(Tok::Op(op));
                at += 2;
                continue;
            }
            let one = match c {
                '<' => "<",
                '>' => ">",
                '!' => "!",
                '(' => "(",
                ')' => ")",
                '[' => "[",
                ']' => "]",
                ',' => ",",
                '-' => "-",
                '.' => return Err("member access and method calls (`.`) are not translated".to_string()),
                other => return Err(format!("`{other}` {OUTSIDE}")),
            };
            out.push(Tok::Op(one));
            at += 1;
        }
    }
    Ok(out)
}

struct CelParser {
    toks: Vec<Tok>,
    at: usize,
}

impl CelParser {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.at)
    }

    fn eat(&mut self, op: &str) -> bool {
        if matches!(self.peek(), Some(Tok::Op(o)) if *o == op) {
            self.at += 1;
            true
        } else {
            false
        }
    }

    fn or(&mut self) -> Result<Cel, String> {
        let mut left = self.and()?;
        while self.eat("||") {
            left = Cel::Or(Box::new(left), Box::new(self.and()?));
        }
        Ok(left)
    }

    fn and(&mut self) -> Result<Cel, String> {
        let mut left = self.relation()?;
        while self.eat("&&") {
            left = Cel::And(Box::new(left), Box::new(self.relation()?));
        }
        Ok(left)
    }

    fn relation(&mut self) -> Result<Cel, String> {
        let left = self.unary()?;
        let cmp = match self.peek() {
            Some(Tok::Op("==")) => Some(Cmp::Eq),
            Some(Tok::Op("!=")) => Some(Cmp::Ne),
            Some(Tok::Op("<")) => Some(Cmp::Lt),
            Some(Tok::Op("<=")) => Some(Cmp::Le),
            Some(Tok::Op(">")) => Some(Cmp::Gt),
            Some(Tok::Op(">=")) => Some(Cmp::Ge),
            _ => None,
        };
        if let Some(cmp) = cmp {
            self.at += 1;
            return Ok(Cel::Cmp(cmp, Box::new(left), Box::new(self.unary()?)));
        }
        if matches!(self.peek(), Some(Tok::Ident(w)) if w == "in") {
            self.at += 1;
            return Ok(Cel::In(Box::new(left), Box::new(self.unary()?)));
        }
        Ok(left)
    }

    fn unary(&mut self) -> Result<Cel, String> {
        if self.eat("!") {
            return Ok(Cel::Not(Box::new(self.unary()?)));
        }
        self.primary()
    }

    fn primary(&mut self) -> Result<Cel, String> {
        let negative = self.eat("-");
        let Some(tok) = self.peek().cloned() else {
            return Err("the expression ends where an operand was expected".to_string());
        };
        self.at += 1;
        match tok {
            Tok::Int(n) => Ok(Cel::Lit(Value::Int(if negative { -n } else { n }))),
            Tok::Float(n) => Ok(Cel::Lit(Value::Float(if negative { -n } else { n }))),
            _ if negative => Err(
                "`-` before something other than a number literal is arithmetic, which is not translated".to_string(),
            ),
            Tok::Str(text) => Ok(Cel::Lit(Value::Str(text))),
            Tok::Ident(word) => match word.as_str() {
                "true" => Ok(Cel::Lit(Value::Bool(true))),
                "false" => Ok(Cel::Lit(Value::Bool(false))),
                "in" | "null" => Err(format!("`{word}` is not translated here")),
                _ if matches!(self.peek(), Some(Tok::Op("("))) => {
                    Err(format!("function calls (`{word}(...)`) are not translated"))
                }
                _ => Ok(Cel::Var(word)),
            },
            Tok::Op("(") => {
                let inner = self.or()?;
                if self.eat(")") {
                    Ok(inner)
                } else {
                    Err("expected `)`".to_string())
                }
            }
            Tok::Op("[") => {
                let mut items = Vec::new();
                if !self.eat("]") {
                    loop {
                        match self.primary()? {
                            Cel::Lit(value) => items.push(value),
                            _ => return Err("a list holds literals only".to_string()),
                        }
                        if self.eat("]") {
                            break;
                        }
                        if !self.eat(",") {
                            return Err("expected `,` or `]` in a list".to_string());
                        }
                    }
                }
                Ok(Cel::Lit(Value::List(items)))
            }
            Tok::Op(other) => Err(format!("`{other}` where an operand was expected")),
        }
    }
}

impl Cel {
    fn parse(text: &str) -> Result<Self, String> {
        let mut parser = CelParser {
            toks: lex(text)?,
            at: 0,
        };
        let parsed = parser.or()?;
        match parser.peek() {
            None => Ok(parsed),
            Some(extra) => Err(format!("unexpected {extra:?} after the expression")),
        }
    }

    fn variables(&self, into: &mut BTreeSet<String>) {
        match self {
            Cel::Or(a, b) | Cel::And(a, b) | Cel::Cmp(_, a, b) | Cel::In(a, b) => {
                a.variables(into);
                b.variables(into);
            }
            Cel::Not(a) => a.variables(into),
            Cel::Var(name) => {
                into.insert(name.clone());
            }
            Cel::Lit(_) => {}
        }
    }

    fn operand(&self, path: &dyn Fn(&str) -> String) -> Result<Operand, String> {
        match self {
            Cel::Var(name) => Ok(Operand::attr(path(name))),
            Cel::Lit(value) => Ok(Operand::lit(value.clone())),
            _ => Err("a comparison compares a parameter or a literal".to_string()),
        }
    }

    fn lower(&self, path: &dyn Fn(&str) -> String) -> Result<Condition, String> {
        match self {
            Cel::Or(a, b) => Ok(Condition::any([a.lower(path)?, b.lower(path)?])),
            Cel::And(a, b) => Ok(Condition::all([a.lower(path)?, b.lower(path)?])),
            Cel::Not(a) => Ok(Condition::not(a.lower(path)?)),
            Cel::Cmp(cmp, a, b) => {
                let (a, b) = (a.operand(path)?, b.operand(path)?);
                Ok(match cmp {
                    Cmp::Eq => Condition::eq(a, b),
                    Cmp::Ne => Condition::ne(a, b),
                    Cmp::Lt => Condition::lt(a, b),
                    Cmp::Le => Condition::le(a, b),
                    Cmp::Gt => Condition::gt(a, b),
                    Cmp::Ge => Condition::ge(a, b),
                })
            }
            Cel::In(item, set) => Ok(Condition::is_in(item.operand(path)?, set.operand(path)?)),
            // A bare boolean parameter or literal.
            Cel::Var(_) | Cel::Lit(Value::Bool(_)) => Ok(Condition::eq(self.operand(path)?, Operand::lit(true))),
            Cel::Lit(_) => Err("a condition is a boolean expression".to_string()),
        }
    }
}
