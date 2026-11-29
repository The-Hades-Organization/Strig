use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::resource::ObjectRef;

/// Wildcard id: the tuple `document:42#viewer@user:*` holds for every subject of kind `user`.
pub const WILDCARD: &str = "*";

/// Who is on the right-hand side of a tuple.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TupleSubject {
    /// A direct object (`user:alice`, `user:*`).
    Object(ObjectRef),
    /// Everyone who has `relation` on `object` (`group:9#member`).
    Userset(ObjectRef, String),
}

impl fmt::Display for TupleSubject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TupleSubject::Object(object) => write!(f, "{object}"),
            TupleSubject::Userset(object, relation) => write!(f, "{object}#{relation}"),
        }
    }
}

/// Relation fact: `object#relation@subject`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Tuple {
    pub object: ObjectRef,
    pub relation: String,
    pub subject: TupleSubject,
}

impl fmt::Display for Tuple {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}#{}@{}", self.object, self.relation, self.subject)
    }
}

impl Tuple {
    pub fn new(object: ObjectRef, relation: impl Into<String>, subject: ObjectRef) -> Self {
        Self {
            object,
            relation: relation.into(),
            subject: TupleSubject::Object(subject),
        }
    }

    pub fn userset(
        object: ObjectRef,
        relation: impl Into<String>,
        set: ObjectRef,
        set_relation: impl Into<String>,
    ) -> Self {
        Self {
            object,
            relation: relation.into(),
            subject: TupleSubject::Userset(set, set_relation.into()),
        }
    }
}

/// Storage of the tuples. A database implementation queries by `(object, relation)`.
///
/// The engine asks for one `(object, relation)` at a time and drains the answer before it asks the
/// next, never from inside a visitor, so an implementation may answer from a cache it fills on demand
/// (a query per object and relation, memoised) instead of holding every tuple.
pub trait TupleStore {
    fn visit(&self, object: &ObjectRef, relation: &str, visitor: &mut dyn FnMut(&TupleSubject));

    /// Like [`TupleStore::visit`], for a store that can fail to answer (a lazy backend whose query
    /// failed or timed out). The relation checks of the engine call this one, and an error ends the
    /// check with [`RebacError::Unavailable`]: it is never read as "no tuples", which would let a
    /// relation that is subtracted (`Rewrite::Exclusion`) open access. A store that cannot fail keeps
    /// the default, which delegates to `visit`.
    ///
    /// # Errors
    ///
    /// [`TupleStoreError`] when the answer is unknown. The visitor may already have seen some tuples.
    fn try_visit(
        &self,
        object: &ObjectRef,
        relation: &str,
        visitor: &mut dyn FnMut(&TupleSubject),
    ) -> Result<(), TupleStoreError> {
        self.visit(object, relation, visitor);
        Ok(())
    }
}

/// A [`TupleStore`] could not answer.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
#[error("{message}")]
pub struct TupleStoreError {
    pub message: String,
}

impl TupleStoreError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl<T: TupleStore + ?Sized> TupleStore for &T {
    fn visit(&self, object: &ObjectRef, relation: &str, visitor: &mut dyn FnMut(&TupleSubject)) {
        (**self).visit(object, relation, visitor);
    }

    fn try_visit(
        &self,
        object: &ObjectRef,
        relation: &str,
        visitor: &mut dyn FnMut(&TupleSubject),
    ) -> Result<(), TupleStoreError> {
        (**self).try_visit(object, relation, visitor)
    }
}

/// A [`TupleStore`] that can also be walked from the other side: every object of a kind, and every
/// subject of an object. The reverse queries of [`RelationSchema`] (which objects a subject
/// reaches, who reaches an object) are built on these two methods; a database implementation
/// answers each with one indexed query.
pub trait TupleIndex: TupleStore {
    /// Objects of `kind` that appear as the object of at least one tuple. May repeat an object.
    ///
    /// Every derivation of a relation bottoms out in a tuple written on the object itself, so an
    /// object missing here has no relation at all.
    fn visit_objects(&self, kind: &str, visitor: &mut dyn FnMut(&ObjectRef));

    /// Every `(relation, subject)` written on `object`.
    fn visit_subjects(&self, object: &ObjectRef, visitor: &mut dyn FnMut(&str, &TupleSubject));
}

impl<T: TupleIndex + ?Sized> TupleIndex for &T {
    fn visit_objects(&self, kind: &str, visitor: &mut dyn FnMut(&ObjectRef)) {
        (**self).visit_objects(kind, visitor);
    }

    fn visit_subjects(&self, object: &ObjectRef, visitor: &mut dyn FnMut(&str, &TupleSubject)) {
        (**self).visit_subjects(object, visitor);
    }
}

#[derive(Debug, Clone, Default)]
pub struct InMemoryTuples {
    map: HashMap<(ObjectRef, String), Subjects>,
}

/// The subjects of one `(object, relation)`: in insertion order, with a set for the membership test.
#[derive(Debug, Clone, Default)]
struct Subjects {
    list: Vec<TupleSubject>,
    seen: HashSet<TupleSubject>,
}

impl InMemoryTuples {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `false` if the tuple already existed.
    pub fn insert(&mut self, tuple: Tuple) -> bool {
        let entry = self.map.entry((tuple.object, tuple.relation)).or_default();
        if !entry.seen.insert(tuple.subject.clone()) {
            return false;
        }
        entry.list.push(tuple.subject);
        true
    }

    pub fn remove(&mut self, tuple: &Tuple) -> bool {
        let key = (tuple.object.clone(), tuple.relation.clone());
        let Some(entry) = self.map.get_mut(&key) else {
            return false;
        };
        if !entry.seen.remove(&tuple.subject) {
            return false;
        }
        entry.list.retain(|s| s != &tuple.subject);
        true
    }

    pub fn len(&self) -> usize {
        self.map.values().map(|e| e.list.len()).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl FromIterator<Tuple> for InMemoryTuples {
    fn from_iter<I: IntoIterator<Item = Tuple>>(iter: I) -> Self {
        let mut store = Self::new();
        for tuple in iter {
            store.insert(tuple);
        }
        store
    }
}

impl TupleStore for InMemoryTuples {
    fn visit(&self, object: &ObjectRef, relation: &str, visitor: &mut dyn FnMut(&TupleSubject)) {
        if let Some(subjects) = self.map.get(&(object.clone(), relation.to_string())) {
            for subject in &subjects.list {
                visitor(subject);
            }
        }
    }
}

impl TupleIndex for InMemoryTuples {
    fn visit_objects(&self, kind: &str, visitor: &mut dyn FnMut(&ObjectRef)) {
        for (object, _) in self.map.keys().filter(|(object, _)| object.kind == kind) {
            visitor(object);
        }
    }

    fn visit_subjects(&self, object: &ObjectRef, visitor: &mut dyn FnMut(&str, &TupleSubject)) {
        for ((o, relation), subjects) in &self.map {
            if o == object {
                subjects.list.iter().for_each(|s| visitor(relation, s));
            }
        }
    }
}

/// How a relation is derived from others (Zanzibar's userset rewrite).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "rewrite", rename_all = "snake_case")]
#[non_exhaustive]
pub enum Rewrite {
    /// Only the tuples written for the relation itself.
    This,
    /// Another relation on the same object (`editor` implies `viewer`).
    Computed {
        relation: String,
    },
    /// Follows `tupleset` to the parent object and checks `computed` there (`parent->member`).
    TupleToUserset {
        tupleset: String,
        computed: String,
    },
    Union {
        of: Vec<Rewrite>,
    },
    Intersection {
        of: Vec<Rewrite>,
    },
    Exclusion {
        base: Box<Rewrite>,
        subtract: Box<Rewrite>,
    },
}

impl Rewrite {
    pub fn computed(relation: impl Into<String>) -> Self {
        Self::Computed {
            relation: relation.into(),
        }
    }

    pub fn from_parent(tupleset: impl Into<String>, computed: impl Into<String>) -> Self {
        Self::TupleToUserset {
            tupleset: tupleset.into(),
            computed: computed.into(),
        }
    }

    pub fn union(of: impl IntoIterator<Item = Rewrite>) -> Self {
        Self::Union {
            of: of.into_iter().collect(),
        }
    }

    pub fn intersection(of: impl IntoIterator<Item = Rewrite>) -> Self {
        Self::Intersection {
            of: of.into_iter().collect(),
        }
    }

    pub fn exclusion(base: Rewrite, subtract: Rewrite) -> Self {
        Self::Exclusion {
            base: Box::new(base),
            subtract: Box::new(subtract),
        }
    }
}

static THIS: Rewrite = Rewrite::This;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum RebacError {
    #[error("profundidade máxima de relação ({0}) excedida")]
    DepthExceeded(usize),
    #[error("orçamento de nós de relação ({0}) excedido")]
    BudgetExceeded(usize),
    /// The relation being exclusion-subtracted is derived from itself, so its answer is undefined.
    #[error("ciclo de relação sob uma exclusão")]
    Cycle,
    /// The tuple store could not answer ([`TupleStore::try_visit`]); the check is undecided.
    #[error("repositório de tuplas indisponível: {0}")]
    Unavailable(String),
}

/// Default of the most `(object, relation)` nodes one [`RelationSchema::check`] may evaluate.
pub const DEFAULT_MAX_NODES: usize = 10_000;

/// Derivation rules by `(object kind, relation)`. A relation with no rule is [`Rewrite::This`].
#[derive(Debug, Clone, Default)]
pub struct RelationSchema {
    rules: HashMap<(String, String), Rewrite>,
}

impl RelationSchema {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn relation(mut self, kind: impl Into<String>, relation: impl Into<String>, rewrite: Rewrite) -> Self {
        self.rules.insert((kind.into(), relation.into()), rewrite);
        self
    }

    pub fn rewrite(&self, kind: &str, relation: &str) -> &Rewrite {
        self.rules
            .get(&(kind.to_string(), relation.to_string()))
            .unwrap_or(&THIS)
    }

    /// Does `subject` have `relation` on `object`?
    pub fn check(
        &self,
        store: &dyn TupleStore,
        object: &ObjectRef,
        relation: &str,
        subject: &ObjectRef,
        max_depth: usize,
    ) -> Result<bool, RebacError> {
        self.check_bounded(store, object, relation, subject, max_depth, DEFAULT_MAX_NODES)
    }

    /// Like [`RelationSchema::check`], with the most nodes the derivation may evaluate. Each
    /// `(object, relation)` is evaluated once per call; past `max_nodes` the answer is
    /// [`RebacError::BudgetExceeded`], which callers treat as they treat `DepthExceeded`.
    pub fn check_bounded(
        &self,
        store: &dyn TupleStore,
        object: &ObjectRef,
        relation: &str,
        subject: &ObjectRef,
        max_depth: usize,
        max_nodes: usize,
    ) -> Result<bool, RebacError> {
        Checker {
            schema: self,
            store,
            subject,
            max_depth,
            max_nodes,
            nodes: 0,
            visiting: HashMap::new(),
            memo: HashMap::new(),
            low: usize::MAX,
        }
        .relation(object, relation, 0)
    }

    /// Objects of `kind` on which `subject` has `relation`, usersets and rewrites included.
    ///
    /// Candidates come from [`TupleIndex::visit_objects`] and each one goes through
    /// [`RelationSchema::check`], so the answer is exactly what `check` would say object by object.
    /// A candidate whose derivation exceeds `max_depth` is reported in the second list instead of
    /// being silently dropped.
    pub fn objects_with(
        &self,
        index: &dyn TupleIndex,
        kind: &str,
        relation: &str,
        subject: &ObjectRef,
        max_depth: usize,
    ) -> (BTreeSet<ObjectRef>, BTreeSet<ObjectRef>) {
        self.objects_with_bounded(index, kind, relation, subject, max_depth, DEFAULT_MAX_NODES)
    }

    /// Like [`RelationSchema::objects_with`], with the node budget of each check.
    pub fn objects_with_bounded(
        &self,
        index: &dyn TupleIndex,
        kind: &str,
        relation: &str,
        subject: &ObjectRef,
        max_depth: usize,
        max_nodes: usize,
    ) -> (BTreeSet<ObjectRef>, BTreeSet<ObjectRef>) {
        let mut candidates = BTreeSet::new();
        index.visit_objects(kind, &mut |o| {
            candidates.insert(o.clone());
        });
        let mut holds = BTreeSet::new();
        let mut failed = BTreeSet::new();
        for object in candidates {
            match self.check_bounded(index, &object, relation, subject, max_depth, max_nodes) {
                Ok(true) => {
                    holds.insert(object);
                }
                Ok(false) => {}
                Err(_) => {
                    failed.insert(object);
                }
            }
        }
        (holds, failed)
    }

    /// Subjects that may hold `relation` on `object`: the direct subjects of the relation, the ones
    /// of the relations it is computed from and the ones of the parents it follows. Usersets stay
    /// as usersets (`group:9#member` is reported as such, not expanded into its members).
    ///
    /// This is a superset when the relation uses an exclusion or an intersection: confirm a given
    /// subject with [`RelationSchema::check`].
    ///
    /// # Errors
    ///
    /// [`RebacError::DepthExceeded`] when the derivation is deeper than `max_depth`.
    pub fn subjects_of(
        &self,
        index: &dyn TupleIndex,
        object: &ObjectRef,
        relation: &str,
        max_depth: usize,
    ) -> Result<Vec<TupleSubject>, RebacError> {
        let mut out = Collected::default();
        let mut visiting = HashSet::new();
        self.collect_subjects(index, object, relation, 0, max_depth, &mut visiting, &mut out)?;
        Ok(out.list)
    }

    #[allow(clippy::too_many_arguments)]
    fn collect_subjects(
        &self,
        index: &dyn TupleIndex,
        object: &ObjectRef,
        relation: &str,
        depth: usize,
        max_depth: usize,
        visiting: &mut HashSet<(ObjectRef, String)>,
        out: &mut Collected,
    ) -> Result<(), RebacError> {
        if depth > max_depth {
            return Err(RebacError::DepthExceeded(max_depth));
        }
        let key = (object.clone(), relation.to_string());
        if !visiting.insert(key.clone()) {
            return Ok(());
        }
        let result = self.collect_rewrite(
            index,
            self.rewrite(&object.kind, relation),
            object,
            relation,
            depth,
            max_depth,
            visiting,
            out,
        );
        visiting.remove(&key);
        result
    }

    #[allow(clippy::too_many_arguments)]
    fn collect_rewrite(
        &self,
        index: &dyn TupleIndex,
        rewrite: &Rewrite,
        object: &ObjectRef,
        relation: &str,
        depth: usize,
        max_depth: usize,
        visiting: &mut HashSet<(ObjectRef, String)>,
        out: &mut Collected,
    ) -> Result<(), RebacError> {
        match rewrite {
            Rewrite::This => index
                .try_visit(object, relation, &mut |s| {
                    if out.seen.insert(s.clone()) {
                        out.list.push(s.clone());
                    }
                })
                .map_err(|error| RebacError::Unavailable(error.message)),
            Rewrite::Computed { relation: other } => {
                self.collect_subjects(index, object, other, depth + 1, max_depth, visiting, out)
            }
            Rewrite::TupleToUserset { tupleset, computed } => {
                let mut parents = Vec::new();
                index
                    .try_visit(object, tupleset, &mut |s| parents.push(s.clone()))
                    .map_err(|error| RebacError::Unavailable(error.message))?;
                for parent in parents {
                    let (TupleSubject::Object(p) | TupleSubject::Userset(p, _)) = parent;
                    self.collect_subjects(index, &p, computed, depth + 1, max_depth, visiting, out)?;
                }
                Ok(())
            }
            Rewrite::Union { of } | Rewrite::Intersection { of } => {
                for rw in of {
                    self.collect_rewrite(index, rw, object, relation, depth, max_depth, visiting, out)?;
                }
                Ok(())
            }
            Rewrite::Exclusion { base, .. } => {
                self.collect_rewrite(index, base, object, relation, depth, max_depth, visiting, out)
            }
        }
    }
}

/// Subjects found by a derivation, in discovery order and without repeats.
#[derive(Default)]
struct Collected {
    list: Vec<TupleSubject>,
    seen: HashSet<TupleSubject>,
}

struct Checker<'a> {
    schema: &'a RelationSchema,
    store: &'a dyn TupleStore,
    subject: &'a ObjectRef,
    max_depth: usize,
    max_nodes: usize,
    nodes: usize,
    /// The nodes being evaluated, with their position in the stack.
    visiting: HashMap<(ObjectRef, String), usize>,
    /// Finished nodes whose answer does not depend on the nodes above them.
    memo: HashMap<(ObjectRef, String), bool>,
    /// The highest stack position (smallest index) of a node still being evaluated that the current
    /// evaluation ran into; `usize::MAX` for none.
    low: usize,
}

impl<'a> Checker<'a> {
    fn relation(&mut self, object: &ObjectRef, relation: &str, depth: usize) -> Result<bool, RebacError> {
        if depth > self.max_depth {
            return Err(RebacError::DepthExceeded(self.max_depth));
        }
        let key = (object.clone(), relation.to_string());
        if let Some(&answer) = self.memo.get(&key) {
            return Ok(answer);
        }
        if let Some(&position) = self.visiting.get(&key) {
            // A cycle: false for this path, and the caller's answer now depends on that node.
            self.low = self.low.min(position);
            return Ok(false);
        }
        self.nodes += 1;
        if self.nodes > self.max_nodes {
            return Err(RebacError::BudgetExceeded(self.max_nodes));
        }
        let position = self.visiting.len();
        self.visiting.insert(key.clone(), position);
        let outer_low = std::mem::replace(&mut self.low, usize::MAX);
        let schema = self.schema;
        let result = self.eval(schema.rewrite(&object.kind, relation), object, relation, depth);
        self.visiting.remove(&key);
        let own_low = self.low;
        if own_low >= position {
            // Nothing above this node was reached, so the answer holds wherever it is asked.
            if let Ok(answer) = result {
                self.memo.insert(key, answer);
            }
            self.low = outer_low;
        } else {
            self.low = outer_low.min(own_low);
        }
        result
    }

    fn eval(
        &mut self,
        rewrite: &'a Rewrite,
        object: &ObjectRef,
        relation: &str,
        depth: usize,
    ) -> Result<bool, RebacError> {
        match rewrite {
            Rewrite::This => self.direct(object, relation, depth),
            Rewrite::Computed { relation: other } => self.relation(object, other, depth + 1),
            Rewrite::TupleToUserset { tupleset, computed } => {
                for parent in self.subjects(object, tupleset)? {
                    let parent = match parent {
                        TupleSubject::Object(o) | TupleSubject::Userset(o, _) => o,
                    };
                    if self.relation(&parent, computed, depth + 1)? {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
            Rewrite::Union { of } => {
                for rw in of {
                    if self.eval(rw, object, relation, depth)? {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
            Rewrite::Intersection { of } => {
                if of.is_empty() {
                    return Ok(false);
                }
                for rw in of {
                    if !self.eval(rw, object, relation, depth)? {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
            Rewrite::Exclusion { base, subtract } => {
                if !self.eval(base, object, relation, depth)? {
                    return Ok(false);
                }
                // A cycle met while evaluating `subtract` reads as `false` there, which would let
                // `but not` subtract nothing: such a derivation has no answer, so it fails closed.
                let outer_low = std::mem::replace(&mut self.low, usize::MAX);
                let subtracted = self.eval(subtract, object, relation, depth);
                let cycle = self.low != usize::MAX;
                self.low = outer_low.min(self.low);
                match subtracted? {
                    true => Ok(false),
                    false if cycle => Err(RebacError::Cycle),
                    false => Ok(true),
                }
            }
        }
    }

    fn direct(&mut self, object: &ObjectRef, relation: &str, depth: usize) -> Result<bool, RebacError> {
        for subject in self.subjects(object, relation)? {
            match subject {
                TupleSubject::Object(o) => {
                    let wildcard = o.id == WILDCARD && o.kind == self.subject.kind && self.subject.id != WILDCARD;
                    if o == *self.subject || wildcard {
                        return Ok(true);
                    }
                }
                TupleSubject::Userset(set, set_relation) => {
                    if self.relation(&set, &set_relation, depth + 1)? {
                        return Ok(true);
                    }
                }
            }
        }
        Ok(false)
    }

    fn subjects(&self, object: &ObjectRef, relation: &str) -> Result<Vec<TupleSubject>, RebacError> {
        let mut out = Vec::new();
        self.store
            .try_visit(object, relation, &mut |s| out.push(s.clone()))
            .map_err(|error| RebacError::Unavailable(error.message))?;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn o(kind: &str, id: &str) -> ObjectRef {
        ObjectRef::new(kind, id)
    }

    fn schema() -> RelationSchema {
        RelationSchema::new()
            .relation(
                "document",
                "editor",
                Rewrite::union([Rewrite::This, Rewrite::computed("owner")]),
            )
            .relation(
                "document",
                "viewer",
                Rewrite::union([
                    Rewrite::This,
                    Rewrite::computed("editor"),
                    Rewrite::from_parent("parent", "member"),
                ]),
            )
            .relation(
                "document",
                "commenter",
                Rewrite::exclusion(Rewrite::computed("viewer"), Rewrite::computed("banned")),
            )
    }

    fn store() -> InMemoryTuples {
        [
            Tuple::new(o("document", "d1"), "owner", o("user", "alice")),
            Tuple::new(o("document", "d1"), "parent", o("folder", "f1")),
            Tuple::new(o("folder", "f1"), "member", o("user", "bob")),
            Tuple::userset(o("folder", "f1"), "member", o("group", "g1"), "member"),
            Tuple::new(o("group", "g1"), "member", o("user", "carol")),
            Tuple::new(o("document", "d1"), "banned", o("user", "bob")),
            Tuple::new(o("document", "pub"), "viewer", o("user", WILDCARD)),
        ]
        .into_iter()
        .collect()
    }

    fn check(object: ObjectRef, relation: &str, subject: ObjectRef) -> bool {
        schema().check(&store(), &object, relation, &subject, 16).unwrap()
    }

    #[test]
    fn computed_and_parent_relations() {
        assert!(check(o("document", "d1"), "viewer", o("user", "alice")));
        assert!(check(o("document", "d1"), "viewer", o("user", "bob")));
        assert!(check(o("document", "d1"), "viewer", o("user", "carol")));
        assert!(!check(o("document", "d1"), "editor", o("user", "bob")));
        assert!(!check(o("document", "d1"), "viewer", o("user", "dave")));
    }

    #[test]
    fn exclusion_removes_banned() {
        assert!(check(o("document", "d1"), "commenter", o("user", "carol")));
        assert!(!check(o("document", "d1"), "commenter", o("user", "bob")));
    }

    #[test]
    fn wildcard_matches_any_subject_of_kind() {
        assert!(check(o("document", "pub"), "viewer", o("user", "zed")));
        assert!(!check(o("document", "pub"), "viewer", o("service", "zed")));
    }

    #[test]
    fn tuple_display() {
        let t = Tuple::userset(o("folder", "f1"), "member", o("group", "g1"), "member");
        assert_eq!(t.to_string(), "folder:f1#member@group:g1#member");
    }

    #[test]
    fn cycle_terminates_and_depth_is_bounded() {
        let schema = RelationSchema::new().relation("a", "r", Rewrite::from_parent("next", "r"));
        let store: InMemoryTuples = (0..50)
            .map(|i| Tuple::new(o("a", &i.to_string()), "next", o("a", &(i + 1).to_string())))
            .chain([Tuple::new(o("a", "x"), "next", o("a", "x"))])
            .collect();
        assert!(!schema.check(&store, &o("a", "x"), "r", &o("user", "u"), 16).unwrap());
        assert_eq!(
            schema.check(&store, &o("a", "0"), "r", &o("user", "u"), 16),
            Err(RebacError::DepthExceeded(16))
        );
    }

    /// `layers` levels of two nodes each, every node a member of both nodes of the next level.
    fn layered(layers: usize, bottom_member: bool) -> InMemoryTuples {
        let node = |layer: usize, side: &str| o("g", &format!("{side}{layer}"));
        let mut tuples = Vec::new();
        for layer in 0..layers {
            for side in ["a", "b"] {
                for next in ["a", "b"] {
                    tuples.push(Tuple::userset(
                        node(layer, side),
                        "member",
                        node(layer + 1, next),
                        "member",
                    ));
                }
            }
        }
        if bottom_member {
            tuples.push(Tuple::new(node(layers, "a"), "member", o("user", "u")));
        }
        tuples.into_iter().collect()
    }

    fn within(seconds: u64, work: impl FnOnce() + Send + 'static) {
        let (done, wait) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            work();
            done.send(()).ok();
        });
        wait.recv_timeout(std::time::Duration::from_secs(seconds))
            .expect("the check finishes in time");
    }

    /// A store that holds the tuples but cannot answer for one relation, as a lazy backend whose
    /// query failed.
    struct Flaky {
        inner: InMemoryTuples,
        broken: &'static str,
    }

    impl TupleStore for Flaky {
        fn visit(&self, object: &ObjectRef, relation: &str, visitor: &mut dyn FnMut(&TupleSubject)) {
            // What a store that ignores errors would do: an empty answer.
            if relation != self.broken {
                self.inner.visit(object, relation, visitor);
            }
        }

        fn try_visit(
            &self,
            object: &ObjectRef,
            relation: &str,
            visitor: &mut dyn FnMut(&TupleSubject),
        ) -> Result<(), TupleStoreError> {
            if relation == self.broken {
                return Err(TupleStoreError::new("timeout"));
            }
            self.inner.try_visit(object, relation, visitor)
        }
    }

    #[test]
    fn a_store_that_cannot_answer_ends_the_check_instead_of_opening_an_exclusion() {
        let (doc, ana) = (o("doc", "d1"), o("user", "ana"));
        let schema = RelationSchema::new().relation(
            "doc",
            "viewer",
            Rewrite::exclusion(
                Rewrite::Computed {
                    relation: "reader".into(),
                },
                Rewrite::Computed {
                    relation: "blocked".into(),
                },
            ),
        );
        let tuples: InMemoryTuples = [
            Tuple::new(doc.clone(), "reader", ana.clone()),
            Tuple::new(doc.clone(), "blocked", ana.clone()),
        ]
        .into_iter()
        .collect();
        assert!(!schema.check(&tuples, &doc, "viewer", &ana, 8).unwrap());
        let flaky = Flaky {
            inner: tuples,
            broken: "blocked",
        };
        // Read as "no blocked tuples" the exclusion would allow ana; undecided, it is an error.
        assert_eq!(
            schema.check(&flaky, &doc, "viewer", &ana, 8),
            Err(RebacError::Unavailable("timeout".to_string()))
        );
    }

    #[test]
    fn the_default_try_visit_is_visit() {
        let (doc, ana) = (o("doc", "d1"), o("user", "ana"));
        let tuples: InMemoryTuples = [Tuple::new(doc.clone(), "reader", ana.clone())].into_iter().collect();
        let mut seen = Vec::new();
        tuples.try_visit(&doc, "reader", &mut |s| seen.push(s.clone())).unwrap();
        assert_eq!(seen, [TupleSubject::Object(ana)]);
    }

    #[test]
    fn nested_shared_parents_are_checked_once_each() {
        within(10, || {
            let schema = RelationSchema::new();
            let who = o("user", "u");
            let outsider = layered(28, false);
            assert!(!schema.check(&outsider, &o("g", "a0"), "member", &who, 32).unwrap());
            let member = layered(28, true);
            assert!(schema.check(&member, &o("g", "a0"), "member", &who, 32).unwrap());
        });
    }

    #[test]
    fn a_node_cut_by_a_cycle_is_not_remembered_as_denied() {
        let schema = RelationSchema::new();
        let set = |name: &str| o("g", name);
        let store: InMemoryTuples = [
            Tuple::userset(set("root"), "member", set("x"), "member"),
            Tuple::userset(set("root"), "member", set("y"), "member"),
            Tuple::userset(set("x"), "member", set("y"), "member"),
            Tuple::new(set("x"), "member", o("user", "u")),
            Tuple::userset(set("y"), "member", set("x"), "member"),
        ]
        .into_iter()
        .collect();
        let who = o("user", "u");
        assert!(schema.check(&store, &set("y"), "member", &who, 32).unwrap());
        assert!(schema.check(&store, &set("root"), "member", &who, 32).unwrap());
        assert!(
            !schema
                .check(&store, &set("root"), "member", &o("user", "v"), 32)
                .unwrap()
        );
    }

    #[test]
    fn the_node_budget_denies_instead_of_running_on() {
        let schema = RelationSchema::new();
        let store = layered(28, true);
        let result = schema.check_bounded(&store, &o("g", "a0"), "member", &o("user", "u"), 32, 5);
        assert_eq!(result, Err(RebacError::BudgetExceeded(5)));
        assert_eq!(
            schema.check_bounded(&store, &o("g", "a0"), "member", &o("user", "u"), 32, 100),
            Ok(true)
        );
    }
}
