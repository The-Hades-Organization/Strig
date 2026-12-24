//! Relationships between objects: tuples, userset rewrites and the checks over them.
//!
//! A [`Tuple`] is one fact, `document:42#viewer@user:alice`. A [`TupleStore`] holds the tuples
//! ([`InMemoryTuples`] is the one in this crate), and a [`RelationSchema`] says how a relation is
//! derived from others ([`Rewrite`]). [`RelationSchema::check`] answers whether a subject has a
//! relation on an object; [`RelationSchema::objects_with`] and [`RelationSchema::subjects_of`] walk
//! the other way and need a [`TupleIndex`].
//!
//! Every walk is bounded by a depth and a node budget, and a derivation that cannot be settled ends
//! in a [`RebacError`], never in an allow. The engine reads relations through the schema you hand to
//! `Engine::builder(..).relations(..)`; call the types here directly to query relations without a
//! decision.
//!
//! ```
//! use strig::rebac::{InMemoryTuples, RelationSchema, Rewrite, Tuple};
//! use strig::ObjectRef;
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let schema = RelationSchema::new().relation(
//!     "document",
//!     "viewer",
//!     Rewrite::union([Rewrite::This, Rewrite::computed("editor")]),
//! );
//! let mut store = InMemoryTuples::new();
//! store.insert(Tuple::new(
//!     ObjectRef::new("document", "42"),
//!     "editor",
//!     ObjectRef::new("user", "alice"),
//! ));
//!
//! let alice = ObjectRef::new("user", "alice");
//! let doc = ObjectRef::new("document", "42");
//! assert!(schema.check(&store, &doc, "viewer", &alice, 10)?);
//! # Ok(())
//! # }
//! ```

use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::attr::{Attributes, Value};
use crate::condition::{Condition, ConditionRegistry, EvalContext};
use crate::resource::{ObjectRef, Resource};
use crate::subject::Subject;
use std::hash::{Hash, Hasher};
use std::sync::LazyLock;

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

/// Condition and expiry of a tuple.
///
/// The condition is the same [`Condition`] that guards a grant. It reads the request through
/// `subject.`, `resource.` and `env.`, and the parameters stored with the tuple through `tuple.`:
/// `tuple.clearance >= resource.level`. A tuple whose condition is false, whose expiry has passed or
/// whose condition cannot be evaluated (a missing attribute, no decision instant) is not in force.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[non_exhaustive]
pub struct TupleCaveat {
    /// The condition, if any. `None` means the tuple holds unconditionally.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub condition: Option<Condition>,
    /// Values stored with the tuple, read by the condition as `tuple.<name>`.
    #[serde(default, skip_serializing_if = "Attributes::is_empty")]
    pub params: Attributes,
    /// Instant, in milliseconds since the Unix epoch, at which the tuple stops holding (exclusive).
    #[serde(
        default,
        rename = "expiresAt",
        alias = "expires_at",
        skip_serializing_if = "Option::is_none"
    )]
    pub expires_at: Option<u64>,
}

impl TupleCaveat {
    /// True when the tuple has neither a condition nor an expiry: it holds as a plain tuple.
    pub fn is_empty(&self) -> bool {
        self.condition.is_none() && self.expires_at.is_none()
    }

    /// Is the tuple in force for this decision? Three answers: it holds, it does not (the condition
    /// is false or the expiry has passed), or it cannot be told.
    pub fn standing(&self, ctx: &CaveatContext<'_>) -> Standing {
        let mut undecided: Option<String> = None;
        if let Some(expires_at) = self.expires_at {
            match ctx.now {
                Some(now) if now >= expires_at => return Standing::Lapsed,
                Some(_) => {}
                None => undecided = Some("a tuple with an expiry needs the instant of the decision".to_string()),
            }
        }
        if let Some(condition) = &self.condition {
            let eval = EvalContext::new(
                ctx.subject.unwrap_or(&ANONYMOUS),
                ctx.resource.unwrap_or(&NOWHERE),
                ctx.env,
            )
            .with_tuple(&self.params);
            match condition.evaluate_at(&eval, ctx.conditions, ctx.now) {
                Ok(true) => {}
                Ok(false) => return Standing::Lapsed,
                Err(error) => undecided = Some(undecided.unwrap_or_else(|| error.to_string())),
            }
        }
        match undecided {
            Some(why) => Standing::Unknown(why),
            None => Standing::Holds,
        }
    }
}

/// Whether a tuple is in force for a decision (see [`TupleCaveat::standing`]).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Standing {
    /// In force: the condition is true (or absent) and the expiry has not passed.
    Holds,
    /// Definitely not in force: the condition is false or the expiry has passed.
    Lapsed,
    /// Cannot be told: the condition failed to evaluate, or the instant is missing. Where the tuple
    /// grants, this reads as not in force; where it subtracts (`but not`), the check fails closed.
    Unknown(String),
}

static ANONYMOUS: LazyLock<Subject> = LazyLock::new(Subject::anonymous);
static NOWHERE: LazyLock<Resource> = LazyLock::new(|| Resource::new("", ""));
static NO_CONDITIONS: LazyLock<ConditionRegistry> = LazyLock::new(ConditionRegistry::new);
static NO_ATTRIBUTES: Attributes = Attributes::new();

/// What the conditions and expiries of tuples read during a relation check.
///
/// That is the request (subject, resource, environment), the registry of custom condition functions
/// and the instant. Whatever is missing makes a condition that reads it unresolved, never true.
#[derive(Clone, Copy)]
#[non_exhaustive]
pub struct CaveatContext<'a> {
    /// The subject of the request, read by the condition as `subject.`. `None` reads as an anonymous
    /// subject, so a condition that needs a real attribute stays unresolved.
    pub subject: Option<&'a Subject>,
    /// The resource of the request, read as `resource.`. `None` reads as an empty resource.
    pub resource: Option<&'a Resource>,
    /// Environment attributes, read as `env.`.
    pub env: &'a Attributes,
    /// Custom condition functions a condition may call.
    pub conditions: &'a ConditionRegistry,
    /// Instant of the decision, in milliseconds since the Unix epoch.
    pub now: Option<u64>,
    /// Where the check writes why a tuple was left out as not in force, for `explain`.
    notes: Option<&'a RefCell<Vec<String>>>,
}

impl<'a> CaveatContext<'a> {
    /// No request and no instant: a tuple with a condition or an expiry is unresolved.
    pub fn none() -> CaveatContext<'static> {
        CaveatContext {
            subject: None,
            resource: None,
            env: &NO_ATTRIBUTES,
            conditions: &NO_CONDITIONS,
            now: None,
            notes: None,
        }
    }

    /// A context with `conditions` and nothing else: no request and no instant.
    ///
    /// Add what the conditions read with [`with_subject`](Self::with_subject),
    /// [`with_resource`](Self::with_resource), [`with_env`](Self::with_env) and [`at`](Self::at).
    pub fn new(conditions: &'a ConditionRegistry) -> Self {
        Self {
            subject: None,
            resource: None,
            env: &NO_ATTRIBUTES,
            conditions,
            now: None,
            notes: None,
        }
    }

    /// Collects why each tuple left out of the check was not in force.
    pub fn with_notes(mut self, notes: &'a RefCell<Vec<String>>) -> Self {
        self.notes = Some(notes);
        self
    }

    /// Sets the subject conditions read as `subject.`.
    pub fn with_subject(mut self, subject: &'a Subject) -> Self {
        self.subject = Some(subject);
        self
    }

    /// Sets the resource conditions read as `resource.`.
    pub fn with_resource(mut self, resource: &'a Resource) -> Self {
        self.resource = Some(resource);
        self
    }

    /// Sets the environment attributes conditions read as `env.`.
    pub fn with_env(mut self, env: &'a Attributes) -> Self {
        self.env = env;
        self
    }

    /// Sets the instant of the decision, in milliseconds since the Unix epoch. Without it a tuple with
    /// an expiry, or a condition that reads the clock, is unresolved.
    pub fn at(mut self, now: Option<u64>) -> Self {
        self.now = now;
        self
    }
}

/// Relation fact: `object#relation@subject`, with an optional condition and expiry.
///
/// Two tuples are the same fact when object, relation and subject agree (that is what a store keys
/// on, and what [`Hash`] reads); writing the same fact again replaces its condition and expiry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Tuple {
    /// The object the relation is on (`document:42`).
    pub object: ObjectRef,
    /// The relation name (`viewer`).
    pub relation: String,
    /// Who holds the relation: an object or a userset.
    pub subject: TupleSubject,
    /// Condition and expiry, flattened into the same JSON object. Empty for a plain tuple.
    #[serde(flatten)]
    pub caveat: TupleCaveat,
}

// Equality compares the caveat too, so `Eq` rests on `Value` (a float that is NaN is not equal to
// itself); the hash reads only the fact, which equal tuples share.
impl Eq for Tuple {}

impl Hash for Tuple {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.object.hash(state);
        self.relation.hash(state);
        self.subject.hash(state);
    }
}

impl fmt::Display for Tuple {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}#{}@{}", self.object, self.relation, self.subject)
    }
}

impl Tuple {
    /// A plain tuple: `subject` has `relation` on `object`, with no condition and no expiry.
    pub fn new(object: ObjectRef, relation: impl Into<String>, subject: ObjectRef) -> Self {
        Self {
            object,
            relation: relation.into(),
            subject: TupleSubject::Object(subject),
            caveat: TupleCaveat::default(),
        }
    }

    /// A tuple whose subject is a userset: everyone who has `set_relation` on `set` has `relation` on
    /// `object` (`document:42#viewer@group:9#member`).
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
            caveat: TupleCaveat::default(),
        }
    }

    /// Guards the tuple with `condition` (read it with `tuple.<name>` for the stored parameters).
    pub fn when(mut self, condition: Condition) -> Self {
        self.caveat.condition = Some(condition);
        self
    }

    /// Stores a parameter the condition reads as `tuple.<name>`.
    pub fn with_param(mut self, name: impl Into<String>, value: impl Into<Value>) -> Self {
        self.caveat.params.insert(name.into(), value.into());
        self
    }

    /// The tuple stops holding at `at`, in milliseconds since the Unix epoch (exclusive).
    pub fn expires_at(mut self, at: u64) -> Self {
        self.caveat.expires_at = Some(at);
        self
    }
}

/// Storage of the tuples. A database implementation queries by `(object, relation)`.
///
/// The engine asks for one `(object, relation)` at a time and drains the answer before it asks the
/// next, never from inside a visitor, so an implementation may answer from a cache it fills on demand
/// (a query per object and relation, memoised) instead of holding every tuple.
///
/// # Examples
///
/// A store over a fixed list, with the default [`try_visit`](TupleStore::try_visit):
///
/// ```
/// use strig::rebac::{TupleStore, TupleSubject};
/// use strig::ObjectRef;
///
/// struct Fixed(Vec<(ObjectRef, String, ObjectRef)>);
///
/// impl TupleStore for Fixed {
///     fn visit(&self, object: &ObjectRef, relation: &str, visitor: &mut dyn FnMut(&TupleSubject)) {
///         for (o, r, s) in &self.0 {
///             if o == object && r == relation {
///                 visitor(&TupleSubject::Object(s.clone()));
///             }
///         }
///     }
/// }
///
/// let store = Fixed(vec![(
///     ObjectRef::new("document", "42"),
///     "viewer".into(),
///     ObjectRef::new("user", "alice"),
/// )]);
/// let mut seen = 0;
/// store.visit(&ObjectRef::new("document", "42"), "viewer", &mut |_| seen += 1);
/// assert_eq!(seen, 1);
/// ```
pub trait TupleStore {
    /// Calls `visitor` with every subject written for `(object, relation)`, in no required order.
    ///
    /// The method cannot report a failure; a store that can fail overrides
    /// [`try_visit`](TupleStore::try_visit) as well.
    fn visit(&self, object: &ObjectRef, relation: &str, visitor: &mut dyn FnMut(&TupleSubject));

    /// Like [`TupleStore::visit`], for a store that can fail to answer.
    ///
    /// A failure is a lazy backend whose query failed or timed out. The relation checks of the engine
    /// call this one, and an error ends the check with [`RebacError::Unavailable`]. It is never read
    /// as "no tuples", which would let a relation that is subtracted (`Rewrite::Exclusion`) open
    /// access. A store that cannot fail keeps the default, which delegates to `visit`.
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

    /// Like [`TupleStore::try_visit`], with the condition and expiry each tuple was written with
    /// (`None` for a tuple that has neither). The relation checks of the engine call this one and
    /// leave out a tuple that is not in force (see [`TupleCaveat::standing`]).
    ///
    /// A store that keeps conditions or expiries must override this: the default hands every tuple
    /// over as unconditional, which is right only for a store that cannot hold a caveat. A wrapper
    /// must forward it, or the caveats it wraps stop applying.
    ///
    /// # Errors
    ///
    /// [`TupleStoreError`] when the answer is unknown. The visitor may already have seen some tuples.
    fn try_visit_guarded(
        &self,
        object: &ObjectRef,
        relation: &str,
        visitor: &mut dyn FnMut(&TupleSubject, Option<&TupleCaveat>),
    ) -> Result<(), TupleStoreError> {
        self.try_visit(object, relation, &mut |subject| visitor(subject, None))
    }
}

/// A [`TupleStore`] could not answer.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
#[error("{message}")]
pub struct TupleStoreError {
    /// What went wrong, for logs. It ends up in [`RebacError::Unavailable`].
    pub message: String,
}

impl TupleStoreError {
    /// An error with `message`.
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

    fn try_visit_guarded(
        &self,
        object: &ObjectRef,
        relation: &str,
        visitor: &mut dyn FnMut(&TupleSubject, Option<&TupleCaveat>),
    ) -> Result<(), TupleStoreError> {
        (**self).try_visit_guarded(object, relation, visitor)
    }
}

/// A [`TupleStore`] that can also be walked from the other side.
///
/// The two extra methods list every object of a kind and every subject of an object. The reverse
/// queries of [`RelationSchema`] (which objects a subject reaches, who reaches an object) are built
/// on them; a database implementation answers each with one indexed query.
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

/// A [`TupleStore`] and [`TupleIndex`] that keeps the tuples in memory.
///
/// A subject is listed once per `(object, relation)`, in insertion order. The store never fails to
/// answer, and it keeps the condition and expiry of each tuple.
#[derive(Debug, Clone, Default)]
pub struct InMemoryTuples {
    map: HashMap<(ObjectRef, String), Subjects>,
}

/// The subjects of one `(object, relation)`: in insertion order, with a set for the membership test.
#[derive(Debug, Clone, Default)]
struct Subjects {
    list: Vec<(TupleSubject, TupleCaveat)>,
    seen: HashSet<TupleSubject>,
}

impl InMemoryTuples {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `false` if the tuple already existed. Writing a tuple that exists replaces its
    /// condition and expiry (the fact is `object#relation@subject`; the caveat is what it carries).
    pub fn insert(&mut self, tuple: Tuple) -> bool {
        let entry = self.map.entry((tuple.object, tuple.relation)).or_default();
        if !entry.seen.insert(tuple.subject.clone()) {
            if let Some(slot) = entry.list.iter_mut().find(|(s, _)| s == &tuple.subject) {
                slot.1 = tuple.caveat;
            }
            return false;
        }
        entry.list.push((tuple.subject, tuple.caveat));
        true
    }

    /// Removes the tuple with the same object, relation and subject, whatever its condition.
    /// Returns `false` if there was none.
    pub fn remove(&mut self, tuple: &Tuple) -> bool {
        let key = (tuple.object.clone(), tuple.relation.clone());
        let Some(entry) = self.map.get_mut(&key) else {
            return false;
        };
        if !entry.seen.remove(&tuple.subject) {
            return false;
        }
        entry.list.retain(|(s, _)| s != &tuple.subject);
        true
    }

    /// Number of tuples held.
    pub fn len(&self) -> usize {
        self.map.values().map(|e| e.list.len()).sum()
    }

    /// True when no tuple is held.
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
            for (subject, _) in &subjects.list {
                visitor(subject);
            }
        }
    }

    fn try_visit_guarded(
        &self,
        object: &ObjectRef,
        relation: &str,
        visitor: &mut dyn FnMut(&TupleSubject, Option<&TupleCaveat>),
    ) -> Result<(), TupleStoreError> {
        if let Some(subjects) = self.map.get(&(object.clone(), relation.to_string())) {
            for (subject, caveat) in &subjects.list {
                visitor(subject, (!caveat.is_empty()).then_some(caveat));
            }
        }
        Ok(())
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
                subjects.list.iter().for_each(|(s, _)| visitor(relation, s));
            }
        }
    }
}

/// A tuple store with the contextual tuples of one request laid over it.
///
/// A contextual tuple is read exactly like a stored one, with its condition and expiry. When it has
/// the same identity (object, relation, subject) as a stored tuple, the contextual one replaces it,
/// caveat included: the request says what is true for this decision. Among contextual tuples with
/// the same identity the last one wins. Nothing is written to the underlying store.
pub(crate) struct Layered<'a, B: ?Sized> {
    base: Option<&'a B>,
    extra: &'a [Tuple],
}

impl<'a, B: ?Sized> Layered<'a, B> {
    /// `None` when there is nothing to read: no store and no contextual tuple.
    pub(crate) fn new(base: Option<&'a B>, extra: &'a [Tuple]) -> Option<Self> {
        (base.is_some() || !extra.is_empty()).then_some(Self { base, extra })
    }

    /// The contextual tuples of `(object, relation)`, one per subject (the last wins).
    fn layer<'t>(&'t self, object: &ObjectRef, relation: &str) -> Vec<&'t Tuple> {
        let mut out: Vec<&Tuple> = Vec::new();
        for tuple in self
            .extra
            .iter()
            .filter(|t| &t.object == object && t.relation == relation)
        {
            match out.iter_mut().find(|t| t.subject == tuple.subject) {
                Some(slot) => *slot = tuple,
                None => out.push(tuple),
            }
        }
        out
    }
}

impl<B: TupleStore + ?Sized> TupleStore for Layered<'_, B> {
    fn visit(&self, object: &ObjectRef, relation: &str, visitor: &mut dyn FnMut(&TupleSubject)) {
        let layer = self.layer(object, relation);
        if let Some(base) = self.base {
            base.visit(object, relation, &mut |s| {
                if !layer.iter().any(|t| &t.subject == s) {
                    visitor(s);
                }
            });
        }
        layer.iter().for_each(|t| visitor(&t.subject));
    }

    fn try_visit(
        &self,
        object: &ObjectRef,
        relation: &str,
        visitor: &mut dyn FnMut(&TupleSubject),
    ) -> Result<(), TupleStoreError> {
        let layer = self.layer(object, relation);
        if let Some(base) = self.base {
            base.try_visit(object, relation, &mut |s| {
                if !layer.iter().any(|t| &t.subject == s) {
                    visitor(s);
                }
            })?;
        }
        layer.iter().for_each(|t| visitor(&t.subject));
        Ok(())
    }

    fn try_visit_guarded(
        &self,
        object: &ObjectRef,
        relation: &str,
        visitor: &mut dyn FnMut(&TupleSubject, Option<&TupleCaveat>),
    ) -> Result<(), TupleStoreError> {
        let layer = self.layer(object, relation);
        if let Some(base) = self.base {
            base.try_visit_guarded(object, relation, &mut |s, caveat| {
                if !layer.iter().any(|t| &t.subject == s) {
                    visitor(s, caveat);
                }
            })?;
        }
        layer
            .iter()
            .for_each(|t| visitor(&t.subject, (!t.caveat.is_empty()).then_some(&t.caveat)));
        Ok(())
    }
}

impl<B: TupleIndex + ?Sized> TupleIndex for Layered<'_, B> {
    fn visit_objects(&self, kind: &str, visitor: &mut dyn FnMut(&ObjectRef)) {
        if let Some(base) = self.base {
            base.visit_objects(kind, visitor);
        }
        self.extra
            .iter()
            .filter(|t| t.object.kind == kind)
            .for_each(|t| visitor(&t.object));
    }

    fn visit_subjects(&self, object: &ObjectRef, visitor: &mut dyn FnMut(&str, &TupleSubject)) {
        if let Some(base) = self.base {
            base.visit_subjects(object, &mut |relation, s| {
                let replaced = self
                    .extra
                    .iter()
                    .any(|t| &t.object == object && t.relation == relation && &t.subject == s);
                if !replaced {
                    visitor(relation, s);
                }
            });
        }
        let mut seen: Vec<(&str, &TupleSubject)> = Vec::new();
        for t in self.extra.iter().filter(|t| &t.object == object) {
            if !seen.contains(&(t.relation.as_str(), &t.subject)) {
                seen.push((t.relation.as_str(), &t.subject));
                visitor(&t.relation, &t.subject);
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
        /// The relation on the same object that implies this one.
        relation: String,
    },
    /// Follows `tupleset` to the parent object and checks `computed` there (`parent->member`).
    TupleToUserset {
        /// Relation on this object whose subjects are the parents (`parent`).
        tupleset: String,
        /// Relation checked on each parent (`member`).
        computed: String,
    },
    /// Holds when any of the rewrites holds. An empty union never holds.
    Union {
        /// The alternatives.
        of: Vec<Rewrite>,
    },
    /// Holds when all of the rewrites hold. An empty intersection never holds.
    Intersection {
        /// The rewrites that must all hold.
        of: Vec<Rewrite>,
    },
    /// Holds when `base` holds and `subtract` does not (`but not`).
    ///
    /// When what `subtract` removes cannot be settled (a cycle, a tuple whose condition cannot be
    /// evaluated), the check ends in [`RebacError::Cycle`] or [`RebacError::Undecided`] instead of
    /// reading it as "removes nothing".
    Exclusion {
        /// What is granted before the subtraction.
        base: Box<Rewrite>,
        /// What is taken away from `base`.
        subtract: Box<Rewrite>,
    },
}

impl Rewrite {
    /// [`Rewrite::Computed`]: the relation `relation` on the same object implies this one.
    pub fn computed(relation: impl Into<String>) -> Self {
        Self::Computed {
            relation: relation.into(),
        }
    }

    /// [`Rewrite::TupleToUserset`]: follow `tupleset` to the parent and check `computed` there.
    pub fn from_parent(tupleset: impl Into<String>, computed: impl Into<String>) -> Self {
        Self::TupleToUserset {
            tupleset: tupleset.into(),
            computed: computed.into(),
        }
    }

    /// [`Rewrite::Union`] of `of`.
    pub fn union(of: impl IntoIterator<Item = Rewrite>) -> Self {
        Self::Union {
            of: of.into_iter().collect(),
        }
    }

    /// [`Rewrite::Intersection`] of `of`.
    pub fn intersection(of: impl IntoIterator<Item = Rewrite>) -> Self {
        Self::Intersection {
            of: of.into_iter().collect(),
        }
    }

    /// [`Rewrite::Exclusion`]: `base` without `subtract`.
    pub fn exclusion(base: Rewrite, subtract: Rewrite) -> Self {
        Self::Exclusion {
            base: Box::new(base),
            subtract: Box::new(subtract),
        }
    }
}

static THIS: Rewrite = Rewrite::This;

/// Why a relation check could not be settled.
///
/// Every variant means "undecided", never "no": a caller that decides access must treat an error as a
/// denial.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum RebacError {
    /// The derivation is deeper than the limit (the value). A cycle outside an exclusion does not
    /// raise it; that path reads as `false`.
    #[error("maximum relation depth ({0}) exceeded")]
    DepthExceeded(usize),
    /// The check would evaluate more than the allowed `(object, relation)` nodes (the value, see
    /// [`DEFAULT_MAX_NODES`]).
    #[error("relation node budget ({0}) exceeded")]
    BudgetExceeded(usize),
    /// The relation being exclusion-subtracted is derived from itself, so its answer is undefined.
    #[error("relation cycle under an exclusion")]
    Cycle,
    /// The tuple store could not answer ([`TupleStore::try_visit`]); the check is undecided.
    #[error("tuple store unavailable: {0}")]
    Unavailable(String),
    /// The answer depends on a tuple whose condition or expiry cannot be evaluated, where "no" would
    /// open access: one that subtracts (`but not`), or one behind a `deny` grant.
    #[error("tuple with an undecidable condition or expiry: {0}")]
    Undecided(String),
}

/// Default of the most `(object, relation)` nodes one [`RelationSchema::check`] may evaluate.
pub const DEFAULT_MAX_NODES: usize = 10_000;

/// Derivation rules by `(object kind, relation)`. A relation with no rule is [`Rewrite::This`].
#[derive(Debug, Clone, Default)]
pub struct RelationSchema {
    rules: HashMap<(String, String), Rewrite>,
}

impl RelationSchema {
    /// An empty schema: every relation is [`Rewrite::This`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the rule of `relation` on objects of `kind`, replacing an earlier one.
    pub fn relation(mut self, kind: impl Into<String>, relation: impl Into<String>, rewrite: Rewrite) -> Self {
        self.rules.insert((kind.into(), relation.into()), rewrite);
        self
    }

    /// The rule of `relation` on objects of `kind`; [`Rewrite::This`] when none was set.
    pub fn rewrite(&self, kind: &str, relation: &str) -> &Rewrite {
        self.rules
            .get(&(kind.to_string(), relation.to_string()))
            .unwrap_or(&THIS)
    }

    /// Does `subject` have `relation` on `object`?
    ///
    /// `max_depth` bounds how many rewrite steps (computed relations, parents, usersets) one
    /// derivation may follow. At most [`DEFAULT_MAX_NODES`] `(object, relation)` nodes are evaluated.
    /// A tuple with a condition or an expiry is not in force here: this call has no request and no
    /// instant (see [`RelationSchema::check_with`]).
    ///
    /// # Errors
    ///
    /// [`RebacError::DepthExceeded`] and [`RebacError::BudgetExceeded`] when a bound is hit,
    /// [`RebacError::Cycle`] when a relation under an exclusion is derived from itself, and
    /// [`RebacError::Unavailable`] when the store cannot answer.
    ///
    /// # Examples
    ///
    /// ```
    /// use strig::rebac::{InMemoryTuples, RelationSchema, Rewrite, Tuple};
    /// use strig::ObjectRef;
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let schema = RelationSchema::new().relation(
    ///     "folder",
    ///     "viewer",
    ///     Rewrite::union([Rewrite::This, Rewrite::from_parent("parent", "viewer")]),
    /// );
    /// let mut store = InMemoryTuples::new();
    /// let (inner, outer) = (ObjectRef::new("folder", "inner"), ObjectRef::new("folder", "outer"));
    /// let ana = ObjectRef::new("user", "ana");
    /// store.insert(Tuple::new(inner.clone(), "parent", outer.clone()));
    /// store.insert(Tuple::new(outer, "viewer", ana.clone()));
    ///
    /// assert!(schema.check(&store, &inner, "viewer", &ana, 10)?);
    /// assert!(!schema.check(&store, &inner, "viewer", &ObjectRef::new("user", "bo"), 10)?);
    /// # Ok(())
    /// # }
    /// ```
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
    ///
    /// # Errors
    ///
    /// The same as [`RelationSchema::check`], with the budget set to `max_nodes`.
    pub fn check_bounded(
        &self,
        store: &dyn TupleStore,
        object: &ObjectRef,
        relation: &str,
        subject: &ObjectRef,
        max_depth: usize,
        max_nodes: usize,
    ) -> Result<bool, RebacError> {
        self.check_with(
            store,
            object,
            relation,
            subject,
            max_depth,
            max_nodes,
            &CaveatContext::none(),
        )
    }

    /// Like [`RelationSchema::check_bounded`], with the context the tuples' conditions and expiries
    /// read (see [`CaveatContext`]).
    ///
    /// A tuple that is not in force is left out; one whose condition cannot
    /// be evaluated is left out too, and when it sits under a `but not` the check ends with
    /// [`RebacError::Undecided`] instead of reading it as absent.
    ///
    /// # Errors
    ///
    /// The same as [`RelationSchema::check`], plus [`RebacError::Undecided`] when a tuple under a
    /// `but not` has a condition or expiry that cannot be evaluated.
    #[allow(clippy::too_many_arguments)]
    pub fn check_with(
        &self,
        store: &dyn TupleStore,
        object: &ObjectRef,
        relation: &str,
        subject: &ObjectRef,
        max_depth: usize,
        max_nodes: usize,
        caveats: &CaveatContext<'_>,
    ) -> Result<bool, RebacError> {
        Checker::new(self, store, subject, max_depth, max_nodes, caveats).relation(object, relation, 0)
    }

    /// [`RelationSchema::check_with`] for a `deny`, where "cannot tell" must not read as "no": when the
    /// answer is false and a tuple that could not be told in force would make it true, the check ends
    /// with [`RebacError::Undecided`]. An undecided tuple that leads to someone else changes nothing.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn check_for_denial(
        &self,
        store: &dyn TupleStore,
        object: &ObjectRef,
        relation: &str,
        subject: &ObjectRef,
        max_depth: usize,
        max_nodes: usize,
        caveats: &CaveatContext<'_>,
    ) -> Result<bool, RebacError> {
        let mut checker = Checker::new(self, store, subject, max_depth, max_nodes, caveats);
        if checker.relation(object, relation, 0)? {
            return Ok(true);
        }
        let Some(why) = checker.unresolved.take() else {
            return Ok(false);
        };
        // The second pass meets the lapsed tuples again: their notes are already there.
        let noted = caveats.notes.map(|notes| notes.borrow().len());
        let mut checker = Checker::new(self, store, subject, max_depth, max_nodes, caveats);
        checker.assume = true;
        let possible = checker.relation(object, relation, 0);
        if let (Some(notes), Some(noted)) = (caveats.notes, noted) {
            notes.borrow_mut().truncate(noted);
        }
        match possible? {
            true => Err(RebacError::Undecided(why)),
            false => Ok(false),
        }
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
        self.objects_with_in(
            index,
            kind,
            relation,
            subject,
            max_depth,
            max_nodes,
            &CaveatContext::none(),
        )
    }

    /// Like [`RelationSchema::objects_with_bounded`], with what the conditions and expiries of
    /// tuples read (see [`CaveatContext`]). An object whose derivation ends undecided is reported
    /// in the second list.
    #[allow(clippy::too_many_arguments)]
    pub fn objects_with_in(
        &self,
        index: &dyn TupleIndex,
        kind: &str,
        relation: &str,
        subject: &ObjectRef,
        max_depth: usize,
        max_nodes: usize,
        caveats: &CaveatContext<'_>,
    ) -> (BTreeSet<ObjectRef>, BTreeSet<ObjectRef>) {
        Self::objects_where(index, kind, |object| {
            self.check_with(index, object, relation, subject, max_depth, max_nodes, caveats)
        })
    }

    /// The objects of `kind` where `check` says yes, and those where it has no answer.
    pub(crate) fn objects_where(
        index: &dyn TupleIndex,
        kind: &str,
        check: impl Fn(&ObjectRef) -> Result<bool, RebacError>,
    ) -> (BTreeSet<ObjectRef>, BTreeSet<ObjectRef>) {
        let mut candidates = BTreeSet::new();
        index.visit_objects(kind, &mut |o| {
            candidates.insert(o.clone());
        });
        let mut holds = BTreeSet::new();
        let mut failed = BTreeSet::new();
        for object in candidates {
            match check(&object) {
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
        self.subjects_of_in(index, object, relation, max_depth, &CaveatContext::none())
    }

    /// Like [`RelationSchema::subjects_of`], leaving out the tuples that are known not to be in
    /// force (an expiry that has passed at `caveats.now`, a condition that is false). A tuple whose
    /// condition cannot be evaluated stays: the answer lists who *may* hold the relation.
    ///
    /// # Errors
    ///
    /// [`RebacError::DepthExceeded`] when the derivation is deeper than `max_depth`.
    pub fn subjects_of_in(
        &self,
        index: &dyn TupleIndex,
        object: &ObjectRef,
        relation: &str,
        max_depth: usize,
        caveats: &CaveatContext<'_>,
    ) -> Result<Vec<TupleSubject>, RebacError> {
        let mut out = Collected {
            caveats,
            list: Vec::new(),
            seen: HashSet::new(),
        };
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
        out: &mut Collected<'_>,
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
        out: &mut Collected<'_>,
    ) -> Result<(), RebacError> {
        match rewrite {
            Rewrite::This => {
                let caveats = out.caveats;
                index
                    .try_visit_guarded(object, relation, &mut |s, caveat| {
                        if caveat.is_some_and(|c| c.standing(caveats) == Standing::Lapsed) {
                            return;
                        }
                        if out.seen.insert(s.clone()) {
                            out.list.push(s.clone());
                        }
                    })
                    .map_err(|error| RebacError::Unavailable(error.message))
            }
            Rewrite::Computed { relation: other } => {
                self.collect_subjects(index, object, other, depth + 1, max_depth, visiting, out)
            }
            Rewrite::TupleToUserset { tupleset, computed } => {
                let mut parents = Vec::new();
                let caveats = out.caveats;
                index
                    .try_visit_guarded(object, tupleset, &mut |s, caveat| {
                        if caveat.is_none_or(|c| c.standing(caveats) != Standing::Lapsed) {
                            parents.push(s.clone());
                        }
                    })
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
struct Collected<'a> {
    caveats: &'a CaveatContext<'a>,
    list: Vec<TupleSubject>,
    seen: HashSet<TupleSubject>,
}

struct Checker<'a> {
    schema: &'a RelationSchema,
    store: &'a dyn TupleStore,
    subject: &'a ObjectRef,
    caveats: &'a CaveatContext<'a>,
    max_depth: usize,
    max_nodes: usize,
    nodes: usize,
    /// The nodes being evaluated, with their position in the stack.
    visiting: HashMap<(ObjectRef, String), usize>,
    /// Finished nodes whose answer does not depend on the nodes above them.
    memo: HashMap<(ObjectRef, String), (bool, Option<String>)>,
    /// The highest stack position (smallest index) of a node still being evaluated that the current
    /// evaluation ran into; `usize::MAX` for none.
    low: usize,
    /// Why a tuple met so far could not be told in force or not. While it is set, no answer is
    /// memoised: a later question under a `but not` must see the same doubt.
    unresolved: Option<String>,
    /// Asks whether the relation could hold instead of whether it does: a tuple that cannot be told in
    /// force counts, except under a `but not`, where it counts for nothing.
    assume: bool,
}

impl<'a> Checker<'a> {
    fn new(
        schema: &'a RelationSchema,
        store: &'a dyn TupleStore,
        subject: &'a ObjectRef,
        max_depth: usize,
        max_nodes: usize,
        caveats: &'a CaveatContext<'a>,
    ) -> Self {
        Self {
            schema,
            store,
            subject,
            caveats,
            max_depth,
            max_nodes,
            nodes: 0,
            visiting: HashMap::new(),
            memo: HashMap::new(),
            low: usize::MAX,
            unresolved: None,
            assume: false,
        }
    }

    fn relation(&mut self, object: &ObjectRef, relation: &str, depth: usize) -> Result<bool, RebacError> {
        if depth > self.max_depth {
            return Err(RebacError::DepthExceeded(self.max_depth));
        }
        let key = (object.clone(), relation.to_string());
        if let Some((answer, doubt)) = self.memo.get(&key) {
            if self.unresolved.is_none() {
                self.unresolved.clone_from(doubt);
            }
            return Ok(*answer);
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
        let outer_unresolved = self.unresolved.take();
        let schema = self.schema;
        let result = self.eval(schema.rewrite(&object.kind, relation), object, relation, depth);
        self.visiting.remove(&key);
        let own_low = self.low;
        let doubt = self.unresolved.take();
        if own_low >= position {
            // Nothing above this node was reached, so the answer holds wherever it is asked, together
            // with the doubt a tuple on the way left.
            if let Ok(answer) = result.as_ref() {
                self.memo.insert(key, (*answer, doubt.clone()));
            }
            self.low = outer_low;
        } else {
            self.low = outer_low.min(own_low);
        }
        self.unresolved = outer_unresolved.or(doubt);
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
                let outer_unresolved = self.unresolved.take();
                // What is subtracted answers the opposite question, so its answers are kept apart.
                let assume = std::mem::take(&mut self.assume);
                let kept = assume.then(|| std::mem::take(&mut self.memo));
                let subtracted = self.eval(subtract, object, relation, depth);
                self.assume = assume;
                if let Some(kept) = kept {
                    self.memo = kept;
                }
                let cycle = self.low != usize::MAX;
                self.low = outer_low.min(self.low);
                let doubt = self.unresolved.take();
                self.unresolved = outer_unresolved.or(doubt.clone());
                // Likewise a tuple of `subtract` that cannot be told in force: not "subtracts nothing".
                match subtracted? {
                    true => Ok(false),
                    false if cycle => Err(RebacError::Cycle),
                    false if assume => Ok(true),
                    false => match doubt {
                        Some(why) => Err(RebacError::Undecided(why)),
                        None => Ok(true),
                    },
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

    /// The subjects of `(object, relation)` whose tuples are in force. A tuple that cannot be told
    /// in force is left out and remembered in `unresolved`.
    fn subjects(&mut self, object: &ObjectRef, relation: &str) -> Result<Vec<TupleSubject>, RebacError> {
        let mut out = Vec::new();
        let mut doubt: Option<String> = None;
        let (caveats, assume) = (self.caveats, self.assume);
        self.store
            .try_visit_guarded(object, relation, &mut |subject, caveat| match caveat
                .map_or(Standing::Holds, |c| c.standing(caveats))
            {
                Standing::Holds => out.push(subject.clone()),
                Standing::Lapsed => {
                    if let Some(notes) = caveats.notes {
                        let why = match (caveat.and_then(|c| c.expires_at), caveats.now) {
                            (Some(at), Some(now)) if now >= at => format!("expired at {at}"),
                            _ => "its condition is false".to_string(),
                        };
                        notes
                            .borrow_mut()
                            .push(format!("tuple {object}#{relation}@{subject} is not in force: {why}"));
                    }
                }
                Standing::Unknown(why) => {
                    doubt.get_or_insert(why);
                    if assume {
                        out.push(subject.clone());
                    }
                }
            })
            .map_err(|error| RebacError::Unavailable(error.message))?;
        if doubt.is_some() && self.unresolved.is_none() {
            self.unresolved = doubt;
        }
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
