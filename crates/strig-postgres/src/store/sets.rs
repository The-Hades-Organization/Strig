//! The in-memory sets behind [`crate::PgStore`]: persistent enough that applying one change costs a
//! small copy, not a copy of everything.
//!
//! A reader takes an `Arc` of the whole set and walks it without a lock. A writer builds the next
//! set from the current one, sharing every chunk or shard it did not touch, and swaps it in whole,
//! so a reader sees the set before the change or after it and never half of it.

use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::sync::Arc;

use strig::{Grant, ObjectRef, Tuple, TupleSubject};

/// Grants per chunk when a set is built; a chunk that grows past twice this splits.
const CHUNK: usize = 512;

/// The grants ordered by id (bytewise, so the order does not depend on the collation of the
/// database), in chunks that a change copies one at a time.
#[derive(Clone, Default)]
pub(crate) struct GrantSet {
    chunks: Vec<Arc<Vec<Arc<Grant>>>>,
    len: usize,
}

impl GrantSet {
    pub(crate) fn build(mut grants: Vec<Grant>) -> Self {
        grants.sort_by(|a, b| a.id.cmp(&b.id));
        grants.dedup_by(|later, first| later.id == first.id);
        let len = grants.len();
        let mut chunks = Vec::with_capacity(len / CHUNK + 1);
        let mut rest = grants.into_iter().map(Arc::new).peekable();
        while rest.peek().is_some() {
            chunks.push(Arc::new(rest.by_ref().take(CHUNK).collect()));
        }
        Self { chunks, len }
    }

    pub(crate) fn len(&self) -> usize {
        self.len
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = &Grant> {
        self.chunks.iter().flat_map(|chunk| chunk.iter().map(|grant| &**grant))
    }

    /// The chunk that holds `id`, or that `id` belongs in.
    fn chunk_for(&self, id: &str) -> usize {
        let after = self
            .chunks
            .partition_point(|chunk| chunk.last().is_some_and(|last| last.id.as_str() < id));
        after.min(self.chunks.len().saturating_sub(1))
    }

    /// The set with `grant` added, or replacing the one with its id.
    #[must_use]
    pub(crate) fn with(&self, grant: Grant) -> Self {
        let mut next = self.clone();
        if next.chunks.is_empty() {
            next.chunks.push(Arc::new(vec![Arc::new(grant)]));
            next.len = 1;
            return next;
        }
        let at = next.chunk_for(&grant.id);
        let mut chunk = Vec::clone(&next.chunks[at]);
        match chunk.binary_search_by(|have| have.id.as_str().cmp(&grant.id)) {
            Ok(position) => chunk[position] = Arc::new(grant),
            Err(position) => {
                chunk.insert(position, Arc::new(grant));
                next.len += 1;
            }
        }
        if chunk.len() > 2 * CHUNK {
            let upper = chunk.split_off(chunk.len() / 2);
            next.chunks[at] = Arc::new(chunk);
            next.chunks.insert(at + 1, Arc::new(upper));
        } else {
            next.chunks[at] = Arc::new(chunk);
        }
        next
    }

    /// The set without the grant `id`; the same set when there is none.
    #[must_use]
    pub(crate) fn without(&self, id: &str) -> Self {
        if self.chunks.is_empty() {
            return self.clone();
        }
        let at = self.chunk_for(id);
        let Ok(position) = self.chunks[at].binary_search_by(|have| have.id.as_str().cmp(id)) else {
            return self.clone();
        };
        let mut next = self.clone();
        let mut chunk = Vec::clone(&next.chunks[at]);
        chunk.remove(position);
        if chunk.is_empty() {
            next.chunks.remove(at);
        } else {
            next.chunks[at] = Arc::new(chunk);
        }
        next.len -= 1;
        next
    }
}

/// Shards of the tuple set; a change copies the one its object hashes to.
const SHARDS: usize = 1024;

#[derive(Clone, Default)]
struct TupleShard {
    subjects: HashMap<(ObjectRef, String), Vec<TupleSubject>>,
    objects: HashMap<String, Vec<ObjectRef>>,
    written: HashMap<ObjectRef, Vec<(String, TupleSubject)>>,
}

impl TupleShard {
    /// Adds a tuple that is known not to be there yet.
    fn push(&mut self, tuple: Tuple) {
        let written = self.written.entry(tuple.object.clone()).or_default();
        if written.is_empty() {
            self.objects
                .entry(tuple.object.kind.clone())
                .or_default()
                .push(tuple.object.clone());
        }
        written.push((tuple.relation.clone(), tuple.subject.clone()));
        self.subjects
            .entry((tuple.object, tuple.relation))
            .or_default()
            .push(tuple.subject);
    }

    fn insert(&mut self, tuple: Tuple) {
        let held = self
            .subjects
            .get(&(tuple.object.clone(), tuple.relation.clone()))
            .is_some_and(|subjects| subjects.contains(&tuple.subject));
        if !held {
            self.push(tuple);
        }
    }

    fn remove(&mut self, tuple: &Tuple) {
        let key = (tuple.object.clone(), tuple.relation.clone());
        let Some(subjects) = self.subjects.get_mut(&key) else {
            return;
        };
        let Some(position) = subjects.iter().position(|subject| subject == &tuple.subject) else {
            return;
        };
        subjects.remove(position);
        if subjects.is_empty() {
            self.subjects.remove(&key);
        }
        if let Some(written) = self.written.get_mut(&tuple.object) {
            if let Some(position) = written
                .iter()
                .position(|(relation, subject)| relation == &tuple.relation && subject == &tuple.subject)
            {
                written.remove(position);
            }
            if written.is_empty() {
                self.written.remove(&tuple.object);
                if let Some(objects) = self.objects.get_mut(&tuple.object.kind) {
                    if let Some(position) = objects.iter().position(|object| object == &tuple.object) {
                        objects.swap_remove(position);
                    }
                    if objects.is_empty() {
                        self.objects.remove(&tuple.object.kind);
                    }
                }
            }
        }
    }
}

fn shard_of(object: &ObjectRef) -> usize {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    object.hash(&mut hasher);
    (hasher.finish() as usize) % SHARDS
}

/// The tuples, indexed the three ways the engine asks, in shards by object.
#[derive(Clone)]
pub(crate) struct TupleSet {
    shards: Vec<Arc<TupleShard>>,
}

impl Default for TupleSet {
    fn default() -> Self {
        Self::build(Vec::new())
    }
}

impl TupleSet {
    /// Builds the set from tuples without repeats (the primary key of the table guarantees it).
    pub(crate) fn build(tuples: Vec<Tuple>) -> Self {
        let mut shards = vec![TupleShard::default(); SHARDS];
        for tuple in tuples {
            shards[shard_of(&tuple.object)].push(tuple);
        }
        Self {
            shards: shards.into_iter().map(Arc::new).collect(),
        }
    }

    pub(crate) fn subjects(&self, object: &ObjectRef, relation: &str) -> Option<&Vec<TupleSubject>> {
        self.shards[shard_of(object)]
            .subjects
            .get(&(object.clone(), relation.to_string()))
    }

    pub(crate) fn objects_of(&self, kind: &str) -> impl Iterator<Item = &ObjectRef> {
        self.shards
            .iter()
            .filter_map(move |shard| shard.objects.get(kind))
            .flatten()
    }

    pub(crate) fn written(&self, object: &ObjectRef) -> Option<&Vec<(String, TupleSubject)>> {
        self.shards[shard_of(object)].written.get(object)
    }

    /// Every tuple, for comparing two sets.
    #[cfg(test)]
    pub(crate) fn all(&self) -> Vec<String> {
        let mut all: Vec<String> = self
            .shards
            .iter()
            .flat_map(|shard| shard.subjects.iter())
            .flat_map(|((object, relation), subjects)| {
                subjects.iter().map(move |subject| format!("{object}#{relation}@{subject}"))
            })
            .collect();
        all.sort();
        all
    }

    /// The set with `tuple` present (`true`) or absent (`false`); either is a no-op when the set
    /// already says so.
    #[must_use]
    pub(crate) fn with_presence(&self, tuple: &Tuple, present: bool) -> Self {
        let at = shard_of(&tuple.object);
        let mut shard = TupleShard::clone(&self.shards[at]);
        if present {
            shard.insert(tuple.clone());
        } else {
            shard.remove(tuple);
        }
        let mut next = self.clone();
        next.shards[at] = Arc::new(shard);
        next
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use strig::{SubjectMatcher, TargetSelector};

    fn grant(id: &str) -> Grant {
        Grant::allow(id, SubjectMatcher::Any, "project.view", TargetSelector::kind("project"))
    }

    fn ids(set: &GrantSet) -> Vec<String> {
        set.iter().map(|grant| grant.id.clone()).collect()
    }

    #[test]
    fn grants_stay_ordered_through_inserts_replacements_and_removals() {
        let mut set = GrantSet::default();
        for id in ["m", "a", "z", "b", "m"] {
            set = set.with(grant(id));
        }
        assert_eq!(ids(&set), ["a", "b", "m", "z"]);
        assert_eq!(set.len(), 4);
        set = set.without("b").without("nope");
        assert_eq!(ids(&set), ["a", "m", "z"]);
        for id in ["a", "m", "z"] {
            set = set.without(id);
        }
        assert_eq!(set.len(), 0);
        assert!(ids(&set).is_empty());
    }

    #[test]
    fn a_chunk_that_grows_splits_and_the_order_holds() {
        let mut set = GrantSet::default();
        let count = 5 * CHUNK;
        for n in (0..count).rev() {
            set = set.with(grant(&format!("g{n:06}")));
        }
        assert_eq!(set.len(), count);
        let listed = ids(&set);
        assert!(listed.windows(2).all(|pair| pair[0] < pair[1]));
        assert!(set.chunks.len() > 1);
        assert_eq!(GrantSet::build((0..count).map(|n| grant(&format!("g{n:06}"))).collect()).len(), count);
    }

    #[test]
    fn a_reader_keeps_the_set_it_took() {
        let before = GrantSet::build(vec![grant("a"), grant("b")]);
        let after = before.with(grant("c")).without("a");
        assert_eq!(ids(&before), ["a", "b"]);
        assert_eq!(ids(&after), ["b", "c"]);
    }

    #[test]
    fn tuples_come_and_go_in_the_three_indexes() {
        let doc = ObjectRef::new("doc", "d1");
        let tuple = Tuple::new(doc.clone(), "viewer", ObjectRef::new("user", "ana"));
        let set = TupleSet::default().with_presence(&tuple, true).with_presence(&tuple, true);
        assert_eq!(set.subjects(&doc, "viewer").map(Vec::len), Some(1));
        assert_eq!(set.objects_of("doc").count(), 1);
        assert_eq!(set.written(&doc).map(Vec::len), Some(1));
        let empty = set.with_presence(&tuple, false).with_presence(&tuple, false);
        assert!(empty.subjects(&doc, "viewer").is_none());
        assert_eq!(empty.objects_of("doc").count(), 0);
        assert!(empty.written(&doc).is_none());
        assert_eq!(set.subjects(&doc, "viewer").map(Vec::len), Some(1));
    }
}
