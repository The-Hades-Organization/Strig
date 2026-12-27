//! Where the policy and the grants come from.
//!
//! The server reads everything it decides from a [`DecisionSource`], once per request. Implement the
//! trait over your own store, or start with [`MemorySource`] for tests and examples. What one read
//! returns is a [`Snapshot`].

use std::borrow::Cow;
use std::collections::HashMap;
use std::error::Error;
use std::sync::{Arc, PoisonError, RwLock};

use async_trait::async_trait;
use strig::{Engine, Grant, InMemoryTuples, Revision, RoleAssignment, Subject};

/// Why a source could not load. Any variant makes the server answer 503: no source, no allow.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SourceError {
    /// The store behind the source did not answer, or answered something unusable.
    #[error("the grant source is unavailable")]
    Unavailable(#[source] Box<dyn Error + Send + Sync>),
}

impl SourceError {
    /// Wraps the failure of the store behind the source as [`SourceError::Unavailable`].
    ///
    /// The cause is logged by the server and never sent to the caller.
    pub fn unavailable(cause: impl Into<Box<dyn Error + Send + Sync>>) -> Self {
        Self::Unavailable(cause.into())
    }
}

/// Everything one answer reads: the engine (catalog, roles, strategy, overrides), the grants and
/// the ReBAC tuples. The server does not cache it: it asks the source for each request, so a
/// source that wants a cache keeps its own.
#[derive(Clone)]
#[non_exhaustive]
pub struct Snapshot {
    /// The engine that decides: catalog, roles, strategy and overrides.
    pub engine: Arc<Engine>,
    /// Every grant the decision may read. The cost of a batch or a listing grows with this length.
    pub grants: Vec<Grant>,
    /// The relation tuples for ReBAC checks, or `None` when the data has none. Without them a
    /// relation grant never matches.
    pub tuples: Option<InMemoryTuples>,
    /// The revision of the data this snapshot was read at, when the store numbers its writes. A
    /// request that requires a `min_revision` is answered only from a snapshot that has reached it.
    pub revision: Option<Revision>,
    /// Stored roles by subject kind and id, set with [`Snapshot::with_roles`].
    roles: HashMap<String, HashMap<String, Vec<RoleAssignment>>>,
}

impl Snapshot {
    /// A snapshot of `grants` under `engine`, with no tuples and no revision.
    ///
    /// A request that requires a `min_revision` is refused with `revision_mismatch` while the
    /// snapshot has no revision; add one with [`Snapshot::with_revision`].
    pub fn new(engine: Arc<Engine>, grants: Vec<Grant>) -> Self {
        Self {
            engine,
            grants,
            tuples: None,
            revision: None,
            roles: HashMap::new(),
        }
    }

    /// Records the revision of the data of this snapshot. Read it before the grants: a revision
    /// older than the data is a safe claim, a newer one lets stale data pass for fresh.
    #[must_use]
    pub fn with_revision(mut self, revision: Revision) -> Self {
        self.revision = Some(revision);
        self
    }

    /// Sets the relation tuples that ReBAC grants and checks read.
    #[must_use]
    pub fn with_tuples(mut self, tuples: InMemoryTuples) -> Self {
        self.tuples = Some(tuples);
        self
    }

    /// Sets the roles the store holds for its subjects, one pair per assignment.
    ///
    /// The subject of a request then holds these roles **besides** the ones the request gives it, on
    /// every route that decides for a subject. Only `kind` and `id` of the [`Subject`] of a pair are
    /// read; a pair without an `id` is ignored. Without this call a subject holds what the request says
    /// and nothing else.
    #[must_use]
    pub fn with_roles(mut self, roles: impl IntoIterator<Item = (Subject, RoleAssignment)>) -> Self {
        self.roles.clear();
        for (subject, role) in roles {
            let Some(id) = subject.id else { continue };
            self.roles
                .entry(subject.kind)
                .or_default()
                .entry(id)
                .or_default()
                .push(role);
        }
        self
    }

    /// `subject` with the stored roles it does not already carry.
    pub(crate) fn holder<'a>(&self, subject: &'a Subject) -> Cow<'a, Subject> {
        let stored = subject
            .id
            .as_ref()
            .and_then(|id| self.roles.get(&subject.kind)?.get(id));
        let Some(stored) = stored else {
            return Cow::Borrowed(subject);
        };
        let mut holder = subject.clone();
        for role in stored {
            if !holder.roles.contains(role) {
                holder.roles.push(role.clone());
            }
        }
        Cow::Owned(holder)
    }
}

/// The loader the embedder provides.
///
/// Called once per request, so an implementation that is slow or remote should keep its own cache.
/// The call runs inside the request deadline and is dropped when the deadline passes.
///
/// # Examples
///
/// ```
/// use std::sync::Arc;
///
/// use async_trait::async_trait;
/// use strig::{Catalog, Engine};
/// use strig_server::{DecisionSource, Snapshot, SourceError};
///
/// struct Fixed(Arc<Snapshot>);
///
/// #[async_trait]
/// impl DecisionSource for Fixed {
///     async fn snapshot(&self) -> Result<Arc<Snapshot>, SourceError> {
///         Ok(Arc::clone(&self.0))
///     }
/// }
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let catalog = Catalog::builder().target_kinds(["doc"]).build()?;
/// let engine = Arc::new(Engine::builder(catalog).build()?);
/// let _source = Fixed(Arc::new(Snapshot::new(engine, Vec::new())));
/// # Ok(())
/// # }
/// ```
#[async_trait]
pub trait DecisionSource: Send + Sync + 'static {
    /// Loads the data of one answer.
    ///
    /// # Errors
    ///
    /// [`SourceError::Unavailable`] when it cannot; the server answers 503 and denies.
    async fn snapshot(&self) -> Result<Arc<Snapshot>, SourceError>;
}

/// A source that keeps one snapshot in memory.
///
/// For tests and examples; [`MemorySource::replace`] swaps the data without restarting the server.
pub struct MemorySource {
    current: RwLock<Arc<Snapshot>>,
}

impl MemorySource {
    /// A source that answers every request with `snapshot`.
    pub fn new(snapshot: Snapshot) -> Self {
        Self {
            current: RwLock::new(Arc::new(snapshot)),
        }
    }

    /// Swaps the snapshot. Requests already running keep the one they read; later ones see `snapshot`.
    pub fn replace(&self, snapshot: Snapshot) {
        // A poisoned lock still holds a whole `Arc`: nothing half-written can be behind it.
        *self.current.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(snapshot);
    }
}

#[async_trait]
impl DecisionSource for MemorySource {
    async fn snapshot(&self) -> Result<Arc<Snapshot>, SourceError> {
        Ok(Arc::clone(&self.current.read().unwrap_or_else(PoisonError::into_inner)))
    }
}
