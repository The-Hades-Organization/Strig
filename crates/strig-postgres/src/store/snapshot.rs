//! In-memory snapshots of the grants and the tuples, loaded from Postgres.
//!
//! The core does no IO: [`GrantSource`] and [`TupleStore`] are synchronous. [`PgStore`] keeps a
//! snapshot of each table in memory, serves the engine from it, and reloads it when the transport
//! delivers a [`Change`]. A store only exists loaded: [`PgStore::load`] reads the tables before it
//! returns, so the engine never decides over an empty set that would be missing a deny.

use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use strig::{
    Grant, GrantIndex, GrantSource, ObjectRef, Reached, Resource, Revision, Subject, SubjectMatcher, TupleIndex,
};
use strig::{TupleCaveat, TupleStore, TupleStoreError, TupleSubject};
use strig_sync::{Change, ChangeKind};
use tokio::sync::broadcast::{self, error::RecvError};
use tokio::task::JoinHandle;
use tokio_postgres::{Client, GenericClient, NoTls};

use super::sets::{GrantSet, TupleSet};
use crate::query::{PgQueryError, PgTables};

struct Shared {
    grants: RwLock<Arc<GrantSet>>,
    tuples: RwLock<Arc<TupleSet>>,
    stale: AtomicBool,
    /// Held across a read of the database and the swap that applies it, so a full reload never
    /// overwrites a change applied after it started reading.
    gate: tokio::sync::Mutex<()>,
    /// The latest revision a change carried; it only moves forward.
    revision: Mutex<Option<Revision>>,
}

fn read<T: Clone>(slot: &RwLock<T>) -> T {
    slot.read().unwrap_or_else(|poisoned| poisoned.into_inner()).clone()
}

fn replace<T>(slot: &RwLock<T>, value: T) {
    *slot.write().unwrap_or_else(|poisoned| poisoned.into_inner()) = value;
}

/// What a notice makes the store reload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reload {
    Grants,
    Tuples,
    Both,
}

impl Reload {
    fn for_change(change: &Change) -> Option<Self> {
        match change.kind {
            ChangeKind::Grants => Some(Self::Grants),
            ChangeKind::Tuples => Some(Self::Tuples),
            ChangeKind::Resync => Some(Self::Both),
            _ => None,
        }
    }
}

/// The grants and the tuples of the tables, held in memory.
///
/// [`PgStore::grants`] and [`PgStore::tuples`] hand out the handles the engine reads; they share the
/// snapshot, so a reload is seen by every handle at once.
///
/// A reload that fails keeps the previous snapshot and marks the store [stale](PgStore::is_stale):
/// the engine keeps deciding over the last set it knew, so wire `is_stale` to the readiness probe of
/// the service and drain the instance if it stays so.
#[derive(Clone)]
pub struct PgStore {
    tables: PgTables,
    shared: Arc<Shared>,
}

impl PgStore {
    /// Reads both tables and returns the store.
    ///
    /// # Errors
    ///
    /// [`PgQueryError::Database`] or [`PgQueryError::Decode`] when a table cannot be read.
    #[cfg_attr(
        feature = "tracing",
        tracing::instrument(name = "strig.postgres.store.load", level = "info", skip_all)
    )]
    pub async fn load<C: GenericClient>(client: &C, tables: PgTables) -> Result<Self, PgQueryError> {
        let grants = tables.all_grants(client).await?;
        let tuples = tables.all_tuples(client).await?;
        Ok(Self {
            tables,
            shared: Arc::new(Shared {
                grants: RwLock::new(Arc::new(GrantSet::build(grants))),
                tuples: RwLock::new(Arc::new(TupleSet::build(tuples))),
                stale: AtomicBool::new(false),
                gate: tokio::sync::Mutex::new(()),
                revision: Mutex::new(None),
            }),
        })
    }

    /// The table names the store reads, and writes through.
    pub fn tables(&self) -> &PgTables {
        &self.tables
    }

    /// The [`GrantSource`] and [`GrantIndex`] over the snapshot.
    pub fn grants(&self) -> PgGrants {
        PgGrants {
            shared: self.shared.clone(),
        }
    }

    /// The [`TupleStore`] and [`TupleIndex`] over the snapshot.
    pub fn tuples(&self) -> PgTuples {
        PgTuples {
            shared: self.shared.clone(),
        }
    }

    /// Reloads both snapshots from the database.
    ///
    /// # Errors
    ///
    /// The error of the read; the previous snapshot stays and the store becomes stale.
    #[cfg_attr(
        feature = "tracing",
        tracing::instrument(name = "strig.postgres.store.reload", level = "info", skip_all)
    )]
    pub async fn reload<C: GenericClient>(&self, client: &C) -> Result<(), PgQueryError> {
        self.reload_part(client, Reload::Both).await
    }

    /// Reloads the grant snapshot.
    ///
    /// # Errors
    ///
    /// As [`PgStore::reload`].
    pub async fn reload_grants<C: GenericClient>(&self, client: &C) -> Result<(), PgQueryError> {
        self.reload_part(client, Reload::Grants).await
    }

    /// Reloads the tuple snapshot.
    ///
    /// # Errors
    ///
    /// As [`PgStore::reload`].
    pub async fn reload_tuples<C: GenericClient>(&self, client: &C) -> Result<(), PgQueryError> {
        self.reload_part(client, Reload::Tuples).await
    }

    /// Brings the snapshots up to date with one notice, touching as little as it can.
    ///
    /// A grant notice that names the grant (`Change::id`, which `commit_mutation` fills in) and a tuple
    /// notice built with [`Change::for_tuple`] read that one row and update the snapshot with it: the
    /// grant is inserted, replaced or removed according to what the table holds now, so a notice that
    /// arrives late or twice applies the current state, never an older one. A notice that names
    /// nothing, a `Resync` and an `id` that does not decode reload the part they concern in full, which
    /// is the recovery path. Other kinds change nothing here.
    ///
    /// Nothing is applied unless the read succeeds, and what is applied becomes visible at once: a
    /// reader sees the snapshot before the notice or after it. On error the previous snapshot stays
    /// and the store becomes [stale](PgStore::is_stale).
    ///
    /// # Errors
    ///
    /// The error of the read.
    #[cfg_attr(
        feature = "tracing",
        tracing::instrument(name = "strig.postgres.store.apply", level = "info", skip_all)
    )]
    pub async fn apply_change<C: GenericClient>(&self, client: &C, change: &Change) -> Result<Applied, PgQueryError> {
        let Some(part) = Reload::for_change(change) else {
            return Ok(Applied::Ignored);
        };
        let result = self.apply(client, change, part).await;
        self.shared.stale.store(result.is_err(), Ordering::Release);
        if result.is_ok()
            && let Some(revision) = &change.revision
        {
            self.note_revision(revision);
        }
        result
    }

    async fn apply<C: GenericClient>(
        &self,
        client: &C,
        change: &Change,
        part: Reload,
    ) -> Result<Applied, PgQueryError> {
        match (part, change.kind) {
            (Reload::Grants, ChangeKind::Grants) if change.id.is_some() => {
                let id = change.id.as_deref().unwrap_or_default();
                let _gate = self.shared.gate.lock().await;
                let grant = self.tables.grant_by_id(client, id).await?;
                let current = read(&self.shared.grants);
                let next = match grant {
                    Some(grant) => current.with(grant),
                    None => current.without(id),
                };
                replace(&self.shared.grants, Arc::new(next));
                Ok(Applied::Delta)
            }
            (Reload::Tuples, ChangeKind::Tuples) if change.tuple().is_some() => {
                let named = change.tuple().expect("checked above");
                let _gate = self.shared.gate.lock().await;
                // The notice names the tuple by its identity; its condition and expiry come from the
                // table, or the tuple would land in the snapshot without them.
                let stored = self.tables.stored_tuple(client, &named).await?;
                let next = match &stored {
                    Some(tuple) => read(&self.shared.tuples).with_presence(tuple, true),
                    None => read(&self.shared.tuples).with_presence(&named, false),
                };
                replace(&self.shared.tuples, Arc::new(next));
                Ok(Applied::Delta)
            }
            _ => {
                let result = self.read_part_locked(client, part).await;
                result.map(|()| Applied::Reloaded)
            }
        }
    }

    async fn read_part_locked<C: GenericClient>(&self, client: &C, part: Reload) -> Result<(), PgQueryError> {
        let _gate = self.shared.gate.lock().await;
        self.read_part(client, part).await
    }

    fn note_revision(&self, revision: &Revision) {
        let mut known = self
            .shared
            .revision
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if known
            .as_ref()
            .is_none_or(|have| have.scope() != revision.scope() || have.reaches(revision) == Reached::Behind)
        {
            *known = Some(revision.clone());
        }
    }

    /// The latest revision a notice applied here carried; it never goes back. `None` until a notice
    /// with a revision is applied.
    pub fn revision(&self) -> Option<Revision> {
        self.shared
            .revision
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// How many grants the snapshot holds, for sizing and metrics.
    pub fn grant_count(&self) -> usize {
        read(&self.shared.grants).len()
    }

    /// Did the last reload fail? Cleared by the next one that succeeds.
    pub fn is_stale(&self) -> bool {
        self.shared.stale.load(Ordering::Acquire)
    }

    async fn reload_part<C: GenericClient>(&self, client: &C, part: Reload) -> Result<(), PgQueryError> {
        let _gate = self.shared.gate.lock().await;
        let result = self.read_part(client, part).await;
        self.shared.stale.store(result.is_err(), Ordering::Release);
        result
    }

    async fn read_part<C: GenericClient>(&self, client: &C, part: Reload) -> Result<(), PgQueryError> {
        let grants = match part {
            Reload::Grants | Reload::Both => Some(self.tables.all_grants(client).await?),
            Reload::Tuples => None,
        };
        let tuples = match part {
            Reload::Tuples | Reload::Both => Some(self.tables.all_tuples(client).await?),
            Reload::Grants => None,
        };
        if let Some(grants) = grants {
            replace(&self.shared.grants, Arc::new(GrantSet::build(grants)));
        }
        if let Some(tuples) = tuples {
            replace(&self.shared.tuples, Arc::new(TupleSet::build(tuples)));
        }
        Ok(())
    }

    /// Applies every notice of `changes` (the receiver of [`strig_sync::Hub::subscribe`]) to the
    /// snapshots, with [`PgStore::apply_change`], until the hub is dropped.
    ///
    /// `connect` opens a connection for each notice (the caller spawns the connection driver, as
    /// [`connect`] does). A receiver that lagged lost notices it cannot name, so it reloads
    /// everything. A notice that fails to apply is retried every `retry` until it succeeds, and the
    /// store reads as stale meanwhile.
    pub fn follow<F, Fut, E>(
        &self,
        mut changes: broadcast::Receiver<Change>,
        connect: F,
        retry: Duration,
    ) -> JoinHandle<()>
    where
        F: Fn() -> Fut + Send + 'static,
        Fut: Future<Output = Result<Client, E>> + Send,
        E: Send,
    {
        let store = self.clone();
        tokio::spawn(async move {
            loop {
                let change = match changes.recv().await {
                    Ok(change) => change,
                    Err(RecvError::Lagged(_)) => Change::resync(),
                    Err(RecvError::Closed) => break,
                };
                if Reload::for_change(&change).is_none() {
                    continue;
                }
                loop {
                    let applied = match connect().await {
                        Ok(client) => store.apply_change(&client, &change).await.is_ok(),
                        Err(_) => {
                            store.shared.stale.store(true, Ordering::Release);
                            false
                        }
                    };
                    if applied {
                        break;
                    }
                    tokio::time::sleep(retry).await;
                }
            }
        })
    }
}

/// What [`PgStore::apply_change`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Applied {
    /// One grant or one tuple was read and the snapshot updated with it.
    Delta,
    /// The part the notice concerns was reloaded in full.
    Reloaded,
    /// The notice does not concern the snapshots.
    Ignored,
}

/// Opens a connection without TLS and spawns its driver. For [`PgStore::follow`].
///
/// # Errors
///
/// The `tokio-postgres` error of the connection.
pub async fn connect(url: &str) -> Result<Client, tokio_postgres::Error> {
    let (client, connection) = tokio_postgres::connect(url, NoTls).await?;
    tokio::spawn(connection);
    Ok(client)
}

/// [`GrantSource`] and [`GrantIndex`] over the snapshot of a [`PgStore`].
///
/// It delivers every grant, in the order of the indexed queries (by id): the engine filters by
/// permission, target, scope, subject, condition and window.
#[derive(Clone)]
pub struct PgGrants {
    shared: Arc<Shared>,
}

impl PgGrants {
    fn each(&self, mut keep: impl FnMut(&Grant) -> bool, visitor: &mut dyn FnMut(&Grant)) {
        let snapshot = read(&self.shared.grants);
        snapshot.iter().filter(|grant| keep(grant)).for_each(visitor);
    }
}

impl GrantSource for PgGrants {
    fn visit(&self, _: &Subject, _: &Resource, visitor: &mut dyn FnMut(&Grant)) {
        self.each(|_| true, visitor);
    }
}

impl GrantIndex for PgGrants {
    fn visit_by_permission(&self, permissions: &[&str], visitor: &mut dyn FnMut(&Grant)) {
        self.each(|grant| permissions.contains(&grant.permission.as_str()), visitor);
    }

    fn visit_by_target_kind(&self, kind: &str, visitor: &mut dyn FnMut(&Grant)) {
        self.each(|grant| grant.target.kind == kind, visitor);
    }

    fn visit_by_subject(&self, subject: &SubjectMatcher, visitor: &mut dyn FnMut(&Grant)) {
        self.each(|grant| &grant.subject == subject, visitor);
    }
}

/// [`TupleStore`] and [`TupleIndex`] over the snapshot of a [`PgStore`].
#[derive(Clone)]
pub struct PgTuples {
    shared: Arc<Shared>,
}

impl TupleStore for PgTuples {
    fn visit(&self, object: &ObjectRef, relation: &str, visitor: &mut dyn FnMut(&TupleSubject)) {
        let snapshot = read(&self.shared.tuples);
        if let Some(subjects) = snapshot.subjects(object, relation) {
            subjects.iter().for_each(|(subject, _)| visitor(subject));
        }
    }

    fn try_visit_guarded(
        &self,
        object: &ObjectRef,
        relation: &str,
        visitor: &mut dyn FnMut(&TupleSubject, Option<&TupleCaveat>),
    ) -> Result<(), TupleStoreError> {
        let snapshot = read(&self.shared.tuples);
        if let Some(subjects) = snapshot.subjects(object, relation) {
            for (subject, caveat) in subjects {
                visitor(subject, (!caveat.is_empty()).then_some(caveat));
            }
        }
        Ok(())
    }
}

impl TupleIndex for PgTuples {
    fn visit_objects(&self, kind: &str, visitor: &mut dyn FnMut(&ObjectRef)) {
        let snapshot = read(&self.shared.tuples);
        // Shards hold the objects in no order; the walk keeps the order the table reads in.
        let mut objects: Vec<&ObjectRef> = snapshot.objects_of(kind).collect();
        objects.sort_unstable_by(|a, b| a.id.cmp(&b.id));
        objects.into_iter().for_each(visitor);
    }

    fn visit_subjects(&self, object: &ObjectRef, visitor: &mut dyn FnMut(&str, &TupleSubject)) {
        let snapshot = read(&self.shared.tuples);
        if let Some(written) = snapshot.written(object) {
            written
                .iter()
                .for_each(|(relation, subject)| visitor(relation, subject));
        }
    }
}
