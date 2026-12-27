//! The storage behind the decision source: memory, Postgres or Redis, one trait.
//!
//! Every method returns an error as text and the callers treat an error as "cannot decide": the
//! source keeps serving the last data it read and the readiness probe fails.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use strig::{Grant, Mutation, RoleAssignment, Subject, Tuple};
use strig_postgres::{PgTables, notify};
use strig_redis::RedisStore;
use strig_sync::Change;
use tokio::sync::{Mutex as AsyncMutex, MutexGuard};
use tokio_postgres::{Client, GenericClient};

use crate::config::{PostgresSection, RedisSection};

const PG_PATIENCE: Duration = Duration::from_secs(5);

/// Everything one snapshot reads from a store.
#[derive(Debug, Clone, Default)]
pub struct Data {
    /// The write counter at the time of the read, taken before the data.
    pub revision: u64,
    pub grants: Vec<Grant>,
    pub tuples: Vec<Tuple>,
    /// The stored roles, when `store.use_roles` says they count.
    pub roles: Option<Vec<(Subject, RoleAssignment)>>,
}

impl Data {
    /// The stored roles of `subject`, or `None` when they are not in use.
    pub fn roles_of(&self, subject: &Subject) -> Option<Vec<RoleAssignment>> {
        let roles = self.roles.as_ref()?;
        let own = roles.iter().filter(|(s, _)| s.id.is_some() && same(s, subject));
        Some(own.map(|(_, role)| role.clone()).collect())
    }
}

/// A change to the data the write API can make.
#[derive(Debug, Clone)]
pub enum Op {
    Mutation(Mutation),
    PutTuple(Tuple),
    DeleteTuple(Tuple),
}

/// What a judge refused with: one entry per violated rule.
#[derive(Debug, Clone)]
pub struct Refused(pub Vec<serde_json::Value>);

/// Why a write did not happen.
#[derive(Debug, Clone)]
pub enum WriteError {
    Refused(Refused),
    Store(String),
}

impl From<String> for WriteError {
    fn from(message: String) -> Self {
        Self::Store(message)
    }
}

/// Decides, from the data as the store holds it at the moment of the write, whether a change may go in.
pub type Judge<'a> = &'a (dyn Fn(&Data) -> Result<(), Refused> + Send + Sync);

#[async_trait]
pub trait Backend: Send + Sync {
    fn name(&self) -> &'static str;
    /// Reads the revision, then the data.
    async fn load(&self) -> Result<Data, String>;
    /// The write counter alone, cheap enough to poll.
    async fn revision(&self) -> Result<u64, String>;
    /// Judges a change with `judge` over the data as it is at that moment, and writes it only if the
    /// judge accepts, as one step no other writer (of this process or another) can interleave with:
    /// two writes that are each fine alone and together break a rule cannot both pass. Returns the
    /// notice to publish, `None` when nothing changed. Tuple writes are not judged.
    async fn commit(&self, op: &Op, judge: Judge<'_>) -> Result<Option<Change>, WriteError>;
    async fn roles_of(&self, kind: &str, id: &str) -> Result<Vec<RoleAssignment>, String>;
    /// Every stored role with its subject, in use or not.
    async fn all_roles(&self) -> Result<Vec<(Subject, RoleAssignment)>, String>;
    /// Fills an empty store with the data of the policy files. A store that has data is left alone.
    async fn seed(&self, grants: &[Grant], tuples: &[Tuple]) -> Result<(), String>;
    /// Takes the data of a newly loaded policy; only the memory store does. What was written through
    /// the API stays.
    ///
    /// # Errors
    ///
    /// The files and a write disagree on the same entry. Nothing changed.
    fn replace_seed(&self, _grants: &[Grant], _tuples: &[Tuple]) -> Result<(), String> {
        Ok(())
    }
}

// ---- memory -------------------------------------------------------------------------------------

/// An entry of the memory store, and what makes two of them the same one.
trait Entry: Clone + PartialEq {
    fn same_key(&self, other: &Self) -> bool;
    /// How the entry is named in a message.
    fn label(&self) -> String;
}

impl Entry for Grant {
    fn same_key(&self, other: &Self) -> bool {
        self.id == other.id
    }

    fn label(&self) -> String {
        format!("grant `{}`", self.id)
    }
}

/// A tuple is the fact `object#relation@subject`: its condition and expiry are not part of what it is,
/// as in the Postgres and Redis stores.
impl Entry for Tuple {
    fn same_key(&self, other: &Self) -> bool {
        self.object == other.object && self.relation == other.relation && self.subject == other.subject
    }

    fn label(&self) -> String {
        format!("tuple `{self}`")
    }
}

/// The entries of the policy files with the writes of the API laid over them, kept apart so that a
/// reload replaces only the first.
struct Layers<T> {
    files: Vec<T>,
    /// Entries of the files the API removed or wrote again. Each holds for as long as the files carry
    /// that very entry.
    hidden: Vec<T>,
    written: Vec<T>,
}

impl<T> Default for Layers<T> {
    fn default() -> Self {
        Self {
            files: Vec::new(),
            hidden: Vec::new(),
            written: Vec::new(),
        }
    }
}

impl<T: Entry> Layers<T> {
    fn current(&self) -> impl Iterator<Item = &T> {
        self.files
            .iter()
            .filter(|entry| !self.hidden.contains(entry))
            .chain(&self.written)
    }

    fn to_vec(&self) -> Vec<T> {
        self.current().cloned().collect()
    }

    /// Takes out the entry `matches` picks, and returns it.
    fn remove(&mut self, matches: impl Fn(&T) -> bool) -> Option<T> {
        let found = self.current().find(|entry| matches(entry)).cloned()?;
        self.written.retain(|entry| !matches(entry));
        for entry in self.files.iter().filter(|entry| matches(entry)) {
            if !self.hidden.contains(entry) {
                self.hidden.push(entry.clone());
            }
        }
        Some(found)
    }

    fn put(&mut self, entry: T) {
        self.remove(|other| other.same_key(&entry));
        self.written.push(entry);
    }

    /// The layers over the entries of newly loaded files, and what the log has to say about the writes
    /// the files take over.
    ///
    /// # Errors
    ///
    /// The files bring a new version of an entry the API wrote or removed. Neither side may lose in
    /// silence: one can be a `deny`, the other the removal of an `allow`.
    fn over(&self, files: &[T]) -> Result<(Self, Vec<String>), String> {
        let mut next = Self::default();
        for entry in files {
            // Written twice in the files, the last one holds.
            next.files.retain(|other| !other.same_key(entry));
            next.files.push(entry.clone());
        }
        let mut notes = Vec::new();
        for entry in &self.hidden {
            let written = self.written.iter().any(|other| other.same_key(entry));
            match next.files.iter().find(|other| other.same_key(entry)) {
                Some(same) if same == entry => next.hidden.push(entry.clone()),
                // What the API wrote in its place is compared with the files below.
                _ if written => {}
                Some(_) => {
                    return Err(format!(
                        "the {} was removed through the API and the files bring another version of it: \
                         write it through the API or leave it out of the files",
                        entry.label()
                    ));
                }
                None => notes.push(format!(
                    "the {} left the files, so its removal through the API is forgotten: if it returns to \
                     the files, it applies",
                    entry.label()
                )),
            }
        }
        for entry in &self.written {
            match next.files.iter().find(|other| other.same_key(entry)) {
                Some(same) if same == entry && !next.hidden.contains(same) => notes.push(format!(
                    "the {} written through the API is in the files, which own it from now on",
                    entry.label()
                )),
                Some(other) if !next.hidden.contains(other) => {
                    return Err(format!(
                        "the {} in the files differs from the one written through the API: \
                         remove it through the API or leave it out of the files",
                        entry.label()
                    ));
                }
                _ => next.written.push(entry.clone()),
            }
        }
        Ok((next, notes))
    }
}

#[derive(Default)]
struct MemoryState {
    revision: u64,
    grants: Layers<Grant>,
    tuples: Layers<Tuple>,
    roles: Vec<(Subject, RoleAssignment)>,
}

/// The data of the policy files and the writes of the API, in memory. Writes live until the process
/// ends; a policy reload replaces the data of the files and keeps them.
#[derive(Default)]
pub struct MemoryBackend {
    state: Mutex<MemoryState>,
    use_roles: bool,
}

impl MemoryBackend {
    pub fn new(use_roles: bool) -> Self {
        Self {
            use_roles,
            ..Self::default()
        }
    }

    fn data(&self, state: &MemoryState) -> Data {
        Data {
            revision: state.revision,
            grants: state.grants.to_vec(),
            tuples: state.tuples.to_vec(),
            roles: self.use_roles.then(|| state.roles.clone()),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, MemoryState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[async_trait]
impl Backend for MemoryBackend {
    fn name(&self) -> &'static str {
        "memory"
    }

    async fn load(&self) -> Result<Data, String> {
        Ok(self.data(&self.lock()))
    }

    async fn revision(&self) -> Result<u64, String> {
        Ok(self.lock().revision)
    }

    async fn commit(&self, op: &Op, judge: Judge<'_>) -> Result<Option<Change>, WriteError> {
        let mut state = self.lock();
        if matches!(op, Op::Mutation(_)) {
            judge(&self.data(&state)).map_err(WriteError::Refused)?;
        }
        let change = match op {
            Op::Mutation(Mutation::Add(grant)) => {
                state.grants.put(grant.clone());
                Some(grant_change(grant))
            }
            Op::Mutation(Mutation::Remove { id }) => state.grants.remove(|g| &g.id == id).as_ref().map(grant_change),
            Op::Mutation(Mutation::AssignRole { subject, role }) => {
                state.roles.retain(|(s, r)| !(same(s, subject) && same_slot(r, role)));
                state.roles.push((subject.clone(), role.clone()));
                Some(role_change(subject, role))
            }
            Op::Mutation(Mutation::RevokeRole { subject, role }) => {
                let before = state.roles.len();
                state.roles.retain(|(s, r)| !(same(s, subject) && same_slot(r, role)));
                (state.roles.len() < before).then(|| role_change(subject, role))
            }
            Op::PutTuple(tuple) => {
                state.tuples.put(tuple.clone());
                Some(tuple_change(tuple))
            }
            Op::DeleteTuple(tuple) => state.tuples.remove(|t| t.same_key(tuple)).as_ref().map(tuple_change),
        };
        if change.is_some() {
            state.revision += 1;
        }
        Ok(change)
    }

    async fn roles_of(&self, kind: &str, id: &str) -> Result<Vec<RoleAssignment>, String> {
        Ok(self
            .lock()
            .roles
            .iter()
            .filter(|(s, _)| s.kind == kind && s.id.as_deref() == Some(id))
            .map(|(_, r)| r.clone())
            .collect())
    }

    async fn all_roles(&self) -> Result<Vec<(Subject, RoleAssignment)>, String> {
        Ok(self.lock().roles.clone())
    }

    async fn seed(&self, grants: &[Grant], tuples: &[Tuple]) -> Result<(), String> {
        self.replace_seed(grants, tuples)
    }

    fn replace_seed(&self, grants: &[Grant], tuples: &[Tuple]) -> Result<(), String> {
        let mut state = self.lock();
        let (grants, grant_notes) = state.grants.over(grants)?;
        let (tuples, tuple_notes) = state.tuples.over(tuples)?;
        state.grants = grants;
        state.tuples = tuples;
        state.revision += 1;
        for note in grant_notes.iter().chain(&tuple_notes) {
            tracing::warn!("{note}");
        }
        Ok(())
    }
}

fn same(a: &Subject, b: &Subject) -> bool {
    a.kind == b.kind && a.id == b.id
}

/// The store keeps one assignment per role and scope, whatever its window.
pub fn same_slot(a: &RoleAssignment, b: &RoleAssignment) -> bool {
    a.role == b.role && a.scope == b.scope
}

fn grant_change(grant: &Grant) -> Change {
    use strig::Anchor;
    let scope = match &grant.target.id {
        Some(id) => Anchor::new(grant.target.kind.clone(), id.clone()),
        None => Anchor::global(),
    };
    Change::grants(scope).with_id(grant.id.clone())
}

fn tuple_change(tuple: &Tuple) -> Change {
    Change::tuples(strig::Anchor::new(tuple.object.kind.clone(), tuple.object.id.clone()))
}

fn role_change(subject: &Subject, role: &RoleAssignment) -> Change {
    use strig::Anchor;
    Change::roles(
        subject.id.as_deref().unwrap_or_default(),
        role.scope.clone().unwrap_or_else(Anchor::global),
    )
}

// ---- postgres -----------------------------------------------------------------------------------

/// Grants, tuples and roles in Postgres, through [`PgTables`]. Writes run in one transaction with the
/// revision and the notice, and the connection is shared behind a lock. A connection that ended is
/// opened again by the next call.
pub struct PostgresBackend {
    url: String,
    link: AsyncMutex<Link>,
    tables: PgTables,
    sequence: String,
    channel: String,
    /// Time one operation may take before the connection is given up.
    patience: Duration,
    use_roles: bool,
}

impl PostgresBackend {
    /// Connects and, if `migrate` is on, creates the tables and the revision sequence.
    ///
    /// # Errors
    ///
    /// The connection, the migration or an invalid name.
    pub async fn connect(url: &str, section: &PostgresSection, use_roles: bool) -> Result<Self, String> {
        let client = pg_connect(url).await?;
        let tables = PgTables::new(&section.grants_table, &section.tuples_table).map_err(|e| e.to_string())?;
        if section.migrate {
            strig_postgres::migrate_with(&client, &tables)
                .await
                .map_err(|e| format!("migration: {e}"))?;
            // `IF NOT EXISTS` alone still collides when instances start together: take a lock first.
            client
                .batch_execute(&format!(
                    "BEGIN; SELECT pg_advisory_xact_lock(hashtext('strig-serverd-sequence')); \
                     CREATE SEQUENCE IF NOT EXISTS {}; COMMIT",
                    section.revision_sequence
                ))
                .await
                .map_err(|e| format!("revision sequence: {e}"))?;
        }
        Ok(Self {
            url: url.to_owned(),
            link: AsyncMutex::new(Link {
                client,
                stuck: false,
                failures: 0,
                retry_at: None,
            }),
            tables,
            sequence: section.revision_sequence.clone(),
            channel: section.channel.clone(),
            patience: Duration::from_millis(section.timeout_ms),
            use_roles,
        })
    }

    /// The connection, opened again if it ended. While the database stays away the attempts are spaced
    /// out, and the calls in between fail at once instead of queueing behind a connect.
    async fn link(&self) -> Result<MutexGuard<'_, Link>, String> {
        let mut link = tokio::time::timeout(self.patience, self.link.lock())
            .await
            .map_err(|_| "postgres: busy with another operation".to_owned())?;
        if !link.stuck && !link.client.is_closed() {
            return Ok(link);
        }
        if link.retry_at.is_some_and(|at| Instant::now() < at) {
            return Err("postgres: the connection ended and is being retried".into());
        }
        match pg_connect(&self.url).await {
            Ok(client) => {
                tracing::info!("the postgres connection is back");
                *link = Link {
                    client,
                    stuck: false,
                    failures: 0,
                    retry_at: None,
                };
                Ok(link)
            }
            Err(error) => {
                link.retry_at = Some(Instant::now() + retry_delay(link.failures));
                link.failures = link.failures.saturating_add(1);
                Err(error)
            }
        }
    }
}

struct Link {
    client: Client,
    /// An operation did not end in time: whatever the connection is doing, it is not used again.
    stuck: bool,
    /// Attempts to reconnect that failed in a row, and when the next one may run.
    failures: u32,
    retry_at: Option<Instant>,
}

impl Link {
    /// The result of an operation that ran under the deadline. Past it the outcome is unknown, and the
    /// connection is replaced by the next call.
    fn settle<T, E: From<String>>(
        &mut self,
        result: Result<Result<T, E>, tokio::time::error::Elapsed>,
    ) -> Result<T, E> {
        result.unwrap_or_else(|_| {
            self.stuck = true;
            // What the server is still running would hold its place there, waiting on a lock for one.
            let running = self.client.cancel_token();
            tokio::spawn(async move {
                if let Ok(tls) = pg_tls() {
                    let _ = tokio::time::timeout(PG_PATIENCE, running.cancel_query(tls)).await;
                }
            });
            Err(E::from("postgres: no answer in time".to_owned()))
        })
    }
}

/// 0.5 s, doubled on every failure up to 15 s.
fn retry_delay(failures: u32) -> Duration {
    Duration::from_millis(500 << failures.min(5)).min(Duration::from_secs(15))
}

/// [`pg_open`], which has to end in time: the timeout of the driver covers only the TCP connection.
async fn pg_connect(url: &str) -> Result<Client, String> {
    tokio::time::timeout(PG_PATIENCE * 2, pg_open(url))
        .await
        .map_err(|_| "postgres: no answer to the connection in time".to_owned())?
}

/// TLS with the system roots, for a URL that asks for it (`sslmode=require`).
fn pg_tls() -> Result<tokio_postgres_rustls::MakeRustlsConnect, String> {
    let mut roots = rustls::RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    for cert in native.certs {
        let _ = roots.add(cert);
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(tokio_postgres_rustls::MakeRustlsConnect::new(tls))
}

async fn pg_open(url: &str) -> Result<Client, String> {
    let mut config: tokio_postgres::Config = url.parse().map_err(|e| format!("postgres: {e}"))?;
    // A server that vanished without closing the connection has to be noticed, or every query would
    // wait on it. What the URL sets stays.
    if config.get_connect_timeout().is_none() {
        config.connect_timeout(PG_PATIENCE);
    }
    if !url.contains("keepalives") {
        config
            .keepalives_idle(PG_PATIENCE)
            .keepalives_interval(PG_PATIENCE)
            .keepalives_retries(3);
    }
    if config.get_tcp_user_timeout().is_none() {
        config.tcp_user_timeout(PG_PATIENCE * 3);
    }
    let (client, connection) = config.connect(pg_tls()?).await.map_err(|e| format!("postgres: {e}"))?;
    tokio::spawn(async move {
        if let Err(error) = connection.await {
            tracing::error!(error = %error, "the postgres connection ended");
        }
    });
    Ok(client)
}

impl PostgresBackend {
    async fn load_on<C: GenericClient + Sync>(&self, client: &C) -> Result<Data, String> {
        let revision = strig_postgres::current_revision(client, &self.sequence, "strig")
            .await
            .map_err(|e| e.to_string())?
            .value();
        let grants = self.tables.all_grants(client).await.map_err(|e| e.to_string())?;
        let tuples = self.tables.all_tuples(client).await.map_err(|e| e.to_string())?;
        let roles = if self.use_roles {
            Some(self.tables.all_roles(client).await.map_err(|e| e.to_string())?)
        } else {
            None
        };
        Ok(Data {
            revision,
            grants,
            tuples,
            roles,
        })
    }

    async fn revision_on(&self, client: &Client) -> Result<u64, String> {
        Ok(strig_postgres::current_revision(client, &self.sequence, "strig")
            .await
            .map_err(|e| e.to_string())?
            .value())
    }

    async fn commit_on(&self, client: &mut Client, op: &Op, judge: Judge<'_>) -> Result<Option<Change>, WriteError> {
        let tx = client.transaction().await.map_err(|e| e.to_string())?;
        // Every governed writer of every instance queues here, so what is read next is what is there
        // when this transaction writes. A refusal drops the transaction and releases the lock.
        self.tables.lock_governance(&tx).await.map_err(|e| e.to_string())?;
        if matches!(op, Op::Mutation(_)) {
            judge(&self.load_on(&tx).await?).map_err(WriteError::Refused)?;
        }
        let change = match op {
            Op::Mutation(mutation) => self
                .tables
                .commit_mutation(&tx, &self.channel, mutation)
                .await
                .map_err(|e| e.to_string())?,
            Op::PutTuple(tuple) => {
                self.tables.put_tuple(&tx, tuple).await.map_err(|e| e.to_string())?;
                let change = tuple_change(tuple);
                notify(&tx, &self.channel, &change).await.map_err(|e| e.to_string())?;
                Some(change)
            }
            Op::DeleteTuple(tuple) => {
                let removed = self.tables.delete_tuple(&tx, tuple).await.map_err(|e| e.to_string())?;
                if removed {
                    let change = tuple_change(tuple);
                    notify(&tx, &self.channel, &change).await.map_err(|e| e.to_string())?;
                    Some(change)
                } else {
                    None
                }
            }
        };
        if change.is_some() {
            strig_postgres::next_revision(&tx, &self.sequence, "strig")
                .await
                .map_err(|e| e.to_string())?;
        }
        tx.commit().await.map_err(|e| e.to_string())?;
        Ok(change)
    }

    async fn roles_of_on(&self, client: &Client, kind: &str, id: &str) -> Result<Vec<RoleAssignment>, String> {
        self.tables.roles_of(client, kind, id).await.map_err(|e| e.to_string())
    }

    async fn seed_on(&self, client: &mut Client, grants: &[Grant], tuples: &[Tuple]) -> Result<(), String> {
        let tx = client.transaction().await.map_err(|e| e.to_string())?;
        self.tables.lock_governance(&tx).await.map_err(|e| e.to_string())?;
        let empty = self.tables.all_grants(&tx).await.map_err(|e| e.to_string())?.is_empty()
            && self.tables.all_tuples(&tx).await.map_err(|e| e.to_string())?.is_empty();
        if empty && (!grants.is_empty() || !tuples.is_empty()) {
            for grant in grants {
                self.tables.put_grant(&tx, grant).await.map_err(|e| e.to_string())?;
            }
            for tuple in tuples {
                self.tables.put_tuple(&tx, tuple).await.map_err(|e| e.to_string())?;
            }
            strig_postgres::next_revision(&tx, &self.sequence, "strig")
                .await
                .map_err(|e| e.to_string())?;
        }
        tx.commit().await.map_err(|e| e.to_string())
    }
}

#[async_trait]
impl Backend for PostgresBackend {
    fn name(&self) -> &'static str {
        "postgres"
    }

    async fn load(&self) -> Result<Data, String> {
        let mut link = self.link().await?;
        let work = self.load_on(&link.client);
        let result = tokio::time::timeout(self.patience, work).await;
        link.settle(result)
    }

    async fn revision(&self) -> Result<u64, String> {
        let mut link = self.link().await?;
        let work = self.revision_on(&link.client);
        let result = tokio::time::timeout(self.patience, work).await;
        link.settle(result)
    }

    async fn commit(&self, op: &Op, judge: Judge<'_>) -> Result<Option<Change>, WriteError> {
        let mut link = self.link().await?;
        let work = self.commit_on(&mut link.client, op, judge);
        let result = tokio::time::timeout(self.patience, work).await;
        link.settle(result)
    }

    async fn roles_of(&self, kind: &str, id: &str) -> Result<Vec<RoleAssignment>, String> {
        let mut link = self.link().await?;
        let work = self.roles_of_on(&link.client, kind, id);
        let result = tokio::time::timeout(self.patience, work).await;
        link.settle(result)
    }

    async fn all_roles(&self) -> Result<Vec<(Subject, RoleAssignment)>, String> {
        let mut link = self.link().await?;
        let work = async { self.tables.all_roles(&link.client).await.map_err(|e| e.to_string()) };
        let result = tokio::time::timeout(self.patience, work).await;
        link.settle(result)
    }

    async fn seed(&self, grants: &[Grant], tuples: &[Tuple]) -> Result<(), String> {
        let mut link = self.link().await?;
        let work = self.seed_on(&mut link.client, grants, tuples);
        let result = tokio::time::timeout(self.patience, work).await;
        link.settle(result)
    }
}

// ---- redis --------------------------------------------------------------------------------------

pub struct RedisBackend {
    store: RedisStore,
    transport: strig_redis::RedisTransport,
    /// Governed writes are a read-modify-write: one at a time in this process.
    write: AsyncMutex<()>,
    use_roles: bool,
}

impl RedisBackend {
    /// # Errors
    ///
    /// The url, an unreachable Redis or a store of another schema version.
    pub async fn connect(url: &str, section: &RedisSection, use_roles: bool) -> Result<Self, String> {
        let store = RedisStore::new(url, &section.prefix).map_err(|e| e.to_string())?;
        store.init().await.map_err(|e| e.to_string())?;
        let transport = strig_redis::RedisTransport::new(url, section.channel.clone()).map_err(|e| e.to_string())?;
        Ok(Self {
            store,
            transport,
            write: AsyncMutex::new(()),
            use_roles,
        })
    }

    async fn roles(&self) -> Result<Option<Vec<(Subject, RoleAssignment)>>, String> {
        if !self.use_roles {
            return Ok(None);
        }
        self.all_roles().await.map(Some)
    }

    /// Judges and writes a grant or role change. The snapshot the store hands the judge has no roles, so
    /// they are read before it, and count only if the revision has not moved since: every role written
    /// moves it.
    async fn commit_governed(&self, mutation: &Mutation, judge: Judge<'_>) -> Result<Option<Change>, WriteError> {
        use strig_redis::GuardedError;
        for _ in 0..ROLE_ATTEMPTS {
            let before = self.store.revision().await.map_err(|e| e.to_string())?;
            let roles = self.roles().await?;
            let written = self
                .store
                .commit_mutation_guarded(mutation, |snapshot| {
                    if self.use_roles && snapshot.revision != before {
                        return Err(None);
                    }
                    judge(&Data {
                        revision: snapshot.revision,
                        grants: snapshot.grants.clone(),
                        tuples: snapshot.tuples.clone(),
                        roles: roles.clone(),
                    })
                    .map_err(Some)
                })
                .await;
            return match written {
                Err(GuardedError::Refused(None)) => continue,
                Err(GuardedError::Refused(Some(refused))) => Err(WriteError::Refused(refused)),
                Err(GuardedError::Store(e)) => Err(WriteError::Store(e.to_string())),
                Ok(change) => Ok(change),
            };
        }
        Err(WriteError::Store(
            "redis: the roles kept changing while a write was judged".into(),
        ))
    }
}

/// How many times a write is judged again because the store changed after its roles were read.
const ROLE_ATTEMPTS: usize = 16;

#[async_trait]
impl Backend for RedisBackend {
    fn name(&self) -> &'static str {
        "redis"
    }

    async fn load(&self) -> Result<Data, String> {
        let snapshot = self.store.snapshot().await.map_err(|e| e.to_string())?;
        Ok(Data {
            revision: snapshot.revision,
            grants: snapshot.grants,
            tuples: snapshot.tuples,
            // Read after the revision, like the rest: a later write moves it and the poller reloads.
            roles: self.roles().await?,
        })
    }

    async fn revision(&self) -> Result<u64, String> {
        self.store.revision().await.map_err(|e| e.to_string())
    }

    async fn commit(&self, op: &Op, judge: Judge<'_>) -> Result<Option<Change>, WriteError> {
        use strig_sync::Transport as _;
        let change = match op {
            // WATCH on the revision: judged against the snapshot the write lands on, or retried.
            Op::Mutation(mutation) => self.commit_governed(mutation, judge).await?,
            Op::PutTuple(tuple) => {
                self.store.put_tuple(tuple).await.map_err(|e| e.to_string())?;
                Some(tuple_change(tuple))
            }
            Op::DeleteTuple(tuple) => self
                .store
                .delete_tuple(tuple)
                .await
                .map_err(|e| e.to_string())?
                .then(|| tuple_change(tuple)),
        };
        if let Some(change) = &change
            && let Err(error) = self.transport.publish(change).await
        {
            // The write is done and the pollers will see the revision; only the hurry is lost.
            tracing::warn!(error = %error, "the change notice could not be published");
        }
        Ok(change)
    }

    async fn roles_of(&self, kind: &str, id: &str) -> Result<Vec<RoleAssignment>, String> {
        self.store.roles_of(kind, id).await.map_err(|e| e.to_string())
    }

    async fn all_roles(&self) -> Result<Vec<(Subject, RoleAssignment)>, String> {
        self.store.all_roles().await.map_err(|e| e.to_string())
    }

    async fn seed(&self, grants: &[Grant], tuples: &[Tuple]) -> Result<(), String> {
        let _guard = self.write.lock().await;
        let data = self.load().await?;
        if data.grants.is_empty() && data.tuples.is_empty() {
            for grant in grants {
                self.store.put_grant(grant).await.map_err(|e| e.to_string())?;
            }
            for tuple in tuples {
                self.store.put_tuple(tuple).await.map_err(|e| e.to_string())?;
            }
        }
        Ok(())
    }
}

/// Opens the backend the configuration names.
///
/// # Errors
///
/// Whatever the connection or the schema check returns.
pub async fn open(config: &crate::config::Config) -> Result<Arc<dyn Backend>, String> {
    use crate::config::StoreKind;
    let use_roles = config.store.use_roles;
    Ok(match config.store.kind {
        StoreKind::Memory => Arc::new(MemoryBackend::new(use_roles)),
        StoreKind::Postgres => {
            let url = config.store.postgres.url.as_deref().unwrap_or_default();
            Arc::new(PostgresBackend::connect(url, &config.store.postgres, use_roles).await?)
        }
        StoreKind::Redis => {
            let url = config.store.redis.url.as_deref().unwrap_or_default();
            Arc::new(RedisBackend::connect(url, &config.store.redis, use_roles).await?)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use strig::{Effect, ObjectRef, SubjectMatcher, TargetSelector};

    #[tokio::test]
    async fn writing_a_tuple_again_replaces_its_terms_and_deleting_it_ignores_them() {
        let store = MemoryBackend::default();
        let doc = ObjectRef::new("doc", "d1");
        let plain = || Tuple::new(doc.clone(), "viewer", ObjectRef::new("user", "ana"));
        let write = async |op| {
            store.commit(&op, &|_| Ok(())).await.unwrap().expect("a change");
            store.lock().tuples.to_vec()
        };

        assert_eq!(write(Op::PutTuple(plain())).await, [plain()]);
        assert_eq!(
            write(Op::PutTuple(plain().expires_at(100))).await,
            [plain().expires_at(100)]
        );
        assert!(write(Op::DeleteTuple(plain())).await.is_empty());
    }

    fn grant(id: &str, who: &str, effect: Effect) -> Grant {
        let target = TargetSelector::kind("doc");
        match effect {
            Effect::Allow => Grant::allow(id, SubjectMatcher::user(who), "doc.view", target),
            Effect::Deny => Grant::deny(id, SubjectMatcher::user(who), "doc.view", target),
        }
    }

    async fn write(store: &MemoryBackend, op: Op) {
        store.commit(&op, &|_| Ok(())).await.unwrap().expect("a change");
    }

    fn sorted(store: &MemoryBackend) -> Vec<Grant> {
        let mut grants = store.lock().grants.to_vec();
        grants.sort_by(|a, b| a.id.cmp(&b.id));
        grants
    }

    #[tokio::test]
    async fn a_reload_replaces_the_files_and_keeps_the_writes() {
        let store = MemoryBackend::default();
        let from_files = [grant("f1", "ana", Effect::Allow), grant("f2", "bia", Effect::Allow)];
        store.replace_seed(&from_files, &[]).unwrap();
        let ban = grant("ban", "ana", Effect::Deny);
        let banned = Tuple::new(ObjectRef::new("doc", "d1"), "banned", ObjectRef::new("user", "ana"));
        write(&store, Op::Mutation(Mutation::Add(ban.clone()))).await;
        write(&store, Op::PutTuple(banned.clone())).await;
        write(&store, Op::Mutation(Mutation::Remove { id: "f2".into() })).await;

        // `f1` left the files, `f3` came in, and `f2`, removed through the API, is still in them
        let next = [from_files[1].clone(), grant("f3", "caio", Effect::Allow)];
        store.replace_seed(&next, &[]).unwrap();
        assert_eq!(sorted(&store), [ban.clone(), next[1].clone()]);
        assert_eq!(store.lock().tuples.to_vec(), [banned]);

        // an edit of `f2` in the files does not undo the removal, until the API writes the grant again
        let mut edited = [grant("f2", "bia", Effect::Allow)];
        edited[0].valid_until = Some(100);
        let error = store.replace_seed(&edited, &[]).unwrap_err();
        assert!(error.contains("grant `f2` was removed"), "{error}");
        assert_eq!(sorted(&store), [ban.clone(), next[1].clone()]);
        write(&store, Op::Mutation(Mutation::Add(edited[0].clone()))).await;
        store.replace_seed(&edited, &[]).unwrap();
        assert_eq!(sorted(&store), [ban, edited[0].clone()]);
    }

    #[tokio::test]
    async fn a_removal_is_forgotten_once_the_files_drop_the_entry() {
        let store = MemoryBackend::default();
        let files = [grant("f1", "ana", Effect::Deny)];
        store.replace_seed(&files, &[]).unwrap();
        write(&store, Op::Mutation(Mutation::Remove { id: "f1".into() })).await;
        store.replace_seed(&files, &[]).unwrap();
        assert!(sorted(&store).is_empty());
        store.replace_seed(&[], &[]).unwrap();
        store.replace_seed(&files, &[]).unwrap();
        assert_eq!(sorted(&store), files);
    }

    #[tokio::test]
    async fn a_reload_that_disagrees_with_a_write_changes_nothing() {
        let store = MemoryBackend::default();
        let ban = grant("g", "ana", Effect::Deny);
        write(&store, Op::Mutation(Mutation::Add(ban.clone()))).await;
        let error = store
            .replace_seed(
                &[grant("g", "ana", Effect::Allow), grant("new", "bia", Effect::Allow)],
                &[],
            )
            .unwrap_err();
        assert!(error.contains("grant `g`"), "{error}");
        assert_eq!(sorted(&store), std::slice::from_ref(&ban));

        // the same grant in the files is no conflict, and from there on the files own it
        store.replace_seed(std::slice::from_ref(&ban), &[]).unwrap();
        assert_eq!(sorted(&store), [ban]);
        store.replace_seed(&[], &[]).unwrap();
        assert!(sorted(&store).is_empty());
    }

    #[tokio::test]
    async fn the_terms_the_api_gave_a_tuple_of_the_files_survive_a_reload() {
        let store = MemoryBackend::default();
        let plain = Tuple::new(ObjectRef::new("doc", "d1"), "viewer", ObjectRef::new("user", "ana"));
        store.replace_seed(&[], std::slice::from_ref(&plain)).unwrap();
        write(&store, Op::PutTuple(plain.clone().expires_at(100))).await;
        store
            .replace_seed(&[grant("new", "bia", Effect::Allow)], std::slice::from_ref(&plain))
            .unwrap();
        assert_eq!(store.lock().tuples.to_vec(), [plain.clone().expires_at(100)]);
        assert!(store.replace_seed(&[], &[plain.expires_at(50)]).is_err());
    }
}
