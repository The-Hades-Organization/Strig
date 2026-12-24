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
use tokio_postgres::Client;

use crate::config::{PostgresSection, RedisSection};

const PG_PATIENCE: Duration = Duration::from_secs(5);

/// Everything one snapshot reads from a store.
#[derive(Debug, Clone, Default)]
pub struct Data {
    /// The write counter at the time of the read, taken before the data.
    pub revision: u64,
    pub grants: Vec<Grant>,
    pub tuples: Vec<Tuple>,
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
    /// Fills an empty store with the data of the policy files. A store that has data is left alone.
    async fn seed(&self, grants: &[Grant], tuples: &[Tuple]) -> Result<(), String>;
    /// Replaces the data with that of a newly loaded policy; only the memory store does.
    fn replace_seed(&self, _grants: &[Grant], _tuples: &[Tuple]) {}
}

// ---- memory -------------------------------------------------------------------------------------

#[derive(Default)]
struct MemoryState {
    revision: u64,
    grants: Vec<Grant>,
    tuples: Vec<Tuple>,
    roles: Vec<(Subject, RoleAssignment)>,
}

/// The data of the policy files, in memory. Writes live until the process ends, and a policy reload
/// starts from the files again.
#[derive(Default)]
pub struct MemoryBackend {
    state: Mutex<MemoryState>,
}

impl MemoryBackend {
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
        let state = self.lock();
        Ok(Data {
            revision: state.revision,
            grants: state.grants.clone(),
            tuples: state.tuples.clone(),
        })
    }

    async fn revision(&self) -> Result<u64, String> {
        Ok(self.lock().revision)
    }

    async fn commit(&self, op: &Op, judge: Judge<'_>) -> Result<Option<Change>, WriteError> {
        let mut state = self.lock();
        if matches!(op, Op::Mutation(_)) {
            judge(&Data {
                revision: state.revision,
                grants: state.grants.clone(),
                tuples: state.tuples.clone(),
            })
            .map_err(WriteError::Refused)?;
        }
        let change = match op {
            Op::Mutation(Mutation::Add(grant)) => {
                state.grants.retain(|g| g.id != grant.id);
                state.grants.push(grant.clone());
                Some(grant_change(grant))
            }
            Op::Mutation(Mutation::Remove { id }) => {
                let index = state.grants.iter().position(|g| &g.id == id);
                index.map(|i| grant_change(&state.grants.remove(i)))
            }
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
                state.tuples.retain(|t| !same_fact(t, tuple));
                state.tuples.push(tuple.clone());
                Some(tuple_change(tuple))
            }
            Op::DeleteTuple(tuple) => {
                let before = state.tuples.len();
                state.tuples.retain(|t| !same_fact(t, tuple));
                (state.tuples.len() < before).then(|| tuple_change(tuple))
            }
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

    async fn seed(&self, grants: &[Grant], tuples: &[Tuple]) -> Result<(), String> {
        self.replace_seed(grants, tuples);
        Ok(())
    }

    fn replace_seed(&self, grants: &[Grant], tuples: &[Tuple]) {
        let mut state = self.lock();
        state.grants = grants.to_vec();
        state.tuples.clear();
        for tuple in tuples {
            state.tuples.retain(|t| !same_fact(t, tuple));
            state.tuples.push(tuple.clone());
        }
        state.revision += 1;
    }
}

fn same(a: &Subject, b: &Subject) -> bool {
    a.kind == b.kind && a.id == b.id
}

/// A tuple is the fact `object#relation@subject`: its condition and expiry are not part of what it is,
/// as in the Postgres and Redis stores.
fn same_fact(a: &Tuple, b: &Tuple) -> bool {
    a.object == b.object && a.relation == b.relation && a.subject == b.subject
}

fn same_slot(a: &RoleAssignment, b: &RoleAssignment) -> bool {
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
}

impl PostgresBackend {
    /// Connects and, if `migrate` is on, creates the tables and the revision sequence.
    ///
    /// # Errors
    ///
    /// The connection, the migration or an invalid name.
    pub async fn connect(url: &str, section: &PostgresSection) -> Result<Self, String> {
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
    async fn load_on(&self, client: &Client) -> Result<Data, String> {
        let revision = strig_postgres::current_revision(client, &self.sequence, "strig")
            .await
            .map_err(|e| e.to_string())?
            .value();
        let grants = self.tables.all_grants(client).await.map_err(|e| e.to_string())?;
        let tuples = self.tables.all_tuples(client).await.map_err(|e| e.to_string())?;
        Ok(Data {
            revision,
            grants,
            tuples,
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
            let revision = strig_postgres::current_revision(&tx, &self.sequence, "strig")
                .await
                .map_err(|e| e.to_string())?
                .value();
            let grants = self.tables.all_grants(&tx).await.map_err(|e| e.to_string())?;
            let tuples = self.tables.all_tuples(&tx).await.map_err(|e| e.to_string())?;
            judge(&Data {
                revision,
                grants,
                tuples,
            })
            .map_err(WriteError::Refused)?;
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
}

impl RedisBackend {
    /// # Errors
    ///
    /// The url, an unreachable Redis or a store of another schema version.
    pub async fn connect(url: &str, section: &RedisSection) -> Result<Self, String> {
        let store = RedisStore::new(url, &section.prefix).map_err(|e| e.to_string())?;
        store.init().await.map_err(|e| e.to_string())?;
        let transport = strig_redis::RedisTransport::new(url, section.channel.clone()).map_err(|e| e.to_string())?;
        Ok(Self {
            store,
            transport,
            write: AsyncMutex::new(()),
        })
    }
}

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
        })
    }

    async fn revision(&self) -> Result<u64, String> {
        self.store.revision().await.map_err(|e| e.to_string())
    }

    async fn commit(&self, op: &Op, judge: Judge<'_>) -> Result<Option<Change>, WriteError> {
        use strig_redis::GuardedError;
        use strig_sync::Transport as _;
        let change = match op {
            // WATCH on the revision: judged against the snapshot the write lands on, or retried.
            Op::Mutation(mutation) => self
                .store
                .commit_mutation_guarded(mutation, |snapshot| {
                    judge(&Data {
                        revision: snapshot.revision,
                        grants: snapshot.grants.clone(),
                        tuples: snapshot.tuples.clone(),
                    })
                })
                .await
                .map_err(|e| match e {
                    GuardedError::Refused(refused) => WriteError::Refused(refused),
                    GuardedError::Store(e) => WriteError::Store(e.to_string()),
                })?,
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
    Ok(match config.store.kind {
        StoreKind::Memory => Arc::new(MemoryBackend::default()),
        StoreKind::Postgres => {
            let url = config.store.postgres.url.as_deref().unwrap_or_default();
            Arc::new(PostgresBackend::connect(url, &config.store.postgres).await?)
        }
        StoreKind::Redis => {
            let url = config.store.redis.url.as_deref().unwrap_or_default();
            Arc::new(RedisBackend::connect(url, &config.store.redis).await?)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use strig::ObjectRef;

    #[tokio::test]
    async fn writing_a_tuple_again_replaces_its_terms_and_deleting_it_ignores_them() {
        let store = MemoryBackend::default();
        let doc = ObjectRef::new("doc", "d1");
        let plain = || Tuple::new(doc.clone(), "viewer", ObjectRef::new("user", "ana"));
        let write = async |op| {
            store.commit(&op, &|_| Ok(())).await.unwrap().expect("a change");
            store.lock().tuples.clone()
        };

        assert_eq!(write(Op::PutTuple(plain())).await, [plain()]);
        assert_eq!(
            write(Op::PutTuple(plain().expires_at(100))).await,
            [plain().expires_at(100)]
        );
        assert!(write(Op::DeleteTuple(plain())).await.is_empty());
    }
}
