//! The storage behind the decision source: memory, Postgres or Redis, one trait.
//!
//! Every method returns an error as text and the callers treat an error as "cannot decide": the
//! source keeps serving the last data it read and the readiness probe fails.

use std::sync::{Arc, Mutex, PoisonError};

use async_trait::async_trait;
use strig::{Grant, Mutation, RoleAssignment, Subject, Tuple};
use strig_postgres::{PgTables, notify};
use strig_redis::RedisStore;
use strig_sync::Change;
use tokio::sync::Mutex as AsyncMutex;
use tokio_postgres::Client;

use crate::config::{PostgresSection, RedisSection};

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
                if !state.tuples.contains(tuple) {
                    state.tuples.push(tuple.clone());
                }
                Some(tuple_change(tuple))
            }
            Op::DeleteTuple(tuple) => {
                let before = state.tuples.len();
                state.tuples.retain(|t| t != tuple);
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
        state.tuples = tuples.to_vec();
        state.revision += 1;
    }
}

fn same(a: &Subject, b: &Subject) -> bool {
    a.kind == b.kind && a.id == b.id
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
/// revision and the notice, and the connection is shared behind a lock.
pub struct PostgresBackend {
    client: AsyncMutex<Client>,
    tables: PgTables,
    sequence: String,
    channel: String,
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
            client: AsyncMutex::new(client),
            tables,
            sequence: section.revision_sequence.clone(),
            channel: section.channel.clone(),
        })
    }
}

/// Opens a connection over TLS when the URL asks for it (`sslmode=require`), with the system roots.
async fn pg_connect(url: &str) -> Result<Client, String> {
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
    let (client, connection) = tokio_postgres::connect(url, tokio_postgres_rustls::MakeRustlsConnect::new(tls))
        .await
        .map_err(|e| format!("postgres: {e}"))?;
    tokio::spawn(async move {
        if let Err(error) = connection.await {
            tracing::error!(error = %error, "the postgres connection ended");
        }
    });
    Ok(client)
}

#[async_trait]
impl Backend for PostgresBackend {
    fn name(&self) -> &'static str {
        "postgres"
    }

    async fn load(&self) -> Result<Data, String> {
        let client = self.client.lock().await;
        let revision = strig_postgres::current_revision(&*client, &self.sequence, "strig")
            .await
            .map_err(|e| e.to_string())?
            .value();
        let grants = self.tables.all_grants(&*client).await.map_err(|e| e.to_string())?;
        let tuples = self.tables.all_tuples(&*client).await.map_err(|e| e.to_string())?;
        Ok(Data {
            revision,
            grants,
            tuples,
        })
    }

    async fn revision(&self) -> Result<u64, String> {
        let client = self.client.lock().await;
        Ok(strig_postgres::current_revision(&*client, &self.sequence, "strig")
            .await
            .map_err(|e| e.to_string())?
            .value())
    }

    async fn commit(&self, op: &Op, judge: Judge<'_>) -> Result<Option<Change>, WriteError> {
        let mut client = self.client.lock().await;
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

    async fn roles_of(&self, kind: &str, id: &str) -> Result<Vec<RoleAssignment>, String> {
        let client = self.client.lock().await;
        self.tables
            .roles_of(&*client, kind, id)
            .await
            .map_err(|e| e.to_string())
    }

    async fn seed(&self, grants: &[Grant], tuples: &[Tuple]) -> Result<(), String> {
        let mut client = self.client.lock().await;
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
