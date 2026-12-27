//! Grants, tuples and roles in Redis.
//!
//! # Key schema (frozen, version 1)
//!
//! Every key carries the prefix in braces, so a cluster keeps them in one hash slot and a
//! multi-key `MULTI` is valid there.
//!
//! | Key | Type | Content |
//! |---|---|---|
//! | `{<prefix>}:schema` | string | `"1"`, written by [`RedisStore::init`] |
//! | `{<prefix>}:rev` | string | integer, `INCR`ed in the same `MULTI` as every write |
//! | `{<prefix>}:grants` | hash | grant id to the grant as JSON |
//! | `{<prefix>}:tuples` | hash | JSON `[object, relation, subject]` (the identity of the fact) to the tuple as JSON, condition and expiry included |
//! | `{<prefix>}:roles:<len(kind)>:<kind>:<id>` | hash | JSON `[role, scope_kind, scope_id]` to the assignment as JSON |
//!
//! A tuple is the fact `object#relation@subject`; its condition and expiry are not part of the
//! identity, so writing the same fact again replaces them instead of adding a second tuple.
//!
//! The JSON is the one of the JSON spec (camelCase fields). A store that finds another schema
//! version, or a value it cannot decode, refuses to answer: it never decides over a partial set.

use redis::aio::ConnectionManager;
use redis::{AsyncCommands, Client};
use strig::{Anchor, Grant, Mutation, RoleAssignment, Subject, Tuple};
use strig_sync::Change;
use tokio::sync::OnceCell;

/// Version of the key schema this build reads and writes.
pub const SCHEMA_VERSION: &str = "1";

/// What a [`RedisStore`] call can fail with. A caller that gets one must not treat it as an allow.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RedisStoreError {
    /// Redis could not be reached or refused the command.
    Connection(String),
    /// A stored value could not be decoded, or the schema version is not the one this build knows.
    Decode(String),
    /// The input cannot be stored (empty prefix, subject without an id, bad window).
    Invalid(String),
}

impl std::fmt::Display for RedisStoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Connection(m) => write!(f, "redis: {m}"),
            Self::Decode(m) => write!(f, "redis store decode: {m}"),
            Self::Invalid(m) => write!(f, "redis store input: {m}"),
        }
    }
}

impl std::error::Error for RedisStoreError {}

fn connection(error: redis::RedisError) -> RedisStoreError {
    RedisStoreError::Connection(error.to_string())
}

fn decode(error: impl std::fmt::Display) -> RedisStoreError {
    RedisStoreError::Decode(error.to_string())
}

/// How many times a guarded write starts over when another writer moves the revision first.
const GUARDED_ATTEMPTS: usize = 16;

/// Why [`RedisStore::commit_mutation_guarded`] wrote nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuardedError<E> {
    /// The judge refused the change.
    Refused(E),
    /// The store failed; the change is not written.
    Store(RedisStoreError),
}

/// Everything the store holds at one revision.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct StoreSnapshot {
    /// The value of the revision counter read *before* the data: a write that lands meanwhile makes
    /// the next [`RedisStore::revision`] differ, so a poller reloads and never misses it.
    pub revision: u64,
    /// Every grant, in no particular order.
    pub grants: Vec<Grant>,
    /// Every tuple, in no particular order.
    pub tuples: Vec<Tuple>,
}

/// Grants, tuples and role assignments in Redis, for processes that share them.
///
/// Each write is one `MULTI`/`EXEC` that also bumps the revision, so [`RedisStore::revision`] tells
/// a poller whether anything changed. Reads that fail to decode return an error, never a partial
/// set. Pair it with [`crate::RedisTransport`] to tell other instances to reload at once.
///
/// Governed changes are a read-modify-write: judge with [`strig::Governance`] over
/// [`RedisStore::snapshot`] and write with [`RedisStore::commit_mutation`]. Redis has no advisory
/// lock here, so serialise governed writes in one process or accept that two instances may judge
/// against the same set.
///
/// # Examples
///
/// ```no_run
/// use strig::{Grant, SubjectMatcher, TargetSelector};
/// use strig_redis::RedisStore;
///
/// # async fn run() -> Result<(), Box<dyn std::error::Error>> {
/// let store = RedisStore::new("redis://127.0.0.1/", "myapp")?;
/// store.init().await?;
///
/// let grant = Grant::allow("g1", SubjectMatcher::role("member"), "project.view", TargetSelector::kind("project"));
/// store.put_grant(&grant).await?;
///
/// let snapshot = store.snapshot().await?;
/// assert_eq!(snapshot.grants.len(), 1);
/// # Ok(()) }
/// ```
#[derive(Clone)]
pub struct RedisStore {
    client: Client,
    prefix: String,
    manager: std::sync::Arc<OnceCell<ConnectionManager>>,
}

impl RedisStore {
    /// Creates a store for the Redis server at `url`, with every key under `prefix`.
    ///
    /// # Errors
    ///
    /// [`RedisStoreError::Invalid`] when the prefix is empty or has a brace; [`RedisStoreError::Connection`]
    /// when the url does not parse. It does not connect yet.
    pub fn new(url: &str, prefix: impl Into<String>) -> Result<Self, RedisStoreError> {
        let prefix = prefix.into();
        if prefix.is_empty() || prefix.contains(['{', '}']) {
            return Err(RedisStoreError::Invalid(
                "the prefix must be non-empty and have no braces".into(),
            ));
        }
        Ok(Self {
            client: Client::open(url).map_err(connection)?,
            prefix,
            manager: std::sync::Arc::new(OnceCell::new()),
        })
    }

    async fn con(&self) -> Result<ConnectionManager, RedisStoreError> {
        self.manager
            .get_or_try_init(|| ConnectionManager::new(self.client.clone()))
            .await
            .cloned()
            .map_err(connection)
    }

    fn key(&self, name: &str) -> String {
        format!("{{{}}}:{name}", self.prefix)
    }

    fn roles_key(&self, kind: &str, id: &str) -> String {
        format!("{{{}}}:roles:{}:{kind}:{id}", self.prefix, kind.len())
    }

    /// Writes the schema version if the store is new, and refuses a store of another version.
    ///
    /// # Errors
    ///
    /// [`RedisStoreError::Decode`] on a different version, [`RedisStoreError::Connection`] otherwise.
    pub async fn init(&self) -> Result<(), RedisStoreError> {
        let mut con = self.con().await?;
        let key = self.key("schema");
        let _: bool = con.set_nx(&key, SCHEMA_VERSION).await.map_err(connection)?;
        self.check_schema(&mut con).await
    }

    async fn check_schema(&self, con: &mut ConnectionManager) -> Result<(), RedisStoreError> {
        let found: Option<String> = con.get(self.key("schema")).await.map_err(connection)?;
        match found.as_deref() {
            Some(SCHEMA_VERSION) => Ok(()),
            Some(other) => Err(RedisStoreError::Decode(format!(
                "schema version {other}, this build reads {SCHEMA_VERSION}"
            ))),
            None => Err(RedisStoreError::Decode("the store was not initialised".into())),
        }
    }

    /// The revision counter; `0` for a store nothing was written to.
    ///
    /// # Errors
    ///
    /// [`RedisStoreError::Connection`] or [`RedisStoreError::Decode`].
    pub async fn revision(&self) -> Result<u64, RedisStoreError> {
        let mut con = self.con().await?;
        let rev: Option<String> = con.get(self.key("rev")).await.map_err(connection)?;
        rev.map_or(Ok(0), |text| {
            text.parse().map_err(|_| decode("the revision is not an integer"))
        })
    }

    /// Checks the connection and the schema; for a readiness probe.
    ///
    /// # Errors
    ///
    /// As [`RedisStore::init`] without writing.
    pub async fn ping(&self) -> Result<(), RedisStoreError> {
        let mut con = self.con().await?;
        self.check_schema(&mut con).await
    }

    /// Reads the revision, then the grants and the tuples.
    ///
    /// # Errors
    ///
    /// [`RedisStoreError::Decode`] when any stored value does not decode: no partial set is returned.
    pub async fn snapshot(&self) -> Result<StoreSnapshot, RedisStoreError> {
        let mut con = self.con().await?;
        self.check_schema(&mut con).await?;
        let revision = self.revision().await?;
        let grants = self.all_grants().await?;
        let tuples = self.all_tuples().await?;
        Ok(StoreSnapshot {
            revision,
            grants,
            tuples,
        })
    }

    /// # Errors
    ///
    /// [`RedisStoreError::Decode`] when a grant does not decode.
    pub async fn all_grants(&self) -> Result<Vec<Grant>, RedisStoreError> {
        let mut con = self.con().await?;
        let raw: Vec<(String, String)> = con.hgetall(self.key("grants")).await.map_err(connection)?;
        let mut grants = raw
            .into_iter()
            .map(|(id, json)| {
                let grant: Grant = serde_json::from_str(&json).map_err(|e| decode(format!("grant {id}: {e}")))?;
                if grant.id != id {
                    return Err(decode(format!("grant {id} holds the grant {}", grant.id)));
                }
                Ok(grant)
            })
            .collect::<Result<Vec<_>, _>>()?;
        grants.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(grants)
    }

    /// # Errors
    ///
    /// [`RedisStoreError::Decode`] when a tuple does not decode.
    pub async fn all_tuples(&self) -> Result<Vec<Tuple>, RedisStoreError> {
        let mut con = self.con().await?;
        let raw: Vec<(String, String)> = con.hgetall(self.key("tuples")).await.map_err(connection)?;
        let mut tuples = raw
            .into_iter()
            .map(|(field, json)| {
                let tuple = serde_json::from_str::<Tuple>(&json).map_err(|e| decode(format!("tuple {field}: {e}")))?;
                if tuple_field(&tuple)? != field {
                    return Err(decode(format!("tuple {field} holds another fact: {tuple}")));
                }
                Ok(tuple)
            })
            .collect::<Result<Vec<_>, _>>()?;
        tuples.sort_by_key(ToString::to_string);
        Ok(tuples)
    }

    /// Stores a grant, replacing the one with the same id.
    ///
    /// # Errors
    ///
    /// [`RedisStoreError::Invalid`] for an empty id, [`RedisStoreError::Connection`] otherwise.
    pub async fn put_grant(&self, grant: &Grant) -> Result<(), RedisStoreError> {
        if grant.id.is_empty() {
            return Err(RedisStoreError::Invalid("a grant needs an id".into()));
        }
        let json = serde_json::to_string(grant).map_err(decode)?;
        let mut con = self.con().await?;
        redis::pipe()
            .atomic()
            .hset(self.key("grants"), &grant.id, json)
            .ignore()
            .incr(self.key("rev"), 1)
            .ignore()
            .query_async::<()>(&mut con)
            .await
            .map_err(connection)
    }

    /// Removes a grant and returns it, or `None` if it was not there.
    ///
    /// # Errors
    ///
    /// [`RedisStoreError::Decode`] when the stored grant does not decode, [`RedisStoreError::Connection`] otherwise.
    pub async fn delete_grant(&self, id: &str) -> Result<Option<Grant>, RedisStoreError> {
        let mut con = self.con().await?;
        let previous: Option<String> = con.hget(self.key("grants"), id).await.map_err(connection)?;
        let Some(json) = previous else { return Ok(None) };
        let grant: Grant = serde_json::from_str(&json).map_err(|e| decode(format!("grant {id}: {e}")))?;
        let (removed,): (u64,) = redis::pipe()
            .atomic()
            .hdel(self.key("grants"), id)
            .incr(self.key("rev"), 1)
            .ignore()
            .query_async(&mut con)
            .await
            .map_err(connection)?;
        Ok((removed > 0).then_some(grant))
    }

    /// Stores a tuple. The identity is object, relation and subject: one already there is replaced,
    /// condition and expiry included, never duplicated.
    ///
    /// # Errors
    ///
    /// [`RedisStoreError::Connection`] when Redis fails.
    pub async fn put_tuple(&self, tuple: &Tuple) -> Result<(), RedisStoreError> {
        let json = serde_json::to_string(tuple).map_err(decode)?;
        let field = tuple_field(tuple)?;
        let mut con = self.con().await?;
        redis::pipe()
            .atomic()
            .hset(self.key("tuples"), field, json)
            .ignore()
            .incr(self.key("rev"), 1)
            .ignore()
            .query_async::<()>(&mut con)
            .await
            .map_err(connection)
    }

    /// Removes the tuple with this identity (the condition and expiry of `tuple` are ignored);
    /// `false` if it was not there.
    ///
    /// # Errors
    ///
    /// [`RedisStoreError::Connection`] when Redis fails.
    pub async fn delete_tuple(&self, tuple: &Tuple) -> Result<bool, RedisStoreError> {
        let field = tuple_field(tuple)?;
        let mut con = self.con().await?;
        let (removed,): (u64,) = redis::pipe()
            .atomic()
            .hdel(self.key("tuples"), field)
            .incr(self.key("rev"), 1)
            .ignore()
            .query_async(&mut con)
            .await
            .map_err(connection)?;
        Ok(removed > 0)
    }

    /// Gives `role` to the subject, replacing the window of the same role and scope.
    ///
    /// # Errors
    ///
    /// [`RedisStoreError::Invalid`] for a subject without an id, an empty scope or an inverted window.
    pub async fn assign_role(&self, subject: &Subject, role: &RoleAssignment) -> Result<(), RedisStoreError> {
        let (key, field) = self.role_slot(subject, role)?;
        role.check_window()
            .map_err(|e| RedisStoreError::Invalid(e.to_string()))?;
        let json = serde_json::to_string(role).map_err(decode)?;
        let mut con = self.con().await?;
        redis::pipe()
            .atomic()
            .hset(key, field, json)
            .ignore()
            .incr(self.key("rev"), 1)
            .ignore()
            .query_async::<()>(&mut con)
            .await
            .map_err(connection)
    }

    /// Takes `role` from the subject, comparing role and scope; `false` if it was not there.
    ///
    /// # Errors
    ///
    /// [`RedisStoreError::Invalid`] for a subject without an id or an empty scope.
    pub async fn revoke_role(&self, subject: &Subject, role: &RoleAssignment) -> Result<bool, RedisStoreError> {
        let (key, field) = self.role_slot(subject, role)?;
        let mut con = self.con().await?;
        let (removed,): (u64,) = redis::pipe()
            .atomic()
            .hdel(key, field)
            .incr(self.key("rev"), 1)
            .ignore()
            .query_async(&mut con)
            .await
            .map_err(connection)?;
        Ok(removed > 0)
    }

    /// The assignments of a subject, ordered by role and scope.
    ///
    /// # Errors
    ///
    /// [`RedisStoreError::Decode`] when one does not decode.
    pub async fn roles_of(&self, kind: &str, id: &str) -> Result<Vec<RoleAssignment>, RedisStoreError> {
        let mut con = self.con().await?;
        let raw = con.hgetall(self.roles_key(kind, id)).await.map_err(connection)?;
        assignments(raw)
    }

    /// Every stored assignment with the subject that holds it, ordered by subject, role and scope. The
    /// subjects carry only their kind and id.
    ///
    /// The subjects are found with `SCAN` over the whole database, so it costs more the more keys the
    /// database has, those of other applications included. It is not one atomic read: an assignment
    /// written meanwhile may be missing, and the revision moves with it. Read [`RedisStore::revision`]
    /// before, and again after to know that nothing changed.
    ///
    /// # Errors
    ///
    /// [`RedisStoreError::Decode`] when a key or an assignment does not decode: no partial set is returned.
    pub async fn all_roles(&self) -> Result<Vec<(Subject, RoleAssignment)>, RedisStoreError> {
        let mut con = self.con().await?;
        let start = self.key("roles:");
        let pattern = format!("{}*", glob_literal(&start));
        let mut keys = std::collections::BTreeSet::new();
        let mut cursor = 0_u64;
        loop {
            let (next, found): (u64, Vec<String>) = redis::cmd("SCAN")
                .arg(cursor)
                .arg("MATCH")
                .arg(&pattern)
                .arg("COUNT")
                .arg(SCAN_COUNT)
                .query_async(&mut con)
                .await
                .map_err(connection)?;
            keys.extend(found);
            cursor = next;
            if cursor == 0 {
                break;
            }
        }
        let keys: Vec<String> = keys.into_iter().collect();
        let mut out = Vec::new();
        for chunk in keys.chunks(SCAN_COUNT) {
            let mut pipe = redis::pipe();
            for key in chunk {
                pipe.hgetall(key);
            }
            let hashes: Vec<Vec<(String, String)>> = pipe.query_async(&mut con).await.map_err(connection)?;
            for (key, raw) in chunk.iter().zip(hashes) {
                let subject = key
                    .strip_prefix(&start)
                    .and_then(holder)
                    .ok_or_else(|| decode(format!("the key {key} does not name a subject")))?;
                out.extend(assignments(raw)?.into_iter().map(|role| (subject.clone(), role)));
            }
        }
        Ok(out)
    }

    fn role_slot(&self, subject: &Subject, role: &RoleAssignment) -> Result<(String, String), RedisStoreError> {
        let id = subject
            .id
            .as_deref()
            .filter(|id| !id.is_empty())
            .ok_or_else(|| RedisStoreError::Invalid("a subject without an id has no stored roles".into()))?;
        let (scope_kind, scope_id) = match &role.scope {
            None => ("", ""),
            Some(Anchor { kind, .. }) if kind.is_empty() => {
                return Err(RedisStoreError::Invalid("role scope with an empty kind".into()));
            }
            Some(Anchor { id: Some(id), .. }) if id.is_empty() => {
                return Err(RedisStoreError::Invalid("role scope with an empty id".into()));
            }
            Some(Anchor { kind, id, .. }) => (kind.as_str(), id.as_deref().unwrap_or("")),
        };
        let field = serde_json::to_string(&[role.role.as_str(), scope_kind, scope_id]).map_err(decode)?;
        Ok((self.roles_key(&subject.kind, id), field))
    }

    /// Judges and writes `mutation` as one step that no other writer can slip into, even from
    /// another process: it `WATCH`es the revision on a connection of its own, reads the snapshot, calls
    /// `judge` on it and runs the write in `MULTI`/`EXEC`. If the revision moved in between, `EXEC`
    /// aborts and the whole step starts again from a fresh snapshot.
    ///
    /// # Errors
    ///
    /// [`GuardedError::Refused`] with what `judge` returned (nothing is written);
    /// [`GuardedError::Store`] when Redis fails, a stored value does not decode, or the revision kept
    /// moving through every attempt (the write is not done).
    pub async fn commit_mutation_guarded<E, F>(
        &self,
        mutation: &Mutation,
        judge: F,
    ) -> Result<Option<Change>, GuardedError<E>>
    where
        F: Fn(&StoreSnapshot) -> Result<(), E>,
    {
        for _ in 0..GUARDED_ATTEMPTS {
            let mut con = self
                .client
                .get_multiplexed_async_connection()
                .await
                .map_err(|e| GuardedError::Store(connection(e)))?;
            let rev_key = self.key("rev");
            redis::cmd("WATCH")
                .arg(&rev_key)
                .query_async::<()>(&mut con)
                .await
                .map_err(|e| GuardedError::Store(connection(e)))?;
            let snapshot = self.snapshot().await.map_err(GuardedError::Store)?;
            judge(&snapshot).map_err(GuardedError::Refused)?;
            let mut pipe = redis::pipe();
            pipe.atomic();
            let change = match mutation {
                Mutation::Add(grant) => {
                    if grant.id.is_empty() {
                        return Err(GuardedError::Store(RedisStoreError::Invalid(
                            "a grant needs an id".into(),
                        )));
                    }
                    let json = serde_json::to_string(grant).map_err(|e| GuardedError::Store(decode(e)))?;
                    pipe.hset(self.key("grants"), &grant.id, json);
                    Change::grants(grant_scope(grant)).with_id(grant.id.clone())
                }
                Mutation::Remove { id } => {
                    let Some(grant) = snapshot.grants.iter().find(|g| &g.id == id) else {
                        return Ok(None);
                    };
                    pipe.hdel(self.key("grants"), id);
                    Change::grants(grant_scope(grant)).with_id(grant.id.clone())
                }
                Mutation::AssignRole { subject, role } => {
                    let (key, field) = self.role_slot(subject, role).map_err(GuardedError::Store)?;
                    role.check_window()
                        .map_err(|e| GuardedError::Store(RedisStoreError::Invalid(e.to_string())))?;
                    let json = serde_json::to_string(role).map_err(|e| GuardedError::Store(decode(e)))?;
                    pipe.hset(key, field, json);
                    role_change(subject, role)
                }
                Mutation::RevokeRole { subject, role } => {
                    let (key, field) = self.role_slot(subject, role).map_err(GuardedError::Store)?;
                    let there: bool = con
                        .hexists(&key, &field)
                        .await
                        .map_err(|e| GuardedError::Store(connection(e)))?;
                    if !there {
                        return Ok(None);
                    }
                    pipe.hdel(key, field);
                    role_change(subject, role)
                }
            };
            pipe.incr(&rev_key, 1);
            let done: Option<redis::Value> = pipe
                .query_async(&mut con)
                .await
                .map_err(|e| GuardedError::Store(connection(e)))?;
            if done.is_some() {
                return Ok(Some(change));
            }
        }
        Err(GuardedError::Store(RedisStoreError::Connection(
            "the revision kept changing: the guarded write was given up".into(),
        )))
    }

    /// Writes what `mutation` changes and returns the notice to publish, or `None` when it touched
    /// nothing. The mutation must have been accepted by [`strig::Governance::apply`].
    ///
    /// # Errors
    ///
    /// Whatever the write returns.
    pub async fn commit_mutation(&self, mutation: &Mutation) -> Result<Option<Change>, RedisStoreError> {
        Ok(match mutation {
            Mutation::Add(grant) => {
                self.put_grant(grant).await?;
                Some(Change::grants(grant_scope(grant)).with_id(grant.id.clone()))
            }
            Mutation::Remove { id } => self
                .delete_grant(id)
                .await?
                .map(|grant| Change::grants(grant_scope(&grant)).with_id(grant.id)),
            Mutation::AssignRole { subject, role } => {
                self.assign_role(subject, role).await?;
                Some(role_change(subject, role))
            }
            Mutation::RevokeRole { subject, role } => self
                .revoke_role(subject, role)
                .await?
                .then(|| role_change(subject, role)),
        })
    }
}

/// How many keys one `SCAN` step looks at, and how many hashes one round trip reads.
const SCAN_COUNT: usize = 500;

/// `text` as a glob pattern that matches only itself.
fn glob_literal(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if matches!(c, '*' | '?' | '[' | ']' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// The subject in `<len(kind)>:<kind>:<id>`, the end of a roles key.
fn holder(text: &str) -> Option<Subject> {
    let (len, rest) = text.split_once(':')?;
    let len: usize = len.parse().ok()?;
    let kind = rest.get(..len)?;
    let id = rest.get(len..)?.strip_prefix(':')?;
    Some(Subject::of_kind(kind, id))
}

/// The assignments of one roles hash, ordered by role and scope.
fn assignments(mut raw: Vec<(String, String)>) -> Result<Vec<RoleAssignment>, RedisStoreError> {
    raw.sort_by(|a, b| a.0.cmp(&b.0));
    raw.into_iter()
        .map(|(field, json)| serde_json::from_str(&json).map_err(|e| decode(format!("role {field}: {e}"))))
        .collect()
}

/// The hash field of a tuple: its identity (object, relation, subject) as JSON, stable because the
/// fields serialise in declaration order.
fn tuple_field(tuple: &Tuple) -> Result<String, RedisStoreError> {
    serde_json::to_string(&(&tuple.object, &tuple.relation, &tuple.subject)).map_err(decode)
}

fn grant_scope(grant: &Grant) -> Anchor {
    match &grant.target.id {
        Some(id) => Anchor::new(grant.target.kind.clone(), id.clone()),
        None => Anchor::global(),
    }
}

fn role_change(subject: &Subject, role: &RoleAssignment) -> Change {
    Change::roles(
        subject.id.as_deref().unwrap_or_default(),
        role.scope.clone().unwrap_or_else(Anchor::global),
    )
}
