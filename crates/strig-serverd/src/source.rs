//! The decision source: the policy in force plus the data of the store, cached and refreshed.
//!
//! The server asks for a snapshot on every request, so the snapshot is built once per change and
//! shared: a refresh runs when the policy fingerprint or the store revision moved. A refresh that
//! fails keeps the last snapshot (the engine keeps deciding over the data it knew), marks the source
//! not ready and counts the failure; with no snapshot at all every request is a 503.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use strig::{InMemoryTuples, Revision};
use strig_server::{DecisionSource, Snapshot, SourceError};
use tokio::sync::Mutex;

use crate::policy::PolicyHandle;
use crate::store::{Backend, Data};

/// The revision scope the server stamps; one per store.
pub const REVISION_SCOPE: &str = "strig";

struct Cached {
    snapshot: Arc<Snapshot>,
    fingerprint: String,
    revision: u64,
}

pub struct Source {
    policy: Arc<PolicyHandle>,
    backend: Arc<dyn Backend>,
    cache: RwLock<Option<Arc<Cached>>>,
    refresh_lock: Mutex<()>,
    healthy: AtomicBool,
    /// How often the store is polled, and when it last answered.
    poll: Option<Duration>,
    answered: RwLock<Instant>,
    /// The store answered that there is something new, and it is being read.
    loading: AtomicBool,
}

/// How late an answer of the store may be, past the poll, before the source is not ready.
const LATE: Duration = Duration::from_secs(10);
/// The same while the data is being read, which takes longer the more there is.
const LATE_LOADING: Duration = Duration::from_secs(60);

impl Source {
    /// `poll` is how often the store is read, when it is: a store that stops answering makes the source
    /// not ready even before the call to it gives up.
    pub fn new(policy: Arc<PolicyHandle>, backend: Arc<dyn Backend>, poll: Option<Duration>) -> Self {
        Self {
            policy,
            backend,
            cache: RwLock::new(None),
            refresh_lock: Mutex::new(()),
            healthy: AtomicBool::new(false),
            poll,
            answered: RwLock::new(Instant::now()),
            loading: AtomicBool::new(false),
        }
    }

    pub fn backend(&self) -> &Arc<dyn Backend> {
        &self.backend
    }

    pub fn policy(&self) -> &Arc<PolicyHandle> {
        &self.policy
    }

    fn cached(&self) -> Option<Arc<Cached>> {
        self.cache.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// Ready when a policy is loaded, a snapshot was built, the last refresh went well and the next one
    /// is not overdue.
    pub fn ready(&self) -> bool {
        let answered = *self.answered.read().unwrap_or_else(PoisonError::into_inner);
        let late = if self.loading.load(Ordering::Relaxed) {
            LATE_LOADING
        } else {
            LATE
        };
        let overdue = self.poll.is_some_and(|every| answered.elapsed() > every + late);
        !overdue && self.healthy.load(Ordering::Relaxed) && self.policy.get().is_some() && self.cached().is_some()
    }

    /// Rebuilds the snapshot if the policy or the data moved (always, when `force`).
    ///
    /// # Errors
    ///
    /// No policy yet, or the store could not be read.
    pub async fn refresh(&self, force: bool) -> Result<(), String> {
        let _guard = self.refresh_lock.lock().await;
        let result = self.rebuild(force).await;
        self.healthy.store(result.is_ok(), Ordering::Relaxed);
        if result.is_ok() {
            *self.answered.write().unwrap_or_else(PoisonError::into_inner) = Instant::now();
        }
        if let Err(error) = &result {
            metrics::counter!("strig_store_refresh_total", "outcome" => "error").increment(1);
            tracing::warn!(error = %error, "the store could not be refreshed; serving the last snapshot");
        }
        result
    }

    async fn rebuild(&self, force: bool) -> Result<(), String> {
        let policy = self.policy.get().ok_or("no policy loaded")?;
        if !force && let Some(cached) = self.cached() {
            let revision = self.backend.revision().await?;
            if cached.fingerprint == policy.fingerprint && cached.revision == revision {
                return Ok(());
            }
        }
        let Data {
            revision,
            grants,
            tuples,
            roles,
        } = {
            self.loading.store(true, Ordering::Relaxed);
            let data = self.backend.load().await;
            self.loading.store(false, Ordering::Relaxed);
            data?
        };
        let snapshot = Snapshot::new(Arc::clone(&policy.engine), grants)
            .with_tuples(tuples.into_iter().collect::<InMemoryTuples>())
            .with_roles(roles.unwrap_or_default())
            .with_revision(Revision::new(REVISION_SCOPE, revision));
        *self.cache.write().unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(Cached {
            snapshot: Arc::new(snapshot),
            fingerprint: policy.fingerprint.clone(),
            revision,
        }));
        metrics::counter!("strig_store_refresh_total", "outcome" => "ok").increment(1);
        metrics::gauge!("strig_store_revision").set(revision as f64);
        Ok(())
    }
}

#[async_trait]
impl DecisionSource for Source {
    async fn snapshot(&self) -> Result<Arc<Snapshot>, SourceError> {
        self.cached()
            .map(|cached| Arc::clone(&cached.snapshot))
            .ok_or_else(|| SourceError::unavailable("no snapshot has been built yet"))
    }
}
