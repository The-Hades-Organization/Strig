//! Limits of the server: body size, batch size, deadlines and query cost.
//!
//! [`ServerConfig`] holds them, with defaults tight enough for untrusted callers. Hand it to
//! [`DecisionServer::with_config`](crate::DecisionServer::with_config). Two headers let a caller ask for
//! a shorter deadline ([`TIMEOUT_HEADER`]) or for fresh data ([`MIN_REVISION_HEADER`]).

use std::time::Duration;

use axum::http::HeaderMap;
use strig::QueryLimits;

use crate::error::{ApiError, ErrorCode};

/// Request header that carries the caller's deadline, in milliseconds. The server never waits
/// longer than [`ServerConfig::max_timeout`], whatever the header says.
pub const TIMEOUT_HEADER: &str = "x-strig-timeout-ms";

/// Request header that carries the revision the answer must be computed from, as the opaque token a
/// write returned. The server answers 503 (`revision_not_reached`, `revision_mismatch`) instead of
/// deciding from older data. It works on every decision route, AuthZEN included.
pub const MIN_REVISION_HEADER: &str = "x-strig-min-revision";

/// Limits applied to every request.
///
/// Start from [`ServerConfig::default`] and change what the deployment needs with the `with_*`
/// methods. Each limit that a request goes past is answered with a fail-closed or 4xx error, never
/// with a partial answer.
///
/// # Examples
///
/// ```
/// use std::time::Duration;
///
/// use strig_server::ServerConfig;
///
/// let config = ServerConfig::default()
///     .with_max_batch(64)
///     .with_default_timeout(Duration::from_millis(500))
///     .with_max_timeout(Duration::from_secs(5));
/// assert_eq!(config.max_batch, 64);
/// ```
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct ServerConfig {
    /// Largest request body in bytes. Past it the answer is 413.
    pub max_body_bytes: usize,
    /// Most checks in one `POST /v1/check/batch`.
    pub max_batch: usize,
    /// Most candidate resources in one `POST /v1/list`.
    pub max_resources: usize,
    /// Deadline of a request that sends none.
    pub default_timeout: Duration,
    /// Ceiling of every deadline.
    pub max_timeout: Duration,
    /// Ceilings of the reverse queries (`who`, `access`). Past one the answer is 503
    /// `query_limit_exceeded`.
    pub query_limits: QueryLimits,
    /// Most grant evaluations (items times grants) one batch, or the candidate resolution of one
    /// listing, may cost. Past it the answer is 503 `query_limit_exceeded`.
    pub max_work: usize,
    /// Most requests whose engine work runs at once. A request that finds no free slot before its
    /// deadline is answered 503 `overloaded`. The slot is held until the work really ends, so a
    /// request that timed out cannot pile up work behind it.
    pub max_concurrent_work: usize,
    /// Most requests that may wait at once for the data to reach the `min_revision` they require
    /// (each wait re-reads the source). A request past the cap, with data still behind, is answered
    /// 503 `overloaded` at once. A request that finds the data already there never counts.
    pub max_revision_waiters: usize,
    /// Most contextual tuples one request (one check of a batch, included) may carry. Past it the
    /// answer is 400 `invalid_request`.
    pub max_contextual_tuples: usize,
}

impl ServerConfig {
    /// Default of [`ServerConfig::max_body_bytes`]: 1 MiB.
    pub const DEFAULT_MAX_BODY_BYTES: usize = 1024 * 1024;
    /// Default of [`ServerConfig::max_batch`].
    pub const DEFAULT_MAX_BATCH: usize = 256;
    /// Default of [`ServerConfig::max_resources`].
    pub const DEFAULT_MAX_RESOURCES: usize = 1_000;
    /// Default of [`ServerConfig::max_work`].
    pub const DEFAULT_MAX_WORK: usize = 1_000_000;
    /// Default of the `max_parties` ceiling of [`ServerConfig::query_limits`]: tighter than the
    /// engine's, because the server answers untrusted callers.
    pub const DEFAULT_MAX_PARTIES: usize = 1_000;
    /// Default of the `max_decisions` ceiling of [`ServerConfig::query_limits`].
    pub const DEFAULT_MAX_DECISIONS: usize = 100_000;
    /// Default of [`ServerConfig::max_revision_waiters`].
    pub const DEFAULT_MAX_REVISION_WAITERS: usize = 64;
    /// Default of [`ServerConfig::max_contextual_tuples`].
    pub const DEFAULT_MAX_CONTEXTUAL_TUPLES: usize = 100;

    /// Sets [`ServerConfig::max_body_bytes`].
    #[must_use]
    pub fn with_max_body_bytes(mut self, bytes: usize) -> Self {
        self.max_body_bytes = bytes;
        self
    }

    /// Sets [`ServerConfig::max_batch`].
    #[must_use]
    pub fn with_max_batch(mut self, items: usize) -> Self {
        self.max_batch = items;
        self
    }

    /// Sets [`ServerConfig::max_resources`].
    #[must_use]
    pub fn with_max_resources(mut self, items: usize) -> Self {
        self.max_resources = items;
        self
    }

    /// Sets [`ServerConfig::default_timeout`].
    #[must_use]
    pub fn with_default_timeout(mut self, timeout: Duration) -> Self {
        self.default_timeout = timeout;
        self
    }

    /// Sets [`ServerConfig::max_timeout`].
    #[must_use]
    pub fn with_max_timeout(mut self, timeout: Duration) -> Self {
        self.max_timeout = timeout;
        self
    }

    /// Sets [`ServerConfig::query_limits`].
    #[must_use]
    pub fn with_query_limits(mut self, limits: QueryLimits) -> Self {
        self.query_limits = limits;
        self
    }

    /// Sets [`ServerConfig::max_work`].
    #[must_use]
    pub fn with_max_work(mut self, work: usize) -> Self {
        self.max_work = work;
        self
    }

    /// Sets [`ServerConfig::max_concurrent_work`]. At least one slot: zero would refuse every request.
    #[must_use]
    pub fn with_max_concurrent_work(mut self, slots: usize) -> Self {
        self.max_concurrent_work = slots.max(1);
        self
    }

    /// Sets [`ServerConfig::max_revision_waiters`]. At least one waiter: zero would refuse every request
    /// that has to wait.
    #[must_use]
    pub fn with_max_revision_waiters(mut self, waiters: usize) -> Self {
        self.max_revision_waiters = waiters.max(1);
        self
    }

    /// Sets [`ServerConfig::max_contextual_tuples`].
    #[must_use]
    pub fn with_max_contextual_tuples(mut self, tuples: usize) -> Self {
        self.max_contextual_tuples = tuples;
        self
    }

    /// Refuses a request that carries more contextual tuples than the limit.
    pub(crate) fn ensure_contextual(&self, tuples: &[strig::Tuple]) -> Result<(), ApiError> {
        if tuples.len() > self.max_contextual_tuples {
            return Err(ApiError::new(ErrorCode::InvalidRequest));
        }
        Ok(())
    }

    /// The deadline of a request: the header when it has one, the default otherwise, never more
    /// than the ceiling.
    pub(crate) fn timeout_for(&self, headers: &HeaderMap) -> Result<Duration, ApiError> {
        let Some(raw) = headers.get(TIMEOUT_HEADER) else {
            return Ok(self.default_timeout.min(self.max_timeout));
        };
        let ms = raw
            .to_str()
            .ok()
            .and_then(|text| text.trim().parse::<u64>().ok())
            .filter(|ms| *ms > 0)
            .ok_or(ApiError::new(ErrorCode::InvalidRequest))?;
        Ok(Duration::from_millis(ms).min(self.max_timeout))
    }
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            max_body_bytes: Self::DEFAULT_MAX_BODY_BYTES,
            max_batch: Self::DEFAULT_MAX_BATCH,
            max_resources: Self::DEFAULT_MAX_RESOURCES,
            default_timeout: Duration::from_secs(2),
            max_timeout: Duration::from_secs(10),
            query_limits: QueryLimits::default()
                .with_max_parties(Self::DEFAULT_MAX_PARTIES)
                .with_max_decisions(Self::DEFAULT_MAX_DECISIONS),
            max_work: Self::DEFAULT_MAX_WORK,
            // One slot per core: the work is CPU-bound, more only adds queueing.
            max_concurrent_work: std::thread::available_parallelism().map_or(2, std::num::NonZero::get),
            max_revision_waiters: Self::DEFAULT_MAX_REVISION_WAITERS,
            max_contextual_tuples: Self::DEFAULT_MAX_CONTEXTUAL_TUPLES,
        }
    }
}
