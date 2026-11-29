//! Redis for Strig: a pub/sub transport for the [`strig_sync::Hub`], and stores that keep
//! grants and exclusive leases in Redis.
//!
//! - [`RedisTransport`]: carries [`strig_sync::Change`] notices between instances.
//! - `RedisStore` (feature `store`, on by default): grants, tuples and role assignments shared by
//!   several processes.
//! - `RedisExclusiveStore` (feature `exclusive`, on by default): leases for resources held across
//!   processes.
//!
//! Documentation: <https://strig.vercel.app/docs>. See also the
//! [repository README](https://github.com/The-Hades-Organization/Strig).
//!
//! # Examples
//!
//! Connect two instances through one channel; every instance uses the same channel name:
//!
//! ```no_run
//! # async fn run() -> Result<(), Box<dyn std::error::Error>> {
//! use strig_sync::Hub;
//! use strig_redis::RedisTransport;
//!
//! let hub = Hub::builder()
//!     .transport(RedisTransport::new("redis://127.0.0.1/", "strig:changes")?)
//!     .build();
//! let _relay = hub.spawn_relay();
//! # Ok(()) }
//! ```
//!
//! Publishing uses a `ConnectionManager`, which reconnects on its own. Each `subscribe` opens a
//! dedicated pub/sub connection; when it drops, the stream ends and the hub reopens it and emits
//! `Resync`.

#[cfg(feature = "exclusive")]
mod exclusive;
#[cfg(feature = "exclusive")]
pub use exclusive::RedisExclusiveStore;

#[cfg(feature = "store")]
mod store;
#[cfg(feature = "store")]
pub use store::{GuardedError, RedisStore, RedisStoreError, SCHEMA_VERSION, StoreSnapshot};

use async_trait::async_trait;
use futures_util::StreamExt;
use redis::aio::ConnectionManager;
use redis::{AsyncCommands, Client};
use strig_sync::{Change, ChangeStream, Transport, TransportError};
use tokio::sync::OnceCell;

/// [`Transport`] over Redis pub/sub, for [`Hub`](strig_sync::Hub)s on different instances.
///
/// All instances that should hear each other use the same channel. Delivery is at most once: a
/// message published while an instance is disconnected is lost, which the hub covers by emitting
/// [`ChangeKind::Resync`](strig_sync::ChangeKind::Resync) on reconnection. Redis does not
/// authenticate the senders, so keep the channel on a network and an ACL you trust.
pub struct RedisTransport {
    client: Client,
    channel: String,
    publisher: OnceCell<ConnectionManager>,
}

fn connection(error: redis::RedisError) -> TransportError {
    TransportError::Connection(error.to_string())
}

impl RedisTransport {
    /// Creates a transport for the Redis server at `url`, publishing and listening on `channel`.
    ///
    /// It does not connect yet: the first [`publish`](Transport::publish) or
    /// [`subscribe`](Transport::subscribe) does.
    ///
    /// # Errors
    ///
    /// [`TransportError::Connection`] when `url` is not a valid Redis URL.
    pub fn new(url: &str, channel: impl Into<String>) -> Result<Self, TransportError> {
        Ok(Self::from_client(Client::open(url).map_err(connection)?, channel))
    }

    /// Creates a transport from a [`Client`] you already configured (TLS, credentials), on `channel`.
    pub fn from_client(client: Client, channel: impl Into<String>) -> Self {
        Self {
            client,
            channel: channel.into(),
            publisher: OnceCell::new(),
        }
    }

    /// The pub/sub channel this transport publishes on and listens to.
    pub fn channel(&self) -> &str {
        &self.channel
    }

    async fn publisher(&self) -> Result<ConnectionManager, TransportError> {
        self.publisher
            .get_or_try_init(|| ConnectionManager::new(self.client.clone()))
            .await
            .cloned()
            .map_err(connection)
    }
}

#[async_trait]
impl Transport for RedisTransport {
    fn name(&self) -> &str {
        "redis"
    }

    #[cfg_attr(
        feature = "tracing",
        tracing::instrument(name = "strig.redis.publish", level = "info", skip_all)
    )]
    async fn publish(&self, change: &Change) -> Result<(), TransportError> {
        let mut con = self.publisher().await?;
        con.publish::<_, _, ()>(&self.channel, change.to_json())
            .await
            .map_err(connection)
    }

    #[cfg_attr(
        feature = "tracing",
        tracing::instrument(name = "strig.redis.subscribe", level = "info", skip_all)
    )]
    async fn subscribe(&self) -> Result<ChangeStream, TransportError> {
        let mut pubsub = self.client.get_async_pubsub().await.map_err(connection)?;
        pubsub.subscribe(&self.channel).await.map_err(connection)?;
        let stream = pubsub.into_on_message().map(|message| {
            let payload: String = message
                .get_payload()
                .map_err(|e| TransportError::Decode(e.to_string()))?;
            Change::from_json(&payload).map_err(|e| {
                #[cfg(feature = "tracing")]
                tracing::warn!("a change notice could not be decoded");
                TransportError::Decode(e.to_string())
            })
        });
        Ok(Box::pin(stream))
    }
}
