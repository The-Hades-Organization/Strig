//! Redis pub/sub transport for the [`strig_sync::Hub`].
//!
//! See the [repository README](https://github.com/The-Hades-Organization/Strig) for the full guide.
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

pub struct RedisTransport {
    client: Client,
    channel: String,
    publisher: OnceCell<ConnectionManager>,
}

fn connection(error: redis::RedisError) -> TransportError {
    TransportError::Connection(error.to_string())
}

impl RedisTransport {
    pub fn new(url: &str, channel: impl Into<String>) -> Result<Self, TransportError> {
        Ok(Self::from_client(Client::open(url).map_err(connection)?, channel))
    }

    pub fn from_client(client: Client, channel: impl Into<String>) -> Self {
        Self {
            client,
            channel: channel.into(),
            publisher: OnceCell::new(),
        }
    }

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
