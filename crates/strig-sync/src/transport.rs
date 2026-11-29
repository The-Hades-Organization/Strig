//! The [`Transport`] trait that carries changes between instances, and an in-memory one.

use std::pin::Pin;

use async_trait::async_trait;
use futures_util::Stream;
use tokio::sync::broadcast;

use crate::change::Change;

/// Why a [`Transport`] could not publish or deliver a change.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TransportError {
    /// The connection to the broker failed, or a subscriber fell behind and lost messages.
    #[error("connection: {0}")]
    Connection(String),
    /// A message arrived that is not a valid [`Change`]. The relay skips it and keeps listening.
    #[error("invalid message: {0}")]
    Decode(String),
    /// The transport was shut down.
    #[error("transporte fechado")]
    Closed,
}

/// Stream of the changes a [`Transport`] delivers; an `Err` or the end of the stream means the
/// connection dropped.
pub type ChangeStream = Pin<Box<dyn Stream<Item = Result<Change, TransportError>> + Send>>;

/// Carries changes between instances of the application. Redis pub/sub, Postgres `LISTEN/NOTIFY`,
/// NATS, Kafka or a broker of your own plug in by implementing this trait.
///
/// Delivery is "at most once": the hub covers losses by emitting [`crate::ChangeKind::Resync`]
/// when the stream drops and comes back.
#[async_trait]
pub trait Transport: Send + Sync + 'static {
    /// Short name of the transport, used as a label in spans and metrics (`memory`, `redis`).
    fn name(&self) -> &str;

    /// Sends `change` to every instance subscribed, this one included.
    ///
    /// # Errors
    ///
    /// [`TransportError::Connection`] when the broker cannot be reached, [`TransportError::Closed`]
    /// when the transport was shut down.
    async fn publish(&self, change: &Change) -> Result<(), TransportError>;

    /// Opens a stream with the changes published by any instance, including this one.
    /// Ends, or returns an error, when the connection drops; the hub reopens it.
    ///
    /// # Errors
    ///
    /// [`TransportError::Connection`] when the subscription cannot be opened.
    async fn subscribe(&self) -> Result<ChangeStream, TransportError>;
}

/// In-memory transport: clones share the same channel. Useful for tests and for
/// running several hubs in the same process.
#[derive(Clone)]
pub struct MemoryTransport {
    bus: broadcast::Sender<Change>,
}

impl MemoryTransport {
    /// Creates a transport whose channel retains up to `capacity` changes for slow subscribers
    /// (at least 1). A subscriber that falls further behind gets [`TransportError::Connection`].
    pub fn new(capacity: usize) -> Self {
        let (bus, _) = broadcast::channel(capacity.max(1));
        Self { bus }
    }
}

impl Default for MemoryTransport {
    fn default() -> Self {
        Self::new(1024)
    }
}

#[async_trait]
impl Transport for MemoryTransport {
    fn name(&self) -> &str {
        "memory"
    }

    async fn publish(&self, change: &Change) -> Result<(), TransportError> {
        let _ = self.bus.send(change.clone());
        Ok(())
    }

    async fn subscribe(&self) -> Result<ChangeStream, TransportError> {
        use futures_util::StreamExt;
        use tokio_stream::wrappers::BroadcastStream;
        let stream = BroadcastStream::new(self.bus.subscribe())
            .map(|item| item.map_err(|lagged| TransportError::Connection(lagged.to_string())));
        Ok(Box::pin(stream))
    }
}
