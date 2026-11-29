//! Real time for Strig: permission change notices between instances and all the way to the client.
//!
//! - [`Hub`]: single point for an instance's changes. Delivers locally (sessions, caches) and
//!   publishes on a [`Transport`].
//! - [`Transport`]: trait for the medium between instances. `strig-redis` and `strig-postgres` are
//!   implementations; [`MemoryTransport`] is for tests. Another broker plugs in by
//!   implementing the trait.
//! - [`Session`]: a client's session, framework-independent. Produces the
//!   [`ServerMessage`]s for SSE or WebSocket; `strig-axum` wires that into axum.
//! - [`CapabilityCache`]: cache of [`strig::CapabilitySet`] invalidated by the hub.
//!
//! # Examples
//!
//! Publish a change on a hub and see it arrive:
//!
//! ```
//! use strig::Anchor;
//! use strig_sync::{Change, Hub};
//!
//! # #[tokio::main(flavor = "current_thread")]
//! # async fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let hub = Hub::new();
//! let mut changes = hub.subscribe();
//! hub.publish(Change::roles("ana", Anchor::new("org", "acme"))).await?;
//! assert_eq!(changes.recv().await?.subject.as_deref(), Some("ana"));
//! # Ok(())
//! # }
//! ```
//!
//! # Where to go
//!
//! - [`hub`]: publishing, relaying and expiry notices.
//! - [`session`] and [`protocol`]: what a connected client receives and sends.
//! - [`provider`]: how a session computes capabilities ([`GrantLoader`], [`EngineProvider`]).
//! - [`consistency`]: reading your own writes with a revision.
//! - Documentation: <https://strig.vercel.app/docs>.
//!
//! See the [repository README](https://github.com/The-Hades-Organization/Strig) for the full guide.

pub mod cache;
pub mod change;
pub mod consistency;
pub mod elevation;
pub mod hub;
mod obs;
pub mod protocol;
pub mod provider;
pub mod session;
pub mod transport;

pub use cache::{CapabilityCache, TtlCache};
pub use change::{Change, ChangeKind};
pub use consistency::{ConsistencyError, ConsistencyOptions};
pub use elevation::elevation_change;
pub use hub::{ChangeSink, Hub, HubBuilder, RelayHandle};
pub use protocol::{ClientMessage, PROTOCOL_VERSION, ServerMessage, scope_from_str, scope_to_string};
pub use provider::{BoxError, CapabilityProvider, Clock, EngineProvider, Evaluation, GrantLoader};
pub use session::{Session, SessionControl, SessionOptions, SessionStream};
pub use transport::{ChangeStream, MemoryTransport, Transport, TransportError};
