//! Strig as a remote decision service: an axum router that fails closed, and a Rust client that does too.
//!
//! The server ([`DecisionServer`]) answers `check`, `check/batch`, `list`, `who` and `access` over
//! JSON from a [`DecisionSource`] the embedder provides. The instant of every decision is the
//! server's clock. When the source is down, a query goes over its limits, the deadline passes or
//! anything else breaks, the answer is a 503 with a stable error body, never an allow.
//!
//! [`DecisionServer::with_authzen`] adds the OpenID AuthZEN Authorization API (`/access/v1`) next to them.
//!
//! With the `envoy` feature, [`DecisionServer::envoy_service`] serves Envoy's External Authorization
//! (`envoy.service.auth.v3.Authorization/Check`, gRPC) over the same source.
//!
//! With the `client` feature (on by default) [`client::Client`] calls it with a timeout and a
//! circuit breaker, and turns every failure into a typed deny. The HTTP contract is in `API.md`.
//!
//! # Example
//!
//! Serve a [`MemorySource`] and ask it a question through the client:
//!
//! ```no_run
//! use std::sync::Arc;
//!
//! use strig::{Catalog, Engine, Grant, PermissionDef, Resource, Subject, SubjectMatcher, TargetSelector};
//! use strig_server::client::{Client, ClientConfig};
//! use strig_server::wire::CheckRequest;
//! use strig_server::{DecisionServer, MemorySource, Snapshot};
//!
//! # #[tokio::main]
//! # async fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let catalog = Catalog::builder()
//!     .target_kinds(["document"])
//!     .permission(PermissionDef::new("document.view").targets(["document"]))
//!     .build()?;
//! let grants = vec![Grant::allow(
//!     "members-view",
//!     SubjectMatcher::role("member"),
//!     "document.view",
//!     TargetSelector::kind("document"),
//! )];
//! let engine = Arc::new(Engine::builder(catalog).build()?);
//! let source = Arc::new(MemorySource::new(Snapshot::new(engine, grants)));
//!
//! let listener = tokio::net::TcpListener::bind("127.0.0.1:8080").await?;
//! tokio::spawn(async move { axum::serve(listener, DecisionServer::new(source).router()).await });
//!
//! let client = Client::http("http://127.0.0.1:8080", ClientConfig::default());
//! let ana = Subject::user("ana").with_role("member");
//! let request = CheckRequest::new(ana, "document.view", Resource::new("document", "d1"));
//! assert!(client.check(&request).await.is_allowed());
//! # Ok(())
//! # }
//! ```
//!
//! # Where to go
//!
//! - [`server`]: the router and its routes. [`source`]: what the server reads. [`config`]: limits.
//! - [`wire`] and [`error`]: the JSON bodies and the stable error codes.
//! - [`authzen`] and, with the `envoy` feature, `envoy`: the other protocols.
//! - [`client`] (feature `client`): the Rust client and its circuit breaker.
//! - [`clock`]: the clocks you can inject.
//! - Documentation: <https://strig.vercel.app/docs>.

pub mod authzen;
pub mod clock;
pub mod config;
#[cfg(feature = "envoy")]
pub mod envoy;
pub mod error;
mod obs;
pub mod server;
pub mod source;
pub mod wire;

#[cfg(feature = "client")]
pub mod client;

pub use authzen::{AuthzenConfig, AuthzenConfigError, PathResolver, ResourceCatalog};
pub use clock::{BrokenClock, Clock, ManualClock, MonotonicClock, SystemClock};
pub use config::{MIN_REVISION_HEADER, ServerConfig, TIMEOUT_HEADER};
#[cfg(feature = "envoy")]
pub use envoy::{EnvoyConfig, EnvoyConfigError, EnvoyService, PathParams, ResourceTemplate, RouteRule};
pub use error::{ApiError, ErrorBody, ErrorCode, ErrorDetail};
pub use server::DecisionServer;
pub use source::{DecisionSource, MemorySource, Snapshot, SourceError};
