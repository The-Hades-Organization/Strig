//! Strig evaluation viewer.
//!
//! The library does not depend on a UI: [`Inspector`] loads a [`Scenario`] (policy,
//! grants, named subjects and resources), explains decisions, simulates another set of grants and
//! builds the access matrix; [`Trail`] reads an audit trail, checks the hash chain and
//! re-evaluates recorded decisions. With the `gui` feature, the `strig-inspect` binary opens all
//! of this in a gpui window; without it, the terminal commands remain.

pub mod fmt;
pub mod inspector;
pub mod render;
pub mod scenario;
pub mod trail;

#[cfg(feature = "gui")]
pub mod gui;

pub use inspector::{InspectError, Inspector, Matrix};
pub use scenario::{LoadError, Scenario};
pub use trail::{ChainStatus, Replay, Trail};
