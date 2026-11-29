//! Role inheritance: a [`RoleGraph`] says that whoever has one role also has the roles it inherits.
//!
//! Build one with [`RoleGraph::builder`] and give it to
//! [`EngineBuilder::roles`](crate::EngineBuilder::roles).

use std::collections::{BTreeMap, BTreeSet};

use crate::graph;

/// Why a [`RoleGraphBuilder`] refused to build.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum RbacError {
    /// The inheritance edges form a cycle. Carries the roles along it, with the first one repeated
    /// at the end.
    #[error("role inheritance cycle: {}", .0.join(" -> "))]
    Cycle(Vec<String>),
}

/// Inheritance between roles: whoever has `admin` also has everything `editor` has.
///
/// The graph is acyclic by construction ([`RoleGraphBuilder::build`] rejects a cycle) and
/// inheritance is transitive. The default graph is empty: no role inherits anything.
///
/// # Examples
///
/// ```
/// # fn main() -> Result<(), strig::RbacError> {
/// use strig::RoleGraph;
///
/// let roles = RoleGraph::builder()
///     .inherit("admin", "editor")
///     .inherit("editor", "viewer")
///     .build()?;
///
/// let held = roles.expand(["admin"]);
/// assert!(held.contains("editor") && held.contains("viewer"));
/// // A role the graph does not know expands to itself.
/// assert_eq!(roles.expand(["guest"]).into_iter().collect::<Vec<_>>(), ["guest"]);
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, Default)]
pub struct RoleGraph {
    inherits: BTreeMap<String, Vec<String>>,
}

/// Builder of a [`RoleGraph`], started with [`RoleGraph::builder`].
#[derive(Debug, Default)]
pub struct RoleGraphBuilder {
    inherits: BTreeMap<String, Vec<String>>,
}

impl RoleGraphBuilder {
    /// `role` inherits the grants of `parent`.
    pub fn inherit(mut self, role: impl Into<String>, parent: impl Into<String>) -> Self {
        let parent = parent.into();
        self.inherits.entry(parent.clone()).or_default();
        self.inherits.entry(role.into()).or_default().push(parent);
        self
    }

    /// Finishes the graph.
    ///
    /// # Errors
    ///
    /// [`RbacError::Cycle`] when the inheritance edges form a cycle.
    pub fn build(self) -> Result<RoleGraph, RbacError> {
        match graph::find_cycle(&self.inherits) {
            Some(cycle) => Err(RbacError::Cycle(cycle)),
            None => Ok(RoleGraph {
                inherits: self.inherits,
            }),
        }
    }
}

impl RoleGraph {
    /// Starts a [`RoleGraphBuilder`].
    pub fn builder() -> RoleGraphBuilder {
        RoleGraphBuilder::default()
    }

    /// `role` appears in the graph, as heir or as inherited.
    pub fn contains(&self, role: &str) -> bool {
        self.inherits.contains_key(role)
    }

    /// Direct roles plus all the inherited ones.
    pub fn expand<'a>(&self, roles: impl IntoIterator<Item = &'a str>) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        for role in roles {
            if out.contains(role) {
                continue;
            }
            out.extend(graph::reachable(role, &self.inherits));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expands_transitively() {
        let g = RoleGraph::builder()
            .inherit("admin", "editor")
            .inherit("editor", "viewer")
            .build()
            .unwrap();
        assert_eq!(
            g.expand(["admin"]).into_iter().collect::<Vec<_>>(),
            ["admin", "editor", "viewer"]
        );
        assert_eq!(g.expand(["guest"]).into_iter().collect::<Vec<_>>(), ["guest"]);
        assert!(g.contains("admin") && g.contains("viewer") && !g.contains("guest"));
    }

    #[test]
    fn rejects_cycle() {
        let err = RoleGraph::builder()
            .inherit("a", "b")
            .inherit("b", "a")
            .build()
            .unwrap_err();
        assert!(matches!(err, RbacError::Cycle(_)));
    }
}
