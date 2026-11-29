//! Strategies: how the grants that apply to a request combine into one decision.
//!
//! The engine default is [`DenyOverrides`]. Pick another with
//! [`EngineBuilder::strategy`](crate::EngineBuilder::strategy), or implement [`Strategy`]. The
//! strategy sees only the applicable grants ([`Candidate`]), never the request.

use crate::grant::{Effect, Grant};

/// Grant applicable to the request, with the position of the step where it matched (0 = most specific).
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct Candidate {
    /// The applicable grant.
    pub grant: Grant,
    /// Position of the path step the grant's target matched. 0 is the most specific; the implicit
    /// `global` step has the highest rank.
    pub rank: usize,
}

/// The strategies of this crate, which a listing ([`crate::Engine::list`]) reproduces as a
/// structural expression.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NativeStrategy {
    /// [`MostSpecific`].
    MostSpecific,
    /// [`DenyOverrides`].
    DenyOverrides,
    /// [`PermitOverrides`].
    PermitOverrides,
    /// [`FirstApplicable`].
    FirstApplicable,
}

/// Combines the applicable grants into a decision. Returns the index of the deciding candidate, or
/// `None` to fall back to default-deny.
///
/// # Examples
///
/// The same two grants, decided by two strategies:
///
/// ```
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// use strig::*;
///
/// let catalog = std::sync::Arc::new(
///     Catalog::builder()
///         .target_kinds(["project"])
///         .broad_target("org")
///         .permission(PermissionDef::new("project.edit").targets(["project"]))
///         .build()?,
/// );
/// let default = Engine::builder(catalog.clone()).build()?;
/// let closest = Engine::builder(catalog).strategy(MostSpecific).build()?;
///
/// // An allow on this project and a deny at the broadest step, `global`.
/// let grants = vec![
///     Grant::allow("allow-p1", SubjectMatcher::Any, "project.edit", TargetSelector::exact("project", "p1")),
///     Grant::deny("deny-all", SubjectMatcher::Any, "project.edit", TargetSelector::global()),
/// ];
/// let ctx = Context::new(&grants);
/// let ana = Subject::user("ana");
/// let p1 = Resource::new("project", "p1").within("org", "acme");
/// let request = Request::new(&ana, "project.edit", &p1);
///
/// // The default, `DenyOverrides`: any applicable deny wins, wherever it sits.
/// assert!(!default.check(&ctx, &request));
/// // `MostSpecific`: the grant closest to the resource decides.
/// assert!(closest.check(&ctx, &request));
/// # Ok(())
/// # }
/// ```
pub trait Strategy: Send + Sync {
    /// A stable name, recorded in [`Reason::Grant`](crate::Reason::Grant) and explanations.
    fn name(&self) -> &'static str;

    /// Picks the deciding candidate and returns its index in `candidates`, or `None` when none
    /// decides. `candidates` is in source order and may be empty.
    fn combine(&self, candidates: &[Candidate]) -> Option<usize>;

    /// Which strategy of this crate this is, if it is one. A listing reproduces only the strategies
    /// that answer here; any other is left as a residue to check row by row, whatever its
    /// [`Strategy::name`] says. The default is `None`: a strategy of yours, or a wrapper around one
    /// of these, stays residue unless it answers on purpose.
    fn native(&self) -> Option<NativeStrategy> {
        None
    }
}

fn first(candidates: &[Candidate], effect: Effect, filter: impl Fn(&Candidate) -> bool) -> Option<usize> {
    candidates.iter().position(|c| c.grant.effect == effect && filter(c))
}

/// The most specific step with any grant decides; within it, `deny` beats `allow`. Opt in with
/// `EngineBuilder::strategy(MostSpecific)`; the engine's default is [`DenyOverrides`].
#[derive(Debug, Clone, Copy, Default)]
pub struct MostSpecific;

impl Strategy for MostSpecific {
    fn native(&self) -> Option<NativeStrategy> {
        Some(NativeStrategy::MostSpecific)
    }

    fn name(&self) -> &'static str {
        "most_specific"
    }

    fn combine(&self, candidates: &[Candidate]) -> Option<usize> {
        let best = candidates.iter().map(|c| c.rank).min()?;
        first(candidates, Effect::Deny, |c| c.rank == best)
            .or_else(|| first(candidates, Effect::Allow, |c| c.rank == best))
    }
}

/// Any `deny` wins, at any step. This is the engine's default.
#[derive(Debug, Clone, Copy, Default)]
pub struct DenyOverrides;

impl Strategy for DenyOverrides {
    fn native(&self) -> Option<NativeStrategy> {
        Some(NativeStrategy::DenyOverrides)
    }

    fn name(&self) -> &'static str {
        "deny_overrides"
    }

    fn combine(&self, candidates: &[Candidate]) -> Option<usize> {
        first(candidates, Effect::Deny, |_| true).or_else(|| first(candidates, Effect::Allow, |_| true))
    }
}

/// Any `allow` wins, at any step.
#[derive(Debug, Clone, Copy, Default)]
pub struct PermitOverrides;

impl Strategy for PermitOverrides {
    fn native(&self) -> Option<NativeStrategy> {
        Some(NativeStrategy::PermitOverrides)
    }

    fn name(&self) -> &'static str {
        "permit_overrides"
    }

    fn combine(&self, candidates: &[Candidate]) -> Option<usize> {
        first(candidates, Effect::Allow, |_| true).or_else(|| first(candidates, Effect::Deny, |_| true))
    }
}

/// The first applicable grant, in source order, decides.
///
/// "Source order" is the order of [`crate::GrantSource::visit`]. A listing reads the grants through
/// [`crate::GrantIndex`], which must keep that relative order.
#[derive(Debug, Clone, Copy, Default)]
pub struct FirstApplicable;

impl Strategy for FirstApplicable {
    fn native(&self) -> Option<NativeStrategy> {
        Some(NativeStrategy::FirstApplicable)
    }

    fn name(&self) -> &'static str {
        "first_applicable"
    }

    fn combine(&self, candidates: &[Candidate]) -> Option<usize> {
        (!candidates.is_empty()).then_some(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::grant::{SubjectMatcher, TargetSelector};

    fn c(effect: Effect, rank: usize) -> Candidate {
        Candidate {
            grant: Grant::new("g", effect, SubjectMatcher::Any, "p", TargetSelector::global()),
            rank,
        }
    }

    #[test]
    fn most_specific_prefers_lower_rank_then_deny() {
        let set = [c(Effect::Deny, 3), c(Effect::Allow, 1), c(Effect::Deny, 1)];
        assert_eq!(MostSpecific.combine(&set), Some(2));
        let set = [c(Effect::Deny, 3), c(Effect::Allow, 1)];
        assert_eq!(MostSpecific.combine(&set), Some(1));
    }

    #[test]
    fn overrides_ignore_rank() {
        let set = [c(Effect::Allow, 0), c(Effect::Deny, 4)];
        assert_eq!(DenyOverrides.combine(&set), Some(1));
        assert_eq!(PermitOverrides.combine(&set), Some(0));
        assert_eq!(FirstApplicable.combine(&set), Some(0));
        assert_eq!(MostSpecific.combine(&[]), None);
    }
}
