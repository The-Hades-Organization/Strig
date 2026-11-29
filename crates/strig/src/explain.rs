//! Full trace of a decision: why each grant got in or stayed out, what each override answered
//! and how the strategy chose. [`crate::Engine::explain`] returns the same [`Decision`] as
//! [`crate::Engine::decide`], plus the path that led to it.

use serde::{Deserialize, Serialize};

use crate::attr::Value;
use crate::condition::{Condition, ConditionRegistry, EvalContext, Operand, clock_label};
use crate::decision::Decision;
use crate::grant::{Effect, Grant};
use crate::resource::{Anchor, Resource};
use crate::subject::Subject;

/// The trace of one decision, returned by [`Engine::explain`](crate::Engine::explain).
///
/// It carries the [`Decision`] and, behind it, what each override answered and what became of every
/// grant the source delivered ([`GrantTrace`] with its [`Verdict`]). It copies the subject, the
/// resource and the grants, so it is safe to log or send to an interface.
///
/// # Examples
///
/// ```
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// use strig::*;
///
/// let catalog = Catalog::builder()
///     .target_kinds(["project"])
///     .permission(PermissionDef::new("project.edit").targets(["project"]))
///     .build()?;
/// let engine = Engine::builder(catalog).build()?;
/// let grants = vec![Grant::allow("editors", SubjectMatcher::role("editor"), "project.edit", TargetSelector::kind("project"))];
///
/// // Carol has no role: the grant is delivered but does not match her.
/// let carol = Subject::user("carol");
/// let project = Resource::new("project", "p1");
/// let explanation = engine.explain(&Context::new(&grants), &Request::new(&carol, "project.edit", &project));
///
/// assert!(!explanation.decision.is_allowed());
/// assert_eq!(explanation.grants[0].verdict, Verdict::SubjectMismatch);
/// assert!(explanation.decisive().is_none());
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Explanation {
    /// The subject of the request.
    pub subject: Subject,
    /// The permission of the request.
    pub permission: String,
    /// The field the question was about; absent for the resource as a whole.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    /// The resource of the request.
    pub resource: Resource,
    /// The requested permission and the ones that grant it. Empty if the permission is not in the catalog.
    pub effective: Vec<String>,
    /// Steps of the resource with the implicit `global` at the end. The position is the `rank`.
    pub path: Vec<Anchor>,
    /// Roles of the subject that hold for the resource, including inherited ones.
    pub roles: Vec<String>,
    /// The overrides consulted, in order, up to the one that ruled. Empty when the engine has none.
    pub overrides: Vec<OverrideStep>,
    /// All the grants the source delivered, in its order.
    pub grants: Vec<GrantTrace>,
    /// [`Strategy::name`](crate::Strategy::name) of the strategy that combined the candidates.
    pub strategy: String,
    /// The prerequisites (`depends_on`, transitive) consulted because the permission was allowed,
    /// with their own outcome. Empty when the permission has none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prerequisites: Vec<PrerequisiteStep>,
    /// The decision, identical to what [`Engine::decide`](crate::Engine::decide) returns.
    pub decision: Decision,
}

/// A prerequisite consulted in a decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct PrerequisiteStep {
    /// Catalog key of the prerequisite.
    pub permission: String,
    /// The prerequisite is allowed on the same resource.
    pub allowed: bool,
}

impl Explanation {
    /// The grant that decided, if a grant did. `None` when the reason is an override or a missing
    /// prerequisite: the grants listed are still the candidates, but none of them decided.
    pub fn decisive(&self) -> Option<&GrantTrace> {
        match &self.decision.reason {
            crate::Reason::Grant { grant_id, .. } => self
                .grants
                .iter()
                .find(|g| &g.grant.id == grant_id && g.verdict.is_candidate()),
            _ => None,
        }
    }

    /// The grants that applied to the request, in source order: the ones whose [`Verdict`] is a
    /// candidate, deciding or not.
    pub fn candidates(&self) -> impl Iterator<Item = &GrantTrace> {
        self.grants.iter().filter(|g| g.verdict.is_candidate())
    }
}

/// What one override answered in a decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct OverrideStep {
    /// [`Override::name`](crate::Override::name) of the override.
    pub name: String,
    /// What it answered.
    pub outcome: OverrideOutcome,
}

/// What an override did when the engine consulted it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum OverrideOutcome {
    /// The permission is in the override's exceptions; it was not even consulted.
    Excepted,
    /// Consulted, did not rule.
    Abstained,
    /// Ruled with an `allow`, which ended the decision.
    Allowed,
    /// Ruled with a `deny`, which ended the decision.
    Denied,
}

impl From<Option<Effect>> for OverrideOutcome {
    fn from(effect: Option<Effect>) -> Self {
        match effect {
            None => OverrideOutcome::Abstained,
            Some(Effect::Allow) => OverrideOutcome::Allowed,
            Some(Effect::Deny) => OverrideOutcome::Denied,
        }
    }
}

/// The fate of a grant during collection, in the order the engine checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[non_exhaustive]
pub enum Verdict {
    /// Became a candidate.
    Candidate,
    /// `deny` that became a candidate even though the subject or the condition could not be evaluated.
    CandidateFailSafe {
        /// What could not be evaluated, as the error text.
        problem: String,
    },
    /// The grant's permission is not the requested one and does not grant it.
    PermissionUnrelated,
    /// The grant is outside its validity window at the decision instant, or has a window and the
    /// context carries no instant (an `allow` is then ignored; a `deny` is never discarded for it).
    OutsideWindow,
    /// The grant's scope is not in the resource path.
    OutOfScope,
    /// The grant's target matches no step of the path.
    TargetNotOnPath,
    /// The grant's subject matcher does not match the subject of the request.
    SubjectMismatch,
    /// `allow` discarded because the subject could not be evaluated (ReBAC without tuples, depth).
    SubjectUnresolved {
        /// Why the relation could not be resolved, as the error text.
        problem: String,
    },
    /// The grant's condition evaluated to false.
    ConditionFalse,
    /// `allow` discarded because the condition could not be evaluated.
    ConditionUnresolved {
        /// Why the condition could not be evaluated, as the error text.
        problem: String,
    },
    /// The grant, or the requested permission, is marked `override_only`: grants are ignored.
    OverrideOnly,
    /// A question about one field: the grant names fields and this one is not among them.
    FieldNotCovered,
    /// An override decided before collection.
    NotReached,
}

impl Verdict {
    /// Whether the grant became a candidate for the strategy ([`Verdict::Candidate`] or
    /// [`Verdict::CandidateFailSafe`]).
    pub fn is_candidate(&self) -> bool {
        matches!(self, Verdict::Candidate | Verdict::CandidateFailSafe { .. })
    }
}

/// What became of one grant the source delivered.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct GrantTrace {
    /// A copy of the grant.
    pub grant: Grant,
    /// The first check the grant failed, or [`Verdict::Candidate`] when it passed them all.
    pub verdict: Verdict,
    /// Position of the step matched by the target (0 = most specific).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rank: Option<usize>,
    /// The step of the path the grant's target matched. Set once the target was checked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor: Option<Anchor>,
    /// How the grant's condition evaluated. Set only when the grant has one and it was evaluated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub condition: Option<ConditionTrace>,
}

/// The outcome of one node of a [`ConditionTrace`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "detail", rename_all = "snake_case")]
#[non_exhaustive]
pub enum TraceResult {
    /// The node held.
    True,
    /// The node did not hold.
    False,
    /// The node could not be evaluated (a missing attribute or a type mismatch). Carries the error
    /// text. A condition with an error never opens access.
    Error(String),
    /// Not evaluated: an earlier sibling already decided the `all`/`any`.
    Skipped,
}

/// Evaluation of a condition, node by node, with the resolved values in the label.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ConditionTrace {
    /// The node written out with the values it saw, such as `subject.plan ("free") = "pro"`.
    pub label: String,
    /// The node's outcome.
    pub result: TraceResult,
    /// The operands of an `all`, `any` or `not` node; empty for a leaf.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub children: Vec<ConditionTrace>,
}

fn show_value(value: &Value) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| format!("{value:?}"))
}

fn show_operand(ctx: &EvalContext<'_>, operand: &Operand) -> String {
    match operand {
        Operand::Lit(value) => show_value(value),
        Operand::Attr { attr } => match ctx.resolve(attr) {
            Ok(Some(value)) => format!("{attr} ({})", show_value(&value)),
            Ok(None) => format!("{attr} (ausente)"),
            Err(_) => format!("{attr} (invalid path)"),
        },
    }
}

fn result_of(outcome: &Result<bool, crate::ConditionError>) -> TraceResult {
    match outcome {
        Ok(true) => TraceResult::True,
        Ok(false) => TraceResult::False,
        Err(error) => TraceResult::Error(error.to_string()),
    }
}

fn skipped(
    condition: &Condition,
    ctx: &EvalContext<'_>,
    registry: &ConditionRegistry,
    now: Option<u64>,
) -> ConditionTrace {
    let mut node = trace_condition_at(condition, ctx, registry, now);
    mark_skipped(&mut node);
    node
}

fn mark_skipped(node: &mut ConditionTrace) {
    node.result = TraceResult::Skipped;
    node.children.iter_mut().for_each(mark_skipped);
}

/// Evaluates `condition` the way the engine does (with short-circuiting) and returns the tree.
/// Without a decision instant the time conditions trace as errors; see [`trace_condition_at`].
///
/// # Examples
///
/// ```
/// use strig::{
///     Attributes, Condition, ConditionRegistry, EvalContext, Operand, Resource, Subject, TraceResult,
///     trace_condition,
/// };
///
/// let subject = Subject::user("ana").with_attr("plan", "free");
/// let resource = Resource::new("doc", "d1");
/// let env = Attributes::new();
/// let ctx = EvalContext::new(&subject, &resource, &env);
///
/// let condition = Condition::eq(Operand::attr("subject.plan"), Operand::lit("pro"));
/// let trace = trace_condition(&condition, &ctx, &ConditionRegistry::new());
///
/// assert_eq!(trace.result, TraceResult::False);
/// assert_eq!(trace.label, r#"subject.plan ("free") = "pro""#);
/// ```
pub fn trace_condition(condition: &Condition, ctx: &EvalContext<'_>, registry: &ConditionRegistry) -> ConditionTrace {
    trace_condition_at(condition, ctx, registry, None)
}

/// [`trace_condition`] at the decision instant `now`, in milliseconds since the Unix epoch.
pub fn trace_condition_at(
    condition: &Condition,
    ctx: &EvalContext<'_>,
    registry: &ConditionRegistry,
    now: Option<u64>,
) -> ConditionTrace {
    let binary = |op: &str, left: &Operand, right: &Operand| {
        format!("{} {op} {}", show_operand(ctx, left), show_operand(ctx, right))
    };
    let leaf = |label: String| ConditionTrace {
        label,
        result: result_of(&condition.evaluate_at(ctx, registry, now)),
        children: Vec::new(),
    };
    match condition {
        Condition::Eq { left, right } => leaf(binary("=", left, right)),
        Condition::Ne { left, right } => leaf(binary("≠", left, right)),
        Condition::Lt { left, right } => leaf(binary("<", left, right)),
        Condition::Le { left, right } => leaf(binary("≤", left, right)),
        Condition::Gt { left, right } => leaf(binary(">", left, right)),
        Condition::Ge { left, right } => leaf(binary("≥", left, right)),
        Condition::In { item, set } => leaf(binary("∈", item, set)),
        Condition::StartsWith { left, right } => leaf(binary("starts with", left, right)),
        Condition::EndsWith { left, right } => leaf(binary("ends with", left, right)),
        Condition::Contains { left, right } => leaf(binary("contains", left, right)),
        Condition::AnyIn { left, right } => leaf(binary("has any in", left, right)),
        Condition::AllIn { left, right } => leaf(binary("has all in", left, right)),
        Condition::IpIn { item, set } => leaf(binary("IP in", item, set)),
        Condition::TimeBetween { from, until, tz } => leaf(format!(
            "time {} in [{from}, {until})",
            clock_label(now, tz.as_deref(), false)
        )),
        Condition::WeekdayIn { days, tz } => leaf(format!(
            "day {} in {}",
            clock_label(now, tz.as_deref(), true),
            days.join(", ")
        )),
        Condition::Exists { attr } => leaf(format!("exists {}", show_operand(ctx, &Operand::attr(attr.clone())))),
        Condition::Call { func, args } => {
            let args: Vec<String> = args.iter().map(|a| show_operand(ctx, a)).collect();
            leaf(format!("{func}({})", args.join(", ")))
        }
        Condition::Not { cond } => ConditionTrace {
            label: "not".into(),
            result: result_of(&condition.evaluate_at(ctx, registry, now)),
            children: vec![trace_condition_at(cond, ctx, registry, now)],
        },
        Condition::All { of } | Condition::Any { of } => {
            let stop_on = matches!(condition, Condition::Any { .. });
            let mut children = Vec::with_capacity(of.len());
            let mut done = false;
            for child in of {
                if done {
                    children.push(skipped(child, ctx, registry, now));
                    continue;
                }
                let node = trace_condition_at(child, ctx, registry, now);
                done = match node.result {
                    TraceResult::True => stop_on,
                    TraceResult::False => !stop_on,
                    _ => true,
                };
                children.push(node);
            }
            ConditionTrace {
                label: if stop_on { "any" } else { "all" }.into(),
                result: result_of(&condition.evaluate_at(ctx, registry, now)),
                children,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attr::Attributes;

    #[test]
    fn condition_tree_matches_evaluation_and_short_circuits() {
        let subject = Subject::user("u").with_attr("plan", "free");
        let resource = Resource::new("doc", "d");
        let env = Attributes::new();
        let ctx = EvalContext {
            subject: &subject,
            resource: &resource,
            env: &env,
            tuple: None,
        };
        let cond = Condition::all([
            Condition::eq(Operand::attr("subject.plan"), Operand::lit("pro")),
            Condition::exists("subject.missing"),
        ]);
        let registry = ConditionRegistry::new();
        let tree = trace_condition(&cond, &ctx, &registry);
        assert_eq!(tree.result, TraceResult::False);
        assert_eq!(tree.children[0].label, r#"subject.plan ("free") = "pro""#);
        assert_eq!(tree.children[0].result, TraceResult::False);
        assert_eq!(tree.children[1].result, TraceResult::Skipped);
    }
}
