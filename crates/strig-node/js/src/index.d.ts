import type { Resource } from './protocol.js';

export * from './protocol.js';

/**
 * How much an audit record carries, from `minimal` to `forensic`. `verifyAuditChain` checks `forensic` records. `Strig.auditEstimate` estimates the size of a level.
 */
export type AuditLevel = 'minimal' | 'standard' | 'detailed' | 'forensic';

/**
 * What happens to a change when its audit record cannot be written. `closed` (the default) refuses
 * the change; `open` lets it through and the record waits in a retry queue, in order. The mode of an
 * `apply` is, in this order: `audit.failMode`, then `hooks.auditPolicy.permissions[permission]`,
 * then `hooks.auditPolicy.failMode`, then `closed`.
 */
export type AuditFailMode = 'closed' | 'open';

/** Where the record ended up: written, waiting in the retry queue, or dropped by a full queue. */
export type AuditDelivery = 'written' | 'pending' | 'dropped';

/** Attributes whose value is replaced by `mask` (default `[redacted]`) before the record is hashed and written. */
export interface AuditRedaction {
  /** Attribute names whose values are masked. */
  keys: string[];
  /** Replacement text; `[redacted]` when absent. */
  mask?: string;
}

/** Who asks: the party a request is decided for. The engine takes it as already authenticated. */
export interface Subject {
  /** Kind of party, such as `user` or `service`. */
  kind: string;
  /** Identifier within the kind. Absent for an anonymous subject, which `Exclusive` refuses. */
  id?: string;
  /** Roles the subject holds, each optionally scoped to a step of the path and bounded in time. */
  roles?: RoleAssignment[];
  /**
   * Names of the principals the subject counts as (for example `authenticated`), matched by `{ kind: 'principal' }` grants.
   */
  principals?: string[];
  /** Attributes that conditions read as `subject.<name>`. */
  attrs?: Record<string, unknown>;
}

/** Who a grant names. */
export type SubjectMatcher =
  | { kind: 'user' | 'role'; id: string }
  | { kind: 'principal'; name: string }
  | { kind: 'relation'; relation: string }
  | { kind: 'any' };

/** A reference to an object, by kind and id. */
export interface ObjectRef {
  /** Kind of the object, such as `document`. */
  kind: string;
  /** Identifier of the object within its kind. */
  id: string;
}

/**
 * Stable `code` of every error the binding throws (`error.code`), the same on both backends.
 * `INVALID_ARGUMENT` is a scalar argument that is not accepted (wrong type, `NaN`, `Infinity`, a
 * negative or fractional instant, a text where a number goes): it is never coerced. `INVALID_INPUT`
 * is a payload (an object) that does not have the expected shape. `EXCLUSIVE_ERROR` is what an
 * `Exclusive` failure without a code of its own falls into; today none does. `INTERNAL` is a result
 * that could not be turned into a JavaScript value; only the wasm backend reports it. A `Context`,
 * `Engine` or `Exclusive` argument of the wrong class fails in the native layer, before the binding.
 */
export type ErrorCode =
  | 'INVALID_ARGUMENT'
  | 'INVALID_INPUT'
  | 'INVALID_SPEC'
  | 'INVALID_GRANT'
  | 'UNKNOWN_SUBJECT'
  | 'QUERY_LIMIT_EXCEEDED'
  | 'RELATION_DEPTH_EXCEEDED'
  | 'QUERY_ERROR'
  | 'EXCLUSIVE_ZERO_TTL'
  | 'EXCLUSIVE_NOT_HELD'
  | 'EXCLUSIVE_NOT_HOLDER'
  | 'EXCLUSIVE_ANONYMOUS_SUBJECT'
  | 'EXCLUSIVE_UNIDENTIFIED_RESOURCE'
  | 'EXCLUSIVE_TTL_TOO_LONG'
  | 'EXCLUSIVE_DENIED'
  | 'EXCLUSIVE_UNKNOWN_PERMISSION'
  | 'EXCLUSIVE_STORE'
  | 'EXCLUSIVE_ERROR'
  | 'UNKNOWN_INVARIANT'
  /** A resolver of `hooks.resolver` threw, timed out or answered with the wrong shape, and the call has no way to answer "no". */
  | 'RESOLVER_FAILED'
  /** `hooks.resolver.unknown: 'error'` and a kind, role or permission is not in the catalog. */
  | 'UNKNOWN_CATALOG_ENTRY'
  | 'REENTRANT_CALL'
  | DslErrorCode
  | 'INTERNAL';

/** What the binding throws: an `Error` with a stable `code`. */
export interface BindingError extends Error {
  /** The stable code to match on; never match on `message`. */
  code: ErrorCode;
}

/** One side of a comparison: an attribute read at decision time (`subject.*`, `resource.*`, `env.*`) or a literal. */
export type ConditionOperand = { attr: string } | string | number | boolean | null | unknown[] | { [key: string]: unknown };

/** Day of the week, in the three-letter lowercase form `weekday_in` takes. */
export type Weekday = 'mon' | 'tue' | 'wed' | 'thu' | 'fri' | 'sat' | 'sun';

/**
 * A condition stored with a grant. `time_between` and `weekday_in` read the decision instant
 * (`now` of the context) in UTC, or on the wall clock of the IANA zone in `tz`; without an instant
 * they cannot be resolved, so a grant with them never allows.
 */
export type Condition =
  | { op: 'eq' | 'ne' | 'lt' | 'le' | 'gt' | 'ge'; left: ConditionOperand; right: ConditionOperand }
  | { op: 'in'; item: ConditionOperand; set: ConditionOperand }
  /** Text prefix. */
  | { op: 'starts_with'; left: ConditionOperand; right: ConditionOperand }
  /** Text suffix. */
  | { op: 'ends_with'; left: ConditionOperand; right: ConditionOperand }
  /** Substring when `left` is text; membership when `left` is a list. */
  | { op: 'contains'; left: ConditionOperand; right: ConditionOperand }
  /** The list `left` has at least one element of the list `right`. */
  | { op: 'any_in'; left: ConditionOperand; right: ConditionOperand }
  /** Every element of the list `left` is in the list `right` (an empty `left` holds). */
  | { op: 'all_in'; left: ConditionOperand; right: ConditionOperand }
  /** IPv4 or IPv6 address inside a CIDR, or inside any CIDR of a list. */
  | { op: 'ip_in'; item: ConditionOperand; set: ConditionOperand }
  /**
   * Time of day in `[from, until)`, as `HH:MM`; `from` after `until` crosses midnight. UTC, or the
   * wall clock of the IANA zone `tz` (`America/Sao_Paulo`), daylight saving time included.
   */
  | { op: 'time_between'; from: string; until: string; tz?: string }
  /** Weekday of the decision instant, in UTC or in the IANA zone `tz`. */
  | { op: 'weekday_in'; days: Weekday[]; tz?: string }
  | { op: 'exists'; attr: string }
  | { op: 'all' | 'any'; of: Condition[] }
  | { op: 'not'; cond: Condition }
  | { op: 'call'; func: string; args?: ConditionOperand[] };

/**
 * A statement that a party may (`allow`) or may not (`deny`) hold a permission on a target.
 *
 * The engine collects the grants that apply to a request and the strategy of the spec picks the deciding one. A grant whose `condition` or `subject` cannot be evaluated never allows.
 */
export interface Grant {
  /** Unique identifier. `Context.addGrant` replaces the grant with the same `id`. */
  id: string;
  /** Who the grant names: a user, a role, a principal, a relation or anyone. */
  subject: SubjectMatcher;
  /**
   * Catalog key of the permission, such as `project.edit`. A request is also met by a grant of any permission that implies it (the `impliedBy` list of the catalog entry).
   */
  permission: string;
  /** What the grant covers: every resource of `kind`, or only the one with that `id`, anywhere on the path. */
  target: { kind: string; id?: string };
  /** `allow` or `deny`. */
  effect: 'allow' | 'deny';
  /**
   * Restricts the grant to resources inside this step of the path (an organization, a project). Absent: it applies wherever the target is found.
   */
  scope?: { kind: string; id?: string };
  /**
   * Predicate over `subject.*`, `resource.*` and `env.*` attributes and the decision instant. When it is false or cannot be evaluated, an `allow` does not apply and a `deny` still does.
   */
  condition?: Condition;
  /** Milliseconds since the Unix epoch. The grant counts from this instant (inclusive). */
  validFrom?: number;
  /** Milliseconds since the Unix epoch. The grant stops counting at this instant (exclusive). */
  validUntil?: number;
  /**
   * Fields of the resource the grant is restricted to (`title`, `address.street`). Absent or empty:
   * the whole resource. A `deny` with fields takes away only those fields.
   */
  fields?: string[];
}

/**
 * Why a decision came out as it did, by `kind`: an `override`, a deciding `grant`, `no_applicable_grant` (the default deny), an `unknown_permission` or a `missing_prerequisite`.
 */
export type Reason =
  | { kind: 'override'; name: string }
  | { kind: 'grant'; grantId: string; permission: string; rank: number; strategy: string }
  | { kind: 'no_applicable_grant' }
  | { kind: 'unknown_permission' }
  /** The permission would be allowed, but a `depends_on` prerequisite is not allowed on the same resource. */
  | { kind: 'missing_prerequisite'; permission: string; prerequisite: string };

/**
 * What became of one grant in an `explain` trace, by `kind`. Only `candidate` grants reach the strategy; the others say why the grant was set aside.
 */
export type Verdict =
  | { kind: 'candidate' }
  | { kind: 'candidate_fail_safe'; problem: string }
  | { kind: 'permission_unrelated' }
  | { kind: 'out_of_scope' }
  | { kind: 'target_not_on_path' }
  | { kind: 'subject_mismatch' }
  | { kind: 'subject_unresolved'; problem: string }
  | { kind: 'condition_false' }
  | { kind: 'condition_unresolved'; problem: string }
  /** The grant is outside its `validFrom`/`validUntil` window at the context's `now`. */
  | { kind: 'outside_window' }
  /** The grant, or the requested permission, is `override_only`: grants are ignored. */
  | { kind: 'override_only' }
  /** A question about one field: the grant names fields and this one is not among them. */
  | { kind: 'field_not_covered' }
  | { kind: 'not_reached' };

/**
 * The answer to a request: the `effect` and the `reason` for it.
 *
 * A denial is an ordinary result, not an error. Without an applicable grant the effect is `deny` with `reason.kind` equal to `no_applicable_grant`.
 */
export interface Decision {
  /** `allow` or `deny`. */
  effect: 'allow' | 'deny';
  /** What decided: an override, a grant or the absence of one. */
  reason: Reason;
  /** Ids of all the grants that applied, in the order the context holds them. */
  matched?: string[];
  /**
   * Problems that did not prevent the decision, such as a condition with a missing attribute, or `resolver_failed`. A warning never turns a deny into an allow.
   */
  warnings?: string[];
  /** Hash of the policy the engine decided with; present when the engine was built with `hooks.policyHash`. */
  policyHash?: string;
  /** The application's version of the policy; present when the engine was built with `hooks.policyVersion`. */
  policyVersion?: string;
}

/**
 * A decision with its trace: the path, the roles, the overrides consulted and what became of every grant.
 *
 * `decision` is the same value `Engine.decide` returns for that request.
 */
export interface Explanation {
  /** The subject of the request. */
  subject: Subject;
  /** The permission of the request. */
  permission: string;
  /** The field the question was about; absent for the resource as a whole. */
  field?: string;
  /** The resource of the request. */
  resource: Resource;
  /** The requested permission and the ones that grant it. Empty when the permission is not in the catalog. */
  effective: string[];
  /**
   * Steps of the resource, most specific first, with the implicit global step at the end. The position is the `rank`.
   */
  path: Array<{ kind: string; id?: string }>;
  /** Roles of the subject that hold for the resource, inherited ones included. */
  roles: string[];
  /** The overrides consulted, in order, up to the one that ruled. Empty when the engine has none. */
  overrides: Array<{ name: string; outcome: 'excepted' | 'abstained' | 'allowed' | 'denied' }>;
  /**
   * Every grant the context delivered, with its `verdict`, and the `rank`, `anchor` and `condition` trace when the grant got that far.
   */
  grants: Array<{
    grant: Grant;
    verdict: Verdict;
    rank?: number;
    anchor?: { kind: string; id?: string };
    condition?: ConditionTrace;
  }>;
  /** Prerequisites (`depends_on`, transitive) consulted for an allowed permission, each with its outcome. */
  prerequisites?: Array<{ permission: string; allowed: boolean }>;
  /** Name of the strategy that combined the candidates, such as `deny_overrides`. */
  strategy: string;
  /** The decision the trace explains. */
  decision: Decision;
}

/** How a condition was evaluated: one node per operator, with its children. */
export interface ConditionTrace {
  /** Readable form of the node. */
  label: string;
  /** `true`, `false`, `skipped` (not reached) or `error` with the reason it could not be evaluated. */
  result: { kind: 'true' | 'false' | 'skipped' } | { kind: 'error'; detail: string };
  /** Traces of the operands of `all`, `any` and `not`. */
  children?: ConditionTrace[];
}

/**
 * The grants that may hold for one subject within a scope, to ship to a client. `PermissionClient` and `Context.loadCapabilities` decide from it without the full grant list.
 */
export interface CapabilitySet {
  /** The subject the grants were collected for. */
  subject: Subject;
  /** Grants that may apply to the subject within the scope. */
  grants: Grant[];
  /**
   * Present when some grant is field-restricted: the real grants, while `grants` holds the form an
   * older reader decides safely (a restricted `allow` left out, a restricted `deny` whole). Pass the
   * set back as received.
   */
  withFields?: Grant[];
}

/**
 * The fields a subject may use for a permission on a resource: `all`, `all_except` (only when the
 * catalog does not declare the permission's fields), `only` or `none`.
 */
export type FieldSet =
  | { kind: 'all' }
  | { kind: 'all_except'; fields: string[] }
  | { kind: 'only'; fields: string[] }
  | { kind: 'none' };

/** Why one field came out allowed or denied. */
export interface FieldVerdict {
  /** Absent for the rest: every field no grant and no catalog entry names. */
  field?: string;
  /** Whether the field may be used. */
  allowed: boolean;
  /** What decided for this field. */
  reason: Reason;
  /** Ids of the `allow` grants that applied to the field. */
  grantedBy?: string[];
  /** Ids of the `deny` grants that applied to the field. */
  deniedBy?: string[];
}

/** Per-field outcome of a permission on a resource, as `Engine.explainFields` returns it. */
export interface FieldExplanation {
  /** The permission asked about. */
  permission: string;
  /** The fields the subject may use; the same value `Engine.allowedFields` returns. */
  allowed: FieldSet;
  /** The override that decided every field alike; `fields` is empty then. */
  overriddenBy?: string;
  /**
   * One verdict per field some grant or the catalog names, plus one for the rest. Empty when an override decided for all fields alike.
   */
  fields: FieldVerdict[];
}

/** What denied a request, as `Engine.whyNot` names it. */
export type WhyNotCause =
  /** An override ruled before the grants: no change of grants or roles undoes it. */
  | { kind: 'override'; name: string }
  | { kind: 'deny'; grantId: string; permission: string; target: { kind: string; id?: string } }
  | { kind: 'no_applicable_grant' }
  | { kind: 'unknown_permission' }
  /** The permission is `override_only`: only an override can allow it. */
  | { kind: 'override_only_permission' }
  | { kind: 'missing_prerequisite'; prerequisite: string; cause: WhyNotCause };

/** One change that, applied alone, makes the decision `allow`. */
export type WhyNotChange =
  | { kind: 'assign_role'; role: string; scope?: { kind: string; id?: string } }
  /** The `id` of the grant is a placeholder. */
  | { kind: 'add_grant'; grant: Grant }
  | { kind: 'remove_deny'; grantId: string; permission: string; target: { kind: string; id?: string } }
  | { kind: 'narrow_deny'; grantId: string; field: string }
  /** The leaves that were false (`failed`) or could not be evaluated (`unresolved`); no value is suggested. */
  | { kind: 'satisfy_condition'; grantId: string; failed?: string[]; unresolved?: string[] };

/** A governance rule the remedy runs into, known to the catalog or to the shape of the change. */
export type WhyNotCaveat = 'override_only' | 'management_only' | 'non_delegable' | 'affects_others';

/**
 * One change that makes a denied request allowed, with the position of the path step it acts on and the governance rules it runs into.
 */
export type Remedy = WhyNotChange & {
  /** Position of the path step the change acts on (0 = most specific). */
  rank?: number;
  caveats?: WhyNotCaveat[];
};

/** What `Engine.whyNot` returns for a denied request. */
export interface Remedies {
  /** What denied the request. */
  cause: WhyNotCause;
  /** Verified, smallest and most specific first. Empty when nothing alone would allow. */
  remedies: Remedy[];
  /** The verification budget or `maxRemedies` cut the list: there may be more. */
  partial?: boolean;
}

/** Limits of one `Engine.whyNot` call. */
export interface WhyNotOptions {
  /** Cap on verifications (one decision each); defaults to the `maxDecisions` of the context's limits. */
  maxDecisions?: number;
  /** Most remedies returned (16 by default). */
  maxRemedies?: number;
}

/** Strict when `P` is given (a union of ids), any string at the default. */
export type PermissionArg<P extends string = string> = string extends P ? string : P;

/** A question for the engine: may `subject` use `permission` on `resource`? */
export interface DecisionRequest<P extends string = string> {
  /** Who asks. */
  subject: Subject;
  /** Catalog key of the permission. A key outside the catalog is denied with `unknown_permission`. */
  permission: PermissionArg<P>;
  /**
   * What it is asked on: a path of steps from the most specific to the broadest, as `scopeFromString('project:p1/org:acme')` builds it.
   */
  resource: Resource;
  /** Asks about one field of the resource. Absent: the resource as a whole. */
  field?: string;
  /**
   * Relation tuples that hold for this request only, read like stored tuples (condition and expiry
   * included) and never written. One with the identity of a stored tuple replaces it, caveat
   * included; among these, the last one wins.
   */
  contextualTuples?: unknown[];
}

/** A role held by a subject, optionally limited to a step of the path and to a time window. */
export interface RoleAssignment {
  /** Name of the role. */
  role: string;
  /** The step the role is held in (an organization, a project). Absent: held everywhere. */
  scope?: { kind: string; id?: string };
  /** Milliseconds since the Unix epoch, inclusive. */
  validFrom?: number;
  /** Milliseconds since the Unix epoch, exclusive. */
  validUntil?: number;
}

/** A permission that exempts its holder from `no_escalation`. */
export interface Bypass {
  /** The exempting permission. */
  permission: string;
  /** The resource the permission must be held on. */
  resource: Resource;
}

/** Invariants `apply` and `applyTemplate` check, by `kind`. */
export type InvariantSpec =
  | { kind: 'catalog_conformance' }
  | { kind: 'no_self_management' }
  | { kind: 'require_permission'; permission: string; resource: Resource }
  | {
      kind: 'no_lockout';
      permissions: string[];
      members: Subject[];
      resource: Resource;
      /** The administrator role and the subjects that may receive it; makes a refusal carry a `suggestion`. */
      reserve?: { adminRole: RoleAssignment; subjects: Subject[] };
    }
  /** A permission is only held together with its `depends_on` ones. */
  | { kind: 'prerequisites' }
  /** Only whoever holds `manager` grants a non-delegable permission. */
  | { kind: 'non_delegable'; manager: string }
  /** Management-only permissions go only to the listed roles. */
  | { kind: 'management_only'; roles: string[] }
  /** The actor only grants what they hold, unless they hold the bypass. */
  | { kind: 'no_escalation'; bypass?: Bypass }
  | { kind: 'forbid'; subject: SubjectMatcher; permissions: string[] }
  /**
   * Nobody accumulates two members of a `mutuallyExclusive` set of the catalog in the same scope, by a direct
   * role, an inherited one, a grant or a temporary elevation. `subjects` are also judged when a grant is added.
   */
  | { kind: 'separation_of_duties'; subjects?: Subject[] }
  /** An invariant registered in the engine's `hooks.invariants`; `name` must be one of them. */
  | { kind: 'custom'; name: string };

/** Where the subjects and the resources of an impact come from. */
export type ImpactSource =
  /** Your own list. Empty `resources`: the ones the change reaches; empty `permissions`: the ones it touches. */
  | { kind: 'sample'; subjects?: Subject[]; resources?: Resource[]; permissions?: string[]; fields?: string[] }
  /** From the reverse queries. Empty `resources`: the ones the change reaches. This is the default. */
  | { kind: 'derived'; resources?: Resource[] };

/** What the impact of a change is computed over; give it to `apply`, `impact`, `propose` or `resolve`. */
export interface ImpactOptions {
  /** The subjects, resources and permissions to ask about. `derived` by default. */
  source?: ImpactSource;
  /** Attributes the questions run with. */
  env?: Record<string, unknown>;
  /** Caps on the parties and decisions; hitting one marks the impact `partial`. */
  limits?: { maxParties?: number; maxDecisions?: number };
}

/**
 * A party's access in one question: `allowed`, `denied` or `indeterminate` (a condition or override could not be evaluated).
 */
export type Access = 'allowed' | 'denied' | 'indeterminate';

/** One question whose answer the change moves. `subject` reads `user:alice`, `role:editor`, `anyone`. */
export interface AccessChange {
  /** The party whose answer moves. */
  subject: string;
  /** The permission asked about. */
  permission: string;
  /** The resource asked about. */
  resource: Resource;
  /** The field, when the question was about one field. */
  field?: string;
  /** The answer before the change. */
  before: Access;
  /** The answer after the change. */
  after: Access;
}

/**
 * Who gains and who loses access with a change. `indeterminate` holds what the change moves toward or away
 * from a decision that could not be settled (a condition or an override that cannot be evaluated): it never
 * counts as a gain. `partial`: a limit cut the answer, so more may gain or lose than is listed.
 */
export interface Impact {
  /** Questions denied before and allowed after, both certain. */
  gained: AccessChange[];
  /** Questions allowed before and denied after, both certain. */
  lost: AccessChange[];
  /** Questions the change moves toward or away from a decision that could not be settled. */
  indeterminate: AccessChange[];
  /** The permissions the change touches. */
  permissions: string[];
  /** How many decisions were made to compute the impact. */
  checked: number;
  /** A limit cut the answer: more may gain or lose than is listed. */
  partial: boolean;
  /** Why the answer was cut, and other remarks on how it was computed. */
  notes?: string[];
  /** Separation clashes the change would create, listed whether or not `separation_of_duties` is on. */
  separation?: PotentialClash[];
}

/** Two members of a `mutuallyExclusive` set that one subject holds in the same scope. */
export interface SeparationClash {
  /** Name of the `mutuallyExclusive` set. */
  set: string;
  /** Whether the set lists roles or permissions. */
  of: 'roles' | 'permissions';
  /** One of the two members the subject holds together. */
  first: string;
  /** The other member. */
  second: string;
  /** `null`/absent for a global set; otherwise the anchor (`org:1`, or `org`). */
  scope?: string;
}

/** A separation clash the change would create, and for whom. */
export interface PotentialClash {
  /** `user:alice`, `role:editor`, `principal:authenticated`, `anyone`. */
  subject: string;
  /** The two members that would be held together. */
  clash: SeparationClash;
}

/**
 * A change to the grants and the rules it is judged by, as `Engine.apply` takes it.
 *
 * Nothing is stored: the result carries the new grants for the caller to persist.
 */
export interface ApplyInput {
  /** Who makes the change. Invariants such as `no_escalation` judge the actor. */
  actor: Subject;
  /** The grants as they are now. */
  current: Grant[];
  /** The change: add or remove a grant, or assign or revoke a role. */
  mutation:
    | { add: Grant }
    | { remove: { id: string } }
    | { assign_role: { subject: Subject; role: RoleAssignment } }
    | { revoke_role: { subject: Subject; role: RoleAssignment } };
  /**
   * Rules the change must keep. Without any, the change is accepted as given; with a `custom` one, its name must be in `hooks.invariants`.
   */
  invariants?: InvariantSpec[];
  /** Relation tuples the invariants read. */
  tuples?: unknown[];
  /**
   * Level of the audit record to produce, the hash it continues (`prevHash`), what to do when the record cannot be written (`failMode`) and the attributes to mask (`redact`). Absent: no record.
   */
  audit?: { level: AuditLevel; prevHash?: string; failMode?: AuditFailMode; redact?: AuditRedaction };
  /** Free data copied into the audit record, such as a ticket number. */
  meta?: Record<string, unknown>;
  /** Instant the governance judges the actor's windows at, in ms UTC. Defaults to the system clock; an invalid one (`NaN`, negative, text) throws `INVALID_ARGUMENT`, and a clock before 1970 is an error, never `0`. Never take it from a client: a past instant revives expired windows. */
  now?: number | bigint;
  /** Computes the impact of the change and returns it in `ApplyResult.impact`; at audit `detailed` or `forensic` the record carries a summary of it. */
  impact?: ImpactOptions;
}

/** A model grant of a `RoleTemplate`: a grant without a subject, which `materialize` fills in. */
export interface TemplateGrant {
  /** Id of the model grant; the materialized id is `<idPrefix>:<id>`. */
  id: string;
  /** Catalog key of the permission. */
  permission: string;
  /** What the grant covers. */
  target: { kind: string; id?: string };
  /** `allow` or `deny`; `allow` when absent. */
  effect?: 'allow' | 'deny';
  /**
   * Restricts the grant to a step of the path. A model grant without one takes the `scope` of the `MaterializeInput`; without either it applies wherever its target does.
   */
  scope?: { kind: string; id?: string };
  /** Condition the materialized grant carries. */
  condition?: Condition;
}

/** A versioned set of model grants; materializing it copies them, with no link back to the template. */
export interface RoleTemplate {
  /** Identifier of the template, recorded in `Materialized.template`. */
  id: string;
  /** Version number, recorded in `Materialized.templateVersion`. */
  version: number;
  /** The model grants. */
  grants: TemplateGrant[];
}

/** A template and the party and scope to copy it onto. */
export interface MaterializeInput {
  /** The template to copy. */
  template: RoleTemplate;
  /** Who the materialized grants name. */
  subject: SubjectMatcher;
  /** Scope given to the materialized grants. */
  scope?: { kind: string; id?: string };
  /** Materialized grant ids are `<idPrefix>:<template grant id>`. */
  idPrefix: string;
}

/** The changes a template produces, as plain data. */
export interface Materialized {
  /** Id of the template. */
  template: string;
  /** Version of the template when it was materialized. */
  templateVersion: number;
  /** One change per model grant. */
  mutations: ApplyInput['mutation'][];
  /** Data recorded with each change: the template and its version. */
  meta: Record<string, unknown>;
}

/** A template to materialize and apply in one step; the fields of `ApplyInput` that make sense for a batch. */
export interface ApplyTemplateInput extends MaterializeInput {
  /** Who applies the template. */
  actor: Subject;
  /** The grants as they are now. */
  current: Grant[];
  /** Rules every change of the batch must keep. */
  invariants?: InvariantSpec[];
  /** Relation tuples the invariants read. */
  tuples?: unknown[];
  /** Audit options, as in `ApplyInput.audit`; one record per change. */
  audit?: { level: AuditLevel; prevHash?: string; failMode?: AuditFailMode; redact?: AuditRedaction };
  /** Free data copied into the audit records. */
  meta?: Record<string, unknown>;
  /** Instant, in ms UTC, the governance judges the actor's windows at. Defaults to the system clock. */
  now?: number | bigint;
}

/** The outcome of `Engine.applyTemplate`. */
export interface ApplyTemplateResult {
  /** `true` when every change was accepted. A refusal applies nothing. */
  ok: boolean;
  /** The grants after the batch, to persist; present when accepted. */
  grants?: Grant[];
  /** The invariants that refused the batch; present when refused. */
  violations?: Violation[];
  /** One record per change when accepted; only the refusal when not. Nothing is written by the binding. */
  audits: Array<Record<string, unknown>>;
  /** The worst destination among `audits`; `pending` means a record waits in the retry queue. */
  auditStatus?: AuditDelivery | null;
}

/** An invariant a change broke: its name, a message and, for some invariants, a compensating `suggestion`. */
export type Violation = { invariant: string; message: string; suggestion?: Suggestion };

/** How a party reaches a permission. */
export type AccessVia =
  | { type: 'override'; name: string }
  | { type: 'grant'; grantId: string }
  | { type: 'role'; grantId: string; role: string }
  | { type: 'inherited_role'; grantId: string; role: string; from: string }
  | { type: 'relation'; grantId: string; relation: string; object: ObjectRef }
  | { type: 'nothing' }
  | { type: 'unknown' };

/** A party a query names. */
export type SubjectRef =
  | { type: 'user'; id: string }
  | { type: 'object'; kind: string; id: string }
  | { type: 'role'; id: string }
  | { type: 'principal'; name: string }
  | { type: 'userset'; object: ObjectRef; relation: string }
  | { type: 'wildcard'; kind: string }
  | { type: 'anyone' }
  | { type: 'unknown' };

/**
 * Filter expression `list` returns, for the caller's own query language. Treat `unknown` as
 * "check each row", never as `true`.
 */
export type FilterExpr =
  | { op: 'true' | 'false' | 'unknown' }
  | { op: 'within'; anchor: { kind: string; id?: string } }
  | { op: 'on_path'; selector: { kind: string; id?: string } }
  | { op: 'anchor_in'; kind: string; ids: string[] }
  | { op: 'attr_eq'; attr: string; value: unknown }
  | { op: 'residual'; index: number }
  | { op: 'not'; expr: FilterExpr }
  | { op: 'and' | 'or'; exprs: FilterExpr[] };

/**
 * The simplest form the filter of `list` has: `nothing`, `unknown`, every resource of the kind except some, a list of `ids`, everything `within` some anchors, or a `compound` expression.
 */
export type FilterShape =
  | { type: 'nothing' | 'unknown' }
  | { type: 'kind'; except: unknown[] }
  | { type: 'ids'; ids: string[] }
  | { type: 'within'; anchors: unknown[] }
  | { type: 'compound'; expr: FilterExpr };

/** What only the resource, not the filter, decides. Never counts as permission. */
export type FilterResidual =
  | { type: 'condition'; grantId: string; condition: Condition }
  | { type: 'override'; name: string }
  | { type: 'strategy'; name: string }
  | { type: 'outside_layout'; grantIds: string[] }
  | { type: 'unknown' };

/** Options of `Engine.list`. */
export interface ListOptions {
  /** Path steps from the listed `kind` to the widest (`['document', 'project', 'org']`). */
  layout?: string[];
  /** Resources to evaluate against the filter, to get back the allowed ids. */
  resources?: Resource[];
  /** Relation tuples that hold for this listing only (see `DecisionRequest.contextualTuples`). */
  contextualTuples?: unknown[];
}

/** Options of `whoCan`, `whoCanOn`, `accessOf` and `checkFor`. */
export interface QueryOptions {
  /** Relation tuples that hold for this call only (see `DecisionRequest.contextualTuples`). */
  contextualTuples?: unknown[];
}

/**
 * What a subject reaches among the resources of a kind, as a filter a database can run.
 *
 * A part the filter cannot settle is in `residual`: it never counts as permission.
 */
export interface ListResult {
  /** The kind of resource listed. */
  kind: string;
  /** The permission asked about. */
  permission: string;
  /** `true` when the filter has no residue: the database alone settles it. */
  exact: boolean;
  /** The simplest description of the filter. */
  shape: FilterShape;
  /** The filter as an expression. */
  expr: FilterExpr;
  /** What only the resource, not the filter, decides. */
  residual: FilterResidual[];
  /**
   * Problems found while planning (a relation grant with no tuples, a condition that failed for every resource). An allow with a problem is left out, a deny with a problem applies.
   */
  warnings: string[];
  /** Allowed ids of `options.resources`; `null` without them. */
  ids: string[] | null;
}

/** Who holds a permission on a resource, as `Engine.whoCanOn` returns it. */
export interface WhoCanOnResult {
  /** The permission asked about. */
  permission: string;
  /** The resource asked about. */
  resource: Resource;
  /** Each party that holds it and how it reaches it. */
  entries: Array<{ subject: SubjectRef; via: AccessVia }>;
  /** Parties allowed, but denied when they act together with `with`. */
  except: Array<{ allowed: SubjectRef; with: SubjectRef }>;
}

/** The decision for one named party, as `Engine.checkFor` returns it. */
export interface CheckForResult {
  /** The party asked about. */
  subject: SubjectRef;
  /** Whether the party holds the permission. */
  allowed: boolean;
  /** The decision behind `allowed`. */
  decision: Decision;
  /** How the party reaches the permission. */
  via: AccessVia;
  /** The full trace of the decision. */
  explanation: Explanation;
}

/** Ceilings of the reverse queries; what is missing keeps the default. Over the ceiling the query throws `QUERY_LIMIT_EXCEEDED`. */
export interface QueryLimits {
  /** Most parties a reverse query may examine. */
  maxParties?: number;
  /** Most decisions a reverse query may make. */
  maxDecisions?: number;
}

/** Exclusive ownership of a resource by a holder, until `expiresAt`. */
export interface Lease {
  /** The resource that is held. */
  resource: ObjectRef;
  /** Who holds it. */
  holder: ObjectRef;
  /** Priority the holder claimed with; a later claim preempts only with a strictly higher one. */
  priority: number;
  /** Milliseconds since the Unix epoch. */
  acquiredAt: number;
  /** Milliseconds since the Unix epoch; the lease is over at this instant. */
  expiresAt: number;
}

/**
 * The outcome of `Exclusive.acquire`: `granted`, `preempted` (the lease was taken from a lower-priority holder) or `busy` (another holder keeps it).
 */
export type Acquisition =
  | { outcome: 'granted'; lease: Lease }
  /** `previous` is the lease taken from its holder, to warn them. */
  | { outcome: 'preempted'; lease: Lease; previous: Lease }
  | { outcome: 'busy'; holder: Lease };

/** Settings of an `Exclusive`. */
export interface ExclusiveOptions {
  /** Ceiling of a lease's duration, in ms. */
  maxTtlMs?: number;
  /** Names of the hold and preempt permissions in the catalog. */
  permissions?: { hold: string; preempt: string };
}

/**
 * Compensating change a refusal proposes. It names the subject by id and carries only the role;
 * nothing is applied. Send it back as an `assign_role` or `revoke_role` change with the stored subject.
 */
export type Suggestion =
  | { kind: 'assign_role'; subjectId: string; role: RoleAssignment }
  | { kind: 'revoke_role'; subjectId: string; role: RoleAssignment };

/**
 * The outcome of `Engine.apply`.
 *
 * When `ok` is `false`, nothing was applied and `violations` says which invariants refused. When `ok` is `true`, `grants` (or `subject`, on a role change) is the new state for the caller to persist.
 */
export interface ApplyResult {
  /** `true` when every invariant passed. */
  ok: boolean;
  /** The grants after the change, to persist; present when accepted. */
  grants?: Grant[];
  /** Subject with the role applied, on an accepted role change. */
  subject?: Subject;
  /** The invariants that refused the change; present when refused. */
  violations?: Violation[];
  /** The audit record of the outcome, accepted or refused; `null` when `ApplyInput.audit` was not given. */
  audit?: Record<string, unknown> | null;
  /** With `audit`: `pending` means the sink failed in `open` mode and the record waits in the queue. */
  auditStatus?: AuditDelivery | null;
  /** With `ApplyInput.impact`, on an accepted change. */
  impact?: Impact;
}

/** `ok: true` with the `impact` of the change, nothing applied; `ok: false` with the invariants' `violations`. */
export type ImpactResult = { ok: true; impact: Impact } | { ok: false; violations: Violation[] };

/** Who may approve a kind of change: whoever holds `permission` on `resource`. */
export interface ApprovalRule {
  /** The kind of change that waits for approval. */
  kind: 'add' | 'remove' | 'assign_role' | 'revoke_role';
  /** The permission the approver must hold. */
  permission: string;
  /** The resource the permission must be held on. */
  resource: Resource;
}

/**
 * Where a request stands: `pending`, `approved` or `rejected` (by whom, when, why), or `expired`. Times are ms UTC.
 */
export type PendingStatus =
  | { state: 'pending' }
  | { state: 'approved'; by: string; at: number }
  | { state: 'rejected'; by: string; at: number; reason: string }
  | { state: 'expired'; at: number };

/** A change waiting for an approver. `mutation` has the shape of `ApplyInput['mutation']`. */
export interface PendingRequest {
  /** Identifier chosen by the caller. */
  id: string;
  /** Who proposed the change. The author never decides their own request. */
  actor: Subject;
  /** The change that waits. */
  mutation: ApplyInput['mutation'];
  /** Instant of the proposal, in ms UTC. */
  requestedAt: number;
  /** From this instant (ms UTC) on nobody can decide the request. */
  expiresAt?: number;
  /** Where the request stands. */
  status: PendingStatus;
  /** The impact when the request was proposed, when `ProposeInput.impact` asked for it. */
  impact?: Impact;
  /** Present when the request is a temporary elevation (see `ElevateInput`). */
  elevation?: ElevationInfo;
}

/** What an elevation gives: a role, or a permission on a target. */
export type ElevationTarget =
  | { kind: 'role'; role: string; scope?: { kind: string; id?: string } }
  | { kind: 'permission'; permission: string; target: { kind: string; id?: string }; scope?: { kind: string; id?: string } };

/** How a role or permission may be elevated. */
export interface ElevationRule {
  /** The role or the permission this rule is about. */
  key: { role: string } | { permission: string };
  /** The longest an approved elevation lasts, in milliseconds. */
  maxDurationMs: number;
  /** What an approver, a reviewer of a break-glass or whoever revokes must hold... */
  approverPermission: string;
  /** ...and on which resource. */
  approverResource: Resource;
  /** A request without a justification is refused. */
  requireJustification?: boolean;
  /** Present when the actor may elevate themselves in an emergency. */
  breakGlass?: { maxDurationMs: number };
  /**
   * The widest target and scope the rule covers: a request (and its approval) for a wider one is refused. A rule
   * with `breakGlass` needs it; without it, break-glass requests are refused.
   */
  limit?: ElevationLimit;
}

/** The widest target and scope of an `ElevationRule`. */
export interface ElevationLimit {
  /** For a permission: the target must be this one or narrower. Not read for a role. */
  target: { kind: string; id?: string };
  /** The scope must be this one or narrower; a request with no scope is wider. */
  scope?: { kind: string; id?: string };
}

/** A request for a temporary role or permission. */
export interface ElevationRequest {
  /** Identifier chosen by the caller. */
  id: string;
  /** Who gets the elevation. Must have an `id`. */
  actor: Subject;
  /** What is asked for. */
  target: ElevationTarget;
  /** How long it lasts once approved, in milliseconds. The window opens at the approval. */
  durationMs: number;
  /** Why it is needed; required when the rule says so. */
  justification?: string;
  /** The actor approves it themselves, as an emergency. Needs a policy that allows it and a `forensic` auditor. */
  breakGlass?: boolean;
}

/** Whether the review of a break-glass elevation is `pending` or `closed` (by whom, when, with what note). */
export type ReviewState = { state: 'pending' } | { state: 'closed'; by: string; at: number; note: string };

/** What a pending request records when it is an elevation. */
export interface ElevationInfo {
  /** What the elevation gives. */
  target: ElevationTarget;
  /** How long it lasts once approved, in ms. */
  durationMs: number;
  /** The reason given in the request. */
  justification?: string;
  /** Whether it was an emergency self-approval. */
  breakGlass: boolean;
  /** The instant (ms, exclusive) the elevation stops applying, once it is approved. */
  validUntil?: number;
  /** The review of a break-glass elevation; closed by someone other than the actor. */
  review?: ReviewState;
  /** Present when the elevation was revoked early: who, when and why. */
  revoked?: { by: string; at: number; reason?: string };
}

/**
 * One step of the elevation flow, as `Engine.elevate` takes it. `op: 'request'` needs `elevationRequest`; the other
 * operations act on the stored `request` as `by`.
 */
export interface ElevateInput extends ApprovalFlowInput {
  /** The step: `request`, `approve`, `reject`, `revoke` or `close_review`. */
  op: 'request' | 'approve' | 'reject' | 'revoke' | 'close_review';
  /** The rules that say what may be elevated, for how long and who approves. */
  elevation: ElevationRule[];
  /** The request, for `op: 'request'`. */
  elevationRequest?: ElevationRequest;
  /** The stored request, for the other operations. */
  request?: PendingRequest;
  /** Who takes the step, for the operations that act on a stored request. */
  by?: Subject;
  /** The reason of `reject` and `revoke`, or the note of `close_review`. */
  reason?: string;
  /** From this instant (ms UTC) on nobody can decide a new request. */
  expiresAt?: number | bigint;
}

/**
 * `request`: `applied: false` waits for an approver; `applied: true` is a break-glass already in force, with its `grants`.
 * `approve` and `revoke` carry the `grants` to persist (and the elevation of a role is in `request.mutation`).
 */
export type ElevateResult = ApprovalAudit &
  (
    | { ok: true; request: PendingRequest; applied?: boolean; grants?: Grant[]; roleDelta?: RoleDelta; subject?: Subject; proposedImpact?: Impact }
    | { ok: false; code: 'REFUSED'; violations: Violation[] }
    | { ok: false; code: 'EXPIRED'; request: PendingRequest }
    | { ok: false; code: 'NOT_PENDING' | 'UNKNOWN' | 'DUPLICATE' }
  );

/** Who may review an item of a recertification campaign. */
export type ReviewerRule =
  | { kind: 'permission'; permission: string; resource: Resource }
  | { kind: 'role'; role: string }
  | { kind: 'subject'; id: string };

/** Sends the items about one permission or role to a reviewer other than the campaign's default. */
export interface ReviewerRoute {
  /** Items about this permission go to `reviewer`. */
  permission?: string;
  /** Items about this role go to `reviewer`. */
  role?: string;
  /** Who reviews the routed items. */
  reviewer: ReviewerRule;
}

/** What a campaign reviews: an empty list means everything on that axis; only `permissions` selects only grants. */
export interface RecertScope {
  /** Only access inside this step of the path. */
  anchor?: { kind: string; id?: string };
  /** Only grants of these permissions. When set, roles are not reviewed. */
  permissions?: string[];
  /** Only these roles. */
  roles?: string[];
  /** Only subjects of these kinds. */
  subjectKinds?: string[];
}

/** What happens to an item nobody reviewed by the deadline. */
export type RecertDefaultAction = 'expire' | 'flag' | 'escalate';

/** A campaign to open. `dueAt` and `keepPeriodMs` are in milliseconds. */
export interface CampaignSpec {
  /** Identifier of the campaign. */
  id: string;
  /** Readable name. */
  name?: string;
  /** What the campaign reviews; everything when absent. */
  scope?: RecertScope;
  /** Who reviews the items that no route sends elsewhere. */
  reviewer: ReviewerRule;
  /** Overrides of the default reviewer by permission or role. */
  routes?: ReviewerRoute[];
  /** The permission every reviewer (and delegate) must hold, and on which resource. */
  reviewerPermission: string;
  /** The resource `reviewerPermission` must be held on. */
  reviewerResource: Resource;
  /** Deadline, in ms UTC. */
  dueAt: number | bigint;
  /** How long a kept item stays certified, in ms. */
  keepPeriodMs: number | bigint;
  /** What happens to an item nobody reviewed when the campaign closes. `expire` when absent. */
  defaultAction?: RecertDefaultAction;
  /** Reviewer for the `escalate` action. */
  escalateTo?: ReviewerRule;
}

/** What a reviewer decides for an item: `keep`, `revoke` or `delegate` to another subject. */
export type RecertDecision = { action: 'keep' } | { action: 'revoke' } | { action: 'delegate'; to: Subject };

/**
 * Where an item stands, with who and when (ms UTC): `open`, `kept` (until an instant), `revoked`, `expired`, `flagged` or `escalated`.
 */
export type RecertItemState =
  | { state: 'open' }
  | { state: 'kept'; by: string; at: number; until: number; reason?: string }
  | { state: 'revoked'; by: string; at: number; reason?: string }
  | { state: 'expired'; by: string; at: number }
  | { state: 'flagged'; at: number; reason?: string }
  | { state: 'escalated'; at: number; to: ReviewerRule };

/** One access under review: a grant or a role of a subject. */
export interface RecertItem {
  /** Identifier of the item within the campaign. */
  id: string;
  /** The grant or role under review. */
  target: { kind: 'grant'; grant: Grant } | { kind: 'role'; subject: Subject; role: RoleAssignment };
  /** Id of the subject that holds the access. */
  holder?: string;
  /** The role the holder has it through, when the access came from one. */
  holderRole?: string;
  /** Who may review the item. */
  reviewer: ReviewerRule;
  /** Id of the person the item was delegated to. */
  assignee?: string;
  /** The hand-overs of the item, in order. */
  delegations?: { from: string; to: string; at: number; reason?: string }[];
  /** What revoking this access would take away from others. */
  impact?: Impact;
  /** Where the item stands. */
  state: RecertItemState;
}

/** A recertification campaign as the engine returns it and the store keeps it. `revision` counts the writes. */
export interface Campaign {
  /** Identifier of the campaign. */
  id: string;
  /** Readable name. */
  name?: string;
  /** What the campaign reviews. */
  scope: RecertScope;
  /** Default reviewer. */
  reviewer: ReviewerRule;
  /** Reviewer overrides by permission or role. */
  routes?: ReviewerRoute[];
  /** The permission every reviewer and delegate must hold. */
  reviewerPermission: string;
  /** The resource `reviewerPermission` must be held on. */
  reviewerResource: Resource;
  /** Id of whoever opened it. */
  openedBy: string;
  /** Instant it was opened, in ms UTC. */
  openedAt: number;
  /** Deadline, in ms UTC. */
  dueAt: number;
  /** How long a kept item stays certified, in ms. */
  keepPeriodMs: number;
  /** What happens to an item nobody reviewed by the deadline. */
  defaultAction: RecertDefaultAction;
  /** Reviewer for the `escalate` action. */
  escalateTo?: ReviewerRule;
  /** `open`, or `closed` with who and when. */
  status: { state: 'open' } | { state: 'closed'; by: string; at: number };
  /** The accesses under review. */
  items: RecertItem[];
  /** Counts the writes; a stale one is refused with `STALE`. */
  revision: number;
}

/** The state of a campaign in numbers, as `recertify` with `op: 'report'` returns it. */
export interface CampaignReport {
  /** Id of the campaign. */
  campaign: string;
  /** Readable name of the campaign. */
  name?: string;
  /** Whether the campaign is open or closed. */
  status: Campaign['status'];
  /** Id of whoever opened it. */
  openedBy: string;
  /** Instant it was opened, in ms UTC. */
  openedAt: number;
  /** Deadline, in ms UTC. */
  dueAt: number;
  /** What happens to an item nobody reviewed when the campaign closes. */
  defaultAction: RecertDefaultAction;
  /** Number of items. */
  total: number;
  /** Items still open. */
  open: number;
  /** Items kept. */
  kept: number;
  /** Items revoked. */
  revoked: number;
  /** Items expired by the default action. */
  expired: number;
  /** Items flagged by the default action. */
  flagged: number;
  /** Items escalated by the default action. */
  escalated: number;
  /** Items handed over to another reviewer. */
  delegated: number;
  /** What each reviewer decided, by id. */
  byReviewer: Record<string, { kept: number; revoked: number; delegated: number }>;
  /** The items a flag or an escalation left without an answer. */
  unresolved: string[];
}

/**
 * One step of the recertification flow, as `Engine.recertify` takes it. `open` needs `campaignSpec` (and `subjects`,
 * the people whose roles are certified); `decide` needs `campaign`, `item`, `decision` and `by`; `close` and `report`
 * act on `campaign`; `list` takes `campaigns`.
 */
export interface RecertifyInput extends ApprovalFlowInput {
  /** The step: `open`, `decide`, `close`, `report` or `list`. */
  op: 'open' | 'decide' | 'close' | 'report' | 'list';
  /** The campaign to open, for `open`. */
  campaignSpec?: CampaignSpec;
  /** The stored campaign, for `decide`, `close` and `report`. */
  campaign?: Campaign;
  /** The stored campaigns, for `list`. */
  campaigns?: Campaign[];
  /** The people whose roles are certified, for `open`. */
  subjects?: Subject[];
  /** Who takes the step. */
  by?: Subject;
  /** Id of the item, for `decide`. */
  item?: string;
  /** The decision, for `decide`. */
  decision?: RecertDecision;
  /** Why the reviewer decided so; kept with the item. */
  reason?: string;
}

/**
 * `decide` and `close` carry the `grants` to persist and the subjects whose role the revocation took
 * (`revokedRole`, `revokedRoles`). Nothing is stored by the engine.
 */
export type RecertifyResult = ApprovalAudit &
  (
    | {
        ok: true;
        campaign?: Campaign;
        item?: RecertItem;
        grants?: Grant[];
        revokedRole?: Subject | null;
        revokedRoles?: Subject[];
        /** The role taken by `decide`, to apply over the roles the host stores now. */
        roleDelta?: RoleDelta;
        /** The roles taken by `close`, to apply over the roles the host stores now. */
        roleDeltas?: RoleDelta[];
        report?: CampaignReport;
        campaigns?: Campaign[];
      }
    | { ok: false; code: 'REFUSED'; violations: Violation[] }
    | { ok: false; code: 'UNKNOWN' | 'DUPLICATE' | 'CLOSED' | 'STALE' }
  );

/** What `propose`, `resolve` and `expire` share with `apply`: the state they judge against and the audit. */
export interface ApprovalFlowInput {
  /** The grants as they are now. */
  current?: Grant[];
  /** Which kinds of change wait for approval, and who approves them. */
  approval?: ApprovalRule[];
  /** Rules the change must keep. */
  invariants?: InvariantSpec[];
  /** Relation tuples the invariants read. */
  tuples?: unknown[];
  /** Audit options, as in `ApplyInput.audit`. */
  audit?: ApplyInput['audit'];
  /** Free data copied into the audit records. */
  meta?: Record<string, unknown>;
  /** Instant, in ms UTC. Defaults to the system clock; an invalid one throws `INVALID_ARGUMENT`. */
  now?: number | bigint;
  /** Computes the impact: `propose` keeps it in the request, `resolve` recomputes it against `current`. */
  impact?: ImpactOptions;
  /**
   * The subjects as the host stores them now, with their current roles. An approval of a role change judges it against
   * these; without the subject, it is refused.
   */
  currentSubjects?: Subject[];
}

/** One role given (`assigned: true`) or taken, to apply over the roles the host stores now. */
export interface RoleDelta {
  /** Kind of the subject. */
  subjectKind: string;
  /** Id of the subject. */
  subjectId?: string;
  /** The role given or taken. */
  role: RoleAssignment;
  /** `true` when given, `false` when taken. */
  assigned: boolean;
}

/** A change to propose, as `Engine.propose` takes it. */
export interface ProposeInput extends ApprovalFlowInput {
  /** Who proposes the change. */
  actor: Subject;
  /** The change. */
  mutation: ApplyInput['mutation'];
  /** Id of the request; the caller makes it unique. */
  id: string;
  /** From this instant (ms UTC) on nobody can decide the request. */
  expiresAt?: number | bigint;
}

/** A decision on a pending request, as `Engine.resolve` takes it. */
export interface ResolveInput extends ApprovalFlowInput {
  /** The stored request. */
  request: PendingRequest;
  /** Who decides. Must hold the permission of the matching `ApprovalRule` and differ from the author. */
  approver: Subject;
  /** `approve` or `reject`. */
  decision: 'approve' | 'reject';
  /** Required by `reject`. */
  reason?: string;
}

/** A pending request to compare, as `Engine.reviewImpact` takes it. */
export interface ReviewImpactInput extends ApprovalFlowInput {
  /** The stored request. */
  request: PendingRequest;
}

/** The impact of a pending request as proposed and as it would be over `current` now; `changed` when they differ. */
export interface ReviewImpactResult {
  /** Always `true`. */
  ok: true;
  /** The impact stored when the request was proposed. */
  proposed?: Impact;
  /** The impact of the change over `current` now. */
  current?: Impact;
  /** Whether `proposed` and `current` differ. */
  changed: boolean;
}

/** The requests to check for expiry, as `Engine.expire` takes them. */
export interface ExpireInput extends ApprovalFlowInput {
  /** The stored requests. */
  requests: PendingRequest[];
}

/** The records of the steps, in order, and where the worst of them ended up (as in `ApplyResult`). */
interface ApprovalAudit {
  /** One audit record per step. */
  audits: Array<Record<string, unknown>>;
  /** The worst destination among `audits`; `pending` means a record waits in the retry queue. */
  auditStatus?: AuditDelivery | null;
}

/**
 * `ok` with `applied: true` and `grants`: the policy asks no approval and the change went through. `ok`
 * with `applied: false` and `request`: it waits for an approver. Otherwise `code: 'REFUSED'` and `violations`.
 */
export type ProposeResult = ApprovalAudit &
  (
    | { ok: true; applied: true; grants: Grant[]; subject?: Subject }
    | { ok: true; applied: false; request: PendingRequest }
    | { ok: false; code: 'REFUSED'; violations: Violation[] }
  );

/**
 * Approved: `grants` (and `subject` on a role change) to persist, and the request. Refused: `REFUSED` (the
 * request stays pending), `EXPIRED` (`request` is now expired), `NOT_PENDING`.
 */
export type ResolveResult = ApprovalAudit &
  (
    | { ok: true; request: PendingRequest; grants?: Grant[]; roleDelta?: RoleDelta; subject?: Subject; proposedImpact?: Impact }
    | { ok: false; code: 'REFUSED'; violations: Violation[] }
    | { ok: false; code: 'EXPIRED'; request: PendingRequest }
    | { ok: false; code: 'NOT_PENDING' }
  );

/** The requests `Engine.expire` closed. */
export interface ExpireResult extends ApprovalAudit {
  /** Always `true`. */
  ok: true;
  /** The requests, now with status `expired`. */
  expired: PendingRequest[];
}

/** Counters of the retry queue of `open` mode. */
export interface AuditStats {
  /** Records waiting in the retry queue. */
  pending: number;
  /** Records written after a retry. */
  writtenLate: number;
  /** Records dropped by a full queue. */
  dropped: number;
  /** Failed writes so far. */
  failures: number;
  /** Instant (ms) from which the next write is tried by itself; `null` with nothing waiting. */
  nextRetryAt: number | null;
}

/** How `open` mode retries records that cannot be written, and which permissions use which mode. */
export interface AuditPolicy {
  /** Default mode of the engine; `closed` when absent. */
  failMode?: AuditFailMode;
  /** Mode by permission, over `failMode`. */
  permissions?: Record<string, AuditFailMode>;
  /** Records kept waiting; past it a new one is dropped. Default 1024. */
  capacity?: number;
  /** Wait after the first failure, doubled per consecutive failure up to `maxDelayMs`. Default 100. */
  baseDelayMs?: number;
  /** Default 30000. */
  maxDelayMs?: number;
}

/** Anchors known from outside the log, to check a chain against. */
export interface ChainAnchors {
  /** Hash the first record continues; leave it out when the list starts the chain. */
  start?: string;
  /** Published head the last record must carry. */
  head?: string;
}

/**
 * The result of `verifyAuditChain`: `ok` with the `head` (`null` for an empty list), or a `code` with the `index`
 * of the first bad record and a message. `code` is one of the five listed; a record that is not in canonical
 * form does not hash to what it says and comes out as `'TAMPERED'`.
 */
export type ChainVerification =
  | { ok: true; head: string | null }
  | {
      ok: false;
      code: 'TAMPERED' | 'BROKEN' | 'UNCHAINED' | 'ANCHOR_MISMATCH' | 'HEAD_MISMATCH';
      index: number | null;
      message: string;
    };

/** Why a Merkle proof was refused. */
export type MerkleVerification =
  | { ok: true }
  | {
      ok: false;
      code: 'INDEX_OUT_OF_RANGE' | 'PROOF_LENGTH' | 'ROOT_MISMATCH' | 'SIZES' | 'INVALID_PROOF';
      message: string;
    };

/** Inclusion of one record (or leaf hash) in a tree of `size` leaves with root `root` (RFC 9162 §2.1.3). */
export interface MerkleInclusionInput {
  /** The audit record; its leaf hash is computed as in `docs/audit-format.md`. Give this or `leaf`. */
  record?: Record<string, unknown>;
  /** The leaf hash, hex, for an auditor that holds only the hash. Give this or `record`. */
  leaf?: string;
  /** Position of the leaf, from 0. */
  index: number;
  /** Number of leaves of the tree the root belongs to. */
  size: number;
  /** The audit path, hex hashes from the leaf up. */
  proof: string[];
  /** The published tree head, hex. */
  root: string;
}

/** The tree of `second` leaves extends the tree of `first` leaves (RFC 9162 §2.1.4). */
export interface MerkleConsistencyInput {
  /** Number of leaves of the earlier tree. */
  first: number;
  /** Number of leaves of the later tree. */
  second: number;
  /** Root of the earlier tree, hex. */
  firstRoot: string;
  /** Root of the later tree, hex. */
  secondRoot: string;
  /** The consistency proof, hex hashes. */
  proof: string[];
}

/** An RFC 3161 time stamp of an audit chain head, to verify without network. */
export interface TimestampInput {
  /** The `TimeStampResp`, DER, base64. */
  response: string;
  /** The chain head that was stamped, hex (the `hash` of the last record). */
  head: string;
  /** PEM text with the CA certificates you trust. With none, every response is refused. */
  roots: string;
  /** PEM text with more certificates to complete the chain, when the response did not embed them. */
  certificates?: string;
  /** The nonce sent in the request, hex, up to 16 characters; the response must echo it. */
  nonce?: string;
  /** The policy OID the response must state. */
  policy?: string;
}

/** The result of `verifyTimestamp`: `ok` with what the authority stated, or a `code` and a message. */
export type TimestampVerification =
  | {
      ok: true;
      /** Time the TSA states, seconds since the Unix epoch. */
      genTime: number;
      /** `genTime` as `YYYY-MM-DDTHH:MM:SSZ`. */
      time: string;
      serial: string;
      policy: string;
      algorithm: 'sha256' | 'sha384' | 'sha512';
      imprint: string;
      nonce: string | null;
      /** DER subject of the signer certificate, hex. */
      signerSubject: string;
    }
  | {
      ok: false;
      code:
        | 'MALFORMED'
        | 'NOT_GRANTED'
        | 'IMPRINT_MISMATCH'
        | 'NONCE_MISMATCH'
        | 'POLICY_MISMATCH'
        | 'UNSUPPORTED'
        | 'BAD_SIGNATURE'
        | 'MISSING_SIGNER'
        | 'UNTRUSTED_CHAIN'
        | 'CERTIFICATE_NOT_VALID'
        | 'SIGNER_USAGE';
      message: string;
    };

/**
 * What a `hooks.conditions` function gets: the operands of the `call` condition, already resolved
 * (`{ attr: 'subject.dept' }` becomes the attribute's value). It returns a boolean; anything else, or
 * a throw, is a condition error: an allow grant does not apply, a deny grant still does, and the
 * `explain` trace carries the message.
 */
export type HostCondition = (args: unknown[]) => boolean;

/** What a host override is asked: the decision request and the environment it runs in. */
export interface HostOverrideRequest {
  /** Who asks. */
  subject: Subject;
  /** The permission asked for. */
  permission: string;
  /** The resource asked about. */
  resource: Resource;
  /** The environment attributes of the context. */
  env: Record<string, unknown>;
  /** Decision instant in ms UTC, or `null` when there is none. */
  now: number | null;
}

/** What a host override answers; `null` or `undefined` abstain. A throw is `'denied'`. */
export type HostOverrideOutcome = 'allowed' | 'denied' | 'abstained' | null | undefined;

/** An override written in JavaScript. It runs after the overrides of the spec, in list order. */
export interface HostOverride {
  /** Shows in the `explain` trace and as the reason of a decision it settles. */
  name: string;
  /** Permissions (and the ones they grant) the override is never consulted for. */
  except?: string[];
  /**
   * Answers for one request: `allowed` or `denied` settle it, `abstained` (or `null`) leaves it to the next override and the grants.
   */
  evaluate(request: HostOverrideRequest): HostOverrideOutcome;
}

/** What a host invariant is asked: the change, and the grants before and after it. */
export interface HostProposal {
  /** Who makes the change. */
  actor: Subject;
  /** The change. */
  mutation: ApplyInput['mutation'];
  /** The grants before the change. */
  before: Grant[];
  /** The grants as they would be after it. */
  after: Grant[];
  /** Instant of the judgment in ms UTC, or `null`. */
  now: number | null;
}

/**
 * What a host invariant answers: nothing (or `null`, or `true`) to accept; a text, or
 * `{ message, suggestion? }`, to refuse (a list refuses with its first entry). `suggestion` is a change
 * the governance re-checks against every invariant before it surfaces in the violation. A throw
 * refuses with the message of the error.
 */
export type HostInvariantResult = void | null | true | string | { message: string; suggestion?: ApplyInput['mutation'] } | Array<string | { message: string; suggestion?: ApplyInput['mutation'] }>;

/** What a resolver of `hooks.resolver` hands back for a subject: role names or full assignments. */
export type ResolvedRoles = Array<string | RoleAssignment>;

/** An entry that a decision mentions and the catalog (or the declared roles) does not know. */
export interface ResolverWarning {
  /** What the missing entry is. */
  kind: 'kind' | 'role' | 'permission';
  /** The name the catalog or the declared roles do not know. */
  name: string;
}

/**
 * How the engine gets the data a request leaves out. Everything is optional, and a request that carries the data
 * (a `resource.path` of more than one step, a `subject.roles` array, even an empty one) is judged as it is.
 *
 * A resolver that throws, answers with the wrong shape or, in an `*Async` call, does not answer within `timeoutMs`
 * denies: `check` and `checkMany` give `false`, `decide` a `deny` with the warning `resolver_failed`, and the calls
 * that have no way to say no (`explain`, `list`, `whyNot`, ...) throw `RESOLVER_FAILED`. A synchronous call cannot wait for a
 * Promise: a resolver that returns one counts as failed there, so use the `*Async` methods with async resolvers.
 * Calls made inside the engine (`Exclusive`, `apply`) do not use the resolver.
 */
export interface ResolverHooks {
  /**
   * The full path of a resource the request names by one step (`path: [{ kind: 'document', id: 'd1' }]`), most
   * specific first. It must begin with that same step.
   */
  resourcePath?: (resource: { kind: string; id?: string }) => Array<{ kind: string; id?: string }> | Promise<Array<{ kind: string; id?: string }>>;
  /** The roles of a subject whose request has no `roles`. */
  subjectRoles?: (subject: { kind: string; id?: string; attrs?: Record<string, unknown> }) => ResolvedRoles | Promise<ResolvedRoles>;
  /** Longest wait for one resolver call in an `*Async` method, in ms (5000 by default). */
  timeoutMs?: number;
  /**
   * A resource kind, role or permission the catalog does not declare: `warn` (the default) calls `onWarning` once per
   * name, `error` throws `UNKNOWN_CATALOG_ENTRY`, `ignore` stays silent. Roles are checked only when the spec declares some.
   */
  unknown?: 'warn' | 'error' | 'ignore';
  /** Receives the warnings of `unknown: 'warn'`; without it they go to `console.warn`. */
  onWarning?: (warning: ResolverWarning) => void;
}

/**
 * Functions and settings the engine uses while it decides or governs, passed as the second argument of
 * `new Engine(spec, hooks)`.
 *
 * The callbacks are synchronous: a returned promise is not awaited and is refused as a wrong answer
 * (`resolver` is the exception, see `ResolverHooks`). They cannot call the engine nor change a
 * `Context` while they run: both throw `REENTRANT_CALL`, except a change to the very `Context` under
 * decision, which the runtime refuses with an error of its own (no stable `code`).
 */
export interface EngineHooks {
  /** Resolves the path of a resource and the roles of a subject for the requests that do not carry them. */
  resolver?: ResolverHooks;
  /** Functions of the `call` condition, by `func` name. */
  conditions?: Record<string, HostCondition>;
  /** Overrides written in JavaScript, consulted after the overrides of the spec. */
  overrides?: HostOverride[];
  /** Run by `apply` and `applyTemplate` when `invariants` lists `{ kind: 'custom', name }`. */
  invariants?: Record<string, (proposal: HostProposal) => HostInvariantResult>;
  /**
   * Where `apply` and `applyTemplate` write each audit record (the JSON of `audit`), synchronously.
   * A throw is a failure of the sink and applies the failure mode. The record is still returned.
   * It must have finished writing when it returns: a function that returns a Promise (an `async` one) is refused as a
   * failure of the sink, since a write that is still pending cannot be counted as done.
   */
  auditSink?: (record: Record<string, unknown>) => void;
  /**
   * Masks a record before it is hashed and written: takes it and returns it changed. A throw, or an
   * answer that is not a record, refuses the change in any failure mode, never writes it unmasked.
   * Runs after `audit.redact`.
   */
  auditRedact?: (record: Record<string, unknown>) => Record<string, unknown>;
  /** Called with a record that a full retry queue dropped. */
  onAuditDrop?: (record: Record<string, unknown>) => void;
  /** Retry queue and fail mode of the audit sink, see `AuditPolicy`. */
  auditPolicy?: AuditPolicy;
  /**
   * A label of your own for the policy (a release tag, a commit). Every decision then carries it as
   * `policyVersion`, and so does the audit record of the decision (`policy.version`).
   */
  policyVersion?: string;
  /**
   * Stamps every decision with the canonical hash of `spec` as `policyHash` (SHA-256 of its
   * canonical JSON, see docs/audit-format.md) and the audit record of the decision with `policy.hash`.
   */
  policyHash?: boolean;
}

/**
 * The grants, relation tuples, environment and decision instant that requests are decided against.
 *
 * A `Context` lives on the native or WebAssembly side, so it can be reused across many calls without converting the grants each time. Without `now` the engine fails closed: an `allow` with a validity window is ignored and a `deny` with one holds.
 *
 * @example
 * ```ts
 * const ctx = new Context({
 *   grants: [{ id: 'g1', subject: { kind: 'role', id: 'member' }, permission: 'project.view', target: { kind: 'project' }, effect: 'allow' }],
 *   now: Date.now(),
 * });
 * ctx.addGrant({ id: 'g2', subject: { kind: 'user', id: 'eve' }, permission: 'project.view', target: { kind: 'project' }, effect: 'deny' });
 * ctx.size; // 2
 * ```
 */
export declare class Context {
  /**
   * Creates a context from `grants`, relation `tuples`, the `env` attributes (read as `env.*` by conditions), the instant `now` in ms UTC and the query `limits`. Every field is optional. A field of the wrong shape throws `INVALID_INPUT`.
   */
  constructor(init?: { grants?: Grant[]; tuples?: unknown[]; env?: Record<string, unknown>; now?: number | bigint | null; limits?: QueryLimits });
  /**
   * Replaces all the grants. A grant of the wrong shape throws `INVALID_INPUT` and leaves the grants as they were; the catalog is not consulted, use `Engine.validateGrant` for that.
   */
  setGrants(grants: Grant[]): void;
  /** Adds a grant, replacing the one with the same `id`. */
  addGrant(grant: Grant): void;
  /** Removes the grant with that `id`; returns `false` when there was none. */
  removeGrant(id: string): boolean;
  /** A copy of the grants the context holds. */
  grants(): Grant[];
  /** Number of grants. */
  readonly size: number;
  /** Adds a relation tuple; returns `false` when it was already there. */
  addTuple(tuple: unknown): boolean;
  /** Removes a relation tuple; returns `false` when it was not there. */
  removeTuple(tuple: unknown): boolean;
  /** Replaces the environment attributes that conditions read as `env.*`. */
  setEnv(env: Record<string, unknown>): void;
  /**
   * Replaces the grants with those of a `CapabilitySet` received from the server and returns its subject. The tuples, `env` and instant are kept.
   */
  loadCapabilities(set: CapabilitySet): Subject;
  /**
   * The instant, in ms UTC, that validity windows and queries judge at. `null` or `undefined` clears
   * it: without it the engine fails closed. Anything that is not a non-negative integer up to 2^53
   * (`NaN`, `Infinity`, a text, a negative) throws `INVALID_ARGUMENT` and leaves the instant as it was.
   * The instant persists: a long-lived `Context` must be given `setNow` on every request, or pass
   * `now` to each call below, which wins over this one.
   */
  setNow(now: number | bigint | null): void;
  /** Ceilings of the reverse queries; `null` restores the defaults. */
  setLimits(limits: QueryLimits | null): void;
}

/**
 * Decides, explains and queries access for one policy, and governs changes to its grants.
 *
 * Build it from a spec (catalog, roles, relations, strategy, overrides) and, optionally, `hooks`. Every
 * method that decides or lists takes an optional trailing `now` (ms UTC) for that call, which wins over
 * the `Context` instant. The system clock is never used by these: without any `now` the engine fails
 * closed on windows. An invalid spec throws `INVALID_SPEC`.
 *
 * @example
 * ```ts
 * const engine = new Engine({
 *   catalog: {
 *     targetKinds: ['project'],
 *     broadTargets: ['org'],
 *     permissions: [{ key: 'project.view', targets: ['project'] }, { key: 'project.edit', targets: ['project'] }],
 *   },
 * });
 * const ctx = new Context({
 *   grants: [{ id: 'g1', subject: { kind: 'role', id: 'member' }, permission: 'project.view', target: { kind: 'project' }, effect: 'allow' }],
 * });
 * const ana = { kind: 'user', id: 'ana', roles: [{ role: 'member' }] };
 * engine.check(ctx, { subject: ana, permission: 'project.view', resource: scopeFromString('project:p1/org:acme') }); // true
 * ```
 */
export declare class Engine<P extends string = string> {
  /** Strig's `EngineSpec`: catalog, roles, relations, strategy, overrides. */
  constructor(spec: unknown, hooks?: EngineHooks);
  /**
   * The decision for a request: the effect and the reason.
   *
   * A denial is a normal result (`reason.kind` says why); an error is thrown only for an input the binding cannot read, with a stable `code`.
   *
   * @example
   * ```ts
   * const decision = engine.decide(ctx, {
   *   subject: { kind: 'user', id: 'ana', roles: [{ role: 'member' }] },
   *   permission: 'project.edit',
   *   resource: scopeFromString('project:p1/org:acme'),
   * });
   * decision.effect;      // 'deny'
   * decision.reason.kind; // 'no_applicable_grant'
   * ```
   */
  decide(context: Context, request: DecisionRequest<P>, now?: number | bigint): Decision;
  /**
   * Whether the request is allowed.
   *
   * Anything short of an allow is `false`: a deny, an unknown permission, a condition that cannot be evaluated, a resolver that fails (see `ResolverHooks`). Use `decide` or `explain` to know why.
   *
   * @example
   * ```ts
   * engine.check(ctx, { subject: ana, permission: 'project.view', resource: scopeFromString('project:p1/org:acme') }); // true
   * ```
   */
  check(context: Context, request: DecisionRequest<P>, now?: number | bigint): boolean;
  /**
   * The decision with the trace: overrides, outcome of each grant and tree of conditions.
   *
   * @example
   * ```ts
   * const trace = engine.explain(ctx, { subject: ana, permission: 'project.view', resource: scopeFromString('project:p1/org:acme') });
   * trace.decision.effect;        // 'allow'
   * trace.grants[0].verdict.kind; // 'candidate'
   * ```
   */
  explain(context: Context, request: DecisionRequest<P>, now?: number | bigint): Explanation;
  /**
   * The fields of the request's resource the subject may use for its permission. The `field` of the
   * request, if any, is ignored. A condition that cannot be evaluated never opens a field.
   */
  allowedFields(context: Context, request: DecisionRequest<P>, now?: number | bigint): FieldSet;
  /**
   * For a denied request, the changes that would allow it, smallest and most specific first, each one
   * verified by deciding again on a copy. `null` when the request is already allowed. `options` narrow
   * the limits of the context for the call.
   *
   * @example
   * ```ts
   * const out = engine.whyNot(ctx, { subject: ana, permission: 'project.edit', resource: scopeFromString('project:p1/org:acme') });
   * out?.remedies[0]; // e.g. { kind: 'add_grant', grant: { ... } }, verified to allow when applied alone
   * ```
   */
  whyNot(context: Context, request: DecisionRequest<P>, now?: number | bigint, options?: WhyNotOptions): Remedies | null;
  /** `allowedFields` with the grants that gave and the ones that took away each field. */
  explainFields(context: Context, request: DecisionRequest<P>, now?: number | bigint): FieldExplanation;
  /**
   * `check` of every request in one crossing of the boundary, against one `Context` and one instant:
   * one boolean per request, in order. A request that cannot be read throws and decides none.
   */
  checkMany(context: Context, requests: readonly DecisionRequest<P>[], now?: number | bigint): boolean[];
  /** `explain` of every request in one crossing, in order. */
  explainMany(context: Context, requests: readonly DecisionRequest<P>[], now?: number | bigint): Explanation[];
  /** `check` that waits for the async resolvers of `hooks.resolver`. */
  checkAsync(context: Context, request: DecisionRequest<P>, now?: number | bigint): Promise<boolean>;
  /** `decide` that waits for the async resolvers of `hooks.resolver`. */
  decideAsync(context: Context, request: DecisionRequest<P>, now?: number | bigint): Promise<Decision>;
  /** `explain` that waits for the async resolvers of `hooks.resolver`. */
  explainAsync(context: Context, request: DecisionRequest<P>, now?: number | bigint): Promise<Explanation>;
  /** `checkMany` that waits for the async resolvers of `hooks.resolver`; each resolver runs once per subject and resource. */
  checkManyAsync(context: Context, requests: readonly DecisionRequest<P>[], now?: number | bigint): Promise<boolean[]>;
  /** `list` that waits for the async resolvers of `hooks.resolver`. */
  listAsync(context: Context, subject: Subject, permission: PermissionArg<P>, kind: string, options?: ListOptions, now?: number | bigint): Promise<ListResult>;
  /**
   * The grants that may hold for `subject` within `scope`, in one trip to the context, to send to a client (see `CapabilitySet`).
   */
  capabilities(context: Context, subject: Subject, scope: Resource, now?: number | bigint): CapabilitySet;
  /**
   * Checks a grant against the catalog (known permission, accepted target kind, known condition functions). Throws `INVALID_GRANT` when it does not conform, `INVALID_INPUT` when it has the wrong shape.
   */
  validateGrant(grant: Grant): void;
  /** The catalog of the spec, in its exported JSON form. */
  catalog(): unknown;
  /**
   * Judges a change to the grants against the invariants and returns the new grants, or the violations that refuse it.
   *
   * Nothing is stored: persist `result.grants` yourself when `result.ok`. The outcome is audited when `input.audit` is given. See `ApplyResult` for the audit fields.
   *
   * @example
   * ```ts
   * const result = engine.apply({
   *   actor: { kind: 'user', id: 'admin' },
   *   current: ctx.grants(),
   *   mutation: { add: { id: 'g2', subject: { kind: 'user', id: 'bob' }, permission: 'project.edit', target: { kind: 'project' }, effect: 'allow' } },
   *   invariants: [{ kind: 'catalog_conformance' }],
   * });
   * if (result.ok) ctx.setGrants(result.grants!);
   * else console.warn(result.violations);
   * ```
   */
  apply(input: ApplyInput): ApplyResult;
  /** The template's changes as plain data, with no link to the template; nothing is applied. */
  materialize(input: MaterializeInput): Materialized;
  /** Materializes and applies the batch through the governance, in `depends_on` order. */
  applyTemplate(input: ApplyTemplateInput): ApplyTemplateResult;
  /** What `mutation` would do to access, before applying it: who gains, who loses, what cannot be settled. */
  impact(input: ApplyInput): ImpactResult;
  /** The impact of a pending request as proposed and as it would be now, for the approver. */
  reviewImpact(input: ReviewImpactInput): ReviewImpactResult;
  /**
   * Applies the change at once, or leaves it as a pending request when `approval` asks for approval of
   * its kind. Nothing is stored: keep `request` (see `Approvals` in
   * `@the-hades-organization/strig/approvals`). A change the invariants refuse comes back as
   * `code: 'REFUSED'` with its `violations`.
   */
  propose(input: ProposeInput): ProposeResult;
  /** Approves or refuses `request`. The author never decides their own request; an approval judges the change again over `current`. */
  resolve(input: ResolveInput): ResolveResult;
  /** Requests, approves, refuses, revokes or reviews a temporary elevation, break-glass included. Nothing is stored: see `Elevations` in `@the-hades-organization/strig/approvals`. */
  elevate(input: ElevateInput): ElevateResult;
  /** Opens, decides, closes or reports an access recertification campaign. Nothing is stored: see `Recertifications` in `@the-hades-organization/strig/approvals`. */
  recertify(input: RecertifyInput): RecertifyResult;
  /** Closes the requests whose expiry has come and returns them. */
  expire(input: ExpireInput): ExpireResult;
  /** Tries to write the records waiting in the retry queue now and returns its counters. */
  flushAudit(): AuditStats;
  /** Counters of the retry queue of `open` mode, without trying to write. */
  auditStats(): AuditStats;
  /** The filter of what `subject` holds `permission` on, among `kind` resources. */
  list(context: Context, subject: Subject, permission: PermissionArg<P>, kind: string, options?: ListOptions, now?: number | bigint): ListResult;
  /** Parties named by an allow grant of the permission, anywhere. */
  whoCan(context: Context, permission: PermissionArg<P>, now?: number | bigint, options?: QueryOptions): SubjectRef[];
  /** Who holds the permission on the resource, and how. */
  whoCanOn(context: Context, permission: PermissionArg<P>, resource: Resource, now?: number | bigint, options?: QueryOptions): WhoCanOnResult;
  /** What each party can do on the resource. */
  accessOf(context: Context, resource: Resource, now?: number | bigint, options?: QueryOptions): Array<{ subject: SubjectRef; permissions: string[] }>;
  /** The decision for a named party; `subjects` are those the resolver knows. An unknown one throws `UNKNOWN_SUBJECT`. */
  checkFor(context: Context, subject: SubjectRef, permission: PermissionArg<P>, resource: Resource, subjects: Subject[], now?: number | bigint, options?: QueryOptions): CheckForResult;
}

/**
 * In-memory exclusive ownership of resources, with priority and preemption. `acquire` checks the
 * permissions at the `now` of the call, and so does `renew`: a holder who lost the permission cannot
 * keep the resource by renewing. `release` checks nothing, because giving the resource up is always
 * safe; the caller vouches for `holder`, so it must come from the server's own identity, never from a
 * client. Revoking a grant does not drop a lease that exists; it stops its renewal. A bad `now`
 * throws `INVALID_ARGUMENT`; the system clock is used only when `now` is omitted.
 */
export declare class Exclusive {
  /**
   * Creates an empty registry. `permissions` names the hold and preempt permissions of the catalog; `maxTtlMs` caps the duration of a lease.
   */
  constructor(options?: ExclusiveOptions);
  /** Checks that the catalog declares both permissions; throws `EXCLUSIVE_UNKNOWN_PERMISSION`. */
  validate(engine: Engine): void;
  /**
   * Asks for the lease on `resource` for `subject`, which must hold the hold permission, and the preempt one to take it from a lower-priority holder. Without the permission it throws `EXCLUSIVE_DENIED`.
   */
  acquire(
    engine: Engine,
    context: Context,
    subject: Subject,
    resource: Resource,
    terms: { priority: number; ttlMs: number },
    now?: number | bigint,
  ): Acquisition;
  /** The lease on `resource` if it is still in force at `now`, otherwise `null`. */
  holder(resource: ObjectRef, now?: number | bigint): Lease | null;
  /**
   * Ends the lease of `holder` on `resource` and returns it. Throws `EXCLUSIVE_NOT_HELD` or `EXCLUSIVE_NOT_HOLDER` when there is none or it belongs to someone else.
   */
  release(resource: ObjectRef, holder: ObjectRef, now?: number | bigint): Lease;
  /** Extends the lease of `subject` to `now + ttlMs`, keeping its priority. Throws `EXCLUSIVE_DENIED` when the hold permission no longer holds at `now`. */
  renew(
    engine: Engine,
    context: Context,
    subject: Subject,
    resource: Resource,
    ttlMs: number,
    now?: number | bigint,
  ): Lease;
  /** Removes and returns the leases that ran out. */
  expire(now?: number | bigint): Lease[];
}

/** The syntaxes of the policy language. A source declares its own on the first line: `language rules`. */
export type PolicyLanguage = 'blocks' | 'rules' | 'actors';

/** Codes of the policy language, on top of `INVALID_ARGUMENT` (wrong type of argument, unknown language) and `INVALID_INPUT` (a policy object of the wrong shape). */
export type DslErrorCode =
  | 'DSL_PARSE'
  | 'DSL_VALIDATE'
  | 'DSL_CONFLICT'
  | 'DSL_UNREPRESENTABLE'
  | 'DSL_UNSUPPORTED'
  /** A size or count limit: too many sources, a source or the project too large, a directory with too many files. */
  | 'DSL_LIMIT'
  /** `loadProject` got the same `path` twice. */
  | 'DSL_DUPLICATE_SOURCE'
  /** `loadProjectDir` could not read the directory or a file, or found a `.strig` that is a link. The message carries the path and the system's error: do not pass it on to a remote client. */
  | 'DSL_IO';

/** Where the other side of a conflict lives. */
export interface DslPlace {
  /** Path of the source, as given to `compile` or `loadProject`. */
  file: string;
  /** Line, from 1. */
  line: number;
  /** Column, from 1. */
  column: number;
}

/** One problem, positioned. `file`, `line` and `column` are `null` for a policy that did not come from text. */
export interface DslDiagnostic {
  /** Path of the source, or `null`. */
  file: string | null;
  /** Line, from 1, or `null`. */
  line: number | null;
  /** Column, from 1, or `null`. */
  column: number | null;
  /** What is wrong. */
  message: string;
  /** How to fix it, when the compiler has a suggestion. */
  hint: string | null;
  /** Present on `DSL_CONFLICT`: the declaration this one clashes with. */
  related?: DslPlace;
}

/** What every language function throws: a stable `code` and at most 100 diagnostics, then one more saying "and N more errors not shown" when some were left out. */
export interface DslError extends Error {
  /** One of the `Dsl*` codes of `ErrorCode`, or `INVALID_ARGUMENT` and `INVALID_INPUT`. */
  code: ErrorCode;
  /** The problems found, positioned. */
  diagnostics: DslDiagnostic[];
}

/** A policy in its canonical JSON: the same whatever the syntax it was written in. Comments are in `notes`. */
export interface PolicyPermission {
  /** Dotted key, such as `project.edit`. */
  key: string;
  /** Kinds of resource the permission can be granted on. */
  targets: string[];
  /** Readable name for interfaces. */
  label?: string;
  /** What the permission allows, in prose. */
  description?: string;
  /** Permissions whose grant also grants this one. */
  impliedBy?: string[];
  /**
   * Fields a grant of this permission may be restricted to. Empty: the permission is not
   * field-aware. When declared, a grant naming another field is refused and a request for one is
   * denied.
   */
  fields?: string[];
  /** Permissions that must also be allowed on the same resource; otherwise the decision is `missing_prerequisite`. */
  dependsOn?: string[];
  /** Only the manager role the `non_delegable` invariant names may grant it. */
  nonDelegable?: boolean;
  /** The `management_only` invariant lets it go only to the roles it lists. */
  managementOnly?: boolean;
  /** Grants of it are ignored; only an override can allow it. */
  overrideOnly?: boolean;
  /** Free data the policy keeps for the application. */
  meta?: Record<string, unknown>;
}

/** Static separation of duties: nobody holds two `members` in the same scope. */
export interface MutuallyExclusive {
  /** Name of the set, shown in a `SeparationClash`. */
  name: string;
  /** Whether `members` are roles or permissions. */
  of: 'roles' | 'permissions';
  /** The roles or permissions nobody holds two of. */
  members: string[];
  /** Kind of anchor inside which two members clash; absent is global. */
  anchor?: string;
}

/**
 * Dynamic separation of duties: whoever did a `first` action on a resource does not do a `then` action on it.
 * The history is an attribute of the resource (or of `env`) holding `"<permission>:<actor>"` entries, with
 * `"|role,role"` appended when `distinctRoles` is on.
 */
export interface ConflictingActions {
  /** Name of the rule. */
  name: string;
  /** Permissions whose use closes the `then` ones to the same actor. */
  first: string[];
  /** Permissions the actor of a `first` action may not use on the same resource. */
  then: string[];
  /** Attribute that carries the history; default `history`. */
  history?: string;
  /** Also refuses someone who holds a role the author of `first` acted with. */
  distinctRoles?: boolean;
}

/** The permissions of a policy and the kinds of resource they apply to. */
export interface PolicyCatalog {
  /** Kinds of resource a permission can target, such as `project`. */
  targetKinds: string[];
  /** Kinds accepted by any permission, such as the organization or the tenant. `global` is already broad. */
  broadTargets: string[];
  /** The permission entries. */
  permissions: PolicyPermission[];
  /** Sets of roles or permissions nobody accumulates. */
  mutuallyExclusive?: MutuallyExclusive[];
  /** Dynamic rules: whoever did `first` on a resource does not do `then` on it. */
  conflictingActions?: ConflictingActions[];
}

/**
 * How the deciding grant is picked among the applicable ones. `deny_overrides` lets any applicable deny win; `most_specific` lets the grant closest to the resource decide.
 */
export type PolicyStrategy = 'most_specific' | 'deny_overrides' | 'permit_overrides' | 'first_applicable';

/**
 * A policy in its canonical JSON, as `compile` returns it: the catalog, roles, relations, strategy and overrides of an engine spec, plus the subjects, grants, tuples and invariants the source declares.
 */
export interface PolicyDocument {
  /** The permissions. */
  catalog: PolicyCatalog;
  /** Role inheritance entries. */
  roles?: unknown[];
  /** Relation definitions of the resource kinds. Absent turns relation-based access off. */
  relations?: unknown[];
  /** How the deciding grant is picked. What `compile` returns always has it; the engine uses `'deny_overrides'` for JSON that leaves it out. */
  strategy: PolicyStrategy;
  /** Built-in overrides to install. */
  overrides?: unknown[];
  /** Deepest relation chain a check follows; the engine's default when absent. */
  maxRelationDepth?: number;
  /** Subjects the policy declares, for tests and diffs. */
  subjects?: unknown[];
  /** Grants the policy declares. */
  grants?: unknown[];
  /** Relation tuples the policy declares. */
  tuples?: unknown[];
  /** Invariants the policy declares for governance. */
  invariants?: unknown[];
  /** Comments of the source, kept so that `print` can write them back. */
  notes?: PolicyNote[];
}

/** A comment of a source and where it sits. */
export interface PolicyNote {
  /** The comment text. */
  text: string;
  /** The element the comment is attached to and whether it comes before, after, inside or inline with it. */
  anchor: { element: string; placement: 'before' | 'after' | 'inline' | 'inside' };
  /** Where the comment was written. */
  origin: { file: string; language: PolicyLanguage; line: number; column: number; field?: string };
}

/** One source file of a project. */
export interface PolicySource {
  /** Path, used in diagnostics and checked for duplicates. */
  path: string;
  /** Contents, in the syntax the first line declares. */
  text: string;
}

/** A fixture of a test file: more subjects, grants and tuples than the policy has, and the base environment. Written inline; a path is only read by `strig test`. */
export interface PolicyTestFixture {
  /** Subjects added to the ones the policy declares. */
  subjects?: unknown[];
  /** Grants added to the ones the policy declares. */
  grants?: unknown[];
  /** Relation tuples added to the ones the policy declares. */
  tuples?: unknown[];
  /** Base environment attributes (`env.*`) of every case. */
  env?: Record<string, unknown>;
}

/** A test file as `strig test` reads it from `*.strig-test.json`. A subject is `"kind:id"` (declared in the policy or the fixture), `"anonymous"` or the subject object; a resource is `"global"`, `"kind:id"` or the resource object. */
export interface PolicyTestFile {
  /** Name of the file, shown in the report. */
  name?: string;
  /** Data the cases use. */
  fixture?: PolicyTestFixture;
  /** The cases, run in order. */
  cases: PolicyTestCase[];
}

/** One case: a `check` (a decision to expect) or a `mutation` (a governed change to expect accepted or refused). */
export type PolicyTestCase =
  | {
      kind: 'check';
      name?: string;
      subject: string | object;
      permission: string;
      resource: string | object;
      env?: Record<string, unknown>;
      /** Milliseconds since the Unix epoch. */
      now?: number;
      expect: 'allow' | 'deny';
      reason?: 'override' | 'grant' | 'no_applicable_grant' | 'unknown_permission' | 'missing_prerequisite';
      /** The id of the grant that must decide. */
      grant?: string;
    }
  | {
      kind: 'mutation';
      name?: string;
      actor: string | object;
      /** `{ add: grant }`, `{ remove: { id } }`, `{ assign_role: { subject, role } }` or `{ revoke_role: { subject, role } }`. */
      mutation: object;
      now?: number;
      expect: 'accepted' | 'refused';
      /** For a refusal: an invariant that must be among the ones that refuse. */
      invariant?: string;
    };

/** `passed`: the answer is the expected one. `failed`: it differs. `errored`: the case could not be judged (unknown subject, a permission outside the catalog, a bad fixture): the test is wrong, not the policy. */
export type PolicyTestOutcome = 'passed' | 'failed' | 'errored';

/** The outcome of one case. */
export interface PolicyTestResult {
  /** `tests[i]` for the i-th file passed to `runTests`. */
  file: string;
  /** Name of the case. */
  name: string;
  /** Whether it passed, failed or could not be judged. */
  outcome: PolicyTestOutcome;
  /** What the case expected. */
  expected: string;
  /** What came out. */
  actual: string;
  /** For a failed `check`: the grants considered and what became of each. */
  trace?: string[];
  /** For a failed `check`: the full explanation of the decision. */
  explanation?: unknown;
}

/** The outcomes of every case of every file. */
export interface PolicyTestReport {
  /** One entry per case, in order. */
  results: PolicyTestResult[];
}

/** What decided a question on one side of a diff. */
export interface PolicyDiffResponsible {
  /** The effect on this side of the diff. */
  effect: 'allow' | 'deny';
  /** What kind of reason decided on this side. */
  reason: 'override' | 'grant' | 'no_applicable_grant' | 'unknown_permission' | 'missing_prerequisite';
  /** The grant that decided, for a `grant` reason. */
  grant?: string;
  /** The override that decided, for an `override` reason. */
  override?: string;
  /** Where the grant is written (`file:line:column`), when known. */
  at?: string;
}

/** A question whose answer differs between the two versions. */
export interface PolicyDecisionChange {
  /** `kind:id`, or `anonymous`. */
  subject: string;
  /** The permission asked about. */
  permission: string;
  /** `global`, `kind:id`, or `kind:id in kind:id` for a path. */
  resource: string;
  /** `widened`: deny became allow. `narrowed`: allow became deny. */
  change: 'widened' | 'narrowed';
  /** What decided in the first version. */
  before: PolicyDiffResponsible;
  /** What decided in the second version. */
  after: PolicyDiffResponsible;
}

/** The questions a diff asked. */
export interface PolicyDiffUniverse {
  /** Subjects asked about. */
  subjects: number;
  /** Permissions asked about. */
  permissions: number;
  /** Resources asked about. */
  resources: number;
  /** Questions asked: the combinations of the three. */
  questions: number;
  /** True when subjects or resources were derived from the policies, not given. */
  derived: boolean;
  /** True when a limit stopped the diff early: no change found is not proof there is none. */
  partial: boolean;
}

/** The decisions that change between two versions of a policy. */
export interface PolicyDiff {
  /** Ordered by subject, permission and resource. */
  changes: PolicyDecisionChange[];
  /** What was asked, and whether the diff was cut short. */
  universe: PolicyDiffUniverse;
}

/** What a diff asks about. Every list is optional: what is left out is derived from the policies. */
export interface PolicyDiffFixture extends PolicyTestFixture {
  /** `global`, `kind:id`, or the resource object. */
  resources?: unknown[];
  /** Permissions to ask about; by default every one of the two catalogs. */
  permissions?: string[];
}

/** Inputs and limits of `diff`. */
export interface PolicyDiffOptions {
  /** Subjects, resources, permissions, grants, tuples and env every question is asked with, as in a test fixture; an object or its JSON text. Left out, they are derived from the policies. */
  fixture?: PolicyDiffFixture | string;
  /** Most subjects asked about. */
  maxSubjects?: number;
  /** Most questions asked. */
  maxDecisions?: number;
}

/** One static finding about a policy. */
export interface PolicyLintFinding {
  /** Stable code, such as `L001`. */
  code: string;
  /** Stable name, such as `shadowed-grant`. */
  name: string;
  /** `info`, `warning` or `error`. */
  severity: 'info' | 'warning' | 'error';
  /** What the finding is. */
  message: string;
  /** What to do about it. */
  hint: string;
  /** The id of the grant, role, permission or field the finding is about. */
  element: string;
  /** Source file, when the policy came from text. */
  file?: string;
  /** Line, from 1, when known. */
  line?: number;
  /** Column, from 1, when known. */
  column?: number;
}

/** Options of `lint`. */
export interface PolicyLintOptions {
  /** Codes (`L004`) or names (`unused-role`) to leave out. */
  ignore?: string[];
}

/**
 * The policy language: read, write, format, merge, test, diff and lint policies. No IO, so the same functions run on the WebAssembly backend. Every function throws a `DslError`.
 */
export interface PolicyLanguageApi {
  /** Reads a source in the syntax it declares and validates it. `file` names it in the positions. Throws `DSL_PARSE` or `DSL_VALIDATE`. */
  compile(text: string, options?: { file?: string }): PolicyDocument;
  /** Writes a policy as text in `language`, comments included. Throws `DSL_UNREPRESENTABLE` when the syntax cannot say it. */
  print(policy: PolicyDocument, language: PolicyLanguage): string;
  /** Reads `text` in whatever syntax it declares and writes it in `language`. */
  convert(text: string, language: PolicyLanguage): string;
  /** Rewrites a source in the canonical layout of the syntax it declares, comments kept. Formatting the result again changes nothing. Throws `DSL_PARSE` or `DSL_VALIDATE` with positions when the source does not compile. */
  format(text: string, options?: { file?: string }): string;
  /** Whether a source is already in the canonical layout. Throws what `format` throws. */
  isFormatted(text: string, options?: { file?: string }): boolean;
  /** Merges sources, each in its own syntax, into one policy. Throws `DSL_CONFLICT` with both positions when two declare the same thing, `DSL_DUPLICATE_SOURCE` for a repeated `path` and `DSL_LIMIT` past the size and count limits. */
  loadProject(sources: PolicySource[]): PolicyDocument;
  /** Runs test files (objects, or the JSON text of each) against a policy, with the runner `strig test` uses. No IO: a `fixture` given as a path makes its cases error. A file that is not a test file throws `INVALID_INPUT`; an invalid policy throws `DSL_VALIDATE`. A case that fails is in the report, never thrown. */
  runTests(policy: PolicyDocument, tests: (PolicyTestFile | string)[]): PolicyTestReport;
  /** The decisions that change between two versions of a policy, each with the grant or override responsible on both sides. No IO: a `fixture` is an object or JSON text. Throws `INVALID_INPUT` for a bad fixture and `DSL_VALIDATE` for an invalid policy. */
  diff(before: PolicyDocument, after: PolicyDocument, options?: PolicyDiffOptions): PolicyDiff;
  /** Static findings about a policy: shadowed grants, unreachable denies, unused roles and more. A document carries no source positions, so a finding names its element by id. */
  lint(policy: PolicyDocument, options?: PolicyLintOptions): PolicyLintFinding[];
}

/** The policy language of the native module, which adds the directory loader. */
export interface NativePolicyLanguageApi extends PolicyLanguageApi {
  /** Reads every `.strig` file of a directory as a project. Only the native module has it: the WebAssembly build has no IO. A `.strig` that is a link is refused with `DSL_IO`, never skipped. `dir` itself is resolved following links, so it must come from a trusted source, never from external input. */
  loadProjectDir(dir: string): PolicyDocument;
}

/**
 * The loaded module: the classes, the audit verifiers and the policy language.
 *
 * Get it from `load()` (or `loadSync()` and `loaded()`).
 *
 * @example
 * ```ts
 * const strig = await load();
 * strig.backend; // 'native' on Node and Bun, 'wasm' in the browser
 * const { Engine, Context } = strig;
 * ```
 */
export interface Strig extends PolicyLanguageApi {
  /** The `Engine` class of this backend; it also applies the `hooks.resolver` functions. */
  Engine: typeof Engine;
  /** The `Context` class of this backend. */
  Context: typeof Context;
  /** The `Exclusive` class of this backend. */
  Exclusive: typeof Exclusive;
  /**
   * Estimated bytes of `records` audit records at `level`. `records` must be a finite number; another type throws `INVALID_ARGUMENT`.
   */
  auditEstimate(level: AuditLevel, records: number): number;
  /**
   * Checks `forensic` records in the order they were written, against anchors known from outside
   * (`docs/audit-format.md`). Never throws for a bad chain: it answers `{ ok: false, code }`.
   * A record can be in the form the `auditSink` receives or in the form `apply` returns as `audit`:
   * the hash is checked over the canonical form in both cases, so an edited record fails either way.
   */
  verifyAuditChain(records: Record<string, unknown>[], anchors?: ChainAnchors): ChainVerification;
  /** Checks a Merkle inclusion proof (`docs/audit-format.md`). Never throws for a bad proof: it answers `{ ok: false, code }`. */
  verifyMerkleInclusion(input: MerkleInclusionInput): MerkleVerification;
  /** Checks that a later tree head extends an earlier one. Never throws for a bad proof. */
  verifyMerkleConsistency(input: MerkleConsistencyInput): MerkleVerification;
  /** Verifies an RFC 3161 time stamp of a chain head against the roots you trust, without network. */
  verifyTimestamp(input: TimestampInput): TimestampVerification;
  /** `native` (N-API) or `wasm`. */
  backend: 'native' | 'wasm';
}

/** A `Strig` known to be native, so `loadProjectDir` is available. What `load({ backend: 'native' })` returns. */
export interface NativeStrig extends Strig, NativePolicyLanguageApi {
  /** Always `native`. */
  backend: 'native';
}

/**
 * Loads the engine and returns it once ready.
 *
 * On Node and Bun, `backend: 'auto'` (the default, or the `STRIG_BACKEND` environment variable) uses the native module and falls back to WebAssembly when there is none for the platform. `native` throws when the module cannot be loaded; `wasm` skips it. In the browser entry there is only WebAssembly, and `wasm` is its source (a URL, `Response`, bytes or module); `backend: 'native'` there rejects with a `TypeError`. The result is cached per backend.
 *
 * @example
 * ```ts
 * import { load, scopeFromString } from '@the-hades-organization/strig';
 *
 * const { Engine, Context } = await load();
 * const engine = new Engine({
 *   catalog: { targetKinds: ['project'], broadTargets: ['org'], permissions: [{ key: 'project.view', targets: ['project'] }] },
 * });
 * ```
 */
export function load(options: { backend: 'native' }): Promise<NativeStrig>;
export function load(options?: { backend?: 'auto' | 'native' | 'wasm'; wasm?: unknown }): Promise<Strig>;

/**
 * Synchronous load. In the browser entry, `{ wasm }` is a `WebAssembly.Module` or the `.wasm` bytes: nothing is fetched,
 * invalid input throws and leaves nothing loaded. In Node it loads the native module and `{ wasm }` throws.
 * Compiling bytes blocks the thread, and browsers limit synchronous compilation on the main thread.
 */
export function loadSync(options?: { backend?: 'auto' | 'native'; wasm?: BufferSource | WebAssembly.Module }): Strig;

/** The engine once `load()` resolved or `loadSync()` returned, `undefined` before that. Never allows anything early. */
export function loaded(): Strig | undefined;
