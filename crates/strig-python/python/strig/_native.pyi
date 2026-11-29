"""Type stubs of the native extension. Values are plain JSON (`dict`, `list`, `str`, `int`, `float`,
`bool`, `None`) with the same camelCase field names as the JavaScript API."""

from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence

Json = Any
JsonObject = Dict[str, Any]
Request = Mapping[str, Any]
Hook = Callable[[Any], Any]

class Context:
    """The grants, relation tuples, environment and instant that decisions read.

    A `Context` is plain state: it decides nothing by itself and is passed to every `Engine` method
    that decides or lists. Grants and tuples are the JSON of the spec, with camelCase fields. Every
    argument is checked as it enters: a value that is not valid JSON raises `StrigError`
    (`INVALID_ARGUMENT`) and a grant or tuple of the wrong shape raises `INVALID_INPUT`.
    A call made from inside a hook of the engine raises `REENTRANT_CALL`.

    `now` is the instant, in milliseconds UTC, that validity windows are judged at. It persists across
    calls, so a long-lived context needs `set_now` for every request, or `now` passed to each call.
    Without any instant, a grant with a validity window fails closed.

    Example:
        >>> import strig
        >>> grant = {"id": "g1", "subject": {"kind": "role", "id": "member"},
        ...          "permission": "project.view", "target": {"kind": "project"}, "effect": "allow"}
        >>> ctx = strig.Context([grant], now=1_760_000_000_000)
        >>> len(ctx)
        1
        >>> ctx.remove_grant("g1")
        True
        >>> ctx.size
        0
    """
    def __init__(
        self,
        grants: Optional[Sequence[Mapping[str, Any]]] = None,
        *,
        tuples: Optional[Sequence[Mapping[str, Any]]] = None,
        env: Optional[Mapping[str, Any]] = None,
        now: Optional[int] = None,
        limits: Optional[Mapping[str, Any]] = None,
    ) -> None: ...
    def set_grants(self, grants: Sequence[Mapping[str, Any]]) -> None:
        """Replaces every grant of the context.

        A grant of the wrong shape raises `StrigError` (`INVALID_INPUT`) and the previous grants stay.
        """
        ...
    def add_grant(self, grant: Mapping[str, Any]) -> None:
        """Adds a grant, replacing the one that has the same `id`."""
        ...
    def remove_grant(self, id: str) -> bool:
        """Removes the grant with this `id`; returns whether there was one."""
        ...
    def grants(self) -> List[JsonObject]:
        """A copy of the grants, as JSON objects."""
        ...
    @property
    def size(self) -> int:
        """The number of grants (also `len(context)`)."""
        ...
    def __len__(self) -> int: ...
    def add_tuple(self, tuple: Mapping[str, Any]) -> bool:
        """Adds a relation tuple; returns `False` when it was already there.

        Once a tuple has been added, decisions evaluate relations against the tuples of the context.
        """
        ...
    def remove_tuple(self, tuple: Mapping[str, Any]) -> bool:
        """Removes a relation tuple; returns whether it was there."""
        ...
    def set_env(self, env: Mapping[str, Any]) -> None:
        """Replaces the environment, the attributes that conditions read (`{"ip": "10.0.0.1"}`)."""
        ...
    def load_capabilities(self, capabilities: Mapping[str, Any]) -> JsonObject:
        """Replaces the grants with those of a capability set the server sent, and returns its subject.

        This is the client side of `Engine.capabilities`: the grants arrive already narrowed to one
        subject and one scope, so the decisions made here shape an interface and never replace the
        server's own.
        """
        ...
    def set_now(self, now: Optional[int] = None) -> None:
        """Sets the instant, in milliseconds UTC, that validity windows and queries are judged at.

        `None` clears it, and then a grant with a validity window fails closed. A value that is not a
        non-negative integer (a negative, a float, text, `nan`) raises `StrigError` (`INVALID_ARGUMENT`)
        and the instant stays as it was.
        """
        ...
    def set_limits(self, limits: Optional[Mapping[str, Any]] = None) -> None:
        """Sets the ceilings of the reverse queries: `{"maxParties": int, "maxDecisions": int}`.

        A key that is left out keeps its default and `None` restores both defaults. An unknown key raises
        `StrigError` (`INVALID_INPUT`).
        """
        ...

class Engine:
    """The decision engine: a catalog, its roles, relations and strategy, and the hooks that run in Python.

    `spec` is the JSON spec of the other bindings (`{"catalog": {...}, ...}`), with camelCase fields.
    The engine holds no grants: each call receives a `Context`. A spec that cannot be read raises
    `StrigError` (`INVALID_INPUT`). A failed call raises `StrigError` with a stable `code` and is never
    an allow: `check` answers `True` only when a grant applies and nothing denies.

    The keyword arguments are the hooks. `conditions` maps the `func` name of a `call` condition to a
    function of the argument list that returns a bool. `overrides` is a list of `{"name", "except",
    "evaluate"}` rules. `invariants` maps a custom invariant name to a function of the proposal.
    `audit_sink`, `audit_redact` and `on_audit_drop` receive audit records as dicts, and `audit_policy`
    is the `AuditPolicy` dict. `policy_version` labels every decision as `policyVersion`, and
    `policy_hash=True` stamps it with the canonical hash of `spec` as `policyHash`. An exception in a
    hook never escapes: a condition that raises does not match (a deny grant still applies), an override
    that raises answers `denied`, an invariant that raises is violated, and a sink that raises applies
    the failure mode of the audit. Hooks run on the calling
    thread, and a call made to the engine from inside one raises `REENTRANT_CALL`.

    Methods that decide or list take an optional trailing `now`, the instant in milliseconds UTC for
    that call. It wins over the instant of the `Context`, and the system clock is never used for it:
    with neither, a grant with a validity window fails closed. The governance methods (`apply`,
    `propose`, `elevate` and the rest) read the system clock.

    Example:
        >>> import strig
        >>> engine = strig.Engine({"catalog": {
        ...     "targetKinds": ["project"], "broadTargets": ["org"],
        ...     "permissions": [{"key": "project.view", "targets": ["project"]},
        ...                     {"key": "project.edit", "targets": ["project"]}]}})
        >>> engine.catalog()["permissions"][0]["key"]
        'project.view'
    """
    def __init__(
        self,
        spec: Mapping[str, Any],
        *,
        conditions: Optional[Mapping[str, Callable[[List[Any]], bool]]] = None,
        overrides: Optional[Iterable[Mapping[str, Any]]] = None,
        invariants: Optional[Mapping[str, Callable[[JsonObject], Any]]] = None,
        audit_sink: Optional[Callable[[JsonObject], None]] = None,
        audit_redact: Optional[Callable[[JsonObject], JsonObject]] = None,
        on_audit_drop: Optional[Callable[[JsonObject], None]] = None,
        audit_policy: Optional[Mapping[str, Any]] = None,
        policy_version: Optional[str] = None,
        policy_hash: bool = False,
    ) -> None: ...
    def decide(self, context: Context, request: Request, now: Optional[int] = None) -> JsonObject:
        """The decision for a request: its `effect` (`"allow"` or `"deny"`) and the `reason`.

        A request is `{"subject", "permission", "resource"}`; build the resource with `scope_from_string`.
        No applicable grant is a deny, and so is a condition or relation that cannot be evaluated. `now` is the instant of this call in milliseconds UTC; it wins over the instant of the context. With neither, a grant with a validity window fails closed.
        """
        ...
    def check(self, context: Context, request: Request, now: Optional[int] = None) -> bool:
        """Whether the request is allowed.

        The answer is `True` only for an allow. A deny, and anything that cannot be decided, is `False`;
        a request that cannot be read raises `StrigError` and is never an allow. `now` is the instant of this call in milliseconds UTC; it wins over the instant of the context. With neither, a grant with a validity window fails closed.

        Example:
            >>> import strig
            >>> engine = strig.Engine({"catalog": {
            ...     "targetKinds": ["project"], "broadTargets": ["org"],
            ...     "permissions": [{"key": "project.view", "targets": ["project"]},
            ...                     {"key": "project.edit", "targets": ["project"]}]}})
            >>> ctx = strig.Context([{"id": "g1", "subject": {"kind": "role", "id": "member"},
            ...                       "permission": "project.view", "target": {"kind": "project"},
            ...                       "effect": "allow"}])
            >>> ana = {"kind": "user", "id": "ana", "roles": [{"role": "member"}]}
            >>> project = strig.scope_from_string("project:p1/org:acme")
            >>> engine.check(ctx, {"subject": ana, "permission": "project.view", "resource": project})
            True
            >>> engine.check(ctx, {"subject": ana, "permission": "project.edit", "resource": project})
            False
        """
        ...
    def explain(self, context: Context, request: Request, now: Optional[int] = None) -> JsonObject:
        """The decision with its trace: the overrides, the outcome of each grant and the tree of conditions.

        The `decision` key holds what `decide` returns. `now` is the instant of this call in milliseconds UTC; it wins over the instant of the context. With neither, a grant with a validity window fails closed.
        """
        ...
    def why_not(
        self,
        context: Context,
        request: Request,
        now: Optional[int] = None,
        options: Optional[Mapping[str, Any]] = None,
    ) -> Optional[JsonObject]:
        """The changes that would turn a denial into an allow, or `None` when the request is already allowed.

        Returns `{"remedies": [...]}`, smallest and most specific first. Each remedy is verified by
        deciding again on a copy of the context, so none is a guess. `options` bounds the search:
        `maxDecisions` caps the verifications and `maxRemedies` the remedies returned (16 by default).
        `now` is the instant of this call in milliseconds UTC; it wins over the instant of the context. With neither, a grant with a validity window fails closed.
        """
        ...
    def check_many(self, context: Context, requests: Sequence[Request], now: Optional[int] = None) -> List[bool]:
        """`check` for every request, against one context and one instant: one bool per request, in order.

        A request that cannot be read raises `StrigError` and none is decided.
        """
        ...
    def explain_many(
        self, context: Context, requests: Sequence[Request], now: Optional[int] = None
    ) -> List[JsonObject]:
        """`explain` for every request, against one context and one instant, in order."""
        ...
    def capabilities(
        self, context: Context, subject: Mapping[str, Any], scope: Mapping[str, Any], now: Optional[int] = None
    ) -> JsonObject:
        """The grants that may hold for `subject` within `scope`, in one call, to send to a client.

        The result is the capability set that `Context.load_capabilities` reads. It lets an interface
        show or hide controls; the server still decides every operation. `now` is the instant of this call in milliseconds UTC; it wins over the instant of the context. With neither, a grant with a validity window fails closed.
        """
        ...
    def validate_grant(self, grant: Mapping[str, Any]) -> None:
        """Checks a grant against the catalog; returns `None`, or raises `StrigError` when it is invalid."""
        ...
    def catalog(self) -> JsonObject:
        """The catalog of the spec as JSON."""
        ...
    def apply(self, input: Mapping[str, Any]) -> JsonObject:
        """Applies a change to grants through the governance rules and audits the outcome.

        `input` carries the `mutation`, the actor and the grants to change. The change is applied only
        if every invariant passes; a refusal comes back in the result with its reason, and a change whose
        audit record cannot be written is refused unless the fail mode is `open`. The engine does not
        store grants: take the new set from the result. The system clock supplies the instant.
        """
        ...
    def impact(self, input: Mapping[str, Any]) -> JsonObject:
        """What a change would do to access, before it is applied: who gains, who loses, what cannot be settled.
        """
        ...
    def review_impact(self, input: Mapping[str, Any]) -> JsonObject:
        """The impact of a pending request as it was proposed and as it would be now, for the approver."""
        ...
    def propose(self, input: Mapping[str, Any]) -> JsonObject:
        """Applies the change at once, or returns it as a pending request when its kind needs approval.

        Nothing is stored; keep the returned request.
        """
        ...
    def resolve(self, input: Mapping[str, Any]) -> JsonObject:
        """Approves or refuses a pending request.

        The author of a request never decides their own, and an approval judges the change again over
        the current grants.
        """
        ...
    def elevate(self, input: Mapping[str, Any]) -> JsonObject:
        """Requests, approves, refuses, revokes or reviews a temporary elevation, break-glass included.

        Nothing is stored; keep the returned state.
        """
        ...
    def recertify(self, input: Mapping[str, Any]) -> JsonObject:
        """Opens, decides, closes or reports an access recertification campaign. Nothing is stored."""
        ...
    def expire(self, input: Mapping[str, Any]) -> JsonObject:
        """Closes the pending requests whose expiry has come and returns them."""
        ...
    def flush_audit(self) -> JsonObject:
        """Tries now to write the audit records waiting in the retry queue; returns the counters of the queue.
        """
        ...
    def audit_stats(self) -> JsonObject:
        """The counters of the audit retry queue: `pending`, `writtenLate`, `dropped`, `failures` and `nextRetryAt`.
        """
        ...
    def materialize(self, input: Mapping[str, Any]) -> JsonObject:
        """The changes of a template as plain data, with no link to the template; nothing is applied."""
        ...
    def apply_template(self, input: Mapping[str, Any]) -> JsonObject:
        """Materializes a template and applies its changes through the governance, in `depends_on` order."""
        ...
    def list(
        self,
        context: Context,
        subject: Mapping[str, Any],
        permission: str,
        kind: str,
        options: Optional[Mapping[str, Any]] = None,
        now: Optional[int] = None,
    ) -> JsonObject:
        """The filter of the resources of one `kind` that `subject` holds `permission` on.

        The result has the filter (`expr`, `shape`), whether it is `exact`, what stayed `residual` and
        the `warnings`. With `options["resources"]`, `ids` holds the allowed ids among them; without,
        it is `None`. `options["layout"]` names the path steps from `kind` to the widest.
        `now` is the instant of this call in milliseconds UTC; it wins over the instant of the context. With neither, a grant with a validity window fails closed.
        """
        ...
    def who_can(
        self,
        context: Context,
        permission: str,
        now: Optional[int] = None,
        options: Optional[Mapping[str, Any]] = None,
    ) -> List[JsonObject]:
        """The parties that an allow grant of `permission`, or of a permission that implies it, names, anywhere.

        Each party is `{"type", "id"}` (a role, a user, a principal). Without a resource nothing is
        evaluated, so a deny, an override or a condition can still keep a party out of a given resource;
        `who_can_on` settles that. `options["contextualTuples"]`
        adds relation tuples for this call. `now` is the instant of this call in milliseconds UTC; it wins over the instant of the context. With neither, a grant with a validity window fails closed.
        """
        ...
    def who_can_on(
        self,
        context: Context,
        permission: str,
        resource: Mapping[str, Any],
        now: Optional[int] = None,
        options: Optional[Mapping[str, Any]] = None,
    ) -> JsonObject:
        """Who holds `permission` on `resource`, and how.

        `options["contextualTuples"]` adds relation tuples for this call. `now` is the instant of this call in milliseconds UTC; it wins over the instant of the context. With neither, a grant with a validity window fails closed.
        """
        ...
    def access_of(
        self,
        context: Context,
        resource: Mapping[str, Any],
        now: Optional[int] = None,
        options: Optional[Mapping[str, Any]] = None,
    ) -> List[JsonObject]:
        """What each party can do on `resource`: a list of `{"subject": ..., "permissions": [...]}`.

        `options["contextualTuples"]` adds relation tuples for this call. `now` is the instant of this call in milliseconds UTC; it wins over the instant of the context. With neither, a grant with a validity window fails closed.
        """
        ...
    def check_for(
        self,
        context: Context,
        subject_ref: Mapping[str, Any],
        permission: str,
        resource: Mapping[str, Any],
        subjects: Sequence[Mapping[str, Any]],
        now: Optional[int] = None,
        options: Optional[Mapping[str, Any]] = None,
    ) -> JsonObject:
        """The decision for a named party, `subject_ref`, on `resource`.

        `subjects` are the full subjects the caller knows; a `subject_ref` that is not among them raises
        `StrigError` (`UNKNOWN_SUBJECT`). `now` is the instant of this call in milliseconds UTC; it wins over the instant of the context. With neither, a grant with a validity window fails closed.
        """
        ...

class Exclusive:
    """In-memory exclusive ownership of resources, with priority and preemption.

    A holder takes a lease on a resource for a time. `acquire` and `renew` check the permissions
    (`hold`, and `preempt` to take a lease from a lower priority) at the `now` of the call; `release`
    checks nothing, since giving a resource up is always safe, so `holder` must come from the server's
    own identity, never from a client. Revoking a grant does not drop a lease that exists; it stops its
    renewal. `options` is `{"maxTtlMs": int, "permissions": {"hold": str, "preempt": str}}`. The
    leases live in this process only. `now` is in milliseconds UTC; a bad one raises `StrigError`
    (`INVALID_ARGUMENT`), and the system clock is used only when it is omitted.

    Example:
        >>> import strig
        >>> lock = strig.Exclusive({"maxTtlMs": 60_000})
        >>> lock.holder({"kind": "doc", "id": "d1"}, now=1_760_000_000_000) is None
        True
    """
    def __init__(self, options: Optional[Mapping[str, Any]] = None) -> None: ...
    def validate(self, engine: Engine) -> None:
        """Checks that the catalog of `engine` declares both permissions; raises `EXCLUSIVE_UNKNOWN_PERMISSION` otherwise.
        """
        ...
    def acquire(
        self,
        engine: Engine,
        context: Context,
        subject: Mapping[str, Any],
        resource: Mapping[str, Any],
        terms: Mapping[str, Any],
        now: Optional[int] = None,
    ) -> JsonObject:
        """Takes the lease of `resource` for `subject`, or says why not.

        `terms` is `{"priority": int, "ttlMs": int}`. The outcome is `"granted"`, `"preempted"` (with the
        `previous` lease, to warn its holder) or `"busy"` (with the current `holder`). A subject without
        the hold permission at `now` raises `StrigError` (`EXCLUSIVE_DENIED`).
        """
        ...
    def holder(self, resource: Mapping[str, Any], now: Optional[int] = None) -> Optional[JsonObject]:
        """The lease on `resource` at `now`, or `None` when it is free or has expired."""
        ...
    def release(
        self, resource: Mapping[str, Any], holder: Mapping[str, Any], now: Optional[int] = None
    ) -> JsonObject:
        """Gives the lease back and returns it. `holder` is the `{"kind", "id"}` of whoever holds it."""
        ...
    def renew(
        self,
        engine: Engine,
        context: Context,
        subject: Mapping[str, Any],
        resource: Mapping[str, Any],
        ttl_ms: int,
        now: Optional[int] = None,
    ) -> JsonObject:
        """Extends the lease of `subject` to `now + ttl_ms`, keeping its priority.

        Raises `StrigError` (`EXCLUSIVE_DENIED`) when the hold permission no longer holds at `now`.
        """
        ...
    def expire(self, now: Optional[int] = None) -> List[JsonObject]:
        """Removes the leases that ran out at `now` and returns them."""
        ...

def audit_estimate(level: str, records: int) -> float:
    """Estimated bytes of `records` audit records at `level`.

    `level` is `"minimal"`, `"standard"`, `"detailed"` or `"forensic"`. A fractional `records` rounds
    down and a negative counts as 0; a `level` that does not exist raises `StrigError`.
    """
    ...
def verify_audit_chain(records: Sequence[Mapping[str, Any]], anchors: Optional[Mapping[str, Any]] = None) -> JsonObject:
    """Checks `forensic` audit records, in the order they were written, against anchors known from outside.

    `anchors` is `{"start": hash, "head": hash}`: `start` is the hash the first record continues,
    `head` the published head the last record must carry; leave out what you do not have. It never
    raises for a bad chain. It returns `{"ok": True, "head": ...}`, or `{"ok": False, "code": ...,
    "index": ..., "message": ...}` with `code` one of `TAMPERED`, `BROKEN`, `UNCHAINED`,
    `ANCHOR_MISMATCH` and `HEAD_MISMATCH`. Records of the wrong shape raise `StrigError`.
    """
    ...
def dsl_compile(text: str, options: Optional[Mapping[str, Any]] = None) -> JsonObject:
    """Compiles policy text to the canonical policy document. Returns the `{"ok", "value"}` envelope that `strig.dsl` opens; prefer the `strig.dsl` function, which raises `DslError`. `options` is `{"file": name}`, the name used in diagnostics.
    """
    ...
def dsl_print(policy: Mapping[str, Any], language: str) -> JsonObject:
    """Writes a policy document as text in `language` (`"blocks"`, `"rules"` or `"actors"`). Returns the `{"ok", "value"}` envelope that `strig.dsl` opens; prefer the `strig.dsl` function, which raises `DslError`.
    """
    ...
def dsl_convert(text: str, language: str) -> JsonObject:
    """Reads text in whatever syntax it declares and writes it in `language`. Returns the `{"ok", "value"}` envelope that `strig.dsl` opens; prefer the `strig.dsl` function, which raises `DslError`.
    """
    ...
def dsl_format(text: str, options: Optional[Mapping[str, Any]] = None) -> JsonObject:
    """Rewrites policy text in the canonical layout of its syntax, comments kept. Returns the `{"ok", "value"}` envelope that `strig.dsl` opens; prefer the `strig.dsl` function, which raises `DslError`.
    """
    ...
def dsl_is_formatted(text: str, options: Optional[Mapping[str, Any]] = None) -> JsonObject:
    """Whether policy text is already in the canonical layout. Returns the `{"ok", "value"}` envelope that `strig.dsl` opens; prefer the `strig.dsl` function, which raises `DslError`.
    """
    ...
def dsl_load_project(sources: Sequence[Mapping[str, str]]) -> JsonObject:
    """Merges sources (`{"path", "text"}`), each in its own syntax, into one policy. Returns the `{"ok", "value"}` envelope that `strig.dsl` opens; prefer the `strig.dsl` function, which raises `DslError`.
    """
    ...
def dsl_load_project_dir(dir: str) -> JsonObject:
    """Reads every `.strig` file of a directory as a project. Returns the `{"ok", "value"}` envelope that `strig.dsl` opens; prefer the `strig.dsl` function, which raises `DslError`. A `.strig` that is a link is refused with `DSL_IO`.
    """
    ...
def dsl_run_tests(policy: Mapping[str, Any], tests: Sequence[Any]) -> JsonObject:
    """Runs test files against a policy, without IO. Returns the `{"ok", "value"}` envelope that `strig.dsl` opens; prefer the `strig.dsl` function, which raises `DslError`.
    """
    ...
