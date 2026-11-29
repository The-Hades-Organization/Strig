//! Python binding for Strig: a native extension over the same core as the JavaScript binding.
//!
//! Every argument crosses as JSON (`serde_json::Value`), so the spec, the requests and the results
//! are the ones of the Rust and JavaScript APIs. Field names stay camelCase, as in JavaScript;
//! method names are snake_case. A failure raises `strig.StrigError` with the same stable `code` as
//! the JavaScript `error.code`. The GIL is held for the whole call: a callback runs on the thread
//! that is deciding, and the core's re-entry guard refuses a call made from inside one.

#![allow(
    clippy::too_many_arguments,
    reason = "each method mirrors the JavaScript signature, one argument per parameter"
)]

use std::sync::Arc;

use pyo3::prelude::*;
use pyo3::types::{PyBool, PyDict, PyFloat, PyInt, PyList, PyString, PyTuple};
use serde_json::{Map, Number, Value};
use strig_node::{
    AuditPolicy, BindingError, ContextData, EngineHandle, ExclusiveHandle, HostCallbacks, HostFn, clock_ms, now_arg,
};

fn raise(py: Python<'_>, code: &str, message: &str, diagnostics: Option<Value>) -> PyErr {
    let built = (|| -> PyResult<PyErr> {
        let errors = py.import("strig.errors")?;
        let class = match diagnostics {
            Some(_) => errors.getattr("DslError")?,
            None => errors.getattr("StrigError")?,
        };
        let instance = match diagnostics {
            Some(list) => class.call1((code, message, to_py(py, &list)?))?,
            None => class.call1((code, message))?,
        };
        Ok(PyErr::from_value(instance))
    })();
    built.unwrap_or_else(|e| e)
}

fn fail(py: Python<'_>, error: BindingError) -> PyErr {
    raise(py, error.code, &error.message, None)
}

fn invalid(py: Python<'_>, what: &str, cause: &str) -> PyErr {
    fail(py, BindingError::invalid_argument(what, cause))
}

/// A Python value as JSON. What is not JSON (`nan`, `inf`, a function, a set, a non-text key) is
/// `INVALID_ARGUMENT`; nothing is coerced.
fn from_py(value: &Bound<'_, PyAny>) -> Result<Value, String> {
    from_py_at(value, 0)
}

/// How deep a Python value may nest, the bound `serde_json` applies to text. A list that contains itself, or a
/// structure hundreds of thousands of levels deep, is refused instead of overflowing the native stack.
const MAX_DEPTH: usize = 128;

fn from_py_at(value: &Bound<'_, PyAny>, depth: usize) -> Result<Value, String> {
    if depth > MAX_DEPTH {
        return Err("Exceeded maximum JSON nesting depth".to_string());
    }
    if value.is_none() {
        return Ok(Value::Null);
    }
    if let Ok(flag) = value.cast::<PyBool>() {
        return Ok(Value::Bool(flag.is_true()));
    }
    if value.is_instance_of::<PyInt>() {
        if let Ok(n) = value.extract::<i64>() {
            return Ok(Value::from(n));
        }
        if let Ok(n) = value.extract::<u64>() {
            return Ok(Value::from(n));
        }
        return Err("integer out of range".to_string());
    }
    if value.is_instance_of::<PyFloat>() {
        let f = value.extract::<f64>().map_err(|e| e.to_string())?;
        return Number::from_f64(f)
            .map(Value::Number)
            .ok_or_else(|| "a non-finite number is not JSON".to_string());
    }
    if let Ok(text) = value.cast::<PyString>() {
        return text.extract::<String>().map(Value::String).map_err(|e| e.to_string());
    }
    if let Ok(list) = value.cast::<PyList>() {
        return list
            .iter()
            .map(|item| from_py_at(&item, depth + 1))
            .collect::<Result<Vec<_>, _>>()
            .map(Value::Array);
    }
    if let Ok(tuple) = value.cast::<PyTuple>() {
        return tuple
            .iter()
            .map(|item| from_py_at(&item, depth + 1))
            .collect::<Result<Vec<_>, _>>()
            .map(Value::Array);
    }
    if let Ok(dict) = value.cast::<PyDict>() {
        let mut map = Map::new();
        for (key, item) in dict.iter() {
            let key = key
                .cast::<PyString>()
                .map_err(|_| "an object key must be text".to_string())?
                .extract::<String>()
                .map_err(|e| e.to_string())?;
            map.insert(key, from_py_at(&item, depth + 1)?);
        }
        return Ok(Value::Object(map));
    }
    Err(format!(
        "{} is not JSON",
        value.get_type().name().map_err(|e| e.to_string())?
    ))
}

fn to_py<'py>(py: Python<'py>, value: &Value) -> PyResult<Bound<'py, PyAny>> {
    Ok(match value {
        Value::Null => py.None().into_bound(py),
        Value::Bool(b) => PyBool::new(py, *b).to_owned().into_any(),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                i.into_pyobject(py)?.into_any()
            } else if let Some(u) = n.as_u64() {
                u.into_pyobject(py)?.into_any()
            } else {
                n.as_f64().unwrap_or(f64::NAN).into_pyobject(py)?.into_any()
            }
        }
        Value::String(s) => PyString::new(py, s).into_any(),
        Value::Array(items) => {
            let list = PyList::empty(py);
            for item in items {
                list.append(to_py(py, item)?)?;
            }
            list.into_any()
        }
        Value::Object(map) => {
            let dict = PyDict::new(py);
            for (key, item) in map {
                dict.set_item(key, to_py(py, item)?)?;
            }
            dict.into_any()
        }
    })
}

fn json(py: Python<'_>, what: &str, value: &Bound<'_, PyAny>) -> PyResult<Value> {
    from_py(value).map_err(|cause| invalid(py, what, &cause))
}

fn optional(py: Python<'_>, what: &str, value: Option<&Bound<'_, PyAny>>) -> PyResult<Option<Value>> {
    match value {
        None => Ok(None),
        Some(v) => match json(py, what, v)? {
            Value::Null => Ok(None),
            other => Ok(Some(other)),
        },
    }
}

fn now_of(py: Python<'_>, now: Option<&Bound<'_, PyAny>>) -> PyResult<Option<u64>> {
    now_arg(optional(py, "now", now)?).map_err(|e| fail(py, e))
}

fn instant(py: Python<'_>, now: Option<&Bound<'_, PyAny>>) -> PyResult<u64> {
    match now_of(py, now)? {
        Some(ms) => Ok(ms),
        None => system_clock(py),
    }
}

fn system_clock(py: Python<'_>) -> PyResult<u64> {
    clock_ms(std::time::SystemTime::now()).map_err(|e| fail(py, e))
}

fn text(py: Python<'_>, what: &str, value: &Bound<'_, PyAny>) -> PyResult<String> {
    match json(py, what, value)? {
        Value::String(s) => Ok(s),
        _ => Err(invalid(py, what, "expected text")),
    }
}

fn out<'py>(py: Python<'py>, value: &Value) -> PyResult<Bound<'py, PyAny>> {
    to_py(py, value)
}

/// What the Python exception said, for the message the engine records.
fn describe(py: Python<'_>, error: &PyErr) -> String {
    let message = error.value(py).str().map(|s| s.to_string()).unwrap_or_default();
    if message.is_empty() {
        error.get_type(py).name().map(|n| n.to_string()).unwrap_or_default()
    } else {
        message
    }
}

/// A Python callable the engine calls back. It only runs while a call of the host is on the
/// stack, on the thread that is deciding, so it re-attaches to the interpreter that already holds
/// the GIL.
struct PyFn(Py<PyAny>);

impl HostFn for PyFn {
    fn call(&self, arg: Value) -> Result<Value, String> {
        Python::attach(|py| {
            let argument = to_py(py, &arg).map_err(|e| describe(py, &e))?;
            let answer = self.0.bind(py).call1((argument,)).map_err(|e| describe(py, &e))?;
            from_py(&answer)
        })
    }
}

fn callable(py: Python<'_>, what: &str, value: &Bound<'_, PyAny>) -> PyResult<Arc<dyn HostFn>> {
    if !value.is_callable() {
        return Err(invalid(py, what, "expected a function"));
    }
    Ok(Arc::new(PyFn(value.clone().unbind())))
}

fn mapping<'a, 'py>(py: Python<'_>, what: &str, value: &'a Bound<'py, PyAny>) -> PyResult<&'a Bound<'py, PyDict>> {
    value.cast::<PyDict>().map_err(|_| invalid(py, what, "expected a dict"))
}

/// The grants, relation tuples, environment and instant that decisions read.
///
/// A `Context` is plain state: it decides nothing by itself and is passed to every `Engine` method
/// that decides or lists. Grants and tuples are the JSON of the spec, with camelCase fields. Every
/// argument is checked as it enters: a value that is not valid JSON raises `StrigError`
/// (`INVALID_ARGUMENT`) and a grant or tuple of the wrong shape raises `INVALID_INPUT`.
/// A call made from inside a hook of the engine raises `REENTRANT_CALL`.
///
/// `now` is the instant, in milliseconds UTC, that validity windows are judged at. It persists across
/// calls, so a long-lived context needs `set_now` for every request, or `now` passed to each call.
/// Without any instant, a grant with a validity window fails closed.
///
/// Example:
///     >>> import strig
///     >>> grant = {"id": "g1", "subject": {"kind": "role", "id": "member"},
///     ...          "permission": "project.view", "target": {"kind": "project"}, "effect": "allow"}
///     >>> ctx = strig.Context([grant], now=1_760_000_000_000)
///     >>> len(ctx)
///     1
///     >>> ctx.remove_grant("g1")
///     True
///     >>> ctx.size
///     0
#[pyclass(name = "Context", module = "strig._native")]
struct PyContext {
    inner: ContextData,
}

#[pymethods]
impl PyContext {
    #[new]
    #[pyo3(signature = (grants=None, *, tuples=None, env=None, now=None, limits=None))]
    fn new(
        py: Python<'_>,
        grants: Option<&Bound<'_, PyAny>>,
        tuples: Option<&Bound<'_, PyAny>>,
        env: Option<&Bound<'_, PyAny>>,
        now: Option<&Bound<'_, PyAny>>,
        limits: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Self> {
        let mut init = Map::new();
        for (key, value) in [
            ("grants", grants),
            ("tuples", tuples),
            ("env", env),
            ("now", now),
            ("limits", limits),
        ] {
            if let Some(value) = optional(py, key, value)? {
                init.insert(key.to_string(), value);
            }
        }
        let inner = ContextData::new(Some(Value::Object(init))).map_err(|e| fail(py, e))?;
        Ok(Self { inner })
    }

    /// Replaces every grant of the context.
    ///
    /// A grant of the wrong shape raises `StrigError` (`INVALID_INPUT`) and the previous grants stay.
    fn set_grants(&mut self, py: Python<'_>, grants: &Bound<'_, PyAny>) -> PyResult<()> {
        self.inner
            .set_grants(json(py, "grants", grants)?)
            .map_err(|e| fail(py, e))
    }

    /// Adds a grant, replacing the one that has the same `id`.
    fn add_grant(&mut self, py: Python<'_>, grant: &Bound<'_, PyAny>) -> PyResult<()> {
        self.inner.add_grant(json(py, "grant", grant)?).map_err(|e| fail(py, e))
    }

    /// Removes the grant with this `id`; returns whether there was one.
    fn remove_grant(&mut self, py: Python<'_>, id: &Bound<'_, PyAny>) -> PyResult<bool> {
        self.inner.remove_grant(&text(py, "id", id)?).map_err(|e| fail(py, e))
    }

    /// A copy of the grants, as JSON objects.
    fn grants<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        out(py, &self.inner.grants())
    }

    /// The number of grants (also `len(context)`).
    #[getter]
    fn size(&self) -> usize {
        self.inner.grant_count()
    }

    fn __len__(&self) -> usize {
        self.inner.grant_count()
    }

    /// Adds a relation tuple; returns `False` when it was already there.
    ///
    /// Once a tuple has been added, decisions evaluate relations against the tuples of the context.
    fn add_tuple(&mut self, py: Python<'_>, tuple: &Bound<'_, PyAny>) -> PyResult<bool> {
        self.inner.add_tuple(json(py, "tuple", tuple)?).map_err(|e| fail(py, e))
    }

    /// Removes a relation tuple; returns whether it was there.
    fn remove_tuple(&mut self, py: Python<'_>, tuple: &Bound<'_, PyAny>) -> PyResult<bool> {
        self.inner
            .remove_tuple(json(py, "tuple", tuple)?)
            .map_err(|e| fail(py, e))
    }

    /// Replaces the environment, the attributes that conditions read (`{"ip": "10.0.0.1"}`).
    fn set_env(&mut self, py: Python<'_>, env: &Bound<'_, PyAny>) -> PyResult<()> {
        self.inner.set_env(json(py, "env", env)?).map_err(|e| fail(py, e))
    }

    /// Replaces the grants with those of a capability set the server sent, and returns its subject.
    ///
    /// This is the client side of `Engine.capabilities`: the grants arrive already narrowed to one
    /// subject and one scope, so the decisions made here shape an interface and never replace the
    /// server's own.
    fn load_capabilities<'py>(
        &mut self,
        py: Python<'py>,
        capabilities: &Bound<'_, PyAny>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let subject = self
            .inner
            .load_capabilities(json(py, "capabilities", capabilities)?)
            .map_err(|e| fail(py, e))?;
        out(py, &subject)
    }

    /// Sets the instant, in milliseconds UTC, that validity windows and queries are judged at.
    ///
    /// `None` clears it, and then a grant with a validity window fails closed. A value that is not a
    /// non-negative integer (a negative, a float, text, `nan`) raises `StrigError` (`INVALID_ARGUMENT`)
    /// and the instant stays as it was.
    #[pyo3(signature = (now=None))]
    fn set_now(&mut self, py: Python<'_>, now: Option<&Bound<'_, PyAny>>) -> PyResult<()> {
        let value = optional(py, "now", now)?.unwrap_or(Value::Null);
        self.inner.set_now(value).map_err(|e| fail(py, e))
    }

    /// Sets the ceilings of the reverse queries: `{"maxParties": int, "maxDecisions": int}`.
    ///
    /// A key that is left out keeps its default and `None` restores both defaults. An unknown key raises
    /// `StrigError` (`INVALID_INPUT`).
    #[pyo3(signature = (limits=None))]
    fn set_limits(&mut self, py: Python<'_>, limits: Option<&Bound<'_, PyAny>>) -> PyResult<()> {
        let value = optional(py, "limits", limits)?.unwrap_or(Value::Null);
        self.inner.set_limits(value).map_err(|e| fail(py, e))
    }
}

fn hooks_of(
    py: Python<'_>,
    conditions: Option<&Bound<'_, PyAny>>,
    overrides: Option<&Bound<'_, PyAny>>,
    invariants: Option<&Bound<'_, PyAny>>,
    audit_sink: Option<&Bound<'_, PyAny>>,
    audit_redact: Option<&Bound<'_, PyAny>>,
    on_audit_drop: Option<&Bound<'_, PyAny>>,
    audit_policy: Option<&Bound<'_, PyAny>>,
) -> PyResult<HostCallbacks> {
    let mut host = HostCallbacks::default();
    if let Some(conditions) = conditions.filter(|v| !v.is_none()) {
        for (name, f) in mapping(py, "conditions", conditions)?.iter() {
            let name = text(py, "conditions", &name)?;
            host.condition(name.clone(), callable(py, &format!("conditions.{name}"), &f)?);
        }
    }
    if let Some(overrides) = overrides.filter(|v| !v.is_none()) {
        for rule in overrides.try_iter()? {
            let rule = rule?;
            let rule = mapping(py, "overrides[]", &rule)?;
            let name = match rule.get_item("name")? {
                Some(name) => text(py, "overrides[].name", &name)?,
                None => return Err(invalid(py, "overrides[].name", "expected text")),
            };
            let except = match rule.get_item("except")?.or(rule.get_item("except_")?) {
                Some(list) => match json(py, "overrides[].except", &list)? {
                    Value::Array(items) => items
                        .into_iter()
                        .map(|v| v.as_str().map(str::to_string))
                        .collect::<Option<Vec<_>>>()
                        .ok_or_else(|| invalid(py, "overrides[].except", "expected a list of text"))?,
                    _ => return Err(invalid(py, "overrides[].except", "expected a list of text")),
                },
                None => Vec::new(),
            };
            let evaluate = rule
                .get_item("evaluate")?
                .ok_or_else(|| invalid(py, "overrides[].evaluate", "expected a function"))?;
            host.override_rule(name, except, callable(py, "overrides[].evaluate", &evaluate)?);
        }
    }
    if let Some(invariants) = invariants.filter(|v| !v.is_none()) {
        for (name, f) in mapping(py, "invariants", invariants)?.iter() {
            let name = text(py, "invariants", &name)?;
            host.invariant(name.clone(), callable(py, &format!("invariants.{name}"), &f)?);
        }
    }
    if let Some(sink) = audit_sink.filter(|v| !v.is_none()) {
        host.audit_sink(callable(py, "audit_sink", sink)?);
    }
    if let Some(redact) = audit_redact.filter(|v| !v.is_none()) {
        host.audit_redact(callable(py, "audit_redact", redact)?);
    }
    if let Some(on_drop) = on_audit_drop.filter(|v| !v.is_none()) {
        host.on_audit_drop(callable(py, "on_audit_drop", on_drop)?);
    }
    if let Some(policy) = audit_policy.filter(|v| !v.is_none()) {
        let policy: AuditPolicy = serde_json::from_value(json(py, "audit_policy", policy)?)
            .map_err(|e| fail(py, BindingError::invalid_input("audit_policy", e)))?;
        host.set_audit_policy(policy);
    }
    Ok(host)
}

/// The decision engine: a catalog, its roles, relations and strategy, and the hooks that run in Python.
///
/// `spec` is the JSON spec of the other bindings (`{"catalog": {...}, ...}`), with camelCase fields.
/// The engine holds no grants: each call receives a `Context`. A spec that cannot be read raises
/// `StrigError` (`INVALID_INPUT`). A failed call raises `StrigError` with a stable `code` and is never
/// an allow: `check` answers `True` only when a grant applies and nothing denies.
///
/// The keyword arguments are the hooks. `conditions` maps the `func` name of a `call` condition to a
/// function of the argument list that returns a bool. `overrides` is a list of `{"name", "except",
/// "evaluate"}` rules. `invariants` maps a custom invariant name to a function of the proposal.
/// `audit_sink`, `audit_redact` and `on_audit_drop` receive audit records as dicts, and `audit_policy`
/// is the `AuditPolicy` dict. `policy_version` labels every decision as `policyVersion`, and
/// `policy_hash=True` stamps it with the canonical hash of `spec` as `policyHash`. An exception in a
/// hook never escapes: a condition that raises does not match (a deny grant still applies), an override
/// that raises answers `denied`, an invariant that raises is violated, and a sink that raises applies
/// the failure mode of the audit. Hooks run on the calling
/// thread, and a call made to the engine from inside one raises `REENTRANT_CALL`.
///
/// Methods that decide or list take an optional trailing `now`, the instant in milliseconds UTC for
/// that call. It wins over the instant of the `Context`, and the system clock is never used for it:
/// with neither, a grant with a validity window fails closed. The governance methods (`apply`,
/// `propose`, `elevate` and the rest) read the system clock.
///
/// Example:
///     >>> import strig
///     >>> engine = strig.Engine({"catalog": {
///     ...     "targetKinds": ["project"], "broadTargets": ["org"],
///     ...     "permissions": [{"key": "project.view", "targets": ["project"]},
///     ...                     {"key": "project.edit", "targets": ["project"]}]}})
///     >>> engine.catalog()["permissions"][0]["key"]
///     'project.view'
#[pyclass(name = "Engine", module = "strig._native")]
struct PyEngine {
    inner: EngineHandle,
}

#[pymethods]
impl PyEngine {
    #[new]
    #[pyo3(signature = (spec, *, conditions=None, overrides=None, invariants=None, audit_sink=None, audit_redact=None, on_audit_drop=None, audit_policy=None, policy_version=None, policy_hash=false))]
    #[allow(
        clippy::too_many_arguments,
        reason = "one keyword per hook, as in the JavaScript `hooks`"
    )]
    fn new(
        py: Python<'_>,
        spec: &Bound<'_, PyAny>,
        conditions: Option<&Bound<'_, PyAny>>,
        overrides: Option<&Bound<'_, PyAny>>,
        invariants: Option<&Bound<'_, PyAny>>,
        audit_sink: Option<&Bound<'_, PyAny>>,
        audit_redact: Option<&Bound<'_, PyAny>>,
        on_audit_drop: Option<&Bound<'_, PyAny>>,
        audit_policy: Option<&Bound<'_, PyAny>>,
        policy_version: Option<String>,
        policy_hash: bool,
    ) -> PyResult<Self> {
        let mut host = hooks_of(
            py,
            conditions,
            overrides,
            invariants,
            audit_sink,
            audit_redact,
            on_audit_drop,
            audit_policy,
        )?;
        if let Some(version) = policy_version {
            host.set_policy_version(version);
        }
        host.set_policy_hash(policy_hash);
        let inner = EngineHandle::with_host(json(py, "spec", spec)?, host).map_err(|e| fail(py, e))?;
        Ok(Self { inner })
    }

    /// The decision for a request: its `effect` (`"allow"` or `"deny"`) and the `reason`.
    ///
    /// A request is `{"subject", "permission", "resource"}`; build the resource with `scope_from_string`.
    /// No applicable grant is a deny, and so is a condition or relation that cannot be evaluated. `now` is the instant of this call in milliseconds UTC; it wins over the instant of the context. With neither, a grant with a validity window fails closed.
    #[pyo3(signature = (context, request, now=None))]
    fn decide<'py>(
        &self,
        py: Python<'py>,
        context: &PyContext,
        request: &Bound<'_, PyAny>,
        now: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let decision = self
            .inner
            .decide(&context.inner, json(py, "request", request)?, now_of(py, now)?)
            .map_err(|e| fail(py, e))?;
        out(py, &decision)
    }

    /// Whether the request is allowed.
    ///
    /// The answer is `True` only for an allow. A deny, and anything that cannot be decided, is `False`;
    /// a request that cannot be read raises `StrigError` and is never an allow. `now` is the instant of this call in milliseconds UTC; it wins over the instant of the context. With neither, a grant with a validity window fails closed.
    ///
    /// Example:
    ///     >>> import strig
    ///     >>> engine = strig.Engine({"catalog": {
    ///     ...     "targetKinds": ["project"], "broadTargets": ["org"],
    ///     ...     "permissions": [{"key": "project.view", "targets": ["project"]},
    ///     ...                     {"key": "project.edit", "targets": ["project"]}]}})
    ///     >>> ctx = strig.Context([{"id": "g1", "subject": {"kind": "role", "id": "member"},
    ///     ...                       "permission": "project.view", "target": {"kind": "project"},
    ///     ...                       "effect": "allow"}])
    ///     >>> ana = {"kind": "user", "id": "ana", "roles": [{"role": "member"}]}
    ///     >>> project = strig.scope_from_string("project:p1/org:acme")
    ///     >>> engine.check(ctx, {"subject": ana, "permission": "project.view", "resource": project})
    ///     True
    ///     >>> engine.check(ctx, {"subject": ana, "permission": "project.edit", "resource": project})
    ///     False
    #[pyo3(signature = (context, request, now=None))]
    fn check(
        &self,
        py: Python<'_>,
        context: &PyContext,
        request: &Bound<'_, PyAny>,
        now: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<bool> {
        self.inner
            .check(&context.inner, json(py, "request", request)?, now_of(py, now)?)
            .map_err(|e| fail(py, e))
    }

    /// The decision with its trace: the overrides, the outcome of each grant and the tree of conditions.
    ///
    /// The `decision` key holds what `decide` returns. `now` is the instant of this call in milliseconds UTC; it wins over the instant of the context. With neither, a grant with a validity window fails closed.
    #[pyo3(signature = (context, request, now=None))]
    fn explain<'py>(
        &self,
        py: Python<'py>,
        context: &PyContext,
        request: &Bound<'_, PyAny>,
        now: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let explanation = self
            .inner
            .explain(&context.inner, json(py, "request", request)?, now_of(py, now)?)
            .map_err(|e| fail(py, e))?;
        out(py, &explanation)
    }

    /// The changes that would turn a denial into an allow, or `None` when the request is already allowed.
    ///
    /// Returns `{"remedies": [...]}`, smallest and most specific first. Each remedy is verified by
    /// deciding again on a copy of the context, so none is a guess. `options` bounds the search:
    /// `maxDecisions` caps the verifications and `maxRemedies` the remedies returned (16 by default).
    /// `now` is the instant of this call in milliseconds UTC; it wins over the instant of the context. With neither, a grant with a validity window fails closed.
    #[pyo3(signature = (context, request, now=None, options=None))]
    fn why_not<'py>(
        &self,
        py: Python<'py>,
        context: &PyContext,
        request: &Bound<'_, PyAny>,
        now: Option<&Bound<'_, PyAny>>,
        options: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let remedies = self
            .inner
            .why_not(
                &context.inner,
                json(py, "request", request)?,
                now_of(py, now)?,
                optional(py, "options", options)?,
            )
            .map_err(|e| fail(py, e))?;
        out(py, &remedies)
    }

    /// `check` for every request, against one context and one instant: one bool per request, in order.
    ///
    /// A request that cannot be read raises `StrigError` and none is decided.
    #[pyo3(signature = (context, requests, now=None))]
    fn check_many(
        &self,
        py: Python<'_>,
        context: &PyContext,
        requests: &Bound<'_, PyAny>,
        now: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Vec<bool>> {
        self.inner
            .check_many(&context.inner, json(py, "requests", requests)?, now_of(py, now)?)
            .map_err(|e| fail(py, e))
    }

    /// `explain` for every request, against one context and one instant, in order.
    #[pyo3(signature = (context, requests, now=None))]
    fn explain_many<'py>(
        &self,
        py: Python<'py>,
        context: &PyContext,
        requests: &Bound<'_, PyAny>,
        now: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let all = self
            .inner
            .explain_many(&context.inner, json(py, "requests", requests)?, now_of(py, now)?)
            .map_err(|e| fail(py, e))?;
        out(py, &all)
    }

    /// The grants that may hold for `subject` within `scope`, in one call, to send to a client.
    ///
    /// The result is the capability set that `Context.load_capabilities` reads. It lets an interface
    /// show or hide controls; the server still decides every operation. `now` is the instant of this call in milliseconds UTC; it wins over the instant of the context. With neither, a grant with a validity window fails closed.
    #[pyo3(signature = (context, subject, scope, now=None))]
    fn capabilities<'py>(
        &self,
        py: Python<'py>,
        context: &PyContext,
        subject: &Bound<'_, PyAny>,
        scope: &Bound<'_, PyAny>,
        now: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let set = self
            .inner
            .capabilities(
                &context.inner,
                json(py, "subject", subject)?,
                json(py, "scope", scope)?,
                now_of(py, now)?,
            )
            .map_err(|e| fail(py, e))?;
        out(py, &set)
    }

    /// Checks a grant against the catalog; returns `None`, or raises `StrigError` when it is invalid.
    fn validate_grant(&self, py: Python<'_>, grant: &Bound<'_, PyAny>) -> PyResult<()> {
        self.inner
            .validate_grant(json(py, "grant", grant)?)
            .map_err(|e| fail(py, e))
    }

    /// The catalog of the spec as JSON.
    fn catalog<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        out(py, &self.inner.catalog())
    }

    /// Applies a change to grants through the governance rules and audits the outcome.
    ///
    /// `input` carries the `mutation`, the actor and the grants to change. The change is applied only
    /// if every invariant passes; a refusal comes back in the result with its reason, and a change whose
    /// audit record cannot be written is refused unless the fail mode is `open`. The engine does not
    /// store grants: take the new set from the result. The system clock supplies the instant.
    fn apply<'py>(&self, py: Python<'py>, input: &Bound<'_, PyAny>) -> PyResult<Bound<'py, PyAny>> {
        let result = self
            .inner
            .apply(json(py, "input", input)?, clock_ms(std::time::SystemTime::now()))
            .map_err(|e| fail(py, e))?;
        out(py, &result)
    }

    /// What a change would do to access, before it is applied: who gains, who loses, what cannot be settled.
    fn impact<'py>(&self, py: Python<'py>, input: &Bound<'_, PyAny>) -> PyResult<Bound<'py, PyAny>> {
        let result = self
            .inner
            .impact(json(py, "input", input)?, clock_ms(std::time::SystemTime::now()))
            .map_err(|e| fail(py, e))?;
        out(py, &result)
    }

    /// The impact of a pending request as it was proposed and as it would be now, for the approver.
    fn review_impact<'py>(&self, py: Python<'py>, input: &Bound<'_, PyAny>) -> PyResult<Bound<'py, PyAny>> {
        let result = self
            .inner
            .review_impact(json(py, "input", input)?, clock_ms(std::time::SystemTime::now()))
            .map_err(|e| fail(py, e))?;
        out(py, &result)
    }

    /// Applies the change at once, or returns it as a pending request when its kind needs approval.
    ///
    /// Nothing is stored; keep the returned request.
    fn propose<'py>(&self, py: Python<'py>, input: &Bound<'_, PyAny>) -> PyResult<Bound<'py, PyAny>> {
        let result = self
            .inner
            .propose(json(py, "input", input)?, clock_ms(std::time::SystemTime::now()))
            .map_err(|e| fail(py, e))?;
        out(py, &result)
    }

    /// Approves or refuses a pending request.
    ///
    /// The author of a request never decides their own, and an approval judges the change again over
    /// the current grants.
    fn resolve<'py>(&self, py: Python<'py>, input: &Bound<'_, PyAny>) -> PyResult<Bound<'py, PyAny>> {
        let result = self
            .inner
            .resolve(json(py, "input", input)?, clock_ms(std::time::SystemTime::now()))
            .map_err(|e| fail(py, e))?;
        out(py, &result)
    }

    /// Requests, approves, refuses, revokes or reviews a temporary elevation, break-glass included.
    ///
    /// Nothing is stored; keep the returned state.
    fn elevate<'py>(&self, py: Python<'py>, input: &Bound<'_, PyAny>) -> PyResult<Bound<'py, PyAny>> {
        let result = self
            .inner
            .elevate(json(py, "input", input)?, clock_ms(std::time::SystemTime::now()))
            .map_err(|e| fail(py, e))?;
        out(py, &result)
    }

    /// Opens, decides, closes or reports an access recertification campaign. Nothing is stored.
    fn recertify<'py>(&self, py: Python<'py>, input: &Bound<'_, PyAny>) -> PyResult<Bound<'py, PyAny>> {
        let result = self
            .inner
            .recertify(json(py, "input", input)?, clock_ms(std::time::SystemTime::now()))
            .map_err(|e| fail(py, e))?;
        out(py, &result)
    }

    /// Closes the pending requests whose expiry has come and returns them.
    fn expire<'py>(&self, py: Python<'py>, input: &Bound<'_, PyAny>) -> PyResult<Bound<'py, PyAny>> {
        let result = self
            .inner
            .expire(json(py, "input", input)?, clock_ms(std::time::SystemTime::now()))
            .map_err(|e| fail(py, e))?;
        out(py, &result)
    }

    /// Tries now to write the audit records waiting in the retry queue; returns the counters of the queue.
    fn flush_audit<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let stats = self
            .inner
            .flush_audit(clock_ms(std::time::SystemTime::now()))
            .map_err(|e| fail(py, e))?;
        out(py, &stats)
    }

    /// The counters of the audit retry queue: `pending`, `writtenLate`, `dropped`, `failures` and `nextRetryAt`.
    fn audit_stats<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        out(py, &self.inner.audit_stats())
    }

    /// The changes of a template as plain data, with no link to the template; nothing is applied.
    fn materialize<'py>(&self, py: Python<'py>, input: &Bound<'_, PyAny>) -> PyResult<Bound<'py, PyAny>> {
        let result = self
            .inner
            .materialize(json(py, "input", input)?)
            .map_err(|e| fail(py, e))?;
        out(py, &result)
    }

    /// Materializes a template and applies its changes through the governance, in `depends_on` order.
    fn apply_template<'py>(&self, py: Python<'py>, input: &Bound<'_, PyAny>) -> PyResult<Bound<'py, PyAny>> {
        let result = self
            .inner
            .apply_template(json(py, "input", input)?, clock_ms(std::time::SystemTime::now()))
            .map_err(|e| fail(py, e))?;
        out(py, &result)
    }

    /// The filter of the resources of one `kind` that `subject` holds `permission` on.
    ///
    /// The result has the filter (`expr`, `shape`), whether it is `exact`, what stayed `residual` and
    /// the `warnings`. With `options["resources"]`, `ids` holds the allowed ids among them; without,
    /// it is `None`. `options["layout"]` names the path steps from `kind` to the widest.
    /// `now` is the instant of this call in milliseconds UTC; it wins over the instant of the context. With neither, a grant with a validity window fails closed.
    #[pyo3(signature = (context, subject, permission, kind, options=None, now=None))]
    fn list<'py>(
        &self,
        py: Python<'py>,
        context: &PyContext,
        subject: &Bound<'_, PyAny>,
        permission: &Bound<'_, PyAny>,
        kind: &Bound<'_, PyAny>,
        options: Option<&Bound<'_, PyAny>>,
        now: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let result = self
            .inner
            .list(
                &context.inner,
                json(py, "subject", subject)?,
                &text(py, "permission", permission)?,
                &text(py, "kind", kind)?,
                optional(py, "options", options)?,
                now_of(py, now)?,
            )
            .map_err(|e| fail(py, e))?;
        out(py, &result)
    }

    /// The parties that an allow grant of `permission`, or of a permission that implies it, names, anywhere.
    ///
    /// Each party is `{"type", "id"}` (a role, a user, a principal). Without a resource nothing is
    /// evaluated, so a deny, an override or a condition can still keep a party out of a given resource;
    /// `who_can_on` settles that. `options["contextualTuples"]`
    /// adds relation tuples for this call. `now` is the instant of this call in milliseconds UTC; it wins over the instant of the context. With neither, a grant with a validity window fails closed.
    #[pyo3(signature = (context, permission, now=None, options=None))]
    fn who_can<'py>(
        &self,
        py: Python<'py>,
        context: &PyContext,
        permission: &Bound<'_, PyAny>,
        now: Option<&Bound<'_, PyAny>>,
        options: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let result = self
            .inner
            .who_can(
                &context.inner,
                &text(py, "permission", permission)?,
                now_of(py, now)?,
                optional(py, "options", options)?,
            )
            .map_err(|e| fail(py, e))?;
        out(py, &result)
    }

    /// Who holds `permission` on `resource`, and how.
    ///
    /// `options["contextualTuples"]` adds relation tuples for this call. `now` is the instant of this call in milliseconds UTC; it wins over the instant of the context. With neither, a grant with a validity window fails closed.
    #[pyo3(signature = (context, permission, resource, now=None, options=None))]
    fn who_can_on<'py>(
        &self,
        py: Python<'py>,
        context: &PyContext,
        permission: &Bound<'_, PyAny>,
        resource: &Bound<'_, PyAny>,
        now: Option<&Bound<'_, PyAny>>,
        options: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let result = self
            .inner
            .who_can_on(
                &context.inner,
                &text(py, "permission", permission)?,
                json(py, "resource", resource)?,
                now_of(py, now)?,
                optional(py, "options", options)?,
            )
            .map_err(|e| fail(py, e))?;
        out(py, &result)
    }

    /// What each party can do on `resource`: a list of `{"subject": ..., "permissions": [...]}`.
    ///
    /// `options["contextualTuples"]` adds relation tuples for this call. `now` is the instant of this call in milliseconds UTC; it wins over the instant of the context. With neither, a grant with a validity window fails closed.
    #[pyo3(signature = (context, resource, now=None, options=None))]
    fn access_of<'py>(
        &self,
        py: Python<'py>,
        context: &PyContext,
        resource: &Bound<'_, PyAny>,
        now: Option<&Bound<'_, PyAny>>,
        options: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let result = self
            .inner
            .access_of(
                &context.inner,
                json(py, "resource", resource)?,
                now_of(py, now)?,
                optional(py, "options", options)?,
            )
            .map_err(|e| fail(py, e))?;
        out(py, &result)
    }

    /// The decision for a named party, `subject_ref`, on `resource`.
    ///
    /// `subjects` are the full subjects the caller knows; a `subject_ref` that is not among them raises
    /// `StrigError` (`UNKNOWN_SUBJECT`). `now` is the instant of this call in milliseconds UTC; it wins over the instant of the context. With neither, a grant with a validity window fails closed.
    #[pyo3(signature = (context, subject_ref, permission, resource, subjects, now=None, options=None))]
    fn check_for<'py>(
        &self,
        py: Python<'py>,
        context: &PyContext,
        subject_ref: &Bound<'_, PyAny>,
        permission: &Bound<'_, PyAny>,
        resource: &Bound<'_, PyAny>,
        subjects: &Bound<'_, PyAny>,
        now: Option<&Bound<'_, PyAny>>,
        options: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let result = self
            .inner
            .check_for(
                &context.inner,
                json(py, "subject_ref", subject_ref)?,
                &text(py, "permission", permission)?,
                json(py, "resource", resource)?,
                json(py, "subjects", subjects)?,
                now_of(py, now)?,
                optional(py, "options", options)?,
            )
            .map_err(|e| fail(py, e))?;
        out(py, &result)
    }
}

/// In-memory exclusive ownership of resources, with priority and preemption.
///
/// A holder takes a lease on a resource for a time. `acquire` and `renew` check the permissions
/// (`hold`, and `preempt` to take a lease from a lower priority) at the `now` of the call; `release`
/// checks nothing, since giving a resource up is always safe, so `holder` must come from the server's
/// own identity, never from a client. Revoking a grant does not drop a lease that exists; it stops its
/// renewal. `options` is `{"maxTtlMs": int, "permissions": {"hold": str, "preempt": str}}`. The
/// leases live in this process only. `now` is in milliseconds UTC; a bad one raises `StrigError`
/// (`INVALID_ARGUMENT`), and the system clock is used only when it is omitted.
///
/// Example:
///     >>> import strig
///     >>> lock = strig.Exclusive({"maxTtlMs": 60_000})
///     >>> lock.holder({"kind": "doc", "id": "d1"}, now=1_760_000_000_000) is None
///     True
#[pyclass(name = "Exclusive", module = "strig._native")]
struct PyExclusive {
    inner: ExclusiveHandle,
}

#[pymethods]
impl PyExclusive {
    #[new]
    #[pyo3(signature = (options=None))]
    fn new(py: Python<'_>, options: Option<&Bound<'_, PyAny>>) -> PyResult<Self> {
        let inner = ExclusiveHandle::new(optional(py, "options", options)?).map_err(|e| fail(py, e))?;
        Ok(Self { inner })
    }

    /// Checks that the catalog of `engine` declares both permissions; raises `EXCLUSIVE_UNKNOWN_PERMISSION` otherwise.
    fn validate(&self, py: Python<'_>, engine: &PyEngine) -> PyResult<()> {
        self.inner.validate(&engine.inner).map_err(|e| fail(py, e))
    }

    /// Takes the lease of `resource` for `subject`, or says why not.
    ///
    /// `terms` is `{"priority": int, "ttlMs": int}`. The outcome is `"granted"`, `"preempted"` (with the
    /// `previous` lease, to warn its holder) or `"busy"` (with the current `holder`). A subject without
    /// the hold permission at `now` raises `StrigError` (`EXCLUSIVE_DENIED`).
    #[pyo3(signature = (engine, context, subject, resource, terms, now=None))]
    fn acquire<'py>(
        &mut self,
        py: Python<'py>,
        engine: &PyEngine,
        context: &PyContext,
        subject: &Bound<'_, PyAny>,
        resource: &Bound<'_, PyAny>,
        terms: &Bound<'_, PyAny>,
        now: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let now = instant(py, now)?;
        let result = self
            .inner
            .acquire(
                &engine.inner,
                &context.inner,
                json(py, "subject", subject)?,
                json(py, "resource", resource)?,
                json(py, "terms", terms)?,
                now,
            )
            .map_err(|e| fail(py, e))?;
        out(py, &result)
    }

    /// The lease on `resource` at `now`, or `None` when it is free or has expired.
    #[pyo3(signature = (resource, now=None))]
    fn holder<'py>(
        &self,
        py: Python<'py>,
        resource: &Bound<'_, PyAny>,
        now: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let result = self
            .inner
            .holder(json(py, "resource", resource)?, instant(py, now)?)
            .map_err(|e| fail(py, e))?;
        out(py, &result)
    }

    /// Gives the lease back and returns it. `holder` is the `{"kind", "id"}` of whoever holds it.
    #[pyo3(signature = (resource, holder, now=None))]
    fn release<'py>(
        &mut self,
        py: Python<'py>,
        resource: &Bound<'_, PyAny>,
        holder: &Bound<'_, PyAny>,
        now: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let result = self
            .inner
            .release(
                json(py, "resource", resource)?,
                json(py, "holder", holder)?,
                instant(py, now)?,
            )
            .map_err(|e| fail(py, e))?;
        out(py, &result)
    }

    /// Extends the lease of `subject` to `now + ttl_ms`, keeping its priority.
    ///
    /// Raises `StrigError` (`EXCLUSIVE_DENIED`) when the hold permission no longer holds at `now`.
    #[pyo3(signature = (engine, context, subject, resource, ttl_ms, now=None))]
    fn renew<'py>(
        &mut self,
        py: Python<'py>,
        engine: &PyEngine,
        context: &PyContext,
        subject: &Bound<'_, PyAny>,
        resource: &Bound<'_, PyAny>,
        ttl_ms: &Bound<'_, PyAny>,
        now: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let ttl = strig_node::exclusive::ttl(&json(py, "ttl_ms", ttl_ms)?).map_err(|e| fail(py, e))?;
        let now = instant(py, now)?;
        let result = self
            .inner
            .renew(
                &engine.inner,
                &context.inner,
                json(py, "subject", subject)?,
                json(py, "resource", resource)?,
                ttl,
                now,
            )
            .map_err(|e| fail(py, e))?;
        out(py, &result)
    }

    /// Removes the leases that ran out at `now` and returns them.
    #[pyo3(signature = (now=None))]
    fn expire<'py>(&mut self, py: Python<'py>, now: Option<&Bound<'_, PyAny>>) -> PyResult<Bound<'py, PyAny>> {
        let result = self.inner.expire(instant(py, now)?).map_err(|e| fail(py, e))?;
        out(py, &result)
    }
}

/// Estimated bytes of `records` audit records at `level`.
///
/// `level` is `"minimal"`, `"standard"`, `"detailed"` or `"forensic"`. A fractional `records` rounds
/// down and a negative counts as 0; a `level` that does not exist raises `StrigError`.
#[pyfunction]
fn audit_estimate(py: Python<'_>, level: &Bound<'_, PyAny>, records: &Bound<'_, PyAny>) -> PyResult<f64> {
    strig_node::audit_estimate(json(py, "level", level)?, json(py, "records", records)?).map_err(|e| fail(py, e))
}

/// Checks `forensic` audit records, in the order they were written, against anchors known from outside.
///
/// `anchors` is `{"start": hash, "head": hash}`: `start` is the hash the first record continues,
/// `head` the published head the last record must carry; leave out what you do not have. It never
/// raises for a bad chain. It returns `{"ok": True, "head": ...}`, or `{"ok": False, "code": ...,
/// "index": ..., "message": ...}` with `code` one of `TAMPERED`, `BROKEN`, `UNCHAINED`,
/// `ANCHOR_MISMATCH` and `HEAD_MISMATCH`. Records of the wrong shape raise `StrigError`.
#[pyfunction]
#[pyo3(signature = (records, anchors=None))]
fn verify_audit_chain<'py>(
    py: Python<'py>,
    records: &Bound<'_, PyAny>,
    anchors: Option<&Bound<'_, PyAny>>,
) -> PyResult<Bound<'py, PyAny>> {
    let result = strig_node::verify_audit_chain(json(py, "records", records)?, optional(py, "anchors", anchors)?)
        .map_err(|e| fail(py, e))?;
    out(py, &result)
}

/// The policy-language functions return the `{ ok, value }` envelope; `strig.dsl` opens it and
/// raises `DslError`.
fn dsl_arg(value: &Bound<'_, PyAny>) -> Result<Value, strig_node::dsl::DslFailure> {
    from_py(value).map_err(|cause| BindingError::invalid_argument("argument", cause).into())
}

fn envelope<'py, T: Into<Value>>(
    py: Python<'py>,
    result: Result<T, strig_node::dsl::DslFailure>,
) -> PyResult<Bound<'py, PyAny>> {
    out(py, &strig_node::dsl::envelope(result))
}

/// Compiles policy text to the canonical policy document. Returns the `{"ok", "value"}` envelope that `strig.dsl` opens; prefer the `strig.dsl` function, which raises `DslError`. `options` is `{"file": name}`, the name used in diagnostics.
#[pyfunction]
#[pyo3(signature = (text, options=None))]
fn dsl_compile<'py>(
    py: Python<'py>,
    text: &Bound<'_, PyAny>,
    options: Option<&Bound<'_, PyAny>>,
) -> PyResult<Bound<'py, PyAny>> {
    envelope(
        py,
        (|| {
            let options = options.map(|o| dsl_arg(o)).transpose()?;
            strig_node::dsl::compile(&dsl_arg(text)?, options.as_ref())
        })(),
    )
}

/// Writes a policy document as text in `language` (`"blocks"`, `"rules"` or `"actors"`). Returns the `{"ok", "value"}` envelope that `strig.dsl` opens; prefer the `strig.dsl` function, which raises `DslError`.
#[pyfunction]
fn dsl_print<'py>(
    py: Python<'py>,
    policy: &Bound<'_, PyAny>,
    language: &Bound<'_, PyAny>,
) -> PyResult<Bound<'py, PyAny>> {
    envelope(
        py,
        (|| strig_node::dsl::print(&dsl_arg(policy)?, &dsl_arg(language)?))(),
    )
}

/// Reads text in whatever syntax it declares and writes it in `language`. Returns the `{"ok", "value"}` envelope that `strig.dsl` opens; prefer the `strig.dsl` function, which raises `DslError`.
#[pyfunction]
fn dsl_convert<'py>(
    py: Python<'py>,
    text: &Bound<'_, PyAny>,
    language: &Bound<'_, PyAny>,
) -> PyResult<Bound<'py, PyAny>> {
    envelope(
        py,
        (|| strig_node::dsl::convert(&dsl_arg(text)?, &dsl_arg(language)?))(),
    )
}

/// Rewrites policy text in the canonical layout of its syntax, comments kept. Returns the `{"ok", "value"}` envelope that `strig.dsl` opens; prefer the `strig.dsl` function, which raises `DslError`.
#[pyfunction]
#[pyo3(signature = (text, options=None))]
fn dsl_format<'py>(
    py: Python<'py>,
    text: &Bound<'_, PyAny>,
    options: Option<&Bound<'_, PyAny>>,
) -> PyResult<Bound<'py, PyAny>> {
    envelope(
        py,
        (|| {
            let options = options.map(|o| dsl_arg(o)).transpose()?;
            strig_node::dsl::format(&dsl_arg(text)?, options.as_ref())
        })(),
    )
}

/// Whether policy text is already in the canonical layout. Returns the `{"ok", "value"}` envelope that `strig.dsl` opens; prefer the `strig.dsl` function, which raises `DslError`.
#[pyfunction]
#[pyo3(signature = (text, options=None))]
fn dsl_is_formatted<'py>(
    py: Python<'py>,
    text: &Bound<'_, PyAny>,
    options: Option<&Bound<'_, PyAny>>,
) -> PyResult<Bound<'py, PyAny>> {
    envelope(
        py,
        (|| {
            let options = options.map(|o| dsl_arg(o)).transpose()?;
            strig_node::dsl::is_formatted(&dsl_arg(text)?, options.as_ref())
        })(),
    )
}

/// Merges sources (`{"path", "text"}`), each in its own syntax, into one policy. Returns the `{"ok", "value"}` envelope that `strig.dsl` opens; prefer the `strig.dsl` function, which raises `DslError`.
#[pyfunction]
fn dsl_load_project<'py>(py: Python<'py>, sources: &Bound<'_, PyAny>) -> PyResult<Bound<'py, PyAny>> {
    envelope(py, (|| strig_node::dsl::load_project(&dsl_arg(sources)?))())
}

/// Reads every `.strig` file of a directory as a project. Returns the `{"ok", "value"}` envelope that `strig.dsl` opens; prefer the `strig.dsl` function, which raises `DslError`. A `.strig` that is a link is refused with `DSL_IO`.
#[pyfunction]
fn dsl_load_project_dir<'py>(py: Python<'py>, dir: &Bound<'_, PyAny>) -> PyResult<Bound<'py, PyAny>> {
    envelope(py, (|| strig_node::dsl::load_project_dir(&dsl_arg(dir)?))())
}

/// Runs test files against a policy, without IO. Returns the `{"ok", "value"}` envelope that `strig.dsl` opens; prefer the `strig.dsl` function, which raises `DslError`.
#[pyfunction]
fn dsl_run_tests<'py>(
    py: Python<'py>,
    policy: &Bound<'_, PyAny>,
    tests: &Bound<'_, PyAny>,
) -> PyResult<Bound<'py, PyAny>> {
    envelope(
        py,
        (|| strig_node::dsl::run_tests(&dsl_arg(policy)?, &dsl_arg(tests)?))(),
    )
}

#[pymodule]
fn _native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<PyContext>()?;
    m.add_class::<PyEngine>()?;
    m.add_class::<PyExclusive>()?;
    m.add_function(wrap_pyfunction!(audit_estimate, m)?)?;
    m.add_function(wrap_pyfunction!(verify_audit_chain, m)?)?;
    m.add_function(wrap_pyfunction!(dsl_compile, m)?)?;
    m.add_function(wrap_pyfunction!(dsl_print, m)?)?;
    m.add_function(wrap_pyfunction!(dsl_convert, m)?)?;
    m.add_function(wrap_pyfunction!(dsl_format, m)?)?;
    m.add_function(wrap_pyfunction!(dsl_is_formatted, m)?)?;
    m.add_function(wrap_pyfunction!(dsl_load_project, m)?)?;
    m.add_function(wrap_pyfunction!(dsl_load_project_dir, m)?)?;
    m.add_function(wrap_pyfunction!(dsl_run_tests, m)?)?;
    Ok(())
}
