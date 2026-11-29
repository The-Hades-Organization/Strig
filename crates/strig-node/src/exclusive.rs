//! Exclusive resource lease (`strig::ExclusiveRegistry`) over an in-memory store.
//! Time is always a parameter, in UTC milliseconds; the caller is the one who checks the clock.

use serde::Deserialize;
use serde_json::Value;
use strig::{
    Acquisition, Context, ExclusivePermissions, ExclusiveRegistry, MemoryExclusiveStore, ObjectRef, Resource, Subject,
    Terms,
};

use crate::error::{BindingError, BindingResult};
use crate::{ContextData, EngineHandle, parse, to_value};

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ExclusiveOptions {
    /// Ceiling for the duration of a lease, in milliseconds.
    #[serde(default)]
    max_ttl_ms: Option<u64>,
    /// Names of the lease and preemption permissions in the catalog.
    #[serde(default)]
    permissions: Option<PermissionNames>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PermissionNames {
    hold: String,
    preempt: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TermsInput {
    priority: i64,
    ttl_ms: u64,
}

pub struct ExclusiveHandle {
    registry: ExclusiveRegistry<MemoryExclusiveStore>,
}

impl ExclusiveHandle {
    pub fn new(options: Option<Value>) -> BindingResult<Self> {
        let options: ExclusiveOptions = match options {
            Some(v) if !v.is_null() => parse("options", v)?,
            _ => ExclusiveOptions::default(),
        };
        let mut registry = ExclusiveRegistry::default();
        if let Some(names) = options.permissions {
            registry = registry.with_permissions(ExclusivePermissions::new(names.hold, names.preempt));
        }
        if let Some(max_ttl) = options.max_ttl_ms {
            registry = registry.with_max_ttl(max_ttl);
        }
        Ok(Self { registry })
    }

    /// Checks that the catalog declares both permissions. Fails with `EXCLUSIVE_UNKNOWN_PERMISSION`.
    pub fn validate(&self, engine: &EngineHandle) -> BindingResult<()> {
        Ok(self.registry.validate(engine.engine())?)
    }

    /// Asks for the lease on `resource` for `subject`: requires the lease permission and, to take it from a
    /// lower-priority holder, the preemption one. Returns `{ outcome, lease?, previous?, holder? }`
    /// with `outcome` one of `granted`, `preempted` (`previous` is the lease taken, to be announced) or `busy`
    /// (`holder` is who holds it). Without the permission it fails with `EXCLUSIVE_DENIED`.
    pub fn acquire(
        &mut self,
        engine: &EngineHandle,
        ctx: &ContextData,
        subject: Value,
        resource: Value,
        terms: Value,
        now: u64,
    ) -> BindingResult<Value> {
        let subject: Subject = parse("subject", subject)?;
        let resource: Resource = parse("resource", resource)?;
        let terms: TermsInput = parse("terms", terms)?;
        // The permission holds at the same instant as the lease, not at the `now` the context stored earlier.
        let data: Context<'_> = ctx.context().at(now);
        let outcome = self.registry.acquire_checked(
            engine.engine(),
            &data,
            &subject,
            &resource,
            Terms::new(terms.priority, terms.ttl_ms),
            now,
        )?;
        let target = resource.primary().and_then(|anchor| anchor.object_ref());
        Ok(match outcome {
            Acquisition::Granted => out!({"outcome": "granted", "lease": self.lease_of(target, now)?}),
            Acquisition::Preempted { previous } => {
                out!({"outcome": "preempted", "lease": self.lease_of(target, now)?, "previous": previous})
            }
            Acquisition::Busy { holder } => out!({"outcome": "busy", "holder": holder}),
            _ => return Err(BindingError::unsupported("acquire")),
        })
    }

    fn lease_of(&self, target: Option<ObjectRef>, now: u64) -> BindingResult<Value> {
        let Some(target) = target else {
            return Ok(Value::Null);
        };
        Ok(to_value(&self.registry.holder(&target, now)?))
    }

    /// The active lease on the resource, or `null`.
    pub fn holder(&self, resource: Value, now: u64) -> BindingResult<Value> {
        let resource: ObjectRef = parse("resource", resource)?;
        Ok(to_value(&self.registry.holder(&resource, now)?))
    }

    /// Releases the resource; only the holder can. The caller answers for `holder`.
    pub fn release(&mut self, resource: Value, holder: Value, now: u64) -> BindingResult<Value> {
        let resource: ObjectRef = parse("resource", resource)?;
        let holder: ObjectRef = parse("holder", holder)?;
        Ok(to_value(&self.registry.release(&resource, &holder, now)?))
    }

    /// Extends the lease of `subject` to `now + ttl_ms`, keeping the priority. Checks at
    /// instant `now` the lease permission: whoever lost it does not renew, and fails with
    /// `EXCLUSIVE_DENIED` without touching the lease. `release` checks nothing, because giving up a lease is
    /// always safe.
    pub fn renew(
        &mut self,
        engine: &EngineHandle,
        ctx: &ContextData,
        subject: Value,
        resource: Value,
        ttl_ms: u64,
        now: u64,
    ) -> BindingResult<Value> {
        let subject: Subject = parse("subject", subject)?;
        let resource: Resource = parse("resource", resource)?;
        // The core swaps the context instant for `now` when checking the permission.
        let data: Context<'_> = ctx.context();
        Ok(to_value(&self.registry.renew_checked(
            engine.engine(),
            &data,
            &subject,
            &resource,
            now,
            ttl_ms,
        )?))
    }

    /// Removes and returns the leases that expired.
    pub fn expire(&mut self, now: u64) -> BindingResult<Value> {
        Ok(to_value(&self.registry.expire(now)?))
    }
}

/// `ttl_ms` that came from a JavaScript number.
#[cfg(any(feature = "napi", feature = "wasm", feature = "dsl"))]
pub fn ttl(value: &Value) -> BindingResult<u64> {
    crate::millis_value("ttlMs", value)
}
