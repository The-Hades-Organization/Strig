//! Policy reload: a new policy is loaded and validated beside the running one, and replaces it only
//! if it is valid and different. An invalid one keeps the previous policy serving.

use std::sync::Arc;
use std::time::Duration;

use strig::Auditor;
use tokio::sync::watch;

use crate::policy::{LoadedPolicy, Origin, PolicyHandle, load};
use crate::remote::Remote;
use crate::source::Source;

/// Loads `origin` once and installs it.
///
/// # Errors
///
/// The policy could not be loaded; nothing is installed.
pub async fn initial(
    origin: &Origin,
    version: Option<&str>,
    auditor: Option<&Arc<Auditor>>,
    handle: &PolicyHandle,
) -> Result<Arc<LoadedPolicy>, String> {
    let loaded = Arc::new(load(origin, version, auditor)?);
    handle.set(Arc::clone(&loaded));
    Ok(loaded)
}

/// Reloads from `origin` if its files changed. Returns whether a new policy went in.
pub async fn reload_once(
    origin: &Origin,
    version: Option<&str>,
    auditor: Option<&Arc<Auditor>>,
    source: &Source,
) -> bool {
    let current = source.policy().get().map(|p| p.fingerprint.clone());
    let candidate = match load(origin, version, auditor) {
        Ok(candidate) => candidate,
        Err(error) => return refused(&error),
    };
    if current.as_deref() == Some(candidate.fingerprint.as_str()) {
        // The files say what is in force, also when they were broken and the previous ones came back.
        metrics::gauge!("strig_policy_last_reload_ok").set(1.0);
        return false;
    }
    if let Err(error) = source.backend().replace_seed(&candidate.grants, &candidate.tuples) {
        return refused(&error);
    }
    tracing::info!(policy_hash = %candidate.policy_hash, "policy reloaded");
    source.policy().set(Arc::new(candidate));
    metrics::counter!("strig_policy_reload_total", "outcome" => "ok").increment(1);
    metrics::gauge!("strig_policy_last_reload_ok").set(1.0);
    if let Err(error) = source.refresh(true).await {
        tracing::warn!(error = %error, "the snapshot could not be rebuilt after the reload");
    }
    true
}

fn refused(error: &str) -> bool {
    metrics::counter!("strig_policy_reload_total", "outcome" => "error").increment(1);
    metrics::gauge!("strig_policy_last_reload_ok").set(0.0);
    tracing::error!(error = %error, "the new policy cannot be used; keeping the one in force");
    false
}

/// Polls the files (after fetching them, for a remote source) every `every` until shutdown.
pub async fn watch_files(
    origin: Origin,
    mut remote: Option<Remote>,
    version: Option<String>,
    auditor: Option<Arc<Auditor>>,
    source: Arc<Source>,
    every: Duration,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            () = tokio::time::sleep(every) => {}
            _ = shutdown.changed() => return,
        }
        if let Some(remote) = remote.as_mut()
            && let Err(error) = remote.sync().await
        {
            metrics::counter!("strig_policy_reload_total", "outcome" => "error").increment(1);
            metrics::gauge!("strig_policy_last_reload_ok").set(0.0);
            tracing::error!(error = %error, "the policy source could not be fetched; keeping the policy in force");
            continue;
        }
        reload_once(&origin, version.as_deref(), auditor.as_ref(), &source).await;
    }
}

/// Refreshes the snapshot when another instance wrote to the store.
pub async fn poll_store(source: Arc<Source>, every: Duration, mut shutdown: watch::Receiver<bool>) {
    loop {
        tokio::select! {
            () = tokio::time::sleep(every) => {}
            _ = shutdown.changed() => return,
        }
        let _ = source.refresh(false).await;
    }
}
