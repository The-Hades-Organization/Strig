//! Loading the policy, and swapping it atomically.
//!
//! A policy is read, validated and built into an engine *before* it replaces the running one. A
//! policy that does not load leaves the previous one serving and is reported through the metric
//! `strig_policy_reload_total{outcome="error"}` and the log.

use std::path::{Path, PathBuf};
use std::sync::{Arc, PoisonError, RwLock};

use sha2::{Digest, Sha256};
use strig::dsl::{Policy, fs as dsl_fs};
use strig::{Auditor, Engine, Governance, Grant, Tuple};

/// A policy that loaded: the engine and the data the files carry.
pub struct LoadedPolicy {
    pub engine: Arc<Engine>,
    pub governance: Arc<Governance>,
    /// Grants and tuples written in the policy files: the contents of the memory store, and the
    /// seed of an empty database.
    pub grants: Vec<Grant>,
    pub tuples: Vec<Tuple>,
    /// The SHA-256 of the sources, hex. The same sources give the same value; it says whether a
    /// reload has anything new.
    pub fingerprint: String,
    /// The policy hash stamped on decisions.
    pub policy_hash: String,
}

/// Where the policy files are.
#[derive(Debug, Clone)]
pub enum Origin {
    File(PathBuf),
    Dir(PathBuf),
}

impl Origin {
    pub fn path(&self) -> &Path {
        match self {
            Self::File(path) | Self::Dir(path) => path,
        }
    }
}

/// Reads, validates and builds the policy at `origin`.
///
/// # Errors
///
/// A readable description of what is wrong: the file and position of a syntax error, or the
/// validation problem. Nothing is half loaded.
pub fn load(origin: &Origin, version: Option<&str>, auditor: Option<&Arc<Auditor>>) -> Result<LoadedPolicy, String> {
    let (policy, fingerprint) = match origin {
        Origin::File(path) => (read_file(path)?, fingerprint_of(&[path.clone()])?),
        Origin::Dir(dir) => {
            let project = dsl_fs::read_dir(dir).map_err(|e| e.to_string())?;
            if project.is_empty() {
                return Err(format!("{}: no .strig files", dir.display()));
            }
            let built = project.build().map_err(|e| e.to_string())?;
            (built.policy, fingerprint_of(&strig_files(dir)?)?)
        }
    };
    build(policy, fingerprint, version, auditor)
}

fn read_file(path: &Path) -> Result<Policy, String> {
    let is_json = path.extension().is_some_and(|e| e == "json");
    if is_json {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let policy = Policy::from_json(&text).map_err(|e| format!("{}: {e}", path.display()))?;
        policy.validate().map_err(|e| e.to_string())?;
        return Ok(policy);
    }
    Ok(dsl_fs::read_file(path).map_err(|e| e.to_string())?.policy)
}

fn strig_files(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let mut files = Vec::new();
    for entry in std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))? {
        let path = entry.map_err(|e| e.to_string())?.path();
        if path.extension().is_some_and(|e| e == "strig") {
            files.push(path);
        }
    }
    files.sort();
    Ok(files)
}

fn fingerprint_of(files: &[PathBuf]) -> Result<String, String> {
    let mut hash = Sha256::new();
    for file in files {
        let bytes = std::fs::read(file).map_err(|e| format!("{}: {e}", file.display()))?;
        hash.update(file.file_name().map(|n| n.as_encoded_bytes()).unwrap_or_default());
        hash.update((bytes.len() as u64).to_le_bytes());
        hash.update(&bytes);
    }
    Ok(hash.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

fn build(
    policy: Policy,
    fingerprint: String,
    version: Option<&str>,
    auditor: Option<&Arc<Auditor>>,
) -> Result<LoadedPolicy, String> {
    let spec = policy.engine_spec();
    let policy_hash = spec.policy_hash();
    let engine = spec
        .stamped_builder(version)
        .and_then(|builder| builder.build().map_err(strig::SpecError::from))
        .map_err(|e| e.to_string())?;
    let mut governance = policy
        .invariants
        .iter()
        .fold(Governance::new(), |governance, invariant| invariant.add_to(governance));
    if let Some(auditor) = auditor {
        governance = governance.audited(Arc::clone(auditor));
    }
    Ok(LoadedPolicy {
        engine: Arc::new(engine),
        governance: Arc::new(governance),
        grants: policy.grants,
        tuples: policy.tuples,
        fingerprint,
        policy_hash,
    })
}

/// The policy in force, replaced as a whole.
pub struct PolicyHandle {
    current: RwLock<Option<Arc<LoadedPolicy>>>,
}

impl PolicyHandle {
    pub fn empty() -> Self {
        Self {
            current: RwLock::new(None),
        }
    }

    /// The policy in force, or `None` before the first one loaded.
    pub fn get(&self) -> Option<Arc<LoadedPolicy>> {
        self.current.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    pub fn set(&self, policy: Arc<LoadedPolicy>) {
        *self.current.write().unwrap_or_else(PoisonError::into_inner) = Some(policy);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub const POLICY: &str =
        "language blocks\n\ntarget_kinds = [project]\n\npermission project.view {\n  targets = [project]\n}\n";

    #[test]
    fn a_policy_file_loads() {
        let dir = std::env::temp_dir().join(format!("strig-policy-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("p.strig");
        std::fs::write(&file, POLICY).unwrap();
        let loaded = load(&Origin::File(file.clone()), Some("v1"), None).unwrap();
        assert_eq!(loaded.fingerprint.len(), 64);
        let again = load(&Origin::File(file.clone()), Some("v1"), None).unwrap();
        assert_eq!(loaded.fingerprint, again.fingerprint);
        std::fs::write(&file, "permission nope").unwrap();
        assert!(load(&Origin::File(file), None, None).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
