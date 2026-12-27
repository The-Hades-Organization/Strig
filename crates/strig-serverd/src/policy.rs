//! Loading the policy, and swapping it atomically.
//!
//! A policy is read, validated and built into an engine *before* it replaces the running one. A
//! policy that does not load leaves the previous one serving and is reported through the metric
//! `strig_policy_reload_total{outcome="error"}` and the log.

use std::path::{Path, PathBuf};
use std::sync::{Arc, PoisonError, RwLock};

use crate::strict::ignored_field;
use sha2::{Digest, Sha256};
use strig::dsl::{Policy, fs as dsl_fs};
use strig::{Auditor, Engine, Governance, Grant, Tuple};

/// A policy that loaded: the engine and the data the files carry.
pub struct LoadedPolicy {
    pub engine: Arc<Engine>,
    pub governance: Arc<Governance>,
    /// The same rules without the audit, to try a change before it is judged for the record.
    pub rehearsal: Arc<Governance>,
    /// Grants and tuples written in the policy files: what the memory store starts from, and the seed
    /// of an empty database.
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

/// Reads, validates and builds the policy at `origin`.
///
/// # Errors
///
/// A readable description of what is wrong: the file and position of a syntax error, or the
/// validation problem. Nothing is half loaded.
pub fn load(origin: &Origin, version: Option<&str>, auditor: Option<&Arc<Auditor>>) -> Result<LoadedPolicy, String> {
    let (policy, fingerprint) = read_settled(origin, || read_policy(origin))?;
    build(policy, fingerprint, version, auditor)
}

/// How many times a policy that changes while it is read is read again.
const READ_ATTEMPTS: usize = 5;

/// Runs `read` and fingerprints the sources before and after it: only equal fingerprints say that the
/// policy came from the sources the fingerprint names. Taking it once would let an edit that lands in
/// between go unnoticed by every later reload.
fn read_settled<T>(origin: &Origin, mut read: impl FnMut() -> Result<T, String>) -> Result<(T, String), String> {
    let mut before = fingerprint(origin)?;
    for _ in 0..READ_ATTEMPTS {
        let result = read();
        let after = fingerprint(origin)?;
        if before == after {
            return result.map(|value| (value, after));
        }
        before = after;
    }
    Err("the policy files kept changing while they were read".into())
}

fn fingerprint(origin: &Origin) -> Result<String, String> {
    match origin {
        Origin::File(path) => fingerprint_of(std::slice::from_ref(path)),
        Origin::Dir(dir) => fingerprint_of(&strig_files(dir)?),
    }
}

fn read_policy(origin: &Origin) -> Result<Policy, String> {
    let dir = match origin {
        Origin::File(path) => return read_file(path),
        Origin::Dir(dir) => dir,
    };
    let project = dsl_fs::read_dir(dir).map_err(|e| e.to_string())?;
    if project.is_empty() {
        return Err(format!("{}: no .strig files", dir.display()));
    }
    Ok(project.build().map_err(|e| e.to_string())?.policy)
}

fn read_file(path: &Path) -> Result<Policy, String> {
    let is_json = path.extension().is_some_and(|e| e == "json");
    if is_json {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let policy = Policy::from_json(&text).map_err(|e| format!("{}: {e}", path.display()))?;
        policy.validate().map_err(|e| e.to_string())?;
        if let Some(field) = ignored_access_field(&text, &policy).map_err(|e| format!("{}: {e}", path.display()))? {
            return Err(format!("{}: unknown field `{field}`", path.display()));
        }
        return Ok(policy);
    }
    Ok(dsl_fs::read_file(path).map_err(|e| e.to_string())?.policy)
}

/// The first field of a grant or a tuple of the document that `policy`, read from it, does not have.
fn ignored_access_field(text: &str, policy: &Policy) -> Result<Option<String>, serde_json::Error> {
    let given: serde_json::Value = serde_json::from_str(text)?;
    let kept = [
        ("grants", serde_json::to_value(&policy.grants)?),
        ("tuples", serde_json::to_value(&policy.tuples)?),
    ];
    Ok(kept
        .iter()
        .find_map(|(name, kept)| ignored_field(given.get(name)?, kept, (*name).to_owned())))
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
    let rules = || {
        policy
            .invariants
            .iter()
            .fold(Governance::new(), |governance, invariant| invariant.add_to(governance))
    };
    let rehearsal = rules();
    let mut governance = rules();
    if let Some(auditor) = auditor {
        governance = governance.audited(Arc::clone(auditor));
    }
    Ok(LoadedPolicy {
        engine: Arc::new(engine),
        governance: Arc::new(governance),
        rehearsal: Arc::new(rehearsal),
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
    fn an_edit_during_the_read_is_read_again() {
        let dir = std::env::temp_dir().join(format!("strig-settled-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("p.strig");
        std::fs::write(&file, "one").unwrap();
        for origin in [Origin::File(file.clone()), Origin::Dir(dir.clone())] {
            std::fs::write(&file, "one").unwrap();
            let mut reads = 0;
            let (text, fingerprint) = read_settled(&origin, || {
                let text = std::fs::read_to_string(&file).unwrap();
                reads += 1;
                if reads == 1 {
                    std::fs::write(&file, "two").unwrap();
                }
                Ok(text)
            })
            .unwrap();
            assert_eq!((text.as_str(), reads), ("two", 2));
            assert_eq!(fingerprint, super::fingerprint(&origin).unwrap());

            let endless = read_settled(&origin, || {
                reads += 1;
                std::fs::write(&file, reads.to_string()).map_err(|e| e.to_string())
            });
            assert!(endless.is_err());
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_json_policy_with_a_field_nothing_reads_is_refused() {
        let file = std::env::temp_dir().join(format!("strig-strict-{}.json", std::process::id()));
        let load = |extra: &str| {
            let text = format!(
                r#"{{"catalog": {{"targetKinds": ["doc"], "permissions": [{{"key": "doc.read", "targets": ["doc"]}}]}},
                "grants": [{{"id": "g", "subject": {{"kind": "any"}}, "permission": "doc.read",
                "target": {{"kind": "doc"}}, "effect": "allow"{extra}}}]}}"#
            );
            std::fs::write(&file, text).unwrap();
            read_file(&file).map(|policy| policy.grants[0].valid_until)
        };
        assert_eq!(load(""), Ok(None));
        assert_eq!(load(r#", "validUntil": 5"#), Ok(Some(5)));
        assert!(
            load(r#", "valid_until": 5"#)
                .unwrap_err()
                .contains("grants[0].valid_until")
        );
        std::fs::remove_file(file).unwrap();
    }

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
