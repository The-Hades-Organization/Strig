//! `strig-inspect fmt`: rewrites `.strig` files in the canonical layout, or only says which would change.

use std::fs;
use std::path::{Path, PathBuf};

use strig::dsl::{fs as policy_fs, print};

/// What the command found, in the order it looked at the files.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// The files outside the canonical layout: rewritten, or only listed with `--check`.
    pub changed: Vec<PathBuf>,
    /// How many were already formatted.
    pub unchanged: usize,
    /// One error per file that could not be read or compiled; the text starts with `file:line:column`
    /// when the error has a position.
    pub errors: Vec<String>,
}

impl Report {
    /// Whether everything was formatted and nothing failed.
    pub fn is_clean(&self) -> bool {
        self.changed.is_empty() && self.errors.is_empty()
    }
}

fn files_of(path: &Path) -> Result<Vec<PathBuf>, String> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if !meta.is_dir() {
        return Ok(vec![path.to_path_buf()]);
    }
    let mut files = Vec::new();
    for entry in fs::read_dir(path).map_err(|e| format!("{}: {e}", path.display()))? {
        let entry = entry.map_err(|e| format!("{}: {e}", path.display()))?;
        let file = entry.path();
        if file.extension().is_some_and(|e| e == policy_fs::EXTENSION) {
            files.push(file);
        }
    }
    files.sort();
    if files.len() > policy_fs::MAX_FILES {
        return Err(format!(
            "{}: more than {} .strig files",
            path.display(),
            policy_fs::MAX_FILES
        ));
    }
    Ok(files)
}

fn one(file: &Path, check: bool) -> Result<bool, String> {
    let parsed = policy_fs::read_file(file).map_err(|e| e.to_string())?;
    let formatted = print(&parsed.policy, parsed.language).map_err(|e| format!("{}: {e}", file.display()))?;
    let current = fs::read_to_string(file).map_err(|e| format!("{}: {e}", file.display()))?;
    if current == formatted {
        return Ok(false);
    }
    if !check {
        policy_fs::write_file(file, &parsed.policy, parsed.language).map_err(|e| e.to_string())?;
    }
    Ok(true)
}

/// Formats a file, or the `.strig` files of a directory (without descending into subdirectories). With `check`
/// nothing is written. A file with an error does not stop the others.
///
/// # Errors
/// The path does not exist or the directory could not be listed.
pub fn run(path: &Path, check: bool) -> Result<Report, String> {
    let mut report = Report::default();
    for file in files_of(path)? {
        match one(&file, check) {
            Ok(true) => report.changed.push(file),
            Ok(false) => report.unchanged += 1,
            Err(message) => report.errors.push(message),
        }
    }
    Ok(report)
}
