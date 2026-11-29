//! The policy language in the binding: the logic shared by both targets. Each function returns the
//! canonical JSON of the policy or a `DslFailure` with a stable `code` and the positioned diagnostics.

use std::collections::HashSet;

use serde_json::{Value, json};
use strig::dsl::{
    self, Diagnostic, Diagnostics, Language, Location, MAX_PROJECT_BYTES, MAX_SOURCE_BYTES, MAX_SOURCES, PrintError,
    Project,
};

use crate::BindingError;

/// Name used in positions when the text does not say which file it came from.
const DEFAULT_FILE: &str = "<input>";

/// How many diagnostics an error carries: the core cuts at 100 and appends an "and N more" line;
/// the binding lets that line through and no more than that.
const MAX_DIAGNOSTICS: usize = 100;

/// The language codes, plus those of the binding that it reuses. `as_str` is the text that reaches
/// JavaScript and does not change between versions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DslCode {
    Parse,
    Validate,
    Conflict,
    Unrepresentable,
    Unsupported,
    /// Only the native module reads files.
    #[cfg(feature = "dsl-fs")]
    Io,
    Limit,
    DuplicateSource,
    /// A binding code (`INVALID_ARGUMENT`, `INVALID_INPUT`, `INTERNAL`).
    Binding(&'static str),
}

impl DslCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Parse => "DSL_PARSE",
            Self::Validate => "DSL_VALIDATE",
            Self::Conflict => "DSL_CONFLICT",
            Self::Unrepresentable => "DSL_UNREPRESENTABLE",
            Self::Unsupported => "DSL_UNSUPPORTED",
            #[cfg(feature = "dsl-fs")]
            Self::Io => "DSL_IO",
            Self::Limit => "DSL_LIMIT",
            Self::DuplicateSource => "DSL_DUPLICATE_SOURCE",
            Self::Binding(code) => code,
        }
    }
}

/// Language failure: stable `code` (the same in both targets), message and diagnostics.
#[derive(Debug, Clone, PartialEq)]
pub struct DslFailure {
    pub code: DslCode,
    pub message: String,
    pub diagnostics: Vec<Value>,
}

impl From<BindingError> for DslFailure {
    fn from(error: BindingError) -> Self {
        Self {
            code: DslCode::Binding(error.code),
            message: error.message,
            diagnostics: Vec::new(),
        }
    }
}

pub type DslResult<T> = Result<T, DslFailure>;

fn place(at: &Location) -> Value {
    json!({ "file": at.file.as_ref(), "line": at.line, "column": at.column })
}

fn diagnostic(found: &Diagnostic) -> Value {
    let (file, line, column) = match &found.location {
        Some(at) => (json!(at.file.as_ref()), json!(at.line), json!(at.column)),
        None => (Value::Null, Value::Null, Value::Null),
    };
    let mut out = json!({
        "file": file,
        "line": line,
        "column": column,
        "message": found.message,
        "hint": found.hint,
    });
    if let (Some(other), Some(map)) = (&found.related, out.as_object_mut()) {
        map.insert("related".to_string(), place(other));
    }
    out
}

fn failure(code: DslCode, found: &Diagnostics) -> DslFailure {
    DslFailure {
        code,
        message: found.to_string(),
        diagnostics: found.iter().take(MAX_DIAGNOSTICS + 1).map(diagnostic).collect(),
    }
}

/// A conflict between sources points at both sides; any other assembly failure is validation.
fn project_code(found: &Diagnostics) -> DslCode {
    if found.iter().any(|d| d.related.is_some()) {
        DslCode::Conflict
    } else {
        DslCode::Validate
    }
}

fn unrepresentable(error: PrintError) -> DslFailure {
    let code = match error {
        PrintError::Unrepresentable { .. } => DslCode::Unrepresentable,
        _ => DslCode::Unsupported,
    };
    DslFailure {
        code,
        message: error.to_string(),
        diagnostics: Vec::new(),
    }
}

fn language(value: &Value) -> DslResult<Language> {
    let name = value
        .as_str()
        .ok_or_else(|| BindingError::invalid_argument("language", "expected a text"))?;
    name.parse().map_err(|()| {
        BindingError::invalid_argument("language", format!("`{name}` is not blocks, rules or actors")).into()
    })
}

fn string<'a>(what: &str, value: &'a Value) -> DslResult<&'a str> {
    value
        .as_str()
        .ok_or_else(|| BindingError::invalid_argument(what, "expected a text").into())
}

fn to_value(policy: &dsl::Policy) -> DslResult<Value> {
    serde_json::to_value(policy).map_err(|e| BindingError::new("INTERNAL", e.to_string()).into())
}

/// Reads a text in any of the three kinds. The failure is `DSL_PARSE` when the syntax does not close and
/// `DSL_VALIDATE` when it closes and the policy is not valid.
fn read(file: &str, text: &str) -> DslResult<dsl::Parsed> {
    dsl::parse(file, text).map_err(|found| {
        let syntax = Project::new().add_source(file, text).is_err();
        failure(if syntax { DslCode::Parse } else { DslCode::Validate }, &found)
    })
}

/// `compile(text, { file? })`.
pub fn compile(text: &Value, options: Option<&Value>) -> DslResult<Value> {
    let text = string("text", text)?;
    let file = match options.and_then(|o| o.get("file")) {
        None | Some(Value::Null) => DEFAULT_FILE,
        Some(value) => string("file", value)?,
    };
    to_value(&read(file, text)?.policy)
}

/// `print(policy, language)`.
pub fn print(policy: &Value, to: &Value) -> DslResult<String> {
    let to = language(to)?;
    let policy: dsl::Policy =
        serde_json::from_value(policy.clone()).map_err(|e| BindingError::invalid_input("policy", e))?;
    policy.validate().map_err(|found| failure(DslCode::Validate, &found))?;
    dsl::print(&policy, to).map_err(unrepresentable)
}

/// `convert(text, language)`.
pub fn convert(text: &Value, to: &Value) -> DslResult<String> {
    let to = language(to)?;
    let parsed = read(DEFAULT_FILE, string("text", text)?)?;
    dsl::print(&parsed.policy, to).map_err(unrepresentable)
}

/// The file name in `options.file`, or the default.
#[cfg(any(feature = "napi", feature = "wasm", feature = "dsl"))]
fn file_option(options: Option<&Value>) -> DslResult<&str> {
    match options.and_then(|o| o.get("file")) {
        None | Some(Value::Null) => Ok(DEFAULT_FILE),
        Some(value) => string("file", value),
    }
}

/// `format(text, { file? })`: rewrites the text in the canonical layout of the syntax it declares.
#[cfg(any(feature = "napi", feature = "wasm", feature = "dsl"))]
pub fn format(text: &Value, options: Option<&Value>) -> DslResult<String> {
    let parsed = read(file_option(options)?, string("text", text)?)?;
    dsl::print(&parsed.policy, parsed.language).map_err(unrepresentable)
}

/// `isFormatted(text, { file? })`: whether the text is already in the canonical layout.
#[cfg(any(feature = "napi", feature = "wasm", feature = "dsl"))]
pub fn is_formatted(text: &Value, options: Option<&Value>) -> DslResult<bool> {
    let formatted = format(text, options)?;
    Ok(string("text", text)? == formatted)
}

/// Joins `[{ path, text }]` into a single policy.
pub fn load_project(sources: &Value) -> DslResult<Value> {
    let list = sources
        .as_array()
        .ok_or_else(|| BindingError::invalid_argument("sources", "expected a list of { path, text }"))?;
    let mut project = Project::new();
    let mut seen: HashSet<&str> = HashSet::new();
    let mut bytes = 0usize;
    for item in list {
        let path = string("path", item.get("path").unwrap_or(&Value::Null))?;
        let text = string("text", item.get("text").unwrap_or(&Value::Null))?;
        // The core refuses a repeated name and a limit overflow with a single diagnostic; the binding
        // tells the two syntax cases apart before calling it.
        if !seen.insert(path) {
            return Err(refusal(
                DslCode::DuplicateSource,
                path,
                format!("source `{path}` was already added"),
            ));
        }
        bytes = bytes.saturating_add(text.len());
        if text.len() > MAX_SOURCE_BYTES || seen.len() > MAX_SOURCES || bytes > MAX_PROJECT_BYTES {
            return Err(refusal(
                DslCode::Limit,
                path,
                format!(
                    "project limit: up to {MAX_SOURCES} sources, {MAX_SOURCE_BYTES} bytes each and {MAX_PROJECT_BYTES} bytes in total"
                ),
            ));
        }
        project
            .add_source(path, text)
            .map_err(|found| failure(DslCode::Parse, &found))?;
    }
    build(&project)
}

fn refusal(code: DslCode, path: &str, message: String) -> DslFailure {
    let found = Diagnostic::new(Some(Location::new(path, 1, 1, 1)), message.clone());
    DslFailure {
        code,
        diagnostics: vec![diagnostic(&found)],
        message,
    }
}

fn build(project: &Project) -> DslResult<Value> {
    let built = project.build().map_err(|found| failure(project_code(&found), &found))?;
    // Assembly follows the order of the sources; the canonical JSON does not depend on it.
    to_value(&built.policy.canonical())
}

/// `loadProjectDir(dir)`: native module only, wasm has no IO.
#[cfg(feature = "dsl-fs")]
pub fn load_project_dir(dir: &Value) -> DslResult<Value> {
    use strig::dsl::fs::{FsError, read_dir};

    let project = read_dir(string("dir", dir)?).map_err(|error| {
        let code = match &error {
            FsError::Syntax(found) => return failure(DslCode::Parse, found),
            FsError::TooLarge { .. } | FsError::TooManyFiles { .. } => DslCode::Limit,
            _ => DslCode::Io,
        };
        DslFailure {
            code,
            message: error.to_string(),
            diagnostics: Vec::new(),
        }
    })?;
    build(&project)
}

/// `runTests(policy, tests)`: runs the test files (`TestFile`, objects or the JSON text of each
/// one) against the policy, without IO. A `fixture` given as a path is not read here: the case becomes an error.
pub fn run_tests(policy: &Value, tests: &Value) -> DslResult<Value> {
    use strig::dsl::testing::{self, TestFile};

    let policy = dsl::Policy::from_json(&policy.to_string()).map_err(|e| BindingError::invalid_input("policy", e))?;
    policy.validate().map_err(|found| failure(DslCode::Validate, &found))?;
    let list = tests
        .as_array()
        .ok_or_else(|| BindingError::invalid_argument("tests", "expected a list of test files"))?;
    let mut files = Vec::with_capacity(list.len());
    for (at, item) in list.iter().enumerate() {
        let text = match item {
            Value::String(text) => text.clone(),
            other => other.to_string(),
        };
        let file =
            TestFile::parse(&format!("tests[{at}]"), &text).map_err(|e| BindingError::invalid_input("tests", e))?;
        files.push(file);
    }
    let report = testing::run(&policy, &files);
    serde_json::to_value(&report).map_err(|e| BindingError::new("INTERNAL", e.to_string()).into())
}

fn policy_arg(value: &Value, argument: &str) -> DslResult<dsl::Policy> {
    let policy = dsl::Policy::from_json(&value.to_string()).map_err(|e| BindingError::invalid_input(argument, e))?;
    policy.validate().map_err(|found| failure(DslCode::Validate, &found))?;
    Ok(policy)
}

fn options_object<'a>(
    options: Option<&'a Value>,
    allowed: &[&str],
) -> DslResult<Option<&'a serde_json::Map<String, Value>>> {
    let Some(options) = options.filter(|o| !o.is_null()) else {
        return Ok(None);
    };
    let map = options
        .as_object()
        .ok_or_else(|| BindingError::invalid_argument("options", "expected an object"))?;
    if let Some(unknown) = map.keys().find(|k| !allowed.contains(&k.as_str())) {
        return Err(BindingError::invalid_argument("options", format!("unknown option `{unknown}`")).into());
    }
    Ok(Some(map))
}

/// `diff(before, after, options?)`: the decisions that change between two policy documents, with no
/// IO. `options` is `{ fixture?, maxSubjects?, maxDecisions? }`; the fixture is the object or the
/// JSON text of a `DiffFixture`. The document carries no source positions, so a responsible grant
/// is named by id only.
pub fn diff_policies(before: &Value, after: &Value, options: Option<&Value>) -> DslResult<Value> {
    use strig::QueryLimits;
    use strig::dsl::analysis::{self, DiffFixture, DiffOptions, DiffSide};

    let before = policy_arg(before, "before")?;
    let after = policy_arg(after, "after")?;
    let map = options_object(options, &["fixture", "maxSubjects", "maxDecisions"])?;
    let number = |key: &str| -> DslResult<Option<usize>> {
        match map.and_then(|m| m.get(key)) {
            None | Some(Value::Null) => Ok(None),
            Some(value) => value
                .as_u64()
                .and_then(|n| usize::try_from(n).ok())
                .map(Some)
                .ok_or_else(|| {
                    BindingError::invalid_argument("options", format!("`{key}` must be a whole number")).into()
                }),
        }
    };
    let fixture = match map.and_then(|m| m.get("fixture")).filter(|f| !f.is_null()) {
        None => DiffFixture::default(),
        Some(value) => {
            let text = match value {
                Value::String(text) => text.clone(),
                other => other.to_string(),
            };
            DiffFixture::parse("fixture", &text).map_err(|e| BindingError::invalid_input("fixture", e))?
        }
    };
    let mut limits = QueryLimits::default();
    if let Some(max) = number("maxSubjects")? {
        limits = limits.with_max_parties(max);
    }
    if let Some(max) = number("maxDecisions")? {
        limits = limits.with_max_decisions(max);
    }
    let found = analysis::diff(
        DiffSide::new(&before),
        DiffSide::new(&after),
        &fixture,
        &DiffOptions::default().with_limits(limits),
    )
    .map_err(|e| BindingError::invalid_input("policy", e))?;
    serde_json::to_value(&found).map_err(|e| BindingError::new("INTERNAL", e.to_string()).into())
}

/// `lint(policy, options?)`: the findings about one policy document, with no IO. `options` is
/// `{ ignore?: string[] }`, codes (`L004`) or names (`unused-role`). The document carries no source
/// positions, so a finding names its element by id.
pub fn lint_policy(policy: &Value, options: Option<&Value>) -> DslResult<Value> {
    use strig::dsl::analysis::{self, LintCode, LintOptions};

    let policy = policy_arg(policy, "policy")?;
    let mut lint = LintOptions::default();
    if let Some(list) = options_object(options, &["ignore"])?.and_then(|m| m.get("ignore")) {
        let names = list
            .as_array()
            .and_then(|items| items.iter().map(Value::as_str).collect::<Option<Vec<_>>>())
            .ok_or_else(|| BindingError::invalid_argument("options", "`ignore` must be a list of strings"))?;
        for name in names {
            if LintCode::parse(name).is_none() {
                return Err(
                    BindingError::invalid_argument("options", format!("`{name}` is not a lint code or name")).into(),
                );
            }
            lint = lint.ignoring(name);
        }
    }
    serde_json::to_value(analysis::lint(&policy, None, &lint))
        .map_err(|e| BindingError::new("INTERNAL", e.to_string()).into())
}

/// The result of a call as JavaScript receives it: `{ ok: true, value }` or
/// `{ ok: false, code, message, diagnostics }`. `dsl.js` opens it and throws the `Error`.
pub fn envelope<T: Into<Value>>(result: DslResult<T>) -> Value {
    match result {
        Ok(value) => json!({ "ok": true, "value": value.into() }),
        Err(e) => json!({ "ok": false, "code": e.code.as_str(), "message": e.message, "diagnostics": e.diagnostics }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BLOCKS: &str = "language blocks\n\ntarget_kinds = [org]\n\npermission org.read {\n  targets = [org]\n}\n";

    fn code<T: std::fmt::Debug>(result: DslResult<T>) -> &'static str {
        result.expect_err("should have failed").code.as_str()
    }

    #[test]
    fn compile_then_print_round_trips() {
        let policy = compile(&json!(BLOCKS), None).unwrap();
        assert_eq!(print(&policy, &json!("blocks")).unwrap(), BLOCKS);
    }

    #[test]
    fn syntax_error_is_parse_and_carries_position() {
        let e = compile(
            &json!("language blocks\n\npermission {"),
            Some(&json!({ "file": "a.strig" })),
        )
        .unwrap_err();
        assert_eq!(e.code, DslCode::Parse);
        assert_eq!(e.diagnostics[0]["file"], "a.strig");
        assert!(e.diagnostics[0]["line"].as_u64().unwrap() >= 1);
    }

    #[test]
    fn invalid_policy_is_validate() {
        let text = "language blocks\n\npermission org.read {\n  targets = [org]\n}\n";
        assert_eq!(code(compile(&json!(text), None)), "DSL_VALIDATE");
    }

    #[test]
    fn clash_between_sources_is_conflict_with_both_sides() {
        let sources = json!([
            { "path": "a.strig", "text": BLOCKS },
            { "path": "b.strig", "text": BLOCKS },
        ]);
        let e = load_project(&sources).unwrap_err();
        assert_eq!(e.code, DslCode::Conflict);
        assert!(e.diagnostics.iter().any(|d| d["related"]["file"].is_string()));
    }

    #[test]
    fn bad_language_and_text_are_invalid_argument() {
        assert_eq!(code(convert(&json!(BLOCKS), &json!("yaml"))), "INVALID_ARGUMENT");
        assert_eq!(code(compile(&json!(1), None)), "INVALID_ARGUMENT");
    }

    #[test]
    fn run_tests_reports_each_case() {
        let policy = compile(&json!(BLOCKS), None).unwrap();
        let tests = json!([{"cases": [
            {"kind": "check", "name": "n", "subject": {"kind": "user", "id": "a"}, "permission": "org.read",
             "resource": "org:1", "expect": "deny", "reason": "no_applicable_grant"},
            {"kind": "check", "name": "wrong", "subject": {"kind": "user", "id": "a"}, "permission": "org.read",
             "resource": "org:1", "expect": "allow"}
        ]}]);
        let report = run_tests(&policy, &tests).unwrap();
        let outcomes: Vec<_> = report["results"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["outcome"].clone())
            .collect();
        assert_eq!(outcomes, [json!("passed"), json!("failed")]);
        assert_eq!(report["results"][0]["file"], "tests[0]");
    }

    #[test]
    fn run_tests_refuses_bad_input() {
        let policy = compile(&json!(BLOCKS), None).unwrap();
        assert_eq!(code(run_tests(&policy, &json!({"cases": []}))), "INVALID_ARGUMENT");
        assert_eq!(
            code(run_tests(&policy, &json!([{"cases": [], "extra": 1}]))),
            "INVALID_INPUT"
        );
        assert_eq!(code(run_tests(&json!({"nope": 1}), &json!([]))), "INVALID_INPUT");
    }

    const WITH_ROLE: &str = "language blocks\n\ntarget_kinds = [org]\n\npermission org.read {\n  targets = [org]\n}\n\nrole r {\n}\n\nsubject user:ana {\n  assign r {\n  }\n}\n\n";
    const GRANT_READ: &str =
        "grant g {\n  effect = allow\n  subject = role r\n  permission = org.read\n  target = org\n}\n";

    #[test]
    fn diff_reports_a_widening() {
        let before = compile(&json!(WITH_ROLE), None).unwrap();
        let after = compile(&json!(format!("{WITH_ROLE}{GRANT_READ}")), None).unwrap();
        let fixture = json!({ "resources": ["org:1"] });
        let found = diff_policies(&before, &after, Some(&json!({ "fixture": fixture }))).unwrap();
        let ana = found["changes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["subject"] == "user:ana")
            .unwrap();
        assert_eq!(ana["change"], "widened");
        assert_eq!(ana["after"]["grant"], "g");
        assert_eq!(found["universe"]["partial"], false);
        let same = diff_policies(&before, &before, Some(&json!({ "fixture": fixture }))).unwrap();
        assert_eq!(same["changes"], json!([]));
    }

    #[test]
    fn diff_refuses_bad_options() {
        let policy = compile(&json!(WITH_ROLE), None).unwrap();
        assert_eq!(
            code(diff_policies(&policy, &policy, Some(&json!({ "nope": 1 })))),
            "INVALID_ARGUMENT"
        );
        assert_eq!(
            code(diff_policies(&policy, &policy, Some(&json!({ "maxSubjects": "a" })))),
            "INVALID_ARGUMENT"
        );
        assert_eq!(
            code(diff_policies(&policy, &policy, Some(&json!({ "fixture": "{" })))),
            "INVALID_INPUT"
        );
        assert_eq!(
            code(diff_policies(&json!({ "nope": 1 }), &policy, None)),
            "INVALID_INPUT"
        );
    }

    #[test]
    fn lint_finds_and_ignores() {
        let policy = compile(&json!(WITH_ROLE), None).unwrap();
        let found = lint_policy(&policy, None).unwrap();
        let names: Vec<_> = found.as_array().unwrap().iter().map(|f| f["name"].clone()).collect();
        assert!(names.contains(&json!("unheld-permission")), "{names:?}");
        let ignored = lint_policy(&policy, Some(&json!({ "ignore": ["L003", "unused-role"] }))).unwrap();
        assert!(
            ignored
                .as_array()
                .unwrap()
                .iter()
                .all(|f| f["code"] != "L003" && f["name"] != "unused-role")
        );
        assert_eq!(
            code(lint_policy(&policy, Some(&json!({ "ignore": ["L999"] })))),
            "INVALID_ARGUMENT"
        );
        assert_eq!(
            code(lint_policy(&policy, Some(&json!({ "ignore": "L003" })))),
            "INVALID_ARGUMENT"
        );
    }

    #[test]
    fn envelope_shapes() {
        assert_eq!(envelope(Ok::<_, DslFailure>("x".to_string()))["ok"], true);
        let out = envelope(compile(&json!("nothing"), None));
        assert_eq!(out["ok"], false);
        assert_eq!(out["code"], "DSL_PARSE");
    }
}
