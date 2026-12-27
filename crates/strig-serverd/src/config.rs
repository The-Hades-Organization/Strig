//! The declarative configuration: one TOML file, overridden by environment variables and flags.
//!
//! Every section is optional except what names the policy and how callers authenticate. Unknown keys
//! are refused, so a typo never silently turns a protection off. [`Config::validate`] reports every
//! problem at once, each with the key it is about.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;

/// Everything the server reads at start.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    pub server: ServerSection,
    pub policy: PolicySection,
    pub store: StoreSection,
    pub auth: AuthSection,
    pub write: WriteSection,
    pub limits: LimitsSection,
    pub authzen: AuthzenSection,
    pub envoy: EnvoySection,
    pub log: LogSection,
    pub otel: OtelSection,
    pub audit: AuditSection,
    pub reload: ReloadSection,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ServerSection {
    /// Address of the HTTP API. Default `0.0.0.0:8080`.
    pub listen: SocketAddr,
    /// A second listener for `/healthz`, `/readyz` and `/metrics`. Without it they share `listen`.
    pub admin_listen: Option<SocketAddr>,
    pub tls: Option<TlsSection>,
    /// Seconds the server waits for requests in flight after SIGTERM before it stops. Default 30.
    pub shutdown_grace_secs: u64,
    /// Connections open at a time on each listener; the next ones wait. Default 4096.
    pub max_connections: usize,
}

impl Default for ServerSection {
    fn default() -> Self {
        Self {
            listen: SocketAddr::from(([0, 0, 0, 0], 8080)),
            admin_listen: None,
            tls: None,
            shutdown_grace_secs: 30,
            max_connections: 4096,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsSection {
    pub cert: PathBuf,
    pub key: PathBuf,
}

/// Where the policy comes from. Exactly one of `file`, `dir` is required; `file` is a `.strig` file
/// or a JSON policy.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct PolicySection {
    pub file: Option<PathBuf>,
    pub dir: Option<PathBuf>,
    /// Version label stamped on every decision next to the policy hash.
    pub version: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StoreKind {
    /// The grants and tuples of the policy files, in memory. Writes live until the process ends.
    #[default]
    Memory,
    Postgres,
    Redis,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct StoreSection {
    pub kind: StoreKind,
    /// The roles in the store count in decisions, besides those of the request, and governance sees
    /// them. Off by default: turning it on gives effect to every role already stored.
    pub use_roles: bool,
    pub postgres: PostgresSection,
    pub redis: RedisSection,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct RedisSection {
    /// Connection URL. Prefer `STRIG_REDIS_URL` so the password stays out of the file.
    pub url: Option<String>,
    /// Key prefix; every instance that shares the data uses the same one. Default `strig`.
    pub prefix: String,
    /// Milliseconds between two checks of the revision counter. Default 1000.
    pub poll_ms: u64,
    /// Pub/sub channel that tells other instances to reload at once. Default `strig:changes`.
    pub channel: String,
}

impl Default for RedisSection {
    fn default() -> Self {
        Self {
            url: None,
            prefix: "strig".into(),
            poll_ms: 1000,
            channel: "strig:changes".into(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct PostgresSection {
    /// Connection URL. Prefer `STRIG_DATABASE_URL` so the password stays out of the file.
    pub url: Option<String>,
    /// Table of the grants. Default `strig_grants`.
    pub grants_table: String,
    pub tuples_table: String,
    /// Run the migrations at start. Default true.
    pub migrate: bool,
    /// Milliseconds between two checks for changes made by other instances. Default 1000.
    pub poll_ms: u64,
    /// Postgres sequence that numbers writes, so `x-strig-min-revision` works. Created by the
    /// migration when `migrate` is on.
    pub revision_sequence: String,
    pub channel: String,
    /// Milliseconds one operation may take before the connection is replaced. Default 30000.
    pub timeout_ms: u64,
}

impl Default for PostgresSection {
    fn default() -> Self {
        Self {
            url: None,
            grants_table: "strig_grants".into(),
            tuples_table: "strig_tuples".into(),
            migrate: true,
            poll_ms: 1000,
            revision_sequence: "strig_revision".into(),
            channel: "strig_changes".into(),
            timeout_ms: 30_000,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthMode {
    /// Not set: the server refuses to start.
    #[default]
    Unset,
    ApiKey,
    Jwt,
    /// Both a key and a token are accepted.
    Any,
    /// No authentication. Needs `auth.allow_unauthenticated = true`.
    None,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AuthSection {
    /// Routes `/v1/*` and `/access/v1/*`.
    pub decide: AuthMode,
    /// Routes `/admin/v1/*`. Never `none`.
    pub write: AuthMode,
    /// Route `/metrics`. Unset means: no authentication on `admin_listen`, the mode of `decide` otherwise.
    pub metrics: AuthMode,
    /// Explicit consent to run a group with `mode = "none"`. Logged as a warning at start.
    pub allow_unauthenticated: bool,
    pub keys: Vec<ApiKey>,
    pub jwt: Option<JwtSection>,
}

/// One pre-shared key. The secret is never in the file in clear: give its SHA-256 (`sha256`, hex),
/// or name the environment variable or file that holds it.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiKey {
    pub id: String,
    pub sha256: Option<String>,
    pub secret_env: Option<String>,
    pub secret_file: Option<PathBuf>,
    /// Any of `decide`, `write`, `metrics`. Default: `decide`.
    #[serde(default = "default_key_scopes")]
    pub scopes: Vec<String>,
}

fn default_key_scopes() -> Vec<String> {
    vec!["decide".into()]
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JwtSection {
    pub issuer: String,
    pub audience: String,
    pub jwks_url: String,
    /// Seconds a fetched key set is trusted. Default 300.
    #[serde(default = "default_jwks_ttl")]
    pub jwks_ttl_secs: u64,
    /// Seconds a key set past its time still counts while the issuer cannot be reached. After that
    /// every token is refused. Default 3600.
    #[serde(default = "default_jwks_max_stale")]
    pub jwks_max_stale_secs: u64,
    /// Default `["RS256"]`.
    #[serde(default = "default_algorithms")]
    pub algorithms: Vec<String>,
    #[serde(default = "default_leeway")]
    pub leeway_secs: u64,
    /// Claim that lists the scopes (a space separated string or an array). Default `scope`.
    #[serde(default = "default_scope_claim")]
    pub scope_claim: String,
    #[serde(default = "default_scope_decide")]
    pub scope_decide: String,
    #[serde(default = "default_scope_write")]
    pub scope_write: String,
    #[serde(default = "default_scope_metrics")]
    pub scope_metrics: String,
}

fn default_jwks_ttl() -> u64 {
    300
}
fn default_jwks_max_stale() -> u64 {
    3600
}
fn default_algorithms() -> Vec<String> {
    vec!["RS256".into()]
}
fn default_leeway() -> u64 {
    30
}
fn default_scope_claim() -> String {
    "scope".into()
}
fn default_scope_decide() -> String {
    "strig:decide".into()
}
fn default_scope_write() -> String {
    "strig:write".into()
}
fn default_scope_metrics() -> String {
    "strig:metrics".into()
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct WriteSection {
    /// Turns the `/admin/v1` write API on. Needs `auth.write`.
    pub enabled: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct LimitsSection {
    pub max_body_bytes: Option<usize>,
    pub max_batch: Option<usize>,
    pub max_resources: Option<usize>,
    pub max_contextual_tuples: Option<usize>,
    pub default_timeout_ms: Option<u64>,
    pub max_timeout_ms: Option<u64>,
    pub max_work: Option<usize>,
    pub max_concurrent_work: Option<usize>,
    pub max_revision_waiters: Option<usize>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AuthzenSection {
    pub enabled: bool,
    /// `https` URL that identifies this decision point in the metadata document.
    pub issuer: Option<String>,
    pub reasons: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct EnvoySection {
    pub enabled: bool,
    /// gRPC listener of the External Authorization service. Default `0.0.0.0:9191`.
    pub listen: Option<SocketAddr>,
    pub subject_header: Option<String>,
    pub roles_header: Option<String>,
    pub reasons: bool,
    pub routes: Vec<EnvoyRoute>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvoyRoute {
    /// Comma separated, for example `GET,HEAD`.
    pub methods: String,
    pub pattern: String,
    #[serde(default)]
    pub public: bool,
    pub permission: Option<String>,
    pub resource_kind: Option<String>,
    pub resource_id: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogFormat {
    #[default]
    Json,
    Text,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct LogSection {
    pub format: LogFormat,
    /// An `EnvFilter` directive. Default `info`.
    pub level: String,
}

impl Default for LogSection {
    fn default() -> Self {
        Self {
            format: LogFormat::Json,
            level: "info".into(),
        }
    }
}

/// Where the record of every governed change goes: JSON lines with a hash chain.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AuditSection {
    /// File to append to. Without it the records go to standard output.
    pub path: Option<PathBuf>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct OtelSection {
    /// OTLP/HTTP endpoint of a collector. Without it nothing is exported.
    pub endpoint: Option<String>,
    pub service_name: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ReloadSection {
    /// Watch the policy `file` or `dir`: the seconds between two checks. 0 turns it off. Default 5.
    pub watch_secs: Option<u64>,
    pub git: Option<GitSource>,
    pub s3: Option<S3Source>,
}

/// A git repository polled for the policy. The checkout lives under `workdir`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GitSource {
    pub url: String,
    #[serde(default = "default_ref")]
    pub reference: String,
    /// Directory inside the repository that holds the `.strig` files. Default: the root.
    #[serde(default)]
    pub path: String,
    pub workdir: PathBuf,
    #[serde(default = "default_poll")]
    pub poll_secs: u64,
}

/// An S3 object polled for the policy; the ETag says when it changed.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct S3Source {
    pub bucket: String,
    pub key: String,
    pub region: String,
    /// For S3 compatible stores. Default `https://s3.<region>.amazonaws.com`.
    pub endpoint: Option<String>,
    /// Where the object is stored locally. Default: a `strig-policy` directory under the system
    /// temporary directory.
    pub workdir: Option<PathBuf>,
    #[serde(default = "default_poll")]
    pub poll_secs: u64,
}

impl S3Source {
    /// The local directory the object is written to.
    pub fn workdir(&self) -> PathBuf {
        self.workdir
            .clone()
            .unwrap_or_else(|| std::env::temp_dir().join("strig-policy"))
    }
}

fn default_ref() -> String {
    "main".into()
}
fn default_poll() -> u64 {
    30
}

/// Why a configuration was refused: every problem, one per line.
#[derive(Debug, thiserror::Error)]
#[error("{}", .0.join("\n"))]
pub struct ConfigError(pub Vec<String>);

impl Config {
    /// Reads a TOML file.
    ///
    /// # Errors
    ///
    /// The file cannot be read, is not TOML, or has a key or a value the schema does not know.
    pub fn from_file(path: &Path) -> Result<Self, ConfigError> {
        let text =
            std::fs::read_to_string(path).map_err(|error| ConfigError(vec![format!("{}: {error}", path.display())]))?;
        Self::from_toml(&text).map_err(|ConfigError(lines)| {
            ConfigError(lines.into_iter().map(|l| format!("{}: {l}", path.display())).collect())
        })
    }

    pub fn from_toml(text: &str) -> Result<Self, ConfigError> {
        toml::from_str(text).map_err(|error| ConfigError(vec![error.to_string().trim_end().replace('\n', " | ")]))
    }

    pub fn shutdown_grace(&self) -> Duration {
        Duration::from_secs(self.server.shutdown_grace_secs)
    }

    /// Checks the whole configuration. Nothing is opened or read, except the key files and
    /// variables that must exist.
    ///
    /// # Errors
    ///
    /// Every problem found.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let mut problems = Vec::new();
        let mut add = |message: String| problems.push(message);

        if self.server.max_connections == 0 {
            add("server.max_connections: must be greater than 0".into());
        }
        let remote = self.reload.git.is_some() || self.reload.s3.is_some();
        match (&self.policy.file, &self.policy.dir) {
            (None, None) if !remote => add("policy: set `file` or `dir` (or `reload.git` / `reload.s3`)".into()),
            (Some(_), Some(_)) => add("policy: set `file` or `dir`, not both".into()),
            (Some(_) | None, Some(_) | None) if remote && (self.policy.file.is_some() || self.policy.dir.is_some()) => {
                add("policy: `file` / `dir` and `reload.git` / `reload.s3` are alternatives; set one".into());
            }
            _ => {}
        }
        if self.store.kind == StoreKind::Postgres && self.store.postgres.url.as_deref().unwrap_or("").is_empty() {
            add("store.postgres.url: required when store.kind = \"postgres\" (or set STRIG_DATABASE_URL)".into());
        }
        if self.store.kind == StoreKind::Redis {
            if self.store.redis.url.as_deref().unwrap_or("").is_empty() {
                add("store.redis.url: required when store.kind = \"redis\" (or set STRIG_REDIS_URL)".into());
            }
            if self.store.redis.prefix.is_empty() || self.store.redis.prefix.contains(['{', '}']) {
                add("store.redis.prefix: must not be empty or contain braces".into());
            }
            if self.store.redis.poll_ms == 0 {
                add("store.redis.poll_ms: must be greater than 0".into());
            }
        }
        for (name, table) in [
            ("grants_table", &self.store.postgres.grants_table),
            ("tuples_table", &self.store.postgres.tuples_table),
            ("revision_sequence", &self.store.postgres.revision_sequence),
        ] {
            if !is_identifier(table) {
                add(format!("store.postgres.{name}: `{table}` is not a plain identifier"));
            }
        }
        if self.store.postgres.poll_ms == 0 {
            add("store.postgres.poll_ms: must be greater than 0".into());
        }
        if self.store.postgres.timeout_ms == 0 {
            add("store.postgres.timeout_ms: must be greater than 0".into());
        }

        self.validate_auth(&mut add);

        if self.write.enabled && self.auth.write == AuthMode::Unset {
            add("write.enabled: set `auth.write` (\"api_key\", \"jwt\" or \"any\")".into());
        }
        if self.authzen.enabled
            && let Some(issuer) = &self.authzen.issuer
            && !issuer.starts_with("https://")
        {
            add("authzen.issuer: must be an https URL".into());
        }
        if self.envoy.enabled {
            if self.envoy.routes.is_empty() {
                add("envoy.routes: at least one route (without routes every request is denied)".into());
            }
            for (i, route) in self.envoy.routes.iter().enumerate() {
                if route.public {
                    continue;
                }
                if route.permission.is_none() || route.resource_kind.is_none() || route.resource_id.is_none() {
                    add(format!(
                        "envoy.routes[{i}]: set `public = true`, or `permission`, `resource_kind` and `resource_id`"
                    ));
                }
            }
        }
        if let Some(tls) = &self.server.tls {
            for (name, path) in [("cert", &tls.cert), ("key", &tls.key)] {
                if !path.is_file() {
                    add(format!("server.tls.{name}: {} is not a file", path.display()));
                }
            }
        }
        if let Some(git) = &self.reload.git {
            if git.poll_secs == 0 {
                add("reload.git.poll_secs: must be greater than 0".into());
            }
            if git.url.is_empty() || git.url.starts_with('-') {
                add("reload.git.url: must be a repository URL or path".into());
            }
            if git.reference.is_empty() || git.reference.starts_with('-') {
                add("reload.git.reference: must be a branch, a tag or a commit".into());
            }
            let escapes = std::path::Path::new(&git.path)
                .components()
                .any(|c| !matches!(c, std::path::Component::Normal(_) | std::path::Component::CurDir));
            if escapes {
                add("reload.git.path: must be a relative path inside the repository".into());
            }
        }
        if let Some(s3) = &self.reload.s3 {
            if s3.poll_secs == 0 {
                add("reload.s3.poll_secs: must be greater than 0".into());
            }
            if s3.bucket.is_empty() || s3.key.is_empty() || s3.region.is_empty() {
                add("reload.s3: `bucket`, `key` and `region` are required".into());
            }
            for name in ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"] {
                if std::env::var(name).unwrap_or_default().is_empty() {
                    add(format!("reload.s3: environment variable {name} is not set"));
                }
            }
        }
        if self.reload.git.is_some() && self.reload.s3.is_some() {
            add("reload: set `git` or `s3`, not both".into());
        }

        if problems.is_empty() {
            Ok(())
        } else {
            Err(ConfigError(problems))
        }
    }

    fn validate_auth(&self, add: &mut impl FnMut(String)) {
        let groups = [
            ("auth.decide", self.auth.decide),
            ("auth.write", self.auth.write),
            ("auth.metrics", self.auth.metrics),
        ];
        if self.auth.decide == AuthMode::Unset {
            add("auth.decide: set a mode (\"api_key\", \"jwt\", \"any\"), or \"none\" together with `auth.allow_unauthenticated = true`".into());
        }
        if self.auth.write == AuthMode::None {
            add("auth.write: the write API never runs without authentication".into());
        }
        for (name, mode) in groups {
            if mode == AuthMode::None && !self.auth.allow_unauthenticated {
                add(format!("{name}: \"none\" needs `auth.allow_unauthenticated = true`"));
            }
        }
        let uses = |wanted: AuthMode| groups.iter().any(|(_, m)| *m == wanted || *m == AuthMode::Any);
        if (uses(AuthMode::ApiKey)) && self.auth.keys.is_empty() {
            add("auth.keys: at least one key (a group uses api_key)".into());
        }
        if uses(AuthMode::Jwt) && self.auth.jwt.is_none() {
            add("auth.jwt: required (a group uses jwt)".into());
        }
        let mut ids = BTreeSet::new();
        for (i, key) in self.auth.keys.iter().enumerate() {
            if key.id.is_empty() || !ids.insert(key.id.as_str()) {
                add(format!("auth.keys[{i}].id: must be unique and not empty"));
            }
            let sources = usize::from(key.sha256.is_some())
                + usize::from(key.secret_env.is_some())
                + usize::from(key.secret_file.is_some());
            if sources != 1 {
                add(format!(
                    "auth.keys[{i}]: set exactly one of `sha256`, `secret_env`, `secret_file`"
                ));
            }
            if let Some(hash) = &key.sha256
                && (hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()))
            {
                add(format!("auth.keys[{i}].sha256: expected 64 hex characters"));
            }
            for scope in &key.scopes {
                if !["decide", "write", "metrics"].contains(&scope.as_str()) {
                    add(format!("auth.keys[{i}].scopes: unknown scope `{scope}`"));
                }
            }
        }
        if let Some(jwt) = &self.auth.jwt {
            if !jwt.jwks_url.starts_with("https://") && !jwt.jwks_url.starts_with("http://") {
                add("auth.jwt.jwks_url: must be an http(s) URL".into());
            }
            if jwt.audience.is_empty() || jwt.issuer.is_empty() {
                add("auth.jwt: `issuer` and `audience` must not be empty".into());
            }
            for algorithm in &jwt.algorithms {
                if ![
                    "RS256", "RS384", "RS512", "ES256", "ES384", "PS256", "PS384", "PS512", "EdDSA",
                ]
                .contains(&algorithm.as_str())
                {
                    add(format!(
                        "auth.jwt.algorithms: `{algorithm}` is not supported (asymmetric algorithms only)"
                    ));
                }
            }
        }
    }

    /// The configuration as it will run, without secrets, for the start-up log.
    pub fn summary(&self) -> String {
        let mut out = String::new();
        let _ = write!(
            out,
            "listen={} store={:?} use_roles={} authzen={} envoy={} write={}",
            self.server.listen,
            self.store.kind,
            self.store.use_roles,
            self.authzen.enabled,
            self.envoy.enabled,
            self.write.enabled
        );
        out
    }
}

fn is_identifier(text: &str) -> bool {
    let mut chars = text.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal() -> &'static str {
        "[policy]\nfile = \"p.strig\"\n[auth]\ndecide = \"api_key\"\n[[auth.keys]]\nid = \"a\"\nsecret_env = \"K\"\n"
    }

    #[test]
    fn minimal_config_is_valid() {
        Config::from_toml(minimal()).unwrap().validate().unwrap();
    }

    #[test]
    fn unknown_keys_are_refused() {
        let error = Config::from_toml("[server]\nlisten_on = \"x\"\n").unwrap_err();
        assert!(error.to_string().contains("listen_on"), "{error}");
    }

    #[test]
    fn no_authentication_needs_explicit_consent() {
        let config = Config::from_toml("[policy]\nfile = \"p\"\n[auth]\ndecide = \"none\"\n").unwrap();
        let error = config.validate().unwrap_err().to_string();
        assert!(error.contains("allow_unauthenticated"), "{error}");
        let config =
            Config::from_toml("[policy]\nfile = \"p\"\n[auth]\ndecide = \"none\"\nallow_unauthenticated = true\n")
                .unwrap();
        config.validate().unwrap();
    }

    #[test]
    fn an_unset_auth_mode_refuses_to_start() {
        let error = Config::from_toml("[policy]\nfile = \"p\"\n")
            .unwrap()
            .validate()
            .unwrap_err();
        assert!(error.to_string().contains("auth.decide"));
    }

    #[test]
    fn the_write_api_never_runs_open() {
        let toml = "[policy]\nfile=\"p\"\n[write]\nenabled=true\n[auth]\ndecide=\"none\"\nwrite=\"none\"\nallow_unauthenticated=true\n";
        let error = Config::from_toml(toml).unwrap().validate().unwrap_err().to_string();
        assert!(error.contains("auth.write"), "{error}");
    }

    #[test]
    fn every_problem_is_reported_at_once() {
        let toml = "[store]\nkind=\"postgres\"\n[auth]\ndecide=\"jwt\"\n";
        let ConfigError(lines) = Config::from_toml(toml).unwrap().validate().unwrap_err();
        assert!(lines.len() >= 3, "{lines:?}");
    }

    #[test]
    fn a_table_name_cannot_carry_sql() {
        let toml = format!("{}[store.postgres]\ngrants_table=\"a; drop table b\"\n", minimal());
        assert!(Config::from_toml(&toml).unwrap().validate().is_err());
    }
}
