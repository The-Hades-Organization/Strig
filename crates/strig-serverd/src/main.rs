//! `strig-server`: the Strig decision server as one deployable binary.
//!
//! Configuration is a TOML file (`--config`), overridden by environment variables and flags. See
//! `docs/server.md` for every key.

mod app;
mod audit_tail;
mod auth;
mod config;
mod otel;
mod policy;
mod reload;
mod remote;
mod source;
mod store;
mod strict;

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use strig::{AuditLevel, Auditor, JsonLinesAudit};
use strig_server::{AuthzenConfig, DecisionServer, ServerConfig};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing_subscriber::EnvFilter;

use crate::auth::{Authenticator, Guard, Scope, require};
use crate::config::{AuthMode, Config, LogFormat, StoreKind};
use crate::policy::{Origin, PolicyHandle};
use crate::source::Source;

#[derive(Parser, Debug)]
#[command(name = "strig-server", version, about = "The Strig decision server")]
struct Cli {
    /// TOML configuration file.
    #[arg(long, short, env = "STRIG_CONFIG")]
    config: Option<PathBuf>,
    /// Address of the HTTP API.
    #[arg(long, env = "STRIG_LISTEN")]
    listen: Option<std::net::SocketAddr>,
    /// Policy file (`.strig` or JSON).
    #[arg(long, env = "STRIG_POLICY_FILE")]
    policy_file: Option<PathBuf>,
    /// Directory of `.strig` files.
    #[arg(long, env = "STRIG_POLICY_DIR")]
    policy_dir: Option<PathBuf>,
    /// Store: memory, postgres or redis.
    #[arg(long, env = "STRIG_STORE")]
    store: Option<String>,
    #[arg(long, env = "STRIG_DATABASE_URL", hide_env_values = true)]
    database_url: Option<String>,
    #[arg(long, env = "STRIG_REDIS_URL", hide_env_values = true)]
    redis_url: Option<String>,
    /// Authentication mode of the decision routes: api_key, jwt, any or none.
    #[arg(long, env = "STRIG_AUTH_DECIDE")]
    auth_decide: Option<String>,
    /// Allow a group to run without authentication.
    #[arg(long, env = "STRIG_ALLOW_UNAUTHENTICATED")]
    allow_unauthenticated: bool,
    #[arg(long, env = "STRIG_LOG_LEVEL")]
    log_level: Option<String>,
    /// json or text.
    #[arg(long, env = "STRIG_LOG_FORMAT")]
    log_format: Option<String>,
    /// Validate the configuration and the policy, print the result and exit.
    #[arg(long)]
    check: bool,
}

fn mode(text: &str) -> Result<AuthMode, String> {
    Ok(match text {
        "api_key" => AuthMode::ApiKey,
        "jwt" => AuthMode::Jwt,
        "any" => AuthMode::Any,
        "none" => AuthMode::None,
        other => return Err(format!("auth mode `{other}`: expected api_key, jwt, any or none")),
    })
}

fn overlay(mut config: Config, cli: &Cli) -> Result<Config, String> {
    if let Some(v) = cli.listen {
        config.server.listen = v;
    }
    if let Some(v) = &cli.policy_file {
        config.policy.file = Some(v.clone());
    }
    if let Some(v) = &cli.policy_dir {
        config.policy.dir = Some(v.clone());
    }
    if let Some(v) = &cli.store {
        config.store.kind = match v.as_str() {
            "memory" => StoreKind::Memory,
            "postgres" => StoreKind::Postgres,
            "redis" => StoreKind::Redis,
            other => return Err(format!("store `{other}`: expected memory, postgres or redis")),
        };
    }
    if let Some(v) = &cli.database_url {
        config.store.postgres.url = Some(v.clone());
    }
    if let Some(v) = &cli.redis_url {
        config.store.redis.url = Some(v.clone());
    }
    if let Some(v) = &cli.auth_decide {
        config.auth.decide = mode(v)?;
    }
    if cli.allow_unauthenticated {
        config.auth.allow_unauthenticated = true;
    }
    if let Some(v) = &cli.log_level {
        config.log.level = v.clone();
    }
    if let Some(v) = &cli.log_format {
        config.log.format = match v.as_str() {
            "json" => LogFormat::Json,
            "text" => LogFormat::Text,
            other => return Err(format!("log format `{other}`: expected json or text")),
        };
    }
    Ok(config)
}

fn init_logging(config: &Config) -> Result<otel::Guard, String> {
    use tracing_subscriber::Layer as _;
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::util::SubscriberInitExt;

    let (export, guard) = otel::layer(&config.otel)?;
    let filter = EnvFilter::try_new(&config.log.level).unwrap_or_else(|_| EnvFilter::new("info"));
    let format = match config.log.format {
        LogFormat::Json => tracing_subscriber::fmt::layer().json().boxed(),
        LogFormat::Text => tracing_subscriber::fmt::layer().boxed(),
    };
    tracing_subscriber::registry()
        .with(export)
        .with(format.with_filter(filter))
        .try_init()
        .map_err(|e| e.to_string())?;
    Ok(guard)
}

fn server_config(config: &Config) -> ServerConfig {
    let l = &config.limits;
    let mut out = ServerConfig::default();
    if let Some(v) = l.max_body_bytes {
        out = out.with_max_body_bytes(v);
    }
    if let Some(v) = l.max_batch {
        out = out.with_max_batch(v);
    }
    if let Some(v) = l.max_resources {
        out = out.with_max_resources(v);
    }
    if let Some(v) = l.max_contextual_tuples {
        out = out.with_max_contextual_tuples(v);
    }
    if let Some(v) = l.default_timeout_ms {
        out = out.with_default_timeout(Duration::from_millis(v));
    }
    if let Some(v) = l.max_timeout_ms {
        out = out.with_max_timeout(Duration::from_millis(v));
    }
    if let Some(v) = l.max_work {
        out = out.with_max_work(v);
    }
    if let Some(v) = l.max_concurrent_work {
        out = out.with_max_concurrent_work(v);
    }
    if let Some(v) = l.max_revision_waiters {
        out = out.with_max_revision_waiters(v);
    }
    out
}

/// The auditor of governed writes, at the level that chains records by hash. With a file, the chain
/// goes on from the last record in it.
fn auditor(config: &Config, check_only: bool) -> Result<Arc<Auditor>, String> {
    let mut last = None;
    let sink: Arc<dyn strig::AuditSink> = match &config.audit.path {
        Some(path) => {
            last =
                audit_tail::last_hash(path, !check_only).map_err(|e| format!("audit.path {}: {e}", path.display()))?;
            let file = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .map_err(|e| format!("audit.path {}: {e}", path.display()))?;
            Arc::new(JsonLinesAudit::new(file))
        }
        None => Arc::new(JsonLinesAudit::new(std::io::stdout())),
    };
    let auditor = Auditor::new(AuditLevel::Forensic, sink);
    Ok(Arc::new(match last {
        Some(hash) => {
            tracing::info!(chain_head = %hash, "the audit chain goes on from the last record");
            auditor.resume_chain(hash)
        }
        None => auditor,
    }))
}

async fn shutdown_signal() {
    let ctrl_c = tokio::signal::ctrl_c();
    #[cfg(unix)]
    {
        let mut term =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("signal handler");
        tokio::select! { _ = ctrl_c => {}, _ = term.recv() => {} }
    }
    #[cfg(not(unix))]
    let _ = ctrl_c.await;
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let loaded = match &cli.config {
        Some(path) => Config::from_file(path).map_err(|e| e.to_string()),
        None => Ok(Config::default()),
    };
    let config = match loaded
        .and_then(|c| overlay(c, &cli))
        .and_then(|c| c.validate().map(|()| c).map_err(|e| e.to_string()))
    {
        Ok(config) => config,
        Err(message) => {
            eprintln!("strig-server: invalid configuration:\n{message}");
            return ExitCode::from(2);
        }
    };
    let _otel = match init_logging(&config) {
        Ok(guard) => guard,
        Err(message) => {
            eprintln!("strig-server: {message}");
            return ExitCode::from(2);
        }
    };
    match run(config, cli.check).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            tracing::error!("{message}");
            eprintln!("strig-server: {message}");
            ExitCode::FAILURE
        }
    }
}

async fn run(config: Config, check_only: bool) -> Result<(), String> {
    let mut remote = remote::Remote::from_config(&config);
    if let Some(remote) = remote.as_mut() {
        remote.sync().await.map_err(|e| format!("policy source: {e}"))?;
    }
    let origin = match (&remote, &config.policy.file, &config.policy.dir) {
        (Some(remote), _, _) => remote.origin(),
        (None, Some(file), _) => Origin::File(file.clone()),
        (None, _, Some(dir)) => Origin::Dir(dir.clone()),
        _ => return Err("no policy".into()),
    };
    let authenticator = Arc::new(Authenticator::from_config(&config)?);
    let audit = auditor(&config, check_only)?;
    let handle = Arc::new(PolicyHandle::empty());
    let loaded = reload::initial(&origin, config.policy.version.as_deref(), Some(&audit), &handle).await?;
    if check_only {
        println!("ok: policy {} loaded, configuration valid", loaded.policy_hash);
        return Ok(());
    }
    tracing::info!(config = %config.summary(), policy_hash = %loaded.policy_hash, "starting");
    for group in app::open_groups(&config, &authenticator) {
        tracing::warn!(group, "this route group runs WITHOUT authentication by explicit choice");
    }

    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new()
        .install_recorder()
        .map_err(|e| format!("metrics: {e}"))?;
    let backend = store::open(&config).await?;
    tracing::info!(store = backend.name(), "store opened");
    backend.seed(&loaded.grants, &loaded.tuples).await?;
    let poll = match config.store.kind {
        StoreKind::Memory => None,
        StoreKind::Postgres => Some(config.store.postgres.poll_ms),
        StoreKind::Redis => Some(config.store.redis.poll_ms),
    };
    let source = Arc::new(Source::new(
        Arc::clone(&handle),
        backend,
        poll.map(Duration::from_millis),
    ));
    source
        .refresh(true)
        .await
        .map_err(|e| format!("the store could not be read: {e}"))?;

    let (stop_tx, stop_rx) = watch::channel(false);
    let mut tasks = Vec::new();
    if let Some(ms) = poll {
        tasks.push(tokio::spawn(reload::poll_store(
            Arc::clone(&source),
            Duration::from_millis(ms),
            stop_rx.clone(),
        )));
    }
    let watch_secs = remote
        .as_ref()
        .map_or_else(|| config.reload.watch_secs.unwrap_or(5), |r| r.poll().as_secs());
    if watch_secs > 0 {
        tasks.push(tokio::spawn(reload::watch_files(
            origin.clone(),
            remote.take(),
            config.policy.version.clone(),
            Some(Arc::clone(&audit)),
            Arc::clone(&source),
            Duration::from_secs(watch_secs),
            stop_rx.clone(),
        )));
    }

    // Decision routes (and AuthZEN), behind the `decide` credentials.
    let mut server = DecisionServer::new(Arc::clone(&source) as Arc<dyn strig_server::DecisionSource>)
        .with_config(server_config(&config));
    if config.authzen.enabled {
        let mut authzen = AuthzenConfig::default().with_reasons(config.authzen.reasons);
        if let Some(issuer) = &config.authzen.issuer {
            authzen = authzen.with_issuer(issuer.clone()).map_err(|e| e.to_string())?;
        }
        server = server.with_authzen(authzen);
    }
    #[cfg(feature = "envoy")]
    let envoy = if config.envoy.enabled {
        Some(envoy_service(&config, &server)?)
    } else {
        None
    };
    let decisions = server.router().layer(axum::middleware::from_fn_with_state(
        Guard {
            auth: Arc::clone(&authenticator),
            scope: Scope::Decide,
        },
        require,
    ));

    let metrics_guard = (!authenticator.is_open(Scope::Metrics)).then(|| Guard {
        auth: Arc::clone(&authenticator),
        scope: Scope::Metrics,
    });
    let ops = app::Ops {
        source: Arc::clone(&source),
        metrics: recorder,
    };
    let mut api = decisions;
    if config.write.enabled {
        api = api.merge(app::admin_router(Arc::clone(&source), Arc::clone(&authenticator)));
    }
    let mut admin_listener = None;
    if let Some(addr) = config.server.admin_listen {
        let listener = TcpListener::bind(addr)
            .await
            .map_err(|e| format!("admin_listen {addr}: {e}"))?;
        // Probes and metrics have their own port; metrics follow the `metrics` mode there.
        let router = app::ops_router(ops, metrics_guard);
        admin_listener = Some((listener, router));
    } else {
        api = api.merge(app::ops_router(ops, metrics_guard));
    }
    let api = api.layer(axum::middleware::from_fn(app::observe));

    let listener = TcpListener::bind(config.server.listen)
        .await
        .map_err(|e| format!("listen {}: {e}", config.server.listen))?;
    let tls = config.server.tls.as_ref().map(app::tls_acceptor).transpose()?;
    tracing::info!(addr = %config.server.listen, tls = tls.is_some(), "listening");

    let grace = config.shutdown_grace();
    let (done_tx, done_rx) = watch::channel(false);
    let wait = |mut rx: watch::Receiver<bool>| async move {
        let _ = rx.wait_for(|stop| *stop).await;
    };
    let mut servers = vec![tokio::spawn(app::serve(
        listener,
        api,
        tls.clone(),
        config.server.max_connections,
        wait(done_rx.clone()),
        grace,
    ))];
    if let Some((listener, router)) = admin_listener {
        servers.push(tokio::spawn(app::serve(
            listener,
            router,
            tls,
            config.server.max_connections,
            wait(done_rx.clone()),
            grace,
        )));
    }
    #[cfg(feature = "envoy")]
    if let Some((service, addr)) = envoy {
        let listener = TcpListener::bind(addr)
            .await
            .map_err(|e| format!("envoy.listen {addr}: {e}"))?;
        let rx = done_rx.clone();
        servers.push(tokio::spawn(async move {
            if let Err(error) = service.serve(listener, wait(rx)).await {
                tracing::error!(error = %error, "the Envoy service stopped");
            }
        }));
    }

    shutdown_signal().await;
    tracing::info!("shutting down");
    let _ = stop_tx.send(true);
    let _ = done_tx.send(true);
    for server in servers {
        let _ = server.await;
    }
    for task in tasks {
        let _ = task.await;
    }
    Ok(())
}

#[cfg(feature = "envoy")]
fn envoy_service(
    config: &Config,
    server: &DecisionServer,
) -> Result<(strig_server::EnvoyService, std::net::SocketAddr), String> {
    use strig_server::{EnvoyConfig, ResourceTemplate, RouteRule};
    let e = &config.envoy;
    let mut cfg = EnvoyConfig::default().with_reasons(e.reasons);
    if let Some(header) = &e.subject_header {
        cfg = cfg.with_subject_header(header).map_err(|x| x.to_string())?;
    }
    if let Some(header) = &e.roles_header {
        cfg = cfg.with_roles_header(header).map_err(|x| x.to_string())?;
    }
    for route in &e.routes {
        let rule = if route.public {
            RouteRule::public()
        } else {
            RouteRule::require(
                route.permission.clone().unwrap_or_default(),
                ResourceTemplate::new(
                    route.resource_kind.clone().unwrap_or_default(),
                    route.resource_id.clone().unwrap_or_default(),
                ),
            )
        };
        cfg = cfg
            .with_route(&route.methods, &route.pattern, rule)
            .map_err(|x| x.to_string())?;
    }
    let addr = e
        .listen
        .unwrap_or_else(|| std::net::SocketAddr::from(([0, 0, 0, 0], 9191)));
    Ok((server.envoy_service(cfg), addr))
}
