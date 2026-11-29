//! The routers and the listeners: decisions, the write API, probes and metrics.

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Extension, Json, Router};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder;
use hyper_util::server::graceful::GracefulShutdown;
use hyper_util::service::TowerToHyperService;
use metrics_exporter_prometheus::PrometheusHandle;
use serde::Deserialize;
use serde_json::json;
use strig::{Grant, Mutation, RoleAssignment, Subject, Tuple};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

use crate::auth::{Authenticator, Guard, Principal, Scope, require};
use crate::config::{Config, TlsSection};
use crate::source::{REVISION_SCOPE, Source};
use crate::store::{Data, Op, Refused, WriteError};

fn error(status: StatusCode, code: &str, message: impl Into<String>) -> Response {
    let body = json!({ "error": { "code": code, "message": message.into() } });
    (status, Json(body)).into_response()
}

// ---- probes and metrics -------------------------------------------------------------------------

#[derive(Clone)]
pub struct Ops {
    pub source: Arc<Source>,
    pub metrics: PrometheusHandle,
}

async fn healthz() -> &'static str {
    "ok"
}

async fn readyz(State(ops): State<Ops>) -> Response {
    if ops.source.ready() {
        (StatusCode::OK, "ready").into_response()
    } else {
        error(
            StatusCode::SERVICE_UNAVAILABLE,
            "not_ready",
            "the policy or the store is not loaded",
        )
    }
}

async fn metrics_text(State(ops): State<Ops>) -> String {
    ops.metrics.render()
}

/// `/healthz` and `/readyz` are open (they say nothing about the data); `/metrics` is guarded when
/// `guard` is given.
pub fn ops_router(ops: Ops, guard: Option<Guard>) -> Router {
    let mut metrics = Router::new()
        .route("/metrics", get(metrics_text))
        .with_state(ops.clone());
    if let Some(guard) = guard {
        metrics = metrics.layer(middleware::from_fn_with_state(guard, require));
    }
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .with_state(ops)
        .merge(metrics)
}

// ---- write API ----------------------------------------------------------------------------------

#[derive(Clone)]
struct Admin {
    source: Arc<Source>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RoleBody {
    subject: Subject,
    role: RoleAssignment,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Judges `op` (grants and roles go through the governance of the policy), writes it and refreshes
/// the snapshot, so the answer already carries the revision a following check can require.
async fn write(admin: &Admin, principal: &Principal, op: Op) -> Response {
    let Some(policy) = admin.source.policy().get() else {
        return error(StatusCode::SERVICE_UNAVAILABLE, "not_ready", "no policy loaded");
    };
    let backend = admin.source.backend();
    let actor = Subject::user(principal.0.clone());
    // The store calls this over the data as it is when the write lands, inside its own lock
    // (advisory lock, WATCH or mutex), so concurrent writers cannot each pass on stale data.
    let judge = |data: &Data| -> Result<(), Refused> {
        let Op::Mutation(mutation) = &op else { return Ok(()) };
        let tuples: strig::InMemoryTuples = data.tuples.iter().cloned().collect();
        policy
            .governance
            .at(now_ms())
            .apply(&policy.engine, &actor, &data.grants, mutation, Some(&tuples))
            .map(|_| ())
            .map_err(|violations| {
                Refused(
                    violations
                        .iter()
                        .map(|v| json!({ "invariant": v.invariant, "message": v.message }))
                        .collect(),
                )
            })
    };
    let applied = match backend.commit(&op, &judge).await {
        Ok(change) => change.is_some(),
        Err(WriteError::Refused(Refused(list))) => {
            metrics::counter!("strig_write_total", "outcome" => "refused").increment(1);
            let body = json!({ "error": { "code": "refused", "message": "governance refused the change", "violations": list } });
            return (StatusCode::UNPROCESSABLE_ENTITY, Json(body)).into_response();
        }
        Err(WriteError::Store(e)) => return store_failed(&e),
    };
    if let Err(e) = admin.source.refresh(true).await {
        return store_failed(&e);
    }
    metrics::counter!("strig_write_total", "outcome" => if applied { "applied" } else { "unchanged" }).increment(1);
    let revision = backend
        .revision()
        .await
        .map_or_else(|_| String::new(), |r| format!("{REVISION_SCOPE}@{r}"));
    Json(json!({ "applied": applied, "revision": revision })).into_response()
}

fn store_failed(message: &str) -> Response {
    tracing::error!(error = %message, "a write failed");
    metrics::counter!("strig_write_total", "outcome" => "error").increment(1);
    error(
        StatusCode::SERVICE_UNAVAILABLE,
        "store_unavailable",
        "the store could not complete the write",
    )
}

async fn put_grant(State(a): State<Admin>, Extension(p): Extension<Principal>, Json(grant): Json<Grant>) -> Response {
    write(&a, &p, Op::Mutation(Mutation::Add(grant))).await
}

async fn delete_grant(State(a): State<Admin>, Extension(p): Extension<Principal>, Path(id): Path<String>) -> Response {
    write(&a, &p, Op::Mutation(Mutation::Remove { id })).await
}

async fn put_tuple(State(a): State<Admin>, Extension(p): Extension<Principal>, Json(tuple): Json<Tuple>) -> Response {
    write(&a, &p, Op::PutTuple(tuple)).await
}

async fn delete_tuple(
    State(a): State<Admin>,
    Extension(p): Extension<Principal>,
    Json(tuple): Json<Tuple>,
) -> Response {
    write(&a, &p, Op::DeleteTuple(tuple)).await
}

async fn assign_role(State(a): State<Admin>, Extension(p): Extension<Principal>, Json(b): Json<RoleBody>) -> Response {
    write(
        &a,
        &p,
        Op::Mutation(Mutation::AssignRole {
            subject: b.subject,
            role: b.role,
        }),
    )
    .await
}

async fn revoke_role(State(a): State<Admin>, Extension(p): Extension<Principal>, Json(b): Json<RoleBody>) -> Response {
    write(
        &a,
        &p,
        Op::Mutation(Mutation::RevokeRole {
            subject: b.subject,
            role: b.role,
        }),
    )
    .await
}

async fn roles_of(State(a): State<Admin>, Path((kind, id)): Path<(String, String)>) -> Response {
    match a.source.backend().roles_of(&kind, &id).await {
        Ok(roles) => Json(json!({ "roles": roles })).into_response(),
        Err(e) => store_failed(&e),
    }
}

/// The write routes, behind the `write` credentials.
pub fn admin_router(source: Arc<Source>, auth: Arc<Authenticator>) -> Router {
    let admin = Admin { source };
    Router::new()
        .route("/admin/v1/grants", post(put_grant))
        .route("/admin/v1/grants/{id}", delete(delete_grant))
        .route("/admin/v1/tuples", post(put_tuple).delete(delete_tuple))
        .route("/admin/v1/roles", post(assign_role).delete(revoke_role))
        .route("/admin/v1/roles/{kind}/{id}", get(roles_of))
        .layer(middleware::from_fn_with_state(
            Guard {
                auth,
                scope: Scope::Write,
            },
            require,
        ))
        .with_state(admin)
}

/// Counts and times every request by route and status.
pub async fn observe(request: axum::extract::Request, next: Next) -> Response {
    let method = request.method().to_string();
    let route = request
        .extensions()
        .get::<axum::extract::MatchedPath>()
        .map_or_else(|| "unmatched".to_owned(), |p| p.as_str().to_owned());
    let started = std::time::Instant::now();
    let response = next.run(request).await;
    metrics::counter!("strig_http_requests_total", "method" => method, "route" => route, "status" => response.status().as_u16().to_string())
        .increment(1);
    metrics::histogram!("strig_http_request_seconds").record(started.elapsed().as_secs_f64());
    response
}

// ---- listeners ----------------------------------------------------------------------------------

/// A TLS acceptor from the certificate chain and key files. HTTP/1.1 and h2.
///
/// # Errors
///
/// A file that cannot be read or holds no certificate or key.
pub fn tls_acceptor(tls: &TlsSection) -> Result<TlsAcceptor, String> {
    let certs = rustls_pemfile::certs(&mut std::io::BufReader::new(
        std::fs::File::open(&tls.cert).map_err(|e| format!("{}: {e}", tls.cert.display()))?,
    ))
    .collect::<Result<Vec<_>, _>>()
    .map_err(|e| format!("{}: {e}", tls.cert.display()))?;
    if certs.is_empty() {
        return Err(format!("{}: no certificate", tls.cert.display()));
    }
    let key = rustls_pemfile::private_key(&mut std::io::BufReader::new(
        std::fs::File::open(&tls.key).map_err(|e| format!("{}: {e}", tls.key.display()))?,
    ))
    .map_err(|e| format!("{}: {e}", tls.key.display()))?
    .ok_or_else(|| format!("{}: no private key", tls.key.display()))?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| e.to_string())?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(config)))
}

/// Serves `router` on `listener` until `shutdown` completes, then waits up to `grace` for requests
/// in flight.
pub async fn serve(
    listener: TcpListener,
    router: Router,
    tls: Option<TlsAcceptor>,
    shutdown: impl Future<Output = ()>,
    grace: Duration,
) {
    let graceful = GracefulShutdown::new();
    tokio::pin!(shutdown);
    loop {
        let (stream, peer): (_, SocketAddr) = tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok(pair) => pair,
                Err(error) => {
                    tracing::warn!(error = %error, "accept failed");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            },
            () = &mut shutdown => break,
        };
        let service = TowerToHyperService::new(router.clone());
        let watcher = graceful.watcher();
        let tls = tls.clone();
        tokio::spawn(async move {
            let builder = Builder::new(TokioExecutor::new());
            let result = match tls {
                Some(acceptor) => match acceptor.accept(stream).await {
                    Ok(stream) => {
                        watcher
                            .watch(builder.serve_connection_with_upgrades(TokioIo::new(stream), service))
                            .await
                    }
                    Err(error) => {
                        tracing::debug!(%peer, error = %error, "tls handshake failed");
                        return;
                    }
                },
                None => {
                    watcher
                        .watch(builder.serve_connection_with_upgrades(TokioIo::new(stream), service))
                        .await
                }
            };
            if let Err(error) = result {
                tracing::debug!(%peer, error = %error, "connection ended");
            }
        });
    }
    drop(listener);
    if tokio::time::timeout(grace, graceful.shutdown()).await.is_err() {
        tracing::warn!("grace period over, closing connections still open");
    }
}

/// Tells whether the config asks for the open mode of any group, for the start-up warning.
pub fn open_groups(config: &Config, auth: &Authenticator) -> Vec<&'static str> {
    let _ = config;
    [
        (Scope::Decide, "decide"),
        (Scope::Write, "write"),
        (Scope::Metrics, "metrics"),
    ]
    .into_iter()
    .filter(|(scope, _)| auth.is_open(*scope))
    .map(|(_, name)| name)
    .collect()
}
