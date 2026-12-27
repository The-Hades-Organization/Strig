//! The routers and the listeners: decisions, the write API, probes and metrics.

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::{Body, Bytes};
use axum::extract::{FromRequest, Path, Request, State};
use axum::http::{Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Extension, Json, Router};
use hyper::service::Service;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder;
use hyper_util::server::graceful::GracefulConnection;
use hyper_util::service::TowerToHyperService;
use metrics_exporter_prometheus::PrometheusHandle;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use strig::{Grant, Mutation, RoleAssignment, Subject, Tuple};
use tokio::net::TcpListener;
use tokio::sync::{Notify, Semaphore};
use tokio_rustls::TlsAcceptor;

use crate::auth::{Authenticator, Guard, Principal, Scope, require};
use crate::config::{Config, TlsSection};
use crate::source::{REVISION_SCOPE, Source};
use crate::store::{Data, Op, Refused, WriteError, same_slot};
use crate::strict::ignored_field;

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

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RoleBody {
    subject: Subject,
    role: RoleAssignment,
}

/// Time the body of a write has to arrive.
const WRITE_BODY: Duration = Duration::from_secs(10);

/// The body of a write, refused when it holds a field nothing reads. A misspelled `validUntil` would
/// otherwise be dropped in silence, and an access meant to end would not.
struct Written<T>(T);

impl<T, S> FromRequest<S> for Written<T>
where
    T: DeserializeOwned + Serialize,
    S: Send + Sync,
{
    type Rejection = Response;

    async fn from_request(request: Request, state: &S) -> Result<Self, Response> {
        let (parts, body) = request.into_parts();
        let read = Bytes::from_request(Request::from_parts(parts.clone(), body), state);
        let bytes = tokio::time::timeout(WRITE_BODY, read)
            .await
            .map_err(|_| {
                error(
                    StatusCode::REQUEST_TIMEOUT,
                    "body_timeout",
                    "the body did not arrive in time",
                )
            })?
            .map_err(IntoResponse::into_response)?;
        let Json(value) = Json::<T>::from_request(Request::from_parts(parts, Body::from(bytes.clone())), state)
            .await
            .map_err(IntoResponse::into_response)?;
        let ignored = serde_json::from_slice::<Value>(&bytes)
            .and_then(|given| Ok(ignored_field(&given, &serde_json::to_value(&value)?, String::new())))
            .map_err(|e| error(StatusCode::BAD_REQUEST, "invalid_body", e.to_string()))?;
        match ignored {
            Some(field) => Err(error(
                StatusCode::BAD_REQUEST,
                "unknown_field",
                format!("unknown field `{field}`"),
            )),
            None => Ok(Self(value)),
        }
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// `mutation` as governance has to see it. When the stored roles are in use, a subject is its kind, its
/// id and those roles: a role, principal or attribute the body claims could pass a clash off as old, or a
/// `deny` as already over. The store keeps one assignment per role and scope, so a revoke takes the
/// stored one, whatever its window, and an assignment that covers less than the stored one takes that
/// away first.
fn judged(mutation: &Mutation, data: &Data) -> Vec<Mutation> {
    let (Mutation::AssignRole { subject, role } | Mutation::RevokeRole { subject, role }) = mutation else {
        return vec![mutation.clone()];
    };
    let Some(roles) = data.roles_of(subject) else {
        return vec![mutation.clone()];
    };
    let mut subject = match &subject.id {
        Some(id) if subject.kind == "user" => Subject::user(id.clone()),
        Some(id) => Subject::of_kind(subject.kind.clone(), id.clone()),
        None => return vec![mutation.clone()],
    };
    subject.roles = roles;
    let stored = subject.roles.iter().find(|r| same_slot(r, role)).cloned();
    match (mutation, stored) {
        (Mutation::RevokeRole { .. }, Some(role)) => vec![Mutation::RevokeRole { subject, role }],
        (Mutation::AssignRole { .. }, Some(old)) if old != *role => {
            let mut without = subject.clone();
            without.roles.retain(|r| *r != old);
            let keeps = role.valid_from.unwrap_or(0) <= old.valid_from.unwrap_or(0)
                && role.valid_until.unwrap_or(u64::MAX) >= old.valid_until.unwrap_or(u64::MAX);
            let assign = Mutation::AssignRole {
                subject: without,
                role: role.clone(),
            };
            if keeps {
                vec![assign]
            } else {
                vec![Mutation::RevokeRole { subject, role: old }, assign]
            }
        }
        (Mutation::RevokeRole { .. }, None) => vec![Mutation::RevokeRole {
            subject,
            role: role.clone(),
        }],
        _ => vec![Mutation::AssignRole {
            subject,
            role: role.clone(),
        }],
    }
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
        let steps = judged(mutation, data);
        let tuples: strig::InMemoryTuples = data.tuples.iter().cloned().collect();
        let now = now_ms();
        // Whoever writes must pass without their stored roles, which never help them, and with them, as
        // a role they hold can be one they may not manage.
        let mut holder = actor.clone();
        holder.roles = data.roles_of(&actor).unwrap_or_default();
        let actors = [&holder, &actor];
        let actors = if holder.roles.is_empty() {
            &actors[1..]
        } else {
            &actors[..]
        };
        // Only one judgement goes on the record: the first that fails, or the last.
        let mut trials: Vec<_> = actors.iter().flat_map(|a| steps.iter().map(move |m| (*a, m))).collect();
        let last = trials.pop().unwrap_or((&actor, mutation));
        let (actor, mutation) = trials
            .into_iter()
            .find(|(actor, mutation)| {
                let rehearsal = policy.rehearsal.at(now);
                rehearsal
                    .apply(&policy.engine, actor, &data.grants, mutation, Some(&tuples))
                    .is_err()
            })
            .unwrap_or(last);
        policy
            .governance
            .at(now)
            .apply(&policy.engine, actor, &data.grants, mutation, Some(&tuples))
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

async fn put_grant(
    State(a): State<Admin>,
    Extension(p): Extension<Principal>,
    Written(grant): Written<Grant>,
) -> Response {
    write(&a, &p, Op::Mutation(Mutation::Add(grant))).await
}

async fn delete_grant(State(a): State<Admin>, Extension(p): Extension<Principal>, Path(id): Path<String>) -> Response {
    write(&a, &p, Op::Mutation(Mutation::Remove { id })).await
}

async fn put_tuple(
    State(a): State<Admin>,
    Extension(p): Extension<Principal>,
    Written(tuple): Written<Tuple>,
) -> Response {
    write(&a, &p, Op::PutTuple(tuple)).await
}

async fn delete_tuple(
    State(a): State<Admin>,
    Extension(p): Extension<Principal>,
    Written(tuple): Written<Tuple>,
) -> Response {
    write(&a, &p, Op::DeleteTuple(tuple)).await
}

async fn assign_role(
    State(a): State<Admin>,
    Extension(p): Extension<Principal>,
    Written(b): Written<RoleBody>,
) -> Response {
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

async fn revoke_role(
    State(a): State<Admin>,
    Extension(p): Extension<Principal>,
    Written(b): Written<RoleBody>,
) -> Response {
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

async fn all_roles(State(a): State<Admin>) -> Response {
    match a.source.backend().all_roles().await {
        Ok(roles) => {
            let roles: Vec<Value> = roles
                .iter()
                .map(|(s, role)| json!({ "subject": { "kind": s.kind, "id": s.id }, "role": role }))
                .collect();
            Json(json!({ "roles": roles })).into_response()
        }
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
        .route("/admin/v1/roles", post(assign_role).delete(revoke_role).get(all_roles))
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

/// The method as a metric label. HTTP lets a client invent methods, and each new label value is a new
/// series kept for the life of the process.
fn method_label(method: &Method) -> &'static str {
    match *method {
        Method::GET => "GET",
        Method::POST => "POST",
        Method::PUT => "PUT",
        Method::DELETE => "DELETE",
        Method::HEAD => "HEAD",
        Method::OPTIONS => "OPTIONS",
        Method::PATCH => "PATCH",
        Method::CONNECT => "CONNECT",
        Method::TRACE => "TRACE",
        _ => "OTHER",
    }
}

/// Counts and times every request by route and status.
pub async fn observe(request: Request, next: Next) -> Response {
    let method = method_label(request.method());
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
    let provider = crypto_provider();
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| e.to_string())?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(config)))
}

/// The TLS cryptography of the server, for its listeners and for Postgres.
///
/// rustls deprecated this provider for having no post-quantum key exchange, not for a flaw. The other one,
/// aws-lc-rs, needs a C toolchain in every build of the image.
#[allow(deprecated)]
pub fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Time a new connection has to finish the TLS handshake and send its first request.
const FIRST_REQUEST: Duration = Duration::from_secs(10);
/// Time an HTTP/1.1 connection may sit between requests, the head of the next one included.
const NEXT_REQUEST: Duration = Duration::from_secs(75);
/// How often a quiet HTTP/2 connection is asked whether the peer is still there, and how long it has
/// to answer.
const PING_EVERY: Duration = Duration::from_secs(30);
const PING_TIMEOUT: Duration = Duration::from_secs(10);

/// The requests of one connection.
#[derive(Default)]
struct Requests {
    /// The first one has arrived.
    started: bool,
    running: usize,
}

/// Counts a request as running until it is dropped.
struct Running(tokio::sync::watch::Sender<Requests>);

impl Running {
    fn start(requests: &tokio::sync::watch::Sender<Requests>) -> Self {
        requests.send_modify(|r| {
            r.started = true;
            r.running += 1;
        });
        Self(requests.clone())
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.0.send_modify(|r| r.running -= 1);
    }
}

/// Drives `connection`; once `ending` completes it takes no further request and ends after the current
/// one. When `ending` gives the requests of the connection, its slot is wanted: a peer that does not
/// close with nothing running is not waited for past [`LAST_WORDS`].
async fn run_until<C: GracefulConnection>(
    connection: C,
    ending: impl Future<Output = Option<tokio::sync::watch::Receiver<Requests>>>,
) -> Result<(), C::Error> {
    tokio::pin!(connection, ending);
    let wanted = tokio::select! {
        result = connection.as_mut() => return result,
        wanted = &mut ending => wanted,
    };
    connection.as_mut().graceful_shutdown();
    let Some(mut requests) = wanted else {
        return connection.await;
    };
    let idle = async {
        let _ = requests.wait_for(|r| r.running == 0).await;
        tokio::time::sleep(LAST_WORDS).await;
    };
    tokio::select! {
        result = connection => result,
        () = idle => Ok(()),
    }
}

/// Time a new connection has to send its request before it can be asked to make room.
const SETTLE_IN: Duration = Duration::from_secs(2);
/// Time a connection asked to make room has to deliver its last answer and close.
const LAST_WORDS: Duration = Duration::from_secs(5);
/// Most connections `max_connections` can allow.
const MAX_SLOTS: u32 = 1 << 20;
/// How often one more open connection is asked to make room, while a new one waits for a slot.
const MAKE_ROOM: Duration = Duration::from_millis(250);

/// Serves `router` on `listener`, at most `max_connections` at a time, until `shutdown` completes, then
/// waits up to `grace` for requests in flight.
///
/// When a connection arrives and every slot is taken, open ones are asked to make room, one at a time: an
/// idle one ends at once and a busy one after its request, so holding connections open is not enough to
/// keep others out.
pub async fn serve(
    listener: TcpListener,
    router: Router,
    tls: Option<TlsAcceptor>,
    max_connections: usize,
    shutdown: impl Future<Output = ()>,
    grace: Duration,
) {
    tokio::pin!(shutdown);
    let max = u32::try_from(max_connections).unwrap_or(u32::MAX).min(MAX_SLOTS);
    let slots = Arc::new(Semaphore::new(max as usize));
    let (closing, close) = tokio::sync::watch::channel(false);
    let make_room = Arc::new(Notify::new());
    'accepting: loop {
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
        // This connection waits for its slot here, and the ones after it in the backlog of the socket.
        let slot = loop {
            if slots.available_permits() == 0 {
                make_room.notify_one();
            }
            tokio::select! {
                slot = Arc::clone(&slots).acquire_owned() => break slot,
                () = tokio::time::sleep(MAKE_ROOM) => {}
                () = &mut shutdown => break 'accepting,
            }
        };
        let inner = TowerToHyperService::new(router.clone());
        let (requests, seen) = tokio::sync::watch::channel(Requests::default());
        let service = hyper::service::service_fn(move |request| {
            let running = Running::start(&requests);
            let answer = inner.call(request);
            async move {
                let _running = running;
                answer.await
            }
        });
        let tls = tls.clone();
        let (mut close, make_room) = (close.clone(), Arc::clone(&make_room));
        tokio::spawn(async move {
            let _slot = slot;
            let mut builder = Builder::new(TokioExecutor::new());
            builder
                .http1()
                .timer(TokioTimer::new())
                .header_read_timeout(NEXT_REQUEST);
            builder
                .http2()
                .timer(TokioTimer::new())
                .keep_alive_interval(PING_EVERY)
                .keep_alive_timeout(PING_TIMEOUT);
            let mut ours = seen.clone();
            let ending = async {
                let asked = async {
                    // One that has just arrived gets a moment to send its request.
                    let _ = tokio::time::timeout(SETTLE_IN, ours.wait_for(|r| r.started)).await;
                    make_room.notified().await;
                };
                tokio::select! {
                    _ = close.wait_for(|closing| *closing) => None,
                    () = asked => Some(seen.clone()),
                }
            };
            let connection = async {
                match tls {
                    Some(acceptor) => {
                        let stream = TokioIo::new(acceptor.accept(stream).await?);
                        run_until(builder.serve_connection_with_upgrades(stream, service), ending).await
                    }
                    None => {
                        let stream = TokioIo::new(stream);
                        run_until(builder.serve_connection_with_upgrades(stream, service), ending).await
                    }
                }
            };
            // The timeouts of the builder start once it knows the protocol, so a peer that sends
            // nothing, or half a request, is timed here.
            let mut started = seen.clone();
            let stalled = async {
                if tokio::time::timeout(FIRST_REQUEST, started.wait_for(|r| r.started))
                    .await
                    .is_ok()
                {
                    std::future::pending::<()>().await;
                }
            };
            tokio::select! {
                result = connection => {
                    if let Err(error) = result {
                        tracing::debug!(%peer, error = %error, "connection ended");
                    }
                }
                () = stalled => tracing::debug!(%peer, "no request in time, connection closed"),
            }
        });
    }
    drop(listener);
    closing.send_replace(true);
    if tokio::time::timeout(grace, slots.acquire_many(max)).await.is_err() {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn ignored<T: DeserializeOwned + Serialize>(body: &Value) -> Option<String> {
        let read: T = serde_json::from_value(body.clone()).unwrap();
        ignored_field(body, &serde_json::to_value(read).unwrap(), String::new())
    }

    #[test]
    fn a_field_nothing_reads_is_named() {
        let grant = |extra: Value| {
            let mut body = json!({"id": "g", "subject": {"kind": "user", "id": "ana"}, "permission": "p.view",
                "target": {"kind": "project"}, "effect": "allow"});
            body.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
            ignored::<Grant>(&body)
        };
        assert_eq!(grant(json!({"valid_until": 5})).as_deref(), Some("valid_until"));
        assert_eq!(
            grant(json!({"conditions": [{"op": "eq"}]})).as_deref(),
            Some("conditions")
        );
        assert_eq!(
            grant(json!({"scope": {"kind": "org", "id": "a", "ids": ["b"]}})).as_deref(),
            Some("scope.ids")
        );
        assert_eq!(
            grant(json!({"validUntil": 5, "validFrom": null, "fields": [], "scope": null})),
            None
        );

        let tuple = |extra: Value| {
            let mut body = json!({"object": {"kind": "doc", "id": "1"}, "relation": "viewer",
                "subject": {"object": {"kind": "user", "id": "ana"}}});
            body.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
            ignored::<Tuple>(&body)
        };
        assert_eq!(tuple(json!({"validUntil": 5})).as_deref(), Some("validUntil"));
        assert_eq!(tuple(json!({"expiresAt": 5, "params": {"any_name": 1}})), None);
        assert_eq!(tuple(json!({"expires_at": 5})), None);

        let role = |role: Value| ignored::<RoleBody>(&json!({"subject": {"kind": "user", "id": "ana"}, "role": role}));
        assert_eq!(role(json!({"role": "admin", "validUntil": 5})), None);
        assert_eq!(
            role(json!({"role": "admin", "expiresAt": 5})).as_deref(),
            Some("role.expiresAt")
        );
    }

    #[test]
    fn invented_methods_share_one_label() {
        for name in ["AAAA", "BBBB", "get"] {
            assert_eq!(method_label(&Method::from_bytes(name.as_bytes()).unwrap()), "OTHER");
        }
        assert_eq!(method_label(&Method::GET), "GET");
    }
}
