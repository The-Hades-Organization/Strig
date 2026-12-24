//! Authentication of the HTTP routes, by group, failing closed.
//!
//! A request is let through only when its credential is proven: a pre-shared key whose SHA-256
//! matches one of the configured keys with the group's scope, or a JWT that verifies against the
//! issuer's key set (signature, `exp`, `nbf`, `iss`, `aud`) and carries the group's scope. Anything else,
//! including an unreachable key set, is a 401 or 403 with the stable error body.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::{Request, State};
use axum::http::header::{AUTHORIZATION, WWW_AUTHENTICATE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use sha2::{Digest, Sha256};
use tokio::sync::RwLock;

use crate::config::{ApiKey, AuthMode, Config, JwtSection};

/// What a credential may reach.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Scope {
    Decide,
    Write,
    Metrics,
}

impl Scope {
    fn name(self) -> &'static str {
        match self {
            Self::Decide => "decide",
            Self::Write => "write",
            Self::Metrics => "metrics",
        }
    }
}

/// Who a proven credential belongs to: the id of the key, or the `sub` of the token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Principal(pub String);

/// Why a request was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// No credential, or one that does not verify.
    Unauthenticated,
    /// A valid credential that lacks the scope.
    Forbidden,
}

impl IntoResponse for Refusal {
    fn into_response(self) -> Response {
        let (status, code, message) = match self {
            Self::Unauthenticated => (
                StatusCode::UNAUTHORIZED,
                "unauthenticated",
                "credentials are missing or invalid",
            ),
            Self::Forbidden => (
                StatusCode::FORBIDDEN,
                "forbidden",
                "the credential does not allow this route",
            ),
        };
        let body = serde_json::json!({ "error": { "code": code, "message": message } });
        let mut response = (status, axum::Json(body)).into_response();
        if status == StatusCode::UNAUTHORIZED {
            response
                .headers_mut()
                .insert(WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        }
        response
    }
}

struct KeyEntry {
    id: String,
    hash: [u8; 32],
    scopes: Vec<Scope>,
}

/// Decides, per group, whether a request may go on.
pub struct Authenticator {
    modes: HashMap<Scope, AuthMode>,
    keys: Vec<KeyEntry>,
    jwt: Option<Jwt>,
}

impl Authenticator {
    /// Builds it from a validated configuration, reading the key files and variables.
    ///
    /// # Errors
    ///
    /// A key whose secret cannot be read, or is empty.
    pub fn from_config(config: &Config) -> Result<Self, String> {
        let mut keys = Vec::new();
        for key in &config.auth.keys {
            keys.push(KeyEntry {
                id: key.id.clone(),
                hash: key_hash(key)?,
                scopes: key.scopes.iter().filter_map(|s| scope_named(s)).collect(),
            });
        }
        let metrics = match config.auth.metrics {
            AuthMode::Unset if config.server.admin_listen.is_some() => AuthMode::None,
            AuthMode::Unset => config.auth.decide,
            other => other,
        };
        let modes = HashMap::from([
            (Scope::Decide, config.auth.decide),
            (Scope::Write, config.auth.write),
            (Scope::Metrics, metrics),
        ]);
        let jwt = config.auth.jwt.clone().map(Jwt::new).transpose()?;
        Ok(Self { modes, keys, jwt })
    }

    /// `true` when `scope` runs open by explicit choice, so the start-up log can say so.
    pub fn is_open(&self, scope: Scope) -> bool {
        self.modes.get(&scope) == Some(&AuthMode::None)
    }

    /// Checks the credential of a request for `scope`.
    pub async fn check(&self, scope: Scope, headers: &HeaderMap) -> Result<Principal, Refusal> {
        // A group with no mode (the write API when it is off) refuses everything.
        let mode = self.modes.get(&scope).copied().unwrap_or(AuthMode::Unset);
        match mode {
            AuthMode::None => return Ok(Principal("anonymous".into())),
            AuthMode::Unset => return Err(Refusal::Unauthenticated),
            _ => {}
        }
        let token = bearer(headers).ok_or(Refusal::Unauthenticated)?;
        let looks_like_jwt = token.bytes().filter(|b| *b == b'.').count() == 2;
        let by_key = matches!(mode, AuthMode::ApiKey | AuthMode::Any);
        let by_jwt = matches!(mode, AuthMode::Jwt | AuthMode::Any);
        if by_key && !(mode == AuthMode::Any && looks_like_jwt) {
            return self.check_key(scope, token);
        }
        if by_jwt && let Some(jwt) = &self.jwt {
            return jwt.check(scope, token).await;
        }
        Err(Refusal::Unauthenticated)
    }

    fn check_key(&self, scope: Scope, token: &str) -> Result<Principal, Refusal> {
        let given: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        // Every key is compared, with no early exit, so the time says nothing about which matched.
        let mut known = false;
        let mut allowed = None;
        for key in &self.keys {
            let same = constant_time_eq(&key.hash, &given);
            known |= same;
            if same && key.scopes.contains(&scope) {
                allowed = Some(&key.id);
            }
        }
        match (known, allowed) {
            (_, Some(id)) => Ok(Principal(id.clone())),
            (true, None) => Err(Refusal::Forbidden),
            _ => Err(Refusal::Unauthenticated),
        }
    }
}

fn scope_named(name: &str) -> Option<Scope> {
    match name {
        "decide" => Some(Scope::Decide),
        "write" => Some(Scope::Write),
        "metrics" => Some(Scope::Metrics),
        _ => None,
    }
}

fn key_hash(key: &ApiKey) -> Result<[u8; 32], String> {
    if let Some(hex) = &key.sha256 {
        if hex.len() != 64 || !hex.is_ascii() {
            return Err(format!("auth.keys `{}`: sha256 must be 64 hex characters", key.id));
        }
        let mut out = [0u8; 32];
        for (i, pair) in hex.as_bytes().chunks(2).enumerate() {
            let text = std::str::from_utf8(pair).map_err(|e| e.to_string())?;
            out[i] = u8::from_str_radix(text, 16).map_err(|e| format!("auth.keys `{}`: {e}", key.id))?;
        }
        return Ok(out);
    }
    let secret = if let Some(name) = &key.secret_env {
        std::env::var(name).map_err(|_| format!("auth.keys `{}`: environment variable {name} is not set", key.id))?
    } else if let Some(path) = &key.secret_file {
        std::fs::read_to_string(path).map_err(|e| format!("auth.keys `{}`: {}: {e}", key.id, path.display()))?
    } else {
        return Err(format!("auth.keys `{}`: no secret", key.id));
    };
    let secret = secret.trim();
    if secret.len() < 16 {
        return Err(format!(
            "auth.keys `{}`: the secret must be at least 16 characters",
            key.id
        ));
    }
    Ok(Sha256::digest(secret.as_bytes()).into())
}

fn constant_time_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    if let Some(value) = headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok()) {
        let (scheme, token) = value.split_once(' ')?;
        return (scheme.eq_ignore_ascii_case("bearer") && !token.trim().is_empty()).then_some(token.trim());
    }
    headers
        .get("x-api-key")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|t| !t.is_empty())
}

/// A key set the issuer published, kept for a while.
struct Jwt {
    config: JwtSection,
    algorithms: Vec<Algorithm>,
    http: reqwest::Client,
    cache: RwLock<Option<(Instant, Arc<JwkSet>)>>,
    last_fetch: RwLock<Option<Instant>>,
}

/// Least time between two fetches of the key set, so a flood of unknown `kid`s cannot turn the
/// server into a client of the issuer.
const MIN_REFETCH: Duration = Duration::from_secs(10);

impl Jwt {
    fn new(config: JwtSection) -> Result<Self, String> {
        let algorithms = config
            .algorithms
            .iter()
            .map(|name| {
                name.parse::<Algorithm>()
                    .map_err(|e| format!("auth.jwt.algorithms: {name}: {e}"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Self {
            config,
            algorithms,
            http,
            cache: RwLock::new(None),
            last_fetch: RwLock::new(None),
        })
    }

    async fn keys(&self, force: bool) -> Option<Arc<JwkSet>> {
        let ttl = Duration::from_secs(self.config.jwks_ttl_secs);
        if let Some((at, set)) = &*self.cache.read().await
            && !force
            && at.elapsed() < ttl
        {
            return Some(Arc::clone(set));
        }
        // A key set past its time is still the issuer's last word while the issuer is down, but not for
        // ever: a key it withdrew would never stop counting.
        let limit = ttl.saturating_add(Duration::from_secs(self.config.jwks_max_stale_secs));
        let stale = self
            .cache
            .read()
            .await
            .as_ref()
            .filter(|(at, _)| at.elapsed() < limit)
            .map(|(_, set)| Arc::clone(set));
        {
            let mut last = self.last_fetch.write().await;
            if last.is_some_and(|at| at.elapsed() < MIN_REFETCH) {
                return stale;
            }
            *last = Some(Instant::now());
        }
        let fetched = async {
            let response = self.http.get(&self.config.jwks_url).send().await?.error_for_status()?;
            response.json::<JwkSet>().await
        }
        .await;
        match fetched {
            Ok(set) => {
                let set = Arc::new(set);
                *self.cache.write().await = Some((Instant::now(), Arc::clone(&set)));
                Some(set)
            }
            Err(error) => {
                tracing::warn!(error = %error, "the key set could not be fetched");
                stale
            }
        }
    }

    async fn check(&self, scope: Scope, token: &str) -> Result<Principal, Refusal> {
        let header = decode_header(token).map_err(|_| Refusal::Unauthenticated)?;
        if !self.algorithms.contains(&header.alg) {
            return Err(Refusal::Unauthenticated);
        }
        let mut set = self.keys(false).await.ok_or(Refusal::Unauthenticated)?;
        let mut jwk = header.kid.as_deref().and_then(|kid| set.find(kid).cloned());
        if jwk.is_none() {
            // An unknown key id may be a key the issuer just rotated in.
            set = self.keys(true).await.ok_or(Refusal::Unauthenticated)?;
            jwk = header.kid.as_deref().and_then(|kid| set.find(kid).cloned());
        }
        let jwk = jwk.ok_or(Refusal::Unauthenticated)?;
        let key = DecodingKey::from_jwk(&jwk).map_err(|_| Refusal::Unauthenticated)?;
        let mut validation = Validation::new(header.alg);
        validation.algorithms = vec![header.alg];
        validation.set_issuer(&[&self.config.issuer]);
        validation.set_audience(&[&self.config.audience]);
        validation.set_required_spec_claims(&["exp", "iss", "aud"]);
        validation.leeway = self.config.leeway_secs;
        validation.validate_nbf = true;
        let claims = decode::<serde_json::Value>(token, &key, &validation)
            .map_err(|error| {
                tracing::debug!(error = %error, "a token was refused");
                Refusal::Unauthenticated
            })?
            .claims;
        let wanted = match scope {
            Scope::Decide => &self.config.scope_decide,
            Scope::Write => &self.config.scope_write,
            Scope::Metrics => &self.config.scope_metrics,
        };
        if scopes_of(&claims, &self.config.scope_claim).iter().any(|s| s == wanted) {
            let sub = claims.get("sub").and_then(|v| v.as_str()).unwrap_or("unknown");
            Ok(Principal(sub.to_owned()))
        } else {
            tracing::debug!(scope = scope.name(), "a token lacks the scope");
            Err(Refusal::Forbidden)
        }
    }
}

fn scopes_of(claims: &serde_json::Value, claim: &str) -> Vec<String> {
    match claims.get(claim) {
        Some(serde_json::Value::String(text)) => text.split_whitespace().map(str::to_owned).collect(),
        Some(serde_json::Value::Array(items)) => items.iter().filter_map(|v| v.as_str().map(str::to_owned)).collect(),
        _ => Vec::new(),
    }
}

/// State of the middleware: the authenticator and the group it guards.
#[derive(Clone)]
pub struct Guard {
    pub auth: Arc<Authenticator>,
    pub scope: Scope,
}

/// Middleware: lets the request on only when its credential is proven for the group.
pub async fn require(State(guard): State<Guard>, request: Request, next: Next) -> Response {
    match guard.auth.check(guard.scope, request.headers()).await {
        Ok(principal) => {
            let mut request = request;
            request.extensions_mut().insert(principal);
            next.run(request).await
        }
        Err(refusal) => refusal.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn authenticator(toml: &str) -> Authenticator {
        let config = Config::from_toml(toml).unwrap();
        Authenticator::from_config(&config).unwrap()
    }

    fn headers(token: Option<&str>) -> HeaderMap {
        let mut map = HeaderMap::new();
        if let Some(token) = token {
            map.insert(AUTHORIZATION, format!("Bearer {token}").parse().unwrap());
        }
        map
    }

    fn hex(text: &str) -> String {
        Sha256::digest(text.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    fn config() -> String {
        format!(
            "[auth]\ndecide=\"api_key\"\nwrite=\"api_key\"\n\
             [[auth.keys]]\nid=\"d\"\nsha256=\"{}\"\nscopes=[\"decide\"]\n\
             [[auth.keys]]\nid=\"w\"\nsha256=\"{}\"\nscopes=[\"write\"]\n",
            hex("decide-secret-0123456789"),
            hex("write-secret-0123456789")
        )
    }

    #[tokio::test]
    async fn a_key_opens_only_its_scopes() {
        let auth = authenticator(&config());
        let decide = headers(Some("decide-secret-0123456789"));
        let write = headers(Some("write-secret-0123456789"));
        assert!(auth.check(Scope::Decide, &decide).await.is_ok());
        assert_eq!(auth.check(Scope::Write, &decide).await, Err(Refusal::Forbidden));
        assert_eq!(auth.check(Scope::Write, &write).await, Ok(Principal("w".into())));
        assert_eq!(auth.check(Scope::Decide, &write).await, Err(Refusal::Forbidden));
    }

    #[tokio::test]
    async fn missing_or_wrong_credentials_are_refused() {
        let auth = authenticator(&config());
        assert_eq!(
            auth.check(Scope::Decide, &headers(None)).await,
            Err(Refusal::Unauthenticated)
        );
        assert_eq!(
            auth.check(Scope::Decide, &headers(Some("nope"))).await,
            Err(Refusal::Unauthenticated)
        );
    }

    #[tokio::test]
    async fn a_group_without_a_mode_refuses_everyone() {
        let auth = authenticator(&config());
        // metrics was left unset and there is no admin listener: it follows `decide`
        assert_eq!(
            auth.check(Scope::Metrics, &headers(Some("decide-secret-0123456789")))
                .await,
            Err(Refusal::Forbidden)
        );
    }

    #[tokio::test]
    async fn open_mode_lets_everything_in() {
        let auth = authenticator("[auth]\ndecide=\"none\"\nallow_unauthenticated=true\n");
        assert!(auth.is_open(Scope::Decide));
        assert!(auth.check(Scope::Decide, &headers(None)).await.is_ok());
        // the write group was never configured: still closed
        assert_eq!(
            auth.check(Scope::Write, &headers(None)).await,
            Err(Refusal::Unauthenticated)
        );
    }

    /// The JWT backend is chosen by a crate feature; without one every verification fails (or panics), so this
    /// proves a signed token is accepted and a tampered or wrongly keyed one is refused.
    #[test]
    fn jwt_signatures_are_verified() {
        use jsonwebtoken::{EncodingKey, Header};
        let claims = serde_json::json!({"iss": "i", "aud": "a", "exp": 4_000_000_000u64, "sub": "s"});
        let token = jsonwebtoken::encode(
            &Header::default(),
            &claims,
            &EncodingKey::from_secret(b"0123456789abcdef").unwrap(),
        )
        .unwrap();
        let mut validation = Validation::new(Algorithm::HS256);
        validation.set_issuer(&["i"]);
        validation.set_audience(&["a"]);
        let accepted = decode::<serde_json::Value>(
            &token,
            &DecodingKey::from_secret(b"0123456789abcdef").unwrap(),
            &validation,
        );
        assert_eq!(accepted.unwrap().claims["sub"], "s");
        let wrong = decode::<serde_json::Value>(
            &token,
            &DecodingKey::from_secret(b"another-secret-xx").unwrap(),
            &validation,
        );
        assert!(wrong.is_err());
    }

    #[test]
    fn short_secrets_are_refused() {
        let config =
            Config::from_toml("[auth]\ndecide=\"api_key\"\n[[auth.keys]]\nid=\"a\"\nsecret_env=\"STRIG_TEST_SHORT\"\n")
                .unwrap();
        // SAFETY: a variable no other test reads.
        unsafe { std::env::set_var("STRIG_TEST_SHORT", "short") };
        assert!(Authenticator::from_config(&config).is_err());
    }

    const JWT: &str = "[auth]\ndecide=\"jwt\"\n[auth.jwt]\nissuer=\"https://issuer.test\"\naudience=\"strig\"\n\
                       jwks_url=\"http://127.0.0.1:9/keys\"\nalgorithms=[\"EdDSA\"]\nscope_decide=\"decide\"\n\
                       leeway_secs=60\njwks_ttl_secs=10\njwks_max_stale_secs=20\n";

    /// A key pair made for these tests and used nowhere else.
    const PRIVATE: [u8; 48] = [
        48, 46, 2, 1, 0, 48, 5, 6, 3, 43, 101, 112, 4, 34, 4, 32, 109, 130, 47, 162, 213, 119, 51, 90, 70, 83, 159,
        158, 55, 50, 187, 150, 148, 227, 144, 177, 132, 136, 246, 124, 183, 74, 28, 6, 179, 53, 179, 32,
    ];
    const PUBLIC: &str = "Axv9QPTM8pPkt1ChrRrtAoET3_KHP9gigBhqgfWvmoo";

    /// A verifier whose issuer is unreachable and whose key set was read `age` seconds ago.
    fn verifier(age: u64) -> Jwt {
        let jwt = Jwt::new(Config::from_toml(JWT).unwrap().auth.jwt.unwrap()).unwrap();
        let set =
            serde_json::json!({"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": "k", "alg": "EdDSA", "x": PUBLIC}]});
        let read_at = Instant::now().checked_sub(Duration::from_secs(age)).unwrap();
        *jwt.cache.try_write().unwrap() = Some((read_at, Arc::new(serde_json::from_value(set).unwrap())));
        jwt
    }

    /// A token whose `nbf` is `starts_in` seconds from now.
    fn token(starts_in: i64) -> String {
        let now = i64::try_from(std::time::UNIX_EPOCH.elapsed().unwrap().as_secs()).unwrap();
        let mut header = jsonwebtoken::Header::new(Algorithm::EdDSA);
        header.kid = Some("k".into());
        let claims = serde_json::json!({"iss": "https://issuer.test", "aud": "strig", "sub": "svc", "scope": "decide",
            "exp": now + 7200, "nbf": now + starts_in});
        jsonwebtoken::encode(&header, &claims, &jsonwebtoken::EncodingKey::from_ed_der(&PRIVATE)).unwrap()
    }

    #[tokio::test]
    async fn a_token_counts_only_from_its_nbf() {
        assert!(verifier(0).check(Scope::Decide, &token(-5)).await.is_ok());
        assert!(
            verifier(0).check(Scope::Decide, &token(30)).await.is_ok(),
            "inside the leeway"
        );
        let early = verifier(0).check(Scope::Decide, &token(3600)).await;
        assert!(matches!(early, Err(Refusal::Unauthenticated)));
    }

    #[tokio::test]
    async fn an_old_key_set_stops_counting_when_the_issuer_stays_away() {
        assert!(
            verifier(15).check(Scope::Decide, &token(0)).await.is_ok(),
            "within the tolerance"
        );
        let jwt = verifier(31);
        for _ in 0..2 {
            assert!(matches!(
                jwt.check(Scope::Decide, &token(0)).await,
                Err(Refusal::Unauthenticated)
            ));
        }
    }
}
