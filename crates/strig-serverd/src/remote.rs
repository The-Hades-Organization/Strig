//! Remote policy sources: a git repository or an S3 object, brought to a local directory that the
//! ordinary loader then reads, validates and swaps in. The fetch only moves bytes; whether they are
//! a valid policy is decided by the loader, so a bad commit or object never replaces the one in
//! force.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use tokio::process::Command;

use crate::config::{Config, GitSource, S3Source};
use crate::policy::Origin;

const GIT_TIMEOUT: Duration = Duration::from_secs(120);
const S3_TIMEOUT: Duration = Duration::from_secs(30);
const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// A remote source and what is known about its last fetch.
pub enum Remote {
    Git(GitSource),
    S3 { source: S3Source, etag: Option<String> },
}

impl Remote {
    /// The remote source the configuration names, if any.
    pub fn from_config(config: &Config) -> Option<Self> {
        match (&config.reload.git, &config.reload.s3) {
            (Some(git), _) => Some(Self::Git(git.clone())),
            (_, Some(s3)) => Some(Self::S3 {
                source: s3.clone(),
                etag: None,
            }),
            _ => None,
        }
    }

    /// Where the fetched files are read from.
    pub fn origin(&self) -> Origin {
        match self {
            Self::Git(git) => Origin::Dir(git.workdir.join(&git.path)),
            Self::S3 { source, .. } => Origin::File(source.workdir().join(local_name(&source.key))),
        }
    }

    pub fn poll(&self) -> Duration {
        Duration::from_secs(match self {
            Self::Git(git) => git.poll_secs,
            Self::S3 { source, .. } => source.poll_secs,
        })
    }

    /// Brings the local copy up to date.
    ///
    /// # Errors
    ///
    /// The fetch failed; the local copy (and so the policy in force) is left as it was.
    pub async fn sync(&mut self) -> Result<(), String> {
        match self {
            Self::Git(git) => sync_git(git).await,
            Self::S3 { source, etag } => sync_s3(source, etag).await,
        }
    }
}

fn local_name(key: &str) -> &'static str {
    if Path::new(key).extension().is_some_and(|e| e == "json") {
        "policy.json"
    } else {
        "policy.strig"
    }
}

async fn git(args: &[&str], dir: &Path) -> Result<(), String> {
    let run = Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("GIT_TERMINAL_PROMPT", "0")
        .kill_on_drop(true)
        .output();
    let output = tokio::time::timeout(GIT_TIMEOUT, run)
        .await
        .map_err(|_| format!("git {}: timed out", args.first().unwrap_or(&"")))?
        .map_err(|e| format!("git: {e} (is git installed? the default image has none; use the -git image)"))?;
    if output.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        Err(format!("git {}: {}", args.first().unwrap_or(&""), stderr.trim()))
    }
}

async fn sync_git(source: &GitSource) -> Result<(), String> {
    tokio::fs::create_dir_all(&source.workdir)
        .await
        .map_err(|e| format!("{}: {e}", source.workdir.display()))?;
    let dir = source.workdir.as_path();
    if !dir.join(".git").exists() {
        git(&["init", "--quiet"], dir).await?;
    }
    git(
        &["fetch", "--quiet", "--depth", "1", "--", &source.url, &source.reference],
        dir,
    )
    .await?;
    git(&["checkout", "--quiet", "--force", "--detach", "FETCH_HEAD"], dir).await?;
    git(&["clean", "--quiet", "-fdx", "--exclude", ".git"], dir).await
}

type HmacSha256 = Hmac<Sha256>;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hmac(key: &[u8], data: &str) -> Vec<u8> {
    // HMAC accepts keys of any length.
    let mut mac = HmacSha256::new_from_slice(key).expect("hmac takes any key length");
    mac.update(data.as_bytes());
    mac.finalize().into_bytes().to_vec()
}

/// `(YYYYMMDD, YYYYMMDDTHHMMSSZ)` for a Unix time in seconds.
fn amz_times(secs: u64) -> (String, String) {
    let days = i64::try_from(secs / 86_400).unwrap_or(0);
    let rest = secs % 86_400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    let date = format!("{year:04}{month:02}{day:02}");
    let stamp = format!("{date}T{:02}{:02}{:02}Z", rest / 3600, rest % 3600 / 60, rest % 60);
    (date, stamp)
}

fn encode_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for byte in path.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~' | b'/') {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

struct Credentials {
    access_key: String,
    secret_key: String,
    token: Option<String>,
}

fn credentials() -> Result<Credentials, String> {
    let get = |name: &str| std::env::var(name).ok().filter(|v| !v.is_empty());
    Ok(Credentials {
        access_key: get("AWS_ACCESS_KEY_ID").ok_or("AWS_ACCESS_KEY_ID is not set")?,
        secret_key: get("AWS_SECRET_ACCESS_KEY").ok_or("AWS_SECRET_ACCESS_KEY is not set")?,
        token: get("AWS_SESSION_TOKEN"),
    })
}

/// The `Authorization`, `x-amz-date` and `x-amz-content-sha256` (and token) headers of a signed
/// GET of `canonical_uri` on `host`.
fn sign_get(
    credentials: &Credentials,
    region: &str,
    host: &str,
    canonical_uri: &str,
    secs: u64,
) -> Vec<(&'static str, String)> {
    let (date, stamp) = amz_times(secs);
    let mut canonical_headers = format!("host:{host}\nx-amz-content-sha256:{EMPTY_SHA256}\nx-amz-date:{stamp}\n");
    let mut signed = String::from("host;x-amz-content-sha256;x-amz-date");
    if let Some(token) = &credentials.token {
        canonical_headers.push_str(&format!("x-amz-security-token:{token}\n"));
        signed.push_str(";x-amz-security-token");
    }
    let request = format!("GET\n{canonical_uri}\n\n{canonical_headers}\n{signed}\n{EMPTY_SHA256}");
    let scope = format!("{date}/{region}/s3/aws4_request");
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{stamp}\n{scope}\n{}",
        hex(&Sha256::digest(request.as_bytes()))
    );
    let mut key = hmac(format!("AWS4{}", credentials.secret_key).as_bytes(), &date);
    for part in [region, "s3", "aws4_request"] {
        key = hmac(&key, part);
    }
    let signature = hex(&hmac(&key, &to_sign));
    let mut headers = vec![
        (
            "authorization",
            format!(
                "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed}, Signature={signature}",
                credentials.access_key
            ),
        ),
        ("x-amz-date", stamp),
        ("x-amz-content-sha256", EMPTY_SHA256.to_string()),
    ];
    if let Some(token) = &credentials.token {
        headers.push(("x-amz-security-token", token.clone()));
    }
    headers
}

async fn sync_s3(source: &S3Source, etag: &mut Option<String>) -> Result<(), String> {
    let credentials = credentials()?;
    let endpoint = source
        .endpoint
        .clone()
        .unwrap_or_else(|| format!("https://s3.{}.amazonaws.com", source.region));
    let base = reqwest::Url::parse(&endpoint).map_err(|e| format!("reload.s3.endpoint: {e}"))?;
    let host = match (base.host_str(), base.port()) {
        (Some(host), Some(port)) => format!("{host}:{port}"),
        (Some(host), None) => host.to_string(),
        _ => return Err("reload.s3.endpoint: no host".into()),
    };
    // Path style: `/<bucket>/<key>`, which every S3 compatible store accepts.
    let canonical_uri = encode_path(&format!("/{}/{}", source.bucket, source.key.trim_start_matches('/')));
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let url = format!("{}{canonical_uri}", endpoint.trim_end_matches('/'));

    let client = reqwest::Client::builder()
        .timeout(S3_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| e.to_string())?;
    let mut request = client.get(url);
    for (name, value) in sign_get(&credentials, &source.region, &host, &canonical_uri, secs) {
        request = request.header(name, value);
    }
    if let Some(etag) = etag.as_deref() {
        request = request.header("if-none-match", etag);
    }
    let response = request.send().await.map_err(|e| format!("s3: {e}"))?;
    match response.status().as_u16() {
        304 => Ok(()),
        200 => {
            let new_etag = response
                .headers()
                .get("etag")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            let bytes = response.bytes().await.map_err(|e| format!("s3: {e}"))?;
            write_atomic(&source.workdir().join(local_name(&source.key)), &bytes).await?;
            *etag = new_etag;
            Ok(())
        }
        status => Err(format!(
            "s3: unexpected status {status} for {}/{}",
            source.bucket, source.key
        )),
    }
}

async fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let dir: PathBuf = path.parent().map(Path::to_path_buf).unwrap_or_default();
    tokio::fs::create_dir_all(&dir)
        .await
        .map_err(|e| format!("{}: {e}", dir.display()))?;
    let tmp = path.with_extension("tmp");
    tokio::fs::write(&tmp, bytes)
        .await
        .map_err(|e| format!("{}: {e}", tmp.display()))?;
    tokio::fs::rename(&tmp, path)
        .await
        .map_err(|e| format!("{}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_are_formatted_in_utc() {
        assert_eq!(amz_times(0), ("19700101".into(), "19700101T000000Z".into()));
        // 2013-05-24T00:00:00Z, the date in the AWS SigV4 documentation examples.
        assert_eq!(amz_times(1_369_353_600), ("20130524".into(), "20130524T000000Z".into()));
    }

    #[test]
    fn the_aws_documentation_example_signs_to_the_documented_signature() {
        // GET /test.txt on examplebucket.s3.amazonaws.com with a Range header in the AWS example; here
        // only the key derivation is checked, against the documented signing key chain output.
        let mut key = hmac(b"AWS4wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "20130524");
        for part in ["us-east-1", "s3", "aws4_request"] {
            key = hmac(&key, part);
        }
        let to_sign = "AWS4-HMAC-SHA256\n20130524T000000Z\n20130524/us-east-1/s3/aws4_request\n\
7344ae5b7ee6c3e7e6b0fe0640412a37625d1fbfff95c48bbb2dc43964946972";
        assert_eq!(
            hex(&hmac(&key, to_sign)),
            "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
        );
    }

    #[test]
    fn paths_are_percent_encoded_but_slashes_stay() {
        assert_eq!(encode_path("/b/a b/é.strig"), "/b/a%20b/%C3%A9.strig");
    }
}
