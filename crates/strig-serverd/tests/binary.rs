//! Runs the real binary: starts, decides, refuses without credentials, reloads a policy, writes.

use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use serde_json::{Value, json};

const POLICY: &str =
    "language blocks\n\ntarget_kinds = [project]\n\npermission project.view {\n  targets = [project]\n}\n";
const POLICY_TWO: &str = "language blocks\n\ntarget_kinds = [project]\n\npermission project.view {\n  targets = [project]\n}\n\npermission project.edit {\n  targets = [project]\n}\n";
const DECIDE_KEY: &str = "decide-key-0123456789abcdef";
const WRITE_KEY: &str = "write-key-0123456789abcdefg";

struct Server {
    child: Child,
    base: String,
    dir: PathBuf,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn start(tag: &str, extra: &str, envs: &[(&str, String)]) -> Server {
    start_with(tag, POLICY, extra, envs)
}

fn start_with(tag: &str, policy: &str, extra: &str, envs: &[(&str, String)]) -> Server {
    launch(
        tag,
        policy,
        "[policy]\nfile = \"{dir}/policy.strig\"\n[reload]\nwatch_secs = 1\n",
        extra,
        envs,
    )
}

/// `sections` holds the `[policy]` and `[reload]` tables; `{dir}` stands for the server's directory.
fn launch(tag: &str, policy: &str, sections: &str, extra: &str, envs: &[(&str, String)]) -> Server {
    let dir = std::env::temp_dir().join(format!("strig-serverd-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("policy.strig"), policy).unwrap();
    let port = free_port();
    let sections = sections.replace("{dir}", &dir.display().to_string());
    let config = format!(
        "[server]\nlisten = \"127.0.0.1:{port}\"\nshutdown_grace_secs = 2\n\
         {sections}\
         [write]\nenabled = true\n\
         [audit]\npath = \"{dir}/audit.jsonl\"\n\
         [auth]\ndecide = \"api_key\"\nwrite = \"api_key\"\nmetrics = \"api_key\"\n\
         [[auth.keys]]\nid = \"d\"\nsecret_env = \"TEST_DECIDE_KEY\"\nscopes = [\"decide\", \"metrics\"]\n\
         [[auth.keys]]\nid = \"w\"\nsecret_env = \"TEST_WRITE_KEY\"\nscopes = [\"write\"]\n{extra}",
        dir = dir.display()
    );
    let file = dir.join("strig.toml");
    std::fs::write(&file, config).unwrap();
    Server {
        child: spawn(&file, envs),
        base: format!("http://127.0.0.1:{port}"),
        dir,
    }
}

fn spawn(config: &std::path::Path, envs: &[(&str, String)]) -> Child {
    let mut command = Command::new(env!("CARGO_BIN_EXE_strig-server"));
    command
        .arg("--config")
        .arg(config)
        .env("TEST_DECIDE_KEY", DECIDE_KEY)
        .env("TEST_WRITE_KEY", WRITE_KEY)
        .env("STRIG_LOG_LEVEL", "warn")
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    for (k, v) in envs {
        command.env(k, v);
    }
    command.spawn().unwrap()
}

async fn wait_ready(server: &Server) {
    for _ in 0..100 {
        if let Ok(response) = reqwest::get(format!("{}/readyz", server.base)).await
            && response.status() == 200
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("the server did not become ready");
}

fn grant(id: &str) -> Value {
    json!({"id": id, "subject": {"kind": "role", "id": "member"}, "permission": "project.view",
           "target": {"kind": "project"}, "effect": "allow"})
}

fn check_body(permission: &str) -> Value {
    json!({"subject": {"kind": "user", "id": "ana", "roles": [{"role": "member"}]},
           "permission": permission,
           "resource": {"path": [{"kind": "project", "id": "p1"}]}})
}

async fn check(server: &Server, key: Option<&str>, permission: &str) -> (u16, Value) {
    let mut request = reqwest::Client::new()
        .post(format!("{}/v1/check", server.base))
        .json(&check_body(permission));
    if let Some(key) = key {
        request = request.bearer_auth(key);
    }
    let response = request.send().await.unwrap();
    (response.status().as_u16(), response.json().await.unwrap_or(Value::Null))
}

async fn write_grant(server: &Server, key: &str, id: &str) -> u16 {
    reqwest::Client::new()
        .post(format!("{}/admin/v1/grants", server.base))
        .bearer_auth(key)
        .json(&grant(id))
        .send()
        .await
        .unwrap()
        .status()
        .as_u16()
}

#[tokio::test]
async fn it_starts_authenticates_decides_and_writes() {
    let server = start("basic", "", &[]);
    wait_ready(&server).await;

    // healthz is open; metrics and decisions are not
    assert_eq!(
        reqwest::get(format!("{}/healthz", server.base)).await.unwrap().status(),
        200
    );
    assert_eq!(
        reqwest::get(format!("{}/metrics", server.base)).await.unwrap().status(),
        401
    );

    // no credential, a wrong one, and a valid one with the wrong scope are all refused
    assert_eq!(check(&server, None, "project.view").await.0, 401);
    assert_eq!(check(&server, Some("nope-nope-nope-nope"), "project.view").await.0, 401);
    assert_eq!(check(&server, Some(WRITE_KEY), "project.view").await.0, 403);

    // no grant yet: deny. The write API refuses the decide key and accepts the write key.
    let (status, body) = check(&server, Some(DECIDE_KEY), "project.view").await;
    assert_eq!((status, body["decision"]["effect"].as_str()), (200, Some("deny")));
    assert_eq!(write_grant(&server, DECIDE_KEY, "g1").await, 403);
    assert_eq!(write_grant(&server, WRITE_KEY, "g1").await, 200);

    let (status, body) = check(&server, Some(DECIDE_KEY), "project.view").await;
    assert_eq!((status, body["decision"]["effect"].as_str()), (200, Some("allow")));
    // a permission nobody was granted still denies
    let (_, body) = check(&server, Some(DECIDE_KEY), "project.edit").await;
    assert_ne!(body["decision"]["effect"].as_str(), Some("allow"));

    let metrics = reqwest::Client::new()
        .get(format!("{}/metrics", server.base))
        .bearer_auth(DECIDE_KEY)
        .send()
        .await
        .unwrap();
    assert_eq!(metrics.status(), 200);
    assert!(metrics.text().await.unwrap().contains("strig_http_requests_total"));
    assert!(
        std::fs::read_to_string(server.dir.join("audit.jsonl"))
            .unwrap()
            .contains("g1")
    );
}

/// Whether the policy in force has `project.edit`: asking for a permission the catalog lacks is
/// answered as an unknown permission.
async fn knows_edit(server: &Server) -> bool {
    let (status, body) = check(server, Some(DECIDE_KEY), "project.edit").await;
    assert_eq!(status, 200, "{body}");
    !body["decision"].to_string().to_lowercase().contains("unknown")
}

async fn metrics_text(server: &Server) -> String {
    reqwest::Client::new()
        .get(format!("{}/metrics", server.base))
        .bearer_auth(DECIDE_KEY)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap()
}

async fn wait_metric(server: &Server, needle: &str) -> bool {
    for _ in 0..80 {
        if metrics_text(server).await.contains(needle) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    false
}

fn git(dir: &std::path::Path, args: &[&str]) {
    let status = Command::new("git")
        .args([
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@example.com",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args)
        .current_dir(dir)
        .stdout(Stdio::null())
        .status()
        .unwrap();
    assert!(status.success(), "git {args:?}");
}

#[tokio::test]
async fn a_git_source_reloads_valid_commits_and_keeps_the_policy_on_an_invalid_one() {
    let root = std::env::temp_dir().join(format!("strig-serverd-gitsrc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let bare = root.join("origin.git");
    let work = root.join("work");
    std::fs::create_dir_all(&bare).unwrap();
    std::fs::create_dir_all(work.join("policy")).unwrap();
    git(&bare, &["init", "--bare", "--quiet", "--initial-branch=main"]);
    git(&work, &["init", "--quiet", "--initial-branch=main"]);
    std::fs::write(work.join("policy/p.strig"), POLICY).unwrap();
    git(&work, &["add", "."]);
    git(&work, &["commit", "--quiet", "-m", "one"]);
    git(&work, &["push", "--quiet", bare.to_str().unwrap(), "main"]);

    let sections = format!(
        "[reload.git]\nurl = \"{}\"\nreference = \"main\"\npath = \"policy\"\nworkdir = \"{{dir}}/checkout\"\npoll_secs = 1\n",
        bare.display()
    );
    let server = launch("git", POLICY, &sections, "", &[]);
    // the policy comes from the repository, not from the local file the helper wrote
    wait_ready(&server).await;
    assert_eq!(check(&server, Some(DECIDE_KEY), "project.view").await.0, 200);
    assert!(!knows_edit(&server).await, "the first policy has no project.edit");

    std::fs::write(work.join("policy/p.strig"), POLICY_TWO).unwrap();
    git(&work, &["commit", "--quiet", "-am", "two"]);
    git(&work, &["push", "--quiet", bare.to_str().unwrap(), "main"]);
    assert!(
        wait_metric(&server, "strig_policy_reload_total{outcome=\"ok\"}").await,
        "the new commit was not loaded"
    );
    assert!(knows_edit(&server).await, "the new policy is the one deciding");

    std::fs::write(work.join("policy/p.strig"), "permission nope {").unwrap();
    git(&work, &["commit", "--quiet", "-am", "broken"]);
    git(&work, &["push", "--quiet", bare.to_str().unwrap(), "main"]);
    assert!(
        wait_metric(&server, "strig_policy_reload_total{outcome=\"error\"}").await,
        "the invalid commit was not reported"
    );
    assert!(
        knows_edit(&server).await,
        "the invalid policy did not replace the one in force"
    );
    drop(server);
    let _ = std::fs::remove_dir_all(root);
}

/// A tiny S3: one object, ETag, `If-None-Match`, and a check that the request is SigV4 signed.
struct FakeS3 {
    port: u16,
    body: std::sync::Arc<std::sync::Mutex<(String, String)>>,
    not_modified: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

fn fake_s3(body: &str) -> FakeS3 {
    use std::io::{Read, Write};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let state = Arc::new(Mutex::new((body.to_string(), "\"v1\"".to_string())));
    let not_modified = Arc::new(AtomicUsize::new(0));
    let (shared, counter) = (Arc::clone(&state), Arc::clone(&not_modified));
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut buffer = [0_u8; 8192];
            let n = stream.read(&mut buffer).unwrap_or(0);
            let request = String::from_utf8_lossy(&buffer[..n]).to_string();
            let lower = request.to_lowercase();
            let signed = lower.contains("authorization: aws4-hmac-sha256 credential=akiatest/")
                && lower.contains("x-amz-date:")
                && request.starts_with("GET /bucket/policy.strig ");
            let (text, etag) = shared.lock().unwrap().clone();
            let matches = lower.contains(&format!("if-none-match: {}", etag.to_lowercase()));
            let response = if !signed {
                "HTTP/1.1 403 Forbidden\r\ncontent-length: 0\r\nconnection: close\r\n\r\n".to_string()
            } else if matches {
                counter.fetch_add(1, Ordering::SeqCst);
                format!("HTTP/1.1 304 Not Modified\r\netag: {etag}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
            } else {
                format!(
                    "HTTP/1.1 200 OK\r\netag: {etag}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{text}",
                    text.len()
                )
            };
            let _ = stream.write_all(response.as_bytes());
        }
    });
    FakeS3 {
        port,
        body: state,
        not_modified,
    }
}

#[tokio::test]
async fn an_s3_source_reloads_on_a_new_etag_and_keeps_the_policy_on_an_invalid_object() {
    let s3 = fake_s3(POLICY);
    let sections = format!(
        "[reload.s3]\nbucket = \"bucket\"\nkey = \"policy.strig\"\nregion = \"us-east-1\"\n\
         endpoint = \"http://127.0.0.1:{}\"\nworkdir = \"{{dir}}/s3\"\npoll_secs = 1\n",
        s3.port
    );
    let envs = [
        ("AWS_ACCESS_KEY_ID", "AKIATEST".to_string()),
        ("AWS_SECRET_ACCESS_KEY", "secret".to_string()),
    ];
    let server = launch("s3", POLICY, &sections, "", &envs);
    wait_ready(&server).await;
    assert_eq!(check(&server, Some(DECIDE_KEY), "project.view").await.0, 200);
    assert!(!knows_edit(&server).await, "the first policy has no project.edit");

    // unchanged object: answered with 304, nothing reloaded
    for _ in 0..40 {
        if s3.not_modified.load(std::sync::atomic::Ordering::SeqCst) > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    assert!(
        s3.not_modified.load(std::sync::atomic::Ordering::SeqCst) > 0,
        "no conditional request"
    );

    *s3.body.lock().unwrap() = (POLICY_TWO.to_string(), "\"v2\"".to_string());
    assert!(wait_metric(&server, "strig_policy_reload_total{outcome=\"ok\"}").await);
    assert!(knows_edit(&server).await, "the new policy is the one deciding");

    *s3.body.lock().unwrap() = ("permission nope {".to_string(), "\"v3\"".to_string());
    assert!(wait_metric(&server, "strig_policy_reload_total{outcome=\"error\"}").await);
    assert!(
        knows_edit(&server).await,
        "the invalid policy did not replace the one in force"
    );
}

#[tokio::test]
async fn a_valid_reload_swaps_the_policy_and_an_invalid_one_keeps_the_old() {
    let server = start("reload", "", &[]);
    wait_ready(&server).await;
    let file = server.dir.join("policy.strig");

    // project.edit is unknown to the first policy
    assert_eq!(write_grant(&server, WRITE_KEY, "g1").await, 200);
    std::fs::write(&file, POLICY_TWO).unwrap();
    let mut seen = false;
    for _ in 0..60 {
        let text = reqwest::Client::new()
            .get(format!("{}/metrics", server.base))
            .bearer_auth(DECIDE_KEY)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        if text.contains("strig_policy_reload_total{outcome=\"ok\"}") {
            seen = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    assert!(seen, "the valid policy was not reloaded");

    // a broken file: the error is counted and the old policy keeps answering
    std::fs::write(&file, "permission nope {").unwrap();
    let mut counted = false;
    for _ in 0..60 {
        let text = reqwest::Client::new()
            .get(format!("{}/metrics", server.base))
            .bearer_auth(DECIDE_KEY)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        if text.contains("strig_policy_reload_total{outcome=\"error\"}") {
            counted = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    assert!(counted, "the invalid policy was not reported");
    assert_eq!(
        reqwest::get(format!("{}/readyz", server.base)).await.unwrap().status(),
        200
    );
    let (status, _) = check(&server, Some(DECIDE_KEY), "project.view").await;
    assert_eq!(status, 200);
}

#[tokio::test]
async fn it_refuses_to_start_without_authentication_unless_told() {
    let dir = std::env::temp_dir().join(format!("strig-serverd-noauth-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("p.strig"), POLICY).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_strig-server"))
        .arg("--policy-file")
        .arg(dir.join("p.strig"))
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("auth.decide"));
    let ok = Command::new(env!("CARGO_BIN_EXE_strig-server"))
        .args([
            "--check",
            "--auth-decide",
            "none",
            "--allow-unauthenticated",
            "--policy-file",
        ])
        .arg(dir.join("p.strig"))
        .output()
        .unwrap();
    assert!(ok.status.success(), "{}", String::from_utf8_lossy(&ok.stderr));
    std::fs::remove_dir_all(dir).unwrap();
}

/// A database of its own, since the migration ledger is one per database.
async fn fresh_database(url: &str, name: &str) -> String {
    let (client, connection) = tokio_postgres::connect(url, tokio_postgres::NoTls).await.unwrap();
    tokio::spawn(connection);
    let name = format!("{name}_{}", std::process::id());
    client
        .batch_execute(&format!("DROP DATABASE IF EXISTS {name}"))
        .await
        .unwrap();
    client.batch_execute(&format!("CREATE DATABASE {name}")).await.unwrap();
    let base = url.rsplit_once('/').unwrap().0;
    format!("{base}/{name}")
}

const PG_STORE: &str = "[store]\nkind = \"postgres\"\n[store.postgres]\npoll_ms = 200\n";

#[tokio::test]
async fn it_runs_over_postgres() {
    let Ok(url) = std::env::var("STRIG_PG_URL") else { return };
    let url = fresh_database(&url, "serverd_basic").await;
    let server = start("pg", PG_STORE, &[("STRIG_DATABASE_URL", url)]);
    wait_ready(&server).await;
    assert_eq!(write_grant(&server, WRITE_KEY, "g1").await, 200);
    let (_, body) = check(&server, Some(DECIDE_KEY), "project.view").await;
    assert_eq!(body["decision"]["effect"].as_str(), Some("allow"));
}

#[tokio::test]
async fn it_runs_over_redis() {
    let Ok(url) = std::env::var("STRIG_REDIS_URL") else {
        return;
    };
    let server = start(
        "redis",
        &format!(
            "[store]\nkind = \"redis\"\n[store.redis]\nprefix = \"strig-serverd-test-{}\"\npoll_ms = 200\n",
            std::process::id()
        ),
        &[("STRIG_REDIS_URL", url)],
    );
    wait_ready(&server).await;
    assert_eq!(write_grant(&server, WRITE_KEY, "g1").await, 200);
    let (_, body) = check(&server, Some(DECIDE_KEY), "project.view").await;
    assert_eq!(body["decision"]["effect"].as_str(), Some("allow"));
}

/// Viewing and editing may not meet in one subject. Each grant alone is fine; together they are not.
const EXCLUSIVE_POLICY: &str = "language blocks\n\ntarget_kinds = [project]\n\npermission project.view {\n  targets = [project]\n}\n\npermission project.edit {\n  targets = [project]\n}\n\nmutually_exclusive view_or_edit {\n  of = permissions\n  members = [project.view, project.edit]\n}\n\ninvariant separation_of_duties {\n  subjects = [user:ana]\n}\n";

fn ana_grant(id: &str, permission: &str) -> Value {
    json!({"id": id, "subject": {"kind": "user", "id": "ana"}, "permission": permission,
           "target": {"kind": "project"}, "effect": "allow"})
}

async fn post_grant(server: &Server, body: &Value) -> u16 {
    reqwest::Client::new()
        .post(format!("{}/admin/v1/grants", server.base))
        .bearer_auth(WRITE_KEY)
        .json(body)
        .send()
        .await
        .unwrap()
        .status()
        .as_u16()
}

/// Two instances on one store take two writes that together break a rule, at the same moment: one
/// passes and one is refused, every round. Judging outside the store's lock would let both through.
async fn only_one_of_two_racing_writes_passes(tag: &str, extra: &str, envs: &[(&str, String)]) {
    let a = start_with(&format!("{tag}-a"), EXCLUSIVE_POLICY, extra, envs);
    let b = start_with(&format!("{tag}-b"), EXCLUSIVE_POLICY, extra, envs);
    wait_ready(&a).await;
    wait_ready(&b).await;
    for round in 0..12 {
        let view = ana_grant(&format!("r{round}-view"), "project.view");
        let edit = ana_grant(&format!("r{round}-edit"), "project.edit");
        let (x, y) = tokio::join!(post_grant(&a, &view), post_grant(&b, &edit));
        let mut codes = [x, y];
        codes.sort_unstable();
        assert_eq!(codes, [200, 422], "round {round}: one write passes and one is refused");
        let kept = if x == 200 { &view } else { &edit };
        let response = reqwest::Client::new()
            .delete(format!("{}/admin/v1/grants/{}", a.base, kept["id"].as_str().unwrap()))
            .bearer_auth(WRITE_KEY)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), 200);
    }
}

#[tokio::test]
async fn racing_writes_over_postgres_cannot_both_pass() {
    let Ok(url) = std::env::var("STRIG_PG_URL") else { return };
    let url = fresh_database(&url, "serverd_race").await;
    only_one_of_two_racing_writes_passes("pgrace", PG_STORE, &[("STRIG_DATABASE_URL", url)]).await;
}

#[tokio::test]
async fn racing_writes_over_redis_cannot_both_pass() {
    let Ok(url) = std::env::var("STRIG_REDIS_URL") else {
        return;
    };
    only_one_of_two_racing_writes_passes(
        "redisrace",
        &format!(
            "[store]\nkind = \"redis\"\n[store.redis]\nprefix = \"strig-serverd-race-{}\"\npoll_ms = 200\n",
            std::process::id()
        ),
        &[("STRIG_REDIS_URL", url)],
    )
    .await;
}

#[cfg(not(feature = "otel"))]
#[test]
fn an_otel_endpoint_without_the_feature_is_refused_at_start() {
    let mut server = start("otel-off", "[otel]\nendpoint = \"http://127.0.0.1:4318\"\n", &[]);
    let mut status = None;
    for _ in 0..50 {
        if let Some(done) = server.child.try_wait().unwrap() {
            status = Some(done);
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(
        status.and_then(|s| s.code()),
        Some(2),
        "the server must refuse to run without export"
    );
}

const REBAC_POLICY: &str = "language blocks\n\ntarget_kinds = [doc]\n\npermission doc.read {\n  targets = [doc]\n}\n\nrelation doc#viewer {\n  rewrite = this\n}\n\ngrant readers {\n  effect = allow\n  subject = relation viewer\n  permission = doc.read\n  target = doc\n}\n";

async fn read_doc(server: &Server, contextual: Option<Value>) -> (u16, Value) {
    let mut body = json!({"subject": {"kind": "user", "id": "ana"}, "permission": "doc.read",
                          "resource": {"path": [{"kind": "doc", "id": "d1"}]}});
    if let Some(tuples) = contextual {
        body["contextualTuples"] = tuples;
    }
    let response = reqwest::Client::new()
        .post(format!("{}/v1/check", server.base))
        .bearer_auth(DECIDE_KEY)
        .json(&body)
        .send()
        .await
        .unwrap();
    (response.status().as_u16(), response.json().await.unwrap_or(Value::Null))
}

fn effect_of(answer: &(u16, Value)) -> &str {
    answer.1["decision"]["effect"].as_str().unwrap_or("none")
}

/// A contextual tuple decides the request that carries it and leaves nothing in the store: the
/// requests before and after, even once the store has been read again, are denied.
async fn contextual_tuples_do_not_stay(server: &Server) {
    wait_ready(server).await;
    let viewer = json!([{"object": {"kind": "doc", "id": "d1"}, "relation": "viewer",
                         "subject": {"object": {"kind": "user", "id": "ana"}}}]);
    assert_eq!(effect_of(&read_doc(server, None).await), "deny");
    assert_eq!(effect_of(&read_doc(server, Some(viewer.clone())).await), "allow");
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(effect_of(&read_doc(server, None).await), "deny");
    // Too many of them is a bad request, never an allow.
    let many: Vec<Value> = (0..101)
        .map(|i| {
            json!({"object": {"kind": "doc", "id": format!("x{i}")}, "relation": "viewer",
                        "subject": {"object": {"kind": "user", "id": "ana"}}})
        })
        .collect();
    let refused = read_doc(server, Some(json!(many))).await;
    assert_eq!(refused.0, 400);
    assert_eq!(refused.1["error"]["code"].as_str(), Some("invalid_request"));
}

#[tokio::test]
async fn contextual_tuples_do_not_stay_in_the_memory_store() {
    let server = launch(
        "ctx-memory",
        REBAC_POLICY,
        "[policy]\nfile = \"{dir}/policy.strig\"\n",
        "",
        &[],
    );
    contextual_tuples_do_not_stay(&server).await;
}

#[tokio::test]
async fn contextual_tuples_do_not_stay_in_postgres() {
    let Ok(url) = std::env::var("STRIG_PG_URL") else { return };
    let url = fresh_database(&url, "serverd_ctx").await;
    let server = launch(
        "ctx-pg",
        REBAC_POLICY,
        "[policy]\nfile = \"{dir}/policy.strig\"\n[reload]\nwatch_secs = 1\n",
        PG_STORE,
        &[("STRIG_DATABASE_URL", url.clone())],
    );
    contextual_tuples_do_not_stay(&server).await;
    let (client, connection) = tokio_postgres::connect(&url, tokio_postgres::NoTls).await.unwrap();
    tokio::spawn(connection);
    let rows = client
        .query_one("SELECT count(*) FROM strig_tuples", &[])
        .await
        .unwrap();
    assert_eq!(rows.get::<_, i64>(0), 0, "a contextual tuple reached the table");
}

#[tokio::test]
async fn contextual_tuples_do_not_stay_in_redis() {
    let Ok(url) = std::env::var("STRIG_REDIS_URL") else {
        return;
    };
    let server = launch(
        "ctx-redis",
        REBAC_POLICY,
        "[policy]\nfile = \"{dir}/policy.strig\"\n[reload]\nwatch_secs = 1\n",
        &format!(
            "[store]\nkind = \"redis\"\n[store.redis]\nprefix = \"strig-serverd-ctx-{}\"\npoll_ms = 200\n",
            std::process::id()
        ),
        &[("STRIG_REDIS_URL", url)],
    );
    contextual_tuples_do_not_stay(&server).await;
}

async fn send(server: &Server, method: reqwest::Method, path: &str, body: &Value) -> (u16, Value) {
    let response = reqwest::Client::new()
        .request(method, format!("{}/admin/v1/{path}", server.base))
        .bearer_auth(WRITE_KEY)
        .json(body)
        .send()
        .await
        .unwrap();
    (response.status().as_u16(), response.json().await.unwrap_or(Value::Null))
}

#[tokio::test]
async fn a_write_with_a_field_nothing_reads_is_refused() {
    let server = start("unknown-field", "", &[]);
    wait_ready(&server).await;
    let mut misspelled = ana_grant("g", "project.view");
    misspelled["valid_until"] = json!(5);
    let (status, body) = send(&server, reqwest::Method::POST, "grants", &misspelled).await;
    assert_eq!((status, body["error"]["code"].as_str()), (400, Some("unknown_field")));
    assert_eq!(
        check(&server, Some(DECIDE_KEY), "project.view").await.1["decision"]["effect"],
        "deny"
    );

    let mut expired = ana_grant("g", "project.view");
    expired["validUntil"] = json!(5);
    assert_eq!(send(&server, reqwest::Method::POST, "grants", &expired).await.0, 200);
    assert_eq!(
        check(&server, Some(DECIDE_KEY), "project.view").await.1["decision"]["effect"],
        "deny"
    );
}

/// Whether the server closes `stream` by itself before `limit`.
async fn closed_within(mut stream: tokio::net::TcpStream, limit: Duration) -> bool {
    use tokio::io::AsyncReadExt;
    tokio::time::timeout(limit, async {
        let mut buffer = [0_u8; 1024];
        while stream.read(&mut buffer).await.is_ok_and(|read| read > 0) {}
    })
    .await
    .is_ok()
}

#[tokio::test]
async fn a_connection_that_never_sends_a_request_is_closed() {
    use tokio::io::AsyncWriteExt;
    let server = start("idle", "", &[]);
    wait_ready(&server).await;
    let address = server.base.trim_start_matches("http://").to_owned();
    let mut waiting = Vec::new();
    for sent in ["", "PRI * HT", "GET /healthz HTTP/1.1\r\nhost: x\r\n"] {
        let mut stream = tokio::net::TcpStream::connect(&address).await.unwrap();
        stream.write_all(sent.as_bytes()).await.unwrap();
        waiting.push((sent, tokio::spawn(closed_within(stream, Duration::from_secs(15)))));
    }
    // One that did send a request stays open past that time.
    let mut used = tokio::net::TcpStream::connect(&address).await.unwrap();
    used.write_all(b"GET /healthz HTTP/1.1\r\nhost: x\r\n\r\n")
        .await
        .unwrap();
    assert!(!closed_within(used, Duration::from_secs(12)).await);
    for (sent, closed) in waiting {
        assert!(closed.await.unwrap(), "still open after sending {sent:?}");
    }
}

fn audit_records(server: &Server) -> Vec<strig::audit::AuditRecord> {
    std::fs::read_to_string(server.dir.join("audit.jsonl"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

#[tokio::test]
async fn the_audit_file_is_one_chain_across_restarts() {
    let mut server = start("audit-chain", "", &[]);
    wait_ready(&server).await;
    assert_eq!(write_grant(&server, WRITE_KEY, "g1").await, 200);
    assert_eq!(write_grant(&server, WRITE_KEY, "g2").await, 200);
    server.child.kill().unwrap();
    server.child.wait().unwrap();
    server.child = spawn(&server.dir.join("strig.toml"), &[]);
    wait_ready(&server).await;
    assert_eq!(write_grant(&server, WRITE_KEY, "g3").await, 200);

    let mut records = audit_records(&server);
    assert!(records.len() >= 3);
    assert!(records.iter().all(|r| r.hash.is_some()));
    strig::audit::verify_chain(&records).unwrap();
    records.remove(1);
    assert!(strig::audit::verify_chain(&records).is_err());
}

#[tokio::test]
async fn it_comes_back_after_postgres_drops_the_connection() {
    let Ok(admin) = std::env::var("STRIG_PG_URL") else {
        return;
    };
    let url = fresh_database(&admin, "serverd_drop").await;
    let server = start("pgdrop", PG_STORE, &[("STRIG_DATABASE_URL", url.clone())]);
    wait_ready(&server).await;
    assert_eq!(write_grant(&server, WRITE_KEY, "g1").await, 200);

    let (client, connection) = tokio_postgres::connect(&url, tokio_postgres::NoTls).await.unwrap();
    tokio::spawn(connection);
    let ended = client
        .execute(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity \
             WHERE datname = current_database() AND pid <> pg_backend_pid()",
            &[],
        )
        .await
        .unwrap();
    assert!(ended > 0);
    // What another replica writes now has to reach this one.
    let mut wrote = 0;
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        wrote = write_grant(&server, WRITE_KEY, "g2").await;
        if wrote == 200 {
            break;
        }
    }
    assert_eq!(wrote, 200);
    wait_ready(&server).await;
}

fn address(server: &Server) -> String {
    server.base.trim_start_matches("http://").to_owned()
}

/// A server that takes `max` connections at a time.
fn start_limited(tag: &str, max: usize) -> Server {
    launch(
        tag,
        POLICY,
        &format!("max_connections = {max}\n[policy]\nfile = \"{{dir}}/policy.strig\"\n[reload]\nwatch_secs = 1\n"),
        "",
        &[],
    )
}

/// Sends `head` on a new connection and reads what comes back at first.
async fn open_with(server: &Server, head: &str) -> tokio::net::TcpStream {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(address(server)).await.unwrap();
    stream.write_all(head.as_bytes()).await.unwrap();
    let mut buffer = [0_u8; 1024];
    let _ = tokio::time::timeout(Duration::from_secs(1), stream.read(&mut buffer)).await;
    stream
}

const PROBE: &str = "GET /healthz HTTP/1.1\r\nhost: x\r\n\r\n";

#[tokio::test]
async fn idle_connections_make_room_for_new_ones() {
    let server = start_limited("make-room", 8);
    wait_ready(&server).await;
    let mut idle = Vec::new();
    for _ in 0..8 {
        idle.push(open_with(&server, PROBE).await);
    }
    for _ in 0..3 {
        let probe = reqwest::Client::new()
            .get(format!("{}/healthz", server.base))
            .timeout(Duration::from_secs(3))
            .send()
            .await;
        assert!(
            probe.is_ok_and(|r| r.status() == 200),
            "idle connections kept a new one out"
        );
    }
}

#[tokio::test]
async fn a_full_server_nobody_waits_for_closes_no_connection() {
    let server = start_limited("full", 4);
    wait_ready(&server).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut open = Vec::new();
    for _ in 0..4 {
        open.push(open_with(&server, PROBE).await);
    }
    let open: Vec<_> = open
        .into_iter()
        .map(|stream| tokio::spawn(closed_within(stream, Duration::from_secs(2))))
        .collect();
    let mut closed = 0;
    for stream in open {
        closed += usize::from(stream.await.unwrap());
    }
    assert!(closed <= 1, "{closed} of 4 connections were closed");
}

#[tokio::test]
async fn a_connection_that_just_arrived_has_time_to_send_its_request() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let server = start_limited("settle", 4);
    wait_ready(&server).await;
    let mut open = Vec::new();
    for _ in 0..6 {
        open.push(tokio::net::TcpStream::connect(address(&server)).await.unwrap());
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    for mut stream in open {
        stream.write_all(PROBE.as_bytes()).await.unwrap();
        let mut buffer = [0_u8; 1024];
        let read = tokio::time::timeout(Duration::from_secs(8), stream.read(&mut buffer)).await;
        assert!(read.is_ok_and(|r| r.is_ok_and(|n| buffer[..n].starts_with(b"HTTP/1.1 200"))));
    }
}

#[tokio::test]
async fn a_write_whose_body_does_not_arrive_ends() {
    let server = start("slow-body", "", &[]);
    wait_ready(&server).await;
    let head = format!(
        "POST /admin/v1/grants HTTP/1.1\r\nhost: x\r\nauthorization: Bearer {WRITE_KEY}\r\n\
         content-type: application/json\r\ncontent-length: 500\r\n\r\n{{"
    );
    let stream = open_with(&server, &head).await;
    assert!(closed_within(stream, Duration::from_secs(14)).await);
}

/// A TCP proxy to `target` that, once muted, accepts and answers nothing.
async fn muting_proxy(target: String) -> (u16, tokio::sync::watch::Sender<bool>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (mute, muted) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        while let Ok((mut from, _)) = listener.accept().await {
            let (target, mut muted) = (target.clone(), muted.clone());
            tokio::spawn(async move {
                let silent = *muted.borrow_and_update();
                if !silent {
                    let mut to = tokio::net::TcpStream::connect(target).await.unwrap();
                    tokio::select! {
                        _ = tokio::io::copy_bidirectional(&mut from, &mut to) => return,
                        _ = muted.wait_for(|m| *m) => {}
                    }
                }
                // Holds the connection without a word for longer than the test.
                tokio::time::sleep(Duration::from_secs(120)).await;
            });
        }
    });
    (port, mute)
}

#[tokio::test]
async fn a_write_given_up_does_not_stay_waiting_in_postgres() {
    let Ok(admin) = std::env::var("STRIG_PG_URL") else {
        return;
    };
    let url = fresh_database(&admin, "serverd_lock").await;
    let store = format!("{PG_STORE}timeout_ms = 1000\n");
    let server = start("pglock", &store, &[("STRIG_DATABASE_URL", url.clone())]);
    wait_ready(&server).await;
    let (client, connection) = tokio_postgres::connect(&url, tokio_postgres::NoTls).await.unwrap();
    tokio::spawn(connection);
    client.batch_execute("BEGIN; LOCK TABLE strig_grants").await.unwrap();
    for id in ["g1", "g2", "g3"] {
        assert_eq!(write_grant(&server, WRITE_KEY, id).await, 503);
    }
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let waiting = client
        .query_one(
            "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'",
            &[],
        )
        .await
        .unwrap()
        .get::<_, i64>(0);
    assert!(waiting <= 1, "{waiting} statements still wait");
    client.batch_execute("ROLLBACK").await.unwrap();
}

async fn readiness(server: &Server) -> u16 {
    reqwest::get(format!("{}/readyz", server.base))
        .await
        .unwrap()
        .status()
        .as_u16()
}

#[tokio::test]
async fn it_is_not_ready_while_postgres_is_silent_and_comes_back() {
    let Ok(admin) = std::env::var("STRIG_PG_URL") else {
        return;
    };
    let url = fresh_database(&admin, "serverd_mute").await;
    let (before, rest) = url.split_once('@').unwrap();
    let (target, database) = rest.split_once('/').unwrap();
    let (port, mute) = muting_proxy(target.to_owned()).await;
    let store = format!("{PG_STORE}timeout_ms = 1000\n");
    let through = format!("{before}@127.0.0.1:{port}/{database}");
    let server = start("pgmute", &store, &[("STRIG_DATABASE_URL", through)]);
    wait_ready(&server).await;

    mute.send_replace(true);
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert_eq!(readiness(&server).await, 503);
    assert_eq!(
        check(&server, Some(DECIDE_KEY), "project.view").await.0,
        200,
        "it still decides"
    );
    mute.send_replace(false);
    // The attempt under way has 10 s to give up, and the next one waits a little.
    let mut ready = 0;
    for _ in 0..60 {
        tokio::time::sleep(Duration::from_millis(500)).await;
        ready = readiness(&server).await;
        if ready == 200 {
            break;
        }
    }
    assert_eq!(ready, 200);
    assert_eq!(write_grant(&server, WRITE_KEY, "g1").await, 200);
}

/// The value of a metric with no labels.
async fn gauge(server: &Server, name: &str) -> Option<String> {
    metrics_text(server)
        .await
        .lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(' ').map(str::to_owned))
}

async fn wait_gauge(server: &Server, name: &str, value: &str) -> bool {
    for _ in 0..60 {
        if gauge(server, name).await.as_deref() == Some(value) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    false
}

const RELOAD_OK: &str = "strig_policy_last_reload_ok";

#[tokio::test]
async fn restoring_the_previous_policy_clears_the_reload_alarm() {
    let server = start("restore", "", &[]);
    wait_ready(&server).await;
    let file = server.dir.join("policy.strig");
    std::fs::write(&file, "permission nope {").unwrap();
    assert!(
        wait_gauge(&server, RELOAD_OK, "0").await,
        "the broken policy was not reported"
    );
    std::fs::write(&file, POLICY).unwrap();
    assert!(
        wait_gauge(&server, RELOAD_OK, "1").await,
        "the restored policy still alarms"
    );
}

#[tokio::test]
async fn a_reload_keeps_what_the_api_wrote_to_the_memory_store() {
    let server = start("keep", "", &[]);
    wait_ready(&server).await;
    assert_eq!(write_grant(&server, WRITE_KEY, "g1").await, 200);
    assert_eq!(
        effect_of(&check(&server, Some(DECIDE_KEY), "project.view").await),
        "allow"
    );
    let mut ban = grant("ban");
    ban["subject"] = json!({"kind": "user", "id": "ana"});
    ban["effect"] = json!("deny");
    assert_eq!(post_grant(&server, &ban).await, 200);
    assert_eq!(
        effect_of(&check(&server, Some(DECIDE_KEY), "project.view").await),
        "deny"
    );

    // the files get the same allow, so only the ban written through the API holds ana back
    let file = server.dir.join("policy.strig");
    std::fs::write(&file, format!("{POLICY_TWO}\nrole member {{\n}}\n\ngrant open {{\n  subject = role member\n  permission = project.view\n  target = project\n  effect = allow\n}}\n")).unwrap();
    assert!(
        wait_metric(&server, "strig_policy_reload_total{outcome=\"ok\"}").await,
        "the new policy was not loaded"
    );
    assert!(knows_edit(&server).await, "the new policy is the one deciding");
    assert_eq!(
        effect_of(&check(&server, Some(DECIDE_KEY), "project.view").await),
        "deny"
    );
    assert_eq!(
        send(&server, reqwest::Method::DELETE, "grants/ban", &Value::Null)
            .await
            .0,
        200
    );
    assert_eq!(
        effect_of(&check(&server, Some(DECIDE_KEY), "project.view").await),
        "allow"
    );

    // the grants are removed through the API, and an edit of the one in the files does not bring it back
    for id in ["g1", "open"] {
        let path = format!("grants/{id}");
        assert_eq!(send(&server, reqwest::Method::DELETE, &path, &Value::Null).await.0, 200);
    }
    let edited = format!(
        "{POLICY_TWO}\nrole member {{\n}}\n\ngrant open {{\n  subject = role member\n  permission = project.view\n  target = project\n  effect = allow\n  valid_until = 2100-01-01\n}}\n"
    );
    std::fs::write(&file, edited).unwrap();
    assert!(
        wait_gauge(&server, RELOAD_OK, "0").await,
        "the conflict was not reported"
    );
    assert_eq!(
        effect_of(&check(&server, Some(DECIDE_KEY), "project.view").await),
        "deny"
    );
    std::fs::write(&file, POLICY_TWO).unwrap();
    assert!(
        wait_gauge(&server, RELOAD_OK, "1").await,
        "the solved conflict still alarms"
    );
}

/// `viewer` and `banned` have grants, `maker` and `checker` may not meet in one subject, and nobody
/// manages what applies to them.
const ROLES_POLICY: &str = r#"language blocks

target_kinds = [project]

permission project.view {
  targets = [project]
}

role viewer {
}

role banned {
}

role maker {
}

role checker {
}

grant read {
  effect = allow
  subject = role viewer
  permission = project.view
  target = project
}

grant ban {
  effect = deny
  subject = role banned
  permission = project.view
  target = project
}

mutually_exclusive duties {
  of = roles
  members = [maker, checker]
}

invariant separation_of_duties {
}

invariant no_self_management {
}
"#;

/// An instant no test reaches: 2100-01-01.
const FAR: u64 = 4_102_444_800_000;

const USE_ROLES: &str = "[store]\nuse_roles = true\n";

fn role_body(id: &str, role: &str) -> Value {
    json!({"subject": {"kind": "user", "id": id}, "role": {"role": role}})
}

/// The effect of `project.view` for a user the request gives `roles`.
async fn view_as(server: &Server, id: &str, roles: &[&str]) -> String {
    let roles: Vec<Value> = roles.iter().map(|role| json!({"role": role})).collect();
    let answer = reqwest::Client::new()
        .post(format!("{}/v1/check", server.base))
        .bearer_auth(DECIDE_KEY)
        .json(
            &json!({"subject": {"kind": "user", "id": id, "roles": roles}, "permission": "project.view",
                      "resource": {"path": [{"kind": "project", "id": "p1"}]}}),
        )
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    answer["decision"]["effect"].as_str().unwrap_or("none").to_owned()
}

async fn assign(server: &Server, id: &str, role: &str) -> (u16, Value) {
    send(server, reqwest::Method::POST, "roles", &role_body(id, role)).await
}

async fn revoke(server: &Server, id: &str, role: &str) -> (u16, Value) {
    send(server, reqwest::Method::DELETE, "roles", &role_body(id, role)).await
}

#[tokio::test]
async fn stored_roles_do_not_decide_unless_asked_to() {
    let server = start_with("roles-off", ROLES_POLICY, "", &[]);
    wait_ready(&server).await;
    assert_eq!(assign(&server, "ana", "viewer").await.0, 200);
    assert_eq!(view_as(&server, "ana", &[]).await, "deny");
    assert_eq!(view_as(&server, "ana", &["viewer"]).await, "allow");
    // governance judges what the body says, as it always did
    assert_eq!(assign(&server, "ana", "maker").await.0, 200);
    assert_eq!(assign(&server, "ana", "checker").await.0, 200);
}

async fn stored_roles_decide(server: &Server) {
    wait_ready(server).await;
    assert_eq!(view_as(server, "ana", &[]).await, "deny");
    assert_eq!(assign(server, "ana", "viewer").await.0, 200);
    assert_eq!(view_as(server, "ana", &[]).await, "allow");
    assert_eq!(view_as(server, "bia", &[]).await, "deny");
    assert_eq!(assign(server, "ana", "banned").await.0, 200);
    assert_eq!(view_as(server, "ana", &["viewer"]).await, "deny");
    // a revoke needs no list of roles in the body: the stored ones are known
    let (status, body) = revoke(server, "ana", "banned").await;
    assert_eq!((status, &body["applied"]), (200, &json!(true)), "{body}");
    assert_eq!(view_as(server, "ana", &[]).await, "allow");
    assert_eq!(revoke(server, "ana", "viewer").await.0, 200);
    assert_eq!(view_as(server, "ana", &[]).await, "deny");

    // the second of two duties is refused, though the body does not mention the first, or claims the
    // subject had both already
    assert_eq!(assign(server, "caio", "maker").await.0, 200);
    let claimed = json!([{"role": "maker"}, {"role": "checker", "validUntil": FAR}]);
    for roles in [json!([]), claimed] {
        let mut second = role_body("caio", "checker");
        second["subject"]["roles"] = roles;
        let (status, body) = send(server, reqwest::Method::POST, "roles", &second).await;
        assert_eq!(status, 422, "{body}");
        assert_eq!(
            body["error"]["violations"][0]["invariant"], "separation_of_duties",
            "{body}"
        );
    }

    // a role has one window at a time, and is revoked by name
    let mut windowed = role_body("caio", "maker");
    windowed["role"]["validUntil"] = json!(FAR);
    let (status, body) = send(server, reqwest::Method::POST, "roles", &windowed).await;
    assert_eq!(status, 200, "{body}");
    let (_, listed) = send(server, reqwest::Method::GET, "roles", &Value::Null).await;
    assert_eq!(
        listed["roles"],
        json!([{"subject": {"kind": "user", "id": "caio"}, "role": {"role": "maker", "valid_until": FAR}}])
    );
    let (status, body) = revoke(server, "caio", "maker").await;
    assert_eq!((status, &body["applied"]), (200, &json!(true)), "{body}");
    assert_eq!(assign(server, "caio", "checker").await.0, 200);
    assert_eq!(revoke(server, "caio", "checker").await.0, 200);
}

/// Who may not open `project.view` cannot lift a stored `deny` role either, whatever the body says of
/// the role: not by revoking it, nor by giving it a window that is over.
#[tokio::test]
async fn a_stored_ban_is_not_lifted_by_what_the_body_claims() {
    let policy = format!("{ROLES_POLICY}\ninvariant no_escalation {{\n}}\n");
    let server = start_with("roles-ban", &policy, USE_ROLES, &[]);
    wait_ready(&server).await;
    assert_eq!(assign(&server, "dan", "banned").await.0, 200);
    let over = json!({"role": "banned", "validUntil": 1});
    let subject = json!({"kind": "user", "id": "dan"});
    let claiming = json!({"kind": "user", "id": "dan", "roles": [over]});
    for (method, subject, role) in [
        (reqwest::Method::DELETE, &subject, json!({"role": "banned"})),
        (reqwest::Method::DELETE, &claiming, over.clone()),
        (reqwest::Method::POST, &subject, over.clone()),
        (
            reqwest::Method::POST,
            &claiming,
            json!({"role": "banned", "validUntil": 2}),
        ),
    ] {
        let body = json!({"subject": subject, "role": role});
        let (status, answer) = send(&server, method.clone(), "roles", &body).await;
        assert_eq!(status, 422, "{method} {body}: {answer}");
        assert_eq!(
            answer["error"]["violations"][0]["invariant"], "no_escalation",
            "{method} {body}: {answer}"
        );
        assert_eq!(view_as(&server, "dan", &["viewer"]).await, "deny");
    }
}

/// A ban can be made longer by whoever could set it: nothing is lifted.
#[tokio::test]
async fn a_stored_ban_can_be_extended() {
    let policy = format!("{ROLES_POLICY}\ninvariant no_escalation {{\n}}\n");
    let server = start_with("roles-extend", &policy, USE_ROLES, &[]);
    wait_ready(&server).await;
    for (until, status) in [(FAR, 200), (FAR + 1, 200), (FAR, 422)] {
        let mut ban = role_body("dan", "banned");
        ban["role"]["validUntil"] = json!(until);
        let (given, body) = send(&server, reqwest::Method::POST, "roles", &ban).await;
        assert_eq!(given, status, "until {until}: {body}");
    }
    assert_eq!(assign(&server, "dan", "banned").await.0, 200);
    assert_eq!(view_as(&server, "dan", &["viewer"]).await, "deny");
}

/// `maker` pays and `checker` approves, which nobody may do both. The principal `auditors` approves too,
/// so a body that claims it would make the clash look older than the change.
#[tokio::test]
async fn a_claimed_principal_does_not_hide_a_clash() {
    let mut policy = ROLES_POLICY
        .replace("of = roles", "of = permissions")
        .replace("members = [maker, checker]", "members = [project.pay, project.approve]");
    for permission in ["pay", "approve"] {
        policy += &format!("\npermission project.{permission} {{\n  targets = [project]\n}}\n");
    }
    for (id, subject, permission) in [
        ("pays", "role maker", "pay"),
        ("approves", "role checker", "approve"),
        ("audits", "principal auditors", "approve"),
    ] {
        policy += &format!(
            "\ngrant {id} {{\n  effect = allow\n  subject = {subject}\n  permission = project.{permission}\n  target = project\n}}\n"
        );
    }
    let server = start_with("roles-principal", &policy, USE_ROLES, &[]);
    wait_ready(&server).await;
    assert_eq!(assign(&server, "caio", "maker").await.0, 200);
    for principals in [json!([]), json!(["auditors"])] {
        let mut second = role_body("caio", "checker");
        second["subject"]["principals"] = principals;
        let (status, body) = send(&server, reqwest::Method::POST, "roles", &second).await;
        assert_eq!(status, 422, "{body}");
        assert_eq!(
            body["error"]["violations"][0]["invariant"], "separation_of_duties",
            "{body}"
        );
    }
}

#[tokio::test]
async fn stored_roles_decide_in_authzen() {
    let extra = format!("{USE_ROLES}[authzen]\nenabled = true\n");
    let server = start_with("roles-authzen", ROLES_POLICY, &extra, &[]);
    wait_ready(&server).await;
    let ask = async || {
        let answer = reqwest::Client::new()
            .post(format!("{}/access/v1/evaluation", server.base))
            .bearer_auth(DECIDE_KEY)
            .json(
                &json!({"subject": {"type": "user", "id": "ana"}, "action": {"name": "project.view"},
                          "resource": {"type": "project", "id": "p1"}}),
            )
            .send()
            .await
            .unwrap();
        answer.json::<Value>().await.unwrap()["decision"].clone()
    };
    assert_eq!(ask().await, json!(false));
    assert_eq!(assign(&server, "ana", "viewer").await.0, 200);
    assert_eq!(ask().await, json!(true));
    assert_eq!(assign(&server, "ana", "banned").await.0, 200);
    assert_eq!(ask().await, json!(false));
}

#[tokio::test]
async fn stored_roles_decide_in_memory() {
    stored_roles_decide(&start_with("roles-mem", ROLES_POLICY, USE_ROLES, &[])).await;
}

#[tokio::test]
async fn stored_roles_decide_over_redis() {
    let Ok(url) = std::env::var("STRIG_REDIS_URL") else {
        return;
    };
    let store = format!(
        "[store]\nkind = \"redis\"\nuse_roles = true\n[store.redis]\nprefix = \"strig-serverd-roles-{}\"\npoll_ms = 200\n",
        std::process::id()
    );
    let server = start_with("roles-redis", ROLES_POLICY, &store, &[("STRIG_REDIS_URL", url)]);
    stored_roles_decide(&server).await;
}

#[tokio::test]
async fn stored_roles_decide_over_postgres_and_do_not_help_the_writer() {
    let Ok(url) = std::env::var("STRIG_PG_URL") else { return };
    let url = fresh_database(&url, "serverd_roles").await;
    let store = PG_STORE.replace("[store]\n", USE_ROLES);
    let envs = [("STRIG_DATABASE_URL", url.clone())];
    let server = start_with("roles-pg", ROLES_POLICY, &store, &envs);
    stored_roles_decide(&server).await;
    let mut own = grant("own");
    own["subject"] = json!({"kind": "role", "id": "maker"});
    assert_eq!(post_grant(&server, &own).await, 200);

    // The write key acts as `user:w`. Its roles are stored by hand, as nobody assigns their own.
    let (client, connection) = tokio_postgres::connect(&url, tokio_postgres::NoTls).await.unwrap();
    tokio::spawn(connection);
    for role in ["viewer", "maker"] {
        strig_postgres::PgTables::default()
            .assign_role(&client, &strig::Subject::user("w"), &strig::RoleAssignment::new(role))
            .await
            .unwrap();
    }
    own["id"] = json!("own-2");
    assert_eq!(
        post_grant(&server, &own).await,
        422,
        "a grant of a role the writer holds"
    );
    own["subject"]["id"] = json!("checker");
    assert_eq!(post_grant(&server, &own).await, 200);

    let needs_view = format!(
        "{ROLES_POLICY}\ninvariant require_permission {{\n  permission = project.view\n  resource = project:p1\n}}\n"
    );
    let server = start_with("roles-pg-help", &needs_view, &store, &envs);
    wait_ready(&server).await;
    assert_eq!(view_as(&server, "w", &[]).await, "allow", "the stored role decides");
    own["id"] = json!("own-3");
    assert_eq!(post_grant(&server, &own).await, 422, "and does not help the writer");
}
