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
    let dir = std::env::temp_dir().join(format!("strig-serverd-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("policy.strig"), policy).unwrap();
    let port = free_port();
    let config = format!(
        "[server]\nlisten = \"127.0.0.1:{port}\"\nshutdown_grace_secs = 2\n\
         [policy]\nfile = \"{dir}/policy.strig\"\n\
         [reload]\nwatch_secs = 1\n\
         [write]\nenabled = true\n\
         [audit]\npath = \"{dir}/audit.jsonl\"\n\
         [auth]\ndecide = \"api_key\"\nwrite = \"api_key\"\nmetrics = \"api_key\"\n\
         [[auth.keys]]\nid = \"d\"\nsecret_env = \"TEST_DECIDE_KEY\"\nscopes = [\"decide\", \"metrics\"]\n\
         [[auth.keys]]\nid = \"w\"\nsecret_env = \"TEST_WRITE_KEY\"\nscopes = [\"write\"]\n{extra}",
        dir = dir.display()
    );
    let file = dir.join("strig.toml");
    std::fs::write(&file, config).unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_strig-server"));
    command
        .arg("--config")
        .arg(&file)
        .env("TEST_DECIDE_KEY", DECIDE_KEY)
        .env("TEST_WRITE_KEY", WRITE_KEY)
        .env("STRIG_LOG_LEVEL", "warn")
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    for (k, v) in envs {
        command.env(k, v);
    }
    Server {
        child: command.spawn().unwrap(),
        base: format!("http://127.0.0.1:{port}"),
        dir,
    }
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
