//! Sizing benchmark for `PgStore`: memory, load time, `check` and `list` latency, and what a change
//! costs, against a real Postgres, for `N` grants and `N` tuples.
//!
//! ```text
//! STRIG_PG_URL=postgres://postgres:pw@127.0.0.1:5432/postgres \
//!   cargo run --release -p strig-postgres --example scale -- 1000000
//! ```
//!
//! The data is generated inside the database with `generate_series` and arithmetic on the row number,
//! so a run with the same `N` reads the same rows. The schema (`strig_scale`) is dropped when the run
//! ends. The report is one JSON object on standard output; progress goes to standard error.

use std::time::{Duration, Instant};

use strig::{
    Anchor, Catalog, Context, Engine, GrantIndex, ObjectRef, PermissionDef, QueryContext, Request, Resource, Subject,
    Tuple, TupleIndex, TupleStore,
};
use strig_postgres::{Applied, PgStore, PgTables, connect, migrate_with};
use strig_sync::Change;

const SCHEMA: &str = "strig_scale";
const BATCH: u64 = 1_000_000;
const PERMISSIONS: u64 = 8;
const ROLES: u64 = 1000;
const OBJECT_FAN: u64 = 5;
const USERS: u64 = 100_000;
const GROUPS: u64 = 5_000;

fn status_kb(field: &str) -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .unwrap_or_default()
        .lines()
        .find_map(|line| line.strip_prefix(field)?.trim().strip_suffix("kB")?.trim().parse().ok())
        .unwrap_or(0)
}

fn mb(kb: u64) -> f64 {
    kb as f64 / 1024.0
}

fn ms(duration: Duration) -> f64 {
    (duration.as_secs_f64() * 1e6).round() / 1e3
}

fn percentile(samples: &mut [Duration], p: f64) -> f64 {
    samples.sort();
    ms(samples[((samples.len() - 1) as f64 * p) as usize])
}

fn latency(mut samples: Vec<Duration>) -> serde_json::Value {
    serde_json::json!({
        "p50_ms": percentile(&mut samples, 0.50),
        "p99_ms": percentile(&mut samples, 0.99),
        "samples": samples.len(),
    })
}

fn time<T>(count: usize, mut work: impl FnMut(usize) -> T) -> Vec<Duration> {
    (0..count)
        .map(|n| {
            let started = Instant::now();
            std::hint::black_box(work(n));
            started.elapsed()
        })
        .collect()
}

fn engine() -> Engine {
    let mut catalog = Catalog::builder().target_kinds(["project"]).broad_target("org");
    for n in 0..PERMISSIONS {
        catalog = catalog.permission(PermissionDef::new(format!("project.p{n}")).targets(["project"]));
    }
    Engine::builder(catalog.build().unwrap()).build().unwrap()
}

async fn generate_grants(client: &tokio_postgres::Client, count: u64) -> Duration {
    let started = Instant::now();
    let table = format!("\"{SCHEMA}\".\"scale_grants\"");
    let mut from = 0;
    while from < count {
        let to = (from + BATCH).min(count) - 1;
        client
            .batch_execute(&format!(
                "INSERT INTO {table} (id, permission, subject_kind, subject_value, target_kind, effect, data) \
                 SELECT id, perm, 'role', role, 'project', effect, \
                   jsonb_build_object('id', id, 'subject', jsonb_build_object('kind', 'role', 'id', role), \
                     'permission', perm, 'target', jsonb_build_object('kind', 'project'), 'effect', effect) \
                 FROM (SELECT 'g' || lpad(n::text, 10, '0') AS id, \
                              'project.p' || (n % {PERMISSIONS}) AS perm, \
                              'role' || (n % {ROLES}) AS role, \
                              CASE WHEN n % 50 = 0 THEN 'deny' ELSE 'allow' END AS effect \
                       FROM generate_series({from}::bigint, {to}::bigint) AS n) rows"
            ))
            .await
            .unwrap();
        from = to + 1;
    }
    started.elapsed()
}

async fn generate_tuples(client: &tokio_postgres::Client, count: u64) -> Duration {
    let started = Instant::now();
    let table = format!("\"{SCHEMA}\".\"scale_tuples\"");
    let mut from = 0;
    while from < count {
        let to = (from + BATCH).min(count) - 1;
        client
            .batch_execute(&format!(
                "INSERT INTO {table} (object_kind, object_id, relation, subject_kind, subject_id, subject_relation) \
                 SELECT 'doc', 'd' || (n / {OBJECT_FAN}), 'r' || (n % {OBJECT_FAN}), \
                        CASE WHEN n % 10 = 0 THEN 'group' ELSE 'user' END, \
                        CASE WHEN n % 10 = 0 THEN 'g' || (n % {GROUPS}) ELSE 'u' || ((n * 7919) % {USERS}) END, \
                        CASE WHEN n % 10 = 0 THEN 'member' ELSE '' END \
                 FROM generate_series({from}::bigint, {to}::bigint) AS n \
                 ON CONFLICT DO NOTHING"
            ))
            .await
            .unwrap();
        from = to + 1;
    }
    started.elapsed()
}

#[tokio::main(flavor = "multi_thread")]
async fn main() {
    let count: u64 = std::env::args()
        .nth(1)
        .and_then(|arg| arg.parse().ok())
        .expect("usage: scale <rows>");
    let url = std::env::var("STRIG_PG_URL").expect("STRIG_PG_URL");
    let client = connect(&url).await.unwrap();
    client
        .batch_execute(&format!("DROP SCHEMA IF EXISTS \"{SCHEMA}\" CASCADE"))
        .await
        .unwrap();
    // One pair of tables for both kinds of row: the store is measured whole, and the grant and tuple
    // shares are told apart by loading each table alone first.
    let tables = PgTables::new("scale_grants", "scale_tuples")
        .unwrap()
        .in_schema(SCHEMA)
        .unwrap();
    migrate_with(&client, &tables).await.unwrap();

    eprintln!("generating {count} grants and {count} tuples");
    let grants_generated = generate_grants(&client, count).await;
    let tuples_generated = generate_tuples(&client, count).await;
    client.batch_execute("ANALYZE").await.unwrap();
    let size = |table: &str| {
        let client = &client;
        let sql = format!("SELECT pg_total_relation_size('\"{SCHEMA}\".\"{table}\"')");
        async move { client.query_one(&sql, &[]).await.unwrap().get::<_, i64>(0) }
    };
    let (grants_bytes, tuples_bytes) = (size("scale_grants").await, size("scale_tuples").await);
    let tuple_rows: i64 = client
        .query_one(&format!("SELECT count(*) FROM \"{SCHEMA}\".scale_tuples"), &[])
        .await
        .unwrap()
        .get(0);

    // Grants alone, then tuples alone, for the bytes of each; then the whole store. The empty pair
    // stands in for the table that is left out of each of the first two loads.
    let empty = PgTables::new("scale_empty_g", "scale_empty_t")
        .unwrap()
        .in_schema(SCHEMA)
        .unwrap();
    client.batch_execute(&empty.schema_sql()).await.unwrap();
    let grants_only = PgTables::new("scale_grants", "scale_empty_t")
        .unwrap()
        .in_schema(SCHEMA)
        .unwrap();
    let tuples_only = PgTables::new("scale_empty_g", "scale_tuples")
        .unwrap()
        .in_schema(SCHEMA)
        .unwrap();

    let rss_start = status_kb("VmRSS:");
    eprintln!("loading grants");
    let started = Instant::now();
    let only_grants = PgStore::load(&client, grants_only).await.unwrap();
    let grants_load = started.elapsed();
    let rss_grants = status_kb("VmRSS:");
    let peak_grants = status_kb("VmHWM:");
    drop(only_grants);

    eprintln!("loading tuples");
    let before_tuples = status_kb("VmRSS:");
    let started = Instant::now();
    let only_tuples = PgStore::load(&client, tuples_only).await.unwrap();
    let tuples_load = started.elapsed();
    let rss_tuples = status_kb("VmRSS:");
    let peak_tuples = status_kb("VmHWM:");
    drop(only_tuples);

    eprintln!("loading both");
    let before_both = status_kb("VmRSS:");
    let started = Instant::now();
    let store = PgStore::load(&client, tables.clone()).await.unwrap();
    let load = started.elapsed();
    let rss_both = status_kb("VmRSS:");
    let peak_both = status_kb("VmHWM:");

    eprintln!("deciding");
    let (engine, grants, tuples) = (engine(), store.grants(), store.tuples());
    let subject = Subject::user("u1").with_role("role7");
    let resource = Resource::new("project", "p1").within("org", "o1");
    let rounds = if count >= 1_000_000 { 30 } else { 200 };
    let check = time(rounds, |n| {
        let permission = format!("project.p{}", n as u64 % PERMISSIONS);
        engine.check(
            &Context::new(&grants).with_tuples(&tuples),
            &Request::new(&subject, &permission, &resource),
        )
    });
    let list = time(rounds, |n| {
        let permission = format!("project.p{}", n as u64 % PERMISSIONS);
        engine.list(
            &QueryContext::new(&grants).with_tuples(&tuples),
            &subject,
            &permission,
            "project",
        )
    });
    let visit = time(10_000, |n| {
        let object = ObjectRef::new("doc", format!("d{}", (n as u64 * 31) % (count / OBJECT_FAN).max(1)));
        let mut found = 0;
        tuples.visit(&object, "r1", &mut |_| found += 1);
        found
    });
    let objects = time(5, |_| {
        let mut found = 0;
        tuples.visit_objects("doc", &mut |_| found += 1);
        found
    });
    let by_permission = time(rounds, |n| {
        let permission = format!("project.p{}", n as u64 % PERMISSIONS);
        let mut found = 0;
        grants.visit_by_permission(&[permission.as_str()], &mut |_| found += 1);
        found
    });

    eprintln!("reloading");
    let reloads = time(3, |_| futures_block(store.reload(&client)).unwrap());
    let peak_reload = status_kb("VmHWM:");

    eprintln!("applying changes");
    let rounds = 200;
    let mut grant_deltas = Vec::new();
    let mut tuple_deltas = Vec::new();
    for n in 0..rounds as u64 {
        // A new grant and a new tuple, each announced by a notice that names it.
        let id = format!("z{n:010}");
        client
            .batch_execute(&format!(
                "INSERT INTO \"{SCHEMA}\".scale_grants (id, permission, subject_kind, subject_value, target_kind, \
                 effect, data) VALUES ('{id}', 'project.p1', 'role', 'role1', 'project', 'allow', \
                 jsonb_build_object('id', '{id}', 'subject', jsonb_build_object('kind', 'role', 'id', 'role1'), \
                 'permission', 'project.p1', 'target', jsonb_build_object('kind', 'project'), 'effect', 'allow'))"
            ))
            .await
            .unwrap();
        let started = Instant::now();
        let applied = store
            .apply_change(&client, &Change::grants(Anchor::global()).with_id(id))
            .await
            .unwrap();
        grant_deltas.push(started.elapsed());
        assert_eq!(applied, Applied::Delta);

        let tuple = Tuple::new(
            ObjectRef::new("doc", format!("d{}", n * 7)),
            "r9",
            ObjectRef::new("user", format!("new{n}")),
        );
        tables.put_tuple(&client, &tuple).await.unwrap();
        let started = Instant::now();
        let applied = store.apply_change(&client, &Change::for_tuple(&tuple)).await.unwrap();
        tuple_deltas.push(started.elapsed());
        assert_eq!(applied, Applied::Delta);
    }
    let rss_end = status_kb("VmRSS:");

    let report = serde_json::json!({
        "rows_each": count,
        "tuple_rows": tuple_rows,
        "database": {
            "grants_table_mb": grants_bytes as f64 / 1048576.0,
            "tuples_table_mb": tuples_bytes as f64 / 1048576.0,
            "generate_grants_s": grants_generated.as_secs_f64(),
            "generate_tuples_s": tuples_generated.as_secs_f64(),
        },
        "memory": {
            "baseline_rss_mb": mb(rss_start),
            "grants_mb": mb(rss_grants.saturating_sub(rss_start)),
            "bytes_per_grant": rss_grants.saturating_sub(rss_start) as f64 * 1024.0 / count as f64,
            "grants_peak_during_load_mb": mb(peak_grants.saturating_sub(rss_start)),
            "tuples_mb": mb(rss_tuples.saturating_sub(before_tuples)),
            "bytes_per_tuple": rss_tuples.saturating_sub(before_tuples) as f64 * 1024.0 / tuple_rows as f64,
            "tuples_peak_during_load_mb": mb(peak_tuples.saturating_sub(before_tuples)),
            "both_mb": mb(rss_both.saturating_sub(before_both)),
            "both_peak_during_load_mb": mb(peak_both.saturating_sub(before_both)),
            "peak_rss_mb_after_reloads": mb(peak_reload),
            "rss_mb_after_changes": mb(rss_end),
        },
        "load": {
            "grants_s": grants_load.as_secs_f64(),
            "tuples_s": tuples_load.as_secs_f64(),
            "both_s": load.as_secs_f64(),
        },
        "latency": {
            "check": latency(check),
            "list": latency(list),
            "tuple_visit": latency(visit),
            "visit_objects": latency(objects),
            "visit_by_permission": latency(by_permission),
        },
        "reload_full": latency(reloads),
        "apply_grant_delta": latency(grant_deltas),
        "apply_tuple_delta": latency(tuple_deltas),
    });
    println!("{}", serde_json::to_string_pretty(&report).unwrap());

    client
        .batch_execute(&format!("DROP SCHEMA IF EXISTS \"{SCHEMA}\" CASCADE"))
        .await
        .unwrap();
}

/// Runs a future to completion from inside the timing closure.
fn futures_block<F: std::future::Future>(future: F) -> F::Output {
    tokio::task::block_in_place(|| tokio::runtime::Handle::current().block_on(future))
}
