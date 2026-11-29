//! Needs a Postgres in `STRIG_PG_URL`; without the variable every test skips. Each test works in a
//! schema of its own.
//!
//! The snapshot a store reaches by applying notices one at a time must be the snapshot a fresh load
//! reads, and an apply that fails must leave the snapshot as it was.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU32, Ordering};

use strig::{
    Anchor, Grant, GrantSource, ObjectRef, Resource, Revision, Subject, SubjectMatcher, TargetSelector, Tuple,
    TupleIndex, TupleStore,
};
use strig_postgres::{Applied, PgStore, PgTables, connect, migrate_with};
use strig_sync::Change;
use tokio_postgres::Client;

static COUNTER: AtomicU32 = AtomicU32::new(0);

struct Db {
    url: String,
    tables: PgTables,
    client: Client,
    schema: String,
}

impl Db {
    async fn new() -> Option<Self> {
        let Ok(url) = std::env::var("STRIG_PG_URL") else {
            eprintln!("STRIG_PG_URL absent: test skipped");
            return None;
        };
        let schema = format!(
            "strig_d{}_{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        );
        let tables = PgTables::default().in_schema(&schema).unwrap();
        let client = connect(&url).await.unwrap();
        migrate_with(&client, &tables).await.unwrap();
        Some(Self {
            url,
            tables,
            client,
            schema,
        })
    }

    async fn drop_schema(self) {
        self.client
            .batch_execute(&format!("DROP SCHEMA \"{}\" CASCADE", self.schema))
            .await
            .unwrap();
    }
}

/// A small deterministic generator, so a failure replays.
struct Lcg(u64);

impl Lcg {
    fn next(&mut self, below: u64) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (self.0 >> 33) % below
    }
}

fn grant(n: u64, permission: &str) -> Grant {
    Grant::allow(
        format!("g{n:03}"),
        SubjectMatcher::role("member"),
        permission,
        TargetSelector::kind("project"),
    )
}

fn tuple(object: u64, relation: u64, subject: u64, userset: bool) -> Tuple {
    let object = ObjectRef::new("doc", format!("d{object}"));
    let relation = format!("r{relation}");
    if userset {
        Tuple::userset(
            object,
            relation,
            ObjectRef::new("group", format!("g{subject}")),
            "member",
        )
    } else {
        Tuple::new(object, relation, ObjectRef::new("user", format!("u{subject}")))
    }
}

/// Everything a snapshot answers, in a form two snapshots can be compared by.
fn picture(store: &PgStore) -> (Vec<String>, BTreeSet<String>, BTreeSet<String>) {
    let mut grants = Vec::new();
    store
        .grants()
        .visit(&Subject::user("x"), &Resource::new("project", "p"), &mut |grant| {
            grants.push(serde_json::to_string(grant).unwrap());
        });
    let tuples = store.tuples();
    let mut objects = BTreeSet::new();
    tuples.visit_objects("doc", &mut |object| {
        objects.insert(object.to_string());
    });
    let mut written = BTreeSet::new();
    for object in &objects {
        let (kind, id) = object.split_once(':').unwrap();
        let object = ObjectRef::new(kind, id);
        tuples.visit_subjects(&object, &mut |relation, subject| {
            written.insert(format!("{object}#{relation}@{subject}"));
            let mut seen = Vec::new();
            tuples.visit(&object, relation, &mut |subject| seen.push(subject.to_string()));
            assert!(seen.contains(&subject.to_string()), "the two indexes disagree");
        });
    }
    (grants, objects, written)
}

#[tokio::test]
async fn applying_random_deltas_equals_reloading_from_scratch() {
    let Some(db) = Db::new().await else { return };
    let followed = PgStore::load(&db.client, db.tables.clone()).await.unwrap();
    let mut random = Lcg(7);
    let permissions = ["project.view", "project.edit"];
    let mut deltas = 0;
    for step in 0..600 {
        let applied = match random.next(4) {
            0 => {
                let grant = grant(random.next(40), permissions[random.next(2) as usize]);
                db.tables.put_grant(&db.client, &grant).await.unwrap();
                Change::grants(Anchor::global()).with_id(grant.id)
            }
            1 => {
                let id = format!("g{:03}", random.next(40));
                db.tables.delete_grant(&db.client, &id).await.unwrap();
                Change::grants(Anchor::global()).with_id(id)
            }
            2 => {
                let tuple = tuple(random.next(15), random.next(3), random.next(6), random.next(3) == 0);
                db.tables.put_tuple(&db.client, &tuple).await.unwrap();
                Change::for_tuple(&tuple)
            }
            _ => {
                let tuple = tuple(random.next(15), random.next(3), random.next(6), random.next(3) == 0);
                db.tables.delete_tuple(&db.client, &tuple).await.unwrap();
                Change::for_tuple(&tuple)
            }
        };
        let outcome = followed.apply_change(&db.client, &applied).await.unwrap();
        assert_eq!(outcome, Applied::Delta);
        deltas += 1;
        if step % 100 == 99 {
            let fresh = PgStore::load(&db.client, db.tables.clone()).await.unwrap();
            assert_eq!(picture(&followed), picture(&fresh), "diverged at step {step}");
        }
    }
    let fresh = PgStore::load(&db.client, db.tables.clone()).await.unwrap();
    assert_eq!(picture(&followed), picture(&fresh));
    assert_eq!(deltas, 600);
    assert!(!followed.is_stale());
    db.drop_schema().await;
}

#[tokio::test]
async fn a_notice_applies_the_state_of_the_table_now_so_an_old_one_cannot_bring_back_old_data() {
    let Some(db) = Db::new().await else { return };
    let store = PgStore::load(&db.client, db.tables.clone()).await.unwrap();
    let first = grant(1, "project.view");
    db.tables.put_grant(&db.client, &first).await.unwrap();
    let old_notice = Change::grants(Anchor::global())
        .with_id("g001")
        .with_revision(Revision::new("t", 5));
    // The grant is replaced and then removed before the first notice is read.
    db.tables
        .put_grant(&db.client, &grant(1, "project.edit"))
        .await
        .unwrap();
    db.tables.delete_grant(&db.client, "g001").await.unwrap();
    assert_eq!(
        store.apply_change(&db.client, &old_notice).await.unwrap(),
        Applied::Delta
    );
    assert_eq!(picture(&store).0.len(), 0);
    // Nothing named in the notice is in the table: a removal for a grant the store never held.
    store
        .apply_change(&db.client, &Change::grants(Anchor::global()).with_id("never"))
        .await
        .unwrap();
    assert_eq!(picture(&store).0.len(), 0);

    // The revision only moves forward, whatever order the notices arrive in.
    assert_eq!(store.revision(), Some(Revision::new("t", 5)));
    store
        .apply_change(&db.client, &old_notice.clone().with_revision(Revision::new("t", 3)))
        .await
        .unwrap();
    assert_eq!(store.revision(), Some(Revision::new("t", 5)));
    store
        .apply_change(&db.client, &old_notice.with_revision(Revision::new("t", 9)))
        .await
        .unwrap();
    assert_eq!(store.revision(), Some(Revision::new("t", 9)));
    db.drop_schema().await;
}

#[tokio::test]
async fn a_notice_that_names_nothing_reloads_and_other_kinds_change_nothing() {
    let Some(db) = Db::new().await else { return };
    let store = PgStore::load(&db.client, db.tables.clone()).await.unwrap();
    db.tables
        .put_grant(&db.client, &grant(1, "project.view"))
        .await
        .unwrap();
    db.tables.put_tuple(&db.client, &tuple(1, 1, 1, false)).await.unwrap();
    assert_eq!(picture(&store).0.len(), 0);

    assert_eq!(
        store
            .apply_change(&db.client, &Change::roles("u", Anchor::global()))
            .await
            .unwrap(),
        Applied::Ignored
    );
    assert_eq!(picture(&store).0.len(), 0);
    // An id that is not a tuple falls back to the full reload instead of guessing.
    let broken = Change::tuples(Anchor::global()).with_id("not a tuple");
    assert_eq!(
        store.apply_change(&db.client, &broken).await.unwrap(),
        Applied::Reloaded
    );
    assert_eq!(picture(&store).2.len(), 1);
    assert_eq!(
        store
            .apply_change(&db.client, &Change::grants(Anchor::global()))
            .await
            .unwrap(),
        Applied::Reloaded
    );
    assert_eq!(picture(&store).0.len(), 1);
    db.tables
        .put_grant(&db.client, &grant(2, "project.edit"))
        .await
        .unwrap();
    assert_eq!(
        store.apply_change(&db.client, &Change::resync()).await.unwrap(),
        Applied::Reloaded
    );
    assert_eq!(picture(&store).0.len(), 2);
    db.drop_schema().await;
}

#[tokio::test]
async fn an_apply_that_fails_leaves_the_snapshot_untouched_and_marks_it_stale() {
    let Some(db) = Db::new().await else { return };
    let store = PgStore::load(&db.client, db.tables.clone()).await.unwrap();
    let (kept, doomed) = (grant(1, "project.view"), grant(2, "project.edit"));
    db.tables.put_grant(&db.client, &kept).await.unwrap();
    let kept_tuple = tuple(1, 1, 1, false);
    db.tables.put_tuple(&db.client, &kept_tuple).await.unwrap();
    store.reload(&db.client).await.unwrap();
    let before = picture(&store);

    // A connection the server closed under the store: every read on it fails.
    let broken = connect(&db.url).await.unwrap();
    let pid: i32 = broken.query_one("SELECT pg_backend_pid()", &[]).await.unwrap().get(0);
    db.client
        .execute("SELECT pg_terminate_backend($1)", &[&pid])
        .await
        .unwrap();

    db.tables.put_grant(&db.client, &doomed).await.unwrap();
    db.tables.delete_tuple(&db.client, &kept_tuple).await.unwrap();
    for change in [
        Change::grants(Anchor::global()).with_id("g002"),
        Change::for_tuple(&kept_tuple),
        Change::grants(Anchor::global()),
        Change::resync(),
    ] {
        assert!(store.apply_change(&broken, &change).await.is_err());
        assert!(store.is_stale());
        assert_eq!(picture(&store), before, "a failed apply changed the snapshot");
    }
    // The next one that succeeds clears it.
    store.apply_change(&db.client, &Change::resync()).await.unwrap();
    assert!(!store.is_stale());
    assert_ne!(picture(&store), before);
    db.drop_schema().await;
}

#[tokio::test]
async fn a_delta_removes_a_grant_from_a_loaded_set() {
    let Some(db) = Db::new().await else { return };
    for n in 0..50 {
        db.tables
            .put_grant(&db.client, &grant(n, "project.view"))
            .await
            .unwrap();
    }
    let store = PgStore::load(&db.client, db.tables.clone()).await.unwrap();
    assert_eq!(store.grant_count(), 50);
    db.tables.delete_grant(&db.client, "g000").await.unwrap();
    store
        .apply_change(&db.client, &Change::grants(Anchor::global()).with_id("g000"))
        .await
        .unwrap();
    assert_eq!(store.grant_count(), 49);
    db.drop_schema().await;
}
