//! Needs a Postgres in `STRIG_PG_URL`; without the variable every test skips. Each test works in a
//! schema of its own.
//!
//! A tuple keeps its condition and expiry through the table, the full load and the delta, and the
//! last write of a tuple replaces them.

use std::sync::atomic::{AtomicU32, Ordering};

use strig::{Condition, ObjectRef, Operand, Tuple, TupleCaveat, TupleStore};
use strig_postgres::{Applied, LATEST_VERSION, PgStore, PgTables, connect, migrate_with, schema_version};
use strig_sync::Change;
use tokio_postgres::Client;

static COUNTER: AtomicU32 = AtomicU32::new(0);

struct Db {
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
            "strig_tc{}_{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        );
        let tables = PgTables::default().in_schema(&schema).unwrap();
        let client = connect(&url).await.unwrap();
        migrate_with(&client, &tables).await.unwrap();
        Some(Self { tables, client, schema })
    }

    async fn drop_schema(self) {
        self.client
            .batch_execute(&format!("DROP SCHEMA \"{}\" CASCADE", self.schema))
            .await
            .unwrap();
    }
}

fn doc() -> ObjectRef {
    ObjectRef::new("doc", "d1")
}

fn plain() -> Tuple {
    Tuple::new(doc(), "viewer", ObjectRef::new("user", "ana"))
}

fn guarded() -> Tuple {
    plain()
        .when(Condition::ge(
            Operand::attr("tuple.tier"),
            Operand::attr("resource.level"),
        ))
        .with_param("tier", 2)
        .expires_at(9_000)
}

/// What the snapshot hands the engine for `doc#viewer`.
fn held(store: &PgStore) -> Vec<Option<TupleCaveat>> {
    let mut out = Vec::new();
    store
        .tuples()
        .try_visit_guarded(&doc(), "viewer", &mut |_, caveat| out.push(caveat.cloned()))
        .unwrap();
    out
}

#[tokio::test]
async fn the_condition_and_expiry_survive_the_table_the_load_and_the_delta() {
    let Some(db) = Db::new().await else { return };
    assert_eq!(
        schema_version(&db.client, &db.tables).await.unwrap(),
        Some(LATEST_VERSION)
    );
    let store = PgStore::load(&db.client, db.tables.clone()).await.unwrap();

    db.tables.put_tuple(&db.client, &guarded()).await.unwrap();
    let stored = db.tables.all_tuples(&db.client).await.unwrap();
    assert_eq!(stored, vec![guarded()], "the table gives back what was written");

    // the delta: the notice names the tuple, the caveat comes from the table
    assert_eq!(
        store
            .apply_change(&db.client, &Change::for_tuple(&plain()))
            .await
            .unwrap(),
        Applied::Delta
    );
    assert_eq!(held(&store), vec![Some(guarded().caveat)]);

    // a fresh load reads the same
    let fresh = PgStore::load(&db.client, db.tables.clone()).await.unwrap();
    assert_eq!(held(&fresh), held(&store));
    db.drop_schema().await;
}

#[tokio::test]
async fn writing_a_tuple_again_replaces_the_caveat_in_the_table_and_in_the_snapshot() {
    let Some(db) = Db::new().await else { return };
    let store = PgStore::load(&db.client, db.tables.clone()).await.unwrap();

    db.tables.put_tuple(&db.client, &guarded()).await.unwrap();
    store
        .apply_change(&db.client, &Change::for_tuple(&plain()))
        .await
        .unwrap();

    let later = plain().expires_at(20_000);
    db.tables.put_tuple(&db.client, &later).await.unwrap();
    assert_eq!(db.tables.all_tuples(&db.client).await.unwrap(), vec![later.clone()]);
    store
        .apply_change(&db.client, &Change::for_tuple(&later))
        .await
        .unwrap();
    assert_eq!(
        held(&store),
        vec![Some(later.caveat.clone())],
        "one tuple, the new expiry"
    );

    // writing it without a caveat drops the old one: it never lingers
    db.tables.put_tuple(&db.client, &plain()).await.unwrap();
    assert_eq!(db.tables.all_tuples(&db.client).await.unwrap(), vec![plain()]);
    store
        .apply_change(&db.client, &Change::for_tuple(&plain()))
        .await
        .unwrap();
    assert_eq!(held(&store), vec![None]);

    // and a delete takes it out
    db.tables.delete_tuple(&db.client, &plain()).await.unwrap();
    store
        .apply_change(&db.client, &Change::for_tuple(&plain()))
        .await
        .unwrap();
    assert!(held(&store).is_empty());
    db.drop_schema().await;
}

#[tokio::test]
async fn a_row_whose_columns_disagree_with_the_caveat_is_refused_and_a_broken_caveat_fails_the_load() {
    let Some(db) = Db::new().await else { return };
    let table = format!("\"{}\".strig_tuples", db.schema);
    let insert = |caveat: &str, expires: &str| {
        format!(
            "INSERT INTO {table} (object_kind, object_id, relation, subject_kind, subject_id, subject_relation, \
             caveat, expires_at) VALUES ('doc','d9','viewer','user','bo','', {caveat}, {expires})"
        )
    };
    // the expiry column must say what the JSON says
    assert!(
        db.client
            .batch_execute(&insert("'{\"expiresAt\": 5}'::jsonb", "6"))
            .await
            .is_err()
    );
    assert!(
        db.client
            .batch_execute(&insert("'{\"expiresAt\": 5}'::jsonb", "NULL"))
            .await
            .is_err()
    );
    // a caveat that is not one: the load errors, it does not read the tuple as unconditional
    db.client
        .batch_execute(&insert("'\"junk\"'::jsonb", "NULL"))
        .await
        .unwrap();
    assert!(PgStore::load(&db.client, db.tables.clone()).await.is_err());
    db.drop_schema().await;
}

#[tokio::test]
async fn a_table_from_before_the_caveat_is_upgraded_and_its_tuples_stay_unconditional() {
    let Some(db) = Db::new().await else { return };
    let schema = &db.schema;
    // put the table back the way version 5 left it
    db.client
        .batch_execute(&format!(
            "ALTER TABLE \"{schema}\".strig_tuples DROP COLUMN caveat, DROP COLUMN expires_at; \
             DELETE FROM \"{schema}\".strig_migrations WHERE version = 6; \
             INSERT INTO \"{schema}\".strig_tuples VALUES ('doc','d1','viewer','user','ana','')"
        ))
        .await
        .unwrap();
    assert_eq!(migrate_with(&db.client, &db.tables).await.unwrap(), vec![6]);
    let store = PgStore::load(&db.client, db.tables.clone()).await.unwrap();
    assert_eq!(held(&store), vec![None]);
    db.tables.put_tuple(&db.client, &guarded()).await.unwrap();
    assert_eq!(db.tables.all_tuples(&db.client).await.unwrap(), vec![guarded()]);
    db.drop_schema().await;
}
