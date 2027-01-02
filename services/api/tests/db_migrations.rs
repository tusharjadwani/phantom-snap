use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use http_body_util::BodyExt;
use phantom_snap_api::build_router_with_db;
use phantom_snap_api::db::connect_and_migrate;
use shared_proto::ReadinessResponse;
use sqlx::types::Uuid;
use sqlx::PgPool;
use std::collections::HashSet;
use std::env;
use std::time::{SystemTime, UNIX_EPOCH};
use tower::ServiceExt;

const TRUSTED_ORIGIN: &str = "https://phantom-snap.pages.dev";

const EXPECTED_TABLES: [&str; 14] = [
    "users",
    "passkey_credentials",
    "devices",
    "sessions",
    "key_packages",
    "friendships",
    "mls_groups",
    "mls_group_members",
    "mls_messages",
    "snap_blobs",
    "push_subscriptions",
    "key_transparency_log",
    "abuse_reports",
    "user_vault_slots",
];

const EXPECTED_INDEXES: [&str; 8] = [
    "idx_key_packages_device_unconsumed",
    "idx_mls_messages_group_epoch",
    "idx_mls_messages_expires_at",
    "idx_snap_blobs_recipient_unviewed",
    "idx_sessions_expires_at",
    "idx_friendships_addressee_status",
    "idx_user_vault_slots_one_pin",
    "idx_user_vault_slots_unique_cred",
];

fn database_url_or_fail_in_ci() -> Option<String> {
    match env::var("DATABASE_URL") {
        Ok(url) if !url.trim().is_empty() => Some(url.trim().to_string()),
        _ => {
            if env::var("CI").is_ok() {
                panic!("DATABASE_URL must be set when running in CI");
            }
            eprintln!("DATABASE_URL is not set; skipping Postgres integration test outside CI");
            None
        }
    }
}

fn unique_test_id() -> u128 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock after epoch")
        .as_nanos();
    nanos ^ (u128::from(std::process::id()) << 96)
}

fn test_uuid(seed: u128, salt: u128) -> Uuid {
    Uuid::from_u128(seed.wrapping_add(salt.wrapping_mul(0x9e37_79b9_7f4a_7c15)))
}

fn assert_pg_code(err: sqlx::Error, expected_code: &str, context: &str) {
    match err {
        sqlx::Error::Database(db_err) => {
            assert_eq!(
                db_err.code().as_deref(),
                Some(expected_code),
                "{context}: unexpected SQLSTATE code: {db_err}"
            );
        }
        other => panic!("{context}: expected database error {expected_code}, got {other:?}"),
    }
}

async fn insert_user(pool: &PgPool, id: Uuid, username: &str) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO users (id, username) VALUES ($1, $2)")
        .bind(id)
        .bind(username)
        .execute(pool)
        .await?;
    Ok(())
}

async fn cleanup_users(pool: &PgPool, ids: &[Uuid]) {
    sqlx::query("DELETE FROM users WHERE id = ANY($1)")
        .bind(ids)
        .execute(pool)
        .await
        .expect("cleanup test users");
}

#[tokio::test]
async fn migrations_are_idempotent_and_create_all_tables_and_indexes() {
    let Some(database_url) = database_url_or_fail_in_ci() else {
        return;
    };

    let first_pool = connect_and_migrate(&database_url)
        .await
        .expect("first connect_and_migrate");
    first_pool.close().await;

    let pool = connect_and_migrate(&database_url)
        .await
        .expect("second connect_and_migrate should be idempotent");

    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT table_name::TEXT FROM information_schema.tables WHERE table_schema = 'public'",
    )
    .fetch_all(&pool)
    .await
    .expect("query information_schema.tables");
    let table_set: HashSet<String> = tables.into_iter().collect();

    for expected in EXPECTED_TABLES {
        assert!(
            table_set.contains(expected),
            "missing expected table '{expected}' in public schema"
        );
    }

    let indexes: Vec<String> =
        sqlx::query_scalar("SELECT indexname::TEXT FROM pg_indexes WHERE schemaname = 'public'")
            .fetch_all(&pool)
            .await
            .expect("query pg_indexes");
    let index_set: HashSet<String> = indexes.into_iter().collect();

    for expected in EXPECTED_INDEXES {
        assert!(
            index_set.contains(expected),
            "missing expected index '{expected}' in public schema"
        );
    }

    pool.close().await;
}

#[tokio::test]
async fn schema_enforces_security_and_integrity_constraints() {
    let Some(database_url) = database_url_or_fail_in_ci() else {
        return;
    };

    let pool = connect_and_migrate(&database_url)
        .await
        .expect("connect_and_migrate");

    let seed = unique_test_id();
    let alice_id = test_uuid(seed, 1);
    let alice_dup_id = test_uuid(seed, 2);
    let bob_id = test_uuid(seed, 3);
    let group_id = test_uuid(seed, 4);
    let bad_group_type_id = test_uuid(seed, 5);
    let bad_epoch_group_id = test_uuid(seed, 6);
    let blob_zero_id = test_uuid(seed, 7);
    let blob_negative_id = test_uuid(seed, 8);
    let blob_oversize_id = test_uuid(seed, 9);

    let alice_name = format!("Alice_{seed}");
    let alice_lower = format!("alice_{seed}");
    let bob_name = format!("Bob_{seed}");

    // Case-insensitive unique username via CITEXT.
    insert_user(&pool, alice_id, &alice_name)
        .await
        .expect("insert Alice");
    let dup_err = insert_user(&pool, alice_dup_id, &alice_lower)
        .await
        .expect_err("duplicate case-insensitive username must fail");
    assert_pg_code(dup_err, "23505", "CITEXT unique username");

    insert_user(&pool, bob_id, &bob_name)
        .await
        .expect("insert Bob");

    // Self-friendship check constraint.
    let self_friend_err = sqlx::query(
        "INSERT INTO friendships (requester_id, addressee_id, status) VALUES ($1, $1, 'pending')",
    )
    .bind(alice_id)
    .execute(&pool)
    .await
    .expect_err("self-friendship must fail");
    assert_pg_code(self_friend_err, "23514", "self-friendship check");

    // Invalid mls_groups.group_type check constraint.
    let bad_type_err =
        sqlx::query("INSERT INTO mls_groups (id, group_type, created_by) VALUES ($1, $2, $3)")
            .bind(bad_group_type_id)
            .bind("invalid_type")
            .bind(alice_id)
            .execute(&pool)
            .await
            .expect_err("invalid group_type must fail");
    assert_pg_code(bad_type_err, "23514", "mls_groups.group_type check");

    // Negative mls_groups.epoch check constraint.
    let bad_epoch_err = sqlx::query(
        "INSERT INTO mls_groups (id, group_type, epoch, created_by) VALUES ($1, 'dm', -1, $2)",
    )
    .bind(bad_epoch_group_id)
    .bind(alice_id)
    .execute(&pool)
    .await
    .expect_err("negative epoch must fail");
    assert_pg_code(bad_epoch_err, "23514", "mls_groups.epoch >= 0 check");

    // Atomic epoch compare-and-increment.
    sqlx::query(
        "INSERT INTO mls_groups (id, group_type, epoch, created_by) VALUES ($1, 'dm', 0, $2)",
    )
    .bind(group_id)
    .bind(alice_id)
    .execute(&pool)
    .await
    .expect("insert valid mls_group");

    let matched =
        sqlx::query("UPDATE mls_groups SET epoch = epoch + 1 WHERE id = $1 AND epoch = $2")
            .bind(group_id)
            .bind(0_i64)
            .execute(&pool)
            .await
            .expect("advance epoch from 0 to 1");
    assert_eq!(matched.rows_affected(), 1);

    let stale = sqlx::query("UPDATE mls_groups SET epoch = epoch + 1 WHERE id = $1 AND epoch = $2")
        .bind(group_id)
        .bind(0_i64)
        .execute(&pool)
        .await
        .expect("stale epoch update executes cleanly");
    assert_eq!(stale.rows_affected(), 0);

    let current_epoch: i64 = sqlx::query_scalar("SELECT epoch FROM mls_groups WHERE id = $1")
        .bind(group_id)
        .fetch_one(&pool)
        .await
        .expect("fetch current epoch");
    assert_eq!(current_epoch, 1);

    // snap_blobs.size_bytes bounds check constraints.
    for (blob_id, size_bytes, label) in [
        (blob_zero_id, 0_i32, "zero size_bytes"),
        (blob_negative_id, -1_i32, "negative size_bytes"),
        (blob_oversize_id, 52_428_801_i32, "oversize size_bytes"),
    ] {
        let object_key = format!("test/{blob_id}");
        let err = sqlx::query(
            "INSERT INTO snap_blobs (blob_id, sender_id, recipient_id, object_key, size_bytes, expires_at) \
             VALUES ($1, $2, $3, $4, $5, NOW() + INTERVAL '1 day')",
        )
        .bind(blob_id)
        .bind(alice_id)
        .bind(bob_id)
        .bind(object_key)
        .bind(size_bytes)
        .execute(&pool)
        .await
        .expect_err("invalid snap_blobs.size_bytes must fail");
        assert_pg_code(err, "23514", label);
    }

    cleanup_users(&pool, &[alice_id, bob_id]).await;
    pool.close().await;
}

#[tokio::test]
async fn readyz_reflects_database_state() {
    let Some(database_url) = database_url_or_fail_in_ci() else {
        return;
    };

    let pool = connect_and_migrate(&database_url)
        .await
        .expect("connect_and_migrate");

    let app_connected =
        build_router_with_db(TRUSTED_ORIGIN, Some(pool.clone())).expect("build connected router");
    let ok_response = app_connected
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/readyz")
                .body(Body::empty())
                .expect("build readyz request"),
        )
        .await
        .expect("send readyz request");

    assert_eq!(ok_response.status(), StatusCode::OK);
    let ok_body = ok_response
        .into_body()
        .collect()
        .await
        .expect("collect ok body")
        .to_bytes();
    let ok_payload: ReadinessResponse =
        serde_json::from_slice(&ok_body).expect("parse ok ReadinessResponse");
    assert_eq!(
        ok_payload,
        ReadinessResponse {
            status: "ok".to_string(),
            service: "phantom-snap-api".to_string(),
            database: "connected".to_string(),
        }
    );

    let app_disconnected =
        build_router_with_db(TRUSTED_ORIGIN, None).expect("build disconnected router");
    let unavailable_response = app_disconnected
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/readyz")
                .body(Body::empty())
                .expect("build disconnected readyz request"),
        )
        .await
        .expect("send disconnected readyz request");

    assert_eq!(
        unavailable_response.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    let unavailable_body = unavailable_response
        .into_body()
        .collect()
        .await
        .expect("collect unavailable body")
        .to_bytes();
    let unavailable_payload: ReadinessResponse =
        serde_json::from_slice(&unavailable_body).expect("parse unavailable ReadinessResponse");
    assert_eq!(
        unavailable_payload,
        ReadinessResponse {
            status: "degraded".to_string(),
            service: "phantom-snap-api".to_string(),
            database: "unavailable".to_string(),
        }
    );

    pool.close().await;
}
