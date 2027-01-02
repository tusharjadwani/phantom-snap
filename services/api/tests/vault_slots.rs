use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use http_body_util::BodyExt;
use phantom_snap_api::auth::{create_session, AuthConfig, SESSION_COOKIE_NAME};
use phantom_snap_api::build_router_with_auth;
use phantom_snap_api::db::connect_and_migrate;
use shared_proto::{InitVaultRequest, VaultKeySlotDto, VaultSlotsResponse};
use sqlx::PgPool;
use std::env;
use std::time::{SystemTime, UNIX_EPOCH};
use tower::ServiceExt;
use uuid::Uuid;

const HTTPS_ORIGIN: &str = "https://phantom-snap.pages.dev";
const HTTPS_RP_ID: &str = "phantom-snap.pages.dev";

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

fn test_username(prefix: &str, seed: u128) -> String {
    let suffix = format!("{seed:x}");
    let take = suffix.len().min(32 - prefix.len());
    format!("{prefix}{}", &suffix[suffix.len() - take..])
}

async fn insert_user(pool: &PgPool, id: Uuid, username: &str) {
    sqlx::query("INSERT INTO users (id, username) VALUES ($1, $2)")
        .bind(id)
        .bind(username)
        .execute(pool)
        .await
        .expect("insert test user");
}

async fn insert_passkey(pool: &PgPool, user_id: Uuid, cred_id: &[u8], label: &str) {
    let passkey_json = serde_json::json!({ "secret_marker": "never_expose_passkey_json" });
    sqlx::query(
        "INSERT INTO passkey_credentials (credential_id, user_id, passkey_json, label) \
         VALUES ($1, $2, $3, $4)",
    )
    .bind(cred_id)
    .bind(user_id)
    .bind(passkey_json)
    .bind(label)
    .execute(pool)
    .await
    .expect("insert test passkey");
}

async fn cleanup_users(pool: &PgPool, ids: &[Uuid]) {
    sqlx::query("DELETE FROM users WHERE id = ANY($1)")
        .bind(ids)
        .execute(pool)
        .await
        .expect("cleanup test users");
}

fn make_pin_slot(slot_id: Uuid, byte: u8) -> VaultKeySlotDto {
    VaultKeySlotDto {
        slot_id: slot_id.to_string(),
        kdf: "pin-argon2id-wasm".to_string(),
        credential_id: None,
        salt_b64: URL_SAFE_NO_PAD.encode([byte; 16]),
        iv_b64: URL_SAFE_NO_PAD.encode([byte.wrapping_add(1); 12]),
        wrapped_key_b64: URL_SAFE_NO_PAD.encode([byte.wrapping_add(2); 48]),
        created_at: None,
    }
}

fn make_prf_slot(slot_id: Uuid, cred_id: &[u8], byte: u8) -> VaultKeySlotDto {
    VaultKeySlotDto {
        slot_id: slot_id.to_string(),
        kdf: "webauthn-prf".to_string(),
        credential_id: Some(URL_SAFE_NO_PAD.encode(cred_id)),
        salt_b64: URL_SAFE_NO_PAD.encode([byte; 16]),
        iv_b64: URL_SAFE_NO_PAD.encode([byte.wrapping_add(1); 12]),
        wrapped_key_b64: URL_SAFE_NO_PAD.encode([byte.wrapping_add(2); 48]),
        created_at: None,
    }
}

#[tokio::test]
async fn vault_slots_auth_validation_init_bind_and_cascade_delete() {
    let Some(database_url) = database_url_or_fail_in_ci() else {
        return;
    };

    let pool = connect_and_migrate(&database_url)
        .await
        .expect("connect_and_migrate");
    let auth_config = AuthConfig::new(HTTPS_RP_ID, HTTPS_ORIGIN).expect("AuthConfig");
    let app = build_router_with_auth(HTTPS_ORIGIN, Some(pool.clone()), Some(auth_config))
        .expect("build router");

    let seed = unique_test_id();
    let alice_id = Uuid::new_v4();
    let bob_id = Uuid::new_v4();
    insert_user(&pool, alice_id, &test_username("va_", seed)).await;
    insert_user(&pool, bob_id, &test_username("vb_", seed)).await;

    let alice_cred_a = format!("alice_cred_a_{seed}").into_bytes();
    let alice_cred_b = format!("alice_cred_b_{seed}").into_bytes();
    let bob_cred = format!("bob_cred_{seed}").into_bytes();
    insert_passkey(&pool, alice_id, &alice_cred_a, "Passkey A").await;
    insert_passkey(&pool, alice_id, &alice_cred_b, "Passkey B").await;
    insert_passkey(&pool, bob_id, &bob_cred, "Bob Passkey").await;

    let alice_token = create_session(&pool, alice_id)
        .await
        .expect("create alice session");
    let alice_cookie = format!("{SESSION_COOKIE_NAME}={alice_token}");

    // 1. Unauthenticated requests return 401 on all /api/v1/vault/* routes.
    for (method, uri, body) in [
        (Method::GET, "/api/v1/vault/slots", Body::empty()),
        (
            Method::POST,
            "/api/v1/vault/init",
            Body::from(
                serde_json::to_string(&InitVaultRequest {
                    slots: vec![make_pin_slot(Uuid::new_v4(), 1)],
                })
                .expect("serialize init"),
            ),
        ),
        (
            Method::POST,
            "/api/v1/vault/slots",
            Body::from(
                serde_json::to_string(&make_prf_slot(Uuid::new_v4(), &alice_cred_a, 2))
                    .expect("serialize slot"),
            ),
        ),
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(body)
                    .expect("build unauth request"),
            )
            .await
            .expect("send unauth request");
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "{uri}");
    }

    // 2. GET /slots returns configured: false before init.
    let get_before = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/vault/slots")
                .header(header::COOKIE, &alice_cookie)
                .body(Body::empty())
                .expect("build get slots before"),
        )
        .await
        .expect("send get slots before");
    assert_eq!(get_before.status(), StatusCode::OK);
    let body_before = get_before
        .into_body()
        .collect()
        .await
        .expect("collect before body")
        .to_bytes();
    let before_payload: VaultSlotsResponse =
        serde_json::from_slice(&body_before).expect("parse before response");
    assert!(!before_payload.configured);
    assert!(before_payload.slots.is_empty());

    // 3. POST /init rejects missing PIN slot (400).
    let missing_pin_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/vault/init")
                .header(header::COOKIE, &alice_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_string(&InitVaultRequest {
                        slots: vec![make_prf_slot(Uuid::new_v4(), &alice_cred_a, 5)],
                    })
                    .expect("serialize missing pin"),
                ))
                .expect("build missing pin init"),
        )
        .await
        .expect("send missing pin init");
    assert_eq!(missing_pin_resp.status(), StatusCode::BAD_REQUEST);

    // 4. POST /init rejects wrong byte lengths (400).
    let mut bad_bytes_slot = make_pin_slot(Uuid::new_v4(), 7);
    bad_bytes_slot.wrapped_key_b64 = URL_SAFE_NO_PAD.encode([7_u8; 32]);
    let bad_bytes_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/vault/init")
                .header(header::COOKIE, &alice_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_string(&InitVaultRequest {
                        slots: vec![bad_bytes_slot],
                    })
                    .expect("serialize bad bytes"),
                ))
                .expect("build bad bytes init"),
        )
        .await
        .expect("send bad bytes init");
    assert_eq!(bad_bytes_resp.status(), StatusCode::BAD_REQUEST);

    // 5. POST /init rejects foreign credential_id (400).
    let foreign_init_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/vault/init")
                .header(header::COOKIE, &alice_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_string(&InitVaultRequest {
                        slots: vec![
                            make_pin_slot(Uuid::new_v4(), 1),
                            make_prf_slot(Uuid::new_v4(), &bob_cred, 2),
                        ],
                    })
                    .expect("serialize foreign init"),
                ))
                .expect("build foreign init"),
        )
        .await
        .expect("send foreign init");
    assert_eq!(foreign_init_resp.status(), StatusCode::BAD_REQUEST);

    // 6. POST /slots before init returns 400.
    let bind_before_init = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/vault/slots")
                .header(header::COOKIE, &alice_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_string(&make_prf_slot(Uuid::new_v4(), &alice_cred_a, 9))
                        .expect("serialize bind before init"),
                ))
                .expect("build bind before init"),
        )
        .await
        .expect("send bind before init");
    assert_eq!(bind_before_init.status(), StatusCode::BAD_REQUEST);

    // 7. POST /init succeeds (201) with PIN + Passkey A PRF slot.
    let pin_slot_id = Uuid::new_v4();
    let prf_a_slot_id = Uuid::new_v4();
    let init_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/vault/init")
                .header(header::COOKIE, &alice_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_string(&InitVaultRequest {
                        slots: vec![
                            make_pin_slot(pin_slot_id, 10),
                            make_prf_slot(prf_a_slot_id, &alice_cred_a, 20),
                        ],
                    })
                    .expect("serialize valid init"),
                ))
                .expect("build valid init"),
        )
        .await
        .expect("send valid init");
    assert_eq!(init_resp.status(), StatusCode::CREATED);
    let init_body = init_resp
        .into_body()
        .collect()
        .await
        .expect("collect init body")
        .to_bytes();
    let init_payload: VaultSlotsResponse =
        serde_json::from_slice(&init_body).expect("parse init response");
    assert!(init_payload.configured);
    assert_eq!(init_payload.slots.len(), 2);

    // 8. Second POST /init returns 409 Conflict.
    let second_init = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/vault/init")
                .header(header::COOKIE, &alice_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_string(&InitVaultRequest {
                        slots: vec![make_pin_slot(Uuid::new_v4(), 30)],
                    })
                    .expect("serialize second init"),
                ))
                .expect("build second init"),
        )
        .await
        .expect("send second init");
    assert_eq!(second_init.status(), StatusCode::CONFLICT);

    // 9. POST /slots binds Passkey B (200) and rejects Bob's credential_id (400).
    let prf_b_slot_id = Uuid::new_v4();
    let bind_b_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/vault/slots")
                .header(header::COOKIE, &alice_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_string(&make_prf_slot(prf_b_slot_id, &alice_cred_b, 40))
                        .expect("serialize bind B"),
                ))
                .expect("build bind B"),
        )
        .await
        .expect("send bind B");
    assert_eq!(bind_b_resp.status(), StatusCode::OK);
    let bind_b_body = bind_b_resp
        .into_body()
        .collect()
        .await
        .expect("collect bind B body")
        .to_bytes();
    let saved_b: VaultKeySlotDto = serde_json::from_slice(&bind_b_body).expect("parse bind B");
    assert_eq!(saved_b.slot_id, prf_b_slot_id.to_string());
    assert_eq!(
        saved_b.credential_id.as_deref(),
        Some(URL_SAFE_NO_PAD.encode(&alice_cred_b).as_str())
    );

    let bind_foreign_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/vault/slots")
                .header(header::COOKIE, &alice_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_string(&make_prf_slot(Uuid::new_v4(), &bob_cred, 50))
                        .expect("serialize foreign bind"),
                ))
                .expect("build foreign bind"),
        )
        .await
        .expect("send foreign bind");
    assert_eq!(bind_foreign_resp.status(), StatusCode::BAD_REQUEST);

    // 10. Deleting Passkey A cascades deletion of its PRF slot while preserving PIN + Passkey B.
    let cred_a_b64 = URL_SAFE_NO_PAD.encode(&alice_cred_a);
    let delete_a_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/api/v1/auth/passkeys/{cred_a_b64}"))
                .header(header::COOKIE, &alice_cookie)
                .body(Body::empty())
                .expect("build delete passkey A"),
        )
        .await
        .expect("send delete passkey A");
    assert_eq!(delete_a_resp.status(), StatusCode::NO_CONTENT);

    let get_after = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/vault/slots")
                .header(header::COOKIE, &alice_cookie)
                .body(Body::empty())
                .expect("build get slots after"),
        )
        .await
        .expect("send get slots after");
    assert_eq!(get_after.status(), StatusCode::OK);
    let body_after = get_after
        .into_body()
        .collect()
        .await
        .expect("collect after body")
        .to_bytes();
    let after_payload: VaultSlotsResponse =
        serde_json::from_slice(&body_after).expect("parse after response");
    assert!(after_payload.configured);
    assert_eq!(after_payload.slots.len(), 2);
    let remaining_ids: Vec<&str> = after_payload
        .slots
        .iter()
        .map(|slot| slot.slot_id.as_str())
        .collect();
    assert!(remaining_ids.contains(&pin_slot_id.to_string().as_str()));
    assert!(remaining_ids.contains(&prf_b_slot_id.to_string().as_str()));
    assert!(!remaining_ids.contains(&prf_a_slot_id.to_string().as_str()));

    cleanup_users(&pool, &[alice_id, bob_id]).await;
    pool.close().await;
}
