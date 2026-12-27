use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use http_body_util::BodyExt;
use phantom_snap_api::auth::{create_session, AuthConfig, SESSION_COOKIE_NAME};
use phantom_snap_api::build_router_with_auth;
use phantom_snap_api::db::connect_and_migrate;
use shared_proto::{
    AuthUserResponse, DeviceLinkInspectResponse, DeviceLinkPollResponse, DeviceLinkStartResponse,
    PasskeySummary,
};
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

#[tokio::test]
async fn qr_device_linking_full_lifecycle_and_single_use_enforcement() {
    let Some(database_url) = database_url_or_fail_in_ci() else {
        return;
    };

    let pool = connect_and_migrate(&database_url)
        .await
        .expect("connect_and_migrate");
    let auth_config = AuthConfig::new(HTTPS_RP_ID, HTTPS_ORIGIN).expect("AuthConfig");
    let app = build_router_with_auth(HTTPS_ORIGIN, Some(pool.clone()), Some(auth_config))
        .expect("build auth router");

    let seed = unique_test_id();
    let user_id = Uuid::new_v4();
    let username = test_username("lnk_", seed);
    insert_user(&pool, user_id, &username).await;

    let session_token = create_session(&pool, user_id)
        .await
        .expect("create session");
    let session_cookie = format!("{SESSION_COOKIE_NAME}={session_token}");

    // 1. Start link request (unauthenticated).
    let start_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/auth/link/start")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::empty())
                .expect("build link/start"),
        )
        .await
        .expect("send link/start");
    assert_eq!(start_resp.status(), StatusCode::OK);
    let start_bytes = start_resp
        .into_body()
        .collect()
        .await
        .expect("collect link/start")
        .to_bytes();
    let start: DeviceLinkStartResponse =
        serde_json::from_slice(&start_bytes).expect("parse DeviceLinkStartResponse");
    assert_eq!(start.expires_in_secs, 90);
    assert_eq!(start.pairing_code.len(), 9);
    assert_eq!(start.pairing_code.as_bytes()[4], b'-');

    // 2. Poll before approval returns pending.
    let poll_pending_body = serde_json::json!({
        "link_id": start.link_id,
        "poll_secret": start.poll_secret,
    });
    let poll_pending_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/auth/link/poll")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(poll_pending_body.to_string()))
                .expect("build pending link/poll"),
        )
        .await
        .expect("send pending link/poll");
    assert_eq!(poll_pending_resp.status(), StatusCode::OK);
    let poll_pending_bytes = poll_pending_resp
        .into_body()
        .collect()
        .await
        .expect("collect pending poll")
        .to_bytes();
    let poll_pending: DeviceLinkPollResponse =
        serde_json::from_slice(&poll_pending_bytes).expect("parse pending poll");
    assert_eq!(poll_pending.status, "pending");
    assert!(poll_pending.user.is_none());

    // 3. Wrong approve_code and wrong poll_secret rejected with 400.
    let wrong_inspect = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/auth/link/inspect")
                .header(header::COOKIE, &session_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "link_id": start.link_id,
                        "approve_code": "wrong_code",
                    })
                    .to_string(),
                ))
                .expect("build wrong inspect"),
        )
        .await
        .expect("send wrong inspect");
    assert_eq!(wrong_inspect.status(), StatusCode::BAD_REQUEST);

    let wrong_approve = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/auth/link/approve")
                .header(header::COOKIE, &session_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "link_id": start.link_id,
                        "approve_code": "wrong_code",
                    })
                    .to_string(),
                ))
                .expect("build wrong approve"),
        )
        .await
        .expect("send wrong approve");
    assert_eq!(wrong_approve.status(), StatusCode::BAD_REQUEST);

    let wrong_poll = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/auth/link/poll")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "link_id": start.link_id,
                        "poll_secret": "wrong_secret",
                    })
                    .to_string(),
                ))
                .expect("build wrong poll"),
        )
        .await
        .expect("send wrong poll");
    assert_eq!(wrong_poll.status(), StatusCode::BAD_REQUEST);

    // 4. Inspect with valid approve_code returns matching pairing_code.
    let inspect_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/auth/link/inspect")
                .header(header::COOKIE, &session_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "link_id": start.link_id,
                        "approve_code": start.approve_code,
                    })
                    .to_string(),
                ))
                .expect("build valid inspect"),
        )
        .await
        .expect("send valid inspect");
    assert_eq!(inspect_resp.status(), StatusCode::OK);
    let inspect_bytes = inspect_resp
        .into_body()
        .collect()
        .await
        .expect("collect inspect")
        .to_bytes();
    let inspected: DeviceLinkInspectResponse =
        serde_json::from_slice(&inspect_bytes).expect("parse DeviceLinkInspectResponse");
    assert_eq!(inspected.pairing_code, start.pairing_code);

    // 5. Approve link request.
    let approve_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/auth/link/approve")
                .header(header::COOKIE, &session_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "link_id": start.link_id,
                        "approve_code": start.approve_code,
                    })
                    .to_string(),
                ))
                .expect("build valid approve"),
        )
        .await
        .expect("send valid approve");
    assert_eq!(approve_resp.status(), StatusCode::NO_CONTENT);

    // 6. Poll after approval returns approved + HttpOnly; SameSite=Strict; Secure cookie.
    let poll_ok_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/auth/link/poll")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(poll_pending_body.to_string()))
                .expect("build approved poll"),
        )
        .await
        .expect("send approved poll");
    assert_eq!(poll_ok_resp.status(), StatusCode::OK);

    let set_cookie = poll_ok_resp
        .headers()
        .get(header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .expect("Set-Cookie header on approved poll")
        .to_string();
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Strict"));
    assert!(set_cookie.contains("Secure"));
    let linked_cookie_pair = set_cookie.split(';').next().expect("cookie name=value");

    let poll_ok_bytes = poll_ok_resp
        .into_body()
        .collect()
        .await
        .expect("collect approved poll")
        .to_bytes();
    let poll_ok: DeviceLinkPollResponse =
        serde_json::from_slice(&poll_ok_bytes).expect("parse approved poll");
    assert_eq!(poll_ok.status, "approved");
    assert_eq!(
        poll_ok.user,
        Some(AuthUserResponse {
            id: user_id.to_string(),
            username: username.clone(),
            tier: "free".to_string(),
        })
    );

    // Verify issued cookie authenticates GET /api/v1/auth/me.
    let me_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/auth/me")
                .header(header::COOKIE, linked_cookie_pair)
                .body(Body::empty())
                .expect("build /me with linked cookie"),
        )
        .await
        .expect("send /me with linked cookie");
    assert_eq!(me_resp.status(), StatusCode::OK);

    // 7. Second poll fails with 400 (single-use enforced).
    let second_poll = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/auth/link/poll")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(poll_pending_body.to_string()))
                .expect("build second poll"),
        )
        .await
        .expect("send second poll");
    assert_eq!(second_poll.status(), StatusCode::BAD_REQUEST);

    cleanup_users(&pool, &[user_id]).await;
    pool.close().await;
}

#[tokio::test]
async fn protected_linking_and_passkey_endpoints_require_auth() {
    let Some(database_url) = database_url_or_fail_in_ci() else {
        return;
    };

    let pool = connect_and_migrate(&database_url)
        .await
        .expect("connect_and_migrate");
    let auth_config = AuthConfig::new(HTTPS_RP_ID, HTTPS_ORIGIN).expect("AuthConfig");
    let app = build_router_with_auth(HTTPS_ORIGIN, Some(pool.clone()), Some(auth_config))
        .expect("build auth router");

    let cases: [(Method, &str, &str); 8] = [
        (
            Method::POST,
            "/api/v1/auth/link/inspect",
            r#"{"link_id":"x","approve_code":"y"}"#,
        ),
        (
            Method::POST,
            "/api/v1/auth/link/approve",
            r#"{"link_id":"x","approve_code":"y"}"#,
        ),
        (
            Method::POST,
            "/api/v1/auth/link/inspect-code",
            r#"{"pairing_code":"AB23-CD45"}"#,
        ),
        (
            Method::POST,
            "/api/v1/auth/link/approve-code",
            r#"{"pairing_code":"AB23-CD45"}"#,
        ),
        (Method::GET, "/api/v1/auth/passkeys", ""),
        (
            Method::POST,
            "/api/v1/auth/passkeys/add/start",
            r#"{"label":"Laptop"}"#,
        ),
        (
            Method::POST,
            "/api/v1/auth/passkeys/add/finish",
            r#"{"challenge_id":"x","credential":{}}"#,
        ),
        (Method::DELETE, "/api/v1/auth/passkeys/YWJjZA", ""),
    ];

    for (method, uri, body) in cases {
        let req = Request::builder()
            .method(method.clone())
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .expect("build unauthenticated request");
        let resp = app.clone().oneshot(req).await.expect("send request");
        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "{method} {uri} must require authentication"
        );
    }

    pool.close().await;
}

#[tokio::test]
async fn passkey_list_and_delete_enforce_isolation_and_last_passkey_guard() {
    let Some(database_url) = database_url_or_fail_in_ci() else {
        return;
    };

    let pool = connect_and_migrate(&database_url)
        .await
        .expect("connect_and_migrate");
    let auth_config = AuthConfig::new(HTTPS_RP_ID, HTTPS_ORIGIN).expect("AuthConfig");
    let app = build_router_with_auth(HTTPS_ORIGIN, Some(pool.clone()), Some(auth_config))
        .expect("build auth router");

    let seed = unique_test_id();
    let alice_id = Uuid::new_v4();
    let bob_id = Uuid::new_v4();
    insert_user(&pool, alice_id, &test_username("pka_", seed)).await;
    insert_user(&pool, bob_id, &test_username("pkb_", seed)).await;

    let alice_cred_1 = format!("alice-cred-1-{seed}");
    let alice_cred_2 = format!("alice-cred-2-{seed}");
    let bob_cred_1 = format!("bob-cred-1-{seed}");

    insert_passkey(&pool, alice_id, alice_cred_1.as_bytes(), "Phone").await;
    insert_passkey(&pool, bob_id, bob_cred_1.as_bytes(), "Bob Laptop").await;

    let alice_cookie = format!(
        "{SESSION_COOKIE_NAME}={}",
        create_session(&pool, alice_id)
            .await
            .expect("alice session")
    );
    let alice_cred_1_b64 = URL_SAFE_NO_PAD.encode(alice_cred_1.as_bytes());
    let alice_cred_2_b64 = URL_SAFE_NO_PAD.encode(alice_cred_2.as_bytes());
    let bob_cred_1_b64 = URL_SAFE_NO_PAD.encode(bob_cred_1.as_bytes());

    // GET /passkeys returns only Alice's passkey and never leaks passkey_json.
    let list_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/auth/passkeys")
                .header(header::COOKIE, &alice_cookie)
                .body(Body::empty())
                .expect("build list passkeys"),
        )
        .await
        .expect("send list passkeys");
    assert_eq!(list_resp.status(), StatusCode::OK);
    let list_bytes = list_resp
        .into_body()
        .collect()
        .await
        .expect("collect list")
        .to_bytes();
    let list_text = std::str::from_utf8(&list_bytes).expect("utf8 list");
    assert!(!list_text.contains("passkey_json"));
    assert!(!list_text.contains("never_expose_passkey_json"));
    let summaries: Vec<PasskeySummary> =
        serde_json::from_slice(&list_bytes).expect("parse summaries");
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].credential_id, alice_cred_1_b64);
    assert_eq!(summaries[0].label, "Phone");

    // Cross-user deletion returns 404.
    let cross_del = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/api/v1/auth/passkeys/{bob_cred_1_b64}"))
                .header(header::COOKIE, &alice_cookie)
                .body(Body::empty())
                .expect("build cross delete"),
        )
        .await
        .expect("send cross delete");
    assert_eq!(cross_del.status(), StatusCode::NOT_FOUND);

    // Deleting the last remaining passkey returns 400.
    let last_del = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/api/v1/auth/passkeys/{alice_cred_1_b64}"))
                .header(header::COOKIE, &alice_cookie)
                .body(Body::empty())
                .expect("build last delete"),
        )
        .await
        .expect("send last delete");
    assert_eq!(last_del.status(), StatusCode::BAD_REQUEST);

    // Add a second passkey; now deletion succeeds with 204.
    insert_passkey(&pool, alice_id, alice_cred_2.as_bytes(), "Desktop").await;
    let del_ok = app
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/api/v1/auth/passkeys/{alice_cred_2_b64}"))
                .header(header::COOKIE, &alice_cookie)
                .body(Body::empty())
                .expect("build valid delete"),
        )
        .await
        .expect("send valid delete");
    assert_eq!(del_ok.status(), StatusCode::NO_CONTENT);

    cleanup_users(&pool, &[alice_id, bob_id]).await;
    pool.close().await;
}

#[tokio::test]
async fn short_pairing_code_lifecycle_wrong_code_and_rate_limit() {
    let Some(database_url) = database_url_or_fail_in_ci() else {
        return;
    };

    let pool = connect_and_migrate(&database_url)
        .await
        .expect("connect_and_migrate");
    let auth_config = AuthConfig::new(HTTPS_RP_ID, HTTPS_ORIGIN).expect("AuthConfig");
    let app = build_router_with_auth(HTTPS_ORIGIN, Some(pool.clone()), Some(auth_config))
        .expect("build auth router");

    let seed = unique_test_id();
    let user_id = Uuid::new_v4();
    let limited_user_id = Uuid::new_v4();
    let username = test_username("spc_", seed);
    insert_user(&pool, user_id, &username).await;
    insert_user(&pool, limited_user_id, &test_username("spr_", seed)).await;

    let session_cookie = format!(
        "{SESSION_COOKIE_NAME}={}",
        create_session(&pool, user_id)
            .await
            .expect("create session")
    );
    let limited_cookie = format!(
        "{SESSION_COOKIE_NAME}={}",
        create_session(&pool, limited_user_id)
            .await
            .expect("create limited user session")
    );

    // 1. Start link request and verify 8-char XXXX-XXXX pairing_code is returned.
    let start_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/auth/link/start")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::empty())
                .expect("build link/start"),
        )
        .await
        .expect("send link/start");
    assert_eq!(start_resp.status(), StatusCode::OK);
    let start_bytes = start_resp
        .into_body()
        .collect()
        .await
        .expect("collect link/start")
        .to_bytes();
    let start: DeviceLinkStartResponse =
        serde_json::from_slice(&start_bytes).expect("parse DeviceLinkStartResponse");
    assert_eq!(start.pairing_code.len(), 9);
    assert_eq!(start.pairing_code.as_bytes()[4], b'-');

    // 2. Wrong pairing code returns 400 Bad Request.
    let wrong_inspect = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/auth/link/inspect-code")
                .header(header::COOKIE, &session_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "pairing_code": "2222-2222" }).to_string(),
                ))
                .expect("build wrong inspect-code"),
        )
        .await
        .expect("send wrong inspect-code");
    assert_eq!(wrong_inspect.status(), StatusCode::BAD_REQUEST);

    // 3. Lowercase no-hyphen input works for inspect-code.
    let lower_no_hyphen = start.pairing_code.replace('-', "").to_ascii_lowercase();
    let inspect_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/auth/link/inspect-code")
                .header(header::COOKIE, &session_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "pairing_code": lower_no_hyphen }).to_string(),
                ))
                .expect("build valid inspect-code"),
        )
        .await
        .expect("send valid inspect-code");
    assert_eq!(inspect_resp.status(), StatusCode::OK);
    let inspect_bytes = inspect_resp
        .into_body()
        .collect()
        .await
        .expect("collect inspect-code")
        .to_bytes();
    let inspected: DeviceLinkInspectResponse =
        serde_json::from_slice(&inspect_bytes).expect("parse DeviceLinkInspectResponse");
    assert_eq!(inspected.pairing_code, start.pairing_code);

    // 4. Approve using lowercase no-hyphen input returns 204 No Content.
    let approve_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/auth/link/approve-code")
                .header(header::COOKIE, &session_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "pairing_code": lower_no_hyphen }).to_string(),
                ))
                .expect("build valid approve-code"),
        )
        .await
        .expect("send valid approve-code");
    assert_eq!(approve_resp.status(), StatusCode::NO_CONTENT);

    // 5. Poll returns approved and sets HttpOnly; SameSite=Strict; Secure session cookie.
    let poll_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/auth/link/poll")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "link_id": start.link_id,
                        "poll_secret": start.poll_secret,
                    })
                    .to_string(),
                ))
                .expect("build approved poll"),
        )
        .await
        .expect("send approved poll");
    assert_eq!(poll_resp.status(), StatusCode::OK);
    let set_cookie = poll_resp
        .headers()
        .get(header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .expect("Set-Cookie header");
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Strict"));
    assert!(set_cookie.contains("Secure"));
    let poll_bytes = poll_resp
        .into_body()
        .collect()
        .await
        .expect("collect approved poll")
        .to_bytes();
    let poll_ok: DeviceLinkPollResponse =
        serde_json::from_slice(&poll_bytes).expect("parse approved poll");
    assert_eq!(poll_ok.status, "approved");
    assert_eq!(
        poll_ok.user,
        Some(AuthUserResponse {
            id: user_id.to_string(),
            username,
            tier: "free".to_string(),
        })
    );

    // 6. Per-user sliding-window rate limiter enforces 10 requests / 60s -> 11th returns 429.
    for attempt in 0..10 {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/auth/link/inspect-code")
                    .header(header::COOKIE, &limited_cookie)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({ "pairing_code": "2222-2222" }).to_string(),
                    ))
                    .expect("build rate limit probe"),
            )
            .await
            .expect("send rate limit probe");
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "attempt {attempt} should still be within rate limit"
        );
    }

    let rate_limited_resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/auth/link/inspect-code")
                .header(header::COOKIE, &limited_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "pairing_code": "2222-2222" }).to_string(),
                ))
                .expect("build 11th rate limit probe"),
        )
        .await
        .expect("send 11th rate limit probe");
    assert_eq!(rate_limited_resp.status(), StatusCode::TOO_MANY_REQUESTS);

    cleanup_users(&pool, &[user_id, limited_user_id]).await;
    pool.close().await;
}
