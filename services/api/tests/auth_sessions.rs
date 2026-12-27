use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use http_body_util::BodyExt;
use phantom_snap_api::auth::{
    build_clear_session_cookie, build_session_cookie, create_session, hash_session_token,
    validate_username, AuthConfig, SESSION_COOKIE_NAME, SESSION_TTL_SECONDS,
};
use phantom_snap_api::db::connect_and_migrate;
use phantom_snap_api::{build_router, build_router_with_auth};
use shared_proto::AuthUserResponse;
use sqlx::PgPool;
use std::env;
use std::time::{SystemTime, UNIX_EPOCH};
use time::{Duration, OffsetDateTime};
use tower::ServiceExt;
use uuid::Uuid;

const HTTPS_ORIGIN: &str = "https://phantom-snap.pages.dev";
const HTTPS_RP_ID: &str = "phantom-snap.pages.dev";
const LOCAL_ORIGIN: &str = "http://localhost:5173";
const LOCAL_RP_ID: &str = "localhost";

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

async fn cleanup_users(pool: &PgPool, ids: &[Uuid]) {
    sqlx::query("DELETE FROM users WHERE id = ANY($1)")
        .bind(ids)
        .execute(pool)
        .await
        .expect("cleanup test users");
}

#[test]
fn username_validation_accepts_valid_and_rejects_invalid_values() {
    for valid in ["abc", "alice_01", "Bob-42", "A_B-c_123", &"z".repeat(32)] {
        assert!(
            validate_username(valid).is_ok(),
            "expected valid username '{valid}'"
        );
    }

    for invalid in [
        "",
        "ab",
        &"a".repeat(33),
        "alice bob",
        " alice",
        "alice ",
        "alice@example.com",
        "alice.smith",
        "alice/bob",
        "alice!",
        "alíce",
        "bob;drop",
    ] {
        assert!(
            validate_username(invalid).is_err(),
            "expected invalid username '{invalid}' to be rejected"
        );
    }
}

#[test]
fn cookie_attributes_enforce_httponly_samesite_and_secure_policy() {
    let https_auth = AuthConfig::new(HTTPS_RP_ID, HTTPS_ORIGIN).expect("HTTPS AuthConfig");
    assert!(https_auth.secure_cookies);

    let local_auth = AuthConfig::new(LOCAL_RP_ID, LOCAL_ORIGIN).expect("localhost AuthConfig");
    assert!(!local_auth.secure_cookies);

    // Non-HTTPS non-localhost origins must be rejected.
    assert!(AuthConfig::new("evil.example", "http://evil.example").is_err());
    assert!(AuthConfig::new("localhost.evil.example", "http://localhost.evil.example").is_err());

    let secure_cookie = build_session_cookie("sample_token", https_auth.secure_cookies);
    assert!(secure_cookie.starts_with(&format!("{SESSION_COOKIE_NAME}=sample_token;")));
    assert!(secure_cookie.contains("HttpOnly"));
    assert!(secure_cookie.contains("SameSite=Strict"));
    assert!(secure_cookie.contains("Secure"));
    assert!(secure_cookie.contains("Path=/"));
    assert!(secure_cookie.contains(&format!("Max-Age={SESSION_TTL_SECONDS}")));

    let clear_secure = build_clear_session_cookie(https_auth.secure_cookies);
    assert!(clear_secure.contains("HttpOnly"));
    assert!(clear_secure.contains("SameSite=Strict"));
    assert!(clear_secure.contains("Secure"));
    assert!(clear_secure.contains("Max-Age=0"));

    let local_cookie = build_session_cookie("sample_token", local_auth.secure_cookies);
    assert!(local_cookie.contains("HttpOnly"));
    assert!(local_cookie.contains("SameSite=Strict"));
    assert!(!local_cookie.contains("Secure"));
}

#[tokio::test]
async fn cors_preflight_does_not_allow_authorization_header() {
    let app = build_router(HTTPS_ORIGIN).expect("build router");
    let response = app
        .oneshot(
            Request::builder()
                .method(Method::OPTIONS)
                .uri("/healthz")
                .header(header::ORIGIN, HTTPS_ORIGIN)
                .header(header::ACCESS_CONTROL_REQUEST_METHOD, "GET")
                .header(header::ACCESS_CONTROL_REQUEST_HEADERS, "authorization")
                .body(Body::empty())
                .expect("build preflight request"),
        )
        .await
        .expect("send preflight request");

    let allowed = response
        .headers()
        .get(header::ACCESS_CONTROL_ALLOW_HEADERS)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    assert!(
        !allowed.contains("authorization"),
        "CORS must not allow Authorization header, got: {allowed}"
    );
}

#[tokio::test]
async fn me_rejects_missing_malformed_unknown_and_expired_cookies() {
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
    let username = test_username("exp_", seed);
    insert_user(&pool, user_id, &username).await;

    let expired_token = "expired_test_token_value_1234567890";
    let expired_hash = hash_session_token(expired_token);
    sqlx::query("INSERT INTO sessions (token_hash, user_id, expires_at) VALUES ($1, $2, $3)")
        .bind(expired_hash)
        .bind(user_id)
        .bind(OffsetDateTime::now_utc() - Duration::minutes(1))
        .execute(&pool)
        .await
        .expect("insert expired session");

    let cases: [(&str, Option<String>); 6] = [
        ("missing cookie", None),
        ("empty cookie", Some(format!("{SESSION_COOKIE_NAME}="))),
        (
            "malformed cookie chars",
            Some(format!("{SESSION_COOKIE_NAME}=bad!token$value")),
        ),
        (
            "wrong cookie name",
            Some(format!("other_cookie={expired_token}")),
        ),
        (
            "unknown token",
            Some(format!("{SESSION_COOKIE_NAME}=nonexistent_token_abcdef")),
        ),
        (
            "expired session",
            Some(format!("{SESSION_COOKIE_NAME}={expired_token}")),
        ),
    ];

    for (label, cookie_header) in cases {
        let mut req = Request::builder()
            .method(Method::GET)
            .uri("/api/v1/auth/me");
        if let Some(cookie) = cookie_header {
            req = req.header(header::COOKIE, cookie);
        }
        let response = app
            .clone()
            .oneshot(req.body(Body::empty()).expect("build /me request"))
            .await
            .expect("send /me request");

        assert_eq!(
            response.status(),
            StatusCode::UNAUTHORIZED,
            "case '{label}' must return 401 Unauthorized"
        );
    }

    cleanup_users(&pool, &[user_id]).await;
    pool.close().await;
}

#[tokio::test]
async fn session_token_is_hashed_in_db_and_invalidated_on_logout() {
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
    let username = test_username("usr_", seed);
    insert_user(&pool, user_id, &username).await;

    let raw_token = create_session(&pool, user_id)
        .await
        .expect("create hashed session");
    let expected_hash = hash_session_token(&raw_token);

    // Verify Postgres stores only SHA-256(raw_token), never the raw token bytes.
    let raw_match_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM sessions WHERE token_hash = $1")
            .bind(raw_token.as_bytes())
            .fetch_one(&pool)
            .await
            .expect("check raw token absent");
    assert_eq!(raw_match_count, 0, "raw session token must never be stored");

    let hashed_match_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM sessions WHERE token_hash = $1")
            .bind(&expected_hash)
            .fetch_one(&pool)
            .await
            .expect("check hashed token present");
    assert_eq!(hashed_match_count, 1);

    let cookie = format!("{SESSION_COOKIE_NAME}={raw_token}");

    // GET /api/v1/auth/me succeeds with the raw cookie.
    let me_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/auth/me")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .expect("build /me request"),
        )
        .await
        .expect("send /me request");
    assert_eq!(me_ok.status(), StatusCode::OK);

    let body = me_ok
        .into_body()
        .collect()
        .await
        .expect("collect /me body")
        .to_bytes();
    let user: AuthUserResponse = serde_json::from_slice(&body).expect("parse AuthUserResponse");
    assert_eq!(
        user,
        AuthUserResponse {
            id: user_id.to_string(),
            username,
            tier: "free".to_string(),
        }
    );

    // POST /api/v1/auth/logout deletes the session row and clears the cookie.
    let logout_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/auth/logout")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .expect("build /logout request"),
        )
        .await
        .expect("send /logout request");
    assert_eq!(logout_resp.status(), StatusCode::NO_CONTENT);

    let set_cookie = logout_resp
        .headers()
        .get(header::SET_COOKIE)
        .and_then(|val| val.to_str().ok())
        .expect("logout Set-Cookie header");
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Strict"));
    assert!(set_cookie.contains("Secure"));
    assert!(set_cookie.contains("Max-Age=0"));

    let remaining: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sessions WHERE token_hash = $1")
        .bind(&expected_hash)
        .fetch_one(&pool)
        .await
        .expect("verify session row deleted");
    assert_eq!(remaining, 0);

    // Subsequent /me request with the logged-out cookie returns 401.
    let me_after_logout = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/auth/me")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .expect("build post-logout /me request"),
        )
        .await
        .expect("send post-logout /me request");
    assert_eq!(me_after_logout.status(), StatusCode::UNAUTHORIZED);

    cleanup_users(&pool, &[user_id]).await;
    pool.close().await;
}

#[tokio::test]
async fn register_start_validates_checks_citext_conflict_and_includes_prf() {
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
    let existing_id = Uuid::new_v4();
    let existing_name = test_username("Ali_", seed);
    let candidate_new = test_username("bob_", seed);
    insert_user(&pool, existing_id, &existing_name).await;

    // Invalid username rejected with 400.
    let bad_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/auth/register/start")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"username":"bad name!"}"#))
                .expect("build bad register/start request"),
        )
        .await
        .expect("send bad register/start request");
    assert_eq!(bad_resp.status(), StatusCode::BAD_REQUEST);

    // Case-insensitive conflict rejected with 409.
    let conflict_body = serde_json::json!({
        "username": existing_name.to_ascii_lowercase()
    });
    let conflict_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/auth/register/start")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(conflict_body.to_string()))
                .expect("build conflict register/start request"),
        )
        .await
        .expect("send conflict register/start request");
    assert_eq!(conflict_resp.status(), StatusCode::CONFLICT);

    // Valid new username returns challenge JSON with challenge_id and PRF extension.
    let ok_body = serde_json::json!({ "username": candidate_new });
    let ok_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/auth/register/start")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(ok_body.to_string()))
                .expect("build valid register/start request"),
        )
        .await
        .expect("send valid register/start request");
    assert_eq!(ok_resp.status(), StatusCode::OK);

    let bytes = ok_resp
        .into_body()
        .collect()
        .await
        .expect("collect challenge body")
        .to_bytes();
    let json: serde_json::Value = serde_json::from_slice(&bytes).expect("parse challenge json");
    assert!(json
        .get("challenge_id")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|s| !s.is_empty()));
    assert_eq!(
        json.pointer("/publicKey/extensions/prf"),
        Some(&serde_json::json!({}))
    );
    assert_eq!(
        json.pointer("/publicKey/authenticatorSelection/residentKey"),
        Some(&serde_json::json!("required"))
    );
    assert_eq!(
        json.pointer("/publicKey/authenticatorSelection/requireResidentKey"),
        Some(&serde_json::json!(true))
    );

    // Unknown user login/start returns 401.
    let unknown_login = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/auth/login/start")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"username":"nobody_here_123"}"#))
                .expect("build unknown login/start request"),
        )
        .await
        .expect("send unknown login/start request");
    assert_eq!(unknown_login.status(), StatusCode::UNAUTHORIZED);

    cleanup_users(&pool, &[existing_id]).await;
    pool.close().await;
}
