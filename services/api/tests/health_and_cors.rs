use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use http_body_util::BodyExt;
use phantom_snap_api::build_router;
use shared_proto::HealthResponse;
use tower::ServiceExt;

const TRUSTED_ORIGIN: &str = "https://phantom-snap.pages.dev";
const UNTRUSTED_ORIGIN: &str = "https://evil.example";

#[tokio::test]
async fn healthz_returns_200_and_expected_payload() {
    let app = build_router(TRUSTED_ORIGIN).expect("build router");
    let response = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/healthz")
                .body(Body::empty())
                .expect("build request"),
        )
        .await
        .expect("send request");

    assert_eq!(response.status(), StatusCode::OK);

    let body = response
        .into_body()
        .collect()
        .await
        .expect("collect body")
        .to_bytes();
    let payload: HealthResponse = serde_json::from_slice(&body).expect("parse HealthResponse");

    assert_eq!(
        payload,
        HealthResponse {
            status: "ok".to_string(),
            service: "phantom-snap-api".to_string(),
        }
    );
}

#[tokio::test]
async fn cors_allows_configured_origin_with_credentials() {
    let app = build_router(TRUSTED_ORIGIN).expect("build router");
    let response = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/healthz")
                .header(header::ORIGIN, TRUSTED_ORIGIN)
                .body(Body::empty())
                .expect("build request"),
        )
        .await
        .expect("send request");

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .and_then(|value| value.to_str().ok()),
        Some(TRUSTED_ORIGIN)
    );
    assert_eq!(
        response
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_CREDENTIALS)
            .and_then(|value| value.to_str().ok()),
        Some("true")
    );
}

#[tokio::test]
async fn cors_preflight_allows_configured_origin_and_rejects_untrusted_origin() {
    let app = build_router(TRUSTED_ORIGIN).expect("build router");
    let allowed_preflight = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::OPTIONS)
                .uri("/healthz")
                .header(header::ORIGIN, TRUSTED_ORIGIN)
                .header(header::ACCESS_CONTROL_REQUEST_METHOD, "GET")
                .header(header::ACCESS_CONTROL_REQUEST_HEADERS, "content-type")
                .body(Body::empty())
                .expect("build allowed preflight"),
        )
        .await
        .expect("send allowed preflight");

    assert_eq!(
        allowed_preflight
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .and_then(|value| value.to_str().ok()),
        Some(TRUSTED_ORIGIN)
    );
    assert_eq!(
        allowed_preflight
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_CREDENTIALS)
            .and_then(|value| value.to_str().ok()),
        Some("true")
    );

    let rejected_preflight = app
        .oneshot(
            Request::builder()
                .method(Method::OPTIONS)
                .uri("/healthz")
                .header(header::ORIGIN, UNTRUSTED_ORIGIN)
                .header(header::ACCESS_CONTROL_REQUEST_METHOD, "GET")
                .body(Body::empty())
                .expect("build rejected preflight"),
        )
        .await
        .expect("send rejected preflight");

    assert!(rejected_preflight
        .headers()
        .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
        .is_none());
}

#[tokio::test]
async fn cors_rejects_untrusted_origin_on_get() {
    let app = build_router(TRUSTED_ORIGIN).expect("build router");
    let response = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/healthz")
                .header(header::ORIGIN, UNTRUSTED_ORIGIN)
                .body(Body::empty())
                .expect("build request"),
        )
        .await
        .expect("send request");

    assert_eq!(response.status(), StatusCode::OK);
    assert!(response
        .headers()
        .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
        .is_none());
    assert!(response
        .headers()
        .get(header::VARY)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.to_ascii_lowercase().contains("origin")));
}

#[test]
fn build_router_rejects_wildcard_and_empty_origins() {
    assert!(build_router("*").is_err());
    assert!(build_router("https://*.example.com").is_err());
    assert!(build_router("   ").is_err());
}
