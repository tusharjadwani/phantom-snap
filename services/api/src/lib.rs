use axum::http::{header, HeaderValue, Method};
use axum::routing::get;
use axum::{Json, Router};
use shared_proto::HealthResponse;
use std::env;
use tower_http::cors::{AllowOrigin, CorsLayer};
use tower_http::trace::TraceLayer;

pub const DEFAULT_ALLOWED_ORIGIN: &str = "http://localhost:5173";
pub const DEFAULT_PORT: u16 = 8080;

/// Resolves the single allowed browser origin from `ALLOWED_ORIGIN`.
pub fn resolve_allowed_origin() -> String {
    env::var("ALLOWED_ORIGIN")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| DEFAULT_ALLOWED_ORIGIN.to_string())
}

/// Resolves the TCP port from `PORT`, defaulting to `8080`.
pub fn resolve_port() -> Result<u16, String> {
    match env::var("PORT") {
        Ok(raw) if !raw.trim().is_empty() => raw
            .trim()
            .parse::<u16>()
            .map_err(|err| format!("invalid PORT value '{raw}': {err}")),
        _ => Ok(DEFAULT_PORT),
    }
}

/// Builds the Axum router with strict single-origin CORS and HTTP tracing.
pub fn build_router(allowed_origin: &str) -> Result<Router, String> {
    let origin = allowed_origin.trim();
    if origin.is_empty() {
        return Err("ALLOWED_ORIGIN must not be empty".to_string());
    }
    if origin.contains('*') {
        return Err("ALLOWED_ORIGIN must not contain wildcard '*'".to_string());
    }

    let origin_value = HeaderValue::from_str(origin)
        .map_err(|err| format!("invalid ALLOWED_ORIGIN header value: {err}"))?;

    let cors = CorsLayer::new()
        .allow_origin(AllowOrigin::list([origin_value]))
        .allow_credentials(true)
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::DELETE,
            Method::OPTIONS,
        ])
        .allow_headers([header::CONTENT_TYPE, header::AUTHORIZATION, header::ACCEPT]);

    Ok(Router::new()
        .route("/healthz", get(healthz))
        .layer(TraceLayer::new_for_http())
        .layer(cors))
}

async fn healthz() -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok".to_string(),
        service: "phantom-snap-api".to_string(),
    })
}
