pub mod db;

use axum::extract::State;
use axum::http::{header, HeaderValue, Method, StatusCode};
use axum::routing::get;
use axum::{Json, Router};
use shared_proto::{HealthResponse, ReadinessResponse};
use sqlx::PgPool;
use std::env;
use tower_http::cors::{AllowOrigin, CorsLayer};
use tower_http::trace::TraceLayer;
use tracing::warn;

pub const DEFAULT_ALLOWED_ORIGIN: &str = "http://localhost:5173";
pub const DEFAULT_PORT: u16 = 8080;

/// Shared application state injected into Axum route handlers.
#[derive(Clone)]
pub struct AppState {
    pub db: Option<PgPool>,
}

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

/// Builds the Axum router without a database pool for isolated unit tests.
pub fn build_router(allowed_origin: &str) -> Result<Router, String> {
    build_router_with_db(allowed_origin, None)
}

/// Builds the Axum router with strict single-origin CORS, HTTP tracing, and optional DB state.
pub fn build_router_with_db(allowed_origin: &str, db: Option<PgPool>) -> Result<Router, String> {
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

    let state = AppState { db };

    Ok(Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .with_state(state)
        .layer(TraceLayer::new_for_http())
        .layer(cors))
}

async fn healthz() -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok".to_string(),
        service: "phantom-snap-api".to_string(),
    })
}

async fn readyz(State(state): State<AppState>) -> (StatusCode, Json<ReadinessResponse>) {
    if let Some(pool) = state.db.as_ref() {
        match db::check_db_health(pool).await {
            Ok(()) => {
                return (
                    StatusCode::OK,
                    Json(ReadinessResponse {
                        status: "ok".to_string(),
                        service: "phantom-snap-api".to_string(),
                        database: "connected".to_string(),
                    }),
                );
            }
            Err(_) => {
                warn!("database readiness check failed");
            }
        }
    }

    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(ReadinessResponse {
            status: "degraded".to_string(),
            service: "phantom-snap-api".to_string(),
            database: "unavailable".to_string(),
        }),
    )
}
