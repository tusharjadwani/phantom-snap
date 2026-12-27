use phantom_snap_api::auth::resolve_webauthn_config;
use phantom_snap_api::db::connect_and_migrate;
use phantom_snap_api::{build_router_with_auth, resolve_allowed_origin, resolve_port};
use std::env;
use std::net::SocketAddr;
use std::process::ExitCode;
use tokio::net::TcpListener;
use tracing::{error, info};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let allowed_origin = resolve_allowed_origin();
    let port = match resolve_port() {
        Ok(port) => port,
        Err(err) => {
            error!("{err}");
            return ExitCode::FAILURE;
        }
    };

    let auth_config = match resolve_webauthn_config() {
        Ok(config) => config,
        Err(err) => {
            error!("{err}");
            return ExitCode::FAILURE;
        }
    };

    let database_url = match env::var("DATABASE_URL") {
        Ok(value) if !value.trim().is_empty() => value.trim().to_string(),
        _ => {
            error!("DATABASE_URL must be set");
            return ExitCode::FAILURE;
        }
    };

    let pool = match connect_and_migrate(&database_url).await {
        Ok(pool) => pool,
        Err(err) => {
            // Avoid echoing raw configuration errors that could contain connection URL details.
            if matches!(err, sqlx::Error::Configuration(_)) {
                error!("failed to initialize database pool: invalid configuration");
            } else {
                error!("failed to connect to database and apply migrations: {err}");
            }
            return ExitCode::FAILURE;
        }
    };

    let app = match build_router_with_auth(&allowed_origin, Some(pool), Some(auth_config)) {
        Ok(router) => router,
        Err(err) => {
            error!("{err}");
            return ExitCode::FAILURE;
        }
    };

    let addr = SocketAddr::from(([0, 0, 0, 0], port));
    let listener = match TcpListener::bind(addr).await {
        Ok(listener) => listener,
        Err(err) => {
            error!("failed to bind {addr}: {err}");
            return ExitCode::FAILURE;
        }
    };

    info!(%addr, "phantom-snap-api listening");

    if let Err(err) = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
    {
        error!("server error: {err}");
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
    info!("shutdown signal received");
}
