use crate::AppState;
use axum::extract::{FromRef, FromRequestParts};
use axum::http::request::Parts;
use axum::http::{header, HeaderMap, StatusCode};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use time::{Duration, OffsetDateTime};
use tracing::error;
use uuid::Uuid;

pub const SESSION_COOKIE_NAME: &str = "ps_session";
pub const SESSION_TTL_SECONDS: i64 = 7 * 24 * 60 * 60;
const SESSION_TOKEN_BYTES: usize = 32;

/// Authenticated user resolved exclusively from a hashed `HttpOnly` session cookie.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedUser {
    pub user_id: Uuid,
    pub username: String,
    pub tier: String,
}

impl<S> FromRequestParts<S> for AuthenticatedUser
where
    S: Send + Sync,
    AppState: FromRef<S>,
{
    type Rejection = StatusCode;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let app_state = AppState::from_ref(state);
        let pool = app_state
            .db
            .as_ref()
            .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;

        let raw_token = extract_session_token(&parts.headers).ok_or(StatusCode::UNAUTHORIZED)?;
        let token_hash = hash_session_token(&raw_token);

        let row: Option<(Uuid, String, String)> = sqlx::query_as(
            "SELECT u.id, u.username::TEXT, u.tier \
             FROM sessions s \
             JOIN users u ON u.id = s.user_id \
             WHERE s.token_hash = $1 AND s.expires_at > NOW()",
        )
        .bind(token_hash)
        .fetch_optional(pool)
        .await
        .map_err(|_| {
            // Never log cookies, raw session tokens, or hashes.
            error!("session lookup failed");
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

        match row {
            Some((user_id, username, tier)) => Ok(Self {
                user_id,
                username,
                tier,
            }),
            None => Err(StatusCode::UNAUTHORIZED),
        }
    }
}

/// Generates a 32-byte CSPRNG session token encoded as URL-safe unpadded base64.
pub fn generate_session_token() -> String {
    let mut raw_bytes = [0_u8; SESSION_TOKEN_BYTES];
    OsRng.fill_bytes(&mut raw_bytes);
    let encoded = URL_SAFE_NO_PAD.encode(raw_bytes);
    raw_bytes.fill(0);
    encoded
}

/// Computes `SHA-256(raw_token)` for storage and lookup in `sessions.token_hash`.
pub fn hash_session_token(raw_token: &str) -> Vec<u8> {
    Sha256::digest(raw_token.as_bytes()).to_vec()
}

/// Builds a `Set-Cookie` header value for an authenticated session.
pub fn build_session_cookie(raw_token: &str, secure: bool) -> String {
    if secure {
        format!(
            "{SESSION_COOKIE_NAME}={raw_token}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age={SESSION_TTL_SECONDS}"
        )
    } else {
        format!(
            "{SESSION_COOKIE_NAME}={raw_token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={SESSION_TTL_SECONDS}"
        )
    }
}

/// Builds a `Set-Cookie` header value that expires and clears the session cookie.
pub fn build_clear_session_cookie(secure: bool) -> String {
    if secure {
        format!("{SESSION_COOKIE_NAME}=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0")
    } else {
        format!("{SESSION_COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0")
    }
}

/// Extracts the `ps_session` cookie value from request headers, if present and non-empty.
pub fn extract_session_token(headers: &HeaderMap) -> Option<String> {
    for header_value in headers.get_all(header::COOKIE) {
        let Ok(cookie_header) = header_value.to_str() else {
            continue;
        };

        for part in cookie_header.split(';') {
            let trimmed = part.trim();
            let Some((name, value)) = trimmed.split_once('=') else {
                continue;
            };
            if name.trim() == SESSION_COOKIE_NAME {
                let token = value.trim();
                if token.is_empty()
                    || !token
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                {
                    return None;
                }
                return Some(token.to_string());
            }
        }
    }

    None
}

/// Inserts a new hashed session row into PostgreSQL and returns the raw cookie token.
pub async fn create_session(pool: &PgPool, user_id: Uuid) -> Result<String, sqlx::Error> {
    let raw_token = generate_session_token();
    let token_hash = hash_session_token(&raw_token);
    let expires_at = OffsetDateTime::now_utc() + Duration::seconds(SESSION_TTL_SECONDS);

    sqlx::query("INSERT INTO sessions (token_hash, user_id, expires_at) VALUES ($1, $2, $3)")
        .bind(token_hash)
        .bind(user_id)
        .bind(expires_at)
        .execute(pool)
        .await?;

    Ok(raw_token)
}

/// Deletes a session row matching `SHA-256(raw_token)` if it exists.
pub async fn delete_session_by_token(pool: &PgPool, raw_token: &str) -> Result<(), sqlx::Error> {
    let token_hash = hash_session_token(raw_token);
    sqlx::query("DELETE FROM sessions WHERE token_hash = $1")
        .bind(token_hash)
        .execute(pool)
        .await?;
    Ok(())
}
