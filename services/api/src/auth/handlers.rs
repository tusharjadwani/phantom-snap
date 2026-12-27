use crate::auth::session::{
    build_clear_session_cookie, build_session_cookie, create_session, delete_session_by_token,
    extract_session_token, generate_session_token, AuthenticatedUser,
};
use crate::AppState;
use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use shared_proto::{AuthUserResponse, LoginStartRequest, RegisterStartRequest};
use sqlx::PgPool;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tracing::error;
use uuid::Uuid;
use webauthn_rs::prelude::{
    Passkey, PasskeyAuthentication, PasskeyRegistration, PublicKeyCredential,
    RegisterPublicKeyCredential,
};

const CHALLENGE_TTL: Duration = Duration::from_secs(5 * 60);
const MAX_PENDING_CHALLENGES: usize = 10_000;
/// Domain-separated salt for WebAuthn Level 3 PRF extension (matches ARCHITECTURE.md §4.1).
const PRF_EXTENSION_SALT: &[u8] = b"phantom-snap-vault-v1";
const MIN_USERNAME_LEN: usize = 3;
const MAX_USERNAME_LEN: usize = 32;

struct PendingRegistration {
    created_at: Instant,
    user_id: Uuid,
    username: String,
    state: PasskeyRegistration,
}

struct PendingAuthentication {
    created_at: Instant,
    user_id: Uuid,
    username: String,
    tier: String,
    state: PasskeyAuthentication,
}

/// In-memory single-use challenge store with automatic 5-minute TTL pruning.
#[derive(Clone, Default)]
pub struct ChallengeStore {
    registrations: Arc<Mutex<HashMap<String, PendingRegistration>>>,
    authentications: Arc<Mutex<HashMap<String, PendingAuthentication>>>,
}

impl ChallengeStore {
    pub fn new() -> Self {
        Self::default()
    }

    fn insert_registration(
        &self,
        user_id: Uuid,
        username: String,
        state: PasskeyRegistration,
    ) -> Result<String, StatusCode> {
        let challenge_id = generate_session_token();
        let mut map = self
            .registrations
            .lock()
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        prune_expired(&mut map, |entry| entry.created_at);
        if map.len() >= MAX_PENDING_CHALLENGES {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        map.insert(
            challenge_id.clone(),
            PendingRegistration {
                created_at: Instant::now(),
                user_id,
                username,
                state,
            },
        );
        Ok(challenge_id)
    }

    fn take_registration(&self, challenge_id: &str) -> Option<PendingRegistration> {
        let mut map = self.registrations.lock().ok()?;
        prune_expired(&mut map, |entry| entry.created_at);
        let entry = map.remove(challenge_id)?;
        if entry.created_at.elapsed() >= CHALLENGE_TTL {
            return None;
        }
        Some(entry)
    }

    fn insert_authentication(
        &self,
        user_id: Uuid,
        username: String,
        tier: String,
        state: PasskeyAuthentication,
    ) -> Result<String, StatusCode> {
        let challenge_id = generate_session_token();
        let mut map = self
            .authentications
            .lock()
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        prune_expired(&mut map, |entry| entry.created_at);
        if map.len() >= MAX_PENDING_CHALLENGES {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        map.insert(
            challenge_id.clone(),
            PendingAuthentication {
                created_at: Instant::now(),
                user_id,
                username,
                tier,
                state,
            },
        );
        Ok(challenge_id)
    }

    fn take_authentication(&self, challenge_id: &str) -> Option<PendingAuthentication> {
        let mut map = self.authentications.lock().ok()?;
        prune_expired(&mut map, |entry| entry.created_at);
        let entry = map.remove(challenge_id)?;
        if entry.created_at.elapsed() >= CHALLENGE_TTL {
            return None;
        }
        Some(entry)
    }
}

fn prune_expired<T>(map: &mut HashMap<String, T>, created_at: impl Fn(&T) -> Instant) {
    let now = Instant::now();
    map.retain(|_, entry| now.duration_since(created_at(entry)) < CHALLENGE_TTL);
}

#[derive(Deserialize)]
struct RegisterFinishRequest {
    challenge_id: String,
    credential: RegisterPublicKeyCredential,
}

#[derive(Deserialize)]
struct LoginFinishRequest {
    challenge_id: String,
    credential: PublicKeyCredential,
}

#[derive(Serialize)]
struct ErrorResponse {
    error: &'static str,
}

fn json_error(status: StatusCode, message: &'static str) -> Response {
    (status, Json(ErrorResponse { error: message })).into_response()
}

/// Validates a username: 3–32 ASCII characters matching `[a-zA-Z0-9_-]`.
pub fn validate_username(username: &str) -> Result<(), &'static str> {
    if username.len() < MIN_USERNAME_LEN || username.len() > MAX_USERNAME_LEN {
        return Err("username must be between 3 and 32 characters");
    }
    if !username
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err("username may only contain ASCII letters, digits, '_' and '-'");
    }
    Ok(())
}

/// Enables the W3C WebAuthn Level 3 `prf` capability during registration.
///
/// Sending an empty `prf: {}` object allows authenticators (including desktop
/// and Android Credential Manager providers) to enable PRF on the credential
/// without rejecting creation on an `eval` payload.
fn inject_prf_registration_extension(challenge: &mut Value) -> Result<(), StatusCode> {
    let public_key = challenge
        .get_mut("publicKey")
        .and_then(Value::as_object_mut)
        .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;

    let extensions = public_key
        .entry("extensions")
        .or_insert_with(|| Value::Object(serde_json::Map::new()));

    let ext_map = extensions
        .as_object_mut()
        .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;

    ext_map.insert("prf".to_string(), serde_json::json!({}));
    Ok(())
}

/// Overrides `webauthn-rs` 0.5's default `residentKey: "discouraged"` on registration
/// so Android Credential Manager and desktop passkey managers create discoverable
/// (resident) passkeys without forcing `cross-platform` attachment.
fn enforce_discoverable_passkey_selection(challenge: &mut Value) -> Result<(), StatusCode> {
    let public_key = challenge
        .get_mut("publicKey")
        .and_then(Value::as_object_mut)
        .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;

    let selection = public_key
        .entry("authenticatorSelection")
        .or_insert_with(|| Value::Object(serde_json::Map::new()));

    let selection_map = selection
        .as_object_mut()
        .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;

    selection_map.insert(
        "residentKey".to_string(),
        Value::String("required".to_string()),
    );
    selection_map.insert("requireResidentKey".to_string(), Value::Bool(true));
    if !selection_map.contains_key("userVerification") {
        selection_map.insert(
            "userVerification".to_string(),
            Value::String("required".to_string()),
        );
    }
    if selection_map
        .get("authenticatorAttachment")
        .and_then(Value::as_str)
        == Some("cross-platform")
    {
        selection_map.remove("authenticatorAttachment");
    }

    Ok(())
}

/// Splices the W3C WebAuthn Level 3 `prf.eval.first` salt into authentication options.
///
/// `webauthn-rs` 0.5 only exposes CTAP2 `hmac-secret` directly, so we attach the
/// `prf` input block onto the serialized options JSON before returning it.
fn inject_prf_authentication_extension(challenge: &mut Value) -> Result<(), StatusCode> {
    let salt_b64 = URL_SAFE_NO_PAD.encode(PRF_EXTENSION_SALT);
    let public_key = challenge
        .get_mut("publicKey")
        .and_then(Value::as_object_mut)
        .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;

    let extensions = public_key
        .entry("extensions")
        .or_insert_with(|| Value::Object(serde_json::Map::new()));

    let ext_map = extensions
        .as_object_mut()
        .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;

    ext_map.insert(
        "prf".to_string(),
        serde_json::json!({
            "eval": {
                "first": salt_b64,
            }
        }),
    );

    Ok(())
}

/// Builds the `/api/v1/auth` sub-router using Axum 0.8 syntax.
pub fn auth_router() -> Router<AppState> {
    Router::new()
        .route("/register/start", post(register_start))
        .route("/register/finish", post(register_finish))
        .route("/login/start", post(login_start))
        .route("/login/finish", post(login_finish))
        .route("/logout", post(logout))
        .route("/me", get(me))
}

fn require_auth_deps(state: &AppState) -> Result<(&PgPool, &crate::auth::AuthConfig), Response> {
    let pool = state
        .db
        .as_ref()
        .ok_or_else(|| json_error(StatusCode::SERVICE_UNAVAILABLE, "database unavailable"))?;
    let auth = state
        .auth
        .as_ref()
        .ok_or_else(|| json_error(StatusCode::SERVICE_UNAVAILABLE, "auth unavailable"))?;
    Ok((pool, auth))
}

async fn register_start(
    State(state): State<AppState>,
    Json(payload): Json<RegisterStartRequest>,
) -> Response {
    let (pool, auth) = match require_auth_deps(&state) {
        Ok(deps) => deps,
        Err(resp) => return resp,
    };

    if let Err(msg) = validate_username(&payload.username) {
        return json_error(StatusCode::BAD_REQUEST, msg);
    }

    let exists: bool =
        match sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users WHERE username = $1::CITEXT)")
            .bind(&payload.username)
            .fetch_one(pool)
            .await
        {
            Ok(exists) => exists,
            Err(_) => {
                error!("username availability lookup failed");
                return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
            }
        };

    if exists {
        return json_error(StatusCode::CONFLICT, "username is already taken");
    }

    let user_id = Uuid::new_v4();
    let (ccr, reg_state) = match auth.webauthn.start_passkey_registration(
        user_id,
        &payload.username,
        &payload.username,
        None,
    ) {
        Ok(pair) => pair,
        Err(_) => {
            error!("failed to start passkey registration");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
        }
    };

    let mut challenge_json = match serde_json::to_value(&ccr) {
        Ok(value) => value,
        Err(_) => {
            error!("failed to serialize registration challenge");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
        }
    };

    if let Err(status) = inject_prf_registration_extension(&mut challenge_json) {
        return json_error(status, "internal error");
    }

    if let Err(status) = enforce_discoverable_passkey_selection(&mut challenge_json) {
        return json_error(status, "internal error");
    }

    let challenge_id =
        match state
            .challenges
            .insert_registration(user_id, payload.username, reg_state)
        {
            Ok(id) => id,
            Err(StatusCode::TOO_MANY_REQUESTS) => {
                return json_error(StatusCode::TOO_MANY_REQUESTS, "too many pending requests");
            }
            Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error"),
        };

    if let Some(obj) = challenge_json.as_object_mut() {
        obj.insert("challenge_id".to_string(), Value::String(challenge_id));
    } else {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
    }

    (StatusCode::OK, Json(challenge_json)).into_response()
}

async fn register_finish(
    State(state): State<AppState>,
    Json(payload): Json<RegisterFinishRequest>,
) -> Response {
    let (pool, auth) = match require_auth_deps(&state) {
        Ok(deps) => deps,
        Err(resp) => return resp,
    };

    let pending = match state.challenges.take_registration(&payload.challenge_id) {
        Some(pending) => pending,
        None => return json_error(StatusCode::BAD_REQUEST, "invalid or expired challenge"),
    };

    let passkey = match auth
        .webauthn
        .finish_passkey_registration(&payload.credential, &pending.state)
    {
        Ok(passkey) => passkey,
        Err(_) => return json_error(StatusCode::BAD_REQUEST, "passkey verification failed"),
    };

    let passkey_json = match serde_json::to_value(&passkey) {
        Ok(value) => value,
        Err(_) => {
            error!("failed to serialize verified passkey");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
        }
    };

    let mut tx = match pool.begin().await {
        Ok(tx) => tx,
        Err(_) => {
            error!("failed to begin registration transaction");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
        }
    };

    let tier: String =
        match sqlx::query_scalar("INSERT INTO users (id, username) VALUES ($1, $2) RETURNING tier")
            .bind(pending.user_id)
            .bind(&pending.username)
            .fetch_one(&mut *tx)
            .await
        {
            Ok(tier) => tier,
            Err(sqlx::Error::Database(db_err)) if db_err.code().as_deref() == Some("23505") => {
                return json_error(StatusCode::CONFLICT, "username is already taken");
            }
            Err(_) => {
                error!("failed to insert user during registration");
                return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
            }
        };

    let credential_id: Vec<u8> = passkey.cred_id().as_ref().to_vec();
    if let Err(err) = sqlx::query(
        "INSERT INTO passkey_credentials (credential_id, user_id, passkey_json) \
         VALUES ($1, $2, $3)",
    )
    .bind(credential_id)
    .bind(pending.user_id)
    .bind(passkey_json)
    .execute(&mut *tx)
    .await
    {
        if let sqlx::Error::Database(db_err) = err {
            if db_err.code().as_deref() == Some("23505") {
                return json_error(StatusCode::CONFLICT, "credential is already registered");
            }
        }
        error!("failed to insert passkey credential");
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
    }

    if tx.commit().await.is_err() {
        error!("failed to commit registration transaction");
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
    }

    let raw_token = match create_session(pool, pending.user_id).await {
        Ok(token) => token,
        Err(_) => {
            error!("failed to create session after registration");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
        }
    };

    let cookie = build_session_cookie(&raw_token, auth.secure_cookies);
    let cookie_header = match HeaderValue::from_str(&cookie) {
        Ok(val) => val,
        Err(_) => {
            error!("failed to build session cookie header");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
        }
    };

    let user = AuthUserResponse {
        id: pending.user_id.to_string(),
        username: pending.username,
        tier,
    };

    (
        StatusCode::CREATED,
        [(header::SET_COOKIE, cookie_header)],
        Json(user),
    )
        .into_response()
}

async fn login_start(
    State(state): State<AppState>,
    Json(payload): Json<LoginStartRequest>,
) -> Response {
    let (pool, auth) = match require_auth_deps(&state) {
        Ok(deps) => deps,
        Err(resp) => return resp,
    };

    if validate_username(&payload.username).is_err() {
        return json_error(StatusCode::UNAUTHORIZED, "authentication failed");
    }

    let user_row: Option<(Uuid, String, String)> = match sqlx::query_as(
        "SELECT id, username::TEXT, tier FROM users WHERE username = $1::CITEXT",
    )
    .bind(&payload.username)
    .fetch_optional(pool)
    .await
    {
        Ok(row) => row,
        Err(_) => {
            error!("user lookup failed during login");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
        }
    };

    let Some((user_id, username, tier)) = user_row else {
        return json_error(StatusCode::UNAUTHORIZED, "authentication failed");
    };

    let passkey_values: Vec<Value> =
        match sqlx::query_scalar("SELECT passkey_json FROM passkey_credentials WHERE user_id = $1")
            .bind(user_id)
            .fetch_all(pool)
            .await
        {
            Ok(rows) => rows,
            Err(_) => {
                error!("passkey lookup failed during login");
                return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
            }
        };

    let mut passkeys = Vec::with_capacity(passkey_values.len());
    for value in passkey_values {
        match serde_json::from_value::<Passkey>(value) {
            Ok(pk) => passkeys.push(pk),
            Err(_) => {
                error!("stored passkey failed to deserialize");
                return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
            }
        }
    }

    if passkeys.is_empty() {
        return json_error(StatusCode::UNAUTHORIZED, "authentication failed");
    }

    let (rcr, auth_state) = match auth.webauthn.start_passkey_authentication(&passkeys) {
        Ok(pair) => pair,
        Err(_) => {
            error!("failed to start passkey authentication");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
        }
    };

    let mut challenge_json = match serde_json::to_value(&rcr) {
        Ok(value) => value,
        Err(_) => {
            error!("failed to serialize authentication challenge");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
        }
    };

    if let Err(status) = inject_prf_authentication_extension(&mut challenge_json) {
        return json_error(status, "internal error");
    }

    let challenge_id = match state
        .challenges
        .insert_authentication(user_id, username, tier, auth_state)
    {
        Ok(id) => id,
        Err(StatusCode::TOO_MANY_REQUESTS) => {
            return json_error(StatusCode::TOO_MANY_REQUESTS, "too many pending requests");
        }
        Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error"),
    };

    if let Some(obj) = challenge_json.as_object_mut() {
        obj.insert("challenge_id".to_string(), Value::String(challenge_id));
    } else {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
    }

    (StatusCode::OK, Json(challenge_json)).into_response()
}

async fn login_finish(
    State(state): State<AppState>,
    Json(payload): Json<LoginFinishRequest>,
) -> Response {
    let (pool, auth) = match require_auth_deps(&state) {
        Ok(deps) => deps,
        Err(resp) => return resp,
    };

    let pending = match state.challenges.take_authentication(&payload.challenge_id) {
        Some(pending) => pending,
        None => return json_error(StatusCode::UNAUTHORIZED, "authentication failed"),
    };

    let auth_result = match auth
        .webauthn
        .finish_passkey_authentication(&payload.credential, &pending.state)
    {
        Ok(result) => result,
        Err(_) => return json_error(StatusCode::UNAUTHORIZED, "authentication failed"),
    };

    let mut tx = match pool.begin().await {
        Ok(tx) => tx,
        Err(_) => {
            error!("failed to begin login update transaction");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
        }
    };

    let cred_id_bytes: Vec<u8> = auth_result.cred_id().as_ref().to_vec();
    let stored_json: Option<Value> = match sqlx::query_scalar(
        "SELECT passkey_json FROM passkey_credentials \
         WHERE credential_id = $1 AND user_id = $2 FOR UPDATE",
    )
    .bind(&cred_id_bytes)
    .bind(pending.user_id)
    .fetch_optional(&mut *tx)
    .await
    {
        Ok(row) => row,
        Err(_) => {
            error!("failed to load passkey for counter update");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
        }
    };

    let Some(stored_json) = stored_json else {
        return json_error(StatusCode::UNAUTHORIZED, "authentication failed");
    };

    let mut passkey: Passkey = match serde_json::from_value(stored_json) {
        Ok(pk) => pk,
        Err(_) => {
            error!("stored passkey failed to deserialize during login finish");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
        }
    };

    match passkey.update_credential(&auth_result) {
        Some(true) => {
            let updated_json = match serde_json::to_value(&passkey) {
                Ok(val) => val,
                Err(_) => {
                    error!("failed to serialize updated passkey");
                    return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
                }
            };

            if sqlx::query(
                "UPDATE passkey_credentials SET passkey_json = $1 \
                 WHERE credential_id = $2 AND user_id = $3",
            )
            .bind(updated_json)
            .bind(&cred_id_bytes)
            .bind(pending.user_id)
            .execute(&mut *tx)
            .await
            .is_err()
            {
                error!("failed to persist updated passkey counter");
                return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
            }
        }
        Some(false) => {}
        None => {
            // Credential counter rollback or mismatch indicates possible cloned authenticator.
            return json_error(StatusCode::UNAUTHORIZED, "authentication failed");
        }
    }

    if tx.commit().await.is_err() {
        error!("failed to commit login update transaction");
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
    }

    let raw_token = match create_session(pool, pending.user_id).await {
        Ok(token) => token,
        Err(_) => {
            error!("failed to create session after login");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
        }
    };

    let cookie = build_session_cookie(&raw_token, auth.secure_cookies);
    let cookie_header = match HeaderValue::from_str(&cookie) {
        Ok(val) => val,
        Err(_) => {
            error!("failed to build session cookie header");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
        }
    };

    let user = AuthUserResponse {
        id: pending.user_id.to_string(),
        username: pending.username,
        tier: pending.tier,
    };

    (
        StatusCode::OK,
        [(header::SET_COOKIE, cookie_header)],
        Json(user),
    )
        .into_response()
}

async fn logout(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let secure_cookies = state
        .auth
        .as_ref()
        .map(|auth| auth.secure_cookies)
        .unwrap_or(true);

    if let (Some(pool), Some(raw_token)) = (state.db.as_ref(), extract_session_token(&headers)) {
        if delete_session_by_token(pool, &raw_token).await.is_err() {
            error!("failed to delete session during logout");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
        }
    }

    let clear_cookie = build_clear_session_cookie(secure_cookies);
    let cookie_header = match HeaderValue::from_str(&clear_cookie) {
        Ok(val) => val,
        Err(_) => {
            error!("failed to build clear cookie header");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
        }
    };

    (
        StatusCode::NO_CONTENT,
        [(header::SET_COOKIE, cookie_header)],
    )
        .into_response()
}

async fn me(user: AuthenticatedUser) -> Json<AuthUserResponse> {
    Json(AuthUserResponse {
        id: user.user_id.to_string(),
        username: user.username,
        tier: user.tier,
    })
}

#[cfg(test)]
mod tests {
    use super::{
        enforce_discoverable_passkey_selection, inject_prf_authentication_extension,
        inject_prf_registration_extension, validate_username, PRF_EXTENSION_SALT,
    };
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;

    #[test]
    fn registration_prf_extension_is_empty_object() {
        let mut challenge = serde_json::json!({
            "publicKey": {
                "challenge": "abc"
            }
        });

        inject_prf_registration_extension(&mut challenge)
            .expect("inject registration PRF extension");

        assert_eq!(
            challenge.pointer("/publicKey/extensions/prf"),
            Some(&serde_json::json!({}))
        );
    }

    #[test]
    fn registration_requires_discoverable_resident_key() {
        let mut challenge = serde_json::json!({
            "publicKey": {
                "challenge": "abc",
                "authenticatorSelection": {
                    "residentKey": "discouraged",
                    "requireResidentKey": false,
                    "userVerification": "required",
                    "authenticatorAttachment": "cross-platform"
                }
            }
        });

        inject_prf_registration_extension(&mut challenge)
            .expect("inject registration PRF extension");
        enforce_discoverable_passkey_selection(&mut challenge)
            .expect("enforce discoverable passkey selection");

        assert_eq!(
            challenge.pointer("/publicKey/authenticatorSelection/residentKey"),
            Some(&serde_json::json!("required"))
        );
        assert_eq!(
            challenge.pointer("/publicKey/authenticatorSelection/requireResidentKey"),
            Some(&serde_json::json!(true))
        );
        assert_eq!(
            challenge.pointer("/publicKey/authenticatorSelection/userVerification"),
            Some(&serde_json::json!("required"))
        );
        assert_eq!(
            challenge.pointer("/publicKey/authenticatorSelection/authenticatorAttachment"),
            None
        );
        assert_eq!(
            challenge.pointer("/publicKey/extensions/prf"),
            Some(&serde_json::json!({}))
        );
    }

    #[test]
    fn authentication_prf_extension_includes_domain_salt() {
        let mut challenge = serde_json::json!({
            "publicKey": {
                "challenge": "xyz"
            }
        });

        inject_prf_authentication_extension(&mut challenge)
            .expect("inject authentication PRF extension");

        let expected_salt = URL_SAFE_NO_PAD.encode(PRF_EXTENSION_SALT);
        assert_eq!(
            challenge.pointer("/publicKey/extensions/prf/eval/first"),
            Some(&serde_json::Value::String(expected_salt))
        );
    }

    #[test]
    fn validate_username_remains_strict() {
        assert!(validate_username("alice_01").is_ok());
        assert!(validate_username(" alice").is_err());
        assert!(validate_username("alice ").is_err());
        assert!(validate_username("ab").is_err());
    }
}
