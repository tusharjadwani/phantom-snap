use crate::auth::session::{
    build_session_cookie, create_session, generate_session_token, AuthenticatedUser,
};
use crate::AppState;
use axum::extract::State;
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::Serialize;
use sha2::{Digest, Sha256};
use shared_proto::{
    AuthUserResponse, DeviceLinkApproveRequest, DeviceLinkCodeRequest, DeviceLinkInspectRequest,
    DeviceLinkInspectResponse, DeviceLinkPollRequest, DeviceLinkPollResponse,
    DeviceLinkStartResponse,
};
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use tracing::error;
use uuid::Uuid;

pub const LINK_TTL: Duration = Duration::from_secs(90);
pub const MAX_PENDING_LINKS: usize = 2_000;
const INVALID_LINK_MESSAGE: &str = "invalid or expired link request";
const RATE_LIMIT_MESSAGE: &str = "too many pairing code attempts";
const PAIRING_CODE_ALPHABET: &[u8] = b"23456789ABCDEFGHJKMNPQRSTVWXYZ";
const PAIRING_CODE_LEN: usize = 8;
const CODE_RATE_LIMIT_WINDOW: Duration = Duration::from_secs(60);
const CODE_RATE_LIMIT_MAX_REQUESTS: usize = 10;

#[derive(Serialize)]
struct ErrorResponse {
    error: &'static str,
}

fn json_error(status: StatusCode, message: &'static str) -> Response {
    (status, Json(ErrorResponse { error: message })).into_response()
}

fn hash_secret(value: &str) -> [u8; 32] {
    let digest = Sha256::digest(value.as_bytes());
    let mut out = [0_u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn generate_verification_code() -> String {
    let mut buf = [0_u8; 4];
    OsRng.fill_bytes(&mut buf);
    let num = u32::from_be_bytes(buf) % 1_000_000;
    format!("{:03}-{:03}", num / 1_000, num % 1_000)
}

/// Generates a CSPRNG 8-character Crockford-style pairing code (normalized and `XXXX-XXXX` formatted).
fn generate_pairing_code() -> (String, String) {
    let alphabet_len = PAIRING_CODE_ALPHABET.len();
    let max_unbiased = (256 / alphabet_len) * alphabet_len;
    let mut chars = Vec::with_capacity(PAIRING_CODE_LEN);
    let mut byte = [0_u8; 1];

    while chars.len() < PAIRING_CODE_LEN {
        OsRng.fill_bytes(&mut byte);
        let val = usize::from(byte[0]);
        if val < max_unbiased {
            chars.push(PAIRING_CODE_ALPHABET[val % alphabet_len] as char);
        }
    }

    let normalized: String = chars.iter().collect();
    let formatted = format!("{}-{}", &normalized[..4], &normalized[4..]);
    (normalized, formatted)
}

/// Normalizes user input by trimming, uppercasing, and stripping hyphens and spaces.
/// Returns `Some(normalized_8_chars)` only if every character is in `PAIRING_CODE_ALPHABET`.
pub fn normalize_pairing_code(raw: &str) -> Option<String> {
    let mut normalized = String::with_capacity(PAIRING_CODE_LEN);
    for ch in raw.trim().chars() {
        if ch == '-' || ch == ' ' {
            continue;
        }
        let upper = ch.to_ascii_uppercase();
        if !upper.is_ascii() || !PAIRING_CODE_ALPHABET.contains(&(upper as u8)) {
            return None;
        }
        normalized.push(upper);
        if normalized.len() > PAIRING_CODE_LEN {
            return None;
        }
    }
    if normalized.len() == PAIRING_CODE_LEN {
        Some(normalized)
    } else {
        None
    }
}

enum LinkState {
    Pending,
    Approved { user_id: Uuid },
}

struct PendingLink {
    created_at: Instant,
    poll_secret_hash: [u8; 32],
    approve_code_hash: [u8; 32],
    pairing_code_hash: [u8; 32],
    verification_code: String,
    state: LinkState,
}

/// In-memory bounded, single-use QR & short-code device-link store with strict 90s TTL.
/// Stores only SHA-256 digests of `poll_secret`, `approve_code`, and normalized `pairing_code`.
#[derive(Clone, Default)]
pub struct DeviceLinkStore {
    links: Arc<Mutex<HashMap<String, PendingLink>>>,
    code_rate_limits: Arc<Mutex<HashMap<Uuid, VecDeque<Instant>>>>,
}

impl DeviceLinkStore {
    pub fn new() -> Self {
        Self::default()
    }

    fn prune_expired(map: &mut HashMap<String, PendingLink>) {
        let now = Instant::now();
        map.retain(|_, entry| now.duration_since(entry.created_at) < LINK_TTL);
    }

    fn check_and_record_code_attempt(&self, user_id: Uuid) -> bool {
        let Ok(mut limits) = self.code_rate_limits.lock() else {
            return false;
        };
        let now = Instant::now();
        limits.retain(|_, timestamps| {
            while let Some(&front) = timestamps.front() {
                if now.duration_since(front) >= CODE_RATE_LIMIT_WINDOW {
                    timestamps.pop_front();
                } else {
                    break;
                }
            }
            !timestamps.is_empty()
        });

        let bucket = limits.entry(user_id).or_default();
        if bucket.len() >= CODE_RATE_LIMIT_MAX_REQUESTS {
            return false;
        }
        bucket.push_back(now);
        true
    }

    fn create_link(&self) -> Result<DeviceLinkStartResponse, StatusCode> {
        let link_id = generate_session_token();
        let poll_secret = generate_session_token();
        let approve_code = generate_session_token();
        let verification_code = generate_verification_code();

        let poll_secret_hash = hash_secret(&poll_secret);
        let approve_code_hash = hash_secret(&approve_code);

        let mut map = self
            .links
            .lock()
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        Self::prune_expired(&mut map);
        if map.len() >= MAX_PENDING_LINKS {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }

        let (pairing_code, pairing_code_hash) = loop {
            let (normalized, formatted) = generate_pairing_code();
            let candidate_hash = hash_secret(&normalized);
            let exists = map
                .values()
                .any(|entry| bool::from(entry.pairing_code_hash.ct_eq(&candidate_hash)));
            if !exists {
                break (formatted, candidate_hash);
            }
        };

        map.insert(
            link_id.clone(),
            PendingLink {
                created_at: Instant::now(),
                poll_secret_hash,
                approve_code_hash,
                pairing_code_hash,
                verification_code: verification_code.clone(),
                state: LinkState::Pending,
            },
        );

        Ok(DeviceLinkStartResponse {
            link_id,
            poll_secret,
            approve_code,
            pairing_code,
            verification_code,
            expires_in_secs: LINK_TTL.as_secs(),
        })
    }

    fn inspect_link(&self, link_id: &str, approve_code: &str) -> Option<DeviceLinkInspectResponse> {
        let candidate_hash = hash_secret(approve_code);
        let mut map = self.links.lock().ok()?;
        Self::prune_expired(&mut map);

        let entry = map.get(link_id)?;
        if entry.created_at.elapsed() >= LINK_TTL {
            return None;
        }
        if !matches!(entry.state, LinkState::Pending) {
            return None;
        }
        if !bool::from(candidate_hash.ct_eq(&entry.approve_code_hash)) {
            return None;
        }

        let remaining = LINK_TTL.saturating_sub(entry.created_at.elapsed());
        Some(DeviceLinkInspectResponse {
            verification_code: entry.verification_code.clone(),
            expires_in_secs: remaining.as_secs(),
        })
    }

    fn inspect_by_code(&self, raw_code: &str) -> Option<DeviceLinkInspectResponse> {
        let normalized = normalize_pairing_code(raw_code)?;
        let candidate_hash = hash_secret(&normalized);
        let mut map = self.links.lock().ok()?;
        Self::prune_expired(&mut map);

        // Scan all pending entries with constant-time equality without early exit.
        let mut matched: Option<DeviceLinkInspectResponse> = None;
        for entry in map.values() {
            let is_hash_match = bool::from(candidate_hash.ct_eq(&entry.pairing_code_hash));
            let is_pending = matches!(entry.state, LinkState::Pending);
            let is_unexpired = entry.created_at.elapsed() < LINK_TTL;
            if is_hash_match && is_pending && is_unexpired {
                let remaining = LINK_TTL.saturating_sub(entry.created_at.elapsed());
                matched = Some(DeviceLinkInspectResponse {
                    verification_code: entry.verification_code.clone(),
                    expires_in_secs: remaining.as_secs(),
                });
            }
        }
        matched
    }

    fn approve_link(&self, link_id: &str, approve_code: &str, user_id: Uuid) -> bool {
        let candidate_hash = hash_secret(approve_code);
        let Ok(mut map) = self.links.lock() else {
            return false;
        };
        Self::prune_expired(&mut map);

        let Some(entry) = map.get_mut(link_id) else {
            return false;
        };
        if entry.created_at.elapsed() >= LINK_TTL {
            return false;
        }
        if !matches!(entry.state, LinkState::Pending) {
            return false;
        }
        if !bool::from(candidate_hash.ct_eq(&entry.approve_code_hash)) {
            return false;
        }

        entry.state = LinkState::Approved { user_id };
        true
    }

    fn approve_by_code(&self, raw_code: &str, user_id: Uuid) -> bool {
        let Some(normalized) = normalize_pairing_code(raw_code) else {
            return false;
        };
        let candidate_hash = hash_secret(&normalized);
        let Ok(mut map) = self.links.lock() else {
            return false;
        };
        Self::prune_expired(&mut map);

        // Scan all pending entries with constant-time equality without early exit.
        let mut approved = false;
        for entry in map.values_mut() {
            let is_hash_match = bool::from(candidate_hash.ct_eq(&entry.pairing_code_hash));
            let is_pending = matches!(entry.state, LinkState::Pending);
            let is_unexpired = entry.created_at.elapsed() < LINK_TTL;
            if is_hash_match && is_pending && is_unexpired {
                entry.state = LinkState::Approved { user_id };
                approved = true;
            }
        }
        approved
    }

    fn poll_link(&self, link_id: &str, poll_secret: &str) -> Option<Option<Uuid>> {
        let candidate_hash = hash_secret(poll_secret);
        let mut map = self.links.lock().ok()?;
        Self::prune_expired(&mut map);

        let entry = map.get(link_id)?;
        if entry.created_at.elapsed() >= LINK_TTL {
            return None;
        }
        if !bool::from(candidate_hash.ct_eq(&entry.poll_secret_hash)) {
            return None;
        }

        match entry.state {
            LinkState::Pending => Some(None),
            LinkState::Approved { user_id } => {
                // Strictly single-use: atomically remove before issuing a session cookie.
                map.remove(link_id);
                Some(Some(user_id))
            }
        }
    }
}

/// `POST /api/v1/auth/link/start` (unauthenticated).
pub async fn link_start(State(state): State<AppState>) -> Response {
    match state.device_links.create_link() {
        Ok(payload) => (StatusCode::OK, Json(payload)).into_response(),
        Err(StatusCode::TOO_MANY_REQUESTS) => {
            json_error(StatusCode::TOO_MANY_REQUESTS, "too many pending requests")
        }
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error"),
    }
}

/// `POST /api/v1/auth/link/inspect` (requires `AuthenticatedUser`).
pub async fn link_inspect(
    _user: AuthenticatedUser,
    State(state): State<AppState>,
    Json(payload): Json<DeviceLinkInspectRequest>,
) -> Response {
    match state
        .device_links
        .inspect_link(&payload.link_id, &payload.approve_code)
    {
        Some(resp) => (StatusCode::OK, Json(resp)).into_response(),
        None => json_error(StatusCode::BAD_REQUEST, INVALID_LINK_MESSAGE),
    }
}

/// `POST /api/v1/auth/link/approve` (requires `AuthenticatedUser`).
pub async fn link_approve(
    user: AuthenticatedUser,
    State(state): State<AppState>,
    Json(payload): Json<DeviceLinkApproveRequest>,
) -> Response {
    if state
        .device_links
        .approve_link(&payload.link_id, &payload.approve_code, user.user_id)
    {
        StatusCode::NO_CONTENT.into_response()
    } else {
        json_error(StatusCode::BAD_REQUEST, INVALID_LINK_MESSAGE)
    }
}

/// `POST /api/v1/auth/link/inspect-code` (requires `AuthenticatedUser`, rate-limited).
pub async fn link_inspect_code(
    user: AuthenticatedUser,
    State(state): State<AppState>,
    Json(payload): Json<DeviceLinkCodeRequest>,
) -> Response {
    if !state
        .device_links
        .check_and_record_code_attempt(user.user_id)
    {
        return json_error(StatusCode::TOO_MANY_REQUESTS, RATE_LIMIT_MESSAGE);
    }

    match state.device_links.inspect_by_code(&payload.pairing_code) {
        Some(resp) => (StatusCode::OK, Json(resp)).into_response(),
        None => json_error(StatusCode::BAD_REQUEST, INVALID_LINK_MESSAGE),
    }
}

/// `POST /api/v1/auth/link/approve-code` (requires `AuthenticatedUser`, rate-limited).
pub async fn link_approve_code(
    user: AuthenticatedUser,
    State(state): State<AppState>,
    Json(payload): Json<DeviceLinkCodeRequest>,
) -> Response {
    if !state
        .device_links
        .check_and_record_code_attempt(user.user_id)
    {
        return json_error(StatusCode::TOO_MANY_REQUESTS, RATE_LIMIT_MESSAGE);
    }

    if state
        .device_links
        .approve_by_code(&payload.pairing_code, user.user_id)
    {
        StatusCode::NO_CONTENT.into_response()
    } else {
        json_error(StatusCode::BAD_REQUEST, INVALID_LINK_MESSAGE)
    }
}

/// `POST /api/v1/auth/link/poll` (unauthenticated; authenticated via `poll_secret`).
pub async fn link_poll(
    State(state): State<AppState>,
    Json(payload): Json<DeviceLinkPollRequest>,
) -> Response {
    let Some(poll_result) = state
        .device_links
        .poll_link(&payload.link_id, &payload.poll_secret)
    else {
        return json_error(StatusCode::BAD_REQUEST, INVALID_LINK_MESSAGE);
    };

    let Some(user_id) = poll_result else {
        return (
            StatusCode::OK,
            Json(DeviceLinkPollResponse {
                status: "pending".to_string(),
                user: None,
            }),
        )
            .into_response();
    };

    let Some(pool) = state.db.as_ref() else {
        return json_error(StatusCode::SERVICE_UNAVAILABLE, "database unavailable");
    };
    let secure_cookies = state
        .auth
        .as_ref()
        .map(|auth| auth.secure_cookies)
        .unwrap_or(true);

    let user_row: Option<(String, String)> =
        match sqlx::query_as("SELECT username::TEXT, tier FROM users WHERE id = $1")
            .bind(user_id)
            .fetch_optional(pool)
            .await
        {
            Ok(row) => row,
            Err(_) => {
                error!("user lookup failed during device link poll");
                return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
            }
        };

    let Some((username, tier)) = user_row else {
        return json_error(StatusCode::BAD_REQUEST, INVALID_LINK_MESSAGE);
    };

    let raw_token = match create_session(pool, user_id).await {
        Ok(token) => token,
        Err(_) => {
            error!("failed to create session during device link poll");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
        }
    };

    let cookie = build_session_cookie(&raw_token, secure_cookies);
    let cookie_header = match HeaderValue::from_str(&cookie) {
        Ok(val) => val,
        Err(_) => {
            error!("failed to build session cookie header during device link poll");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
        }
    };

    let resp = DeviceLinkPollResponse {
        status: "approved".to_string(),
        user: Some(AuthUserResponse {
            id: user_id.to_string(),
            username,
            tier,
        }),
    };

    (
        StatusCode::OK,
        [(header::SET_COOKIE, cookie_header)],
        Json(resp),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::{normalize_pairing_code, DeviceLinkStore, CODE_RATE_LIMIT_MAX_REQUESTS};
    use uuid::Uuid;

    #[test]
    fn verification_code_has_nnn_nnn_format() {
        let store = DeviceLinkStore::new();
        let created = store.create_link().expect("create link");
        assert_eq!(created.verification_code.len(), 7);
        assert_eq!(created.verification_code.as_bytes()[3], b'-');
        assert!(created
            .verification_code
            .bytes()
            .enumerate()
            .all(|(i, b)| i == 3 || b.is_ascii_digit()));
    }

    #[test]
    fn pairing_code_uses_unambiguous_alphabet_and_normalizes_input() {
        let store = DeviceLinkStore::new();
        let created = store.create_link().expect("create link");
        assert_eq!(created.pairing_code.len(), 9);
        assert_eq!(created.pairing_code.as_bytes()[4], b'-');

        let normalized = normalize_pairing_code(&created.pairing_code).expect("normalize valid");
        assert_eq!(normalized.len(), 8);
        assert_eq!(
            normalize_pairing_code(&format!("  {}  ", normalized.to_ascii_lowercase())),
            Some(normalized)
        );
        // Reject ambiguous / invalid characters and wrong length.
        assert!(normalize_pairing_code("01IL-OU23").is_none());
        assert!(normalize_pairing_code("2345-678").is_none());
        assert!(normalize_pairing_code("2345-6789A").is_none());
    }

    #[test]
    fn inspect_and_approve_by_code_are_single_use_and_rate_limited() {
        let store = DeviceLinkStore::new();
        let user_id = Uuid::new_v4();
        let created = store.create_link().expect("create link");
        let lower_no_hyphen = created.pairing_code.replace('-', "").to_ascii_lowercase();

        assert!(store.inspect_by_code("2222-2222").is_none());
        assert!(!store.approve_by_code("2222-2222", user_id));

        let inspected = store
            .inspect_by_code(&lower_no_hyphen)
            .expect("inspect valid pairing code");
        assert_eq!(inspected.verification_code, created.verification_code);

        assert!(store.approve_by_code(&lower_no_hyphen, user_id));
        assert!(store.inspect_by_code(&created.pairing_code).is_none());
        assert!(!store.approve_by_code(&created.pairing_code, user_id));

        assert_eq!(
            store.poll_link(&created.link_id, &created.poll_secret),
            Some(Some(user_id))
        );

        let limited_user = Uuid::new_v4();
        for _ in 0..CODE_RATE_LIMIT_MAX_REQUESTS {
            assert!(store.check_and_record_code_attempt(limited_user));
        }
        assert!(!store.check_and_record_code_attempt(limited_user));
    }

    #[test]
    fn approve_and_poll_are_single_use_and_verify_secrets() {
        let store = DeviceLinkStore::new();
        let user_id = Uuid::new_v4();
        let created = store.create_link().expect("create link");

        assert!(store
            .inspect_link(&created.link_id, "wrong_approve")
            .is_none());
        assert!(!store.approve_link(&created.link_id, "wrong_approve", user_id));
        assert!(store.poll_link(&created.link_id, "wrong_poll").is_none());

        let inspected = store
            .inspect_link(&created.link_id, &created.approve_code)
            .expect("inspect valid link");
        assert_eq!(inspected.verification_code, created.verification_code);

        assert_eq!(
            store.poll_link(&created.link_id, &created.poll_secret),
            Some(None)
        );

        assert!(store.approve_link(&created.link_id, &created.approve_code, user_id));
        // Once approved, it can no longer be inspected or approved again.
        assert!(store
            .inspect_link(&created.link_id, &created.approve_code)
            .is_none());
        assert!(!store.approve_link(&created.link_id, &created.approve_code, user_id));

        assert_eq!(
            store.poll_link(&created.link_id, &created.poll_secret),
            Some(Some(user_id))
        );
        // Second poll must fail (single-use).
        assert!(store
            .poll_link(&created.link_id, &created.poll_secret)
            .is_none());
    }
}
