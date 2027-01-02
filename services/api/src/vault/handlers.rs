use crate::auth::AuthenticatedUser;
use crate::AppState;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use shared_proto::{InitVaultRequest, VaultKeySlotDto, VaultSlotsResponse};
use sqlx::PgPool;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use tracing::error;
use uuid::Uuid;

const KDF_PIN_ARGON2ID: &str = "pin-argon2id-wasm";
const KDF_WEBAUTHN_PRF: &str = "webauthn-prf";
const EXPECTED_SALT_BYTES: usize = 16;
const EXPECTED_IV_BYTES: usize = 12;
const EXPECTED_WRAPPED_KEY_BYTES: usize = 48;

type VaultSlotRow = (
    Uuid,
    String,
    Option<Vec<u8>>,
    Vec<u8>,
    Vec<u8>,
    Vec<u8>,
    OffsetDateTime,
);

struct ValidatedSlot {
    slot_id: Uuid,
    kdf: &'static str,
    credential_id: Option<Vec<u8>>,
    salt: Vec<u8>,
    iv: Vec<u8>,
    wrapped_key: Vec<u8>,
}

/// Builds the `/api/v1/vault` router.
pub fn vault_router() -> Router<AppState> {
    Router::new()
        .route("/slots", get(get_vault_slots).post(upsert_vault_slot))
        .route("/init", post(init_vault))
}

fn error_response(status: StatusCode, message: &str) -> Response {
    (status, Json(serde_json::json!({ "error": message }))).into_response()
}

fn require_db(state: &AppState) -> Result<&PgPool, Response> {
    state
        .db
        .as_ref()
        .ok_or_else(|| error_response(StatusCode::SERVICE_UNAVAILABLE, "database unavailable"))
}

fn decode_b64url_exact(raw: &str, expected_len: usize, field: &str) -> Result<Vec<u8>, Response> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(error_response(
            StatusCode::BAD_REQUEST,
            &format!("{field} is required"),
        ));
    }
    let decoded = URL_SAFE_NO_PAD.decode(trimmed).map_err(|_| {
        error_response(
            StatusCode::BAD_REQUEST,
            &format!("{field} must be valid unpadded base64url"),
        )
    })?;
    if decoded.len() != expected_len {
        return Err(error_response(
            StatusCode::BAD_REQUEST,
            &format!("{field} must decode to exactly {expected_len} bytes"),
        ));
    }
    Ok(decoded)
}

fn decode_credential_id(raw: &str) -> Result<Vec<u8>, Response> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(error_response(
            StatusCode::BAD_REQUEST,
            "credential_id must not be empty",
        ));
    }
    let decoded = URL_SAFE_NO_PAD.decode(trimmed).map_err(|_| {
        error_response(
            StatusCode::BAD_REQUEST,
            "credential_id must be valid unpadded base64url",
        )
    })?;
    if decoded.is_empty() {
        return Err(error_response(
            StatusCode::BAD_REQUEST,
            "credential_id must not be empty",
        ));
    }
    Ok(decoded)
}

fn validate_slot_dto(dto: &VaultKeySlotDto) -> Result<ValidatedSlot, Response> {
    let slot_id = Uuid::parse_str(dto.slot_id.trim())
        .map_err(|_| error_response(StatusCode::BAD_REQUEST, "slot_id must be a valid UUID"))?;

    let kdf: &'static str = match dto.kdf.as_str() {
        KDF_PIN_ARGON2ID => KDF_PIN_ARGON2ID,
        KDF_WEBAUTHN_PRF => KDF_WEBAUTHN_PRF,
        _ => {
            return Err(error_response(
                StatusCode::BAD_REQUEST,
                "kdf must be 'pin-argon2id-wasm' or 'webauthn-prf'",
            ));
        }
    };

    let credential_id = match (kdf, dto.credential_id.as_deref()) {
        (KDF_PIN_ARGON2ID, None) => None,
        (KDF_PIN_ARGON2ID, Some(_)) => {
            return Err(error_response(
                StatusCode::BAD_REQUEST,
                "pin-argon2id-wasm slot must not specify credential_id",
            ));
        }
        (KDF_WEBAUTHN_PRF, Some(raw_cred)) => Some(decode_credential_id(raw_cred)?),
        (KDF_WEBAUTHN_PRF, None) => {
            return Err(error_response(
                StatusCode::BAD_REQUEST,
                "webauthn-prf slot requires credential_id",
            ));
        }
        _ => unreachable!(),
    };

    let salt = decode_b64url_exact(&dto.salt_b64, EXPECTED_SALT_BYTES, "salt_b64")?;
    let iv = decode_b64url_exact(&dto.iv_b64, EXPECTED_IV_BYTES, "iv_b64")?;
    let wrapped_key = decode_b64url_exact(
        &dto.wrapped_key_b64,
        EXPECTED_WRAPPED_KEY_BYTES,
        "wrapped_key_b64",
    )?;

    Ok(ValidatedSlot {
        slot_id,
        kdf,
        credential_id,
        salt,
        iv,
        wrapped_key,
    })
}

fn row_to_dto(row: VaultSlotRow) -> VaultKeySlotDto {
    let (slot_id, kdf, credential_id, salt, iv, wrapped_key, created_at) = row;
    VaultKeySlotDto {
        slot_id: slot_id.to_string(),
        kdf,
        credential_id: credential_id.map(|bytes| URL_SAFE_NO_PAD.encode(bytes)),
        salt_b64: URL_SAFE_NO_PAD.encode(salt),
        iv_b64: URL_SAFE_NO_PAD.encode(iv),
        wrapped_key_b64: URL_SAFE_NO_PAD.encode(wrapped_key),
        created_at: created_at.format(&Rfc3339).ok(),
    }
}

fn is_unique_violation(err: &sqlx::Error) -> bool {
    matches!(
        err,
        sqlx::Error::Database(db_err) if db_err.code().as_deref() == Some("23505")
    )
}

async fn verify_credential_owned(
    pool: &PgPool,
    user_id: Uuid,
    credential_id: &[u8],
) -> Result<bool, sqlx::Error> {
    let exists: Option<i32> = sqlx::query_scalar(
        "SELECT 1 FROM passkey_credentials WHERE credential_id = $1 AND user_id = $2",
    )
    .bind(credential_id)
    .bind(user_id)
    .fetch_optional(pool)
    .await?;
    Ok(exists.is_some())
}

async fn get_vault_slots(State(state): State<AppState>, user: AuthenticatedUser) -> Response {
    let pool = match require_db(&state) {
        Ok(pool) => pool,
        Err(resp) => return resp,
    };

    let rows: Vec<VaultSlotRow> = match sqlx::query_as(
        "SELECT slot_id, kdf, credential_id, salt, iv, wrapped_key, created_at \
         FROM user_vault_slots \
         WHERE user_id = $1 \
         ORDER BY created_at ASC",
    )
    .bind(user.user_id)
    .fetch_all(pool)
    .await
    {
        Ok(rows) => rows,
        Err(_) => {
            error!("failed to load user vault slots");
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "failed to load vault slots",
            );
        }
    };

    let slots: Vec<VaultKeySlotDto> = rows.into_iter().map(row_to_dto).collect();
    let configured = slots.iter().any(|slot| slot.kdf == KDF_PIN_ARGON2ID);

    (
        StatusCode::OK,
        Json(VaultSlotsResponse { configured, slots }),
    )
        .into_response()
}

async fn init_vault(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Json(payload): Json<InitVaultRequest>,
) -> Response {
    let pool = match require_db(&state) {
        Ok(pool) => pool,
        Err(resp) => return resp,
    };

    if payload.slots.is_empty() || payload.slots.len() > 2 {
        return error_response(
            StatusCode::BAD_REQUEST,
            "init requires 1 PIN slot and 0 or 1 passkey PRF slot",
        );
    }

    let mut validated: Vec<ValidatedSlot> = Vec::with_capacity(payload.slots.len());
    let mut pin_count = 0usize;
    let mut prf_count = 0usize;

    for dto in &payload.slots {
        let slot = match validate_slot_dto(dto) {
            Ok(slot) => slot,
            Err(resp) => return resp,
        };
        if slot.kdf == KDF_PIN_ARGON2ID {
            pin_count += 1;
        } else {
            prf_count += 1;
        }
        validated.push(slot);
    }

    if pin_count != 1 || prf_count > 1 {
        return error_response(
            StatusCode::BAD_REQUEST,
            "init requires exactly 1 pin-argon2id-wasm slot and 0 or 1 webauthn-prf slot",
        );
    }

    if validated.len() == 2 && validated[0].slot_id == validated[1].slot_id {
        return error_response(
            StatusCode::BAD_REQUEST,
            "each vault slot must have a unique slot_id",
        );
    }

    for slot in &validated {
        if let Some(cred_id) = slot.credential_id.as_deref() {
            match verify_credential_owned(pool, user.user_id, cred_id).await {
                Ok(true) => {}
                Ok(false) => {
                    return error_response(
                        StatusCode::BAD_REQUEST,
                        "credential_id does not belong to this account",
                    );
                }
                Err(_) => {
                    error!("failed to verify passkey ownership during vault init");
                    return error_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "failed to verify passkey credential",
                    );
                }
            }
        }
    }

    let mut tx = match pool.begin().await {
        Ok(tx) => tx,
        Err(_) => {
            error!("failed to start vault init transaction");
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "failed to initialize vault",
            );
        }
    };

    let existing: Option<i32> =
        match sqlx::query_scalar("SELECT 1 FROM user_vault_slots WHERE user_id = $1 LIMIT 1")
            .bind(user.user_id)
            .fetch_optional(&mut *tx)
            .await
        {
            Ok(row) => row,
            Err(_) => {
                error!("failed to check existing vault slots");
                return error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "failed to initialize vault",
                );
            }
        };

    if existing.is_some() {
        return error_response(StatusCode::CONFLICT, "vault is already initialized");
    }

    let mut saved_slots: Vec<VaultKeySlotDto> = Vec::with_capacity(validated.len());
    for slot in validated {
        let row: VaultSlotRow = match sqlx::query_as(
            "INSERT INTO user_vault_slots (slot_id, user_id, kdf, credential_id, salt, iv, wrapped_key) \
             VALUES ($1, $2, $3, $4, $5, $6, $7) \
             RETURNING slot_id, kdf, credential_id, salt, iv, wrapped_key, created_at",
        )
        .bind(slot.slot_id)
        .bind(user.user_id)
        .bind(slot.kdf)
        .bind(slot.credential_id)
        .bind(slot.salt)
        .bind(slot.iv)
        .bind(slot.wrapped_key)
        .fetch_one(&mut *tx)
        .await
        {
            Ok(row) => row,
            Err(err) if is_unique_violation(&err) => {
                return error_response(StatusCode::CONFLICT, "vault is already initialized");
            }
            Err(_) => {
                error!("failed to insert vault slot during init");
                return error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "failed to initialize vault",
                );
            }
        };
        saved_slots.push(row_to_dto(row));
    }

    if tx.commit().await.is_err() {
        error!("failed to commit vault init transaction");
        return error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to initialize vault",
        );
    }

    (
        StatusCode::CREATED,
        Json(VaultSlotsResponse {
            configured: true,
            slots: saved_slots,
        }),
    )
        .into_response()
}

async fn upsert_vault_slot(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Json(payload): Json<VaultKeySlotDto>,
) -> Response {
    let pool = match require_db(&state) {
        Ok(pool) => pool,
        Err(resp) => return resp,
    };

    let slot = match validate_slot_dto(&payload) {
        Ok(slot) => slot,
        Err(resp) => return resp,
    };

    if slot.kdf != KDF_WEBAUTHN_PRF {
        return error_response(
            StatusCode::BAD_REQUEST,
            "only webauthn-prf slots can be added after vault initialization",
        );
    }

    let cred_id = match slot.credential_id.as_deref() {
        Some(bytes) => bytes,
        None => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "webauthn-prf slot requires credential_id",
            );
        }
    };

    let configured: Option<i32> = match sqlx::query_scalar(
        "SELECT 1 FROM user_vault_slots WHERE user_id = $1 AND kdf = $2 LIMIT 1",
    )
    .bind(user.user_id)
    .bind(KDF_PIN_ARGON2ID)
    .fetch_optional(pool)
    .await
    {
        Ok(row) => row,
        Err(_) => {
            error!("failed to check vault configuration status");
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "failed to save vault slot",
            );
        }
    };

    if configured.is_none() {
        return error_response(
            StatusCode::BAD_REQUEST,
            "vault must be initialized before binding passkey slots",
        );
    }

    match verify_credential_owned(pool, user.user_id, cred_id).await {
        Ok(true) => {}
        Ok(false) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "credential_id does not belong to this account",
            );
        }
        Err(_) => {
            error!("failed to verify passkey ownership for vault slot upsert");
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "failed to verify passkey credential",
            );
        }
    }

    let row: VaultSlotRow = match sqlx::query_as(
        "INSERT INTO user_vault_slots (slot_id, user_id, kdf, credential_id, salt, iv, wrapped_key, created_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, NOW()) \
         ON CONFLICT (user_id, credential_id) WHERE credential_id IS NOT NULL \
         DO UPDATE SET \
             slot_id = EXCLUDED.slot_id, \
             salt = EXCLUDED.salt, \
             iv = EXCLUDED.iv, \
             wrapped_key = EXCLUDED.wrapped_key, \
             created_at = EXCLUDED.created_at \
         RETURNING slot_id, kdf, credential_id, salt, iv, wrapped_key, created_at",
    )
    .bind(slot.slot_id)
    .bind(user.user_id)
    .bind(slot.kdf)
    .bind(slot.credential_id)
    .bind(slot.salt)
    .bind(slot.iv)
    .bind(slot.wrapped_key)
    .fetch_one(pool)
    .await
    {
        Ok(row) => row,
        Err(err) if is_unique_violation(&err) => {
            return error_response(StatusCode::CONFLICT, "slot_id already exists");
        }
        Err(_) => {
            error!("failed to upsert vault PRF slot");
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "failed to save vault slot",
            );
        }
    };

    (StatusCode::OK, Json(row_to_dto(row))).into_response()
}
