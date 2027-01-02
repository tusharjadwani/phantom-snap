use serde::{Deserialize, Serialize};

/// Response payload returned by `GET /healthz`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthResponse {
    pub status: String,
    pub service: String,
}

/// Response payload returned by `GET /readyz`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadinessResponse {
    pub status: String,
    pub service: String,
    pub database: String,
}

/// Request payload for `POST /api/v1/auth/register/start`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterStartRequest {
    pub username: String,
}

/// Request payload for `POST /api/v1/auth/login/start`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginStartRequest {
    pub username: String,
}

/// Authenticated user profile returned by auth endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthUserResponse {
    pub id: String,
    pub username: String,
    pub tier: String,
}

/// Summary of an enrolled passkey returned by `GET /api/v1/auth/passkeys`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeySummary {
    pub credential_id: String,
    pub label: String,
    pub created_at: String,
}

/// Request payload for `POST /api/v1/auth/passkeys/add/start`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddPasskeyStartRequest {
    pub label: Option<String>,
}

/// Response payload returned by `POST /api/v1/auth/link/start`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceLinkStartResponse {
    pub link_id: String,
    pub poll_secret: String,
    pub approve_code: String,
    pub pairing_code: String,
    pub expires_in_secs: u64,
}

/// Request payload for `POST /api/v1/auth/link/inspect-code` and `/approve-code`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceLinkCodeRequest {
    pub pairing_code: String,
}

/// Request payload for `POST /api/v1/auth/link/inspect`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceLinkInspectRequest {
    pub link_id: String,
    pub approve_code: String,
}

/// Response payload returned by `POST /api/v1/auth/link/inspect` and `/inspect-code`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceLinkInspectResponse {
    pub pairing_code: String,
    pub expires_in_secs: u64,
}

/// Request payload for `POST /api/v1/auth/link/approve`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceLinkApproveRequest {
    pub link_id: String,
    pub approve_code: String,
}

/// Request payload for `POST /api/v1/auth/link/poll`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceLinkPollRequest {
    pub link_id: String,
    pub poll_secret: String,
}

/// Response payload returned by `POST /api/v1/auth/link/poll`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceLinkPollResponse {
    pub status: String,
    pub user: Option<AuthUserResponse>,
}

/// Encrypted AES-256-GCM key slot stored in `user_vault_slots`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultKeySlotDto {
    pub slot_id: String,
    pub kdf: String,
    pub credential_id: Option<String>,
    pub salt_b64: String,
    pub iv_b64: String,
    pub wrapped_key_b64: String,
    pub created_at: Option<String>,
}

/// Response payload returned by `GET /api/v1/vault/slots` and `POST /api/v1/vault/init`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultSlotsResponse {
    pub configured: bool,
    pub slots: Vec<VaultKeySlotDto>,
}

/// Request payload for `POST /api/v1/vault/init`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InitVaultRequest {
    pub slots: Vec<VaultKeySlotDto>,
}

#[cfg(test)]
mod tests {
    use super::{
        AddPasskeyStartRequest, AuthUserResponse, DeviceLinkApproveRequest, DeviceLinkCodeRequest,
        DeviceLinkInspectRequest, DeviceLinkInspectResponse, DeviceLinkPollRequest,
        DeviceLinkPollResponse, DeviceLinkStartResponse, HealthResponse, InitVaultRequest,
        LoginStartRequest, PasskeySummary, ReadinessResponse, RegisterStartRequest,
        VaultKeySlotDto, VaultSlotsResponse,
    };

    #[test]
    fn health_response_round_trips_json() {
        let payload = HealthResponse {
            status: "ok".to_string(),
            service: "phantom-snap-api".to_string(),
        };

        let json = serde_json::to_string(&payload).expect("serialize HealthResponse");
        let decoded: HealthResponse =
            serde_json::from_str(&json).expect("deserialize HealthResponse");

        assert_eq!(decoded, payload);
        assert_eq!(json, r#"{"status":"ok","service":"phantom-snap-api"}"#);
    }

    #[test]
    fn readiness_response_round_trips_json() {
        let payload = ReadinessResponse {
            status: "ok".to_string(),
            service: "phantom-snap-api".to_string(),
            database: "connected".to_string(),
        };

        let json = serde_json::to_string(&payload).expect("serialize ReadinessResponse");
        let decoded: ReadinessResponse =
            serde_json::from_str(&json).expect("deserialize ReadinessResponse");

        assert_eq!(decoded, payload);
        assert_eq!(
            json,
            r#"{"status":"ok","service":"phantom-snap-api","database":"connected"}"#
        );
    }

    #[test]
    fn register_start_request_round_trips_json() {
        let payload = RegisterStartRequest {
            username: "alice_01".to_string(),
        };

        let json = serde_json::to_string(&payload).expect("serialize RegisterStartRequest");
        let decoded: RegisterStartRequest =
            serde_json::from_str(&json).expect("deserialize RegisterStartRequest");

        assert_eq!(decoded, payload);
        assert_eq!(json, r#"{"username":"alice_01"}"#);
    }

    #[test]
    fn login_start_request_round_trips_json() {
        let payload = LoginStartRequest {
            username: "bob-42".to_string(),
        };

        let json = serde_json::to_string(&payload).expect("serialize LoginStartRequest");
        let decoded: LoginStartRequest =
            serde_json::from_str(&json).expect("deserialize LoginStartRequest");

        assert_eq!(decoded, payload);
        assert_eq!(json, r#"{"username":"bob-42"}"#);
    }

    #[test]
    fn auth_user_response_round_trips_json() {
        let payload = AuthUserResponse {
            id: "018f0000-0000-7000-8000-000000000001".to_string(),
            username: "alice_01".to_string(),
            tier: "free".to_string(),
        };

        let json = serde_json::to_string(&payload).expect("serialize AuthUserResponse");
        let decoded: AuthUserResponse =
            serde_json::from_str(&json).expect("deserialize AuthUserResponse");

        assert_eq!(decoded, payload);
        assert_eq!(
            json,
            r#"{"id":"018f0000-0000-7000-8000-000000000001","username":"alice_01","tier":"free"}"#
        );
    }

    #[test]
    fn passkey_summary_round_trips_json() {
        let payload = PasskeySummary {
            credential_id: "Y3JlZF9pZF8x".to_string(),
            label: "MacBook Chrome".to_string(),
            created_at: "2026-12-27T12:00:00Z".to_string(),
        };

        let json = serde_json::to_string(&payload).expect("serialize PasskeySummary");
        let decoded: PasskeySummary =
            serde_json::from_str(&json).expect("deserialize PasskeySummary");

        assert_eq!(decoded, payload);
    }

    #[test]
    fn add_passkey_start_request_round_trips_json() {
        let with_label = AddPasskeyStartRequest {
            label: Some("Pixel 9".to_string()),
        };
        let json = serde_json::to_string(&with_label).expect("serialize AddPasskeyStartRequest");
        let decoded: AddPasskeyStartRequest =
            serde_json::from_str(&json).expect("deserialize AddPasskeyStartRequest");
        assert_eq!(decoded, with_label);

        let without_label = AddPasskeyStartRequest { label: None };
        let json_none =
            serde_json::to_string(&without_label).expect("serialize AddPasskeyStartRequest(None)");
        let decoded_none: AddPasskeyStartRequest =
            serde_json::from_str(&json_none).expect("deserialize AddPasskeyStartRequest(None)");
        assert_eq!(decoded_none, without_label);
    }

    #[test]
    fn device_link_dtos_round_trip_json() {
        let start = DeviceLinkStartResponse {
            link_id: "link_123".to_string(),
            poll_secret: "poll_456".to_string(),
            approve_code: "approve_789".to_string(),
            pairing_code: "AB23-CD45".to_string(),
            expires_in_secs: 90,
        };
        let json = serde_json::to_string(&start).expect("serialize DeviceLinkStartResponse");
        let decoded: DeviceLinkStartResponse =
            serde_json::from_str(&json).expect("deserialize DeviceLinkStartResponse");
        assert_eq!(decoded, start);

        let code_req = DeviceLinkCodeRequest {
            pairing_code: "AB23-CD45".to_string(),
        };
        let json = serde_json::to_string(&code_req).expect("serialize DeviceLinkCodeRequest");
        let decoded: DeviceLinkCodeRequest =
            serde_json::from_str(&json).expect("deserialize DeviceLinkCodeRequest");
        assert_eq!(decoded, code_req);

        let inspect_req = DeviceLinkInspectRequest {
            link_id: "link_123".to_string(),
            approve_code: "approve_789".to_string(),
        };
        let json = serde_json::to_string(&inspect_req).expect("serialize DeviceLinkInspectRequest");
        let decoded: DeviceLinkInspectRequest =
            serde_json::from_str(&json).expect("deserialize DeviceLinkInspectRequest");
        assert_eq!(decoded, inspect_req);

        let inspect_resp = DeviceLinkInspectResponse {
            pairing_code: "AB23-CD45".to_string(),
            expires_in_secs: 84,
        };
        let json =
            serde_json::to_string(&inspect_resp).expect("serialize DeviceLinkInspectResponse");
        let decoded: DeviceLinkInspectResponse =
            serde_json::from_str(&json).expect("deserialize DeviceLinkInspectResponse");
        assert_eq!(decoded, inspect_resp);

        let approve_req = DeviceLinkApproveRequest {
            link_id: "link_123".to_string(),
            approve_code: "approve_789".to_string(),
        };
        let json = serde_json::to_string(&approve_req).expect("serialize DeviceLinkApproveRequest");
        let decoded: DeviceLinkApproveRequest =
            serde_json::from_str(&json).expect("deserialize DeviceLinkApproveRequest");
        assert_eq!(decoded, approve_req);

        let poll_req = DeviceLinkPollRequest {
            link_id: "link_123".to_string(),
            poll_secret: "poll_456".to_string(),
        };
        let json = serde_json::to_string(&poll_req).expect("serialize DeviceLinkPollRequest");
        let decoded: DeviceLinkPollRequest =
            serde_json::from_str(&json).expect("deserialize DeviceLinkPollRequest");
        assert_eq!(decoded, poll_req);

        let poll_pending = DeviceLinkPollResponse {
            status: "pending".to_string(),
            user: None,
        };
        let json = serde_json::to_string(&poll_pending).expect("serialize pending poll");
        let decoded: DeviceLinkPollResponse =
            serde_json::from_str(&json).expect("deserialize pending poll");
        assert_eq!(decoded, poll_pending);

        let poll_approved = DeviceLinkPollResponse {
            status: "approved".to_string(),
            user: Some(AuthUserResponse {
                id: "018f0000-0000-7000-8000-000000000001".to_string(),
                username: "alice_01".to_string(),
                tier: "free".to_string(),
            }),
        };
        let json = serde_json::to_string(&poll_approved).expect("serialize approved poll");
        let decoded: DeviceLinkPollResponse =
            serde_json::from_str(&json).expect("deserialize approved poll");
        assert_eq!(decoded, poll_approved);
    }

    #[test]
    fn vault_dtos_round_trip_json() {
        let pin_slot = VaultKeySlotDto {
            slot_id: "018f0000-0000-7000-8000-000000000010".to_string(),
            kdf: "pin-argon2id-wasm".to_string(),
            credential_id: None,
            salt_b64: "AAAAAAAAAAAAAAAAAAAAAA".to_string(),
            iv_b64: "BBBBBBBBBBBBBBBB".to_string(),
            wrapped_key_b64: "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"
                .to_string(),
            created_at: Some("2027-01-02T12:00:00Z".to_string()),
        };
        let prf_slot = VaultKeySlotDto {
            slot_id: "018f0000-0000-7000-8000-000000000011".to_string(),
            kdf: "webauthn-prf".to_string(),
            credential_id: Some("Y3JlZF9pZF8x".to_string()),
            salt_b64: "DDDDDDDDDDDDDDDDDDDDDD".to_string(),
            iv_b64: "EEEEEEEEEEEEEEEE".to_string(),
            wrapped_key_b64: "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"
                .to_string(),
            created_at: None,
        };

        let slot_json = serde_json::to_string(&pin_slot).expect("serialize VaultKeySlotDto");
        let slot_decoded: VaultKeySlotDto =
            serde_json::from_str(&slot_json).expect("deserialize VaultKeySlotDto");
        assert_eq!(slot_decoded, pin_slot);

        let init_req = InitVaultRequest {
            slots: vec![pin_slot.clone(), prf_slot.clone()],
        };
        let init_json = serde_json::to_string(&init_req).expect("serialize InitVaultRequest");
        let init_decoded: InitVaultRequest =
            serde_json::from_str(&init_json).expect("deserialize InitVaultRequest");
        assert_eq!(init_decoded, init_req);

        let slots_resp = VaultSlotsResponse {
            configured: true,
            slots: vec![pin_slot, prf_slot],
        };
        let resp_json = serde_json::to_string(&slots_resp).expect("serialize VaultSlotsResponse");
        let resp_decoded: VaultSlotsResponse =
            serde_json::from_str(&resp_json).expect("deserialize VaultSlotsResponse");
        assert_eq!(resp_decoded, slots_resp);
    }
}
