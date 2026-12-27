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

#[cfg(test)]
mod tests {
    use super::{
        AuthUserResponse, HealthResponse, LoginStartRequest, ReadinessResponse,
        RegisterStartRequest,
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
}
