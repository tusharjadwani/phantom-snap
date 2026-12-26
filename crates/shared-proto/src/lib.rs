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

#[cfg(test)]
mod tests {
    use super::{HealthResponse, ReadinessResponse};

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
}
