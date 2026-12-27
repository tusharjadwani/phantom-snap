use std::env;
use std::sync::Arc;
use webauthn_rs::prelude::{Url, Webauthn, WebauthnBuilder};

pub const DEFAULT_WEBAUTHN_RP_ID: &str = "localhost";
pub const DEFAULT_WEBAUTHN_RP_ORIGIN: &str = "http://localhost:5173";
const WEBAUTHN_RP_NAME: &str = "PhantomSnap";

/// Resolved WebAuthn relying-party configuration and cookie security policy.
#[derive(Clone)]
pub struct AuthConfig {
    pub webauthn: Arc<Webauthn>,
    pub secure_cookies: bool,
}

impl AuthConfig {
    /// Builds a validated WebAuthn relying-party configuration.
    ///
    /// Cookie `Secure` is ALWAYS enabled except when `rp_origin` is an exact
    /// `http://localhost` origin for local development and tests.
    pub fn new(rp_id: &str, rp_origin: &str) -> Result<Self, String> {
        let rp_id = rp_id.trim();
        let rp_origin = rp_origin.trim();

        if rp_id.is_empty() {
            return Err("WEBAUTHN_RP_ID must not be empty".to_string());
        }
        if rp_origin.is_empty() {
            return Err("WEBAUTHN_RP_ORIGIN must not be empty".to_string());
        }

        let origin_url = Url::parse(rp_origin)
            .map_err(|err| format!("invalid WEBAUTHN_RP_ORIGIN URL: {err}"))?;

        let is_local_http =
            origin_url.scheme() == "http" && origin_url.host_str() == Some("localhost");
        let secure_cookies = !is_local_http;

        if origin_url.scheme() != "https" && !is_local_http {
            return Err(
                "WEBAUTHN_RP_ORIGIN must use https:// (or http://localhost for local dev)"
                    .to_string(),
            );
        }

        let webauthn = WebauthnBuilder::new(rp_id, &origin_url)
            .map_err(|err| format!("invalid WebAuthn configuration: {err}"))?
            .rp_name(WEBAUTHN_RP_NAME)
            .build()
            .map_err(|err| format!("failed to build WebAuthn instance: {err}"))?;

        Ok(Self {
            webauthn: Arc::new(webauthn),
            secure_cookies,
        })
    }
}

/// Resolves WebAuthn configuration from `WEBAUTHN_RP_ID` and `WEBAUTHN_RP_ORIGIN`.
pub fn resolve_webauthn_config() -> Result<AuthConfig, String> {
    let rp_id = env::var("WEBAUTHN_RP_ID")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| DEFAULT_WEBAUTHN_RP_ID.to_string());

    let rp_origin = env::var("WEBAUTHN_RP_ORIGIN")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| DEFAULT_WEBAUTHN_RP_ORIGIN.to_string());

    AuthConfig::new(&rp_id, &rp_origin)
}
