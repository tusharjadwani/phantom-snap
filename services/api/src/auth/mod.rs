pub mod config;
pub mod handlers;
pub mod linking;
pub mod session;

pub use config::{resolve_webauthn_config, AuthConfig};
pub use handlers::{auth_router, validate_username, ChallengeStore};
pub use linking::DeviceLinkStore;
pub use session::{
    build_clear_session_cookie, build_session_cookie, create_session, delete_session_by_token,
    extract_session_token, generate_session_token, hash_session_token, AuthenticatedUser,
    SESSION_COOKIE_NAME, SESSION_TTL_SECONDS,
};
