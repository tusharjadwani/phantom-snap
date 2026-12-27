use argon2::{Algorithm, Argon2, Params, Version};
use wasm_bindgen::prelude::*;
use zeroize::Zeroize;

const CRYPTO_CORE_VERSION: &str = "0.1.0-scaffold";
const MIN_PASSWORD_LEN: usize = 8;
const MIN_SALT_LEN: usize = 16;
const ARGON2ID_M_COST_KIB: u32 = 32_768;
const ARGON2ID_T_COST: u32 = 3;
const ARGON2ID_P_COST: u32 = 1;
const VAULT_KEY_LEN: usize = 32;

/// Returns the version identifier for the PhantomSnap crypto WASM scaffold.
#[wasm_bindgen]
pub fn crypto_core_version() -> String {
    CRYPTO_CORE_VERSION.to_string()
}

/// Overwrites a sensitive byte slice with zeros in place.
pub fn wipe_bytes(buffer: &mut [u8]) {
    buffer.zeroize();
}

/// Derives a 32-byte vault wrapping key input using Argon2id v0x13.
fn derive_vault_key_argon2id_bytes(password: &[u8], salt: &[u8]) -> Result<Vec<u8>, &'static str> {
    if password.len() < MIN_PASSWORD_LEN {
        return Err("password must be at least 8 bytes");
    }
    if salt.len() < MIN_SALT_LEN {
        return Err("salt must be at least 16 bytes");
    }

    let params = Params::new(
        ARGON2ID_M_COST_KIB,
        ARGON2ID_T_COST,
        ARGON2ID_P_COST,
        Some(VAULT_KEY_LEN),
    )
    .map_err(|_| "invalid Argon2id parameters")?;

    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = vec![0_u8; VAULT_KEY_LEN];

    if argon2.hash_password_into(password, salt, &mut key).is_err() {
        key.zeroize();
        return Err("Argon2id key derivation failed");
    }

    Ok(key)
}

/// Derives a 32-byte vault key via Argon2id v0x13 (`m=32768 KiB, t=3, p=1`).
#[wasm_bindgen]
pub fn derive_vault_key_argon2id(password: &[u8], salt: &[u8]) -> Result<Vec<u8>, JsValue> {
    derive_vault_key_argon2id_bytes(password, salt).map_err(JsValue::from_str)
}

#[cfg(test)]
mod tests {
    use super::{crypto_core_version, derive_vault_key_argon2id_bytes, wipe_bytes, VAULT_KEY_LEN};

    #[test]
    fn returns_scaffold_version() {
        assert_eq!(crypto_core_version(), "0.1.0-scaffold");
    }

    #[test]
    fn zeroize_clears_sensitive_buffer() {
        let mut buffer = [0xAA_u8; 32];
        wipe_bytes(&mut buffer);
        assert!(buffer.iter().all(|&byte| byte == 0));
    }

    #[test]
    fn argon2id_produces_deterministic_32_byte_key() {
        let password = b"correct-horse-battery";
        let salt = [0x42_u8; 16];

        let first = derive_vault_key_argon2id_bytes(password, &salt).expect("first derivation");
        let second = derive_vault_key_argon2id_bytes(password, &salt).expect("second derivation");

        assert_eq!(first.len(), VAULT_KEY_LEN);
        assert_eq!(first, second);
    }

    #[test]
    fn argon2id_distinguishes_salts_and_passwords() {
        let password_a = b"vault-pass-one";
        let password_b = b"vault-pass-two";
        let salt_a = [0x11_u8; 16];
        let salt_b = [0x22_u8; 16];

        let key_aa = derive_vault_key_argon2id_bytes(password_a, &salt_a).expect("key aa");
        let key_ab = derive_vault_key_argon2id_bytes(password_a, &salt_b).expect("key ab");
        let key_ba = derive_vault_key_argon2id_bytes(password_b, &salt_a).expect("key ba");

        assert_ne!(key_aa, key_ab);
        assert_ne!(key_aa, key_ba);
    }

    #[test]
    fn argon2id_rejects_short_password() {
        let salt = [0x55_u8; 16];
        let err = derive_vault_key_argon2id_bytes(b"short", &salt)
            .expect_err("short password must be rejected");
        assert!(err.contains("password"));
    }

    #[test]
    fn argon2id_rejects_short_salt() {
        let err = derive_vault_key_argon2id_bytes(b"long-enough-pass", &[0x55_u8; 15])
            .expect_err("short salt must be rejected");
        assert!(err.contains("salt"));
    }
}
