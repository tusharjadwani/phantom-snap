use wasm_bindgen::prelude::*;
use zeroize::Zeroize;

const CRYPTO_CORE_VERSION: &str = "0.1.0-scaffold";

/// Returns the version identifier for the PhantomSnap crypto WASM scaffold.
#[wasm_bindgen]
pub fn crypto_core_version() -> String {
    CRYPTO_CORE_VERSION.to_string()
}

/// Overwrites a sensitive byte slice with zeros in place.
pub fn wipe_bytes(buffer: &mut [u8]) {
    buffer.zeroize();
}

#[cfg(test)]
mod tests {
    use super::{crypto_core_version, wipe_bytes};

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
}
