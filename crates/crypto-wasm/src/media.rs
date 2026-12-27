use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub const MAX_MEDIA_PLAINTEXT_BYTES: usize = 52_428_800; // 50 MiB, matching snap_blobs limit
pub const MEDIA_KEY_LEN: usize = 32;
pub const MEDIA_IV_LEN: usize = 12;
pub const MEDIA_SHA256_LEN: usize = 32;

/// Output of encrypting an ephemeral media blob with AES-256-GCM.
pub struct EncryptedMediaBlob {
    pub ciphertext: Vec<u8>,
    pub key: Zeroizing<[u8; MEDIA_KEY_LEN]>,
    pub iv: [u8; MEDIA_IV_LEN],
    pub sha256: [u8; MEDIA_SHA256_LEN],
}

/// Encrypts a media blob with a fresh CSPRNG AES-256 key and 96-bit IV,
/// binding `aad`, and returning the SHA-256 digest of the ciphertext.
pub fn encrypt_media_blob(
    plaintext: &[u8],
    aad: &[u8],
) -> Result<EncryptedMediaBlob, &'static str> {
    if plaintext.len() > MAX_MEDIA_PLAINTEXT_BYTES {
        return Err("media plaintext exceeds 50 MiB maximum");
    }

    let mut key = Zeroizing::new([0_u8; MEDIA_KEY_LEN]);
    getrandom::getrandom(key.as_mut()).map_err(|_| "CSPRNG key generation failed")?;

    let mut iv = [0_u8; MEDIA_IV_LEN];
    getrandom::getrandom(&mut iv).map_err(|_| "CSPRNG IV generation failed")?;

    let cipher = Aes256Gcm::new_from_slice(key.as_ref()).map_err(|_| "invalid AES-256 key")?;
    let nonce = Nonce::from_slice(&iv);
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| "AES-256-GCM encryption failed")?;

    let digest = Sha256::digest(&ciphertext);
    let mut sha256 = [0_u8; MEDIA_SHA256_LEN];
    sha256.copy_from_slice(&digest);

    Ok(EncryptedMediaBlob {
        ciphertext,
        key,
        iv,
        sha256,
    })
}

/// Verifies `SHA-256(ciphertext)` in constant time before decrypting with
/// AES-256-GCM and the bound `aad`.
pub fn decrypt_media_blob(
    ciphertext: &[u8],
    key: &[u8],
    iv: &[u8],
    expected_sha256: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, &'static str> {
    if ciphertext.len() > MAX_MEDIA_PLAINTEXT_BYTES + 16 {
        return Err("media ciphertext exceeds maximum allowed size");
    }
    if key.len() != MEDIA_KEY_LEN {
        return Err("media key must be 32 bytes");
    }
    if iv.len() != MEDIA_IV_LEN {
        return Err("media IV must be 12 bytes");
    }
    if expected_sha256.len() != MEDIA_SHA256_LEN {
        return Err("expected SHA-256 digest must be 32 bytes");
    }

    let actual_digest = Sha256::digest(ciphertext);
    if actual_digest.as_slice().ct_eq(expected_sha256).unwrap_u8() != 1 {
        return Err("ciphertext SHA-256 integrity check failed");
    }

    let mut key_copy = Zeroizing::new([0_u8; MEDIA_KEY_LEN]);
    key_copy.copy_from_slice(key);

    let cipher = Aes256Gcm::new_from_slice(key_copy.as_ref()).map_err(|_| "invalid AES-256 key")?;
    let nonce = Nonce::from_slice(iv);
    cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| "AES-256-GCM decryption failed")
}

#[cfg(test)]
mod tests {
    use super::{
        decrypt_media_blob, encrypt_media_blob, MAX_MEDIA_PLAINTEXT_BYTES, MEDIA_IV_LEN,
        MEDIA_KEY_LEN, MEDIA_SHA256_LEN,
    };

    #[test]
    fn media_round_trip_succeeds() {
        let plaintext = b"phantom-snap-ephemeral-webp-payload";
        let aad = b"blob-id-123:sender-a:recipient-b";

        let encrypted = encrypt_media_blob(plaintext, aad).expect("encrypt media");
        assert_eq!(encrypted.key.len(), MEDIA_KEY_LEN);
        assert_eq!(encrypted.iv.len(), MEDIA_IV_LEN);
        assert_eq!(encrypted.sha256.len(), MEDIA_SHA256_LEN);
        assert_ne!(encrypted.ciphertext.as_slice(), plaintext);

        let decrypted = decrypt_media_blob(
            &encrypted.ciphertext,
            encrypted.key.as_ref(),
            &encrypted.iv,
            &encrypted.sha256,
            aad,
        )
        .expect("decrypt media");

        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn media_generates_unique_key_and_iv_per_blob() {
        let plaintext = b"identical-content";
        let aad = b"ctx";

        let first = encrypt_media_blob(plaintext, aad).expect("first encrypt");
        let second = encrypt_media_blob(plaintext, aad).expect("second encrypt");

        assert_ne!(first.key.as_ref(), second.key.as_ref());
        assert_ne!(first.iv, second.iv);
        assert_ne!(first.ciphertext, second.ciphertext);
    }

    #[test]
    fn media_rejects_tampered_ciphertext_before_decrypt() {
        let encrypted = encrypt_media_blob(b"secret-photo", b"snap-aad").expect("encrypt");
        let mut tampered = encrypted.ciphertext.clone();
        tampered[0] ^= 0x01;

        let err = decrypt_media_blob(
            &tampered,
            encrypted.key.as_ref(),
            &encrypted.iv,
            &encrypted.sha256,
            b"snap-aad",
        )
        .expect_err("tampered ciphertext must fail");

        assert!(err.contains("SHA-256"));
    }

    #[test]
    fn media_rejects_wrong_sha256_even_with_valid_ciphertext() {
        let encrypted = encrypt_media_blob(b"secret-photo", b"snap-aad").expect("encrypt");
        let mut wrong_sha = encrypted.sha256;
        wrong_sha[31] ^= 0xFF;

        let err = decrypt_media_blob(
            &encrypted.ciphertext,
            encrypted.key.as_ref(),
            &encrypted.iv,
            &wrong_sha,
            b"snap-aad",
        )
        .expect_err("wrong sha256 must fail");

        assert!(err.contains("SHA-256"));
    }

    #[test]
    fn media_rejects_wrong_aad() {
        let encrypted = encrypt_media_blob(b"secret-photo", b"aad-one").expect("encrypt");

        let err = decrypt_media_blob(
            &encrypted.ciphertext,
            encrypted.key.as_ref(),
            &encrypted.iv,
            &encrypted.sha256,
            b"aad-two",
        )
        .expect_err("wrong aad must fail");

        assert!(err.contains("decryption failed"));
    }

    #[test]
    fn media_rejects_invalid_key_iv_digest_lengths() {
        let encrypted = encrypt_media_blob(b"hello", b"aad").expect("encrypt");

        assert!(decrypt_media_blob(
            &encrypted.ciphertext,
            &[0_u8; 16],
            &encrypted.iv,
            &encrypted.sha256,
            b"aad"
        )
        .is_err());

        assert!(decrypt_media_blob(
            &encrypted.ciphertext,
            encrypted.key.as_ref(),
            &[0_u8; 8],
            &encrypted.sha256,
            b"aad"
        )
        .is_err());

        assert!(decrypt_media_blob(
            &encrypted.ciphertext,
            encrypted.key.as_ref(),
            &encrypted.iv,
            &[0_u8; 31],
            b"aad"
        )
        .is_err());
    }

    #[test]
    fn media_rejects_oversized_plaintext() {
        let oversized = vec![0_u8; MAX_MEDIA_PLAINTEXT_BYTES + 1];
        let err = match encrypt_media_blob(&oversized, b"aad") {
            Ok(_) => panic!("oversized plaintext must fail"),
            Err(err) => err,
        };
        assert!(err.contains("50 MiB"));
    }

    #[test]
    fn media_rejects_oversized_ciphertext_before_sha256() {
        let oversized = vec![0_u8; MAX_MEDIA_PLAINTEXT_BYTES + 17];
        let err = decrypt_media_blob(
            &oversized,
            &[0_u8; MEDIA_KEY_LEN],
            &[0_u8; MEDIA_IV_LEN],
            &[0_u8; MEDIA_SHA256_LEN],
            b"aad",
        )
        .expect_err("oversized ciphertext must fail");
        assert!(err.contains("maximum allowed size"));
    }
}
