CREATE TABLE IF NOT EXISTS user_vault_slots (
    slot_id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kdf TEXT NOT NULL CHECK (kdf IN ('pin-argon2id-wasm', 'webauthn-prf')),
    credential_id BYTEA NULL REFERENCES passkey_credentials(credential_id) ON DELETE CASCADE,
    salt BYTEA NOT NULL CHECK (octet_length(salt) = 16),
    iv BYTEA NOT NULL CHECK (octet_length(iv) = 12),
    wrapped_key BYTEA NOT NULL CHECK (octet_length(wrapped_key) = 48),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (
        (kdf = 'pin-argon2id-wasm' AND credential_id IS NULL)
        OR (kdf = 'webauthn-prf' AND credential_id IS NOT NULL)
    )
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_user_vault_slots_one_pin
    ON user_vault_slots (user_id)
    WHERE kdf = 'pin-argon2id-wasm';

CREATE UNIQUE INDEX IF NOT EXISTS idx_user_vault_slots_unique_cred
    ON user_vault_slots (user_id, credential_id)
    WHERE credential_id IS NOT NULL;
