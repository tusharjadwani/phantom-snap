use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use openmls::prelude::{
    tls_codec::{Deserialize as TlsDeserialize, Serialize as TlsSerialize},
    BasicCredential, Ciphersuite, CredentialType, CredentialWithKey, GroupId, KeyPackage,
    KeyPackageIn, LeafNodeParameters, MlsGroup, MlsGroupCreateConfig, MlsGroupJoinConfig,
    MlsMessageBodyIn, MlsMessageIn, ProcessedMessageContent, ProtocolVersion, StagedWelcome,
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_memory_storage::MemoryStorage;
use openmls_rust_crypto::RustCrypto;
use openmls_traits::{crypto::OpenMlsCrypto, types::SignatureScheme, OpenMlsProvider};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::RwLock;
use wasm_bindgen::prelude::*;
use zeroize::{Zeroize, Zeroizing};

pub const MLS_CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
const MAX_KEY_PACKAGE_BATCH: u32 = 50;
const SNAPSHOT_VERSION: u8 = 1;

#[derive(Default)]
struct SnapshotProvider {
    crypto: RustCrypto,
    storage: MemoryStorage,
}

impl Drop for SnapshotProvider {
    fn drop(&mut self) {
        let mut map = self
            .storage
            .values
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for (mut key, mut value) in map.drain() {
            key.zeroize();
            value.zeroize();
        }
    }
}

impl OpenMlsProvider for SnapshotProvider {
    type CryptoProvider = RustCrypto;
    type RandProvider = RustCrypto;
    type StorageProvider = MemoryStorage;

    fn storage(&self) -> &Self::StorageProvider {
        &self.storage
    }

    fn crypto(&self) -> &Self::CryptoProvider {
        &self.crypto
    }

    fn rand(&self) -> &Self::RandProvider {
        &self.crypto
    }
}

/// Public keys returned when initializing a device MLS identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MlsIdentityKeys {
    pub identity_pub_key: Vec<u8>,
    pub signature_pub_key: Vec<u8>,
}

/// Group metadata returned on group creation or Welcome join.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MlsGroupState {
    pub group_id: Vec<u8>,
    pub epoch: u64,
}

/// Commit and Welcome outputs produced by adding members.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MlsAddMembersOutput {
    pub commit_bytes: Vec<u8>,
    pub welcome_bytes: Vec<u8>,
    pub epoch: u64,
}

/// Encrypted application message envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MlsEncryptOutput {
    pub ciphertext: Vec<u8>,
    pub epoch: u64,
}

/// Commit output produced by a self-update (PCS leaf key rotation).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MlsSelfUpdateOutput {
    pub commit_bytes: Vec<u8>,
    pub epoch: u64,
}

/// Result of processing an incoming MLS protocol message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MlsIncomingOutput {
    Application {
        sender_identity: String,
        plaintext: Vec<u8>,
        epoch: u64,
    },
    Commit {
        epoch: u64,
    },
}

#[derive(Serialize, Deserialize)]
struct MlsSnapshot {
    version: u8,
    user_id: String,
    device_id: String,
    identity_pub_key: Vec<u8>,
    identity_priv_key: Vec<u8>,
    signature_pub_key: Vec<u8>,
    storage_entries: Vec<(Vec<u8>, Vec<u8>)>,
}

impl Drop for MlsSnapshot {
    fn drop(&mut self) {
        self.identity_priv_key.zeroize();
        for (k, v) in &mut self.storage_entries {
            k.zeroize();
            v.zeroize();
        }
    }
}

/// Stateful RFC 9420 OpenMLS engine backed by `OpenMlsRustCrypto` primitives
/// and serializable `MemoryStorage`.
pub struct MlsEngine {
    provider: SnapshotProvider,
    user_id: String,
    device_id: String,
    credential_with_key: CredentialWithKey,
    signer: SignatureKeyPair,
    identity_pub_key: Vec<u8>,
    identity_priv_key: Zeroizing<Vec<u8>>,
    signature_pub_key: Vec<u8>,
}

fn format_credential_identity(user_id: &str, device_id: &str) -> Vec<u8> {
    format!("{user_id}:{device_id}").into_bytes()
}

fn group_create_config() -> MlsGroupCreateConfig {
    MlsGroupCreateConfig::builder()
        .ciphersuite(MLS_CIPHERSUITE)
        .use_ratchet_tree_extension(true)
        .build()
}

fn group_join_config() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .use_ratchet_tree_extension(true)
        .build()
}

fn load_group(provider: &SnapshotProvider, group_id: &[u8]) -> Result<MlsGroup, &'static str> {
    if group_id.is_empty() {
        return Err("group_id must not be empty");
    }
    let gid = GroupId::from_slice(group_id);
    MlsGroup::load(provider.storage(), &gid)
        .map_err(|_| "failed to load MLS group from storage")?
        .ok_or("MLS group not found")
}

impl MlsEngine {
    /// Initializes a new device identity with a BasicCredential bound to
    /// `user_id:device_id`, a persisted Ed25519 signature keypair, and an
    /// X25519 HPKE identity keypair.
    pub fn create_identity(
        user_id: &str,
        device_id: &str,
    ) -> Result<(Self, MlsIdentityKeys), &'static str> {
        let trimmed_user = user_id.trim();
        let trimmed_device = device_id.trim();
        if trimmed_user.is_empty() || trimmed_device.is_empty() {
            return Err("user_id and device_id must be non-empty");
        }

        let provider = SnapshotProvider::default();

        let scheme: SignatureScheme = MLS_CIPHERSUITE.signature_algorithm();
        let signer =
            SignatureKeyPair::new(scheme).map_err(|_| "failed to generate Ed25519 keypair")?;
        signer
            .store(provider.storage())
            .map_err(|_| "failed to persist Ed25519 signature keypair")?;

        let signature_pub_key = signer.public().to_vec();

        let mut hpke_ikm = Zeroizing::new([0_u8; 32]);
        getrandom::getrandom(hpke_ikm.as_mut()).map_err(|_| "CSPRNG identity generation failed")?;
        let hpke_kp = provider
            .crypto()
            .derive_hpke_keypair(MLS_CIPHERSUITE.hpke_config(), hpke_ikm.as_ref())
            .map_err(|_| "failed to derive X25519 identity keypair")?;
        let identity_pub_key = hpke_kp.public.clone();
        let identity_priv_key = Zeroizing::new(hpke_kp.private.to_vec());

        let credential =
            BasicCredential::new(format_credential_identity(trimmed_user, trimmed_device));
        let credential_with_key = CredentialWithKey {
            credential: credential.into(),
            signature_key: signature_pub_key.clone().into(),
        };

        let keys = MlsIdentityKeys {
            identity_pub_key: identity_pub_key.clone(),
            signature_pub_key: signature_pub_key.clone(),
        };

        let engine = Self {
            provider,
            user_id: trimmed_user.to_string(),
            device_id: trimmed_device.to_string(),
            credential_with_key,
            signer,
            identity_pub_key,
            identity_priv_key,
            signature_pub_key,
        };

        Ok((engine, keys))
    }

    pub fn user_id(&self) -> &str {
        &self.user_id
    }

    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    pub fn identity_pub_key(&self) -> &[u8] {
        &self.identity_pub_key
    }

    pub fn signature_pub_key(&self) -> &[u8] {
        &self.signature_pub_key
    }

    /// Generates `1..=50` fresh MLS KeyPackages serialized via `tls_codec`.
    pub fn generate_key_packages(&self, count: u32) -> Result<Vec<Vec<u8>>, &'static str> {
        if count == 0 || count > MAX_KEY_PACKAGE_BATCH {
            return Err("count must be between 1 and 50");
        }

        let mut packages = Vec::with_capacity(count as usize);
        for _ in 0..count {
            let bundle = KeyPackage::builder()
                .build(
                    MLS_CIPHERSUITE,
                    &self.provider,
                    &self.signer,
                    self.credential_with_key.clone(),
                )
                .map_err(|_| "failed to build MLS KeyPackage")?;
            let bytes = bundle
                .key_package()
                .tls_serialize_detached()
                .map_err(|_| "failed to serialize MLS KeyPackage")?;
            packages.push(bytes);
        }

        Ok(packages)
    }

    /// Creates a new MLS group with the specified group ID.
    pub fn create_group(&self, group_id: &[u8]) -> Result<MlsGroupState, &'static str> {
        if group_id.is_empty() {
            return Err("group_id must not be empty");
        }
        let gid = GroupId::from_slice(group_id);
        let group = MlsGroup::new_with_group_id(
            &self.provider,
            &self.signer,
            &group_create_config(),
            gid,
            self.credential_with_key.clone(),
        )
        .map_err(|_| "failed to create MLS group")?;

        Ok(MlsGroupState {
            group_id: group.group_id().as_slice().to_vec(),
            epoch: group.epoch().as_u64(),
        })
    }

    /// Validates and adds members by their serialized KeyPackages, merges the
    /// pending commit immediately, and returns serialized Commit and Welcome.
    pub fn add_members(
        &self,
        group_id: &[u8],
        key_packages: Vec<Vec<u8>>,
    ) -> Result<MlsAddMembersOutput, &'static str> {
        if key_packages.is_empty() {
            return Err("at least one KeyPackage is required");
        }

        let mut group = load_group(&self.provider, group_id)?;

        let mut validated = Vec::with_capacity(key_packages.len());
        for raw_kp in key_packages {
            let kp_in = KeyPackageIn::tls_deserialize_exact(&raw_kp)
                .map_err(|_| "failed to deserialize MLS KeyPackage")?;
            let kp = kp_in
                .validate(self.provider.crypto(), ProtocolVersion::Mls10)
                .map_err(|_| "MLS KeyPackage validation failed")?;
            validated.push(kp);
        }

        let (commit_out, welcome_out, _group_info) = group
            .add_members(&self.provider, &self.signer, &validated)
            .map_err(|_| "failed to add members to MLS group")?;

        group
            .merge_pending_commit(&self.provider)
            .map_err(|_| "failed to merge pending MLS commit")?;

        let commit_bytes = commit_out
            .to_bytes()
            .map_err(|_| "failed to serialize MLS commit")?;
        let welcome_bytes = welcome_out
            .to_bytes()
            .map_err(|_| "failed to serialize MLS welcome")?;

        Ok(MlsAddMembersOutput {
            commit_bytes,
            welcome_bytes,
            epoch: group.epoch().as_u64(),
        })
    }

    /// Joins an MLS group using a serialized Welcome message.
    pub fn join_group_from_welcome(
        &self,
        welcome_bytes: &[u8],
    ) -> Result<MlsGroupState, &'static str> {
        let mls_msg_in = MlsMessageIn::tls_deserialize_exact(welcome_bytes)
            .map_err(|_| "failed to deserialize MLS Welcome message")?;

        let welcome = match mls_msg_in.extract() {
            MlsMessageBodyIn::Welcome(welcome) => welcome,
            _ => return Err("expected MLS Welcome message"),
        };

        let staged =
            StagedWelcome::new_from_welcome(&self.provider, &group_join_config(), welcome, None)
                .map_err(|_| "failed to process MLS Welcome message")?;

        let group = staged
            .into_group(&self.provider)
            .map_err(|_| "failed to join MLS group from Welcome")?;

        Ok(MlsGroupState {
            group_id: group.group_id().as_slice().to_vec(),
            epoch: group.epoch().as_u64(),
        })
    }

    /// Encrypts an application message for the given MLS group.
    pub fn encrypt_application_message(
        &self,
        group_id: &[u8],
        plaintext: &[u8],
    ) -> Result<MlsEncryptOutput, &'static str> {
        let mut group = load_group(&self.provider, group_id)?;
        let msg_out = group
            .create_message(&self.provider, &self.signer, plaintext)
            .map_err(|_| "failed to encrypt MLS application message")?;

        let ciphertext = msg_out
            .to_bytes()
            .map_err(|_| "failed to serialize MLS application message")?;

        Ok(MlsEncryptOutput {
            ciphertext,
            epoch: group.epoch().as_u64(),
        })
    }

    /// Processes an incoming serialized MLS protocol message (ApplicationMessage
    /// or Commit). Staged commits are merged automatically.
    pub fn process_incoming_message(
        &self,
        group_id: &[u8],
        message_bytes: &[u8],
    ) -> Result<MlsIncomingOutput, &'static str> {
        let mut group = load_group(&self.provider, group_id)?;
        let mls_msg_in = MlsMessageIn::tls_deserialize_exact(message_bytes)
            .map_err(|_| "failed to deserialize MLS message")?;

        let protocol_msg = mls_msg_in
            .try_into_protocol_message()
            .map_err(|_| "expected MLS protocol message")?;

        let processed = group
            .process_message(&self.provider, protocol_msg)
            .map_err(|_| "failed to process MLS message")?;

        let sender_identity = match processed.credential().credential_type() {
            CredentialType::Basic => {
                String::from_utf8(processed.credential().serialized_content().to_vec())
                    .unwrap_or_default()
            }
            _ => String::new(),
        };

        let msg_epoch = processed.epoch().as_u64();

        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(app_msg) => {
                Ok(MlsIncomingOutput::Application {
                    sender_identity,
                    plaintext: app_msg.into_bytes(),
                    epoch: msg_epoch,
                })
            }
            ProcessedMessageContent::StagedCommitMessage(staged_commit) => {
                group
                    .merge_staged_commit(&self.provider, *staged_commit)
                    .map_err(|_| "failed to merge incoming MLS commit")?;
                Ok(MlsIncomingOutput::Commit {
                    epoch: group.epoch().as_u64(),
                })
            }
            ProcessedMessageContent::ProposalMessage(_)
            | ProcessedMessageContent::ExternalJoinProposalMessage(_) => {
                Err("unsupported standalone MLS proposal message")
            }
            ProcessedMessageContent::OwnPendingCommit
            | ProcessedMessageContent::OwnPrivateMessage => {
                Err("unexpected echoed own MLS message")
            }
        }
    }

    /// Performs Post-Compromise Security leaf key rotation via `self_update`,
    /// merges the commit locally, and returns the serialized Commit message.
    pub fn self_update(&self, group_id: &[u8]) -> Result<MlsSelfUpdateOutput, &'static str> {
        let mut group = load_group(&self.provider, group_id)?;
        let bundle = group
            .self_update(&self.provider, &self.signer, LeafNodeParameters::default())
            .map_err(|_| "failed to perform MLS self_update")?;

        group
            .merge_pending_commit(&self.provider)
            .map_err(|_| "failed to merge self_update commit")?;

        let commit_bytes = bundle
            .into_commit()
            .to_bytes()
            .map_err(|_| "failed to serialize self_update commit")?;

        Ok(MlsSelfUpdateOutput {
            commit_bytes,
            epoch: group.epoch().as_u64(),
        })
    }

    /// Exports the entire MLS engine state (including storage and private keys)
    /// so the worker can seal it inside the AES-256-GCM IndexedDB Vault.
    pub fn export_snapshot(&self) -> Result<Vec<u8>, &'static str> {
        let map = self
            .provider
            .storage
            .values
            .read()
            .map_err(|_| "failed to lock MLS storage for export")?;
        let storage_entries: Vec<(Vec<u8>, Vec<u8>)> =
            map.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        drop(map);

        let snapshot = MlsSnapshot {
            version: SNAPSHOT_VERSION,
            user_id: self.user_id.clone(),
            device_id: self.device_id.clone(),
            identity_pub_key: self.identity_pub_key.clone(),
            identity_priv_key: self.identity_priv_key.to_vec(),
            signature_pub_key: self.signature_pub_key.clone(),
            storage_entries,
        };

        serde_json::to_vec(&snapshot).map_err(|_| "failed to encode MLS snapshot")
    }

    /// Restores an `MlsEngine` from a previously exported snapshot buffer.
    pub fn import_snapshot(bytes: &[u8]) -> Result<Self, &'static str> {
        let mut snapshot: MlsSnapshot =
            serde_json::from_slice(bytes).map_err(|_| "failed to decode MLS snapshot")?;

        if snapshot.version != SNAPSHOT_VERSION {
            return Err("unsupported MLS snapshot version");
        }

        let mut map = HashMap::with_capacity(snapshot.storage_entries.len());
        for (k, v) in snapshot.storage_entries.drain(..) {
            map.insert(k, v);
        }
        let storage = MemoryStorage {
            values: RwLock::new(map),
        };
        let provider = SnapshotProvider {
            crypto: RustCrypto::default(),
            storage,
        };

        let signer = SignatureKeyPair::read(
            provider.storage(),
            &snapshot.signature_pub_key,
            MLS_CIPHERSUITE.signature_algorithm(),
        )
        .ok_or("signature keypair missing from MLS snapshot")?;

        let credential = BasicCredential::new(format_credential_identity(
            &snapshot.user_id,
            &snapshot.device_id,
        ));
        let credential_with_key = CredentialWithKey {
            credential: credential.into(),
            signature_key: snapshot.signature_pub_key.clone().into(),
        };

        Ok(Self {
            provider,
            user_id: snapshot.user_id.clone(),
            device_id: snapshot.device_id.clone(),
            credential_with_key,
            signer,
            identity_pub_key: snapshot.identity_pub_key.clone(),
            identity_priv_key: Zeroizing::new(snapshot.identity_priv_key.clone()),
            signature_pub_key: snapshot.signature_pub_key.clone(),
        })
    }
}

#[derive(Serialize)]
struct JsGroupState {
    group_id_b64: String,
    epoch: u64,
}

#[derive(Serialize)]
struct JsAddMembersResult {
    commit_b64: String,
    welcome_b64: String,
    epoch: u64,
}

#[derive(Serialize)]
struct JsEncryptResult {
    ciphertext_b64: String,
    epoch: u64,
}

#[derive(Serialize)]
struct JsSelfUpdateResult {
    commit_b64: String,
    epoch: u64,
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
enum JsIncomingMessage {
    Application {
        sender_identity: String,
        plaintext_b64: String,
        epoch: u64,
    },
    Commit {
        epoch: u64,
    },
}

/// `wasm-bindgen` wrapper around [`MlsEngine`]. Private keys never cross this
/// boundary except inside `export_snapshot()`, which stays strictly inside
/// `crypto.worker.ts` and is encrypted before writing to IndexedDB.
#[wasm_bindgen]
pub struct MlsClient {
    inner: MlsEngine,
}

#[wasm_bindgen]
impl MlsClient {
    pub fn create_identity(user_id: &str, device_id: &str) -> Result<MlsClient, JsValue> {
        let (inner, _keys) =
            MlsEngine::create_identity(user_id, device_id).map_err(JsValue::from_str)?;
        Ok(Self { inner })
    }

    pub fn import_snapshot(bytes: &[u8]) -> Result<MlsClient, JsValue> {
        let inner = MlsEngine::import_snapshot(bytes).map_err(JsValue::from_str)?;
        Ok(Self { inner })
    }

    pub fn export_snapshot(&self) -> Result<Vec<u8>, JsValue> {
        self.inner.export_snapshot().map_err(JsValue::from_str)
    }

    pub fn user_id(&self) -> String {
        self.inner.user_id().to_string()
    }

    pub fn device_id(&self) -> String {
        self.inner.device_id().to_string()
    }

    pub fn identity_pub_key(&self) -> Vec<u8> {
        self.inner.identity_pub_key().to_vec()
    }

    pub fn signature_pub_key(&self) -> Vec<u8> {
        self.inner.signature_pub_key().to_vec()
    }

    /// Returns a JSON array of base64-encoded MLS KeyPackages (`1..=50`).
    pub fn generate_key_packages(&self, count: u32) -> Result<String, JsValue> {
        let packages = self
            .inner
            .generate_key_packages(count)
            .map_err(JsValue::from_str)?;
        let encoded: Vec<String> = packages.iter().map(|kp| BASE64.encode(kp)).collect();
        serde_json::to_string(&encoded).map_err(|_| JsValue::from_str("JSON encoding failed"))
    }

    pub fn create_group(&self, group_id: &[u8]) -> Result<String, JsValue> {
        let state = self
            .inner
            .create_group(group_id)
            .map_err(JsValue::from_str)?;
        let js = JsGroupState {
            group_id_b64: BASE64.encode(&state.group_id),
            epoch: state.epoch,
        };
        serde_json::to_string(&js).map_err(|_| JsValue::from_str("JSON encoding failed"))
    }

    /// Accepts a JSON array of base64-encoded KeyPackages.
    pub fn add_members(&self, group_id: &[u8], key_packages_json: &str) -> Result<String, JsValue> {
        let b64_list: Vec<String> = serde_json::from_str(key_packages_json)
            .map_err(|_| JsValue::from_str("invalid key_packages JSON"))?;
        let mut raw_list = Vec::with_capacity(b64_list.len());
        for entry in b64_list {
            let decoded = BASE64
                .decode(entry)
                .map_err(|_| JsValue::from_str("invalid base64 KeyPackage"))?;
            raw_list.push(decoded);
        }

        let output = self
            .inner
            .add_members(group_id, raw_list)
            .map_err(JsValue::from_str)?;
        let js = JsAddMembersResult {
            commit_b64: BASE64.encode(&output.commit_bytes),
            welcome_b64: BASE64.encode(&output.welcome_bytes),
            epoch: output.epoch,
        };
        serde_json::to_string(&js).map_err(|_| JsValue::from_str("JSON encoding failed"))
    }

    pub fn join_group_from_welcome(&self, welcome_bytes: &[u8]) -> Result<String, JsValue> {
        let state = self
            .inner
            .join_group_from_welcome(welcome_bytes)
            .map_err(JsValue::from_str)?;
        let js = JsGroupState {
            group_id_b64: BASE64.encode(&state.group_id),
            epoch: state.epoch,
        };
        serde_json::to_string(&js).map_err(|_| JsValue::from_str("JSON encoding failed"))
    }

    pub fn encrypt_application_message(
        &self,
        group_id: &[u8],
        plaintext: &[u8],
    ) -> Result<String, JsValue> {
        let output = self
            .inner
            .encrypt_application_message(group_id, plaintext)
            .map_err(JsValue::from_str)?;
        let js = JsEncryptResult {
            ciphertext_b64: BASE64.encode(&output.ciphertext),
            epoch: output.epoch,
        };
        serde_json::to_string(&js).map_err(|_| JsValue::from_str("JSON encoding failed"))
    }

    pub fn process_incoming_message(
        &self,
        group_id: &[u8],
        message_bytes: &[u8],
    ) -> Result<String, JsValue> {
        let output = self
            .inner
            .process_incoming_message(group_id, message_bytes)
            .map_err(JsValue::from_str)?;
        let js = match output {
            MlsIncomingOutput::Application {
                sender_identity,
                plaintext,
                epoch,
            } => JsIncomingMessage::Application {
                sender_identity,
                plaintext_b64: BASE64.encode(&plaintext),
                epoch,
            },
            MlsIncomingOutput::Commit { epoch } => JsIncomingMessage::Commit { epoch },
        };
        serde_json::to_string(&js).map_err(|_| JsValue::from_str("JSON encoding failed"))
    }

    pub fn self_update(&self, group_id: &[u8]) -> Result<String, JsValue> {
        let output = self
            .inner
            .self_update(group_id)
            .map_err(JsValue::from_str)?;
        let js = JsSelfUpdateResult {
            commit_b64: BASE64.encode(&output.commit_bytes),
            epoch: output.epoch,
        };
        serde_json::to_string(&js).map_err(|_| JsValue::from_str("JSON encoding failed"))
    }
}

#[cfg(test)]
mod tests {
    use super::{MlsEngine, MlsIncomingOutput};

    #[test]
    fn key_package_generation_enforces_bounds() {
        let (alice, keys) = MlsEngine::create_identity("alice", "dev-1").expect("alice");
        assert!(!keys.identity_pub_key.is_empty());
        assert!(!keys.signature_pub_key.is_empty());

        assert!(alice.generate_key_packages(0).is_err());
        assert!(alice.generate_key_packages(51).is_err());

        let kps = alice.generate_key_packages(3).expect("3 key packages");
        assert_eq!(kps.len(), 3);
        assert_ne!(kps[0], kps[1]);
    }

    #[test]
    fn full_three_party_openmls_flow_with_self_update_and_snapshot() {
        let group_id = b"phantom-snap-group-001";

        let (alice, alice_keys) = MlsEngine::create_identity("alice", "dev-a").expect("alice");
        let (bob, _bob_keys) = MlsEngine::create_identity("bob", "dev-b").expect("bob");
        let (charlie, _charlie_keys) =
            MlsEngine::create_identity("charlie", "dev-c").expect("charlie");

        let created = alice.create_group(group_id).expect("create group");
        assert_eq!(created.group_id, group_id);
        assert_eq!(created.epoch, 0);

        // Alice adds Bob via Bob's KeyPackage.
        let bob_kps = bob.generate_key_packages(1).expect("bob kp");
        let add_bob = alice.add_members(group_id, bob_kps).expect("alice add bob");
        assert_eq!(add_bob.epoch, 1);

        // Bob joins via Welcome.
        let bob_joined = bob
            .join_group_from_welcome(&add_bob.welcome_bytes)
            .expect("bob join");
        assert_eq!(bob_joined.group_id, group_id);
        assert_eq!(bob_joined.epoch, 1);

        // Alice and Bob exchange encrypted application messages.
        let msg_a1 = alice
            .encrypt_application_message(group_id, b"hello bob")
            .expect("alice send");
        assert_eq!(msg_a1.epoch, 1);
        match bob
            .process_incoming_message(group_id, &msg_a1.ciphertext)
            .expect("bob recv")
        {
            MlsIncomingOutput::Application {
                sender_identity,
                plaintext,
                epoch,
            } => {
                assert_eq!(sender_identity, "alice:dev-a");
                assert_eq!(plaintext, b"hello bob");
                assert_eq!(epoch, 1);
            }
            other => panic!("expected application message, got {other:?}"),
        }

        let msg_b1 = bob
            .encrypt_application_message(group_id, b"hi alice")
            .expect("bob send");
        match alice
            .process_incoming_message(group_id, &msg_b1.ciphertext)
            .expect("alice recv")
        {
            MlsIncomingOutput::Application {
                sender_identity,
                plaintext,
                epoch,
            } => {
                assert_eq!(sender_identity, "bob:dev-b");
                assert_eq!(plaintext, b"hi alice");
                assert_eq!(epoch, 1);
            }
            other => panic!("expected application message, got {other:?}"),
        }

        // Alice adds Charlie -> Bob merges commit, Charlie joins via Welcome.
        let charlie_kps = charlie.generate_key_packages(1).expect("charlie kp");
        let add_charlie = alice
            .add_members(group_id, charlie_kps)
            .expect("alice add charlie");
        assert_eq!(add_charlie.epoch, 2);

        match bob
            .process_incoming_message(group_id, &add_charlie.commit_bytes)
            .expect("bob merge charlie commit")
        {
            MlsIncomingOutput::Commit { epoch } => assert_eq!(epoch, 2),
            other => panic!("expected commit, got {other:?}"),
        }

        let charlie_joined = charlie
            .join_group_from_welcome(&add_charlie.welcome_bytes)
            .expect("charlie join");
        assert_eq!(charlie_joined.epoch, 2);

        // Post-add message decrypted by Bob and Charlie.
        let msg_a2 = alice
            .encrypt_application_message(group_id, b"welcome charlie!")
            .expect("alice broadcast");
        assert_eq!(msg_a2.epoch, 2);
        for (label, engine) in [("bob", &bob), ("charlie", &charlie)] {
            match engine
                .process_incoming_message(group_id, &msg_a2.ciphertext)
                .expect(label)
            {
                MlsIncomingOutput::Application {
                    sender_identity,
                    plaintext,
                    epoch,
                } => {
                    assert_eq!(sender_identity, "alice:dev-a");
                    assert_eq!(plaintext, b"welcome charlie!");
                    assert_eq!(epoch, 2);
                }
                other => panic!("expected application message for {label}, got {other:?}"),
            }
        }

        // Bob performs PCS self_update -> Alice & Charlie merge commit.
        let rotated = bob.self_update(group_id).expect("bob self_update");
        assert_eq!(rotated.epoch, 3);
        for (label, engine) in [("alice", &alice), ("charlie", &charlie)] {
            match engine
                .process_incoming_message(group_id, &rotated.commit_bytes)
                .expect(label)
            {
                MlsIncomingOutput::Commit { epoch } => assert_eq!(epoch, 3),
                other => panic!("expected commit for {label}, got {other:?}"),
            }
        }

        // Alice exports and restores snapshot (simulating IndexedDB Vault lock/unlock).
        let alice_snapshot = alice.export_snapshot().expect("export alice snapshot");
        let alice_restored =
            MlsEngine::import_snapshot(&alice_snapshot).expect("import alice snapshot");
        assert_eq!(
            alice_restored.identity_pub_key(),
            alice_keys.identity_pub_key
        );
        assert_eq!(
            alice_restored.signature_pub_key(),
            alice_keys.signature_pub_key
        );

        // Charlie sends post-rotation message; restored Alice decrypts it.
        let msg_c1 = charlie
            .encrypt_application_message(group_id, b"after rotation & restore")
            .expect("charlie send");
        assert_eq!(msg_c1.epoch, 3);

        match alice_restored
            .process_incoming_message(group_id, &msg_c1.ciphertext)
            .expect("restored alice recv")
        {
            MlsIncomingOutput::Application {
                sender_identity,
                plaintext,
                epoch,
            } => {
                assert_eq!(sender_identity, "charlie:dev-c");
                assert_eq!(plaintext, b"after rotation & restore");
                assert_eq!(epoch, 3);
            }
            other => panic!("expected application message, got {other:?}"),
        }
    }
}
