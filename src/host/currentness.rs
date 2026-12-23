//! Chain-owner-signed Host currentness status and local generation pinning.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Mutex as StdMutex;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::anchor::TrustAnchorStore;
use crate::crypto::ed25519;
use crate::host::identity::validate_host_id_shape;
use crate::host::key_binding::HostKeyBinding;
use crate::host::proof::HostExecutionProof;
use crate::host::reference::HostRef;
use crate::keyvault_core::crypto::decode_did_key_pubkey;
use crate::keyvault_core::fsutil::{self, LockMode};
use crate::keyvault_core::signing_input::host_identity_status_v1;

/// Provider profile ID for currentness status JSON.
pub const HOST_IDENTITY_STATUS_PROFILE: &str = "host.identity-status/v1";
const HOST_IDENTITY_STATUS_PROOF_VERSION: u8 = 1;
const HOST_IDENTITY_PIN_VERSION: u8 = 1;

/// Lifecycle state of a Host current pointer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostIdentityStatusKind {
    /// Current HostDID is active.
    Active,
    /// Current pointer is retired and no longer usable for new actions.
    Retired,
    /// Host key/current pointer has been revoked.
    Revoked,
    /// Host key/current pointer has expired.
    Expired,
}

/// Chain-owner current Host identity status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostIdentityStatus {
    /// Profile identifier.
    pub profile: String,
    /// Stable HostID.
    pub host_id: String,
    /// Current HostDID.
    pub host_did: String,
    /// Current HostKeyBinding hash.
    pub host_key_binding_hash: String,
    /// Current HostKeyBinding generation.
    pub generation: u64,
    /// Current HostIdentityAnchor id at chain-owner.
    pub current_anchor_id: String,
    /// Current lifecycle state.
    pub status: HostIdentityStatusKind,
    /// Time at which this state was issued.
    pub issued_at: u64,
    /// Optional validity/TTL end for a cached currentness proof.
    pub valid_until: Option<u64>,
}

impl HostIdentityStatus {
    /// Validate the claims envelope fields.
    pub fn validate(&self) -> Result<(), HostCurrentnessError> {
        if self.profile != HOST_IDENTITY_STATUS_PROFILE {
            return Err(HostCurrentnessError::InvalidStatus(format!(
                "unsupported profile: {}",
                self.profile
            )));
        }
        validate_host_id_shape(&self.host_id)
            .map_err(|error| HostCurrentnessError::InvalidStatus(error.to_string()))?;
        decode_did_key_pubkey(&self.host_did)
            .map_err(|error| HostCurrentnessError::InvalidStatus(format!("host_did: {error}")))?;
        crate::validate_blake2b_hash_field("host_key_binding_hash", &self.host_key_binding_hash)
            .map_err(|error| HostCurrentnessError::InvalidStatus(error.to_string()))?;
        if self.generation == 0 {
            return Err(HostCurrentnessError::InvalidStatus(
                "generation must be greater than zero".into(),
            ));
        }
        crate::validate_field("current_anchor_id", &self.current_anchor_id)
            .map_err(|error| HostCurrentnessError::InvalidStatus(error.to_string()))?;
        if self.issued_at == 0 {
            return Err(HostCurrentnessError::InvalidStatus(
                "issued_at must be greater than zero".into(),
            ));
        }
        if let Some(valid_until) = self.valid_until {
            if valid_until < self.issued_at {
                return Err(HostCurrentnessError::InvalidStatus(
                    "valid_until must not be before issued_at".into(),
                ));
            }
        }
        Ok(())
    }

    /// Whether this status describes the supplied HostKeyBinding.
    #[must_use]
    pub fn matches_binding(&self, binding: &HostKeyBinding) -> bool {
        self.host_id == binding.host_id
            && self.host_did == binding.host_did
            && self.generation == binding.generation
            && self.host_key_binding_hash == binding.binding_hash()
    }

    /// Compact Host reference represented by this current status.
    #[must_use]
    pub fn host_ref(&self) -> HostRef {
        HostRef {
            host_id: self.host_id.clone(),
            host_did: self.host_did.clone(),
            host_key_binding_hash: self.host_key_binding_hash.clone(),
            generation: self.generation,
        }
    }

    /// Whether the status is active and still within its validity window.
    #[must_use]
    pub fn is_active_at(&self, now: u64) -> bool {
        self.status == HostIdentityStatusKind::Active
            && self.valid_until.is_none_or(|until| now < until)
    }
}

/// Proof from chain-owner over an exact `HostIdentityStatus` JSON string.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostIdentityStatusProof {
    /// Proof format version, currently 1.
    pub version: u8,
    /// Fresh client nonce bound into the proof.
    pub nonce: String,
    /// Unix seconds at which chain-owner signed the status.
    pub attested_at: u64,
    /// chain-owner G8 signer DID (`did:key`).
    pub signer: String,
    /// Lowercase/uppercase hex Ed25519 signature over `host_identity_status_v1`.
    pub signature: String,
}

/// Signed currentness status evidence returned through a GW/chain-sdk proxy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttestedHostIdentityStatus {
    /// Exact signed status JSON.
    pub status_json: String,
    /// chain-owner currentness proof.
    pub proof: HostIdentityStatusProof,
}

/// Currentness verification or local pin failure.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum HostCurrentnessError {
    /// Unsupported proof version.
    #[error("unsupported HostIdentityStatus proof version: {0}")]
    UnsupportedVersion(u8),
    /// No trusted chain-owner signer exists for the selected source.
    #[error("no trusted currentness signer for source: {0}")]
    NoTrustedSigner(String),
    /// Proof signer is not in the selected trusted signer set.
    #[error("currentness signer {signer} is not trusted for source {source_id}")]
    UntrustedSigner {
        /// Selected trust source.
        source_id: String,
        /// Signer DID presented in the proof.
        signer: String,
    },
    /// Nonce does not match the client-requested nonce.
    #[error("currentness proof nonce mismatch")]
    NonceMismatch,
    /// Proof signature/nonce/attested_at fields are malformed.
    #[error("invalid currentness proof: {0}")]
    InvalidProof(String),
    /// Signed status JSON is malformed.
    #[error("invalid HostIdentityStatus JSON: {0}")]
    InvalidStatusJson(String),
    /// Signed status fields are invalid.
    #[error("invalid HostIdentityStatus: {0}")]
    InvalidStatus(String),
    /// Signed status is for another HostID.
    #[error("HostIdentityStatus host_id mismatch: expected {expected}, got {actual}")]
    HostIdMismatch {
        /// Expected HostID.
        expected: String,
        /// HostID in the signed status.
        actual: String,
    },
    /// Signed current status is not active.
    #[error("Host identity is not active: {0:?}")]
    Inactive(HostIdentityStatusKind),
    /// Signed current status or cached proof is expired.
    #[error("Host identity currentness proof is expired")]
    Expired,
    /// A Host execution proof is invalid or does not match the current status.
    #[error("Host execution proof is invalid for the current status: {0}")]
    InvalidHostProof(String),
    /// Incoming generation is lower than the locally seen generation pin.
    #[error("Host generation rollback for {host_id}: pinned {pinned}, received {received}")]
    GenerationRollback {
        /// HostID.
        host_id: String,
        /// Last seen pinned generation.
        pinned: u64,
        /// Received status generation.
        received: u64,
    },
    /// Persistent pin store failed.
    #[error("Host generation pin store error: {0}")]
    PinStore(String),
}

/// Per-HostID persisted last-seen generation pin.
///
/// Implementations must atomically reject a generation lower than the stored pin and update the
/// pin upward otherwise.
pub trait HostGenerationPinStore: Send + Sync {
    /// Observe a signed currentness generation for a HostID.
    ///
    /// Returns the effective pin after the update. A lower-than-pinned generation fails with
    /// [`HostCurrentnessError::GenerationRollback`].
    fn observe_generation(
        &self,
        host_id: &str,
        generation: u64,
    ) -> Result<u64, HostCurrentnessError>;
}

/// In-memory generation pin store for tests and single-process clients.
#[derive(Default)]
pub struct MemoryHostGenerationPinStore {
    pins: StdMutex<BTreeMap<String, u64>>,
}

impl MemoryHostGenerationPinStore {
    /// Create an empty in-memory pin store.
    pub fn new() -> Self {
        Self::default()
    }
}

impl HostGenerationPinStore for MemoryHostGenerationPinStore {
    fn observe_generation(
        &self,
        host_id: &str,
        generation: u64,
    ) -> Result<u64, HostCurrentnessError> {
        let mut pins = self
            .pins
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let pinned = pins.get(host_id).copied().unwrap_or(0);
        if generation < pinned {
            return Err(HostCurrentnessError::GenerationRollback {
                host_id: host_id.to_string(),
                pinned,
                received: generation,
            });
        }
        pins.insert(host_id.to_string(), generation);
        Ok(generation)
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HostIdentityPinFile {
    version: u8,
    pins: BTreeMap<String, u64>,
}

/// File-backed generation pin store with process locking and atomic writes.
pub struct FileHostGenerationPinStore {
    path: PathBuf,
}

impl FileHostGenerationPinStore {
    /// Construct a persistent pin store at `path`.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// Path to the pin file.
    pub fn path(&self) -> &std::path::Path {
        &self.path
    }

    fn lock_path(&self) -> Result<PathBuf, HostCurrentnessError> {
        let file_name = self
            .path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| HostCurrentnessError::PinStore("pin path has no file name".into()))?;
        Ok(self.path.with_file_name(format!("{file_name}.lock")))
    }

    fn load(&self) -> Result<HostIdentityPinFile, HostCurrentnessError> {
        match std::fs::read(&self.path) {
            Ok(bytes) => {
                let file: HostIdentityPinFile = serde_json::from_slice(&bytes)
                    .map_err(|error| HostCurrentnessError::PinStore(error.to_string()))?;
                if file.version != HOST_IDENTITY_PIN_VERSION {
                    return Err(HostCurrentnessError::PinStore(format!(
                        "unsupported pin file version: {}",
                        file.version
                    )));
                }
                Ok(file)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(HostIdentityPinFile {
                version: HOST_IDENTITY_PIN_VERSION,
                pins: BTreeMap::new(),
            }),
            Err(error) => Err(HostCurrentnessError::PinStore(error.to_string())),
        }
    }

    fn store(&self, file: &HostIdentityPinFile) -> Result<(), HostCurrentnessError> {
        let bytes = serde_json::to_vec(file)
            .map_err(|error| HostCurrentnessError::PinStore(error.to_string()))?;
        fsutil::atomic_write(&self.path, &bytes)
            .map_err(|error| HostCurrentnessError::PinStore(error.to_string()))
    }
}

impl HostGenerationPinStore for FileHostGenerationPinStore {
    fn observe_generation(
        &self,
        host_id: &str,
        generation: u64,
    ) -> Result<u64, HostCurrentnessError> {
        let lock_path = self.lock_path()?;
        let _lock = fsutil::acquire_lock(&lock_path, LockMode::Exclusive)
            .map_err(|error| HostCurrentnessError::PinStore(error.to_string()))?;
        let mut file = self.load()?;
        let pinned = file.pins.get(host_id).copied().unwrap_or(0);
        if generation < pinned {
            return Err(HostCurrentnessError::GenerationRollback {
                host_id: host_id.to_string(),
                pinned,
                received: generation,
            });
        }
        if generation > pinned {
            file.pins.insert(host_id.to_string(), generation);
            self.store(&file)?;
        }
        Ok(generation)
    }
}

/// Verify the chain-owner G8 currentness proof and signed status fields.
///
/// This proves the status response is authentic and structurally valid. Active/expiry checks and
/// local generation pinning are performed by [`verify_current_active_host_identity`].
pub fn verify_host_identity_status_proof(
    attested: &AttestedHostIdentityStatus,
    expected_nonce: &str,
    expected_host_id: &str,
    source_id: &str,
    trust: &TrustAnchorStore,
) -> Result<HostIdentityStatus, HostCurrentnessError> {
    let proof = &attested.proof;
    if proof.version != HOST_IDENTITY_STATUS_PROOF_VERSION {
        return Err(HostCurrentnessError::UnsupportedVersion(proof.version));
    }
    if proof.nonce != expected_nonce {
        return Err(HostCurrentnessError::NonceMismatch);
    }
    let signers = trust
        .signers(source_id)
        .ok_or_else(|| HostCurrentnessError::NoTrustedSigner(source_id.to_string()))?;
    if !signers.contains(&proof.signer) {
        return Err(HostCurrentnessError::UntrustedSigner {
            source_id: source_id.to_string(),
            signer: proof.signer.clone(),
        });
    }
    if proof.attested_at == 0 {
        return Err(HostCurrentnessError::InvalidProof(
            "attested_at must be greater than zero".into(),
        ));
    }
    let public = decode_did_key_pubkey(&proof.signer).map_err(|error| {
        HostCurrentnessError::InvalidProof(format!("invalid signer did:key: {error}"))
    })?;
    let signature = hex::decode(&proof.signature).map_err(|error| {
        HostCurrentnessError::InvalidProof(format!("signature is not hex: {error}"))
    })?;
    if signature.len() != 64 {
        return Err(HostCurrentnessError::InvalidProof(
            "signature must be 64 bytes".into(),
        ));
    }
    let input = host_identity_status_v1(
        proof.nonce.as_str(),
        proof.attested_at,
        &attested.status_json,
    );
    if !ed25519::verify(&public, &input, &signature) {
        return Err(HostCurrentnessError::InvalidProof(
            "signature verification failed".into(),
        ));
    }
    let status: HostIdentityStatus = serde_json::from_str(&attested.status_json)
        .map_err(|error| HostCurrentnessError::InvalidStatusJson(error.to_string()))?;
    status.validate()?;
    if status.host_id != expected_host_id {
        return Err(HostCurrentnessError::HostIdMismatch {
            expected: expected_host_id.to_string(),
            actual: status.host_id,
        });
    }
    Ok(status)
}

/// Verify a currentness proof, update the HostID generation pin, and require an active/unexpired
/// status.
///
/// The pin is updated for authentic statuses before active/expiry is checked, so a later replay of
/// an older active status cannot bypass a revoked or expired higher generation.
pub fn verify_current_active_host_identity(
    attested: &AttestedHostIdentityStatus,
    expected_nonce: &str,
    expected_host_id: &str,
    source_id: &str,
    trust: &TrustAnchorStore,
    now: u64,
    pins: &dyn HostGenerationPinStore,
) -> Result<HostIdentityStatus, HostCurrentnessError> {
    let status = verify_host_identity_status_proof(
        attested,
        expected_nonce,
        expected_host_id,
        source_id,
        trust,
    )?;
    pins.observe_generation(&status.host_id, status.generation)?;
    if status.status != HostIdentityStatusKind::Active {
        return Err(HostCurrentnessError::Inactive(status.status));
    }
    if status.valid_until.is_some_and(|until| now >= until) {
        return Err(HostCurrentnessError::Expired);
    }
    Ok(status)
}

/// Verify a Host execution proof against an already-authenticated current status.
///
/// The status must be supplied by [`verify_host_identity_status_proof`] or
/// [`verify_current_active_host_identity`]; this function does not verify the status signature
/// itself.
pub fn verify_host_execution_against_status(
    proof: &HostExecutionProof,
    payload: &[u8],
    status: &HostIdentityStatus,
    now: u64,
) -> Result<(), HostCurrentnessError> {
    status.validate()?;
    if status.status != HostIdentityStatusKind::Active {
        return Err(HostCurrentnessError::Inactive(status.status));
    }
    if status.valid_until.is_some_and(|until| now >= until) {
        return Err(HostCurrentnessError::Expired);
    }
    proof
        .verify_payload(payload)
        .map_err(|error| HostCurrentnessError::InvalidHostProof(error.to_string()))?;
    if proof.host_ref() != status.host_ref() {
        return Err(HostCurrentnessError::InvalidHostProof(
            "Host execution proof does not match the current Host status".into(),
        ));
    }
    Ok(())
}

/// Verify currentness and a Host execution proof in one client-side check.
///
/// This validates the chain-owner currentness proof/nonce/trust, updates the generation pin,
/// requires active/current status, and verifies the Host execution proof against that status.
/// Initial authority/HostBinding trust and role authorization remain caller responsibilities.
#[allow(clippy::too_many_arguments)]
pub fn verify_current_host_execution(
    attested_status: &AttestedHostIdentityStatus,
    expected_nonce: &str,
    expected_host_id: &str,
    source_id: &str,
    trust: &TrustAnchorStore,
    now: u64,
    pins: &dyn HostGenerationPinStore,
    proof: &HostExecutionProof,
    payload: &[u8],
) -> Result<HostIdentityStatus, HostCurrentnessError> {
    let status = verify_current_active_host_identity(
        attested_status,
        expected_nonce,
        expected_host_id,
        source_id,
        trust,
        now,
        pins,
    )?;
    verify_host_execution_against_status(proof, payload, &status, now)?;
    Ok(status)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::*;
    use crate::host::identity::{HOST_ROOT_SCHEME, derive_host_id, host_did_from_seed};
    use crate::host::key_binding::{HOST_KEY_BINDING_PROFILE, sign_current_generation};
    use crate::host::proof::sign_host_execution_proof;
    use crate::keyvault_core::crypto::encode_did_key;

    const SOURCE: &str = "chain-owner.test";
    const NONCE: &str = "nonce-1";
    const SIGNER_SEED: [u8; 32] = [0x31; 32];

    fn signer() -> (String, [u8; 32]) {
        let public = ed25519::public_key_from_seed(&SIGNER_SEED);
        (encode_did_key(&public), SIGNER_SEED)
    }

    fn host_id() -> String {
        crate::host::identity::derive_host_id(&[0x44; 32])
    }

    fn status(
        generation: u64,
        state: HostIdentityStatusKind,
        valid_until: Option<u64>,
    ) -> HostIdentityStatus {
        HostIdentityStatus {
            profile: HOST_IDENTITY_STATUS_PROFILE.into(),
            host_id: host_id(),
            host_did: crate::host::identity::host_did_from_seed(&[0x22; 32]),
            host_key_binding_hash: format!("blake2b:{}", "11".repeat(32)),
            generation,
            current_anchor_id: "anchor-current".into(),
            status: state,
            issued_at: 100,
            valid_until,
        }
    }

    fn attested(status: &HostIdentityStatus) -> AttestedHostIdentityStatus {
        let (signer, seed) = signer();
        let status_json = serde_json::to_string(status).unwrap();
        let signature = hex::encode(ed25519::sign_with_seed(
            &seed,
            &host_identity_status_v1(NONCE, 1_700_000_000, &status_json),
        ));
        AttestedHostIdentityStatus {
            status_json,
            proof: HostIdentityStatusProof {
                version: 1,
                nonce: NONCE.into(),
                attested_at: 1_700_000_000,
                signer,
                signature,
            },
        }
    }

    fn binding(seed: &[u8; 32]) -> HostKeyBinding {
        let host_id = derive_host_id(&[0x44; 32]);
        let mut binding = HostKeyBinding {
            profile: HOST_KEY_BINDING_PROFILE.into(),
            host_id,
            host_did: host_did_from_seed(seed),
            generation: 1,
            previous_binding_id: None,
            previous_host_did: None,
            issued_at: 100,
            valid_from: Some(100),
            valid_until: None,
            key_nonce: hex::encode([5u8; 32]),
            host_root_scheme: HOST_ROOT_SCHEME,
            host_fingerprint_provider: "test.provider".into(),
            signature: Vec::new(),
            rotation_signature: None,
        };
        binding.signature = sign_current_generation(&binding, seed);
        binding
    }

    fn status_for_binding(binding: &HostKeyBinding) -> HostIdentityStatus {
        HostIdentityStatus {
            profile: HOST_IDENTITY_STATUS_PROFILE.into(),
            host_id: binding.host_id.clone(),
            host_did: binding.host_did.clone(),
            host_key_binding_hash: binding.binding_hash(),
            generation: binding.generation,
            current_anchor_id: "anchor-current".into(),
            status: HostIdentityStatusKind::Active,
            issued_at: 100,
            valid_until: Some(200),
        }
    }

    fn trust() -> TrustAnchorStore {
        let (signer, _) = signer();
        let mut trust = TrustAnchorStore::new();
        trust.insert_signer(SOURCE, &signer).unwrap();
        trust
    }

    #[test]
    fn valid_status_proof_verifies() {
        let status = status(1, HostIdentityStatusKind::Active, None);
        let verified = verify_host_identity_status_proof(
            &attested(&status),
            NONCE,
            &host_id(),
            SOURCE,
            &trust(),
        )
        .expect("valid status proof");
        assert_eq!(verified, status);
    }

    #[test]
    fn any_trusted_signer_may_verify() {
        let status = status(1, HostIdentityStatusKind::Active, None);
        let other_seed = [0x32; 32];
        let other_signer = encode_did_key(&ed25519::public_key_from_seed(&other_seed));
        let mut trust = trust();
        trust.insert_signer(SOURCE, &other_signer).unwrap();
        let mut proof = attested(&status);
        let status_json = proof.status_json.clone();
        proof.proof.signer = other_signer;
        proof.proof.signature = hex::encode(ed25519::sign_with_seed(
            &other_seed,
            &host_identity_status_v1(NONCE, 1_700_000_000, &status_json),
        ));
        verify_host_identity_status_proof(&proof, NONCE, &host_id(), SOURCE, &trust)
            .expect("second root is trusted");
    }

    #[test]
    fn proof_binding_checks_reject_bad_evidence() {
        let status = status(1, HostIdentityStatusKind::Active, None);
        let valid = attested(&status);
        assert!(matches!(
            verify_host_identity_status_proof(&valid, "other", &host_id(), SOURCE, &trust()),
            Err(HostCurrentnessError::NonceMismatch)
        ));
        let mut tampered = valid.clone();
        tampered.status_json = tampered
            .status_json
            .replace("anchor-current", "anchor-other");
        assert!(matches!(
            verify_host_identity_status_proof(&tampered, NONCE, &host_id(), SOURCE, &trust()),
            Err(HostCurrentnessError::InvalidProof(_))
        ));
        let other_host_id = crate::host::identity::derive_host_id(&[0x55; 32]);
        assert!(matches!(
            verify_host_identity_status_proof(&valid, NONCE, &other_host_id, SOURCE, &trust()),
            Err(HostCurrentnessError::HostIdMismatch { .. })
        ));
    }

    #[test]
    fn currentness_requires_active_and_unexpired_status() {
        let pins = MemoryHostGenerationPinStore::new();
        let active = status(2, HostIdentityStatusKind::Active, Some(200));
        verify_current_active_host_identity(
            &attested(&active),
            NONCE,
            &host_id(),
            SOURCE,
            &trust(),
            150,
            &pins,
        )
        .expect("active current status");
        assert!(matches!(
            verify_current_active_host_identity(
                &attested(&active),
                NONCE,
                &host_id(),
                SOURCE,
                &trust(),
                200,
                &pins,
            ),
            Err(HostCurrentnessError::Expired)
        ));
        let revoked = attested(&status(3, HostIdentityStatusKind::Revoked, None));
        assert!(matches!(
            verify_current_active_host_identity(
                &revoked,
                NONCE,
                &host_id(),
                SOURCE,
                &trust(),
                150,
                &pins,
            ),
            Err(HostCurrentnessError::Inactive(
                HostIdentityStatusKind::Revoked
            ))
        ));
    }

    #[test]
    fn generation_pin_rejects_rollback_even_after_inactive_status() {
        let pins = MemoryHostGenerationPinStore::new();
        let revoked = attested(&status(5, HostIdentityStatusKind::Revoked, None));
        assert!(matches!(
            verify_current_active_host_identity(
                &revoked,
                NONCE,
                &host_id(),
                SOURCE,
                &trust(),
                150,
                &pins,
            ),
            Err(HostCurrentnessError::Inactive(
                HostIdentityStatusKind::Revoked
            ))
        ));
        let older_active = attested(&status(4, HostIdentityStatusKind::Active, None));
        assert!(matches!(
            verify_current_active_host_identity(
                &older_active,
                NONCE,
                &host_id(),
                SOURCE,
                &trust(),
                150,
                &pins,
            ),
            Err(HostCurrentnessError::GenerationRollback { .. })
        ));
    }

    #[test]
    fn file_pin_store_persists_and_rejects_rollback() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("host-pins.json");
        let pins = FileHostGenerationPinStore::new(&path);
        assert_eq!(pins.observe_generation(&host_id(), 3).unwrap(), 3);
        assert_eq!(pins.observe_generation(&host_id(), 4).unwrap(), 4);
        assert!(matches!(
            pins.observe_generation(&host_id(), 2),
            Err(HostCurrentnessError::GenerationRollback { .. })
        ));
        let reopened = FileHostGenerationPinStore::new(&path);
        assert!(matches!(
            reopened.observe_generation(&host_id(), 3),
            Err(HostCurrentnessError::GenerationRollback { .. })
        ));
    }

    #[test]
    fn currentness_and_host_execution_proof_verify_together() {
        let host_seed = [0x22; 32];
        let binding = binding(&host_seed);
        let status = status_for_binding(&binding);
        let proof = sign_host_execution_proof(&binding, &host_seed, "credential.issue", b"payload")
            .unwrap();
        let pins = MemoryHostGenerationPinStore::new();
        let verified = verify_current_host_execution(
            &attested(&status),
            NONCE,
            &binding.host_id,
            SOURCE,
            &trust(),
            150,
            &pins,
            &proof,
            b"payload",
        )
        .expect("currentness + host proof");
        assert_eq!(verified.host_ref(), HostRef::from_binding(&binding));
        assert_eq!(verified.host_ref(), proof.host_ref());
        assert!(matches!(
            verify_host_execution_against_status(&proof, b"other", &status, 150),
            Err(HostCurrentnessError::InvalidHostProof(_))
        ));
    }
}
