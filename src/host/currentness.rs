//! Chain-owner-signed Host currentness status (v8: one HostID, no generations).

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::anchor_verifier::AnchorProofRoots;
use crate::crypto::ed25519;
use crate::host::identity::validate_host_id_shape;
use crate::host::key_binding::HostKeyBinding;
use crate::host::proof::HostExecutionProof;
use crate::host::reference::HostRef;
use crate::keyvault_core::crypto::decode_did_key_pubkey;
use crate::keyvault_core::signing_input::host_identity_status_v1;

/// Provider profile ID for currentness status JSON.
pub const HOST_IDENTITY_STATUS_PROFILE: &str = "host.identity-status/v2";
const HOST_IDENTITY_STATUS_PROOF_VERSION: u8 = 1;

/// Lifecycle state of a Host current pointer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostIdentityStatusKind {
    /// The HostID key is active.
    Active,
    /// The Host is retired and no longer usable for new actions.
    Retired,
    /// The Host key/current pointer has been revoked.
    Revoked,
    /// The Host key/current pointer has expired.
    Expired,
}

/// Chain-owner current Host identity status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostIdentityStatus {
    /// Profile identifier.
    pub profile: String,
    /// HostID = the Host's did:key.
    pub host_id: String,
    /// Current HostKeyBinding hash.
    pub host_key_binding_hash: String,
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
        crate::validate_blake2b_hash_field("host_key_binding_hash", &self.host_key_binding_hash)
            .map_err(|error| HostCurrentnessError::InvalidStatus(error.to_string()))?;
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
        self.host_id == binding.host_id && self.host_key_binding_hash == binding.binding_hash()
    }

    /// Compact Host reference represented by this current status.
    #[must_use]
    pub fn host_ref(&self) -> HostRef {
        HostRef {
            host_id: self.host_id.clone(),
            host_key_binding_hash: self.host_key_binding_hash.clone(),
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

/// Currentness verification failure.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum HostCurrentnessError {
    /// Unsupported proof version.
    #[error("unsupported HostIdentityStatus proof version: {0}")]
    UnsupportedVersion(u8),
    /// Proof signer is not in the trusted root set.
    #[error("currentness signer {signer} is not a trusted root")]
    UntrustedSigner {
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
}

/// Verify the chain-owner G8 currentness proof and signed status fields.
///
/// This proves the status response is authentic and structurally valid. Active/expiry checks are
/// performed by [`verify_current_active_host_identity`].
pub fn verify_host_identity_status_proof(
    attested: &AttestedHostIdentityStatus,
    expected_nonce: &str,
    expected_host_id: &str,
    roots: &AnchorProofRoots,
) -> Result<HostIdentityStatus, HostCurrentnessError> {
    let proof = &attested.proof;
    if proof.version != HOST_IDENTITY_STATUS_PROOF_VERSION {
        return Err(HostCurrentnessError::UnsupportedVersion(proof.version));
    }
    if proof.nonce != expected_nonce {
        return Err(HostCurrentnessError::NonceMismatch);
    }
    if !roots.contains(&proof.signer) {
        return Err(HostCurrentnessError::UntrustedSigner {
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

/// Verify a currentness proof and require an active/unexpired status.
///
/// v8 has no generations, so there is no monotonic generation pin. Revocation status is still
/// authoritative for the current HostID/anchor; a revoked status must not be treated as current.
pub fn verify_current_active_host_identity(
    attested: &AttestedHostIdentityStatus,
    expected_nonce: &str,
    expected_host_id: &str,
    roots: &AnchorProofRoots,
    now: u64,
) -> Result<HostIdentityStatus, HostCurrentnessError> {
    let status =
        verify_host_identity_status_proof(attested, expected_nonce, expected_host_id, roots)?;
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
/// Initial authority/HostBinding trust and role authorization remain caller responsibilities.
#[allow(clippy::too_many_arguments)]
pub fn verify_current_host_execution(
    attested_status: &AttestedHostIdentityStatus,
    expected_nonce: &str,
    expected_host_id: &str,
    roots: &AnchorProofRoots,
    now: u64,
    proof: &HostExecutionProof,
    payload: &[u8],
) -> Result<HostIdentityStatus, HostCurrentnessError> {
    let status =
        verify_current_active_host_identity(attested_status, expected_nonce, expected_host_id, roots, now)?;
    verify_host_execution_against_status(proof, payload, &status, now)?;
    Ok(status)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::*;
    use crate::host::identity::host_id_from_key_seed;
    use crate::host::identity::HOST_ROOT_SCHEME;
    use crate::host::key_binding::HOST_KEY_BINDING_PROFILE;
    use crate::host::key_binding::sign_host_key_binding;
    use crate::host::proof::sign_host_execution_proof;
    use crate::keyvault_core::crypto::encode_did_key;

    const NONCE: &str = "nonce-1";
    const SIGNER_SEED: [u8; 32] = [0x31; 32];

    fn signer() -> (String, [u8; 32]) {
        let public = ed25519::public_key_from_seed(&SIGNER_SEED);
        (encode_did_key(&public), SIGNER_SEED)
    }

    fn host_id() -> String {
        host_id_from_key_seed(&[0x22; 32])
    }

    fn binding(seed: &[u8; 32]) -> HostKeyBinding {
        let mut binding = HostKeyBinding {
            profile: HOST_KEY_BINDING_PROFILE.into(),
            host_id: host_id_from_key_seed(seed),
            issued_at: 100,
            valid_from: Some(100),
            valid_until: None,
            host_root_scheme: HOST_ROOT_SCHEME,
            host_fingerprint_provider: "test.provider".into(),
            signature: Vec::new(),
        };
        binding.signature = sign_host_key_binding(&binding, seed);
        binding
    }

    fn status(state: HostIdentityStatusKind, valid_until: Option<u64>) -> HostIdentityStatus {
        HostIdentityStatus {
            profile: HOST_IDENTITY_STATUS_PROFILE.into(),
            host_id: host_id(),
            host_key_binding_hash: format!("blake2b:{}", "11".repeat(32)),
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

    fn roots() -> AnchorProofRoots {
        let (signer, _) = signer();
        let mut roots = AnchorProofRoots::new();
        roots.insert(&signer).unwrap();
        roots
    }

    #[test]
    fn valid_status_proof_verifies() {
        let status = status(HostIdentityStatusKind::Active, None);
        let verified =
            verify_host_identity_status_proof(&attested(&status), NONCE, &host_id(), &roots())
                .expect("valid status proof");
        assert_eq!(verified, status);
    }

    #[test]
    fn proof_binding_checks_reject_bad_evidence() {
        let status = status(HostIdentityStatusKind::Active, None);
        let valid = attested(&status);
        assert!(matches!(
            verify_host_identity_status_proof(&valid, "other", &host_id(), &roots()),
            Err(HostCurrentnessError::NonceMismatch)
        ));
        let mut tampered = valid.clone();
        tampered.status_json = tampered
            .status_json
            .replace("anchor-current", "anchor-other");
        assert!(matches!(
            verify_host_identity_status_proof(&tampered, NONCE, &host_id(), &roots()),
            Err(HostCurrentnessError::InvalidProof(_))
        ));
        let other_host_id = host_id_from_key_seed(&[0x55; 32]);
        assert!(matches!(
            verify_host_identity_status_proof(&valid, NONCE, &other_host_id, &roots()),
            Err(HostCurrentnessError::HostIdMismatch { .. })
        ));
    }

    #[test]
    fn currentness_requires_active_and_unexpired_status() {
        let active = status(HostIdentityStatusKind::Active, Some(200));
        verify_current_active_host_identity(
            &attested(&active),
            NONCE,
            &host_id(),
            &roots(),
            150,
        )
        .expect("active current status");
        assert!(matches!(
            verify_current_active_host_identity(
                &attested(&active),
                NONCE,
                &host_id(),
                &roots(),
                200,
            ),
            Err(HostCurrentnessError::Expired)
        ));
        let revoked = attested(&status(HostIdentityStatusKind::Revoked, None));
        assert!(matches!(
            verify_current_active_host_identity(&revoked, NONCE, &host_id(), &roots(), 150),
            Err(HostCurrentnessError::Inactive(
                HostIdentityStatusKind::Revoked
            ))
        ));
    }

    #[test]
    fn currentness_and_host_execution_proof_verify_together() {
        let host_seed = [0x22; 32];
        let binding = binding(&host_seed);
        let mut status = status(HostIdentityStatusKind::Active, Some(200));
        status.host_id = binding.host_id.clone();
        status.host_key_binding_hash = binding.binding_hash();
        let proof = sign_host_execution_proof(&binding, &host_seed, "credential.issue", b"payload")
            .unwrap();
        let verified = verify_current_host_execution(
            &attested(&status),
            NONCE,
            &binding.host_id,
            &roots(),
            150,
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

    #[test]
    fn status_matches_only_its_binding() {
        let seed = [0x22; 32];
        let binding = binding(&seed);
        let mut status = status(HostIdentityStatusKind::Active, None);
        assert!(!status.matches_binding(&binding));
        status.host_id = binding.host_id.clone();
        status.host_key_binding_hash = binding.binding_hash();
        assert!(status.matches_binding(&binding));
    }
}
