//! Host execution proofs for credentials, anchors and state-changing actions.

use std::time::{SystemTime, UNIX_EPOCH};

use crate::DidSdkError;
use crate::keyvault_core::crypto::ed25519;
use serde::{Deserialize, Serialize};

use super::identity::{generate_key_nonce, validate_host_id_shape};
use super::key_binding::HostKeyBinding;
use super::reference::HostRef;

/// Provider profile ID for Host execution proofs.
pub const HOST_EXECUTION_PROOF_PROFILE: &str = "host.execution-proof/v2";

/// A Host execution proof (not a credential).
///
/// It binds a purpose and exact payload digest to a HostID and its HostKeyBinding.
/// HostID is the did:key (verification key); there is no separate host_did/generation.
/// The caller must still check freshness/profile replay rules.
///
/// This is a purpose-bound proof, not a [`crate::CredentialKind`] member: it is
/// neither `Anchor` nor `Vc` and must never be counted as a credential.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostExecutionProof {
    /// Profile identifier.
    pub profile: String,
    /// Domain-separated purpose (for example `credential.issue`).
    pub purpose: String,
    /// `blake2b:`-prefixed digest of the exact payload covered by this proof.
    pub payload_hash: String,
    /// HostID = did:key that produced the signature.
    pub host_id: String,
    /// Current HostKeyBinding binding hash at proof time.
    pub host_key_binding_hash: String,
    /// Unix seconds when the proof was created.
    pub issued_at: u64,
    /// Random 32-byte nonce, encoded as lowercase hex.
    pub nonce: String,
    /// Ed25519 signature over `signing_input`.
    pub signature: Vec<u8>,
}

impl HostExecutionProof {
    /// Canonical bytes signed by the HostID key.
    #[must_use]
    pub fn signing_input(&self) -> Vec<u8> {
        crate::keyvault_core::signing_input::host_execution_proof_v2(
            &self.profile,
            &self.purpose,
            &self.payload_hash,
            &self.host_id,
            &self.host_key_binding_hash,
            self.issued_at,
            &self.nonce,
        )
    }

    /// Compact Host reference represented by this proof.
    #[must_use]
    pub fn host_ref(&self) -> HostRef {
        HostRef::from_proof(self)
    }

    /// Verify shape, payload digest and HostID signature without an external HostKeyBinding.
    ///
    /// This is useful when authority/currentness evidence already supplies the Host key reference.
    /// The caller must still check the Host reference against currentness/authority state.
    pub fn verify_payload(&self, payload: &[u8]) -> Result<(), DidSdkError> {
        self.validate_shape()?;
        let actual_payload_hash = payload_hash(payload);
        if actual_payload_hash != self.payload_hash {
            return Err(DidSdkError::HostProofInvalid(
                "proof payload hash does not match".into(),
            ));
        }
        let public = crate::keyvault_core::crypto::decode_did_key_pubkey(&self.host_id)
            .map_err(|error| DidSdkError::HostProofInvalid(format!("invalid host_id: {error}")))?;
        if !ed25519::verify(&public, &self.signing_input(), &self.signature) {
            return Err(DidSdkError::HostProofInvalid(
                "Host execution proof signature mismatch".into(),
            ));
        }
        Ok(())
    }

    /// Verify shape, signature and binding consistency against one HostKeyBinding.
    ///
    /// This does not perform chain-root/currentness checks beyond verifying that the supplied
    /// HostKeyBinding is itself valid. Use [`verify_host_execution_proof_chain`] when the full
    /// HostKeyBinding chain is available, and HostIdentityAnchor currentness for globally
    /// resolvable Hosts.
    pub fn verify(&self, payload: &[u8], binding: &HostKeyBinding) -> Result<(), DidSdkError> {
        self.validate_shape()?;
        binding.verify_self().map_err(|error| {
            DidSdkError::HostProofInvalid(format!("HostKeyBinding invalid: {error}"))
        })?;
        if binding.host_id != self.host_id {
            return Err(DidSdkError::HostProofInvalid(
                "proof host_id does not match HostKeyBinding".into(),
            ));
        }
        if binding.binding_hash() != self.host_key_binding_hash {
            return Err(DidSdkError::HostProofInvalid(
                "proof HostKeyBinding hash does not match".into(),
            ));
        }
        self.verify_payload(payload)
    }

    /// Validate field shapes and signature length without checking the HostKeyBinding.
    pub fn validate_shape(&self) -> Result<(), DidSdkError> {
        if self.profile != HOST_EXECUTION_PROOF_PROFILE {
            return Err(DidSdkError::HostProofInvalid(format!(
                "unsupported profile: {}",
                self.profile
            )));
        }
        crate::validate_field("purpose", &self.purpose)
            .map_err(|error| DidSdkError::HostProofInvalid(error.to_string()))?;
        crate::validate_blake2b_hash_field("payload_hash", &self.payload_hash)
            .map_err(|error| DidSdkError::HostProofInvalid(error.to_string()))?;
        validate_host_id_shape(&self.host_id)
            .map_err(|error| DidSdkError::HostProofInvalid(error.to_string()))?;
        crate::validate_blake2b_hash_field("host_key_binding_hash", &self.host_key_binding_hash)
            .map_err(|error| DidSdkError::HostProofInvalid(error.to_string()))?;
        if self.issued_at == 0 {
            return Err(DidSdkError::HostProofInvalid(
                "issued_at must be greater than zero".into(),
            ));
        }
        let nonce = hex::decode(&self.nonce).map_err(|_| {
            DidSdkError::HostProofInvalid("nonce must be 64 lowercase hex characters".into())
        })?;
        if nonce.len() != 32
            || self.nonce.len() != 64
            || self
                .nonce
                .bytes()
                .any(|byte| !(byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)))
        {
            return Err(DidSdkError::HostProofInvalid(
                "nonce must be 32 bytes encoded as lowercase hex".into(),
            ));
        }
        if self.signature.len() != 64 {
            return Err(DidSdkError::HostProofInvalid(
                "signature must be 64 bytes".into(),
            ));
        }
        Ok(())
    }
}

/// `blake2b:`-prefixed BLAKE2b-256 digest used as a Host proof payload hash.
#[must_use]
pub fn payload_hash(payload: &[u8]) -> String {
    let digest = crate::keyvault_core::crypto::blake2::blake2b256(payload);
    format!("blake2b:{}", hex::encode(digest))
}

/// Create and sign a Host execution proof with a HostKeyBinding and its HostID key seed.
pub(crate) fn sign_host_execution_proof(
    binding: &HostKeyBinding,
    host_key_seed: &[u8; 32],
    purpose: &str,
    payload: &[u8],
) -> Result<HostExecutionProof, DidSdkError> {
    crate::validate_field("purpose", purpose)?;
    binding.verify_self()?;
    let issued_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|error| DidSdkError::BackendUnavailable(format!("system clock error: {error}")))?;
    if issued_at == 0 {
        return Err(DidSdkError::HostProofInvalid(
            "system clock returned zero".into(),
        ));
    }
    let nonce = generate_key_nonce()?;
    let mut proof = HostExecutionProof {
        profile: HOST_EXECUTION_PROOF_PROFILE.into(),
        purpose: purpose.into(),
        payload_hash: payload_hash(payload),
        host_id: binding.host_id.clone(),
        host_key_binding_hash: binding.binding_hash(),
        issued_at,
        nonce: hex::encode(nonce),
        signature: vec![0u8; 64],
    };
    proof.signature = ed25519::sign_with_seed(host_key_seed, &proof.signing_input());
    Ok(proof)
}
