//! Compact Host identity references used by credentials, bindings and actor contexts.

use serde::{Deserialize, Serialize};

use crate::DidSdkError;

use super::identity::validate_host_id_shape;
use super::key_binding::HostKeyBinding;
use super::proof::HostExecutionProof;

/// A reference to one Host key-binding generation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostRef {
    /// Stable HostID.
    pub host_id: String,
    /// HostDID for this generation.
    pub host_did: String,
    /// HostKeyBinding hash for this generation.
    pub host_key_binding_hash: String,
    /// HostKeyBinding generation.
    pub generation: u64,
}

impl HostRef {
    /// Construct a reference from a validated HostKeyBinding.
    #[must_use]
    pub fn from_binding(binding: &HostKeyBinding) -> Self {
        Self {
            host_id: binding.host_id.clone(),
            host_did: binding.host_did.clone(),
            host_key_binding_hash: binding.binding_hash(),
            generation: binding.generation,
        }
    }

    /// Construct a reference from a HostExecutionProof.
    #[must_use]
    pub fn from_proof(proof: &HostExecutionProof) -> Self {
        Self {
            host_id: proof.host_id.clone(),
            host_did: proof.host_did.clone(),
            host_key_binding_hash: proof.host_key_binding_hash.clone(),
            generation: proof.generation,
        }
    }

    /// Validate HostRef field shapes.
    pub fn validate(&self) -> Result<(), DidSdkError> {
        validate_host_id_shape(&self.host_id)?;
        crate::keyvault_core::crypto::decode_did_key_pubkey(&self.host_did)
            .map_err(|error| DidSdkError::InvalidArgument(format!("invalid host_did: {error}")))?;
        crate::validate_blake2b_hash_field("host_key_binding_hash", &self.host_key_binding_hash)?;
        if self.generation == 0 {
            return Err(DidSdkError::InvalidArgument(
                "HostRef generation must be greater than zero".into(),
            ));
        }
        Ok(())
    }

    /// Whether this reference matches a HostKeyBinding.
    #[must_use]
    pub fn matches_binding(&self, binding: &HostKeyBinding) -> bool {
        self == &Self::from_binding(binding)
    }

    /// Whether this reference matches a HostExecutionProof.
    #[must_use]
    pub fn matches_proof(&self, proof: &HostExecutionProof) -> bool {
        self == &Self::from_proof(proof)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::*;

    #[test]
    fn validation_rejects_bad_shapes() {
        let valid = HostRef {
            host_id: crate::host::identity::derive_host_id(&[0x44; 32]),
            host_did: crate::host::identity::host_did_from_seed(&[0x22; 32]),
            host_key_binding_hash: format!("blake2b:{}", "11".repeat(32)),
            generation: 1,
        };
        valid.validate().expect("valid HostRef");
        let mut invalid = valid;
        invalid.generation = 0;
        assert!(invalid.validate().is_err());
    }
}
