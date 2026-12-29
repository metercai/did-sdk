//! Compact Host identity references used by credentials, bindings and actor contexts.

use serde::{Deserialize, Serialize};

use crate::DidSdkError;

use super::identity::validate_host_id_shape;
use super::key_binding::HostKeyBinding;
use super::proof::HostExecutionProof;

/// A compact reference to a Host and its single HostKeyBinding.
///
/// This is a reference only; it is not a credential and has no
/// [`crate::CredentialKind`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostRef {
    /// HostID = the Host's Ed25519 did:key.
    pub host_id: String,
    /// HostKeyBinding hash.
    pub host_key_binding_hash: String,
}

impl HostRef {
    /// Construct a reference from a validated HostKeyBinding.
    #[must_use]
    pub fn from_binding(binding: &HostKeyBinding) -> Self {
        Self {
            host_id: binding.host_id.clone(),
            host_key_binding_hash: binding.binding_hash(),
        }
    }

    /// Construct a reference from a HostExecutionProof.
    #[must_use]
    pub fn from_proof(proof: &HostExecutionProof) -> Self {
        Self {
            host_id: proof.host_id.clone(),
            host_key_binding_hash: proof.host_key_binding_hash.clone(),
        }
    }

    /// Validate HostRef field shapes.
    pub fn validate(&self) -> Result<(), DidSdkError> {
        validate_host_id_shape(&self.host_id)?;
        crate::validate_blake2b_hash_field("host_key_binding_hash", &self.host_key_binding_hash)?;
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
            host_id: crate::host::identity::host_id_from_key_seed(&[0x22; 32]),
            host_key_binding_hash: format!("blake2b:{}", "11".repeat(32)),
        };
        valid.validate().expect("valid HostRef");
        let mut invalid = valid;
        invalid.host_id = "host_legacy".into();
        assert!(invalid.validate().is_err());
    }
}
