//! A Host's self-signed HostKeyBinding (v8: one fixed HostKey, no rotation chain).
//!
//! HostID is the Ed25519 did:key of the HostKey. There is no separate host_did, generation,
//! previous link or rotation signature. Replacing the key replaces the HostID and invalidates
//! every old relation.

use serde::{Deserialize, Serialize};

use crate::DidSdkError;
use crate::crypto::ed25519::sign_with_seed;
use crate::keyvault_core::crypto::ed25519;
use crate::profile::{CredentialProfileKind, ProfileRegistry};

use super::identity::{HOST_ROOT_SCHEME, validate_host_id_shape};

/// Provider profile identifier for HostKeyBinding (v8 single-key shape).
pub const HOST_KEY_BINDING_PROFILE: &str = "host.key-binding/v2";

/// A Host self-issued key-binding record. HostID is its Ed25519 did:key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostKeyBinding {
    /// Profile identifier; must be [`HOST_KEY_BINDING_PROFILE`].
    pub profile: String,
    /// HostID = did:key of the HostKey (also the verification key).
    pub host_id: String,
    /// Unix timestamp of issuance.
    pub issued_at: u64,
    /// Optional validity start.
    pub valid_from: Option<u64>,
    /// Optional validity end.
    pub valid_until: Option<u64>,
    /// HostRoot scheme version (local derivation metadata only).
    pub host_root_scheme: u32,
    /// Provider ID that selected the Host fingerprint.
    pub host_fingerprint_provider: String,
    /// Ed25519 signature by the HostID key.
    pub signature: Vec<u8>,
}

impl HostKeyBinding {
    /// Canonical bytes signed by the HostID key.
    #[must_use]
    pub fn signing_input(&self) -> Vec<u8> {
        crate::keyvault_core::signing_input::host_key_binding_v2(
            &self.profile,
            &self.host_id,
            self.issued_at,
            self.valid_from,
            self.valid_until,
            self.host_root_scheme,
            &self.host_fingerprint_provider,
        )
    }

    /// Hash of the unsigned fields, used as the HostKeyBinding reference.
    #[must_use]
    pub fn binding_hash(&self) -> String {
        let digest = crate::keyvault_core::crypto::blake2::blake2b256(&self.signing_input());
        format!("blake2b:{}", hex::encode(digest))
    }

    /// Whether the optional HostKeyBinding validity window covers `now`.
    #[must_use]
    pub fn is_valid_at(&self, now: u64) -> bool {
        self.valid_from.is_none_or(|start| start <= now)
            && self.valid_until.is_none_or(|end| now < end)
    }

    /// Validate field shapes and the signature made by the HostID key itself.
    pub fn verify_self(&self) -> Result<(), DidSdkError> {
        self.validate_shape()?;
        let public = crate::keyvault_core::crypto::decode_did_key_pubkey(&self.host_id).map_err(
            |error| {
                DidSdkError::HostKeyBindingInvalid(format!(
                    "host_id is not a valid did:key: {error}"
                ))
            },
        )?;
        if self.signature.len() != 64 {
            return Err(DidSdkError::HostKeyBindingInvalid(
                "HostKeyBinding signature must be 64 bytes".into(),
            ));
        }
        if !ed25519::verify(&public, &self.signing_input(), &self.signature) {
            return Err(DidSdkError::HostKeyBindingInvalid(
                "HostKeyBinding signature mismatch".into(),
            ));
        }
        Ok(())
    }

    fn validate_shape(&self) -> Result<(), DidSdkError> {
        if !ProfileRegistry::CORE.matches(&self.profile, CredentialProfileKind::HostKeyBinding) {
            return Err(DidSdkError::HostKeyBindingInvalid(format!(
                "unsupported HostKeyBinding profile: {}",
                self.profile
            )));
        }
        validate_host_id_shape(&self.host_id)
            .map_err(|error| DidSdkError::HostKeyBindingInvalid(error.to_string()))?;
        if self.issued_at == 0 {
            return Err(DidSdkError::HostKeyBindingInvalid(
                "issued_at must be greater than zero".into(),
            ));
        }
        if let (Some(from), Some(until)) = (self.valid_from, self.valid_until) {
            if until < from {
                return Err(DidSdkError::HostKeyBindingInvalid(
                    "valid_until must not be before valid_from".into(),
                ));
            }
        }
        if self.host_root_scheme != HOST_ROOT_SCHEME {
            return Err(DidSdkError::HostKeyBindingInvalid(format!(
                "unsupported host_root_scheme: {}",
                self.host_root_scheme
            )));
        }
        crate::validate_field("host_fingerprint_provider", &self.host_fingerprint_provider)
            .map_err(|error| DidSdkError::HostKeyBindingInvalid(error.to_string()))?;
        Ok(())
    }
}

/// Sign a HostKeyBinding with the HostKey seed.
pub(crate) fn sign_host_key_binding(binding: &HostKeyBinding, host_key_seed: &[u8; 32]) -> Vec<u8> {
    sign_with_seed(host_key_seed, &binding.signing_input())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::*;
    use crate::host::identity::host_id_from_key_seed;

    fn signed(seed: &[u8; 32]) -> HostKeyBinding {
        let mut binding = HostKeyBinding {
            profile: HOST_KEY_BINDING_PROFILE.into(),
            host_id: host_id_from_key_seed(seed),
            issued_at: 100,
            valid_from: Some(100),
            valid_until: None,
            host_root_scheme: HOST_ROOT_SCHEME,
            host_fingerprint_provider: "test.provider".into(),
            signature: vec![0u8; 64],
        };
        binding.signature = sign_host_key_binding(&binding, seed);
        binding
    }

    #[test]
    fn binding_verifies() {
        let binding = signed(&[7u8; 32]);
        binding.verify_self().expect("valid binding");
        assert!(binding.host_id.starts_with("did:key:"));
    }

    #[test]
    fn validity_window_is_checked_at_time() {
        let mut binding = signed(&[7u8; 32]);
        binding.valid_from = Some(100);
        binding.valid_until = Some(200);
        assert!(!binding.is_valid_at(99));
        assert!(binding.is_valid_at(100));
        assert!(binding.is_valid_at(199));
        assert!(!binding.is_valid_at(200));
    }

    #[test]
    fn tampering_with_claims_breaks_signature() {
        let mut binding = signed(&[7u8; 32]);
        binding.issued_at += 1;
        assert!(binding.verify_self().is_err());
    }

    #[test]
    fn a_different_key_cannot_sign_this_host_id() {
        let mut binding = signed(&[7u8; 32]);
        binding.signature = sign_host_key_binding(&binding, &[8u8; 32]);
        assert!(binding.verify_self().is_err());
    }
}
