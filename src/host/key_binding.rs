//! Signed HostKeyBinding records and rotation-chain validation.

use serde::{Deserialize, Serialize};

use crate::DidSdkError;
use crate::crypto::ed25519::sign_with_seed;
use crate::keyvault_core::crypto::{decode_did_key_pubkey, ed25519};
use crate::profile::{CredentialProfileKind, ProfileRegistry};

use super::identity::{HOST_ROOT_SCHEME, validate_host_id_shape};

/// Provider profile identifier for HostKeyBinding.
pub const HOST_KEY_BINDING_PROFILE: &str = "host.key-binding/v1";

/// A Host self-issued key-binding record for one HostDID generation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostKeyBinding {
    /// Profile identifier; must be [`HOST_KEY_BINDING_PROFILE`].
    pub profile: String,
    /// Stable Host identifier.
    pub host_id: String,
    /// Current HostDID for this generation.
    pub host_did: String,
    /// Strictly increasing generation, starting at 1.
    pub generation: u64,
    /// BLAKE2b binding reference to the previous HostKeyBinding.
    pub previous_binding_id: Option<String>,
    /// Previous generation's HostDID.
    pub previous_host_did: Option<String>,
    /// Unix timestamp of issuance.
    pub issued_at: u64,
    /// Optional validity start.
    pub valid_from: Option<u64>,
    /// Optional validity end.
    pub valid_until: Option<u64>,
    /// 32-byte public nonce used as a HostDID KDF input.
    pub key_nonce: String,
    /// HostRoot/HostID scheme version.
    pub host_root_scheme: u32,
    /// Provider ID that selected the Host fingerprint.
    pub host_fingerprint_provider: String,
    /// Ed25519 signature by the current HostDID.
    pub signature: Vec<u8>,
    /// Ed25519 signature by the previous HostDID; required after generation 1.
    pub rotation_signature: Option<Vec<u8>>,
}

impl HostKeyBinding {
    /// Canonical bytes signed by issuer and rotation proofs.
    #[must_use]
    pub fn signing_input(&self) -> Vec<u8> {
        crate::keyvault_core::signing_input::host_key_binding_v1(
            &self.profile,
            &self.host_id,
            &self.host_did,
            self.generation,
            self.previous_binding_id.as_deref(),
            self.previous_host_did.as_deref(),
            self.issued_at,
            self.valid_from,
            self.valid_until,
            &self.key_nonce,
            self.host_root_scheme,
            &self.host_fingerprint_provider,
        )
    }

    /// Hash of the unsigned binding fields, used as the `previous_binding_id` reference.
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

    /// Validate field shapes and the current-generation HostDID proof.
    ///
    /// This does not validate chain links to a previous record; use [`verify_chain`] for that.
    pub fn verify_self(&self) -> Result<(), DidSdkError> {
        self.validate_shape()?;
        let current_public = decode_did_key_pubkey(&self.host_did).map_err(|error| {
            DidSdkError::HostKeyBindingInvalid(format!("host_did is not a valid did:key: {error}"))
        })?;
        if self.signature.len() != 64 {
            return Err(DidSdkError::HostKeyBindingInvalid(
                "HostKeyBinding signature must be 64 bytes".into(),
            ));
        }
        if !ed25519::verify(&current_public, &self.signing_input(), &self.signature) {
            return Err(DidSdkError::HostKeyBindingInvalid(
                "HostKeyBinding issuer signature mismatch".into(),
            ));
        }
        if let Some(previous_did) = self.previous_host_did.as_deref() {
            let previous_public = decode_did_key_pubkey(previous_did).map_err(|error| {
                DidSdkError::HostKeyBindingInvalid(format!(
                    "previous_host_did is not a valid did:key: {error}"
                ))
            })?;
            let rotation_signature = self.rotation_signature.as_deref().ok_or_else(|| {
                DidSdkError::HostKeyBindingInvalid(
                    "rotation_signature is required after generation 1".into(),
                )
            })?;
            if rotation_signature.len() != 64 {
                return Err(DidSdkError::HostKeyBindingInvalid(
                    "rotation_signature must be 64 bytes".into(),
                ));
            }
            if !ed25519::verify(&previous_public, &self.signing_input(), rotation_signature) {
                return Err(DidSdkError::HostKeyBindingInvalid(
                    "HostKeyBinding rotation signature mismatch".into(),
                ));
            }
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
        if self.generation == 0 {
            return Err(DidSdkError::HostKeyBindingInvalid(
                "HostKeyBinding generation must be greater than zero".into(),
            ));
        }
        decode_did_key_pubkey(&self.host_did).map_err(|error| {
            DidSdkError::HostKeyBindingInvalid(format!("host_did is not a valid did:key: {error}"))
        })?;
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
        let nonce = hex::decode(&self.key_nonce).map_err(|_| {
            DidSdkError::HostKeyBindingInvalid("key_nonce must be 64 hex characters".into())
        })?;
        if nonce.len() != 32 || self.key_nonce.len() != 64 {
            return Err(DidSdkError::HostKeyBindingInvalid(
                "key_nonce must be 32 bytes encoded as 64 lowercase hex characters".into(),
            ));
        }
        if self
            .key_nonce
            .bytes()
            .any(|byte| !(byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)))
        {
            return Err(DidSdkError::HostKeyBindingInvalid(
                "key_nonce must be lowercase hex".into(),
            ));
        }
        if self.host_root_scheme != HOST_ROOT_SCHEME {
            return Err(DidSdkError::HostKeyBindingInvalid(format!(
                "unsupported host_root_scheme: {}",
                self.host_root_scheme
            )));
        }
        crate::validate_field("host_fingerprint_provider", &self.host_fingerprint_provider)
            .map_err(|error| DidSdkError::HostKeyBindingInvalid(error.to_string()))?;
        match self.generation {
            1 => {
                if self.previous_binding_id.is_some()
                    || self.previous_host_did.is_some()
                    || self.rotation_signature.is_some()
                {
                    return Err(DidSdkError::HostKeyBindingInvalid(
                        "generation 1 must not have previous binding fields or rotation signature"
                            .into(),
                    ));
                }
            }
            _ => {
                if self.previous_binding_id.is_none()
                    || self.previous_host_did.is_none()
                    || self.rotation_signature.is_none()
                {
                    return Err(DidSdkError::HostKeyBindingInvalid(
                        "generation > 1 requires previous binding fields and rotation signature"
                            .into(),
                    ));
                }
                if let Some(previous_binding_id) = self.previous_binding_id.as_deref() {
                    crate::validate_blake2b_hash_field("previous_binding_id", previous_binding_id)
                        .map_err(|error| DidSdkError::HostKeyBindingInvalid(error.to_string()))?;
                }
            }
        }
        Ok(())
    }
}

/// Verify a complete HostKeyBinding chain, including generation and previous-link continuity.
pub fn verify_chain(chain: &[HostKeyBinding]) -> Result<(), DidSdkError> {
    let Some(first) = chain.first() else {
        return Err(DidSdkError::HostKeyBindingInvalid(
            "HostKeyBinding chain is empty".into(),
        ));
    };
    if first.generation != 1 {
        return Err(DidSdkError::HostKeyBindingInvalid(
            "HostKeyBinding chain must start at generation 1".into(),
        ));
    }
    first.verify_self()?;
    let mut previous = first;
    for current in &chain[1..] {
        current.verify_self()?;
        if current.host_id != first.host_id {
            return Err(DidSdkError::HostKeyBindingInvalid(
                "HostKeyBinding chain changes host_id".into(),
            ));
        }
        if current.host_root_scheme != first.host_root_scheme {
            return Err(DidSdkError::HostKeyBindingInvalid(
                "HostKeyBinding chain changes host_root_scheme".into(),
            ));
        }
        if current.host_fingerprint_provider != first.host_fingerprint_provider {
            return Err(DidSdkError::HostKeyBindingInvalid(
                "HostKeyBinding chain changes host_fingerprint_provider".into(),
            ));
        }
        if previous.generation.checked_add(1) != Some(current.generation) {
            return Err(DidSdkError::HostKeyBindingInvalid(
                "HostKeyBinding generations must increase by exactly one".into(),
            ));
        }
        if current.previous_host_did.as_deref() != Some(previous.host_did.as_str()) {
            return Err(DidSdkError::HostKeyBindingInvalid(
                "HostKeyBinding previous_host_did does not match the previous generation".into(),
            ));
        }
        if current.previous_binding_id.as_deref() != Some(previous.binding_hash().as_str()) {
            return Err(DidSdkError::HostKeyBindingInvalid(
                "HostKeyBinding previous_binding_id does not match the previous generation".into(),
            ));
        }
        previous = current;
    }
    Ok(())
}

/// Sign the current-generation HostKeyBinding proof with a derived HostDID seed.
pub(crate) fn sign_current_generation(
    binding: &HostKeyBinding,
    host_did_seed: &[u8; 32],
) -> Vec<u8> {
    sign_with_seed(host_did_seed, &binding.signing_input())
}

/// Sign a rotation proof with the previous generation's HostDID seed.
pub(crate) fn sign_rotation(
    binding: &HostKeyBinding,
    previous_host_did_seed: &[u8; 32],
) -> Vec<u8> {
    sign_with_seed(previous_host_did_seed, &binding.signing_input())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::*;
    use crate::host::identity::{derive_host_id, host_did_from_seed};

    fn host_id() -> String {
        derive_host_id(&[9u8; 32])
    }

    fn nonce() -> String {
        hex::encode([5u8; 32])
    }

    fn unsigned_initial(host_did: String) -> HostKeyBinding {
        HostKeyBinding {
            profile: HOST_KEY_BINDING_PROFILE.into(),
            host_id: host_id(),
            host_did,
            generation: 1,
            previous_binding_id: None,
            previous_host_did: None,
            issued_at: 100,
            valid_from: Some(100),
            valid_until: None,
            key_nonce: nonce(),
            host_root_scheme: HOST_ROOT_SCHEME,
            host_fingerprint_provider: "test.provider".into(),
            signature: vec![0u8; 64],
            rotation_signature: None,
        }
    }

    fn signed_initial(seed: &[u8; 32]) -> (HostKeyBinding, [u8; 32]) {
        let host_did = host_did_from_seed(seed);
        let mut binding = unsigned_initial(host_did);
        binding.signature = sign_current_generation(&binding, seed);
        (binding, *seed)
    }

    #[test]
    fn initial_binding_verifies() {
        let (binding, _seed) = signed_initial(&[7u8; 32]);
        binding.verify_self().expect("valid initial binding");
        verify_chain(std::slice::from_ref(&binding)).expect("valid chain");
    }

    #[test]
    fn validity_window_is_checked_at_time() {
        let (mut binding, _seed) = signed_initial(&[7u8; 32]);
        binding.valid_from = Some(100);
        binding.valid_until = Some(200);
        assert!(!binding.is_valid_at(99));
        assert!(binding.is_valid_at(100));
        assert!(binding.is_valid_at(199));
        assert!(!binding.is_valid_at(200));
    }

    #[test]
    fn tampering_with_claims_breaks_signature() {
        let (mut binding, _seed) = signed_initial(&[7u8; 32]);
        binding.issued_at += 1;
        assert!(binding.verify_self().is_err());
    }

    #[test]
    fn generation_one_rejects_rotation_fields() {
        let (mut binding, _seed) = signed_initial(&[7u8; 32]);
        binding.rotation_signature = Some(vec![0u8; 64]);
        assert!(binding.verify_self().is_err());
    }

    #[test]
    fn rotation_chain_links_and_verifies() {
        let old_seed = [7u8; 32];
        let new_seed = [8u8; 32];
        let (old, _) = signed_initial(&old_seed);
        let mut next = unsigned_initial(host_did_from_seed(&new_seed));
        next.generation = 2;
        next.previous_binding_id = Some(old.binding_hash());
        next.previous_host_did = Some(old.host_did.clone());
        next.key_nonce = hex::encode([6u8; 32]);
        next.signature = sign_current_generation(&next, &new_seed);
        next.rotation_signature = Some(sign_rotation(&next, &old_seed));
        verify_chain(&[old.clone(), next.clone()]).expect("valid rotation chain");
        assert_ne!(old.binding_hash(), next.binding_hash());

        let mut broken = next;
        broken.previous_binding_id = Some("blake2b:not-the-previous-hash".into());
        assert!(verify_chain(&[old, broken]).is_err());
    }

    #[test]
    fn rotation_signature_must_be_by_previous_host_did() {
        let old_seed = [7u8; 32];
        let new_seed = [8u8; 32];
        let (old, _) = signed_initial(&old_seed);
        let mut next = unsigned_initial(host_did_from_seed(&new_seed));
        next.generation = 2;
        next.previous_binding_id = Some(old.binding_hash());
        next.previous_host_did = Some(old.host_did.clone());
        next.signature = sign_current_generation(&next, &new_seed);
        next.rotation_signature = Some(sign_rotation(&next, &new_seed));
        assert!(verify_chain(&[old, next]).is_err());
    }

    #[test]
    fn chain_rejects_gaps_and_host_changes() {
        let seed = [7u8; 32];
        let (first, _) = signed_initial(&seed);
        let mut gap = unsigned_initial(host_did_from_seed(&[8u8; 32]));
        gap.generation = 3;
        gap.previous_binding_id = Some(first.binding_hash());
        gap.previous_host_did = Some(first.host_did.clone());
        gap.signature = sign_current_generation(&gap, &[8u8; 32]);
        gap.rotation_signature = Some(sign_rotation(&gap, &seed));
        assert!(verify_chain(&[first, gap]).is_err());
    }
}
