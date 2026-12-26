//! HostKeyAgreement: a HostKey-seed-derived X25519 child key with a Host-signed public binding.
//!
//! The agreement public key is not derivable from the Ed25519 HostID alone. It is published in a
//! HostKey-signed binding that also commits to the current HostKeyBinding hash. This module also
//! provides the X25519 delivery envelope used for HostLicense v2 recipients.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::DidSdkError;
use crate::host::identity::validate_host_id_shape;
use crate::keyvault_core::crypto::{decode_did_key_pubkey, ed25519, x25519};

/// Profile for the HostKey-signed publication of a HostKeyAgreement public key.
pub const HOST_KEY_AGREEMENT_PROFILE: &str = "host.key-agreement/v1";
/// Profile for a HostID-targeted, encrypted HostLicense delivery envelope.
pub const HOST_LICENSE_DELIVERY_PROFILE: &str = "host.license-delivery/v1";
const HKDF_INFO: &[u8] = b"did-ddk/host-license-delivery/v1";

/// A Host-signed binding of the HostKeyAgreement X25519 public key to a HostID and HKB hash.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostKeyAgreementBinding {
    /// Must equal [`HOST_KEY_AGREEMENT_PROFILE`].
    pub profile: String,
    /// The HostID (Ed25519 did:key) whose HostKey signs this binding.
    pub host_id: String,
    /// Current HostKeyBinding hash at publication.
    pub host_key_binding_hash: String,
    /// X25519 public key derived by HKDF-SHA-256 from the HostKey seed.
    pub key_agreement_public_key: Vec<u8>,
    /// Unix seconds at signing.
    pub issued_at: u64,
    /// Optional validity end (Unix seconds).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_until: Option<u64>,
    /// Ed25519 signature by the HostID key over `signing_input`.
    pub signature: Vec<u8>,
}

impl HostKeyAgreementBinding {
    /// Canonical bytes signed by the HostID key.
    #[must_use]
    pub fn signing_input(&self) -> Vec<u8> {
        let valid_until = self
            .valid_until
            .map(|value| value.to_string())
            .unwrap_or_else(|| "-".into());
        format!(
            "HostKeyAgreementBinding-v1\n{}\n{}\n{}\n{}\n{}\n{}",
            self.profile,
            self.host_id,
            self.host_key_binding_hash,
            hex::encode(&self.key_agreement_public_key),
            self.issued_at,
            valid_until,
        )
        .into_bytes()
    }

    /// Validate profile/field shapes without verifying the signature.
    pub fn validate_shape(&self) -> Result<(), DidSdkError> {
        if self.profile != HOST_KEY_AGREEMENT_PROFILE {
            return Err(DidSdkError::InvalidArgument(
                "unsupported HostKeyAgreementBinding profile".into(),
            ));
        }
        validate_host_id_shape(&self.host_id).map_err(|error| {
            DidSdkError::HostKeyBindingInvalid(format!("HostKeyAgreementBinding host_id: {error}"))
        })?;
        if self.host_key_binding_hash.trim().is_empty() {
            return Err(DidSdkError::HostKeyBindingInvalid(
                "HostKeyAgreementBinding host_key_binding_hash is required".into(),
            ));
        }
        if self.key_agreement_public_key.len() != 32
            || self.key_agreement_public_key.iter().all(|byte| *byte == 0)
        {
            return Err(DidSdkError::HostKeyBindingInvalid(
                "HostKeyAgreementBinding key_agreement_public_key must be 32 non-zero bytes".into(),
            ));
        }
        if self.issued_at == 0
            || self
                .valid_until
                .is_some_and(|valid_until| valid_until <= self.issued_at)
        {
            return Err(DidSdkError::HostKeyBindingInvalid(
                "HostKeyAgreementBinding validity window is invalid".into(),
            ));
        }
        Ok(())
    }

    /// Verify the HostKey self-signature over the agreement public key.
    pub fn verify_self(&self) -> Result<(), DidSdkError> {
        self.validate_shape()?;
        let public = decode_did_key_pubkey(&self.host_id).map_err(|error| {
            DidSdkError::HostKeyBindingInvalid(format!("HostKeyAgreementBinding host_id: {error}"))
        })?;
        if self.signature.len() != 64 {
            return Err(DidSdkError::HostKeyBindingInvalid(
                "HostKeyAgreementBinding signature must be 64 bytes".into(),
            ));
        }
        if !ed25519::verify(&public, &self.signing_input(), &self.signature) {
            return Err(DidSdkError::HostKeyBindingInvalid(
                "HostKeyAgreementBinding signature mismatch".into(),
            ));
        }
        Ok(())
    }

    /// Whether the optional validity window covers `now`.
    #[must_use]
    pub fn is_valid_at(&self, now: u64) -> bool {
        self.issued_at <= now && self.valid_until.is_none_or(|valid_until| now < valid_until)
    }
}

/// HostID-targeted encrypted delivery envelope for HostLicense v2.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostLicenseDeliveryEnvelope {
    /// Must equal [`HOST_LICENSE_DELIVERY_PROFILE`].
    pub profile: String,
    /// Recipient HostID.
    pub recipient_host_id: String,
    /// Recipient HostKeyBinding hash at encryption time.
    pub recipient_host_key_binding_hash: String,
    /// Recipient HostKeyAgreement X25519 public key (hex).
    pub recipient_key_agreement_public_key: String,
    /// Ephemeral sender X25519 public key (hex).
    pub ephemeral_public_key: String,
    /// 96-bit ChaCha20-Poly1305 nonce (hex).
    pub nonce: String,
    /// ChaCha20-Poly1305 ciphertext plus tag (hex).
    pub ciphertext: String,
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

/// Derive the HostKeyAgreement X25519 secret from the HostKey Ed25519 seed.
pub fn host_key_agreement_secret(
    host_key_seed: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, DidSdkError> {
    x25519::derive_address_agreement_secret(host_key_seed)
        .map_err(|error| DidSdkError::KeyGenerationFailed(format!("HostKeyAgreement: {error}")))
}

/// Derive the HostKeyAgreement X25519 public key from the HostKey Ed25519 seed.
pub fn host_key_agreement_public(host_key_seed: &[u8; 32]) -> Result<[u8; 32], DidSdkError> {
    let secret = host_key_agreement_secret(host_key_seed)?;
    Ok(x25519::public_key(&secret))
}

/// Sign a HostKeyAgreementBinding with the HostKey seed.
pub fn sign_host_key_agreement_binding(
    host_key_seed: &[u8; 32],
    host_key_binding_hash: &str,
    issued_at: u64,
    valid_until: Option<u64>,
) -> Result<HostKeyAgreementBinding, DidSdkError> {
    let host_id = crate::host::identity::host_id_from_key_seed(host_key_seed);
    let public = host_key_agreement_public(host_key_seed)?;
    let mut binding = HostKeyAgreementBinding {
        profile: HOST_KEY_AGREEMENT_PROFILE.into(),
        host_id,
        host_key_binding_hash: host_key_binding_hash.to_string(),
        key_agreement_public_key: public.to_vec(),
        issued_at: issued_at.max(1),
        valid_until,
        signature: Vec::new(),
    };
    binding.signature = ed25519::sign_with_seed(host_key_seed, &binding.signing_input());
    binding.verify_self()?;
    Ok(binding)
}

fn delivery_aad(envelope_without_ciphertext: &HostLicenseDeliveryEnvelope) -> String {
    format!(
        "HostLicenseDelivery-v1\n{}\n{}\n{}\n{}\n{}\n{}",
        envelope_without_ciphertext.profile,
        envelope_without_ciphertext.recipient_host_id,
        envelope_without_ciphertext.recipient_host_key_binding_hash,
        envelope_without_ciphertext.recipient_key_agreement_public_key,
        envelope_without_ciphertext.ephemeral_public_key,
        envelope_without_ciphertext.nonce,
    )
}

fn derive_delivery_key(shared: &[u8; 32]) -> Result<[u8; 32], DidSdkError> {
    let hkdf = Hkdf::<Sha256>::new(None, shared);
    let mut key = [0u8; 32];
    hkdf.expand(HKDF_INFO, &mut key)
        .map_err(|error| DidSdkError::KeyGenerationFailed(format!("delivery key: {error}")))?;
    Ok(key)
}

fn parse_hex_32(value: &str, field: &str) -> Result<[u8; 32], DidSdkError> {
    let bytes = hex::decode(value)
        .map_err(|error| DidSdkError::InvalidArgument(format!("delivery {field} hex: {error}")))?;
    bytes
        .try_into()
        .map_err(|_| DidSdkError::InvalidArgument(format!("delivery {field} must be 32 bytes")))
}

/// Encrypt a HostLicense v2 JSON payload for the HostID named by a verified agreement binding.
///
/// This is sender-side only: no Host secret is involved. The returned envelope is bound to the
/// HostID, HostKeyBinding hash, recipient agreement public key and ephemeral sender key.
pub fn seal_host_license_delivery(
    binding: &HostKeyAgreementBinding,
    plaintext: &[u8],
) -> Result<HostLicenseDeliveryEnvelope, DidSdkError> {
    binding.verify_self()?;
    if !binding.is_valid_at(now_unix()) {
        return Err(DidSdkError::InvalidArgument(
            "HostKeyAgreementBinding is not valid at this time".into(),
        ));
    }
    let recipient = parse_hex_32(
        &hex::encode(&binding.key_agreement_public_key),
        "recipient_key_agreement_public_key",
    )?;
    let mut ephemeral_seed = [0u8; 32];
    getrandom::fill(&mut ephemeral_seed).map_err(|error| {
        DidSdkError::BackendUnavailable(format!("delivery nonce entropy: {error}"))
    })?;
    let ephemeral_public = x25519::public_key(&ephemeral_seed);
    let shared = x25519::agree(&ephemeral_seed, &recipient).ok_or_else(|| {
        DidSdkError::InvalidArgument("delivery X25519 shared secret is not contributory".into())
    })?;
    let key = derive_delivery_key(&shared)?;
    let mut nonce = [0u8; 12];
    getrandom::fill(&mut nonce).map_err(|error| {
        DidSdkError::BackendUnavailable(format!("delivery nonce entropy: {error}"))
    })?;
    let recipient_hex = hex::encode(&binding.key_agreement_public_key);
    let ephemeral_hex = hex::encode(ephemeral_public);
    let mut envelope = HostLicenseDeliveryEnvelope {
        profile: HOST_LICENSE_DELIVERY_PROFILE.into(),
        recipient_host_id: binding.host_id.clone(),
        recipient_host_key_binding_hash: binding.host_key_binding_hash.clone(),
        recipient_key_agreement_public_key: recipient_hex,
        ephemeral_public_key: ephemeral_hex,
        nonce: hex::encode(nonce),
        ciphertext: String::new(),
    };
    let aad = delivery_aad(&envelope);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&key));
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| {
            DidSdkError::BackendUnavailable("HostLicense delivery encryption failed".into())
        })?;
    envelope.ciphertext = hex::encode(ciphertext);
    Ok(envelope)
}

/// Decrypt a HostLicense delivery envelope with the HostKeyAgreement secret after checking
/// that it is addressed to the expected HostID and current HostKeyBinding hash.
pub fn open_host_license_delivery(
    agreement_secret: &[u8; 32],
    expected_host_id: &str,
    expected_host_key_binding_hash: &str,
    envelope: &HostLicenseDeliveryEnvelope,
) -> Result<Vec<u8>, DidSdkError> {
    if envelope.profile != HOST_LICENSE_DELIVERY_PROFILE {
        return Err(DidSdkError::InvalidArgument(
            "unsupported HostLicense delivery profile".into(),
        ));
    }
    if envelope.recipient_host_id != expected_host_id
        || envelope.recipient_host_key_binding_hash != expected_host_key_binding_hash
    {
        return Err(DidSdkError::InvalidArgument(
            "HostLicense delivery recipient is not this HostRef".into(),
        ));
    }
    let recipient_hex = hex::encode(x25519::public_key(agreement_secret));
    if envelope.recipient_key_agreement_public_key != recipient_hex {
        return Err(DidSdkError::InvalidArgument(
            "HostLicense delivery agreement public key does not match this Host".into(),
        ));
    }
    let ephemeral = parse_hex_32(&envelope.ephemeral_public_key, "ephemeral_public_key")?;
    let nonce = hex::decode(&envelope.nonce)
        .map_err(|error| DidSdkError::InvalidArgument(format!("delivery nonce hex: {error}")))?;
    let nonce: [u8; 12] = nonce
        .try_into()
        .map_err(|_| DidSdkError::InvalidArgument("delivery nonce must be 12 bytes".into()))?;
    let ciphertext = hex::decode(&envelope.ciphertext).map_err(|error| {
        DidSdkError::InvalidArgument(format!("delivery ciphertext hex: {error}"))
    })?;
    let shared = x25519::agree(agreement_secret, &ephemeral).ok_or_else(|| {
        DidSdkError::InvalidArgument("delivery X25519 shared secret is not contributory".into())
    })?;
    let key = derive_delivery_key(&shared)?;
    let aad = delivery_aad(envelope);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&key));
    cipher
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &ciphertext,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| DidSdkError::InvalidArgument("HostLicense delivery decryption failed".into()))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    #[test]
    fn agreement_binding_and_delivery_roundtrip() {
        let seed = [0x42u8; 32];
        let host_id = crate::host::identity::host_id_from_key_seed(&seed);
        let hkb_hash = "blake2b:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let binding = sign_host_key_agreement_binding(&seed, hkb_hash, 1, None).unwrap();
        assert_eq!(binding.host_id, host_id);
        assert_eq!(
            binding.key_agreement_public_key,
            host_key_agreement_public(&seed).unwrap()
        );
        binding.verify_self().unwrap();
        let plaintext = b"host-license-v2-json";
        let envelope = seal_host_license_delivery(&binding, plaintext).unwrap();
        let secret = host_key_agreement_secret(&seed).unwrap();
        let opened = open_host_license_delivery(&secret, &host_id, hkb_hash, &envelope).unwrap();
        assert_eq!(opened, plaintext);
        assert!(open_host_license_delivery(&secret, &host_id, "blake2b:other", &envelope).is_err());
    }
}
