//! Anchor evidence verification for the DID/VC trust environment.
//!
//! This module verifies anchors supplied by a host. It does not fetch, create,
//! update, revoke or store anchors; the host supplies the raw attested evidence
//! and selects the trusted source.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::VerifiableCredential;
use crate::host::{HostExecutionProof, HostRef};
use crate::keyvault_core::crypto::{decode_did_key_pubkey, ed25519};

/// Typed anchor subject.
///
/// Wire shape: `{"kind":"Email","value":"..."}` or
/// `{"kind":"Domain","value":"..."}`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value")]
pub enum AnchorSubject {
    /// Email subject for an EmailBinding / KeyEncryption anchor.
    Email(String),
    /// Domain subject for a DomainControl anchor.
    Domain(String),
    /// Host subject for a HostIdentityAnchor.
    Host(String),
}

/// Anchor type.
///
/// Wire shape: `{"kind":"EmailBinding"}` or `{"kind":"Custom","name":"..."}`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "name")]
pub enum AnchorType {
    /// Email binding.
    EmailBinding,
    /// Domain control.
    DomainControl,
    /// DID document.
    DidDocument,
    /// Warrant.
    Warrant,
    /// Delegation.
    Delegation,
    /// Organization membership.
    OrgMembership,
    /// Issued VC.
    IssuedVc,
    /// Gateway access.
    GatewayAccess,
    /// Key-encryption public key.
    KeyEncryption,
    /// Host current HostKeyBinding chain/currentness Anchor.
    HostIdentityAnchor,
    /// Custom type registered by the backend.
    Custom(String),
}

/// Owner-approved classification of an Anchor type.
///
/// Only [`Core`](Self::Core) types are part of the default trusted Anchor catalog.
/// [`Extension`](Self::Extension) types require an explicit profile/opt-in before acceptance.
/// [`Removed`](Self::Removed) types remain decodable for historical records but must not be issued
/// or accepted as current credentials.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AnchorProfileClass {
    /// Default trusted Anchor profile.
    Core,
    /// Explicitly enabled extension; not accepted by default.
    Extension,
    /// Retired from issuance/acceptance; historical read-only.
    Removed,
}

impl AnchorType {
    /// Returns whether this is a custom anchor type.
    pub fn is_custom(&self) -> bool {
        matches!(self, Self::Custom(_))
    }

    /// Classification of this type in the owner-approved Anchor profile catalog.
    #[must_use]
    pub fn profile_class(&self) -> AnchorProfileClass {
        match self {
            Self::EmailBinding
            | Self::KeyEncryption
            | Self::DomainControl
            | Self::HostIdentityAnchor => AnchorProfileClass::Core,
            Self::IssuedVc => AnchorProfileClass::Extension,
            Self::DidDocument
            | Self::Warrant
            | Self::Delegation
            | Self::OrgMembership
            | Self::GatewayAccess
            | Self::Custom(_) => AnchorProfileClass::Removed,
        }
    }

    /// Stable string representation for query parameters and logs.
    pub fn as_str(&self) -> &str {
        match self {
            Self::EmailBinding => "EmailBinding",
            Self::DomainControl => "DomainControl",
            Self::DidDocument => "DidDocument",
            Self::Warrant => "Warrant",
            Self::Delegation => "Delegation",
            Self::OrgMembership => "OrgMembership",
            Self::IssuedVc => "IssuedVc",
            Self::GatewayAccess => "GatewayAccess",
            Self::KeyEncryption => "KeyEncryption",
            Self::HostIdentityAnchor => "HostIdentityAnchor",
            Self::Custom(name) => name,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anchor_type_profile_classes_follow_the_owner_catalog() {
        for ty in [
            AnchorType::EmailBinding,
            AnchorType::KeyEncryption,
            AnchorType::DomainControl,
            AnchorType::HostIdentityAnchor,
        ] {
            assert_eq!(ty.profile_class(), AnchorProfileClass::Core, "{ty:?}");
        }
        assert_eq!(
            AnchorType::IssuedVc.profile_class(),
            AnchorProfileClass::Extension
        );
        for ty in [
            AnchorType::DidDocument,
            AnchorType::Warrant,
            AnchorType::Delegation,
            AnchorType::OrgMembership,
            AnchorType::GatewayAccess,
            AnchorType::Custom("Any".into()),
        ] {
            assert_eq!(ty.profile_class(), AnchorProfileClass::Removed, "{ty:?}");
        }
    }
}

/// Anchor attestation proof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorProof {
    /// Proof format version (currently 1).
    pub version: u8,
    /// Fresh base64url nonce supplied by the caller.
    pub nonce: String,
    /// Unix seconds when the proof was produced.
    pub attested_at: u64,
    /// Attestation signer DID (`did:key`).
    pub signer: String,
    /// Lowercase hex Ed25519 signature.
    pub signature: String,
}

/// Attested anchor response; `anchor_json` is the exact UTF-8 anchor JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestedAnchor {
    /// Canonical anchor JSON text.
    pub anchor_json: String,
    /// Attestation proof over nonce, attested_at and anchor_json.
    pub proof: AnchorProof,
}

/// Anchor record used by verification and VC binding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorRecord {
    /// Anchor id.
    pub anchor_id: String,
    /// Anchor type.
    pub anchor_type: AnchorType,
    /// Submitter participant id.
    pub submitter_id: u32,
    /// Semantic issuer DID.
    pub issuer_did: String,
    /// Delegated submitter DID, when the anchor was submitted on behalf of another party.
    pub delegated_by_did: Option<String>,
    /// Anchored payload hash, including its algorithm prefix (for example `blake2b:...`).
    pub payload_hash: String,
    /// Whether the anchor is revoked.
    pub revoked: bool,
    /// Creation time in Unix seconds.
    pub created_at: u64,
    /// Validity end in Unix seconds; `0` means permanent.
    pub valid_until: u64,
    /// Optional typed subject.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<AnchorSubject>,
    /// Optional public payload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_payload: Option<serde_json::Value>,
    /// Optional service identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_id: Option<String>,
    /// Optional host-grounded core Anchor profile ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    /// Host that executed the issuer's Anchor claim.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer_host: Option<HostRef>,
    /// Host execution proof for the issuer Host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer_host_proof: Option<HostExecutionProof>,
    /// Subject HostID for Address-associated Anchor profiles.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_host: Option<String>,
}

/// Anchor evidence verification failure.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AnchorVerificationError {
    /// The proof format version is not supported.
    #[error("unsupported anchor attestation version: {0}")]
    UnsupportedVersion(u8),
    /// The proof nonce does not match the caller-provided nonce.
    #[error("anchor attestation nonce does not match the request")]
    NonceMismatch,
    /// The proof signer does not match the explicitly expected signer.
    #[error("anchor attestation signer {actual} does not match expected {expected}")]
    SignerMismatch {
        /// Expected signer DID.
        expected: String,
        /// Signer DID present in the proof.
        actual: String,
    },
    /// The proof signer is not trusted for the selected source.
    #[error("anchor attestation signer {signer} is not trusted for source {source_id}")]
    UntrustedSigner {
        /// Selected trust source.
        source_id: String,
        /// Signer DID present in the proof.
        signer: String,
    },
    /// The proof signature is malformed or fails verification.
    #[error("invalid anchor attestation proof: {0}")]
    InvalidProof(String),
    /// The signed anchor JSON is malformed.
    #[error("invalid anchor JSON: {0}")]
    InvalidAnchorJson(String),
    /// The signed anchor id differs from the expected id.
    #[error("anchor id mismatch: expected {expected}, got {actual}")]
    AnchorIdMismatch {
        /// Requested anchor id.
        expected: String,
        /// Anchor id in the signed record.
        actual: String,
    },
    /// The anchor is revoked.
    #[error("anchor is revoked: {0}")]
    AnchorRevoked(String),
    /// The anchor is expired.
    #[error("anchor is expired: {0}")]
    AnchorExpired(String),
    /// The anchor type is incompatible with the requested VC binding.
    #[error("anchor type mismatch: expected IssuedVc, got {actual:?}")]
    AnchorTypeMismatch {
        /// Actual anchor type.
        actual: AnchorType,
    },
    /// The anchor issuer differs from the VC issuer.
    #[error("anchor issuer mismatch: expected VC issuer {expected}, got anchor issuer {actual}")]
    IssuerMismatch {
        /// VC issuer DID.
        expected: String,
        /// Anchor issuer DID.
        actual: String,
    },
    /// The credential has no top-level anchor id.
    #[error("credential has no top-level anchor_id")]
    CredentialAnchorMissing,
    /// The VC anchor payload hash differs from the signed anchor payload hash.
    #[error("anchor payload hash mismatch: expected {expected}, recomputed {actual}")]
    PayloadHashMismatch {
        /// Signed anchor payload hash.
        expected: String,
        /// Hash recomputed from the VC.
        actual: String,
    },
    /// A trust-anchor entry or expected signer is invalid.
    #[error("invalid trust anchor: {0}")]
    InvalidTrustAnchor(String),
    /// The selected source has no trusted signer.
    #[error("no trusted anchor signer is configured for source: {0}")]
    NoTrustedSigner(String),
    /// The VC could not be hashed for anchor binding.
    #[error("credential could not be hashed for anchor binding: {0}")]
    InvalidCredential(String),
}

/// Verifies one anchor attestation against an explicitly selected signer.
///
/// The caller provides the nonce it generated and the expected attestation
/// signer. This function performs no I/O and does not check anchor lifecycle or
/// VC binding; use [`verify_attested_vc_anchor`] or the component functions for
/// those checks.
pub fn verify_attested_anchor(
    attested: &AttestedAnchor,
    expected_anchor_id: &str,
    expected_nonce: &str,
    expected_signer: &str,
) -> Result<AnchorRecord, AnchorVerificationError> {
    if attested.proof.version != 1 {
        return Err(AnchorVerificationError::UnsupportedVersion(
            attested.proof.version,
        ));
    }
    if attested.proof.nonce != expected_nonce {
        return Err(AnchorVerificationError::NonceMismatch);
    }
    if attested.proof.signer != expected_signer {
        return Err(AnchorVerificationError::SignerMismatch {
            expected: expected_signer.to_string(),
            actual: attested.proof.signer.clone(),
        });
    }

    let record: AnchorRecord = serde_json::from_str(&attested.anchor_json)
        .map_err(|error| AnchorVerificationError::InvalidAnchorJson(error.to_string()))?;
    if record.anchor_id != expected_anchor_id {
        return Err(AnchorVerificationError::AnchorIdMismatch {
            expected: expected_anchor_id.to_string(),
            actual: record.anchor_id.clone(),
        });
    }

    let public = decode_did_key_pubkey(expected_signer)
        .map_err(|error| AnchorVerificationError::InvalidTrustAnchor(error.to_string()))?;
    let signature = hex::decode(&attested.proof.signature).map_err(|error| {
        AnchorVerificationError::InvalidProof(format!("signature hex: {error}"))
    })?;
    let input = format!(
        "AnchorAttestation-v1\n{}\n{}\n{}",
        attested.proof.nonce, attested.proof.attested_at, attested.anchor_json
    );
    if !ed25519::verify(&public, input.as_bytes(), &signature) {
        return Err(AnchorVerificationError::InvalidProof(
            "signature verification failed".into(),
        ));
    }

    Ok(record)
}

/// Checks that an anchor record is neither revoked nor expired at `now`.
///
/// A `valid_until` of `0` means the anchor is permanent.
pub fn verify_anchor_active(
    anchor: &AnchorRecord,
    now: u64,
) -> Result<(), AnchorVerificationError> {
    if anchor.revoked {
        return Err(AnchorVerificationError::AnchorRevoked(
            anchor.anchor_id.clone(),
        ));
    }
    if anchor.valid_until != 0 && now >= anchor.valid_until {
        return Err(AnchorVerificationError::AnchorExpired(
            anchor.anchor_id.clone(),
        ));
    }
    Ok(())
}

/// Verifies that a credential anchor belongs to, and binds, the supplied VC.
///
/// This checks the top-level `anchor_id`, the `IssuedVc` anchor type, issuer
/// equality and the anchor payload hash. It does not verify the VC proof,
/// issuer authorization, or anchor revocation/expiry.
pub fn verify_vc_anchor_binding(
    vc: &VerifiableCredential,
    anchor: &AnchorRecord,
) -> Result<(), AnchorVerificationError> {
    let Some(vc_anchor_id) = vc.anchor_id.as_deref() else {
        return Err(AnchorVerificationError::CredentialAnchorMissing);
    };
    if vc_anchor_id != anchor.anchor_id {
        return Err(AnchorVerificationError::AnchorIdMismatch {
            expected: anchor.anchor_id.clone(),
            actual: vc_anchor_id.to_string(),
        });
    }
    if anchor.anchor_type != AnchorType::IssuedVc {
        return Err(AnchorVerificationError::AnchorTypeMismatch {
            actual: anchor.anchor_type.clone(),
        });
    }
    if anchor.issuer_did != vc.issuer {
        return Err(AnchorVerificationError::IssuerMismatch {
            expected: vc.issuer.clone(),
            actual: anchor.issuer_did.clone(),
        });
    }

    let actual = crate::anchor_payload_hash(vc)
        .map_err(|error| AnchorVerificationError::InvalidCredential(error.to_string()))?;
    if anchor.payload_hash != actual {
        return Err(AnchorVerificationError::PayloadHashMismatch {
            expected: anchor.payload_hash.clone(),
            actual,
        });
    }
    Ok(())
}

/// Verifies an attested VC anchor end-to-end at the evidence layer.
///
/// This performs proof verification, lifecycle checks and VC binding. It does
/// not verify the VC proof itself, issuer participant authorization, service
/// authorization or `credentialStatus`.
pub fn verify_attested_vc_anchor(
    attested: &AttestedAnchor,
    vc: &VerifiableCredential,
    expected_nonce: &str,
    expected_signer: &str,
    now: u64,
) -> Result<AnchorRecord, AnchorVerificationError> {
    let anchor_id = vc
        .anchor_id
        .as_deref()
        .ok_or(AnchorVerificationError::CredentialAnchorMissing)?;
    let anchor = verify_attested_anchor(attested, anchor_id, expected_nonce, expected_signer)?;
    verify_anchor_active(&anchor, now)?;
    verify_vc_anchor_binding(vc, &anchor)?;
    Ok(anchor)
}

/// Source-bound trust anchor store.
///
/// A source id is a host-defined trust-domain label (for example, a configured
/// chain-owner or gateway identity). Each source may have multiple trusted
/// attestation signers for rotation. The store has no built-in production
/// roots; the host must inject them. An empty or unknown source fails closed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct TrustAnchorStore {
    sources: BTreeMap<String, BTreeSet<String>>,
}

impl TrustAnchorStore {
    /// Creates an empty trust-anchor store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a trusted attestation signer for a source.
    ///
    /// The signer must be a valid Ed25519 `did:key`. An empty source id is
    /// rejected. Multiple signers may be added for rotation; all are trusted
    /// for that source.
    pub fn insert_signer(
        &mut self,
        source_id: &str,
        signer_did: &str,
    ) -> Result<(), AnchorVerificationError> {
        if source_id.trim().is_empty() {
            return Err(AnchorVerificationError::InvalidTrustAnchor(
                "source id must not be empty".into(),
            ));
        }
        decode_did_key_pubkey(signer_did)
            .map_err(|error| AnchorVerificationError::InvalidTrustAnchor(error.to_string()))?;
        self.sources
            .entry(source_id.to_string())
            .or_default()
            .insert(signer_did.to_string());
        Ok(())
    }

    /// Removes a trusted attestation signer for a source.
    pub fn remove_signer(&mut self, source_id: &str, signer_did: &str) -> bool {
        self.sources
            .get_mut(source_id)
            .is_some_and(|signers| signers.remove(signer_did))
    }

    /// Returns the trusted signer DIDs for a source.
    pub fn signers(&self, source_id: &str) -> Option<&BTreeSet<String>> {
        self.sources.get(source_id)
    }

    /// Verifies an attestation for a source, accepting any trusted signer of
    /// that source.
    ///
    /// To require one specific signer, select it explicitly and call
    /// [`verify_attested_anchor`]. This method does not check anchor lifecycle
    /// or VC binding.
    pub fn verify_attested_anchor(
        &self,
        source_id: &str,
        attested: &AttestedAnchor,
        expected_anchor_id: &str,
        expected_nonce: &str,
    ) -> Result<AnchorRecord, AnchorVerificationError> {
        let signers = self
            .sources
            .get(source_id)
            .ok_or_else(|| AnchorVerificationError::NoTrustedSigner(source_id.to_string()))?;
        if !signers.contains(&attested.proof.signer) {
            return Err(AnchorVerificationError::UntrustedSigner {
                source_id: source_id.to_string(),
                signer: attested.proof.signer.clone(),
            });
        }
        verify_attested_anchor(
            attested,
            expected_anchor_id,
            expected_nonce,
            &attested.proof.signer,
        )
    }

    /// Verifies an attestation for a source while explicitly selecting one
    /// trusted signer.
    ///
    /// The selected signer must be configured for the source. This is useful
    /// when a source has multiple signers and the caller wants to pin one.
    pub fn verify_attested_anchor_with_signer(
        &self,
        source_id: &str,
        expected_signer: &str,
        attested: &AttestedAnchor,
        expected_anchor_id: &str,
        expected_nonce: &str,
    ) -> Result<AnchorRecord, AnchorVerificationError> {
        let signers = self
            .sources
            .get(source_id)
            .ok_or_else(|| AnchorVerificationError::NoTrustedSigner(source_id.to_string()))?;
        if !signers.contains(expected_signer) {
            return Err(AnchorVerificationError::UntrustedSigner {
                source_id: source_id.to_string(),
                signer: expected_signer.to_string(),
            });
        }
        verify_attested_anchor(
            attested,
            expected_anchor_id,
            expected_nonce,
            expected_signer,
        )
    }

    /// Verifies an attested VC anchor for a source, accepting any trusted signer
    /// of that source.
    ///
    /// The proof, anchor lifecycle and VC binding are all checked; VC proof
    /// validity, issuer participant authorization, service authorization and
    /// `credentialStatus` remain caller responsibilities.
    pub fn verify_attested_vc_anchor(
        &self,
        source_id: &str,
        attested: &AttestedAnchor,
        vc: &VerifiableCredential,
        expected_nonce: &str,
        now: u64,
    ) -> Result<AnchorRecord, AnchorVerificationError> {
        let anchor_id = vc
            .anchor_id
            .as_deref()
            .ok_or(AnchorVerificationError::CredentialAnchorMissing)?;
        let anchor = self.verify_attested_anchor(source_id, attested, anchor_id, expected_nonce)?;
        verify_anchor_active(&anchor, now)?;
        verify_vc_anchor_binding(vc, &anchor)?;
        Ok(anchor)
    }
}
