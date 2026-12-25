//! Anchor evidence verification for the DID/VC trust environment.
//!
//! This module defines the signed Anchor record and the lifecycle/VC-binding checks shared by
//! the two-stage [`AnchorVerifier`](crate::AnchorVerifier). It does not fetch, create, update,
//! revoke or store anchors; proof verification belongs to
//! [`AnchorProofVerifier`](crate::AnchorProofVerifier) against `AnchorProofRoots`.

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::VerifiableCredential;
use crate::host::{HostExecutionProof, HostRef};

/// Typed anchor subject.
///
/// Wire shape: `{"kind":"Email","value":"..."}` or
/// `{"kind":"Domain","value":"..."}`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value")]
pub enum AnchorSubject {
    /// Email subject for an EmailBinding anchor.
    Email(String),
    /// Domain subject for a DomainControl anchor.
    Domain(String),
    /// Host subject for a HostIdentityAnchor.
    Host(String),
}

/// Anchor type.
///
/// Wire shape: `{"kind":"EmailBinding"}`. Unknown kinds fail to decode.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind")]
pub enum AnchorType {
    /// Email binding.
    EmailBinding,
    /// Domain control.
    DomainControl,
    /// Issued VC.
    IssuedVc,
    /// Host current HostKeyBinding chain/currentness Anchor.
    HostIdentityAnchor,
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
    /// Classification of this type in the owner-approved Anchor profile catalog.
    #[must_use]
    pub fn profile_class(&self) -> AnchorProfileClass {
        match self {
            Self::EmailBinding | Self::DomainControl | Self::HostIdentityAnchor => {
                AnchorProfileClass::Core
            }
            Self::IssuedVc => AnchorProfileClass::Extension,
        }
    }

    /// Stable string representation for query parameters and logs.
    pub fn as_str(&self) -> &str {
        match self {
            Self::EmailBinding => "EmailBinding",
            Self::DomainControl => "DomainControl",
            Self::IssuedVc => "IssuedVc",
            Self::HostIdentityAnchor => "HostIdentityAnchor",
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
            AnchorType::DomainControl,
            AnchorType::HostIdentityAnchor,
        ] {
            assert_eq!(ty.profile_class(), AnchorProfileClass::Core, "{ty:?}");
        }
        assert_eq!(
            AnchorType::IssuedVc.profile_class(),
            AnchorProfileClass::Extension
        );
    }

    #[test]
    fn removed_anchor_kinds_fail_to_decode() {
        for kind in [
            "DidDocument",
            "Warrant",
            "Delegation",
            "OrgMembership",
            "GatewayAccess",
            "KeyEncryption",
            "Custom",
        ] {
            let invalid = serde_json::json!({"kind": kind});
            assert!(
                serde_json::from_value::<AnchorType>(invalid).is_err(),
                "removed anchor kind {kind} must fail closed"
            );
        }
        assert!(
            serde_json::from_value::<AnchorType>(
                serde_json::json!({"kind": "Custom", "name": "Any"})
            )
            .is_err()
        );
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
    /// The VC could not be hashed for anchor binding.
    #[error("credential could not be hashed for anchor binding: {0}")]
    InvalidCredential(String),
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
