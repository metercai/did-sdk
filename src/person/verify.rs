//! Fail-closed composition of PersonIdentityCredential, Provider policy, anchor currentness and
//! PersonHostBinding.

use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::host_binding::{PersonHostBinding, PersonHostBindingError};
use super::identity::{PersonIdentityCredential, PersonIdentityCredentialClaims};
use super::{
    PersonAssurance, PersonId, PersonProviderIdentity, PersonProviderPolicy,
    PersonProviderPolicyError,
};
use crate::anchor::{AnchorVerificationError, verify_anchor_active};
use crate::anchor_verifier::{AnchorClaimKey, VerifiedAnchor};
use crate::host::HostRef;
use crate::types::VcVerificationResult;
use crate::{AnchorType, DidSdk, DidSdkError};

/// All inputs for one complete Person identity authorization-chain check.
pub struct PersonIdentityVerificationInput<'a> {
    /// Typed PersonIdentityCredential.
    pub credential: &'a PersonIdentityCredential,
    /// Proof- and lifecycle-verified anchor from [`AnchorVerifier`](crate::AnchorVerifier).
    ///
    /// The verifier must have `IssuedVcClaimVerifier` registered and must have used
    /// [`AnchorClaimContext::IssuedVc`](crate::AnchorClaimContext::IssuedVc) with this
    /// credential. The chain helper re-checks the anchor/VC binding and anchor currentness.
    pub anchor: &'a VerifiedAnchor,
    /// Caller-resolved Provider facts for the credential's issuer.
    pub provider: &'a PersonProviderIdentity,
    /// Service (or App) Provider trust policy.
    pub policy: &'a PersonProviderPolicy,
    /// PersonHostBinding authorizing the Host to act for the Person.
    pub host_binding: &'a PersonHostBinding,
    /// Optional expected current HostRef when the verifier knows the Host instance.
    pub expected_host: Option<&'a HostRef>,
    /// Unix seconds used for anchor and binding validity checks.
    pub now: u64,
}

/// Successful combined Person identity verification result.
///
/// This is evidence that the chain checked, not by itself authorization for a Service
/// relationship; Service policy, request freshness and one-time checks remain caller duties.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedPersonIdentity {
    /// Verified typed PersonIdentityCredential claims.
    pub claims: PersonIdentityCredentialClaims,
    /// Resolved Provider id accepted by the policy.
    pub provider_id: String,
    /// Verified top-level anchor id.
    pub anchor_id: String,
    /// HostKeyBinding hash pinned by the PersonHostBinding.
    pub host_key_binding_hash: String,
    /// VC content hash (`vc_hash`).
    pub vc_hash: String,
}

impl VerifiedPersonIdentity {
    /// Verified Person id.
    #[must_use]
    pub fn person_id(&self) -> &PersonId {
        &self.claims.person_id
    }

    /// Verified Person authority `did:key`.
    #[must_use]
    pub fn person_authority(&self) -> &str {
        &self.claims.person_authority
    }

    /// Verified HostID.
    #[must_use]
    pub fn host_id(&self) -> &str {
        &self.claims.host_id
    }

    /// Verified assurance label.
    #[must_use]
    pub fn assurance(&self) -> &PersonAssurance {
        &self.claims.assurance
    }
}

/// Combined Person identity chain verification failure.
#[derive(Debug, Error)]
pub enum PersonIdentityVerificationError {
    /// The SDK VC verification or another SDK call failed.
    #[error(transparent)]
    DidSdk(#[from] DidSdkError),
    /// The VC issuer proof, dates or structure failed verification.
    #[error("PersonIdentityCredential failed VC verification: {0:?}")]
    CredentialRejected(VcVerificationResult),
    /// The anchor binding, lifecycle or currentness check failed.
    #[error(transparent)]
    Anchor(#[from] AnchorVerificationError),
    /// The proof-verified anchor was not an IssuedVc claim without a profile.
    #[error("verified anchor claim key {actual:?} is not IssuedVc without a profile")]
    AnchorClaimKeyMismatch {
        /// Actual verified claim key.
        actual: AnchorClaimKey,
    },
    /// The Provider policy rejected the Provider or assurance.
    #[error(transparent)]
    ProviderPolicy(#[from] PersonProviderPolicyError),
    /// The credential issuer differs from the resolved Provider issuer.
    #[error(
        "credential issuer {credential_issuer} does not match Provider issuer {provider_issuer}"
    )]
    ProviderIssuerMismatch {
        /// Credential issuer DID.
        credential_issuer: String,
        /// Provider issuer DID.
        provider_issuer: String,
    },
    /// The credential assurance differs from the resolved Provider assurance.
    #[error("credential assurance {credential} does not match Provider assurance {provider}")]
    ProviderAssuranceMismatch {
        /// Credential assurance label.
        credential: String,
        /// Provider assurance label.
        provider: String,
    },
    /// PersonHostBinding shape, proof or activity check failed.
    #[error(transparent)]
    HostBinding(#[from] PersonHostBindingError),
    /// The PersonHostBinding does not match the credential claims.
    #[error("PersonHostBinding does not match the PersonIdentityCredential: {0}")]
    HostBindingMismatch(String),
    /// The PersonHostBinding does not match the expected HostRef.
    #[error("PersonHostBinding does not match the expected HostRef")]
    HostRefMismatch,
}

impl DidSdk {
    /// Verifies the complete Person identity authorization chain, failing closed.
    ///
    /// In order, this checks: the VC issuer proof and dates via [`DidSdk::verify_vc`]; the
    /// `IssuedVc` claim key of the supplied proof-verified anchor; top-level `anchor_id`,
    /// anchor type, issuer and payload-hash binding; anchor currentness at `now`; the Provider
    /// trust policy and credential/Provider issuer and assurance equality; the PersonHostBinding
    /// shape, both Host proofs, the Person authority proof and activity at `now`; and finally
    /// that the binding names the same `person_id`, `person_authority` and `host_id` as the
    /// credential. With `expected_host`, the binding must also name that exact HostRef and
    /// HostKeyBinding pin.
    ///
    /// Host-key currentness (for example HostIdentityAnchor/status), Provider Registry
    /// currentness and Person/Host global uniqueness are outside this call. Anchor proof
    /// verification is supplied by the caller's `VerifiedAnchor`; re-checking its lifecycle
    /// here means an anchor verified earlier cannot be reused after expiry.
    pub async fn verify_person_identity_chain(
        &self,
        input: &PersonIdentityVerificationInput<'_>,
    ) -> Result<VerifiedPersonIdentity, PersonIdentityVerificationError> {
        let credential = input.credential;
        let claims = credential.claims();

        let result = self.verify_vc(credential.credential()).await?;
        if !result.verified {
            return Err(PersonIdentityVerificationError::CredentialRejected(result));
        }

        let expected_claim_key = AnchorClaimKey::new(AnchorType::IssuedVc, None);
        if input.anchor.claim_key() != expected_claim_key {
            return Err(PersonIdentityVerificationError::AnchorClaimKeyMismatch {
                actual: input.anchor.claim_key(),
            });
        }
        let anchor_record = input.anchor.record();
        crate::verify_vc_anchor_binding(credential.credential(), anchor_record)?;
        verify_anchor_active(anchor_record, input.now)?;

        if credential.credential().issuer != input.provider.issuer_did {
            return Err(PersonIdentityVerificationError::ProviderIssuerMismatch {
                credential_issuer: credential.credential().issuer.clone(),
                provider_issuer: input.provider.issuer_did.clone(),
            });
        }
        if claims.assurance != input.provider.assurance {
            return Err(PersonIdentityVerificationError::ProviderAssuranceMismatch {
                credential: claims.assurance.as_str().to_string(),
                provider: input.provider.assurance.as_str().to_string(),
            });
        }
        input.policy.evaluate(input.provider)?;

        input.host_binding.verify_active(input.now).await?;
        input
            .host_binding
            .verify_matches_claims(claims)
            .map_err(|error| match error {
                PersonHostBindingError::IdentityMismatch(field) => {
                    PersonIdentityVerificationError::HostBindingMismatch(field)
                }
                other => PersonIdentityVerificationError::HostBinding(other),
            })?;
        if let Some(expected_host) = input.expected_host {
            let binding = input.host_binding.claims();
            if binding.issuer_host != *expected_host
                || binding.host_id != expected_host.host_id
                || binding.initial_host_key_binding_hash != expected_host.host_key_binding_hash
            {
                return Err(PersonIdentityVerificationError::HostRefMismatch);
            }
        }

        Ok(VerifiedPersonIdentity {
            claims: claims.clone(),
            provider_id: input.provider.provider_id.clone(),
            anchor_id: anchor_record.anchor_id.clone(),
            host_key_binding_hash: input.host_binding.host_key_binding_hash().to_string(),
            vc_hash: crate::vc_hash(credential.credential())?,
        })
    }
}
