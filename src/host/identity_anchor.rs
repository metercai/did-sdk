//! HostIdentityAnchor evidence: Host current-key chain registration and initial authority trust.

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::profile::{CredentialProfileKind, ProfileRegistry};

use super::context::HostContext;
use super::key_binding::HostKeyBinding;
use super::principal_binding::{
    HostBindingAuthorityVerifier, HostBindingError, PrincipalHostBinding,
};
use super::proof::HostExecutionProof;
use super::reference::HostRef;

/// Provider profile ID for HostIdentityAnchor claim JSON.
pub const HOST_IDENTITY_ANCHOR_PROFILE: &str = "host.identity-anchor/v2";
/// Host execution proof purpose for a HostIdentityAnchor request.
pub const HOST_IDENTITY_ANCHOR_PURPOSE: &str = "host.identity-anchor";

/// Claim signed by the Host and submitted to chain-owner through a proxy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostIdentityAnchorClaim {
    /// Profile identifier.
    pub profile: String,
    /// Current HostKeyBinding generation.
    pub host_key_binding: HostKeyBinding,
    /// Initial authority HostBindings; required only for the first anchor.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub initial_authority_host_bindings: Vec<PrincipalHostBinding>,
}

/// A HostIdentityAnchor body (without the chain-owner G8 envelope).
///
/// The full AnchorRecord payload and G8 proof are chain-owner-owned. This value is the Host-signed
/// claim body that the Anchor registry can embed as its type-specific claim.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostIdentityAnchor {
    /// Signed claim fields.
    pub claim: HostIdentityAnchorClaim,
    /// HostDID proof over [`HostIdentityAnchorClaim::signing_input`].
    pub host_proof: HostExecutionProof,
}

/// HostIdentityAnchor validation error.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum HostIdentityAnchorError {
    /// Unsupported HostIdentityAnchor profile.
    #[error("unsupported HostIdentityAnchor profile: {0}")]
    UnsupportedProfile(String),
    /// Invalid field or shape.
    #[error("invalid HostIdentityAnchor field {field}: {reason}")]
    InvalidField {
        /// Field name.
        field: &'static str,
        /// Reason.
        reason: String,
    },
    /// HostKeyBinding is invalid.
    #[error("invalid HostIdentityAnchor HostKeyBinding: {0}")]
    InvalidHostKeyBinding(String),
    /// Host proof is invalid.
    #[error("invalid HostIdentityAnchor host proof: {0}")]
    InvalidHostProof(String),
    /// First HostIdentityAnchor needs initial authority HostBindings.
    #[error("initial HostIdentityAnchor requires at least one initial authority HostBinding")]
    InitialAuthorityRequired,
    /// Initial HostIdentityAnchor must not have previous authority bindings for this operation.
    #[error("non-initial HostIdentityAnchor must not carry initial authority HostBindings")]
    InitialAuthorityNotAllowed,
    /// First HostIdentityAnchor must not name a previous anchor.
    #[error("initial HostIdentityAnchor must not have previous_anchor_id")]
    PreviousAnchorNotAllowed,
    /// A non-initial HostIdentityAnchor requires previous_anchor_id.
    #[error("HostIdentityAnchor update requires previous_anchor_id")]
    PreviousAnchorRequired,
    /// Previous anchor id does not match the supplied current anchor id.
    #[error("previous_anchor_id mismatch: expected {expected}, got {actual}")]
    PreviousAnchorMismatch {
        /// Expected previous anchor id.
        expected: String,
        /// Claimed previous anchor id.
        actual: String,
    },
    /// HostBinding verification failed.
    #[error("initial authority HostBinding is invalid: {0}")]
    InvalidAuthorityHostBinding(String),
    /// HostBinding does not bind this HostID.
    #[error("initial authority HostBinding binds another HostID")]
    InitialAuthorityHostMismatch,
    /// HostBinding does not pin this initial HostKeyBinding.
    #[error("initial authority HostBinding does not pin the initial HostKeyBinding")]
    InitialAuthorityHkbMismatch,
    /// HostBinding acceptance proof does not accept the initial HKB.
    #[error("initial authority HostBinding acceptance does not match the initial HKB")]
    InitialAuthorityAcceptanceMismatch,
    /// HostKeyBinding update does not continue the previous generation.
    #[error("HostKeyBinding update continuity is invalid: {0}")]
    HostKeyBindingContinuity(String),
}

impl From<HostBindingError> for HostIdentityAnchorError {
    fn from(error: HostBindingError) -> Self {
        Self::InvalidAuthorityHostBinding(error.to_string())
    }
}

impl HostIdentityAnchorClaim {
    /// Validate claim shape and initial-authority placement rules.
    pub fn validate_shape(&self) -> Result<(), HostIdentityAnchorError> {
        if !ProfileRegistry::CORE.matches(&self.profile, CredentialProfileKind::HostIdentityAnchor)
        {
            return Err(HostIdentityAnchorError::UnsupportedProfile(
                self.profile.clone(),
            ));
        }
        self.host_key_binding
            .verify_self()
            .map_err(|error| HostIdentityAnchorError::InvalidHostKeyBinding(error.to_string()))?;
        if self.initial_authority_host_bindings.is_empty() {
            return Err(HostIdentityAnchorError::InitialAuthorityRequired);
        }
        for binding in &self.initial_authority_host_bindings {
            if binding.claims.host_id != self.host_key_binding.host_id {
                return Err(HostIdentityAnchorError::InitialAuthorityHostMismatch);
            }
            if binding.claims.initial_host_key_binding_hash
                != self.host_key_binding.binding_hash()
            {
                return Err(HostIdentityAnchorError::InitialAuthorityHkbMismatch);
            }
            if !binding.host_acceptance_matches_initial_hkb() {
                return Err(HostIdentityAnchorError::InitialAuthorityAcceptanceMismatch);
            }
        }
        Ok(())
    }

    /// Canonical bytes signed by the Host proof and covered by the authority bindings.
    pub fn signing_input(&self) -> Result<Vec<u8>, HostIdentityAnchorError> {
        self.validate_shape()?;
        let host_ref = HostRef::from_binding(&self.host_key_binding);
        let mut input = format!(
            "HostIdentityAnchorClaim-v2\n{profile}\n{host_id}\n{host_key_binding_hash}\n{count}",
            profile = self.profile,
            host_id = host_ref.host_id,
            host_key_binding_hash = host_ref.host_key_binding_hash,
            count = self.initial_authority_host_bindings.len(),
        )
        .into_bytes();
        for binding in &self.initial_authority_host_bindings {
            input.push(b'\n');
            input.extend_from_slice(&binding.signing_input().map_err(|error| {
                HostIdentityAnchorError::InvalidField {
                    field: "initial_authority_host_bindings",
                    reason: error.to_string(),
                }
            })?);
        }
        Ok(input)
    }

    /// Binding hash of this claim's canonical bytes.
    pub fn claim_hash(&self) -> Result<String, HostIdentityAnchorError> {
        let input = self.signing_input()?;
        Ok(format!(
            "blake2b:{}",
            hex::encode(crate::keyvault_core::crypto::blake2::blake2b256(&input))
        ))
    }
}

impl HostIdentityAnchor {
    /// Canonical bytes covered by the Host proof.
    pub fn signing_input(&self) -> Result<Vec<u8>, HostIdentityAnchorError> {
        self.claim.signing_input()
    }

    /// Validate Host proof and HostKeyBinding self-signature.
    pub fn verify_host_proof(&self) -> Result<(), HostIdentityAnchorError> {
        self.claim.validate_shape()?;
        let input = self.claim.signing_input()?;
        if self.host_proof.purpose != HOST_IDENTITY_ANCHOR_PURPOSE {
            return Err(HostIdentityAnchorError::InvalidHostProof(
                "host proof has the wrong purpose".into(),
            ));
        }
        self.host_proof
            .verify_payload(&input)
            .map_err(|error| HostIdentityAnchorError::InvalidHostProof(error.to_string()))?;
        if self.host_proof.host_ref() != HostRef::from_binding(&self.claim.host_key_binding) {
            return Err(HostIdentityAnchorError::InvalidHostProof(
                "host proof does not match the claimed HostKeyBinding".into(),
            ));
        }
        Ok(())
    }

    /// Verify an initial HostIdentityAnchor, including all authority HostBindings.
    ///
    /// The authority verifier must be the same authority-domain verifier used to validate the
    /// PrincipalHostBinding's authority proof. Host currentness for the issuer Host and the bound
    /// Host remains caller responsibility.
    pub async fn verify_initial(
        &self,
        authority_verifier: &dyn HostBindingAuthorityVerifier,
    ) -> Result<(), HostIdentityAnchorError> {
        self.verify_host_proof()?;
        if self.claim.initial_authority_host_bindings.is_empty() {
            return Err(HostIdentityAnchorError::InitialAuthorityRequired);
        }
        for binding in &self.claim.initial_authority_host_bindings {
            binding.verify_claims(authority_verifier).await?;
            if binding.claims.host_id != self.claim.host_key_binding.host_id {
                return Err(HostIdentityAnchorError::InitialAuthorityHostMismatch);
            }
            if binding.host_acceptance.host_ref()
                != HostRef::from_binding(&self.claim.host_key_binding)
            {
                return Err(HostIdentityAnchorError::InitialAuthorityHkbMismatch);
            }
        }
        Ok(())
    }

}

impl HostContext {
    /// Sign the first HostIdentityAnchor for this Host.
    ///
    /// The claim uses the context's current HostKeyBinding and the supplied initial authority
    /// HostBindings. The bindings must pin that current HostKeyBinding and match its accepting
    /// Host proof; claim validation enforces this before signing.
    pub fn sign_initial_host_identity_anchor(
        &self,
        initial_authority_host_bindings: Vec<PrincipalHostBinding>,
    ) -> Result<HostIdentityAnchor, HostIdentityAnchorError> {
        self.sign_host_identity_anchor_claim(HostIdentityAnchorClaim {
            profile: HOST_IDENTITY_ANCHOR_PROFILE.into(),
            host_key_binding: self.current_host_key_binding(),
            initial_authority_host_bindings,
        })
    }

    fn sign_host_identity_anchor_claim(
        &self,
        claim: HostIdentityAnchorClaim,
    ) -> Result<HostIdentityAnchor, HostIdentityAnchorError> {
        let input = claim.signing_input()?;
        let host_proof = self
            .sign_execution(HOST_IDENTITY_ANCHOR_PURPOSE, &input)
            .map_err(|error| HostIdentityAnchorError::InvalidHostProof(error.to_string()))?;
        if host_proof.host_ref() != HostRef::from_binding(&claim.host_key_binding) {
            return Err(HostIdentityAnchorError::InvalidHostProof(
                "Host key changed while signing the HostIdentityAnchor".into(),
            ));
        }
        let anchor = HostIdentityAnchor { claim, host_proof };
        anchor.verify_host_proof()?;
        Ok(anchor)
    }
}

fn validate_line_field(field: &'static str, value: &str) -> Result<(), HostIdentityAnchorError> {
    if value.is_empty() || value.contains(['\r', '\n']) {
        return Err(HostIdentityAnchorError::InvalidField {
            field,
            reason: "must be non-empty and single-line".into(),
        });
    }
    Ok(())
}
