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
pub const HOST_IDENTITY_ANCHOR_PROFILE: &str = "host.identity-anchor/v1";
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
    /// Previous HostIdentityAnchor id; `None` for the first/original anchor.
    pub previous_anchor_id: Option<String>,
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
        if let Some(previous_anchor_id) = self.previous_anchor_id.as_deref() {
            validate_line_field("previous_anchor_id", previous_anchor_id)?;
        }
        match self.previous_anchor_id {
            None => {
                if self.initial_authority_host_bindings.is_empty() {
                    return Err(HostIdentityAnchorError::InitialAuthorityRequired);
                }
            }
            Some(_) => {
                if !self.initial_authority_host_bindings.is_empty() {
                    return Err(HostIdentityAnchorError::InitialAuthorityNotAllowed);
                }
            }
        }
        for binding in &self.initial_authority_host_bindings {
            if binding.claims.host_id != self.host_key_binding.host_id {
                return Err(HostIdentityAnchorError::InitialAuthorityHostMismatch);
            }
            if binding.claims.initial_hkb_generation != self.host_key_binding.generation
                || binding.claims.initial_host_key_binding_hash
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
        let previous_anchor_id = self.previous_anchor_id.as_deref().unwrap_or("-");
        let mut input = format!(
            "HostIdentityAnchorClaim-v1\n{profile}\n{host_id}\n{host_did}\n{host_key_binding_hash}\n{generation}\n{previous_anchor_id}\n{count}",
            profile = self.profile,
            host_id = host_ref.host_id,
            host_did = host_ref.host_did,
            host_key_binding_hash = host_ref.host_key_binding_hash,
            generation = host_ref.generation,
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
        if self.claim.previous_anchor_id.is_some() {
            return Err(HostIdentityAnchorError::PreviousAnchorNotAllowed);
        }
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

    /// Verify an update against the previously accepted anchor and HostKeyBinding.
    pub fn verify_update(
        &self,
        previous_anchor_id: &str,
        previous_host_key_binding: &HostKeyBinding,
    ) -> Result<(), HostIdentityAnchorError> {
        self.verify_host_proof()?;
        let Some(claimed_previous) = self.claim.previous_anchor_id.as_deref() else {
            return Err(HostIdentityAnchorError::PreviousAnchorRequired);
        };
        if claimed_previous != previous_anchor_id {
            return Err(HostIdentityAnchorError::PreviousAnchorMismatch {
                expected: previous_anchor_id.to_string(),
                actual: claimed_previous.to_string(),
            });
        }
        if !self.claim.initial_authority_host_bindings.is_empty() {
            return Err(HostIdentityAnchorError::InitialAuthorityNotAllowed);
        }
        previous_host_key_binding
            .verify_self()
            .map_err(|error| HostIdentityAnchorError::InvalidHostKeyBinding(error.to_string()))?;
        let previous_hash = previous_host_key_binding.binding_hash();
        let current = &self.claim.host_key_binding;
        if current.host_id != previous_host_key_binding.host_id {
            return Err(HostIdentityAnchorError::HostKeyBindingContinuity(
                "host_id changed".into(),
            ));
        }
        if previous_host_key_binding.generation.checked_add(1) != Some(current.generation) {
            return Err(HostIdentityAnchorError::HostKeyBindingContinuity(
                "generation must increase by exactly one".into(),
            ));
        }
        if current.previous_binding_id.as_deref() != Some(previous_hash.as_str()) {
            return Err(HostIdentityAnchorError::HostKeyBindingContinuity(
                "previous_binding_id does not match".into(),
            ));
        }
        if current.previous_host_did.as_deref() != Some(previous_host_key_binding.host_did.as_str())
        {
            return Err(HostIdentityAnchorError::HostKeyBindingContinuity(
                "previous_host_did does not match".into(),
            ));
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
            previous_anchor_id: None,
            initial_authority_host_bindings,
        })
    }

    /// Sign a later HostIdentityAnchor continuing from `previous_anchor_id`.
    pub fn sign_host_identity_anchor_update(
        &self,
        previous_anchor_id: impl Into<String>,
    ) -> Result<HostIdentityAnchor, HostIdentityAnchorError> {
        self.sign_host_identity_anchor_claim(HostIdentityAnchorClaim {
            profile: HOST_IDENTITY_ANCHOR_PROFILE.into(),
            host_key_binding: self.current_host_key_binding(),
            previous_anchor_id: Some(previous_anchor_id.into()),
            initial_authority_host_bindings: Vec::new(),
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

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::*;
    use crate::anchor::{AnchorRecord, AnchorSubject, AnchorType};
    use crate::anchor_claim::{
        AnchorClaimContext, AnchorClaimError, verify_anchor_type_claim_only,
    };
    use crate::host::identity::{HOST_ROOT_SCHEME, derive_host_id, host_did_from_seed};
    use crate::host::key_binding::{
        HOST_KEY_BINDING_PROFILE, sign_current_generation, sign_rotation,
    };
    use crate::host::principal_binding::{
        HOST_BINDING_ACCEPT_PURPOSE, HOST_BINDING_ISSUE_PURPOSE, HOST_PRINCIPAL_BINDING_PROFILE,
        HostBindingAuthorityProof, HostBindingClaims, HostBindingState, PrincipalHostBinding,
        accept_principal_host_binding,
    };
    use crate::host::proof::sign_host_execution_proof;
    use crate::host::runtime::test_support::initialize_test_main;
    use async_trait::async_trait;

    struct TestAuthority;

    #[async_trait]
    impl HostBindingAuthorityVerifier for TestAuthority {
        async fn verify(
            &self,
            binding: &PrincipalHostBinding,
            _claims_input: &[u8],
        ) -> Result<(), HostBindingError> {
            if binding.authority_proof.scheme != "test"
                || binding.authority_proof.data["allow"] != serde_json::Value::Bool(true)
            {
                return Err(HostBindingError::AuthorityRejected(
                    "test authority proof was not allowed".into(),
                ));
            }
            Ok(())
        }
    }

    fn hkb(seed: &[u8; 32], host_root: [u8; 32]) -> HostKeyBinding {
        hkb_generation(seed, host_root, None)
    }

    fn hkb_generation(
        seed: &[u8; 32],
        host_root: [u8; 32],
        previous: Option<(&HostKeyBinding, &[u8; 32])>,
    ) -> HostKeyBinding {
        let host_id = derive_host_id(&host_root);
        let mut binding = HostKeyBinding {
            profile: HOST_KEY_BINDING_PROFILE.into(),
            host_id,
            host_did: host_did_from_seed(seed),
            generation: previous
                .map(|(binding, _)| binding.generation + 1)
                .unwrap_or(1),
            previous_binding_id: previous.map(|(binding, _)| binding.binding_hash()),
            previous_host_did: previous.map(|(binding, _)| binding.host_did.clone()),
            issued_at: 100 + previous.map(|(binding, _)| binding.generation).unwrap_or(0),
            valid_from: Some(100),
            valid_until: None,
            key_nonce: hex::encode([5u8; 32]),
            host_root_scheme: HOST_ROOT_SCHEME,
            host_fingerprint_provider: "test.provider".into(),
            signature: Vec::new(),
            rotation_signature: None,
        };
        binding.signature = sign_current_generation(&binding, seed);
        if let Some((_, previous_seed)) = previous {
            binding.rotation_signature = Some(sign_rotation(&binding, previous_seed));
        }
        binding
    }

    fn host_binding(
        authority_seed: &[u8; 32],
        bound_seed: &[u8; 32],
        bound_root: [u8; 32],
        authority_root: [u8; 32],
    ) -> (PrincipalHostBinding, HostKeyBinding, HostKeyBinding) {
        let authority_binding = hkb(authority_seed, authority_root);
        let bound_binding = hkb(bound_seed, bound_root);
        let claims = HostBindingClaims {
            issuer: "authority:test".into(),
            subject_kind: "address".into(),
            subject_id: "alice@example.com".into(),
            host_id: bound_binding.host_id.clone(),
            role: None,
            scope: None,
            workspace: None,
            valid_from: 100,
            valid_until: None,
            binding_state: HostBindingState::Active,
            initial_host_key_binding_hash: bound_binding.binding_hash(),
            initial_hkb_generation: bound_binding.generation,
            issuer_host: HostRef::from_binding(&authority_binding),
        };
        let input = claims.signing_input().unwrap();
        let issuer_host_proof = sign_host_execution_proof(
            &authority_binding,
            authority_seed,
            HOST_BINDING_ISSUE_PURPOSE,
            &input,
        )
        .unwrap();
        let host_acceptance = sign_host_execution_proof(
            &bound_binding,
            bound_seed,
            HOST_BINDING_ACCEPT_PURPOSE,
            &input,
        )
        .unwrap();
        (
            PrincipalHostBinding {
                profile: HOST_PRINCIPAL_BINDING_PROFILE.into(),
                claims,
                authority_proof: HostBindingAuthorityProof {
                    scheme: "test".into(),
                    data: serde_json::json!({"allow": true}),
                },
                issuer_host_proof,
                host_acceptance,
            },
            authority_binding,
            bound_binding,
        )
    }

    fn initial_anchor(
        authority_seed: &[u8; 32],
        bound_seed: &[u8; 32],
        bound_root: [u8; 32],
        authority_root: [u8; 32],
    ) -> (HostIdentityAnchor, HostKeyBinding, HostKeyBinding) {
        let (binding, authority_hkb, target_hkb) =
            host_binding(authority_seed, bound_seed, bound_root, authority_root);
        let claim = HostIdentityAnchorClaim {
            profile: HOST_IDENTITY_ANCHOR_PROFILE.into(),
            host_key_binding: target_hkb.clone(),
            previous_anchor_id: None,
            initial_authority_host_bindings: vec![binding],
        };
        let input = claim.signing_input().unwrap();
        let host_proof = sign_host_execution_proof(
            &target_hkb,
            bound_seed,
            HOST_IDENTITY_ANCHOR_PURPOSE,
            &input,
        )
        .unwrap();
        (
            HostIdentityAnchor { claim, host_proof },
            authority_hkb,
            target_hkb,
        )
    }

    fn anchor_record(anchor: &HostIdentityAnchor) -> AnchorRecord {
        AnchorRecord {
            anchor_id: "anchor-1".into(),
            anchor_type: AnchorType::HostIdentityAnchor,
            submitter_id: 0,
            issuer_did: anchor.claim.host_key_binding.host_did.clone(),
            delegated_by_did: None,
            payload_hash: anchor.claim.claim_hash().unwrap(),
            revoked: false,
            created_at: 100,
            valid_until: 0,
            subject: Some(AnchorSubject::Host(
                anchor.claim.host_key_binding.host_id.clone(),
            )),
            public_payload: Some(serde_json::to_value(anchor).unwrap()),
            service_id: None,
            profile: None,
            issuer_host: None,
            issuer_host_proof: None,
            subject_host: None,
        }
    }

    #[tokio::test]
    async fn initial_anchor_with_authority_binding_verifies() {
        let (anchor, _authority, target) =
            initial_anchor(&[0x31; 32], &[0x32; 32], [0x42; 32], [0x41; 32]);
        anchor
            .verify_initial(&TestAuthority)
            .await
            .expect("valid initial HostIdentityAnchor");
        assert_eq!(anchor.claim.host_key_binding, target);
        anchor.verify_host_proof().expect("host proof");
    }

    #[tokio::test]
    async fn host_context_signs_initial_and_update_identity_anchors() {
        let (base_runtime, _base_dir) = initialize_test_main().await;
        let bound = base_runtime.context();
        let bound_binding = bound.current_host_key_binding();
        let authority_seed = [0x61; 32];
        let authority_binding = hkb(&authority_seed, [0x41; 32]);
        let claims = HostBindingClaims {
            issuer: "authority:test".into(),
            subject_kind: "address".into(),
            subject_id: "alice@example.com".into(),
            host_id: bound_binding.host_id.clone(),
            role: None,
            scope: None,
            workspace: None,
            valid_from: 100,
            valid_until: None,
            binding_state: HostBindingState::Active,
            initial_host_key_binding_hash: bound_binding.binding_hash(),
            initial_hkb_generation: bound_binding.generation,
            issuer_host: HostRef::from_binding(&authority_binding),
        };
        let input = claims.signing_input().unwrap();
        let host_acceptance = accept_principal_host_binding(&bound, &claims).unwrap();
        let principal_binding = PrincipalHostBinding {
            profile: HOST_PRINCIPAL_BINDING_PROFILE.into(),
            authority_proof: HostBindingAuthorityProof {
                scheme: "test".into(),
                data: serde_json::json!({"allow": true}),
            },
            issuer_host_proof: sign_host_execution_proof(
                &authority_binding,
                &authority_seed,
                HOST_BINDING_ISSUE_PURPOSE,
                &input,
            )
            .unwrap(),
            claims,
            host_acceptance,
        };

        let initial = bound
            .sign_initial_host_identity_anchor(vec![principal_binding])
            .expect("initial anchor");
        initial
            .verify_initial(&TestAuthority)
            .await
            .expect("initial anchor verifies");
        assert_eq!(initial.claim.host_key_binding, bound_binding);

        let update = bound
            .sign_host_identity_anchor_update("anchor:previous")
            .expect("update anchor");
        update.verify_host_proof().expect("update host proof");
        assert_eq!(
            update.claim.previous_anchor_id.as_deref(),
            Some("anchor:previous")
        );
    }

    #[tokio::test]
    async fn initial_anchor_requires_matching_initial_host_binding() {
        let (mut anchor, _, _) = initial_anchor(&[0x31; 32], &[0x32; 32], [0x42; 32], [0x41; 32]);
        anchor.claim.initial_authority_host_bindings.clear();
        assert!(matches!(
            anchor.verify_initial(&TestAuthority).await,
            Err(HostIdentityAnchorError::InitialAuthorityRequired)
        ));
    }

    #[tokio::test]
    async fn update_anchor_must_continue_previous_generation() {
        let authority_seed = [0x31; 32];
        let bound_seed = [0x32; 32];
        let next_seed = [0x33; 32];
        let (initial, _, first_hkb) =
            initial_anchor(&authority_seed, &bound_seed, [0x42; 32], [0x41; 32]);
        let second_hkb = hkb_generation(&next_seed, [0x42; 32], Some((&first_hkb, &bound_seed)));
        let claim = HostIdentityAnchorClaim {
            profile: HOST_IDENTITY_ANCHOR_PROFILE.into(),
            host_key_binding: second_hkb.clone(),
            previous_anchor_id: Some("anchor-1".into()),
            initial_authority_host_bindings: Vec::new(),
        };
        let input = claim.signing_input().unwrap();
        let host_proof = sign_host_execution_proof(
            &second_hkb,
            &next_seed,
            HOST_IDENTITY_ANCHOR_PURPOSE,
            &input,
        )
        .unwrap();
        let update = HostIdentityAnchor { claim, host_proof };
        update
            .verify_update("anchor-1", &first_hkb)
            .expect("valid update");
        assert!(update.verify_update("anchor-other", &first_hkb).is_err());
        assert_eq!(initial.claim.host_key_binding, first_hkb);
        assert!(matches!(
            update.verify_update("anchor-1", &second_hkb),
            Err(HostIdentityAnchorError::HostKeyBindingContinuity(_))
        ));
    }

    #[tokio::test]
    async fn tampered_host_proof_and_authority_failure_reject() {
        let (mut anchor, _, _) = initial_anchor(&[0x31; 32], &[0x32; 32], [0x42; 32], [0x41; 32]);
        anchor.claim.previous_anchor_id = Some("unexpected".into());
        anchor.claim.initial_authority_host_bindings.clear();
        assert!(anchor.verify_host_proof().is_err());
        anchor.claim.previous_anchor_id = None;
        let (mut anchor, _, _) = initial_anchor(&[0x31; 32], &[0x32; 32], [0x42; 32], [0x41; 32]);
        anchor.claim.initial_authority_host_bindings[0]
            .authority_proof
            .data = serde_json::json!({"allow": false});
        assert!(matches!(
            anchor.verify_initial(&TestAuthority).await,
            Err(HostIdentityAnchorError::InvalidAuthorityHostBinding(_))
        ));
    }

    #[test]
    fn host_identity_anchor_claim_routes_through_anchor_claim() {
        let (anchor, _, _) = initial_anchor(&[0x31; 32], &[0x32; 32], [0x42; 32], [0x41; 32]);
        let record = anchor_record(&anchor);
        verify_anchor_type_claim_only(
            &record,
            &AnchorClaimContext::HostIdentityAnchor {
                previous_anchor_id: None,
                previous_host_key_binding: None,
            },
        )
        .expect("valid initial HostIdentityAnchor claim");

        let mut missing_payload = record.clone();
        missing_payload.public_payload = None;
        assert!(matches!(
            verify_anchor_type_claim_only(
                &missing_payload,
                &AnchorClaimContext::HostIdentityAnchor {
                    previous_anchor_id: None,
                    previous_host_key_binding: None,
                },
            ),
            Err(AnchorClaimError::InvalidHostIdentityAnchor(_))
        ));

        let mut wrong_issuer = record.clone();
        wrong_issuer.issuer_did = "did:key:wrong".into();
        assert!(matches!(
            verify_anchor_type_claim_only(
                &wrong_issuer,
                &AnchorClaimContext::HostIdentityAnchor {
                    previous_anchor_id: None,
                    previous_host_key_binding: None,
                },
            ),
            Err(AnchorClaimError::InvalidHostIdentityAnchor(_))
        ));

        let mut wrong_subject = record.clone();
        wrong_subject.subject = Some(AnchorSubject::Host("host_wrong".into()));
        assert!(matches!(
            verify_anchor_type_claim_only(
                &wrong_subject,
                &AnchorClaimContext::HostIdentityAnchor {
                    previous_anchor_id: None,
                    previous_host_key_binding: None,
                },
            ),
            Err(AnchorClaimError::InvalidHostIdentityAnchor(_))
        ));

        let mut wrong_hash = record;
        wrong_hash.payload_hash = format!("blake2b:{}", "0".repeat(64));
        assert!(matches!(
            verify_anchor_type_claim_only(
                &wrong_hash,
                &AnchorClaimContext::HostIdentityAnchor {
                    previous_anchor_id: None,
                    previous_host_key_binding: None,
                },
            ),
            Err(AnchorClaimError::PayloadHashMismatch { .. })
        ));
    }

    #[test]
    fn host_identity_anchor_update_claim_requires_previous_context() {
        let authority_seed = [0x31; 32];
        let bound_seed = [0x32; 32];
        let next_seed = [0x33; 32];
        let (_, _, first_hkb) =
            initial_anchor(&authority_seed, &bound_seed, [0x42; 32], [0x41; 32]);
        let second_hkb = hkb_generation(&next_seed, [0x42; 32], Some((&first_hkb, &bound_seed)));
        let claim = HostIdentityAnchorClaim {
            profile: HOST_IDENTITY_ANCHOR_PROFILE.into(),
            host_key_binding: second_hkb.clone(),
            previous_anchor_id: Some("anchor-1".into()),
            initial_authority_host_bindings: Vec::new(),
        };
        let input = claim.signing_input().unwrap();
        let host_proof = sign_host_execution_proof(
            &second_hkb,
            &next_seed,
            HOST_IDENTITY_ANCHOR_PURPOSE,
            &input,
        )
        .unwrap();
        let update = HostIdentityAnchor { claim, host_proof };
        let record = anchor_record(&update);

        assert!(matches!(
            verify_anchor_type_claim_only(
                &record,
                &AnchorClaimContext::HostIdentityAnchor {
                    previous_anchor_id: None,
                    previous_host_key_binding: None,
                },
            ),
            Err(AnchorClaimError::InvalidHostIdentityAnchor(_))
        ));
        verify_anchor_type_claim_only(
            &record,
            &AnchorClaimContext::HostIdentityAnchor {
                previous_anchor_id: Some("anchor-1"),
                previous_host_key_binding: Some(&first_hkb),
            },
        )
        .expect("valid HostIdentityAnchor update claim");
        assert!(matches!(
            verify_anchor_type_claim_only(
                &record,
                &AnchorClaimContext::HostIdentityAnchor {
                    previous_anchor_id: Some("anchor-other"),
                    previous_host_key_binding: Some(&first_hkb),
                },
            ),
            Err(AnchorClaimError::InvalidHostIdentityAnchor(_))
        ));
    }
}
