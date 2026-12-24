//! HostLicense v1: Provider-format Host license with issuer chain and Host co-signature.
//!
//! HostLicense is a Provider VC for the stable HostID + independent machine key. The Advanced
//! Service issuer authority proves the issuer DID through an embedded HostLicenseIssuerBinding and
//! optional AuthorityDelegation v2; the licensed Host signs the same claims as the Provider Host
//! proof. HostDID rotation therefore does not change the stable HostID/machine-key binding and
//! does not require reissuing the license (the historical Host signature remains verifiable).

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::DidSdkError;
use crate::host::{HostContext, HostExecutionProof, HostRef};
use crate::keyvault_core::crypto::{decode_did_key_pubkey, ss58::ss58_to_account_id};
use crate::profile::{CredentialProfileKind, HOST_LICENSE_PROFILE, ProfileRegistry};

use super::authority_delegation::{AuthorityDelegation, AuthorityDelegationVerificationContext};
use super::host_license_issuer_binding::HostLicenseIssuerBinding;
use super::{
    ProviderAuthorityProof, ProviderCredentialError, claims_signing_input,
    verify_did_key_ed25519_authority_proof, verify_issuer_host_proof,
};

/// Host execution proof purpose for HostLicense issuance (licensed Host acceptance).
pub const HOST_LICENSE_ISSUE_PURPOSE: &str = "credential.host-license.issue";
/// Authority proof scheme for the Advanced Service issuer DID.
pub const HOST_LICENSE_AUTHORITY_SCHEME: &str = super::DID_KEY_ED25519_AUTHORITY_SCHEME;
/// Exact wire profile of the transferable HostLicense grant envelope.
///
/// A grant is an issuance carrier, not a credential accepted by verifiers: it carries the
/// platform-authored claims and authority proof, while the licensed Host still supplies the
/// required `issuer_host_proof` through `complete_host_license_grant`.
pub const HOST_LICENSE_GRANT_PROFILE: &str = "credential.host-license-grant/v1";

/// Advanced Service issuer authority chain: HostLicenseIssuerBinding plus optional
/// AuthorityDelegation v2 from root/governance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostLicenseIssuerChain {
    /// Optional root/governance -> platform-authority delegation (B semantics).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority_delegation: Option<AuthorityDelegation>,
    /// Service identity binding of the Advanced Service issuer DID.
    pub issuer_binding: HostLicenseIssuerBinding,
}

impl HostLicenseIssuerChain {
    /// Validate the cross-credential chain linkage against the HostLicense issuer DID.
    pub fn validate_linkage(&self, issuer_did: &str) -> Result<(), ProviderCredentialError> {
        let binding = &self.issuer_binding.claims;
        if binding.subject_did != issuer_did {
            return Err(invalid_field(
                "issuer_chain.issuer_binding.claims.subject_did",
                "must equal the HostLicense issuer DID",
            ));
        }
        if binding.binding_target != "issuer_did" {
            return Err(invalid_field(
                "issuer_chain.issuer_binding.claims.binding_target",
                "must be issuer_did for a HostLicense issuer chain",
            ));
        }
        if !binding.roles.iter().any(|role| role == "issuer") {
            return Err(invalid_field(
                "issuer_chain.issuer_binding.claims.roles",
                "must include the issuer role",
            ));
        }
        if let Some(delegation) = &self.authority_delegation {
            if delegation.claims.delegate != binding.authority {
                return Err(invalid_field(
                    "issuer_chain.authority_delegation.claims.delegate",
                    "must equal the HostLicenseIssuerBinding authority SS58",
                ));
            }
        }
        Ok(())
    }

    /// Verify the embedded authority/issuer-binding proofs. Authority and Host currentness remain
    /// caller responsibilities.
    pub fn verify_proofs(&self) -> Result<(), ProviderCredentialError> {
        self.issuer_binding.verify_proofs()?;
        if let Some(delegation) = &self.authority_delegation {
            delegation.verify_proofs()?;
        }
        Ok(())
    }
}

/// Signed claims of a HostLicense v1 Provider VC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostLicenseClaims {
    /// Advanced Service issuer DID (Ed25519 did:key).
    pub issuer: String,
    /// Licensed stable HostID subject.
    pub subject_host: String,
    /// Licensed stable HostID (same as `subject_host` for the Host-subject rule).
    pub host_id: String,
    /// Independent machine public key; not the HostDID.
    pub machine_pubkey: String,
    /// Hostname covered by the license.
    pub hostname: String,
    /// Administrative contact email.
    pub admin_email: String,
    /// Product identifier.
    pub product_id: String,
    /// Maximum domains.
    pub max_domains: u64,
    /// Maximum addresses.
    pub max_addresses: u64,
    /// Maximum daily emails.
    pub max_daily_emails: u64,
    /// Maximum attachments.
    pub max_attachments: u64,
    /// Maximum attachment size.
    pub max_attachment_size: u64,
    /// Maximum whitelist entries.
    pub max_whitelist_entries: u64,
    /// Maximum active boards.
    pub max_active_boards: u64,
    /// Optional archive retention days.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive_retention_days: Option<u64>,
    /// License expiry Unix seconds (inclusive).
    pub expires_at: u64,
    /// Optional legacy DB encryption context.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hmac_db_context: Option<String>,
    /// Optional legacy code encryption context.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hmac_code_context: Option<String>,
    /// Advanced Service issuer chain (SIB + optional AD v2).
    pub issuer_chain: HostLicenseIssuerChain,
    /// Licensed Host that executes the HostLicense Host proof.
    pub issuer_host: HostRef,
}

impl HostLicenseClaims {
    /// Validate claim shapes and cross-credential linkage without verifying signatures.
    pub fn validate(&self) -> Result<(), ProviderCredentialError> {
        validate_text("issuer", &self.issuer)?;
        if decode_did_key_pubkey(&self.issuer).is_err() {
            return Err(invalid_field(
                "issuer",
                "must be a valid Ed25519 did:key issuer identifier",
            ));
        }
        validate_host_id("subject_host", &self.subject_host)?;
        validate_host_id("host_id", &self.host_id)?;
        if self.subject_host != self.host_id {
            return Err(invalid_field(
                "subject_host",
                "must equal host_id for the Host subject rule",
            ));
        }
        self.issuer_host
            .validate()
            .map_err(|error| invalid_field("issuer_host", error.to_string()))?;
        if self.issuer_host.host_id != self.host_id {
            return Err(invalid_field(
                "issuer_host",
                "Host proof HostID must equal host_id for HostLicense",
            ));
        }
        validate_text("machine_pubkey", &self.machine_pubkey)?;
        validate_text("hostname", &self.hostname)?;
        validate_text("admin_email", &self.admin_email)?;
        validate_text("product_id", &self.product_id)?;
        validate_optional_text("hmac_db_context", self.hmac_db_context.as_deref())?;
        validate_optional_text("hmac_code_context", self.hmac_code_context.as_deref())?;
        if self.expires_at == 0 {
            return Err(invalid_field("expires_at", "must be a non-zero Unix time"));
        }
        self.issuer_chain.validate_linkage(&self.issuer)?;
        Ok(())
    }

    /// Canonical Provider claims signing input.
    pub fn signing_input(&self) -> Result<Vec<u8>, ProviderCredentialError> {
        self.validate()?;
        claims_signing_input(HOST_LICENSE_PROFILE, self)
    }

    /// Whether the license time window covers `now` (inclusive expiry).
    #[must_use]
    pub fn is_active_at(&self, now: u64) -> bool {
        now <= self.expires_at
    }
}

/// HostLicense v1 Provider credential.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostLicense {
    /// Exact profile identifier.
    pub profile: String,
    /// Signed claims.
    pub claims: HostLicenseClaims,
    /// Advanced Service issuer DID authority proof.
    pub authority_proof: ProviderAuthorityProof,
    /// Licensed Host execution proof over the same claims.
    pub issuer_host_proof: HostExecutionProof,
}

/// Platform-authored HostLicense grant for the licensed Host to complete.
///
/// The authority proof signs the same canonical claims input as the eventual HostLicense. The
/// licensed Host verifies that proof and adds its own Host execution proof; the platform never
/// needs the licensed Host's key. Carrying the grant as this distinct profile prevents an
/// incomplete license from being mistaken for a verifiable HostLicense.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostLicenseGrant {
    /// Exact grant profile identifier.
    pub profile: String,
    /// Signed claims the licensed Host must co-sign.
    pub claims: HostLicenseClaims,
    /// Advanced Service issuer DID authority proof over `claims`.
    pub authority_proof: ProviderAuthorityProof,
}

impl HostLicenseGrant {
    /// Validate the grant envelope and claim shapes without verifying signatures.
    pub fn validate_shape(&self) -> Result<(), ProviderCredentialError> {
        if self.profile != HOST_LICENSE_GRANT_PROFILE {
            return Err(ProviderCredentialError::UnsupportedProfile(
                self.profile.clone(),
            ));
        }
        self.claims.validate()?;
        if self.authority_proof.scheme != HOST_LICENSE_AUTHORITY_SCHEME {
            return Err(ProviderCredentialError::AuthorityRejected(format!(
                "authority proof scheme must be {HOST_LICENSE_AUTHORITY_SCHEME}"
            )));
        }
        if !self.authority_proof.data.is_object() {
            return Err(ProviderCredentialError::AuthorityRejected(
                "authority proof data must be an object".into(),
            ));
        }
        Ok(())
    }

    /// Canonical signing input for the platform authority proof.
    pub fn signing_input(&self) -> Result<Vec<u8>, ProviderCredentialError> {
        self.claims.signing_input()
    }

    /// Verify the Advanced Service issuer DID authority proof.
    pub fn verify_authority_signature(
        &self,
        signing_input: &[u8],
    ) -> Result<(), ProviderCredentialError> {
        verify_did_key_ed25519_authority_proof(
            &self.authority_proof,
            &self.claims.issuer,
            signing_input,
        )
    }

    /// Validate the grant, verify its authority proof and the embedded issuer-chain proofs.
    ///
    /// Root-chain relationships, issuer/Host currentness and the license expiry remain the
    /// verifier's authority-policy step, exactly as for [`HostLicense`].
    pub fn verify_proofs(&self) -> Result<(), ProviderCredentialError> {
        self.validate_shape()?;
        let input = self.signing_input()?;
        self.verify_authority_signature(&input)?;
        self.claims.issuer_chain.verify_proofs()?;
        Ok(())
    }
}

/// Trust context required to validate the HostLicense issuer chain.
#[derive(Debug, Clone)]
pub struct HostLicenseVerificationContext<'a> {
    /// Configured root/governance SS58.
    pub root_ss58: &'a str,
    /// Verification time in Unix seconds.
    pub now: u64,
    /// Required when the embedded issuer chain carries an AuthorityDelegation v2.
    pub authority_delegation: Option<AuthorityDelegationVerificationContext<'a>>,
}

impl HostLicense {
    /// Validate profile/claim/proof envelope shapes without verifying signatures.
    pub fn validate_shape(&self) -> Result<(), ProviderCredentialError> {
        if !ProfileRegistry::CORE.matches(&self.profile, CredentialProfileKind::HostLicense) {
            return Err(ProviderCredentialError::UnsupportedProfile(
                self.profile.clone(),
            ));
        }
        self.claims.validate()?;
        if self.authority_proof.scheme != HOST_LICENSE_AUTHORITY_SCHEME {
            return Err(ProviderCredentialError::AuthorityRejected(format!(
                "authority proof scheme must be {HOST_LICENSE_AUTHORITY_SCHEME}"
            )));
        }
        if !self.authority_proof.data.is_object() {
            return Err(ProviderCredentialError::AuthorityRejected(
                "authority proof data must be an object".into(),
            ));
        }
        Ok(())
    }

    /// Canonical signing input for both proofs.
    pub fn signing_input(&self) -> Result<Vec<u8>, ProviderCredentialError> {
        self.claims.signing_input()
    }

    /// Verify the Advanced Service issuer DID authority proof.
    pub fn verify_authority_signature(
        &self,
        signing_input: &[u8],
    ) -> Result<(), ProviderCredentialError> {
        verify_did_key_ed25519_authority_proof(
            &self.authority_proof,
            &self.claims.issuer,
            signing_input,
        )
    }

    /// Verify the licensed Host execution proof.
    pub fn verify_issuer_host_proof(
        &self,
        signing_input: &[u8],
    ) -> Result<(), ProviderCredentialError> {
        verify_issuer_host_proof(
            &self.issuer_host_proof,
            &self.claims.issuer_host,
            HOST_LICENSE_ISSUE_PURPOSE,
            signing_input,
        )
    }

    /// Validate shape and verify the authority proof, Host proof and embedded chain proof
    /// signatures. Root-chain authority/Host currentness is checked by [`Self::verify_with_context`].
    pub fn verify_proofs(&self) -> Result<(), ProviderCredentialError> {
        self.validate_shape()?;
        let input = self.signing_input()?;
        self.verify_authority_signature(&input)?;
        self.verify_issuer_host_proof(&input)?;
        self.claims.issuer_chain.verify_proofs()?;
        Ok(())
    }

    /// Whether the license's own expiry covers `now`.
    #[must_use]
    pub fn is_active_at(&self, now: u64) -> bool {
        self.claims.is_active_at(now)
    }

    /// Verify proofs plus root-chain relationships and currentness.
    ///
    /// - The HostLicenseIssuerBinding must be active at `now` and bind the issuer DID.
    /// - Without an AuthorityDelegation, the binding authority must equal the configured root.
    /// - With an AuthorityDelegation v2, the caller supplies the B-upgrade context (participant
    ///   mapping, active PrincipalHostBinding, authority-record/time currentness) and the AD
    ///   delegate must equal the binding authority; the AD issuer must equal the configured root.
    /// - The license must not be expired.
    ///
    /// Host-key/authority-role currentness of the binding and delegation Host proofs remains the
    /// caller's authority policy step.
    pub fn verify_with_context(
        &self,
        context: &HostLicenseVerificationContext<'_>,
    ) -> Result<(), ProviderCredentialError> {
        self.verify_proofs()?;
        ss58_to_account_id(context.root_ss58).map_err(|error| {
            ProviderCredentialError::InvalidField {
                field: "root_ss58",
                reason: format!("invalid root SS58: {error}"),
            }
        })?;
        if !self.is_active_at(context.now) {
            return Err(ProviderCredentialError::AuthorityRejected(
                "HostLicense is expired".into(),
            ));
        }
        let chain = &self.claims.issuer_chain;
        if !chain.issuer_binding.is_active_at(context.now) {
            return Err(ProviderCredentialError::AuthorityRejected(
                "issuer HostLicenseIssuerBinding is not active at this time".into(),
            ));
        }
        if let Some(delegation) = &chain.authority_delegation {
            let Some(delegation_context) = &context.authority_delegation else {
                return Err(ProviderCredentialError::AuthorityRejected(
                    "AuthorityDelegation verification context is required".into(),
                ));
            };
            if delegation_context.now != context.now {
                return Err(ProviderCredentialError::AuthorityRejected(
                    "AuthorityDelegation context time must equal HostLicense time".into(),
                ));
            }
            if delegation.claims.issuer != context.root_ss58 {
                return Err(ProviderCredentialError::AuthorityRejected(
                    "authority delegation issuer does not match the configured root".into(),
                ));
            }
            if delegation.claims.delegate != chain.issuer_binding.claims.authority {
                return Err(ProviderCredentialError::AuthorityRejected(
                    "authority delegation delegate does not match the HostLicenseIssuerBinding authority".into(),
                ));
            }
            delegation.verify_with_context(delegation_context)?;
        } else if chain.issuer_binding.claims.authority != context.root_ss58 {
            return Err(ProviderCredentialError::AuthorityRejected(
                "HostLicenseIssuerBinding authority does not match the configured root".into(),
            ));
        }
        Ok(())
    }
}

/// Signing side of the Advanced Service issuer DID for a HostLicense.
#[async_trait]
pub trait HostLicenseIssuerSigner: Send + Sync {
    /// Issuer Ed25519 did:key identifier.
    fn issuer_did(&self) -> &str;

    /// Sign the canonical HostLicense claims input.
    async fn sign_host_license_claims(&self, signing_input: &[u8]) -> Result<Vec<u8>, DidSdkError>;
}

/// Assemble and sign a HostLicense v1 credential.
///
/// `licensed_host` produces the Provider Host proof (the Host subject co-signature). The
/// AuthorityDelegation/HostLicenseIssuerBinding issuer chain is embedded in the claims and its
/// proof signatures are verified here; root-chain currentness is a separate verifier step.
pub async fn issue_host_license(
    licensed_host: &HostContext,
    authority: &dyn HostLicenseIssuerSigner,
    claims: HostLicenseClaims,
) -> Result<HostLicense, ProviderCredentialError> {
    claims.validate()?;
    if claims.issuer_host != licensed_host.host_ref() {
        return Err(ProviderCredentialError::IssuerHostMismatch);
    }
    if claims.host_id != licensed_host.host_id() {
        return Err(ProviderCredentialError::AuthorityRejected(
            "HostLicense host_id does not match the licensed Host Context".into(),
        ));
    }
    if claims.issuer != authority.issuer_did() {
        return Err(ProviderCredentialError::AuthorityRejected(
            "issuer claim does not match the Advanced Service issuer signer".into(),
        ));
    }
    claims.issuer_chain.verify_proofs()?;
    let input = claims.signing_input()?;
    let issuer_host_proof = licensed_host
        .sign_execution(HOST_LICENSE_ISSUE_PURPOSE, &input)
        .map_err(|error| ProviderCredentialError::SigningFailed(error.to_string()))?;
    let signature = authority
        .sign_host_license_claims(&input)
        .await
        .map_err(|error| ProviderCredentialError::SigningFailed(error.to_string()))?;
    let license = HostLicense {
        profile: HOST_LICENSE_PROFILE.into(),
        claims,
        authority_proof: ProviderAuthorityProof {
            scheme: HOST_LICENSE_AUTHORITY_SCHEME.into(),
            data: serde_json::json!({
                "signer": authority.issuer_did(),
                "signature": hex::encode(signature),
            }),
        },
        issuer_host_proof,
    };
    license.verify_proofs()?;
    Ok(license)
}

/// Author a transferable HostLicense grant for a licensed Host to complete.
///
/// Unlike [`issue_host_license`], this side never sees the licensed Host key. The claims must
/// already name the licensed Host (`subject_host`, `host_id` and `issuer_host`). The licensed
/// Host verifies this grant and signs its Host proof with
/// [`complete_host_license_grant`].
pub async fn author_host_license_grant(
    authority: &dyn HostLicenseIssuerSigner,
    claims: HostLicenseClaims,
) -> Result<HostLicenseGrant, ProviderCredentialError> {
    claims.validate()?;
    if claims.issuer != authority.issuer_did() {
        return Err(ProviderCredentialError::AuthorityRejected(
            "issuer claim does not match the Advanced Service issuer signer".into(),
        ));
    }
    claims.issuer_chain.verify_proofs()?;
    let input = claims.signing_input()?;
    let signature = authority
        .sign_host_license_claims(&input)
        .await
        .map_err(|error| ProviderCredentialError::SigningFailed(error.to_string()))?;
    let grant = HostLicenseGrant {
        profile: HOST_LICENSE_GRANT_PROFILE.into(),
        claims,
        authority_proof: ProviderAuthorityProof {
            scheme: HOST_LICENSE_AUTHORITY_SCHEME.into(),
            data: serde_json::json!({
                "signer": authority.issuer_did(),
                "signature": hex::encode(signature),
            }),
        },
    };
    grant.verify_proofs()?;
    Ok(grant)
}

/// Complete a platform-authored grant with the licensed Host's proof.
///
/// The licensed Host verifies the platform authority proof and embedded issuer-chain proofs,
/// requires the grant to name this Host, then signs the same canonical claims input. Root-chain
/// currentness and expiry remain verifier checks on the resulting [`HostLicense`].
pub fn complete_host_license_grant(
    licensed_host: &HostContext,
    grant: HostLicenseGrant,
) -> Result<HostLicense, ProviderCredentialError> {
    grant.verify_proofs()?;
    if grant.claims.issuer_host != licensed_host.host_ref() {
        return Err(ProviderCredentialError::IssuerHostMismatch);
    }
    if grant.claims.host_id != licensed_host.host_id() {
        return Err(ProviderCredentialError::AuthorityRejected(
            "HostLicense host_id does not match the licensed Host Context".into(),
        ));
    }
    let input = grant.claims.signing_input()?;
    let issuer_host_proof = licensed_host
        .sign_execution(HOST_LICENSE_ISSUE_PURPOSE, &input)
        .map_err(|error| ProviderCredentialError::SigningFailed(error.to_string()))?;
    let license = HostLicense {
        profile: HOST_LICENSE_PROFILE.into(),
        claims: grant.claims,
        authority_proof: grant.authority_proof,
        issuer_host_proof,
    };
    license.verify_proofs()?;
    Ok(license)
}

fn invalid_field(field: &'static str, reason: impl Into<String>) -> ProviderCredentialError {
    ProviderCredentialError::InvalidField {
        field,
        reason: reason.into(),
    }
}

fn validate_text(field: &'static str, value: &str) -> Result<(), ProviderCredentialError> {
    if value.is_empty() || value.contains(['\r', '\n']) {
        return Err(invalid_field(field, "must be non-empty and single-line"));
    }
    Ok(())
}

fn validate_optional_text(
    field: &'static str,
    value: Option<&str>,
) -> Result<(), ProviderCredentialError> {
    if let Some(value) = value {
        validate_text(field, value)?;
    }
    Ok(())
}

fn validate_host_id(field: &'static str, value: &str) -> Result<(), ProviderCredentialError> {
    crate::host::identity::validate_host_id_shape(value)
        .map_err(|error| invalid_field(field, error.to_string()))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use std::sync::Arc;

    use super::*;
    use crate::host::runtime::test_support::initialize_test_main;
    use crate::host::{
        HOST_PRINCIPAL_BINDING_PROFILE, HostBindingAuthorityProof, HostBindingClaims,
        HostBindingState, PrincipalHostBinding,
    };
    use crate::keyvault_core::{
        KeyAlgorithm, KeyId, KeyNamespace, KeyVault, MemoryKeystore, PublicKey,
        crypto::encode_did_key,
    };
    use crate::provider::authority_delegation::{
        AuthorityDelegationAuthoritySigner, AuthorityDelegationClaims, AuthorityDelegationMode,
        issue_authority_delegation,
    };
    use crate::provider::host_license_issuer_binding::{
        HostLicenseIssuerBindingAuthoritySigner, HostLicenseIssuerBindingClaims,
        issue_host_license_issuer_binding,
    };

    const PARTICIPANT_ID: u32 = 7;

    struct ChainKeySigner {
        vault: Arc<MemoryKeystore>,
        key: KeyId,
        authority: String,
    }

    impl ChainKeySigner {
        async fn new() -> Self {
            let vault = Arc::new(MemoryKeystore::new());
            let key = vault
                .generate(KeyNamespace::ChainAccount, KeyAlgorithm::Sr25519)
                .await
                .unwrap();
            let authority = key
                .0
                .strip_prefix("chain-account/")
                .expect("chain-account key id")
                .to_string();
            Self {
                vault,
                key,
                authority,
            }
        }

        async fn sign(&self, input: &[u8]) -> Result<Vec<u8>, DidSdkError> {
            self.vault
                .sign(&self.key, input)
                .await
                .map(|signature| signature.0)
                .map_err(|error| DidSdkError::SigningFailed(error.to_string()))
        }
    }

    #[async_trait]
    impl HostLicenseIssuerBindingAuthoritySigner for ChainKeySigner {
        fn authority(&self) -> &str {
            &self.authority
        }

        async fn sign_host_license_issuer_binding_claims(
            &self,
            signing_input: &[u8],
        ) -> Result<Vec<u8>, DidSdkError> {
            self.sign(signing_input).await
        }
    }

    #[async_trait]
    impl AuthorityDelegationAuthoritySigner for ChainKeySigner {
        fn issuer(&self) -> &str {
            &self.authority
        }

        async fn sign_authority_delegation_claims(
            &self,
            signing_input: &[u8],
        ) -> Result<Vec<u8>, DidSdkError> {
            self.sign(signing_input).await
        }
    }

    struct LicenseIssuer {
        vault: Arc<MemoryKeystore>,
        key: KeyId,
        issuer_did: String,
    }

    impl LicenseIssuer {
        async fn new() -> Self {
            let vault = Arc::new(MemoryKeystore::new());
            let key = vault
                .generate(KeyNamespace::IssuerDid, KeyAlgorithm::Ed25519)
                .await
                .unwrap();
            let public = match vault.public_key(&key).await.unwrap() {
                PublicKey::Ed25519(bytes) => bytes,
                PublicKey::Sr25519(_) | PublicKey::X25519(_) => panic!("expected ed25519"),
            };
            Self {
                vault,
                key,
                issuer_did: encode_did_key(&public),
            }
        }
    }

    #[async_trait]
    impl HostLicenseIssuerSigner for LicenseIssuer {
        fn issuer_did(&self) -> &str {
            &self.issuer_did
        }

        async fn sign_host_license_claims(
            &self,
            signing_input: &[u8],
        ) -> Result<Vec<u8>, DidSdkError> {
            self.vault
                .sign(&self.key, signing_input)
                .await
                .map(|signature| signature.0)
                .map_err(|error| DidSdkError::SigningFailed(error.to_string()))
        }
    }

    async fn issuer_binding(
        authority_host: &HostContext,
        authority: &ChainKeySigner,
        issuer_did: &str,
        valid_until: Option<u64>,
    ) -> HostLicenseIssuerBinding {
        issue_host_license_issuer_binding(
            authority_host,
            authority,
            HostLicenseIssuerBindingClaims {
                binding_id: "binding-1".into(),
                service_id: "service:test".into(),
                subject_did: issuer_did.into(),
                binding_target: "issuer_did".into(),
                roles: vec!["issuer".into()],
                scope_kind: "system".into(),
                scope_id: "service:test".into(),
                authority_kind: "chain_account".into(),
                authority: authority.authority.clone(),
                issued_at: 1,
                valid_from: 1,
                valid_until,
                epoch: 1,
                issuer_host: authority_host.host_ref(),
            },
        )
        .await
        .unwrap()
    }

    fn license_claims(
        issuer_did: &str,
        host: &HostContext,
        issuer_chain: HostLicenseIssuerChain,
    ) -> HostLicenseClaims {
        HostLicenseClaims {
            issuer: issuer_did.into(),
            subject_host: host.host_id().into(),
            host_id: host.host_id().into(),
            machine_pubkey: "machine-key".into(),
            hostname: "gateway.example.test".into(),
            admin_email: "admin@example.test".into(),
            product_id: "aimail-advanced".into(),
            max_domains: 10,
            max_addresses: 100,
            max_daily_emails: 1_000,
            max_attachments: 10,
            max_attachment_size: 25_000_000,
            max_whitelist_entries: 50,
            max_active_boards: 5,
            archive_retention_days: Some(30),
            expires_at: 1_000,
            hmac_db_context: Some("db-context".into()),
            hmac_code_context: Some("code-context".into()),
            issuer_chain,
            issuer_host: host.host_ref(),
        }
    }

    fn active_participant_binding(host: &HostContext, participant_id: u32) -> PrincipalHostBinding {
        let host_ref = host.host_ref();
        PrincipalHostBinding {
            profile: HOST_PRINCIPAL_BINDING_PROFILE.into(),
            claims: HostBindingClaims {
                issuer: "did:key:z6MkTestAuthority".into(),
                subject_kind: "participant".into(),
                subject_id: participant_id.to_string(),
                host_id: host.host_id().into(),
                role: None,
                scope: None,
                workspace: None,
                valid_from: 1,
                valid_until: None,
                binding_state: HostBindingState::Active,
                initial_host_key_binding_hash: host_ref.host_key_binding_hash.clone(),
                initial_hkb_generation: host_ref.generation,
                issuer_host: host_ref,
            },
            authority_proof: HostBindingAuthorityProof {
                scheme: "test".into(),
                data: serde_json::json!({}),
            },
            issuer_host_proof: host
                .sign_execution("test.host-binding.issuer", b"issuer")
                .unwrap(),
            host_acceptance: host
                .sign_execution("test.host-binding.accept", b"accept")
                .unwrap(),
        }
    }

    #[tokio::test]
    async fn root_signed_issuer_chain_issues_and_verifies() {
        let (runtime, _dir) = initialize_test_main().await;
        let host = runtime.context();
        let root = ChainKeySigner::new().await;
        let issuer = LicenseIssuer::new().await;
        let binding = issuer_binding(&host, &root, &issuer.issuer_did, None).await;
        let claims = license_claims(
            &issuer.issuer_did,
            &host,
            HostLicenseIssuerChain {
                authority_delegation: None,
                issuer_binding: binding,
            },
        );
        let license = issue_host_license(&host, &issuer, claims).await.unwrap();
        license.verify_proofs().unwrap();
        let context = HostLicenseVerificationContext {
            root_ss58: &root.authority,
            now: 100,
            authority_delegation: None,
        };
        license.verify_with_context(&context).unwrap();
        assert!(license.is_active_at(1_000));
        assert!(!license.is_active_at(1_001));

        let wrong_root = HostLicenseVerificationContext {
            root_ss58: "5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty",
            ..context
        };
        assert!(matches!(
            license.verify_with_context(&wrong_root),
            Err(ProviderCredentialError::AuthorityRejected(_))
        ));

        let expired = HostLicenseVerificationContext {
            now: 1_001,
            ..context
        };
        assert!(matches!(
            license.verify_with_context(&expired),
            Err(ProviderCredentialError::AuthorityRejected(_))
        ));
    }

    #[tokio::test]
    async fn grant_is_completed_by_the_licensed_host() {
        let (runtime, _dir) = initialize_test_main().await;
        let host = runtime.context();
        let root = ChainKeySigner::new().await;
        let issuer = LicenseIssuer::new().await;
        let binding = issuer_binding(&host, &root, &issuer.issuer_did, None).await;
        let claims = license_claims(
            &issuer.issuer_did,
            &host,
            HostLicenseIssuerChain {
                authority_delegation: None,
                issuer_binding: binding,
            },
        );

        let grant = author_host_license_grant(&issuer, claims.clone())
            .await
            .unwrap();
        assert_eq!(grant.profile, HOST_LICENSE_GRANT_PROFILE);
        assert!(grant.verify_proofs().is_ok());

        let license = complete_host_license_grant(&host, grant).unwrap();
        assert_eq!(license.profile, HOST_LICENSE_PROFILE);
        assert_eq!(license.claims, claims);
        license.verify_proofs().unwrap();
        license
            .verify_with_context(&HostLicenseVerificationContext {
                root_ss58: &root.authority,
                now: 100,
                authority_delegation: None,
            })
            .unwrap();

        // A Host that is not the named licensee cannot complete the grant.
        let (other_runtime, _other_dir) = initialize_test_main().await;
        let other = other_runtime.context();
        let other_grant = author_host_license_grant(
            &issuer,
            license_claims(
                &issuer.issuer_did,
                &host,
                license.claims.issuer_chain.clone(),
            ),
        )
        .await
        .unwrap();
        assert!(matches!(
            complete_host_license_grant(&other, other_grant),
            Err(ProviderCredentialError::IssuerHostMismatch)
        ));

        // The platform proof binds the complete claims; tampering must be rejected.
        let mut tampered = author_host_license_grant(
            &issuer,
            license_claims(
                &issuer.issuer_did,
                &host,
                license.claims.issuer_chain.clone(),
            ),
        )
        .await
        .unwrap();
        tampered.claims.hostname = "other.example.test".into();
        assert!(matches!(
            tampered.verify_proofs(),
            Err(ProviderCredentialError::AuthorityRejected(_))
        ));
    }

    #[tokio::test]
    async fn issuer_binding_must_be_current_and_match_the_issuer() {
        let (runtime, _dir) = initialize_test_main().await;
        let host = runtime.context();
        let root = ChainKeySigner::new().await;
        let issuer = LicenseIssuer::new().await;

        let expiring_binding = issuer_binding(&host, &root, &issuer.issuer_did, Some(50)).await;
        let license = issue_host_license(
            &host,
            &issuer,
            license_claims(
                &issuer.issuer_did,
                &host,
                HostLicenseIssuerChain {
                    authority_delegation: None,
                    issuer_binding: expiring_binding,
                },
            ),
        )
        .await
        .unwrap();
        assert!(matches!(
            license.verify_with_context(&HostLicenseVerificationContext {
                root_ss58: &root.authority,
                now: 100,
                authority_delegation: None,
            }),
            Err(ProviderCredentialError::AuthorityRejected(_))
        ));

        let mut wrong_subject_claims = license_claims(
            &issuer.issuer_did,
            &host,
            HostLicenseIssuerChain {
                authority_delegation: None,
                issuer_binding: issuer_binding(&host, &root, &issuer.issuer_did, None).await,
            },
        );
        wrong_subject_claims.issuer = "did:key:z6MkNotTheIssuer".into();
        assert!(matches!(
            wrong_subject_claims.validate(),
            Err(ProviderCredentialError::InvalidField { .. })
        ));

        let mut tampered = license.clone();
        tampered.claims.max_domains += 1;
        assert!(matches!(
            tampered.verify_proofs(),
            Err(ProviderCredentialError::AuthorityRejected(_))
        ));
    }

    #[tokio::test]
    async fn delegated_issuer_chain_requires_b_context_and_root_link() {
        let (runtime, _dir) = initialize_test_main().await;
        let host = runtime.context();
        let root = ChainKeySigner::new().await;
        let delegate = ChainKeySigner::new().await;
        let issuer = LicenseIssuer::new().await;
        let delegation = issue_authority_delegation(
            &host,
            &root,
            AuthorityDelegationClaims {
                issuer: root.authority.clone(),
                delegate: delegate.authority.clone(),
                delegate_participant_id: PARTICIPANT_ID,
                delegation_mode: AuthorityDelegationMode::PlatformRecord,
                service_kind: Some("BaseGateway".into()),
                scope_id: Some("service:test".into()),
                delegation_id: None,
                service_id: None,
                valid_from: None,
                valid_until: None,
                epoch: None,
                issuer_host: host.host_ref(),
            },
        )
        .await
        .unwrap();
        let binding = issuer_binding(&host, &delegate, &issuer.issuer_did, None).await;
        let license = issue_host_license(
            &host,
            &issuer,
            license_claims(
                &issuer.issuer_did,
                &host,
                HostLicenseIssuerChain {
                    authority_delegation: Some(delegation),
                    issuer_binding: binding,
                },
            ),
        )
        .await
        .unwrap();
        let active_binding = active_participant_binding(&host, PARTICIPANT_ID);
        let context = HostLicenseVerificationContext {
            root_ss58: &root.authority,
            now: 100,
            authority_delegation: Some(AuthorityDelegationVerificationContext {
                now: 100,
                authority_record_active: true,
                delegate_operator: &delegate.authority,
                active_host_binding: Some(&active_binding.claims),
            }),
        };
        license.verify_with_context(&context).unwrap();

        assert!(matches!(
            license.verify_with_context(&HostLicenseVerificationContext {
                root_ss58: &root.authority,
                now: 100,
                authority_delegation: None,
            }),
            Err(ProviderCredentialError::AuthorityRejected(_))
        ));

        let mut wrong_root = context.clone();
        wrong_root.root_ss58 = "5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty";
        assert!(matches!(
            license.verify_with_context(&wrong_root),
            Err(ProviderCredentialError::AuthorityRejected(_))
        ));

        let mut inactive_record = context.clone();
        inactive_record
            .authority_delegation
            .as_mut()
            .unwrap()
            .authority_record_active = false;
        assert!(matches!(
            license.verify_with_context(&inactive_record),
            Err(ProviderCredentialError::AuthorityRejected(_))
        ));

        let mut wrong_operator = context;
        wrong_operator
            .authority_delegation
            .as_mut()
            .unwrap()
            .delegate_operator = "5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty";
        assert!(matches!(
            license.verify_with_context(&wrong_operator),
            Err(ProviderCredentialError::AuthorityRejected(_))
        ));
    }

    #[tokio::test]
    async fn issuer_chain_linkage_rejects_wrong_binding_authority() {
        let (runtime, _dir) = initialize_test_main().await;
        let host = runtime.context();
        let root = ChainKeySigner::new().await;
        let delegate = ChainKeySigner::new().await;
        let issuer = LicenseIssuer::new().await;
        let delegation = issue_authority_delegation(
            &host,
            &root,
            AuthorityDelegationClaims {
                issuer: root.authority.clone(),
                delegate: delegate.authority.clone(),
                delegate_participant_id: PARTICIPANT_ID,
                delegation_mode: AuthorityDelegationMode::PlatformRecord,
                service_kind: Some("BaseGateway".into()),
                scope_id: Some("service:test".into()),
                delegation_id: None,
                service_id: None,
                valid_from: None,
                valid_until: None,
                epoch: None,
                issuer_host: host.host_ref(),
            },
        )
        .await
        .unwrap();
        let binding = issuer_binding(&host, &root, &issuer.issuer_did, None).await;
        let claims = license_claims(
            &issuer.issuer_did,
            &host,
            HostLicenseIssuerChain {
                authority_delegation: Some(delegation),
                issuer_binding: binding,
            },
        );
        assert!(matches!(
            claims.validate(),
            Err(ProviderCredentialError::InvalidField {
                field: "issuer_chain.authority_delegation.claims.delegate",
                ..
            })
        ));
    }
}
