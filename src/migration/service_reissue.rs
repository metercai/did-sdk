//! Service-side PersonServiceRelationshipVC Host-migration reissue validation.
//!
//! The helper validates an old Service relationship and its `IssuedVc` anchor, the migration
//! grant, the old/new Host evidence and the new Host's PersonIdentityCredential, then produces
//! replacement `PersonServiceRelationshipClaims` for the Service to sign and anchor through the
//! normal issuance path. It does not revoke anchors, sign, issue, call a Service endpoint or
//! decide whether the Service's migration policy requires a fresh user confirmation.

use thiserror::Error;

use super::grant::{MigrationGrantError, PersonHostMigrationGrant};
use crate::anchor_verifier::VerifiedAnchor;
use crate::host::HostRef;
use crate::person::host_binding::{PersonHostBinding, PersonHostBindingError};
use crate::person::identity::PersonIdentityCredential;
use crate::person::relationship::{
    PersonServiceRelationshipClaims, PersonServiceRelationshipError, PersonServiceRelationshipVc,
    PersonServiceRelationshipVerificationError,
};
use crate::person::verify::{PersonIdentityVerificationError, PersonIdentityVerificationInput};
use crate::person::{PersonId, PersonProviderIdentity, PersonProviderPolicy};
use crate::provider::service_identity_binding::ServiceIdentityBinding;
use crate::{DidSdk, ProviderCredentialError};

/// Inputs for validating one Service-side PersonServiceRelationshipVC migration reissue.
pub struct PersonServiceRelationshipReissueInput<'a> {
    /// Signed, time-bounded migration grant.
    pub grant: &'a PersonHostMigrationGrant,
    /// Old Service-issued PersonServiceRelationshipVC.
    pub old_relationship: &'a PersonServiceRelationshipVc,
    /// Proof-verified old relationship `IssuedVc` anchor from
    /// [`AnchorVerifier`](crate::AnchorVerifier).
    pub old_anchor: &'a VerifiedAnchor,
    /// Old PersonHostBinding used to check old Host applicability and the grant's old Host
    /// HostKeyBinding hash.
    pub old_host_binding: &'a PersonHostBinding,
    /// Optional old PersonIdentityCredential, when available.
    ///
    /// It is cross-checked against the old relationship/grant person, host and Person authority
    /// and supplies the Provider-bound `recovery_authority` claim needed for a
    /// recovery-authority-signed grant. Its own anchor chain must be verified separately by
    /// the caller (for example with [`DidSdk::verify_person_identity_chain`]).
    pub old_person_credential: Option<&'a PersonIdentityCredential>,
    /// New Host's PersonIdentityCredential bound to the same Person.
    pub new_person_credential: &'a PersonIdentityCredential,
    /// Proof-verified new credential `IssuedVc` anchor.
    pub new_person_anchor: &'a VerifiedAnchor,
    /// New Host's PersonHostBinding.
    pub new_host_binding: &'a PersonHostBinding,
    /// Caller-resolved Provider identity for the new PersonIdentityCredential.
    pub new_provider: &'a PersonProviderIdentity,
    /// Provider trust policy that must accept the new credential's Provider and assurance.
    pub new_provider_policy: &'a PersonProviderPolicy,
    /// The Service's current active ServiceID (must equal the old relationship service_id).
    pub service_id: &'a str,
    /// Optional already-issued ServiceIdentityBinding for the current ServiceID.
    ///
    /// When supplied, its proofs, service_id and `now` activity are checked. Authority role and
    /// registry policy remain caller checks.
    pub service_identity: Option<&'a ServiceIdentityBinding>,
    /// Unix seconds used for grant, anchor, HostBinding and credential currentness.
    pub now: u64,
    /// Caller-supplied replay record: the `new_host_binding_digest` previously stored for this
    /// Service + migration_id, if any.
    pub recorded_new_host_binding_digest: Option<&'a str>,
    /// Optional Provider/Service migration-policy upper bound for `valid_until`.
    pub valid_until_cap: Option<u64>,
    /// Optional replacement request_id for the reissued relationship (defaults to old).
    pub new_request_id: Option<&'a str>,
    /// Optional replacement confirmation_hash for the reissued relationship (defaults to old).
    pub new_confirmation_hash: Option<&'a str>,
}

/// Typed claims/plan produced for a fresh Service relationship migration reissue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonServiceRelationshipReissuePlan {
    /// Replacement claims to pass to
    /// [`DidSdk::issue_person_service_relationship_vc`] after the Service policy allows it.
    pub claims: PersonServiceRelationshipClaims,
    /// Persistent Person identifier.
    pub person_id: PersonId,
    /// ServiceID of the relationship.
    pub service_id: String,
    /// Migration id bound by the grant.
    pub migration_id: String,
    /// Old relationship top-level IssuedVc anchor id (history after reissue).
    pub old_anchor_id: String,
    /// Old relationship credential content hash (`vc_hash`).
    pub old_vc_hash: String,
    /// Replay digest `migration_id -> new Host` to record in the Service transaction.
    pub new_host_binding_digest: String,
}

/// Result of validating a Service relationship migration reissue request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PersonServiceRelationshipReissueDecision {
    /// Fresh migration: the Service may revoke/history the old anchor and issue `plan.claims`.
    Issue(Box<PersonServiceRelationshipReissuePlan>),
    /// Same migration_id and same new-Host target was already recorded by the caller. Do not
    /// issue another relationship credential.
    AlreadyIssued {
        /// Migration id from the caller's replay record.
        migration_id: String,
        /// The recorded `new_host_binding_digest`, equal to the grant's target digest.
        new_host_binding_digest: String,
    },
}

impl PersonServiceRelationshipReissueDecision {
    /// The fresh reissue plan, if this is [`Self::Issue`].
    #[must_use]
    pub fn plan(&self) -> Option<&PersonServiceRelationshipReissuePlan> {
        match self {
            Self::Issue(plan) => Some(plan.as_ref()),
            Self::AlreadyIssued { .. } => None,
        }
    }
}

/// Service relationship reissue validation failure.
#[derive(Debug, Error)]
pub enum PersonServiceRelationshipReissueError {
    /// Old relationship VC/anchor/claim validity verification failed.
    #[error(transparent)]
    RelationshipVerification(#[from] PersonServiceRelationshipVerificationError),
    /// New PersonIdentityCredential chain verification failed.
    #[error(transparent)]
    PersonIdentityVerification(#[from] PersonIdentityVerificationError),
    /// Migration grant structure/signature/recovery-claim/expiry failed.
    #[error(transparent)]
    Grant(#[from] MigrationGrantError),
    /// Old or new PersonHostBinding proof/activity validation failed.
    #[error(transparent)]
    HostBinding(#[from] PersonHostBindingError),
    /// Supplied ServiceIdentityBinding proof verification failed.
    #[error(transparent)]
    ServiceIdentity(#[from] ProviderCredentialError),
    /// Replacement relationship claims failed shape/scope validation.
    #[error(transparent)]
    Claims(#[from] PersonServiceRelationshipError),
    /// Old relationship person_id differs from the grant.
    #[error(
        "migration grant person_id {grant} does not match old relationship person_id {relationship}"
    )]
    PersonMismatch {
        /// Grant person_id.
        grant: String,
        /// Old relationship person_id.
        relationship: String,
    },
    /// Old relationship service_id differs from the Service's current ServiceID.
    #[error(
        "old relationship service_id {relationship} does not match current ServiceID {service}"
    )]
    ServiceMismatch {
        /// Current ServiceID.
        service: String,
        /// Old relationship service_id.
        relationship: String,
    },
    /// The optional ServiceIdentityBinding is not usable for this ServiceID/time.
    #[error("invalid ServiceIdentityBinding for this reissue: {0}")]
    InvalidServiceIdentity(String),
    /// A grant old_host field differs from the old relationship/host binding.
    #[error(
        "migration grant old_host.{field} does not match the old relationship/host binding (grant {expected}, old {actual})"
    )]
    OldHostMismatch {
        /// Field name.
        field: &'static str,
        /// Value in the grant.
        expected: String,
        /// Value from the old relationship or old host binding.
        actual: String,
    },
    /// A supplied old PersonIdentityCredential disagrees with the old relationship/grant.
    #[error("old PersonIdentityCredential does not match the old relationship/grant: {0}")]
    OldPersonCredentialMismatch(String),
    /// New credential claims disagree with the grant's new Host target.
    #[error(
        "new PersonIdentityCredential.{field} does not match the grant new_host (expected {expected}, actual {actual})"
    )]
    NewCredentialMismatch {
        /// Field name.
        field: &'static str,
        /// Expected value from the grant.
        expected: String,
        /// Actual credential claim value.
        actual: String,
    },
    /// A new Host field equals the old value.
    #[error("migration grant new_host.{field} must differ from the old value")]
    NewHostNotDistinct {
        /// Field name.
        field: &'static str,
    },
    /// The grant carries a recovery-authority signature but no matching recovery_authority
    /// claim was supplied by the old PersonIdentityCredential.
    #[error(
        "migration grant recovery signature requires an old PersonIdentityCredential with a matching recovery_authority claim"
    )]
    RecoveryAuthorityClaimMissing,
    /// A caller-supplied replay digest already binds migration_id to another new Host.
    #[error(
        "migration_id was already recorded for a different new-host binding (recorded {recorded}, expected {expected})"
    )]
    ReplayConflict {
        /// Digest recorded by the caller for this migration_id.
        recorded: String,
        /// Digest required by this grant.
        expected: String,
    },
    /// The effective replacement valid_until is not in the future.
    #[error("invalid reissue valid_until cap: {0}")]
    InvalidValidUntilCap(String),
}

impl DidSdk {
    /// Validates a Service-side PersonServiceRelationshipVC migration reissue and produces
    /// replacement claims for normal Service signing/anchoring without any side effect.
    ///
    /// The helper checks the old relationship VC and `IssuedVc` anchor via
    /// [`DidSdk::verify_person_service_relationship`], matches `grant.person_id` and
    /// `old_host.host_id` to the relationship, checks old Host applicability against the old
    /// PersonHostBinding and grant HostKeyBinding hash, verifies grant signatures/expiry at
    /// `now` (using the old credential's recovery_authority claim when the grant is
    /// recovery-signed), and calls [`DidSdk::verify_person_identity_chain`] for the new
    /// PersonIdentityCredential, its anchor, Provider policy and new PersonHostBinding.
    ///
    /// The returned claims preserve the old ServiceID, Person, relationship label, scope,
    /// address, `request_id`/`confirmation_hash`/`confirmed_at` by default, change `host_id` to
    /// the grant's new Host, allow optional request/confirmation overrides, and set
    /// `valid_until` to the earlier of the old remaining lifetime and `valid_until_cap`.
    /// A caller-supplied replay digest returns [`PersonServiceRelationshipReissueDecision::AlreadyIssued`]
    /// for the same target or [`PersonServiceRelationshipReissueError::ReplayConflict`] for another.
    ///
    /// The Service still owns: its migration/issuance policy (including `needs_user` fallback and
    /// `IssuanceReason::HostMigrationReissue`), revocation of old relationship anchors, signing,
    /// new anchor creation, transaction/idempotency persistence, Service Identity authority
    /// role/registry currentness, and new Host IdentityAnchor currentness.
    pub async fn evaluate_person_service_relationship_reissue(
        &self,
        input: &PersonServiceRelationshipReissueInput<'_>,
    ) -> Result<PersonServiceRelationshipReissueDecision, PersonServiceRelationshipReissueError>
    {
        let grant = input.grant;
        let old_relationship = input.old_relationship;
        let old_claims = old_relationship.claims();
        grant.validate_structure()?;
        let new_host_binding_digest = grant.new_host_binding_digest()?;

        if old_claims.service_id != input.service_id {
            return Err(PersonServiceRelationshipReissueError::ServiceMismatch {
                service: input.service_id.to_string(),
                relationship: old_claims.service_id.clone(),
            });
        }
        if let Some(service_identity) = input.service_identity {
            service_identity.verify_proofs()?;
            if service_identity.claims.service_id != input.service_id
                || !service_identity.is_active_at(input.now)
            {
                return Err(PersonServiceRelationshipReissueError::InvalidServiceIdentity(
                    "ServiceIdentityBinding service_id/active window does not cover this reissue"
                        .into(),
                ));
            }
        }
        if grant.person_id != old_claims.person_id {
            return Err(PersonServiceRelationshipReissueError::PersonMismatch {
                grant: grant.person_id.to_string(),
                relationship: old_claims.person_id.to_string(),
            });
        }
        if grant.old_host.host_id != old_claims.host_id {
            return Err(PersonServiceRelationshipReissueError::OldHostMismatch {
                field: "host_id",
                expected: grant.old_host.host_id.clone(),
                actual: old_claims.host_id.clone(),
            });
        }
        compare_old_host(
            "host_id",
            &grant.old_host.host_id,
            input.old_host_binding.host_id(),
        )?;
        compare_old_host(
            "person_authority",
            &grant.old_host.person_authority,
            input.old_host_binding.person_authority(),
        )?;
        compare_old_host(
            "host_key_binding_hash",
            &grant.old_host.host_key_binding_hash,
            input.old_host_binding.host_key_binding_hash(),
        )?;
        if input.old_host_binding.person_id() != old_claims.person_id.as_str() {
            return Err(PersonServiceRelationshipReissueError::OldHostMismatch {
                field: "person_id",
                expected: old_claims.person_id.to_string(),
                actual: input.old_host_binding.person_id().to_string(),
            });
        }
        if let Some(old_person_credential) = input.old_person_credential {
            let old_person = old_person_credential.claims();
            if old_person.person_id != old_claims.person_id
                || old_person.host_id != old_claims.host_id
                || old_person.person_authority != grant.old_host.person_authority
            {
                return Err(
                    PersonServiceRelationshipReissueError::OldPersonCredentialMismatch(
                        "person_id/host_id/person_authority do not match old relationship/grant"
                            .into(),
                    ),
                );
            }
        }

        let recovery_authority = if grant.signatures.recovery_authority.is_some() {
            Some(
                input
                    .old_person_credential
                    .and_then(|credential| credential.claims().recovery_authority.as_deref())
                    .ok_or(PersonServiceRelationshipReissueError::RecoveryAuthorityClaimMissing)?,
            )
        } else {
            None
        };
        grant.verify_active(input.now, recovery_authority)?;

        if let Some(recorded) = input.recorded_new_host_binding_digest {
            if recorded == new_host_binding_digest {
                return Ok(PersonServiceRelationshipReissueDecision::AlreadyIssued {
                    migration_id: grant.migration_id.clone(),
                    new_host_binding_digest,
                });
            }
            return Err(PersonServiceRelationshipReissueError::ReplayConflict {
                recorded: recorded.to_string(),
                expected: new_host_binding_digest,
            });
        }

        input.old_host_binding.verify_active(input.now).await?;
        let verified_old = self
            .verify_person_service_relationship(old_relationship, input.old_anchor, input.now)
            .await?;

        let new_host_ref = HostRef {
            host_id: grant.new_host.host_id.clone(),
            host_key_binding_hash: grant.new_host.host_key_binding_hash.clone(),
        };
        let _verified_new = self
            .verify_person_identity_chain(&PersonIdentityVerificationInput {
                credential: input.new_person_credential,
                anchor: input.new_person_anchor,
                provider: input.new_provider,
                policy: input.new_provider_policy,
                host_binding: input.new_host_binding,
                expected_host: Some(&new_host_ref),
                now: input.now,
            })
            .await?;
        let new_person = input.new_person_credential.claims();
        if new_person.person_id != grant.person_id {
            return Err(
                PersonServiceRelationshipReissueError::NewCredentialMismatch {
                    field: "person_id",
                    expected: grant.person_id.to_string(),
                    actual: new_person.person_id.to_string(),
                },
            );
        }
        if new_person.host_id != grant.new_host.host_id {
            return Err(
                PersonServiceRelationshipReissueError::NewCredentialMismatch {
                    field: "host_id",
                    expected: grant.new_host.host_id.clone(),
                    actual: new_person.host_id.clone(),
                },
            );
        }
        if new_person.person_authority != grant.new_host.person_authority {
            return Err(
                PersonServiceRelationshipReissueError::NewCredentialMismatch {
                    field: "person_authority",
                    expected: grant.new_host.person_authority.clone(),
                    actual: new_person.person_authority.clone(),
                },
            );
        }
        if new_person.host_id == old_claims.host_id {
            return Err(PersonServiceRelationshipReissueError::NewHostNotDistinct {
                field: "host_id",
            });
        }
        if new_person.person_authority == grant.old_host.person_authority {
            return Err(PersonServiceRelationshipReissueError::NewHostNotDistinct {
                field: "person_authority",
            });
        }

        let valid_until = match input.valid_until_cap {
            Some(cap) if cap < old_claims.valid_until => cap,
            _ => old_claims.valid_until,
        };
        if valid_until <= input.now {
            return Err(PersonServiceRelationshipReissueError::InvalidValidUntilCap(
                "effective valid_until must be after now".into(),
            ));
        }
        let mut claims = old_claims.clone();
        claims.host_id = grant.new_host.host_id.clone();
        if let Some(new_request_id) = input.new_request_id {
            claims.request_id = new_request_id.to_string();
        }
        if let Some(new_confirmation_hash) = input.new_confirmation_hash {
            claims.confirmation_hash = new_confirmation_hash.to_string();
        }
        claims.valid_until = valid_until;
        // The grant-based migration path is not a RecoveryTransition reissue; it must not carry
        // or copy recovery binding claims it did not validate against a receipt.
        claims.person_authority = None;
        claims.recovery_authority = None;
        claims.recovery_transition_digest = None;
        claims.validate()?;

        let plan = PersonServiceRelationshipReissuePlan {
            claims,
            person_id: old_claims.person_id.clone(),
            service_id: input.service_id.to_string(),
            migration_id: grant.migration_id.clone(),
            old_anchor_id: verified_old.anchor_id.clone(),
            old_vc_hash: verified_old.vc_hash.clone(),
            new_host_binding_digest,
        };
        Ok(PersonServiceRelationshipReissueDecision::Issue(Box::new(
            plan,
        )))
    }
}

fn compare_old_host(
    field: &'static str,
    grant_value: &str,
    old_value: &str,
) -> Result<(), PersonServiceRelationshipReissueError> {
    if grant_value != old_value {
        return Err(PersonServiceRelationshipReissueError::OldHostMismatch {
            field,
            expected: grant_value.to_string(),
            actual: old_value.to_string(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::expect_used,
        clippy::field_reassign_with_default,
        clippy::unwrap_used
    )]

    use std::sync::Arc;
    use std::time::{SystemTime, UNIX_EPOCH};

    use async_trait::async_trait;
    use secrecy::SecretString;
    use serde_json::json;

    use super::*;
    use crate::anchor_verifier::{
        AnchorEvidence, AnchorProofRoots, AnchorVerifier, Expectation, IssuedVcClaimVerifier,
    };
    use crate::host::runtime::test_support::initialize_test_main;
    use crate::host::{HostBindingAuthoritySigner, HostRuntime};
    use crate::keyvault_core::MemoryKeystore;
    use crate::keyvault_core::crypto::ed25519::sign_with_seed;
    use crate::migration::grant::{
        MigrationGrantAction, MigrationGrantError, MigrationGrantSignerRole, MigrationNewHost,
        MigrationOldHost,
    };
    use crate::person::{
        Person, PersonAssurance, PersonIdentityCredentialIssueRequest, PersonProviderIdentity,
        PersonProviderPolicy, PersonRelationshipScope, PersonServiceRelationshipClaims,
        issue_person_host_binding,
    };
    use crate::server_request::AutoConfirmHandler;
    use crate::{
        AnchorClaimContext, AnchorProof, AnchorRecord, AnchorType, AnchorVerificationError,
        CredentialAnchorProvider, CredentialIssuer, DidSdk, DidSdkConfig, DidSdkError, Signature,
        SigningContext, VerifiableCredential, anchor_payload_hash, anchor_proof_v1_signing_input,
        build_did_sdk_with_vault,
    };

    const ANCHOR_SEED: [u8; 32] = [0x71; 32];
    const ANCHOR_NONCE: &str = "service-reissue-anchor-test-nonce";
    const ANCHOR_ATTESTED_AT: u64 = 1_700_000_000;
    const OLD_CREDENTIAL_ANCHOR_ID: &str = "anchor:service-old-identity";
    const NEW_CREDENTIAL_ANCHOR_ID: &str = "anchor:service-new-identity";
    const OLD_RELATIONSHIP_ANCHOR_ID: &str = "anchor:service-old-relationship";
    const OLD_EXPIRATION: &str = "2099-01-01T00:00:00Z";
    const OLD_REQUEST_ID: &str = "request-old-1";
    const OLD_CONFIRMATION_HASH: &str = "confirmation-old-1";
    const OLD_ADDRESS: &str = "alice@example.com";

    fn unix_now() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    struct LocalIssuer {
        sdk: Arc<DidSdk>,
        did: String,
    }

    #[async_trait]
    impl CredentialIssuer for LocalIssuer {
        fn issuer_did(&self) -> &str {
            &self.did
        }

        async fn sign_credential(&self, signing_input: &[u8]) -> Result<Signature, DidSdkError> {
            self.sdk
                .sign_with_did(
                    &self.did,
                    signing_input,
                    SigningContext {
                        purpose: "credential-issue".into(),
                        payload_summary: "sign service reissue test credential".into(),
                        requestor: None,
                    },
                )
                .await
        }
    }

    struct SeedAuthoritySigner {
        did: String,
        seed: [u8; 32],
    }

    #[async_trait]
    impl HostBindingAuthoritySigner for SeedAuthoritySigner {
        fn issuer_did(&self) -> &str {
            &self.did
        }

        async fn sign_host_binding_claims(
            &self,
            claims_input: &[u8],
        ) -> Result<Vec<u8>, DidSdkError> {
            Ok(sign_with_seed(&self.seed, claims_input))
        }
    }

    struct FixedAnchorProvider {
        anchor_id: String,
    }

    #[async_trait]
    impl CredentialAnchorProvider for FixedAnchorProvider {
        fn anchor_intent(&self) -> crate::AnchorIntent {
            crate::AnchorIntent {
                anchor_type: json!({"kind": "IssuedVc"}),
                valid_until: 0,
                subject: None,
                public_payload: None,
                service_id: None,
                idempotency_key: Some("service-reissue-anchor-test".into()),
            }
        }

        async fn create_anchor(
            &self,
            _intent: &crate::AnchorIntent,
            _payload_hash: &str,
        ) -> Result<String, DidSdkError> {
            Ok(self.anchor_id.clone())
        }
    }

    fn test_sdk() -> (Arc<DidSdk>, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let mut config = DidSdkConfig::default();
        config.store_root = dir.path().join("store");
        config.key_vault_scheme = "memory-keystore".into();
        config.resolved_password = Some(SecretString::from("test".to_string()));
        let sdk = build_did_sdk_with_vault(&config, Arc::new(MemoryKeystore::new())).unwrap();
        sdk.set_request_handler(Arc::new(AutoConfirmHandler));
        (sdk, dir)
    }

    fn anchor_roots() -> AnchorProofRoots {
        AnchorProofRoots::from_dids([crate::host::host_id_from_key_seed(&ANCHOR_SEED)]).unwrap()
    }

    fn anchor_record_for(vc: &VerifiableCredential, valid_until: u64) -> AnchorRecord {
        AnchorRecord {
            anchor_id: vc.anchor_id.clone().expect("anchored credential"),
            anchor_type: AnchorType::IssuedVc,
            submitter_id: 1,
            issuer_did: vc.issuer.clone(),
            delegated_by_did: None,
            payload_hash: anchor_payload_hash(vc).unwrap(),
            revoked: false,
            created_at: 1,
            valid_until,
            subject: None,
            public_payload: None,
            service_id: None,
            profile: None,
            issuer_host: None,
            issuer_host_proof: None,
            subject_host: None,
        }
    }

    fn anchor_evidence(record: &AnchorRecord) -> AnchorEvidence {
        let anchor_json = serde_json::to_string(record).unwrap();
        let signing_input =
            anchor_proof_v1_signing_input(ANCHOR_NONCE, ANCHOR_ATTESTED_AT, &anchor_json);
        AnchorEvidence {
            anchor_json,
            proof: AnchorProof {
                version: 1,
                nonce: ANCHOR_NONCE.into(),
                attested_at: ANCHOR_ATTESTED_AT,
                signer: crate::host::host_id_from_key_seed(&ANCHOR_SEED),
                signature: hex::encode(sign_with_seed(&ANCHOR_SEED, &signing_input)),
            },
        }
    }

    fn verify_anchor(
        vc: &VerifiableCredential,
        record: &AnchorRecord,
        now: u64,
    ) -> Result<VerifiedAnchor, crate::AnchorError> {
        let mut verifier = AnchorVerifier::new(anchor_roots());
        verifier
            .register_claim_verifier(Box::new(IssuedVcClaimVerifier))
            .unwrap();
        verifier.verify(
            &anchor_evidence(record),
            &Expectation::new(record.anchor_id.clone(), ANCHOR_NONCE),
            &AnchorClaimContext::IssuedVc { vc },
            now,
        )
    }

    struct Fixture {
        sdk: Arc<DidSdk>,
        _sdk_dir: tempfile::TempDir,
        _old_runtime: HostRuntime,
        _old_host_dir: tempfile::TempDir,
        _new_runtime: HostRuntime,
        _new_host_dir: tempfile::TempDir,
        recovery_seed: [u8; 32],
        recovery_did: String,
        service_id: String,
        person: Person,
        old_credential: PersonIdentityCredential,
        old_host_binding: PersonHostBinding,
        old_relationship: PersonServiceRelationshipVc,
        old_relationship_anchor: VerifiedAnchor,
        new_credential: PersonIdentityCredential,
        new_credential_anchor: VerifiedAnchor,
        new_host_binding: PersonHostBinding,
        provider: PersonProviderIdentity,
        policy: PersonProviderPolicy,
        grant: PersonHostMigrationGrant,
        now: u64,
        old_valid_until: u64,
    }

    async fn fixture() -> Fixture {
        let (sdk, sdk_dir) = test_sdk();
        let provider_did = sdk.generate_did_key().await.unwrap();
        let service_id = sdk.generate_did_key().await.unwrap();
        let (old_runtime, old_host_dir) = initialize_test_main().await;
        let old_host = old_runtime.context();
        let (new_runtime, new_host_dir) = initialize_test_main().await;
        let new_host = new_runtime.context();
        let now = unix_now();
        let old_authority_seed = [0x41; 32];
        let old_authority_did = crate::host::host_id_from_key_seed(&old_authority_seed);
        let new_authority_seed = [0x42; 32];
        let new_authority_did = crate::host::host_id_from_key_seed(&new_authority_seed);
        let recovery_seed = [0x43; 32];
        let recovery_did = crate::host::host_id_from_key_seed(&recovery_seed);
        let person = Person::with_new_id(&old_authority_did).unwrap();
        let new_person = Person::new(person.person_id.clone(), new_authority_did.clone()).unwrap();
        let old_valid_until = now + 1800;

        let old_authority = SeedAuthoritySigner {
            did: old_authority_did.clone(),
            seed: old_authority_seed,
        };
        let old_host_binding = issue_person_host_binding(
            &old_host,
            &old_authority,
            &person,
            now.saturating_sub(60),
            Some(now + 3600),
        )
        .await
        .unwrap();

        let mut old_request = PersonIdentityCredentialIssueRequest::new(
            &person,
            old_host.host_id(),
            PersonAssurance::phase1_simple(),
            Some("Alice".into()),
        );
        old_request.recovery_authority = Some(recovery_did.clone());
        old_request.expiration_date = Some(OLD_EXPIRATION.into());
        let old_credential = sdk
            .issue_person_identity_credential(
                Arc::new(LocalIssuer {
                    sdk: sdk.clone(),
                    did: provider_did.clone(),
                }),
                old_request,
                Arc::new(FixedAnchorProvider {
                    anchor_id: OLD_CREDENTIAL_ANCHOR_ID.into(),
                }),
            )
            .await
            .unwrap();

        let old_claims = PersonServiceRelationshipClaims {
            service_id: service_id.clone(),
            person_id: person.person_id.clone(),
            relationship: "member".into(),
            scope: PersonRelationshipScope::Address,
            request_id: OLD_REQUEST_ID.into(),
            confirmation_hash: OLD_CONFIRMATION_HASH.into(),
            host_id: old_host.host_id().to_string(),
            confirmed_at: now.saturating_sub(100),
            valid_until: old_valid_until,
            address: Some(OLD_ADDRESS.into()),
            person_authority: None,
            recovery_authority: None,
            recovery_transition_digest: None,
        };
        let old_relationship = sdk
            .issue_person_service_relationship_vc(
                Arc::new(LocalIssuer {
                    sdk: sdk.clone(),
                    did: service_id.clone(),
                }),
                old_claims,
                Arc::new(FixedAnchorProvider {
                    anchor_id: OLD_RELATIONSHIP_ANCHOR_ID.into(),
                }),
            )
            .await
            .unwrap();
        let old_relationship_anchor = verify_anchor(
            old_relationship.credential(),
            &anchor_record_for(old_relationship.credential(), now + 60),
            now,
        )
        .unwrap();

        let mut new_request = PersonIdentityCredentialIssueRequest::new(
            &new_person,
            new_host.host_id(),
            PersonAssurance::phase1_simple(),
            Some("Alice".into()),
        );
        new_request.person_authority = new_authority_did.clone();
        new_request.recovery_authority = Some(recovery_did.clone());
        new_request.expiration_date = Some(OLD_EXPIRATION.into());
        let new_credential = sdk
            .issue_person_identity_credential(
                Arc::new(LocalIssuer {
                    sdk: sdk.clone(),
                    did: provider_did.clone(),
                }),
                new_request,
                Arc::new(FixedAnchorProvider {
                    anchor_id: NEW_CREDENTIAL_ANCHOR_ID.into(),
                }),
            )
            .await
            .unwrap();
        let new_credential_anchor = verify_anchor(
            new_credential.credential(),
            &anchor_record_for(new_credential.credential(), 0),
            now,
        )
        .unwrap();
        let new_authority = SeedAuthoritySigner {
            did: new_authority_did.clone(),
            seed: new_authority_seed,
        };
        let new_host_binding = issue_person_host_binding(
            &new_host,
            &new_authority,
            &new_person,
            now.saturating_sub(60),
            Some(now + 3600),
        )
        .await
        .unwrap();

        let provider = PersonProviderIdentity::new(
            "simple-provider",
            provider_did,
            PersonAssurance::phase1_simple(),
        )
        .unwrap();
        let policy =
            PersonProviderPolicy::new(["simple-provider"], PersonAssurance::phase1_simple())
                .unwrap();
        let old_host_record = MigrationOldHost {
            host_id: old_host.host_id().to_string(),
            host_key_binding_hash: old_host_binding.host_key_binding_hash().to_string(),
            person_authority: old_authority_did.clone(),
            credential_anchor_refs: vec![old_credential.anchor_id().to_string()],
        };
        let new_host_record = MigrationNewHost {
            host_id: new_host.host_id().to_string(),
            host_key_binding_hash: new_host_binding.host_key_binding_hash().to_string(),
            person_authority: new_authority_did,
            host_identity_anchor_id: "anchor:new-host-hia".into(),
        };
        let mut grant = PersonHostMigrationGrant::new(
            "migration-service-1",
            person.person_id.clone(),
            old_host_record,
            new_host_record,
            "challenge-one-time",
            now.saturating_sub(10),
            now + 3600,
            MigrationGrantAction::all(),
        )
        .unwrap();
        let signing_input = grant.signing_input().unwrap();
        grant
            .set_signature(
                MigrationGrantSignerRole::OldPersonAuthority,
                &sign_with_seed(&old_authority_seed, &signing_input),
            )
            .unwrap();
        grant
            .set_signature(
                MigrationGrantSignerRole::OldHostKey,
                &old_host.sign_current(&signing_input).unwrap(),
            )
            .unwrap();
        grant
            .set_signature(
                MigrationGrantSignerRole::NewHostKey,
                &new_host.sign_current(&signing_input).unwrap(),
            )
            .unwrap();
        Fixture {
            sdk,
            _sdk_dir: sdk_dir,
            _old_runtime: old_runtime,
            _old_host_dir: old_host_dir,
            _new_runtime: new_runtime,
            _new_host_dir: new_host_dir,
            recovery_seed,
            recovery_did,
            service_id,
            person,
            old_credential,
            old_host_binding,
            old_relationship,
            old_relationship_anchor,
            new_credential,
            new_credential_anchor,
            new_host_binding,
            provider,
            policy,
            grant,
            now,
            old_valid_until,
        }
    }

    fn service_reissue_input<'a>(
        fixture: &'a Fixture,
        grant: &'a PersonHostMigrationGrant,
    ) -> PersonServiceRelationshipReissueInput<'a> {
        PersonServiceRelationshipReissueInput {
            grant,
            old_relationship: &fixture.old_relationship,
            old_anchor: &fixture.old_relationship_anchor,
            old_host_binding: &fixture.old_host_binding,
            old_person_credential: Some(&fixture.old_credential),
            new_person_credential: &fixture.new_credential,
            new_person_anchor: &fixture.new_credential_anchor,
            new_host_binding: &fixture.new_host_binding,
            new_provider: &fixture.provider,
            new_provider_policy: &fixture.policy,
            service_id: &fixture.service_id,
            service_identity: None,
            now: fixture.now,
            recorded_new_host_binding_digest: None,
            valid_until_cap: None,
            new_request_id: None,
            new_confirmation_hash: None,
        }
    }

    fn recovery_signed_grant(fixture: &Fixture) -> PersonHostMigrationGrant {
        let mut grant = fixture.grant.clone();
        let signing_input = grant.signing_input().unwrap();
        grant.signatures.old_person_authority = None;
        grant
            .set_signature(
                MigrationGrantSignerRole::RecoveryAuthority,
                &sign_with_seed(&fixture.recovery_seed, &signing_input),
            )
            .unwrap();
        grant
    }

    #[tokio::test]
    async fn service_reissue_success_preserves_relationship_and_caps_lifetime() {
        let fixture = fixture().await;
        let decision = fixture
            .sdk
            .evaluate_person_service_relationship_reissue(&service_reissue_input(
                &fixture,
                &fixture.grant,
            ))
            .await
            .unwrap();
        let plan = decision.plan().expect("fresh relationship plan");
        let old_claims = fixture.old_relationship.claims();
        assert_eq!(plan.claims.service_id, fixture.service_id);
        assert_eq!(plan.claims.person_id, fixture.person.person_id);
        assert_eq!(plan.claims.relationship, old_claims.relationship);
        assert_eq!(plan.claims.scope, old_claims.scope);
        assert_eq!(plan.claims.address, old_claims.address);
        assert_eq!(plan.claims.request_id, OLD_REQUEST_ID);
        assert_eq!(plan.claims.confirmation_hash, OLD_CONFIRMATION_HASH);
        assert_eq!(plan.claims.confirmed_at, old_claims.confirmed_at);
        assert_eq!(plan.claims.host_id, fixture.grant.new_host.host_id);
        assert_eq!(plan.claims.valid_until, fixture.old_valid_until);
        assert_eq!(plan.person_id, fixture.person.person_id);
        assert_eq!(plan.service_id, fixture.service_id);
        assert_eq!(plan.migration_id, "migration-service-1");
        assert_eq!(plan.old_anchor_id, OLD_RELATIONSHIP_ANCHOR_ID);
        assert_eq!(
            plan.old_vc_hash,
            crate::vc_hash(fixture.old_relationship.credential()).unwrap()
        );
        assert_eq!(
            plan.new_host_binding_digest,
            fixture.grant.new_host_binding_digest().unwrap()
        );
        plan.claims.validate().unwrap();

        let cap = fixture.now + 300;
        let mut capped_input = service_reissue_input(&fixture, &fixture.grant);
        capped_input.valid_until_cap = Some(cap);
        let capped = fixture
            .sdk
            .evaluate_person_service_relationship_reissue(&capped_input)
            .await
            .unwrap();
        let capped_claims = &capped.plan().unwrap().claims;
        assert_eq!(capped_claims.valid_until, cap);
        assert_eq!(capped_claims.host_id, fixture.grant.new_host.host_id);
        assert_eq!(capped_claims.address.as_deref(), Some(OLD_ADDRESS));
        assert_eq!(capped_claims.request_id, OLD_REQUEST_ID);

        let mut overridden = service_reissue_input(&fixture, &fixture.grant);
        overridden.new_request_id = Some("request-new-1");
        overridden.new_confirmation_hash = Some("confirmation-new-1");
        let overridden = fixture
            .sdk
            .evaluate_person_service_relationship_reissue(&overridden)
            .await
            .unwrap();
        let overridden_plan = overridden.plan().unwrap();
        assert_eq!(overridden_plan.claims.request_id, "request-new-1");
        assert_eq!(
            overridden_plan.claims.confirmation_hash,
            "confirmation-new-1"
        );
        assert_eq!(overridden_plan.claims.confirmed_at, old_claims.confirmed_at);
        assert_eq!(overridden_plan.claims.address.as_deref(), Some(OLD_ADDRESS));

        let mut invalid_cap = service_reissue_input(&fixture, &fixture.grant);
        invalid_cap.valid_until_cap = Some(fixture.now);
        assert!(matches!(
            fixture
                .sdk
                .evaluate_person_service_relationship_reissue(&invalid_cap)
                .await,
            Err(PersonServiceRelationshipReissueError::InvalidValidUntilCap(
                _
            ))
        ));
    }

    #[tokio::test]
    async fn service_reissue_rejects_wrong_person_host_service_and_new_credential() {
        let fixture = fixture().await;

        let mut wrong_person = fixture.grant.clone();
        wrong_person.person_id =
            PersonId::parse("person:0123456789abcdef0123456789abcdef").unwrap();
        assert!(matches!(
            fixture
                .sdk
                .evaluate_person_service_relationship_reissue(&service_reissue_input(
                    &fixture,
                    &wrong_person
                ))
                .await,
            Err(PersonServiceRelationshipReissueError::PersonMismatch { .. })
        ));

        let mut wrong_host = fixture.grant.clone();
        wrong_host.old_host.host_id = crate::host::host_id_from_key_seed(&[0x99; 32]);
        assert!(matches!(
            fixture
                .sdk
                .evaluate_person_service_relationship_reissue(&service_reissue_input(
                    &fixture,
                    &wrong_host
                ))
                .await,
            Err(PersonServiceRelationshipReissueError::OldHostMismatch {
                field: "host_id",
                ..
            })
        ));

        let mut wrong_service = service_reissue_input(&fixture, &fixture.grant);
        wrong_service.service_id = "did:web:other-service.example";
        assert!(matches!(
            fixture
                .sdk
                .evaluate_person_service_relationship_reissue(&wrong_service)
                .await,
            Err(PersonServiceRelationshipReissueError::ServiceMismatch { .. })
        ));

        let wrong_person = Person::with_new_id(&fixture.grant.new_host.person_authority).unwrap();
        let mut wrong_request = PersonIdentityCredentialIssueRequest::new(
            &wrong_person,
            fixture.grant.new_host.host_id.clone(),
            PersonAssurance::phase1_simple(),
            None,
        );
        wrong_request.person_authority = fixture.grant.new_host.person_authority.clone();
        let wrong_credential = fixture
            .sdk
            .issue_person_identity_credential(
                Arc::new(LocalIssuer {
                    sdk: fixture.sdk.clone(),
                    did: fixture.provider.issuer_did.clone(),
                }),
                wrong_request,
                Arc::new(FixedAnchorProvider {
                    anchor_id: "anchor:service-wrong-person-credential".into(),
                }),
            )
            .await
            .unwrap();
        let wrong_record = anchor_record_for(wrong_credential.credential(), 0);
        let wrong_anchor =
            verify_anchor(wrong_credential.credential(), &wrong_record, fixture.now).unwrap();
        let mut input = service_reissue_input(&fixture, &fixture.grant);
        input.new_person_credential = &wrong_credential;
        input.new_person_anchor = &wrong_anchor;
        assert!(matches!(
            fixture
                .sdk
                .evaluate_person_service_relationship_reissue(&input)
                .await,
            Err(
                PersonServiceRelationshipReissueError::PersonIdentityVerification(
                    PersonIdentityVerificationError::HostBindingMismatch(_)
                )
            )
        ));
    }

    #[tokio::test]
    async fn service_reissue_rejects_expired_grant_and_inactive_old_anchor() {
        let fixture = fixture().await;

        let mut expired = service_reissue_input(&fixture, &fixture.grant);
        expired.now = fixture.grant.expires_at;
        assert!(matches!(
            fixture
                .sdk
                .evaluate_person_service_relationship_reissue(&expired)
                .await,
            Err(PersonServiceRelationshipReissueError::Grant(
                MigrationGrantError::Expired { .. }
            ))
        ));

        let mut inactive_anchor = service_reissue_input(&fixture, &fixture.grant);
        inactive_anchor.now = fixture.now + 60;
        assert!(matches!(
            fixture
                .sdk
                .evaluate_person_service_relationship_reissue(&inactive_anchor)
                .await,
            Err(
                PersonServiceRelationshipReissueError::RelationshipVerification(
                    PersonServiceRelationshipVerificationError::Anchor(
                        AnchorVerificationError::AnchorExpired(_)
                    )
                )
            )
        ));
    }

    #[tokio::test]
    async fn service_reissue_replay_is_caller_supplied_and_conflicts_fail_closed() {
        let fixture = fixture().await;
        let decision = fixture
            .sdk
            .evaluate_person_service_relationship_reissue(&service_reissue_input(
                &fixture,
                &fixture.grant,
            ))
            .await
            .unwrap();
        let digest = decision
            .plan()
            .expect("fresh plan")
            .new_host_binding_digest
            .clone();

        let mut replay = service_reissue_input(&fixture, &fixture.grant);
        replay.recorded_new_host_binding_digest = Some(&digest);
        assert!(matches!(
            fixture
                .sdk
                .evaluate_person_service_relationship_reissue(&replay)
                .await,
            Ok(PersonServiceRelationshipReissueDecision::AlreadyIssued {
                migration_id,
                new_host_binding_digest
            }) if migration_id == "migration-service-1" && new_host_binding_digest == digest
        ));

        let conflict = format!("blake2b:{}", "dd".repeat(32));
        let mut conflict_input = service_reissue_input(&fixture, &fixture.grant);
        conflict_input.recorded_new_host_binding_digest = Some(&conflict);
        assert!(matches!(
            fixture
                .sdk
                .evaluate_person_service_relationship_reissue(&conflict_input)
                .await,
            Err(PersonServiceRelationshipReissueError::ReplayConflict { recorded, expected })
                if recorded == conflict && expected == digest
        ));
    }

    #[tokio::test]
    async fn service_reissue_recovery_signed_grant_requires_old_credential_claim() {
        let fixture = fixture().await;
        let recovery_grant = recovery_signed_grant(&fixture);
        let decision = fixture
            .sdk
            .evaluate_person_service_relationship_reissue(&service_reissue_input(
                &fixture,
                &recovery_grant,
            ))
            .await
            .unwrap();
        assert!(decision.plan().is_some());

        let mut missing_credential = service_reissue_input(&fixture, &recovery_grant);
        missing_credential.old_person_credential = None;
        assert!(matches!(
            fixture
                .sdk
                .evaluate_person_service_relationship_reissue(&missing_credential)
                .await,
            Err(PersonServiceRelationshipReissueError::RecoveryAuthorityClaimMissing)
        ));
        assert_eq!(
            fixture.recovery_did,
            crate::host::host_id_from_key_seed(&fixture.recovery_seed)
        );
    }

    #[tokio::test]
    async fn issuance_v2_adapter_dispatches_service_relationship_reissue_with_policy_and_receipt() {
        use crate::issuance_policy::{
            IssuancePolicy, IssuancePolicyDecision, IssuancePolicyRef, IssuancePolicyRegistry,
        };
        use crate::issuance_v2::{
            IssuanceReason, IssuanceRequest, PersonServiceRelationshipReissueValidator,
            PredecessorCredentialRef, ReissueAuthorization,
        };

        struct AllowPolicy;
        impl IssuancePolicy for AllowPolicy {
            fn policy_id(&self) -> &str {
                "v2-service-allow"
            }

            fn version(&self) -> u64 {
                1
            }

            fn evaluate(
                &self,
                _context: &crate::issuance_policy::IssuancePolicyContext,
            ) -> IssuancePolicyDecision {
                IssuancePolicyDecision::allow()
            }
        }

        let fixture = fixture().await;
        let old_issuer = fixture.old_relationship.credential().issuer.clone();
        let old_vc_hash = crate::vc_hash(fixture.old_relationship.credential()).unwrap();
        let new_host_id = fixture.grant.new_host.host_id.clone();
        let predecessor = PredecessorCredentialRef::new(
            old_vc_hash.clone(),
            fixture.old_relationship.anchor_id().to_string(),
            old_issuer.clone(),
        )
        .unwrap();
        let authorization =
            ReissueAuthorization::from_host_migration_grant(predecessor, &fixture.grant).unwrap();
        let request = IssuanceRequest::reissue_intent(
            old_issuer.clone(),
            crate::profile::PERSON_SERVICE_RELATIONSHIP_PROFILE,
            crate::PERSON_SERVICE_RELATIONSHIP_VC_TYPE,
            authorization,
        )
        .unwrap();

        let mut registry = IssuancePolicyRegistry::new();
        registry.register(Arc::new(AllowPolicy)).unwrap();
        registry.activate(
            crate::profile::PERSON_SERVICE_RELATIONSHIP_PROFILE,
            IssuancePolicyRef::new("v2-service-allow", 1),
        );
        fixture.sdk.set_issuance_policy_registry(Arc::new(registry));

        let input = service_reissue_input(&fixture, &fixture.grant);
        let validator = PersonServiceRelationshipReissueValidator::new(&fixture.sdk, input);
        let authorized = fixture
            .sdk
            .issuance_v2_dispatcher()
            .unwrap()
            .authorize_reissue(request, &validator, &())
            .await
            .unwrap();
        assert_eq!(
            authorized.policy_context().issuance_reason(),
            IssuanceReason::HostMigrationReissue
        );
        // The adapter sets the policy context's requested expiry from the validated successor claim.
        assert_eq!(
            authorized
                .policy_context()
                .policy_context()
                .requested_valid_until,
            Some(fixture.old_valid_until)
        );

        let issuer = Arc::new(LocalIssuer {
            sdk: fixture.sdk.clone(),
            did: old_issuer.clone(),
        });
        let anchor = Arc::new(FixedAnchorProvider {
            anchor_id: "anchor:service-reissue-v2".into(),
        });
        let result = fixture
            .sdk
            .issue_authorized_v2(issuer, authorized, Some(anchor))
            .await
            .unwrap();
        assert_eq!(
            result.receipt.issuance_reason,
            IssuanceReason::HostMigrationReissue
        );
        assert_eq!(result.receipt.policy_id, "v2-service-allow");
        assert_eq!(
            result
                .receipt
                .predecessor
                .as_ref()
                .map(|value| value.vc_hash.as_str()),
            Some(old_vc_hash.as_str())
        );
        assert_eq!(result.receipt.new_credential.issuer, old_issuer);
        assert_eq!(
            result.issued.credential.credential_subject["service_id"],
            serde_json::json!(fixture.service_id)
        );
        assert_eq!(
            result.issued.credential.credential_subject["host_id"],
            serde_json::json!(new_host_id)
        );
        assert_eq!(
            result
                .receipt
                .new_anchor
                .as_ref()
                .map(|value| value.anchor_id.as_str()),
            Some("anchor:service-reissue-v2")
        );
    }
}
