//! Provider-side PersonIdentityCredential Host-migration reissue validation.
//!
//! The helper validates an old PersonIdentityCredential/anchor and its Provider policy against a
//! `PersonHostMigrationGrant`, then produces a typed `PersonIdentityCredentialIssueRequest` for
//! the same Person bound to the grant's new Host and new Person authority. It does not revoke the
//! old anchor, sign a credential, create a new anchor or contact any service. The provider still
//! owns transaction boundaries and the versioned issuance policy gate.

use thiserror::Error;

use super::grant::{MigrationGrantError, PersonHostMigrationGrant};
use crate::DidSdk;
use crate::anchor_verifier::VerifiedAnchor;
use crate::person::host_binding::PersonHostBinding;
use crate::person::identity::{PersonIdentityCredential, PersonIdentityCredentialIssueRequest};
use crate::person::verify::{PersonIdentityVerificationError, PersonIdentityVerificationInput};
use crate::person::{PersonId, PersonProviderIdentity, PersonProviderPolicy};

/// Inputs for validating one Provider PersonIdentityCredential Host-migration reissue.
pub struct PersonIdentityReissueInput<'a> {
    /// Signed, time-bounded migration grant.
    pub grant: &'a PersonHostMigrationGrant,
    /// Old Provider-issued PersonIdentityCredential.
    pub old_credential: &'a PersonIdentityCredential,
    /// Proof-verified old credential `IssuedVc` anchor from [`AnchorVerifier`](crate::AnchorVerifier).
    ///
    /// The anchor must have been verified with `IssuedVcClaimVerifier` and
    /// `AnchorClaimContext::IssuedVc` for this credential. The chain helper re-checks the
    /// anchor/VC binding and anchor currentness at `now`.
    pub old_anchor: &'a VerifiedAnchor,
    /// Old PersonHostBinding, used by the existing combined Person identity chain check and to
    /// bind the grant's `old_host.host_key_binding_hash`.
    pub old_host_binding: &'a PersonHostBinding,
    /// Caller-resolved old Provider identity/anchor issuer facts.
    pub provider: &'a PersonProviderIdentity,
    /// Caller/Service Provider trust policy that must accept the old Provider and assurance.
    pub provider_policy: &'a PersonProviderPolicy,
    /// Unix seconds used for grant, anchor and PersonHostBinding currentness.
    pub now: u64,
    /// Caller-supplied replay record: the `new_host_binding_digest` previously stored for this
    /// Provider + migration_id, if any. `None` means no prior reissue was recorded.
    pub recorded_new_host_binding_digest: Option<&'a str>,
    /// Optional RFC3339 upper bound from the Provider's migration policy. The generated request
    /// expiry is the earlier of the old credential's remaining expiration and this cap.
    pub expiration_date_cap: Option<&'a str>,
}

/// Typed request/plan produced for a fresh Provider migration reissue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonIdentityReissuePlan {
    /// Request to pass to [`DidSdk::issue_person_identity_credential`] after the Provider's
    /// revocation/issuance transaction and issuance-policy gate.
    pub request: PersonIdentityCredentialIssueRequest,
    /// Persistent Person identifier (same as the old credential).
    pub person_id: PersonId,
    /// Provider id accepted by the policy.
    pub provider_id: String,
    /// Migration id bound by the grant.
    pub migration_id: String,
    /// Old credential top-level IssuedVc anchor id to revoke in the Provider transaction.
    pub old_anchor_id: String,
    /// Old credential content hash (`vc_hash`).
    pub old_vc_hash: String,
    /// Replay digest `migration_id -> new Host` to record in the Provider's transaction.
    pub new_host_binding_digest: String,
}

/// Result of validating a Provider migration reissue request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PersonIdentityReissueDecision {
    /// Fresh migration: the Provider may revoke old anchors and issue `plan.request`.
    Issue(Box<PersonIdentityReissuePlan>),
    /// Same migration_id and same new-Host target was already recorded by the caller. No new
    /// credential should be issued; return the previously issued result.
    AlreadyIssued {
        /// Migration id from the caller's replay record.
        migration_id: String,
        /// The recorded `new_host_binding_digest`, equal to the grant's target digest.
        new_host_binding_digest: String,
    },
}

impl PersonIdentityReissueDecision {
    /// The fresh reissue plan, if this is [`Self::Issue`].
    #[must_use]
    pub fn plan(&self) -> Option<&PersonIdentityReissuePlan> {
        match self {
            Self::Issue(plan) => Some(plan.as_ref()),
            Self::AlreadyIssued { .. } => None,
        }
    }
}

/// Provider Person identity reissue validation failure.
#[derive(Debug, Error)]
pub enum PersonIdentityReissueError {
    /// Existing Person identity chain verification failed (VC proof, Provider policy, anchor
    /// binding/currentness, anchored credential claims or old PersonHostBinding).
    #[error(transparent)]
    Verification(#[from] PersonIdentityVerificationError),
    /// Migration grant structure, signature, recovery-authority claim or expiry failed.
    #[error(transparent)]
    Grant(#[from] MigrationGrantError),
    /// Grant `person_id` differs from the old credential.
    #[error(
        "migration grant person_id {grant} does not match old credential person_id {credential}"
    )]
    PersonMismatch {
        /// Grant person_id.
        grant: String,
        /// Old credential person_id.
        credential: String,
    },
    /// A grant `old_host` field differs from the old credential/host binding.
    #[error(
        "migration grant old_host.{field} does not match the old credential/host binding (grant {grant}, old {credential})"
    )]
    OldHostMismatch {
        /// Field name.
        field: &'static str,
        /// Value in the grant.
        grant: String,
        /// Value from the old credential or old PersonHostBinding.
        credential: String,
    },
    /// A grant new Host field is not distinct from the old credential.
    #[error("migration grant new_host.{field} must differ from the old value")]
    NewHostNotDistinct {
        /// Field name.
        field: &'static str,
    },
    /// The grant carries a recovery-authority signature, but the old credential has no
    /// `recovery_authority` claim to authorize it.
    #[error(
        "migration grant recovery signature requires a matching recovery_authority claim on the old PersonIdentityCredential"
    )]
    RecoveryAuthorityClaimMissing,
    /// A caller-supplied replay digest already binds this migration_id to another new Host.
    #[error(
        "migration_id was already recorded for a different new-host binding (recorded {recorded}, expected {expected})"
    )]
    ReplayConflict {
        /// Digest recorded by the caller for this migration_id.
        recorded: String,
        /// Digest required by this grant.
        expected: String,
    },
    /// The optional Provider migration-policy expiration cap is malformed or not in the future.
    #[error("invalid reissue expiration_date_cap: {0}")]
    InvalidExpirationCap(String),
}

impl DidSdk {
    /// Validates a Provider-side PersonIdentityCredential Host-migration reissue and produces its
    /// typed issuance request without signing, issuing, revoking or contacting any service.
    ///
    /// The helper:
    /// 1. validates the grant structure and matches its `person_id` and all `old_host` fields
    ///    (HostID, HostKeyBinding hash, Person authority) to the old credential and old
    ///    PersonHostBinding;
    /// 2. rejects a new HostID/new Person authority that equals the old credential values;
    /// 3. requires a grant `recovery_authority` signature to be authorized by the old credential's
    ///    `credentialSubject.recovery_authority` claim (missing claim fails closed); verifies grant
    ///    signatures and expiry at `now`;
    /// 4. calls [`DidSdk::verify_person_identity_chain`] for the old VC proof/dates, `IssuedVc`
    ///    anchor binding and currentness, Provider identity/policy, and old PersonHostBinding;
    /// 5. applies the caller-supplied replay record. A digest equal to
    ///    `grant.new_host_binding_digest()` returns [`PersonIdentityReissueDecision::AlreadyIssued`];
    ///    another digest is [`PersonIdentityReissueError::ReplayConflict`];
    /// 6. returns a fresh `PersonIdentityCredentialIssueRequest` with the same `person_id`,
    ///    `assurance`, `display_name` and optional `recovery_authority`, but `new_host.host_id`,
    ///    `new_host.person_authority` and an expiry no later than the old expiration and the
    ///    optional `expiration_date_cap`.
    ///
    /// The Provider still must revoke the old anchor(s), evaluate its versioned issuance policy
    /// with `IssuanceReason::HostMigrationReissue`, and perform its transaction/idempotency
    /// recording. Provider Registry/anchoring network checks and new-Host HostIdentityAnchor
    /// currentness remain Provider-side duties.
    pub async fn evaluate_person_identity_reissue(
        &self,
        input: &PersonIdentityReissueInput<'_>,
    ) -> Result<PersonIdentityReissueDecision, PersonIdentityReissueError> {
        let grant = input.grant;
        let claims = input.old_credential.claims();
        grant.validate_structure()?;
        let new_host_binding_digest = grant.new_host_binding_digest()?;

        if grant.person_id != claims.person_id {
            return Err(PersonIdentityReissueError::PersonMismatch {
                grant: grant.person_id.to_string(),
                credential: claims.person_id.to_string(),
            });
        }
        compare_old_host("host_id", &grant.old_host.host_id, &claims.host_id)?;
        compare_old_host(
            "person_authority",
            &grant.old_host.person_authority,
            &claims.person_authority,
        )?;
        compare_old_host(
            "host_key_binding_hash",
            &grant.old_host.host_key_binding_hash,
            input.old_host_binding.host_key_binding_hash(),
        )?;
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
        if grant.new_host.host_id == claims.host_id {
            return Err(PersonIdentityReissueError::NewHostNotDistinct { field: "host_id" });
        }
        if grant.new_host.person_authority == claims.person_authority {
            return Err(PersonIdentityReissueError::NewHostNotDistinct {
                field: "person_authority",
            });
        }

        let recovery_authority_for_grant = if grant.signatures.recovery_authority.is_some() {
            Some(
                claims
                    .recovery_authority
                    .as_deref()
                    .ok_or(PersonIdentityReissueError::RecoveryAuthorityClaimMissing)?,
            )
        } else {
            None
        };
        grant.verify_active(input.now, recovery_authority_for_grant)?;

        if let Some(recorded) = input.recorded_new_host_binding_digest {
            if recorded == new_host_binding_digest {
                return Ok(PersonIdentityReissueDecision::AlreadyIssued {
                    migration_id: grant.migration_id.clone(),
                    new_host_binding_digest,
                });
            }
            return Err(PersonIdentityReissueError::ReplayConflict {
                recorded: recorded.to_string(),
                expected: new_host_binding_digest,
            });
        }

        let verified = self
            .verify_person_identity_chain(&PersonIdentityVerificationInput {
                credential: input.old_credential,
                anchor: input.old_anchor,
                provider: input.provider,
                policy: input.provider_policy,
                host_binding: input.old_host_binding,
                expected_host: None,
                now: input.now,
            })
            .await?;
        let expiration_date = effective_expiration_date(
            input.old_credential.credential().expiration_date.as_deref(),
            input.expiration_date_cap,
            input.now,
        )?;
        let request = PersonIdentityCredentialIssueRequest {
            person_id: claims.person_id.clone(),
            person_authority: grant.new_host.person_authority.clone(),
            host_id: grant.new_host.host_id.clone(),
            assurance: claims.assurance.clone(),
            display_name: claims.display_name.clone(),
            recovery_authority: claims.recovery_authority.clone(),
            recovery_transition_digest: None,
            expiration_date,
        };
        let plan = PersonIdentityReissuePlan {
            request,
            person_id: claims.person_id.clone(),
            provider_id: input.provider.provider_id.clone(),
            migration_id: grant.migration_id.clone(),
            old_anchor_id: verified.anchor_id.clone(),
            old_vc_hash: verified.vc_hash.clone(),
            new_host_binding_digest,
        };
        Ok(PersonIdentityReissueDecision::Issue(Box::new(plan)))
    }
}

fn compare_old_host(
    field: &'static str,
    grant_value: &str,
    credential_value: &str,
) -> Result<(), PersonIdentityReissueError> {
    if grant_value != credential_value {
        return Err(PersonIdentityReissueError::OldHostMismatch {
            field,
            grant: grant_value.to_string(),
            credential: credential_value.to_string(),
        });
    }
    Ok(())
}

fn effective_expiration_date(
    old_expiration: Option<&str>,
    cap: Option<&str>,
    now: u64,
) -> Result<Option<String>, PersonIdentityReissueError> {
    let now_nanos = i128::from(now) * 1_000_000_000;
    let chosen = match (old_expiration, cap) {
        (None, None) => None,
        (Some(old), None) => Some(old.to_string()),
        (None, Some(cap)) => Some(cap.to_string()),
        (Some(old), Some(cap)) => {
            let old_at = parse_expiration(old)?;
            let cap_at = parse_expiration(cap)?;
            if cap_at < old_at {
                Some(cap.to_string())
            } else {
                Some(old.to_string())
            }
        }
    };
    if let Some(expiration) = &chosen {
        let instant = parse_expiration(expiration)?;
        if instant <= now_nanos {
            return Err(PersonIdentityReissueError::InvalidExpirationCap(
                "effective expiration must be after now".into(),
            ));
        }
    }
    Ok(chosen)
}

fn parse_expiration(value: &str) -> Result<i128, PersonIdentityReissueError> {
    crate::vc::parse_rfc3339_nanos(value)
        .map_err(|error| PersonIdentityReissueError::InvalidExpirationCap(error.to_string()))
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
        MigrationOldHost, PersonHostMigrationGrant,
    };
    use crate::person::{
        Person, PersonAssurance, PersonHostBinding, PersonIdentityCredential,
        PersonIdentityCredentialIssueRequest, PersonProviderIdentity, PersonProviderPolicy,
        PersonProviderPolicyError, issue_person_host_binding,
    };
    use crate::server_request::AutoConfirmHandler;
    use crate::{
        AnchorClaimContext, AnchorProof, AnchorRecord, AnchorType, AnchorVerificationError,
        CredentialAnchorProvider, CredentialIssuer, DidSdk, DidSdkConfig, DidSdkError,
        PersonIdentityVerificationError, Signature, SigningContext, VerifiableCredential,
        anchor_payload_hash, anchor_proof_v1_signing_input, build_did_sdk_with_vault,
    };

    const ANCHOR_SEED: [u8; 32] = [0x71; 32];
    const ANCHOR_NONCE: &str = "reissue-anchor-test-nonce";
    const ANCHOR_ATTESTED_AT: u64 = 1_700_000_000;
    const ANCHOR_ID: &str = "anchor:reissue-old-identity";
    const OLD_EXPIRATION: &str = "2099-01-01T00:00:00Z";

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
                        payload_summary: "sign reissue test credential".into(),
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
                idempotency_key: Some("reissue-anchor-test".into()),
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
        _runtime: HostRuntime,
        _host_dir: tempfile::TempDir,
        recovery_seed: [u8; 32],
        recovery_did: String,
        person: Person,
        credential: PersonIdentityCredential,
        verified_anchor: VerifiedAnchor,
        host_binding: PersonHostBinding,
        provider: PersonProviderIdentity,
        policy: PersonProviderPolicy,
        grant: PersonHostMigrationGrant,
        now: u64,
    }

    async fn fixture(with_recovery_claim: bool) -> Fixture {
        let (sdk, sdk_dir) = test_sdk();
        let provider_did = sdk.generate_did_key().await.unwrap();
        let (runtime, host_dir) = initialize_test_main().await;
        let host = runtime.context();
        let now = unix_now();
        let old_authority_seed = [0x41; 32];
        let old_authority_did = crate::host::host_id_from_key_seed(&old_authority_seed);
        let recovery_seed = [0x43; 32];
        let recovery_did = crate::host::host_id_from_key_seed(&recovery_seed);
        let new_host_seed = [0x51; 32];
        let new_authority_did = crate::host::host_id_from_key_seed(&[0x42; 32]);
        let person = Person::with_new_id(&old_authority_did).unwrap();

        let mut request = PersonIdentityCredentialIssueRequest::new(
            &person,
            host.host_id(),
            PersonAssurance::phase1_simple(),
            Some("Alice".into()),
        );
        request.expiration_date = Some(OLD_EXPIRATION.into());
        if with_recovery_claim {
            request.recovery_authority = Some(recovery_did.clone());
        }
        let credential = sdk
            .issue_person_identity_credential(
                Arc::new(LocalIssuer {
                    sdk: sdk.clone(),
                    did: provider_did.clone(),
                }),
                request,
                Arc::new(FixedAnchorProvider {
                    anchor_id: ANCHOR_ID.into(),
                }),
            )
            .await
            .unwrap();
        let record = anchor_record_for(credential.credential(), now + 60);
        let verified_anchor = verify_anchor(credential.credential(), &record, now).unwrap();
        let authority = SeedAuthoritySigner {
            did: old_authority_did.clone(),
            seed: old_authority_seed,
        };
        let host_binding = issue_person_host_binding(
            &host,
            &authority,
            &person,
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
        let old_host = MigrationOldHost {
            host_id: host.host_id().to_string(),
            host_key_binding_hash: host.current_host_key_binding().binding_hash(),
            person_authority: old_authority_did,
            credential_anchor_refs: vec![credential.anchor_id().to_string()],
        };
        let new_host = MigrationNewHost {
            host_id: crate::host::host_id_from_key_seed(&new_host_seed),
            host_key_binding_hash: format!("blake2b:{}", "22".repeat(32)),
            person_authority: new_authority_did,
            host_identity_anchor_id: "anchor:new-host-hia".into(),
        };
        let mut grant = PersonHostMigrationGrant::new(
            "migration-1",
            person.person_id.clone(),
            old_host,
            new_host,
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
                MigrationGrantSignerRole::NewHostKey,
                &sign_with_seed(&new_host_seed, &signing_input),
            )
            .unwrap();
        Fixture {
            sdk,
            _sdk_dir: sdk_dir,
            _runtime: runtime,
            _host_dir: host_dir,
            recovery_seed,
            recovery_did,
            person,
            credential,
            verified_anchor,
            host_binding,
            provider,
            policy,
            grant,
            now,
        }
    }

    fn reissue_input<'a>(
        fixture: &'a Fixture,
        grant: &'a PersonHostMigrationGrant,
    ) -> PersonIdentityReissueInput<'a> {
        PersonIdentityReissueInput {
            grant,
            old_credential: &fixture.credential,
            old_anchor: &fixture.verified_anchor,
            old_host_binding: &fixture.host_binding,
            provider: &fixture.provider,
            provider_policy: &fixture.policy,
            now: fixture.now,
            recorded_new_host_binding_digest: None,
            expiration_date_cap: None,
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
    async fn reissue_produces_request_for_same_person_and_preserves_claims() {
        let fixture = fixture(true).await;
        let decision = fixture
            .sdk
            .evaluate_person_identity_reissue(&reissue_input(&fixture, &fixture.grant))
            .await
            .unwrap();
        let plan = decision.plan().expect("fresh reissue plan");
        assert_eq!(plan.request.person_id, fixture.person.person_id);
        assert_eq!(plan.request.host_id, fixture.grant.new_host.host_id);
        assert_eq!(
            plan.request.person_authority,
            fixture.grant.new_host.person_authority
        );
        assert_eq!(
            plan.request.recovery_authority.as_deref(),
            Some(fixture.recovery_did.as_str())
        );
        assert_eq!(plan.request.display_name.as_deref(), Some("Alice"));
        assert_eq!(
            plan.request.assurance,
            fixture.credential.claims().assurance
        );
        assert_eq!(
            plan.request.expiration_date.as_deref(),
            Some(OLD_EXPIRATION)
        );
        assert_eq!(plan.old_anchor_id, ANCHOR_ID);
        assert_eq!(plan.provider_id, "simple-provider");
        assert_eq!(
            plan.old_vc_hash,
            crate::vc_hash(fixture.credential.credential()).unwrap()
        );
        assert_eq!(
            plan.new_host_binding_digest,
            fixture.grant.new_host_binding_digest().unwrap()
        );
        assert_eq!(plan.migration_id, "migration-1");

        let mut input = reissue_input(&fixture, &fixture.grant);
        input.expiration_date_cap = Some("2098-01-01T00:00:00Z");
        let capped = fixture
            .sdk
            .evaluate_person_identity_reissue(&input)
            .await
            .unwrap();
        assert_eq!(
            capped.plan().unwrap().request.expiration_date.as_deref(),
            Some("2098-01-01T00:00:00Z")
        );
    }

    #[tokio::test]
    async fn reissue_rejects_mismatched_person_host_authority_and_binding() {
        let fixture = fixture(true).await;

        let mut wrong_person = fixture.grant.clone();
        wrong_person.person_id =
            PersonId::parse("person:0123456789abcdef0123456789abcdef").unwrap();
        assert!(matches!(
            fixture
                .sdk
                .evaluate_person_identity_reissue(&reissue_input(&fixture, &wrong_person))
                .await,
            Err(PersonIdentityReissueError::PersonMismatch { .. })
        ));

        let mut wrong_host = fixture.grant.clone();
        wrong_host.old_host.host_id = crate::host::host_id_from_key_seed(&[0x99; 32]);
        assert!(matches!(
            fixture
                .sdk
                .evaluate_person_identity_reissue(&reissue_input(&fixture, &wrong_host))
                .await,
            Err(PersonIdentityReissueError::OldHostMismatch {
                field: "host_id",
                ..
            })
        ));

        let mut wrong_authority = fixture.grant.clone();
        wrong_authority.old_host.person_authority = crate::host::host_id_from_key_seed(&[0x98; 32]);
        assert!(matches!(
            fixture
                .sdk
                .evaluate_person_identity_reissue(&reissue_input(&fixture, &wrong_authority))
                .await,
            Err(PersonIdentityReissueError::OldHostMismatch {
                field: "person_authority",
                ..
            })
        ));

        let mut wrong_binding_hash = fixture.grant.clone();
        wrong_binding_hash.old_host.host_key_binding_hash = format!("blake2b:{}", "cc".repeat(32));
        assert!(matches!(
            fixture
                .sdk
                .evaluate_person_identity_reissue(&reissue_input(&fixture, &wrong_binding_hash))
                .await,
            Err(PersonIdentityReissueError::OldHostMismatch {
                field: "host_key_binding_hash",
                ..
            })
        ));

        let other_policy =
            PersonProviderPolicy::new(["other-provider"], PersonAssurance::phase1_simple())
                .unwrap();
        let mut input = reissue_input(&fixture, &fixture.grant);
        input.provider_policy = &other_policy;
        assert!(matches!(
            fixture.sdk.evaluate_person_identity_reissue(&input).await,
            Err(PersonIdentityReissueError::Verification(
                PersonIdentityVerificationError::ProviderPolicy(
                    PersonProviderPolicyError::ProviderNotAccepted(_)
                )
            ))
        ));
    }

    #[tokio::test]
    async fn reissue_rejects_expired_grant_and_inactive_old_anchor() {
        let fixture = fixture(true).await;

        let mut expired = reissue_input(&fixture, &fixture.grant);
        expired.now = fixture.grant.expires_at;
        assert!(matches!(
            fixture.sdk.evaluate_person_identity_reissue(&expired).await,
            Err(PersonIdentityReissueError::Grant(
                MigrationGrantError::Expired { .. }
            ))
        ));

        let mut inactive_anchor = reissue_input(&fixture, &fixture.grant);
        inactive_anchor.now = fixture.now + 60;
        assert!(matches!(
            fixture
                .sdk
                .evaluate_person_identity_reissue(&inactive_anchor)
                .await,
            Err(PersonIdentityReissueError::Verification(
                PersonIdentityVerificationError::Anchor(AnchorVerificationError::AnchorExpired(_))
            ))
        ));
    }

    #[tokio::test]
    async fn reissue_replay_is_caller_supplied_and_conflicts_fail_closed() {
        let fixture = fixture(true).await;
        let decision = fixture
            .sdk
            .evaluate_person_identity_reissue(&reissue_input(&fixture, &fixture.grant))
            .await
            .unwrap();
        let digest = decision
            .plan()
            .expect("fresh plan")
            .new_host_binding_digest
            .clone();

        let mut replay = reissue_input(&fixture, &fixture.grant);
        replay.recorded_new_host_binding_digest = Some(&digest);
        assert!(matches!(
            fixture
                .sdk
                .evaluate_person_identity_reissue(&replay)
                .await,
            Ok(PersonIdentityReissueDecision::AlreadyIssued {
                migration_id,
                new_host_binding_digest
            }) if migration_id == "migration-1" && new_host_binding_digest == digest
        ));

        let conflict = format!("blake2b:{}", "dd".repeat(32));
        let mut conflict_input = reissue_input(&fixture, &fixture.grant);
        conflict_input.recorded_new_host_binding_digest = Some(&conflict);
        assert!(matches!(
            fixture
                .sdk
                .evaluate_person_identity_reissue(&conflict_input)
                .await,
            Err(PersonIdentityReissueError::ReplayConflict { recorded, expected })
                if recorded == conflict && expected == digest
        ));
    }

    #[tokio::test]
    async fn recovery_signed_grant_requires_matching_recovery_authority_claim() {
        let no_claim = fixture(false).await;
        let no_claim_grant = recovery_signed_grant(&no_claim);
        assert!(matches!(
            no_claim
                .sdk
                .evaluate_person_identity_reissue(&reissue_input(&no_claim, &no_claim_grant))
                .await,
            Err(PersonIdentityReissueError::RecoveryAuthorityClaimMissing)
        ));

        let with_claim = fixture(true).await;
        let recovery_grant = recovery_signed_grant(&with_claim);
        let decision = with_claim
            .sdk
            .evaluate_person_identity_reissue(&reissue_input(&with_claim, &recovery_grant))
            .await
            .unwrap();
        assert_eq!(
            decision
                .plan()
                .unwrap()
                .request
                .recovery_authority
                .as_deref(),
            Some(with_claim.recovery_did.as_str())
        );
    }

    #[tokio::test]
    async fn issuance_v2_adapter_dispatches_person_identity_reissue_with_required_policy_and_receipt()
     {
        use crate::issuance_policy::{
            IssuancePolicy, IssuancePolicyDecision, IssuancePolicyRef, IssuancePolicyRegistry,
        };
        use crate::issuance_v2::{
            IssuanceReason, IssuanceRequest, PersonIdentityReissueValidator,
            PredecessorCredentialRef, ReissueAuthorization,
        };

        struct AllowPolicy;
        impl IssuancePolicy for AllowPolicy {
            fn policy_id(&self) -> &str {
                "v2-provider-allow"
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

        let fixture = fixture(false).await;
        let old_issuer = fixture.credential.credential().issuer.clone();
        let old_vc_hash = crate::vc_hash(fixture.credential.credential()).unwrap();
        let new_host_id = fixture.grant.new_host.host_id.clone();
        let predecessor = PredecessorCredentialRef::new(
            old_vc_hash.clone(),
            fixture.credential.anchor_id().to_string(),
            old_issuer.clone(),
        )
        .unwrap();
        let authorization =
            ReissueAuthorization::from_host_migration_grant(predecessor, &fixture.grant).unwrap();
        let request = IssuanceRequest::reissue_intent(
            old_issuer.clone(),
            crate::profile::PERSON_IDENTITY_CREDENTIAL_PROFILE,
            crate::PERSON_IDENTITY_CREDENTIAL_TYPE,
            authorization,
        )
        .unwrap();

        let mut registry = IssuancePolicyRegistry::new();
        registry.register(Arc::new(AllowPolicy)).unwrap();
        registry.activate(
            crate::profile::PERSON_IDENTITY_CREDENTIAL_PROFILE,
            IssuancePolicyRef::new("v2-provider-allow", 1),
        );
        fixture.sdk.set_issuance_policy_registry(Arc::new(registry));

        let input = reissue_input(&fixture, &fixture.grant);
        let validator = PersonIdentityReissueValidator::new(&fixture.sdk, input);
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
        assert_eq!(authorized.policy_ref().policy_id, "v2-provider-allow");
        assert_eq!(authorized.policy_ref().version, 1);

        let issuer = Arc::new(LocalIssuer {
            sdk: fixture.sdk.clone(),
            did: old_issuer.clone(),
        });
        let anchor = Arc::new(FixedAnchorProvider {
            anchor_id: "anchor:reissue-v2-new".into(),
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
        assert_eq!(result.receipt.policy_id, "v2-provider-allow");
        assert_eq!(result.receipt.policy_version, 1);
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
            result
                .receipt
                .new_anchor
                .as_ref()
                .map(|value| value.anchor_id.as_str()),
            Some("anchor:reissue-v2-new")
        );
        assert_eq!(
            result.issued.credential.credential_subject["host_id"],
            serde_json::json!(new_host_id)
        );
    }
}
