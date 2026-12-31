//! Public API surface checks for the Phase 1 Person core.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use did_sdk::{
    CredentialProfileKind, PERSON_HOST_BINDING_SUBJECT_KIND, PERSON_IDENTITY_CREDENTIAL_PROFILE,
    PERSON_SERVICE_RELATIONSHIP_PROFILE, Person, PersonAssurance, PersonIdentityCredentialClaims,
    PersonIdentityCredentialIssueRequest, PersonIdentityProvider, PersonProviderIdentity,
    PersonProviderPolicy, PersonServiceRelationshipClaims, ProfileRegistry,
};

struct Provider {
    assurance: PersonAssurance,
}

impl PersonIdentityProvider for Provider {
    fn provider_id(&self) -> &str {
        "simple-provider"
    }

    fn issuer_did(&self) -> &str {
        "did:key:z6MkProviderIssuer"
    }

    fn assurance(&self) -> &PersonAssurance {
        &self.assurance
    }
}

#[test]
fn person_core_types_are_public_and_policy_is_fail_closed() {
    assert_eq!(PERSON_HOST_BINDING_SUBJECT_KIND, "person");
    assert_eq!(
        ProfileRegistry::CORE
            .lookup(PERSON_IDENTITY_CREDENTIAL_PROFILE)
            .unwrap()
            .kind,
        CredentialProfileKind::PersonIdentityCredential
    );
    assert_eq!(
        ProfileRegistry::CORE
            .lookup(PERSON_SERVICE_RELATIONSHIP_PROFILE)
            .unwrap()
            .kind,
        CredentialProfileKind::PersonServiceRelationship
    );

    let authority = did_sdk::host::host_id_from_key_seed(&[0x51; 32]);
    let person = Person::with_new_id(authority).unwrap();
    assert!(person.person_id.as_str().starts_with("person:"));
    assert!(Person::new(person.person_id.clone(), "not-a-did").is_err());

    let policy =
        PersonProviderPolicy::new(["simple-provider"], PersonAssurance::phase1_simple()).unwrap();
    let provider = Provider {
        assurance: PersonAssurance::phase1_simple(),
    };
    policy.accepts(&provider).unwrap();
    let identity: PersonProviderIdentity = provider.identity();
    policy.evaluate(&identity).unwrap();
    policy
        .evaluate_provider("simple-provider", &PersonAssurance::phase1_simple())
        .unwrap();

    let mut claims = PersonIdentityCredentialClaims::new(
        &person,
        did_sdk::host::host_id_from_key_seed(&[0x52; 32]),
        PersonAssurance::phase1_simple(),
        Some("Alice".into()),
    );
    claims.validate().unwrap();
    assert!(serde_json::to_string(&claims).unwrap().contains("Alice"));
    claims.recovery_authority = Some(did_sdk::host::host_id_from_key_seed(&[0x53; 32]));
    claims.validate().unwrap();
    assert!(
        serde_json::to_string(&claims)
            .unwrap()
            .contains("recovery_authority")
    );
    let mut request = PersonIdentityCredentialIssueRequest::new(
        &person,
        did_sdk::host::host_id_from_key_seed(&[0x52; 32]),
        PersonAssurance::phase1_simple(),
        None,
    );
    assert!(request.recovery_authority.is_none());
    request.recovery_authority = claims.recovery_authority.clone();
    assert_eq!(request.recovery_authority, claims.recovery_authority);

    let unknown = PersonProviderIdentity::new(
        "simple-provider",
        "did:key:z6MkProviderIssuer",
        PersonAssurance::new("unknown").unwrap(),
    )
    .unwrap();
    assert!(policy.evaluate(&unknown).is_err());

    // The relationship claims type is public and keeps its typed person id.
    let _ = PersonServiceRelationshipClaims {
        service_id: "did:web:service.example".into(),
        person_id: person.person_id.clone(),
        relationship: "member".into(),
        scope: did_sdk::PersonRelationshipScope::Person,
        request_id: "request-1".into(),
        confirmation_hash: "confirmation-hash-1".into(),
        host_id: did_sdk::host::host_id_from_key_seed(&[0x52; 32]),
        confirmed_at: 1,
        valid_until: 2,
        address: None,
        person_authority: None,
        recovery_authority: None,
        recovery_transition_digest: None,
    };
}
