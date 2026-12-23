//! Built-in chain-owner trust-domain isolation and fail-closed behavior.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use did_sdk::{
    AnchorVerificationError, built_in_chain_owner_trust_domain,
    trust::{
        CHAIN_OWNER_DEVELOPMENT_SOURCE_ID, CHAIN_OWNER_DEVELOPMENT_TRUST_DOMAIN,
        CHAIN_OWNER_PRODUCTION_SOURCE_ID, CHAIN_OWNER_PRODUCTION_TRUST_DOMAIN,
    },
};

#[test]
fn built_in_domains_are_resolved_from_fixed_ids_only() {
    assert_eq!(
        built_in_chain_owner_trust_domain(CHAIN_OWNER_PRODUCTION_SOURCE_ID),
        Some(CHAIN_OWNER_PRODUCTION_TRUST_DOMAIN)
    );
    assert_eq!(
        built_in_chain_owner_trust_domain(CHAIN_OWNER_DEVELOPMENT_SOURCE_ID),
        Some(CHAIN_OWNER_DEVELOPMENT_TRUST_DOMAIN)
    );
    assert!(built_in_chain_owner_trust_domain("vendor.other").is_none());
}

#[test]
fn production_domain_never_accepts_an_empty_release_bundle() {
    let result = CHAIN_OWNER_PRODUCTION_TRUST_DOMAIN.preload();
    if CHAIN_OWNER_PRODUCTION_TRUST_DOMAIN.root_dids().is_empty() {
        assert!(matches!(
            result,
            Err(AnchorVerificationError::NoTrustedSigner(_))
        ));
    } else {
        result.expect("configured production roots must preload");
    }
}

#[cfg(not(feature = "development-chain-owner-roots"))]
#[test]
fn development_domain_is_unavailable_without_the_explicit_feature() {
    assert!(matches!(
        CHAIN_OWNER_DEVELOPMENT_TRUST_DOMAIN.preload(),
        Err(AnchorVerificationError::NoTrustedSigner(_))
    ));
}

#[cfg(feature = "development-chain-owner-roots")]
#[test]
fn development_domain_contains_the_public_fixture_root_with_the_feature() {
    let trust = CHAIN_OWNER_DEVELOPMENT_TRUST_DOMAIN
        .preload()
        .expect("development fixture root");
    assert_eq!(trust.source_id(), CHAIN_OWNER_DEVELOPMENT_SOURCE_ID);
    assert!(!CHAIN_OWNER_DEVELOPMENT_TRUST_DOMAIN.root_dids().is_empty());
}
