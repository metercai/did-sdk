//! Built-in chain-owner G8 trust domains.
//!
//! Clients verify chain-owner Anchor/currentness evidence locally. Production code must use a
//! preloaded trust domain, not an arbitrary runtime-injected signer map. Production roots are
//! release-injected in [`CHAIN_OWNER_PRODUCTION_ROOT_DIDS`]; the development fixture root is
//! compiled only for unit tests or the `development-chain-owner-roots` feature.

use crate::anchor::{AnchorRecord, AnchorVerificationError, TrustAnchorStore};
use crate::host::currentness::{
    AttestedHostIdentityStatus, HostCurrentnessError, HostIdentityStatus,
    verify_current_active_host_identity, verify_current_host_execution,
    verify_host_identity_status_proof,
};
use crate::host::{HostExecutionProof, HostGenerationPinStore};
use crate::types::VerifiableCredential;

/// Production trust-domain source id.
pub const CHAIN_OWNER_PRODUCTION_SOURCE_ID: &str = "chain-owner.production";
/// Development trust-domain source id.
pub const CHAIN_OWNER_DEVELOPMENT_SOURCE_ID: &str = "chain-owner.development";

/// Chain-owner G8 roots for production trust domains.
///
/// RELEASE ENGINEERING: populate this list before a production release. An empty list fails
/// closed. These roots are only the G8 attestation/Anchor-registry trust roots; they are not the
/// chain-owner governance root and do not replace HostBinding/host-proof checks.
pub const CHAIN_OWNER_PRODUCTION_ROOT_DIDS: &[&str] = &[];

/// Public chain-owner fixture root for development/test builds.
#[cfg(any(test, feature = "development-chain-owner-roots"))]
pub const CHAIN_OWNER_DEVELOPMENT_ROOT_DID: &str =
    "did:key:z6MktULudTtAsAhRegYPiZ6631RV3viv12qd4GQF8z1xB22S";

#[cfg(any(test, feature = "development-chain-owner-roots"))]
const DEVELOPMENT_ROOT_DIDS: &[&str] = &[CHAIN_OWNER_DEVELOPMENT_ROOT_DID];
#[cfg(not(any(test, feature = "development-chain-owner-roots")))]
const DEVELOPMENT_ROOT_DIDS: &[&str] = &[];

/// Built-in chain-owner trust domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainOwnerTrustDomain {
    source_id: &'static str,
    root_dids: &'static [&'static str],
}

impl ChainOwnerTrustDomain {
    const fn new(source_id: &'static str, root_dids: &'static [&'static str]) -> Self {
        Self {
            source_id,
            root_dids,
        }
    }
}

/// Production trust domain.
pub const CHAIN_OWNER_PRODUCTION_TRUST_DOMAIN: ChainOwnerTrustDomain = ChainOwnerTrustDomain::new(
    CHAIN_OWNER_PRODUCTION_SOURCE_ID,
    CHAIN_OWNER_PRODUCTION_ROOT_DIDS,
);

/// Development/test trust domain. Its fixture root is compiled only for tests or explicit
/// `development-chain-owner-roots` builds; otherwise this domain fails closed.
pub const CHAIN_OWNER_DEVELOPMENT_TRUST_DOMAIN: ChainOwnerTrustDomain =
    ChainOwnerTrustDomain::new(CHAIN_OWNER_DEVELOPMENT_SOURCE_ID, DEVELOPMENT_ROOT_DIDS);

/// Built-in trust domains that may be selected by id.
pub const CHAIN_OWNER_BUILT_IN_TRUST_DOMAINS: &[ChainOwnerTrustDomain] = &[
    CHAIN_OWNER_PRODUCTION_TRUST_DOMAIN,
    CHAIN_OWNER_DEVELOPMENT_TRUST_DOMAIN,
];

/// Resolve one built-in trust domain by source id.
///
/// Arbitrary caller-supplied roots are deliberately not accepted here.
#[must_use]
pub fn built_in_chain_owner_trust_domain(source_id: &str) -> Option<ChainOwnerTrustDomain> {
    CHAIN_OWNER_BUILT_IN_TRUST_DOMAINS
        .iter()
        .copied()
        .find(|domain| domain.source_id == source_id)
}

impl ChainOwnerTrustDomain {
    /// Stable trust-domain source id.
    #[must_use]
    pub fn source_id(self) -> &'static str {
        self.source_id
    }

    /// Preloaded root DIDs for this domain.
    #[must_use]
    pub fn root_dids(self) -> &'static [&'static str] {
        self.root_dids
    }

    /// Build the local trust store for this built-in domain.
    ///
    /// An empty/invalid bundle fails closed. No process environment or runtime argument can add
    /// or replace roots here.
    pub fn preload(self) -> Result<PreloadedChainOwnerTrust, AnchorVerificationError> {
        let root_dids = self.root_dids();
        if root_dids.is_empty() {
            return Err(AnchorVerificationError::NoTrustedSigner(
                self.source_id().to_string(),
            ));
        }
        let mut store = TrustAnchorStore::new();
        for root in root_dids {
            store.insert_signer(self.source_id(), root)?;
        }
        Ok(PreloadedChainOwnerTrust {
            source_id: self.source_id(),
            store,
        })
    }
}

/// Local verifier carrying a built-in chain-owner trust domain.
#[derive(Debug, Clone)]
pub struct PreloadedChainOwnerTrust {
    source_id: &'static str,
    store: TrustAnchorStore,
}

impl PreloadedChainOwnerTrust {
    /// Source id used by this trust domain.
    #[must_use]
    pub fn source_id(&self) -> &'static str {
        self.source_id
    }

    /// Verify an attested Anchor against the built-in roots (any-of).
    pub fn verify_attested_anchor(
        &self,
        attested: &crate::anchor::AttestedAnchor,
        expected_anchor_id: &str,
        expected_nonce: &str,
    ) -> Result<AnchorRecord, AnchorVerificationError> {
        self.store.verify_attested_anchor(
            self.source_id,
            attested,
            expected_anchor_id,
            expected_nonce,
        )
    }

    /// Verify an attested Anchor together with its VC binding.
    pub fn verify_attested_vc_anchor(
        &self,
        attested: &crate::anchor::AttestedAnchor,
        vc: &VerifiableCredential,
        expected_nonce: &str,
        now: u64,
    ) -> Result<AnchorRecord, AnchorVerificationError> {
        self.store
            .verify_attested_vc_anchor(self.source_id, attested, vc, expected_nonce, now)
    }

    /// Verify a fresh Host currentness proof against the built-in roots.
    pub fn verify_host_identity_status_proof(
        &self,
        attested: &AttestedHostIdentityStatus,
        expected_nonce: &str,
        expected_host_id: &str,
    ) -> Result<HostIdentityStatus, HostCurrentnessError> {
        verify_host_identity_status_proof(
            attested,
            expected_nonce,
            expected_host_id,
            self.source_id,
            &self.store,
        )
    }

    /// Verify current, active Host currentness and observe the local generation pin.
    pub fn verify_current_active_host_identity(
        &self,
        attested: &AttestedHostIdentityStatus,
        expected_nonce: &str,
        expected_host_id: &str,
        now: u64,
        pins: &dyn HostGenerationPinStore,
    ) -> Result<HostIdentityStatus, HostCurrentnessError> {
        verify_current_active_host_identity(
            attested,
            expected_nonce,
            expected_host_id,
            self.source_id,
            &self.store,
            now,
            pins,
        )
    }

    /// Verify current, active Host currentness and a Host execution proof.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_current_host_execution(
        &self,
        attested: &AttestedHostIdentityStatus,
        expected_nonce: &str,
        expected_host_id: &str,
        now: u64,
        pins: &dyn HostGenerationPinStore,
        proof: &HostExecutionProof,
        payload: &[u8],
    ) -> Result<HostIdentityStatus, HostCurrentnessError> {
        verify_current_host_execution(
            attested,
            expected_nonce,
            expected_host_id,
            self.source_id,
            &self.store,
            now,
            pins,
            proof,
            payload,
        )
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::*;
    use crate::host::currentness::{
        HOST_IDENTITY_STATUS_PROFILE, HostIdentityStatusKind, HostIdentityStatusProof,
    };
    use crate::host::{derive_host_id, host_did_from_seed};
    use crate::keyvault_core::crypto::ed25519;
    use crate::keyvault_core::signing_input::host_identity_status_v1;

    const NONCE: &str = "preloaded-nonce";
    const SIGNER_SEED: [u8; 32] = [0x11; 32];

    #[test]
    fn production_bundle_fails_closed_until_release_roots_are_configured() {
        let result = CHAIN_OWNER_PRODUCTION_TRUST_DOMAIN.preload();
        let production_roots = CHAIN_OWNER_PRODUCTION_TRUST_DOMAIN.root_dids();
        if production_roots.is_empty() {
            assert!(matches!(
                result,
                Err(AnchorVerificationError::NoTrustedSigner(_))
            ));
        } else {
            result.expect("configured production roots must preload");
        }
        assert_eq!(
            CHAIN_OWNER_PRODUCTION_TRUST_DOMAIN.source_id(),
            "chain-owner.production"
        );
        assert_eq!(
            built_in_chain_owner_trust_domain("chain-owner.production"),
            Some(CHAIN_OWNER_PRODUCTION_TRUST_DOMAIN)
        );
        assert_eq!(
            built_in_chain_owner_trust_domain("chain-owner.development"),
            Some(CHAIN_OWNER_DEVELOPMENT_TRUST_DOMAIN)
        );
        assert!(built_in_chain_owner_trust_domain("untrusted.domain").is_none());
    }

    #[test]
    fn development_domain_verifies_currentness_with_the_preloaded_fixture_root() {
        let trust = CHAIN_OWNER_DEVELOPMENT_TRUST_DOMAIN
            .preload()
            .expect("development fixture root");
        let host_id = derive_host_id(&[0x44; 32]);
        let status = HostIdentityStatus {
            profile: HOST_IDENTITY_STATUS_PROFILE.into(),
            host_id: host_id.clone(),
            host_did: host_did_from_seed(&[0x22; 32]),
            host_key_binding_hash: format!("blake2b:{}", "11".repeat(32)),
            generation: 1,
            current_anchor_id: "anchor-current".into(),
            status: HostIdentityStatusKind::Active,
            issued_at: 100,
            valid_until: None,
        };
        let status_json = serde_json::to_string(&status).unwrap();
        let signature = ed25519::sign_with_seed(
            &SIGNER_SEED,
            &host_identity_status_v1(NONCE, 100, &status_json),
        );
        let signer = host_did_from_seed(&SIGNER_SEED);
        let attested = AttestedHostIdentityStatus {
            status_json,
            proof: HostIdentityStatusProof {
                version: 1,
                nonce: NONCE.into(),
                attested_at: 100,
                signer,
                signature: hex::encode(signature),
            },
        };
        let verified = trust
            .verify_host_identity_status_proof(&attested, NONCE, &host_id)
            .expect("preloaded development trust");
        assert_eq!(verified, status);
        assert_eq!(trust.source_id(), "chain-owner.development");
    }
}
