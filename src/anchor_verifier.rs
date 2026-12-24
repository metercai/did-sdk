//! Two-stage Anchor verification: proof, lifecycle, then claim.
//!
//! [`AnchorVerifier`] runs one fixed sequence and owns both registries:
//!
//! 1. an [`AnchorProofVerifier`] selected by `AnchorProof::version` checks the version,
//!    nonce, trust root, exact `anchor_json` signature and expected anchor id;
//! 2. [`verify_anchor_active`] checks `revoked`, `valid_until` and `now`;
//! 3. an [`AnchorClaimVerifier`] selected by the exact
//!    `(AnchorType, Option<profile>)` key rebuilds the payload hash and verifies any
//!    host-grounded evidence.
//!
//! The default registry is deliberately small and fail-closed. It contains AnchorProof v1 and
//! the three owner-approved claim verifiers: EmailBinding anchor v2 (`anchor.email-binding/v2`),
//! DomainControl v1 and HostIdentityAnchor v1. EmailBinding v1, KeyEncryption, IssuedVc (an
//! extension) and removed Anchor types are not accepted by the default registry.

use std::any::Any;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;

use serde::{Deserialize, Deserializer, Serialize};
use thiserror::Error;

use crate::anchor::{
    AnchorProof, AnchorRecord, AnchorType, AnchorVerificationError, verify_anchor_active,
};
use crate::anchor_claim::{
    AnchorClaimContext, AnchorClaimError, canonical_domain, canonical_email,
    decode_key_agreement_public_key, verify_anchor_type_claim_only,
};
use crate::anchor_host::{HostedAnchorClaimError, verify_hosted_anchor_claim};
use crate::host::{HOST_IDENTITY_ANCHOR_PROFILE, HostIdentityAnchor};
use crate::keyvault_core::crypto::{decode_did_key_pubkey, ed25519};
use crate::profile::{DOMAIN_CONTROL_PROFILE, EMAIL_BINDING_PROFILE};

/// Signing domain for AnchorProof version 1.
pub const ANCHOR_PROOF_V1_DOMAIN: &str = "AnchorProof-v1";

/// Proof version implemented by [`AnchorProofV1Verifier`].
pub const ANCHOR_PROOF_V1_VERSION: u8 = 1;

/// Anchor evidence supplied to [`AnchorVerifier::verify`].
///
/// `anchor_json` is the exact UTF-8 JSON text whose bytes are signed by the AnchorProof signer.
/// It is never re-serialized before the signature check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorEvidence {
    /// Exact anchor JSON text covered by the proof signature.
    pub anchor_json: String,
    /// Chain-owner AnchorProof over `anchor_json`.
    pub proof: AnchorProof,
}

/// Caller-supplied properties the verified Anchor must match.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Expectation {
    /// Anchor id the caller expects.
    pub anchor_id: String,
    /// Nonce the caller generated for this verification.
    pub nonce: String,
}

impl Expectation {
    /// Construct an expectation for one anchor id and nonce.
    #[must_use]
    pub fn new(anchor_id: impl Into<String>, nonce: impl Into<String>) -> Self {
        Self {
            anchor_id: anchor_id.into(),
            nonce: nonce.into(),
        }
    }
}

/// AnchorProof v1 signing input: `AnchorProof-v1\n{nonce}\n{attested_at}\n{anchor_json}`.
///
/// The anchor JSON is used verbatim; callers must not canonicalize or re-serialize it between
/// signing and verification.
#[must_use]
pub fn anchor_proof_v1_signing_input(nonce: &str, attested_at: u64, anchor_json: &str) -> Vec<u8> {
    let mut input = String::new();
    input.push_str(ANCHOR_PROOF_V1_DOMAIN);
    input.push('\n');
    input.push_str(nonce);
    input.push('\n');
    input.push_str(&attested_at.to_string());
    input.push('\n');
    input.push_str(anchor_json);
    input.into_bytes()
}

/// Trusted AnchorProof signer roots (any-of, a set of Ed25519 `did:key` DIDs).
///
/// An empty root set fails closed at verification time. Every inserted root is validated as an
/// Ed25519 `did:key` DID; deserialization applies the same validation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct AnchorProofRoots {
    signers: BTreeSet<String>,
}

impl<'de> Deserialize<'de> for AnchorProofRoots {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let signer_dids = Vec::<String>::deserialize(deserializer)?;
        Self::from_dids(signer_dids).map_err(serde::de::Error::custom)
    }
}

impl AnchorProofRoots {
    /// Creates an empty root set.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Builds a root set from signer `did:key` DIDs.
    ///
    /// Any invalid root fails the whole construction.
    pub fn from_dids<I, S>(signer_dids: I) -> Result<Self, AnchorProofError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut roots = Self::default();
        for signer_did in signer_dids {
            roots.insert(signer_did.as_ref())?;
        }
        Ok(roots)
    }

    /// Adds one trusted signer `did:key` root.
    pub fn insert(&mut self, signer_did: &str) -> Result<(), AnchorProofError> {
        decode_did_key_pubkey(signer_did).map_err(|error| AnchorProofError::InvalidRoot {
            root: signer_did.to_string(),
            reason: error.to_string(),
        })?;
        self.signers.insert(signer_did.to_string());
        Ok(())
    }

    /// Removes one trusted signer root.
    pub fn remove(&mut self, signer_did: &str) -> bool {
        self.signers.remove(signer_did)
    }

    /// Returns whether the signer DID is one of the trusted roots.
    #[must_use]
    pub fn contains(&self, signer_did: &str) -> bool {
        self.signers.contains(signer_did)
    }

    /// Number of trusted signer roots.
    #[must_use]
    pub fn len(&self) -> usize {
        self.signers.len()
    }

    /// Returns whether there are no trusted signer roots.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.signers.is_empty()
    }

    /// Iterates trusted signer DIDs.
    pub fn iter(&self) -> impl Iterator<Item = &str> + '_ {
        self.signers.iter().map(String::as_str)
    }
}

/// AnchorProof verification failure.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AnchorProofError {
    /// No verifier is registered for the proof version.
    #[error("unsupported anchor proof version: {0}")]
    UnsupportedVersion(u8),
    /// The proof nonce does not match the caller's nonce.
    #[error("anchor proof nonce does not match the request")]
    NonceMismatch,
    /// The proof signer is not one of the trusted roots.
    #[error("anchor proof signer {0} is not a trusted root")]
    UntrustedSigner(String),
    /// A trust root is not a valid Ed25519 `did:key` DID.
    #[error("invalid anchor proof root {root}: {reason}")]
    InvalidRoot {
        /// Root DID that failed validation.
        root: String,
        /// Why the root is invalid.
        reason: String,
    },
    /// The signature is malformed or does not verify over the exact signed input.
    #[error("invalid anchor proof: {0}")]
    InvalidProof(String),
    /// The signed anchor JSON is malformed.
    #[error("invalid anchor JSON: {0}")]
    InvalidAnchorJson(String),
    /// The signed anchor id differs from the expected id.
    #[error("anchor id mismatch: expected {expected}, got {actual}")]
    AnchorIdMismatch {
        /// Expected anchor id.
        expected: String,
        /// Anchor id carried by the signed record.
        actual: String,
    },
}

/// Proof-stage verifier for one AnchorProof version.
pub trait AnchorProofVerifier: Send + Sync {
    /// AnchorProof version handled by this verifier.
    fn version(&self) -> u8;

    /// Verifies one AnchorProof and returns the signed AnchorRecord.
    fn verify(
        &self,
        evidence: &AnchorEvidence,
        expectation: &Expectation,
        roots: &AnchorProofRoots,
    ) -> Result<AnchorRecord, AnchorProofError>;
}

/// AnchorProof version 1 verifier.
///
/// It checks, in order: version, nonce, signer in the trusted root set, the exact `anchor_json`
/// signature under the `AnchorProof-v1` domain, anchor JSON decoding and the expected anchor id.
#[derive(Debug, Clone, Copy, Default)]
pub struct AnchorProofV1Verifier;

impl AnchorProofVerifier for AnchorProofV1Verifier {
    fn version(&self) -> u8 {
        ANCHOR_PROOF_V1_VERSION
    }

    fn verify(
        &self,
        evidence: &AnchorEvidence,
        expectation: &Expectation,
        roots: &AnchorProofRoots,
    ) -> Result<AnchorRecord, AnchorProofError> {
        let proof = &evidence.proof;
        if proof.version != ANCHOR_PROOF_V1_VERSION {
            return Err(AnchorProofError::UnsupportedVersion(proof.version));
        }
        if proof.nonce != expectation.nonce {
            return Err(AnchorProofError::NonceMismatch);
        }
        if !roots.contains(&proof.signer) {
            return Err(AnchorProofError::UntrustedSigner(proof.signer.clone()));
        }

        let public = decode_did_key_pubkey(&proof.signer).map_err(|error| {
            AnchorProofError::InvalidProof(format!(
                "proof signer is not a valid Ed25519 did:key: {error}"
            ))
        })?;
        let signature = hex::decode(&proof.signature).map_err(|error| {
            AnchorProofError::InvalidProof(format!("signature is not hex: {error}"))
        })?;
        let signing_input =
            anchor_proof_v1_signing_input(&proof.nonce, proof.attested_at, &evidence.anchor_json);
        if !ed25519::verify(&public, &signing_input, &signature) {
            return Err(AnchorProofError::InvalidProof(
                "signature verification failed".into(),
            ));
        }

        let record: AnchorRecord = serde_json::from_str(&evidence.anchor_json)
            .map_err(|error| AnchorProofError::InvalidAnchorJson(error.to_string()))?;
        if record.anchor_id != expectation.anchor_id {
            return Err(AnchorProofError::AnchorIdMismatch {
                expected: expectation.anchor_id.clone(),
                actual: record.anchor_id,
            });
        }
        Ok(record)
    }
}

/// Exact claim-registry key: `(AnchorType, Option<profile>)`.
///
/// Both parts compare exactly. In particular, a `None` profile matches only `None`, and profile
/// strings are compared verbatim (including version and trailing characters).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AnchorClaimKey {
    /// Anchor type.
    pub anchor_type: AnchorType,
    /// Exact optional Anchor profile string.
    pub profile: Option<String>,
}

impl AnchorClaimKey {
    /// Constructs an exact claim key.
    #[must_use]
    pub fn new(anchor_type: AnchorType, profile: Option<String>) -> Self {
        Self {
            anchor_type,
            profile,
        }
    }

    /// Derives the claim key from an Anchor record's type and optional profile.
    #[must_use]
    pub fn from_record(record: &AnchorRecord) -> Self {
        Self {
            anchor_type: record.anchor_type.clone(),
            profile: record.profile.clone(),
        }
    }
}

impl fmt::Display for AnchorClaimKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.profile {
            Some(profile) => write!(formatter, "{:?} profile {profile:?}", self.anchor_type),
            None => write!(formatter, "{:?} profile None", self.anchor_type),
        }
    }
}

/// Claim returned by a registered [`AnchorClaimVerifier`].
pub trait AnchorClaim: Any + Send + Sync {
    /// Registry key of this verified claim.
    fn key(&self) -> AnchorClaimKey;
}

/// Verified DomainControl claim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainControlClaim {
    /// Canonical domain whose TXT evidence was verified.
    pub domain: String,
}

impl AnchorClaim for DomainControlClaim {
    fn key(&self) -> AnchorClaimKey {
        AnchorClaimKey::new(
            AnchorType::DomainControl,
            Some(DOMAIN_CONTROL_PROFILE.to_string()),
        )
    }
}

/// Verified HostIdentityAnchor claim body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedHostIdentityAnchor {
    /// Host-signed HostIdentityAnchor claim embedded in the Anchor record.
    pub anchor: HostIdentityAnchor,
}

impl AnchorClaim for VerifiedHostIdentityAnchor {
    fn key(&self) -> AnchorClaimKey {
        AnchorClaimKey::new(
            AnchorType::HostIdentityAnchor,
            Some(HOST_IDENTITY_ANCHOR_PROFILE.to_string()),
        )
    }
}

/// Verified IssuedVc claim (extension; only present after explicit verifier registration).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuedVcClaim {
    /// VC id bound to the verified Anchor.
    pub vc_id: String,
}

impl AnchorClaim for IssuedVcClaim {
    fn key(&self) -> AnchorClaimKey {
        AnchorClaimKey::new(AnchorType::IssuedVc, None)
    }
}

/// Claim-stage verifier for one exact `(AnchorType, Option<profile>)` key.
pub trait AnchorClaimVerifier: Send + Sync {
    /// Exact key this verifier handles.
    fn key(&self) -> AnchorClaimKey;

    /// Verifies the claim and host-grounded evidence of one proof-verified Anchor record.
    fn verify(
        &self,
        record: &AnchorRecord,
        ctx: &AnchorClaimContext<'_>,
    ) -> Result<Box<dyn AnchorClaim>, AnchorClaimError>;
}

/// Verifier for `DomainControl` anchors at `anchor.domain-control/v1`.
///
/// It checks the exact profile, Host evidence, payload hash and caller-supplied DNS TXT
/// evidence through the existing claim helpers.
#[derive(Debug, Clone, Copy, Default)]
pub struct DomainControlClaimVerifier;

impl AnchorClaimVerifier for DomainControlClaimVerifier {
    fn key(&self) -> AnchorClaimKey {
        AnchorClaimKey::new(
            AnchorType::DomainControl,
            Some(DOMAIN_CONTROL_PROFILE.to_string()),
        )
    }

    fn verify(
        &self,
        record: &AnchorRecord,
        ctx: &AnchorClaimContext<'_>,
    ) -> Result<Box<dyn AnchorClaim>, AnchorClaimError> {
        if record.anchor_type != AnchorType::DomainControl {
            return Err(AnchorClaimError::TypeMismatch {
                expected: "DomainControl",
                actual: record.anchor_type.clone(),
            });
        }
        if record.profile.as_deref() != Some(DOMAIN_CONTROL_PROFILE) {
            return Err(AnchorClaimError::ProfileMismatch {
                expected: Some(DOMAIN_CONTROL_PROFILE.to_string()),
                actual: record.profile.clone(),
            });
        }
        verify_hosted_anchor_claim(record, ctx)
            .map_err(|error| AnchorClaimError::HostEvidence(error.to_string()))?;
        let AnchorClaimContext::DomainControl { domain, .. } = ctx else {
            return Err(AnchorClaimError::HostEvidence(
                "DomainControl context is required".into(),
            ));
        };
        Ok(Box::new(DomainControlClaim {
            domain: canonical_domain(domain)?,
        }))
    }
}

/// Verified EmailBinding anchor v2 claim.
///
/// The claim carries the address `did:key`, the canonical email address and the X25519
/// `keyAgreementPublicKey` published in `record.public_payload`. All three are covered by the
/// EmailBinding v2 preimage hash, the issuer Host evidence and the AnchorProof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmailBindingClaim {
    /// Address `did:key` DID.
    pub did: String,
    /// Canonical lower-case bare email address.
    pub email: String,
    /// Canonical unpadded base64url encoding of the 32-byte X25519 public key.
    pub key_agreement_public_key: String,
}

impl EmailBindingClaim {
    /// Decodes the 32-byte X25519 key-agreement public key.
    pub fn key_agreement_public_key_bytes(&self) -> Result<[u8; 32], AnchorClaimError> {
        decode_key_agreement_public_key(&self.key_agreement_public_key)
    }
}

impl AnchorClaim for EmailBindingClaim {
    fn key(&self) -> AnchorClaimKey {
        AnchorClaimKey::new(
            AnchorType::EmailBinding,
            Some(EMAIL_BINDING_PROFILE.to_string()),
        )
    }
}

/// Verifier for `EmailBinding` anchors at `anchor.email-binding/v2`.
///
/// It checks the exact profile, Host evidence, the EmailBinding v2 preimage hash (including
/// `keyAgreementPublicKey`), the matching `public_payload` and the `subject_host` rule.
/// EmailBinding v1 and the retired KeyEncryption claim are not accepted.
#[derive(Debug, Clone, Copy, Default)]
pub struct EmailBindingClaimVerifier;

impl AnchorClaimVerifier for EmailBindingClaimVerifier {
    fn key(&self) -> AnchorClaimKey {
        AnchorClaimKey::new(
            AnchorType::EmailBinding,
            Some(EMAIL_BINDING_PROFILE.to_string()),
        )
    }

    fn verify(
        &self,
        record: &AnchorRecord,
        ctx: &AnchorClaimContext<'_>,
    ) -> Result<Box<dyn AnchorClaim>, AnchorClaimError> {
        if record.anchor_type != AnchorType::EmailBinding {
            return Err(AnchorClaimError::TypeMismatch {
                expected: "EmailBinding",
                actual: record.anchor_type.clone(),
            });
        }
        if record.profile.as_deref() != Some(EMAIL_BINDING_PROFILE) {
            return Err(AnchorClaimError::ProfileMismatch {
                expected: Some(EMAIL_BINDING_PROFILE.to_string()),
                actual: record.profile.clone(),
            });
        }
        let AnchorClaimContext::EmailBinding {
            did,
            email,
            key_agreement_public_key,
        } = ctx
        else {
            return Err(AnchorClaimError::TypeMismatch {
                expected: "EmailBinding",
                actual: record.anchor_type.clone(),
            });
        };
        verify_hosted_anchor_claim(record, ctx).map_err(|error| match error {
            HostedAnchorClaimError::Claim(error) => error,
            other => AnchorClaimError::HostEvidence(other.to_string()),
        })?;
        Ok(Box::new(EmailBindingClaim {
            did: (*did).to_string(),
            email: canonical_email(email)?,
            key_agreement_public_key: key_agreement_public_key.trim().to_string(),
        }))
    }
}

/// Verifier for `HostIdentityAnchor` anchors at `host.identity-anchor/v1`.
///
/// The Anchor record must carry the `host.identity-anchor/v1` top-level profile; the embedded
/// HostIdentityAnchor claim is then checked through the existing claim helper (payload hash,
/// issuer/subject, Host proof and previous-anchor continuity).
#[derive(Debug, Clone, Copy, Default)]
pub struct HostIdentityAnchorClaimVerifier;

impl AnchorClaimVerifier for HostIdentityAnchorClaimVerifier {
    fn key(&self) -> AnchorClaimKey {
        AnchorClaimKey::new(
            AnchorType::HostIdentityAnchor,
            Some(HOST_IDENTITY_ANCHOR_PROFILE.to_string()),
        )
    }

    fn verify(
        &self,
        record: &AnchorRecord,
        ctx: &AnchorClaimContext<'_>,
    ) -> Result<Box<dyn AnchorClaim>, AnchorClaimError> {
        if record.anchor_type != AnchorType::HostIdentityAnchor {
            return Err(AnchorClaimError::TypeMismatch {
                expected: "HostIdentityAnchor",
                actual: record.anchor_type.clone(),
            });
        }
        if record.profile.as_deref() != Some(HOST_IDENTITY_ANCHOR_PROFILE) {
            return Err(AnchorClaimError::ProfileMismatch {
                expected: Some(HOST_IDENTITY_ANCHOR_PROFILE.to_string()),
                actual: record.profile.clone(),
            });
        }
        verify_anchor_type_claim_only(record, ctx)?;
        let payload = record.public_payload.as_ref().ok_or_else(|| {
            AnchorClaimError::InvalidHostIdentityAnchor(
                "record.public_payload is required for HostIdentityAnchor".into(),
            )
        })?;
        let anchor: HostIdentityAnchor =
            serde_json::from_value(payload.clone()).map_err(|error| {
                AnchorClaimError::InvalidHostIdentityAnchor(format!(
                    "record.public_payload is not a HostIdentityAnchor: {error}"
                ))
            })?;
        Ok(Box::new(VerifiedHostIdentityAnchor { anchor }))
    }
}

/// Optional verifier for `IssuedVc` anchors.
///
/// `IssuedVc` is an extension type and is not part of the default registry. Callers that accept
/// IssuedVc anchors must opt in by registering this verifier explicitly.
#[derive(Debug, Clone, Copy, Default)]
pub struct IssuedVcClaimVerifier;

impl AnchorClaimVerifier for IssuedVcClaimVerifier {
    fn key(&self) -> AnchorClaimKey {
        AnchorClaimKey::new(AnchorType::IssuedVc, None)
    }

    fn verify(
        &self,
        record: &AnchorRecord,
        ctx: &AnchorClaimContext<'_>,
    ) -> Result<Box<dyn AnchorClaim>, AnchorClaimError> {
        if record.anchor_type != AnchorType::IssuedVc {
            return Err(AnchorClaimError::TypeMismatch {
                expected: "IssuedVc",
                actual: record.anchor_type.clone(),
            });
        }
        if record.profile.is_some() {
            return Err(AnchorClaimError::ProfileMismatch {
                expected: None,
                actual: record.profile.clone(),
            });
        }
        let AnchorClaimContext::IssuedVc { vc } = ctx else {
            return Err(AnchorClaimError::TypeMismatch {
                expected: "IssuedVc",
                actual: record.anchor_type.clone(),
            });
        };
        verify_anchor_type_claim_only(record, ctx)?;
        Ok(Box::new(IssuedVcClaim {
            vc_id: vc.id.clone(),
        }))
    }
}

/// Opaque result of a successful [`AnchorVerifier::verify`] call.
///
/// It proves that the proof, lifecycle and claim stages all succeeded for the returned record.
/// The token cannot be constructed outside this module.
pub struct VerifiedAnchor {
    record: AnchorRecord,
    claim: Box<dyn AnchorClaim>,
}

impl VerifiedAnchor {
    /// Verified Anchor record.
    #[must_use]
    pub fn record(&self) -> &AnchorRecord {
        &self.record
    }

    /// Verified claim object.
    #[must_use]
    pub fn claim(&self) -> &dyn AnchorClaim {
        self.claim.as_ref()
    }

    /// Registry key of the verified claim.
    #[must_use]
    pub fn claim_key(&self) -> AnchorClaimKey {
        self.claim.key()
    }

    /// Returns the verified claim as a concrete type, if it has that type.
    #[must_use]
    pub fn claim_as<T: 'static>(&self) -> Option<&T> {
        (self.claim.as_ref() as &dyn Any).downcast_ref::<T>()
    }

    /// Drops the claim and returns the verified Anchor record.
    #[must_use]
    pub fn into_record(self) -> AnchorRecord {
        self.record
    }

    /// Returns both verified parts.
    #[must_use]
    pub fn into_parts(self) -> (AnchorRecord, Box<dyn AnchorClaim>) {
        (self.record, self.claim)
    }
}

impl fmt::Debug for VerifiedAnchor {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VerifiedAnchor")
            .field("record", &self.record)
            .field("claim_key", &self.claim.key())
            .finish()
    }
}

/// Anchor verification failure.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AnchorError {
    /// Proof stage failed.
    #[error(transparent)]
    Proof(#[from] AnchorProofError),
    /// Lifecycle stage failed (revoked or expired).
    #[error(transparent)]
    Lifecycle(#[from] AnchorVerificationError),
    /// Claim stage failed.
    #[error(transparent)]
    Claim(#[from] AnchorClaimError),
    /// No claim verifier is registered for the record's exact `(anchor_type, profile)` key.
    #[error("unsupported anchor claim key: {0}")]
    UnsupportedClaimKey(AnchorClaimKey),
    /// A proof verifier already handles this version.
    #[error("duplicate AnchorProofVerifier for version {0}")]
    DuplicateProofVerifier(u8),
    /// A claim verifier already handles this key.
    #[error("duplicate AnchorClaimVerifier for {0}")]
    DuplicateClaimVerifier(AnchorClaimKey),
}

/// Anchor verifier facade with frozen default registries and explicit extension registration.
///
/// Default registry: AnchorProof v1, EmailBinding v2, DomainControl v1 and HostIdentityAnchor v1.
/// All other claim keys fail closed.
pub struct AnchorVerifier {
    roots: AnchorProofRoots,
    proof_verifiers: BTreeMap<u8, Box<dyn AnchorProofVerifier>>,
    claim_verifiers: HashMap<AnchorClaimKey, Box<dyn AnchorClaimVerifier>>,
}

impl AnchorVerifier {
    /// Creates a verifier with the default registries and the supplied AnchorProof roots.
    ///
    /// Empty roots are accepted here and fail closed at verification time.
    #[must_use]
    pub fn new(roots: AnchorProofRoots) -> Self {
        let proof_verifiers: BTreeMap<u8, Box<dyn AnchorProofVerifier>> = BTreeMap::from([(
            ANCHOR_PROOF_V1_VERSION,
            Box::new(AnchorProofV1Verifier) as Box<dyn AnchorProofVerifier>,
        )]);
        let claim_verifiers: HashMap<AnchorClaimKey, Box<dyn AnchorClaimVerifier>> =
            HashMap::from([
                (
                    EmailBindingClaimVerifier.key(),
                    Box::new(EmailBindingClaimVerifier) as Box<dyn AnchorClaimVerifier>,
                ),
                (
                    DomainControlClaimVerifier.key(),
                    Box::new(DomainControlClaimVerifier) as Box<dyn AnchorClaimVerifier>,
                ),
                (
                    HostIdentityAnchorClaimVerifier.key(),
                    Box::new(HostIdentityAnchorClaimVerifier) as Box<dyn AnchorClaimVerifier>,
                ),
            ]);
        Self {
            roots,
            proof_verifiers,
            claim_verifiers,
        }
    }

    /// Current trusted AnchorProof roots.
    #[must_use]
    pub fn roots(&self) -> &AnchorProofRoots {
        &self.roots
    }

    /// Replaces the trusted AnchorProof roots.
    pub fn set_roots(&mut self, roots: AnchorProofRoots) {
        self.roots = roots;
    }

    /// Registers an additional proof verifier.
    ///
    /// Registering a version that already has a verifier fails; there is no implicit override.
    pub fn register_proof_verifier(
        &mut self,
        verifier: Box<dyn AnchorProofVerifier>,
    ) -> Result<(), AnchorError> {
        let version = verifier.version();
        if self.proof_verifiers.contains_key(&version) {
            return Err(AnchorError::DuplicateProofVerifier(version));
        }
        self.proof_verifiers.insert(version, verifier);
        Ok(())
    }

    /// Registers an additional claim verifier.
    ///
    /// Registering a key that already has a verifier fails; there is no implicit override. This
    /// is also the extension point for EmailBinding v2, IssuedVc and other explicitly accepted
    /// claims.
    pub fn register_claim_verifier(
        &mut self,
        verifier: Box<dyn AnchorClaimVerifier>,
    ) -> Result<(), AnchorError> {
        let key = verifier.key();
        if self.claim_verifiers.contains_key(&key) {
            return Err(AnchorError::DuplicateClaimVerifier(key));
        }
        self.claim_verifiers.insert(key, verifier);
        Ok(())
    }

    /// Registered proof versions.
    pub fn proof_versions(&self) -> impl Iterator<Item = u8> + '_ {
        self.proof_verifiers.keys().copied()
    }

    /// Registered claim keys.
    pub fn claim_keys(&self) -> impl Iterator<Item = AnchorClaimKey> + '_ {
        self.claim_verifiers.keys().cloned()
    }

    /// Verifies one Anchor evidence item in the fixed order proof, lifecycle, claim.
    pub fn verify(
        &self,
        evidence: &AnchorEvidence,
        expectation: &Expectation,
        ctx: &AnchorClaimContext<'_>,
        now: u64,
    ) -> Result<VerifiedAnchor, AnchorError> {
        let proof_verifier = self
            .proof_verifiers
            .get(&evidence.proof.version)
            .ok_or(AnchorProofError::UnsupportedVersion(evidence.proof.version))?;
        let record = proof_verifier.verify(evidence, expectation, &self.roots)?;
        verify_anchor_active(&record, now)?;
        let key = AnchorClaimKey::from_record(&record);
        let claim_verifier = self
            .claim_verifiers
            .get(&key)
            .ok_or_else(|| AnchorError::UnsupportedClaimKey(key.clone()))?;
        let claim = claim_verifier.verify(&record, ctx)?;
        Ok(VerifiedAnchor { record, claim })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::*;
    use crate::anchor::AnchorSubject;
    use crate::anchor_claim::{domain_control_preimage, domain_control_txt_value, payload_hash};
    use crate::anchor_host::{ANCHOR_DOMAIN_CONTROL_ISSUE_PURPOSE, AnchorHostEvidenceClaims};
    use crate::host::HostContext;
    use crate::host::identity::{HOST_ROOT_SCHEME, derive_host_id, host_did_from_seed};
    use crate::host::identity_anchor::{
        HOST_IDENTITY_ANCHOR_PROFILE, HOST_IDENTITY_ANCHOR_PURPOSE, HostIdentityAnchorClaim,
    };
    use crate::host::key_binding::{
        HOST_KEY_BINDING_PROFILE, HostKeyBinding, sign_current_generation, sign_rotation,
    };
    use crate::host::proof::sign_host_execution_proof;
    use crate::host::runtime::test_support::initialize_test_main;
    use crate::keyvault_core::crypto::ed25519::sign_with_seed;
    use crate::keyvault_core::crypto::ed25519_dalek::SigningKey;
    use crate::keyvault_core::crypto::encode_did_key;

    const ISSUER: &str = "did:key:z6MkIssuer";
    const NONCE: &str = "unit-anchor-nonce";
    const NOW: u64 = 1_700_000_100;
    const SIGNER_SEED: [u8; 32] = [0x51; 32];

    fn test_signer_did(seed: &[u8; 32]) -> String {
        let signing_key = SigningKey::from_bytes(seed);
        encode_did_key(&signing_key.verifying_key().to_bytes())
    }

    fn signed_evidence(record: &AnchorRecord, seed: &[u8; 32]) -> AnchorEvidence {
        let anchor_json = serde_json::to_string(record).unwrap();
        let signing_input = anchor_proof_v1_signing_input(NONCE, 1_700_000_000, &anchor_json);
        AnchorEvidence {
            anchor_json,
            proof: AnchorProof {
                version: 1,
                nonce: NONCE.into(),
                attested_at: 1_700_000_000,
                signer: test_signer_did(seed),
                signature: hex::encode(sign_with_seed(seed, &signing_input)),
            },
        }
    }

    fn default_verifier() -> AnchorVerifier {
        AnchorVerifier::new(AnchorProofRoots::from_dids([test_signer_did(&SIGNER_SEED)]).unwrap())
    }

    fn domain_control_record(host: &HostContext, anchor_id: &str, domain: &str) -> AnchorRecord {
        let preimage = domain_control_preimage(domain, ISSUER).unwrap();
        let mut record = AnchorRecord {
            anchor_id: anchor_id.into(),
            anchor_type: AnchorType::DomainControl,
            submitter_id: 1,
            issuer_did: ISSUER.into(),
            delegated_by_did: None,
            payload_hash: payload_hash(&preimage),
            revoked: false,
            created_at: 1,
            valid_until: 0,
            subject: Some(AnchorSubject::Domain(domain.into())),
            public_payload: None,
            service_id: None,
            profile: Some(DOMAIN_CONTROL_PROFILE.into()),
            issuer_host: None,
            issuer_host_proof: None,
            subject_host: None,
        };
        record.issuer_host = Some(host.host_ref());
        let claims = AnchorHostEvidenceClaims::from_record(&record).unwrap();
        let input = claims.signing_input(DOMAIN_CONTROL_PROFILE).unwrap();
        record.issuer_host_proof = Some(
            host.sign_execution(ANCHOR_DOMAIN_CONTROL_ISSUE_PURPOSE, &input)
                .unwrap(),
        );
        record
    }

    #[tokio::test]
    async fn default_domain_control_claim_verifies_with_host_evidence() {
        let (runtime, _dir) = initialize_test_main().await;
        let host = runtime.context();
        let anchor_id = "anchor:domain-control";
        let domain = "example.com";
        let record = domain_control_record(&host, anchor_id, domain);
        let txt_records = vec![domain_control_txt_value(anchor_id)];
        let ctx = AnchorClaimContext::DomainControl {
            domain,
            txt_records: &txt_records,
        };
        let verifier = default_verifier();
        let evidence = signed_evidence(&record, &SIGNER_SEED);
        let verified = verifier
            .verify(&evidence, &Expectation::new(anchor_id, NONCE), &ctx, NOW)
            .unwrap();
        assert_eq!(verified.record(), &record);
        assert_eq!(
            verified.claim_as::<DomainControlClaim>().unwrap().domain,
            domain
        );

        let missing_txt = AnchorClaimContext::DomainControl {
            domain,
            txt_records: &[],
        };
        assert!(matches!(
            verifier.verify(
                &evidence,
                &Expectation::new(anchor_id, NONCE),
                &missing_txt,
                NOW
            ),
            Err(AnchorError::Claim(AnchorClaimError::HostEvidence(_)))
        ));

        let mut wrong_profile = record.clone();
        wrong_profile.profile = Some("anchor.domain-control/v2".into());
        let wrong_profile_evidence = signed_evidence(&wrong_profile, &SIGNER_SEED);
        assert!(matches!(
            verifier.verify(
                &wrong_profile_evidence,
                &Expectation::new(anchor_id, NONCE),
                &ctx,
                NOW
            ),
            Err(AnchorError::UnsupportedClaimKey(_))
        ));
        assert!(matches!(
            DomainControlClaimVerifier.verify(&wrong_profile, &ctx),
            Err(AnchorClaimError::ProfileMismatch { .. })
        ));
    }

    fn host_key_binding(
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

    fn host_identity_anchor_fixture(
        anchor_id: &str,
    ) -> (HostIdentityAnchor, AnchorRecord, HostKeyBinding) {
        let previous_seed = [0x61; 32];
        let current_seed = [0x62; 32];
        let host_root = [0x41; 32];
        let previous = host_key_binding(&previous_seed, host_root, None);
        let current = host_key_binding(&current_seed, host_root, Some((&previous, &previous_seed)));
        let claim = HostIdentityAnchorClaim {
            profile: HOST_IDENTITY_ANCHOR_PROFILE.into(),
            host_key_binding: current.clone(),
            previous_anchor_id: Some("anchor:previous".into()),
            initial_authority_host_bindings: Vec::new(),
        };
        let input = claim.signing_input().unwrap();
        let host_proof = sign_host_execution_proof(
            &current,
            &current_seed,
            HOST_IDENTITY_ANCHOR_PURPOSE,
            &input,
        )
        .unwrap();
        let anchor = HostIdentityAnchor { claim, host_proof };
        let record = AnchorRecord {
            anchor_id: anchor_id.into(),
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
            public_payload: Some(serde_json::to_value(&anchor).unwrap()),
            service_id: None,
            profile: Some(HOST_IDENTITY_ANCHOR_PROFILE.into()),
            issuer_host: None,
            issuer_host_proof: None,
            subject_host: None,
        };
        (anchor, record, previous)
    }

    #[test]
    fn default_host_identity_anchor_claim_verifies_with_update_context() {
        let anchor_id = "anchor:host-identity";
        let (anchor, record, previous) = host_identity_anchor_fixture(anchor_id);
        let verifier = default_verifier();
        let evidence = signed_evidence(&record, &SIGNER_SEED);
        let ctx = AnchorClaimContext::HostIdentityAnchor {
            previous_anchor_id: Some("anchor:previous"),
            previous_host_key_binding: Some(&previous),
        };
        let verified = verifier
            .verify(&evidence, &Expectation::new(anchor_id, NONCE), &ctx, NOW)
            .unwrap();
        assert_eq!(verified.record(), &record);
        assert_eq!(
            verified
                .claim_as::<VerifiedHostIdentityAnchor>()
                .unwrap()
                .anchor,
            anchor
        );

        let mut without_profile = record.clone();
        without_profile.profile = None;
        let without_profile_evidence = signed_evidence(&without_profile, &SIGNER_SEED);
        assert!(matches!(
            verifier.verify(
                &without_profile_evidence,
                &Expectation::new(anchor_id, NONCE),
                &ctx,
                NOW
            ),
            Err(AnchorError::UnsupportedClaimKey(_))
        ));

        let mut wrong_profile = record.clone();
        wrong_profile.profile = Some("host.identity-anchor/v2".into());
        let wrong_profile_evidence = signed_evidence(&wrong_profile, &SIGNER_SEED);
        assert!(matches!(
            verifier.verify(
                &wrong_profile_evidence,
                &Expectation::new(anchor_id, NONCE),
                &ctx,
                NOW
            ),
            Err(AnchorError::UnsupportedClaimKey(_))
        ));
        assert!(matches!(
            HostIdentityAnchorClaimVerifier.verify(&wrong_profile, &ctx),
            Err(AnchorClaimError::ProfileMismatch { .. })
        ));
    }

    #[test]
    fn proof_v1_verifier_checks_version_directly() {
        let (_, record, _) = host_identity_anchor_fixture("anchor:host-identity");
        let mut evidence = signed_evidence(&record, &SIGNER_SEED);
        evidence.proof.version = 2;
        let roots = AnchorProofRoots::from_dids([test_signer_did(&SIGNER_SEED)]).unwrap();
        assert_eq!(
            AnchorProofV1Verifier
                .verify(
                    &evidence,
                    &Expectation::new("anchor:host-identity", NONCE),
                    &roots
                )
                .unwrap_err(),
            AnchorProofError::UnsupportedVersion(2)
        );
    }
}
