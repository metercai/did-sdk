//! Type-level Anchor claim verification.
//!
//! G8 verifies that chain-owner accepted an Anchor JSON record. This module validates the
//! type-specific claim inside that record (for example that an `EmailBinding` payload hash was
//! rebuilt from the claimed DID, email and issuer). It is intentionally independent from network
//! lookup and from the G8 envelope; callers combine both layers.

use thiserror::Error;

use crate::VerifiableCredential;
use crate::anchor::{AnchorRecord, AnchorSubject, AnchorType};
use crate::host::{HostIdentityAnchor, HostKeyBinding};

/// Error returned by type-level Anchor claim construction or verification.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AnchorClaimError {
    /// A preimage field was empty or contained a newline.
    #[error("invalid anchor claim field {field}: {reason}")]
    InvalidField {
        /// Field name.
        field: &'static str,
        /// Why the field is invalid.
        reason: String,
    },
    /// The email was not one bare addr-spec.
    #[error("email must be one bare addr-spec")]
    BadEmail,
    /// The evidence variant does not match the record's anchor type.
    #[error("anchor type mismatch: expected {expected}, got {actual:?}")]
    TypeMismatch {
        /// Expected anchor type derived from the supplied evidence.
        expected: &'static str,
        /// Actual record type.
        actual: AnchorType,
    },
    /// The rebuild payload hash differs from the signed anchor payload hash.
    #[error("anchor payload hash mismatch: expected {expected}, recomputed {actual}")]
    PayloadHashMismatch {
        /// Payload hash in the AnchorRecord.
        expected: String,
        /// Payload hash rebuilt from the supplied claim evidence.
        actual: String,
    },
    /// DomainControl has no DNS TXT evidence.
    #[error("domain control TXT evidence is missing")]
    DomainControlTxtMissing,
    /// DomainControl TXT records do not contain the required name/value challenge.
    #[error("domain control TXT record missing: expected {expected_name} = {expected_value}")]
    DomainControlTxtMismatch {
        /// Expected DNS name.
        expected_name: String,
        /// Expected DNS TXT value.
        expected_value: String,
    },
    /// The supplied IssuedVc claim could not be validated.
    #[error("invalid IssuedVc anchor claim: {0}")]
    InvalidIssuedVc(String),
    /// The supplied HostIdentityAnchor claim could not be validated.
    #[error("invalid HostIdentityAnchor anchor claim: {0}")]
    InvalidHostIdentityAnchor(String),
    /// The EmailBinding `keyAgreementPublicKey` is missing or malformed.
    #[error("invalid EmailBinding keyAgreementPublicKey: {0}")]
    InvalidKeyAgreementPublicKey(String),
    /// The EmailBinding anchor `public_payload` does not match the signed claim.
    #[error("invalid EmailBinding public_payload: {0}")]
    InvalidEmailBindingPublicPayload(String),
    /// A profile-bearing AnchorRecord failed Host/profile evidence verification.
    #[error("invalid Anchor host evidence: {0}")]
    HostEvidence(String),
    /// The record's Anchor profile does not match the exact profile handled by a claim verifier.
    #[error("anchor profile mismatch: expected {expected:?}, got {actual:?}")]
    ProfileMismatch {
        /// Profile required by the claim verifier.
        expected: Option<String>,
        /// Profile carried by the Anchor record.
        actual: Option<String>,
    },
}

/// Evidence required to rebuild one type-level Anchor claim.
pub enum AnchorClaimContext<'a> {
    /// `EmailBinding` anchor v2: DID bound to a normalized email address and an X25519
    /// key-agreement public key under the record issuer.
    EmailBinding {
        /// DID claimed by the email binding.
        did: &'a str,
        /// Email address claimed by the binding.
        email: &'a str,
        /// Canonical base64url (unpadded) X25519 key-agreement public key from
        /// `record.public_payload.keyAgreementPublicKey`.
        key_agreement_public_key: &'a str,
    },
    /// `DomainControl`: domain and DNS TXT records resolved for that domain.
    DomainControl {
        /// Email domain controlled by the issuer.
        domain: &'a str,
        /// TXT record strings returned by DNS for `_email-verification.<domain>`.
        txt_records: &'a [String],
    },
    /// `IssuedVc` extension: the VC whose anchor payload is bound by the record.
    IssuedVc {
        /// Credential bound to the anchor.
        vc: &'a VerifiableCredential,
    },
    /// `HostIdentityAnchor`: the full Host-signed claim embedded in `record.public_payload`.
    ///
    /// For an initial anchor both previous fields are `None`. For an update both must be
    /// supplied so the generation/previous HostKeyBinding continuity can be checked.
    HostIdentityAnchor {
        /// Previous HostIdentityAnchor id for an update.
        previous_anchor_id: Option<&'a str>,
        /// Previous current HostKeyBinding for an update.
        previous_host_key_binding: Option<&'a HostKeyBinding>,
    },
}

impl AnchorClaimContext<'_> {
    fn expected_type(&self) -> &'static str {
        match self {
            Self::EmailBinding { .. } => "EmailBinding",
            Self::DomainControl { .. } => "DomainControl",
            Self::IssuedVc { .. } => "IssuedVc",
            Self::HostIdentityAnchor { .. } => "HostIdentityAnchor",
        }
    }
}

/// EmailBinding anchor v2 canonical preimage:
///
/// ```text
/// EmailBinding-v2
/// {did}
/// {email}
/// {issuer_did}
/// {keyAgreementPublicKey}
/// ```
///
/// Every line is terminated by `\n`. `email` is the trimmed, lower-cased bare addr-spec.
/// `keyAgreementPublicKey` is the canonical unpadded base64url encoding of the 32-byte X25519
/// public key, identical to the `keyAgreementPublicKey` field of `record.public_payload`.
pub fn email_binding_preimage(
    did: &str,
    email: &str,
    issuer_did: &str,
    key_agreement_public_key: &str,
) -> Result<Vec<u8>, AnchorClaimError> {
    let email = canonical_email(email)?;
    let key_agreement_public_key = canonical_key_agreement_public_key(key_agreement_public_key)?;
    let lines = check_fields([
        ("did", did),
        ("email", &email),
        ("issuer_did", issuer_did),
        ("keyAgreementPublicKey", &key_agreement_public_key),
    ])?;
    Ok(preimage("EmailBinding-v2", &lines))
}

/// `DomainControl-v1\n{domain}\n{issuer_did}\n`.
pub fn domain_control_preimage(
    domain: &str,
    issuer_did: &str,
) -> Result<Vec<u8>, AnchorClaimError> {
    let domain = canonical_domain(domain)?;
    let lines = check_fields([("domain", &domain), ("issuer_did", issuer_did)])?;
    Ok(preimage("DomainControl-v1", &lines))
}

/// DNS TXT record name for DomainControl verification.
#[must_use]
pub fn domain_control_txt_name(domain: &str) -> String {
    format!(
        "_email-verification.{}",
        domain.trim().trim_end_matches('.')
    )
}

/// Expected DNS TXT record value for a DomainControl anchor id.
#[must_use]
pub fn domain_control_txt_value(anchor_id: &str) -> String {
    let anchor_id = anchor_id.strip_prefix("chain:").unwrap_or(anchor_id);
    format!("ev-anchor=chain:{anchor_id}")
}

/// `"blake2b:" + BLAKE2b-256(preimage)`.
#[must_use]
pub fn payload_hash(preimage: &[u8]) -> String {
    let digest = crate::keyvault_core::crypto::blake2::blake2b256(preimage);
    format!("blake2b:{}", hex::encode(digest))
}

/// Decodes canonical EmailBinding v2 `keyAgreementPublicKey`.
///
/// Wire form: unpadded base64url of exactly 32 X25519 public-key bytes. Any other encoding
/// (padding, non-URL alphabet, wrong length, all-zero key) fails closed.
pub fn decode_key_agreement_public_key(
    key_agreement_public_key: &str,
) -> Result<[u8; 32], AnchorClaimError> {
    let value = key_agreement_public_key.trim();
    let bytes = crate::keyvault_core::sd::canonical_base64url_decode(value)
        .map_err(|error| AnchorClaimError::InvalidKeyAgreementPublicKey(error.to_string()))?;
    let bytes: [u8; 32] = bytes.as_slice().try_into().map_err(|_| {
        AnchorClaimError::InvalidKeyAgreementPublicKey(format!(
            "must decode to 32 bytes, got {}",
            bytes.len()
        ))
    })?;
    if bytes.iter().all(|byte| *byte == 0) {
        return Err(AnchorClaimError::InvalidKeyAgreementPublicKey(
            "must not be the all-zero X25519 public key".into(),
        ));
    }
    Ok(bytes)
}

fn canonical_key_agreement_public_key(value: &str) -> Result<String, AnchorClaimError> {
    decode_key_agreement_public_key(value)?;
    Ok(value.trim().to_string())
}

/// Checks that `record.public_payload` is exactly the EmailBinding v2 claim envelope:
/// `{"did": "...", "keyAgreementPublicKey": "<canonical base64url>"}`.
fn verify_email_binding_public_payload(
    record: &AnchorRecord,
    did: &str,
    key_agreement_public_key: &str,
) -> Result<(), AnchorClaimError> {
    let payload = record.public_payload.as_ref().ok_or_else(|| {
        AnchorClaimError::InvalidEmailBindingPublicPayload(
            "record.public_payload is required for EmailBinding anchor v2".into(),
        )
    })?;
    let object = payload.as_object().ok_or_else(|| {
        AnchorClaimError::InvalidEmailBindingPublicPayload(
            "record.public_payload must be a JSON object".into(),
        )
    })?;
    if object.len() != 2
        || !object.contains_key("did")
        || !object.contains_key("keyAgreementPublicKey")
    {
        return Err(AnchorClaimError::InvalidEmailBindingPublicPayload(
            "record.public_payload must contain exactly did and keyAgreementPublicKey".into(),
        ));
    }
    let payload_did = object
        .get("did")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            AnchorClaimError::InvalidEmailBindingPublicPayload(
                "public_payload.did must be a string".into(),
            )
        })?;
    if payload_did != did {
        return Err(AnchorClaimError::InvalidEmailBindingPublicPayload(
            "public_payload.did does not match the claim DID".into(),
        ));
    }
    let payload_key = object
        .get("keyAgreementPublicKey")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            AnchorClaimError::InvalidEmailBindingPublicPayload(
                "public_payload.keyAgreementPublicKey must be a string".into(),
            )
        })?;
    if payload_key != key_agreement_public_key {
        return Err(AnchorClaimError::InvalidEmailBindingPublicPayload(
            "public_payload.keyAgreementPublicKey does not match the claim".into(),
        ));
    }
    Ok(())
}

/// Verify the type-level claim for one Anchor record.
///
/// The caller must have already verified the record's G8 envelope and lifecycle. This function
/// checks the record type, rebuilds the type-specific payload hash, and (for DomainControl)
/// checks the supplied DNS TXT evidence. When `record.profile` is present, it also enforces the
/// exact registered host-grounded profile, issuer Host proof, subjectHost rule and record subject.
pub fn verify_anchor_type_claim(
    record: &AnchorRecord,
    context: &AnchorClaimContext<'_>,
) -> Result<(), AnchorClaimError> {
    if record.profile.is_some() {
        crate::anchor_host::verify_host_evidence_only(record, context)
            .map_err(|error| AnchorClaimError::HostEvidence(error.to_string()))?;
    }
    verify_anchor_type_claim_only(record, context)
}

pub(crate) fn verify_anchor_type_claim_only(
    record: &AnchorRecord,
    context: &AnchorClaimContext<'_>,
) -> Result<(), AnchorClaimError> {
    let expected = context.expected_type();
    if record.anchor_type.as_str() != expected {
        return Err(AnchorClaimError::TypeMismatch {
            expected,
            actual: record.anchor_type.clone(),
        });
    }
    match context {
        AnchorClaimContext::EmailBinding {
            did,
            email,
            key_agreement_public_key,
        } => {
            let key_agreement_public_key =
                canonical_key_agreement_public_key(key_agreement_public_key)?;
            let preimage =
                email_binding_preimage(did, email, &record.issuer_did, &key_agreement_public_key)?;
            verify_payload_hash(record, &preimage)?;
            verify_email_binding_public_payload(record, did, &key_agreement_public_key)
        }
        AnchorClaimContext::DomainControl {
            domain,
            txt_records,
        } => {
            let preimage = domain_control_preimage(domain, &record.issuer_did)?;
            verify_payload_hash(record, &preimage)?;
            check_domain_control_subject(record, domain)?;
            verify_domain_control_txt(record, domain, txt_records)
        }
        AnchorClaimContext::IssuedVc { vc } => crate::anchor::verify_vc_anchor_binding(vc, record)
            .map_err(|error| AnchorClaimError::InvalidIssuedVc(error.to_string())),
        AnchorClaimContext::HostIdentityAnchor {
            previous_anchor_id,
            previous_host_key_binding,
        } => verify_host_identity_anchor_claim(
            record,
            *previous_anchor_id,
            *previous_host_key_binding,
        ),
    }
}

fn verify_host_identity_anchor_claim(
    record: &AnchorRecord,
    previous_anchor_id: Option<&str>,
    previous_host_key_binding: Option<&HostKeyBinding>,
) -> Result<(), AnchorClaimError> {
    let payload = record.public_payload.as_ref().ok_or_else(|| {
        AnchorClaimError::InvalidHostIdentityAnchor(
            "record.public_payload is required for HostIdentityAnchor".into(),
        )
    })?;
    let anchor: HostIdentityAnchor = serde_json::from_value(payload.clone()).map_err(|error| {
        AnchorClaimError::InvalidHostIdentityAnchor(format!(
            "record.public_payload is not a HostIdentityAnchor: {error}"
        ))
    })?;
    if record.issuer_did != anchor.claim.host_key_binding.host_did {
        return Err(AnchorClaimError::InvalidHostIdentityAnchor(
            "record issuer_did does not match the HostKeyBinding HostDID".into(),
        ));
    }
    match record.subject.as_ref() {
        Some(AnchorSubject::Host(host_id)) if host_id == &anchor.claim.host_key_binding.host_id => {
        }
        _ => {
            return Err(AnchorClaimError::InvalidHostIdentityAnchor(
                "record subject must be Host(host_id) matching the HostKeyBinding".into(),
            ));
        }
    }
    let actual = anchor.claim.claim_hash().map_err(|error| {
        AnchorClaimError::InvalidHostIdentityAnchor(format!(
            "could not hash HostIdentityAnchor claim: {error}"
        ))
    })?;
    if record.payload_hash != actual {
        return Err(AnchorClaimError::PayloadHashMismatch {
            expected: record.payload_hash.clone(),
            actual,
        });
    }
    match (previous_anchor_id, previous_host_key_binding) {
        (None, None) => {
            if anchor.claim.previous_anchor_id.is_some() {
                return Err(AnchorClaimError::InvalidHostIdentityAnchor(
                    "update HostIdentityAnchor requires previous anchor context".into(),
                ));
            }
            anchor
                .verify_host_proof()
                .map_err(|error| AnchorClaimError::InvalidHostIdentityAnchor(error.to_string()))
        }
        (Some(previous_anchor_id), Some(previous_host_key_binding)) => anchor
            .verify_update(previous_anchor_id, previous_host_key_binding)
            .map_err(|error| AnchorClaimError::InvalidHostIdentityAnchor(error.to_string())),
        _ => Err(AnchorClaimError::InvalidHostIdentityAnchor(
            "previous anchor id and HostKeyBinding must be supplied together".into(),
        )),
    }
}

fn verify_payload_hash(record: &AnchorRecord, preimage: &[u8]) -> Result<(), AnchorClaimError> {
    let actual = payload_hash(preimage);
    if record.payload_hash != actual {
        return Err(AnchorClaimError::PayloadHashMismatch {
            expected: record.payload_hash.clone(),
            actual,
        });
    }
    Ok(())
}

fn verify_domain_control_txt(
    record: &AnchorRecord,
    domain: &str,
    txt_records: &[String],
) -> Result<(), AnchorClaimError> {
    let expected_name = domain_control_txt_name(domain);
    let expected_value = domain_control_txt_value(&record.anchor_id);
    if txt_records.is_empty() {
        return Err(AnchorClaimError::DomainControlTxtMissing);
    }
    if txt_records
        .iter()
        .any(|record| record.trim() == expected_value)
    {
        Ok(())
    } else {
        Err(AnchorClaimError::DomainControlTxtMismatch {
            expected_name,
            expected_value,
        })
    }
}

/// Verify that an AnchorRecord's typed subject matches a DomainControl domain.
///
/// DomainControl records may carry `AnchorSubject::Domain`; when present, this helper checks its
/// normalized value against the claim domain. A missing subject is left to the caller/profile.
pub fn check_domain_control_subject(
    record: &AnchorRecord,
    domain: &str,
) -> Result<(), AnchorClaimError> {
    let expected = canonical_domain(domain)?;
    match &record.subject {
        None => Ok(()),
        Some(AnchorSubject::Domain(actual)) => {
            if canonical_domain(actual)? == expected {
                Ok(())
            } else {
                Err(AnchorClaimError::InvalidField {
                    field: "subject",
                    reason: format!("expected domain {expected}, got {actual}"),
                })
            }
        }
        Some(AnchorSubject::Email(_) | AnchorSubject::Host(_)) => {
            Err(AnchorClaimError::InvalidField {
                field: "subject",
                reason: "DomainControl requires a Domain subject".into(),
            })
        }
    }
}

fn preimage(first_line: &str, lines: &[&str]) -> Vec<u8> {
    let mut out = String::new();
    out.push_str(first_line);
    out.push('\n');
    for line in lines {
        out.push_str(line);
        out.push('\n');
    }
    out.into_bytes()
}

fn check_fields<'a, const N: usize>(
    fields: [(&'static str, &'a str); N],
) -> Result<[&'a str; N], AnchorClaimError> {
    let mut out = [""; N];
    for (index, (field, value)) in fields.iter().enumerate() {
        if value.contains('\n') || value.contains('\r') {
            return Err(AnchorClaimError::InvalidField {
                field,
                reason: "must be a single line".into(),
            });
        }
        if value.trim().is_empty() {
            return Err(AnchorClaimError::InvalidField {
                field,
                reason: "must not be empty".into(),
            });
        }
        out[index] = value;
    }
    Ok(out)
}

pub(crate) fn canonical_email(email: &str) -> Result<String, AnchorClaimError> {
    if email.contains('\n') || email.contains('\r') {
        return Err(AnchorClaimError::InvalidField {
            field: "email",
            reason: "must be a single line".into(),
        });
    }
    let value = email.trim().to_lowercase();
    if value.is_empty()
        || value.matches('@').count() != 1
        || value.starts_with('@')
        || value.ends_with('@')
        || value.chars().any(char::is_whitespace)
    {
        return Err(AnchorClaimError::BadEmail);
    }
    Ok(value)
}

pub(crate) fn canonical_domain(domain: &str) -> Result<String, AnchorClaimError> {
    let value = domain.trim().to_lowercase();
    if value.is_empty()
        || value.contains('/')
        || value.contains(':')
        || value.chars().any(char::is_whitespace)
    {
        return Err(AnchorClaimError::InvalidField {
            field: "domain",
            reason: "must be a non-empty domain".into(),
        });
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::*;

    const ISSUER: &str = "did:key:z6MkIssuer";

    fn record(anchor_type: AnchorType, payload_hash: &str) -> AnchorRecord {
        AnchorRecord {
            anchor_id: "abc123".into(),
            anchor_type,
            submitter_id: 1,
            issuer_did: ISSUER.into(),
            delegated_by_did: None,
            payload_hash: payload_hash.into(),
            revoked: false,
            created_at: 1,
            valid_until: 0,
            subject: None,
            public_payload: None,
            service_id: None,
            profile: None,
            issuer_host: None,
            issuer_host_proof: None,
            subject_host: None,
        }
    }

    const KEY_AGREEMENT_PUBLIC_KEY: &str = "foWHoS3zKhJZPeXs5xtCqo157CAUMFqFKcMatb_uuhg";
    const OTHER_KEY_AGREEMENT_PUBLIC_KEY: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE";

    fn email_record() -> AnchorRecord {
        let did = "did:key:z6MkAlice";
        let email = "Alice@Test.Local";
        let preimage =
            email_binding_preimage(did, email, ISSUER, KEY_AGREEMENT_PUBLIC_KEY).expect("preimage");
        let mut record = record(AnchorType::EmailBinding, &payload_hash(&preimage));
        record.subject = Some(AnchorSubject::Email("alice@test.local".into()));
        record.public_payload = Some(serde_json::json!({
            "did": did,
            "keyAgreementPublicKey": KEY_AGREEMENT_PUBLIC_KEY,
        }));
        record
    }

    fn email_context<'a>(
        did: &'a str,
        email: &'a str,
        key_agreement_public_key: &'a str,
    ) -> AnchorClaimContext<'a> {
        AnchorClaimContext::EmailBinding {
            did,
            email,
            key_agreement_public_key,
        }
    }

    #[test]
    fn email_binding_v2_vector_is_frozen() {
        let did = "did:key:z6MkehRgf7yJbgaGfYsdoAsKdBPE3dj2CYhowQdcjqSJgvVd";
        let preimage = email_binding_preimage(
            did,
            "Alice@Example.com",
            "did:web:gateway.example",
            KEY_AGREEMENT_PUBLIC_KEY,
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(preimage.clone()).unwrap(),
            concat!(
                "EmailBinding-v2\n",
                "did:key:z6MkehRgf7yJbgaGfYsdoAsKdBPE3dj2CYhowQdcjqSJgvVd\n",
                "alice@example.com\n",
                "did:web:gateway.example\n",
                "foWHoS3zKhJZPeXs5xtCqo157CAUMFqFKcMatb_uuhg\n",
            )
        );
        assert_eq!(
            payload_hash(&preimage),
            "blake2b:403464783488ee3bdca1283a1eabe119d6a2aceac5919abbb9d817da1d177c33"
        );
        assert_eq!(
            decode_key_agreement_public_key(KEY_AGREEMENT_PUBLIC_KEY).unwrap(),
            hex::decode("7e8587a12df32a12593de5ece71b42aa8d79ec2014305a8529c31ab5bfeeba18")
                .unwrap()
                .as_slice()
        );
    }

    #[test]
    fn email_binding_v2_key_encoding_fails_closed() {
        let did = "did:key:x";
        let issuer = "did:web:gateway.example";
        // Padded base64/base64url is not the canonical unpadded base64url wire form.
        assert!(matches!(
            email_binding_preimage(
                did,
                "alice@example.com",
                issuer,
                "foWHoS3zKhJZPeXs5xtCqo157CAUMFqFKcMatb_uuhg="
            ),
            Err(AnchorClaimError::InvalidKeyAgreementPublicKey(_))
        ));
        // Standard base64 (not base64url) is rejected.
        assert!(matches!(
            email_binding_preimage(
                did,
                "alice@example.com",
                issuer,
                "foWHoS3zKhJZPeXs5xtCqo157CAUMFqFKcMatb/uuhg"
            ),
            Err(AnchorClaimError::InvalidKeyAgreementPublicKey(_))
        ));
        // Wrong length.
        assert!(matches!(
            email_binding_preimage(did, "alice@example.com", issuer, "AQEBAQ"),
            Err(AnchorClaimError::InvalidKeyAgreementPublicKey(_))
        ));
        // The all-zero X25519 public key is not a usable agreement key.
        assert!(matches!(
            email_binding_preimage(
                did,
                "alice@example.com",
                issuer,
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
            ),
            Err(AnchorClaimError::InvalidKeyAgreementPublicKey(_))
        ));
        assert!(matches!(
            email_binding_preimage(did, "alice@example.com", issuer, ""),
            Err(AnchorClaimError::InvalidKeyAgreementPublicKey(_))
        ));
    }

    #[test]
    fn email_binding_claim_verifies_and_rejects_changed_evidence() {
        let record = email_record();
        let did = "did:key:z6MkAlice";
        let email = "alice@test.local";
        verify_anchor_type_claim(
            &record,
            &email_context(did, email, KEY_AGREEMENT_PUBLIC_KEY),
        )
        .expect("valid email claim");

        assert!(matches!(
            verify_anchor_type_claim(
                &record,
                &email_context("did:key:z6MkBob", email, KEY_AGREEMENT_PUBLIC_KEY),
            ),
            Err(AnchorClaimError::PayloadHashMismatch { .. })
        ));
        assert!(matches!(
            verify_anchor_type_claim(
                &record,
                &email_context(did, email, OTHER_KEY_AGREEMENT_PUBLIC_KEY),
            ),
            Err(AnchorClaimError::PayloadHashMismatch { .. })
        ));
        // EmailBinding v1 (a four-line preimage without the key agreement key) is not accepted.
        let legacy_preimage =
            b"EmailBinding-v1\ndid:key:z6MkAlice\nalice@test.local\ndid:key:z6MkIssuer\n";
        let mut legacy_record = record.clone();
        legacy_record.payload_hash = payload_hash(legacy_preimage);
        assert!(matches!(
            verify_anchor_type_claim(
                &legacy_record,
                &email_context(did, email, KEY_AGREEMENT_PUBLIC_KEY),
            ),
            Err(AnchorClaimError::PayloadHashMismatch { .. })
        ));
    }

    #[test]
    fn email_binding_public_payload_is_part_of_the_signed_claim() {
        let record = email_record();
        let context = email_context(
            "did:key:z6MkAlice",
            "alice@test.local",
            KEY_AGREEMENT_PUBLIC_KEY,
        );

        let mut missing = record.clone();
        missing.public_payload = None;
        assert!(matches!(
            verify_anchor_type_claim(&missing, &context),
            Err(AnchorClaimError::InvalidEmailBindingPublicPayload(_))
        ));

        let mut missing_key = record.clone();
        missing_key.public_payload = Some(serde_json::json!({"did": "did:key:z6MkAlice"}));
        assert!(matches!(
            verify_anchor_type_claim(&missing_key, &context),
            Err(AnchorClaimError::InvalidEmailBindingPublicPayload(_))
        ));

        let mut wrong_key = record.clone();
        wrong_key.public_payload = Some(serde_json::json!({
            "did": "did:key:z6MkAlice",
            "keyAgreementPublicKey": OTHER_KEY_AGREEMENT_PUBLIC_KEY,
        }));
        assert!(matches!(
            verify_anchor_type_claim(&wrong_key, &context),
            Err(AnchorClaimError::InvalidEmailBindingPublicPayload(_))
        ));

        let mut wrong_did = record.clone();
        wrong_did.public_payload = Some(serde_json::json!({
            "did": "did:key:z6MkBob",
            "keyAgreementPublicKey": KEY_AGREEMENT_PUBLIC_KEY,
        }));
        assert!(matches!(
            verify_anchor_type_claim(&wrong_did, &context),
            Err(AnchorClaimError::InvalidEmailBindingPublicPayload(_))
        ));

        let mut non_string_key = record.clone();
        non_string_key.public_payload = Some(serde_json::json!({
            "did": "did:key:z6MkAlice",
            "keyAgreementPublicKey": 7,
        }));
        assert!(matches!(
            verify_anchor_type_claim(&non_string_key, &context),
            Err(AnchorClaimError::InvalidEmailBindingPublicPayload(_))
        ));

        let mut extra_field = record;
        extra_field.public_payload.as_mut().unwrap()["email"] =
            serde_json::Value::String("alice@test.local".into());
        assert!(matches!(
            verify_anchor_type_claim(&extra_field, &context),
            Err(AnchorClaimError::InvalidEmailBindingPublicPayload(_))
        ));
    }

    #[test]
    fn domain_control_claim_requires_matching_txt() {
        let preimage = domain_control_preimage("example.com", ISSUER).unwrap();
        let record = record(AnchorType::DomainControl, &payload_hash(&preimage));
        let txt = vec![domain_control_txt_value(&record.anchor_id)];
        verify_anchor_type_claim(
            &record,
            &AnchorClaimContext::DomainControl {
                domain: "example.com",
                txt_records: &txt,
            },
        )
        .expect("valid domain control claim");
        assert!(matches!(
            verify_anchor_type_claim(
                &record,
                &AnchorClaimContext::DomainControl {
                    domain: "example.com",
                    txt_records: &[],
                },
            ),
            Err(AnchorClaimError::DomainControlTxtMissing)
        ));
        let wrong = vec!["ev-anchor=chain:other".to_string()];
        assert!(matches!(
            verify_anchor_type_claim(
                &record,
                &AnchorClaimContext::DomainControl {
                    domain: "example.com",
                    txt_records: &wrong,
                },
            ),
            Err(AnchorClaimError::DomainControlTxtMismatch { .. })
        ));
    }

    #[test]
    fn type_mismatch_is_rejected() {
        let record = email_record();
        let error = verify_anchor_type_claim(
            &record,
            &AnchorClaimContext::DomainControl {
                domain: "example.com",
                txt_records: &[],
            },
        )
        .expect_err("wrong evidence type");
        assert!(matches!(error, AnchorClaimError::TypeMismatch { .. }));
    }

    #[test]
    fn issued_vc_anchor_claim_verifies_through_the_shared_binding() {
        let issuer = "did:web:issuer.example";
        let vc = VerifiableCredential {
            context: vec!["https://www.w3.org/ns/credentials/v2".into()],
            id: "urn:uuid:anchor-claim".into(),
            types: vec!["VerifiableCredential".into(), "EmailBindingVC".into()],
            issuer: issuer.into(),
            issuance_date: "2026-01-01T00:00:00Z".into(),
            expiration_date: None,
            credential_subject: serde_json::json!({"id": "did:key:subject"}),
            credential_status: None,
            proof: None,
            anchor_id: Some("anchor:issued-vc".into()),
            host_proof: None,
        };
        let payload = crate::anchor_payload_hash(&vc).unwrap();
        let record = AnchorRecord {
            anchor_id: "anchor:issued-vc".into(),
            anchor_type: AnchorType::IssuedVc,
            submitter_id: 1,
            issuer_did: issuer.into(),
            delegated_by_did: None,
            payload_hash: payload,
            revoked: false,
            created_at: 1,
            valid_until: 0,
            subject: None,
            public_payload: None,
            service_id: None,
            profile: None,
            issuer_host: None,
            issuer_host_proof: None,
            subject_host: None,
        };
        verify_anchor_type_claim(&record, &AnchorClaimContext::IssuedVc { vc: &vc })
            .expect("valid IssuedVc claim");
    }

    #[test]
    fn address_normalization_and_placeholders() {
        assert!(
            email_binding_preimage("did:key:x", "a@", ISSUER, KEY_AGREEMENT_PUBLIC_KEY).is_err()
        );
        assert!(domain_control_preimage("", ISSUER).is_err());
        assert_eq!(
            domain_control_txt_name("Example.COM."),
            "_email-verification.Example.COM"
        );
        assert_eq!(domain_control_txt_value("chain:abc"), "ev-anchor=chain:abc");
    }
}
