//! `PersonBackupEnvelope` wire format, sealing/opening and chunk-streaming helpers.

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::access::BackupAccessAuthority;
use super::crypto::{
    BACKUP_NONCE_LEN, BACKUP_NONCE_PREFIX_LEN, BACKUP_TAG_LEN, BackupAeadParams, BackupKdfParams,
    RecoveryPassphrase, aead_aad, chunk_nonce, decode_b64, decrypt_aead, encrypt_aead,
};
use super::{BackupError, BackupScope};
use crate::keyvault_core::sd::{base64url_encode, canonical_json};

/// Backup envelope profile/version.
pub const PERSON_BACKUP_ENVELOPE_PROFILE: &str = "did-ddk.person-backup-envelope/v1";
/// Default plaintext chunk size for full backups.
pub const BACKUP_DEFAULT_CHUNK_SIZE: u32 = 1024 * 1024;
const OWNER_SIGNATURE_DOMAIN: &[u8] = b"PersonBackupEnvelope-v1-owner\n";
const MAX_BACKUP_ID_LEN: usize = 512;
const OWNER_SIGNATURE_HEX_LEN: usize = 128;

/// One ordered chunk of a full backup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupChunk {
    /// Zero-based chunk index.
    pub index: u32,
    /// Canonical unpadded base64url of the XChaCha20-Poly1305 chunk ciphertext (with tag).
    pub ciphertext: String,
}

/// Person-level encrypted backup envelope.
///
/// `Identity` scope uses one single AEAD ciphertext and one nonce. `Full` scope uses ordered
/// chunked AEAD in the same envelope. `digest` covers the header digest plus ciphertext/chunks;
/// the optional owner signature covers profile, backup id, revision, scope, digest, owner
/// authority, the optional `recovery_authority` and the optional `backup_access_authority`
/// (each `-` when absent). See the backup/migration contract for the field dictionary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersonBackupEnvelope {
    /// Always [`PERSON_BACKUP_ENVELOPE_PROFILE`].
    pub profile: String,
    /// Opaque, unguessable backup identifier.
    pub backup_id: String,
    /// Revision, monotonic per backup_id (caller/service enforced).
    pub revision: u64,
    /// RFC3339 creation time.
    pub created_at: String,
    /// Backup scope (also bound by AEAD AAD and the payload).
    pub scope: BackupScope,
    /// Argon2id KDF parameters and random salt.
    pub kdf: BackupKdfParams,
    /// XChaCha20-Poly1305 AEAD parameters.
    pub aead: BackupAeadParams,
    /// Single ciphertext for `Identity` scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ciphertext: Option<String>,
    /// Ordered AEAD chunks for `Full` scope.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub chunks: Vec<BackupChunk>,
    /// `blake2b:<64 hex>` over the header digest and ciphertext/chunks.
    pub digest: String,
    /// Optional owner/authority Ed25519 did:key that produced `owner_signature`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_authority: Option<String>,
    /// Optional backup/migration recovery authority Ed25519 did:key.
    ///
    /// This is bound by the owner signature (the final signing-input line is this value, or
    /// `-` when absent). It must differ from `owner_authority` when both are present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_authority: Option<String>,
    /// Optional passphrase-derived, read-only backup access authority Ed25519 did:key.
    ///
    /// [`Self::seal`] and [`FullBackupSealer::new`] derive it from
    /// [`BackupAccessAuthority::derive`] (recovery passphrase + `backup_id`). It may sign
    /// GET/list authentication only and is not the Person authority. The owner signature binds
    /// it as the final `owner_signing_input` line.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_access_authority: Option<String>,
    /// Optional lowercase hex Ed25519 signature over `owner_signing_input`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_signature: Option<String>,
}

impl PersonBackupEnvelope {
    /// Seals `plaintext` into a new envelope.
    ///
    /// `Identity` produces one single AEAD. `Full` splits the plaintext into
    /// [`BACKUP_DEFAULT_CHUNK_SIZE`] chunks and uses chunked AEAD. Use
    /// [`Self::seal_full_chunked`] or [`FullBackupSealer`] for caller-defined streaming chunks.
    pub fn seal(
        scope: BackupScope,
        backup_id: impl Into<String>,
        revision: u64,
        created_at: impl Into<String>,
        plaintext: &[u8],
        passphrase: &RecoveryPassphrase,
    ) -> Result<Self, BackupError> {
        let backup_id = backup_id.into();
        let created_at = created_at.into();
        validate_envelope_metadata(scope, &backup_id, revision, &created_at)?;
        match scope {
            BackupScope::Identity => {
                let backup_access_authority =
                    BackupAccessAuthority::derive(passphrase, &backup_id)?;
                let kdf = BackupKdfParams::generate()?;
                let mut nonce = [0u8; BACKUP_NONCE_LEN];
                getrandom::fill(&mut nonce)
                    .map_err(|error| BackupError::Crypto(format!("backup nonce: {error}")))?;
                let mut envelope = Self {
                    profile: PERSON_BACKUP_ENVELOPE_PROFILE.into(),
                    backup_id,
                    revision,
                    created_at,
                    scope,
                    kdf,
                    aead: BackupAeadParams::single(nonce),
                    ciphertext: None,
                    chunks: Vec::new(),
                    digest: String::new(),
                    owner_authority: None,
                    recovery_authority: None,
                    backup_access_authority: Some(backup_access_authority.did().to_string()),
                    owner_signature: None,
                };
                let header_digest = envelope.header_digest()?;
                let key = envelope.kdf.derive_key(passphrase)?;
                let aad = aead_aad(
                    &header_digest,
                    &envelope.backup_id,
                    envelope.revision,
                    envelope.scope,
                    None,
                );
                let ciphertext = encrypt_aead(&key, &nonce, plaintext, &aad)?;
                envelope.ciphertext = Some(base64url_encode(&ciphertext));
                envelope.digest = envelope.compute_digest(&header_digest)?;
                Ok(envelope)
            }
            BackupScope::Full => {
                let chunk_size = BACKUP_DEFAULT_CHUNK_SIZE;
                let chunks: Vec<&[u8]> = if plaintext.is_empty() {
                    vec![&[][..]]
                } else {
                    plaintext.chunks(chunk_size as usize).collect()
                };
                Self::seal_full_chunked(
                    backup_id, revision, created_at, chunk_size, chunks, passphrase,
                )
            }
        }
    }

    /// Seals full-scope ordered plaintext chunks into one chunked-AEAD envelope.
    ///
    /// Every chunk except the last must be exactly `chunk_size` bytes; the last may be shorter.
    /// Callers can instead use [`FullBackupSealer`] for incremental input.
    pub fn seal_full_chunked<'a, I>(
        backup_id: impl Into<String>,
        revision: u64,
        created_at: impl Into<String>,
        chunk_size: u32,
        chunks: I,
        passphrase: &RecoveryPassphrase,
    ) -> Result<Self, BackupError>
    where
        I: IntoIterator<Item = &'a [u8]>,
    {
        let chunks: Vec<&[u8]> = chunks.into_iter().collect();
        let chunk_count = u32::try_from(chunks.len()).map_err(|_| {
            BackupError::InvalidChunks("too many chunks for a u32 chunk_count".into())
        })?;
        if chunk_count == 0 {
            return Err(BackupError::InvalidChunks(
                "a full backup requires at least one chunk".into(),
            ));
        }
        let mut sealer = FullBackupSealer::new(
            backup_id,
            revision,
            created_at,
            chunk_size,
            chunk_count,
            passphrase,
        )?;
        for chunk in chunks {
            sealer.push_chunk(chunk)?;
        }
        sealer.finish()
    }

    /// Opens and authenticates the envelope, returning the plaintext bytes.
    ///
    /// Verifies the envelope structure, digest, scope/mode agreement and all AEAD tags before
    /// returning. `Full` scope is authenticated chunk by chunk; missing, reordered, duplicated
    /// or truncated chunks are rejected.
    pub fn open(&self, passphrase: &RecoveryPassphrase) -> Result<Vec<u8>, BackupError> {
        self.validate_structure()?;
        self.verify_digest()?;
        if self.owner_signature.is_some() {
            self.verify_owner_or_recovery_signature()?;
        }
        match self.scope {
            BackupScope::Identity => {
                let header_digest = self.header_digest()?;
                let key = self.kdf.derive_key(passphrase)?;
                let nonce = self.aead.single_nonce()?;
                let ciphertext = decode_b64(
                    "ciphertext",
                    self.ciphertext.as_deref().ok_or_else(|| {
                        BackupError::InvalidEnvelope("identity ciphertext is missing".into())
                    })?,
                )?;
                if ciphertext.len() < BACKUP_TAG_LEN {
                    return Err(BackupError::DecryptionFailed);
                }
                let aad = aead_aad(
                    &header_digest,
                    &self.backup_id,
                    self.revision,
                    self.scope,
                    None,
                );
                decrypt_aead(&key, &nonce, &ciphertext, &aad)
            }
            BackupScope::Full => {
                let mut opener = FullBackupOpener::new(self, passphrase)?;
                let mut plaintext = Vec::new();
                while let Some(chunk) = opener.next_chunk()? {
                    plaintext.extend_from_slice(&chunk);
                }
                Ok(plaintext)
            }
        }
    }

    /// Computes the `blake2b:` header digest used in AAD and the envelope digest.
    pub fn header_digest(&self) -> Result<String, BackupError> {
        #[derive(Serialize)]
        struct Header<'a> {
            profile: &'a str,
            backup_id: &'a str,
            revision: u64,
            created_at: &'a str,
            scope: BackupScope,
            kdf: &'a BackupKdfParams,
            aead: &'a BackupAeadParams,
        }
        let value = serde_json::to_value(Header {
            profile: &self.profile,
            backup_id: &self.backup_id,
            revision: self.revision,
            created_at: &self.created_at,
            scope: self.scope,
            kdf: &self.kdf,
            aead: &self.aead,
        })
        .map_err(|error| BackupError::Crypto(format!("serialize backup header: {error}")))?;
        Ok(format!(
            "blake2b:{}",
            hex::encode(crate::keyvault_core::crypto::blake2::blake2b256(
                canonical_json(&value).as_bytes()
            ))
        ))
    }

    fn compute_digest(&self, header_digest: &str) -> Result<String, BackupError> {
        #[derive(Serialize)]
        struct DigestInput<'a> {
            header_digest: &'a str,
            ciphertext: Option<&'a str>,
            chunks: &'a [BackupChunk],
        }
        let value = serde_json::to_value(DigestInput {
            header_digest,
            ciphertext: self.ciphertext.as_deref(),
            chunks: &self.chunks,
        })
        .map_err(|error| BackupError::Crypto(format!("serialize backup digest input: {error}")))?;
        Ok(format!(
            "blake2b:{}",
            hex::encode(crate::keyvault_core::crypto::blake2::blake2b256(
                canonical_json(&value).as_bytes()
            ))
        ))
    }

    fn validate_header_fields(&self) -> Result<(), BackupError> {
        validate_envelope_metadata(self.scope, &self.backup_id, self.revision, &self.created_at)?;
        if self.profile != PERSON_BACKUP_ENVELOPE_PROFILE {
            return Err(BackupError::UnsupportedProfile(self.profile.clone()));
        }
        self.kdf.validate()?;
        self.aead.validate_for_scope(self.scope)?;
        Ok(())
    }

    fn validate_recovery_authority_field(
        &self,
        owner_authority: Option<&str>,
    ) -> Result<(), BackupError> {
        if let Some(recovery_authority) = &self.recovery_authority {
            crate::validate_did_field("recovery_authority", recovery_authority)
                .map_err(|error| BackupError::OwnerSignature(error.to_string()))?;
            crate::keyvault_core::crypto::decode_did_key_pubkey(recovery_authority).map_err(
                |error| {
                    BackupError::OwnerSignature(format!(
                        "recovery_authority is not an Ed25519 did:key: {error}"
                    ))
                },
            )?;
            if owner_authority == Some(recovery_authority.as_str()) {
                return Err(BackupError::OwnerSignature(
                    "recovery_authority must differ from owner_authority".into(),
                ));
            }
        }
        Ok(())
    }

    fn validate_backup_access_authority_field(
        &self,
        owner_authority: Option<&str>,
    ) -> Result<(), BackupError> {
        if let Some(backup_access_authority) = &self.backup_access_authority {
            crate::validate_did_field("backup_access_authority", backup_access_authority)
                .map_err(|error| BackupError::OwnerSignature(error.to_string()))?;
            crate::keyvault_core::crypto::decode_did_key_pubkey(backup_access_authority).map_err(
                |error| {
                    BackupError::OwnerSignature(format!(
                        "backup_access_authority is not an Ed25519 did:key: {error}"
                    ))
                },
            )?;
            if owner_authority == Some(backup_access_authority.as_str()) {
                return Err(BackupError::OwnerSignature(
                    "backup_access_authority must differ from owner_authority".into(),
                ));
            }
            if self.recovery_authority.as_deref() == Some(backup_access_authority.as_str()) {
                return Err(BackupError::OwnerSignature(
                    "backup_access_authority must differ from recovery_authority".into(),
                ));
            }
        }
        Ok(())
    }

    /// Validates envelope structure, scope/scope-mode agreement, digest format and owner
    /// metadata without performing the KDF or decryption.
    pub fn validate_structure(&self) -> Result<(), BackupError> {
        self.validate_header_fields()?;
        self.validate_recovery_authority_field(self.owner_authority.as_deref())?;
        self.validate_backup_access_authority_field(self.owner_authority.as_deref())?;
        crate::validate_blake2b_hash_field("digest", &self.digest)
            .map_err(|error| BackupError::InvalidEnvelope(error.to_string()))?;
        match self.scope {
            BackupScope::Identity => {
                if !self.chunks.is_empty() {
                    return Err(BackupError::ScopeMismatch(
                        "identity envelope must not contain chunks".into(),
                    ));
                }
                let ciphertext = self.ciphertext.as_deref().ok_or_else(|| {
                    BackupError::InvalidEnvelope("identity ciphertext is missing".into())
                })?;
                let bytes = decode_b64("ciphertext", ciphertext)?;
                if bytes.len() < BACKUP_TAG_LEN {
                    return Err(BackupError::InvalidEnvelope(
                        "identity ciphertext is shorter than the AEAD tag".into(),
                    ));
                }
            }
            BackupScope::Full => {
                if self.ciphertext.is_some() {
                    return Err(BackupError::ScopeMismatch(
                        "full envelope must not carry a single ciphertext".into(),
                    ));
                }
                let chunk_count = self.aead.chunk_count.ok_or_else(|| {
                    BackupError::InvalidEnvelope("chunked AEAD chunk_count is missing".into())
                })?;
                if self.chunks.len() != chunk_count as usize {
                    return Err(BackupError::InvalidChunks(format!(
                        "expected {chunk_count} chunks, got {}",
                        self.chunks.len()
                    )));
                }
                for (position, chunk) in self.chunks.iter().enumerate() {
                    if chunk.index != position as u32 {
                        return Err(BackupError::InvalidChunks(format!(
                            "chunk at position {position} has index {}, expected {position}",
                            chunk.index
                        )));
                    }
                    let bytes = decode_b64("chunk ciphertext", &chunk.ciphertext)?;
                    if bytes.len() < BACKUP_TAG_LEN {
                        return Err(BackupError::InvalidChunks(
                            "chunk ciphertext is shorter than the AEAD tag".into(),
                        ));
                    }
                }
            }
        }
        match (&self.owner_authority, &self.owner_signature) {
            (None, None) => {}
            (Some(authority), Some(signature)) => {
                crate::keyvault_core::crypto::decode_did_key_pubkey(authority).map_err(
                    |error| {
                        BackupError::OwnerSignature(format!(
                            "owner_authority is not an Ed25519 did:key: {error}"
                        ))
                    },
                )?;
                if signature.len() != OWNER_SIGNATURE_HEX_LEN
                    || !signature
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
                {
                    return Err(BackupError::OwnerSignature(
                        "owner_signature must be 64 lowercase hex characters".into(),
                    ));
                }
            }
            _ => {
                return Err(BackupError::OwnerSignature(
                    "owner_authority and owner_signature must be set together".into(),
                ));
            }
        }
        Ok(())
    }

    /// Recomputes and compares the envelope digest.
    pub fn verify_digest(&self) -> Result<(), BackupError> {
        crate::validate_blake2b_hash_field("digest", &self.digest)
            .map_err(|error| BackupError::InvalidEnvelope(error.to_string()))?;
        let header_digest = self.header_digest()?;
        if self.compute_digest(&header_digest)? != self.digest {
            return Err(BackupError::DigestMismatch);
        }
        Ok(())
    }

    /// Canonical owner-signature input for an explicit owner authority did:key.
    ///
    /// The caller signs these bytes with the Person authority or recovery authority key and sets
    /// `owner_authority`/`owner_signature` (hex). The input covers profile, backup id, revision,
    /// scope, digest, owner authority, `recovery_authority` and `backup_access_authority`,
    /// with `-` for either optional authority when absent. Both optional-authority lines end in LF.
    pub fn owner_signing_input(&self, owner_authority: &str) -> Result<Vec<u8>, BackupError> {
        crate::validate_did_field("owner_authority", owner_authority)
            .map_err(|error| BackupError::OwnerSignature(error.to_string()))?;
        crate::keyvault_core::crypto::decode_did_key_pubkey(owner_authority).map_err(|error| {
            BackupError::OwnerSignature(format!(
                "owner_authority is not an Ed25519 did:key: {error}"
            ))
        })?;
        self.validate_recovery_authority_field(Some(owner_authority))?;
        self.validate_backup_access_authority_field(Some(owner_authority))?;
        let mut input = Vec::new();
        input.extend_from_slice(OWNER_SIGNATURE_DOMAIN);
        input.extend_from_slice(self.profile.as_bytes());
        input.push(b'\n');
        input.extend_from_slice(self.backup_id.as_bytes());
        input.push(b'\n');
        input.extend_from_slice(self.revision.to_string().as_bytes());
        input.push(b'\n');
        input.extend_from_slice(self.scope.as_str().as_bytes());
        input.push(b'\n');
        input.extend_from_slice(self.digest.as_bytes());
        input.push(b'\n');
        input.extend_from_slice(owner_authority.as_bytes());
        input.push(b'\n');
        input.extend_from_slice(self.recovery_authority.as_deref().unwrap_or("-").as_bytes());
        input.push(b'\n');
        input.extend_from_slice(
            self.backup_access_authority
                .as_deref()
                .unwrap_or("-")
                .as_bytes(),
        );
        input.push(b'\n');
        Ok(input)
    }

    /// Attaches an owner authority did:key and a 64-byte Ed25519 signature.
    pub fn set_owner_signature(
        &mut self,
        owner_authority: impl Into<String>,
        signature: &[u8],
    ) -> Result<(), BackupError> {
        if signature.len() != 64 {
            return Err(BackupError::OwnerSignature(
                "signature must be 64 Ed25519 bytes".into(),
            ));
        }
        let owner_authority = owner_authority.into();
        self.owner_signing_input(&owner_authority)?;
        self.owner_authority = Some(owner_authority);
        self.owner_signature = Some(hex::encode(signature));
        Ok(())
    }

    /// Verifies the optional owner signature using the envelope's `owner_authority` only.
    ///
    /// Recovery-authority-signed revisions use the same signature input; use
    /// [`Self::verify_recovery_authority_signature`] or
    /// [`Self::verify_owner_or_recovery_signature`] for those.
    pub fn verify_owner_signature(&self) -> Result<(), BackupError> {
        let authority = self
            .owner_authority
            .as_deref()
            .ok_or_else(|| BackupError::OwnerSignature("owner_authority is missing".into()))?;
        self.verify_owner_signature_with(authority)
    }

    /// Verifies `owner_signature` using a supplied authority did:key.
    ///
    /// The signed bytes are always `owner_signing_input(owner_authority)` using the envelope's
    /// pinned `owner_authority` field (never the supplied authority). Pass the registered
    /// `recovery_authority` did:key to check a recovery-authority-signed revision; the recovery
    /// signer does not replace `owner_authority`.
    pub fn verify_owner_signature_with(&self, authority: &str) -> Result<(), BackupError> {
        let owner_authority = self
            .owner_authority
            .as_deref()
            .ok_or_else(|| BackupError::OwnerSignature("owner_authority is missing".into()))?;
        let signature = self
            .owner_signature
            .as_deref()
            .ok_or_else(|| BackupError::OwnerSignature("owner_signature is missing".into()))?;
        if signature.len() != OWNER_SIGNATURE_HEX_LEN {
            return Err(BackupError::OwnerSignature(
                "owner_signature must be 64 lowercase hex characters".into(),
            ));
        }
        let signature_bytes = hex::decode(signature)
            .map_err(|_| BackupError::OwnerSignature("owner_signature is not valid hex".into()))?;
        let public =
            crate::keyvault_core::crypto::decode_did_key_pubkey(authority).map_err(|error| {
                BackupError::OwnerSignature(format!("invalid signature authority: {error}"))
            })?;
        let input = self.owner_signing_input(owner_authority)?;
        if !crate::keyvault_core::crypto::ed25519::verify(&public, &input, &signature_bytes) {
            return Err(BackupError::OwnerSignature(
                "signature does not verify over the envelope owner input".into(),
            ));
        }
        Ok(())
    }

    /// Verifies `owner_signature` against the envelope's `recovery_authority` field.
    pub fn verify_recovery_authority_signature(&self) -> Result<(), BackupError> {
        let authority = self
            .recovery_authority
            .as_deref()
            .ok_or_else(|| BackupError::OwnerSignature("recovery_authority is missing".into()))?;
        self.verify_owner_signature_with(authority)
    }

    /// Verifies `owner_signature` by either `owner_authority` or a present
    /// `recovery_authority`.
    ///
    /// Both authorities verify the same `owner_signing_input(owner_authority)` bytes. `open`
    /// uses this helper so a recovery-authority-signed revision can be opened without changing
    /// the pinned owner-authority field.
    pub fn verify_owner_or_recovery_signature(&self) -> Result<(), BackupError> {
        match self.verify_owner_signature() {
            Ok(()) => Ok(()),
            Err(owner_error) => {
                if let Some(recovery_authority) = self.recovery_authority.as_deref() {
                    if self.verify_owner_signature_with(recovery_authority).is_ok() {
                        return Ok(());
                    }
                }
                Err(owner_error)
            }
        }
    }
}

fn validate_envelope_metadata(
    scope: BackupScope,
    backup_id: &str,
    revision: u64,
    created_at: &str,
) -> Result<(), BackupError> {
    let _ = scope;
    crate::validate_field("backup_id", backup_id)
        .map_err(|error| BackupError::InvalidEnvelope(error.to_string()))?;
    if backup_id.len() > MAX_BACKUP_ID_LEN {
        return Err(BackupError::InvalidEnvelope(format!(
            "backup_id must be at most {MAX_BACKUP_ID_LEN} bytes"
        )));
    }
    crate::vc::parse_rfc3339_nanos(created_at)
        .map_err(|error| BackupError::InvalidEnvelope(format!("invalid created_at: {error}")))?;
    let _ = revision;
    Ok(())
}

/// Streaming-friendly sealer for a `Full` backup envelope.
///
/// The total `chunk_count` and `chunk_size` are fixed in the header before the first chunk so
/// every chunk AAD binds them. Plaintext chunks are never retained; only ciphertext chunks are
/// accumulated in the envelope.
pub struct FullBackupSealer {
    envelope: PersonBackupEnvelope,
    key: Zeroizing<[u8; 32]>,
    header_digest: String,
    nonce_prefix: [u8; BACKUP_NONCE_PREFIX_LEN],
    chunk_size: u32,
    chunk_count: u32,
    next_index: u32,
    chunks: Vec<BackupChunk>,
}

impl FullBackupSealer {
    /// Starts a full-scope chunked envelope with the given chunk geometry.
    pub fn new(
        backup_id: impl Into<String>,
        revision: u64,
        created_at: impl Into<String>,
        chunk_size: u32,
        chunk_count: u32,
        passphrase: &RecoveryPassphrase,
    ) -> Result<Self, BackupError> {
        let backup_id = backup_id.into();
        let created_at = created_at.into();
        if chunk_size == 0 || chunk_count == 0 {
            return Err(BackupError::InvalidChunks(
                "chunk_size and chunk_count must be greater than zero".into(),
            ));
        }
        validate_envelope_metadata(BackupScope::Full, &backup_id, revision, &created_at)?;
        let backup_access_authority = BackupAccessAuthority::derive(passphrase, &backup_id)?;
        let kdf = BackupKdfParams::generate()?;
        let mut nonce_prefix = [0u8; BACKUP_NONCE_PREFIX_LEN];
        getrandom::fill(&mut nonce_prefix)
            .map_err(|error| BackupError::Crypto(format!("chunk nonce prefix: {error}")))?;
        let envelope = PersonBackupEnvelope {
            profile: PERSON_BACKUP_ENVELOPE_PROFILE.into(),
            backup_id,
            revision,
            created_at,
            scope: BackupScope::Full,
            kdf,
            aead: BackupAeadParams::chunked(nonce_prefix, chunk_size, chunk_count),
            ciphertext: None,
            chunks: Vec::new(),
            digest: String::new(),
            owner_authority: None,
            recovery_authority: None,
            backup_access_authority: Some(backup_access_authority.did().to_string()),
            owner_signature: None,
        };
        envelope.validate_header_fields()?;
        let header_digest = envelope.header_digest()?;
        let key = envelope.kdf.derive_key(passphrase)?;
        Ok(Self {
            envelope,
            key,
            header_digest,
            nonce_prefix,
            chunk_size,
            chunk_count,
            next_index: 0,
            chunks: Vec::with_capacity(chunk_count as usize),
        })
    }

    /// Number of plaintext chunks still expected.
    #[must_use]
    pub fn remaining_chunks(&self) -> u32 {
        self.chunk_count - self.next_index
    }

    /// Encrypts and appends the next plaintext chunk.
    pub fn push_chunk(&mut self, plaintext: &[u8]) -> Result<(), BackupError> {
        if self.next_index >= self.chunk_count {
            return Err(BackupError::InvalidChunks(
                "more chunks were pushed than chunk_count".into(),
            ));
        }
        let is_last = self.next_index + 1 == self.chunk_count;
        if is_last {
            if plaintext.len() > self.chunk_size as usize {
                return Err(BackupError::InvalidChunks(format!(
                    "final chunk exceeds chunk_size {}",
                    self.chunk_size
                )));
            }
        } else if plaintext.len() != self.chunk_size as usize {
            return Err(BackupError::InvalidChunks(format!(
                "non-final chunk must be exactly chunk_size {} bytes",
                self.chunk_size
            )));
        }
        let chunk_index = self.next_index;
        let nonce = chunk_nonce(&self.nonce_prefix, chunk_index);
        let aad = aead_aad(
            &self.header_digest,
            &self.envelope.backup_id,
            self.envelope.revision,
            self.envelope.scope,
            Some((chunk_index, self.chunk_count)),
        );
        let ciphertext = encrypt_aead(&self.key, &nonce, plaintext, &aad)?;
        self.chunks.push(BackupChunk {
            index: chunk_index,
            ciphertext: base64url_encode(&ciphertext),
        });
        self.next_index += 1;
        Ok(())
    }

    /// Completes the envelope. Fails closed if fewer chunks than `chunk_count` were pushed.
    pub fn finish(mut self) -> Result<PersonBackupEnvelope, BackupError> {
        if self.next_index != self.chunk_count {
            return Err(BackupError::InvalidChunks(format!(
                "expected {} chunks, sealed {}",
                self.chunk_count, self.next_index
            )));
        }
        self.envelope.chunks = self.chunks;
        self.envelope.digest = self.envelope.compute_digest(&self.header_digest)?;
        Ok(self.envelope)
    }
}

/// Streaming-friendly opener for a `Full` backup envelope.
pub struct FullBackupOpener<'a> {
    envelope: &'a PersonBackupEnvelope,
    key: Zeroizing<[u8; 32]>,
    header_digest: String,
    nonce_prefix: [u8; BACKUP_NONCE_PREFIX_LEN],
    chunk_size: u32,
    chunk_count: u32,
    next_index: u32,
}

impl<'a> FullBackupOpener<'a> {
    /// Validates and prepares a full envelope for sequential authenticated chunk reads.
    pub fn new(
        envelope: &'a PersonBackupEnvelope,
        passphrase: &RecoveryPassphrase,
    ) -> Result<Self, BackupError> {
        if envelope.scope != BackupScope::Full {
            return Err(BackupError::ScopeMismatch(
                "FullBackupOpener requires a full-scope envelope".into(),
            ));
        }
        envelope.validate_structure()?;
        envelope.verify_digest()?;
        let header_digest = envelope.header_digest()?;
        let key = envelope.kdf.derive_key(passphrase)?;
        let nonce_prefix = envelope.aead.nonce_prefix()?;
        Ok(Self {
            envelope,
            key,
            header_digest,
            nonce_prefix,
            chunk_size: envelope.aead.chunk_size.unwrap_or_default(),
            chunk_count: envelope.aead.chunk_count.unwrap_or_default(),
            next_index: 0,
        })
    }

    /// Total number of chunks in the envelope.
    #[must_use]
    pub fn chunk_count(&self) -> u32 {
        self.chunk_count
    }

    /// Number of chunks not yet read.
    #[must_use]
    pub fn remaining_chunks(&self) -> u32 {
        self.chunk_count - self.next_index
    }

    /// Decrypts and returns the next chunk, or `None` after exactly `chunk_count` chunks.
    pub fn next_chunk(&mut self) -> Result<Option<Vec<u8>>, BackupError> {
        if self.next_index >= self.chunk_count {
            return Ok(None);
        }
        let position = self.next_index as usize;
        let chunk = self.envelope.chunks.get(position).ok_or_else(|| {
            BackupError::InvalidChunks(format!("chunk {position} is missing (truncated envelope)"))
        })?;
        if chunk.index != self.next_index {
            return Err(BackupError::InvalidChunks(format!(
                "chunk at position {position} has index {}, expected {}",
                chunk.index, self.next_index
            )));
        }
        let ciphertext = decode_b64("chunk ciphertext", &chunk.ciphertext)?;
        let nonce = chunk_nonce(&self.nonce_prefix, chunk.index);
        let aad = aead_aad(
            &self.header_digest,
            &self.envelope.backup_id,
            self.envelope.revision,
            self.envelope.scope,
            Some((chunk.index, self.chunk_count)),
        );
        let plaintext = decrypt_aead(&self.key, &nonce, &ciphertext, &aad)?;
        let is_last = self.next_index + 1 == self.chunk_count;
        if is_last {
            if plaintext.len() > self.chunk_size as usize {
                return Err(BackupError::InvalidChunks(
                    "final chunk plaintext exceeds chunk_size".into(),
                ));
            }
        } else if plaintext.len() != self.chunk_size as usize {
            return Err(BackupError::InvalidChunks(
                "non-final chunk plaintext does not match chunk_size".into(),
            ));
        }
        self.next_index += 1;
        Ok(Some(plaintext))
    }
}
