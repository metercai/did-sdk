//! Recovery factors, the collection key schedule and the recovery QR format.
//!
//! [`KUnlock`] is a 32-byte CSPRNG secret. Its bytes are private, it zeroizes on drop and it has
//! no public arbitrary-byte constructor, `Clone` or serialization implementation.
//!
//! [`CollectionKeyMaterial`] derives the collection identity and keys from all of: the canonical
//! nickname, the passphrase and `KUnlock`. The catalog salt additionally binds the root key.
//! There is no passphrase-only or `KUnlock`-only entry point. The fixed schedule is:
//!
//! ```text
//! ctx          = "aimail.person-backup.key-schedule\0"
//!                || u16_be(nickname_utf8.len()) || nickname_utf8 || K_unlock
//! kdf_salt     = SHA-256("aimail.person-backup.kdf-salt\0" || ctx)
//! M            = Argon2id(P, kdf_salt, v0x13, m=65536 KiB, t=3, p=1, 32 bytes)
//! handle       = HKDF-SHA256(ikm=M, salt=empty,
//!                            info="aimail.person-backup.handle\0" || ctx, 32 bytes)
//! access_seed  = HKDF-SHA256(ikm=M, salt=handle,
//!                            info="aimail.person-backup.access\0" || handle, 32 bytes)
//! root_key     = HKDF-SHA256(ikm=M, salt=catalog_salt,
//!                            info="aimail.person-backup.root\0" || handle, 32 bytes)
//! backup_set_id = unpadded base64url(handle)
//! access_authority = Ed25519 did:key for access_seed
//! ```
//!
//! `P` is used as exact raw bytes: the existing-data path never applies the new-Profile
//! passphrase policy. [`CollectionKeyMaterial::derive`] requires a
//! [`NewProfilePassphrase`], while [`CollectionKeyMaterial::derive_existing`] requires an
//! [`ExistingPassphrase`]. Both require the canonical nickname and `KUnlock`. The result keeps
//! only the derived material in zeroizing memory for the lifetime of the value; it has no
//! `Serialize` implementation and its `Debug` redacts the seeds and root key.
//!
//! The access seed also signs access requests through
//! [`CollectionKeyMaterial::sign_access_request`] and
//! [`CollectionKeyMaterial::sign_access_request_hex`]. Signing adds no secret type, persistence or
//! serializable state.
//!
//! [`RecoveryQr`] is the one recovery QR format. Its header is the fixed two bytes `0x41 0x51`;
//! there is no version suffix or alternate layout:
//!
//! ```text
//! envelope  = header || qr_salt(16 random) || nonce(24 random)
//!             || XChaCha20-Poly1305 ciphertext || tag
//! qr_key    = Argon2id(P raw bytes, qr_salt, v0x13, m=65536 KiB, t=3, p=1, 32 bytes)
//! AAD       = header || qr_salt
//! plaintext = u8(person_id_utf8.len()) || person_id
//!             || key_id(8) || u32_be(generation) || K_unlock(32)
//! output    = unpadded Base64url(envelope)
//! ```
//!
//! A decoded QR is at most 150 bytes: a 47-byte Person ID gives exactly 200 Base64url
//! characters, and the standard 39-byte `person:<32 hex>` form gives 142 bytes / 190 characters.
//! Parsing rejects non-canonical Base64url, padding, whitespace, unknown headers, wrong envelope
//! lengths and oversized input. Opening authenticates the ciphertext and rejects wrong
//! passphrases, tampering and any plaintext with a bad Person ID length, bad UTF-8 or control
//! characters, or trailing data. Neither `Debug` nor errors reveal passphrases or plaintext
//! secrets.

use std::fmt;

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::crypto::ed25519::{public_key_from_seed, sign_with_seed};
use crate::crypto::encode_did_key;
use crate::keyvault_core::sd::{base64url_encode, canonical_base64url_decode};
use crate::nickname::CanonicalNickname;
use crate::passphrase::{ExistingPassphrase, NewProfilePassphrase, PassphraseBytes};

/// Length of a `K_unlock` secret in bytes.
pub const K_UNLOCK_BYTES: usize = 32;
/// Length of a recovery key id in bytes.
pub const RECOVERY_KEY_ID_BYTES: usize = 8;
/// Length of the per-collection catalog salt in bytes.
pub const CATALOG_SALT_BYTES: usize = 16;

/// Fixed domain label prefixing the collection key-schedule context.
pub const COLLECTION_KEY_SCHEDULE_DOMAIN: &[u8] = b"aimail.person-backup.key-schedule\0";
/// Fixed domain label prefixing the collection KDF salt hash.
pub const COLLECTION_KDF_SALT_DOMAIN: &[u8] = b"aimail.person-backup.kdf-salt\0";
/// Fixed HKDF info label for the backup-set handle.
pub const COLLECTION_HANDLE_DOMAIN: &[u8] = b"aimail.person-backup.handle\0";
/// Fixed HKDF info label for the read-only access seed.
pub const COLLECTION_ACCESS_DOMAIN: &[u8] = b"aimail.person-backup.access\0";
/// Fixed HKDF info label for the collection root key.
pub const COLLECTION_ROOT_DOMAIN: &[u8] = b"aimail.person-backup.root\0";

/// Argon2id memory cost (KiB) for the collection key schedule.
pub const COLLECTION_ARGON2_M_COST: u32 = 65_536;
/// Argon2id iteration count for the collection key schedule.
pub const COLLECTION_ARGON2_T_COST: u32 = 3;
/// Argon2id parallelism for the collection key schedule.
pub const COLLECTION_ARGON2_P_COST: u32 = 1;

/// Fixed two-byte header of the recovery QR envelope.
pub const RECOVERY_QR_HEADER: [u8; 2] = [0x41, 0x51];
/// Hard limit of the encoded recovery QR, in ASCII characters.
pub const RECOVERY_QR_MAX_CHARS: usize = 200;
/// Maximum Person ID UTF-8 byte length carried by a recovery QR.
pub const RECOVERY_QR_MAX_PERSON_ID_BYTES: usize = 47;
/// Argon2id memory cost (KiB) for encryption of the recovery QR.
pub const RECOVERY_QR_ARGON2_M_COST: u32 = 65_536;
/// Argon2id iteration count for encryption of the recovery QR.
pub const RECOVERY_QR_ARGON2_T_COST: u32 = 3;
/// Argon2id parallelism for encryption of the recovery QR.
pub const RECOVERY_QR_ARGON2_P_COST: u32 = 1;

const COLLECTION_KEY_BYTES: usize = 32;
const COLLECTION_HANDLE_BYTES: usize = 32;
const RECOVERY_QR_SALT_BYTES: usize = 16;
const RECOVERY_QR_NONCE_BYTES: usize = 24;
const RECOVERY_QR_TAG_BYTES: usize = 16;
const RECOVERY_QR_GENERATION_BYTES: usize = 4;
const RECOVERY_QR_FIXED_PLAINTEXT_BYTES: usize =
    1 + RECOVERY_KEY_ID_BYTES + RECOVERY_QR_GENERATION_BYTES + K_UNLOCK_BYTES;
const RECOVERY_QR_ENVELOPE_PREFIX_BYTES: usize =
    2 + RECOVERY_QR_SALT_BYTES + RECOVERY_QR_NONCE_BYTES;
const RECOVERY_QR_MIN_ENVELOPE_BYTES: usize = RECOVERY_QR_ENVELOPE_PREFIX_BYTES
    + RECOVERY_QR_TAG_BYTES
    + RECOVERY_QR_FIXED_PLAINTEXT_BYTES
    + 1;
const RECOVERY_QR_MAX_ENVELOPE_BYTES: usize = RECOVERY_QR_ENVELOPE_PREFIX_BYTES
    + RECOVERY_QR_TAG_BYTES
    + RECOVERY_QR_FIXED_PLAINTEXT_BYTES
    + RECOVERY_QR_MAX_PERSON_ID_BYTES;

/// Recovery factor, passphrase-opening or collection key-schedule failure.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum RecoveryFactorError {
    /// The operating system CSPRNG did not provide bytes.
    #[error("secure random bytes are unavailable")]
    EntropyUnavailable,
    /// Argon2id, HKDF or the context encoding failed.
    #[error("recovery key derivation failed")]
    KeyDerivationFailed,
    /// XChaCha20-Poly1305 encryption of a recovery QR failed.
    #[error("recovery QR encryption failed")]
    QrEncryptionFailed,
    /// XChaCha20-Poly1305 decryption failed (wrong passphrase, tampered data or wrong key).
    #[error("recovery QR decryption failed")]
    QrDecryptionFailed,
    /// The QR is not canonical unpadded Base64url.
    #[error("recovery QR is not canonical unpadded Base64url")]
    InvalidQrEncoding,
    /// The encoded QR is longer than 200 characters.
    #[error("recovery QR exceeds the {RECOVERY_QR_MAX_CHARS}-character limit")]
    QrTooLong,
    /// The decoded envelope length is outside the accepted range.
    #[error("recovery QR has an invalid envelope length")]
    InvalidQrLength,
    /// The fixed two-byte header is unknown.
    #[error("recovery QR has an unknown header")]
    UnsupportedQrHeader,
    /// The caller-supplied Person ID is empty, too long or contains a control character.
    #[error(
        "person_id must be 1..={RECOVERY_QR_MAX_PERSON_ID_BYTES} UTF-8 bytes without control characters"
    )]
    InvalidPersonId,
    /// The authenticated QR plaintext is malformed.
    #[error("recovery QR plaintext is malformed")]
    InvalidQrPlaintext,
}

impl RecoveryFactorError {
    /// Stable machine-readable error code.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::EntropyUnavailable => "recovery_entropy_unavailable",
            Self::KeyDerivationFailed => "recovery_key_derivation_failed",
            Self::QrEncryptionFailed => "recovery_qr_encryption_failed",
            Self::QrDecryptionFailed => "recovery_qr_decryption_failed",
            Self::InvalidQrEncoding => "recovery_qr_invalid_encoding",
            Self::QrTooLong => "recovery_qr_too_long",
            Self::InvalidQrLength => "recovery_qr_invalid_length",
            Self::UnsupportedQrHeader => "recovery_qr_unsupported_header",
            Self::InvalidPersonId => "recovery_qr_invalid_person_id",
            Self::InvalidQrPlaintext => "recovery_qr_invalid_plaintext",
        }
    }
}

/// A 32-byte `K_unlock` secret.
///
/// New collections use [`KUnlock::generate`]. [`KUnlock::from_device_store_bytes`] exists only
/// to reload the same secret from a device-bound protected store; it must never be used to
/// persist or transfer the secret anywhere else. The bytes are private, zeroized on drop, never
/// rendered by `Debug`, and this type is neither `Clone` nor serializable.
pub struct KUnlock(Zeroizing<[u8; K_UNLOCK_BYTES]>);

impl KUnlock {
    /// Generates exactly 32 random bytes from the operating system CSPRNG.
    pub fn generate() -> Result<Self, RecoveryFactorError> {
        let mut unlock = Self(Zeroizing::new([0u8; K_UNLOCK_BYTES]));
        getrandom::fill(&mut unlock.0[..]).map_err(|_| RecoveryFactorError::EntropyUnavailable)?;
        Ok(unlock)
    }

    /// Copies the secret bytes for storage in a device-bound, non-exported protected store.
    ///
    /// The copy is zeroizing. Callers must not write it to ordinary application storage, logs,
    /// backups, snapshots or any exported key vault.
    #[must_use]
    pub fn copy_for_device_store(&self) -> Zeroizing<[u8; K_UNLOCK_BYTES]> {
        Zeroizing::new(*self.as_bytes())
    }

    /// Reloads a `K_unlock` previously copied for a device-bound protected store.
    ///
    /// This constructor is not for creating a new collection; use [`Self::generate`] for that.
    #[must_use]
    pub fn from_device_store_bytes(bytes: [u8; K_UNLOCK_BYTES]) -> Self {
        Self::from_bytes(bytes)
    }

    pub(crate) fn from_bytes(bytes: [u8; K_UNLOCK_BYTES]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub(crate) fn as_bytes(&self) -> &[u8; K_UNLOCK_BYTES] {
        &self.0
    }
}

impl fmt::Debug for KUnlock {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("KUnlock(<redacted>)")
    }
}

/// Opaque 8-byte identifier for a recovered `K_unlock`/recovery generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RecoveryKeyId([u8; RECOVERY_KEY_ID_BYTES]);

impl RecoveryKeyId {
    /// Generates a fresh random key id.
    pub fn generate() -> Result<Self, RecoveryFactorError> {
        let mut bytes = [0u8; RECOVERY_KEY_ID_BYTES];
        getrandom::fill(&mut bytes).map_err(|_| RecoveryFactorError::EntropyUnavailable)?;
        Ok(Self(bytes))
    }

    /// Wraps exactly 8 id bytes.
    #[must_use]
    pub fn from_bytes(bytes: [u8; RECOVERY_KEY_ID_BYTES]) -> Self {
        Self(bytes)
    }

    /// Borrows the 8 id bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; RECOVERY_KEY_ID_BYTES] {
        &self.0
    }

    /// Lowercase hexadecimal form of the id.
    #[must_use]
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }
}

impl fmt::Display for RecoveryKeyId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&hex::encode(self.0))
    }
}

#[derive(Clone, Copy)]
struct KdfCost {
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
}

const COLLECTION_KDF_COST: KdfCost = KdfCost {
    m_cost: COLLECTION_ARGON2_M_COST,
    t_cost: COLLECTION_ARGON2_T_COST,
    p_cost: COLLECTION_ARGON2_P_COST,
};

#[cfg(test)]
const TEST_COLLECTION_KDF_COST: KdfCost = KdfCost {
    m_cost: 8,
    t_cost: 1,
    p_cost: 1,
};

/// Derived material for one collection, bound to nickname, passphrase and `K_unlock`.
///
/// The value holds the backup-set handle, access seed and root key derived by the fixed
/// schedule documented at the module level. It has no `Serialize` implementation and no `Clone`
/// implementation, and its `Debug` redacts the access seed and root key. Callers must not
/// persist its fields outside the live operation that needs them.
pub struct CollectionKeyMaterial {
    handle: [u8; COLLECTION_HANDLE_BYTES],
    backup_set_id: String,
    access_seed: Zeroizing<[u8; COLLECTION_KEY_BYTES]>,
    access_authority: String,
    root_key: Zeroizing<[u8; COLLECTION_KEY_BYTES]>,
}

impl CollectionKeyMaterial {
    /// Derives collection material for creating a new Profile/collection.
    ///
    /// This requires a validated [`NewProfilePassphrase`], a [`KUnlock`], the canonical
    /// nickname and a 16-byte catalog salt. There is no passphrase-only or `K_unlock`-only
    /// variant.
    pub fn derive(
        nickname: &CanonicalNickname,
        passphrase: &NewProfilePassphrase,
        unlock: &KUnlock,
        catalog_salt: &[u8; CATALOG_SALT_BYTES],
    ) -> Result<Self, RecoveryFactorError> {
        Self::derive_internal(
            nickname,
            passphrase.as_bytes(),
            unlock,
            catalog_salt,
            COLLECTION_KDF_COST,
        )
    }

    /// Derives collection material for opening existing data.
    ///
    /// The passphrase is treated as exact bytes and is not checked against the new-Profile
    /// policy. The same nickname, `K_unlock` and catalog salt are still required.
    pub fn derive_existing(
        nickname: &CanonicalNickname,
        passphrase: &ExistingPassphrase,
        unlock: &KUnlock,
        catalog_salt: &[u8; CATALOG_SALT_BYTES],
    ) -> Result<Self, RecoveryFactorError> {
        Self::derive_internal(
            nickname,
            passphrase.as_bytes(),
            unlock,
            catalog_salt,
            COLLECTION_KDF_COST,
        )
    }

    /// 32-byte backup-set handle.
    #[must_use]
    pub fn handle(&self) -> &[u8; COLLECTION_HANDLE_BYTES] {
        &self.handle
    }

    /// Canonical unpadded Base64url encoding of [`Self::handle`].
    #[must_use]
    pub fn backup_set_id(&self) -> &str {
        &self.backup_set_id
    }

    /// 32-byte private seed of the read-only access authority.
    #[must_use]
    pub fn access_seed(&self) -> &[u8; COLLECTION_KEY_BYTES] {
        &self.access_seed
    }

    /// Public Ed25519 `did:key` access authority derived from [`Self::access_seed`].
    #[must_use]
    pub fn access_authority(&self) -> &str {
        &self.access_authority
    }

    /// Signs an access-request message with the collection access authority.
    ///
    /// The Ed25519 signature uses the existing derived access seed, which is never exposed or
    /// persisted. Callers must apply their own domain separation to access-request messages.
    #[must_use]
    pub fn sign_access_request(&self, message: &[u8]) -> [u8; 64] {
        let signature = sign_with_seed(self.access_seed(), message);
        let mut signature_bytes = [0u8; 64];
        signature_bytes.copy_from_slice(&signature);
        signature_bytes
    }

    /// Lowercase hexadecimal form of [`Self::sign_access_request`].
    #[must_use]
    pub fn sign_access_request_hex(&self, message: &[u8]) -> String {
        hex::encode(self.sign_access_request(message))
    }

    /// 32-byte collection root key bound to the catalog salt.
    #[must_use]
    pub fn root_key(&self) -> &[u8; COLLECTION_KEY_BYTES] {
        &self.root_key
    }

    fn derive_internal(
        nickname: &CanonicalNickname,
        passphrase: &[u8],
        unlock: &KUnlock,
        catalog_salt: &[u8; CATALOG_SALT_BYTES],
        cost: KdfCost,
    ) -> Result<Self, RecoveryFactorError> {
        let nickname = nickname.as_str().as_bytes();
        let nickname_len =
            u16::try_from(nickname.len()).map_err(|_| RecoveryFactorError::KeyDerivationFailed)?;

        let mut ctx = Zeroizing::new(Vec::with_capacity(
            COLLECTION_KEY_SCHEDULE_DOMAIN.len() + 2 + nickname.len() + K_UNLOCK_BYTES,
        ));
        ctx.extend_from_slice(COLLECTION_KEY_SCHEDULE_DOMAIN);
        ctx.extend_from_slice(&nickname_len.to_be_bytes());
        ctx.extend_from_slice(nickname);
        ctx.extend_from_slice(unlock.as_bytes());

        let mut salt_hasher = Sha256::new();
        salt_hasher.update(COLLECTION_KDF_SALT_DOMAIN);
        salt_hasher.update(&ctx[..]);
        let kdf_salt: Zeroizing<[u8; 32]> = Zeroizing::new(salt_hasher.finalize().into());

        let params = Params::new(
            cost.m_cost,
            cost.t_cost,
            cost.p_cost,
            Some(COLLECTION_KEY_BYTES),
        )
        .map_err(|_| RecoveryFactorError::KeyDerivationFailed)?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut master = Zeroizing::new([0u8; COLLECTION_KEY_BYTES]);
        argon2
            .hash_password_into(passphrase, &kdf_salt[..], &mut master[..])
            .map_err(|_| RecoveryFactorError::KeyDerivationFailed)?;

        let mut handle_info = Zeroizing::new(Vec::with_capacity(
            COLLECTION_HANDLE_DOMAIN.len() + ctx.len(),
        ));
        handle_info.extend_from_slice(COLLECTION_HANDLE_DOMAIN);
        handle_info.extend_from_slice(&ctx[..]);
        let handle = hkdf_expand(&master[..], None, &handle_info[..])?;

        let mut access_info = Vec::with_capacity(COLLECTION_ACCESS_DOMAIN.len() + handle.len());
        access_info.extend_from_slice(COLLECTION_ACCESS_DOMAIN);
        access_info.extend_from_slice(&handle[..]);
        let access_seed = hkdf_expand(&master[..], Some(&handle[..]), &access_info)?;

        let mut root_info = Vec::with_capacity(COLLECTION_ROOT_DOMAIN.len() + handle.len());
        root_info.extend_from_slice(COLLECTION_ROOT_DOMAIN);
        root_info.extend_from_slice(&handle[..]);
        let root_key = hkdf_expand(&master[..], Some(&catalog_salt[..]), &root_info)?;

        let public_key = public_key_from_seed(&access_seed);
        let access_authority = encode_did_key(&public_key);
        let backup_set_id = base64url_encode(&handle[..]);

        Ok(Self {
            handle: *handle,
            backup_set_id,
            access_seed,
            access_authority,
            root_key,
        })
    }
}

impl fmt::Debug for CollectionKeyMaterial {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CollectionKeyMaterial")
            .field("backup_set_id", &self.backup_set_id)
            .field("access_authority", &self.access_authority)
            .field("access_seed", &"<redacted>")
            .field("root_key", &"<redacted>")
            .finish()
    }
}

fn hkdf_expand(
    ikm: &[u8],
    salt: Option<&[u8]>,
    info: &[u8],
) -> Result<Zeroizing<[u8; COLLECTION_KEY_BYTES]>, RecoveryFactorError> {
    let hkdf = Hkdf::<Sha256>::new(salt, ikm);
    let mut output = Zeroizing::new([0u8; COLLECTION_KEY_BYTES]);
    hkdf.expand(info, &mut output[..])
        .map_err(|_| RecoveryFactorError::KeyDerivationFailed)?;
    Ok(output)
}

/// Validated encoded recovery QR.
///
/// Construct with [`RecoveryQr::seal`] or [`RecoveryQr::parse`]. The encoded value is
/// ciphertext, but `Debug` still shows only its length rather than its contents.
#[derive(Clone, PartialEq, Eq)]
pub struct RecoveryQr(String);

impl RecoveryQr {
    /// Encrypts a recovery payload into a fresh QR.
    ///
    /// The caller supplies the collection's `KUnlock`. `qr_salt` and the XChaCha20-Poly1305
    /// nonce are generated by the operating system CSPRNG.
    /// The returned string is unpadded Base64url and never exceeds 200 characters.
    pub fn seal(
        passphrase: &NewProfilePassphrase,
        unlock: &KUnlock,
        person_id: &str,
        key_id: RecoveryKeyId,
        generation: u32,
    ) -> Result<Self, RecoveryFactorError> {
        let mut qr_salt = [0u8; RECOVERY_QR_SALT_BYTES];
        getrandom::fill(&mut qr_salt).map_err(|_| RecoveryFactorError::EntropyUnavailable)?;
        let mut nonce = [0u8; RECOVERY_QR_NONCE_BYTES];
        getrandom::fill(&mut nonce).map_err(|_| RecoveryFactorError::EntropyUnavailable)?;
        seal_with_material(
            passphrase.as_bytes(),
            unlock,
            person_id,
            key_id,
            generation,
            &qr_salt,
            &nonce,
        )
    }

    /// Strictly parses and validates an encoded QR without trimming it.
    ///
    /// This checks the character limit, ASCII/Base64url canonical form, decoded envelope length
    /// and fixed header. It does not decrypt; [`Self::open`] authenticates the payload and the
    /// exact plaintext length.
    pub fn parse(encoded: impl AsRef<str>) -> Result<Self, RecoveryFactorError> {
        let encoded = encoded.as_ref();
        decode_checked(encoded)?;
        Ok(Self(encoded.to_owned()))
    }

    /// Decrypts and validates this QR using an existing-data passphrase.
    ///
    /// No new-Profile passphrase policy or zxcvbn check is applied. The passphrase bytes are
    /// used exactly as supplied. Wrong passphrases, tampering and malformed plaintext all fail
    /// with typed errors. The returned value owns the decrypted `K_unlock`.
    pub fn open(
        &self,
        passphrase: &ExistingPassphrase,
    ) -> Result<OpenedRecoveryQr, RecoveryFactorError> {
        let envelope = decode_checked(&self.0)?;
        let mut qr_salt = [0u8; RECOVERY_QR_SALT_BYTES];
        qr_salt.copy_from_slice(&envelope[2..2 + RECOVERY_QR_SALT_BYTES]);
        let mut nonce = [0u8; RECOVERY_QR_NONCE_BYTES];
        nonce.copy_from_slice(
            &envelope[2 + RECOVERY_QR_SALT_BYTES..RECOVERY_QR_ENVELOPE_PREFIX_BYTES],
        );
        let aad = &envelope[..2 + RECOVERY_QR_SALT_BYTES];
        let ciphertext = &envelope[RECOVERY_QR_ENVELOPE_PREFIX_BYTES..];

        let key = derive_recovery_qr_key(passphrase.as_bytes(), &qr_salt)?;
        let cipher = XChaCha20Poly1305::new(Key::from_slice(&key[..]));
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    XNonce::from_slice(&nonce),
                    Payload {
                        msg: ciphertext,
                        aad,
                    },
                )
                .map_err(|_| RecoveryFactorError::QrDecryptionFailed)?,
        );
        parse_qr_plaintext(&plaintext)
    }

    /// Borrows the encoded QR string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for RecoveryQr {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RecoveryQr")
            .field("encoded_len", &self.0.len())
            .finish()
    }
}

/// Decrypted and validated recovery QR contents.
///
/// The owned [`KUnlock`] is redacted by `Debug`; the other fields are non-secret recovery
/// metadata carried by the QR.
pub struct OpenedRecoveryQr {
    person_id: String,
    key_id: RecoveryKeyId,
    generation: u32,
    unlock: KUnlock,
}

impl OpenedRecoveryQr {
    /// Person ID hint carried by the QR.
    #[must_use]
    pub fn person_id(&self) -> &str {
        &self.person_id
    }

    /// Recovery key id carried by the QR.
    #[must_use]
    pub fn key_id(&self) -> &RecoveryKeyId {
        &self.key_id
    }

    /// Recovery generation carried by the QR.
    #[must_use]
    pub fn generation(&self) -> u32 {
        self.generation
    }

    /// Borrows the decrypted `K_unlock`.
    #[must_use]
    pub fn unlock(&self) -> &KUnlock {
        &self.unlock
    }

    /// Consumes the opened QR and returns its `K_unlock`.
    #[must_use]
    pub fn into_unlock(self) -> KUnlock {
        self.unlock
    }
}

impl fmt::Debug for OpenedRecoveryQr {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OpenedRecoveryQr")
            .field("person_id", &self.person_id)
            .field("key_id", &self.key_id)
            .field("generation", &self.generation)
            .field("unlock", &"<redacted>")
            .finish()
    }
}

fn decode_checked(encoded: &str) -> Result<Vec<u8>, RecoveryFactorError> {
    if encoded.len() > RECOVERY_QR_MAX_CHARS {
        return Err(RecoveryFactorError::QrTooLong);
    }
    if !encoded.is_ascii() {
        return Err(RecoveryFactorError::InvalidQrEncoding);
    }
    let envelope =
        canonical_base64url_decode(encoded).map_err(|_| RecoveryFactorError::InvalidQrEncoding)?;
    if !(RECOVERY_QR_MIN_ENVELOPE_BYTES..=RECOVERY_QR_MAX_ENVELOPE_BYTES).contains(&envelope.len())
    {
        return Err(RecoveryFactorError::InvalidQrLength);
    }
    if envelope[0] != RECOVERY_QR_HEADER[0] || envelope[1] != RECOVERY_QR_HEADER[1] {
        return Err(RecoveryFactorError::UnsupportedQrHeader);
    }
    Ok(envelope)
}

fn validate_qr_person_id(person_id: &str) -> Result<(), RecoveryFactorError> {
    let bytes = person_id.as_bytes();
    if bytes.is_empty()
        || bytes.len() > RECOVERY_QR_MAX_PERSON_ID_BYTES
        || !bytes.iter().all(|byte| (0x21..=0x7e).contains(byte))
    {
        return Err(RecoveryFactorError::InvalidPersonId);
    }
    Ok(())
}

fn derive_recovery_qr_key(
    passphrase: &[u8],
    qr_salt: &[u8],
) -> Result<Zeroizing<[u8; COLLECTION_KEY_BYTES]>, RecoveryFactorError> {
    let params = Params::new(
        RECOVERY_QR_ARGON2_M_COST,
        RECOVERY_QR_ARGON2_T_COST,
        RECOVERY_QR_ARGON2_P_COST,
        Some(COLLECTION_KEY_BYTES),
    )
    .map_err(|_| RecoveryFactorError::KeyDerivationFailed)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; COLLECTION_KEY_BYTES]);
    argon2
        .hash_password_into(passphrase, qr_salt, &mut key[..])
        .map_err(|_| RecoveryFactorError::KeyDerivationFailed)?;
    Ok(key)
}

fn seal_with_material(
    passphrase: &[u8],
    unlock: &KUnlock,
    person_id: &str,
    key_id: RecoveryKeyId,
    generation: u32,
    qr_salt: &[u8; RECOVERY_QR_SALT_BYTES],
    nonce: &[u8; RECOVERY_QR_NONCE_BYTES],
) -> Result<RecoveryQr, RecoveryFactorError> {
    validate_qr_person_id(person_id)?;
    let person_id_len =
        u8::try_from(person_id.len()).map_err(|_| RecoveryFactorError::InvalidPersonId)?;

    let key = derive_recovery_qr_key(passphrase, qr_salt)?;
    let mut plaintext = Zeroizing::new(Vec::with_capacity(
        RECOVERY_QR_FIXED_PLAINTEXT_BYTES + usize::from(person_id_len),
    ));
    plaintext.push(person_id_len);
    plaintext.extend_from_slice(person_id.as_bytes());
    plaintext.extend_from_slice(key_id.as_bytes());
    plaintext.extend_from_slice(&generation.to_be_bytes());
    plaintext.extend_from_slice(unlock.as_bytes());

    let mut aad = Vec::with_capacity(2 + RECOVERY_QR_SALT_BYTES);
    aad.extend_from_slice(&RECOVERY_QR_HEADER);
    aad.extend_from_slice(qr_salt);

    let cipher = XChaCha20Poly1305::new(Key::from_slice(&key[..]));
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: &plaintext[..],
                aad: &aad,
            },
        )
        .map_err(|_| RecoveryFactorError::QrEncryptionFailed)?;

    let mut envelope = Vec::with_capacity(RECOVERY_QR_ENVELOPE_PREFIX_BYTES + ciphertext.len());
    envelope.extend_from_slice(&RECOVERY_QR_HEADER);
    envelope.extend_from_slice(qr_salt);
    envelope.extend_from_slice(nonce);
    envelope.extend_from_slice(&ciphertext);
    RecoveryQr::parse(base64url_encode(&envelope))
}

fn parse_qr_plaintext(plaintext: &[u8]) -> Result<OpenedRecoveryQr, RecoveryFactorError> {
    let Some(&person_id_len) = plaintext.first() else {
        return Err(RecoveryFactorError::InvalidQrPlaintext);
    };
    let person_id_len = usize::from(person_id_len);
    if !(1..=RECOVERY_QR_MAX_PERSON_ID_BYTES).contains(&person_id_len) {
        return Err(RecoveryFactorError::InvalidQrPlaintext);
    }
    if plaintext.len() != RECOVERY_QR_FIXED_PLAINTEXT_BYTES + person_id_len {
        return Err(RecoveryFactorError::InvalidQrPlaintext);
    }

    let person_end = 1 + person_id_len;
    let person_id = std::str::from_utf8(&plaintext[1..person_end])
        .map_err(|_| RecoveryFactorError::InvalidQrPlaintext)?;
    if !person_id.bytes().all(|byte| (0x21..=0x7e).contains(&byte)) {
        return Err(RecoveryFactorError::InvalidQrPlaintext);
    }

    let key_end = person_end + RECOVERY_KEY_ID_BYTES;
    let key_id_bytes: [u8; RECOVERY_KEY_ID_BYTES] = plaintext[person_end..key_end]
        .try_into()
        .map_err(|_| RecoveryFactorError::InvalidQrPlaintext)?;
    let key_id = RecoveryKeyId::from_bytes(key_id_bytes);

    let generation_end = key_end + RECOVERY_QR_GENERATION_BYTES;
    let generation_bytes: [u8; RECOVERY_QR_GENERATION_BYTES] = plaintext[key_end..generation_end]
        .try_into()
        .map_err(|_| RecoveryFactorError::InvalidQrPlaintext)?;
    let generation = u32::from_be_bytes(generation_bytes);

    let unlock_end = generation_end + K_UNLOCK_BYTES;
    let unlock_bytes: [u8; K_UNLOCK_BYTES] = plaintext[generation_end..unlock_end]
        .try_into()
        .map_err(|_| RecoveryFactorError::InvalidQrPlaintext)?;
    Ok(OpenedRecoveryQr {
        person_id: person_id.to_owned(),
        key_id,
        generation,
        unlock: KUnlock::from_bytes(unlock_bytes),
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::*;
    use crate::passphrase::{PassphraseContext, PassphraseError};

    const NICKNAME: &str = "Alice";
    const PASSPHRASE: &str = "wN4@qT8#xR2!vK7$";
    const CATALOG_SALT: [u8; CATALOG_SALT_BYTES] = [0x5A; CATALOG_SALT_BYTES];
    const STANDARD_PERSON_ID: &str = "person:00112233445566778899aabbccddeeff";
    const EXPECTED_BASELINE_HANDLE: &str =
        "a6e0a077d342f646ca42c5d8781f88473b5c03c4bc91a2cd1439611dc2ed565f";
    const EXPECTED_BASELINE_BACKUP_SET_ID: &str = "puCgd9NC9kbKQsXYeB-IRztcA8S8kaLNFDlhHcLtVl8";
    const EXPECTED_BASELINE_ACCESS_SEED: &str =
        "31c5124d302b4b41aea87e563ac4313d93efef6a6fba52e5e969d487f3dfdb24";
    const EXPECTED_BASELINE_ACCESS_AUTHORITY: &str =
        "did:key:z6MkfGPLhynn1CJDj7STUZ1eogj7dnuzDMKX7ug9xUo9MXg4";
    const EXPECTED_BASELINE_ROOT_KEY: &str =
        "458ef6d4d27ec3abf3fdc4b53b46db9ad0341aac250aeda0fcfc3b9cb5712686";
    const EXPECTED_FIXED_QR: &str = concat!(
        "QVEzMzMzMzMzMzMzMzMzMzMzREREREREREREREREREREREREREREREREowlYBPqOYKcSuK2hCXivKJyAtdEZaC7fA-uwEHtTS3CWBiCm8Ht7jY_vkllWQhvtHoZhDlMeVQd_t3Ur5oC9",
        "VkE4KAgJb7XWsk7INIG2Zu8r6K78TFEPqICiC-oeIHyyQPxdmw",
    );
    const FIXED_QR_SALT: [u8; RECOVERY_QR_SALT_BYTES] = [0x33; RECOVERY_QR_SALT_BYTES];
    const FIXED_QR_NONCE: [u8; RECOVERY_QR_NONCE_BYTES] = [0x44; RECOVERY_QR_NONCE_BYTES];
    const FIXED_KEY_ID: [u8; RECOVERY_KEY_ID_BYTES] = [0x22; RECOVERY_KEY_ID_BYTES];

    fn nickname(value: &str) -> CanonicalNickname {
        CanonicalNickname::parse(value).unwrap()
    }

    fn unlock(byte: u8) -> KUnlock {
        KUnlock::from_bytes([byte; K_UNLOCK_BYTES])
    }

    fn new_passphrase() -> NewProfilePassphrase {
        let context = PassphraseContext::new(nickname(NICKNAME));
        NewProfilePassphrase::new(PASSPHRASE, &context).unwrap()
    }

    fn test_cost_material(
        nickname_value: &str,
        passphrase: &ExistingPassphrase,
        unlock_value: &KUnlock,
        catalog_salt: &[u8; CATALOG_SALT_BYTES],
    ) -> CollectionKeyMaterial {
        CollectionKeyMaterial::derive_internal(
            &nickname(nickname_value),
            passphrase.as_bytes(),
            unlock_value,
            catalog_salt,
            TEST_COLLECTION_KDF_COST,
        )
        .unwrap()
    }

    fn fixed_qr(person_id: &str, generation: u32) -> (RecoveryQr, KUnlock) {
        let unlock_value = unlock(0x11);
        let qr = seal_with_material(
            PASSPHRASE.as_bytes(),
            &unlock_value,
            person_id,
            RecoveryKeyId::from_bytes(FIXED_KEY_ID),
            generation,
            &FIXED_QR_SALT,
            &FIXED_QR_NONCE,
        )
        .unwrap();
        (qr, unlock_value)
    }

    fn raw_plaintext(person_id: &str, generation: u32) -> Vec<u8> {
        let mut plaintext = Vec::new();
        plaintext.push(u8::try_from(person_id.len()).unwrap());
        plaintext.extend_from_slice(person_id.as_bytes());
        plaintext.extend_from_slice(&FIXED_KEY_ID);
        plaintext.extend_from_slice(&generation.to_be_bytes());
        plaintext.extend_from_slice(&[0x11; K_UNLOCK_BYTES]);
        plaintext
    }

    #[test]
    fn kunlock_generates_exactly_32_random_bytes_and_has_redacted_debug() {
        let first = KUnlock::generate().unwrap();
        let second = KUnlock::generate().unwrap();
        assert_eq!(first.as_bytes().len(), K_UNLOCK_BYTES);
        assert_ne!(first.as_bytes(), second.as_bytes());

        let fixed = unlock(0xAB);
        assert_eq!(fixed.as_bytes(), &[0xAB; K_UNLOCK_BYTES]);
        let debug = format!("{fixed:?}");
        assert_eq!(debug, "KUnlock(<redacted>)");
        assert!(!debug.contains("abababab"));
    }

    #[test]
    fn kunlock_device_store_roundtrip_keeps_exact_bytes_private_in_debug() {
        let unlock = KUnlock::generate().unwrap();
        let bytes = unlock.copy_for_device_store();
        let restored = KUnlock::from_device_store_bytes(*bytes);
        assert_eq!(unlock.as_bytes(), restored.as_bytes());
        let debug = format!("{restored:?}");
        assert_eq!(debug, "KUnlock(<redacted>)");
        assert!(!debug.contains(&hex::encode(unlock.as_bytes())));
    }

    #[test]
    fn recovery_key_id_is_eight_random_bytes() {
        let first = RecoveryKeyId::generate().unwrap();
        let second = RecoveryKeyId::generate().unwrap();
        assert_eq!(first.as_bytes().len(), RECOVERY_KEY_ID_BYTES);
        assert_ne!(first.as_bytes(), second.as_bytes());

        let fixed = RecoveryKeyId::from_bytes([0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]);
        assert_eq!(fixed.to_hex(), "0102030405060708");
        assert_eq!(fixed.to_string(), "0102030405060708");
    }

    #[test]
    fn baseline_schedule_matches_pinned_vector() {
        let passphrase = new_passphrase();
        let existing = ExistingPassphrase::new(PASSPHRASE);
        let nickname = nickname(NICKNAME);
        let unlock_value = unlock(0x42);

        let from_new =
            CollectionKeyMaterial::derive(&nickname, &passphrase, &unlock_value, &CATALOG_SALT)
                .unwrap();
        let from_existing = CollectionKeyMaterial::derive_existing(
            &nickname,
            &existing,
            &unlock_value,
            &CATALOG_SALT,
        )
        .unwrap();

        assert_eq!(from_new.handle(), from_existing.handle());
        assert_eq!(from_new.backup_set_id(), from_existing.backup_set_id());
        assert_eq!(from_new.access_seed(), from_existing.access_seed());
        assert_eq!(
            from_new.access_authority(),
            from_existing.access_authority()
        );
        assert_eq!(from_new.root_key(), from_existing.root_key());

        assert_eq!(hex::encode(from_new.handle()), EXPECTED_BASELINE_HANDLE);
        assert_eq!(from_new.backup_set_id(), EXPECTED_BASELINE_BACKUP_SET_ID);
        assert_eq!(from_new.backup_set_id().len(), 43);
        assert_eq!(
            from_new.backup_set_id(),
            base64url_encode(from_new.handle())
        );
        assert_eq!(
            hex::encode(from_new.access_seed()),
            EXPECTED_BASELINE_ACCESS_SEED
        );
        assert_eq!(
            from_new.access_authority(),
            EXPECTED_BASELINE_ACCESS_AUTHORITY
        );
        assert_eq!(hex::encode(from_new.root_key()), EXPECTED_BASELINE_ROOT_KEY);
        assert_eq!(
            from_new.access_authority(),
            encode_did_key(&public_key_from_seed(from_new.access_seed()))
        );
    }

    #[test]
    fn low_cost_schedule_is_deterministic_and_sensitive_to_every_factor() {
        let passphrase = ExistingPassphrase::new(PASSPHRASE);
        let unlock_value = unlock(0x42);
        let first = test_cost_material(NICKNAME, &passphrase, &unlock_value, &CATALOG_SALT);
        let second = test_cost_material(NICKNAME, &passphrase, &unlock_value, &CATALOG_SALT);
        assert_eq!(first.handle(), second.handle());
        assert_eq!(first.access_seed(), second.access_seed());
        assert_eq!(first.access_authority(), second.access_authority());
        assert_eq!(first.root_key(), second.root_key());

        let other_passphrase = ExistingPassphrase::new("Different-Existing-Passphrase-9!");
        let changed_p =
            test_cost_material(NICKNAME, &other_passphrase, &unlock_value, &CATALOG_SALT);
        let changed_k = test_cost_material(NICKNAME, &passphrase, &unlock(0x43), &CATALOG_SALT);
        let changed_nickname = test_cost_material("Bob", &passphrase, &unlock_value, &CATALOG_SALT);

        for changed in [&changed_p, &changed_k, &changed_nickname] {
            assert_ne!(first.handle(), changed.handle());
            assert_ne!(first.access_seed(), changed.access_seed());
            assert_ne!(first.root_key(), changed.root_key());
        }
        assert_ne!(first.backup_set_id(), changed_p.backup_set_id());
        assert_ne!(first.backup_set_id(), changed_k.backup_set_id());
        assert_ne!(first.backup_set_id(), changed_nickname.backup_set_id());

        // A different catalog salt changes only the root key.
        let mut other_salt = CATALOG_SALT;
        other_salt[0] ^= 0xFF;
        let changed_catalog = test_cost_material(NICKNAME, &passphrase, &unlock_value, &other_salt);
        assert_eq!(first.handle(), changed_catalog.handle());
        assert_eq!(first.access_seed(), changed_catalog.access_seed());
        assert_eq!(first.access_authority(), changed_catalog.access_authority());
        assert_ne!(first.root_key(), changed_catalog.root_key());
    }

    #[test]
    fn schedule_handle_is_43_char_base64url_and_access_authority_uses_its_seed() {
        let passphrase = ExistingPassphrase::new(PASSPHRASE);
        let material = test_cost_material(NICKNAME, &passphrase, &unlock(0x42), &CATALOG_SALT);
        assert_eq!(material.handle().len(), 32);
        assert_eq!(material.backup_set_id().chars().count(), 43);
        assert!(
            material
                .backup_set_id()
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_')
        );
        assert_eq!(
            material.backup_set_id(),
            base64url_encode(material.handle())
        );

        assert_eq!(material.access_seed().len(), 32);
        assert_eq!(material.root_key().len(), 32);
        let expected_public_key = public_key_from_seed(material.access_seed());
        assert_eq!(
            material.access_authority(),
            encode_did_key(&expected_public_key)
        );
    }

    #[test]
    fn schedule_debug_redacts_secret_material() {
        let passphrase = ExistingPassphrase::new(PASSPHRASE);
        let material = test_cost_material(NICKNAME, &passphrase, &unlock(0x42), &CATALOG_SALT);
        let debug = format!("{material:?}");
        assert!(debug.contains("<redacted>"));
        assert!(!debug.contains(&hex::encode(material.access_seed())));
        assert!(!debug.contains(&hex::encode(material.root_key())));
        assert!(debug.contains(material.backup_set_id()));
        assert!(debug.contains(material.access_authority()));
    }

    #[test]
    fn access_request_signing_uses_the_access_seed_without_exposing_it() {
        use crate::crypto::ed25519::verify;

        let passphrase = ExistingPassphrase::new(PASSPHRASE);
        let material = test_cost_material(NICKNAME, &passphrase, &unlock(0x42), &CATALOG_SALT);
        let message = b"aimail.person-backup.access-request\ncollection-read";
        let signature = material.sign_access_request(message);
        let public_key = public_key_from_seed(material.access_seed());

        assert_eq!(signature.len(), 64);
        assert!(verify(&public_key, message, &signature));
        assert_eq!(
            material.sign_access_request_hex(message),
            hex::encode(signature)
        );
        assert_eq!(material.sign_access_request_hex(message).len(), 128);
        assert_eq!(material.sign_access_request(message), signature);
        assert_ne!(
            material.sign_access_request(b"different message"),
            signature
        );

        let debug = format!("{material:?}");
        assert!(!debug.contains(&hex::encode(material.access_seed())));
        assert!(!debug.contains(&hex::encode(signature)));
    }

    #[test]
    fn fixed_material_qr_roundtrip_matches_pinned_vector() {
        let (qr, unlock_value) = fixed_qr(STANDARD_PERSON_ID, 7);
        assert_eq!(qr.as_str().len(), 190);
        assert!(
            qr.as_str()
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_')
        );
        assert!(!qr.as_str().contains('='));
        assert_eq!(qr.as_str(), EXPECTED_FIXED_QR);

        let envelope = canonical_base64url_decode(qr.as_str()).unwrap();
        assert_eq!(envelope.len(), 142);
        assert_eq!(&envelope[..2], &RECOVERY_QR_HEADER);
        assert_eq!(&envelope[2..18], &FIXED_QR_SALT);
        assert_eq!(&envelope[18..42], &FIXED_QR_NONCE);

        let opened = qr.open(&ExistingPassphrase::new(PASSPHRASE)).unwrap();
        assert_eq!(opened.person_id(), STANDARD_PERSON_ID);
        assert_eq!(opened.key_id().as_bytes(), &FIXED_KEY_ID);
        assert_eq!(opened.generation(), 7);
        assert_eq!(opened.unlock().as_bytes(), unlock_value.as_bytes());

        let debug = format!("{opened:?}");
        assert!(debug.contains("<redacted>"));
        assert!(!debug.contains(&hex::encode(unlock_value.as_bytes())));
        assert!(!format!("{qr:?}").contains(qr.as_str()));
    }

    #[test]
    fn randomized_qrs_use_fresh_randomness_and_roundtrip() {
        let passphrase = new_passphrase();
        let unlock_value = KUnlock::generate().unwrap();
        let person_id = "a".repeat(RECOVERY_QR_MAX_PERSON_ID_BYTES);
        let key_id = RecoveryKeyId::from_bytes([0x5A; RECOVERY_KEY_ID_BYTES]);

        let first =
            RecoveryQr::seal(&passphrase, &unlock_value, &person_id, key_id, u32::MAX).unwrap();
        let second =
            RecoveryQr::seal(&passphrase, &unlock_value, &person_id, key_id, u32::MAX).unwrap();
        assert_ne!(first.as_str(), second.as_str());
        assert_eq!(first.as_str().len(), RECOVERY_QR_MAX_CHARS);
        assert_eq!(second.as_str().len(), RECOVERY_QR_MAX_CHARS);

        let first_envelope = canonical_base64url_decode(first.as_str()).unwrap();
        let second_envelope = canonical_base64url_decode(second.as_str()).unwrap();
        assert_eq!(first_envelope.len(), RECOVERY_QR_MAX_ENVELOPE_BYTES);
        assert_ne!(&first_envelope[2..18], &second_envelope[2..18]);
        assert_ne!(&first_envelope[18..42], &second_envelope[18..42]);

        let opened = first.open(&ExistingPassphrase::new(PASSPHRASE)).unwrap();
        assert_eq!(opened.person_id(), person_id);
        assert_eq!(opened.key_id(), &key_id);
        assert_eq!(opened.generation(), u32::MAX);
        assert_eq!(opened.unlock().as_bytes(), unlock_value.as_bytes());
    }

    #[test]
    fn wrong_passphrase_and_tampered_ciphertext_fail_authentication() {
        let qr = RecoveryQr::parse(EXPECTED_FIXED_QR).unwrap();
        let qr_debug = format!("{qr:?}");
        assert!(qr_debug.contains("encoded_len"));
        assert!(!qr_debug.contains(qr.as_str()));

        let wrong = qr
            .open(&ExistingPassphrase::new("wrong passphrase"))
            .unwrap_err();
        assert_eq!(wrong, RecoveryFactorError::QrDecryptionFailed);
        let rendered = format!("{wrong} {wrong:?}");
        assert!(!rendered.contains(PASSPHRASE));
        assert!(!rendered.contains(STANDARD_PERSON_ID));
        assert!(!rendered.contains(&hex::encode([0x11u8; K_UNLOCK_BYTES])));

        let mut envelope = canonical_base64url_decode(qr.as_str()).unwrap();
        envelope[RECOVERY_QR_ENVELOPE_PREFIX_BYTES] ^= 0x01;
        let tampered = RecoveryQr::parse(base64url_encode(&envelope)).unwrap();
        assert_eq!(
            tampered
                .open(&ExistingPassphrase::new(PASSPHRASE))
                .unwrap_err(),
            RecoveryFactorError::QrDecryptionFailed
        );

        let mut wrong_header = envelope;
        wrong_header[0] ^= 0xFF;
        assert_eq!(
            RecoveryQr::parse(base64url_encode(&wrong_header)).unwrap_err(),
            RecoveryFactorError::UnsupportedQrHeader
        );

        let mut trailing_envelope = canonical_base64url_decode(qr.as_str()).unwrap();
        trailing_envelope.extend_from_slice(&[0x00, 0x00]);
        let trailing = RecoveryQr::parse(base64url_encode(&trailing_envelope)).unwrap();
        assert_eq!(
            trailing
                .open(&ExistingPassphrase::new(PASSPHRASE))
                .unwrap_err(),
            RecoveryFactorError::QrDecryptionFailed
        );
    }

    #[test]
    fn open_does_not_apply_new_profile_passphrase_policy() {
        let unlock_value = unlock(0x11);
        let qr = seal_with_material(
            b"weak",
            &unlock_value,
            STANDARD_PERSON_ID,
            RecoveryKeyId::from_bytes(FIXED_KEY_ID),
            1,
            &FIXED_QR_SALT,
            &FIXED_QR_NONCE,
        )
        .unwrap();
        let opened = qr.open(&ExistingPassphrase::new("weak")).unwrap();
        assert_eq!(opened.person_id(), STANDARD_PERSON_ID);
        assert_eq!(opened.unlock().as_bytes(), unlock_value.as_bytes());

        let policy = NewProfilePassphrase::new("weak", &PassphraseContext::new(nickname(NICKNAME)))
            .unwrap_err();
        assert!(matches!(policy, PassphraseError::LengthOutOfRange { .. }));
    }

    #[test]
    fn seal_accepts_only_bounded_person_ids() {
        let passphrase = new_passphrase();
        let unlock_value = unlock(0x11);
        let key_id = RecoveryKeyId::from_bytes(FIXED_KEY_ID);
        for person_id in ["", "person:bad\u{0000}id", &"a".repeat(48)[..]] {
            assert_eq!(
                RecoveryQr::seal(&passphrase, &unlock_value, person_id, key_id, 1).unwrap_err(),
                RecoveryFactorError::InvalidPersonId
            );
        }
    }

    #[test]
    fn parse_rejects_noncanonical_base64_padding_whitespace_and_bad_lengths() {
        let mut envelope = vec![0u8; RECOVERY_QR_MIN_ENVELOPE_BYTES];
        envelope[..2].copy_from_slice(&RECOVERY_QR_HEADER);
        let encoded = base64url_encode(&envelope);
        assert!(RecoveryQr::parse(&encoded).is_ok());

        for value in [
            format!("{encoded}="),
            format!(" {encoded}"),
            format!("{encoded} "),
            format!("{} {}", &encoded[..10], &encoded[10..]),
            format!("{encoded}!"),
        ] {
            assert_eq!(
                RecoveryQr::parse(value).unwrap_err(),
                RecoveryFactorError::InvalidQrEncoding
            );
        }
        assert_eq!(
            RecoveryQr::parse("ＡＡ").unwrap_err(),
            RecoveryFactorError::InvalidQrEncoding
        );

        let too_long = "A".repeat(RECOVERY_QR_MAX_CHARS + 1);
        assert_eq!(
            RecoveryQr::parse(too_long).unwrap_err(),
            RecoveryFactorError::QrTooLong
        );
        let mut appended = EXPECTED_FIXED_QR.to_owned();
        appended.push_str("AAAAAAAAAAA");
        assert_eq!(appended.len(), RECOVERY_QR_MAX_CHARS + 1);
        assert_eq!(
            RecoveryQr::parse(appended).unwrap_err(),
            RecoveryFactorError::QrTooLong
        );

        let short = base64url_encode(&[0u8; RECOVERY_QR_MIN_ENVELOPE_BYTES - 1]);
        assert_eq!(
            RecoveryQr::parse(short).unwrap_err(),
            RecoveryFactorError::InvalidQrLength
        );
        assert_eq!(
            RecoveryQr::parse("").unwrap_err(),
            RecoveryFactorError::InvalidQrLength
        );
    }

    #[test]
    fn parse_rejects_unknown_headers() {
        let mut envelope = vec![0u8; RECOVERY_QR_MAX_ENVELOPE_BYTES];
        envelope[..2].copy_from_slice(&RECOVERY_QR_HEADER);
        envelope[0] = 0x42;
        assert_eq!(
            RecoveryQr::parse(base64url_encode(&envelope)).unwrap_err(),
            RecoveryFactorError::UnsupportedQrHeader
        );

        envelope[0] = 0x41;
        envelope[1] = 0x52;
        assert_eq!(
            RecoveryQr::parse(base64url_encode(&envelope)).unwrap_err(),
            RecoveryFactorError::UnsupportedQrHeader
        );
    }

    #[test]
    fn plaintext_parser_rejects_bad_person_ids_trailing_data_and_bad_utf8() {
        let valid = raw_plaintext(STANDARD_PERSON_ID, 9);
        let parsed = parse_qr_plaintext(&valid).unwrap();
        assert_eq!(parsed.person_id(), STANDARD_PERSON_ID);
        assert_eq!(parsed.generation(), 9);

        let mut trailing = valid.clone();
        trailing.push(0);
        assert_eq!(
            parse_qr_plaintext(&trailing).unwrap_err(),
            RecoveryFactorError::InvalidQrPlaintext
        );

        let mut zero_length = valid.clone();
        zero_length[0] = 0;
        assert_eq!(
            parse_qr_plaintext(&zero_length).unwrap_err(),
            RecoveryFactorError::InvalidQrPlaintext
        );

        let mut too_long_length = vec![RECOVERY_QR_MAX_PERSON_ID_BYTES as u8 + 1];
        too_long_length.resize(1 + RECOVERY_QR_MAX_PERSON_ID_BYTES + 1 + 45, 0x61);
        assert_eq!(
            parse_qr_plaintext(&too_long_length).unwrap_err(),
            RecoveryFactorError::InvalidQrPlaintext
        );

        let mut control = raw_plaintext("person:bad\u{0001}", 1);
        assert_eq!(
            parse_qr_plaintext(&control).unwrap_err(),
            RecoveryFactorError::InvalidQrPlaintext
        );
        let control_index = 1 + "person:bad".len();
        control[control_index] = b'x';
        assert_eq!(
            parse_qr_plaintext(&control).unwrap().person_id(),
            "person:badx"
        );

        let mut invalid_utf8 = raw_plaintext("ab", 1);
        invalid_utf8[1] = 0xFF;
        invalid_utf8[2] = 0xFE;
        assert_eq!(
            parse_qr_plaintext(&invalid_utf8).unwrap_err(),
            RecoveryFactorError::InvalidQrPlaintext
        );

        let truncated = &valid[..valid.len() - 1];
        assert_eq!(
            parse_qr_plaintext(truncated).unwrap_err(),
            RecoveryFactorError::InvalidQrPlaintext
        );
    }
}
