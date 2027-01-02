//! Profile-scoped KeyVault capabilities for the one-Person/one-Host Profile model.
//!
//! This module is the did-sdk side of `05-app-profiles.md` §3.1–§3.5. A
//! [`ProfileKeyVault`] is constructed by the App runtime/setup orchestrator for one validated
//! `(ProfileID, ProfileGeneration)` and remains bound to a [`ProfileRefGuard`] runtime-open
//! fence. The vault itself is not a general-purpose key store: it only produces narrow
//! capability views:
//!
//! * [`HostKeyVault`] for `host-root/seed`, HostKey derivation/signing and Host address keys.
//! * [`PersonKeyVault`] / [`PersonSigner`] for Person authority A keys, recovery authority R
//!   seeds and collection K_unlock access through closed signing actions.
//! * [`ProfileAdminOnly`] for exact-profile enumeration, allowlisted identity-backup seed export,
//!   single-key cleanup and profile destruction. This capability belongs to the App-root cleanup
//!   path only.
//!
//! None of those views exposes `KeyVault::list_keys`, `KeyVault::load_secret`,
//! `KeyVault::store_secret` or a generic delete. The existing [`crate::keyvault_core::KeyVault`]
//! trait and legacy Host runtime remain unchanged for compatibility; new Profile code must use
//! this module instead of handing a global `KeyVault` to trust code.
//!
//! Signing/agreement keys use the physical alias
//! `aimail-profile-v1:<profile-id>:key:<fixed-key-id>`. Opaque secrets are addressed by a
//! profile-bound [`ProfileVaultSecretRef`] and belong in the platform's Host/Person sidecars
//! under the domain-specific wrapping keys. The [`ProfileVaultPlatform`] trait is the production
//! boundary: an Android Keystore/StrongBox adapter must be supplied explicitly. There is no
//! fallback to `FileKeystore` or `MemoryKeystore`. The in-memory test adapter is compiled only for
//! unit tests or the opt-in `test-profile-keyvault` feature.
//!
//! The App remains responsible for the PersonSigner action/UI/currentness layer. In particular,
//! this module validates the closed action/role/domain mapping and canonical signing input, but a
//! production Person Signer must still verify fresh PCS/Host/Provider/Service/backup state, show
//! the exact object, obtain per-object user confirmation, enforce the one-use confirmation/replay
//! policy and apply the currentness rules from `02`–`04`. Likewise, the App root must verify the
//! old PCS/target RestoreJob state before constructing [`RecoveryImportContext`] and must hold the
//! root lock for its lifetime.

use std::collections::BTreeSet;
#[cfg(any(test, feature = "test-profile-keyvault"))]
use std::collections::HashMap;
use std::fmt;
use std::str::FromStr;
#[cfg(test)]
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard};

use async_trait::async_trait;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

use crate::backup_v2::RecoveryAuthoritySeed;
use crate::crypto::{ed25519, encode_did_key};
use crate::host::{
    HostBindingClaims, HostBindingState, HostKeySeed, derive_host_key_seed, generate_host_seed,
    host_id_from_key_seed, validate_host_id_shape,
};
use crate::host_lifecycle::{
    HOST_RESERVATION_CANCEL_SIGNING_DOMAIN, HOST_RESERVATION_CURRENT_RECOVERY_AUTHORITY_DOMAIN,
    HOST_RESERVATION_PERSON_AUTHORITY_DOMAIN, HOST_RESERVATION_RECOVERY_AUTHORITY_DOMAIN,
    RECOVERY_TRANSITION_V2_OLD_RECOVERY_AUTHORITY_DOMAIN,
    RECOVERY_TRANSITION_V2_PERSON_AUTHORITY_DOMAIN,
    RECOVERY_TRANSITION_V2_RECOVERY_AUTHORITY_DOMAIN,
};
use crate::keyvault_core::sd::canonical_json;
use crate::keyvault_core::{DerivedSecret, KeyAlgorithm, KeyVaultError, PublicKey, Signature};
#[cfg(any(test, feature = "test-profile-keyvault"))]
use crate::keyvault_core::{KeyId, KeyNamespace, KeyVault, MemoryKeystore};
use crate::person::PersonId;
use crate::person_control::PERSON_DELETION_RECOVERY_AUTHORITY_DOMAIN;
use crate::recovery_factor::KUnlock;
use crate::service_v2::{
    PROVIDER_CREDENTIAL_ACCEPTANCE_SIGNING_DOMAIN,
    PROVIDER_RESERVATION_AUTHORIZATION_PERSON_AUTHORITY_DOMAIN,
    PROVIDER_RESERVATION_AUTHORIZATION_RECOVERY_AUTHORITY_DOMAIN,
    SERVICE_CONFIRMATION_PERSON_CONSENT_SIGNING_DOMAIN,
};

/// Errors returned by the Profile-scoped KeyVault capabilities.
#[derive(Debug, Error)]
pub enum ProfileVaultError {
    /// A ProfileID did not have the exact `prf_<32 lowercase hex>` shape.
    #[error("invalid ProfileID: {0}")]
    InvalidProfileId(String),
    /// A ProfileGeneration was zero or otherwise invalid.
    #[error("invalid ProfileGeneration: {0}")]
    InvalidProfileGeneration(String),
    /// A ProfileRef was invalid.
    #[error("invalid ProfileRef: {0}")]
    InvalidProfileRef(String),
    /// The runtime-open guard was closed.
    #[error("ProfileKeyVault runtime is closed")]
    Closed,
    /// The capability is bound to a generation that is no longer current.
    #[error("ProfileKeyVault generation is stale: current {current}, requested {requested}")]
    StaleGeneration {
        /// Generation currently held by the runtime guard.
        current: u64,
        /// Generation bound to the stale capability.
        requested: u64,
    },
    /// A capability was used with another ProfileID.
    #[error("Profile mismatch: expected {expected}, got {actual}")]
    ProfileMismatch {
        /// ProfileID bound by the guard.
        expected: String,
        /// ProfileID supplied to the operation.
        actual: String,
    },
    /// A ProfileGeneration increment would have overflowed.
    #[error("ProfileGeneration cannot be incremented without wrapping")]
    GenerationOverflow,
    /// A fixed KeyID was malformed or outside the frozen domain list.
    #[error("invalid Profile KeyID: {0}")]
    InvalidKeyId(String),
    /// A profile-prefixed physical alias was malformed.
    #[error("invalid Profile key alias: {0}")]
    InvalidAlias(String),
    /// A collection-id segment was malformed.
    #[error("invalid collection id: {0}")]
    InvalidCollectionId(String),
    /// An operation was not valid for the requested key class/domain.
    #[error("invalid Profile key operation: {0}")]
    InvalidKeyOperation(String),
    /// A PersonSigner action/role pair was not in the closed table.
    #[error("invalid Person signing request: {0}")]
    InvalidSigningRequest(String),
    /// A Person HostBinding request did not have the exact Person claims shape.
    #[error("invalid Person HostBinding claims: {0}")]
    InvalidHostBindingClaims(String),
    /// A RecoveryImportContext binding or signing request was invalid.
    #[error("invalid RecoveryImportContext: {0}")]
    InvalidRecoveryImport(String),
    /// The platform returned a key type/signature that did not match the fixed role.
    #[error("invalid platform key material: {0}")]
    InvalidPlatformKey(String),
    /// The platform could not provide a required protected capability.
    #[error("platform capability unavailable: {0}")]
    CapabilityUnavailable(String),
    /// Entropy was unavailable while generating a recovery seed.
    #[error("entropy unavailable: {0}")]
    EntropyUnavailable(String),
    /// HostSeed capability derivation failed.
    #[error("Host capability derivation failed: {0}")]
    HostCapability(String),
    /// Profile cleanup did not remove every exact-profile trust-vault entry.
    #[error("Profile cleanup is incomplete: {0}")]
    CleanupIncomplete(String),
    /// The supplied recovery role was not the current recovery role.
    #[error("only a current recovery role may be exported: {0}")]
    InvalidRecoveryExportRole(String),
    /// The underlying platform KeyVault operation failed.
    #[error(transparent)]
    Platform(#[from] KeyVaultError),
}

impl ProfileVaultError {
    fn invalid_key_id(message: impl Into<String>) -> Self {
        Self::InvalidKeyId(message.into())
    }

    fn signing(message: impl Into<String>) -> Self {
        Self::InvalidSigningRequest(message.into())
    }
}

/// A validated ProfileID: `prf_` followed by exactly 32 lowercase hexadecimal characters.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProfileId(String);

impl ProfileId {
    /// Parses and validates an opaque ProfileID.
    pub fn parse(value: impl Into<String>) -> Result<Self, ProfileVaultError> {
        let value = value.into();
        if value.len() != 36
            || !value.starts_with("prf_")
            || !value[4..]
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(ProfileVaultError::InvalidProfileId(
                "must be prf_ followed by 32 lowercase hex characters".into(),
            ));
        }
        Ok(Self(value))
    }

    /// Borrows the canonical string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for ProfileId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_tuple("ProfileId").field(&self.0).finish()
    }
}

impl fmt::Display for ProfileId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl FromStr for ProfileId {
    type Err = ProfileVaultError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::parse(value)
    }
}

impl AsRef<str> for ProfileId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl Serialize for ProfileId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for ProfileId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        Self::parse(value).map_err(serde::de::Error::custom)
    }
}

/// A validated non-zero, monotonically increasing ProfileGeneration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProfileGeneration(u64);

impl ProfileGeneration {
    /// Validates a generation. Zero is never valid; the first generation is `1`.
    pub fn new(value: u64) -> Result<Self, ProfileVaultError> {
        if value == 0 {
            return Err(ProfileVaultError::InvalidProfileGeneration(
                "generation must be nonzero".into(),
            ));
        }
        Ok(Self(value))
    }

    /// Returns the numeric generation.
    #[must_use]
    pub fn get(self) -> u64 {
        self.0
    }

    /// Returns the next generation without wrapping.
    pub fn next(self) -> Result<Self, ProfileVaultError> {
        self.0
            .checked_add(1)
            .map(Self)
            .ok_or(ProfileVaultError::GenerationOverflow)
    }
}

impl Serialize for ProfileGeneration {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u64(self.0)
    }
}

impl<'de> Deserialize<'de> for ProfileGeneration {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = u64::deserialize(deserializer)?;
        Self::new(value).map_err(serde::de::Error::custom)
    }
}

/// The local routing pair `(ProfileID, ProfileGeneration)`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileRef {
    profile_id: ProfileId,
    generation: ProfileGeneration,
}

impl ProfileRef {
    /// Constructs a ProfileRef from already validated parts.
    #[must_use]
    pub fn new(profile_id: ProfileId, generation: ProfileGeneration) -> Self {
        Self {
            profile_id,
            generation,
        }
    }

    /// Borrows the ProfileID.
    #[must_use]
    pub fn profile_id(&self) -> &ProfileId {
        &self.profile_id
    }

    /// Returns the generation.
    #[must_use]
    pub fn generation(&self) -> ProfileGeneration {
        self.generation
    }

    /// Consumes the reference into its parts.
    #[must_use]
    pub fn into_parts(self) -> (ProfileId, ProfileGeneration) {
        (self.profile_id, self.generation)
    }
}

#[derive(Debug)]
struct ProfileGuardState {
    open: bool,
    current_ref: ProfileRef,
}

#[derive(Debug)]
struct ProfileGuardInner {
    state: RwLock<ProfileGuardState>,
}

fn read_guard_state(inner: &ProfileGuardInner) -> RwLockReadGuard<'_, ProfileGuardState> {
    inner
        .state
        .read()
        .unwrap_or_else(|error| error.into_inner())
}

fn write_guard_state(inner: &ProfileGuardInner) -> RwLockWriteGuard<'_, ProfileGuardState> {
    inner
        .state
        .write()
        .unwrap_or_else(|error| error.into_inner())
}

fn check_guard(inner: &ProfileGuardInner, bound: &ProfileRef) -> Result<(), ProfileVaultError> {
    let state = read_guard_state(inner);
    if !state.open {
        return Err(ProfileVaultError::Closed);
    }
    if state.current_ref.profile_id != bound.profile_id {
        return Err(ProfileVaultError::ProfileMismatch {
            expected: state.current_ref.profile_id.to_string(),
            actual: bound.profile_id.to_string(),
        });
    }
    if state.current_ref.generation != bound.generation {
        return Err(ProfileVaultError::StaleGeneration {
            current: state.current_ref.generation.get(),
            requested: bound.generation.get(),
        });
    }
    Ok(())
}

/// App-root runtime-open fence for one ProfileRef.
///
/// The guard is deliberately not `Clone` and exposes no KeyVault access. Create it while the App
/// holds the root lock, keep it in the App root, and close it at the shutdown barrier. Dropping the
/// guard also closes it, so any still-held capability fails closed. Advancing the generation
/// immediately makes every capability bound to the old generation stale.
#[derive(Debug)]
pub struct ProfileRefGuard {
    inner: Arc<ProfileGuardInner>,
}

impl ProfileRefGuard {
    /// Creates an open guard for a validated ProfileRef.
    #[must_use]
    pub fn open(profile_ref: ProfileRef) -> Self {
        Self {
            inner: Arc::new(ProfileGuardInner {
                state: RwLock::new(ProfileGuardState {
                    open: true,
                    current_ref: profile_ref,
                }),
            }),
        }
    }

    /// Returns the ProfileRef currently held by the guard.
    #[must_use]
    pub fn current_ref(&self) -> ProfileRef {
        read_guard_state(&self.inner).current_ref.clone()
    }

    /// Whether the guard is still open.
    #[must_use]
    pub fn is_open(&self) -> bool {
        read_guard_state(&self.inner).open
    }

    /// Advances to exactly the next generation and returns the new ProfileRef.
    pub fn advance_generation(&self) -> Result<ProfileRef, ProfileVaultError> {
        let mut state = write_guard_state(&self.inner);
        if !state.open {
            return Err(ProfileVaultError::Closed);
        }
        let Some(next) = state.current_ref.generation.get().checked_add(1) else {
            state.open = false;
            return Err(ProfileVaultError::GenerationOverflow);
        };
        let next = ProfileGeneration(next);
        state.current_ref.generation = next;
        Ok(state.current_ref.clone())
    }

    /// Advances to a specific strictly greater generation.
    pub fn advance_to(
        &self,
        generation: ProfileGeneration,
    ) -> Result<ProfileRef, ProfileVaultError> {
        let mut state = write_guard_state(&self.inner);
        if !state.open {
            return Err(ProfileVaultError::Closed);
        }
        if generation <= state.current_ref.generation {
            return Err(ProfileVaultError::InvalidProfileGeneration(
                "generation must increase".into(),
            ));
        }
        state.current_ref.generation = generation;
        Ok(state.current_ref.clone())
    }

    /// Closes the runtime fence. All capabilities bound to this guard fail closed.
    pub fn close(&self) {
        write_guard_state(&self.inner).open = false;
    }
}

impl Drop for ProfileRefGuard {
    fn drop(&mut self) {
        self.close();
    }
}

/// A logical storage domain of the Profile trust KeyVault.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProfileKeyDomain {
    /// HostSeed, HostKey capability, Host address signing/agreement keys.
    Host,
    /// Person authority A, recovery authority R and collection K_unlock.
    Person,
}

/// A fixed Profile KeyID storage class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProfileKeyClass {
    /// Ed25519 signing key stored behind a protected platform handle.
    Signing,
    /// X25519 key-agreement key stored behind a protected platform handle.
    Agreement,
    /// Opaque secret stored in a domain-specific encrypted sidecar.
    Secret,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum ProfileKeyKind {
    HostRootSeed,
    HostAddress,
    HostAddressAgreement,
    PersonAuthority { index: u32 },
    PersonRecovery { index: u32 },
    PersonKUnlock,
}

/// A fixed, domain-local Profile KeyID from `05` §3.2.
///
/// The ProfileID is deliberately not part of this string. The containing
/// [`ProfileVaultKeyAlias`] or [`ProfileVaultSecretRef`] supplies the profile scope; a KeyID
/// containing a ProfileID prefix is rejected.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProfileKeyId {
    kind: ProfileKeyKind,
    value: String,
}

impl ProfileKeyId {
    /// The fixed HostSeed KeyID `host-root/seed`.
    #[must_use]
    pub fn host_root_seed() -> Self {
        Self {
            kind: ProfileKeyKind::HostRootSeed,
            value: "host-root/seed".into(),
        }
    }

    /// The Host-owned address signing KeyID `host-address/<local-id>`.
    pub fn host_address(local_id: &str) -> Result<Self, ProfileVaultError> {
        validate_host_local_id(local_id)?;
        Ok(Self {
            kind: ProfileKeyKind::HostAddress,
            value: format!("host-address/{local_id}"),
        })
    }

    /// The Host-owned address agreement KeyID `host-address-agreement/<local-id>`.
    pub fn host_address_agreement(local_id: &str) -> Result<Self, ProfileVaultError> {
        validate_host_local_id(local_id)?;
        Ok(Self {
            kind: ProfileKeyKind::HostAddressAgreement,
            value: format!("host-address-agreement/{local_id}"),
        })
    }

    /// The Person authority A KeyID `person-authority/<pid32>/a<n>`.
    pub fn person_authority(person_id: &PersonId, index: u32) -> Result<Self, ProfileVaultError> {
        let pid32 = person_pid32(person_id)?;
        Ok(Self {
            kind: ProfileKeyKind::PersonAuthority { index },
            value: format!("person-authority/{pid32}/a{index}"),
        })
    }

    /// The Person recovery authority R KeyID `person-recovery/<pid32>/r<n>`.
    pub fn person_recovery(person_id: &PersonId, index: u32) -> Result<Self, ProfileVaultError> {
        let pid32 = person_pid32(person_id)?;
        Ok(Self {
            kind: ProfileKeyKind::PersonRecovery { index },
            value: format!("person-recovery/{pid32}/r{index}"),
        })
    }

    /// The collection K_unlock KeyID `person-k-unlock/<pid32>/<collection-id>`.
    pub fn person_k_unlock(
        person_id: &PersonId,
        collection_id: &str,
    ) -> Result<Self, ProfileVaultError> {
        validate_collection_id(collection_id)?;
        let pid32 = person_pid32(person_id)?;
        Ok(Self {
            kind: ProfileKeyKind::PersonKUnlock,
            value: format!("person-k-unlock/{pid32}/{collection_id}"),
        })
    }

    /// Parses one of the frozen fixed KeyIDs.
    pub fn parse(value: impl Into<String>) -> Result<Self, ProfileVaultError> {
        let value = value.into();
        if value == "host-root/seed" {
            return Ok(Self::host_root_seed());
        }
        if let Some(local_id) = value.strip_prefix("host-address-agreement/") {
            let key_id = Self::host_address_agreement(local_id)?;
            if key_id.value == value {
                return Ok(key_id);
            }
            return Err(ProfileVaultError::invalid_key_id(value));
        }
        if let Some(local_id) = value.strip_prefix("host-address/") {
            let key_id = Self::host_address(local_id)?;
            if key_id.value == value {
                return Ok(key_id);
            }
            return Err(ProfileVaultError::invalid_key_id(value));
        }
        if let Some(rest) = value.strip_prefix("person-authority/") {
            let (pid32, authority) = rest
                .split_once('/')
                .ok_or_else(|| ProfileVaultError::invalid_key_id(&value))?;
            if pid32.len() != 32 || !is_lower_hex(pid32) {
                return Err(ProfileVaultError::invalid_key_id(
                    "PersonID segment must be 32 lowercase hex characters",
                ));
            }
            let index = authority
                .strip_prefix('a')
                .ok_or_else(|| ProfileVaultError::invalid_key_id("bad authority suffix"))?;
            let index = parse_authority_index(index)?;
            let key_id = Self {
                kind: ProfileKeyKind::PersonAuthority { index },
                value: format!("person-authority/{pid32}/a{index}"),
            };
            if key_id.value == value {
                return Ok(key_id);
            }
            return Err(ProfileVaultError::invalid_key_id(value));
        }
        if let Some(rest) = value.strip_prefix("person-recovery/") {
            let (pid32, recovery) = rest
                .split_once('/')
                .ok_or_else(|| ProfileVaultError::invalid_key_id(&value))?;
            if pid32.len() != 32 || !is_lower_hex(pid32) {
                return Err(ProfileVaultError::invalid_key_id(
                    "PersonID segment must be 32 lowercase hex characters",
                ));
            }
            let index = recovery
                .strip_prefix('r')
                .ok_or_else(|| ProfileVaultError::invalid_key_id("bad recovery suffix"))?;
            let index = parse_authority_index(index)?;
            let key_id = Self {
                kind: ProfileKeyKind::PersonRecovery { index },
                value: format!("person-recovery/{pid32}/r{index}"),
            };
            if key_id.value == value {
                return Ok(key_id);
            }
            return Err(ProfileVaultError::invalid_key_id(value));
        }
        if let Some(rest) = value.strip_prefix("person-k-unlock/") {
            let (pid32, collection_id) = rest
                .split_once('/')
                .ok_or_else(|| ProfileVaultError::invalid_key_id(&value))?;
            if pid32.len() != 32 || !is_lower_hex(pid32) {
                return Err(ProfileVaultError::invalid_key_id(
                    "PersonID segment must be 32 lowercase hex characters",
                ));
            }
            validate_collection_id(collection_id)?;
            return Ok(Self {
                kind: ProfileKeyKind::PersonKUnlock,
                value: format!("person-k-unlock/{pid32}/{collection_id}"),
            });
        }
        Err(ProfileVaultError::invalid_key_id(
            "not one of the frozen Profile KeyID shapes",
        ))
    }

    /// Borrows the exact domain-local KeyID string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.value
    }

    /// The logical domain that owns this key.
    #[must_use]
    pub fn domain(&self) -> ProfileKeyDomain {
        match self.kind {
            ProfileKeyKind::HostRootSeed
            | ProfileKeyKind::HostAddress
            | ProfileKeyKind::HostAddressAgreement => ProfileKeyDomain::Host,
            ProfileKeyKind::PersonAuthority { .. }
            | ProfileKeyKind::PersonRecovery { .. }
            | ProfileKeyKind::PersonKUnlock => ProfileKeyDomain::Person,
        }
    }

    /// The storage class of this key.
    #[must_use]
    pub fn class(&self) -> ProfileKeyClass {
        match self.kind {
            ProfileKeyKind::HostRootSeed
            | ProfileKeyKind::PersonRecovery { .. }
            | ProfileKeyKind::PersonKUnlock => ProfileKeyClass::Secret,
            ProfileKeyKind::HostAddress | ProfileKeyKind::PersonAuthority { .. } => {
                ProfileKeyClass::Signing
            }
            ProfileKeyKind::HostAddressAgreement => ProfileKeyClass::Agreement,
        }
    }

    /// The required algorithm for a platform key handle, or `None` for secret classes.
    #[must_use]
    pub fn algorithm(&self) -> Option<KeyAlgorithm> {
        match self.kind {
            ProfileKeyKind::HostAddress | ProfileKeyKind::PersonAuthority { .. } => {
                Some(KeyAlgorithm::Ed25519)
            }
            ProfileKeyKind::HostAddressAgreement => Some(KeyAlgorithm::X25519),
            ProfileKeyKind::HostRootSeed
            | ProfileKeyKind::PersonRecovery { .. }
            | ProfileKeyKind::PersonKUnlock => None,
        }
    }

    /// Whether this is one of the Person recovery authority seeds.
    #[must_use]
    pub fn is_recovery_seed(&self) -> bool {
        matches!(self.kind, ProfileKeyKind::PersonRecovery { .. })
    }
}

impl fmt::Display for ProfileKeyId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.value)
    }
}

impl FromStr for ProfileKeyId {
    type Err = ProfileVaultError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::parse(value)
    }
}

/// A physical profile-prefixed platform key alias:
/// `aimail-profile-v1:<profile-id>:key:<fixed-key-id>`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ProfileVaultKeyAlias {
    profile_id: ProfileId,
    key_id: ProfileKeyId,
}

impl ProfileVaultKeyAlias {
    /// Constructs a signing/agreement alias and rejects secret classes.
    pub fn new(profile_id: &ProfileId, key_id: &ProfileKeyId) -> Result<Self, ProfileVaultError> {
        if key_id.class() == ProfileKeyClass::Secret {
            return Err(ProfileVaultError::InvalidKeyOperation(
                "opaque secrets use ProfileVaultSecretRef sidecars, not key aliases".into(),
            ));
        }
        Ok(Self {
            profile_id: profile_id.clone(),
            key_id: key_id.clone(),
        })
    }

    /// Parses the exact physical alias shape and rejects other Profiles' unrelated entries when
    /// checked with [`Self::ensure_profile`].
    pub fn parse(value: &str) -> Result<Self, ProfileVaultError> {
        let rest = value.strip_prefix("aimail-profile-v1:").ok_or_else(|| {
            ProfileVaultError::InvalidAlias("missing Profile alias prefix".into())
        })?;
        let (profile_id, rest) = rest
            .split_once(':')
            .ok_or_else(|| ProfileVaultError::InvalidAlias("missing ProfileID".into()))?;
        let profile_id = ProfileId::parse(profile_id).map_err(|_| {
            ProfileVaultError::InvalidAlias("invalid ProfileID in physical alias".into())
        })?;
        let key_id = rest
            .strip_prefix("key:")
            .ok_or_else(|| ProfileVaultError::InvalidAlias("missing key: segment".into()))?;
        let key_id = ProfileKeyId::parse(key_id).map_err(|_| {
            ProfileVaultError::InvalidAlias("invalid fixed KeyID in physical alias".into())
        })?;
        Self::new(&profile_id, &key_id)
    }

    /// Rejects an alias that belongs to a different Profile.
    pub fn ensure_profile(&self, expected: &ProfileId) -> Result<(), ProfileVaultError> {
        if &self.profile_id != expected {
            return Err(ProfileVaultError::ProfileMismatch {
                expected: expected.to_string(),
                actual: self.profile_id.to_string(),
            });
        }
        Ok(())
    }

    /// Borrows the owning ProfileID.
    #[must_use]
    pub fn profile_id(&self) -> &ProfileId {
        &self.profile_id
    }

    /// Borrows the fixed KeyID.
    #[must_use]
    pub fn key_id(&self) -> &ProfileKeyId {
        &self.key_id
    }

    /// The exact physical alias string.
    #[must_use]
    pub fn as_str(&self) -> String {
        format!("aimail-profile-v1:{}:key:{}", self.profile_id, self.key_id)
    }
}

impl fmt::Display for ProfileVaultKeyAlias {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.as_str())
    }
}

/// A profile-bound reference to an opaque secret sidecar entry.
///
/// This is not a platform alias. The production adapter places Host-domain secrets in
/// `keystore/host-secrets.json` under `host-wrap` and Person-domain secrets in
/// `keystore/person-secrets.json` under `person-wrap`, authenticating the ProfileID and domain.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ProfileVaultSecretRef {
    profile_id: ProfileId,
    key_id: ProfileKeyId,
}

impl ProfileVaultSecretRef {
    /// Constructs a secret reference and rejects signing/agreement classes.
    pub fn new(profile_id: &ProfileId, key_id: &ProfileKeyId) -> Result<Self, ProfileVaultError> {
        if key_id.class() != ProfileKeyClass::Secret {
            return Err(ProfileVaultError::InvalidKeyOperation(
                "signing/agreement keys use ProfileVaultKeyAlias, not secret sidecars".into(),
            ));
        }
        Ok(Self {
            profile_id: profile_id.clone(),
            key_id: key_id.clone(),
        })
    }

    /// Rejects a reference that belongs to a different Profile.
    pub fn ensure_profile(&self, expected: &ProfileId) -> Result<(), ProfileVaultError> {
        if &self.profile_id != expected {
            return Err(ProfileVaultError::ProfileMismatch {
                expected: expected.to_string(),
                actual: self.profile_id.to_string(),
            });
        }
        Ok(())
    }

    /// Borrows the owning ProfileID.
    #[must_use]
    pub fn profile_id(&self) -> &ProfileId {
        &self.profile_id
    }

    /// Borrows the fixed KeyID.
    #[must_use]
    pub fn key_id(&self) -> &ProfileKeyId {
        &self.key_id
    }
}

/// Explicit production platform boundary for Profile-scoped signing/agreement keys and sidecars.
///
/// The App must supply a verified adapter (for example Android Keystore/StrongBox with the exact
/// `aimail-profile-v1:<profile-id>:` aliases and domain-specific wrapping keys). did-sdk does not
/// provide a production adapter and never falls back to `FileKeystore` or `MemoryKeystore`. An
/// adapter that cannot provide a protected non-exportable Person authority A key must return
/// [`KeyVaultError::Unsupported`] rather than exporting or storing an extractable key.
///
/// Callers also rely on these adapter contracts:
///
/// * `generate_key` is non-overwriting and creates Ed25519 or X25519 material only.
/// * `store_secret` is non-overwriting and protects the sidecar with the domain's wrapping key.
/// * `list_key_aliases`/`list_secret_refs` only return entries for the exact requested ProfileID;
///   the capability layer filters them again.
/// * `delete_key`/`delete_secret` are idempotent for a missing exact entry.
/// * `destroy_profile` destroys every exact-profile signing/agreement alias (including the
///   profile's Host, Person and mail wrapping aliases) and its sidecars/files. It must not touch
///   any other Profile.
#[async_trait]
pub trait ProfileVaultPlatform: Send + Sync {
    /// Generates a non-exportable platform key at the exact profile-scoped alias.
    async fn generate_key(
        &self,
        alias: &ProfileVaultKeyAlias,
        algorithm: KeyAlgorithm,
    ) -> Result<PublicKey, KeyVaultError>;

    /// Returns the public key for an existing alias.
    async fn public_key(&self, alias: &ProfileVaultKeyAlias) -> Result<PublicKey, KeyVaultError>;

    /// Signs payload bytes with an existing Ed25519 key.
    async fn sign(
        &self,
        alias: &ProfileVaultKeyAlias,
        payload: &[u8],
    ) -> Result<Signature, KeyVaultError>;

    /// Performs X25519 key agreement with an existing agreement key.
    async fn x25519_agree(
        &self,
        alias: &ProfileVaultKeyAlias,
        peer_public_key: &[u8; 32],
    ) -> Result<DerivedSecret, KeyVaultError>;

    /// Stores one opaque secret in the domain-appropriate encrypted sidecar.
    async fn store_secret(
        &self,
        secret_ref: &ProfileVaultSecretRef,
        secret: &[u8],
    ) -> Result<(), KeyVaultError>;

    /// Loads one opaque secret from the domain-appropriate encrypted sidecar.
    async fn load_secret(
        &self,
        secret_ref: &ProfileVaultSecretRef,
    ) -> Result<Zeroizing<Vec<u8>>, KeyVaultError>;

    /// Deletes one exact signing/agreement alias. Missing entries are ignored.
    async fn delete_key(&self, alias: &ProfileVaultKeyAlias) -> Result<(), KeyVaultError>;

    /// Deletes one exact opaque secret entry. Missing entries are ignored.
    async fn delete_secret(&self, secret_ref: &ProfileVaultSecretRef) -> Result<(), KeyVaultError>;

    /// Lists signing/agreement aliases for the exact ProfileID and ignores all other entries.
    async fn list_key_aliases(
        &self,
        profile_id: &ProfileId,
    ) -> Result<Vec<ProfileVaultKeyAlias>, KeyVaultError>;

    /// Lists opaque secret references for the exact ProfileID and ignores all other entries.
    async fn list_secret_refs(
        &self,
        profile_id: &ProfileId,
    ) -> Result<Vec<ProfileVaultSecretRef>, KeyVaultError>;

    /// Destroys all trust-vault aliases, wrapping/mail aliases and sidecars for the exact
    /// ProfileID. Other Profiles must survive.
    async fn destroy_profile(&self, profile_id: &ProfileId) -> Result<(), KeyVaultError>;
}

fn is_lower_hex(value: &str) -> bool {
    value
        .bytes()
        .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn validate_host_local_id(local_id: &str) -> Result<(), ProfileVaultError> {
    if local_id.len() != 32 || !is_lower_hex(local_id) {
        return Err(ProfileVaultError::InvalidKeyId(
            "host local-id must be exactly 32 lowercase hex characters".into(),
        ));
    }
    Ok(())
}

fn parse_authority_index(index: &str) -> Result<u32, ProfileVaultError> {
    if index.is_empty()
        || (index.len() > 1 && index.starts_with('0'))
        || !index.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(ProfileVaultError::InvalidKeyId(
            "authority index must be decimal without leading zeros".into(),
        ));
    }
    index
        .parse::<u32>()
        .map_err(|_| ProfileVaultError::InvalidKeyId("authority index is out of range".into()))
}

fn validate_collection_id(collection_id: &str) -> Result<(), ProfileVaultError> {
    if collection_id.is_empty()
        || collection_id.len() > 128
        || !collection_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Err(ProfileVaultError::InvalidCollectionId(
            "collection id must be 1..=128 characters from [A-Za-z0-9._-]".into(),
        ));
    }
    Ok(())
}

fn person_pid32(person_id: &PersonId) -> Result<&str, ProfileVaultError> {
    let Some(pid32) = person_id.as_str().strip_prefix("person:") else {
        return Err(ProfileVaultError::InvalidKeyId(
            "PersonID must be person:<32 lowercase hex>".into(),
        ));
    };
    if pid32.len() != 32 || !is_lower_hex(pid32) {
        return Err(ProfileVaultError::InvalidKeyId(
            "PersonID must be person:<32 lowercase hex>".into(),
        ));
    }
    Ok(pid32)
}

fn validate_did_key_field(field: &str, value: &str) -> Result<(), ProfileVaultError> {
    crate::crypto::decode_did_key_pubkey(value)
        .map(|_| ())
        .map_err(|_| {
            ProfileVaultError::InvalidRecoveryImport(format!("{field} must be an Ed25519 did:key"))
        })
}

struct ProfileVaultCore {
    platform: Arc<dyn ProfileVaultPlatform>,
    profile_ref: ProfileRef,
    guard: Arc<ProfileGuardInner>,
}

impl fmt::Debug for ProfileVaultCore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProfileVaultCore")
            .field("profile_ref", &self.profile_ref)
            .finish_non_exhaustive()
    }
}

impl ProfileVaultCore {
    fn ensure_open(&self) -> Result<(), ProfileVaultError> {
        check_guard(&self.guard, &self.profile_ref)
    }

    fn key_alias(&self, key_id: &ProfileKeyId) -> Result<ProfileVaultKeyAlias, ProfileVaultError> {
        ProfileVaultKeyAlias::new(self.profile_ref.profile_id(), key_id)
    }

    fn secret_ref(
        &self,
        key_id: &ProfileKeyId,
    ) -> Result<ProfileVaultSecretRef, ProfileVaultError> {
        ProfileVaultSecretRef::new(self.profile_ref.profile_id(), key_id)
    }

    fn ensure_signing(
        &self,
        key_id: &ProfileKeyId,
        expected: KeyAlgorithm,
    ) -> Result<(), ProfileVaultError> {
        if key_id.algorithm() != Some(expected) {
            return Err(ProfileVaultError::InvalidKeyOperation(format!(
                "key {} is not a {expected:?} key",
                key_id.as_str()
            )));
        }
        Ok(())
    }

    async fn public_key(
        &self,
        key_id: &ProfileKeyId,
        expected: KeyAlgorithm,
    ) -> Result<[u8; 32], ProfileVaultError> {
        self.ensure_open()?;
        self.ensure_signing(key_id, expected)?;
        let alias = self.key_alias(key_id)?;
        let public = self.platform.public_key(&alias).await?;
        self.ensure_open()?;
        public_bytes(public, expected)
    }

    async fn generate_key(
        &self,
        key_id: &ProfileKeyId,
        algorithm: KeyAlgorithm,
    ) -> Result<[u8; 32], ProfileVaultError> {
        self.ensure_open()?;
        self.ensure_signing(key_id, algorithm)?;
        let alias = self.key_alias(key_id)?;
        let public = self.platform.generate_key(&alias, algorithm).await?;
        self.ensure_open()?;
        public_bytes(public, algorithm)
    }

    async fn sign_with_platform_key(
        &self,
        key_id: &ProfileKeyId,
        signing_input: &[u8],
    ) -> Result<Signature, ProfileVaultError> {
        self.ensure_open()?;
        self.ensure_signing(key_id, KeyAlgorithm::Ed25519)?;
        let alias = self.key_alias(key_id)?;
        let public = self.platform.public_key(&alias).await?;
        let public = public_bytes(public, KeyAlgorithm::Ed25519)?;
        let signature = self.platform.sign(&alias, signing_input).await?;
        self.ensure_open()?;
        if signature.0.len() != 64 || !ed25519::verify(&public, signing_input, &signature.0) {
            return Err(ProfileVaultError::InvalidPlatformKey(format!(
                "platform signature for {} did not verify",
                key_id.as_str()
            )));
        }
        Ok(signature)
    }

    async fn load_secret_bytes(
        &self,
        key_id: &ProfileKeyId,
        expected_len: usize,
    ) -> Result<Zeroizing<Vec<u8>>, ProfileVaultError> {
        self.ensure_open()?;
        let secret_ref = self.secret_ref(key_id)?;
        let bytes = self.platform.load_secret(&secret_ref).await?;
        self.ensure_open()?;
        if bytes.len() != expected_len {
            return Err(ProfileVaultError::InvalidPlatformKey(format!(
                "secret {} has length {}, expected {expected_len}",
                key_id.as_str(),
                bytes.len()
            )));
        }
        Ok(bytes)
    }

    async fn store_secret_bytes(
        &self,
        key_id: &ProfileKeyId,
        bytes: &[u8],
    ) -> Result<(), ProfileVaultError> {
        self.ensure_open()?;
        let secret_ref = self.secret_ref(key_id)?;
        self.platform.store_secret(&secret_ref, bytes).await?;
        self.ensure_open()?;
        Ok(())
    }

    async fn delete_alias_best_effort(&self, alias: &ProfileVaultKeyAlias) {
        let _ = self.platform.delete_key(alias).await;
    }
}

fn public_bytes(public: PublicKey, expected: KeyAlgorithm) -> Result<[u8; 32], ProfileVaultError> {
    match (public, expected) {
        (PublicKey::Ed25519(bytes), KeyAlgorithm::Ed25519)
        | (PublicKey::X25519(bytes), KeyAlgorithm::X25519) => Ok(bytes),
        (actual, expected) => Err(ProfileVaultError::InvalidPlatformKey(format!(
            "platform returned {actual:?} for expected {expected:?}"
        ))),
    }
}

fn seed_from_bytes(
    bytes: &Zeroizing<Vec<u8>>,
    label: &str,
) -> Result<Zeroizing<[u8; 32]>, ProfileVaultError> {
    if bytes.len() != 32 {
        return Err(ProfileVaultError::InvalidPlatformKey(format!(
            "{label} must be 32 bytes"
        )));
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(bytes);
    Ok(seed)
}

/// Profile-scoped trust KeyVault constructor and capability factory.
///
/// The orchestrator keeps this object in the App root. Do not hand it wholesale to Host code,
/// arbitrary UI or Person code. Hand out only the specific [`HostKeyVault`],
/// [`PersonKeyVault`] or [`PersonSigner`] capability needed by that component.
pub struct ProfileKeyVault {
    core: Arc<ProfileVaultCore>,
}

impl ProfileKeyVault {
    /// Binds a new ProfileKeyVault to an already validated ProfileID/generation and the
    /// App-root runtime guard. The platform adapter is used exactly as supplied.
    ///
    /// A closed guard, a different ProfileID or a different generation is rejected. There is no
    /// fallback to a file/memory store.
    pub fn open(
        platform: Arc<dyn ProfileVaultPlatform>,
        profile_id: ProfileId,
        generation: ProfileGeneration,
        guard: &ProfileRefGuard,
    ) -> Result<Self, ProfileVaultError> {
        let requested = ProfileRef::new(profile_id, generation);
        check_guard(&guard.inner, &requested)?;
        Ok(Self {
            core: Arc::new(ProfileVaultCore {
                platform,
                profile_ref: requested,
                guard: Arc::clone(&guard.inner),
            }),
        })
    }

    /// Returns this vault's bound ProfileRef after checking the runtime fence.
    pub fn profile_ref(&self) -> Result<ProfileRef, ProfileVaultError> {
        self.core.ensure_open()?;
        Ok(self.core.profile_ref.clone())
    }

    /// Creates a Host-domain recipient capability.
    pub fn host_key_vault(&self) -> Result<HostKeyVault, ProfileVaultError> {
        self.core.ensure_open()?;
        Ok(HostKeyVault {
            core: Arc::clone(&self.core),
        })
    }

    /// Creates a Person-domain recipient capability.
    pub fn person_key_vault(&self) -> Result<PersonKeyVault, ProfileVaultError> {
        self.core.ensure_open()?;
        Ok(PersonKeyVault {
            core: Arc::clone(&self.core),
        })
    }

    /// Creates the App-root-only administrative capability.
    pub fn profile_admin_only(&self) -> Result<ProfileAdminOnly, ProfileVaultError> {
        self.core.ensure_open()?;
        Ok(ProfileAdminOnly {
            core: Arc::clone(&self.core),
        })
    }
}

impl fmt::Debug for ProfileKeyVault {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProfileKeyVault")
            .field("profile_ref", &self.core.profile_ref)
            .finish_non_exhaustive()
    }
}

/// Host-domain capability view.
///
/// It can initialize/derive the HostSeed capability, derive the HostKey signing capability from
/// that seed without returning the seed, and manage Host address keys. It has no list, generic
/// load/store or Person operation.
///
/// ```compile_fail
/// # use did_sdk::profile_keyvault::HostKeyVault;
/// async fn leak(host: HostKeyVault) {
///     let _ = host.list_keys(None).await;
///     let _ = host.load_secret("host-root/seed").await;
///     let _ = host.delete("host-address/0123456789abcdef0123456789abcdef").await;
///     let _ = host.person_key_vault().await;
/// }
/// ```
pub struct HostKeyVault {
    core: Arc<ProfileVaultCore>,
}

impl HostKeyVault {
    /// Returns a capability that can initialize the fixed `host-root/seed` entry and derive a
    /// HostKey signing capability. The HostSeed bytes are never returned from this API.
    pub fn host_seed_capability(&self) -> Result<HostSeedCapability, ProfileVaultError> {
        self.core.ensure_open()?;
        Ok(HostSeedCapability {
            core: Arc::clone(&self.core),
        })
    }

    /// Returns a capability for Host-owned address signing/agreement keys only.
    pub fn host_address_capability(&self) -> Result<HostAddressKeyCapability, ProfileVaultError> {
        self.core.ensure_open()?;
        Ok(HostAddressKeyCapability {
            core: Arc::clone(&self.core),
        })
    }

    /// Initializes the fixed HostSeed entry. The opaque seed is generated and stored; it is not
    /// exposed.
    pub async fn initialize_host_seed(&self) -> Result<(), ProfileVaultError> {
        self.host_seed_capability()?.initialize_host_seed().await
    }

    /// Derives the HostKey signing capability using the Host root hash recorded by the Host's
    /// HostKeyBinding. Only the derived HostKeySeed is retained by the returned capability.
    pub async fn host_signing_capability(
        &self,
        host_root_hash: &[u8; 32],
    ) -> Result<HostSigningCapability, ProfileVaultError> {
        self.host_seed_capability()?
            .host_signing_capability(host_root_hash)
            .await
    }

    /// Generates a fresh Host-owned address signing key and associated agreement key.
    pub async fn generate_address_key(
        &self,
        local_id: &str,
    ) -> Result<HostAddressKeys, ProfileVaultError> {
        self.host_address_capability()?
            .generate_address_key(local_id)
            .await
    }

    /// Generates a CSPRNG local-id and the corresponding Host address key pair.
    pub async fn generate_fresh_address_key(&self) -> Result<HostAddressKeys, ProfileVaultError> {
        self.host_address_capability()?
            .generate_fresh_address_key()
            .await
    }

    /// Signs Host address payload bytes with `host-address/<local-id>`.
    pub async fn sign_host_address(
        &self,
        local_id: &str,
        payload: &[u8],
    ) -> Result<Signature, ProfileVaultError> {
        self.host_address_capability()?
            .sign_host_address(local_id, payload)
            .await
    }

    /// Returns the X25519 public key for `host-address-agreement/<local-id>`.
    pub async fn host_address_agreement_public_key(
        &self,
        local_id: &str,
    ) -> Result<[u8; 32], ProfileVaultError> {
        self.host_address_capability()?
            .agreement_public_key(local_id)
            .await
    }

    /// Performs X25519 agreement with a Host address key.
    pub async fn agree_host_address(
        &self,
        local_id: &str,
        peer_public_key: &[u8; 32],
    ) -> Result<DerivedSecret, ProfileVaultError> {
        self.host_address_capability()?
            .agree(local_id, peer_public_key)
            .await
    }

    /// Deletes both fixed Host address entries for one local-id.
    pub async fn delete_address_key(&self, local_id: &str) -> Result<(), ProfileVaultError> {
        self.host_address_capability()?
            .delete_address_key(local_id)
            .await
    }
}

impl fmt::Debug for HostKeyVault {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HostKeyVault")
            .field("profile_ref", &self.core.profile_ref)
            .finish_non_exhaustive()
    }
}

/// HostSeed sub-capability. It can initialize `host-root/seed` and derive a HostKey signing
/// capability, but exposes neither the raw seed nor a generic secret API.
pub struct HostSeedCapability {
    core: Arc<ProfileVaultCore>,
}

impl HostSeedCapability {
    /// Generates and stores the fixed opaque HostSeed.
    pub async fn initialize_host_seed(&self) -> Result<(), ProfileVaultError> {
        self.core.ensure_open()?;
        let key_id = ProfileKeyId::host_root_seed();
        let seed = generate_host_seed()
            .map_err(|error| ProfileVaultError::HostCapability(error.to_string()))?;
        self.core.ensure_open()?;
        self.core.store_secret_bytes(&key_id, &seed[..]).await
    }

    /// Loads the HostSeed internally and returns only the derived HostKey signing capability.
    pub async fn host_signing_capability(
        &self,
        host_root_hash: &[u8; 32],
    ) -> Result<HostSigningCapability, ProfileVaultError> {
        self.core.ensure_open()?;
        let key_id = ProfileKeyId::host_root_seed();
        let bytes = self.core.load_secret_bytes(&key_id, 32).await?;
        let host_seed = seed_from_bytes(&bytes, "HostSeed")?;
        let host_key_seed = derive_host_key_seed(&host_seed, host_root_hash)
            .map_err(|error| ProfileVaultError::HostCapability(error.to_string()))?;
        let host_id = host_id_from_key_seed(&host_key_seed);
        let public_key = ed25519::public_key_from_seed(&host_key_seed);
        self.core.ensure_open()?;
        Ok(HostSigningCapability {
            core: Arc::clone(&self.core),
            host_id,
            host_key_seed,
            public_key,
        })
    }
}

impl fmt::Debug for HostSeedCapability {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HostSeedCapability")
            .field("profile_ref", &self.core.profile_ref)
            .finish_non_exhaustive()
    }
}

/// Derived HostKey signing capability.
///
/// This retains only the HostKeySeed derived from the opaque HostSeed, never the HostSeed itself.
/// It can sign Host-level payload bytes for protocol Host objects; it cannot sign Person authority,
/// recovery authority, address-key or K_unlock operations. The caller must still apply the Host
/// object's own typed validation and domain prefix before calling [`Self::sign_host_payload`].
pub struct HostSigningCapability {
    core: Arc<ProfileVaultCore>,
    host_id: String,
    host_key_seed: HostKeySeed,
    public_key: [u8; 32],
}

impl HostSigningCapability {
    /// Current HostID (the HostKey's `did:key`) while the runtime is open.
    pub fn host_id(&self) -> Result<&str, ProfileVaultError> {
        self.core.ensure_open()?;
        Ok(&self.host_id)
    }

    /// HostKey public key while the runtime is open.
    pub fn public_key(&self) -> Result<[u8; 32], ProfileVaultError> {
        self.core.ensure_open()?;
        Ok(self.public_key)
    }

    /// Signs exact Host-level signing input with the derived HostKey capability. The returned
    /// signature is checked against the derived public key before it is released.
    pub fn sign_host_payload(&self, signing_input: &[u8]) -> Result<Signature, ProfileVaultError> {
        self.core.ensure_open()?;
        let signature = ed25519::sign_with_seed(&self.host_key_seed, signing_input);
        self.core.ensure_open()?;
        if signature.len() != 64 || !ed25519::verify(&self.public_key, signing_input, &signature) {
            return Err(ProfileVaultError::HostCapability(
                "derived HostKey signature did not verify".into(),
            ));
        }
        Ok(Signature(signature))
    }
}

impl fmt::Debug for HostSigningCapability {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HostSigningCapability")
            .field("profile_ref", &self.core.profile_ref)
            .field("host_id", &self.host_id)
            .finish_non_exhaustive()
    }
}

/// Public result of generating one Host-owned address key pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostAddressKeys {
    /// Fresh 32-lowercase-hex local-id shared by the signing and agreement KeyIDs.
    pub local_id: String,
    /// `host-address/<local-id>`.
    pub signing_key_id: ProfileKeyId,
    /// Ed25519 public key for the address signing key.
    pub signing_public_key: [u8; 32],
    /// `did:key` of the address signing key.
    pub signing_did_key: String,
    /// `host-address-agreement/<local-id>`.
    pub agreement_key_id: ProfileKeyId,
    /// X25519 public key for the address agreement key.
    pub agreement_public_key: [u8; 32],
}

/// Host-domain address signing/agreement capability.
pub struct HostAddressKeyCapability {
    core: Arc<ProfileVaultCore>,
}

impl HostAddressKeyCapability {
    /// Generates an Ed25519 `host-address/<local-id>` key and its X25519 agreement
    /// `host-address-agreement/<local-id>` counterpart for a caller-supplied local-id.
    ///
    /// The caller must supply a fresh 32-lowercase-hex CSPRNG token. Prefer
    /// [`Self::generate_fresh_address_key`] so this module owns that randomness.
    pub async fn generate_address_key(
        &self,
        local_id: &str,
    ) -> Result<HostAddressKeys, ProfileVaultError> {
        let signing_key_id = ProfileKeyId::host_address(local_id)?;
        let agreement_key_id = ProfileKeyId::host_address_agreement(local_id)?;
        let signing_alias = self.core.key_alias(&signing_key_id)?;
        let agreement_alias = self.core.key_alias(&agreement_key_id)?;
        self.core.ensure_open()?;
        let signing_public_key = self
            .core
            .generate_key(&signing_key_id, KeyAlgorithm::Ed25519)
            .await?;
        let agreement_public_key = match self
            .core
            .generate_key(&agreement_key_id, KeyAlgorithm::X25519)
            .await
        {
            Ok(public) => public,
            Err(error) => {
                self.core.delete_alias_best_effort(&signing_alias).await;
                return Err(error);
            }
        };
        if let Err(error) = self.core.ensure_open() {
            self.core.delete_alias_best_effort(&signing_alias).await;
            self.core.delete_alias_best_effort(&agreement_alias).await;
            return Err(error);
        }
        Ok(HostAddressKeys {
            local_id: local_id.to_string(),
            signing_key_id,
            signing_public_key,
            signing_did_key: encode_did_key(&signing_public_key),
            agreement_key_id,
            agreement_public_key,
        })
    }

    /// Generates a fresh 32-lowercase-hex CSPRNG local-id and both fixed address keys.
    pub async fn generate_fresh_address_key(&self) -> Result<HostAddressKeys, ProfileVaultError> {
        self.core.ensure_open()?;
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes)
            .map_err(|error| ProfileVaultError::EntropyUnavailable(error.to_string()))?;
        let local_id = hex::encode(bytes);
        self.generate_address_key(&local_id).await
    }

    /// Returns the Ed25519 address signing public key.
    pub async fn signing_public_key(&self, local_id: &str) -> Result<[u8; 32], ProfileVaultError> {
        let key_id = ProfileKeyId::host_address(local_id)?;
        self.core.public_key(&key_id, KeyAlgorithm::Ed25519).await
    }

    /// Returns the X25519 address agreement public key.
    pub async fn agreement_public_key(
        &self,
        local_id: &str,
    ) -> Result<[u8; 32], ProfileVaultError> {
        let key_id = ProfileKeyId::host_address_agreement(local_id)?;
        self.core.public_key(&key_id, KeyAlgorithm::X25519).await
    }

    /// Signs Host address payload bytes with the fixed address signing key.
    pub async fn sign_host_address(
        &self,
        local_id: &str,
        payload: &[u8],
    ) -> Result<Signature, ProfileVaultError> {
        let key_id = ProfileKeyId::host_address(local_id)?;
        self.core.sign_with_platform_key(&key_id, payload).await
    }

    /// Performs X25519 key agreement with the fixed address agreement key.
    pub async fn agree(
        &self,
        local_id: &str,
        peer_public_key: &[u8; 32],
    ) -> Result<DerivedSecret, ProfileVaultError> {
        self.core.ensure_open()?;
        let key_id = ProfileKeyId::host_address_agreement(local_id)?;
        self.core.ensure_signing(&key_id, KeyAlgorithm::X25519)?;
        let alias = self.core.key_alias(&key_id)?;
        let secret = self
            .platform()
            .x25519_agree(&alias, peer_public_key)
            .await?;
        self.core.ensure_open()?;
        if secret.as_bytes().len() != 32 {
            return Err(ProfileVaultError::InvalidPlatformKey(
                "X25519 agreement output must be 32 bytes".into(),
            ));
        }
        Ok(secret)
    }

    /// Deletes both profile-scoped address keys for one local-id.
    pub async fn delete_address_key(&self, local_id: &str) -> Result<(), ProfileVaultError> {
        self.core.ensure_open()?;
        let signing_key_id = ProfileKeyId::host_address(local_id)?;
        let agreement_key_id = ProfileKeyId::host_address_agreement(local_id)?;
        let signing_alias = self.core.key_alias(&signing_key_id)?;
        let agreement_alias = self.core.key_alias(&agreement_key_id)?;
        self.platform().delete_key(&signing_alias).await?;
        self.platform().delete_key(&agreement_alias).await?;
        self.core.ensure_open()?;
        Ok(())
    }

    fn platform(&self) -> &Arc<dyn ProfileVaultPlatform> {
        &self.core.platform
    }
}

impl fmt::Debug for HostAddressKeyCapability {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HostAddressKeyCapability")
            .field("profile_ref", &self.core.profile_ref)
            .finish_non_exhaustive()
    }
}

/// Person authority A role in the closed §6.3 signing table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PersonAuthorityRole {
    /// Initial A0. It signs only initial provider/enrollment actions.
    Initial,
    /// Current PCS Person authority A at the given authority index.
    Current {
        /// Decimal authority index recorded in the PCS.
        index: u32,
    },
    /// Fresh target A proof-of-possession role for an exact pending migration or restore.
    TargetProof {
        /// Fresh target authority index (must be at least 1).
        index: u32,
    },
}

impl PersonAuthorityRole {
    /// Rejects an invalid target index.
    pub fn validate(&self) -> Result<(), ProfileVaultError> {
        match self {
            Self::Initial | Self::Current { .. } => Ok(()),
            Self::TargetProof { index: 0 } => Err(ProfileVaultError::signing(
                "target_person_authority_proof requires a target index >= 1",
            )),
            Self::TargetProof { .. } => Ok(()),
        }
    }

    /// The frozen authority role token (without its index).
    #[must_use]
    pub fn as_token(&self) -> &'static str {
        match self {
            Self::Initial => "initial_person_authority",
            Self::Current { .. } => "current_person_authority",
            Self::TargetProof { .. } => "target_person_authority_proof",
        }
    }

    fn index(&self) -> u32 {
        match self {
            Self::Initial => 0,
            Self::Current { index } | Self::TargetProof { index } => *index,
        }
    }
}

impl fmt::Display for PersonAuthorityRole {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_token())
    }
}

/// Person recovery authority R role in the closed §6.3 signing table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PersonRecoveryRole {
    /// Initial R0. It signs initial provider/enrollment actions and the enrollment cancellation.
    Initial,
    /// Current PCS recovery authority R at the given authority index.
    Current {
        /// Decimal authority index recorded in the PCS.
        index: u32,
    },
    /// Fresh target R proof-of-possession role for an exact pending migration or restore.
    TargetProof {
        /// Fresh target authority index (must be at least 1).
        index: u32,
    },
}

impl PersonRecoveryRole {
    /// Rejects an invalid target index.
    pub fn validate(&self) -> Result<(), ProfileVaultError> {
        match self {
            Self::Initial | Self::Current { .. } => Ok(()),
            Self::TargetProof { index: 0 } => Err(ProfileVaultError::signing(
                "target_recovery_authority_proof requires a target index >= 1",
            )),
            Self::TargetProof { .. } => Ok(()),
        }
    }

    /// The frozen authority role token (without its index).
    #[must_use]
    pub fn as_token(&self) -> &'static str {
        match self {
            Self::Initial => "initial_recovery_authority",
            Self::Current { .. } => "current_recovery_authority",
            Self::TargetProof { .. } => "target_recovery_authority_proof",
        }
    }

    fn index(&self) -> u32 {
        match self {
            Self::Initial => 0,
            Self::Current { index } | Self::TargetProof { index } => *index,
        }
    }
}

impl fmt::Display for PersonRecoveryRole {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_token())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RolePhase {
    Initial,
    Current,
    TargetProof,
}

impl PersonAuthorityRole {
    fn phase(self) -> Result<RolePhase, ProfileVaultError> {
        self.validate()?;
        Ok(match self {
            Self::Initial => RolePhase::Initial,
            Self::Current { .. } => RolePhase::Current,
            Self::TargetProof { .. } => RolePhase::TargetProof,
        })
    }
}

impl PersonRecoveryRole {
    fn phase(self) -> Result<RolePhase, ProfileVaultError> {
        self.validate()?;
        Ok(match self {
            Self::Initial => RolePhase::Initial,
            Self::Current { .. } => RolePhase::Current,
            Self::TargetProof { .. } => RolePhase::TargetProof,
        })
    }
}

/// Closed actions that may be signed by a Profile-resident Person authority A.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PersonAuthorityAction {
    /// Unsigned `aimail.provider-reservation-authorization/v1` body.
    ProviderReservationAuthorization,
    /// Enrollment HostReservation body.
    EnrollmentReservation,
    /// Unsigned Provider credential acceptance object.
    CredentialAcceptance,
    /// Unsigned Person service-consent object.
    ServiceConfirmation,
    /// Migration HostReservation body.
    MigrationReservation,
    /// RecoveryTransition v2 body.
    RecoveryTransition,
}

impl PersonAuthorityAction {
    /// The frozen action token.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ProviderReservationAuthorization => "provider_reservation_authorization",
            Self::EnrollmentReservation => "enrollment_reservation",
            Self::CredentialAcceptance => "credential_acceptance",
            Self::ServiceConfirmation => "service_confirmation",
            Self::MigrationReservation => "migration_reservation",
            Self::RecoveryTransition => "recovery_transition",
        }
    }

    /// Resolves the exact domain after enforcing the closed action-to-role mapping.
    pub fn signing_domain(
        &self,
        role: PersonAuthorityRole,
    ) -> Result<&'static str, ProfileVaultError> {
        let phase = role.phase()?;
        match (self, phase) {
            (Self::ProviderReservationAuthorization, RolePhase::Initial) => {
                Ok(PROVIDER_RESERVATION_AUTHORIZATION_PERSON_AUTHORITY_DOMAIN)
            }
            (Self::EnrollmentReservation, RolePhase::Initial) => {
                Ok(HOST_RESERVATION_PERSON_AUTHORITY_DOMAIN)
            }
            (Self::CredentialAcceptance, RolePhase::Current) => {
                Ok(PROVIDER_CREDENTIAL_ACCEPTANCE_SIGNING_DOMAIN)
            }
            (Self::ServiceConfirmation, RolePhase::Current) => {
                Ok(SERVICE_CONFIRMATION_PERSON_CONSENT_SIGNING_DOMAIN)
            }
            (Self::MigrationReservation, RolePhase::TargetProof) => {
                Ok(HOST_RESERVATION_PERSON_AUTHORITY_DOMAIN)
            }
            (Self::RecoveryTransition, RolePhase::TargetProof) => {
                Ok(RECOVERY_TRANSITION_V2_PERSON_AUTHORITY_DOMAIN)
            }
            _ => Err(ProfileVaultError::signing(format!(
                "action {} cannot use Person authority role {}",
                self.as_str(),
                role.as_token()
            ))),
        }
    }
}

/// Closed actions that may be signed by a Profile-resident recovery authority R.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PersonRecoveryAction {
    /// Unsigned `aimail.provider-reservation-authorization/v1` body.
    ProviderReservationAuthorization,
    /// Enrollment HostReservation body.
    EnrollmentReservation,
    /// Migration HostReservation body.
    MigrationReservation,
    /// RecoveryTransition v2 body.
    RecoveryTransition,
    /// HostReservation cancel object.
    CancelReservation,
    /// PersonDeletion/delete canonical object.
    PersonDeletion,
}

impl PersonRecoveryAction {
    /// The frozen action token.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ProviderReservationAuthorization => "provider_reservation_authorization",
            Self::EnrollmentReservation => "enrollment_reservation",
            Self::MigrationReservation => "migration_reservation",
            Self::RecoveryTransition => "recovery_transition",
            Self::CancelReservation => "cancel_reservation",
            Self::PersonDeletion => "person_deletion",
        }
    }

    /// Resolves the exact domain after enforcing the closed action-to-role mapping.
    pub fn signing_domain(
        &self,
        role: PersonRecoveryRole,
    ) -> Result<&'static str, ProfileVaultError> {
        let phase = role.phase()?;
        match (self, phase) {
            (Self::ProviderReservationAuthorization, RolePhase::Initial) => {
                Ok(PROVIDER_RESERVATION_AUTHORIZATION_RECOVERY_AUTHORITY_DOMAIN)
            }
            (Self::EnrollmentReservation, RolePhase::Initial) => {
                Ok(HOST_RESERVATION_RECOVERY_AUTHORITY_DOMAIN)
            }
            (Self::MigrationReservation, RolePhase::Current) => {
                Ok(HOST_RESERVATION_CURRENT_RECOVERY_AUTHORITY_DOMAIN)
            }
            (Self::MigrationReservation, RolePhase::TargetProof) => {
                Ok(HOST_RESERVATION_RECOVERY_AUTHORITY_DOMAIN)
            }
            (Self::RecoveryTransition, RolePhase::Current) => {
                Ok(RECOVERY_TRANSITION_V2_OLD_RECOVERY_AUTHORITY_DOMAIN)
            }
            (Self::RecoveryTransition, RolePhase::TargetProof) => {
                Ok(RECOVERY_TRANSITION_V2_RECOVERY_AUTHORITY_DOMAIN)
            }
            (Self::CancelReservation, RolePhase::Initial | RolePhase::Current) => {
                Ok(HOST_RESERVATION_CANCEL_SIGNING_DOMAIN)
            }
            (Self::PersonDeletion, RolePhase::Current) => {
                Ok(PERSON_DELETION_RECOVERY_AUTHORITY_DOMAIN)
            }
            _ => Err(ProfileVaultError::signing(format!(
                "action {} cannot use recovery authority role {}",
                self.as_str(),
                role.as_token()
            ))),
        }
    }
}

/// Public Person authority/recovery key returned by key creation and public-key lookups.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonPublicKey {
    /// Fixed Profile KeyID.
    pub key_id: ProfileKeyId,
    /// Ed25519 public key bytes.
    pub public_key: [u8; 32],
    /// Ed25519 `did:key` public identifier.
    pub did_key: String,
}

/// Request for a closed Person authority A action.
pub struct PersonAuthoritySigningRequest<'a> {
    /// Action selected from the closed table.
    pub action: PersonAuthorityAction,
    /// Initial, current or target-proof Person authority role.
    pub role: PersonAuthorityRole,
    /// Exact unsigned canonical JSON object from the owning protocol section.
    pub unsigned_object: &'a Value,
}

/// Request for a closed recovery authority R action.
pub struct PersonRecoverySigningRequest<'a> {
    /// Action selected from the closed table.
    pub action: PersonRecoveryAction,
    /// Initial, current or target-proof recovery authority role.
    pub role: PersonRecoveryRole,
    /// Exact unsigned canonical JSON object from the owning protocol section.
    pub unsigned_object: &'a Value,
}

/// Request for the existing-wire `person_host_binding` action.
pub struct PersonHostBindingRequest<'a> {
    /// Must be the current Person authority role.
    pub role: PersonAuthorityRole,
    /// Existing `HostBindingClaims` object; this signs its line-based signing input.
    pub claims: &'a HostBindingClaims,
}

/// Request to open one Person-owned collection K_unlock.
pub struct CollectionUnlockRequest<'a> {
    /// Non-empty `[A-Za-z0-9._-]{1,128}` collection identifier.
    pub collection_id: &'a str,
}

/// Person-domain capability view.
///
/// It can create Person authority/recovery keys and store collection K_unlock material, but it
/// exposes no generic secret read or signing API. Signing and K_unlock access are obtained only
/// through a Person-bound [`PersonSigner`].
pub struct PersonKeyVault {
    core: Arc<ProfileVaultCore>,
}

impl PersonKeyVault {
    /// Returns a signer capability bound to exactly one PersonID.
    pub fn person_signer(&self, person_id: &PersonId) -> Result<PersonSigner, ProfileVaultError> {
        self.core.ensure_open()?;
        person_pid32(person_id)?;
        Ok(PersonSigner {
            core: Arc::clone(&self.core),
            person_id: person_id.clone(),
        })
    }

    /// Generates a non-exportable Person authority A key at `person-authority/<pid32>/a<n>`.
    pub async fn create_person_authority_key(
        &self,
        person_id: &PersonId,
        index: u32,
    ) -> Result<PersonPublicKey, ProfileVaultError> {
        let key_id = ProfileKeyId::person_authority(person_id, index)?;
        let public_key = self
            .core
            .generate_key(&key_id, KeyAlgorithm::Ed25519)
            .await?;
        PersonPublicKey::from_parts(key_id, public_key)
    }

    /// Generates a fresh opaque recovery authority R seed and stores it at
    /// `person-recovery/<pid32>/r<n>`. The seed is never returned; only its public DID is.
    pub async fn create_person_recovery_key(
        &self,
        person_id: &PersonId,
        index: u32,
    ) -> Result<PersonPublicKey, ProfileVaultError> {
        let key_id = ProfileKeyId::person_recovery(person_id, index)?;
        self.core.ensure_open()?;
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut seed[..])
            .map_err(|error| ProfileVaultError::EntropyUnavailable(error.to_string()))?;
        let public_key = ed25519::public_key_from_seed(&seed);
        self.core.store_secret_bytes(&key_id, &seed[..]).await?;
        PersonPublicKey::from_parts(key_id, public_key)
    }

    /// Stores collection K_unlock bytes for one Person/collection. Only the device-bound bytes are
    /// used; the K_unlock is never exported and is only readable through [`PersonSigner`].
    pub async fn store_collection_unlock(
        &self,
        person_id: &PersonId,
        collection_id: &str,
        unlock: &KUnlock,
    ) -> Result<(), ProfileVaultError> {
        let key_id = ProfileKeyId::person_k_unlock(person_id, collection_id)?;
        let bytes = unlock.copy_for_device_store();
        self.core.store_secret_bytes(&key_id, &bytes[..]).await
    }
}

impl fmt::Debug for PersonKeyVault {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PersonKeyVault")
            .field("profile_ref", &self.core.profile_ref)
            .finish_non_exhaustive()
    }
}

impl PersonPublicKey {
    fn from_parts(key_id: ProfileKeyId, public_key: [u8; 32]) -> Result<Self, ProfileVaultError> {
        Ok(Self {
            did_key: encode_did_key(&public_key),
            key_id,
            public_key,
        })
    }
}

/// Person-bound Person Signer capability.
///
/// It signs only the closed action/role pairs from `05` §6.3. It constructs canonical signing
/// input itself (domain + NUL + canonical JSON, or the existing line-based HostBindingClaims
/// input), has no raw seed/key load, no arbitrary-byte/digest signer and no Host operation.
/// Currentness, fresh PCS/Host/Provider/Service verification, UI, one-use confirmation and replay
/// protection remain the App PersonSigner action layer's responsibility.
///
/// ```compile_fail
/// # use did_sdk::profile_keyvault::PersonSigner;
/// async fn leak(signer: PersonSigner) {
///     let _ = signer.load_secret("host-root/seed").await;
///     let _ = signer.list_keys(None).await;
///     let _ = signer.delete("person-authority/11111111111111111111111111111111/a0").await;
///     let _ = signer.host_seed().await;
/// }
/// ```
pub struct PersonSigner {
    core: Arc<ProfileVaultCore>,
    person_id: PersonId,
}

impl PersonSigner {
    /// The exact Person bound to this signer.
    pub fn person_id(&self) -> Result<&PersonId, ProfileVaultError> {
        self.core.ensure_open()?;
        Ok(&self.person_id)
    }

    /// Returns the public key for a Profile-resident Person authority role.
    pub async fn authority_public_key(
        &self,
        role: PersonAuthorityRole,
    ) -> Result<PersonPublicKey, ProfileVaultError> {
        role.validate()?;
        let key_id = ProfileKeyId::person_authority(&self.person_id, role.index())?;
        let public_key = self.core.public_key(&key_id, KeyAlgorithm::Ed25519).await?;
        PersonPublicKey::from_parts(key_id, public_key)
    }

    /// Returns the public key for a Profile-resident recovery authority role.
    pub async fn recovery_public_key(
        &self,
        role: PersonRecoveryRole,
    ) -> Result<PersonPublicKey, ProfileVaultError> {
        role.validate()?;
        let key_id = ProfileKeyId::person_recovery(&self.person_id, role.index())?;
        let bytes = self.core.load_secret_bytes(&key_id, 32).await?;
        let seed = seed_from_bytes(&bytes, "recovery authority seed")?;
        let public_key = ed25519::public_key_from_seed(&seed);
        self.core.ensure_open()?;
        PersonPublicKey::from_parts(key_id, public_key)
    }

    /// Signs one closed Person authority action with a Profile-resident A key.
    pub async fn authorize(
        &self,
        request: PersonAuthoritySigningRequest<'_>,
    ) -> Result<Signature, ProfileVaultError> {
        let domain = request.action.signing_domain(request.role)?;
        let key_id = ProfileKeyId::person_authority(&self.person_id, request.role.index())?;
        let signing_input = canonical_signing_input(domain, request.unsigned_object)?;
        self.core
            .sign_with_platform_key(&key_id, &signing_input)
            .await
    }

    /// Signs the existing wire `HostBindingClaims` input for the current Person authority.
    ///
    /// This enforces the Person claims shape and exact issuer/current-A equality that can be
    /// checked without PCS/Host state. The App/orchestrator must verify fresh PCS/Host/HKB/HIA
    /// currentness and the separate Host proofs before using the signature.
    pub async fn authorize_person_host_binding(
        &self,
        request: PersonHostBindingRequest<'_>,
    ) -> Result<Signature, ProfileVaultError> {
        request.role.validate()?;
        if !matches!(request.role, PersonAuthorityRole::Current { .. }) {
            return Err(ProfileVaultError::signing(
                "person_host_binding requires current_person_authority",
            ));
        }
        let claims = request.claims;
        if claims.subject_kind != "person" {
            return Err(ProfileVaultError::InvalidHostBindingClaims(
                "subject_kind must be person".into(),
            ));
        }
        if claims.subject_id != self.person_id.as_str() {
            return Err(ProfileVaultError::InvalidHostBindingClaims(
                "subject_id must equal the signer's PersonID".into(),
            ));
        }
        if claims.role.is_some() || claims.scope.is_some() || claims.workspace.is_some() {
            return Err(ProfileVaultError::InvalidHostBindingClaims(
                "role, scope and workspace must be absent".into(),
            ));
        }
        if claims.binding_state != HostBindingState::Active {
            return Err(ProfileVaultError::InvalidHostBindingClaims(
                "binding_state must be active".into(),
            ));
        }
        if claims.issuer_host.host_id != claims.host_id
            || claims.issuer_host.host_key_binding_hash != claims.initial_host_key_binding_hash
        {
            return Err(ProfileVaultError::InvalidHostBindingClaims(
                "issuer_host must identify the same HostID and HostKeyBinding hash".into(),
            ));
        }
        let signing_input = claims
            .signing_input()
            .map_err(|error| ProfileVaultError::InvalidHostBindingClaims(error.to_string()))?;
        let key_id = ProfileKeyId::person_authority(&self.person_id, request.role.index())?;
        let public = self.core.public_key(&key_id, KeyAlgorithm::Ed25519).await?;
        let issuer = encode_did_key(&public);
        if claims.issuer != issuer {
            return Err(ProfileVaultError::InvalidHostBindingClaims(
                "issuer must equal the current Person authority did:key".into(),
            ));
        }
        self.core
            .sign_with_platform_key(&key_id, &signing_input)
            .await
    }

    /// Signs one closed recovery authority action with a Profile-resident R seed. The seed is
    /// loaded internally, zeroized after signing and never exposed.
    pub async fn use_recovery_authority(
        &self,
        request: PersonRecoverySigningRequest<'_>,
    ) -> Result<Signature, ProfileVaultError> {
        let domain = request.action.signing_domain(request.role)?;
        let key_id = ProfileKeyId::person_recovery(&self.person_id, request.role.index())?;
        let signing_input = canonical_signing_input(domain, request.unsigned_object)?;
        self.sign_with_recovery_seed(&key_id, &signing_input).await
    }

    /// Opens one collection K_unlock handle. The returned handle remains guard-checked and does
    /// not serialize or clone the secret.
    pub async fn open_collection_unlock(
        &self,
        request: CollectionUnlockRequest<'_>,
    ) -> Result<CollectionUnlockHandle, ProfileVaultError> {
        let key_id = ProfileKeyId::person_k_unlock(&self.person_id, request.collection_id)?;
        let bytes = self.core.load_secret_bytes(&key_id, 32).await?;
        let seed = seed_from_bytes(&bytes, "K_unlock")?;
        let unlock = KUnlock::from_device_store_bytes(*seed);
        self.core.ensure_open()?;
        Ok(CollectionUnlockHandle {
            core: Arc::clone(&self.core),
            key_id,
            collection_id: request.collection_id.to_string(),
            unlock,
        })
    }

    async fn sign_with_recovery_seed(
        &self,
        key_id: &ProfileKeyId,
        signing_input: &[u8],
    ) -> Result<Signature, ProfileVaultError> {
        self.core.ensure_open()?;
        let bytes = self.core.load_secret_bytes(key_id, 32).await?;
        let seed = seed_from_bytes(&bytes, "recovery authority seed")?;
        let public_key = ed25519::public_key_from_seed(&seed);
        let signature = ed25519::sign_with_seed(&seed, signing_input);
        self.core.ensure_open()?;
        if signature.len() != 64 || !ed25519::verify(&public_key, signing_input, &signature) {
            return Err(ProfileVaultError::InvalidPlatformKey(
                "recovery authority signature did not verify".into(),
            ));
        }
        Ok(Signature(signature))
    }
}

impl fmt::Debug for PersonSigner {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PersonSigner")
            .field("profile_ref", &self.core.profile_ref)
            .field("person_id", &self.person_id)
            .finish_non_exhaustive()
    }
}

/// Guard-checked handle to one collection K_unlock. It is neither `Clone` nor serializable.
pub struct CollectionUnlockHandle {
    core: Arc<ProfileVaultCore>,
    key_id: ProfileKeyId,
    collection_id: String,
    unlock: KUnlock,
}

impl CollectionUnlockHandle {
    /// Borrows the K_unlock while the runtime guard is open.
    pub fn unlock(&self) -> Result<&KUnlock, ProfileVaultError> {
        self.core.ensure_open()?;
        Ok(&self.unlock)
    }

    /// Consumes the handle and returns the K_unlock while the runtime guard is open.
    pub fn into_unlock(self) -> Result<KUnlock, ProfileVaultError> {
        self.core.ensure_open()?;
        Ok(self.unlock)
    }

    /// The collection identifier bound to this handle.
    pub fn collection_id(&self) -> Result<&str, ProfileVaultError> {
        self.core.ensure_open()?;
        Ok(&self.collection_id)
    }

    /// The fixed Profile KeyID bound to this handle.
    pub fn key_id(&self) -> Result<&ProfileKeyId, ProfileVaultError> {
        self.core.ensure_open()?;
        Ok(&self.key_id)
    }
}

impl fmt::Debug for CollectionUnlockHandle {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CollectionUnlockHandle")
            .field("profile_ref", &self.core.profile_ref)
            .field("key_id", &self.key_id)
            .field("collection_id", &self.collection_id)
            .field("unlock", &"<redacted>")
            .finish()
    }
}

fn canonical_signing_input(domain: &str, object: &Value) -> Result<Vec<u8>, ProfileVaultError> {
    if !object.is_object() {
        return Err(ProfileVaultError::signing(
            "unsigned object must be a canonical JSON object",
        ));
    }
    let canonical = canonical_json(object);
    let mut bytes = Vec::with_capacity(domain.len() + 1 + canonical.len());
    bytes.extend_from_slice(domain.as_bytes());
    bytes.push(0);
    bytes.extend_from_slice(canonical.as_bytes());
    Ok(bytes)
}

/// Exact-profile administrative capability for the App-root cleanup/recovery path only.
///
/// This is intentionally not reachable from Host or Person capabilities. It can enumerate only
/// this Profile's fixed trust KeyIDs, delete one exact key, destroy this Profile, and export the
/// single allowlisted current Person recovery seed for an identity-backup flow. It cannot export
/// HostSeed, HostKey, Person authority A, address keys, K_unlock, wrapping keys or mail secrets.
pub struct ProfileAdminOnly {
    core: Arc<ProfileVaultCore>,
}

impl ProfileAdminOnly {
    /// The exact ProfileID bound to this admin capability.
    pub fn profile_id(&self) -> Result<ProfileId, ProfileVaultError> {
        self.core.ensure_open()?;
        Ok(self.core.profile_ref.profile_id().clone())
    }

    /// Enumerates this Profile's fixed KeyIDs, optionally filtered by domain and storage class.
    ///
    /// Entries returned by the platform for any other Profile are ignored again here. There is no
    /// API that returns a global list across Profiles.
    pub async fn list_own_key_ids(
        &self,
        domain: Option<ProfileKeyDomain>,
        class: Option<ProfileKeyClass>,
    ) -> Result<Vec<ProfileKeyId>, ProfileVaultError> {
        self.core.ensure_open()?;
        let profile_id = self.core.profile_ref.profile_id().clone();
        let aliases = self.core.platform.list_key_aliases(&profile_id).await?;
        let secrets = self.core.platform.list_secret_refs(&profile_id).await?;
        self.core.ensure_open()?;

        let mut ids = BTreeSet::new();
        for alias in aliases {
            if alias.profile_id() != &profile_id {
                continue;
            }
            let key_id = alias.key_id();
            if domain.is_some_and(|domain| key_id.domain() != domain) {
                continue;
            }
            if class.is_some_and(|class| key_id.class() != class) {
                continue;
            }
            ids.insert(key_id.clone());
        }
        for secret in secrets {
            if secret.profile_id() != &profile_id {
                continue;
            }
            let key_id = secret.key_id();
            if domain.is_some_and(|domain| key_id.domain() != domain) {
                continue;
            }
            if class.is_some_and(|class| key_id.class() != class) {
                continue;
            }
            ids.insert(key_id.clone());
        }
        let mut ids: Vec<_> = ids.into_iter().collect();
        ids.sort_by(|left, right| left.as_str().cmp(right.as_str()));
        Ok(ids)
    }

    /// Deletes exactly one Profile-scoped fixed KeyID.
    pub async fn delete_key(&self, key_id: &ProfileKeyId) -> Result<(), ProfileVaultError> {
        self.core.ensure_open()?;
        match key_id.class() {
            ProfileKeyClass::Secret => {
                let secret_ref = self.core.secret_ref(key_id)?;
                self.core.platform.delete_secret(&secret_ref).await?;
            }
            ProfileKeyClass::Signing | ProfileKeyClass::Agreement => {
                let alias = self.core.key_alias(key_id)?;
                self.core.platform.delete_key(&alias).await?;
            }
        }
        self.core.ensure_open()?;
        Ok(())
    }

    /// Destroys every key alias, wrapping/mail alias and sidecar for exactly this Profile.
    ///
    /// The platform must implement the exact-prefix cleanup contract. After the adapter reports
    /// success, this method verifies that no exact-profile trust entries remain, then closes the
    /// runtime guard. If cleanup is incomplete, the guard remains open so the App can record
    /// `delete_pending` and retry; other Profiles are unaffected.
    pub async fn destroy_profile(&self) -> Result<(), ProfileVaultError> {
        self.core.ensure_open()?;
        let profile_id = self.core.profile_ref.profile_id().clone();
        self.core.platform.destroy_profile(&profile_id).await?;
        let mut remaining = 0usize;
        for alias in self.core.platform.list_key_aliases(&profile_id).await? {
            if alias.profile_id() == &profile_id {
                remaining += 1;
            }
        }
        for secret in self.core.platform.list_secret_refs(&profile_id).await? {
            if secret.profile_id() == &profile_id {
                remaining += 1;
            }
        }
        if remaining != 0 {
            return Err(ProfileVaultError::CleanupIncomplete(format!(
                "{remaining} trust-vault entries remain for Profile {profile_id}"
            )));
        }
        write_guard_state(&self.core.guard).open = false;
        Ok(())
    }

    /// Exports the only ordinary identity-backup KeyVault allowlist entry: the current Person
    /// recovery authority R seed.
    ///
    /// The caller must pass a `PersonRecoveryRole::Current { index }` that it has verified against
    /// the current signed PCS. Initial and target-proof roles are rejected. No HostSeed, Person
    /// authority A, address, K_unlock, wrapping or mail material is reachable through this method.
    /// The App identity-backup layer must additionally verify that the returned seed derives the
    /// current PCS R, bind the exact PCS/collection binding, and never include K_unlock.
    pub async fn export_backup_entries(
        &self,
        current_recovery: PersonRecoveryRole,
        person_id: &PersonId,
    ) -> Result<Vec<ProfileBackupKeyEntry>, ProfileVaultError> {
        let PersonRecoveryRole::Current { index } = current_recovery else {
            return Err(ProfileVaultError::InvalidRecoveryExportRole(
                current_recovery.as_token().into(),
            ));
        };
        let key_id = ProfileKeyId::person_recovery(person_id, index)?;
        if !key_id.is_recovery_seed() {
            return Err(ProfileVaultError::InvalidKeyOperation(
                "only a Person recovery authority seed is allowlisted".into(),
            ));
        }
        let bytes = self.core.load_secret_bytes(&key_id, 32).await?;
        let seed = seed_from_bytes(&bytes, "recovery authority seed")?;
        self.core.ensure_open()?;
        Ok(vec![ProfileBackupKeyEntry {
            key_id,
            recovery_authority_seed: RecoveryAuthoritySeed::from_seed_bytes(*seed),
        }])
    }
}

impl fmt::Debug for ProfileAdminOnly {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProfileAdminOnly")
            .field("profile_ref", &self.core.profile_ref)
            .finish_non_exhaustive()
    }
}

/// One entry of the ordinary identity-backup KeyVault allowlist. It is exactly a Person recovery
/// authority seed and its fixed KeyID. It is deliberately not serializable as a profile export.
pub struct ProfileBackupKeyEntry {
    /// Fixed `person-recovery/<pid32>/r<n>` KeyID.
    pub key_id: ProfileKeyId,
    /// Current recovery authority seed.
    pub recovery_authority_seed: RecoveryAuthoritySeed,
}

impl fmt::Debug for ProfileBackupKeyEntry {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProfileBackupKeyEntry")
            .field("key_id", &self.key_id)
            .field("recovery_authority_seed", &"<redacted>")
            .finish()
    }
}

/// Validated local RestoreJob identifier: `rst_` followed by 32 lowercase hex characters.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RestoreJobId(String);

impl RestoreJobId {
    /// Parses and validates a RestoreJob ID.
    pub fn parse(value: impl Into<String>) -> Result<Self, ProfileVaultError> {
        let value = value.into();
        if value.len() != 36 || !value.starts_with("rst_") || !is_lower_hex(&value[4..]) {
            return Err(ProfileVaultError::InvalidRecoveryImport(
                "RestoreJob ID must be rst_ followed by 32 lowercase hex characters".into(),
            ));
        }
        Ok(Self(value))
    }

    /// Borrows the canonical RestoreJob ID string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RestoreJobId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// Binding of an in-memory imported old recovery authority to one RestoreJob, old PCS identity
/// snapshot and target Profile.
///
/// All fields are public routing/checksum inputs, not secret material. The App root MUST verify
/// them against the signed root RestoreJob record, current chain PCS and target Profile state
/// before constructing a [`RecoveryImportContext`]. This type contains no KeyVault KeyID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryImportBinding {
    /// Root RestoreJob identifier.
    pub restore_job_id: RestoreJobId,
    /// Old PersonID.
    pub old_person_id: PersonId,
    /// Old HostID.
    pub old_host_id: String,
    /// Old HostKeyBinding hash.
    pub old_host_key_binding_hash: String,
    /// Old HIA ID.
    pub old_hia_id: String,
    /// Old Person authority A0 DID.
    pub old_person_authority: String,
    /// Old/current recovery authority R0 DID; must equal the imported seed's public DID.
    pub old_recovery_authority: String,
    /// Old PersonControlState epoch.
    pub old_person_control_epoch: u64,
    /// Old PersonControlState digest.
    pub old_person_control_state_digest: String,
    /// Fresh target ProfileRef.
    pub target_profile_ref: ProfileRef,
    /// Fresh target HostID.
    pub target_host_id: String,
    /// Fresh target HostKeyBinding hash.
    pub target_host_key_binding_hash: String,
    /// Fresh target Person authority A1 DID.
    pub target_person_authority: String,
    /// Fresh target recovery authority R1 DID.
    pub target_recovery_authority: String,
    /// Fresh target HIA ID.
    pub target_hia_id: String,
}

impl RecoveryImportBinding {
    /// Validates field shapes and freshness-distinctness rules that do not require live chain
    /// state. The App must still verify the signed root/chain/currentness facts.
    pub fn validate(&self) -> Result<(), ProfileVaultError> {
        person_pid32(&self.old_person_id)?;
        validate_host_id_shape(&self.old_host_id).map_err(|error| {
            ProfileVaultError::InvalidRecoveryImport(format!("old_host_id: {error}"))
        })?;
        validate_hash_field("old_host_key_binding_hash", &self.old_host_key_binding_hash)?;
        validate_hia_field("old_hia_id", &self.old_hia_id)?;
        validate_did_key_field("old_person_authority", &self.old_person_authority)?;
        validate_did_key_field("old_recovery_authority", &self.old_recovery_authority)?;
        if self.old_person_control_epoch == 0 {
            return Err(ProfileVaultError::InvalidRecoveryImport(
                "old_person_control_epoch must be nonzero".into(),
            ));
        }
        validate_hash_field(
            "old_person_control_state_digest",
            &self.old_person_control_state_digest,
        )?;
        validate_host_id_shape(&self.target_host_id).map_err(|error| {
            ProfileVaultError::InvalidRecoveryImport(format!("target_host_id: {error}"))
        })?;
        validate_hash_field(
            "target_host_key_binding_hash",
            &self.target_host_key_binding_hash,
        )?;
        validate_did_key_field("target_person_authority", &self.target_person_authority)?;
        validate_did_key_field("target_recovery_authority", &self.target_recovery_authority)?;
        validate_hia_field("target_hia_id", &self.target_hia_id)?;

        if self.old_host_id == self.target_host_id {
            return Err(ProfileVaultError::InvalidRecoveryImport(
                "target HostID must be fresh and distinct from the old HostID".into(),
            ));
        }
        if self.old_host_key_binding_hash == self.target_host_key_binding_hash {
            return Err(ProfileVaultError::InvalidRecoveryImport(
                "target HostKeyBinding hash must be fresh".into(),
            ));
        }
        if self.old_hia_id == self.target_hia_id {
            return Err(ProfileVaultError::InvalidRecoveryImport(
                "target HIA ID must be fresh".into(),
            ));
        }
        if self.old_person_authority == self.target_person_authority {
            return Err(ProfileVaultError::InvalidRecoveryImport(
                "target Person authority must be fresh".into(),
            ));
        }
        if self.old_recovery_authority == self.target_recovery_authority {
            return Err(ProfileVaultError::InvalidRecoveryImport(
                "target recovery authority must be fresh".into(),
            ));
        }
        if self.old_person_authority == self.old_recovery_authority
            || self.target_person_authority == self.target_recovery_authority
        {
            return Err(ProfileVaultError::InvalidRecoveryImport(
                "Person authority and recovery authority DIDs must be distinct".into(),
            ));
        }
        if self.old_person_authority == self.target_recovery_authority
            || self.old_recovery_authority == self.target_person_authority
        {
            return Err(ProfileVaultError::InvalidRecoveryImport(
                "target authorities must be distinct from every old authority".into(),
            ));
        }
        if self.old_host_id == self.old_person_authority
            || self.old_host_id == self.old_recovery_authority
            || self.target_host_id == self.target_person_authority
            || self.target_host_id == self.target_recovery_authority
        {
            return Err(ProfileVaultError::InvalidRecoveryImport(
                "HostKey and Person authority/recovery keys must be distinct".into(),
            ));
        }
        let distinct: BTreeSet<&str> = [
            self.old_host_id.as_str(),
            self.old_person_authority.as_str(),
            self.old_recovery_authority.as_str(),
            self.target_host_id.as_str(),
            self.target_person_authority.as_str(),
            self.target_recovery_authority.as_str(),
        ]
        .into_iter()
        .collect();
        if distinct.len() != 6 {
            return Err(ProfileVaultError::InvalidRecoveryImport(
                "all old/target HostKey and Person authority/recovery keys must be distinct".into(),
            ));
        }
        Ok(())
    }
}

fn validate_hash_field(field: &str, value: &str) -> Result<(), ProfileVaultError> {
    crate::validate_blake2b_hash_field(field, value)
        .map_err(|error| ProfileVaultError::InvalidRecoveryImport(error.to_string()))
}

fn validate_hia_field(field: &str, value: &str) -> Result<(), ProfileVaultError> {
    let Some(hex) = value.strip_prefix("0x") else {
        return Err(ProfileVaultError::InvalidRecoveryImport(format!(
            "{field} must be 0x<64 lowercase hex>"
        )));
    };
    if hex.len() != 64 || !is_lower_hex(hex) {
        return Err(ProfileVaultError::InvalidRecoveryImport(format!(
            "{field} must be 0x<64 lowercase hex>"
        )));
    }
    Ok(())
}

/// Closed imported-old-R actions accepted by one RestoreJob context.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ImportedRecoveryAction {
    /// Migration HostReservation body current-source-recovery slot.
    MigrationReservation,
    /// RecoveryTransition v2 body old-recovery-authority slot.
    RecoveryTransition,
}

impl ImportedRecoveryAction {
    /// The owning action token.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::MigrationReservation => "migration_reservation",
            Self::RecoveryTransition => "recovery_transition",
        }
    }

    fn signing_domain(self) -> &'static str {
        match self {
            Self::MigrationReservation => HOST_RESERVATION_CURRENT_RECOVERY_AUTHORITY_DOMAIN,
            Self::RecoveryTransition => RECOVERY_TRANSITION_V2_OLD_RECOVERY_AUTHORITY_DOMAIN,
        }
    }
}

/// Signing request for the imported old-R `migration_reservation`/`recovery_transition` slots.
pub struct ImportedRecoverySigningRequest<'a> {
    /// Closed imported action.
    pub action: ImportedRecoveryAction,
    /// Root RestoreJob identifier; must match the context binding.
    pub restore_job_id: &'a RestoreJobId,
    /// Target ProfileRef; must match the context binding.
    pub target_profile_ref: &'a ProfileRef,
    /// Exact unsigned canonical object from the owning protocol section.
    pub unsigned_object: &'a Value,
}

/// Signing request for the restore-only old-R current-role cancellation exception.
pub struct RestoreCancelSigningRequest<'a> {
    /// Root RestoreJob identifier; must match the context binding.
    pub restore_job_id: &'a RestoreJobId,
    /// Target ProfileRef; must match the context binding.
    pub target_profile_ref: &'a ProfileRef,
    /// Exact unsigned canonical `aimail.host-reservation-cancel/v1` object.
    pub unsigned_object: &'a Value,
}

/// Root-locked in-memory signing capability for the imported old recovery authority of one
/// RestoreJob.
///
/// This capability has no KeyVault KeyID, no storage domain, no serialization/export and no
/// generic signer. It is not `Clone` and its seed is zeroized on drop. It accepts only the exact
/// imported old-R slots of `migration_reservation` and `recovery_transition` for its one bound
/// RestoreJob/target, plus the restore-only normal-role `cancel_reservation` exception. The App
/// root must construct it only after the §5.9 checks and must commit, cancel or abort it
/// explicitly when the RestoreJob ends.
///
/// ```compile_fail
/// # use did_sdk::profile_keyvault::RecoveryImportContext;
/// fn leak(context: RecoveryImportContext) {
///     let _ = context.sign(b"raw bytes");
///     let _ = context.key_id();
/// }
/// ```
pub struct RecoveryImportContext {
    old_recovery_seed: Zeroizing<[u8; 32]>,
    binding: RecoveryImportBinding,
    #[cfg(test)]
    zeroized: Arc<AtomicBool>,
}

impl RecoveryImportContext {
    /// Creates the one-RestoreJob context from the allowlisted imported recovery seed and a
    /// validated binding. The seed's public DID must equal `binding.old_recovery_authority`.
    pub fn new(
        old_recovery_seed: &RecoveryAuthoritySeed,
        binding: RecoveryImportBinding,
    ) -> Result<Self, ProfileVaultError> {
        binding.validate()?;
        let seed = old_recovery_seed.copy_for_recovery();
        let did = encode_did_key(&ed25519::public_key_from_seed(&seed));
        if did != binding.old_recovery_authority {
            return Err(ProfileVaultError::InvalidRecoveryImport(
                "imported recovery seed does not derive the bound old recovery authority".into(),
            ));
        }
        Ok(Self {
            old_recovery_seed: seed,
            binding,
            #[cfg(test)]
            zeroized: Arc::new(AtomicBool::new(false)),
        })
    }

    /// The public binding (no seed) to which this context is restricted.
    #[must_use]
    pub fn binding(&self) -> &RecoveryImportBinding {
        &self.binding
    }

    /// Signs the exact imported old-R current-source slot for this RestoreJob's
    /// `migration_reservation` or `recovery_transition`.
    pub fn sign_imported_current_recovery_authority(
        &self,
        request: ImportedRecoverySigningRequest<'_>,
    ) -> Result<Signature, ProfileVaultError> {
        self.check_request_binding(request.restore_job_id, request.target_profile_ref)?;
        let signing_input =
            canonical_signing_input(request.action.signing_domain(), request.unsigned_object)?;
        self.sign(&signing_input)
    }

    /// Signs the restore-only uncommitted-migration cancellation with the old R seed under the
    /// normal current-recovery-authority cancel signing domain.
    pub fn sign_restore_cancel_reservation(
        &self,
        request: RestoreCancelSigningRequest<'_>,
    ) -> Result<Signature, ProfileVaultError> {
        self.check_request_binding(request.restore_job_id, request.target_profile_ref)?;
        let signing_input = canonical_signing_input(
            HOST_RESERVATION_CANCEL_SIGNING_DOMAIN,
            request.unsigned_object,
        )?;
        self.sign(&signing_input)
    }

    /// Explicitly commits and destroys the imported seed.
    pub fn commit(self) {}

    /// Explicitly cancels and destroys the imported seed.
    pub fn cancel(self) {}

    /// Explicitly aborts and destroys the imported seed.
    pub fn abort(self) {}

    #[cfg(test)]
    pub(crate) fn zeroization_probe(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.zeroized)
    }

    fn check_request_binding(
        &self,
        restore_job_id: &RestoreJobId,
        target_profile_ref: &ProfileRef,
    ) -> Result<(), ProfileVaultError> {
        if restore_job_id != &self.binding.restore_job_id {
            return Err(ProfileVaultError::InvalidRecoveryImport(
                "RestoreJob ID does not match this RecoveryImportContext".into(),
            ));
        }
        if target_profile_ref != &self.binding.target_profile_ref {
            return Err(ProfileVaultError::InvalidRecoveryImport(
                "target ProfileRef does not match this RecoveryImportContext".into(),
            ));
        }
        Ok(())
    }

    fn sign(&self, signing_input: &[u8]) -> Result<Signature, ProfileVaultError> {
        let public = ed25519::public_key_from_seed(&self.old_recovery_seed);
        let signature = ed25519::sign_with_seed(&self.old_recovery_seed, signing_input);
        if signature.len() != 64 || !ed25519::verify(&public, signing_input, &signature) {
            return Err(ProfileVaultError::InvalidPlatformKey(
                "imported recovery authority signature did not verify".into(),
            ));
        }
        Ok(Signature(signature))
    }
}

impl Drop for RecoveryImportContext {
    fn drop(&mut self) {
        self.old_recovery_seed.zeroize();
        #[cfg(test)]
        self.zeroized.store(true, Ordering::SeqCst);
    }
}

impl fmt::Debug for RecoveryImportContext {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RecoveryImportContext")
            .field("binding", &self.binding)
            .field("old_recovery_seed", &"<redacted>")
            .finish()
    }
}

#[cfg(any(test, feature = "test-profile-keyvault"))]
#[derive(Debug)]
struct MemoryProfileKeyEntry {
    key_id: KeyId,
    algorithm: KeyAlgorithm,
}

/// Feature-gated in-memory [`ProfileVaultPlatform`] for tests and development only.
///
/// It wraps [`MemoryKeystore`] for platform key handles and a separate in-memory map for opaque
/// secrets. It is never selected implicitly by [`ProfileKeyVault::open`], is not compiled by a
/// default production build and must never be installed in the production App.
#[cfg(any(test, feature = "test-profile-keyvault"))]
pub struct MemoryProfileVaultPlatform {
    keystore: MemoryKeystore,
    keys: RwLock<HashMap<ProfileVaultKeyAlias, MemoryProfileKeyEntry>>,
    secrets: RwLock<HashMap<ProfileVaultSecretRef, Zeroizing<Vec<u8>>>>,
}

#[cfg(any(test, feature = "test-profile-keyvault"))]
impl MemoryProfileVaultPlatform {
    /// Creates an empty in-memory Profile platform.
    #[must_use]
    pub fn new() -> Self {
        Self {
            keystore: MemoryKeystore::new(),
            keys: RwLock::new(HashMap::new()),
            secrets: RwLock::new(HashMap::new()),
        }
    }
}

#[cfg(any(test, feature = "test-profile-keyvault"))]
impl Default for MemoryProfileVaultPlatform {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(any(test, feature = "test-profile-keyvault"))]
impl fmt::Debug for MemoryProfileVaultPlatform {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MemoryProfileVaultPlatform")
            .field(
                "key_entries",
                &self.keys.read().map(|keys| keys.len()).unwrap_or(0),
            )
            .field(
                "secret_entries",
                &self
                    .secrets
                    .read()
                    .map(|secrets| secrets.len())
                    .unwrap_or(0),
            )
            .finish()
    }
}

#[cfg(any(test, feature = "test-profile-keyvault"))]
#[async_trait]
impl ProfileVaultPlatform for MemoryProfileVaultPlatform {
    async fn generate_key(
        &self,
        alias: &ProfileVaultKeyAlias,
        algorithm: KeyAlgorithm,
    ) -> Result<PublicKey, KeyVaultError> {
        let expected = alias.key_id().algorithm().ok_or_else(|| {
            KeyVaultError::InvalidKeyFormat(format!(
                "key {} is a secret class",
                alias.key_id().as_str()
            ))
        })?;
        if expected != algorithm {
            return Err(KeyVaultError::AlgorithmMismatch {
                key: alias.as_str(),
                actual: algorithm,
                expected,
            });
        }
        if self
            .keys
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .contains_key(alias)
        {
            return Err(KeyVaultError::KeyAlreadyExists(alias.as_str()));
        }
        let namespace = match algorithm {
            KeyAlgorithm::Ed25519 => KeyNamespace::ClientDid,
            KeyAlgorithm::X25519 => KeyNamespace::AddressKeyAgreement,
            KeyAlgorithm::Sr25519 => return Err(KeyVaultError::Unsupported),
        };
        let internal = self.keystore.generate(namespace, algorithm).await?;
        let public = self.keystore.public_key(&internal).await?;
        let inserted = {
            let mut keys = self.keys.write().unwrap_or_else(|error| error.into_inner());
            if keys.contains_key(alias) {
                false
            } else {
                keys.insert(
                    alias.clone(),
                    MemoryProfileKeyEntry {
                        key_id: internal.clone(),
                        algorithm,
                    },
                );
                true
            }
        };
        if !inserted {
            let _ = self.keystore.delete(&internal).await;
            return Err(KeyVaultError::KeyAlreadyExists(alias.as_str()));
        }
        Ok(public)
    }

    async fn public_key(&self, alias: &ProfileVaultKeyAlias) -> Result<PublicKey, KeyVaultError> {
        let internal = {
            let keys = self.keys.read().unwrap_or_else(|error| error.into_inner());
            keys.get(alias)
                .map(|entry| entry.key_id.clone())
                .ok_or_else(|| KeyVaultError::KeyNotFound(alias.as_str()))?
        };
        self.keystore.public_key(&internal).await
    }

    async fn sign(
        &self,
        alias: &ProfileVaultKeyAlias,
        payload: &[u8],
    ) -> Result<Signature, KeyVaultError> {
        let (internal, algorithm) = {
            let keys = self.keys.read().unwrap_or_else(|error| error.into_inner());
            let entry = keys
                .get(alias)
                .ok_or_else(|| KeyVaultError::KeyNotFound(alias.as_str()))?;
            (entry.key_id.clone(), entry.algorithm)
        };
        if algorithm != KeyAlgorithm::Ed25519 {
            return Err(KeyVaultError::AlgorithmMismatch {
                key: alias.as_str(),
                actual: algorithm,
                expected: KeyAlgorithm::Ed25519,
            });
        }
        self.keystore
            .sign_checked(
                &internal,
                payload,
                KeyNamespace::ClientDid,
                KeyAlgorithm::Ed25519,
            )
            .await
    }

    async fn x25519_agree(
        &self,
        alias: &ProfileVaultKeyAlias,
        peer_public_key: &[u8; 32],
    ) -> Result<DerivedSecret, KeyVaultError> {
        let (internal, algorithm) = {
            let keys = self.keys.read().unwrap_or_else(|error| error.into_inner());
            let entry = keys
                .get(alias)
                .ok_or_else(|| KeyVaultError::KeyNotFound(alias.as_str()))?;
            (entry.key_id.clone(), entry.algorithm)
        };
        if algorithm != KeyAlgorithm::X25519 {
            return Err(KeyVaultError::AlgorithmMismatch {
                key: alias.as_str(),
                actual: algorithm,
                expected: KeyAlgorithm::X25519,
            });
        }
        self.keystore.x25519_agree(&internal, peer_public_key).await
    }

    async fn store_secret(
        &self,
        secret_ref: &ProfileVaultSecretRef,
        secret: &[u8],
    ) -> Result<(), KeyVaultError> {
        let mut secrets = self
            .secrets
            .write()
            .unwrap_or_else(|error| error.into_inner());
        if secrets.contains_key(secret_ref) {
            return Err(KeyVaultError::KeyAlreadyExists(format!(
                "{}:{}",
                secret_ref.profile_id(),
                secret_ref.key_id()
            )));
        }
        secrets.insert(secret_ref.clone(), Zeroizing::new(secret.to_vec()));
        Ok(())
    }

    async fn load_secret(
        &self,
        secret_ref: &ProfileVaultSecretRef,
    ) -> Result<Zeroizing<Vec<u8>>, KeyVaultError> {
        let secrets = self
            .secrets
            .read()
            .unwrap_or_else(|error| error.into_inner());
        let secret = secrets.get(secret_ref).ok_or_else(|| {
            KeyVaultError::KeyNotFound(format!(
                "{}:{}",
                secret_ref.profile_id(),
                secret_ref.key_id()
            ))
        })?;
        Ok(Zeroizing::new(secret.to_vec()))
    }

    async fn delete_key(&self, alias: &ProfileVaultKeyAlias) -> Result<(), KeyVaultError> {
        let internal = self
            .keys
            .write()
            .unwrap_or_else(|error| error.into_inner())
            .remove(alias)
            .map(|entry| entry.key_id);
        if let Some(internal) = internal {
            self.keystore.delete(&internal).await?;
        }
        Ok(())
    }

    async fn delete_secret(&self, secret_ref: &ProfileVaultSecretRef) -> Result<(), KeyVaultError> {
        self.secrets
            .write()
            .unwrap_or_else(|error| error.into_inner())
            .remove(secret_ref);
        Ok(())
    }

    async fn list_key_aliases(
        &self,
        profile_id: &ProfileId,
    ) -> Result<Vec<ProfileVaultKeyAlias>, KeyVaultError> {
        let keys = self.keys.read().unwrap_or_else(|error| error.into_inner());
        let mut aliases: Vec<_> = keys
            .keys()
            .filter(|alias| alias.profile_id() == profile_id)
            .cloned()
            .collect();
        aliases.sort_by_key(ProfileVaultKeyAlias::as_str);
        Ok(aliases)
    }

    async fn list_secret_refs(
        &self,
        profile_id: &ProfileId,
    ) -> Result<Vec<ProfileVaultSecretRef>, KeyVaultError> {
        let secrets = self
            .secrets
            .read()
            .unwrap_or_else(|error| error.into_inner());
        let mut refs: Vec<_> = secrets
            .keys()
            .filter(|secret_ref| secret_ref.profile_id() == profile_id)
            .cloned()
            .collect();
        refs.sort_by_key(|secret_ref| {
            format!("{}:{}", secret_ref.profile_id(), secret_ref.key_id())
        });
        Ok(refs)
    }

    async fn destroy_profile(&self, profile_id: &ProfileId) -> Result<(), KeyVaultError> {
        let internal_ids: Vec<KeyId> = {
            let mut keys = self.keys.write().unwrap_or_else(|error| error.into_inner());
            let matching: Vec<_> = keys
                .keys()
                .filter(|alias| alias.profile_id() == profile_id)
                .cloned()
                .collect();
            let mut internal_ids = Vec::with_capacity(matching.len());
            for alias in matching {
                if let Some(entry) = keys.remove(&alias) {
                    internal_ids.push(entry.key_id);
                }
            }
            internal_ids
        };
        for internal in internal_ids {
            self.keystore.delete(&internal).await?;
        }
        self.secrets
            .write()
            .unwrap_or_else(|error| error.into_inner())
            .retain(|secret_ref, _| secret_ref.profile_id() != profile_id);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::*;
    use crate::backup_v2::RecoveryAuthoritySeed;
    use crate::host::HostRef;
    use crate::host_lifecycle::{
        HOST_RESERVATION_CANCEL_SIGNING_DOMAIN, HOST_RESERVATION_CURRENT_RECOVERY_AUTHORITY_DOMAIN,
        HOST_RESERVATION_PERSON_AUTHORITY_DOMAIN, HOST_RESERVATION_RECOVERY_AUTHORITY_DOMAIN,
        RECOVERY_TRANSITION_V2_OLD_RECOVERY_AUTHORITY_DOMAIN,
        RECOVERY_TRANSITION_V2_PERSON_AUTHORITY_DOMAIN,
        RECOVERY_TRANSITION_V2_RECOVERY_AUTHORITY_DOMAIN,
    };
    use crate::keyvault_core::crypto::blake2::blake2b256;
    use crate::person_control::PERSON_DELETION_RECOVERY_AUTHORITY_DOMAIN;
    use crate::recovery_factor::KUnlock;
    use crate::service_v2::{
        PROVIDER_CREDENTIAL_ACCEPTANCE_SIGNING_DOMAIN,
        PROVIDER_RESERVATION_AUTHORIZATION_PERSON_AUTHORITY_DOMAIN,
        PROVIDER_RESERVATION_AUTHORIZATION_RECOVERY_AUTHORITY_DOMAIN,
        SERVICE_CONFIRMATION_PERSON_CONSENT_SIGNING_DOMAIN,
    };
    use serde_json::json;
    use std::sync::atomic::Ordering;

    const PROFILE_A: &str = "prf_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const PROFILE_B: &str = "prf_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const PERSON_A: &str = "person:11111111111111111111111111111111";
    const PERSON_B: &str = "person:22222222222222222222222222222222";
    const LOCAL: &str = "0123456789abcdef0123456789abcdef";
    const HOST_ROOT_HASH: [u8; 32] = [0x71; 32];

    fn profile(value: &str) -> ProfileId {
        ProfileId::parse(value).unwrap()
    }

    fn person(value: &str) -> PersonId {
        PersonId::parse(value).unwrap()
    }

    fn generation(value: u64) -> ProfileGeneration {
        ProfileGeneration::new(value).unwrap()
    }

    fn platform() -> Arc<dyn ProfileVaultPlatform> {
        Arc::new(MemoryProfileVaultPlatform::new())
    }

    fn open_profile(
        platform: Arc<dyn ProfileVaultPlatform>,
        profile_id: ProfileId,
        generation_value: u64,
    ) -> (ProfileRefGuard, ProfileKeyVault) {
        let guard = ProfileRefGuard::open(ProfileRef::new(
            profile_id.clone(),
            generation(generation_value),
        ));
        let vault =
            ProfileKeyVault::open(platform, profile_id, generation(generation_value), &guard)
                .unwrap();
        (guard, vault)
    }

    fn hash(label: &[u8]) -> String {
        format!("blake2b:{}", hex::encode(blake2b256(label)))
    }

    fn hia(byte: u8) -> String {
        format!("0x{}", format!("{byte:02x}").repeat(32))
    }

    fn ed_did(seed: &[u8; 32]) -> String {
        encode_did_key(&ed25519::public_key_from_seed(seed))
    }

    fn key_set(ids: Vec<ProfileKeyId>) -> BTreeSet<ProfileKeyId> {
        ids.into_iter().collect()
    }

    fn canonical_input(domain: &str, object: &Value) -> Vec<u8> {
        let mut bytes = domain.as_bytes().to_vec();
        bytes.push(0);
        bytes.extend_from_slice(canonical_json(object).as_bytes());
        bytes
    }

    async fn assert_authority_case(
        signer: &PersonSigner,
        role: PersonAuthorityRole,
        action: PersonAuthorityAction,
        domain: &str,
        public_key: &[u8; 32],
        object: &Value,
    ) {
        let signature = signer
            .authorize(PersonAuthoritySigningRequest {
                action,
                role,
                unsigned_object: object,
            })
            .await
            .unwrap();
        assert_eq!(signature.0.len(), 64);
        assert!(ed25519::verify(
            public_key,
            &canonical_input(domain, object),
            &signature.0
        ));
    }

    async fn assert_recovery_case(
        signer: &PersonSigner,
        role: PersonRecoveryRole,
        action: PersonRecoveryAction,
        domain: &str,
        public_key: &[u8; 32],
        object: &Value,
    ) {
        let signature = signer
            .use_recovery_authority(PersonRecoverySigningRequest {
                action,
                role,
                unsigned_object: object,
            })
            .await
            .unwrap();
        assert_eq!(signature.0.len(), 64);
        assert!(ed25519::verify(
            public_key,
            &canonical_input(domain, object),
            &signature.0
        ));
    }

    #[test]
    fn profile_and_fixed_key_ids_are_closed() {
        let profile_a = profile(PROFILE_A);
        assert_eq!(profile_a.as_str(), PROFILE_A);
        assert!(ProfileId::parse("prf_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").is_err());
        assert!(ProfileId::parse("prf_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").is_err());
        assert!(ProfileId::parse("xrf_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").is_err());
        assert!(ProfileId::parse("prf_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaag").is_err());
        assert!(ProfileId::parse("prf_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").is_err());

        assert!(ProfileGeneration::new(0).is_err());
        assert_eq!(generation(1).get(), 1);
        assert_eq!(generation(1).next().unwrap().get(), 2);
        assert!(matches!(
            generation(u64::MAX).next(),
            Err(ProfileVaultError::GenerationOverflow)
        ));

        let profile_ref = ProfileRef::new(profile_a.clone(), generation(7));
        let wire = serde_json::to_value(&profile_ref).unwrap();
        assert_eq!(wire, json!({"profile_id": PROFILE_A, "generation": 7}));
        assert_eq!(
            serde_json::from_value::<ProfileRef>(wire).unwrap(),
            profile_ref
        );
        assert!(
            serde_json::from_value::<ProfileRef>(json!({
                "profile_id": PROFILE_A,
                "generation": 0
            }))
            .is_err()
        );

        let person_a = person(PERSON_A);
        let pid32 = "11111111111111111111111111111111";
        let host_seed_id = ProfileKeyId::host_root_seed();
        let host_address = ProfileKeyId::host_address(LOCAL).unwrap();
        let host_agreement = ProfileKeyId::host_address_agreement(LOCAL).unwrap();
        let authority = ProfileKeyId::person_authority(&person_a, 1).unwrap();
        let recovery = ProfileKeyId::person_recovery(&person_a, 0).unwrap();
        let unlock = ProfileKeyId::person_k_unlock(&person_a, "col_A-1.2_3").unwrap();

        assert_eq!(host_seed_id.as_str(), "host-root/seed");
        assert_eq!(host_seed_id.domain(), ProfileKeyDomain::Host);
        assert_eq!(host_seed_id.class(), ProfileKeyClass::Secret);
        assert_eq!(host_address.as_str(), format!("host-address/{LOCAL}"));
        assert_eq!(host_address.class(), ProfileKeyClass::Signing);
        assert_eq!(host_address.algorithm(), Some(KeyAlgorithm::Ed25519));
        assert_eq!(
            host_agreement.as_str(),
            format!("host-address-agreement/{LOCAL}")
        );
        assert_eq!(host_agreement.class(), ProfileKeyClass::Agreement);
        assert_eq!(host_agreement.algorithm(), Some(KeyAlgorithm::X25519));
        assert_eq!(authority.as_str(), format!("person-authority/{pid32}/a1"));
        assert_eq!(authority.domain(), ProfileKeyDomain::Person);
        assert_eq!(authority.class(), ProfileKeyClass::Signing);
        assert_eq!(recovery.as_str(), format!("person-recovery/{pid32}/r0"));
        assert!(recovery.is_recovery_seed());
        assert_eq!(
            unlock.as_str(),
            format!("person-k-unlock/{pid32}/col_A-1.2_3")
        );

        for key_id in [
            &host_seed_id,
            &host_address,
            &host_agreement,
            &authority,
            &recovery,
            &unlock,
        ] {
            assert_eq!(&ProfileKeyId::parse(key_id.as_str()).unwrap(), key_id);
        }

        assert!(ProfileKeyId::host_address("ABCDEF").is_err());
        assert!(ProfileKeyId::host_address(&"a".repeat(31)).is_err());
        assert!(ProfileKeyId::host_address(&"a".repeat(33)).is_err());
        assert!(ProfileKeyId::host_address("0123456789abcdef0123456789abcdeg").is_err());
        assert!(ProfileKeyId::host_address("host-address/outside").is_err());
        assert!(
            ProfileKeyId::person_authority(&person("person:zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"), 0)
                .is_err()
        );
        assert!(
            ProfileKeyId::person_authority(&person("person:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"), 0)
                .is_err()
        );
        assert!(
            ProfileKeyId::person_authority(&person("person:1111111111111111111111111111111111"), 0)
                .is_err()
        );
        assert!(ProfileKeyId::parse(format!("person-authority/{pid32}/a00")).is_err());
        assert!(ProfileKeyId::parse(format!("person-authority/{pid32}/a")).is_err());
        assert!(ProfileKeyId::parse(format!("person-authority/{pid32}/a1/extra")).is_err());
        assert!(ProfileKeyId::parse(format!("person-recovery/{pid32}/r01")).is_err());
        assert!(ProfileKeyId::parse(format!("person-recovery/{pid32}/a0")).is_err());
        assert!(ProfileKeyId::parse(format!("person-k-unlock/{pid32}/")).is_err());
        assert!(ProfileKeyId::parse(format!("person-k-unlock/{pid32}/a/b")).is_err());
        assert!(ProfileKeyId::parse(format!("person-k-unlock/{pid32}/a+b")).is_err());
        assert!(ProfileKeyId::person_k_unlock(&person_a, &"a".repeat(129)).is_err());
        assert!(ProfileKeyId::parse("host-address/../seed").is_err());
        assert!(ProfileKeyId::parse("client-did/legacy").is_err());
        assert!(ProfileKeyId::parse("host-root/other").is_err());
        assert!(ProfileKeyId::parse(format!("{PROFILE_A}:host-root/seed")).is_err());

        let alias = ProfileVaultKeyAlias::new(&profile_a, &host_address).unwrap();
        assert_eq!(
            alias.as_str(),
            format!("aimail-profile-v1:{PROFILE_A}:key:host-address/{LOCAL}")
        );
        assert_eq!(ProfileVaultKeyAlias::parse(&alias.as_str()).unwrap(), alias);
        assert!(ProfileVaultKeyAlias::new(&profile_a, &host_seed_id).is_err());
        assert!(
            ProfileVaultKeyAlias::parse(&format!(
                "aimail-profile-v1:{PROFILE_A}:key:host-root/seed"
            ))
            .is_err()
        );
        assert!(
            ProfileVaultKeyAlias::parse(&format!("aimail-profile-v1:{PROFILE_A}:host-wrap"))
                .is_err()
        );
        assert!(ProfileVaultKeyAlias::parse("host-root/seed").is_err());
        let profile_b = profile(PROFILE_B);
        assert!(matches!(
            alias.ensure_profile(&profile_b),
            Err(ProfileVaultError::ProfileMismatch { .. })
        ));
        alias.ensure_profile(&profile_a).unwrap();

        let secret_ref = ProfileVaultSecretRef::new(&profile_a, &host_seed_id).unwrap();
        assert!(ProfileVaultSecretRef::new(&profile_a, &host_address).is_err());
        assert!(matches!(
            secret_ref.ensure_profile(&profile_b),
            Err(ProfileVaultError::ProfileMismatch { .. })
        ));
        assert!(
            ProfileVaultKeyAlias::parse(&format!(
                "aimail-profile-v1:{PROFILE_A}:key:person-authority/{pid32}/A0"
            ))
            .is_err()
        );

        assert!(PersonAuthorityRole::Initial.validate().is_ok());
        assert!(PersonAuthorityRole::Current { index: 0 }.validate().is_ok());
        assert!(
            PersonAuthorityRole::TargetProof { index: 0 }
                .validate()
                .is_err()
        );
        assert!(
            PersonAuthorityRole::TargetProof { index: 1 }
                .validate()
                .is_ok()
        );
        assert!(PersonRecoveryRole::Initial.validate().is_ok());
        assert!(PersonRecoveryRole::Current { index: 2 }.validate().is_ok());
        assert!(
            PersonRecoveryRole::TargetProof { index: 0 }
                .validate()
                .is_err()
        );
        assert_eq!(
            PersonAuthorityRole::Current { index: 4 }.as_token(),
            "current_person_authority"
        );
        assert_eq!(
            PersonRecoveryRole::TargetProof { index: 5 }.as_token(),
            "target_recovery_authority_proof"
        );

        let guard = ProfileRefGuard::open(ProfileRef::new(profile_a.clone(), generation(1)));
        assert!(matches!(
            guard.advance_to(generation(1)),
            Err(ProfileVaultError::InvalidProfileGeneration(_))
        ));
        assert!(guard.is_open());
        assert_eq!(
            guard.advance_to(generation(2)).unwrap().generation().get(),
            2
        );
        let max_guard = ProfileRefGuard::open(ProfileRef::new(profile_a, generation(u64::MAX)));
        assert!(matches!(
            max_guard.advance_generation(),
            Err(ProfileVaultError::GenerationOverflow)
        ));
        assert!(!max_guard.is_open());
        assert!(matches!(
            max_guard.advance_generation(),
            Err(ProfileVaultError::Closed)
        ));
    }

    #[tokio::test]
    async fn guard_generation_close_and_drop_fail_every_capability() {
        let platform = platform();
        let profile_id = profile(PROFILE_A);
        let (guard, vault) = open_profile(Arc::clone(&platform), profile_id.clone(), 1);
        let host = vault.host_key_vault().unwrap();
        host.initialize_host_seed().await.unwrap();
        let host_signing = host.host_signing_capability(&HOST_ROOT_HASH).await.unwrap();
        let host_id = host_signing.host_id().unwrap().to_string();
        let address = host
            .host_address_capability()
            .unwrap()
            .generate_address_key(LOCAL)
            .await
            .unwrap();
        assert_eq!(
            address.signing_did_key,
            encode_did_key(&address.signing_public_key)
        );

        let person_id = person(PERSON_A);
        let person_vault = vault.person_key_vault().unwrap();
        person_vault
            .create_person_authority_key(&person_id, 0)
            .await
            .unwrap();
        person_vault
            .create_person_recovery_key(&person_id, 0)
            .await
            .unwrap();
        let unlock = KUnlock::from_device_store_bytes([0x44; 32]);
        person_vault
            .store_collection_unlock(&person_id, "col-a", &unlock)
            .await
            .unwrap();
        let signer = person_vault.person_signer(&person_id).unwrap();
        let handle = signer
            .open_collection_unlock(CollectionUnlockRequest {
                collection_id: "col-a",
            })
            .await
            .unwrap();
        let admin = vault.profile_admin_only().unwrap();
        let object = json!({"probe": "stale"});

        let next = guard.advance_generation().unwrap();
        assert_eq!(next.generation().get(), 2);
        assert!(matches!(
            vault.profile_ref(),
            Err(ProfileVaultError::StaleGeneration {
                current: 2,
                requested: 1
            })
        ));
        assert!(matches!(
            vault.host_key_vault(),
            Err(ProfileVaultError::StaleGeneration { .. })
        ));
        assert!(matches!(
            host_signing.sign_host_payload(b"stale"),
            Err(ProfileVaultError::StaleGeneration { .. })
        ));
        assert!(matches!(
            host_signing.host_id(),
            Err(ProfileVaultError::StaleGeneration { .. })
        ));
        assert!(matches!(
            signer
                .authorize(PersonAuthoritySigningRequest {
                    action: PersonAuthorityAction::EnrollmentReservation,
                    role: PersonAuthorityRole::Initial,
                    unsigned_object: &object,
                })
                .await,
            Err(ProfileVaultError::StaleGeneration { .. })
        ));
        assert!(matches!(
            handle.unlock(),
            Err(ProfileVaultError::StaleGeneration { .. })
        ));
        assert!(matches!(
            admin.list_own_key_ids(None, None).await,
            Err(ProfileVaultError::StaleGeneration { .. })
        ));
        assert!(matches!(
            ProfileKeyVault::open(
                Arc::clone(&platform),
                profile_id.clone(),
                generation(1),
                &guard
            ),
            Err(ProfileVaultError::StaleGeneration {
                current: 2,
                requested: 1
            })
        ));
        assert!(matches!(
            ProfileKeyVault::open(
                Arc::clone(&platform),
                profile(PROFILE_B),
                generation(2),
                &guard
            ),
            Err(ProfileVaultError::ProfileMismatch { .. })
        ));

        let vault2 = ProfileKeyVault::open(
            Arc::clone(&platform),
            profile_id.clone(),
            generation(2),
            &guard,
        )
        .unwrap();
        assert_eq!(vault2.profile_ref().unwrap(), next);
        let host2 = vault2.host_key_vault().unwrap();
        let host_signing2 = host2
            .host_signing_capability(&HOST_ROOT_HASH)
            .await
            .unwrap();
        assert_eq!(host_signing2.host_id().unwrap(), host_id);
        assert!(host_signing2.sign_host_payload(b"fresh").is_ok());
        let signer2 = vault2
            .person_key_vault()
            .unwrap()
            .person_signer(&person_id)
            .unwrap();
        let handle2 = signer2
            .open_collection_unlock(CollectionUnlockRequest {
                collection_id: "col-a",
            })
            .await
            .unwrap();
        let admin2 = vault2.profile_admin_only().unwrap();

        guard.close();
        assert!(!guard.is_open());
        assert!(matches!(
            vault2.profile_ref(),
            Err(ProfileVaultError::Closed)
        ));
        assert!(matches!(
            host_signing2.sign_host_payload(b"closed"),
            Err(ProfileVaultError::Closed)
        ));
        assert!(matches!(
            host_signing2.host_id(),
            Err(ProfileVaultError::Closed)
        ));
        assert!(matches!(
            signer2
                .authorize(PersonAuthoritySigningRequest {
                    action: PersonAuthorityAction::EnrollmentReservation,
                    role: PersonAuthorityRole::Initial,
                    unsigned_object: &object,
                })
                .await,
            Err(ProfileVaultError::Closed)
        ));
        assert!(matches!(handle2.unlock(), Err(ProfileVaultError::Closed)));
        assert!(matches!(
            admin2.list_own_key_ids(None, None).await,
            Err(ProfileVaultError::Closed)
        ));
        assert!(matches!(
            ProfileKeyVault::open(
                Arc::clone(&platform),
                profile_id.clone(),
                generation(2),
                &guard
            ),
            Err(ProfileVaultError::Closed)
        ));

        let guard2 = ProfileRefGuard::open(ProfileRef::new(profile_id.clone(), generation(4)));
        let vault3 =
            ProfileKeyVault::open(Arc::clone(&platform), profile_id, generation(4), &guard2)
                .unwrap();
        let host3 = vault3.host_key_vault().unwrap();
        let signing3 = host3
            .host_signing_capability(&HOST_ROOT_HASH)
            .await
            .unwrap();
        drop(guard2);
        assert!(matches!(
            signing3.sign_host_payload(b"dropped"),
            Err(ProfileVaultError::Closed)
        ));
    }

    #[tokio::test]
    async fn two_profiles_are_isolated_and_destroy_only_their_exact_prefix() {
        let platform = platform();
        let profile_a = profile(PROFILE_A);
        let profile_b = profile(PROFILE_B);
        let (guard_a, vault_a) = open_profile(Arc::clone(&platform), profile_a.clone(), 1);
        let (guard_b, vault_b) = open_profile(Arc::clone(&platform), profile_b.clone(), 1);
        let person_a_id = person(PERSON_A);
        let person_b_id = person(PERSON_B);

        let host_a = vault_a.host_key_vault().unwrap();
        let host_b = vault_b.host_key_vault().unwrap();
        host_a.initialize_host_seed().await.unwrap();
        host_b.initialize_host_seed().await.unwrap();
        let address_a = host_a.generate_address_key(LOCAL).await.unwrap();
        let address_b = host_b.generate_address_key(LOCAL).await.unwrap();
        assert_eq!(address_a.signing_key_id, address_b.signing_key_id);
        assert_eq!(address_a.agreement_key_id, address_b.agreement_key_id);
        assert_ne!(
            ProfileVaultKeyAlias::new(&profile_a, &address_a.signing_key_id)
                .unwrap()
                .as_str(),
            ProfileVaultKeyAlias::new(&profile_b, &address_b.signing_key_id)
                .unwrap()
                .as_str()
        );

        let person_a = vault_a.person_key_vault().unwrap();
        let person_b = vault_b.person_key_vault().unwrap();
        let authority_a = person_a
            .create_person_authority_key(&person_a_id, 0)
            .await
            .unwrap();
        let authority_b = person_b
            .create_person_authority_key(&person_b_id, 0)
            .await
            .unwrap();
        let recovery_a = person_a
            .create_person_recovery_key(&person_a_id, 0)
            .await
            .unwrap();
        let recovery_b = person_b
            .create_person_recovery_key(&person_b_id, 0)
            .await
            .unwrap();
        let unlock = KUnlock::from_device_store_bytes([0x55; 32]);
        person_a
            .store_collection_unlock(&person_a_id, "col-shared", &unlock)
            .await
            .unwrap();
        person_b
            .store_collection_unlock(&person_b_id, "col-shared", &unlock)
            .await
            .unwrap();

        let admin_a = vault_a.profile_admin_only().unwrap();
        let admin_b = vault_b.profile_admin_only().unwrap();
        let expected_a: BTreeSet<_> = [
            ProfileKeyId::host_root_seed(),
            ProfileKeyId::host_address(LOCAL).unwrap(),
            ProfileKeyId::host_address_agreement(LOCAL).unwrap(),
            authority_a.key_id.clone(),
            recovery_a.key_id.clone(),
            ProfileKeyId::person_k_unlock(&person_a_id, "col-shared").unwrap(),
        ]
        .into_iter()
        .collect();
        let expected_b: BTreeSet<_> = [
            ProfileKeyId::host_root_seed(),
            ProfileKeyId::host_address(LOCAL).unwrap(),
            ProfileKeyId::host_address_agreement(LOCAL).unwrap(),
            authority_b.key_id.clone(),
            recovery_b.key_id.clone(),
            ProfileKeyId::person_k_unlock(&person_b_id, "col-shared").unwrap(),
        ]
        .into_iter()
        .collect();
        assert_eq!(
            key_set(admin_a.list_own_key_ids(None, None).await.unwrap()),
            expected_a
        );
        assert_eq!(
            key_set(admin_b.list_own_key_ids(None, None).await.unwrap()),
            expected_b
        );
        assert_ne!(authority_a.key_id, authority_b.key_id);
        assert_ne!(recovery_a.key_id, recovery_b.key_id);

        assert_eq!(
            admin_a
                .list_own_key_ids(Some(ProfileKeyDomain::Host), None)
                .await
                .unwrap()
                .len(),
            3
        );
        assert_eq!(
            admin_a
                .list_own_key_ids(Some(ProfileKeyDomain::Person), None)
                .await
                .unwrap()
                .len(),
            3
        );
        assert_eq!(
            admin_a
                .list_own_key_ids(None, Some(ProfileKeyClass::Signing))
                .await
                .unwrap()
                .len(),
            2
        );
        assert_eq!(
            admin_a
                .list_own_key_ids(None, Some(ProfileKeyClass::Agreement))
                .await
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            admin_a
                .list_own_key_ids(None, Some(ProfileKeyClass::Secret))
                .await
                .unwrap()
                .len(),
            3
        );

        let aliases_a = platform.list_key_aliases(&profile_a).await.unwrap();
        let aliases_b = platform.list_key_aliases(&profile_b).await.unwrap();
        let prefix_a = format!("aimail-profile-v1:{PROFILE_A}:key:");
        let prefix_b = format!("aimail-profile-v1:{PROFILE_B}:key:");
        assert!(!aliases_a.is_empty());
        assert!(!aliases_b.is_empty());
        assert!(
            aliases_a
                .iter()
                .all(|alias| alias.profile_id() == &profile_a
                    && alias.as_str().starts_with(&prefix_a))
        );
        assert!(
            aliases_b
                .iter()
                .all(|alias| alias.profile_id() == &profile_b
                    && alias.as_str().starts_with(&prefix_b))
        );
        assert!(
            aliases_a
                .iter()
                .all(|alias| !alias.as_str().starts_with(&prefix_b))
        );
        let secrets_a = platform.list_secret_refs(&profile_a).await.unwrap();
        let secrets_b = platform.list_secret_refs(&profile_b).await.unwrap();
        assert!(
            secrets_a
                .iter()
                .all(|secret| secret.profile_id() == &profile_a)
        );
        assert!(
            secrets_b
                .iter()
                .all(|secret| secret.profile_id() == &profile_b)
        );

        // Exact deletion of Profile A's address entries leaves Profile B's same local IDs usable.
        admin_a
            .delete_key(&ProfileKeyId::host_address(LOCAL).unwrap())
            .await
            .unwrap();
        admin_a
            .delete_key(&ProfileKeyId::host_address_agreement(LOCAL).unwrap())
            .await
            .unwrap();
        assert!(matches!(
            host_a.sign_host_address(LOCAL, b"deleted").await,
            Err(ProfileVaultError::Platform(KeyVaultError::KeyNotFound(_)))
        ));
        assert!(host_b.sign_host_address(LOCAL, b"b-still").await.is_ok());
        assert_eq!(admin_a.list_own_key_ids(None, None).await.unwrap().len(), 4);
        assert_eq!(
            key_set(admin_b.list_own_key_ids(None, None).await.unwrap()),
            expected_b
        );

        // Destroy only A; B must survive with all state and usable capabilities.
        admin_a.destroy_profile().await.unwrap();
        assert!(!guard_a.is_open());
        assert!(matches!(
            vault_a.profile_ref(),
            Err(ProfileVaultError::Closed)
        ));
        assert!(
            platform
                .list_key_aliases(&profile_a)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            platform
                .list_secret_refs(&profile_a)
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            key_set(admin_b.list_own_key_ids(None, None).await.unwrap()),
            expected_b
        );
        assert_eq!(
            platform.list_secret_refs(&profile_b).await.unwrap().len(),
            3
        );
        let host_signing_b = host_b
            .host_signing_capability(&HOST_ROOT_HASH)
            .await
            .unwrap();
        assert!(host_signing_b.sign_host_payload(b"b-after-destroy").is_ok());
        let signer_b = person_b.person_signer(&person_b_id).unwrap();
        let object = json!({"probe": "profile-b-after-a-destroy"});
        signer_b
            .authorize(PersonAuthoritySigningRequest {
                action: PersonAuthorityAction::CredentialAcceptance,
                role: PersonAuthorityRole::Current { index: 0 },
                unsigned_object: &object,
            })
            .await
            .unwrap();
        assert!(guard_b.is_open());
    }

    #[tokio::test]
    async fn host_and_person_capabilities_keep_seed_and_domain_boundaries() {
        let platform = platform();
        let (guard, vault) = open_profile(platform, profile(PROFILE_A), 1);
        let host = vault.host_key_vault().unwrap();
        host.initialize_host_seed().await.unwrap();
        assert!(matches!(
            host.initialize_host_seed().await,
            Err(ProfileVaultError::Platform(
                KeyVaultError::KeyAlreadyExists(_)
            ))
        ));

        let host_signing = host.host_signing_capability(&HOST_ROOT_HASH).await.unwrap();
        let host_signing_again = host.host_signing_capability(&HOST_ROOT_HASH).await.unwrap();
        let host_signing_other = host.host_signing_capability(&[0x72; 32]).await.unwrap();
        assert_eq!(
            host_signing.host_id().unwrap(),
            host_signing_again.host_id().unwrap()
        );
        assert_eq!(
            host_signing.public_key().unwrap(),
            host_signing_again.public_key().unwrap()
        );
        assert_ne!(
            host_signing.host_id().unwrap(),
            host_signing_other.host_id().unwrap()
        );
        assert_eq!(
            crate::crypto::decode_did_key_pubkey(host_signing.host_id().unwrap()).unwrap(),
            host_signing.public_key().unwrap()
        );
        let host_signature = host_signing.sign_host_payload(b"HostProof-v1").unwrap();
        assert!(ed25519::verify(
            &host_signing.public_key().unwrap(),
            b"HostProof-v1",
            &host_signature.0
        ));

        let address = host.generate_address_key(LOCAL).await.unwrap();
        assert_eq!(
            address.signing_did_key,
            encode_did_key(&address.signing_public_key)
        );
        let fresh = host.generate_fresh_address_key().await.unwrap();
        assert_eq!(fresh.local_id.len(), 32);
        assert!(
            fresh
                .local_id
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        );
        assert_eq!(
            fresh.signing_key_id,
            ProfileKeyId::host_address(&fresh.local_id).unwrap()
        );
        assert_eq!(
            fresh.agreement_key_id,
            ProfileKeyId::host_address_agreement(&fresh.local_id).unwrap()
        );
        let address_signature = host
            .sign_host_address(LOCAL, b"address-binding")
            .await
            .unwrap();
        assert!(ed25519::verify(
            &address.signing_public_key,
            b"address-binding",
            &address_signature.0
        ));
        assert_eq!(
            host.host_address_agreement_public_key(LOCAL).await.unwrap(),
            address.agreement_public_key
        );
        let peer_local = "fedcba9876543210fedcba9876543210";
        let peer = host.generate_address_key(peer_local).await.unwrap();
        let shared = host
            .agree_host_address(LOCAL, &peer.agreement_public_key)
            .await
            .unwrap();
        assert_eq!(shared.as_bytes().len(), 32);
        assert_eq!(
            host.sign_host_address(peer_local, b"peer")
                .await
                .unwrap()
                .0
                .len(),
            64
        );
        assert!(matches!(
            host.generate_address_key("person-authority/11111111111111111111111111111111/a0")
                .await,
            Err(ProfileVaultError::InvalidKeyId(_))
        ));

        let person_id = person(PERSON_A);
        let person_vault = vault.person_key_vault().unwrap();
        assert!(matches!(
            person_vault
                .create_person_authority_key(&person("person:not-hex"), 0)
                .await,
            Err(ProfileVaultError::InvalidKeyId(_))
        ));
        let a0 = person_vault
            .create_person_authority_key(&person_id, 0)
            .await
            .unwrap();
        let r0 = person_vault
            .create_person_recovery_key(&person_id, 0)
            .await
            .unwrap();
        let signer = person_vault.person_signer(&person_id).unwrap();
        assert_eq!(
            signer
                .authority_public_key(PersonAuthorityRole::Initial)
                .await
                .unwrap(),
            a0
        );
        assert_eq!(
            signer
                .recovery_public_key(PersonRecoveryRole::Initial)
                .await
                .unwrap(),
            r0
        );

        let object = json!({"personAction": "boundary"});
        let authority_signature = signer
            .authorize(PersonAuthoritySigningRequest {
                action: PersonAuthorityAction::EnrollmentReservation,
                role: PersonAuthorityRole::Initial,
                unsigned_object: &object,
            })
            .await
            .unwrap();
        assert!(ed25519::verify(
            &a0.public_key,
            &canonical_input(HOST_RESERVATION_PERSON_AUTHORITY_DOMAIN, &object),
            &authority_signature.0
        ));
        let recovery_signature = signer
            .use_recovery_authority(PersonRecoverySigningRequest {
                action: PersonRecoveryAction::CancelReservation,
                role: PersonRecoveryRole::Initial,
                unsigned_object: &object,
            })
            .await
            .unwrap();
        assert!(ed25519::verify(
            &r0.public_key,
            &canonical_input(HOST_RESERVATION_CANCEL_SIGNING_DOMAIN, &object),
            &recovery_signature.0
        ));

        let unlock = KUnlock::from_device_store_bytes([0x66; 32]);
        person_vault
            .store_collection_unlock(&person_id, "col-boundary", &unlock)
            .await
            .unwrap();
        let handle = signer
            .open_collection_unlock(CollectionUnlockRequest {
                collection_id: "col-boundary",
            })
            .await
            .unwrap();
        assert_eq!(handle.unlock().unwrap().as_bytes(), &[0x66; 32]);

        // Non-current and cross-domain action/role combinations are rejected before signing.
        assert!(matches!(
            signer
                .authorize(PersonAuthoritySigningRequest {
                    action: PersonAuthorityAction::ServiceConfirmation,
                    role: PersonAuthorityRole::Initial,
                    unsigned_object: &object,
                })
                .await,
            Err(ProfileVaultError::InvalidSigningRequest(_))
        ));
        assert!(matches!(
            signer
                .use_recovery_authority(PersonRecoverySigningRequest {
                    action: PersonRecoveryAction::PersonDeletion,
                    role: PersonRecoveryRole::TargetProof { index: 1 },
                    unsigned_object: &object,
                })
                .await,
            Err(ProfileVaultError::InvalidSigningRequest(_))
        ));
        assert!(guard.is_open());
    }

    #[tokio::test]
    async fn person_signer_closed_action_table_has_exact_domains_and_host_binding_wire() {
        let platform = platform();
        let (_guard, vault) = open_profile(platform, profile(PROFILE_A), 1);
        let person_id = person(PERSON_A);
        let person = vault.person_key_vault().unwrap();
        let a0 = person
            .create_person_authority_key(&person_id, 0)
            .await
            .unwrap();
        let a1 = person
            .create_person_authority_key(&person_id, 1)
            .await
            .unwrap();
        let a2 = person
            .create_person_authority_key(&person_id, 2)
            .await
            .unwrap();
        let r0 = person
            .create_person_recovery_key(&person_id, 0)
            .await
            .unwrap();
        let r1 = person
            .create_person_recovery_key(&person_id, 1)
            .await
            .unwrap();
        let r2 = person
            .create_person_recovery_key(&person_id, 2)
            .await
            .unwrap();
        let signer = person.person_signer(&person_id).unwrap();
        let initial = PersonAuthorityRole::Initial;
        let current = PersonAuthorityRole::Current { index: 1 };
        let target = PersonAuthorityRole::TargetProof { index: 2 };
        let recovery_initial = PersonRecoveryRole::Initial;
        let recovery_current = PersonRecoveryRole::Current { index: 1 };
        let recovery_target = PersonRecoveryRole::TargetProof { index: 2 };
        assert_eq!(signer.authority_public_key(initial).await.unwrap(), a0);
        assert_eq!(signer.authority_public_key(current).await.unwrap(), a1);
        assert_eq!(signer.authority_public_key(target).await.unwrap(), a2);
        assert_eq!(
            signer.recovery_public_key(recovery_initial).await.unwrap(),
            r0
        );
        assert_eq!(
            signer.recovery_public_key(recovery_current).await.unwrap(),
            r1
        );
        assert_eq!(
            signer.recovery_public_key(recovery_target).await.unwrap(),
            r2
        );

        let object = json!({"closedActionProbe": true});
        assert_authority_case(
            &signer,
            initial,
            PersonAuthorityAction::ProviderReservationAuthorization,
            PROVIDER_RESERVATION_AUTHORIZATION_PERSON_AUTHORITY_DOMAIN,
            &a0.public_key,
            &object,
        )
        .await;
        assert_authority_case(
            &signer,
            initial,
            PersonAuthorityAction::EnrollmentReservation,
            HOST_RESERVATION_PERSON_AUTHORITY_DOMAIN,
            &a0.public_key,
            &object,
        )
        .await;
        assert_authority_case(
            &signer,
            current,
            PersonAuthorityAction::CredentialAcceptance,
            PROVIDER_CREDENTIAL_ACCEPTANCE_SIGNING_DOMAIN,
            &a1.public_key,
            &object,
        )
        .await;
        assert_authority_case(
            &signer,
            current,
            PersonAuthorityAction::ServiceConfirmation,
            SERVICE_CONFIRMATION_PERSON_CONSENT_SIGNING_DOMAIN,
            &a1.public_key,
            &object,
        )
        .await;
        assert_authority_case(
            &signer,
            target,
            PersonAuthorityAction::MigrationReservation,
            HOST_RESERVATION_PERSON_AUTHORITY_DOMAIN,
            &a2.public_key,
            &object,
        )
        .await;
        assert_authority_case(
            &signer,
            target,
            PersonAuthorityAction::RecoveryTransition,
            RECOVERY_TRANSITION_V2_PERSON_AUTHORITY_DOMAIN,
            &a2.public_key,
            &object,
        )
        .await;

        assert_recovery_case(
            &signer,
            recovery_initial,
            PersonRecoveryAction::ProviderReservationAuthorization,
            PROVIDER_RESERVATION_AUTHORIZATION_RECOVERY_AUTHORITY_DOMAIN,
            &r0.public_key,
            &object,
        )
        .await;
        assert_recovery_case(
            &signer,
            recovery_initial,
            PersonRecoveryAction::EnrollmentReservation,
            HOST_RESERVATION_RECOVERY_AUTHORITY_DOMAIN,
            &r0.public_key,
            &object,
        )
        .await;
        assert_recovery_case(
            &signer,
            recovery_initial,
            PersonRecoveryAction::CancelReservation,
            HOST_RESERVATION_CANCEL_SIGNING_DOMAIN,
            &r0.public_key,
            &object,
        )
        .await;
        assert_recovery_case(
            &signer,
            recovery_current,
            PersonRecoveryAction::MigrationReservation,
            HOST_RESERVATION_CURRENT_RECOVERY_AUTHORITY_DOMAIN,
            &r1.public_key,
            &object,
        )
        .await;
        assert_recovery_case(
            &signer,
            recovery_current,
            PersonRecoveryAction::RecoveryTransition,
            RECOVERY_TRANSITION_V2_OLD_RECOVERY_AUTHORITY_DOMAIN,
            &r1.public_key,
            &object,
        )
        .await;
        assert_recovery_case(
            &signer,
            recovery_current,
            PersonRecoveryAction::CancelReservation,
            HOST_RESERVATION_CANCEL_SIGNING_DOMAIN,
            &r1.public_key,
            &object,
        )
        .await;
        assert_recovery_case(
            &signer,
            recovery_current,
            PersonRecoveryAction::PersonDeletion,
            PERSON_DELETION_RECOVERY_AUTHORITY_DOMAIN,
            &r1.public_key,
            &object,
        )
        .await;
        assert_recovery_case(
            &signer,
            recovery_target,
            PersonRecoveryAction::MigrationReservation,
            HOST_RESERVATION_RECOVERY_AUTHORITY_DOMAIN,
            &r2.public_key,
            &object,
        )
        .await;
        assert_recovery_case(
            &signer,
            recovery_target,
            PersonRecoveryAction::RecoveryTransition,
            RECOVERY_TRANSITION_V2_RECOVERY_AUTHORITY_DOMAIN,
            &r2.public_key,
            &object,
        )
        .await;

        let host_id = host_id_from_key_seed(&[0x31; 32]);
        let hkb = hash(b"host-binding-hkb");
        let claims = HostBindingClaims {
            issuer: a1.did_key.clone(),
            subject_kind: "person".into(),
            subject_id: person_id.as_str().to_string(),
            host_id: host_id.clone(),
            role: None,
            scope: None,
            workspace: None,
            valid_from: 1,
            valid_until: Some(100),
            binding_state: HostBindingState::Active,
            initial_host_key_binding_hash: hkb.clone(),
            issuer_host: HostRef {
                host_id: host_id.clone(),
                host_key_binding_hash: hkb.clone(),
            },
        };
        let binding_signature = signer
            .authorize_person_host_binding(PersonHostBindingRequest {
                role: current,
                claims: &claims,
            })
            .await
            .unwrap();
        assert!(ed25519::verify(
            &a1.public_key,
            &claims.signing_input().unwrap(),
            &binding_signature.0
        ));

        let mut wrong_subject_kind = claims.clone();
        wrong_subject_kind.subject_kind = "service".into();
        assert!(matches!(
            signer
                .authorize_person_host_binding(PersonHostBindingRequest {
                    role: current,
                    claims: &wrong_subject_kind,
                })
                .await,
            Err(ProfileVaultError::InvalidHostBindingClaims(_))
        ));
        let mut wrong_issuer = claims.clone();
        wrong_issuer.issuer = a0.did_key.clone();
        assert!(matches!(
            signer
                .authorize_person_host_binding(PersonHostBindingRequest {
                    role: current,
                    claims: &wrong_issuer,
                })
                .await,
            Err(ProfileVaultError::InvalidHostBindingClaims(_))
        ));
        let mut wrong_role_claim = claims.clone();
        wrong_role_claim.role = Some("admin".into());
        assert!(matches!(
            signer
                .authorize_person_host_binding(PersonHostBindingRequest {
                    role: current,
                    claims: &wrong_role_claim,
                })
                .await,
            Err(ProfileVaultError::InvalidHostBindingClaims(_))
        ));
        let mut wrong_issuer_host = claims.clone();
        wrong_issuer_host.issuer_host.host_key_binding_hash = hash(b"different-hkb");
        assert!(matches!(
            signer
                .authorize_person_host_binding(PersonHostBindingRequest {
                    role: current,
                    claims: &wrong_issuer_host,
                })
                .await,
            Err(ProfileVaultError::InvalidHostBindingClaims(_))
        ));
        assert!(matches!(
            signer
                .authorize_person_host_binding(PersonHostBindingRequest {
                    role: target,
                    claims: &claims,
                })
                .await,
            Err(ProfileVaultError::InvalidSigningRequest(_))
        ));

        // Every action/role mismatch and invalid target index is rejected before signing.
        assert!(matches!(
            signer
                .authorize(PersonAuthoritySigningRequest {
                    action: PersonAuthorityAction::CredentialAcceptance,
                    role: initial,
                    unsigned_object: &object,
                })
                .await,
            Err(ProfileVaultError::InvalidSigningRequest(_))
        ));
        assert!(matches!(
            signer
                .authorize(PersonAuthoritySigningRequest {
                    action: PersonAuthorityAction::ProviderReservationAuthorization,
                    role: current,
                    unsigned_object: &object,
                })
                .await,
            Err(ProfileVaultError::InvalidSigningRequest(_))
        ));
        assert!(matches!(
            signer
                .authorize(PersonAuthoritySigningRequest {
                    action: PersonAuthorityAction::EnrollmentReservation,
                    role: target,
                    unsigned_object: &object,
                })
                .await,
            Err(ProfileVaultError::InvalidSigningRequest(_))
        ));
        assert!(matches!(
            signer
                .authorize(PersonAuthoritySigningRequest {
                    action: PersonAuthorityAction::CredentialAcceptance,
                    role: PersonAuthorityRole::TargetProof { index: 0 },
                    unsigned_object: &object,
                })
                .await,
            Err(ProfileVaultError::InvalidSigningRequest(_))
        ));
        assert!(matches!(
            signer
                .use_recovery_authority(PersonRecoverySigningRequest {
                    action: PersonRecoveryAction::MigrationReservation,
                    role: recovery_initial,
                    unsigned_object: &object,
                })
                .await,
            Err(ProfileVaultError::InvalidSigningRequest(_))
        ));
        assert!(matches!(
            signer
                .use_recovery_authority(PersonRecoverySigningRequest {
                    action: PersonRecoveryAction::ProviderReservationAuthorization,
                    role: recovery_current,
                    unsigned_object: &object,
                })
                .await,
            Err(ProfileVaultError::InvalidSigningRequest(_))
        ));
        assert!(matches!(
            signer
                .use_recovery_authority(PersonRecoverySigningRequest {
                    action: PersonRecoveryAction::CancelReservation,
                    role: recovery_target,
                    unsigned_object: &object,
                })
                .await,
            Err(ProfileVaultError::InvalidSigningRequest(_))
        ));
        assert!(matches!(
            signer
                .use_recovery_authority(PersonRecoverySigningRequest {
                    action: PersonRecoveryAction::PersonDeletion,
                    role: PersonRecoveryRole::TargetProof { index: 0 },
                    unsigned_object: &object,
                })
                .await,
            Err(ProfileVaultError::InvalidSigningRequest(_))
        ));
        assert!(matches!(
            signer
                .authorize(PersonAuthoritySigningRequest {
                    action: PersonAuthorityAction::CredentialAcceptance,
                    role: current,
                    unsigned_object: &json!(["not", "an", "object"]),
                })
                .await,
            Err(ProfileVaultError::InvalidSigningRequest(_))
        ));
    }

    #[tokio::test]
    async fn recovery_import_context_is_action_bound_and_zeroizes_on_every_exit() {
        let seed = RecoveryAuthoritySeed::from_seed_bytes([0x5a; 32]);
        let old_recovery_public = ed25519::public_key_from_seed(&[0x5a; 32]);
        let old_person_id = person(PERSON_A);
        let old_host_id = host_id_from_key_seed(&[0x31; 32]);
        let target_host_id = host_id_from_key_seed(&[0x32; 32]);
        let old_hkb = hash(b"old-hkb");
        let target_hkb = hash(b"target-hkb");
        let target_profile_ref = ProfileRef::new(profile(PROFILE_A), generation(3));
        let binding = RecoveryImportBinding {
            restore_job_id: RestoreJobId::parse(format!("rst_{}", "a".repeat(32))).unwrap(),
            old_person_id: old_person_id.clone(),
            old_host_id: old_host_id.clone(),
            old_host_key_binding_hash: old_hkb.clone(),
            old_hia_id: hia(0x41),
            old_person_authority: ed_did(&[0x11; 32]),
            old_recovery_authority: seed.recovery_authority_did_key(),
            old_person_control_epoch: 9,
            old_person_control_state_digest: hash(b"old-pcs-state"),
            target_profile_ref: target_profile_ref.clone(),
            target_host_id: target_host_id.clone(),
            target_host_key_binding_hash: target_hkb.clone(),
            target_person_authority: ed_did(&[0x22; 32]),
            target_recovery_authority: ed_did(&[0x24; 32]),
            target_hia_id: hia(0x42),
        };
        binding.validate().unwrap();

        let target_platform = platform();
        let target_guard = ProfileRefGuard::open(target_profile_ref.clone());
        let target_vault = ProfileKeyVault::open(
            target_platform,
            target_profile_ref.profile_id().clone(),
            target_profile_ref.generation(),
            &target_guard,
        )
        .unwrap();
        let target_admin = target_vault.profile_admin_only().unwrap();
        assert!(
            target_admin
                .list_own_key_ids(None, None)
                .await
                .unwrap()
                .is_empty()
        );

        let context = RecoveryImportContext::new(&seed, binding.clone()).unwrap();
        assert_eq!(context.binding(), &binding);
        assert_eq!(
            seed.recovery_authority_did_key(),
            encode_did_key(&old_recovery_public)
        );
        let migration = json!({"slot": "current-recovery-authority", "test": 1});
        let migration_signature = context
            .sign_imported_current_recovery_authority(ImportedRecoverySigningRequest {
                action: ImportedRecoveryAction::MigrationReservation,
                restore_job_id: &binding.restore_job_id,
                target_profile_ref: &target_profile_ref,
                unsigned_object: &migration,
            })
            .unwrap();
        assert!(ed25519::verify(
            &old_recovery_public,
            &canonical_input(
                HOST_RESERVATION_CURRENT_RECOVERY_AUTHORITY_DOMAIN,
                &migration
            ),
            &migration_signature.0
        ));
        let transition = json!({"slot": "old-recovery-authority", "test": 2});
        let transition_signature = context
            .sign_imported_current_recovery_authority(ImportedRecoverySigningRequest {
                action: ImportedRecoveryAction::RecoveryTransition,
                restore_job_id: &binding.restore_job_id,
                target_profile_ref: &target_profile_ref,
                unsigned_object: &transition,
            })
            .unwrap();
        assert!(ed25519::verify(
            &old_recovery_public,
            &canonical_input(
                RECOVERY_TRANSITION_V2_OLD_RECOVERY_AUTHORITY_DOMAIN,
                &transition
            ),
            &transition_signature.0
        ));
        let cancel = json!({"cancel": "restore-only", "test": 3});
        let cancel_signature = context
            .sign_restore_cancel_reservation(RestoreCancelSigningRequest {
                restore_job_id: &binding.restore_job_id,
                target_profile_ref: &target_profile_ref,
                unsigned_object: &cancel,
            })
            .unwrap();
        assert!(ed25519::verify(
            &old_recovery_public,
            &canonical_input(HOST_RESERVATION_CANCEL_SIGNING_DOMAIN, &cancel),
            &cancel_signature.0
        ));
        assert!(
            target_admin
                .list_own_key_ids(None, None)
                .await
                .unwrap()
                .is_empty()
        );

        let wrong_job = RestoreJobId::parse(format!("rst_{}", "b".repeat(32))).unwrap();
        let wrong_profile = ProfileRef::new(profile(PROFILE_B), generation(3));
        assert!(matches!(
            context.sign_imported_current_recovery_authority(ImportedRecoverySigningRequest {
                action: ImportedRecoveryAction::MigrationReservation,
                restore_job_id: &wrong_job,
                target_profile_ref: &target_profile_ref,
                unsigned_object: &migration,
            }),
            Err(ProfileVaultError::InvalidRecoveryImport(_))
        ));
        assert!(matches!(
            context.sign_imported_current_recovery_authority(ImportedRecoverySigningRequest {
                action: ImportedRecoveryAction::RecoveryTransition,
                restore_job_id: &binding.restore_job_id,
                target_profile_ref: &wrong_profile,
                unsigned_object: &migration,
            }),
            Err(ProfileVaultError::InvalidRecoveryImport(_))
        ));
        assert!(matches!(
            context.sign_restore_cancel_reservation(RestoreCancelSigningRequest {
                restore_job_id: &wrong_job,
                target_profile_ref: &target_profile_ref,
                unsigned_object: &cancel,
            }),
            Err(ProfileVaultError::InvalidRecoveryImport(_))
        ));
        assert!(matches!(
            context.sign_restore_cancel_reservation(RestoreCancelSigningRequest {
                restore_job_id: &binding.restore_job_id,
                target_profile_ref: &wrong_profile,
                unsigned_object: &cancel,
            }),
            Err(ProfileVaultError::InvalidRecoveryImport(_))
        ));

        let wrong_seed = RecoveryAuthoritySeed::from_seed_bytes([0x5b; 32]);
        assert!(matches!(
            RecoveryImportContext::new(&wrong_seed, binding.clone()),
            Err(ProfileVaultError::InvalidRecoveryImport(_))
        ));
        let mut invalid_host = binding.clone();
        invalid_host.target_host_id = invalid_host.old_host_id.clone();
        assert!(invalid_host.validate().is_err());
        let mut invalid_hia = binding.clone();
        invalid_hia.old_hia_id = "0x12".into();
        assert!(invalid_hia.validate().is_err());
        let mut invalid_person = binding.clone();
        invalid_person.old_person_id = person("person:nothex");
        assert!(invalid_person.validate().is_err());
        let mut reused_authority = binding.clone();
        reused_authority.target_person_authority = reused_authority.old_person_authority.clone();
        assert!(reused_authority.validate().is_err());

        let context = RecoveryImportContext::new(&seed, binding.clone()).unwrap();
        let probe = context.zeroization_probe();
        context.commit();
        assert!(probe.load(Ordering::SeqCst));
        let context = RecoveryImportContext::new(&seed, binding.clone()).unwrap();
        let probe = context.zeroization_probe();
        context.cancel();
        assert!(probe.load(Ordering::SeqCst));
        let context = RecoveryImportContext::new(&seed, binding.clone()).unwrap();
        let probe = context.zeroization_probe();
        context.abort();
        assert!(probe.load(Ordering::SeqCst));
        let context = RecoveryImportContext::new(&seed, binding.clone()).unwrap();
        let probe = context.zeroization_probe();
        drop(context);
        assert!(probe.load(Ordering::SeqCst));
        assert!(target_guard.is_open());
        assert!(
            target_admin
                .list_own_key_ids(None, None)
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn admin_backup_export_is_exactly_the_current_person_recovery_seed() {
        let platform = platform();
        let (_guard, vault) = open_profile(platform, profile(PROFILE_A), 1);
        let host = vault.host_key_vault().unwrap();
        host.initialize_host_seed().await.unwrap();
        host.generate_address_key(LOCAL).await.unwrap();

        let person_id = person(PERSON_A);
        let person = vault.person_key_vault().unwrap();
        person
            .create_person_authority_key(&person_id, 0)
            .await
            .unwrap();
        person
            .create_person_authority_key(&person_id, 1)
            .await
            .unwrap();
        person
            .create_person_recovery_key(&person_id, 0)
            .await
            .unwrap();
        let current_recovery = person
            .create_person_recovery_key(&person_id, 1)
            .await
            .unwrap();
        let unlock = KUnlock::from_device_store_bytes([0x77; 32]);
        person
            .store_collection_unlock(&person_id, "col-backup", &unlock)
            .await
            .unwrap();

        let admin = vault.profile_admin_only().unwrap();
        assert_eq!(admin.list_own_key_ids(None, None).await.unwrap().len(), 8);
        let exports = admin
            .export_backup_entries(PersonRecoveryRole::Current { index: 1 }, &person_id)
            .await
            .unwrap();
        assert_eq!(exports.len(), 1);
        assert_eq!(exports[0].key_id, current_recovery.key_id);
        assert_eq!(
            exports[0]
                .recovery_authority_seed
                .recovery_authority_did_key(),
            current_recovery.did_key
        );
        assert!(!format!("{:?}", exports[0]).contains(&hex::encode([0x77; 32])));
        assert!(matches!(
            admin
                .export_backup_entries(PersonRecoveryRole::Initial, &person_id)
                .await,
            Err(ProfileVaultError::InvalidRecoveryExportRole(_))
        ));
        assert!(matches!(
            admin
                .export_backup_entries(PersonRecoveryRole::TargetProof { index: 2 }, &person_id,)
                .await,
            Err(ProfileVaultError::InvalidRecoveryExportRole(_))
        ));
        assert_eq!(
            admin
                .list_own_key_ids(
                    Some(ProfileKeyDomain::Person),
                    Some(ProfileKeyClass::Signing)
                )
                .await
                .unwrap()
                .len(),
            2
        );
    }
}
