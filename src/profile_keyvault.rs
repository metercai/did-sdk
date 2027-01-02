//! Profile-scoped KeyVault capabilities for the one-Person/one-Host Profile model.
//!
//! This module is the did-sdk side of `05-app-profiles.md` §3.1–§3.5. A
//! [`ProfileKeyVault`] is constructed by the App runtime/setup orchestrator for one validated
//! `(ProfileID, ProfileGeneration)` and remains bound to a [`ProfileRefGuard`] runtime-open
//! fence. The vault itself is not a general-purpose key store: it only produces narrow
//! capability views:
//!
//! * [`HostKeyVault`] for the bound HostKey signing capability and Host address keys. Fresh
//!   `host-root/seed` initialization is confined to the separate [`ProfileBootstrapCapability`].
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
//! unit tests or the opt-in debug-only `test-profile-keyvault` feature; release builds with that
//! feature fail compilation.
//!
//! The App remains responsible for the PersonSigner action/UI/currentness layer. The signer now
//! accepts only exact owner-defined Rust types through closed request enums; it returns
//! [`PersonSignature`] metadata including the action, role, authority DID, canonical object
//! digest and an App-supplied [`ConfirmationReference`]. The App must still verify fresh
//! PCS/Host/Provider/Service/backup state, render the exact object, obtain per-object user
//! confirmation and enforce the one-use confirmation/replay policy. Likewise, the App root must
//! verify the old PCS/target RestoreJob state before constructing [`RecoveryImportContext`] and
//! must hold the root lock for its lifetime.
//!
//! A runtime [`ProfileKeyVault`] is bound at open to a validated [`ProfileVaultBinding`]
//! (PersonID, verified HostKeyBinding, and Host root hash). Fresh HostSeed creation is not
//! available from that runtime view; setup uses the separate [`ProfileBootstrapCapability`].
//!
//! The legacy global `KeyVault`, `BackupKeyVault` and Host runtime APIs remain public for
//! compatibility. They are an App integration gate: Profile production call sites must not wire
//! those legacy all-export/global paths into the new model.

#[cfg(all(feature = "test-profile-keyvault", not(debug_assertions)))]
compile_error!(
    "the test-profile-keyvault feature is test-only and must not be enabled in release/production builds"
);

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
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

use crate::backup_authorization::{
    BackupAuthorization, BackupAuthorizationOperation, BackupPayloadClass,
};
use crate::backup_v2::RecoveryAuthoritySeed;
use crate::crypto::{ed25519, encode_did_key};
use crate::host::{
    HostBindingClaims, HostBindingState, HostKeyBinding, HostKeySeed, derive_host_key_seed,
    generate_host_seed, host_id_from_key_seed, validate_host_id_shape,
};
use crate::host_lifecycle::{
    HostReservationBody, HostReservationCancel, RecoveryTransitionV2Body, ReservationKind,
};
use crate::keyvault_core::crypto::blake2::blake2b256;
use crate::keyvault_core::{DerivedSecret, KeyAlgorithm, KeyVaultError, PublicKey, Signature};
#[cfg(any(test, feature = "test-profile-keyvault"))]
use crate::keyvault_core::{KeyId, KeyNamespace, KeyVault, MemoryKeystore};
use crate::person::PersonId;
use crate::person_control::{PersonControlState, PersonDeletion};
use crate::recovery_factor::KUnlock;
use crate::service_v2::{
    ProviderCredentialAcceptance, ProviderReservationAuthorizationRequestBody,
    ServiceConfirmationPersonConsentProof,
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
    /// The App-supplied runtime binding (PersonID/HostKeyBinding/root hash) was invalid.
    #[error("invalid Profile vault binding: {0}")]
    InvalidVaultBinding(String),
    /// A PersonSigner object named a different Person than the bound vault.
    #[error("Person mismatch: expected {expected}, got {actual}")]
    PersonMismatch {
        /// PersonID bound to the vault/signer.
        expected: String,
        /// PersonID present in the typed protocol object.
        actual: String,
    },
    /// An App-supplied confirmation reference was malformed.
    #[error("invalid confirmation reference: {0}")]
    InvalidConfirmation(String),
    /// An App-supplied verified time token was malformed.
    #[error("invalid verified time: {0}")]
    InvalidVerifiedTime(String),
    /// The platform's profile cleanup inventory was malformed.
    #[error("invalid platform Profile inventory: {0}")]
    InvalidPlatformInventory(String),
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

fn close_guard_if_current(
    inner: &ProfileGuardInner,
    bound: &ProfileRef,
) -> Result<(), ProfileVaultError> {
    let mut state = write_guard_state(inner);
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
    state.open = false;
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

/// Profile-owned platform wrapping aliases that are not trust KeyIDs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ProfileVaultWrapKind {
    /// `aimail-profile-v1:<profile>:host-wrap`.
    Host,
    /// `aimail-profile-v1:<profile>:person-wrap`.
    Person,
    /// `aimail-profile-v1:<profile>:mail-credential-wrap`.
    MailCredential,
}

impl ProfileVaultWrapKind {
    /// The exact alias suffix after `aimail-profile-v1:<profile>:`.
    #[must_use]
    pub const fn suffix(self) -> &'static str {
        match self {
            Self::Host => "host-wrap",
            Self::Person => "person-wrap",
            Self::MailCredential => "mail-credential-wrap",
        }
    }
}

/// One exact-profile wrapping alias reported by the platform adapter.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProfileVaultWrapAlias {
    profile_id: ProfileId,
    kind: ProfileVaultWrapKind,
}

impl ProfileVaultWrapAlias {
    /// Constructs the exact wrapping alias reference for one Profile.
    #[must_use]
    pub fn new(profile_id: ProfileId, kind: ProfileVaultWrapKind) -> Self {
        Self { profile_id, kind }
    }

    /// Borrows the owning ProfileID.
    #[must_use]
    pub fn profile_id(&self) -> &ProfileId {
        &self.profile_id
    }

    /// The wrapping-key purpose.
    #[must_use]
    pub fn kind(&self) -> ProfileVaultWrapKind {
        self.kind
    }

    /// The exact physical alias.
    #[must_use]
    pub fn as_str(&self) -> String {
        format!(
            "aimail-profile-v1:{}:{}",
            self.profile_id,
            self.kind.suffix()
        )
    }
}

/// An exact-profile-prefixed platform alias that is not one of the known trust or wrap aliases.
///
/// The adapter must include these in its cleanup inventory so an unknown profile-owned entry
/// cannot survive silently.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProfileVaultUnclassifiedAlias {
    profile_id: ProfileId,
    alias: String,
}

impl ProfileVaultUnclassifiedAlias {
    /// Validates that the raw alias belongs to the exact Profile prefix.
    pub fn new(profile_id: ProfileId, alias: impl Into<String>) -> Result<Self, ProfileVaultError> {
        let alias = alias.into();
        let prefix = format!("aimail-profile-v1:{profile_id}:");
        if !alias.starts_with(&prefix) || alias.len() == prefix.len() {
            return Err(ProfileVaultError::InvalidAlias(
                "unclassified alias must have the exact Profile prefix and a non-empty suffix"
                    .into(),
            ));
        }
        Ok(Self { profile_id, alias })
    }

    /// Borrows the owning ProfileID.
    #[must_use]
    pub fn profile_id(&self) -> &ProfileId {
        &self.profile_id
    }

    /// Borrows the exact raw alias.
    #[must_use]
    pub fn alias(&self) -> &str {
        &self.alias
    }
}

/// Kind of profile-owned artifact reported by the platform cleanup inventory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ProfileVaultArtifactKind {
    /// An encrypted Host/Person secret sidecar file.
    SecretSidecar,
    /// A Profile-scoped mail/account credential artifact.
    CredentialFile,
    /// Another Profile-root file or directory.
    ProfileFile,
    /// A platform-defined profile-owned artifact.
    Other,
}

/// One Profile-owned sidecar/file/directory artifact reported by the platform adapter.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProfileVaultArtifact {
    profile_id: ProfileId,
    path: String,
    kind: ProfileVaultArtifactKind,
}

impl ProfileVaultArtifact {
    /// Constructs a profile artifact record. `path` is adapter-defined (normally relative to the
    /// Profile root) and must be non-empty without NUL bytes.
    pub fn new(
        profile_id: ProfileId,
        path: impl Into<String>,
        kind: ProfileVaultArtifactKind,
    ) -> Result<Self, ProfileVaultError> {
        let path = path.into();
        if path.is_empty() || path.contains('\0') {
            return Err(ProfileVaultError::InvalidPlatformInventory(
                "artifact path must be non-empty and contain no NUL".into(),
            ));
        }
        Ok(Self {
            profile_id,
            path,
            kind,
        })
    }

    /// Borrows the owning ProfileID.
    #[must_use]
    pub fn profile_id(&self) -> &ProfileId {
        &self.profile_id
    }

    /// Borrows the adapter-reported path/name.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// The artifact kind.
    #[must_use]
    pub fn kind(&self) -> ProfileVaultArtifactKind {
        self.kind
    }
}

/// Complete exact-profile cleanup inventory reported by the platform adapter.
///
/// This must include every signing/agreement alias, every Host/Person/mail wrapping alias, every
/// unknown exact-profile-prefixed alias, every opaque sidecar entry, and every Profile-owned
/// sidecar/file/directory artifact. Entries for other Profiles are ignored by the capability
/// layer but should not be returned by a conforming adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileVaultInventory {
    /// Profile whose inventory was requested.
    pub profile_id: ProfileId,
    /// Profile trust signing/agreement aliases.
    pub key_aliases: Vec<ProfileVaultKeyAlias>,
    /// Profile wrapping-key aliases.
    pub wrap_aliases: Vec<ProfileVaultWrapAlias>,
    /// Exact-profile-prefixed aliases not otherwise classified.
    pub unknown_aliases: Vec<ProfileVaultUnclassifiedAlias>,
    /// Opaque secret sidecar entries.
    pub secret_refs: Vec<ProfileVaultSecretRef>,
    /// Profile-owned sidecar files, credential files, and other artifacts.
    pub artifacts: Vec<ProfileVaultArtifact>,
}

impl ProfileVaultInventory {
    /// An empty inventory for one Profile.
    #[must_use]
    pub fn empty(profile_id: ProfileId) -> Self {
        Self {
            profile_id,
            key_aliases: Vec::new(),
            wrap_aliases: Vec::new(),
            unknown_aliases: Vec::new(),
            secret_refs: Vec::new(),
            artifacts: Vec::new(),
        }
    }

    /// Whether this inventory reports no Profile-owned entries at all.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.key_aliases.is_empty()
            && self.wrap_aliases.is_empty()
            && self.unknown_aliases.is_empty()
            && self.secret_refs.is_empty()
            && self.artifacts.is_empty()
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
/// * `profile_inventory` reports every exact-profile signing/agreement alias, every Host/Person/
///   mail wrapping alias, every unknown exact-profile-prefixed alias, every opaque sidecar entry,
///   and every Profile-owned sidecar/file/directory artifact.
/// * `destroy_profile` destroys every entry reported by `profile_inventory` for that exact
///   Profile, including unknown aliases and artifacts. It must not touch any other Profile.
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

    /// Reports the complete exact-profile cleanup inventory.
    ///
    /// The adapter must inspect its real alias namespace and its actual Profile-root sidecars/
    /// files, not just the known trust KeyIDs. Other Profiles' entries must not be returned.
    async fn profile_inventory(
        &self,
        profile_id: &ProfileId,
    ) -> Result<ProfileVaultInventory, KeyVaultError>;

    /// Destroys all trust-vault aliases, wrapping/mail aliases, unknown exact-prefix aliases and
    /// all sidecars/files reported by [`Self::profile_inventory`] for the exact ProfileID. Other
    /// Profiles must survive.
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

/// App-validated runtime binding for one Profile: PersonID, current HostKeyBinding and Host root
/// hash.
///
/// The HostKeyBinding is verified structurally and by its self-signature when this value is
/// constructed. The Host root hash is used when deriving the HostKey capability; that derivation
/// checks the derived HostID against the binding, so a wrong root hash fails closed before any
/// Host signature is released.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileVaultBinding {
    person_id: PersonId,
    host_key_binding: HostKeyBinding,
    host_root_hash: [u8; 32],
}

impl ProfileVaultBinding {
    /// Validates a runtime Profile vault binding.
    pub fn new(
        person_id: PersonId,
        host_key_binding: HostKeyBinding,
        host_root_hash: [u8; 32],
    ) -> Result<Self, ProfileVaultError> {
        person_pid32(&person_id)
            .map_err(|error| ProfileVaultError::InvalidVaultBinding(error.to_string()))?;
        host_key_binding.verify_self().map_err(|error| {
            ProfileVaultError::InvalidVaultBinding(format!(
                "HostKeyBinding self-signature/shape: {error}"
            ))
        })?;
        if host_key_binding.valid_until.is_some() {
            return Err(ProfileVaultError::InvalidVaultBinding(
                "Profile HostKeyBinding must not carry valid_until".into(),
            ));
        }
        Ok(Self {
            person_id,
            host_key_binding,
            host_root_hash,
        })
    }

    /// Borrows the bound PersonID.
    #[must_use]
    pub fn person_id(&self) -> &PersonId {
        &self.person_id
    }

    /// Borrows the bound HostKeyBinding.
    #[must_use]
    pub fn host_key_binding(&self) -> &HostKeyBinding {
        &self.host_key_binding
    }

    /// The bound Host root hash.
    #[must_use]
    pub fn host_root_hash(&self) -> [u8; 32] {
        self.host_root_hash
    }

    /// The bound HostID.
    #[must_use]
    pub fn host_id(&self) -> &str {
        &self.host_key_binding.host_id
    }

    /// The bound HostKeyBinding hash.
    #[must_use]
    pub fn host_key_binding_hash(&self) -> String {
        self.host_key_binding.binding_hash()
    }
}

struct ProfileVaultCore {
    platform: Arc<dyn ProfileVaultPlatform>,
    profile_ref: ProfileRef,
    guard: Arc<ProfileGuardInner>,
    person_id: PersonId,
    host_binding: Option<ProfileVaultBinding>,
}

impl fmt::Debug for ProfileVaultCore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProfileVaultCore")
            .field("profile_ref", &self.profile_ref)
            .field("person_id", &self.person_id)
            .finish_non_exhaustive()
    }
}

impl ProfileVaultCore {
    fn ensure_open(&self) -> Result<(), ProfileVaultError> {
        check_guard(&self.guard, &self.profile_ref)
    }

    fn host_binding(&self) -> Result<&ProfileVaultBinding, ProfileVaultError> {
        self.host_binding.as_ref().ok_or_else(|| {
            ProfileVaultError::InvalidVaultBinding(
                "Host capability requires a runtime vault opened with a HostKeyBinding".into(),
            )
        })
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

    fn ensure_person(&self, person_id: &str) -> Result<(), ProfileVaultError> {
        if person_id != self.person_id.as_str() {
            return Err(ProfileVaultError::PersonMismatch {
                expected: self.person_id.to_string(),
                actual: person_id.to_string(),
            });
        }
        Ok(())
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

fn digest_signing_input(signing_input: &[u8]) -> String {
    format!("blake2b:{}", hex::encode(blake2b256(signing_input)))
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
    /// Binds a new runtime ProfileKeyVault to a validated ProfileID/generation, the App-root
    /// runtime guard, and an App-validated Person/Host binding.
    ///
    /// The runtime view cannot create a fresh HostSeed; setup uses the separate
    /// [`ProfileBootstrapCapability`].
    pub fn open(
        platform: Arc<dyn ProfileVaultPlatform>,
        profile_id: ProfileId,
        generation: ProfileGeneration,
        guard: &ProfileRefGuard,
        binding: ProfileVaultBinding,
    ) -> Result<Self, ProfileVaultError> {
        let requested = ProfileRef::new(profile_id, generation);
        check_guard(&guard.inner, &requested)?;
        let person_id = binding.person_id().clone();
        Ok(Self {
            core: Arc::new(ProfileVaultCore {
                platform,
                profile_ref: requested,
                guard: Arc::clone(&guard.inner),
                person_id,
                host_binding: Some(binding),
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
        self.core.host_binding()?;
        Ok(HostKeyVault {
            core: Arc::clone(&self.core),
        })
    }

    /// Creates a Person-domain recipient capability bound to this Profile's PersonID.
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
            .field("person_id", &self.core.person_id)
            .finish_non_exhaustive()
    }
}

async fn derive_host_signing_capability(
    core: &Arc<ProfileVaultCore>,
    host_root_hash: &[u8; 32],
    expected_host_id: Option<&str>,
) -> Result<HostSigningCapability, ProfileVaultError> {
    core.ensure_open()?;
    let key_id = ProfileKeyId::host_root_seed();
    let bytes = core.load_secret_bytes(&key_id, 32).await?;
    let host_seed = seed_from_bytes(&bytes, "HostSeed")?;
    let host_key_seed = derive_host_key_seed(&host_seed, host_root_hash)
        .map_err(|error| ProfileVaultError::HostCapability(error.to_string()))?;
    let host_id = host_id_from_key_seed(&host_key_seed);
    if let Some(expected_host_id) = expected_host_id
        && expected_host_id != host_id
    {
        return Err(ProfileVaultError::InvalidVaultBinding(
            "bound Host root hash does not derive the bound HostID".into(),
        ));
    }
    let public_key = ed25519::public_key_from_seed(&host_key_seed);
    core.ensure_open()?;
    Ok(HostSigningCapability {
        core: Arc::clone(core),
        host_id,
        host_key_seed,
        public_key,
    })
}

/// Setup-only HostSeed bootstrap capability.
///
/// The App creates this only while provisioning a new Profile. It can initialize the fresh
/// `host-root/seed` and derive the HostKey capability needed to build the first HostKeyBinding.
/// Runtime [`HostKeyVault`] views cannot create or initialize a HostSeed.
pub struct ProfileBootstrapCapability {
    core: Arc<ProfileVaultCore>,
}

impl ProfileBootstrapCapability {
    /// Opens a bootstrap capability bound to one ProfileRef and validated PersonID.
    ///
    /// The caller must hold the App root lock and must stop using the capability once the
    /// runtime [`ProfileKeyVault`] with a verified HostKeyBinding has been opened.
    pub fn open(
        platform: Arc<dyn ProfileVaultPlatform>,
        profile_id: ProfileId,
        generation: ProfileGeneration,
        guard: &ProfileRefGuard,
        person_id: PersonId,
    ) -> Result<Self, ProfileVaultError> {
        let requested = ProfileRef::new(profile_id, generation);
        check_guard(&guard.inner, &requested)?;
        person_pid32(&person_id)
            .map_err(|error| ProfileVaultError::InvalidVaultBinding(error.to_string()))?;
        Ok(Self {
            core: Arc::new(ProfileVaultCore {
                platform,
                profile_ref: requested,
                guard: Arc::clone(&guard.inner),
                person_id,
                host_binding: None,
            }),
        })
    }

    /// The PersonID bound to this bootstrap capability.
    pub fn person_id(&self) -> Result<&PersonId, ProfileVaultError> {
        self.core.ensure_open()?;
        Ok(&self.core.person_id)
    }

    /// Generates and stores `host-root/seed`. It fails if the seed already exists.
    pub async fn initialize_host_seed(&self) -> Result<(), ProfileVaultError> {
        self.core.ensure_open()?;
        let key_id = ProfileKeyId::host_root_seed();
        let seed = generate_host_seed()
            .map_err(|error| ProfileVaultError::HostCapability(error.to_string()))?;
        self.core.store_secret_bytes(&key_id, &seed[..]).await
    }

    /// Derives a HostKey signing capability from the stored seed and setup root hash. Once the
    /// HostKeyBinding exists, runtime code must use [`HostKeyVault::host_signing_capability`].
    pub async fn host_signing_capability(
        &self,
        host_root_hash: &[u8; 32],
    ) -> Result<HostSigningCapability, ProfileVaultError> {
        derive_host_signing_capability(&self.core, host_root_hash, None).await
    }
}

impl fmt::Debug for ProfileBootstrapCapability {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProfileBootstrapCapability")
            .field("profile_ref", &self.core.profile_ref)
            .field("person_id", &self.core.person_id)
            .finish_non_exhaustive()
    }
}

/// Host-domain runtime capability view.
///
/// It can derive the bound HostKey signing capability without exposing HostSeed, and manage
/// Host-owned address keys. It has no list, generic load/store/delete, Person operation or
/// HostSeed bootstrap operation.
///
/// ```compile_fail
/// # use did_sdk::profile_keyvault::HostKeyVault;
/// async fn leak(host: HostKeyVault) {
///     let _ = host.initialize_host_seed().await;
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
    /// Returns a capability for Host-owned address signing/agreement keys only.
    pub fn host_address_capability(&self) -> Result<HostAddressKeyCapability, ProfileVaultError> {
        self.core.ensure_open()?;
        Ok(HostAddressKeyCapability {
            core: Arc::clone(&self.core),
        })
    }

    /// Derives the HostKey signing capability using the bound HostKeyBinding root hash and checks
    /// the derived HostID against the binding.
    pub async fn host_signing_capability(
        &self,
    ) -> Result<HostSigningCapability, ProfileVaultError> {
        let (host_root_hash, expected_host_id) = {
            let binding = self.core.host_binding()?;
            (binding.host_root_hash(), binding.host_id().to_string())
        };
        derive_host_signing_capability(&self.core, &host_root_hash, Some(&expected_host_id)).await
    }

    /// Generates an Ed25519 Host address key and its X25519 agreement counterpart.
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
            .field("person_id", &self.core.person_id)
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
        self.core.ensure_open()?;
        let signing_key_id = ProfileKeyId::host_address(local_id)?;
        let agreement_key_id = ProfileKeyId::host_address_agreement(local_id)?;
        let signing_alias = self.core.key_alias(&signing_key_id)?;
        let agreement_alias = self.core.key_alias(&agreement_key_id)?;

        let signing_public_key = match self
            .core
            .generate_key(&signing_key_id, KeyAlgorithm::Ed25519)
            .await
        {
            Ok(public) => public,
            Err(error) => {
                self.core.delete_alias_best_effort(&signing_alias).await;
                self.core.delete_alias_best_effort(&agreement_alias).await;
                return Err(error);
            }
        };
        if let Err(error) = self.core.ensure_open() {
            self.core.delete_alias_best_effort(&signing_alias).await;
            self.core.delete_alias_best_effort(&agreement_alias).await;
            return Err(error);
        }
        let agreement_public_key = match self
            .core
            .generate_key(&agreement_key_id, KeyAlgorithm::X25519)
            .await
        {
            Ok(public) => public,
            Err(error) => {
                self.core.delete_alias_best_effort(&signing_alias).await;
                self.core.delete_alias_best_effort(&agreement_alias).await;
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
    ///
    /// Both deletion calls are attempted even if the first fails or the runtime guard changes
    /// during the awaits, so the pair is never deliberately left half-deleted. The guard is
    /// rechecked after each await and the method returns the guard failure instead of success.
    pub async fn delete_address_key(&self, local_id: &str) -> Result<(), ProfileVaultError> {
        self.core.ensure_open()?;
        let signing_key_id = ProfileKeyId::host_address(local_id)?;
        let agreement_key_id = ProfileKeyId::host_address_agreement(local_id)?;
        let signing_alias = self.core.key_alias(&signing_key_id)?;
        let agreement_alias = self.core.key_alias(&agreement_key_id)?;

        let signing_result = self.platform().delete_key(&signing_alias).await;
        let signing_guard = self.core.ensure_open();
        let agreement_result = self.platform().delete_key(&agreement_alias).await;
        let agreement_guard = self.core.ensure_open();

        signing_guard?;
        agreement_guard?;
        signing_result?;
        agreement_result?;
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
            .field("person_id", &self.core.person_id)
            .finish_non_exhaustive()
    }
}

/// Person authority A role in the closed signing table.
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

    fn phase(&self) -> Result<RolePhase, ProfileVaultError> {
        self.validate()?;
        Ok(match self {
            Self::Initial => RolePhase::Initial,
            Self::Current { .. } => RolePhase::Current,
            Self::TargetProof { .. } => RolePhase::TargetProof,
        })
    }
}

impl fmt::Display for PersonAuthorityRole {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_token())
    }
}

/// Person recovery authority R role in the closed signing table.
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

    fn phase(&self) -> Result<RolePhase, ProfileVaultError> {
        self.validate()?;
        Ok(match self {
            Self::Initial => RolePhase::Initial,
            Self::Current { .. } => RolePhase::Current,
            Self::TargetProof { .. } => RolePhase::TargetProof,
        })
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

/// Closed action token reported in [`PersonSignature`] metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PersonSigningAction {
    /// `provider_reservation_authorization`.
    ProviderReservationAuthorization,
    /// `enrollment_reservation`.
    EnrollmentReservation,
    /// `credential_acceptance`.
    CredentialAcceptance,
    /// `service_confirmation`.
    ServiceConfirmation,
    /// `person_host_binding` (existing line-based HostBindingClaims wire).
    PersonHostBinding,
    /// `person_backup_authorization`.
    PersonBackupAuthorization,
    /// `migration_reservation` (source-current, target A/R or imported-old-R slot).
    MigrationReservation,
    /// `recovery_transition` (source-current, target A/R or imported-old-R slot).
    RecoveryTransition,
    /// `cancel_reservation`.
    CancelReservation,
    /// `person_deletion`.
    PersonDeletion,
}

impl PersonSigningAction {
    /// The frozen action token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ProviderReservationAuthorization => "provider_reservation_authorization",
            Self::EnrollmentReservation => "enrollment_reservation",
            Self::CredentialAcceptance => "credential_acceptance",
            Self::ServiceConfirmation => "service_confirmation",
            Self::PersonHostBinding => "person_host_binding",
            Self::PersonBackupAuthorization => "person_backup_authorization",
            Self::MigrationReservation => "migration_reservation",
            Self::RecoveryTransition => "recovery_transition",
            Self::CancelReservation => "cancel_reservation",
            Self::PersonDeletion => "person_deletion",
        }
    }
}

/// Authority role token reported in [`PersonSignature`] metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PersonSigningRole {
    /// Initial A0.
    InitialPersonAuthority,
    /// Current A at the given index.
    CurrentPersonAuthority {
        /// Authority index.
        index: u32,
    },
    /// Target A proof at the given index.
    TargetPersonAuthorityProof {
        /// Authority index.
        index: u32,
    },
    /// Initial R0.
    InitialRecoveryAuthority,
    /// Current R. `index` is `None` only for the RestoreJob cancel exception, which has no
    /// Profile KeyID.
    CurrentRecoveryAuthority {
        /// Authority index when this is a Profile-resident key.
        index: Option<u32>,
    },
    /// Target R proof at the given index.
    TargetRecoveryAuthorityProof {
        /// Authority index.
        index: u32,
    },
    /// Imported old R for one RestoreJob; it has no Profile KeyID.
    ImportedCurrentRecoveryAuthority,
}

impl PersonSigningRole {
    /// The frozen authority role token.
    #[must_use]
    pub fn as_token(&self) -> &'static str {
        match self {
            Self::InitialPersonAuthority => "initial_person_authority",
            Self::CurrentPersonAuthority { .. } => "current_person_authority",
            Self::TargetPersonAuthorityProof { .. } => "target_person_authority_proof",
            Self::InitialRecoveryAuthority => "initial_recovery_authority",
            Self::CurrentRecoveryAuthority { .. } => "current_recovery_authority",
            Self::TargetRecoveryAuthorityProof { .. } => "target_recovery_authority_proof",
            Self::ImportedCurrentRecoveryAuthority => "imported_current_recovery_authority",
        }
    }
}

impl From<PersonAuthorityRole> for PersonSigningRole {
    fn from(role: PersonAuthorityRole) -> Self {
        match role {
            PersonAuthorityRole::Initial => Self::InitialPersonAuthority,
            PersonAuthorityRole::Current { index } => Self::CurrentPersonAuthority { index },
            PersonAuthorityRole::TargetProof { index } => {
                Self::TargetPersonAuthorityProof { index }
            }
        }
    }
}

impl From<PersonRecoveryRole> for PersonSigningRole {
    fn from(role: PersonRecoveryRole) -> Self {
        match role {
            PersonRecoveryRole::Initial => Self::InitialRecoveryAuthority,
            PersonRecoveryRole::Current { index } => {
                Self::CurrentRecoveryAuthority { index: Some(index) }
            }
            PersonRecoveryRole::TargetProof { index } => {
                Self::TargetRecoveryAuthorityProof { index }
            }
        }
    }
}

/// Local signing context reported in [`PersonSignature`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PersonSigningContext {
    /// Profile-resident authority key.
    Profile(ProfileRef),
    /// Imported old-R context (no source ProfileRef).
    RestoreJob(RestoreJobId),
}

/// Opaque App-issued one-use confirmation reference recorded in signature metadata.
///
/// The low-level signer does not perform UI or prove that the reference is one-use; the App
/// PersonSigner wrapper must mint it only after the required per-object confirmation.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConfirmationReference(String);

impl ConfirmationReference {
    /// Validates a non-empty 1..=256-byte printable ASCII reference.
    pub fn new(value: impl Into<String>) -> Result<Self, ProfileVaultError> {
        let value = value.into();
        if value.is_empty()
            || value.len() > 256
            || !value.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
        {
            return Err(ProfileVaultError::InvalidConfirmation(
                "must be 1..=256 printable ASCII non-whitespace bytes".into(),
            ));
        }
        Ok(Self(value))
    }

    /// Borrows the reference string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// App-verified Unix-seconds time token used for the PersonHostBinding validity-window check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VerifiedTime(u64);

impl VerifiedTime {
    /// Wraps a nonzero App-verified clock value. The App must not source this from Host input.
    pub fn new(value: u64) -> Result<Self, ProfileVaultError> {
        if value == 0 {
            return Err(ProfileVaultError::InvalidVerifiedTime(
                "verified time must be non-zero".into(),
            ));
        }
        Ok(Self(value))
    }

    /// The verified Unix-seconds value.
    #[must_use]
    pub fn get(self) -> u64 {
        self.0
    }
}

/// Person Signer result metadata plus the raw/hex signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonSignature {
    /// Raw Ed25519 signature bytes.
    pub signature: Signature,
    /// Owning-section encoding: 128 lowercase hex characters.
    pub signature_hex: String,
    /// Closed action token.
    pub action: PersonSigningAction,
    /// Closed authority role token including any index.
    pub role: PersonSigningRole,
    /// Public authority `did:key` that produced the signature.
    pub authority_did: String,
    /// `blake2b:` digest of the exact canonical signing bytes (or `binding_hash()` for
    /// `person_host_binding`).
    pub object_digest: String,
    /// Profile-ref or RestoreJob signing context.
    pub signing_context: PersonSigningContext,
    /// App-issued one-use confirmation reference.
    pub confirmation_reference: ConfirmationReference,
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

impl PersonPublicKey {
    fn from_parts(key_id: ProfileKeyId, public_key: [u8; 32]) -> Self {
        Self {
            did_key: encode_did_key(&public_key),
            key_id,
            public_key,
        }
    }
}

/// Closed typed request set for Person authority A actions.
///
/// Each variant contains exactly the owning protocol type. There is no generic JSON/bytes
/// fallback. Signature-bearing full objects must still be unsigned in their signature slots;
/// pre-signed members are rejected.
pub enum PersonAuthoritySigningRequest<'a> {
    /// Initial A0 signature over the exact Provider reservation authorization body.
    ProviderReservationAuthorization {
        /// Must be the initial A role.
        role: PersonAuthorityRole,
        /// Exact provider reservation authorization body (not the enclosing request).
        body: &'a ProviderReservationAuthorizationRequestBody,
    },
    /// Initial A0 signature over an enrollment HostReservation body.
    EnrollmentReservation {
        /// Must be the initial A role.
        role: PersonAuthorityRole,
        /// Exact enrollment HostReservation body.
        body: &'a HostReservationBody,
    },
    /// Current A signature over an unsigned Provider credential acceptance.
    CredentialAcceptance {
        /// Must be the current A role.
        role: PersonAuthorityRole,
        /// Exact acceptance object with an empty `signature`.
        object: &'a ProviderCredentialAcceptance,
    },
    /// Current A signature over an unsigned Person service consent proof.
    ServiceConfirmation {
        /// Must be the current A role.
        role: PersonAuthorityRole,
        /// Exact consent object with an empty `signature`.
        object: &'a ServiceConfirmationPersonConsentProof,
    },
    /// Current A signature over existing line-based HostBindingClaims.
    PersonHostBinding {
        /// Must be the current A role.
        role: PersonAuthorityRole,
        /// Exact Person HostBinding claims.
        claims: &'a HostBindingClaims,
        /// App-verified time used for the validity-window check.
        verified_at: VerifiedTime,
    },
    /// Current A signature over an unsigned BackupAuthorization for collection binding or an
    /// identity-payload/v2 request.
    BackupAuthorization {
        /// Must be the current A role.
        role: PersonAuthorityRole,
        /// Exact authorization with all signature fields absent.
        authorization: &'a BackupAuthorization,
    },
    /// Target A proof for the Person authority slot of a migration HostReservation body.
    MigrationReservationTargetProof {
        /// Must be a target-proof A role.
        role: PersonAuthorityRole,
        /// Exact migration HostReservation body.
        body: &'a HostReservationBody,
    },
    /// Target A proof for the new Person authority slot of a RecoveryTransition v2 body.
    RecoveryTransitionTargetProof {
        /// Must be a target-proof A role.
        role: PersonAuthorityRole,
        /// Exact RecoveryTransition v2 body.
        body: &'a RecoveryTransitionV2Body,
    },
}

/// Closed typed request set for Profile-resident recovery authority R actions.
pub enum PersonRecoverySigningRequest<'a> {
    /// Initial R0 signature over the exact Provider reservation authorization body.
    ProviderReservationAuthorization {
        /// Must be the initial R role.
        role: PersonRecoveryRole,
        /// Exact provider reservation authorization body (not the enclosing request).
        body: &'a ProviderReservationAuthorizationRequestBody,
    },
    /// Initial R0 signature over an enrollment HostReservation body.
    EnrollmentReservation {
        /// Must be the initial R role.
        role: PersonRecoveryRole,
        /// Exact enrollment HostReservation body.
        body: &'a HostReservationBody,
    },
    /// Current source-R signature for the current-recovery slot of a migration HostReservation.
    MigrationReservationCurrentRecovery {
        /// Must be the current R role.
        role: PersonRecoveryRole,
        /// Exact migration HostReservation body.
        body: &'a HostReservationBody,
    },
    /// Target R proof for the target recovery slot of a migration HostReservation body.
    MigrationReservationTargetProof {
        /// Must be a target-proof R role.
        role: PersonRecoveryRole,
        /// Exact migration HostReservation body.
        body: &'a HostReservationBody,
    },
    /// Current source-R signature for the old-recovery slot of a RecoveryTransition v2 body.
    RecoveryTransitionCurrentRecovery {
        /// Must be the current R role.
        role: PersonRecoveryRole,
        /// Exact RecoveryTransition v2 body.
        body: &'a RecoveryTransitionV2Body,
    },
    /// Target R proof for the new recovery slot of a RecoveryTransition v2 body.
    RecoveryTransitionTargetProof {
        /// Must be a target-proof R role.
        role: PersonRecoveryRole,
        /// Exact RecoveryTransition v2 body.
        body: &'a RecoveryTransitionV2Body,
    },
    /// Initial R0 for enrollment cancellation or current R for migration cancellation.
    CancelReservation {
        /// Must be initial for enrollment or current for migration.
        role: PersonRecoveryRole,
        /// Exact cancellation object with an empty `signature`.
        object: &'a HostReservationCancel,
    },
    /// Current R signature over the recovery-authority slot of a PersonDeletion object.
    PersonDeletion {
        /// Must be the current R role.
        role: PersonRecoveryRole,
        /// Exact deletion object with both signature strings empty.
        object: &'a PersonDeletion,
    },
}

/// Request to open one Person-owned collection K_unlock.
pub struct CollectionUnlockRequest<'a> {
    /// Non-empty `[A-Za-z0-9._-]{1,128}` collection identifier.
    pub collection_id: &'a str,
}

/// Person-domain capability view.
///
/// It is bound to exactly the Profile's validated PersonID. It can create Person authority/
/// recovery keys and store collection K_unlock material, but exposes no generic secret read or
/// signing API. Signing and K_unlock access are obtained only through a bound [`PersonSigner`].
pub struct PersonKeyVault {
    core: Arc<ProfileVaultCore>,
}

impl PersonKeyVault {
    /// The PersonID bound to this Profile capability.
    pub fn person_id(&self) -> Result<&PersonId, ProfileVaultError> {
        self.core.ensure_open()?;
        Ok(&self.core.person_id)
    }

    /// Returns a signer capability bound to exactly this Profile's PersonID.
    pub fn person_signer(&self) -> Result<PersonSigner, ProfileVaultError> {
        self.core.ensure_open()?;
        person_pid32(&self.core.person_id)?;
        Ok(PersonSigner {
            core: Arc::clone(&self.core),
            person_id: self.core.person_id.clone(),
        })
    }

    /// Generates a non-exportable Person authority A key at `person-authority/<pid32>/a<index>`.
    pub async fn create_person_authority_key(
        &self,
        index: u32,
    ) -> Result<PersonPublicKey, ProfileVaultError> {
        let key_id = ProfileKeyId::person_authority(&self.core.person_id, index)?;
        let public_key = self
            .core
            .generate_key(&key_id, KeyAlgorithm::Ed25519)
            .await?;
        Ok(PersonPublicKey::from_parts(key_id, public_key))
    }

    /// Generates a fresh opaque recovery authority R seed and stores it at
    /// `person-recovery/<pid32>/r<index>`. The seed is never returned; only its public DID is.
    pub async fn create_person_recovery_key(
        &self,
        index: u32,
    ) -> Result<PersonPublicKey, ProfileVaultError> {
        let key_id = ProfileKeyId::person_recovery(&self.core.person_id, index)?;
        self.core.ensure_open()?;
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut seed[..])
            .map_err(|error| ProfileVaultError::EntropyUnavailable(error.to_string()))?;
        let public_key = ed25519::public_key_from_seed(&seed);
        self.core.store_secret_bytes(&key_id, &seed[..]).await?;
        Ok(PersonPublicKey::from_parts(key_id, public_key))
    }

    /// Stores collection K_unlock bytes for one collection. Only the device-bound bytes are used;
    /// the K_unlock is never exported and is only readable through [`PersonSigner`].
    pub async fn store_collection_unlock(
        &self,
        collection_id: &str,
        unlock: &KUnlock,
    ) -> Result<(), ProfileVaultError> {
        let key_id = ProfileKeyId::person_k_unlock(&self.core.person_id, collection_id)?;
        let bytes = unlock.copy_for_device_store();
        self.core.store_secret_bytes(&key_id, &bytes[..]).await
    }
}

impl fmt::Debug for PersonKeyVault {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PersonKeyVault")
            .field("profile_ref", &self.core.profile_ref)
            .field("person_id", &self.core.person_id)
            .finish_non_exhaustive()
    }
}

/// Person-bound Person Signer capability.
///
/// It accepts only the closed typed request enums below and returns [`PersonSignature`]
/// metadata. It has no arbitrary JSON/digest signing, raw seed/key load, HostSeed, Host operation
/// or generic key-store method. Currentness, UI, per-object confirmation, one-use replay
/// protection and fresh PCS/Host/Provider/Service/backup checks remain the App PersonSigner
/// wrapper's responsibility.
///
/// ```compile_fail
/// # use did_sdk::profile_keyvault::PersonSigner;
/// async fn leak(signer: PersonSigner, value: &serde_json::Value) {
///     let _ = signer.authorize(value, value).await;
///     let _ = signer.load_secret("host-root/seed").await;
///     let _ = signer.list_keys(None).await;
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
        Ok(PersonPublicKey::from_parts(key_id, public_key))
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
        Ok(PersonPublicKey::from_parts(key_id, public_key))
    }

    /// Signs one closed typed Person authority A action.
    pub async fn authorize(
        &self,
        request: PersonAuthoritySigningRequest<'_>,
        confirmation: &ConfirmationReference,
    ) -> Result<PersonSignature, ProfileVaultError> {
        self.core.ensure_open()?;
        match request {
            PersonAuthoritySigningRequest::ProviderReservationAuthorization { role, body } => {
                let action = PersonSigningAction::ProviderReservationAuthorization;
                let (key_id, did) = self
                    .prepare_authority(role, RolePhase::Initial, action)
                    .await?;
                self.core.ensure_person(&body.person_id)?;
                if body.person_authority != did {
                    return Err(ProfileVaultError::signing(
                        "person_authority does not match this role's bound key",
                    ));
                }
                body.validate()
                    .map_err(|error| ProfileVaultError::signing(error.to_string()))?;
                let input = body
                    .person_authority_signing_input()
                    .map_err(|error| ProfileVaultError::signing(error.to_string()))?;
                self.sign_authority(
                    action,
                    PersonSigningRole::from(role),
                    &key_id,
                    did,
                    input,
                    confirmation,
                )
                .await
            }
            PersonAuthoritySigningRequest::EnrollmentReservation { role, body } => {
                let action = PersonSigningAction::EnrollmentReservation;
                let (key_id, did) = self
                    .prepare_authority(role, RolePhase::Initial, action)
                    .await?;
                if body.kind != ReservationKind::Enrollment {
                    return Err(ProfileVaultError::signing(
                        "enrollment_reservation requires an enrollment HostReservation body",
                    ));
                }
                self.core.ensure_person(&body.person_id)?;
                if body.person_authority != did {
                    return Err(ProfileVaultError::signing(
                        "person_authority does not match this role's bound key",
                    ));
                }
                body.validate()
                    .map_err(|error| ProfileVaultError::signing(error.to_string()))?;
                let input = body
                    .person_authority_signing_input()
                    .map_err(|error| ProfileVaultError::signing(error.to_string()))?;
                self.sign_authority(
                    action,
                    PersonSigningRole::from(role),
                    &key_id,
                    did,
                    input,
                    confirmation,
                )
                .await
            }
            PersonAuthoritySigningRequest::CredentialAcceptance { role, object } => {
                let action = PersonSigningAction::CredentialAcceptance;
                let (key_id, did) = self
                    .prepare_authority(role, RolePhase::Current, action)
                    .await?;
                if !object.signature.is_empty() {
                    return Err(ProfileVaultError::signing(
                        "credential_acceptance object must not already contain a signature",
                    ));
                }
                self.core.ensure_person(&object.person_id)?;
                if object.person_authority != did {
                    return Err(ProfileVaultError::signing(
                        "person_authority does not match the current A role",
                    ));
                }
                let input = object
                    .signing_input()
                    .map_err(|error| ProfileVaultError::signing(error.to_string()))?;
                self.sign_authority(
                    action,
                    PersonSigningRole::from(role),
                    &key_id,
                    did,
                    input,
                    confirmation,
                )
                .await
            }
            PersonAuthoritySigningRequest::ServiceConfirmation { role, object } => {
                let action = PersonSigningAction::ServiceConfirmation;
                let (key_id, did) = self
                    .prepare_authority(role, RolePhase::Current, action)
                    .await?;
                if !object.signature.is_empty() {
                    return Err(ProfileVaultError::signing(
                        "service_confirmation consent object must not already contain a signature",
                    ));
                }
                self.core.ensure_person(&object.person_id)?;
                if object.person_authority != did {
                    return Err(ProfileVaultError::signing(
                        "person_authority does not match the current A role",
                    ));
                }
                let input = object
                    .signing_input()
                    .map_err(|error| ProfileVaultError::signing(error.to_string()))?;
                self.sign_authority(
                    action,
                    PersonSigningRole::from(role),
                    &key_id,
                    did,
                    input,
                    confirmation,
                )
                .await
            }
            PersonAuthoritySigningRequest::PersonHostBinding {
                role,
                claims,
                verified_at,
            } => {
                let action = PersonSigningAction::PersonHostBinding;
                let (key_id, did) = self
                    .prepare_authority(role, RolePhase::Current, action)
                    .await?;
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
                if !claims.is_active_at(verified_at.get()) {
                    return Err(ProfileVaultError::InvalidHostBindingClaims(
                        "verified time is outside the active claims validity window".into(),
                    ));
                }
                if claims.issuer_host.host_id != claims.host_id
                    || claims.issuer_host.host_key_binding_hash
                        != claims.initial_host_key_binding_hash
                {
                    return Err(ProfileVaultError::InvalidHostBindingClaims(
                        "issuer_host must identify the same HostID and HostKeyBinding hash".into(),
                    ));
                }
                if claims.issuer != did {
                    return Err(ProfileVaultError::InvalidHostBindingClaims(
                        "issuer must equal the current Person authority did:key".into(),
                    ));
                }
                let input = claims.signing_input().map_err(|error| {
                    ProfileVaultError::InvalidHostBindingClaims(error.to_string())
                })?;
                let object_digest = claims.binding_hash().map_err(|error| {
                    ProfileVaultError::InvalidHostBindingClaims(error.to_string())
                })?;
                self.sign_authority_with_digest(
                    action,
                    PersonSigningRole::from(role),
                    &key_id,
                    did,
                    input,
                    object_digest,
                    confirmation,
                )
                .await
            }
            PersonAuthoritySigningRequest::BackupAuthorization {
                role,
                authorization,
            } => {
                let action = PersonSigningAction::PersonBackupAuthorization;
                let (key_id, did) = self
                    .prepare_authority(role, RolePhase::Current, action)
                    .await?;
                if authorization.person_authority_signature.is_some()
                    || authorization.host_key_signature.is_some()
                    || authorization.capability_signature.is_some()
                {
                    return Err(ProfileVaultError::signing(
                        "person_backup_authorization object must not contain any signature",
                    ));
                }
                let allowed = authorization.operation
                    == BackupAuthorizationOperation::CollectionBinding
                    || (authorization.operation == BackupAuthorizationOperation::Request
                        && authorization.payload_class
                            == Some(BackupPayloadClass::IdentityPayloadV2));
                if !allowed {
                    return Err(ProfileVaultError::signing(
                        "person_backup_authorization is allowed only for collection_binding or an identity-payload/v2 request",
                    ));
                }
                let Some(person_id) = authorization.person_id.as_ref() else {
                    return Err(ProfileVaultError::signing(
                        "person_backup_authorization requires person_id",
                    ));
                };
                if person_id != &self.person_id {
                    return Err(ProfileVaultError::PersonMismatch {
                        expected: self.person_id.to_string(),
                        actual: person_id.to_string(),
                    });
                }
                if authorization.person_authority.as_deref() != Some(did.as_str()) {
                    return Err(ProfileVaultError::signing(
                        "person_authority does not match the current A role",
                    ));
                }
                let input = authorization
                    .signing_input()
                    .map_err(|error| ProfileVaultError::signing(error.to_string()))?;
                self.sign_authority(
                    action,
                    PersonSigningRole::from(role),
                    &key_id,
                    did,
                    input,
                    confirmation,
                )
                .await
            }
            PersonAuthoritySigningRequest::MigrationReservationTargetProof { role, body } => {
                let action = PersonSigningAction::MigrationReservation;
                let (key_id, did) = self
                    .prepare_authority(role, RolePhase::TargetProof, action)
                    .await?;
                if body.kind != ReservationKind::Migration {
                    return Err(ProfileVaultError::signing(
                        "migration target proof requires a migration HostReservation body",
                    ));
                }
                self.core.ensure_person(&body.person_id)?;
                if body.person_authority != did {
                    return Err(ProfileVaultError::signing(
                        "person_authority does not match the target A role",
                    ));
                }
                body.validate()
                    .map_err(|error| ProfileVaultError::signing(error.to_string()))?;
                let input = body
                    .person_authority_signing_input()
                    .map_err(|error| ProfileVaultError::signing(error.to_string()))?;
                self.sign_authority(
                    action,
                    PersonSigningRole::from(role),
                    &key_id,
                    did,
                    input,
                    confirmation,
                )
                .await
            }
            PersonAuthoritySigningRequest::RecoveryTransitionTargetProof { role, body } => {
                let action = PersonSigningAction::RecoveryTransition;
                let (key_id, did) = self
                    .prepare_authority(role, RolePhase::TargetProof, action)
                    .await?;
                self.core.ensure_person(&body.person_id)?;
                if body.new_active_host.person_authority != did {
                    return Err(ProfileVaultError::signing(
                        "new_active_host.person_authority does not match the target A role",
                    ));
                }
                body.validate()
                    .map_err(|error| ProfileVaultError::signing(error.to_string()))?;
                let input = body
                    .new_person_authority_signing_input()
                    .map_err(|error| ProfileVaultError::signing(error.to_string()))?;
                self.sign_authority(
                    action,
                    PersonSigningRole::from(role),
                    &key_id,
                    did,
                    input,
                    confirmation,
                )
                .await
            }
        }
    }

    /// Signs one closed typed Profile-resident recovery authority R action.
    pub async fn use_recovery_authority(
        &self,
        request: PersonRecoverySigningRequest<'_>,
        confirmation: &ConfirmationReference,
    ) -> Result<PersonSignature, ProfileVaultError> {
        self.core.ensure_open()?;
        match request {
            PersonRecoverySigningRequest::ProviderReservationAuthorization { role, body } => {
                let action = PersonSigningAction::ProviderReservationAuthorization;
                let (key_id, seed, did) = self
                    .prepare_recovery(role, RolePhase::Initial, action)
                    .await?;
                self.core.ensure_person(&body.person_id)?;
                if body.recovery_authority != did {
                    return Err(ProfileVaultError::signing(
                        "recovery_authority does not match this role's bound key",
                    ));
                }
                body.validate()
                    .map_err(|error| ProfileVaultError::signing(error.to_string()))?;
                let input = body
                    .recovery_authority_signing_input()
                    .map_err(|error| ProfileVaultError::signing(error.to_string()))?;
                self.sign_recovery(
                    action,
                    PersonSigningRole::from(role),
                    &key_id,
                    &seed,
                    did,
                    input,
                    confirmation,
                )
            }
            PersonRecoverySigningRequest::EnrollmentReservation { role, body } => {
                let action = PersonSigningAction::EnrollmentReservation;
                let (key_id, seed, did) = self
                    .prepare_recovery(role, RolePhase::Initial, action)
                    .await?;
                if body.kind != ReservationKind::Enrollment {
                    return Err(ProfileVaultError::signing(
                        "enrollment_reservation requires an enrollment HostReservation body",
                    ));
                }
                self.core.ensure_person(&body.person_id)?;
                if body.recovery_authority != did {
                    return Err(ProfileVaultError::signing(
                        "recovery_authority does not match this role's bound key",
                    ));
                }
                body.validate()
                    .map_err(|error| ProfileVaultError::signing(error.to_string()))?;
                let input = body
                    .recovery_authority_signing_input()
                    .map_err(|error| ProfileVaultError::signing(error.to_string()))?;
                self.sign_recovery(
                    action,
                    PersonSigningRole::from(role),
                    &key_id,
                    &seed,
                    did,
                    input,
                    confirmation,
                )
            }
            PersonRecoverySigningRequest::MigrationReservationCurrentRecovery { role, body } => {
                let action = PersonSigningAction::MigrationReservation;
                let (key_id, seed, did) = self
                    .prepare_recovery(role, RolePhase::Current, action)
                    .await?;
                if body.kind != ReservationKind::Migration {
                    return Err(ProfileVaultError::signing(
                        "current recovery migration signature requires a migration reservation body",
                    ));
                }
                self.core.ensure_person(&body.person_id)?;
                body.validate()
                    .map_err(|error| ProfileVaultError::signing(error.to_string()))?;
                let input = body
                    .current_recovery_authority_signing_input()
                    .map_err(|error| ProfileVaultError::signing(error.to_string()))?;
                self.sign_recovery(
                    action,
                    PersonSigningRole::from(role),
                    &key_id,
                    &seed,
                    did,
                    input,
                    confirmation,
                )
            }
            PersonRecoverySigningRequest::MigrationReservationTargetProof { role, body } => {
                let action = PersonSigningAction::MigrationReservation;
                let (key_id, seed, did) = self
                    .prepare_recovery(role, RolePhase::TargetProof, action)
                    .await?;
                if body.kind != ReservationKind::Migration {
                    return Err(ProfileVaultError::signing(
                        "migration target proof requires a migration HostReservation body",
                    ));
                }
                self.core.ensure_person(&body.person_id)?;
                if body.recovery_authority != did {
                    return Err(ProfileVaultError::signing(
                        "recovery_authority does not match the target R role",
                    ));
                }
                body.validate()
                    .map_err(|error| ProfileVaultError::signing(error.to_string()))?;
                let input = body
                    .recovery_authority_signing_input()
                    .map_err(|error| ProfileVaultError::signing(error.to_string()))?;
                self.sign_recovery(
                    action,
                    PersonSigningRole::from(role),
                    &key_id,
                    &seed,
                    did,
                    input,
                    confirmation,
                )
            }
            PersonRecoverySigningRequest::RecoveryTransitionCurrentRecovery { role, body } => {
                let action = PersonSigningAction::RecoveryTransition;
                let (key_id, seed, did) = self
                    .prepare_recovery(role, RolePhase::Current, action)
                    .await?;
                self.core.ensure_person(&body.person_id)?;
                body.validate()
                    .map_err(|error| ProfileVaultError::signing(error.to_string()))?;
                let input = body
                    .old_recovery_authority_signing_input()
                    .map_err(|error| ProfileVaultError::signing(error.to_string()))?;
                self.sign_recovery(
                    action,
                    PersonSigningRole::from(role),
                    &key_id,
                    &seed,
                    did,
                    input,
                    confirmation,
                )
            }
            PersonRecoverySigningRequest::RecoveryTransitionTargetProof { role, body } => {
                let action = PersonSigningAction::RecoveryTransition;
                let (key_id, seed, did) = self
                    .prepare_recovery(role, RolePhase::TargetProof, action)
                    .await?;
                self.core.ensure_person(&body.person_id)?;
                if body.new_recovery_authority != did {
                    return Err(ProfileVaultError::signing(
                        "new_recovery_authority does not match the target R role",
                    ));
                }
                body.validate()
                    .map_err(|error| ProfileVaultError::signing(error.to_string()))?;
                let input = body
                    .new_recovery_authority_signing_input()
                    .map_err(|error| ProfileVaultError::signing(error.to_string()))?;
                self.sign_recovery(
                    action,
                    PersonSigningRole::from(role),
                    &key_id,
                    &seed,
                    did,
                    input,
                    confirmation,
                )
            }
            PersonRecoverySigningRequest::CancelReservation { role, object } => {
                let action = PersonSigningAction::CancelReservation;
                let required = match object.reservation_kind {
                    ReservationKind::Enrollment => RolePhase::Initial,
                    ReservationKind::Migration => RolePhase::Current,
                };
                let (key_id, seed, did) = self.prepare_recovery(role, required, action).await?;
                if !object.signature.is_empty() {
                    return Err(ProfileVaultError::signing(
                        "cancel_reservation object must not already contain a signature",
                    ));
                }
                self.core.ensure_person(&object.person_id)?;
                let input = object
                    .signing_input()
                    .map_err(|error| ProfileVaultError::signing(error.to_string()))?;
                self.sign_recovery(
                    action,
                    PersonSigningRole::from(role),
                    &key_id,
                    &seed,
                    did,
                    input,
                    confirmation,
                )
            }
            PersonRecoverySigningRequest::PersonDeletion { role, object } => {
                let action = PersonSigningAction::PersonDeletion;
                let (key_id, seed, did) = self
                    .prepare_recovery(role, RolePhase::Current, action)
                    .await?;
                if !object.host_key_signature.is_empty()
                    || !object.recovery_authority_signature.is_empty()
                {
                    return Err(ProfileVaultError::signing(
                        "person_deletion object must not already contain a signature",
                    ));
                }
                object
                    .body
                    .validate()
                    .map_err(|error| ProfileVaultError::signing(error.to_string()))?;
                self.core.ensure_person(&object.body.person_id)?;
                let input = object
                    .body
                    .recovery_authority_signing_input()
                    .map_err(|error| ProfileVaultError::signing(error.to_string()))?;
                self.sign_recovery(
                    action,
                    PersonSigningRole::from(role),
                    &key_id,
                    &seed,
                    did,
                    input,
                    confirmation,
                )
            }
        }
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

    async fn prepare_authority(
        &self,
        role: PersonAuthorityRole,
        required: RolePhase,
        action: PersonSigningAction,
    ) -> Result<(ProfileKeyId, String), ProfileVaultError> {
        if role.phase()? != required {
            return Err(ProfileVaultError::signing(format!(
                "action {} requires a different Person authority role phase",
                action.as_str()
            )));
        }
        let key_id = ProfileKeyId::person_authority(&self.person_id, role.index())?;
        let public = self.core.public_key(&key_id, KeyAlgorithm::Ed25519).await?;
        Ok((key_id, encode_did_key(&public)))
    }

    async fn prepare_recovery(
        &self,
        role: PersonRecoveryRole,
        required: RolePhase,
        action: PersonSigningAction,
    ) -> Result<(ProfileKeyId, Zeroizing<[u8; 32]>, String), ProfileVaultError> {
        if role.phase()? != required {
            return Err(ProfileVaultError::signing(format!(
                "action {} requires a different recovery authority role phase",
                action.as_str()
            )));
        }
        let key_id = ProfileKeyId::person_recovery(&self.person_id, role.index())?;
        let bytes = self.core.load_secret_bytes(&key_id, 32).await?;
        let seed = seed_from_bytes(&bytes, "recovery authority seed")?;
        let did = encode_did_key(&ed25519::public_key_from_seed(&seed));
        Ok((key_id, seed, did))
    }

    #[allow(clippy::too_many_arguments)]
    async fn sign_authority(
        &self,
        action: PersonSigningAction,
        role: PersonSigningRole,
        key_id: &ProfileKeyId,
        authority_did: String,
        signing_input: Vec<u8>,
        confirmation: &ConfirmationReference,
    ) -> Result<PersonSignature, ProfileVaultError> {
        let object_digest = digest_signing_input(&signing_input);
        self.sign_authority_with_digest(
            action,
            role,
            key_id,
            authority_did,
            signing_input,
            object_digest,
            confirmation,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn sign_authority_with_digest(
        &self,
        action: PersonSigningAction,
        role: PersonSigningRole,
        key_id: &ProfileKeyId,
        authority_did: String,
        signing_input: Vec<u8>,
        object_digest: String,
        confirmation: &ConfirmationReference,
    ) -> Result<PersonSignature, ProfileVaultError> {
        let signature = self
            .core
            .sign_with_platform_key(key_id, &signing_input)
            .await?;
        Ok(person_signature_result(
            signature,
            action,
            role,
            authority_did,
            object_digest,
            PersonSigningContext::Profile(self.core.profile_ref.clone()),
            confirmation,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn sign_recovery(
        &self,
        action: PersonSigningAction,
        role: PersonSigningRole,
        _key_id: &ProfileKeyId,
        seed: &[u8; 32],
        authority_did: String,
        signing_input: Vec<u8>,
        confirmation: &ConfirmationReference,
    ) -> Result<PersonSignature, ProfileVaultError> {
        let public = ed25519::public_key_from_seed(seed);
        let signature = ed25519::sign_with_seed(seed, &signing_input);
        if signature.len() != 64 || !ed25519::verify(&public, &signing_input, &signature) {
            return Err(ProfileVaultError::InvalidPlatformKey(
                "recovery authority signature did not verify".into(),
            ));
        }
        self.core.ensure_open()?;
        let object_digest = digest_signing_input(&signing_input);
        Ok(person_signature_result(
            Signature(signature),
            action,
            role,
            authority_did,
            object_digest,
            PersonSigningContext::Profile(self.core.profile_ref.clone()),
            confirmation,
        ))
    }
}

fn person_signature_result(
    signature: Signature,
    action: PersonSigningAction,
    role: PersonSigningRole,
    authority_did: String,
    object_digest: String,
    signing_context: PersonSigningContext,
    confirmation: &ConfirmationReference,
) -> PersonSignature {
    PersonSignature {
        signature_hex: hex::encode(&signature.0),
        signature,
        action,
        role,
        authority_did,
        object_digest,
        signing_context,
        confirmation_reference: confirmation.clone(),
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

fn filter_inventory_for_profile(
    profile_id: &ProfileId,
    mut inventory: ProfileVaultInventory,
) -> Result<ProfileVaultInventory, ProfileVaultError> {
    if &inventory.profile_id != profile_id {
        return Err(ProfileVaultError::InvalidPlatformInventory(
            "inventory profile_id does not equal the requested Profile".into(),
        ));
    }
    inventory
        .key_aliases
        .retain(|alias| alias.profile_id() == profile_id);
    inventory
        .wrap_aliases
        .retain(|alias| alias.profile_id() == profile_id);
    inventory
        .unknown_aliases
        .retain(|alias| alias.profile_id() == profile_id);
    inventory
        .secret_refs
        .retain(|secret| secret.profile_id() == profile_id);
    inventory
        .artifacts
        .retain(|artifact| artifact.profile_id() == profile_id);
    Ok(inventory)
}

/// Exact-profile administrative capability for the App-root cleanup/recovery path only.
///
/// This is intentionally not reachable from Host or Person capabilities. It can enumerate only
/// this Profile's fixed trust KeyIDs, inspect the complete platform cleanup inventory, delete one
/// exact key, destroy this Profile, and export the single allowlisted current Person recovery seed
/// for an identity-backup flow.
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

    /// Returns the complete exact-profile cleanup inventory (trust aliases, wrapping aliases,
    /// unknown exact-prefix aliases, secret entries and sidecar/file artifacts).
    pub async fn profile_inventory(&self) -> Result<ProfileVaultInventory, ProfileVaultError> {
        self.core.ensure_open()?;
        let profile_id = self.core.profile_ref.profile_id().clone();
        let inventory = self.core.platform.profile_inventory(&profile_id).await?;
        self.core.ensure_open()?;
        filter_inventory_for_profile(&profile_id, inventory)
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

    /// Destroys every alias, wrapping/mail key, unknown exact-prefix alias and profile-owned
    /// sidecar/file for exactly this Profile.
    ///
    /// After the adapter reports success this method independently checks both the complete
    /// platform inventory and the trust-key/secret lists. Any remaining own entry returns
    /// `CleanupIncomplete` and leaves the runtime guard open for retry. The guard is rechecked
    /// after every platform await; a generation advance or close during cleanup is never followed
    /// by closing the newer guard.
    pub async fn destroy_profile(&self) -> Result<(), ProfileVaultError> {
        self.core.ensure_open()?;
        let profile_id = self.core.profile_ref.profile_id().clone();
        self.core.platform.destroy_profile(&profile_id).await?;

        let mut guard_error = self.core.ensure_open().err();
        let inventory = self.core.platform.profile_inventory(&profile_id).await?;
        if guard_error.is_none() {
            guard_error = self.core.ensure_open().err();
        }
        let aliases = self.core.platform.list_key_aliases(&profile_id).await?;
        if guard_error.is_none() {
            guard_error = self.core.ensure_open().err();
        }
        let secrets = self.core.platform.list_secret_refs(&profile_id).await?;
        if guard_error.is_none() {
            guard_error = self.core.ensure_open().err();
        }

        let inventory = filter_inventory_for_profile(&profile_id, inventory)?;
        let remaining_aliases = aliases
            .iter()
            .filter(|alias| alias.profile_id() == &profile_id)
            .count();
        let remaining_secrets = secrets
            .iter()
            .filter(|secret| secret.profile_id() == &profile_id)
            .count();
        let inventory_empty = inventory.is_empty();
        if !inventory_empty || remaining_aliases != 0 || remaining_secrets != 0 {
            return Err(ProfileVaultError::CleanupIncomplete(format!(
                "Profile {profile_id} still has key aliases {}, wrapping aliases {}, unknown aliases {}, secret refs {}, artifacts {}; trust lists report {} key(s) and {} secret(s)",
                inventory.key_aliases.len(),
                inventory.wrap_aliases.len(),
                inventory.unknown_aliases.len(),
                inventory.secret_refs.len(),
                inventory.artifacts.len(),
                remaining_aliases,
                remaining_secrets,
            )));
        }
        if let Some(error) = guard_error {
            return Err(error);
        }
        close_guard_if_current(&self.core.guard, &self.core.profile_ref)
    }

    /// Exports the only ordinary identity-backup KeyVault allowlist entry: the current Person
    /// recovery authority R seed.
    ///
    /// The caller must pass a `PersonRecoveryRole::Current { index }` that it has verified against
    /// the current signed PCS. Initial and target-proof roles are rejected. No HostSeed, Person
    /// authority A, address, K_unlock, wrapping or mail material is reachable through this method.
    /// The returned seed is move-only: it cannot be cloned, raw-accessed or serialized on its
    /// own; move it into an identity payload or a recovery import seed.
    pub async fn export_backup_entries(
        &self,
        current_recovery: PersonRecoveryRole,
    ) -> Result<Vec<ProfileBackupKeyEntry>, ProfileVaultError> {
        let PersonRecoveryRole::Current { index } = current_recovery else {
            return Err(ProfileVaultError::InvalidRecoveryExportRole(
                current_recovery.as_token().into(),
            ));
        };
        let key_id = ProfileKeyId::person_recovery(&self.core.person_id, index)?;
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
            .field("person_id", &self.core.person_id)
            .finish_non_exhaustive()
    }
}

/// One entry of the ordinary identity-backup KeyVault allowlist.
///
/// Its seed is move-only (no `Clone` and no standalone serialization). It can be moved into the
/// private-seed serialization of an identity payload or into a recovery import seed.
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

/// Consuming one-import wrapper for the old recovery seed extracted from an identity backup.
///
/// It is not `Clone` and exposes no seed bytes. Moving it into [`RecoveryImportContext`] consumes
/// it; re-import requires a fresh backup-payload seed. `RecoveryAuthoritySeed` is itself
/// non-`Clone`, has no raw-byte accessor and no standalone serialization; the App must move the
/// sole seed value from the verified identity payload or Profile admin export into this wrapper.
///
/// ```compile_fail
/// use did_sdk::profile_keyvault::{
///     RecoveryImportBinding, RecoveryImportContext, RecoveryImportSeed,
/// };
/// fn reuse(
///     seed: RecoveryImportSeed,
///     binding: RecoveryImportBinding,
///     old_pcs: &did_sdk::person_control::PersonControlState,
/// ) {
///     let _ = RecoveryImportContext::new(seed, binding.clone(), old_pcs);
///     let _ = RecoveryImportContext::new(seed, binding, old_pcs);
/// }
/// ```
///
/// ```compile_fail
/// use did_sdk::profile_keyvault::RecoveryImportSeed;
/// fn duplicate(seed: RecoveryImportSeed) {
///     let _ = seed.clone();
/// }
/// ```
pub struct RecoveryImportSeed(Zeroizing<[u8; 32]>);

impl RecoveryImportSeed {
    /// Consumes a backup-payload recovery seed and takes ownership of its zeroizing bytes.
    #[must_use]
    pub fn from_backup_seed(seed: RecoveryAuthoritySeed) -> Self {
        Self(seed.into_recovery_bytes())
    }

    fn public_did(&self) -> String {
        encode_did_key(&ed25519::public_key_from_seed(&self.0))
    }

    /// Explicitly destroys the imported seed.
    pub fn destroy(self) {}
}

impl From<RecoveryAuthoritySeed> for RecoveryImportSeed {
    fn from(seed: RecoveryAuthoritySeed) -> Self {
        Self::from_backup_seed(seed)
    }
}

impl fmt::Debug for RecoveryImportSeed {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("RecoveryImportSeed(<redacted>)")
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

fn invalid_import(message: impl Into<String>) -> ProfileVaultError {
    ProfileVaultError::InvalidRecoveryImport(message.into())
}

/// Root-locked in-memory signing capability for the imported old recovery authority of one
/// RestoreJob.
///
/// The capability owns the consuming [`RecoveryImportSeed`] allocation; it has no KeyVault KeyID,
/// storage domain, serialization/export, clone path or generic signer. It accepts only typed
/// `HostReservationBody`, `RecoveryTransitionV2Body` and restore-cancel `HostReservationCancel`
/// values that exactly match its bound RestoreJob/target/old-PCS fields. The App root must
/// construct it only after the §5.9 checks and must commit, cancel or abort it explicitly.
///
/// ```compile_fail
/// # use did_sdk::profile_keyvault::RecoveryImportContext;
/// fn leak(context: RecoveryImportContext) {
///     let _ = context.sign(b"raw bytes");
///     let _ = context.key_id();
/// }
/// ```
pub struct RecoveryImportContext {
    old_recovery_seed: RecoveryImportSeed,
    binding: RecoveryImportBinding,
    #[cfg(test)]
    zeroized: Arc<AtomicBool>,
}

impl RecoveryImportContext {
    /// Consumes one imported old-R seed and binds it to one RestoreJob/old-PCS/target.
    ///
    /// The seed allocation is moved, not copied. Reuse of the same [`RecoveryImportSeed`] is a
    /// compile-time error; a fresh signature after commit/cancel/abort/drop requires importing a
    /// fresh seed from the identity backup.
    ///
    /// `old_person_control_state` must be the old PCS freshly verified by the App against the
    /// current chain. This method checks its full authority projection (PersonID, old HostID,
    /// HostKeyBinding hash, HIA ID, old Person authority, old recovery authority, epoch and state
    /// digest) against the binding before accepting the seed. Rechecking that the old chain PCS
    /// is still current at signature time remains an App currentness prerequisite.
    pub fn new(
        old_recovery_seed: RecoveryImportSeed,
        binding: RecoveryImportBinding,
        old_person_control_state: &PersonControlState,
    ) -> Result<Self, ProfileVaultError> {
        binding.validate()?;
        old_person_control_state
            .validate()
            .map_err(|error| invalid_import(format!("old PCS: {error}")))?;
        let old_host = &old_person_control_state.active_host;
        let fields_match = old_person_control_state.person_id == binding.old_person_id.as_str()
            && old_host.host_id == binding.old_host_id
            && old_host.host_key_binding_hash == binding.old_host_key_binding_hash
            && old_host.hia_id == binding.old_hia_id
            && old_host.person_authority == binding.old_person_authority
            && old_person_control_state.recovery_authority == binding.old_recovery_authority
            && old_person_control_state.epoch == binding.old_person_control_epoch
            && old_person_control_state.state_digest == binding.old_person_control_state_digest;
        if !fields_match {
            return Err(invalid_import(
                "old PersonControlState does not match the RecoveryImportBinding",
            ));
        }
        let did = old_recovery_seed.public_did();
        if did != binding.old_recovery_authority {
            return Err(invalid_import(
                "imported recovery seed does not derive the bound old recovery authority",
            ));
        }
        Ok(Self {
            old_recovery_seed,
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

    /// Signs the current-source-recovery slot of this RestoreJob's migration HostReservation.
    pub fn sign_migration_reservation(
        &self,
        body: &HostReservationBody,
        confirmation: &ConfirmationReference,
    ) -> Result<PersonSignature, ProfileVaultError> {
        if body.kind != ReservationKind::Migration {
            return Err(invalid_import(
                "migration HostReservation body must have kind migration",
            ));
        }
        body.validate()
            .map_err(|error| invalid_import(error.to_string()))?;
        if body.person_id != self.binding.old_person_id.as_str() {
            return Err(invalid_import(
                "HostReservation person_id does not match the bound old PersonID",
            ));
        }
        if body.host_id != self.binding.target_host_id {
            return Err(invalid_import(
                "HostReservation host_id does not match the bound target HostID",
            ));
        }
        if body.host_key_binding_hash != self.binding.target_host_key_binding_hash {
            return Err(invalid_import(
                "HostReservation HostKeyBinding hash does not match the bound target HKB",
            ));
        }
        if body.person_authority != self.binding.target_person_authority {
            return Err(invalid_import(
                "HostReservation person_authority does not match the bound target A1",
            ));
        }
        if body.recovery_authority != self.binding.target_recovery_authority {
            return Err(invalid_import(
                "HostReservation recovery_authority does not match the bound target R1",
            ));
        }
        if body.previous_epoch != Some(self.binding.old_person_control_epoch) {
            return Err(invalid_import(
                "HostReservation previous_epoch does not match the bound old PCS epoch",
            ));
        }
        if body.previous_state_digest.as_deref()
            != Some(self.binding.old_person_control_state_digest.as_str())
        {
            return Err(invalid_import(
                "HostReservation previous_state_digest does not match the bound old PCS digest",
            ));
        }
        let reserved_hia_id = body
            .reserved_hia_id()
            .map_err(|error| invalid_import(error.to_string()))?;
        if reserved_hia_id != self.binding.target_hia_id {
            return Err(invalid_import(
                "HostReservation reserved_hia_id does not match the bound target HIA",
            ));
        }
        let input = body
            .current_recovery_authority_signing_input()
            .map_err(|error| invalid_import(error.to_string()))?;
        self.sign(
            input,
            PersonSigningAction::MigrationReservation,
            PersonSigningRole::ImportedCurrentRecoveryAuthority,
            confirmation,
        )
    }

    /// Signs the old-recovery-authority slot of this RestoreJob's RecoveryTransition v2 body.
    pub fn sign_recovery_transition(
        &self,
        body: &RecoveryTransitionV2Body,
        confirmation: &ConfirmationReference,
    ) -> Result<PersonSignature, ProfileVaultError> {
        body.validate()
            .map_err(|error| invalid_import(error.to_string()))?;
        if body.person_id != self.binding.old_person_id.as_str() {
            return Err(invalid_import(
                "RecoveryTransition person_id does not match the bound old PersonID",
            ));
        }
        if body.previous_epoch != self.binding.old_person_control_epoch {
            return Err(invalid_import(
                "RecoveryTransition previous_epoch does not match the bound old PCS epoch",
            ));
        }
        if body.previous_state_digest != self.binding.old_person_control_state_digest {
            return Err(invalid_import(
                "RecoveryTransition previous_state_digest does not match the bound old PCS digest",
            ));
        }
        if body.new_active_host.host_id != self.binding.target_host_id {
            return Err(invalid_import(
                "RecoveryTransition new HostID does not match the bound target HostID",
            ));
        }
        if body.new_active_host.host_key_binding_hash != self.binding.target_host_key_binding_hash {
            return Err(invalid_import(
                "RecoveryTransition new HostKeyBinding hash does not match the bound target HKB",
            ));
        }
        if body.new_active_host.hia_id != self.binding.target_hia_id {
            return Err(invalid_import(
                "RecoveryTransition new HIA ID does not match the bound target HIA",
            ));
        }
        if body.new_active_host.person_authority != self.binding.target_person_authority {
            return Err(invalid_import(
                "RecoveryTransition new Person authority does not match the bound target A1",
            ));
        }
        if body.new_recovery_authority != self.binding.target_recovery_authority {
            return Err(invalid_import(
                "RecoveryTransition new recovery authority does not match the bound target R1",
            ));
        }
        let input = body
            .old_recovery_authority_signing_input()
            .map_err(|error| invalid_import(error.to_string()))?;
        self.sign(
            input,
            PersonSigningAction::RecoveryTransition,
            PersonSigningRole::ImportedCurrentRecoveryAuthority,
            confirmation,
        )
    }

    /// Signs the restore-only uncommitted-migration cancellation exception using the normal
    /// current-recovery-authority role token and the RestoreJob signing context.
    pub fn sign_restore_cancel_reservation(
        &self,
        object: &HostReservationCancel,
        confirmation: &ConfirmationReference,
    ) -> Result<PersonSignature, ProfileVaultError> {
        if object.reservation_kind != ReservationKind::Migration {
            return Err(invalid_import(
                "restore-only cancel_reservation requires a migration cancellation object",
            ));
        }
        if !object.signature.is_empty() {
            return Err(invalid_import(
                "cancel_reservation object must not already contain a signature",
            ));
        }
        let input = object
            .signing_input()
            .map_err(|error| invalid_import(error.to_string()))?;
        if object.person_id != self.binding.old_person_id.as_str() {
            return Err(invalid_import(
                "cancel_reservation person_id does not match the bound old PersonID",
            ));
        }
        if object.host_id != self.binding.target_host_id {
            return Err(invalid_import(
                "cancel_reservation host_id does not match the bound target HostID",
            ));
        }
        if object.host_key_binding_hash != self.binding.target_host_key_binding_hash {
            return Err(invalid_import(
                "cancel_reservation HostKeyBinding hash does not match the bound target HKB",
            ));
        }
        if object.previous_epoch != Some(self.binding.old_person_control_epoch) {
            return Err(invalid_import(
                "cancel_reservation previous_epoch does not match the bound old PCS epoch",
            ));
        }
        if object.previous_state_digest.as_deref()
            != Some(self.binding.old_person_control_state_digest.as_str())
        {
            return Err(invalid_import(
                "cancel_reservation previous_state_digest does not match the bound old PCS digest",
            ));
        }
        if object.reserved_hia_id != self.binding.target_hia_id {
            return Err(invalid_import(
                "cancel_reservation reserved_hia_id does not match the bound target HIA",
            ));
        }
        self.sign(
            input,
            PersonSigningAction::CancelReservation,
            PersonSigningRole::CurrentRecoveryAuthority { index: None },
            confirmation,
        )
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

    fn sign(
        &self,
        signing_input: Vec<u8>,
        action: PersonSigningAction,
        role: PersonSigningRole,
        confirmation: &ConfirmationReference,
    ) -> Result<PersonSignature, ProfileVaultError> {
        let seed = &self.old_recovery_seed.0;
        let public = ed25519::public_key_from_seed(seed);
        let signature = ed25519::sign_with_seed(seed, &signing_input);
        if signature.len() != 64 || !ed25519::verify(&public, &signing_input, &signature) {
            return Err(ProfileVaultError::InvalidPlatformKey(
                "imported recovery authority signature did not verify".into(),
            ));
        }
        Ok(person_signature_result(
            Signature(signature),
            action,
            role,
            self.binding.old_recovery_authority.clone(),
            digest_signing_input(&signing_input),
            PersonSigningContext::RestoreJob(self.binding.restore_job_id.clone()),
            confirmation,
        ))
    }
}

impl Drop for RecoveryImportContext {
    fn drop(&mut self) {
        self.old_recovery_seed.0.zeroize();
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
/// It wraps [`MemoryKeystore`] for platform key handles and separate in-memory maps for opaque
/// secrets, wrapping aliases, unknown exact-prefix aliases and artifacts. It is never selected
/// implicitly, is not compiled by a default production build, and must never be installed in the
/// production App. Release builds with the `test-profile-keyvault` feature fail compilation.
#[cfg(any(test, feature = "test-profile-keyvault"))]
pub struct MemoryProfileVaultPlatform {
    keystore: MemoryKeystore,
    keys: RwLock<HashMap<ProfileVaultKeyAlias, MemoryProfileKeyEntry>>,
    secrets: RwLock<HashMap<ProfileVaultSecretRef, Zeroizing<Vec<u8>>>>,
    wrap_aliases: RwLock<BTreeSet<ProfileVaultWrapAlias>>,
    unknown_aliases: RwLock<BTreeSet<ProfileVaultUnclassifiedAlias>>,
    artifacts: RwLock<BTreeSet<ProfileVaultArtifact>>,
    #[cfg(test)]
    retained_artifacts: RwLock<BTreeSet<ProfileVaultArtifact>>,
    #[cfg(test)]
    fail_generate_after_store: RwLock<Option<ProfileKeyClass>>,
    #[cfg(test)]
    fail_delete_once: RwLock<Option<ProfileKeyClass>>,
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
            wrap_aliases: RwLock::new(BTreeSet::new()),
            unknown_aliases: RwLock::new(BTreeSet::new()),
            artifacts: RwLock::new(BTreeSet::new()),
            #[cfg(test)]
            retained_artifacts: RwLock::new(BTreeSet::new()),
            #[cfg(test)]
            fail_generate_after_store: RwLock::new(None),
            #[cfg(test)]
            fail_delete_once: RwLock::new(None),
        }
    }

    #[cfg(test)]
    pub(crate) fn seed_cleanup_artifacts_for_test(&self, profile_id: &ProfileId) {
        let mut wrap_aliases = self
            .wrap_aliases
            .write()
            .unwrap_or_else(|error| error.into_inner());
        for kind in [
            ProfileVaultWrapKind::Host,
            ProfileVaultWrapKind::Person,
            ProfileVaultWrapKind::MailCredential,
        ] {
            wrap_aliases.insert(ProfileVaultWrapAlias::new(profile_id.clone(), kind));
        }
        drop(wrap_aliases);
        self.unknown_aliases
            .write()
            .unwrap_or_else(|error| error.into_inner())
            .insert(ProfileVaultUnclassifiedAlias {
                profile_id: profile_id.clone(),
                alias: format!("aimail-profile-v1:{profile_id}:legacy-unknown"),
            });
        let mut artifacts = self
            .artifacts
            .write()
            .unwrap_or_else(|error| error.into_inner());
        for (path, kind) in [
            (
                "keystore/host-secrets.json",
                ProfileVaultArtifactKind::SecretSidecar,
            ),
            (
                "keystore/person-secrets.json",
                ProfileVaultArtifactKind::SecretSidecar,
            ),
            (
                "credentials/mail.json",
                ProfileVaultArtifactKind::CredentialFile,
            ),
        ] {
            artifacts.insert(ProfileVaultArtifact {
                profile_id: profile_id.clone(),
                path: path.to_string(),
                kind,
            });
        }
    }

    #[cfg(test)]
    pub(crate) fn retain_artifact_for_test(&self, artifact: ProfileVaultArtifact) {
        self.artifacts
            .write()
            .unwrap_or_else(|error| error.into_inner())
            .insert(artifact.clone());
        self.retained_artifacts
            .write()
            .unwrap_or_else(|error| error.into_inner())
            .insert(artifact);
    }

    #[cfg(test)]
    pub(crate) fn clear_retained_artifacts_for_test(&self, profile_id: &ProfileId) {
        self.retained_artifacts
            .write()
            .unwrap_or_else(|error| error.into_inner())
            .retain(|artifact| artifact.profile_id() != profile_id);
    }

    #[cfg(test)]
    pub(crate) fn fail_next_generate_after_store_for_test(&self, class: ProfileKeyClass) {
        *self
            .fail_generate_after_store
            .write()
            .unwrap_or_else(|error| error.into_inner()) = Some(class);
    }

    #[cfg(test)]
    pub(crate) fn fail_next_delete_for_test(&self, class: ProfileKeyClass) {
        *self
            .fail_delete_once
            .write()
            .unwrap_or_else(|error| error.into_inner()) = Some(class);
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
            .finish_non_exhaustive()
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
        #[cfg(test)]
        {
            let key_class = alias.key_id().class();
            let fail = {
                let mut flag = self
                    .fail_generate_after_store
                    .write()
                    .unwrap_or_else(|error| error.into_inner());
                if *flag == Some(key_class) {
                    *flag = None;
                    true
                } else {
                    false
                }
            };
            if fail {
                return Err(KeyVaultError::SigningFailed(
                    "injected post-store generate failure".into(),
                ));
            }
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
        #[cfg(test)]
        {
            let key_class = alias.key_id().class();
            let fail = {
                let mut flag = self
                    .fail_delete_once
                    .write()
                    .unwrap_or_else(|error| error.into_inner());
                if *flag == Some(key_class) {
                    *flag = None;
                    true
                } else {
                    false
                }
            };
            if fail {
                return Err(KeyVaultError::SigningFailed(
                    "injected delete failure".into(),
                ));
            }
        }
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

    async fn profile_inventory(
        &self,
        profile_id: &ProfileId,
    ) -> Result<ProfileVaultInventory, KeyVaultError> {
        let mut key_aliases: Vec<_> = self
            .keys
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .keys()
            .filter(|alias| alias.profile_id() == profile_id)
            .cloned()
            .collect();
        key_aliases.sort_by_key(ProfileVaultKeyAlias::as_str);
        let mut secret_refs: Vec<_> = self
            .secrets
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .keys()
            .filter(|secret_ref| secret_ref.profile_id() == profile_id)
            .cloned()
            .collect();
        secret_refs.sort_by_key(|secret_ref| {
            format!("{}:{}", secret_ref.profile_id(), secret_ref.key_id())
        });
        Ok(ProfileVaultInventory {
            profile_id: profile_id.clone(),
            key_aliases,
            wrap_aliases: self
                .wrap_aliases
                .read()
                .unwrap_or_else(|error| error.into_inner())
                .iter()
                .filter(|alias| alias.profile_id() == profile_id)
                .cloned()
                .collect(),
            unknown_aliases: self
                .unknown_aliases
                .read()
                .unwrap_or_else(|error| error.into_inner())
                .iter()
                .filter(|alias| alias.profile_id() == profile_id)
                .cloned()
                .collect(),
            secret_refs,
            artifacts: self
                .artifacts
                .read()
                .unwrap_or_else(|error| error.into_inner())
                .iter()
                .filter(|artifact| artifact.profile_id() == profile_id)
                .cloned()
                .collect(),
        })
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
        self.wrap_aliases
            .write()
            .unwrap_or_else(|error| error.into_inner())
            .retain(|alias| alias.profile_id() != profile_id);
        self.unknown_aliases
            .write()
            .unwrap_or_else(|error| error.into_inner())
            .retain(|alias| alias.profile_id() != profile_id);
        let mut artifacts = self
            .artifacts
            .write()
            .unwrap_or_else(|error| error.into_inner());
        #[cfg(test)]
        let retained = self
            .retained_artifacts
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        artifacts.retain(|artifact| {
            if artifact.profile_id() != profile_id {
                return true;
            }
            #[cfg(test)]
            {
                retained.contains(artifact)
            }
            #[cfg(not(test))]
            {
                false
            }
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::*;
    use crate::backup_authorization::{
        BackupAuthorizationOperation, BackupCapability, BackupHttpMethod, BackupPayloadClass,
        PERSON_BACKUP_AUTHORIZATION_PROFILE,
    };
    use crate::backup_v2::identity_snapshot_ref;
    use crate::host::{HOST_KEY_BINDING_PROFILE, HOST_ROOT_SCHEME, HostRef};
    use crate::host_lifecycle::{
        HOST_RESERVATION_CANCEL_PROFILE, HOST_RESERVATION_PROFILE,
        PROVIDER_RESERVATION_AUTHORIZATION_PROFILE, ProviderReservationAuthorization,
        ReservationKind,
    };
    use crate::keyvault_core::crypto::blake2::blake2b256;
    use crate::keyvault_core::sd::base64url_encode;
    use crate::person::PersonRelationshipScope;
    use crate::person_control::{PersonActiveHost, PersonControlState, PersonDeletionBody};
    use crate::profile::PERSON_IDENTITY_CREDENTIAL_PROFILE;
    use crate::service_v2::SERVICE_CONFIRMATION_PERSON_CONSENT_PROFILE;
    use serde_json::json;
    use std::sync::atomic::Ordering;

    const PROFILE_A: &str = "prf_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const PROFILE_B: &str = "prf_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const PERSON_A: &str = "person:11111111111111111111111111111111";
    const PERSON_B: &str = "person:22222222222222222222222222222222";
    const LOCAL: &str = "0123456789abcdef0123456789abcdef";

    fn profile(value: &str) -> ProfileId {
        ProfileId::parse(value).unwrap()
    }

    fn person(value: &str) -> PersonId {
        PersonId::parse(value).unwrap()
    }

    fn generation(value: u64) -> ProfileGeneration {
        ProfileGeneration::new(value).unwrap()
    }

    fn nonce(tag: u8) -> String {
        format!("{tag:02x}").repeat(32)
    }

    fn digest(label: &[u8]) -> String {
        format!("blake2b:{}", hex::encode(blake2b256(label)))
    }

    fn did_from_seed(tag: u8) -> String {
        encode_did_key(&ed25519::public_key_from_seed(&[tag; 32]))
    }

    fn hia(tag: u8) -> String {
        format!("0x{}", format!("{tag:02x}").repeat(32))
    }

    fn confirmation() -> ConfirmationReference {
        ConfirmationReference::new("cfm_test_one_use").unwrap()
    }

    struct ProfileFixture {
        profile_id: ProfileId,
        person_id: PersonId,
        guard: ProfileRefGuard,
        vault: ProfileKeyVault,
        platform: Arc<MemoryProfileVaultPlatform>,
        host_binding: HostKeyBinding,
        host_root_hash: [u8; 32],
        a0: PersonPublicKey,
        a1: PersonPublicKey,
        r0: PersonPublicKey,
        r1: PersonPublicKey,
    }

    impl ProfileFixture {
        fn profile_ref(&self) -> ProfileRef {
            self.guard.current_ref()
        }

        fn signer(&self) -> PersonSigner {
            self.vault
                .person_key_vault()
                .unwrap()
                .person_signer()
                .unwrap()
        }

        fn host_key_binding_hash(&self) -> String {
            self.host_binding.binding_hash()
        }

        fn vault_binding(&self) -> ProfileVaultBinding {
            ProfileVaultBinding::new(
                self.person_id.clone(),
                self.host_binding.clone(),
                self.host_root_hash,
            )
            .unwrap()
        }
    }

    fn old_host_id() -> String {
        host_id_from_key_seed(&[0x81; 32])
    }

    fn old_host_key_binding_hash() -> String {
        digest(b"old-hkb")
    }

    fn old_hia_id() -> String {
        hia(0x81)
    }

    fn old_person_authority_did() -> String {
        did_from_seed(0x82)
    }

    fn old_recovery_authority_did() -> String {
        did_from_seed(0x5a)
    }

    fn old_pcs(profile: &ProfileFixture) -> PersonControlState {
        let mut state = PersonControlState {
            person_id: profile.person_id.to_string(),
            canonical_nickname: "alice".into(),
            epoch: 3,
            active_host: PersonActiveHost {
                host_id: old_host_id(),
                host_key_binding_hash: old_host_key_binding_hash(),
                hia_id: old_hia_id(),
                person_authority: old_person_authority_did(),
            },
            recovery_authority: old_recovery_authority_did(),
            active_backup_set_id: None,
            backup_head: None,
            previous_state_digest: Some(digest(b"old-previous-state")),
            state_digest: String::new(),
        };
        state.state_digest = state.compute_state_digest().unwrap();
        state.validate().unwrap();
        state
    }

    async fn profile_fixture(
        profile_value: &str,
        person_value: &str,
        root_tag: u8,
    ) -> ProfileFixture {
        let profile_id = profile(profile_value);
        let person_id = person(person_value);
        let guard = ProfileRefGuard::open(ProfileRef::new(profile_id.clone(), generation(1)));
        let platform = Arc::new(MemoryProfileVaultPlatform::new());
        let dyn_platform: Arc<dyn ProfileVaultPlatform> = platform.clone();
        let bootstrap = ProfileBootstrapCapability::open(
            Arc::clone(&dyn_platform),
            profile_id.clone(),
            generation(1),
            &guard,
            person_id.clone(),
        )
        .unwrap();
        bootstrap.initialize_host_seed().await.unwrap();
        let host_root_hash = [root_tag; 32];
        let bootstrap_signing = bootstrap
            .host_signing_capability(&host_root_hash)
            .await
            .unwrap();
        let host_id = bootstrap_signing.host_id().unwrap().to_string();
        let mut host_binding = HostKeyBinding {
            profile: HOST_KEY_BINDING_PROFILE.to_string(),
            host_id,
            issued_at: 100,
            valid_from: Some(100),
            valid_until: None,
            host_root_scheme: HOST_ROOT_SCHEME,
            host_fingerprint_provider: "test.provider".to_string(),
            signature: Vec::new(),
        };
        host_binding.signature = bootstrap_signing
            .sign_host_payload(&host_binding.signing_input())
            .unwrap()
            .0;
        host_binding.verify_self().unwrap();
        drop(bootstrap_signing);
        drop(bootstrap);
        let binding =
            ProfileVaultBinding::new(person_id.clone(), host_binding.clone(), host_root_hash)
                .unwrap();
        let vault = ProfileKeyVault::open(
            Arc::clone(&dyn_platform),
            profile_id.clone(),
            generation(1),
            &guard,
            binding,
        )
        .unwrap();
        let person_vault = vault.person_key_vault().unwrap();
        let a0 = person_vault.create_person_authority_key(0).await.unwrap();
        let a1 = person_vault.create_person_authority_key(1).await.unwrap();
        let r0 = person_vault.create_person_recovery_key(0).await.unwrap();
        let r1 = person_vault.create_person_recovery_key(1).await.unwrap();
        ProfileFixture {
            profile_id,
            person_id,
            guard,
            vault,
            platform,
            host_binding,
            host_root_hash,
            a0,
            a1,
            r0,
            r1,
        }
    }

    fn provider_body(profile: &ProfileFixture) -> ProviderReservationAuthorizationRequestBody {
        ProviderReservationAuthorizationRequestBody {
            provider_id: "test-provider".into(),
            provider_service_id: "did:web:provider.example".into(),
            verification_method: "did:web:provider.example#person-issuer".into(),
            reservation_nonce: nonce(0x11),
            person_id: profile.person_id.to_string(),
            person_authority: profile.a0.did_key.clone(),
            recovery_authority: profile.r0.did_key.clone(),
            host_id: profile.host_binding.host_id.clone(),
            host_key_binding_hash: profile.host_key_binding_hash(),
        }
    }

    fn provider_authorization(
        body: &ProviderReservationAuthorizationRequestBody,
    ) -> ProviderReservationAuthorization {
        ProviderReservationAuthorization {
            profile: PROVIDER_RESERVATION_AUTHORIZATION_PROFILE.to_string(),
            provider_id: body.provider_id.clone(),
            provider_service_id: body.provider_service_id.clone(),
            verification_method: body.verification_method.clone(),
            reservation_nonce: body.reservation_nonce.clone(),
            person_id: body.person_id.clone(),
            person_authority: body.person_authority.clone(),
            recovery_authority: body.recovery_authority.clone(),
            host_id: body.host_id.clone(),
            host_key_binding_hash: body.host_key_binding_hash.clone(),
            issued_at: 1000,
            expires_at: 1600,
            provider_signature: String::new(),
        }
        .sign(&[0x61; 32])
        .unwrap()
    }

    fn enrollment_body(profile: &ProfileFixture) -> HostReservationBody {
        let provider = provider_body(profile);
        let authorization = provider_authorization(&provider);
        let authorization_digest = authorization.provider_authorization_digest().unwrap();
        let body = HostReservationBody {
            profile: HOST_RESERVATION_PROFILE.to_string(),
            kind: ReservationKind::Enrollment,
            host_id: profile.host_binding.host_id.clone(),
            host_key_binding_hash: profile.host_key_binding_hash(),
            person_id: profile.person_id.to_string(),
            person_authority: profile.a0.did_key.clone(),
            recovery_authority: profile.r0.did_key.clone(),
            reservation_nonce: provider.reservation_nonce,
            provider_id: Some(provider.provider_id),
            provider_authorization: Some(authorization),
            provider_authorization_digest: Some(authorization_digest),
            previous_epoch: None,
            previous_state_digest: None,
        };
        body.validate().unwrap();
        body
    }

    fn migration_body(profile: &ProfileFixture) -> HostReservationBody {
        let body = HostReservationBody {
            profile: HOST_RESERVATION_PROFILE.to_string(),
            kind: ReservationKind::Migration,
            host_id: profile.host_binding.host_id.clone(),
            host_key_binding_hash: profile.host_key_binding_hash(),
            person_id: profile.person_id.to_string(),
            person_authority: profile.a1.did_key.clone(),
            recovery_authority: profile.r1.did_key.clone(),
            reservation_nonce: nonce(0x22),
            provider_id: None,
            provider_authorization: None,
            provider_authorization_digest: None,
            previous_epoch: Some(3),
            previous_state_digest: Some(old_pcs(profile).state_digest),
        };
        body.validate().unwrap();
        body
    }

    fn transition_body(
        profile: &ProfileFixture,
        migration: &HostReservationBody,
    ) -> RecoveryTransitionV2Body {
        let body = RecoveryTransitionV2Body {
            person_id: profile.person_id.to_string(),
            previous_epoch: 3,
            previous_state_digest: old_pcs(profile).state_digest,
            new_active_host: crate::person_control::PersonActiveHost {
                host_id: profile.host_binding.host_id.clone(),
                host_key_binding_hash: profile.host_key_binding_hash(),
                hia_id: migration.reserved_hia_id().unwrap(),
                person_authority: profile.a1.did_key.clone(),
            },
            new_recovery_authority: profile.r1.did_key.clone(),
            reservation_id: migration.reservation_id().unwrap(),
            host_identity_anchor_hash: digest(b"target-hia"),
            host_bootstrap_acceptance_hash: digest(b"target-bootstrap"),
            nonce: nonce(0x33),
            issued_at: 1200,
        };
        body.validate().unwrap();
        body
    }

    fn enrollment_cancel(profile: &ProfileFixture) -> HostReservationCancel {
        let body = enrollment_body(profile);
        let cancel = HostReservationCancel {
            profile: HOST_RESERVATION_CANCEL_PROFILE.to_string(),
            reservation_id: body.reservation_id().unwrap(),
            reserved_hia_id: body.reserved_hia_id().unwrap(),
            reservation_kind: ReservationKind::Enrollment,
            host_id: body.host_id,
            host_key_binding_hash: body.host_key_binding_hash,
            person_id: body.person_id,
            previous_epoch: None,
            previous_state_digest: None,
            nonce: nonce(0x41),
            issued_at: 1300,
            signature: String::new(),
        };
        cancel.signing_input().unwrap();
        cancel
    }

    fn migration_cancel(profile: &ProfileFixture) -> HostReservationCancel {
        let body = migration_body(profile);
        let cancel = HostReservationCancel {
            profile: HOST_RESERVATION_CANCEL_PROFILE.to_string(),
            reservation_id: body.reservation_id().unwrap(),
            reserved_hia_id: body.reserved_hia_id().unwrap(),
            reservation_kind: ReservationKind::Migration,
            host_id: body.host_id,
            host_key_binding_hash: body.host_key_binding_hash,
            person_id: body.person_id,
            previous_epoch: body.previous_epoch,
            previous_state_digest: body.previous_state_digest,
            nonce: nonce(0x42),
            issued_at: 1300,
            signature: String::new(),
        };
        cancel.signing_input().unwrap();
        cancel
    }

    fn credential_acceptance(profile: &ProfileFixture) -> ProviderCredentialAcceptance {
        ProviderCredentialAcceptance {
            provider_id: "test-provider".into(),
            provider_service_id: "did:web:provider.example".into(),
            verification_method: "did:web:provider.example#person-issuer".into(),
            credential_issuance_id: digest(b"issuance-id"),
            credential_profile: PERSON_IDENTITY_CREDENTIAL_PROFILE.to_string(),
            credential_issuer: "did:web:provider.example".into(),
            credential_vc_hash: digest(b"credential-vc"),
            credential_anchor_id: "credential-anchor-1".into(),
            issuance_receipt_digest: digest(b"issuance-receipt"),
            person_id: profile.person_id.to_string(),
            host_id: profile.host_binding.host_id.clone(),
            host_key_binding_hash: profile.host_key_binding_hash(),
            hia_id: hia(0x44),
            person_authority: profile.a0.did_key.clone(),
            pcs_epoch: 1,
            pcs_state_digest: digest(b"pcs-state"),
            acceptance_nonce: nonce(0x45),
            issued_at: 1000,
            expires_at: 1200,
            signature: String::new(),
        }
    }

    fn consent(profile: &ProfileFixture) -> ServiceConfirmationPersonConsentProof {
        ServiceConfirmationPersonConsentProof {
            profile: SERVICE_CONFIRMATION_PERSON_CONSENT_PROFILE.to_string(),
            service_id: "did:web:service.example".into(),
            request_id: nonce(0x51),
            challenge: nonce(0x52),
            request_hash: digest(b"service-request"),
            scope: PersonRelationshipScope::Person,
            relation: "friend".into(),
            person_id: profile.person_id.to_string(),
            host_ref: HostRef {
                host_id: profile.host_binding.host_id.clone(),
                host_key_binding_hash: profile.host_key_binding_hash(),
            },
            hia_id: hia(0x44),
            person_authority: profile.a0.did_key.clone(),
            pcs_epoch: 1,
            pcs_state_digest: digest(b"pcs-state"),
            provider_id: "test-provider".into(),
            provider_credential_profile: PERSON_IDENTITY_CREDENTIAL_PROFILE.to_string(),
            provider_credential_issuer: "did:web:provider.example".into(),
            provider_credential_vc_hash: digest(b"credential-vc"),
            provider_credential_anchor_id: "credential-anchor-1".into(),
            person_host_binding_hash: digest(b"phb-hash"),
            person_host_binding_digest: digest(b"phb-digest"),
            host_confirmation_hash: digest(b"host-confirmation"),
            confirmed_at: 900,
            valid_until: 1800,
            consent_nonce: nonce(0x53),
            issued_at: 900,
            expires_at: 1800,
            address: None,
            address_evidence_nonce: None,
            address_host_binding_hash: None,
            email_binding_anchor_id: None,
            email_binding_vc_hash: None,
            gateway_service_id: None,
            gateway_address_evidence_hash: None,
            signature: String::new(),
        }
    }

    fn host_binding_claims(
        profile: &ProfileFixture,
        valid_from: u64,
        valid_until: Option<u64>,
    ) -> HostBindingClaims {
        let hkb = profile.host_key_binding_hash();
        HostBindingClaims {
            issuer: profile.a0.did_key.clone(),
            subject_kind: "person".into(),
            subject_id: profile.person_id.to_string(),
            host_id: profile.host_binding.host_id.clone(),
            role: None,
            scope: None,
            workspace: None,
            valid_from,
            valid_until,
            binding_state: HostBindingState::Active,
            initial_host_key_binding_hash: hkb.clone(),
            issuer_host: HostRef {
                host_id: profile.host_binding.host_id.clone(),
                host_key_binding_hash: hkb,
            },
        }
    }

    fn backup_common(
        profile: &ProfileFixture,
        operation: BackupAuthorizationOperation,
    ) -> BackupAuthorization {
        let backup_set_id = base64url_encode(&[0x55; 32]);
        BackupAuthorization {
            profile: PERSON_BACKUP_AUTHORIZATION_PROFILE.to_string(),
            operation,
            backup_set_id,
            nonce: nonce(0x61),
            issued_at: 1000,
            person_id: Some(profile.person_id.clone()),
            person_authority: Some(profile.a0.did_key.clone()),
            recovery_authority: Some(profile.r0.did_key.clone()),
            host_id: Some(profile.host_binding.host_id.clone()),
            host_key_binding_hash: Some(profile.host_key_binding_hash()),
            hia_id: Some(hia(0x44)),
            pcs_epoch: Some(1),
            pcs_state_digest: Some(digest(b"pcs-state")),
            owner_authority: None,
            backup_access_authority: None,
            catalog_salt: None,
            catalog_created_at: None,
            initial_catalog_digest: None,
            collection_binding_digest: None,
            capability: None,
            method: None,
            target: None,
            body_digest: None,
            payload_class: None,
            object_ref: None,
            person_authority_signature: None,
            host_key_signature: None,
            capability_signature: None,
        }
    }

    fn backup_collection_binding(profile: &ProfileFixture) -> BackupAuthorization {
        let mut auth = backup_common(profile, BackupAuthorizationOperation::CollectionBinding);
        auth.owner_authority = Some(did_from_seed(0x71));
        auth.backup_access_authority = Some(did_from_seed(0x72));
        auth.catalog_salt = Some(base64url_encode(&[0x5a; 16]));
        auth.catalog_created_at = Some("2027-01-02T00:00:00Z".into());
        auth.initial_catalog_digest = Some(digest(b"initial-catalog"));
        auth.signing_input().unwrap();
        auth
    }

    fn backup_identity_request(profile: &ProfileFixture) -> BackupAuthorization {
        let backup_set_id = base64url_encode(&[0x55; 32]);
        let mut auth = backup_common(profile, BackupAuthorizationOperation::Request);
        auth.collection_binding_digest = Some(digest(b"collection-binding"));
        auth.capability = Some(BackupCapability::Writer);
        auth.method = Some(BackupHttpMethod::Put);
        auth.target = Some(format!(
            "/person-backups/{backup_set_id}/identity/{}/1",
            profile.host_binding.host_id
        ));
        auth.body_digest = Some(digest(b"identity-body"));
        auth.payload_class = Some(BackupPayloadClass::IdentityPayloadV2);
        auth.object_ref = Some(identity_snapshot_ref(
            &backup_set_id,
            &profile.host_binding.host_id,
            1,
        ));
        auth.signing_input().unwrap();
        auth
    }

    fn deletion(profile: &ProfileFixture) -> PersonDeletion {
        let body = PersonDeletionBody {
            person_id: profile.person_id.to_string(),
            previous_epoch: 3,
            previous_state_digest: old_pcs(profile).state_digest,
            nonce: "71".repeat(16),
            issued_at: 1400,
        };
        body.validate().unwrap();
        PersonDeletion {
            body,
            host_key_signature: String::new(),
            recovery_authority_signature: String::new(),
        }
    }

    fn recovery_binding(
        profile: &ProfileFixture,
        migration: &HostReservationBody,
    ) -> RecoveryImportBinding {
        let binding = RecoveryImportBinding {
            restore_job_id: RestoreJobId::parse(format!("rst_{}", "a".repeat(32))).unwrap(),
            old_person_id: profile.person_id.clone(),
            old_host_id: old_host_id(),
            old_host_key_binding_hash: old_host_key_binding_hash(),
            old_hia_id: old_hia_id(),
            old_person_authority: old_person_authority_did(),
            old_recovery_authority: old_recovery_authority_did(),
            old_person_control_epoch: 3,
            old_person_control_state_digest: old_pcs(profile).state_digest,
            target_profile_ref: profile.profile_ref(),
            target_host_id: profile.host_binding.host_id.clone(),
            target_host_key_binding_hash: profile.host_key_binding_hash(),
            target_person_authority: profile.a1.did_key.clone(),
            target_recovery_authority: profile.r1.did_key.clone(),
            target_hia_id: migration.reserved_hia_id().unwrap(),
        };
        binding.validate().unwrap();
        binding
    }

    fn fresh_import_seed() -> RecoveryImportSeed {
        RecoveryImportSeed::from_backup_seed(RecoveryAuthoritySeed::from_seed_bytes([0x5a; 32]))
    }

    #[test]
    fn fixed_key_ids_aliases_tokens_and_generation_are_validated() {
        let profile_a = profile(PROFILE_A);
        assert!(ProfileId::parse("prf_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").is_err());
        assert!(ProfileId::parse("prf_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").is_err());
        assert!(ProfileGeneration::new(0).is_err());
        assert_eq!(
            serde_json::to_value(ProfileRef::new(profile_a.clone(), generation(7))).unwrap(),
            json!({"profile_id": PROFILE_A, "generation": 7})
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
        let host_seed = ProfileKeyId::host_root_seed();
        let host_address = ProfileKeyId::host_address(LOCAL).unwrap();
        let host_agreement = ProfileKeyId::host_address_agreement(LOCAL).unwrap();
        let authority = ProfileKeyId::person_authority(&person_a, 1).unwrap();
        let recovery = ProfileKeyId::person_recovery(&person_a, 0).unwrap();
        let unlock = ProfileKeyId::person_k_unlock(&person_a, "col_A-1.2_3").unwrap();
        assert_eq!(host_seed.as_str(), "host-root/seed");
        assert_eq!(host_address.as_str(), format!("host-address/{LOCAL}"));
        assert_eq!(
            host_agreement.as_str(),
            format!("host-address-agreement/{LOCAL}")
        );
        assert_eq!(authority.as_str(), format!("person-authority/{pid32}/a1"));
        assert_eq!(recovery.as_str(), format!("person-recovery/{pid32}/r0"));
        assert_eq!(
            unlock.as_str(),
            format!("person-k-unlock/{pid32}/col_A-1.2_3")
        );
        for key_id in [
            &host_seed,
            &host_address,
            &host_agreement,
            &authority,
            &recovery,
            &unlock,
        ] {
            assert_eq!(&ProfileKeyId::parse(key_id.as_str()).unwrap(), key_id);
        }
        for bad in [
            "host-address/ABCDEF",
            "host-address/0123456789abcdef0123456789abcdeg",
            "host-root/other",
            "host-address/../seed",
            "client-did/legacy",
            &format!("{PROFILE_A}:host-root/seed"),
        ] {
            assert!(ProfileKeyId::parse(bad).is_err(), "{bad}");
        }
        assert!(ProfileKeyId::parse(format!("person-authority/{pid32}/a00")).is_err());
        assert!(ProfileKeyId::parse(format!("person-authority/{pid32}/a")).is_err());
        assert!(ProfileKeyId::parse(format!("person-authority/{pid32}/a1/extra")).is_err());
        assert!(ProfileKeyId::parse(format!("person-recovery/{pid32}/r01")).is_err());
        assert!(ProfileKeyId::parse(format!("person-k-unlock/{pid32}/")).is_err());
        assert!(ProfileKeyId::parse(format!("person-k-unlock/{pid32}/a+b")).is_err());
        assert!(ProfileKeyId::person_k_unlock(&person_a, &"a".repeat(129)).is_err());

        let alias = ProfileVaultKeyAlias::new(&profile_a, &host_address).unwrap();
        assert_eq!(
            alias.as_str(),
            format!("aimail-profile-v1:{PROFILE_A}:key:host-address/{LOCAL}")
        );
        assert_eq!(ProfileVaultKeyAlias::parse(&alias.as_str()).unwrap(), alias);
        assert!(ProfileVaultKeyAlias::new(&profile_a, &host_seed).is_err());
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
        assert!(ProfileVaultSecretRef::new(&profile_a, &host_seed).is_ok());
        assert!(ProfileVaultSecretRef::new(&profile_a, &host_address).is_err());
        assert!(matches!(
            alias.ensure_profile(&profile(PROFILE_B)),
            Err(ProfileVaultError::ProfileMismatch { .. })
        ));

        let wrap =
            ProfileVaultWrapAlias::new(profile_a.clone(), ProfileVaultWrapKind::MailCredential);
        assert_eq!(
            wrap.as_str(),
            format!("aimail-profile-v1:{PROFILE_A}:mail-credential-wrap")
        );
        assert!(
            ProfileVaultUnclassifiedAlias::new(
                profile_a.clone(),
                format!("aimail-profile-v1:{PROFILE_A}:legacy")
            )
            .is_ok()
        );
        assert!(
            ProfileVaultUnclassifiedAlias::new(
                profile_a.clone(),
                format!("aimail-profile-v1:{PROFILE_B}:legacy")
            )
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
            PersonRecoveryRole::TargetProof { index: 1 }
                .validate()
                .is_ok()
        );
        assert_eq!(
            PersonSigningRole::from(PersonAuthorityRole::Current { index: 4 }).as_token(),
            "current_person_authority"
        );
        assert_eq!(
            PersonSigningRole::from(PersonRecoveryRole::TargetProof { index: 5 }).as_token(),
            "target_recovery_authority_proof"
        );
        assert_eq!(
            PersonSigningRole::ImportedCurrentRecoveryAuthority.as_token(),
            "imported_current_recovery_authority"
        );
        assert!(ConfirmationReference::new("cfm-1").is_ok());
        assert!(ConfirmationReference::new("").is_err());
        assert!(VerifiedTime::new(0).is_err());
        assert_eq!(VerifiedTime::new(7).unwrap().get(), 7);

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
        let old_ref = ProfileRef::new(profile(PROFILE_A), generation(9));
        let current_guard = ProfileRefGuard::open(old_ref.clone());
        let next_ref = current_guard.advance_generation().unwrap();
        assert!(matches!(
            close_guard_if_current(&current_guard.inner, &old_ref),
            Err(ProfileVaultError::StaleGeneration { .. })
        ));
        assert!(current_guard.is_open());
        close_guard_if_current(&current_guard.inner, &next_ref).unwrap();
        assert!(!current_guard.is_open());
    }

    #[tokio::test]
    async fn runtime_binding_validates_person_host_signature_and_root_hash() {
        let profile = profile_fixture(PROFILE_A, PERSON_A, 0x71).await;
        let host = profile.vault.host_key_vault().unwrap();
        let host_signing = host.host_signing_capability().await.unwrap();
        assert_eq!(
            host_signing.host_id().unwrap(),
            profile.host_binding.host_id
        );
        let signature = host_signing.sign_host_payload(b"HostBound-v1").unwrap();
        assert!(ed25519::verify(
            &host_signing.public_key().unwrap(),
            b"HostBound-v1",
            &signature.0
        ));

        let bad_root = ProfileKeyVault::open(
            profile.platform.clone(),
            profile.profile_id.clone(),
            generation(1),
            &profile.guard,
            ProfileVaultBinding::new(
                profile.person_id.clone(),
                profile.host_binding.clone(),
                [0x99; 32],
            )
            .unwrap(),
        )
        .unwrap();
        assert!(matches!(
            bad_root
                .host_key_vault()
                .unwrap()
                .host_signing_capability()
                .await,
            Err(ProfileVaultError::InvalidVaultBinding(_))
        ));

        assert!(matches!(
            ProfileVaultBinding::new(
                person("person:not-hex"),
                profile.host_binding.clone(),
                profile.host_root_hash,
            ),
            Err(ProfileVaultError::InvalidVaultBinding(_))
        ));
        let mut valid_until_binding = profile.host_binding.clone();
        valid_until_binding.valid_until = Some(200);
        valid_until_binding.signature = host_signing
            .sign_host_payload(&valid_until_binding.signing_input())
            .unwrap()
            .0;
        valid_until_binding.verify_self().unwrap();
        assert!(matches!(
            ProfileVaultBinding::new(
                profile.person_id.clone(),
                valid_until_binding,
                profile.host_root_hash,
            ),
            Err(ProfileVaultError::InvalidVaultBinding(_))
        ));
        let mut tampered = profile.host_binding.clone();
        tampered.signature[0] ^= 0xff;
        assert!(matches!(
            ProfileVaultBinding::new(profile.person_id.clone(), tampered, profile.host_root_hash,),
            Err(ProfileVaultError::InvalidVaultBinding(_))
        ));
        assert!(matches!(
            ProfileBootstrapCapability::open(
                profile.platform.clone(),
                profile.profile_id.clone(),
                generation(1),
                &profile.guard,
                person("person:not-hex"),
            ),
            Err(ProfileVaultError::InvalidVaultBinding(_))
        ));
    }

    #[tokio::test]
    async fn guard_advance_close_and_cleanup_never_close_a_newer_generation() {
        let profile = profile_fixture(PROFILE_A, PERSON_A, 0x71).await;
        let host = profile.vault.host_key_vault().unwrap();
        let host_signing = host.host_signing_capability().await.unwrap();
        host.generate_address_key(LOCAL).await.unwrap();
        let person_vault = profile.vault.person_key_vault().unwrap();
        person_vault
            .store_collection_unlock("col-a", &KUnlock::from_device_store_bytes([0x66; 32]))
            .await
            .unwrap();
        let signer = person_vault.person_signer().unwrap();
        let handle = signer
            .open_collection_unlock(CollectionUnlockRequest {
                collection_id: "col-a",
            })
            .await
            .unwrap();
        let admin = profile.vault.profile_admin_only().unwrap();
        let host_public = host_signing.public_key().unwrap();

        let next = profile.guard.advance_generation().unwrap();
        assert_eq!(next.generation().get(), 2);
        assert!(matches!(
            profile.vault.profile_ref(),
            Err(ProfileVaultError::StaleGeneration { .. })
        ));
        assert!(matches!(
            host_signing.sign_host_payload(b"stale"),
            Err(ProfileVaultError::StaleGeneration { .. })
        ));
        assert!(matches!(
            signer
                .authority_public_key(PersonAuthorityRole::Current { index: 0 })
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
            admin.destroy_profile().await,
            Err(ProfileVaultError::StaleGeneration { .. })
        ));
        assert!(profile.guard.is_open());
        assert!(matches!(
            ProfileKeyVault::open(
                profile.platform.clone(),
                profile.profile_id.clone(),
                generation(1),
                &profile.guard,
                profile.vault_binding(),
            ),
            Err(ProfileVaultError::StaleGeneration { .. })
        ));

        let vault2 = ProfileKeyVault::open(
            profile.platform.clone(),
            profile.profile_id.clone(),
            generation(2),
            &profile.guard,
            profile.vault_binding(),
        )
        .unwrap();
        assert_eq!(vault2.profile_ref().unwrap(), next);
        let host2 = vault2.host_key_vault().unwrap();
        let host_signing2 = host2.host_signing_capability().await.unwrap();
        assert_eq!(
            host_signing2.host_id().unwrap(),
            profile.host_binding.host_id
        );
        assert_eq!(host_signing2.public_key().unwrap(), host_public);
        assert!(host_signing2.sign_host_payload(b"new-generation").is_ok());
        let signer2 = vault2.person_key_vault().unwrap().person_signer().unwrap();
        let handle2 = signer2
            .open_collection_unlock(CollectionUnlockRequest {
                collection_id: "col-a",
            })
            .await
            .unwrap();
        let admin2 = vault2.profile_admin_only().unwrap();

        profile.guard.close();
        assert!(matches!(
            vault2.profile_ref(),
            Err(ProfileVaultError::Closed)
        ));
        assert!(matches!(
            host_signing2.sign_host_payload(b"closed"),
            Err(ProfileVaultError::Closed)
        ));
        assert!(matches!(
            signer2
                .authority_public_key(PersonAuthorityRole::Initial)
                .await,
            Err(ProfileVaultError::Closed)
        ));
        assert!(matches!(handle2.unlock(), Err(ProfileVaultError::Closed)));
        assert!(matches!(
            admin2.list_own_key_ids(None, None).await,
            Err(ProfileVaultError::Closed)
        ));
    }

    #[tokio::test]
    async fn two_profiles_cleanup_inventory_is_exact_and_leftovers_keep_guard_open() {
        let profile_a = profile_fixture(PROFILE_A, PERSON_A, 0x71).await;
        let profile_b = profile_fixture(PROFILE_B, PERSON_B, 0x72).await;
        let host_a = profile_a.vault.host_key_vault().unwrap();
        let host_b = profile_b.vault.host_key_vault().unwrap();
        let address_a = host_a.generate_fresh_address_key().await.unwrap();
        let address_b = host_b.generate_fresh_address_key().await.unwrap();
        assert_eq!(
            address_a.signing_did_key,
            encode_did_key(&address_a.signing_public_key)
        );
        assert_eq!(
            address_b.signing_did_key,
            encode_did_key(&address_b.signing_public_key)
        );
        profile_a
            .vault
            .person_key_vault()
            .unwrap()
            .store_collection_unlock("col-a", &KUnlock::from_device_store_bytes([0x66; 32]))
            .await
            .unwrap();
        profile_b
            .vault
            .person_key_vault()
            .unwrap()
            .store_collection_unlock("col-b", &KUnlock::from_device_store_bytes([0x67; 32]))
            .await
            .unwrap();
        profile_a
            .platform
            .seed_cleanup_artifacts_for_test(&profile_a.profile_id);
        profile_b
            .platform
            .seed_cleanup_artifacts_for_test(&profile_b.profile_id);

        let admin_a = profile_a.vault.profile_admin_only().unwrap();
        let admin_b = profile_b.vault.profile_admin_only().unwrap();
        assert_eq!(admin_a.list_own_key_ids(None, None).await.unwrap().len(), 8);
        assert_eq!(admin_b.list_own_key_ids(None, None).await.unwrap().len(), 8);
        let inventory_a = admin_a.profile_inventory().await.unwrap();
        let inventory_b = admin_b.profile_inventory().await.unwrap();
        assert_eq!(inventory_a.key_aliases.len(), 4);
        assert_eq!(inventory_a.secret_refs.len(), 4);
        assert_eq!(inventory_a.wrap_aliases.len(), 3);
        assert_eq!(inventory_a.unknown_aliases.len(), 1);
        assert_eq!(inventory_a.artifacts.len(), 3);
        assert_eq!(inventory_b.wrap_aliases.len(), 3);
        assert!(
            inventory_a
                .wrap_aliases
                .iter()
                .all(|alias| alias.profile_id() == &profile_a.profile_id)
        );
        assert!(
            inventory_b
                .wrap_aliases
                .iter()
                .all(|alias| alias.profile_id() == &profile_b.profile_id)
        );
        let exports = admin_a
            .export_backup_entries(PersonRecoveryRole::Current { index: 0 })
            .await
            .unwrap();
        assert_eq!(exports.len(), 1);
        assert_eq!(exports[0].key_id, profile_a.r0.key_id);
        assert_eq!(
            exports[0]
                .recovery_authority_seed
                .recovery_authority_did_key(),
            profile_a.r0.did_key
        );
        assert!(matches!(
            admin_a
                .export_backup_entries(PersonRecoveryRole::Initial)
                .await,
            Err(ProfileVaultError::InvalidRecoveryExportRole(_))
        ));

        // Removing both A address aliases does not touch B's same KeyIDs.
        admin_a.delete_key(&address_a.signing_key_id).await.unwrap();
        admin_a
            .delete_key(&address_a.agreement_key_id)
            .await
            .unwrap();
        assert!(matches!(
            host_a
                .sign_host_address(&address_a.local_id, b"deleted")
                .await,
            Err(ProfileVaultError::Platform(KeyVaultError::KeyNotFound(_)))
        ));
        host_b
            .sign_host_address(&address_b.local_id, b"b-still")
            .await
            .unwrap();
        assert_eq!(admin_a.list_own_key_ids(None, None).await.unwrap().len(), 6);

        // A leftover artifact makes cleanup incomplete and keeps A's guard open.
        let retained = ProfileVaultArtifact::new(
            profile_a.profile_id.clone(),
            "credentials/retained.bin",
            ProfileVaultArtifactKind::Other,
        )
        .unwrap();
        profile_a
            .platform
            .retain_artifact_for_test(retained.clone());
        assert!(matches!(
            admin_a.destroy_profile().await,
            Err(ProfileVaultError::CleanupIncomplete(_))
        ));
        assert!(profile_a.guard.is_open());
        let after_failed = admin_a.profile_inventory().await.unwrap();
        assert_eq!(after_failed.artifacts, vec![retained.clone()]);
        assert_eq!(after_failed.key_aliases.len(), 0);
        assert_eq!(after_failed.secret_refs.len(), 0);
        assert_eq!(after_failed.wrap_aliases.len(), 0);
        assert_eq!(after_failed.unknown_aliases.len(), 0);
        assert_eq!(admin_b.list_own_key_ids(None, None).await.unwrap().len(), 8);

        profile_a
            .platform
            .clear_retained_artifacts_for_test(&profile_a.profile_id);
        admin_a.destroy_profile().await.unwrap();
        assert!(!profile_a.guard.is_open());
        assert!(
            profile_a
                .platform
                .profile_inventory(&profile_a.profile_id)
                .await
                .unwrap()
                .is_empty()
        );
        let inventory_b_after = admin_b.profile_inventory().await.unwrap();
        assert_eq!(inventory_b_after.key_aliases.len(), 4);
        assert_eq!(inventory_b_after.secret_refs.len(), 4);
        assert_eq!(inventory_b_after.wrap_aliases.len(), 3);
        assert_eq!(inventory_b_after.unknown_aliases.len(), 1);
        assert_eq!(inventory_b_after.artifacts.len(), 3);
        host_b
            .host_signing_capability()
            .await
            .unwrap()
            .sign_host_payload(b"b-after-a-destroy")
            .unwrap();
        assert_eq!(
            profile_b
                .signer()
                .authority_public_key(PersonAuthorityRole::Current { index: 0 })
                .await
                .unwrap(),
            profile_b.a0
        );
    }

    #[tokio::test]
    async fn host_address_and_collection_unlock_remain_domain_separated() {
        let profile = profile_fixture(PROFILE_A, PERSON_A, 0x71).await;
        let host = profile.vault.host_key_vault().unwrap();
        let address = host.generate_address_key(LOCAL).await.unwrap();
        assert_eq!(
            address.signing_did_key,
            encode_did_key(&address.signing_public_key)
        );
        let signature = host
            .sign_host_address(LOCAL, b"address-binding")
            .await
            .unwrap();
        assert!(ed25519::verify(
            &address.signing_public_key,
            b"address-binding",
            &signature.0
        ));
        let fresh = host.generate_fresh_address_key().await.unwrap();
        assert_eq!(fresh.local_id.len(), 32);
        assert!(
            fresh
                .local_id
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        );
        let peer = host.generate_fresh_address_key().await.unwrap();
        let shared = host
            .agree_host_address(&address.local_id, &peer.agreement_public_key)
            .await
            .unwrap();
        assert_eq!(shared.as_bytes().len(), 32);
        host.delete_address_key(&address.local_id).await.unwrap();
        assert!(matches!(
            host.sign_host_address(&address.local_id, b"deleted").await,
            Err(ProfileVaultError::Platform(KeyVaultError::KeyNotFound(_)))
        ));

        let person_vault = profile.vault.person_key_vault().unwrap();
        let unlock = KUnlock::from_device_store_bytes([0x68; 32]);
        person_vault
            .store_collection_unlock("col-boundary", &unlock)
            .await
            .unwrap();
        let handle = person_vault
            .person_signer()
            .unwrap()
            .open_collection_unlock(CollectionUnlockRequest {
                collection_id: "col-boundary",
            })
            .await
            .unwrap();
        assert_eq!(handle.unlock().unwrap().as_bytes(), &[0x68; 32]);
        assert_eq!(handle.collection_id().unwrap(), "col-boundary");
    }

    #[allow(clippy::too_many_arguments)]
    fn assert_person_signature(
        signature: &PersonSignature,
        public_key: &[u8; 32],
        signing_input: &[u8],
        action: PersonSigningAction,
        role: PersonSigningRole,
        authority_did: &str,
        signing_context: &PersonSigningContext,
        expected_digest: &str,
        confirmation: &ConfirmationReference,
    ) {
        assert_eq!(signature.action, action);
        assert_eq!(signature.role, role);
        assert_eq!(signature.authority_did, authority_did);
        assert_eq!(signature.signing_context, *signing_context);
        assert_eq!(signature.object_digest, expected_digest);
        assert_eq!(&signature.confirmation_reference, confirmation);
        assert_eq!(signature.signature_hex.len(), 128);
        assert_eq!(signature.signature.0.len(), 64);
        assert_eq!(signature.signature_hex, hex::encode(&signature.signature.0));
        let bytes = hex::decode(&signature.signature_hex).unwrap();
        assert_eq!(bytes, signature.signature.0);
        assert!(ed25519::verify(public_key, signing_input, &bytes));
    }

    fn input_digest(input: &[u8]) -> String {
        format!("blake2b:{}", hex::encode(blake2b256(input)))
    }

    #[tokio::test]
    async fn person_signer_initial_current_backup_and_host_binding_typed_actions() {
        let profile = profile_fixture(PROFILE_A, PERSON_A, 0x71).await;
        let signer = profile.signer();
        let confirmation = confirmation();
        let context = PersonSigningContext::Profile(profile.profile_ref());

        let provider = provider_body(&profile);
        let provider_a_input = provider.person_authority_signing_input().unwrap();
        let provider_a = signer
            .authorize(
                PersonAuthoritySigningRequest::ProviderReservationAuthorization {
                    role: PersonAuthorityRole::Initial,
                    body: &provider,
                },
                &confirmation,
            )
            .await
            .unwrap();
        assert_person_signature(
            &provider_a,
            &profile.a0.public_key,
            &provider_a_input,
            PersonSigningAction::ProviderReservationAuthorization,
            PersonSigningRole::InitialPersonAuthority,
            &profile.a0.did_key,
            &context,
            &input_digest(&provider_a_input),
            &confirmation,
        );
        let provider_r_input = provider.recovery_authority_signing_input().unwrap();
        let provider_r = signer
            .use_recovery_authority(
                PersonRecoverySigningRequest::ProviderReservationAuthorization {
                    role: PersonRecoveryRole::Initial,
                    body: &provider,
                },
                &confirmation,
            )
            .await
            .unwrap();
        assert_person_signature(
            &provider_r,
            &profile.r0.public_key,
            &provider_r_input,
            PersonSigningAction::ProviderReservationAuthorization,
            PersonSigningRole::InitialRecoveryAuthority,
            &profile.r0.did_key,
            &context,
            &input_digest(&provider_r_input),
            &confirmation,
        );

        let enrollment = enrollment_body(&profile);
        let enrollment_a_input = enrollment.person_authority_signing_input().unwrap();
        let enrollment_a = signer
            .authorize(
                PersonAuthoritySigningRequest::EnrollmentReservation {
                    role: PersonAuthorityRole::Initial,
                    body: &enrollment,
                },
                &confirmation,
            )
            .await
            .unwrap();
        assert_person_signature(
            &enrollment_a,
            &profile.a0.public_key,
            &enrollment_a_input,
            PersonSigningAction::EnrollmentReservation,
            PersonSigningRole::InitialPersonAuthority,
            &profile.a0.did_key,
            &context,
            &input_digest(&enrollment_a_input),
            &confirmation,
        );
        let enrollment_r_input = enrollment.recovery_authority_signing_input().unwrap();
        let enrollment_r = signer
            .use_recovery_authority(
                PersonRecoverySigningRequest::EnrollmentReservation {
                    role: PersonRecoveryRole::Initial,
                    body: &enrollment,
                },
                &confirmation,
            )
            .await
            .unwrap();
        assert_person_signature(
            &enrollment_r,
            &profile.r0.public_key,
            &enrollment_r_input,
            PersonSigningAction::EnrollmentReservation,
            PersonSigningRole::InitialRecoveryAuthority,
            &profile.r0.did_key,
            &context,
            &input_digest(&enrollment_r_input),
            &confirmation,
        );

        let acceptance = credential_acceptance(&profile);
        let acceptance_input = acceptance.signing_input().unwrap();
        let acceptance_signature = signer
            .authorize(
                PersonAuthoritySigningRequest::CredentialAcceptance {
                    role: PersonAuthorityRole::Current { index: 0 },
                    object: &acceptance,
                },
                &confirmation,
            )
            .await
            .unwrap();
        assert_person_signature(
            &acceptance_signature,
            &profile.a0.public_key,
            &acceptance_input,
            PersonSigningAction::CredentialAcceptance,
            PersonSigningRole::CurrentPersonAuthority { index: 0 },
            &profile.a0.did_key,
            &context,
            &input_digest(&acceptance_input),
            &confirmation,
        );
        let mut signed_acceptance = acceptance.clone();
        signed_acceptance.signature = acceptance_signature.signature_hex.clone();
        signed_acceptance.validate().unwrap();

        let consent = consent(&profile);
        let consent_input = consent.signing_input().unwrap();
        let consent_signature = signer
            .authorize(
                PersonAuthoritySigningRequest::ServiceConfirmation {
                    role: PersonAuthorityRole::Current { index: 0 },
                    object: &consent,
                },
                &confirmation,
            )
            .await
            .unwrap();
        assert_person_signature(
            &consent_signature,
            &profile.a0.public_key,
            &consent_input,
            PersonSigningAction::ServiceConfirmation,
            PersonSigningRole::CurrentPersonAuthority { index: 0 },
            &profile.a0.did_key,
            &context,
            &input_digest(&consent_input),
            &confirmation,
        );
        let mut signed_consent = consent.clone();
        signed_consent.signature = consent_signature.signature_hex.clone();
        signed_consent.validate().unwrap();

        let claims = host_binding_claims(&profile, 500, Some(1500));
        let claims_input = claims.signing_input().unwrap();
        let claims_digest = claims.binding_hash().unwrap();
        let claims_signature = signer
            .authorize(
                PersonAuthoritySigningRequest::PersonHostBinding {
                    role: PersonAuthorityRole::Current { index: 0 },
                    claims: &claims,
                    verified_at: VerifiedTime::new(1000).unwrap(),
                },
                &confirmation,
            )
            .await
            .unwrap();
        assert_person_signature(
            &claims_signature,
            &profile.a0.public_key,
            &claims_input,
            PersonSigningAction::PersonHostBinding,
            PersonSigningRole::CurrentPersonAuthority { index: 0 },
            &profile.a0.did_key,
            &context,
            &claims_digest,
            &confirmation,
        );

        for authorization in [
            backup_collection_binding(&profile),
            backup_identity_request(&profile),
        ] {
            let input = authorization.signing_input().unwrap();
            let signature = signer
                .authorize(
                    PersonAuthoritySigningRequest::BackupAuthorization {
                        role: PersonAuthorityRole::Current { index: 0 },
                        authorization: &authorization,
                    },
                    &confirmation,
                )
                .await
                .unwrap();
            assert_person_signature(
                &signature,
                &profile.a0.public_key,
                &input,
                PersonSigningAction::PersonBackupAuthorization,
                PersonSigningRole::CurrentPersonAuthority { index: 0 },
                &profile.a0.did_key,
                &context,
                &input_digest(&input),
                &confirmation,
            );
            let mut signed = authorization.clone();
            signed.person_authority_signature = Some(signature.signature_hex);
            signed.verify_person_authority_signature().unwrap();
        }
    }

    #[tokio::test]
    async fn person_signer_migration_transition_cancel_and_deletion_typed_actions() {
        let profile = profile_fixture(PROFILE_A, PERSON_A, 0x71).await;
        let signer = profile.signer();
        let confirmation = confirmation();
        let context = PersonSigningContext::Profile(profile.profile_ref());
        let migration = migration_body(&profile);
        let transition = transition_body(&profile, &migration);

        let migration_a_input = migration.person_authority_signing_input().unwrap();
        let signature = signer
            .authorize(
                PersonAuthoritySigningRequest::MigrationReservationTargetProof {
                    role: PersonAuthorityRole::TargetProof { index: 1 },
                    body: &migration,
                },
                &confirmation,
            )
            .await
            .unwrap();
        assert_person_signature(
            &signature,
            &profile.a1.public_key,
            &migration_a_input,
            PersonSigningAction::MigrationReservation,
            PersonSigningRole::TargetPersonAuthorityProof { index: 1 },
            &profile.a1.did_key,
            &context,
            &input_digest(&migration_a_input),
            &confirmation,
        );

        let transition_a_input = transition.new_person_authority_signing_input().unwrap();
        let signature = signer
            .authorize(
                PersonAuthoritySigningRequest::RecoveryTransitionTargetProof {
                    role: PersonAuthorityRole::TargetProof { index: 1 },
                    body: &transition,
                },
                &confirmation,
            )
            .await
            .unwrap();
        assert_person_signature(
            &signature,
            &profile.a1.public_key,
            &transition_a_input,
            PersonSigningAction::RecoveryTransition,
            PersonSigningRole::TargetPersonAuthorityProof { index: 1 },
            &profile.a1.did_key,
            &context,
            &input_digest(&transition_a_input),
            &confirmation,
        );

        let migration_r_current_input = migration
            .current_recovery_authority_signing_input()
            .unwrap();
        let signature = signer
            .use_recovery_authority(
                PersonRecoverySigningRequest::MigrationReservationCurrentRecovery {
                    role: PersonRecoveryRole::Current { index: 0 },
                    body: &migration,
                },
                &confirmation,
            )
            .await
            .unwrap();
        assert_person_signature(
            &signature,
            &profile.r0.public_key,
            &migration_r_current_input,
            PersonSigningAction::MigrationReservation,
            PersonSigningRole::CurrentRecoveryAuthority { index: Some(0) },
            &profile.r0.did_key,
            &context,
            &input_digest(&migration_r_current_input),
            &confirmation,
        );

        let migration_r_target_input = migration.recovery_authority_signing_input().unwrap();
        let signature = signer
            .use_recovery_authority(
                PersonRecoverySigningRequest::MigrationReservationTargetProof {
                    role: PersonRecoveryRole::TargetProof { index: 1 },
                    body: &migration,
                },
                &confirmation,
            )
            .await
            .unwrap();
        assert_person_signature(
            &signature,
            &profile.r1.public_key,
            &migration_r_target_input,
            PersonSigningAction::MigrationReservation,
            PersonSigningRole::TargetRecoveryAuthorityProof { index: 1 },
            &profile.r1.did_key,
            &context,
            &input_digest(&migration_r_target_input),
            &confirmation,
        );

        let transition_r_current_input = transition.old_recovery_authority_signing_input().unwrap();
        let signature = signer
            .use_recovery_authority(
                PersonRecoverySigningRequest::RecoveryTransitionCurrentRecovery {
                    role: PersonRecoveryRole::Current { index: 0 },
                    body: &transition,
                },
                &confirmation,
            )
            .await
            .unwrap();
        assert_person_signature(
            &signature,
            &profile.r0.public_key,
            &transition_r_current_input,
            PersonSigningAction::RecoveryTransition,
            PersonSigningRole::CurrentRecoveryAuthority { index: Some(0) },
            &profile.r0.did_key,
            &context,
            &input_digest(&transition_r_current_input),
            &confirmation,
        );

        let transition_r_target_input = transition.new_recovery_authority_signing_input().unwrap();
        let signature = signer
            .use_recovery_authority(
                PersonRecoverySigningRequest::RecoveryTransitionTargetProof {
                    role: PersonRecoveryRole::TargetProof { index: 1 },
                    body: &transition,
                },
                &confirmation,
            )
            .await
            .unwrap();
        assert_person_signature(
            &signature,
            &profile.r1.public_key,
            &transition_r_target_input,
            PersonSigningAction::RecoveryTransition,
            PersonSigningRole::TargetRecoveryAuthorityProof { index: 1 },
            &profile.r1.did_key,
            &context,
            &input_digest(&transition_r_target_input),
            &confirmation,
        );

        let initial_cancel = enrollment_cancel(&profile);
        let initial_cancel_input = initial_cancel.signing_input().unwrap();
        let signature = signer
            .use_recovery_authority(
                PersonRecoverySigningRequest::CancelReservation {
                    role: PersonRecoveryRole::Initial,
                    object: &initial_cancel,
                },
                &confirmation,
            )
            .await
            .unwrap();
        assert_person_signature(
            &signature,
            &profile.r0.public_key,
            &initial_cancel_input,
            PersonSigningAction::CancelReservation,
            PersonSigningRole::InitialRecoveryAuthority,
            &profile.r0.did_key,
            &context,
            &input_digest(&initial_cancel_input),
            &confirmation,
        );
        let mut signed_cancel = initial_cancel.clone();
        signed_cancel.signature = signature.signature_hex;
        signed_cancel.verify_signature(&profile.r0.did_key).unwrap();

        let current_cancel = migration_cancel(&profile);
        let current_cancel_input = current_cancel.signing_input().unwrap();
        let signature = signer
            .use_recovery_authority(
                PersonRecoverySigningRequest::CancelReservation {
                    role: PersonRecoveryRole::Current { index: 0 },
                    object: &current_cancel,
                },
                &confirmation,
            )
            .await
            .unwrap();
        assert_person_signature(
            &signature,
            &profile.r0.public_key,
            &current_cancel_input,
            PersonSigningAction::CancelReservation,
            PersonSigningRole::CurrentRecoveryAuthority { index: Some(0) },
            &profile.r0.did_key,
            &context,
            &input_digest(&current_cancel_input),
            &confirmation,
        );
        let mut signed_cancel = current_cancel.clone();
        signed_cancel.signature = signature.signature_hex;
        signed_cancel.verify_signature(&profile.r0.did_key).unwrap();

        let deletion = deletion(&profile);
        let deletion_input = deletion.body.recovery_authority_signing_input().unwrap();
        let signature = signer
            .use_recovery_authority(
                PersonRecoverySigningRequest::PersonDeletion {
                    role: PersonRecoveryRole::Current { index: 0 },
                    object: &deletion,
                },
                &confirmation,
            )
            .await
            .unwrap();
        assert_person_signature(
            &signature,
            &profile.r0.public_key,
            &deletion_input,
            PersonSigningAction::PersonDeletion,
            PersonSigningRole::CurrentRecoveryAuthority { index: Some(0) },
            &profile.r0.did_key,
            &context,
            &input_digest(&deletion_input),
            &confirmation,
        );
        let recovery_bytes = hex::decode(&signature.signature_hex).unwrap();
        assert!(ed25519::verify(
            &profile.r0.public_key,
            &deletion_input,
            &recovery_bytes
        ));
    }

    #[tokio::test]
    async fn person_signer_rejects_wrong_roles_shapes_signatures_and_binding_fields() {
        let profile = profile_fixture(PROFILE_A, PERSON_A, 0x71).await;
        let signer = profile.signer();
        let confirmation = confirmation();
        let credential = credential_acceptance(&profile);
        let consent = consent(&profile);
        let enrollment = enrollment_body(&profile);
        let migration = migration_body(&profile);
        let transition = transition_body(&profile, &migration);
        let claims = host_binding_claims(&profile, 500, Some(1500));
        let backup = backup_collection_binding(&profile);
        let backup_request = backup_identity_request(&profile);
        let enrollment_cancel = enrollment_cancel(&profile);
        let migration_cancel = migration_cancel(&profile);
        let deletion = deletion(&profile);
        let other_person = person(PERSON_B);

        assert!(matches!(
            signer
                .authorize(
                    PersonAuthoritySigningRequest::CredentialAcceptance {
                        role: PersonAuthorityRole::Initial,
                        object: &credential,
                    },
                    &confirmation,
                )
                .await,
            Err(ProfileVaultError::InvalidSigningRequest(_))
        ));
        assert!(matches!(
            signer
                .authorize(
                    PersonAuthoritySigningRequest::EnrollmentReservation {
                        role: PersonAuthorityRole::Current { index: 0 },
                        body: &enrollment,
                    },
                    &confirmation,
                )
                .await,
            Err(ProfileVaultError::InvalidSigningRequest(_))
        ));
        assert!(matches!(
            signer
                .authorize(
                    PersonAuthoritySigningRequest::MigrationReservationTargetProof {
                        role: PersonAuthorityRole::Current { index: 0 },
                        body: &migration,
                    },
                    &confirmation,
                )
                .await,
            Err(ProfileVaultError::InvalidSigningRequest(_))
        ));
        assert!(matches!(
            signer
                .authorize(
                    PersonAuthoritySigningRequest::MigrationReservationTargetProof {
                        role: PersonAuthorityRole::TargetProof { index: 0 },
                        body: &migration,
                    },
                    &confirmation,
                )
                .await,
            Err(ProfileVaultError::InvalidSigningRequest(_))
        ));
        assert!(matches!(
            signer
                .authorize(
                    PersonAuthoritySigningRequest::EnrollmentReservation {
                        role: PersonAuthorityRole::Initial,
                        body: &migration,
                    },
                    &confirmation,
                )
                .await,
            Err(ProfileVaultError::InvalidSigningRequest(_))
        ));
        assert!(matches!(
            signer
                .authorize(
                    PersonAuthoritySigningRequest::MigrationReservationTargetProof {
                        role: PersonAuthorityRole::TargetProof { index: 1 },
                        body: &enrollment,
                    },
                    &confirmation,
                )
                .await,
            Err(ProfileVaultError::InvalidSigningRequest(_))
        ));
        let mut missing_epoch = migration.clone();
        missing_epoch.previous_epoch = None;
        assert!(matches!(
            signer
                .authorize(
                    PersonAuthoritySigningRequest::MigrationReservationTargetProof {
                        role: PersonAuthorityRole::TargetProof { index: 1 },
                        body: &missing_epoch,
                    },
                    &confirmation,
                )
                .await,
            Err(ProfileVaultError::InvalidSigningRequest(_))
        ));
        let mut missing_state = migration.clone();
        missing_state.previous_state_digest = None;
        assert!(matches!(
            signer
                .authorize(
                    PersonAuthoritySigningRequest::MigrationReservationTargetProof {
                        role: PersonAuthorityRole::TargetProof { index: 1 },
                        body: &missing_state,
                    },
                    &confirmation,
                )
                .await,
            Err(ProfileVaultError::InvalidSigningRequest(_))
        ));
        let mut missing_provider = enrollment.clone();
        missing_provider.provider_id = None;
        missing_provider.provider_authorization = None;
        missing_provider.provider_authorization_digest = None;
        assert!(matches!(
            signer
                .authorize(
                    PersonAuthoritySigningRequest::EnrollmentReservation {
                        role: PersonAuthorityRole::Initial,
                        body: &missing_provider,
                    },
                    &confirmation,
                )
                .await,
            Err(ProfileVaultError::InvalidSigningRequest(_))
        ));
        let mut missing_salt = backup.clone();
        missing_salt.catalog_salt = None;
        assert!(matches!(
            signer
                .authorize(
                    PersonAuthoritySigningRequest::BackupAuthorization {
                        role: PersonAuthorityRole::Current { index: 0 },
                        authorization: &missing_salt,
                    },
                    &confirmation,
                )
                .await,
            Err(ProfileVaultError::InvalidSigningRequest(_))
        ));
        assert!(matches!(
            signer
                .authorize(
                    PersonAuthoritySigningRequest::PersonHostBinding {
                        role: PersonAuthorityRole::TargetProof { index: 1 },
                        claims: &claims,
                        verified_at: VerifiedTime::new(1000).unwrap(),
                    },
                    &confirmation,
                )
                .await,
            Err(ProfileVaultError::InvalidSigningRequest(_))
        ));
        assert!(matches!(
            signer
                .authorize(
                    PersonAuthoritySigningRequest::BackupAuthorization {
                        role: PersonAuthorityRole::Initial,
                        authorization: &backup,
                    },
                    &confirmation,
                )
                .await,
            Err(ProfileVaultError::InvalidSigningRequest(_))
        ));
        assert!(matches!(
            signer
                .use_recovery_authority(
                    PersonRecoverySigningRequest::MigrationReservationCurrentRecovery {
                        role: PersonRecoveryRole::TargetProof { index: 1 },
                        body: &migration,
                    },
                    &confirmation,
                )
                .await,
            Err(ProfileVaultError::InvalidSigningRequest(_))
        ));
        assert!(matches!(
            signer
                .use_recovery_authority(
                    PersonRecoverySigningRequest::MigrationReservationTargetProof {
                        role: PersonRecoveryRole::Current { index: 0 },
                        body: &migration,
                    },
                    &confirmation,
                )
                .await,
            Err(ProfileVaultError::InvalidSigningRequest(_))
        ));
        assert!(matches!(
            signer
                .use_recovery_authority(
                    PersonRecoverySigningRequest::CancelReservation {
                        role: PersonRecoveryRole::Current { index: 0 },
                        object: &enrollment_cancel,
                    },
                    &confirmation,
                )
                .await,
            Err(ProfileVaultError::InvalidSigningRequest(_))
        ));
        assert!(matches!(
            signer
                .use_recovery_authority(
                    PersonRecoverySigningRequest::CancelReservation {
                        role: PersonRecoveryRole::Initial,
                        object: &migration_cancel,
                    },
                    &confirmation,
                )
                .await,
            Err(ProfileVaultError::InvalidSigningRequest(_))
        ));
        assert!(matches!(
            signer
                .use_recovery_authority(
                    PersonRecoverySigningRequest::CancelReservation {
                        role: PersonRecoveryRole::TargetProof { index: 1 },
                        object: &migration_cancel,
                    },
                    &confirmation,
                )
                .await,
            Err(ProfileVaultError::InvalidSigningRequest(_))
        ));
        assert!(matches!(
            signer
                .use_recovery_authority(
                    PersonRecoverySigningRequest::PersonDeletion {
                        role: PersonRecoveryRole::Initial,
                        object: &deletion,
                    },
                    &confirmation,
                )
                .await,
            Err(ProfileVaultError::InvalidSigningRequest(_))
        ));
        assert!(matches!(
            signer
                .use_recovery_authority(
                    PersonRecoverySigningRequest::RecoveryTransitionTargetProof {
                        role: PersonRecoveryRole::TargetProof { index: 0 },
                        body: &transition,
                    },
                    &confirmation,
                )
                .await,
            Err(ProfileVaultError::InvalidSigningRequest(_))
        ));

        let mut bad_person = credential.clone();
        bad_person.person_id = other_person.to_string();
        assert!(matches!(
            signer
                .authorize(
                    PersonAuthoritySigningRequest::CredentialAcceptance {
                        role: PersonAuthorityRole::Current { index: 0 },
                        object: &bad_person,
                    },
                    &confirmation,
                )
                .await,
            Err(ProfileVaultError::PersonMismatch { .. })
        ));
        let mut bad_authority = credential.clone();
        bad_authority.person_authority = profile.a1.did_key.clone();
        assert!(matches!(
            signer
                .authorize(
                    PersonAuthoritySigningRequest::CredentialAcceptance {
                        role: PersonAuthorityRole::Current { index: 0 },
                        object: &bad_authority,
                    },
                    &confirmation,
                )
                .await,
            Err(ProfileVaultError::InvalidSigningRequest(_))
        ));
        let mut bad_enrollment_authority = enrollment.clone();
        bad_enrollment_authority.person_authority = profile.a1.did_key.clone();
        assert!(matches!(
            signer
                .authorize(
                    PersonAuthoritySigningRequest::EnrollmentReservation {
                        role: PersonAuthorityRole::Initial,
                        body: &bad_enrollment_authority,
                    },
                    &confirmation,
                )
                .await,
            Err(ProfileVaultError::InvalidSigningRequest(_))
        ));
        let mut bad_target_a = migration.clone();
        bad_target_a.person_authority = profile.a0.did_key.clone();
        assert!(matches!(
            signer
                .authorize(
                    PersonAuthoritySigningRequest::MigrationReservationTargetProof {
                        role: PersonAuthorityRole::TargetProof { index: 1 },
                        body: &bad_target_a,
                    },
                    &confirmation,
                )
                .await,
            Err(ProfileVaultError::InvalidSigningRequest(_))
        ));
        let mut bad_target_r = migration.clone();
        bad_target_r.recovery_authority = profile.r0.did_key.clone();
        assert!(matches!(
            signer
                .use_recovery_authority(
                    PersonRecoverySigningRequest::MigrationReservationTargetProof {
                        role: PersonRecoveryRole::TargetProof { index: 1 },
                        body: &bad_target_r,
                    },
                    &confirmation,
                )
                .await,
            Err(ProfileVaultError::InvalidSigningRequest(_))
        ));
        let mut bad_claims = claims.clone();
        bad_claims.subject_id = other_person.to_string();
        assert!(matches!(
            signer
                .authorize(
                    PersonAuthoritySigningRequest::PersonHostBinding {
                        role: PersonAuthorityRole::Current { index: 0 },
                        claims: &bad_claims,
                        verified_at: VerifiedTime::new(1000).unwrap(),
                    },
                    &confirmation,
                )
                .await,
            Err(ProfileVaultError::InvalidHostBindingClaims(_))
        ));
        let mut bad_claims = claims.clone();
        bad_claims.issuer = profile.a1.did_key.clone();
        assert!(matches!(
            signer
                .authorize(
                    PersonAuthoritySigningRequest::PersonHostBinding {
                        role: PersonAuthorityRole::Current { index: 0 },
                        claims: &bad_claims,
                        verified_at: VerifiedTime::new(1000).unwrap(),
                    },
                    &confirmation,
                )
                .await,
            Err(ProfileVaultError::InvalidHostBindingClaims(_))
        ));
        let mut bad_backup_person = backup.clone();
        bad_backup_person.person_id = Some(other_person);
        assert!(matches!(
            signer
                .authorize(
                    PersonAuthoritySigningRequest::BackupAuthorization {
                        role: PersonAuthorityRole::Current { index: 0 },
                        authorization: &bad_backup_person,
                    },
                    &confirmation,
                )
                .await,
            Err(ProfileVaultError::PersonMismatch { .. })
        ));
        let mut bad_backup_authority = backup.clone();
        bad_backup_authority.person_authority = Some(profile.a1.did_key.clone());
        assert!(matches!(
            signer
                .authorize(
                    PersonAuthoritySigningRequest::BackupAuthorization {
                        role: PersonAuthorityRole::Current { index: 0 },
                        authorization: &bad_backup_authority,
                    },
                    &confirmation,
                )
                .await,
            Err(ProfileVaultError::InvalidSigningRequest(_))
        ));

        let mut signed_credential = credential.clone();
        signed_credential.signature = "00".repeat(64);
        assert!(matches!(
            signer
                .authorize(
                    PersonAuthoritySigningRequest::CredentialAcceptance {
                        role: PersonAuthorityRole::Current { index: 0 },
                        object: &signed_credential,
                    },
                    &confirmation,
                )
                .await,
            Err(ProfileVaultError::InvalidSigningRequest(_))
        ));
        let mut signed_consent = consent.clone();
        signed_consent.signature = "00".repeat(64);
        assert!(matches!(
            signer
                .authorize(
                    PersonAuthoritySigningRequest::ServiceConfirmation {
                        role: PersonAuthorityRole::Current { index: 0 },
                        object: &signed_consent,
                    },
                    &confirmation,
                )
                .await,
            Err(ProfileVaultError::InvalidSigningRequest(_))
        ));
        for mutate in [0usize, 1, 2] {
            let mut signed_backup = backup.clone();
            let signature = "00".repeat(64);
            match mutate {
                0 => signed_backup.person_authority_signature = Some(signature),
                1 => signed_backup.host_key_signature = Some(signature),
                _ => signed_backup.capability_signature = Some(signature),
            }
            assert!(matches!(
                signer
                    .authorize(
                        PersonAuthoritySigningRequest::BackupAuthorization {
                            role: PersonAuthorityRole::Current { index: 0 },
                            authorization: &signed_backup,
                        },
                        &confirmation,
                    )
                    .await,
                Err(ProfileVaultError::InvalidSigningRequest(_))
            ));
        }
        let mut signed_cancel = migration_cancel.clone();
        signed_cancel.signature = "00".repeat(64);
        assert!(matches!(
            signer
                .use_recovery_authority(
                    PersonRecoverySigningRequest::CancelReservation {
                        role: PersonRecoveryRole::Current { index: 0 },
                        object: &signed_cancel,
                    },
                    &confirmation,
                )
                .await,
            Err(ProfileVaultError::InvalidSigningRequest(_))
        ));
        let mut signed_deletion = deletion.clone();
        signed_deletion.host_key_signature = "00".repeat(64);
        assert!(matches!(
            signer
                .use_recovery_authority(
                    PersonRecoverySigningRequest::PersonDeletion {
                        role: PersonRecoveryRole::Current { index: 0 },
                        object: &signed_deletion,
                    },
                    &confirmation,
                )
                .await,
            Err(ProfileVaultError::InvalidSigningRequest(_))
        ));

        let mut binding_probe = backup.clone();
        binding_probe.operation = BackupAuthorizationOperation::BindingProbe;
        assert!(matches!(
            signer
                .authorize(
                    PersonAuthoritySigningRequest::BackupAuthorization {
                        role: PersonAuthorityRole::Current { index: 0 },
                        authorization: &binding_probe,
                    },
                    &confirmation,
                )
                .await,
            Err(ProfileVaultError::InvalidSigningRequest(_))
        ));
        for class in [
            BackupPayloadClass::Catalog,
            BackupPayloadClass::PrivateBlock,
        ] {
            let mut wrong_class = backup_request.clone();
            wrong_class.payload_class = Some(class);
            assert!(matches!(
                signer
                    .authorize(
                        PersonAuthoritySigningRequest::BackupAuthorization {
                            role: PersonAuthorityRole::Current { index: 0 },
                            authorization: &wrong_class,
                        },
                        &confirmation,
                    )
                    .await,
                Err(ProfileVaultError::InvalidSigningRequest(_))
            ));
        }

        for verified_at in [400u64, 1500, 1600] {
            assert!(matches!(
                signer
                    .authorize(
                        PersonAuthoritySigningRequest::PersonHostBinding {
                            role: PersonAuthorityRole::Current { index: 0 },
                            claims: &claims,
                            verified_at: VerifiedTime::new(verified_at).unwrap(),
                        },
                        &confirmation,
                    )
                    .await,
                Err(ProfileVaultError::InvalidHostBindingClaims(_))
            ));
        }
        let open_claims = host_binding_claims(&profile, 500, None);
        signer
            .authorize(
                PersonAuthoritySigningRequest::PersonHostBinding {
                    role: PersonAuthorityRole::Current { index: 0 },
                    claims: &open_claims,
                    verified_at: VerifiedTime::new(2000).unwrap(),
                },
                &confirmation,
            )
            .await
            .unwrap();
    }

    fn assert_closed_typed_object<T>(value: &T, required_fields: &[&str])
    where
        T: serde::Serialize + serde::de::DeserializeOwned,
    {
        let mut value_with_extra = serde_json::to_value(value).unwrap();
        value_with_extra
            .as_object_mut()
            .unwrap()
            .insert("unexpectedExtra".into(), json!(true));
        assert!(serde_json::from_value::<T>(value_with_extra).is_err());
        for field in required_fields {
            let mut value_with_missing = serde_json::to_value(value).unwrap();
            assert!(
                value_with_missing
                    .as_object_mut()
                    .unwrap()
                    .remove(*field)
                    .is_some(),
                "fixture must contain {field}"
            );
            assert!(
                serde_json::from_value::<T>(value_with_missing).is_err(),
                "missing {field} must be rejected"
            );
        }
    }

    #[tokio::test]
    async fn owner_types_reject_unknown_missing_and_signature_shaped_members() {
        // The protocol owners already use deny_unknown_fields and required fields; the closed
        // PersonSigner request enums make those exact types the only accepted inputs.
        let profile = profile_fixture(PROFILE_A, PERSON_A, 0x71).await;
        let provider = provider_body(&profile);
        let enrollment = enrollment_body(&profile);
        let migration = migration_body(&profile);
        let transition = transition_body(&profile, &migration);
        let credential = credential_acceptance(&profile);
        let consent = consent(&profile);
        let claims = host_binding_claims(&profile, 500, Some(1500));
        let backup = backup_collection_binding(&profile);
        let cancel = migration_cancel(&profile);
        let deletion = deletion(&profile);
        assert_closed_typed_object(&provider, &["provider_id", "reservation_nonce", "host_id"]);
        assert_closed_typed_object(&enrollment, &["profile", "kind", "host_id", "person_id"]);
        assert_closed_typed_object(&migration, &["kind", "reservation_nonce", "person_id"]);
        assert_closed_typed_object(
            &transition,
            &["person_id", "new_active_host", "nonce", "issued_at"],
        );
        assert_closed_typed_object(&credential, &["person_id", "signature", "expires_at"]);
        assert_closed_typed_object(&consent, &["person_id", "signature", "request_hash"]);
        assert_closed_typed_object(&claims, &["issuer", "subject_kind", "valid_from"]);
        assert_closed_typed_object(&backup, &["profile", "operation", "backup_set_id"]);
        assert_closed_typed_object(&cancel, &["reservation_id", "signature", "nonce"]);
        assert_closed_typed_object(
            &deletion,
            &["body", "host_key_signature", "recovery_authority_signature"],
        );
    }

    #[tokio::test]
    async fn recovery_import_signs_only_exact_bound_typed_objects_and_consumes_the_seed() {
        let profile = profile_fixture(PROFILE_A, PERSON_A, 0x71).await;
        let migration = migration_body(&profile);
        let transition = transition_body(&profile, &migration);
        let cancel = migration_cancel(&profile);
        let binding = recovery_binding(&profile, &migration);
        let old_state = old_pcs(&profile);
        let job_id = binding.restore_job_id.clone();
        let old_recovery_public = ed25519::public_key_from_seed(&[0x5a; 32]);
        assert!(matches!(
            RecoveryImportContext::new(
                RecoveryImportSeed::from_backup_seed(RecoveryAuthoritySeed::from_seed_bytes(
                    [0x5b; 32]
                )),
                binding.clone(),
                &old_state,
            ),
            Err(ProfileVaultError::InvalidRecoveryImport(_))
        ));
        for mutate in 0..7 {
            let mut bad = old_state.clone();
            match mutate {
                0 => bad.active_host.host_id = host_id_from_key_seed(&[0x91; 32]),
                1 => bad.active_host.host_key_binding_hash = digest(b"other-old-hkb"),
                2 => bad.active_host.hia_id = hia(0x82),
                3 => bad.active_host.person_authority = did_from_seed(0x83),
                4 => bad.recovery_authority = did_from_seed(0x5b),
                5 => bad.epoch = 4,
                _ => bad.state_digest = digest(b"wrong-old-state"),
            }
            if mutate != 6 {
                bad.state_digest = bad.compute_state_digest().unwrap();
            }
            assert!(
                RecoveryImportContext::new(fresh_import_seed(), binding.clone(), &bad).is_err()
            );
        }
        for mutate in 0..5 {
            let mut invalid = binding.clone();
            match mutate {
                0 => invalid.old_host_id = "not-a-host".into(),
                1 => invalid.old_hia_id = "0x12".into(),
                2 => invalid.old_person_authority = "not-a-did".into(),
                3 => invalid.old_person_control_epoch = 0,
                _ => invalid.old_person_control_state_digest = "blake2b:bad".into(),
            }
            assert!(invalid.validate().is_err());
        }
        let context =
            RecoveryImportContext::new(fresh_import_seed(), binding.clone(), &old_state).unwrap();
        assert_eq!(context.binding(), &binding);
        let confirmation = confirmation();
        let restore_context = PersonSigningContext::RestoreJob(job_id);

        let migration_input = migration
            .current_recovery_authority_signing_input()
            .unwrap();
        let signature = context
            .sign_migration_reservation(&migration, &confirmation)
            .unwrap();
        assert_person_signature(
            &signature,
            &old_recovery_public,
            &migration_input,
            PersonSigningAction::MigrationReservation,
            PersonSigningRole::ImportedCurrentRecoveryAuthority,
            &did_from_seed(0x5a),
            &restore_context,
            &input_digest(&migration_input),
            &confirmation,
        );

        let transition_input = transition.old_recovery_authority_signing_input().unwrap();
        let signature = context
            .sign_recovery_transition(&transition, &confirmation)
            .unwrap();
        assert_person_signature(
            &signature,
            &old_recovery_public,
            &transition_input,
            PersonSigningAction::RecoveryTransition,
            PersonSigningRole::ImportedCurrentRecoveryAuthority,
            &did_from_seed(0x5a),
            &restore_context,
            &input_digest(&transition_input),
            &confirmation,
        );

        let cancel_input = cancel.signing_input().unwrap();
        let cancel_signature = context
            .sign_restore_cancel_reservation(&cancel, &confirmation)
            .unwrap();
        assert_person_signature(
            &cancel_signature,
            &old_recovery_public,
            &cancel_input,
            PersonSigningAction::CancelReservation,
            PersonSigningRole::CurrentRecoveryAuthority { index: None },
            &did_from_seed(0x5a),
            &restore_context,
            &input_digest(&cancel_input),
            &confirmation,
        );
        let mut signed_cancel = cancel.clone();
        signed_cancel.signature = cancel_signature.signature_hex;
        signed_cancel
            .verify_signature(&did_from_seed(0x5a))
            .unwrap();

        let bad_migration = |body: &HostReservationBody| {
            assert!(matches!(
                context.sign_migration_reservation(body, &confirmation),
                Err(ProfileVaultError::InvalidRecoveryImport(_))
            ));
        };
        let mut bad = migration.clone();
        bad.person_id = PERSON_B.into();
        bad_migration(&bad);
        let mut bad = migration.clone();
        bad.host_id = host_id_from_key_seed(&[0x91; 32]);
        bad_migration(&bad);
        let mut bad = migration.clone();
        bad.host_key_binding_hash = digest(b"other-target-hkb");
        bad_migration(&bad);
        let mut bad = migration.clone();
        bad.person_authority = profile.a0.did_key.clone();
        bad_migration(&bad);
        let mut bad = migration.clone();
        bad.recovery_authority = profile.r0.did_key.clone();
        bad_migration(&bad);
        let mut bad = migration.clone();
        bad.previous_epoch = Some(4);
        bad_migration(&bad);
        let mut bad = migration.clone();
        bad.previous_state_digest = Some(digest(b"other-old-state"));
        bad_migration(&bad);
        let mut bad = migration.clone();
        bad.reservation_nonce = nonce(0x23);
        bad_migration(&bad);
        let mut bad = migration.clone();
        bad.kind = ReservationKind::Enrollment;
        bad_migration(&bad);

        let bad_transition = |body: &RecoveryTransitionV2Body| {
            assert!(matches!(
                context.sign_recovery_transition(body, &confirmation),
                Err(ProfileVaultError::InvalidRecoveryImport(_))
            ));
        };
        let mut bad = transition.clone();
        bad.person_id = PERSON_B.into();
        bad_transition(&bad);
        let mut bad = transition.clone();
        bad.previous_epoch = 4;
        bad_transition(&bad);
        let mut bad = transition.clone();
        bad.previous_state_digest = digest(b"other-old-state");
        bad_transition(&bad);
        let mut bad = transition.clone();
        bad.new_active_host.host_id = host_id_from_key_seed(&[0x91; 32]);
        bad_transition(&bad);
        let mut bad = transition.clone();
        bad.new_active_host.host_key_binding_hash = digest(b"other-target-hkb");
        bad_transition(&bad);
        let mut bad = transition.clone();
        bad.new_active_host.hia_id = hia(0x82);
        bad_transition(&bad);
        let mut bad = transition.clone();
        bad.new_active_host.person_authority = profile.a0.did_key.clone();
        bad_transition(&bad);
        let mut bad = transition.clone();
        bad.new_recovery_authority = profile.r0.did_key.clone();
        bad_transition(&bad);

        let bad_cancel = |object: &HostReservationCancel| {
            assert!(matches!(
                context.sign_restore_cancel_reservation(object, &confirmation),
                Err(ProfileVaultError::InvalidRecoveryImport(_))
            ));
        };
        let mut bad = cancel.clone();
        bad.person_id = PERSON_B.into();
        bad_cancel(&bad);
        let mut bad = cancel.clone();
        bad.host_id = host_id_from_key_seed(&[0x91; 32]);
        bad_cancel(&bad);
        let mut bad = cancel.clone();
        bad.host_key_binding_hash = digest(b"other-target-hkb");
        bad_cancel(&bad);
        let mut bad = cancel.clone();
        bad.previous_epoch = Some(4);
        bad_cancel(&bad);
        let mut bad = cancel.clone();
        bad.previous_state_digest = Some(digest(b"other-old-state"));
        bad_cancel(&bad);
        let mut bad = cancel.clone();
        bad.reserved_hia_id = hia(0x82);
        bad_cancel(&bad);
        let mut bad = cancel.clone();
        bad.reservation_kind = ReservationKind::Enrollment;
        bad_cancel(&bad);
        let mut bad = cancel.clone();
        bad.signature = "00".repeat(64);
        bad_cancel(&bad);

        let probe = context.zeroization_probe();
        context.commit();
        assert!(probe.load(Ordering::SeqCst));
        let context =
            RecoveryImportContext::new(fresh_import_seed(), binding.clone(), &old_state).unwrap();
        let probe = context.zeroization_probe();
        context.cancel();
        assert!(probe.load(Ordering::SeqCst));
        let context =
            RecoveryImportContext::new(fresh_import_seed(), binding.clone(), &old_state).unwrap();
        let probe = context.zeroization_probe();
        context.abort();
        assert!(probe.load(Ordering::SeqCst));
        let context =
            RecoveryImportContext::new(fresh_import_seed(), binding.clone(), &old_state).unwrap();
        let probe = context.zeroization_probe();
        drop(context);
        assert!(probe.load(Ordering::SeqCst));

        // A fresh import is required and works after the previous seed is gone.
        let context = RecoveryImportContext::new(fresh_import_seed(), binding, &old_state).unwrap();
        context
            .sign_migration_reservation(&migration, &confirmation)
            .unwrap();
    }

    #[tokio::test]
    async fn address_pair_attempts_both_cleanup_paths_after_partial_platform_failure() {
        let profile = profile_fixture(PROFILE_A, PERSON_A, 0x71).await;
        let host = profile.vault.host_key_vault().unwrap();
        let local_two = "fedcba9876543210fedcba9876543210";
        let local_three = "00112233445566778899aabbccddeeff";
        let signing_two = ProfileKeyId::host_address(local_two).unwrap();
        let agreement_two = ProfileKeyId::host_address_agreement(local_two).unwrap();

        // The adapter stores the agreement key and then reports failure. The capability must
        // remove both already-created aliases.
        profile
            .platform
            .fail_next_generate_after_store_for_test(ProfileKeyClass::Agreement);
        assert!(matches!(
            host.generate_address_key(local_two).await,
            Err(ProfileVaultError::Platform(_))
        ));
        let aliases = profile
            .platform
            .list_key_aliases(&profile.profile_id)
            .await
            .unwrap();
        assert!(aliases.iter().all(|alias| alias.key_id() != &signing_two));
        assert!(aliases.iter().all(|alias| alias.key_id() != &agreement_two));

        let address_three = host.generate_address_key(local_three).await.unwrap();
        profile
            .platform
            .fail_next_delete_for_test(ProfileKeyClass::Signing);
        assert!(matches!(
            host.delete_address_key(local_three).await,
            Err(ProfileVaultError::Platform(_))
        ));
        let aliases = profile
            .platform
            .list_key_aliases(&profile.profile_id)
            .await
            .unwrap();
        assert!(
            aliases
                .iter()
                .any(|alias| alias.key_id() == &address_three.signing_key_id)
        );
        assert!(
            aliases
                .iter()
                .all(|alias| alias.key_id() != &address_three.agreement_key_id)
        );
        host.delete_address_key(local_three).await.unwrap();
        let aliases = profile
            .platform
            .list_key_aliases(&profile.profile_id)
            .await
            .unwrap();
        assert!(
            aliases
                .iter()
                .all(|alias| alias.key_id() != &address_three.signing_key_id)
        );
        assert!(
            aliases
                .iter()
                .all(|alias| alias.key_id() != &address_three.agreement_key_id)
        );
    }

    #[tokio::test]
    async fn dropping_the_guard_closes_issued_capabilities() {
        let profile = profile_fixture(PROFILE_A, PERSON_A, 0x71).await;
        let signing = profile
            .vault
            .host_key_vault()
            .unwrap()
            .host_signing_capability()
            .await
            .unwrap();
        let admin = profile.vault.profile_admin_only().unwrap();
        let ProfileFixture { guard, vault, .. } = profile;
        drop(guard);
        assert!(matches!(
            vault.profile_ref(),
            Err(ProfileVaultError::Closed)
        ));
        assert!(matches!(
            signing.sign_host_payload(b"closed"),
            Err(ProfileVaultError::Closed)
        ));
        assert!(matches!(
            admin.list_own_key_ids(None, None).await,
            Err(ProfileVaultError::Closed)
        ));
    }
}
