//! Host runtime: host-home ownership, HostSeed/HostID state, and HostKey lifecycle.

use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock as StdRwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use async_lock::Mutex as AsyncMutex;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::DidSdkError;
use crate::anchor_verifier::AnchorProofRoots;
use crate::keyvault_core::fsutil::{self, FileLock, LockMode};
use crate::keyvault_core::{KeyId, KeyNamespace, KeyVault, KeyVaultError};
use crate::store::{DidStore, DocumentKey, DocumentStore, StoreScope};

use super::context::HostContext;
use super::fingerprint::{
    HostFingerprintProvider, default_provider_chain, is_valid_host_instance_id,
    resolve_selected_fingerprint, select_initial_fingerprint,
};
use super::identity::{
    HOST_ROOT_SCHEME, HOST_SEED_LEN, HostKeySeed, HostSeed, derive_host_key_seed,
    derive_host_root_hash, generate_host_seed, host_id_from_key_seed,
};
use super::key_binding::{HOST_KEY_BINDING_PROFILE, HostKeyBinding, sign_host_key_binding};
use super::proof::{HostExecutionProof, sign_host_execution_proof};
use super::trust_roots::{self, TrustRootSource};

pub(crate) const HOST_STATE_DIR: &str = ".did_host";
/// Document kind of the persisted HostState.
pub const HOST_STATE_DOCUMENT_KIND: &str = "host-state";
/// Fixed document id of the current HostState.
pub const HOST_STATE_DOCUMENT_ID: &str = "current";
const HOST_STATE_SCHEMA: &str = "did-ddk/host-state/v2";
const HOST_SEED_KEY_ID: &str = "seed";
const HOST_HOME_LOCK_FILE: &str = "home.lock";
const HOST_SESSIONS_DIR: &str = "sessions";
const HOST_CHILD_SESSION_VERSION: u8 = 2;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HostState {
    schema: String,
    host_id: String,
    host_root_scheme: u32,
    host_key_binding: HostKeyBinding,
    host_instance_id: Option<String>,
}

#[derive(Clone)]
pub(crate) struct HostPaths {
    home: PathBuf,
    runtime_dir: PathBuf,
    home_lock: PathBuf,
    sessions_dir: PathBuf,
}

impl HostPaths {
    pub(crate) fn new(home: PathBuf) -> Self {
        let runtime_dir = home.join(HOST_STATE_DIR);
        Self {
            home_lock: runtime_dir.join(HOST_HOME_LOCK_FILE),
            sessions_dir: runtime_dir.join(HOST_SESSIONS_DIR),
            runtime_dir,
            home,
        }
    }
}

/// Host runtime mode.
///
/// A main process owns the host home and HostSeed. A child inherits only the current HostID
/// signing capability and a shared session lease; it cannot replace the HostKey or write host state.
enum HostRuntimeMode {
    Main {
        #[allow(dead_code)] // kept for the lifetime of the HostSeed-derived signing key
        host_seed: HostSeed,
        _home_lock: FileLock,
    },
    Child {
        _session_lease: FileLock,
    },
}

struct RuntimeIdentity {
    host_key_binding: HostKeyBinding,
    current_key_seed: HostKeySeed,
}

struct HostRuntimeInner {
    host_id: String,
    host_home: PathBuf,
    host_root_hash: [u8; 32],
    #[allow(dead_code)]
    host_instance_id: Option<String>,
    documents: Option<Arc<dyn DocumentStore>>,
    mode: HostRuntimeMode,
    identity: StdRwLock<RuntimeIdentity>,
    write_lock: AsyncMutex<()>,
}

/// A running Host execution identity.
///
/// Main runtimes are created with [`HostRuntime::initialize_main_with_store`] (or
/// [`HostRuntime::initialize_main_with_app_providers` for an App-injected fingerprint provider
/// chain) and opened with [`HostRuntime::open_main_with_store`] (or
/// [`HostRuntime::open_main_with_app_providers`]). Child processes are constructed from a
/// [`HostChildSession`] and inherit the parent's current HostID and HostKey signing capability.
#[derive(Clone)]
pub struct HostRuntime {
    inner: Arc<HostRuntimeInner>,
}

impl std::fmt::Debug for HostRuntime {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HostRuntime")
            .field("host_id", &self.inner.host_id)
            .field("host_home", &self.inner.host_home)
            .field("is_main", &self.is_main())
            .finish_non_exhaustive()
    }
}

impl HostRuntime {
    /// Create a new Host in an explicit host home using the Host scope store.
    ///
    /// `store` must be opened with `StoreScope::for_host_home(canonical_host_home)`; HostState is
    /// persisted as the `host-state/current` document through that store's DocumentStore and the
    /// HostSeed is stored as the `HostRoot` secret in that store's KeyVault. This is the only
    /// operation that generates a HostSeed. It fails if Host state or a HostSeed already exists;
    /// opening an existing Host must use [`HostRuntime::open_main_with_store`].
    ///
    /// No `File` trust-root source is specified, so first provisioning uses the compile-time
    /// trust-root bundle. It fails closed when that bundle has no roots. Callers that provision
    /// roots from a dedicated external file must use
    /// [`HostRuntime::initialize_main_with_store_and_trust_roots`].
    pub async fn initialize_main_with_store(
        host_home: impl AsRef<Path>,
        store: &DidStore,
    ) -> Result<Self, DidSdkError> {
        Self::initialize_main_with_store_and_trust_roots(
            host_home,
            store,
            TrustRootSource::Compiled,
        )
        .await
    }

    /// Create a new Host in an explicit host home, provisioning its single trust-roots document.
    ///
    /// `TrustRootSource::File(path)` reads a JSON array of Ed25519 `did:key` signer DIDs from
    /// exactly that file. A read, parse, validation or write failure fails initialization and
    /// never falls back to the compiled bundle. `TrustRootSource::Compiled` uses the compile-time
    /// bundle. The whole root set is written once; after a successful write only the Host store
    /// document is read, so the external file may be deleted. The document is bound to this HostID
    /// and HostKeyBinding; a new HostKey is a new HostID and needs its own document. Later changes
    /// require [`HostRuntime::replace_trust_roots`].
    pub async fn initialize_main_with_store_and_trust_roots(
        host_home: impl AsRef<Path>,
        store: &DidStore,
        trust_roots: TrustRootSource,
    ) -> Result<Self, DidSdkError> {
        let canonical_home = canonicalize_host_home(host_home.as_ref())?;
        validate_host_store_scope(&canonical_home, store)?;
        initialize_main_with_components_and_trust_roots(
            HostPaths::new(canonical_home),
            default_provider_chain(),
            store,
            trust_roots,
        )
        .await
    }

    /// Open an existing Host in a host home using the Host scope store.
    ///
    /// Missing or corrupt HostState and a missing HostSeed never trigger automatic Host creation
    /// or a new HostSeed.
    pub async fn open_main_with_store(
        host_home: impl AsRef<Path>,
        store: &DidStore,
    ) -> Result<Self, DidSdkError> {
        let canonical_home = canonicalize_host_home(host_home.as_ref())?;
        validate_host_store_scope(&canonical_home, store)?;
        open_main_with_components(
            HostPaths::new(canonical_home),
            default_provider_chain(),
            store,
        )
        .await
    }

    /// Create a new Host with an App-injected fingerprint provider chain.
    ///
    /// This is the production extension point for a platform where the built-in platform
    /// fingerprint chain cannot supply a fingerprint (for example Android). `providers`
    /// is tried in the supplied order during first bootstrap only; an empty list or no valid
    /// provider fails closed with [`DidSdkError::HostFingerprintUnavailable`]. The selected
    /// provider id and fingerprint are recorded in HostKeyBinding, and later opens must supply
    /// a provider with that same id. This entry point is always compiled and does not require
    /// the `test-host-provider` feature.
    ///
    /// No trust-root source is specified, so first provisioning uses the compile-time
    /// trust-root bundle. For a dedicated external first-provisioning file use
    /// [`HostRuntime::initialize_main_with_app_providers_and_trust_roots`].
    pub async fn initialize_main_with_app_providers(
        host_home: impl AsRef<Path>,
        providers: Vec<Arc<dyn HostFingerprintProvider>>,
        store: &DidStore,
    ) -> Result<Self, DidSdkError> {
        Self::initialize_main_with_app_providers_and_trust_roots(
            host_home,
            providers,
            store,
            TrustRootSource::Compiled,
        )
        .await
    }

    /// Create a new Host with an App-injected fingerprint provider chain and trust-root source.
    ///
    /// `providers` is tried in the supplied order during first bootstrap only; an empty list or
    /// no valid provider fails closed. `trust_roots` has the same first-provisioning semantics
    /// as [`HostRuntime::initialize_main_with_store_and_trust_roots`]: an explicit `File` source
    /// never falls back to the compiled bundle. This entry point is always compiled and does not
    /// require the `test-host-provider` feature.
    pub async fn initialize_main_with_app_providers_and_trust_roots(
        host_home: impl AsRef<Path>,
        providers: Vec<Arc<dyn HostFingerprintProvider>>,
        store: &DidStore,
        trust_roots: TrustRootSource,
    ) -> Result<Self, DidSdkError> {
        let canonical_home = canonicalize_host_home(host_home.as_ref())?;
        validate_host_store_scope(&canonical_home, store)?;
        initialize_main_with_components_and_trust_roots(
            HostPaths::new(canonical_home),
            providers,
            store,
            trust_roots,
        )
        .await
    }

    /// Open an existing Host with the App-injected fingerprint provider chain.
    ///
    /// The existing HostState records one provider id; it must be present in `providers` and
    /// reproduce the same fingerprint. No platform default is consulted and no other provider
    /// is tried as a fallback. A missing, empty or unmatched provider list fails closed. This
    /// entry point is always compiled and does not require the `test-host-provider` feature.
    pub async fn open_main_with_app_providers(
        host_home: impl AsRef<Path>,
        providers: Vec<Arc<dyn HostFingerprintProvider>>,
        store: &DidStore,
    ) -> Result<Self, DidSdkError> {
        let canonical_home = canonicalize_host_home(host_home.as_ref())?;
        validate_host_store_scope(&canonical_home, store)?;
        open_main_with_components(HostPaths::new(canonical_home), providers, store).await
    }

    /// Initialize a Host with explicitly injected providers and the Host scope store.
    ///
    /// This test/development entry point is compiled only with the `test-host-provider` feature.
    /// Production Apps should use [`HostRuntime::initialize_main_with_app_providers`] instead.
    #[cfg(feature = "test-host-provider")]
    pub async fn initialize_main_with_providers(
        host_home: impl AsRef<Path>,
        providers: Vec<Arc<dyn HostFingerprintProvider>>,
        store: &DidStore,
    ) -> Result<Self, DidSdkError> {
        Self::initialize_main_with_app_providers(host_home, providers, store).await
    }

    /// Initialize a Host with explicitly injected providers and an explicit trust-root source.
    ///
    /// This test/development entry point is compiled only with the `test-host-provider` feature.
    /// Production Apps should use
    /// [`HostRuntime::initialize_main_with_app_providers_and_trust_roots`] instead.
    #[cfg(feature = "test-host-provider")]
    pub async fn initialize_main_with_providers_and_trust_roots(
        host_home: impl AsRef<Path>,
        providers: Vec<Arc<dyn HostFingerprintProvider>>,
        store: &DidStore,
        trust_roots: TrustRootSource,
    ) -> Result<Self, DidSdkError> {
        Self::initialize_main_with_app_providers_and_trust_roots(
            host_home,
            providers,
            store,
            trust_roots,
        )
        .await
    }

    /// Open a Host with explicitly injected providers and the Host scope store.
    ///
    /// This test/development entry point is compiled only with the `test-host-provider` feature.
    /// Production Apps should use [`HostRuntime::open_main_with_app_providers`] instead.
    #[cfg(feature = "test-host-provider")]
    pub async fn open_main_with_providers(
        host_home: impl AsRef<Path>,
        providers: Vec<Arc<dyn HostFingerprintProvider>>,
        store: &DidStore,
    ) -> Result<Self, DidSdkError> {
        Self::open_main_with_app_providers(host_home, providers, store).await
    }

    /// Stable Host identifier.
    #[must_use]
    pub fn host_id(&self) -> &str {
        &self.inner.host_id
    }

    /// Build a process-level signing context bound to this Host runtime.
    ///
    /// Libraries and product adapters should accept this context instead of constructing their own
    /// Host identity. The returned context can sign Host proofs but cannot replace the HostKey.
    #[must_use]
    pub fn context(&self) -> HostContext {
        HostContext::from_runtime(self.clone())
    }

    /// Canonical Host home bound to this runtime.
    #[must_use]
    pub fn host_home(&self) -> &Path {
        &self.inner.host_home
    }

    /// Whether this runtime owns HostSeed/host-home state.
    #[must_use]
    pub fn is_main(&self) -> bool {
        matches!(self.inner.mode, HostRuntimeMode::Main { .. })
    }

    /// Current HostKeyBinding.
    #[must_use]
    pub fn current_host_key_binding(&self) -> HostKeyBinding {
        self.inner
            .identity
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .host_key_binding
            .clone()
    }

    /// Current binding hash used as an authority HostBinding pin.
    #[must_use]
    pub fn current_binding_hash(&self) -> String {
        self.current_host_key_binding().binding_hash()
    }

    /// Read the current Host trust roots from the Host store document.
    ///
    /// The document is verified against this Host's HostKeyBinding chain, including a signature
    /// The first-provisioning file or compiled source is never consulted here. Only the Host main
    /// runtime has store access.
    pub async fn trust_roots(&self) -> Result<AnchorProofRoots, DidSdkError> {
        let documents = self.inner.documents.as_ref().ok_or_else(|| {
            DidSdkError::HostTrustRootsInvalid(
                "Host trust roots are only readable by the Host main runtime".into(),
            )
        })?;
        let binding = self
            .inner
            .identity
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .host_key_binding
            .clone();
        trust_roots::load_verified(documents, &self.inner.host_id, &binding).await
    }

    /// Replace the whole Host trust-root set, signed by the current HostID key.
    ///
    /// Only a Host main runtime may replace trust roots. The complete set is written as one
    /// encrypted document in one atomic `DocumentStore::put`; a failed write leaves the stored
    /// root set unchanged. An empty replacement is rejected.
    pub async fn replace_trust_roots(&self, roots: AnchorProofRoots) -> Result<(), DidSdkError> {
        let HostRuntimeMode::Main { .. } = &self.inner.mode else {
            return Err(DidSdkError::HostTrustRootsNotAllowed);
        };
        if roots.is_empty() {
            return Err(DidSdkError::HostTrustRootsInvalid(
                "replacement Host trust roots must not be empty".into(),
            ));
        }
        let documents = self.inner.documents.as_ref().ok_or_else(|| {
            DidSdkError::HostStateInvalid("Host runtime has no HostState document store".into())
        })?;
        let _guard = self.inner.write_lock.lock().await;
        let (binding, seed) = {
            let identity = self
                .inner
                .identity
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            (
                identity.host_key_binding.clone(),
                identity.current_key_seed.clone(),
            )
        };
        trust_roots::persist(documents, &self.inner.host_id, &binding, &seed, &roots).await
    }

    /// Build and self-sign the current HostKeyAgreement public-key binding.
    ///
    /// The X25519 child key is derived by HKDF-SHA-256 from the HostKey seed with the frozen
    /// `did-ddk/address-key-agreement/v1` domain; the binding commits to the current HostRef.
    pub fn host_key_agreement_binding(
        &self,
    ) -> Result<crate::host::key_agreement::HostKeyAgreementBinding, DidSdkError> {
        let (hkb_hash, seed) = {
            let identity = self
                .inner
                .identity
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            (
                identity.host_key_binding.binding_hash(),
                identity.current_key_seed.clone(),
            )
        };
        crate::host::key_agreement::sign_host_key_agreement_binding(
            &seed,
            &hkb_hash,
            now_unix()?,
            None,
        )
    }

    /// Open a HostLicense delivery envelope addressed to this Host's current HostRef.
    pub fn open_host_license_delivery(
        &self,
        envelope: &crate::host::key_agreement::HostLicenseDeliveryEnvelope,
    ) -> Result<Vec<u8>, DidSdkError> {
        let (host_id, hkb_hash, seed) = {
            let identity = self
                .inner
                .identity
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            (
                self.inner.host_id.clone(),
                identity.host_key_binding.binding_hash(),
                identity.current_key_seed.clone(),
            )
        };
        let secret = crate::host::key_agreement::host_key_agreement_secret(&seed)?;
        crate::host::key_agreement::open_host_license_delivery(
            &secret, &host_id, &hkb_hash, envelope,
        )
    }

    /// Sign a payload with the current HostID key.
    ///
    /// This is the primitive used by Host execution proofs. The caller is responsible for
    /// constructing a domain-separated payload that binds the action or credential.
    pub(crate) fn sign_current(&self, payload: &[u8]) -> Result<Vec<u8>, DidSdkError> {
        let seed = self
            .inner
            .identity
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .current_key_seed
            .clone();
        Ok(crate::crypto::ed25519::sign_with_seed(&seed, payload))
    }

    /// Create a Host execution proof for a purpose and exact payload.
    ///
    /// The proof binds the HostID, HostKeyBinding hash and payload. The caller/profile must
    /// still check freshness and Host currentness rules.
    pub(crate) fn sign_execution(
        &self,
        purpose: &str,
        payload: &[u8],
    ) -> Result<HostExecutionProof, DidSdkError> {
        let (binding, seed) = {
            let identity = self
                .inner
                .identity
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            (
                identity.host_key_binding.clone(),
                identity.current_key_seed.clone(),
            )
        };
        sign_host_execution_proof(&binding, &seed, purpose, payload)
    }

    /// Issue a child session containing the current HostID signing capability.
    ///
    /// The child process must construct a [`HostRuntime`] from this session before the parent
    /// exits. Session transport is part of the host process boundary and must be protected by the
    /// host supervisor; the session payload contains a HostKey private seed, never HostSeed.
    pub fn issue_child_session(&self) -> Result<HostChildSession, DidSdkError> {
        let (binding, seed) = {
            let identity = self
                .inner
                .identity
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            (
                identity.host_key_binding.clone(),
                identity.current_key_seed.clone(),
            )
        };
        let paths = HostPaths::new(self.inner.host_home.clone());
        ensure_sessions_dir(&paths)?;
        let lease_path = new_session_lease_path(&paths)?;
        Ok(HostChildSession {
            host_home: self.inner.host_home.clone(),
            host_root_hash: self.inner.host_root_hash,
            host_key_binding: binding,
            host_key_seed: seed,
            lease_path,
        })
    }

    /// Construct a child runtime from a parent-issued session.
    ///
    /// The child runtime acquires its session lease but never obtains HostSeed or host-home
    /// state. It can sign with the inherited HostID key and cannot replace the HostKey.
    pub fn from_child_session(session: HostChildSession) -> Result<Self, DidSdkError> {
        let canonical_home = canonicalize_host_home(&session.host_home)?;
        validate_child_lease_path(&canonical_home, &session.lease_path)?;

        let binding = session.host_key_binding.clone();
        binding.verify_self().map_err(|error| {
            DidSdkError::HostChildSessionInvalid(format!("HostKeyBinding invalid: {error}"))
        })?;
        if binding.host_id != session.host_key_binding.host_id {
            return Err(DidSdkError::HostChildSessionInvalid(
                "child session HostID mismatch".into(),
            ));
        }
        if host_id_from_key_seed(&session.host_key_seed) != binding.host_id {
            return Err(DidSdkError::HostChildSessionInvalid(
                "child session signing seed does not match HostID".into(),
            ));
        }
        let session_lease = fsutil::try_acquire_lock(&session.lease_path, LockMode::Exclusive)
            .map_err(|error| {
                DidSdkError::HostChildSessionInvalid(format!(
                    "acquire child session lease: {error}"
                ))
            })?
            .ok_or_else(|| {
                DidSdkError::HostHomeInUse("Host child session lease is already active".into())
            })?;
        let host_id = binding.host_id.clone();
        let inner = HostRuntimeInner {
            host_id,
            host_home: canonical_home,
            host_root_hash: session.host_root_hash,
            host_instance_id: None,
            documents: None,
            mode: HostRuntimeMode::Child {
                _session_lease: session_lease,
            },
            identity: StdRwLock::new(RuntimeIdentity {
                host_key_binding: binding,
                current_key_seed: session.host_key_seed,
            }),
            write_lock: AsyncMutex::new(()),
        };
        Ok(Self {
            inner: Arc::new(inner),
        })
    }
}

/// Child-process Host session material.
///
/// It carries the current HostKeyBinding, a derived HostKey seed and a session lease path.
/// It never carries HostSeed. The payload must be transferred only inside the Host process tree
/// over a protected channel.
pub struct HostChildSession {
    host_home: PathBuf,
    host_root_hash: [u8; 32],
    host_key_binding: HostKeyBinding,
    host_key_seed: HostKeySeed,
    lease_path: PathBuf,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HostChildSessionWire {
    version: u8,
    host_id: String,
    host_home: String,
    host_root_hash: String,
    host_key_binding: HostKeyBinding,
    host_key_seed: String,
    lease_path: String,
}

impl HostChildSession {
    /// HostID inherited by the child.
    #[must_use]
    pub fn host_id(&self) -> &str {
        &self.host_key_binding.host_id
    }

    /// Current HostKeyBinding inherited by the child.
    #[must_use]
    pub fn host_key_binding(&self) -> &HostKeyBinding {
        &self.host_key_binding
    }

    /// Serialize the child session for a protected parent-to-child channel.
    pub fn to_bytes(&self) -> Result<Vec<u8>, DidSdkError> {
        let host_home = self
            .host_home
            .to_str()
            .ok_or_else(|| DidSdkError::HostChildSessionInvalid("host home is not UTF-8".into()))?
            .to_string();
        let lease_path = self
            .lease_path
            .to_str()
            .ok_or_else(|| DidSdkError::HostChildSessionInvalid("lease path is not UTF-8".into()))?
            .to_string();
        serde_json::to_vec(&HostChildSessionWire {
            version: HOST_CHILD_SESSION_VERSION,
            host_id: self.host_key_binding.host_id.clone(),
            host_home,
            host_root_hash: hex::encode(self.host_root_hash),
            host_key_binding: self.host_key_binding.clone(),
            host_key_seed: hex::encode(*self.host_key_seed),
            lease_path,
        })
        .map_err(|error| {
            DidSdkError::HostChildSessionInvalid(format!("serialize child session: {error}"))
        })
    }

    /// Deserialize a child session from a protected parent-to-child channel.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, DidSdkError> {
        let wire: HostChildSessionWire = serde_json::from_slice(bytes).map_err(|error| {
            DidSdkError::HostChildSessionInvalid(format!("parse child session: {error}"))
        })?;
        if wire.version != HOST_CHILD_SESSION_VERSION {
            return Err(DidSdkError::HostChildSessionInvalid(format!(
                "unsupported child session version: {}",
                wire.version
            )));
        }
        let root_bytes = hex::decode(&wire.host_root_hash).map_err(|_| {
            DidSdkError::HostChildSessionInvalid("host_root_hash must be hex".into())
        })?;
        if root_bytes.len() != 32 {
            return Err(DidSdkError::HostChildSessionInvalid(
                "host_root_hash must be 32 bytes".into(),
            ));
        }
        let mut host_root_hash = [0u8; 32];
        host_root_hash.copy_from_slice(&root_bytes);
        let seed_bytes = hex::decode(&wire.host_key_seed).map_err(|_| {
            DidSdkError::HostChildSessionInvalid("host_key_seed must be hex".into())
        })?;
        if seed_bytes.len() != 32 {
            return Err(DidSdkError::HostChildSessionInvalid(
                "host_key_seed must be 32 bytes".into(),
            ));
        }
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(&seed_bytes);
        if wire.host_key_binding.host_id != wire.host_id {
            return Err(DidSdkError::HostChildSessionInvalid(
                "child session host_id mismatch".into(),
            ));
        }
        Ok(Self {
            host_home: PathBuf::from(wire.host_home),
            host_root_hash,
            host_key_binding: wire.host_key_binding,
            host_key_seed: seed,
            lease_path: PathBuf::from(wire.lease_path),
        })
    }
}

/// Internal component-injected initializer used by the Host core tests and trusted adapters.
#[cfg(test)]
pub(crate) async fn initialize_main_with_components(
    paths: HostPaths,
    providers: Vec<Arc<dyn HostFingerprintProvider>>,
    store: &DidStore,
) -> Result<HostRuntime, DidSdkError> {
    initialize_main_with_components_and_trust_roots(
        paths,
        providers,
        store,
        TrustRootSource::Compiled,
    )
    .await
}

/// Internal component-injected initializer with an explicit first-provisioning root source.
pub(crate) async fn initialize_main_with_components_and_trust_roots(
    paths: HostPaths,
    providers: Vec<Arc<dyn HostFingerprintProvider>>,
    store: &DidStore,
    source: TrustRootSource,
) -> Result<HostRuntime, DidSdkError> {
    ensure_runtime_dir(&paths)?;
    let home_lock = acquire_home_lock(&paths)?;
    ensure_no_active_child_sessions(&paths)?;

    if load_host_state(store.documents()).await?.is_some() {
        return Err(DidSdkError::HostStateInvalid(
            "Host state already exists; use open, not initialize".into(),
        ));
    }
    if load_host_seed(store.keys()).await?.is_some() {
        return Err(DidSdkError::HostStateInvalid(
            "HostSeed exists without Host state; explicit rebuild is required".into(),
        ));
    }
    // First provisioning only: validate the explicit File or the compiled bundle before any
    // HostState/HostSeed write. An explicit File failure never falls back to Compiled.
    let trust_roots = source.load().await?;

    let selected = select_initial_fingerprint(&providers, &paths.home)?;
    let fingerprint = selected.fingerprint;
    let host_instance_id = selected.host_instance_id;
    let host_seed = generate_host_seed()?;
    let host_home = path_to_utf8(&paths.home, "host home")?;
    let host_root_hash = derive_host_root_hash(&host_home, &fingerprint)?;
    let did_seed = derive_host_key_seed(&host_seed, &host_root_hash)?;
    let host_id = host_id_from_key_seed(&did_seed);
    let issued_at = now_unix()?;
    let mut binding = HostKeyBinding {
        profile: HOST_KEY_BINDING_PROFILE.into(),
        host_id: host_id.clone(),
        issued_at,
        valid_from: Some(issued_at),
        valid_until: None,
        host_root_scheme: HOST_ROOT_SCHEME,
        host_fingerprint_provider: fingerprint.provider_id,
        signature: Vec::new(),
    };
    binding.signature = sign_host_key_binding(&binding, &did_seed);
    binding.verify_self()?;
    let state = HostState {
        schema: HOST_STATE_SCHEMA.into(),
        host_id: host_id.clone(),
        host_root_scheme: HOST_ROOT_SCHEME,
        host_key_binding: binding.clone(),
        host_instance_id: host_instance_id.clone(),
    };
    // Store the HostSeed first, then the trust-roots document, and persist HostState last as the
    // initialization commit marker. A failure leaves no HostState behind.
    store_host_seed(store.keys(), &host_seed).await?;
    if let Err(error) = trust_roots::persist(
        store.documents(),
        &host_id,
        &binding,
        &did_seed,
        &trust_roots,
    )
    .await
    {
        let _ = store
            .documents()
            .delete(&trust_roots::host_trust_roots_key())
            .await;
        let _ = store.keys().delete_secret(&host_seed_key_id()).await;
        return Err(error);
    }
    if let Err(error) = persist_state(store.documents(), &state).await {
        let _ = store
            .documents()
            .delete(&trust_roots::host_trust_roots_key())
            .await;
        let _ = store.keys().delete_secret(&host_seed_key_id()).await;
        return Err(error);
    }

    let inner = HostRuntimeInner {
        host_id,
        host_home: paths.home,
        host_root_hash,
        host_instance_id,
        documents: Some(store.documents().clone()),
        mode: HostRuntimeMode::Main {
            host_seed,
            _home_lock: home_lock,
        },
        identity: StdRwLock::new(RuntimeIdentity {
            host_key_binding: binding,
            current_key_seed: did_seed,
        }),
        write_lock: AsyncMutex::new(()),
    };
    Ok(HostRuntime {
        inner: Arc::new(inner),
    })
}

/// Internal component-injected opener used by the Host core tests and trusted adapters.
pub(crate) async fn open_main_with_components(
    paths: HostPaths,
    providers: Vec<Arc<dyn HostFingerprintProvider>>,
    store: &DidStore,
) -> Result<HostRuntime, DidSdkError> {
    ensure_runtime_dir(&paths)?;
    let home_lock = acquire_home_lock(&paths)?;
    ensure_no_active_child_sessions(&paths)?;

    let state = load_host_state(store.documents()).await?.ok_or_else(|| {
        DidSdkError::HostStateInvalid(
            "Host state is missing; Host initialization requires explicit bootstrap".into(),
        )
    })?;
    validate_host_state_shape(&state)?;
    state.host_key_binding.verify_self()?;
    let current = state.host_key_binding.clone();
    // A Host is not fully initialized without its single trust-roots document.
    trust_roots::load_verified(store.documents(), &state.host_id, &current).await?;

    let provider = providers
        .iter()
        .find(|provider| provider.provider_id() == current.host_fingerprint_provider)
        .ok_or_else(|| {
            DidSdkError::HostFingerprintUnavailable(format!(
                "recorded provider {} is not available",
                current.host_fingerprint_provider
            ))
        })?;
    if provider.requires_host_instance_id() {
        if state.host_instance_id.is_none() {
            return Err(DidSdkError::HostStateInvalid(
                "container Host state is missing host_instance_id".into(),
            ));
        }
    } else if state.host_instance_id.is_some() {
        return Err(DidSdkError::HostStateInvalid(
            "Host state has host_instance_id but the recorded provider does not use one".into(),
        ));
    }

    let host_seed = load_host_seed(store.keys()).await?.ok_or_else(|| {
        DidSdkError::HostSeedUnavailable(
            "HostSeed is missing; Host identity cannot be reopened".into(),
        )
    })?;
    let fingerprint = resolve_selected_fingerprint(
        &current.host_fingerprint_provider,
        &providers,
        &paths.home,
        state.host_instance_id.as_deref(),
    )?;
    let host_home = path_to_utf8(&paths.home, "host home")?;
    let host_root_hash = derive_host_root_hash(&host_home, &fingerprint)?;
    let current_key_seed = derive_host_key_seed(&host_seed, &host_root_hash)?;
    if host_id_from_key_seed(&current_key_seed) != state.host_id {
        return Err(DidSdkError::HostStateInvalid(
            "HostKeyBinding HostID does not derive from HostSeed".into(),
        ));
    }

    let inner = HostRuntimeInner {
        host_id: state.host_id,
        host_home: paths.home,
        host_root_hash,
        host_instance_id: state.host_instance_id,
        documents: Some(store.documents().clone()),
        mode: HostRuntimeMode::Main {
            host_seed,
            _home_lock: home_lock,
        },
        identity: StdRwLock::new(RuntimeIdentity {
            host_key_binding: current,
            current_key_seed,
        }),
        write_lock: AsyncMutex::new(()),
    };
    Ok(HostRuntime {
        inner: Arc::new(inner),
    })
}

fn validate_host_state_shape(state: &HostState) -> Result<(), DidSdkError> {
    if state.schema != HOST_STATE_SCHEMA {
        return Err(DidSdkError::HostStateInvalid(format!(
            "unsupported Host state schema: {}",
            state.schema
        )));
    }
    if state.host_root_scheme != HOST_ROOT_SCHEME {
        return Err(DidSdkError::HostStateInvalid(format!(
            "unsupported Host state root scheme: {}",
            state.host_root_scheme
        )));
    }
    super::identity::validate_host_id_shape(&state.host_id)
        .map_err(|error| DidSdkError::HostStateInvalid(error.to_string()))?;
    if state.host_key_binding.host_id != state.host_id {
        return Err(DidSdkError::HostStateInvalid(
            "Host state host_id does not match HostKeyBinding".into(),
        ));
    }
    if let Some(host_instance_id) = &state.host_instance_id {
        if !is_valid_host_instance_id(host_instance_id) {
            return Err(DidSdkError::HostStateInvalid(
                "Host state host_instance_id must be 64 lowercase hex characters".into(),
            ));
        }
    }
    Ok(())
}

/// Whether a Host is initialized for this host home and Host scope store.
///
/// This checks for the HostState document only and never creates a Host. Missing HostState is
/// `false`; store/scope failures are errors.
pub async fn host_initialized(
    host_home: impl AsRef<Path>,
    store: &DidStore,
) -> Result<bool, DidSdkError> {
    let canonical_home = canonicalize_host_home(host_home.as_ref())?;
    validate_host_store_scope(&canonical_home, store)?;
    store
        .documents()
        .read(&host_state_key())
        .await
        .map(|document| document.is_some())
        .map_err(|error| {
            DidSdkError::HostStateInvalid(format!("read Host state document: {error}"))
        })
}

/// Read and verify the Host trust-roots document for a Host home and Host scope store.
///
/// This read-only helper performs the HostState schema, HostKeyBinding chain and trust-roots
/// signature checks without acquiring the Host home lock. It never consults a File or Compiled
/// first-provisioning source. The result can be used to construct an `AnchorProofRoots` input for
/// Anchor verification.
pub async fn host_trust_roots(
    host_home: impl AsRef<Path>,
    store: &DidStore,
) -> Result<AnchorProofRoots, DidSdkError> {
    let canonical_home = canonicalize_host_home(host_home.as_ref())?;
    validate_host_store_scope(&canonical_home, store)?;
    let state = load_host_state(store.documents()).await?.ok_or_else(|| {
        DidSdkError::HostStateInvalid(
            "Host state is missing; Host initialization requires explicit bootstrap".into(),
        )
    })?;
    validate_host_state_shape(&state)?;
    state.host_key_binding.verify_self()?;
    trust_roots::load_verified(store.documents(), &state.host_id, &state.host_key_binding).await
}

/// A read-only snapshot of the current Host identity for a Host home and Host scope store.
///
/// This is safe while another process owns the Host main lock: it validates the Host state and
/// HostKeyBinding chain without opening the home or mutating state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostStateIdentity {
    /// HostID in `did:key:` form.
    pub host_id: String,
    /// Canonical Host home.
    pub host_home: String,
    /// Current HostKeyBinding hash.
    pub host_key_binding_hash: String,
}

/// Read and validate the current Host identity without acquiring the Host main lock.
pub async fn host_current_identity(
    host_home: impl AsRef<Path>,
    store: &DidStore,
) -> Result<HostStateIdentity, DidSdkError> {
    let canonical_home = canonicalize_host_home(host_home.as_ref())?;
    validate_host_store_scope(&canonical_home, store)?;
    let state = load_host_state(store.documents()).await?.ok_or_else(|| {
        DidSdkError::HostStateInvalid(
            "Host state is missing; Host initialization requires explicit bootstrap".into(),
        )
    })?;
    validate_host_state_shape(&state)?;
    state.host_key_binding.verify_self()?;
    Ok(HostStateIdentity {
        host_key_binding_hash: state.host_key_binding.binding_hash(),
        host_id: state.host_id,
        host_home: canonical_home.to_string_lossy().into_owned(),
    })
}

fn validate_host_store_scope(host_home: &Path, store: &DidStore) -> Result<(), DidSdkError> {
    let expected = StoreScope::for_host_home(host_home)?;
    match store.scope() {
        Some(scope) if scope == &expected => Ok(()),
        Some(scope) => Err(DidSdkError::HostStateInvalid(format!(
            "DidStore scope {} is not the Host scope {} recomputed from {}",
            scope.as_str(),
            expected.as_str(),
            host_home.display()
        ))),
        None => Err(DidSdkError::HostStateInvalid(
            "Host DidStore has no owner scope; open it with StoreScope::for_host_home".into(),
        )),
    }
}

fn host_state_key() -> DocumentKey {
    DocumentKey::new(HOST_STATE_DOCUMENT_KIND, HOST_STATE_DOCUMENT_ID)
}

async fn load_host_state(
    documents: &Arc<dyn DocumentStore>,
) -> Result<Option<HostState>, DidSdkError> {
    let key = host_state_key();
    let stored = documents.read(&key).await.map_err(|error| {
        DidSdkError::HostStateInvalid(format!("read Host state document: {error}"))
    })?;
    let Some(stored) = stored else {
        return Ok(None);
    };
    if stored.key != key {
        return Err(DidSdkError::HostStateInvalid(
            "Host state document key does not match its address".into(),
        ));
    }
    let state: HostState = serde_json::from_slice(&stored.payload)
        .map_err(|error| DidSdkError::HostStateInvalid(format!("parse Host state: {error}")))?;
    Ok(Some(state))
}

async fn persist_state(
    documents: &Arc<dyn DocumentStore>,
    state: &HostState,
) -> Result<(), DidSdkError> {
    let bytes = serde_json::to_vec(state)
        .map_err(|error| DidSdkError::HostStateInvalid(format!("serialize Host state: {error}")))?;
    documents
        .put(&host_state_key(), &bytes)
        .await
        .map_err(|error| {
            DidSdkError::BackendUnavailable(format!("write Host state document: {error}"))
        })
}

fn host_seed_key_id() -> KeyId {
    KeyId::new(KeyNamespace::HostRoot, HOST_SEED_KEY_ID)
}

async fn load_host_seed(keys: &Arc<dyn KeyVault>) -> Result<Option<HostSeed>, DidSdkError> {
    match keys.load_secret(&host_seed_key_id()).await {
        Ok(bytes) => {
            if bytes.len() != HOST_SEED_LEN {
                return Err(DidSdkError::HostSeedUnavailable(format!(
                    "HostSeed secret must be {HOST_SEED_LEN} bytes, got {}",
                    bytes.len()
                )));
            }
            let mut seed = Zeroizing::new([0u8; HOST_SEED_LEN]);
            seed.copy_from_slice(&bytes[..]);
            Ok(Some(seed))
        }
        Err(KeyVaultError::KeyNotFound(_)) => Ok(None),
        Err(error) => Err(DidSdkError::HostSeedUnavailable(format!(
            "load HostSeed from KeyVault: {error}"
        ))),
    }
}

async fn store_host_seed(
    keys: &Arc<dyn KeyVault>,
    host_seed: &HostSeed,
) -> Result<(), DidSdkError> {
    keys.store_secret(&host_seed_key_id(), &host_seed[..])
        .await
        .map_err(|error| {
            DidSdkError::HostSeedUnavailable(format!("store HostSeed in KeyVault: {error}"))
        })
}

fn acquire_home_lock(paths: &HostPaths) -> Result<FileLock, DidSdkError> {
    fsutil::try_acquire_lock(&paths.home_lock, LockMode::Exclusive)
        .map_err(|error| {
            DidSdkError::BackendUnavailable(format!(
                "acquire Host home lock {}: {error}",
                paths.home_lock.display()
            ))
        })?
        .ok_or_else(|| DidSdkError::HostHomeInUse("another Host main owns this home".into()))
}

fn ensure_no_active_child_sessions(paths: &HostPaths) -> Result<(), DidSdkError> {
    if !paths.sessions_dir.exists() {
        return Ok(());
    }
    let mut stale = Vec::new();
    for entry in std::fs::read_dir(&paths.sessions_dir).map_err(|error| {
        DidSdkError::BackendUnavailable(format!("read Host sessions directory: {error}"))
    })? {
        let entry = entry.map_err(|error| {
            DidSdkError::BackendUnavailable(format!("read Host session entry: {error}"))
        })?;
        let file_type = entry.file_type().map_err(|error| {
            DidSdkError::BackendUnavailable(format!("inspect Host session entry: {error}"))
        })?;
        if !file_type.is_file() {
            continue;
        }
        let path = entry.path();
        if path.extension().and_then(|extension| extension.to_str()) != Some("lock") {
            continue;
        }
        match fsutil::try_acquire_lock(&path, LockMode::Exclusive).map_err(|error| {
            DidSdkError::BackendUnavailable(format!(
                "inspect Host session lease {}: {error}",
                path.display()
            ))
        })? {
            Some(lock) => {
                drop(lock);
                stale.push(path);
            }
            None => {
                return Err(DidSdkError::HostHomeInUse(
                    "an active Host child session is still using this home".into(),
                ));
            }
        }
    }
    for path in stale {
        match std::fs::remove_file(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(DidSdkError::BackendUnavailable(format!(
                    "remove stale Host session lease {}: {error}",
                    path.display()
                )));
            }
        }
    }
    Ok(())
}

fn ensure_runtime_dir(paths: &HostPaths) -> Result<(), DidSdkError> {
    std::fs::create_dir_all(&paths.runtime_dir).map_err(|error| {
        DidSdkError::BackendUnavailable(format!(
            "create Host state directory {}: {error}",
            paths.runtime_dir.display()
        ))
    })?;
    set_private_directory_permissions(&paths.runtime_dir)?;
    Ok(())
}

fn ensure_sessions_dir(paths: &HostPaths) -> Result<(), DidSdkError> {
    std::fs::create_dir_all(&paths.sessions_dir).map_err(|error| {
        DidSdkError::BackendUnavailable(format!(
            "create Host sessions directory {}: {error}",
            paths.sessions_dir.display()
        ))
    })?;
    set_private_directory_permissions(&paths.sessions_dir)?;
    Ok(())
}

fn set_private_directory_permissions(path: &Path) -> Result<(), DidSdkError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).map_err(
            |error| {
                DidSdkError::BackendUnavailable(format!(
                    "set Host directory permissions {}: {error}",
                    path.display()
                ))
            },
        )?;
    }
    let _ = path;
    Ok(())
}

fn new_session_lease_path(paths: &HostPaths) -> Result<PathBuf, DidSdkError> {
    let mut id = [0u8; 16];
    getrandom::fill(&mut id).map_err(|error| {
        DidSdkError::BackendUnavailable(format!(
            "CSPRNG failed while creating Host session: {error}"
        ))
    })?;
    Ok(paths
        .sessions_dir
        .join(format!("session-{}.lock", hex::encode(id))))
}

fn validate_child_lease_path(host_home: &Path, lease_path: &Path) -> Result<(), DidSdkError> {
    let expected_sessions_dir = host_home.join(HOST_STATE_DIR).join(HOST_SESSIONS_DIR);
    if lease_path.parent() != Some(expected_sessions_dir.as_path()) {
        return Err(DidSdkError::HostChildSessionInvalid(
            "child session lease path is outside the Host sessions directory".into(),
        ));
    }
    let name = lease_path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| {
            DidSdkError::HostChildSessionInvalid("child session lease name is invalid".into())
        })?;
    if !name.starts_with("session-") || !name.ends_with(".lock") {
        return Err(DidSdkError::HostChildSessionInvalid(
            "child session lease name is invalid".into(),
        ));
    }
    Ok(())
}

fn canonicalize_host_home(path: &Path) -> Result<PathBuf, DidSdkError> {
    let canonical = std::fs::canonicalize(path).map_err(|error| {
        DidSdkError::BackendUnavailable(format!(
            "canonicalize host home {}: {error}",
            path.display()
        ))
    })?;
    if !canonical.is_dir() {
        return Err(DidSdkError::HostStateInvalid(format!(
            "host home {} is not a directory",
            canonical.display()
        )));
    }
    Ok(canonical)
}

fn path_to_utf8(path: &Path, field: &str) -> Result<String, DidSdkError> {
    path.to_str()
        .map(str::to_string)
        .ok_or_else(|| DidSdkError::HostStateInvalid(format!("{field} is not valid UTF-8")))
}

fn now_unix() -> Result<u64, DidSdkError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|error| DidSdkError::BackendUnavailable(format!("system clock error: {error}")))
}

#[allow(dead_code)]
fn decode_nonce(value: &str) -> Result<[u8; 32], DidSdkError> {
    let bytes = hex::decode(value)
        .map_err(|_| DidSdkError::HostStateInvalid("HostKeyBinding key_nonce is not hex".into()))?;
    if bytes.len() != 32 {
        return Err(DidSdkError::HostStateInvalid(
            "HostKeyBinding key_nonce must be 32 bytes".into(),
        ));
    }
    let mut nonce = [0u8; 32];
    nonce.copy_from_slice(&bytes);
    Ok(nonce)
}

#[cfg(test)]
pub(crate) mod test_support {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::*;
    use crate::host::fingerprint::HostFingerprintProvider;
    use crate::store::StoreConfig;
    use secrecy::SecretString;

    struct FixedProvider;

    impl HostFingerprintProvider for FixedProvider {
        fn provider_id(&self) -> &str {
            "test.provider"
        }

        fn read(&self) -> Result<String, DidSdkError> {
            Ok("test-fingerprint".into())
        }
    }

    pub(crate) async fn initialize_test_main() -> (HostRuntime, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        std::fs::create_dir_all(&home).unwrap();
        let password = SecretString::from("test-host-password".to_string());
        let config = StoreConfig {
            root: dir.path().join("store"),
            scope: StoreScope::for_host_home(&home).unwrap(),
        };
        let store = DidStore::open_file_with_ports(
            &config,
            &password,
            Some(Arc::new(crate::keyvault_core::MemoryKeystore::new())),
            None,
        )
        .unwrap();
        let runtime = initialize_main_with_components(
            HostPaths::new(std::fs::canonicalize(&home).unwrap()),
            vec![Arc::new(FixedProvider)],
            &store,
        )
        .await
        .unwrap();
        (runtime, dir)
    }
}

#[cfg(test)]
mod v8_lifecycle_tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::*;
    use crate::anchor_verifier::AnchorProofRoots;

    #[tokio::test]
    async fn host_id_is_the_did_key_and_binding_is_single_v2() {
        let (runtime, _dir) = test_support::initialize_test_main().await;
        let host_id = runtime.host_id().to_string();
        assert!(host_id.starts_with("did:key:z6Mk"));
        let binding = runtime.current_host_key_binding();
        assert_eq!(binding.host_id, host_id);
        assert_eq!(binding.profile, HOST_KEY_BINDING_PROFILE);
        binding.verify_self().expect("self-signed v2 binding");
        assert!(binding.signing_input().starts_with(b"HostKeyBinding-v2\n"));
        let json = serde_json::to_value(&binding).unwrap();
        assert!(json.get("generation").is_none());
        assert!(json.get("host_did").is_none());
        assert!(json.get("previous_binding_id").is_none());

        let proof = runtime
            .sign_execution("test.v8", b"payload")
            .expect("sign execution proof");
        assert_eq!(proof.host_id, host_id);
        assert_eq!(proof.host_key_binding_hash, binding.binding_hash());
        proof
            .verify_payload(b"payload")
            .expect("proof payload verifies");
        let proof_json = serde_json::to_value(&proof).unwrap();
        assert!(proof_json.get("generation").is_none());
        assert!(proof_json.get("host_did").is_none());
    }

    #[tokio::test]
    async fn hostkey_replacement_changes_hostid_and_old_binding_does_not_match() {
        let (first, _a) = test_support::initialize_test_main().await;
        let (second, _b) = test_support::initialize_test_main().await;
        assert_ne!(first.host_id(), second.host_id());
        assert_ne!(
            first.current_host_key_binding().binding_hash(),
            second.current_host_key_binding().binding_hash()
        );
        let old_proof = first
            .sign_execution("test.v8", b"payload")
            .expect("old proof");
        assert_eq!(old_proof.host_id, first.host_id());
        assert_ne!(old_proof.host_id, second.host_id());
        assert!(old_proof.verify_payload(b"payload").is_ok());
        assert!(
            second
                .context()
                .sign_initial_host_identity_anchor(Vec::new())
                .is_err()
        );
    }

    #[tokio::test]
    async fn trust_roots_can_be_replaced_by_the_host_key() {
        let (runtime, _dir) = test_support::initialize_test_main().await;
        let before = runtime.trust_roots().await.expect("initial roots");
        assert!(!before.is_empty());
        let replacement = AnchorProofRoots::from_dids([host_id_from_key_seed(&[0x77; 32])])
            .expect("valid replacement root");
        runtime
            .replace_trust_roots(replacement.clone())
            .await
            .expect("replace trust roots");
        assert_eq!(runtime.trust_roots().await.expect("new roots"), replacement);
        assert_ne!(runtime.trust_roots().await.expect("new roots"), before);
    }
}

#[cfg(test)]
mod app_provider_entrypoint_tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::*;
    use crate::keyvault_core::MemoryKeystore;
    use crate::store::StoreConfig;
    use secrecy::SecretString;

    struct AppProvider {
        id: &'static str,
        value: &'static str,
    }

    impl HostFingerprintProvider for AppProvider {
        fn provider_id(&self) -> &str {
            self.id
        }

        fn read(&self) -> Result<String, DidSdkError> {
            Ok(self.value.into())
        }
    }

    struct FailingProvider;

    impl HostFingerprintProvider for FailingProvider {
        fn provider_id(&self) -> &str {
            "app.failing-provider"
        }

        fn read(&self) -> Result<String, DidSdkError> {
            Err(DidSdkError::HostFingerprintUnavailable(
                "provider unavailable".into(),
            ))
        }
    }

    fn setup() -> (tempfile::TempDir, PathBuf, DidStore) {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        std::fs::create_dir_all(&home).unwrap();
        let password = SecretString::from("test-host-password".to_string());
        let config = StoreConfig {
            root: dir.path().join("store"),
            scope: StoreScope::for_host_home(&home).unwrap(),
        };
        let store = DidStore::open_file_with_ports(
            &config,
            &password,
            Some(Arc::new(MemoryKeystore::new())),
            None,
        )
        .unwrap();
        (dir, home, store)
    }

    fn app_providers() -> Vec<Arc<dyn HostFingerprintProvider>> {
        vec![
            Arc::new(FailingProvider),
            Arc::new(AppProvider {
                id: "app.android.host-fingerprint",
                value: "app-injected-fingerprint",
            }),
        ]
    }

    #[tokio::test]
    async fn app_injected_providers_initialize_and_reopen_without_test_feature() {
        let (_dir, home, store) = setup();
        let providers = app_providers();
        let runtime =
            HostRuntime::initialize_main_with_app_providers(&home, providers.clone(), &store)
                .await
                .expect("App provider initializes the Host");
        assert!(runtime.is_main());
        assert_eq!(
            runtime.current_host_key_binding().host_fingerprint_provider,
            "app.android.host-fingerprint"
        );
        let host_id = runtime.host_id().to_string();
        let binding_hash = runtime.current_binding_hash();
        drop(runtime);

        let reopened = HostRuntime::open_main_with_app_providers(&home, providers, &store)
            .await
            .expect("App provider reopens the Host");
        assert_eq!(reopened.host_id(), host_id);
        assert_eq!(reopened.current_binding_hash(), binding_hash);
    }

    #[tokio::test]
    async fn app_injected_providers_accept_an_explicit_first_provisioning_root_file() {
        let (dir, home, store) = setup();
        let root = host_id_from_key_seed(&[0x41; 32]);
        let roots_file = dir.path().join("host-trust-roots.json");
        std::fs::write(
            &roots_file,
            serde_json::to_vec(&[root.clone()]).expect("serialize roots"),
        )
        .expect("write roots file");
        let providers = app_providers();
        let runtime = HostRuntime::initialize_main_with_app_providers_and_trust_roots(
            &home,
            providers.clone(),
            &store,
            TrustRootSource::File(roots_file.clone()),
        )
        .await
        .expect("App provider with explicit roots initializes the Host");
        assert!(runtime.trust_roots().await.unwrap().contains(&root));
        drop(runtime);

        std::fs::remove_file(&roots_file).unwrap();
        let reopened = HostRuntime::open_main_with_app_providers(&home, providers, &store)
            .await
            .expect("roots document is read from the Host store on open");
        assert!(reopened.trust_roots().await.unwrap().contains(&root));
    }

    #[tokio::test]
    async fn app_injected_providers_fail_closed_when_none_are_supplied() {
        let (_dir, home, store) = setup();
        let empty: Vec<Arc<dyn HostFingerprintProvider>> = Vec::new();
        let error = HostRuntime::initialize_main_with_app_providers(&home, empty.clone(), &store)
            .await
            .expect_err("an empty provider list fails closed");
        assert!(matches!(error, DidSdkError::HostFingerprintUnavailable(_)));
        assert!(!host_initialized(&home, &store).await.unwrap());

        let providers = app_providers();
        let runtime = HostRuntime::initialize_main_with_app_providers(&home, providers, &store)
            .await
            .expect("App provider initializes the Host");
        let host_id = runtime.host_id().to_string();
        drop(runtime);

        let error = HostRuntime::open_main_with_app_providers(&home, empty, &store)
            .await
            .expect_err("opening without the recorded provider fails closed");
        assert!(matches!(error, DidSdkError::HostFingerprintUnavailable(_)));

        let reopened = HostRuntime::open_main_with_app_providers(&home, app_providers(), &store)
            .await
            .expect("recorded App provider reopens the Host");
        assert_eq!(reopened.host_id(), host_id);
    }

    #[tokio::test]
    async fn app_injected_providers_fail_closed_when_every_provider_fails() {
        let (_dir, home, store) = setup();
        let providers: Vec<Arc<dyn HostFingerprintProvider>> = vec![Arc::new(FailingProvider)];
        let error = HostRuntime::initialize_main_with_app_providers(&home, providers, &store)
            .await
            .expect_err("no valid fingerprint fails closed");
        assert!(matches!(error, DidSdkError::HostFingerprintUnavailable(_)));
        assert!(!host_initialized(&home, &store).await.unwrap());
    }
}
