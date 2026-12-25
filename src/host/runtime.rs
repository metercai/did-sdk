//! Host runtime: host-home ownership, HostSeed/HostID state, and HostDID lifecycle.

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
    HOST_ROOT_SCHEME, HOST_SEED_LEN, HostDidSeed, HostSeed, derive_host_did_seed, derive_host_id,
    derive_host_root_hash, generate_host_seed, generate_key_nonce, host_did_from_seed,
};
use super::key_binding::{
    HOST_KEY_BINDING_PROFILE, HostKeyBinding, sign_current_generation, sign_rotation, verify_chain,
};
use super::proof::{HostExecutionProof, sign_host_execution_proof};
use super::trust_roots::{self, TrustRootSource};

pub(crate) const HOST_STATE_DIR: &str = ".did_host";
/// Document kind of the persisted HostState.
pub const HOST_STATE_DOCUMENT_KIND: &str = "host-state";
/// Fixed document id of the current HostState.
pub const HOST_STATE_DOCUMENT_ID: &str = "current";
const HOST_STATE_SCHEMA: &str = "did-ddk/host-state/v1";
const HOST_SEED_KEY_ID: &str = "seed";
const HOST_HOME_LOCK_FILE: &str = "home.lock";
const HOST_SESSIONS_DIR: &str = "sessions";
const HOST_CHILD_SESSION_VERSION: u8 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HostState {
    schema: String,
    host_id: String,
    host_root_scheme: u32,
    host_key_bindings: Vec<HostKeyBinding>,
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
/// A main process owns the host home and HostSeed. A child inherits only the current HostDID
/// capability and a shared session lease; it cannot rotate HostDID or write host state.
enum HostRuntimeMode {
    Main {
        host_seed: HostSeed,
        _home_lock: FileLock,
    },
    Child {
        _session_lease: FileLock,
    },
}

struct RuntimeIdentity {
    host_key_bindings: Vec<HostKeyBinding>,
    current_key_seed: HostDidSeed,
}

struct HostRuntimeInner {
    host_id: String,
    host_home: PathBuf,
    host_root_hash: [u8; 32],
    host_instance_id: Option<String>,
    documents: Option<Arc<dyn DocumentStore>>,
    mode: HostRuntimeMode,
    identity: StdRwLock<RuntimeIdentity>,
    rotations: AsyncMutex<()>,
}

/// A running Host execution identity.
///
/// Main runtimes are created with [`HostRuntime::initialize_main`] or opened with
/// [`HostRuntime::open_main`]. Child processes are constructed from a [`HostChildSession`] and
/// inherit the parent's current HostID and HostDID signing capability.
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
            .field("generation", &self.current_generation())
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
    /// document is read, so the external file may be deleted. HostDID rotation does not re-sign
    /// the document; later changes require [`HostRuntime::replace_trust_roots`].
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

    /// Initialize a Host with explicitly injected providers and the Host scope store.
    ///
    /// This entry point is compiled only with the `test-host-provider` feature for test and
    /// development adapters. Production Hosts must use
    /// [`HostRuntime::initialize_main_with_store`].
    #[cfg(feature = "test-host-provider")]
    pub async fn initialize_main_with_providers(
        host_home: impl AsRef<Path>,
        providers: Vec<Arc<dyn HostFingerprintProvider>>,
        store: &DidStore,
    ) -> Result<Self, DidSdkError> {
        Self::initialize_main_with_providers_and_trust_roots(
            host_home,
            providers,
            store,
            TrustRootSource::Compiled,
        )
        .await
    }

    /// Initialize a Host with explicitly injected providers and an explicit trust-root source.
    ///
    /// This entry point is compiled only with the `test-host-provider` feature for test and
    /// development adapters. Production Hosts must use
    /// [`HostRuntime::initialize_main_with_store_and_trust_roots`].
    #[cfg(feature = "test-host-provider")]
    pub async fn initialize_main_with_providers_and_trust_roots(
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

    /// Open a Host with explicitly injected providers and the Host scope store.
    ///
    /// This entry point is compiled only with the `test-host-provider` feature for test and
    /// development adapters. Production Hosts must use [`HostRuntime::open_main_with_store`].
    #[cfg(feature = "test-host-provider")]
    pub async fn open_main_with_providers(
        host_home: impl AsRef<Path>,
        providers: Vec<Arc<dyn HostFingerprintProvider>>,
        store: &DidStore,
    ) -> Result<Self, DidSdkError> {
        let canonical_home = canonicalize_host_home(host_home.as_ref())?;
        validate_host_store_scope(&canonical_home, store)?;
        open_main_with_components(HostPaths::new(canonical_home), providers, store).await
    }

    /// Stable Host identifier.
    #[must_use]
    pub fn host_id(&self) -> &str {
        &self.inner.host_id
    }

    /// Build a process-level signing context bound to this Host runtime.
    ///
    /// Libraries and product adapters should accept this context instead of constructing their own
    /// Host identity. The returned context can sign Host proofs but cannot rotate the HostDID.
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
            .host_key_bindings
            .last()
            .cloned()
            .unwrap_or_else(|| unreachable!("Host runtime always has a current HostKeyBinding"))
    }

    /// Current generation.
    #[must_use]
    pub fn current_generation(&self) -> u64 {
        self.current_host_key_binding().generation
    }

    /// Current HostDID.
    #[must_use]
    pub fn host_did(&self) -> String {
        self.current_host_key_binding().host_did
    }

    /// Complete known HostKeyBinding chain.
    ///
    /// For a child runtime this is the single current binding delivered in its session.
    #[must_use]
    pub fn host_key_binding_chain(&self) -> Vec<HostKeyBinding> {
        self.inner
            .identity
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .host_key_bindings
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
    /// from an older HostDID after rotation. The first-provisioning file or compiled source is
    /// never consulted here. Only the Host main runtime has store access.
    pub async fn trust_roots(&self) -> Result<AnchorProofRoots, DidSdkError> {
        let documents = self.inner.documents.as_ref().ok_or_else(|| {
            DidSdkError::HostTrustRootsInvalid(
                "Host trust roots are only readable by the Host main runtime".into(),
            )
        })?;
        let (host_id, chain) = {
            let identity = self
                .inner
                .identity
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            (
                self.inner.host_id.clone(),
                identity.host_key_bindings.clone(),
            )
        };
        trust_roots::load_verified(documents, &host_id, &chain).await
    }

    /// Replace the whole Host trust-root set, signed by the current HostDID.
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
        let _guard = self.inner.rotations.lock().await;
        let (binding, seed) = {
            let identity = self
                .inner
                .identity
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let binding = identity.host_key_bindings.last().cloned().ok_or_else(|| {
                DidSdkError::HostStateInvalid("HostKeyBinding chain is empty".into())
            })?;
            (binding, identity.current_key_seed.clone())
        };
        trust_roots::persist(documents, &self.inner.host_id, &binding, &seed, &roots).await
    }

    /// Sign a payload with the current HostDID.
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
    /// The proof binds the current HostID, HostDID, HostKeyBinding hash and generation. The
    /// caller/profile must still check freshness and Host currentness rules.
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
                identity.host_key_bindings.last().cloned().ok_or_else(|| {
                    DidSdkError::HostStateInvalid("HostKeyBinding chain is empty".into())
                })?,
                identity.current_key_seed.clone(),
            )
        };
        sign_host_execution_proof(&binding, &seed, purpose, payload)
    }

    /// Rotate HostDID to the next generation, keeping HostID and Host home stable.
    ///
    /// Only a main Host runtime may rotate. The new HostKeyBinding is persisted atomically
    /// before the in-memory current key changes.
    pub async fn rotate(&self) -> Result<HostKeyBinding, DidSdkError> {
        let _guard = self.inner.rotations.lock().await;
        let HostRuntimeMode::Main { host_seed, .. } = &self.inner.mode else {
            return Err(DidSdkError::HostRotationNotAllowed);
        };

        let (chain, previous_seed) = {
            let identity = self
                .inner
                .identity
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            (
                identity.host_key_bindings.clone(),
                identity.current_key_seed.clone(),
            )
        };
        let previous = chain
            .last()
            .ok_or_else(|| DidSdkError::HostStateInvalid("HostKeyBinding chain is empty".into()))?;
        let generation = previous.generation.checked_add(1).ok_or_else(|| {
            DidSdkError::HostStateInvalid("HostKeyBinding generation overflow".into())
        })?;
        let issued_at = now_unix()?;
        let nonce = generate_key_nonce()?;
        let new_seed = derive_host_did_seed(
            host_seed,
            &self.inner.host_root_hash,
            &self.inner.host_id,
            generation,
            issued_at,
            &nonce,
        )?;
        let new_did = host_did_from_seed(&new_seed);

        let mut next = HostKeyBinding {
            profile: HOST_KEY_BINDING_PROFILE.into(),
            host_id: self.inner.host_id.clone(),
            host_did: new_did,
            generation,
            previous_binding_id: Some(previous.binding_hash()),
            previous_host_did: Some(previous.host_did.clone()),
            issued_at,
            valid_from: Some(issued_at),
            valid_until: None,
            key_nonce: hex::encode(nonce),
            host_root_scheme: HOST_ROOT_SCHEME,
            host_fingerprint_provider: previous.host_fingerprint_provider.clone(),
            signature: Vec::new(),
            rotation_signature: None,
        };
        next.signature = sign_current_generation(&next, &new_seed);
        next.rotation_signature = Some(sign_rotation(&next, &previous_seed));
        verify_chain(&chain)?;

        let mut next_chain = chain;
        next_chain.push(next.clone());
        verify_chain(&next_chain)?;

        let documents = self.inner.documents.as_ref().ok_or_else(|| {
            DidSdkError::HostStateInvalid("Host runtime has no HostState document store".into())
        })?;
        let state = HostState {
            schema: HOST_STATE_SCHEMA.into(),
            host_id: self.inner.host_id.clone(),
            host_root_scheme: HOST_ROOT_SCHEME,
            host_key_bindings: next_chain.clone(),
            host_instance_id: self.inner.host_instance_id.clone(),
        };
        // Persist the new HostState document before switching the in-memory current HostDID.
        persist_state(documents, &state).await?;

        let mut identity = self
            .inner
            .identity
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        identity.host_key_bindings = next_chain;
        identity.current_key_seed = new_seed;

        Ok(next)
    }

    /// Issue a child session containing the current HostID/HostDID signing capability.
    ///
    /// The child process must construct a [`HostRuntime`] from this session before the parent
    /// exits. Session transport is part of the host process boundary and must be protected by the
    /// host supervisor; the session payload contains a HostDID private seed, never HostSeed.
    pub fn issue_child_session(&self) -> Result<HostChildSession, DidSdkError> {
        let (binding, seed) = {
            let identity = self
                .inner
                .identity
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            (
                identity
                    .host_key_bindings
                    .last()
                    .cloned()
                    .ok_or_else(|| DidSdkError::HostStateInvalid("no current key".into()))?,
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
            host_did_seed: seed,
            lease_path,
        })
    }

    /// Construct a child runtime from a parent-issued session.
    ///
    /// The child runtime acquires its session lease but never obtains HostSeed or host-home
    /// state. It can sign with the inherited HostDID and cannot rotate.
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
        if derive_host_id(&session.host_root_hash) != binding.host_id {
            return Err(DidSdkError::HostChildSessionInvalid(
                "child session HostRootHash does not match HostID".into(),
            ));
        }
        if host_did_from_seed(&session.host_did_seed) != binding.host_did {
            return Err(DidSdkError::HostChildSessionInvalid(
                "child session signing seed does not match HostDID".into(),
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
                host_key_bindings: vec![binding],
                current_key_seed: session.host_did_seed,
            }),
            rotations: AsyncMutex::new(()),
        };
        Ok(Self {
            inner: Arc::new(inner),
        })
    }
}

/// Child-process Host session material.
///
/// It carries the current HostKeyBinding, a derived HostDID signing seed and a session lease path.
/// It never carries HostSeed. The payload must be transferred only inside the Host process tree
/// over a protected channel.
pub struct HostChildSession {
    host_home: PathBuf,
    host_root_hash: [u8; 32],
    host_key_binding: HostKeyBinding,
    host_did_seed: HostDidSeed,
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
    host_did_seed: String,
    lease_path: String,
}

impl HostChildSession {
    /// HostID inherited by the child.
    #[must_use]
    pub fn host_id(&self) -> &str {
        &self.host_key_binding.host_id
    }

    /// HostDID inherited by the child.
    #[must_use]
    pub fn host_did(&self) -> &str {
        &self.host_key_binding.host_did
    }

    /// Current HostKeyBinding inherited by the child.
    #[must_use]
    pub fn host_key_binding(&self) -> &HostKeyBinding {
        &self.host_key_binding
    }

    /// Generation of the inherited HostDID.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.host_key_binding.generation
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
            host_did_seed: hex::encode(*self.host_did_seed),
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
        let seed_bytes = hex::decode(&wire.host_did_seed).map_err(|_| {
            DidSdkError::HostChildSessionInvalid("host_did_seed must be hex".into())
        })?;
        if seed_bytes.len() != 32 {
            return Err(DidSdkError::HostChildSessionInvalid(
                "host_did_seed must be 32 bytes".into(),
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
            host_did_seed: seed,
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
    let host_id = derive_host_id(&host_root_hash);
    let issued_at = now_unix()?;
    let nonce = generate_key_nonce()?;
    let did_seed =
        derive_host_did_seed(&host_seed, &host_root_hash, &host_id, 1, issued_at, &nonce)?;
    let mut binding = HostKeyBinding {
        profile: HOST_KEY_BINDING_PROFILE.into(),
        host_id: host_id.clone(),
        host_did: host_did_from_seed(&did_seed),
        generation: 1,
        previous_binding_id: None,
        previous_host_did: None,
        issued_at,
        valid_from: Some(issued_at),
        valid_until: None,
        key_nonce: hex::encode(nonce),
        host_root_scheme: HOST_ROOT_SCHEME,
        host_fingerprint_provider: fingerprint.provider_id,
        signature: Vec::new(),
        rotation_signature: None,
    };
    binding.signature = sign_current_generation(&binding, &did_seed);
    binding.verify_self()?;
    let chain = vec![binding];
    verify_chain(&chain)?;
    let state = HostState {
        schema: HOST_STATE_SCHEMA.into(),
        host_id: host_id.clone(),
        host_root_scheme: HOST_ROOT_SCHEME,
        host_key_bindings: chain.clone(),
        host_instance_id: host_instance_id.clone(),
    };
    // Store the HostSeed first, then the trust-roots document, and persist HostState last as the
    // initialization commit marker. A failure leaves no HostState behind.
    store_host_seed(store.keys(), &host_seed).await?;
    if let Err(error) = trust_roots::persist(
        store.documents(),
        &host_id,
        &chain[0],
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
            host_key_bindings: chain,
            current_key_seed: did_seed,
        }),
        rotations: AsyncMutex::new(()),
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
    verify_chain(&state.host_key_bindings)?;
    let current =
        state.host_key_bindings.last().cloned().ok_or_else(|| {
            DidSdkError::HostStateInvalid("Host state has no HostKeyBinding".into())
        })?;
    if current.host_id != state.host_id {
        return Err(DidSdkError::HostStateInvalid(
            "Host state host_id does not match current HostKeyBinding".into(),
        ));
    }
    // A Host is not fully initialized without its single trust-roots document. Verify it on
    // every open, including a signature from an older HostDID in the HKB chain.
    trust_roots::load_verified(store.documents(), &state.host_id, &state.host_key_bindings).await?;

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
    let derived_host_id = derive_host_id(&host_root_hash);
    if derived_host_id != state.host_id {
        return Err(DidSdkError::HostStateInvalid(
            "HostID does not match the current host home and selected provider".into(),
        ));
    }

    let mut current_key_seed: Option<HostDidSeed> = None;
    for binding in &state.host_key_bindings {
        let nonce = decode_nonce(&binding.key_nonce)?;
        let derived_seed = derive_host_did_seed(
            &host_seed,
            &host_root_hash,
            &binding.host_id,
            binding.generation,
            binding.issued_at,
            &nonce,
        )?;
        if host_did_from_seed(&derived_seed) != binding.host_did {
            return Err(DidSdkError::HostStateInvalid(
                "HostKeyBinding HostDID does not derive from HostSeed".into(),
            ));
        }
        if binding.host_id == current.host_id && binding.generation == current.generation {
            current_key_seed = Some(derived_seed);
        }
    }
    let current_key_seed = current_key_seed.ok_or_else(|| {
        DidSdkError::HostStateInvalid("Host state has no current HostDID key".into())
    })?;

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
            host_key_bindings: state.host_key_bindings,
            current_key_seed,
        }),
        rotations: AsyncMutex::new(()),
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
    if state.host_key_bindings.is_empty() {
        return Err(DidSdkError::HostStateInvalid(
            "Host state has no HostKeyBinding chain".into(),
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
    verify_chain(&state.host_key_bindings)?;
    let current = state
        .host_key_bindings
        .last()
        .ok_or_else(|| DidSdkError::HostStateInvalid("Host state has no HostKeyBinding".into()))?;
    if current.host_id != state.host_id {
        return Err(DidSdkError::HostStateInvalid(
            "Host state host_id does not match current HostKeyBinding".into(),
        ));
    }
    trust_roots::load_verified(store.documents(), &state.host_id, &state.host_key_bindings).await
}

/// A read-only snapshot of the current Host identity for a Host home and Host scope store.
///
/// This is safe while another process owns the Host main lock: it validates the Host state and
/// HostKeyBinding chain without opening the home or mutating state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostStateIdentity {
    /// Stable HostID.
    pub host_id: String,
    /// Current HostDID in `did:key:` form.
    pub host_did: String,
    /// Canonical Host home.
    pub host_home: String,
    /// Current HostKeyBinding generation.
    pub generation: u64,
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
    verify_chain(&state.host_key_bindings)?;
    let current = state
        .host_key_bindings
        .last()
        .ok_or_else(|| DidSdkError::HostStateInvalid("Host state has no HostKeyBinding".into()))?;
    if current.host_id != state.host_id {
        return Err(DidSdkError::HostStateInvalid(
            "Host state host_id does not match current HostKeyBinding".into(),
        ));
    }
    Ok(HostStateIdentity {
        host_id: state.host_id,
        host_did: current.host_did.clone(),
        host_home: canonical_home.to_string_lossy().into_owned(),
        generation: current.generation,
        host_key_binding_hash: current.binding_hash(),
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
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use std::sync::atomic::{AtomicBool, Ordering};

    use secrecy::SecretString;

    use super::*;
    use crate::host::fingerprint::{CONTAINER_INSTANCE_HARDWARE_PROVIDER, HostFingerprintProvider};
    use crate::keyvault_core::MemoryKeystore;
    use crate::store::{
        DocumentKind, DocumentMeta, FileDocumentStore, StoreConfig, StoredDocument,
    };

    struct StaticProvider {
        id: &'static str,
        value: Option<&'static str>,
    }

    impl HostFingerprintProvider for StaticProvider {
        fn provider_id(&self) -> &str {
            self.id
        }

        fn read(&self) -> Result<String, DidSdkError> {
            self.value.map(str::to_string).ok_or_else(|| {
                DidSdkError::HostFingerprintUnavailable(format!("{} is unavailable", self.id))
            })
        }
    }

    fn provider(id: &'static str, value: Option<&'static str>) -> Arc<dyn HostFingerprintProvider> {
        Arc::new(StaticProvider { id, value })
    }

    fn paths(home: &Path) -> HostPaths {
        HostPaths::new(std::fs::canonicalize(home).unwrap())
    }

    struct StoreEnv {
        home: PathBuf,
        config: StoreConfig,
        password: SecretString,
    }

    impl StoreEnv {
        fn new(root: &Path) -> Self {
            let home = root.join("home");
            std::fs::create_dir_all(&home).unwrap();
            let password = SecretString::from("host-test-password".to_string());
            let config = StoreConfig {
                root: root.join("store"),
                scope: StoreScope::for_host_home(&home).unwrap(),
            };
            Self {
                home,
                config,
                password,
            }
        }

        fn open(&self) -> DidStore {
            DidStore::open_file(&self.config, &self.password).unwrap()
        }
    }

    fn state_key() -> DocumentKey {
        DocumentKey::new(HOST_STATE_DOCUMENT_KIND, HOST_STATE_DOCUMENT_ID)
    }

    async fn read_state_json(store: &DidStore) -> serde_json::Value {
        let stored = store.documents().read(&state_key()).await.unwrap().unwrap();
        serde_json::from_slice(&stored.payload).unwrap()
    }

    async fn put_state_json(store: &DidStore, state: &serde_json::Value) {
        store
            .documents()
            .put(&state_key(), &serde_json::to_vec(state).unwrap())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn open_requires_explicit_initialization() {
        let dir = tempfile::tempdir().unwrap();
        let env = StoreEnv::new(dir.path());
        let store = env.open();
        let providers = vec![provider("test.first", Some("first"))];
        let error = open_main_with_components(paths(&env.home), providers, &store)
            .await
            .expect_err("open must not create a Host");
        assert!(matches!(error, DidSdkError::HostStateInvalid(_)));
        assert!(!host_initialized(&env.home, &store).await.unwrap());
        assert!(
            store
                .documents()
                .read(&state_key())
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn initialize_open_and_sign_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let env = StoreEnv::new(dir.path());
        let store = env.open();
        let providers = vec![provider("test.first", Some("first"))];
        let runtime = initialize_main_with_components(paths(&env.home), providers.clone(), &store)
            .await
            .unwrap();
        let host_id = runtime.host_id().to_string();
        let host_did = runtime.host_did();
        assert_eq!(runtime.current_generation(), 1);
        assert!(runtime.is_main());
        let signature = runtime.sign_current(b"hello").unwrap();
        let public = crate::keyvault_core::crypto::decode_did_key_pubkey(&host_did).unwrap();
        assert!(crate::crypto::ed25519::verify(
            &public, b"hello", &signature
        ));

        let state = read_state_json(&store).await;
        assert_eq!(state["schema"], HOST_STATE_SCHEMA);
        assert_eq!(state["host_id"], host_id.as_str());
        assert!(state["host_instance_id"].is_null());
        assert_eq!(state["host_key_bindings"].as_array().unwrap().len(), 1);
        assert!(host_initialized(&env.home, &store).await.unwrap());
        drop(runtime);
        drop(store);

        let reopened_store = env.open();
        assert!(host_initialized(&env.home, &reopened_store).await.unwrap());
        let reopened = open_main_with_components(paths(&env.home), providers, &reopened_store)
            .await
            .unwrap();
        assert_eq!(reopened.host_id(), host_id);
        assert_eq!(reopened.host_did(), host_did);
        assert_eq!(reopened.current_generation(), 1);
    }

    #[tokio::test]
    async fn initialize_refuses_existing_state_or_seed() {
        let dir = tempfile::tempdir().unwrap();
        let env = StoreEnv::new(dir.path());
        let store = env.open();
        let providers = vec![provider("test.first", Some("first"))];
        let runtime = initialize_main_with_components(paths(&env.home), providers.clone(), &store)
            .await
            .unwrap();
        drop(runtime);
        let error = initialize_main_with_components(paths(&env.home), providers, &env.open())
            .await
            .expect_err("second initialization must fail");
        assert!(matches!(error, DidSdkError::HostStateInvalid(_)));

        let dir = tempfile::tempdir().unwrap();
        let env = StoreEnv::new(dir.path());
        let store = env.open();
        store
            .keys()
            .store_secret(&host_seed_key_id(), &[3u8; 32])
            .await
            .unwrap();
        let error = initialize_main_with_components(
            paths(&env.home),
            vec![provider("test.first", Some("first"))],
            &store,
        )
        .await
        .expect_err("seed without state must fail");
        assert!(matches!(error, DidSdkError::HostStateInvalid(_)));
        assert!(!host_initialized(&env.home, &store).await.unwrap());
    }

    #[tokio::test]
    async fn open_uses_selected_provider_and_does_not_fall_back() {
        let dir = tempfile::tempdir().unwrap();
        let env = StoreEnv::new(dir.path());
        let store = env.open();
        let first_selection = vec![
            provider("test.first", None),
            provider("test.second", Some("second")),
        ];
        let runtime = initialize_main_with_components(paths(&env.home), first_selection, &store)
            .await
            .unwrap();
        assert_eq!(
            runtime.current_host_key_binding().host_fingerprint_provider,
            "test.second"
        );
        drop(runtime);

        let providers = vec![
            provider("test.first", Some("first")),
            provider("test.second", None),
            provider("test.third", Some("third")),
        ];
        let error = open_main_with_components(paths(&env.home), providers, &env.open())
            .await
            .expect_err("selected provider must not fall back");
        assert!(matches!(error, DidSdkError::HostFingerprintUnavailable(_)));
    }

    #[tokio::test]
    async fn rotation_persists_chain_and_new_key() {
        let dir = tempfile::tempdir().unwrap();
        let env = StoreEnv::new(dir.path());
        let store = env.open();
        let providers = vec![provider("test.first", Some("first"))];
        let runtime = initialize_main_with_components(paths(&env.home), providers.clone(), &store)
            .await
            .unwrap();
        let old_did = runtime.host_did();
        let next = runtime.rotate().await.unwrap();
        assert_eq!(next.generation, 2);
        assert_ne!(next.host_did, old_did);
        assert_eq!(runtime.current_generation(), 2);
        assert_eq!(runtime.host_key_binding_chain().len(), 2);
        assert!(
            runtime
                .sign_current(b"rotated")
                .map(|signature| {
                    let public =
                        crate::keyvault_core::crypto::decode_did_key_pubkey(&runtime.host_did())
                            .unwrap();
                    crate::crypto::ed25519::verify(&public, b"rotated", &signature)
                })
                .unwrap()
        );
        let state = read_state_json(&store).await;
        assert_eq!(state["host_key_bindings"].as_array().unwrap().len(), 2);
        assert!(state["host_instance_id"].is_null());
        drop(runtime);
        drop(store);

        let reopened = open_main_with_components(paths(&env.home), providers, &env.open())
            .await
            .unwrap();
        assert_eq!(reopened.current_generation(), 2);
        assert_eq!(reopened.host_key_binding_chain().len(), 2);
        assert_eq!(reopened.host_did(), next.host_did);
    }

    #[tokio::test]
    async fn failed_rotation_does_not_switch_the_in_memory_key() {
        let dir = tempfile::tempdir().unwrap();
        let env = StoreEnv::new(dir.path());
        let inner_documents =
            Arc::new(FileDocumentStore::new(dir.path().join("documents"), &env.password).unwrap());
        let failing = Arc::new(FailingDocumentStore {
            inner: inner_documents,
            fail_puts: AtomicBool::new(false),
        });
        let credentials = Arc::new(crate::vc::FileCredentialStore::new(
            dir.path().join("credentials"),
            Some(env.password.clone()),
        ));
        let store = DidStore::from_parts_with_scope(
            Arc::new(MemoryKeystore::new()),
            credentials,
            failing.clone(),
            env.config.scope.clone(),
        );
        let providers = vec![provider("test.first", Some("first"))];
        let runtime = initialize_main_with_components(paths(&env.home), providers, &store)
            .await
            .unwrap();
        let before_did = runtime.host_did();
        let before_generation = runtime.current_generation();
        failing.fail_puts.store(true, Ordering::SeqCst);
        let error = runtime
            .rotate()
            .await
            .expect_err("document write failure must abort rotation");
        assert!(matches!(error, DidSdkError::BackendUnavailable(_)));
        assert_eq!(runtime.host_did(), before_did);
        assert_eq!(runtime.current_generation(), before_generation);
        assert_eq!(runtime.host_key_binding_chain().len(), 1);
        assert_eq!(
            read_state_json(&store).await["host_key_bindings"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        failing.fail_puts.store(false, Ordering::SeqCst);
        assert_eq!(runtime.rotate().await.unwrap().generation, 2);
    }

    #[tokio::test]
    async fn sign_execution_binds_current_host_key() {
        let dir = tempfile::tempdir().unwrap();
        let env = StoreEnv::new(dir.path());
        let store = env.open();
        let providers = vec![provider("test.first", Some("first"))];
        let runtime = initialize_main_with_components(paths(&env.home), providers, &store)
            .await
            .unwrap();
        let binding = runtime.current_host_key_binding();
        let proof = runtime
            .sign_execution("credential.issue", b"payload")
            .unwrap();
        proof.verify(b"payload", &binding).unwrap();
        assert_eq!(proof.host_id, runtime.host_id());
        assert_eq!(proof.host_did, binding.host_did);
        assert_eq!(proof.host_key_binding_hash, binding.binding_hash());
        let rotated = runtime.rotate().await.unwrap();
        assert!(proof.verify(b"payload", &rotated).is_err());
        assert!(proof.verify(b"payload", &binding).is_ok());
    }

    #[tokio::test]
    async fn child_session_inherits_host_identity_and_cannot_rotate() {
        let dir = tempfile::tempdir().unwrap();
        let env = StoreEnv::new(dir.path());
        let store = env.open();
        let providers = vec![provider("test.first", Some("first"))];
        let main = initialize_main_with_components(paths(&env.home), providers, &store)
            .await
            .unwrap();
        let session = main.issue_child_session().unwrap();
        let child = HostRuntime::from_child_session(session).unwrap();
        assert_eq!(child.host_id(), main.host_id());
        assert_eq!(child.host_did(), main.host_did());
        assert!(!child.is_main());
        assert!(matches!(
            child.rotate().await,
            Err(DidSdkError::HostRotationNotAllowed)
        ));
        let signature = child.sign_current(b"child").unwrap();
        let public =
            crate::keyvault_core::crypto::decode_did_key_pubkey(&child.host_did()).unwrap();
        assert!(crate::crypto::ed25519::verify(
            &public, b"child", &signature
        ));
        let proof = child
            .sign_execution("credential.issue", b"payload")
            .unwrap();
        proof
            .verify(b"payload", &main.current_host_key_binding())
            .unwrap();
    }

    #[tokio::test]
    async fn main_exit_waits_for_child_session_leases() {
        let dir = tempfile::tempdir().unwrap();
        let env = StoreEnv::new(dir.path());
        let store = env.open();
        let providers = vec![provider("test.first", Some("first"))];
        let main = initialize_main_with_components(paths(&env.home), providers.clone(), &store)
            .await
            .unwrap();
        let session = main.issue_child_session().unwrap();
        let child = HostRuntime::from_child_session(session).unwrap();
        let expected_host_id = child.host_id().to_string();
        let session_lease = child
            .host_home()
            .join(HOST_STATE_DIR)
            .join(HOST_SESSIONS_DIR);
        assert!(std::fs::read_dir(&session_lease).unwrap().next().is_some());
        drop(main);
        let error = open_main_with_components(paths(&env.home), providers.clone(), &env.open())
            .await
            .expect_err("a child session must block a new main");
        assert!(matches!(error, DidSdkError::HostHomeInUse(_)));
        drop(child);
        let reopened = open_main_with_components(paths(&env.home), providers, &env.open())
            .await
            .unwrap();
        assert_eq!(reopened.host_id(), expected_host_id);
    }

    #[tokio::test]
    async fn missing_seed_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let env = StoreEnv::new(dir.path());
        let store = env.open();
        let providers = vec![provider("test.first", Some("first"))];
        let runtime = initialize_main_with_components(paths(&env.home), providers.clone(), &store)
            .await
            .unwrap();
        drop(runtime);
        store
            .keys()
            .delete_secret(&host_seed_key_id())
            .await
            .unwrap();
        assert!(host_initialized(&env.home, &store).await.unwrap());
        let error = open_main_with_components(paths(&env.home), providers, &store)
            .await
            .expect_err("missing seed must fail");
        assert!(matches!(error, DidSdkError::HostSeedUnavailable(_)));
    }

    #[tokio::test]
    async fn missing_state_fails_closed_without_auto_creation() {
        let dir = tempfile::tempdir().unwrap();
        let env = StoreEnv::new(dir.path());
        let store = env.open();
        let providers = vec![provider("test.first", Some("first"))];
        let runtime = initialize_main_with_components(paths(&env.home), providers.clone(), &store)
            .await
            .unwrap();
        drop(runtime);
        store.documents().delete(&state_key()).await.unwrap();
        assert!(!host_initialized(&env.home, &store).await.unwrap());
        let error = open_main_with_components(paths(&env.home), providers, &store)
            .await
            .expect_err("missing Host state must fail closed");
        assert!(matches!(error, DidSdkError::HostStateInvalid(_)));
        assert!(
            store
                .documents()
                .read(&state_key())
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn tampered_state_payload_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let env = StoreEnv::new(dir.path());
        let store = env.open();
        let providers = vec![provider("test.first", Some("first"))];
        let runtime = initialize_main_with_components(paths(&env.home), providers.clone(), &store)
            .await
            .unwrap();
        drop(runtime);
        let mut state = read_state_json(&store).await;
        state["host_root_scheme"] = serde_json::json!(2);
        put_state_json(&store, &state).await;
        let error = open_main_with_components(paths(&env.home), providers, &store)
            .await
            .expect_err("tampered state must fail closed");
        assert!(matches!(error, DidSdkError::HostStateInvalid(_)));
    }

    #[tokio::test]
    async fn tampered_state_ciphertext_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let env = StoreEnv::new(dir.path());
        let store = env.open();
        let providers = vec![provider("test.first", Some("first"))];
        let runtime = initialize_main_with_components(paths(&env.home), providers.clone(), &store)
            .await
            .unwrap();
        drop(runtime);
        let documents_dir = env.config.scope_dir().join("documents");
        let mut document_files: Vec<PathBuf> = std::fs::read_dir(&documents_dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.extension().and_then(|extension| extension.to_str()) == Some("doc"))
            .collect();
        assert_eq!(
            document_files.len(),
            2,
            "HostState and trust-roots documents"
        );
        document_files.sort();
        for document_file in document_files {
            let mut bytes = std::fs::read(&document_file).unwrap();
            let last = bytes.last_mut().unwrap();
            *last ^= 0x01;
            std::fs::write(&document_file, &bytes).unwrap();
        }
        let error = open_main_with_components(paths(&env.home), providers, &env.open())
            .await
            .expect_err("tampered ciphertext must fail closed");
        assert!(matches!(error, DidSdkError::HostStateInvalid(_)));
    }

    #[tokio::test]
    async fn host_home_runtime_directory_contains_only_lock_and_sessions() {
        let dir = tempfile::tempdir().unwrap();
        let env = StoreEnv::new(dir.path());
        let store = env.open();
        let providers = vec![provider("test.first", Some("first"))];
        let runtime = initialize_main_with_components(paths(&env.home), providers, &store)
            .await
            .unwrap();
        let session = runtime.issue_child_session().unwrap();
        let child = HostRuntime::from_child_session(session).unwrap();
        let mut runtime_entries: Vec<String> = std::fs::read_dir(env.home.join(HOST_STATE_DIR))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        runtime_entries.sort();
        assert_eq!(runtime_entries, vec!["home.lock", "sessions"]);
        assert!(
            std::fs::read_dir(env.home.join(HOST_STATE_DIR).join(HOST_SESSIONS_DIR))
                .unwrap()
                .next()
                .is_some()
        );
        assert!(
            !env.home
                .join(HOST_STATE_DIR)
                .join("host-state.json")
                .exists()
        );
        assert!(!env.home.join(HOST_STATE_DIR).join("host.seed").exists());
        assert!(
            !env.home
                .join(HOST_STATE_DIR)
                .join("host-instance-id")
                .exists()
        );
        let mut home_entries: Vec<String> = std::fs::read_dir(&env.home)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        home_entries.sort();
        assert_eq!(home_entries, vec![HOST_STATE_DIR]);
        drop(child);

        let listed = store
            .documents()
            .list(&DocumentKind::new(HOST_STATE_DOCUMENT_KIND).unwrap())
            .await
            .unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].key, state_key());
    }

    #[tokio::test]
    async fn host_scope_is_recomputed_and_enforced() {
        let dir = tempfile::tempdir().unwrap();
        let env = StoreEnv::new(dir.path());
        let store = env.open();
        assert_eq!(store.scope(), Some(&env.config.scope));
        let providers = vec![provider("test.first", Some("first"))];
        let runtime = initialize_main_with_components(paths(&env.home), providers.clone(), &store)
            .await
            .unwrap();
        drop(runtime);

        let wrong_config = StoreConfig {
            root: env.config.root.clone(),
            scope: StoreScope::default_client(),
        };
        let wrong_store = DidStore::open_file(&wrong_config, &env.password).unwrap();
        let error = open_main_with_components(paths(&env.home), providers, &wrong_store)
            .await
            .expect_err("a non-Host store scope must be rejected");
        assert!(matches!(error, DidSdkError::HostStateInvalid(_)));
        assert!(host_initialized(&env.home, &wrong_store).await.is_err());
    }

    #[tokio::test]
    async fn container_instance_id_is_generated_in_host_state_and_reused() {
        let dir = tempfile::tempdir().unwrap();
        let env = StoreEnv::new(dir.path());
        let store = env.open();
        let providers = vec![crate::host::fingerprint::test_container_provider(vec![
            provider("test.hardware", Some("hardware-a")),
        ])];
        let runtime = initialize_main_with_components(paths(&env.home), providers.clone(), &store)
            .await
            .unwrap();
        assert_eq!(
            runtime.current_host_key_binding().host_fingerprint_provider,
            CONTAINER_INSTANCE_HARDWARE_PROVIDER
        );
        let state = read_state_json(&store).await;
        let instance_id = state["host_instance_id"].as_str().unwrap().to_string();
        assert!(is_valid_host_instance_id(&instance_id));
        assert_eq!(instance_id.len(), 64);
        assert!(
            !env.home
                .join(HOST_STATE_DIR)
                .join("host-instance-id")
                .exists()
        );
        let host_id = runtime.host_id().to_string();
        let host_did = runtime.host_did();
        drop(runtime);
        drop(store);

        let reopened_store = env.open();
        let reopened =
            open_main_with_components(paths(&env.home), providers.clone(), &reopened_store)
                .await
                .unwrap();
        assert_eq!(reopened.host_id(), host_id);
        assert_eq!(reopened.host_did(), host_did);
        assert_eq!(
            read_state_json(&reopened_store).await["host_instance_id"],
            instance_id.as_str()
        );
        let rotated = reopened.rotate().await.unwrap();
        assert_eq!(rotated.generation, 2);
        assert_eq!(
            read_state_json(&reopened_store).await["host_instance_id"],
            instance_id.as_str()
        );
        drop(reopened);
        drop(reopened_store);

        let store = env.open();
        let mut missing = read_state_json(&store).await;
        missing["host_instance_id"] = serde_json::Value::Null;
        put_state_json(&store, &missing).await;
        let error = open_main_with_components(paths(&env.home), providers.clone(), &store)
            .await
            .expect_err("missing container instance id must fail closed");
        assert!(matches!(error, DidSdkError::HostStateInvalid(_)));

        let mut invalid = missing.clone();
        invalid["host_instance_id"] = serde_json::json!("not-64-hex");
        put_state_json(&store, &invalid).await;
        let error = open_main_with_components(paths(&env.home), providers, &store)
            .await
            .expect_err("invalid container instance id must fail closed");
        assert!(matches!(error, DidSdkError::HostStateInvalid(_)));
    }

    #[tokio::test]
    async fn child_session_round_trips_and_rejects_tampering() {
        let dir = tempfile::tempdir().unwrap();
        let env = StoreEnv::new(dir.path());
        let store = env.open();
        let providers = vec![provider("test.first", Some("first"))];
        let main = initialize_main_with_components(paths(&env.home), providers, &store)
            .await
            .unwrap();
        let session = main.issue_child_session().unwrap();
        let bytes = session.to_bytes().unwrap();
        let decoded = HostChildSession::from_bytes(&bytes).unwrap();
        assert_eq!(decoded.host_id(), main.host_id());
        assert_eq!(decoded.host_did(), main.host_did());
        let child = HostRuntime::from_child_session(decoded).unwrap();
        assert_eq!(child.host_id(), main.host_id());

        let mut tampered = serde_json::from_slice::<serde_json::Value>(&bytes).unwrap();
        tampered["host_did_seed"] = serde_json::Value::String("00".repeat(32));
        let tampered_bytes = serde_json::to_vec(&tampered).unwrap();
        let tampered = HostChildSession::from_bytes(&tampered_bytes).unwrap();
        assert!(HostRuntime::from_child_session(tampered).is_err());
    }

    #[tokio::test]
    async fn legacy_aimail_host_files_are_not_read_or_migrated() {
        let dir = tempfile::tempdir().unwrap();
        let env = StoreEnv::new(dir.path());
        let legacy = env.home.join(".aimail-host");
        std::fs::create_dir_all(&legacy).unwrap();
        std::fs::write(legacy.join("host-state.json"), b"{}").unwrap();
        std::fs::write(legacy.join("host.seed"), [7u8; 32]).unwrap();
        std::fs::write(legacy.join("host-instance-id"), "not-used").unwrap();

        let store = env.open();
        let providers = vec![provider("test.first", Some("first"))];
        assert!(!host_initialized(&env.home, &store).await.unwrap());
        let runtime = initialize_main_with_components(paths(&env.home), providers.clone(), &store)
            .await
            .unwrap();
        assert!(host_initialized(&env.home, &store).await.unwrap());
        assert_eq!(
            std::fs::read(legacy.join("host-state.json")).unwrap(),
            b"{}"
        );
        assert_eq!(std::fs::read(legacy.join("host.seed")).unwrap(), [7u8; 32]);
        drop(runtime);

        store.documents().delete(&state_key()).await.unwrap();
        let error = open_main_with_components(paths(&env.home), providers, &store)
            .await
            .expect_err("legacy Host files must not satisfy store-backed open");
        assert!(matches!(error, DidSdkError::HostStateInvalid(_)));
    }

    fn trust_doc_key() -> DocumentKey {
        DocumentKey::new(
            trust_roots::HOST_TRUST_ROOTS_DOCUMENT_KIND,
            trust_roots::HOST_TRUST_ROOTS_DOCUMENT_ID,
        )
    }

    fn root_did(seed: u8) -> String {
        crate::host::host_did_from_seed(&[seed; 32])
    }

    fn write_roots_file(dir: &Path, root_dids: &[String]) -> PathBuf {
        let path = dir.join("host-trust-roots.json");
        std::fs::write(&path, serde_json::to_vec(root_dids).unwrap()).unwrap();
        path
    }

    async fn read_trust_doc(store: &DidStore) -> serde_json::Value {
        let stored = store
            .documents()
            .read(&trust_doc_key())
            .await
            .unwrap()
            .unwrap();
        serde_json::from_slice(&stored.payload).unwrap()
    }

    async fn put_trust_doc(store: &DidStore, document: &serde_json::Value) {
        store
            .documents()
            .put(&trust_doc_key(), &serde_json::to_vec(document).unwrap())
            .await
            .unwrap();
    }

    async fn trust_roots_set(runtime: &HostRuntime) -> std::collections::BTreeSet<String> {
        runtime
            .trust_roots()
            .await
            .unwrap()
            .iter()
            .map(str::to_owned)
            .collect()
    }

    fn roots_set(root_dids: &[String]) -> std::collections::BTreeSet<String> {
        root_dids.iter().cloned().collect()
    }

    #[tokio::test]
    async fn explicit_file_provisions_trust_roots_and_reopen_reads_only_store() {
        let dir = tempfile::tempdir().unwrap();
        let env = StoreEnv::new(dir.path());
        let store = env.open();
        let providers = vec![provider("test.first", Some("first"))];
        let first = root_did(0x71);
        let second = root_did(0x72);
        let file = write_roots_file(dir.path(), &[first.clone(), second.clone()]);
        let runtime = initialize_main_with_components_and_trust_roots(
            paths(&env.home),
            providers.clone(),
            &store,
            TrustRootSource::File(file.clone()),
        )
        .await
        .unwrap();

        let expected = roots_set(&[first.clone(), second.clone()]);
        assert_eq!(trust_roots_set(&runtime).await, expected);
        assert_eq!(expected.len(), 2);

        let kind = DocumentKind::new(trust_roots::HOST_TRUST_ROOTS_DOCUMENT_KIND).unwrap();
        let listed = store.documents().list(&kind).await.unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].key, trust_doc_key());
        let document = read_trust_doc(&store).await;
        assert_eq!(document["schema"], trust_roots::HOST_TRUST_ROOTS_SCHEMA);
        assert_eq!(document["host_id"], runtime.host_id());
        assert_eq!(document["host_did"], runtime.host_did());
        assert_eq!(document["generation"], 1);
        let stored_roots: std::collections::BTreeSet<String> = document["root_dids"]
            .as_array()
            .unwrap()
            .iter()
            .map(|root| root.as_str().unwrap().to_owned())
            .collect();
        assert_eq!(stored_roots, expected);

        drop(runtime);
        drop(store);
        std::fs::remove_file(&file).unwrap();

        let reopened_store = env.open();
        let reopened = open_main_with_components(paths(&env.home), providers, &reopened_store)
            .await
            .unwrap();
        assert_eq!(trust_roots_set(&reopened).await, expected);
        let via_store = host_trust_roots(&env.home, &reopened_store).await.unwrap();
        assert_eq!(
            via_store
                .iter()
                .map(str::to_owned)
                .collect::<std::collections::BTreeSet<_>>(),
            expected
        );
    }

    #[tokio::test]
    async fn explicit_file_failure_never_falls_back_to_compiled() {
        assert!(
            !TrustRootSource::Compiled.load().await.unwrap().is_empty(),
            "the unit-test compiled bundle must be non-empty for this test to be meaningful"
        );
        let dir = tempfile::tempdir().unwrap();
        let env = StoreEnv::new(dir.path());
        let store = env.open();
        let providers = vec![provider("test.first", Some("first"))];
        let valid_root = root_did(0x73);
        let cases: [(&str, Option<Vec<u8>>); 4] = [
            ("missing", None),
            ("bad-json", Some(b"not-json".to_vec())),
            ("empty-roots", Some(b"[]".to_vec())),
            (
                "invalid-root",
                Some(
                    serde_json::to_vec(&vec![valid_root.clone(), "did:key:not-a-key".to_string()])
                        .unwrap(),
                ),
            ),
        ];
        for (name, contents) in cases {
            let file = dir.path().join(format!("roots-{name}.json"));
            if let Some(contents) = contents {
                std::fs::write(&file, contents).unwrap();
            }
            let error = initialize_main_with_components_and_trust_roots(
                paths(&env.home),
                providers.clone(),
                &store,
                TrustRootSource::File(file),
            )
            .await
            .expect_err("explicit File failure must fail initialization");
            assert!(
                matches!(error, DidSdkError::HostTrustRootsInvalid(_)),
                "{name}: {error}"
            );
            assert!(!host_initialized(&env.home, &store).await.unwrap());
            assert!(
                store
                    .documents()
                    .read(&trust_doc_key())
                    .await
                    .unwrap()
                    .is_none()
            );
            assert!(load_host_seed(store.keys()).await.unwrap().is_none());
        }

        let file = write_roots_file(dir.path(), &[valid_root.clone()]);
        let runtime = initialize_main_with_components_and_trust_roots(
            paths(&env.home),
            providers,
            &store,
            TrustRootSource::File(file),
        )
        .await
        .unwrap();
        assert!(runtime.trust_roots().await.unwrap().contains(&valid_root));
    }

    #[tokio::test]
    async fn trust_roots_write_failure_aborts_initialization() {
        let dir = tempfile::tempdir().unwrap();
        let env = StoreEnv::new(dir.path());
        let inner_documents =
            Arc::new(FileDocumentStore::new(dir.path().join("documents"), &env.password).unwrap());
        let failing = Arc::new(FailingDocumentStore {
            inner: inner_documents,
            fail_puts: AtomicBool::new(true),
        });
        let credentials = Arc::new(crate::vc::FileCredentialStore::new(
            dir.path().join("credentials"),
            Some(env.password.clone()),
        ));
        let store = DidStore::from_parts_with_scope(
            Arc::new(MemoryKeystore::new()),
            credentials,
            failing.clone(),
            env.config.scope.clone(),
        );
        let providers = vec![provider("test.first", Some("first"))];
        let file = write_roots_file(dir.path(), &[root_did(0x74)]);
        let error = initialize_main_with_components_and_trust_roots(
            paths(&env.home),
            providers.clone(),
            &store,
            TrustRootSource::File(file.clone()),
        )
        .await
        .expect_err("trust-roots write failure must abort initialization");
        assert!(matches!(error, DidSdkError::HostTrustRootsInvalid(_)));
        assert!(!host_initialized(&env.home, &store).await.unwrap());
        assert!(load_host_seed(store.keys()).await.unwrap().is_none());
        assert!(
            store
                .documents()
                .read(&trust_doc_key())
                .await
                .unwrap()
                .is_none()
        );

        failing.fail_puts.store(false, Ordering::SeqCst);
        let runtime = initialize_main_with_components_and_trust_roots(
            paths(&env.home),
            providers,
            &store,
            TrustRootSource::File(file),
        )
        .await
        .unwrap();
        assert_eq!(runtime.trust_roots().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn missing_or_empty_trust_roots_document_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let env = StoreEnv::new(dir.path());
        let store = env.open();
        let providers = vec![provider("test.first", Some("first"))];
        let file = write_roots_file(dir.path(), &[root_did(0x75)]);
        let runtime = initialize_main_with_components_and_trust_roots(
            paths(&env.home),
            providers.clone(),
            &store,
            TrustRootSource::File(file),
        )
        .await
        .unwrap();
        drop(runtime);

        let original = store
            .documents()
            .read(&trust_doc_key())
            .await
            .unwrap()
            .unwrap();
        store.documents().delete(&trust_doc_key()).await.unwrap();
        let error = open_main_with_components(paths(&env.home), providers.clone(), &store)
            .await
            .expect_err("missing trust-roots document must fail closed");
        assert!(matches!(error, DidSdkError::HostTrustRootsInvalid(_)));
        assert!(matches!(
            host_trust_roots(&env.home, &store).await,
            Err(DidSdkError::HostTrustRootsInvalid(_))
        ));

        let mut document: serde_json::Value = serde_json::from_slice(&original.payload).unwrap();
        document["root_dids"] = serde_json::json!([]);
        put_trust_doc(&store, &document).await;
        let error = open_main_with_components(paths(&env.home), providers, &store)
            .await
            .expect_err("empty trust-root set must fail closed");
        assert!(matches!(error, DidSdkError::HostTrustRootsInvalid(_)));
    }

    #[tokio::test]
    async fn replace_trust_roots_is_main_only_and_replaces_the_whole_set() {
        let dir = tempfile::tempdir().unwrap();
        let env = StoreEnv::new(dir.path());
        let store = env.open();
        let providers = vec![provider("test.first", Some("first"))];
        let file = write_roots_file(dir.path(), &[root_did(0x76)]);
        let runtime = initialize_main_with_components_and_trust_roots(
            paths(&env.home),
            providers.clone(),
            &store,
            TrustRootSource::File(file),
        )
        .await
        .unwrap();

        let replacement = AnchorProofRoots::from_dids([root_did(0x77), root_did(0x78)]).unwrap();
        runtime
            .replace_trust_roots(replacement.clone())
            .await
            .unwrap();
        let expected: std::collections::BTreeSet<String> =
            replacement.iter().map(str::to_owned).collect();
        assert_eq!(trust_roots_set(&runtime).await, expected);
        let document = read_trust_doc(&store).await;
        assert_eq!(document["host_did"], runtime.host_did());
        assert_eq!(document["root_dids"].as_array().unwrap().len(), 2);

        let empty_error = runtime
            .replace_trust_roots(AnchorProofRoots::new())
            .await
            .expect_err("an empty replacement set must be rejected");
        assert!(matches!(empty_error, DidSdkError::HostTrustRootsInvalid(_)));
        assert_eq!(trust_roots_set(&runtime).await, expected);

        let session = runtime.issue_child_session().unwrap();
        let child = HostRuntime::from_child_session(session).unwrap();
        let child_replacement = AnchorProofRoots::from_dids([root_did(0x79)]).unwrap();
        let child_error = child
            .replace_trust_roots(child_replacement)
            .await
            .expect_err("a Host child must not replace trust roots");
        assert!(matches!(child_error, DidSdkError::HostTrustRootsNotAllowed));
        assert!(child.trust_roots().await.is_err());
        assert_eq!(trust_roots_set(&runtime).await, expected);
        drop(child);
        drop(runtime);
        drop(store);

        let reopened = open_main_with_components(paths(&env.home), providers, &env.open())
            .await
            .unwrap();
        assert_eq!(trust_roots_set(&reopened).await, expected);
    }

    #[tokio::test]
    async fn rotation_keeps_the_old_trust_roots_signature_valid() {
        let dir = tempfile::tempdir().unwrap();
        let env = StoreEnv::new(dir.path());
        let store = env.open();
        let providers = vec![provider("test.first", Some("first"))];
        let first_root = root_did(0x7a);
        let second_root = root_did(0x7b);
        let file = write_roots_file(dir.path(), &[first_root.clone()]);
        let runtime = initialize_main_with_components_and_trust_roots(
            paths(&env.home),
            providers.clone(),
            &store,
            TrustRootSource::File(file),
        )
        .await
        .unwrap();
        let old_did = runtime.host_did();
        let old_document = read_trust_doc(&store).await;
        let old_bytes = serde_json::to_vec(&old_document).unwrap();

        let rotated = runtime.rotate().await.unwrap();
        assert_ne!(rotated.host_did, old_did);
        let after_rotation = read_trust_doc(&store).await;
        assert_eq!(after_rotation["host_did"], old_did.as_str());
        assert_eq!(after_rotation["generation"], 1);
        assert_eq!(serde_json::to_vec(&after_rotation).unwrap(), old_bytes);
        assert_eq!(
            trust_roots_set(&runtime).await,
            roots_set(std::slice::from_ref(&first_root))
        );

        drop(runtime);
        drop(store);
        let reopened_store = env.open();
        let reopened =
            open_main_with_components(paths(&env.home), providers.clone(), &reopened_store)
                .await
                .unwrap();
        assert_eq!(reopened.host_did(), rotated.host_did);
        assert_eq!(
            trust_roots_set(&reopened).await,
            roots_set(std::slice::from_ref(&first_root))
        );
        assert_eq!(
            serde_json::to_vec(&read_trust_doc(&reopened_store).await).unwrap(),
            old_bytes
        );

        let replacement = AnchorProofRoots::from_dids([second_root.clone()]).unwrap();
        reopened.replace_trust_roots(replacement).await.unwrap();
        let document = read_trust_doc(&reopened_store).await;
        assert_eq!(document["host_did"], rotated.host_did.as_str());
        assert_eq!(document["generation"], 2);
        assert_eq!(
            document["root_dids"],
            serde_json::json!([second_root.clone()])
        );
        assert_eq!(
            trust_roots_set(&reopened).await,
            roots_set(std::slice::from_ref(&second_root))
        );
        drop(reopened);
        drop(reopened_store);

        let reopened_store = env.open();
        let reopened = open_main_with_components(paths(&env.home), providers, &reopened_store)
            .await
            .unwrap();
        assert_eq!(
            trust_roots_set(&reopened).await,
            roots_set(std::slice::from_ref(&second_root))
        );
        assert_eq!(read_trust_doc(&reopened_store).await["generation"], 2);
    }

    #[tokio::test]
    async fn tampered_trust_roots_document_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let env = StoreEnv::new(dir.path());
        let store = env.open();
        let providers = vec![provider("test.first", Some("first"))];
        let file = write_roots_file(dir.path(), &[root_did(0x7c)]);
        let runtime = initialize_main_with_components_and_trust_roots(
            paths(&env.home),
            providers.clone(),
            &store,
            TrustRootSource::File(file),
        )
        .await
        .unwrap();
        drop(runtime);

        let mut document = read_trust_doc(&store).await;
        document["root_dids"] = serde_json::json!([root_did(0x7d)]);
        put_trust_doc(&store, &document).await;
        let error = open_main_with_components(paths(&env.home), providers, &store)
            .await
            .expect_err("tampered trust roots must fail closed");
        assert!(matches!(error, DidSdkError::HostTrustRootsInvalid(_)));
        assert!(host_trust_roots(&env.home, &store).await.is_err());
    }

    #[tokio::test]
    async fn host_scope_has_exactly_one_trust_roots_document() {
        let dir = tempfile::tempdir().unwrap();
        let env = StoreEnv::new(dir.path());
        let store = env.open();
        let providers = vec![provider("test.first", Some("first"))];
        let file = write_roots_file(dir.path(), &[root_did(0x7e)]);
        let runtime = initialize_main_with_components_and_trust_roots(
            paths(&env.home),
            providers,
            &store,
            TrustRootSource::File(file),
        )
        .await
        .unwrap();
        let kind = DocumentKind::new(trust_roots::HOST_TRUST_ROOTS_DOCUMENT_KIND).unwrap();
        assert_eq!(store.documents().list(&kind).await.unwrap().len(), 1);
        runtime
            .replace_trust_roots(AnchorProofRoots::from_dids([root_did(0x7f)]).unwrap())
            .await
            .unwrap();
        assert_eq!(store.documents().list(&kind).await.unwrap().len(), 1);

        let document = read_trust_doc(&store).await;
        let mut keys: Vec<String> = document.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        assert_eq!(
            keys,
            vec![
                "generation",
                "host_did",
                "host_id",
                "root_dids",
                "schema",
                "signature",
            ]
        );

        let other_home = dir.path().join("other-home");
        std::fs::create_dir_all(&other_home).unwrap();
        let other_config = StoreConfig {
            root: dir.path().join("other-store"),
            scope: StoreScope::for_host_home(&other_home).unwrap(),
        };
        let other_store = DidStore::open_file(&other_config, &env.password).unwrap();
        let error = host_trust_roots(&env.home, &other_store)
            .await
            .expect_err("a non-Host store scope must be rejected for trust-roots reads");
        assert!(matches!(error, DidSdkError::HostStateInvalid(_)));
    }

    #[tokio::test]
    async fn failed_replace_keeps_the_previous_trust_roots() {
        let dir = tempfile::tempdir().unwrap();
        let env = StoreEnv::new(dir.path());
        let inner_documents =
            Arc::new(FileDocumentStore::new(dir.path().join("documents"), &env.password).unwrap());
        let failing = Arc::new(FailingDocumentStore {
            inner: inner_documents,
            fail_puts: AtomicBool::new(false),
        });
        let credentials = Arc::new(crate::vc::FileCredentialStore::new(
            dir.path().join("credentials"),
            Some(env.password.clone()),
        ));
        let store = DidStore::from_parts_with_scope(
            Arc::new(MemoryKeystore::new()),
            credentials,
            failing.clone(),
            env.config.scope.clone(),
        );
        let providers = vec![provider("test.first", Some("first"))];
        let file = write_roots_file(dir.path(), &[root_did(0x80)]);
        let runtime = initialize_main_with_components_and_trust_roots(
            paths(&env.home),
            providers,
            &store,
            TrustRootSource::File(file),
        )
        .await
        .unwrap();
        let before = trust_roots_set(&runtime).await;

        failing.fail_puts.store(true, Ordering::SeqCst);
        let error = runtime
            .replace_trust_roots(AnchorProofRoots::from_dids([root_did(0x81)]).unwrap())
            .await
            .expect_err("a failed trust-roots write must not change the set");
        assert!(matches!(error, DidSdkError::HostTrustRootsInvalid(_)));
        assert_eq!(trust_roots_set(&runtime).await, before);

        failing.fail_puts.store(false, Ordering::SeqCst);
        runtime
            .replace_trust_roots(AnchorProofRoots::from_dids([root_did(0x82)]).unwrap())
            .await
            .unwrap();
        assert_ne!(trust_roots_set(&runtime).await, before);
    }

    struct FailingDocumentStore {
        inner: Arc<dyn DocumentStore>,
        fail_puts: AtomicBool,
    }

    #[async_trait::async_trait]
    impl DocumentStore for FailingDocumentStore {
        async fn read(&self, key: &DocumentKey) -> Result<Option<StoredDocument>, DidSdkError> {
            self.inner.read(key).await
        }

        async fn put(&self, key: &DocumentKey, bytes: &[u8]) -> Result<(), DidSdkError> {
            if self.fail_puts.load(Ordering::SeqCst) {
                return Err(DidSdkError::BackendUnavailable(
                    "injected document write failure".into(),
                ));
            }
            self.inner.put(key, bytes).await
        }

        async fn delete(&self, key: &DocumentKey) -> Result<(), DidSdkError> {
            self.inner.delete(key).await
        }

        async fn list(&self, kind: &DocumentKind) -> Result<Vec<DocumentMeta>, DidSdkError> {
            self.inner.list(kind).await
        }
    }
}
