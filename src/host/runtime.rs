//! Host runtime: host-home ownership, HostSeed/HostID state, and HostDID lifecycle.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex, RwLock as StdRwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::DidSdkError;
use crate::keyvault_core::fsutil::{self, FileLock, LockMode};

use super::context::HostContext;
use super::fingerprint::{
    HostFingerprintProvider, default_provider_chain, resolve_selected_fingerprint,
    select_initial_fingerprint,
};
use super::identity::{
    HOST_ROOT_SCHEME, HostDidSeed, derive_host_did_seed, derive_host_id, derive_host_root_hash,
    generate_host_seed, generate_key_nonce, host_did_from_seed,
};
use super::key_binding::{
    HOST_KEY_BINDING_PROFILE, HostKeyBinding, sign_current_generation, sign_rotation, verify_chain,
};
use super::proof::{HostExecutionProof, sign_host_execution_proof};
use super::seed::{FileHostSeedStore, HostSeed, HostSeedStore};

pub(crate) const HOST_STATE_DIR: &str = ".aimail-host";
const HOST_STATE_FILE: &str = "host-state.json";
const HOST_SEED_FILE: &str = "host.seed";
const HOST_HOME_LOCK_FILE: &str = "home.lock";
const HOST_SESSIONS_DIR: &str = "sessions";
const HOST_STATE_VERSION: u8 = 1;
const HOST_CHILD_SESSION_VERSION: u8 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HostState {
    version: u8,
    host_id: String,
    host_root_scheme: u32,
    host_key_bindings: Vec<HostKeyBinding>,
}

#[derive(Clone)]
pub(crate) struct HostPaths {
    home: PathBuf,
    runtime_dir: PathBuf,
    state_file: PathBuf,
    seed_file: PathBuf,
    home_lock: PathBuf,
    sessions_dir: PathBuf,
}

impl HostPaths {
    pub(crate) fn new(home: PathBuf) -> Self {
        let runtime_dir = home.join(HOST_STATE_DIR);
        Self {
            state_file: runtime_dir.join(HOST_STATE_FILE),
            seed_file: runtime_dir.join(HOST_SEED_FILE),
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
    mode: HostRuntimeMode,
    identity: StdRwLock<RuntimeIdentity>,
    mutations: StdMutex<()>,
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
    /// Create a new Host in an explicit host home.
    ///
    /// This is the only operation that generates a HostSeed. It fails if Host state or a HostSeed
    /// already exists; opening an existing Host must use [`HostRuntime::open_main`].
    pub async fn initialize_main(host_home: impl AsRef<Path>) -> Result<Self, DidSdkError> {
        let canonical_home = canonicalize_host_home(host_home.as_ref())?;
        let paths = HostPaths::new(canonical_home);
        let seed_store: Arc<dyn HostSeedStore> =
            Arc::new(FileHostSeedStore::new(paths.seed_file.clone()));
        initialize_main_with_components(paths, default_provider_chain(), seed_store).await
    }

    /// Open an existing Host in a host home.
    ///
    /// Missing or corrupt state never triggers automatic Host creation or a new HostSeed.
    pub async fn open_main(host_home: impl AsRef<Path>) -> Result<Self, DidSdkError> {
        let canonical_home = canonicalize_host_home(host_home.as_ref())?;
        let paths = HostPaths::new(canonical_home);
        let seed_store: Arc<dyn HostSeedStore> =
            Arc::new(FileHostSeedStore::new(paths.seed_file.clone()));
        open_main_with_components(paths, default_provider_chain(), seed_store).await
    }

    /// Initialize a Host with explicitly injected providers and seed storage.
    ///
    /// This entry point is compiled only with the `test-host-provider` feature for test and
    /// development adapters. Production Hosts must use [`HostRuntime::initialize_main`].
    #[cfg(feature = "test-host-provider")]
    pub async fn initialize_main_with_providers(
        host_home: impl AsRef<Path>,
        providers: Vec<Arc<dyn HostFingerprintProvider>>,
        seed_store: Arc<dyn HostSeedStore>,
    ) -> Result<Self, DidSdkError> {
        let canonical_home = canonicalize_host_home(host_home.as_ref())?;
        initialize_main_with_components(HostPaths::new(canonical_home), providers, seed_store).await
    }

    /// Open a Host with explicitly injected providers and seed storage.
    ///
    /// This entry point is compiled only with the `test-host-provider` feature for test and
    /// development adapters. Production Hosts must use [`HostRuntime::open_main`].
    #[cfg(feature = "test-host-provider")]
    pub async fn open_main_with_providers(
        host_home: impl AsRef<Path>,
        providers: Vec<Arc<dyn HostFingerprintProvider>>,
        seed_store: Arc<dyn HostSeedStore>,
    ) -> Result<Self, DidSdkError> {
        let canonical_home = canonicalize_host_home(host_home.as_ref())?;
        open_main_with_components(HostPaths::new(canonical_home), providers, seed_store).await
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
    pub fn rotate(&self) -> Result<HostKeyBinding, DidSdkError> {
        let _guard = self
            .inner
            .mutations
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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

        let paths = HostPaths::new(self.inner.host_home.clone());
        let state = HostState {
            version: HOST_STATE_VERSION,
            host_id: self.inner.host_id.clone(),
            host_root_scheme: HOST_ROOT_SCHEME,
            host_key_bindings: next_chain.clone(),
        };
        persist_state(&paths, &state)?;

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
        let _guard = self
            .inner
            .mutations
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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
            mode: HostRuntimeMode::Child {
                _session_lease: session_lease,
            },
            identity: StdRwLock::new(RuntimeIdentity {
                host_key_bindings: vec![binding],
                current_key_seed: session.host_did_seed,
            }),
            mutations: StdMutex::new(()),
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
pub(crate) async fn initialize_main_with_components(
    paths: HostPaths,
    providers: Vec<Arc<dyn HostFingerprintProvider>>,
    seed_store: Arc<dyn HostSeedStore>,
) -> Result<HostRuntime, DidSdkError> {
    ensure_runtime_dir(&paths)?;
    let home_lock = acquire_home_lock(&paths)?;
    ensure_no_active_child_sessions(&paths)?;

    if paths.state_file.exists() {
        return Err(DidSdkError::HostStateInvalid(
            "Host state already exists; use open, not initialize".into(),
        ));
    }
    if seed_store.load().await?.is_some() {
        return Err(DidSdkError::HostStateInvalid(
            "HostSeed exists without Host state; explicit rebuild is required".into(),
        ));
    }

    let fingerprint = select_initial_fingerprint(&providers, &paths.home)?;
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
        version: HOST_STATE_VERSION,
        host_id: host_id.clone(),
        host_root_scheme: HOST_ROOT_SCHEME,
        host_key_bindings: chain.clone(),
    };
    persist_state(&paths, &state)?;
    if let Err(error) = seed_store.store(&host_seed).await {
        let _ = std::fs::remove_file(&paths.state_file);
        return Err(error);
    }

    let inner = HostRuntimeInner {
        host_id,
        host_home: paths.home,
        host_root_hash,
        mode: HostRuntimeMode::Main {
            host_seed,
            _home_lock: home_lock,
        },
        identity: StdRwLock::new(RuntimeIdentity {
            host_key_bindings: chain,
            current_key_seed: did_seed,
        }),
        mutations: StdMutex::new(()),
    };
    Ok(HostRuntime {
        inner: Arc::new(inner),
    })
}

/// Internal component-injected opener used by the Host core tests and trusted adapters.
pub(crate) async fn open_main_with_components(
    paths: HostPaths,
    providers: Vec<Arc<dyn HostFingerprintProvider>>,
    seed_store: Arc<dyn HostSeedStore>,
) -> Result<HostRuntime, DidSdkError> {
    ensure_runtime_dir(&paths)?;
    let home_lock = acquire_home_lock(&paths)?;
    ensure_no_active_child_sessions(&paths)?;

    let state_bytes = std::fs::read(&paths.state_file).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            DidSdkError::HostStateInvalid(
                "Host state is missing; Host initialization requires explicit bootstrap".into(),
            )
        } else {
            DidSdkError::HostStateInvalid(format!(
                "read Host state {}: {error}",
                paths.state_file.display()
            ))
        }
    })?;
    let state: HostState = serde_json::from_slice(&state_bytes)
        .map_err(|error| DidSdkError::HostStateInvalid(format!("parse Host state: {error}")))?;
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

    let host_seed = seed_store.load().await?.ok_or_else(|| {
        DidSdkError::HostSeedUnavailable(
            "HostSeed is missing; Host identity cannot be reopened".into(),
        )
    })?;
    let fingerprint =
        resolve_selected_fingerprint(&current.host_fingerprint_provider, &providers, &paths.home)?;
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
        mode: HostRuntimeMode::Main {
            host_seed,
            _home_lock: home_lock,
        },
        identity: StdRwLock::new(RuntimeIdentity {
            host_key_bindings: state.host_key_bindings,
            current_key_seed,
        }),
        mutations: StdMutex::new(()),
    };
    Ok(HostRuntime {
        inner: Arc::new(inner),
    })
}

fn validate_host_state_shape(state: &HostState) -> Result<(), DidSdkError> {
    if state.version != HOST_STATE_VERSION {
        return Err(DidSdkError::HostStateInvalid(format!(
            "unsupported Host state version: {}",
            state.version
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
    Ok(())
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

fn persist_state(paths: &HostPaths, state: &HostState) -> Result<(), DidSdkError> {
    let bytes = serde_json::to_vec(state)
        .map_err(|error| DidSdkError::HostStateInvalid(format!("serialize Host state: {error}")))?;
    fsutil::atomic_write(&paths.state_file, &bytes).map_err(|error| {
        DidSdkError::BackendUnavailable(format!(
            "write Host state {}: {error}",
            paths.state_file.display()
        ))
    })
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
    use crate::host::seed::MemoryHostSeedStore;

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
        let paths = HostPaths::new(std::fs::canonicalize(dir.path()).unwrap());
        let runtime = initialize_main_with_components(
            paths,
            vec![Arc::new(FixedProvider)],
            Arc::new(MemoryHostSeedStore::new()),
        )
        .await
        .unwrap();
        (runtime, dir)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::*;
    use crate::host::fingerprint::HostFingerprintProvider;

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

    fn seed_path(home: &Path) -> PathBuf {
        home.join(HOST_STATE_DIR).join("test-host.seed")
    }

    fn file_seed_store(home: &Path) -> Arc<dyn HostSeedStore> {
        Arc::new(FileHostSeedStore::new(seed_path(home)))
    }

    #[tokio::test]
    async fn open_requires_explicit_initialization() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let providers = vec![provider("test.first", Some("first"))];
        let error = open_main_with_components(paths(home), providers, file_seed_store(home))
            .await
            .expect_err("open must not create a Host");
        assert!(matches!(error, DidSdkError::HostStateInvalid(_)));
    }

    #[tokio::test]
    async fn initialize_open_and_sign_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let providers = vec![provider("test.first", Some("first"))];
        let runtime =
            initialize_main_with_components(paths(home), providers.clone(), file_seed_store(home))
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
        drop(runtime);

        let reopened = open_main_with_components(paths(home), providers, file_seed_store(home))
            .await
            .unwrap();
        assert_eq!(reopened.host_id(), host_id);
        assert_eq!(reopened.host_did(), host_did);
        assert_eq!(reopened.current_generation(), 1);
    }

    #[tokio::test]
    async fn initialize_refuses_existing_state_or_seed() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let providers = vec![provider("test.first", Some("first"))];
        let runtime =
            initialize_main_with_components(paths(home), providers.clone(), file_seed_store(home))
                .await
                .unwrap();
        drop(runtime);
        let error = initialize_main_with_components(paths(home), providers, file_seed_store(home))
            .await
            .expect_err("second initialization must fail");
        assert!(matches!(error, DidSdkError::HostStateInvalid(_)));

        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let store = file_seed_store(home);
        store.store(&Zeroizing::new([3u8; 32])).await.unwrap();
        let error = initialize_main_with_components(
            paths(home),
            vec![provider("test.first", Some("first"))],
            store,
        )
        .await
        .expect_err("seed without state must fail");
        assert!(matches!(error, DidSdkError::HostStateInvalid(_)));
    }

    #[tokio::test]
    async fn open_uses_selected_provider_and_does_not_fall_back() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let first_selection = vec![
            provider("test.first", None),
            provider("test.second", Some("second")),
        ];
        let runtime =
            initialize_main_with_components(paths(home), first_selection, file_seed_store(home))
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
        let error = open_main_with_components(paths(home), providers, file_seed_store(home))
            .await
            .expect_err("selected provider must not fall back");
        assert!(matches!(error, DidSdkError::HostFingerprintUnavailable(_)));
    }

    #[tokio::test]
    async fn rotation_persists_chain_and_new_key() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let providers = vec![provider("test.first", Some("first"))];
        let runtime =
            initialize_main_with_components(paths(home), providers.clone(), file_seed_store(home))
                .await
                .unwrap();
        let old_did = runtime.host_did();
        let next = runtime.rotate().unwrap();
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
        drop(runtime);

        let reopened = open_main_with_components(paths(home), providers, file_seed_store(home))
            .await
            .unwrap();
        assert_eq!(reopened.current_generation(), 2);
        assert_eq!(reopened.host_key_binding_chain().len(), 2);
        assert_eq!(reopened.host_did(), next.host_did);
    }

    #[tokio::test]
    async fn sign_execution_binds_current_host_key() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let providers = vec![provider("test.first", Some("first"))];
        let runtime =
            initialize_main_with_components(paths(home), providers, file_seed_store(home))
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
        let rotated = runtime.rotate().unwrap();
        assert!(proof.verify(b"payload", &rotated).is_err());
        assert!(proof.verify(b"payload", &binding).is_ok());
    }

    #[tokio::test]
    async fn child_session_inherits_host_identity_and_cannot_rotate() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let providers = vec![provider("test.first", Some("first"))];
        let main =
            initialize_main_with_components(paths(home), providers.clone(), file_seed_store(home))
                .await
                .unwrap();
        let session = main.issue_child_session().unwrap();
        let child = HostRuntime::from_child_session(session).unwrap();
        assert_eq!(child.host_id(), main.host_id());
        assert_eq!(child.host_did(), main.host_did());
        assert!(!child.is_main());
        assert!(matches!(
            child.rotate(),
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
        let home = dir.path();
        let providers = vec![provider("test.first", Some("first"))];
        let main =
            initialize_main_with_components(paths(home), providers.clone(), file_seed_store(home))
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
        let error =
            open_main_with_components(paths(home), providers.clone(), file_seed_store(home))
                .await
                .expect_err("a child session must block a new main");
        assert!(matches!(error, DidSdkError::HostHomeInUse(_)));
        drop(child);
        let reopened = open_main_with_components(paths(home), providers, file_seed_store(home))
            .await
            .unwrap();
        assert_eq!(reopened.host_id(), expected_host_id);
    }

    #[tokio::test]
    async fn missing_seed_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let providers = vec![provider("test.first", Some("first"))];
        let runtime =
            initialize_main_with_components(paths(home), providers.clone(), file_seed_store(home))
                .await
                .unwrap();
        drop(runtime);
        std::fs::remove_file(seed_path(home)).unwrap();
        let error = open_main_with_components(paths(home), providers, file_seed_store(home))
            .await
            .expect_err("missing seed must fail");
        assert!(matches!(error, DidSdkError::HostSeedUnavailable(_)));
    }

    #[tokio::test]
    async fn child_session_round_trips_and_rejects_tampering() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let providers = vec![provider("test.first", Some("first"))];
        let main = initialize_main_with_components(paths(home), providers, file_seed_store(home))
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
}
