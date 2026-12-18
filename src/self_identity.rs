//! 本地自我身份生命周期（ID=DID 模式）。
//!
//! 本模块只负责本地 key/DID 生命周期；ServiceID、authority、delegation 等
//! 服务侧语义由 provider 及其实现方提供。

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex as StdMutex, RwLock as StdRwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_lock::Mutex as AsyncMutex;
use async_trait::async_trait;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::core::map_vault_err;
use crate::error::DidSdkError;
use crate::keyvault_core::fsutil::run_blocking;
use crate::keyvault_core::{KeyAlgorithm, KeyId, KeyNamespace, KeyVault, KeyVaultError, PublicKey};

const REFRESH_INTERVAL: Duration = Duration::from_secs(5);

/// 本地自我身份状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SelfIdentityState {
    /// 当前身份。
    Active,
    /// 轮换或切换后进入历史、仍可重新激活的身份。
    Inactive,
    /// 已明确撤销（或发现 key 丢失/绑定失效）的身份，不可再激活。
    Revoked,
}

/// 一个本地自我身份。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelfIdentity {
    /// ID=DID 模式下等于 active_did。
    pub self_id: String,
    /// 当前 active 的 DID。
    pub active_did: String,
    /// 当前 DID 对应的 KeyVault key。
    pub key_id: KeyId,
    /// host opaque label。
    pub label: Option<String>,
    /// 身份状态。
    pub state: SelfIdentityState,
    /// 创建时间（Unix 秒）。
    pub created_at: u64,
    /// 更新时间（Unix 秒）。
    pub updated_at: u64,
}

impl Serialize for SelfIdentity {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Wire<'a> {
            self_id: &'a str,
            active_did: &'a str,
            key_id: &'a str,
            label: Option<&'a str>,
            state: SelfIdentityState,
            created_at: u64,
            updated_at: u64,
        }

        Wire {
            self_id: &self.self_id,
            active_did: &self.active_did,
            key_id: &self.key_id.0,
            label: self.label.as_deref(),
            state: self.state,
            created_at: self.created_at,
            updated_at: self.updated_at,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for SelfIdentity {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Wire {
            self_id: String,
            active_did: String,
            key_id: String,
            label: Option<String>,
            state: SelfIdentityState,
            created_at: u64,
            updated_at: u64,
        }

        let wire = Wire::deserialize(deserializer)?;
        Ok(Self {
            self_id: wire.self_id,
            active_did: wire.active_did,
            key_id: KeyId(wire.key_id),
            label: wire.label,
            state: wire.state,
            created_at: wire.created_at,
            updated_at: wire.updated_at,
        })
    }
}

/// provider 返回的只读 binding view（不是签名凭证）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfIdentityBindingView {
    /// 稳定 ID（ID=DID 模式下为 DID）。
    pub self_id: String,
    /// 绑定的 DID。
    pub did: String,
    /// provider 解释的角色。
    pub role: String,
    /// 有效期（Unix 秒；None 表示不过期）。
    pub valid_until: Option<u64>,
    /// 委托 epoch。
    pub epoch: u64,
}

/// binding 验证结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfIdentityBindingVerification {
    /// 是否有效。
    pub valid: bool,
    /// 失败原因（可选）。
    pub reason: Option<String>,
}

/// 稳定 ID/服务侧 binding 扩展点。
#[async_trait]
pub trait SelfIdentityBindingProvider: Send + Sync {
    /// 返回某稳定 ID 的 binding 视图。
    async fn bindings(&self, self_id: &str) -> Result<Vec<SelfIdentityBindingView>, DidSdkError>;

    /// 验证不透明 credential（由 chain-sdk 解释/验签）。
    async fn verify_binding(
        &self,
        self_id: &str,
        did: &str,
        credential: &[u8],
    ) -> Result<SelfIdentityBindingVerification, DidSdkError>;
}

/// 持久化 self identity 元数据的存储接口。
#[async_trait]
pub trait SelfIdentityStateStore: Send + Sync {
    /// 读取状态；`None` 表示尚未保存过状态。
    async fn load(&self) -> Result<Option<Vec<u8>>, DidSdkError>;
    /// 原子保存状态，并比较当前存储的 revision。
    ///
    /// 尚无状态时 `expected_revision` 为 `0`。`state` 必须是包含顶层
    /// `revision = expected_revision + 1` 的 JSON；如果当前持久化版本不等于
    /// `expected_revision`，必须返回 [`DidSdkError::SelfIdentityStateConflict`]
    /// 且不写入。
    async fn save(&self, expected_revision: u64, state: &[u8]) -> Result<(), DidSdkError>;
}

/// 进程内状态存储，仅用于测试和显式内存模式。
#[derive(Default)]
pub struct MemorySelfIdentityStateStore {
    state: StdMutex<Option<Vec<u8>>>,
}

impl MemorySelfIdentityStateStore {
    /// 创建空的内存状态存储。
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl SelfIdentityStateStore for MemorySelfIdentityStateStore {
    async fn load(&self) -> Result<Option<Vec<u8>>, DidSdkError> {
        Ok(self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone())
    }

    async fn save(&self, expected_revision: u64, state: &[u8]) -> Result<(), DidSdkError> {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let current = match guard.as_deref() {
            Some(bytes) => state_revision(bytes)?,
            None => 0,
        };
        if current != expected_revision {
            return Err(DidSdkError::SelfIdentityStateConflict);
        }
        if state_revision(state)? != expected_revision + 1 {
            return Err(DidSdkError::InvalidArgument(
                "self identity state revision must increment by one".into(),
            ));
        }
        *guard = Some(state.to_vec());
        Ok(())
    }
}

/// 文件状态存储；写入使用 0600 原子写。
pub struct FileSelfIdentityStateStore {
    path: PathBuf,
    lock: Arc<StdMutex<()>>,
}

impl FileSelfIdentityStateStore {
    /// 在指定路径创建状态文件存储。
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            lock: Arc::new(StdMutex::new(())),
        }
    }

    /// 返回状态文件路径。
    pub fn path(&self) -> &std::path::Path {
        &self.path
    }
}

#[async_trait]
impl SelfIdentityStateStore for FileSelfIdentityStateStore {
    async fn load(&self) -> Result<Option<Vec<u8>>, DidSdkError> {
        let path = self.path.clone();
        let display_path = self.path.clone();
        run_blocking(move || read_identity_state_file(&path))
            .await
            .map_err(|error| {
                DidSdkError::BackendUnavailable(format!(
                    "read self identity state {}: blocking task failed: {error}",
                    display_path.display()
                ))
            })?
    }

    async fn save(&self, expected_revision: u64, state: &[u8]) -> Result<(), DidSdkError> {
        let path = self.path.clone();
        let display_path = self.path.clone();
        let lock = Arc::clone(&self.lock);
        let state = state.to_vec();
        run_blocking(move || save_identity_state_file(&path, &lock, expected_revision, &state))
            .await
            .map_err(|error| {
                DidSdkError::BackendUnavailable(format!(
                    "write self identity state {}: blocking task failed: {error}",
                    display_path.display()
                ))
            })?
    }
}

fn read_identity_state_file(path: &std::path::Path) -> Result<Option<Vec<u8>>, DidSdkError> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(DidSdkError::BackendUnavailable(format!(
            "read self identity state {}: {error}",
            path.display()
        ))),
    }
}

fn save_identity_state_file(
    path: &std::path::Path,
    lock: &StdMutex<()>,
    expected_revision: u64,
    state: &[u8],
) -> Result<(), DidSdkError> {
    let _guard = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let lock_path = path.with_file_name(format!(
        "{}.lock",
        path.file_name().unwrap_or_default().to_string_lossy()
    ));
    let _os_lock = crate::keyvault_core::fsutil::acquire_lock(
        &lock_path,
        crate::keyvault_core::fsutil::LockMode::Exclusive,
    )
    .map_err(|error| {
        DidSdkError::BackendUnavailable(format!(
            "lock self identity state {}: {error}",
            path.display()
        ))
    })?;
    let current = match std::fs::read(path) {
        Ok(bytes) => state_revision(&bytes)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => 0,
        Err(error) => {
            return Err(DidSdkError::BackendUnavailable(format!(
                "read self identity state {}: {error}",
                path.display()
            )));
        }
    };
    if current != expected_revision {
        return Err(DidSdkError::SelfIdentityStateConflict);
    }
    if state_revision(state)? != expected_revision + 1 {
        return Err(DidSdkError::InvalidArgument(
            "self identity state revision must increment by one".into(),
        ));
    }
    crate::storage::atomic_write(path, state).map_err(|error| {
        DidSdkError::BackendUnavailable(format!(
            "write self identity state {}: {error}",
            path.display()
        ))
    })
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct ManagerState {
    identities: HashMap<String, SelfIdentity>,
    history: HashMap<String, Vec<SelfIdentity>>,
    #[serde(default)]
    lineages: HashMap<String, String>,
    #[serde(default)]
    revision: u64,
}

/// 本地自我身份生命周期管理器。
///
/// 状态通过 `SelfIdentityStateStore` 持久化；ID=DID 模式下 `self_id == active_did`。
pub struct SelfIdentityManager {
    vault: Arc<dyn KeyVault>,
    namespace: KeyNamespace,
    provider: Option<Arc<dyn SelfIdentityBindingProvider>>,
    store: Arc<dyn SelfIdentityStateStore>,
    state: StdRwLock<ManagerState>,
    last_refresh: StdRwLock<Option<Instant>>,
    mutations: AsyncMutex<()>,
}

impl SelfIdentityManager {
    /// 打开管理器：加载并校验持久化状态，再与当前 KeyVault 做一次一致性检查。
    pub async fn open(
        vault: Arc<dyn KeyVault>,
        namespace: KeyNamespace,
        provider: Option<Arc<dyn SelfIdentityBindingProvider>>,
        store: Arc<dyn SelfIdentityStateStore>,
    ) -> Result<Self, DidSdkError> {
        let manager = Self {
            vault,
            namespace,
            provider,
            store,
            state: StdRwLock::new(ManagerState::default()),
            last_refresh: StdRwLock::new(None),
            mutations: AsyncMutex::new(()),
        };
        if let Some(bytes) = manager.store.load().await? {
            let state: ManagerState = serde_json::from_slice(&bytes).map_err(|error| {
                DidSdkError::InvalidArgument(format!("decode self identity state: {error}"))
            })?;
            manager.validate_state_structure(&state)?;
            *manager
                .state
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = state;
            manager.refresh_from_vault_always().await?;
        }
        Ok(manager)
    }

    /// 返回当前 manager 的 KeyVault namespace。
    pub fn namespace(&self) -> KeyNamespace {
        self.namespace
    }

    /// 生成一个新的本地 self identity；ID=DID 模式下 self_id 等于 DID。
    pub async fn generate(&self, label: Option<&str>) -> Result<SelfIdentity, DidSdkError> {
        let _guard = self.mutations.lock().await;
        let mut state = self.reconciled_state_locked().await?;
        let key_id = self
            .vault
            .generate(self.namespace, KeyAlgorithm::Ed25519)
            .await
            .map_err(map_vault_err)?;
        let cleanup_key = key_id.clone();
        let did = match self.did_for_key(&key_id).await {
            Ok(did) => did,
            Err(error) => {
                let _ = self.vault.delete(&cleanup_key).await;
                return Err(error);
            }
        };
        let now = now_unix();
        let identity = SelfIdentity {
            self_id: did.clone(),
            active_did: did.clone(),
            key_id,
            label: label.map(str::to_owned),
            state: SelfIdentityState::Active,
            created_at: now,
            updated_at: now,
        };
        state
            .lineages
            .insert(identity.self_id.clone(), identity.self_id.clone());
        state
            .identities
            .insert(identity.self_id.clone(), identity.clone());
        if let Err(error) = self.commit_state(state).await {
            let _ = self.vault.delete(&cleanup_key).await;
            return Err(error);
        }
        Ok(identity)
    }

    /// 列出当前本地身份（按 self_id 排序）。
    pub async fn list(&self) -> Result<Vec<SelfIdentity>, DidSdkError> {
        self.refresh_from_vault().await?;
        let mut values: Vec<SelfIdentity> = self
            .state
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .identities
            .values()
            .cloned()
            .collect();
        values.sort_by(|left, right| left.self_id.cmp(&right.self_id));
        Ok(values)
    }

    /// 按 self_id 加载当前本地身份。
    pub async fn load(&self, self_id: &str) -> Result<Option<SelfIdentity>, DidSdkError> {
        self.refresh_from_vault().await?;
        Ok(self
            .state
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .identities
            .get(self_id)
            .cloned())
    }

    /// 当前 active DID；revoked/不存在时返回 None。
    pub async fn active_did(&self, self_id: &str) -> Result<Option<String>, DidSdkError> {
        let identity = self.load(self_id).await?;
        Ok(identity.and_then(|identity| {
            (identity.state == SelfIdentityState::Active).then_some(identity.active_did)
        }))
    }

    /// 为同时存在的本地身份轮换出一个新 DID；旧 DID 进入 Inactive 历史。
    pub async fn rotate(&self, self_id: &str) -> Result<SelfIdentity, DidSdkError> {
        let _guard = self.mutations.lock().await;
        let mut state = self.reconciled_state_locked().await?;
        let lineage = lineage_for(&state, self_id);
        let previous = current_for_lineage(&state, &lineage)
            .cloned()
            .ok_or_else(|| DidSdkError::SelfIdentityNotFound(self_id.to_string()))?;
        if previous.state != SelfIdentityState::Active {
            return Err(DidSdkError::SelfIdentityRevoked(self_id.to_string()));
        }

        let key_id = self
            .vault
            .generate(self.namespace, KeyAlgorithm::Ed25519)
            .await
            .map_err(map_vault_err)?;
        let cleanup_key = key_id.clone();
        let did = match self.did_for_key(&key_id).await {
            Ok(did) => did,
            Err(error) => {
                let _ = self.vault.delete(&cleanup_key).await;
                return Err(error);
            }
        };
        let now = now_unix();
        let mut previous = previous;
        previous.state = SelfIdentityState::Inactive;
        previous.updated_at = now;

        let next = SelfIdentity {
            self_id: did.clone(),
            active_did: did.clone(),
            key_id,
            label: previous.label.clone(),
            state: SelfIdentityState::Active,
            created_at: now,
            updated_at: now,
        };

        state.identities.remove(&previous.self_id);
        state
            .history
            .entry(lineage.clone())
            .or_default()
            .push(previous);
        state.lineages.insert(did.clone(), lineage.clone());
        state.lineages.insert(self_id.to_string(), lineage);
        state.identities.insert(did.clone(), next.clone());
        if let Err(error) = self.commit_state(state).await {
            let _ = self.vault.delete(&cleanup_key).await;
            return Err(error);
        }
        Ok(next)
    }

    /// 在已有历史 DID 中切换当前 active DID。
    pub async fn activate(&self, self_id: &str, did: &str) -> Result<SelfIdentity, DidSdkError> {
        let _guard = self.mutations.lock().await;
        let mut state = self.reconciled_state_locked().await?;
        let lineage = lineage_for(&state, self_id);
        let current = current_for_lineage(&state, &lineage)
            .cloned()
            .ok_or_else(|| DidSdkError::SelfIdentityNotFound(self_id.to_string()))?;
        if current.state != SelfIdentityState::Active {
            return Err(DidSdkError::SelfIdentityRevoked(self_id.to_string()));
        }
        if current.active_did == did {
            return Ok(current);
        }
        let target = state
            .history
            .get(&lineage)
            .and_then(|history| history.iter().find(|entry| entry.active_did == did))
            .cloned()
            .ok_or_else(|| DidSdkError::SelfIdentityNotFound(format!("{self_id}:{did}")))?;
        if target.state == SelfIdentityState::Revoked {
            return Err(DidSdkError::SelfIdentityRevoked(format!("{self_id}:{did}")));
        }

        let mut previous = current;
        previous.state = SelfIdentityState::Inactive;
        previous.updated_at = now_unix();
        let mut next = target;
        next.self_id = next.active_did.clone();
        next.state = SelfIdentityState::Active;
        next.updated_at = now_unix();

        state.identities.remove(&previous.self_id);
        if let Some(history) = state.history.get_mut(&lineage) {
            history.retain(|entry| entry.self_id != next.self_id);
            history.push(previous);
        }
        state.lineages.insert(next.self_id.clone(), lineage);
        state.identities.insert(next.self_id.clone(), next.clone());
        self.commit_state(state).await?;
        Ok(next)
    }

    /// 撤销当前（或历史）DID。
    pub async fn revoke(&self, self_id: &str, did: &str) -> Result<(), DidSdkError> {
        let _guard = self.mutations.lock().await;
        let mut state = self.reconciled_state_locked().await?;
        let lineage = lineage_for(&state, self_id);
        let current = current_for_lineage(&state, &lineage)
            .cloned()
            .ok_or_else(|| DidSdkError::SelfIdentityNotFound(self_id.to_string()))?;
        if current.active_did == did {
            let mut revoked = current;
            revoked.state = SelfIdentityState::Revoked;
            revoked.updated_at = now_unix();
            state.identities.insert(revoked.self_id.clone(), revoked);
            self.commit_state(state).await?;
            return Ok(());
        }
        if let Some(history) = state.history.get_mut(&lineage) {
            if let Some(entry) = history.iter_mut().find(|entry| entry.active_did == did) {
                entry.state = SelfIdentityState::Revoked;
                entry.updated_at = now_unix();
                self.commit_state(state).await?;
                return Ok(());
            }
        }
        Err(DidSdkError::SelfIdentityNotFound(format!(
            "{self_id}:{did}"
        )))
    }

    /// 历史记录（不含当前记录）。
    pub async fn history(&self, self_id: &str) -> Result<Vec<SelfIdentity>, DidSdkError> {
        self.refresh_from_vault().await?;
        let state = self
            .state
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let lineage = lineage_for(&state, self_id);
        let current = current_for_lineage(&state, &lineage);
        let mut history = state.history.get(&lineage).cloned().unwrap_or_default();
        if let Some(current) = current {
            history.retain(|entry| entry.self_id != current.self_id);
        }
        Ok(history)
    }

    /// 显式把 KeyVault namespace 中尚未纳入管理器的 key 导入为独立 Active 身份。
    pub async fn import_existing_keys(&self) -> Result<Vec<SelfIdentity>, DidSdkError> {
        let _guard = self.mutations.lock().await;
        let mut state = self.reconciled_state_locked().await?;
        let mut known: HashSet<String> = state
            .identities
            .values()
            .map(|identity| identity.key_id.0.clone())
            .chain(
                state
                    .history
                    .values()
                    .flat_map(|history| history.iter().map(|entry| entry.key_id.0.clone())),
            )
            .collect();
        let mut known_dids: HashSet<String> = state
            .identities
            .values()
            .map(|identity| identity.active_did.clone())
            .chain(
                state
                    .history
                    .values()
                    .flat_map(|history| history.iter().map(|entry| entry.active_did.clone())),
            )
            .collect();
        let mut imported = Vec::new();
        for key_id in self
            .vault
            .list_keys(Some(self.namespace))
            .await
            .map_err(map_vault_err)?
        {
            if known.contains(&key_id.0) {
                continue;
            }
            let did = match self.did_for_key(&key_id).await {
                Ok(did) => did,
                Err(DidSdkError::UnsupportedDidMethod(_)) => continue,
                Err(error) => return Err(error),
            };
            if known_dids.contains(&did) {
                continue;
            }
            let now = now_unix();
            let identity = SelfIdentity {
                self_id: did.clone(),
                active_did: did.clone(),
                key_id,
                label: None,
                state: SelfIdentityState::Active,
                created_at: now,
                updated_at: now,
            };
            state
                .lineages
                .insert(identity.self_id.clone(), identity.self_id.clone());
            state
                .identities
                .insert(identity.self_id.clone(), identity.clone());
            known.insert(identity.key_id.0.clone());
            known_dids.insert(identity.active_did.clone());
            imported.push(identity);
        }
        if !imported.is_empty() {
            self.commit_state(state).await?;
        }
        Ok(imported)
    }

    /// 导出 manager 的本地状态，不导出 seed。
    pub async fn backup(&self) -> Result<Vec<u8>, DidSdkError> {
        self.refresh_from_vault().await?;
        let state = self
            .state
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        serde_json::to_vec(&*state)
            .map_err(|error| DidSdkError::InvalidArgument(format!("backup encode: {error}")))
    }

    /// 恢复 manager 的本地状态；恢复前逐条校验 KeyVault 绑定。
    pub async fn restore(&self, backup: &[u8]) -> Result<(), DidSdkError> {
        let _guard = self.mutations.lock().await;
        self.reloaded_state_locked().await?;
        let state: ManagerState = serde_json::from_slice(backup)
            .map_err(|error| DidSdkError::InvalidArgument(format!("backup decode: {error}")))?;
        self.validate_state_structure(&state)?;
        self.validate_state_bindings(&state).await?;
        let current = self
            .state
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        for identity in current
            .identities
            .values()
            .chain(current.history.values().flatten())
            .filter(|identity| identity.state == SelfIdentityState::Revoked)
        {
            let revoked_in_backup = find_identity(&state, &identity.self_id)
                .is_some_and(|restored| restored.state == SelfIdentityState::Revoked);
            if !revoked_in_backup {
                return Err(DidSdkError::InvalidArgument(
                    "backup would revive a revoked self identity".into(),
                ));
            }
        }
        self.commit_state(state).await?;
        *self
            .last_refresh
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Instant::now());
        Ok(())
    }

    /// 用 provider 获取 binding 视图。
    pub async fn bindings(
        &self,
        self_id: &str,
    ) -> Result<Vec<SelfIdentityBindingView>, DidSdkError> {
        let Some(provider) = self.provider.as_ref() else {
            return Err(DidSdkError::SelfIdentityBindingUnavailable);
        };
        provider.bindings(self_id).await
    }

    /// 用 provider 验证不透明 credential。
    pub async fn verify_binding(
        &self,
        self_id: &str,
        did: &str,
        credential: &[u8],
    ) -> Result<SelfIdentityBindingVerification, DidSdkError> {
        let Some(provider) = self.provider.as_ref() else {
            return Err(DidSdkError::SelfIdentityBindingUnavailable);
        };
        provider.verify_binding(self_id, did, credential).await
    }

    async fn did_for_key(&self, key_id: &KeyId) -> Result<String, DidSdkError> {
        if key_id.namespace() != Some(self.namespace) {
            return Err(DidSdkError::SelfIdentityBindingInvalid);
        }
        match self.vault.public_key(key_id).await.map_err(map_vault_err)? {
            PublicKey::Ed25519(bytes) => Ok(crate::keyvault_core::crypto::encode_did_key(&bytes)),
            PublicKey::Sr25519(_) => Err(DidSdkError::UnsupportedDidMethod(
                "self identity requires an Ed25519 key".into(),
            )),
        }
    }

    /// 强制重新校验 KeyVault 与所有已记录身份；不受读 TTL 影响。
    pub async fn refresh(&self) -> Result<(), DidSdkError> {
        self.refresh_from_vault_always().await
    }

    fn refresh_is_fresh(&self) -> bool {
        self.last_refresh
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_some_and(|last| last.elapsed() < REFRESH_INTERVAL)
    }

    async fn refresh_from_vault(&self) -> Result<(), DidSdkError> {
        if self.refresh_is_fresh() {
            return Ok(());
        }
        let _guard = self.mutations.lock().await;
        // 等待 mutations 锁期间可能已有其他任务完成刷新，避免重复全量 reconcile。
        if self.refresh_is_fresh() {
            return Ok(());
        }
        self.reconciled_state_locked().await.map(|_| ())
    }

    async fn refresh_from_vault_always(&self) -> Result<(), DidSdkError> {
        let _guard = self.mutations.lock().await;
        self.reconciled_state_locked().await.map(|_| ())
    }

    async fn reloaded_state_locked(&self) -> Result<ManagerState, DidSdkError> {
        let in_memory = self
            .state
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        match self.store.load().await? {
            Some(bytes) => {
                let stored: ManagerState = serde_json::from_slice(&bytes).map_err(|error| {
                    DidSdkError::InvalidArgument(format!("decode self identity state: {error}"))
                })?;
                if stored.revision < in_memory.revision {
                    return Err(DidSdkError::SelfIdentityStateConflict);
                }
                if stored.revision > in_memory.revision {
                    self.validate_state_structure(&stored)?;
                    *self
                        .state
                        .write()
                        .unwrap_or_else(|poisoned| poisoned.into_inner()) = stored.clone();
                    Ok(stored)
                } else {
                    Ok(in_memory)
                }
            }
            None => {
                if !in_memory.identities.is_empty()
                    || !in_memory.history.is_empty()
                    || !in_memory.lineages.is_empty()
                {
                    return Err(DidSdkError::BackendUnavailable(
                        "self identity state file disappeared".into(),
                    ));
                }
                Ok(in_memory)
            }
        }
    }

    async fn reconciled_state_locked(&self) -> Result<ManagerState, DidSdkError> {
        let current = self.reloaded_state_locked().await?;
        let next = self.reconcile_state(current.clone()).await?;
        if next != current {
            self.commit_state(next.clone()).await?;
        }
        *self
            .last_refresh
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Instant::now());
        Ok(next)
    }

    async fn reconcile_state(&self, mut state: ManagerState) -> Result<ManagerState, DidSdkError> {
        let keys: HashSet<String> = self
            .vault
            .list_keys(Some(self.namespace))
            .await
            .map_err(map_vault_err)?
            .into_iter()
            .map(|key_id| key_id.0)
            .collect();
        let mut checks: Vec<(String, KeyId, String)> = Vec::new();
        checks.extend(
            state
                .identities
                .values()
                .map(|identity| {
                    (
                        identity.self_id.clone(),
                        identity.key_id.clone(),
                        identity.active_did.clone(),
                    )
                })
                .collect::<Vec<_>>(),
        );
        for entries in state.history.values() {
            checks.extend(entries.iter().map(|entry| {
                (
                    entry.self_id.clone(),
                    entry.key_id.clone(),
                    entry.active_did.clone(),
                )
            }));
        }
        let mut cache: HashMap<KeyId, Option<String>> = HashMap::new();
        let mut validity: HashMap<String, bool> = HashMap::new();
        for (self_id, key_id, active_did) in checks {
            let present = keys.contains(&key_id.0);
            let derived = if present {
                self.key_did_cached(&mut cache, &key_id).await?
            } else {
                None
            };
            validity.insert(self_id, derived.as_deref() == Some(active_did.as_str()));
        }
        let now = now_unix();
        for identity in state.identities.values_mut() {
            if !validity.get(&identity.self_id).copied().unwrap_or(false)
                && identity.state != SelfIdentityState::Revoked
            {
                identity.state = SelfIdentityState::Revoked;
                identity.updated_at = now;
            }
        }
        for entries in state.history.values_mut() {
            for entry in entries.iter_mut() {
                if !validity.get(&entry.self_id).copied().unwrap_or(false)
                    && entry.state != SelfIdentityState::Revoked
                {
                    entry.state = SelfIdentityState::Revoked;
                    entry.updated_at = now;
                }
            }
        }
        Ok(state)
    }

    async fn key_did_cached(
        &self,
        cache: &mut HashMap<KeyId, Option<String>>,
        key_id: &KeyId,
    ) -> Result<Option<String>, DidSdkError> {
        if let Some(value) = cache.get(key_id) {
            return Ok(value.clone());
        }
        let value = if key_id.namespace() != Some(self.namespace) {
            None
        } else {
            match self.vault.public_key(key_id).await {
                Ok(PublicKey::Ed25519(bytes)) => {
                    Some(crate::keyvault_core::crypto::encode_did_key(&bytes))
                }
                Ok(PublicKey::Sr25519(_)) => None,
                Err(KeyVaultError::KeyNotFound(_)) => None,
                Err(error) => return Err(map_vault_err(error)),
            }
        };
        cache.insert(key_id.clone(), value.clone());
        Ok(value)
    }

    fn validate_state_structure(&self, state: &ManagerState) -> Result<(), DidSdkError> {
        let mut seen = HashSet::new();
        for (map_id, identity) in &state.identities {
            if map_id != &identity.self_id {
                return Err(DidSdkError::InvalidArgument(
                    "self identity map key mismatch".into(),
                ));
            }
            if identity.self_id != identity.active_did {
                return Err(DidSdkError::InvalidArgument(
                    "self identity self_id must equal active_did".into(),
                ));
            }
            if identity.state == SelfIdentityState::Inactive {
                return Err(DidSdkError::InvalidArgument(
                    "current self identity cannot be Inactive".into(),
                ));
            }
            if !seen.insert(identity.self_id.clone()) {
                return Err(DidSdkError::InvalidArgument(
                    "duplicate self identity".into(),
                ));
            }
            if !state.lineages.contains_key(&identity.self_id) {
                return Err(DidSdkError::InvalidArgument(
                    "missing lineage mapping".into(),
                ));
            }
        }
        let mut current_lineages = HashSet::new();
        for identity in state.identities.values() {
            let lineage = lineage_for(state, &identity.self_id);
            if !current_lineages.insert(lineage) {
                return Err(DidSdkError::InvalidArgument(
                    "more than one current identity in a lineage".into(),
                ));
            }
        }
        let current_ids: HashSet<&str> = state
            .identities
            .values()
            .map(|identity| identity.self_id.as_str())
            .collect();
        for (lineage, entries) in &state.history {
            for entry in entries {
                if entry.self_id != entry.active_did {
                    return Err(DidSdkError::InvalidArgument(
                        "history self_id must equal active_did".into(),
                    ));
                }
                if entry.state == SelfIdentityState::Active {
                    return Err(DidSdkError::InvalidArgument(
                        "history identity cannot be Active".into(),
                    ));
                }
                if current_ids.contains(entry.self_id.as_str()) {
                    return Err(DidSdkError::InvalidArgument(
                        "history contains current identity".into(),
                    ));
                }
                if state.lineages.get(&entry.self_id) != Some(lineage) {
                    return Err(DidSdkError::InvalidArgument(
                        "history lineage mismatch".into(),
                    ));
                }
                if !seen.insert(entry.self_id.clone()) {
                    return Err(DidSdkError::InvalidArgument(
                        "duplicate self identity in history".into(),
                    ));
                }
            }
            if !current_lineages.contains(lineage) {
                return Err(DidSdkError::InvalidArgument(
                    "history lineage has no current identity".into(),
                ));
            }
        }
        for self_id in &seen {
            let Some(lineage) = state.lineages.get(self_id) else {
                return Err(DidSdkError::InvalidArgument(
                    "missing lineage mapping".into(),
                ));
            };
            if state.lineages.get(lineage) != Some(lineage) || !seen.contains(lineage) {
                return Err(DidSdkError::InvalidArgument(
                    "lineage mapping must be rooted at a recorded self identity".into(),
                ));
            }
        }
        for self_id in state.lineages.keys() {
            if !seen.contains(self_id) {
                return Err(DidSdkError::InvalidArgument(
                    "lineage mapping references an unreachable self identity".into(),
                ));
            }
        }
        Ok(())
    }

    async fn validate_state_bindings(&self, state: &ManagerState) -> Result<(), DidSdkError> {
        let records = state
            .identities
            .values()
            .chain(state.history.values().flat_map(|entries| entries.iter()));
        for identity in records {
            if identity.key_id.namespace() != Some(self.namespace) {
                return Err(DidSdkError::SelfIdentityBindingInvalid);
            }
            let derived = match self.vault.public_key(&identity.key_id).await {
                Ok(PublicKey::Ed25519(bytes)) => {
                    crate::keyvault_core::crypto::encode_did_key(&bytes)
                }
                Ok(PublicKey::Sr25519(_)) => {
                    return Err(DidSdkError::SelfIdentityBindingInvalid);
                }
                Err(KeyVaultError::KeyNotFound(_)) => {
                    return Err(DidSdkError::SelfIdentityBindingInvalid);
                }
                Err(error) => return Err(map_vault_err(error)),
            };
            if derived != identity.active_did {
                return Err(DidSdkError::SelfIdentityBindingInvalid);
            }
        }
        Ok(())
    }

    async fn commit_state(&self, mut state: ManagerState) -> Result<(), DidSdkError> {
        let expected_revision = self
            .state
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .revision;
        state.revision = expected_revision + 1;
        let bytes = serde_json::to_vec(&state)
            .map_err(|error| DidSdkError::InvalidArgument(format!("encode state: {error}")))?;
        self.store.save(expected_revision, &bytes).await?;
        *self
            .state
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = state;
        Ok(())
    }
}

fn lineage_for(state: &ManagerState, self_id: &str) -> String {
    state
        .lineages
        .get(self_id)
        .cloned()
        .unwrap_or_else(|| self_id.to_string())
}

fn current_for_lineage<'a>(state: &'a ManagerState, lineage: &str) -> Option<&'a SelfIdentity> {
    state
        .identities
        .values()
        .find(|identity| lineage_for(state, &identity.self_id) == lineage)
}

fn find_identity<'a>(state: &'a ManagerState, self_id: &str) -> Option<&'a SelfIdentity> {
    state.identities.get(self_id).or_else(|| {
        state
            .history
            .values()
            .flatten()
            .find(|identity| identity.self_id == self_id)
    })
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

fn state_revision(bytes: &[u8]) -> Result<u64, DidSdkError> {
    let value: serde_json::Value = serde_json::from_slice(bytes).map_err(|error| {
        DidSdkError::InvalidArgument(format!("decode self identity state revision: {error}"))
    })?;
    match value.get("revision") {
        Some(revision) => revision.as_u64().ok_or_else(|| {
            DidSdkError::InvalidArgument("self identity state revision must be a u64".into())
        }),
        None => Ok(0),
    }
}
