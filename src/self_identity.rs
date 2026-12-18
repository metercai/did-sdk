//! 本地自我身份生命周期（ID=DID 模式）。
//!
//! 本模块只负责本地 key/DID 生命周期；ServiceID、authority、delegation 等
//! 服务侧语义由 chain-sdk 扩展提供。

use std::collections::HashMap;
use std::sync::{Arc, RwLock as StdRwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::keyvault_core::{KeyAlgorithm, KeyId, KeyNamespace, KeyVault, PublicKey};
use async_trait::async_trait;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::core::{block_on_future, map_vault_err};
use crate::error::DidSdkError;

/// 本地自我身份状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SelfIdentityState {
    /// 当前可用的身份。
    Active,
    /// 已撤销/停用的身份。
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

#[derive(Default, Serialize, Deserialize)]
struct ManagerState {
    identities: HashMap<String, SelfIdentity>,
    history: HashMap<String, Vec<SelfIdentity>>,
    #[serde(default)]
    lineages: HashMap<String, String>,
}

/// 本地自我身份生命周期管理器。
///
/// 只实现 ID=DID；稳定 ID + DIDs 的权威/服务语义由 provider 及其实现方负责。
pub struct SelfIdentityManager {
    vault: Arc<dyn KeyVault>,
    namespace: KeyNamespace,
    provider: Option<Arc<dyn SelfIdentityBindingProvider>>,
    state: StdRwLock<ManagerState>,
}

impl SelfIdentityManager {
    /// 构造管理器。
    pub fn new(
        vault: Arc<dyn KeyVault>,
        namespace: KeyNamespace,
        provider: Option<Arc<dyn SelfIdentityBindingProvider>>,
    ) -> Self {
        Self {
            vault,
            namespace,
            provider,
            state: StdRwLock::new(ManagerState::default()),
        }
    }

    /// 当前 manager 的 KeyVault namespace。
    pub fn namespace(&self) -> KeyNamespace {
        self.namespace
    }

    /// 生成一个新的本地 self identity；ID=DID 模式下 self_id 等于 DID。
    pub async fn generate(&self, label: Option<&str>) -> Result<SelfIdentity, DidSdkError> {
        let key_id = self
            .vault
            .generate(self.namespace, KeyAlgorithm::Ed25519)
            .await
            .map_err(map_vault_err)?;
        let did = self.did_for_key(&key_id).await?;
        let now = now_unix();
        let identity = SelfIdentity {
            self_id: did.clone(),
            active_did: did,
            key_id,
            label: label.map(str::to_owned),
            state: SelfIdentityState::Active,
            created_at: now,
            updated_at: now,
        };
        let mut state = self
            .state
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state
            .lineages
            .insert(identity.self_id.clone(), identity.self_id.clone());
        state
            .identities
            .insert(identity.self_id.clone(), identity.clone());
        Ok(identity)
    }

    /// 列出当前本地身份（按 self_id 排序）。
    pub fn list(&self) -> Vec<SelfIdentity> {
        self.sync_from_vault_best_effort();
        let mut values: Vec<SelfIdentity> = self
            .state
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .identities
            .values()
            .cloned()
            .collect();
        values.sort_by(|left, right| left.self_id.cmp(&right.self_id));
        values
    }

    /// 按 self_id 加载当前本地身份。
    pub fn load(&self, self_id: &str) -> Result<Option<SelfIdentity>, DidSdkError> {
        self.refresh_from_vault()?;
        Ok(self
            .state
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .identities
            .get(self_id)
            .cloned())
    }

    /// 当前 active DID；revoked/不存在时返回 None。
    pub fn active_did(&self, self_id: &str) -> Result<Option<String>, DidSdkError> {
        let identity = self.load(self_id)?;
        Ok(identity.and_then(|identity| {
            (identity.state == SelfIdentityState::Active).then_some(identity.active_did)
        }))
    }

    /// 为同时存在的本地身份轮换出一个新 DID；旧 DID 保留在 history 中。
    pub async fn rotate(&self, self_id: &str) -> Result<SelfIdentity, DidSdkError> {
        self.refresh_from_vault()?;
        let previous = self
            .state
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .identities
            .get(self_id)
            .cloned()
            .ok_or_else(|| DidSdkError::SelfIdentityNotFound(self_id.to_string()))?;
        if previous.state != SelfIdentityState::Active {
            return Err(DidSdkError::SelfIdentityRevoked(self_id.to_string()));
        }
        let lineage = self
            .state
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .lineages
            .get(self_id)
            .cloned()
            .unwrap_or_else(|| self_id.to_string());

        let key_id = self
            .vault
            .generate(self.namespace, KeyAlgorithm::Ed25519)
            .await
            .map_err(map_vault_err)?;
        let did = self.did_for_key(&key_id).await?;
        let now = now_unix();
        let mut previous = previous;
        previous.state = SelfIdentityState::Revoked;
        previous.updated_at = now;

        let next = SelfIdentity {
            self_id: did.clone(),
            active_did: did.clone(),
            key_id,
            label: previous.label.clone(),
            state: SelfIdentityState::Active,
            created_at: previous.created_at,
            updated_at: now,
        };

        let mut state = self
            .state
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.identities.remove(self_id);
        state
            .history
            .entry(lineage.clone())
            .or_default()
            .push(previous);
        state.lineages.insert(did.clone(), lineage.clone());
        state.lineages.insert(self_id.to_string(), lineage);
        state.identities.insert(did.clone(), next.clone());
        Ok(next)
    }

    /// 在已有历史 DID 中切换当前 active DID。
    pub async fn activate(&self, self_id: &str, did: &str) -> Result<SelfIdentity, DidSdkError> {
        self.refresh_from_vault()?;
        let state = self
            .state
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let lineage = state
            .lineages
            .get(self_id)
            .cloned()
            .unwrap_or_else(|| self_id.to_string());
        let current = state
            .identities
            .values()
            .find(|identity| {
                state
                    .lineages
                    .get(&identity.self_id)
                    .is_some_and(|value| value == &lineage)
            })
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
        drop(state);

        let mut previous = current;
        previous.state = SelfIdentityState::Revoked;
        previous.updated_at = now_unix();
        let mut next = target;
        next.self_id = next.active_did.clone();
        next.state = SelfIdentityState::Active;
        next.updated_at = now_unix();

        let mut state = self
            .state
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.identities.remove(&previous.self_id);
        state
            .history
            .entry(lineage.clone())
            .or_default()
            .push(previous);
        state.lineages.insert(next.self_id.clone(), lineage);
        state.identities.insert(next.self_id.clone(), next.clone());
        Ok(next)
    }

    /// 撤销当前（或历史）DID。
    pub async fn revoke(&self, self_id: &str, did: &str) -> Result<(), DidSdkError> {
        self.refresh_from_vault()?;
        let mut state = self
            .state
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let current = state
            .identities
            .get(self_id)
            .cloned()
            .ok_or_else(|| DidSdkError::SelfIdentityNotFound(self_id.to_string()))?;
        if current.active_did == did {
            let mut revoked = current;
            revoked.state = SelfIdentityState::Revoked;
            revoked.updated_at = now_unix();
            state.identities.insert(self_id.to_string(), revoked);
            return Ok(());
        }
        if let Some(history) = state.history.get_mut(self_id) {
            if let Some(entry) = history.iter_mut().find(|entry| entry.active_did == did) {
                entry.state = SelfIdentityState::Revoked;
                entry.updated_at = now_unix();
                return Ok(());
            }
        }
        Err(DidSdkError::SelfIdentityNotFound(format!(
            "{self_id}:{did}"
        )))
    }

    /// 历史记录（不含当前记录）。
    pub fn history(&self, self_id: &str) -> Result<Vec<SelfIdentity>, DidSdkError> {
        self.refresh_from_vault()?;
        let state = self
            .state
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let lineage = state
            .lineages
            .get(self_id)
            .cloned()
            .unwrap_or_else(|| self_id.to_string());
        Ok(state.history.get(&lineage).cloned().unwrap_or_default())
    }

    /// 导出 manager 的本地状态，不导出 seed。
    pub async fn backup(&self) -> Result<Vec<u8>, DidSdkError> {
        self.refresh_from_vault()?;
        let state = self
            .state
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        serde_json::to_vec(&*state)
            .map_err(|error| DidSdkError::InvalidArgument(format!("backup encode: {error}")))
    }

    /// 恢复 manager 的本地状态；随后由调用方重新加载 KeyVault key。
    pub async fn restore(&self, backup: &[u8]) -> Result<(), DidSdkError> {
        let state: ManagerState = serde_json::from_slice(backup)
            .map_err(|error| DidSdkError::InvalidArgument(format!("backup decode: {error}")))?;
        *self
            .state
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = state;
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
        match self.vault.public_key(key_id).await.map_err(map_vault_err)? {
            PublicKey::Ed25519(bytes) => Ok(crate::keyvault_core::crypto::encode_did_key(&bytes)),
            PublicKey::Sr25519(_) => Err(DidSdkError::UnsupportedDidMethod(
                "self identity requires an Ed25519 key".into(),
            )),
        }
    }

    fn refresh_from_vault(&self) -> Result<(), DidSdkError> {
        let keys =
            block_on_future(self.vault.list_keys(Some(self.namespace))).map_err(map_vault_err)?;
        let mut state = self
            .state
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let known_dids: Vec<String> = state
            .identities
            .values()
            .map(|identity| identity.active_did.clone())
            .chain(
                state
                    .history
                    .values()
                    .flat_map(|history| history.iter().map(|identity| identity.active_did.clone())),
            )
            .collect();
        for key_id in keys {
            let did = match block_on_future(self.vault.public_key(&key_id))
                .map_err(map_vault_err)?
            {
                PublicKey::Ed25519(bytes) => crate::keyvault_core::crypto::encode_did_key(&bytes),
                PublicKey::Sr25519(_) => continue,
            };
            if known_dids.iter().any(|known| known == &did) {
                continue;
            }
            state
                .lineages
                .entry(did.clone())
                .or_insert_with(|| did.clone());
            state.identities.entry(did.clone()).or_insert_with(|| {
                let now = now_unix();
                SelfIdentity {
                    self_id: did.clone(),
                    active_did: did,
                    key_id,
                    label: None,
                    state: SelfIdentityState::Active,
                    created_at: now,
                    updated_at: now,
                }
            });
        }
        Ok(())
    }

    fn sync_from_vault_best_effort(&self) {
        let _ = self.refresh_from_vault();
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}
