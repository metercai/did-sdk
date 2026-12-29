//! 加密文件密钥库（namespace 隔离版本）。
//!
//! 每个 key 一个 KVLT `.enc` 文件，按 namespace 子目录存放；`index.json`
//! 保存 `{key_id, namespace, algorithm, file, created_at}`。密码惰性校验。

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex, RwLock as StdRwLock};
use std::time::SystemTime;

use argon2::{Algorithm, Argon2, Params, Version};
use async_lock::{Mutex as AsyncMutex, RwLock};
use async_trait::async_trait;
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce, Tag};
use ed25519_dalek::Signer as _;
use hkdf::Hkdf;
use secrecy::{ExposeSecret, SecretString};
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use crate::keyvault_core::crypto::blake2::blake2b256;
use crate::keyvault_core::crypto::x25519 as x25519_crypto;
use crate::keyvault_core::crypto::{account_id_to_ss58, encode_did_key, ss58_to_account_id};
use crate::keyvault_core::fsutil::{
    FileLock, LockMode, acquire_lock, atomic_write, now_unix, run_blocking as run_blocking_task,
};
use crate::keyvault_core::{
    DerivedSecret, KeyAlgorithm, KeyId, KeyNamespace, KeyVault, KeyVaultError, Keypair, PublicKey,
    Signature,
};

pub mod format;
pub mod index;
pub mod password;

use format::SALT_LEN;
use index::{KeyEntry, KeyIndex, SecretEntry};

const ARGON2_M_COST: u32 = 65536;
const ARGON2_T_COST: u32 = 3;
const ARGON2_P_COST: u32 = 1;
const DERIVED_KEY_LEN: usize = 32;
const DEFAULT_SS58_PREFIX: u16 = 42;

type UnlockedEntry = (KeyNamespace, KeyAlgorithm, Keypair);

/// `index.json` 的文件元数据指纹，用于检测其他进程的替换。
#[derive(Clone, Debug, PartialEq, Eq)]
struct IndexFileStamp {
    len: u64,
    modified: Option<SystemTime>,
    #[cfg(unix)]
    device: u64,
    #[cfg(unix)]
    inode: u64,
    #[cfg(unix)]
    ctime_sec: i64,
    #[cfg(unix)]
    ctime_nsec: i64,
}

/// 索引文件当前状态（存在或缺失）的指纹。
#[derive(Clone, Debug, PartialEq, Eq)]
enum IndexStamp {
    Missing,
    Present(IndexFileStamp),
}

fn index_stamp(path: &Path) -> Result<IndexStamp, KeyVaultError> {
    match std::fs::metadata(path) {
        Ok(metadata) => {
            #[cfg(unix)]
            let present = {
                use std::os::unix::fs::MetadataExt as _;
                IndexFileStamp {
                    len: metadata.len(),
                    modified: metadata.modified().ok(),
                    device: metadata.dev(),
                    inode: metadata.ino(),
                    ctime_sec: metadata.ctime(),
                    ctime_nsec: metadata.ctime_nsec(),
                }
            };
            #[cfg(not(unix))]
            let present = IndexFileStamp {
                len: metadata.len(),
                modified: metadata.modified().ok(),
            };
            Ok(IndexStamp::Present(present))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(IndexStamp::Missing),
        Err(error) => Err(error.into()),
    }
}

/// 缓存的一份索引快照，附带 O(1) 的 key 查找表。
struct CachedIndex {
    stamp: IndexStamp,
    index: KeyIndex,
    positions: HashMap<String, usize>,
}

impl CachedIndex {
    fn new(index: KeyIndex, stamp: IndexStamp) -> Self {
        let positions = index
            .keys
            .iter()
            .enumerate()
            .map(|(position, entry)| (entry.key_id.clone(), position))
            .collect();
        Self {
            stamp,
            index,
            positions,
        }
    }

    fn find(&self, key_id: &str) -> Option<&KeyEntry> {
        let position = *self.positions.get(key_id)?;
        self.index.keys.get(position)
    }
}

/// 索引缓存：按文件元数据指纹失效，加载由 `reload` 串行化（singleflight）。
struct IndexCache {
    state: StdRwLock<Option<Arc<CachedIndex>>>,
    reload: AsyncMutex<()>,
    #[cfg(test)]
    loads: std::sync::atomic::AtomicU64,
}

impl IndexCache {
    fn new(index: KeyIndex, stamp: IndexStamp) -> Arc<Self> {
        Arc::new(Self {
            state: StdRwLock::new(Some(Arc::new(CachedIndex::new(index, stamp)))),
            reload: AsyncMutex::new(()),
            #[cfg(test)]
            loads: std::sync::atomic::AtomicU64::new(0),
        })
    }

    fn current(&self, stamp: &IndexStamp) -> Option<Arc<CachedIndex>> {
        let guard = self
            .state
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let cached = guard.as_ref()?;
        (cached.stamp == *stamp).then(|| Arc::clone(cached))
    }

    fn store(&self, stamp: IndexStamp, index: KeyIndex) -> Arc<CachedIndex> {
        let cached = Arc::new(CachedIndex::new(index, stamp));
        *self
            .state
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Arc::clone(&cached));
        cached
    }

    fn clear(&self) {
        *self
            .state
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
    }

    #[cfg(test)]
    fn record_load(&self) {
        self.loads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }

    #[cfg(not(test))]
    fn record_load(&self) {}
}

/// 文件密钥库。
pub struct FileKeystore {
    pub(crate) path: PathBuf,
    pub(crate) password: SecretString,
    pub(crate) unlocked: RwLock<HashMap<KeyId, UnlockedEntry>>,
    index_cache: Arc<IndexCache>,
    unlock_flights: StdMutex<HashMap<KeyId, Arc<AsyncMutex<()>>>>,
}

impl FileKeystore {
    /// 构造密钥库：创建 namespace 子目录并加载索引；空密码直接拒绝，其余密码在首次使用时校验。
    pub fn new(path: PathBuf, password: SecretString) -> Result<Self, KeyVaultError> {
        for namespace in [
            KeyNamespace::ChainAccount,
            KeyNamespace::ParticipantDid,
            KeyNamespace::ClientDid,
            KeyNamespace::ServiceDid,
            KeyNamespace::IssuerDid,
            KeyNamespace::Attestation,
            KeyNamespace::HostRoot,
            KeyNamespace::AddressKeyAgreement,
        ] {
            std::fs::create_dir_all(path.join(namespace.dir_name()))?;
        }
        let index_path = path.join("index.json");
        let lock = acquire_lock(&path.join(".index.lock"), LockMode::Shared)?;
        let index = index::load(&index_path)?;
        let stamp = index_stamp(&index_path)?;
        drop(lock);
        if password.expose_secret().is_empty() {
            return Err(KeyVaultError::InvalidPassword);
        }
        Ok(Self {
            path,
            password,
            unlocked: RwLock::new(HashMap::new()),
            index_cache: IndexCache::new(index, stamp),
            unlock_flights: StdMutex::new(HashMap::new()),
        })
    }

    fn index_path(&self) -> PathBuf {
        self.path.join("index.json")
    }

    fn lock_path(&self) -> PathBuf {
        self.path.join(".index.lock")
    }

    fn file_name(key_id: &KeyId) -> String {
        let local = key_id.local_id().unwrap_or(&key_id.0);
        let mut base: String = local
            .chars()
            .map(|character| {
                if character.is_ascii_alphanumeric() || matches!(character, '_' | '-' | '.') {
                    character
                } else {
                    '_'
                }
            })
            .collect();
        if base.len() > 96 {
            base.truncate(96);
        }
        let suffix = hex::encode(blake2b256(key_id.0.as_bytes()));
        format!("{base}-{}.enc", &suffix[..16])
    }

    fn derive_key_with_password(
        password: &SecretString,
        salt: &[u8; SALT_LEN],
    ) -> Result<Zeroizing<[u8; 32]>, KeyVaultError> {
        let params = Params::new(
            ARGON2_M_COST,
            ARGON2_T_COST,
            ARGON2_P_COST,
            Some(DERIVED_KEY_LEN),
        )
        .map_err(|error| KeyVaultError::SigningFailed(format!("invalid Argon2 params: {error}")))?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut key = Zeroizing::new([0u8; 32]);
        argon2
            .hash_password_into(password.expose_secret().as_bytes(), salt, &mut key[..])
            .map_err(|error| KeyVaultError::SigningFailed(format!("Argon2 failed: {error}")))?;
        Ok(key)
    }

    fn encrypt_plaintext_with_password(
        password: &SecretString,
        namespace: KeyNamespace,
        algorithm: KeyAlgorithm,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, KeyVaultError> {
        let mut salt = [0u8; SALT_LEN];
        getrandom::fill(&mut salt).map_err(|error| {
            KeyVaultError::SigningFailed(format!("entropy unavailable: {error}"))
        })?;
        let mut nonce_bytes = [0u8; format::NONCE_LEN];
        getrandom::fill(&mut nonce_bytes).map_err(|error| {
            KeyVaultError::SigningFailed(format!("entropy unavailable: {error}"))
        })?;

        let key = Self::derive_key_with_password(password, &salt)?;
        let aad = format::header_aad(namespace, algorithm, &salt);
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&key[..]));
        let mut ciphertext = Zeroizing::new(plaintext.to_vec());
        let tag = cipher
            .encrypt_in_place_detached(Nonce::from_slice(&nonce_bytes), &aad, &mut ciphertext[..])
            .map_err(|error| KeyVaultError::SigningFailed(format!("encryption failed: {error}")))?;
        let mut tag_bytes = [0u8; format::TAG_LEN];
        tag_bytes.copy_from_slice(&tag);
        let bytes = format::encode(
            namespace,
            algorithm,
            &salt,
            &nonce_bytes,
            &ciphertext[..],
            &tag_bytes,
        );
        Ok(bytes)
    }

    fn decrypt_plaintext_with_password(
        password: &SecretString,
        decoded: &format::Decoded,
    ) -> Result<Vec<u8>, KeyVaultError> {
        let key = Self::derive_key_with_password(password, &decoded.salt)?;
        let aad = format::header_aad(decoded.namespace, decoded.algorithm, &decoded.salt);
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&key[..]));
        let mut plaintext = decoded.ciphertext.clone();
        if cipher
            .decrypt_in_place_detached(
                Nonce::from_slice(&decoded.nonce),
                &aad,
                &mut plaintext,
                Tag::from_slice(&decoded.tag),
            )
            .is_err()
        {
            plaintext.zeroize();
            return Err(KeyVaultError::InvalidPassword);
        }
        Ok(plaintext)
    }

    fn generate_keypair(algorithm: KeyAlgorithm) -> Result<(Keypair, String), KeyVaultError> {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut seed[..]).map_err(|error| {
            KeyVaultError::SigningFailed(format!("entropy unavailable: {error}"))
        })?;
        let result = match algorithm {
            KeyAlgorithm::Ed25519 => {
                let signing_key = ed25519_dalek::SigningKey::from_bytes(&seed);
                let public = signing_key.verifying_key().to_bytes();
                let local_id = encode_did_key(&public)
                    .strip_prefix("did:key:")
                    .unwrap_or_default()
                    .to_string();
                (Keypair::Ed25519(signing_key), format!("did_key_{local_id}"))
            }
            KeyAlgorithm::Sr25519 => {
                let mini = schnorrkel::MiniSecretKey::from_bytes(&seed[..]).map_err(|error| {
                    KeyVaultError::SigningFailed(format!("invalid sr25519 seed: {error}"))
                })?;
                let secret = mini.expand(schnorrkel::ExpansionMode::Ed25519);
                let public = secret.to_public().to_bytes();
                (
                    Keypair::Sr25519(secret),
                    account_id_to_ss58(&public, DEFAULT_SS58_PREFIX),
                )
            }
            KeyAlgorithm::X25519 => {
                let public = x25519_crypto::public_key(&seed);
                let local_id = format!("x25519_{}", hex::encode(public));
                (
                    Keypair::X25519(x25519_dalek::StaticSecret::from(*seed)),
                    local_id,
                )
            }
        };
        Ok(result)
    }

    fn validate_public_key(
        key_id: &KeyId,
        algorithm: KeyAlgorithm,
        keypair: &Keypair,
    ) -> Result<(), KeyVaultError> {
        let Some(local_id) = key_id.local_id() else {
            return Err(KeyVaultError::InvalidKeyFormat(format!(
                "missing namespace prefix: {}",
                key_id.0
            )));
        };
        match (algorithm, keypair) {
            (KeyAlgorithm::Ed25519, Keypair::Ed25519(signing_key)) => {
                let encoded = local_id.strip_prefix("did_key_").ok_or_else(|| {
                    KeyVaultError::InvalidKeyFormat(format!(
                        "invalid Ed25519 local id: expected did_key_ prefix: {}",
                        key_id.0
                    ))
                })?;
                let expected = signing_key.verifying_key().to_bytes();
                let actual = crate::keyvault_core::crypto::decode_did_key_pubkey(&format!(
                    "did:key:{encoded}"
                ))
                .map_err(|error| {
                    KeyVaultError::InvalidKeyFormat(format!("invalid did:key local id: {error}"))
                })?;
                if actual != expected {
                    return Err(KeyVaultError::InvalidKeyFormat(
                        "key file does not match KeyId".into(),
                    ));
                }
                Ok(())
            }
            (KeyAlgorithm::Sr25519, Keypair::Sr25519(secret_key)) => {
                let actual = ss58_to_account_id(local_id).map_err(|error| {
                    KeyVaultError::InvalidKeyFormat(format!("invalid SS58 local id: {error}"))
                })?;
                if actual != secret_key.to_public().to_bytes() {
                    return Err(KeyVaultError::InvalidKeyFormat(
                        "key file does not match KeyId".into(),
                    ));
                }
                Ok(())
            }
            (KeyAlgorithm::X25519, Keypair::X25519(secret_key)) => {
                let encoded = local_id.strip_prefix("x25519_").ok_or_else(|| {
                    KeyVaultError::InvalidKeyFormat(format!(
                        "invalid X25519 local id: expected x25519_ prefix: {}",
                        key_id.0
                    ))
                })?;
                let actual = hex::decode(encoded).map_err(|error| {
                    KeyVaultError::InvalidKeyFormat(format!("invalid X25519 local id hex: {error}"))
                })?;
                if actual.len() != 32
                    || actual
                        != x25519_dalek::PublicKey::from(secret_key)
                            .to_bytes()
                            .as_slice()
                {
                    return Err(KeyVaultError::InvalidKeyFormat(
                        "key file does not match KeyId".into(),
                    ));
                }
                Ok(())
            }
            _ => {
                let actual = match keypair {
                    Keypair::Ed25519(_) => KeyAlgorithm::Ed25519,
                    Keypair::Sr25519(_) => KeyAlgorithm::Sr25519,
                    Keypair::X25519(_) => KeyAlgorithm::X25519,
                };
                Err(KeyVaultError::AlgorithmMismatch {
                    key: key_id.0.clone(),
                    actual,
                    expected: algorithm,
                })
            }
        }
    }

    fn validate_entry(key_id: &KeyId, entry: &KeyEntry) -> Result<KeyNamespace, KeyVaultError> {
        let actual_namespace = key_id.namespace().ok_or_else(|| {
            KeyVaultError::InvalidKeyFormat(format!("missing namespace prefix: {}", key_id.0))
        })?;
        if entry.namespace != actual_namespace {
            return Err(KeyVaultError::NamespaceViolation {
                key: key_id.0.clone(),
                actual: entry.namespace,
                expected: actual_namespace,
            });
        }
        if entry.algorithm != actual_namespace.allowed_algorithm() {
            return Err(KeyVaultError::AlgorithmMismatch {
                key: key_id.0.clone(),
                actual: entry.algorithm,
                expected: actual_namespace.allowed_algorithm(),
            });
        }
        Ok(actual_namespace)
    }

    fn unlock_entry_at(
        base: &Path,
        password: &SecretString,
        key_id: &KeyId,
        entry: &KeyEntry,
    ) -> Result<UnlockedEntry, KeyVaultError> {
        Self::validate_entry(key_id, entry)?;
        let raw = std::fs::read(base.join(entry.namespace.dir_name()).join(&entry.file))?;
        let decoded = format::decode(&raw)?;
        if decoded.namespace != entry.namespace {
            return Err(KeyVaultError::InvalidKeyFormat(
                "file namespace does not match index".into(),
            ));
        }
        if decoded.algorithm != entry.algorithm {
            return Err(KeyVaultError::InvalidKeyFormat(
                "file algorithm does not match index".into(),
            ));
        }
        let plaintext = Zeroizing::new(Self::decrypt_plaintext_with_password(password, &decoded)?);
        let keypair = match entry.algorithm {
            KeyAlgorithm::Ed25519 => {
                if plaintext.len() != 32 {
                    return Err(KeyVaultError::InvalidKeyFormat(
                        "Ed25519 key must be 32 bytes".into(),
                    ));
                }
                let mut seed = [0u8; 32];
                seed.copy_from_slice(&plaintext[..]);
                let signing_key = ed25519_dalek::SigningKey::from_bytes(&seed);
                seed.zeroize();
                Keypair::Ed25519(signing_key)
            }
            KeyAlgorithm::Sr25519 => {
                let secret_key =
                    schnorrkel::SecretKey::from_bytes(&plaintext[..]).map_err(|error| {
                        KeyVaultError::InvalidKeyFormat(format!("invalid sr25519 key: {error}"))
                    })?;
                Keypair::Sr25519(secret_key)
            }
            KeyAlgorithm::X25519 => {
                if plaintext.len() != 32 {
                    return Err(KeyVaultError::InvalidKeyFormat(
                        "X25519 key must be 32 bytes".into(),
                    ));
                }
                let mut secret = [0u8; 32];
                secret.copy_from_slice(&plaintext[..]);
                let secret_key = x25519_dalek::StaticSecret::from(secret);
                secret.zeroize();
                Keypair::X25519(secret_key)
            }
        };
        Self::validate_public_key(key_id, entry.algorithm, &keypair)?;
        Ok((entry.namespace, entry.algorithm, keypair))
    }

    async fn run_blocking<T, F>(f: F) -> Result<T, KeyVaultError>
    where
        F: FnOnce() -> Result<T, KeyVaultError> + Send + 'static,
        T: Send + 'static,
    {
        run_blocking_task(f).await.map_err(|error| {
            KeyVaultError::IoError(format!("keystore blocking task failed: {error}"))
        })?
    }

    /// 读取当前索引快照；若缓存指纹过期则通过 `reload` 串行化重新加载。
    async fn ensure_index_current(&self) -> Result<Arc<CachedIndex>, KeyVaultError> {
        let cache = Arc::clone(&self.index_cache);
        let index_path = self.index_path();
        let stamp = Self::run_blocking(move || index_stamp(&index_path)).await?;
        if let Some(cached) = cache.current(&stamp) {
            return Ok(cached);
        }
        let _reload = cache.reload.lock().await;
        let cache = Arc::clone(&self.index_cache);
        let index_path = self.index_path();
        let stamp = Self::run_blocking(move || index_stamp(&index_path)).await?;
        if let Some(cached) = cache.current(&stamp) {
            return Ok(cached);
        }
        let cache = Arc::clone(&self.index_cache);
        let index_path = self.index_path();
        let lock_path = self.lock_path();
        Self::run_blocking(move || {
            let _lock = acquire_lock(&lock_path, LockMode::Shared)?;
            let stamp = index_stamp(&index_path)?;
            if let Some(cached) = cache.current(&stamp) {
                return Ok(cached);
            }
            cache.record_load();
            let index = index::load(&index_path)?;
            Ok(cache.store(stamp, index))
        })
        .await
    }

    /// 在持有共享索引锁的情况下取一份当前缓存快照。
    ///
    /// 锁由 OS 内核持有；写者（本进程或其他进程）必须取得排他锁，因此快照
    /// 与磁盘索引一致。若缓存恰好在等待锁期间失效，则释放锁后重新加载再试。
    async fn locked_index_snapshot(&self) -> Result<(Arc<CachedIndex>, FileLock), KeyVaultError> {
        loop {
            let cache = Arc::clone(&self.index_cache);
            let index_path = self.index_path();
            let lock_path = self.lock_path();
            let outcome = Self::run_blocking(move || {
                let lock = acquire_lock(&lock_path, LockMode::Shared)?;
                let stamp = index_stamp(&index_path)?;
                Ok(cache.current(&stamp).map(|cached| (cached, lock)))
            })
            .await?;
            if let Some(found) = outcome {
                return Ok(found);
            }
            self.ensure_index_current().await?;
        }
    }

    async fn ensure_cached(&self, key_id: &KeyId) -> Result<(), KeyVaultError> {
        if self.unlocked.read().await.contains_key(key_id) {
            return Ok(());
        }
        let flight = {
            let mut flights = self
                .unlock_flights
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            Arc::clone(
                flights
                    .entry(key_id.clone())
                    .or_insert_with(|| Arc::new(AsyncMutex::new(()))),
            )
        };
        let _flight = flight.lock().await;
        let result = self.load_or_unlock_cached(key_id).await;
        let mut flights = self
            .unlock_flights
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if flights
            .get(key_id)
            .is_some_and(|current| Arc::ptr_eq(current, &flight))
        {
            flights.remove(key_id);
        }
        drop(flights);
        drop(_flight);
        result
    }

    async fn load_or_unlock_cached(&self, key_id: &KeyId) -> Result<(), KeyVaultError> {
        if self.unlocked.read().await.contains_key(key_id) {
            return Ok(());
        }
        // 解密/Argon2/文件 IO 都在锁外和 blocking 线程上完成。
        let entry = {
            let (index, lock) = self.locked_index_snapshot().await?;
            let entry = index.find(&key_id.0).cloned();
            drop(lock);
            entry.ok_or_else(|| KeyVaultError::KeyNotFound(key_id.0.clone()))?
        };
        let base = self.path.clone();
        let password = self.password.clone();
        let key_id_for_unlock = key_id.clone();
        let unlocked = Self::run_blocking(move || {
            Self::unlock_entry_at(&base, &password, &key_id_for_unlock, &entry)
        })
        .await?;
        let mut guard = self.unlocked.write().await;
        guard.entry(key_id.clone()).or_insert(unlocked);
        Ok(())
    }

    async fn persist_new_key(
        &self,
        key_id: KeyId,
        namespace: KeyNamespace,
        algorithm: KeyAlgorithm,
        keypair: Keypair,
        seed: Zeroizing<Vec<u8>>,
    ) -> Result<(), KeyVaultError> {
        if namespace.is_secret() {
            return Err(KeyVaultError::Unsupported);
        }
        if namespace.allowed_algorithm() != algorithm {
            return Err(KeyVaultError::AlgorithmMismatch {
                key: namespace.prefix().to_string(),
                actual: namespace.allowed_algorithm(),
                expected: algorithm,
            });
        }
        let file_name = Self::file_name(&key_id);
        let base = self.path.clone();
        let password = self.password.clone();
        let cache = Arc::clone(&self.index_cache);
        let save_key_id = key_id.0.clone();
        Self::run_blocking(move || -> Result<(), KeyVaultError> {
            let file_bytes =
                Self::encrypt_plaintext_with_password(&password, namespace, algorithm, &seed[..])?;
            let key_file = base.join(namespace.dir_name()).join(&file_name);
            let index_path = base.join("index.json");
            let _lock = acquire_lock(&base.join(".index.lock"), LockMode::Exclusive)?;
            // 重新从磁盘加载，避免覆盖其他进程的索引更新。
            let mut disk_index = index::load(&index_path)?;
            if disk_index.find(&save_key_id).is_some() {
                return Err(KeyVaultError::KeyAlreadyExists(save_key_id));
            }
            atomic_write(&key_file, &file_bytes)?;
            disk_index.upsert(KeyEntry {
                key_id: save_key_id,
                namespace,
                algorithm,
                file: file_name,
                created_at: now_unix(),
            });
            if let Err(error) = index::save(&index_path, &disk_index) {
                // 索引未写入则回滚已写入的密钥文件，避免留下不可见孤儿文件。
                let _ = std::fs::remove_file(&key_file);
                return Err(error);
            }
            match index_stamp(&index_path) {
                Ok(stamp) => {
                    cache.store(stamp, disk_index);
                }
                Err(_) => cache.clear(),
            }
            Ok(())
        })
        .await?;

        self.unlocked
            .write()
            .await
            .insert(key_id, (namespace, algorithm, keypair));
        Ok(())
    }
}

#[async_trait]
impl KeyVault for FileKeystore {
    async fn generate(
        &self,
        namespace: KeyNamespace,
        algorithm: KeyAlgorithm,
    ) -> Result<KeyId, KeyVaultError> {
        if namespace.allowed_algorithm() != algorithm {
            return Err(KeyVaultError::AlgorithmMismatch {
                key: namespace.prefix().to_string(),
                actual: namespace.allowed_algorithm(),
                expected: algorithm,
            });
        }
        let (keypair, local_id) = Self::generate_keypair(algorithm)?;
        let key_id = KeyId::new(namespace, &local_id);
        let seed = Zeroizing::new(match &keypair {
            Keypair::Ed25519(signing_key) => signing_key.to_bytes().to_vec(),
            Keypair::Sr25519(secret_key) => secret_key.to_bytes().to_vec(),
            Keypair::X25519(secret_key) => secret_key.to_bytes().to_vec(),
        });
        self.persist_new_key(key_id.clone(), namespace, algorithm, keypair, seed)
            .await?;
        Ok(key_id)
    }

    async fn derive_x25519(&self, address_key_id: &KeyId) -> Result<KeyId, KeyVaultError> {
        let actual_namespace = address_key_id.namespace().ok_or_else(|| {
            KeyVaultError::InvalidKeyFormat(format!(
                "missing namespace prefix: {}",
                address_key_id.0
            ))
        })?;
        if actual_namespace != KeyNamespace::ClientDid {
            return Err(KeyVaultError::NamespaceViolation {
                key: address_key_id.0.clone(),
                actual: actual_namespace,
                expected: KeyNamespace::ClientDid,
            });
        }
        self.ensure_cached(address_key_id).await?;
        let secret = {
            let guard = self.unlocked.read().await;
            let Some((namespace, algorithm, keypair)) = guard.get(address_key_id) else {
                return Err(KeyVaultError::KeyNotFound(address_key_id.0.clone()));
            };
            if *namespace != actual_namespace {
                return Err(KeyVaultError::NamespaceViolation {
                    key: address_key_id.0.clone(),
                    actual: *namespace,
                    expected: actual_namespace,
                });
            }
            if *algorithm != KeyAlgorithm::Ed25519 {
                return Err(KeyVaultError::AlgorithmMismatch {
                    key: address_key_id.0.clone(),
                    actual: *algorithm,
                    expected: KeyAlgorithm::Ed25519,
                });
            }
            let Keypair::Ed25519(signing_key) = keypair else {
                return Err(KeyVaultError::AlgorithmMismatch {
                    key: address_key_id.0.clone(),
                    actual: *algorithm,
                    expected: KeyAlgorithm::Ed25519,
                });
            };
            let seed = signing_key.to_bytes();
            *x25519_crypto::derive_address_agreement_secret(&seed)?
        };
        let public = x25519_crypto::public_key(&secret);
        let key_id = KeyId::new(
            KeyNamespace::AddressKeyAgreement,
            &format!("x25519_{}", hex::encode(public)),
        );
        let exists = {
            let (index, lock) = self.locked_index_snapshot().await?;
            let exists = index.find(&key_id.0).is_some();
            drop(lock);
            exists
        };
        if exists {
            let stored = self.public_key(&key_id).await?;
            if stored != PublicKey::X25519(public) {
                return Err(KeyVaultError::InvalidKeyFormat(
                    "existing X25519 key does not match the address key derivation".into(),
                ));
            }
            return Ok(key_id);
        }
        let seed = Zeroizing::new(secret.to_vec());
        let keypair = Keypair::X25519(x25519_dalek::StaticSecret::from(secret));
        match self
            .persist_new_key(
                key_id.clone(),
                KeyNamespace::AddressKeyAgreement,
                KeyAlgorithm::X25519,
                keypair,
                seed,
            )
            .await
        {
            Ok(()) => Ok(key_id),
            Err(KeyVaultError::KeyAlreadyExists(_)) => {
                let stored = self.public_key(&key_id).await?;
                if stored != PublicKey::X25519(public) {
                    return Err(KeyVaultError::InvalidKeyFormat(
                        "existing X25519 key does not match the address key derivation".into(),
                    ));
                }
                Ok(key_id)
            }
            Err(error) => Err(error),
        }
    }

    async fn x25519_agree(
        &self,
        key_id: &KeyId,
        peer_public_key: &[u8; 32],
    ) -> Result<DerivedSecret, KeyVaultError> {
        let actual_namespace = key_id.namespace().ok_or_else(|| {
            KeyVaultError::InvalidKeyFormat(format!("missing namespace prefix: {}", key_id.0))
        })?;
        if actual_namespace != KeyNamespace::AddressKeyAgreement {
            return Err(KeyVaultError::NamespaceViolation {
                key: key_id.0.clone(),
                actual: actual_namespace,
                expected: KeyNamespace::AddressKeyAgreement,
            });
        }
        self.ensure_cached(key_id).await?;
        let guard = self.unlocked.read().await;
        let Some((namespace, algorithm, keypair)) = guard.get(key_id) else {
            return Err(KeyVaultError::KeyNotFound(key_id.0.clone()));
        };
        if *namespace != actual_namespace {
            return Err(KeyVaultError::NamespaceViolation {
                key: key_id.0.clone(),
                actual: *namespace,
                expected: actual_namespace,
            });
        }
        if *algorithm != KeyAlgorithm::X25519 {
            return Err(KeyVaultError::AlgorithmMismatch {
                key: key_id.0.clone(),
                actual: *algorithm,
                expected: KeyAlgorithm::X25519,
            });
        }
        let Keypair::X25519(secret_key) = keypair else {
            return Err(KeyVaultError::AlgorithmMismatch {
                key: key_id.0.clone(),
                actual: *algorithm,
                expected: KeyAlgorithm::X25519,
            });
        };
        let shared = secret_key.diffie_hellman(&x25519_dalek::PublicKey::from(*peer_public_key));
        if !shared.was_contributory() {
            return Err(KeyVaultError::AgreementFailed(
                "x25519 peer public key is not contributory".into(),
            ));
        }
        Ok(DerivedSecret::new(shared.to_bytes().to_vec()))
    }

    async fn load(&self, key_id: &KeyId) -> Result<(), KeyVaultError> {
        self.ensure_cached(key_id).await?;
        let (index, lock) = self.locked_index_snapshot().await?;
        let entry = index.find(&key_id.0).cloned();
        match entry {
            Some(entry) => {
                Self::validate_entry(key_id, &entry)?;
                drop(lock);
                Ok(())
            }
            None => {
                drop(lock);
                self.unlocked.write().await.remove(key_id);
                Err(KeyVaultError::KeyNotFound(key_id.0.clone()))
            }
        }
    }

    async fn sign(&self, key_id: &KeyId, payload: &[u8]) -> Result<Signature, KeyVaultError> {
        self.ensure_cached(key_id).await?;
        let (index, lock) = self.locked_index_snapshot().await?;
        let entry = index.find(&key_id.0).cloned();
        let Some(entry) = entry else {
            drop(lock);
            self.unlocked.write().await.remove(key_id);
            return Err(KeyVaultError::KeyNotFound(key_id.0.clone()));
        };
        Self::validate_entry(key_id, &entry)?;
        let guard = self.unlocked.read().await;
        let Some((namespace, algorithm, keypair)) = guard.get(key_id) else {
            drop(guard);
            drop(lock);
            return Err(KeyVaultError::KeyNotFound(key_id.0.clone()));
        };
        if *namespace != entry.namespace || *algorithm != entry.algorithm {
            return Err(KeyVaultError::InvalidKeyFormat(
                "cached key does not match on-disk index".into(),
            ));
        }
        sign_with(keypair, *algorithm, payload)
    }

    async fn public_key(&self, key_id: &KeyId) -> Result<PublicKey, KeyVaultError> {
        self.ensure_cached(key_id).await?;
        let (index, lock) = self.locked_index_snapshot().await?;
        let entry = index.find(&key_id.0).cloned();
        let Some(entry) = entry else {
            drop(lock);
            self.unlocked.write().await.remove(key_id);
            return Err(KeyVaultError::KeyNotFound(key_id.0.clone()));
        };
        Self::validate_entry(key_id, &entry)?;
        let guard = self.unlocked.read().await;
        let Some((namespace, algorithm, keypair)) = guard.get(key_id) else {
            drop(guard);
            drop(lock);
            return Err(KeyVaultError::KeyNotFound(key_id.0.clone()));
        };
        if *namespace != entry.namespace || *algorithm != entry.algorithm {
            return Err(KeyVaultError::InvalidKeyFormat(
                "cached key does not match on-disk index".into(),
            ));
        }
        match keypair {
            Keypair::Ed25519(signing_key) => {
                Ok(PublicKey::Ed25519(signing_key.verifying_key().to_bytes()))
            }
            Keypair::Sr25519(secret_key) => {
                Ok(PublicKey::Sr25519(secret_key.to_public().to_bytes()))
            }
            Keypair::X25519(secret_key) => Ok(PublicKey::X25519(
                x25519_dalek::PublicKey::from(secret_key).to_bytes(),
            )),
        }
    }

    async fn list_keys(
        &self,
        namespace: Option<KeyNamespace>,
    ) -> Result<Vec<KeyId>, KeyVaultError> {
        let (index, lock) = self.locked_index_snapshot().await?;
        let mut keys: Vec<KeyId> = index
            .index
            .keys
            .iter()
            .filter(|entry| namespace.is_none_or(|expected| entry.namespace == expected))
            .map(|entry| KeyId(entry.key_id.clone()))
            .collect();
        keys.sort_by(|a, b| a.0.cmp(&b.0));
        // 主动丢弃磁盘索引已不存在的已解锁缓存项。
        let mut cache = self.unlocked.write().await;
        cache.retain(|key_id, _| index.find(&key_id.0).is_some());
        drop(cache);
        drop(lock);
        Ok(keys)
    }

    async fn delete(&self, key_id: &KeyId) -> Result<(), KeyVaultError> {
        let base = self.path.clone();
        let cache = Arc::clone(&self.index_cache);
        let delete_key_id = key_id.0.clone();
        Self::run_blocking(move || -> Result<(), KeyVaultError> {
            let index_path = base.join("index.json");
            let _lock = acquire_lock(&base.join(".index.lock"), LockMode::Exclusive)?;
            let mut disk_index = index::load(&index_path)?;
            if let Some(entry) = disk_index.find(&delete_key_id).cloned() {
                let key_file = base.join(entry.namespace.dir_name()).join(&entry.file);
                disk_index.remove(&delete_key_id);
                index::save(&index_path, &disk_index)?;
                match std::fs::remove_file(&key_file) {
                    Ok(()) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => {
                        // 索引已删除但密钥文件删除失败：尽量恢复索引，保持磁盘一致。
                        let mut rollback = disk_index;
                        rollback.upsert(entry);
                        if let Err(rollback_error) = index::save(&index_path, &rollback) {
                            return Err(KeyVaultError::IoError(format!(
                                "failed to remove key file: {error}; failed to restore index: {rollback_error}"
                            )));
                        }
                        return Err(KeyVaultError::IoError(error.to_string()));
                    }
                }
            }
            match index_stamp(&index_path) {
                Ok(stamp) => {
                    cache.store(stamp, disk_index);
                }
                Err(_) => cache.clear(),
            }
            Ok(())
        })
        .await?;
        self.unlocked.write().await.remove(key_id);
        Ok(())
    }

    async fn sign_checked(
        &self,
        key_id: &KeyId,
        payload: &[u8],
        expected_namespace: KeyNamespace,
        expected_algorithm: KeyAlgorithm,
    ) -> Result<Signature, KeyVaultError> {
        let actual_namespace = key_id.namespace().ok_or_else(|| {
            KeyVaultError::InvalidKeyFormat(format!("missing namespace prefix: {}", key_id.0))
        })?;
        if actual_namespace != expected_namespace {
            return Err(KeyVaultError::NamespaceViolation {
                key: key_id.0.clone(),
                actual: actual_namespace,
                expected: expected_namespace,
            });
        }
        if expected_namespace.allowed_algorithm() != expected_algorithm {
            return Err(KeyVaultError::AlgorithmMismatch {
                key: key_id.0.clone(),
                actual: expected_namespace.allowed_algorithm(),
                expected: expected_algorithm,
            });
        }
        let (index, lock) = self.locked_index_snapshot().await?;
        let entry = index.find(&key_id.0).cloned();
        let Some(entry) = entry else {
            drop(lock);
            self.unlocked.write().await.remove(key_id);
            return Err(KeyVaultError::KeyNotFound(key_id.0.clone()));
        };
        Self::validate_entry(key_id, &entry)?;
        if entry.algorithm != expected_algorithm {
            return Err(KeyVaultError::AlgorithmMismatch {
                key: key_id.0.clone(),
                actual: entry.algorithm,
                expected: expected_algorithm,
            });
        }
        drop(lock);
        self.sign(key_id, payload).await
    }

    async fn derive_key(
        &self,
        key_id: &KeyId,
        expected_namespace: KeyNamespace,
        context: &[u8],
        length: usize,
    ) -> Result<DerivedSecret, KeyVaultError> {
        let actual_namespace = key_id.namespace().ok_or_else(|| {
            KeyVaultError::InvalidKeyFormat(format!("missing namespace prefix: {}", key_id.0))
        })?;
        if actual_namespace != expected_namespace {
            return Err(KeyVaultError::NamespaceViolation {
                key: key_id.0.clone(),
                actual: actual_namespace,
                expected: expected_namespace,
            });
        }
        if expected_namespace != KeyNamespace::ServiceDid {
            return Err(KeyVaultError::Unsupported);
        }
        if length == 0 || length > 255 * 32 {
            return Err(KeyVaultError::DerivationFailed(format!(
                "invalid derived length {length}"
            )));
        }
        self.ensure_cached(key_id).await?;
        let (index, lock) = self.locked_index_snapshot().await?;
        let entry = index.find(&key_id.0).cloned();
        let Some(entry) = entry else {
            drop(lock);
            self.unlocked.write().await.remove(key_id);
            return Err(KeyVaultError::KeyNotFound(key_id.0.clone()));
        };
        Self::validate_entry(key_id, &entry)?;
        let guard = self.unlocked.read().await;
        let Some((namespace, algorithm, keypair)) = guard.get(key_id) else {
            drop(guard);
            drop(lock);
            return Err(KeyVaultError::KeyNotFound(key_id.0.clone()));
        };
        if *namespace != entry.namespace || *algorithm != entry.algorithm {
            return Err(KeyVaultError::InvalidKeyFormat(
                "cached key does not match on-disk index".into(),
            ));
        }
        if *algorithm != KeyAlgorithm::Ed25519 {
            return Err(KeyVaultError::AlgorithmMismatch {
                key: key_id.0.clone(),
                actual: *algorithm,
                expected: KeyAlgorithm::Ed25519,
            });
        }
        let Keypair::Ed25519(signing_key) = keypair else {
            return Err(KeyVaultError::AlgorithmMismatch {
                key: key_id.0.clone(),
                actual: *algorithm,
                expected: KeyAlgorithm::Ed25519,
            });
        };
        let seed = Zeroizing::new(signing_key.to_bytes());
        let hkdf = Hkdf::<Sha256>::new(None, &seed[..]);
        let mut out = vec![0u8; length];
        hkdf.expand(context, &mut out)
            .map_err(|error| KeyVaultError::DerivationFailed(error.to_string()))?;
        Ok(DerivedSecret::new(out))
    }

    async fn store_secret(&self, key_id: &KeyId, secret: &[u8]) -> Result<(), KeyVaultError> {
        let namespace = key_id.namespace().ok_or_else(|| {
            KeyVaultError::InvalidKeyFormat(format!("missing namespace prefix: {}", key_id.0))
        })?;
        if !namespace.is_secret() {
            return Err(KeyVaultError::InvalidKeyFormat(format!(
                "namespace {namespace:?} does not store secrets"
            )));
        }
        let local_id = key_id.local_id().ok_or_else(|| {
            KeyVaultError::InvalidKeyFormat(format!("missing namespace prefix: {}", key_id.0))
        })?;
        index::validate_local_id(namespace, local_id)?;
        let file_name = Self::file_name(key_id);
        let base = self.path.clone();
        let password = self.password.clone();
        let cache = Arc::clone(&self.index_cache);
        let save_key_id = key_id.0.clone();
        let secret = Zeroizing::new(secret.to_vec());
        Self::run_blocking(move || -> Result<(), KeyVaultError> {
            let file_bytes = Self::encrypt_plaintext_with_password(
                &password,
                namespace,
                KeyAlgorithm::Ed25519,
                &secret[..],
            )?;
            let key_file = base.join(namespace.dir_name()).join(&file_name);
            let index_path = base.join("index.json");
            let _lock = acquire_lock(&base.join(".index.lock"), LockMode::Exclusive)?;
            let mut disk_index = index::load(&index_path)?;
            if disk_index.find(&save_key_id).is_some()
                || disk_index.find_secret(&save_key_id).is_some()
            {
                return Err(KeyVaultError::KeyAlreadyExists(save_key_id));
            }
            atomic_write(&key_file, &file_bytes)?;
            disk_index.upsert_secret(SecretEntry {
                key_id: save_key_id,
                namespace,
                file: file_name,
                created_at: now_unix(),
            });
            if let Err(error) = index::save(&index_path, &disk_index) {
                let _ = std::fs::remove_file(&key_file);
                return Err(error);
            }
            match index_stamp(&index_path) {
                Ok(stamp) => {
                    cache.store(stamp, disk_index);
                }
                Err(_) => cache.clear(),
            }
            Ok(())
        })
        .await
    }

    async fn load_secret(&self, key_id: &KeyId) -> Result<Zeroizing<Vec<u8>>, KeyVaultError> {
        let namespace = key_id.namespace().ok_or_else(|| {
            KeyVaultError::InvalidKeyFormat(format!("missing namespace prefix: {}", key_id.0))
        })?;
        if !namespace.is_secret() {
            return Err(KeyVaultError::InvalidKeyFormat(format!(
                "namespace {namespace:?} does not store secrets"
            )));
        }
        let base = self.path.clone();
        let password = self.password.clone();
        let load_key_id = key_id.0.clone();
        Self::run_blocking(move || -> Result<Zeroizing<Vec<u8>>, KeyVaultError> {
            let index_path = base.join("index.json");
            let entry = {
                let _lock = acquire_lock(&base.join(".index.lock"), LockMode::Shared)?;
                let index = index::load(&index_path)?;
                index
                    .find_secret(&load_key_id)
                    .cloned()
                    .ok_or_else(|| KeyVaultError::KeyNotFound(load_key_id.clone()))?
            };
            if entry.namespace != namespace {
                return Err(KeyVaultError::NamespaceViolation {
                    key: load_key_id.clone(),
                    actual: entry.namespace,
                    expected: namespace,
                });
            }
            let raw = std::fs::read(base.join(entry.namespace.dir_name()).join(&entry.file))?;
            let decoded = format::decode(&raw)?;
            if decoded.namespace != entry.namespace {
                return Err(KeyVaultError::InvalidKeyFormat(
                    "secret file namespace does not match index".into(),
                ));
            }
            let plaintext = Self::decrypt_plaintext_with_password(&password, &decoded)?;
            Ok(Zeroizing::new(plaintext))
        })
        .await
    }

    async fn delete_secret(&self, key_id: &KeyId) -> Result<(), KeyVaultError> {
        let namespace = key_id.namespace().ok_or_else(|| {
            KeyVaultError::InvalidKeyFormat(format!("missing namespace prefix: {}", key_id.0))
        })?;
        if !namespace.is_secret() {
            return Err(KeyVaultError::InvalidKeyFormat(format!(
                "namespace {namespace:?} does not store secrets"
            )));
        }
        let base = self.path.clone();
        let cache = Arc::clone(&self.index_cache);
        let delete_key_id = key_id.0.clone();
        Self::run_blocking(move || -> Result<(), KeyVaultError> {
            let index_path = base.join("index.json");
            let _lock = acquire_lock(&base.join(".index.lock"), LockMode::Exclusive)?;
            let mut disk_index = index::load(&index_path)?;
            if let Some(entry) = disk_index.find_secret(&delete_key_id).cloned() {
                let key_file = base.join(entry.namespace.dir_name()).join(&entry.file);
                disk_index.remove_secret(&delete_key_id);
                index::save(&index_path, &disk_index)?;
                match std::fs::remove_file(&key_file) {
                    Ok(()) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => {
                        let mut rollback = disk_index;
                        rollback.upsert_secret(entry);
                        if let Err(rollback_error) = index::save(&index_path, &rollback) {
                            return Err(KeyVaultError::IoError(format!(
                                "failed to remove secret file: {error}; failed to restore index: {rollback_error}"
                            )));
                        }
                        return Err(KeyVaultError::IoError(error.to_string()));
                    }
                }
            }
            match index_stamp(&index_path) {
                Ok(stamp) => {
                    cache.store(stamp, disk_index);
                }
                Err(_) => cache.clear(),
            }
            Ok(())
        })
        .await
    }
}

fn sign_with(
    keypair: &Keypair,
    algorithm: KeyAlgorithm,
    payload: &[u8],
) -> Result<Signature, KeyVaultError> {
    match (algorithm, keypair) {
        (KeyAlgorithm::Ed25519, Keypair::Ed25519(signing_key)) => {
            Ok(Signature(signing_key.sign(payload).to_bytes().to_vec()))
        }
        (KeyAlgorithm::Sr25519, Keypair::Sr25519(secret_key)) => {
            let public_key = secret_key.to_public();
            let signature = secret_key.sign_simple(b"substrate", payload, &public_key);
            Ok(Signature(signature.to_bytes().to_vec()))
        }
        (KeyAlgorithm::X25519, Keypair::X25519(_)) => Err(KeyVaultError::SigningFailed(
            "X25519 keys cannot sign".into(),
        )),
        _ => Err(KeyVaultError::AlgorithmMismatch {
            key: String::new(),
            actual: algorithm,
            expected: algorithm,
        }),
    }
}

#[async_trait]
impl crate::backup::BackupKeyVault for FileKeystore {
    async fn export_backup_entries(
        &self,
    ) -> Result<Vec<crate::backup::BackupKeyVaultEntry>, KeyVaultError> {
        let mut entries = Vec::new();
        for key_id in self.list_keys(None).await? {
            self.ensure_cached(&key_id).await?;
            let (public_key, secret) = {
                let guard = self.unlocked.read().await;
                let Some((_, _, keypair)) = guard.get(&key_id) else {
                    return Err(KeyVaultError::KeyNotFound(key_id.0.clone()));
                };
                match keypair {
                    Keypair::Ed25519(signing_key) => (
                        PublicKey::Ed25519(signing_key.verifying_key().to_bytes()),
                        signing_key.to_bytes().to_vec(),
                    ),
                    Keypair::Sr25519(secret_key) => (
                        PublicKey::Sr25519(secret_key.to_public().to_bytes()),
                        secret_key.to_bytes().to_vec(),
                    ),
                    Keypair::X25519(secret_key) => {
                        let bytes = secret_key.to_bytes();
                        (
                            PublicKey::X25519(x25519_crypto::public_key(&bytes)),
                            bytes.to_vec(),
                        )
                    }
                }
            };
            entries.push(
                crate::backup::BackupKeyVaultEntry::exportable_key(key_id, public_key, &secret)
                    .map_err(map_file_backup_entry_error)?,
            );
        }
        let secret_ids = {
            let (index, lock) = self.locked_index_snapshot().await?;
            let ids: Vec<KeyId> = index
                .index
                .secrets
                .iter()
                .map(|entry| KeyId(entry.key_id.clone()))
                .collect();
            drop(lock);
            ids
        };
        for key_id in secret_ids {
            let secret = self.load_secret(&key_id).await?;
            entries.push(
                crate::backup::BackupKeyVaultEntry::exportable_secret(key_id, secret.as_slice())
                    .map_err(map_file_backup_entry_error)?,
            );
        }
        entries.sort_by(|left, right| left.key_id.cmp(&right.key_id));
        Ok(entries)
    }

    async fn import_backup_entry(
        &self,
        entry: &crate::backup::BackupKeyVaultEntry,
    ) -> Result<(), KeyVaultError> {
        entry.validate().map_err(map_file_backup_entry_error)?;
        if !entry.exportable {
            return Err(KeyVaultError::Unsupported);
        }
        let key_id = KeyId(entry.key_id.clone());
        if entry.namespace.is_secret() {
            let secret = entry.decode_secret().map_err(map_file_backup_entry_error)?;
            self.store_secret(&key_id, &secret).await?;
            return Ok(());
        }
        let algorithm = entry.algorithm.ok_or_else(|| {
            KeyVaultError::InvalidKeyFormat("backup key entry has no algorithm".into())
        })?;
        let secret = entry.decode_secret().map_err(map_file_backup_entry_error)?;
        let keypair = entry.to_keypair().map_err(map_file_backup_entry_error)?;
        self.persist_new_key(key_id, entry.namespace, algorithm, keypair, secret)
            .await
    }
}

fn map_file_backup_entry_error(error: crate::backup::BackupError) -> KeyVaultError {
    KeyVaultError::InvalidKeyFormat(error.to_string())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use std::sync::atomic::Ordering;

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_stale_index_reads_share_one_reload() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keys");
        let password = SecretString::from("password".to_string());
        let reader = Arc::new(FileKeystore::new(path.clone(), password.clone()).unwrap());
        let writer = FileKeystore::new(path, password).unwrap();
        writer
            .generate(KeyNamespace::ClientDid, KeyAlgorithm::Ed25519)
            .await
            .unwrap();

        // The reader was constructed before the writer changed index.json, so
        // its cache is stale.
        let before = reader.index_cache.loads.load(Ordering::SeqCst);
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let reader = Arc::clone(&reader);
            tasks.push(tokio::spawn(async move {
                reader.list_keys(None).await.unwrap()
            }));
        }
        for task in tasks {
            assert_eq!(task.await.unwrap().len(), 1);
        }
        let loads = reader.index_cache.loads.load(Ordering::SeqCst) - before;
        assert_eq!(
            loads, 1,
            "concurrent stale index reads must share a single reload"
        );
    }
}
