//! 加密文件密钥库（namespace 隔离版本）。
//!
//! 每个 key 一个 KVLT `.enc` 文件，按 namespace 子目录存放；`index.json`
//! 保存 `{key_id, namespace, algorithm, file, created_at}`。密码惰性校验。

use std::collections::HashMap;
use std::path::PathBuf;

use argon2::{Algorithm, Argon2, Params, Version};
use async_lock::RwLock;
use async_trait::async_trait;
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce, Tag};
use ed25519_dalek::Signer as _;
use hkdf::Hkdf;
use secrecy::{ExposeSecret, SecretString};
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use crate::keyvault_core::crypto::blake2::blake2b256;
use crate::keyvault_core::crypto::{account_id_to_ss58, encode_did_key, ss58_to_account_id};
use crate::keyvault_core::fsutil::{LockMode, acquire_lock, atomic_write, now_unix};
use crate::keyvault_core::{
    DerivedSecret, KeyAlgorithm, KeyId, KeyNamespace, KeyVault, KeyVaultError, Keypair, PublicKey,
    Signature,
};

pub mod format;
pub mod index;
pub mod password;

use format::SALT_LEN;
use index::KeyEntry;

const ARGON2_M_COST: u32 = 65536;
const ARGON2_T_COST: u32 = 3;
const ARGON2_P_COST: u32 = 1;
const DERIVED_KEY_LEN: usize = 32;
const DEFAULT_SS58_PREFIX: u16 = 42;

type UnlockedEntry = (KeyNamespace, KeyAlgorithm, Keypair);

/// 文件密钥库。
pub struct FileKeystore {
    pub(crate) path: PathBuf,
    pub(crate) password: SecretString,
    pub(crate) unlocked: RwLock<HashMap<KeyId, UnlockedEntry>>,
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
        ] {
            std::fs::create_dir_all(path.join(namespace.dir_name()))?;
        }
        let lock = acquire_lock(&path.join(".index.lock"), LockMode::Shared)?;
        index::load(&path.join("index.json"))?;
        drop(lock);
        if password.expose_secret().is_empty() {
            return Err(KeyVaultError::InvalidPassword);
        }
        Ok(Self {
            path,
            password,
            unlocked: RwLock::new(HashMap::new()),
        })
    }

    fn index_path(&self) -> PathBuf {
        self.path.join("index.json")
    }

    fn key_path(&self, namespace: KeyNamespace, file: &str) -> PathBuf {
        self.path.join(namespace.dir_name()).join(file)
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

    fn derive_key(&self, salt: &[u8; SALT_LEN]) -> Result<Zeroizing<[u8; 32]>, KeyVaultError> {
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
            .hash_password_into(self.password.expose_secret().as_bytes(), salt, &mut key[..])
            .map_err(|error| KeyVaultError::SigningFailed(format!("Argon2 failed: {error}")))?;
        Ok(key)
    }

    fn encrypt_plaintext(
        &self,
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

        let key = self.derive_key(&salt)?;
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

    fn decrypt_plaintext(&self, decoded: &format::Decoded) -> Result<Vec<u8>, KeyVaultError> {
        let key = self.derive_key(&decoded.salt)?;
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
            _ => {
                let actual = match keypair {
                    Keypair::Ed25519(_) => KeyAlgorithm::Ed25519,
                    Keypair::Sr25519(_) => KeyAlgorithm::Sr25519,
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

    fn unlock_entry(
        &self,
        key_id: &KeyId,
        entry: &KeyEntry,
    ) -> Result<UnlockedEntry, KeyVaultError> {
        Self::validate_entry(key_id, entry)?;
        let raw = std::fs::read(self.key_path(entry.namespace, &entry.file))?;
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
        let plaintext = Zeroizing::new(self.decrypt_plaintext(&decoded)?);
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
        };
        Self::validate_public_key(key_id, entry.algorithm, &keypair)?;
        Ok((entry.namespace, entry.algorithm, keypair))
    }

    async fn ensure_cached(&self, key_id: &KeyId) -> Result<(), KeyVaultError> {
        if self.unlocked.read().await.contains_key(key_id) {
            return Ok(());
        }
        // 解密/Argon2/文件 IO 都在锁外完成，避免阻塞其他密钥操作。
        let entry = {
            let lock = acquire_lock(&self.lock_path(), LockMode::Shared)?;
            let index = index::load(&self.index_path())?;
            let entry = index.find(&key_id.0).cloned();
            drop(index);
            drop(lock);
            entry.ok_or_else(|| KeyVaultError::KeyNotFound(key_id.0.clone()))?
        };
        let unlocked = self.unlock_entry(key_id, &entry)?;
        let mut guard = self.unlocked.write().await;
        guard.entry(key_id.clone()).or_insert(unlocked);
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
        let file_name = Self::file_name(&key_id);
        let path = self.key_path(namespace, &file_name);
        let seed = Zeroizing::new(match &keypair {
            Keypair::Ed25519(signing_key) => signing_key.to_bytes().to_vec(),
            Keypair::Sr25519(secret_key) => secret_key.to_bytes().to_vec(),
        });
        let file_bytes = self.encrypt_plaintext(namespace, algorithm, &seed[..])?;
        drop(seed);

        let lock = acquire_lock(&self.lock_path(), LockMode::Exclusive)?;
        // 重新从磁盘加载，避免覆盖其他进程的索引更新。
        let mut disk_index = index::load(&self.index_path())?;
        if disk_index.find(&key_id.0).is_some() {
            return Err(KeyVaultError::KeyAlreadyExists(key_id.0));
        }
        atomic_write(&path, &file_bytes)?;
        disk_index.upsert(KeyEntry {
            key_id: key_id.0.clone(),
            namespace,
            algorithm,
            file: file_name,
            created_at: now_unix(),
        });
        if let Err(error) = index::save(&self.index_path(), &disk_index) {
            // 索引未写入则回滚已写入的密钥文件，避免留下不可见孤儿文件。
            let _ = std::fs::remove_file(&path);
            return Err(error);
        }
        drop(lock);

        self.unlocked
            .write()
            .await
            .insert(key_id.clone(), (namespace, algorithm, keypair));
        Ok(key_id)
    }

    async fn load(&self, key_id: &KeyId) -> Result<(), KeyVaultError> {
        self.ensure_cached(key_id).await?;
        let lock = acquire_lock(&self.lock_path(), LockMode::Shared)?;
        let index = index::load(&self.index_path())?;
        let entry = index.find(&key_id.0).cloned();
        drop(index);
        match entry {
            Some(entry) => {
                Self::validate_entry(key_id, &entry)?;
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
        let lock = acquire_lock(&self.lock_path(), LockMode::Shared)?;
        let index = index::load(&self.index_path())?;
        let entry = index.find(&key_id.0).cloned();
        drop(index);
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
        let lock = acquire_lock(&self.lock_path(), LockMode::Shared)?;
        let index = index::load(&self.index_path())?;
        let entry = index.find(&key_id.0).cloned();
        drop(index);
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
        }
    }

    async fn list_keys(
        &self,
        namespace: Option<KeyNamespace>,
    ) -> Result<Vec<KeyId>, KeyVaultError> {
        let lock = acquire_lock(&self.lock_path(), LockMode::Shared)?;
        let index = index::load(&self.index_path())?;
        let mut keys: Vec<KeyId> = index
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
        let index_path = self.index_path();
        let lock = acquire_lock(&self.lock_path(), LockMode::Exclusive)?;
        let mut disk_index = index::load(&index_path)?;
        if let Some(entry) = disk_index.find(&key_id.0).cloned() {
            let path = self.key_path(entry.namespace, &entry.file);
            disk_index.remove(&key_id.0);
            index::save(&index_path, &disk_index)?;
            match std::fs::remove_file(&path) {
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
        drop(lock);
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
        let lock = acquire_lock(&self.lock_path(), LockMode::Shared)?;
        let index = index::load(&self.index_path())?;
        let entry = index.find(&key_id.0).cloned();
        drop(index);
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
        let lock = acquire_lock(&self.lock_path(), LockMode::Shared)?;
        let index = index::load(&self.index_path())?;
        let entry = index.find(&key_id.0).cloned();
        drop(index);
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
        _ => Err(KeyVaultError::AlgorithmMismatch {
            key: String::new(),
            actual: algorithm,
            expected: algorithm,
        }),
    }
}
