//! 内存密钥库：测试、Mock 模式与显式 `scheme = "memory-keystore"` 使用。

use std::collections::HashMap;

use async_lock::RwLock;
use async_trait::async_trait;
use ed25519_dalek::Signer as _;
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use crate::keyvault_core::crypto::x25519 as x25519_crypto;
use crate::keyvault_core::crypto::{account_id_to_ss58, encode_did_key};
use crate::keyvault_core::{
    DerivedSecret, KeyAlgorithm, KeyId, KeyNamespace, KeyVault, KeyVaultError, Keypair, PublicKey,
    Signature,
};

type Entry = (KeyNamespace, KeyAlgorithm, Keypair);

/// 内存密钥库。进程退出后密钥丢失，不落盘。
#[derive(Default)]
pub struct MemoryKeystore {
    keys: RwLock<HashMap<KeyId, Entry>>,
    secrets: RwLock<HashMap<KeyId, Zeroizing<Vec<u8>>>>,
}

impl MemoryKeystore {
    /// 创建空的内存密钥库。
    pub fn new() -> Self {
        Self::default()
    }

    fn generate_ed25519() -> Result<(Keypair, String), KeyVaultError> {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut seed[..])
            .map_err(|e| KeyVaultError::SigningFailed(format!("entropy unavailable: {e}")))?;
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&seed);
        let public = signing_key.verifying_key().to_bytes();
        let local_id = encode_did_key(&public)
            .strip_prefix("did:key:")
            .unwrap_or_default()
            .to_string();
        Ok((Keypair::Ed25519(signing_key), format!("did_key_{local_id}")))
    }

    fn generate_sr25519() -> Result<(Keypair, String), KeyVaultError> {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut seed[..])
            .map_err(|e| KeyVaultError::SigningFailed(format!("entropy unavailable: {e}")))?;
        let mini = schnorrkel::MiniSecretKey::from_bytes(&seed[..])
            .map_err(|e| KeyVaultError::SigningFailed(format!("invalid sr25519 seed: {e}")))?;
        let secret = mini.expand(schnorrkel::ExpansionMode::Ed25519);
        let public = secret.to_public().to_bytes();
        let local_id = account_id_to_ss58(&public, 42);
        Ok((Keypair::Sr25519(secret), local_id))
    }

    fn generate_x25519() -> Result<(Keypair, String), KeyVaultError> {
        let mut secret = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut secret[..])
            .map_err(|e| KeyVaultError::SigningFailed(format!("entropy unavailable: {e}")))?;
        let public = x25519_crypto::public_key(&secret);
        let local_id = format!("x25519_{}", hex::encode(public));
        Ok((
            Keypair::X25519(x25519_dalek::StaticSecret::from(*secret)),
            local_id,
        ))
    }
}

#[async_trait]
impl KeyVault for MemoryKeystore {
    async fn generate(
        &self,
        namespace: KeyNamespace,
        algorithm: KeyAlgorithm,
    ) -> Result<KeyId, KeyVaultError> {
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
        let (keypair, local_id) = match algorithm {
            KeyAlgorithm::Ed25519 => Self::generate_ed25519()?,
            KeyAlgorithm::Sr25519 => Self::generate_sr25519()?,
            KeyAlgorithm::X25519 => Self::generate_x25519()?,
        };
        let key_id = KeyId::new(namespace, &local_id);
        self.keys
            .write()
            .await
            .insert(key_id.clone(), (namespace, algorithm, keypair));
        Ok(key_id)
    }

    async fn load(&self, key_id: &KeyId) -> Result<(), KeyVaultError> {
        if self.keys.read().await.contains_key(key_id) {
            Ok(())
        } else {
            Err(KeyVaultError::KeyNotFound(key_id.0.clone()))
        }
    }

    async fn sign(&self, key_id: &KeyId, payload: &[u8]) -> Result<Signature, KeyVaultError> {
        let guard = self.keys.read().await;
        let (namespace, algorithm, keypair) = guard
            .get(key_id)
            .ok_or_else(|| KeyVaultError::KeyNotFound(key_id.0.clone()))?;
        let actual_namespace = key_id.namespace().ok_or_else(|| {
            KeyVaultError::InvalidKeyFormat(format!("missing namespace prefix: {}", key_id.0))
        })?;
        if *namespace != actual_namespace {
            return Err(KeyVaultError::NamespaceViolation {
                key: key_id.0.clone(),
                actual: *namespace,
                expected: actual_namespace,
            });
        }
        if *algorithm != actual_namespace.allowed_algorithm() {
            return Err(KeyVaultError::AlgorithmMismatch {
                key: key_id.0.clone(),
                actual: *algorithm,
                expected: actual_namespace.allowed_algorithm(),
            });
        }
        sign_with(keypair, *algorithm, payload)
    }

    async fn public_key(&self, key_id: &KeyId) -> Result<PublicKey, KeyVaultError> {
        let guard = self.keys.read().await;
        let (_, _, keypair) = guard
            .get(key_id)
            .ok_or_else(|| KeyVaultError::KeyNotFound(key_id.0.clone()))?;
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
        let guard = self.keys.read().await;
        let mut keys: Vec<KeyId> = guard
            .iter()
            .filter(|(_, (entry_namespace, _, _))| {
                namespace.is_none_or(|expected| entry_namespace == &expected)
            })
            .map(|(key_id, _)| key_id.clone())
            .collect();
        keys.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(keys)
    }

    async fn delete(&self, key_id: &KeyId) -> Result<(), KeyVaultError> {
        self.keys.write().await.remove(key_id);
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
        let guard = self.keys.read().await;
        let (entry_namespace, algorithm, keypair) = guard
            .get(key_id)
            .ok_or_else(|| KeyVaultError::KeyNotFound(key_id.0.clone()))?;
        if *entry_namespace != actual_namespace {
            return Err(KeyVaultError::NamespaceViolation {
                key: key_id.0.clone(),
                actual: *entry_namespace,
                expected: actual_namespace,
            });
        }
        if *algorithm != expected_algorithm {
            return Err(KeyVaultError::AlgorithmMismatch {
                key: key_id.0.clone(),
                actual: *algorithm,
                expected: expected_algorithm,
            });
        }
        if *algorithm != actual_namespace.allowed_algorithm() {
            return Err(KeyVaultError::AlgorithmMismatch {
                key: key_id.0.clone(),
                actual: *algorithm,
                expected: actual_namespace.allowed_algorithm(),
            });
        }
        sign_with(keypair, *algorithm, payload)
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
        let guard = self.keys.read().await;
        let (entry_namespace, algorithm, keypair) = guard
            .get(key_id)
            .ok_or_else(|| KeyVaultError::KeyNotFound(key_id.0.clone()))?;
        if *entry_namespace != actual_namespace {
            return Err(KeyVaultError::NamespaceViolation {
                key: key_id.0.clone(),
                actual: *entry_namespace,
                expected: actual_namespace,
            });
        }
        if *algorithm != actual_namespace.allowed_algorithm() {
            return Err(KeyVaultError::AlgorithmMismatch {
                key: key_id.0.clone(),
                actual: *algorithm,
                expected: actual_namespace.allowed_algorithm(),
            });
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
        let seed = signing_key.to_bytes();
        derive_ed25519_secret(seed, context, length)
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
        if self.keys.read().await.contains_key(key_id)
            || self.secrets.read().await.contains_key(key_id)
        {
            return Err(KeyVaultError::KeyAlreadyExists(key_id.0.clone()));
        }
        self.secrets
            .write()
            .await
            .insert(key_id.clone(), Zeroizing::new(secret.to_vec()));
        Ok(())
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
        self.secrets
            .read()
            .await
            .get(key_id)
            .cloned()
            .ok_or_else(|| KeyVaultError::KeyNotFound(key_id.0.clone()))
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
        self.secrets.write().await.remove(key_id);
        Ok(())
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
        let (derived, secret) = {
            let guard = self.keys.read().await;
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
            let secret = x25519_crypto::derive_address_agreement_secret(&seed)?;
            let public = x25519_crypto::public_key(&secret);
            let derived = KeyId::new(
                KeyNamespace::AddressKeyAgreement,
                &format!("x25519_{}", hex::encode(public)),
            );
            (derived, *secret)
        };
        self.keys
            .write()
            .await
            .entry(derived.clone())
            .or_insert_with(|| {
                (
                    KeyNamespace::AddressKeyAgreement,
                    KeyAlgorithm::X25519,
                    Keypair::X25519(x25519_dalek::StaticSecret::from(secret)),
                )
            });
        Ok(derived)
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
        let guard = self.keys.read().await;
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
}

fn derive_ed25519_secret(
    mut seed: [u8; 32],
    context: &[u8],
    length: usize,
) -> Result<DerivedSecret, KeyVaultError> {
    let hkdf = Hkdf::<Sha256>::new(None, &seed);
    seed.zeroize();
    let mut out = vec![0u8; length];
    hkdf.expand(context, &mut out)
        .map_err(|error| KeyVaultError::DerivationFailed(error.to_string()))?;
    Ok(DerivedSecret::new(out))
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
impl crate::backup::BackupKeyVault for MemoryKeystore {
    async fn export_backup_entries(
        &self,
    ) -> Result<Vec<crate::backup::BackupKeyVaultEntry>, KeyVaultError> {
        let mut entries = Vec::new();
        {
            let guard = self.keys.read().await;
            for (key_id, (_, _, keypair)) in guard.iter() {
                let (public_key, secret) = match keypair {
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
                };
                entries.push(
                    crate::backup::BackupKeyVaultEntry::exportable_key(
                        key_id.clone(),
                        public_key,
                        &secret,
                    )
                    .map_err(map_backup_entry_error)?,
                );
            }
        }
        {
            let guard = self.secrets.read().await;
            for (key_id, secret) in guard.iter() {
                entries.push(
                    crate::backup::BackupKeyVaultEntry::exportable_secret(
                        key_id.clone(),
                        secret.as_slice(),
                    )
                    .map_err(map_backup_entry_error)?,
                );
            }
        }
        entries.sort_by(|left, right| left.key_id.cmp(&right.key_id));
        Ok(entries)
    }

    async fn import_backup_entry(
        &self,
        entry: &crate::backup::BackupKeyVaultEntry,
    ) -> Result<(), KeyVaultError> {
        entry.validate().map_err(map_backup_entry_error)?;
        if !entry.exportable {
            return Err(KeyVaultError::Unsupported);
        }
        let key_id = KeyId(entry.key_id.clone());
        if entry.namespace.is_secret() {
            let secret = entry.decode_secret().map_err(map_backup_entry_error)?;
            let mut guard = self.secrets.write().await;
            if guard.contains_key(&key_id) {
                return Err(KeyVaultError::KeyAlreadyExists(key_id.0));
            }
            guard.insert(key_id, secret);
            return Ok(());
        }
        let algorithm = entry.algorithm.ok_or_else(|| {
            KeyVaultError::InvalidKeyFormat("backup key entry has no algorithm".into())
        })?;
        let keypair = entry.to_keypair().map_err(map_backup_entry_error)?;
        let mut guard = self.keys.write().await;
        if guard.contains_key(&key_id) {
            return Err(KeyVaultError::KeyAlreadyExists(key_id.0));
        }
        guard.insert(key_id, (entry.namespace, algorithm, keypair));
        Ok(())
    }
}

fn map_backup_entry_error(error: crate::backup::BackupError) -> KeyVaultError {
    KeyVaultError::InvalidKeyFormat(error.to_string())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::derive_ed25519_secret;

    #[test]
    fn derive_ed25519_secret_has_stable_vectors() {
        let seed: [u8; 32] = std::array::from_fn(|index| (index + 1) as u8);
        let db = derive_ed25519_secret(seed, b"AIMail:advanced:db:v1", 32).unwrap();
        let seal = derive_ed25519_secret(seed, b"AIMail:advanced:seal:v1", 32).unwrap();
        let code = derive_ed25519_secret(seed, b"AIMail:advanced:code:v1", 32).unwrap();
        assert_eq!(
            hex::encode(db.as_bytes()),
            "451e1c61df96d080498c84034add4044ed5f9d204b8c6452aee438ca054c2cab"
        );
        assert_eq!(
            hex::encode(seal.as_bytes()),
            "7e45cce08512697674ff9ce537b91efe7557431a181bb587d3fe27e5da66173e"
        );
        assert_eq!(
            hex::encode(code.as_bytes()),
            "7b95df641894cbad34c864d0755b834b4841edc6464b0f15c470639a3b30af57"
        );
    }
}
