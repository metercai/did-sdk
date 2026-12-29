//! Unified did-ddk store: keys, credentials and documents under one scope.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use argon2::{Algorithm, Argon2, Params, Version};
use async_trait::async_trait;
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce, Tag};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::keyvault_core::crypto::blake2::blake2b256;
use crate::keyvault_core::{FileKeystore, KeyVault};
use crate::storage::atomic_write;
use crate::{CredentialStore, DidSdkError, FileCredentialStore};

const STORE_FORMAT: &str = "did-ddk/store/v1";
const DOC_MAGIC: &[u8; 4] = b"DDOC";
const DOC_META_MAGIC: &[u8; 4] = b"DDMM";
const DOC_VERSION: u8 = 1;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const ARGON2_M_COST: u32 = 65536;
const ARGON2_T_COST: u32 = 3;
const ARGON2_P_COST: u32 = 1;
const DOC_PASSWORD_LEN_MAX: usize = 4096;

/// A document kind (for example `host-state`). The store itself is generic.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct DocumentKind(String);

impl DocumentKind {
    /// Construct a kind. Empty kinds are rejected.
    pub fn new(kind: impl Into<String>) -> Result<Self, DidSdkError> {
        let kind = kind.into();
        if kind.trim().is_empty() || kind.len() > 128 {
            return Err(DidSdkError::InvalidArgument(
                "document kind must be non-empty and at most 128 bytes".into(),
            ));
        }
        Ok(Self(kind))
    }

    /// Borrow the wire value.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A document address within one store scope.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DocumentKey {
    /// Document kind.
    pub kind: String,
    /// Kind-local document id.
    pub id: String,
}

impl DocumentKey {
    /// Construct a key.
    #[must_use]
    pub fn new(kind: impl Into<String>, id: impl Into<String>) -> Self {
        Self {
            kind: kind.into(),
            id: id.into(),
        }
    }
}

/// One stored document value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredDocument {
    /// Its key.
    pub key: DocumentKey,
    /// Opaque bytes (decoded by the kind's codec).
    pub payload: Vec<u8>,
}

/// Metadata returned by [`DocumentStore::list`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocumentMeta {
    /// Key of the document.
    pub key: DocumentKey,
    /// Length of its (decrypted) payload.
    pub len: usize,
}

/// Storage port for did-ddk documents.
#[async_trait]
pub trait DocumentStore: Send + Sync {
    /// Read one document.
    async fn read(&self, key: &DocumentKey) -> Result<Option<StoredDocument>, DidSdkError>;
    /// Atomically write one document; the owner is the only writer for its scope.
    async fn put(&self, key: &DocumentKey, bytes: &[u8]) -> Result<(), DidSdkError>;
    /// Delete one document if it exists.
    async fn delete(&self, key: &DocumentKey) -> Result<(), DidSdkError>;
    /// List documents of one kind.
    async fn list(&self, kind: &DocumentKind) -> Result<Vec<DocumentMeta>, DidSdkError>;

    /// List metadata for every document in this store, across all kinds.
    ///
    /// The default returns `Unsupported` so existing injected DocumentStore implementations
    /// keep compiling; backup export requires this explicit opt-in capability.
    async fn list_all(&self) -> Result<Vec<DocumentMeta>, DidSdkError> {
        Err(DidSdkError::Unsupported(
            "document store does not support list_all".into(),
        ))
    }
}

/// An opaque store scope (64 lowercase hex characters).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct StoreScope(String);

const DEFAULT_CLIENT_SCOPE_LABEL: &str = "did-sdk/client";

impl StoreScope {
    /// Construct a scope from its 64 hex key.
    pub fn from_hex(hex: impl AsRef<str>) -> Result<Self, DidSdkError> {
        let hex = hex.as_ref();
        if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(DidSdkError::InvalidArgument(
                "store scope must be 64 hex characters".into(),
            ));
        }
        Ok(Self(hex.to_ascii_lowercase()))
    }

    /// Borrow the scope key.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Derive a stable scope from an owner label.
    ///
    /// The label is domain separated; use a distinct label per owner (for
    /// example one client per store). An empty label is rejected.
    pub fn for_label(label: &str) -> Result<Self, DidSdkError> {
        if label.trim().is_empty() {
            return Err(DidSdkError::InvalidArgument(
                "store scope label must not be empty".into(),
            ));
        }
        let mut input = Vec::with_capacity(32 + label.len());
        input.extend_from_slice(b"did-ddk/store-scope/label/v1\0");
        input.extend_from_slice(label.as_bytes());
        Ok(Self(hex::encode(blake2b256(&input))))
    }

    /// The fixed default scope used by a single-client did-sdk store.
    #[allow(clippy::expect_used)] // the default label is a non-empty constant
    #[must_use]
    pub fn default_client() -> Self {
        Self::for_label(DEFAULT_CLIENT_SCOPE_LABEL)
            .expect("the default client scope label is a non-empty constant")
    }

    /// Derive the stable Host scope from a canonical host home.
    pub fn for_host_home(host_home: &Path) -> Result<Self, DidSdkError> {
        let canonical = std::fs::canonicalize(host_home).map_err(|error| {
            DidSdkError::BackendUnavailable(format!(
                "canonicalize host home {}: {error}",
                host_home.display()
            ))
        })?;
        let text = canonical
            .to_str()
            .ok_or_else(|| DidSdkError::InvalidArgument("host home is not valid UTF-8".into()))?;
        let mut input = Vec::with_capacity(64 + text.len());
        input.extend_from_slice(b"did-ddk/store-scope/host/v1\0");
        input.extend_from_slice(text.as_bytes());
        Ok(Self(hex::encode(blake2b256(&input))))
    }
}

impl Default for StoreScope {
    fn default() -> Self {
        Self::default_client()
    }
}

impl Serialize for StoreScope {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for StoreScope {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::from_hex(value).map_err(serde::de::Error::custom)
    }
}

/// Store location and scope.
#[derive(Debug, Clone)]
pub struct StoreConfig {
    /// The store root, owned by did-ddk.
    pub root: PathBuf,
    /// The single owner scope of this handle.
    pub scope: StoreScope,
}

impl StoreConfig {
    /// Directory of this scope: `<root>/scopes/<scope>`.
    #[must_use]
    pub fn scope_dir(&self) -> PathBuf {
        self.root.join("scopes").join(self.scope.as_str())
    }
}

/// A store handle bound to one owner scope and its three classes.
pub struct DidStore {
    keys: Arc<dyn KeyVault>,
    credentials: Arc<dyn CredentialStore>,
    documents: Arc<dyn DocumentStore>,
    scope: Option<StoreScope>,
}

impl DidStore {
    /// Build from three store ports.
    pub fn from_parts(
        keys: Arc<dyn KeyVault>,
        credentials: Arc<dyn CredentialStore>,
        documents: Arc<dyn DocumentStore>,
    ) -> Self {
        Self {
            keys,
            credentials,
            documents,
            scope: None,
        }
    }

    /// Build from three store ports and the scope they belong to.
    pub fn from_parts_with_scope(
        keys: Arc<dyn KeyVault>,
        credentials: Arc<dyn CredentialStore>,
        documents: Arc<dyn DocumentStore>,
        scope: StoreScope,
    ) -> Self {
        Self {
            keys,
            credentials,
            documents,
            scope: Some(scope),
        }
    }

    /// Attach the owner scope to a store built from parts.
    #[must_use]
    pub fn with_scope(mut self, scope: StoreScope) -> Self {
        self.scope = Some(scope);
        self
    }

    /// The owner scope this handle was opened for, when known.
    #[must_use]
    pub fn scope(&self) -> Option<&StoreScope> {
        self.scope.as_ref()
    }

    /// KeyVault port.
    #[must_use]
    pub fn keys(&self) -> &Arc<dyn KeyVault> {
        &self.keys
    }

    /// CredentialStore port.
    #[must_use]
    pub fn credentials(&self) -> &Arc<dyn CredentialStore> {
        &self.credentials
    }

    /// DocumentStore port.
    #[must_use]
    pub fn documents(&self) -> &Arc<dyn DocumentStore> {
        &self.documents
    }

    /// Open the built-in encrypted file store for one scope.
    pub fn open_file(config: &StoreConfig, password: &SecretString) -> Result<Self, DidSdkError> {
        Self::open_file_with_ports(config, password, None, None)
    }

    /// Open the built-in encrypted file store for one scope, replacing the
    /// default KeyVault and/or CredentialStore ports with host implementations.
    ///
    /// The supplied password unlocks the remaining built-in file ports
    /// (credentials and documents) as well as the default KeyVault.
    pub fn open_file_with_ports(
        config: &StoreConfig,
        password: &SecretString,
        keys: Option<Arc<dyn KeyVault>>,
        credentials: Option<Arc<dyn CredentialStore>>,
    ) -> Result<Self, DidSdkError> {
        if password.expose_secret().is_empty()
            || password.expose_secret().len() > DOC_PASSWORD_LEN_MAX
        {
            return Err(DidSdkError::ConfigError(
                "store password must be non-empty and bounded".into(),
            ));
        }
        std::fs::create_dir_all(&config.root).map_err(|error| {
            DidSdkError::BackendUnavailable(format!(
                "create store root {}: {error}",
                config.root.display()
            ))
        })?;
        let manifest = config.root.join("manifest.json");
        if !manifest.exists() {
            let bytes = serde_json::to_vec(&serde_json::json!({"format": STORE_FORMAT}))
                .map_err(|error| DidSdkError::InvalidArgument(error.to_string()))?;
            atomic_write(&manifest, &bytes).map_err(|error| {
                DidSdkError::BackendUnavailable(format!("write store manifest: {error}"))
            })?;
        }
        let dir = config.scope_dir();
        let keys_dir = dir.join("keys");
        let credentials_dir = dir.join("credentials");
        let documents_dir = dir.join("documents");
        for path in [&keys_dir, &credentials_dir, &documents_dir] {
            std::fs::create_dir_all(path).map_err(|error| {
                DidSdkError::BackendUnavailable(format!(
                    "create store dir {}: {error}",
                    path.display()
                ))
            })?;
        }
        let keys: Arc<dyn KeyVault> = match keys {
            Some(keys) => keys,
            None => Arc::new(
                FileKeystore::new(
                    keys_dir,
                    SecretString::from(password.expose_secret().to_owned()),
                )
                .map_err(|error| DidSdkError::ConfigError(error.to_string()))?,
            ),
        };
        let credentials: Arc<dyn CredentialStore> = match credentials {
            Some(credentials) => credentials,
            None => Arc::new(FileCredentialStore::new(
                credentials_dir,
                Some(SecretString::from(password.expose_secret().to_owned())),
            )),
        };
        let documents: Arc<dyn DocumentStore> =
            Arc::new(FileDocumentStore::new(documents_dir, password)?);
        Ok(Self::from_parts_with_scope(
            keys,
            credentials,
            documents,
            config.scope.clone(),
        ))
    }
}

/// Encrypted file document store (one file per document, atomic writes).
pub struct FileDocumentStore {
    root: PathBuf,
    key: [u8; 32],
}

impl Drop for FileDocumentStore {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl FileDocumentStore {
    /// Open/create the encrypted document directory under `root`.
    pub fn new(root: PathBuf, password: &SecretString) -> Result<Self, DidSdkError> {
        std::fs::create_dir_all(&root).map_err(|error| {
            DidSdkError::BackendUnavailable(format!(
                "create document store {}: {error}",
                root.display()
            ))
        })?;
        let salt = load_or_create_salt(&root)?;
        let params = Params::new(ARGON2_M_COST, ARGON2_T_COST, ARGON2_P_COST, Some(32))
            .map_err(|error| DidSdkError::ConfigError(format!("invalid Argon2 params: {error}")))?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut key = [0u8; 32];
        argon2
            .hash_password_into(password.expose_secret().as_bytes(), &salt, &mut key)
            .map_err(|error| DidSdkError::ConfigError(format!("derive document key: {error}")))?;
        Ok(Self { root, key })
    }

    fn path_for(&self, key: &DocumentKey) -> PathBuf {
        let mut input = Vec::new();
        input.extend_from_slice(b"did-ddk/document-id/v1\0");
        input.extend_from_slice(key.kind.as_bytes());
        input.push(0);
        input.extend_from_slice(key.id.as_bytes());
        self.root
            .join(format!("{}.doc", hex::encode(blake2b256(&input))))
    }

    fn seal(&self, plaintext: &[u8]) -> Result<Vec<u8>, DidSdkError> {
        let mut nonce = [0u8; NONCE_LEN];
        getrandom::fill(&mut nonce)
            .map_err(|error| DidSdkError::BackendUnavailable(format!("entropy: {error}")))?;
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&self.key));
        let mut ciphertext = plaintext.to_vec();
        let tag = cipher
            .encrypt_in_place_detached(Nonce::from_slice(&nonce), DOC_MAGIC, &mut ciphertext)
            .map_err(|error| {
                DidSdkError::BackendUnavailable(format!("document encryption: {error}"))
            })?;
        let mut out = Vec::with_capacity(4 + 1 + NONCE_LEN + ciphertext.len() + TAG_LEN);
        out.extend_from_slice(DOC_MAGIC);
        out.push(DOC_VERSION);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ciphertext);
        out.extend_from_slice(&tag);
        Ok(out)
    }

    fn open(&self, bytes: &[u8]) -> Result<Vec<u8>, DidSdkError> {
        if bytes.len() < 4 + 1 + NONCE_LEN + TAG_LEN {
            return Err(DidSdkError::InvalidArgument("document too short".into()));
        }
        if &bytes[..4] != DOC_MAGIC || bytes[4] != DOC_VERSION {
            return Err(DidSdkError::InvalidArgument("bad document format".into()));
        }
        let nonce_start = 5;
        let ciphertext_start = nonce_start + NONCE_LEN;
        let tag_start = bytes.len() - TAG_LEN;
        let mut ciphertext = bytes[ciphertext_start..tag_start].to_vec();
        let mut tag = [0u8; TAG_LEN];
        tag.copy_from_slice(&bytes[tag_start..]);
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&self.key));
        cipher
            .decrypt_in_place_detached(
                Nonce::from_slice(&bytes[nonce_start..ciphertext_start]),
                DOC_MAGIC,
                &mut ciphertext,
                Tag::from_slice(&tag),
            )
            .map_err(|_| DidSdkError::InvalidArgument("document decryption failed".into()))?;
        Ok(ciphertext)
    }

    fn decode(
        &self,
        bytes: &[u8],
        expected: Option<&DocumentKey>,
    ) -> Result<StoredDocument, DidSdkError> {
        let plaintext = self.open(bytes)?;
        let record: StoredDocument = serde_json::from_slice(&plaintext)
            .map_err(|error| DidSdkError::InvalidArgument(format!("parse document: {error}")))?;
        if let Some(expected) = expected {
            if &record.key != expected {
                return Err(DidSdkError::InvalidArgument(
                    "document key does not match its file".into(),
                ));
            }
        }
        Ok(record)
    }

    fn all(&self) -> Result<Vec<StoredDocument>, DidSdkError> {
        let entries = match std::fs::read_dir(&self.root) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => {
                return Err(DidSdkError::BackendUnavailable(format!(
                    "read document store: {error}"
                )));
            }
        };
        let mut out = Vec::new();
        for entry in entries {
            let entry =
                entry.map_err(|error| DidSdkError::BackendUnavailable(error.to_string()))?;
            let path = entry.path();
            if path.extension().and_then(|ext| ext.to_str()) != Some("doc") {
                continue;
            }
            let raw = std::fs::read(&path).map_err(|error| {
                DidSdkError::BackendUnavailable(format!("read {}: {error}", path.display()))
            })?;
            out.push(self.decode(&raw, None)?);
        }
        Ok(out)
    }
}

fn load_or_create_salt(root: &Path) -> Result<[u8; SALT_LEN], DidSdkError> {
    let path = root.join(".doc_meta");
    match std::fs::read(&path) {
        Ok(bytes) => {
            if bytes.len() != 4 + 1 + SALT_LEN
                || &bytes[..4] != DOC_META_MAGIC
                || bytes[4] != DOC_VERSION
            {
                return Err(DidSdkError::InvalidArgument(
                    "invalid document store meta".into(),
                ));
            }
            let mut salt = [0u8; SALT_LEN];
            salt.copy_from_slice(&bytes[5..]);
            Ok(salt)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let mut salt = [0u8; SALT_LEN];
            getrandom::fill(&mut salt)
                .map_err(|error| DidSdkError::BackendUnavailable(format!("entropy: {error}")))?;
            let mut bytes = Vec::with_capacity(4 + 1 + SALT_LEN);
            bytes.extend_from_slice(DOC_META_MAGIC);
            bytes.push(DOC_VERSION);
            bytes.extend_from_slice(&salt);
            atomic_write(&path, &bytes).map_err(|error| {
                DidSdkError::BackendUnavailable(format!("write document store meta: {error}"))
            })?;
            Ok(salt)
        }
        Err(error) => Err(DidSdkError::BackendUnavailable(format!(
            "read document store meta: {error}"
        ))),
    }
}

#[async_trait]
impl DocumentStore for FileDocumentStore {
    async fn read(&self, key: &DocumentKey) -> Result<Option<StoredDocument>, DidSdkError> {
        let path = self.path_for(key);
        let raw = match std::fs::read(&path) {
            Ok(raw) => raw,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(DidSdkError::BackendUnavailable(format!(
                    "read document {}: {error}",
                    path.display()
                )));
            }
        };
        self.decode(&raw, Some(key)).map(Some)
    }

    async fn put(&self, key: &DocumentKey, bytes: &[u8]) -> Result<(), DidSdkError> {
        if key.kind.trim().is_empty()
            || key.id.trim().is_empty()
            || key.kind.len() > 128
            || key.id.len() > 4096
        {
            return Err(DidSdkError::InvalidArgument("invalid document key".into()));
        }
        let record = StoredDocument {
            key: key.clone(),
            payload: bytes.to_vec(),
        };
        let json = serde_json::to_vec(&record).map_err(|error| {
            DidSdkError::InvalidArgument(format!("serialize document: {error}"))
        })?;
        let sealed = self.seal(&json)?;
        atomic_write(&self.path_for(key), &sealed)
            .map_err(|error| DidSdkError::BackendUnavailable(format!("write document: {error}")))
    }

    async fn delete(&self, key: &DocumentKey) -> Result<(), DidSdkError> {
        let path = self.path_for(key);
        match std::fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(DidSdkError::BackendUnavailable(format!(
                "delete document {}: {error}",
                path.display()
            ))),
        }
    }

    async fn list(&self, kind: &DocumentKind) -> Result<Vec<DocumentMeta>, DidSdkError> {
        Ok(self
            .all()?
            .into_iter()
            .filter(|document| document.key.kind == kind.as_str())
            .map(|document| DocumentMeta {
                key: document.key,
                len: document.payload.len(),
            })
            .collect())
    }

    async fn list_all(&self) -> Result<Vec<DocumentMeta>, DidSdkError> {
        Ok(self
            .all()?
            .into_iter()
            .map(|document| DocumentMeta {
                key: document.key,
                len: document.payload.len(),
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::*;
    use secrecy::SecretString;

    #[test]
    fn host_scope_is_stable_and_distinct() {
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        let first = StoreScope::for_host_home(a.path()).unwrap();
        let second = StoreScope::for_host_home(a.path()).unwrap();
        assert_eq!(first, second);
        assert_ne!(first, StoreScope::for_host_home(b.path()).unwrap());
    }

    #[test]
    fn label_scope_and_default_client_scope_are_stable() {
        assert_eq!(
            StoreScope::for_label("client-a").unwrap(),
            StoreScope::for_label("client-a").unwrap()
        );
        assert_ne!(
            StoreScope::for_label("client-a").unwrap(),
            StoreScope::for_label("client-b").unwrap()
        );
        assert_eq!(StoreScope::default(), StoreScope::default_client());
        assert_eq!(StoreScope::default_client().as_str().len(), 64);
        assert!(StoreScope::for_label(" ").is_err());
        let serialized = serde_json::to_string(&StoreScope::default()).unwrap();
        assert_eq!(
            serde_json::from_str::<StoreScope>(&serialized).unwrap(),
            StoreScope::default()
        );
    }

    #[tokio::test]
    async fn documents_round_trip_and_list() {
        let dir = tempfile::tempdir().unwrap();
        let password = SecretString::from("test-password".to_string());
        let config = StoreConfig {
            root: dir.path().join("store"),
            scope: StoreScope::for_host_home(dir.path()).unwrap(),
        };
        let store = DidStore::open_file(&config, &password).unwrap();
        let kind = DocumentKind::new("host-state").unwrap();
        let key = DocumentKey::new("host-state", "current");
        store.documents().put(&key, b"hello").await.unwrap();
        let got = store.documents().read(&key).await.unwrap().unwrap();
        assert_eq!(got.payload, b"hello");
        let listed = store.documents().list(&kind).await.unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].key, key);
        store.documents().delete(&key).await.unwrap();
        assert!(store.documents().read(&key).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn wrong_password_cannot_read_a_document() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("documents");
        let password = SecretString::from("right".to_string());
        let store = FileDocumentStore::new(root.clone(), &password).unwrap();
        let key = DocumentKey::new("test", "one");
        store.put(&key, b"secret").await.unwrap();
        let wrong = FileDocumentStore::new(root, &SecretString::from("wrong".to_string())).unwrap();
        assert!(wrong.read(&key).await.is_err());
    }
}
