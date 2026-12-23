//! Protected HostSeed storage abstraction.

use std::path::PathBuf;
use std::sync::Mutex;

use async_trait::async_trait;
use zeroize::Zeroizing;

use crate::DidSdkError;
use crate::keyvault_core::fsutil;

use super::identity::HOST_SEED_LEN;

/// Local root secret for deriving HostDID generations.
///
/// This type is a storage/format alias. It is intentionally not `Debug`, `Serialize`,
/// `Display` or convertible to a public string.
pub type HostSeed = Zeroizing<[u8; HOST_SEED_LEN]>;

/// Storage interface for the HostSeed.
///
/// Implementations may be backed by a platform key service; the default implementation protects
/// a private file in the host home. A Host child process receives only a derived HostDID seed and
/// must never receive a HostSeed.
#[async_trait]
pub trait HostSeedStore: Send + Sync {
    /// Load the HostSeed, or `None` when no HostSeed has been stored.
    async fn load(&self) -> Result<Option<HostSeed>, DidSdkError>;

    /// Store a HostSeed. Implementations must write atomically/privately and must not log it.
    async fn store(&self, seed: &HostSeed) -> Result<(), DidSdkError>;
}

/// File-backed HostSeed store with private-file atomic writes.
pub struct FileHostSeedStore {
    path: PathBuf,
}

impl FileHostSeedStore {
    /// Construct a file-backed HostSeed store.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// Path of the private HostSeed file.
    pub fn path(&self) -> &std::path::Path {
        &self.path
    }
}

#[async_trait]
impl HostSeedStore for FileHostSeedStore {
    async fn load(&self) -> Result<Option<HostSeed>, DidSdkError> {
        match std::fs::read(&self.path) {
            Ok(bytes) => {
                if bytes.len() != HOST_SEED_LEN {
                    return Err(DidSdkError::HostSeedUnavailable(format!(
                        "HostSeed file {} has invalid length {}",
                        self.path.display(),
                        bytes.len()
                    )));
                }
                let mut seed = Zeroizing::new([0u8; HOST_SEED_LEN]);
                seed.copy_from_slice(&bytes);
                Ok(Some(seed))
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(DidSdkError::HostSeedUnavailable(format!(
                "read HostSeed file {}: {error}",
                self.path.display()
            ))),
        }
    }

    async fn store(&self, seed: &HostSeed) -> Result<(), DidSdkError> {
        fsutil::atomic_write(&self.path, seed.as_ref()).map_err(|error| {
            DidSdkError::HostSeedUnavailable(format!(
                "write HostSeed file {}: {error}",
                self.path.display()
            ))
        })
    }
}

/// In-memory HostSeed store for tests and explicit memory mode.
#[derive(Default)]
pub struct MemoryHostSeedStore {
    seed: Mutex<Option<HostSeed>>,
}

impl MemoryHostSeedStore {
    /// Construct an empty HostSeed store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Construct a store pre-populated with a HostSeed.
    pub fn with_seed(seed: [u8; HOST_SEED_LEN]) -> Self {
        Self {
            seed: Mutex::new(Some(Zeroizing::new(seed))),
        }
    }
}

#[async_trait]
impl HostSeedStore for MemoryHostSeedStore {
    async fn load(&self) -> Result<Option<HostSeed>, DidSdkError> {
        Ok(self
            .seed
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone())
    }

    async fn store(&self, seed: &HostSeed) -> Result<(), DidSdkError> {
        *self
            .seed
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(seed.clone());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::*;

    #[tokio::test]
    async fn memory_store_round_trip() {
        let store = MemoryHostSeedStore::new();
        assert!(store.load().await.unwrap().is_none());
        let seed = Zeroizing::new([3u8; 32]);
        store.store(&seed).await.unwrap();
        assert_eq!(store.load().await.unwrap().unwrap().as_ref(), &[3u8; 32]);
    }

    #[tokio::test]
    async fn file_store_round_trip_and_missing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".aimail-host").join("host.seed");
        let store = FileHostSeedStore::new(&path);
        assert!(store.load().await.unwrap().is_none());
        let seed = Zeroizing::new([4u8; 32]);
        store.store(&seed).await.unwrap();
        assert_eq!(store.load().await.unwrap().unwrap().as_ref(), &[4u8; 32]);
    }

    #[tokio::test]
    async fn file_store_rejects_bad_length() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bad.seed");
        std::fs::write(&path, [1u8; 4]).unwrap();
        let store = FileHostSeedStore::new(path);
        assert!(matches!(
            store.load().await,
            Err(DidSdkError::HostSeedUnavailable(_))
        ));
    }
}
