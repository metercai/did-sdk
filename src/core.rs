//! 三种后端、两种运行模式共享的 VC 钱包、确认回调与同步桥接。

use std::future::Future;
use std::sync::{Arc, RwLock as StdRwLock};

use crate::keyvault_core::{KeyId, KeyVaultError};
use async_lock::RwLock;

use crate::DidSdkError;
use crate::server_request::{RequestHandler, approve_authorization, approve_signature, approve_vp};
use crate::vc::VcStore;

pub(crate) struct SdkCore {
    pub(crate) vcs: VcStore,
    pub(crate) handler: StdRwLock<Option<Arc<dyn RequestHandler>>>,
    pub(crate) active_key: RwLock<Option<KeyId>>,
}

impl SdkCore {
    pub(crate) fn new(
        vc_storage_path: std::path::PathBuf,
        vc_password: Option<secrecy::SecretString>,
    ) -> Result<Self, DidSdkError> {
        Ok(Self {
            vcs: VcStore::new(vc_storage_path, vc_password)?,
            handler: StdRwLock::new(None),
            active_key: RwLock::new(None),
        })
    }

    pub(crate) fn set_handler(&self, handler: Arc<dyn RequestHandler>) {
        let mut guard = self
            .handler
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = Some(handler);
    }

    fn current_handler(&self) -> Option<Arc<dyn RequestHandler>> {
        self.handler
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    pub(crate) async fn confirm_challenge(
        &self,
        challenge: &str,
        requestor: &str,
    ) -> Result<(), DidSdkError> {
        match self.current_handler() {
            Some(handler) => approve_signature(handler.on_challenge(challenge, requestor).await?),
            None => Ok(()),
        }
    }

    pub(crate) async fn confirm_vp(
        &self,
        credential_types: &[String],
        challenge: &str,
    ) -> Result<(), DidSdkError> {
        match self.current_handler() {
            Some(handler) => approve_vp(handler.on_vp_request(credential_types, challenge).await?),
            None => Ok(()),
        }
    }

    pub(crate) async fn confirm_authorization(
        &self,
        fields: &[String],
        purpose: &str,
        requestor: &str,
    ) -> Result<(), DidSdkError> {
        match self.current_handler() {
            Some(handler) => approve_authorization(
                handler
                    .on_authorization_request(fields, purpose, requestor)
                    .await?,
            ),
            None => Ok(()),
        }
    }
}

/// 同步桥接：用于规格中声明为同步、但底层 KeyVault/Backend 为异步的 API。
///
/// `futures::executor::block_on` 不启动 Tokio runtime；FileKeystore 只用
/// async-lock + 同步文件 IO，因此可用。
pub(crate) fn block_on_future<F: Future>(future: F) -> F::Output {
    futures::executor::block_on(future)
}

/// 把 `KeyVaultError` 映射为 `DidSdkError`。
pub(crate) fn map_vault_err(error: KeyVaultError) -> DidSdkError {
    use crate::keyvault_core::KeyVaultError as KE;
    match error {
        KE::KeyNotFound(message) => DidSdkError::KeyNotFound(message),
        KE::KeyAlreadyExists(message) => {
            DidSdkError::InvalidArgument(format!("key exists: {message}"))
        }
        KE::UserRejected => DidSdkError::UserRejected,
        KE::InvalidPassword => DidSdkError::SigningFailed("invalid password".into()),
        KE::Locked => DidSdkError::SigningFailed("keystore locked".into()),
        KE::SigningFailed(message) => DidSdkError::SigningFailed(message),
        KE::DerivationFailed(message) => {
            DidSdkError::SigningFailed(format!("key derivation failed: {message}"))
        }
        KE::IoError(message) => DidSdkError::BackendUnavailable(message),
        KE::InvalidKeyFormat(message) => DidSdkError::InvalidArgument(message),
        KE::DecryptionFailed => DidSdkError::SigningFailed("decryption failed".into()),
        KE::SerializationError(message) => DidSdkError::InvalidArgument(message),
        KE::Unsupported => DidSdkError::Unsupported("keystore operation".into()),
        KE::NamespaceViolation {
            key,
            actual,
            expected,
        } => DidSdkError::InvalidArgument(format!(
            "namespace violation for {key}: {actual:?} != {expected:?}"
        )),
        KE::AlgorithmMismatch {
            key,
            actual,
            expected,
        } => DidSdkError::InvalidArgument(format!(
            "algorithm mismatch for {key}: {actual:?} != {expected:?}"
        )),
    }
}
