//! VC 钱包、确认回调与 KeyVault 错误映射。

use std::sync::{Arc, RwLock as StdRwLock};

use crate::keyvault_core::KeyVaultError;

use crate::DidSdkError;
use crate::server_request::{RequestHandler, approve_authorization, approve_signature, approve_vp};
use crate::vc::VcStore;

pub(crate) struct SdkCore {
    pub(crate) vcs: VcStore,
    pub(crate) handler: StdRwLock<Option<Arc<dyn RequestHandler>>>,
}

impl SdkCore {
    pub(crate) fn new(
        vc_storage_path: std::path::PathBuf,
        vc_password: Option<secrecy::SecretString>,
    ) -> Result<Self, DidSdkError> {
        Ok(Self {
            vcs: VcStore::new(vc_storage_path, vc_password)?,
            handler: StdRwLock::new(None),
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
            None => Err(DidSdkError::ConfirmationUnavailable),
        }
    }

    pub(crate) async fn confirm_vp(
        &self,
        credential_types: &[String],
        challenge: &str,
    ) -> Result<(), DidSdkError> {
        match self.current_handler() {
            Some(handler) => approve_vp(handler.on_vp_request(credential_types, challenge).await?),
            None => Err(DidSdkError::ConfirmationUnavailable),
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
            None => Err(DidSdkError::ConfirmationUnavailable),
        }
    }

    pub(crate) async fn confirm_vc_issue(
        &self,
        issuer: &str,
        credential_types: &[String],
        credential_subject: &serde_json::Value,
    ) -> Result<(), DidSdkError> {
        match self.current_handler() {
            Some(handler) => approve_authorization(
                handler
                    .on_vc_issue(issuer, credential_types, credential_subject)
                    .await?,
            ),
            None => Err(DidSdkError::ConfirmationUnavailable),
        }
    }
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
        KE::InvalidPassword => DidSdkError::InvalidPassword,
        KE::Locked => DidSdkError::KeystoreLocked,
        KE::SigningFailed(message) => DidSdkError::SigningFailed(message),
        KE::DerivationFailed(message) => {
            DidSdkError::SigningFailed(format!("key derivation failed: {message}"))
        }
        KE::IoError(message) => DidSdkError::BackendUnavailable(message),
        KE::InvalidKeyFormat(message) => DidSdkError::InvalidKeyFormat(message),
        KE::DecryptionFailed => DidSdkError::DecryptionFailed,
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
