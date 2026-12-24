//! VC 钱包、确认回调与 KeyVault 错误映射。

use std::sync::{Arc, RwLock as StdRwLock};

use crate::keyvault_core::KeyVaultError;

use crate::DidSdkError;
use crate::server_request::{
    AuthorizationRequest, RequestHandler, SignatureRequest, VcIssueRequest, VpRequest,
    approve_authorization, approve_signature, approve_vp,
};
use crate::vc::CredentialStore;

pub(crate) struct SdkCore {
    pub(crate) credentials: Arc<dyn CredentialStore>,
    pub(crate) handler: StdRwLock<Option<Arc<dyn RequestHandler>>>,
}

impl SdkCore {
    pub(crate) fn new(credentials: Arc<dyn CredentialStore>) -> Self {
        Self {
            credentials,
            handler: StdRwLock::new(None),
        }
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
        request: &SignatureRequest<'_>,
    ) -> Result<(), DidSdkError> {
        match self.current_handler() {
            Some(handler) => approve_signature(handler.on_challenge(request).await?),
            None => Err(DidSdkError::ConfirmationUnavailable),
        }
    }

    pub(crate) async fn confirm_vp(&self, request: &VpRequest<'_>) -> Result<(), DidSdkError> {
        match self.current_handler() {
            Some(handler) => approve_vp(handler.on_vp_request(request).await?),
            None => Err(DidSdkError::ConfirmationUnavailable),
        }
    }

    pub(crate) async fn confirm_authorization(
        &self,
        request: &AuthorizationRequest<'_>,
    ) -> Result<(), DidSdkError> {
        match self.current_handler() {
            Some(handler) => {
                approve_authorization(handler.on_authorization_request(request).await?)
            }
            None => Err(DidSdkError::ConfirmationUnavailable),
        }
    }

    pub(crate) async fn confirm_vc_issue(
        &self,
        request: &VcIssueRequest<'_>,
    ) -> Result<(), DidSdkError> {
        match self.current_handler() {
            Some(handler) => approve_authorization(handler.on_vc_issue(request).await?),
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
        KE::AgreementFailed(message) => {
            DidSdkError::SigningFailed(format!("key agreement failed: {message}"))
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
