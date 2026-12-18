//! 用户交互式确认回调。

use async_trait::async_trait;

use crate::DidSdkError;

/// 签名确认响应。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureResponse {
    /// 用户是否同意。
    pub approved: bool,
    /// 拒绝原因。
    pub reason: Option<String>,
}

/// VP 出示确认响应。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VpResponse {
    /// 用户是否同意。
    pub approved: bool,
    /// 拒绝原因。
    pub reason: Option<String>,
}

/// 授权签名确认响应。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizationResponse {
    /// 用户是否同意。
    pub approved: bool,
    /// 拒绝原因。
    pub reason: Option<String>,
}

fn ensure_approved(approved: bool, reason: Option<String>) -> Result<(), DidSdkError> {
    if approved {
        Ok(())
    } else {
        let _ = reason;
        Err(DidSdkError::UserRejected)
    }
}

/// 用户确认回调。
#[async_trait]
pub trait RequestHandler: Send + Sync {
    /// 确认挑战签名。
    async fn on_challenge(
        &self,
        challenge: &str,
        requestor: &str,
    ) -> Result<SignatureResponse, DidSdkError>;

    /// 确认 VP 出示。
    async fn on_vp_request(
        &self,
        credential_types: &[String],
        challenge: &str,
    ) -> Result<VpResponse, DidSdkError>;

    /// 确认授权签名。
    async fn on_authorization_request(
        &self,
        fields: &[String],
        purpose: &str,
        requestor: &str,
    ) -> Result<AuthorizationResponse, DidSdkError>;

    /// 确认签发 VC 及其 issuer proof。
    async fn on_vc_issue(
        &self,
        issuer: &str,
        credential_types: &[String],
        credential_subject: &serde_json::Value,
    ) -> Result<AuthorizationResponse, DidSdkError>;
}

/// 显式安装后才生效的自动确认策略；默认实例不会安装它。
#[derive(Debug, Default, Clone, Copy)]
pub struct AutoConfirmHandler;

#[async_trait]
impl RequestHandler for AutoConfirmHandler {
    async fn on_challenge(
        &self,
        _challenge: &str,
        _requestor: &str,
    ) -> Result<SignatureResponse, DidSdkError> {
        Ok(SignatureResponse {
            approved: true,
            reason: None,
        })
    }

    async fn on_vp_request(
        &self,
        _credential_types: &[String],
        _challenge: &str,
    ) -> Result<VpResponse, DidSdkError> {
        Ok(VpResponse {
            approved: true,
            reason: None,
        })
    }

    async fn on_authorization_request(
        &self,
        _fields: &[String],
        _purpose: &str,
        _requestor: &str,
    ) -> Result<AuthorizationResponse, DidSdkError> {
        Ok(AuthorizationResponse {
            approved: true,
            reason: None,
        })
    }

    async fn on_vc_issue(
        &self,
        _issuer: &str,
        _credential_types: &[String],
        _credential_subject: &serde_json::Value,
    ) -> Result<AuthorizationResponse, DidSdkError> {
        Ok(AuthorizationResponse {
            approved: true,
            reason: None,
        })
    }
}

pub(crate) fn approve_signature(response: SignatureResponse) -> Result<(), DidSdkError> {
    ensure_approved(response.approved, response.reason)
}

pub(crate) fn approve_vp(response: VpResponse) -> Result<(), DidSdkError> {
    ensure_approved(response.approved, response.reason)
}

pub(crate) fn approve_authorization(response: AuthorizationResponse) -> Result<(), DidSdkError> {
    ensure_approved(response.approved, response.reason)
}
