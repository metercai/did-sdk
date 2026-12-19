//! 用户交互式确认回调。

use async_trait::async_trait;

use crate::{AnchorIntent, DidSdkError, Disclosure, VerifiableCredential};

/// 签名确认请求。
///
/// `message_digest` 是待签名字节的 BLAKE2b-256 小写 hex；`payload_summary`
/// 由调用方提供，仅用于展示，不能作为安全决策的唯一依据。
#[derive(Debug, Clone)]
pub struct SignatureRequest<'a> {
    /// 实际使用的签名 DID。
    pub signer_did: &'a str,
    /// 签名目的。
    pub purpose: &'a str,
    /// 调用方提供的载荷摘要（不可信，仅用于展示）。
    pub payload_summary: &'a str,
    /// 待签名字节的 BLAKE2b-256（小写 hex）。
    pub message_digest: &'a str,
    /// 待签名字节长度。
    pub message_len: usize,
    /// 请求方。
    pub requestor: Option<&'a str>,
}

/// VP 出示确认请求。
#[derive(Debug, Clone)]
pub struct VpRequest<'a> {
    /// holder DID。
    pub holder: &'a str,
    /// VP challenge。
    pub challenge: &'a str,
    /// VP domain。
    pub domain: &'a str,
    /// VC 类型集合（排序去重）。
    pub credential_types: &'a [String],
    /// 将要出示的完整 VC。
    pub credentials: &'a [VerifiableCredential],
    /// 将要披露的属性。
    pub disclosures: &'a [Disclosure],
}

/// 授权/委托签名确认请求。
#[derive(Debug, Clone)]
pub struct AuthorizationRequest<'a> {
    /// 被签名字段名。
    pub fields: &'a [String],
    /// 签名用途。
    pub purpose: &'a str,
    /// 请求方。
    pub requestor: &'a str,
    /// 实际参与签名的字段值。
    pub values: &'a serde_json::Value,
}

/// VC 签发确认请求。
///
/// Confirmation runs before the issuer proof is signed and, when an anchor
/// provider is used, before the anchor is created.
#[derive(Debug, Clone)]
pub struct VcIssueRequest<'a> {
    /// issuer DID。
    pub issuer: &'a str,
    /// VC 类型。
    pub credential_types: &'a [String],
    /// 构建后的 credentialSubject。
    pub credential_subject: &'a serde_json::Value,
    /// 调用方传入的原始 claims。
    pub claims: &'a serde_json::Value,
    /// 由选择性声明派生出的 Disclosures。
    pub disclosures: &'a [Disclosure],
    /// 标准 W3C `credentialStatus`（若存在）。
    pub credential_status: Option<&'a serde_json::Value>,
    /// Anchor that would be created if this issuance is approved.
    pub anchor_intent: Option<&'a AnchorIntent>,
    /// Anchor payload hash that would be committed if this issuance is approved.
    pub anchor_payload_hash: Option<&'a str>,
}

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
        request: &SignatureRequest<'_>,
    ) -> Result<SignatureResponse, DidSdkError>;

    /// 确认 VP 出示。
    async fn on_vp_request(&self, request: &VpRequest<'_>) -> Result<VpResponse, DidSdkError>;

    /// 确认授权签名。
    async fn on_authorization_request(
        &self,
        request: &AuthorizationRequest<'_>,
    ) -> Result<AuthorizationResponse, DidSdkError>;

    /// 确认签发 VC 及其 issuer proof。
    async fn on_vc_issue(
        &self,
        request: &VcIssueRequest<'_>,
    ) -> Result<AuthorizationResponse, DidSdkError>;
}

/// 显式安装后才生效的自动确认策略；默认实例不会安装它。
#[derive(Debug, Default, Clone, Copy)]
pub struct AutoConfirmHandler;

#[async_trait]
impl RequestHandler for AutoConfirmHandler {
    async fn on_challenge(
        &self,
        _request: &SignatureRequest<'_>,
    ) -> Result<SignatureResponse, DidSdkError> {
        Ok(SignatureResponse {
            approved: true,
            reason: None,
        })
    }

    async fn on_vp_request(&self, _request: &VpRequest<'_>) -> Result<VpResponse, DidSdkError> {
        Ok(VpResponse {
            approved: true,
            reason: None,
        })
    }

    async fn on_authorization_request(
        &self,
        _request: &AuthorizationRequest<'_>,
    ) -> Result<AuthorizationResponse, DidSdkError> {
        Ok(AuthorizationResponse {
            approved: true,
            reason: None,
        })
    }

    async fn on_vc_issue(
        &self,
        _request: &VcIssueRequest<'_>,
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
