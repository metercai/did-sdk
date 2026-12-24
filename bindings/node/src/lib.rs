//! did-sdk Node/TypeScript 绑定。

#![allow(missing_docs)]

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use async_trait::async_trait;
use napi::Env;
use napi::bindgen_prelude::{BigInt, Buffer};
use napi::threadsafe_function::{ErrorStrategy, ThreadsafeFunction};
use napi_derive::napi;

use secrecy::SecretString;

use did_sdk::{
    DidSdkConfig, DidSdkError as CoreError, Disclosure, PeerNumalgo, SelectiveVpRequest,
    StoreScope, VerifiableCredential, build_did_sdk,
    server_request::{
        AuthorizationRequest, AuthorizationResponse, RequestHandler, SignatureRequest,
        SignatureResponse, VcIssueRequest, VpRequest, VpResponse,
    },
};

type Sdk = did_sdk::DidSdk;

#[derive(Debug, serde::Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
enum AnchorClaimContextInput {
    EmailBinding {
        did: String,
        email: String,
        #[serde(alias = "keyAgreementPublicKey")]
        key_agreement_public_key: String,
    },
    DomainControl {
        domain: String,
        txt_records: Vec<String>,
    },
}

impl AnchorClaimContextInput {
    fn as_claim_context(&self) -> did_sdk::anchor_claim::AnchorClaimContext<'_> {
        match self {
            Self::EmailBinding {
                did,
                email,
                key_agreement_public_key,
            } => did_sdk::anchor_claim::AnchorClaimContext::EmailBinding {
                did,
                email,
                key_agreement_public_key,
            },
            Self::DomainControl {
                domain,
                txt_records,
            } => did_sdk::anchor_claim::AnchorClaimContext::DomainControl {
                domain,
                txt_records,
            },
        }
    }
}

fn invalid_argument(error: impl std::fmt::Display) -> napi::Error {
    napi::Error::from_reason(format!("InvalidArgument: {error}"))
}

fn parse_json<T: serde::de::DeserializeOwned>(value: serde_json::Value) -> napi::Result<T> {
    serde_json::from_value(value).map_err(invalid_argument)
}

/// JS 构造参数。
#[napi(object)]
pub struct JsConfigOverrides {
    pub store_root: Option<String>,
    pub store_scope: Option<String>,
    pub key_vault_scheme: Option<String>,
    pub password: Option<String>,
    pub password_file: Option<String>,
}

/// JS 签名上下文。
#[napi(object)]
pub struct JsSigningContext {
    pub purpose: String,
    pub payload_summary: Option<String>,
    pub requestor: Option<String>,
}

/// 请求处理器收到的事件。
#[napi(object)]
#[derive(Clone, Default)]
pub struct JsRequestHandlerEvent {
    #[napi(js_name = "type")]
    pub event_type: String,
    pub signer_did: Option<String>,
    pub purpose: Option<String>,
    pub payload_summary: Option<String>,
    pub message_digest: Option<String>,
    pub message_len: Option<f64>,
    pub requestor: Option<String>,
    pub challenge: Option<String>,
    pub domain: Option<String>,
    pub holder: Option<String>,
    pub credential_types: Option<Vec<String>>,
    pub credentials: Option<serde_json::Value>,
    pub disclosures: Option<serde_json::Value>,
    pub fields: Option<Vec<String>>,
    pub values: Option<serde_json::Value>,
    pub issuer: Option<String>,
    pub credential_subject: Option<serde_json::Value>,
    pub claims: Option<serde_json::Value>,
    pub credential_status: Option<serde_json::Value>,
    pub anchor_intent: Option<serde_json::Value>,
    pub anchor_payload_hash: Option<String>,
}

struct JsRequestHandler {
    callback: ThreadsafeFunction<JsRequestHandlerEvent, ErrorStrategy::Fatal>,
}

impl JsRequestHandler {
    async fn decide(
        &self,
        event: JsRequestHandlerEvent,
    ) -> Result<(bool, Option<String>), CoreError> {
        let value: serde_json::Value = self.callback.call_async(event).await.map_err(|error| {
            CoreError::SigningFailed(format!("request handler failed: {error}"))
        })?;
        decision_from_json(value)
    }
}

fn decision_from_json(value: serde_json::Value) -> Result<(bool, Option<String>), CoreError> {
    match value {
        serde_json::Value::Bool(approved) => Ok((approved, None)),
        serde_json::Value::Object(map) => {
            // Marker emitted by wrapper.js when the host callback threw or
            // returned anything other than a valid decision. This is an error,
            // not a user rejection, and matches the Python bridge.
            if map
                .get("handler_error")
                .and_then(serde_json::Value::as_bool)
                == Some(true)
            {
                let message = map
                    .get("reason")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("request handler failed");
                return Err(CoreError::SigningFailed(format!(
                    "request handler failed: {message}"
                )));
            }
            let approved = map
                .get("approved")
                .and_then(serde_json::Value::as_bool)
                .ok_or_else(|| {
                    CoreError::SigningFailed(
                        "request handler must return { approved: boolean } or boolean".into(),
                    )
                })?;
            let reason = map
                .get("reason")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned);
            Ok((approved, reason))
        }
        _ => Err(CoreError::SigningFailed(
            "request handler must return { approved: boolean } or boolean".into(),
        )),
    }
}

fn bigint_to_u64(value: &BigInt, field: &str) -> napi::Result<u64> {
    let (negative, value, lossless) = value.get_u64();
    if negative || !lossless {
        return Err(napi::Error::from_reason(format!(
            "InvalidArgument: {field} must be a non-negative 64-bit integer"
        )));
    }
    Ok(value)
}

impl RequestHandler for JsRequestHandler {
    fn on_challenge<'life0, 'life1, 'life2, 'async_trait>(
        &'life0 self,
        request: &'life1 SignatureRequest<'life2>,
    ) -> Pin<Box<dyn Future<Output = Result<SignatureResponse, CoreError>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        'life2: 'async_trait,
        Self: 'async_trait,
    {
        let event = JsRequestHandlerEvent {
            event_type: "challenge".into(),
            signer_did: Some(request.signer_did.to_string()),
            purpose: Some(request.purpose.to_string()),
            payload_summary: Some(request.payload_summary.to_string()),
            message_digest: Some(request.message_digest.to_string()),
            message_len: Some(request.message_len as f64),
            requestor: request.requestor.map(str::to_owned),
            ..Default::default()
        };
        Box::pin(async move {
            let (approved, reason) = self.decide(event).await?;
            Ok(SignatureResponse { approved, reason })
        })
    }

    fn on_vp_request<'life0, 'life1, 'life2, 'async_trait>(
        &'life0 self,
        request: &'life1 VpRequest<'life2>,
    ) -> Pin<Box<dyn Future<Output = Result<VpResponse, CoreError>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        'life2: 'async_trait,
        Self: 'async_trait,
    {
        let event = JsRequestHandlerEvent {
            event_type: "vp_request".into(),
            holder: Some(request.holder.to_string()),
            challenge: Some(request.challenge.to_string()),
            domain: Some(request.domain.to_string()),
            credential_types: Some(request.credential_types.to_vec()),
            credentials: Some(
                serde_json::to_value(request.credentials).unwrap_or(serde_json::Value::Null),
            ),
            disclosures: Some(
                serde_json::to_value(request.disclosures).unwrap_or(serde_json::Value::Null),
            ),
            ..Default::default()
        };
        Box::pin(async move {
            let (approved, reason) = self.decide(event).await?;
            Ok(VpResponse { approved, reason })
        })
    }

    fn on_authorization_request<'life0, 'life1, 'life2, 'async_trait>(
        &'life0 self,
        request: &'life1 AuthorizationRequest<'life2>,
    ) -> Pin<Box<dyn Future<Output = Result<AuthorizationResponse, CoreError>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        'life2: 'async_trait,
        Self: 'async_trait,
    {
        let event = JsRequestHandlerEvent {
            event_type: "authorization_request".into(),
            fields: Some(request.fields.to_vec()),
            purpose: Some(request.purpose.to_string()),
            requestor: Some(request.requestor.to_string()),
            values: Some(request.values.clone()),
            ..Default::default()
        };
        Box::pin(async move {
            let (approved, reason) = self.decide(event).await?;
            Ok(AuthorizationResponse { approved, reason })
        })
    }

    fn on_vc_issue<'life0, 'life1, 'life2, 'async_trait>(
        &'life0 self,
        request: &'life1 VcIssueRequest<'life2>,
    ) -> Pin<Box<dyn Future<Output = Result<AuthorizationResponse, CoreError>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        'life2: 'async_trait,
        Self: 'async_trait,
    {
        let event = JsRequestHandlerEvent {
            event_type: "vc_issue".into(),
            issuer: Some(request.issuer.to_string()),
            credential_types: Some(request.credential_types.to_vec()),
            credential_subject: Some(request.credential_subject.clone()),
            claims: Some(request.claims.clone()),
            disclosures: Some(
                serde_json::to_value(request.disclosures).unwrap_or(serde_json::Value::Null),
            ),
            credential_status: request.credential_status.cloned(),
            anchor_intent: request
                .anchor_intent
                .and_then(|intent| serde_json::to_value(intent).ok()),
            anchor_payload_hash: request.anchor_payload_hash.map(str::to_owned),
            ..Default::default()
        };
        Box::pin(async move {
            let (approved, reason) = self.decide(event).await?;
            Ok(AuthorizationResponse { approved, reason })
        })
    }
}

fn to_config(overrides: Option<JsConfigOverrides>) -> napi::Result<DidSdkConfig> {
    let mut config = DidSdkConfig::default();
    let Some(overrides) = overrides else {
        return Ok(config);
    };
    if let Some(path) = overrides.store_root {
        config.store_root = path.into();
    }
    if let Some(scope) = overrides.store_scope {
        config.store_scope = StoreScope::from_hex(scope).map_err(to_napi_err)?;
    }
    if let Some(scheme) = overrides.key_vault_scheme {
        config.key_vault_scheme = scheme;
    }
    if let Some(password) = overrides.password {
        config.resolved_password = Some(SecretString::from(password));
    }
    if let Some(file) = overrides.password_file {
        config.password_file = file.into();
    }
    Ok(config)
}

fn to_napi_err(error: CoreError) -> napi::Error {
    let code = match &error {
        CoreError::UserRejected => "UserRejected",
        CoreError::SigningFailed(_) => "SigningFailed",
        CoreError::ConfirmationUnavailable => "ConfirmationUnavailable",
        CoreError::InvalidPassword => "InvalidPassword",
        CoreError::InvalidKeyFormat(_) => "InvalidKeyFormat",
        CoreError::DecryptionFailed => "DecryptionFailed",
        CoreError::KeystoreLocked => "KeystoreLocked",
        CoreError::KeyNotFound(_)
        | CoreError::VcNotFound(_)
        | CoreError::SelfIdentityNotFound(_) => "NotFound",
        CoreError::DisclosureHashMismatch(_) => "DisclosureHashMismatch",
        CoreError::DisclosureDuplicate(_) => "DisclosureDuplicate",
        CoreError::DisclosureAmbiguous(_) => "DisclosureAmbiguous",
        CoreError::DisclosureMissing(_) => "DisclosureMissing",
        CoreError::SdAlgUnsupported(_) => "SdAlgUnsupported",
        CoreError::InvalidArgument(_)
        | CoreError::UnsupportedDidMethod(_)
        | CoreError::DidResolutionFailed(_) => "InvalidArgument",
        _ => "DidSdkError",
    };
    napi::Error::new(napi::Status::GenericFailure, format!("{code}: {error}"))
}

fn to_json<T: serde::Serialize>(value: &T) -> napi::Result<serde_json::Value> {
    serde_json::to_value(value)
        .map_err(|error| napi::Error::from_reason(format!("SerializeError: {error}")))
}

fn parse_numalgo(value: &str) -> napi::Result<PeerNumalgo> {
    match value.to_ascii_lowercase().as_str() {
        "0" | "zero" => Ok(PeerNumalgo::Zero),
        "1" | "one" => Ok(PeerNumalgo::One),
        "2" | "two" => Ok(PeerNumalgo::Two),
        other => Err(napi::Error::from_reason(format!(
            "InvalidArgument: invalid PeerNumalgo {other}"
        ))),
    }
}

/// did-sdk Node/TypeScript 客户端。
#[napi]
pub struct DidSdk {
    inner: Arc<Sdk>,
    config: DidSdkConfig,
}

#[napi]
impl DidSdk {
    #[napi(constructor)]
    pub fn new(overrides: Option<JsConfigOverrides>) -> napi::Result<Self> {
        let config = to_config(overrides)?;
        let sdk = build_did_sdk(&config).map_err(to_napi_err)?;
        Ok(Self { inner: sdk, config })
    }

    #[napi]
    pub async fn generate_did_key(&self) -> napi::Result<String> {
        self.inner.generate_did_key().await.map_err(to_napi_err)
    }

    #[napi]
    pub async fn generate_did_key_with_label(
        &self,
        label: Option<String>,
    ) -> napi::Result<serde_json::Value> {
        let local = self
            .inner
            .generate_did_key_with_label(label.as_deref())
            .await
            .map_err(to_napi_err)?;
        to_json(&local)
    }

    #[napi]
    pub fn list_local_dids(&self) -> napi::Result<serde_json::Value> {
        to_json(&self.inner.list_local_dids())
    }

    #[napi]
    pub async fn attach_did_key(
        &self,
        did: String,
        key_id: String,
        label: Option<String>,
    ) -> napi::Result<serde_json::Value> {
        let local = self
            .inner
            .attach_did_key(&did, did_sdk::keyvault_core::KeyId(key_id), label)
            .await
            .map_err(to_napi_err)?;
        to_json(&local)
    }

    /// 安装同步请求处理器；未安装时所有需要确认的操作 fail closed。
    #[napi]
    pub fn set_request_handler(
        &self,
        env: Env,
        #[napi(
            ts_arg_type = "(event: JsRequestHandlerEvent) => boolean | { approved: boolean; reason?: string }"
        )]
        mut callback: ThreadsafeFunction<JsRequestHandlerEvent, ErrorStrategy::Fatal>,
    ) -> napi::Result<()> {
        callback.unref(&env)?;
        self.inner
            .set_request_handler(Arc::new(JsRequestHandler { callback }));
        Ok(())
    }

    #[napi]
    pub fn set_active_did(&self, did: String) -> napi::Result<()> {
        self.inner.set_active_did(&did).map_err(to_napi_err)
    }

    #[napi]
    pub async fn generate_did_peer(&self, numalgo: String) -> napi::Result<String> {
        let numalgo = parse_numalgo(&numalgo)?;
        self.inner
            .generate_did_peer(numalgo)
            .await
            .map_err(to_napi_err)
    }

    #[napi]
    pub async fn sign_with_did_key(
        &self,
        message: Buffer,
        context: Option<JsSigningContext>,
    ) -> napi::Result<Buffer> {
        let context = context.map(|context| did_sdk::SigningContext {
            purpose: context.purpose,
            payload_summary: context.payload_summary.unwrap_or_default(),
            requestor: context.requestor,
        });
        let signature = self
            .inner
            .sign_with_did_key(
                message.as_ref(),
                context.unwrap_or_else(|| did_sdk::SigningContext {
                    purpose: "sign".into(),
                    payload_summary: String::new(),
                    requestor: None,
                }),
            )
            .await
            .map_err(to_napi_err)?;
        Ok(Buffer::from(signature.0))
    }

    #[napi]
    pub async fn sign_with_did(
        &self,
        did: String,
        message: Buffer,
        context: Option<JsSigningContext>,
    ) -> napi::Result<Buffer> {
        let context = context.unwrap_or(JsSigningContext {
            purpose: "sign".into(),
            payload_summary: None,
            requestor: None,
        });
        let signature = self
            .inner
            .sign_with_did(
                &did,
                message.as_ref(),
                did_sdk::SigningContext {
                    purpose: context.purpose,
                    payload_summary: context.payload_summary.unwrap_or_default(),
                    requestor: context.requestor,
                },
            )
            .await
            .map_err(to_napi_err)?;
        Ok(Buffer::from(signature.0))
    }

    #[napi]
    pub async fn verify_with_did(
        &self,
        did: String,
        message: Buffer,
        signature: Buffer,
    ) -> napi::Result<bool> {
        self.inner
            .verify_with_did(&did, message.as_ref(), signature.as_ref())
            .await
            .map_err(to_napi_err)
    }

    #[napi]
    pub fn resolve_did_key(&self, did: String) -> napi::Result<Buffer> {
        let key = self.inner.resolve_did_key(&did).map_err(to_napi_err)?;
        Ok(Buffer::from(key.0.to_vec()))
    }

    #[napi]
    pub fn resolve_did_peer(&self, did: String) -> napi::Result<serde_json::Value> {
        let document = self.inner.resolve_did_peer(&did).map_err(to_napi_err)?;
        to_json(&document)
    }

    #[napi]
    pub fn register_did_document(&self, document: serde_json::Value) -> napi::Result<()> {
        let document: did_sdk::DidDocument = serde_json::from_value(document)
            .map_err(|error| napi::Error::from_reason(format!("InvalidArgument: {error}")))?;
        self.inner
            .register_did_document(document)
            .map_err(to_napi_err)
    }

    #[napi]
    pub async fn create_did(&self) -> napi::Result<serde_json::Value> {
        let record = self.inner.create_did().await.map_err(to_napi_err)?;
        to_json(&record)
    }

    #[napi]
    pub fn resolve_did(&self, did: String) -> napi::Result<Option<serde_json::Value>> {
        let record = self.inner.resolve_did(&did).map_err(to_napi_err)?;
        record.map(|record| to_json(&record)).transpose()
    }

    #[napi]
    pub async fn issue_self_asserted_vc(
        &self,
        claims: serde_json::Value,
    ) -> napi::Result<serde_json::Value> {
        let vc = self
            .inner
            .issue_self_asserted_vc(claims)
            .await
            .map_err(to_napi_err)?;
        to_json(&vc)
    }

    /// Issue a host-grounded EmailBindingVC.
    ///
    /// `issuerHost` signs the separate Host proof; `signer` receives the VC issuer
    /// signing hex and returns the issuer signature. The installed request handler
    /// must approve the VC issuance.
    #[napi]
    pub async fn issue_email_binding_vc(
        &self,
        issuer_host: &HostRuntime,
        issuer_did: String,
        request: serde_json::Value,
        signer: ThreadsafeFunction<String, ErrorStrategy::Fatal>,
    ) -> napi::Result<serde_json::Value> {
        let request: JsEmailBindingVcIssueRequest = parse_json(request)?;
        let host = issuer_host.inner.context().clone();
        let issuer = Arc::new(JsEmailBindingIssuer {
            issuer_did,
            callback: signer,
        });
        let issued = self
            .inner
            .issue_email_binding_vc(&host, issuer, request.into(), None)
            .await
            .map_err(to_napi_err)?;
        to_json(&serde_json::json!({
            "credential": issued.credential,
            "disclosures": issued.disclosures,
            "anchor_id": issued.anchor_id,
            "anchor_payload_hash": issued.anchor_payload_hash,
        }))
    }

    #[napi]
    pub async fn store_vc(&self, vc: serde_json::Value) -> napi::Result<String> {
        let vc: VerifiableCredential = serde_json::from_value(vc)
            .map_err(|error| napi::Error::from_reason(format!("InvalidArgument: {error}")))?;
        self.inner.store_vc(vc).await.map_err(to_napi_err)
    }

    #[napi]
    pub async fn get_vc(&self, vc_hash: String) -> napi::Result<Option<serde_json::Value>> {
        let vc = self.inner.get_vc(&vc_hash).await.map_err(to_napi_err)?;
        vc.map(|vc| to_json(&vc)).transpose()
    }

    #[napi]
    pub async fn list_vcs(&self) -> napi::Result<Vec<serde_json::Value>> {
        let vcs = self.inner.list_vcs().await.map_err(to_napi_err)?;
        vcs.iter().map(to_json).collect()
    }

    #[napi]
    pub async fn remove_vc(&self, vc_hash: String) -> napi::Result<()> {
        self.inner.remove_vc(&vc_hash).await.map_err(to_napi_err)
    }

    #[napi]
    pub async fn build_vp(
        &self,
        vcs: Vec<serde_json::Value>,
        challenge: String,
        domain: String,
    ) -> napi::Result<serde_json::Value> {
        let vcs = vcs
            .into_iter()
            .map(|value| {
                serde_json::from_value::<VerifiableCredential>(value)
                    .map_err(|error| napi::Error::from_reason(format!("InvalidArgument: {error}")))
            })
            .collect::<napi::Result<Vec<_>>>()?;
        let vp = self
            .inner
            .build_vp(vcs, &challenge, &domain)
            .await
            .map_err(to_napi_err)?;
        to_json(&vp)
    }

    #[napi]
    pub async fn verify_vc(&self, vc: serde_json::Value) -> napi::Result<serde_json::Value> {
        let vc: VerifiableCredential = serde_json::from_value(vc)
            .map_err(|error| napi::Error::from_reason(format!("InvalidArgument: {error}")))?;
        let result = self.inner.verify_vc(&vc).await.map_err(to_napi_err)?;
        to_json(&result)
    }

    #[napi]
    pub async fn verify_vp(
        &self,
        vp: serde_json::Value,
        expected_challenge: String,
    ) -> napi::Result<serde_json::Value> {
        let vp: did_sdk::VerifiablePresentation = serde_json::from_value(vp)
            .map_err(|error| napi::Error::from_reason(format!("InvalidArgument: {error}")))?;
        let result = self
            .inner
            .verify_vp(&vp, &expected_challenge)
            .await
            .map_err(to_napi_err)?;
        to_json(&result)
    }

    #[napi]
    pub async fn sign_issue_authorization(
        &self,
        subject_did: String,
        vc_type: String,
        vc_hash: String,
        timestamp: BigInt,
    ) -> napi::Result<Buffer> {
        let timestamp = bigint_to_u64(&timestamp, "timestamp")?;
        let signature = self
            .inner
            .sign_issue_authorization(&subject_did, &vc_type, &vc_hash, timestamp)
            .await
            .map_err(to_napi_err)?;
        Ok(Buffer::from(signature.0))
    }

    #[napi]
    pub async fn sign_delegation_authorization(
        &self,
        vc_hash: String,
        delegate_did: String,
        delegate_operator: String,
        timestamp: BigInt,
    ) -> napi::Result<serde_json::Value> {
        let timestamp = bigint_to_u64(&timestamp, "timestamp")?;
        let authorization = self
            .inner
            .sign_delegation_authorization(&vc_hash, &delegate_did, &delegate_operator, timestamp)
            .await
            .map_err(to_napi_err)?;
        to_json(&authorization)
    }

    #[napi]
    pub async fn issue_selective_vc(
        &self,
        claims: serde_json::Value,
        disclosable: Vec<String>,
    ) -> napi::Result<serde_json::Value> {
        let (vc, disclosures) = self
            .inner
            .issue_selective_vc(claims, &disclosable)
            .await
            .map_err(to_napi_err)?;
        Ok(serde_json::json!({"vc": vc, "disclosures": disclosures}))
    }

    #[napi]
    pub async fn store_vc_with_disclosures(
        &self,
        vc: serde_json::Value,
        disclosures: Vec<serde_json::Value>,
    ) -> napi::Result<String> {
        let vc: VerifiableCredential = serde_json::from_value(vc)
            .map_err(|error| napi::Error::from_reason(format!("InvalidArgument: {error}")))?;
        let disclosures: Vec<Disclosure> = disclosures
            .into_iter()
            .map(|value| {
                serde_json::from_value(value)
                    .map_err(|error| napi::Error::from_reason(format!("InvalidArgument: {error}")))
            })
            .collect::<napi::Result<Vec<_>>>()?;
        self.inner
            .store_vc_with_disclosures(vc, disclosures)
            .await
            .map_err(to_napi_err)
    }

    #[napi]
    pub async fn get_vc_with_disclosures(
        &self,
        vc_hash: String,
    ) -> napi::Result<Option<serde_json::Value>> {
        let bundle = self
            .inner
            .get_vc_with_disclosures(&vc_hash)
            .await
            .map_err(to_napi_err)?;
        Ok(bundle
            .map(|(vc, disclosures)| serde_json::json!({"vc": vc, "disclosures": disclosures})))
    }

    #[napi]
    pub async fn list_disclosable_attributes(&self, vc_hash: String) -> napi::Result<Vec<String>> {
        self.inner
            .list_disclosable_attributes(&vc_hash)
            .await
            .map_err(to_napi_err)
    }

    #[napi]
    pub async fn build_vp_selective(
        &self,
        requests: Vec<serde_json::Value>,
        challenge: String,
        domain: String,
    ) -> napi::Result<serde_json::Value> {
        let requests = requests
            .into_iter()
            .map(|value| {
                serde_json::from_value::<SelectiveVpRequest>(value)
                    .map_err(|error| napi::Error::from_reason(format!("InvalidArgument: {error}")))
            })
            .collect::<napi::Result<Vec<_>>>()?;
        let vp = self
            .inner
            .build_vp_selective(requests, &challenge, &domain)
            .await
            .map_err(to_napi_err)?;
        to_json(&vp)
    }

    #[napi]
    pub fn resolved_config(&self) -> napi::Result<serde_json::Value> {
        to_json(&self.config)
    }

    #[napi(js_name = "issuedVcV1Bytes")]
    pub fn issued_vc_v1_bytes(
        issuer_did: String,
        subject_did: String,
        vc_type: String,
        vc_hash: String,
    ) -> Buffer {
        Buffer::from(did_sdk::keyvault_core::signing_input::issued_vc_v1(
            &issuer_did,
            &subject_did,
            &vc_type,
            &vc_hash,
        ))
    }

    #[napi(js_name = "vpV1Bytes")]
    pub fn vp_v1_bytes(
        holder: String,
        challenge: String,
        domain: String,
        vc_hashes: Vec<String>,
    ) -> Buffer {
        Buffer::from(did_sdk::keyvault_core::signing_input::vp_v1(
            &holder, &challenge, &domain, &vc_hashes,
        ))
    }

    #[napi(js_name = "gatewayAccessV1Bytes")]
    pub fn gateway_access_v1_bytes(did: String, agent_email: String, challenge: String) -> Buffer {
        Buffer::from(did_sdk::keyvault_core::signing_input::gateway_access_v1(
            &did,
            &agent_email,
            &challenge,
        ))
    }

    #[napi(js_name = "vpSdV1Bytes")]
    pub fn vp_sd_v1_bytes(
        holder: String,
        challenge: String,
        domain: String,
        disclosures_hash: String,
        vc_hashes: Vec<String>,
    ) -> Buffer {
        Buffer::from(did_sdk::keyvault_core::signing_input::vp_sd_v1(
            &holder,
            &challenge,
            &domain,
            &disclosures_hash,
            &vc_hashes,
        ))
    }

    #[napi(js_name = "participantRegistrationV1Bytes")]
    pub fn participant_registration_v1_bytes(
        participant_id: u32,
        controller_did: String,
        operator: String,
        chain_role: String,
        business_types: Vec<String>,
        authorized_domains: Vec<String>,
    ) -> Buffer {
        Buffer::from(
            did_sdk::keyvault_core::signing_input::participant_registration_v1(
                participant_id,
                &controller_did,
                &operator,
                &chain_role,
                &business_types,
                &authorized_domains,
            ),
        )
    }

    #[napi(js_name = "providerCredentialClaimsV1Bytes")]
    pub fn provider_credential_claims_v1_bytes(
        profile: String,
        claims: serde_json::Value,
    ) -> napi::Result<Buffer> {
        did_sdk::provider::claims_signing_input(&profile, &claims)
            .map(Buffer::from)
            .map_err(|error| napi::Error::from_reason(format!("InvalidArgument: {error}")))
    }

    #[napi(js_name = "anchorHostEvidenceV1Bytes")]
    pub fn anchor_host_evidence_v1_bytes(
        profile: String,
        claims: serde_json::Value,
    ) -> napi::Result<Buffer> {
        let claims: did_sdk::AnchorHostEvidenceClaims = serde_json::from_value(claims)
            .map_err(|error| napi::Error::from_reason(format!("InvalidArgument: {error}")))?;
        claims
            .signing_input(&profile)
            .map(Buffer::from)
            .map_err(|error| napi::Error::from_reason(format!("InvalidArgument: {error}")))
    }

    #[napi(js_name = "operatorRotationV1Bytes")]
    pub fn operator_rotation_v1_bytes(
        participant_id: u32,
        new_operator: String,
        timestamp: BigInt,
    ) -> napi::Result<Buffer> {
        let timestamp = bigint_to_u64(&timestamp, "timestamp")?;
        Ok(Buffer::from(
            did_sdk::keyvault_core::signing_input::operator_rotation_v1(
                participant_id,
                &new_operator,
                timestamp,
            ),
        ))
    }

    #[napi(js_name = "controllerDidRotationV1Bytes")]
    pub fn controller_did_rotation_v1_bytes(
        participant_id: u32,
        new_controller_did: String,
        timestamp: BigInt,
    ) -> napi::Result<Buffer> {
        let timestamp = bigint_to_u64(&timestamp, "timestamp")?;
        Ok(Buffer::from(
            did_sdk::keyvault_core::signing_input::controller_did_rotation_v1(
                participant_id,
                &new_controller_did,
                timestamp,
            ),
        ))
    }

    #[napi(js_name = "delegationAuthorizationV1Bytes")]
    pub fn delegation_authorization_v1_bytes(
        vc_hash: String,
        delegate_did: String,
        delegate_operator: String,
        timestamp: BigInt,
    ) -> napi::Result<Buffer> {
        let timestamp = bigint_to_u64(&timestamp, "timestamp")?;
        Ok(Buffer::from(
            did_sdk::keyvault_core::signing_input::delegation_authorization_v1(
                &vc_hash,
                &delegate_did,
                &delegate_operator,
                timestamp,
            ),
        ))
    }

    #[napi(js_name = "verifyAttestedAnchor")]
    pub fn verify_attested_anchor(
        attested: serde_json::Value,
        expected_anchor_id: String,
        expected_nonce: String,
        expected_signer: String,
    ) -> napi::Result<serde_json::Value> {
        let attested: did_sdk::AttestedAnchor = parse_json(attested)?;
        let record = did_sdk::verify_attested_anchor(
            &attested,
            &expected_anchor_id,
            &expected_nonce,
            &expected_signer,
        )
        .map_err(invalid_argument)?;
        to_json(&record)
    }

    #[napi(js_name = "verifyAnchorActive")]
    pub fn verify_anchor_active(anchor: serde_json::Value, now: BigInt) -> napi::Result<()> {
        let anchor: did_sdk::AnchorRecord = parse_json(anchor)?;
        let now = bigint_to_u64(&now, "now")?;
        did_sdk::verify_anchor_active(&anchor, now).map_err(invalid_argument)
    }

    #[napi(js_name = "verifyVcAnchorBinding")]
    pub fn verify_vc_anchor_binding(
        vc: serde_json::Value,
        anchor: serde_json::Value,
    ) -> napi::Result<()> {
        let vc: VerifiableCredential = parse_json(vc)?;
        let anchor: did_sdk::AnchorRecord = parse_json(anchor)?;
        did_sdk::verify_vc_anchor_binding(&vc, &anchor).map_err(invalid_argument)
    }

    #[napi(js_name = "verifyAttestedVcAnchor")]
    pub fn verify_attested_vc_anchor(
        attested: serde_json::Value,
        vc: serde_json::Value,
        expected_nonce: String,
        expected_signer: String,
        now: BigInt,
    ) -> napi::Result<serde_json::Value> {
        let attested: did_sdk::AttestedAnchor = parse_json(attested)?;
        let vc: VerifiableCredential = parse_json(vc)?;
        let now = bigint_to_u64(&now, "now")?;
        let record = did_sdk::verify_attested_vc_anchor(
            &attested,
            &vc,
            &expected_nonce,
            &expected_signer,
            now,
        )
        .map_err(invalid_argument)?;
        to_json(&record)
    }

    #[napi(js_name = "verifyHostedAnchorClaim")]
    pub fn verify_hosted_anchor_claim(
        anchor: serde_json::Value,
        context: serde_json::Value,
    ) -> napi::Result<()> {
        let anchor: did_sdk::AnchorRecord = parse_json(anchor)?;
        let context: AnchorClaimContextInput = parse_json(context)?;
        did_sdk::verify_hosted_anchor_claim(&anchor, &context.as_claim_context())
            .map_err(invalid_argument)
    }

    #[napi(js_name = "verifyServiceIdentityBinding")]
    pub fn verify_service_identity_binding(binding: serde_json::Value) -> napi::Result<()> {
        let binding: did_sdk::ServiceIdentityBinding = parse_json(binding)?;
        binding.verify_proofs().map_err(invalid_argument)
    }

    /// Verify a HostLicense v1's own proofs (authority, Host, embedded issuer chain).
    ///
    /// Root-chain relationships, expiry and authority/Host currentness remain verifier policy.
    #[napi(js_name = "verifyHostLicenseProofs")]
    pub fn verify_host_license_proofs(license: serde_json::Value) -> napi::Result<()> {
        let license: did_sdk::HostLicense = parse_json(license)?;
        license.verify_proofs().map_err(invalid_argument)
    }

    /// Author a transferable HostLicense v1 grant as the Advanced Service issuer.
    ///
    /// `signer` receives the canonical claims hex and returns the Ed25519 signature
    /// (hex or `{ signatureHex }`). The licensed Host later completes the grant; this side
    /// never receives the licensed Host key.
    #[napi(js_name = "authorHostLicenseGrant")]
    pub async fn author_host_license_grant(
        issuer_did: String,
        claims: serde_json::Value,
        signer: ThreadsafeFunction<String, ErrorStrategy::Fatal>,
    ) -> napi::Result<serde_json::Value> {
        let claims: did_sdk::HostLicenseClaims = parse_json(claims)?;
        let signer = JsHostLicenseIssuer {
            issuer_did,
            callback: signer,
        };
        let grant = did_sdk::author_host_license_grant(&signer, claims)
            .await
            .map_err(invalid_argument)?;
        to_json(&grant)
    }

    #[napi(js_name = "isServiceIdentityBindingActive")]
    pub fn is_service_identity_binding_active(
        binding: serde_json::Value,
        now: BigInt,
    ) -> napi::Result<bool> {
        let binding: did_sdk::ServiceIdentityBinding = parse_json(binding)?;
        let now = bigint_to_u64(&now, "now")?;
        Ok(binding.is_active_at(now))
    }

    /// Compute the immutable PrincipalHostBinding claims hash used by ActorContext.
    #[napi(js_name = "principalHostBindingHash")]
    pub fn principal_host_binding_hash(binding: serde_json::Value) -> napi::Result<String> {
        let binding: did_sdk::host::PrincipalHostBinding = parse_json(binding)?;
        binding.binding_hash().map_err(invalid_argument)
    }

    /// Verify a PrincipalHostBinding's structure, authority proof and both Host proofs.
    ///
    /// `authority_did` must name the expected Ed25519 did:key authority. Chain-owner
    /// authority lifecycle and Host key/identity currentness are outside this check.
    #[napi(js_name = "verifyPrincipalHostBinding")]
    pub async fn verify_principal_host_binding(
        binding: serde_json::Value,
        authority_did: String,
    ) -> napi::Result<()> {
        let binding: did_sdk::host::PrincipalHostBinding = parse_json(binding)?;
        let verifier = ExpectedHostBindingAuthority {
            issuer_did: authority_did,
        };
        binding
            .verify_claims(&verifier)
            .await
            .map_err(invalid_argument)?;
        Ok(())
    }

    /// Verify an AuthorityDelegation v2's shape and built-in authority/Host proofs.
    ///
    /// Participant-to-operator mapping and the active PrincipalHostBinding context are
    /// separate chain-owner verifier duties (`verify_with_context` in Rust).
    #[napi(js_name = "verifyAuthorityDelegationProofs")]
    pub fn verify_authority_delegation_proofs(binding: serde_json::Value) -> napi::Result<()> {
        let binding: did_sdk::AuthorityDelegation = parse_json(binding)?;
        binding.verify_proofs().map_err(invalid_argument)
    }

    #[napi(js_name = "sr25519SignWithSeed")]
    pub fn sr25519_sign_with_seed(seed_hex: String, payload: Buffer) -> napi::Result<Buffer> {
        let seed = hex::decode(seed_hex)
            .map_err(|error| napi::Error::from_reason(format!("InvalidArgument: {error}")))?;
        let seed: [u8; 32] = seed
            .try_into()
            .map_err(|_| napi::Error::from_reason("InvalidArgument: seed must be 32 bytes"))?;
        Ok(Buffer::from(
            did_sdk::keyvault_core::crypto::sr25519::sign_with_seed(&seed, payload.as_ref()),
        ))
    }

    #[napi(js_name = "ed25519SignWithSeed")]
    pub fn ed25519_sign_with_seed(seed_hex: String, payload: Buffer) -> napi::Result<Buffer> {
        let seed = hex::decode(seed_hex)
            .map_err(|error| napi::Error::from_reason(format!("InvalidArgument: {error}")))?;
        let seed: [u8; 32] = seed
            .try_into()
            .map_err(|_| napi::Error::from_reason("InvalidArgument: seed must be 32 bytes"))?;
        Ok(Buffer::from(
            did_sdk::keyvault_core::crypto::ed25519::sign_with_seed(&seed, payload.as_ref()),
        ))
    }
}

async fn call_js_authority_signer(
    callback: &ThreadsafeFunction<String, ErrorStrategy::Fatal>,
    signing_input: &[u8],
) -> Result<Vec<u8>, CoreError> {
    let input = hex::encode(signing_input);
    let value: serde_json::Value = callback
        .call_async(input)
        .await
        .map_err(|error| CoreError::SigningFailed(format!("authority signer failed: {error}")))?;
    let signature_hex = match &value {
        serde_json::Value::String(signature) => signature.clone(),
        serde_json::Value::Object(map) => map
            .get("signatureHex")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| {
                CoreError::SigningFailed(
                    "authority signer returned an object without signatureHex".into(),
                )
            })?,
        _ => {
            return Err(CoreError::SigningFailed(
                "authority signer must return a hex string or {signatureHex}".into(),
            ));
        }
    };
    let signature = hex::decode(signature_hex).map_err(|error| {
        CoreError::SigningFailed(format!("authority signer returned invalid hex: {error}"))
    })?;
    if signature.len() != 64 {
        return Err(CoreError::SigningFailed(
            "authority signer must return 64 signature bytes".into(),
        ));
    }
    Ok(signature)
}

struct JsHostBindingAuthoritySigner {
    issuer_did: String,
    callback: ThreadsafeFunction<String, ErrorStrategy::Fatal>,
}

#[async_trait]
impl did_sdk::host::HostBindingAuthoritySigner for JsHostBindingAuthoritySigner {
    fn issuer_did(&self) -> &str {
        &self.issuer_did
    }

    async fn sign_host_binding_claims(&self, claims_input: &[u8]) -> Result<Vec<u8>, CoreError> {
        call_js_authority_signer(&self.callback, claims_input)
            .await
            .map_err(|error| {
                CoreError::SigningFailed(format!("HostBinding authority signer failed: {error}"))
            })
    }
}

struct JsSr25519AuthoritySigner {
    authority: String,
    callback: ThreadsafeFunction<String, ErrorStrategy::Fatal>,
}

#[async_trait]
impl did_sdk::ServiceIdentityBindingAuthoritySigner for JsSr25519AuthoritySigner {
    fn authority(&self) -> &str {
        &self.authority
    }

    async fn sign_service_identity_binding_claims(
        &self,
        signing_input: &[u8],
    ) -> Result<Vec<u8>, CoreError> {
        call_js_authority_signer(&self.callback, signing_input)
            .await
            .map_err(|error| {
                CoreError::SigningFailed(format!(
                    "ServiceIdentityBinding authority signer failed: {error}"
                ))
            })
    }
}

#[async_trait]
impl did_sdk::AuthorityDelegationAuthoritySigner for JsSr25519AuthoritySigner {
    fn issuer(&self) -> &str {
        &self.authority
    }

    async fn sign_authority_delegation_claims(
        &self,
        signing_input: &[u8],
    ) -> Result<Vec<u8>, CoreError> {
        call_js_authority_signer(&self.callback, signing_input)
            .await
            .map_err(|error| {
                CoreError::SigningFailed(format!(
                    "AuthorityDelegation authority signer failed: {error}"
                ))
            })
    }
}

struct JsEmailBindingIssuer {
    issuer_did: String,
    callback: ThreadsafeFunction<String, ErrorStrategy::Fatal>,
}

struct JsHostLicenseIssuer {
    issuer_did: String,
    callback: ThreadsafeFunction<String, ErrorStrategy::Fatal>,
}

#[async_trait]
impl did_sdk::HostLicenseIssuerSigner for JsHostLicenseIssuer {
    fn issuer_did(&self) -> &str {
        &self.issuer_did
    }

    async fn sign_host_license_claims(&self, signing_input: &[u8]) -> Result<Vec<u8>, CoreError> {
        call_js_authority_signer(&self.callback, signing_input)
            .await
            .map_err(|error| {
                CoreError::SigningFailed(format!("HostLicense issuer signer failed: {error}"))
            })
    }
}

#[async_trait]
impl did_sdk::CredentialIssuer for JsEmailBindingIssuer {
    fn issuer_did(&self) -> &str {
        &self.issuer_did
    }

    async fn sign_credential(&self, signing_input: &[u8]) -> Result<did_sdk::Signature, CoreError> {
        let signature = call_js_authority_signer(&self.callback, signing_input)
            .await
            .map_err(|error| {
                CoreError::SigningFailed(format!("EmailBindingVC issuer signer failed: {error}"))
            })?;
        Ok(did_sdk::Signature(signature))
    }
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct JsEmailBindingVcIssueRequest {
    holder_did: String,
    email: String,
    subject_host: String,
    #[serde(default)]
    expiration_date: Option<String>,
    #[serde(default)]
    credential_status: Option<serde_json::Value>,
}

impl From<JsEmailBindingVcIssueRequest> for did_sdk::EmailBindingVcIssueRequest {
    fn from(request: JsEmailBindingVcIssueRequest) -> Self {
        Self {
            holder_did: request.holder_did,
            email: request.email,
            subject_host: request.subject_host,
            expiration_date: request.expiration_date,
            credential_status: request.credential_status,
        }
    }
}

struct JsActorRoleAuthorizer {
    callback: ThreadsafeFunction<serde_json::Value, ErrorStrategy::Fatal>,
}

#[async_trait]
impl did_sdk::ActorRoleAuthorizer for JsActorRoleAuthorizer {
    async fn authorize(
        &self,
        principal: &did_sdk::PrincipalRef,
        role: Option<&did_sdk::RoleRef>,
        host: &did_sdk::host::HostRef,
        binding: Option<&did_sdk::host::HostBindingClaims>,
    ) -> Result<(), CoreError> {
        let event = serde_json::json!({
            "principal": principal,
            "role": role,
            "host": host,
            "binding": binding,
        });
        let result: serde_json::Value = self.callback.call_async(event).await.map_err(|error| {
            CoreError::SigningFailed(format!("actor role authorizer failed: {error}"))
        })?;
        let approved = match result {
            serde_json::Value::Bool(approved) => approved,
            serde_json::Value::Object(map) => map
                .get("approved")
                .and_then(serde_json::Value::as_bool)
                .ok_or_else(|| {
                    CoreError::SigningFailed(
                        "actor role authorizer object must contain approved: boolean".into(),
                    )
                })?,
            _ => {
                return Err(CoreError::SigningFailed(
                    "actor role authorizer must return a boolean or {approved}".into(),
                ));
            }
        };
        if approved {
            Ok(())
        } else {
            Err(CoreError::InvalidArgument(
                "actor role authorizer denied the actor".into(),
            ))
        }
    }
}

struct ExpectedHostBindingAuthority {
    issuer_did: String,
}

#[async_trait]
impl did_sdk::host::HostBindingAuthorityVerifier for ExpectedHostBindingAuthority {
    async fn verify(
        &self,
        binding: &did_sdk::host::PrincipalHostBinding,
        claims_input: &[u8],
    ) -> Result<(), did_sdk::host::HostBindingError> {
        if binding.claims.issuer != self.issuer_did {
            return Err(did_sdk::host::HostBindingError::AuthorityRejected(
                "binding issuer is not the expected authority".into(),
            ));
        }
        binding.verify_did_key_authority_signature(claims_input)
    }
}

fn open_host_store(
    host_home: &str,
    overrides: Option<JsConfigOverrides>,
) -> napi::Result<did_sdk::DidStore> {
    let mut config = to_config(overrides)?;
    config.store_scope =
        StoreScope::for_host_home(std::path::Path::new(host_home)).map_err(to_napi_err)?;
    config.open_store().map_err(to_napi_err)
}

/// Process-level Host runtime handle. State is never created implicitly: callers must
/// explicitly initialize a new Host home or open an existing one.
#[napi]
pub struct HostRuntime {
    inner: did_sdk::host::HostRuntime,
}

#[napi]
impl HostRuntime {
    /// Initialize a new Host in an explicit Host home.
    ///
    /// The Host scope DidStore is opened from this configuration (storeRoot/password); the
    /// host scope itself is always `StoreScope::for_host_home(hostHome)`. `trustRootsFile`
    /// first-provisions the single Host trust-roots document from a JSON array of Ed25519
    /// did:key signer DIDs in exactly that file; when omitted, the compile-time bundle is used.
    #[napi(factory)]
    pub async fn initialize_main(
        host_home: String,
        config: Option<JsConfigOverrides>,
        trust_roots_file: Option<String>,
    ) -> napi::Result<Self> {
        let store = open_host_store(&host_home, config)?;
        let source = trust_roots_file.map_or(did_sdk::TrustRootSource::Compiled, |path| {
            did_sdk::TrustRootSource::File(path.into())
        });
        let inner = did_sdk::host::HostRuntime::initialize_main_with_store_and_trust_roots(
            host_home, &store, source,
        )
        .await
        .map_err(to_napi_err)?;
        Ok(Self { inner })
    }

    /// Open an existing Host in an explicit Host home. Missing/corrupt state never
    /// triggers implicit Host creation.
    #[napi(factory)]
    pub async fn open_main(
        host_home: String,
        config: Option<JsConfigOverrides>,
    ) -> napi::Result<Self> {
        let store = open_host_store(&host_home, config)?;
        let inner = did_sdk::host::HostRuntime::open_main_with_store(host_home, &store)
            .await
            .map_err(to_napi_err)?;
        Ok(Self { inner })
    }

    /// Stable Host identifier.
    #[napi(getter)]
    pub fn host_id(&self) -> String {
        self.inner.host_id().to_string()
    }

    /// Current HostDID.
    #[napi(getter)]
    pub fn host_did(&self) -> String {
        self.inner.host_did()
    }

    /// Canonical Host home.
    #[napi(getter)]
    pub fn host_home(&self) -> String {
        self.inner.host_home().display().to_string()
    }

    /// Whether this runtime is the Host main process handle.
    #[napi(getter)]
    pub fn is_main(&self) -> bool {
        self.inner.is_main()
    }

    /// Current HostRef (HostID, HostDID, current HostKeyBinding hash and generation).
    #[napi]
    pub fn host_ref(&self) -> napi::Result<serde_json::Value> {
        to_json(&self.inner.context().host_ref())
    }

    /// Current Host metadata.
    #[napi]
    pub fn info(&self) -> napi::Result<serde_json::Value> {
        let host_ref = self.inner.context().host_ref();
        Ok(serde_json::json!({
            "host_id": host_ref.host_id,
            "host_did": host_ref.host_did,
            "host_home": self.inner.host_home().display().to_string(),
            "is_main": self.inner.is_main(),
            "generation": host_ref.generation,
            "host_ref": host_ref,
        }))
    }

    /// Read the verified Host trust-root signer DIDs from the Host store document.
    #[napi]
    pub async fn trust_roots(&self) -> napi::Result<Vec<String>> {
        self.inner
            .trust_roots()
            .await
            .map(|roots| roots.iter().map(str::to_owned).collect())
            .map_err(to_napi_err)
    }

    /// Replace the whole Host trust-root set (Host main only), signed by the current HostDID.
    #[napi]
    pub async fn replace_trust_roots(&self, root_dids: Vec<String>) -> napi::Result<()> {
        let roots = did_sdk::AnchorProofRoots::from_dids(root_dids)
            .map_err(|error| napi::Error::from_reason(format!("InvalidArgument: {error}")))?;
        self.inner
            .replace_trust_roots(roots)
            .await
            .map_err(to_napi_err)
    }

    /// Sign arbitrary bytes with the current HostDID.
    #[napi]
    pub fn sign_current(&self, payload: Buffer) -> napi::Result<Buffer> {
        self.inner
            .context()
            .sign_current(payload.as_ref())
            .map(Buffer::from)
            .map_err(to_napi_err)
    }

    /// Sign a Host execution proof for a purpose and exact payload.
    #[napi]
    pub fn sign_execution(
        &self,
        purpose: String,
        payload: Buffer,
    ) -> napi::Result<serde_json::Value> {
        let proof = self
            .inner
            .context()
            .sign_execution(&purpose, payload.as_ref())
            .map_err(to_napi_err)?;
        to_json(&proof)
    }

    /// Rotate the Host main process to a new HostKeyBinding generation.
    #[napi]
    pub async fn rotate(&self) -> napi::Result<serde_json::Value> {
        let binding = self.inner.rotate().await.map_err(to_napi_err)?;
        to_json(&binding)
    }

    /// Issue a sensitive child-session payload that inherits this Host's current identity.
    /// The payload contains a HostDID signing seed; transport it only over a protected
    /// parent-to-child channel.
    #[napi]
    pub fn issue_child_session(&self) -> napi::Result<Buffer> {
        let session = self
            .inner
            .issue_child_session()
            .map_err(to_napi_err)?
            .to_bytes()
            .map_err(to_napi_err)?;
        Ok(Buffer::from(session))
    }

    /// Construct a child Host runtime from a session issued by its parent.
    #[napi(factory)]
    pub fn from_child_session(session: Buffer) -> napi::Result<Self> {
        let session =
            did_sdk::host::HostChildSession::from_bytes(session.as_ref()).map_err(to_napi_err)?;
        let inner = did_sdk::host::HostRuntime::from_child_session(session).map_err(to_napi_err)?;
        Ok(Self { inner })
    }

    /// Sign a proposed PrincipalHostBinding claim set with this Host's current key.
    #[napi]
    pub fn accept_principal_host_binding(
        &self,
        claims: serde_json::Value,
    ) -> napi::Result<serde_json::Value> {
        let claims: did_sdk::host::HostBindingClaims = parse_json(claims)?;
        let proof = did_sdk::host::accept_principal_host_binding(&self.inner.context(), &claims)
            .map_err(invalid_argument)?;
        to_json(&proof)
    }

    /// Issue a PrincipalHostBinding as the authority Host.
    ///
    /// `signer` receives the canonical HostBinding claims hex and returns the authority
    /// Ed25519 signature as a hex string (or `{ signatureHex }`). The authority DID must
    /// be a did:key. Chain-owner authority lifecycle and Host currentness policy remain
    /// the caller's responsibility.
    #[napi(js_name = "issuePrincipalHostBinding")]
    pub async fn issue_principal_host_binding(
        &self,
        issuer_did: String,
        claims: serde_json::Value,
        host_acceptance: serde_json::Value,
        signer: ThreadsafeFunction<String, ErrorStrategy::Fatal>,
    ) -> napi::Result<serde_json::Value> {
        let claims: did_sdk::host::HostBindingClaims = parse_json(claims)?;
        let host_acceptance: did_sdk::host::HostExecutionProof = parse_json(host_acceptance)?;
        let host = self.inner.context().clone();
        let signer = JsHostBindingAuthoritySigner {
            issuer_did,
            callback: signer,
        };
        let binding =
            did_sdk::host::issue_principal_host_binding(&host, &signer, claims, host_acceptance)
                .await
                .map_err(invalid_argument)?;
        to_json(&binding)
    }

    /// Verify an ActorContext against this live Host and a signed PrincipalHostBinding.
    ///
    /// The supplied binding's did:key authority proof is checked against `authorityDid`;
    /// authority lifecycle/registry policy and global Host currentness remain caller duties.
    /// `roleAuthorizer` receives `{principal, role, host, binding}` and returns a boolean or
    /// `{ approved }`.
    #[napi(js_name = "verifyActorContext")]
    pub async fn verify_actor_context(
        &self,
        actor: serde_json::Value,
        binding: Option<serde_json::Value>,
        authority_did: String,
        role_authorizer: ThreadsafeFunction<serde_json::Value, ErrorStrategy::Fatal>,
    ) -> napi::Result<serde_json::Value> {
        let actor: did_sdk::ActorContext = parse_json(actor)?;
        let binding = binding
            .map(parse_json::<did_sdk::host::PrincipalHostBinding>)
            .transpose()?;
        let host = self.inner.context().clone();
        let verifier = ExpectedHostBindingAuthority {
            issuer_did: authority_did,
        };
        let authorizer = JsActorRoleAuthorizer {
            callback: role_authorizer,
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or_default();
        let verified = actor
            .verify(&host, binding.as_ref(), &verifier, &authorizer, now)
            .await
            .map_err(invalid_argument)?;
        to_json(&serde_json::json!({
            "actor": verified.actor,
            "principal_host_binding": verified.principal_host_binding,
        }))
    }

    /// Issue a ServiceIdentityBinding v1 as the authority Host.
    ///
    /// `signer` receives the canonical claims hex and returns the authority Sr25519
    /// signature (hex or `{ signatureHex }`). `authority` is the SS58 chain account.
    #[napi(js_name = "issueServiceIdentityBinding")]
    pub async fn issue_service_identity_binding(
        &self,
        authority: String,
        claims: serde_json::Value,
        signer: ThreadsafeFunction<String, ErrorStrategy::Fatal>,
    ) -> napi::Result<serde_json::Value> {
        let claims: did_sdk::ServiceIdentityBindingClaims = parse_json(claims)?;
        let host = self.inner.context().clone();
        let signer = JsSr25519AuthoritySigner {
            authority,
            callback: signer,
        };
        let binding = did_sdk::issue_service_identity_binding(&host, &signer, claims)
            .await
            .map_err(invalid_argument)?;
        to_json(&binding)
    }

    /// Issue an AuthorityDelegation v2 as the authority Host.
    ///
    /// `signer` receives the canonical claims hex and returns the issuer Sr25519 signature.
    #[napi(js_name = "issueAuthorityDelegation")]
    pub async fn issue_authority_delegation(
        &self,
        issuer: String,
        claims: serde_json::Value,
        signer: ThreadsafeFunction<String, ErrorStrategy::Fatal>,
    ) -> napi::Result<serde_json::Value> {
        let claims: did_sdk::AuthorityDelegationClaims = parse_json(claims)?;
        let host = self.inner.context().clone();
        let signer = JsSr25519AuthoritySigner {
            authority: issuer,
            callback: signer,
        };
        let binding = did_sdk::issue_authority_delegation(&host, &signer, claims)
            .await
            .map_err(invalid_argument)?;
        to_json(&binding)
    }

    /// Complete a platform-authored HostLicense grant with this Host's proof.
    #[napi(js_name = "completeHostLicenseGrant")]
    pub fn complete_host_license_grant(
        &self,
        grant: serde_json::Value,
    ) -> napi::Result<serde_json::Value> {
        let grant: did_sdk::HostLicenseGrant = parse_json(grant)?;
        let license = did_sdk::complete_host_license_grant(&self.inner.context(), grant)
            .map_err(invalid_argument)?;
        to_json(&license)
    }

    /// Sign the first HostIdentityAnchor for this Host using supplied initial authority bindings.
    #[napi]
    pub fn sign_initial_host_identity_anchor(
        &self,
        initial_authority_host_bindings: Vec<serde_json::Value>,
    ) -> napi::Result<serde_json::Value> {
        let bindings = initial_authority_host_bindings
            .into_iter()
            .map(parse_json::<did_sdk::host::PrincipalHostBinding>)
            .collect::<napi::Result<Vec<_>>>()?;
        let anchor = self
            .inner
            .context()
            .sign_initial_host_identity_anchor(bindings)
            .map_err(invalid_argument)?;
        to_json(&anchor)
    }

    /// Sign a HostIdentityAnchor update continuing from `previous_anchor_id`.
    #[napi]
    pub fn sign_host_identity_anchor_update(
        &self,
        previous_anchor_id: String,
    ) -> napi::Result<serde_json::Value> {
        let anchor = self
            .inner
            .context()
            .sign_host_identity_anchor_update(previous_anchor_id)
            .map_err(invalid_argument)?;
        to_json(&anchor)
    }
}

/// Caller-configured source-bound set of trusted G8 attestation signers.
#[napi]
pub struct TrustAnchorStore {
    inner: did_sdk::TrustAnchorStore,
}

#[napi]
impl TrustAnchorStore {
    /// Create an empty store. No production roots are built in.
    #[napi(constructor)]
    pub fn new() -> Self {
        Self {
            inner: did_sdk::TrustAnchorStore::new(),
        }
    }

    /// Add a trusted Ed25519 did:key signer for a source.
    #[napi]
    pub fn insert_signer(&mut self, source_id: String, signer_did: String) -> napi::Result<()> {
        self.inner
            .insert_signer(&source_id, &signer_did)
            .map_err(invalid_argument)
    }

    /// Remove a trusted signer for a source.
    #[napi]
    pub fn remove_signer(&mut self, source_id: String, signer_did: String) -> bool {
        self.inner.remove_signer(&source_id, &signer_did)
    }

    /// Current trusted signer DIDs for a source.
    #[napi]
    pub fn signers(&self, source_id: String) -> Option<Vec<String>> {
        self.inner
            .signers(&source_id)
            .map(|signers| signers.iter().cloned().collect())
    }

    /// Verify an attested anchor by trying every trusted signer of the source.
    #[napi]
    pub fn verify_attested_anchor(
        &self,
        source_id: String,
        attested: serde_json::Value,
        expected_anchor_id: String,
        expected_nonce: String,
    ) -> napi::Result<serde_json::Value> {
        let attested: did_sdk::AttestedAnchor = parse_json(attested)?;
        let record = self
            .inner
            .verify_attested_anchor(&source_id, &attested, &expected_anchor_id, &expected_nonce)
            .map_err(invalid_argument)?;
        to_json(&record)
    }

    /// Verify an attested anchor against one explicit trusted signer of the source.
    #[napi]
    pub fn verify_attested_anchor_with_signer(
        &self,
        source_id: String,
        expected_signer: String,
        attested: serde_json::Value,
        expected_anchor_id: String,
        expected_nonce: String,
    ) -> napi::Result<serde_json::Value> {
        let attested: did_sdk::AttestedAnchor = parse_json(attested)?;
        let record = self
            .inner
            .verify_attested_anchor_with_signer(
                &source_id,
                &expected_signer,
                &attested,
                &expected_anchor_id,
                &expected_nonce,
            )
            .map_err(invalid_argument)?;
        to_json(&record)
    }

    /// Verify an attested VC-bound anchor by trying every trusted signer of the source.
    #[napi]
    pub fn verify_attested_vc_anchor(
        &self,
        source_id: String,
        attested: serde_json::Value,
        vc: serde_json::Value,
        expected_nonce: String,
        now: BigInt,
    ) -> napi::Result<serde_json::Value> {
        let attested: did_sdk::AttestedAnchor = parse_json(attested)?;
        let vc: VerifiableCredential = parse_json(vc)?;
        let now = bigint_to_u64(&now, "now")?;
        let record = self
            .inner
            .verify_attested_vc_anchor(&source_id, &attested, &vc, &expected_nonce, now)
            .map_err(invalid_argument)?;
        to_json(&record)
    }
}

impl Default for TrustAnchorStore {
    fn default() -> Self {
        Self::new()
    }
}
