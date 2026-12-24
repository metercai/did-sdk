//! did-sdk Python 绑定。

#![allow(missing_docs)]

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;

use async_trait::async_trait;
use pyo3::create_exception;
use pyo3::exceptions::{PyRuntimeError, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyAny, PyBytes, PyDict};
use serde::Serialize;
use serde::de::DeserializeOwned;

use secrecy::SecretString;

use did_sdk::{
    DidDocument, DidSdkConfig, DidSdkError as CoreError, Disclosure, PeerNumalgo,
    SelectiveVpRequest, StoreScope, VerifiableCredential, VerifiablePresentation, build_did_sdk,
    server_request::{
        AuthorizationRequest, AuthorizationResponse, RequestHandler, SignatureRequest,
        SignatureResponse, VcIssueRequest, VpRequest, VpResponse,
    },
};

type Sdk = did_sdk::DidSdk;

create_exception!(_did_sdk, DidSdkError, PyRuntimeError);
create_exception!(_did_sdk, UserRejectedError, DidSdkError);
create_exception!(_did_sdk, NotFoundError, DidSdkError);
create_exception!(_did_sdk, ConfirmationUnavailableError, DidSdkError);
create_exception!(_did_sdk, InvalidPasswordError, DidSdkError);
create_exception!(_did_sdk, InvalidKeyFormatError, DidSdkError);
create_exception!(_did_sdk, DecryptionFailedError, DidSdkError);
create_exception!(_did_sdk, KeystoreLockedError, DidSdkError);
create_exception!(_did_sdk, DisclosureHashMismatchError, DidSdkError);
create_exception!(_did_sdk, DisclosureDuplicateError, DidSdkError);
create_exception!(_did_sdk, DisclosureAmbiguousError, DidSdkError);
create_exception!(_did_sdk, DisclosureMissingError, DidSdkError);
create_exception!(_did_sdk, SdAlgUnsupportedError, DidSdkError);
create_exception!(_did_sdk, InvalidArgumentError, PyValueError);

fn to_pyerr(error: CoreError) -> PyErr {
    match error {
        CoreError::UserRejected => UserRejectedError::new_err("UserRejected"),
        CoreError::ConfirmationUnavailable => {
            ConfirmationUnavailableError::new_err("ConfirmationUnavailable")
        }
        CoreError::KeyNotFound(message)
        | CoreError::VcNotFound(message)
        | CoreError::SelfIdentityNotFound(message) => NotFoundError::new_err(message),
        CoreError::InvalidArgument(message)
        | CoreError::UnsupportedDidMethod(message)
        | CoreError::DidResolutionFailed(message) => InvalidArgumentError::new_err(message),
        CoreError::InvalidPassword => InvalidPasswordError::new_err("InvalidPassword"),
        CoreError::InvalidKeyFormat(message) => InvalidKeyFormatError::new_err(message),
        CoreError::DecryptionFailed => DecryptionFailedError::new_err("DecryptionFailed"),
        CoreError::KeystoreLocked => KeystoreLockedError::new_err("KeystoreLocked"),
        CoreError::VcVerificationFailed(message) => DidSdkError::new_err(message),
        CoreError::DisclosureHashMismatch(message) => DisclosureHashMismatchError::new_err(message),
        CoreError::DisclosureDuplicate(message) => DisclosureDuplicateError::new_err(message),
        CoreError::DisclosureAmbiguous(message) => DisclosureAmbiguousError::new_err(message),
        CoreError::DisclosureMissing(message) => DisclosureMissingError::new_err(message),
        CoreError::SdAlgUnsupported(message) => SdAlgUnsupportedError::new_err(message),
        other => DidSdkError::new_err(other.to_string()),
    }
}

fn to_py_object<T: Serialize>(py: Python<'_>, value: &T) -> PyResult<Py<PyAny>> {
    let value =
        serde_json::to_value(value).map_err(|error| PyValueError::new_err(error.to_string()))?;
    Ok(pythonize::pythonize(py, &value)?.unbind())
}

fn from_py_object<T: DeserializeOwned>(value: &Bound<'_, PyAny>) -> PyResult<T> {
    pythonize::depythonize(value).map_err(PyErr::from)
}

fn invalid_argument(error: impl std::fmt::Display) -> PyErr {
    InvalidArgumentError::new_err(error.to_string())
}

fn parse_py_object<T: DeserializeOwned>(value: &Bound<'_, PyAny>) -> PyResult<T> {
    from_py_object(value).map_err(|error| InvalidArgumentError::new_err(error.to_string()))
}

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

fn bytes(py: Python<'_>, data: Vec<u8>) -> Py<PyBytes> {
    PyBytes::new(py, &data).unbind()
}

fn parse_overrides(dict: Option<&Bound<'_, PyDict>>) -> PyResult<DidSdkConfig> {
    let mut config = DidSdkConfig::default();
    let Some(dict) = dict else {
        return Ok(config);
    };
    for (key, value) in dict.iter() {
        let key: String = key.extract()?;
        if value.is_none() {
            continue;
        }
        match key.as_str() {
            "store_root" => {
                config.store_root = PathBuf::from(value.extract::<String>()?);
            }
            "store_scope" => {
                config.store_scope =
                    StoreScope::from_hex(value.extract::<String>()?).map_err(to_pyerr)?;
            }
            "key_vault_scheme" => config.key_vault_scheme = value.extract()?,
            "password" => {
                config.resolved_password = Some(SecretString::from(value.extract::<String>()?));
            }
            "password_file" => {
                config.password_file = PathBuf::from(value.extract::<String>()?);
            }
            other => {
                return Err(PyValueError::new_err(format!(
                    "unknown DidSdk override: {other}"
                )));
            }
        }
    }
    Ok(config)
}

fn parse_numalgo(value: &str) -> PyResult<PeerNumalgo> {
    match value.to_ascii_lowercase().as_str() {
        "0" | "zero" => Ok(PeerNumalgo::Zero),
        "1" | "one" => Ok(PeerNumalgo::One),
        "2" | "two" => Ok(PeerNumalgo::Two),
        other => Err(PyValueError::new_err(format!(
            "invalid PeerNumalgo: {other}"
        ))),
    }
}

struct PyRequestHandler {
    callback: Py<PyAny>,
}

impl PyRequestHandler {
    fn decide(&self, event: serde_json::Value) -> Result<(bool, Option<String>), CoreError> {
        Python::with_gil(|py| -> PyResult<(bool, Option<String>)> {
            let event = pythonize::pythonize(py, &event)?;
            let result = self.callback.bind(py).call1((event,))?;
            if let Ok(approved) = result.extract::<bool>() {
                return Ok((approved, None));
            }
            let dict = result.downcast::<PyDict>().map_err(|_| {
                PyTypeError::new_err(
                    "request handler must return bool or {'approved': bool, 'reason'?: str}",
                )
            })?;
            let approved = dict
                .get_item("approved")?
                .ok_or_else(|| {
                    PyTypeError::new_err("request handler result is missing 'approved'")
                })?
                .extract::<bool>()?;
            let reason = match dict.get_item("reason")? {
                Some(value) if !value.is_none() => Some(value.extract::<String>()?),
                _ => None,
            };
            Ok((approved, reason))
        })
        .map_err(|error: PyErr| {
            CoreError::SigningFailed(format!("request handler failed: {error}"))
        })
    }
}

impl RequestHandler for PyRequestHandler {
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
        let event = serde_json::json!({
            "type": "challenge",
            "signer_did": request.signer_did,
            "purpose": request.purpose,
            "payload_summary": request.payload_summary,
            "message_digest": request.message_digest,
            "message_len": request.message_len,
            "requestor": request.requestor,
        });
        Box::pin(async move {
            let (approved, reason) = self.decide(event)?;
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
        let event = serde_json::json!({
            "type": "vp_request",
            "holder": request.holder,
            "challenge": request.challenge,
            "domain": request.domain,
            "credential_types": request.credential_types,
            "credentials": request.credentials,
            "disclosures": request.disclosures,
        });
        Box::pin(async move {
            let (approved, reason) = self.decide(event)?;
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
        let event = serde_json::json!({
            "type": "authorization_request",
            "fields": request.fields,
            "purpose": request.purpose,
            "requestor": request.requestor,
            "values": request.values,
        });
        Box::pin(async move {
            let (approved, reason) = self.decide(event)?;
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
        let event = serde_json::json!({
            "type": "vc_issue",
            "issuer": request.issuer,
            "credential_types": request.credential_types,
            "credential_subject": request.credential_subject,
            "claims": request.claims,
            "disclosures": request.disclosures,
            "credential_status": request.credential_status,
            "anchor_intent": request.anchor_intent,
            "anchor_payload_hash": request.anchor_payload_hash,
        });
        Box::pin(async move {
            let (approved, reason) = self.decide(event)?;
            Ok(AuthorizationResponse { approved, reason })
        })
    }
}

/// did-sdk Python 客户端。
#[pyclass]
pub struct DidSdk {
    inner: Arc<Sdk>,
    config: DidSdkConfig,
}

#[pymethods]
impl DidSdk {
    /// 构造 SDK。
    #[new]
    #[pyo3(signature = (**overrides))]
    fn new(overrides: Option<&Bound<'_, PyDict>>) -> PyResult<Self> {
        let overrides = parse_overrides(overrides)?;
        let config = overrides;
        let sdk = build_did_sdk(&config).map_err(to_pyerr)?;
        Ok(Self { inner: sdk, config })
    }

    /// 生成 did:key。
    fn generate_did_key<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            inner.generate_did_key().await.map_err(to_pyerr)
        })
    }

    /// 生成带 label 的 did:key，返回 LocalDid。
    #[pyo3(signature = (label=None))]
    fn generate_did_key_with_label<'py>(
        &self,
        py: Python<'py>,
        label: Option<String>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let local = inner
                .generate_did_key_with_label(label.as_deref())
                .await
                .map_err(to_pyerr)?;
            Python::with_gil(|py| to_py_object(py, &local))
        })
    }

    /// 列出本地 DID/key 句柄。
    fn list_local_dids(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        to_py_object(py, &self.inner.list_local_dids())
    }

    /// 挂接已有 KeyVault key 到本地 DID。
    #[pyo3(signature = (did, key_id, label=None))]
    fn attach_did_key<'py>(
        &self,
        py: Python<'py>,
        did: String,
        key_id: String,
        label: Option<String>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let local = inner
                .attach_did_key(&did, did_sdk::keyvault_core::KeyId(key_id), label)
                .await
                .map_err(to_pyerr)?;
            Python::with_gil(|py| to_py_object(py, &local))
        })
    }

    /// 切换 active DID。
    fn set_active_did(&self, did: &str) -> PyResult<()> {
        self.inner.set_active_did(did).map_err(to_pyerr)
    }

    /// 安装同步请求处理器，回调签名为 ``callback(event: dict) -> bool | dict``。
    ///
    /// 未安装处理器时，需要确认的操作以 ConfirmationUnavailableError 失败。
    #[pyo3(signature = (callback))]
    fn set_request_handler(&self, py: Python<'_>, callback: Py<PyAny>) -> PyResult<()> {
        if !callback.bind(py).is_callable() {
            return Err(PyTypeError::new_err("request handler must be callable"));
        }
        self.inner
            .set_request_handler(Arc::new(PyRequestHandler { callback }));
        Ok(())
    }

    /// 生成 did:peer（numalgo "0" / "1" / "2"）。
    fn generate_did_peer<'py>(
        &self,
        py: Python<'py>,
        numalgo: &str,
    ) -> PyResult<Bound<'py, PyAny>> {
        let numalgo = parse_numalgo(numalgo)?;
        let inner = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            inner.generate_did_peer(numalgo).await.map_err(to_pyerr)
        })
    }

    /// 用 active key 签名。
    #[pyo3(signature = (message, *, purpose = "sign", payload_summary = "", requestor = None))]
    fn sign_with_did_key<'py>(
        &self,
        py: Python<'py>,
        message: Vec<u8>,
        purpose: &str,
        payload_summary: &str,
        requestor: Option<String>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        let purpose = purpose.to_string();
        let payload_summary = payload_summary.to_string();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let context = did_sdk::SigningContext {
                purpose,
                payload_summary,
                requestor,
            };
            let signature = inner
                .sign_with_did_key(&message, context)
                .await
                .map_err(to_pyerr)?;
            Python::with_gil(|py| Ok::<_, PyErr>(bytes(py, signature.0)))
        })
    }

    /// 用指定本地 DID 的 key 签名。
    #[pyo3(signature = (did, message, *, purpose = "sign", payload_summary = "", requestor = None))]
    fn sign_with_did<'py>(
        &self,
        py: Python<'py>,
        did: &str,
        message: Vec<u8>,
        purpose: &str,
        payload_summary: &str,
        requestor: Option<String>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        let did = did.to_string();
        let purpose = purpose.to_string();
        let payload_summary = payload_summary.to_string();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let signature = inner
                .sign_with_did(
                    &did,
                    &message,
                    did_sdk::SigningContext {
                        purpose,
                        payload_summary,
                        requestor,
                    },
                )
                .await
                .map_err(to_pyerr)?;
            Python::with_gil(|py| Ok::<_, PyErr>(bytes(py, signature.0)))
        })
    }

    /// 使用 did:key/did:peer DID 验证消息签名。
    fn verify_with_did<'py>(
        &self,
        py: Python<'py>,
        did: &str,
        message: Vec<u8>,
        signature: Vec<u8>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        let did = did.to_string();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            inner
                .verify_with_did(&did, &message, &signature)
                .await
                .map_err(to_pyerr)
        })
    }

    /// 解析 did:key。
    fn resolve_did_key(&self, py: Python<'_>, did: &str) -> PyResult<Py<PyBytes>> {
        let key = self.inner.resolve_did_key(did).map_err(to_pyerr)?;
        Ok(bytes(py, key.0.to_vec()))
    }

    /// 解析 did:peer。
    fn resolve_did_peer(&self, py: Python<'_>, did: &str) -> PyResult<Py<PyAny>> {
        let document = self.inner.resolve_did_peer(did).map_err(to_pyerr)?;
        to_py_object(py, &document)
    }

    /// 注册本地保留的 did:peer:1 文档（例如重启后恢复）。
    fn register_did_document(&self, document: &Bound<'_, PyAny>) -> PyResult<()> {
        let document: DidDocument = from_py_object(document)?;
        self.inner.register_did_document(document).map_err(to_pyerr)
    }

    /// 创建 did:key 记录。
    fn create_did<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let record = inner.create_did().await.map_err(to_pyerr)?;
            Python::with_gil(|py| to_py_object(py, &record))
        })
    }

    /// 解析 DID。
    fn resolve_did(&self, py: Python<'_>, did: String) -> PyResult<Py<PyAny>> {
        match self.inner.resolve_did(&did).map_err(to_pyerr)? {
            Some(record) => to_py_object(py, &record),
            None => Ok(py.None()),
        }
    }

    /// 签发 self-asserted VC。
    fn issue_self_asserted_vc<'py>(
        &self,
        py: Python<'py>,
        claims: &Bound<'py, PyAny>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let claims: serde_json::Value = from_py_object(claims)?;
        let inner = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let vc = inner
                .issue_self_asserted_vc(claims)
                .await
                .map_err(to_pyerr)?;
            Python::with_gil(|py| to_py_object(py, &vc))
        })
    }

    /// Issue a host-grounded EmailBindingVC.
    ///
    /// `issuer_host` signs the separate Host proof; `signer` receives the VC issuer
    /// signing bytes and returns the issuer signature. The installed request handler
    /// must approve the VC issuance. The subject Host / active PrincipalHostBinding,
    /// issuer authority and anchor status remain caller/chain-owner policy.
    fn issue_email_binding_vc<'py>(
        &self,
        py: Python<'py>,
        issuer_host: PyRef<'_, HostRuntime>,
        issuer_did: String,
        request: &Bound<'_, PyAny>,
        signer: Py<PyAny>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let request: PyEmailBindingVcIssueRequest = parse_py_object(request)?;
        let host = issuer_host.inner.context().clone();
        let inner = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let issuer = Arc::new(PyEmailBindingIssuer { issuer_did, signer });
            let issued = inner
                .issue_email_binding_vc(&host, issuer, request.into(), None)
                .await
                .map_err(to_pyerr)?;
            let result = serde_json::json!({
                "credential": issued.credential,
                "disclosures": issued.disclosures,
                "anchor_id": issued.anchor_id,
                "anchor_payload_hash": issued.anchor_payload_hash,
            });
            Python::with_gil(|py| to_py_object(py, &result))
        })
    }

    /// 存储 VC，返回内容哈希（credential key）。
    fn store_vc<'py>(
        &self,
        py: Python<'py>,
        vc: &Bound<'py, PyAny>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let vc: VerifiableCredential = from_py_object(vc)?;
        let inner = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            inner.store_vc(vc).await.map_err(to_pyerr)
        })
    }

    /// 获取 VC。
    fn get_vc<'py>(&self, py: Python<'py>, vc_hash: String) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let vc = inner.get_vc(&vc_hash).await.map_err(to_pyerr)?;
            Python::with_gil(|py| match vc {
                Some(vc) => Ok(to_py_object(py, &vc)?),
                None => Ok(py.None()),
            })
        })
    }

    /// 列出 VC。
    fn list_vcs<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let vcs = inner.list_vcs().await.map_err(to_pyerr)?;
            Python::with_gil(|py| to_py_object(py, &vcs))
        })
    }

    /// 删除 VC。
    fn remove_vc<'py>(&self, py: Python<'py>, vc_hash: String) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            inner.remove_vc(&vc_hash).await.map_err(to_pyerr)
        })
    }

    /// 构造 VP。
    fn verify_vc<'py>(
        &self,
        py: Python<'py>,
        vc: &Bound<'py, PyAny>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let vc: VerifiableCredential = from_py_object(vc)?;
        let inner = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let result = inner.verify_vc(&vc).await.map_err(to_pyerr)?;
            Python::with_gil(|py| to_py_object(py, &result))
        })
    }

    fn verify_vp<'py>(
        &self,
        py: Python<'py>,
        vp: &Bound<'py, PyAny>,
        expected_challenge: String,
    ) -> PyResult<Bound<'py, PyAny>> {
        let vp: VerifiablePresentation = from_py_object(vp)?;
        let inner = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let result = inner
                .verify_vp(&vp, &expected_challenge)
                .await
                .map_err(to_pyerr)?;
            Python::with_gil(|py| to_py_object(py, &result))
        })
    }

    fn build_vp<'py>(
        &self,
        py: Python<'py>,
        vcs: &Bound<'py, PyAny>,
        challenge: String,
        domain: String,
    ) -> PyResult<Bound<'py, PyAny>> {
        let vcs: Vec<VerifiableCredential> = from_py_object(vcs)?;
        let inner = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let vp = inner
                .build_vp(vcs, &challenge, &domain)
                .await
                .map_err(to_pyerr)?;
            Python::with_gil(|py| to_py_object(py, &vp))
        })
    }

    /// 签发授权签名（返回 bytes）。
    fn sign_issue_authorization<'py>(
        &self,
        py: Python<'py>,
        subject_did: String,
        vc_type: String,
        vc_hash: String,
        timestamp: u64,
    ) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let signature = inner
                .sign_issue_authorization(&subject_did, &vc_type, &vc_hash, timestamp)
                .await
                .map_err(to_pyerr)?;
            Python::with_gil(|py| Ok::<_, PyErr>(bytes(py, signature.0)))
        })
    }

    /// 委托锚定授权（`DelegationAuthorization-v1`）。
    fn sign_delegation_authorization<'py>(
        &self,
        py: Python<'py>,
        vc_hash: String,
        delegate_did: String,
        delegate_operator: String,
        timestamp: u64,
    ) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let authorization = inner
                .sign_delegation_authorization(
                    &vc_hash,
                    &delegate_did,
                    &delegate_operator,
                    timestamp,
                )
                .await
                .map_err(to_pyerr)?;
            Python::with_gil(|py| to_py_object(py, &authorization))
        })
    }

    /// 解析后的配置。
    fn resolved_config(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        to_py_object(py, &self.config)
    }

    #[staticmethod]
    fn issued_vc_v1_bytes(
        py: Python<'_>,
        issuer_did: &str,
        subject_did: &str,
        vc_type: &str,
        vc_hash: &str,
    ) -> Py<PyBytes> {
        bytes(
            py,
            did_sdk::keyvault_core::signing_input::issued_vc_v1(
                issuer_did,
                subject_did,
                vc_type,
                vc_hash,
            ),
        )
    }

    #[staticmethod]
    fn vp_v1_bytes(
        py: Python<'_>,
        holder: &str,
        challenge: &str,
        domain: &str,
        vc_hashes: Vec<String>,
    ) -> Py<PyBytes> {
        bytes(
            py,
            did_sdk::keyvault_core::signing_input::vp_v1(holder, challenge, domain, &vc_hashes),
        )
    }

    #[staticmethod]
    fn vp_sd_v1_bytes(
        py: Python<'_>,
        holder: &str,
        challenge: &str,
        domain: &str,
        disclosures_hash: &str,
        vc_hashes: Vec<String>,
    ) -> Py<PyBytes> {
        bytes(
            py,
            did_sdk::keyvault_core::signing_input::vp_sd_v1(
                holder,
                challenge,
                domain,
                disclosures_hash,
                &vc_hashes,
            ),
        )
    }

    #[staticmethod]
    fn gateway_access_v1_bytes(
        py: Python<'_>,
        did: &str,
        agent_email: &str,
        challenge: &str,
    ) -> Py<PyBytes> {
        bytes(
            py,
            did_sdk::keyvault_core::signing_input::gateway_access_v1(did, agent_email, challenge),
        )
    }

    #[staticmethod]
    #[pyo3(signature = (participant_id, controller_did, operator, chain_role, business_types, authorized_domains))]
    fn participant_registration_v1_bytes(
        py: Python<'_>,
        participant_id: u32,
        controller_did: &str,
        operator: &str,
        chain_role: &str,
        business_types: Vec<String>,
        authorized_domains: Vec<String>,
    ) -> Py<PyBytes> {
        bytes(
            py,
            did_sdk::keyvault_core::signing_input::participant_registration_v1(
                participant_id,
                controller_did,
                operator,
                chain_role,
                &business_types,
                &authorized_domains,
            ),
        )
    }

    #[staticmethod]
    #[pyo3(signature = (profile, claims))]
    fn provider_credential_claims_v1_bytes(
        py: Python<'_>,
        profile: &str,
        claims: &Bound<'_, PyAny>,
    ) -> PyResult<Py<PyBytes>> {
        let claims: serde_json::Value = from_py_object(claims)?;
        let data = did_sdk::provider::claims_signing_input(profile, &claims)
            .map_err(|error| PyValueError::new_err(format!("InvalidArgument: {error}")))?;
        Ok(bytes(py, data))
    }

    #[staticmethod]
    #[pyo3(signature = (profile, claims))]
    fn anchor_host_evidence_v1_bytes(
        py: Python<'_>,
        profile: &str,
        claims: &Bound<'_, PyAny>,
    ) -> PyResult<Py<PyBytes>> {
        let claims: did_sdk::AnchorHostEvidenceClaims = from_py_object(claims)?;
        let data = claims
            .signing_input(profile)
            .map_err(|error| PyValueError::new_err(format!("InvalidArgument: {error}")))?;
        Ok(bytes(py, data))
    }

    #[staticmethod]
    fn operator_rotation_v1_bytes(
        py: Python<'_>,
        participant_id: u32,
        new_operator: &str,
        timestamp: u64,
    ) -> Py<PyBytes> {
        bytes(
            py,
            did_sdk::keyvault_core::signing_input::operator_rotation_v1(
                participant_id,
                new_operator,
                timestamp,
            ),
        )
    }

    #[staticmethod]
    fn controller_did_rotation_v1_bytes(
        py: Python<'_>,
        participant_id: u32,
        new_controller_did: &str,
        timestamp: u64,
    ) -> Py<PyBytes> {
        bytes(
            py,
            did_sdk::keyvault_core::signing_input::controller_did_rotation_v1(
                participant_id,
                new_controller_did,
                timestamp,
            ),
        )
    }

    #[staticmethod]
    fn delegation_authorization_v1_bytes(
        py: Python<'_>,
        vc_hash: &str,
        delegate_did: &str,
        delegate_operator: &str,
        timestamp: u64,
    ) -> Py<PyBytes> {
        bytes(
            py,
            did_sdk::keyvault_core::signing_input::delegation_authorization_v1(
                vc_hash,
                delegate_did,
                delegate_operator,
                timestamp,
            ),
        )
    }

    #[staticmethod]
    fn verify_attested_anchor(
        py: Python<'_>,
        attested: &Bound<'_, PyAny>,
        expected_anchor_id: &str,
        expected_nonce: &str,
        expected_signer: &str,
    ) -> PyResult<Py<PyAny>> {
        let attested: did_sdk::AttestedAnchor = parse_py_object(attested)?;
        let record = did_sdk::verify_attested_anchor(
            &attested,
            expected_anchor_id,
            expected_nonce,
            expected_signer,
        )
        .map_err(invalid_argument)?;
        to_py_object(py, &record)
    }

    #[staticmethod]
    fn verify_anchor_active(anchor: &Bound<'_, PyAny>, now: u64) -> PyResult<()> {
        let anchor: did_sdk::AnchorRecord = parse_py_object(anchor)?;
        did_sdk::verify_anchor_active(&anchor, now).map_err(invalid_argument)
    }

    #[staticmethod]
    fn verify_vc_anchor_binding(vc: &Bound<'_, PyAny>, anchor: &Bound<'_, PyAny>) -> PyResult<()> {
        let vc: VerifiableCredential = parse_py_object(vc)?;
        let anchor: did_sdk::AnchorRecord = parse_py_object(anchor)?;
        did_sdk::verify_vc_anchor_binding(&vc, &anchor).map_err(invalid_argument)
    }

    #[staticmethod]
    fn verify_attested_vc_anchor(
        py: Python<'_>,
        attested: &Bound<'_, PyAny>,
        vc: &Bound<'_, PyAny>,
        expected_nonce: &str,
        expected_signer: &str,
        now: u64,
    ) -> PyResult<Py<PyAny>> {
        let attested: did_sdk::AttestedAnchor = parse_py_object(attested)?;
        let vc: VerifiableCredential = parse_py_object(vc)?;
        let record = did_sdk::verify_attested_vc_anchor(
            &attested,
            &vc,
            expected_nonce,
            expected_signer,
            now,
        )
        .map_err(invalid_argument)?;
        to_py_object(py, &record)
    }

    #[staticmethod]
    fn verify_hosted_anchor_claim(
        anchor: &Bound<'_, PyAny>,
        context: &Bound<'_, PyAny>,
    ) -> PyResult<()> {
        let anchor: did_sdk::AnchorRecord = parse_py_object(anchor)?;
        let context: AnchorClaimContextInput = parse_py_object(context)?;
        did_sdk::verify_hosted_anchor_claim(&anchor, &context.as_claim_context())
            .map_err(invalid_argument)
    }

    #[staticmethod]
    fn verify_service_identity_binding(binding: &Bound<'_, PyAny>) -> PyResult<()> {
        let binding: did_sdk::ServiceIdentityBinding = parse_py_object(binding)?;
        binding.verify_proofs().map_err(invalid_argument)
    }

    /// Verify a HostLicense v1's own proofs (authority, Host, embedded issuer chain).
    ///
    /// Root-chain relationships, expiry and authority/Host currentness remain verifier policy.
    #[staticmethod]
    fn verify_host_license_proofs(license: &Bound<'_, PyAny>) -> PyResult<()> {
        let license: did_sdk::HostLicense = parse_py_object(license)?;
        license.verify_proofs().map_err(invalid_argument)
    }

    /// Author a transferable HostLicense v1 grant as the Advanced Service issuer.
    ///
    /// `signer` receives the canonical claims bytes and returns the Ed25519 signature
    /// (64 bytes or a hex string). The licensed Host later completes the grant with its own
    /// Host proof; this side never receives the licensed Host key.
    #[staticmethod]
    fn author_host_license_grant<'py>(
        py: Python<'py>,
        issuer_did: String,
        claims: &Bound<'_, PyAny>,
        signer: Py<PyAny>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let claims: did_sdk::HostLicenseClaims = parse_py_object(claims)?;
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let signer = PyHostLicenseIssuer { issuer_did, signer };
            let grant = did_sdk::author_host_license_grant(&signer, claims)
                .await
                .map_err(invalid_argument)?;
            Python::with_gil(|py| to_py_object(py, &grant))
        })
    }

    #[staticmethod]
    fn is_service_identity_binding_active(binding: &Bound<'_, PyAny>, now: u64) -> PyResult<bool> {
        let binding: did_sdk::ServiceIdentityBinding = parse_py_object(binding)?;
        Ok(binding.is_active_at(now))
    }

    /// Compute the immutable PrincipalHostBinding claims hash used by ActorContext.
    #[staticmethod]
    fn principal_host_binding_hash(binding: &Bound<'_, PyAny>) -> PyResult<String> {
        let binding: did_sdk::host::PrincipalHostBinding = parse_py_object(binding)?;
        binding.binding_hash().map_err(invalid_argument)
    }

    /// Verify a PrincipalHostBinding's structure, authority proof and both Host proofs.
    ///
    /// `authority_did` must name the expected Ed25519 did:key authority. Chain-owner
    /// authority lifecycle and Host key/identity currentness are outside this check.
    #[staticmethod]
    fn verify_principal_host_binding<'py>(
        py: Python<'py>,
        binding: &Bound<'_, PyAny>,
        authority_did: String,
    ) -> PyResult<Bound<'py, PyAny>> {
        let binding: did_sdk::host::PrincipalHostBinding = parse_py_object(binding)?;
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let verifier = ExpectedHostBindingAuthority {
                issuer_did: authority_did,
            };
            binding
                .verify_claims(&verifier)
                .await
                .map_err(invalid_argument)?;
            Ok(())
        })
    }

    /// Verify an AuthorityDelegation v2's shape and built-in authority/Host proofs.
    ///
    /// Participant-to-operator mapping and the active PrincipalHostBinding context are
    /// separate chain-owner verifier duties (`verify_with_context` in Rust).
    #[staticmethod]
    fn verify_authority_delegation_proofs(binding: &Bound<'_, PyAny>) -> PyResult<()> {
        let binding: did_sdk::AuthorityDelegation = parse_py_object(binding)?;
        binding.verify_proofs().map_err(invalid_argument)
    }

    #[staticmethod]
    fn sr25519_sign_with_seed(
        py: Python<'_>,
        seed_hex: &str,
        payload: Vec<u8>,
    ) -> PyResult<Py<PyBytes>> {
        let seed = hex::decode(seed_hex)
            .map_err(|error| PyValueError::new_err(format!("invalid seed hex: {error}")))?;
        let seed: [u8; 32] = seed
            .try_into()
            .map_err(|_| PyValueError::new_err("seed must be 32 bytes"))?;
        Ok(bytes(
            py,
            did_sdk::keyvault_core::crypto::sr25519::sign_with_seed(&seed, &payload),
        ))
    }

    #[staticmethod]
    fn ed25519_sign_with_seed(
        py: Python<'_>,
        seed_hex: &str,
        payload: Vec<u8>,
    ) -> PyResult<Py<PyBytes>> {
        let seed = hex::decode(seed_hex)
            .map_err(|error| PyValueError::new_err(format!("invalid seed hex: {error}")))?;
        let seed: [u8; 32] = seed
            .try_into()
            .map_err(|_| PyValueError::new_err("seed must be 32 bytes"))?;
        Ok(bytes(
            py,
            did_sdk::keyvault_core::crypto::ed25519::sign_with_seed(&seed, &payload),
        ))
    }
}

#[pymethods]
impl DidSdk {
    /// 签发带选择性披露属性的 VC，返回 {"vc": ..., "disclosures": [...]}。
    fn issue_selective_vc<'py>(
        &self,
        py: Python<'py>,
        claims: &Bound<'py, PyAny>,
        disclosable: Vec<String>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let claims: serde_json::Value = from_py_object(claims)?;
        let inner = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let (vc, disclosures) = inner
                .issue_selective_vc(claims, &disclosable)
                .await
                .map_err(to_pyerr)?;
            Python::with_gil(|py| {
                to_py_object(
                    py,
                    &serde_json::json!({"vc": vc, "disclosures": disclosures}),
                )
            })
        })
    }

    /// 存储 VC 与 Disclosures（同一加密信封），返回内容哈希。
    fn store_vc_with_disclosures<'py>(
        &self,
        py: Python<'py>,
        vc: &Bound<'py, PyAny>,
        disclosures: &Bound<'py, PyAny>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let vc: VerifiableCredential = from_py_object(vc)?;
        let disclosures: Vec<Disclosure> = from_py_object(disclosures)?;
        let inner = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            inner
                .store_vc_with_disclosures(vc, disclosures)
                .await
                .map_err(to_pyerr)
        })
    }

    /// 获取 VC 与 Disclosures。
    fn get_vc_with_disclosures<'py>(
        &self,
        py: Python<'py>,
        vc_hash: String,
    ) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let bundle = inner
                .get_vc_with_disclosures(&vc_hash)
                .await
                .map_err(to_pyerr)?;
            Python::with_gil(|py| match bundle {
                Some((vc, disclosures)) => to_py_object(
                    py,
                    &serde_json::json!({"vc": vc, "disclosures": disclosures}),
                ),
                None => Ok(py.None()),
            })
        })
    }

    /// 列出可披露属性名。
    fn list_disclosable_attributes<'py>(
        &self,
        py: Python<'py>,
        vc_hash: String,
    ) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let names = inner
                .list_disclosable_attributes(&vc_hash)
                .await
                .map_err(to_pyerr)?;
            Python::with_gil(|py| to_py_object(py, &names))
        })
    }

    /// 构造选择性披露 VP。
    fn build_vp_selective<'py>(
        &self,
        py: Python<'py>,
        requests: &Bound<'py, PyAny>,
        challenge: String,
        domain: String,
    ) -> PyResult<Bound<'py, PyAny>> {
        let requests: Vec<SelectiveVpRequest> = from_py_object(requests)?;
        let inner = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let vp = inner
                .build_vp_selective(requests, &challenge, &domain)
                .await
                .map_err(to_pyerr)?;
            Python::with_gil(|py| to_py_object(py, &vp))
        })
    }
}

#[pymodule]
fn _did_sdk(py: Python<'_>, module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_class::<DidSdk>()?;
    module.add_class::<HostRuntime>()?;
    module.add_class::<TrustAnchorStore>()?;
    module.add("__version__", env!("CARGO_PKG_VERSION"))?;
    module.add("DidSdkError", py.get_type::<DidSdkError>())?;
    module.add("UserRejectedError", py.get_type::<UserRejectedError>())?;
    module.add("NotFoundError", py.get_type::<NotFoundError>())?;
    module.add(
        "ConfirmationUnavailableError",
        py.get_type::<ConfirmationUnavailableError>(),
    )?;
    module.add(
        "InvalidPasswordError",
        py.get_type::<InvalidPasswordError>(),
    )?;
    module.add(
        "InvalidKeyFormatError",
        py.get_type::<InvalidKeyFormatError>(),
    )?;
    module.add(
        "DecryptionFailedError",
        py.get_type::<DecryptionFailedError>(),
    )?;
    module.add("KeystoreLockedError", py.get_type::<KeystoreLockedError>())?;
    module.add(
        "DisclosureHashMismatchError",
        py.get_type::<DisclosureHashMismatchError>(),
    )?;
    module.add(
        "DisclosureDuplicateError",
        py.get_type::<DisclosureDuplicateError>(),
    )?;
    module.add(
        "DisclosureAmbiguousError",
        py.get_type::<DisclosureAmbiguousError>(),
    )?;
    module.add(
        "DisclosureMissingError",
        py.get_type::<DisclosureMissingError>(),
    )?;
    module.add(
        "SdAlgUnsupportedError",
        py.get_type::<SdAlgUnsupportedError>(),
    )?;
    module.add(
        "InvalidArgumentError",
        py.get_type::<InvalidArgumentError>(),
    )?;
    Ok(())
}

fn call_authority_signer(signer: &Py<PyAny>, signing_input: &[u8]) -> PyResult<Vec<u8>> {
    Python::with_gil(|py| -> PyResult<Vec<u8>> {
        let result = signer.bind(py).call1((PyBytes::new(py, signing_input),))?;
        let signature = if let Ok(bytes) = result.extract::<Vec<u8>>() {
            bytes
        } else if let Ok(hex_value) = result.extract::<String>() {
            hex::decode(hex_value).map_err(|error| {
                PyValueError::new_err(format!("authority signer returned invalid hex: {error}"))
            })?
        } else {
            return Err(PyTypeError::new_err(
                "authority signer must return bytes or a hex string",
            ));
        };
        if signature.len() != 64 {
            return Err(PyValueError::new_err(
                "authority signer must return 64 signature bytes",
            ));
        }
        Ok(signature)
    })
}

struct PyHostBindingAuthoritySigner {
    issuer_did: String,
    signer: Py<PyAny>,
}

#[async_trait]
impl did_sdk::host::HostBindingAuthoritySigner for PyHostBindingAuthoritySigner {
    fn issuer_did(&self) -> &str {
        &self.issuer_did
    }

    async fn sign_host_binding_claims(&self, claims_input: &[u8]) -> Result<Vec<u8>, CoreError> {
        call_authority_signer(&self.signer, claims_input).map_err(|error| {
            CoreError::SigningFailed(format!("HostBinding authority signer failed: {error}"))
        })
    }
}

struct PySr25519AuthoritySigner {
    authority: String,
    signer: Py<PyAny>,
}

#[async_trait]
impl did_sdk::ServiceIdentityBindingAuthoritySigner for PySr25519AuthoritySigner {
    fn authority(&self) -> &str {
        &self.authority
    }

    async fn sign_service_identity_binding_claims(
        &self,
        signing_input: &[u8],
    ) -> Result<Vec<u8>, CoreError> {
        call_authority_signer(&self.signer, signing_input).map_err(|error| {
            CoreError::SigningFailed(format!(
                "ServiceIdentityBinding authority signer failed: {error}"
            ))
        })
    }
}

#[async_trait]
impl did_sdk::AuthorityDelegationAuthoritySigner for PySr25519AuthoritySigner {
    fn issuer(&self) -> &str {
        &self.authority
    }

    async fn sign_authority_delegation_claims(
        &self,
        signing_input: &[u8],
    ) -> Result<Vec<u8>, CoreError> {
        call_authority_signer(&self.signer, signing_input).map_err(|error| {
            CoreError::SigningFailed(format!(
                "AuthorityDelegation authority signer failed: {error}"
            ))
        })
    }
}

struct PyEmailBindingIssuer {
    issuer_did: String,
    signer: Py<PyAny>,
}

struct PyHostLicenseIssuer {
    issuer_did: String,
    signer: Py<PyAny>,
}

#[async_trait]
impl did_sdk::HostLicenseIssuerSigner for PyHostLicenseIssuer {
    fn issuer_did(&self) -> &str {
        &self.issuer_did
    }

    async fn sign_host_license_claims(&self, signing_input: &[u8]) -> Result<Vec<u8>, CoreError> {
        call_authority_signer(&self.signer, signing_input).map_err(|error| {
            CoreError::SigningFailed(format!("HostLicense issuer signer failed: {error}"))
        })
    }
}

#[async_trait]
impl did_sdk::CredentialIssuer for PyEmailBindingIssuer {
    fn issuer_did(&self) -> &str {
        &self.issuer_did
    }

    async fn sign_credential(&self, signing_input: &[u8]) -> Result<did_sdk::Signature, CoreError> {
        let signature = call_authority_signer(&self.signer, signing_input).map_err(|error| {
            CoreError::SigningFailed(format!("EmailBindingVC issuer signer failed: {error}"))
        })?;
        Ok(did_sdk::Signature(signature))
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PyEmailBindingVcIssueRequest {
    holder_did: String,
    email: String,
    subject_host: String,
    #[serde(default)]
    expiration_date: Option<String>,
    #[serde(default)]
    credential_status: Option<serde_json::Value>,
}

impl From<PyEmailBindingVcIssueRequest> for did_sdk::EmailBindingVcIssueRequest {
    fn from(request: PyEmailBindingVcIssueRequest) -> Self {
        Self {
            holder_did: request.holder_did,
            email: request.email,
            subject_host: request.subject_host,
            expiration_date: request.expiration_date,
            credential_status: request.credential_status,
        }
    }
}

struct PyActorRoleAuthorizer {
    callback: Py<PyAny>,
}

#[async_trait]
impl did_sdk::ActorRoleAuthorizer for PyActorRoleAuthorizer {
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
        let approved = Python::with_gil(|py| -> PyResult<bool> {
            let event = pythonize::pythonize(py, &event)?;
            let result = self.callback.bind(py).call1((event,))?;
            result
                .extract::<bool>()
                .map_err(|_| PyTypeError::new_err("actor role authorizer must return a boolean"))
        })
        .map_err(|error| {
            CoreError::SigningFailed(format!("actor role authorizer failed: {error}"))
        })?;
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
    overrides: Option<&Bound<'_, PyDict>>,
) -> PyResult<did_sdk::DidStore> {
    let mut config = parse_overrides(overrides)?;
    config.store_scope =
        StoreScope::for_host_home(std::path::Path::new(host_home)).map_err(to_pyerr)?;
    config.open_store().map_err(to_pyerr)
}

/// Process-level Host runtime handle. State is never created implicitly: callers must
/// explicitly initialize a new Host home or open an existing one.
#[pyclass]
pub struct HostRuntime {
    inner: did_sdk::host::HostRuntime,
}

#[pymethods]
impl HostRuntime {
    /// Initialize a new Host in an explicit Host home.
    ///
    /// The Host scope DidStore is opened from this configuration (store_root/password); the
    /// host scope itself is always `StoreScope::for_host_home(host_home)`. `trust_roots_file`
    /// first-provisions the single Host trust-roots document from a JSON array of Ed25519
    /// did:key signer DIDs in exactly that file; when omitted, the compile-time bundle is used.
    #[staticmethod]
    #[pyo3(signature = (host_home, trust_roots_file=None, **overrides))]
    fn initialize_main<'py>(
        py: Python<'py>,
        host_home: String,
        trust_roots_file: Option<String>,
        overrides: Option<&Bound<'_, PyDict>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let store = open_host_store(&host_home, overrides)?;
        let source = trust_roots_file.map_or(did_sdk::TrustRootSource::Compiled, |path| {
            did_sdk::TrustRootSource::File(path.into())
        });
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let inner = did_sdk::host::HostRuntime::initialize_main_with_store_and_trust_roots(
                host_home, &store, source,
            )
            .await
            .map_err(to_pyerr)?;
            Python::with_gil(|py| {
                let runtime = HostRuntime { inner };
                Ok(Py::new(py, runtime)?.into_any())
            })
        })
    }

    /// Open an existing Host in an explicit Host home. Missing/corrupt state never
    /// triggers implicit Host creation.
    #[staticmethod]
    #[pyo3(signature = (host_home, **overrides))]
    fn open_main<'py>(
        py: Python<'py>,
        host_home: String,
        overrides: Option<&Bound<'_, PyDict>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let store = open_host_store(&host_home, overrides)?;
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let inner = did_sdk::host::HostRuntime::open_main_with_store(host_home, &store)
                .await
                .map_err(to_pyerr)?;
            Python::with_gil(|py| {
                let runtime = HostRuntime { inner };
                Ok(Py::new(py, runtime)?.into_any())
            })
        })
    }

    /// Stable Host identifier.
    #[getter]
    fn host_id(&self) -> String {
        self.inner.host_id().to_string()
    }

    /// Current HostDID.
    #[getter]
    fn host_did(&self) -> String {
        self.inner.host_did()
    }

    /// Canonical Host home.
    #[getter]
    fn host_home(&self) -> String {
        self.inner.host_home().display().to_string()
    }

    /// Whether this runtime is the Host main process handle.
    #[getter]
    fn is_main(&self) -> bool {
        self.inner.is_main()
    }

    /// Current HostRef (HostID, HostDID, current HostKeyBinding hash and generation).
    fn host_ref(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        to_py_object(py, &self.inner.context().host_ref())
    }

    /// Current Host metadata.
    fn info(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        let host_ref = self.inner.context().host_ref();
        to_py_object(
            py,
            &serde_json::json!({
                "host_id": host_ref.host_id,
                "host_did": host_ref.host_did,
                "host_home": self.inner.host_home().display().to_string(),
                "is_main": self.inner.is_main(),
                "generation": host_ref.generation,
                "host_ref": host_ref,
            }),
        )
    }

    /// Read the verified Host trust-root signer DIDs from the Host store document.
    fn trust_roots<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let roots = inner.trust_roots().await.map_err(to_pyerr)?;
            let root_dids: Vec<String> = roots.iter().map(str::to_owned).collect();
            Python::with_gil(|py| to_py_object(py, &root_dids))
        })
    }

    /// Replace the whole Host trust-root set (Host main only), signed by the current HostDID.
    fn replace_trust_roots<'py>(
        &self,
        py: Python<'py>,
        root_dids: Vec<String>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let roots = did_sdk::AnchorProofRoots::from_dids(root_dids)
            .map_err(|error| invalid_argument(error.to_string()))?;
        let inner = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            inner.replace_trust_roots(roots).await.map_err(to_pyerr)?;
            Ok(())
        })
    }

    /// Sign arbitrary bytes with the current HostDID.
    fn sign_current(&self, py: Python<'_>, payload: &[u8]) -> PyResult<Py<PyBytes>> {
        let signature = self
            .inner
            .context()
            .sign_current(payload)
            .map_err(to_pyerr)?;
        Ok(bytes(py, signature))
    }

    /// Sign a Host execution proof for a purpose and exact payload.
    fn sign_execution(&self, py: Python<'_>, purpose: &str, payload: &[u8]) -> PyResult<Py<PyAny>> {
        let proof = self
            .inner
            .context()
            .sign_execution(purpose, payload)
            .map_err(to_pyerr)?;
        to_py_object(py, &proof)
    }

    /// Rotate the Host main process to a new HostKeyBinding generation.
    fn rotate<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let binding = inner.rotate().await.map_err(to_pyerr)?;
            Python::with_gil(|py| to_py_object(py, &binding))
        })
    }

    /// Issue a sensitive child-session payload that inherits this Host's current identity.
    fn issue_child_session(&self, py: Python<'_>) -> PyResult<Py<PyBytes>> {
        let session = self
            .inner
            .issue_child_session()
            .and_then(|session| session.to_bytes())
            .map_err(to_pyerr)?;
        Ok(bytes(py, session))
    }

    /// Construct a child Host runtime from a session issued by its parent.
    #[staticmethod]
    fn from_child_session(py: Python<'_>, session: &[u8]) -> PyResult<Py<HostRuntime>> {
        let session = did_sdk::host::HostChildSession::from_bytes(session).map_err(to_pyerr)?;
        let inner = did_sdk::host::HostRuntime::from_child_session(session).map_err(to_pyerr)?;
        Py::new(py, HostRuntime { inner })
    }

    /// Sign a proposed PrincipalHostBinding claim set with this Host's current key.
    fn accept_principal_host_binding(
        &self,
        py: Python<'_>,
        claims: &Bound<'_, PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let claims: did_sdk::host::HostBindingClaims = parse_py_object(claims)?;
        let proof = did_sdk::host::accept_principal_host_binding(&self.inner.context(), &claims)
            .map_err(invalid_argument)?;
        to_py_object(py, &proof)
    }

    /// Issue a PrincipalHostBinding as the authority Host.
    ///
    /// `signer` receives the canonical HostBinding claims bytes and returns the authority
    /// Ed25519 signature (64 bytes or a hex string). The authority DID must be a did:key.
    /// This signs the authority Host proof and claims proof; chain-owner authority lifecycle
    /// and Host currentness policy remain the caller's responsibility.
    fn issue_principal_host_binding<'py>(
        &self,
        py: Python<'py>,
        issuer_did: String,
        claims: &Bound<'_, PyAny>,
        host_acceptance: &Bound<'_, PyAny>,
        signer: Py<PyAny>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let claims: did_sdk::host::HostBindingClaims = parse_py_object(claims)?;
        let host_acceptance: did_sdk::host::HostExecutionProof = parse_py_object(host_acceptance)?;
        let host = self.inner.context().clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let signer = PyHostBindingAuthoritySigner { issuer_did, signer };
            let binding = did_sdk::host::issue_principal_host_binding(
                &host,
                &signer,
                claims,
                host_acceptance,
            )
            .await
            .map_err(invalid_argument)?;
            Python::with_gil(|py| to_py_object(py, &binding))
        })
    }

    /// Verify an ActorContext against this live Host and a signed PrincipalHostBinding.
    ///
    /// The supplied binding's did:key authority proof is checked against `authority_did`;
    /// authority lifecycle/registry policy and global Host currentness remain caller duties.
    /// `role_authorizer` receives `{principal, role, host, binding}` and returns a boolean.
    fn verify_actor_context<'py>(
        &self,
        py: Python<'py>,
        actor: &Bound<'_, PyAny>,
        binding: &Bound<'_, PyAny>,
        authority_did: String,
        role_authorizer: Py<PyAny>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let actor: did_sdk::ActorContext = parse_py_object(actor)?;
        let binding = if binding.is_none() {
            None
        } else {
            Some(parse_py_object::<did_sdk::host::PrincipalHostBinding>(
                binding,
            )?)
        };
        if !role_authorizer.bind(py).is_callable() {
            return Err(PyTypeError::new_err("role authorizer must be callable"));
        }
        let host = self.inner.context().clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let verifier = ExpectedHostBindingAuthority {
                issuer_did: authority_did,
            };
            let authorizer = PyActorRoleAuthorizer {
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
            let result = serde_json::json!({
                "actor": verified.actor,
                "principal_host_binding": verified.principal_host_binding,
            });
            Python::with_gil(|py| to_py_object(py, &result))
        })
    }

    /// Issue a ServiceIdentityBinding v1 as the authority Host.
    ///
    /// `signer` receives the canonical claims bytes and returns the authority Sr25519
    /// signature (64 bytes or a hex string). `authority` is the SS58 chain account.
    /// Authority role, HostBinding and Host currentness policy remain the caller's.
    fn issue_service_identity_binding<'py>(
        &self,
        py: Python<'py>,
        authority: String,
        claims: &Bound<'_, PyAny>,
        signer: Py<PyAny>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let claims: did_sdk::ServiceIdentityBindingClaims = parse_py_object(claims)?;
        let host = self.inner.context().clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let signer = PySr25519AuthoritySigner { authority, signer };
            let binding = did_sdk::issue_service_identity_binding(&host, &signer, claims)
                .await
                .map_err(invalid_argument)?;
            Python::with_gil(|py| to_py_object(py, &binding))
        })
    }

    /// Issue an AuthorityDelegation v2 as the authority Host.
    ///
    /// `signer` receives the canonical claims bytes and returns the issuer Sr25519 signature.
    fn issue_authority_delegation<'py>(
        &self,
        py: Python<'py>,
        issuer: String,
        claims: &Bound<'_, PyAny>,
        signer: Py<PyAny>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let claims: did_sdk::AuthorityDelegationClaims = parse_py_object(claims)?;
        let host = self.inner.context().clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let signer = PySr25519AuthoritySigner {
                authority: issuer,
                signer,
            };
            let binding = did_sdk::issue_authority_delegation(&host, &signer, claims)
                .await
                .map_err(invalid_argument)?;
            Python::with_gil(|py| to_py_object(py, &binding))
        })
    }

    /// Complete a platform-authored HostLicense grant with this Host's proof.
    fn complete_host_license_grant(
        &self,
        py: Python<'_>,
        grant: &Bound<'_, PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let grant: did_sdk::HostLicenseGrant = parse_py_object(grant)?;
        let license = did_sdk::complete_host_license_grant(&self.inner.context(), grant)
            .map_err(invalid_argument)?;
        to_py_object(py, &license)
    }

    /// Sign the first HostIdentityAnchor for this Host using supplied initial authority bindings.
    fn sign_initial_host_identity_anchor(
        &self,
        py: Python<'_>,
        initial_authority_host_bindings: &Bound<'_, PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let bindings: Vec<did_sdk::host::PrincipalHostBinding> =
            parse_py_object(initial_authority_host_bindings)?;
        let anchor = self
            .inner
            .context()
            .sign_initial_host_identity_anchor(bindings)
            .map_err(invalid_argument)?;
        to_py_object(py, &anchor)
    }

    /// Sign a HostIdentityAnchor update continuing from `previous_anchor_id`.
    fn sign_host_identity_anchor_update(
        &self,
        py: Python<'_>,
        previous_anchor_id: &str,
    ) -> PyResult<Py<PyAny>> {
        let anchor = self
            .inner
            .context()
            .sign_host_identity_anchor_update(previous_anchor_id)
            .map_err(invalid_argument)?;
        to_py_object(py, &anchor)
    }
}

/// Caller-configured source-bound set of trusted G8 attestation signers.
#[pyclass]
pub struct TrustAnchorStore {
    inner: did_sdk::TrustAnchorStore,
}

#[pymethods]
impl TrustAnchorStore {
    /// Create an empty store. No production roots are built in.
    #[new]
    fn new() -> Self {
        Self {
            inner: did_sdk::TrustAnchorStore::new(),
        }
    }

    /// Add a trusted Ed25519 did:key signer for a source.
    fn insert_signer(&mut self, source_id: &str, signer_did: &str) -> PyResult<()> {
        self.inner
            .insert_signer(source_id, signer_did)
            .map_err(invalid_argument)
    }

    /// Remove a trusted signer for a source.
    fn remove_signer(&mut self, source_id: &str, signer_did: &str) -> bool {
        self.inner.remove_signer(source_id, signer_did)
    }

    /// Current trusted signer DIDs for a source.
    fn signers(&self, source_id: &str) -> Option<Vec<String>> {
        self.inner
            .signers(source_id)
            .map(|signers| signers.iter().cloned().collect())
    }

    /// Verify an attested anchor by trying every trusted signer of the source.
    fn verify_attested_anchor(
        &self,
        py: Python<'_>,
        source_id: &str,
        attested: &Bound<'_, PyAny>,
        expected_anchor_id: &str,
        expected_nonce: &str,
    ) -> PyResult<Py<PyAny>> {
        let attested: did_sdk::AttestedAnchor = parse_py_object(attested)?;
        let record = self
            .inner
            .verify_attested_anchor(source_id, &attested, expected_anchor_id, expected_nonce)
            .map_err(invalid_argument)?;
        to_py_object(py, &record)
    }

    /// Verify an attested anchor against one explicit trusted signer of the source.
    fn verify_attested_anchor_with_signer(
        &self,
        py: Python<'_>,
        source_id: &str,
        expected_signer: &str,
        attested: &Bound<'_, PyAny>,
        expected_anchor_id: &str,
        expected_nonce: &str,
    ) -> PyResult<Py<PyAny>> {
        let attested: did_sdk::AttestedAnchor = parse_py_object(attested)?;
        let record = self
            .inner
            .verify_attested_anchor_with_signer(
                source_id,
                expected_signer,
                &attested,
                expected_anchor_id,
                expected_nonce,
            )
            .map_err(invalid_argument)?;
        to_py_object(py, &record)
    }

    /// Verify an attested VC-bound anchor by trying every trusted signer of the source.
    fn verify_attested_vc_anchor(
        &self,
        py: Python<'_>,
        source_id: &str,
        attested: &Bound<'_, PyAny>,
        vc: &Bound<'_, PyAny>,
        expected_nonce: &str,
        now: u64,
    ) -> PyResult<Py<PyAny>> {
        let attested: did_sdk::AttestedAnchor = parse_py_object(attested)?;
        let vc: VerifiableCredential = parse_py_object(vc)?;
        let record = self
            .inner
            .verify_attested_vc_anchor(source_id, &attested, &vc, expected_nonce, now)
            .map_err(invalid_argument)?;
        to_py_object(py, &record)
    }
}
