//! did-sdk Node/TypeScript 绑定。

#![allow(missing_docs)]

use std::sync::Arc;

use napi::bindgen_prelude::Buffer;
use napi_derive::napi;

use secrecy::SecretString;

use did_sdk::{
    DidSdkConfig, DidSdkError as CoreError, Disclosure, PeerNumalgo, SelectiveVpRequest,
    VerifiableCredential, build_did_sdk,
};

type Sdk = did_sdk::DidSdk;

/// JS 构造参数。
#[napi(object)]
pub struct JsConfigOverrides {
    pub vc_storage_path: Option<String>,
    pub key_vault_path: Option<String>,
    pub key_vault_scheme: Option<String>,
    pub key_vault_password: Option<String>,
    pub key_vault_password_file: Option<String>,
}

/// JS 签名上下文。
#[napi(object)]
pub struct JsSigningContext {
    pub purpose: String,
    pub payload_summary: Option<String>,
    pub requestor: Option<String>,
}

fn to_config(overrides: Option<JsConfigOverrides>) -> DidSdkConfig {
    let mut config = DidSdkConfig::default();
    let Some(overrides) = overrides else {
        return config;
    };
    if let Some(path) = overrides.vc_storage_path {
        config.vc_storage_path = path.into();
    }
    if let Some(path) = overrides.key_vault_path {
        config.key_vault.path = path.into();
    }
    if let Some(scheme) = overrides.key_vault_scheme {
        config.key_vault.scheme = scheme;
    }
    if let Some(password) = overrides.key_vault_password {
        config.resolved_password = Some(SecretString::from(password));
    }
    if let Some(file) = overrides.key_vault_password_file {
        config.key_vault.password_file = file.into();
    }
    config
}

fn to_napi_err(error: CoreError) -> napi::Error {
    let code = match &error {
        CoreError::UserRejected => "UserRejected",
        CoreError::VcNotFound(_) => "NotFound",
        CoreError::DisclosureHashMismatch(_) => "DisclosureHashMismatch",
        CoreError::DisclosureDuplicate(_) => "DisclosureDuplicate",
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
        let config = to_config(overrides);
        let sdk = build_did_sdk(&config).map_err(to_napi_err)?;
        Ok(Self { inner: sdk, config })
    }

    #[napi]
    pub async fn generate_did_key(&self) -> napi::Result<String> {
        self.inner.generate_did_key().map_err(to_napi_err)
    }

    #[napi]
    pub fn generate_did_key_with_label(
        &self,
        label: Option<String>,
    ) -> napi::Result<serde_json::Value> {
        let local = self
            .inner
            .generate_did_key_with_label(label.as_deref())
            .map_err(to_napi_err)?;
        to_json(&local)
    }

    #[napi]
    pub fn list_local_dids(&self) -> napi::Result<serde_json::Value> {
        to_json(&self.inner.list_local_dids())
    }

    #[napi]
    pub fn attach_did_key(
        &self,
        did: String,
        key_id: String,
        label: Option<String>,
    ) -> napi::Result<serde_json::Value> {
        let local = self
            .inner
            .attach_did_key(&did, did_sdk::keyvault_core::KeyId(key_id), label)
            .map_err(to_napi_err)?;
        to_json(&local)
    }

    #[napi]
    pub fn set_active_did(&self, did: String) -> napi::Result<()> {
        self.inner.set_active_did(&did).map_err(to_napi_err)
    }

    #[napi]
    pub async fn generate_did_peer(&self, numalgo: String) -> napi::Result<String> {
        let numalgo = parse_numalgo(&numalgo)?;
        self.inner.generate_did_peer(numalgo).map_err(to_napi_err)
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
    pub async fn create_did(&self) -> napi::Result<serde_json::Value> {
        let record = self.inner.create_did().map_err(to_napi_err)?;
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
            .map_err(to_napi_err)?;
        to_json(&vc)
    }

    #[napi]
    pub async fn store_vc(&self, vc: serde_json::Value) -> napi::Result<()> {
        let vc: VerifiableCredential = serde_json::from_value(vc)
            .map_err(|error| napi::Error::from_reason(format!("InvalidArgument: {error}")))?;
        self.inner.store_vc(vc).await.map_err(to_napi_err)
    }

    #[napi]
    pub async fn get_vc(&self, anchor_id: String) -> napi::Result<Option<serde_json::Value>> {
        let vc = self.inner.get_vc(&anchor_id).await.map_err(to_napi_err)?;
        vc.map(|vc| to_json(&vc)).transpose()
    }

    #[napi]
    pub async fn list_vcs(&self) -> napi::Result<Vec<serde_json::Value>> {
        let vcs = self.inner.list_vcs().await.map_err(to_napi_err)?;
        vcs.iter().map(to_json).collect()
    }

    #[napi]
    pub async fn remove_vc(&self, anchor_id: String) -> napi::Result<()> {
        self.inner.remove_vc(&anchor_id).await.map_err(to_napi_err)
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
    pub async fn sign_issue_authorization(
        &self,
        subject_did: String,
        vc_type: String,
        vc_hash: String,
        timestamp: u32,
    ) -> napi::Result<Buffer> {
        let signature = self
            .inner
            .sign_issue_authorization(&subject_did, &vc_type, &vc_hash, u64::from(timestamp))
            .await
            .map_err(to_napi_err)?;
        Ok(Buffer::from(signature.0))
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
            .map_err(to_napi_err)?;
        Ok(serde_json::json!({"vc": vc, "disclosures": disclosures}))
    }

    #[napi]
    pub async fn store_vc_with_disclosures(
        &self,
        vc: serde_json::Value,
        disclosures: Vec<serde_json::Value>,
    ) -> napi::Result<()> {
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
        anchor_id: String,
    ) -> napi::Result<Option<serde_json::Value>> {
        let bundle = self
            .inner
            .get_vc_with_disclosures(&anchor_id)
            .await
            .map_err(to_napi_err)?;
        Ok(bundle
            .map(|(vc, disclosures)| serde_json::json!({"vc": vc, "disclosures": disclosures})))
    }

    #[napi]
    pub async fn list_disclosable_attributes(
        &self,
        anchor_id: String,
    ) -> napi::Result<Vec<String>> {
        self.inner
            .list_disclosable_attributes(&anchor_id)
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

    #[napi(js_name = "operatorRotationV1Bytes")]
    pub fn operator_rotation_v1_bytes(
        participant_id: u32,
        new_operator: String,
        timestamp: u32,
    ) -> Buffer {
        Buffer::from(did_sdk::keyvault_core::signing_input::operator_rotation_v1(
            participant_id,
            &new_operator,
            u64::from(timestamp),
        ))
    }

    #[napi(js_name = "controllerDidRotationV1Bytes")]
    pub fn controller_did_rotation_v1_bytes(
        participant_id: u32,
        new_controller_did: String,
        timestamp: u32,
    ) -> Buffer {
        Buffer::from(
            did_sdk::keyvault_core::signing_input::controller_did_rotation_v1(
                participant_id,
                &new_controller_did,
                u64::from(timestamp),
            ),
        )
    }

    #[napi(js_name = "delegationAuthorizationV1Bytes")]
    pub fn delegation_authorization_v1_bytes(
        vc_hash: String,
        delegate_did: String,
        delegate_operator: String,
        timestamp: u32,
    ) -> Buffer {
        Buffer::from(
            did_sdk::keyvault_core::signing_input::delegation_authorization_v1(
                &vc_hash,
                &delegate_did,
                &delegate_operator,
                u64::from(timestamp),
            ),
        )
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
