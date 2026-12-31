//! did-sdk: 用户侧 DID/VC 基础 SDK。
//!
//! - 单一 `DidSdk`：本地密钥、显式 DID 签名、VC 钱包与校验；
//! - 非原生 DID 通过 `DidResolver` 注入。

pub mod anchor;
pub mod anchor_claim;
pub mod anchor_host;
pub mod anchor_verifier;
pub mod backup;
pub mod backup_v2;
pub mod config;
pub mod email_binding_vc;
pub mod error;
pub mod host;
pub mod issuance_policy;
pub mod issuance_v2;
pub mod keyvault_core;
pub mod migration;
pub mod nickname;
pub mod passphrase;
pub mod person;
pub mod person_control;
pub mod profile;
pub mod provider;
pub mod recovery_factor;
pub mod sd;
pub mod server_request;
pub mod store;
pub mod types;

mod core;
pub mod crypto;
pub mod did;
pub mod resolver;
mod storage;
mod vc;

use std::collections::HashMap;
use std::sync::{Arc, RwLock as StdRwLock};

use crate::core::{SdkCore, map_vault_err};
use crate::keyvault_core::{KeyAlgorithm, KeyId, KeyNamespace, KeyVault};

pub use anchor::{
    AnchorProfileClass, AnchorProof, AnchorRecord, AnchorSubject, AnchorType,
    AnchorVerificationError, AttestedAnchor, verify_anchor_active, verify_vc_anchor_binding,
};
pub use anchor_claim::{AnchorClaimContext, AnchorClaimError, decode_key_agreement_public_key};
pub use anchor_host::{
    ANCHOR_DOMAIN_CONTROL_ISSUE_PURPOSE, ANCHOR_EMAIL_BINDING_ISSUE_PURPOSE,
    AnchorHostEvidenceClaims, HostedAnchorClaimError,
};
pub use anchor_verifier::{
    ANCHOR_PROOF_V1_DOMAIN, ANCHOR_PROOF_V1_VERSION, AnchorClaim, AnchorClaimKey,
    AnchorClaimVerifier, AnchorError, AnchorEvidence, AnchorProofError, AnchorProofRoots,
    AnchorProofV1Verifier, AnchorProofVerifier, AnchorVerifier, DomainControlClaim,
    DomainControlClaimVerifier, EmailBindingClaim, EmailBindingClaimVerifier, Expectation,
    HostIdentityAnchorClaimVerifier, IssuedVcClaim, IssuedVcClaimVerifier, VerifiedAnchor,
    VerifiedHostIdentityAnchor, anchor_proof_v1_signing_input,
};
pub use backup::{
    BACKUP_ACCESS_ARGON2_M_COST, BACKUP_ACCESS_ARGON2_P_COST, BACKUP_ACCESS_ARGON2_T_COST,
    BACKUP_ACCESS_DOMAIN, BACKUP_AEAD_ALG, BACKUP_DEFAULT_CHUNK_SIZE, BACKUP_KDF_ALG,
    BackupAccessAuthority, BackupActiveIdentity, BackupAeadMode, BackupAeadParams, BackupChunk,
    BackupCredentialEntry, BackupError, BackupKdfParams, BackupKeyVault, BackupKeyVaultEntry,
    BackupScope, BackupStoreSnapshot, FullBackupOpener, FullBackupSealer,
    MIN_RECOVERY_PASSPHRASE_BYTES, PERSON_BACKUP_ENVELOPE_PROFILE, PERSON_BACKUP_PAYLOAD_PROFILE,
    PERSON_BACKUP_STORE_SNAPSHOT_PROFILE, PersonBackupEnvelope, PersonBackupPayloadV1,
    RecoveryContext, RecoveryPassphrase, backup_access_salt, verify_backup_access_signature,
};
pub use config::{
    DidSdkConfig, build_did_sdk, build_did_sdk_with_vault,
    build_did_sdk_with_vault_and_credential_store, build_did_sdk_with_vault_and_resolver,
    build_did_sdk_with_vault_credential_store_and_resolver,
};
pub use email_binding_vc::{
    EMAIL_BINDING_VC_ISSUE_PURPOSE, EMAIL_BINDING_VC_TYPE, EmailBindingVcError,
    EmailBindingVcIssueRequest, attach_email_binding_vc_host_proof,
    verify_email_binding_vc_host_evidence,
};
pub use error::DidSdkError;
pub use host::{
    HOST_STATE_DOCUMENT_ID, HOST_STATE_DOCUMENT_KIND, HOST_TRUST_ROOTS_DOCUMENT_ID,
    HOST_TRUST_ROOTS_DOCUMENT_KIND, HOST_TRUST_ROOTS_SCHEMA, TrustRootSource, host_initialized,
    host_trust_roots,
};
pub use issuance_policy::{
    IssuancePolicy, IssuancePolicyContext, IssuancePolicyDecision, IssuancePolicyError,
    IssuancePolicyRef, IssuancePolicyRegistry, IssuanceReason, effective_valid_until,
    evaluate_optional_registry,
};
pub use migration::{
    MigrationGrantAction, MigrationGrantError, MigrationGrantSignatures, MigrationGrantSignerRole,
    MigrationNewHost, MigrationOldHost, PERSON_HOST_MIGRATION_GRANT_PROFILE,
    PERSON_HOST_MIGRATION_GRANT_SIGNING_DOMAIN, PersonHostMigrationGrant,
    PersonIdentityReissueDecision, PersonIdentityReissueError, PersonIdentityReissueInput,
    PersonIdentityReissuePlan, PersonServiceRelationshipReissueDecision,
    PersonServiceRelationshipReissueError, PersonServiceRelationshipReissueInput,
    PersonServiceRelationshipReissuePlan,
};
pub use nickname::{CanonicalNickname, NICKNAME_MAX_SCALARS, NICKNAME_MIN_SCALARS, NicknameError};
pub use passphrase::{
    ExistingPassphrase, NEW_PASSPHRASE_MAX_BYTES, NEW_PASSPHRASE_MIN_BYTES,
    NEW_PASSPHRASE_MIN_CLASSES, NEW_PASSPHRASE_MIN_ZXCVBN_SCORE, NewProfilePassphrase,
    PASSPHRASE_CONTEXT_TOKEN_MIN_SCALARS, PassphraseContext, PassphraseError,
};
pub use person::{
    PERSON_HOST_BINDING_SUBJECT_KIND, PERSON_ID_PREFIX, PERSON_IDENTITY_CREDENTIAL_TYPE,
    PERSON_SERVICE_RELATIONSHIP_VC_TYPE, PHASE1_SIMPLE_ASSURANCE, Person, PersonAssurance,
    PersonAuthorityBindingVerifier, PersonHostBinding, PersonHostBindingError, PersonId,
    PersonIdentityCredential, PersonIdentityCredentialClaims, PersonIdentityCredentialError,
    PersonIdentityCredentialIssueRequest, PersonIdentityProvider, PersonIdentityVerificationError,
    PersonIdentityVerificationInput, PersonProviderIdentity, PersonProviderPolicy,
    PersonProviderPolicyError, PersonRelationshipScope, PersonServiceRelationshipClaims,
    PersonServiceRelationshipError, PersonServiceRelationshipVc,
    PersonServiceRelationshipVerificationError, VerifiedPersonIdentity,
    VerifiedPersonServiceRelationship, accept_person_host_binding, issue_person_host_binding,
    issue_person_host_binding_from_claims, person_host_binding_claims,
    validate_person_host_binding_claims, verify_person_host_binding_set,
};
pub use profile::{
    AUTHORITY_DELEGATION_PROFILE, CredentialFormat, CredentialIssuerAuthority, CredentialKind,
    CredentialProfile, CredentialProfileKind, CredentialSubjectKind, DOMAIN_CONTROL_PROFILE,
    EMAIL_BINDING_PROFILE, EMAIL_BINDING_VC_PROFILE, PERSON_IDENTITY_CREDENTIAL_PROFILE,
    PERSON_SERVICE_RELATIONSHIP_PROFILE, PLANNED_CORE_PROFILES, ProfileRegistry,
    SERVICE_IDENTITY_BINDING_PROFILE, SubjectHostPolicy,
};
pub use provider::{
    AUTHORITY_DELEGATION_AUTHORITY_SCHEME, AUTHORITY_DELEGATION_ISSUE_PURPOSE, AuthorityDelegation,
    AuthorityDelegationAuthoritySigner, AuthorityDelegationClaims, AuthorityDelegationMode,
    AuthorityDelegationVerificationContext, CHAIN_ACCOUNT_SR25519_AUTHORITY_SCHEME,
    DID_KEY_ED25519_AUTHORITY_SCHEME, ProviderAuthorityProof, ProviderCredentialError,
    SERVICE_IDENTITY_BINDING_AUTHORITY_SCHEME, SERVICE_IDENTITY_BINDING_ISSUE_PURPOSE,
    ServiceIdentityBinding, ServiceIdentityBindingAuthoritySigner, ServiceIdentityBindingClaims,
    claims_signing_input, issue_authority_delegation, issue_service_identity_binding,
    verify_chain_account_sr25519_authority_proof,
};
pub use recovery_factor::{
    CATALOG_SALT_BYTES, COLLECTION_ACCESS_DOMAIN, COLLECTION_ARGON2_M_COST,
    COLLECTION_ARGON2_P_COST, COLLECTION_ARGON2_T_COST, COLLECTION_HANDLE_DOMAIN,
    COLLECTION_KDF_SALT_DOMAIN, COLLECTION_KEY_SCHEDULE_DOMAIN, COLLECTION_ROOT_DOMAIN,
    CollectionKeyMaterial, K_UNLOCK_BYTES, KUnlock, OpenedRecoveryQr, RECOVERY_KEY_ID_BYTES,
    RECOVERY_QR_ARGON2_M_COST, RECOVERY_QR_ARGON2_P_COST, RECOVERY_QR_ARGON2_T_COST,
    RECOVERY_QR_HEADER, RECOVERY_QR_MAX_CHARS, RECOVERY_QR_MAX_PERSON_ID_BYTES,
    RecoveryFactorError, RecoveryKeyId, RecoveryQr,
};
pub use resolver::DidResolver;
pub use server_request::{
    AuthorizationRequest, AutoConfirmHandler, RequestHandler, SignatureRequest, VcIssueRequest,
    VpRequest,
};
pub use store::{
    DidStore, DocumentKey, DocumentKind, DocumentMeta, DocumentStore, FileDocumentStore,
    StoreConfig, StoreScope, StoredDocument,
};
pub use types::*;
pub use vc::{
    AnchorIntent, CredentialAnchorProvider, CredentialIssuer, CredentialStatus,
    CredentialStatusResolver, CredentialStore, FileCredentialStore, ServiceCredentialRequest,
    ServiceIssuedCredential, StoredCredential, anchor_payload_hash, vc_hash, vc_hash_without_proof,
};

const DID_DOCUMENT_SCHEMA: &str = "did-ddk/did-document/v1";

#[derive(serde::Serialize, serde::Deserialize)]
struct DidDocumentRecord {
    schema: String,
    document: DidDocument,
}

/// Single user-side DID SDK.
pub struct DidSdk {
    pub(crate) core: SdkCore,
    pub(crate) vault: Option<Arc<dyn KeyVault>>,
    pub(crate) resolver: Option<Arc<dyn DidResolver>>,
    pub(crate) docs: StdRwLock<HashMap<String, DidDocument>>,
    pub(crate) local_dids: StdRwLock<HashMap<String, DidRecord>>,
    pub(crate) local_keys: StdRwLock<HashMap<String, LocalDid>>,
    pub(crate) active: StdRwLock<Option<ActiveIdentity>>,
    credential_status_resolver: StdRwLock<Option<Arc<dyn CredentialStatusResolver>>>,
    pub(crate) documents: Option<Arc<dyn DocumentStore>>,
    /// Optional issuer-side, versioned VC issuance policy registry for this
    /// DidSdk's W3C issue_* paths. `None` is the legacy no-policy mode.
    pub(crate) issuance_policy_registry: StdRwLock<Option<Arc<IssuancePolicyRegistry>>>,
}

#[derive(Debug, Clone)]
pub(crate) struct ActiveIdentity {
    pub(crate) did: String,
    pub(crate) key_id: KeyId,
}

fn record_reason(slot: &mut Option<VerificationReason>, reason: VerificationReason) {
    if slot.is_none() {
        *slot = Some(reason);
    }
}

pub(crate) fn validate_field(field: &str, value: &str) -> Result<(), DidSdkError> {
    if value.is_empty() || value.contains(['\r', '\n']) {
        return Err(DidSdkError::InvalidArgument(format!(
            "{field} must be non-empty and contain no newlines"
        )));
    }
    Ok(())
}

pub(crate) fn validate_did_field(field: &str, value: &str) -> Result<(), DidSdkError> {
    validate_field(field, value)?;
    let mut parts = value.splitn(3, ':');
    let scheme = parts.next();
    let method = parts.next().unwrap_or_default();
    let identifier = parts.next().unwrap_or_default();
    if scheme != Some("did")
        || method.is_empty()
        || !method
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        || identifier.is_empty()
        || value.chars().any(char::is_whitespace)
    {
        return Err(DidSdkError::InvalidArgument(format!(
            "{field} must be a DID: {value}"
        )));
    }
    Ok(())
}

fn valid_lower_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub(crate) fn validate_hex_hash_field(field: &str, value: &str) -> Result<(), DidSdkError> {
    validate_field(field, value)?;
    if !valid_lower_hex(value) {
        return Err(DidSdkError::InvalidArgument(format!(
            "{field} must be 64 lowercase hex characters"
        )));
    }
    Ok(())
}

pub(crate) fn validate_blake2b_hash_field(field: &str, value: &str) -> Result<(), DidSdkError> {
    validate_field(field, value)?;
    let hex = value.strip_prefix("blake2b:").unwrap_or_default();
    if !valid_lower_hex(hex) {
        return Err(DidSdkError::InvalidArgument(format!(
            "{field} must be blake2b: followed by 64 lowercase hex characters"
        )));
    }
    Ok(())
}

const MAX_VP_CREDENTIALS: usize = 256;
const MAX_VP_DISCLOSURES: usize = 8_192;
const MAX_VP_SERIALIZED_BYTES: usize = 16 * 1024 * 1024;

impl DidSdk {
    pub(crate) fn new(
        vault: Option<Arc<dyn KeyVault>>,
        credentials: Arc<dyn CredentialStore>,
        resolver: Option<Arc<dyn DidResolver>>,
    ) -> Result<Self, DidSdkError> {
        Ok(Self {
            core: SdkCore::new(credentials),
            vault,
            resolver,
            docs: StdRwLock::new(HashMap::new()),
            local_dids: StdRwLock::new(HashMap::new()),
            local_keys: StdRwLock::new(HashMap::new()),
            active: StdRwLock::new(None),
            credential_status_resolver: StdRwLock::new(None),
            documents: None,
            issuance_policy_registry: StdRwLock::new(None),
        })
    }

    /// Install the issuer-side VC issuance policy registry for this DidSdk's
    /// W3C `issue_*` paths. Replace it with another registry by calling again;
    /// call `clear_issuance_policy_registry` to return to the legacy no-policy
    /// (allow) mode.
    pub fn set_issuance_policy_registry(&self, registry: Arc<IssuancePolicyRegistry>) {
        *self
            .issuance_policy_registry
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(registry);
    }

    /// Remove the per-SDK issuance policy registry (legacy no-policy mode).
    pub fn clear_issuance_policy_registry(&self) {
        *self
            .issuance_policy_registry
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
    }

    /// Snapshot the installed issuance policy registry, if any.
    #[must_use]
    pub fn issuance_policy_registry(&self) -> Option<Arc<IssuancePolicyRegistry>> {
        self.issuance_policy_registry
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Common gate for every DidSdk W3C issuance path: evaluate the installed
    /// issuer-side registry and return its optional validity cap. No installed
    /// registry is the explicit legacy no-policy allow (cap `None`).
    pub(crate) fn check_issuance_policy(
        &self,
        context: &IssuancePolicyContext,
    ) -> Result<Option<u64>, DidSdkError> {
        let registry = self.issuance_policy_registry();
        Ok(evaluate_optional_registry(registry.as_deref(), context)?)
    }

    /// Build a `DidSdk` over a unified store scope (keys, credentials, documents).
    pub async fn from_store(
        store: Arc<DidStore>,
        resolver: Option<Arc<dyn DidResolver>>,
    ) -> Result<Self, DidSdkError> {
        let mut sdk = Self::new(
            Some(store.keys().clone()),
            store.credentials().clone(),
            resolver,
        )?;
        sdk.documents = Some(store.documents().clone());
        sdk.load_did_documents().await?;
        Ok(sdk)
    }

    async fn load_did_documents(&self) -> Result<(), DidSdkError> {
        let Some(store) = &self.documents else {
            return Ok(());
        };
        let kind = DocumentKind::new("did-document")?;
        let mut loaded = HashMap::new();
        for meta in store.list(&kind).await? {
            let stored = store.read(&meta.key).await?.ok_or_else(|| {
                DidSdkError::BackendUnavailable(format!(
                    "listed document {} disappeared",
                    meta.key.id
                ))
            })?;
            let record: DidDocumentRecord =
                serde_json::from_slice(&stored.payload).map_err(|error| {
                    DidSdkError::InvalidArgument(format!(
                        "invalid did-document {}: {error}",
                        meta.key.id
                    ))
                })?;
            if record.schema != DID_DOCUMENT_SCHEMA
                || !record.document.id.starts_with("did:peer:1")
                || record.document.id != meta.key.id
            {
                return Err(DidSdkError::InvalidArgument(format!(
                    "invalid did-document record for {}",
                    meta.key.id
                )));
            }
            if loaded
                .insert(record.document.id.clone(), record.document)
                .is_some()
            {
                return Err(DidSdkError::InvalidArgument(
                    "duplicate did-document id".into(),
                ));
            }
        }
        for did in loaded.keys() {
            did::resolve_peer(did, &loaded)?;
        }
        self.docs
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .extend(loaded);
        Ok(())
    }

    async fn persist_did_document(&self, document: &DidDocument) -> Result<(), DidSdkError> {
        let Some(store) = &self.documents else {
            return Ok(());
        };
        if !document.id.starts_with("did:peer:1") {
            return Ok(());
        }
        let record = DidDocumentRecord {
            schema: DID_DOCUMENT_SCHEMA.to_string(),
            document: document.clone(),
        };
        let payload = serde_json::to_vec(&record).map_err(|error| {
            DidSdkError::InvalidArgument(format!("serialize did-document: {error}"))
        })?;
        store
            .put(
                &DocumentKey::new("did-document", document.id.clone()),
                &payload,
            )
            .await
    }

    /// 解析 DID 记录；内置 did:key / did:peer 必须先通过本地格式校验。
    pub fn resolve_did(&self, did: &str) -> Result<Option<DidRecord>, DidSdkError> {
        if let Some(record) = self
            .local_dids
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(did)
            .cloned()
        {
            return Ok(Some(record));
        }
        if did.starts_with("did:key:") || did.starts_with("did:peer:") {
            let docs = self
                .docs
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if did::resolve_document(did, &docs).is_ok() {
                let method = if did.starts_with("did:key:") {
                    DidMethod::Key
                } else {
                    DidMethod::Peer
                };
                return Ok(Some(DidRecord::new(did.to_string(), method)));
            }
        }
        Ok(None)
    }

    /// 存储 VC，返回内容哈希（credential key）。
    pub async fn store_vc(&self, vc: VerifiableCredential) -> Result<String, DidSdkError> {
        let key = vc::vc_hash(&vc)?;
        let disclosures = match self.core.credentials.get(&key).await? {
            Some(existing) => {
                if existing.vc != vc {
                    return Err(DidSdkError::InvalidArgument(
                        "credential hash collision: existing content differs".into(),
                    ));
                }
                existing.disclosures
            }
            None => Vec::new(),
        };
        self.core
            .credentials
            .put(&key, &StoredCredential { vc, disclosures })
            .await?;
        Ok(key)
    }

    /// 列出某 VC 可选择性披露的属性名（来自已存储的 Disclosures）。
    pub async fn list_disclosable_attributes(
        &self,
        vc_hash: &str,
    ) -> Result<Vec<String>, DidSdkError> {
        let bundle = self
            .core
            .credentials
            .get(vc_hash)
            .await?
            .ok_or_else(|| DidSdkError::VcNotFound(vc_hash.to_string()))?;
        let mut names: Vec<String> = bundle
            .disclosures
            .into_iter()
            .map(|disclosure| disclosure.name)
            .collect();
        names.sort();
        names.dedup();
        Ok(names)
    }

    /// 存储 VC 及其 Disclosures（同一加密信封绑定）。
    pub async fn store_vc_with_disclosures(
        &self,
        vc: VerifiableCredential,
        disclosures: Vec<Disclosure>,
    ) -> Result<String, DidSdkError> {
        sd::verify_disclosures(&vc, &disclosures)?;
        let key = vc::vc_hash(&vc)?;
        self.core
            .credentials
            .put(&key, &StoredCredential { vc, disclosures })
            .await?;
        Ok(key)
    }

    /// 按 content hash 获取 VC 及其 Disclosures。
    pub async fn get_vc_with_disclosures(
        &self,
        vc_hash: &str,
    ) -> Result<Option<(VerifiableCredential, Vec<Disclosure>)>, DidSdkError> {
        Ok(self
            .core
            .credentials
            .get(vc_hash)
            .await?
            .map(|bundle| (bundle.vc, bundle.disclosures)))
    }

    /// 按 content hash 获取 VC。
    pub async fn get_vc(&self, vc_hash: &str) -> Result<Option<VerifiableCredential>, DidSdkError> {
        Ok(self
            .core
            .credentials
            .get(vc_hash)
            .await?
            .map(|bundle| bundle.vc))
    }

    /// 列出本地 VC。
    pub async fn list_vcs(&self) -> Result<Vec<VerifiableCredential>, DidSdkError> {
        let mut vcs: Vec<VerifiableCredential> = self
            .core
            .credentials
            .list()
            .await?
            .into_iter()
            .map(|bundle| bundle.vc)
            .collect();
        vcs.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(vcs)
    }

    /// 删除 VC。
    pub async fn remove_vc(&self, vc_hash: &str) -> Result<(), DidSdkError> {
        self.core.credentials.remove(vc_hash).await
    }

    /// 构造 VP；使用 active DID 的本地密钥签名。
    pub async fn build_vp(
        &self,
        vcs: Vec<VerifiableCredential>,
        challenge: &str,
        domain: &str,
    ) -> Result<VerifiablePresentation, DidSdkError> {
        validate_field("challenge", challenge)?;
        validate_field("domain", domain)?;
        let active = self.active_identity()?;
        let holder = active.did.clone();
        let mut documents = HashMap::new();
        for credential in &vcs {
            let result = self
                .verify_vc_with_cache(credential, &mut documents)
                .await?;
            if !result.verified {
                return Err(DidSdkError::VcVerificationFailed(
                    "refusing to present an invalid VC".into(),
                ));
            }
        }
        let mut types: Vec<String> = vcs.iter().flat_map(|vc| vc.types.iter().cloned()).collect();
        types.sort();
        types.dedup();
        self.core
            .confirm_vp(&VpRequest {
                holder: &holder,
                challenge,
                domain,
                credential_types: &types,
                credentials: &vcs,
                disclosures: &[],
            })
            .await?;
        let signing_input = vc::vp_signing_input(&holder, challenge, domain, &vcs)?;
        let proof = if let Some(vault) = &self.vault {
            let namespace = KeyNamespace::ClientDid;
            let signature = vault
                .sign_checked(
                    &active.key_id,
                    &signing_input,
                    namespace,
                    KeyAlgorithm::Ed25519,
                )
                .await
                .map_err(map_vault_err)?;
            Some(vc::proof_for(&holder, vc::now_ts(), &signature.0))
        } else {
            None
        };
        Ok(vc::build_vp_object(
            &holder, vcs, challenge, domain, None, proof,
        ))
    }

    /// 构造选择性披露 VP。
    ///
    /// `requests` 中每个 VC 的 `disclose` 为空表示该 VC 全部属性隐藏；
    /// Disclosures 必须已通过 `store_vc_with_disclosures` 与 VC 绑定存储。
    pub async fn build_vp_selective(
        &self,
        requests: Vec<SelectiveVpRequest>,
        challenge: &str,
        domain: &str,
    ) -> Result<VerifiablePresentation, DidSdkError> {
        validate_field("challenge", challenge)?;
        validate_field("domain", domain)?;
        let active = self.active_identity()?;
        let holder = active.did.clone();
        let mut vcs = Vec::with_capacity(requests.len());
        let mut disclosures = Vec::new();
        let mut documents = HashMap::new();
        for request in &requests {
            let vc_hash = vc::vc_hash(&request.credential)?;
            let bundle = self
                .core
                .credentials
                .get(&vc_hash)
                .await?
                .ok_or_else(|| DidSdkError::VcNotFound(vc_hash.clone()))?;
            if request.credential != bundle.vc {
                return Err(DidSdkError::InvalidArgument(
                    "requested VC does not match the stored wallet bundle".into(),
                ));
            }
            let selected = sd::select_disclosures(&bundle.disclosures, &request.disclose)?;
            sd::verify_disclosures(&bundle.vc, &selected)?;
            let result = self
                .verify_vc_with_cache(&bundle.vc, &mut documents)
                .await?;
            if !result.verified {
                return Err(DidSdkError::VcVerificationFailed(
                    "refusing to present an invalid VC".into(),
                ));
            }
            vcs.push(bundle.vc);
            disclosures.extend(selected);
        }
        let mut types: Vec<String> = vcs
            .iter()
            .flat_map(|credential| credential.types.iter().cloned())
            .collect();
        types.sort();
        types.dedup();
        let _ = sd::group_disclosures(&vcs, &disclosures)?;
        self.core
            .confirm_vp(&VpRequest {
                holder: &holder,
                challenge,
                domain,
                credential_types: &types,
                credentials: &vcs,
                disclosures: &disclosures,
            })
            .await?;

        let disclosures_hash = sd::disclosures_hash(&disclosures)?;
        let vc_hashes = vcs.iter().map(vc::vc_hash).collect::<Result<Vec<_>, _>>()?;
        let signing_input = crate::keyvault_core::signing_input::vp_sd_v1(
            &holder,
            challenge,
            domain,
            &disclosures_hash,
            &vc_hashes,
        );
        let proof = if let Some(vault) = &self.vault {
            let namespace = KeyNamespace::ClientDid;
            let signature = vault
                .sign_checked(
                    &active.key_id,
                    &signing_input,
                    namespace,
                    KeyAlgorithm::Ed25519,
                )
                .await
                .map_err(map_vault_err)?;
            Some(vc::proof_for(&holder, vc::now_ts(), &signature.0))
        } else {
            None
        };
        Ok(vc::build_vp_object(
            &holder,
            vcs,
            challenge,
            domain,
            Some(disclosures),
            proof,
        ))
    }

    /// 安装用户确认 handler。
    pub fn set_request_handler(&self, handler: Arc<dyn RequestHandler>) {
        self.core.set_handler(handler);
    }

    /// Install the optional host credential-status/anchor resolver.
    pub fn set_credential_status_resolver(&self, resolver: Arc<dyn CredentialStatusResolver>) {
        *self
            .credential_status_resolver
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(resolver);
    }

    /// Resolve credential status through the installed host resolver.
    ///
    /// `Ok(None)` means no resolver is installed. The base `verify_vc`/`verify_vp`
    /// methods never call this automatically; the caller decides whether and when
    /// to enforce host status.
    pub async fn check_credential_status(
        &self,
        vc: &VerifiableCredential,
    ) -> Result<Option<CredentialStatus>, DidSdkError> {
        let resolver = self
            .credential_status_resolver
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        match resolver {
            Some(resolver) => resolver.resolve(vc).await.map(Some),
            None => Ok(None),
        }
    }

    async fn issue_vc_local(
        &self,
        claims: serde_json::Value,
        disclosable: &[String],
    ) -> Result<(VerifiableCredential, Vec<Disclosure>), DidSdkError> {
        let active = self.active_identity()?;
        let vault = self
            .vault
            .as_ref()
            .ok_or_else(|| DidSdkError::Unsupported("no local signer".into()))?;
        let namespace = KeyNamespace::ClientDid;
        let mut original_claims = claims.clone();
        let (claims, disclosures) = if disclosable.is_empty() {
            (claims, Vec::new())
        } else {
            sd::split_selective_claims(claims, disclosable)?
        };
        let mut vc = vc::build_vc(&active.did, claims, None)?;
        let policy_credential_type = vc
            .types
            .last()
            .cloned()
            .unwrap_or_else(|| "SelfAssertedCredential".into());
        let policy_profile = vc
            .credential_subject
            .get("profile")
            .and_then(serde_json::Value::as_str)
            .unwrap_or(policy_credential_type.as_str())
            .to_string();
        let policy_context = IssuancePolicyContext::new(
            &active.did,
            policy_profile,
            &policy_credential_type,
            vc.credential_subject.clone(),
            None,
            CredentialKind::Vc,
            CredentialFormat::W3cVc,
        );
        if let Some(max_valid_until) = self.check_issuance_policy(&policy_context)? {
            vc.expiration_date = Some(vc::rfc3339_utc(max_valid_until));
            if let Some(object) = original_claims.as_object_mut() {
                object.insert(
                    "expirationDate".into(),
                    serde_json::Value::String(vc::rfc3339_utc(max_valid_until)),
                );
            }
        }
        self.core
            .confirm_vc_issue(&VcIssueRequest {
                issuer: &active.did,
                credential_types: &vc.types,
                credential_subject: &vc.credential_subject,
                claims: &original_claims,
                disclosures: &disclosures,
                credential_status: vc.credential_status.as_ref(),
                anchor_intent: None,
                anchor_payload_hash: None,
            })
            .await?;
        let signing_input = vc::vc_signing_input(&vc)?;
        let signature = vault
            .sign_checked(
                &active.key_id,
                &signing_input,
                namespace,
                KeyAlgorithm::Ed25519,
            )
            .await
            .map_err(map_vault_err)?;
        vc.proof = Some(vc::proof_for(&active.did, vc::now_ts(), &signature.0));
        Ok((vc, disclosures))
    }

    fn active_identity(&self) -> Result<ActiveIdentity, DidSdkError> {
        self.active
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
            .ok_or_else(|| DidSdkError::InvalidArgument("no active DID".into()))
    }

    fn set_active(&self, key_id: &KeyId, did: &str) {
        *self
            .active
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(ActiveIdentity {
            did: did.to_string(),
            key_id: key_id.clone(),
        });
    }

    async fn resolve_did_document(&self, did: &str) -> Result<DidDocument, DidSdkError> {
        let builtin = {
            let docs = self
                .docs
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            did::resolve_document(did, &docs)
        };
        let document = match builtin {
            Ok(document) => document,
            Err(DidSdkError::UnsupportedDidMethod(_)) => {
                let Some(resolver) = self.resolver.as_ref() else {
                    return Err(DidSdkError::UnsupportedDidMethod(did.to_string()));
                };
                match resolver.resolve_did(did).await? {
                    Some(document) => document,
                    None => return Err(DidSdkError::UnsupportedDidMethod(did.to_string())),
                }
            }
            Err(error) => return Err(error),
        };
        if document.id != did {
            return Err(DidSdkError::DidResolutionFailed(format!(
                "DID document id mismatch: expected {did}, got {}",
                document.id
            )));
        }
        Ok(document)
    }

    async fn resolve_did_document_cached(
        &self,
        did: &str,
        cache: &mut HashMap<String, Result<DidDocument, String>>,
    ) -> Result<DidDocument, DidSdkError> {
        if let Some(result) = cache.get(did) {
            return match result {
                Ok(document) => Ok(document.clone()),
                Err(message) => Err(DidSdkError::DidResolutionFailed(message.clone())),
            };
        }
        match self.resolve_did_document(did).await {
            Ok(document) => {
                cache.insert(did.to_string(), Ok(document.clone()));
                Ok(document)
            }
            Err(error) => {
                cache.insert(did.to_string(), Err(error.to_string()));
                Err(error)
            }
        }
    }

    /// 校验他人 VC。
    pub async fn verify_vc(
        &self,
        vc: &VerifiableCredential,
    ) -> Result<VcVerificationResult, DidSdkError> {
        let mut documents = HashMap::new();
        self.verify_vc_with_cache(vc, &mut documents).await
    }

    async fn verify_vc_with_cache(
        &self,
        vc: &VerifiableCredential,
        documents: &mut HashMap<String, Result<DidDocument, String>>,
    ) -> Result<VcVerificationResult, DidSdkError> {
        sd::validate_vc_sd(vc)?;
        let mut reason = None;
        let host_profile_ok = if vc
            .types
            .iter()
            .any(|kind| kind == crate::email_binding_vc::EMAIL_BINDING_VC_TYPE)
        {
            match crate::email_binding_vc::verify_email_binding_vc_host_evidence(vc) {
                Ok(()) => true,
                Err(error) => {
                    let verification_reason = match error {
                        crate::email_binding_vc::EmailBindingVcError::HostProofMissing => {
                            VerificationReason::ProofMissing
                        }
                        crate::email_binding_vc::EmailBindingVcError::HostProofInvalid(_) => {
                            VerificationReason::ProofInvalid
                        }
                        _ => VerificationReason::CredentialInvalid,
                    };
                    record_reason(&mut reason, verification_reason);
                    false
                }
            }
        } else if vc.host_proof.is_some() {
            record_reason(&mut reason, VerificationReason::CredentialInvalid);
            false
        } else {
            true
        };
        let document = self
            .resolve_did_document_cached(&vc.issuer, documents)
            .await;
        let issuer_resolved = document.is_ok();
        let signature_ok = match document {
            Ok(document) => match &vc.proof {
                Some(proof) if proof.type_ == "Ed25519Signature2020" => {
                    match did::selected_public_key(
                        &document,
                        &proof.verification_method,
                        "assertion",
                    ) {
                        Ok(key) => match crate::keyvault_core::crypto::base58::decode(&proof.jws) {
                            Ok(signature) => match vc::vc_signing_input(vc) {
                                Ok(input) => {
                                    let valid = crate::keyvault_core::crypto::ed25519::verify(
                                        &key, &input, &signature,
                                    );
                                    if !valid {
                                        record_reason(
                                            &mut reason,
                                            VerificationReason::ProofInvalid,
                                        );
                                    }
                                    valid
                                }
                                Err(_) => {
                                    record_reason(&mut reason, VerificationReason::ProofInvalid);
                                    false
                                }
                            },
                            Err(_) => {
                                record_reason(
                                    &mut reason,
                                    VerificationReason::ProofEncodingInvalid,
                                );
                                false
                            }
                        },
                        Err(_) => {
                            record_reason(
                                &mut reason,
                                VerificationReason::VerificationMethodInvalid,
                            );
                            false
                        }
                    }
                }
                Some(_) => {
                    record_reason(&mut reason, VerificationReason::ProofTypeUnsupported);
                    false
                }
                None => {
                    record_reason(&mut reason, VerificationReason::ProofMissing);
                    false
                }
            },
            Err(_) => {
                record_reason(&mut reason, VerificationReason::IssuerUnresolved);
                false
            }
        };

        let now = vc::now_nanos();
        let mut time_ok = true;
        if let Some(expiration) = &vc.expiration_date {
            match vc::parse_rfc3339_nanos(expiration) {
                Ok(expires) if expires > now => {}
                Ok(_) => {
                    record_reason(&mut reason, VerificationReason::Expired);
                    time_ok = false;
                }
                Err(_) => {
                    record_reason(&mut reason, VerificationReason::ExpirationDateInvalid);
                    time_ok = false;
                }
            }
        }
        match vc::parse_rfc3339_nanos(&vc.issuance_date) {
            Ok(issued) if issued <= now => {}
            Ok(_) => {
                record_reason(&mut reason, VerificationReason::NotYetValid);
                time_ok = false;
            }
            Err(_) => {
                record_reason(&mut reason, VerificationReason::IssuanceDateInvalid);
                time_ok = false;
            }
        }

        let issuer_registered = issuer_resolved;
        Ok(VcVerificationResult {
            verified: issuer_resolved && signature_ok && time_ok && host_profile_ok,
            issuer_resolved,
            issuer_registered,
            reason,
        })
    }

    /// 验证选择性披露 VP（holder 签名 + challenge + VC + Disclosure 哈希）。
    ///
    /// 锚定查询不在此处执行（R1：由 chain-sdk 负责）。
    pub async fn verify_vp(
        &self,
        vp: &VerifiablePresentation,
        expected_challenge: &str,
    ) -> Result<VpVerificationResult, DidSdkError> {
        validate_field("expected_challenge", expected_challenge)?;
        validate_field("challenge", &vp.challenge)?;
        validate_field("domain", &vp.domain)?;
        if vp.verifiable_credential.len() > MAX_VP_CREDENTIALS {
            return Err(DidSdkError::InvalidArgument(format!(
                "VP contains too many credentials (max {MAX_VP_CREDENTIALS})"
            )));
        }
        if vp
            .disclosures
            .as_ref()
            .is_some_and(|disclosures| disclosures.len() > MAX_VP_DISCLOSURES)
        {
            return Err(DidSdkError::InvalidArgument(format!(
                "VP contains too many disclosures (max {MAX_VP_DISCLOSURES})"
            )));
        }
        if serde_json::to_vec(vp)
            .map_err(|error| DidSdkError::InvalidArgument(format!("serialize VP: {error}")))?
            .len()
            > MAX_VP_SERIALIZED_BYTES
        {
            return Err(DidSdkError::InvalidArgument(format!(
                "VP exceeds the maximum serialized size ({MAX_VP_SERIALIZED_BYTES} bytes)"
            )));
        }
        let mut documents = HashMap::new();
        let mut reason = None;
        let challenge_ok = vp.challenge == expected_challenge;
        if !challenge_ok {
            record_reason(&mut reason, VerificationReason::ChallengeMismatch);
        }

        let document = self
            .resolve_did_document_cached(&vp.holder, &mut documents)
            .await;
        let holder_resolved = document.is_ok();
        let holder_ok = match document {
            Ok(document) => match &vp.proof {
                Some(proof) if proof.type_ == "Ed25519Signature2020" => {
                    match did::selected_public_key(
                        &document,
                        &proof.verification_method,
                        "authentication",
                    ) {
                        Ok(key) => match crate::keyvault_core::crypto::base58::decode(&proof.jws) {
                            Ok(signature) => {
                                let vc_hashes = vp
                                    .verifiable_credential
                                    .iter()
                                    .map(vc::vc_hash)
                                    .collect::<Result<Vec<_>, _>>()?;
                                let signing_input = match &vp.disclosures {
                                    Some(disclosures) => {
                                        let body_hash = sd::disclosures_hash(disclosures)?;
                                        crate::keyvault_core::signing_input::vp_sd_v1(
                                            &vp.holder,
                                            &vp.challenge,
                                            &vp.domain,
                                            &body_hash,
                                            &vc_hashes,
                                        )
                                    }
                                    None => crate::keyvault_core::signing_input::vp_v1(
                                        &vp.holder,
                                        &vp.challenge,
                                        &vp.domain,
                                        &vc_hashes,
                                    ),
                                };
                                let valid = crate::keyvault_core::crypto::ed25519::verify(
                                    &key,
                                    &signing_input,
                                    &signature,
                                );
                                if !valid {
                                    record_reason(&mut reason, VerificationReason::ProofInvalid);
                                }
                                valid
                            }
                            Err(_) => {
                                record_reason(
                                    &mut reason,
                                    VerificationReason::ProofEncodingInvalid,
                                );
                                false
                            }
                        },
                        Err(_) => {
                            record_reason(
                                &mut reason,
                                VerificationReason::VerificationMethodInvalid,
                            );
                            false
                        }
                    }
                }
                Some(_) => {
                    record_reason(&mut reason, VerificationReason::ProofTypeUnsupported);
                    false
                }
                None => {
                    record_reason(&mut reason, VerificationReason::ProofMissing);
                    false
                }
            },
            Err(_) => {
                record_reason(&mut reason, VerificationReason::HolderUnresolved);
                false
            }
        };

        let mut credentials = Vec::with_capacity(vp.verifiable_credential.len());
        for credential in &vp.verifiable_credential {
            let result = self
                .verify_vc_with_cache(credential, &mut documents)
                .await?;
            if !result.verified {
                record_reason(&mut reason, VerificationReason::CredentialInvalid);
            }
            credentials.push(result);
        }

        let (credential_disclosures, disclosure_count) = match &vp.disclosures {
            Some(disclosures) => (
                sd::group_disclosures(&vp.verifiable_credential, disclosures)?,
                disclosures.len(),
            ),
            None => (vec![Vec::new(); vp.verifiable_credential.len()], 0),
        };

        let credentials_ok = credentials.iter().all(|result| result.verified);
        let verified = challenge_ok && holder_ok && credentials_ok;
        Ok(VpVerificationResult {
            verified,
            holder_resolved,
            credentials,
            credential_disclosures,
            disclosure_count,
            reason,
        })
    }
}

impl DidSdk {
    fn register_local_did(&self, did: &str, key_id: &KeyId, label: Option<String>) -> LocalDid {
        let local = LocalDid {
            did: did.to_string(),
            key_id: key_id.clone(),
            label,
        };
        self.local_keys
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(did.to_string(), local.clone());
        let method = if did.starts_with("did:key:") {
            DidMethod::Key
        } else {
            DidMethod::Peer
        };
        self.local_dids
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .entry(did.to_string())
            .or_insert_with(|| DidRecord::new(did.to_string(), method));
        local
    }

    fn local_did(&self, did: &str) -> Result<LocalDid, DidSdkError> {
        self.local_keys
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(did)
            .cloned()
            .ok_or_else(|| DidSdkError::KeyNotFound(did.to_string()))
    }

    /// List local DIDs/key handles in stable DID order.
    pub fn list_local_dids(&self) -> Vec<LocalDid> {
        let mut dids: Vec<LocalDid> = self
            .local_keys
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .values()
            .cloned()
            .collect();
        dids.sort_by(|left, right| left.did.cmp(&right.did));
        dids
    }

    /// Generate did:key, returning the full local DID handle.
    pub async fn generate_did_key_with_label(
        &self,
        label: Option<&str>,
    ) -> Result<LocalDid, DidSdkError> {
        let key_id = self.new_client_key().await?;
        let did = match self.did_for_key(&key_id).await {
            Ok(did) => did,
            Err(error) => {
                if let Some(vault) = &self.vault {
                    let _ = vault.delete(&key_id).await;
                }
                return Err(error);
            }
        };
        let local = self.register_local_did(&did, &key_id, label.map(str::to_owned));
        self.set_active(&key_id, &did);
        Ok(local)
    }

    /// Generate did:key.
    pub async fn generate_did_key(&self) -> Result<String, DidSdkError> {
        self.generate_did_key_with_label(None)
            .await
            .map(|local| local.did)
    }

    /// Attach an existing KeyVault key to a local DID handle.
    pub async fn attach_did_key(
        &self,
        did: &str,
        key_id: KeyId,
        label: Option<String>,
    ) -> Result<LocalDid, DidSdkError> {
        if key_id.namespace() != Some(KeyNamespace::ClientDid) {
            return Err(DidSdkError::InvalidArgument(format!(
                "key {} is not in the client-did namespace",
                key_id.0
            )));
        }
        let vault = self
            .vault
            .as_ref()
            .ok_or_else(|| DidSdkError::Unsupported("no KeyVault".into()))?;
        let vault_key = vault.public_key(&key_id).await.map_err(map_vault_err)?;
        let vault_key = match vault_key {
            crate::keyvault_core::PublicKey::Ed25519(bytes) => bytes,
            crate::keyvault_core::PublicKey::Sr25519(_) => {
                return Err(DidSdkError::UnsupportedDidMethod(
                    "sr25519 cannot back a local did:key".into(),
                ));
            }
            crate::keyvault_core::PublicKey::X25519(_) => {
                return Err(DidSdkError::UnsupportedDidMethod(
                    "X25519 cannot back a local did:key".into(),
                ));
            }
        };
        let docs = self
            .docs
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let did_key = did::public_key_from_did_with_docs(did, &docs)?;
        if did_key != vault_key {
            return Err(DidSdkError::InvalidArgument(format!(
                "DID {did} does not match the public key for {}",
                key_id.0
            )));
        }
        if let Some(existing) = self
            .local_keys
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(did)
        {
            if existing.key_id != key_id {
                return Err(DidSdkError::InvalidArgument(format!(
                    "DID {did} is already attached to {}",
                    existing.key_id.0
                )));
            }
        }
        Ok(self.register_local_did(did, &key_id, label))
    }

    /// Make an attached/generated local DID active for the active-DID convenience API.
    pub fn set_active_did(&self, did: &str) -> Result<(), DidSdkError> {
        let local = self.local_did(did)?;
        self.set_active(&local.key_id, did);
        Ok(())
    }

    /// 生成 did:peer。
    pub async fn generate_did_peer(&self, numalgo: PeerNumalgo) -> Result<String, DidSdkError> {
        let key_id = self.new_client_key().await?;
        let public_key = match self
            .vault
            .as_ref()
            .ok_or_else(|| DidSdkError::Unsupported("no KeyVault".into()))?
            .public_key(&key_id)
            .await
        {
            Ok(public_key) => public_key,
            Err(error) => {
                if let Some(vault) = &self.vault {
                    let _ = vault.delete(&key_id).await;
                }
                return Err(map_vault_err(error));
            }
        };
        let public_key = match public_key {
            crate::keyvault_core::PublicKey::Ed25519(bytes) => bytes,
            crate::keyvault_core::PublicKey::Sr25519(_) => {
                if let Some(vault) = &self.vault {
                    let _ = vault.delete(&key_id).await;
                }
                return Err(DidSdkError::UnsupportedDidMethod(
                    "sr25519 cannot be used for did:peer".into(),
                ));
            }
            crate::keyvault_core::PublicKey::X25519(_) => {
                if let Some(vault) = &self.vault {
                    let _ = vault.delete(&key_id).await;
                }
                return Err(DidSdkError::UnsupportedDidMethod(
                    "X25519 cannot be used for did:peer".into(),
                ));
            }
        };
        let (did, document) = did::encode_peer_did(&public_key, numalgo);
        self.docs
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(did.clone(), document.clone());
        if let Err(error) = self.persist_did_document(&document).await {
            self.docs
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .remove(&did);
            if let Some(vault) = &self.vault {
                let _ = vault.delete(&key_id).await;
            }
            return Err(error);
        }
        self.register_local_did(&did, &key_id, None);
        self.set_active(&key_id, &did);
        Ok(did)
    }

    async fn new_client_key(&self) -> Result<KeyId, DidSdkError> {
        let vault = self
            .vault
            .as_ref()
            .ok_or_else(|| DidSdkError::Unsupported("no KeyVault".into()))?;
        vault
            .generate(KeyNamespace::ClientDid, KeyAlgorithm::Ed25519)
            .await
            .map_err(map_vault_err)
    }

    async fn did_for_key(&self, key_id: &KeyId) -> Result<String, DidSdkError> {
        let vault = self
            .vault
            .as_ref()
            .ok_or_else(|| DidSdkError::Unsupported("no KeyVault".into()))?;
        match vault.public_key(key_id).await.map_err(map_vault_err)? {
            crate::keyvault_core::PublicKey::Ed25519(bytes) => {
                Ok(crate::keyvault_core::crypto::encode_did_key(&bytes))
            }
            crate::keyvault_core::PublicKey::Sr25519(_) => Err(DidSdkError::UnsupportedDidMethod(
                "sr25519 cannot back a local DID".into(),
            )),
            crate::keyvault_core::PublicKey::X25519(_) => Err(DidSdkError::UnsupportedDidMethod(
                "X25519 cannot back a local DID".into(),
            )),
        }
    }

    /// 用 active key 签名。
    pub async fn sign_with_did_key(
        &self,
        message: &[u8],
        ctx: SigningContext,
    ) -> Result<Signature, DidSdkError> {
        let active = self.active_identity()?;
        self.sign_with_key_id(&active.did, &active.key_id, message, ctx)
            .await
    }

    /// 用指定本地 DID 的 key 签名；不改变 active DID。
    pub async fn sign_with_did(
        &self,
        did: &str,
        message: &[u8],
        ctx: SigningContext,
    ) -> Result<Signature, DidSdkError> {
        let local = self.local_did(did)?;
        self.sign_with_key_id(did, &local.key_id, message, ctx)
            .await
    }

    async fn sign_with_key_id(
        &self,
        signer_did: &str,
        key_id: &KeyId,
        message: &[u8],
        ctx: SigningContext,
    ) -> Result<Signature, DidSdkError> {
        let digest = hex::encode(crate::keyvault_core::crypto::blake2::blake2b256(message));
        self.core
            .confirm_challenge(&SignatureRequest {
                signer_did,
                purpose: &ctx.purpose,
                payload_summary: &ctx.payload_summary,
                message_digest: &digest,
                message_len: message.len(),
                requestor: ctx.requestor.as_deref(),
            })
            .await?;
        let vault = self
            .vault
            .as_ref()
            .ok_or_else(|| DidSdkError::Unsupported("no KeyVault".into()))?;
        let signature = vault
            .sign_checked(
                key_id,
                message,
                KeyNamespace::ClientDid,
                KeyAlgorithm::Ed25519,
            )
            .await
            .map_err(map_vault_err)?;
        Ok(Signature(signature.0))
    }

    /// Verify a message signature against a built-in did:key/did:peer DID.
    pub async fn verify_with_did(
        &self,
        did: &str,
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, DidSdkError> {
        let docs = self
            .docs
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let key = did::public_key_from_did_with_docs(did, &docs)?;
        Ok(crate::keyvault_core::crypto::ed25519::verify(
            &key, message, signature,
        ))
    }

    /// 解析 did:key。
    pub fn resolve_did_key(&self, did: &str) -> Result<Ed25519PublicKey, DidSdkError> {
        crate::keyvault_core::crypto::decode_did_key_pubkey(did)
            .map(Ed25519PublicKey)
            .map_err(|error| DidSdkError::DidResolutionFailed(error.to_string()))
    }

    /// 解析 did:peer（本地文档缓存）。
    pub fn resolve_did_peer(&self, did: &str) -> Result<DidDocument, DidSdkError> {
        let docs = self
            .docs
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        did::resolve_peer(did, &docs)
    }

    /// 重新注册本地保留的 did:peer:1 文档（例如进程重启后从宿主存储恢复）。
    ///
    /// 注册前会校验文档与 DID 的 generator hash 一致；不满足时返回
    /// [`DidSdkError::DidResolutionFailed`] 或 [`DidSdkError::UnsupportedDidMethod`]。
    pub fn register_did_document(&self, document: DidDocument) -> Result<(), DidSdkError> {
        if !document.id.starts_with("did:peer:1") {
            return Err(DidSdkError::InvalidArgument(
                "only did:peer:1 documents can be registered in the local cache".into(),
            ));
        }
        let mut docs = HashMap::new();
        docs.insert(document.id.clone(), document.clone());
        did::resolve_peer(&document.id, &docs)?;
        futures::executor::block_on(self.persist_did_document(&document))?;
        self.docs
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(document.id.clone(), document);
        Ok(())
    }

    /// 创建 did:key 记录。
    pub async fn create_did(&self) -> Result<DidRecord, DidSdkError> {
        let did = self.generate_did_key().await?;
        let record = DidRecord::new(did.clone(), DidMethod::Key);
        self.local_dids
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(did, record.clone());
        Ok(record)
    }

    /// 签发 self-asserted VC（本地签名）。
    pub async fn issue_self_asserted_vc(
        &self,
        claims: serde_json::Value,
    ) -> Result<VerifiableCredential, DidSdkError> {
        self.issue_vc_local(claims, &[]).await.map(|(vc, _)| vc)
    }

    /// 签发带选择性披露属性的 VC，返回 VC 与对应 Disclosures。
    pub async fn issue_selective_vc(
        &self,
        claims: serde_json::Value,
        disclosable: &[String],
    ) -> Result<(VerifiableCredential, Vec<Disclosure>), DidSdkError> {
        self.issue_vc_local(claims, disclosable).await
    }

    /// Issue a service/host-profile W3C VC using a host-supplied issuer signer.
    ///
    /// did-sdk owns the credential body, selective disclosure, signing-input
    /// and proof mechanics; the host owns issuer authority and signing key.
    /// When `anchor` is supplied, did-sdk computes the anchor payload hash
    /// (without proof/anchor_id), asks the provider for its side-effect-free
    /// [`AnchorIntent`], confirms `on_vc_issue` with that intent/hash, and only
    /// after approval asks the host to create the anchor. `credential_status`
    /// is carried as the standard W3C field and is never resolved by did-sdk.
    pub(crate) async fn issue_service_vc_inner<F>(
        &self,
        issuer: Arc<dyn CredentialIssuer>,
        request: ServiceCredentialRequest,
        anchor: Option<Arc<dyn CredentialAnchorProvider>>,
        authorized: Option<&crate::issuance_v2::AuthorizedIssuance>,
        finalize: F,
    ) -> Result<
        (
            ServiceIssuedCredential,
            Option<crate::issuance_v2::IssuanceReceipt>,
        ),
        DidSdkError,
    >
    where
        F: FnOnce(&mut VerifiableCredential) -> Result<(), DidSdkError> + Send,
    {
        let issuer_did = issuer.issuer_did().trim();
        validate_did_field("issuer", issuer_did)?;
        validate_field("credential_type", &request.credential_type)?;
        if request.credential_type.trim().is_empty() {
            return Err(DidSdkError::InvalidArgument(
                "credential_type must not be empty".into(),
            ));
        }
        if !request.credential_subject.is_object() {
            return Err(DidSdkError::InvalidArgument(
                "credential_subject must be a JSON object".into(),
            ));
        }
        if let Some(expiration) = &request.expiration_date {
            crate::vc::parse_rfc3339_nanos(expiration)?;
        }

        let mut original_claims = serde_json::json!({
            "type": &request.credential_type,
            "credentialSubject": &request.credential_subject,
            "credentialStatus": &request.credential_status,
            "expirationDate": &request.expiration_date,
        });
        let wrapper = serde_json::json!({
            "type": &request.credential_type,
            "credentialSubject": &request.credential_subject,
        });
        let (wrapper, disclosures) = if request.disclosable.is_empty() {
            (wrapper, Vec::new())
        } else {
            crate::sd::split_selective_claims(wrapper, &request.disclosable)?
        };
        let credential_subject = wrapper
            .get("credentialSubject")
            .cloned()
            .ok_or_else(|| DidSdkError::InvalidArgument("missing credentialSubject".into()))?;

        let mut types = vec!["VerifiableCredential".to_string()];
        if request.credential_type != "VerifiableCredential" {
            types.push(request.credential_type.clone());
        }
        let mut credential = crate::vc::build_vc_with_fields(
            issuer_did,
            types,
            credential_subject,
            request.expiration_date.clone(),
            request.credential_status.clone(),
            None,
            false,
        )?;

        // Issuer-side, versioned VC issuance policy gate. It runs after the
        // structural credential build and before user confirmation, anchor
        // creation, signing-input computation or any signing. Deny/unavailable
        // fails closed; an `Allow { max_valid_until }` caps expirationDate
        // before it is covered by the anchor payload hash and issuer signature.
        let policy_requested_valid_until = request
            .expiration_date
            .as_deref()
            .map(crate::issuance_policy::requested_valid_until_from_rfc3339)
            .transpose()?;
        let policy_profile = request
            .credential_subject
            .get("profile")
            .and_then(serde_json::Value::as_str)
            .unwrap_or(request.credential_type.as_str())
            .to_string();
        let max_valid_until = match authorized {
            Some(authorized) => {
                authorized.ensure_matches_service_request(
                    issuer_did,
                    &request.credential_type,
                    &request.credential_subject,
                    policy_requested_valid_until,
                    &policy_profile,
                )?;
                authorized.max_valid_until()
            }
            None => {
                let policy_context = IssuancePolicyContext::new(
                    issuer_did,
                    policy_profile,
                    &request.credential_type,
                    credential.credential_subject.clone(),
                    policy_requested_valid_until,
                    CredentialKind::Vc,
                    CredentialFormat::W3cVc,
                );
                self.check_issuance_policy(&policy_context)?
            }
        };
        if let Some(max_valid_until) = max_valid_until {
            let effective = crate::issuance_policy::effective_valid_until(
                policy_requested_valid_until,
                Some(max_valid_until),
            );
            if effective != policy_requested_valid_until {
                credential.expiration_date = effective.map(crate::vc::rfc3339_utc);
                original_claims["expirationDate"] = credential
                    .expiration_date
                    .as_ref()
                    .map(|value| serde_json::Value::String(value.clone()))
                    .unwrap_or(serde_json::Value::Null);
            }
        }

        let anchor_context = match anchor.as_ref() {
            Some(provider) => {
                let payload_hash = crate::vc::anchor_payload_hash(&credential)?;
                let intent = provider.anchor_intent();
                Some((intent, payload_hash))
            }
            None => None,
        };

        self.core
            .confirm_vc_issue(&VcIssueRequest {
                issuer: issuer_did,
                credential_types: &credential.types,
                credential_subject: &credential.credential_subject,
                claims: &original_claims,
                disclosures: &disclosures,
                credential_status: credential.credential_status.as_ref(),
                anchor_intent: anchor_context.as_ref().map(|(intent, _)| intent),
                anchor_payload_hash: anchor_context
                    .as_ref()
                    .map(|(_, payload_hash)| payload_hash.as_str()),
            })
            .await?;

        let mut anchor_id = None;
        let mut anchor_payload_hash = None;
        if let (Some(provider), Some((intent, payload_hash))) =
            (anchor.as_ref(), anchor_context.as_ref())
        {
            let id = provider.create_anchor(intent, payload_hash).await?;
            credential.anchor_id = Some(id.clone());
            anchor_id = Some(id);
            anchor_payload_hash = Some(payload_hash.clone());
        }

        let signing_input = match crate::vc::vc_signing_input(&credential) {
            Ok(input) => input,
            Err(error) => {
                if let (Some(provider), Some((intent, _)), Some(anchor_id)) = (
                    anchor.as_ref(),
                    anchor_context.as_ref(),
                    anchor_id.as_deref(),
                ) {
                    return Err(crate::vc::compensate_anchor_failure(
                        provider.as_ref(),
                        intent,
                        anchor_id,
                        error,
                    )
                    .await);
                }
                return Err(error);
            }
        };
        let signature = match issuer.sign_credential(&signing_input).await {
            Ok(signature) if signature.0.len() == 64 => signature,
            Ok(_) => {
                let failed = DidSdkError::SigningFailed(
                    "issuer signer returned a non-Ed25519 signature".into(),
                );
                if let (Some(provider), Some((intent, _)), Some(anchor_id)) = (
                    anchor.as_ref(),
                    anchor_context.as_ref(),
                    anchor_id.as_deref(),
                ) {
                    return Err(crate::vc::compensate_anchor_failure(
                        provider.as_ref(),
                        intent,
                        anchor_id,
                        failed,
                    )
                    .await);
                }
                return Err(failed);
            }
            Err(error) => {
                if let (Some(provider), Some((intent, _)), Some(anchor_id)) = (
                    anchor.as_ref(),
                    anchor_context.as_ref(),
                    anchor_id.as_deref(),
                ) {
                    return Err(crate::vc::compensate_anchor_failure(
                        provider.as_ref(),
                        intent,
                        anchor_id,
                        error,
                    )
                    .await);
                }
                return Err(error);
            }
        };
        credential.proof = Some(crate::vc::proof_for_method(
            issuer_did,
            &issuer.verification_method(),
            crate::vc::now_ts(),
            &signature.0,
        ));

        // Profile-specific post-sign hook. It may only attach/replace the separate
        // top-level `host_proof`; all issuer-signed fields and the anchor-covered payload
        // must remain exactly as approved/anchored. A failure compensates any new anchor.
        let before_finalizer = credential.clone();
        if let Err(error) = finalize(&mut credential) {
            if let (Some(provider), Some((intent, _)), Some(anchor_id)) = (
                anchor.as_ref(),
                anchor_context.as_ref(),
                anchor_id.as_deref(),
            ) {
                return Err(crate::vc::compensate_anchor_failure(
                    provider.as_ref(),
                    intent,
                    anchor_id,
                    error,
                )
                .await);
            }
            return Err(error);
        }
        let mut without_finalizer_host_proof = credential.clone();
        without_finalizer_host_proof.host_proof = before_finalizer.host_proof.clone();
        if without_finalizer_host_proof != before_finalizer {
            let error = DidSdkError::VcVerificationFailed(
                "profile finalizer may only attach or replace host_proof; issuer-signed and anchor fields are immutable"
                    .into(),
            );
            if let (Some(provider), Some((intent, _)), Some(anchor_id)) = (
                anchor.as_ref(),
                anchor_context.as_ref(),
                anchor_id.as_deref(),
            ) {
                return Err(crate::vc::compensate_anchor_failure(
                    provider.as_ref(),
                    intent,
                    anchor_id,
                    error,
                )
                .await);
            }
            return Err(error);
        }

        let issued = ServiceIssuedCredential {
            credential,
            disclosures,
            anchor_id,
            anchor_payload_hash,
        };
        let receipt = match authorized {
            Some(authorized) => Some(authorized.build_receipt(&issued)?),
            None => None,
        };
        Ok((issued, receipt))
    }

    /// Issue a service/host-profile W3C VC using a host-supplied issuer signer.
    ///
    /// This is the pre-v2 entry point and preserves its optional-policy
    /// behavior. New code that needs an explicit issuance reason, mandatory
    /// versioned policy, and an audit receipt uses
    /// [`DidSdk::issue_fresh_service_vc_v2`] or
    /// [`DidSdk::issue_authorized_v2`].
    pub async fn issue_service_vc(
        &self,
        issuer: Arc<dyn CredentialIssuer>,
        request: ServiceCredentialRequest,
        anchor: Option<Arc<dyn CredentialAnchorProvider>>,
    ) -> Result<ServiceIssuedCredential, DidSdkError> {
        let (issued, _) = self
            .issue_service_vc_inner(issuer, request, anchor, None, |_| Ok(()))
            .await?;
        Ok(issued)
    }

    /// 签发发行授权签名（`IssuedVc-v1`）。
    ///
    /// `timestamp` **当前不参与** `IssuedVc-v1`，它不是防重放字段；
    /// 需要时间绑定的委托授权请使用
    /// [`DidSdk::sign_delegation_authorization`].
    /// 如需为 VC 签发授权增加时间绑定，应新增 `IssuedVc-v2`，不得修改本格式。
    pub async fn sign_issue_authorization(
        &self,
        subject_did: &str,
        vc_type: &str,
        vc_hash: &str,
        _timestamp: u64,
    ) -> Result<IssueAuthorizationSignature, DidSdkError> {
        validate_did_field("subject_did", subject_did)?;
        validate_field("vc_type", vc_type)?;
        validate_hex_hash_field("vc_hash", vc_hash)?;
        let active = self.active_identity()?;
        let fields = vec![vc_type.to_string()];
        let values = serde_json::json!({
            "signer_did": active.did,
            "subject_did": subject_did,
            "vc_type": vc_type,
            "vc_hash": vc_hash,
        });
        self.core
            .confirm_authorization(&AuthorizationRequest {
                fields: &fields,
                purpose: "issue-vc",
                requestor: subject_did,
                values: &values,
            })
            .await?;
        let vault = self
            .vault
            .as_ref()
            .ok_or_else(|| DidSdkError::Unsupported("no KeyVault".into()))?;
        let signing_input = crate::keyvault_core::signing_input::issued_vc_v1(
            &active.did,
            subject_did,
            vc_type,
            vc_hash,
        );
        let signature = vault
            .sign_checked(
                &active.key_id,
                &signing_input,
                KeyNamespace::ClientDid,
                KeyAlgorithm::Ed25519,
            )
            .await
            .map_err(map_vault_err)?;
        Ok(IssueAuthorizationSignature(signature.0))
    }

    /// 用户 A 对“授权链主代提交锚定”签名（`DelegationAuthorization-v1`）。
    ///
    /// - `vc_hash` 必须由调用方用 [`crate::anchor_payload_hash`] 计算；
    /// - `delegate_did` / `delegate_operator` 是链主的 `did:web` / SS58；
    /// - `timestamp` 参与签名，调用方负责选取当前 Unix 秒；
    /// - 使用当前 active did:key 的 `ClientDid`/Ed25519 密钥；
    /// - 返回自包含的 [`DelegationAuthorization`]（含 `signer_did` 与 `signature`）。
    ///
    /// 参数校验失败返回 [`DidSdkError::InvalidArgument`]；当前 active DID 不是
    /// `did:key`（例如 `did:peer`）返回
    /// [`DidSdkError::Unsupported`]（POC 限制：委托授权只支持 `did:key`）。
    /// 用户拒绝确认时 `UserRejected` 1:1 透传。
    ///
    /// 签名输入只覆盖：
    ///
    /// ```text
    /// DelegationAuthorization-v1
    /// {vc_hash}
    /// {delegate_did}
    /// {delegate_operator}
    /// {timestamp}
    /// ```
    ///
    /// 由 `crate::keyvault_core::signing_input::delegation_authorization_v1` 生成，
    /// 不覆盖 JSON 外壳。
    pub async fn sign_delegation_authorization(
        &self,
        vc_hash: &str,
        delegate_did: &str,
        delegate_operator: &str,
        timestamp: u64,
    ) -> Result<DelegationAuthorization, DidSdkError> {
        validate_blake2b_hash_field("vc_hash", vc_hash)?;
        validate_did_field("delegate_did", delegate_did)?;
        validate_field("delegate_operator", delegate_operator)?;
        crate::keyvault_core::crypto::ss58_to_account_id(delegate_operator).map_err(|error| {
            DidSdkError::InvalidArgument(format!(
                "delegate_operator must be a valid SS58 address: {error}"
            ))
        })?;
        if timestamp == 0 {
            return Err(DidSdkError::InvalidArgument("timestamp must be > 0".into()));
        }

        let active = self.active_identity()?;
        if !active.did.starts_with("did:key:") {
            return Err(DidSdkError::Unsupported(
                "delegation authorization requires did:key".into(),
            ));
        }

        let fields = vec!["DelegationAuthorization".to_string()];
        let values = serde_json::json!({
            "version": DelegationAuthorization::VERSION,
            "signer_did": active.did,
            "vc_hash": vc_hash,
            "delegate_did": delegate_did,
            "delegate_operator": delegate_operator,
            "timestamp": timestamp,
        });
        self.core
            .confirm_authorization(&AuthorizationRequest {
                fields: &fields,
                purpose: "delegation",
                requestor: delegate_did,
                values: &values,
            })
            .await?;

        let vault = self
            .vault
            .as_ref()
            .ok_or_else(|| DidSdkError::Unsupported("no KeyVault".into()))?;
        let signing_input = crate::keyvault_core::signing_input::delegation_authorization_v1(
            vc_hash,
            delegate_did,
            delegate_operator,
            timestamp,
        );
        let signature = vault
            .sign_checked(
                &active.key_id,
                &signing_input,
                KeyNamespace::ClientDid,
                KeyAlgorithm::Ed25519,
            )
            .await
            .map_err(map_vault_err)?;
        Ok(DelegationAuthorization {
            version: DelegationAuthorization::VERSION,
            vc_hash: vc_hash.to_string(),
            delegate_did: delegate_did.to_string(),
            delegate_operator: delegate_operator.to_string(),
            timestamp,
            signer_did: active.did,
            signature: signature.0,
        })
    }
}
