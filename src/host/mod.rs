//! Host execution identity: hardware fingerprint, HostRoot/HostID, HostDID and HostRuntime.

pub mod context;
pub mod currentness;
pub mod fingerprint;
pub mod identity;
pub mod identity_anchor;
pub mod key_binding;
pub mod principal_binding;
pub mod proof;
pub mod reference;
pub mod runtime;
pub mod trust_roots;

pub use context::HostContext;
pub use currentness::{
    AttestedHostIdentityStatus, FileHostGenerationPinStore, HOST_IDENTITY_STATUS_PROFILE,
    HostCurrentnessError, HostGenerationPinStore, HostIdentityStatus, HostIdentityStatusKind,
    HostIdentityStatusProof, MemoryHostGenerationPinStore, verify_current_active_host_identity,
    verify_current_host_execution, verify_host_execution_against_status,
    verify_host_identity_status_proof,
};
pub use fingerprint::{
    CONTAINER_HOST_HARDWARE_FILE, CONTAINER_INSTANCE_HARDWARE_PROVIDER, DARWIN_IOKIT_PROVIDER,
    DARWIN_SYSTEM_VOLUME_PROVIDER, HostFingerprint, HostFingerprintProvider,
    LINUX_DEVICETREE_PROVIDER, LINUX_DMI_PROVIDER, LINUX_ROOT_FS_PROVIDER, WINDOWS_SMBIOS_PROVIDER,
    WINDOWS_SYSTEM_VOLUME_PROVIDER,
};
pub use identity::{
    HOST_ROOT_SCHEME, HOST_SEED_LEN, HostDidSeed, HostSeed, derive_host_did_seed, derive_host_id,
    derive_host_root_hash, generate_host_seed, generate_key_nonce, host_did_from_seed,
    host_fingerprint_hash, validate_host_id_shape,
};
pub use identity_anchor::{
    HOST_IDENTITY_ANCHOR_PROFILE, HOST_IDENTITY_ANCHOR_PURPOSE, HostIdentityAnchor,
    HostIdentityAnchorClaim, HostIdentityAnchorError,
};
pub use key_binding::{HOST_KEY_BINDING_PROFILE, HostKeyBinding, verify_chain};
pub use principal_binding::{
    HOST_BINDING_ACCEPT_PURPOSE, HOST_BINDING_AUTHORITY_DID_KEY_SCHEME, HOST_BINDING_ISSUE_PURPOSE,
    HOST_PRINCIPAL_BINDING_PROFILE, HostBindingAuthorityProof, HostBindingAuthoritySigner,
    HostBindingAuthorityVerifier, HostBindingClaims, HostBindingError, HostBindingState,
    PrincipalHostBinding, accept_principal_host_binding, issue_principal_host_binding,
};
pub use proof::{HOST_EXECUTION_PROOF_PROFILE, HostExecutionProof};
pub use reference::HostRef;
pub use runtime::{
    HOST_STATE_DOCUMENT_ID, HOST_STATE_DOCUMENT_KIND, HostChildSession, HostRuntime,
    HostStateIdentity, host_current_identity, host_initialized, host_trust_roots,
};
pub use trust_roots::{
    HOST_TRUST_ROOTS_DOCUMENT_ID, HOST_TRUST_ROOTS_DOCUMENT_KIND, HOST_TRUST_ROOTS_SCHEMA,
    TrustRootSource,
};
