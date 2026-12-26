//! Process-level Host context passed to SDK libraries and product adapters.
//!
//! A [`HostContext`] can only be obtained from a live [`HostRuntime`]. Libraries that receive a
//! context can sign Host proofs and read the current Host reference, but cannot create a Host or
//! replace its HostKey/HostID through this handle. Host main processes create/open the runtime; child
//! processes construct it from a parent-issued child session.

use std::path::Path;

use crate::DidSdkError;
use crate::anchor_verifier::AnchorProofRoots;

use super::key_binding::HostKeyBinding;
use super::proof::HostExecutionProof;
use super::reference::HostRef;
use super::runtime::HostRuntime;

/// Process-level Host signing and identity context.
#[derive(Clone)]
pub struct HostContext {
    runtime: HostRuntime,
}

impl std::fmt::Debug for HostContext {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HostContext")
            .field("host_id", &self.host_id())
            .field("host_home", &self.host_home())
            .field("is_main", &self.is_main())
            .finish_non_exhaustive()
    }
}

impl HostContext {
    pub(crate) fn from_runtime(runtime: HostRuntime) -> Self {
        Self { runtime }
    }

    /// Stable Host identifier.
    #[must_use]
    pub fn host_id(&self) -> &str {
        self.runtime.host_id()
    }

    /// Canonical Host home bound to this context.
    #[must_use]
    pub fn host_home(&self) -> &Path {
        self.runtime.host_home()
    }

    /// Whether this context belongs to the Host main process.
    #[must_use]
    pub fn is_main(&self) -> bool {
        self.runtime.is_main()
    }

    /// Current HostKeyBinding.
    #[must_use]
    pub fn current_host_key_binding(&self) -> HostKeyBinding {
        self.runtime.current_host_key_binding()
    }

    /// Current Host reference derived from the current HostKeyBinding.
    #[must_use]
    pub fn host_ref(&self) -> HostRef {
        HostRef::from_binding(&self.runtime.current_host_key_binding())
    }

    /// Build and self-sign the current HostKeyAgreement public-key binding.
    ///
    /// The X25519 child key is derived by HKDF-SHA-256 from the HostKey seed with the frozen
    /// `did-ddk/address-key-agreement/v1` domain; the binding commits to the current HostRef.
    pub fn host_key_agreement_binding(
        &self,
    ) -> Result<crate::host::key_agreement::HostKeyAgreementBinding, DidSdkError> {
        self.runtime.host_key_agreement_binding()
    }

    /// Open a HostLicense delivery envelope addressed to this Host's current HostRef.
    pub fn open_host_license_delivery(
        &self,
        envelope: &crate::host::key_agreement::HostLicenseDeliveryEnvelope,
    ) -> Result<Vec<u8>, DidSdkError> {
        self.runtime.open_host_license_delivery(envelope)
    }

    /// Read the verified Host trust roots from the Host scope store.
    ///
    /// Only a context created from a Host main runtime has store access; a child context
    /// returns an error and must receive roots from its Host main.
    pub async fn trust_roots(&self) -> Result<AnchorProofRoots, DidSdkError> {
        self.runtime.trust_roots().await
    }

    /// Sign arbitrary bytes with the current HostID key.
    pub fn sign_current(&self, payload: &[u8]) -> Result<Vec<u8>, DidSdkError> {
        self.runtime.sign_current(payload)
    }

    /// Create a Host execution proof for a purpose and exact payload.
    pub fn sign_execution(
        &self,
        purpose: &str,
        payload: &[u8],
    ) -> Result<HostExecutionProof, DidSdkError> {
        self.runtime.sign_execution(purpose, payload)
    }
}
