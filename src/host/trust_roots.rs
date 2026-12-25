//! The single `host-trust-roots` document of a Host scope.
//!
//! A Host scope has exactly one chain-owner trust domain: one set of AnchorProof trust-root
//! signer `did:key` DIDs (any-of). The set is persisted as the `host-trust-roots/current`
//! document, encrypted by the Host scope store, and signed by a HostDID from this Host's
//! HostKeyBinding chain. Rotation does not re-sign the document: an older signature stays valid
//! through the matching HostKeyBinding in HostState. Only [`replace_trust_roots`] changes the
//! set after first provisioning.
//!
//! [`replace_trust_roots`]: super::HostRuntime::replace_trust_roots

use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::DidSdkError;
use crate::anchor_verifier::AnchorProofRoots;
use crate::crypto::ed25519;
use crate::keyvault_core::crypto::decode_did_key_pubkey;
use crate::keyvault_core::signing_input::host_trust_roots_v1;
use crate::store::{DocumentKey, DocumentStore};

use super::identity::HostDidSeed;
use super::key_binding::HostKeyBinding;

/// Document kind of the Host trust-roots document.
pub const HOST_TRUST_ROOTS_DOCUMENT_KIND: &str = "host-trust-roots";
/// Fixed document id of the Host trust-roots document.
pub const HOST_TRUST_ROOTS_DOCUMENT_ID: &str = "current";
/// Schema of the Host trust-roots document payload.
pub const HOST_TRUST_ROOTS_SCHEMA: &str = "did-ddk/host-trust-roots/v1";

/// First-provisioning source for a Host trust-roots document.
///
/// After the first successful write the source is never consulted again: reopening a Host reads
/// only the store document. A source that is explicitly `File` never falls back to `Compiled`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustRootSource {
    /// A JSON array of Ed25519 `did:key` signer DIDs in this dedicated external file.
    ///
    /// Any read, parse, root-validation, empty-list or write failure fails initialization.
    File(PathBuf),
    /// The compile-time trust-root bundle. Used only when no `File` source is specified.
    Compiled,
}

impl TrustRootSource {
    /// Read and validate the root set that would be used for first provisioning.
    pub async fn load(&self) -> Result<AnchorProofRoots, DidSdkError> {
        match self {
            Self::File(path) => load_roots_file(path).await,
            Self::Compiled => {
                let roots = AnchorProofRoots::from_dids(compiled_root_dids()).map_err(|error| {
                    DidSdkError::HostTrustRootsInvalid(format!(
                        "invalid compiled trust-root bundle: {error}"
                    ))
                })?;
                require_roots(roots, "compiled trust-root bundle")
            }
        }
    }
}

/// Chain-owner AnchorProof roots compiled into release builds.
///
/// RELEASE ENGINEERING: populate this list before a production release. An empty list fails
/// initialization closed. These roots are only the first-provisioning input for the Host's
/// signed `host-trust-roots` document; after provisioning, the document is the only source.
const CHAIN_OWNER_PRODUCTION_ROOT_DIDS: &[&str] = &[];

/// Public chain-owner fixture root, compiled only for tests or the explicit development feature.
#[cfg(any(test, feature = "development-chain-owner-roots"))]
const CHAIN_OWNER_DEVELOPMENT_ROOT_DID: &str =
    "did:key:z6MktULudTtAsAhRegYPiZ6631RV3viv12qd4GQF8z1xB22S";

#[cfg(any(test, feature = "development-chain-owner-roots"))]
fn compiled_root_dids() -> Vec<&'static str> {
    let mut root_dids = CHAIN_OWNER_PRODUCTION_ROOT_DIDS.to_vec();
    root_dids.push(CHAIN_OWNER_DEVELOPMENT_ROOT_DID);
    root_dids
}

#[cfg(not(any(test, feature = "development-chain-owner-roots")))]
fn compiled_root_dids() -> Vec<&'static str> {
    CHAIN_OWNER_PRODUCTION_ROOT_DIDS.to_vec()
}

async fn load_roots_file(path: &Path) -> Result<AnchorProofRoots, DidSdkError> {
    let bytes = tokio::fs::read(path).await.map_err(|error| {
        DidSdkError::HostTrustRootsInvalid(format!(
            "read trust-roots file {}: {error}",
            path.display()
        ))
    })?;
    let roots: AnchorProofRoots = serde_json::from_slice(&bytes).map_err(|error| {
        DidSdkError::HostTrustRootsInvalid(format!(
            "parse trust-roots file {}: {error}",
            path.display()
        ))
    })?;
    require_roots(roots, &format!("trust-roots file {}", path.display()))
}

fn require_roots(roots: AnchorProofRoots, source: &str) -> Result<AnchorProofRoots, DidSdkError> {
    if roots.is_empty() {
        return Err(DidSdkError::HostTrustRootsInvalid(format!(
            "{source} contains no AnchorProof trust roots"
        )));
    }
    Ok(roots)
}

pub(crate) fn host_trust_roots_key() -> DocumentKey {
    DocumentKey::new(HOST_TRUST_ROOTS_DOCUMENT_KIND, HOST_TRUST_ROOTS_DOCUMENT_ID)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HostTrustRootsDocument {
    schema: String,
    host_id: String,
    host_did: String,
    generation: u64,
    root_dids: Vec<String>,
    signature: Vec<u8>,
}

impl HostTrustRootsDocument {
    fn sign(
        host_id: &str,
        binding: &HostKeyBinding,
        seed: &HostDidSeed,
        roots: &AnchorProofRoots,
    ) -> Result<Self, DidSdkError> {
        if roots.is_empty() {
            return Err(DidSdkError::HostTrustRootsInvalid(
                "Host trust roots must not be empty".into(),
            ));
        }
        let root_dids: Vec<String> = roots.iter().map(str::to_owned).collect();
        let signing_input =
            host_trust_roots_v1(host_id, &binding.host_did, binding.generation, &root_dids);
        Ok(Self {
            schema: HOST_TRUST_ROOTS_SCHEMA.into(),
            host_id: host_id.into(),
            host_did: binding.host_did.clone(),
            generation: binding.generation,
            root_dids,
            signature: ed25519::sign_with_seed(seed, &signing_input),
        })
    }

    fn signing_input(&self, roots: &AnchorProofRoots) -> Vec<u8> {
        let root_dids: Vec<String> = roots.iter().map(str::to_owned).collect();
        host_trust_roots_v1(&self.host_id, &self.host_did, self.generation, &root_dids)
    }

    fn verify(
        &self,
        host_id: &str,
        chain: &[HostKeyBinding],
    ) -> Result<AnchorProofRoots, DidSdkError> {
        if self.schema != HOST_TRUST_ROOTS_SCHEMA {
            return Err(DidSdkError::HostTrustRootsInvalid(format!(
                "unsupported Host trust-roots schema: {}",
                self.schema
            )));
        }
        if self.host_id != host_id {
            return Err(DidSdkError::HostTrustRootsInvalid(
                "Host trust-roots host_id does not match HostState".into(),
            ));
        }
        let binding = chain
            .iter()
            .find(|binding| {
                binding.host_id == self.host_id
                    && binding.host_did == self.host_did
                    && binding.generation == self.generation
            })
            .ok_or_else(|| {
                DidSdkError::HostTrustRootsInvalid(
                    "Host trust-roots signer is not a HostKeyBinding in the HostState chain".into(),
                )
            })?;
        if binding.host_id != host_id {
            return Err(DidSdkError::HostTrustRootsInvalid(
                "Host trust-roots signer belongs to another HostID".into(),
            ));
        }
        let roots = AnchorProofRoots::from_dids(&self.root_dids).map_err(|error| {
            DidSdkError::HostTrustRootsInvalid(format!(
                "Host trust-roots document has an invalid root: {error}"
            ))
        })?;
        let roots = require_roots(roots, "Host trust-roots document")?;
        let public = decode_did_key_pubkey(&self.host_did).map_err(|error| {
            DidSdkError::HostTrustRootsInvalid(format!(
                "Host trust-roots signer is not a valid did:key: {error}"
            ))
        })?;
        if self.signature.len() != 64
            || !ed25519::verify(&public, &self.signing_input(&roots), &self.signature)
        {
            return Err(DidSdkError::HostTrustRootsInvalid(
                "Host trust-roots document signature mismatch".into(),
            ));
        }
        Ok(roots)
    }
}

/// Sign and persist the complete trust-root set as one store document.
pub(crate) async fn persist(
    documents: &Arc<dyn DocumentStore>,
    host_id: &str,
    binding: &HostKeyBinding,
    seed: &HostDidSeed,
    roots: &AnchorProofRoots,
) -> Result<(), DidSdkError> {
    let document = HostTrustRootsDocument::sign(host_id, binding, seed, roots)?;
    let bytes = serde_json::to_vec(&document).map_err(|error| {
        DidSdkError::HostTrustRootsInvalid(format!("serialize Host trust-roots document: {error}"))
    })?;
    documents
        .put(&host_trust_roots_key(), &bytes)
        .await
        .map_err(|error| {
            DidSdkError::HostTrustRootsInvalid(format!("write Host trust-roots document: {error}"))
        })
}

/// Read and verify the Host trust-roots document against the HostState HostKeyBinding chain.
pub(crate) async fn load_verified(
    documents: &Arc<dyn DocumentStore>,
    host_id: &str,
    chain: &[HostKeyBinding],
) -> Result<AnchorProofRoots, DidSdkError> {
    let key = host_trust_roots_key();
    let stored = documents.read(&key).await.map_err(|error| {
        DidSdkError::HostTrustRootsInvalid(format!("read Host trust-roots document: {error}"))
    })?;
    let stored = stored.ok_or_else(|| {
        DidSdkError::HostTrustRootsInvalid(
            "Host trust-roots document is missing; Host initialization requires explicit provisioning"
                .into(),
        )
    })?;
    if stored.key != key {
        return Err(DidSdkError::HostTrustRootsInvalid(
            "Host trust-roots document key does not match its address".into(),
        ));
    }
    let document: HostTrustRootsDocument =
        serde_json::from_slice(&stored.payload).map_err(|error| {
            DidSdkError::HostTrustRootsInvalid(format!("parse Host trust-roots document: {error}"))
        })?;
    document.verify(host_id, chain)
}
