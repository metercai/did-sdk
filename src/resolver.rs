//! Host-supplied DID resolution extension.

use async_trait::async_trait;

use crate::{DidDocument, DidSdkError};

/// Resolver for DID methods not built into did-sdk (`did:key`/`did:peer`).
///
/// Hosts/chain-sdk inject it through the final `build_did_sdk_with_vault_and_resolver`
/// constructor. The base SDK must not implement `did:web` itself.
#[async_trait]
pub trait DidResolver: Send + Sync {
    /// Resolve a non-native DID. `Ok(None)` means the resolver does not handle this DID.
    async fn resolve_did(&self, did: &str) -> Result<Option<DidDocument>, DidSdkError>;
}
