//! Minimal user-side crypto facade for hosts that should not depend on `keyvault-core` directly.

pub use crate::keyvault_core::crypto::blake2::blake2b256;
pub use crate::keyvault_core::crypto::{decode_did_key_pubkey, encode_did_key};

/// Ed25519 primitives used by user-side signing code.
pub mod ed25519 {
    use crate::keyvault_core::crypto::ed25519_dalek::SigningKey;

    pub use crate::keyvault_core::crypto::ed25519::{sign_with_seed, verify};

    /// Derive the 32-byte Ed25519 public key for a seed.
    #[must_use]
    pub fn public_key_from_seed(seed: &[u8; 32]) -> [u8; 32] {
        SigningKey::from_bytes(seed).verifying_key().to_bytes()
    }
}
