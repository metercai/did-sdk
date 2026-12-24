//! Deterministic Host identifier and HostDID key derivation.

use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::DidSdkError;

use super::fingerprint::HostFingerprint;

/// Version of the HostRoot/HostID derivation scheme.
pub const HOST_ROOT_SCHEME: u32 = 1;

/// Length of a HostSeed in bytes.
pub const HOST_SEED_LEN: usize = 32;

/// Local root secret for deriving HostDID generations.
///
/// This type is a storage/format alias. It is intentionally not `Debug`, `Serialize`,
/// `Display` or convertible to a public string. It is stored as the KeyVault `HostRoot`
/// secret item and is never sent to a child process.
pub type HostSeed = Zeroizing<[u8; HOST_SEED_LEN]>;

/// A HostSeed-derived Ed25519 seed for one HostDID generation.
///
/// This is the capability a Host child process receives; it is not the HostSeed.
pub type HostDidSeed = Zeroizing<[u8; HOST_SEED_LEN]>;

const HOST_FINGERPRINT_DOMAIN: &[u8] = b"AimailHostHardware-v1";
const HOST_ROOT_DOMAIN: &[u8] = b"AimailHostRoot-v1";
const HOST_ID_DOMAIN: &[u8] = b"AimailHostID-v1";
const HOST_DID_INFO_DOMAIN: &[u8] = b"AimailHostDID-v1";

/// Hash the selected provider and normalized fingerprint value.
pub fn host_fingerprint_hash(fingerprint: &HostFingerprint) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(HOST_FINGERPRINT_DOMAIN);
    digest.update([0]);
    digest.update(fingerprint.provider_id.as_bytes());
    digest.update([0]);
    digest.update(fingerprint.value.as_bytes());
    digest.finalize().into()
}

/// Derive the local HostRootHash from a canonical host home and hardware fingerprint.
pub fn derive_host_root_hash(
    canonical_host_home: &str,
    fingerprint: &HostFingerprint,
) -> Result<[u8; 32], DidSdkError> {
    crate::validate_field("canonical_host_home", canonical_host_home)?;
    let fingerprint_hash = host_fingerprint_hash(fingerprint);
    let mut digest = Sha256::new();
    digest.update(HOST_ROOT_DOMAIN);
    digest.update([0]);
    digest.update(canonical_host_home.as_bytes());
    digest.update([0]);
    digest.update(fingerprint_hash);
    Ok(digest.finalize().into())
}

/// Derive the public HostID from a HostRootHash.
pub fn derive_host_id(host_root_hash: &[u8; 32]) -> String {
    let mut digest = Sha256::new();
    digest.update(HOST_ID_DOMAIN);
    digest.update([0]);
    digest.update(host_root_hash);
    format!("host_{}", hex::encode(digest.finalize()))
}

/// Derive the 32-byte Ed25519 seed for one HostDID generation.
///
/// `info` is versioned and includes the HostID, generation, issuance time and 32-byte nonce.
/// The caller must derive a public DID only through [`host_did_from_seed`] or an equivalent
/// did:key encoder.
pub fn derive_host_did_seed(
    host_seed: &[u8; HOST_SEED_LEN],
    host_root_hash: &[u8; 32],
    host_id: &str,
    generation: u64,
    issued_at: u64,
    key_nonce: &[u8; 32],
) -> Result<HostDidSeed, DidSdkError> {
    if generation == 0 {
        return Err(DidSdkError::InvalidArgument(
            "HostDID generation must be greater than zero".into(),
        ));
    }
    crate::validate_field("host_id", host_id)?;
    let hkdf = Hkdf::<Sha256>::new(Some(host_root_hash), host_seed);
    let mut info =
        Vec::with_capacity(HOST_DID_INFO_DOMAIN.len() + 1 + host_id.len() + 1 + 8 + 1 + 8 + 1 + 32);
    info.extend_from_slice(HOST_DID_INFO_DOMAIN);
    info.push(0);
    info.extend_from_slice(host_id.as_bytes());
    info.push(0);
    info.extend_from_slice(&generation.to_be_bytes());
    info.push(0);
    info.extend_from_slice(&issued_at.to_be_bytes());
    info.push(0);
    info.extend_from_slice(key_nonce);
    let mut output = [0u8; 32];
    hkdf.expand(&info, &mut output)
        .map_err(|_| DidSdkError::HostStateInvalid("HostDID HKDF expansion failed".into()))?;
    Ok(Zeroizing::new(output))
}

/// Return the did:key for a derived HostDID seed.
#[must_use]
pub fn host_did_from_seed(seed: &[u8; HOST_SEED_LEN]) -> String {
    let public_key = crate::crypto::ed25519::public_key_from_seed(seed);
    crate::keyvault_core::crypto::encode_did_key(&public_key)
}

/// Generate a fresh 32-byte HostSeed.
pub fn generate_host_seed() -> Result<Zeroizing<[u8; HOST_SEED_LEN]>, DidSdkError> {
    let mut seed = [0u8; HOST_SEED_LEN];
    getrandom::fill(&mut seed).map_err(|error| {
        DidSdkError::HostSeedUnavailable(format!(
            "CSPRNG failed while generating HostSeed: {error}"
        ))
    })?;
    Ok(Zeroizing::new(seed))
}

/// Generate a 32-byte nonce.
pub fn generate_key_nonce() -> Result<[u8; 32], DidSdkError> {
    let mut nonce = [0u8; 32];
    getrandom::fill(&mut nonce).map_err(|error| {
        DidSdkError::BackendUnavailable(format!(
            "CSPRNG failed while generating Host nonce: {error}"
        ))
    })?;
    Ok(nonce)
}

/// Validate the public `host_` + 64 hex identifier shape.
pub fn validate_host_id_shape(host_id: &str) -> Result<(), DidSdkError> {
    let Some(hex_part) = host_id.strip_prefix("host_") else {
        return Err(DidSdkError::InvalidArgument(
            "HostID must start with host_".into(),
        ));
    };
    if hex_part.len() != 64
        || !hex_part
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(DidSdkError::InvalidArgument(
            "HostID must be host_ followed by 64 lowercase hex characters".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::*;

    fn fingerprint(value: &str) -> HostFingerprint {
        HostFingerprint {
            provider_id: "test.provider".into(),
            value: value.into(),
        }
    }

    #[test]
    fn host_fingerprint_hash_is_provider_sensitive() {
        let first = host_fingerprint_hash(&fingerprint("value-a"));
        let second = host_fingerprint_hash(&fingerprint("value-b"));
        assert_ne!(first, second);
        let mut other_provider = fingerprint("value-a");
        other_provider.provider_id = "test.other".into();
        assert_ne!(first, host_fingerprint_hash(&other_provider));
    }

    #[test]
    fn host_root_and_id_are_deterministic_and_input_sensitive() {
        let fp = fingerprint("value");
        let root = derive_host_root_hash("/tmp/host-a", &fp).unwrap();
        let same = derive_host_root_hash("/tmp/host-a", &fp).unwrap();
        let other_home = derive_host_root_hash("/tmp/host-b", &fp).unwrap();
        assert_eq!(root, same);
        assert_ne!(root, other_home);
        let host_id = derive_host_id(&root);
        assert!(host_id.starts_with("host_"));
        assert_eq!(host_id.len(), 69);
        validate_host_id_shape(&host_id).unwrap();
        assert_ne!(host_id, derive_host_id(&other_home));
    }

    #[test]
    fn host_did_seed_is_deterministic_and_context_bound() {
        let seed = [7u8; 32];
        let root = [9u8; 32];
        let nonce = [3u8; 32];
        let host_id = derive_host_id(&root);
        let first = derive_host_did_seed(&seed, &root, &host_id, 1, 100, &nonce).unwrap();
        let same = derive_host_did_seed(&seed, &root, &host_id, 1, 100, &nonce).unwrap();
        assert_eq!(*first, *same);
        let different_generation =
            derive_host_did_seed(&seed, &root, &host_id, 2, 100, &nonce).unwrap();
        let different_time = derive_host_did_seed(&seed, &root, &host_id, 1, 101, &nonce).unwrap();
        assert_ne!(*first, *different_generation);
        assert_ne!(*first, *different_time);
    }

    #[test]
    fn host_did_seed_rejects_zero_generation() {
        let seed = [7u8; 32];
        let root = [9u8; 32];
        assert!(derive_host_did_seed(&seed, &root, "host_id", 0, 100, &[3u8; 32]).is_err());
    }

    #[test]
    fn host_did_is_ed25519_did_key() {
        let seed = [1u8; 32];
        let did = host_did_from_seed(&seed);
        assert!(did.starts_with("did:key:z"));
        crate::keyvault_core::crypto::decode_did_key_pubkey(&did).unwrap();
    }
}
