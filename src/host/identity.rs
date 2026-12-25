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

/// A HostSeed-derived Ed25519 seed for the Host's one fixed HostKey.
///
/// This is the capability a Host child process receives; it is not the HostSeed.
pub type HostKeySeed = Zeroizing<[u8; HOST_SEED_LEN]>;

const HOST_FINGERPRINT_DOMAIN: &[u8] = b"AimailHostHardware-v1";
const HOST_ROOT_DOMAIN: &[u8] = b"AimailHostRoot-v1";
const HOST_KEY_INFO_DOMAIN: &[u8] = b"AimailHostKey-v1";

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

/// Derive the 32-byte Ed25519 seed for the Host's one fixed HostKey.
///
/// v8: there is no generation, issuance time or nonce in the derivation. HostID is exactly the
/// did:key of this key; replacing the key means replacing the HostID (no continuity proof).
pub fn derive_host_key_seed(
    host_seed: &[u8; HOST_SEED_LEN],
    host_root_hash: &[u8; 32],
) -> Result<HostKeySeed, DidSdkError> {
    let hkdf = Hkdf::<Sha256>::new(Some(host_root_hash), host_seed);
    let mut output = [0u8; 32];
    hkdf.expand(HOST_KEY_INFO_DOMAIN, &mut output)
        .map_err(|_| DidSdkError::HostStateInvalid("HostKey HKDF expansion failed".into()))?;
    Ok(Zeroizing::new(output))
}

/// Return the HostID (did:key) for a derived HostKey seed.
#[must_use]
pub fn host_id_from_key_seed(seed: &[u8; HOST_SEED_LEN]) -> String {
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

/// Validate the public HostID shape: it is a did:key (the key is the identifier).
pub fn validate_host_id_shape(host_id: &str) -> Result<(), DidSdkError> {
    crate::keyvault_core::crypto::decode_did_key_pubkey(host_id)
        .map(|_| ())
        .map_err(|error| {
            DidSdkError::InvalidArgument(format!("HostID must be an Ed25519 did:key: {error}"))
        })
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
    fn host_key_seed_is_deterministic_and_input_sensitive() {
        let seed = [7u8; 32];
        let root = [9u8; 32];
        let first = derive_host_key_seed(&seed, &root).unwrap();
        let same = derive_host_key_seed(&seed, &root).unwrap();
        assert_eq!(*first, *same);
        assert_ne!(*first, *derive_host_key_seed(&seed, &[8u8; 32]).unwrap());
        assert_ne!(*first, *derive_host_key_seed(&[8u8; 32], &root).unwrap());
        assert_ne!(*first, seed);
    }

    #[test]
    fn host_id_is_the_ed25519_did_key_of_the_host_key() {
        let seed = derive_host_key_seed(&[7u8; 32], &[9u8; 32]).unwrap();
        let host_id = host_id_from_key_seed(&seed);
        assert!(host_id.starts_with("did:key:z"));
        validate_host_id_shape(&host_id).unwrap();
        assert_ne!(
            host_id,
            host_id_from_key_seed(&derive_host_key_seed(&[8u8; 32], &[9u8; 32]).unwrap())
        );
    }

    #[test]
    fn host_id_rejects_non_did_key_shape() {
        assert!(validate_host_id_shape("host_tonya").is_err());
        assert!(validate_host_id_shape("did:web:example.test").is_err());
    }
}
