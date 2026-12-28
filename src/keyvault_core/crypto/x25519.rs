//! X25519 address key-agreement primitives and the bundled seed-derived address key path.
//!
//! Bundled FileKeystore/MemoryKeystore derive an X25519 child key inside the KeyVault from the
//! address Ed25519 seed with HKDF-SHA-256 and the frozen domain-separation label
//! [`ADDRESS_KEY_AGREEMENT_INFO`]. The Ed25519 seed itself never leaves the KeyVault. A platform
//! KeyVault that cannot access the seed supplies a platform-protected X25519 key through
//! `KeyVault::ensure_address_key_agreement` instead of using this HKDF helper.

use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::keyvault_core::KeyVaultError;

/// Frozen HKDF-SHA-256 info string for the address X25519 child key.
pub const ADDRESS_KEY_AGREEMENT_INFO: &[u8] = b"did-ddk/address-key-agreement/v1";

/// Derives the 32-byte X25519 secret from a 32-byte Ed25519 seed.
///
/// `x25519_sk = HKDF-SHA-256(ed25519_seed, info = "did-ddk/address-key-agreement/v1")`.
/// KeyVault callers use this internally; the seed must not be exported by a KeyVault.
pub fn derive_address_agreement_secret(
    ed25519_seed: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, KeyVaultError> {
    let hkdf = Hkdf::<Sha256>::new(None, ed25519_seed);
    let mut out = Zeroizing::new([0u8; 32]);
    hkdf.expand(ADDRESS_KEY_AGREEMENT_INFO, &mut out[..])
        .map_err(|error| KeyVaultError::DerivationFailed(error.to_string()))?;
    Ok(out)
}

/// X25519 public key for a 32-byte X25519 secret.
#[must_use]
pub fn public_key(secret: &[u8; 32]) -> [u8; 32] {
    let secret = x25519_dalek::StaticSecret::from(*secret);
    x25519_dalek::PublicKey::from(&secret).to_bytes()
}

/// Computes the X25519 shared secret with a peer public key.
///
/// A non-contributory (all-zero) shared secret is rejected with `None` so callers fail closed.
#[must_use]
pub fn agree(secret: &[u8; 32], peer_public: &[u8; 32]) -> Option<[u8; 32]> {
    let secret = x25519_dalek::StaticSecret::from(*secret);
    let shared = secret.diffie_hellman(&x25519_dalek::PublicKey::from(*peer_public));
    shared.was_contributory().then(|| shared.to_bytes())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    fn fixed_seed() -> [u8; 32] {
        std::array::from_fn(|index| index as u8)
    }

    #[test]
    fn address_key_agreement_vector_is_stable_and_domain_separated() {
        let seed = fixed_seed();
        let secret = derive_address_agreement_secret(&seed).unwrap();
        assert_eq!(
            hex::encode(&secret[..]),
            "b5689f05085205db7d5d636c2488081e5993ed9d72fce849f52360bd540a7c38"
        );
        assert_ne!(&secret[..], &seed[..]);
        assert_eq!(
            hex::encode(public_key(&secret)),
            "7e8587a12df32a12593de5ece71b42aa8d79ec2014305a8529c31ab5bfeeba18"
        );
        let peer_public = public_key(&[0x99; 32]);
        assert_eq!(
            hex::encode(peer_public),
            "ba193836cff1f4e866c139715d306408d26a76f76d638a39afc1001084d25411"
        );
        assert_eq!(
            hex::encode(agree(&secret, &peer_public).unwrap()),
            "e34c84e08bce562b1b4839ba4ef22aad3bbb66658daa94fdd1d0958b838fdd24"
        );
        assert_eq!(
            agree(&secret, &peer_public).unwrap(),
            agree(&[0x99; 32], &public_key(&secret)).unwrap()
        );
        assert_eq!(agree(&secret, &[0u8; 32]), None);
    }
}
