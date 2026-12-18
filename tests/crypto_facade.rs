//! Crypto facade roundtrip checks.

#![allow(clippy::unwrap_used)]

use did_sdk::crypto::{blake2b256, decode_did_key_pubkey, ed25519, encode_did_key};

#[test]
fn crypto_facade_roundtrips() {
    let seed = [7u8; 32];
    let public = ed25519::public_key_from_seed(&seed);
    let did = encode_did_key(&public);
    assert_eq!(decode_did_key_pubkey(&did).unwrap(), public);
    let message = b"facade";
    let signature = ed25519::sign_with_seed(&seed, message);
    assert!(ed25519::verify(&public, message, &signature));
    assert_eq!(blake2b256(message).len(), 32);
}
