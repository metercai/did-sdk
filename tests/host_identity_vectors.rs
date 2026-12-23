//! Frozen Host identity derivation and HostKeyBinding vectors.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use did_sdk::host::{
    HOST_KEY_BINDING_PROFILE, HOST_ROOT_SCHEME, HostFingerprint, HostKeyBinding,
    derive_host_did_seed, derive_host_id, derive_host_root_hash, host_did_from_seed,
};
use serde_json::Value;

const VECTORS: &str = include_str!("vectors/host_identity_vectors.json");

fn bytes32(value: &str) -> [u8; 32] {
    hex::decode(value)
        .expect("hex")
        .try_into()
        .expect("32 bytes")
}

#[test]
fn host_identity_vector_matches() {
    let json: Value = serde_json::from_str(VECTORS).expect("valid vector JSON");
    let identity = &json["host_identity"];
    let fingerprint = HostFingerprint {
        provider_id: identity["fingerprint"]["provider_id"]
            .as_str()
            .unwrap()
            .to_string(),
        value: identity["fingerprint"]["value"]
            .as_str()
            .unwrap()
            .to_string(),
    };
    let host_seed = bytes32(identity["host_seed_hex"].as_str().unwrap());
    let nonce = bytes32(identity["key_nonce_hex"].as_str().unwrap());
    let expected = &identity["expected"];

    let root = derive_host_root_hash(
        identity["canonical_host_home"].as_str().unwrap(),
        &fingerprint,
    )
    .unwrap();
    assert_eq!(
        hex::encode(root),
        expected["host_root_hash_hex"].as_str().unwrap()
    );
    let host_id = derive_host_id(&root);
    assert_eq!(host_id, expected["host_id"].as_str().unwrap());

    let did_seed = derive_host_did_seed(
        &host_seed,
        &root,
        &host_id,
        identity["generation"].as_u64().unwrap(),
        identity["issued_at"].as_u64().unwrap(),
        &nonce,
    )
    .unwrap();
    assert_eq!(
        hex::encode(*did_seed),
        expected["host_did_seed_hex"].as_str().unwrap()
    );
    let host_did = host_did_from_seed(&did_seed);
    assert_eq!(host_did, expected["host_did"].as_str().unwrap());

    let mut binding = HostKeyBinding {
        profile: HOST_KEY_BINDING_PROFILE.into(),
        host_id,
        host_did,
        generation: identity["generation"].as_u64().unwrap(),
        previous_binding_id: None,
        previous_host_did: None,
        issued_at: identity["issued_at"].as_u64().unwrap(),
        valid_from: identity["valid_from"].as_u64(),
        valid_until: None,
        key_nonce: identity["key_nonce_hex"].as_str().unwrap().into(),
        host_root_scheme: HOST_ROOT_SCHEME,
        host_fingerprint_provider: fingerprint.provider_id,
        signature: Vec::new(),
        rotation_signature: None,
    };
    binding.signature =
        did_sdk::crypto::ed25519::sign_with_seed(&did_seed, &binding.signing_input());
    assert_eq!(
        binding.binding_hash(),
        expected["binding_hash"].as_str().unwrap()
    );
    assert_eq!(
        hex::encode(&binding.signature),
        expected["signature_hex"].as_str().unwrap()
    );
    binding
        .verify_self()
        .expect("valid reference HostKeyBinding");
}
