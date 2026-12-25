//! v8 Host identity derivation vectors (HostID = did:key; no generation chain).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use did_sdk::host::{
    HOST_KEY_BINDING_PROFILE, HOST_ROOT_SCHEME, HostFingerprint, HostKeyBinding,
    derive_host_key_seed, derive_host_root_hash, host_id_from_key_seed,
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

    let key_seed = derive_host_key_seed(&host_seed, &root).unwrap();
    assert_eq!(
        hex::encode(*key_seed),
        expected["host_key_seed_hex"].as_str().unwrap()
    );
    let host_id = host_id_from_key_seed(&key_seed);
    assert_eq!(host_id, expected["host_id"].as_str().unwrap());
    assert!(host_id.starts_with("did:key:z6Mk"));

    let mut binding = HostKeyBinding {
        profile: HOST_KEY_BINDING_PROFILE.into(),
        host_id,
        issued_at: identity["issued_at"].as_u64().unwrap(),
        valid_from: identity["valid_from"].as_u64(),
        valid_until: None,
        host_root_scheme: HOST_ROOT_SCHEME,
        host_fingerprint_provider: fingerprint.provider_id,
        signature: Vec::new(),
    };
    binding.signature =
        did_sdk::crypto::ed25519::sign_with_seed(&key_seed, &binding.signing_input());
    assert_eq!(
        binding.binding_hash(),
        expected["binding_hash"].as_str().unwrap()
    );
    assert_eq!(
        hex::encode(&binding.signature),
        expected["signature_hex"].as_str().unwrap()
    );
    binding.verify_self().expect("valid v8 HostKeyBinding");
    assert!(binding.signing_input().starts_with(b"HostKeyBinding-v2\n"));
}
